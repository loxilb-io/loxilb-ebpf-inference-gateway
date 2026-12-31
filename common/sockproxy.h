/*
 * Copyright (c) 2024 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */
#ifndef __SOCKPROXY_H__
#define __SOCKPROXY_H__

#include <string.h>  /* strncpy/memset — needed by the static-inline l7_store_header helpers below */
#include <stdint.h>
#include "sockproxy_mcp_rr.h"
#include <stdatomic.h>  /* D2 root fix: _Atomic gen stamp on proxy_fd_ent */

#include "llhttp.h"
#include "sockproxy_sse_observe.h"
#include "sockproxy_answer.h"
#include "sockproxy_refusal.h"

#include "sockproxy_json_scan.h"

#define JSMN_STATIC
#include "jsmn.h"

#include "sockproxy_qos.h"  /* Tier-1 byte-shaper config + bucket (proxy_map_ent members) */
#include "sockproxy_l7trust.h"  /* trusted-proxy ranges + hop list (proxy_map_ent members) */
#include "sockproxy_betls_state.h"  /* installed backend TLS policy (proxy_val members) */
#include "sockproxy_fetls_state.h"  /* installed client certificate policy (proxy_val members) */
#include "sockproxy_abandon.h"      /* unfinished-stream accounting + stalled-client policy */
#include "sockproxy_obj_hint.h"     /* the objective a request asks for by header (proxy_fd_ent member) */
#include "sockproxy_llmd.h"         /* the llm-d TTL a request asks for by header (proxy_fd_ent member) */
#include "sockproxy_creq_block.h"   /* where a client read stands in its request (proxy_fd_ent member) */
#include "sockproxy_corr.h"         /* the request's trace and session correlation (proxy_fd_ent member) */

enum {
  SP_H1_MEDIA_JSON = 1,
  SP_H1_MEDIA_FORM = 2,
};

// Forward declaration for HTTP/2 support
struct proxy_h2_session;

/* Why an HTTP/2 client connection ended (proxy_fd_ent.h2_end_reason). */
enum {
  SP_H2_END_UNRECORDED = 0,  /* no site recorded one: the log adds SO_ERROR */
  SP_H2_END_CLIENT_EOF,      /* the client closed its side */
  SP_H2_END_CLIENT_ERROR,    /* reading from the client failed (errno) */
  SP_H2_END_SESSION_ERROR,   /* the HTTP/2 session failed (frames, send) */
  SP_H2_END_HDR_DEADLINE,    /* a header block outlived the header deadline */
  SP_H2_END_IDLE,            /* idle timeout */
  SP_H2_END_LEG,             /* a backend leg's teardown took the client */
  SP_H2_END_LISTENER,        /* the rule's listener was deleted */
  SP_H2_END_TEARDOWN,        /* an endpoint teardown or force-close */
  SP_H2_END_DEFERRED,        /* a deferred close finished */
  SP_H2_END_REAPER,          /* the P/D reaper ended an unanswered request */
};

/* Which header-deadline check ended a connection (h2_end_hdr_check). */
enum {
  SP_HDR_CHECK_NONE = 0,
  SP_HDR_CHECK_H2_READ,      /* the worker, reading an HTTP/2 connection */
  SP_HDR_CHECK_H1_READ,      /* the worker, reading HTTP/1.1 headers */
  SP_HDR_CHECK_CLOCK,        /* the 1 Hz health pass */
};

/* The last request's X-Forwarded-For (proxy_fd_ent.l7_xff_verdict). */
enum {
  SP_XFF_NONE = 0,           /* no L7 policy, or no valid peer address */
  SP_XFF_REPLACED,           /* the inbound chain replaced with the peer */
  SP_XFF_EXTENDED,           /* the inbound chain extended with the peer */
};
typedef struct proxy_h2_session proxy_h2_session_t;

// Forward declaration for proxy_arg (defined later, needed for proxy_map_ent)
struct proxy_arg;

// Forward declarations for types from llb_dpapi.h (avoid full include for userspace)
struct llb_sockmap_key;
struct dp_proxy_ct_ent;

/* Set to 1 at the entry of every raw C thread (proxy workers, reapers, watchdog,
 * trace cleanup, libdp threads) so a fatal signal on it is reported and cored by
 * llb_fatal_handler instead of being chained into the Go runtime, which has no
 * goroutine there and re-raises it silently (badsignal -> raisebadsignal:
 * exit 139, no line, no core). */
#include <signal.h>
extern __thread volatile sig_atomic_t g_llb_proxy_worker;
struct proxy_fd_ent;
/* Connection-list operation trace, enabled by LLB_FDLIST_TRACE=1 (see sockproxy_conn.c). */
int pfe_trace_enabled(void);
struct proxy_map_ent;
/* Link a connection into / unlink it from its rule's connection list; both
 * take the global proxy lock. The link refuses, with a log line, a shell that
 * is already linked and returns 0 when linked. */
int proxy_conn_list_add(struct proxy_map_ent *ent, struct proxy_fd_ent *pfe, const char *what);
void proxy_conn_list_del(struct proxy_map_ent *ent, struct proxy_fd_ent *pfe);
void pfe_trace_op(const char *op, void *rule, struct proxy_fd_ent *pfe);

/* The global proxy lock. Plain rwlock calls unless LLB_PROXY_LOCK_TRACE=1,
 * which accounts wait and hold time by call site (sockproxy_locktrace.h). */
#include "sockproxy_locktrace.h"
#define PROXY_LOCK() proxy_lock_take(&proxy_struct->lock, 1, __func__, __LINE__)
#define PROXY_RDLOCK() proxy_lock_take(&proxy_struct->lock, 0, __func__, __LINE__)
#define PROXY_UNLOCK() proxy_lock_drop(&proxy_struct->lock)

#define PROXY_ENT_LOCK(e) pthread_rwlock_wrlock(&e->lock)
#define PROXY_ENT_UNLOCK(e) pthread_rwlock_unlock(&e->lock)
/* D2 root fix (I5 V2): non-blocking acquire — returns 0 on success. Used where a
 * second pfe lock must be taken while already holding a peer pfe lock in a
 * direction that the self-then-peer teardown order can invert (ENT(client)↔
 * ENT(backend) ABBA). A blocking acquire there would close a deadlock cycle; a
 * try-acquire that bails on contention cannot. */
#define PROXY_ENT_TRYLOCK(e) pthread_rwlock_trywrlock(&e->lock)

#define PROXY_ENT_CLOCK(e) pthread_rwlock_wrlock(&e->cache_lock)
#define PROXY_ENT_CUNLOCK(e) pthread_rwlock_unlock(&e->cache_lock)

// ============================================================================
// COMPILE-TIME CONFIGURATION: Buffer Sizes
// ============================================================================
// Override at compile time: make CFLAGS="-DMAX_PREFIX_LEN=1024"
#ifndef MAX_PREFIX_LEN
#define MAX_PREFIX_LEN 512  // LLM prefix extraction buffer (system prompt + user query)
#endif

#ifndef MAX_LORA_LEN
#define MAX_LORA_LEN 128    // LoRA adapter name buffer
#endif

#ifndef MAX_MODEL_LEN
#define MAX_MODEL_LEN 128   // Model name buffer
#endif

#ifndef MAX_HASH_LEN
#define MAX_HASH_LEN 64     // Hash string buffer for multi-modal content
#endif

#ifndef MAX_SALT_LEN
#define MAX_SALT_LEN 64     // Cache isolation salt
#define PD_KV_PARAMS_MAX_LEN 65536  // P/D kv_transfer_params buffer (64KB for real vLLM block_ids)

/* P/D orchestration engine flavor (proxy_epval_t.pd_engine). Values equal
 * the wire kv_engine_type encoding and are GENERATED from the code-owned
 * engine-contract manifest (engine-contracts/contracts.yaml, via ecgen) so
 * the Go and C sides can never drift — sockproxy_pd_ids.h is the single
 * value authority and must never be hand-edited. The proxy_add stamp goes
 * through pd_engine_from_kv_engine_type() (sockproxy_pd_core.c). Adding an
 * engine = manifest change + regeneration + mapper/resolver case + (when
 * it diverges) its own dialect ops table. An UNKNOWN value resolves to no
 * dialect at all (fail closed) — never to vLLM.
 * (TensorRT-LLM disaggregation is sequential ctx-first — a
 * parameterization of the vLLM machine with its own body dialect,
 * sockproxy_pd_trtllm.c.) */
#include "sockproxy_pd_ids.h"

/* SGLang --disaggregation-bootstrap-port default (server_args.py). Applied
 * at proxy_add when the rule leaves pd_bootstrap_port at 0. */
#define PD_SG_BOOTSTRAP_PORT_DFL 8998
#endif

// ============================================================================
// L7 POLICY: generic per-connection header/cookie capture 
// ----------------------------------------------------------------------------
// The l7_policy_evaluate engine (Plan 03/04) needs ANY request header by name
// (and cookies via the captured Cookie header), not just the ~8 named headers
// the handle_header_val cascade retains today. This is a FIXED-CAPACITY store:
// overflow beyond L7_MAX_CAPTURED_HEADERS is dropped (counted), never grown, so
// an attacker cannot inflate the already-large proxy_fd_ent_t (rcvbuf is 1MB)
// via header flooding. Name/value are truncated to the maxes on copy
// (bounded strncpy idiom). Populated on BOTH the H1 (handle_header_val)
// and H2 (proxy_h2_on_header_callback) parse paths for protocol parity.
#ifndef L7_MAX_CAPTURED_HEADERS
#define L7_MAX_CAPTURED_HEADERS 32   // max headers retained per connection (bounded)
#endif
#ifndef L7_HDR_NAME_MAX
#define L7_HDR_NAME_MAX 64           // max stored header-name length (incl NUL)
#endif
#ifndef L7_HDR_VALUE_MAX
#define L7_HDR_VALUE_MAX 256         // max stored header-value length (incl NUL)
#endif
// Header-completion deadline: L7_TCP_INSPECT_DEFAULT_MS and the resolution
// rule (0 = default, never "off") live in sockproxy_hdr_deadline.h so a unit
// can pin them without the proxy object graph.
#include "sockproxy_hdr_deadline.h"
#include "sockproxy_tls_hs_q.h"  /* a frontend TLS handshake in progress (proxy_fd_ent members) */
#include "sockproxy_fc.h"  /* capacity admission: per-pool state and per-request permit */
#include "sockproxy_resp_head.h"  /* a split HTTP/1.1 response head, kept until whole (proxy_fd_ent member) */
#include "sockproxy_pool.h"  /* pool lifetime: reference count and the workers' index */

// ============================================================================
// PROMETHEUS METRICS: Global Stats (Forward Declaration)
// ============================================================================
// Actual definition in sockproxy.c, used by sockproxy_h2.c
typedef struct proxy_global_stats {
    _Atomic uint64_t cache_high_water_triggers;
    _Atomic uint64_t conversation_hits;
    _Atomic uint64_t conversation_misses;
    _Atomic uint64_t h2_total_streams;
    _Atomic uint64_t h2_sessions;
    _Atomic uint64_t chunked_responses;
    _Atomic uint64_t cache_drain_partial;
    _Atomic uint64_t peer_eof_graceful;
    _Atomic uint64_t conversation_ttl_expirations;
    // L7 Metrics: HTTP Response Counters (always compiled, independent of HAVE_HTTP_TRACE)
    _Atomic uint64_t http_responses_total;
    _Atomic uint64_t http_status_2xx;
    _Atomic uint64_t http_status_3xx;
    _Atomic uint64_t http_status_4xx;
    _Atomic uint64_t http_status_5xx;
    // L7 Metrics: TTFB Latency Histogram (C-side buckets)
    // Bucket boundaries: 1ms,5ms,10ms,25ms,50ms,100ms,250ms,500ms,1s,2.5s,5s,10s
    _Atomic uint64_t latency_bucket[12];
    _Atomic uint64_t latency_sum_us;
    _Atomic uint64_t latency_count;
    // P/D Buffer: kv_transfer_params overflow counter
    _Atomic uint64_t pd_kv_params_overflow;
    _Atomic uint64_t pd_fallback_to_normal;  // Legacy counter retained for metrics compatibility
    _Atomic uint64_t pd_cb_flips;            // OBS-03: Circuit breaker state transition count
    _Atomic uint64_t pd_cb_proactive_heal;   // OPEN→HALF_OPEN driven by the 1Hz health pass (no organic traffic)
    // : global total-footprint admission. pd_admission_total_inflight is a
    // GAUGE — incremented once per pfe_alloc (loxilb commits to holding a connection's
    // footprint) and decremented (>0-guarded) once per pfe_recycle, so it is balanced
    // like pfe_pool_live. pd_admission_total_blocked is a COUNTER of the times the
    // LLB_PD_MAX_TOTAL_INFLIGHT ingress bound paused a listener (SYN left in the listen
    // backlog until a release re-arms it).
    _Atomic uint64_t pd_admission_total_inflight;
    _Atomic uint64_t pd_admission_total_blocked;
    // (KV Tier 1.5 routing diagnostics): per-guard miss counters + fallthrough.
    // Allocated in plan 42-01 (storage only); incremented in plan 42-02 (pd_kv_exact_select guards).
    _Atomic uint64_t pd_kv_t15_miss_mode_off;     // kvExactMode=0 (feature not enabled)
    _Atomic uint64_t pd_kv_t15_miss_warmup;       // warmup grace period suppressing routing
    _Atomic uint64_t pd_kv_t15_miss_text_empty;   // request body text extraction empty
    _Atomic uint64_t pd_kv_t15_miss_model_empty;  // model slug empty / not derivable
    _Atomic uint64_t pd_kv_t15_miss_tokenize;     // tokenizer lookup / tokenization failure
    _Atomic uint64_t pd_kv_t15_miss_hashes;       // block-hash computation produced no hashes
    _Atomic uint64_t pd_kv_t15_miss_no_worker;    // llb_ai_kv_best_worker returned no candidate
    _Atomic uint64_t pd_kv_t15_miss_excluded;     // candidate EP excluded (health / load)
    _Atomic uint64_t pd_kv_t15_miss_shallow;      // best match under the minimum token depth
    // Binding-dataplane contract: gate + typed-bridge miss classes.
    // Same alignment contract as the nine above: C atomic <-> snapshot field
    // (sockproxy_metrics.h) <-> Go CGO mirror + reason label, all in lockstep.
    _Atomic uint64_t pd_kv_t15_miss_not_ready;    // contract word fenced (!eligible) or bridge returned NOT_READY (Go deny set)
    _Atomic uint64_t pd_kv_t15_miss_api_mode;     // request surface excluded by the contract api_mode byte
    _Atomic uint64_t pd_kv_t15_miss_unsupported;  // bridge: excluded feature on a strict rule (request-class, never readiness)
    _Atomic uint64_t pd_kv_t15_miss_runtime_fault;// bridge: profile/renderer/tokenizer/unknown fault on a strict rule
    _Atomic uint64_t pd_kv_t15_fallthrough_total; // Tier 1.5 skipped entirely -> Tier 2 path
    // Failover observability: endpoint-death and failover EVENTS (as detected
    // per connection), distinct from the request-outcome counters in
    // loxilb_ai_pd_requests_total. Zero increments == no failovers happened.
    _Atomic uint64_t pd_prefill_ep_died;        // prefill backend died mid-request (client got 503)
    _Atomic uint64_t pd_decode_ep_died;         // decode EP failure: init-connect failure or zero-byte EOF
    _Atomic uint64_t pd_decode_zero_byte_eof;   // decode EOF with ZERO response bytes relayed (subset of above)
    _Atomic uint64_t pd_terminator_synthesized; // graceful-[DONE] sweep wrote the terminator the engine never sent
    _Atomic uint64_t reap_fallback;             // a reaper ended a client from the health thread: its owner worker could not be handed the end
    _Atomic uint64_t route_host_missing;        // a request with no usable Host reached dispatch on a listener whose pools name models
    _Atomic uint64_t pd_connect_failover;       // prefill connect retry against another EP succeeded
    // Same-EP reconnect on transient backend connect failure (affinity-bearing
    // services only — P/D disagg / KV-exact). A retry that succeeds keeps the
    // cache-owner EP; without it a single 500ms connect stall silently demotes
    // the request to Tier-2 (observed as a lone KV_T15 fallthrough under load).
    _Atomic uint64_t pd_connect_retry_same_ep;    // same-EP reconnect attempts
    _Atomic uint64_t pd_connect_retry_same_ep_ok; // attempts that succeeded (affinity preserved)
    _Atomic uint64_t lb_select_failure_shutdown; // non-P/D: selection/connect failed -> raw shutdown, no HTTP error
    _Atomic uint64_t hdr_deadline_drops;         // client connections dropped for not completing their request headers in time
    _Atomic uint64_t tls_hs_drops[3];            // frontend TLS handshakes that did not complete, by enum sp_tls_hs_end
    _Atomic uint64_t tls_hs_evicted;             // pending frontend TLS handshakes cut to make room at LLB_TLS_HS_MAX_PENDING
    _Atomic uint64_t bepool_reuse;               // backend connections taken from the pool
    _Atomic uint64_t bepool_unanswered;          // taken ones that ended under a request before any answer byte (502 sent)
    // SGLang P/D dual-dispatch observability (mirrors the failover family above)
    _Atomic uint64_t pd_sg_prefill_abort_decode; // prefill drain-leg failure forced a decode-leg abort
    _Atomic uint64_t pd_sg_decode_close_drain;   // decode-leg failure closed the prefill drain leg
    _Atomic uint64_t pd_sg_room_retry;           // dual dispatch retried as a pair with a fresh room
    _Atomic uint64_t pd_sg_prefill_reject_relay; // prefill 4xx relayed to the client verbatim (origin-computed client error, not an EP fault)
    _Atomic uint64_t pd_sg_oversize_reject;      // streamable body on an SGLang disagg rule refused fail-closed (503, no backend bytes)
    // TRT-LLM sequential-dialect observability
    _Atomic uint64_t pd_trt_ctx_early_exit;      // context response finished the request — decode leg skipped, buffered response relayed
    //: per-stage hot-path µs histograms. One 12-bucket histogram
    // per (stage, outcome) — stage in {TOKENIZE,HASH,CGO,SCAN} (sockproxy_kv_exact.h),
    // outcome in {miss=0, hit=1}. Bucket bounds reuse latency_bucket_bounds_us so the
    // "must match Go CGO bucketBounds" parity comment (below) holds for these too.
    // Off-path accumulation only (atomic_fetch_add, mirror of record_latency_sample);
    // populated by record_kv_stage from the flag-gated stage timers in pd_kv_exact_select.
    // NOTE: dimensions are literal (4 stages × 2 outcomes × 12 buckets) to avoid a
    // sockproxy_kv_exact.h include cycle in this core header; kept in lockstep with the
    // KV_N_STAGES / KV_N_STAGE_OUTCOMES / KV_STAGE_N_BUCKETS enum there (asserted below).
    _Atomic uint64_t kv_stage_buckets[4][2][12];
    _Atomic uint64_t kv_stage_sum_us[4][2];
    _Atomic uint64_t kv_stage_count[4][2];
    // Tier-1.5 match depth, per lookup that reached the scorer: [0] = blocks
    // the prompt hashed to (the chain the scorer saw, capped by KV_MAX_TOKENS),
    // [1] = blocks of the chosen endpoint's inventory that overlapped it (0 on a
    // no_worker miss). Cumulative le buckets over kv_blocks_bucket_bounds
    // (sockproxy_metrics.c); populated by record_kv_blocks. Same literal-dims
    // discipline as kv_stage_* above.
    _Atomic uint64_t kv_blocks_bucket[2][12];
    _Atomic uint64_t kv_blocks_sum[2];
    _Atomic uint64_t kv_blocks_count[2];
    // Streams that ended before their terminator, by reason, with the age
    // at the end (sockproxy_abandon.h); filled by abandon_record.
    abandon_stats_t stream_abandon;
#ifdef HAVE_PII_DETECTION
    // PII Detection metrics (atomic for thread-safety)
    _Atomic uint64_t pii_requests_scanned;
    _Atomic uint64_t pii_entities_detected;
    _Atomic uint64_t pii_requests_masked;
    _Atomic uint64_t pii_scan_errors;
    _Atomic uint64_t pii_scan_timeouts;
    _Atomic uint64_t pii_bytes_scanned;
    _Atomic uint64_t pii_bytes_masked;
#endif
#ifdef HAVE_LLAMAFIREWALL
    // LlamaFirewall AI Security metrics (atomic for thread-safety)
    _Atomic uint64_t llamafirewall_requests_scanned;
    _Atomic uint64_t llamafirewall_threats_detected;
    _Atomic uint64_t llamafirewall_requests_blocked;
    _Atomic uint64_t llamafirewall_scan_errors;
    _Atomic uint64_t llamafirewall_scan_timeouts;
    _Atomic uint64_t llamafirewall_bytes_scanned;
    _Atomic uint64_t llamafirewall_prompt_guard_detections;
    _Atomic uint64_t llamafirewall_code_shield_detections;
#endif
#ifdef HAVE_MTLS
    // mTLS metrics 
    _Atomic uint64_t mtls_frontend_verify_success;   // Successful client cert verifications
    _Atomic uint64_t mtls_frontend_verify_failures;  // Failed client cert verifications
    _Atomic uint64_t mtls_backend_verify_success;    // Successful backend cert verifications
    _Atomic uint64_t mtls_backend_verify_failures;   // Failed backend cert verifications
    _Atomic uint64_t mtls_rate_limited;              // Connections blocked by mTLS rate limiting
    _Atomic uint64_t mtls_hostname_mismatch;         // CN/SAN validation failures
#endif
} proxy_global_stats_t;

extern proxy_global_stats_t global_stats;

// ============================================================================
// DEEP INSPECTION: Catalog Management API
// ============================================================================
// Set catalog ID for a service (simple direct API, no eBPF complexity)
int proxy_set_service_catalog(uint32_t xip, uint16_t xport, uint8_t protocol, uint16_t catalog_id);


// Define MAX_PROXY_EP early for CHWBL structures
// Synced with LLB_MAX_NXFRMS from llb_dpapi.h
#ifndef MAX_PROXY_EP
#define MAX_PROXY_EP 32
#endif

// bounded backpressured admission — per-EP parked-request FIFO.
// PD_MAX_QUEUE_DEPTH is the COMPILE cap (ring capacity); the RUNTIME bound is
// LLB_PD_QUEUE_DEPTH_PER_EP (<= PD_MAX_QUEUE_DEPTH; 0/unset = feature off).
#ifndef PD_MAX_QUEUE_DEPTH
#define PD_MAX_QUEUE_DEPTH 64
#endif

/* A single parked client. We store (fd, gen) — NOT a pfe pointer — so dequeue
 * re-resolves the pfe and validates pfe->gen == gen (Phase-89 staleness
 * guard): a recycled fd yields a gen mismatch and the entry is dropped safely.
 * enqueue_ns feeds the max-park reap (LLB_PD_MAX_PARK_SEC). */
typedef struct {
  int      fd;          /* parked client fd */
  uint64_t gen;         /* pfe->gen snapshot at enqueue — staleness guard on dequeue */
  uint64_t enqueue_ns;  /* CLOCK_MONOTONIC stamp — for the max-park reap */
} pd_parked_ent_t;

/* One bounded ring per prefill EP. head/tail/count index slot[]; the whole
 * struct is untouched (never scanned/enqueued) when the runtime knob is 0,
 * preserving the default-off byte-identical invariant. */
typedef struct {
  pd_parked_ent_t slot[PD_MAX_QUEUE_DEPTH];
  uint16_t head;   /* dequeue index (oldest) */
  uint16_t tail;   /* enqueue index (next free) */
  uint16_t count;  /* live entries (O(1) depth) */
} pd_parked_fifo_t;

// ============================================================================
// PHASE 1: Dynamic Prefix Hash Configuration Flags
// ============================================================================
#define PREFIX_HAS_LORA          (1 << 0)  // LoRA adapter present
#define PREFIX_HAS_IMAGE         (1 << 1)  // Image content hash present
#define PREFIX_HAS_AUDIO         (1 << 2)  // Audio content hash present
#define PREFIX_HAS_CACHE_SALT    (1 << 3)  // Cache isolation salt present
#define PREFIX_HAS_TOOL_SCHEMAS  (1 << 4)  // Tool definitions hash present
#define PREFIX_HAS_SESSION_CTX   (1 << 5)  // Session context hash (Level 2)
#define PREFIX_HAS_RAG_TEMPLATE  (1 << 6)  // RAG template hash (Level 3)
#define PREFIX_HAS_RAG_DOC_IDS   (1 << 7)  // RAG document IDs hash (Level 3)

/**
 * LLM Prefix Key Structure -: Dynamic Multi-Level Prefix Hashing
 *
 * Supports 3-level tiered prefix boundaries:
 *   Level 1 (Global): System prompt, model, optional multi-modal/LoRA/salt
 *   Level 2 (Session): Session context summary (optional)
 *   Level 3 (RAG): RAG template + document IDs (optional)
 */
typedef struct llm_prefix_key {
  // LEVEL 1: Global Prefix (always included)
  char prefix[MAX_PREFIX_LEN];        // System prompt (normalized)
  char model[MAX_MODEL_LEN];          // Model identifier
  
  // Optional fields (conditionally hashed based on flags)
  uint32_t flags;                     // Bitfield: which optional fields present
  
  char lora_adapter[MAX_LORA_LEN];    // LoRA adapter name
  char image_hash[MAX_HASH_LEN];      // Image content hash (vision models)
  char audio_hash[MAX_HASH_LEN];      // Audio content hash (audio models)
  char cache_salt[MAX_SALT_LEN];      // Optional cache-key namespace input (not authentication)
  char tool_schemas_hash[MAX_HASH_LEN]; // Tool definitions hash
  
  // LEVEL 2: Session Context (optional)
  char session_context_hash[MAX_HASH_LEN];  // Summarized conversation history
  
  // LEVEL 3: RAG Context (optional)
  char rag_template_hash[MAX_HASH_LEN];     // RAG template/header
  char rag_doc_ids_hash[MAX_HASH_LEN];      // Sorted document IDs
  
  // Computed Results
  uint64_t hash;   // Final computed hash
  int valid;       // 1 if extraction succeeded, 0 otherwise
  int level;       // Hash level: 1 (global), 2 (session), 3 (RAG)
  int cache_salt_invalid; // Present but not a non-empty JSON string of at most 63 bytes
} llm_prefix_key_t;

#define MAX_CONV_ID_LEN 128
/* conv_map keying: defines CONV_POOL_KEY_MAX, used by conversation_mapping_t
 * below. Deliberately independent of MAX_CONV_ID_LEN so the struct has ONE
 * layout in every translation unit whatever order the two headers arrive in;
 * the assert keeps that independence honest rather than accidental. */
#include "sockproxy_conv_pool.h"
/* endpoint health identity: which endpoint a health signal is about, and
 * when a bare index may be resolved at all. */
#include "sockproxy_ep_health.h"
_Static_assert(CONV_POOL_KEY_MAX >= 16 + 1 + MAX_CONV_ID_LEN + 1,
               "conv_map key must hold the pool tag and a full-length conv_id");

// P1.2: Virtual node in consistent hash ring
typedef struct chwbl_vnode {
  uint64_t hash;        // Hash value for this virtual node
  int ep_idx;           // Physical endpoint index (0 to n_eps-1)
} chwbl_vnode_t;

// P1.2: Consistent hash ring
typedef struct chwbl_ring {
  int replication;      // Virtual nodes per physical endpoint
  int n_vnodes;         // Total virtual nodes (n_eps × replication)
  int n_eps;            // Number of physical endpoints
  chwbl_vnode_t *vnodes; // Sorted array of virtual nodes
  pthread_rwlock_t lock; // Reader-writer lock for concurrent access
} chwbl_ring_t;

// P1.3: Load tracking per endpoint
typedef struct ep_load_tracker {
  _Atomic uint32_t active_conns;  // Current active connections
  _Atomic uint32_t queued_requests; // COMP-07: From vLLM metrics scraper (num_requests_waiting)
  _Atomic uint64_t total_requests; // Total requests routed
  // H-17 (metrics audit): CLOCK_MONOTONIC seconds of the last scraper update
  // for queued_requests (stamped by llb_ai_update_ep_queue_depth; 0 = scraper
  // never reported). Scorers treat entries older than the pool's fc telemetry window as
  // unknown instead of trusting a dead EP's last value forever.
  _Atomic uint64_t last_update_ts;
  int ep_available;                 // Endpoint health flag
  // vLLM-advertised KV capacity (cache_config_info num_gpu_blocks),
  // fed by llb_ai_update_ep_capacity (mirrors the queue-depth bridge). Consumed
  // by pd_select_prefill's capacity-weighted bounded-load scorer (the reserved
  // PROXY_SEL_GPU_AWARE weights lit up). 0 = not advertised (clamped to 1 by
  // pd_kv_clamp_capacity before any divide — V5 guard, never divide-by-zero).
  _Atomic uint32_t num_gpu_blocks;
  // swap-space pressure signal for the SWAP_WEIGHT term (0 when the
  // scraper does not advertise it — the SWAP term then contributes nothing).
  _Atomic uint32_t swap_pressure;
  // Decode KV-pressure signal (vllm:kv_cache_usage_perc / gpu_cache_usage_perc /
  // sglang:token_usage), fed by llb_ai_update_ep_kv_usage (same traversal and
  // locking as the capacity bridge, and like it NEVER stamps last_update_ts).
  // Encoded so that the zero-filled allocation (sp_pool_alloc memset, no init
  // site for pd_ep_loads[]) reads as "never reported":
  //   0      = not reported / unknown
  //   1..101 = reported percentage + 1 (0..100 %)
  // Decoded only by pd_kv_usage_dec() in sockproxy_pd.c, consumed only by the
  // pd_select_decode_excluding score loop when LLB_PD_DECODE_KV_WEIGHT > 0;
  // freshness rides last_update_ts (the same scraper sample stamps it through
  // llb_ai_update_ep_queue_depth). An unknown or stale value is neutralized
  // to the fleet mean, never read as 0 %.
  _Atomic uint8_t kv_usage_enc;
} ep_load_tracker_t;

/* cgo contract of llb_ai_update_ep_kv_usage: 0..100 = reported percentage,
 * PD_KV_USAGE_UNKNOWN = the scraper saw no usage family in this sample. The
 * bridge maps it onto ep_load_tracker_t.kv_usage_enc (pct + 1, 0 = unknown). */
#define PD_KV_USAGE_UNKNOWN 0xFF

/* Radix trie for cache-aware prefill EP selection (Tier 1) */
typedef struct pd_trie pd_trie_t;

// P1.3: CHWBL configuration
typedef struct chwbl_config {
  int mean_load_factor;      // Max load = average × this factor (default: 175)
  int prefix_char_length;    // Prefix extraction length (unused for now)
  int replication;           // Virtual nodes per endpoint (default: 256)
  ep_load_tracker_t ep_loads[MAX_PROXY_EP];
  
  // PHASE 1: Dynamic Prefix Hash Configuration
  uint32_t prefix_hash_level;    // 1=L1 only (default), 2=L1+L2, 3=L1+L2+L3
  uint32_t prefix_hash_flags;    // Which optional fields to include (0=auto-detect)
  uint8_t enable_cache_salt;     // 1=require cache_salt, 0=optional (default: 0)
} chwbl_config_t;

typedef struct conversation_mapping {
  /* uthash key: "<16 hex pool tag>:<conv_id>" (conv_pool_make_key). conv_map
   * is shared by every pool on the VIP, so conv_id alone is NOT a key - two
   * pools using one conversation id would share a row and evict each other's
   * binding on every turn. Keep conv_id below as the logical id for logs and
   * the HA sync wire, which address a conversation by id. */
  char hkey[CONV_POOL_KEY_MAX];
  char conv_id[MAX_CONV_ID_LEN];
  int ep_idx;
  /* Identity of the pool whose eps[] ep_idx indexes (conv_pool_tag_of_key on
   * the pool's ephash_key). conv_map is keyed by conv_id alone and is shared
   * by every pool on the VIP, but an endpoint index is only meaningful inside
   * the pool that stored it, so a row that does not name its pool may not be
   * consumed or overwritten. CONV_POOL_TAG_UNKNOWN => never applied. */
  uint64_t pool_tag;
  uint64_t created_ts;
  uint64_t last_access_ts;
  uint32_t request_count;
  // Smart validation tracking - per-endpoint version-based caching
  uint64_t cached_metrics_version;  // Endpoint's metrics_version when last validated
  uint8_t validated_healthy;        // 1 = validated healthy at cached_metrics_version, 0 = not validated
  UT_hash_handle hh;
} conversation_mapping_t;

// P/D Session stickiness: pins multi-turn conversations to same (prefill, decode) EP pair
typedef struct pd_session_mapping {
  char     conv_id[MAX_CONV_ID_LEN];  // hash key (conv_id or user_id)
  int      prefill_ep_idx;
  int      decode_ep_idx;
  uint64_t created_ts;
  _Atomic uint64_t last_access_ts;    // atomic for benign rdlock update
  uint32_t request_count;
  UT_hash_handle hh;
} pd_session_mapping_t;

// P2: Draining policy types
typedef enum {
  DRAIN_POLICY_GRACEFUL,   // Never force-close (default) - connections drain naturally
  DRAIN_POLICY_TIMED,      // Force-close after timeout
  DRAIN_POLICY_IMMEDIATE   // Force-close immediately (emergency maintenance)
} drain_policy_t;

// P2: Draining state per endpoint
typedef struct ep_drain_state {
  uint8_t is_draining;           // 1 = draining in progress, 0 = not draining
  time_t drain_start_ts;         // Timestamp when draining started (seconds since epoch)
  uint32_t active_conns_at_start; // Connection count when draining started (for logging)
} ep_drain_state_t;

// P2 Task 2.3: Circuit breaker states
typedef enum {
  CB_STATE_CLOSED,      // Normal operation - allow traffic
  CB_STATE_OPEN,        // Rejecting traffic - too many failures
  CB_STATE_HALF_OPEN    // Testing recovery - limited traffic
} circuit_breaker_state_t;

// P2 Task 2.3: Circuit breaker per endpoint
typedef struct circuit_breaker {
  _Atomic circuit_breaker_state_t state; // Raw P/D state snapshots remain race free
  uint32_t failure_count;          // Consecutive failures in CLOSED state
  uint32_t success_count;          // Successes in HALF_OPEN state
  time_t last_failure_ts;          // Timestamp of last failure
  time_t open_ts;                  // When circuit opened (for timeout)
  
  // Configuration
  uint32_t failure_threshold;      // Default: 5 consecutive failures to open
  uint32_t success_threshold;      // Default: 2 successes in HALF_OPEN to close
  uint32_t open_timeout_sec;       // Default: 30 seconds before HALF_OPEN
  uint32_t half_open_max_requests; // Default: 3 test requests in HALF_OPEN
  uint32_t half_open_requests;     // Current request count in HALF_OPEN

  /* Origin-error demotion. failure_count only sees CONNECT-level faults and
   * is reset by every connect success, so an EP that accepts TCP but keeps
   * answering HTTP 5xx never trips the breaker — warm KV affinity then
   * re-pins it indefinitely. This streak is touched ONLY by origin response
   * statuses (5xx increments, <400 resets), so connect successes cannot
   * defeat it; at the threshold the breaker opens through the same trip
   * actions (trie removal, parked drain, selection/affinity skip). */
  uint32_t origin_err_streak;      // Consecutive origin 5xx responses
  /* Set when the breaker OPENED on the origin streak (vs a connect fault).
   * While set, a HALF_OPEN connect success must NOT close the breaker —
   * the EP accepts TCP fine, that is exactly why it tripped; only an origin
   * success (status < 400) closes it. Cleared on that close. Without this,
   * every heal cycle instantly re-closed on the probe's CONNECT success and
   * clients ate another full 5xx streak per cycle, forever. */
  uint8_t  origin_tripped;         // 1 = OPENed by origin streak, not connect
} circuit_breaker_t;

// ============================================================================
// global-AI-controller advisory per-EP instruction word.
//
// One packed _Atomic uint32_t per EP (proxy_epval_t.pd_ctrl_ep[]):
//   bits 31-24 = state (PD_CTRL_ST_*), bits 7-0 = weight [0,100],
//   bits 23-8 reserved (0). packed == 0 => NO instruction => every guard skips.
// State values MUST stay in lockstep with the frozen loxilb.aictrl.v1 EpState
// enum (pkg/aictrl): 1=ACTIVE, 2=DRAINING, 3=DISABLED, 0=none.
// ============================================================================
#ifndef PD_CTRL_ST_NONE
#define PD_CTRL_ST_NONE     0  /* no instruction (zero-init / cleared)          */
#define PD_CTRL_ST_ACTIVE   1  /* serve normally (weight may still scale)      */
#define PD_CTRL_ST_DRAINING 2  /* exclude from NEW-session assignment only     */
#define PD_CTRL_ST_DISABLED 3  /* fold into excluded_mask (all tiers)          */
/* Accessors for the packed word. */
#define PD_CTRL_STATE(p)  (((p) >> 24) & 0xff)
#define PD_CTRL_WEIGHT(p) ((p) & 0xff)
#endif

// ============================================================================
// Proxy Endpoint Statistics & Management
// ============================================================================
typedef struct proxy_epstat {
  uint64_t nrb;  // Number of bytes received
  uint64_t nrp;  // Number of packets received
  uint64_t ntb;  // Number of bytes transmitted
  uint64_t ntp;  // Number of packets transmitted
} proxy_epstat_t;

// Proxy endpoint entry - backend server address
typedef struct proxy_ent {
  uint32_t xip;
  uint16_t xport;
  uint8_t inv;
  uint8_t protocol;
  uint8_t weight;      // P3: Weight for WRR (1-100, 0=default to 1)
  uint8_t pad;         // Explicit alignment pad
  uint16_t nixl_port;  // NIXL side-channel port; 0=use xport
} proxy_ent_t;

/* epp_mode values (dp_proxy_tacts.epp_mode -> proxy_arg.epp_mode ->
 * proxy_epval_t.epp_mode): the rule's Endpoint Picker (EPP) and what a
 * request does when the EPP cannot answer. Mirrored by eppDpMode in
 * pkg/loxinet/rules.go. */
#define EPP_MODE_OFF        0
#define EPP_MODE_FAIL_OPEN  1
#define EPP_MODE_FAIL_CLOSE 2

/* kv_exact_mode value for the Tier-1.5 single-role decouple
 * seam. Mode 1 (zmq, P/D) semantics are untouched byte-for-byte; value 2 stays
 * reserved for NATS (RESEARCH Pitfall 6) — single-role deliberately takes 3.
 * Twin-defined idempotently in sockproxy_kv_exact.c for the TEST_KV_EXACT
 * single-TU unit build (the PD_CTRL_ST_* precedent). */
#define KV_EXACT_MODE_SINGLE_ROLE 3

/* P/D engine-dialect ops table — full definition in sockproxy_pd.h; the epval
 * only carries the resolved pointer. */
struct pd_dialect_ops;

// Proxy endpoint value - manages endpoint pool for a service
typedef struct proxy_epval {
  char host_url[256];
  uint32_t _id;
  int main_fd;
  int n_eps;
  int ep_sel;
  sp_mcp_selector_state mcp_selector;
  _Atomic uint64_t mcp_rr_ticket; /* Modern request-level RR, shared by H1/H2. */
  int select;
  proxy_ent_t eps[MAX_PROXY_EP];
  proxy_epstat_t ep_stats[MAX_PROXY_EP];
  
  // P1.2/P1.3: CHWBL support
  pthread_rwlock_t chwbl_state_lock; // Guards selector, endpoints, ring and config as one generation
  chwbl_ring_t *hash_ring;      // Consistent hash ring (NULL if not CHWBL mode)
  chwbl_config_t *chwbl_config; // CHWBL configuration & load tracking
  
  // P2: Draining support
  ep_drain_state_t drain_state[MAX_PROXY_EP]; // Draining state per endpoint
  drain_policy_t drain_policy;                // Draining policy for this service
  uint32_t drain_timeout_sec;                 // Timeout for timed draining (default: 60)
  
  // P2 Task 2.3: Circuit breaker support
  circuit_breaker_t circuit_breakers[MAX_PROXY_EP]; // Circuit breaker per endpoint
  _Atomic uint8_t cb_enabled;                       // 1 = enabled, 0 = disabled
  
  // P3: WRR support (Weighted Round-Robin)
  int wrr_current_weights[MAX_PROXY_EP];  // Current weight counters for smooth WRR
  int wrr_gcd;                             // GCD of all endpoint weights
  int wrr_max_weight;                      // Maximum weight value
  uint8_t wrr_initialized;                 // 1 = WRR state initialized, 0 = not
  uint8_t pad_wrr[3];                      // Padding for alignment
  
  // P6: Host + Path Prefix Routing - composite key storage
  char ephash_key[512];  // Composite key: "host|path" or "host" (backward compat)
  uint8_t path_match_mode;  /* 0=disabled, 1=prefix, 2=exact; retained per pool */
  
  // Custom header-based session stickiness configuration
  char session_header_name[128];  // e.g., "mcp-session-id", "x-session-token", "authorization"
  uint8_t session_header_enabled;  // 1=enabled, 0=disabled (use IP-based)
  uint8_t mcp_stateless; /* Explicit MCP 2026-07-28 validation and per-request selection. */

  // SSE (Server-Sent Events) streaming configuration per service rule
  uint8_t  sse_mode;                // 1=SSE mode enabled, 0=disabled
  uint32_t max_stream_duration_sec; // Absolute wall-clock cap for streams (0=use hard cap)
  uint32_t backend_keepalive_sec;   // Backend SO_KEEPALIVE+TCP_KEEPIDLE interval (0=disabled)
  uint32_t inactive_timeout_sec;    // Per-rule idle timeout in seconds (0=disabled); suppressed when sse_active=1

  // P/D Disaggregation configuration
  uint8_t  pd_disagg_enabled;       // 1=P/D mode enabled for this service
  uint8_t  ai_gw_mode;             // 1=AI Gateway mode (auto-derived)
  uint8_t  hold_mode;              // enum sp_hold_mode: hold a client that half-closed after its request
  uint8_t  no_ep_status;           // SP_NO_EP_STATUS_*: the answer while the pool has no endpoints (sockproxy_no_ep.h)
  uint8_t  forwarded_for;          // 1 = X-Forwarded-For/-Proto/-Host are the gateway's on every request (sockproxy_fwd_for.h)
  uint8_t  ppv2;                   // PROXY protocol v2 header on this rule's backend connections; set when the pool is created
  uint8_t  ai_objective_strict;    // 1 = a request naming an objective it may not use is refused 403
  uint8_t  apikey_auth;            // 0=unset, 1=required, 2=declared disabled, 3=jwt, 4=apikey-or-jwt (per-service policy, NOT derived)
  char     jwt_auth_profile[64];   // JWT auth profile for the Bearer arm (empty unless apikey_auth 3/4)
  uint32_t ai_default_tokens;      // completion tokens reserved for a request without max_tokens (0 = off)
  /* P/D orchestration engine flavor. Stamped at proxy_add FROM the rule's
   * kv_engine_type (0=vllm ⇒ PD_ENGINE_VLLM, 1=sglang ⇒ PD_ENGINE_SGLANG,
   * 2=trtllm ⇒ PD_ENGINE_TRTLLM) so the orchestration branch never reads a
   * KV-named field. vLLM keeps the sequential prefill→decode state machine
   * (TRT-LLM rides it with its own body dialect); SGLang selects the
   * concurrent dual-dispatch machine (bootstrap triple injection, prefill
   * drain leg). */
  uint8_t  pd_engine;
  /* SGLang bootstrap port on every prefill EP; the decode engine rendezvouses
   * with prefill on it. 0 is defaulted to PD_SG_BOOTSTRAP_PORT_DFL at
   * proxy_add, so readers can trust it non-zero when pd_engine==SGLANG. */
  uint16_t pd_bootstrap_port;
  /* Dialect ops table (sockproxy_pd.h), resolved from pd_engine at the same
   * proxy_add sites that stamp it — never NULL once the rule is live, so the
   * request path calls through it without re-deriving the engine. */
  const struct pd_dialect_ops *pd_ops;
  uint8_t  ep_role[MAX_PROXY_EP];  // Per-endpoint role: 0=normal, 1=prefill, 2=decode
  int      n_prefill_eps;          // Count of prefill endpoints
  int      n_decode_eps;           // Count of decode endpoints
  // P/D timeout configuration
  uint32_t pd_prefill_timeout_sec;  /* Prefill response timeout, stamped from the rule at
                                       proxy_add (0 = process default: 30s or
                                       LLB_PD_PREFILL_TIMEOUT_SEC) */
  uint32_t pd_decode_timeout_sec;   /* decode stream timeout (0 = use 120s default) */
  uint32_t pd_idle_cap_sec;         /* generic ESTABLISHED-idle P/D reaper cap
                                       (0 = default max(prefill,decode)+slack) */
  uint32_t pd_decode_idle_cap_sec;  /* backend-idle window before a decode-streaming SSE
                                       conn is gracefully completed with a synthesized [DONE]
                                       (0 = PROXY_PD_DECODE_IDLE_CAP_SEC default ~25s) */

  // P/D Cache-Aware Routing configuration (US-PD801)
  uint16_t pd_kv_params_max;             // Runtime KV params buffer limit (0 = use PD_KV_PARAMS_MAX_LEN)
  uint8_t  pd_cache_aware_mode;        // 0=disabled, 1=enabled (requires pd_disagg_enabled)
  uint8_t  pd_cache_threshold;         // 0-100, default 20
  uint8_t  pd_balance_abs_threshold;   // default 3
  _Atomic uint32_t pd_tier2_rr;       // RR tie-breaker for Tier 2 min-load
  _Atomic uint32_t pd_decode_rr;      // RR tie-breaker for decode EP tie-breaking (P2 fix: TB3/TB4)
  // Decode KV-pressure fill state, for the one-shot [PD_DEC] transition log
  // only (never read by a selection): 0 = the last scored selection had a
  // fresh reading on every candidate (or LLB_PD_DECODE_KV_WEIGHT is 0 / no
  // selection scored yet), 1 = a neutral fill was in effect. Zero-filled at
  // allocation; written only by pd_select_decode's score path.
  _Atomic uint8_t  pd_kv_fill_state;
  uint32_t pd_session_ttl_sec;         // P/D sliding idle TTL in seconds; 0=default 300s
  ep_load_tracker_t pd_ep_loads[MAX_PROXY_EP]; // independent of chwbl_config_t

  /* global-controller advisory influence. Packed per-EP atomic:
   * state bits 31-24 (PD_CTRL_ST_*), weight bits 7-0 [0,100]. Zero-init (this
   * struct is calloc'd at proxy_add — sockproxy_http.c:1891/:2270) == mode 0 ==
   * controller absent == BYTE-IDENTICAL Phase-95 selection (G3). Written ONLY by
   * llb_ai_ctrl_update_ep / llb_ai_ctrl_set_mode (the Go applier's CGO bridge,
   * sockproxy_metrics.c); read lock-free via atomic_load in pd_select_prefill.
   * _Atomic from the first commit (TD-1/TD-2 plain-int race debt must not grow).
   * No pointer swaps, nothing to free — the Phase-89/90/93 UAF class is
   * structurally excluded. KNOWN LIMIT: MAX_PROXY_EP == 32 caps the addressable
   * EP set (per REQUIREMENTS Out of Scope — flagged, NOT fixed this phase). */
  _Atomic uint32_t pd_ctrl_ep[MAX_PROXY_EP];
  _Atomic uint8_t  pd_ctrl_mode;      /* 0 = absent/autonomous (skip ALL controller work) */

  /* bounded backpressured admission. One parked-request FIFO per
   * prefill EP; pd_parked_lock guards ALL per-EP FIFOs (coarse but the enqueue
   * path is off the hot dispatch path — it only runs when every prefill EP is
   * already at the in-flight cap). Initialized alongside pd_session_lock /
   * pd_trie_lock at proxy_add (sockproxy_http.c). When LLB_PD_QUEUE_DEPTH_PER_EP
   * is 0/unset nothing here is ever touched (default-off byte-identical). */
  pd_parked_fifo_t      pd_parked[MAX_PROXY_EP];
  pthread_mutex_t       pd_parked_lock;

  /* per-service radix trie for Tier 1 cache affinity */
  pd_trie_t           *pd_trie;          /* NULL when pd_cache_aware_mode=0 */
  pthread_rwlock_t     pd_trie_lock;     /* Lock order: pd_session_lock BEFORE pd_trie_lock */

  /* Non-P/D prefix routing (sockproxy_radix_route.h): trie, its leaf lock
   * and counters. NULL when radix is off for the pool; freed with the pool
   * (proxy_pool_finalize). */
  struct radix_pool   *radix;

  // P/D Session stickiness table (Tier 0 cache-aware routing)
  pd_session_mapping_t *pd_session_map;    // P/D session table (NULL initially)
  pthread_rwlock_t      pd_session_lock;   // separate from conv_lock

  // KV-Cache Exact Routing (Tier 1.5)
  uint8_t  kv_exact_mode;        // 0=off, 1=zmq(P/D), 2=nats(reserved), 3=zmq single-role 
  uint8_t  kv_hash_algo;         // 0=sha256_cbor, 1=xxhash_cbor
  uint16_t kv_zmq_port;          // ZMQ PUB port per EP (default 5557)
  uint32_t kv_block_size;        // Token block size for hashing (default 16)
  uint32_t kv_warmup_sec;        // Seconds to skip Tier 1.5 after subscriber start
  /* A1 finding (verified 2026-07-12): kv_warmup_start has NO
   * production writer — only test_kv_exact.c stamps it (the CGO bridge and Go
   * subscriber never do; dpebpf_linux.go fills kv_warmup_sec only). GUARD_B
   * (sockproxy_kv_exact.c) therefore never fires in production: kvWarmupSec is
   * equally INERT on BOTH the P/D (mode 1) and single-role (mode 3) paths.
 * Deliberately NOT stamped in — stamping now would change shipped
 * vLLM P/D behavior (byte-identical discipline). */
  time_t   kv_warmup_start;      // Timestamp when ZMQ subscriber connected (runtime; never set in production — see A1 note)
  // (SGL-03): per-rule KV engine + SGLang DP rank count.
  // Copied field-for-field at proxy_add_entry alongside the five kv_* fields above.
  uint8_t  kv_engine_type;       // 0=vllm (default), 1=sglang, 2=trtllm
  uint8_t  kv_dp_rank_count;     // SGLang DP ranks (1..8; 0 defaulted to 1 at the CGO fill)
  /* (SGL-04, RESEARCH Pitfall 2): the calling rule's identity for the
   * Tier-1.5 Go selector. Threaded through llb_ai_kv_best_worker so the Go side
   * scores ONLY this rule's inventories — without it two same-model VIPs can
   * cross-match content and return an epIdx valid in the WRONG rule's EP space
   * (the cross-VIP contamination seam). Stamped at proxy_add_entry from
   * arg->_id, which already carries the rule number end-to-end (Open Q1
   * resolved: Go r.ruleNum -> dp_proxy_tacts.ca.cidx -> llb_conv_nat2proxy
   * pval->_id -> here); no new dp-cfg twin is needed. LB rule markers allocate
   * from 1 (rules.go NewMarker(1, ...)), so 0 unambiguously means "no
   * identity" and the Go side keeps today's all-services loop — the seam is
 * independently default-off (kv_weight twin-lockstep precedent). */
  uint32_t kv_svc_id;            // calling rule identity for the Go selector (0 = no identity)

  /* Endpoint Picker (EPP) of the pool's rule. epp_mode is EPP_MODE_*;
   * epp_timeout_ms is the request-phase decision deadline (resolved by the
   * Go control plane, nonzero whenever epp_mode != OFF); epp_svc_id is the
   * rule identity the Go ext_proc client resolves the EPP address and TLS
   * settings by — stamped from arg->_id at proxy_add_entry exactly as
   * kv_svc_id (0 = no identity). Nobody reads these until the EPP stage
   * lands in proxy_setup_ep__ (Phase 1 M4). */
  uint8_t  epp_mode;
  uint32_t epp_timeout_ms;
  uint32_t epp_svc_id;

  /* Binding-dataplane contract word:
   *   [ binding_gen:32 | flags:16 | api_mode:8 | eligible:8 ]
   * Written ONLY by proxy_update_kv_exact_contract (single-writer; the Go
   * control plane's fence-first transactions), read once per request with
   * acquire semantics in pd_kv_exact_select before tokenize. Zero means "no
   * contract installed" — the legacy passthrough (binding_gen 0 is reserved,
   * so an installed word is never zero even while fenced). Deliberately NOT
   * copied at proxy_add_entry: an entry rebuild starts legacy/ineligible and
   * the control plane re-installs after ACK; the Go-side per-svc_id deny set
   * fences the strict rule across that window (plan-fix I-14 backstop). */
  _Atomic uint64_t kv_exact_contract;

  /* sockmap acceleration mode of the rule that owns this pool
   * (dp_proxy_tacts.sockmap_en: 0=off, 1=both, 2=request-only, 3=response-only).
   * setup_proxy_path pairs a connection by the mode of the pool it was routed
   * to. proxy_val_t.sockmap_en is per VIP:port and outlives its rules (the
   * entry is kept after the last rule is deleted), so it cannot tell a
   * re-created rule, or one of several host-based rules, apart. */
  uint8_t sockmap_en;

  /* Capacity admission state of this pool: the executing service and
   * endpoint/role units and the ceilings they are held under. Zero from the
   * calloc at proxy_add is a valid `off` state; fc_state_init applies the
   * configuration beside pd_parked_lock. */
  fc_state_t fc;

  UT_hash_handle hh;
} proxy_epval_t;

struct proxy_retired_ctx {
  void *ctx;
  struct proxy_retired_ctx *next;
};

// Proxy value - contains per-proxy state
typedef struct proxy_val {
  int proxy_mode;
  int main_fd;                       /* the listening socket; -1: closed, no rule */
  int have_ssl;
  int have_epssl;
  int sched_free;
  /* Replaced in place when a rule takes over an entry without rules, or when a
   * file the client certificate policy reads changes. Read it once per use;
   * a context taken out of service is given up after a grace period
   * (sockproxy_qsbr.h), so a reader that loaded it just before the swap
   * still holds a live one. */
  void *ssl_ctx;
  struct fetls_installed fe_tls;     /* what ssl_ctx verifies clients with */
  uint32_t fe_tls_gen;               /* +1 on every replacement */
  /* Replaced in place when the rule's backend TLS policy changes. Read it
   * once per use with proxy_ent_epctx(); a context taken out of service
   * stays allocated on ssl_epctx_retired until the listener goes, so a
   * reader that loaded it just before the swap still holds a live one. */
  void *ssl_epctx;
  struct proxy_retired_ctx *ssl_epctx_retired;
  struct betls_installed be_tls;     /* what ssl_epctx was built from */
  uint32_t be_tls_gen;               /* +1 on every replacement */
  uint64_t be_tls_replaced_ms;       /* proxy_mono_ms() of the last one; 0: never */
  uint32_t nfds;
  /* The listener's pools. The table is read and written only under the
   * proxy lock; notify workers read the published index instead
   * (sockproxy_pool.h), which is rebuilt after every change to the table. */
  struct proxy_epval *ephash;
  sp_pool_index_t *_Atomic pools;
  /* Out of the table but still in the published index, whose rebuild
   * failed: let go of by the next index published. Under the lock. */
  struct proxy_epval *pools_waiting;
  /* When the table lost its last pool (monotonic ms); 0 while it has one.
   * Written by sp_pool_link and sp_pool_unlink, read by the 1 Hz pass; both
   * under the lock (sockproxy_held_conn.h). */
  uint64_t pools_empty_since_ms;
  struct proxy_fd_ent *fdlist;
  conversation_mapping_t *conv_map;  // Conversation tracking (P0.3)
  pthread_rwlock_t conv_lock;        // Lock for conv_map (P0.3)
  
  // Backend protocol capability (prevents client/backend protocol mismatch)
  // 0 = HTTP/1.1 only (default, safest)
  // 1 = HTTP/2 only
  // 2 = Both HTTP/1.1 and HTTP/2 (backend auto-negotiates)
  uint8_t backend_protocol_cap;
  uint8_t frontend_protocol_cap; /* MCP bridge decouples frontend ALPN from backend protocol. */
  // sockmap acceleration mode (dp_proxy_tacts.sockmap_en):
  // 0=off, 1=both, 2=request-only, 3=response-only
  uint8_t sockmap_en;
} proxy_val_t;

// Proxy map entry - combines key and value
typedef struct proxy_map_ent {
  struct proxy_ent key;
  struct proxy_val val;
  struct proxy_map_ent *next;
  
  // Deep Inspection: Catalog ID for this service (0=disabled, 1-255=catalog ID)
  uint16_t catalog_id;
  
  // Memory management: Track heap-allocated proxy_arg for cleanup
  // - mTLS mode: OpenSSL auto-frees via callback (this is backup)
  // - Non-mTLS HTTPS: Manual free needed to prevent leak
  // - NULL if stack-allocated (old code paths)
  struct proxy_arg *arg_ptr;

  /* Per-listener client-connection ceiling of the rule (connectionLimit).
   * A fullproxy rule never enters nat_map, so the datapath's conn_limit gate
   * (nat_ep_map.conc_conns, kept by NAT conntrack) can never see it. The
   * sockproxy is the one place that knows how many client connections a
   * listener holds, so it is the gate: fe_conns is the live gauge (one unit
   * per accepted client leg, taken in handle_new_connection and released
   * exactly once in proxy_release_fd_ctx(reset=1); taken with or without a
   * ceiling because it is also the rule's activeConnections), fe_conn_limit
   * the ceiling copied from the rule (0 = unlimited: nothing is ever
   * refused), fe_conn_refused the running count of
   * connections reset at accept because the ceiling was reached. They live
   * on the listener node rather than on the pool value, so a rule refresh
   * neither resets the gauge nor loses the units live connections hold. */
  _Atomic uint32_t fe_conn_limit;
  _Atomic uint32_t fe_conns;
  _Atomic uint64_t fe_conn_refused;

  // L7 content-routing policy discriminator (CONTEXT).
  // These live on the per-service proxy_map_ent (the heap struct), NEVER on
  // proxy_arg (the 4096-byte eBPF map value — its _Static_assert stays untouched,
  // ). DECLARED here by Plan (the first reader: l7_route_dispatch reads
  // has_l7_policy and, when set, runs the L7 engine over l7_routes); POPULATED by
  // Plan an earlier cycle's proxy_attach_l7_policy (deep-copies the position-sorted route
  // array, regcomp's each REGEX once, sets has_l7_policy=1).
  //
  // When has_l7_policy == 0 (the default for every AI/model service) the L7
  // dispatch is a pure no-op and the AI path runs byte-for-byte unchanged
  // (Pitfall 5). l7_routes is an opaque pointer here (void *) to keep
  // sockproxy.h free of the l7policy IR dependency; sockproxy_l7policy.c casts it
  // to (const l7_route_t *) before calling l7_policy_evaluate.
  uint8_t has_l7_policy;            // 1 => an L7_POLICY is attached ( discriminator)
  sp_mcp_selector_state mcp_l7_selector[256];
  _Atomic uint64_t mcp_l7_rr_ticket[256]; /* Bounded persistent route cursors. */
  void   *l7_routes;                // ordered l7_route_t[] (opaque here; cast in the engine)
  int     n_l7_routes;              // number of routes in l7_routes

  // The ranges this listener's own upstreams occupy, and so the only peers
  // whose forwarding chain says anything we did not already know. They live
  // per listener, beside the policy that already decides header rewriting,
  // because one node can be the edge on one listener and sit behind another
  // load balancer on the next: a single node-wide setting would extend the
  // same trust to a listener facing an untrusted network. Stored BY VALUE and
  // bounded, so there is no allocation and nothing to free; they are attached
  // by proxy_attach_l7_trusted_ranges and dropped when the policy is detached.
  //
  // Empty is the default and means the listener trusts nothing: an inbound
  // chain is replaced rather than extended and the socket peer is the origin,
  // which is byte-for-byte the behaviour of a listener at the edge.
  uint8_t            l7_n_trusted_ranges;
  l7_trusted_range_t l7_trusted_ranges[L7_MAX_TRUSTED_RANGES];

  // L7 (Tier-1) byte shaper. Config + runtime bucket live HERE on the heap
  // proxy_map_ent (per-service state), never on proxy_arg (the 4096-byte eBPF
  // map value). qos_cfg.cir_Bps == 0 means the shaper is off and the relay
  // path is byte-for-byte today's behaviour. Meters PLAINTEXT payload bytes;
  // the Tier-0 eBPF policer meters L3 wire bytes — different units, never
  // comparable. qos_up shapes client->backend reads (qos_cfg.dir bit 0);
  // qos_down shapes backend->client reads (bit 1). The buckets are
  // independent: each direction gets its own CIR, they never share tokens.
  struct proxy_qos_cfg    qos_cfg;
  struct proxy_qos_bucket qos_up;
  struct proxy_qos_bucket qos_down;
} proxy_map_ent_t;

/* Whether a policy is attached, read outside the proxy lock (a gate): the
 * policy unit reads it again, with the routes, under the read lock. The two
 * writers (attach, clear) store it atomically under the write lock. */
static inline uint8_t
l7_policy_on(const proxy_map_ent_t *ent)
{
  return __atomic_load_n(&ent->has_l7_policy, __ATOMIC_RELAXED);
}

// ============================================================================
// SNI-Based Multi-Certificate Support (GLOBAL CERTIFICATE STORE)
// ============================================================================
/**
 * Global SSL certificate entry - independent of loadbalancer rules
 * Multiple loadbalancer rules can share the same certificate by hostname
 * 
 * Design:
 *   - One global hash map: hostname → SSL_CTX
 *   - Loadbalancer rules reference certificates by hostname (not by IP:Port)
 *   - During TLS handshake, SNI callback looks up certificate by requested hostname
 *   - Multiple proxies can share the same certificate (e.g., api.example.com)
 */
// max length of an opaque certId management token.
// proxy_arg references heavy backend TLS material by this short id instead of
// inline path strings (768 bytes reclaimed). 64 fits the token
// format (alphanumeric handle) with NUL terminator headroom. Defined here (ahead
// of ssl_cert_entry, cert_id_entry and proxy_arg, which embed certId[CERTID_MAX]).
#define CERTID_MAX 64
typedef struct ssl_cert_entry {
  char hostname[256];          // Hostname (e.g., "api.example.com")
  char cert_path[256];         // Certificate path (e.g., "/opt/loxilb/cert/hostname" or custom path)
  char owner[CERTID_MAX];      // The certId that holds this name; "" when the SNI API registered it
  uint8_t wild_labels;         // A "*." name: 1 stands for one label or more (a name given with a certId), 0 for exactly one
  void *ssl_ctx;              // SSL context for this hostname (SSL_CTX*); the names of one certId share one, each with a reference of its own
  int ref_count;              // Reference count (how many proxies use this cert)
  time_t loaded_ts;           // When certificate was loaded
  UT_hash_handle hh;          // uthash handle for global hash table
} ssl_cert_entry_t;

// the certId registry is the canonical management
// handle for TLS material, LAYERED OVER the hostname-keyed SNI store above. The
// SNI callback still SELECTS by hostname at handshake (selection path unchanged,
// ); certId is purely the upload/rotate/delete handle. On register, the
// material is persisted to a managed dir (/etc/loxilb/certs/<certId>/). The
// names it serves are the ones given with it, or, when none are given, the
// leaf's SAN-DNS names (CN when it has none). Every name is an entry of the
// SNI store that this certId owns: a name another certId or the SNI API holds
// is not taken over. The certId is also referenced by
// proxy_arg.backend_*_cert_id for backend re-encryption material.
#define CERTID_MAX_HOSTNAMES 100
typedef struct cert_id_entry {
  char certId[CERTID_MAX];                          // opaque management handle (hash key)
  char dir_path[256];                               // managed dir, e.g. /etc/loxilb/certs/<certId>
  char (*hostnames)[256];                           // the names it holds in the SNI store, as their keys (n_hostnames of them)
  int  n_hostnames;                                 // count of those names (at most CERTID_MAX_HOSTNAMES)
  int  names_given;                                 // 1: the names came with a request; 0: read from the leaf's SAN/CN
  time_t loaded_ts;                                 // last (re)load timestamp
  UT_hash_handle hh;                                // uthash handle for the certId map
} cert_id_entry_t;

typedef enum {
  PROXY_SOCK_LISTEN = 1,
  PROXY_SOCK_ACTIVE,
} proxy_socktype_t;

struct proxy_cache {
  void *cache;
  size_t off;          // CRITICAL: Must be size_t to handle large file transfers (was uint16_t, causing overflow at 64KB!)
  size_t len;
  struct proxy_cache *next;
  uint8_t data[0];
};
typedef struct proxy_cache proxy_cache_t;

// P/D disaggregation orchestration phases
typedef enum {
  PD_PHASE_NONE             = 0,  // Not a P/D request (zero-overhead path)
  PD_PHASE_PREFILL_SENDING  = 1,  // Prefill request being sent to prefill EP
  PD_PHASE_PREFILL_WAITING  = 2,  // Waiting for prefill response
  PD_PHASE_PREFILL_DONE     = 3,  // Prefill response received, ready for decode
  PD_PHASE_DECODE_SENDING   = 4,  // Decode request being sent to decode EP
  PD_PHASE_DECODE_STREAMING = 5,  // Decode response streaming to client
  PD_PHASE_COMPLETE         = 6,  // P/D flow completed
  PD_PHASE_ERROR            = 7,  // P/D flow error
  PD_PHASE_PARKED           = 8   // client parked (all prefill EPs capped),
                                  // EPOLLIN-suspended on a per-EP FIFO, awaiting a freed
                                  // slot (dequeue+resume is not wired yet). NOT connected.
} pd_phase_t;

/* Plain copy of the sockmap key a backend pfe installed into peer_map, kept so
 * teardown can delete exactly the entries it owns without re-deriving the
 * tuple from a possibly already-closed fd. */
typedef struct proxy_skmap_key_snapshot {
  uint32_t dip;
  uint32_t sip;
  uint32_t dport;
  uint32_t sport;
} proxy_skmap_key_snapshot_t;

struct proxy_fd_ent {
  pthread_rwlock_t lock;
  /* D2 root fix (pfe pool + generation). The pfe STRUCT (this shell) is never
   * free()d to the heap once allocated — it is recycled through a grow-only
   * freelist (pfe_alloc/pfe_recycle), so its address is permanently valid and a
   * stale notify dispatch that derefs a recycled pfe is memory-safe. `gen` is
   * bumped on every recycle; proxy_notifier drops any event whose captured gen
   * no longer matches, eliminating the use-after-free class. Only the large
   * embedded buffers (rcvbuf below, pd_* bufs, ssl, pii) are malloc/free'd per
   * connection so steady-state residency tracks live connections, not high-water
   * (B-split: the 1MB rcvbuf is NOT pooled). _Atomic so the recycle-side bump and
   * the dispatch-side read race safely without taking a lock on the read path. */
  _Atomic uint64_t gen;
  /* D2 root fix: freelist link for the pfe pool (sockproxy_conn.c). Dedicated
   * field — NOT the `next` used for ent->val.fdlist linkage — so the pool and the
   * fd-list can never alias, even on early error-teardown paths. Valid only while
   * the shell sits on the freelist. */
  struct proxy_fd_ent *pool_next;
  int used;
  int fd;
  int rfd[MAX_PROXY_EP];
  struct proxy_fd_ent *rfd_ent[MAX_PROXY_EP];
  int n_rfd;
  int mode;
  int ep_num;
  /* Set on every HTTP/2 leg (client-facing session and backend session alike):
   * bounded-load units are held by its stream mappings, so the connection
   * itself owns none and the teardown release must skip it. See
   * conn_holds_load_unit() in sockproxy_h2_load.h. Cleared with the shell. */
  int load_units_per_stream;
  int lsel;
  int protocol;
  int seltype;
  int odir;
  int ssl_err;
  int ktls_enabled;  // kTLS offload active on this socket
  /* 1 while this client leg holds one unit of its listener's fe_conns
   * gauge (connectionLimit); cleared by the release so it runs once. */
  uint8_t fe_counted;
  int protocol_version;  // 1 = HTTP/1.1, 2 = HTTP/2
  uint32_t _id;
  proxy_socktype_t stype;
  pthread_rwlock_t cache_lock;
  proxy_cache_t *cache_head;
  uint32_t cache_count;          // Number of cache entries
  size_t cache_total_size;       // Total size of cached data
  int cache_backpressure;        // 1 if reading is paused due to high cache
  int read_paused;               // 1 if EPOLLIN is disabled due to backpressure
  // 1 if the Tier-1 shaper parked this fd (empty bucket). Distinct from
  // cache_backpressure on purpose: the backpressure clear/resume paths must
  // never disengage a QoS park — only the shaper's refill wake clears this.
  int qos_parked;
  // 1 between a QoS resume and the next successful read; lets the first
  // post-park read be accounted as delayed bytes.
  int qos_was_parked;
  // Wall-clock stamp of the last 1Hz health pass that observed this
  // connection QoS-parked (0 = not parked at the last pass). The pass uses
  // it to slide start-anchored duration caps forward by the exact paused
  // span, so shaper-paused time never counts as idle/stream time.
  time_t qos_park_seen_ts;
  // Monotonic ns stamp taken when the shaper parked this fd (0 = not parked).
  // Consumed at resume to accumulate the bucket's park_ns_total observability
  // counter; distinct from qos_park_seen_ts, which is the 1Hz health pass's
  // second-resolution anchor and must stay on its own clock.
  uint64_t qos_park_ns;
  int cache_draining;            // 1 if cache is currently being drained (prevents bypass)
  uint64_t chunk_seq;            // Chunk sequence number for ordering verification

  // Connection-level state for chunked encoding and graceful shutdown
  int is_chunked_response;       // 1 if Transfer-Encoding: chunked detected (persists for connection)
  int peer_eof;                  // 1 if peer closed, waiting for our cache to drain
  time_t eof_timestamp;          // When peer EOF detected (for timeout enforcement)

  /* Deferred teardown. A connection whose EOF must NOT tear the pair down at
   * once records when it was deferred (CLOCK_MONOTONIC milliseconds, 0 = not
   * deferred); the health thread's fast tick finishes it. Set and cleared only
   * through proxy_defer_close_mark/_clear, which keep the pending count that lets
   * that tick skip the connection walk while nothing is deferred. Two cases set
   * this, both in proxy_sock_read_err:
   *   - a CLIENT that half-closed after a complete request: it is owed the
   *     response, so the pair lives until the backend is done;
   *   - a BACKEND whose response direction is accelerated: bytes the kernel
   *     already took for redirect are not visible to any userspace queue, so
   *     closing on its EOF discards whatever has not reached the client yet. */
  uint64_t defer_close_ms;
  uint8_t client_half_closed;    // 1 if this client sent FIN and is awaiting its response
  /* 1 while this CLIENT has a request with the backend whose response has not
   * been framed yet. Set where the request is handed over, cleared by the
   * response leg's single completion consumer (handle_resp_message_complete).
   * It is what separates a client that half-closed mid-request, which is owed an
   * answer, from one that simply closed after getting its last one — at EOF the
   * two are otherwise identical, since shutdown(SHUT_WR) and close() both arrive
   * as recv()==0. */
  uint8_t resp_outstanding;
  /* A backend connect left in flight (sockproxy_connect.h). On the BACKEND
   * leg connect_pending is set from the connect() until the writable event
   * completes the leg; the PROXY protocol header that has to open the
   * stream waits in connect_pp2 until then, and connect_start_ms with
   * connect_deadline_ms bound the wait for the health thread's backstop.
   * On the CLIENT, connect_wait is set while its reads are paused for the
   * leg, connect_async_ok while its caller can hold the request. */
  uint8_t connect_pending;
  uint8_t connect_wait;
  /* Backend entry: an application byte was read from this leg. A TLS leg that
   * fails before the first one never answered the request it was made for. */
  uint8_t leg_rx_seen;
  uint8_t connect_async_ok;
  uint8_t connect_pp2_len;
  uint8_t connect_pp2[28];
  uint32_t connect_deadline_ms;
  uint64_t connect_start_ms;

  /* A frontend TLS handshake still in progress (sockproxy_tls_hs_q.h). The
   * listener shard accepts and publishes the client leg with tls_hs set; its
   * owner worker drives SSL_accept from the leg's events and clears tls_hs
   * when the handshake completes. Whoever ends the handshake first takes
   * tls_hs_tok (the connection's generation + 1) and is the only one that
   * counts the end: the worker completing it or seeing the client go, the
   * health pass cutting it at its deadline, the listener shard evicting it
   * at the bound. While it waits the leg sits on the pending queue through
   * tls_hs_link and has no receive buffer. tls_hs_peer is the client as
   * accepted, "ip:port", for the log. */
  _Atomic uint8_t tls_hs;
  _Atomic uint64_t tls_hs_tok;
  sp_tls_hs_link_t tls_hs_link;
  uint64_t tls_hs_accept_ms;
  char tls_hs_peer[56];

  /* Response framing on the CLIENT entry.
   *
   * resp_outstanding above is set where the request is handed over and cleared
   * only by handle_resp_message_complete, which pd_resp_parser_init installs and
   * which runs only under pd_framing_v2 — off by default. So on an ordinary
   * connection nothing ever clears it and it cannot say whether an answer is
   * still owed. These fields replace it with a pair of counters that a framer on
   * THIS entry maintains: owed == cresp_forwarded > cresp_completed.
   *
   * The framer lives here, on the client, rather than on the backend where
   * pd_framing_v2 puts it, and that is the whole reason it is affordable: the
   * relay already holds this entry's lock when it scans response bytes
   * (the SSE detector does its writes under it), so feeding a parser that keeps
   * its state here takes no second lock and opens no lock-order cycle. A parser
   * on the backend entry would need one, which is why that feed is a trylock
   * that drops feeds under contention.
   *
   * Zero-init (pfe_alloc memsets recycled shells) == no framing seen yet. */
  /* The request side of the same count. There is no per-request hook to borrow:
   * the routing parser runs only while there is no backend leg yet, or on the
   * AI-gateway gate re-arm (the PARSING PHASE gate in handle_client_data), so on
   * an ordinary keep-alive connection requests 2..N are relayed without ever
   * reaching llhttp. That is also why resp_outstanding is set once per
   * connection rather than once per request. This framer sees every request
   * because it is fed from the read itself, beside the routing parser rather
   * than through it. */
  llhttp_t creq_parser;            // HTTP_REQUEST; settings are one shared static
  uint8_t  creq_parser_inited;
  creq_block_t cresp_blk;            // the same for a backend read and its response, kept by the response framer
  creq_block_t creq_blk;             // where the last client read stands in its request (sockproxy_creq_block.h)
  uint8_t  creq_not_http;             // the stream was relayed as not HTTP from its first byte (creq_framing_verdict)
  /* A connection whose pool is gone (sockproxy_held_conn.h). Set on the
   * client's worker: creq_fwd_at_read before each read is framed, the rest
   * when a read is not relayed (held_end under this entry's lock). Read by
   * the relay's writes under that lock and by the 1 Hz pass. */
  uint32_t creq_fwd_at_read;         // requests framed before the read being framed
  int64_t creq_held_since;          // a completed request waits behind a head since (0: none)
  uint32_t held_end_upto;            // answers to deliver before the connection ends
  _Atomic uint8_t held_end;          // the connection ends once they are out
  _Atomic uint8_t h1_upgrade_asked;  // an upgrade request was framed: never ended as idle
  _Atomic uint8_t creq_framing_lost; // the framer gave up on a read since the last request it framed

  llhttp_t cresp_parser;           // HTTP_RESPONSE; settings are one shared static
  uint8_t  cresp_parser_inited;
  sp_sse_observer_t cresp_sse;
  uint8_t cresp_payload_observed;
  /* A P/D decode stream's finish evidence (sockproxy_pd_terminal.h). The 8 KiB
   * parse state is allocated on the stream's first body bytes, so no other
   * connection carries it, and freed when the shell is recycled. Written by
   * the response framer under this entry's lock; pd_client_finished is its
   * verdict, the one byte the health thread's sweep and the decode leg's EOF
   * read without that lock. */
  struct sp_pd_finish *pd_client_finish;
  _Atomic uint8_t pd_client_finished;
  /* Set by the response framer under this entry's lock, consumed by the backend
   * leg's EOF without it, so it is atomic and the consumer takes it with an
   * exchange: whoever clears it is the one that counts the completion. A
   * connection with one backend leg would not need that, since feed and EOF are
   * then the same fd on the same worker, but a P/D client has a prefill leg and
   * a decode leg on different fds, and this codebase shards those to different
   * notify workers. */
  _Atomic uint8_t cresp_unframed;  // this response is delimited by the backend's EOF
  /* Set when that EOF came and ended the answer: the client's connection is
   * then the only thing left to say so, by closing. */
  _Atomic uint8_t cresp_eof_ended;
  /* The two counters have one writer each — requests are framed on the client's
   * worker, responses on the backend's — so a relaxed atomic is enough for each
   * and no lock is needed to keep them whole.
   *
   * The HEAD queue is the one piece both workers write, and it is packed into a
   * single word so they can do it with a compare-exchange instead. Taking this
   * entry's lock on the client side would have worked, but that lock is held by
   * the relay from the moment it starts a response until after it has sent it,
   * so a read path that had no lock at all would have begun serialising against
   * every send. */
  _Atomic uint32_t cresp_forwarded;  // requests framed on this connection
  _Atomic uint32_t cresp_completed;  // responses framed to completion
  /* llhttp in response mode cannot know the request method, so a HEAD response
   * would be read as having the body its Content-Length promises. One bit per
   * outstanding request, oldest in bit 0; pipelining (E-5) is why it is a queue.
   * Low byte is the bits, high byte how many are live. */
  _Atomic uint16_t cresp_head;

  /* Half-close observation on the CLIENT entry (sockproxy_hc.c). Nothing
   * decides anything from these, with one exception: hc_accel is also the
   * history the half-close hold is gated on (sockproxy_hold.c). It is set
   * only where a verdict entry is added and never cleared, which is what a
   * gate needs. The rest feed metrics only.
   *
   * Written on the client's worker: the request-side stamps, the FIN stamp,
   * the User-Agent capture and the park kind. Written under this entry's lock:
   * the response-progress fields, which the relay and the cache drain update
   * while they hold it for the write. Atomic where a second worker writes:
   * the accel bits (a pairing can complete on the backend's worker), the
   * handoff stamp (the backend-side cache drain sends the request), and the
   * end of an answer (a backend's close ends it without the lock). */
  _Atomic uint8_t hc_accel;          // HC_ACCEL_* — the kernel was given a direction; never cleared
  uint8_t  hc_park;                  // enum hc_entry of the park that set PD_PHASE_PARKED
  uint8_t  hc_stream;                // enum hc_stream of the latest request
  uint8_t  hc_ua;                    // enum hc_ua of the latest request
  int8_t   hc_ua_name;               // hc_ua_name_step state for the header name being read
  uint8_t  hc_ua_capture;            // the header value being read is the User-Agent
  uint8_t  hc_ua_seen;               // this request carried a User-Agent
  uint8_t  hc_ua_len;
  char     hc_ua_buf[32];            // enough of the value to classify it
  uint8_t  hc_counted;               // HC_COUNTED_* — each family counts a connection once
  uint64_t hc_req_done_ns;           // the latest request was framed complete
  uint64_t hc_fin_ns;                // the client's FIN was first seen; 0 = not yet
  _Atomic uint8_t  hc_handoff_pending; // a framed request has not reached the backend yet
  _Atomic uint64_t hc_handoff_ns;      // it did, at this time; taken by the first write back
  uint8_t  hc_resp_active;           // a final response is being delivered
  _Atomic uint8_t hc_deliver_pending; // the answer ended; the sample waits for an empty cache
  uint64_t hc_resp_handoff_ns;       // the handoff this response answers; 0 = unknown
  uint64_t hc_first_write_ns;
  uint64_t hc_last_write_ns;
  uint64_t hc_max_gap_ns;

  /* Half-close hold on the CLIENT entry (sockproxy_hold.c). Unlike the hc_*
   * fields above, which only feed metrics, these decide what happens to the
   * connection. Read the hold itself through sp_eof_held().
   *
   * All atomic, accessed relaxed: the client's worker writes them - under
   * this entry's lock, or from the backend's worker, which is pinned to the
   * same thread - and the 1 Hz health pass reads them holding PROXY_LOCK
   * only. The one ordering: a hold is published by storing eof_hold last,
   * with release, and the health pass takes an acquire fence once it reads
   * one as held. */
  _Atomic uint8_t  eof_hold;          // held on EOF: FIN read, kept open for an owed answer
  _Atomic uint8_t  cresp_answer_open; // the response framer is inside an answer (1xx excluded)
  _Atomic uint8_t  cresp_in_msg;      // the response framer is inside a message, 1xx included (sockproxy_answer.h)
  _Atomic uint8_t  hold_answer_began; // an answer to the held request has begun
  _Atomic uint8_t  hold_end;          // enum sp_hold_end; the first reason recorded wins
  _Atomic uint32_t hold_leg_ended;    // requests framed when the answer's leg ended, plus one (0: none)
  _Atomic uint64_t hold_start_ns;     // when the hold began (the FIN was read)
  _Atomic uint64_t hold_handoff_ns;   // when the request was known to have reached the backend
  _Atomic uint64_t hold_progress_ns;  // last successful write of the answer to the client

  // sockmap peer_map ownership (HAVE_SOCKOPS). Set on the BACKEND pfe by
  // setup_proxy_path once the client<->backend pairing is decided.
  int peer_map_pair_installed;   // 1 if this backend pfe owns any peer_map entry
  int peer_map_req_installed;    // 1 if the request-direction entry ([client]=backend) is installed
  int peer_map_resp_installed;   // 1 if the response-direction entry ([backend]=client) is installed
  proxy_skmap_key_snapshot_t peer_map_client_key;
  proxy_skmap_key_snapshot_t peer_map_backend_key;
  // sock_verdict_map membership (HAVE_SOCKOPS), also on the BACKEND pfe. A
  // direction is active only once its socket is in sock_verdict_map.
  int peer_map_req_verdict;      // 1 if the client socket is in sock_verdict_map
  int peer_map_resp_verdict;     // 1 if the backend socket is in sock_verdict_map
  int peer_map_req_pending;      // request entry installed, client socket not added yet (proxy_peer_map_activate_req)

  /* The rule's connection list (sockproxy_fdlist.h). Readers walk `next`;
   * `prev` and the rule mark are the list's own, so that an insert and an
   * unlink touch only this shell and its neighbours. The mark is the rule
   * whose list the shell is on, NULL while it is on none; it survives the
   * pool, so a shell recycled while linked cannot be inserted twice. */
  struct proxy_fd_ent *next;
  struct proxy_fd_ent *prev;
  struct proxy_map_ent *fdlist_rule;
  void *head;
  void *ssl;
  void *epv;
  /* Pool that owns ep_num for SESSION LEARNING on the backend leg only.
   * The backend fd deliberately keeps epv NULL (it must not decrement CHWBL
   * load), but it does carry ep_num so a session id returned by the backend
   * can be bound. That binding still has to name the pool the index belongs
   * to, so the pool is carried separately instead of relaxing the epv rule.
   * struct proxy_epval *; NULL on the client leg, which uses epv. */
  void *learn_epv;
  proxy_h2_session_t *h2_session;  // HTTP/2 session context (NULL for HTTP/1.1)
  void *backend_h2_session;        // Backend HTTP/2 session (for backend connections only)
  /* The shared pool of idle backend connections (sockproxy_be_pool.h); each
   * written by the entry's own worker only. On a client: llhttp's keep-alive
   * of the last request framed, of the one before it, and of the last
   * answer. On a leg: the endpoint and the pool it was dialled for (held),
   * the requests it carried up to its last take, its client's answer count
   * when that client got it, and whether it is parked in its worker's table. */
  uint8_t  creq_ka;
  uint8_t  creq_ka_prev;
  uint8_t  cresp_ka;
  uint8_t  bepool_parked;
  uint8_t  bepool_taken;      /* taken from the pool; cleared when it is parked again */
  uint8_t  bepool_proto;
  uint16_t bepool_xport;
  uint32_t bepool_xip;
  uint32_t bepool_reqs;
  uint32_t bepool_base;
  void *bepool_epv;
  /* Why an HTTP/2 client connection ended, for the one line its teardown
   * logs (proxy_h2_client_end_log): the first cause recorded wins. The leg
   * fields name the backend connection that caused it, for SP_H2_END_LEG.
   * The last request's time and its X-Forwarded-For decision are kept for
   * the same line. Stores only; nothing is logged per request. */
  uint8_t h2_end_reason;           // SP_H2_END_*
  uint8_t l7_xff_verdict;          // SP_XFF_*: the last request's X-Forwarded-For
  uint8_t l7_xff_ntrusted;         // trusted ranges the listener had for it
  int h2_end_leg_fd;
  int h2_end_leg_ep;
  int h2_end_errno;
  uint32_t h2_end_leg_ip;          // the leg's endpoint, network order
  uint16_t h2_end_leg_port;        // host order
  uint64_t h2_last_req_ms;         // monotonic ms the last stream was forwarded
  /* An HTTP/2 backend leg's endpoint as it was connected (network order),
   * kept from creation so a client's end line can name it after the leg's
   * socket has gone (getpeername fails on a reset or closed socket). */
  uint32_t leg_ep_xip;
  uint16_t leg_ep_xport;
  /* SP_H2_END_HDR_DEADLINE only: which check fired (SP_HDR_CHECK_*), the
   * header block's age, the deadline it outlived and the stream that armed
   * it (the end line adds the session's last processed stream). */
  uint8_t h2_end_hdr_check;
  int64_t h2_end_hdr_age_s;
  uint32_t h2_end_hdr_ms;
  int32_t h2_end_hdr_stream;       // the stream that armed it (0: the preface)
  uint64_t nrb;
  uint64_t nrp;
  uint64_t ntb;
  uint64_t ntp;
  size_t rcv_off;
  size_t rcv_hwm;     // Furthest byte this user wrote into rcvbuf (sockproxy_rcvbuf.h)
  size_t parsed_off;  // How much of rcvbuf has been parsed
  int http_pok;
  int http_hok;       /* a Host header NAME was parsed (legacy "host ok"), NOT headers complete */
  int http_hvok;
  /* The request's header block is complete (llhttp on_headers_complete on the
   * client leg). Reset at every request boundary, never per read: the
   * header-completion deadline (timeoutTcpInspect) keys on it, and http_hok
   * flips on the first "Host:" name, which every slowloris sends first. */
  int http_hdrs_done;
  int http_body_complete;
  sp_pd_reply_t pd_reply; /* terminal native refusal output, owner worker only */
  uint8_t http_pipelined; /* a second message began in the same buffered request */
  uint8_t buf_bearer_key;  /* a Bearer value was the API key of a request in this buffer */
  uint32_t buf_reqs_done;  /* requests the routing parser completed in this buffer */
  size_t http_first_content_length;
  uint8_t http_first_body_media, http_first_chunked;
  /* Spans of the current llhttp header field/value in the retained rcvbuf. */
  size_t http_header_start;
  size_t http_header_len;
  uint8_t http_content_type_field;
  uint8_t http_body_media;
  uint8_t http_content_type_count;
  /* The audit correlation of the request on the client leg: which
   * correlation field the current header line is (SP_CORR_*; parser state,
   * cleared with the spans above), and what the request's traceparent and
   * X-Client-Session-Id gave (sockproxy_corr.h). The capture is request data:
   * cleared with the request's identity in handle_on_message_begin, after the
   * previous request's last records are written. */
  uint8_t http_corr_field;
  sp_corr_cap_t http_corr;
  /* The request's header block was whole when the capture closed: set at its
   * headers-complete, cleared with the capture. Until then a header not read
   * yet could still void a value, so nothing reads the capture as the
   * request's (proxy_request_corr). Not http_hdrs_done, which the hand-over
   * to a backend clears again while the request is still in flight. */
  uint8_t http_corr_whole;
  /* The capture as it was when the request was handed to a backend, taken
   * with resp_request_id and forgotten with it: what a record written in
   * that request's response phase carries once the live capture may be the
   * next request's (proxy_request_corr). resp_corr_set: it is valid. */
  ai_corr_t resp_corr;
  uint8_t resp_corr_set;
  sp_json_scan_t json_scan;
  uint8_t json_guard_active, json_guard_streaming, json_guard_chunked;
  uint8_t json_guard_tail_len;
  uint8_t json_guard_tail[5];
  size_t http_content_length;
  int is_streamable;  // Flag: Content can be streamed (not JSON/form-urlencoded)
  /* Oversize JSON cannot be routed at headers-only time when the only pool is
   * model-specific. Hold a bounded prefix until its authoritative body model
   * is complete; acknowledge Expect locally at most once while waiting. */
  uint8_t json_stream_route_pending;
  uint8_t json_stream_continue_sent;
  /* This request's body is passed as it came: no pool of the listener reads
   * it (sp_route_reads_body). 0 until the request's headers are complete,
   * and 0 is "read it". */
  uint8_t body_pass;
  /* F-GPU-4: outstanding request-body bytes of a STREAMED request (early
   * backend connect forwarded the headers before the body finished arriving).
   * While >0, client reads are raw-relayed to rfd[0] — they are BODY, not a
   * new request — and the KA-FIX stale-leg release must not fire (the
   * streamed-forward path resets rcv_off to 0, which otherwise makes
   * mid-body look exactly like a keep-alive request boundary). */
  size_t stream_body_remaining;
  /* Keep-alive gate re-arm on an AI-gateway connection. Set at the request
   * boundary instead of releasing the backend leg: the parse phase (and with
   * it the admission gate) runs while rfd[0] is still live. Cleared when the
   * framed request is dispatched. ka_keep_leg records the outcome of the
   * reuse decision (sockproxy_ka_leg.h) for the dispatch step: 1 = forward on
   * the existing leg, 0 = select an endpoint as for a first request. */
  uint8_t ka_reparse;
  uint8_t ka_keep_leg;
  char host_url[256];
  char request_path[256];  // P6: Request URL path ("/v1/users")
  char url_path[512];      // Full URL with query string for query parameter extraction
  int http_path_ok;        // P6: Path extraction flag
  uint8_t http_is_post;    // 1 = the request line's method is POST (capacity
                           // permits apply to inference POSTs only)
  char last_header_name[128];
  uint8_t host_lines;      // Host lines in this request's head (exact name)
  uint8_t host_val;        // 1 = one of them had a non-empty value
  struct sp_mcp_capture *mcp_capture; /* Allocated only on explicit MCP H1 rules. */
  _Atomic uint8_t mcp_inflight; /* H1 permits one request until its response is framed. */
  uint8_t mcp_retry_pending; /* Only a failed, not yet connected H1 backend leg. */
  uint32_t mcp_retry_excluded; /* Bounded to original pool endpoints per request. */
  /* The members of the pool this request's L7 FORWARD route names, on any
   * pool (l7_route_pool), with the route's weights and cursor; set at the
   * dispatch, cleared at the next one. */
  uint8_t mcp_route_active;
  uint32_t mcp_route_mask;
  uint8_t mcp_route_weights[MAX_PROXY_EP];
  void *mcp_selector_state; /* Listener-owned slot; no policy allocation pointer. */
  uint64_t mcp_route_ticket; /* Copied at dispatch; no policy pointer survives. */

  // L7 policy generic header/cookie store — bounded fixed
  // capacity; populated by l7_store_header_n() from BOTH the H1 and H2 parse
  // paths; consumed by l7_policy_evaluate (Plan 03/04). Overflow is dropped.
  struct {
    char name[L7_HDR_NAME_MAX];
    char value[L7_HDR_VALUE_MAX];
  } l7_headers[L7_MAX_CAPTURED_HEADERS];
  uint16_t n_l7_headers;        // count of populated l7_headers slots (<= cap)

  // Where this request came from, derived once by l7_derive_origin from the
  // inbound forwarding chain and the listener's trusted ranges. Empty means
  // the derivation did not run for this request, which a reader must not
  // confuse with "the origin is the peer": the count below distinguishes them
  // only once the address is present. l7_trusted_hops is how many hops of ours
  // the walk stepped past, so an origin equal to the peer can be told apart
  // from a chain that resolved back to the peer, and a change in the depth of
  // the topology in front of us shows up as a number that moves.
  char     l7_origin_ip[L7_HOP_TEXT_MAX];
  uint8_t  l7_trusted_hops;

  // The forwarding chain this request arrived with, captured as it is parsed
  // and kept as the normalised hop list the attribution walks - so the chain is
  // parsed once, by the one parser, and the rule that governs an overflowing
  // chain governs it here too.
  //
  // It is NOT read back out of l7_headers[] above: that store belongs to the
  // CONNECTION, accumulating every request's headers and refusing more once
  // full, so a lookup there answers a reused keep-alive connection's second
  // request with the FIRST request's chain. This is per-request state and is
  // cleared at the keep-alive boundary with the other per-request captures.
  l7_hop_list_t l7_inbound_hops;

  // The origin carried across the keep-alive request-reset boundary, the twin
  // of resp_request_id: the reset runs once the request has been FORWARDED,
  // while the consumers that report the request run in its response phase,
  // after that point. The live fields above are cleared there so the next
  // request cannot inherit them; these hold the answer for the request that is
  // still being answered. Read them through proxy_origin_ip(), never directly.
  char     resp_origin_ip[L7_HOP_TEXT_MAX];
  uint8_t  resp_trusted_hops;

  // The socket peer of this client connection, in text, captured once when
  // the connection was accepted. It is a property of the CONNECTION and
  // cannot change over its life, so unlike everything above it is not reset
  // per request and needs no snapshot.
  //
  // It is captured at accept rather than where the header splice already
  // reads it, because the splice runs only on a listener with an L7 policy
  // attached while every AI-gateway record wants the address its request
  // arrived from. It is the `client_ip` an audit record reports, and the
  // value the trusted-hop count disambiguates a derived origin against:
  // without it an origin that resolved back to the peer and a client that
  // connected directly are the same row. Empty only when getpeername failed
  // or the peer is not IPv4.
  char     l7_peer_ip[L7_HOP_TEXT_MAX];

  // Index of the interface this connection arrived on, for network-identity
  // bindings that match on an interface: 0 = not read, -1 = the read failed
  // (kept, so it is not tried again on every request), else the index. Read
  // at most once per connection (sockproxy_in_ifindex.h), and only while
  // such a binding exists, so a gateway with none never makes the calls.
  // With l7_peer_ip it is the pair a binding is resolved against.
  int32_t  l7_in_ifindex;

  // Header-completion deadline clock (slowloris guard), every listener.
  // HTTP/1.1: armed on the first byte of a request's headers, disarmed once
  // \r\n\r\n has been parsed, so it never bounds a body upload. HTTP/2:
  // armed when the session is created (the first HEADERS is owed from the
  // preface) and re-armed by every header block as it begins (a block is
  // contiguous on the connection, so a new one means the last one ended);
  // disarmed on END_HEADERS and when the stream that armed it closes, so it
  // never bounds a request in flight, DATA, PING or the idle time between
  // requests. While armed, the read path and the 1 Hz health pass end the
  // connection once the block outlives the listener's deadline; the health
  // pass is what catches a client that simply stops sending. Written by the
  // connection's worker and read by the health pass: see sp_hdr_clock_t for
  // how a start is published.
  sp_hdr_clock_t l7_hdr;

  llm_prefix_key_t prefix_key;  // LLM prefix extraction (P0.2)

  // (B1): request-scoped chat-routing signal + raw-body locator for
  // the KV-exact tokenize stage. is_chat=1 marks /v1/chat/completions so
  // pd_kv_exact_select routes tokenization to llb_ai_kv_tokenize_chat (raw body
  // + apply_chat_template) instead of the un-templated single-text path.
  // body_off/body_len pin the raw JSON body's location WITHIN rcvbuf (set at the
  // extract_llm_prefix call site where body_start/body_len are valid), so the
  // kv-exact stage can pass the contiguous raw body to the chat bridge. These are
  // request-scoped fields on proxy_fd_ent — deliberately NOT added to
  // llm_prefix_key_t, which participates in hashing/HA sync (threat).
  uint8_t is_chat;              // 1 = /v1/chat/completions; 0 = completions/other (fail-safe default)
  size_t  body_off;            // offset of the raw JSON body within rcvbuf (0 = unset)
  size_t  body_len;            // length of the raw JSON body within rcvbuf (0 = unset)
  /* Non-P/D prefix routing state of the current request (digest key and
   * namespace, sockproxy_radix_route.h). Allocated on the connection's first
   * request to a radix pool, reset at every message begin, freed before the
   * shell is cleared or recycled (sockproxy_pfe_clear.h). */
  struct radix_req *radix_req;
  /* The current request's radix decision was counted (a park's wake decides
   * again and is not counted again). Cleared with the radix_req reset at
   * message begin. */
  uint8_t radix_decided;

  char conversation_id[MAX_CONV_ID_LEN];  // Conversation ID (P0.3)
  int has_conv_id;  // Flag: conversation ID present
  char user_id[128];    // extracted from JSON body "user" field (P/D session key fallback)
  int  has_user_id;     // Flag: user_id present

  // Custom session header storage (generic, flexible)
  char custom_session_header_value[256];  // Extracted header value
  int has_custom_session_header;          // 1=extracted, 0=not present
  char session_header_name[128];          // Configured session header name (from service config)
  
  // Criterion A: Model name from X-Model HTTP request header (fast path)
  // Priority for effective model: x_model_header > prefix_key.model > "" (wildcard)
  char x_model_header[MAX_MODEL_LEN];     // Extracted from X-Model: request header; empty = not present

  // Session learning for backend responses
  int needs_session_learning;             // 1=first request without session header, need to learn from response
  char learned_session_id[256];           // Session ID extracted from backend response
  
  // L7 Metrics (independent of Jaeger tracing)
  uint64_t metric_req_start_ns;
  uint16_t metric_response_status;
  uint8_t  ai_gw_mode;                // 1=AI Gateway connection; copied from the rule at accept
  uint8_t  apikey_auth;               // 0=unset 1=required 2=declared-disabled; copied from the rule at accept
  uint8_t  pd_rule;                   // 1=the rule is P/D (pd_disagg_enabled); copied from the rule at accept
  uint8_t  resp_kernel;               // 1=a response on this client connection was paired to the kernel (sockmap): its answers bypass userspace, no status is seen
  uint8_t  metric_ai_recorded;       // 1=this request already counted in ai_requests_total (dedup guard)
  uint8_t  metric_resp_noted;        // 1=this request's client-visible response is recorded (proxy_note_response_ latch)

  // HTTP/HTTPS Trace Context (: Protocol Analyzer)
#ifdef HAVE_HTTP_TRACE
  uint64_t trace_id_hi;                   // W3C trace_id (high 64 bits, 128-bit UUID)
  uint64_t trace_id_lo;                   // W3C trace_id (low 64 bits)
  uint64_t parent_span_id;                // W3C parent_span_id (from traceparent header)
  uint64_t root_span_id;                  // Root span ID (for REQ_START event)
  uint64_t upstream_span_id;              // Upstream span ID (for UP_START/UP_END pairing)
  uint64_t req_start_ts;                  // Request start timestamp (nanoseconds)
  uint8_t  trace_flags;                   // W3C trace flags (bit 0 = sampled)
  uint8_t  has_traceparent;               // 1=traceparent header found, 0=generated
  uint16_t catalog_id;                    // Service catalog ID (for deep inspection)
  uint16_t response_status_code;          // HTTP response status (captured when backend responds)
  uint16_t http_status_code;              // Error status code for trace emission (502/500/507 for error paths)
  uint32_t response_content_length;       // HTTP response Content-Length (captured when backend responds)
  uint32_t client_ip;                     // Original client IP (for backend connections)
  uint16_t client_port;                   // Original client port (for backend connections)
  uint32_t backend_ip;                    // Attempted backend IP (for connection failure traces)
  uint16_t backend_port;                  // Attempted backend port (for connection failure traces)
  uint8_t  has_body_file;                 // 1=body captured to tmpfs, 0=no body
  char     body_file_path[256];           // Path to captured body file (if has_body_file=1)
  char     http_method[16];               // HTTP method (GET/POST/PUT/etc.) stored at request time
#endif
  
  llhttp_t parser;
  llhttp_settings_t settings;
#define SP_SOCK_MSG_LEN (1024 * 1024)  // 1MB - handles file uploads + LLM requests
/* largest JSON body the proxy will BUFFER for body inspection (prefix
 * extraction / KV-exact tokenize). A JSON request above this streams instead:
 * inspection is skipped and routing falls through to Tier-2 (fail-open). The
 * cap MUST sit safely under the 95%-of-SP_SOCK_MSG_LEN overflow guard in
 * sockproxy_http.c (972KB) — before this cap existed, a long-context JSON
 * request (coding-assistant, >~972KB) could never complete in rcvbuf, hit that
 * guard, and had its CONNECTION RESET instead of being served. 3/4 of the
 * buffer leaves 256KB headroom for headers + the final read burst. */
#define SP_JSON_INSPECT_MAX (SP_SOCK_MSG_LEN / 4 * 3)
  /* D2 root fix (B-split): the 1MB receive buffer is heap-allocated per
   * connection (pfe_alloc calloc's it, pfe_recycle frees it) rather than embedded
   * inline, so the pooled pfe shell stays small (~KB) and grow-only residency is
   * bounded. Access syntax (pfe->rcvbuf[i], &pfe->rcvbuf[i]) is unchanged. */
  uint8_t *rcvbuf;
  
  // Session Affinity Fields
  uint32_t sticky_server_id;     // Index of bound backend server
  int is_sticky;                 // 1 if connection is bound to a server
  char session_key[64];          // Session identifier (IP+Port or Content ID)
  time_t session_created;        // When session was created
  int affinity_type;             // Type of affinity (IP-based, content-based, etc.)
  time_t last_activity;         // Last activity timestamp for session timeout
  /* The per-rule inactiveTimeout clock of a CLIENT leg: the last moment a
   * byte moved on this connection in either direction (armed at accept,
   * stamped on every client read and on every backend read relayed to it).
   * Its own field because last_activity is the sticky-session / L7
   * timeoutMemberData clock: a plain connection never arms that one, so the
   * idle pass keyed on it never reaped an ordinary keep-alive connection. */
  time_t idle_since;
#ifdef HAVE_PII_DETECTION
  // PII Masking Deferred State (prevents parser corruption)
  char *pii_masked_text;         // Temporarily stores masked body text
  size_t pii_masked_len;         // Length of masked text
  int pii_needs_masking;         // 1 = apply masking before forwarding
#endif

  // AI Gateway per-connection state
  char     x_api_key_raw[256];        // Raw value of X-Api-Key request header (extracted by handle_header_val)
  // Raw Authorization header VALUE (scheme tag included) accumulated by
  // handle_header_val. Unlike the short single-shot captures around it,
  // this one APPENDS: llhttp is fed per read and may deliver one value in
  // several fragments, and JWTs run bigger than API keys — real-world
  // Keycloak access tokens with role-stuffed payloads clear 2 KB, so a
  // fragment boundary inside the value is an expected event. The Bearer
  // prefix is stripped by the admission gate AFTER reassembly, so a
  // boundary can never split the tag the dispatch keys on. Cap is 4 KB; a
  // value that does not fit sets bearer_oversize instead of storing a
  // truncated token: a truncated JWT would fail signature verification
  // anyway, but as an indistinguishable bad_signature — the flag keeps the
  // denial reason honest (401 invalid_token, counted as oversize).
  // Lifetime mirrors x_api_key_raw: cleared per request at message-begin.
  char     bearer_raw[4096];
  uint16_t bearer_len;                // accumulated value bytes (< sizeof(bearer_raw))
  uint8_t  bearer_capturing;          // 1 = mid-value; cleared by every new header name
  uint8_t  bearer_oversize;           // 1 = Authorization value exceeded the 4 KB cap
  char     tenant_id[128];            // Tenant ID from the deciding credential arm; sized to
                                      // ai_gw_decision_t.tenant_id — JWT tenants come from IdP
                                      // claims whose length the operator does not control
  char     auth_user_id[128];         // Per-user identity from the deciding credential arm ("" = none);
                                      // distinct from user_id below, which is a BODY field capture
  char     auth_key_id[64];           // key_id of the admitting API key ("" on the JWT arm); sized to
                                      // ai_gw_decision_t.key_id. Settle-path twin of tenant/user above:
                                      // the key's own tokens-per-minute bucket charges at consume time,
                                      // which runs long after key_dec has gone out of scope
  char     auth_net_identity[64];     // Network-identity binding that matched this request's source
                                      // ("" = none); sized to ai_gw_admit_result_t.net_identity. Set on
                                      // every admitted request a binding matched, whether it decided the
                                      // tenant or was noted beside a credential
  uint8_t  auth_src;                  // AI_GW_AUTH_SRC_*: what decided tenant_id. Per request, with the
                                      // identity above
  // Upstream hygiene, stamped by the admission gate per request:
  uint8_t  auth_strip_authz;          // 1 = strip Authorization before dispatch (it carried the credential that decided, no passthrough)
  uint8_t  auth_fwd_identity;         // 1 = inject X-Auth-Tenant/X-Auth-User upstream (verified values)
  uint8_t  auth_jwt_capable;          // 1 = rule mode consults the JWT arm (3/4): always strip client X-Auth-*
  uint8_t  auth_netid_fwd;            // 1 = the binding that matched this request's source forwards identity:
                                      // inject X-Auth-Tenant/X-Auth-User upstream. Per request. The strip of
                                      // client-sent X-Auth-* is the service's, not the request's (ai_gw_netid_bound)
  // The class of the request, per request with the identity above.
  // obj_hint is what the request's header asked for; the rest is the
  // admission gate's answer, zero while no class is configured.
  sp_obj_hint_t obj_hint;
  sp_ttl_hint_t ttl_hint;             // x-llm-d-inference-ttl, read only by a rule with fc_llmd_headers on
  int32_t  adm_priority;              // the priority in force, after the cap
  uint8_t  adm_class;                 // AI_GW_CLASS_*
  uint8_t  adm_class_set;             // 1 = the class stage ran for this request
  uint8_t  adm_objective_denied;      // the header named an objective the request may not use
  uint8_t  adm_hint_not_applied;      // a body hint could not be read (streamed body)
  uint8_t  class_expose_pending;      // 1 = the response head still owes the class headers
  sp_resp_head_t resp_head;           // the start of a response head that came split, kept until
                                      // it is whole (client entry, under its lock; sockproxy_resp_head.h)
  char     adm_objective[64];         // the hint applied: an objective name, "tier:<value>", or ""
  char     adm_objective_req[64];     // with adm_objective_denied: what was asked for and not given
                                      // (obj_hint is reset when the request is forwarded; this copy
                                      // lasts until the response head)
  uint8_t  ai_gw_denied;              // 1 = nothing more is read from this client, on any rule kind:
                                      // the read entry of handle_client_data turns every later read
                                      // away, and after llhttp_execute it keeps a refusal out of the
                                      // parse-error fallback, which relays the buffer raw to a backend.
                                      // Set by the AI gate's and the MCP refusal senders, by a refusal
                                      // while an earlier answer is owed (sp_h1_framing_refuse,
                                      // sp_l7_end_owed) and by sp_client_refused_latch on the fd's own
                                      // worker. Nothing that counts, records or tears down reads it.
  uint8_t  ai_gw_stream_gated;        // 1 = the AI gate already admitted this STREAMED request at the
                                      // dispatch site (the parser never completes a streamed body, so
                                      // on_message_complete cannot run it). Cleared at the request
                                      // boundary; keeps a re-entered dispatch from reserving twice.

  // SSE (Server-Sent Events) per-connection state 
  uint8_t  sse_mode;                  // SSE mode enabled for this rule: copied from proxy_epval_t at accept
  uint32_t max_stream_duration_sec;   // Max stream duration from rule (0=use hard cap)
  uint32_t backend_keepalive_sec;     // Backend keepalive interval from rule (0=disabled)
  uint32_t inactive_timeout_sec;      // Per-rule idle timeout in seconds (0=disabled); suppressed when sse_active=1
  uint8_t  sse_active;                // 1=SSE stream detected and active (Content-Type: text/event-stream seen)
  time_t   stream_start_ts;           // Wall-clock time when SSE stream was activated (time(NULL))
  time_t   stream_end_ts;             // Wall-clock time when data:[DONE] was received
  time_t   bp_since;                  // health tick that first saw this client's relay cache at the
                                      // high-water mark while a stream was active (0 = draining);
                                      // the stalled-client policy (sockproxy_abandon.h) keys on it
  uint8_t  abandon_reason;            // enum abandon_reason + 1 when the end of an open stream is
                                      // already attributed (backend died, stall abort); 0 = a
                                      // teardown with the stream open is the client leaving
  uint8_t  end_cause;                 // enum sp_end_cause: why this request's answer ended before
                                      // the client had all of it, when that is known as it ends
                                      // (a reaper's cut, a stall, its leg dying under it); 0 = the
                                      // teardown decides (sockproxy_end_cause.h)
  uint64_t stream_start_mono_ns;      // CLOCK_MONOTONIC stamp at SSE activation; latency source for
                                      // llb_ai_record_request (wall-clock seconds truncated sub-second
                                      // streams to 0 and NTP steps could skew/negate the delta)
  uint8_t  sse_tail[20];              // Sliding tail buffer for TCP-fragmentation-safe [DONE] scanner
  uint8_t  sse_tail_len;              // Number of valid bytes in sse_tail

  /* Token-accounting response scan state. usage_tail is a sliding window
   * over the LAST bytes of the backend response relayed to this client fd —
   * sized to hold the final SSE usage chunk (or the tail of a non-streamed
   * JSON body) across TCP segment splits. The quota is charged exactly once
   * per response (usage_consumed); all four fields reset with the other
   * per-request captures at the next message begin. proxy_fd_ent is not
   * xSync-serialized, so this growth is HA-safe (pd_last_decode_ts
   * precedent below). */
#define PROXY_USAGE_TAIL_KEEP 1024
  uint8_t  usage_tail[PROXY_USAGE_TAIL_KEEP];
  uint16_t usage_tail_len;            // Number of valid bytes in usage_tail
  uint8_t  usage_consumed;            // 1 = token quota charged for the current response
  int      usage_prompt_toks;         // extracted usage.prompt_tokens (0 = none seen)
  int      usage_complet_toks;        // extracted usage.completion_tokens
  /* Estimate net for responses whose usage object never materializes
   * (chunked/oversize request bodies skip the include_usage inject; an
   * engine may drop the final chunk). usage_est_prompt is sized from the
   * request's messages/prompt bytes at dispatch; usage_sse_events counts
   * relayed "data: {" SSE chunks (~1 completion token per content chunk).
   * Charged with the estimated flag ONLY when extraction misses. */
  uint32_t usage_est_prompt;          // prompt-token estimate from the request body
  uint32_t usage_sse_events;          // relayed SSE data-object chunk count
  /* Pre-admission reservation made at the gate (prompt estimate +
   * declared max_tokens) and its quota-window tag; both echoed to the
   * consume call at settlement, zeroed there and at message begin. An
   * aborted request's claim self-heals at window rollover. */
  uint32_t usage_reserved_toks;       // tokens reserved at admission (0 = none)
  int64_t  usage_res_epoch;           // reservation window tag from the reserve call
  time_t   pd_last_decode_ts;         // wall-clock of the LAST decode backend byte relayed to the
                                      // client. Refreshed per byte during decode streaming so the safety-net
                                      // reaper (sockproxy_health.c) can gate graceful [DONE] synthesis on
                                      // genuine BACKEND-idle (vLLM dropped its [DONE]) instead of
                                      // wall-clock-since-start, which would truncate a slow-but-live stream.
                                      // proxy_fd_ent is not xSync-serialized, so this growth is HA-safe.

  // response-leg HTTP_RESPONSE framing latch. Set on a
  // backend pfe (odir==1) the first time the pd_framing_v2 path lazily inits its
  // HTTP_RESPONSE parser so the init is idempotent and the parser is NOT
  // re-initialized per relayed read (which would discard mid-message state).
  // Append-only growth on proxy_fd_ent (NOT xSync-serialized) — HA-safe per the
  // pd_last_decode_ts precedent above ( Invariant 2).
  uint8_t  resp_parser_inited;        // 1=backend HTTP_RESPONSE parser initialized (pd_framing_v2 path)

  // vLLM Request-ID management 
  char     vllm_request_id[256];     // Generated or client-provided request ID
  uint8_t  has_vllm_request_id;      // 1=from client X-Request-Id header
  uint8_t  request_id_injected;      // 1=already injected into forwarded request

  // P/D Disaggregation orchestration state 
  pd_phase_t pd_phase;               // Current P/D orchestration phase
  uint8_t  reap_resp;                // enum sp_reap_resp: a response the reaper thread
                                     // owes this client, emitted by the fd's owner
                                     // worker (sp_reap_finish); 0 = none
  uint8_t  is_pd_decode_backend;     // 1=this pfe is a decode backend (not prefill or client)
  // bounded backpressured admission — park bookkeeping. When this
  // client is parked (all prefill EPs capped, FIFO has room), park_ep_idx is the
  // prefill EP whose FIFO it sits on and park_start_ts is the CLOCK_MONOTONIC ns
  // stamp at enqueue (drives the max-park reap). park_ep_idx == -1 (the
  // pooled-pfe default) means "not parked". No parallel struct — reuse the pfe.
  int      park_ep_idx;              // prefill EP index this request is parked behind (-1 = not parked)
  uint64_t park_start_ts;            // CLOCK_MONOTONIC ns at park enqueue (max-park reap)
  /* Endpoint Picker (EPP) request stage, sockproxy_epp.h. epp_sid is the
   * stream id Go issued for this request (0 = none); the request is parked
   * (PD_PHASE_PARKED, reads paused) until the decision lands in the side
   * table and the owner worker re-drives it. epp_decided: the decision was
   * taken out and routed on, so a re-drive does not submit again.
   * epp_reported: the response phase (or an abort) reached Go, which must
   * happen exactly once per sid. epp_deadline_ns: the reaper's backstop for
   * a decision that never comes. */
  uint64_t epp_sid;
  uint64_t epp_deadline_ns;
  uint8_t  epp_decided;
  uint8_t  epp_reported;
  uint8_t  epp_hdrs_reported;        // the response headers went to the EPP
  uint8_t  epp_pinned;               // the EPP named this request's endpoint: no P/D legs here
  char     epp_served[64];           // "ip:port" that took the request (response phase)
  uint8_t *epp_resp_head;            // response head gathered for the EPP (heap, bounded)
  uint16_t epp_resp_head_len;
  uint32_t pd_prefill_load_token;    // Owned legacy load unit: EP+1, zero = none
  uint32_t pd_decode_load_token;     // Independent of mutable decode routing hint
  int      pd_prefill_ep_idx;        // Selected prefill endpoint index
  int      pd_decode_ep_idx;         // Selected decode endpoint index
  uint8_t *pd_saved_body;            // Heap: original request body for decode phase
  size_t   pd_saved_body_len;        // Length of saved body
  uint8_t *pd_saved_headers;         // Heap: complete request headers (with X-Request-Id etc.)
  size_t   pd_saved_headers_len;     // Length of saved headers (includes \r\n\r\n)
  uint8_t *pd_prefill_resp_buf;      // Heap: buffered prefill response (max 64KB)
  size_t   pd_prefill_resp_len;      // Current length of buffered prefill response
  size_t   pd_prefill_resp_cap;      // Capacity of prefill response buffer
  uint8_t  pd_prefill_truncated;     // Prefill body was force-completed by the
                                     // buffer-cap wedge guard, so it is a PREFIX of
                                     // the declared response and its transfer-params
                                     // span cannot be trusted. Append-only growth,
                                     // zero-init (pfe_alloc) == not truncated.
  char     pd_kv_params[PD_KV_PARAMS_MAX_LEN]; // Extracted kv_transfer_params JSON (64KB)
  size_t   pd_kv_params_len;         // Length of kv_transfer_params
  size_t   pd_prefill_body_len;      // Length of rewritten prefill body (for Content-Length update)
  time_t   pd_phase_start_ts;        // Wall-clock timestamp for timeout tracking
  uint64_t pd_prefill_start_ns;      // Monotonic timestamp for prefill latency
  uint64_t pd_decode_start_ns;       // Monotonic timestamp for decode latency
  uint64_t pd_first_event_ns;        // Monotonic time the decode answer's first SSE data
                                     // object reached the client's framer; 0 = none yet.
                                     // Carried on the lifecycle record (sp_pd_record)
  uint8_t  pd_fallback_reason;       // PD_FB_*: why the prefill was recomputed on the
                                     // decode leg; 0 = it was not. Carried likewise
  size_t   pd_decode_content_length; // Content-Length from non-SSE decode response headers
  size_t   pd_decode_bytes_received; // Decode response body bytes received so far
  /* SGLang P/D dual-dispatch state. The CLIENT pfe reuses the
   * DECODE_SENDING/DECODE_STREAMING/COMPLETE pd_phase lifecycle for its decode
   * leg (so every decode-side behavior — SSE latch, [DONE] scanner, stream
   * caps, EOF taxonomy, reapers, xSync — applies unchanged); the prefill leg
   * is a detached DRAIN leg whose state lives on the BACKEND pfe below.
   * Append-only growth on proxy_fd_ent (NOT xSync-serialized) — HA-safe per
   * the resp_parser_inited precedent. Zero-init (pfe_alloc) == off. */
  uint8_t  pd_sg_active;             // CLIENT: SGLang dual dispatch live for this request
  uint64_t pd_sg_room;               // CLIENT: bootstrap room injected into both legs (logs/retry)
  uint8_t  pd_sg_drain;              // BACKEND: this leg is the SGLang prefill drain leg
  uint8_t  pd_sg_drain_done;         // BACKEND: prefill response fully received (message complete)
  uint8_t  pd_sg_drain_handled;      // BACKEND: failure coupling already fired for this leg
  uint8_t  pd_sg_drain_desync;       // BACKEND: a parser feed was skipped (trylock miss) — framing
                                     // untrusted, completion falls back to leg EOF
  uint8_t  pd_sg_drain_fed;          // BACKEND: drain framer consumed at least one chunk (a 4xx
                                     // enters relay mode only when detected on the FIRST chunk —
                                     // earlier chunks were discarded and cannot be re-relayed)
  uint8_t  pd_sg_drain_relay;        // BACKEND: origin 4xx being handed to the client verbatim;
                                     // every further drain chunk is relayed until message end
                                     // (or leg EOF for a close-framed response)
  uint8_t  pd_prefill_retries;       // Prefill mid-request failovers consumed (budget: 1).
                                     // Prefill is side-effect-idempotent and the complete
                                     // request survives in pd_saved_headers/pd_saved_body,
                                     // so ONE re-dispatch against a re-selected EP is safe;
                                     // a second death fails the request (503).
  uint8_t  lb_err_body_sent;         // An HTTP error body already went to this client for
                                     // the current selection/connect failure — the caller's
                                     // raw-shutdown accounting (lb_select_failure_shutdown)
                                     // must then NOT count it as a silent reset.

  /* single-role Tier-1.5 load-accounting bookkeeping.
   * kv_sr_load_held == 1 marks "this client pfe holds ONE active_conns unit on
   * epv->pd_ep_loads[kv_sr_ep_idx]" (stamped by the single-role KV branch in
   * sockproxy_ep.c on a Tier-1.5 hit). The unit is released EXACTLY once —
   * claimed via __atomic_exchange (the Phase-89 pd_free_claim single-owner
   * discipline) by EITHER the backend connect-failure path (sockproxy_ep.c)
   * OR the generic teardown (pd_cleanup, sockproxy_http.c). Without this
   * pairing the unified CHWBL hard-cap and adaptive ε/λ run blind on
   * single-role services (the hot-spot, 99-RESEARCH Pitfall 1).
   * Append-only growth on proxy_fd_ent (NOT xSync-serialized) — HA-safe per
   * the resp_parser_inited precedent above. Zero-init (pfe_alloc) == not held. */
  uint8_t  kv_sr_load_held;          // 1 = single-role KV load unit held 
  int      kv_sr_ep_idx;             // EP index holding the unit (valid iff kv_sr_load_held)

  /* Capacity admission permit of the request this connection is serving:
   * one service unit and one endpoint unit per role, taken before the first
   * backend byte and handed back exactly once — by the response-complete
   * site, the keep-alive boundary or the teardown owner, whichever runs
   * first. A kept backend leg is a transport, never a permit: the next
   * request on it takes its own. Zero-init (pfe_alloc) == nothing held. */
  fc_permit_t fc;
  /* The admitted request's response head has not gone out yet: set by the
   * service gate on admission, cleared by the relay at the first final
   * response head, which carries the admission headers when the pool
   * exposes them. */
  uint8_t  fc_expose_pending;

  char     resp_model[MAX_MODEL_LEN]; // Effective model snapshot taken at the keep-alive
                                      // request-reset boundary. The per-request resets clear
                                      // x_model_header and prefix_key BEFORE the backend
                                      // response arrives, so response-phase consumers (SSE
                                      // activation/[DONE] metrics, stream cap/reaper, P/D
                                      // completion records) must read the model here.

  char     effective_model[MAX_MODEL_LEN]; // The admission gate's single body-first model
                                      // resolution (ai_gw_admit), written only on ENFORCING
                                      // services after the body/header conflict check. When
                                      // set, routing and response-phase consumers use it
                                      // verbatim -- one resolver, every consumer. Empty on
                                      // non-enforcing services, which keep the legacy
                                      // header-first derivation (no silent behavior change
                                      // for unauthenticated consumers). Cleared with the
                                      // other per-request captures in handle_on_message_begin
                                      // and snapshotted into resp_model at the keep-alive
                                      // reset boundary like the fields it supersedes.

  uint8_t  rid_prev_owed;             // An answer to an EARLIER request was still owed when the
                                      // request framer saw the current request begin (read before
                                      // the current one is counted). The next request's message
                                      // begin forgets resp_request_id only when this is 0.
  uint8_t  refused_unbegun;           // 1 = the framer's refusal ended the connection before the
                                      // routing parser began the refused request: the ID and
                                      // identity here are the request's before it
                                      // (proxy_record_local_deny)
  uint8_t  rid_fwd;                   // What resp_request_id is worth to the answer written for a
                                      // backend leg that went away (RID_FWD_* and
                                      // proxy_answer_forwarded_request_id, sockproxy_http.c):
                                      // taken for the request that began last or not, and
                                      // whether it was taken under an earlier answer still owed.
  char     resp_request_id[256];      // Request-ID snapshot taken at the keep-alive request-reset
                                      // boundary, the twin of resp_model above. vllm_request_id is
                                      // cleared for the next request as soon as this one is
                                      // forwarded, which is BEFORE its response comes back, so
                                      // response-phase consumers (completion records, token
                                      // settles, teardown releases) must read the correlation key
                                      // here or they would report a request they cannot name.
};
typedef struct proxy_fd_ent proxy_fd_ent_t;

/* Whether this client is held on EOF (sockproxy_hold.c): its FIN has been read
 * and it is being kept open for an answer still owed. Every place that treats
 * a held client differently asks this and nothing else, so they cannot
 * disagree. A client whose FIN was only seen as RDHUP while its reads were
 * paused, and not yet read, is not held on EOF. Inline: the notifier asks it
 * on every event and every arming. */
static inline int
sp_eof_held(const proxy_fd_ent_t *pfe)
{
  return pfe && pfe->odir == 0 &&
         atomic_load_explicit(&pfe->eof_hold, memory_order_relaxed);
}

/* The receive buffer is recycled (sockproxy_rcvbuf.h): its next user gets the
 * span this one wrote zeroed, and nothing more, so every site that writes
 * into rcvbuf past the current offset records how far it got. */
static inline void
pfe_rcv_note_len(proxy_fd_ent_t *pfe, size_t len)
{
  if (len > pfe->rcv_hwm) {
    pfe->rcv_hwm = len;
  }
}

static inline void
pfe_rcv_note(proxy_fd_ent_t *pfe)
{
  pfe_rcv_note_len(pfe, pfe->rcv_off);
}

/* True for a response status that was supposed to carry a usage object: a
 * successful completion, and nothing else.
 *
 * loxilb_ai_tokens_missing_total reports an ACCOUNTING HOLE — a response that
 * should have been charged and could not be. An error body is not that: a
 * backend answering 4xx/5xx produced no completion, so carrying no usage is
 * correct rather than missing, and counting it would let a backend outage
 * dominate the series with responses nobody ever expected to charge.
 *
 * Deliberately 2xx rather than "not 4xx/5xx". 1xx and 3xx did not complete a
 * response either, and 1xx specifically must not slip through: the H/1.1
 * status parser latches the FIRST status line it sees and never overwrites
 * it, so a 100-Continue exchange leaves metric_response_status at 100 with
 * the real status never recorded. */
/* Record the response the client receives, once per request: status,
 * responses-by-status class counter, TTFB sample (sockproxy_http.c). */
int proxy_note_client_response(struct proxy_fd_ent *pfe, uint16_t status);
/* The same record for a response the gateway wrote itself (a refusal, an
 * outage answer): status and class counter, no TTFB sample. */
int proxy_note_local_answer(struct proxy_fd_ent *pfe, uint16_t status);
/* proxy_note_local_answer for a refusal: also marks the request recorded, so
 * no completion is owed beside its deny record. */
int proxy_note_local_refusal(struct proxy_fd_ent *pfe, uint16_t status);
/* The same record for one HTTP/2 stream: its class count and, when
 * sample_ttfb (a backend reply), the TTFB sample from the request's
 * END_STREAM. Once per stream. Reached through sockproxy_h2.c's two wrappers,
 * h2_note_backend_response and h2_note_local_answer. */
struct proxy_h2_stream;
int proxy_h2_note_stream_response(struct proxy_h2_stream *stream, uint16_t status,
                                  int sample_ttfb);

static inline int
proxy_status_is_2xx(unsigned int status)
{
  return status >= 200 && status < 300;
}

/* Effective model for response-phase consumers: live request fields first
 * (pre-reset paths), then the resp_model snapshot. Returns "" when no model
 * was supplied at all. */
static inline const char *
proxy_effective_model(const proxy_fd_ent_t *pfe)
{
  /* The admission gate's resolution is authoritative when present: it is
   * the model authorization was checked against, so routing and accounting
   * following anything else would re-open the authorize-A-serve-B split. */
  if (pfe->effective_model[0] != '\0') {
    return pfe->effective_model;
  }
  if (pfe->x_model_header[0] != '\0') {
    return pfe->x_model_header;
  }
  if (pfe->prefix_key.model[0] != '\0') {
    return pfe->prefix_key.model;
  }
  return pfe->resp_model;
}

/* Take the correlation key across the keep-alive request-reset boundary.
 * Called from the reset itself, immediately before vllm_request_id is cleared
 * for the next request on the connection. */
static inline void
proxy_request_id_snapshot(proxy_fd_ent_t *pfe)
{
  strncpy(pfe->resp_request_id, pfe->vllm_request_id,
          sizeof(pfe->resp_request_id) - 1);
  pfe->resp_request_id[sizeof(pfe->resp_request_id) - 1] = '\0';
  /* The request's correlation goes with its key - none when the read held
   * a second request, whose header callbacks may already have replaced the
   * capture before this one is handed over. */
  if (pfe->http_pipelined || !pfe->http_corr_whole)
    memset(&pfe->resp_corr, 0, sizeof(pfe->resp_corr));
  else
    pfe->resp_corr = pfe->http_corr.rec;
  pfe->resp_corr_set = 1;
}

/* The response the snapshot was taken for is over and its last reader has
 * run: forget the key, so that a later request on this connection that is
 * refused before it has an ID of its own is not recorded under this one.
 *
 * The last reader is not the response framer. A successful answer without a
 * usage object has its completion written, and its leftover reservation
 * released, at the boundary that proves no usage is coming: the next
 * request's message begin. That is where this is called, after both, and
 * only when no answer to an earlier request was owed when that next request
 * began (rid_prev_owed: a pipelining client's next request can begin under
 * a response still in flight, which keeps its key). Whether one was owed is
 * read by the request framer at ITS message begin: it runs on every read
 * before the routing parser and counts a request that arrives whole, so by
 * the routing parser's message begin the counters already include the new
 * request and cannot answer the question. */
static inline void
proxy_request_id_response_done(proxy_fd_ent_t *pfe)
{
  pfe->resp_request_id[0] = '\0';
  pfe->resp_corr_set = 0;
}

/* The ID of the request this connection has handed to a backend and is
 * still owed an answer for: what an answer written in its response phase
 * names (a backend leg that goes away before it answered). Not the live
 * field: that one is cleared once the request is forwarded and belongs to
 * the next request from the moment the client sends one. The snapshot is
 * taken before the request's first byte is written to the backend, so it is
 * this request's from the first moment a leg can fail under it. "" when the
 * request had none. Whether an answer may echo it is decided by
 * proxy_answer_forwarded_request_id (sockproxy_http.c): not when it was
 * taken under an earlier answer still owed. */
static inline const char *
proxy_forwarded_request_id(const proxy_fd_ent_t *pfe)
{
  return pfe->resp_request_id;
}

/* Correlation key for response-phase consumers: the live request field first
 * (pre-reset paths, and the gate's own frame), then the resp_request_id
 * snapshot. Returns "" for a request that never had one — a connection that
 * was torn down before any request head was parsed.
 *
 * The three records of one request — its completion, its token settle and a
 * refusal — are joinable only by this key, so a consumer reading the live
 * field directly reports null for every request that got as far as being
 * forwarded. */
static inline const char *
proxy_request_id(const proxy_fd_ent_t *pfe)
{
  if (pfe->vllm_request_id[0] != '\0') {
    return pfe->vllm_request_id;
  }
  return pfe->resp_request_id;
}

/* rid_fwd's "taken under an earlier answer still owed" bit, as
 * sockproxy_http.c defines it with the rest of RID_FWD_*. */
#define RID_FWD_UNSURE    0x02

/* The trace and session correlation of the request proxy_request_id names,
 * chosen the same way: the live capture while the live key is set or nothing
 * was handed over, else the capture taken when the request was handed over.
 * None (NULL) before the request's header block was whole
 * (http_corr_whole), and wherever the key may name another request than the
 * record is for - a correlation is absent rather than a guess:
 *   - the read held a second request (http_pipelined): its header callbacks
 *     have replaced the live capture, and the record may be the first's;
 *   - a live key under an earlier answer still owed (rid_prev_owed): a record
 *     of that earlier request would be keyed, and correlated, by this one;
 *   - a snapshot taken under an owed answer (RID_FWD_UNSURE): it may be a
 *     later request's while the record is the earlier one's.
 * The record exports take a non-const pointer and NULL for none; none of
 * them writes through it. */
static inline ai_corr_t *
proxy_request_corr(const proxy_fd_ent_t *pfe)
{
  if (pfe->vllm_request_id[0] != '\0' || !pfe->resp_corr_set) {
    if (!pfe->http_corr_whole || pfe->http_pipelined ||
        (pfe->vllm_request_id[0] != '\0' && pfe->rid_prev_owed))
      return NULL;
    return (ai_corr_t *)&pfe->http_corr.rec;
  }
  if (pfe->rid_fwd & RID_FWD_UNSURE)
    return NULL;
  return (ai_corr_t *)&pfe->resp_corr;
}

/* D2 root fix (pfe pool + generation, B-split) — implemented in sockproxy_conn.c.
 * pfe_alloc(): a zeroed pfe shell from a grow-only freelist (address permanently
 * valid) with a fresh 1MB rcvbuf; gen is preserved across recycles (monotonic).
 * Returns NULL only on OOM. pfe_recycle(): free the shell's per-connection heap
 * buffers, bump gen, return the shell to the freelist — never free() it. */
proxy_fd_ent_t *pfe_alloc(void);
void pfe_recycle(proxy_fd_ent_t *pfe);
#ifdef D2_DEBUG_INJECT
void pfe_pool_selftest(void);   /* validation-only pool+gen invariant proof */
#endif

/* Take the origin across the keep-alive request-reset boundary, for the same
 * reason proxy_request_id_snapshot exists: the boundary runs once the request
 * has been forwarded, and the consumers that report it run in its response
 * phase, after that point. Called from the reset, immediately before the live
 * fields are cleared. */
static inline void
l7_origin_snapshot(struct proxy_fd_ent *pfe)
{
  if (!pfe)
    return;
  strncpy(pfe->resp_origin_ip, pfe->l7_origin_ip,
          sizeof(pfe->resp_origin_ip) - 1);
  pfe->resp_origin_ip[sizeof(pfe->resp_origin_ip) - 1] = '\0';
  pfe->resp_trusted_hops = pfe->l7_trusted_hops;
}

/* Drop the forwarding chain and what was derived from it, so the NEXT request
 * on the connection cannot inherit them: behind a proxy of ours an inherited
 * origin is a plausible address rather than an obviously wrong one, so nothing
 * downstream would question it. Call l7_origin_snapshot first — the request
 * being cleared here has only been forwarded, not yet reported. A helper
 * rather than assignments at the boundary so the clearing can be tested where
 * the boundary itself cannot be. */
static inline void
l7_origin_reset(struct proxy_fd_ent *pfe)
{
  if (!pfe)
    return;
  memset(&pfe->l7_inbound_hops, 0, sizeof(pfe->l7_inbound_hops));
  pfe->l7_origin_ip[0] = '\0';
  pfe->l7_trusted_hops = 0;
}

/* The origin for a consumer that may run either side of the reset boundary:
 * the live field while the request is still in its request phase, the snapshot
 * afterwards. Mirrors proxy_effective_model / proxy_request_id. Returns "" when
 * no origin was derived for this request at all, which a caller must not read
 * as "the origin was the peer" — nothing was decided. */
static inline const char *
proxy_origin_ip(const proxy_fd_ent_t *pfe)
{
  if (pfe->l7_origin_ip[0] != '\0')
    return pfe->l7_origin_ip;
  return pfe->resp_origin_ip;
}

/* The trusted-hop count belonging to whichever address proxy_origin_ip returns.
 * The two must be read as a pair: the count is what tells an origin equal to
 * the peer apart from a chain that resolved back to it. */
static inline uint8_t
proxy_origin_trusted_hops(const proxy_fd_ent_t *pfe)
{
  if (pfe->l7_origin_ip[0] != '\0')
    return pfe->l7_trusted_hops;
  return pfe->resp_trusted_hops;
}

// ============================================================================
// The inbound forwarding chain, captured per request.
// ----------------------------------------------------------------------------
// Called for every parsed header from both the H1 and the H2 path, and does
// nothing for all but the chain header. Chain header lines are APPENDED to the
// one hop list in the order they arrived (RFC 7230), never replaced: a later
// line replacing an earlier one - or being refused because the list is full -
// would drop the RIGHT end of the chain, and the right end is what our own hops
// wrote. A client could then fill the list with a long chain of its own and push
// the real hop out, choosing what it is attributed to. Overflow therefore drops
// the LEFT end, which l7_hop_list_append_n does.
//
// `hops` is the list belonging to the REQUEST being parsed, and the caller
// names it rather than it being reached through the connection: on HTTP/2 a
// connection parses several requests before any of them is forwarded, so a
// single list on the connection would hold every one of their chains at the
// moment each is read back. See the per-stream list in proxy_h2_stream_t.
static inline void
l7_capture_inbound_chain(l7_hop_list_t *hops,
                         const char *name, size_t namelen,
                         const char *value, size_t valuelen)
{
  static const char xff[] = "X-Forwarded-For";

  if (!hops || !name || !value || valuelen == 0)
    return;
  if (namelen != sizeof(xff) - 1 || strncasecmp(name, xff, namelen) != 0)
    return;

  l7_hop_list_append_n(value, valuelen, hops);
}

// ============================================================================
// L7 POLICY: bounded generic header capture helpers
// ----------------------------------------------------------------------------
// Append a (name, value) pair into the per-connection fixed-capacity store.
// Both the H1 parse path (handle_header_val, sockproxy_http.c) and the H2 parse
// path (proxy_h2_on_header_callback, sockproxy_h2.c) call l7_store_header_n with
// length-delimited buffers (llhttp/nghttp2 do NOT NUL-terminate). The store is
// BOUNDED: once n_l7_headers reaches L7_MAX_CAPTURED_HEADERS the append is a
// no-op (overflow dropped, never grown). Name/value are truncated to
// L7_HDR_NAME_MAX-1 / L7_HDR_VALUE_MAX-1 and always NUL-terminated.
static inline void
l7_store_header_n(struct proxy_fd_ent *pfe, l7_hop_list_t *hops,
                  const char *name, size_t namelen,
                  const char *value, size_t valuelen)
{
  size_t nl, vl;

  if (!name)
    return;
  /* The forwarding chain is captured per REQUEST, before the store's bound
   * AND before the store's own guard: the store is per-connection and stops
   * accepting once it is full, and this capture must survive both. `hops` is
   * the parsing request's own list, which on HTTP/2 is the stream's and not
   * the connection's — so it does not depend on the connection shell either,
   * and is not gated on it. */
  l7_capture_inbound_chain(hops, name, namelen, value, valuelen);

  if (!pfe || pfe->n_l7_headers >= L7_MAX_CAPTURED_HEADERS)
    return;  // bounded: overflow dropped

  nl = (namelen < (size_t)(L7_HDR_NAME_MAX - 1)) ? namelen : (size_t)(L7_HDR_NAME_MAX - 1);
  vl = (value && valuelen < (size_t)(L7_HDR_VALUE_MAX - 1)) ? valuelen
       : (value ? (size_t)(L7_HDR_VALUE_MAX - 1) : 0);

  memcpy(pfe->l7_headers[pfe->n_l7_headers].name, name, nl);
  pfe->l7_headers[pfe->n_l7_headers].name[nl] = '\0';
  if (value && vl)
    memcpy(pfe->l7_headers[pfe->n_l7_headers].value, value, vl);
  pfe->l7_headers[pfe->n_l7_headers].value[vl] = '\0';

  pfe->n_l7_headers++;
}

// Convenience wrapper for NUL-terminated inputs.
static inline void
l7_store_header(struct proxy_fd_ent *pfe, l7_hop_list_t *hops,
                const char *name, const char *value)
{
  if (!name)
    return;
  l7_store_header_n(pfe, hops, name, strlen(name), value,
                    value ? strlen(value) : 0);
}

#define PROXY_MODE_DFL 0
#define PROXY_MODE_ALL 1

#define PROXY_SEL_RR    0
#define PROXY_SEL_HASH  1
#define PROXY_SEL_N2    2
#define PROXY_SEL_STICKY 3       // Session persistence (from persist-sockproxy)
#define PROXY_SEL_CHWBL 4        // P1.2: Consistent Hash with Bounded Loads (from gpu)
#define PROXY_SEL_GPU_AWARE 5    // Part 5: GPU-Aware Load Balancing (catalog-based, from gpu)
#define PROXY_SEL_WRR 6          // P3: Weighted Round-Robin (smooth distribution)
#define PROXY_SEL_WRR_HASH 7     // P3.5: Weighted Consistent Hash + Bounded Loads

// PROXY_SEL_GPU_AWARE scoring weights — the data-path live-load
// terms the capacity-weighted bounded-load scorer consumes in
// pd_select_prefill (pd_capacity_blend_score). These were previously defined
// ONLY under HAVE_DP_GPU_ROUTING (DEFAULT_{QUEUE,SWAP,KV_CACHE}_WEIGHT below)
// and never wired into the prefill selector. They are defined here
// UNCONDITIONALLY so the GPU-aware prefill arm compiles + consumes them even on
// the default (non-HAVE_DP_GPU_ROUTING) build. Values match the DEFAULT_*
// catalog (queue 50 / swap 30 / kv-cache 20) for backward compatibility.
#ifndef DEFAULT_QUEUE_WEIGHT
#define DEFAULT_QUEUE_WEIGHT               50
#endif
#ifndef DEFAULT_SWAP_WEIGHT
#define DEFAULT_SWAP_WEIGHT                30
#endif
#ifndef DEFAULT_KV_CACHE_WEIGHT
#define DEFAULT_KV_CACHE_WEIGHT            20
#endif

// Session affinity types
#define PROXY_AFFINITY_NONE     0
#define PROXY_AFFINITY_IP       1    // Based on client IP
#define PROXY_AFFINITY_CONTENT  2    // Based on content ID
#define PROXY_AFFINITY_COOKIE   3    // Based on HTTP cookie

// SSE hard cap: absolute maximum stream lifetime regardless of max_stream_duration_sec=0
// Prevents fd leaks when [DONE] terminator is missed due to TCP fragmentation
#define PROXY_SSE_HARD_CAP_SEC  86400  // 24 hours

// CERTID_MAX is defined earlier (near cert_id_entry, ~line 530) so both that
// struct and proxy_arg below can embed certId[CERTID_MAX].

struct proxy_arg {
  char host_url[256];
  char path_prefix[256];    // P6: URL path prefix ("/v1/users", optional)
  char model_name[128];     // AI model name for pool selection (e.g. "llama-70b"); empty = wildcard
  uint8_t path_match_mode;  // P6: 0=disabled, 1=prefix, 2=exact
  uint32_t _id;
  int have_ssl;
  int have_epssl;
  int ppv2;             /* PROXY protocol v2 emission on backend conns (L7 fullproxy) */
  int proxy_mode;
  int select;
  int n_eps;
  proxy_ent_t eps[MAX_PROXY_EP];
  int affinity_type;        // Type of session affinity to use
  int session_timeout;      // Session timeout in seconds (0 = no timeout)
  
  // Custom header-based session stickiness configuration
  char session_header_name[128];    // e.g., "mcp-session-id", "x-session-token"
  uint8_t session_header_enabled;   // 1=enabled, 0=use IP-based
  uint8_t mcp_stateless; /* Empty/default rules keep their existing protocol. */
  
  // Backend protocol capability (for ALPN configuration)
  // 0 = HTTP/1.1 only (default) - advertise only http/1.1 to clients
  // 1 = HTTP/2 only - advertise only h2 to clients
  // 2 = Both - advertise both h2 and http/1.1 (backend supports both)
  uint8_t backend_protocol_cap;

  // sockmap acceleration mode (0=off,1=both,2=request,3=response), copied
  // from dp_proxy_tacts.sockmap_en by llb_conv_nat2proxy.
  uint8_t sockmap_en;

  // ==========================================================================
  // TLS-hardening scalars ( version pinning / HSTS).
  // All additive + default-off: 0/empty ⇒ today's hardcoded behaviour (-COMPAT,
  // mirroring the precedent below). Enforced only on the L7_Proxy peer
  // (has_l7_policy==1); the AI peer is byte-for-byte unchanged. ALPN reuses the
  // existing backend_protocol_cap enum above — no new field.
  // ==========================================================================

  // TLS protocol-version pinning. Encoded as the OpenSSL proto
  // ordinal (TLS1_2_VERSION=0x0303 → store 0x03; 0 ⇒ today's hardcoded
  // TLS1.2..TLS1.3 range). Octavia tls_versions list collapsed to a min..max range.
  uint8_t tls_version_min;  // 0 ⇒ today's TLS1_2_VERSION floor
  uint8_t tls_version_max;  // 0 ⇒ today's TLS1_3_VERSION ceiling

  // HSTS response injection. Data plane synthesizes
  // "Strict-Transport-Security: max-age=N[; includeSubDomains][; preload]" and
  // injects via the L7-gated header path (nghttp2 on H2).
  uint32_t hsts_max_age;             // 0 ⇒ no HSTS injection (default-off)
  uint8_t  hsts_include_subdomains;  // 0 ⇒ omit "; includeSubDomains"
  uint8_t  hsts_preload;             // 0 ⇒ omit "; preload"
  uint8_t  ha_listener_freebind;    // From the HA control plane after it installs the VIP guard.
  uint8_t  _pad_tls77[1];

  // inline OpenSSL cipher string, passed to BOTH
  // SSL_CTX_set_cipher_list (TLS1.2) and SSL_CTX_set_ciphersuites (TLS1.3).
  // empty ⇒ today's hardcoded cipher lists. Inlined (not id-referenced) because
  // reclaiming the 768 backend-path bytes leaves ample headroom under
  // the 4096 _Static_assert (Open Question 2 RESOLVED — measured).
  char tls_ciphers[256];             // empty ⇒ today's hardcoded ciphers

  // SSE (Server-Sent Events) streaming configuration
  uint8_t  sse_mode;                // 1=SSE mode enabled, 0=disabled
  uint32_t max_stream_duration_sec; // Absolute wall-clock cap for streams (0=use PROXY_SSE_HARD_CAP_SEC)
  uint32_t backend_keepalive_sec;   // Backend SO_KEEPALIVE+TCP_KEEPIDLE interval in seconds (0=disabled)
  uint32_t inactive_timeout_sec;    // Per-rule idle timeout in seconds (0=disabled); suppressed when sse_active=1

  // per-listener member timeouts in MILLISECONDS (Octavia native unit).
  // Additive + default-off: 0 ⇒ preserve today's hardcoded behaviour (zero behaviour change
  // for un-configured L7 listeners;). Enforced only on the L7_Proxy peer (has_l7_policy==1).
  uint32_t timeout_member_connect_ms; // 0 ⇒ 500 (today's sockproxy_conn.c:408 connect-poll literal)
  uint32_t timeout_member_data_ms;    // 0 ⇒ existing client-idle value (member-side relay idle)
  // header-completion deadline — max time to await the complete request headers
  // (\r\n\r\n / full HEADERS frame) on every listener (slowloris protection).
  // NOTE (Pitfall 4): NON-REPRESENTABLE on Gateway-API export (Gateway exposes only
  // timeouts.request/backendRequest); a future Gateway controller MUST hard-error, never silent-drop.
  uint32_t timeout_tcp_inspect_ms;    // 0 ⇒ sane bounded default (header-accum deadline)

  // P/D Disaggregation configuration
  uint8_t  pd_disagg_mode;          // 1=P/D mode enabled
  uint8_t  ai_gw_mode;             // 1=AI Gateway mode (auto-derived)
  // Half-close hold mode, same hop as the admission fields: enum
  // sp_hold_mode (0 = the process default).
  uint8_t  half_close_mode;
  // Same hop: the answer while the rule has no endpoints, SP_NO_EP_STATUS_*
  // (sockproxy_no_ep.h).
  uint8_t  no_ep_status;
  // Same hop: 1 = X-Forwarded-For, -Proto and -Host are written by the
  // gateway on every request the rule takes (sockproxy_fwd_for.h).
  uint8_t  forwarded_for;
  // Same hop: 1 = a request naming an objective it may not use is refused.
  uint8_t  ai_objective_strict;
  uint8_t  apikey_auth;            // 0=unset, 1=required, 2=declared disabled, 3=jwt, 4=apikey-or-jwt (per-service policy, NOT derived)
  char     jwt_auth_profile[64];   // JWT auth profile for the Bearer arm (empty unless apikey_auth 3/4)
  // Default reservation, same hop: completion tokens the admission gate
  // reserves for a request that declares no max_tokens (0 = off).
  uint32_t ai_default_tokens;
  // SGLang bootstrap port on prefill EPs (0 ⇒ PD_SG_BOOTSTRAP_PORT_DFL at
  // proxy_add). The nat2proxy hop of the additive chain
  // (dp_proxy_tacts -> proxy_arg -> proxy_add_entry).
  uint16_t pd_bootstrap_port;
  // Per-rule prefill response timeout in seconds (0 ⇒ the process default).
  // Same hop of the same chain; proxy_add copies it into the endpoint value
  // the reaper reads.
  uint16_t pd_prefill_timeout_sec;
  uint8_t  ep_role[MAX_PROXY_EP];  // Per-endpoint role: 0=normal, 1=prefill, 2=decode

  // P/D Cache-Aware Routing configuration (US-PD801)
  uint16_t pd_kv_params_max;            // Runtime KV params buffer limit (0 = use PD_KV_PARAMS_MAX_LEN)
  uint8_t  pd_cache_aware_mode;
  uint8_t  pd_cache_threshold;
  uint8_t  pd_balance_abs_threshold;
  uint8_t  cb_enable;                  // per-endpoint circuit breaker (replaces pad_pd_cache_arg)
  uint32_t pd_session_ttl_sec;
  // Capacity admission queue of the rule's pool: requests that may wait for
  // a unit and the longest wait. 0 = the process default (LLB_FC_MAX_QUEUE_*)
  // applies. The nat2proxy hop of the additive chain (dp_proxy_tacts ->
  // proxy_arg -> proxy_add_entry, applied on create and on refresh).
  uint32_t fc_max_queue_depth;
  uint32_t fc_max_queue_wait_ms;
  // The rest of the rule's admission gate, same hop. 0 = the environment or
  // the product default; fc_mode is enum fc_rule_mode (0 = inherit).
  uint8_t  fc_mode;
  uint32_t fc_max_outstanding;
  uint32_t fc_ep_max_inflight;
  uint32_t fc_prefill_max_inflight;
  uint32_t fc_decode_max_inflight;
  uint32_t fc_telemetry_stale_ms;
  // Adaptive service ceiling and endpoint warm-up, same hop. fc_adaptive is
  // enum fc_rule_adaptive (0 = inherit); 0 on a window = the environment.
  uint8_t  fc_adaptive;
  uint32_t fc_warmup_ms;
  uint32_t fc_ttft_target_ms;
  // Tenant share, same hop: percent of the ceiling and of the queue one
  // tenant may hold; 0 = the environment.
  uint8_t  fc_tenant_share_pct;
  // Admission headers on admitted responses, same hop: 0 = the
  // environment, 1 off, 2 on.
  uint8_t  fc_expose_headers;
  // Priority bands, same hop (dp_proxy_tacts has the encodings): switches
  // 0 = the environment; numeric knobs the rule's own, triples by band.
  uint8_t  fc_wake_policy;
  uint8_t  fc_shed_queue;
  uint8_t  fc_tenant_wake;
  uint8_t  fc_llmd_headers;
  uint8_t  fc_band_weight[3];
  uint8_t  fc_band_min_share_pct[3];
  uint8_t  fc_critical_reserve_pct;
  uint8_t  fc_band_queue_pct[3];
  uint32_t fc_band_wait_ms[3];

  // The rule's connectionLimit (dp_proxy_tacts.conn_limit), copied by
  // llb_conv_nat2proxy. A fullproxy rule never enters nat_map, so the
  // datapath's conn_limit gate cannot see it: the listener enforces it at
  // accept (proxy_map_ent.fe_conn_limit). 0 = unlimited.
  uint32_t fe_conn_limit;

  // KV-Cache Exact Routing configuration 
  uint8_t  kv_exact_mode;        // 0=off, 1=zmq(P/D), 2=nats(reserved), 3=zmq single-role 
  uint8_t  kv_hash_algo;         // 0=sha256_cbor, 1=xxhash_cbor
  uint16_t kv_zmq_port;          // ZMQ PUB port (default 5557)
  uint32_t kv_block_size;        // Token block size (default 16)
  uint32_t kv_warmup_sec;        // Warmup seconds
  // (SGL-03): per-rule KV engine + SGLang DP rank count.
  uint8_t  kv_engine_type;       // 0=vllm (default), 1=sglang, 2=trtllm
  uint8_t  kv_dp_rank_count;     // SGLang DP ranks (1..8; 0 defaulted to 1 at the CGO fill)

  // CHWBL/WRR_HASH rule contract. These values are admission-validated by the
  // control plane and copied verbatim through dp_proxy_tacts.
  uint8_t  chwbl_prefix_hash_level;
  uint8_t  chwbl_prefix_hash_flags;
  uint8_t  chwbl_enable_cache_salt;
  uint8_t  chwbl_pad;
  uint16_t chwbl_mean_load_factor;
  uint16_t chwbl_replication;

  // Endpoint Picker (EPP) of the rule: EPP_MODE_* and the request-phase
  // deadline in ms. Copied verbatim from dp_proxy_tacts by
  // llb_conv_nat2proxy and into proxy_epval_t by proxy_add_entry.
  uint8_t  epp_mode;
  // Prefix affinity of the pool (sockproxy_radix_cfg.h), copied verbatim from
  // dp_proxy_tacts by llb_conv_nat2proxy; applied by proxy_add_entry on both
  // create paths and in the refresh block. They take the former epp_pad.
  uint8_t  prefix_affinity_mode;
  uint8_t  prefix_affinity_match_pct;
  uint8_t  prefix_affinity_balance_abs;
  uint32_t epp_timeout_ms;

#ifdef HAVE_MTLS
  // ============================================================================
  // mTLS Configuration 
  // ============================================================================
  
  // Frontend mTLS - Client certificate verification
  uint8_t frontend_mtls_mode;       // 0=disabled, 1=optional, 2=required
  char client_ca_path[256];         // Client CA bundle path
  uint8_t require_client_cn;        // 1=require CN pattern match, 0=no
  char client_cn_pattern[256];      // CN pattern (e.g., "*.corp.example.com")
  
  // explicit operator-supplied client-cert CRL path (PEM) loaded
  // into the verify X509_STORE with leaf-only X509_V_FLAG_CRL_CHECK. This is the explicit
  // drop-in for an earlier cycle's convention-derived sibling crl.pem (mtls_derive_crl_path): when set it
  // is preferred; empty ⇒ fall back to the CA-dir-sibling convention (today's behaviour).
  char client_crl_path[256];        // empty ⇒ derive sibling crl.pem from client_ca_path 

  // Backend mTLS - Server cert verification + client cert
  uint8_t backend_verify_cert;      // 1=verify server cert, 0=no (SSL_VERIFY_NONE)

  // backend re-encryption material is referenced by
  // a short certId into the registry, NOT inline path strings.
  // This reclaims the 768 bytes the three backend_*_path[256] strings occupied
  // (Pitfall 3) — the headroom the rest of the phase's scalars need. The registry
  // resolves the certId → managed-dir paths (/etc/loxilb/certs/<certId>/) at
  // backend SSL_CTX build time (proxy_client_ssl_ctx_init). empty ⇒ no backend
  // CA/client-cert (today's behaviour when the paths were empty).
  char backend_ca_cert_id[CERTID_MAX];      // certId of the backend CA bundle (empty ⇒ system default)
  char backend_client_cert_id[CERTID_MAX];  // certId of loxilb's backend client cert+key (empty ⇒ none)

  // Name sent as SNI to the endpoints and expected in their certificate.
  // Empty: no SNI, and a verified endpoint is matched by its address.
  char backend_tls_server_name[256];

  // Padding for 8-byte alignment (structure size validation)
  uint8_t _pad_mtls[6];
#endif /* HAVE_MTLS */
};
typedef struct proxy_arg proxy_arg_t;

/* Header-completion deadline of a listener in ms. A rule that configures
 * nothing (0) gets L7_TCP_INSPECT_DEFAULT_MS; no value disables the
 * deadline (sockproxy_hdr_deadline.h). */
static inline uint32_t
proxy_hdr_deadline_ms(const proxy_map_ent_t *ent)
{
  uint32_t configured = (ent && ent->arg_ptr) ?
                        ent->arg_ptr->timeout_tcp_inspect_ms : 0;
  return sp_hdr_deadline_resolve_ms(configured);
}

/* True once a client connection's armed header block has outlived its
 * listener's deadline. *age (when given) is the block's age in seconds, or
 * -1 when nothing of this connection's is armed. */
static inline int
proxy_hdr_deadline_expired(const proxy_map_ent_t *ent,
                           const proxy_fd_ent_t *pfe, time_t now, int64_t *age)
{
  return sp_hdr_expired(&pfe->l7_hdr, (const uint64_t *)&pfe->gen, now,
                        proxy_hdr_deadline_ms(ent), age);
}

/* Arm the header clock for this connection's generation; see sp_hdr_arm. */
static inline void
proxy_hdr_arm(proxy_fd_ent_t *pfe, time_t now, int32_t stream)
{
  sp_hdr_arm(&pfe->l7_hdr, now,
             atomic_load_explicit(&pfe->gen, memory_order_relaxed), stream);
}

// Ensure structure doesn't exceed eBPF map limits (critical for kernel compatibility)
_Static_assert(sizeof(struct proxy_arg) <= 4096, 
              "proxy_arg_t exceeds eBPF map value size limit");

typedef int (*sockmap_cb_t)(struct llb_sockmap_key *key, int fd, int doadd);
/* peer_map pairing callback: self-tuple -> peer-tuple (doadd=1) or delete
 * self-tuple (doadd=0, peer ignored). On a delete, a non-NULL last receives the
 * entry as it stood (bytes and segments the verdict redirected for self), or
 * zeros if there was none. Installed by the loader when sockmap support is
 * enabled. */
typedef int (*peer_map_cb_t)(const struct llb_sockmap_key *self,
                             const struct llb_sockmap_key *peer,
                             int doadd, struct llb_sockmap_peer *last);
/* sock_verdict_map callback: add the socket fd under its own tuple (doadd=1) or
 * delete that tuple (doadd=0, fd ignored). A socket must be added only after its
 * peer_map entry and deleted before it, so the stream verdict never runs on a
 * socket without a peer (see llb_kern_sockmap.c). Returns 0 or a negative errno;
 * deleting a tuple that is not present returns 0. */
typedef int (*verdict_map_cb_t)(const struct llb_sockmap_key *self, int fd,
                                int doadd);
typedef void (*proxy_info_cb_t)(struct dp_proxy_ct_ent *pct);
int proxy_find_ep(uint32_t xip, uint16_t xport, uint8_t protocol,
                  uint32_t *epip, uint16_t *epport, uint8_t *epprotocol);
/* proxy_add_entry() could not build a TLS context for the rule (certificate,
 * key, version or cipher material). Distinct from a socket or memory failure. */
#define PROXY_ADD_ETLS (-EKEYREJECTED)
/* On a non-zero return nothing of the rule is installed and arg stays with the
 * caller. On 0 for a new listener the entry keeps arg until it is deleted. */
int proxy_add_entry(struct proxy_ent *new_ent, struct proxy_arg *arg);
int proxy_delete_entry(struct proxy_ent *ent, struct proxy_arg *arg);
/* The backend TLS policy a listener has installed, for reporting. */
struct proxy_betls_state {
  uint8_t have_epssl;           /* the backend leg is TLS at all */
  uint8_t verify;
  uint8_t client_cert_loaded;
  uint32_t generation;          /* 0 as created, +1 per in-place replacement */
  char ca_id[64];
  char client_id[64];
  char server_name[256];
};
/* Returns 0 and fills *out, or -ENOENT when no listener has this key. */
int proxy_get_backend_tls_state(struct proxy_ent *key, struct proxy_betls_state *out);
/* The client certificate policy a listener has installed, for reporting. */
struct proxy_fetls_state {
  uint8_t have_ssl;             /* the listener terminates TLS at all */
  uint8_t mode;                 /* 0 none, 1 optional, 2 required */
  uint8_t require_cn;
  uint8_t crl_loaded;           /* a revocation list was read with the CA */
  uint32_t generation;          /* 0 as created, +1 per replacement */
  char cn_pattern[256];         /* "" unless require_cn */
  char ca_path[256];
};
/* Returns 0 and fills *out, or -ENOENT when no listener has this key. */
int proxy_get_frontend_tls_state(struct proxy_ent *key, struct proxy_fetls_state *out);
/* Live client-connection gauge and refusal count of a listener
 * (connectionLimit on a fullproxy rule). 0 on success, -1 when no listener
 * matches the key. */
int proxy_get_fe_conn_stats(struct proxy_ent *key, uint32_t *conns, uint32_t *limit,
                            uint64_t *refused);
int proxy_update_ep_health(struct proxy_ent *key, int ep_index, uint8_t inactive);
/* Health keys on the endpoint ADDRESS, which names the same backend in every
 * pool, rather than on a pool-local index. ep_port 0 matches any port on the
 * address (a host-level signal); non-zero matches exactly. */
int proxy_update_ep_health_by_addr(struct proxy_ent *key, uint32_t ep_ip,
                                   uint16_t ep_port, uint8_t inactive);

/* Close the connections of one rule that the kernel is accelerating, and report
 * how many were closed. -ENOENT when the rule does not exist; 0 when it exists
 * with nothing accelerated. Connections of the rule that were never paired are
 * left alone. See the definition in sockproxy_conn.c for why this closes rather
 * than unmaps. */
int proxy_sockmap_drop_accel(struct proxy_ent *key);

/* Deferred teardown bookkeeping (see proxy_fd_ent_t.defer_close_ms). */
uint64_t proxy_mono_ms(void);

/* The shared pool of idle backend connections (sockproxy_be_pool.h): the
 * three variables read at start; a parked leg for this client's request to
 * this endpoint, or NULL (the caller dials); an event on a parked leg. */
void proxy_bepool_init(void);
proxy_fd_ent_t *proxy_bepool_take(proxy_fd_ent_t *client, struct proxy_epval *pool, int ep,
                                  uint32_t xip, uint16_t xport, uint8_t protocol, void *ssl_ctx);
int proxy_bepool_parked_event(proxy_fd_ent_t *leg);
uint64_t proxy_bepool_parked_count(void);

/* Record why an HTTP/2 client connection is ending (sockproxy_h2.c): the
 * first cause wins; `err` is an errno or 0; `leg` is the backend connection
 * that caused it, or NULL. A no-op for anything but an HTTP/2 client. */
void proxy_h2_client_end_mark(proxy_fd_ent_t *pfe, int reason, int err,
                              const proxy_fd_ent_t *leg);
/* proxy_h2_client_end_mark for the header deadline: also records which
 * check fired, the header block's age and the deadline (SP_HDR_CHECK_*). */
void proxy_h2_client_end_mark_deadline(proxy_fd_ent_t *pfe, int check,
                                       int64_t age_s, uint32_t deadline_ms);
/* The one line an HTTP/2 client connection's teardown logs (sockproxy_h2.c):
 * the recorded cause, the leg and its endpoint, the time since the last
 * request, the open streams and the last request's X-Forwarded-For. Info
 * when the client left, at the idle timeout, or when a leg ended with no
 * request in flight; a warning otherwise. */
void proxy_h2_client_end_log(proxy_fd_ent_t *pfe);
void proxy_defer_close_mark(proxy_fd_ent_t *pfe);
void proxy_defer_close_clear(proxy_fd_ent_t *pfe);
int proxy_defer_close_pending(void);
int proxy_update_ep_health_by_ip(struct proxy_ent *key, uint32_t ep_ip, uint8_t inactive);

/* Synchronous single-writer setter for the per-entry kv_exact_contract
 * word (pattern: proxy_update_ep_health). Packs
 * [binding_gen:32|flags=0:16|api_mode:8|eligible:8], stores with release
 * ordering and reads the word back into *applied — the caller's ACK is
 * (return == 0 && *applied == the requested word). binding_gen 0 is refused
 * (reserved as "no contract"); there is deliberately NO way to return an
 * entry to the legacy zero word short of entry teardown. */
int proxy_update_kv_exact_contract(struct proxy_ent *key, uint32_t binding_gen,
                                   uint8_t api_mode, uint8_t eligible,
                                   uint64_t *applied);
int proxy_set_drain_policy(struct proxy_ent *key, drain_policy_t policy, uint32_t timeout_sec);
/* Tier-1 byte shaper control. Rates arrive in bits/sec (the policer API's
 * native unit) and are converted to bytes/sec at store time. cir_bps == 0
 * detaches: the stored config is cleared and any live entry stops shaping.
 * Config is stored independently of entry existence, so a policy created
 * before its LB rule converges when the rule appears (proxy_add_entry). */
int proxy_update_qos_config(struct proxy_ent *key, uint64_t cir_bps,
                            uint64_t pir_bps, uint32_t cbs_bytes,
                            uint8_t dir, uint8_t mode);
/* Notifier tick hook: refills active shaper buckets and wakes parked fds
 * whose bucket regained tokens. Internally rate-limited; called from every
 * notify worker's poll loop. */
void proxy_qos_tick(int thread);
int proxy_set_circuit_breaker(struct proxy_ent *key, uint8_t enabled, 
                                uint32_t failure_threshold, uint32_t open_timeout_sec);

#ifdef HAVE_MTLS
// ============================================================================
// mTLS Configuration API 
// ============================================================================

// proxy_config_mtls_frontend - Configure frontend (client-facing) mTLS
// @service_id: Service identifier (proxy_arg_t._id)
// @client_cert_mode: 0=disabled, 1=optional, 2=required
// @client_ca_path: Path to client CA bundle (must exist on filesystem)
// @require_client_cn: Whether to enforce CN pattern matching (0=no, 1=yes)
// @client_cn_pattern: CN pattern for validation (e.g., "*.corp.example.com"), NULL if not needed
//
// Returns: 0 on success, negative error code on failure
int proxy_config_mtls_frontend(uint32_t service_id, uint8_t client_cert_mode,
                                const char *client_ca_path, uint8_t require_client_cn,
                                const char *client_cn_pattern);

// proxy_config_mtls_backend - Configure backend (upstream) mTLS
// @service_id: Service identifier
// @verify_cert: 0=no verification (SSL_VERIFY_NONE), 1=verify (SSL_VERIFY_PEER)
// @backend_ca_path: Path to backend CA bundle (NULL uses system CA store)
// @client_cert_path: Path to loxilb's client certificate (NULL if not needed)
// @client_key_path: Path to loxilb's private key (NULL if not needed)
//
// Returns: 0 on success, negative error code on failure
int proxy_config_mtls_backend(uint32_t service_id, uint8_t verify_cert,
                               const char *backend_ca_path,
                               const char *client_cert_path,
                               const char *client_key_path);

// proxy_clear_mtls_config - Clear mTLS configuration for a service
// @service_id: Service identifier
//
// Returns: 0 on success, negative error code on failure
int proxy_clear_mtls_config(uint32_t service_id);
#endif /* HAVE_MTLS */

// PHASE 1: CHWBL Dynamic Prefix Hash Configuration API
int proxy_set_chwbl_prefix_config(struct proxy_ent *key,
                                    uint32_t level,
                                    uint32_t flags,
                                    uint8_t enable_cache_salt);
void proxy_dump_entry(proxy_info_cb_t);

/* The Endpoint Picker words of the pool(s) a rule installed, by the rule
 * identity proxy_add_entry stamped (epp_svc_id). Diagnostic: lets the Go
 * side (tests, M8 status) confirm what the data plane holds for a rule
 * rather than what was posted. Returns the number of pools that carry
 * svc_id (0 = none); *mode / *timeout_ms are those of the first match. */
int proxy_epp_cfg_get(uint32_t svc_id, uint8_t *mode, uint32_t *timeout_ms);
void proxy_get_entry_stats(uint32_t id, int epid, uint64_t *p, uint64_t *b);
int proxy_get_chwbl_ep_load(uint32_t id, int epid);
void pfe_ent_accouting(proxy_fd_ent_t *pfe, uint64_t bc, int txdir);
int proxy_main(sockmap_cb_t cb, peer_map_cb_t peer_map_cb,
               verdict_map_cb_t verdict_map_cb, int ktls_enabled);

// SNI Certificate Management API (Global Certificate Store)
// These manage certificates independently of loadbalancer rules
int proxy_add_sni_certificate(const char *hostname, const char *cert_path);
int proxy_remove_sni_certificate(const char *hostname);   // -EBUSY: a certId holds the name
int proxy_sni_certificate_owner(const char *hostname, char *owner, size_t owner_sz);
int proxy_list_sni_certificates(void (*callback)(const char *hostname, void *data),
                                void *user_data);
int proxy_list_sni_certificates_with_path(void (*callback)(const char *hostname, const char *cert_path, void *data),
                                          void *user_data);
void *proxy_get_ssl_ctx_for_hostname(const char *hostname);  // Internal: SNI lookup

// ============================================================================
// Internal Functions Used by HTTP/2 Module (sockproxy_h2.c)
// ============================================================================
int proxy_select_ep(proxy_fd_ent_t *pfe, void *inbuf, size_t insz, int *ep);
int proxy_setup_ep_connect(uint32_t epip, uint16_t epport, uint8_t protocol,
                            void *ssl_ctx, void **ssl, proxy_fd_ent_t *pfe,
                            const void *pp2hdr, int pp2len);
/* Build a 28-byte IPv4 PROXY protocol v2 header (args in network byte order). */
int proxy_build_ppv2_v4(uint8_t *buf, size_t bufsz, uint32_t sip, uint16_t sport,
                        uint32_t dip, uint16_t dport);
int is_endpoint_healthy(proxy_epval_t *tepval, int ep_idx);
int find_next_healthy_endpoint(proxy_epval_t *tepval, int start_idx);
int select_healthy_endpoint(proxy_epval_t *tepval, int algorithm_selection);
void circuit_breaker_record_failure(proxy_epval_t *tepval, int ep_index);
void circuit_breaker_record_success(proxy_epval_t *tepval, int ep_index);
int circuit_breaker_closed(proxy_epval_t *pool, int ep);
void circuit_breaker_record_origin_error(proxy_epval_t *tepval, int ep_index);
void circuit_breaker_record_origin_success(proxy_epval_t *tepval, int ep_index);
int chwbl_ring_lookup(chwbl_ring_t *ring, uint64_t hash);
uint64_t compute_prefix_hash(llm_prefix_key_t *key);
int extract_llm_prefix(const char *json_str, size_t json_len, llm_prefix_key_t *key);
conversation_mapping_t* get_conversation_mapping(proxy_map_ent_t *ent, const char *conv_id,
                                                const struct proxy_epval *epv);
int store_conversation_endpoint(proxy_map_ent_t *ent, const char *conv_id, int ep_idx,
                                const struct proxy_epval *epv);
void strip_port_from_hostname(const char *host_with_port, char *host_only, size_t host_only_size);

// P/D Session stickiness functions (Tier 0 cache-aware routing)
int  pd_session_lookup(proxy_epval_t *tepval, const char *key, int *prefill_ep, int *decode_ep);
void pd_session_store(proxy_epval_t *tepval, const char *key, int prefill_ep, int decode_ep);
void pd_session_evict(proxy_epval_t *tepval);
void pd_session_evict_key(proxy_epval_t *tepval, const char *key);

/* 3-tier P/D selection (sockproxy_pd.c) -- 
 * excluded_mask: bitmask of EP indices to skip (0 = no exclusions).
 * Used by mid-cycle failover to retry with a different prefill EP after TCP
 * connect failure, without waiting for the 60-second health-check cycle.
 * Returns 0 on success (*ep_out set), -1 if no healthy prefill EP, or
 * PD_PREFILL_NO_CAPACITY when ALL healthy prefill EPs are at the
 * in-flight admission cap (LLB_PD_MAX_INFLIGHT_PER_EP) -> caller sheds 429. */
#ifndef PD_PREFILL_NO_CAPACITY
#define PD_PREFILL_NO_CAPACITY (-2)
#endif
/* bounded backpressured admission. When ALL healthy prefill EPs are
 * at the in-flight cap AND a per-EP parked FIFO still has room, pd_select_prefill
 * ENQUEUES the request (hold-don't-drop, vllm-router parity) and returns
 * PD_PREFILL_PARKED instead of shedding a 429. The caller (proxy_setup_ep__ ->
 * setup_proxy_path) then SUSPENDS the client fd (EPOLLIN-pause) and holds it open;
 * it is NOT connected and does NOT charge active_conns. 429 (PD_PREFILL_NO_CAPACITY)
 * fires ONLY on FIFO overflow. Gated by LLB_PD_QUEUE_DEPTH_PER_EP (default-off:
 * unset/0 -> the all-capped branch returns PD_PREFILL_NO_CAPACITY exactly as today). */
#ifndef PD_PREFILL_PARKED
#define PD_PREFILL_PARKED (-3)
#endif
/* setup_proxy_path / proxy_setup_ep__ return contract. They return
 * 0 = wired, -1 = error (caller tears down/closes the fd). PD_SETUP_PARKED is a
 * THIRD outcome: the request was enqueued + the client fd EPOLLIN-suspended and
 * held open — the caller MUST keep the fd (do NOT forward to a backend, do NOT
 * close). Distinct positive sentinel so it never collides with the -1 error path. */
#ifndef PD_SETUP_PARKED
#define PD_SETUP_PARKED (2)
#endif
/* A further outcome: the capacity gate refused the request and the refusal
 * was written, but the connection stays open for its next request (the
 * body was fully buffered, nothing is left unread). The caller keeps the
 * fd, forwards nothing and closes nothing. */
#ifndef PD_SETUP_KEPT
#define PD_SETUP_KEPT (7)
#endif
/* A FOURTH outcome of setup_proxy_path: the backend leg is allocated, linked
 * and registered for its writable event, and the client fd is EPOLLIN-paused
 * holding the request. The caller keeps the fd and forwards nothing; the
 * writable event completes the leg and forwards the held request
 * (proxy_backend_connect_event). */
#ifndef SP_SETUP_CONNECTING
#define SP_SETUP_CONNECTING (3)
#endif
/* Success reserves one P unit; caller commits it or rolls it back.
 * Mid-request retries pass allow_park=0 and never enqueue a live request. */
int pd_reserve_prefill(proxy_epval_t *tepval, proxy_fd_ent_t *pfe, int *ep_out,
                       uint32_t excluded_mask, int allow_park);
int pd_select_prefill(proxy_epval_t *tepval, proxy_fd_ent_t *pfe, int *ep_out,
                      uint32_t excluded_mask);
/* same-EP reconnect budget on transient backend connect failure
 * (sockproxy_pd.c). Affinity-bearing services (P/D disagg or KV-exact) get
 * LLB_PD_CONNECT_RETRY_SAME_EP retries (getenv-once; default 1, clamp 0..3)
 * of the ORIGINALLY SELECTED EP before the mid-cycle failover excludes it —
 * a 500ms accept stall on the cache-owner EP otherwise silently demotes the
 * request to Tier-2 (observed as a lone KV_T15 fallthrough). Plain LB
 * services return 0: their fast-failover semantics are byte-identical. */
uint32_t pd_connect_retry_budget(int pd_disagg_enabled, uint32_t kv_exact_mode);
/* bounded-admission FIFO dequeue/reap primitives (sockproxy_pd.c).
 * Pure ring ops on ONE pd_parked_fifo_t — the CALLER must hold tepval->pd_parked_lock.
 * They never touch a pfe, never free, never dispatch (UAF-critical re-drive/teardown
 * stays in the caller, on the pinned owner / via pd_teardown_conn). pop_head/peek_head
 * act on the oldest entry; remove_fd drops a specific (fd[,gen]) entry FIFO-order-safe. */
int pd_parked_pop_head(pd_parked_fifo_t *q, pd_parked_ent_t *out);
int pd_parked_peek_head(const pd_parked_fifo_t *q, pd_parked_ent_t *out);
int pd_parked_remove_fd(pd_parked_fifo_t *q, int want_fd, uint64_t want_gen);
int pd_parked_holds(const pd_parked_fifo_t *q, int fd, uint64_t gen);
int pd_parked_turn_pending(proxy_epval_t *t, const proxy_fd_ent_t *p);
/* runtime max-park bound (env LLB_PD_MAX_PARK_SEC; 0/unset = reap off). */
uint32_t pd_max_park_sec(void);
/* runtime per-EP parked-FIFO depth (env LLB_PD_QUEUE_DEPTH_PER_EP;
 * 0/unset = bounded-admission OFF). The pd_cleanup dequeue hook gates on this. */
uint32_t pd_queue_depth_per_ep(void);
/* : global total in-flight+queued footprint bound (env
 * LLB_PD_MAX_TOTAL_INFLIGHT; 0/unset = ingress backpressure OFF, accept() byte-
 * identical). Mirrors pd_max_park_sec (getenv-once, __atomic-cached). */
uint32_t pd_max_total_inflight(void);
/* : the pure accept-gate decision, factored out so it can be
 * unit-tested in isolation. Returns 1 = ACCEPT (under bound or feature off),
 * 0 = REFUSE (at/over the bound — leave the SYN in the listen backlog). bound==0
 * (feature off) always ACCEPTs. */
int pd_admission_should_accept(uint64_t cur_inflight, uint32_t bound);
/* The accept valve's gate: 1 while the footprint gauge is under the bound
 * (or the bound is off). A listener the valve paused is re-armed when it opens. */
int pd_accept_valve_open(void);
/* Re-arm the listeners the valve paused when its gate is open. */
void pd_accept_valve_rearm(void);
int pd_select_decode(proxy_epval_t *tepval, proxy_fd_ent_t *pfe, int *ep_out);
int pd_select_decode_excluding(proxy_epval_t *tepval, proxy_fd_ent_t *pfe,
                               int *ep_out, uint32_t excluded);
/* Radix trie API (sockproxy_pd_trie.c) -- NOT thread-safe, caller must hold pd_trie_lock */
pd_trie_t *pd_trie_create(void);
void        pd_trie_free(pd_trie_t *t);
int         pd_trie_match(pd_trie_t *t, const char *text, size_t len,
                           int *ep_idx_out, float *match_rate_out);
void        pd_trie_insert(pd_trie_t *t, const char *text, size_t len, int ep_idx);
void        pd_trie_remove_ep(pd_trie_t *t, int ep_idx);
size_t      pd_trie_node_count(pd_trie_t *t);
void        pd_trie_evict_lru(pd_trie_t *t, size_t max_nodes);

// P6: Path-based routing helper (exported for HTTP/2 module)
proxy_epval_t* find_endpoint_lpm(proxy_map_ent_t *ent,
                                  const char *host,
                                  const char *request_path,
                                  const char *model_name);

// Event loop management wrappers (for HTTP/2 backend registration)
int proxy_notify_add_fd(int fd, int type, void *priv);
int proxy_notify_add_fd_pinned(int fd, int type, void *priv, int pin_fd);
int proxy_notify_delete_fd(int fd, int evict);


// ============================================================================
// GPU-Aware Routing Configuration (guarded by HAVE_DP_GPU_ROUTING)
// ============================================================================
#ifdef HAVE_DP_GPU_ROUTING

/* GPU-Aware Routing Configuration */

// DEFAULT scoring weights (used when catalog not found - fallback only)
// These match the "default" catalog for backward compatibility.
// NOTE (C2 / ): these are now ALSO defined unconditionally near the
// PROXY_SEL_* block above so the GPU-aware prefill scorer compiles on the
// default build; the #ifndef guards keep both definitions consistent.
#ifndef DEFAULT_QUEUE_WEIGHT
#define DEFAULT_QUEUE_WEIGHT               50
#endif
#ifndef DEFAULT_SWAP_WEIGHT
#define DEFAULT_SWAP_WEIGHT                30
#endif
#ifndef DEFAULT_KV_CACHE_WEIGHT
#define DEFAULT_KV_CACHE_WEIGHT            20
#endif

// DEFAULT overload thresholds (used when catalog not specified)
#define DEFAULT_QUEUE_OVERLOAD_THRESHOLD   10
#define DEFAULT_QUEUE_RECOVERY_THRESHOLD   5
#define DEFAULT_KV_CACHE_OVERLOAD_THRESHOLD 95
#define DEFAULT_KV_CACHE_RECOVERY_THRESHOLD 70
#define DEFAULT_RECOVERY_GRACE_PERIOD_SEC  3

// Note: METRICS_STALENESS_SEC is defined in llb_dpapi.h

#endif /* HAVE_DP_GPU_ROUTING */

// ============================================================================
// PII DETECTION: Presidio Integration (Feature Flag)
// ============================================================================
#ifdef HAVE_PII_DETECTION
#include "sockproxy_presidio.h"

// CGO Export Functions for dynamic control
// Configuration is managed via REST API → Shared Memory (presidio_config.h)
int lxb_presidio_enable(void);
int lxb_presidio_disable(void);
int lxb_presidio_is_enabled(void);
int lxb_presidio_configure_params(const char *analyzer_url, const char *anonymizer_url,
                                   uint8_t mode, uint8_t direction, 
                                   double threshold, uint32_t timeout_ms);
char* lxb_presidio_get_stats_json(void);
void lxb_presidio_free_json(char *json);
#else
// Stub implementations when HAVE_PII_DETECTION not defined
static inline int lxb_presidio_enable(void) { return -1; }
static inline int lxb_presidio_disable(void) { return -1; }
static inline int lxb_presidio_is_enabled(void) { return 0; }
#endif /* HAVE_PII_DETECTION */

// L7 Metrics: Always-available timestamp (implementation at sockproxy.c:6974)
uint64_t get_timestamp_ns(void);

// ============================================================================
// HTTP/HTTPS TRACE FUNCTIONS (shared between sockproxy.c and sockproxy_h2.c)
// ============================================================================
#ifdef HAVE_HTTP_TRACE
int is_tracing_enabled(void);
void emit_trace_event(proxy_fd_ent_t *pfe, uint8_t event_type, uint32_t duration_us);
#endif

/* The one chat-completion predicate: the request path is exactly
 * /v1/chat/completions, optionally followed by a query. It sets is_chat for
 * the KV-exact tokenize stage and tells prefix routing on both protocols
 * which requests are chat completions. */
static inline int
sp_is_chat_path(const char *path)
{
  return path && strncmp(path, "/v1/chat/completions", 20) == 0 &&
         (path[20] == '\0' || path[20] == '?');
}

#endif
