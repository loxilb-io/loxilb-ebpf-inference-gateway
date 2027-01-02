/*
 * Copyright (c) 2024 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */
#ifndef __SOCKPROXY_INTERNAL_H__
#define __SOCKPROXY_INTERNAL_H__

/*
 * sockproxy_internal.h - Internal data structures shared across the split TUs
 * that form the refactored sockproxy subsystem.
 *
 * This header is NOT part of the public CGO API (sockproxy.h).
 * Every sockproxy_xxx.c implementation file must include it after system headers.
 *
 * See sockproxy_refactoring_plan.md §3.P1 and §5.
 */

#include "sockproxy.h"

/*
 * DEPENDENCY RULE: This header must remain dependency-free beyond sockproxy.h.
 * Do NOT add #include directives for split modules here.
 */

/* =========================================================================
 * Internal sizing constants
 * ========================================================================= */

/*
 * PROXY_MAX_THREADS - the MOST relay workers the proxy can run: the size of
 * every per-worker table (proxy_mapfd_t mapfd[], the trace rings, the
 * notifier's shards). How many actually run is proxy_num_workers(), read
 * once from LLB_PROXY_WORKERS (default PROXY_DEFAULT_THREADS, the count the
 * proxy always ran with before the knob existed). The relay is sharded by
 * fd modulo the worker count with both legs of a connection pinned to one
 * worker, so the count only sets how many cores the relay may use; nothing
 * else keys on it.
 * See also: PROXY_NUM_BURST_RX (remains in sockproxy.c – cache/I/O concern).
 */
#define PROXY_MAX_THREADS           32
#define PROXY_DEFAULT_THREADS       4
#define PROXY_WORKERS_ENV           "LLB_PROXY_WORKERS"

/* The relay worker count in force (1..PROXY_MAX_THREADS). Resolved on first
 * call from PROXY_WORKERS_ENV; garbage or out of range falls back to the
 * default with one log line. Safe to call from any thread after that. */
int proxy_num_workers(void);

/* FD mapping pool constants */
#define PROXY_START_MAPFD           500
#define PROXY_MAX_MAPFD             200
#define PROXY_MAPFD_ALLOC_RETRIES   100
#define PROXY_MAPFD_RETRIES           5

/* =========================================================================
 * Internal typedef: smap_key_t
 * Convenience alias used throughout the sockproxy split modules.
 * ========================================================================= */
typedef struct llb_sockmap_key smap_key_t;

/* =========================================================================
 * Internal helper types used by proxy_setup_ep__ -> sockproxy_ep.c
 * ========================================================================= */

/*
 * proxy_ep_val_t - per-connection endpoint file-descriptor tracking.
 * Built by proxy_setup_ep__ when connecting to backend endpoints.
 */
typedef struct proxy_ep_val {
  int ep_cfd;
  int ep_num;
  int needs_learning;             /* Session learning flag */
  int connect_pending;            /* handshake in flight: wired from the writable event */
  void *pooled;                   /* a parked leg taken in place of a connect (proxy_fd_ent_t *) */
  proxy_ent_t addr;               /* what the connect was made to; zero where no leg is pooled */
} proxy_ep_val_t;

/*
 * proxy_ep_sel_t - result set from endpoint-selection logic.
 * Carries the list of connected backend FDs and the session-header name.
 */
typedef struct proxy_ep_sel {
  proxy_ep_val_t ep_cfds[MAX_PROXY_EP];
  int n_eps;
  char session_header_name[128];  /* Session header name for learning */
} proxy_ep_sel_t;

/* =========================================================================
 * proxy_mapfd_t - per-thread FD mapping slot
 * Used in proxy_struct_t.mapfd[PROXY_MAX_THREADS].
 * ========================================================================= */
typedef struct proxy_mapfd {
  uint16_t start;
  uint16_t end;
  uint16_t next;
} proxy_mapfd_t;

/* =========================================================================
 * proxy_struct_t - process-wide singleton owning all proxy state.
 *
 * Linkage: defined WITHOUT 'static' in sockproxy.c; declared extern here.
 * See sockproxy_refactoring_plan.md §3.P1 (Problem B).
 *
 * Lock ordering (normative – see §4 of the refactoring plan):
 *   Priority 1: proxy_struct->lock      (PROXY_LOCK / PROXY_RDLOCK)
 *   Priority 2: proxy_val_t.lock        (PROXY_ENT_LOCK)
 *   Priority 3: proxy_val_t.conv_lock
 *   Priority 4: proxy_epval_t.pd_session_lock
 *   Priority 5: proxy_epval_t.pd_trie_lock
 *   Priority 6: chwbl_ring_t.lock
 *   Priority 7: proxy_fd_ent_t.cache_lock (PROXY_ENT_CLOCK)
 *   Priority 8: proxy_struct->global_cert_lock (rarely held with others)
 *
 * NEVER acquire a higher-priority (higher number) lock while holding a
 * lower-priority lock.
 * ========================================================================= */
typedef struct proxy_struct {
  pthread_rwlock_t lock;
  pthread_t pthr;
  pthread_t drain_checker_thr;          /* P2: Draining checker thread */
  pthread_t fc_deadline_thr;            /* capacity-queue deadlines, on a timer */
  pthread_t conversation_cleanup_thr;   /* Conversation mapping cleanup thread */
  pthread_t watchdog_thr;               /* D2-wedge fix: proxy liveness watchdog (lock-wedge self-heal) */
#ifdef HAVE_HTTP_TRACE
  pthread_t trace_cleanup_thr;          /* Trace file cleanup thread */
#endif
  int run;                              /* Control flag for cleanup threads */
  proxy_map_ent_t *head;
  sockmap_cb_t sockmap_cb;
  peer_map_cb_t peer_map_cb;
  verdict_map_cb_t verdict_map_cb;
  void *ns;
  proxy_mapfd_t mapfd[PROXY_MAX_THREADS];
  time_t last_session_cleanup;          /* Last time session cleanup ran */

  /* GLOBAL SNI CERTIFICATE STORE (independent of loadbalancer rules) */
  ssl_cert_entry_t *global_cert_map;    /* Global hash map: hostname -> SSL_CTX */
  pthread_rwlock_t  global_cert_lock;   /* Lock priority 8 (guards BOTH maps below) */

  /* certId registry LAYERED OVER global_cert_map.
   * Keyed by the opaque certId management handle; each entry tracks the managed
   * dir and the SAN/CN-derived hostnames it registered into global_cert_map.
   * Guarded by the SAME global_cert_lock (the registry and the SNI store form one
   * lock domain — register/rotate/delete touch both maps under this single lock,
   * keeping lock priority 8 and avoiding any new lock-ordering edge). */
  cert_id_entry_t  *global_certid_map;  /* Global hash map: certId -> {hostnames, managed dir} */
} proxy_struct_t;

/* =========================================================================
 * Global singleton declaration.
 * Definition (without 'static') is in sockproxy.c.
 * See sockproxy_refactoring_plan.md §3.P1.
 * ========================================================================= */
extern proxy_struct_t *proxy_struct;

/* =========================================================================
 * Internal logging helpers.
 * Defined in sockproxy_cache.c; available to all split TUs.
 * proxy_log is compiled only when HAVE_PROXY_DEBUG is defined in cache.c,
 * but the extern declaration is unconditional because the function is always
 * present in sockproxy_cache.o (HAVE_PROXY_DEBUG is hardcoded there).
 * ========================================================================= */
void proxy_log(const char *str, smap_key_t *key);
void proxy_log_always(const char *str, smap_key_t *key);
void proxy_release_fd_ctx(proxy_fd_ent_t *fd_ent, int reset);
/* single-owner pfe free (refcount used--; frees when used<=0). Also
 * declared in sockproxy_conn.h; mirrored here for the reaper teardown path. */
void proxy_try_free_fd_ctx(proxy_fd_ent_t *pfe);
/* D2 root fix (pfe pool + generation, B-split). pfe_alloc(): return a zeroed pfe
 * shell from a grow-only freelist (its address is permanently valid) with a fresh
 * 1MB rcvbuf allocated; the shell's `gen` is preserved across recycles (monotonic).
 * Returns NULL only on OOM. pfe_recycle(): free the shell's per-connection heap
 * buffers (rcvbuf), bump `gen`, and return the shell to the freelist — NEVER
 * free() it to the heap, so a stale notify dispatch reading pfe->gen is safe. */
proxy_fd_ent_t *pfe_alloc(void);
/* The shell without its receive buffer, for a backend leg whose connect is
 * still in flight; pfe_rcvbuf_alloc attaches the buffer once the leg is
 * connected (0, or -1 on OOM with the shell untouched). */
proxy_fd_ent_t *pfe_alloc_bare(void);
int pfe_rcvbuf_alloc(proxy_fd_ent_t *pfe);
void proxy_rcvbuf_cache_setup(const char *env);
void pfe_recycle(proxy_fd_ent_t *pfe);
/* : read-only snapshot of the pfe-pool high-water gauges for the
 * bounded-footprint soak (live = shells checked out now; total = shells ever made).
 * Lock-guarded, never mutates. NULL out-params are skipped. */
void pfe_pool_snapshot(unsigned long *live, unsigned long *total);
void pd_cleanup(proxy_fd_ent_t *fd_ent);

/* Local responses on the client socket, TLS-aware and bounded
 * (sockproxy_http.c). Every overload or refusal answer the proxy writes
 * itself goes through these, never a raw send(): on a TLS listener a raw
 * send() puts plaintext inside the TLS stream. */
int proxy_send_local_response(proxy_fd_ent_t *pfe, const void *buf, size_t len);
int proxy_send_local_response_and_shutdown(proxy_fd_ent_t *pfe,
                                           const void *buf, size_t len);
/* Both senders refuse a status line once the client's answer has begun
 * (sockproxy_answer.h): sp_answer_started says so, and sp_end_started_answer
 * ends that answer instead - an SSE error event for a stream, then the close.
 * A raw write of a status line checks sp_answer_started itself. */
int sp_answer_started(proxy_fd_ent_t *pfe);
void sp_end_started_answer(proxy_fd_ent_t *pfe, const void *buf, size_t len);
ssize_t sp_raw_status_write(proxy_fd_ent_t *pfe, const void *buf, size_t len,
                            int flags);
/* The 502 of a request no backend took, framed with its length. */
int proxy_send_backend_unreachable(proxy_fd_ent_t *pfe, const char *detail);
/* Request-header edits on a buffered HTTP/1.1 request (sockproxy_http.c):
 * set replaces every existing line of `name` with one "name: value" line,
 * remove strips them. 0 on success; -1 when the header block is not found,
 * the field is unsafe (CR/LF) or the buffer has no room. */
int sp_h1_req_header_set(uint8_t *buf, size_t *len, size_t bufsize,
                         const char *name, const char *value);
int sp_h1_req_header_remove(uint8_t *buf, size_t *len, const char *name);
/* Responses the gateway writes itself, recorded as the client receives them
 * (sockproxy_http.c, "responses the gateway writes itself"). */
int sp_send_local_refusal(proxy_fd_ent_t *pfe, int stage, uint16_t status,
                          const char *code, const void *buf, size_t len);
int sp_send_local_outage(proxy_fd_ent_t *pfe, uint16_t status, const void *buf,
                         size_t len);
void proxy_record_local_deny(proxy_fd_ent_t *pfe, int stage, int status,
                             const char *code);
/* The trace and session correlation a refusal of the connection's request
 * carries (none before its header block is complete). */
ai_corr_t *proxy_refusal_corr(const proxy_fd_ent_t *pfe);
void proxy_record_local_completion(proxy_fd_ent_t *pfe, uint16_t status);
void proxy_record_reaped_answer(proxy_fd_ent_t *pfe, int end);
void sp_pd_record(proxy_fd_ent_t *pfe, const char *model, int64_t prefill_ms,
                  int64_t decode_ms, int kv, int error_phase);
/* `stage`: the AI_GW_STAGE_* of the refusal's deny record, named on the
 * response by the refusal mark (sockproxy_refusal_mark.h). */
void sp_h1_send_admit_deny(proxy_fd_ent_t *pfe, int stage, int status,
                           int retry_after, int retry_body, const char *code,
                           const char *msg);
/* `keep`: the refusal leaves the connection open for its next request (the
 * body was fully buffered); otherwise it closes. Non-zero when the response
 * was not written whole. */
int sp_h1_send_capacity_deny(proxy_fd_ent_t *pfe, int status, const char *code,
                             const char *msg, uint32_t inflight, uint32_t queued,
                             uint32_t limit, uint32_t retry_after, int keep,
                             const char *cls, uint32_t band_wait_ms,
                             const char *dropped_reason);
/* Service identity "VIP:port" from the connection's rule head ("" when the
 * head is gone). */
void proxy_pfe_svc_ident(proxy_fd_ent_t *pfe, char *buf, size_t len);

/* Responses the reaper thread owes a client it is ending (sockproxy_health.c).
 * The reaper never writes the socket itself: it records the kind on
 * pfe->reap_resp and wakes the fd's owner worker, which emits the text through
 * the senders above and ends the connection (sp_reap_finish). */
enum sp_reap_resp {
  SP_REAP_NONE = 0,
  SP_REAP_SSE_CAP,              /* SSE error event: stream duration cap; shutdown */
  SP_REAP_PD_PREFILL_TIMEOUT,   /* 504 pd_prefill_timeout; teardown */
  SP_REAP_PD_DECODE_TIMEOUT,    /* 504 pd_decode_timeout; teardown */
  SP_REAP_PD_PARK_TIMEOUT,      /* 504 pd_admission_park_timeout; teardown */
  SP_REAP_PD_GRACEFUL_DONE,     /* SSE terminator the backend dropped; teardown */
  SP_REAP_PD_STREAM_TIMEOUT,    /* 502 pd_decode_stream_timeout; teardown */
  SP_REAP_PD_IDLE_TIMEOUT,      /* 504 pd_idle_timeout; teardown */
  SP_REAP_FC_QUEUE_TIMEOUT,     /* 504 admission_queue_timeout; teardown */
  SP_REAP_FC_DRAINED,           /* 503 admission_drained; teardown */
  SP_REAP_EPP_TIMEOUT,          /* 503 epp_unavailable (no decision); teardown */
  SP_REAP_EPP_EVICT_429,        /* 429 epp_evicted before any response byte; teardown */
  SP_REAP_EPP_EVICT_CUT,        /* evicted mid-response: no text, teardown */
  SP_REAP_SSE_STALL,            /* SSE error event: client stopped reading; shutdown */
  SP_REAP_FC_SHED,              /* 429 admission_shed: evicted from the queue; teardown */
  SP_REAP_FC_TTL,               /* 429 admission_ttl_expired: the client's own TTL ended the wait (fc_llmd_headers on); teardown */
  SP_REAP_KINDS,
};

/* The stalled-client abort window in seconds (LLB_SSE_STALL_ABORT_SEC, read
 * once; 0 = off, the default). A streamed response whose client has left
 * its relay cache at the high-water mark for this long is ended by the
 * gateway (sockproxy_abandon.h). */
uint32_t sp_sse_stall_abort_sec(void);
void sp_reap_finish(proxy_fd_ent_t *pfe);
/* The 429 admission_shed an evicted request's own worker writes on a
 * connection it keeps (Connection: keep-alive); 0 = written, kept; -1 = the
 * connection was ended (answered with a close, or cut short). */
int sp_fc_shed_answer_kept(proxy_fd_ent_t *pfe);
/* A client's answer is out (sockproxy_http.c): its waiting request is next. */
void sp_h1_hold_done(proxy_fd_ent_t *pfe);
/* Hand a response of `kind` to the connection's owner worker and end the
 * connection there (sockproxy_health.c; the reaper's own entry point). The
 * caller holds PROXY_LOCK. */
void sp_reap_request(proxy_fd_ent_t *pfe, uint8_t kind);

/* Capacity admission at the HTTP/1 dispatch site (sockproxy_http.c). Each
 * returns 0 to proceed, or one of the outcomes below: REFUSED (the
 * response written and the socket shut), QUEUED (the request was parked
 * in the pool's queue: the caller suspends the connection and keeps it),
 * KEPT (refused, the response written, the connection kept for its next
 * request). The endpoint gate returns the endpoint the unit landed on,
 * which may differ from the selector's pick, or one of the outcomes. The
 * role gate takes `may_wait`; the P/D role gates (sp_fc_h1_gate_pd_roles)
 * wait, like the service and endpoint gates. */
#define SP_FC_H1_REFUSED (-1)
#define SP_FC_H1_QUEUED  (-2)
#define SP_FC_H1_KEPT    (-3)
/* The default reservation of the rule a request routes to, for the
 * admission gate (ai_gw_req_ctx_t.default_tokens_of): the pool the listener's
 * host, path and model lookup selects, exactly as dispatch will select it.
 * host NULL = the request carried no usable Host, and dispatch takes the pool
 * sp_route_hostless names. 0 when no pool matches (the request is refused at
 * dispatch). An L7 policy that forwards to another pool is not followed. */
typedef struct sp_resv_route {
  proxy_map_ent_t *ent;
  const char *host;
  const char *path;
} sp_resv_route_t;
int sp_resv_default_tokens_of(void *arg, const char *model);
int sp_resv_default_tokens_route(proxy_map_ent_t *ent, const char *host,
                                 const char *path, const char *model);
int sp_resv_objective_strict_of(void *arg, const char *model);
int sp_resv_objective_strict_route(proxy_map_ent_t *ent, const char *host,
                                   const char *path, const char *model);
int sp_fc_h1_gate_service(proxy_fd_ent_t *pfe, proxy_epval_t *tepval);
int sp_fc_h1_gate_endpoint(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int sel);
int sp_fc_h1_gate_role(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int ep, int role,
                       int may_wait);
int sp_fc_h1_gate_pd_roles(proxy_fd_ent_t *pfe, proxy_epval_t *tepval,
                           int prefill_ep, int decode_ep);
int sp_fc_normal_eligible(void *ctx, int ep);
/* ctx: sp_mcp_fc_scope (sockproxy_mcp_rr.h). */
int sp_fc_route_eligible(void *ctx, int ep);
/* End every request waiting in the pool's queue with a response of `kind`
 * (SP_REAP_FC_DRAINED): the pool is going away, or the process drains.
 * The caller holds PROXY_LOCK. */
void sp_fc_drain_pool(proxy_epval_t *tepval, uint8_t kind, int detach);
/* Answer, through the same path, every waiter evicted from the pool's queue
 * at or before `before_ns` whose owner has not claimed its answer (its wake
 * was lost). The caller holds PROXY_LOCK. */
void sp_fc_evicted_sweep(proxy_epval_t *tepval, uint64_t before_ns);
/* The adaptive ceiling's signal for one pool at the 1 Hz pass: fresh
 * scraped depths and TTFT estimates within the pool's telemetry window.
 * The caller holds PROXY_LOCK. */
void sp_fc_adapt_signal(proxy_epval_t *tepval, uint64_t now_s, uint64_t now_ns,
                        fc_signal_t *sig);
/* A streamed response's first data event: one TTFT sample for the
 * endpoint holding the request's unit, when the pool has a TTFT target. */
void sp_fc_ttft_first_event(proxy_fd_ent_t *pfe);
/* (R1): owner-worker resume of a parked client fd. Registered as
 * notify_cbs.resume and invoked ON THE PARKED FD'S OWNER WORKER (via notify_wake_worker)
 * when a prefill slot frees. Re-arms EPOLLIN, reconstructs the dispatch from the pfe
 * alone (key via proxy_skmap_key_from_fd; phurl via pfe->host_url), and re-drives
 * pd_setup_and_forward. Never runs off-owner (the Phase-89/90 cross-thread UAF invariant). */
void pd_resume_parked(int fd);
/* The writable or error event of a backend leg whose connect setup_proxy_path
 * left in flight. Runs on the worker that owns both legs and consumes the
 * event: completes the leg, resumes the client and forwards the request it
 * held, or fails the request with a 502. `type` is the notify_type_t mask. */
int proxy_backend_connect_event(int fd, proxy_fd_ent_t *pfe, int type);
/* Frontend TLS handshakes in progress (sockproxy_http.c). The event of a
 * client leg whose handshake is not done yet, on its owner worker: drives
 * SSL_accept one step and completes the leg, or ends it. `gen` is the
 * generation the event was dispatched for. */
int proxy_tls_hs_event(int fd, proxy_fd_ent_t *pfe, int type, uint64_t gen);
/* The health pass, under PROXY_LOCK: cuts a waiting handshake whose
 * listener deadline (timeoutTcpInspect) is past. 1 if it was cut. */
int proxy_tls_hs_deadline_pass(const proxy_map_ent_t *listener, proxy_fd_ent_t *pfe, time_t now);
/* The release of a client leg: off the pending queue, its token dropped. */
void proxy_tls_hs_abandon(proxy_fd_ent_t *pfe);
/* Handshakes waiting now (the pending queue's length). */
uint64_t proxy_tls_hs_pending(void);
/* drain (pop + owner-worker wake) EVERY parked-admission entry for an EP that
 * just became ineligible for selection (health inv-flip, circuit-breaker
 * OPEN). The slot-free dequeue pops one head per dying conn — this releases
 * the rest so they re-select instead of stranding until the max-park reap. */
void pd_parked_drain_ep(proxy_epval_t *tepval, int ep_index, const char *why);
void proxy_reset_fd_list(proxy_map_ent_t *ent, void *match_pfe);

/* The listener's backend TLS context, loaded once. */
static inline void *
proxy_ent_epctx(const proxy_map_ent_t *ent)
{
  return __atomic_load_n(&ent->val.ssl_epctx, __ATOMIC_ACQUIRE);
}
/* 1 when a TLS backend leg was made with a context the listener no longer
 * uses. A plaintext leg is never stale: TLS on or off is not swapped in place. */
int proxy_leg_tls_stale(const proxy_map_ent_t *ent, const proxy_fd_ent_t *bpfe);
/* Client connections made under a replaced backend TLS policy are closed by
 * the 1 Hz pass. proxy_betls_drain_sweep runs under PROXY_LOCK. */
int proxy_betls_drain_due(void);
void proxy_betls_drain_sweep(void);
/* PROXY_LOCK held. Put a shell on a rule's connection list; -1 and a log
 * line when the shell is on a list already (the insert is refused). `what`
 * names the leg in that line. */
int proxy_fdlist_link(proxy_map_ent_t *ent, proxy_fd_ent_t *pfe, const char *what);

/* =========================================================================
 * sockproxy HA state-sync event bridge (CGO C → Go).
 *
 * Emit site count: 11 across 5 C functions (5 in sockproxy_pd.c + 6 in
 * sockproxy_ep.c). Reconciled from SPEC A4 "at least 5" per 70-PATTERNS.md L-12.
 *
 * INVARIANTS (sockproxy_internal.h:89-100 lock hierarchy + Landmines L-5/L-7):
 *   1. Caller MUST release the rwlock that protected the mutation BEFORE
 *      invoking llb_sockproxy_emit_sync_event(). NEVER nested inside any
 *      pthread_rwlock_*(). The Go side then does only a non-blocking
 *      channel send + drop-oldest; no callback into C from this path.
 *   2. Caller MUST pre-resolve service_key (xip:xport:proto string) and any
 *      ep_idx values BEFORE acquiring the wrlock — the emit path never
 *      re-takes proxy_struct->lock (Landmine L-7).
 *   3. Event is copied POD-by-value into a Go-side local immediately; the
 *      C-side pointer `ev` MUST reference a stack-allocated or short-lived
 *      caller buffer (Landmine L-5).
 *
 * Wire format mirrors pkg/loxinet/xsync.proto SockproxySessionEntry.
 * ========================================================================= */
typedef enum {
    SYNC_SESSION_CREATE = 0,
    SYNC_SESSION_UPDATE = 1,
    SYNC_SESSION_DELETE = 2,
    SYNC_CONV_CREATE    = 3,
    SYNC_CONV_UPDATE    = 4,
    SYNC_CONV_DELETE    = 5,
} proxy_sync_event_kind_t;

typedef struct proxy_sync_event {
    int      kind;                       /* proxy_sync_event_kind_t (POD-safe int) */
    char     service_key[64];            /* "xip:xport:proto", caller-resolved */
    char     conv_id[MAX_CONV_ID_LEN];
    int      prefill_ep_idx;             /* -1 if not P/D */
    int      decode_ep_idx;              /* -1 if not P/D */
    int      ep_idx;                     /* for conv mapping; -1 if P/D */
    uint64_t created_ts;
    uint64_t last_access_ts;
    uint32_t request_count;
} proxy_sync_event_t;

/* Implemented Go-side via //export in pkg/loxinet/sockproxy_sync.go.
 *
 * For unit-test (test_sockproxy_sync_emit.c) builds the symbol is supplied
 * by the test harness (the test defines its own llb_sockproxy_emit_sync_event
 * recorder). Production builds link against the Go-side //export. */
extern void llb_sockproxy_emit_sync_event(const proxy_sync_event_t *ev);

#endif /* __SOCKPROXY_INTERNAL_H__ */
