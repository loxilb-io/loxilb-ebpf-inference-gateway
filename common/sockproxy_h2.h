/*
 * Copyright (c) 2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 *
 * HTTP/2 Support for LoxiLB sockproxy
 * 
 * This module implements HTTP/2 protocol support using nghttp2 library,
 * enabling multiplexed streams, header compression, and better performance
 * for modern AI/LLM workloads.
 */

#ifndef __SOCKPROXY_H2_H__
#define __SOCKPROXY_H2_H__

#include <nghttp2/nghttp2.h>
#include "llhttp.h"
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include "uthash.h"
#include "sockproxy_fc.h"   /* per-stream capacity admission permit */
#include "sockproxy_obj_hint.h"   /* the objective a request asks for by header */
#include "sockproxy_l7trust.h"   /* l7_hop_list_t on the per-stream request state */
#include "sockproxy_corr.h"      /* the stream's trace and session correlation */

// Forward declarations
struct proxy_fd_ent;
typedef struct proxy_fd_ent proxy_fd_ent_t;
struct proxy_map_ent;
struct proxy_epval;

struct proxy_h2_session;
typedef struct proxy_h2_session proxy_h2_session_t;

struct backend_h2_session;
typedef struct backend_h2_session backend_h2_session_t;

struct stream_mapping;
typedef struct stream_mapping stream_mapping_t;

// ============================================================================
// HTTP/2 Stream Management
// ============================================================================

/**
 * HTTP/2 stream state
 * Maps to nghttp2 stream lifecycle
 */
typedef enum {
  H2_STREAM_IDLE,           // Stream created but no frames sent/received
  H2_STREAM_OPEN,           // Headers received, stream active
  H2_STREAM_HALF_CLOSED,    // One side closed
  H2_STREAM_CLOSED          // Stream fully closed
} h2_stream_state_t;

/**
 * One backend DATA chunk waiting to be relayed to the client.
 */
typedef struct h2_resp_chunk {
  struct h2_resp_chunk *next;
  size_t len;                        // Bytes in data[]
  size_t off;                        // Bytes already handed to nghttp2
  uint8_t data[];
} h2_resp_chunk_t;

/**
 * Backend -> client response relay state for one client stream.
 *
 * nghttp2 allows one DATA item per stream at a time (a second
 * nghttp2_submit_data fails with NGHTTP2_ERR_DATA_EXIST while the first is
 * still pending), and it sends HEADERS before any pending DATA. So the
 * response body is relayed through ONE data provider per client stream that
 * drains a chunk queue: it is submitted once with END_STREAM, resumed as
 * chunks arrive, defers while the queue is empty, and ends the stream (or
 * hands off to nghttp2_submit_trailer) once the backend's END_STREAM has been
 * seen and the queue is drained.
 *
 * This lives on the client stream, not on stream_mapping_t: the mapping is
 * freed when the BACKEND stream closes, which happens as soon as the
 * backend's END_STREAM arrives, while the queue may still be waiting for the
 * client's flow-control window. The client stream is closed by nghttp2 only
 * after our END_STREAM or RST_STREAM goes out, and nghttp2 never calls a data
 * provider of a closed stream, so the relay lives exactly as long as the
 * provider can run. The provider finds it by stream id (no raw pointer).
 */
typedef struct h2_resp_relay {
  h2_resp_chunk_t *head;             // Chunk queue (FIFO)
  h2_resp_chunk_t *tail;
  size_t queued_bytes;               // Unsent bytes, counted in total_response_buffer_size
  uint8_t data_provider_active;      // 1 = provider submitted and not yet at EOF
  uint8_t eos_pending;               // 1 = backend END_STREAM seen (DATA or trailers)
  uint8_t eos_sent;                  // 1 = provider reached EOF (or HEADERS carried END_STREAM)
  uint8_t final_headers_sent;        // 1 = final (non-1xx) response HEADERS relayed
  uint8_t trailer_pending;           // 1 = trailers stored, sent at provider EOF
  uint8_t reset_submitted;           // 1 = RST_STREAM already submitted to the client
  nghttp2_nv *trailers;              // Stored trailer fields (owned, malloc'd name/value)
  size_t trailers_count;
  size_t trailers_capacity;
} h2_resp_relay_t;

/**
 * HTTP/2 stream context
 * Represents a single HTTP request/response within a connection
 */
typedef struct proxy_h2_stream {
  int32_t stream_id;                 // nghttp2 stream ID (odd for client-initiated)
  h2_stream_state_t state;           // Current stream state
  
  // Request headers (from client)
  char method[16];                   // GET, POST, etc.
  char path[512];                    // Request path
  char authority[256];               // :authority pseudo-header (Host)
  uint8_t content_type_count;
  char content_type[128];            // Content-Type header
  char x_api_key_raw[256];           // Per-stream gateway credential (never forwarded upstream)
  char x_model_header[128];          // X-Model header (per-stream; H1 keeps it on the pfe,
                                     // but concurrent H2 streams may name different models)
  char bearer_raw[4096];             // RAW Authorization value, scheme tag included ("" when
                                     // absent); the shared admission gate strips the Bearer
                                     // prefix itself. Stream state for the same reason as
                                     // x_api_key_raw: streams may carry different tenants.
  uint8_t bearer_oversize;           // 1 = Authorization exceeded the capture cap; the value
                                     // is dropped so the JWT arm refuses it as invalid

  // AI admission identity + settle state, stamped by ai_gw_admit() at the
  // stream gate. Stream-scoped twins of the pfe fields the H1 parser uses:
  // the reservation made at admission must be settled (or released) for
  // THIS stream no matter what the multiplexed neighbours do.
  uint8_t  ai_gw_mode;               // the kind of the rule the stream is gated by (until the gate: the
                                     // connection's)
  uint8_t  ai_admitted;              // 1 = gate ALLOWed (identity fields below valid)
  uint8_t  ai_unmetered;             // 1 = keyless on an AI-gateway rule: no identity, but
                                     // the response still settles into the per-VIP shared
                                     // bucket (svc_ident below is valid; tenant stays "")
  void    *route_epv;                // the pool THIS stream resolved (proxy_epval_t*).
                                     // Settle reads its usage dialect from here — pfe->epv
                                     // is connection-scoped and a later stream of another
                                     // model overwrites it before an earlier stream settles
  char     tenant_id[128];
  char     auth_user_id[128];
  char     auth_key_id[64];
  char     auth_net_identity[64];    // binding that matched the stream's source ("" = none)
  uint8_t  auth_src;                 // AI_GW_AUTH_SRC_*: what decided tenant_id
  char     effective_model[128];     // the gate's body-first model resolution
  char     svc_ident[64];            // "VIP:port" captured at admission — teardown paths
                                     // must not chase the rule head after it may be gone
  char     request_id[256];          // correlation key shared by this stream's refusal,
                                     // completion and settle records: the client's
                                     // x-request-id when it sent one, else minted at the gate
  uint8_t  auth_strip_authz;         // upstream hygiene switches, parity with the H1 splice
  uint8_t  auth_fwd_identity;
  uint8_t  auth_jwt_capable;
  uint8_t  auth_netid_fwd;           // the matched binding forwards identity upstream
  // The class of the request: what its header asked for, and the gate's
  // answer (all zero while no class is configured).
  sp_obj_hint_t obj_hint;
  int32_t  adm_priority;
  uint8_t  adm_class;                // AI_GW_CLASS_*
  uint8_t  adm_class_set;            // the class stage ran
  uint8_t  adm_objective_denied;
  uint8_t  adm_hint_not_applied;
  uint8_t  class_expose;             // the response head carries the class headers
  uint8_t  resp_strip_api_key;       // the service declares api_key_auth: a backend's x-api-key stays out of a response head
  char     adm_objective[64];
  char     adm_objective_req[64];    // with adm_objective_denied: what was asked for and not given
  uint32_t usage_reserved_toks;      // admission-time token reservation (0 = none)
  int64_t  usage_res_epoch;          // reservation window tag
  uint8_t  usage_consumed;           // 1 = settle ran (no double charge/release)
  uint8_t  usage_tail[1024];         // response-tail window for usage extraction
                                     // (mirrors PROXY_USAGE_TAIL_KEEP)
  uint16_t usage_tail_len;
  uint64_t admit_mono_ns;            // CLOCK_MONOTONIC at admission; latency base
  uint64_t metric_req_start_ns;      // the request's END_STREAM: the TTFB base (sockproxy_http.c resp_note_write_)
  uint8_t  metric_resp_noted;        // 1 = this stream's client-visible response is recorded (the once-per-stream latch)
  int      metric_response_status;   // :status the client got: the backend's, or a local outage answer's (0 = unseen)
  uint8_t  response_is_sse;           // final response media type, per stream
  uint8_t  fc_first_data_seen;       // the first response DATA chunk was looked at for TTFT
  fc_permit_t fc;                    // capacity admission permit of THIS stream (one
                                     // service unit + one endpoint unit); released by
                                     // h2_stream_free, which runs for every stream end

  // Generic request header storage (for gRPC and protocol transparency)
  nghttp2_nv *request_headers;       // All request headers (malloc'd)
  size_t request_headers_count;      // Number of headers
  size_t request_headers_capacity;   // Allocated capacity

  // Request body accumulation
  uint8_t *data_buf;                 // Accumulated DATA frames
  size_t data_len;                   // Current data length
  size_t data_capacity;              // Allocated buffer size
  int headers_complete;              // 1 = all headers received
  int data_complete;                 // 1 = all data received (END_STREAM flag)
  
  // Response tracking
  int response_sent;                 // 1 = response headers/data sent

  // Backend response relay (chunk queue, END_STREAM and trailer state).
  // Freed with the stream; see h2_resp_relay_t for why it lives here.
  h2_resp_relay_t resp;

  // Terminal AI-gate refusal body (h2_deny_body_ctx_t*). nghttp2 pulls the
  // JSON error body from a read callback asynchronously, so it must outlive
  // the submit; the STREAM owns it and destroy_stream frees it. This closes
  // the leak on a client that RSTs the denied stream before nghttp2 drains
  // the body — the read callback then never reaches EOF to free it itself.
  void *deny_body_ctx;

  // LLM-specific fields (for CHWBL/GPU routing)
  void *prefix_key;                  // llm_prefix_key_t* - extracted from request
  struct radix_req *radix_req;       // non-P/D prefix routing state of this
                                     // stream's request (sockproxy_radix_route.h)
  uint8_t radix_decided;             // the radix decision was counted
  char conversation_id[128];         // X-Conversation-ID header
  int has_conv_id;                   // Flag: conversation ID present
  sp_corr_cap_t corr;                // traceparent / x-client-session-id for the
                                     // stream's audit records (sockproxy_corr.h);
                                     // a stream starts zeroed (create_stream)
  
  // The forwarding chain this REQUEST arrived with, and the address the
  // attribution walk decided it came from. Per stream, not per connection,
  // and that is the whole point: on this protocol one connection parses
  // several requests before any of them is forwarded
  // (nghttp2_session_mem_recv drains the whole receive buffer, and
  // proxy_h2_handle_client_data only then walks the ready streams), so a
  // single list on the connection holds every one of their chains by the
  // time the first is read back. A request would be spliced with, and
  // attributed to, another request's chain. HTTP/1.1 has no such window -
  // it parses and forwards one request before the next - which is why the
  // connection-level list there is sound.
  //
  // l7_origin_ip is EMPTY when no derivation ran for this stream, which a
  // reader must not confuse with "the origin is the peer"; l7_trusted_hops
  // is how many hops of ours the walk stepped past, and the two are read as
  // a pair. Both are written at splice time, from the chain above.
  l7_hop_list_t l7_inbound_hops;
  char     l7_origin_ip[L7_HOP_TEXT_MAX];
  uint8_t  l7_trusted_hops;

  // Backend association
  int backend_ep_idx;                // Which backend endpoint handles this stream (-1 = not assigned)

  // Timing
  time_t created_ts;                 // Stream creation time
  time_t last_activity_ts;           // Last frame received/sent
  
  // Hash table linkage (stream_id → stream mapping)
  UT_hash_handle hh;
} proxy_h2_stream_t;

/**
 * Stream mapping entry for HTTP/2 transit mode
 * Maps client stream IDs to backend stream IDs for response routing
 */
typedef struct stream_mapping {
  int32_t client_stream_id;          // Stream ID on client-side connection
  int32_t backend_stream_id;         // Stream ID on backend connection
  int ep_idx;                        // Backend endpoint index
  int load_held;                     // 1 while this mapping holds one bounded-load
                                     // unit on (session epv, ep_idx); released exactly
                                     // once when the mapping is freed (sockproxy_h2_load.h)
  time_t created_ts;                 // Mapping creation time

  // Response header collection (for backend → client forwarding). Holds the
  // fields of the backend HEADERS frame being received; emptied once that
  // frame is relayed (1xx, final response) or handed to the relay (trailers).
  nghttp2_nv *response_headers;      // Collected response headers
  size_t response_headers_count;     // Number of headers
  size_t response_headers_capacity;  // Allocated capacity

  // Request data source (for cleanup when stream closes)
  void *data_source;                 // h2_data_source_t* (freed on stream close)

  UT_hash_handle hh;                 // Hash by client_stream_id
} stream_mapping_t;

/**
 * Backend send buffer context
 * Handles partial SSL_write() scenarios (WANT_WRITE/WANT_READ)
 * Mirrors HTTP/1.1 cache mechanism for retry support
 */
typedef struct backend_send_buffer {
  uint8_t *data;                     // Buffered send data (malloc'd)
  size_t total_len;                  // Original data length
  size_t sent_len;                   // Bytes already sent (for partial writes)
  int pending;                       // 1 = data waiting to send, 0 = buffer empty
  struct backend_send_buffer *next;  // Linked list for multiple buffers
} backend_send_buffer_t;

/**
 * Backend HTTP/2 session context
 * Manages HTTP/2 connection to backend server
 */
typedef struct backend_h2_session {
  /* MCP-only frontend H2 -> backend H1: one session/connection per stream.
   * The backend pfe owns fd/TLS; this object owns framing and mapping only. */
  uint8_t bridge_h1, bridge_done, bridge_cancelled, bridge_value_started;
  llhttp_t bridge_parser;
  llhttp_settings_t bridge_settings;
  char bridge_field[128], bridge_value[16384];
  size_t bridge_field_len, bridge_value_len, bridge_header_bytes;
  int backend_fd;                    // Backend socket FD
  nghttp2_session *session;          // nghttp2 backend session (client mode)
  proxy_h2_session_t *client_session; // Link to client-side session

  // Stream mapping: client_stream_id → backend_stream_id
  stream_mapping_t *stream_map;      // Hash table for stream ID mapping

  // Connection state
  int connected;                     // 1 = connected and ready
  int goaway_sent;                   // 1 = GOAWAY sent to backend
  int goaway_received;               // 1 = GOAWAY received from backend
  uint8_t leg_ended;                 // 1 = its client streams were answered for its end

  // Backend endpoint info. The hash key is `slot`, the per-connection
  // backend-connection slot — NOT ep_idx: two model pools on one rule both
  // have an endpoint 0, so (pool, ep_idx) is the identity a session reuse
  // must match and ep_idx alone aliases across pools.
  int slot;                          // Per-connection slot (pfe->rfd[]/rfd_ent[] index)
  int ep_idx;                        // Endpoint index INSIDE epv->eps (stats/cookie/logs)
  void *epv;                         // The pool (proxy_epval_t*) this session belongs to.
                                     // Ownership contract: pools are mutated in place on a
                                     // rule update and freed only on rule delete, which tears
                                     // down these sessions first — so this raw pointer (and the
                                     // pointer-equality slot-reuse probe in the forwarder) stay
                                     // valid for the session's life. A future free-on-delete of
                                     // live pools would need a refcount or generation here.
  char backend_addr[64];             // Backend IP address (for logging)
  int backend_port;                  // Backend port

  // SSL context
  void *ssl;                         // SSL connection to backend (if HTTPS)

  // ============================================================================
  // BUG FIX: Backend send buffer for WANT_WRITE/WANT_READ retry
  // Mirrors HTTP/1.1 cache mechanism (sockproxy.c:286-354)
  // ============================================================================
  backend_send_buffer_t *send_buffer_head;  // Linked list of pending sends
  backend_send_buffer_t *send_buffer_tail;  // Tail for efficient append
  size_t send_buffer_total_size;            // Total bytes in send buffer
  int send_buffer_draining;                 // 1 = actively draining buffer

  // Statistics
  uint64_t frames_sent;              // Frames sent to backend
  uint64_t frames_recv;              // Frames received from backend

  // Thread safety
  pthread_mutex_t send_lock;         // Protect nghttp2_session_send()

  // Linkage (for managing multiple backend sessions)
  UT_hash_handle hh;                 // Hash by ep_idx
} backend_h2_session_t;

/**
 * HTTP/2 session context
 * Represents the entire HTTP/2 connection (can contain multiple streams)
 */
typedef struct proxy_h2_session {
  nghttp2_session *session;          // nghttp2 session handle
  void *pfe;                         // Back pointer to proxy_fd_ent_t (for statistics)

  int h2_enabled;                    // 1 = HTTP/2 active, 0 = HTTP/1.1 fallback
  int is_client;                     // 1 = client mode (to backend), 0 = server mode (from client)
  
  // Stream management
  proxy_h2_stream_t *streams;        // Hash table: stream_id → proxy_h2_stream_t
  int active_stream_count;           // Number of active streams
  int max_concurrent_streams;        // Limit (from SETTINGS frame)

  // the stream id currently under L7 dispatch. Set at the H2
  // dispatch seam (proxy_h2_forward_to_backend) right before l7_route_dispatch so
  // proxy_h2_send_l7_synthetic() knows which stream to answer a REJECT/REDIRECT on
  // (l7_send_reject/redirect carry only `pfe`, not the stream). 0 = none active.
  int32_t l7_active_stream_id;
  uint8_t idle_by_rule;              // a stream has set the connection's idle timeout

  // Backend session management (HTTP/2 transit mode)
  backend_h2_session_t *backend_sessions; // Hash table: ep_idx → backend_h2_session_t
  
  // Flow control
  int32_t send_window_size;          // Available send window
  int32_t recv_window_size;          // Available receive window
  
  // Statistics
  uint64_t frames_sent;              // Total frames sent
  uint64_t frames_recv;              // Total frames received
  uint64_t data_sent;                // Total DATA bytes sent
  uint64_t data_recv;                // Total DATA bytes received
  
  // Error tracking
  int last_error;                    // Last nghttp2 error code
  int goaway_sent;                   // 1 = GOAWAY frame sent
  int goaway_recv;                   // 1 = GOAWAY frame received
  
  // ============================================================================
  // HTTP/2 BACKPRESSURE CONTROL (same design as HTTP/1.1 cache mechanism)
  // Prevents memory exhaustion from slow clients or large backend responses
  // ============================================================================
  size_t total_response_buffer_size;  // Track all pending data_copy buffers (backend→client)
  int backpressure_active;            // 1 if backpressure applied (reading from backend paused)
  
  time_t created_ts;                 // Session creation time
} proxy_h2_session_t;

// ============================================================================
// Function Prototypes
// ============================================================================

/**
 * Initialize HTTP/2 session after ALPN negotiation
 * 
 * @param pfe Proxy file descriptor entry
 * @param is_client 1=client mode (to backend), 0=server mode (from client)
 * @return 0 on success, -1 on error
 */
int proxy_setup_h2_session(proxy_fd_ent_t *pfe, int is_client);

/**
 * Detect HTTP/2 from ALPN and initialize session
 * 
 * @param pfe Proxy file descriptor entry (must have SSL connection)
 * @return 0 on success (HTTP/2 detected and initialized), -1 if HTTP/1.1 or error
 */
int proxy_check_and_setup_h2(proxy_fd_ent_t *pfe);

/**
 * Handle incoming HTTP/2 data from client
 * Called from proxy_notifier() when data available on client socket
 * 
 * @param pfe Proxy file descriptor entry
 * @return 0 on success, -1 on error
 */
int proxy_h2_handle_client_data(proxy_fd_ent_t *pfe);

/**
 * Handle incoming HTTP/2 data from backend
 * Called from proxy_notifier() when data available on backend socket
 * 
 * @param pfe Proxy file descriptor entry
 * @return 0 on success, -1 on error
 */
int proxy_h2_handle_backend_data(proxy_fd_ent_t *pfe);
/* H1 bridge EOF/errors are isolated to their own H2 stream. */
int proxy_h2_h1_backend_eof(proxy_fd_ent_t *pfe, int clean_eof);
/* An HTTP/2 backend leg's end reaches only the client streams it carries:
 * they are answered (see proxy_h2_backend_leg_unanswered) and the client's
 * other legs and streams go on. Call with nothing held, before the leg's
 * teardown takes PROXY_LOCK. Returns 1 when pfe was such a leg. */
int proxy_h2_backend_leg_end(proxy_fd_ent_t *pfe);
/* A request body handed to a backend stream: the bytes are copied into the
 * source (one allocation, freed with free()), so the backend can read them
 * after the client stream that held them is gone. */
typedef struct {
  uint8_t *data;      // the copy, right after this header
  size_t len;
  size_t offset;      // read position
} h2_data_source_t;
h2_data_source_t *proxy_h2_body_source_new(const uint8_t *body, size_t len);

/* A new HTTP/2 backend leg's own fields, before it is linked to its client.
 * It takes the pool (the slot's reuse identity) and no P/D unit. */
void proxy_h2_backend_leg_init(proxy_fd_ent_t *bpfe, int fd, void *ssl,
                               struct proxy_map_ent *ent, int ep_idx,
                               struct proxy_epval *tepval, backend_h2_session_t *bs);
/* Pure C detach of one backend leg (bridge or HTTP/2) from its HTTP/2
 * client, so the leg's teardown does not cascade to the client; called under
 * PROXY_LOCK before backend pair teardown. */
void proxy_h2_h1_backend_detach(proxy_fd_ent_t *pfe);

/**
 * Forward HTTP/2 stream to backend
 * Integrates with existing endpoint selection logic (CHWBL, GPU-aware, etc.)
 * 
 * @param pfe Proxy file descriptor entry
 * @param stream Stream to forward
 * @return 0 on success, -1 on error
 */
int proxy_h2_forward_to_backend(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream);

/**
 * Cleanup HTTP/2 session and all streams
 * Called when connection closes
 *
 * @param pfe Proxy file descriptor entry
 */
void proxy_h2_cleanup_session(proxy_fd_ent_t *pfe);

/**
 * A backend leg ended: every client stream it still carries is answered, once
 * per leg. A stream with no response yet gets a 503; one whose response had
 * started is reset, since the rest of it cannot come. Call with nothing held,
 * while the two entries are linked.
 *
 * @param client  Client entry (owns the HTTP/2 session)
 * @param backend Backend entry whose leg ended
 * @return Number of streams answered
 */
int proxy_h2_backend_leg_unanswered(proxy_fd_ent_t *client, proxy_fd_ent_t *backend);

/*
 * One deferred HTTP/2 stream settle, collected on connection teardown.
 *
 * A completed stream settles at its own close (destroy_stream), but a client
 * that resets the connection — or a fatal session error — tears the whole
 * connection down without nghttp2 closing each stream, so any admitted or
 * keyless stream still in flight never settles: its admission reservation
 * strands in the quota store until the window rolls, and its request record is
 * never emitted. proxy_pdestroy collects those here and settles them.
 *
 * The charge/record re-enters the control plane (CGO), which must not run under
 * PROXY_LOCK (non-recursive; the callee re-takes it). But the usage extraction
 * reads the stream's resolved pool, which a concurrent rule delete may free the
 * moment PROXY_LOCK is dropped. So the split mirrors the H1 resv_rel deferral:
 * proxy_h2_collect_inflight_settles() extracts usage + copies identity UNDER
 * the lock, and the caller emits llb_ai_token_quota_consume + llb_ai_record_request
 * from this array AFTER unlocking.
 */
typedef struct h2_inflight_settle {
  char    tenant[128];
  char    model[128];
  char    user[128];
  char    key[64];
  char    svc_ident[64];
  char    request_id[256];
  int     prompt_toks;
  int     complet_toks;
  int     reserved_toks;
  int     status;
  /* 1 = no dialect read a usage object for this stream. Read together with
   * status: status > 0 && usage_missing is a response that completed with
   * nothing to charge, which llb_ai_record_usage_missing reports. It cannot
   * be inferred from prompt_toks/complet_toks, because a usage object
   * reporting zero tokens leaves those 0 as well. */
  int     usage_missing;
  int     response_is_sse;
  int64_t res_epoch;
  int64_t latency_ms;
  /* Where the request came from. Copied under the lock with the identity
   * above and for the same reason: this settles after PROXY_LOCK is dropped,
   * when the stream and its connection may both be gone. The origin is the
   * STREAM's, not the connection's — see the per-stream chain in
   * proxy_h2_stream_t. */
  char    client_ip[L7_HOP_TEXT_MAX];
  char    origin_ip[L7_HOP_TEXT_MAX];
  int     trusted_hops;
  /* What decided the tenant and the binding that matched, copied with the
   * identity above. */
  int     auth_src;
  char    net_identity[64];
  /* The request's class, for the same record. */
  int     priority;
  int     class_info;   /* AI_GW_CLASSF_* */
  char    objective[64];
  /* The stream's trace and session correlation, copied with the identity. */
  ai_corr_t corr;
} h2_inflight_settle_t;

/*
 * Collect the client connection's not-yet-settled admitted/keyless streams
 * into a freshly malloc'd array (*out; the caller frees it). Each collected
 * stream is marked settled (usage_consumed) so a later close cannot double
 * charge or double release. Pure C — no control-plane entry — so it is safe to
 * call while PROXY_LOCK is held, which the caller MUST be. Returns the count
 * (0 with *out left NULL when there is nothing to settle or on allocation
 * failure; a failure is logged, never silently dropped).
 */
int proxy_h2_collect_inflight_settles(proxy_fd_ent_t *pfe,
                                      h2_inflight_settle_t **out);

/**
 * proxy_h2_inject_resp_headers —: the ONE net-new C
 * primitive of this phase. A **NON-TERMINAL** HTTP/2 response-header injector.
 *
 * Unlike proxy_h2_send_l7_synthetic() (which is TERMINAL: it submits a
 * HEADERS-only frame with a NULL data provider => END_STREAM, answering a
 * REJECT/REDIRECT *instead of* proxying — no body can follow), this function
 * augments the response HEADERS frame the proxy is ALREADY relaying for a
 * body-bearing backend 200. It appends extra nghttp2_nv entries into the
 * per-stream collected header set (mapping->response_headers[]) that the
 * backend->client relay (proxy_h2_backend_on_frame_recv_callback) submits via
 * nghttp2_submit_headers(). It MUST NOT touch any frame flag: the relay derives
 * END_STREAM from the *backend's* HEADERS frame, so the backend DATA frames keep
 * flowing and the body is preserved. nghttp2 frames every byte
 * (no raw writes on the h2 socket — defect 097c8dba).
 *
 * The names/values are deep-copied onto the heap (malloc + memcpy), exactly like
 * proxy_h2_backend_on_header_callback, so the existing per-mapping cleanup paths
 * (sockproxy_h2.c free loops over response_headers[]) free them uniformly. The
 * per-stream request DATA source (mapping->data_source) is NEVER touched, so the
 * body data provider stays attached.
 *
 * Gating: the call site is guarded by node->has_l7_policy so the AI /
 * has_l7_policy==0 transit path is byte-for-byte unchanged.
 *
 * @param mapping  The per-stream response-header collection point (the relay hook).
 * @param extra    Array of headers to inject (name/value/lengths; flags ignored —
 *                 always forced to NGHTTP2_NV_FLAG_NONE on the injected copy).
 * @param nextra   Number of entries in @extra.
 * @return Number of headers successfully injected (>= 0), or -1 on a hard error
 *         (NULL mapping / allocation failure). A return < nextra signals a
 *         partial inject (capacity grow failed mid-way); the relay still emits a
 *         valid, non-terminal frame with whatever was appended.
 */
int proxy_h2_inject_resp_headers(stream_mapping_t *mapping,
                                 const nghttp2_nv *extra, size_t nextra);

/* Drop every field named `name` (case-insensitive, the whole name) from the
 * response header set collected for a stream, before it is submitted to the
 * client. Returns the number of fields dropped. Touches nothing else. */
size_t proxy_h2_drop_resp_header(stream_mapping_t *mapping,
                                 const char *name, size_t namelen);

/* Drop every field of the x-loxilb-refusal- family (any case) from the
 * response header set collected for a stream: a backend never speaks under
 * the gateway's refusal mark (sockproxy_refusal_mark.h). Returns the number
 * of fields dropped. Touches nothing else. */
size_t proxy_h2_drop_resp_refusal_mark(stream_mapping_t *mapping);

/**
 * Create or get backend HTTP/2 session for endpoint
 * 
 * @param client_session Client-side HTTP/2 session
 * @param pfe Proxy file descriptor entry
 * @param slot Per-connection backend slot (the session hash key; two model
 *             pools both have an endpoint 0, so ep_idx alone is not identity)
 * @param ep_idx Endpoint index inside epv->eps (stats/cookie/logs)
 * @param epv The pool (proxy_epval_t*) the endpoint belongs to
 * @param backend_fd Backend socket FD (already connected)
 * @param ssl Backend SSL connection (NULL if plain HTTP/2)
 * @return backend_h2_session_t* on success, NULL on error
 */
backend_h2_session_t *proxy_h2_get_backend_session(proxy_h2_session_t *client_session,
                                                     proxy_fd_ent_t *pfe,
                                                     int slot,
                                                     int ep_idx,
                                                     void *epv,
                                                     int backend_fd,
                                                     void *ssl);

/**
 * Destroy backend HTTP/2 session
 * 
 * @param backend_session Backend session to destroy
 */
void proxy_h2_backend_session_destroy(backend_h2_session_t *backend_session);

/**
 * Send pending frames to client
 * 
 * @param client_session Client session
 * @return 0 on success, -1 on error
 */
int proxy_h2_client_send(proxy_h2_session_t *client_session);

/**
 * Extract HTTP/2 header value from stream
 * Helper function for routing logic
 * 
 * @param stream Stream to search
 * @param header_name Header name (lowercase, no colon for pseudo-headers)
 * @param value_buf Output buffer for header value
 * @param value_size Size of output buffer
 * @return 0 on success (value written), -1 if header not found
 */
int proxy_h2_get_header(proxy_h2_stream_t *stream, const char *header_name,
                        char *value_buf, size_t value_size);

// ============================================================================
// Internal Callbacks (used by nghttp2)
// ============================================================================

/**
 * Called when a complete frame is received
 */
int proxy_h2_on_frame_recv_callback(nghttp2_session *session,
                                     const nghttp2_frame *frame,
                                     void *user_data);

/**
 * Called when a header name-value pair is received
 */
int proxy_h2_on_header_callback(nghttp2_session *session,
                                 const nghttp2_frame *frame,
                                 const uint8_t *name, size_t namelen,
                                 const uint8_t *value, size_t valuelen,
                                 uint8_t flags,
                                 void *user_data);

/**
 * Called when DATA chunk is received
 */
int proxy_h2_on_data_chunk_recv_callback(nghttp2_session *session,
                                          uint8_t flags,
                                          int32_t stream_id,
                                          const uint8_t *data,
                                          size_t len,
                                          void *user_data);

/**
 * Called when stream is closed
 */
int proxy_h2_on_stream_close_callback(nghttp2_session *session,
                                       int32_t stream_id,
                                       uint32_t error_code,
                                       void *user_data);

/**
 * Called when nghttp2 wants to send data
 */
ssize_t proxy_h2_send_callback(nghttp2_session *session,
                                const uint8_t *data, size_t length,
                                int flags,
                                void *user_data);

/**
 * Called when nghttp2 wants to receive data
 */
ssize_t proxy_h2_recv_callback(nghttp2_session *session,
                                uint8_t *buf, size_t length,
                                int flags,
                                void *user_data);

// ============================================================================
// Backend Send Buffer Management (Bug Fix for WANT_WRITE/WANT_READ retry)
// ============================================================================

/**
 * Add data to backend send buffer (for WANT_WRITE/WANT_READ retry)
 * Mirrors HTTP/1.1 proxy_add_xmitcache() pattern
 *
 * @param backend_session Backend session
 * @param data Data to buffer (will be copied)
 * @param len Length of data
 * @return 0 on success, -1 on error
 */
int proxy_h2_backend_add_send_buffer(backend_h2_session_t *backend_session,
                                      const uint8_t *data, size_t len);

/**
 * Drain backend send buffer (retry pending sends)
 * Mirrors HTTP/1.1 proxy_xmit_cache() pattern
 * Called on EPOLLOUT events
 *
 * @param backend_session Backend session
 * @return 0 on success (buffer drained or partial send), -1 on fatal error
 */
int proxy_h2_backend_drain_send_buffer(backend_h2_session_t *backend_session);

/**
 * Destroy all send buffers for backend session
 * Called during session cleanup
 *
 * @param backend_session Backend session
 */
void proxy_h2_backend_destroy_send_buffer(backend_h2_session_t *backend_session);

/**
 * Handle backend EPOLLOUT event (retry pending sends)
 * Called from event loop when backend fd is writable
 *
 * @param pfe Backend proxy file descriptor entry
 * @return 0 on success, -1 on error
 */
int proxy_h2_handle_backend_writable(proxy_fd_ent_t *pfe);

#endif /* __SOCKPROXY_H2_H__ */
