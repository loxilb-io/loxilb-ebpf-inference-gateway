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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <stdatomic.h>
#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>   /* sockaddr_in / AF_INET ( real-peer-IP for XFF) */
#include <arpa/inet.h>    /* inet_ntop / ntohs ( X-Forwarded-* construction) */
#include <openssl/ssl.h>
#include <openssl/err.h>  /* ERR_get_error / ERR_error_string (TLS error logging) */

#include "sockproxy_h2.h"
#include "sockproxy_internal.h"
#include "sockproxy_no_ep.h"
#include "sockproxy.h"
#include "sockproxy_ai_security.h"
#include "sockproxy_in_ifindex.h"
#include "sockproxy_ai_admit.h"   /* the shared H1/H2 admission gate */
#include "sockproxy_refusal_mark.h" /* after the gate: the stage and request ID a refusal names */
#include "sockproxy_ai_gw.h"      /* settle-path ladder calls */
#include "sockproxy_pd.h"         /* dialect ops for usage extraction */
#include "sockproxy_json.h"
#include "sockproxy_mcp_capture.h"
#include "sockproxy_lb.h"
#define SP_MCP_PROXY_SELECTOR
#include "sockproxy_mcp_rr.h"
#include "sockproxy_h2_load.h"    /* per-stream bounded-load units */
#include "sockproxy_radix_route.h" /* non-P/D prefix routing, per pool */
#include "sockproxy_radix_cfg.h"   /* the pool's active radix state */
#include "sockproxy_l7policy.h" /* l7_route_dispatch (L7 content routing) */
#include "sockproxy_l7hdr_guard.h" /* same field guard as the H1 splice */
#include "notify.h"
#include "log.h"
#include "sockproxy_h1_hdr.h"         /* after log.h: it logs */
#include "sockproxy_fwd_for.h"        /* a rule's X-Forwarded-* (forwarded_for) */
#include "sockproxy_native_prio.h"       /* the body key and its rename */
#include "sockproxy_native_prio_note.h"  /* after log.h: it logs */

// HTTP/HTTPS Tracing Support (: Error Trace Emission)
#ifdef HAVE_HTTP_TRACE
#include "lxb_ring.h"
#include "lxb_trace_event.h"
#ifdef HAVE_HTTP_TRACE
#include "sockproxy_trace.h"
#endif

// Forward declarations for trace functions (defined in sockproxy.c)
extern uint64_t get_timestamp_ns(void);
extern void emit_trace_event(proxy_fd_ent_t *pfe, uint8_t event_type, uint32_t duration_us);
extern int is_tracing_enabled(void);
#endif

/* The rule a request is gated by (sockproxy_routing.c). */
proxy_epval_t *sp_route_gate_pool(proxy_map_ent_t *ent, const char *host, const char *path,
                                  const char *hdr_model, const char *body_model);
static int proxy_h2_send_ai_deny(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
    int status_code, int retry_after, int retry_body,
    const char *error_code, const char *error_msg, int stage);
/* The recording senders (check_local_answers.sh rule 1): a refusal takes its
 * deny record at its stage, an outage sets the stream's status for its
 * settle. Defined with proxy_h2_send_ai_deny below. */
static int h2_send_local_refusal(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream, int stage, int status_code, const char *model, const char *error_code, const char *error_msg);
static int h2_send_local_outage(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream, int status_code, const char *error_code, const char *error_msg);

/* The client-visible response record of one stream (sockproxy_http.c
 * resp_note_write_, through proxy_h2_note_stream_response): the
 * responses-by-status class count and, for a backend reply, the TTFB sample
 * from the request's END_STREAM. Once per stream. The HTTP/2 twins of
 * proxy_note_client_response and proxy_note_local_answer; check_local_answers.sh
 * rule 2 holds every note in this file to these two. */
static int
h2_note_backend_response(proxy_h2_stream_t *stream, uint16_t status)
{
  return proxy_h2_note_stream_response(stream, status, 1);
}
static int
h2_note_local_answer(proxy_h2_stream_t *stream, uint16_t status)
{
  return proxy_h2_note_stream_response(stream, status, 0);
}

// ============================================================================
// HTTP/2 BACKPRESSURE WATERMARKS (same pattern as HTTP/1.1)
// ============================================================================
// Design rationale:
//   - HTTP/1.1 uses 12MB HIGH / 4MB LOW for single stream
//   - HTTP/2 supports 100 concurrent streams (per SETTINGS_MAX_CONCURRENT_STREAMS)
//   - Scale limits accordingly: 50MB HIGH / 10MB LOW for multi-stream session
//   - Prevents OOM kills on AI/LLM workloads (100MB+ responses × 100 streams)
//
// Protection mechanism (identical to HTTP/1.1 cache-based backpressure):
//   1. total_response_buffer_size tracks all pending data_copy allocations
//   2. HIGH water (50MB) triggers backpressure → nghttp2 pauses backend reads
//   3. LOW water (10MB) releases backpressure → nghttp2 resumes backend reads
//   4. Client drains data naturally → total_response_buffer_size decreases
//
// Memory accounting:
//   - Each data_copy malloc(len) adds to total_response_buffer_size
//   - Each free(data_copy) subtracts from total_response_buffer_size
//   - Same pattern as HTTP/1.1's cache_total_size tracking
//
#define H2_SESSION_HIGH_WATER (50 * 1024 * 1024)  // 50MB - apply backpressure
#define H2_SESSION_LOW_WATER  (10 * 1024 * 1024)  // 10MB - resume reading

// ============================================================================
// PROMETHEUS METRICS - External global stats from sockproxy.c
// ============================================================================
// Declaration moved to sockproxy.h to avoid duplication

// ============================================================================
// Forward Declarations - External functions from sockproxy.c
// ============================================================================
int proxy_select_ep(proxy_fd_ent_t *pfe, void *inbuf, size_t insz, int *ep);
int proxy_setup_ep_connect(uint32_t epip, uint16_t epport, uint8_t protocol,
                            void *ssl_ctx, void **ssl, proxy_fd_ent_t *pfe,
                            const void *pp2hdr, int pp2len);
int is_endpoint_healthy(proxy_epval_t *tepval, int ep_idx);
int find_next_healthy_endpoint(proxy_epval_t *tepval, int start_idx);
int select_healthy_endpoint(proxy_epval_t *tepval, int algorithm_selection);
void circuit_breaker_record_failure(proxy_epval_t *tepval, int ep_index);
void circuit_breaker_record_success(proxy_epval_t *tepval, int ep_index);
#ifdef HAVE_DP_GPU_ROUTING
int chwbl_ring_lookup(chwbl_ring_t *ring, uint64_t hash);
uint64_t compute_prefix_hash(llm_prefix_key_t *key);
int extract_llm_prefix(const char *json_str, size_t json_len, llm_prefix_key_t *key);
#endif
conversation_mapping_t* get_conversation_mapping(proxy_map_ent_t *ent, const char *conv_id,
                                                 const proxy_epval_t *epv);
int store_conversation_endpoint(proxy_map_ent_t *ent, const char *conv_id, int ep_idx,
                                const proxy_epval_t *epv);

// ============================================================================
// Stream Management Helpers
// ============================================================================

/**
 * Find stream by ID in session's hash table
 */
static proxy_h2_stream_t*
find_stream(proxy_h2_session_t *session, int32_t stream_id)
{
  proxy_h2_stream_t *stream = NULL;
  
  if (!session || !session->streams) {
    return NULL;
  }
  
  HASH_FIND_INT(session->streams, &stream_id, stream);
  return stream;
}

/**
 * Create new stream and add to session
 */
static proxy_h2_stream_t*
create_stream(proxy_h2_session_t *session, int32_t stream_id)
{
  proxy_h2_stream_t *stream;
  
  if (!session) {
    log_error("[HTTP/2] create_stream: NULL session");
    return NULL;
  }
  
  // ============================================================================
  // STREAM BACKPRESSURE: Enforce max_concurrent_streams limit
  // Prevents DoS attacks from malicious/buggy clients ignoring SETTINGS
  // ============================================================================
  if (session->active_stream_count >= session->max_concurrent_streams) {
    log_error("[HTTP/2] Max concurrent streams (%d) reached, rejecting stream %d",
              session->max_concurrent_streams, stream_id);
    
    // Send RST_STREAM to client to reject the stream
    nghttp2_submit_rst_stream(session->session, NGHTTP2_FLAG_NONE,
                               stream_id, NGHTTP2_REFUSED_STREAM);
    nghttp2_session_send(session->session);
    
    return NULL;
  }
  
  // Allocate stream
  stream = calloc(1, sizeof(proxy_h2_stream_t));
  if (!stream) {
    log_error("[HTTP/2] Failed to allocate stream %d", stream_id);
    return NULL;
  }
  
  // Initialize fields
  stream->stream_id = stream_id;
  stream->state = H2_STREAM_IDLE;
  stream->backend_ep_idx = -1;
  stream->ai_gw_mode = session->pfe ? ((proxy_fd_ent_t *)session->pfe)->ai_gw_mode : 0;
  stream->created_ts = time(NULL);
  stream->last_activity_ts = stream->created_ts;
  
  // Add to hash table
  HASH_ADD_INT(session->streams, stream_id, stream);
  session->active_stream_count++;

  // METRICS: Track HTTP/2 stream creation (TIER 1, Metric #4)
  atomic_fetch_add(&global_stats.h2_total_streams, 1);

  return stream;
}

/* ==========================================================================
 * AI settle twins — the H1 parser charges token usage at body-complete /
 * SSE [DONE] and releases orphaned admission claims at teardown
 * (sockproxy_http.c). HTTP/2 responses flow through the backend-session
 * callbacks instead, so the same three obligations live here, per stream:
 * a response-tail window for usage extraction, a settle at backend stream
 * close, and a claim release when a stream dies before it settled.
 * ========================================================================== */

/* Release a stream's pending AI-deny response body, if any. The stream owns
 * the buffer nghttp2 reads asynchronously (see proxy_h2_send_ai_deny), so this
 * is the one place it is freed — covering both the normal drain and a client
 * that resets the denied stream before the read callback reaches EOF. */
static void proxy_h2_free_deny_body(proxy_h2_stream_t *stream);
static void h2_resp_relay_free(proxy_h2_session_t *client_session,
                               h2_resp_relay_t *r);

/* Sliding response-tail window: the usage object rides the final bytes of
 * a JSON body or the final SSE chunk (stream_options.include_usage). */
static void
proxy_h2_stream_tail_update(proxy_h2_stream_t *stream,
                            const uint8_t *data, size_t len)
{
  size_t keep = sizeof(stream->usage_tail);

  if (len >= keep) {
    memcpy(stream->usage_tail, data + (len - keep), keep);
    stream->usage_tail_len = (uint16_t)keep;
    return;
  }
  if ((size_t)stream->usage_tail_len + len > keep) {
    size_t drop = (size_t)stream->usage_tail_len + len - keep;
    memmove(stream->usage_tail, stream->usage_tail + drop,
            stream->usage_tail_len - drop);
    stream->usage_tail_len -= (uint16_t)drop;
  }
  memcpy(stream->usage_tail + stream->usage_tail_len, data, len);
  stream->usage_tail_len += (uint16_t)len;
}

/* Extract prompt/completion tokens from a stream's response-tail window using
 * the STREAM's resolved-pool dialect. Pure C (no control-plane entry), so it
 * is safe under PROXY_LOCK — the teardown collector relies on that. The pool
 * pointer is read here, never after the lock is dropped: a concurrent rule
 * delete can free it the instant the lock is released.
 *
 * Returns 1 when a dialect actually read a usage object, 0 when none was
 * readable. The distinction is NOT recoverable from *up/*uc: a usage object
 * reporting zero tokens and no usage object at all both leave them 0, and
 * only the latter is the accounting hole loxilb_ai_tokens_missing_total
 * reports. This is the H2 equivalent of H1's usage_consumed flag. */
static int
proxy_h2_stream_extract_usage(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                              int *up, int *uc)
{
  *up = 0;
  *uc = 0;
  if (!pfe || !stream || stream->usage_tail_len == 0)
    return 0;
  /* Same dialect resolution as the H1 proxy_usage_ops: P/D rules carry
   * their engine dialect on the epval; plain AI-gateway rules fall back
   * to the plain-LB profile. The pool is the STREAM's resolved pool —
   * pfe->epv is connection-scoped and holds whichever pool the LATEST
   * stream resolved, which on a multi-model connection is not this one. */
  proxy_epval_t *epv = stream->route_epv
                           ? (proxy_epval_t *)stream->route_epv
                           : (proxy_epval_t *)pfe->epv;
  const pd_dialect_ops_t *uops =
    (epv && epv->pd_ops) ? epv->pd_ops : &pd_dialect_plain;
  if (uops->extract_usage)
    return uops->extract_usage(pfe, stream->usage_tail,
                               stream->usage_tail_len, up, uc) == 0;
  return 0;
}

/* Settle an admitted stream: extract usage from the tail window, charge the
 * ladder (releasing the admission claim in the same call) and record the
 * request. result stays NULL on the consume call — a completed response is
 * never interrupted; an exceeded quota denies the NEXT request at the gate. */
static void
proxy_h2_settle_stream(proxy_h2_session_t *session, proxy_h2_stream_t *stream)
{
  proxy_fd_ent_t *pfe = session ? (proxy_fd_ent_t *)session->pfe : NULL;
  int up = 0, uc = 0;

  if (!stream || !(stream->ai_admitted || stream->ai_unmetered) ||
      stream->usage_consumed)
    return;
  stream->usage_consumed = 1;

  int usage_read = proxy_h2_stream_extract_usage(pfe, stream, &up, &uc);

  llb_ai_token_quota_consume(stream->tenant_id, stream->effective_model,
                             stream->auth_user_id, stream->auth_key_id,
                             stream->svc_ident, up, uc, 0,
                             (int)stream->usage_reserved_toks,
                             stream->usage_res_epoch,
                             stream->request_id, notify_worker_id(),
                             (int)stream->auth_src, stream->auth_net_identity,
                             NULL, sp_corr_rec(&stream->corr));
  stream->usage_reserved_toks = 0;
  stream->usage_res_epoch = 0;

  int64_t latency_ms = 0;
  if (stream->admit_mono_ns) {
    uint64_t now = get_timestamp_ns();
    if (now > stream->admit_mono_ns)
      latency_ms = (int64_t)((now - stream->admit_mono_ns) / 1000000ULL);
  }
  /* A request record is emitted ONLY when the response actually progressed,
   * which here means a backend :status was captured for this stream, or the
   * gateway answered it with an outage status (h2_send_local_outage). A
   * stream torn down before that — a client RST_STREAM mid-flight, a backend
   * that died before answering — releases its reservation and is charged
   * whatever arrived, but it never completed a response and must not be
   * counted as one.
   *
   * This is the same rule its three siblings already keep, and it is the
   * reason none of them carries a status fallback: the H1 non-SSE recorder
   * is gated on `metric_response_status != 0`, the H1 SSE recorder only runs
   * once headers have been seen, and the connection-teardown sweep over
   * these very streams emits its record under `if (e->status > 0)`. A
   * fabricated 200 here would add a phantom served request to
   * loxilb_ai_requests_total{outcome="completed"} and pull the served-latency
   * histogram toward the abort interval — precisely the distortion the
   * denial recorder keeps out of that histogram by design. */
  int status = stream->metric_response_status;
  if (status > 0) {
    llb_ai_record_request(stream->tenant_id, stream->effective_model, status,
                          latency_ms, up, uc, 0, 0, "",
                          stream->request_id, stream->auth_user_id,
                          stream->auth_key_id, stream->svc_ident, stream->response_is_sse,
                          notify_worker_id(),
                          pfe ? pfe->l7_peer_ip : "",
                          stream->l7_origin_ip,
                          (int)stream->l7_trusted_hops,
                          (int)stream->auth_src, stream->auth_net_identity,
                          (int)stream->adm_priority,
                          AI_GW_CLASS_INFO(stream->adm_class_set, stream->adm_class,
                                           stream->adm_objective_denied,
                                           stream->adm_hint_not_applied),
                          stream->adm_objective, sp_corr_rec(&stream->corr));

    /* The same accounting hole the H1 paths report: this response was recorded
     * as completed and no dialect read a usage object out of it, so it was
     * charged nothing and — without this — reported nothing either. Gated on a
     * 2xx (see proxy_status_is_2xx). Inside the status guard for the same
     * reason the sweep keeps it there: a stream with no backend status never
     * completed a response, so it is a release, not an accounting hole.
     * Charges nothing, by decision and not by omission — the same settled
     * answer the H1 reporters carry. */
    if (!usage_read && proxy_status_is_2xx(status)) {
      /* H2_STREAM_CLOSE rather than RESPONSE_COMPLETE: destroy_stream runs the
       * same close for a response that finished and for one aborted after its
       * 2xx headers, and nghttp2's error code is not plumbed this far, so the
       * boundary is all this site can honestly claim. */
      llb_ai_record_usage_missing(stream->tenant_id, stream->effective_model,
                                  LLB_AI_UMISS_H2_STREAM_CLOSE);
      log_debug("[AI_TOKENS][HTTP/2] stream=%d response completed with no usage "
               "object tenant=%s model=%s reason=%s (reported, not charged)",
               stream->stream_id, stream->tenant_id, stream->effective_model,
               LLB_AI_UMISS_H2_STREAM_CLOSE);
    }
  }

  /* status=0 names the release-only settle explicitly, so the log says which
   * of the two shapes ran instead of leaving it to be inferred from a 200
   * that no backend ever sent. */
  log_debug("[AI_TOKENS][HTTP/2] stream=%d prompt=%d completion=%d status=%d",
           stream->stream_id, up, uc, status);
}

/* Collect the connection's un-settled admitted/keyless streams for a deferred
 * settle at teardown (see the header contract on h2_inflight_settle_t). Usage
 * is extracted here — under the caller's PROXY_LOCK, because the stream's pool
 * is only guaranteed alive while the lock is held — and the identity is copied
 * out so the caller can emit the control-plane charge/record after unlocking.
 * Each collected stream is marked settled so a later close cannot double it. */
int
proxy_h2_collect_inflight_settles(proxy_fd_ent_t *pfe,
                                   h2_inflight_settle_t **out)
{
  proxy_h2_session_t *sess = pfe ? pfe->h2_session : NULL;
  proxy_h2_stream_t *stream, *tmp;
  h2_inflight_settle_t *list;
  int cap, n = 0;

  *out = NULL;
  if (!sess || sess->active_stream_count <= 0)
    return 0;

  cap = sess->active_stream_count;
  list = calloc((size_t)cap, sizeof(*list));
  if (!list) {
    /* Never silently drop: the reservations these streams hold will strand
     * until the quota window rolls, which the operator should be able to see. */
    log_error("[AI_TOKENS][HTTP/2] teardown settle: OOM for %d stream(s) — "
              "their reservations will self-heal only at window roll", cap);
    return 0;
  }

  HASH_ITER(hh, sess->streams, stream, tmp) {
    int up = 0, uc = 0;
    h2_inflight_settle_t *e;

    if (!(stream->ai_admitted || stream->ai_unmetered) ||
        stream->usage_consumed)
      continue;
    if (n >= cap)   /* active_stream_count is authoritative; guard regardless */
      break;
    stream->usage_consumed = 1;

    int usage_read = proxy_h2_stream_extract_usage(pfe, stream, &up, &uc);

    e = &list[n++];
    /* Reported by the caller after PROXY_LOCK drops, like the charge: the
     * recorder crosses into the control plane. 2xx-gated here rather than at
     * the emit, so the decision is made once, beside the extraction it
     * depends on. */
    e->usage_missing = !usage_read &&
                       proxy_status_is_2xx(stream->metric_response_status);
    snprintf(e->tenant, sizeof(e->tenant), "%s", stream->tenant_id);
    snprintf(e->model, sizeof(e->model), "%s", stream->effective_model);
    snprintf(e->user, sizeof(e->user), "%s", stream->auth_user_id);
    snprintf(e->key, sizeof(e->key), "%s", stream->auth_key_id);
    snprintf(e->svc_ident, sizeof(e->svc_ident), "%s", stream->svc_ident);
    snprintf(e->request_id, sizeof(e->request_id), "%s", stream->request_id);
    /* Copied here, under the lock, exactly as the identity above: the record
     * is emitted once PROXY_LOCK is dropped, by which time this stream has
     * been freed and its connection may have been too. */
    snprintf(e->client_ip, sizeof(e->client_ip), "%s", pfe->l7_peer_ip);
    snprintf(e->origin_ip, sizeof(e->origin_ip), "%s", stream->l7_origin_ip);
    e->trusted_hops = (int)stream->l7_trusted_hops;
    e->auth_src = (int)stream->auth_src;
    snprintf(e->net_identity, sizeof(e->net_identity), "%s",
             stream->auth_net_identity);
    e->priority = (int)stream->adm_priority;
    e->class_info = AI_GW_CLASS_INFO(stream->adm_class_set, stream->adm_class,
                                     stream->adm_objective_denied,
                                     stream->adm_hint_not_applied);
    snprintf(e->objective, sizeof(e->objective), "%s", stream->adm_objective);
    sp_corr_export(&stream->corr, &e->corr);
    e->response_is_sse = stream->response_is_sse;
    e->prompt_toks = up;
    e->complet_toks = uc;
    e->reserved_toks = (int)stream->usage_reserved_toks;
    e->res_epoch = stream->usage_res_epoch;
    e->status = stream->metric_response_status > 0
                    ? stream->metric_response_status : 0;
    e->latency_ms = 0;
    if (stream->admit_mono_ns) {
      uint64_t now = get_timestamp_ns();
      if (now > stream->admit_mono_ns)
        e->latency_ms = (int64_t)((now - stream->admit_mono_ns) / 1000000ULL);
    }
    stream->usage_reserved_toks = 0;
    stream->usage_res_epoch = 0;
  }

  if (n == 0) {
    free(list);
    return 0;
  }
  *out = list;
  return n;
}

/* Release a stream's memory and unlink it from the session. Pure C — no
 * control-plane entry — so it is safe with PROXY_LOCK held. Settling is the
 * CALLER's business: destroy_stream() settles first (nghttp2's stream-close
 * path), while the teardown path in proxy_h2_cleanup_session() must NOT,
 * because proxy_pdestroy has already collected those settles for deferred
 * emission and the charge call would re-enter the non-recursive lock. */
static void
h2_stream_free(proxy_h2_session_t *session, proxy_h2_stream_t *stream)
{
  if (!session || !stream) {
    return;
  }

  /* The stream's capacity unit: this free runs for every stream end
   * (response complete, client reset, session teardown), so this is the
   * release that always runs. Idempotent with the refusal path. */
  fc_permit_release(&stream->fc);
  fc_permit_unbind(&stream->fc);
  backend_h2_session_t *bridge, *bridge_tmp;
  HASH_ITER(hh,session->backend_sessions,bridge,bridge_tmp) {
    if (!bridge->bridge_h1) continue;
    stream_mapping_t *m=NULL;HASH_FIND_INT(bridge->stream_map,&stream->stream_id,m);
    if (m) {bridge->bridge_cancelled=1;shutdown(bridge->backend_fd,SHUT_RDWR);}
  }

  /* Release the AI-deny response body if the stream still owns one (a client
   * reset before nghttp2 drained it never reached the read callback's EOF). */
  proxy_h2_free_deny_body(stream);

  /* Release the backend response relay (queued chunks, stored trailers)
   * and return its unsent bytes to the session budget. nghttp2 runs the
   * relay provider only for open streams, so nothing reads it after this
   * point: the stream close callback runs once nghttp2 has detached the
   * DATA item, and proxy_h2_cleanup_session frees streams right before
   * deleting the session. */
  h2_resp_relay_free(session, &stream->resp);

  // Free data buffer if allocated
  if (stream->data_buf) {
    free(stream->data_buf);
    stream->data_buf = NULL;
  }

  // Free prefix_key if allocated
  if (stream->prefix_key) {
    free(stream->prefix_key);
    stream->prefix_key = NULL;
  }
  radix_req_free(&stream->radix_req);   /* the stream's prefix-routing key */

  // Free request headers if allocated (pattern from backend response headers cleanup)
  if (stream->request_headers) {
    for (size_t i = 0; i < stream->request_headers_count; i++) {
      free((void *)stream->request_headers[i].name);
      free((void *)stream->request_headers[i].value);
    }
    free(stream->request_headers);
    stream->request_headers = NULL;
  }

  // Remove from hash table
  HASH_DEL(session->streams, stream);
  session->active_stream_count--;

  /* After every settle read of it (destroy_stream settles before this, and a
   * teardown collects its settles before freeing the streams). */
  sp_pool_hold(&stream->route_epv, NULL);

  // Free stream structure
  free(stream);
}

/**
 * Destroy stream and remove from session
 */
static void
destroy_stream(proxy_h2_session_t *session, proxy_h2_stream_t *stream)
{
  if (!session || !stream) {
    return;
  }

  /* AI settle on teardown: the CLIENT stream is the settle unit and this
   * is the one close that always fires for it. The backend-side stream
   * close (proxy_h2_backend_on_stream_close_callback) also settles, but it
   * races the client close — nghttp2 destroys the client stream as soon as
   * the client's END_STREAM is acknowledged, which for a complete exchange
   * beats the backend close, and once find_stream() can no longer reach the
   * client stream the backend-side settle silently no-ops. Settling here
   * makes metering happen exactly once (usage_consumed guards the double)
   * for every admitted OR keyless stream, no matter which close wins:
   *   - a completed response has its usage in the tail window → charged;
   *   - a genuine abort has whatever arrived (usually nothing) charged and,
   *     for admitted streams, the admission reservation released — the same
   *     hand-back the previous abort-only block did, now never skipped. */
  proxy_h2_settle_stream(session, stream);

  h2_stream_free(session, stream);
}

/**
 * Append data to stream buffer (reallocate if needed)
 */
static int
append_stream_data(proxy_h2_stream_t *stream, const uint8_t *data, size_t len)
{
  if (!stream || !data || len == 0) {
    return -1;
  }
  
  // Check if reallocation needed
  size_t required = stream->data_len + len;
  if (required > stream->data_capacity) {
    // Grow buffer (double size or fit required, whichever is larger)
    size_t new_capacity = stream->data_capacity * 2;
    if (new_capacity < required) {
      new_capacity = required;
    }
    
    // Limit maximum buffer size to prevent memory exhaustion
    #define MAX_STREAM_DATA_SIZE (16 * 1024 * 1024)  // 16MB per stream
    if (new_capacity > MAX_STREAM_DATA_SIZE) {
      log_error("[HTTP/2] Stream %d buffer overflow (requested %zu bytes, max %d)",
                stream->stream_id, new_capacity, MAX_STREAM_DATA_SIZE);
      return -1;
    }
    
    uint8_t *new_buf = realloc(stream->data_buf, new_capacity);
    if (!new_buf) {
      log_error("[HTTP/2] Failed to reallocate stream %d buffer (%zu bytes)",
                stream->stream_id, new_capacity);
      return -1;
    }
    
    stream->data_buf = new_buf;
    stream->data_capacity = new_capacity;
  }
  
  // Append data
  memcpy(stream->data_buf + stream->data_len, data, len);
  stream->data_len += len;
  stream->last_activity_ts = time(NULL);
  
  return 0;
}

// ============================================================================
// nghttp2 Callbacks
// ============================================================================

/* A request header block has begun on the client session: arm the
 * header-completion deadline (cleared on END_HEADERS in
 * proxy_h2_on_frame_recv_callback). Only header blocks are timed, so DATA,
 * PING and WINDOW_UPDATE frames of a live stream never arm it. */
static int
proxy_h2_on_begin_headers_callback(nghttp2_session *session,
                                   const nghttp2_frame *frame,
                                   void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;

  (void)session;
  /* Header blocks are contiguous on a connection: one beginning means the
   * last one ended, completed or reset. So every block starts its own clock,
   * never inheriting the start of one that never reached END_HEADERS. */
  if (pfe)
    proxy_hdr_arm(pfe, time(NULL), frame->hd.stream_id);
  return 0;
}

/**
 * Called when a complete frame is received
 */
int
proxy_h2_on_frame_recv_callback(nghttp2_session *session,
                                 const nghttp2_frame *frame,
                                 void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  
  if (!pfe || !pfe->h2_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *h2_sess = pfe->h2_session;
  
  h2_sess->frames_recv++;
  
  switch (frame->hd.type) {
  case NGHTTP2_HEADERS:
    if (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS) {
      proxy_h2_stream_t *stream = find_stream(h2_sess, frame->hd.stream_id);
      if (stream) {
        stream->headers_complete = 1;
        stream->state = H2_STREAM_OPEN;
      }
      /* (H2 parity): a complete HEADERS frame arrived — clear the connection-level
       * header-accumulation anchor so the tcp_inspect deadline (checked in the H2 client-data
       * branch of proxy_run) no longer fires once real request headers have been received. */
      sp_hdr_disarm(&pfe->l7_hdr);
      /* (H2 parity): arm the member-data idle baseline now that the request HEADERS are
       * complete and the request is about to be relayed to the member. Mirrors the H1 site in
       * sockproxy_http.c: the idle pass (sockproxy_health.c) only evaluates when last_activity>0, but
       * last_activity was historically set ONLY for sticky sessions, so a plain L7 FORWARD never armed
       * the timeoutMemberData deadline and a slow/blackhole member ran the full backend delay. Gated on
 * the SAME condition the idle pass uses (has_l7_policy + timeout_member_data_ms>0) so it is
 * a pure no-op for the AI peer / un-configured listeners. */
      {
        proxy_map_ent_t *l7ent = (proxy_map_ent_t *)pfe->head;
        if (l7ent && l7_policy_on(l7ent) && l7ent->arg_ptr &&
            l7ent->arg_ptr->timeout_member_data_ms > 0 && pfe->last_activity == 0) {
          pfe->last_activity = time(NULL);
        }
      }
    }
    
    if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
      proxy_h2_stream_t *stream = find_stream(h2_sess, frame->hd.stream_id);
      if (stream) {
        stream->data_complete = 1;
        stream->state = H2_STREAM_HALF_CLOSED;
        /* The request is whole: the TTFB base, as the HTTP/1.1 capture at
         * its message end (handle_on_message_complete). */
        stream->metric_req_start_ns = get_timestamp_ns();
      }
    }
    break;

  case NGHTTP2_DATA:
    if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
      proxy_h2_stream_t *stream = find_stream(h2_sess, frame->hd.stream_id);
      if (stream) {
        stream->data_complete = 1;
        stream->state = H2_STREAM_HALF_CLOSED;
        stream->metric_req_start_ns = get_timestamp_ns();
      }
    }
    break;
    
  case NGHTTP2_SETTINGS:
    break;
    
  case NGHTTP2_GOAWAY:
    log_warn("[HTTP/2] GOAWAY received: last_stream=%d, error=0x%x",
             frame->goaway.last_stream_id, frame->goaway.error_code);
    h2_sess->goaway_recv = 1;
    break;
    
  default:
    break;
  }
  
  return 0;
}

/**
 * Called when a header name-value pair is received
 */
int
proxy_h2_on_header_callback(nghttp2_session *session,
                             const nghttp2_frame *frame,
                             const uint8_t *name, size_t namelen,
                             const uint8_t *value, size_t valuelen,
                             uint8_t flags,
                             void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  
  if (!pfe || !pfe->h2_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *h2_sess = pfe->h2_session;
  
  // Only process HEADERS frames for request headers
  if (frame->hd.type != NGHTTP2_HEADERS) {
    return 0;
  }
  
  // Find or create stream
  proxy_h2_stream_t *stream = find_stream(h2_sess, frame->hd.stream_id);
  if (!stream) {
    stream = create_stream(h2_sess, frame->hd.stream_id);
    if (!stream) {
      log_error("[HTTP/2] Failed to create stream %d", frame->hd.stream_id);
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  }
  
  proxy_epval_t *mcp_pool0 = sp_pool_first(pfe->head);
  if (mcp_pool0 && mcp_pool0->mcp_stateless) {
    if (stream->response_sent) return 0;
    /* These operands are used for selection, while the original HPACK fields
     * are forwarded. Never select from a truncated prefix of the request. */
    int pseudo_oversize =
      (namelen==7 && !memcmp(name,":method",7) && valuelen>=sizeof(stream->method)) ||
      (namelen==5 && !memcmp(name,":path",5) &&
       (valuelen>=sizeof(stream->path) || valuelen>=sizeof(pfe->request_path) ||
        valuelen>=sizeof(pfe->url_path))) ||
      (namelen==10 && !memcmp(name,":authority",10) &&
       (valuelen>=sizeof(stream->authority) || valuelen>=sizeof(pfe->host_url)));
    if (pseudo_oversize) {
      h2_send_local_refusal(pfe, stream, AI_GW_STAGE_FRAMING, 413,
                            stream->effective_model,"mcp_routing_operand_too_large",
                            "MCP routing operands must fit without truncation");
      stream->response_sent=1;
      return 0;
    }
    size_t total=namelen+valuelen;
    for (size_t i=0; i<stream->request_headers_count; i++)
      total+=stream->request_headers[i].namelen+stream->request_headers[i].valuelen;
    if (stream->request_headers_count>=256 || total>128U*1024U) {
      h2_send_local_refusal(pfe, stream, AI_GW_STAGE_FRAMING, 413,
                            stream->effective_model,"mcp_headers_too_large",
                            "MCP request headers exceed the buffered validation limit");
      stream->response_sent=1;
      return 0;
    }
  }

  // Parse header (store important ones for backward compatibility and quick access)
  #define HEADER_MATCHES(hdr) (namelen == strlen(hdr) && memcmp(name, hdr, namelen) == 0)

  if (HEADER_MATCHES(":method")) {
    snprintf(stream->method, sizeof(stream->method), "%.*s", (int)valuelen, value);
  } else if (HEADER_MATCHES(":path")) {
    snprintf(stream->path, sizeof(stream->path), "%.*s", (int)valuelen, value);
  } else if (HEADER_MATCHES(":authority")) {
    snprintf(stream->authority, sizeof(stream->authority), "%.*s", (int)valuelen, value);
  } else if (HEADER_MATCHES("content-type")) {
    if (stream->content_type_count < 2) stream->content_type_count++;
    snprintf(stream->content_type, sizeof(stream->content_type), "%.*s", (int)valuelen, value);
  } else if (HEADER_MATCHES("x-conversation-id")) {
    snprintf(stream->conversation_id, sizeof(stream->conversation_id), "%.*s", (int)valuelen, value);
    stream->has_conv_id = 1;
  } else if (HEADER_MATCHES("x-request-id")) {
    /* Adopted as the stream's correlation key, as the H1 parser adopts it;
     * a stream without one is given an ID at the gate. */
    snprintf(stream->request_id, sizeof(stream->request_id), "%.*s", (int)valuelen, value);
  } else if (HEADER_MATCHES("x-api-key")) {
    /* Credentials are stream state, never connection state: concurrent H2
     * streams may carry different tenants.  An oversized value is cleared so
     * a required policy treats it exactly like a missing credential. */
    ai_security_copy_api_key(stream->x_api_key_raw,
                             sizeof(stream->x_api_key_raw), value, valuelen);
  } else if (HEADER_MATCHES("authorization")) {
    /* The JWT arm's credential, stream state for the same reason as the
     * API key above. nghttp2 delivers the HPACK-decoded value whole, so no
     * fragment reassembly is needed here — but the H1 oversize contract is
     * kept: a value beyond the cap is dropped and flagged, so the JWT arm
     * refuses it as an invalid token instead of validating a prefix. */
    if (valuelen < sizeof(stream->bearer_raw)) {
      memcpy(stream->bearer_raw, value, valuelen);
      stream->bearer_raw[valuelen] = '\0';
      stream->bearer_oversize = 0;
    } else {
      stream->bearer_raw[0] = '\0';
      stream->bearer_oversize = 1;
    }
  } else if (HEADER_MATCHES("x-model")) {
    snprintf(stream->x_model_header, sizeof(stream->x_model_header),
             "%.*s", (int)valuelen, value);
  } else if (sp_obj_hint_which((const char *)name, namelen) != SP_OBJ_NOT) {
    /* The objective the request asks for, by name. A header field is one
     * whole value here; the new name wins over the deprecated one. */
    sp_obj_hint_name(&stream->obj_hint);
    sp_obj_hint_val(&stream->obj_hint,
                    sp_obj_hint_which((const char *)name, namelen),
                    (const char *)value, valuelen);
  }

  /* traceparent / x-client-session-id for the stream's audit records. An
   * HPACK field is one whole value. A trailer is not a request header. */
  if (frame->headers.cat == NGHTTP2_HCAT_REQUEST)
    sp_corr_value(&stream->corr, sp_corr_field((const char *)name, namelen),
                  (const char *)value, valuelen);

  // append into the bounded generic L7 header/cookie store on
  // the per-connection pfe — H1/H2 PARITY with handle_header_val. This
  // is the SAME store l7_policy_evaluate (Plan 03/04) reads, so HTTP/2 requests
  // match arbitrary HEADER/COOKIE conditions exactly like HTTP/1.1. nghttp2's
  // name/value are length-delimited (not NUL-terminated), so use the _n helper;
  // the store is bounded (overflow dropped). Distinct from stream->request_headers
  // below (that is the per-stream forward buffer; this is the per-connection
  // match-operand store consumed by the L7 engine).
  //
  // The forwarding chain rides the same helper, and so is parsed by the one
  // parser on both protocols — but it is captured into THIS STREAM's list,
  // not the connection's. Requests are forwarded only once the whole receive
  // buffer has been parsed, so a connection-level list would by then hold
  // every request in that buffer, and the first one spliced would be given
  // the last one's chain to carry and be attributed to its sender.
  l7_store_header_n(pfe, &stream->l7_inbound_hops,
                    (const char *)name, namelen,
                    (const char *)value, valuelen);

  // ============================================================================
  // GENERIC HEADER STORAGE: Store ALL headers for protocol transparency (gRPC)
  // Pattern mirrors backend response header collection (line 618-706)
  // ============================================================================

  // Allocate header storage if needed
  if (!stream->request_headers) {
    stream->request_headers_capacity = 16;  // Initial capacity
    stream->request_headers = calloc(stream->request_headers_capacity, sizeof(nghttp2_nv));
    if (!stream->request_headers) {
      log_error("[HTTP/2] Stream %d: Failed to allocate request header storage", frame->hd.stream_id);
      return NGHTTP2_ERR_NOMEM;
    }
    stream->request_headers_count = 0;
  }

  // Grow storage if needed
  if (stream->request_headers_count >= stream->request_headers_capacity) {
    size_t new_capacity = stream->request_headers_capacity * 2;
    nghttp2_nv *new_headers = realloc(stream->request_headers,
                                       new_capacity * sizeof(nghttp2_nv));
    if (!new_headers) {
      log_error("[HTTP/2] Stream %d: Failed to grow request header storage", frame->hd.stream_id);
      return NGHTTP2_ERR_NOMEM;
    }
    stream->request_headers = new_headers;
    stream->request_headers_capacity = new_capacity;
  }

  // Store header (copy name and value since nghttp2 may reuse buffers)
  nghttp2_nv *nv = &stream->request_headers[stream->request_headers_count];

  // Allocate and copy name
  nv->name = malloc(namelen);
  if (!nv->name) {
    return NGHTTP2_ERR_NOMEM;
  }
  memcpy(nv->name, name, namelen);
  nv->namelen = namelen;

  // Allocate and copy value
  nv->value = malloc(valuelen);
  if (!nv->value) {
    free((void *)nv->name);
    return NGHTTP2_ERR_NOMEM;
  }
  memcpy(nv->value, value, valuelen);
  nv->valuelen = valuelen;
  nv->flags = NGHTTP2_NV_FLAG_NONE;
  stream->request_headers_count++;
  
  return 0;
}

/**
 * Called when DATA chunk is received
 */
int
proxy_h2_on_data_chunk_recv_callback(nghttp2_session *session,
                                      uint8_t flags,
                                      int32_t stream_id,
                                      const uint8_t *data,
                                      size_t len,
                                      void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  
  if (!pfe || !pfe->h2_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *h2_sess = pfe->h2_session;
  
  // Find stream
  proxy_h2_stream_t *stream = find_stream(h2_sess, stream_id);
  if (!stream) {
    log_error("[HTTP/2] DATA chunk for non-existent stream %d", stream_id);
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_epval_t *mcp_pool0 = sp_pool_first(pfe->head);
  if (mcp_pool0 && mcp_pool0->mcp_stateless) {
    if (stream->response_sent) return 0;
    if (len > SP_MCP_PROXY_BODY_MAX - stream->data_len) {
      h2_send_local_refusal(pfe, stream, AI_GW_STAGE_FRAMING, 413,
                            stream->effective_model, "mcp_body_too_large",
                            "MCP request exceeds the buffered validation limit");
      stream->response_sent = 1;
      return 0;
    }
  }
  // Append data to stream buffer
  if (append_stream_data(stream, data, len) < 0) {
    log_error("[HTTP/2] Failed to append data to stream %d", stream_id);
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  h2_sess->data_recv += len;
  
  return 0;
}

/**
 * Called when stream is closed
 */
int
proxy_h2_on_stream_close_callback(nghttp2_session *session,
                                   int32_t stream_id,
                                   uint32_t error_code,
                                   void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  
  if (!pfe || !pfe->h2_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *h2_sess = pfe->h2_session;  

  /* A stream reset inside its header block never reaches END_HEADERS: its
   * clock stops with it, or it would charge the live requests after it. */
  if (sp_hdr_armed(&pfe->l7_hdr) &&
      __atomic_load_n(&pfe->l7_hdr.stream, __ATOMIC_RELAXED) == stream_id)
    sp_hdr_disarm(&pfe->l7_hdr);
  
  // Find and destroy stream
  proxy_h2_stream_t *stream = find_stream(h2_sess, stream_id);
  if (stream) {
    stream->state = H2_STREAM_CLOSED;
    destroy_stream(h2_sess, stream);
  }
  
  return 0;
}

/**
 * Called when nghttp2 wants to send data
 */
ssize_t
proxy_h2_send_callback(nghttp2_session *session,
                        const uint8_t *data, size_t length,
                        int flags,
                        void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  ssize_t rv;
  
  if (!pfe) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  if (pfe->ssl) {
    // Send via SSL
    rv = SSL_write(pfe->ssl, data, length);
    if (rv <= 0) {
      int ssl_err = SSL_get_error(pfe->ssl, rv);
      if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ) {
        return NGHTTP2_ERR_WOULDBLOCK;
      }
      
      // Handle streaming errors gracefully (critical for gRPC)
      if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        // Peer closed connection cleanly during stream
        log_debug("[HTTP/2] SSL connection closed by peer during stream (fd=%d)", pfe->fd);
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      
      if (ssl_err == SSL_ERROR_SYSCALL) {
        // Socket error - log errno for diagnosis
        if (errno == EPIPE || errno == ECONNRESET) {
          log_debug("[HTTP/2] SSL connection reset during stream (fd=%d, errno=%d: %s)", 
                    pfe->fd, errno, strerror(errno));
        } else {
          log_error("[HTTP/2] SSL_write SYSCALL error (fd=%d, errno=%d: %s)", 
                    pfe->fd, errno, strerror(errno));
        }
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      
      log_error("[HTTP/2] SSL_write failed: %d (fd=%d)", ssl_err, pfe->fd);
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  } else {
    // Send via plain TCP
    rv = send(pfe->fd, data, length, MSG_NOSIGNAL);
    if (rv < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return NGHTTP2_ERR_WOULDBLOCK;
      }
      log_error("[HTTP/2] send failed: %s", strerror(errno));
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  }
  
  if (pfe->h2_session) {
    pfe->h2_session->frames_sent++;
    pfe->h2_session->data_sent += rv;
  }

  // Update statistics counters (transmit direction)
  pfe_ent_accouting(pfe, rv, 1);

  return rv;
}

/**
 * Called when nghttp2 wants to receive data
 */
ssize_t
proxy_h2_recv_callback(nghttp2_session *session,
                        uint8_t *buf, size_t length,
                        int flags,
                        void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  ssize_t rv;
  
  if (!pfe) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  if (pfe->ssl) {
    rv = SSL_read(pfe->ssl, buf, length);
    if (rv <= 0) {
      int ssl_err = SSL_get_error(pfe->ssl, rv);
      if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
        return NGHTTP2_ERR_WOULDBLOCK;
      }
      
      // Handle streaming errors gracefully (critical for gRPC)
      if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        // Peer closed connection cleanly during stream
        log_debug("[HTTP/2] SSL connection closed by peer during receive (fd=%d)", pfe->fd);
        return 0;  // Return 0 to signal EOF to nghttp2
      }
      
      if (ssl_err == SSL_ERROR_SYSCALL) {
        // Socket error - log errno for diagnosis
        if (rv == 0) {
          // EOF without close_notify (common in gRPC)
          log_debug("[HTTP/2] SSL connection closed abruptly (fd=%d)", pfe->fd);
          return 0;  // Return 0 to signal EOF
        }
        if (errno == EPIPE || errno == ECONNRESET) {
          log_debug("[HTTP/2] SSL connection reset during receive (fd=%d, errno=%d: %s)", 
                    pfe->fd, errno, strerror(errno));
        } else {
          log_error("[HTTP/2] SSL_read SYSCALL error (fd=%d, errno=%d: %s)", 
                    pfe->fd, errno, strerror(errno));
        }
        return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      
      log_error("[HTTP/2] SSL_read failed: %d (fd=%d)", ssl_err, pfe->fd);
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  } else {
    rv = recv(pfe->fd, buf, length, 0);
    if (rv < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return NGHTTP2_ERR_WOULDBLOCK;
      }
      log_error("[HTTP/2] recv failed: %s", strerror(errno));
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  }

  if (rv == 0) {
    return NGHTTP2_ERR_EOF;
  }

  return rv;
}

// ============================================================================
// Backend HTTP/2 Session Management (Transit Mode)
// ============================================================================

/* ==========================================================================
 * Backend -> client response relay (h2_resp_relay_t, sockproxy_h2.h)
 *
 * One data provider per client stream drains a chunk queue filled by the
 * backend DATA callback. The provider is submitted once with END_STREAM,
 * resumed as chunks arrive, and defers while the queue is empty. Once the
 * backend's END_STREAM has been seen and the queue is drained it sets EOF,
 * which ends the stream, or EOF with NO_END_STREAM plus
 * nghttp2_submit_trailer when the backend sent trailers.
 *
 * Why not one nghttp2_submit_data per chunk (the previous design): nghttp2
 * keeps one DATA item per stream and refuses a second with
 * NGHTTP2_ERR_DATA_EXIST until the first reaches EOF, so a chunk that
 * arrived while the client's window was closed failed the callback. Its
 * END_STREAM also never reached the client, because every provider ended
 * at EOF without END_STREAM and an empty END_STREAM DATA frame was never
 * relayed. Trailers submitted with nghttp2_submit_headers could go out
 * before still-pending DATA, since nghttp2 sends HEADERS ahead of DATA.
 * ========================================================================== */

static void
h2_resp_nv_free(nghttp2_nv *nv, size_t count)
{
  if (!nv) {
    return;
  }
  for (size_t i = 0; i < count; i++) {
    free(nv[i].name);
    free(nv[i].value);
  }
  free(nv);
}

/* Free the collected header fields of the HEADERS frame just handled. The
 * header callback appends to this array, so it must be emptied after each
 * frame, or the next frame (a final response after a 1xx, or the trailers)
 * would be relayed with the previous frame's fields prepended. */
static void
h2_mapping_clear_resp_headers(stream_mapping_t *mapping)
{
  if (!mapping->response_headers) {
    return;
  }
  for (size_t i = 0; i < mapping->response_headers_count; i++) {
    free(mapping->response_headers[i].name);
    free(mapping->response_headers[i].value);
  }
  mapping->response_headers_count = 0;
}

/* Put the admission headers on an admitted stream's final response, in
 * place of any fields of the same names the backend sent. */
static void
h2_expose_admission(stream_mapping_t *mapping, const fc_permit_t *permit)
{
  static const char prefix[] = "x-loxilb-admission-";
  const size_t plen = sizeof(prefix) - 1;
  fc_expose_t xv;
  char val[3][16];
  int vlen[3];
  size_t i, j;

  if (!fc_expose_take(permit, &xv))
    return;
  for (i = 0, j = 0; mapping->response_headers &&
                     i < mapping->response_headers_count; i++) {
    nghttp2_nv *nv = &mapping->response_headers[i];
    if (nv->namelen > plen && !strncasecmp((const char *)nv->name, prefix, plen)) {
      free(nv->name);
      free(nv->value);
      continue;
    }
    mapping->response_headers[j++] = *nv;
  }
  if (mapping->response_headers)
    mapping->response_headers_count = j;

  vlen[0] = snprintf(val[0], sizeof(val[0]), "%u", xv.inflight);
  vlen[1] = snprintf(val[1], sizeof(val[1]), "%u", xv.queued);
  vlen[2] = snprintf(val[2], sizeof(val[2]), "%u", xv.limit);
  {
    nghttp2_nv add[3] = {
      { (uint8_t *)"x-loxilb-admission-inflight", (uint8_t *)val[0], 27,
        (size_t)vlen[0], NGHTTP2_NV_FLAG_NONE },
      { (uint8_t *)"x-loxilb-admission-queued", (uint8_t *)val[1], 25,
        (size_t)vlen[1], NGHTTP2_NV_FLAG_NONE },
      { (uint8_t *)"x-loxilb-admission-limit", (uint8_t *)val[2], 24,
        (size_t)vlen[2], NGHTTP2_NV_FLAG_NONE },
    };
    proxy_h2_inject_resp_headers(mapping, add, 3);
  }
}

/* The class headers of an admitted response: the class, the hint that was
 * applied when there was one, and, when the request asked for an objective
 * it may not use, what it asked for. A backend's own headers of those three
 * names are dropped first; this runs after h2_expose_admission, which
 * removes the whole admission family before it adds its values. */
static void
h2_expose_class(stream_mapping_t *mapping, const proxy_h2_stream_t *cstream)
{
  static const char n_obj[] = SP_CLASS_HDR_OBJ;
  static const char n_class[] = SP_CLASS_HDR_CLASS;
  static const char n_req[] = SP_CLASS_HDR_OBJ_REQ;
  const char *cls = sp_class_name(cstream->adm_class);
  nghttp2_nv add[3];
  size_t i, j, n = 0;

  for (i = 0, j = 0; mapping->response_headers &&
                     i < mapping->response_headers_count; i++) {
    nghttp2_nv *nv = &mapping->response_headers[i];
    if ((nv->namelen == sizeof(n_obj) - 1 &&
         !strncasecmp((const char *)nv->name, n_obj, nv->namelen)) ||
        (nv->namelen == sizeof(n_class) - 1 &&
         !strncasecmp((const char *)nv->name, n_class, nv->namelen)) ||
        (nv->namelen == sizeof(n_req) - 1 &&
         !strncasecmp((const char *)nv->name, n_req, nv->namelen))) {
      free(nv->name);
      free(nv->value);
      continue;
    }
    mapping->response_headers[j++] = *nv;
  }
  if (mapping->response_headers)
    mapping->response_headers_count = j;

  if (sp_class_hdr_value_ok(cstream->adm_objective)) {
    add[n].name = (uint8_t *)n_obj;
    add[n].namelen = sizeof(n_obj) - 1;
    add[n].value = (uint8_t *)cstream->adm_objective;
    add[n].valuelen = strlen(cstream->adm_objective);
    add[n].flags = NGHTTP2_NV_FLAG_NONE;
    n++;
  }
  add[n].name = (uint8_t *)n_class;
  add[n].namelen = sizeof(n_class) - 1;
  add[n].value = (uint8_t *)cls;
  add[n].valuelen = strlen(cls);
  add[n].flags = NGHTTP2_NV_FLAG_NONE;
  n++;
  if (cstream->adm_objective_denied && sp_class_hdr_value_ok(cstream->adm_objective_req)) {
    add[n].name = (uint8_t *)n_req;
    add[n].namelen = sizeof(n_req) - 1;
    add[n].value = (uint8_t *)cstream->adm_objective_req;
    add[n].valuelen = strlen(cstream->adm_objective_req);
    add[n].flags = NGHTTP2_NV_FLAG_NONE;
    n++;
  }
  proxy_h2_inject_resp_headers(mapping, add, n);
}

static void
h2_resp_account_release(proxy_h2_session_t *client_session, size_t n)
{
  if (client_session->total_response_buffer_size > n) {
    client_session->total_response_buffer_size -= n;
  } else {
    client_session->total_response_buffer_size = 0;
  }
}

/* Release consumed bytes from the session budget and, at the LOW water
 * mark, lift backpressure (same logic as HTTP/1.1's
 * proxy_check_release_backpressure). The backend stream feeding this client
 * stream is looked up by id rather than kept as a pointer, so a backend
 * session torn down in the meantime is never touched. */
static void
h2_resp_release(proxy_h2_session_t *client_session, int32_t client_stream_id,
                size_t n)
{
  h2_resp_account_release(client_session, n);

  if (!client_session->backpressure_active ||
      client_session->total_response_buffer_size > H2_SESSION_LOW_WATER) {
    return;
  }

  client_session->backpressure_active = 0;
  log_warn("🟢 HTTP/2 session LOW water mark reached (size=%zu/%d MB), RELEASING BACKPRESSURE",
           client_session->total_response_buffer_size, H2_SESSION_LOW_WATER/(1024*1024));

  backend_h2_session_t *backend_session, *btmp;
  HASH_ITER(hh, client_session->backend_sessions, backend_session, btmp) {
    stream_mapping_t *mapping = NULL;
    HASH_FIND_INT(backend_session->stream_map, &client_stream_id, mapping);
    if (backend_session->bridge_h1 && !backend_session->bridge_done &&
        !backend_session->bridge_cancelled) {
      proxy_fd_ent_t *client=client_session->pfe;
      int slot=backend_session->slot;
      proxy_fd_ent_t *backend=(client && slot>=0 && slot<MAX_PROXY_EP) ? client->rfd_ent[slot]:NULL;
      if (backend && backend->backend_h2_session==backend_session && backend->read_paused) {
        backend->read_paused=0;
        sp_notify_arm(proxy_struct->ns,backend->fd,NOTI_TYPE_IN|NOTI_TYPE_HUP,backend,backend->gen);
      }
      continue; /* session budget: resume every paused H1 bridge */
    }
    if (!mapping || !backend_session->session) {
      continue;
    }
    int rv = nghttp2_session_resume_data(backend_session->session,
                                         mapping->backend_stream_id);
    if (rv == 0) {
      log_debug("✓ Resumed backend stream %d after backpressure release",
                mapping->backend_stream_id);
    } else {
      log_warn("Failed to resume backend stream %d: %s",
               mapping->backend_stream_id, nghttp2_strerror(rv));
    }
    break;
  }
}

/* Drop everything a relay holds and hand its unsent bytes back to the
 * session budget. Idempotent; safe on a zeroed relay. Called when the client
 * stream is freed, which is the only point after which nghttp2 can no longer
 * run the provider. */
static void
h2_resp_relay_free(proxy_h2_session_t *client_session, h2_resp_relay_t *r)
{
  h2_resp_chunk_t *c = r->head;
  while (c) {
    h2_resp_chunk_t *next = c->next;
    free(c);
    c = next;
  }
  r->head = NULL;
  r->tail = NULL;
  if (client_session && r->queued_bytes) {
    h2_resp_account_release(client_session, r->queued_bytes);
    /* No backend resume here: this runs on stream close or session
     * teardown, and the next chunk callback re-checks the watermark. */
    if (client_session->backpressure_active &&
        client_session->total_response_buffer_size <= H2_SESSION_LOW_WATER) {
      client_session->backpressure_active = 0;
    }
  }
  r->queued_bytes = 0;
  h2_resp_nv_free(r->trailers, r->trailers_count);
  r->trailers = NULL;
  r->trailers_count = 0;
  r->trailers_capacity = 0;
  r->trailer_pending = 0;
  r->data_provider_active = 0;
}

/* Reset the client stream once; the stream close that follows frees the
 * relay. */
static void
h2_resp_relay_reset(proxy_h2_session_t *client_session,
                    proxy_h2_stream_t *stream, uint32_t error_code)
{
  if (stream->resp.reset_submitted || stream->resp.eos_sent) {
    return;
  }
  nghttp2_submit_rst_stream(client_session->session, NGHTTP2_FLAG_NONE,
                            stream->stream_id, error_code);
  stream->resp.reset_submitted = 1;
}

/**
 * Data provider read callback for the backend -> client response body.
 */
static ssize_t
h2_resp_relay_read_callback(nghttp2_session *session, int32_t stream_id,
                            uint8_t *buf, size_t length, uint32_t *data_flags,
                            nghttp2_data_source *source, void *user_data)
{
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)user_data;
  proxy_h2_session_t *client_session = pfe ? pfe->h2_session : NULL;
  proxy_h2_stream_t *stream =
    client_session ? find_stream(client_session, stream_id) : NULL;

  (void)source;

  if (!stream) {
    /* nghttp2 reads only open streams and the relay is freed with the
     * stream, so the two stream tables disagree. Reset the stream rather
     * than end it as if the body were complete. */
    log_error("[HTTP/2] stream %d: response relay has no stream", stream_id);
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  }

  h2_resp_relay_t *r = &stream->resp;
  size_t copied = 0;

  while (copied < length && r->head) {
    h2_resp_chunk_t *c = r->head;
    size_t avail = c->len - c->off;
    size_t n = (avail < length - copied) ? avail : length - copied;

    memcpy(buf + copied, c->data + c->off, n);
    c->off += n;
    copied += n;
    if (c->off == c->len) {
      r->head = c->next;
      if (!r->head) {
        r->tail = NULL;
      }
      free(c);
    }
  }

  if (copied > 0) {
    r->queued_bytes -= copied;
    h2_resp_release(client_session, stream_id, copied);
  }

  if (r->head) {
    return (ssize_t)copied;          // more queued than this frame can carry
  }
  if (!r->eos_pending) {
    /* Queue drained, body not finished: wait for the next backend chunk,
     * which resumes this provider. */
    return copied ? (ssize_t)copied : NGHTTP2_ERR_DEFERRED;
  }

  /* Backend END_STREAM seen and everything relayed. The provider was
   * submitted with END_STREAM, so EOF alone ends the stream. */
  *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  r->data_provider_active = 0;
  r->eos_sent = 1;

  if (r->trailer_pending) {
    /* Trailers must follow the last DATA: end the provider without
     * END_STREAM and submit them from inside this callback, as nghttp2
     * documents. nghttp2 copies the fields, so free ours now. */
    *data_flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
    int rv = nghttp2_submit_trailer(session, stream_id, r->trailers,
                                    r->trailers_count);
    h2_resp_nv_free(r->trailers, r->trailers_count);
    r->trailers = NULL;
    r->trailers_count = 0;
    r->trailers_capacity = 0;
    r->trailer_pending = 0;
    if (rv != 0) {
      log_error("[HTTP/2] stream %d: nghttp2_submit_trailer failed: %s",
                stream_id, nghttp2_strerror(rv));
      /* Without its trailers the stream can never end cleanly; this return
       * makes nghttp2 reset it. */
      r->reset_submitted = 1;
      return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
  }

  return (ssize_t)copied;
}

/* Make the provider run: submit it once, or resume it if it is deferred.
 * Returns 0, or a fatal nghttp2 error for the caller to propagate. */
static int
h2_resp_relay_kick(proxy_h2_session_t *client_session, proxy_h2_stream_t *stream)
{
  h2_resp_relay_t *r = &stream->resp;
  int rv;

  if (r->eos_sent || r->reset_submitted) {
    return 0;
  }

  if (r->data_provider_active) {
    rv = nghttp2_session_resume_data(client_session->session, stream->stream_id);
    /* NGHTTP2_ERR_INVALID_ARGUMENT only means the provider is not deferred
     * by us: it is still queued, or waiting for the client's window, and
     * will read the new chunk when it runs. */
    return nghttp2_is_fatal(rv) ? rv : 0;
  }

  nghttp2_data_provider data_prd;
  data_prd.source.ptr = NULL;        // the callback looks the stream up by id
  data_prd.read_callback = h2_resp_relay_read_callback;

  rv = nghttp2_submit_data(client_session->session, NGHTTP2_FLAG_END_STREAM,
                           stream->stream_id, &data_prd);
  if (rv != 0) {
    log_error("[HTTP/2] stream %d: nghttp2_submit_data failed: %s",
              stream->stream_id, nghttp2_strerror(rv));
    if (nghttp2_is_fatal(rv)) {
      return rv;
    }
    h2_resp_relay_reset(client_session, stream, NGHTTP2_INTERNAL_ERROR);
    return 0;
  }
  r->data_provider_active = 1;
  return 0;
}

/**
 * Backend header callback - collect headers from backend response
 * This is CRITICAL because nghttp2_session_mem_recv doesn't populate frame->headers.nva
 *
 * IMPORTANT: When using nghttp2_session_mem_recv(), the frame->headers.nva array
 * is NOT populated in the frame_recv callback. Instead, headers MUST be collected
 * in the header callback and stored for later use when forwarding to client.
 */
static int
proxy_h2_backend_on_header_callback(nghttp2_session *session,
                                      const nghttp2_frame *frame,
                                      const uint8_t *name, size_t namelen,
                                      const uint8_t *value, size_t valuelen,
                                      uint8_t flags,
                                      void *user_data)
{
  backend_h2_session_t *backend_session = (backend_h2_session_t *)user_data;

  if (!backend_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }

  // Only collect headers for HEADERS frames
  if (frame->hd.type != NGHTTP2_HEADERS) {
    return 0;
  }

  // Find stream mapping to store headers
  stream_mapping_t *mapping = NULL;
  stream_mapping_t *tmp;
  HASH_ITER(hh, backend_session->stream_map, mapping, tmp) {
    if (mapping->backend_stream_id == frame->hd.stream_id) {
      break;
    }
  }

  if (!mapping) {
    log_warn("[HTTP/2 Backend] ep[%d]: Header for unknown stream %d",
             backend_session->ep_idx, frame->hd.stream_id);
    return 0;
  }

  /* The backend :status: the client's response record (class count and
   * TTFB, every stream, as the HTTP/1.1 status-line capture records every
   * reply) and, for an AI-gateway stream, the status its settle records.
   * A final status only: an interim 1xx is not the answer. */
  if (namelen == 7 && memcmp(name, ":status", 7) == 0 &&
      backend_session->client_session) {
    proxy_h2_stream_t *ai_stream =
      find_stream(backend_session->client_session, mapping->client_stream_id);
    if (ai_stream && valuelen > 0 && valuelen < 4) {
      char st[4] = {0};
      memcpy(st, value, valuelen);
      int status = atoi(st);
      if (status >= 200) {
        int noted = h2_note_backend_response(ai_stream, (uint16_t)status);
        proxy_epval_t *rpool = (proxy_epval_t *)ai_stream->route_epv;
        if (ai_stream->ai_admitted || ai_stream->ai_unmetered)
          ai_stream->metric_response_status = status;
        /* Prefix routing learns the request on its first final 2xx (the
         * status whose note took the latch), for the endpoint that answered,
         * in the pool the stream holds. */
        radix_pool_t *rradix = sp_radix_active(rpool);
        if (noted && rradix && ai_stream->radix_req)
          (void)radix_route_learn(rradix, ai_stream->radix_req, rpool,
                                  mapping->ep_idx, (unsigned)status, radix_now());
      }
    }
  }

  // Allocate header storage if needed
  if (!mapping->response_headers) {
    mapping->response_headers_capacity = 16;  // Initial capacity
    mapping->response_headers = calloc(mapping->response_headers_capacity, sizeof(nghttp2_nv));
    if (!mapping->response_headers) {
      log_error("[HTTP/2 Backend] ep[%d]: Failed to allocate header storage",
                backend_session->ep_idx);
      return NGHTTP2_ERR_NOMEM;
    }
    mapping->response_headers_count = 0;
  }

  // Grow storage if needed
  if (mapping->response_headers_count >= mapping->response_headers_capacity) {
    size_t new_capacity = mapping->response_headers_capacity * 2;
    nghttp2_nv *new_headers = realloc(mapping->response_headers,
                                       new_capacity * sizeof(nghttp2_nv));
    if (!new_headers) {
      log_error("[HTTP/2 Backend] ep[%d]: Failed to grow header storage",
                backend_session->ep_idx);
      return NGHTTP2_ERR_NOMEM;
    }
    mapping->response_headers = new_headers;
    mapping->response_headers_capacity = new_capacity;
  }

  // Store header (copy name and value since nghttp2 may reuse buffers)
  nghttp2_nv *nv = &mapping->response_headers[mapping->response_headers_count];

  // Allocate and copy name
  nv->name = malloc(namelen);
  if (!nv->name) {
    return NGHTTP2_ERR_NOMEM;
  }
  memcpy(nv->name, name, namelen);
  nv->namelen = namelen;

  // Allocate and copy value
  nv->value = malloc(valuelen);
  if (!nv->value) {
    free((void *)nv->name);
    return NGHTTP2_ERR_NOMEM;
  }
  memcpy(nv->value, value, valuelen);
  nv->valuelen = valuelen;

  nv->flags = NGHTTP2_NV_FLAG_NONE;

  mapping->response_headers_count++;

  return 0;
}

/**
 * Backend frame receive callback
 * Forwards HTTP/2 frames from backend to client
 */
static int
proxy_h2_backend_on_frame_recv_callback(nghttp2_session *session,
                                         const nghttp2_frame *frame,
                                         void *user_data)
{
  backend_h2_session_t *backend_session = (backend_h2_session_t *)user_data;
  
  if (!backend_session || !backend_session->client_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *client_session = backend_session->client_session;
  
  backend_session->frames_recv++;
  
  // Find stream mapping (backend_stream_id → client_stream_id)
  stream_mapping_t *mapping = NULL;
  stream_mapping_t *tmp;
  HASH_ITER(hh, backend_session->stream_map, mapping, tmp) {
    if (mapping->backend_stream_id == frame->hd.stream_id) {
      break;
    }
  }
  
  if (!mapping) {
    return 0;
  }
  
  int32_t client_stream_id = mapping->client_stream_id;
  
  // Forward frame to client based on type
  switch (frame->hd.type) {
  case NGHTTP2_HEADERS: {
    // ============================================================================
    // CRITICAL FIX: Use collected headers from header callback, NOT frame->headers.nva
    // ============================================================================
    // When using nghttp2_session_mem_recv(), frame->headers.nva is NOT populated.
    // Headers are only available during the header callback execution.
    // We MUST use the headers collected in mapping->response_headers.
    //
    // A backend (client-mode) session reports only the first HEADERS as
    // NGHTTP2_HCAT_RESPONSE; a later 1xx, the final response and the
    // trailers all arrive as NGHTTP2_HCAT_HEADERS. So classify by :status
    // and by whether the final response has already been relayed. nghttp2's
    // HTTP messaging checks (on by default) reject any other sequence before
    // this callback runs.
    size_t nhdrs = mapping->response_headers ? mapping->response_headers_count : 0;
    int end_stream = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
    proxy_h2_stream_t *cstream = find_stream(client_session, client_stream_id);
    const nghttp2_nv *status_nv = NULL;
    int rv;

    for (size_t i = 0; i < nhdrs; i++) {
      if (mapping->response_headers[i].namelen == 7 &&
          memcmp(mapping->response_headers[i].name, ":status", 7) == 0) {
        status_nv = &mapping->response_headers[i];
        break;
      }
    }

    if (!cstream) {
      /* The client reset the stream: nothing to relay to. */
      log_debug("[HTTP/2 Backend] ep[%d]: HEADERS for closed client stream %d dropped",
                backend_session->ep_idx, client_stream_id);
      h2_mapping_clear_resp_headers(mapping);
      break;
    }

    h2_resp_relay_t *relay = &cstream->resp;

    if (!status_nv && relay->final_headers_sent) {
      /* Trailers. Not submitted here: nghttp2 sends HEADERS ahead of any
       * DATA still pending for the client, so they could overtake the body.
       * Hand the fields to the relay, which submits them after the last
       * DATA. Trailers always carry END_STREAM (nghttp2 enforces it); an
       * empty trailer block just ends the body. */
      if (!end_stream) {
        log_warn("[HTTP/2 Backend] ep[%d]: trailers without END_STREAM on stream %d",
                 backend_session->ep_idx, frame->hd.stream_id);
      }
      if (nhdrs > 0 && !relay->eos_sent && !relay->reset_submitted) {
        h2_resp_nv_free(relay->trailers, relay->trailers_count);
        relay->trailers = mapping->response_headers;
        relay->trailers_count = mapping->response_headers_count;
        relay->trailers_capacity = mapping->response_headers_capacity;
        relay->trailer_pending = 1;
        mapping->response_headers = NULL;
        mapping->response_headers_count = 0;
        mapping->response_headers_capacity = 0;
      }
      h2_mapping_clear_resp_headers(mapping);
      relay->eos_pending = 1;
      rv = h2_resp_relay_kick(client_session, cstream);
      if (rv != 0) {
        return rv;
      }
      nghttp2_session_send(client_session->session);
      break;
    }

    if (!status_nv || relay->final_headers_sent) {
      log_error("[HTTP/2 Backend] ep[%d]: unexpected HEADERS on stream %d "
                "(fields=%zu status=%s final_sent=%d)",
                backend_session->ep_idx, frame->hd.stream_id, nhdrs,
                status_nv ? "yes" : "no", relay->final_headers_sent);
      h2_mapping_clear_resp_headers(mapping);
      h2_resp_relay_reset(client_session, cstream, NGHTTP2_PROTOCOL_ERROR);
      nghttp2_session_send(client_session->session);
      break;
    }

    if (status_nv->valuelen == 3 && status_nv->value[0] == '1') {
      /* Non-final (1xx, e.g. 100 Continue, 103 Early Hints): relay as is.
       * The final response follows, so the stream stays open and the
       * response header injection below waits for it. */
      proxy_h2_drop_resp_refusal_mark(mapping);
      if (cstream->resp_strip_api_key)
        proxy_h2_drop_resp_header(mapping, "x-api-key", 9);
      rv = nghttp2_submit_headers(client_session->session, NGHTTP2_FLAG_NONE,
                                  client_stream_id, NULL,
                                  mapping->response_headers,
                                  mapping->response_headers_count, NULL);
      if (rv != 0) {
        log_error("[HTTP/2 Backend] ep[%d]: nghttp2_submit_headers (1xx) failed: %s",
                  backend_session->ep_idx, nghttp2_strerror(rv));
      }
      h2_mapping_clear_resp_headers(mapping);
      nghttp2_session_send(client_session->session);
      break;
    }

    /* Final response. */
    for (size_t i = 0; i < mapping->response_headers_count; i++) {
      nghttp2_nv *nv = &mapping->response_headers[i];
      if (nv->namelen == 12 && !memcmp(nv->name, "content-type", 12))
        cstream->response_is_sse = sp_sse_content_type((char *)nv->value, nv->valuelen);
    }

    /* A backend's X-Loxilb-Refusal-* does not leave any service: the
     * family says the gateway refused the request before a backend saw it,
     * which a relayed response is not (the HTTP/1.1 rule,
     * sp_resp_strip_refusal_mark). And its X-Api-Key does not leave a
     * service that declares api_key_auth (sp_resp_strip_api_key). Both on a
     * response head, interim or final. Trailers are not a head and pass. */
    proxy_h2_drop_resp_refusal_mark(mapping);
    if (cstream->resp_strip_api_key)
      proxy_h2_drop_resp_header(mapping, "x-api-key", 9);

    /* The admission headers, when the stream holds its units on a pool
     * that exposes them. The values are read now, while the stream still
     * holds its own unit. */
    h2_expose_admission(mapping, &cstream->fc);
    if (cstream->class_expose)
      h2_expose_class(mapping, cstream);

    // on the L7_Proxy peer only ( gate),
    // inject a stateless HTTP_COOKIE Set-Cookie into the relayed HEADERS frame
    // BEFORE submit — via the NON-TERMINAL seam proven by an earlier cycle's test_pd C-unit.
    // We append to the SAME mapping->response_headers[] the relay submits below
    // and touch no frame flag, so the backend's END_STREAM bit (computed just
    // below from frame->hd.flags) and the body DATA frames are unaffected
    // (parity with the H1 \r\n\r\n splice). nghttp2_nv only — never raw bytes
    // (75-LEARNINGS §🟠.2 / defect 097c8dba). has_l7_policy==0 (AI/transit) is
    // byte-for-byte unchanged. Pure no-op unless the matched route's
    // cookie_persist is set. Nothing stored on proxy_fd_ent: the token IS
    // the binding, so affinity survives HA failover.
    if (client_session->pfe) {
      proxy_fd_ent_t *client_pfe = (proxy_fd_ent_t *)client_session->pfe;
      proxy_map_ent_t *node = (proxy_map_ent_t *)client_pfe->head;
      if (node && l7_policy_on(node) &&
          l7_cookie_persist_active(client_pfe, node)) {
        /* The pool must be the one THIS backend session belongs to —
         * client_pfe->epv is connection-scoped and a concurrent stream
         * routed through another pool may have overwritten it. */
        proxy_epval_t *tepval = (proxy_epval_t *)backend_session->epv;
        int ep_idx = backend_session->ep_idx;   /* the backend this stream uses */
        char token[LB_COOKIE_TOKEN_MAX];
        if (tepval && ep_idx >= 0 && ep_idx < tepval->n_eps &&
            l7_cookie_node_token_for_ep(node, tepval, ep_idx, token,
                                        sizeof(token)) > 0) {
          /* Build "<name>=<token>; Path=/; HttpOnly[; Secure]". HTTPS iff
           * the client connection is TLS. nghttp2 deep-copies on submit; the
           * relay's per-mapping cleanup frees the injected nv uniformly. */
          int is_ssl = (client_pfe->ssl != NULL || client_pfe->ktls_enabled);
          char cookie_val[L7_HDR_VALUE_MAX];
          int cn = snprintf(cookie_val, sizeof(cookie_val),
                            "%s=%s; Path=/; HttpOnly%s",
                            LB_COOKIE_NAME, token, is_ssl ? "; Secure" : "");
          if (cn > 0 && (size_t)cn < sizeof(cookie_val)) {
            nghttp2_nv sc = {
              .name = (uint8_t *)"set-cookie",
              .value = (uint8_t *)cookie_val,
              .namelen = 10,
              .valuelen = (size_t)cn,
              .flags = NGHTTP2_NV_FLAG_NONE,
            };
            proxy_h2_inject_resp_headers(mapping, &sc, 1);
          }
        }
      }
    }

    // (RFC 6797): HSTS response injection on the H2
    // leg. Build the SAME synthesized Strict-Transport-Security value as the H1
    // seam (l7_hsts_synthesize — one synthesizer, two emit seams) into
    // an nghttp2_nv with the LOWERCASE name "strict-transport-security" (HTTP/2
    // header rule) and inject it via the NON-TERMINAL proxy_h2_inject_resp_headers
    // (Plan ) — appends into mapping->response_headers[] BEFORE the submit
    // below, so END_STREAM and the body DATA frames are untouched. NEVER raw \r\n
    // on an H2 socket (defect 097c8dba) and NEVER nghttp2_submit_response(...NULL)
    // (terminal). SAME triple gate as H1: have_ssl && has_l7_policy &&
    // hsts_max_age>0. has_l7_policy==0 (AI/transit) is byte-for-byte
    // unchanged; a plain-HTTP listener (have_ssl==0) skips + logs (RFC 6797).
    if (client_session->pfe) {
      proxy_fd_ent_t *client_pfe = (proxy_fd_ent_t *)client_session->pfe;
      proxy_map_ent_t *node = (proxy_map_ent_t *)client_pfe->head;
      if (node && l7_policy_on(node) &&
          node->arg_ptr && node->arg_ptr->hsts_max_age > 0) {
        if (!node->val.have_ssl) {
          log_debug("[HSTS][H2] skip: plain-HTTP listener (have_ssl=0), "
                    "HSTS not injected (RFC 6797)");
        } else {
          char hsts_val[L7_HDR_VALUE_MAX];
          size_t hvlen = l7_hsts_synthesize(node->arg_ptr->hsts_max_age,
                                            node->arg_ptr->hsts_include_subdomains,
                                            node->arg_ptr->hsts_preload,
                                            hsts_val, sizeof(hsts_val));
          if (hvlen > 0 && l7_hdr_value_valid(hsts_val)) {
            nghttp2_nv hsts = {
              .name = (uint8_t *)"strict-transport-security",
              .value = (uint8_t *)hsts_val,
              .namelen = 25,
              .valuelen = hvlen,
              .flags = NGHTTP2_NV_FLAG_NONE,
            };
            proxy_h2_inject_resp_headers(mapping, &hsts, 1);
          }
        }
      }
    }

    // Forward collected headers to client, preserving END_STREAM from the
    // backend: a response without a body (204, HEAD, a gRPC trailers-only
    // response) ends here. A body is relayed by the response relay, and
    // trailers are handled above.
    uint8_t flags = end_stream ? NGHTTP2_FLAG_END_STREAM : NGHTTP2_FLAG_NONE;

    rv = nghttp2_submit_headers(client_session->session,
                                flags,  // Preserve END_STREAM from backend
                                client_stream_id,
                                NULL,  // No priority
                                mapping->response_headers,      // Use COLLECTED headers
                                mapping->response_headers_count, // Use COLLECTED count
                                NULL);  // No stream user data

    h2_mapping_clear_resp_headers(mapping);

    if (rv != 0) {
      log_error("[HTTP/2 Backend] ep[%d]: nghttp2_submit_headers failed: %s",
                backend_session->ep_idx, nghttp2_strerror(rv));
      h2_resp_relay_reset(client_session, cstream, NGHTTP2_INTERNAL_ERROR);
    } else {
      relay->final_headers_sent = 1;
      if (end_stream) {
        relay->eos_pending = 1;
        relay->eos_sent = 1;
      }
    }

    // Trigger immediate send to client
    nghttp2_session_send(client_session->session);

    break;
  }
  
  case NGHTTP2_DATA:
    // DATA payload is queued by the data_chunk callback. END_STREAM arrives
    // here, including on an empty DATA frame, which never reaches the chunk
    // callback: mark the body complete and let the relay end the stream
    // once the queue drains (submitting an empty provider if no chunk ever
    // came).
    if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
      proxy_h2_stream_t *cstream = find_stream(client_session, client_stream_id);
      if (cstream && !cstream->resp.eos_sent && !cstream->resp.reset_submitted) {
        cstream->resp.eos_pending = 1;
        int rv = h2_resp_relay_kick(client_session, cstream);
        if (rv != 0) {
          return rv;
        }
        nghttp2_session_send(client_session->session);
      }
    }
    break;
    
  case NGHTTP2_RST_STREAM: {
    // Forward stream reset to client
    proxy_h2_stream_t *cstream = find_stream(client_session, client_stream_id);
    if (cstream) {
      cstream->resp.reset_submitted = 1;
    }
    nghttp2_submit_rst_stream(client_session->session, NGHTTP2_FLAG_NONE,
                               client_stream_id, frame->rst_stream.error_code);
    break;
  }
    
  case NGHTTP2_GOAWAY:
    log_warn("[HTTP/2 Backend] ep[%d]: GOAWAY received: last_stream=%d, error=0x%x",
             backend_session->ep_idx, frame->goaway.last_stream_id, frame->goaway.error_code);
    backend_session->goaway_received = 1;
    break;
    
  default:
    break;
  }
  
  return 0;
}

/**
 * Backend data chunk receive callback
 * Forwards DATA frames from backend to client
 */
static int
proxy_h2_backend_on_data_chunk_recv_callback(nghttp2_session *session,
                                               uint8_t flags,
                                               int32_t stream_id,
                                               const uint8_t *data,
                                               size_t len,
                                               void *user_data)
{
  backend_h2_session_t *backend_session = (backend_h2_session_t *)user_data;
  
  if (!backend_session || !backend_session->client_session) {
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  
  proxy_h2_session_t *client_session = backend_session->client_session;
  
  // Find stream mapping
  stream_mapping_t *mapping = NULL;
  stream_mapping_t *tmp;
  HASH_ITER(hh, backend_session->stream_map, mapping, tmp) {
    if (mapping->backend_stream_id == stream_id) {
      break;
    }
  }
  
  if (!mapping) {
    log_warn("[HTTP/2 Backend] ep[%d]: DATA chunk for unknown stream %d",
             backend_session->ep_idx, stream_id);
    return 0;
  }
  
  int32_t client_stream_id = mapping->client_stream_id;

  proxy_h2_stream_t *cstream = find_stream(client_session, client_stream_id);

  (void)flags;  // END_STREAM is seen in the frame recv callback, not here

  /* AI settle: maintain the response-tail window for admitted streams —
   * the usage object rides the final bytes (JSON body or final SSE chunk),
   * exactly what the H1 proxy_usage_tail_update keeps. */
  if (len > 0 && cstream &&
      (cstream->ai_admitted || cstream->ai_unmetered) &&
      !cstream->usage_consumed)
    proxy_h2_stream_tail_update(cstream, data, len);

  /* The first response bytes of a stream: when they open an SSE event,
   * this is the stream's first token (a JSON body is never sampled; its
   * first byte comes with the whole completion). */
  if (len > 0 && cstream && !cstream->fc_first_data_seen) {
    cstream->fc_first_data_seen = 1;
    if (len >= 5 && memcmp(data, "data:", 5) == 0)
      fc_permit_ttft(&cstream->fc);
  }

  if (!cstream) {
    /* The client reset the stream: nothing to relay to. Drop the chunk
     * instead of failing the whole connection. */
    log_debug("[HTTP/2 Backend] ep[%d]: DATA for closed client stream %d dropped",
              backend_session->ep_idx, client_stream_id);
    return 0;
  }

  h2_resp_relay_t *relay = &cstream->resp;
  if (len == 0 || relay->eos_sent || relay->reset_submitted) {
    return 0;
  }

  // ============================================================================
  // HTTP/2 BACKPRESSURE: Apply watermark-based flow control (same as HTTP/1.1)
  // ============================================================================
  // Pattern: Identical to HTTP/1.1's cache limit check at sockproxy.c:302
  //
  // Why this works:
  //   - nghttp2 protocol-level flow control (64KB window) already running
  //   - BUT proxy buffers data AFTER nghttp2 receives it (double buffering)
  //   - Must apply SESSION-LEVEL limit on the relay queues
  //   - Return NGHTTP2_ERR_PAUSE to stop backend reads (nghttp2 API contract)
  //
  // nghttp2 does not deliver a chunk again after NGHTTP2_ERR_PAUSE (it
  // counts it as consumed), so the chunk is still queued below; the
  // overshoot is bounded by one frame.
  int pause = 0;
  if (client_session->total_response_buffer_size + len > H2_SESSION_HIGH_WATER) {
    if (!client_session->backpressure_active) {
      client_session->backpressure_active = 1;
      log_warn("🔴 HTTP/2 session HIGH water mark reached (size=%zu/%d MB), APPLYING BACKPRESSURE",
               client_session->total_response_buffer_size, H2_SESSION_HIGH_WATER/(1024*1024));
    }
    pause = 1;
  }

  // Copy data to avoid lifetime issues (nghttp2 might reuse the buffer)
  h2_resp_chunk_t *chunk = malloc(sizeof(*chunk) + len);
  if (!chunk) {
    log_error("[HTTP/2 Backend] ep[%d]: Failed to allocate memory for DATA forwarding",
              backend_session->ep_idx);
    return NGHTTP2_ERR_NOMEM;
  }
  chunk->next = NULL;
  chunk->len = len;
  chunk->off = 0;
  memcpy(chunk->data, data, len);
  if (relay->tail) {
    relay->tail->next = chunk;
  } else {
    relay->head = chunk;
  }
  relay->tail = chunk;
  relay->queued_bytes += len;

  // Track allocation (same pattern as HTTP/1.1 cache accounting); released
  // as the relay provider hands bytes to nghttp2, or when the stream is freed
  client_session->total_response_buffer_size += len;
  
  // Diagnostic: Warn if buffer is unusually large (shouldn't happen with backpressure)
  // Same pattern as HTTP/1.1's cache diagnostic at sockproxy.c:308-311
  if (client_session->total_response_buffer_size > H2_SESSION_HIGH_WATER * 0.8 &&
      client_session->total_response_buffer_size < H2_SESSION_HIGH_WATER) {
    log_warn("⚠️  HTTP/2 session buffer above 80%% HIGH water (size=%.2f MB, backpressure=%d)",
             client_session->total_response_buffer_size / (1024.0 * 1024.0),
             client_session->backpressure_active);
  }

  int rv = h2_resp_relay_kick(client_session, cstream);
  if (rv != 0) {
    return rv;
  }

  // Send DATA frame to client immediately (same pattern as HEADERS forwarding).
  // This may end and free the client stream; do not touch cstream after it.
  nghttp2_session_send(client_session->session);

  return pause ? NGHTTP2_ERR_PAUSE : 0;
}

/**
 * Backend stream close callback
 */
static int
proxy_h2_backend_on_stream_close_callback(nghttp2_session *session,
                                            int32_t stream_id,
                                            uint32_t error_code,
                                            void *user_data)
{
  backend_h2_session_t *backend_session = (backend_h2_session_t *)user_data;

  if (!backend_session) {
    return 0;
  }

  // Remove stream mapping and free allocated headers
  stream_mapping_t *mapping = NULL;
  stream_mapping_t *tmp;
  HASH_ITER(hh, backend_session->stream_map, mapping, tmp) {
    if (mapping->backend_stream_id == stream_id) {
      /* AI settle twin: the backend closed the response stream, so the
       * tail window holds the final bytes. Charge usage, release the
       * admission claim, record the request — H1 does this at body
       * complete / SSE [DONE]; a backend-side abort still settles here
       * with whatever arrived (settle also covers the claim release). */
      if (backend_session->client_session) {
        proxy_h2_stream_t *ai_stream =
          find_stream(backend_session->client_session,
                      mapping->client_stream_id);
        if (ai_stream)
          proxy_h2_settle_stream(backend_session->client_session, ai_stream);

        /* The response relay lives on the client stream and outlives this
         * mapping: a normal close comes right after the backend's
         * END_STREAM, while the relay may still be waiting for the
         * client's window. A close WITHOUT END_STREAM (a reset nghttp2
         * raised itself, a GOAWAY refusal) leaves nothing that would ever
         * end the client stream, so reset it. Submit only: the send runs
         * from the caller (this callback can fire inside the backend send
         * of proxy_h2_forward_to_backend while the client streams are
         * being iterated, and a send here could free one of them). */
        if (ai_stream && !ai_stream->resp.eos_pending &&
            backend_session->client_session->session) {
          h2_resp_relay_reset(backend_session->client_session, ai_stream,
                              error_code != NGHTTP2_NO_ERROR ?
                              error_code : NGHTTP2_INTERNAL_ERROR);
        }
      }
      HASH_DEL(backend_session->stream_map, mapping);
#ifdef HAVE_DP_GPU_ROUTING
      h2_load_unit_release((proxy_epval_t *)backend_session->epv,
                           mapping->ep_idx, &mapping->load_held);
#endif

      // Free allocated header storage
      if (mapping->response_headers) {
        for (size_t i = 0; i < mapping->response_headers_count; i++) {
          free((void *)mapping->response_headers[i].name);
          free((void *)mapping->response_headers[i].value);
        }
        free(mapping->response_headers);
      }

      // Free data source if allocated
      if (mapping->data_source) {
        free(mapping->data_source);
      }

      free(mapping);
      break;
    }
  }

  return 0;
}

/* MCP H2/H1 conversion uses the same response relay as native H2. Each
 * backend session has exactly one mapping (backend stream id 1), so a
 * backend close/reset can never answer or close a neighbouring H2 stream. */
static int h2_h1_hop(const uint8_t *name, size_t n)
{
  static const char *const names[] = {"connection","proxy-connection","keep-alive",
    "transfer-encoding","upgrade","te","trailer"};
  for (size_t i=0;i<sizeof(names)/sizeof(names[0]);i++)
    if (n==strlen(names[i]) && !strncasecmp((const char *)name,names[i],n)) return 1;
  return 0;
}
static int h2_h1_begin(llhttp_t *p)
{
  backend_h2_session_t *bs=p->data;
  bs->bridge_field_len=bs->bridge_value_len=bs->bridge_header_bytes=0;
  bs->bridge_value_started=0; return 0;
}
static int h2_h1_field(llhttp_t *p,const char *at,size_t len)
{
  backend_h2_session_t *bs=p->data;
  /* Response trailers are refused too: routing/security metadata may not
   * change after final headers were already delivered to the H2 client. */
  if ((p->flags & F_TRAILING) || len>=sizeof(bs->bridge_field)-bs->bridge_field_len) return -1;
  for (size_t i=0;i<len;i++) {
    unsigned char c=(unsigned char)at[i];
    if (!sp_mcp_media_tchar(c)) return -1;
    bs->bridge_field[bs->bridge_field_len++]=(char)(c>='A'&&c<='Z'?c+32:c);
  }
  bs->bridge_field[bs->bridge_field_len]=0; return 0;
}
static int h2_h1_value(llhttp_t *p,const char *at,size_t len)
{
  backend_h2_session_t *bs=p->data;
  if (len>=sizeof(bs->bridge_value)-bs->bridge_value_len) return -1;
  memcpy(bs->bridge_value+bs->bridge_value_len,at,len);
  bs->bridge_value_len+=len; bs->bridge_value[bs->bridge_value_len]=0;return 0;
}
static int h2_h1_value_done(llhttp_t *p)
{
  backend_h2_session_t *bs=p->data; stream_mapping_t *m=bs->stream_map;
  if (!m || !bs->bridge_field_len || m->response_headers_count>=256) return -1;
  size_t bytes=bs->bridge_field_len+bs->bridge_value_len;
  if (bytes>128U*1024U-bs->bridge_header_bytes) return -1;
  bs->bridge_header_bytes+=bytes;
  nghttp2_nv nv={(uint8_t *)bs->bridge_field,(uint8_t *)bs->bridge_value,
    bs->bridge_field_len,bs->bridge_value_len,NGHTTP2_NV_FLAG_NONE};
  int rv=proxy_h2_inject_resp_headers(m,&nv,1);
  bs->bridge_field_len=bs->bridge_value_len=0;
  return rv==1?0:-1;
}
static int h2_h1_connection_nominates(stream_mapping_t *m,nghttp2_nv *nv)
{
  for (size_t i=0;i<m->response_headers_count;i++) {
    nghttp2_nv *c=&m->response_headers[i];
    if (c->namelen!=10 || strncasecmp((char *)c->name,"connection",10)) continue;
    size_t at=0;
    while (at<c->valuelen) {
      while (at<c->valuelen && (c->value[at]==' ' || c->value[at]=='\t' || c->value[at]==',')) at++;
      size_t start=at;while (at<c->valuelen && c->value[at]!=',') at++;
      size_t end=at;while (end>start && (c->value[end-1]==' ' || c->value[end-1]=='\t')) end--;
      if (end-start==nv->namelen && !strncasecmp((char *)c->value+start,(char *)nv->name,nv->namelen)) return 1;
    }
  }
  return 0;
}
static int h2_h1_headers_done(llhttp_t *p)
{
  backend_h2_session_t *bs=p->data;stream_mapping_t *m=bs->stream_map;
  if (!m || p->status_code<100 || p->status_code==101 || p->status_code>599) return -1;
  /* Decide all exclusions before freeing Connection fields they refer to. */
  unsigned char drop[256]={0};
  for (size_t i=0;i<m->response_headers_count;i++)
    drop[i]=(unsigned char)(h2_h1_hop(m->response_headers[i].name,m->response_headers[i].namelen) ||
                            h2_h1_connection_nominates(m,&m->response_headers[i]));
  size_t out=0;
  for (size_t i=0;i<m->response_headers_count;i++) {
    if (drop[i]) {free(m->response_headers[i].name);free(m->response_headers[i].value);}
    else m->response_headers[out++]=m->response_headers[i];
  }
  m->response_headers_count=out;
  /* The range above guarantees exactly three decimal digits. Keep the
   * encoding explicit so GCC need not infer a uint16_t range for snprintf. */
  unsigned code=(unsigned)p->status_code;
  char status[4]={(char)('0'+code/100U),(char)('0'+(code/10U)%10U),
                  (char)('0'+code%10U),'\0'};
  nghttp2_nv nv={(uint8_t *)":status",(uint8_t *)status,7,3,NGHTTP2_NV_FLAG_NONE};
  if (proxy_h2_inject_resp_headers(m,&nv,1)!=1) return -1;
  /* HTTP/2 pseudo-fields must precede every regular header. The H1 parser
   * collected regular fields first, so move the synthesized status ahead. */
  nghttp2_nv status_nv=m->response_headers[m->response_headers_count-1];
  memmove(m->response_headers+1,m->response_headers,
          (m->response_headers_count-1)*sizeof(*m->response_headers));
  m->response_headers[0]=status_nv;
  proxy_h2_stream_t *stream=find_stream(bs->client_session,m->client_stream_id);
  if (stream && p->status_code>=200) {
    /* An HTTP/1.1 backend's reply to an HTTP/2 client: the same record the
     * HTTP/2 backend's :status takes above. */
    h2_note_backend_response(stream, (uint16_t)p->status_code);
    stream->metric_response_status=p->status_code;
  }
  nghttp2_frame frame;memset(&frame,0,sizeof(frame));
  frame.hd.type=NGHTTP2_HEADERS;frame.hd.stream_id=1;
  return proxy_h2_backend_on_frame_recv_callback(NULL,&frame,bs)?-1:0;
}
static int h2_h1_body(llhttp_t *p,const char *at,size_t len)
{
  backend_h2_session_t *bs=p->data;
  if (bs->bridge_cancelled || !bs->stream_map) return -1;
  /* The relay callback has already queued this chunk when it returns PAUSE.
   * Finish parsing the current bounded socket read, then disable backend IN.
   * This avoids dropping llhttp's unconsumed tail or replaying a queued chunk.
   * Overshoot is bounded by one receive buffer, not total response length. */
  int rv=proxy_h2_backend_on_data_chunk_recv_callback(NULL,0,1,(const uint8_t *)at,len,bs);
  return rv && rv!=NGHTTP2_ERR_PAUSE ? -1:0;
}
static int h2_h1_complete(llhttp_t *p)
{
  backend_h2_session_t *bs=p->data;
  if (p->status_code<200) return 0; /* informational, final response follows */
  bs->bridge_done=1;
  nghttp2_frame frame;memset(&frame,0,sizeof(frame));
  frame.hd.type=NGHTTP2_DATA;frame.hd.stream_id=1;frame.hd.flags=NGHTTP2_FLAG_END_STREAM;
  int rv=proxy_h2_backend_on_frame_recv_callback(NULL,&frame,bs);
  if (rv) return -1;
  /* Mapping/load units can go now; queued response bytes live on the
   * client stream until its window drains, exactly as native H2 does. */
  proxy_h2_backend_on_stream_close_callback(NULL,1,NGHTTP2_NO_ERROR,bs);
  shutdown(bs->backend_fd,SHUT_RDWR);
  return HPE_PAUSED;
}
static backend_h2_session_t *h2_h1_session_new(proxy_h2_session_t *client,int slot,
    int ep,void *epv,int fd,void *ssl)
{
  backend_h2_session_t *bs=calloc(1,sizeof(*bs));if (!bs) return NULL;
  bs->bridge_h1=1;bs->backend_fd=fd;bs->slot=slot;bs->ep_idx=ep;
  sp_pool_hold(&bs->epv,epv);bs->client_session=client;bs->ssl=ssl;bs->connected=1;
  pthread_mutex_init(&bs->send_lock,NULL);
  llhttp_settings_init(&bs->bridge_settings);
  bs->bridge_settings.on_message_begin=h2_h1_begin;
  bs->bridge_settings.on_header_field=h2_h1_field;
  bs->bridge_settings.on_header_value=h2_h1_value;
  bs->bridge_settings.on_header_value_complete=h2_h1_value_done;
  bs->bridge_settings.on_headers_complete=h2_h1_headers_done;
  bs->bridge_settings.on_body=h2_h1_body;
  bs->bridge_settings.on_message_complete=h2_h1_complete;
  llhttp_init(&bs->bridge_parser,HTTP_RESPONSE,&bs->bridge_settings);bs->bridge_parser.data=bs;
  HASH_ADD_INT(client->backend_sessions,slot,bs);return bs;
}
static int h2_h1_fail(backend_h2_session_t *bs)
{
  if (!bs || !bs->client_session || bs->bridge_cancelled) return -1;
  bs->bridge_cancelled=1; /* terminal failure is idempotent */
  stream_mapping_t *m=bs->stream_map;
  if (m) {
    proxy_h2_stream_t *s=find_stream(bs->client_session,m->client_stream_id);
    if (s) h2_resp_relay_reset(bs->client_session,s,NGHTTP2_PROTOCOL_ERROR);
  }
  proxy_h2_client_send(bs->client_session);
  shutdown(bs->backend_fd,SHUT_RDWR);return -1;
}
int proxy_h2_h1_backend_eof(proxy_fd_ent_t *pfe,int clean_eof)
{
  backend_h2_session_t *bs=pfe?pfe->backend_h2_session:NULL;
  if (!bs || !bs->bridge_h1) return 0;
  if (!bs->bridge_done && !bs->bridge_cancelled) {
    if (!clean_eof) {h2_h1_fail(bs);return 1;}
    llhttp_errno_t err=llhttp_finish(&bs->bridge_parser);
    if (err!=HPE_OK && err!=HPE_PAUSED) h2_h1_fail(bs);
    else if (!bs->bridge_done) h2_h1_fail(bs);
  }
  return 1;
}
void proxy_h2_h1_backend_detach(proxy_fd_ent_t *pfe)
{
  backend_h2_session_t *bs=pfe?pfe->backend_h2_session:NULL;
  if (!bs || !bs->client_session) return;
  proxy_fd_ent_t *client=bs->client_session?bs->client_session->pfe:NULL;
  if (client && bs->slot>=0 && bs->slot<MAX_PROXY_EP && client->rfd_ent[bs->slot]==pfe) {
    client->rfd_ent[bs->slot]=NULL;client->rfd[bs->slot]=-1;
    while (client->n_rfd>0 && !client->rfd_ent[client->n_rfd-1]) client->n_rfd--;
  }
  pfe->rfd_ent[0]=NULL;pfe->rfd[0]=-1;pfe->n_rfd=0;pfe->backend_h2_session=NULL;
  HASH_DEL(bs->client_session->backend_sessions,bs);
  proxy_h2_backend_session_destroy(bs);
}
static int h2_h1_request(backend_h2_session_t *bs,proxy_h2_stream_t *stream,
    const nghttp2_nv *headers,size_t nh)
{
  const char *path=stream->path,*authority=stream->authority;
  if (path[0]!='/' || !authority[0]) return 400;
  for (const char *p=path;*p;p++) if ((unsigned char)*p<=32 || (unsigned char)*p==127) return 400;
  for (const char *p=authority;*p;p++) if ((unsigned char)*p<=32 || (unsigned char)*p==127 || *p=='/' || *p=='\\') return 400;
  size_t hdr_size=128+strlen(path)+strlen(authority);
  for (size_t i=0;i<nh;i++) {
    const nghttp2_nv *nv=&headers[i];
    if (!nv->namelen) return 400;
    if (nv->name[0]==':') {
      const char *captured=NULL;
      if (nv->namelen==5 && !memcmp(nv->name,":path",5)) captured=path;
      else if (nv->namelen==10 && !memcmp(nv->name,":authority",10)) captured=authority;
      else if (nv->namelen==7 && !memcmp(nv->name,":method",7)) captured="POST";
      else if (nv->namelen!=7 || memcmp(nv->name,":scheme",7)) return 400;
      if (captured && (nv->valuelen!=strlen(captured) || memcmp(nv->value,captured,nv->valuelen))) return 413;
      continue;
    }
    if (h2_h1_hop(nv->name,nv->namelen)) return 400;
    for (size_t k=0;k<nv->namelen;k++) if (!sp_mcp_media_tchar(nv->name[k])) return 400;
    for (size_t k=0;k<nv->valuelen;k++) if ((nv->value[k]<32 && nv->value[k]!=9) || nv->value[k]==127) return 400;
    if (nv->namelen+nv->valuelen+4>128U*1024U-hdr_size) return 413;
    hdr_size+=nv->namelen+nv->valuelen+4;
  }
  if (stream->data_len>SP_MCP_PROXY_BODY_MAX) return 413;
  char *request=malloc(hdr_size+stream->data_len);if (!request) return 503;
  int base=snprintf(request,hdr_size,"POST %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Length: %zu\r\n",
                    path,authority,stream->data_len);
  if (base<0 || (size_t)base>=hdr_size) {free(request);return 503;}
  size_t off=(size_t)base;
  for (size_t i=0;i<nh;i++) {
    const nghttp2_nv *nv=&headers[i];
    if (nv->name[0]==':' || (nv->namelen==4 && !strncasecmp((char *)nv->name,"host",4)) ||
        (nv->namelen==14 && !strncasecmp((char *)nv->name,"content-length",14)) ||
        (nv->namelen==6 && !strncasecmp((char *)nv->name,"expect",6))) continue;
    memcpy(request+off,nv->name,nv->namelen);off+=nv->namelen;
    memcpy(request+off,": ",2);off+=2;memcpy(request+off,nv->value,nv->valuelen);off+=nv->valuelen;
    memcpy(request+off,"\r\n",2);off+=2;
  }
  memcpy(request+off,"\r\n",2);off+=2;
  if (stream->data_len) memcpy(request+off,stream->data_buf,stream->data_len);
  off+=stream->data_len;
  stream_mapping_t *m=calloc(1,sizeof(*m));
  if (!m) {free(request);return 503;}
  m->client_stream_id=stream->stream_id;m->backend_stream_id=1;m->ep_idx=bs->ep_idx;m->created_ts=time(NULL);
  HASH_ADD_INT(bs->stream_map,client_stream_id,m);
#ifdef HAVE_DP_GPU_ROUTING
  m->load_held=h2_load_unit_take((proxy_epval_t *)bs->epv,bs->ep_idx);
#endif
  int rv=proxy_h2_backend_add_send_buffer(bs,(const uint8_t *)request,off);free(request);
  if (rv<0 || proxy_h2_backend_drain_send_buffer(bs)<0) return 503;
  return 0;
}

/**
 * Create or get backend HTTP/2 session for endpoint
 */
backend_h2_session_t *
proxy_h2_get_backend_session(proxy_h2_session_t *client_session,
                               proxy_fd_ent_t *pfe,
                               int slot,
                               int ep_idx,
                               void *epv,
                               int backend_fd,
                               void *ssl)
{
  backend_h2_session_t *backend_session = NULL;
  nghttp2_session_callbacks *callbacks = NULL;
  int rv;

  if (!client_session || !pfe || slot < 0 || ep_idx < 0 || backend_fd <= 0) {
    log_error("[HTTP/2 Backend] Invalid parameters for backend session creation");
    return NULL;
  }

  /* Sessions are keyed by the per-connection SLOT, never by ep_idx: two
   * model pools on one rule both contain an endpoint 0, and a stream of
   * pool B must not be submitted into pool A's session because the
   * indexes happen to match. The slot was allocated against (epv, ep_idx)
   * by the forwarder, so a hit here is a same-pool, same-endpoint reuse. */
  HASH_FIND_INT(client_session->backend_sessions, &slot, backend_session);
  if (backend_session) {
    return backend_session;
  }

  // Create new backend session
  backend_session = calloc(1, sizeof(backend_h2_session_t));
  if (!backend_session) {
    log_error("[HTTP/2 Backend] ep[%d]: Failed to allocate backend session", ep_idx);
    return NULL;
  }

  backend_session->backend_fd = backend_fd;
  backend_session->slot = slot;
  backend_session->ep_idx = ep_idx;
  sp_pool_hold(&backend_session->epv, epv);
  backend_session->client_session = client_session;
  backend_session->ssl = ssl;
  backend_session->connected = 1;
  pthread_mutex_init(&backend_session->send_lock, NULL);
  
  // Create nghttp2 callbacks for backend
  rv = nghttp2_session_callbacks_new(&callbacks);
  if (rv != 0) {
    log_error("[HTTP/2 Backend] ep[%d]: nghttp2_session_callbacks_new failed: %s",
              ep_idx, nghttp2_strerror(rv));
    sp_pool_hold(&backend_session->epv, NULL);
    free(backend_session);
    return NULL;
  }
  
  // Set backend-specific callbacks
  nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, 
                                                        proxy_h2_backend_on_frame_recv_callback);
  nghttp2_session_callbacks_set_on_header_callback(callbacks,
                                                    proxy_h2_backend_on_header_callback);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks,
                                                             proxy_h2_backend_on_data_chunk_recv_callback);
  nghttp2_session_callbacks_set_on_stream_close_callback(callbacks,
                                                          proxy_h2_backend_on_stream_close_callback);
  
  // Create backend session in CLIENT mode (we connect to backend as HTTP/2 client)
  rv = nghttp2_session_client_new(&backend_session->session, callbacks, backend_session);
  nghttp2_session_callbacks_del(callbacks);
  
  if (rv != 0) {
    log_error("[HTTP/2 Backend] ep[%d]: nghttp2_session_client_new failed: %s",
              ep_idx, nghttp2_strerror(rv));
    pthread_mutex_destroy(&backend_session->send_lock);
    sp_pool_hold(&backend_session->epv, NULL);
    free(backend_session);
    return NULL;
  }
  
  // Submit client connection preface (required for HTTP/2)
  nghttp2_submit_settings(backend_session->session, NGHTTP2_FLAG_NONE, NULL, 0);
  
  // Send initial frames to backend
  pthread_mutex_lock(&backend_session->send_lock);

  if (ssl) {
    // Send via SSL
    ssize_t sent;
    const uint8_t *send_data;
    while ((sent = nghttp2_session_mem_send(backend_session->session, &send_data)) > 0) {
      SSL_write(ssl, send_data, sent);
      // Note: Statistics are accounted at socket layer (SSL_write), not here
    }
  } else {
    // Send via plain TCP
    ssize_t sent;
    const uint8_t *send_data;
    while ((sent = nghttp2_session_mem_send(backend_session->session, &send_data)) > 0) {
      send(backend_fd, send_data, sent, 0);
      // Note: Statistics are accounted at socket layer (send), not here
    }
  }
  
  pthread_mutex_unlock(&backend_session->send_lock);
  
  // Add to client session's backend sessions hash
  HASH_ADD_INT(client_session->backend_sessions, slot, backend_session);
  
  return backend_session;
}

// ============================================================================
// Backend Send Buffer Management (Bug Fix for WANT_WRITE/WANT_READ retry)
// Mirrors HTTP/1.1 cache mechanism (sockproxy.c:286-788)
// ============================================================================

/**
 * Add data to backend send buffer
 * Called when SSL_write/send returns WANT_WRITE or WANT_READ
 * Mirrors proxy_add_xmitcache() from sockproxy.c:286-354
 */
int
proxy_h2_backend_add_send_buffer(backend_h2_session_t *backend_session,
                                  const uint8_t *data, size_t len)
{
  backend_send_buffer_t *new_buf;

  if (!backend_session || !data || len == 0) {
    return -1;
  }

  // Allocate buffer entry + data (single allocation for efficiency)
  new_buf = calloc(1, sizeof(backend_send_buffer_t) + len);
  if (!new_buf) {
    log_error("[HTTP/2 Backend] ep[%d]: Failed to allocate send buffer (%zu bytes)",
              backend_session->ep_idx, len);
    return -1;
  }

  // Setup buffer (data follows structure in memory)
  new_buf->data = (uint8_t *)(new_buf + 1);
  memcpy(new_buf->data, data, len);
  new_buf->total_len = len;
  new_buf->sent_len = 0;
  new_buf->pending = 1;
  new_buf->next = NULL;

  // Add to tail of linked list (FIFO order)
  pthread_mutex_lock(&backend_session->send_lock);

  if (backend_session->send_buffer_tail) {
    backend_session->send_buffer_tail->next = new_buf;
    backend_session->send_buffer_tail = new_buf;
  } else {
    backend_session->send_buffer_head = new_buf;
    backend_session->send_buffer_tail = new_buf;
  }

  backend_session->send_buffer_total_size += len;

  pthread_mutex_unlock(&backend_session->send_lock);

  log_debug("[HTTP/2 Backend] ep[%d]: Buffered %zu bytes (total buffered: %zu bytes)",
            backend_session->ep_idx, len, backend_session->send_buffer_total_size);

  return 0;
}

/**
 * Drain backend send buffer (retry pending sends)
 * Called on EPOLLOUT events or after adding to buffer
 * Mirrors proxy_xmit_cache() from sockproxy.c:501-788
 */
int
proxy_h2_backend_drain_send_buffer(backend_h2_session_t *backend_session)
{
  backend_send_buffer_t *curr, *tmp;
  int n;

  if (!backend_session) {
    return -1;
  }

  pthread_mutex_lock(&backend_session->send_lock);

  // Set draining flag to prevent race conditions
  backend_session->send_buffer_draining = 1;

  curr = backend_session->send_buffer_head;
  if (!curr) {
    // Buffer empty
    backend_session->send_buffer_draining = 0;
    pthread_mutex_unlock(&backend_session->send_lock);
    return 0;
  }

  // Drain buffers in FIFO order
  while (curr) {
    size_t remaining = curr->total_len - curr->sent_len;
    uint8_t *send_ptr = curr->data + curr->sent_len;

    if (backend_session->ssl) {
      // SSL/TLS send
      n = SSL_write(backend_session->ssl, send_ptr, remaining);
      if (n <= 0) {
        int ssl_err = SSL_get_error(backend_session->ssl, n);

        switch (ssl_err) {
        case SSL_ERROR_WANT_WRITE:
        case SSL_ERROR_WANT_READ:
          // Socket not ready - keep buffer and wait for next EPOLLOUT
          log_debug("[HTTP/2 Backend] ep[%d]: Drain paused (SSL %s), waiting for EPOLLOUT",
                    backend_session->ep_idx,
                    ssl_err == SSL_ERROR_WANT_WRITE ? "WANT_WRITE" : "WANT_READ");
          backend_session->send_buffer_draining = 0;
          pthread_mutex_unlock(&backend_session->send_lock);
          return 0;  // Not an error - just need to retry later

        case SSL_ERROR_SYSCALL:
        case SSL_ERROR_SSL:
        default:
          // Fatal SSL error
          log_error("[HTTP/2 Backend] ep[%d]: SSL_write failed during buffer drain: %s",
                    backend_session->ep_idx, ERR_error_string(ERR_get_error(), NULL));
          
#ifdef HAVE_HTTP_TRACE
          // CRITICAL: Emit REQ_END for backend SSL errors
          // HTTP/2 uses multiplexed streams, so emit trace for the client connection
          if (backend_session->client_session && backend_session->client_session->pfe) {
            proxy_fd_ent_t *client_pfe = backend_session->client_session->pfe;
            if (client_pfe->odir == 0 && client_pfe->root_span_id != 0 && is_tracing_enabled()) {
              uint64_t duration_us = 0;
              if (client_pfe->req_start_ts > 0) {
                uint64_t now = get_timestamp_ns();
                duration_us = (now - client_pfe->req_start_ts) / 1000;
              }
              
              // Set HTTP 500 Internal Server Error for backend SSL failures
              client_pfe->http_status_code = 500;
              
              log_info("[TRACE_ERROR_H2] fd=%d: Emitting REQ_END with status 500 (backend SSL error) duration=%luμs",
                       client_pfe->fd, duration_us);
              
              emit_trace_event(client_pfe, LXB_EVENT_REQ_END, duration_us);
              client_pfe->root_span_id = 0;
            }
          }
#endif
          
          backend_session->send_buffer_draining = 0;
          pthread_mutex_unlock(&backend_session->send_lock);
          return -1;
        }
      }
    } else {
      // Plaintext send
      n = send(backend_session->backend_fd, send_ptr, remaining, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n <= 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          // Socket not ready - keep buffer and wait for next EPOLLOUT
          log_debug("[HTTP/2 Backend] ep[%d]: Drain paused (EAGAIN), waiting for EPOLLOUT",
                    backend_session->ep_idx);
          backend_session->send_buffer_draining = 0;
          pthread_mutex_unlock(&backend_session->send_lock);
          return 0;  // Not an error - just need to retry later
        }

        // Fatal socket error
        log_error("[HTTP/2 Backend] ep[%d]: send() failed during buffer drain: %s",
                  backend_session->ep_idx, strerror(errno));
        
#ifdef HAVE_HTTP_TRACE
        // CRITICAL: Emit REQ_END for backend send errors
        if (backend_session->client_session && backend_session->client_session->pfe) {
          proxy_fd_ent_t *client_pfe = backend_session->client_session->pfe;
          if (client_pfe->odir == 0 && client_pfe->root_span_id != 0 && is_tracing_enabled()) {
            uint64_t duration_us = 0;
            if (client_pfe->req_start_ts > 0) {
              uint64_t now = get_timestamp_ns();
              duration_us = (now - client_pfe->req_start_ts) / 1000;
            }
            
            // Set HTTP 500 Internal Server Error for backend send failures
            client_pfe->http_status_code = 500;
            
            log_info("[TRACE_ERROR_H2] fd=%d: Emitting REQ_END with status 500 (backend send error) duration=%luμs",
                     client_pfe->fd, duration_us);
            
            emit_trace_event(client_pfe, LXB_EVENT_REQ_END, duration_us);
            client_pfe->root_span_id = 0;
          }
        }
#endif
        
        backend_session->send_buffer_draining = 0;
        pthread_mutex_unlock(&backend_session->send_lock);
        return -1;
      }
    }

    // Update sent progress
    curr->sent_len += n;
    backend_session->frames_sent++;  // Statistics

    // Check if this buffer is fully sent
    if (curr->sent_len >= curr->total_len) {
      // Buffer complete - remove from list and free
      tmp = curr;
      curr = curr->next;
      backend_session->send_buffer_head = curr;

      if (!curr) {
        backend_session->send_buffer_tail = NULL;  // List now empty
      }

      backend_session->send_buffer_total_size -= tmp->total_len;
      free(tmp);

      log_debug("[HTTP/2 Backend] ep[%d]: Buffer entry drained (remaining buffers: %zu bytes)",
                backend_session->ep_idx, backend_session->send_buffer_total_size);
    } else {
      // Partial send - update offset and continue
      log_debug("[HTTP/2 Backend] ep[%d]: Partial send %d/%zu bytes",
                backend_session->ep_idx, n, remaining);
      continue;
    }
  }

  // All buffers drained successfully
  backend_session->send_buffer_draining = 0;
  pthread_mutex_unlock(&backend_session->send_lock);

  log_debug("[HTTP/2 Backend] ep[%d]: All send buffers drained successfully",
            backend_session->ep_idx);

  return 0;
}

/**
 * Destroy all send buffers
 * Called during backend session cleanup
 */
void
proxy_h2_backend_destroy_send_buffer(backend_h2_session_t *backend_session)
{
  backend_send_buffer_t *curr, *tmp;

  if (!backend_session) {
    return;
  }

  pthread_mutex_lock(&backend_session->send_lock);

  curr = backend_session->send_buffer_head;
  while (curr) {
    tmp = curr->next;
    free(curr);
    curr = tmp;
  }

  backend_session->send_buffer_head = NULL;
  backend_session->send_buffer_tail = NULL;
  backend_session->send_buffer_total_size = 0;
  backend_session->send_buffer_draining = 0;

  pthread_mutex_unlock(&backend_session->send_lock);
}

/**
 * Handle backend EPOLLOUT event
 * Called from event loop when backend fd becomes writable
 */
int
proxy_h2_handle_backend_writable(proxy_fd_ent_t *pfe)
{
  backend_h2_session_t *backend_session;

  if (!pfe || !pfe->backend_h2_session) {
    log_error("[HTTP/2 Backend] Invalid pfe or no backend session for EPOLLOUT");
    return -1;
  }

  backend_session = pfe->backend_h2_session;

  // Drain pending send buffers
  if (backend_session->send_buffer_head) {
    log_debug("[HTTP/2 Backend] ep[%d]: EPOLLOUT triggered, draining send buffer",
              backend_session->ep_idx);

    if (proxy_h2_backend_drain_send_buffer(backend_session) < 0) {
      log_error("[HTTP/2 Backend] ep[%d]: Failed to drain send buffer on EPOLLOUT",
                backend_session->ep_idx);
      return -1;
    }

    // If buffer now empty, remove EPOLLOUT from event monitoring
    if (!backend_session->send_buffer_head) {
      log_debug("[HTTP/2 Backend] ep[%d]: Send buffer empty, removing EPOLLOUT monitoring",
                backend_session->ep_idx);
      proxy_notify_add_fd(backend_session->backend_fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe);
    }
  }

  return 0;
}

/**
 * Destroy backend HTTP/2 session
 */
void
proxy_h2_backend_session_destroy(backend_h2_session_t *backend_session)
{
  if (!backend_session) {
    return;
  }

  // ============================================================================
  // BUG FIX: Cleanup send buffers before destroying session
  // ============================================================================
  proxy_h2_backend_destroy_send_buffer(backend_session);

  // Delete all stream mappings and free allocated headers
  stream_mapping_t *mapping, *tmp;
  HASH_ITER(hh, backend_session->stream_map, mapping, tmp) {
    HASH_DEL(backend_session->stream_map, mapping);
#ifdef HAVE_DP_GPU_ROUTING
    /* A mapping still here never saw its backend stream close: its unit is
     * released now, with the session, or it would outlive the connection. */
    h2_load_unit_release((proxy_epval_t *)backend_session->epv,
                         mapping->ep_idx, &mapping->load_held);
#endif

    // Free allocated header storage
    if (mapping->response_headers) {
      for (size_t i = 0; i < mapping->response_headers_count; i++) {
        free((void *)mapping->response_headers[i].name);
        free((void *)mapping->response_headers[i].value);
      }
      free(mapping->response_headers);
    }

    /* The request data source is freed on the backend stream's close; a
     * mapping torn down with the session never reached that close. */
    if (mapping->data_source) {
      free(mapping->data_source);
    }

    free(mapping);
  }

  // Delete nghttp2 session
  if (backend_session->session) {
    nghttp2_session_del(backend_session->session);
    backend_session->session = NULL;
  }

  /* The fd is NOT closed here. It belongs to the backend proxy_fd_ent_t that
   * was created around it, exactly as an HTTP/1.1 backend leg does: that pfe
   * is deregistered by proxy_release_rfd_ctx and closed by its own
   * proxy_release_fd_ctx(.., 1). Closing it here as well would hand the same
   * descriptor number back to the kernel twice — the second close landing on
   * whatever connection has since been handed that number. The two creation
   * failure paths in proxy_h2_forward_to_backend are the only places where no
   * pfe ever took ownership, and each closes the fd itself. */
  pthread_mutex_destroy(&backend_session->send_lock);
  sp_pool_hold(&backend_session->epv, NULL);
  free(backend_session);
}

/**
 * Send pending frames to client
 */
int
proxy_h2_client_send(proxy_h2_session_t *client_session)
{
  int rv;
  
  if (!client_session || !client_session->session) {
    return -1;
  }
  
  rv = nghttp2_session_send(client_session->session);
  if (rv != 0) {
    // ⚠️ CRITICAL FIX for gRPC streaming: Handle client disconnection gracefully
    // Same logic as proxy_h2_handle_client_data - if client disconnected during
    // backend→client response forwarding, don't propagate fatal error
    if (rv == NGHTTP2_ERR_CALLBACK_FAILURE) {
      // Client disconnected while sending backend response
      log_debug("[HTTP/2] Client disconnected during backend response send, cleaning up gracefully");
      client_session->goaway_recv = 1;  // Mark for cleanup
      return 0;  // Success - let event loop clean up
    }
    
    log_error("[HTTP/2] nghttp2_session_send failed: %s", nghttp2_strerror(rv));
    return -1;
  }
  
  return 0;
}

// ============================================================================
// Session Management
// ============================================================================

/**
 * Initialize HTTP/2 session after ALPN negotiation
 */
int
proxy_setup_h2_session(proxy_fd_ent_t *pfe, int is_client)
{
  nghttp2_session_callbacks *callbacks;
  int rv;
  
  if (!pfe) {
    return -1;
  }
    
  // Allocate session context
  pfe->h2_session = calloc(1, sizeof(proxy_h2_session_t));
  if (!pfe->h2_session) {
    log_error("[HTTP/2] Failed to allocate session");
    return -1;
  }

  pfe->h2_session->pfe = pfe;  // Back pointer for statistics
  pfe->h2_session->is_client = is_client;
  pfe->h2_session->h2_enabled = 1;
  pfe->h2_session->max_concurrent_streams = 100;  // Default
  pfe->h2_session->created_ts = time(NULL);
  /* A client session owes its first HEADERS within the header-completion
   * deadline, counted from the preface. Cleared on END_HEADERS. */
  if (!is_client && !sp_hdr_armed(&pfe->l7_hdr)) {
    proxy_hdr_arm(pfe, pfe->h2_session->created_ts, 0);
  }

  // METRICS: Track HTTP/2 session creation (TIER 1, Metric #4)
  atomic_fetch_add(&global_stats.h2_sessions, 1);
  pfe->protocol_version = 2;  // HTTP/2
  /* Bounded-load units on this leg belong to its stream mappings from here
   * on; the connection holds none (sockproxy_h2_load.h). */
  pfe->load_units_per_stream = 1;
  
  // Initialize backpressure tracking (same pattern as HTTP/1.1 cache)
  pfe->h2_session->total_response_buffer_size = 0;
  pfe->h2_session->backpressure_active = 0;
  
  // Create callbacks
  rv = nghttp2_session_callbacks_new(&callbacks);
  if (rv != 0) {
    log_error("[HTTP/2] nghttp2_session_callbacks_new failed: %s",
              nghttp2_strerror(rv));
    free(pfe->h2_session);
    pfe->h2_session = NULL;
    return -1;
  }
  
  // Set callbacks
  nghttp2_session_callbacks_set_send_callback(callbacks, proxy_h2_send_callback);
  nghttp2_session_callbacks_set_recv_callback(callbacks, proxy_h2_recv_callback);
  nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, proxy_h2_on_frame_recv_callback);
  if (!is_client) {
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks,
        proxy_h2_on_begin_headers_callback);
  }
  nghttp2_session_callbacks_set_on_header_callback(callbacks, proxy_h2_on_header_callback);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, proxy_h2_on_data_chunk_recv_callback);
  nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, proxy_h2_on_stream_close_callback);
  
  // Create session
  if (is_client) {
    rv = nghttp2_session_client_new(&pfe->h2_session->session, callbacks, pfe);
  } else {
    rv = nghttp2_session_server_new(&pfe->h2_session->session, callbacks, pfe);
  }
  
  nghttp2_session_callbacks_del(callbacks);
  
  if (rv != 0) {
    log_error("[HTTP/2] nghttp2_session_new failed: %s", nghttp2_strerror(rv));
    free(pfe->h2_session);
    pfe->h2_session = NULL;
    return -1;
  }
  
  // Configure session settings
  nghttp2_settings_entry iv[3] = {
    {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100},  // Limit concurrent streams
    {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 65535},   // 64KB window
    {NGHTTP2_SETTINGS_ENABLE_PUSH, 0}                // Disable server push
  };
  
  rv = nghttp2_submit_settings(pfe->h2_session->session, NGHTTP2_FLAG_NONE, iv, 3);
  if (rv != 0) {
    log_error("[HTTP/2] nghttp2_submit_settings failed: %s", nghttp2_strerror(rv));
    nghttp2_session_del(pfe->h2_session->session);
    free(pfe->h2_session);
    pfe->h2_session = NULL;
    return -1;
  }
  
  // Send initial SETTINGS frame
  rv = nghttp2_session_send(pfe->h2_session->session);
  if (rv != 0) {
    log_error("[HTTP/2] nghttp2_session_send failed: %s", nghttp2_strerror(rv));
    nghttp2_session_del(pfe->h2_session->session);
    free(pfe->h2_session);
    pfe->h2_session = NULL;
    return -1;
  }
  return 0;
}

/**
 * Detect HTTP/2 from ALPN and initialize session
 */
int
proxy_check_and_setup_h2(proxy_fd_ent_t *pfe)
{
  if (!pfe) {
    return -1;
  }
  
  // P6 FIX: Support both HTTPS (via ALPN) and plaintext HTTP/2 (prior knowledge)
  if (pfe->ssl) {
    // HTTPS path: Check ALPN protocol negotiation
    const unsigned char *alpn_proto;
    unsigned int alpn_len;
    SSL_get0_alpn_selected(pfe->ssl, &alpn_proto, &alpn_len);
    
    if (alpn_len == 2 && memcmp(alpn_proto, "h2", 2) == 0) {
      return proxy_setup_h2_session(pfe, 0);  // Server mode
    } else if (alpn_len == 8 && memcmp(alpn_proto, "http/1.1", 8) == 0) {
      pfe->protocol_version = 1;
      return -1;  // HTTP/1.1
    } else if (alpn_len == 0) {
      pfe->protocol_version = 1;
      return -1;  // HTTP/1.1 fallback
    } else {
      pfe->protocol_version = 1;
      return -1;
    }
  } else {
    // Plaintext HTTP/2 path (h2c - HTTP/2 Cleartext)
    // Caller has already detected HTTP/2 connection preface
    return proxy_setup_h2_session(pfe, 0);  // Server mode
  }
}

/*
 * proxy_h2_inject_resp_headers — NON-TERMINAL response
 * header injector. See sockproxy_h2.h for the full contract.
 *
 * The genuinely net-new C primitive of (76-RESEARCH Pitfall 2 /
 * 76-PATTERNS "No Analog Found" / A4). It appends `extra` headers into the
 * per-stream collected response-header set that the backend->client relay
 * (proxy_h2_backend_on_frame_recv_callback, the HEADERS case) submits to the
 * client via nghttp2_submit_headers(). It deliberately does NOT submit anything
 * itself and does NOT touch any frame flag — the relay forwards the *backend's*
 * END_STREAM bit, so the backend DATA frames (the body) keep flowing. Contrast
 * proxy_h2_send_l7_synthetic() below, which is TERMINAL (NULL data provider =>
 * END_STREAM, no body) and is the wrong tool for "200 + injected header + body".
 *
 * Names/values are deep-copied (malloc+memcpy) so the existing per-mapping
 * cleanup loops free them uniformly; mapping->data_source (the request DATA
 * provider) is never touched, so the body stays attached.
 */
size_t
proxy_h2_drop_resp_header(stream_mapping_t *mapping, const char *name,
                          size_t namelen)
{
  size_t i, j, dropped = 0;

  if (!mapping || !mapping->response_headers || !name || namelen == 0)
    return 0;
  for (i = 0, j = 0; i < mapping->response_headers_count; i++) {
    nghttp2_nv *nv = &mapping->response_headers[i];
    if (nv->namelen == namelen &&
        !strncasecmp((const char *)nv->name, name, namelen)) {
      free(nv->name);
      free(nv->value);
      dropped++;
      continue;
    }
    mapping->response_headers[j++] = *nv;
  }
  mapping->response_headers_count = j;
  return dropped;
}

size_t
proxy_h2_drop_resp_refusal_mark(stream_mapping_t *mapping)
{
  size_t i, j, dropped = 0;

  if (!mapping || !mapping->response_headers)
    return 0;
  for (i = 0, j = 0; i < mapping->response_headers_count; i++) {
    nghttp2_nv *nv = &mapping->response_headers[i];
    if (sp_refusal_hdr_is_mark(nv->name, nv->namelen)) {
      free(nv->name);
      free(nv->value);
      dropped++;
      continue;
    }
    mapping->response_headers[j++] = *nv;
  }
  mapping->response_headers_count = j;
  return dropped;
}

int
proxy_h2_inject_resp_headers(stream_mapping_t *mapping,
                             const nghttp2_nv *extra, size_t nextra)
{
  if (!mapping)
    return -1;
  if (!extra || nextra == 0)
    return 0; /* nothing to do — a valid no-op */

  /* Allocate the collection array if the relay has not started it yet. This
   * mirrors proxy_h2_backend_on_header_callback's lazy-alloc so the injector is
   * safe to call before or after the backend header callback has run. */
  if (!mapping->response_headers) {
    mapping->response_headers_capacity = 16;
    mapping->response_headers =
        calloc(mapping->response_headers_capacity, sizeof(nghttp2_nv));
    if (!mapping->response_headers) {
      mapping->response_headers_capacity = 0;
      return -1;
    }
    mapping->response_headers_count = 0;
  }

  int injected = 0;
  for (size_t i = 0; i < nextra; i++) {
    /* Skip malformed entries defensively (no name, or a NUL/CR/LF in the name
     * would be an h2 protocol violation). Value may legitimately be empty. */
    if (!extra[i].name || extra[i].namelen == 0)
      continue;

    /* Grow storage if at capacity (doubling, same idiom as the backend
     * collection path). On a grow failure we stop but keep what we appended —
     * the relay still emits a valid, non-terminal frame. */
    if (mapping->response_headers_count >= mapping->response_headers_capacity) {
      size_t new_cap = mapping->response_headers_capacity
                           ? mapping->response_headers_capacity * 2
                           : 16;
      nghttp2_nv *grown = realloc(mapping->response_headers,
                                  new_cap * sizeof(nghttp2_nv));
      if (!grown)
        break;
      mapping->response_headers = grown;
      mapping->response_headers_capacity = new_cap;
    }

    nghttp2_nv *nv = &mapping->response_headers[mapping->response_headers_count];

    nv->name = malloc(extra[i].namelen);
    if (!nv->name)
      break;
    memcpy(nv->name, extra[i].name, extra[i].namelen);
    nv->namelen = extra[i].namelen;

    if (extra[i].valuelen > 0) {
      nv->value = malloc(extra[i].valuelen);
      if (!nv->value) {
        free(nv->name);
        break;
      }
      memcpy(nv->value, extra[i].value, extra[i].valuelen);
    } else {
      /* Empty value: allocate 1 byte so the cleanup free() is always paired
       * with a malloc and never a static/borrowed pointer. */
      nv->value = malloc(1);
      if (!nv->value) {
        free(nv->name);
        break;
      }
    }
    nv->valuelen = extra[i].valuelen;

    /* Force NONE: never propagate a caller flag that could alter framing. The
     * relay owns END_STREAM (from the backend). */
    nv->flags = NGHTTP2_NV_FLAG_NONE;

    mapping->response_headers_count++;
    injected++;
  }

  return injected;
}

/*
 * proxy_h2_send_l7_synthetic — see sockproxy_l7policy.h for the full contract.
 *
 * Emit a synthetic terminal L7 response (REJECT or REDIRECT) on the ACTIVE h2
 * stream via nghttp2 framing. l7_send_reject/l7_send_redirect (sockproxy_l7policy.c)
 * write raw "HTTP/1.1 ..." bytes + shutdown() on pfe->fd; that is correct for H1
 * but is an HTTP/2 protocol violation on an h2 socket — the client's framing layer
 * sees garbage and aborts the whole connection (curl returns 000). This is the
 * H1/H2 parity fix: on an active h2 session we answer the specific stream
 * with a HEADERS-only response (END_STREAM via NULL data provider) and leave the
 * connection open (h2 multiplexes — only this stream closes). The body is omitted
 * on h2: the gate (and Octavia) assert only the status code and, for REDIRECT, the
 * Location header — both carried in the HEADERS frame.
 *
 * Returns 0 when handled on h2 (caller must NOT also do the H1 raw send); -1 when
 * pfe is not on an active h2 session (caller falls back to the H1 raw path).
 */
/* The deny record of a refusal made on one stream outside the gate's verdict
 * frame, with the identity the gate stamped on the stream. Taken before the
 * answer: the answer can free the stream. Streams of AI-gateway rules only,
 * as on HTTP/1.1. */
static void
h2_record_local_deny(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                     int stage, int status_code, const char *model,
                     const char *error_code)
{
  if (!pfe || !stream || !stream->ai_gw_mode)
    return;
  ai_gw_record_local_deny(stage, stream->request_id, notify_worker_id(),
                          stream->svc_ident, model, stream->tenant_id,
                          stream->auth_key_id, stream->auth_user_id,
                          status_code, error_code, pfe->l7_peer_ip,
                          stream->l7_origin_ip,
                          (int)stream->l7_trusted_hops,
                          (int)stream->auth_src, stream->auth_net_identity,
                          (int)stream->adm_priority,
                          AI_GW_CLASS_INFO(stream->adm_class_set, stream->adm_class,
                                           stream->adm_objective_denied,
                                           stream->adm_hint_not_applied),
                          stream->adm_objective,
                          stream->headers_complete ? &stream->corr.rec : NULL);
}

int
proxy_h2_send_l7_synthetic(proxy_fd_ent_t *pfe, int status_code,
                           const char *location, const char *body)
{
  (void)body;  /* body intentionally omitted on h2 — status/Location suffice */

  if (!pfe || !pfe->h2_session || !pfe->h2_session->h2_enabled ||
      !pfe->h2_session->session)
    return -1;  /* not an active HTTP/2 session — caller uses the H1 raw path */

  int32_t sid = pfe->h2_session->l7_active_stream_id;
  if (sid <= 0)
    return -1;  /* no stream under dispatch to answer — fall back to H1 raw */

  char status_str[8];
  snprintf(status_str, sizeof(status_str), "%d", status_code);

  /* HEADERS-only: :status (always), location (REDIRECT only), content-length: 0,
   * and on a REJECT the refusal mark (below).
   * Positional nghttp2_nv init mirrors the 503 responder below (line ~2337). */
  nghttp2_nv hdrs[5];
  char rid[SP_REFUSAL_RID_MAX + 1];
  size_t nvlen = 0;
  hdrs[nvlen].name = (uint8_t *)":status";
  hdrs[nvlen].value = (uint8_t *)status_str;
  hdrs[nvlen].namelen = 7;
  hdrs[nvlen].valuelen = strlen(status_str);
  hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  nvlen++;
  if (location && location[0]) {
    hdrs[nvlen].name = (uint8_t *)"location";
    hdrs[nvlen].value = (uint8_t *)location;
    hdrs[nvlen].namelen = 8;
    hdrs[nvlen].valuelen = strlen(location);
    hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;
  }
  hdrs[nvlen].name = (uint8_t *)"content-length";
  hdrs[nvlen].value = (uint8_t *)"0";
  hdrs[nvlen].namelen = 14;
  hdrs[nvlen].valuelen = 1;
  hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  nvlen++;

  /* The records, as for every answer the gateway writes itself: a REJECT or
   * a no-match is a refusal at ROUTE; a REDIRECT completes the request with
   * its 3xx, which the stream's settle records. Before the answer, which can
   * free the stream. */
  proxy_h2_stream_t *l7_stream = find_stream(pfe->h2_session, sid);
  if (l7_stream) {
    h2_note_local_answer(l7_stream, (uint16_t)status_code);
    if (location && location[0])
      l7_stream->metric_response_status = status_code;
    else
      h2_record_local_deny(pfe, l7_stream, AI_GW_STAGE_ROUTE, status_code,
                           l7_stream->effective_model, "l7_policy_reject");
  }

  /* A REJECT is a refusal at ROUTE and says so, with the request's ID where
   * the stream has one that can be a field value (sockproxy_refusal_mark.h);
   * a REDIRECT completes the request and carries no mark. The ID is copied:
   * the answer can free the stream. */
  if (!(location && location[0])) {
    const char *stage_name = sp_refusal_stage_name(AI_GW_STAGE_ROUTE);

    hdrs[nvlen].name = (uint8_t *)SP_REFUSAL_STAGE_HDR_H2;
    hdrs[nvlen].value = (uint8_t *)stage_name;
    hdrs[nvlen].namelen = sizeof(SP_REFUSAL_STAGE_HDR_H2) - 1;
    hdrs[nvlen].valuelen = strlen(stage_name);
    hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;
    if (l7_stream && sp_refusal_rid_ok(l7_stream->request_id)) {
      snprintf(rid, sizeof(rid), "%s", l7_stream->request_id);
      hdrs[nvlen].name = (uint8_t *)SP_REFUSAL_RID_HDR_H2;
      hdrs[nvlen].value = (uint8_t *)rid;
      hdrs[nvlen].namelen = sizeof(SP_REFUSAL_RID_HDR_H2) - 1;
      hdrs[nvlen].valuelen = strlen(rid);
      hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
      nvlen++;
    }
  }

  /* NULL data provider => END_STREAM is set on the HEADERS frame (no body). */
  int rv = nghttp2_submit_response(pfe->h2_session->session, sid,
                                   hdrs, nvlen, NULL);
  if (rv != 0) {
    log_error("[HTTP/2] L7 synthetic submit failed (stream %d status %d): %s",
              sid, status_code, nghttp2_strerror(rv));
    return 0;  /* it IS an h2 stream — do NOT fall back to raw HTTP/1.1 bytes */
  }
  nghttp2_session_send(pfe->h2_session->session);

  log_debug("[HTTP/2] L7 synthetic %d emitted on stream %d (location=%s)",
            status_code, sid, (location && location[0]) ? location : "-");
  return 0;
}

/*
 * proxy_h2_send_ai_deny — terminal AI-gate refusal on ONE stream.
 *
 * The L7 synthetic above answers policy REJECT/REDIRECTs and carries only
 * :status/location; a gate denial owes the client the FULL H1 response
 * contract: the status, the Retry-After hint on the rate arms, and the
 * machine-readable JSON error body — the error code is how a client (and
 * the cicd oracle) tells WHICH arm refused, e.g. missing_token (the JWT
 * arm decided) vs invalid_api_key. Body shapes mirror the H1 responder
 * byte-for-byte: {"error","retry_after"} when retry_body, else
 * {"error","message"}. HEADERS + DATA(END_STREAM); the connection stays
 * open — h2 multiplexes, only this stream ends.
 */
typedef struct {
  uint8_t *data;
  size_t len;
  size_t offset;
} h2_deny_body_ctx_t;

static void
proxy_h2_free_deny_body(proxy_h2_stream_t *stream)
{
  h2_deny_body_ctx_t *ctx;

  if (!stream || !stream->deny_body_ctx)
    return;
  ctx = (h2_deny_body_ctx_t *)stream->deny_body_ctx;
  free(ctx->data);
  free(ctx);
  stream->deny_body_ctx = NULL;
}

static ssize_t
proxy_h2_deny_body_read_callback(nghttp2_session *session, int32_t stream_id,
                                 uint8_t *buf, size_t length,
                                 uint32_t *data_flags,
                                 nghttp2_data_source *source, void *user_data)
{
  h2_deny_body_ctx_t *ctx = (h2_deny_body_ctx_t *)source->ptr;
  size_t remaining = ctx->len - ctx->offset;
  size_t to_copy = (remaining < length) ? remaining : length;

  (void)session; (void)stream_id; (void)user_data;
  if (to_copy > 0) {
    memcpy(buf, ctx->data + ctx->offset, to_copy);
    ctx->offset += to_copy;
  }
  /* Signal EOF at end-of-body but do NOT free here: the STREAM owns the ctx
   * and destroy_stream frees it. Freeing on EOF would leak whenever the client
   * resets the stream before this callback drains the body (the callback then
   * never runs), and would risk a double free against destroy_stream. */
  if (ctx->offset >= ctx->len)
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  return (ssize_t)to_copy;
}

/* The headers a refusal frame holds after its fixed four: the caller's, and
 * the two of the refusal mark (H2_DENY_MARK_HDRS), which the frame adds
 * itself. A caller's list built in a fixed array is checked against its
 * share at compile time (H2_DENY_EXTRA_FITS); a longer list at run time is a
 * defect, never sent short. */
#define H2_DENY_EXTRA_MAX 8
#define H2_DENY_MARK_HDRS 2
#define H2_DENY_EXTRA_FITS(arr)                                           \
  _Static_assert(sizeof(arr) / sizeof((arr)[0]) <=                         \
                 H2_DENY_EXTRA_MAX - H2_DENY_MARK_HDRS,                    \
                 "an HTTP/2 refusal's header list is longer than its frame")

/* Frame a terminal refusal on ONE stream: :status, content-type, an
 * optional retry-after, the caller's extra headers, the refusal mark, and
 * the body. The multiplexed connection stays alive.
 *
 * `stage` is the AI_GW_STAGE_* of a refusal made before any backend was
 * chosen: the frame then names it (x-loxilb-refusal-stage). AI_GW_STAGE_NONE
 * is an outage and names none. Either way the frame echoes the stream's own
 * request ID (x-request-id) when the stream has one that can be a field
 * value; a stream answered before its ID exists carries none
 * (sockproxy_refusal_mark.h). */
static int
h2_send_deny_frame(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                   int status_code, int retry_after,
                   const char *body, int blen,
                   const nghttp2_nv *extra, size_t n_extra, int stage)
{
  if (!pfe || !stream || !pfe->h2_session || !pfe->h2_session->session)
    return -1;

  int32_t stream_id = stream->stream_id;

  /* Every refusal and outage frame passes here: the class count of an answer
   * the gateway wrote, no TTFB sample (rule 2). */
  h2_note_local_answer(stream, (uint16_t)status_code);

  char status_str[8];
  char retry_str[16];
  char clen_str[16];
  /* The mark. The ID is read here: nghttp2 copies a field's value when the
   * response is submitted, and the stream is not read after that. */
  const char *stage_name = sp_refusal_stage_name(stage);
  const char *rid = sp_refusal_rid_ok(stream->request_id) ?
                    stream->request_id : NULL;
  size_t n_mark = (stage_name ? 1 : 0) + (rid ? 1 : 0);

  snprintf(status_str, sizeof(status_str), "%d", status_code);
  if (blen < 0 || !body)
    blen = 0;

  /* The body must outlive this frame: nghttp2 pulls it from the read
   * callback asynchronously. On allocation failure the refusal still
   * stands, just body-less — denying is the part that may not fail. */
  h2_deny_body_ctx_t *ctx = NULL;
  if (blen > 0) {
    ctx = calloc(1, sizeof(*ctx));
    if (ctx) {
      ctx->data = malloc((size_t)blen);
      if (!ctx->data) {
        free(ctx);
        ctx = NULL;
      } else {
        memcpy(ctx->data, body, (size_t)blen);
        ctx->len = (size_t)blen;
      }
    }
  }

  /* The stream owns the body from here: destroy_stream frees it even if the
   * client resets the stream before nghttp2 drains it. A denied stream sends
   * exactly one response, so this never overwrites a live ctx. */
  stream->deny_body_ctx = ctx;

  snprintf(clen_str, sizeof(clen_str), "%d", ctx ? blen : 0);

  /* :status, content-type, retry-after, content-length, then at most
   * H2_DENY_EXTRA_MAX of the caller's and the mark's together (the
   * capacity refusal sends six of its own, and the mark's two). */
  nghttp2_nv hdrs[4 + H2_DENY_EXTRA_MAX];
  size_t nvlen = 0;
  if (n_extra + n_mark > H2_DENY_EXTRA_MAX) {
    /* Never a refusal with headers missing. A debug build stops here; a
     * product build resets the stream, so its client is not left waiting,
     * and the anomaly counter says a defect ran. */
#ifdef SP_DEBUG_ASSERTS
    assert(n_extra + n_mark <= H2_DENY_EXTRA_MAX);
#endif
    atomic_fetch_add_explicit(&fc_anomaly_total[FC_A_H2_DENY_HEADERS], 1,
                              memory_order_relaxed);
    log_error("[HTTP/2] stream %d: refusal %d has %zu headers, the frame holds %d: reset",
              stream_id, status_code, n_extra + n_mark, H2_DENY_EXTRA_MAX);
    stream->deny_body_ctx = NULL;
    if (ctx) {
      free(ctx->data);
      free(ctx);
    }
    stream->response_sent = 1;
    nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                              stream_id, NGHTTP2_INTERNAL_ERROR);
    nghttp2_session_send(pfe->h2_session->session);
    return -1;
  }
  hdrs[nvlen].name = (uint8_t *)":status";
  hdrs[nvlen].value = (uint8_t *)status_str;
  hdrs[nvlen].namelen = 7;
  hdrs[nvlen].valuelen = strlen(status_str);
  hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  nvlen++;
  hdrs[nvlen].name = (uint8_t *)"content-type";
  hdrs[nvlen].value = (uint8_t *)"application/json";
  hdrs[nvlen].namelen = 12;
  hdrs[nvlen].valuelen = 16;
  hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  nvlen++;
  if (retry_after > 0) {
    snprintf(retry_str, sizeof(retry_str), "%d", retry_after);
    hdrs[nvlen].name = (uint8_t *)"retry-after";
    hdrs[nvlen].value = (uint8_t *)retry_str;
    hdrs[nvlen].namelen = 11;
    hdrs[nvlen].valuelen = strlen(retry_str);
    hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;
  }
  hdrs[nvlen].name = (uint8_t *)"content-length";
  hdrs[nvlen].value = (uint8_t *)clen_str;
  hdrs[nvlen].namelen = 14;
  hdrs[nvlen].valuelen = strlen(clen_str);
  hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  nvlen++;
  for (size_t i = 0; i < n_extra; i++)
    hdrs[nvlen++] = extra[i];
  /* Last, so every header a refusal carried before keeps its place. */
  if (stage_name) {
    hdrs[nvlen].name = (uint8_t *)SP_REFUSAL_STAGE_HDR_H2;
    hdrs[nvlen].value = (uint8_t *)stage_name;
    hdrs[nvlen].namelen = sizeof(SP_REFUSAL_STAGE_HDR_H2) - 1;
    hdrs[nvlen].valuelen = strlen(stage_name);
    hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;
  }
  if (rid) {
    hdrs[nvlen].name = (uint8_t *)SP_REFUSAL_RID_HDR_H2;
    hdrs[nvlen].value = (uint8_t *)rid;
    hdrs[nvlen].namelen = sizeof(SP_REFUSAL_RID_HDR_H2) - 1;
    hdrs[nvlen].valuelen = strlen(rid);
    hdrs[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;
  }

  nghttp2_data_provider data_prd;
  nghttp2_data_provider *prd = NULL;
  if (ctx) {
    data_prd.source.ptr = ctx;
    data_prd.read_callback = proxy_h2_deny_body_read_callback;
    prd = &data_prd;
  }

  int rv = nghttp2_submit_response(pfe->h2_session->session, stream_id,
                                   hdrs, nvlen, prd);
  if (rv != 0) {
    log_error("[AIGateway][HTTP/2] deny submit failed (stream %d status %d): %s",
              stream_id, status_code, nghttp2_strerror(rv));
    /* nghttp2 never took the data provider, so free the body now (clears the
     * stream's pointer so destroy_stream does not double free). */
    proxy_h2_free_deny_body(stream);
    /* Still an h2 stream: refuse it outright rather than leaving it open. */
    nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                              stream_id, NGHTTP2_INTERNAL_ERROR);
  }
  nghttp2_session_send(pfe->h2_session->session);
  return 0;
}

static int
proxy_h2_send_ai_deny(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                      int status_code, int retry_after, int retry_body,
                      const char *error_code, const char *error_msg, int stage)
{
  char body[512];
  int blen;

  proxy_epval_t *mcp_pool0=pfe ? sp_pool_first(pfe->head):NULL;
  if (mcp_pool0 && mcp_pool0->mcp_stateless && error_code &&
      !strncmp(error_code,"mcp_",4)) {
    size_t len=0;
    char *denial=sp_mcp_error_json(NULL,status_code,(const char *)stream->data_buf,stream->data_len,&len);
    int ret=h2_send_deny_frame(pfe,stream,status_code,retry_after,denial,(int)len,NULL,0,stage);
    free(denial);return ret;
  }
  if (!error_code || !error_code[0])
    error_code = "denied";
  if (retry_body) {
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"retry_after\":%d}\r\n",
                    error_code, retry_after);
  } else {
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"message\":\"%s\"}\r\n",
                    error_code, error_msg ? error_msg : "");
  }
  if (blen < 0 || blen >= (int)sizeof(body))
    blen = 0;
  return h2_send_deny_frame(pfe, stream, status_code, retry_after, body, blen,
                            NULL, 0, stage);
}

/* A refusal the stream's dispatch made outside the gate's verdict frame,
 * before any backend was chosen (route, framing): the deny record
 * (h2_record_local_deny), then the answer. The class counter has no HTTP/2
 * responses at all (F-7). */
static int
h2_send_local_refusal(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                      int stage, int status_code, const char *model,
                      const char *error_code, const char *error_msg)
{
  h2_record_local_deny(pfe, stream, stage, status_code, model, error_code);
  return proxy_h2_send_ai_deny(pfe, stream, status_code, 0, 0, error_code,
                               error_msg, stage);
}

/* An outage answer on one stream: no backend could take it. The status is
 * the stream's response, so its settle records a completion with it,
 * outcome "completed", as the HTTP/1.1 twin (sp_send_local_outage) does. */
static int
h2_send_local_outage(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                     int status_code, const char *error_code,
                     const char *error_msg)
{
  stream->metric_response_status = status_code;
  return proxy_h2_send_ai_deny(pfe, stream, status_code, 0, 0, error_code,
                               error_msg, AI_GW_STAGE_NONE);
}

/* An MCP answer the gateway frames on one stream, with the JSON-RPC body and
 * the headers its caller built, recorded by what its status means: a 4xx
 * refuses the request as framed (the deny record, AI_GW_STAGE_FRAMING, the
 * error named after the status), a 5xx is an outage (the stream's status,
 * which its settle records as a completion). The class counter has no
 * HTTP/2 responses at all (F-7). */
static int
h2_send_mcp_frame(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                  int status_code, const char *body, int blen,
                  const nghttp2_nv *extra, size_t n_extra)
{
  if (status_code >= 500)
    stream->metric_response_status = status_code; /* its settle completes it */
  else
    h2_record_local_deny(pfe, stream, AI_GW_STAGE_FRAMING, status_code,
                         stream->effective_model, sp_mcp_refusal_code(status_code));
  return h2_send_deny_frame(pfe, stream, status_code, 0, body, blen,
                            extra, n_extra,
                            status_code >= 500 ? AI_GW_STAGE_NONE :
                                                 AI_GW_STAGE_FRAMING);
}

/* A capacity refusal on one stream: the H2 twin of sp_h1_send_capacity_deny,
 * with the same admission headers an upstream router reads and the same
 * Retry-After (5 s for a drain, 1 s otherwise: a stream never queues), and
 * for a stream whose class was resolved (`cls`) its class and its band's
 * wait window in force. */
static int
proxy_h2_send_capacity_deny(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                            int status_code, const char *error_code,
                            const char *error_msg, uint32_t inflight,
                            uint32_t queued, uint32_t limit, int retry_after,
                            const char *cls, uint32_t band_wait_ms,
                            const char *dropped_reason)
{
  char body[512];
  char inflight_str[16], queued_str[16], limit_str[16], wait_str[16];
  int blen;

  if (status_code == 503) {
    /* The same body the HTTP/1.1 answer has (sp_h1_send_capacity_deny):
     * retry_after equals the retry-after header. */
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"message\":\"%s\",\"retry_after\":%d}\r\n",
                    error_code, error_msg ? error_msg : "", retry_after);
  } else {
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"retry_after\":1,\"jitter_hint_ms\":250}\r\n",
                    error_code);
  }
  if (blen < 0 || blen >= (int)sizeof(body))
    blen = 0;
  snprintf(inflight_str, sizeof(inflight_str), "%u", inflight);
  snprintf(queued_str, sizeof(queued_str), "%u", queued);
  snprintf(limit_str, sizeof(limit_str), "%u", limit);
  snprintf(wait_str, sizeof(wait_str), "%u", band_wait_ms);
  nghttp2_nv extra[6] = {
    { (uint8_t *)"x-loxilb-admission-inflight", (uint8_t *)inflight_str,
      27, strlen(inflight_str), NGHTTP2_NV_FLAG_NONE },
    { (uint8_t *)"x-loxilb-admission-queued", (uint8_t *)queued_str,
      25, strlen(queued_str), NGHTTP2_NV_FLAG_NONE },
    { (uint8_t *)"x-loxilb-admission-limit", (uint8_t *)limit_str,
      24, strlen(limit_str), NGHTTP2_NV_FLAG_NONE },
    { (uint8_t *)SP_CLASS_HDR_CLASS, (uint8_t *)(cls ? cls : ""),
      sizeof(SP_CLASS_HDR_CLASS) - 1, cls ? strlen(cls) : 0, NGHTTP2_NV_FLAG_NONE },
    { (uint8_t *)"x-loxilb-admission-band-wait-ms", (uint8_t *)wait_str,
      31, strlen(wait_str), NGHTTP2_NV_FLAG_NONE },
    /* Last, so the three that every refusal carries stay first. */
    { (uint8_t *)SP_LLMD_REASON_HDR, (uint8_t *)(dropped_reason ? dropped_reason : ""),
      sizeof(SP_LLMD_REASON_HDR) - 1, dropped_reason ? strlen(dropped_reason) : 0,
      NGHTTP2_NV_FLAG_NONE },
  };
  H2_DENY_EXTRA_FITS(extra);
  /* The class pair is dropped when no class was resolved; the reason is
   * dropped when the rule does not speak the llm-d convention. The list is
   * contiguous, so the reason moves up over a dropped pair. */
  if (dropped_reason && !cls)
    extra[3] = extra[5];
  return h2_send_deny_frame(pfe, stream, status_code, retry_after, body, blen,
                            extra, (cls ? 5 : 3) + (dropped_reason ? 1 : 0),
                            AI_GW_STAGE_CAPACITY);
}

/* ---- capacity admission at the HTTP/2 stream site ---------------------------
 *
 * The stream's twin of the H1 site: the policy gate ran above and stamped
 * the identity on the stream; the pool is resolved here; the service unit is
 * taken before any selector and the endpoint unit after the pick, before
 * the backend connect. A refusal is a terminal response on THIS stream and
 * is recorded with the stream's identity. */
static void
sp_fc_h2_shed(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
              proxy_epval_t *tepval, fc_verdict_t v, int role)
{
  int status;
  const char *code;

  /* A sheddable stream is shed at whichever ceiling it met (the service
   * gate already says so for its own). */
  v = fc_band_verdict(&tepval->fc, &stream->fc, v);
  status = (v == FC_NO_CAPACITY || v == FC_DRAINING) ? 503 : 429;
  code = v == FC_NO_CAPACITY ? "admission_no_capacity"
       : v == FC_DRAINING ? "gateway_draining"
       : v == FC_TENANT_SHARE ? "admission_tenant_share"
       : v == FC_BAND_SHED ? "admission_shed"
       : "admission_capacity";
  const char *msg = v == FC_NO_CAPACITY ? "no healthy endpoint has capacity"
                  : v == FC_DRAINING ? "the gateway is draining for maintenance"
                  : "";
  uint32_t inflight = fc_inflight(&tepval->fc);
  uint32_t queued = fc_queued(&tepval->fc);
  uint32_t limit = fc_limit_for(&tepval->fc, role);
  /* Read before the release below and the send that frees the stream. */
  const char *cls = stream->adm_class_set ? sp_class_name(stream->adm_class) : NULL;
  uint32_t band_wait_ms = fc_band_wait_ms(&tepval->fc, stream->fc.band);
  const char *dropped_reason =
    tepval->fc.cfg.llmd_headers ? sp_llmd_reason_of(code) : NULL;

  /* A stream never waits: over a ceiling is a refusal on the stream, and
   * the decision is counted here, where it is written. */
  if (v == FC_SHED)
    fc_count(&tepval->fc, FC_R_CAPACITY_SHED);
  else if (v == FC_BAND_SHED)
    fc_count_band(&tepval->fc, FC_R_SHED, stream->fc.band);
  else if (v == FC_DRAINING)
    fc_count(&tepval->fc, FC_R_DRAINING);
  else if (v == FC_TENANT_SHARE)
    fc_count(&tepval->fc, FC_R_TENANT_SHARE);
  ai_gw_record_capacity_deny(stream->request_id, notify_worker_id(),
                             stream->svc_ident, stream->effective_model,
                             stream->tenant_id, stream->auth_key_id,
                             stream->auth_user_id, status, code,
                             pfe ? pfe->l7_peer_ip : "",
                             stream->l7_origin_ip,
                             (int)stream->l7_trusted_hops,
                             (int)stream->auth_src, stream->auth_net_identity,
                             (int)stream->adm_priority,
                             AI_GW_CLASS_INFO(stream->adm_class_set, stream->adm_class,
                                              stream->adm_objective_denied,
                                              stream->adm_hint_not_applied),
                             stream->adm_objective,
                             stream->headers_complete ? &stream->corr.rec : NULL);
  log_debug("[AIGateway][HTTP/2] stream=%d capacity refused: status=%d code=%s "
           "role=%d inflight=%u limit=%u tenant=%s model=%s",
           stream->stream_id, status, code, role, inflight, limit,
           stream->tenant_id, stream->effective_model);
  fc_permit_release(&stream->fc);
  /* Last: with the request complete, the answer ends the stream and frees
   * it before the send returns, so everything above reads it first. */
  proxy_h2_send_capacity_deny(pfe, stream, status, code, msg, inflight, queued,
                              limit, v == FC_DRAINING ? 5 : 1,
                              cls, band_wait_ms, dropped_reason);
}

/* 0 = proceed; -1 = refused, terminal response framed on the stream. */
static int
sp_fc_h2_gate_service(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                      proxy_epval_t *tepval)
{
  int is_post = stream->method[0] && !strcasecmp(stream->method, "POST");

  /* The class headers have their own trigger: a request is given a class
   * whether or not its pool has a ceiling. */
  stream->class_expose =
    (stream->adm_class_set && tepval->fc.cfg.expose_headers) ? 1 : 0;
  fc_permit_release(&stream->fc);
  if (fc_active(&tepval->fc) &&
      !(tepval->mcp_stateless && is_post) &&
      !fc_is_inference_request(is_post, stream->path)) {
    fc_bypass(&tepval->fc, &stream->fc);
    return 0;
  }
  {
    /* The stream's own tenant: concurrent streams may carry different
     * credentials. */
    fc_verdict_t v = fc_service_acquire_band(&tepval->fc, &stream->fc,
                                             fc_tenant_key(stream->tenant_id),
                                             fc_band_of(stream->adm_class));
    if (v == FC_SHED || v == FC_DRAINING || v == FC_TENANT_SHARE ||
        v == FC_BAND_SHED) {
      sp_fc_h2_shed(pfe, stream, tepval, v, -1);
      return -1;
    }
  }
  return 0;
}

/* The endpoint the unit landed on, or -1 (refused, response framed). */
static int
sp_fc_h2_gate_endpoint(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                       proxy_epval_t *tepval, int ep_idx)
{
  fc_verdict_t v = FC_ADMIT;
  int ep;

  if (stream->fc.state != FC_P_EXECUTING)
    return ep_idx;
  sp_mcp_fc_scope mcp_scope={.pool=tepval,.request=pfe};
  ep = fc_ep_acquire_any(&tepval->fc, &stream->fc, FC_ROLE_NORMAL, ep_idx,
                         tepval->n_eps,
                         tepval->mcp_stateless ? sp_mcp_fc_eligible :
                         sp_route_subset(pfe, tepval) ? sp_fc_route_eligible : sp_fc_normal_eligible,
                         tepval->mcp_stateless || sp_route_subset(pfe, tepval) ?
                         (void *)&mcp_scope : (void *)tepval, &v);
  if (ep < 0) {
    sp_fc_h2_shed(pfe, stream, tepval, v, FC_ROLE_NORMAL);
    return -1;
  }
  return ep;
}

/* See sockproxy_h2.h. The stream IDs are collected first: answering a stream
 * ends it, and its end may take the mapping it was found through. */
int
proxy_h2_backend_leg_unanswered(proxy_fd_ent_t *client, proxy_fd_ent_t *backend)
{
  backend_h2_session_t *bs;
  stream_mapping_t *mapping, *tmp;
  int32_t *ids;
  unsigned int n = 0, cap;
  int answered = 0;

  if (!client || !backend || !client->h2_session || !client->h2_session->session) {
    return 0;
  }
  bs = (backend_h2_session_t *)backend->backend_h2_session;
  if (!bs || bs->leg_ended) {
    return 0;
  }
  bs->leg_ended = 1;
  cap = HASH_COUNT(bs->stream_map);
  if (cap == 0) {
    return 0;
  }
  ids = calloc(cap, sizeof(*ids));
  if (!ids) {
    /* Unanswered, these streams would wait for a response that cannot
     * come: end the client connection instead, the way it ended before. */
    log_error("[HTTP/2] fd=%d: cannot answer the %u streams of an ended backend leg",
              client->fd, cap);
    shutdown(client->fd, SHUT_RDWR);
    return 0;
  }
  HASH_ITER(hh, bs->stream_map, mapping, tmp) {
    if (n < cap) {
      ids[n++] = mapping->client_stream_id;
    }
  }
  for (unsigned int i = 0; i < n; i++) {
    proxy_h2_stream_t *stream = find_stream(client->h2_session, ids[i]);

    /* A response the backend already ended is queued whole on the relay,
     * which ends the stream by itself. */
    if (!stream || stream->resp.reset_submitted || stream->resp.eos_sent ||
        stream->resp.eos_pending) {
      continue;
    }
    /* Answered here means answered: the client read path must not forward
     * the stream again while the answer waits for the client's window. */
    stream->response_sent = 1;
    if (stream->resp.final_headers_sent) {
      h2_resp_relay_reset(client->h2_session, stream, NGHTTP2_INTERNAL_ERROR);
      answered++;
      continue;
    }
    if (h2_send_local_outage(client, stream, 503, "backend_unreachable",
            "the backend endpoint closed the connection before it answered") == 0) {
      answered++;
    }
  }
  free(ids);
  nghttp2_session_send(client->h2_session->session);
  return answered;
}

static int h2_client_end_claim(proxy_fd_ent_t *pfe, int reason, int err,
                               const proxy_fd_ent_t *leg);

void
proxy_h2_client_end_mark(proxy_fd_ent_t *pfe, int reason, int err,
                         const proxy_fd_ent_t *leg)
{
  (void)h2_client_end_claim(pfe, reason, err, leg);
}

void
proxy_h2_client_end_mark_deadline(proxy_fd_ent_t *pfe, int check,
                                  int64_t age_s, uint32_t deadline_ms)
{
  if (!h2_client_end_claim(pfe, SP_H2_END_HDR_DEADLINE, 0, NULL))
    return;
  pfe->h2_end_hdr_check = (uint8_t)check;
  pfe->h2_end_hdr_age_s = age_s;
  pfe->h2_end_hdr_ms = deadline_ms;
  /* The stream whose header block armed the clock (0: the preface). The
   * session's last stream is read by the end line, on the connection's own
   * worker: this may run on the health thread. */
  pfe->h2_end_hdr_stream = __atomic_load_n(&pfe->l7_hdr.stream, __ATOMIC_RELAXED);
}

/* 1 when this call recorded the cause (and wrote the fields with it). */
static int
h2_client_end_claim(proxy_fd_ent_t *pfe, int reason, int err,
                    const proxy_fd_ent_t *leg)
{
  uint8_t none = SP_H2_END_UNRECORDED;

  if (!pfe || pfe->odir != 0 || !pfe->h2_session)
    return 0;
  /* Workers and the health thread both record causes, under no common
   * lock: the first to claim the reason writes the rest. */
  if (!__atomic_compare_exchange_n(&pfe->h2_end_reason, &none, (uint8_t)reason, 0,
                                   __ATOMIC_RELAXED, __ATOMIC_RELAXED))
    return 0;
  pfe->h2_end_errno = err;
  pfe->h2_end_leg_fd = -1;
  pfe->h2_end_leg_ep = -1;
  if (leg) {
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);

    pfe->h2_end_leg_fd = leg->fd;
    pfe->h2_end_leg_ep = leg->ep_num;
    /* An HTTP/2 leg kept its endpoint from creation; any other leg is named
     * from its socket, while that is still connected. */
    if (leg->leg_ep_xip) {
      pfe->h2_end_leg_ip = leg->leg_ep_xip;
      pfe->h2_end_leg_port = ntohs(leg->leg_ep_xport);
    } else if (leg->fd > 0 && getpeername(leg->fd, (struct sockaddr *)&sa, &sl) == 0 &&
               sa.sin_family == AF_INET) {
      pfe->h2_end_leg_ip = sa.sin_addr.s_addr;
      pfe->h2_end_leg_port = ntohs(sa.sin_port);
    }
  }
  return 1;
}

void
proxy_h2_client_end_log(proxy_fd_ent_t *pfe)
{
  static const char *const reasons[] = {
    "unrecorded", "client_eof", "client_error", "session_error",
    "header_deadline", "idle_timeout", "backend_leg_ended",
    "listener_deleted", "endpoint_teardown", "deferred_close", "reaper",
  };
  static const char *const xff[] = { "none", "replaced", "extended" };
  static const char *const hdr_checks[] = { "-", "h2_read", "h1_read", "clock" };
  proxy_h2_session_t *s;
  unsigned int hc;
  long long conn_age_s;
  unsigned int r;
  int err;
  char leg_ip[INET_ADDRSTRLEN] = "-";
  long long ago_ms = -1;

  if (!pfe || pfe->odir != 0 || !(s = pfe->h2_session))
    return;
  r = __atomic_load_n(&pfe->h2_end_reason, __ATOMIC_RELAXED);
  if (r >= sizeof(reasons) / sizeof(reasons[0]))
    r = 0;
  err = pfe->h2_end_errno;
  if (r == SP_H2_END_UNRECORDED && pfe->fd > 0) {
    socklen_t el = sizeof(err);
    if (getsockopt(pfe->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0)
      err = errno;
  }
  if (pfe->h2_end_leg_ip)
    inet_ntop(AF_INET, &pfe->h2_end_leg_ip, leg_ip, sizeof(leg_ip));
  if (pfe->h2_last_req_ms)
    ago_ms = (long long)(proxy_mono_ms() - pfe->h2_last_req_ms);
  hc = r == SP_H2_END_HDR_DEADLINE ? pfe->h2_end_hdr_check : 0;
  if (hc >= sizeof(hdr_checks) / sizeof(hdr_checks[0]))
    hc = 0;
  conn_age_s = s->created_ts ? (long long)(time(NULL) - s->created_ts) : -1;

#define H2_END_FMT "[HTTP/2] client connection ended: reason=%s fd=%d peer=%s " \
  "open_streams=%d last_request_ms_ago=%lld leg_fd=%d leg_ep=%d leg_endpoint=%s:%u " \
  "errno=%d xff=%s trusted_ranges=%u conn_age_s=%lld hdr_check=%s hdr_age_s=%lld " \
  "hdr_deadline_ms=%u hdr_stream=%d last_stream=%d"
#define H2_END_ARGS reasons[r], pfe->fd, pfe->l7_peer_ip[0] ? pfe->l7_peer_ip : "-", \
  s->active_stream_count, ago_ms, \
  r == SP_H2_END_LEG ? pfe->h2_end_leg_fd : -1, r == SP_H2_END_LEG ? pfe->h2_end_leg_ep : -1, \
  leg_ip, (unsigned)pfe->h2_end_leg_port, err, \
  xff[pfe->l7_xff_verdict <= SP_XFF_EXTENDED ? pfe->l7_xff_verdict : 0], \
  (unsigned)pfe->l7_xff_ntrusted, conn_age_s, hdr_checks[hc], \
  hc ? (long long)pfe->h2_end_hdr_age_s : -1LL, hc ? pfe->h2_end_hdr_ms : 0u, \
  hc ? pfe->h2_end_hdr_stream : -1, hc && s->session ? \
  nghttp2_session_get_last_proc_stream_id(s->session) : -1
  /* The client leaving, and an end the gateway chose on schedule, are
   * ordinary: info. An end that took requests with it, or came from an
   * error, is a warning. */
  if (r == SP_H2_END_CLIENT_EOF || r == SP_H2_END_IDLE ||
      (r == SP_H2_END_LEG && s->active_stream_count == 0))
    log_info(H2_END_FMT, H2_END_ARGS);
  else
    log_warn(H2_END_FMT, H2_END_ARGS);
#undef H2_END_FMT
#undef H2_END_ARGS
}

/* See sockproxy_h2.h. */
void
proxy_h2_backend_leg_init(proxy_fd_ent_t *bpfe, int fd, void *ssl,
                          proxy_map_ent_t *ent, int ep_idx,
                          proxy_epval_t *tepval, backend_h2_session_t *bs)
{
  bpfe->fd = fd;
  bpfe->ssl = ssl;
  bpfe->odir = 1;                     // Backend direction (outbound from proxy)
  bpfe->head = ent;                   // Link to proxy_map_ent_t
  bpfe->protocol_version = 2;         // HTTP/2
  bpfe->ep_num = ep_idx;              // Endpoint index INSIDE its pool —
  sp_pool_hold(&bpfe->epv, tepval);   // with epv this pair IS the slot's
                                      // reuse identity (see slot search)
  /* The leg takes no P/D unit of its own. It holds a pool, so its teardown
   * runs the P/D release (pd_cleanup), which releases on any index >= 0:
   * left at the allocator's 0 it handed back endpoint 0's prefill and decode
   * units and woke a request parked on it. The HTTP/1.1 leg clears the same
   * index (and holds no pool). */
  bpfe->pd_prefill_ep_idx = -1;
  bpfe->pd_decode_ep_idx = -1;
  bpfe->load_units_per_stream = 1;    // units live on the mappings, not here
  bpfe->stype = PROXY_SOCK_ACTIVE;    // Active connection
  bpfe->used = 1;                     // Mark as in use
  bpfe->backend_h2_session = bs;      // For event handler lookup
  if (tepval && ep_idx >= 0 && ep_idx < tepval->n_eps) {
    bpfe->leg_ep_xip = tepval->eps[ep_idx].xip;      // the endpoint, for the
    bpfe->leg_ep_xport = tepval->eps[ep_idx].xport;  // client's end line
  }
}

/* See sockproxy_h2.h. */
int
proxy_h2_backend_leg_end(proxy_fd_ent_t *pfe)
{
  backend_h2_session_t *bs = pfe ? pfe->backend_h2_session : NULL;
  proxy_fd_ent_t *client;

  if (!bs || bs->bridge_h1 || !bs->client_session) {
    return 0;
  }
  client = bs->client_session->pfe;
  if (!client || bs->slot < 0 || bs->slot >= MAX_PROXY_EP ||
      client->rfd_ent[bs->slot] != pfe) {
    return 0;
  }
  (void)proxy_h2_backend_leg_unanswered(client, pfe);
  return 1;
}

/**
 * Cleanup HTTP/2 session and all streams
 *
 * Teardown-only, and it never enters the control plane — see the contract on
 * the streams below. Call it from proxy_pdestroy for the client pfe while the
 * backend links are still intact, i.e. BEFORE proxy_release_rfd_ctx.
 */
void
proxy_h2_cleanup_session(proxy_fd_ent_t *pfe)
{
  if (!pfe || !pfe->h2_session) {
    return;
  }

  proxy_h2_session_t *h2_sess = pfe->h2_session;

  /* Streams go FIRST, and without settling. Two reasons, both load-bearing:
   *   - The settle charges the control plane, which re-enters the
   *     non-recursive PROXY_LOCK this runs under. proxy_pdestroy has already
   *     collected these streams' settles for emission after it unlocks.
   *   - Emptying the stream hash now makes the backend-side close callback
   *     harmless: it settles whatever find_stream() hands back, and with the
   *     hash empty that is NULL. So a callback fired from any
   *     nghttp2_session_del below cannot reach a freed stream or the
   *     control plane. */
  proxy_h2_stream_t *stream, *tmp;
  HASH_ITER(hh, h2_sess->streams, stream, tmp) {
    h2_stream_free(h2_sess, stream);
  }

  // Destroy all backend sessions
  backend_h2_session_t *backend_session, *backend_tmp;
  HASH_ITER(hh, h2_sess->backend_sessions, backend_session, backend_tmp) {
    HASH_DEL(h2_sess->backend_sessions, backend_session);
    /* Drop the owning backend pfe's view of this session before freeing it.
     * That pfe outlives this call — proxy_release_rfd_ctx only MARKS it for
     * eviction, so its own teardown (and any EPOLLOUT that beats the evict)
     * runs afterwards and would otherwise read freed memory through
     * pfe->backend_h2_session. */
    if (backend_session->slot >= 0 && backend_session->slot < MAX_PROXY_EP) {
      proxy_fd_ent_t *bpfe = pfe->rfd_ent[backend_session->slot];
      if (bpfe && bpfe->backend_h2_session == backend_session) {
        bpfe->backend_h2_session = NULL;
      }
    }
    proxy_h2_backend_session_destroy(backend_session);
  }

  // Delete nghttp2 session
  if (h2_sess->session) {
    nghttp2_session_del(h2_sess->session);
    h2_sess->session = NULL;
  }

  // Free session structure
  free(h2_sess);
  pfe->h2_session = NULL;
  pfe->protocol_version = 1;  // Reset to HTTP/1.1
}

// ============================================================================
// Data Handling
// ============================================================================

/**
 * Handle incoming HTTP/2 data from client
 */
int
proxy_h2_handle_client_data(proxy_fd_ent_t *pfe)
{
  int rv;
  
  if (!pfe || !pfe->h2_session) {
    return -1;
  }
  
  // ✅ FIX: Use nghttp2_session_mem_recv() instead of nghttp2_session_recv()
  // This reads from pfe->rcvbuf (already filled by event loop) instead of
  // trying to read from socket again (which would block/fail in non-blocking mode)
  if (pfe->rcv_off > 0) {

    ssize_t consumed = nghttp2_session_mem_recv(pfe->h2_session->session,
                                                 pfe->rcvbuf, pfe->rcv_off);
    if (consumed < 0) {
      log_error("[HTTP/2] nghttp2_session_mem_recv failed: %s",
                nghttp2_strerror((int)consumed));
      return -1;
    }
  }
  
  /* Forward the complete requests. A forward can send: any frames queued
   * go out with it, and another stream whose answer was waiting for the
   * client's window can end and be freed there. So nothing holds a stream
   * across a forward, not even the walk's next pointer: the ready streams
   * are listed by id first, and each is found again before it goes. */
  proxy_h2_stream_t *stream, *tmp;
  int32_t ready_local[64], *ready = ready_local;
  unsigned int n_streams = HASH_COUNT(pfe->h2_session->streams), n_ready = 0;

  if (n_streams > sizeof(ready_local) / sizeof(ready_local[0])) {
    ready = malloc(n_streams * sizeof(*ready));
    if (!ready) {
      log_error("[HTTP/2] fd=%d: no memory to list %u streams", pfe->fd, n_streams);
      return -1;
    }
  }
  HASH_ITER(hh, pfe->h2_session->streams, stream, tmp) {
    if (stream->headers_complete && stream->data_complete && !stream->response_sent)
      ready[n_ready++] = stream->stream_id;
  }
  for (unsigned int i = 0; i < n_ready; i++) {
    stream = find_stream(pfe->h2_session, ready[i]);
    if (!stream || stream->response_sent)
      continue;   /* ended or answered by an earlier forward's send */
    rv = proxy_h2_forward_to_backend(pfe, stream);
    if (rv == 0) {
      // A local terminal answer may have closed and freed this stream.
      proxy_h2_stream_t *live=find_stream(pfe->h2_session,ready[i]);
      if (live) live->response_sent = 1;
    } else {
      log_error("[HTTP/2] ✗ Failed to forward stream %d to backend", ready[i]);
    }
  }
  if (ready != ready_local)
    free(ready);
  
  // Send any pending frames to client
  // ⚠️ CRITICAL FIX for gRPC streaming: Handle client disconnection gracefully
  // In gRPC bidirectional streaming, client may disconnect while proxy is processing
  // requests. If send fails with callback error (EPIPE/ECONNRESET), we should:
  //   1. NOT propagate error up (prevents session cleanup loop)
  //   2. Mark session as dead (prevents future sends)
  //   3. Return success (allows event loop to clean up naturally)
  rv = nghttp2_session_send(pfe->h2_session->session);
  if (rv < 0) {
    // Check if this is a client disconnection (callback failure from EPIPE/ECONNRESET)
    if (rv == NGHTTP2_ERR_CALLBACK_FAILURE) {
      // Client disconnected during send - this is NORMAL for gRPC streaming
      // Mark session as terminated but don't fail catastrophically
      log_debug("[HTTP/2] Client disconnected during send (fd=%d), cleaning up gracefully", pfe->fd);
      pfe->h2_session->goaway_recv = 1;  // Mark session for cleanup
      
      // Return success - let event loop handle cleanup via HUP/error detection
      // This prevents infinite error loops and allows proper fd cleanup
      return 0;  // Changed from -1
    }
    
    // Other errors (non-disconnection) are still fatal
    log_error("[HTTP/2] nghttp2_session_send failed: %s (fd=%d)", 
              nghttp2_strerror(rv), pfe->fd);
    return -1;
  }
  
  return 0;
}

/* Called with send_lock held once the retry buffer is not empty: moves every
 * further frame nghttp2 has queued into the buffer, behind the ones already
 * there, arms EPOLLOUT and tries a drain. Releases send_lock. Returns 0, or -1
 * if a frame could not be buffered. */
static int
h2_backend_queue_rest(backend_h2_session_t *backend_session, proxy_fd_ent_t *backend_pfe,
                      int backend_fd)
{
  ssize_t sent;
  const uint8_t *send_data;

  while ((sent = nghttp2_session_mem_send(backend_session->session, &send_data)) > 0) {
    pthread_mutex_unlock(&backend_session->send_lock);
    if (proxy_h2_backend_add_send_buffer(backend_session, send_data, sent) < 0) {
      log_error("[HTTP/2 Backend] ep[%d]: Failed to buffer %zd bytes for retry",
                backend_session->ep_idx, sent);
      return -1;
    }
    pthread_mutex_lock(&backend_session->send_lock);
  }
  pthread_mutex_unlock(&backend_session->send_lock);

  if (backend_pfe) {
    proxy_notify_add_fd(backend_fd, NOTI_TYPE_IN|NOTI_TYPE_OUT|NOTI_TYPE_HUP, backend_pfe);
  }
  proxy_h2_backend_drain_send_buffer(backend_session);
  return 0;
}

/* Write every frame the backend session has queued: requests, and also the
 * WINDOW_UPDATE, SETTINGS ACK and RST_STREAM frames nghttp2 queues while it
 * receives. Frames the socket cannot take now are buffered and retried on
 * EPOLLOUT. Returns 0, or -1 on a write error. */
static int
h2_backend_flush(backend_h2_session_t *backend_session, proxy_fd_ent_t *backend_pfe,
                 int backend_fd)
{
  // ============================================================================
  // BUG FIX: Send frames to backend with WANT_WRITE/WANT_READ retry support
  // Mirrors HTTP/1.1 pattern from sockproxy.c:286-354 (proxy_add_xmitcache)
  // ============================================================================
  pthread_mutex_lock(&backend_session->send_lock);

  if (backend_session->send_buffer_head) {
    /* Earlier frames still wait in the retry buffer. Writing new ones directly
     * would put them on the wire ahead of those, so queue behind them. */
    return h2_backend_queue_rest(backend_session, backend_pfe, backend_fd);
  }

  if (backend_session->ssl) {
    // Send via SSL with retry buffering
    ssize_t sent;
    const uint8_t *send_data;
    while ((sent = nghttp2_session_mem_send(backend_session->session, &send_data)) > 0) {
      int rv = SSL_write(backend_session->ssl, send_data, sent);
      if (rv <= 0) {
        int ssl_err = SSL_get_error(backend_session->ssl, rv);
        if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ) {
          // ✅ BUG FIX: Buffer unsent data for retry instead of dropping
          pthread_mutex_unlock(&backend_session->send_lock);

          if (proxy_h2_backend_add_send_buffer(backend_session, send_data, sent) < 0) {
            log_error("[HTTP/2 Backend] ep[%d]: Failed to buffer %zd bytes for retry",
                      backend_session->ep_idx, sent);
            return -1;
          }

          if (backend_pfe) {
            // Register EPOLLOUT for retry when socket becomes writable
            proxy_notify_add_fd(backend_fd, NOTI_TYPE_IN|NOTI_TYPE_OUT|NOTI_TYPE_HUP, backend_pfe);
          }

          // ✅ BUG FIX: Immediately try to drain buffer (mirrors HTTP/1.1 Bug #3 fix)
          // This prevents data starvation when socket becomes ready quickly
          proxy_h2_backend_drain_send_buffer(backend_session);

          log_debug("[HTTP/2 Backend] ep[%d]: Buffered %zd bytes due to WANT_WRITE/WANT_READ, total_buffered=%zu",
                    backend_session->ep_idx, sent, backend_session->send_buffer_total_size);
          return 0;  // Not a fatal error - will retry on EPOLLOUT
        }
        if (ssl_err == SSL_ERROR_SYSCALL) {
          log_error("[HTTP/2 Backend] ep[%d]: SSL_write SYSCALL error (errno=%d: %s)",
                    backend_session->ep_idx, errno, strerror(errno));
        } else {
          log_error("[HTTP/2 Backend] ep[%d]: SSL_write failed: %d",
                    backend_session->ep_idx, ssl_err);
        }
        pthread_mutex_unlock(&backend_session->send_lock);
        return -1;
      }
      backend_session->frames_sent++;
      // Note: Statistics are accounted at socket layer (SSL_write), not here
    }
  } else {
    // Send via plain TCP with retry buffering
    ssize_t sent;
    const uint8_t *send_data;
    while ((sent = nghttp2_session_mem_send(backend_session->session, &send_data)) > 0) {
      ssize_t rv = send(backend_fd, send_data, sent, 0);
      if (rv >= 0 && rv < sent) {
        /* Partial write: keep the rest of the frame, in order, for EPOLLOUT. */
        pthread_mutex_unlock(&backend_session->send_lock);
        if (proxy_h2_backend_add_send_buffer(backend_session, send_data + rv, sent - rv) < 0) {
          return -1;
        }
        pthread_mutex_lock(&backend_session->send_lock);
        return h2_backend_queue_rest(backend_session, backend_pfe, backend_fd);
      }
      if (rv < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          // ✅ BUG FIX: Buffer unsent data for retry instead of dropping
          pthread_mutex_unlock(&backend_session->send_lock);

          if (proxy_h2_backend_add_send_buffer(backend_session, send_data, sent) < 0) {
            log_error("[HTTP/2 Backend] ep[%d]: Failed to buffer %zd bytes for retry",
                      backend_session->ep_idx, sent);
            return -1;
          }

          if (backend_pfe) {
            // Register EPOLLOUT for retry when socket becomes writable
            proxy_notify_add_fd(backend_fd, NOTI_TYPE_IN|NOTI_TYPE_OUT|NOTI_TYPE_HUP, backend_pfe);
          }

          // ✅ BUG FIX: Immediately try to drain buffer (mirrors HTTP/1.1 Bug #3 fix)
          proxy_h2_backend_drain_send_buffer(backend_session);

          log_debug("[HTTP/2 Backend] ep[%d]: Buffered %zd bytes due to EAGAIN/EWOULDBLOCK, total_buffered=%zu",
                    backend_session->ep_idx, sent, backend_session->send_buffer_total_size);
          return 0;  // Not a fatal error - will retry on EPOLLOUT
        }
        log_error("[HTTP/2 Backend] ep[%d]: send() failed (errno=%d: %s)",
                  backend_session->ep_idx, errno, strerror(errno));
        pthread_mutex_unlock(&backend_session->send_lock);
        return -1;
      }
      backend_session->frames_sent++;
      // Note: Statistics are accounted at socket layer (send), not here
    }
  }

  pthread_mutex_unlock(&backend_session->send_lock);
  return 0;
}

/**
 * Handle incoming HTTP/2 data from backend
 * This function processes responses from the backend HTTP/2 server
 */
int
proxy_h2_handle_backend_data(proxy_fd_ent_t *pfe)
{
  int rv;
  proxy_fd_ent_t *client_pfe = NULL;
  backend_h2_session_t *backend_session = NULL;
  
  if (!pfe) {
    return -1;
  }
  
  // CRITICAL FIX: pfe here is the BACKEND connection (odir=1)
  // We need to find the CLIENT pfe that owns this backend connection
  // The client pfe has the h2_session with backend_sessions hash
  
  // Backend pfe (odir=1) stores client pfe in pfe->rfd_ent[0]
  if (pfe->odir == 1 && pfe->n_rfd > 0 && pfe->rfd_ent[0]) {
    client_pfe = pfe->rfd_ent[0];  // Get client pfe
  } else {
    log_error("[HTTP/2 Backend] fd=%d: Backend pfe has no client connection (odir=%d, n_rfd=%d)",
              pfe->fd, pfe->odir, pfe->n_rfd);
    return -1;
  }
  
  // Verify client has HTTP/2 session
  if (!client_pfe->h2_session || !client_pfe->h2_session->h2_enabled) {
    log_error("[HTTP/2 Backend] fd=%d: Client pfe has no HTTP/2 session", pfe->fd);
    return -1;
  }
  
  // Now find which backend_session matches this backend FD
  backend_h2_session_t *tmp;
  HASH_ITER(hh, client_pfe->h2_session->backend_sessions, backend_session, tmp) {
    if (backend_session->backend_fd == pfe->fd) {
      // Found the matching backend session!
      break;
    }
  }
  
  if (!backend_session || backend_session->backend_fd != pfe->fd) {
    log_error("[HTTP/2 Backend] fd=%d: No backend session found in client's hash table", pfe->fd);
    return -1;
  }
  
  if (backend_session->bridge_h1) {
    if (backend_session->bridge_cancelled) return -1;
    llhttp_errno_t e=llhttp_execute(&backend_session->bridge_parser,(char *)pfe->rcvbuf,pfe->rcv_off);
    if (e==HPE_PAUSED && backend_session->bridge_done) {
      if (llhttp_get_error_pos(&backend_session->bridge_parser)!=(char *)pfe->rcvbuf+pfe->rcv_off)
        return h2_h1_fail(backend_session);
      return 0;
    }
    if (e!=HPE_OK) return h2_h1_fail(backend_session);
    if (client_pfe->h2_session->backpressure_active && !backend_session->bridge_done) {
      pfe->read_paused=1;
      sp_notify_arm(proxy_struct->ns,pfe->fd,NOTI_TYPE_HUP,pfe,pfe->gen);
    }
    return proxy_h2_client_send(client_pfe->h2_session);
  }

  // Now process backend response data (already read into pfe->rcvbuf by event loop)
  pthread_mutex_lock(&backend_session->send_lock);
  
  // Feed data to nghttp2 for parsing (data already in pfe->rcvbuf from event loop)
  ssize_t consumed = nghttp2_session_mem_recv(backend_session->session,
                                                pfe->rcvbuf, pfe->rcv_off);
  if (consumed < 0) {
    log_error("[HTTP/2 Backend] ep[%d]: nghttp2_session_mem_recv failed: %s",
              backend_session->ep_idx, nghttp2_strerror(consumed));
    pthread_mutex_unlock(&backend_session->send_lock);
    return -1;
  }

  // Note: Statistics are accounted at socket layer (recv/SSL_read), not here
  // to avoid double-counting the same data
  
  pthread_mutex_unlock(&backend_session->send_lock);

  /* Receiving queues frames for the backend too, most importantly the
   * WINDOW_UPDATE that reopens the backend's flow-control window. Nothing else
   * sends them until the next request is forwarded, so without this flush a
   * response larger than the initial 64KB window stalls. */
  if (h2_backend_flush(backend_session, pfe, pfe->fd) < 0) {
    return -1;
  }
  
  // Send any pending frames to client (responses from backend)
  rv = proxy_h2_client_send(client_pfe->h2_session);
  if (rv < 0) {
    log_error("[HTTP/2 Backend] ep[%d]: Failed to send responses to client",
              backend_session->ep_idx);
    return -1;
  }
  
  return 0;
}

// ============================================================================
// Data Provider Callback for Request Body Forwarding
// ============================================================================

/**
 * Data source for buffered request body
 * Used when forwarding client request data to backend
 */
/* See sockproxy_h2.h. */
h2_data_source_t *
proxy_h2_body_source_new(const uint8_t *body, size_t len)
{
  h2_data_source_t *src = malloc(sizeof(*src) + len);

  if (!src)
    return NULL;
  src->data = (uint8_t *)(src + 1);
  memcpy(src->data, body, len);
  src->len = len;
  src->offset = 0;
  return src;
}

/**
 * nghttp2 data read callback for forwarding buffered request body
 *
 * Called by nghttp2 when it needs to send DATA frames to backend.
 * For gRPC and POST requests, this provides the request body data.
 *
 * @return Number of bytes copied, or NGHTTP2_ERR_* on error
 */
static ssize_t
proxy_h2_data_read_callback(nghttp2_session *session, int32_t stream_id,
                            uint8_t *buf, size_t length, uint32_t *data_flags,
                            nghttp2_data_source *source, void *user_data)
{
  h2_data_source_t *src = (h2_data_source_t *)source->ptr;

  if (!src || !src->data) {
    log_error("[HTTP/2] data_read_callback: NULL data source for stream %d", stream_id);
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  }

  // Calculate remaining data
  size_t remaining = src->len - src->offset;
  size_t to_copy = (remaining < length) ? remaining : length;

  // Copy data to nghttp2 buffer
  memcpy(buf, src->data + src->offset, to_copy);
  src->offset += to_copy;

  // Mark EOF if all data has been sent
  if (src->offset >= src->len) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  } 

  return to_copy;
}

// ============================================================================
// H2 request-header injection (parity w/ H1)
// ============================================================================
/*
 * The H2 request HEADERS frame the proxy sends to the backend is built from an
 * nghttp2_nv (stream->request_headers). augments that array, on the
 * L7_Proxy peer only (has_l7_policy gated by the caller), via the SAME shared
 * op-selection/validation as H1 — l7_apply_req_filters() in sockproxy_l7policy.c
 * — so there is exactly ONE source of truth (Pitfall 1; never reimplement).
 *
 * H2 NEVER writes raw \r\n header bytes (75-LEARNINGS §🟠.2; defect 097c8dba):
 * every injected header is an nghttp2_nv the submit path HPACK-encodes. The
 * emit callback (a) drops any existing nv of a SET/REMOVE name from the forward
 * set and (b) appends SET/ADD names. The new nv name/value buffers are owned by
 * the staging struct and live until the nghttp2_submit_request copies them.
 */
#define L7_H2_MAX_INJECT (3 /* X-Forwarded-* */ + L7_MAX_HDR_FILTERS)

typedef struct {
  nghttp2_nv *out;              /* growable forward set (orig − removed + added)  */
  size_t      n_out;            /* current count in `out`                         */
  size_t      cap_out;          /* capacity of `out`                              */
  char       *owned[L7_H2_MAX_INJECT * 2]; /* malloc'd name/value bufs to free    */
  size_t      n_owned;
  int         oom;              /* sticky allocation-failure flag                 */
} l7h2_emit_ctx_t;

/* Lower-case ASCII compare of an nv name (length-delimited) against a C string
 * (HTTP/2 header names are lower-case; match case-insensitively to be safe). */
static int
l7h2_nv_name_eq(const nghttp2_nv *nv, const char *name)
{
  size_t nl = strlen(name);
  if (nv->namelen != nl)
    return 0;
  return strncasecmp((const char *)nv->name, name, nl) == 0;
}

/* Drop every nv whose name matches `name` from the forward set (in place). */
static void
l7h2_drop_name(l7h2_emit_ctx_t *c, const char *name)
{
  size_t r = 0, w = 0;
  for (r = 0; r < c->n_out; r++) {
    if (l7h2_nv_name_eq(&c->out[r], name))
      continue;                 /* skip (drop) this header */
    if (w != r)
      c->out[w] = c->out[r];
    w++;
  }
  c->n_out = w;
}

/* Append a new nv (deep-copied name/value owned by ctx) to the forward set. */
static void
l7h2_append(l7h2_emit_ctx_t *c, const char *name, const char *value)
{
  if (c->oom || c->n_out >= c->cap_out || c->n_owned + 2 > (size_t)(L7_H2_MAX_INJECT * 2))
    return;
  /*
   * H2 carries fields as HPACK pairs rather than CRLF-delimited lines, so a
   * line break here is not the framing break it is on H1. It is still a field
   * no HTTP/2 peer is required to accept, and the two paths are meant to make
   * the same decision about the same header set -- so refuse it on the same
   * terms rather than leaving the answer to whatever the encoder happens to
   * do with it.
   */
  if (l7_hdr_pair_unsafe(name, value))
    return;
  size_t nl = strlen(name), vl = strlen(value);
  char *ncopy = malloc(nl + 1);
  char *vcopy = malloc(vl + 1);
  if (!ncopy || !vcopy) {
    free(ncopy);
    free(vcopy);
    c->oom = 1;
    return;
  }
  memcpy(ncopy, name, nl + 1);
  memcpy(vcopy, value, vl + 1);
  c->owned[c->n_owned++] = ncopy;
  c->owned[c->n_owned++] = vcopy;
  c->out[c->n_out].name = (uint8_t *)ncopy;
  c->out[c->n_out].value = (uint8_t *)vcopy;
  c->out[c->n_out].namelen = nl;
  c->out[c->n_out].valuelen = vl;
  c->out[c->n_out].flags = NGHTTP2_NV_FLAG_NONE;
  c->n_out++;
}

/* l7_hdr_emit_fn for H2: translate one SET/ADD/REMOVE op into nv-array edits. */
static void
l7h2_emit(void *vctx, int op, const char *name, const char *value)
{
  l7h2_emit_ctx_t *c = (l7h2_emit_ctx_t *)vctx;
  switch (op) {
  case L7HDR_SET:
    l7h2_drop_name(c, name);    /* overwrite: remove existing, then add */
    l7h2_append(c, name, value);
    break;
  case L7HDR_ADD:
    l7h2_append(c, name, value);
    break;
  case L7HDR_REMOVE:
    l7h2_drop_name(c, name);
    break;
  default:
    break;
  }
}

/*
 * proxy_h2_build_l7_req_headers — produce the -augmented request nv array
 * for the backend HEADERS frame. Caller MUST have gated on ent->has_l7_policy.
 * On success returns a malloc'd nv array (*out_nv / *out_n) and fills *ctx_out
 * with the owned name/value buffers to free AFTER nghttp2_submit_request copies
 * them. Returns -1 (and leaves *out_nv NULL) on OOM — caller submits the
 * original unmodified headers. `fd` is the client socket (real peer IP).
 */
static int
proxy_h2_build_l7_req_headers(proxy_fd_ent_t *pfe, proxy_map_ent_t *ent,
                              proxy_h2_stream_t *stream,
                              const nghttp2_nv *orig, size_t n_orig, int fd,
                              nghttp2_nv **out_nv, size_t *out_n,
                              l7h2_emit_ctx_t *ctx_out)
{
  size_t cap = n_orig + L7_H2_MAX_INJECT;
  nghttp2_nv *buf = calloc(cap, sizeof(nghttp2_nv));
  if (!buf)
    return -1;

  /* Start from a shallow copy of the original nv set (names/values still point
   * into stream->request_headers — those are NOT freed by us; only the appended
   * copies are owned). */
  memcpy(buf, orig, n_orig * sizeof(nghttp2_nv));

  memset(ctx_out, 0, sizeof(*ctx_out));
  ctx_out->out = buf;
  ctx_out->n_out = n_orig;
  ctx_out->cap_out = cap;

  /* Real TCP peer IP for XFF — the client socket peer, not any client XFF. */
  char xff_ip[INET6_ADDRSTRLEN] = {0};
  struct sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  if (getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
      peer.sin_family == AF_INET) {
    inet_ntop(AF_INET, &peer.sin_addr, xff_ip, sizeof(xff_ip));
  }

  uint16_t listener_port = ntohs(ent->key.xport);
  const char *xfproto = (pfe->ssl != NULL || pfe->ktls_enabled) ? "https" : "http";

  /* The chain and the attributed address belong to THIS stream. Every
   * request in one receive buffer is parsed before any of them is forwarded,
   * so reading them off the connection here would splice and attribute this
   * request with whichever request in that buffer was parsed last. */
  l7_origin_scope_t origin = { &stream->l7_inbound_hops,
                               stream->l7_origin_ip,
                               sizeof(stream->l7_origin_ip),
                               &stream->l7_trusted_hops };
  l7_apply_req_filters(pfe, ent, &origin,
                       xff_ip[0] ? xff_ip : NULL, listener_port, xfproto,
                       l7h2_emit, ctx_out);

  if (ctx_out->oom) {
    /* partial — free the owned copies and fall back to the original headers */
    for (size_t i = 0; i < ctx_out->n_owned; i++)
      free(ctx_out->owned[i]);
    free(buf);
    return -1;
  }

  *out_nv = buf;
  *out_n = ctx_out->n_out;
  return 0;
}

/* Free the staging buffers after nghttp2_submit_request has copied the nv data. */
static void
proxy_h2_free_l7_req_headers(nghttp2_nv *nv, l7h2_emit_ctx_t *ctx)
{
  for (size_t i = 0; i < ctx->n_owned; i++)
    free(ctx->owned[i]);
  free(nv);
}

// ============================================================================
// Helper Functions - Week 3 Implementation
// ============================================================================

/**
 * Forward HTTP/2 stream to backend
 * Week 3: Full implementation with endpoint selection integration
 * Integrates with: CHWBL routing, GPU-aware routing, conversation tracking, health checks
 */
/* Request operands are reconstructed from THIS stream at dispatch. The
 * connection-level generic header store can contain other multiplexed streams. */
static int sp_mcp_h2_gate(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream,
                         proxy_map_ent_t *ent)
{
  struct sp_mcp_request *req = calloc(1, sizeof(*req));
  struct sp_mcp_media media = {0};
  int status = req ? 0 : 503;
  pfe->mcp_route_active=0;
  if (req) {
    const nghttp2_nv *authority = NULL, *host = NULL;
    /* HTTP/2 permits Host when :authority is absent. Resolve the operand
     * from this stream's complete headers, never a prior stream's mirror.
     * When both are sent, require equal bytes (ignoring ASCII case), including
     * the explicit port; alternative port spellings are deliberately refused. */
    pfe->host_url[0] = '\0';
    for (size_t i=0; !status && i<stream->request_headers_count; i++) {
      const nghttp2_nv *h=&stream->request_headers[i];
      if (l7h2_nv_name_eq(h, ":authority")) {
        if (authority) status=400;
        else authority=h;
      } else if (l7h2_nv_name_eq(h, "host")) {
        if (host) status=400;
        else host=h;
      }
    }
    const nghttp2_nv *effective_authority = authority ? authority : host;
    if (!status && (!effective_authority || !effective_authority->valuelen ||
        memchr(effective_authority->value, 0, effective_authority->valuelen))) status=400;
    if (!status && authority && host &&
        (authority->valuelen != host->valuelen ||
         strncasecmp((const char *)authority->value, (const char *)host->value,
                     authority->valuelen))) status=400;
    if (!status && (effective_authority->valuelen >= sizeof(stream->authority) ||
                    effective_authority->valuelen >= sizeof(pfe->host_url))) status=413;
    if (!status) {
      memcpy(stream->authority, effective_authority->value, effective_authority->valuelen);
      stream->authority[effective_authority->valuelen]='\0';
    }
    if (!status && strcmp(stream->method, "POST")) status=405;
    if (!status && stream->data_len > SP_MCP_PROXY_BODY_MAX) status=413;
    for (size_t i=0; !status && i<stream->request_headers_count; i++) {
      const nghttp2_nv *h=&stream->request_headers[i];
      if (h->namelen && h->name[0]==':') continue;
      sp_mcp_header(req,(const char *)h->name,h->namelen,(const char *)h->value,h->valuelen);
      sp_mcp_media_header(&media,(const char *)h->name,h->namelen,(const char *)h->value,h->valuelen);
    }
    if (!status && !sp_mcp_media_valid(&media)) status=400;
    if (!status) status=sp_mcp_validate(req,stream->method,(const char *)stream->data_buf,stream->data_len);
    if (!status && l7_policy_on(ent)) {
      pfe->n_l7_headers=0;
      for (size_t i=0;i<stream->request_headers_count;i++) {
        const nghttp2_nv *h=&stream->request_headers[i];
        if (!l7_mcp_header_used(ent,(const char *)h->name,h->namelen)) continue;
        const char *value=(const char *)h->value; size_t len=h->valuelen;
        if (h->namelen==8 && !strncasecmp((const char *)h->name,"mcp-name",8)) {
          value=req->name; len=req->name_len;
        }
        if (h->namelen>=L7_HDR_NAME_MAX || len>=L7_HDR_VALUE_MAX || memchr(value,0,len) ||
            pfe->n_l7_headers>=L7_MAX_CAPTURED_HEADERS) { status=413; break; }
        l7_store_header_n(pfe,NULL,(const char *)h->name,h->namelen,value,len);
      }
    }
  }
  if (status) {
    size_t blen=0;
    char *body=sp_mcp_error_json(req,status,(const char *)stream->data_buf,stream->data_len,&blen);
    nghttp2_nv allow={(uint8_t *)"allow",(uint8_t *)"POST",5,4,NGHTTP2_NV_FLAG_NONE};
    h2_send_mcp_frame(pfe,stream,status,body,(int)blen,status==405?&allow:NULL,status==405?1:0);
    free(body);free(req);
    return -1;
  }
  free(req);
  stream->has_conv_id=0;
  stream->conversation_id[0]=0;
  pfe->has_conv_id=pfe->has_custom_session_header=pfe->has_user_id=0;
  return 0;
}

/* Same media-type boundary as H1: trim OWS, stop before parameters, and
 * require an exact case-insensitive application/json match. */
static int
sp_h2_json_media(const char *value)
{
  const char *end = strchr(value, ';');
  if (!end) end = value + strlen(value);
  while (value < end && (*value == ' ' || *value == '\t')) value++;
  while (end > value && (end[-1] == ' ' || end[-1] == '\t')) end--;
  return end - value == 16 && strncasecmp(value, "application/json", 16) == 0;
}

/* Prefix routing's inputs for one stream (sockproxy_radix_route.h); the
 * HTTP/1.1 counterpart is sp_radix_gather. The whole body is in data_buf
 * when a stream is forwarded: never pipelined, never chunked. A body the
 * JSON pre-scan did not read (another media type) is not passed. */
static void
h2_radix_gather(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream, proxy_epval_t *pool,
                const sp_json_scan_t *scan, int json_media, const char *model,
                int selector_pick, int pinned, radix_route_in_t *in, uint32_t *inflight)
{
  int n = pool->n_eps < MAX_PROXY_EP ? pool->n_eps : MAX_PROXY_EP;

  memset(in, 0, sizeof(*in));
  in->pool_id = pool;
  in->n_eps = (unsigned)(n > 0 ? n : 0);
  in->eligible = sp_radix_eligible(pfe, pool, n, inflight);
  in->inflight = inflight;
  in->route_subset = sp_route_subset(pfe, pool) ? 1 : 0;
  in->pinned = pinned ? 1 : 0;
  in->sticky_select = pool->select == PROXY_SEL_STICKY ? 1 : 0;
  in->ai_gw_mode = pool->ai_gw_mode ? 1 : 0;
  in->fc_active = fc_active(&pool->fc) ? 1 : 0;
  in->over_inspect = stream->data_len > SP_JSON_INSPECT_MAX ? 1 : 0;
  if (json_media && stream->data_buf && stream->data_len) {
    in->body = (const char *)stream->data_buf;
    in->body_len = stream->data_len;
  }
  in->salt_invalid = scan->salt_invalid ? 1 : 0;
  if (scan->salt_seen && !scan->salt_invalid) {
    in->salt = scan->salt;
    in->salt_len = strnlen(scan->salt, sizeof(scan->salt));
  }
  in->not_chat = sp_is_chat_path(stream->path) ? 0 : 1;
  in->model = model;
  in->model_len = strlen(model);
  if (stream->tenant_id[0]) {
    in->tenant = stream->tenant_id;
    in->tenant_len = strnlen(stream->tenant_id, sizeof(stream->tenant_id));
  }
  in->selector_pick = selector_pick;
  in->now = radix_now();
  in->decided = &stream->radix_decided;
}

/* The slot of a leg that can make room for another: one with no stream in
 * flight, a leg that can take no new stream first. -1 when every leg carries
 * a stream. An answer still queued for the client is on the client stream. */
static int
h2_idle_slot(const proxy_map_ent_t *ent, const proxy_fd_ent_t *pfe)
{
  int idle = -1;

  for (int i = 0; i < MAX_PROXY_EP; i++) {
    const proxy_fd_ent_t *leg = pfe->rfd_ent[i];
    const backend_h2_session_t *bs = leg ? leg->backend_h2_session : NULL;

    if (!bs || bs->stream_map)
      continue;
    if (bs->leg_ended || sp_pool_is_unlinked(leg->epv) || proxy_leg_tls_stale(ent, leg))
      return i;
    if (idle < 0)
      idle = i;
  }
  return idle;
}

int
proxy_h2_forward_to_backend(proxy_fd_ent_t *pfe, proxy_h2_stream_t *stream)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval;
  int ep_idx = -1;
  int radix_pinned = 0, radix_hit = 0;
  int backend_fd = -1;
  
  if (!pfe || !stream || !pfe->head) {
    log_error("[HTTP/2] Invalid parameters for forward_to_backend");
    return -1;
  }
  pfe->h2_last_req_ms = proxy_mono_ms();   /* for the connection's end line */

  /* An answer sent from here (a deny, an L7 reject or redirect) can end the
   * stream at once when the client has already sent all of its request:
   * nghttp2's close callback frees it before the send returns. Whatever is
   * logged after such an answer reads the id from here, never the stream. */
  const int32_t stream_id = stream->stream_id;
  
  ent = (proxy_map_ent_t *)pfe->head;
  /* The streams of a connection share it: a route the last one's FORWARD
   * named is not this one's. */
  pfe->mcp_route_active = 0;
  proxy_epval_t *ent_pool0 = sp_pool_first(ent);  /* the listener's first pool, read once */
  if (ent_pool0 && ent_pool0->mcp_stateless &&
      sp_mcp_h2_gate(pfe,stream,ent)) return 0; /* this stream was refused */

  /* Mandatory security admission is the first service-dependent decision on
   * this stream.  It MUST precede L7 dispatch, model lookup, all Tier 0/1/1.5/2
   * selectors, conversation/CHWBL fallback and backend connection creation.
   * HTTP/1 performs the same validation from llhttp's message-complete
   * callback; HTTP/2 bypasses llhttp and therefore needs this stream gate.
   *
   * ONE gate, shared with the H1 parser: ai_gw_admit() owns arm dispatch on
   * the declared mode, JWT verification, the body-first effective model and
   * its conflict rule, the rate/quota ladder and the pre-admission token
   * reservation. The previous H2-only gate consulted the API-key arm no
   * matter what the service declared, so the two protocol paths could
   * disagree about the declared authentication mode of the same service.
   * This caller owns only the refusal framing and the stream wiring. */
  char body_model[MAX_MODEL_LEN] = {0};
  sp_json_scan_t body_scan;
  sp_json_scan_init(&body_scan);
  int body_model_rc = -1;
  int json_media = sp_h2_json_media(stream->content_type);
  /* With an L7 policy on the listener, its first rule and the connection's own limits hold. */
  const int by_rule = !(ent && l7_policy_on(ent));
  if (json_media && stream->data_buf && stream->data_len) {
    body_model_rc = sp_json_scan_feed(&body_scan, (const char *)stream->data_buf,
                                      stream->data_len);
    if (!body_model_rc)
      body_model_rc = sp_json_scan_finish(&body_scan);
    if (!body_model_rc)
      snprintf(body_model, sizeof(body_model), "%s", body_scan.model);
  } else if (!json_media && by_rule) {
    /* A body sent without a JSON type names its model all the same, for the
     * gate and for the routing below, as on HTTP/1.1. */
    (void)extract_model_field((const char *)stream->data_buf, stream->data_len,
                              body_model, sizeof(body_model));
  }

  // Host (:authority without its port) and path of the pool lookups below.
  char lookup_host[256];
  strip_port_from_hostname(stream->authority, lookup_host, sizeof(lookup_host));
  const char *request_path = stream->path[0] ? stream->path : "/";

  /* The rule this stream is checked, counted and stripped by: the one it will
   * be routed to, as for an HTTP/1.1 request (sp_route_gate_pool). */
  proxy_epval_t *gate_pool = !by_rule ? ent_pool0 :
    sp_route_gate_pool(ent, lookup_host, request_path, stream->x_model_header, body_model);
  stream->ai_gw_mode = gate_pool ? gate_pool->ai_gw_mode : 0;

  if (stream->content_type_count > 1 || body_model_rc == SP_JSON_DUPLICATE_MODEL ||
      body_model_rc == SP_JSON_DUPLICATE_USER || body_model_rc == SP_JSON_INVALID_MODEL ||
      body_model_rc == SP_JSON_INVALID) {
    if (!stream->request_id[0])
      ai_gw_mint_request_id(stream->request_id, sizeof(stream->request_id));
    h2_send_local_refusal(pfe, stream, AI_GW_STAGE_FRAMING, 400, "",
                          stream->content_type_count > 1 ? "duplicate_content_type" :
                          body_model_rc == SP_JSON_DUPLICATE_MODEL ? "duplicate_model_field" :
                          body_model_rc == SP_JSON_DUPLICATE_USER ? "duplicate_user_field" :
                          body_model_rc == SP_JSON_INVALID_MODEL ? "invalid_model_field" : "invalid_json_body",
                          stream->content_type_count <= 1 && body_model_rc == SP_JSON_INVALID_MODEL ?
                          "model must be a JSON string of at most 127 bytes" :
                          "ambiguous or invalid request metadata");
    return 0;
  }

  if (gate_pool) {
    /* The service identity feeds the QoS ladder (rule-scope defaults and
     * the keyless per-VIP bucket) — an AI-gateway concern. Withhold it on
     * non-AI rules so a plain H2 service with an undeclared policy never
     * pays a per-request ladder probe it paid nothing for before (H1 runs
     * its whole gate only on ai_gw_mode connections). */
    char adm_svc_ident[64] = "";
    if (gate_pool->ai_gw_mode)
      ai_gw_svc_ident(ent->key.xip, ent->key.xport,
                      adm_svc_ident, sizeof(adm_svc_ident));

    /* The request ID exists before the gate decides, so a refusal carries
     * the same key its completion and settle would have. */
    if (stream->request_id[0] == '\0')
      ai_gw_mint_request_id(stream->request_id, sizeof(stream->request_id));

    /* The default reservation is the routed rule's: the gate asks for it
     * with the model it resolved, by the host and path the pool lookup
     * below uses. */
    sp_resv_route_t adm_route = {
      .ent = ent,
      .host = stream->authority,
      .path = stream->path[0] ? stream->path : "/",
    };
    _Static_assert(sizeof(stream->x_api_key_raw) == AI_GW_API_KEY_CAP, "key capture size");
    ai_gw_req_ctx_t adm_req = {
      .api_key = stream->x_api_key_raw,
      .bearer = stream->bearer_raw,
      .bearer_oversize = stream->bearer_oversize,
      .jwt_profile = gate_pool->jwt_auth_profile,
      .body = (const char *)stream->data_buf,
      .body_len = stream->data_len,
      /* Media gating scopes framing validation, not model authorization.
       * Non-JSON bodies retain the shared gate's legacy body-model probe. */
      .parsed_body_model = json_media ? body_model : NULL,
      .model_parse_result = body_model_rc,
      .prefix_model = body_model,
      .hdr_model = stream->x_model_header,
      .class_on = ai_gw_class_on(),
      .objective_hint = stream->obj_hint.name,
      .objective_strict_of = sp_resv_objective_strict_of,
      .auth_mode = gate_pool->apikey_auth,
      .default_tokens_of = sp_resv_default_tokens_of,
      .default_tokens_arg = &adm_route,
      .svc_ident = adm_svc_ident,
      /* A service property; a rule that is not an AI-gateway one has no
       * identity here and so is never bound. */
      .netid_bound = ai_gw_netid_bound(adm_svc_ident),
      .request_id = stream->request_id,
      .producer_id = notify_worker_id(),
      /* The gate runs BEFORE the header splice, so no origin has been
       * derived for this stream yet and "" says so rather than claiming the
       * peer. The peer itself is known from the moment the connection was
       * accepted. */
      .client_ip = pfe ? pfe->l7_peer_ip : "",
      .origin_ip = stream->l7_origin_ip,
      .trusted_hops = (int)stream->l7_trusted_hops,
      .corr = &stream->corr.rec,
    };
    /* The interface the connection arrived on: the connection's, so every
     * stream reads the same one, and read once. */
    if (adm_req.netid_bound && pfe)
      adm_req.in_ifindex = sp_in_ifindex_cached(&pfe->l7_in_ifindex, pfe->fd,
                                                ai_gw_netid_ifmatch());
    ai_gw_admit_result_t adm;
    ai_gw_admit(&adm_req, &adm);

    if (adm.verdict == AI_GW_ADMIT_UNMETERED) {
      /* Served, but neither authenticated nor attributable to a tenant —
       * report it exactly as the H1 gate does, and only for AI-gateway
       * rules (H1 runs its gate only on ai_gw_mode connections). */
      if (gate_pool->ai_gw_mode) {
        char um_vip[INET6_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &ent->key.xip, um_vip, sizeof(um_vip));
        llb_ai_record_unmetered(um_vip);
        /* Keyless still settles: the response's usage charges the per-VIP
         * shared bucket keyed by svc_ident (tenant stays ""), the same
         * exact-usage/deny-next contract the H1 relay applies — its settle
         * gate is ai_gw_mode, not "admitted with an identity". Without
         * this a service with only keyless traffic can never trip its own
         * vip_shared_tpm on HTTP/2 while tripping it fine on HTTP/1. */
        stream->ai_unmetered = 1;
        snprintf(stream->svc_ident, sizeof(stream->svc_ident), "%s",
                 adm_svc_ident);
        stream->admit_mono_ns = get_timestamp_ns();
      }
    } else if (adm.verdict == AI_GW_ADMIT_DENY) {
      /* Terminal response on THIS stream; the multiplexed connection
       * stays alive. Return success so the caller marks the stream
       * response_sent and never redispatches. */
      proxy_h2_send_ai_deny(pfe, stream,
                            adm.http_status, adm.retry_after,
                            adm.retry_body, adm.error_code, adm.error_msg,
                            adm.stage);
      if (adm.net_identity[0])
        log_debug("[AIGateway][HTTP/2] stream=%d rejected before routing: "
                 "status=%d stage=%d error=%s key=%s tenant=%s net_identity=%s",
                 stream_id, adm.http_status, adm.stage,
                 adm.error_code, adm.key_id, adm.tenant_id, adm.net_identity);
      else
        log_debug("[AIGateway][HTTP/2] stream=%d rejected before routing: "
                 "status=%d stage=%d error=%s key=%s tenant=%s",
                 stream_id, adm.http_status, adm.stage,
                 adm.error_code, adm.key_id, adm.tenant_id);
      return 0;
    } else {
      /* Admitted. Persist the identity, the gate's model resolution, the
       * token reservation and the upstream-hygiene switches on the STREAM
       * — the settle/abort paths and the dispatch-time strip/inject read
       * them there, per stream, never from connection state. */
      stream->ai_admitted = 1;
      snprintf(stream->tenant_id, sizeof(stream->tenant_id), "%s",
               adm.tenant_id);
      snprintf(stream->auth_user_id, sizeof(stream->auth_user_id), "%s",
               adm.user_id);
      snprintf(stream->auth_key_id, sizeof(stream->auth_key_id), "%s",
               adm.key_id);
      snprintf(stream->auth_net_identity, sizeof(stream->auth_net_identity),
               "%s", adm.net_identity);
      stream->auth_src = adm.auth_src;
      snprintf(stream->effective_model, sizeof(stream->effective_model), "%s",
               adm.effective_model);
      snprintf(stream->svc_ident, sizeof(stream->svc_ident), "%s",
               adm_svc_ident);
      stream->auth_strip_authz =
        (adm.auth_flags & AI_GW_AUTHF_STRIP_AUTHZ) ? 1 : 0;
      stream->auth_fwd_identity =
        (adm.auth_flags & AI_GW_AUTHF_FWD_IDENTITY) ? 1 : 0;
      stream->auth_jwt_capable =
        (gate_pool->apikey_auth == 3 ||
         gate_pool->apikey_auth == 4) ? 1 : 0;
      stream->auth_netid_fwd = adm.net_forward_identity ? 1 : 0;
      if (adm.res_epoch != 0) {
        stream->usage_reserved_toks = adm.reserved_toks;
        stream->usage_res_epoch = adm.res_epoch;
      }
      /* The class the gate found. A service_tier it read as a hint is
       * the gateway's, not the engine's: its value becomes null in the
       * buffered body, which is what is sent on. */
      stream->adm_class_set = adm_req.class_on ? 1 : 0;
      stream->adm_priority = adm.priority;
      stream->adm_class = adm.priority_class;
      stream->adm_objective_denied = adm.objective_denied;
      stream->adm_hint_not_applied = adm.hint_not_applied;
      snprintf(stream->adm_objective, sizeof(stream->adm_objective), "%s", adm.objective);
      snprintf(stream->adm_objective_req, sizeof(stream->adm_objective_req), "%s",
               adm.objective_denied ? adm.objective_requested : "");
      if (adm.tier_consumed && stream->data_buf)
        (void)json_null_top_key((char *)stream->data_buf, stream->data_len,
                                "service_tier", 12);
      /* Where the class stage ran, a client-supplied engine priority is
       * the gateway's to neutralise (H1 parity, sp_h1_admit_apply): the
       * top-level `priority` is renamed in place; the header is dropped
       * when the stream is submitted. */
      if (adm_req.class_on && stream->data_buf &&
          json_rename_top_key((char *)stream->data_buf, stream->data_len,
                              SP_NATIVE_PRIO_BODY_KEY,
                              sizeof(SP_NATIVE_PRIO_BODY_KEY) - 1,
                              SP_NATIVE_PRIO_RENAMED,
                              sizeof(SP_NATIVE_PRIO_RENAMED) - 1) > 0)
        sp_native_prio_note(&gate_pool->fc, adm_svc_ident, 0, 1);
      stream->admit_mono_ns = get_timestamp_ns();
    }
  }
  
  // Model for endpoint selection, H1 parity (sockproxy_ep.c Criterion B/C):
  // the gate's resolution wins on enforcing services; non-enforcing services
  // keep the legacy header-first derivation. Derived HERE, before the L7
  // block, so the goto into h2_have_tepval below can never skip it.
  const char *lookup_model = "";
  if (stream->effective_model[0])
    lookup_model = stream->effective_model;
  else if (stream->x_model_header[0])
    lookup_model = stream->x_model_header;
  else if (body_model[0])
    lookup_model = body_model;

  /* Keyless streams settle and are recorded too; give those calls the
   * H1-parity model label (the derived one — non-enforcing services get
   * no gate-resolved model on purpose). Written AFTER the derivation
   * above, so routing semantics are untouched. */
  if (stream->ai_unmetered && !stream->effective_model[0] && lookup_model[0])
    snprintf(stream->effective_model, sizeof(stream->effective_model), "%s",
             lookup_model);
  
  // L7 content-routing discriminator + dispatch — the H2 seam.
  // IDENTICAL shared helper to the H1 seam (sockproxy_ep.c) so the two paths
  // cannot drift (the dominant H1/H2 parity landmine). Runs AFTER the
  // AI-GW gate (untouched) and BEFORE the AI model selection below; a pure no-op
  // when no L7_POLICY is attached (has_l7_policy==0), leaving the AI path
  // byte-for-byte unchanged (Pitfall 5).
  //
  // The engine is pfe-only, but in HTTP/2 the per-request authority/path/method
  // live on the stream — so mirror them into pfe BEFORE dispatch (the contract
  // from -SUMMARY). The generic HEADER/COOKIE store (pfe->l7_headers) is
  // already H2-populated by Plan an earlier cycle's proxy_h2_on_header_callback.
  if (ent && l7_policy_on(ent)) {
    proxy_epval_t *l7_tepval = NULL;
    int l7_rc;

    // Mirror the active stream's request operands into pfe (bounded copies).
    if (stream->authority[0]) {
      strncpy(pfe->host_url, stream->authority, sizeof(pfe->host_url) - 1);
      pfe->host_url[sizeof(pfe->host_url) - 1] = '\0';
    }
    strncpy(pfe->request_path, request_path, sizeof(pfe->request_path) - 1);
    pfe->request_path[sizeof(pfe->request_path) - 1] = '\0';
    // url_path carries the full path+query for the QUERY field extractor.
    strncpy(pfe->url_path, request_path, sizeof(pfe->url_path) - 1);
    pfe->url_path[sizeof(pfe->url_path) - 1] = '\0';
#ifdef HAVE_HTTP_TRACE
    /* pfe->http_method only exists under HAVE_HTTP_TRACE (sockproxy.h). Mirror
     * the H2 stream method into it for L7F_METHOD parity with H1 only when the
     * field is compiled in. */
    if (stream->method[0]) {
      strncpy(pfe->http_method, stream->method, sizeof(pfe->http_method) - 1);
      pfe->http_method[sizeof(pfe->http_method) - 1] = '\0';
    }
#endif

    // tell the synthetic responder (proxy_h2_send_l7_synthetic, invoked
    // from l7_send_reject/redirect inside dispatch) which stream a REJECT/REDIRECT
    // must answer — l7_send_* carry only `pfe`, not the stream.
    pfe->h2_session->l7_active_stream_id = stream->stream_id;

    l7_rc = l7_route_dispatch(pfe, ent, &l7_tepval);

    // diagnostic ( H1/H2 parity): make the H2 L7 decision visible
    // in loxilbdp.log so a FORWARD-with-no-pool vs a no-match-REJECT is debuggable.
    log_debug("[HTTP/2][L7] stream=%d host='%s' path='%s' rc=%d tepval=%p",
              stream_id, pfe->host_url, pfe->request_path,
              l7_rc, (void *)l7_tepval);

    pfe->h2_session->l7_active_stream_id = 0;  // clear after dispatch

    if (l7_rc == L7_DISPATCH_TERMINATED) {
      // REJECT / REDIRECT / no-match: the terminal response was framed on THIS
      // h2 stream by proxy_h2_send_l7_synthetic (END_STREAM). Return 0 so the
      // caller marks stream->response_sent=1 — otherwise the next data event would
      // re-dispatch and double-submit on a closed stream.
      return 0;
    } else if (l7_rc == L7_DISPATCH_FORWARD) {
      // FORWARD: a plain pool was resolved; re-enter the existing intra-pool
      // EP-select WITHOUT touching the AI model engine. A NULL pool falls
      // into the existing 502 no-endpoint block below (we still skip the AI LPM).
      tepval = l7_tepval;
      goto h2_have_tepval;
    }
    // L7_DISPATCH_FALLTHROUGH: no L7 policy — fall through to the AI/LPM path.
  }

  // Model-aware endpoint selection: find_endpoint_lpm itself tries the
  // model-specific pool first and falls back to the wildcard, so a
  // model-keyed rule — the normal AI shape — finally resolves on HTTP/2
  // (the old hardwired "" could only ever hit rules stored without a model).
  tepval = find_endpoint_lpm(ent, lookup_host, request_path, lookup_model);

  /* The rule asks for a credential and the gate checked another (the rules
   * changed between the two lookups): refused, as on HTTP/1.1. */
  if (tepval && tepval->apikey_auth != 0 && tepval->apikey_auth != 2 &&
      (!gate_pool || tepval->apikey_auth != gate_pool->apikey_auth ||
       strcmp(tepval->jwt_auth_profile, gate_pool->jwt_auth_profile) != 0)) {
    h2_send_local_refusal(pfe, stream, AI_GW_STAGE_AUTH, 503, lookup_model, "policy_store_unavailable",
                          "the credential was not checked against the request's rule");
    return 0;
  }

h2_have_tepval:
  if (!tepval) {
    log_error("[HTTP/2] No endpoint found for host=%s path=%s",
              lookup_host, request_path);
    
#ifdef HAVE_HTTP_TRACE
    // CRITICAL: Emit REQ_END for no endpoints available (HTTP 502 Bad Gateway)
    if (pfe->odir == 0 && pfe->root_span_id != 0 && is_tracing_enabled()) {
      uint64_t duration_us = 0;
      if (pfe->req_start_ts > 0) {
        uint64_t now = get_timestamp_ns();
        duration_us = (now - pfe->req_start_ts) / 1000;
      }
      
      // Set HTTP 502 Bad Gateway for no endpoints
      pfe->http_status_code = 502;
      
      log_info("[TRACE_ERROR_H2] fd=%d: Emitting REQ_END with status 502 (no endpoints) duration=%luμs stream_id=%d",
               pfe->fd, duration_us, stream->stream_id);
      
      emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);
      pfe->root_span_id = 0;
    }
#endif
    
    /* H1 parity (sockproxy_ep.c Criterion B): a request that NAMED a model
     * for which no pool exists gets a clean 503, not a bare RST — the
     * client can tell "model unavailable" from a transport failure. */
    if (lookup_model[0] && pfe && pfe->h2_session && pfe->h2_session->session) {
      /* Logged first: lookup_model may point into the stream. */
      log_info("[MODEL_ROUTING][HTTP/2] 503 for model='%s' stream=%d",
               lookup_model, stream_id);
      h2_send_local_refusal(pfe, stream, AI_GW_STAGE_ROUTE, 503, lookup_model,
                            "model_unavailable",
                            "no backend pool for this model");
      return 0;
    }

    // Send RST_STREAM to client - no backends available
    if (pfe && pfe->h2_session && pfe->h2_session->session) {
      nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                stream->stream_id, NGHTTP2_REFUSED_STREAM);
      nghttp2_session_send(pfe->h2_session->session);
    }

    return -1;
  }

  /* The connection's idle timeout is the longest of the rules its streams
   * reached; 0, none, is the longest. */
  uint32_t idle = tepval->inactive_timeout_sec, held = pfe->inactive_timeout_sec;
  if (by_rule && (!pfe->h2_session->idle_by_rule || (held && (!idle || idle > held))))
    __atomic_store_n(&pfe->inactive_timeout_sec, idle, __ATOMIC_RELAXED);
  pfe->h2_session->idle_by_rule = 1;

  /* A rule installed with no endpoints (sockproxy_no_ep.h): the stream is
   * answered here and goes to no other rule. No admission gate or selector
   * below sees an empty pool. */
  if (tepval->n_eps <= 0) {
    sp_no_ep_answer_t no_ep = sp_no_ep_answer(tepval->no_ep_status);

    log_info("[HTTP/2][PROXY_NO_EP] stream %d: %d sent, rule %u has no endpoints",
             stream->stream_id, no_ep.status, tepval->_id);
    h2_send_local_outage(pfe, stream, no_ep.status, no_ep.error, no_ep.detail);
    return 0;
  }
  
  /* Capacity admission, service level, on AI-gateway pools only: the pool
   * and its ceilings are known, no selector has run, no backend byte has
   * moved. A refusal is a terminal response on this stream; return 0 so the
   * caller marks it answered and never redispatches. */
  if ((tepval->ai_gw_mode || tepval->mcp_stateless) && sp_fc_h2_gate_service(pfe, stream, tepval) != 0)
    return 0;

  // ============================================================================
  // ENDPOINT SELECTION LOGIC (integrates existing routing algorithms)
  // ============================================================================
  
#ifdef HAVE_DP_GPU_ROUTING
  // ============================================================================
  // CHWBL PHASE 1: Extract LLM prefix from JSON request body
  // Mirrors HTTP/1.1 implementation in sockproxy.c:7000-7020
  // ============================================================================
  if ((tepval->select == PROXY_SEL_CHWBL ||
       tepval->select == PROXY_SEL_WRR_HASH) &&
      stream->data_len > 0 && 
      stream->data_buf &&
      stream->prefix_key == NULL) {  // Only extract once per stream
    
    // Check if content-type is application/json (case-insensitive)
    int is_json = json_media;
    
    if (is_json) {
      // Allocate prefix key structure
      llm_prefix_key_t *prefix_key = calloc(1, sizeof(llm_prefix_key_t));
      if (prefix_key) {
        // Extract prefix fields from JSON body
        if (extract_llm_prefix_scanned((char *)stream->data_buf, stream->data_len, &body_scan, prefix_key) == 0) {
          // Compute hash for CHWBL routing
          prefix_key->hash = compute_prefix_hash(prefix_key);
          stream->prefix_key = prefix_key;  // Store for routing
          
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[HTTP/2 CHWBL] stream %d: Extracted prefix (level=%d, flags=0x%x, hash=0x%lx)",
                    stream->stream_id, prefix_key->level, prefix_key->flags, prefix_key->hash);
#endif
        } else {
          /* Retain the parsed salt status even when no routing prefix was
           * found. The shared policy must still reject a malformed or
           * required-but-missing cache_salt instead of silently falling back. */
          stream->prefix_key = prefix_key;
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[HTTP/2 CHWBL] stream %d: Prefix extraction failed, falling back to round-robin",
                    stream->stream_id);
#endif
        }
      } else {
        log_error("[HTTP/2 CHWBL] stream %d: Failed to allocate prefix_key", stream->stream_id);
      }
    }
  }
#endif  // HAVE_DP_GPU_ROUTING
  
  // STATELESS HTTP_COOKIE read-back pin — H2
  // parity with the H1 sockproxy_ep.c pin. When the matched L7 route enables
  // cookie_persist and the request carries a valid LB cookie (read from the
  // H1/H2-parity pfe->l7_headers store, populated in Plan 02), re-derive +
  // constant-time-match the token against the LIVE member set and PIN ep_idx to
  // that member. On a forged/stale token (or no cookie) l7_cookie_node_match
  // returns L7_COOKIE_MISS and ep_idx stays -1 so the normal selection below runs
  // (: never an arbitrary backend). Nothing read/written on proxy_fd_ent
  // works identically on an HA peer that never saw the original request.
  if (ent && l7_policy_on(ent) && l7_cookie_persist_active(pfe, ent)) {
    char presented[LB_COOKIE_TOKEN_MAX];
    if (l7_cookie_read_presented(pfe, presented, sizeof(presented)) == 0) {
      int cep = l7_cookie_node_match(ent, tepval, presented);
      if (cep != L7_COOKIE_MISS && cep >= 0 && cep < tepval->n_eps &&
          is_endpoint_healthy(tepval, cep) && sp_route_allows(pfe, cep)) {
        ep_idx = cep;
        radix_pinned = 1;
        log_debug("[HTTP/2][COOKIE_PIN] stream %d: valid LB cookie -> ep[%d] (PROXY_AFFINITY_COOKIE)",
                 stream->stream_id, cep);
      } else {
        log_debug("[HTTP/2][COOKIE_MISS] stream %d: no live-member match -> rehash",
                 stream->stream_id);
      }
    }
  }

  // P0.3: Check conversation tracking first (sticky routing)
  if (ep_idx < 0 && stream->has_conv_id && stream->conversation_id[0] != '\0') {
    radix_pinned = 1;   /* a conversation id pins: never scanned, never learned */
    /* tepval is the pool THIS stream resolved to. A row stored by the other
     * model's pool on this VIP must not answer here: it would both hand us an
     * index chosen for a different endpoint list and suppress the store of our
     * own binding just below. */
    conversation_mapping_t *conv_map =
        get_conversation_mapping(ent, stream->conversation_id, tepval);
    if (conv_map) {
      ep_idx = conv_map->ep_idx;
      
      // Validate endpoint is still healthy, and in the request's route
      if (is_endpoint_healthy(tepval, ep_idx) && sp_route_allows(pfe, ep_idx)) {
        // Update conversation access time
        conv_map->last_access_ts = time(NULL);
        conv_map->request_count++;
      } else {
        ep_idx = -1;  // Force reselection
      }
    }
  }
  
#ifdef HAVE_DP_GPU_ROUTING
  // CHWBL/WRR_HASH share the same configured hash identity and bounded-load selector.
  if (ep_idx < 0 && !sp_route_subset(pfe, tepval) &&
      (tepval->select == PROXY_SEL_CHWBL || tepval->select == PROXY_SEL_WRR_HASH)) {
    llm_prefix_key_t empty_prefix = {0};
    llm_prefix_key_t *prefix_key = stream->prefix_key ?
        (llm_prefix_key_t *)stream->prefix_key : &empty_prefix;
    int policy_rc = chwbl_hash_and_select_runtime(tepval, prefix_key, &ep_idx);
    if (policy_rc == -2) {
      /* The request's cache_salt is unusable: answered 400 on its own
       * stream. The L7 responder used here before answers only during an
       * L7 dispatch, so this stream was left unanswered. The permit goes
       * first: the answer can free the stream. */
      fc_permit_release(&stream->fc);
      h2_send_local_refusal(pfe, stream, AI_GW_STAGE_FRAMING, 400,
                            stream->effective_model, "invalid_cache_salt",
                            "cache_salt must be a non-empty JSON string of at most 63 bytes");
      return 0;
    }
    if (policy_rc != 0) {
      ep_idx = -1;
    } else {
      /* The selector counted this pick as a CONNECTION unit, the way it does
       * for HTTP/1.1. On HTTP/2 the unit is the stream mapping, taken below
       * once the mapping exists and released when the mapping is freed; so
       * hand the selector's unit straight back. Doing it here, rather than
       * adopting it, keeps every failure exit between this point and the
       * mapping (no healthy endpoint, connect refused, submit failed, ...)
       * free of a release it would otherwise owe, and covers the healthy-
       * endpoint fallback below moving ep_idx off the counted endpoint. */
      chwbl_dec_runtime(tepval, ep_idx);
    }
  }
  
  // P5: GPU-Aware routing (if enabled and no CHWBL match)
  if (ep_idx < 0 && pfe->seltype == PROXY_SEL_GPU_AWARE) {
    // GPU-aware routing would go here (uses catalog-based scoring)
    // For now, fall through to health-based selection
    log_debug("[HTTP/2] stream %d: GPU-aware routing not yet implemented for HTTP/2", stream->stream_id);
  }
#endif  // HAVE_DP_GPU_ROUTING
  
  // Fallback: Use existing endpoint selection (round-robin, hash, etc.)
  if (ep_idx < 0) {
    // TODO (HTTP/2 Transit Mode): Replace with direct HTTP/2 routing logic
    // Currently falls through to round-robin selection
    // See IMPL_PHASE1_HTTP2_TRANSIT_MODES_IMPLEMENTATION_DESIGN.md Section 3.3
    
    if (tepval->n_eps <= 0) {
      log_error("[HTTP/2] stream %d: Invalid n_eps=%d", stream->stream_id, tepval->n_eps);
      return -1;
    }
    
    // Simple round-robin fallback for now
    if (tepval->mcp_stateless) {
      ep_idx=sp_mcp_request_select(tepval,pfe);
      if (ep_idx<0) {
        static const char body[]="{\"error\":\"mcp_backend_unavailable\"}";
        h2_send_mcp_frame(pfe,stream,503,body,sizeof(body)-1,NULL,0);
        return 0;
      }
    } else if (sp_route_subset(pfe, tepval)) {
      /* A FORWARD route's members (l7_route_pool): healthy ones only. */
      ep_idx = sp_mcp_request_select(tepval, pfe);
      if (ep_idx < 0) {
        fc_permit_release(&stream->fc);
        h2_send_local_outage(pfe, stream, 503, "no_healthy_backend",
                             "every endpoint of the route is down or circuit-broken");
        return 0;
      }
    } else {
      static int rr_counter = 0;
      int counter_val = __atomic_fetch_add(&rr_counter, 1, __ATOMIC_RELAXED);
      ep_idx = (counter_val % tepval->n_eps);
    }
  }
  /* A route's pick is healthy and its own; any other is checked here. */
  if (!tepval->mcp_stateless && !(sp_route_subset(pfe, tepval) && sp_route_allows(pfe, ep_idx)))
    ep_idx = select_healthy_endpoint(tepval, ep_idx);
  if (ep_idx < 0) {
    log_error("[HTTP/2] stream %d: No healthy endpoint available", stream->stream_id);
    
#ifdef HAVE_HTTP_TRACE
    // CRITICAL: Emit REQ_END for no healthy endpoints (HTTP 502 Bad Gateway)
    if (pfe->odir == 0 && pfe->root_span_id != 0 && is_tracing_enabled()) {
      uint64_t duration_us = 0;
      if (pfe->req_start_ts > 0) {
        uint64_t now = get_timestamp_ns();
        duration_us = (now - pfe->req_start_ts) / 1000;
      }
      
      // Set HTTP 502 Bad Gateway for unhealthy endpoints
      pfe->http_status_code = 502;
      
      log_info("[TRACE_ERROR_H2] fd=%d: Emitting REQ_END with status 502 (no healthy endpoints) duration=%luμs stream_id=%d",
               pfe->fd, duration_us, stream->stream_id);
      
      emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);
      pfe->root_span_id = 0;
    }
#endif
    
    // Send RST_STREAM to client - no backends available
    int32_t failed_stream_id = stream ? stream->stream_id : -1;
    if (pfe && pfe->h2_session && pfe->h2_session->session && failed_stream_id > 0) {
      nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                failed_stream_id, NGHTTP2_REFUSED_STREAM);
      nghttp2_session_send(pfe->h2_session->session);
    }
    
    return -1;
  }
  
  if (ep_idx >= tepval->n_eps) {
    log_error("[HTTP/2] stream %d: ep_idx=%d >= n_eps=%d (invalid endpoint index)",
              stream->stream_id, ep_idx, tepval->n_eps);
    
    // Send RST_STREAM to client - internal error
    int32_t failed_stream_id = stream ? stream->stream_id : -1;
    if (pfe && pfe->h2_session && pfe->h2_session->session && failed_stream_id > 0) {
      nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                failed_stream_id, NGHTTP2_INTERNAL_ERROR);
      nghttp2_session_send(pfe->h2_session->session);
    }
    
    return -1;
  }

  /* Prefix routing on a non-P/D pool with radix state: after the pins, the
   * selector and the healthy fallback (ep_idx is the selector's pick), before
   * the endpoint admission gate. A HIT moves ep_idx; every other reason keeps
   * it. A stream forwarded again decides again and is counted once. */
  radix_pool_t *h2radix = sp_radix_active(tepval);
  if (h2radix && !tepval->pd_disagg_enabled) {
    radix_route_in_t rin;
    uint32_t rinflight[MAX_PROXY_EP];
    int rsel;

    h2_radix_gather(pfe, stream, tepval, &body_scan, json_media, lookup_model, ep_idx,
                    radix_pinned, &rin, rinflight);
    rsel = radix_route_decide(h2radix, &stream->radix_req, &rin, NULL);
    if (rsel >= 0) {
      ep_idx = rsel;
      radix_hit = 1;
    }
  }

  /* Capacity admission, endpoint level: the pick is a preference, the unit
   * is the decision. The bounded-load unit the selector counted was handed
   * back above, so a moved pick owes nothing. */
  if (tepval->ai_gw_mode || tepval->mcp_stateless) {
    int fc_ep = sp_fc_h2_gate_endpoint(pfe, stream, tepval, ep_idx);
    if (fc_ep < 0)
      return 0;
    if (fc_ep != ep_idx)
      log_debug("[AIGateway][HTTP/2] stream=%d capacity moved the pick: ep[%d] -> ep[%d]",
               stream->stream_id, ep_idx, fc_ep);
    if (radix_hit && fc_ep != ep_idx)
      radix_route_note_moved(h2radix);   /* the gate moved a HIT */
    ep_idx = fc_ep;
  }

  // ============================================================================
  // CRITICAL: Set endpoint context for statistics accounting
  // HTTP/2 forwards per-stream, so we set the client pfe's endpoint info
  // to track stats for the selected backend endpoint. These two fields are
  // connection-scoped last-write state kept for the byte accounting only —
  // no per-stream decision may read them back (the settle dialect reads
  // stream->route_epv, the cookie path reads the backend session's epv).
  // ============================================================================
  if (tepval->mcp_stateless && !sp_mcp_reserve_probe(tepval,ep_idx)) {
    static const char body[]="{\"error\":\"mcp_backend_unavailable\"}";
    fc_permit_release(&stream->fc);
    h2_send_mcp_frame(pfe,stream,503,body,sizeof(body)-1,NULL,0);
    return 0;
  }
  /* A route's pick: the selector only looked at the breaker, the half-open
   * probe is taken here. */
  if (sp_route_subset(pfe, tepval) && !sp_mcp_reserve_probe(tepval, ep_idx)) {
    fc_permit_release(&stream->fc);
    h2_send_local_outage(pfe, stream, 503, "no_healthy_backend",
                         "the route's endpoint is circuit-broken");
    return 0;
  }
  sp_pool_hold(&pfe->epv, tepval);
  pfe->ep_num = ep_idx;
  /* The stream's own reference: pfe->epv moves to the next stream's pool,
   * and the settle reads this one when the stream ends. */
  sp_pool_hold(&stream->route_epv, tepval);

  // Store conversation mapping if this is first request
  if (stream->has_conv_id && stream->conversation_id[0] != '\0') {
    if (!get_conversation_mapping(ent, stream->conversation_id, tepval)) {
      if (store_conversation_endpoint(ent, stream->conversation_id, ep_idx,
                                      tepval) == 0) {
        log_debug("[HTTP/2] stream %d: Stored conversation mapping: %s → ep[%d]",
                  stream->stream_id, stream->conversation_id, ep_idx);
      }
    }
  }

  // ============================================================================
  // BACKEND CONNECTION & FORWARDING
  // ============================================================================

  // Backend SSL connection handle (for end-to-end HTTPS mode)
  void *backend_ssl = NULL;

  /* Backend-connection identity is (pool, endpoint-in-pool), NEVER the
   * endpoint index alone: with model-keyed rules one connection carries
   * streams of several pools and every pool's eps[] starts at 0, so an
   * index-keyed cache hands pool B's stream the connection dialed for
   * pool A. rfd[]/rfd_ent[] therefore hold SLOTS: reuse requires the
   * registered backend pfe to match BOTH the pool (epv) and the
   * pool-relative endpoint index; a miss allocates the first free slot, or
   * with none free the slot of an idle leg (h2_idle_slot). */
  int bridge_h1=ent_pool0 && ent_pool0->mcp_stateless && ent->val.backend_protocol_cap==0;
  int slot = -1;
  for (int i = 0; i < pfe->n_rfd && i < MAX_PROXY_EP; i++) {
    proxy_fd_ent_t *bpfe = pfe->rfd_ent[i];
    /* A connection made under a backend TLS policy the listener has since
     * replaced takes no new stream: the streams on it finish there, this one
     * gets a connection made with the context in service. */
    /* Nor does a leg whose end was seen and answered for: its teardown is
     * still to come, and a stream mapped on it now would never be answered. */
    if (!bridge_h1 && bpfe && bpfe->epv == (void *)tepval && bpfe->ep_num == ep_idx &&
        pfe->rfd[i] > 0 && !proxy_leg_tls_stale(ent, bpfe) &&
        !(bpfe->backend_h2_session &&
          ((backend_h2_session_t *)bpfe->backend_h2_session)->leg_ended)) {
      slot = i;
      backend_fd = pfe->rfd[i];
      break;
    }
  }
  if (slot < 0) {
    for (int i = 0; i < MAX_PROXY_EP; i++) {
      if (pfe->rfd_ent[i] == NULL) {
        slot = i;
        break;
      }
    }
    if (slot < 0)
      slot = h2_idle_slot(ent, pfe);
    if (slot < 0) {
      log_error("[HTTP/2] stream %d: no free backend slot (all %d in use)",
                stream->stream_id, MAX_PROXY_EP);
      if (pfe->h2_session && pfe->h2_session->session) {
        nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                  stream->stream_id, NGHTTP2_REFUSED_STREAM);
        nghttp2_session_send(pfe->h2_session->session);
      }
      return -1;
    }
  }

  if (backend_fd <= 0) {
    if (!tepval) {
      log_error("[HTTP/2] CRITICAL: tepval is NULL!");
      return -1;
    }
    
    if (ep_idx < 0 || ep_idx >= tepval->n_eps) {
      log_error("[HTTP/2] CRITICAL: ep_idx=%d out of bounds (n_eps=%d)",
                ep_idx, tepval->n_eps);
      return -1;
    }
    
    // Access endpoint configuration
    uint32_t ep_ip = tepval->eps[ep_idx].xip;
    uint16_t ep_port = tepval->eps[ep_idx].xport;
    uint8_t ep_proto = tepval->eps[ep_idx].protocol;
    
    // Use proxy_setup_ep_connect to create backend connection
    extern int proxy_setup_ep_connect(uint32_t epip, uint16_t epport, uint8_t protocol,
                                       void *ssl_ctx, void **ssl, proxy_fd_ent_t *pfe,
                                       const void *pp2hdr, int pp2len);

    /* PROXY protocol v2 (L7 fullproxy, HTTP/2 backend path): emit the client's
     * real 4-tuple ahead of the backend stream when the stream's rule (its pool)
     * enables ppv2. The
     * client fd (pfe->fd) yields client via getpeername and the dialed VIP via
     * getsockname — the same tuple setup_proxy_path derives from the sockmap key. */
    uint8_t pp2buf[28];
    int pp2len = 0;
    if (tepval->ppv2 && ep_proto == IPPROTO_TCP) {
      struct sockaddr_in cli, vip;
      socklen_t cl = sizeof(cli), vl = sizeof(vip);
      if (getpeername(pfe->fd, (struct sockaddr *)&cli, &cl) == 0 &&
          getsockname(pfe->fd, (struct sockaddr *)&vip, &vl) == 0 &&
          cli.sin_family == AF_INET && vip.sin_family == AF_INET) {
        pp2len = proxy_build_ppv2_v4(pp2buf, sizeof(pp2buf),
                                     cli.sin_addr.s_addr, cli.sin_port,   /* src = client */
                                     vip.sin_addr.s_addr, vip.sin_port);  /* dst = VIP */
      }
    }

    // CRITICAL FIX: For end-to-end HTTPS mode, we need to establish SSL to backend
    // Client → LoxiLB: HTTPS (TLS)
    // LoxiLB → Backend: HTTPS (TLS) - for tcp:e2ehttps mode
    //
    // We must provide a valid pointer to store the SSL handle, not NULL!
    
    /* Loaded once: the context may be replaced while this runs. */
    void *epctx = proxy_ent_epctx(ent);
    if (by_rule)
      pfe->backend_keepalive_sec = tepval->backend_keepalive_sec;
    backend_fd = proxy_setup_ep_connect(ep_ip, ep_port, ep_proto,
                                         epctx,  // SSL context for backend
                                         epctx ? &backend_ssl : NULL,  // Store SSL handle
                                         pfe,  // Pass pfe for trace events
                                         (pp2len ? pp2buf : NULL), pp2len);  // L7 fullproxy PPv2
    
    if (backend_fd <= 0) {
      log_error("[HTTP/2] stream %d: Failed to connect to backend ep[%d]", stream->stream_id, ep_idx);
      
#ifdef HAVE_HTTP_TRACE
      // CRITICAL: Emit REQ_END for backend connection failure (HTTP 502 Bad Gateway)
      if (pfe->odir == 0 && pfe->root_span_id != 0 && is_tracing_enabled()) {
        uint64_t duration_us = 0;
        if (pfe->req_start_ts > 0) {
          uint64_t now = get_timestamp_ns();
          duration_us = (now - pfe->req_start_ts) / 1000;
        }
        
        // Set HTTP 502 Bad Gateway for backend connection failure
        pfe->http_status_code = 502;
        
        log_info("[TRACE_ERROR_H2] fd=%d: Emitting REQ_END with status 502 (backend connect failed) duration=%luμs stream_id=%d",
                 pfe->fd, duration_us, stream->stream_id);
        
        emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);
        pfe->root_span_id = 0;
      }
#endif
      
      // P2 Task 2.3: Record circuit breaker failure
      if (tepval) {
        circuit_breaker_record_failure(tepval, ep_idx);
      }
      
      // ============================================================================
      // Send 503 Service Unavailable to client (better UX than RST_STREAM)
      // Client receives proper HTTP status code instead of protocol error
      // ============================================================================
      
      int32_t failed_stream_id = stream ? stream->stream_id : -1;
      
      if (pfe && pfe->h2_session && pfe->h2_session->session && failed_stream_id > 0) {
        /* The same error name the HTTP/1.1 answer carries, so a client can
         * tell this 503 from a capacity refusal. */
        h2_send_local_outage(pfe, stream, 503, "backend_unreachable",
                             "no healthy backend endpoint accepted the connection");
      }
      
      return 0;   /* answered: not forwarded again */
    }
    
    /* The idle leg makes room now that the new connection is there: its own
     * teardown runs in this call, on the worker both are pinned to, and takes
     * it off the slot. Were it still there, this stream would go out on it. */
    if (pfe->rfd_ent[slot]) {
      proxy_notify_delete_fd(pfe->rfd[slot], 0);
      ERR_clear_error();   /* its TLS close leaves nothing for the client's next write */
      if (pfe->rfd_ent[slot]) {
        log_error("[HTTP/2] stream %d: idle backend leg fd=%d did not end",
                  stream->stream_id, pfe->rfd[slot]);
        if (backend_ssl) SSL_free(backend_ssl);
        close(backend_fd);
        nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                  stream->stream_id, NGHTTP2_REFUSED_STREAM);
        return -1;
      }
    }
    pfe->rfd[slot] = backend_fd;
    pfe->n_rfd = (slot + 1 > pfe->n_rfd) ? slot + 1 : pfe->n_rfd;

    // P2 Task 2.3: Record circuit breaker success
    circuit_breaker_record_success(tepval, ep_idx);
  }
  
  // ============================================================================
  // HTTP/2 TRANSIT MODE: Forward request to backend via HTTP/2
  // ============================================================================
  
  // Get or create backend HTTP/2 session
  // Pass backend_ssl (actual SSL connection) not ssl_epctx (SSL context)
  backend_h2_session_t *backend_session = bridge_h1 ?
    h2_h1_session_new(pfe->h2_session,slot,ep_idx,tepval,backend_fd,backend_ssl) :
    proxy_h2_get_backend_session(pfe->h2_session,pfe,slot,ep_idx,tepval,backend_fd,backend_ssl);
  
  if (!backend_session) {
    log_error("[HTTP/2] stream %d: Failed to create backend HTTP/2 session for ep[%d]",
              stream->stream_id, ep_idx);
    if (bridge_h1) {
      if (backend_ssl) SSL_free(backend_ssl);
      close(backend_fd);pfe->rfd[slot]=-1;
      nghttp2_submit_rst_stream(pfe->h2_session->session,NGHTTP2_FLAG_NONE,
                               stream->stream_id,NGHTTP2_INTERNAL_ERROR);
      return 0;
    }
    
    // Send error to client
    if (pfe->h2_session && pfe->h2_session->session) {
      nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                 stream->stream_id, NGHTTP2_INTERNAL_ERROR);
      nghttp2_session_send(pfe->h2_session->session);
    }
    
    return -1;
  }
  
  // ============================================================================
  // CRITICAL FIX: Register backend fd with event loop for HTTP/2 responses
  // This is the missing piece that prevented backend responses from being handled
  // ============================================================================
  // Pattern follows HTTP/1.1 implementation in sockproxy.c:3500-3600
  //
  // Why this is needed:
  //   1. Backend connection is established (backend_fd valid)
  //   2. Request is sent to backend (nghttp2_submit_request)
  //   3. Backend responds → data sits in TCP buffer
  //   4. WITHOUT notify_add_ent: Event loop NEVER calls proxy_h2_handle_backend_data()
  //   5. WITH notify_add_ent: Event loop detects NOTI_TYPE_IN → calls proxy_notifier()
  //                           → proxy_notifier() sees backend pfe → processes response
  //
  // Only register if this is a NEW backend connection (not reused)
  if (pfe->rfd_ent[slot] == NULL) {
    // Create proxy_fd_ent_t for backend connection
    proxy_fd_ent_t *backend_pfe = pfe_alloc();   /* D2 root fix: pooled pfe shell */
    if (!backend_pfe) {
      log_error("[HTTP/2] stream %d: Failed to allocate backend pfe for fd=%d",
                stream->stream_id, backend_fd);
      /* No pfe ever took the fd, so this path owns the close — and the
       * session, already in the reuse hash, must go with it or a later slot
       * probe submits streams into a closed descriptor. */
      HASH_DEL(pfe->h2_session->backend_sessions, backend_session);
      proxy_h2_backend_session_destroy(backend_session);
      if (bridge_h1 && backend_ssl) SSL_free(backend_ssl);
      close(backend_fd);
      pfe->rfd[slot] = -1;
      return -1;
    }
    
    proxy_h2_backend_leg_init(backend_pfe, backend_fd, backend_ssl, ent, ep_idx,
                              tepval, backend_session);
    
    // Link backend pfe to client pfe (bidirectional)
    pfe->rfd_ent[slot] = backend_pfe;
    backend_pfe->rfd_ent[0] = pfe;            // Back-link to client pfe
    backend_pfe->n_rfd = 1;

    /* Link the leg into the rule's connection list like every other leg, and
     * do it before the fd is registered: registration publishes the shell to
     * its worker, which may tear the leg down at once, and a teardown must
     * find the node it unlinks. Linked legs are also what the health passes
     * and the metrics walkers see. */
    proxy_conn_list_add(ent, backend_pfe, "HTTP/2 backend");

    // ✅ CRITICAL: Register with event loop - enables backend response handling
    /* Pinned to the CLIENT fd's notify worker: every handler touching the
     * client's h2_session (proxy_h2_handle_backend_data walks its hashes with
     * no client lock held) then serializes with proxy_pdestroy freeing that
     * session — the same single-worker guarantee the HTTP/1.1 backend path
     * has relied on since the conc=128 wedge fix. */
    if (proxy_notify_add_fd_pinned(backend_fd, NOTI_TYPE_IN|NOTI_TYPE_HUP,
                                   backend_pfe, pfe->fd) != 0) {
      log_error("[HTTP/2] stream %d: Failed to register backend fd=%d with event loop",
                stream->stream_id, backend_fd);
      proxy_conn_list_del(ent, backend_pfe);   /* nothing was published: take it off the list */
      pfe->rfd_ent[slot] = NULL;
      pfe->rfd[slot] = -1;         /* the fd closes below; a stale positive here
                                    * would satisfy the reuse probe forever */
      pfe_recycle(backend_pfe);      /* pool the shell (frees rcvbuf, bumps gen) */
      /* The registration failed, so nothing will ever evict this fd and the
       * recycled shell no longer owns it: close it here. The session was
       * created around that fd and is already in the reuse hash, so it must
       * leave NOW or a later slot probe adopts a dead (possibly
       * kernel-recycled) descriptor number. */
      HASH_DEL(pfe->h2_session->backend_sessions, backend_session);
      proxy_h2_backend_session_destroy(backend_session);
      if (bridge_h1 && backend_ssl) SSL_free(backend_ssl);
      close(backend_fd);
      pfe->rfd[slot] = -1;
      return -1;
    }
  }
  
  // ============================================================================
  // GENERIC HEADER FORWARDING: Use all collected headers for protocol transparency
  // This enables gRPC, WebSocket over HTTP/2, and any custom HTTP/2 protocols
  // ============================================================================

  // Verify we have headers to forward (should always be true after on_header_callback)
  if (!stream->request_headers || stream->request_headers_count == 0) {
    log_error("[HTTP/2] stream %d: No request headers collected for forwarding", stream->stream_id);
    return -1;
  }


  // Use the stored headers directly (already in nghttp2_nv format)
  // This includes ALL headers: pseudo-headers (:method, :path, etc.) + regular headers (te, grpc-*, etc.)
  nghttp2_nv *headers = stream->request_headers;
  size_t nheaders = stream->request_headers_count;

  /* on the L7_Proxy peer (has_l7_policy)
   * build an AUGMENTED nv array — X-Forwarded-For (the inbound chain replaced by
   * the real TCP peer, or extended with it where the listener names the ranges
   * its own upstreams occupy) + X-Forwarded-Port/Proto + insertHeaders
   * SET/ADD/REMOVE — via the SAME
   * shared l7_apply_req_filters() the H1 path uses (Pitfall 1 parity; nghttp2_nv
   * only, never raw \r\n bytes). No-op for the AI peer (has_l7_policy==0): the
 * original headers are submitted byte-for-byte unchanged. */
  nghttp2_nv *l7_headers_nv = NULL;
  l7h2_emit_ctx_t l7_hdr_ctx;
  int l7_hdr_built = 0;
  if (ent && l7_policy_on(ent)) {
    size_t l7_n = 0;
    if (proxy_h2_build_l7_req_headers(pfe, ent, stream, headers, nheaders,
                                      pfe->fd, &l7_headers_nv, &l7_n,
                                      &l7_hdr_ctx) == 0) {
      headers = l7_headers_nv;
      nheaders = l7_n;
      l7_hdr_built = 1;
    }
    if (bridge_h1 && !l7_hdr_built) {
      backend_session->bridge_cancelled=1;shutdown(backend_fd,SHUT_RDWR);
      nghttp2_submit_rst_stream(pfe->h2_session->session,NGHTTP2_FLAG_NONE,stream->stream_id,NGHTTP2_INTERNAL_ERROR);
      return 0;
    }
    /* On build failure (OOM) headers/nheaders stay the originals — fail-open to
     * the unmodified request rather than dropping it. */
  }

  /* Upstream hygiene AFTER optional L7 mutation (so a header rule cannot
   * re-add a stripped credential) and BEFORE nghttp2_submit_request: the
   * gateway credential strip, plus — parity with the H1 splice — the
   * client X-Auth-* spoof strip, the consumed-Authorization strip and the
   * verified-identity injection on JWT-capable rules. Allocation failure
   * fails closed for services that claimed a credential namespace;
   * forwarding the secret is never an acceptable fallback. */
  nghttp2_nv *security_headers_nv = NULL;
  int security_headers_built = 0;
  /* The routed rule's: a listener that is not gated by request can hold rules
   * that differ in whether they declare api_key_auth. A credential the gate
   * checked for another rule is the gateway's all the same. */
  const proxy_epval_t *strip_pool = by_rule ? tepval : gate_pool;
  uint8_t security_policy = strip_pool ? strip_pool->apikey_auth : 0;
  if (!security_policy && gate_pool && gate_pool->apikey_auth != 2)
    security_policy = gate_pool->apikey_auth;
  int hygiene_jwt = stream->ai_admitted && stream->auth_jwt_capable;
  /* The same declaration closes the response direction: see the final
   * response in proxy_h2_backend_on_frame_recv_callback. */
  stream->resp_strip_api_key =
    ai_security_should_strip_api_key(security_policy) ? 1 : 0;
  /* A service with a binding that forwards identity owns the X-Auth-*
   * family for every stream, admitted by a binding or not (parity with the
   * H1 splice). One atomic load while no such binding exists. */
  int hygiene_netid = 0;
  if (ai_gw_netid_fwd_any()) {
    char fwd_svc_ident[64];
    ai_gw_svc_ident(ent->key.xip, ent->key.xport,
                    fwd_svc_ident, sizeof(fwd_svc_ident));
    hygiene_netid = (ai_gw_netid_bound(fwd_svc_ident) & AI_GW_NETID_FWD) != 0;
  }
  if (ai_security_should_strip_api_key(security_policy) || hygiene_jwt ||
      hygiene_netid) {
    size_t hygiene_cap = nheaders + 2;   /* + injected X-Auth-Tenant/User */
    security_headers_nv = calloc(hygiene_cap, sizeof(*security_headers_nv));
    if (!security_headers_nv) {
      if (l7_hdr_built)
        proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
      log_error("[AIGateway][HTTP/2] cannot allocate credential-safe header set");
      return -1;
    }
    nheaders = ai_security_h2_upstream_hygiene(
        headers, nheaders, security_headers_nv, hygiene_cap,
        security_policy, hygiene_jwt, hygiene_netid,
        stream->auth_strip_authz,
        (hygiene_jwt && stream->auth_fwd_identity) ||
        (hygiene_netid && stream->ai_admitted && stream->auth_netid_fwd),
        stream->tenant_id, stream->auth_user_id);
    headers = security_headers_nv;
    security_headers_built = 1;
  }

  /* With fc_llmd_headers on, the objective and the fairness identity that
   * leave for the backend are the gateway's resolved ones, as on HTTP/1.1:
   * the client's copy of any of the four names is dropped and the class the
   * stream was admitted as and its tenant are written. The list is rebuilt
   * from shallow copies, so the strings it points at stay with their owners
   * until the request is submitted. */
  if (tepval && tepval->fc.cfg.llmd_headers) {
    size_t cap = nheaders + 2, n = 0;
    nghttp2_nv *out = calloc(cap, sizeof(*out));

    if (!out) {
      free(security_headers_nv);
      if (l7_hdr_built)
        proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
      log_error("[AIGateway][HTTP/2] cannot allocate the forwarded-header set");
      return -1;
    }
    for (size_t i = 0; i < nheaders; i++)
      if (!sp_llmd_forwarded_name((const char *)headers[i].name, headers[i].namelen))
        out[n++] = headers[i];
    {
      const char *objective = sp_class_name(stream->adm_class_set ? stream->adm_class : 0);

      out[n++] = (nghttp2_nv){ (uint8_t *)SP_LLMD_OBJECTIVE_HDR, (uint8_t *)objective,
                               sizeof(SP_LLMD_OBJECTIVE_HDR) - 1, strlen(objective),
                               NGHTTP2_NV_FLAG_NONE };
    }
    if (sp_class_hdr_value_ok(stream->tenant_id))
      out[n++] = (nghttp2_nv){ (uint8_t *)SP_LLMD_FAIRNESS_HDR, (uint8_t *)stream->tenant_id,
                               sizeof(SP_LLMD_FAIRNESS_HDR) - 1, strlen(stream->tenant_id),
                               NGHTTP2_NV_FLAG_NONE };
    free(security_headers_nv);
    security_headers_nv = out;
    security_headers_built = 1;
    headers = out;
    nheaders = n;
  }

  /* A client's x-vllm-priority does not leave by an AI-gateway rule while
   * the class stage is on: the tenant band decides the order (H1 parity,
   * sp_native_priority_strip; sockproxy_native_prio.h has why). The list is
   * rebuilt only when the header is there. */
  if (!pfe->odir && stream->ai_gw_mode && ai_gw_class_on()) {
    int dropped = 0;

    for (size_t i = 0; i < nheaders; i++)
      if (headers[i].namelen == sizeof("x-vllm-priority") - 1 &&
          strncasecmp((const char *)headers[i].name, "x-vllm-priority",
                      headers[i].namelen) == 0) {
        dropped = 1;
        break;
      }
    if (dropped) {
      nghttp2_nv *out = calloc(nheaders, sizeof(*out));
      size_t n;

      if (!out) {
        free(security_headers_nv);
        if (l7_hdr_built)
          proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
        log_error("[AIGateway][HTTP/2] cannot allocate the forwarded-header set");
        return -1;
      }
      n = ai_security_h2_drop_native_priority(headers, nheaders, out, nheaders,
                                              NULL);
      free(security_headers_nv);
      security_headers_nv = out;
      security_headers_built = 1;
      headers = out;
      nheaders = n;
      if (tepval)
        sp_native_prio_note(&tepval->fc, stream->svc_ident, 1, 0);
    }
  }

  /* A rule with forwarded_for owns X-Forwarded-For, -Proto and -Host on its
   * HTTP/2 streams too, as on HTTP/1.1, last of the header edits: the
   * client's fields under those names are dropped and the gateway's written
   * -- the client socket's peer, the scheme of the client connection, and
   * the stream's own authority. The strings stay in scope until the request
   * is submitted or bridged. Allocation failure fails closed. */
  char ff_peer[INET6_ADDRSTRLEN] = "";
  char ff_host[SP_FWD_FOR_HOST_MAX + 1] = "";
  if (tepval && tepval->forwarded_for) {
    const char *ff_proto = (pfe->ssl != NULL || pfe->ktls_enabled) ? "https" : "http";
    nghttp2_nv *out = calloc(nheaders + 3, sizeof(*out));
    struct sockaddr_in ff_sa;
    socklen_t ff_sl = sizeof(ff_sa);
    size_t n = 0;

    if (!out) {
      free(security_headers_nv);
      if (l7_hdr_built)
        proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
      log_error("[HTTP/2] stream %d: cannot allocate the forwarded-header set",
                stream->stream_id);
      return -1;
    }
    if (getpeername(pfe->fd, (struct sockaddr *)&ff_sa, &ff_sl) == 0 &&
        ff_sa.sin_family == AF_INET)
      inet_ntop(AF_INET, &ff_sa.sin_addr, ff_peer, sizeof(ff_peer));
    /* The authority, or a host field where the client sent none. */
    for (int pass = 0; pass < 2 && !ff_host[0]; pass++) {
      const char *want = pass == 0 ? ":authority" : "host";
      for (size_t i = 0; i < nheaders; i++) {
        if (headers[i].namelen != strlen(want) ||
            strncasecmp((const char *)headers[i].name, want, headers[i].namelen) != 0)
          continue;
        if (headers[i].valuelen > 0 && headers[i].valuelen <= SP_FWD_FOR_HOST_MAX &&
            !memchr(headers[i].value, '\0', headers[i].valuelen)) {
          memcpy(ff_host, headers[i].value, headers[i].valuelen);
          ff_host[headers[i].valuelen] = '\0';
          if (l7_hdr_field_has_break(ff_host))
            ff_host[0] = '\0';
        }
        break;
      }
    }
    for (size_t i = 0; i < nheaders; i++)
      if (!sp_fwd_for_h2_owned(headers[i].name, headers[i].namelen))
        out[n++] = headers[i];
    if (ff_peer[0])
      out[n++] = (nghttp2_nv){ (uint8_t *)"x-forwarded-for", (uint8_t *)ff_peer,
                               sizeof("x-forwarded-for") - 1, strlen(ff_peer),
                               NGHTTP2_NV_FLAG_NONE };
    out[n++] = (nghttp2_nv){ (uint8_t *)"x-forwarded-proto", (uint8_t *)ff_proto,
                             sizeof("x-forwarded-proto") - 1, strlen(ff_proto),
                             NGHTTP2_NV_FLAG_NONE };
    if (ff_host[0])
      out[n++] = (nghttp2_nv){ (uint8_t *)"x-forwarded-host", (uint8_t *)ff_host,
                               sizeof("x-forwarded-host") - 1, strlen(ff_host),
                               NGHTTP2_NV_FLAG_NONE };
    free(security_headers_nv);
    security_headers_nv = out;
    security_headers_built = 1;
    headers = out;
    nheaders = n;
  }

  if (bridge_h1) {
    int status=h2_h1_request(backend_session,stream,headers,nheaders);
    free(security_headers_nv);
    if (l7_hdr_built) proxy_h2_free_l7_req_headers(l7_headers_nv,&l7_hdr_ctx);
    if (status) {
      backend_session->bridge_cancelled=1;shutdown(backend_fd,SHUT_RDWR);
      nghttp2_submit_rst_stream(pfe->h2_session->session,NGHTTP2_FLAG_NONE,stream->stream_id,NGHTTP2_INTERNAL_ERROR);
      return 0; /* submit only; caller still owns its stream iteration */
    }
    if (backend_session->send_buffer_head)
      proxy_notify_add_fd(backend_fd,NOTI_TYPE_IN|NOTI_TYPE_OUT|NOTI_TYPE_HUP,pfe->rfd_ent[slot]);
    return 0;
  }

  /* The stream mapping owns the body source once the request is submitted,
   * and nothing may fail between the submit and that hand-over: nghttp2
   * would keep reading a source nobody frees. So it is taken first. */
  stream_mapping_t *mapping = calloc(1, sizeof(stream_mapping_t));
  if (!mapping) {
    log_error("[HTTP/2] stream %d: Failed to allocate stream mapping", stream->stream_id);
    free(security_headers_nv);
    if (l7_hdr_built)
      proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
    return -1;
  }

  // Prepare data provider for request body (if present)
  nghttp2_data_provider data_prd;
  nghttp2_data_provider *data_prd_ptr = NULL;
  h2_data_source_t *data_src = NULL;

  if (stream->data_len > 0 && stream->data_buf) {
    /* The backend reads the body on its own schedule (flow control), after
     * the client stream may have been reset and freed: the source carries
     * its own copy, freed with the mapping. */
    data_src = proxy_h2_body_source_new(stream->data_buf, stream->data_len);
    if (!data_src) {
      log_error("[HTTP/2] stream %d: Failed to allocate data source", stream->stream_id);
      free(mapping);
      free(security_headers_nv);
      if (l7_hdr_built)
        proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
      return -1;
    }

    data_prd.source.ptr = data_src;
    data_prd.read_callback = proxy_h2_data_read_callback;
    data_prd_ptr = &data_prd;
  }
  
  // Submit request to backend
  pthread_mutex_lock(&backend_session->send_lock);
  
  int32_t backend_stream_id = nghttp2_submit_request(
    backend_session->session,
    NULL,  // No priority
    headers,
    nheaders,
    data_prd_ptr,
    NULL   // No stream user data
  );

  pthread_mutex_unlock(&backend_session->send_lock);

  /* nghttp2_submit_request has copied the nv name/value bytes into its own
   * HPACK buffers, so the staging copies + array can be freed now. */
  if (l7_hdr_built) {
    proxy_h2_free_l7_req_headers(l7_headers_nv, &l7_hdr_ctx);
    l7_headers_nv = NULL;
    l7_hdr_built = 0;
  }
  if (security_headers_built) {
    free(security_headers_nv);
    security_headers_nv = NULL;
    security_headers_built = 0;
  }

  if (backend_stream_id < 0) {
    log_error("[HTTP/2] stream %d: nghttp2_submit_request failed: %s",
              stream->stream_id, nghttp2_strerror(backend_stream_id));
    free(data_src);   /* nghttp2 took no reference to it */
    free(mapping);
    
    // P2 Task 2.3: Record circuit breaker failure
    circuit_breaker_record_failure(tepval, ep_idx);
    
    // Send error to client
    if (pfe->h2_session && pfe->h2_session->session) {
      nghttp2_submit_rst_stream(pfe->h2_session->session, NGHTTP2_FLAG_NONE,
                                 stream->stream_id, NGHTTP2_INTERNAL_ERROR);
      nghttp2_session_send(pfe->h2_session->session);
    }
    
    return -1;
  }
  
  // Fill the stream mapping (client_stream_id → backend_stream_id)
  mapping->client_stream_id = stream->stream_id;
  mapping->backend_stream_id = backend_stream_id;
  mapping->ep_idx = ep_idx;
  mapping->created_ts = time(NULL);
  mapping->data_source = data_src;  // Store for cleanup (NULL if no request body)

  HASH_ADD_INT(backend_session->stream_map, client_stream_id, mapping);

#ifdef HAVE_DP_GPU_ROUTING
  /* One bounded-load unit per stream mapping on a CHWBL/WRR_HASH pool,
   * released when the mapping is freed (backend stream close or session
   * teardown). The pool and endpoint the unit sits on are the backend
   * session's, which is what the release sites read back. */
  mapping->load_held = h2_load_unit_take(tepval, ep_idx);
#endif
  
  if (h2_backend_flush(backend_session, pfe->rfd_ent[slot], backend_fd) < 0) {
    return -1;
  }
  
  // P2 Task 2.3: Record circuit breaker success
  circuit_breaker_record_success(tepval, ep_idx);
  
  // CRITICAL-1 FIX: Free prefix_key after successful forwarding
  if (stream->prefix_key) {
    free(stream->prefix_key);
    stream->prefix_key = NULL;
  }
  
  return 0;
}

/**
 * Extract HTTP/2 header value from stream
 * TODO: Implement proper header storage in Week 2
 */
int
proxy_h2_get_header(proxy_h2_stream_t *stream, const char *header_name,
                    char *value_buf, size_t value_size)
{
  if (!stream || !header_name || !value_buf) {
    return -1;
  }
  
  // For now, only support headers we store in stream struct
  if (strcmp(header_name, ":method") == 0) {
    snprintf(value_buf, value_size, "%s", stream->method);
    return 0;
  } else if (strcmp(header_name, ":path") == 0) {
    snprintf(value_buf, value_size, "%s", stream->path);
    return 0;
  } else if (strcmp(header_name, ":authority") == 0) {
    snprintf(value_buf, value_size, "%s", stream->authority);
    return 0;
  } else if (strcmp(header_name, "content-type") == 0) {
    snprintf(value_buf, value_size, "%s", stream->content_type);
    return 0;
  } else if (strcmp(header_name, "x-conversation-id") == 0) {
    if (stream->has_conv_id) {
      snprintf(value_buf, value_size, "%s", stream->conversation_id);
      return 0;
    }
  }
  
  return -1;  // Header not found
}
