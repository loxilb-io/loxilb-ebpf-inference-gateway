/*
 * Copyright (c) 2024-2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 *
 * sockproxy_http.c — HTTP/HTTPS proxy core: header injection, endpoint transmit,
 * session management, HTTP parsing callbacks, P/D disaggregation, multiplexor,
 * per-fd I/O helpers, and the listen/active data path handlers.
 *
 * Extracted from sockproxy.c — see sockproxy_refactoring_plan.md.
 */
#define _GNU_SOURCE
/* Verbose datapath debug logging. Compile it out for performance or CPU
 * measurement with: make EXTRA_CFLAGS="-DHAVE_SOCKOPS -DHAVE_PROXY_NO_EXTRA_DEBUG" */
#ifndef HAVE_PROXY_NO_EXTRA_DEBUG
#define HAVE_PROXY_EXTRA_DEBUG
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <assert.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/types.h>
#include <linux/tls.h>
#include <linux/tcp.h>
#include <fcntl.h>
#include <poll.h>
#include <limits.h>
#include <stdbool.h>
#include <dirent.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "log.h"
#include "notify.h"
#include "uthash.h"
#include "picohttpparser.h"
#include "llhttp.h"
#include "lxb_ring.h"
#include <bpf.h>
#include "common_pdi.h"
#include "llb_dpapi.h"
#include "sockproxy_ai_gw.h"
#include "sockproxy_ai_security.h"
#include "sockproxy_sockmap_gate.h"
#include "sockproxy_in_ifindex.h"
#include "sockproxy.h"
#include "sockproxy_tls_hs.h"   /* frontend handshake budget, end reasons */
#include "sockproxy_pd_reservation.h"
#include "sockproxy_pd.h"       /* P/D engine-dialect ops table */
#include "sockproxy_radix_route.h" /* non-P/D prefix routing, per pool */
#include "sockproxy_radix_cfg.h"   /* the rule's prefix affinity applied to its pool */
#include "sockproxy_resp_note.h" /* once-per-request response record latch */
#include "sockproxy_parser_once.h"
#include "sockproxy_l7policy.h" /* l7_apply_req_filters + L7HDR_* ops */
#include "sockproxy_l7hdr_guard.h" /* last check before a field is spliced */
#include "sockproxy_internal.h"
#include "sockproxy_epp.h"
#define SP_MCP_PROXY_SELECTOR
#include "sockproxy_mcp_rr.h"
#include "sockproxy_fe_limit.h"   /* connectionLimit at accept */
#include "sockproxy_fdlist.h"
#include "sockproxy_metrics.h"
#include "sockproxy_routing.h"
#include "sockproxy_json.h"
#include "sockproxy_ai_admit.h"
#include "sockproxy_trace.h"
#ifdef HAVE_HTTP_TRACE
#include "lxb_catalog.h"
#include "lxb_traceparent.h"
#endif
#include "sockproxy_cache.h"
#include "sockproxy_lb.h"
#include "sockproxy_health.h"
#include "sockproxy_ssl.h"
#include "sockproxy_conn.h"
#include "sockproxy_ep.h"
#include "sockproxy_ktls.h"
#include "sockproxy_h2.h"
#include "sockproxy_teardown_settle.h"
#include "sockproxy_ka_leg.h"
#include "sockproxy_be_pool.h"
#include "sockproxy_held_conn.h"
#include "sockproxy_hc.h"         /* half-close observation hooks */
#include "sockproxy_hold.h"       /* half-close hold: sp_notify_arm */
/* pure HTTP-message-end detector (chunked "0\r\n\r\n" /
 * SSE "[DONE]") shared with the unit TU. Included AFTER sockproxy.h so the real
 * `struct proxy_fd_ent` is in scope (the helper takes a proxy_fd_ent* in
 * pd_teardown_legs; pd_detect_http_msg_end here is buffer-only). */
#include "sockproxy_pd_leak.h"
#include "sockproxy_pd_terminal.h"
#include "sockproxy_end_cause.h"      /* why an answer ended before the client had it */
#include "sockproxy_stream_fallback.h"
#include "sockproxy_admit_response.h"
#include "sockproxy_refusal_mark.h"
#include "sockproxy_conv_hdr.h"
#include "sockproxy_mcp_capture.h"

#ifdef HAVE_MTLS
#include "sockproxy_mtls.h"
#endif

#define XXH_STATIC_LINKING_ONLY
#include "xxhash.h"

/* P/D body-rewrite + dual-dispatch helper declarations live in
 * sockproxy_pd.h (included above) next to the dialect ops table. */

/* AI Gateway CGO bridge */
extern void llb_ai_normal_session_hit(char *model_name);

/* PII Detection (: Dynamic Configuration) */
#ifdef HAVE_PII_DETECTION
#include <fnmatch.h>
#include "presidio_config.h"
#include "sockproxy_presidio.h"

/* PII initialization state (shared via sockproxy_http.h extern decls) */
_Atomic int g_presidio_initialized = 0;
int presidio_is_initialized(void) { return atomic_load(&g_presidio_initialized); }
void presidio_set_initialized(int initialized) { atomic_store(&g_presidio_initialized, initialized); }
#endif

/* LlamaFirewall AI Security Scanner */
#ifdef HAVE_LLAMAFIREWALL
#include "sockproxy_llamafirewall.h"
#include "llamafirewall_config.h"

/* LlamaFirewall initialization state (shared via sockproxy_http.h extern decls) */
_Atomic int g_llamafirewall_initialized = 0;
int llamafirewall_is_initialized(void) { return atomic_load(&g_llamafirewall_initialized); }
void llamafirewall_set_initialized(int initialized) { atomic_store(&g_llamafirewall_initialized, initialized); }
#endif

/* Private constants (not in header — internal to this TU only) */
#define PROXY_NUM_BURST_RX          1024
#define PROXY_MAX_CACHE_ENTRIES     200
#define PROXY_MAX_CACHE_SIZE        (16 * 1024 * 1024)  /* 16MB per connection */
/* commented-out earlier limit: #define PROXY_MAX_CACHE_ENTRIES 50 */
/* commented-out earlier limit: #define PROXY_MAX_CACHE_SIZE (512*1024) */

#include "sockproxy_http.h"  /* own header — after all deps; provides PROXY_SESSION_* */

/* A capacity band is the class constant the admission gate resolved. */
_Static_assert(AI_GW_CLASS_STANDARD == FC_BAND_STANDARD &&
               AI_GW_CLASS_CRITICAL == FC_BAND_CRITICAL &&
               AI_GW_CLASS_SHEDDABLE == FC_BAND_SHEDDABLE,
               "capacity bands are the class constants");

/* Portable strnstr (needed by inject_forwarded_headers and url-matching) */
/* Service identity "VIP:port" for the QoS ladder, from the connection's
 * rule head. "" when the head is gone (teardown races) — the ladder treats
 * an empty ident as "no rule-scope state". */
void
proxy_pfe_svc_ident(proxy_fd_ent_t *pfe, char *buf, size_t len)
{
  proxy_map_ent_t *hent = pfe ? (proxy_map_ent_t *)pfe->head : NULL;

  if (!buf || len == 0)
    return;
  buf[0] = '\0';
  if (hent)
    ai_gw_svc_ident(hent->key.xip, hent->key.xport, buf, len);
}

/* True when this connection's most recent AI response finished and no dialect
 * ever read a usage object out of it — the condition
 * loxilb_ai_tokens_missing_total exists to report, which for a non-streamed
 * response nothing used to report at all.
 *
 * metric_ai_recorded is the "a response completed and was counted" marker, so
 * the pair is already exact and needs no sse_active test (which would be
 * fragile here — the keep-alive boundary clears that flag at a different point
 * in the request cycle): a completed SSE response has set usage_consumed on
 * its [DONE], and an SSE stream that was cut never set metric_ai_recorded.
 *
 * Answering yes says nothing about whether the response SHOULD have been
 * charged; this is an accounting observation, not a quota decision.
 *
 * Restricted to 2xx (see proxy_status_is_2xx): metric_ai_recorded is set for
 * every non-SSE response that carried a status, error shapes included — an
 * OpenAI-compatible backend answers errors as JSON — and an error body has no
 * usage object by design. Without this test a backend outage would drive the
 * counter harder than the condition it exists to report. */
static int
proxy_usage_went_unreported(const proxy_fd_ent_t *pfe)
{
  return pfe && pfe->odir == 0 && pfe->ai_gw_mode &&
         pfe->metric_ai_recorded && !pfe->usage_consumed &&
         proxy_status_is_2xx(pfe->metric_response_status);
}

/* A response whose status was seen but whose completion has not been written
 * yet. A successful response's record waits for the usage object to be read,
 * because the counts belong in it; this says the wait is over and nothing
 * came. */
static int
proxy_owes_completion(const proxy_fd_ent_t *pfe)
{
  return pfe && pfe->odir == 0 && pfe->ai_gw_mode &&
         !pfe->metric_ai_recorded && pfe->metric_response_status != 0;
}

/* Write the completion record for a non-streamed response, exactly once.
 *
 * The record and the token settle are two halves of one request and must
 * agree, so this runs where the counts are known: at the settle for a
 * response that carried a usage object, and at the boundary that proves none
 * is coming for one that did not. Emitting it the moment the response headers
 * landed — which is what it used to do — meant a body split across segments
 * had its counts read after the record naming them was already written, and
 * the trail then held a completion claiming nothing was spent beside a settle
 * charging the real amount. HTTP/2 settles in one place for the same reason
 * (proxy_h2_settle_stream).
 *
 * `rid` is the record's key when the caller knows it better than the
 * connection's fields do (an answer to a request already forwarded, whose
 * live field may by now hold the next request's ID); NULL for the key every
 * other record of the request uses, proxy_request_id(). `corr` is the
 * record's correlation, with the same caller: NULL for none; every other
 * caller passes the connection's capture. */
static void
proxy_ai_record_completion_(proxy_fd_ent_t *pfe, int is_stream, int end,
                            const char *rid, const ai_corr_t *corr)
{
  char svc_ident[64];
  int64_t lat_ms = 0;

  if (!proxy_owes_completion(pfe))
    return;

  if (pfe->metric_req_start_ns > 0) {
    lat_ms = (int64_t)((get_timestamp_ns() - pfe->metric_req_start_ns) /
                       1000000ULL);
  }
  proxy_pfe_svc_ident(pfe, svc_ident, sizeof(svc_ident));
  llb_ai_record_request((char *)pfe->tenant_id,
                        (char *)proxy_effective_model(pfe),
                        (int)pfe->metric_response_status, lat_ms,
                        pfe->usage_prompt_toks, pfe->usage_complet_toks,
                        0, 0, (char *)sp_end_code(end),
                        (char *)(rid ? rid : proxy_request_id(pfe)),
                        (char *)pfe->auth_user_id, (char *)pfe->auth_key_id,
                        svc_ident, is_stream, notify_worker_id(),
                        (char *)pfe->l7_peer_ip,
                        (char *)proxy_origin_ip(pfe),
                        (int)proxy_origin_trusted_hops(pfe),
                        (int)pfe->auth_src, (char *)pfe->auth_net_identity,
                        (int)pfe->adm_priority,
                        AI_GW_CLASS_INFO(pfe->adm_class_set, pfe->adm_class,
                                         pfe->adm_objective_denied,
                                         pfe->adm_hint_not_applied),
                        (char *)pfe->adm_objective, (ai_corr_t *)corr);
  pfe->metric_ai_recorded = 1;
  /* The response is complete: the backend's work for this request is done
   * and its capacity unit goes back before the connection idles on
   * keep-alive. */
  fc_permit_release(&pfe->fc);
}

static void
proxy_ai_record_completion(proxy_fd_ent_t *pfe)
{
  proxy_ai_record_completion_(pfe, 0, SP_END_NONE, NULL, proxy_request_corr(pfe));
}

/* An answer the client was receiving, ended by a reaper that frees the
 * connection inline (the graceful-[DONE] sweep's terminator, a stream-silence
 * or idle cut after the 200), never reaches the [DONE] scanner's record nor the
 * teardown's: its request record is written here, once, with the status the
 * client received and how the reaper ended it (`end`, SP_END_NONE for the
 * sweep's clean end). A stream is one the client was sent as a stream. */
void
proxy_record_reaped_answer(proxy_fd_ent_t *pfe, int end)
{
  proxy_ai_record_completion_(pfe, pfe->stream_start_ts > 0, end, NULL,
                              proxy_request_corr(pfe));
}

/* One P/D lifecycle record, for one request and one completion event: the
 * outcome (llb_ai_pd_record), then the request's first-event time and
 * fallback reason (llb_ai_pd_record_extra), always both and with nothing
 * between them. Every lifecycle record goes through here
 * (check_pd_status_sites.sh rule 7). The two values are consumed: a second
 * record for the same request carries 0/0, so the request's TTFT sample and
 * fallback count are made at most once. */
void
sp_pd_record(proxy_fd_ent_t *pfe, const char *model, int64_t prefill_ms,
             int64_t decode_ms, int kv, int error_phase)
{
  int64_t ttft_us = 0;
  int fb = pfe->pd_fallback_reason;

  if (pfe->pd_decode_start_ns > 0 &&
      pfe->pd_first_event_ns > pfe->pd_decode_start_ns) {
    ttft_us = (int64_t)((pfe->pd_first_event_ns - pfe->pd_decode_start_ns) /
                        1000ULL);
  }
  pfe->pd_first_event_ns = 0;
  pfe->pd_fallback_reason = 0;
  llb_ai_pd_record((char *)model, prefill_ms, decode_ms, kv, error_phase);
  llb_ai_pd_record_extra((char *)model, ttft_us, fb);
}

/* ---------------------------------------------------------------------------
 * pd_framing_v2 runtime feature-flag (REQ-R2 /, migration scaffold)
 *
 * Mirrors the kv_hash_debug_on() idiom (sockproxy_kv_exact.c:182-204) verbatim
 * in shape: a once-cached, atomic-init latch reading getenv("LLB_PD_FRAMING_V2")
 * exactly once, so the gate is read per-connection at zero hot-path cost.
 *
 * 0/unset  → byte-identical legacy behavior (the flag is a migration scaffold,
 *            NOT a behavior change — M1/M2 gate on it in later plans).
 * "1"      → the v2 (parser-owned) request/response framing path (wired later).
 *
 * Default MUST be OFF. As of this gate is DEFINED ONLY — it is not
 * consulted anywhere yet. Per Invariant 2 any future per-message framing
 * state goes on proxy_fd_ent (NOT on proxy_sync_event_t / llm_prefix_key_t),
 * which is not xSync-serialized (sockproxy.h pd_last_decode_ts precedent).
 * --------------------------------------------------------------------------- */
static _Atomic int llb_pd_framing_v2_initialized = 0;
static int llb_pd_framing_v2 = 0;

int
pd_framing_v2_on(void)
{
  int init = atomic_load_explicit(&llb_pd_framing_v2_initialized,
                                  memory_order_acquire);
  if (init) return llb_pd_framing_v2;
  const char *v = getenv("LLB_PD_FRAMING_V2");
  int on = (v && v[0] == '1' && v[1] == '\0') ? 1 : 0;
  llb_pd_framing_v2 = on;
  atomic_store_explicit(&llb_pd_framing_v2_initialized, 1,
                        memory_order_release);
  return on;
}

/* Test hook: force the pd_framing_v2 gate without setenv/unsetenv races in unit
 * tests (test_resp_framing.c) and the mismatched-flag HA variant. */
void
pd_framing_v2_test_set(int on)
{
  llb_pd_framing_v2 = on ? 1 : 0;
  atomic_store_explicit(&llb_pd_framing_v2_initialized, 1,
                        memory_order_release);
}

/* [FRAME_MISMATCH] instrument + pd_update_content_length moved to
 * sockproxy_pd_core.c; pd_initiate_decode / pd_retry_prefill (the vLLM
 * sequential machine) moved to sockproxy_pd_vllm.c — see sockproxy_pd.h. */

/* Internal forward declarations (file-scope only) */
/* SGLang machine entry points declared in sockproxy_pd.h. */
/* pd_cleanup declared in sockproxy_internal.h */
/* response-leg HTTP_RESPONSE parser path (pd_framing_v2).
 * Defined after handle_on_message_complete; forward-declared here for the
 * proxy_try_epxmit feed site (odir==1) which precedes the definitions. */
static int handle_resp_headers_complete(llhttp_t *parser);
static int handle_resp_body(llhttp_t *parser, const char *at, size_t length);
static int handle_resp_message_complete(llhttp_t *parser);
static void proxy_sse_activate(proxy_fd_ent_t *pfe);
static void cresp_feed(proxy_fd_ent_t *client, const void *msg, size_t len);
static enum llhttp_errno creq_feed(proxy_fd_ent_t *client, const void *msg, size_t len);
static void cresp_note_backend_eof(proxy_fd_ent_t *client);
static int sp_answer_ended_by_eof(proxy_fd_ent_t *client);
static int pd_decode_eof_keeps_client(proxy_fd_ent_t *leg,
                                      proxy_fd_ent_t *client);
static void cresp_note_local_answer(proxy_fd_ent_t *client);
/* What proxy_backend_leg_unanswered did for the client of the leg. */
#define PROXY_LEG_NOT_ANSWERED 0
#define PROXY_LEG_ANSWERED_H1  1
#define PROXY_LEG_ANSWERED_H2  2
static int proxy_backend_leg_unanswered(proxy_fd_ent_t *pfe, int ssl_error,
                                        const char *op, int sys_errno);
static void proxy_backend_leg_ended_unanswered(proxy_fd_ent_t *pfe);
static void proxy_resp_head_backend_end(proxy_fd_ent_t *pfe);

static ssize_t
proxy_send_local_once(void *arg, const uint8_t *buf, size_t len,
                      int *retryable)
{
  proxy_fd_ent_t *pfe = arg;
  ssize_t n;
  short events = POLLOUT;

  *retryable = 0;
  if (pfe->ssl) {
    int ssl_err;

    n = SSL_write(pfe->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);
    if (n > 0)
      return n;
    ssl_err = SSL_get_error(pfe->ssl, (int)n);
    if (ssl_err == SSL_ERROR_WANT_READ)
      events = POLLIN;
    else if (ssl_err != SSL_ERROR_WANT_WRITE) {
      if (ssl_err == SSL_ERROR_SYSCALL && errno == EINTR) {
        *retryable = 1;
      }
      return -1;
    }
  } else {
    n = send(pfe->fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n > 0)
      return n;
    if (n < 0 && errno == EINTR) {
      *retryable = 1;
      return -1;
    }
    if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
      return -1;
  }

  {
    struct pollfd pf = { .fd = pfe->fd, .events = events | POLLERR };
    int rc;

    do {
      rc = poll(&pf, 1, 500);
    } while (rc < 0 && errno == EINTR);
    if (rc > 0 && !(pf.revents & (POLLERR | POLLHUP | POLLNVAL)) &&
        (pf.revents & events))
      *retryable = 1;
  }
  return -1;
}

int
proxy_send_local_response(proxy_fd_ent_t *pfe, const void *buf, size_t len)
{
  if (sp_answer_is_status_line(buf, len) && sp_answer_started(pfe)) {
    sp_end_started_answer(pfe, buf, len);
    return -1;
  }
  return sp_send_all_bounded(proxy_send_local_once, pfe, buf, len,
                             SP_LOCAL_SEND_RETRY_MAX);
}

static int
proxy_shutdown_local(void *ctx)
{
  proxy_fd_ent_t *pfe = ctx;

  /* Preserve the neighboring terminal-path convention: try to emit TLS
   * close_notify before forcing the transport closed. This is best-effort;
   * the raw shutdown below is what guarantees the notifier cannot reuse the
   * close-delimited error connection. */
  if (pfe->ssl)
    (void)SSL_shutdown(pfe->ssl);
  return shutdown(pfe->fd, SHUT_RDWR);
}

int
proxy_send_local_response_and_shutdown(proxy_fd_ent_t *pfe,
                                       const void *buf, size_t len)
{
  if (sp_answer_is_status_line(buf, len) && sp_answer_started(pfe)) {
    sp_end_started_answer(pfe, buf, len);
    return -1;
  }
  return sp_send_all_bounded_then_shutdown(
      proxy_send_local_once, proxy_shutdown_local, pfe, buf, len,
      SP_LOCAL_SEND_RETRY_MAX);
}

/* Has the client begun to receive an answer? The response framer is inside a
 * message (its status line included), or inside an answer by the hold's
 * account. Read on the client's worker, where the framer runs. */
int
sp_answer_started(proxy_fd_ent_t *pfe)
{
  return atomic_load_explicit(&pfe->cresp_in_msg, memory_order_relaxed) ||
         atomic_load_explicit(&pfe->cresp_answer_open, memory_order_relaxed);
}

/* The raw write of a status line, for the paths that keep a non-blocking
 * write on a worker that must not block (the P/D legs, the connect event,
 * the parse refusal, the LlamaFirewall block): the senders' guard, then the
 * write, through SSL_write on a TLS client. Returns what the write returned,
 * -1 when the answer in progress was ended instead. check_local_answers.sh
 * rule 6 holds every raw status-line write to this function. */
ssize_t
sp_raw_status_write(proxy_fd_ent_t *pfe, const void *buf, size_t len, int flags)
{
  if (sp_answer_started(pfe)) {
    sp_end_started_answer(pfe, buf, len);
    return -1;
  }
  if (pfe->ssl)
    return SSL_write(pfe->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);
  return send(pfe->fd, buf, len, flags);
}

/* A status line in place of an answer the client is already receiving would
 * land inside that answer's body. A stream whose headers have gone out is
 * ended in-band, with an SSE error event naming the code the status line
 * carried; anything else is cut by the close, which the client reads as a
 * short body or a missing chunked terminator. One non-blocking attempt at
 * the event: the close is what ends the answer. */
void
sp_end_started_answer(proxy_fd_ent_t *pfe, const void *buf, size_t len)
{
  char code[64], ev[192];
  size_t n = 0;

  if (pfe->fd <= 0)
    return;
  if (atomic_load_explicit(&pfe->cresp_answer_open, memory_order_relaxed) &&
      pfe->cresp_sse.is_sse) {
    sp_answer_error_code((const char *)buf, len, code, sizeof(code));
    n = sp_answer_sse_end(code, (pfe->cresp_parser.flags & F_CHUNKED) != 0,
                          ev, sizeof(ev));
  }
  if (n > 0) {
    if (pfe->ssl)
      (void)SSL_write(pfe->ssl, ev, (int)n);
    else
      (void)send(pfe->fd, ev, n, MSG_DONTWAIT | MSG_NOSIGNAL);
  }
  log_warn("[ANSWER_STARTED] fd=%d: a %.12s answer would have followed bytes "
           "of the answer in progress; %s", pfe->fd, (const char *)buf,
           n > 0 ? "ended the stream with an error event and closed" : "closed");
  (void)proxy_shutdown_local(pfe);
}

/* ---- responses the gateway writes itself -----------------------------------
 *
 * A request answered by the gateway instead of a backend is recorded like
 * any response the client receives (status and class, no TTFB sample:
 * proxy_note_local_answer), and once as a request, by what the answer means:
 *
 *   - a refusal, decided before any backend was chosen: a deny record at its
 *     stage (llb_ai_record_deny), outcome "denied";
 *   - an outage, no backend able to take it: a completion with the status
 *     written (llb_ai_record_request), outcome "completed", so the error
 *     ratio sees it, as it sees a backend's own 5xx.
 *
 * The request record is for AI-gateway connections only, the population
 * whose completions are recorded; the class counter is every HTTP/1.1
 * response, as it is for backend replies. check_local_answers.sh holds every
 * local send to one of these, or to its allowlist with the reason. */

/* The model the refused request itself named. proxy_effective_model falls
 * back to the previous response's snapshot on a kept connection, which a
 * request refused before naming one would wrongly take. */
static const char *
proxy_refused_model(const proxy_fd_ent_t *pfe)
{
  if (pfe->effective_model[0] != '\0')
    return pfe->effective_model;
  if (pfe->x_model_header[0] != '\0')
    return pfe->x_model_header;
  return pfe->prefix_key.model;
}

/* The correlation of a refusal written for the connection's request - the
 * request in hand. None before its header block was whole (a header not
 * read yet could still void a value already captured) and none on a read
 * that held a second request. With a live key the refusal is keyed by the
 * request in hand: its live capture. Without one, under an earlier answer
 * still owed, the refusal is keyed by that earlier request's snapshot: none.
 * Otherwise as proxy_request_corr. */
ai_corr_t *
proxy_refusal_corr(const proxy_fd_ent_t *pfe)
{
  if (!pfe->http_corr_whole || pfe->http_pipelined)
    return NULL;
  if (pfe->vllm_request_id[0] != '\0')
    return (ai_corr_t *)&pfe->http_corr.rec;
  if (pfe->rid_prev_owed)
    return NULL;
  return proxy_request_corr(pfe);
}

void
proxy_record_local_deny(proxy_fd_ent_t *pfe, int stage, int status,
                        const char *code)
{
  char svc_ident[64];

  if (!pfe || pfe->odir != 0 || !pfe->ai_gw_mode)
    return;
  proxy_pfe_svc_ident(pfe, svc_ident, sizeof(svc_ident));
  if (pfe->refused_unbegun) {
    /* Only the connection is known. The request before this one is still
     * settled by the fields, so they are left as they are. */
    ai_gw_record_local_deny(stage, "", notify_worker_id(), svc_ident, "", "",
                            "", "", status, code, pfe->l7_peer_ip, "", 0, 0,
                            "", 0, 0, "", NULL);
    return;
  }
  ai_gw_record_local_deny(stage, proxy_request_id(pfe), notify_worker_id(),
                          svc_ident, proxy_refused_model(pfe),
                          pfe->tenant_id, pfe->auth_key_id,
                          pfe->auth_user_id, status, code,
                          pfe->l7_peer_ip, proxy_origin_ip(pfe),
                          (int)proxy_origin_trusted_hops(pfe),
                          (int)pfe->auth_src, pfe->auth_net_identity,
                          (int)pfe->adm_priority,
                          AI_GW_CLASS_INFO(pfe->adm_class_set, pfe->adm_class,
                                           pfe->adm_objective_denied,
                                           pfe->adm_hint_not_applied),
                          pfe->adm_objective, proxy_refusal_corr(pfe));
}

/* The response record of a refusal: status and class, as every local
 * answer, and the request marked as recorded. Its request record is the deny
 * record (the caller's, or the gate's at its verdict); the status the note
 * sets would otherwise leave a completion owed (proxy_owes_completion), and
 * the next request on the connection or its teardown would count the refusal
 * a second time, as completed. Marked only when this note took the latch: a
 * response already recorded for the request keeps its own completion. */
int
proxy_note_local_refusal(proxy_fd_ent_t *pfe, uint16_t status)
{
  int noted = proxy_note_local_answer(pfe, status);

  if (noted)
    pfe->metric_ai_recorded = 1;
  return noted;
}

/* The records of an answer that completes the request with the status
 * written (an outage, a backend failure, a configured redirect). The
 * completion keeps the normal guard: a later teardown must not emit it a
 * second time, and an already-started response must not be overwritten. */
void
proxy_record_local_completion(proxy_fd_ent_t *pfe, uint16_t status)
{
  int owed = pfe->odir == 0 && pfe->ai_gw_mode &&
             !pfe->metric_ai_recorded && pfe->metric_response_status == 0;

  proxy_note_local_answer(pfe, status);
  if (owed) {
    pfe->metric_response_status = status;
    proxy_ai_record_completion(pfe);
  }
}

/* proxy_record_local_completion for an answer to a request that was already
 * forwarded: the same records, the completion keyed by `rid`, the ID that
 * request was forwarded under (NULL: the connection's key), and carrying
 * `corr`, that request's correlation (NULL: none). */
static void
proxy_record_forwarded_completion(proxy_fd_ent_t *pfe, uint16_t status,
                                  const char *rid, const ai_corr_t *corr)
{
  int owed = pfe->odir == 0 && pfe->ai_gw_mode &&
             !pfe->metric_ai_recorded && pfe->metric_response_status == 0;

  proxy_note_local_answer(pfe, status);
  if (owed) {
    pfe->metric_response_status = status;
    proxy_ai_record_completion_(pfe, 0, SP_END_NONE, rid, corr);
  }
}

/* The callers of sp_send_local_refusal and sp_send_local_outage build their
 * answers in buffers of at most 512 bytes; this is the room one is given
 * with its mark. */
#define SP_LOCAL_REFUSAL_MAX 1024

/* A refusal decided before any backend was chosen (route, framing, P/D
 * capacity), written on the client socket. `status` is the one the
 * response carries. The answer the caller built goes out with the refusal
 * mark after its status line (sockproxy_refusal_mark.h): the wire name of
 * `stage` when it has one, and the request's own ID when it has one. An
 * answer with neither, one that is not a response, and one longer than
 * SP_LOCAL_REFUSAL_MAX go out as built. Returns proxy_send_local_response's
 * result. */
int
sp_send_local_refusal(proxy_fd_ent_t *pfe, int stage, uint16_t status,
                      const char *code, const void *buf, size_t len)
{
  char marked[SP_LOCAL_REFUSAL_MAX + SP_REFUSAL_MARK_MAX];
  const char *stage_name = sp_refusal_stage_name(stage);
  size_t ml;

  proxy_note_local_refusal(pfe, status);
  proxy_record_local_deny(pfe, stage, status, code);
  ml = sp_refusal_mark_splice(marked, sizeof(marked), buf, len, stage_name,
                              SP_REFUSAL_LIVE_RID(pfe));
  if (ml > 0)
    return proxy_send_local_response(pfe, marked, ml);
  return proxy_send_local_response(pfe, buf, len);
}

/* An outage answer: no backend could take the request. It names no stage;
 * like every answer the gateway writes it carries the request's own ID
 * when the request has one (sockproxy_refusal_mark.h), after the status
 * line of the answer the caller built. */
int
sp_send_local_outage(proxy_fd_ent_t *pfe, uint16_t status, const void *buf,
                     size_t len)
{
  char marked[SP_LOCAL_REFUSAL_MAX + SP_REFUSAL_MARK_MAX];
  size_t ml;

  proxy_record_local_completion(pfe, status);
  ml = sp_refusal_mark_splice(marked, sizeof(marked), buf, len, NULL,
                              SP_REFUSAL_LIVE_RID(pfe));
  if (ml > 0)
    return proxy_send_local_response(pfe, marked, ml);
  return proxy_send_local_response(pfe, buf, len);
}

/* The text of the answer to a request no backend took: a 502 that carries
 * its length, so the client knows it is whole without waiting for the close
 * that follows, and `rid` as X-Request-Id when it can be echoed (an outage:
 * no stage; sockproxy_refusal_mark.h). Returns its length, -1 when it does
 * not fit. */
static int
proxy_backend_unreachable_text(char *resp, size_t cap, const char *detail,
                               const char *rid)
{
  char body[192];
  char mark[SP_REFUSAL_MARK_MAX + 1];
  int blen, n;

  blen = snprintf(body, sizeof(body),
                  "{\"error\":\"backend_unreachable\",\"detail\":\"%s\"}\r\n",
                  detail ? detail : "");
  if (blen < 0 || blen >= (int)sizeof(body)) {
    return -1;
  }
  (void)sp_refusal_mark_h1(mark, sizeof(mark), NULL, rid);   /* always fits `mark` */
  n = snprintf(resp, cap,
               "HTTP/1.1 502 Bad Gateway\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: %d\r\n"
               "%s"
               "Connection: close\r\n"
               "\r\n"
               "%s", blen, mark, body);
  if (n < 0 || (size_t)n >= cap) {
    return -1;
  }
  return n;
}

/* The answer to a request no backend took, written while the request is
 * still being placed: it names the request by the connection's live ID. */
int
proxy_send_backend_unreachable(proxy_fd_ent_t *pfe, const char *detail)
{
  char resp[384 + SP_REFUSAL_MARK_MAX];
  int n = proxy_backend_unreachable_text(resp, sizeof(resp), detail,
                                         SP_REFUSAL_LIVE_RID(pfe));

  if (n < 0) {
    return -1;
  }
  /* This response bypasses the backend parser, which normally captures the
   * status that completion/teardown audit relies on. Record the terminal
   * failure even if the client cannot receive the whole local response. */
  proxy_record_local_completion(pfe, 502);
  return proxy_send_local_response(pfe, resp, (size_t)n);
}

/* ---- whose ID the answer to a backend leg that went away carries ----
 *
 * rid_fwd says what the snapshot (resp_request_id) is worth to that answer.
 * The rule: the answer carries the ID of the request it answers, and when
 * the gateway cannot be sure which request that is, no ID at all. Never
 * another request's. Every doubt below is resolved towards no ID: "an
 * answer is owed" is read from the response counters, which also stay
 * behind for good after a response the framer did not count, and such a
 * connection cannot be told from a pipelining one. */
#define RID_FWD_TAKEN     0x01  /* the request that began last has been handed
                                 * to a backend: the snapshot is its ID */
#define RID_FWD_UNSURE    0x02  /* a request was handed over while an earlier
                                 * answer was owed (a pipelining client), or
                                 * began under an owed answer after a request
                                 * that was never handed over: an answer
                                 * written now may be more than one request's.
                                 * Set again by every hand-over under an owed
                                 * answer; gone when a request begins with
                                 * nothing owed */
#define RID_FWD_PREV_SEEN 0x04  /* an earlier answer was owed by the counters
                                 * when the request that began last began, yet
                                 * a response status had been seen since the
                                 * request before it was complete: the
                                 * counters do not say whose answer is owed */

/* The request's ID is taken across as the request is handed to a backend:
 * before its first byte is written to a leg (a leg that fails during that
 * write, or right after it, is answered for this request), and again at the
 * keep-alive reset, which clears the live field. With an earlier answer
 * still owed the client is pipelining: the next answer written may belong to
 * either request, and the snapshot is marked as not to be echoed until a
 * request begins with nothing owed. */
static void
proxy_request_id_forward_snapshot(proxy_fd_ent_t *pfe)
{
  proxy_request_id_snapshot(pfe);
  pfe->rid_fwd = (uint8_t)(RID_FWD_TAKEN |
                           (pfe->rid_prev_owed ? RID_FWD_UNSURE : 0));
}

/* A request begins (handle_on_message_begin, after the completion and the
 * release of the request before it, the snapshot's last readers, and before
 * its response status is cleared). With no answer to an earlier request owed
 * when it began (creq_on_message_begin) the snapshot is forgotten: a request
 * refused before it has an ID of its own must not be recorded under the
 * earlier one's. A pipelining client's next request begins under an answer
 * still owed; that request keeps its key. */
static void
proxy_request_id_request_begin(proxy_fd_ent_t *pfe)
{
  uint8_t handed;

  if (!pfe->rid_prev_owed) {
    proxy_request_id_response_done(pfe);
    pfe->rid_fwd = 0;
    return;
  }
  /* Under an owed answer. The request before this one was not handed to a
   * backend (answered here on the kept connection, or its begin ran in this
   * same read): the snapshot is an older request's and the owed answer may
   * be that one's or not. A status seen since the request before was
   * complete: an answer began, so the counters are behind or the client
   * sent early. Either way the snapshot is not echoed. */
  handed = pfe->rid_fwd & RID_FWD_TAKEN;
  pfe->rid_fwd &= (uint8_t)~(RID_FWD_TAKEN | RID_FWD_PREV_SEEN);
  if (!handed)
    pfe->rid_fwd |= RID_FWD_UNSURE;
  if (pfe->metric_response_status != 0)
    pfe->rid_fwd |= RID_FWD_PREV_SEEN;
}

/* The ID the answer to a backend leg that went away carries; "" for none.
 *
 * - The request that began last was handed to a backend: its snapshot,
 *   unless it was taken under an earlier answer still owed.
 * - It was not handed over yet, and nothing earlier was owed when it began
 *   (a kept leg that closes while the request is still being read): the
 *   answer is this request's, and its ID is the live field.
 * - It was not handed over yet, and an earlier answer was owed when it began
 *   (the client sent the start of its next request under a request the
 *   backend then dropped): the answer is the earlier request's, by its
 *   snapshot, never by the live field, which is the next request's. Not when
 *   the snapshot is marked, not when a response status was seen in between,
 *   and not on a connection whose answers go by the kernel, where no status
 *   is ever seen: then the answer may be this request's. */
static const char *
proxy_answer_forwarded_request_id(const proxy_fd_ent_t *pfe)
{
  if (pfe->rid_fwd & RID_FWD_TAKEN)
    return (pfe->rid_fwd & RID_FWD_UNSURE) ? "" : proxy_forwarded_request_id(pfe);
  if (!pfe->rid_prev_owed)
    return pfe->vllm_request_id;
  if ((pfe->rid_fwd & (RID_FWD_UNSURE | RID_FWD_PREV_SEEN)) || pfe->resp_kernel)
    return "";
  return proxy_forwarded_request_id(pfe);
}

/* The correlation the completion of that answer carries, chosen branch for
 * branch as the ID above: the capture taken when the answered request was
 * handed over (resp_corr) where the ID is its snapshot, the live capture
 * where the ID is the live field, and none (NULL) where the answer carries
 * no ID - never another request's. */
static const ai_corr_t *
proxy_answer_forwarded_corr(const proxy_fd_ent_t *pfe)
{
  if (pfe->rid_fwd & RID_FWD_TAKEN)
    return (pfe->rid_fwd & RID_FWD_UNSURE) ? NULL : &pfe->resp_corr;
  if (!pfe->rid_prev_owed)
    return (pfe->http_pipelined || !pfe->http_corr_whole) ? NULL : &pfe->http_corr.rec;
  if ((pfe->rid_fwd & (RID_FWD_UNSURE | RID_FWD_PREV_SEEN)) || pfe->resp_kernel ||
      !pfe->resp_corr_set)
    return NULL;
  return &pfe->resp_corr;
}

/* The same answer for a request that was handed to a backend leg which
 * went away before it answered, or whose kept leg went away while it was
 * being read. The live field does not name a forwarded request: it is
 * cleared once the request is forwarded, and a client that has already sent
 * the head of its next request has put that request's ID there. The answer
 * and its completion name the request they belong to
 * (proxy_answer_forwarded_request_id); when that cannot be told, or the
 * request has no ID, the answer carries none and the completion keeps the
 * connection's key. */
static int
proxy_send_backend_unreachable_forwarded(proxy_fd_ent_t *pfe, const char *detail)
{
  char resp[384 + SP_REFUSAL_MARK_MAX];
  const char *rid = proxy_answer_forwarded_request_id(pfe);
  int n = proxy_backend_unreachable_text(resp, sizeof(resp), detail, rid);

  if (n < 0) {
    return -1;
  }
  proxy_record_forwarded_completion(pfe, 502, rid[0] != '\0' ? rid : NULL,
                                    proxy_answer_forwarded_corr(pfe));
  return proxy_send_local_response(pfe, resp, (size_t)n);
}

static int
proxy_send_local_100_continue(proxy_fd_ent_t *pfe)
{
  static const char response[] = "HTTP/1.1 100 Continue\r\n\r\n";

  if (!sp_http_should_send_100_continue(pfe->rcvbuf, pfe->rcv_off,
                                        pfe->json_stream_continue_sent))
    return 0;

  if (proxy_send_local_response(pfe, response, sizeof(response) - 1) != 0) {
    log_error("[JSON_STREAM_CONTINUE] fd=%d failed to send complete bounded "
              "100 Continue", pfe->fd);
    return -1;
  }
  pfe->json_stream_continue_sent = 1;
  log_debug("[JSON_STREAM_CONTINUE] fd=%d sent local 100 Continue", pfe->fd);
  return 0;
}

/* The header-block edits (strip a header, strip a family, splice a line)
 * live in sockproxy_h1_hdr.h, where the unit test reaches them; a rule's
 * X-Forwarded-* rewrite in sockproxy_fwd_for.h. */
#include "sockproxy_h1_hdr.h"
#include "sockproxy_fwd_for.h"

/**
 * Add X-Forwarded-Proto and X-Forwarded-Host to an HTTPS request before it is
 * forwarded, so a backend behind the TLS listener knows the scheme and the
 * host the client used.
 *
 * buf begins at a request's first byte and holds its head whole: the parse
 * phase's buffer, or a relayed read the request framer marked as a header
 * block (creq_blk.hdr_block). That head, the first in buf, gets the two
 * lines before the blank line that ends it. They are added to whatever the
 * client sent under the same names, never in place of it; a rule with
 * forwarded_for writes the three names itself instead (sockproxy_fwd_for.h)
 * and this is not called for it.
 *
 * X-Forwarded-Host repeats the head's own Host line when it has exactly one,
 * of at most 255 bytes. The body is not looked at: the lines go in before
 * the blank line, so a chunked body, and one that arrived in the same read,
 * move back whole. An upgrade request (a WebSocket handshake and the like) is
 * an ordinary request here. Every search stays inside buflen: the buffer is
 * not NUL-terminated at its data, and past it may lie an earlier request.
 *
 * Without room in the buffer for the lines the request leaves as it came.
 *
 * @param buf     Buffer holding the request (modified in place)
 * @param buflen  Bytes of it in use
 * @param bufsize The buffer's size (SP_SOCK_MSG_LEN)
 * @param is_ssl  1 if the client connection is HTTPS
 * @return The new length (buflen when nothing was added)
 */
static size_t
inject_forwarded_headers(uint8_t *buf, size_t buflen, size_t bufsize, int is_ssl)
{
  char host[SP_FWD_FOR_HOST_MAX + 1];
  size_t off = 0, mlen, need;
  uint8_t *hend;
  int has_host;

  if (!is_ssl)
    return buflen;   /* HTTP to HTTP: nothing to tell */
  while (off < buflen && (buf[off] == '\r' || buf[off] == '\n'))
    off++;           /* the CRLF a client may send between two requests */
  if (off == buflen)
    return buflen;
  hend = memmem(buf + off, buflen - off, "\r\n\r\n", 4);
  if (!hend) {
    log_trace("inject_forwarded_headers: No header end marker found");
    return buflen;
  }
  has_host = sp_fwd_for_host(buf + off, (size_t)(hend - (buf + off)) + 2,
                             host, sizeof(host));
  need = sp_fwd_for_line_len(SP_FWD_FOR_XFP, "https");
  if (has_host)
    need += sp_fwd_for_line_len(SP_FWD_FOR_XFH, host);
  mlen = buflen - off;
  if (off >= bufsize || mlen + need >= bufsize - off) {
    log_debug("inject_forwarded_headers: no room for %zu bytes (%zu of %zu in use), "
              "the request leaves as it came", need, buflen, bufsize);
    return buflen;
  }
  (void)l7h1_splice_header(buf + off, &mlen, bufsize - off, SP_FWD_FOR_XFP, "https");
  if (has_host)
    (void)l7h1_splice_header(buf + off, &mlen, bufsize - off, SP_FWD_FOR_XFH, host);
  return off + mlen;
}

/**
 * Generate a vLLM-compatible request ID (UUID v4) for AI Gateway requests.
 * For non-P/D mode: produces 32-char hex UUID.
 * For P/D mode: produces ___prefill_addr_<ep>___decode_addr_<ep>_<uuid32>.
 *
 * Uses xorshift64* PRNG from lxb_ring (non-crypto, uniqueness only).
 *
 * @param pfe        Per-connection state (stores generated ID)
 * @param prefill_ep Prefill endpoint address (NULL for non-P/D mode)
 * @param decode_ep  Decode endpoint address (NULL for non-P/D mode)
 */
static void
generate_vllm_request_id(proxy_fd_ent_t *pfe,
                         const char *prefill_ep,
                         const char *decode_ep)
{
  /* The generator is the admission layer's own: the trace ring's returns
   * zero in a build without tracing, which handed every request the same
   * ID. Non-crypto; uniqueness is all a correlation key needs. */
  char uuid_buf[AI_GW_REQUEST_ID_HEX + 1];
  ai_gw_mint_request_id(uuid_buf, sizeof(uuid_buf));

  if (prefill_ep && decode_ep) {
    snprintf(pfe->vllm_request_id, sizeof(pfe->vllm_request_id),
             "___prefill_addr_%s___decode_addr_%s_%s",
             prefill_ep, decode_ep, uuid_buf);
  } else {
    strncpy(pfe->vllm_request_id, uuid_buf, sizeof(pfe->vllm_request_id) - 1);
    pfe->vllm_request_id[sizeof(pfe->vllm_request_id) - 1] = '\0';
  }

  /* Auto-generated ID: clear has_vllm_request_id so inject gate fires */
  pfe->has_vllm_request_id = 0;
  pfe->request_id_injected = 0;
}

/**
 * Inject X-Request-Id header into HTTP request before forwarding.
 * Uses strip-then-inject pattern to prevent duplicate headers.
 *
 * @param msg      Buffer containing HTTP request (modified in-place)
 * @param len      Current length of data in buffer (updated on success)
 * @param bufsize  Maximum buffer capacity
 * @param req_id   Request ID string to inject
 * @return 0 on success, -1 on error (buffer too small, no headers found, etc.)
 */
static int
inject_request_id_header(void *msg, size_t *len, size_t bufsize,
                         const char *req_id)
{
  char inject_buf[512];
  size_t inject_len;
  uint8_t *headers_end;
  uint8_t *insert_point;
  size_t tail_len;
  uint8_t *existing;

  if (!req_id || req_id[0] == '\0')
    return -1;

  /* Build injection string */
  inject_len = (size_t)snprintf(inject_buf, sizeof(inject_buf),
                                "X-Request-Id: %s\r\n", req_id);
  if (inject_len >= sizeof(inject_buf))
    return -1;

  /* Find header-body separator */
  headers_end = memmem(msg, *len, "\r\n\r\n", 4);
  if (!headers_end)
    return -1;

  /* Strip existing X-Request-Id if present (prevent duplicates) */
  existing = memmem(msg, (size_t)(headers_end - (uint8_t *)msg + 4),
                    "X-Request-Id:", 13);
  if (!existing) {
    /* Try lowercase variation */
    existing = memmem(msg, (size_t)(headers_end - (uint8_t *)msg + 4),
                      "x-request-id:", 13);
  }
  if (existing) {
    /* Find end of this header line */
    uint8_t *line_end = memmem(existing,
                               *len - (size_t)(existing - (uint8_t *)msg),
                               "\r\n", 2);
    if (line_end) {
      line_end += 2; /* Skip \r\n */
      size_t remove_len = (size_t)(line_end - existing);
      memmove(existing, line_end,
              *len - (size_t)(line_end - (uint8_t *)msg));
      *len -= remove_len;
      /* Re-find headers_end after removal */
      headers_end = memmem(msg, *len, "\r\n\r\n", 4);
      if (!headers_end)
        return -1;
    }
  }

  /* Check buffer capacity */
  if (*len + inject_len >= bufsize)
    return -1;

  /* Insert point: after last header \r\n, before final \r\n */
  insert_point = headers_end + 2;
  tail_len = *len - (size_t)(insert_point - (uint8_t *)msg);

  /* Shift body data to make room */
  memmove(insert_point + inject_len, insert_point, tail_len);

  /* Insert header */
  memcpy(insert_point, inject_buf, inject_len);

  *len += inject_len;
  return 0;
}

/* ===========================================================================
 * (CONTEXT) — NEW L7-gated H1 request-header
 * injection. SEPARATE from inject_forwarded_headers() above, which is left
 * BYTE-FOR-BYTE UNTOUCHED (it runs ungated on the shared/AI path). This
 * NEW path runs ONLY when node->has_l7_policy and mirrors the legacy
 * \r\n\r\n splice SHAPE while sharing the op-selection + validation with the H2
 * path via the single l7_apply_req_filters() in sockproxy_l7policy.c (Pitfall 1).
 *
 * SET    = strip any existing header of that name + append the new value.
 * ADD    = append the header value (duplicates allowed — HTTP list semantics).
 * REMOVE = strip every header of that name.
 * The X-Forwarded-* trio is emitted by the applier as SET (always overwrite).
 * =========================================================================== */

/* The three header-block edits (strip a header, strip a family, splice a
 * line) are included above, ahead of inject_forwarded_headers. */
#include "sockproxy_llmd_fwd.h"
#include "sockproxy_native_prio.h"
#include "sockproxy_native_prio_note.h"

int
sp_h1_req_header_set(uint8_t *buf, size_t *len, size_t bufsize,
                     const char *name, const char *value)
{
  if (!l7h1_strip_header(buf, len, name))
    return -1;
  return l7h1_splice_header(buf, len, bufsize, name, value);
}

int
sp_h1_req_header_remove(uint8_t *buf, size_t *len, const char *name)
{
  return l7h1_strip_header(buf, len, name) ? 0 : -1;
}

/* Emit-callback context for the H1 path: the mutable request buffer. */
typedef struct {
  uint8_t *msg;
  size_t  *len;
  size_t   bufsize;
} l7h1_emit_ctx_t;

/* l7_hdr_emit_fn for H1: translate one SET/ADD/REMOVE op into buffer splices. */
static void
l7h1_emit(void *vctx, int op, const char *name, const char *value)
{
  l7h1_emit_ctx_t *c = (l7h1_emit_ctx_t *)vctx;
  switch (op) {
  case L7HDR_SET:
    /* Overwrite: strip any existing, then splice the new value. */
    if (!l7h1_strip_header(c->msg, c->len, name))
      return;
    (void)l7h1_splice_header(c->msg, c->len, c->bufsize, name, value);
    break;
  case L7HDR_ADD:
    (void)l7h1_splice_header(c->msg, c->len, c->bufsize, name, value);
    break;
  case L7HDR_REMOVE:
    (void)l7h1_strip_header(c->msg, c->len, name);
    break;
  default:
    break;
  }
}

/*
 * l7_inject_req_headers_h1 — apply the request-header op set to an H1
 * request buffer in place. Caller MUST have already gated on node->has_l7_policy.
 * Returns the new buffer length, or the unchanged length on a non-HTTP/chunked
 * buffer (the splice would corrupt binary/chunked bodies — mirrors the legacy
 * guards). `fd` is the client socket (for the real TCP peer IP).
 */
static size_t
l7_inject_req_headers_h1(proxy_fd_ent_t *pfe, proxy_map_ent_t *node,
                         uint8_t *buf, size_t buflen, size_t bufsize, int fd)
{
  /* Only mutate well-formed HTTP request text with a complete header block. */
  if (buflen < 4 || (memcmp(buf, "GET ", 4) != 0 &&
                     memcmp(buf, "POST", 4) != 0 &&
                     memcmp(buf, "PUT ", 4) != 0 &&
                     memcmp(buf, "DELE", 4) != 0 &&
                     memcmp(buf, "HEAD", 4) != 0 &&
                     memcmp(buf, "PATC", 4) != 0))
    return buflen;
  if (!memmem(buf, buflen, "\r\n\r\n", 4))
    return buflen;
  /* Chunked request bodies: the policy's edits keep their own guard and skip
   * them (a rule's forwarded_for and the HTTPS listener's X-Forwarded-Proto
   * no longer do: the body only moves back, whole). */
  {
    size_t scan = (buflen < 2048) ? buflen : 2048;
    if (memmem(buf, scan, "Transfer-Encoding: chunked", 26) ||
        memmem(buf, scan, "transfer-encoding: chunked", 26))
      return buflen;
  }

  /* Real TCP peer IP: the client socket peer, NOT any client-supplied XFF. */
  char xff_ip[INET6_ADDRSTRLEN] = {0};
  struct sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  if (getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
      peer.sin_family == AF_INET) {
    inet_ntop(AF_INET, &peer.sin_addr, xff_ip, sizeof(xff_ip));
  }

  uint16_t listener_port = ntohs(node->key.xport);
  const char *xfproto = (pfe->ssl != NULL || pfe->ktls_enabled) ? "https" : "http";

  size_t cur = buflen;
  l7h1_emit_ctx_t ctx = { buf, &cur, bufsize };
  /* This protocol forwards one request before it parses the next, so the
   * request's chain and the address it is attributed to sit on the
   * connection; the reset at the keep-alive boundary is what keeps them one
   * request's. */
  l7_origin_scope_t origin = { &pfe->l7_inbound_hops,
                               pfe->l7_origin_ip, sizeof(pfe->l7_origin_ip),
                               &pfe->l7_trusted_hops };
  l7_apply_req_filters(pfe, node, &origin,
                       xff_ip[0] ? xff_ip : NULL, listener_port, xfproto,
                       l7h1_emit, &ctx);
  return cur;
}

/* Whether a network-identity binding that forwards identity names this
 * service. One atomic load while no such binding exists. */
static int
proxy_svc_forwards_netid(proxy_map_ent_t *node)
{
  char svc_ident[64];

  if (!node || !ai_gw_netid_fwd_any())
    return 0;
  ai_gw_svc_ident(node->key.xip, node->key.xport, svc_ident, sizeof(svc_ident));
  return (ai_gw_netid_bound(svc_ident) & AI_GW_NETID_FWD) != 0;
}

/* Whether the pool a request rides writes X-Forwarded-For, -Proto and -Host
 * itself (the rule's forwarded_for, kept in place across a refresh). */
static inline int
sp_pool_forwards_for(const void *epv)
{
  return epv && ((const proxy_epval_t *)epv)->forwarded_for;
}

/* The rule's X-Forwarded-For, -Proto and -Host on the request bytes in
 * buf[0, *len), which begin at a request's first byte with every head in
 * them whole (sockproxy_fwd_for.h). X-Forwarded-For is the client socket's
 * peer, X-Forwarded-Proto the scheme of the client connection. 0: rewritten
 * (a head without room leaves with the names removed only); -1: a head could
 * not be found, and the bytes must not be relayed. */
static int
sp_fwd_for_apply(proxy_fd_ent_t *pfe, uint8_t *buf, size_t *len)
{
  char peer[INET6_ADDRSTRLEN] = "";
  struct sockaddr_in sa;
  socklen_t sl = sizeof(sa);
  sp_fwd_for_vals_t v;
  int r;

  if (getpeername(pfe->fd, (struct sockaddr *)&sa, &sl) == 0 && sa.sin_family == AF_INET)
    inet_ntop(AF_INET, &sa.sin_addr, peer, sizeof(peer));
  v.peer = peer[0] ? peer : NULL;
  v.proto = (pfe->ssl != NULL || pfe->ktls_enabled) ? "https" : "http";
  r = sp_fwd_for_rewrite(buf, len, SP_SOCK_MSG_LEN, &v);
  if (r > 0)
    log_debug("[FWD_FOR] fd=%d %d request head(s) leave without X-Forwarded-*: "
              "no room in the buffer, the client's lines were removed", pfe->fd, r);
  return r < 0 ? -1 : 0;
}

/*
 * sp_resp_strip_api_key — remove a backend's X-Api-Key from the head of its
 * response. Returns the (possibly shrunk) length.
 *
 * X-Api-Key is the gateway's credential header on a service that declares
 * api_key_auth (any declared value): the caller's is consumed or removed on
 * the way in, and a backend's is not let out, so a key a backend echoes or
 * mints never reaches a client under the gateway's own header name. A
 * service that made no declaration owns the header and it passes.
 *
 * Only a read the response framer marked: one that began at a response's
 * first byte and holds its whole header block. A head split across reads
 * is left as it is, and so is every body byte. X-Auth-* response headers
 * are not touched on any service.
 *
 * A backend may send interim heads and the final head in one read
 * ("100 Continue", then the answer): the head after an interim one is
 * another head of the same response and is cleaned the same way, as long as
 * it is whole in this read. The walk goes on from interim heads only, as
 * sp_resp_strip_refusal_mark's does: what follows a final head is a body,
 * and what follows a 101 is another protocol; neither is looked at.
 */
static size_t
sp_resp_strip_api_key(proxy_fd_ent_t *client, uint8_t *buf, size_t buflen)
{
  proxy_map_ent_t *node;
  size_t len = buflen, off = 0;

  if (!client || !buf || !client->cresp_blk.hdr_block)
    return buflen;
  client->cresp_blk.hdr_block = 0;       /* once per read */
  node = (proxy_map_ent_t *)client->head;
  proxy_epval_t *pool0 = client->epv ? (proxy_epval_t *)client->epv : sp_pool_first(node);
  if (!pool0 || !ai_security_should_strip_api_key(pool0->apikey_auth))
    return buflen;
  for (;;) {
    size_t cur = len - off;
    const uint8_t *h = buf + off;
    uint8_t *end = l7h1_strip_header(buf + off, &cur, "X-Api-Key");

    if (!end)
      return len;                /* no whole head here: as it came */
    len = off + cur;
    /* "HTTP/1.x 1dd", and not 101: an interim head, another head follows. */
    if (cur < 12 || memcmp(h, "HTTP/1.", 7) != 0 || h[8] != ' ' || h[9] != '1' ||
        h[10] < '0' || h[10] > '9' || h[11] < '0' || h[11] > '9' ||
        (h[10] == '0' && h[11] == '1'))
      return len;
    off = (size_t)(end + 4 - buf);
    if (len - off < 12 || memcmp(buf + off, "HTTP/1.", 7) != 0)
      return len;                /* nothing more, or not a response head */
  }
}

/*
 * sp_resp_strip_refusal_mark — remove a backend's X-Loxilb-Refusal-* headers
 * from the head of its response. Returns the (possibly shrunk) length.
 *
 * X-Loxilb-Refusal-Stage says the gateway refused the request before any
 * backend saw it (sockproxy_refusal_mark.h). A relayed response is by
 * definition not that, so the family never leaves a backend under the
 * gateway's name: on every service, whatever its admission settings, with
 * or without a permit, interim and final heads alike.
 *
 * Same read as sp_resp_strip_api_key, and called before it (that one clears
 * the mark): only a read the response framer marked, one that began at a
 * response's first byte and holds its whole header block. A head split
 * across reads is left as it is, and so is every body byte.
 *
 * A backend may send interim heads and the final head in one read
 * ("100 Continue", then the answer): the head after an interim one is
 * another head of the same response and is cleaned the same way, as long as
 * it is whole in this read. The walk goes on from interim heads only. What
 * follows a final head is a body, and what follows a 101 is another
 * protocol: neither is looked at.
 */
static size_t
sp_resp_strip_refusal_mark(proxy_fd_ent_t *client, uint8_t *buf, size_t buflen)
{
  size_t len = buflen, off = 0;

  if (!client || !buf || !client->cresp_blk.hdr_block)
    return buflen;
  for (;;) {
    size_t cur = len - off;
    const uint8_t *h = buf + off;
    uint8_t *end = l7h1_strip_header_prefix(buf + off, &cur, SP_REFUSAL_HDR_PREFIX);

    if (!end)
      return len;                /* no whole head here: as it came */
    len = off + cur;
    /* "HTTP/1.x 1dd", and not 101: an interim head, another head follows. */
    if (cur < 12 || memcmp(h, "HTTP/1.", 7) != 0 || h[8] != ' ' || h[9] != '1' ||
        h[10] < '0' || h[10] > '9' || h[11] < '0' || h[11] > '9' ||
        (h[10] == '0' && h[11] == '1'))
      return len;
    off = (size_t)(end + 4 - buf);
    if (len - off < 12 || memcmp(buf + off, "HTTP/1.", 7) != 0)
      return len;                /* nothing more, or not a response head */
  }
}

/* X-Api-Key removed from the head of every request after the first in
 * buf[0, *len), which begins at a request's first byte. The first head is
 * ai_strip_upstream_api_key's. It is the rule's declaration that removes the
 * header, so no request's verdict is needed. Only the bytes from a request's
 * start to its blank line are looked at, never a body; a last head that is
 * not whole stays as it is. The heads are taken from the last: a removal
 * moves only the bytes after it. -1: the requests cannot all be found
 * (sp_fwd_for_starts), and the bytes must not be relayed. */
static int
sp_strip_key_later_heads(proxy_fd_ent_t *pfe, uint8_t *buf, size_t *len)
{
  const proxy_epval_t *pool = pfe->epv ? (proxy_epval_t *)pfe->epv : sp_pool_first(pfe->head);
  size_t starts[SP_FWD_FOR_MAX_REQS];
  int n;

  if (!pool || !ai_security_should_strip_api_key(pool->apikey_auth))
    return 0;
  n = sp_fwd_for_starts(buf, *len, starts, SP_FWD_FOR_MAX_REQS);
  if (n < 0) {
    log_debug("[KEY_STRIP] fd=%d the request heads cannot all be found: "
              "nothing relayed, closing", pfe->fd);
    return -1;
  }
  while (--n > 0) {
    size_t off = starts[n], mlen;

    while (off < *len && (buf[off] == '\r' || buf[off] == '\n'))
      off++;     /* empty lines ahead of a request */
    mlen = *len - off;
    (void)l7h1_strip_header(buf + off, &mlen, "X-Api-Key");
    *len = off + mlen;
  }
  return 0;
}

/*
 * ai_strip_upstream_api_key — remove the caller's X-Api-Key from a request on
 * its way to the backend. Returns the (possibly shrunk) buffer length.
 *
 * Applied only when api_key_auth is explicitly declared. "required" consumes
 * the gateway credential at admission and "disabled" still reserves the
 * gateway credential namespace, so both strip. Wire value 0 is deliberately
 * different: the service made no authentication declaration and a backend-owned
 * X-Api-Key must pass through unchanged, even when SSE or P/D accounting makes
 * ai_gw_mode non-zero.
 *
 * Strip only, never splice. Removing a header shifts the body earlier without
 * altering a byte of it, so a chunked body's framing survives — which is why
 * this is NOT subject to the chunked-request guard the injection paths carry,
 * where the hazard is an insertion needing space and shifting content the
 * other way. Content-Length is not touched because it measures the body, not
 * the header block.
 *
 * Plain L4 rules are out of scope: there is no HTTP parser in that path to
 * strip with, and no AI service runs there.
 *
 * The buffer must begin with a request's header block: the function acts on
 * everything before the first blank line and has no other way to know what
 * that is. Both callers hold that. The dispatch step passes the request the
 * parse phase framed (at_gate 1). The relay path passes a read only when the
 * request framer marked it as a header block (creq_blk.hdr_block, at_gate
 * 0); body bytes, which may carry a blank line of their own, and anything a
 * backend sends never come here.
 *
 * Identity is injected only at_gate: the tenant and user on the connection
 * are the admission gate's answer for the request it just admitted, and a
 * read on the relay path was admitted by nothing.
 */
static size_t
ai_strip_upstream_api_key(proxy_fd_ent_t *pfe, uint8_t *buf, size_t buflen,
                          size_t bufsize, int at_gate)
{
  proxy_map_ent_t *node;
  size_t cur = buflen;
  int strip_key, netid_fwd_svc = 0;

  if (!pfe || !buf || pfe->odir)
    return buflen;
  node = (proxy_map_ent_t *)pfe->head;
  proxy_epval_t *pool0 = pfe->epv ? (proxy_epval_t *)pfe->epv : sp_pool_first(node);
  if (!pool0)
    return buflen;
  /* Header ownership follows api_key_auth only. ai_gw_mode is accounting and
   * streaming state, not an authorization declaration. */
  strip_key = ai_security_should_strip_api_key(pool0->apikey_auth);
  /* A service with a network-identity binding that forwards identity owns
   * the whole X-Auth-* family, whatever its auth type and whether or not
   * this request's source matched a binding: its backend reads those names
   * as the gateway's word. The binding's service list is the declaration;
   * nothing else about the rule is asked. One atomic load while no such
   * binding exists. */
  netid_fwd_svc = proxy_svc_forwards_netid(node);
  if (!strip_key && !netid_fwd_svc)
    return buflen;
  if (buflen < 4 || !memmem(buf, buflen, "\r\n\r\n", 4))
    return buflen;

  if (strip_key && !l7h1_strip_header(buf, &cur, "X-Api-Key"))
    return buflen;   /* terminator lost — leave the buffer as it was */
  if (netid_fwd_svc && !l7h1_strip_header_prefix(buf, &cur, "X-Auth-"))
    return buflen;

  /* Upstream hygiene for JWT-capable services (apikey_auth 3/4).
   *
   * Strip order matters only in that CLIENT-sent X-Auth-* must go before
   * any injection: those names carry gateway-verified identity upstream,
   * so a client-supplied copy is a spoof whether or not this request's
   * profile forwards identity — stripped ALWAYS on JWT-capable rules.
   *
   * Authorization is stripped, on any mode, only when its value decided
   * this request (the gate stamped auth_strip_authz): as the API key of a
   * request with no X-Api-Key value kept, or as a JWT whose profile did not
   * opt into passthrough. The gateway consumed that credential, and
   * replaying it to a backend hands every backend operator a bearer
   * credential they never needed. When X-Api-Key decided (mode 1, or mode 4 with a key present)
   * Authorization rides through untouched.
   *
   * Injection (forward_identity) mirrors the inject_forwarded_headers
   * chunked guard: a strip only shifts body bytes earlier, an insertion
   * needs headroom — skip insertion on chunked requests. */
  if (pfe->auth_jwt_capable) {
    if (!l7h1_strip_header(buf, &cur, "X-Auth-Tenant") ||
        !l7h1_strip_header(buf, &cur, "X-Auth-User"))
      return buflen;
  }
  if (pfe->auth_strip_authz && !l7h1_strip_header(buf, &cur, "Authorization"))
    return buflen;
  /* One injection, whichever arm asked for it: the JWT profile of the
   * deciding token, or the binding that matched this request's source on a
   * service that forwards identity. The values are the gate's. */
  if (at_gate &&
      ((pfe->auth_jwt_capable && pfe->auth_fwd_identity) ||
       (netid_fwd_svc && pfe->auth_netid_fwd)) && pfe->tenant_id[0]) {
    /* Headers-complete saves llhttp's framing state for every media type.
     * Live parser flags can already be reset after a buffered message ends. */
    if (!pfe->json_guard_chunked) {
      (void)l7h1_splice_header(buf, &cur, bufsize, "X-Auth-Tenant",
                               pfe->tenant_id);
      if (pfe->auth_user_id[0])
        (void)l7h1_splice_header(buf, &cur, bufsize, "X-Auth-User",
                                 pfe->auth_user_id);
    }
  }
  return cur;
}

/*
 * sp_llmd_forward_headers — with fc_llmd_headers on, the objective and the
 * fairness identity that leave the gateway for the backend are the ones the
 * gateway resolved. A client's copy of either name (the new and the
 * deprecated one) is removed whatever the request is; the resolved values
 * are written only at the gate, and not on a chunked request (an insertion
 * needs room, as ai_strip_upstream_api_key's identity injection does).
 * The objective is the class the admission gate resolved (standard when it
 * resolved none); the fairness identity is the authenticated tenant, and
 * none is written for a request without one.
 * Only for a request to the permit's own rule: a permit stays bound to the
 * last pool that took one, and a plain rule takes none.
 */
static size_t
sp_llmd_forward_headers(proxy_fd_ent_t *pfe, uint8_t *buf, size_t buflen,
                        size_t bufsize, int at_gate)
{
  const proxy_epval_t *pool = pfe ? pfe->epv : NULL;
  size_t cur = buflen;

  if (!pool || !buf || pfe->odir || pfe->fc.fc != &pool->fc || !pool->fc.cfg.llmd_headers)
    return buflen;
  if (sp_llmd_rewrite_head(buf, &cur, bufsize,
                           sp_class_name(pfe->adm_class_set ? pfe->adm_class : 0),
                           sp_class_hdr_value_ok(pfe->tenant_id) ? pfe->tenant_id : NULL,
                           at_gate) != 0)
    return buflen;   /* terminator lost: leave the buffer as it was */
  return cur;
}

/*
 * sp_native_priority_strip — on an AI-gateway connection while the class
 * stage is on, a client's X-Vllm-Priority does not leave the gateway: the
 * tenant band decides the order (sockproxy_native_prio.h has why; the body's
 * top-level `priority` is renamed at the gate, sp_h1_admit_apply). Strip
 * only, never a splice, so a chunked body's framing survives, on every
 * request head the dispatch and the relay paths hand over, exactly where
 * the credential strip above runs. One info line per service, rate-limited.
 */
static size_t
sp_native_priority_strip(proxy_fd_ent_t *pfe, uint8_t *buf, size_t buflen)
{
  size_t cur = buflen;
  proxy_map_ent_t *node;
  proxy_epval_t *pool0;

  if (!pfe || !buf || pfe->odir || !pfe->ai_gw_mode || !ai_gw_class_on())
    return buflen;
  if (sp_native_prio_strip_head(buf, &cur) <= 0)
    return buflen;   /* none, or the terminator is not here: as it was */
  node = (proxy_map_ent_t *)pfe->head;
  pool0 = pfe->epv ? (proxy_epval_t *)pfe->epv : sp_pool_first(node);
  if (pool0) {
    char svc[64];

    ai_gw_svc_ident(node->key.xip, node->key.xport, svc, sizeof(svc));
    sp_native_prio_note(&pool0->fc, svc, 1, 0);
  }
  return cur;
}

/* Whether a request on this listener can be routed to another rule than the
 * request before it (sockproxy_routing.c). Declared here, in the file that
 * uses it, rather than in sockproxy_routing.h. */
int sp_listener_routes_by_request(const proxy_map_ent_t *node);
/* The rule a request is gated by, and whether the gate asks for it. */
int sp_listener_gates_by_request(const proxy_map_ent_t *node);
proxy_epval_t *sp_route_gate_pool(proxy_map_ent_t *ent, const char *host, const char *path,
                                  const char *hdr_model, const char *body_model);

/*
 * proxy_sockmap_owned_dirs — which directions of a connection this rule's
 * data plane owns, so the pairing can leave them on the userspace relay
 * (sockproxy_sockmap_gate.h has the table).
 *
 * The control plane applies the same split when it accepts or refuses a
 * sockMapMode (sockMapPerRequestL7Dirs); that check runs when the rule is
 * written, and an L7 policy can be attached while connections are already
 * live. This is the per-connection backstop. It used to answer for the
 * connection as a whole, which left a service that declares api_key_auth on
 * the relay in BOTH directions after the control plane had accepted its
 * response-only mode: the rule showed "response" in its readback, its port sat
 * in the portset, and no response byte was ever redirected.
 */
static void
proxy_sockmap_owned_dirs(proxy_map_ent_t *ent, proxy_epval_t *epv,
                         int *own_req, int *own_resp)
{
  sockmap_gate_in_t in = { 0 };
  uint8_t apikey_auth;

  *own_req = 0;
  *own_resp = 0;
  if (!ent)
    return;
  in.has_l7_policy = l7_policy_on(ent) ? 1 : 0;
  if (!epv)
    epv = sp_pool_first(ent);
  if (epv) {
    in.mcp_stateless = epv->mcp_stateless;
    in.sse_mode = epv->sse_mode;
    in.pd_disagg_mode = epv->pd_disagg_enabled;
    in.ai_gw_mode = epv->ai_gw_mode;
    in.forwards_for = epv->forwarded_for;
    apikey_auth = epv->apikey_auth;
  } else {
    apikey_auth = 0;
  }
  in.strips_api_key = ai_security_should_strip_api_key(apikey_auth) ? 1 : 0;
  sockmap_gate_owned_dirs(&in, own_req, own_resp);
  /* A listener whose rules route each request by its host, path or model
   * owns the request direction too: a request the kernel moved would ride
   * the backend of the request before it. */
  if (sp_listener_routes_by_request(ent))
    *own_req = 1;
}

/*
 * proxy_sockmap_l7_rewrites_requests — whether this rule's data plane owns
 * any direction. The build without sockops registers both sockets of a pair
 * or neither, so an owned direction on either side declines the pair.
 */
static int __attribute__((unused))
proxy_sockmap_l7_rewrites_requests(proxy_map_ent_t *ent, proxy_epval_t *epv)
{
  int own_req, own_resp;

  proxy_sockmap_owned_dirs(ent, epv, &own_req, &own_resp);
  return own_req || own_resp;
}

/*
 * (CONTEXT) — H1 RESPONSE-side Set-Cookie
 * injection for stateless HTTP_COOKIE persistence. Splices a fixed-name
 * Set-Cookie carrying the opaque keyed-HMAC token of the BACKEND THIS REQUEST WAS
 * SENT TO into the response header block (before the final \r\n\r\n), mirroring
 * the legacy rewrite_location_header shape. The token IS the binding (
 * nothing stored on proxy_fd_ent), so the client presents it on the next request
 * and read-back pins to the same backend (session dispatch, sockproxy_ep.c).
 *
 * Attributes: Path=/; HttpOnly always; Secure iff the listener is HTTPS;
 * SameSite unset. Idempotent — re-minting the same token on every response is
 * harmless (same backend ⇒ same value), so no per-connection "already sent" state
 * is needed (keeps pure).
 *
 *   client      — the CLIENT proxy_fd_ent (odir==0); its head is the L7 service,
 *                 its epv/ep_num identify the backend chosen for this request.
 *   is_ssl      — 1 if the client connection is HTTPS (drives the Secure attr).
 * Returns the new buffer length, unchanged on a non-injectable/chunked response.
 */
static size_t
l7_inject_set_cookie_h1(proxy_fd_ent_t *client, uint8_t *buf, size_t buflen,
                        size_t bufsize, int is_ssl)
{
  proxy_map_ent_t *node;
  proxy_epval_t *tepval;
  char token[LB_COOKIE_TOKEN_MAX];
  char cookie_line[L7_HDR_VALUE_MAX];
  int ep_idx, n;

  if (!client)
    return buflen;
  node = (proxy_map_ent_t *)client->head;
  if (!node || !l7_policy_on(node))
    return buflen;
  /* Only on HTTP_COOKIE listeners (the matched route's cookie_persist marker). */
  if (!l7_cookie_persist_active(client, node))
    return buflen;

  tepval = (proxy_epval_t *)client->epv;
  ep_idx = client->ep_num;
  if (!tepval || ep_idx < 0 || ep_idx >= tepval->n_eps)
    return buflen;

  /* Response must be HTTP text with a complete header block (skip chunked/binary —
   * the caller already gates on !is_chunked_response, but re-check the marker). */
  if (buflen < 12 || memcmp(buf, "HTTP/", 5) != 0)
    return buflen;
  if (!memmem(buf, buflen, "\r\n\r\n", 4))
    return buflen;

  /* Mint the token for the backend this request was routed to ( opaque). */
  if (l7_cookie_node_token_for_ep(node, tepval, ep_idx, token, sizeof(token)) <= 0)
    return buflen;

  /* Set-Cookie: <name>=<token>; Path=/; HttpOnly[; Secure]. */
  n = snprintf(cookie_line, sizeof(cookie_line),
               "%s=%s; Path=/; HttpOnly%s",
               LB_COOKIE_NAME, token, is_ssl ? "; Secure" : "");
  if (n <= 0 || (size_t)n >= sizeof(cookie_line))
    return buflen;

  {
    size_t cur = buflen;
    if (l7h1_splice_header(buf, &cur, bufsize, "Set-Cookie", cookie_line) != 0)
      return buflen;          /* no room / lost terminator — leave response intact */
    return cur;
  }
}

/*
 * (RFC 6797) — H1 RESPONSE-side HSTS injection.
 * Synthesizes "Strict-Transport-Security: max-age=N[; includeSubDomains]
 * [; preload]" from the proxy_arg HSTS scalars (added ) and splices it onto
 * the backend→client response header block via the SAME response-side seam as the
 * Set-Cookie injector (l7h1_splice_header), NOT the request-egress
 * l7_inject_req_headers_h1 (Pitfall 1: HSTS is a RESPONSE header).
 *
 * Triple gate: inject ONLY when
 *   have_ssl (HTTPS/TLS-terminating listener) && has_l7_policy && hsts_max_age>0.
 * On a plain-HTTP listener (have_ssl==0) HSTS is meaningless (browsers ignore it
 * over plaintext) — skip + log once and leave the response byte-for-byte intact.
 * has_l7_policy==0 (AI / un-configured) is a pure no-op. The value is
 * server-synthesized, but still passes l7_hdr_value_valid (defence in depth).
 *
 * Idempotent: HSTS is a fixed single-value header; the splice strips any existing
 * Strict-Transport-Security first, so re-emitting on a retry never duplicates.
 *
 *   client — the CLIENT proxy_fd_ent (odir==0); its head is the L7 service node.
 * Returns the new buffer length, unchanged on a non-injectable response or when
 * any gate is unmet.
 */
static size_t
l7_inject_hsts_h1(proxy_fd_ent_t *client, uint8_t *buf, size_t buflen,
                  size_t bufsize)
{
  proxy_map_ent_t *node;
  char hsts_val[L7_HDR_VALUE_MAX];
  size_t vlen;

  if (!client)
    return buflen;
  node = (proxy_map_ent_t *)client->head;
  if (!node || !l7_policy_on(node))
    return buflen;                       /* AI / un-configured — no-op. */
  if (!node->arg_ptr || node->arg_ptr->hsts_max_age == 0)
    return buflen;                       /* HSTS not configured (default-off). */

  /* HTTPS/TLS-terminating listeners ONLY (RFC 6797). On plain-HTTP
   * skip + log — emitting HSTS over plaintext is meaningless (browsers ignore). */
  if (!node->val.have_ssl) {
    log_debug("[HSTS] skip: plain-HTTP listener (have_ssl=0), "
              "HSTS not injected (RFC 6797)");
    return buflen;
  }

  /* Response must be HTTP text with a complete header block. */
  if (buflen < 12 || memcmp(buf, "HTTP/", 5) != 0)
    return buflen;
  if (!memmem(buf, buflen, "\r\n\r\n", 4))
    return buflen;

  /* Synthesize the value via the shared protocol-neutral builder (Task-2 parity). */
  vlen = l7_hsts_synthesize(node->arg_ptr->hsts_max_age,
                            node->arg_ptr->hsts_include_subdomains,
                            node->arg_ptr->hsts_preload,
                            hsts_val, sizeof(hsts_val));
  if (vlen == 0 || !l7_hdr_value_valid(hsts_val))
    return buflen;                       /* no-injection / failed guard — intact. */

  {
    size_t cur = buflen;
    /* Idempotent: strip any prior STS line, then splice exactly one. */
    (void)l7h1_strip_header(buf, &cur, "Strict-Transport-Security");
    if (l7h1_splice_header(buf, &cur, bufsize,
                           "Strict-Transport-Security", hsts_val) != 0)
      return buflen;                     /* no room — leave response intact. */
    return cur;
  }
}

/**
 * Rewrite Location header in HTTP response from http:// to https://
 *
 * Required for HTTPS→HTTP proxying to prevent protocol downgrade attacks.
 * Browser expects HTTPS URLs in responses when original request was HTTPS.
 *
 * Handles:
 * - Location: http://domain/path → Location: https://domain/path
 * - Case-insensitive header matching
 * - Multiple occurrences (though rare)
 *
 * @param buf     Buffer containing HTTP response (modified in-place)
 * @param buflen  Current length of data in buffer
 * @param bufsize Maximum buffer size
 * @param is_ssl  1 if client connection is HTTPS, 0 if HTTP
 * @return New length of buffer after rewriting, or -1 on error
 */
static ssize_t
rewrite_location_header(uint8_t *buf, size_t buflen, size_t bufsize, int is_ssl)
{
  char *headers_end;
  char *location_start;
  char *http_start;
  ssize_t new_len = buflen;

  // Only rewrite if client connection is HTTPS
  if (!is_ssl) {
    return buflen;  // No modification needed
  }

  // Find end of headers
  headers_end = strstr((char *)buf, "\r\n\r\n");
  if (!headers_end) {
    return buflen;  // Not a complete HTTP response yet
  }

  // CRITICAL FIX: DO NOT rewrite chunked responses!
  // Modifying chunked content changes the data length without updating chunk size headers
  // This causes ERR_INVALID_CHUNKED_ENCODING because chunk boundaries become misaligned
  // Format: SIZE\r\nDATA\r\n - if DATA length changes, SIZE becomes wrong
  if (strcasestr((char *)buf, "Transfer-Encoding: chunked") != NULL) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[LOCATION_REWRITE_SKIP] Skipping Location rewrite for chunked response "
              "(would corrupt chunk boundaries)");
#endif
    return buflen;  // Skip rewrite to preserve chunk integrity
  }

  // Search for "Location:" header (case-insensitive)
  location_start = (char *)buf;
  while (location_start < headers_end) {
    // Find "Location:" (case-insensitive)
    char *line_start = location_start;
    char *line_end = strstr(line_start, "\r\n");
    if (!line_end || line_end > headers_end) break;

    // Check if this line starts with "Location:"
    if ((line_end - line_start) >= 10 &&
        strncasecmp(line_start, "Location:", 9) == 0) {

      // Find "http://" in the value part
      http_start = strstr(line_start + 9, "http://");
      if (http_start && http_start < line_end) {
        // Found "Location: http://" - rewrite to "https://"

        // Check buffer space (we're adding 1 byte: 's')
        if (buflen + 1 > bufsize) {
          log_error("rewrite_location_header: Buffer overflow");
          return -1;
        }

        // Calculate positions
        size_t offset_to_http = http_start - (char *)buf;
        size_t tail_len = buflen - offset_to_http - 4;  // After "http"

        // Move tail to make space for 's'
        memmove(buf + offset_to_http + 5, buf + offset_to_http + 4, tail_len);

        // Insert 's' to make "https"
        buf[offset_to_http + 4] = 's';
        new_len = buflen + 1;

        // Extract rewritten URL for logging (up to 100 chars)
        char rewritten_url[128];
        size_t url_len = line_end - http_start;
        if (url_len > 120) url_len = 120;
        memcpy(rewritten_url, http_start, url_len);
        rewritten_url[url_len] = '\0';

        log_debug("rewrite_location_header: Rewrote Location: %s", rewritten_url);

        // Continue searching for more Location headers (rare but possible)
        location_start = line_end + 2;
        buflen = new_len;  // Update for next iteration
        continue;
      }
    }

    location_start = line_end + 2;
  }

  return new_len;
}

/* Slide the token-accounting tail window: keep the last
 * PROXY_USAGE_TAIL_KEEP bytes of the response stream. Unlike the [DONE]
 * scanner's replace-tail, partial segments ACCUMULATE so a usage object
 * split across small SSE segments survives intact in the window. */
static void
proxy_usage_tail_update(proxy_fd_ent_t *pfe, const uint8_t *msg, size_t len)
{
  if (len >= PROXY_USAGE_TAIL_KEEP) {
    memcpy(pfe->usage_tail, msg + len - PROXY_USAGE_TAIL_KEEP,
           PROXY_USAGE_TAIL_KEEP);
    pfe->usage_tail_len = PROXY_USAGE_TAIL_KEEP;
    return;
  }
  if ((size_t)pfe->usage_tail_len + len > PROXY_USAGE_TAIL_KEEP) {
    size_t shift = (size_t)pfe->usage_tail_len + len - PROXY_USAGE_TAIL_KEEP;
    memmove(pfe->usage_tail, pfe->usage_tail + shift,
            pfe->usage_tail_len - shift);
    pfe->usage_tail_len = (uint16_t)(pfe->usage_tail_len - shift);
  }
  memcpy(pfe->usage_tail + pfe->usage_tail_len, msg, len);
  pfe->usage_tail_len = (uint16_t)(pfe->usage_tail_len + len);
}

/* Dialect ops for token accounting on the response path. P/D rules carry
 * their engine dialect on the epval; plain AI-gateway rules (no
 * kv_engine_type) fall back to the plain-LB profile. */
static const pd_dialect_ops_t *
proxy_usage_ops(proxy_fd_ent_t *pfe)
{
  proxy_epval_t *epv = (proxy_epval_t *)pfe->epv;
  if (epv && epv->pd_ops)
    return epv->pd_ops;
  return &pd_dialect_plain;
}

/* The one writer of the client-visible response record: the
 * responses-by-status class counter and, when sample_ttfb, the TTFB sample,
 * taken now from req_start_ns. Once per request, or per HTTP/2 stream: the
 * latch handed to it makes a second call for the same request a no-op
 * (sockproxy_resp_note.h). Returns 1 when it recorded. Reached only through
 * the wrappers below — proxy_note_response_ for an HTTP/1.1 connection,
 * proxy_h2_note_stream_response for one HTTP/2 stream — and through theirs,
 * whose names say which kind of response a site records. */
static int
resp_note_write_(uint8_t *noted, uint64_t req_start_ns, uint16_t status,
                 int sample_ttfb)
{
  int take = resp_note_take(noted, sample_ttfb);

  if (!take) return 0;
  // Every final or interim status counts in the total; 1xx has no class.
  atomic_fetch_add(&global_stats.http_responses_total, 1);
  switch (resp_status_class(status)) {
  case 2: atomic_fetch_add(&global_stats.http_status_2xx, 1); break;
  case 3: atomic_fetch_add(&global_stats.http_status_3xx, 1); break;
  case 4: atomic_fetch_add(&global_stats.http_status_4xx, 1); break;
  case 5: atomic_fetch_add(&global_stats.http_status_5xx, 1); break;
  default: break;
  }
  // TTFB latency — recorded unconditionally (see request-start capture in
  // handle_on_message_complete); the histogram is a first-class L7 metric,
  // not gated behind the optional HAVE_HTTP_TRACE trace subsystem.
  if ((take & RESP_NOTE_TTFB) && req_start_ns > 0) {
    uint64_t latency_us = (get_timestamp_ns() - req_start_ns) / 1000;
    record_latency_sample(latency_us);
  }
  return 1;
}

/* The record of an HTTP/1.1 connection's current request: the writer with
 * the request's latch and start, then the status (metric_response_status). */
static int
proxy_note_response_(proxy_fd_ent_t *pfe, uint16_t status, int sample_ttfb)
{
  if (!pfe ||
      !resp_note_write_(&pfe->metric_resp_noted, pfe->metric_req_start_ns,
                        status, sample_ttfb))
    return 0;
  pfe->metric_response_status = status;
  return 1;
}

/* The record of one HTTP/2 stream: the writer with the stream's latch and
 * the time of its request's END_STREAM. The stream's status for its settle
 * (metric_response_status) is the caller's, as on HTTP/2 it always was. */
int
proxy_h2_note_stream_response(proxy_h2_stream_t *stream, uint16_t status,
                              int sample_ttfb)
{
  if (!stream)
    return 0;
  return resp_note_write_(&stream->metric_resp_noted,
                          stream->metric_req_start_ns, status, sample_ttfb);
}

/* Record a backend reply the client receives, with its TTFB sample. Called
 * by the backend response capture and by every path that answers the client
 * from the P/D prefill leg, whose reply the capture skips, just before it
 * relays; so TTFB is the client's first byte whichever leg delivered it. */
int
proxy_note_client_response(proxy_fd_ent_t *pfe, uint16_t status)
{
  return proxy_note_response_(pfe, status, 1);
}

/* Origin-error breaker feed for plain (non-P/D) relay, from a backend reply
 * the client receives: an endpoint that accepts TCP but keeps answering 5xx
 * never trips the connect-level breaker, and prefix affinity keeps
 * re-selecting it. P/D flows are excluded — their dialect handlers feed the
 * breaker with leg-accurate EP indexes. The endpoint handle lives on the
 * CLIENT entry (the backend entry keeps epv/ep_num unset by design for load
 * accounting). 4xx neither extends nor resets the streak: engines answer
 * 4xx/5xx to client-fault bodies, and only a consecutive-5xx streak should
 * demote. Fed once per reply, by the site whose note took the latch. */
static void
proxy_origin_status_feed(proxy_fd_ent_t *client, uint16_t status)
{
  proxy_epval_t *repval;

  if (client->pd_phase != PD_PHASE_NONE || !client->epv || client->ep_num < 0)
    return;
  repval = (proxy_epval_t *)client->epv;
  if (status >= 500) {
    circuit_breaker_record_origin_error(repval, client->ep_num);
  } else if (status < 400) {
    circuit_breaker_record_origin_success(repval, client->ep_num);
  }
  /* Prefix routing learns the request on its first final 2xx, for the
   * endpoint that answered, in the pool the connection holds. */
  radix_pool_t *rradix = sp_radix_active(repval);
  if (rradix && client->radix_req)
    (void)radix_route_learn(rradix, client->radix_req, repval,
                            client->ep_num, status, radix_now());
}

/* Record a response the gateway wrote itself to its client, in place of a
 * backend: a refusal or an outage answer. Status and class, no TTFB sample:
 * the histogram has no labels, and a refusal storm would pull the inference
 * latency distribution down. Called before the answer is written, so a
 * backend reply racing it on another worker cannot be recorded instead. An
 * answer written on a backend leg is no client's response. */
int
proxy_note_local_answer(proxy_fd_ent_t *pfe, uint16_t status)
{
  if (!pfe || pfe->odir != 0) return 0;
  return proxy_note_response_(pfe, status, 0);
}

/* A response head that was kept until it was whole leaves through the
 * client's transmit cache: whatever is already queued goes first, and the
 * rest of the read that completed it follows by the relay's FIFO rule.
 * Call with the client entry's lock held. */
static int
proxy_resp_head_emit(void *ctx, const uint8_t *buf, size_t len)
{
  proxy_fd_ent_t *client = ctx;

  if (len == 0)
    return 0;
  return proxy_add_xmitcache(client, (uint8_t *)buf, len);
}

/* The relay's strip of a backend's X-Loxilb-Refusal-* (sp_resp_strip_refusal_mark)
 * on a head that came in pieces and is now whole: the same lines, on a
 * buffer that holds exactly that head. */
static size_t
proxy_resp_head_strip(uint8_t *buf, size_t len)
{
  size_t cur = len;

  if (!l7h1_strip_header_prefix(buf, &cur, SP_REFUSAL_HDR_PREFIX))
    return len;
  return cur;
}

/* The backend leg ended while the start of a response head was still kept
 * for its client: the client gets those bytes, as it did before heads were
 * put together, and the close that follows waits for them like any cached
 * bytes. Called on the backend's worker, the one the relay runs on, with
 * nothing held. */
static void
proxy_resp_head_backend_end(proxy_fd_ent_t *pfe)
{
  proxy_fd_ent_t *client;

  if (pfe->odir != 1 || pfe->pd_sg_drain || pfe->n_rfd <= 0)
    return;
  client = pfe->rfd_ent[0];
  if (!client || client->odir != 0 || client->fd <= 0)
    return;
  PROXY_ENT_LOCK(client);
  if (client->resp_head.len > 0) {
    (void)proxy_add_xmitcache(client, client->resp_head.buf, client->resp_head.len);
    sp_resp_head_free(&client->resp_head);
    client->fc_expose_pending = 0;
    client->class_expose_pending = 0;
  }
  PROXY_ENT_UNLOCK(client);
}

int
proxy_try_epxmit(proxy_fd_ent_t *ent, void *msg, size_t len, int sel)
{
  int n;
  proxy_fd_ent_t *rfd_ent = NULL;
  fc_expose_t fc_xv;
  int fc_x = 0;
  int resp_switched = 0;

#ifdef HAVE_PII_DETECTION
  // CRITICAL FIX: Apply deferred PII masking NOW (before forwarding)
  // We deferred the masking in handle_on_message_complete() to avoid corrupting
  // the llhttp parser's internal pointers. Now that parsing is complete and we're
  // about to forward the data, it's safe to apply the masking.
  if (ent->pii_needs_masking && ent->pii_masked_text && ent->pii_masked_len > 0) {
    // Find body start by searching for "\r\n\r\n" (end of headers)
    const char *body_start = NULL;
    size_t body_len = 0;

    for (size_t i = 0; i < len - 3; i++) {
      if (((char *)msg)[i] == '\r' && ((char *)msg)[i+1] == '\n' &&
          ((char *)msg)[i+2] == '\r' && ((char *)msg)[i+3] == '\n') {
        body_start = (const char *)msg + i + 4;
        body_len = len - (i + 4);
        break;
      }
    }

    if (body_start && body_len > 0) {
      size_t headers_size = body_start - (const char *)msg;

      // CRITICAL: We're working with ent->rcvbuf directly through msg pointer
      // msg points to ent->rcvbuf, so modifications here affect the source buffer
      char *buffer = (char *)msg;
      size_t buffer_capacity = SP_SOCK_MSG_LEN;

      // Update Content-Length header to match masked body size
      char *cl_start = memmem(buffer, headers_size, "Content-Length:", 15);
      if (cl_start) {
        char *value_start = cl_start + 15;
        while (value_start < body_start && *value_start == ' ') value_start++;
        char *value_end = value_start;
        while (value_end < body_start && *value_end >= '0' && *value_end <= '9') value_end++;

        char new_value[32];
        int new_value_len = snprintf(new_value, sizeof(new_value), "%zu", ent->pii_masked_len);
        int old_value_len = value_end - value_start;
        int shift = new_value_len - old_value_len;

        if (shift == 0) {
          // Same length - simple overwrite
          memcpy(value_start, new_value, new_value_len);
        } else {
          // Different length - need to shift body
          size_t bytes_after_value = len - (value_end - buffer);
          size_t new_total_size = len + shift;

          if (new_total_size > buffer_capacity) {
            log_error("[PII_CL_OVERFLOW] fd=%d: new_total_size=%zu > capacity=%zu",
                      ent->fd, new_total_size, buffer_capacity);
            goto skip_deferred_masking;
          }

          // Shift everything after the old value
          memmove(value_end + shift, value_end, bytes_after_value);
          memcpy(value_start, new_value, new_value_len);

          // Update pointers and length
          body_start += shift;
          len += shift;
          headers_size += shift;

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[PII_CL_SHIFT] fd=%d: Shifted buffer by %d bytes (CL: %.*s→%s)",
                    ent->fd, shift, old_value_len, value_start - shift, new_value);
#endif
        }
      }

      // Copy masked body over original body
      // Check if there's enough space in the buffer for the masked body
      size_t new_total_size = headers_size + ent->pii_masked_len;
      if (new_total_size <= buffer_capacity) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
        // Show original body before masking (first 200 chars)
        char before_preview[201];
        size_t before_len = body_len > 200 ? 200 : body_len;
        memcpy(before_preview, body_start, before_len);
        before_preview[before_len] = '\0';
        log_debug("[PII_BEFORE_APPLY] fd=%d: Original (first 200): %s",
                 ent->fd, before_preview);
#endif

        memcpy((void *)body_start, ent->pii_masked_text, ent->pii_masked_len);

        // Update message length to reflect new body size
        len = headers_size + ent->pii_masked_len;

        // Update rcv_off in the source buffer
        ent->rcv_off = len;
        pfe_rcv_note(ent);

#ifdef HAVE_PROXY_EXTRA_DEBUG
        // Show masked body after application (first 200 chars)
        char after_preview[201];
        size_t after_len = ent->pii_masked_len > 200 ? 200 : ent->pii_masked_len;
        memcpy(after_preview, body_start, after_len);
        after_preview[after_len] = '\0';
        log_debug("[PII_AFTER_APPLY] fd=%d: Masked (first 200): %s",
                 ent->fd, after_preview);
#endif

        log_debug("[PII_APPLIED] fd=%d: Applied deferred masking (%zu→%zu bytes)",
                 ent->fd, body_len, ent->pii_masked_len);
      } else {
        log_error("[PII_OVERFLOW] fd=%d: Masked text total size (%zu) > buffer capacity (%zu), skipping",
                 ent->fd, new_total_size, buffer_capacity);
      }
    }

skip_deferred_masking:

    // Free the temporary storage
    free(ent->pii_masked_text);
    ent->pii_masked_text = NULL;
    ent->pii_masked_len = 0;
    ent->pii_needs_masking = 0;
  }
#endif

  if (ent->rfd_ent[sel]) {
    rfd_ent = ent->rfd_ent[sel];
  }

  if (rfd_ent) {
    PROXY_ENT_LOCK(rfd_ent);

    /* The client's connection switched protocols before this read: its
     * response framer holds a 101 (sp_h1_switched). These backend bytes are
     * the other protocol's, so no response-head sniff or edit below applies
     * to them. The read that carries the 101 still gets them. */
    resp_switched = ent->odir == 1 && rfd_ent->odir == 0 &&
                    rfd_ent->cresp_parser_inited &&
                    llhttp_get_errno(&rfd_ent->cresp_parser) == HPE_PAUSED_UPGRADE;

    // DEFENSIVE: Check if peer connection is being torn down (EOF deferred)
    // Avoid processing data on connections marked for closure
    /* Not for a held client: whatever set its peer_eof, the bytes coming its
     * way are its answer, and the caller drops what this path skips. */
    if (rfd_ent->peer_eof && !sp_eof_held(rfd_ent)) {
      log_trace("[PEER_EOF_SKIP] fd=%d: Peer marked for EOF, skipping processing", rfd_ent->fd);
      PROXY_ENT_UNLOCK(rfd_ent);
      return 0;  // Skip processing but don't error
    }

    /* the member has now sent response data (ent->odir==1 ⇒ this is the
     * backend→client direction). DISARM the timeoutMemberData idle deadline on the client-side entry
     * by clearing its last_activity anchor (which the H1/H2 headers-complete sites set to start the
     * "waiting for member" clock). Without this, a fast-responding member's keepalive/h2c connection
     * keeps last_activity pinned at request time and the 1Hz idle pass (sockproxy_health.c) would
     * shut down a perfectly healthy idle connection ~timeout_member_data seconds later — which broke
     * cookie-affinity reads on the :2020 listener (the connection was cut mid-keepalive). Only clears
 * the -armed anchor on a non-sticky connection; sticky sessions manage last_activity
     * themselves (is_sticky path), so leave those untouched. */
    /* The admission values are read before anything below can complete the
     * response: a whole response in this one read hands its unit back
     * before the head goes out, and the head reports the pool as the
     * request found it, itself included. */
    if (ent->odir == 1 && rfd_ent->odir == 0 && rfd_ent->fc_expose_pending)
      fc_x = fc_expose_take(&rfd_ent->fc, &fc_xv);

    if (ent->odir == 1 && rfd_ent && !rfd_ent->is_sticky && rfd_ent->last_activity != 0) {
      rfd_ent->last_activity = 0;
    }
    /* Bytes for the client are activity on its connection: the per-rule
     * inactiveTimeout clock (idle_since) counts from the last byte either way. */
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0) {
      rfd_ent->idle_since = time(NULL);
    }

    /* response-leg HTTP_RESPONSE parser feed, gated on
     * pd_framing_v2. This runs IN PARALLEL to (BEFORE) the three legacy memmem
     * detectors below (:1085-1355) — NOT replacing them in this plan. With the
     * flag OFF this is a pure no-op and behavior is byte-identical to today.
     *
     * Feed only the NEW response bytes (msg/len for THIS read) to the backend
     * pfe's HTTP_RESPONSE parser; llhttp retains incremental state across reads,
     * so each chunk is fed exactly once (no parsed_off accumulation needed on the
     * response leg — unlike the request leg which re-parses pfe->rcvbuf). The
     * bytes are relayed to the client UNCHANGED by the existing forward path; the
     * parser only OBSERVES framing and fires handle_resp_message_complete once
     * per response message (the single completion consumer).
     *
 * conc=128 UAF fix: the parser feed WRITES mutable parser
     * state into the backend pfe struct itself (ent->parser / ent->settings) —
     * a per-read write the legacy memmem detectors NEVER did (they only read the
     * local `msg` bytes and write the client pfe `rfd_ent` under its lock; they
     * never mutate `ent`). proxy_try_epxmit is entered WITHOUT ent's own lock
     * held (the burst/multiplexor caller drops PROXY_ENT_LOCK(pfe) before the
     * forward — :7414), so a lock-free llhttp_execute(&ent->parser,...) here
     * races proxy_pdestroy/proxy_release_rfd_ctx freeing this very `ent` struct
     * on the CLIENT-fd worker (the cross-worker teardown the Phase-89 banner
     * documents: client fd and backend rfd shard to different notify workers;
     * pd_free_claim closed only the P/D *buffer* double-free, not a write into
     * the freed *pfe struct*). The scribble into the recycled chunk surfaces as
     * glibc `malloc(): mismatching next->prev_size` on the next pd_initiate_decode
     * malloc — conc=128-only because it needs the teardown sweep to interleave
     * with an in-flight backend read on another worker.
     *
     * Fix: take ent's OWN write lock around the parser-state mutation — the SAME
     * lock proxy_pdestroy (:3462) and proxy_release_rfd_ctx (:3418) hold before
     * proxy_try_free_fd_ctx/proxy_release_fd_ctx free the struct — so the feed
     * and the free are mutually exclusive. Lock order is client(rfd_ent) →
     * backend(ent), matching teardown's PROXY_ENT_LOCK(client) →
     * proxy_release_rfd_ctx→PROXY_ENT_LOCK(backend) order, so no ABBA. Flag OFF:
     * this whole block is skipped, byte-identical to today (no extra lock taken).
     * rwlock is non-recursive; ent is NOT already locked on this path (only
     * rfd_ent is, :1016), so the nested acquire cannot self-deadlock.
     *
 * conc=128 UAF fix-2 (Pitfall #2 — prefill-leg skip): the
     * guard below ALSO skips the M1 framer feed on the INTERNAL prefill leg
     * (client pfe still in PD_PHASE_PREFILL_WAITING). The prefill response is
     * NEVER client-facing — it is buffered into rfd_ent->pd_prefill_resp_buf
 * and parsed for kv_params by the block just below (:1211-1259),
     * then DROPPED; the client only ever sees the decode-leg response. Framing
     * the prefill response here fires handle_resp_message_complete /
     * client-stream completion on a response the client never receives, which
 * races the pd_initiate_decode rewire+teardown (the path UNLOCKs
     * rfd_ent at :1260 and tears the prefill backend down) — the conc=128
     * corruptor that survived fix-1. Discriminator = rfd_ent->pd_phase ==
 * PD_PHASE_PREFILL_WAITING, matching the intercept at:1211 EXACTLY
 * so the framer is skipped on precisely the responses swallows (no
     * gap, no overlap). Non-P/D and decode-leg responses (the only
     * client-facing bytes) are framed as before. Flag OFF: whole block skipped,
     * byte-identical. */
    if (ent->odir == 1 && pd_framing_v2_on() && len > 0 &&
        !ent->pd_sg_drain &&  /* SGLang drain leg: never client-facing — same
                               * hazard class as the PREFILL_WAITING skip below;
                               * it runs its OWN framer (pd_sg_drain_consume). */
        !(rfd_ent && rfd_ent->pd_phase == PD_PHASE_PREFILL_WAITING)) {
      /* D2 root fix (I5 V2 — close the dormant ENT(client)↔ENT(backend) ABBA).
       * We reach here holding the CLIENT lock (rfd_ent, taken at the relay scope
       * ~:1016) and must take the BACKEND lock (ent) → order client→backend. But
       * teardown is self-then-peer: proxy_pdestroy on a BACKEND pfe takes
       * backend(ent) then proxy_release_rfd_ctx→client(peer) → order
       * backend→client. A blocking acquire here would therefore close a deadlock
       * cycle. Use a NON-BLOCKING acquire and skip this read's framer feed on
       * contention — safe because the M1 framer is OBSERVE-only (the legacy
       * detectors own completion; relay is unaffected either way). This makes the
       * fix independent of any global pfe-lock order, as Candidate B requires.
       * NOTE: before pd_framing_v2 is promoted to the load-bearing completion
       * path, replace this skip with a canonical-address-ordered double-lock so
       * no framer feed is ever dropped. */
      if (PROXY_ENT_TRYLOCK(ent) == 0) {
        pd_resp_parser_init(ent);   /* idempotent; HTTP_RESPONSE, not HTTP_BOTH */
        enum llhttp_errno rerr = llhttp_execute(&ent->parser, (const char *)msg, len);
        if (rerr != HPE_OK && rerr != HPE_PAUSED) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[RESP_FRAMING] fd=%d llhttp_execute err=%d (%s) — relay unaffected",
                    ent->fd, rerr, llhttp_errno_name(rerr));
#endif
          /* Framing error is OBSERVE-only in M1: the legacy detectors still own
           * completion (flag is a parallel scaffold). Do NOT drop the relay. */
        }
        PROXY_ENT_UNLOCK(ent);
      }
#ifdef HAVE_PROXY_EXTRA_DEBUG
      else {
        log_debug("[RESP_FRAMING] fd=%d backend lock contended — skipping framer feed (ABBA-safe)",
                  ent->fd);
      }
#endif
    }

    // CRITICAL FIX: Detect chunked encoding ONCE per connection, not per packet
    // Only check if not already marked as chunked (avoids redundant detection)
    // This prevents header manipulation from corrupting binary chunk data on subsequent packets
    // P7 FIX: Mark chunked on SOURCE (backend) connection, not target (client)
    // This way it only affects response processing, not request processing
    if (ent->odir == 1 && !ent->is_chunked_response && len > 30) {
      // Use memmem() for binary-safe search (safer than strcasestr on binary data)
      // Only search first 2KB of headers to avoid scanning chunk data
      size_t search_len = (len < 2048) ? len : 2048;
      if (memmem(msg, search_len, "Transfer-Encoding: chunked", 26) != NULL ||
          memmem(msg, search_len, "transfer-encoding: chunked", 26) != NULL) {

        // P7 FIX: Save flag to BACKEND connection (ent), not client (rfd_ent)
        // This prevents Location header rewriting in responses without affecting
        // X-Forwarded-* injection in requests
        ent->is_chunked_response = 1;

        // METRICS: Track chunked responses (TIER 2, Metric #9)
        atomic_fetch_add(&global_stats.chunked_responses, 1);

#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[CHUNKED_DETECTED] backend fd=%d: Marked BACKEND as chunked, "
                  "response header rewriting disabled (request injection unaffected)", ent->fd);
#endif
      }
    }

#ifdef HAVE_HTTP_TRACE
    // Parse HTTP response status and Content-Length for tracing (ONCE per connection)
    // Only parse from backend connections (odir=1) when we haven't captured status yet.
    // Not a P/D prefill reply: the client never sees it (see the L7 METRICS block).
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0 &&
        rfd_ent->response_status_code == 0 && len > 16 &&
        rfd_ent->pd_phase != PD_PHASE_PREFILL_WAITING) {

      const char *buf = (const char *)msg;
      size_t header_search_len = (len < 2048) ? len : 2048;  // Only search first 2KB

      // Check for HTTP response status line: "HTTP/1.1 200 OK\r\n"
      if (memcmp(buf, "HTTP/1.", 7) == 0 && len > 12) {
        // The status that answers the request. A backend's own interim
        // "100 Continue" is skipped, as the L7 METRICS sniff and the framer
        // skip it, so the trace carries the answer's status (F-21).
        uint16_t status;
        if (resp_sniff_status_line(buf, len, &status)) {
          rfd_ent->response_status_code = status;
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[RESPONSE_STATUS_CAPTURED] frontend_fd=%d backend_fd=%d status=%u",
                    rfd_ent->fd, ent->fd, rfd_ent->response_status_code);
#endif
        }

        // Find Content-Length header (case-insensitive)
        const char *content_length_pos = memmem(buf, header_search_len, "Content-Length:", 15);
        if (!content_length_pos) {
          content_length_pos = memmem(buf, header_search_len, "content-length:", 15);
        }

        if (content_length_pos && content_length_pos + 15 < buf + len) {
          // Skip "Content-Length:" and whitespace
          const char *value_start = content_length_pos + 15;
          while (*value_start == ' ' && value_start < buf + len) value_start++;

          // Parse integer value
          rfd_ent->response_content_length = 0;
          while (*value_start >= '0' && *value_start <= '9' && value_start < buf + len) {
            rfd_ent->response_content_length = (rfd_ent->response_content_length * 10) + (*value_start - '0');
            value_start++;
          }
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[RESPONSE_LENGTH_CAPTURED] frontend_fd=%d content_length=%u",
                    rfd_ent->fd, rfd_ent->response_content_length);
#endif
        }
      }
    }
#endif

    // L7 METRICS: Parse HTTP response status (independent of Jaeger tracing)
    /* The status of the response the CLIENT receives. On the sequential P/D
     * machine the first status line to arrive is the prefill leg's, which is
     * buffered and never relayed; taking it made every P/D request report its
     * prefill status (and its TTFB at the prefill reply) whatever the decode
     * leg answered. The capture waits for the decode leg. A path that answers
     * the client from the prefill leg itself records the response where it
     * relays (proxy_note_client_response). */
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0 &&
        rfd_ent->metric_response_status == 0 && len > 16 &&
        rfd_ent->pd_phase != PD_PHASE_PREFILL_WAITING) {
      uint16_t status;
      {
        // Status, class counter and TTFB sample, once per request, for the
        // status that answers the request. A backend's own interim "100
        // Continue" (Expect forwarded) is not it: it took the latch, so the
        // answer behind it was never counted and the TTFB sample was the
        // 100's (F-21); resp_sniff_status_line skips every interim status.
        // A status line split across reads ("HTTP/1.1 200" then " OK\r\n…")
        // is never a read this sniff takes; the response framer, which
        // assembles it, records it (cresp_on_headers_complete).
        if (resp_sniff_status_line((const char *)msg, len, &status)) {
          int noted = proxy_note_client_response(rfd_ent, status);
          if (noted) proxy_origin_status_feed(rfd_ent, status);
        }
      }
    }

    /* P/D prefill response buffering — when client is in PREFILL_WAITING,
     * buffer the backend response instead of forwarding to client.
     * The prefill response is small (max_tokens=1) and will be parsed for kv_params. */
    if (ent->odir == 1) {
      log_debug("[PD_EPXMIT] odir=1 rfd_ent=%p pd_phase=%d len=%zu",
               rfd_ent, rfd_ent ? rfd_ent->pd_phase : -1, len);
    }

    /* SGLang P/D drain leg: frame + discard the prefill response, fire the
     * failure coupling on an error status. Never relayed to the client —
     * with ONE exception: an origin-computed 4xx (pre-decode) enters relay
     * mode and IS handed over verbatim, replacing the old 502 mask. */
    if (ent->odir == 1 && ent->pd_sg_drain && rfd_ent != NULL) {
      pd_sg_drain_consume(ent, rfd_ent, msg, len);
      PROXY_ENT_UNLOCK(rfd_ent);
      return 0;
    }

    if (ent->odir == 1 && rfd_ent != NULL && rfd_ent->pd_phase == PD_PHASE_PREFILL_WAITING) {
      if (rfd_ent->pd_prefill_resp_buf && rfd_ent->pd_prefill_resp_cap > 0) {
        size_t remain = rfd_ent->pd_prefill_resp_cap - rfd_ent->pd_prefill_resp_len;
        size_t copy_len = (len < remain) ? len : remain;
        if (copy_len > 0) {
          memcpy(rfd_ent->pd_prefill_resp_buf + rfd_ent->pd_prefill_resp_len,
                 msg, copy_len);
          rfd_ent->pd_prefill_resp_len += copy_len;
        }
        if (copy_len < len) {
          log_warn("Prefill response buffer full (%zu/%zu), truncating",
                   rfd_ent->pd_prefill_resp_len, rfd_ent->pd_prefill_resp_cap);
          /* Bytes were DROPPED, so whatever completes this body below describes
           * a prefix. The Content-Length branch is not the only way out of
           * PREFILL_WAITING: a chunked prefill response over the cap reaches
           * pd_detect_http_msg_end with a buffer that is missing the bytes the
           * terminator would have been in, and any match it does find is
           * therefore mid-object. Mark it at the drop, which is the one place
           * that sees the loss regardless of which completion path fires. */
          rfd_ent->pd_prefill_truncated = 1;
        }

        /* Check if prefill HTTP response is complete (headers + Content-Length body) */
        uint8_t *pr_hdr_end = memmem(rfd_ent->pd_prefill_resp_buf,
                                      rfd_ent->pd_prefill_resp_len,
                                      "\r\n\r\n", 4);
        if (pr_hdr_end) {
          size_t pr_hdr_len = (size_t)(pr_hdr_end + 4 - rfd_ent->pd_prefill_resp_buf);
          uint8_t *pr_cl = memmem(rfd_ent->pd_prefill_resp_buf, pr_hdr_len,
                                   "Content-Length: ", 16);
          if (!pr_cl) {
            pr_cl = memmem(rfd_ent->pd_prefill_resp_buf, pr_hdr_len,
                            "content-length: ", 16);
          }
          int pr_complete = 0;
          if (pr_cl) {
            size_t pr_content_len = (size_t)atol((char *)(pr_cl + 16));
            if (rfd_ent->pd_prefill_resp_len >= pr_hdr_len + pr_content_len) {
              pr_complete = 1;
            } else if (pr_hdr_len + pr_content_len > rfd_ent->pd_prefill_resp_cap) {
              /* (long-context wedge): the declared prefill response can
               * NEVER fit the buffer, so the >= completion check above could
               * never fire and the flow sat in PREFILL_WAITING until the client
               * timed out — NO response at all (live-proven at 64KB cap:
               * resp<=32KB fine, resp>=64KB total wedge). A prefill response
               * this large is off the P/D contract (prefill is max_tokens=1;
               * kv_transfer_params JSON is small) — but the proxy must FAIL
               * OPEN, not hang: force completion once the header block is in.
               * pd_extract_kv_params on the truncated body then degrades
               * exactly like the existing overflow path ("decode will recompute
               * prefill"). Late-arriving prefill bytes are DISCARDED by the
               * decode-phase guard below so they can't interleave into the
               * client's decode stream. */
              log_warn("Prefill response (hdr %zu + CL %zu) exceeds buffer cap %zu"
                       " — forcing completion, decode will recompute prefill"
                       " (client_fd=%d)",
                       pr_hdr_len, pr_content_len, rfd_ent->pd_prefill_resp_cap,
                       rfd_ent->fd);
              /* What is in the buffer is a PREFIX of the declared response, and
               * how long a prefix is a race on what the socket has delivered by
               * now -- measured at 322, 27166, 54010 and 65536 bytes for one
               * byte-identical 80KB response. Mark it, because "decode will
               * recompute prefill" above is only true if nothing downstream
               * trusts this body: a prefix that still contains the params key
               * extracts a HALF object, which the decode leg cannot use and
               * which no longer looks absent to the accounting. */
              rfd_ent->pd_prefill_truncated = 1;
              pr_complete = 1;
            }
          } else if (pd_detect_http_msg_end(rfd_ent->pd_prefill_resp_buf,
                                            rfd_ent->pd_prefill_resp_len)) {
            /* chunked / CL-less prefill response. With no
             * Content-Length header the response is chunked (or
             * connection-delimited); the prefill leg used to stay in
             * PREFILL_WAITING forever (the 9/10 stuck-prefill-legs root cause).
             * Detect the chunked last-chunk terminator "0\r\n\r\n" over the FULL
             * accumulated buffer (bounded by pd_prefill_resp_len; the 64KB
             * pd_prefill_resp_cap guard above caps that length). This is the
             * success path only — no client error here; the error sends live in
 * the reapers. */
            pr_complete = 1;
          }
          if (pr_complete) {
            log_debug("Prefill response complete — client_fd=%d "
                     "resp_len=%zu", rfd_ent->fd, rfd_ent->pd_prefill_resp_len);
            rfd_ent->pd_phase = PD_PHASE_PREFILL_DONE;
            PROXY_ENT_UNLOCK(rfd_ent);

            /* Initiate decode phase */
            int dec_rc = pd_initiate_decode(rfd_ent);
            if (dec_rc == PD_DECODE_ANSWERED) {
              /* The prefill leg's reply answered the client: no decode leg,
               * so nothing later on this path records the request. */
              PROXY_ENT_LOCK(rfd_ent);
              proxy_ai_record_completion(rfd_ent);
              PROXY_ENT_UNLOCK(rfd_ent);
            } else if (dec_rc < 0) {
              log_error("Failed to initiate decode — client_fd=%d",
                        rfd_ent->fd);
              atomic_fetch_add(&global_stats.pd_decode_ep_died, 1);
              /* P5-fix: Send 503 (not 502) — decode endpoint unreachable means
               * the P/D backend pool is unavailable, not a proxy protocol error. */
              static const char pd_dec_err[] =
                  "HTTP/1.1 503 Service Unavailable\r\n"
                  "Content-Type: application/json\r\n"
                  "Connection: close\r\n\r\n"
                  "{\"error\":\"pd_pool_unavailable\",\"detail\":\"decode endpoint unreachable\"}";
              /* The client's answer: completed with the status written. */
              proxy_record_local_completion(rfd_ent, 503);
              if (rfd_ent->fd > 0) {
                /* Through SSL_write on a TLS client, never plaintext inside the
                 * TLS stream (T9 fix). */
                sp_raw_status_write(rfd_ent, pd_dec_err, sizeof(pd_dec_err) - 1,
                                    MSG_DONTWAIT | MSG_NOSIGNAL);
              }
              /* Record the decode failure (errorPhase=2) — this call site sent
               * the 503 but never recorded it, so decode-init failures on THIS
               * path were invisible to loxilb_ai_pd_requests_total (found by
               * the LC-6.1 failover leg; the :5937 call site already records). */
              {
                const char *pd_dec_model = proxy_effective_model(rfd_ent);
                int d_kv = (rfd_ent->pd_kv_params_len > 0) ? 1 : 0;
                sp_pd_record(rfd_ent, pd_dec_model, 0, 0, d_kv, 2);
              }
              rfd_ent->pd_phase = PD_PHASE_ERROR;
              pd_cleanup(rfd_ent);
            }
            return 0;
          }
        }
      }
      PROXY_ENT_UNLOCK(rfd_ent);
      return 0; /* Don't forward prefill response to client */
    }

    /* (second half): once the decode phase is live, any bytes still
     * arriving on the PREFILL leg (client rfd slot 0; decode legs start at
     * slot 1) have no legitimate destination — they are the tail of an
     * over-cap prefill response whose completion was forced above. Forwarding
     * them would interleave prefill garbage into the client's decode stream.
     * Discard them. In the contract-conformant flow the prefill backend is
     * idle after its (small, complete) response, so this branch never fires. */
    if (ent->odir == 1 && rfd_ent != NULL &&
        (rfd_ent->pd_phase == PD_PHASE_DECODE_SENDING ||
         rfd_ent->pd_phase == PD_PHASE_DECODE_STREAMING) &&
        rfd_ent->n_rfd > 1 && ent->fd == rfd_ent->rfd[0]) {
      log_debug("[PD_LATE_PREFILL_DISCARD] client_fd=%d prefill_fd=%d len=%zu",
                rfd_ent->fd, ent->fd, len);
      /* Latent lock-leak fix: this early-return previously kept the client
       * pfe write-lock taken at the relay scope above — any later lock
       * attempt on this pfe (relay, teardown) would wedge. Never fired in
       * conformant vLLM flows (prefill idle after its response); made
       * load-bearing by the SGLang drain path landing beside it. */
      PROXY_ENT_UNLOCK(rfd_ent);
      return 0;
    }

    /* Response framing on the CLIENT entry. This sits beside the SSE detector on
     * purpose: both run with rfd_ent's lock held (taken at the relay scope
     * above; every PROXY_ENT_UNLOCK(rfd_ent) between there and here ends an
     * early return), and both only read the bytes being relayed. Keeping the
     * parser state on rfd_ent is what makes it free of the lock-order problem
     * the pd_framing_v2 feed below has, where the state lives on `ent`.
     *
     * Skipped on the legs whose bytes never reach the client, matching the
     * pd_framing_v2 guard: the SGLang drain leg and the P/D prefill leg. */
    if (ent->odir == 1 && len > 0 && rfd_ent &&
        !ent->pd_sg_drain &&
        rfd_ent->pd_phase != PD_PHASE_PREFILL_WAITING) {
      rfd_ent->cresp_payload_observed = 0;
      cresp_feed(rfd_ent, msg, len);
    }

    /* The HTTP_RESPONSE parser observes header fragments and dechunked body.
     * The raw sniff is only a fallback when that observer could not frame. */
    if (ent->odir == 1 && !resp_switched && !rfd_ent->cresp_payload_observed &&
        rfd_ent->sse_mode == 1 && !rfd_ent->sse_active && len > 16) {
      size_t scan = len < 2048 ? len : 2048;
      if (memmem(msg, scan, "Content-Type: text/event-stream", 31) ||
          memmem(msg, scan, "content-type: text/event-stream", 31))
        proxy_sse_activate(rfd_ent);
    }

    /* Token accounting: maintain the response tail window and, for
     * non-streamed JSON bodies, charge the tenant quota as soon as the
     * usage object completes in the window (headers and body usually share
     * one segment, but a split body keeps retrying here per segment). SSE
     * responses charge at the [DONE] terminator below, where the final
     * chunk — the usage carrier under stream_options.include_usage — is
     * already in this same window. result stays NULL on the consume call:
     * a completed response is never interrupted; an exceeded quota denies
     * the NEXT request at the rate-limit gate. */
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0 &&
        rfd_ent->ai_gw_mode && !rfd_ent->usage_consumed && len > 0) {
      if (!rfd_ent->cresp_payload_observed)
        proxy_usage_tail_update(rfd_ent, (const uint8_t *)msg, len);
      if (!rfd_ent->sse_active && rfd_ent->metric_response_status != 0) {
        const pd_dialect_ops_t *uops = proxy_usage_ops(rfd_ent);
        int up = 0, uc = 0;
        if (uops->extract_usage &&
            uops->extract_usage(rfd_ent, rfd_ent->usage_tail,
                                rfd_ent->usage_tail_len, &up, &uc) == 0) {
          rfd_ent->usage_prompt_toks = up;
          rfd_ent->usage_complet_toks = uc;
          char ns_svc_ident[64];
          proxy_pfe_svc_ident(rfd_ent, ns_svc_ident, sizeof(ns_svc_ident));
          llb_ai_token_quota_consume((char *)rfd_ent->tenant_id,
                                     (char *)proxy_effective_model(rfd_ent),
                                     (char *)rfd_ent->auth_user_id,
                                     (char *)rfd_ent->auth_key_id,
                                     ns_svc_ident,
                                     up, uc, 0,
                                     (int)rfd_ent->usage_reserved_toks,
                                     rfd_ent->usage_res_epoch,
                                     (char *)proxy_request_id(rfd_ent),
                                     notify_worker_id(),
                                     (int)rfd_ent->auth_src,
                                     (char *)rfd_ent->auth_net_identity,
                                     NULL, proxy_request_corr(rfd_ent));
          /* Settled: the admission claim is spent. Zero it so no later
           * consume on this connection can release it a second time. */
          rfd_ent->usage_reserved_toks = 0;
          rfd_ent->usage_res_epoch = 0;
          rfd_ent->usage_consumed = 1;
          /* The counts are in hand, so the completion record is written here
           * rather than back at the response headers: charge, then record,
           * with one set of numbers between them. */
          proxy_ai_record_completion(rfd_ent);
          log_debug("[AI_TOKENS] client_fd=%d prompt=%d completion=%d (non-stream)",
                   rfd_ent->fd, up, uc);
        }
      }
    }

    /* Record non-SSE AI-Gateway responses into loxilb_ai_requests_total.
     * The SSE path records at its [DONE] terminator; a plain-JSON response —
     * the common error shape (OpenAI-compatible backends return errors as JSON
     * even for streaming requests), and non-streamed 200s — never reaches it, so
     * the AI request/error-ratio metrics were otherwise blind to it. Once this
     * backend packet carries a complete response header block ("\r\n\r\n") and
     * the SSE sniff above did NOT activate a stream, record the request exactly
     * once. metric_ai_recorded guards against the [DONE] path (which also sets
     * it) and against re-firing on later packets of the same response; status +
     * TTFB latency were captured by the L7-metrics block above.
     *
     * A SUCCESSFUL response is recorded at its settle instead, not here: its
     * usage object may still be in a later segment, and a record written
     * before the counts are read would report nothing spent for a request the
     * settle beside it charges in full. If the usage arrived in this same
     * segment the settle above has already recorded it, and the guard below
     * sees it done. If it never arrives, the boundary that proves so — the
     * next request on the connection, or the teardown — records it there.
     *
     * Everything else is recorded here and now, because nothing is waited
     * for: an error carries no usage object by design, which is the common
     * JSON error shape an OpenAI-compatible backend returns even for a
     * streaming request. */
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0 &&
        rfd_ent->ai_gw_mode && !rfd_ent->metric_ai_recorded &&
        !rfd_ent->sse_active && rfd_ent->metric_response_status != 0 &&
        !proxy_status_is_2xx(rfd_ent->metric_response_status) &&
        memmem(msg, len, "\r\n\r\n", 4) != NULL) {
      proxy_ai_record_completion(rfd_ent);
      log_debug("[AI_NONSSE_RECORDED] client_fd=%d backend_fd=%d model=%s status=%u",
               rfd_ent->fd, ent->fd, proxy_effective_model(rfd_ent),
               (unsigned)rfd_ent->metric_response_status);
    }

    /* C-5: data:[DONE]\n\n scanner — TCP-fragmentation-safe detection of the
     * OpenAI SSE stream terminator using a 20-byte sliding tail buffer.
     *
     * On each chunk, sse_tail holds the last PROXY_SSE_TAIL_LEN bytes of the
     * previous chunk. We concatenate tail+new_tail into a window and search
     * that window, guaranteeing detection even when the terminator spans two
     * consecutive TCP segments. */
#define PROXY_SSE_DONE_STR1  "data:[DONE]\n\n"
#define PROXY_SSE_DONE_LEN1  13   /* strlen("data:[DONE]\n\n") */
#define PROXY_SSE_DONE_STR2  "data: [DONE]\n\n"
#define PROXY_SSE_DONE_LEN2  14   /* strlen("data: [DONE]\n\n") */
#define PROXY_SSE_TAIL_KEEP  20   /* must be >= max(DONE_LEN1, DONE_LEN2) = 14 */

    if (ent->odir == 1 && rfd_ent->sse_active == 1 &&
        rfd_ent->stream_end_ts == 0 && len > 0) {
      /* refresh the backend-idle clock on every relayed decode byte.
       * The graceful-[DONE] safety-net reaper (sockproxy_health.c) measures idle
       * from THIS timestamp, so a stream that is still producing tokens — however
       * slowly — keeps pushing its reap deadline out and is never truncated; only a
       * stream whose backend has gone genuinely silent (vLLM dropped its [DONE])
       * crosses the cap. */
      rfd_ent->pd_last_decode_ts = time(NULL);

      /* Estimate net: count relayed SSE data-object chunks ("data:" whose
       * value opens with '{' — [DONE] never matches). At the OpenAI
       * streaming convention of one content delta per chunk this
       * approximates completion tokens; used only when the final usage
       * object never materializes. A "data:" split across two TCP
       * segments undercounts by one — acceptable for a backstop. */
      {
        const uint8_t *ev_p = (const uint8_t *)msg;
        size_t ev_left = len;
        const uint8_t *ev_hit;
        uint32_t sse_events_before = rfd_ent->usage_sse_events;
        while ((ev_hit = memmem(ev_p, ev_left, "data:", 5)) != NULL) {
          const uint8_t *ev_v = ev_hit + 5;
          const uint8_t *ev_end = (const uint8_t *)msg + len;
          while (ev_v < ev_end && (*ev_v == ' ' || *ev_v == '\t'))
            ev_v++;
          if (ev_v < ev_end && *ev_v == '{')
            rfd_ent->usage_sse_events++;
          ev_left -= (size_t)(ev_hit + 5 - ev_p);
          ev_p = ev_hit + 5;
        }
        if (sse_events_before == 0 && rfd_ent->usage_sse_events > 0)
          sp_fc_ttft_first_event(rfd_ent);
      }

      uint8_t window[PROXY_SSE_TAIL_KEEP * 2];
      uint8_t old_len = rfd_ent->sse_tail_len;
      uint8_t new_len = (len < PROXY_SSE_TAIL_KEEP) ? (uint8_t)len
                                                     : PROXY_SSE_TAIL_KEEP;

      /* Build overlap window from previous tail and new data tail. */
      memcpy(window, rfd_ent->sse_tail, old_len);
      memcpy(window + old_len,
             (const uint8_t *)msg + (len - new_len),
             new_len);
      size_t window_len = (size_t)old_len + new_len;

      /* Advance sliding tail to new data. */
      rfd_ent->sse_tail_len = new_len;
      memcpy(rfd_ent->sse_tail,
             (const uint8_t *)msg + (len - new_len),
             new_len);

      if (rfd_ent->cresp_sse.done ||
          memmem(window, window_len, PROXY_SSE_DONE_STR1, PROXY_SSE_DONE_LEN1) ||
          memmem(window, window_len, PROXY_SSE_DONE_STR2, PROXY_SSE_DONE_LEN2) ||
          memmem(msg,    len,        PROXY_SSE_DONE_STR1, PROXY_SSE_DONE_LEN1) ||
          memmem(msg,    len,        PROXY_SSE_DONE_STR2, PROXY_SSE_DONE_LEN2)) {
        /* The EPP hears the end of a stream at its terminator; the framed
         * completion that may follow reports nothing more (once per sid). */
        epp_report_resp_eos(rfd_ent);
        /* Step 1: Record stream end timestamp */
        rfd_ent->stream_end_ts = time(NULL);
        /* Step 2: Compute latency from the CLOCK_MONOTONIC activation stamp.
         * Clamped to >= 1 ms: the Go side treats latency_ms <= 0 as "unknown"
         * and skips the histogram Observe, which would silently drop every
         * sub-millisecond completion. */
        int64_t latency_ms = 1;
        {
          struct timespec _sse_ts;
          clock_gettime(CLOCK_MONOTONIC, &_sse_ts);
          uint64_t _sse_now_ns = (uint64_t)_sse_ts.tv_sec * 1000000000ULL +
                                 (uint64_t)_sse_ts.tv_nsec;
          if (rfd_ent->stream_start_mono_ns > 0 &&
              _sse_now_ns > rfd_ent->stream_start_mono_ns) {
            int64_t _sse_delta_ms =
                (int64_t)((_sse_now_ns - rfd_ent->stream_start_mono_ns) / 1000000ULL);
            if (_sse_delta_ms > latency_ms) {
              latency_ms = _sse_delta_ms;
            }
          }
        }

        const char *sse_model = proxy_effective_model(rfd_ent);
        const char *sse_tenant = rfd_ent->tenant_id;

        /* Step 3: Record token consumption. The final pre-[DONE] chunk —
         * the usage carrier when the client requested
         * stream_options.include_usage — sits in the usage tail window
         * maintained on the relay path above; extract through the engine
         * dialect and charge the tenant quota. Counts stay 0 when the
         * client omitted the flag (no usage chunk to read).
         * Pass NULL for result — the current response is complete and
         * must NOT be interrupted; an exceeded quota denies the NEXT
         * request at the rate-limit gate. */
        int sse_tok_p = rfd_ent->usage_prompt_toks;
        int sse_tok_c = rfd_ent->usage_complet_toks;
        int sse_estimated = 0;
        if (!rfd_ent->usage_consumed) {
          const pd_dialect_ops_t *sse_uops = proxy_usage_ops(rfd_ent);
          if (sse_uops->extract_usage &&
              sse_uops->extract_usage(rfd_ent, rfd_ent->usage_tail,
                                      rfd_ent->usage_tail_len,
                                      &sse_tok_p, &sse_tok_c) == 0) {
            rfd_ent->usage_prompt_toks = sse_tok_p;
            rfd_ent->usage_complet_toks = sse_tok_c;
            log_debug("[AI_TOKENS] client_fd=%d prompt=%d completion=%d (stream)",
                     rfd_ent->fd, sse_tok_p, sse_tok_c);
          } else {
            /* No usage object despite the request-side include_usage
             * inject (chunked/oversize body skipped it, or the engine
             * dropped the final chunk) — fall back to the estimate net so
             * the stream is not free. */
            sse_tok_p = (int)rfd_ent->usage_est_prompt;
            sse_tok_c = (int)rfd_ent->usage_sse_events;
            sse_estimated = (sse_tok_p + sse_tok_c) > 0;
            rfd_ent->usage_prompt_toks = sse_tok_p;
            rfd_ent->usage_complet_toks = sse_tok_c;
            log_debug("[AI_TOKENS] client_fd=%d no usage in final chunk — "
                     "estimated prompt=%d completion=%d",
                     rfd_ent->fd, sse_tok_p, sse_tok_c);
          }
          rfd_ent->usage_consumed = 1;
        }
        char sse_svc_ident[64];
        proxy_pfe_svc_ident(rfd_ent, sse_svc_ident, sizeof(sse_svc_ident));
        llb_ai_token_quota_consume((char *)sse_tenant, (char *)sse_model,
                                   (char *)rfd_ent->auth_user_id,
                                   (char *)rfd_ent->auth_key_id,
                                   sse_svc_ident,
                                   sse_tok_p, sse_tok_c, sse_estimated,
                                   (int)rfd_ent->usage_reserved_toks,
                                   rfd_ent->usage_res_epoch,
                                   (char *)proxy_request_id(rfd_ent),
                                   notify_worker_id(),
                                   (int)rfd_ent->auth_src,
                                   (char *)rfd_ent->auth_net_identity, NULL,
                                   proxy_request_corr(rfd_ent));
        /* Settled: zero the claim so a spurious second [DONE] or a later
         * non-stream consume on this connection cannot double-release. */
        rfd_ent->usage_reserved_toks = 0;
        rfd_ent->usage_res_epoch = 0;
        /* Step 4: End SSE stream gauge */
        llb_ai_stream_end("", (char *)sse_model);
        /* Step 5: Record request metrics. Status comes from the backend
         * response status line captured by the L7-metrics block above; an
         * active SSE stream implies the headers were seen, but fall back to
         * 200 defensively if the capture missed. */
        int sse_status = rfd_ent->metric_response_status > 0
                             ? (int)rfd_ent->metric_response_status
                             : 200;
        char sse_rec_svc_ident[64];
        proxy_pfe_svc_ident(rfd_ent, sse_rec_svc_ident, sizeof(sse_rec_svc_ident));
        llb_ai_record_request((char *)sse_tenant, (char *)sse_model, sse_status,
                              latency_ms, sse_tok_p, sse_tok_c, 0, 0, "",
                              (char *)proxy_request_id(rfd_ent),
                              (char *)rfd_ent->auth_user_id,
                              (char *)rfd_ent->auth_key_id,
                              sse_rec_svc_ident, 1, notify_worker_id(),
                              (char *)rfd_ent->l7_peer_ip,
                              (char *)proxy_origin_ip(rfd_ent),
                              (int)proxy_origin_trusted_hops(rfd_ent),
                              (int)rfd_ent->auth_src,
                              (char *)rfd_ent->auth_net_identity,
                              (int)rfd_ent->adm_priority,
                              AI_GW_CLASS_INFO(rfd_ent->adm_class_set,
                                               rfd_ent->adm_class,
                                               rfd_ent->adm_objective_denied,
                                               rfd_ent->adm_hint_not_applied),
                              (char *)rfd_ent->adm_objective,
                              proxy_request_corr(rfd_ent));
        rfd_ent->metric_ai_recorded = 1;   // mark counted so the non-SSE recorder below won't double-count
        fc_permit_release(&rfd_ent->fc);  /* the stream ended: its capacity unit goes back */
        log_debug("[SSE_DONE] client_fd=%d backend_fd=%d model=%s latency_ms=%lld",
                 rfd_ent->fd, ent->fd, sse_model, (long long)latency_ms);
        /* Step 6: Reset sse_active AFTER llb_ai_stream_end (idempotent)
 * to signal stream lifecycle complete */
        rfd_ent->sse_active = 0;

        /* P/D flow complete — decode stream finished */
        if (rfd_ent->pd_phase == PD_PHASE_DECODE_STREAMING) {
          rfd_ent->pd_phase = PD_PHASE_COMPLETE;
          /* Record P/D metrics before cleanup clears timestamps */
          {
            struct timespec _pdts;
            clock_gettime(CLOCK_MONOTONIC, &_pdts);
            uint64_t pd_now_ns = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                                 (uint64_t)_pdts.tv_nsec;
            int64_t prefill_ms = 0, decode_ms = 0;
            if (rfd_ent->pd_prefill_start_ns > 0 &&
                rfd_ent->pd_decode_start_ns > 0) {
              prefill_ms = (int64_t)((rfd_ent->pd_decode_start_ns -
                                      rfd_ent->pd_prefill_start_ns) / 1000000ULL);
            }
            if (rfd_ent->pd_decode_start_ns > 0) {
              decode_ms = (int64_t)((pd_now_ns -
                                     rfd_ent->pd_decode_start_ns) / 1000000ULL);
            }
            int pd_kv = (rfd_ent->pd_kv_params_len > 0) ? 1 : 0;
            sp_pd_record(rfd_ent, sse_model, prefill_ms, decode_ms, pd_kv, 0);
          }
          log_debug("P/D flow complete — client_fd=%d backend_fd=%d",
                   rfd_ent->fd, ent->fd);
          pd_cleanup(rfd_ent);
        }
      }
    }

    /* Non-SSE decode completion — detect via Content-Length tracking.
     * The [DONE] scanner above handles streaming (SSE) decode responses.
     * For non-streaming decode (stream=false), the backend returns a complete
     * JSON response with Content-Length.  HTTP keep-alive means the EOF path
     * never fires, so we track body bytes here and call llb_ai_pd_record once
     * the full body has been forwarded to the client. */
    if (ent->odir == 1 &&
        rfd_ent->pd_phase == PD_PHASE_DECODE_SENDING &&
        !rfd_ent->sse_active) {
      if (len > 0) {
        /* Universal decode-activity stamp: (a) the zero-byte
         * discriminator at the decode-EOF site (pd_last_decode_ts == 0 ⇒ the
         * decode leg died before ONE response byte was relayed), and (b)
         * extends the idle-based reaper basis (F-GPU-6) to non-SSE decode
         * responses — the SSE path stamps in the [DONE] scanner. */
        rfd_ent->pd_last_decode_ts = time(NULL);
      }
      if (rfd_ent->pd_decode_content_length == 0 && len > 16) {
        /* First packet — extract Content-Length and count body bytes */
        const uint8_t *cl_pos = memmem(msg, len < 2048 ? len : 2048,
                                       "Content-Length: ", 16);
        if (!cl_pos) {
          cl_pos = memmem(msg, len < 2048 ? len : 2048,
                          "content-length: ", 16);
        }
        if (cl_pos) {
          rfd_ent->pd_decode_content_length = (size_t)atol((const char *)cl_pos + 16);
          const uint8_t *hdr_end = memmem(msg, len, "\r\n\r\n", 4);
          if (hdr_end) {
            size_t hdr_len = (size_t)(hdr_end + 4 - (const uint8_t *)msg);
            rfd_ent->pd_decode_bytes_received +=
                (len > hdr_len) ? (len - hdr_len) : 0;
          }
        }
      } else if (rfd_ent->pd_decode_content_length > 0) {
        rfd_ent->pd_decode_bytes_received += len;
      }

      /* T3: chunked / CL-less non-SSE decode completion. When the decode
       * response has no Content-Length (chunked transfer-coding), the
       * Content-Length tracking above never fires.
       *
       * This !sse_active branch is also the completion detector for a stream
       * that was never activated. It used to be reached under load by the
       * fragmented-"Content-Type" stall: the single-read sniff missed a header
       * block split across reads. That is no longer how a stream is
       * recognised. The response framer gathers each header across reads and
       * activates the stream at its headers (cresp_on_headers_complete); the
       * raw sniff runs only for a response the framer could not frame. What
       * still reaches here with an event stream is such a response (a
       * malformed backend reply), or a stream on a rule without stream
       * handling.
       *
       * Either way the terminator ("data: [DONE]\n\n" or the chunked
       * "0\r\n\r\n") can be split across two reads, and a scan of the current
       * read alone missed it: the decode leg stalled until a reaper took it.
       * pd_scan_msg_end_window() keeps a sliding tail in sse_tail, which is
       * idle on this branch because sse_active == 0. The SSE [DONE] scanner is
       * gated on sse_active == 1, so the two are mutually exclusive and never
       * both complete a request. Completion is thereby decoupled from
       * sse_active, which remains the metrics/gauge signal only. */
      int pd_decode_chunked_done =
          (rfd_ent->pd_decode_content_length == 0) &&
          pd_scan_msg_end_window(rfd_ent->sse_tail, &rfd_ent->sse_tail_len,
                                 (const uint8_t *)msg, len);

      if (pd_decode_chunked_done ||
          (rfd_ent->pd_decode_content_length > 0 &&
           rfd_ent->pd_decode_bytes_received >= rfd_ent->pd_decode_content_length)) {
        /* Non-SSE decode response fully received — record P/D metrics */
        struct timespec _pdts;
        clock_gettime(CLOCK_MONOTONIC, &_pdts);
        uint64_t pd_now_ns = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                             (uint64_t)_pdts.tv_nsec;
        int64_t prefill_ms = 0, decode_ms = 0;
        if (rfd_ent->pd_prefill_start_ns > 0 &&
            rfd_ent->pd_decode_start_ns > 0) {
          prefill_ms = (int64_t)((rfd_ent->pd_decode_start_ns -
                                  rfd_ent->pd_prefill_start_ns) / 1000000ULL);
        }
        if (rfd_ent->pd_decode_start_ns > 0) {
          decode_ms = (int64_t)((pd_now_ns -
                                 rfd_ent->pd_decode_start_ns) / 1000000ULL);
        }
        int pd_kv = (rfd_ent->pd_kv_params_len > 0) ? 1 : 0;
        const char *ns_model = proxy_effective_model(rfd_ent);
        sp_pd_record(rfd_ent, ns_model, prefill_ms, decode_ms, pd_kv,
                         pd_decode_error_phase(rfd_ent->metric_response_status));
        rfd_ent->pd_phase = PD_PHASE_COMPLETE;
        /* The disaggregated response is complete: its capacity units go back
         * here, not at the teardown of a connection that may stay open. */
        fc_permit_release(&rfd_ent->fc);
        pd_cleanup(rfd_ent);
      }
    }

    // Rewrite Location header in HTTP responses (backend→client) when client is HTTPS
    // SKIP for chunked responses to prevent buffer corruption from scanning binary chunk data
    // Only apply when forwarding FROM backend (ent->odir=1) TO client (rfd_ent->odir=0)
    // P7 FIX: Check chunked flag on SOURCE (backend/ent), not target (client/rfd_ent)

    if (!resp_switched && !ent->is_chunked_response && ent->odir == 1 &&
        rfd_ent->odir == 0) {

      ssize_t new_len = rewrite_location_header((uint8_t *)msg, len, SP_SOCK_MSG_LEN,
                                                 rfd_ent->ssl != NULL);
      if (new_len < 0) {
        log_error("Failed to rewrite Location header for fd=%d->%d", ent->fd, rfd_ent->fd);
        PROXY_ENT_UNLOCK(rfd_ent);
        return -1;
      }
      if (new_len != len) {
        log_debug("[REWRITE_MODIFIED] fd=%d: Changed len from %zu to %zd", rfd_ent->fd, len, new_len);
      }
      len = new_len;

      /* NEW L7-gated stateless HTTP_COOKIE
       * Set-Cookie injection on the backend→client response. Mints the opaque
       * keyed-HMAC token of the backend THIS request was routed to (rfd_ent->epv
       * / ep_num) and splices a fixed-name Set-Cookie (Path=/; HttpOnly; Secure
       * iff HTTPS). Pure no-op unless the matched route's cookie_persist is set
       * (l7_cookie_persist_active gates inside) — AI peer / non-cookie listeners
 * are byte-for-byte unchanged. Nothing stored on proxy_fd_ent
 * the token IS the binding, so affinity survives HA failover. */
      len = l7_inject_set_cookie_h1(rfd_ent, (uint8_t *)msg, len, SP_SOCK_MSG_LEN,
                                    rfd_ent->ssl != NULL);

      /* (RFC 6797): HSTS response injection on the
       * SAME backend→client response seam. Synthesizes Strict-Transport-Security
       * from the proxy_arg HSTS scalars and splices it, gated strictly on
       * have_ssl && has_l7_policy && hsts_max_age>0 (the gate lives inside
       * l7_inject_hsts_h1). Pure no-op for plain-HTTP / AI / un-configured
 * listeners — byte-for-byte unchanged. */
      len = l7_inject_hsts_h1(rfd_ent, (uint8_t *)msg, len, SP_SOCK_MSG_LEN);
    }
    /* A backend's X-Loxilb-Refusal-* does not leave any service, and its
     * X-Api-Key does not leave one that declares api_key_auth. Same legs as
     * the response framer that marks the read; the key strip clears the
     * mark, so it runs second. */
    if (ent->odir == 1 && rfd_ent && rfd_ent->odir == 0 && !ent->pd_sg_drain &&
        rfd_ent->pd_phase != PD_PHASE_PREFILL_WAITING) {
      len = sp_resp_strip_refusal_mark(rfd_ent, (uint8_t *)msg, len);
      len = sp_resp_strip_api_key(rfd_ent, (uint8_t *)msg, len);
    }

    /* The admission headers and the class headers on the admitted
     * response's head. Not on the seam above: a chunked or event-stream
     * response is marked chunked by this very read, and its head is still
     * whole text here; only the head is touched and the chunks after it are
     * moved as they are. A prefill leg's answer and a drain leg never reach
     * the client.
     *
     * A head the backend sent in more than one read is kept until it is
     * whole (sockproxy_resp_head.h), at most SP_RESP_HEAD_ASSEMBLE_MAX
     * bytes of it: the two helpers see one head, and the values are those
     * of the read that completed it. The kept head leaves through the
     * transmit cache, and whatever followed it in this read goes behind it
     * by the FIFO rule below: nothing is sent directly past a cache that
     * holds bytes. Everything above this point has seen each read once, as
     * it came; only what is sent to the client waits. */
    if (ent->odir == 1 && rfd_ent->odir == 0 &&
        (rfd_ent->fc_expose_pending || rfd_ent->class_expose_pending ||
         rfd_ent->resp_head.len > 0) &&
        !ent->pd_sg_drain && rfd_ent->pd_phase != PD_PHASE_PREFILL_WAITING) {
      sp_resp_expose_t xp = {
        .fc_pending = &rfd_ent->fc_expose_pending,
        .class_pending = &rfd_ent->class_expose_pending,
        .fc_x = fc_x,
        .fc_v = &fc_xv,
        .objective = rfd_ent->adm_objective,
        .priority_class = rfd_ent->adm_class,
        .requested = rfd_ent->adm_objective_denied ? rfd_ent->adm_objective_req : NULL,
        .strip = proxy_resp_head_strip,
      };
      int skipped = 0;

      if (rfd_ent->resp_head.len == 0 && !rfd_ent->class_expose_pending && !fc_x) {
        /* Nothing would be written (no executing permit on a pool that
         * exposes): the flag goes, the read is not looked at. */
        len = sp_resp_expose_apply(&xp, (uint8_t *)msg, len, SP_SOCK_MSG_LEN, &skipped);
      } else {
        size_t rh_off = 0;
        enum sp_resp_head_res rh =
            sp_resp_head_relay(&rfd_ent->resp_head, &xp, (uint8_t *)msg, &len,
                               SP_SOCK_MSG_LEN, &rh_off, proxy_resp_head_emit,
                               rfd_ent, &skipped);

        if (rh == SP_RESP_HEAD_ERR) {
          log_error("[CACHE_FULL] fd=%d: Cannot add the assembled response head, "
                    "closing connection", rfd_ent->fd);
          PROXY_ENT_UNLOCK(rfd_ent);
          return -1;
        }
        if (rh == SP_RESP_HEAD_OVER) {
          if (sp_resp_head_over(&rfd_ent->resp_head)) {
            log_info("[AIGateway] fd=%d admission headers not added: the response "
                     "head came in more than one read and is longer than %d bytes; "
                     "sent as the backend sent it (logged once per connection)",
                     rfd_ent->fd, SP_RESP_HEAD_ASSEMBLE_MAX);
          }
        }
        msg = (uint8_t *)msg + rh_off;
        if (len == 0) {
          /* All of this read is kept, or left with the kept head. */
          if (rfd_ent->cache_head != NULL)
            proxy_xmit_cache(rfd_ent);
          PROXY_ENT_UNLOCK(rfd_ent);
          return 0;
        }
      }
      if (skipped)
        log_debug("[AIGateway] fd=%d admission headers not added: the response "
                  "head has no room", rfd_ent->fd);
    }

    rfd_ent->chunk_seq++;  // Increment sequence for each transmission attempt
    // CRITICAL FIX: Enforce strict FIFO ordering to prevent race condition
    // If cache has ANY data OR is currently being drained, MUST add to cache
    // This prevents out-of-order delivery when:
    // 1. Backend sends chunks rapidly (chunked encoding)
    // 2. Socket becomes ready mid-cache-drain
    // 3. Direct send bypasses cache while old chunks still queued
    // 4. RACE: proxy_xmit_cache() unlocks → new data arrives → direct send
    // Result: Client receives chunks out of order → gzip decode failure
    if (rfd_ent->cache_head != NULL || rfd_ent->cache_draining) {
      // Cache is non-empty or draining - enforce FIFO ordering
      if (proxy_add_xmitcache(rfd_ent, msg, len) < 0) {
        log_error("[CACHE_FULL] fd=%d: Cannot add %zu bytes, closing connection",
                  rfd_ent->fd, len);
        PROXY_ENT_UNLOCK(rfd_ent);
        return -1;
      }

      // Try to drain cache (includes data we just added)
      proxy_xmit_cache(rfd_ent);

      PROXY_ENT_UNLOCK(rfd_ent);
      return 0;
    }

    // Cache is empty - safe to attempt direct send
    n = proxy_xmit_cache(rfd_ent);  // Double-check cache is truly empty
    if (n < 0) {
      // Cache drain failed (socket not ready), add data to cache
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("🔄 [CACHE_ENQUEUE] fd=%d: Socket not ready, caching %zu bytes | "
                "current cache: count=%u, size=%.2f MB, backpressure=%d",
                rfd_ent->fd, len, rfd_ent->cache_count,
                rfd_ent->cache_total_size / (1024.0 * 1024.0),
                rfd_ent->cache_backpressure);
#endif

      if (proxy_add_xmitcache(rfd_ent, msg, len) < 0) {
        // proxy_add_xmitcache() only returns -1 for:
        // 1. Cache entry count limit (PROXY_MAX_CACHE_ENTRIES)
        // 2. Cache MAX size limit (PROXY_MAX_CACHE_SIZE = 16MB)
        // HIGH_WATER (12MB) does NOT return -1, so this is true overflow!
        log_error("[TRY_EPXMIT_OVERFLOW] fd=%d: Cache add failed (TRUE OVERFLOW), "
                  "dropping %zu bytes and CLOSING CONNECTION", rfd_ent->fd, len);

#ifdef HAVE_HTTP_TRACE
        // CRITICAL: Emit REQ_END for cache overflow before closing
        if (rfd_ent->odir == 0 && rfd_ent->root_span_id != 0 && is_tracing_enabled()) {
          uint64_t duration_us = 0;
          if (rfd_ent->req_start_ts > 0) {
            uint64_t now = get_timestamp_ns();
            duration_us = (now - rfd_ent->req_start_ts) / 1000;
          }

          // Set HTTP 507 Insufficient Storage for cache overflow
          rfd_ent->http_status_code = 507;

          log_info("[TRACE_ERROR] fd=%d: Emitting REQ_END with status 507 (cache overflow) duration=%luμs trace=%016lx%016lx",
                   rfd_ent->fd, duration_us, rfd_ent->trace_id_hi, rfd_ent->trace_id_lo);

          emit_trace_event(rfd_ent, LXB_EVENT_REQ_END, duration_us);
          rfd_ent->root_span_id = 0;
        }
#endif

        PROXY_ENT_UNLOCK(rfd_ent);
        return -1;  // Signal connection should be closed
      }
      // Data cached for later retry
      PROXY_ENT_UNLOCK(rfd_ent);
      return 0;
    }

    // Cache drained successfully, try direct send
    if (!rfd_ent->ssl || rfd_ent->ktls_enabled) {
      // Use raw socket I/O for plaintext or kTLS-offloaded connections
      n = send(ent->rfd[sel], msg, len, MSG_DONTWAIT|MSG_NOSIGNAL);

      #ifdef HAVE_PROXY_EXTRA_DEBUG
     if (n <= 0) {
        int send_errno = errno;
        log_error("[XMIT] send(fd=%d, len=%zu) failed: n=%d, errno=%d (%s), ktls=%d",
                 ent->rfd[sel], len, n, send_errno, strerror(send_errno), rfd_ent->ktls_enabled);
      }
      #endif
    } else {
      n = SSL_write(rfd_ent->ssl, msg, len);
      if (n <= 0) {
        /* Read once, before anything can disturb either: the verdict of
         * SSL_get_error depends on the thread's error queue, and the queue
         * is popped only by the one log line that reports it below. */
        int wr_errno = errno;
        int ssl_err = SSL_get_error(rfd_ent->ssl, n);

#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_warn("ssl-write-fail fd=%d: err=%d (%s)", rfd_ent->fd, ssl_err,
                 ssl_err == SSL_ERROR_WANT_WRITE ? "WANT_WRITE" :
                 ssl_err == SSL_ERROR_WANT_READ ? "WANT_READ" : "ERROR");
#endif
        switch (ssl_err) {
          case SSL_ERROR_WANT_WRITE:
            // CRITICAL: SSL has buffered data internally, we MUST retry with same buffer
            // We cannot cache because SSL might have partial data in its internal buffers
            log_trace("ssl-retry fd=%d", rfd_ent->fd);
            if (!sel) {
              // For sel=0 (primary path), we MUST cache to retry later
              // But this might cause issues if SSL has internal state
              if (proxy_add_xmitcache(rfd_ent, msg, len) < 0) {
                log_error("SSL cache full, closing connection (fd=%d)", rfd_ent->fd);

#ifdef HAVE_HTTP_TRACE
                // Emit REQ_END for SSL cache overflow
                if (rfd_ent->odir == 0 && rfd_ent->root_span_id != 0 && is_tracing_enabled()) {
                  uint64_t duration_us = 0;
                  if (rfd_ent->req_start_ts > 0) {
                    uint64_t now = get_timestamp_ns();
                    duration_us = (now - rfd_ent->req_start_ts) / 1000;
                  }
                  rfd_ent->http_status_code = 507;
                  log_info("[TRACE_ERROR] fd=%d: Emitting REQ_END with status 507 (SSL cache full) duration=%luμs",
                           rfd_ent->fd, duration_us);
                  emit_trace_event(rfd_ent, LXB_EVENT_REQ_END, duration_us);
                  rfd_ent->root_span_id = 0;
                }
#endif

                PROXY_ENT_UNLOCK(rfd_ent);
                return -1;
              }

              // CRITICAL FIX: Immediately try to drain cache after adding data
              // This matches the pattern at line 1105 where we always call proxy_xmit_cache()
              // after caching. Without this, data sits in cache until EPOLLOUT fires,
              // causing delays and potential client timeouts.
              proxy_xmit_cache(rfd_ent);
            }

            // Note: notify_add_ent and EPOLLOUT registration now handled by proxy_xmit_cache()
            // if the drain hits WANT_WRITE again. No need to duplicate here.
            PROXY_ENT_UNLOCK(rfd_ent);
            return 0;
          case SSL_ERROR_WANT_READ:
            if (!sel) {
              if (proxy_add_xmitcache(rfd_ent, msg, len) < 0) {
                log_error("SSL cache full, closing connection (fd=%d)", rfd_ent->fd);

#ifdef HAVE_HTTP_TRACE
                // Emit REQ_END for SSL cache overflow (WANT_READ path)
                if (rfd_ent->odir == 0 && rfd_ent->root_span_id != 0 && is_tracing_enabled()) {
                  uint64_t duration_us = 0;
                  if (rfd_ent->req_start_ts > 0) {
                    uint64_t now = get_timestamp_ns();
                    duration_us = (now - rfd_ent->req_start_ts) / 1000;
                  }
                  rfd_ent->http_status_code = 507;
                  log_info("[TRACE_ERROR] fd=%d: Emitting REQ_END with status 507 (SSL cache full) duration=%luμs",
                           rfd_ent->fd, duration_us);
                  emit_trace_event(rfd_ent, LXB_EVENT_REQ_END, duration_us);
                  rfd_ent->root_span_id = 0;
                }
#endif

                PROXY_ENT_UNLOCK(rfd_ent);
                return -1;
              }

              // CRITICAL FIX: Immediately try to drain cache after adding data
              // This matches the pattern at line 1105. Without this, data sits in cache
              // until EPOLLIN fires (for renegotiation), causing unnecessary delays.
              // proxy_xmit_cache() will handle EPOLLIN registration if needed.
              proxy_xmit_cache(rfd_ent);
            }

            // Note: EPOLLIN registration now handled by proxy_xmit_cache() if drain
            // hits WANT_READ again. No need to duplicate here.
            PROXY_ENT_UNLOCK(rfd_ent);
            return 0;
          case SSL_ERROR_SSL:
          case SSL_ERROR_SYSCALL:
          default:
#ifdef HAVE_HTTP_TRACE
            // CRITICAL: Emit REQ_END for SSL errors before closing connection
            // This ensures traces show up in Jaeger for SSL failure scenarios
            if (rfd_ent->odir == 0 && rfd_ent->root_span_id != 0 && is_tracing_enabled()) {
              uint64_t duration_us = 0;
              if (rfd_ent->req_start_ts > 0) {
                uint64_t now = get_timestamp_ns();
                duration_us = (now - rfd_ent->req_start_ts) / 1000;
              }

              // Set HTTP 500 Internal Server Error for SSL failures
              rfd_ent->http_status_code = 500;

              log_info("[TRACE_ERROR] fd=%d: Emitting REQ_END with status 500 (SSL error) duration=%luμs trace=%016lx%016lx",
                       rfd_ent->fd, duration_us, rfd_ent->trace_id_hi, rfd_ent->trace_id_lo);

              emit_trace_event(rfd_ent, LXB_EVENT_REQ_END, duration_us);
              rfd_ent->root_span_id = 0;  // Prevent duplicate emission
            }
#endif

            if (ssl_err != SSL_ERROR_SSL && ssl_err != SSL_ERROR_SYSCALL) {
              SSL_shutdown(rfd_ent->ssl);
              PROXY_ENT_UNLOCK(rfd_ent);
            } else {
              int answered;

              rfd_ent->ssl_err = 1;
              PROXY_ENT_UNLOCK(rfd_ent);
              /* A backend leg that fails here before it answered anything
               * turned the gateway away after the handshake, as a leg that
               * fails on its first read did. The client is answered before
               * its connection is closed, with nothing held and before the
               * log below pops the error queue. */
              answered = proxy_backend_leg_unanswered(rfd_ent, ssl_err,
                                                      "ssl-write", wr_errno);
              if (wr_errno != 0 && ERR_peek_error() == 0) {
                log_error("ssl-error fd=%d: %s", rfd_ent->fd, strerror(wr_errno));
              } else {
                log_error("ssl-error fd=%d: %s", rfd_ent->fd,
                          ERR_error_string(ERR_get_error(), NULL));
              }
              ERR_clear_error();   /* nothing of this failure is left for the next call */
              if (answered == PROXY_LEG_ANSWERED_H2) {
                /* The client's other streams live on: only the leg goes. */
                shutdown(rfd_ent->fd, SHUT_RDWR);
                return -1;
              }
            }
            if (rfd_ent->odir) {
              shutdown(ent->fd, SHUT_RDWR);
            } else {
              shutdown(rfd_ent->fd, SHUT_RDWR);
            }
            return -1;
        }
      }
    }
    if (n != len) {
      if (n > 0) {
        hc_prog_write(rfd_ent);
        sp_hold_progress(rfd_ent);
        pfe_ent_accouting(rfd_ent, n, 1);
        if (!sel) {
          if (proxy_add_xmitcache(rfd_ent, (uint8_t *)(msg) + n, len - n) < 0) {
            log_error("Partial write cache full, closing connection (fd=%d)", rfd_ent->fd);
            PROXY_ENT_UNLOCK(rfd_ent);
            return -1;
          }
        }
        PROXY_ENT_UNLOCK(rfd_ent);
        return 0;
      } else /*if (n <= 0)*/ {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
          if (!sel) {
            if (proxy_add_xmitcache(rfd_ent, msg, len) < 0) {
              log_error("Send retry cache full, closing connection (fd=%d)", rfd_ent->fd);
              PROXY_ENT_UNLOCK(rfd_ent);
              return -1;
            }
          }
          PROXY_ENT_UNLOCK(rfd_ent);
          return 0;
        }
        sp_hold_peer_error(rfd_ent, errno);
        PROXY_ENT_UNLOCK(rfd_ent);
        return -1;
      }
    }

    /* The whole message went out directly, so the cache is empty. */
    hc_prog_write(rfd_ent);
    hc_prog_settled(rfd_ent);
    sp_hold_progress(rfd_ent);
    if (sp_hold_settle(rfd_ent)) {
      shutdown(rfd_ent->fd, SHUT_RDWR);   /* the held client's answer is out */
    } else if (sp_pool_held_end_due(rfd_ent)) {
      shutdown(rfd_ent->fd, SHUT_RDWR);   /* its pool is gone and the owed answer is out */
    } else {
      sp_h1_hold_done(rfd_ent);
    }
    pfe_ent_accouting(rfd_ent, n, 1);
    PROXY_ENT_UNLOCK(rfd_ent);
  }

  return 0;
}

/* proxy_skmap_key_from_fd moved to sockproxy_conn.c */
/* socket utils (setnb, setnodelay, set_opts, server_setup, ssl_connect) moved to sockproxy_conn.c */

/* Session hash, conversation mapping, endpoint selection (proxy_setup_ep__),
 * proxy_conversation_cleanup_thread, proxy_run moved to sockproxy_ep.c */

/* Tier-1 shaper (defined with its control plane further down) */
static void qos_apply_stored_cfg(proxy_map_ent_t *ent);
static void qos_service_teardown(proxy_ent_t *key);
static int qos_park_reader(struct proxy_qos_bucket *b, proxy_fd_ent_t *pfe, int fd);
static int qos_resume_reader(int fd, proxy_fd_ent_t *pfe);
static void sp_fc_apply_rule(proxy_epval_t *tepval, const proxy_arg_t *arg,
                             const proxy_ent_t *key, int created);
static void sp_fc_warm_returning(proxy_epval_t *tepval, const proxy_ent_t *old_eps,
                                 int old_n);
static int sp_fc_wake(int fd, uint64_t gen);

/* Drop a listener node that was never put on the proxy list, with the TLS
 * contexts built for it. The rule's proxy_arg stays with the caller: no
 * context holds it. */
static void
proxy_add_entry_abort(proxy_map_ent_t *node, void *ssl_ctx, void *ssl_epctx)
{
  if (ssl_epctx) {
    SSL_CTX_free(ssl_epctx);
  }
  if (ssl_ctx) {
    SSL_CTX_free(ssl_ctx);
  }
  free(node);
}

/* Give up the listener's reference to a frontend context that is out of
 * service. A handshake that still holds the context keeps it, and with it
 * the client check it was built with (mtls_fe_policy_t), until it ends. */
static void
proxy_frontend_ctx_drop(void *ssl_ctx)
{
  if (!ssl_ctx) {
    return;
  }
  SSL_CTX_free(ssl_ctx);
}

/* Build the frontend TLS context of a listener from the rule's arguments:
 * the certificate, the SNI callback and, when the rule asks for it, client
 * certificate verification (the context keeps its own copy of the name
 * check). NULL when any part cannot be set up; the reason is logged. */
static void *
proxy_frontend_ctx_build(const proxy_ent_t *key, proxy_arg_t *arg)
{
  void *ssl_ctx;

  // thread the rule's proxy_arg so version/cipher
  // pinning is applied to the frontend listener SSL_CTX. arg is byte-for-byte
  // today's behaviour when the TLS-pinning fields are unset (-COMPAT).
  ssl_ctx = proxy_server_ssl_ctx_init(arg);
  if (ssl_ctx == NULL) {
    log_error("sockproxy : %s:%u rule %u frontend TLS context init failed",
        inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
        arg->_id);
    return NULL;
  }

  if (proxy_ssl_cfg_opts(ssl_ctx,
        strcmp(arg->host_url, "") ? arg->host_url : NULL, 0)) {
    log_error("[LB Rule] Failed to load SSL certificates for hostname: '%s'",
              strcmp(arg->host_url, "") ? arg->host_url : "(default)");
    proxy_frontend_ctx_drop(ssl_ctx);
    return NULL;
  }

  // Register SNI callback for dynamic certificate selection (GLOBAL STORE)
  SSL_CTX_set_tlsext_servername_callback((SSL_CTX *)ssl_ctx, sni_servername_callback);
  SSL_CTX_set_tlsext_servername_arg((SSL_CTX *)ssl_ctx, NULL);  // Not used - callback uses global store

#ifdef HAVE_MTLS
  // Configure frontend mTLS (client certificate verification)
  if (arg->frontend_mtls_mode > 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[mTLS] Frontend mTLS enabled in proxy_add_entry");
    log_debug("[mTLS]   mode=%d (1=Optional, 2=Required)", arg->frontend_mtls_mode);
    log_debug("[mTLS]   client_ca_path=%s", arg->client_ca_path[0] ? arg->client_ca_path : "(none)");
    log_debug("[mTLS]   require_client_cn=%d, pattern=%s",
              arg->require_client_cn, arg->client_cn_pattern[0] ? arg->client_cn_pattern : "(none)");
    log_debug("[mTLS]   host_url=%s", strcmp(arg->host_url, "") ? arg->host_url : "(default)");
#endif
    if (mtls_configure_frontend((SSL_CTX *)ssl_ctx, arg) != 0) {
      log_error("[mTLS] Failed to configure frontend mTLS for %s",
                strcmp(arg->host_url, "") ? arg->host_url : "(default)");
      proxy_frontend_ctx_drop(ssl_ctx);
      return NULL;
    }
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[mTLS] Frontend mTLS configured successfully for %s",
              strcmp(arg->host_url, "") ? arg->host_url : "(default)");
    log_debug("[mTLS] Stored the frontend policy in SSL_CTX=%p with index=%d",
              (void*)ssl_ctx, g_ssl_ctx_fe_policy_index);
#endif
  }
#endif
  return ssl_ctx;
}

/* Build the backend TLS context of a listener from the rule's arguments.
 * Only the write modes are set on it: the backend context presents what the
 * rule names, never the listener's default certificate. NULL when it cannot
 * be set up; the reason is logged. */
static void *
proxy_backend_ctx_build(const proxy_ent_t *key, proxy_arg_t *arg)
{
  void *ssl_epctx = proxy_client_ssl_ctx_init(arg);

  if (ssl_epctx == NULL) {
    log_error("sockproxy : %s:%u rule %u backend TLS context init failed",
        inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
        arg->_id);
    return NULL;
  }
  if (proxy_ssl_cfg_modes(ssl_epctx)) {
    log_error("sockproxy : %s:%u rule %u backend TLS context setup failed",
        inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
        arg->_id);
    SSL_CTX_free(ssl_epctx);
    return NULL;
  }
  return ssl_epctx;
}

/* ---- a frontend context taken out of service --------------------------------
 *
 * The accept path loads val.ssl_ctx without PROXY_LOCK, on the listener
 * shard, and takes its own reference (SSL_new) before that shard's next
 * quiescent point. So the listener gives up its reference to a context it
 * replaced after a grace period (sockproxy_qsbr.h). A handshake that took a
 * reference keeps the context, and the client check it was built with,
 * until it ends. */
struct proxy_fectx_reclaim {
  sp_qsbr_work_t work;
  void *ssl_ctx;
};

static void
proxy_fectx_reclaim_run(sp_qsbr_work_t *w)
{
  struct proxy_fectx_reclaim *r = (struct proxy_fectx_reclaim *)w;

  SSL_CTX_free(r->ssl_ctx);
  free(r);
}

/* PROXY_LOCK held. Put nctx (NULL: the listener stops terminating TLS) in
 * service and give up the context it replaces through r, allocated
 * beforehand so that nothing here can fail. r is consumed: freed at once
 * when there was no context to give up. */
static void
proxy_frontend_ctx_swap(proxy_map_ent_t *ent, void *nctx, struct proxy_fectx_reclaim *r)
{
  void *old = ent->val.ssl_ctx;

  if (nctx) {
    SSL_CTX_set_alpn_select_cb(nctx, alpn_select_callback, &ent->val.frontend_protocol_cap);
    SSL_CTX_set_tlsext_servername_arg(nctx, &ent->val.frontend_protocol_cap);
  }
  __atomic_store_n(&ent->val.ssl_ctx, nctx, __ATOMIC_RELEASE);
  if (!old) {
    free(r);
    return;
  }
  r->ssl_ctx = old;
  sp_qsbr_defer(&r->work, proxy_fectx_reclaim_run);
}

/* ---- a listener kept without rules gets a rule again -----------------------
 *
 * Deleting the last pool of a listener keeps the listener (it answers 503) and
 * frees the rule's proxy_arg. The frontend context keeps its own copy of the
 * client check (mtls_fe_policy_t), so the kept listener still verifies client
 * certificates as the deleted rule asked. The rule that comes back, the same
 * one after an endpoint change or another one on the address, brings its own
 * arguments: the listener takes them, and with them a frontend and a backend
 * context built from them. The contexts left over from the deleted rule are
 * not reconfigured: the frontend one verifies what the deleted rule asked
 * for, and the backend one offers the endpoints the protocol and the
 * certificate of the deleted rule.
 *
 * The frontend context taken out of service is given up after a grace period
 * (proxy_frontend_ctx_swap). The backend context goes on the retired list, as
 * it does when a policy is replaced.
 *
 * A listener that has had no rule for SP_HELD_EMPTY_MS has lost its socket too
 * (sockproxy_held_conn.h): the rule that comes back then opens another one. */
struct proxy_takeover {
  void *ssl_ctx;                      /* NULL: the rule does not terminate TLS */
  struct fetls_installed fe_tls;      /* what ssl_ctx verifies clients with */
  struct proxy_fectx_reclaim *fe_reclaim; /* gives up the frontend context in service */
  void *ssl_epctx;                    /* NULL: the rule does not re-encrypt */
  struct proxy_retired_ctx *retire;   /* holds the backend context in service */
  int lsd;                            /* 0: no socket opened */
};

static void
proxy_takeover_drop(struct proxy_takeover *t)
{
  proxy_frontend_ctx_drop(t->ssl_ctx);
  free(t->fe_reclaim);
  if (t->ssl_epctx) {
    SSL_CTX_free(t->ssl_epctx);
  }
  free(t->retire);
  if (t->lsd > 0) {
    close(t->lsd);
  }
  memset(t, 0, sizeof(*t));
}

/* Everything that can fail, before anything of the listener is touched. */
static int
proxy_takeover_prepare(proxy_map_ent_t *ent, proxy_arg_t *arg, struct proxy_takeover *t)
{
  memset(t, 0, sizeof(*t));
  if (ent->val.ssl_ctx) {
    t->fe_reclaim = calloc(1, sizeof(*t->fe_reclaim));
    if (!t->fe_reclaim) {
      return -ENOMEM;
    }
  }
  if (ent->val.ssl_epctx) {
    t->retire = calloc(1, sizeof(*t->retire));
    if (!t->retire) {
      proxy_takeover_drop(t);
      return -ENOMEM;
    }
  }
  if (arg->have_ssl) {
#ifdef HAVE_MTLS
    mtls_frontend_installed(arg, &t->fe_tls);
#endif
    t->ssl_ctx = proxy_frontend_ctx_build(&ent->key, arg);
    if (t->ssl_ctx == NULL) {
      proxy_takeover_drop(t);
      return PROXY_ADD_ETLS;
    }
  }
  if (arg->have_epssl) {
    t->ssl_epctx = proxy_backend_ctx_build(&ent->key, arg);
    if (t->ssl_epctx == NULL) {
      proxy_takeover_drop(t);
      return PROXY_ADD_ETLS;
    }
  }
  if (ent->val.main_fd <= 0) {
    t->lsd = proxy_sock_init(ent->key.xip, ent->key.xport, ent->key.protocol,
                             arg->ha_listener_freebind);
    if (t->lsd <= 0) {
      log_error("sockproxy : %s:%u sock-init failed",
          inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport));
      proxy_takeover_drop(t);
      return -1;
    }
  }
  return 0;
}

/* PROXY_LOCK held. The socket that prepare opened, if it opened one, goes into
 * service: its entry is linked, registered and counted as in proxy_add_entry.
 * On a failure the socket is still the takeover's, whose drop closes it. */
static int
proxy_listener_reopen(proxy_map_ent_t *ent, proxy_arg_t *arg, struct proxy_takeover *t)
{
  proxy_fd_ent_t *fd_ctx;

  if (t->lsd <= 0) {
    return 0;
  }
  fd_ctx = pfe_alloc();
  if (fd_ctx == NULL) {
    return -ENOMEM;
  }
  fd_ctx->head = ent;
  proxy_fdlist_link(ent, fd_ctx, "listener");
  fd_ctx->stype = PROXY_SOCK_LISTEN;
  fd_ctx->fd = t->lsd;
  fd_ctx->seltype = arg->select;
  if (arg->affinity_type > PROXY_AFFINITY_NONE) {
    fd_ctx->seltype = PROXY_SEL_STICKY;
  }
  if (notify_add_ent_listener(proxy_struct->ns, t->lsd, NOTI_TYPE_IN|NOTI_TYPE_HUP,
                              fd_ctx, fd_ctx->gen)) {
    log_error("sockproxy : %s:%u notify failed",
        inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport));
    proxy_reset_fd_list(ent, fd_ctx);
    fd_ctx->head = NULL;
    pfe_recycle(fd_ctx);
    return -1;
  }
  fd_ctx->used++;
  ent->val.main_fd = t->lsd;
  t->lsd = 0;
  return 0;
}

static void
proxy_listener_revive(proxy_map_ent_t *ent, proxy_arg_t *arg, struct proxy_takeover *t)
{
  void *old = ent->val.ssl_ctx;
  void *nctx = t->ssl_ctx;
  int client_cert_mode = 0;

#ifdef HAVE_MTLS
  client_cert_mode = arg->frontend_mtls_mode;
#endif

  if (t->retire) {
    t->retire->ctx = ent->val.ssl_epctx;
    t->retire->next = ent->val.ssl_epctx_retired;
    ent->val.ssl_epctx_retired = t->retire;
    ent->val.be_tls_gen++;
  }
  __atomic_store_n(&ent->val.ssl_epctx, t->ssl_epctx, __ATOMIC_RELEASE);
#ifdef HAVE_MTLS
  memset(&ent->val.be_tls, 0, sizeof(ent->val.be_tls));
  if (t->ssl_epctx) {
    mtls_backend_installed(arg, &ent->val.be_tls);
  }
#endif

  /* Modern MCP has a protocol bridge; keep both leg capabilities explicit. */
  ent->val.backend_protocol_cap = arg->backend_protocol_cap;
  ent->val.frontend_protocol_cap = arg->mcp_stateless ? 2 : arg->backend_protocol_cap;
  proxy_frontend_ctx_swap(ent, nctx, t->fe_reclaim);
  ent->val.fe_tls = t->fe_tls;
  if (old) {
    ent->val.fe_tls_gen++;
  }
  ent->val.have_ssl = arg->have_ssl;
  ent->arg_ptr = arg;
  log_info("sockproxy : %s:%u rule %u takes over the kept listener: frontend TLS %s, "
           "client certificate mode %d, backend TLS %s",
           inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
           arg->_id, nctx ? "context built" : "off", client_cert_mode,
           t->ssl_epctx ? "context built" : "off");
  memset(t, 0, sizeof(*t));
}

int
proxy_leg_tls_stale(const proxy_map_ent_t *ent, const proxy_fd_ent_t *bpfe)
{
  if (!ent || !bpfe || !bpfe->ssl) {
    return 0;
  }
  return (void *)SSL_get_SSL_CTX((SSL *)bpfe->ssl) != proxy_ent_epctx(ent);
}

/* ---- client connections made under a replaced backend TLS policy -----------
 *
 * A replaced policy reaches a connection when its backend leg is dialled, and
 * a relayed HTTP/1.1 client keeps the leg it has for as long as it stays
 * connected: nothing on that path looks at a request to decide where it goes.
 * So the client connection is ended instead, at a point where that costs the
 * client a reconnect and nothing else: when every request it sent has been
 * answered. A connection that never reaches that point (an answer that does
 * not end, or one this side cannot frame) is ended when the bound is up.
 *
 * Not for an HTTP/2 client or an AI-gateway rule: both decide per request,
 * and move a request to a new leg when the one they hold is stale. */
#define BETLS_DRAIN_BOUND_MS 30000ull
/* The pass runs until this time: one bound after the last replacement, and a
 * little more so that the pass that enforces the bound is still due. */
#define BETLS_DRAIN_TAIL_MS 5000ull
static _Atomic uint64_t betls_drain_until_ms;

#ifdef HAVE_MTLS
/* PROXY_LOCK held, by the replacement itself. */
static void
proxy_betls_drain_arm(proxy_map_ent_t *ent)
{
  uint64_t now = proxy_mono_ms();

  ent->val.be_tls_replaced_ms = now ? now : 1;
  atomic_store_explicit(&betls_drain_until_ms,
                        now + BETLS_DRAIN_BOUND_MS + BETLS_DRAIN_TAIL_MS,
                        memory_order_relaxed);
}
#endif

int
proxy_betls_drain_due(void)
{
  return atomic_load_explicit(&betls_drain_until_ms, memory_order_relaxed) != 0;
}

void
proxy_betls_drain_sweep(void)
{
  proxy_map_ent_t *node;
  proxy_fd_ent_t *pfe;
  uint64_t now = proxy_mono_ms();
  uint64_t until = atomic_load_explicit(&betls_drain_until_ms, memory_order_relaxed);

  /* Called with PROXY_LOCK held: entries stay on their list, and a leg's SSL
   * is freed only under it. */
  for (node = proxy_struct->head; node; node = node->next) {
    int over;

    if (!node->val.be_tls_replaced_ms) {
      continue;
    }
    over = now - node->val.be_tls_replaced_ms >= BETLS_DRAIN_BOUND_MS;
    for (pfe = node->val.fdlist; pfe; pfe = pfe->next) {
      proxy_fd_ent_t *leg0;
      int owed;

      if (pfe->odir != 0 || pfe->fd <= 0 || pfe->fd == node->val.main_fd ||
          pfe->h2_session || pfe->ai_gw_mode || pfe->pd_phase != PD_PHASE_NONE) {
        continue;
      }
      /* One load of the leg pointer, as the other 1 Hz passes do. */
      leg0 = __atomic_load_n(&pfe->rfd_ent[0], __ATOMIC_ACQUIRE);
      if (pfe->n_rfd <= 0 || !leg0 || !proxy_leg_tls_stale(node, leg0)) {
        continue;
      }
      owed = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) !=
             atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed);
      if (owed && !over) {
        continue;
      }
      log_info("sockproxy : %s:%u backend TLS policy replaced: closing client fd=%d, "
               "its backend connection was made under an earlier policy (%s)",
               inet_ntoa(*(struct in_addr *)&node->key.xip), ntohs(node->key.xport),
               pfe->fd, owed ? "an answer still owed after the bound" : "no answer owed");
      shutdown(pfe->fd, SHUT_RDWR);
      if (leg0->fd > 0) {
        shutdown(leg0->fd, SHUT_RDWR);
      }
    }
  }
  if (now >= until) {
    /* Not cleared when a replacement moved it meanwhile. */
    atomic_compare_exchange_strong_explicit(&betls_drain_until_ms, &until, 0,
                                            memory_order_relaxed, memory_order_relaxed);
  }
}

#ifdef HAVE_MTLS
/* PROXY_LOCK held. A rule update reached a listener that already serves: when
 * the rule's backend TLS policy, or a certificate file behind it, is not what
 * the listener's context was built from, build the new context and put it in
 * service. The new one is built first; when that fails nothing changes and
 * the listener keeps verifying as before. Connections already made keep the
 * context they were made with; the old context is kept until the listener
 * goes because a connect that loaded it a moment ago may still be using it.
 * Returns 0 or PROXY_ADD_ETLS. */
static int
proxy_listener_epctx_refresh(proxy_map_ent_t *ent, proxy_arg_t *arg)
{
  struct betls_installed want;
  struct proxy_retired_ctx *old;
  void *nctx;

  if (!ent->val.ssl_epctx || !arg->have_epssl) {
    return 0;
  }
  mtls_backend_installed(arg, &want);
  if (betls_installed_same(&ent->val.be_tls, &want)) {
    return 0;
  }
  old = calloc(1, sizeof(*old));
  if (!old) {
    return -ENOMEM;
  }
  nctx = proxy_client_ssl_ctx_init(arg);
  if (nctx == NULL || proxy_ssl_cfg_modes(nctx)) {
    log_error("sockproxy : %s:%u rule %u backend TLS policy not replaced: context init failed, "
              "generation %u stays in service",
              inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
              arg->_id, ent->val.be_tls_gen);
    if (nctx) {
      SSL_CTX_free(nctx);
    }
    free(old);
    return PROXY_ADD_ETLS;
  }
  old->ctx = ent->val.ssl_epctx;
  old->next = ent->val.ssl_epctx_retired;
  ent->val.ssl_epctx_retired = old;
  __atomic_store_n(&ent->val.ssl_epctx, nctx, __ATOMIC_RELEASE);
  ent->val.be_tls = want;
  ent->val.be_tls_gen++;
  proxy_betls_drain_arm(ent);
  log_info("sockproxy : %s:%u rule %u backend TLS policy replaced: generation %u "
           "verify=%d ca id '%s' client id '%s' server name '%s'",
           inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
           arg->_id, ent->val.be_tls_gen, want.verify, want.ca_id, want.client_id,
           want.server_name);
  return 0;
}

/* ---- a client certificate file replaced under the same path -----------------
 *
 * A listener's client certificate policy is the one of the rule that created
 * the listener or took it over (arg_ptr): every rule on the listener agrees
 * with it. A rule update re-reads the files that policy names, never another
 * rule's arguments, which would also bring that rule's default certificate
 * and TLS versions. When the CA or the revocation list is not the file the
 * context read, a context built from the same arguments replaces it.
 * Connections already made, and handshakes under way, keep the context they
 * started on. */
struct proxy_fectx_refresh {
  void *ssl_ctx;                         /* NULL: nothing to replace */
  struct proxy_fectx_reclaim *reclaim;
  struct fetls_installed want;
};

static void
proxy_listener_fectx_abort(struct proxy_fectx_refresh *r)
{
  proxy_frontend_ctx_drop(r->ssl_ctx);
  free(r->reclaim);
  memset(r, 0, sizeof(*r));
}

/* PROXY_LOCK held. Build the replacement, if one is due, before anything of
 * the listener is touched. Returns 0, -ENOMEM or PROXY_ADD_ETLS; on an error
 * the listener goes on verifying as before. */
static int
proxy_listener_fectx_prepare(proxy_map_ent_t *ent, uint32_t rule_id,
                             struct proxy_fectx_refresh *r)
{
  memset(r, 0, sizeof(*r));
  if (!ent->val.ssl_ctx || !ent->arg_ptr) {
    return 0;
  }
  mtls_frontend_installed(ent->arg_ptr, &r->want);
  if (fetls_installed_same(&ent->val.fe_tls, &r->want)) {
    return 0;
  }
  r->reclaim = calloc(1, sizeof(*r->reclaim));
  if (!r->reclaim) {
    return -ENOMEM;
  }
  r->ssl_ctx = proxy_frontend_ctx_build(&ent->key, ent->arg_ptr);
  if (r->ssl_ctx == NULL) {
    log_error("sockproxy : %s:%u rule %u client certificate policy not replaced: "
              "context init failed, generation %u stays in service",
              inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
              rule_id, ent->val.fe_tls_gen);
    proxy_listener_fectx_abort(r);
    return PROXY_ADD_ETLS;
  }
  return 0;
}

/* PROXY_LOCK held. Put a prepared replacement in service; cannot fail. */
static void
proxy_listener_fectx_commit(proxy_map_ent_t *ent, uint32_t rule_id,
                            struct proxy_fectx_refresh *r)
{
  if (!r->ssl_ctx) {
    return;
  }
  proxy_frontend_ctx_swap(ent, r->ssl_ctx, r->reclaim);
  ent->val.fe_tls = r->want;
  ent->val.fe_tls_gen++;
  log_info("sockproxy : %s:%u rule %u client certificate policy reloaded: generation %u "
           "mode %u CA '%s' CRL %s",
           inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
           rule_id, ent->val.fe_tls_gen, r->want.mode, r->want.ca_path,
           r->want.fp[FETLS_FP_CRL].ino ? "loaded" : "none");
  memset(r, 0, sizeof(*r));
}

/* PROXY_LOCK held. Both legs' replacements are built before either is put in
 * service: when one cannot be built, neither changes. */
static int
proxy_listener_tls_refresh(proxy_map_ent_t *ent, proxy_arg_t *arg)
{
  struct proxy_fectx_refresh fe;
  int rc = proxy_listener_fectx_prepare(ent, arg->_id, &fe);

  if (rc != 0) {
    return rc;
  }
  /* Builds the backend context and puts it in service when it is due. */
  rc = proxy_listener_epctx_refresh(ent, arg);
  if (rc != 0) {
    proxy_listener_fectx_abort(&fe);
    return rc;
  }
  proxy_listener_fectx_commit(ent, arg->_id, &fe);
  return 0;
}
#endif /* HAVE_MTLS */

int
proxy_get_backend_tls_state(proxy_ent_t *key, struct proxy_betls_state *out)
{
  proxy_map_ent_t *ent;
  int ret = -ENOENT;

  if (!key || !out) {
    return -EINVAL;
  }
  memset(out, 0, sizeof(*out));
  PROXY_LOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (!cmp_proxy_ent(&ent->key, key)) {
      continue;
    }
    if (ent->val.main_fd <= 0) {
      break;
    }
    out->have_epssl = ent->val.ssl_epctx != NULL;
    out->verify = ent->val.be_tls.verify;
    out->client_cert_loaded = ent->val.be_tls.client_cert_loaded;
    out->generation = ent->val.be_tls_gen;
    memcpy(out->ca_id, ent->val.be_tls.ca_id, sizeof(out->ca_id));
    memcpy(out->client_id, ent->val.be_tls.client_id, sizeof(out->client_id));
    memcpy(out->server_name, ent->val.be_tls.server_name, sizeof(out->server_name));
    ret = 0;
    break;
  }
  PROXY_UNLOCK();
  return ret;
}

int
proxy_get_frontend_tls_state(proxy_ent_t *key, struct proxy_fetls_state *out)
{
  proxy_map_ent_t *ent;
  int ret = -ENOENT;

  if (!key || !out) {
    return -EINVAL;
  }
  memset(out, 0, sizeof(*out));
  PROXY_LOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (!cmp_proxy_ent(&ent->key, key)) {
      continue;
    }
    if (ent->val.main_fd <= 0) {
      break;
    }
    const struct fetls_installed *in = &ent->val.fe_tls;

    out->have_ssl = ent->val.ssl_ctx != NULL;
    out->mode = in->mode;
    out->require_cn = in->require_cn;
    out->crl_loaded = in->fp[FETLS_FP_CRL].ino != 0;
    out->generation = ent->val.fe_tls_gen;
    memcpy(out->cn_pattern, in->cn_pattern, sizeof(out->cn_pattern));
    memcpy(out->ca_path, in->ca_path, sizeof(out->ca_path));
    ret = 0;
    break;
  }
  PROXY_UNLOCK();
  return ret;
}

/* connectionLimit observability for a fullproxy listener: the live client
 * gauge, the ceiling in force and the refusals so far. The control plane
 * reads it per rule (DpCtStatsRollup) so activeConns reports the same count
 * the gate enforces, as nat_ep_map.conc_conns does for NAT rules. */
int
proxy_get_fe_conn_stats(struct proxy_ent *key, uint32_t *conns, uint32_t *limit,
                        uint64_t *refused)
{
  proxy_map_ent_t *ent;
  int rc = -1;

  if (!proxy_struct || !key) {
    return -1;
  }
  PROXY_LOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (cmp_proxy_ent(&ent->key, key)) {
      if (conns) *conns = atomic_load_explicit(&ent->fe_conns, memory_order_relaxed);
      if (limit) *limit = atomic_load_explicit(&ent->fe_conn_limit, memory_order_relaxed);
      if (refused) *refused = atomic_load_explicit(&ent->fe_conn_refused, memory_order_relaxed);
      rc = 0;
      break;
    }
  }
  PROXY_UNLOCK();
  return rc;
}

/* Endpoint identities for the refresh-block purge (sockproxy_radix_route.h). */
static void
sp_radix_idents(const proxy_ent_t eps[MAX_PROXY_EP], radix_ep_ident_t out[MAX_PROXY_EP])
{
  for (int i = 0; i < MAX_PROXY_EP; i++) {
    out[i].xip = eps[i].xip;
    out[i].xport = eps[i].xport;
    out[i].protocol = eps[i].protocol;
    out[i].inv = eps[i].inv;
  }
}

/* The info line of a prefix-affinity transition (sp_radix_line): one line
 * per real change, nothing for a refresh that changes nothing. */
static void
sp_radix_log(const proxy_epval_t *tepval, const sp_radix_prev_t *pv, int rc)
{
  char line[640];

  if (sp_radix_line(line, sizeof(line), tepval, pv, rc))
    log_info("%s", line);
}

int
proxy_add_entry(proxy_ent_t *new_ent, proxy_arg_t *arg)
{
  int lsd;
  void *ssl_ctx = NULL;
  void *ssl_epctx = NULL;
  proxy_map_ent_t *node;
  proxy_epval_t *tepval;
  proxy_map_ent_t *ent = proxy_struct->head;
  proxy_fd_ent_t *fd_ctx;

  PROXY_LOCK();

  while (ent) {
    if (cmp_proxy_ent(&ent->key, new_ent)) {
      /* A listener kept without rules holds no arguments. The frontend
       * context of the rule that takes it over is built before anything of
       * the listener is touched, and put in service once nothing below can
       * refuse the rule any more. */
      int revive = ent->arg_ptr == NULL;
      struct proxy_takeover takeover = { 0 };

      if (revive) {
        int trc = proxy_takeover_prepare(ent, arg, &takeover);
        if (trc != 0) {
          PROXY_UNLOCK();
          return trc;
        }
      }
#ifdef HAVE_MTLS
      /* Before anything of the listener is touched: a context that cannot
       * be built, for the rule's backend TLS policy or for a client
       * certificate file that changed, refuses the update and leaves the
       * rule and the listener as they were. A takeover has built its
       * contexts already. */
      int tls_rc = revive ? 0 : proxy_listener_tls_refresh(ent, arg);
      if (tls_rc != 0) {
        PROXY_UNLOCK();
        return tls_rc;
      }
#endif
      /* a shaper config stored before this add (or surviving a rule
       * re-create) attaches here; no-op when none is stored */
      qos_apply_stored_cfg(ent);

      // P6: Build composite key (host|path|model) or shorter form for backward compat
      char ephash_key[512];
      build_ephash_key(ephash_key, sizeof(ephash_key),
                       arg->host_url,           // "api.example.com"
                       arg->path_prefix,        // "/v1/users" or "" for backward compat
                       arg->model_name);        // "llama-70b" or "" for wildcard pool

      HASH_FIND_STR(ent->val.ephash, ephash_key, tepval);
      if (tepval != NULL) {
        /* Refresh the existing pool in place instead of returning -EEXIST.
         * Returning -EEXIST froze the userspace L7 pool after first creation,
         * so health-monitor endpoint up/down and member add/remove never
         * reached sockproxy -- the fullproxy NAT add does `goto out` before the
         * eBPF map update (loxilb_libdp.c), making proxy_add_entry the ONLY
         * carrier of these updates. Our eps[] is aid-indexed (slot == rule
         * endpoint index), so copying the fresh eps[] also refreshes each
         * endpoint's inv (health) flag consumed by proxy_setup_ep__ selection.
         * Only membership/health state is touched; the P/D trie, per-EP loads,
         * chwbl_config, session maps and locks are intentionally preserved
         * across the update (adapted from loxilb-ebpf upstream facdb93). */
        proxy_ent_t fc_old_eps[MAX_PROXY_EP];
        int fc_old_n = tepval->n_eps;

        memcpy(fc_old_eps, tepval->eps, sizeof(fc_old_eps));
#ifdef HAVE_DP_GPU_ROUTING
        proxy_epval_t candidate = {0};
        proxy_epval_t retired = {0};
        candidate.n_eps = arg->n_eps;
        candidate._id = arg->_id;
        candidate.select = arg->select;
        memcpy(candidate.eps, arg->eps, sizeof(arg->eps));
        if (chwbl_prepare_runtime(&candidate, arg, tepval) < 0) {
          proxy_takeover_drop(&takeover);
          PROXY_UNLOCK();
          log_error("sockproxy: rejected CHWBL/WRR_HASH candidate for rule %u", arg->_id);
          return -ENOMEM;
        }
        pthread_rwlock_wrlock(&tepval->chwbl_state_lock);
        retired.hash_ring = tepval->hash_ring;
        retired.chwbl_config = tepval->chwbl_config;
        tepval->n_eps = candidate.n_eps;
        tepval->_id = candidate._id;
        tepval->select = candidate.select;
        memcpy(tepval->eps, candidate.eps, sizeof(candidate.eps));
        tepval->hash_ring = candidate.hash_ring;
        tepval->chwbl_config = candidate.chwbl_config;
        pthread_rwlock_unlock(&tepval->chwbl_state_lock);
        chwbl_release_runtime(&retired);
#else
        tepval->n_eps = arg->n_eps;
        tepval->_id = arg->_id;
        tepval->select = arg->select;
        memcpy(tepval->eps, arg->eps, sizeof(arg->eps));
#endif
        if (tepval->pd_disagg_enabled) {
          tepval->n_prefill_eps = 0;
          tepval->n_decode_eps = 0;
          for (int i = 0; i < arg->n_eps && i < MAX_PROXY_EP; i++) {
            tepval->ep_role[i] = arg->ep_role[i];
            if (arg->ep_role[i] == 1) tepval->n_prefill_eps++;
            if (arg->ep_role[i] == 2) tepval->n_decode_eps++;
          }
        }
        /* Prefix routing: the eps[] copy above changes a slot's backend or its
         * health without a health transition; what radix learned for such a
         * slot is no longer that endpoint's. */
        radix_pool_t *rradix = sp_radix_active(tepval);
        if (rradix) {
          radix_ep_ident_t r_old[MAX_PROXY_EP], r_new[MAX_PROXY_EP];
          sp_radix_idents(fc_old_eps, r_old);
          sp_radix_idents(tepval->eps, r_new);
          radix_pool_purge_mask(rradix,
                                radix_refresh_purge_mask(r_old, r_new, (unsigned)tepval->n_eps));
        }
        /* The rule's prefix affinity follows an update in place: a CHWBL or
         * WRR_HASH pool is refreshed, not re-created, so this is the only
         * place its mode and values change. */
        {
          /* Prefix affinity of the pool: the rule's mode and values. */
          sp_radix_prev_t rprev = sp_radix_prev(tepval);
          sp_radix_log(tepval, &rprev, sp_radix_apply(tepval, arg));
        }
        /* Per-VIP scalars that must follow a rule update. sockMapMode changes
         * arrive through this in-place path (no -EEXIST / re-create), so the
         * peer_map gate in setup_proxy_path would otherwise keep the old mode. */
        ent->val.sockmap_en = arg->sockmap_en;
        tepval->sockmap_en = arg->sockmap_en;
        tepval->path_match_mode = arg->path_match_mode;
        /* The capacity queue's depth and wait follow a rule update the
         * same way: they may change at runtime, entries waiting keep
         * their order. */
        sp_fc_apply_rule(tepval, arg, new_ent, 0);
        tepval->hold_mode = arg->half_close_mode;   /* new holds only; held ones stay */
        /* The answer while the pool has no endpoints follows the rule in
         * place: a rule emptied or refilled keeps its pool, so a request
         * never reaches another rule's pool in between. */
        tepval->no_ep_status = arg->no_ep_status;
        /* So does the forwarded-header rewrite: an open connection's next
         * request reads it from this pool (sockproxy_fwd_for.h). */
        tepval->forwarded_for = arg->forwarded_for;
        /* Requests admitted from here on; a claim already held settles
         * for what it was granted. */
        tepval->ai_default_tokens = arg->ai_default_tokens;
        tepval->ai_objective_strict = arg->ai_objective_strict;
        /* The prefill timeout follows a rule update too: the reaper reads it
         * on every tick, so requests already waiting get the new value. */
        tepval->pd_prefill_timeout_sec = arg->pd_prefill_timeout_sec;
        sp_fc_warm_returning(tepval, fc_old_eps, fc_old_n);
        /* A delete whose index could not be built left its pool to the
         * readers: any change of the listener lets go of it. */
        if (ent->val.pools_waiting)
          (void)sp_pool_index_publish(ent);
        if (revive) {
          proxy_listener_revive(ent, arg, &takeover);
        }
        PROXY_UNLOCK();
        log_info("sockproxy : %s:%u (%s) updated",
                 inet_ntoa(*(struct in_addr *)&new_ent->xip),
                 ntohs(new_ent->xport), ephash_key);
        return 0;
      } else {
        tepval = sp_pool_alloc();
        assert(tepval);
        tepval->n_eps = arg->n_eps;
        tepval->_id = arg->_id;
        tepval->select = arg->select;
        strncpy(tepval->host_url, arg->host_url, sizeof(tepval->host_url) - 1);
        memcpy(tepval->eps, arg->eps, sizeof(arg->eps));
        pthread_rwlock_init(&tepval->chwbl_state_lock, NULL);
#ifdef HAVE_DP_GPU_ROUTING
        if (chwbl_prepare_runtime(tepval, arg, NULL) < 0) {
          pthread_rwlock_destroy(&tepval->chwbl_state_lock);
          sp_pool_discard(tepval);
          proxy_takeover_drop(&takeover);
          PROXY_UNLOCK();
          return -ENOMEM;
        }
#endif

        // P6: Store composite key for hash table
        strncpy(tepval->ephash_key, ephash_key, sizeof(tepval->ephash_key) - 1);
        tepval->ephash_key[sizeof(tepval->ephash_key) - 1] = '\0';
        tepval->path_match_mode = arg->path_match_mode;

        tepval->mcp_stateless = arg->mcp_stateless;

        // Store custom header configuration
        if (arg->session_header_enabled && arg->session_header_name[0] != '\0') {
          tepval->session_header_enabled = 1;
          strncpy(tepval->session_header_name, arg->session_header_name,
                  sizeof(tepval->session_header_name) - 1);
          tepval->session_header_name[sizeof(tepval->session_header_name) - 1] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_info("[PROXY_ADD] Custom header stickiness enabled: header='%s' for service %s:%u",
                   tepval->session_header_name,
                   inet_ntoa(*(struct in_addr *)&new_ent->xip),
                   ntohs(new_ent->xport));
#endif
        } else {
          tepval->session_header_enabled = 0;
          tepval->session_header_name[0] = '\0';
        }

        // SSE streaming configuration
        tepval->sse_mode = arg->sse_mode;
        /* A new pool on a live VIP:port, including a rule re-created after the
         * last one was deleted (the listener survives), must not inherit the
         * previous rule's sockmap mode. */
        tepval->sockmap_en = arg->sockmap_en;
        ent->val.sockmap_en = arg->sockmap_en;
        tepval->max_stream_duration_sec = arg->max_stream_duration_sec;
        tepval->backend_keepalive_sec = arg->backend_keepalive_sec;
        tepval->inactive_timeout_sec = arg->inactive_timeout_sec;

        /* connectionLimit of the rule taking this listener (0 = unlimited).
         * The gauge itself stays: units live connections hold are theirs. */
        atomic_store_explicit(&ent->fe_conn_limit, arg->fe_conn_limit,
                              memory_order_relaxed);

        // P/D disaggregation configuration
        tepval->pd_disagg_enabled = arg->pd_disagg_mode;
        tepval->ai_gw_mode = arg->ai_gw_mode;
        tepval->apikey_auth = arg->apikey_auth;
        strncpy(tepval->jwt_auth_profile, arg->jwt_auth_profile,
                sizeof(tepval->jwt_auth_profile) - 1);
        tepval->jwt_auth_profile[sizeof(tepval->jwt_auth_profile) - 1] = '\0';
        log_info("[PD_CONFIG] proxy_add: pd_disagg=%d ai_gw=%d apikey_auth=%d jwt_prof=%s n_eps=%d",
                 arg->pd_disagg_mode, arg->ai_gw_mode, arg->apikey_auth,
                 arg->jwt_auth_profile, arg->n_eps);
        if (arg->pd_disagg_mode) {
          tepval->n_prefill_eps = 0;
          tepval->n_decode_eps = 0;
          for (int i = 0; i < arg->n_eps; i++) {
            tepval->ep_role[i] = arg->ep_role[i];
            if (arg->ep_role[i] == 1) tepval->n_prefill_eps++;
            if (arg->ep_role[i] == 2) tepval->n_decode_eps++;
          }

        }

        /* P/D orchestration flavor + SGLang bootstrap port. pd_engine is
         * mapped FROM kv_engine_type (N-way, ready for engines beyond
         * vllm/sglang) so the orchestration branch never reads a KV-named
         * field; the dialect ops pointer is resolved once here so the
         * request path never re-derives the engine; the port default lands
         * here so every reader can trust it non-zero (pd_cache_threshold
         * defaulting idiom). */
        tepval->pd_engine = pd_engine_from_kv_engine_type(arg->kv_engine_type);
        tepval->pd_ops = pd_dialect_resolve(tepval->pd_engine);
        if (tepval->pd_ops == NULL && tepval->pd_disagg_enabled) {
          /* Unknown engine dialect: P/D orchestration must not run on a
           * contract nobody declared (fail closed — no vLLM fallback).
           * Plain L7 forwarding continues via the pd_dialect_plain
           * fallback in proxy_usage_ops. Admission refuses unknown
           * engines, so this is last-line, not a working configuration. */
          log_error("proxy_add: kv_engine_type %u has no dialect — P/D orchestration disabled (fail-closed)",
                    arg->kv_engine_type);
          tepval->pd_disagg_enabled = 0;
        }
        tepval->pd_bootstrap_port = arg->pd_bootstrap_port ?
                                    arg->pd_bootstrap_port : PD_SG_BOOTSTRAP_PORT_DFL;
        /* Per-rule prefill timeout: copied as given, 0 included, so a rule
         * that drops the argument goes back to the process default on the
         * live endpoint value. The reaper resolves 0 on every tick. */
        tepval->pd_prefill_timeout_sec = arg->pd_prefill_timeout_sec;

        // US-PD801: P/D Cache-Aware Routing configuration
        tepval->pd_kv_params_max = arg->pd_kv_params_max;
        tepval->pd_cache_aware_mode = arg->pd_cache_aware_mode;
        tepval->pd_cache_threshold = arg->pd_cache_threshold ? arg->pd_cache_threshold : 20;
        tepval->pd_balance_abs_threshold = arg->pd_balance_abs_threshold ? arg->pd_balance_abs_threshold : 3;
        tepval->pd_session_ttl_sec = arg->pd_session_ttl_sec;

        /* Per-endpoint circuit breaker (opt-in per rule). Initialize each
         * breaker when enabling — a zero-initialized breaker would trip OPEN
         * on the first recorded failure (failure_threshold 0). */
        tepval->cb_enabled = arg->cb_enable;
        if (tepval->cb_enabled) {
          for (int cb_i = 0; cb_i < tepval->n_eps && cb_i < MAX_PROXY_EP; cb_i++)
            circuit_breaker_init(&tepval->circuit_breakers[cb_i]);
        }

        // KV-Cache Exact Routing (: gap closure)
        tepval->kv_exact_mode = arg->kv_exact_mode;
        tepval->kv_hash_algo  = arg->kv_hash_algo;
        tepval->kv_zmq_port   = arg->kv_zmq_port;
        tepval->kv_block_size = arg->kv_block_size;
        tepval->kv_warmup_sec = arg->kv_warmup_sec;
        // (SGL-03): engine + DP rank count ride the same copy block.
        tepval->kv_engine_type = arg->kv_engine_type;
        tepval->kv_dp_rank_count = arg->kv_dp_rank_count;
        /* (SGL-04): the calling rule's identity for the Tier-1.5 Go
         * selector — arg->_id already carries the rule number end-to-end
         * (ca.cidx via llb_conv_nat2proxy), so the stamp just mirrors it into
         * the kv config block. 0 == no identity ⇒ Go keeps the legacy loop. */
        tepval->kv_svc_id = arg->_id;
        /* Endpoint Picker: mode + deadline from the rule, identity from
         * arg->_id exactly as kv_svc_id. */
        tepval->epp_mode = arg->epp_mode;
        tepval->epp_timeout_ms = arg->epp_timeout_ms;
        tepval->epp_svc_id = arg->_id;
        if (tepval->epp_mode != EPP_MODE_OFF) {
          log_info("[EPP_CONFIG] proxy_add(update): epp_mode=%u epp_timeout_ms=%u epp_svc_id=%u",
                   tepval->epp_mode, tepval->epp_timeout_ms, tepval->epp_svc_id);
        }

        tepval->pd_session_map = NULL;
        pthread_rwlock_init(&tepval->pd_session_lock, NULL);
        /* bounded backpressured admission — per-EP parked FIFO lock.
         * Mirror placement with the other P/D locks; FIFOs are zero-init by the
         * tepval calloc, untouched when LLB_PD_QUEUE_DEPTH_PER_EP is 0 (default-off). */
        pthread_mutex_init(&tepval->pd_parked_lock, NULL);
        fc_set_wake_hook(sp_fc_wake);
        fc_state_init_slots(&tepval->fc, fc_tenant_slots_from_env());
        sp_fc_apply_rule(tepval, arg, new_ent, 1);
        tepval->hold_mode = arg->half_close_mode;
        tepval->no_ep_status = arg->no_ep_status;
        tepval->forwarded_for = arg->forwarded_for;
        tepval->ppv2 = arg->ppv2 ? 1 : 0;
        tepval->ai_default_tokens = arg->ai_default_tokens;
        tepval->ai_objective_strict = arg->ai_objective_strict;
        /* allocate radix trie for Tier 1 cache affinity */
        if (tepval->pd_cache_aware_mode) {
          tepval->pd_trie = pd_trie_create();
          pthread_rwlock_init(&tepval->pd_trie_lock, NULL);
        } else {
          tepval->pd_trie = NULL;
        }
        {
          /* Prefix affinity of the pool: the rule's mode and values. */
          sp_radix_prev_t rprev = sp_radix_prev(tepval);
          sp_radix_log(tepval, &rprev, sp_radix_apply(tepval, arg));
        }
#ifndef HAVE_LLM_SYSTEM_PROMPT_HASH
        if (tepval->pd_cache_aware_mode) {
            log_error("pd_cache_aware_mode=1 requires HAVE_LLM_SYSTEM_PROMPT_HASH build flag; degrading to mode=0");
            tepval->pd_cache_aware_mode = 0;
        }
#endif

        // P2: Initialize draining fields
        tepval->drain_policy = DRAIN_POLICY_GRACEFUL;  // Default: graceful draining
        tepval->drain_timeout_sec = 60;                // Default: 60 seconds
        memset(tepval->drain_state, 0, sizeof(tepval->drain_state));

#ifdef HAVE_DP_GPU_ROUTING
        // P1.2/P1.3: Initialize CHWBL structures if using CHWBL selection
        if (tepval->select == PROXY_SEL_CHWBL && !tepval->chwbl_config) {
          // Allocate and initialize CHWBL config
          tepval->chwbl_config = calloc(1, sizeof(chwbl_config_t));
          if (tepval->chwbl_config) {
            tepval->chwbl_config->mean_load_factor = 175;  // Default: 175% of average
            tepval->chwbl_config->replication = 256;       // Default: 256 virtual nodes
            tepval->chwbl_config->prefix_char_length = 0;  // Unused for now

            // PHASE 1: Initialize prefix hash configuration
            tepval->chwbl_config->prefix_hash_level = (arg && arg->chwbl_prefix_hash_level > 0) ? arg->chwbl_prefix_hash_level : 1;  // From config or default L1
            tepval->chwbl_config->prefix_hash_flags = 0;   // Default: auto-detect
            tepval->chwbl_config->enable_cache_salt = 0;   // Default: optional

            // Initialize load trackers for all endpoints
            for (int i = 0; i < tepval->n_eps; i++) {
              atomic_init(&tepval->chwbl_config->ep_loads[i].active_conns, 0);
              atomic_init(&tepval->chwbl_config->ep_loads[i].total_requests, 0);
              tepval->chwbl_config->ep_loads[i].last_update_ts = time(NULL);
              tepval->chwbl_config->ep_loads[i].ep_available = (tepval->eps[i].inv == 0) ? 1 : 0;
            }

            // Build consistent hash ring
            if (chwbl_build_ring(tepval, 256) < 0) {
              log_error("CHWBL: Failed to build hash ring for rule %u", tepval->_id);
              free(tepval->chwbl_config);
              tepval->chwbl_config = NULL;
              tepval->hash_ring = NULL;
            } else {
              log_info("CHWBL: Initialized for rule %u with %d endpoints, 256 vnodes each",
                       tepval->_id, tepval->n_eps);
            }
          } else {
            log_error("CHWBL: Failed to allocate config for rule %u", tepval->_id);
            tepval->hash_ring = NULL;
          }
        }
#endif /* HAVE_DP_GPU_ROUTING */

        // P3: Initialize WRR if selection mode is WRR
        if (tepval->select == PROXY_SEL_WRR) {
          wrr_init_state(tepval);
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_info("P3: WRR initialized for %s with %d endpoints",
                   arg->host_url[0] ? arg->host_url : "default",
                   tepval->n_eps);

          // Log endpoint weights for verification
          for (int i = 0; i < tepval->n_eps; i++) {
            log_info("P3:   EP%d: %s:%u weight=%d",
                     i, inet_ntoa(*(struct in_addr *)&tepval->eps[i].xip),
                     ntohs(tepval->eps[i].xport), tepval->eps[i].weight);
          }
#endif
        }

#ifdef HAVE_DP_GPU_ROUTING
        // P3.5: Initialize WRR_HASH if selection mode is WRR_HASH
        if (tepval->select == PROXY_SEL_WRR_HASH && !tepval->chwbl_config) {
          // Allocate CHWBL config for load tracking
          tepval->chwbl_config = calloc(1, sizeof(chwbl_config_t));
          if (tepval->chwbl_config) {
            tepval->chwbl_config->mean_load_factor = 175;  // 1.75x average (same as CHWBL)
            tepval->chwbl_config->replication = 256;       // Total vnodes (weighted allocation)
            tepval->chwbl_config->prefix_hash_level = (arg && arg->chwbl_prefix_hash_level > 0) ? arg->chwbl_prefix_hash_level : 1;  // From config or default L1

            // Initialize load trackers for all endpoints
            for (int i = 0; i < tepval->n_eps; i++) {
              atomic_init(&tepval->chwbl_config->ep_loads[i].active_conns, 0);
              atomic_init(&tepval->chwbl_config->ep_loads[i].total_requests, 0);
              tepval->chwbl_config->ep_loads[i].last_update_ts = time(NULL);
              tepval->chwbl_config->ep_loads[i].ep_available = (tepval->eps[i].inv == 0) ? 1 : 0;
            }

            // Build weighted consistent hash ring
            if (chwbl_build_weighted_ring(tepval) < 0) {
              log_error("WRR_HASH: Failed to build weighted hash ring for rule %u", tepval->_id);
              free(tepval->chwbl_config);
              tepval->chwbl_config = NULL;
              tepval->hash_ring = NULL;
            } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_info("WRR_HASH: Initialized for rule %u with %d endpoints (weighted vnodes)",
                       tepval->_id, tepval->n_eps);
              // Log endpoint weights and vnode allocation
              for (int i = 0; i < tepval->n_eps; i++) {
                log_info("P3.5:   EP%d: %s:%u weight=%d",
                         i, inet_ntoa(*(struct in_addr *)&tepval->eps[i].xip),
                         ntohs(tepval->eps[i].xport), tepval->eps[i].weight);
              }
#endif
            }
          } else {
            log_error("WRR_HASH: Failed to allocate config for rule %u", tepval->_id);
            tepval->hash_ring = NULL;
          }
        }
#endif /* HAVE_DP_GPU_ROUTING */

        /* Workers find the pool once the index is published. Should it not
         * be built, the pool leaves the table again and goes the way of a
         * deleted one, so the rule is neither served nor listed. A listener
         * without a socket gets its new one first; should the index fail
         * after that, it still has no rule and the 1 Hz pass closes it. */
        if (proxy_listener_reopen(ent, arg, &takeover) != 0 ||
            sp_pool_link(ent, tepval) != 0) {
          sp_pool_unlinked(tepval);
          proxy_takeover_drop(&takeover);
          PROXY_UNLOCK();
          return -ENOMEM;
        }

        if (revive) {
          proxy_listener_revive(ent, arg, &takeover);
        }
        PROXY_UNLOCK();
        return 0;
      }
    }
    ent = ent->next;
  }

  node = calloc(1, sizeof(*node));
  if (node == NULL) {
    PROXY_UNLOCK();
    return -ENOMEM;
  }

  memcpy(&node->key, new_ent, sizeof(proxy_ent_t));
  node->val.main_fd = -1;
  node->val.have_ssl = arg->have_ssl;

  // Store proxy_arg pointer for later cleanup if heap-allocated
  // This enables proper memory management for both mTLS and non-mTLS cases
  node->arg_ptr = arg;

#ifdef HAVE_HTTP_TRACE
  // Lookup catalog_id for this service from shared memory mapping (non-critical)
  // Initialize to 0 (no tracing) in case lookup fails
  node->catalog_id = 0;
  uint16_t catalog_result = lxb_lookup_service_catalog(node->key.xip, node->key.xport, node->key.protocol);
  if (catalog_result > 0) {
    node->catalog_id = catalog_result;
    log_debug("[CATALOG] Proxy entry created with catalog_id=%d for service %08x:%04x proto=%d",
              catalog_result, node->key.xip, node->key.xport, node->key.protocol);
  }
#endif

  if (arg->have_ssl) {
#ifdef HAVE_MTLS
    /* Read before the context is: a file replaced in between is a change. */
    mtls_frontend_installed(arg, &node->val.fe_tls);
#endif
    ssl_ctx = proxy_frontend_ctx_build(&node->key, arg);
    if (ssl_ctx == NULL) {
      proxy_add_entry_abort(node, NULL, NULL);
      PROXY_UNLOCK();
      return PROXY_ADD_ETLS;
    }
  }

  if (arg->have_epssl) {
    ssl_epctx = proxy_backend_ctx_build(&node->key, arg);
    if (ssl_epctx == NULL) {
      proxy_add_entry_abort(node, ssl_ctx, NULL);
      PROXY_UNLOCK();
      return PROXY_ADD_ETLS;
    }

#ifdef HAVE_MTLS
    // Backend mTLS is now integrated into proxy_client_ssl_ctx_init
    // No additional configuration needed here - kept for backward compatibility check
    // backend material referenced by certId.
    if (arg->backend_verify_cert || arg->backend_client_cert_id[0] != '\0') {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[mTLS] Backend mTLS configured via proxy_client_ssl_ctx_init ");
      log_debug("[mTLS]   verify_server_cert=%d, client_cert_id present=%s",
                arg->backend_verify_cert,
                arg->backend_client_cert_id[0] ? "yes" : "no");
#else
      log_debug("[mTLS] Backend mTLS configured via proxy_client_ssl_ctx_init");
#endif
    }
#endif
  }

  lsd = proxy_sock_init(node->key.xip, node->key.xport, node->key.protocol,
                       arg->ha_listener_freebind);
  if (lsd <= 0) {
    log_error("sockproxy : %s:%u sock-init failed",
        inet_ntoa(*(struct in_addr *)&node->key.xip), ntohs(node->key.xport));
    proxy_add_entry_abort(node, ssl_ctx, ssl_epctx);
    PROXY_UNLOCK();
    return -1;
  }

  node->val.main_fd = lsd;
  node->val.ssl_ctx = ssl_ctx;
  node->val.ssl_epctx = ssl_epctx;
#ifdef HAVE_MTLS
  if (ssl_epctx) {
    mtls_backend_installed(arg, &node->val.be_tls);
  }
#endif
  node->val.proxy_mode = arg->proxy_mode;

  // Initialize backend protocol capability (default: HTTP/1.1 only for safety)
  node->val.backend_protocol_cap = arg->backend_protocol_cap;
  node->val.frontend_protocol_cap = arg->mcp_stateless ? 2 : arg->backend_protocol_cap;
  node->val.sockmap_en = arg->sockmap_en;

  // Configure ALPN with frontend capability, preserving backend protocol selection
  if (ssl_ctx) {
    SSL_CTX_set_alpn_select_cb(ssl_ctx, alpn_select_callback, &node->val.frontend_protocol_cap);
    SSL_CTX_set_tlsext_servername_arg(ssl_ctx, &node->val.frontend_protocol_cap);
    const char *proto_str = (node->val.frontend_protocol_cap == 0) ? "http/1.1 only" :
                            (node->val.frontend_protocol_cap == 1) ? "h2 only" : "h2+http/1.1";
    log_info("[ALPN] Configured frontend capability: %s", proto_str);
  }

  // P0.3: Initialize conversation tracking
  node->val.conv_map = NULL;
  pthread_rwlock_init(&node->val.conv_lock, NULL);

  /* Build the complete selector generation before registering the listener.
   * A ring allocation/validation failure therefore cannot leave a closed fd
   * behind in the notifier. */
  tepval = sp_pool_alloc();
  assert(tepval);
  tepval->n_eps = arg->n_eps;
  tepval->_id = arg->_id;
  tepval->select = arg->select;
  strncpy(tepval->host_url, arg->host_url, sizeof(tepval->host_url) - 1);
  tepval->host_url[sizeof(tepval->host_url) - 1] = '\0';
  memcpy(tepval->eps, arg->eps, sizeof(arg->eps));
  pthread_rwlock_init(&tepval->chwbl_state_lock, NULL);
#ifdef HAVE_DP_GPU_ROUTING
  if (chwbl_prepare_runtime(tepval, arg, NULL) < 0) {
    pthread_rwlock_destroy(&tepval->chwbl_state_lock);
    sp_pool_discard(tepval);
    close(lsd);
    pthread_rwlock_destroy(&node->val.conv_lock);
    proxy_add_entry_abort(node, ssl_ctx, ssl_epctx);
    PROXY_UNLOCK();
    return -ENOMEM;
  }
#endif

  // Note: SNI certificates now stored globally - no per-proxy cert_map needed
  
  fd_ctx = pfe_alloc();   /* D2 root fix: pooled pfe shell + heap rcvbuf */
  assert(fd_ctx);

  fd_ctx->head = node;
  proxy_fdlist_link(node, fd_ctx, "listener");
  fd_ctx->stype = PROXY_SOCK_LISTEN;
  fd_ctx->fd = lsd;
  fd_ctx->seltype = arg->select;
  
  // Configure session affinity
  if (arg->affinity_type > PROXY_AFFINITY_NONE) {
    fd_ctx->seltype = PROXY_SEL_STICKY;  // Enable sticky selection
  } 
  if (notify_add_ent_listener(proxy_struct->ns, lsd, NOTI_TYPE_IN|NOTI_TYPE_HUP,
                              fd_ctx, fd_ctx->gen)) {
    log_error("sockproxy : %s:%u notify failed",
        inet_ntoa(*(struct in_addr *)&node->key.xip), ntohs(node->key.xport));
    /* The listener shell leaves the node's list before both go away. */
    proxy_reset_fd_list(node, fd_ctx);
    fd_ctx->head = NULL;
    PROXY_UNLOCK();
    close(lsd);
#ifdef HAVE_DP_GPU_ROUTING
    chwbl_release_runtime(tepval);
#endif
    pthread_rwlock_destroy(&tepval->chwbl_state_lock);
    sp_pool_discard(tepval);
    pfe_recycle(fd_ctx);
    pthread_rwlock_destroy(&node->val.conv_lock);
    proxy_add_entry_abort(node, ssl_ctx, ssl_epctx);
    return -1;
  }
  fd_ctx->used++;

  // P6: Build composite key based on path_prefix and model_name configuration
  char ephash_key[512];
  build_ephash_key(ephash_key, sizeof(ephash_key),
                   arg->host_url,           // "api.example.com"
                   arg->path_prefix,        // "/v1/users" or "" for backward compat
                   arg->model_name);        // "llama-70b" or "" for wildcard pool

  // P6: Store composite key in tepval for hash table
  strncpy(tepval->ephash_key, ephash_key, sizeof(tepval->ephash_key) - 1);
  tepval->ephash_key[sizeof(tepval->ephash_key) - 1] = '\0';
  tepval->path_match_mode = arg->path_match_mode;

  // Store custom header configuration
  tepval->mcp_stateless = arg->mcp_stateless;
  if (arg->session_header_enabled && arg->session_header_name[0] != '\0') {
    tepval->session_header_enabled = 1;
    strncpy(tepval->session_header_name, arg->session_header_name,
            sizeof(tepval->session_header_name) - 1);
    tepval->session_header_name[sizeof(tepval->session_header_name) - 1] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_info("[PROXY_ADD] Custom header stickiness enabled: header='%s' for service %s:%u",
             tepval->session_header_name,
             inet_ntoa(*(struct in_addr *)&new_ent->xip),
             ntohs(new_ent->xport));
#endif
  } else {
    tepval->session_header_enabled = 0;
    tepval->session_header_name[0] = '\0';
  }

  // SSE streaming configuration
  tepval->sse_mode = arg->sse_mode;
  tepval->sockmap_en = arg->sockmap_en;
  tepval->max_stream_duration_sec = arg->max_stream_duration_sec;
  tepval->backend_keepalive_sec = arg->backend_keepalive_sec;
  tepval->inactive_timeout_sec = arg->inactive_timeout_sec;

  /* connectionLimit (0 = unlimited); the gauge starts at zero with the node. */
  atomic_store_explicit(&node->fe_conn_limit, arg->fe_conn_limit,
                        memory_order_relaxed);

  // P/D disaggregation configuration (new entry path)
  tepval->pd_disagg_enabled = arg->pd_disagg_mode;
  tepval->ai_gw_mode = arg->ai_gw_mode;
  tepval->apikey_auth = arg->apikey_auth;
  strncpy(tepval->jwt_auth_profile, arg->jwt_auth_profile,
          sizeof(tepval->jwt_auth_profile) - 1);
  tepval->jwt_auth_profile[sizeof(tepval->jwt_auth_profile) - 1] = '\0';
  log_info("[PD_CONFIG] proxy_add(new): pd_disagg=%d ai_gw=%d apikey_auth=%d jwt_prof=%s n_eps=%d sse=%d",
           arg->pd_disagg_mode, arg->ai_gw_mode, arg->apikey_auth,
           arg->jwt_auth_profile, arg->n_eps, arg->sse_mode);
  if (arg->pd_disagg_mode) {
    tepval->n_prefill_eps = 0;
    tepval->n_decode_eps = 0;
    for (int i = 0; i < arg->n_eps; i++) {
      tepval->ep_role[i] = arg->ep_role[i];
      if (arg->ep_role[i] == 1) tepval->n_prefill_eps++;
      if (arg->ep_role[i] == 2) tepval->n_decode_eps++;
    }
    log_info("[PD_CONFIG] EP roles: n_prefill=%d n_decode=%d",
             tepval->n_prefill_eps, tepval->n_decode_eps);

  }

  /* P/D orchestration flavor + SGLang bootstrap port — mirrors the
   * update-existing-tepval branch above (pd_cache_threshold defaulting
   * idiom for the port). */
  tepval->pd_engine = pd_engine_from_kv_engine_type(arg->kv_engine_type);
  tepval->pd_ops = pd_dialect_resolve(tepval->pd_engine);
  if (tepval->pd_ops == NULL && tepval->pd_disagg_enabled) {
    /* Unknown engine dialect: fail closed, mirroring the
     * update-existing-tepval branch above. */
    log_error("proxy_add: kv_engine_type %u has no dialect — P/D orchestration disabled (fail-closed)",
              arg->kv_engine_type);
    tepval->pd_disagg_enabled = 0;
  }
  tepval->pd_bootstrap_port = arg->pd_bootstrap_port ?
                              arg->pd_bootstrap_port : PD_SG_BOOTSTRAP_PORT_DFL;
  /* Per-rule prefill timeout — mirrors the update-existing-tepval branch. */
  tepval->pd_prefill_timeout_sec = arg->pd_prefill_timeout_sec;

  // US-PD801: P/D Cache-Aware Routing configuration
  tepval->pd_kv_params_max = arg->pd_kv_params_max;
  tepval->pd_cache_aware_mode = arg->pd_cache_aware_mode;
  tepval->pd_cache_threshold = arg->pd_cache_threshold ? arg->pd_cache_threshold : 20;
  tepval->pd_balance_abs_threshold = arg->pd_balance_abs_threshold ? arg->pd_balance_abs_threshold : 3;
  tepval->pd_session_ttl_sec = arg->pd_session_ttl_sec;

  /* Per-endpoint circuit breaker (opt-in per rule). Initialize each breaker
   * when enabling — a zero-initialized breaker would trip OPEN on the first
   * recorded failure (failure_threshold 0). */
  tepval->cb_enabled = arg->cb_enable;
  if (tepval->cb_enabled) {
    for (int cb_i = 0; cb_i < tepval->n_eps && cb_i < MAX_PROXY_EP; cb_i++)
      circuit_breaker_init(&tepval->circuit_breakers[cb_i]);
  }

  // KV-Cache Exact Routing (Tier 1.5) — propagate five kv_* fields on
  // the new-tepval path. Mirrors the update-existing-tepval branch at L1384-1388.
  // Without these copies, tepval->kv_exact_mode stays 0, pd_select_prefill's
  // `if (kv_exact_mode == 1)` gate never fires, and Tier 1.5 routing is silently
  // bypassed for every service created via this branch (see 42-03-DIAGNOSIS.md).
  tepval->kv_exact_mode = arg->kv_exact_mode;
  tepval->kv_hash_algo  = arg->kv_hash_algo;
  tepval->kv_zmq_port   = arg->kv_zmq_port;
  tepval->kv_block_size = arg->kv_block_size;
  tepval->kv_warmup_sec = arg->kv_warmup_sec;
  // (SGL-03): engine + DP rank count ride the same copy block.
  tepval->kv_engine_type = arg->kv_engine_type;
  tepval->kv_dp_rank_count = arg->kv_dp_rank_count;
  /* (SGL-04): the calling rule's identity for the Tier-1.5 Go
   * selector — arg->_id already carries the rule number end-to-end (ca.cidx
   * via llb_conv_nat2proxy), so the stamp just mirrors it into the kv config
   * block. 0 == no identity ⇒ Go keeps the legacy all-services loop. */
  tepval->kv_svc_id = arg->_id;
  log_info("[KV_CONFIG] proxy_add(new): kv_exact_mode=%d kv_hash_algo=%d kv_zmq_port=%u kv_block_size=%u kv_warmup_sec=%u kv_engine_type=%u kv_dp_rank_count=%u kv_svc_id=%u",
           tepval->kv_exact_mode, tepval->kv_hash_algo, tepval->kv_zmq_port,
           tepval->kv_block_size, tepval->kv_warmup_sec,
           tepval->kv_engine_type, tepval->kv_dp_rank_count, tepval->kv_svc_id);
  /* Endpoint Picker: mode + deadline from the rule, identity from arg->_id
   * exactly as kv_svc_id. Logged only when set so a rule without an EPP
   * leaves the log byte-identical. */
  tepval->epp_mode = arg->epp_mode;
  tepval->epp_timeout_ms = arg->epp_timeout_ms;
  tepval->epp_svc_id = arg->_id;
  if (tepval->epp_mode != EPP_MODE_OFF) {
    log_info("[EPP_CONFIG] proxy_add(new): epp_mode=%u epp_timeout_ms=%u epp_svc_id=%u",
             tepval->epp_mode, tepval->epp_timeout_ms, tepval->epp_svc_id);
  }

  tepval->pd_session_map = NULL;
  pthread_rwlock_init(&tepval->pd_session_lock, NULL);
  /* bounded backpressured admission — per-EP parked FIFO lock. */
  pthread_mutex_init(&tepval->pd_parked_lock, NULL);
  fc_set_wake_hook(sp_fc_wake);
  fc_state_init_slots(&tepval->fc, fc_tenant_slots_from_env());
  sp_fc_apply_rule(tepval, arg, new_ent, 1);
  tepval->hold_mode = arg->half_close_mode;
  tepval->no_ep_status = arg->no_ep_status;
  tepval->forwarded_for = arg->forwarded_for;
  tepval->ppv2 = arg->ppv2 ? 1 : 0;
  tepval->ai_default_tokens = arg->ai_default_tokens;
  tepval->ai_objective_strict = arg->ai_objective_strict;
  /* allocate radix trie for Tier 1 cache affinity */
  if (tepval->pd_cache_aware_mode) {
    tepval->pd_trie = pd_trie_create();
    pthread_rwlock_init(&tepval->pd_trie_lock, NULL);
  } else {
    tepval->pd_trie = NULL;
  }
  {
    /* Prefix affinity of the pool: the rule's mode and values. */
    sp_radix_prev_t rprev = sp_radix_prev(tepval);
    sp_radix_log(tepval, &rprev, sp_radix_apply(tepval, arg));
  }
#ifndef HAVE_LLM_SYSTEM_PROMPT_HASH
  if (tepval->pd_cache_aware_mode) {
      log_error("pd_cache_aware_mode=1 requires HAVE_LLM_SYSTEM_PROMPT_HASH build flag; degrading to mode=0");
      tepval->pd_cache_aware_mode = 0;
  }
#endif

  // P2: Initialize draining fields
  tepval->drain_policy = DRAIN_POLICY_GRACEFUL;  // Default: graceful draining
  tepval->drain_timeout_sec = 60;                // Default: 60 seconds
  memset(tepval->drain_state, 0, sizeof(tepval->drain_state));

#ifdef HAVE_DP_GPU_ROUTING
  // P1.2/P1.3: Initialize CHWBL structures if using CHWBL selection
  if (tepval->select == PROXY_SEL_CHWBL && !tepval->chwbl_config) {
    // Allocate and initialize CHWBL config
    tepval->chwbl_config = calloc(1, sizeof(chwbl_config_t));
    if (tepval->chwbl_config) {
      tepval->chwbl_config->mean_load_factor = 175;  // Default: 175% of average
      tepval->chwbl_config->replication = 256;       // Default: 256 virtual nodes
      tepval->chwbl_config->prefix_char_length = 0;  // Unused for now

      // PHASE 1: Initialize prefix hash configuration
      tepval->chwbl_config->prefix_hash_level = (arg && arg->chwbl_prefix_hash_level > 0) ? arg->chwbl_prefix_hash_level : 1;  // From config or default L1
      tepval->chwbl_config->prefix_hash_flags = 0;   // Default: auto-detect
      tepval->chwbl_config->enable_cache_salt = 0;   // Default: optional

      // Initialize load trackers for all endpoints
      for (int i = 0; i < tepval->n_eps; i++) {
        atomic_init(&tepval->chwbl_config->ep_loads[i].active_conns, 0);
        atomic_init(&tepval->chwbl_config->ep_loads[i].total_requests, 0);
        tepval->chwbl_config->ep_loads[i].last_update_ts = time(NULL);
        tepval->chwbl_config->ep_loads[i].ep_available = (tepval->eps[i].inv == 0) ? 1 : 0;
      }

      // Build consistent hash ring
      if (chwbl_build_ring(tepval, 256) < 0) {
        log_error("CHWBL: Failed to build hash ring for rule %u", tepval->_id);
        free(tepval->chwbl_config);
        tepval->chwbl_config = NULL;
        tepval->hash_ring = NULL;
      } else {
        log_info("CHWBL: Initialized for rule %u with %d endpoints, 256 vnodes each",
                 tepval->_id, tepval->n_eps);
      }
    } else {
      log_error("CHWBL: Failed to allocate config for rule %u", tepval->_id);
      tepval->hash_ring = NULL;
    }
  }
#endif /* HAVE_DP_GPU_ROUTING */

  // P3: Initialize WRR if selection mode is WRR
  if (tepval->select == PROXY_SEL_WRR) {
    wrr_init_state(tepval);
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_info("P3: WRR initialized for rule %u (%s) with %d endpoints",
             tepval->_id,
             arg->host_url[0] ? arg->host_url : "default",
             tepval->n_eps);

    // Log endpoint weights for verification
    for (int i = 0; i < tepval->n_eps; i++) {
      log_info("P3:   EP%d: %s:%u weight=%d",
               i, inet_ntoa(*(struct in_addr *)&tepval->eps[i].xip),
               ntohs(tepval->eps[i].xport), tepval->eps[i].weight);
    }
#endif
  }

#ifdef HAVE_DP_GPU_ROUTING
  // P3.5: Initialize WRR_HASH if selection mode is WRR_HASH (second location)
  if (tepval->select == PROXY_SEL_WRR_HASH && !tepval->chwbl_config) {
    // Allocate CHWBL config for load tracking
    tepval->chwbl_config = calloc(1, sizeof(chwbl_config_t));
    if (tepval->chwbl_config) {
      tepval->chwbl_config->mean_load_factor = 175;  // 1.75x average (same as CHWBL)
      tepval->chwbl_config->replication = 256;       // Total vnodes (weighted allocation)
      tepval->chwbl_config->prefix_hash_level = (arg && arg->chwbl_prefix_hash_level > 0) ? arg->chwbl_prefix_hash_level : 1;  // From config or default L1

      // Initialize load trackers for all endpoints
      for (int i = 0; i < tepval->n_eps; i++) {
        atomic_init(&tepval->chwbl_config->ep_loads[i].active_conns, 0);
        atomic_init(&tepval->chwbl_config->ep_loads[i].total_requests, 0);
        tepval->chwbl_config->ep_loads[i].last_update_ts = time(NULL);
        tepval->chwbl_config->ep_loads[i].ep_available = (tepval->eps[i].inv == 0) ? 1 : 0;
      }

      // Build weighted consistent hash ring
      if (chwbl_build_weighted_ring(tepval) < 0) {
        log_error("WRR_HASH: Failed to build weighted hash ring for rule %u", tepval->_id);
        free(tepval->chwbl_config);
        tepval->chwbl_config = NULL;
        tepval->hash_ring = NULL;
      } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_info("WRR_HASH: Initialized for rule %u with %d endpoints (weighted vnodes)",
                 tepval->_id, tepval->n_eps);
        // Log endpoint weights and vnode allocation
        for (int i = 0; i < tepval->n_eps; i++) {
          log_info("P3.5:   EP%d: %s:%u weight=%d",
                   i, inet_ntoa(*(struct in_addr *)&tepval->eps[i].xip),
                   ntohs(tepval->eps[i].xport), tepval->eps[i].weight);
        }
#endif
      }
    } else {
      log_error("WRR_HASH: Failed to allocate config for rule %u", tepval->_id);
      tepval->hash_ring = NULL;
    }
  }
#endif /* HAVE_DP_GPU_ROUTING */

  /* Should the index not be built, the pool goes the way of a deleted one
   * and the listener stays up with no pool: the caller is told, and
   * nothing serves the rule. */
  int ix_rc = sp_pool_link(node, tepval);
  if (ix_rc != 0)
    sp_pool_unlinked(tepval);

  /* new service: attach any shaper config stored ahead of rule creation */
  qos_apply_stored_cfg(node);

  node->next = proxy_struct->head;
  proxy_struct->head = node;

  PROXY_UNLOCK();

  return ix_rc == 0 ? 0 : -ENOMEM;
}

int
proxy_delete_entry(proxy_ent_t *ent, proxy_arg_t *arg)
{
  int ret = 0, fd = 0;
  void *ssl_ctx = NULL;
  void *ssl_epctx = NULL;

  PROXY_LOCK();

  /* Release the shaper state for this service before teardown: drop the
   * stored config (a later rule on the same VIP:port must not inherit it —
   * a surviving policer association is re-driven by the policer ticker) and
   * wake any parked readers so their connections tear down promptly instead
   * of hanging HUP-armed until a client timeout. */
  qos_service_teardown(ent);

  ret = proxy_delete_entry__(ent, arg, &fd, &ssl_ctx, &ssl_epctx);
  PROXY_UNLOCK();

  if (fd > 0) {
    notify_delete_ent(proxy_struct->ns, fd, 0);
    close(fd);
  }

  return ret;
}
/* Drain management moved to sockproxy_health.c */

/* pd_parked_drain_ep — pop EVERY parked-admission entry for ep_index and wake
 * each owner worker to re-drive selection. The slot-free dequeue (pd_cleanup)
 * pops only ONE parked head per dying in-flight conn, so a FIFO deeper than
 * the dying-conn count stranded the remainder until the max-park reap 503'd
 * them. Called on the transitions that make the EP ineligible for selection
 * (health inv-flip, circuit-breaker OPEN): every woken conn re-drives
 * selection on its own owner worker (gen-validated in pd_resume_parked; a
 * recycled fd is dropped, an already-resumed conn is a no-op) and selection
 * excludes this EP, so the queue fails over instead of timing out. Entries
 * are popped under pd_parked_lock, wakes issued after, mirroring the
 * slot-free dequeue pattern. Empty FIFO (feature off included) = no-op. */
void
pd_parked_drain_ep(proxy_epval_t *tepval, int ep_index, const char *why)
{
  pd_parked_ent_t drained[PD_MAX_QUEUE_DEPTH];
  uint32_t n_drained = 0;

  if (!tepval || ep_index < 0 || ep_index >= tepval->n_eps ||
      !proxy_struct || !proxy_struct->ns) {
    return;
  }

  pthread_mutex_lock(&tepval->pd_parked_lock);
  while (n_drained < PD_MAX_QUEUE_DEPTH &&
         pd_parked_pop_head(&tepval->pd_parked[ep_index],
                            &drained[n_drained])) {
    n_drained++;
  }
  pthread_mutex_unlock(&tepval->pd_parked_lock);

  for (uint32_t di = 0; di < n_drained; di++) {
    if (drained[di].fd <= 0) continue;
    int owner = notify_owner_thr(proxy_struct->ns, drained[di].fd);
    int wrc = (owner >= 0)
        ? notify_wake_worker(proxy_struct->ns, owner, drained[di].fd)
        : -1;
    if (wrc != 0) {
      log_warn("[PD_ADMISSION] %s drain: wake failed (rc=%d) for parked "
               "fd=%d (owner=%d) — relying on max-park reap",
               why, wrc, drained[di].fd, owner);
    }
  }
  if (n_drained > 0) {
    log_info("[PD_ADMISSION] %s drain: ep=%d released %u parked conn(s) "
             "for re-selection", why, ep_index, n_drained);
  }
}

// P2 Task 1.3: Lightweight endpoint health update with graceful draining
//
// This function ONLY updates the inactive flag without full rule reconfiguration
// providing a 100x performance improvement (50-100ms → <1ms) over full rule sync.
//
// CONNECTION DRAINING BEHAVIOR:
//
// When marking endpoint INACTIVE (inactive=1):
//   * NEW connections: Will NOT select this endpoint (inv=1, ep_available=0)
//   * EXISTING connections: Continue using established file descriptors (graceful draining)
//   * Draining time: Depends on connection lifetime and natural termination
//   * No connections are force-closed - they drain naturally as clients disconnect
//
// When marking endpoint ACTIVE (inactive=0):
//   * NEW connections: Immediately available for selection (inv=0, ep_available=1)
//   * EXISTING connections: Unaffected (continue normally)
//
// This provides zero-downtime health updates with automatic graceful draining.
// For controlled draining with timeouts, use the draining policy features (Task 2.2).
//
// Updates performed (only 2 bytes changed):
//   1. tepval->eps[ep_index].inv = inactive (1 byte)
//   2. tepval->chwbl_config->ep_loads[ep_index].ep_available = !inactive (1 byte)
//
// No hash ring rebuild, no socket operations, no connection termination.
/* Apply one health transition to ONE endpoint of ONE pool.
 *
 * Split out so the address-keyed entry point below can run it once per pool
 * with THAT pool's own index. Every side effect here is indexed - the session
 * sweep, the trie removal, the parked-client drain, the drain state - so
 * running it with an index resolved in a different pool touches the wrong
 * rows. Caller holds PROXY_LOCK.
 */
static void
ep_health_apply(proxy_map_ent_t *ent, proxy_epval_t *tepval, int ep_index,
                uint8_t inactive, time_t now)
{
  uint8_t old_state = tepval->eps[ep_index].inv;

  tepval->eps[ep_index].inv = inactive;

  // P2: Proactive session cleanup when endpoint becomes inactive
  if (inactive && old_state == 0) {
    // CRITICAL: Remove all stale session mappings for this endpoint
    // This prevents memory waste and avoids re-learning overhead on every request
    uint32_t cleaned = cleanup_endpoint_sessions(ent, ep_index, tepval);
    if (cleaned > 0) {
      log_info("[EP_HEALTH] Endpoint[%d] marked inactive, cleaned %u session mappings",
               ep_index, cleaned);
    }

    /* remove dead EP from trie to prevent stale Tier 1 matches */
    if (tepval->pd_trie) {
      pthread_rwlock_wrlock(&tepval->pd_trie_lock);
      pd_trie_remove_ep(tepval->pd_trie, ep_index);
      pthread_rwlock_unlock(&tepval->pd_trie_lock);
    }
    radix_pool_t *rradix = sp_radix_active(tepval);
    if (rradix)
      radix_pool_purge_ep(rradix, (unsigned)ep_index);

    /* Release every client parked on the now-dead EP for
     * re-selection (see pd_parked_drain_ep). */
    pd_parked_drain_ep(tepval, ep_index, "ep-down");

    // P2: Handle draining based on policy
    if (tepval->drain_policy == DRAIN_POLICY_TIMED) {
      // Count current active connections
      uint32_t active_conns = count_active_connections_to_endpoint(ent, ep_index);

      tepval->drain_state[ep_index].is_draining = 1;
      tepval->drain_state[ep_index].drain_start_ts = now;
      tepval->drain_state[ep_index].active_conns_at_start = active_conns;
    } else if (tepval->drain_policy == DRAIN_POLICY_IMMEDIATE) {
      // Force-close immediately
      force_close_endpoint_connections(ent, ep_index);
    }
  } else if (!inactive && old_state == 1) {
    // Transitioning from inactive -> active (cancel draining)
    if (tepval->drain_state[ep_index].is_draining) {
      tepval->drain_state[ep_index].is_draining = 0;
    }
    /* Back in service: its admission ceiling ramps up over the pool's
     * warm-up window instead of taking a full share of a burst cold. */
    if (tepval->ai_gw_mode || tepval->mcp_stateless)
      fc_ep_warm_start(&tepval->fc, ep_index, 0);
  }

  log_info("EP health updated - %s:%u pool='%s' ep[%d] %u->%u",
           inet_ntoa(*(struct in_addr *)&tepval->eps[ep_index].xip),
           ntohs(tepval->eps[ep_index].xport),
           tepval->ephash_key, ep_index, old_state, inactive);
}

/* Health is a property of the ENDPOINT, not of a pool.
 *
 * A service with model-keyed rules holds several proxy_epval_t pools, each
 * numbering its own eps[] from 0, and one backend address may appear in more
 * than one of them. An index therefore names an endpoint only inside the pool
 * that produced it, while an ADDRESS names the same backend everywhere - so
 * that is what this keys on, and every pool holding it is updated with its
 * OWN index.
 *
 * ep_port == 0 matches any port on the address, which is what a host-level
 * signal (a GPU node going red) means. A non-zero port matches exactly, so a
 * per-backend probe cannot mark a sibling listener on the same host down.
 *
 * Returns 0 if at least one endpoint matched, -ENOENT if none did.
 */
int
proxy_update_ep_health_by_addr(proxy_ent_t *key, uint32_t ep_ip,
                               uint16_t ep_port, uint8_t inactive)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  time_t now = time(NULL);
  int matched = 0;

  if (!key) {
    log_error("proxy_update_ep_health_by_addr - invalid key");
    return -EINVAL;
  }

  PROXY_LOCK();

  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      /* EVERY pool, not the first: the loop below must not return from
       * inside its body. A backend shared by two model pools is one backend,
       * and a health signal for it applies to both rows. */
      HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
        for (int i = 0; i < tepval->n_eps; i++) {
          if (!ep_health_addr_matches(tepval->eps[i].xip, tepval->eps[i].xport,
                                      ep_ip, ep_port))
            continue;
          ep_health_apply(ent, tepval, i, inactive, now);
          matched++;
        }
      }

      PROXY_UNLOCK();
      if (matched == 0) {
        /* inet_ntoa returns ONE static buffer, so two of them in a single
         * call print the same address twice - here that would name the
         * service as the missing endpoint. Separate buffers, as elsewhere in
         * this file. */
        char ep_str[INET_ADDRSTRLEN], svc_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, (struct in_addr *)&ep_ip, ep_str, sizeof(ep_str));
        inet_ntop(AF_INET, (struct in_addr *)&key->xip, svc_str, sizeof(svc_str));
        log_error("EP health - %s:%u not found in service %s:%u",
                  ep_str, ntohs(ep_port), svc_str, ntohs(key->xport));
        return -ENOENT;
      }
      /* "every pool" is the point of this function, so say how many rows the
       * signal actually reached - one is the normal single-pool case, more
       * means the backend is shared. */
      log_info("EP health - %s:%u -> inactive=%u applied to %d endpoint row(s)",
               inet_ntoa(*(struct in_addr *)&ep_ip), ntohs(ep_port),
               inactive, matched);
      return 0;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("P2: proxy_update_ep_health_by_addr - entry not found for %s:%u",
            inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport));
  return -ENOENT;
}

int
proxy_update_ep_health(proxy_ent_t *key, int ep_index, uint8_t inactive)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval;
  time_t now = time(NULL);
  unsigned int n_pools;

  if (!key || ep_index < 0) {
    log_error("P2: proxy_update_ep_health - invalid parameters");
    return -EINVAL;
  }

  PROXY_LOCK();

  // Find existing proxy entry
  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      n_pools = HASH_COUNT(ent->val.ephash);

      if (n_pools == 0) {
        PROXY_UNLOCK();
        log_error("P2: proxy_update_ep_health - no ephash entry found");
        return -ENOENT;
      }

      /* An index is pool-local. With several pools on this service the
       * caller's index names no particular endpoint - it used to be resolved
       * against whichever pool hashed first, which marked a healthy backend
       * down and left the failed one taking traffic. Refuse instead, and let
       * the caller use the address-keyed entry point above; the Go side
       * treats a non-zero return as "fall back to a full rule sync", which
       * converges correctly. */
      if (!ep_health_index_is_resolvable(n_pools)) {
        PROXY_UNLOCK();
        log_error("P2: proxy_update_ep_health - %u pools on %s:%u, an endpoint "
                  "index names none of them; use proxy_update_ep_health_by_addr",
                  n_pools, inet_ntoa(*(struct in_addr *)&key->xip),
                  ntohs(key->xport));
        return -EINVAL;
      }

      /* Exactly one pool by the check above, and uthash's head IS that
       * element - so take it directly rather than iterating. Returning from
       * inside a HASH_ITER body is precisely the shape that made this
       * function only ever touch the first pool; it is not reintroduced here
       * even in a case where one iteration is all there is. */
      tepval = ent->val.ephash;

      // Validate endpoint index
      if (ep_index >= tepval->n_eps) {
        PROXY_UNLOCK();
        log_error("P2: proxy_update_ep_health - invalid ep_index %d (max: %d)",
                  ep_index, tepval->n_eps);
        return -EINVAL;
      }

      ep_health_apply(ent, tepval, ep_index, inactive, now);

      PROXY_UNLOCK();

      // Note: Existing connections continue (graceful draining by default)
      // - NEW connections: Will skip this endpoint if inactive=1
      // - EXISTING connections: Continue using established sockets
      // - Timed policy: Will force-close after drain_timeout_sec
      // - Immediate policy: Connections closed immediately

      return 0;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("P2: proxy_update_ep_health - entry not found for %s:%u",
            inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport));
  return -ENOENT;
}

// KV binding-dataplane contract: install/refresh the packed
// [binding_gen|flags|api_mode|eligible] word on every ephash entry of the
// keyed service (lookup + lock pattern: proxy_update_ep_health above; the
// word write itself is pd_kv_exact_contract_set, the tree's single writer).
// Synchronous CGO setter — the Go caller's ACK is (rc == 0 && *applied ==
// the word it requested); any other outcome escalates per plan §7.4 (retry,
// then the Go deny set fences the rule regardless of C-side state).
int
proxy_update_kv_exact_contract(proxy_ent_t *key, uint32_t binding_gen,
                               uint8_t api_mode, uint8_t eligible,
                               uint64_t *applied)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  int rc = -ENOENT;

  if (!key || !applied) {
    log_error("proxy_update_kv_exact_contract - invalid parameters");
    return -EINVAL;
  }

  PROXY_LOCK();

  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
        rc = pd_kv_exact_contract_set(tepval, binding_gen, api_mode,
                                      eligible, applied);
        if (rc != 0) {
          PROXY_UNLOCK();
          log_error("proxy_update_kv_exact_contract - set failed rc=%d gen=%u",
                    rc, binding_gen);
          return rc;
        }
      }
      PROXY_UNLOCK();
      if (rc == -ENOENT) {
        log_error("proxy_update_kv_exact_contract - no ephash entry found");
        return rc;
      }
      log_info("KV contract updated - %s:%u gen=%u api_mode=%u eligible=%u",
               inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
               binding_gen, api_mode, eligible);
      return 0;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("proxy_update_kv_exact_contract - entry not found for %s:%u",
            inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport));
  return -ENOENT;
}

// P2 GPU-Aware: Update endpoint health by IP address lookup.
// A host-level signal (a GPU node turning red) applies to every listener on
// that address, so this is the any-port case of the address-keyed update.
int
proxy_update_ep_health_by_ip(proxy_ent_t *key, uint32_t ep_ip, uint8_t inactive)
{
  if (key) {
    /* Separate buffers: inet_ntoa has one static buffer, so calling it twice
     * in a single log line prints one address in both slots. */
    char svc_str[INET_ADDRSTRLEN], ep_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, (struct in_addr *)&key->xip, svc_str, sizeof(svc_str));
    inet_ntop(AF_INET, (struct in_addr *)&ep_ip, ep_str, sizeof(ep_str));
    log_info("proxy_update_ep_health_by_ip called - svc=%s:%u ep=%s inactive=%u",
             svc_str, ntohs(key->xport), ep_str, inactive);
  }
  return proxy_update_ep_health_by_addr(key, ep_ip, 0, inactive);
}

/* ==========================================================================
 * Tier-1 (L7) byte shaper — control plane + refill/wake engine.
 *
 * The bucket itself and the burst-loop enforcement live on the relay hot
 * path (handle_client_data); everything here is control/slow path. Config is
 * stored in a small key-indexed table so a policer attached BEFORE its LB
 * rule exists converges when proxy_add_entry later creates the entry, and so
 * a rule re-create keeps its shaper without a control-plane round trip.
 *
 * Locking: the store and all cfg mutation are under PROXY_LOCK (write); the
 * tick walks entries under PROXY_RDLOCK. Bucket state is atomics-only.
 * ========================================================================== */

#define QOS_CFG_STORE_MAX   512
#define QOS_TICK_QUANTUM_NS 5000000ULL   /* refill/wake sweep every 5ms */

struct qos_cfg_slot {
  proxy_ent_t key;
  struct proxy_qos_cfg cfg;
  int valid;
};

static struct qos_cfg_slot qos_cfg_store[QOS_CFG_STORE_MAX]; /* PROXY_LOCK */
static _Atomic uint64_t qos_last_tick_ns;

static uint64_t
qos_now_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* PROXY_LOCK held. Returns the slot for key; allocates a free one when
 * alloc != 0. NULL when absent (or the store is full). */
static struct qos_cfg_slot *
qos_store_find(proxy_ent_t *key, int alloc)
{
  struct qos_cfg_slot *free_slot = NULL;
  for (int i = 0; i < QOS_CFG_STORE_MAX; i++) {
    if (qos_cfg_store[i].valid) {
      if (cmp_proxy_ent(&qos_cfg_store[i].key, key)) {
        return &qos_cfg_store[i];
      }
    } else if (!free_slot) {
      free_slot = &qos_cfg_store[i];
    }
  }
  if (alloc && free_slot) {
    memset(free_slot, 0, sizeof(*free_slot));
    memcpy(&free_slot->key, key, sizeof(*key));
    return free_slot;
  }
  return NULL;
}

/* PROXY_LOCK held. Wake every parked fd on the bucket — used when shaping is
 * disabled (a parked fd would otherwise stay HUP-armed forever) and on rate
 * changes. Wakes route to each fd's owner worker; resume is gen-validated so
 * stale entries are harmless. */
static void
qos_wake_all_parked(struct proxy_qos_bucket *b)
{
  struct qos_parked_fd wake[QOS_MAX_PARKED];
  int n;

  pthread_mutex_lock(&b->park_lock);
  n = b->n_parked;
  if (n > 0) {
    memcpy(wake, b->parked, (size_t)n * sizeof(wake[0]));
    b->n_parked = 0;
  }
  pthread_mutex_unlock(&b->park_lock);

  for (int i = 0; i < n; i++) {
    notify_wake_worker(proxy_struct->ns, wake[i].owner_thr, wake[i].fd);
  }
}

/* PROXY_LOCK held. Applies cfg to a live entry. Enabling (or a rate change)
 * re-inits the bucket to a full burst; disabling releases parked readers. */
static void
qos_apply_cfg(proxy_map_ent_t *ent, const struct proxy_qos_cfg *cfg)
{
  int was_on = ent->qos_cfg.cir_Bps != 0;
  int now_on = cfg->cir_Bps != 0;

  if (!was_on && now_on) {
    pthread_mutex_init(&ent->qos_up.park_lock, NULL);
    ent->qos_up.n_parked = 0;
    pthread_mutex_init(&ent->qos_down.park_lock, NULL);
    ent->qos_down.n_parked = 0;
  }

  ent->qos_cfg = *cfg;

  if (now_on) {
    /* both buckets are (re)armed; the burst-loop gate consults qos_cfg.dir,
     * so a direction the config leaves un-shaped simply never drains its
     * bucket — no per-direction init dance needed */
    qos_bucket_init(&ent->qos_up, cfg, qos_now_ns());
    qos_bucket_init(&ent->qos_down, cfg, qos_now_ns());
    log_info("qos: shaper on %s:%u cir=%luB/s cbs=%uB dir=0x%x mode=%d",
             inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
             (unsigned long)cfg->cir_Bps, qos_effective_cbs(cfg),
             cfg->dir, cfg->mode);
  }
  if (was_on) {
    /* rate change or disable: parked readers re-evaluate against the new
     * config on their owner workers */
    qos_wake_all_parked(&ent->qos_up);
    qos_wake_all_parked(&ent->qos_down);
    if (!now_on) {
      log_info("qos: shaper off %s:%u",
               inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport));
    }
  }
}

/* Called from proxy_add_entry (PROXY_LOCK held) for both the create and the
 * in-place refresh path: a stored config survives rule re-creation. */
static void
qos_apply_stored_cfg(proxy_map_ent_t *ent)
{
  struct qos_cfg_slot *slot = qos_store_find(&ent->key, 0);
  if (slot && slot->cfg.cir_Bps && !ent->qos_cfg.cir_Bps) {
    qos_apply_cfg(ent, &slot->cfg);
  }
}

/* Called from proxy_delete_entry (PROXY_LOCK held): drop the stored config
 * for the service and release its parked readers so teardown never leaves a
 * connection HUP-armed with no wake source. */
static void
qos_service_teardown(proxy_ent_t *key)
{
  struct qos_cfg_slot *slot = qos_store_find(key, 0);
  if (slot) {
    slot->valid = 0;
  }
  for (proxy_map_ent_t *ent = proxy_struct->head; ent; ent = ent->next) {
    if (cmp_proxy_ent(&ent->key, key)) {
      if (ent->qos_cfg.cir_Bps) {
        qos_wake_all_parked(&ent->qos_up);
        qos_wake_all_parked(&ent->qos_down);
      }
      break;
    }
  }
}

int
proxy_update_qos_config(struct proxy_ent *key, uint64_t cir_bps,
                        uint64_t pir_bps, uint32_t cbs_bytes,
                        uint8_t dir, uint8_t mode)
{
  proxy_map_ent_t *ent;
  struct proxy_qos_cfg cfg = { 0 };

  if (!key) {
    return -EINVAL;
  }

  /* rates arrive in bits/sec (policer API unit); the shaper meters bytes */
  cfg.cir_Bps = cir_bps / 8;
  cfg.pir_Bps = pir_bps / 8;   /* reserved: single-rate shaping for now */
  cfg.cbs_bytes = cbs_bytes;
  cfg.dir = dir ? dir : QOS_DIR_UPLOAD;
  cfg.mode = mode ? mode : QOS_MODE_SHAPE;

  if (cfg.mode != QOS_MODE_SHAPE && cfg.cir_Bps) {
    log_error("qos: mode %d unsupported (shape only)", cfg.mode);
    return -EOPNOTSUPP;
  }

  PROXY_LOCK();

  if (cfg.cir_Bps == 0) {
    struct qos_cfg_slot *slot = qos_store_find(key, 0);
    if (slot) {
      slot->valid = 0;
    }
  } else {
    struct qos_cfg_slot *slot = qos_store_find(key, 1);
    if (!slot) {
      PROXY_UNLOCK();
      log_error("qos: config store full (%d services)", QOS_CFG_STORE_MAX);
      return -ENOSPC;
    }
    slot->cfg = cfg;
    slot->valid = 1;
  }

  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (cmp_proxy_ent(&ent->key, key)) {
      qos_apply_cfg(ent, &cfg);
      break;
    }
  }

  PROXY_UNLOCK();
  return 0;
}

/* Park the reading side of fd on its direction's bucket. Returns 0 on
 * success; -1 when the ring is full, in which case the caller lets the read
 * proceed unshaped for this burst (availability over precision — a full ring
 * means hundreds of throttled conns already queued). */
static int
qos_park_reader(struct proxy_qos_bucket *b, proxy_fd_ent_t *pfe, int fd)
{
  int owner = notify_owner_thr(proxy_struct->ns, fd);

  pthread_mutex_lock(&b->park_lock);
  if (b->n_parked >= QOS_MAX_PARKED) {
    pthread_mutex_unlock(&b->park_lock);
    return -1;
  }
  b->parked[b->n_parked].fd = fd;
  b->parked[b->n_parked].gen =
      atomic_load_explicit(&pfe->gen, memory_order_acquire);
  b->parked[b->n_parked].owner_thr = owner;
  b->n_parked++;
  pthread_mutex_unlock(&b->park_lock);

  /* flags BEFORE the poll-mask change so a racing event observes the park */
  pfe->qos_parked = 1;
  pfe->qos_was_parked = 1;
  pfe->read_paused = 1;
  pfe->qos_park_ns = qos_now_ns();
  atomic_fetch_add_explicit(&b->parks, 1, memory_order_relaxed);
  sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_HUP, pfe, pfe->gen);
  return 0;
}

/* Resolve the shaper bucket this pfe reads against, or NULL when the service
 * is un-shaped in this direction. Single definition shared by the relay burst
 * loop (which meters against it) and the resume path (which closes out the
 * park-duration counter) so the two can never disagree on which bucket owns a
 * connection. An H2 session is never shaped: a connection-level pause would
 * head-of-line-block every stream on it. */
static struct proxy_qos_bucket *
qos_bucket_for_pfe(proxy_fd_ent_t *pfe)
{
  proxy_map_ent_t *ent;

  if (!pfe || !pfe->head || pfe->h2_session) {
    return NULL;
  }
  ent = (proxy_map_ent_t *)pfe->head;
  if (ent->qos_cfg.cir_Bps == 0) {
    return NULL;
  }
  if (pfe->odir == 0 && (ent->qos_cfg.dir & QOS_DIR_UPLOAD)) {
    return &ent->qos_up;
  }
  if (pfe->odir == 1 && (ent->qos_cfg.dir & QOS_DIR_DOWNLOAD)) {
    return &ent->qos_down;
  }
  return NULL;
}

/* Resume half of the park/resume pair — invoked on the fd's OWNER worker via
 * the notify wake path (see pd_resume_parked, which dispatches here first).
 * Re-arms EPOLLIN; the pending payload is still unread in the socket buffer,
 * so level-triggered poll re-drives handle_client_data naturally. Returns 1
 * when the fd was a QoS park (caller stops), 0 otherwise. */
static int
qos_resume_reader(int fd, proxy_fd_ent_t *pfe)
{
  if (!pfe->qos_parked) {
    return 0;
  }
  /* close out the park interval before the flags clear. The bucket is
   * re-resolved rather than remembered: if the shaper was reconfigured off
   * mid-park the interval is simply dropped, which is preferable to writing
   * into a bucket that no longer meters this connection. */
  qos_bucket_note_park(qos_bucket_for_pfe(pfe), pfe->qos_park_ns, qos_now_ns());
  pfe->qos_park_ns = 0;
  pfe->qos_parked = 0;
  pfe->read_paused = 0;
  sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe, pfe->gen);
  return 1;
}

/* Notifier tick: refill every active bucket and wake parked readers when
 * tokens returned. Runs opportunistically from EVERY worker's poll loop (not
 * only the timeout branch — under sustained event load poll never times out,
 * and parked fds must not starve); the CAS on qos_last_tick_ns elects one
 * refiller per quantum, so the common case is a single atomic load. */
static void proxy_bepool_sweep(int thread);

void
proxy_qos_tick(int thread)
{
  proxy_bepool_sweep(thread);   /* each worker its own table: before the election below */
  sp_pd_refusal_tick();
  proxy_map_ent_t *ent;

  if (!proxy_struct) {
    return;
  }

  uint64_t now = qos_now_ns();
  uint64_t last = atomic_load_explicit(&qos_last_tick_ns, memory_order_relaxed);
  if (now - last < QOS_TICK_QUANTUM_NS) {
    return;
  }
  if (!atomic_compare_exchange_strong_explicit(&qos_last_tick_ns, &last, now,
                                               memory_order_acq_rel,
                                               memory_order_relaxed)) {
    return;
  }

  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (ent->qos_cfg.cir_Bps == 0) {
      continue;
    }
    /* each enabled direction refills its own bucket at the full CIR — the
     * directions are independent meters, not halves of a shared one */
    struct proxy_qos_bucket *dirs[2] = { &ent->qos_up, &ent->qos_down };
    for (int d = 0; d < 2; d++) {
      struct proxy_qos_bucket *b = dirs[d];
      qos_bucket_refill(b, ent->qos_cfg.cir_Bps,
                        qos_effective_cbs(&ent->qos_cfg), now);
      if (atomic_load_explicit(&b->tokens, memory_order_relaxed) > 0) {
        qos_wake_all_parked(b);
      }
    }
  }
  PROXY_UNLOCK();
}

/* Snapshot the Tier-1 shaper state of every shaped service for the Prometheus
 * exporter (api/prometheus/qos_shaper_metrics.go). Runs off the hot path on
 * the metrics goroutine: it walks the service list under PROXY_RDLOCK and
 * takes each bucket's park_lock only to read the parked depth — the same
 * PROXY -> park_lock order qos_wake_all_parked already uses.
 *
 * Counters are exported RAW (cumulative, never reset here). A service that is
 * deleted and re-created starts from zero, which Prometheus reads as a counter
 * reset — the correct interpretation, since the shaper state is genuinely new.
 */
int
proxy_get_qos_stats(proxy_qos_svc_stat_t *out, int max)
{
  proxy_map_ent_t *ent;
  int n = 0;

  if (!out || max <= 0 || !proxy_struct) {
    return 0;
  }

  memset(out, 0, (size_t)max * sizeof(*out));

  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent && n < max; ent = ent->next) {
    if (ent->qos_cfg.cir_Bps == 0) {
      continue;
    }

    proxy_qos_svc_stat_t *st = &out[n];
    struct proxy_qos_bucket *dirs[2] = { &ent->qos_up, &ent->qos_down };

    st->xip = ent->key.xip;
    st->xport = ntohs(ent->key.xport);
    st->protocol = ent->key.protocol;
    st->dir = ent->qos_cfg.dir;
    st->cir_bps = ent->qos_cfg.cir_Bps;
    st->cbs_bytes = qos_effective_cbs(&ent->qos_cfg);

    for (int d = 0; d < 2; d++) {
      struct proxy_qos_bucket *b = dirs[d];

      st->bytes_pass[d] = atomic_load_explicit(&b->bytes_pass, memory_order_relaxed);
      st->bytes_delayed[d] = atomic_load_explicit(&b->bytes_delayed, memory_order_relaxed);
      st->parks[d] = atomic_load_explicit(&b->parks, memory_order_relaxed);
      st->park_ns[d] = atomic_load_explicit(&b->park_ns_total, memory_order_relaxed);
      st->tokens[d] = atomic_load_explicit(&b->tokens, memory_order_relaxed);

      pthread_mutex_lock(&b->park_lock);
      st->n_parked[d] = (uint32_t)(b->n_parked > 0 ? b->n_parked : 0);
      pthread_mutex_unlock(&b->park_lock);
    }
    n++;
  }
  PROXY_UNLOCK();

  return n;
}

/* One row per model pool of every AI-gateway service, in every gate mode.
 * Counters are exported raw, like the shaper's: a pool that is deleted and
 * re-created starts from zero, which Prometheus reads as a counter reset.
 * The per-role endpoint gauges are summed over the pool's endpoints here so
 * the export carries no endpoint index (no per-endpoint series). */
_Static_assert(PROXY_FC_ROLES == FC_ROLES, "role count drifted from sockproxy_fc.h");
_Static_assert(PROXY_FC_REASONS == FC_R_COUNT, "reason count drifted from sockproxy_fc.h");
_Static_assert(PROXY_FC_BAND_OUTCOMES == FC_BO_COUNT,
               "band outcome count drifted from sockproxy_fc.h");
_Static_assert(FC_MAX_EP == MAX_PROXY_EP, "endpoint bound drifted from sockproxy.h");
_Static_assert(PROXY_FC_QWAIT_BUCKETS == FC_QWAIT_BUCKETS, "wait bucket count drifted from sockproxy_fc.h");
_Static_assert(PROXY_FC_LIMITS + PROXY_FC_ADAPT_LIMITS + 2 + PROXY_FC_BAND_LIMITS == FC_LIMITS,
               "limit count drifted from sockproxy_fc.h");
_Static_assert(PROXY_FC_BAND_LIMITS == FC_BAND_LIMITS && PROXY_FC_BANDS == FC_BANDS,
               "band counts drifted from sockproxy_fc.h");
_Static_assert(FC_L_WAKE_POLICY == FC_L_EXPOSE_HEADERS + 1,
               "the band knobs' sources follow the admission headers'");
_Static_assert(FC_L_ADAPTIVE == PROXY_FC_LIMITS,
               "the adaptive limits must follow the first block");
_Static_assert(FC_L_TENANT_SHARE == PROXY_FC_LIMITS + PROXY_FC_ADAPT_LIMITS,
               "the tenant share's source follows the adaptive block");
_Static_assert(FC_L_EXPOSE_HEADERS == FC_L_TENANT_SHARE + 1,
               "the admission headers' source follows the tenant share's");

static void
sp_fc_fill_queue_stat(fc_state_t *fc, proxy_fc_svc_stat_t *st)
{
  st->queued = fc_queued(fc);
  st->max_queue_depth = fc->cfg.max_queue_depth;
  st->max_queue_wait_ms = fc->cfg.max_queue_wait_ms;
  for (int b = 0; b < FC_QWAIT_BUCKETS; b++) {
    st->qwait_bucket[b] = atomic_load_explicit(&fc->qwait_bucket[b],
                                               memory_order_relaxed);
  }
  st->qwait_sum_ms = atomic_load_explicit(&fc->qwait_sum_ms, memory_order_relaxed);
  st->qwait_count = atomic_load_explicit(&fc->qwait_count, memory_order_relaxed);
  st->telemetry_stale_ms = fc->cfg.telemetry_stale_ms;
  for (int l = 0; l < PROXY_FC_LIMITS; l++)
    st->src[l] = fc->cfg.src[l];
  st->effective_max_outstanding = fc_svc_cap(fc);
  st->warmup_ms = fc->cfg.warmup_ms;
  st->ttft_target_ms = fc->cfg.ttft_target_ms;
  st->adaptive = fc->cfg.adaptive;
  st->adapt_state = atomic_load_explicit(&fc->adapt_state, memory_order_relaxed);
  st->adapt_reason = atomic_load_explicit(&fc->adapt_reason, memory_order_relaxed);
  for (int l = 0; l < PROXY_FC_ADAPT_LIMITS; l++)
    st->src_adapt[l] = fc->cfg.src[PROXY_FC_LIMITS + l];
  st->warming_eps = (uint16_t)fc_warming_eps(fc, fc_now_ns());
  st->adapt_down = atomic_load_explicit(&fc->adapt_moves[0], memory_order_relaxed);
  st->adapt_up = atomic_load_explicit(&fc->adapt_moves[1], memory_order_relaxed);
  st->tenants_active = fc_tenants_active((fc_state_t *)fc);
  st->tenant_slots = fc_tenant_slots(fc);
  st->tenant_share_pct = fc->cfg.tenant_share_pct;
  st->src_tenant = fc->cfg.src[FC_L_TENANT_SHARE];
  st->expose_headers = fc->cfg.expose_headers;
  st->src_expose = fc->cfg.src[FC_L_EXPOSE_HEADERS];
  for (int b = 0; b < FC_BANDS; b++) {
    st->band_inflight[b] = fc_band_inflight(fc, (uint8_t)b);
    st->band_queued[b] = fc_band_queued(fc, (uint8_t)b);
    st->band_wait_ms[b] = fc->cfg.band_wait_ms[b];
    st->band_weight[b] = fc->cfg.band_weight[b];
    st->band_min_share_pct[b] = fc->cfg.band_min_share_pct[b];
    st->band_queue_pct[b] = fc->cfg.band_queue_pct[b];
  }
  st->critical_reserve_pct = fc->cfg.critical_reserve_pct;
  st->wake_policy = fc->cfg.wake_policy;
  st->shed_queue = fc->cfg.shed_queue;
  st->tenant_wake = fc->cfg.tenant_wake;
  st->llmd_headers = fc->cfg.llmd_headers;
  st->bands = fc->cfg.bands;
  st->band_fallback = fc->cfg.band_fallback;
  st->wake_policy_cfg = fc->cfg.wake_policy_cfg;
  st->shed_queue_cfg = fc->cfg.shed_queue_cfg;
  st->tenant_wake_cfg = fc->cfg.tenant_wake_cfg;
  for (int l = 0; l < PROXY_FC_BAND_LIMITS; l++)
    st->src_band[l] = fc->cfg.src[FC_L_WAKE_POLICY + l];
  for (int b = 0; b < FC_BANDS; b++)
    for (int o = 0; o < FC_BO_COUNT; o++)
      st->band_outcome[b][o] = fc_band_outcome(fc, (uint8_t)b, o);
}

int
proxy_get_fc_stats(proxy_fc_svc_stat_t *out, int max)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  int n = 0;

  if (!out || max <= 0 || !proxy_struct) {
    return 0;
  }

  memset(out, 0, (size_t)max * sizeof(*out));

  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent && n < max; ent = ent->next) {
    HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
      if (!tepval->ai_gw_mode && !tepval->mcp_stateless) {
        continue;
      }
      if (n >= max) {
        break;
      }

      proxy_fc_svc_stat_t *st = &out[n];
      const fc_state_t *fc = &tepval->fc;
      int n_eps = tepval->n_eps;

      if (n_eps > FC_MAX_EP) {
        n_eps = FC_MAX_EP;
      }

      st->xip = ent->key.xip;
      st->xport = ntohs(ent->key.xport);
      st->protocol = ent->key.protocol;
      st->mode = fc->cfg.mode;
      st->max_outstanding = fc->cfg.max_outstanding;
      st->inflight = fc_inflight(fc);
      for (int r = 0; r < FC_ROLES; r++) {
        uint32_t sum = 0;

        st->ep_cap[r] = fc->cfg.ep_cap[r];
        for (int ep = 0; ep < n_eps; ep++) {
          sum += fc_ep_inflight(fc, ep, r);
        }
        st->ep_inflight[r] = sum;
      }
      for (int d = 0; d < FC_R_COUNT; d++) {
        st->decisions[d] = atomic_load_explicit(&fc->decisions[d],
                                                memory_order_relaxed);
      }
      strncpy(st->pool, tepval->ephash_key, sizeof(st->pool) - 1);
      st->pool[sizeof(st->pool) - 1] = '\0';
      sp_fc_fill_queue_stat(fc, st);
      n++;
    }
  }
  PROXY_UNLOCK();

  return n;
}

/*
 * proxy_get_radix_stats - one entry per pool whose prefix affinity is on, for
 * the metrics exporter. Like proxy_get_fc_stats: the pools are walked under
 * the read lock in listener and table order, at most `max` are written and
 * the rest are not reported (the return value is the count written).
 */
int
proxy_get_radix_stats(proxy_radix_svc_stat_t *out, int max)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  radix_route_stats_t rs;
  radix_pool_t *r;
  int n = 0;

  if (!out || max <= 0 || !proxy_struct)
    return 0;
  memset(out, 0, (size_t)max * sizeof(*out));

  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent && n < max; ent = ent->next) {
    HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
      if ((r = sp_radix_active(tepval)) == NULL)
        continue;
      if (n >= max)
        break;

      proxy_radix_svc_stat_t *st = &out[n];

      memset(&rs, 0, sizeof(rs));
      radix_pool_stats_read(r, &rs);
      st->xip = ent->key.xip;
      st->xport = ntohs(ent->key.xport);
      st->protocol = ent->key.protocol;
      strncpy(st->pool, tepval->ephash_key, sizeof(st->pool) - 1);
      st->pool[sizeof(st->pool) - 1] = '\0';
      memcpy(st->decided, rs.decided, sizeof(st->decided));
      memcpy(st->learn, rs.learn, sizeof(st->learn));
      memcpy(st->scan_skip, rs.scan_skip, sizeof(st->scan_skip));
      n++;
    }
  }
  PROXY_UNLOCK();
  return n;
}

int
proxy_get_fc_state(struct proxy_ent *key, const char *host_url,
                   const char *path_prefix, const char *model_name,
                   proxy_fc_svc_stat_t *out)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval = NULL;
  char ephash_key[512];
  int rc = -1;

  if (!key || !out || !proxy_struct) {
    return -1;
  }
  build_ephash_key(ephash_key, sizeof(ephash_key), host_url ? host_url : "",
                   path_prefix ? path_prefix : "", model_name ? model_name : "");
  memset(out, 0, sizeof(*out));

  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    if (!cmp_proxy_ent(&ent->key, key)) {
      continue;
    }
    HASH_FIND_STR(ent->val.ephash, ephash_key, tepval);
    if (tepval) {
      const fc_state_t *fc = &tepval->fc;
      int n_eps = tepval->n_eps > FC_MAX_EP ? FC_MAX_EP : tepval->n_eps;

      out->xip = ent->key.xip;
      out->xport = ntohs(ent->key.xport);
      out->protocol = ent->key.protocol;
      out->mode = fc->cfg.mode;
      out->max_outstanding = fc->cfg.max_outstanding;
      out->inflight = fc_inflight(fc);
      for (int r = 0; r < FC_ROLES; r++) {
        uint32_t sum = 0;

        out->ep_cap[r] = fc->cfg.ep_cap[r];
        for (int ep = 0; ep < n_eps; ep++) {
          sum += fc_ep_inflight(fc, ep, r);
        }
        out->ep_inflight[r] = sum;
      }
      for (int d = 0; d < FC_R_COUNT; d++) {
        out->decisions[d] = atomic_load_explicit(&fc->decisions[d],
                                                 memory_order_relaxed);
      }
      strncpy(out->pool, tepval->ephash_key, sizeof(out->pool) - 1);
      out->pool[sizeof(out->pool) - 1] = '\0';
      sp_fc_fill_queue_stat(fc, out);
      rc = 0;
    }
    break;
  }
  PROXY_UNLOCK();
  return rc;
}

uint64_t
proxy_get_fc_inflight_total(void)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  uint64_t total = 0;

  if (!proxy_struct) {
    return 0;
  }
  PROXY_RDLOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
      if (tepval->ai_gw_mode || tepval->mcp_stateless) {
        total += fc_inflight(&tepval->fc);
      }
    }
  }
  PROXY_UNLOCK();
  return total;
}

/* Every request waiting in the pool's queue is ended with `kind`. Each
 * entry names an fd and the generation it was parked under; a connection
 * that was recycled meanwhile is left alone. The response goes out on the
 * connection's owner worker (sp_reap_request), later: when the pool itself
 * is going away (`detach`) the connection's pointer to it is dropped here,
 * so the response is built from the connection alone and never reads a
 * destroyed pool. PROXY_LOCK held. */
struct sp_fc_drain_ctx {
  uint8_t kind;
  uint8_t detach;
  fc_state_t *fc;                /* SP_REAP_FC_SHED: the pool whose evicted list is swept */
};

static int
sp_fc_drain_cb(void *ctx, const fc_queue_ent_t *e)
{
  const struct sp_fc_drain_ctx *d = ctx;
  uint64_t reg_gen = 0;
  proxy_fd_ent_t *pfe;

  pfe = (proxy_fd_ent_t *)notify_priv_of_fd(proxy_struct->ns, e->fd, &reg_gen);
  if (!pfe || pfe->fd != e->fd || reg_gen != e->gen ||
      atomic_load_explicit(&pfe->gen, memory_order_acquire) != e->gen) {
    return 0;
  }
  /* One swap decides the request: if the owner's resume made it first (its
   * turn, or its eviction claimed), this path answers nothing. An evicted
   * waiter is decided only with its entry still on the evicted list, taken
   * in the same step: (fd, gen) names the connection, not the wait, and
   * after the owner answered its eviction the next request on a kept
   * connection may be parked under the same pair. */
  if (d->kind == SP_REAP_FC_SHED
          ? !fc_queue_evicted_settle(d->fc, &pfe->fc, e->fd, e->gen)
          : !fc_permit_settle(&pfe->fc, FC_P_ENDED)) {
    return 0;
  }
  if (d->detach) {
    fc_permit_unbind(&pfe->fc);
  }
  pfe->pd_phase = PD_PHASE_ERROR;
  sp_reap_request(pfe, d->kind);
  return 1;
}

void
sp_fc_drain_pool(proxy_epval_t *tepval, uint8_t kind, int detach)
{
  struct sp_fc_drain_ctx d = { .kind = kind, .detach = (uint8_t)(detach != 0) };
  struct sp_fc_drain_ctx shed = { .kind = SP_REAP_FC_SHED,
                                  .detach = (uint8_t)(detach != 0),
                                  .fc = tepval ? &tepval->fc : NULL };

  if (!tepval || !proxy_struct || !proxy_struct->ns) {
    return;
  }
  fc_queue_drain(&tepval->fc, sp_fc_drain_cb, &d);
  /* An evicted waiter still owed its answer gets the one it was owed. */
  fc_queue_evicted_sweep(&tepval->fc, UINT64_MAX, sp_fc_drain_cb, &shed);
}

void
sp_fc_evicted_sweep(proxy_epval_t *tepval, uint64_t before_ns)
{
  struct sp_fc_drain_ctx shed = { .kind = SP_REAP_FC_SHED, .detach = 0,
                                  .fc = tepval ? &tepval->fc : NULL };

  if (!tepval || !proxy_struct || !proxy_struct->ns) {
    return;
  }
  fc_queue_evicted_sweep(&tepval->fc, before_ns, sp_fc_drain_cb, &shed);
}

void
proxy_fc_drain_set(int on)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;
  uint8_t kind = SP_REAP_FC_DRAINED;
  uint32_t drained = 0;

  fc_drain_set(on);
  if (!on || !proxy_struct) {
    log_info("[AIGateway] capacity gate drain %s", on ? "on" : "off");
    return;
  }
  PROXY_LOCK();
  for (ent = proxy_struct->head; ent; ent = ent->next) {
    HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
      if (!tepval->ai_gw_mode && !tepval->mcp_stateless) {
        continue;
      }
      drained += fc_queued(&tepval->fc);
      sp_fc_drain_pool(tepval, kind, 0);
    }
  }
  PROXY_UNLOCK();
  log_info("[AIGateway] capacity gate drain on: new inference requests are "
           "refused, %u waiting request(s) ended", drained);
}

uint64_t
proxy_get_fc_anomaly(int kind)
{
  if (kind < 0 || kind >= FC_A_COUNT) {
    return 0;
  }
  return atomic_load_explicit(&fc_anomaly_total[kind], memory_order_relaxed);
}

// P2: Configure draining policy for a proxy service
// This sets the draining behavior when endpoints are marked inactive
// policy: 0=GRACEFUL, 1=TIMED, 2=IMMEDIATE
int
proxy_set_drain_policy(proxy_ent_t *key, unsigned int policy, uint32_t timeout_sec)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;

  if (!key) {
    log_error("P2: proxy_set_drain_policy - invalid key");
    return -EINVAL;
  }

  if (policy > DRAIN_POLICY_IMMEDIATE) {
    log_error("P2: proxy_set_drain_policy - invalid policy %d", policy);
    return -EINVAL;
  }

  PROXY_LOCK();

  // Find existing proxy entry
  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      // Entry found - update draining policy
      HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
        tepval->drain_policy = (drain_policy_t)policy;
        tepval->drain_timeout_sec = timeout_sec > 0 ? timeout_sec : 60; // Default 60s

        log_info("P2: Drain policy updated - service %s:%u, policy=%d, timeout=%us",
                 inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
                 policy, tepval->drain_timeout_sec);

        PROXY_UNLOCK();
        return 0;
      }

      PROXY_UNLOCK();
      log_error("P2: proxy_set_drain_policy - no ephash entry found");
      return -ENOENT;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("P2: proxy_set_drain_policy - entry not found for %s:%u",
            inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport));
  return -ENOENT;
}

// PHASE 1: Configure CHWBL dynamic prefix hash settings
int
proxy_set_chwbl_prefix_config(proxy_ent_t *key,
                                uint32_t level,
                                uint32_t flags,
                                uint8_t enable_cache_salt)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;

  if (!key) {
    log_error("proxy_set_chwbl_prefix_config: NULL key");
    return -EINVAL;
  }

  // Validate level
  if (level < 1 || level > 3) {
    log_error("proxy_set_chwbl_prefix_config: Invalid level=%u (must be 1-3)", level);
    return -EINVAL;
  }

  // PHASE 2: Warn about Level 2 cache fragmentation
  if (level == 2) {
    log_warn("proxy_set_chwbl_prefix_config: Level 2 enabled for service %s:%u - "
             "cache will be per-session (lower global hit rate expected)",
             inet_ntoa(*(struct in_addr *)(&key->xip)), ntohs(key->xport));
  }

  // PHASE 3: Warn about Level 3 cache fragmentation
  if (level == 3) {
    log_warn("proxy_set_chwbl_prefix_config: Level 3 enabled for service %s:%u - "
             "cache will be per-RAG-context (specialized for document-specific workloads)",
             inet_ntoa(*(struct in_addr *)(&key->xip)), ntohs(key->xport));
  }

  PROXY_LOCK();

  // Find proxy entry
  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      // Entry found - update all ephash entries
      HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
        // Check if CHWBL or WRR_HASH is enabled
        if (tepval->select != PROXY_SEL_CHWBL && tepval->select != PROXY_SEL_WRR_HASH) {
          PROXY_UNLOCK();
          log_warn("proxy_set_chwbl_prefix_config: CHWBL/WRR_HASH not enabled (select=%d)", tepval->select);
          return -EINVAL;
        }

        // Check if CHWBL config exists
        if (!tepval->chwbl_config) {
          PROXY_UNLOCK();
          log_error("proxy_set_chwbl_prefix_config: chwbl_config is NULL");
          return -ENOENT;
        }

        // Update configuration
        tepval->chwbl_config->prefix_hash_level = level;
        tepval->chwbl_config->prefix_hash_flags = flags;
        tepval->chwbl_config->enable_cache_salt = enable_cache_salt;

        log_info("CHWBL prefix config updated: service=%s:%u, level=%u, flags=0x%x, cache_salt=%u",
                 inet_ntoa(*(struct in_addr *)(&key->xip)), ntohs(key->xport),
                 level, flags, enable_cache_salt);

        PROXY_UNLOCK();
        return 0;
      }

      PROXY_UNLOCK();
      log_error("proxy_set_chwbl_prefix_config: No ephash entry found");
      return -ENOENT;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("proxy_set_chwbl_prefix_config: Service not found");
  return -ENOENT;
}
/* Circuit breaker moved to sockproxy_health.c */

// P2 Task 2.3: Configure circuit breaker for a proxy service
// enabled: 1=enabled, 0=disabled
// failure_threshold: Number of consecutive failures before opening (0=use default 5)
// open_timeout_sec: Timeout before HALF_OPEN (0=use default 30)
int
proxy_set_circuit_breaker(proxy_ent_t *key, uint8_t enabled,
                          uint32_t failure_threshold, uint32_t open_timeout_sec)
{
  proxy_map_ent_t *ent;
  proxy_epval_t *tepval, *tmp_epval;

  if (!key) {
    log_error("proxy_set_circuit_breaker - invalid key");
    return -EINVAL;
  }

  PROXY_LOCK();

  // Find existing proxy entry
  ent = proxy_struct->head;
  while (ent) {
    if (cmp_proxy_ent(&ent->key, key)) {
      // Entry found - update circuit breaker config
      HASH_ITER(hh, ent->val.ephash, tepval, tmp_epval) {
        circuit_breaker_configure_pool(tepval, enabled, failure_threshold, open_timeout_sec);

        PROXY_UNLOCK();
        return 0;
      }

      PROXY_UNLOCK();
      return -ENOENT;
    }
    ent = ent->next;
  }

  PROXY_UNLOCK();
  log_error("proxy_set_circuit_breaker - entry not found for %s:%u",
            inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport));
  return -ENOENT;
}

static int
proxy_ct_from_fd(int fd, struct dp_ct_key *ctk, int odir)
{
  struct sockaddr_in sin_addr;
  struct sockaddr_in sin_addr2;
  socklen_t sin_len;
  socklen_t optsize = sizeof(int);
  int protocol;

  if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &optsize)) {
    return -1;
  }

  ctk->l4proto = (uint8_t)protocol;

  sin_len = sizeof(struct sockaddr);
  if (getsockname(fd, (struct sockaddr*)&sin_addr, &sin_len)) {
    return -1;
  }

  if (getpeername(fd, (struct sockaddr*)&sin_addr2, &sin_len)) {
    return -1;
  }

  if (odir) {
    ctk->saddr[0] = sin_addr.sin_addr.s_addr;
    ctk->sport = sin_addr.sin_port;
    ctk->daddr[0]= sin_addr2.sin_addr.s_addr;
    ctk->dport = sin_addr2.sin_port;
  } else {
    ctk->saddr[0] = sin_addr2.sin_addr.s_addr;
    ctk->sport = sin_addr2.sin_port;
    ctk->daddr[0]= sin_addr.sin_addr.s_addr;
    ctk->dport = sin_addr.sin_port;
  }

  return 0;
}

static void
proxy_ct_dump(const char *str, struct dp_ct_key *ctk)
{
  char ab1[INET6_ADDRSTRLEN];
  char ab2[INET6_ADDRSTRLEN];

  inet_ntop(AF_INET, (struct in_addr *)&ctk->daddr[0], ab1, INET_ADDRSTRLEN);
  inet_ntop(AF_INET, (struct in_addr *)&ctk->saddr[0], ab2, INET_ADDRSTRLEN);
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("%s %s:%u -> %s:%u:%d", str,
            ab1, ntohs(ctk->dport), ab2, ntohs(ctk->sport), ctk->l4proto);
#endif
}

int
proxy_epp_cfg_get(uint32_t svc_id, uint8_t *mode, uint32_t *timeout_ms)
{
  proxy_map_ent_t *node;
  proxy_epval_t *tepval, *tmp_epval;
  int matched = 0;

  if (!proxy_struct || svc_id == 0) return 0;
  PROXY_LOCK();
  for (node = proxy_struct->head; node; node = node->next) {
    HASH_ITER(hh, node->val.ephash, tepval, tmp_epval) {
      if (tepval->epp_svc_id != svc_id) continue;
      if (matched == 0) {
        if (mode) *mode = tepval->epp_mode;
        if (timeout_ms) *timeout_ms = tepval->epp_timeout_ms;
      }
      matched++;
    }
  }
  PROXY_UNLOCK();
  return matched;
}

void
proxy_dump_entry(proxy_info_cb_t cb)
{
  proxy_map_ent_t *node;
  proxy_fd_ent_t *fd_ent;
  struct dp_proxy_ct_ent pct;
  int i = 0;
  int j = 0;

  PROXY_LOCK();
  node = proxy_struct->head;
  while (node) {
    fd_ent = node->val.fdlist;
    while (fd_ent) {
      if (fd_ent->odir == 0) {
        memset(&pct, 0, sizeof(pct));
        pct.rid = fd_ent->_id;
        if (!proxy_ct_from_fd(fd_ent->fd, &pct.ct_in, 0)) {
          pct.st_in.bytes = fd_ent->ntb;
          pct.st_in.bytes += fd_ent->nrb;
          pct.st_in.packets = fd_ent->ntp;
          pct.st_in.packets += fd_ent->nrp;

          if (!cb) proxy_ct_dump("dir", &pct.ct_in);
          /* CRASH FIX: this metrics dump must NOT dereference the rfd_ent[]
           * cross-pointers. fd_ent->rfd_ent[j] points to a sibling fd_ent, and
           * the P/D data path publishes those slots UNLOCKED — pd_initiate_decode()
           * does `rfd_ent[slot]=X; n_rfd++` with no PROXY_LOCK and no memory
           * barrier. Although this collector holds PROXY_LOCK, it can observe the
           * incremented n_rfd before the rfd_ent[slot] store is visible and read a
           * stale/freed slot, so `rfd_ent[j]->ntb` was a use-after-free that took
           * `signal arrived during cgo execution` and crashed the whole data plane
           * under load (the Prometheus conntrack collector runs every 10s). This is
           * a best-effort metrics reader, so it now reports only the reverse leg's
           * CT direction (derived from the rfd[] fd, an int — safe to read torn)
           * with zeroed reverse-direction byte/packet stats. n_rfd is snapshotted
           * once and bounded by MAX_PROXY_EP to also guard against a racy over-count. */
          int n_rfd_snap = fd_ent->n_rfd;
          if (n_rfd_snap > MAX_PROXY_EP) n_rfd_snap = MAX_PROXY_EP;
          for (j = 0; j < n_rfd_snap; j++) {
            memset(&pct.st_out, 0, sizeof(pct.st_out));
            if (!proxy_ct_from_fd(fd_ent->rfd[j], &pct.ct_out, 1)) {
              if (!cb) proxy_ct_dump("rdir", &pct.ct_out);
              if (cb) {
                cb(&pct);
              }
            }
          }
        }
      }
      fd_ent = fd_ent->next;
    }
    node = node->next;
    i++;
  }
  PROXY_UNLOCK();
}

void
proxy_get_entry_stats(uint32_t id, int epid, uint64_t *p, uint64_t *b)
{
  proxy_map_ent_t *node;
  proxy_epval_t *epv;
  int i = 0;

  *p = 0;
  *b = 0;

  PROXY_LOCK();
  node = proxy_struct->head;
  while (node) {
    for (epv = node->val.ephash; epv; epv = epv->hh.next) {
      // CRITICAL FIX: Match rule ID before returning stats
      if (epv->_id == id && epid >= 0 && epid < MAX_PROXY_EP) {
        *b = epv->ep_stats[epid].ntb;
        *p = epv->ep_stats[epid].ntp;
        PROXY_UNLOCK();
        return;
      }
    }
    node = node->next;
    i++;
  }
  PROXY_UNLOCK();
}

/* The bounded-load units CHWBL/WRR_HASH record on endpoint `epid` of the
 * rule `id`: what the selector charged and teardown has not yet given back.
 * -1 when the rule is unknown or keeps no such units. A diagnostic read for
 * tests and status readers, never replayed into a rule. */
int
proxy_get_chwbl_ep_load(uint32_t id, int epid)
{
  proxy_map_ent_t *node;
  proxy_epval_t *epv;
  int rc = -1;

  if (epid < 0 || epid >= MAX_PROXY_EP)
    return -1;

  PROXY_LOCK();
  for (node = proxy_struct->head; node; node = node->next) {
    for (epv = node->val.ephash; epv; epv = epv->hh.next) {
      if (epv->_id != id)
        continue;
#ifdef HAVE_DP_GPU_ROUTING
      pthread_rwlock_rdlock(&epv->chwbl_state_lock);
      if ((epv->select == PROXY_SEL_CHWBL || epv->select == PROXY_SEL_WRR_HASH) &&
          epv->chwbl_config)
        rc = (int)atomic_load(&epv->chwbl_config->ep_loads[epid].active_conns);
      pthread_rwlock_unlock(&epv->chwbl_state_lock);
#endif /* HAVE_DP_GPU_ROUTING */
      PROXY_UNLOCK();
      return rc;
    }
  }
  PROXY_UNLOCK();
  return rc;
}

int
proxy_selftests()
{
  proxy_ent_t key = { 0 };
  proxy_arg_t *arg = NULL;
  proxy_ent_t key2 = { 0 };
  int n = 0;

  // Use heap allocation for consistency with production code
  arg = calloc(1, sizeof(proxy_arg_t));
  if (!arg) {
    log_error("[TEST] Failed to allocate proxy_arg");
    return -ENOMEM;
  }

  key.xip = inet_addr("172.17.0.2");
  key.xport = htons(22222);

  arg->eps[0].xip = inet_addr("127.0.0.1");
  arg->eps[0].xport = htons(33333);
  arg->n_eps = 1;
  proxy_add_entry(&key, arg);

  key2.xip = inet_addr("127.0.0.2");
  key2.xport = htons(22222);
  proxy_add_entry(&key2, arg);
  proxy_dump_entry(NULL);

  // Note: arg is freed automatically by proxy_delete_entry cleanup
  proxy_delete_entry(&key2, arg);
  proxy_dump_entry(NULL);

  while(0) {
    sleep(1);
    n++;
    if (n > 10) {
      // Note: arg will be freed automatically by proxy_delete_entry cleanup
      proxy_delete_entry(&key, arg);
    }
  }
  
  // arg is already freed by proxy_delete_entry - no manual cleanup needed

  return 0;
}


/* PROXY_LOCK held. */
int
proxy_fdlist_link(proxy_map_ent_t *ent, proxy_fd_ent_t *pfe, const char *what)
{
  if (fdlist_link(ent, pfe) < 0) {
    /* A shell that is still on a list was recycled without an unlink; linking
     * it again would close that list into a cycle. */
    log_error("[FDLIST] %s shell %p (fd=%d gen=%lu) is still linked in rule %p — insert into rule %p refused",
              what, (void *)pfe, pfe->fd, (unsigned long)atomic_load_explicit(&pfe->gen, memory_order_relaxed),
              (void *)pfe->fdlist_rule, (void *)ent);
    pfe_trace_op("ins-refused", ent, pfe);
    return -1;
  }
  pfe_trace_op("ins", ent, pfe);
  return 0;
}

/* PROXY_LOCK held. Unlink one shell from `ent`'s connection list, or with
 * match_pfe NULL empty the list and detach every shell from the rule. */
void
proxy_reset_fd_list(proxy_map_ent_t *ent, void *match_pfe)
{
  proxy_fd_ent_t *pfe = match_pfe;

  if (!ent) return;

  if (pfe == NULL) {
    for (pfe = ent->val.fdlist; pfe; pfe = pfe->next) {
      pfe->head = NULL;
    }
    fdlist_clear(ent);
    return;
  }

  if (fdlist_unlink(ent, pfe) < 0) {
    /* The node to unlink is not on the list its head names: it was never
     * linked, or it is on another rule's list. Say so; the pool guards
     * catch the rest. */
    pfe_trace_op("miss", ent, pfe);
    log_error("[FDLIST] unlink miss: shell %p (fd=%d odir=%d used=%d gen=%lu head=%p on=%p) is not on rule %p (nfds=%u)",
              (void *)pfe, pfe->fd, pfe->odir, pfe->used,
              (unsigned long)atomic_load_explicit(&pfe->gen, memory_order_relaxed),
              (void *)pfe->head, (void *)pfe->fdlist_rule, (void *)ent, ent->val.nfds);
    return;
  }
  pfe_trace_op("unl", ent, pfe);
}

int
proxy_conn_list_add(proxy_map_ent_t *ent, proxy_fd_ent_t *pfe, const char *what)
{
  int rc;
  PROXY_LOCK();
  rc = proxy_fdlist_link(ent, pfe, what);
  PROXY_UNLOCK();
  return rc;
}

void
proxy_conn_list_del(proxy_map_ent_t *ent, proxy_fd_ent_t *pfe)
{
  PROXY_LOCK();
  proxy_reset_fd_list(ent, pfe);
  PROXY_UNLOCK();
}

static void __attribute__((unused))
cleanup_failed_ssl_connection(proxy_fd_ent_t *pfe)
{
  if (pfe->ssl) {
    if (!pfe->ssl_err) {
      SSL_shutdown(pfe->ssl);
    }
    SSL_free(pfe->ssl);
    pfe->ssl = NULL;
    log_trace("SSL context cleaned up for fd=%d", pfe->fd);
  }
  
  // Force cache cleanup on SSL failures
  proxy_destroy_xmitcache(pfe);
  
  // Reset sticky session on SSL errors to prevent stale bindings
  if (pfe->is_sticky) {
    log_info("STICKY-SESSION: Resetting session due to SSL error - fd=%d, key='%s'", 
             pfe->fd, pfe->session_key);
    pfe->is_sticky = 0;
    pfe->sticky_server_id = -1;
    pfe->session_key[0] = '\0';
    pfe->session_created = 0;
    pfe->last_activity = 0;
  }
}

/* Every P reservation return (rollback/retry/cancel/DONE) may free the
 * last busy slot. Pop under the enqueue lock, re-drive only on the fd owner.
 * Existing max-park reap remains the bounded fallback for a failed wake. */
void pd_wake_parked_one(proxy_epval_t *t, int ep)
{
  if (!t || ep < 0 || ep >= t->n_eps || pd_queue_depth_per_ep() == 0 || !proxy_struct ||
      !proxy_struct->ns)
    return;
  for (;;) {
    pd_parked_ent_t popped = {0};
    pthread_mutex_lock(&t->pd_parked_lock);
    int have = pd_parked_pop_head(&t->pd_parked[ep], &popped);
    pthread_mutex_unlock(&t->pd_parked_lock);
    if (!have)
      return;
    if (popped.fd <= 0)
      continue;
    uint64_t registered_gen = 0;
    if (!notify_priv_of_fd(proxy_struct->ns, popped.fd, &registered_gen) ||
        registered_gen != popped.gen)
      continue; /* canceled/recycled head */
    int owner = notify_owner_thr(proxy_struct->ns, popped.fd);
    int rc = owner >= 0 ? notify_wake_worker_gen(proxy_struct->ns, owner, popped.fd,
                                                 popped.gen)
                        : -1;
    if (rc != 0)
      log_warn("[PD_ADMISSION] slot return: wake failed rc=%d fd=%d owner=%d", rc,
               popped.fd, owner);
    else
      log_info("[PD_ADMISSION] slot return: ep=%d fd=%d gen=%lu owner=%d", ep,
               popped.fd, (unsigned long)popped.gen, owner);
    return;
  }
}

/* Reset P/D orchestration state and free heap buffers.
 * Called on connection close, error, and P/D flow completion. */
void
pd_cleanup(proxy_fd_ent_t *fd_ent)
{
  /* RES-03: Log pd_phase on teardown for debugging disconnects */
  if (fd_ent->pd_phase != PD_PHASE_NONE) {
    log_debug("pd_cleanup: fd=%d pd_phase=%d prefill_ep=%d decode_ep=%d",
             fd_ent->fd, fd_ent->pd_phase,
             fd_ent->pd_prefill_ep_idx, fd_ent->pd_decode_ep_idx);
  }

  /* SGLang dual dispatch: the request is over (completion, error, or
   * keep-alive boundary) — a still-open prefill drain leg has no further
   * purpose. shutdown() it so a keep-alive prefill server can't hold the
   * leg (and its pfe) hostage; its own teardown detaches benignly.
   * Janitorial close — the decode-failure coupling counter is ticked by the
   * decode-death paths, not here. */
  if (fd_ent->pd_sg_active) {
    pd_sg_close_drain(fd_ent, 0);
  }

  /* atomic single-owner free — see pd_free_claim banner. The historic
   * if(p){free;p=NULL;} double-freed when this ran concurrently for the same pfe on
   * the client-fd and backend-fd worker threads (conc=128 permanent wedge). */
  pd_free_claim(&fd_ent->pd_saved_body);
  fd_ent->pd_saved_body_len = 0;

  pd_free_claim(&fd_ent->pd_saved_headers);
  fd_ent->pd_saved_headers_len = 0;

  pd_free_claim(&fd_ent->pd_prefill_resp_buf);
  fd_ent->pd_prefill_resp_len = 0;
  fd_ent->pd_prefill_resp_cap = 0;
  /* Cleared with the buffer it describes. pd_initiate_decode claims the flag on
   * the path that reaches it, but a prefill leg that dies before then leaves the
   * pfe alive across a keep-alive boundary, and this is where that boundary
   * resets the rest of the body state. */
  fd_ent->pd_prefill_truncated = 0;

  /* A parked cancellation returns its FIFO position, not an in-flight
   * unit. Match fd+generation so a late cleanup cannot remove a reused fd. */
  if (fd_ent->epv && fd_ent->park_ep_idx >= 0) {
    proxy_epval_t *t = (proxy_epval_t *)fd_ent->epv;
    int ep = fd_ent->park_ep_idx;
    if (ep < t->n_eps) {
      pthread_mutex_lock(&t->pd_parked_lock);
      pd_parked_remove_fd(&t->pd_parked[ep], fd_ent->fd,
                          atomic_load_explicit(&fd_ent->gen, memory_order_relaxed));
      pthread_mutex_unlock(&t->pd_parked_lock);
    }
    fd_ent->park_ep_idx = -1;
    fd_ent->park_start_ts = 0;
  }

  /* Claim ownership before returning a unit. Decode routing/session hints
   * and duplicate cleanup are never evidence that a reservation was held. */
  if (fd_ent->epv) {
    proxy_epval_t *t = (proxy_epval_t *)fd_ent->epv;
    pd_load_release(t, &fd_ent->pd_prefill_load_token);
    pd_load_release(t, &fd_ent->pd_decode_load_token);
  }

  /* single-role Tier-1.5 load release — the generic-
   * teardown half of the paired decrement (increment lives in the single-role
   * KV branch in sockproxy_ep.c; the other claimant is the backend connect-
   * failure path there). __atomic_exchange claims kv_sr_load_held so
   * concurrent pd_cleanup runs (client-fd vs backend-fd worker — the Phase-89
   * pd_free_claim race class) or an earlier connect-fail release can never
   * double-decrement (single-owner discipline). Zero-init/mode-1 connections
   * never set the flag, so this block is byte-identical no-op for P/D. */
  if (fd_ent->epv &&
      __atomic_exchange_n(&fd_ent->kv_sr_load_held, 0, __ATOMIC_ACQ_REL)) {
    proxy_epval_t *sr_epval = (proxy_epval_t *)fd_ent->epv;
    if (fd_ent->kv_sr_ep_idx >= 0 && fd_ent->kv_sr_ep_idx < sr_epval->n_eps) {
      /* Bug3-fix shape: guard against uint32_t underflow on double-cleanup */
      uint32_t cur_sr =
          atomic_load(&sr_epval->pd_ep_loads[fd_ent->kv_sr_ep_idx].active_conns);
      if (cur_sr > 0)
        atomic_fetch_sub(&sr_epval->pd_ep_loads[fd_ent->kv_sr_ep_idx].active_conns, 1);
    }
    fd_ent->kv_sr_ep_idx = -1;
  }

  fd_ent->pd_phase = PD_PHASE_NONE;
  fd_ent->pd_prefill_ep_idx = -1;
  fd_ent->pd_decode_ep_idx = -1;
  fd_ent->pd_kv_params[0] = '\0';
  fd_ent->pd_kv_params_len = 0;
  fd_ent->pd_prefill_body_len = 0;
  fd_ent->pd_phase_start_ts = 0;
  fd_ent->pd_prefill_start_ns = 0;
  fd_ent->pd_decode_start_ns = 0;
  fd_ent->pd_first_event_ns = 0;
  fd_ent->pd_fallback_reason = 0;
  fd_ent->pd_decode_content_length = 0;
  fd_ent->pd_decode_bytes_received = 0;
  fd_ent->pd_prefill_retries = 0;
  fd_ent->pd_sg_active = 0;
  fd_ent->pd_sg_room = 0;
}

/* ---- the shared pool of idle backend connections ---------------------------
 *
 * The rule and the table are sockproxy_be_pool.h; this is the proxy's side:
 * the values the rule is asked with, and what is done to a leg. Everything
 * here runs on the relay worker that owns the leg, and nothing here is
 * reached while the pool is off but the one test of the switch. The pool is
 * on unless LLB_BACKEND_POOL is set to a value other than 1. */
static bepool_cfg_t g_bepool;
static bepool_tbl_t g_bepool_tbls[PROXY_MAX_THREADS];

void
proxy_bepool_init(void)
{
  static const char *const names[3] = { "LLB_BACKEND_POOL", "LLB_BACKEND_POOL_IDLE_MS",
                                        "LLB_BACKEND_POOL_MAX_IDLE" };
  const char *v[3];
  int bad;

  for (int i = 0; i < 3; i++) {
    v[i] = getenv(names[i]);
  }
  bepool_cfg_read(&g_bepool, v[0], v[1], v[2]);
  bad = bepool_cfg_refused(v[0], v[1], v[2]);
  for (int i = 0; i < 3; i++) {
    if (bad & (1 << i)) {
      log_warn("[BE_POOL] %s=%s is not accepted: %s", names[i], v[i],
               i == 0 ? "the pool is off" : "the default applies");
    }
  }
  log_info("[BE_POOL] backend connection pool %s, idle time %u ms, at most %u idle per endpoint "
           "and worker", g_bepool.on ? "on" : "off", g_bepool.idle_ms, g_bepool.max_idle);
}

static void
proxy_bepool_kind(bepool_kind_t *k, const proxy_fd_ent_t *client, const proxy_epval_t *pool,
                  uint8_t protocol)
{
  const proxy_map_ent_t *ent = client->head;
  const proxy_epval_t *pool0 = sp_pool_first(ent);

  memset(k, 0, sizeof(*k));
  if (!pool) {
    return;   /* no pool on record: not TCP, so never pooled */
  }
  k->tcp = protocol == IPPROTO_TCP;
  k->pd = pool->pd_disagg_enabled != 0;
  k->epp = pool->epp_mode != EPP_MODE_OFF;
  k->mcp = pool->mcp_stateless || (pool0 && pool0->mcp_stateless);
  k->ppv2 = pool->ppv2 != 0;
  k->sockmap = pool->sockmap_en || ent->val.sockmap_en;
  k->l7_policy = l7_policy_on(ent);
  k->client_h2 = client->h2_session != NULL;
}

/* The end of a leg that has no client: what a release does to a leg. Its
 * worker finishes the teardown from the eviction this asks for. */
static void
proxy_bepool_end_leg(proxy_fd_ent_t *leg)
{
  leg->bepool_parked = 0;
  PROXY_ENT_LOCK(leg);
  proxy_release_fd_ctx(leg, 0);
  notify_delete_ent(proxy_struct->ns, leg->fd, 1);
  PROXY_ENT_UNLOCK(leg);
}

/* A parked leg leaving on its own worker: out of the table first. From any
 * other thread the table is not touched and the mark stays, which the
 * shell's recycle reports. */
static void
proxy_bepool_forget(proxy_fd_ent_t *leg)
{
  bepool_tbl_t *t = bepool_tbl_of(g_bepool_tbls, proxy_num_workers(), notify_worker_id());

  if (t && bepool_del(t, leg->bepool_xip, leg->bepool_xport, leg)) {
    leg->bepool_parked = 0;
  }
}

int
proxy_bepool_parked_event(proxy_fd_ent_t *leg)
{
  proxy_bepool_forget(leg);
  proxy_bepool_end_leg(leg);
  return 0;
}

static int
proxy_bepool_leg_current(const proxy_fd_ent_t *leg, uint64_t gen)
{
  return bepool_node_current(gen, atomic_load_explicit(&((proxy_fd_ent_t *)leg)->gen,
                                                       memory_order_acquire),
                             leg->bepool_parked);
}

/* What the relay and the answer path mark and count on a leg per client: a
 * leg taken for another client starts as a new one does. */
static void
proxy_bepool_leg_reset(proxy_fd_ent_t *leg)
{
  leg->is_chunked_response = 0;
  leg->leg_rx_seen = 0;
  leg->nrb = leg->nrp = 0;
  leg->ntb = leg->ntp = 0;
}

uint64_t
proxy_bepool_parked_count(void)
{
  return bepool_tbls_parked(g_bepool_tbls, proxy_num_workers());
}

proxy_fd_ent_t *
proxy_bepool_take(proxy_fd_ent_t *client, proxy_epval_t *pool, int ep, uint32_t xip,
                  uint16_t xport, uint8_t protocol, void *ssl_ctx)
{
  bepool_take_ctx_t c;
  bepool_tbl_t *t;
  proxy_fd_ent_t *leg;
  uint64_t gen = 0;

  if (!g_bepool.on || !client || !client->head) {
    return NULL;
  }
  memset(&c, 0, sizeof(c));
  c.on = 1;
  c.worker = notify_worker_id();
  c.client_shard = notify_ent_thr(proxy_struct->ns, client->fd);
  c.n_workers = proxy_num_workers();
  proxy_bepool_kind(&c.kind, client, pool, protocol);
  c.creq_not_http = client->creq_not_http != 0;
  c.cb_not_closed = !circuit_breaker_closed(pool, ep);
  if (client->odir || bepool_may_take(&c) != BEPOOL_OK) {
    return NULL;
  }
  t = bepool_tbl_of(g_bepool_tbls, c.n_workers, c.worker);
  while ((leg = bepool_get(t, xip, xport, client->head, pool, ssl_ctx, &gen))) {
    char byte;
    int alive;

    if (!proxy_bepool_leg_current(leg, gen)) {
      log_error("[BE_POOL] stale node dropped at take (fd=%d)", leg->fd);
      continue;
    }
    do {
      ssize_t got = recv(leg->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);

      alive = bepool_peek_class(got, errno);
    } while (alive == BEPOOL_PEEK_RETRY);
    if (alive == BEPOOL_PEEK_ALIVE && !(leg->ssl && SSL_pending((SSL *)leg->ssl))) {
      leg->bepool_parked = 0;
      leg->bepool_taken = 1;
      atomic_fetch_add_explicit(&global_stats.bepool_reuse, 1, memory_order_relaxed);
      proxy_bepool_leg_reset(leg);
      return leg;
    }
    proxy_bepool_end_leg(leg);
  }
  return NULL;
}

/* Park the leg a client is letting go, if the rule allows it at this site. */
static int
proxy_bepool_park(proxy_fd_ent_t *client, proxy_fd_ent_t *leg, const bepool_why_t *why)
{
  proxy_map_ent_t *ent = client->head;
  proxy_epval_t *pool;
  bepool_park_ctx_t c;
  bepool_tbl_t *t;

  if (!g_bepool.on || client->odir || !ent) {
    return 0;
  }
  /* The leg's lock from the first read of it to the mark, as a release. */
  PROXY_ENT_LOCK(leg);
  pool = leg->bepool_epv;
  memset(&c, 0, sizeof(c));
  c.on = 1;
  c.why = *why;
  c.worker = notify_worker_id();
  c.leg_shard = notify_ent_thr(proxy_struct->ns, leg->fd);
  c.n_workers = proxy_num_workers();
  proxy_bepool_kind(&c.kind, client, pool, leg->bepool_proto);
  c.pd_phase = client->pd_phase != PD_PHASE_NONE;
  c.pd_decode_leg = leg->is_pd_decode_backend != 0;
  c.pd_drain_leg = leg->pd_sg_drain != 0;
  c.pp2_sent = leg->connect_pp2_len != 0;
  c.peer_map = leg->peer_map_pair_installed || leg->peer_map_req_installed ||
               leg->peer_map_resp_installed || leg->peer_map_req_verdict ||
               leg->peer_map_resp_verdict || leg->peer_map_req_pending;
  c.be_h2 = leg->backend_h2_session != NULL;
  c.ep_num_set = leg->ep_num != -1;
  c.learning = leg->needs_session_learning || leg->learn_epv != NULL;
  c.multi_leg = client->n_rfd > 1;
  c.framing_v2 = pd_framing_v2_on() != 0;
  c.creq_open = client->creq_blk.open != 0;
  c.cresp_open = client->cresp_blk.open != 0;
  c.cresp_in_msg = atomic_load_explicit(&client->cresp_in_msg, memory_order_relaxed) != 0;
  c.cresp_answer_open = atomic_load_explicit(&client->cresp_answer_open, memory_order_relaxed) != 0;
  c.creq_not_http = client->creq_not_http != 0;
  c.creq_framing_lost = atomic_load_explicit(&client->creq_framing_lost, memory_order_relaxed) != 0;
  c.cresp_unframed = atomic_load_explicit(&client->cresp_unframed, memory_order_relaxed) != 0;
  c.cresp_eof_ended = atomic_load_explicit(&client->cresp_eof_ended, memory_order_relaxed) != 0;
  c.upgrade = atomic_load_explicit(&client->h1_upgrade_asked, memory_order_relaxed) != 0;
  c.forwarded = atomic_load_explicit(&client->cresp_forwarded, memory_order_relaxed);
  c.completed = atomic_load_explicit(&client->cresp_completed, memory_order_relaxed);
  c.creq_ka = client->creq_ka;
  c.creq_ka_prev = client->creq_ka_prev;
  c.cresp_ka = client->cresp_ka;
  c.fd_open = leg->fd > 0;
  c.connect_pending = leg->connect_pending != 0;
  c.cache = leg->cache_count != 0;
  c.peer_eof = leg->peer_eof != 0;
  c.ssl_err = leg->ssl_err != 0;
  c.read_paused = leg->read_paused != 0;
  c.defer_close = leg->defer_close_ms != 0;
  c.eof_held = sp_eof_held(client) != 0;
  c.rcv_off = leg->rcv_off != 0;
  c.parsed_off = leg->parsed_off != 0;
  c.cache_draining = leg->cache_draining != 0;
  c.pool_unlinked = !pool || sp_pool_is_unlinked(pool);
  c.tls_stale = proxy_leg_tls_stale(ent, leg) != 0;
  c.leg_reqs = leg->bepool_reqs;
  c.leg_base = leg->bepool_base;
  t = bepool_tbl_of(g_bepool_tbls, c.n_workers, c.worker);
  c.addr_idle = t ? bepool_addr_idle(t, leg->bepool_xip, leg->bepool_xport) : 0;
  c.max_idle = g_bepool.max_idle;
  if (!leg->odir || bepool_may_park(&c) != BEPOOL_OK ||
      bepool_put(t, g_bepool.max_idle, leg->bepool_xip, leg->bepool_xport, ent, pool,
                 leg->ssl ? (void *)SSL_get_SSL_CTX((SSL *)leg->ssl) : NULL, leg,
                 atomic_load_explicit(&leg->gen, memory_order_acquire), proxy_mono_ms())) {
    PROXY_ENT_UNLOCK(leg);
    return 0;
  }
  leg->bepool_reqs = bepool_leg_reqs_now(&c);
  leg->bepool_parked = 1;
  leg->bepool_taken = 0;
  for (int j = 0; j < leg->n_rfd && j < MAX_PROXY_EP; j++) {
    leg->rfd_ent[j] = NULL;
    leg->rfd[j] = -1;
  }
  leg->n_rfd = 0;
  PROXY_ENT_UNLOCK(leg);
  return 1;
}

/* Whether the leg's pool no longer serves the leg's address: the endpoint
 * was marked inactive, removed or replaced, or its breaker is not closed.
 *
 * The pool's count and slots are written under the write side of the proxy's
 * lock (a rule refreshed in place, a health change), so they are copied under
 * its read side. The lock is tried, never waited for: this runs on a worker's
 * tick. Not taken: no snapshot, the leg stays and a later pass decides. While
 * it is held the slots are copied and nothing else is done: no leg is ended
 * and no other lock is taken. The breaker's switch and each slot's state are
 * atomic objects: reading one is an atomic load, and its value goes into the
 * copy. The try is the bare call, as the watchdog's, and so is its unlock. */
static int
proxy_bepool_ep_gone(const proxy_fd_ent_t *leg, const proxy_epval_t *pool)
{
  bepool_slot_t s[MAX_PROXY_EP];
  int n, cb;

  if (pthread_rwlock_tryrdlock(&proxy_struct->lock) != 0) {
    return bepool_ep_gone(NULL, -1, leg->bepool_xip, leg->bepool_xport);
  }
  cb = pool->cb_enabled != 0;
  n = pool->n_eps;
  if (n > MAX_PROXY_EP) {
    n = MAX_PROXY_EP;
  }
  for (int i = 0; i < n; i++) {
    s[i].xip = pool->eps[i].xip;
    s[i].xport = pool->eps[i].xport;
    s[i].inv = pool->eps[i].inv;
    s[i].cb_open = cb && pool->circuit_breakers[i].state != CB_STATE_CLOSED;
  }
  pthread_rwlock_unlock(&proxy_struct->lock);
  return bepool_ep_gone(s, n < 0 ? 0 : n, leg->bepool_xip, leg->bepool_xport);
}

static int
proxy_bepool_node_dead(const bepool_node_t *n, void *arg)
{
  const proxy_fd_ent_t *leg = n->leg;
  const proxy_map_ent_t *ent = n->ment;
  const proxy_epval_t *pool = n->pool;

  (void)arg;
  /* A leg that is no longer current may have left its listener: nothing of
   * the node but the leg's own shell is read then. */
  if (!proxy_bepool_leg_current(leg, n->gen) || ent->val.sched_free ||
      sp_pool_is_unlinked(pool) || proxy_leg_tls_stale(ent, leg)) {
    return 1;
  }
  return pool && proxy_bepool_ep_gone(leg, pool);
}

static void
proxy_bepool_evict(void *p, uint64_t gen, void *arg)
{
  proxy_fd_ent_t *leg = p;

  (void)arg;
  if (proxy_bepool_leg_current(leg, gen)) {
    proxy_bepool_end_leg(leg);
  } else {
    log_error("[BE_POOL] stale node dropped at the sweep (fd=%d)", leg->fd);
  }
}

/* The worker's sweep of its own table, from its tick. */
static void
proxy_bepool_sweep(int thread)
{
  bepool_tbl_t *t;

  if (!g_bepool.on || !(t = bepool_tbl_of(g_bepool_tbls, proxy_num_workers(), thread))) {
    return;
  }
  (void)bepool_sweep(t, g_bepool.idle_ms, proxy_mono_ms(), proxy_bepool_node_dead,
                     proxy_bepool_evict, NULL);
}

/* proxy_release_fd_ctx moved to sockproxy_conn.c */

/* Let the legs of an entry go. `why` is NULL for every caller but the two
 * that may park a client's leg (sockproxy_be_pool.h): then the leg is closed,
 * as it always was. */
static void
proxy_release_rfd_why(proxy_fd_ent_t *pfe, const bepool_why_t *why)
{
  proxy_fd_ent_t *fd_ent;
  int n = 0;

  for (int i = 0; n < pfe->n_rfd && i < MAX_PROXY_EP; i++) {
    fd_ent = pfe->rfd_ent[i];
    if (fd_ent && why && g_bepool.on) {
      /* The slot first: no client names a connection that is parked. */
      __atomic_store_n(&pfe->rfd_ent[i], NULL, __ATOMIC_RELEASE);
      pfe->rfd[i] = -1;
      if (proxy_bepool_park(pfe, fd_ent, why)) {
        n++;
        continue;
      }
    }
    if (fd_ent) {
      PROXY_ENT_LOCK(fd_ent);
      log_trace("sockproxy rfd %d release", fd_ent->fd);
      /* Decided here, before the release clears the pause. */
      if (abandon_leg_wants_reset(pfe->odir, fd_ent->odir, fd_ent->read_paused)) {
        abandon_leg_arm_reset(fd_ent->fd);
      }
      /* A leg's teardown takes its client with it: say which leg. */
      if (pfe->odir)
        proxy_h2_client_end_mark(fd_ent, SP_H2_END_LEG, 0, pfe);
      proxy_release_fd_ctx(fd_ent, 0);
      notify_delete_ent(proxy_struct->ns, fd_ent->fd, 1);
      pfe->rfd_ent[i] = NULL;
      if (!pfe->odir) {
        for (int j = 0; j < fd_ent->n_rfd; j++) {
          fd_ent->rfd_ent[j] = NULL;
        }
        fd_ent->n_rfd = 0;
      } else {
        for (int j = 0; j < fd_ent->n_rfd; j++) {
          if (fd_ent->rfd_ent[j] == pfe) {
            fd_ent->rfd_ent[j] = NULL;
            fd_ent->n_rfd--;
          }
        }
      }
      PROXY_ENT_UNLOCK(fd_ent);
      n++;
    }
    pfe->rfd[i] = -1;
  }
  pfe->n_rfd = 0;
}

static void
proxy_release_rfd_ctx(proxy_fd_ent_t *pfe)
{
  proxy_release_rfd_why(pfe, NULL);
}

/* ---------------------------------------------------------------------------
 * Deferred teardown settles.
 *
 * All three settle shapes cross into the control plane, which re-enters the
 * non-recursive PROXY_LOCK, so each is COLLECTED under the lock (identity
 * copied, usage extracted while the stream pool is still guaranteed alive) and
 * EMITTED after the final PROXY_UNLOCK.
 *
 * They are batched rather than held in one slot each because a listener
 * teardown settles every connection on the rule, not just one. See
 * sockproxy_teardown_settle.h for why the listener shape settles at all.
 * ------------------------------------------------------------------------- */
typedef struct {
  char    tenant[128];
  char    model[MAX_MODEL_LEN];
  char    user[128];
  char    key[64];
  char    svc_ident[64];
  char    request_id[256];
  int     reserved;
  int64_t res_epoch;
  /* What decided the tenant and the binding that matched, copied with the
   * identity so the release names the actor the request's records do. */
  int     auth_src;
  char    net_identity[64];
  ai_corr_t corr;   /* the request's trace and session correlation */
} proxy_resv_rel_t;

/* The connection's last response, copied out so it can be reported after the
 * lock drops: the pfe may be recycled by then. It carries two things that
 * both belong to that one response — the completion record, when the
 * response never got one because its usage object never came, and the
 * accounting report for a 2xx nothing charged. */
typedef struct {
  char tenant[128];
  char model[MAX_MODEL_LEN];
  char user[128];
  char key[64];
  char svc_ident[64];
  char request_id[256];
  int  status;
  int64_t latency_ms;
  int  prompt_toks;
  int  complet_toks;
  int  owes_record;    /* the completion record was deferred and is owed */
  int  owes_missing;   /* a 2xx completed and nothing charged it */
  /* Where the request came from, copied here for the same reason its
   * identity is: this is emitted after PROXY_LOCK is dropped, when the pfe
   * may already have been recycled, so the accessors must be called at
   * COLLECTION time and their answers carried, never called at the emit
   * site. */
  char client_ip[L7_HOP_TEXT_MAX];
  char origin_ip[L7_HOP_TEXT_MAX];
  int  trusted_hops;
  /* What decided the tenant and the binding that matched, copied with the
   * identity. */
  int  auth_src;
  char net_identity[64];
  /* The request's class, for the same record. */
  int  priority;
  int  class_info;     /* AI_GW_CLASSF_* */
  char objective[64];
  ai_corr_t corr;      /* the request's trace and session correlation */
  /* How the answer ended (enum sp_end_cause): SP_END_NONE when the client
   * got all of it; otherwise the request is aborted and error_code names it. */
  int  end;
} proxy_umiss_t;

typedef struct {
  char model[MAX_MODEL_LEN];
} proxy_stream_end_t;

typedef struct {
  proxy_resv_rel_t     *resv;  int n_resv,  c_resv;
  proxy_umiss_t        *umiss; int n_umiss, c_umiss;
  h2_inflight_settle_t *h2;    int n_h2,    c_h2;
  proxy_stream_end_t   *ends;  int n_ends,  c_ends;
} proxy_settle_batch_t;

/* Grow *arr to hold at least n+1 elements of size esz. Returns 0 on OOM, and
 * says so: a dropped settle strands a tenant's claim until the quota window
 * rolls, which the operator should be able to see. */
static int
proxy_settle_grow(void **arr, int *cap, int n, size_t esz)
{
  int ncap;
  void *nv;

  if (n < *cap)
    return 1;
  ncap = *cap ? *cap * 2 : 4;
  nv = realloc(*arr, (size_t)ncap * esz);
  if (!nv) {
    log_error("[AI_TOKENS] teardown settle: OOM growing to %d — a claim will "
              "self-heal only at window roll", ncap);
    return 0;
  }
  *arr = nv;
  *cap = ncap;
  return 1;
}

/* Build the settlement view of a pfe, so the decision is made by the shared
 * rule rather than by a condition restated at each call site. */
static void
proxy_teardown_view(const proxy_fd_ent_t *pfe, teardown_conn_t *v)
{
  memset(v, 0, sizeof(*v));
  v->odir                  = pfe->odir;
  v->ai_gw_mode            = pfe->ai_gw_mode ? 1 : 0;
  v->usage_reserved_toks   = (int)pfe->usage_reserved_toks;
  v->usage_consumed        = pfe->usage_consumed ? 1 : 0;
  v->has_tenant            = pfe->tenant_id[0] != '\0';
  v->has_h2_session        = pfe->h2_session ? 1 : 0;
  v->metric_ai_recorded    = pfe->metric_ai_recorded ? 1 : 0;
  v->metric_response_status = pfe->metric_response_status;
  v->sse_active            = pfe->sse_active ? 1 : 0;
  v->pd_in_flight          = pd_reap_error_phase(pfe->pd_phase) >= 0;
  v->pd_rule               = pfe->pd_rule ? 1 : 0;
  v->resp_kernel           = pfe->resp_kernel ? 1 : 0;
  v->req_framed            = pfe->metric_req_start_ns > 0;
  {
    uint8_t he = atomic_load_explicit(&pfe->hold_end, memory_order_relaxed);

    v->hold_gw_ended = he == SP_HOLD_END_EXPIRED || he == SP_HOLD_END_RELEASED;
  }
}

/*
 * Collect every deferred settle this ONE connection owes.
 *
 * Called for the pfe being destroyed, and — this is the part that used to be
 * missing — for each connection a listener teardown takes with it. `shape` is
 * passed through to the shared rule, which ignores it by design: the shape
 * decides which connections are walked, never whether a walked one settles.
 *
 * Must run BEFORE proxy_h2_cleanup_session() frees the streams.
 */
static void
proxy_collect_conn_settles(proxy_fd_ent_t *pfe, proxy_settle_batch_t *b,
                           int shape)
{
  teardown_conn_t v;

  if (!pfe)
    return;
  proxy_teardown_view(pfe, &v);
  if (!teardown_conn_owes_settle(shape, &v))
    return;

  /* Mid-flight teardown with an unspent admission claim. The claim is
   * node-local and epoch-tagged, so it self-heals when the window rolls, but
   * until then it counts against the tenant's headroom and can deny admissions
   * for a request that died before it burned anything. Hand it back explicitly
   * instead of waiting out the window. */
  if (teardown_owes_resv_rel(&v) &&
      proxy_settle_grow((void **)&b->resv, &b->c_resv, b->n_resv,
                        sizeof(*b->resv))) {
    const char *m = proxy_effective_model(pfe);
    proxy_resv_rel_t *r = &b->resv[b->n_resv++];
    memset(r, 0, sizeof(*r));
    r->reserved  = (int)pfe->usage_reserved_toks;
    r->res_epoch = pfe->usage_res_epoch;
    snprintf(r->tenant, sizeof(r->tenant), "%s", pfe->tenant_id);
    snprintf(r->model, sizeof(r->model), "%s", m ? m : "");
    snprintf(r->user, sizeof(r->user), "%s", pfe->auth_user_id);
    snprintf(r->key, sizeof(r->key), "%s", pfe->auth_key_id);
    r->auth_src = (int)pfe->auth_src;
    snprintf(r->net_identity, sizeof(r->net_identity), "%s",
             pfe->auth_net_identity);
    proxy_pfe_svc_ident(pfe, r->svc_ident, sizeof(r->svc_ident));
    snprintf(r->request_id, sizeof(r->request_id), "%s",
             proxy_request_id(pfe));
    if (proxy_request_corr(pfe))
      r->corr = *proxy_request_corr(pfe);
    /* Zero under the lock: nothing may release this claim twice. */
    pfe->usage_reserved_toks = 0;
    pfe->usage_res_epoch = 0;
  }

  /* Last response on this connection, finished with no readable usage object,
   * or a request its client left before any answer. Identity is copied here
   * because the pfe may be recycled by the time this is emitted. */
  if ((teardown_owes_completion(&v) || teardown_owes_abort_record(&v) ||
       teardown_owes_usage_missing(&v)) &&
      proxy_settle_grow((void **)&b->umiss, &b->c_umiss, b->n_umiss,
                        sizeof(*b->umiss))) {
    const char *um_model = proxy_effective_model(pfe);
    proxy_umiss_t *u = &b->umiss[b->n_umiss++];
    memset(u, 0, sizeof(*u));
    u->owes_record  = teardown_owes_completion(&v);
    u->owes_missing = teardown_owes_usage_missing(&v);
    snprintf(u->tenant, sizeof(u->tenant), "%s", pfe->tenant_id);
    snprintf(u->model, sizeof(u->model), "%s", um_model ? um_model : "");
    snprintf(u->user, sizeof(u->user), "%s", pfe->auth_user_id);
    snprintf(u->key, sizeof(u->key), "%s", pfe->auth_key_id);
    snprintf(u->request_id, sizeof(u->request_id), "%s",
             proxy_request_id(pfe));
    proxy_pfe_svc_ident(pfe, u->svc_ident, sizeof(u->svc_ident));
    snprintf(u->client_ip, sizeof(u->client_ip), "%s", pfe->l7_peer_ip);
    snprintf(u->origin_ip, sizeof(u->origin_ip), "%s", proxy_origin_ip(pfe));
    u->trusted_hops = (int)proxy_origin_trusted_hops(pfe);
    u->auth_src     = (int)pfe->auth_src;
    snprintf(u->net_identity, sizeof(u->net_identity), "%s",
             pfe->auth_net_identity);
    u->priority     = (int)pfe->adm_priority;
    u->class_info   = AI_GW_CLASS_INFO(pfe->adm_class_set, pfe->adm_class,
                                       pfe->adm_objective_denied,
                                       pfe->adm_hint_not_applied);
    snprintf(u->objective, sizeof(u->objective), "%s", pfe->adm_objective);
    if (proxy_request_corr(pfe))
      u->corr = *proxy_request_corr(pfe);
    u->status       = (int)pfe->metric_response_status;
    u->prompt_toks  = pfe->usage_prompt_toks;
    u->complet_toks = pfe->usage_complet_toks;
    if (pfe->metric_req_start_ns > 0) {
      u->latency_ms = (int64_t)((get_timestamp_ns() -
                                 pfe->metric_req_start_ns) / 1000000ULL);
    }
    /* Read before the stream-end block below, which leaves the answer as it
     * is: an HTTP/1.1 answer the client's framer is still inside was cut; a
     * request the abort rule owes (no status) had no answer yet. */
    u->end = sp_end_cause_at_teardown(
        pfe->end_cause, shape == TEARDOWN_LISTENER,
        !pfe->h2_session &&
            atomic_load_explicit(&pfe->cresp_answer_open, memory_order_relaxed),
        teardown_owes_abort_record(&v));
    /* Before any answer the record is owed when the client left
     * (client_abort_before_answer), the listener went (listener_closed) or,
     * off P/D, the leg ended under it (backend_died): status 0 each way. */
    if (teardown_owes_abort_record(&v) && sp_end_recorded_before_answer(u->end)) {
      u->owes_record = 1;
    }
    /* Claimed under the lock: whatever this entry owes, it owes once. */
    pfe->metric_ai_recorded = 1;
    pfe->usage_consumed = 1;

    /* A P/D client that left, with its answer open or before any answer: the
     * request's lifecycle record is aborted (9), the cause the request record
     * names (client_abort, client_abort_before_answer), once. With its answer
     * open, not for one a leg's death or a reaper already recorded (they
     * moved it out of the in-flight phases, or named another cause). Before
     * any answer, on a P/D rule at any stage (in flight, at the gate, queued,
     * parked): status 0 and no request record mean no lifecycle record was
     * written for this request, whatever pd_phase a kept connection carries
     * from the one before. */
    if (u->owes_record && sp_end_client_left(u->end) &&
        (pd_reap_error_phase(pfe->pd_phase) >= 0 ||
         (u->end == SP_END_CLIENT_NO_ANSWER && pfe->pd_rule))) {
      int64_t prefill_ms = 0;

      if (pfe->pd_prefill_start_ns > 0 &&
          pfe->pd_decode_start_ns > pfe->pd_prefill_start_ns) {
        prefill_ms = (int64_t)((pfe->pd_decode_start_ns -
                                pfe->pd_prefill_start_ns) / 1000000ULL);
      }
      sp_pd_record(pfe, um_model ? um_model : "", prefill_ms, 0,
                   (pfe->pd_kv_params_len > 0) ? 1 : 0, 9 /*aborted*/);
      pfe->pd_phase = PD_PHASE_ERROR;
    }
  }

  /* A stream still open at teardown. The orderly close ends it when the
   * terminator arrives; a client that resets mid-stream never gets there,
   * and the active-streams gauge would count the stream until the process
   * restarts. Cleared under the lock so nothing ends it twice. */
  if (teardown_owes_stream_end(&v) &&
      proxy_settle_grow((void **)&b->ends, &b->c_ends, b->n_ends,
                        sizeof(*b->ends))) {
    const char *se_model = proxy_effective_model(pfe);
    proxy_stream_end_t *s = &b->ends[b->n_ends++];
    memset(s, 0, sizeof(*s));
    snprintf(s->model, sizeof(s->model), "%s", se_model ? se_model : "");
    pfe->sse_active = 0;
    pfe->stream_end_ts = time(NULL);
    /* An open stream at the client's teardown: the client left (HUP, reset,
     * EPIPE on its leg), unless the end was already attributed — the backend
     * leg died first and marked it. The backend leg of this connection is
     * shut in this same teardown (proxy_release_rfd_ctx below), which is
     * what makes the engine abort; this record is the count and the depth. */
    abandon_record(&global_stats.stream_abandon,
                   pfe->abandon_reason ? pfe->abandon_reason - 1 : ABANDON_CLIENT_GONE,
                   pfe->stream_start_ts > 0 ? (long)(pfe->stream_end_ts - pfe->stream_start_ts) : 0);
  }

  /* HTTP/2 client connection: settle every stream still in flight. On an
   * abrupt teardown nghttp2 never runs each stream's close, so those admitted
   * or keyless streams never released their admission reservation nor recorded
   * their request. The collector marks each stream settled, so a later close
   * cannot double it. */
  if (teardown_owes_h2_collect(&v)) {
    h2_inflight_settle_t *got = NULL;
    int n = proxy_h2_collect_inflight_settles(pfe, &got);
    for (int i = 0; i < n; i++) {
      if (!proxy_settle_grow((void **)&b->h2, &b->c_h2, b->n_h2,
                             sizeof(*b->h2)))
        break;
      b->h2[b->n_h2++] = got[i];
    }
    free(got);
  }
}

/* The decode leg closed under an open stream (DECODE_STREAMING). Which of
 * two things happened is told by the stream's finish evidence
 * (sockproxy_pd_terminal.h, written by the response framer from the events
 * the client received). With it, the engine finished and closed, and only
 * the terminator was lost: the stream completes as the graceful-[DONE]
 * sweep completes it for the same evidence (a completion recorded, no decode
 * death, the terminator from the reaper's hand-off), this leg stops naming
 * the client, and 1 is returned: the caller unlinks the leg's side and hands
 * the client to the reaper once it holds PROXY_LOCK alone. Without it the
 * stream was cut: the engine died, recorded here as decode/error, the
 * request moved to ERROR so the sweep neither records it again nor dresses
 * the cut up as a clean end; the client sees the cut when this leg's teardown
 * ends it, and 0 is returned. Called under PROXY_LOCK with the leg's entry
 * locked, the client's not: the evidence is one atomic byte. */
static int
sp_pd_decode_stream_eof(proxy_fd_ent_t *leg, proxy_fd_ent_t *client)
{
  if (atomic_load_explicit(&client->pd_client_finished, memory_order_acquire)) {
    const char *model = proxy_effective_model(client);
    struct timespec ts;
    uint64_t now_ns;
    int64_t prefill_ms = 0, decode_ms = 0;

    log_debug("decode backend EOF after the stream finished — client_fd=%d "
              "decode_fd=%d (close-delimited stream, terminator lost; complete)",
              client->fd, leg->fd);
    clock_gettime(CLOCK_MONOTONIC, &ts);
    now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (client->pd_prefill_start_ns > 0 && client->pd_decode_start_ns > 0) {
      prefill_ms = (int64_t)((client->pd_decode_start_ns -
                              client->pd_prefill_start_ns) / 1000000ULL);
    }
    if (client->pd_decode_start_ns > 0) {
      decode_ms = (int64_t)((now_ns - client->pd_decode_start_ns) / 1000000ULL);
    }
    /* The prefill drain leg has nothing left to carry: a janitorial close,
     * not the decode-failure coupling. */
    pd_sg_close_drain(client, 0);
    /* End the active-streams gauge here, as the sweep does; the terminator
     * is the gateway's to write, so it is counted as synthesized. */
    if (client->sse_active) {
      llb_ai_stream_end("", (char *)model);
      client->sse_active = 0;
      client->stream_end_ts = time(NULL);
    }
    client->pd_phase = PD_PHASE_COMPLETE;
    sp_pd_record(client, model, prefill_ms, decode_ms,
                     (client->pd_kv_params_len > 0) ? 1 : 0,
                     0 /*complete: finish evidence*/);
    atomic_fetch_add(&global_stats.pd_terminator_synthesized, 1);
    /* This leg no longer names the client: its teardown must not cascade
     * onto a connection the reaper is about to end. */
    for (int i = 0; i < MAX_PROXY_EP; i++) {
      if (client->rfd_ent[i] == leg) {
        client->rfd_ent[i] = NULL;
        client->rfd[i] = -1;
        if (client->n_rfd > 0) {
          client->n_rfd--;
        }
      }
    }
    return 1;
  }
  log_error("decode backend EOF mid-stream — client_fd=%d "
            "decode_fd=%d (stream cut before [DONE]; decode/error)",
            client->fd, leg->fd);
  atomic_fetch_add(&global_stats.pd_decode_ep_died, 1);
  {
    const char *pd_model = proxy_effective_model(client);
    int64_t prefill_ms = 0;
    if (client->pd_prefill_start_ns > 0 &&
        client->pd_decode_start_ns > client->pd_prefill_start_ns) {
      prefill_ms = (int64_t)((client->pd_decode_start_ns -
                              client->pd_prefill_start_ns) / 1000000ULL);
    }
    int pd_kv = (client->pd_kv_params_len > 0) ? 1 : 0;
    sp_pd_record(client, pd_model, prefill_ms, 0, pd_kv,
                     2 /*decode error*/);
  }
  client->pd_phase = PD_PHASE_ERROR;
  /* SGLang: decode-leg death must not orphan the prefill drain leg */
  pd_sg_close_drain(client, 1);
  return 0;
}

void
proxy_pdestroy(void *priv)
{
  proxy_map_ent_t *ent;
  proxy_fd_ent_t *pfe = priv;
  proxy_fd_ent_t *fd_ent;
  int is_listener = 0;

  /* Prefill mid-request failover work is COLLECTED under PROXY_LOCK below and
   * EXECUTED after the final PROXY_UNLOCK (pd_retry_prefill / pd_sg_retry_pair
   * re-take the non-recursive lock to register the replacement leg(s)).
   * sg selects the flavor: 0 = vLLM prefill-only re-dispatch, 1 = SGLang
   * pair retry with a fresh room. */
  struct {
    proxy_fd_ent_t *cpfe;
    int dead_idx;
    int sg;
    uint8_t *hdrs; size_t hdrs_len;
    uint8_t *body; size_t body_len;
  } pd_retry_pend[MAX_PROXY_EP];
  int n_pd_retry_pend = 0;
  /* Decode streams that had finished when this leg closed: the reaper's
   * hand-off (the terminator, then the end) is made below, under PROXY_LOCK
   * alone, as the health thread makes it. */
  proxy_fd_ent_t *pd_done_pend[MAX_PROXY_EP];
  int n_pd_done_pend = 0;

  /* Deferred settles for every connection this teardown takes with it. A
   * connection teardown contributes one; a listener teardown contributes one
   * per connection on the rule. Collected under PROXY_LOCK, emitted after the
   * final PROXY_UNLOCK — see proxy_collect_conn_settles above. */
  proxy_settle_batch_t settles = { NULL, 0, 0, NULL, 0, 0, NULL, 0, 0,
                                   NULL, 0, 0 };

  assert(pfe);

  /* A client reset that arrived while its reads were paused or disarmed is
   * visible only here, as the socket's pending error. */
  {
    int peer_err = hc_client_reset_check(pfe);

    sp_hold_peer_error(pfe, peer_err);
    /* Reading the pending error clears it: it is the HTTP/2 end's cause
     * when nothing else recorded one. */
    if (peer_err)
      proxy_h2_client_end_mark(pfe, SP_H2_END_CLIENT_ERROR, peer_err, NULL);
  }

  // Log sticky session cleanup
  if (pfe->is_sticky && pfe->session_key[0] != '\0') {
    log_debug("STICKY-SESSION: Cleaning up sticky session - fd=%d, key='%s', server=%d, created=%ld",
             pfe->fd, pfe->session_key, pfe->sticky_server_id, pfe->session_created);
  }

  /* An HTTP/1.1 leg ending with the start of a response head still kept
   * for its client (an end that did not come by the read path): the bytes
   * go to the client as they came, and nothing of this leg's answer is
   * left to meet the next leg's. Before PROXY_LOCK, with nothing held,
   * like the three calls that follow. */
  proxy_resp_head_backend_end(pfe);

  /* A parked leg ending by a hang-up, which no read announces. */
  if (pfe && pfe->bepool_parked) {
    proxy_bepool_forget(pfe);
  }

  /* A fatal HUP can bypass the read/EOF path. Refuse only this unfinished
   * bridge stream before entering PROXY_LOCK: framing and stream settling
   * may re-enter control-plane locks through the client callbacks. An
   * HTTP/2 leg answers the streams it carries here for the same reason;
   * either way the leg is detached below and its client goes on. */
  proxy_h2_h1_backend_eof(pfe, 0);
  proxy_h2_backend_leg_end(pfe);
  /* An HTTP/1.1 leg ending under a request it never answered: the client
   * gets its 502 here, for the same reason. */
  proxy_backend_leg_ended_unanswered(pfe);

  PROXY_LOCK();
  if (pfe) {
    PROXY_ENT_LOCK(pfe);
    /* An answer that ended while nothing was left to write - the backend
     * closed with the client's cache already empty, or the drain finished
     * just before the end was known - has no later write to be sampled at.
     * Its cache is still intact here; it is freed further down. */
    hc_prog_settled(pfe);
    proxy_peer_map_delete(pfe);
    /* The pair lives on the backend entry, and removing it credits what the
     * kernel carried to the client's endpoint. When the client goes first,
     * proxy_release_rfd_ctx below unlinks the two, and by the time the backend
     * is torn down the client can be gone. So remove the pair now, while the
     * client is still linked. Same lock order as proxy_release_rfd_ctx. */
    if (pfe->odir == 0) {
      for (int i = 0; i < MAX_PROXY_EP; i++) {
        proxy_fd_ent_t *be = pfe->rfd_ent[i];
        if (be && be->peer_map_pair_installed) {
          PROXY_ENT_LOCK(be);
          proxy_peer_map_delete(be);
          PROXY_ENT_UNLOCK(be);
        }
      }
    }
    proxy_h2_h1_backend_detach(pfe); /* isolate one backend leg from its H2 client */
    ent = pfe->head;
    if (!ent) {
      assert(0);
      PROXY_ENT_UNLOCK(pfe);
      proxy_try_free_fd_ctx(pfe);
      PROXY_UNLOCK();
      return;
    }

    /* A listener without a socket has main_fd -1, and an entry that was
     * closed already has fd -1: the two are not the same. */
    if (ent->val.main_fd > 0 && pfe->fd == ent->val.main_fd) {
      is_listener = 1;
      fd_ent = ent->val.fdlist;
      while (fd_ent) {
        if (fd_ent->odir == 0 && fd_ent->h2_session &&
            fd_ent->fd != ent->val.main_fd) {
          /* An HTTP/2 client is ended by its own worker, which walks its
           * session with no lock held: the hangup hands it its full teardown
           * (settles, session, legs) there. sched_free keeps the rule until
           * the last connection is gone. Recorded first: the owner sees only
           * the hangup. */
          proxy_h2_client_end_mark(fd_ent, SP_H2_END_LISTENER, 0, NULL);
          if (fd_ent->fd > 0) {
            shutdown(fd_ent->fd, SHUT_RDWR);
          }
        } else if (fd_ent->odir == 0) {
          /* Settle this connection's claims BEFORE anything frees them. The
           * rule is going away and it does take the endpoint pools with it —
           * but the token bucket is per-TENANT and outlives the rule, so a
           * claim dropped here is not released, it is stranded, withdrawing
           * headroom from every other service on that tenant until the quota
           * epoch rolls. Must precede proxy_h2_cleanup_session(), which frees
           * the streams the collector reads. */
          proxy_collect_conn_settles(fd_ent, &settles, TEARDOWN_LISTENER);
          if (fd_ent->h2_session) {
            proxy_h2_client_end_mark(fd_ent, SP_H2_END_LISTENER, 0, NULL);
            proxy_h2_client_end_log(fd_ent);
            proxy_h2_cleanup_session(fd_ent);
          }
          proxy_release_rfd_ctx(fd_ent);
          if (fd_ent->fd != ent->val.main_fd) {
            proxy_release_fd_ctx(fd_ent, 0);
          }
        }
        fd_ent = fd_ent->next;
      }
    }

    /* P/D prefill connection failure — when a backend fd (odir==1)
     * is being destroyed while its client is waiting for a prefill response,
     * send 502 {"error":"pd_prefill_failed"} to the client before cleanup. */
    if (!is_listener && pfe->odir == 1) {
      for (int pd_i = 0; pd_i < pfe->n_rfd && pd_i < MAX_PROXY_EP; pd_i++) {
        proxy_fd_ent_t *client_pfe = pfe->rfd_ent[pd_i];
        if (client_pfe &&
            client_pfe->pd_phase >= PD_PHASE_PREFILL_SENDING &&
            client_pfe->pd_phase <= PD_PHASE_PREFILL_DONE) {
          log_error("Prefill backend died — client_fd=%d backend_fd=%d "
                    "phase=%d", client_pfe->fd, pfe->fd, client_pfe->pd_phase);
          atomic_fetch_add(&global_stats.pd_prefill_ep_died, 1);

          /* Prefill mid-request failover: the complete request survives in
           * pd_saved_headers/pd_saved_body and prefill is idempotent, so
           * defer ONE re-dispatch against a re-selected EP instead of
           * failing the client. Buffers are heap-COPIED here (under
           * PROXY_LOCK) so the decode phase keeps the originals. TLS backend
           * legs are excluded for parity with the decode leg (which connects
           * plaintext). */
          int pd_deferred = 0;
          if ((client_pfe->pd_phase == PD_PHASE_PREFILL_SENDING ||
               client_pfe->pd_phase == PD_PHASE_PREFILL_WAITING) &&
              client_pfe->pd_prefill_retries == 0 &&
              client_pfe->epv && !pfe->ssl &&
              client_pfe->pd_saved_headers &&
              client_pfe->pd_saved_headers_len > 0 &&
              client_pfe->pd_saved_body &&
              client_pfe->pd_saved_body_len > 0 &&
              n_pd_retry_pend < MAX_PROXY_EP) {
            uint8_t *rh = malloc(client_pfe->pd_saved_headers_len);
            uint8_t *rb = rh ? malloc(client_pfe->pd_saved_body_len) : NULL;
            if (rh && rb) {
              memcpy(rh, client_pfe->pd_saved_headers,
                     client_pfe->pd_saved_headers_len);
              memcpy(rb, client_pfe->pd_saved_body,
                     client_pfe->pd_saved_body_len);
              client_pfe->pd_prefill_retries = 1;
              /* Detach both directions so this leg's teardown below cannot
               * cascade-close the client (US-H202 idiom). */
              for (int j = 0; j < MAX_PROXY_EP; j++) {
                if (client_pfe->rfd_ent[j] == pfe) {
                  client_pfe->rfd_ent[j] = NULL;
                  client_pfe->rfd[j] = -1;
                  if (client_pfe->n_rfd > 0) client_pfe->n_rfd--;
                  break;
                }
              }
              pd_retry_pend[n_pd_retry_pend].cpfe = client_pfe;
              pd_retry_pend[n_pd_retry_pend].dead_idx =
                  client_pfe->pd_prefill_ep_idx;
              pd_retry_pend[n_pd_retry_pend].sg = 0;
              pd_retry_pend[n_pd_retry_pend].hdrs = rh;
              pd_retry_pend[n_pd_retry_pend].hdrs_len =
                  client_pfe->pd_saved_headers_len;
              pd_retry_pend[n_pd_retry_pend].body = rb;
              pd_retry_pend[n_pd_retry_pend].body_len =
                  client_pfe->pd_saved_body_len;
              n_pd_retry_pend++;
              pfe->rfd_ent[pd_i] = NULL;
              pfe->n_rfd--;
              pd_deferred = 1;
            } else {
              free(rh);
              free(rb);
            }
          }

          if (!pd_deferred) {
            /* P5-fix: 503 (not 502) — prefill backend connection drop means
             * the P/D backend pool is unavailable, not a proxy protocol
             * error. */
            static const char pd_prefill_err[] =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"pd_pool_unavailable\",\"detail\":\"prefill backend connection dropped\"}";
            /* Record the failed lifecycle so prefill-death 503s are visible
             * in the P/D request metrics (previously logs-only). */
            {
              const char *pd_model = proxy_effective_model(client_pfe);
              int pd_kv = (client_pfe->pd_kv_params_len > 0) ? 1 : 0;
              sp_pd_record(client_pfe, pd_model, 0, 0, pd_kv,
                               4 /*prefill error*/);
            }
            /* The client's answer: completed with the status written. */
            proxy_record_local_completion(client_pfe, 503);
            if (client_pfe->fd > 0) {
              sp_raw_status_write(client_pfe, pd_prefill_err, sizeof(pd_prefill_err) - 1,
                                  MSG_DONTWAIT | MSG_NOSIGNAL);
            }
            pd_cleanup(client_pfe);
            client_pfe->pd_phase = PD_PHASE_ERROR;
          }
        }
      }

      /* P/D backend EOF during decode phase.
       * Two scenarios when a backend (odir==1) closes while client is in decode:
       * 1. PREFILL backend EOF: normal — prefill completed, detach without cascading
       * 2. DECODE backend EOF: non-streaming decode complete — record metrics
       *
       * We distinguish by attempting to detach this backend from the client's
       * rfd_ent[]. If found and removed, this was a prefill backend (detach only).
       * If NOT found in client's rfd_ent[] or if it IS the active backend,
       * this is the decode backend closing (completion). */
      for (int pd_i = 0; pd_i < pfe->n_rfd && pd_i < MAX_PROXY_EP; pd_i++) {
        proxy_fd_ent_t *client_pfe = pfe->rfd_ent[pd_i];
        if (!client_pfe) continue;

        /* US-H202: Decode backend closing after P/D already completed (pd_cleanup
         * set pd_phase=NONE via SSE [DONE] or non-streaming completion).
         * Just detach without closing the still-alive keep-alive client.
         *
         * Unless the decode answer had no length and no chunking: this EOF
         * is what ended it, and the client learns that only from its own
         * connection closing. Such a client stays linked and is closed below
         * with the leg, its cache drained first, as a plain relay's is. */
        if (pd_decode_eof_keeps_client(pfe, client_pfe)) {
          for (int j = 0; j < client_pfe->n_rfd; j++) {
            if (client_pfe->rfd_ent[j] == pfe) {
              client_pfe->rfd_ent[j] = NULL;
              client_pfe->n_rfd--;
              break;
            }
          }
          pfe->rfd_ent[pd_i] = NULL;
          pfe->n_rfd--;
          log_debug("[US-H202] Decode backend fd=%d detaching from keep-alive client fd=%d "
                   "(pd_phase=NONE, P/D already complete)",
                   pfe->fd, client_pfe->fd);
          continue;
        }

        if (client_pfe->pd_phase < PD_PHASE_DECODE_SENDING ||
            client_pfe->pd_phase > PD_PHASE_DECODE_STREAMING) continue;

        /* SGLang drain-leg death coupling (pd_router.rs:731 semantics):
         * the prefill leg dying BEFORE its response completed, with ZERO
         * decode bytes relayed, means the rendezvous cannot succeed — the
         * decode engine would sit in WaitingForInput until its 300s
         * disaggregation timeout. Abort the pair now (502; the client-fd
         * shutdown cascade closes the decode leg, whose engine aborts on
         * disconnect in ~4-8s). If decode already produced client-visible
         * bytes (fully radix-cached prompt), let it finish — count only.
         * Either way fall through to the detach loop below so this dying
         * leg cannot cascade-close the client a second time. */
        /* A drain leg in 4xx relay mode dying before message-complete is a
         * CLOSE-FRAMED origin response: EOF is its terminator, not a
         * failure. The client already holds the relayed bytes — finalize
         * (abort-shaped teardown, no synthetic 502 on top of them). */
        if (pfe->pd_sg_drain && pfe->pd_sg_drain_relay &&
            !pfe->pd_sg_drain_done) {
          pfe->pd_sg_drain_done = 1;
          pd_sg_relay_finalize(client_pfe);
        } else
        if (pfe->pd_sg_drain && !pfe->pd_sg_drain_handled &&
            !pfe->pd_sg_drain_done) {
          pfe->pd_sg_drain_handled = 1;
          if (pd_sg_decode_untouched(client_pfe)) {
            /* SGLang pair retry: the ORIGINAL request survives on the client
             * pfe (pd_saved_headers + the pristine pre-injection
             * pd_saved_body) and no client-visible byte has flowed, so defer
             * ONE retry-as-pair — fresh pair, fresh room, both legs
             * restarted — instead of failing the client. Same deferral,
             * buffer-copy, budget and TLS-exclusion contract as the vLLM
             * enqueue above; budget is SHARED (pd_prefill_retries). */
            int sg_deferred = 0;
            if (client_pfe->pd_phase == PD_PHASE_DECODE_SENDING &&
                client_pfe->pd_prefill_retries == 0 &&
                client_pfe->epv && !pfe->ssl &&
                client_pfe->pd_saved_headers &&
                client_pfe->pd_saved_headers_len > 0 &&
                client_pfe->pd_saved_body &&
                client_pfe->pd_saved_body_len > 0 &&
                n_pd_retry_pend < MAX_PROXY_EP) {
              uint8_t *rh = malloc(client_pfe->pd_saved_headers_len);
              uint8_t *rb = rh ? malloc(client_pfe->pd_saved_body_len) : NULL;
              if (rh && rb) {
                memcpy(rh, client_pfe->pd_saved_headers,
                       client_pfe->pd_saved_headers_len);
                memcpy(rb, client_pfe->pd_saved_body,
                       client_pfe->pd_saved_body_len);
                client_pfe->pd_prefill_retries = 1;
                /* Detach both directions so this leg's teardown below cannot
                 * cascade-close the client (US-H202 idiom). */
                for (int j = 0; j < MAX_PROXY_EP; j++) {
                  if (client_pfe->rfd_ent[j] == pfe) {
                    client_pfe->rfd_ent[j] = NULL;
                    client_pfe->rfd[j] = -1;
                    if (client_pfe->n_rfd > 0) client_pfe->n_rfd--;
                    break;
                  }
                }
                pd_retry_pend[n_pd_retry_pend].cpfe = client_pfe;
                pd_retry_pend[n_pd_retry_pend].dead_idx =
                    client_pfe->pd_prefill_ep_idx;
                pd_retry_pend[n_pd_retry_pend].sg = 1;
                pd_retry_pend[n_pd_retry_pend].hdrs = rh;
                pd_retry_pend[n_pd_retry_pend].hdrs_len =
                    client_pfe->pd_saved_headers_len;
                pd_retry_pend[n_pd_retry_pend].body = rb;
                pd_retry_pend[n_pd_retry_pend].body_len =
                    client_pfe->pd_saved_body_len;
                n_pd_retry_pend++;
                pfe->rfd_ent[pd_i] = NULL;
                pfe->n_rfd--;
                sg_deferred = 1;
                log_info("[PD_SG] drain leg died before prefill completed — "
                         "pair retry deferred (client_fd=%d drain_fd=%d "
                         "room=%llu)", client_pfe->fd, pfe->fd,
                         (unsigned long long)client_pfe->pd_sg_room);
              } else {
                free(rh);
                free(rb);
              }
            }
            if (sg_deferred) {
              /* Already fully detached — the decode-death taxonomy below
               * must not misread the dying DRAIN leg as a zero-byte decode
               * EOF against the retried client. */
              continue;
            }
            log_error("[PD_SG] drain leg died before prefill completed — "
                      "aborting pair (client_fd=%d drain_fd=%d)",
                      client_pfe->fd, pfe->fd);
            pd_sg_abort_pair(client_pfe, "drain leg death", 0 /*transport*/);
          } else {
            atomic_fetch_add(&global_stats.pd_prefill_ep_died, 1);
            log_warn("[PD_SG] drain leg died after decode bytes relayed — "
                     "letting decode finish (client_fd=%d drain_fd=%d)",
                     client_pfe->fd, pfe->fd);
          }
        }

        /* Check if this backend (pfe) is still in the client's rfd_ent[].
         * If found, it's a stale link (prefill backend) — detach it.
         * The decode backend was added AFTER prefill; if this pfe is the
         * prefill backend, the client also has the decode backend at a
         * different slot. */
        int is_prefill_backend = 0;
        for (int j = 0; j < client_pfe->n_rfd; j++) {
          if (client_pfe->rfd_ent[j] == pfe) {
            /* Use is_pd_decode_backend flag for reliable prefill/decode
             * backend identification instead of has_other_backend heuristic.
             * The heuristic failed when both pfe slots were still populated at
             * EOF time, misidentifying the decode backend as a prefill backend. */
            if (!pfe->is_pd_decode_backend) {
              is_prefill_backend = 1;
              client_pfe->rfd_ent[j] = NULL;
              log_debug("Prefill backend EOF during decode — detaching "
                       "client_fd=%d backend_fd=%d phase=%d",
                       client_pfe->fd, pfe->fd, client_pfe->pd_phase);
            }
            break;
          }
        }

        if (is_prefill_backend) {
          /* Detach client from this backend so proxy_release_rfd_ctx skips it */
          pfe->rfd_ent[pd_i] = NULL;
          pfe->n_rfd--;
        } else if (client_pfe->pd_phase == PD_PHASE_DECODE_SENDING &&
                   client_pfe->pd_last_decode_ts == 0 &&
                   client_pfe->pd_decode_content_length == 0 &&
                   client_pfe->pd_decode_bytes_received == 0) {
          /* decode backend EOF before ONE response byte was relayed —
           * the async-connect-failure signature of a dead decode EP. This was
           * unconditionally treated as "non-streaming decode complete": phase
           * → COMPLETE, llb_ai_pd_record(status 0), while the client received
           * ZERO bytes — failover-invisible and metric-corrupting. Send a
           * real 502 and record errorPhase=2 (decode_error) instead. */
          static const char pd_decode_err[] =
              "HTTP/1.1 502 Bad Gateway\r\n"
              "Content-Type: application/json\r\n"
              "Connection: close\r\n"
              "\r\n"
              "{\"error\":\"pd_decode_backend_died\","
              "\"detail\":\"decode backend closed before any response bytes\"}";
          log_error("decode backend EOF with ZERO response bytes — "
                    "client_fd=%d decode_fd=%d (502 sent, decode_error recorded)",
                    client_pfe->fd, pfe->fd);
          atomic_fetch_add(&global_stats.pd_decode_ep_died, 1);
          atomic_fetch_add(&global_stats.pd_decode_zero_byte_eof, 1);
          /* The client's answer: completed with the status written. */
          proxy_record_local_completion(client_pfe, 502);
          if (client_pfe->fd > 0) {
            sp_raw_status_write(client_pfe, pd_decode_err, sizeof(pd_decode_err) - 1,
                                MSG_DONTWAIT | MSG_NOSIGNAL);
          }
          {
            const char *pd_model = proxy_effective_model(client_pfe);
            int pd_kv = (client_pfe->pd_kv_params_len > 0) ? 1 : 0;
            sp_pd_record(client_pfe, pd_model, 0, 0, pd_kv, 2 /*decode_error*/);
          }
          /* SGLang: decode-leg death must not orphan the prefill drain leg */
          pd_sg_close_drain(client_pfe, 1);
          client_pfe->pd_phase = PD_PHASE_ERROR;
          pd_cleanup(client_pfe);
        } else if (client_pfe->pd_phase == PD_PHASE_DECODE_SENDING) {
          /* Decode backend EOF — non-streaming decode complete */
          client_pfe->pd_phase = PD_PHASE_COMPLETE;
          log_debug("Non-streaming decode complete (decode backend EOF) — "
                   "client_fd=%d decode_fd=%d",
                   client_pfe->fd, pfe->fd);
          {
            const char *pd_model = proxy_effective_model(client_pfe);
            struct timespec _pdts;
            clock_gettime(CLOCK_MONOTONIC, &_pdts);
            uint64_t pd_now_ns = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                                 (uint64_t)_pdts.tv_nsec;
            int64_t prefill_ms = 0, decode_ms = 0;
            if (client_pfe->pd_prefill_start_ns > 0 &&
                client_pfe->pd_decode_start_ns > 0) {
              prefill_ms = (int64_t)((client_pfe->pd_decode_start_ns -
                                      client_pfe->pd_prefill_start_ns) / 1000000ULL);
            }
            if (client_pfe->pd_decode_start_ns > 0) {
              decode_ms = (int64_t)((pd_now_ns -
                                     client_pfe->pd_decode_start_ns) / 1000000ULL);
            }
            int pd_kv = (client_pfe->pd_kv_params_len > 0) ? 1 : 0;
            log_debug(" llb_ai_pd_record (non-SSE complete): model=%s prefill=%lldms decode=%lldms kv=%d",
                     pd_model, (long long)prefill_ms, (long long)decode_ms, pd_kv);
            sp_pd_record(client_pfe, pd_model, prefill_ms, decode_ms, pd_kv,
                             pd_decode_error_phase(client_pfe->metric_response_status));
          }
          pd_cleanup(client_pfe);
        } else if (client_pfe->pd_phase == PD_PHASE_DECODE_STREAMING &&
                   pfe->is_pd_decode_backend) {
          /* The decode leg closed under an open stream. A completed stream
           * leaves DECODE_STREAMING via the SSE [DONE] scanner before its
           * backend closes (pd_phase NONE ⇒ the detach branch above), so
           * this is either a stream that had finished and lost its
           * terminator, or a stream the engine cut (sp_pd_decode_stream_eof). */
          if (sp_pd_decode_stream_eof(pfe, client_pfe)) {
            /* Finished: the leg's side of the link, and the reaper's hand-off
             * once this teardown holds PROXY_LOCK alone (below). One client per
             * slot, so the loop's bound is the array's. */
            pfe->rfd_ent[pd_i] = NULL;
            pfe->n_rfd--;
            pd_done_pend[n_pd_done_pend++] = client_pfe;
          }
        }
        /* DECODE_STREAMING completion (non-cut) handled by SSE [DONE] scanner */
      }
    }

    /* This connection's own claims. The listener shape collected them for
     * every connection on the rule, above, before freeing them; a connection
     * teardown walks only itself. Either way the settle decision is the shared
     * rule's, not a condition restated here. */
    if (!is_listener) {
      proxy_collect_conn_settles(pfe, &settles, TEARDOWN_CONN);
    }

    /* A backend teardown must not discard a client's undelivered payload.
     * A fast backend can be fully read (or hard-reset) while the slow client
     * it fed still owes up to a full cache high-water mark from its xmit
     * cache; cascading proxy_release_rfd_ctx here destroys that cache and
     * truncates the response (CURLE_PARTIAL_FILE). Detach such a client
     * instead: mark peer_eof so the drain path (proxy_xmit_cache) closes it
     * gracefully once the cache empties — or the graceful timeout fires —
     * exactly the contract the EOF-deferral path establishes. Plain relays
     * only: P/D flows have their own teardown semantics above. */
    if (!is_listener && pfe->odir == 1) {
      for (int di = 0; di < MAX_PROXY_EP; di++) {
        proxy_fd_ent_t *cpfe = pfe->rfd_ent[di];
        if (!cpfe || cpfe->odir != 0 || cpfe->pd_phase != PD_PHASE_NONE) {
          continue;
        }
        PROXY_ENT_LOCK(cpfe);
        /* The leg carrying this client's answer is going: a held client then
         * closes once its cache is out, whatever is still owed. */
        sp_hold_leg_ended(cpfe, pfe);
        if (cpfe->fd > 0 && cpfe->cache_head && !cpfe->ssl_err) {
          if (!cpfe->peer_eof) {
            cpfe->peer_eof = 1;
            cpfe->eof_timestamp = time(NULL);
            atomic_fetch_add(&global_stats.peer_eof_graceful, 1);
          }
          log_debug("[EOF_DEFER_TEARDOWN] backend fd=%d destroyed; client fd=%d "
                   "still owes cache_count=%u (%.2f MB) — detaching client for "
                   "graceful drain",
                   pfe->fd, cpfe->fd, cpfe->cache_count,
                   cpfe->cache_total_size / (1024.0 * 1024.0));
          /* Unlink both directions so proxy_release_rfd_ctx skips it. */
          for (int dj = 0; dj < MAX_PROXY_EP; dj++) {
            if (cpfe->rfd_ent[dj] == pfe) {
              cpfe->rfd_ent[dj] = NULL;
              cpfe->rfd[dj] = -1;
              if (cpfe->n_rfd > 0) {
                cpfe->n_rfd--;
              }
            }
          }
          pfe->rfd_ent[di] = NULL;
          pfe->rfd[di] = -1;
          if (pfe->n_rfd > 0) {
            pfe->n_rfd--;
          }
          /* Keep the drain moving: the cache flushes on client EPOLLOUT. */
          sp_notify_arm(proxy_struct->ns, cpfe->fd,
                        NOTI_TYPE_IN|NOTI_TYPE_OUT|NOTI_TYPE_HUP,
                        cpfe, cpfe->gen);
        }
        PROXY_ENT_UNLOCK(cpfe);
      }
    }

    /* Free the HTTP/2 session itself. Nothing did until now — the cleanup had
     * no caller at all — so every H2 client connection leaked its session, its
     * nghttp2 state and every stream struct still attached to it, and each of
     * those streams carries the bearer + usage-tail windows.
     *
     * It runs HERE, before proxy_release_rfd_ctx, because it needs the
     * rfd_ent[] links to clear each backend pfe's view of the session it is
     * about to free. It does not touch the backend fds: those belong to the
     * backend pfes and are closed exactly once, by each pfe's own teardown.
     * The streams it frees were settled by the collector above. */
    if (!is_listener && pfe->odir == 0 && pfe->h2_session) {
      proxy_h2_client_end_log(pfe);
      proxy_h2_cleanup_session(pfe);
    }

    if (!is_listener) {
      /* A backend leg ending under an open stream: attribute the end to the
       * engine before the cascade shuts the client, whose own teardown then
       * records it under that reason rather than as the client leaving. */
      if (pfe->odir) {
        for (int ri = 0; ri < pfe->n_rfd && ri < MAX_PROXY_EP; ri++) {
          proxy_fd_ent_t *cl = pfe->rfd_ent[ri];
          if (cl && cl->sse_active && cl->stream_end_ts == 0 && !cl->abandon_reason) {
            cl->abandon_reason = ABANDON_BACKEND_DIED + 1;
          }
          /* The leg the client's answer comes on, ending with the answer
           * open: the engine ended it. Not an SGLang drain leg, whose bytes
           * never reach the client, nor a P/D prefill leg: a P/D answer
           * comes on the decode leg. */
          if (cl && !cl->end_cause && !pfe->pd_sg_drain &&
              (cl->pd_phase == PD_PHASE_NONE || pfe->is_pd_decode_backend) &&
              atomic_load_explicit(&cl->cresp_answer_open, memory_order_relaxed)) {
            cl->end_cause = SP_END_BACKEND_DIED;
          }
          /* The same leg ending before any answer, under a whole request on
           * a rule that is not P/D: the engine ended it too, not the client.
           * The client was given its 502 above (completed/502); where it
           * could not be, this names the end so the cascade's teardown
           * records it as the engine's (backend_died, status 0), not as the
           * client leaving before its answer. */
          if (cl && !cl->end_cause && !pfe->pd_sg_drain && !cl->pd_rule &&
              !cl->resp_kernel && cl->odir == 0 && cl->metric_req_start_ns > 0 &&
              !cl->metric_ai_recorded && cl->metric_response_status == 0) {
            cl->end_cause = SP_END_BACKEND_DIED;
          }
        }
      }
      /* A client that ends lets its leg go to the pool, if the rule holds. */
      static const bepool_why_t client_end = { .site = BEPOOL_AT_CLIENT_END };
      proxy_release_rfd_why(pfe, pfe->odir == 0 ? &client_end : NULL);
    }
    proxy_release_fd_ctx(pfe, 1);
    PROXY_ENT_UNLOCK(pfe);
    proxy_try_free_fd_ctx(pfe);

    if (is_listener) {
      ent->val.sched_free = 1;
    }

    if (ent->val.sched_free && ent->val.fdlist == NULL) {
      log_info("sockproxy: %s:%u ent freed",
              inet_ntoa(*(struct in_addr *)&ent->key.xip),
              ntohs(ent->key.xport));
      if (ent->val.ssl_ctx)
        SSL_CTX_free(ent->val.ssl_ctx);
      /* No context holds the rule's arguments; they go with the listener. */
      free(ent->arg_ptr);
      ent->arg_ptr = NULL;
      if (ent->val.ssl_epctx)
        SSL_CTX_free(ent->val.ssl_epctx);
      while (ent->val.ssl_epctx_retired) {
        struct proxy_retired_ctx *rc = ent->val.ssl_epctx_retired;
        ent->val.ssl_epctx_retired = rc->next;
        SSL_CTX_free(rc->ctx);
        free(rc);
      }
      free(ent);
    }
  }
  PROXY_UNLOCK();

  /* Deferred reservation releases (collected above under PROXY_LOCK). A zero
   * count charges nothing and releases the claim. */
  for (int ri = 0; ri < settles.n_resv; ri++) {
    proxy_resv_rel_t *r = &settles.resv[ri];
    llb_ai_token_quota_consume(r->tenant, r->model, r->user, r->key,
                               r->svc_ident, 0, 0, 0,
                               r->reserved, r->res_epoch,
                               r->request_id, notify_worker_id(),
                               r->auth_src, r->net_identity, NULL, &r->corr);
    log_debug("[AI_TOKENS] released %d unspent reserved tokens on teardown "
             "tenant=%s", r->reserved, r->tenant);
  }
  free(settles.resv);

  /* The connection's last response (collected above under PROXY_LOCK). It
   * may owe its completion record — nothing followed it to prove its usage
   * object was never coming — and it may owe the accounting report for a 2xx
   * nothing charged. Record first, then report: the report is about a
   * response the trail has by then named, which is the order the per-request
   * boundary keeps. Neither charges anything. */
  for (int ui = 0; ui < settles.n_umiss; ui++) {
    proxy_umiss_t *u = &settles.umiss[ui];
    if (u->owes_record) {
      llb_ai_record_request(u->tenant, u->model, u->status, u->latency_ms,
                            u->prompt_toks, u->complet_toks, 0, 0,
                            (char *)sp_end_code(u->end),
                            u->request_id, u->user, u->key, u->svc_ident,
                            0, notify_worker_id(),
                            u->client_ip, u->origin_ip, u->trusted_hops,
                            u->auth_src, u->net_identity,
                            u->priority, u->class_info, u->objective,
                            &u->corr);
      log_debug("[AI_NONSSE_RECORDED] on teardown tenant=%s model=%s status=%d end=%s",
               u->tenant, u->model, u->status, sp_end_code(u->end));
    }
    if (!u->owes_missing) {
      continue;
    }
    /* CONNECTION_CLOSE, not RESPONSE_COMPLETE: this fired because the
     * connection went away. The 2xx status was seen, but nothing here proves
     * the exchange finished — a client that took the headers and cut lands on
     * exactly this path. Naming the boundary keeps that ambiguity in the label
     * instead of hiding it behind a guess. */
    llb_ai_record_usage_missing(u->tenant, u->model,
                                LLB_AI_UMISS_CONNECTION_CLOSE);
    log_debug("[AI_TOKENS] response completed with no usage object "
             "tenant=%s model=%s reason=%s (reported, not charged)",
             u->tenant, u->model, LLB_AI_UMISS_CONNECTION_CLOSE);
  }
  free(settles.umiss);

  /* Deferred stream ends (collected above under PROXY_LOCK): the gauge side
   * of a stream whose connection went away before its terminator. */
  for (int si = 0; si < settles.n_ends; si++) {
    llb_ai_stream_end("", settles.ends[si].model);
    log_debug("[SSE_ABORT] stream ended on teardown model=%s",
             settles.ends[si].model);
  }
  free(settles.ends);

  /* Deferred HTTP/2 in-flight settles (collected above under PROXY_LOCK).
   * The consume call charges whatever usage was extracted and releases the
   * admission reservation in the same call — a zero-usage stream is a pure
   * release, matching the reservation releases above. A request record is
   * emitted ONLY when the response actually progressed (a backend status was
   * seen); an aborted stream releases its reservation without fabricating a
   * completed-request record, exactly as the H1 teardown does. */
  for (int hi = 0; hi < settles.n_h2; hi++) {
    h2_inflight_settle_t *e = &settles.h2[hi];
    llb_ai_token_quota_consume(e->tenant, e->model, e->user, e->key,
                               e->svc_ident, e->prompt_toks, e->complet_toks,
                               0, e->reserved_toks, e->res_epoch,
                               e->request_id, notify_worker_id(),
                               e->auth_src, e->net_identity, NULL, &e->corr);
    if (e->status > 0) {
      llb_ai_record_request(e->tenant, e->model, e->status, e->latency_ms,
                            e->prompt_toks, e->complet_toks, 0, 0, "",
                            e->request_id, e->user, e->key, e->svc_ident,
                            e->response_is_sse, notify_worker_id(),
                            e->client_ip, e->origin_ip, e->trusted_hops,
                            e->auth_src, e->net_identity,
                            e->priority, e->class_info, e->objective,
                            &e->corr);
      /* Recorded as completed with no usage object to read — the H2 twin of
       * the H1 report above. Inside the status guard on purpose: a stream
       * with no backend status never completed a response, so it is a
       * release, not an accounting hole. Reports, charges nothing. */
      if (e->usage_missing) {
        /* Collected by the teardown sweep, so the boundary is the connection
         * dying with this stream still in flight — the H2 twin of the H1
         * report above, and the same ambiguity. */
        llb_ai_record_usage_missing(e->tenant, e->model,
                                    LLB_AI_UMISS_CONNECTION_CLOSE);
        log_debug("[AI_TOKENS][HTTP/2] teardown settle: response completed with "
                 "no usage object tenant=%s model=%s reason=%s "
                 "(reported, not charged)", e->tenant, e->model,
                 LLB_AI_UMISS_CONNECTION_CLOSE);
      }
    }
    log_debug("[AI_TOKENS][HTTP/2] teardown settle tenant=%s prompt=%d "
             "completion=%d reserved=%d status=%d", e->tenant, e->prompt_toks,
             e->complet_toks, e->reserved_toks, e->status);
  }
  free(settles.h2);

  /* Deferred prefill mid-request failovers (collected above under
   * PROXY_LOCK). Same-thread with the dying leg's teardown — the client pfe
   * cannot be concurrently torn down (Option-A worker pinning). */
  for (int ri = 0; ri < n_pd_retry_pend; ri++) {
    if (pd_retry_pend[ri].sg) {
      pd_sg_retry_pair(pd_retry_pend[ri].cpfe, pd_retry_pend[ri].dead_idx,
                       pd_retry_pend[ri].hdrs, pd_retry_pend[ri].hdrs_len,
                       pd_retry_pend[ri].body, pd_retry_pend[ri].body_len);
    } else {
      pd_retry_prefill(pd_retry_pend[ri].cpfe, pd_retry_pend[ri].dead_idx,
                       pd_retry_pend[ri].hdrs, pd_retry_pend[ri].hdrs_len,
                       pd_retry_pend[ri].body, pd_retry_pend[ri].body_len);
    }
  }

  /* Decode streams that had finished when their leg closed (collected above,
   * sp_pd_decode_stream_eof): the terminator and the end are the reaper's
   * hand-off, taken under PROXY_LOCK alone as the health thread takes it.
   * Same-thread with the leg's teardown, so the client is still here (worker
   * pinning); its stream is already ended and its phase COMPLETE, so no
   * sweep reaches it first. */
  if (n_pd_done_pend > 0) {
    PROXY_LOCK();
    for (int di = 0; di < n_pd_done_pend; di++) {
      sp_reap_request(pd_done_pend[di], SP_REAP_PD_GRACEFUL_DONE);
    }
    PROXY_UNLOCK();
  }
}

static void
proxy_destroy_eps(int sfd, proxy_ep_sel_t *ep_sel)
{
  int i = 0;
  for (i = 0; i < ep_sel->n_eps; i++) {
    if (ep_sel->ep_cfds[i].ep_cfd > 0) {
      ep_sel->ep_cfds[i].ep_cfd = -1;
      ep_sel->ep_cfds[i].ep_num = -1;
    }
  }
}

#define PROXY_SEL_EP_DROP  -1
#define PROXY_SEL_EP_BC    1
#define PROXY_SEL_EP_UC    0

// Session key generation functions
static void
generate_ip_session_key(int fd, char *session_key, size_t key_size)
{
  struct sockaddr_in client_addr;
  socklen_t addr_len = sizeof(client_addr);

  if (getpeername(fd, (struct sockaddr*)&client_addr, &addr_len) == 0) {
    snprintf(session_key, key_size, "ip_%s",
            inet_ntoa(client_addr.sin_addr));
  } else {
    snprintf(session_key, key_size, "ip_unknown_%d", fd);
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("STICKY-SESSION: Failed to get peer info for fd=%d, using fallback key '%s'", fd, session_key);
#endif
  }
}

static int
extract_content_session_key(const char *http_data, size_t data_len,
                           char *session_key, size_t key_size)
{
  const char *url_start __attribute__((unused)) = NULL;
  const char *url_end __attribute__((unused)) = NULL;
  char method[16] = {0};
  char url[256] = {0};


  // Parse first line: "METHOD /path HTTP/1.1"
  if (sscanf(http_data, "%15s %255s", method, url) != 2) {
    return -1;
  }

  // Extract content ID from common patterns:
  // POST /upload/file123 -> content_file123
  // GET /download/file456 -> content_file456
  // PUT /content/abc789 -> content_abc789

  if (strstr(url, "/upload/") || strstr(url, "/download/") || strstr(url, "/content/")) {
    const char *content_id = strrchr(url, '/');
    if (content_id && strlen(content_id) > 1) {
      snprintf(session_key, key_size, "content_%s", content_id + 1);
      return 0;
    }
  }

  // Fallback: use full URL as session key
  snprintf(session_key, key_size, "url_%s", url);
  return 0;
}

// Legacy function - kept for backward compatibility
// New code should use extract_cookie_by_name() with explicit cookie name
static int
extract_cookie_session_key(const char *http_data, size_t data_len,
                          char *session_key, size_t key_size)
{
  const char *cookie_header = strstr(http_data, "Cookie:");
  if (!cookie_header) {
    return -1;
  }

  // Look for JSESSIONID or similar
  const char *session_start = strstr(cookie_header, "JSESSIONID=");
  if (!session_start) {
    session_start = strstr(cookie_header, "sessionid=");
  }

  if (session_start) {
    session_start = strchr(session_start, '=') + 1;
    const char *session_end = strpbrk(session_start, ";\r\n ");

    size_t session_len = session_end ? (session_end - session_start) : strlen(session_start);
    if (session_len > 0 && session_len < key_size - 8) {
      snprintf(session_key, key_size, "cookie_%.*s", (int)session_len, session_start);
      return 0;
    }
  }

  return -1;
}

// NEW: Configurable cookie parser - extract specific cookie by name
// Supports all standard cookie formats used by web frameworks
// Example: extract_cookie_by_name("Cookie: JSESSIONID=abc; theme=dark", "JSESSIONID", value, 64)
// Result: value = "abc" (only the cookie value, other cookies ignored)
// external linkage so sockproxy_l7policy.c reuses this proven
// parser for the L7 COOKIE compare op (RESEARCH §Don't Hand-Roll); prototype in
// sockproxy_l7policy.h. The `static` qualifier was dropped in lock-step.
int
extract_cookie_by_name(const char *headers, const char *cookie_name,
                       char *value, size_t value_size)
{
  if (!headers || !cookie_name || !value || value_size == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[COOKIE_EXTRACT_INVALID] Invalid parameters: headers=%p cookie_name=%p value=%p size=%zu",
              headers, cookie_name, value, value_size);
#endif
    return -1;
  }

  const char *cookie_header = strstr(headers, "Cookie:");
  if (!cookie_header) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[COOKIE_EXTRACT_NOHDR] No Cookie header found in request");
#endif
    return -1;
  }

  // Build search pattern: "cookie_name="
  char search_pattern[256];
  snprintf(search_pattern, sizeof(search_pattern), "%s=", cookie_name);

  const char *cookie_start = strstr(cookie_header, search_pattern);
  if (!cookie_start) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[COOKIE_EXTRACT_NOTFOUND] Cookie '%s' not found in Cookie header",
              cookie_name);
#endif
    return -1;
  }

  // Skip past "cookie_name="
  const char *value_start = cookie_start + strlen(search_pattern);

  // Find end of cookie value (semicolon, CR, LF, or space)
  const char *value_end = strpbrk(value_start, ";\r\n ");

  size_t cookie_len = value_end ? (value_end - value_start) : strlen(value_start);

  if (cookie_len == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[COOKIE_EXTRACT_EMPTY] Cookie '%s' has empty value", cookie_name);
#endif
    return -1;
  }

  if (cookie_len >= value_size) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("[COOKIE_EXTRACT_TOOLONG] Cookie '%s' value too long (%zu bytes, max %zu), truncating",
             cookie_name, cookie_len, value_size - 1);
#endif
    cookie_len = value_size - 1;
  }

  strncpy(value, value_start, cookie_len);
  value[cookie_len] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[COOKIE_EXTRACT_SUCCESS] Extracted cookie '%s'='%s' (%zu bytes)",
            cookie_name, value, cookie_len);
#endif

  return 0;
}

// NEW: URL query parameter parser - extract parameter value from URL
// Supports both ? and & delimiters, handles URL encoding
// Example: extract_query_param_value("/api/data?sessionid=abc123&foo=bar", "sessionid", value, 64)
// Result: value = "abc123"
// external linkage so sockproxy_l7policy.c reuses this proven
// parser for the L7 QUERY compare op (RESEARCH §Don't Hand-Roll); prototype in
// sockproxy_l7policy.h. The `static` qualifier was dropped in lock-step.
int
extract_query_param_value(const char *url, const char *param_name,
                          char *value, size_t value_size)
{
  if (!url || !param_name || !value || value_size == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[QUERY_EXTRACT_INVALID] Invalid parameters: url=%p param_name=%p value=%p size=%zu",
              url, param_name, value, value_size);
#endif
    return -1;
  }

  // Find start of query string
  const char *query_start = strchr(url, '?');
  if (!query_start) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[QUERY_EXTRACT_NOQUERY] No query string in URL: %s", url);
#endif
    return -1;
  }

  // Build search pattern: "param_name="
  char search_pattern[256];
  snprintf(search_pattern, sizeof(search_pattern), "%s=", param_name);

  // Search for parameter in query string
  // Handle both ?param=val and &param=val cases
  const char *param_start = strstr(query_start, search_pattern);
  if (!param_start) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[QUERY_EXTRACT_NOTFOUND] Query parameter '%s' not found in URL: %s",
              param_name, url);
#endif
    return -1;
  }

  // Validate that this is a complete parameter match (not substring)
  // Check if preceded by ? or &
  if (param_start != query_start + 1) {  // Not immediately after ?
    const char *prev_char = param_start - 1;
    if (*prev_char != '&') {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[QUERY_EXTRACT_SUBSTRING] Parameter '%s' is substring match, not complete parameter",
                param_name);
#endif
      return -1;
    }
  }

  // Skip past "param_name="
  const char *value_start = param_start + strlen(search_pattern);

  // Find end of parameter value (&, #, space, or end of string)
  const char *value_end = strpbrk(value_start, "& #\r\n");

  size_t param_len = value_end ? (value_end - value_start) : strlen(value_start);

  if (param_len == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[QUERY_EXTRACT_EMPTY] Query parameter '%s' has empty value", param_name);
#endif
    return -1;
  }

  if (param_len >= value_size) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("[QUERY_EXTRACT_TOOLONG] Query parameter '%s' value too long (%zu bytes, max %zu), truncating",
             param_name, param_len, value_size - 1);
#endif
    param_len = value_size - 1;
  }

  // Copy and URL-decode value (simple decoder - handles %20, %2F, etc.)
  size_t out_idx = 0;
  for (size_t i = 0; i < param_len && out_idx < value_size - 1; i++) {
    if (value_start[i] == '%' && i + 2 < param_len) {
      // URL-encoded character: %XX
      char hex[3] = {value_start[i+1], value_start[i+2], '\0'};
      char *endptr;
      long decoded = strtol(hex, &endptr, 16);
      if (endptr == hex + 2) {
        value[out_idx++] = (char)decoded;
        i += 2;  // Skip the two hex digits
        continue;
      }
    } else if (value_start[i] == '+') {
      // URL-encoded space
      value[out_idx++] = ' ';
      continue;
    }
    value[out_idx++] = value_start[i];
  }
  value[out_idx] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[QUERY_EXTRACT_SUCCESS] Extracted query parameter '%s'='%s' (%zu bytes)",
            param_name, value, out_idx);
#endif

  return 0;
}

// NEW: HTTP Basic Auth username extractor - decode Authorization header
// Decodes Base64 and extracts username (before colon)
// Example: Authorization: Basic dXNlcjpwYXNz (user:pass encoded)
// Result: value = "user"
static int
extract_basic_auth_username(const char *headers, char *username, size_t username_size)
{
  if (!headers || !username || username_size == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[BASICAUTH_EXTRACT_INVALID] Invalid parameters: headers=%p username=%p size=%zu",
              headers, username, username_size);
#endif
    return -1;
  }

  const char *auth_header = strstr(headers, "Authorization: Basic ");
  const char *encoded_start = NULL;

  if (auth_header) {
    // Full header format: "Authorization: Basic dXNlcjpwYXNz"
    encoded_start = auth_header + 21;  // Skip "Authorization: Basic "
  } else {
    // Header value only format: "Basic dXNlcjpwYXNz"
    const char *basic_prefix = strstr(headers, "Basic ");
    if (!basic_prefix) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[BASICAUTH_EXTRACT_NOHDR] No 'Basic ' prefix found in auth header");
#endif
      return -1;
    }
    encoded_start = basic_prefix + 6;  // Skip "Basic "
  }

  // Find end of Base64 string (CR, LF, or space)
  const char *encoded_end = strpbrk(encoded_start, "\r\n ");
  size_t encoded_len = encoded_end ? (encoded_end - encoded_start) : strlen(encoded_start);

  if (encoded_len == 0 || encoded_len > 1024) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[BASICAUTH_EXTRACT_INVLEN] Invalid Base64 length: %zu", encoded_len);
#endif
    return -1;
  }

  // Simple Base64 decoder (sufficient for Basic Auth)
  static const char base64_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  char decoded[512];
  size_t decoded_idx = 0;

  for (size_t i = 0; i < encoded_len && decoded_idx < sizeof(decoded) - 1; ) {
    unsigned char sextet[4] = {0};
    int valid_count = 0;

    // Decode 4 Base64 chars → 3 bytes
    for (int j = 0; j < 4 && i < encoded_len; j++) {
      if (encoded_start[i] == '=') {
        i++;
        break;  // Padding
      }

      const char *pos = strchr(base64_chars, encoded_start[i]);
      if (!pos) {
        i++;
        j--;  // Don't count this as a valid position
        continue;  // Skip invalid chars
      }

      sextet[j] = (unsigned char)(pos - base64_chars);
      valid_count++;
      i++;
    }

    if (valid_count >= 2) {
      decoded[decoded_idx++] = (sextet[0] << 2) | (sextet[1] >> 4);
    }
    if (valid_count >= 3) {
      decoded[decoded_idx++] = ((sextet[1] & 0xF) << 4) | (sextet[2] >> 2);
    }
    if (valid_count >= 4) {
      decoded[decoded_idx++] = ((sextet[2] & 0x3) << 6) | sextet[3];
    }
  }
  decoded[decoded_idx] = '\0';

  if (decoded_idx == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[BASICAUTH_EXTRACT_DECFAIL] Base64 decoding failed");
#endif
    return -1;
  }

  // Extract username (before colon)
  // Decoded format: "username:password"
  const char *colon = strchr(decoded, ':');
  size_t user_len = colon ? (colon - decoded) : decoded_idx;

  if (user_len == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[BASICAUTH_EXTRACT_NOUSER] No username found in decoded auth");
#endif
    return -1;
  }

  if (user_len >= username_size) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("[BASICAUTH_EXTRACT_TOOLONG] Username too long (%zu bytes, max %zu), truncating",
             user_len, username_size - 1);
#endif
    user_len = username_size - 1;
  }

  strncpy(username, decoded, user_len);
  username[user_len] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[BASICAUTH_EXTRACT_SUCCESS] Extracted username='%s' (%zu bytes)",
            username, user_len);
#endif

  return 0;
}

static int
get_server_for_session(const char *session_key, int num_servers)
{
  if (num_servers <= 0) {
    log_error("STICKY-SESSION: Invalid server count: %d", num_servers);
    return 0;
  }

  // Use consistent hashing to always select the same server for a session
  uint32_t hash = session_key_hash(session_key);
  int server_id = hash % num_servers;

  if (server_id < 0 || server_id >= num_servers) {
    log_error("STICKY-SESSION: Invalid server_id calculation: %d (max: %d)", server_id, num_servers-1);
    return 0;
  }

  return server_id;
}

// Session timeout and cleanup functions
void
cleanup_expired_sessions(void)
{
  proxy_map_ent_t *node;
  proxy_fd_ent_t *fd_ent;
  time_t now = time(NULL);
  int cleaned_count = 0;

  PROXY_LOCK();

  node = proxy_struct->head;
  while (node) {
    fd_ent = node->val.fdlist;
    while (fd_ent) {
      if (fd_ent->is_sticky &&
          (now - fd_ent->last_activity) > PROXY_SESSION_TIMEOUT) {

        log_debug("STICKY-SESSION: Expiring session - fd=%d, key='%s', server=%d, idle=%ld seconds",
                 fd_ent->fd, fd_ent->session_key, fd_ent->sticky_server_id,
                 now - fd_ent->last_activity);

#ifdef HAVE_DP_GPU_ROUTING
        // PRODUCTION FIX: Decrement CHWBL/WRR_HASH load for expired sessions to prevent ghost load accumulation
        if (fd_ent->epv && fd_ent->ep_num >= 0) {
          proxy_epval_t *epv = (proxy_epval_t *)fd_ent->epv;
          if ((epv->select == PROXY_SEL_CHWBL || epv->select == PROXY_SEL_WRR_HASH) && epv->chwbl_config) {
            chwbl_dec_runtime(epv, fd_ent->ep_num);
            log_debug("CHWBL/WRR_HASH: Decremented load for expired session on EP%d", fd_ent->ep_num);
          }
        }
#endif /* HAVE_DP_GPU_ROUTING */

        // Reset sticky session
        fd_ent->is_sticky = 0;
        fd_ent->sticky_server_id = -1;
        fd_ent->session_key[0] = '\0';
        fd_ent->session_created = 0;
        fd_ent->last_activity = 0;
        cleaned_count++;
      }
      fd_ent = fd_ent->next;
    }
    node = node->next;
  }

  proxy_struct->last_session_cleanup = now;
  PROXY_UNLOCK();

  if (cleaned_count > 0) {
    log_info("STICKY-SESSION: Cleaned up %d expired sessions", cleaned_count);
  }
}

static void __attribute__((unused))
update_session_activity(proxy_fd_ent_t *pfe)
{
  if (pfe->is_sticky) {
    pfe->last_activity = time(NULL);
  }
}

// Sticky session selection logic
static int __attribute__((unused))
proxy_select_ep_sticky(proxy_fd_ent_t *pfe, void *inbuf, size_t insz, int *ep)
{
  // If already sticky to a server, always use it
  if (pfe->is_sticky && pfe->sticky_server_id < pfe->n_rfd) {
    *ep = pfe->sticky_server_id;
    return PROXY_SEL_EP_UC;
  }

  // For new connections, determine session key and server
  char session_key[64] = {0};
  int server_id = -1;

  // Try different session key extraction methods
  if (pfe->affinity_type == PROXY_AFFINITY_CONTENT && inbuf && insz > 0) {
    if (extract_content_session_key((const char*)inbuf, insz, session_key, sizeof(session_key)) == 0) {
      server_id = get_server_for_session(session_key, pfe->n_rfd);
      log_debug("STICKY-SESSION: CONTENT affinity SUCCESS - key='%s' -> server=%d", session_key, server_id);
    }
  } else if (pfe->affinity_type == PROXY_AFFINITY_COOKIE && inbuf && insz > 0) {
    if (extract_cookie_session_key((const char*)inbuf, insz, session_key, sizeof(session_key)) == 0) {
      server_id = get_server_for_session(session_key, pfe->n_rfd);
      log_debug("STICKY-SESSION: COOKIE affinity SUCCESS - key='%s' -> server=%d", session_key, server_id);
    }
  }

  // Fallback to IP-based affinity
  if (server_id < 0) {
    generate_ip_session_key(pfe->fd, session_key, sizeof(session_key));
    server_id = get_server_for_session(session_key, pfe->n_rfd);
    pfe->affinity_type = PROXY_AFFINITY_IP;
    log_debug("STICKY-SESSION: IP affinity APPLIED - key='%s' -> server=%d", session_key, server_id);
  }

  // Bind this connection to the selected server
  pfe->sticky_server_id = server_id;
  pfe->is_sticky = 1;
  pfe->session_created = time(NULL);
  pfe->last_activity = time(NULL);
  strncpy(pfe->session_key, session_key, sizeof(pfe->session_key) - 1);

  *ep = server_id;

  log_debug("STICKY-SESSION: NEW BINDING CREATED - fd=%d, key='%s', server=%d, affinity_type=%d",
           pfe->fd, session_key, server_id, pfe->affinity_type);

  return PROXY_SEL_EP_UC;
}

int
proxy_select_ep(proxy_fd_ent_t *pfe, void *inbuf, size_t insz, int *ep)
{
  *ep = 0;

  log_trace("proxy_select_ep: fd=%d, seltype=%d, n_rfd=%d", pfe->fd, pfe->seltype, pfe->n_rfd);

  /* Bug-B fix (request-scoped egress) — see
   * .planning/phases/89-kv-exact-production-hardening/BUGB-FIX-DESIGN.md.
   *
   * In a P/D flow the client pfe links TWO NON-interchangeable backends: the prefill
   * backend at rfd[0] (receives the client request) and the decode backend at rfd[1]
   * (receives the decode request via a SEPARATE direct write() at pd_initiate_decode,
   * then streams the response back). The generic round-robin below is built for
   * EQUIVALENT multi-backend L4 fanout — round-robining a client request's chunks
   * across the [prefill, decode] pair sends bytes to the decode socket, which already
   * consumed its own request's Content-Length, so the surplus parses as a malformed
   * request → backend 400 "Invalid HTTP request received." (cross-request body
   * contamination on reused keep-alive connections; persists because the keep-alive
   * boundary reset never clears rfd[]/n_rfd).
   *
   * Fix: a client→backend request must go ENTIRELY to the prefill backend — never the
   * decode slot. When a decode backend is linked, force egress to the first non-decode
   * (== prefill) slot and skip the round-robin. SAFE for all callers: proxy_select_ep
   * is reached ONLY from proxy_multiplexor (the client request relay); the decode
   * request egress (direct write) and the backend→client response relay never pass
   * through here. Non-P/D connections (no decode backend) are unaffected — they fall
   * through to the unchanged selector below. */
  if (pfe->n_rfd > 1) {
    int has_decode = 0, prefill_slot = -1;
    for (int i = 0; i < pfe->n_rfd && i < MAX_PROXY_EP; i++) {
      if (pfe->rfd_ent[i] && pfe->rfd_ent[i]->is_pd_decode_backend) {
        has_decode = 1;
      } else if (prefill_slot < 0) {
        prefill_slot = i;   /* first non-decode slot == the prefill backend */
      }
    }
    if (has_decode && prefill_slot >= 0) {
      *ep = prefill_slot;
      log_trace("[BUGB-FIX] P/D egress fd=%d -> prefill slot=%d (skip decode round-robin)",
                pfe->fd, prefill_slot);
      return PROXY_SEL_EP_UC;
    }
  }

  switch (pfe->seltype) {
  // case PROXY_SEL_STICKY:
  //   return proxy_select_ep_sticky(pfe, inbuf, insz, ep);
  case PROXY_SEL_N2:
  default:
    if (pfe->n_rfd > 1) {
      *ep = pfe->lsel % pfe->n_rfd;
      pfe->lsel++;
      log_trace("Round-robin selection: fd=%d -> server=%d (lsel=%d)", pfe->fd, *ep, pfe->lsel-1);
    } else {
      log_trace("Single server selection: fd=%d -> server=%d", pfe->fd, *ep);
    }
    break;
  }

  return PROXY_SEL_EP_UC;
}

static int
proxy_multiplexor(proxy_fd_ent_t *pfe, void *inbuf, size_t insz)
{
  int epret;
  int ep = 0;

  epret = proxy_select_ep(pfe, inbuf, insz,  &ep);
  if (epret == PROXY_SEL_EP_DROP) {
      return -1;
  } else if (epret == PROXY_SEL_EP_BC) {
    for (int i = 0; i < pfe->n_rfd; i++) {
      proxy_try_epxmit(pfe, inbuf, insz, i);
    }
  } else {
    proxy_try_epxmit(pfe, inbuf, insz, ep);
  }
  return 0;
}

static int
proxy_sock_read(proxy_fd_ent_t *pfe, int fd, void *buf, size_t len)
{
  int ret;
  if (!pfe->ssl || pfe->ktls_enabled) {
    // Use raw socket I/O for plaintext or kTLS-offloaded connections
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SOCK_READ] fd=%d: Using recv() (ssl=%p, ktls=%d)", fd, pfe->ssl, pfe->ktls_enabled);
#endif
    ret = recv(fd, buf, len, MSG_DONTWAIT);
    return ret;
  } else {
    // Use OpenSSL for userspace TLS
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SOCK_READ] fd=%d: Using SSL_read() (ssl=%p, ktls=%d)", fd, pfe->ssl, pfe->ktls_enabled);
#endif
    ret = SSL_read(pfe->ssl, buf, len);
    if (ret > 0) {
      // Show first 100 bytes of decrypted data for debugging
      char preview[128];
      int preview_len = ret < 100 ? ret : 100;
      memcpy(preview, buf, preview_len);
      preview[preview_len] = '\0';
      // Replace non-printable chars with '.'
      for (int i = 0; i < preview_len; i++) {
        if (preview[i] < 32 || preview[i] > 126) preview[i] = '.';
      }
    }
    return ret;
  }
}

/* Lock order in here, for whatever is added next.
 *
 * This runs with nothing held: handle_client_data takes no lock and neither does
 * the notifier around its calls. Everything below therefore acquires as a leaf,
 * which is why the entry locks it takes cannot close a cycle.
 *
 * The invariant that keeps that true: PROXY_LOCK is always taken FIRST, and no
 * entry lock may be live across taking it. Take an entry lock, finish with it,
 * drop it. The global order is PROXY_LOCK -> entry, as proxy_pdestroy has it;
 * an entry lock held while PROXY_LOCK is acquired inverts that and deadlocks
 * against exactly that teardown, with nothing to show for it but the watchdog's
 * "data plane WEDGED ~30s" half a minute later.
 *
 * Reaching across the pair is fine and already happens, as long as the reach is
 * the only lock held at the time. */
/* The endpoint a backend leg was made to, as "address:port". The pool and the
 * index are read where the connect path reads them; the socket is asked last,
 * because a leg that was reset no longer has a peer to name. */
static void
proxy_backend_leg_name(proxy_fd_ent_t *pfe, proxy_fd_ent_t *client,
                       char *out, size_t outlen)
{
  proxy_epval_t *epv = NULL;
  int idx = -1;
  struct sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  char ip[INET_ADDRSTRLEN] = "";

  if (pfe->backend_h2_session) {
    backend_h2_session_t *bs = (backend_h2_session_t *)pfe->backend_h2_session;

    epv = (proxy_epval_t *)bs->epv;
    idx = bs->ep_idx;
  } else if (client && client->epv) {
    epv = (proxy_epval_t *)client->epv;
    idx = client->ep_num;
  }
  if (epv && idx >= 0 && idx < epv->n_eps) {
    inet_ntop(AF_INET, &epv->eps[idx].xip, ip, sizeof(ip));
    snprintf(out, outlen, "%s:%u", ip, ntohs(epv->eps[idx].xport));
    return;
  }
  memset(&peer, 0, sizeof(peer));
  if (getpeername(pfe->fd, (struct sockaddr *)&peer, &plen) == 0 &&
      peer.sin_family == AF_INET) {
    inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
    snprintf(out, outlen, "%s:%u", ip, ntohs(peer.sin_port));
    return;
  }
  snprintf(out, outlen, "fd=%d", pfe->fd);
}

/* A TLS backend leg failed before one application byte came from it, on a
 * read or on a write. The handshake completed, or neither would have run, so
 * the endpoint turned the gateway away afterwards: a TLS 1.3 server checks
 * the client certificate after the client has finished, and answers a missing
 * or untrusted one with an alert or a reset, whichever its close gets out
 * first. A reset that arrives before the request is written fails the write;
 * one that arrives after it fails the read of the answer. Either way the
 * request the leg was made for has no answer and cannot get one, so the
 * client is told what a failed connect tells it, and the endpoint is named
 * in the log.
 *
 * `op` is the operation that failed, as the log names it, and `sys_errno`
 * what the system said when no alert came (0 when it said nothing). Call
 * before the error queue is popped, with nothing held. The read and the
 * write of one leg can fail on two workers at once, so the leg is claimed
 * atomically and answered once.
 *
 * Returns PROXY_LEG_ANSWERED_H1 when the HTTP/1.1 client was given its 502
 * and told the stream ends, PROXY_LEG_ANSWERED_H2 when the HTTP/2 client was
 * handed the leg's streams to answer, and PROXY_LEG_NOT_ANSWERED otherwise. */
static int
proxy_backend_leg_unanswered(proxy_fd_ent_t *pfe, int ssl_error,
                             const char *op, int sys_errno)
{
  proxy_fd_ent_t *client;
  char ep[INET_ADDRSTRLEN + 16];
  char why[160];
  unsigned long e = ERR_peek_error();
  int answered = PROXY_LEG_NOT_ANSWERED;

  if (pfe->odir != 1 ||
      __atomic_exchange_n(&pfe->leg_rx_seen, 1, __ATOMIC_ACQ_REL)) {
    return PROXY_LEG_NOT_ANSWERED;   /* once per leg */
  }

  client = pfe->n_rfd > 0 ? pfe->rfd_ent[0] : NULL;
  proxy_backend_leg_name(pfe, client, ep, sizeof(ep));
  if (ssl_error == SSL_ERROR_SSL && e != 0) {
    ERR_error_string_n(e, why, sizeof(why));
  } else if (sys_errno != 0) {
    snprintf(why, sizeof(why), "connection closed without a TLS alert (%s)",
             strerror(sys_errno));
  } else {
    snprintf(why, sizeof(why), "connection closed without a TLS alert");
  }
  log_error("%s %s(failed after handshake, before any response): %s", op, ep, why);

  if (!client || client->odir != 0 || client->fd <= 0 ||
      client->pd_phase != PD_PHASE_NONE) {
    return PROXY_LEG_NOT_ANSWERED;
  }
  if (client->h2_session && client->h2_session->h2_enabled) {
    (void)proxy_h2_backend_leg_unanswered(client, pfe);
    return PROXY_LEG_ANSWERED_H2;
  }
  PROXY_ENT_LOCK(client);
  if (!sp_answer_started(client)) {
    if (proxy_send_backend_unreachable_forwarded(client,
            "the backend endpoint closed the connection before it answered") == 0) {
      cresp_note_local_answer(client);
      answered = PROXY_LEG_ANSWERED_H1;
      if (pfe->bepool_taken) {
        atomic_fetch_add_explicit(&global_stats.bepool_unanswered, 1, memory_order_relaxed);
      }
    }
    /* The answer says Connection: close; a TLS client is told the stream
     * ended here, so it does not read the close that follows as a cut. */
    if (client->ssl) {
      (void)SSL_shutdown(client->ssl);
    }
  }
  PROXY_ENT_UNLOCK(client);
  return answered;
}

/* A backend leg going away under the whole HTTP/1.1 request it was to answer,
 * before any answer, on any rule that is not P/D: the client is told what a
 * refused connect tells it, a 502, and the request is recorded completed with
 * that status, as the TLS leg's failure is (proxy_backend_leg_unanswered).
 * Without it the client got the bare close. A stream relayed as not HTTP has
 * no request begun (metric_req_start_ns) and keeps the close.
 * A P/D leg's end is answered by the P/D paths with their own status, and
 * HTTP/2 answers its streams in proxy_h2_backend_leg_end.
 *
 * Not on a connection whose answers go by the kernel: no status is seen
 * there, so the answer may already be out. Not when a reaper or a stall
 * already named the end. A client that left first has recorded its request
 * and unlinked this leg in its own teardown, so it is not reached here.
 *
 * Call with nothing held, before the teardown takes PROXY_LOCK: the record
 * reaches the control plane. */
static void
proxy_backend_leg_ended_unanswered(proxy_fd_ent_t *pfe)
{
  proxy_fd_ent_t *client;
  char ep[INET_ADDRSTRLEN + 16];

  if (pfe->odir != 1 || pfe->pd_sg_drain || pfe->n_rfd <= 0) {
    return;
  }
  client = pfe->rfd_ent[0];
  if (!client || client->odir != 0 || client->fd <= 0 ||
      client->pd_rule || client->pd_phase != PD_PHASE_NONE ||
      client->h2_session || client->resp_kernel) {
    return;
  }
  PROXY_ENT_LOCK(client);
  if (client->metric_req_start_ns > 0 && !client->metric_ai_recorded &&
      client->metric_response_status == 0 && !client->end_cause &&
      !sp_answer_started(client)) {
    proxy_backend_leg_name(pfe, client, ep, sizeof(ep));
    log_error("backend %s closed the connection before any response: 502 to client fd=%d",
              ep, client->fd);
    if (proxy_send_backend_unreachable_forwarded(client,
            "the backend endpoint closed the connection before it answered") == 0) {
      if (pfe->bepool_taken) {
        atomic_fetch_add_explicit(&global_stats.bepool_unanswered, 1, memory_order_relaxed);
      }
      cresp_note_local_answer(client);
    }
    /* The answer says Connection: close; a TLS client is told the stream
     * ended here, so it does not read the close that follows as a cut. */
    if (client->ssl) {
      (void)SSL_shutdown(client->ssl);
    }
  }
  PROXY_ENT_UNLOCK(client);
}

static int
proxy_sock_read_err(proxy_fd_ent_t *pfe, int rval)
{
#if defined(HAVE_PROXY_EXTRA_DEBUG) && defined(HAVE_HTTP_TRACE)
  log_debug("[SOCK_READ_ERR_ENTRY] fd=%d odir=%d rval=%d | ssl=%p ktls=%d root_span=%016lx",
            pfe->fd, pfe->odir, rval, pfe->ssl, pfe->ktls_enabled, pfe->root_span_id);
#elif defined(HAVE_PROXY_EXTRA_DEBUG)
  log_debug("[SOCK_READ_ERR_ENTRY] fd=%d odir=%d rval=%d | ssl=%p ktls=%d",
            pfe->fd, pfe->odir, rval, pfe->ssl, pfe->ktls_enabled);
#endif

  if (!pfe->ssl || pfe->ktls_enabled) {
    // Plaintext or kTLS path
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[PLAINTEXT_PATH] fd=%d odir=%d | Taking plaintext/kTLS path (ssl=%p ktls=%d)",
              pfe->fd, pfe->odir, pfe->ssl, pfe->ktls_enabled);
#endif
    if (rval <= 0) {
      if (rval == 0) {
        // Clean EOF - peer closed connection
        // CRITICAL FIX: Implement graceful shutdown to prevent data loss

#ifdef HAVE_HTTP_TRACE
        // Emit trace events based on connection direction
        if (is_tracing_enabled()) {
          uint64_t duration_us = 0;
          if (pfe->req_start_ts > 0) {
            uint64_t now = get_timestamp_ns();
            duration_us = (now - pfe->req_start_ts) / 1000;
          }

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[TRACE_EOF_CHECK] fd=%d odir=%d root_span=%016lx tracing_enabled=%d | "
                    "Will check if REQ_END or UP_END should be emitted",
                    pfe->fd, pfe->odir, pfe->root_span_id, is_tracing_enabled());
#endif

          if (pfe->odir == 1) {
            // Backend connection (odir=1) - emit UP_END
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[TRACE_EVENT_UP_END] fd=%d odir=%d | "
                      "trace_id=%016lx%016lx parent_span=%016lx root_span=%016lx | "
                      "timestamp=%lu duration_us=%lu flags=0x%02x | "
                      "bytes_rx=%lu packets_rx=%lu",
                      pfe->fd, pfe->odir,
                      pfe->trace_id_hi, pfe->trace_id_lo, pfe->parent_span_id, pfe->root_span_id,
                      get_timestamp_ns(), duration_us, pfe->trace_flags,
                      pfe->nrb, pfe->nrp);
#endif
            emit_trace_event(pfe, LXB_EVENT_UP_END, duration_us);
          } else if (pfe->odir == 0) {
            // Frontend connection (odir=0)
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[TRACE_FRONTEND_EOF] fd=%d odir=%d root_span=%016lx | "
                      "Frontend EOF detected, checking root_span_id condition",
                      pfe->fd, pfe->odir, pfe->root_span_id);
#endif
            if (pfe->root_span_id != 0) {
              // Only emit REQ_END if we have a valid root_span_id (means REQ_START was emitted)
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_debug("[TRACE_EVENT_REQ_END] fd=%d odir=%d | "
                        "trace_id=%016lx%016lx parent_span=%016lx root_span=%016lx | "
                        "timestamp=%lu duration_us=%lu flags=0x%02x",
                        pfe->fd, pfe->odir,
                        pfe->trace_id_hi, pfe->trace_id_lo, pfe->parent_span_id, pfe->root_span_id,
                        get_timestamp_ns(), duration_us, pfe->trace_flags);
#endif
              emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);
              // Clear root_span_id to prevent duplicate emission
              pfe->root_span_id = 0;
            } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_debug("[TRACE_SKIP_REQ_END] fd=%d odir=%d | "
                        "Skipping REQ_END because root_span_id=0 (no REQ_START was emitted)",
                        pfe->fd, pfe->odir);
#endif
            }
          }
        }
#endif

        /* What the counters say at the one moment they will eventually be
         * consulted. resp_outstanding is printed beside them because the gap
         * between the two is the defect: on an accelerated response it is stuck
         * at 1 for every close, while owed should be 0 once the answer is
         * framed. Nothing branches on this yet. */
        if (pfe->odir == 0) {
          /* The FIN, for the half-close observation. The immediate teardown
           * passes this branch twice for one FIN; only the first pass counts. A
           * request not yet complete (bytes still buffered, or a body still
           * streaming) gives no gap. kTLS lands here too. */
          if (pfe->ssl) {
            hc_tls_fin_seen(pfe, HC_TLS_KTLS);
          } else {
            hc_fin_seen(pfe, HC_ENTRY_EOF,
                        pfe->rcv_off != 0 || pfe->stream_body_remaining != 0 || pfe->json_guard_streaming);
          }
          log_debug("[CRESP_OWED] fd=%d forwarded=%u completed=%u owed=%d "
                    "resp_outstanding=%u unframed=%u",
                    pfe->fd,
                    atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed),
                    atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed),
                    atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) >
                      atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed) ? 1 : 0,
                    pfe->resp_outstanding,
                    atomic_load_explicit(&pfe->cresp_unframed, memory_order_relaxed));
        }

        /* A CLIENT that half-closed after a complete request is saying "that
         * was my last request", not "forget the response". Where its answer
         * can still reach it the connection is kept, its write side open
         * (sp_client_eof_keep: deferred to the sweep where the kernel carries
         * the response direction, held where the proxy relays the answer
         * itself); everywhere else a half-close keeps the teardown it had
         * before. This comes before the peer-cache block below: that block
         * marks the backend leg to close once a request still draining to it
         * is out, which would take away the leg the answer comes on. */
        if (pfe->odir == 0 && sp_client_eof_keep(pfe)) {
          return 1;
        }

        /* A response framed by nothing but this EOF is complete now. No lock:
         * the counter it touches is written only from this connection's backend
         * worker — here and from the relay, which runs on that same worker and
         * takes the client entry's lock for the client's fields, not for this
         * one. Observation only; nothing reads the counters yet. */
        /* The same two exclusions the feed makes: a leg whose bytes never reach
         * the client must not consume the flag a client-facing leg set, or a
         * response the client never saw is counted as delivered. */
        if (pfe->odir == 1 && pfe->n_rfd > 0 && pfe->rfd_ent[0] &&
            !pfe->pd_sg_drain &&
            pfe->rfd_ent[0]->pd_phase != PD_PHASE_PREFILL_WAITING) {
          cresp_note_backend_eof(pfe->rfd_ent[0]);
          sp_hold_leg_ended(pfe->rfd_ent[0], pfe);
        }

        /* The start of a response head still kept for the client goes into
         * its cache first, so the check below sees it. */
        proxy_resp_head_backend_end(pfe);

        // Check if peer connection still has data to send
        if (pfe->n_rfd > 0 && pfe->rfd_ent[0]) {
          proxy_fd_ent_t *peer_pfe = pfe->rfd_ent[0];

          // Check if peer has pending cached data
          if (peer_pfe->cache_count > 0) {
            // DEFER CLOSE: Peer still has data to send
            peer_pfe->peer_eof = 1;
            peer_pfe->eof_timestamp = time(NULL);

            // METRICS: Track graceful close with cache drain (TIER 3, Metric #12)
            atomic_fetch_add(&global_stats.peer_eof_graceful, 1);

            log_debug("[EOF_DEFERRED] fd=%d closed, but peer fd=%d has cache_count=%u (%.2f MB) - "
                     "Deferring shutdown until peer cache drains",
                     pfe->fd, peer_pfe->fd,
                     peer_pfe->cache_count, peer_pfe->cache_total_size / (1024.0 * 1024.0));

            // Shutdown READ side only (we won't receive more data)
            // Keep WRITE side open for peer to drain cache
            shutdown(pfe->fd, SHUT_RD);

            /* The FIN is consumed but POLLRDHUP is level-triggered: with the
             * fd still armed the worker would spin re-dispatching this EOF
             * until the peer's cache drains. Disarm its poll events; the fd
             * stays registered/owned, and the peer's teardown (or a hard
             * reset -> POLLERR/POLLHUP, still reported when disarmed)
             * finishes the cleanup. */
            notify_disarm_ent(proxy_struct->ns, pfe->fd);

            // Return 1 to keep connection tracked (not -1 which removes from epoll)
            return 1;
          } else if (pfe->odir == 1 && pfe->peer_map_resp_verdict) {
            /* An empty userspace cache does NOT mean the client has everything.
             * With the response direction accelerated the bytes never enter that
             * cache — the kernel moved them — and what it has taken for redirect
             * but not yet delivered is visible to no userspace queue. Closing on
             * the backend's EOF discards exactly that, so a backend that writes
             * and then closes at once (a truncated or aborted response) reaches
             * the client shorter than it was sent, sometimes losing the response
             * headers entirely.
             *
             * There is no signal for "the redirect queue is empty", so the close
             * is deferred to the 1Hz sweep instead. The kernel drains that queue
             * in microseconds, so a bound measured in a second is ample; it is a
             * timing bound rather than a proof, and it is deliberately on the
             * side that costs a late FIN rather than lost bytes. */
            peer_pfe->peer_eof = 1;
            peer_pfe->eof_timestamp = time(NULL);
            proxy_defer_close_mark(pfe);
            shutdown(pfe->fd, SHUT_RD);
            notify_disarm_ent(proxy_struct->ns, pfe->fd);
            log_debug("[EOF_DEFERRED_ACCEL] fd=%d closed, peer fd=%d has no userspace "
                     "cache but its response was accelerated - deferring the close so "
                     "redirected bytes are not discarded", pfe->fd, peer_pfe->fd);
            return 1;
          } else {
            // Peer cache is empty, safe to close immediately
            // Log BEFORE accessing peer_pfe fields (defensive programming)
            int peer_fd = peer_pfe->fd;
            log_debug("[EOF_IMMEDIATE] fd=%d closed, peer fd=%d cache empty - Closing this side",
                     pfe->fd, peer_fd);
            shutdown(pfe->fd, SHUT_RDWR);
            return -1;
          }
        } else {
          // No peer connection, close immediately
          log_debug("[EOF] fd=%d (odir=%d): Peer closed connection (clean EOF), cache_count=%u, cache_size=%.2f MB",
                   pfe->fd, pfe->odir,
                   pfe->cache_count, pfe->cache_total_size / (1024.0 * 1024.0));
          shutdown(pfe->fd, SHUT_RDWR);
          return -1;
        }
      }

      // kTLS-specific: EIO can occur in several scenarios:
      // 1. TLS session ends normally (client sent FIN)
      // 2. Client closed connection (normal shutdown)
      // 3. Trying to read when no data available (spurious read)
      //
      // IMPORTANT: For request-response protocols, EIO after sending request
      // is often NORMAL - the client waits for response and has no more data to send.
      // We should NOT treat this as fatal if we haven't received backend response yet.
      if (pfe->ktls_enabled && errno == EIO) {
        // Check if we're waiting for backend response
        if (pfe->rfd[0] > 0 && pfe->rcv_off == 0) {
          // We've forwarded request and reset buffer - waiting for backend response
          // EIO here is NORMAL - client has no more data to send
          return 1;  // Return "would block" to prevent connection close
        } else {
          // Actual connection close
          shutdown(pfe->fd, SHUT_RDWR);
          return -1;
        }
      }

      if (errno != EWOULDBLOCK && errno != EAGAIN) {
        if (errno == ECONNRESET) {
          hc_client_reset_seen(pfe);
        }
        log_debug("recv() error on fd=%d: rval=%d, errno=%d (%s)",
                 pfe->fd, rval, errno, strerror(errno));
        shutdown(pfe->fd, SHUT_RDWR);
        return -1;
      }
      log_trace("recv() would block on fd=%d (rval=%d, errno=%d)",
                pfe->fd, rval, errno);
      return 1;
    }
    return 0;
  } else {
    // SSL path (non-kTLS)
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SSL_PATH] fd=%d odir=%d rval=%d | Taking SSL error handling path",
              pfe->fd, pfe->odir, rval);
#endif

    if (rval > 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[SSL_RVAL_POSITIVE] fd=%d odir=%d rval=%d | Returning 0 (success)",
                pfe->fd, pfe->odir, rval);
#endif
      return 0;
    }

    int ssl_error = SSL_get_error(pfe->ssl, rval);
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SSL_GET_ERROR] fd=%d odir=%d rval=%d ssl_error=%d | "
              "SSL_ERROR_NONE=%d SSL_ERROR_ZERO_RETURN=%d SSL_ERROR_WANT_READ=%d SSL_ERROR_WANT_WRITE=%d SSL_ERROR_SYSCALL=%d SSL_ERROR_SSL=%d",
              pfe->fd, pfe->odir, rval, ssl_error,
              SSL_ERROR_NONE, SSL_ERROR_ZERO_RETURN, SSL_ERROR_WANT_READ,
              SSL_ERROR_WANT_WRITE, SSL_ERROR_SYSCALL, SSL_ERROR_SSL);
#endif

    switch (ssl_error) {
      case SSL_ERROR_NONE:
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[SSL_ERROR_NONE] fd=%d odir=%d | No error, returning 0",
                  pfe->fd, pfe->odir);
#endif
        return 0;
      case SSL_ERROR_SSL:
      case SSL_ERROR_SYSCALL:
        /* Before the log below pops the error queue: a FIN without
         * close_notify, or a reset, for the half-close observation. */
        hc_tls_read_failed(pfe, ssl_error, rval, errno);
        (void)proxy_backend_leg_unanswered(pfe, ssl_error, "ssl-read", 0);
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[SSL_ERROR_SYSCALL] fd=%d odir=%d ssl_error=%d | SSL or syscall error, shutting down",
                  pfe->fd, pfe->odir, ssl_error);
#endif
        log_trace("ssl-syscall-failed %s",
          ERR_error_string(ERR_get_error(), NULL));

#ifdef HAVE_HTTP_TRACE
        // Emit REQ_END trace event for SSL errors when rval==0 (EOF) on frontend
        if (rval == 0 && is_tracing_enabled() && pfe->odir == 0 && pfe->root_span_id != 0) {
          uint64_t duration_us = 0;
          if (pfe->req_start_ts > 0) {
            uint64_t now = get_timestamp_ns();
            duration_us = (now - pfe->req_start_ts) / 1000;
          }

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[TRACE_EVENT_REQ_END_SSL_ERROR] fd=%d odir=%d | "
                    "Emitting REQ_END for SSL error (ssl_error=%d) | "
                    "trace_id=%016llx%016llx root_span=%016llx duration=%lluus",
                    pfe->fd, pfe->odir, ssl_error,
                    pfe->trace_id_hi, pfe->trace_id_lo,
                    pfe->root_span_id, duration_us);
#endif

          emit_trace_event(pfe, 2, duration_us);
        }
#endif

        pfe->ssl_err = 1;
        shutdown(pfe->fd, SHUT_RDWR);
        return -1;
      case SSL_ERROR_WANT_READ:
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[SSL_ERROR_WANT_READ] fd=%d odir=%d | SSL wants more data, returning 1",
                  pfe->fd, pfe->odir);
#endif
        log_trace("ssl-want-rd %s",
          ERR_error_string(ERR_get_error(), NULL));
        return 1;
      case SSL_ERROR_WANT_WRITE:
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[SSL_ERROR_WANT_WRITE] fd=%d odir=%d | SSL wants to write, returning 1",
                  pfe->fd, pfe->odir);
#endif
        log_trace("ssl-want-wr %s",
          ERR_error_string(ERR_get_error(), NULL));
        sp_notify_arm(proxy_struct->ns, pfe->fd,
              NOTI_TYPE_IN|NOTI_TYPE_HUP|NOTI_TYPE_OUT, pfe, pfe->gen);
        return 1;
      case SSL_ERROR_ZERO_RETURN:
      default:
        if (ssl_error == SSL_ERROR_ZERO_RETURN) {
          hc_tls_fin_seen(pfe, HC_TLS_CLOSE_NOTIFY);
        }
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[SSL_ERROR_ZERO_RETURN_OR_DEFAULT] fd=%d odir=%d ssl_error=%d | "
                  "SSL connection closed or unknown error, should emit trace events",
                  pfe->fd, pfe->odir, ssl_error);
#endif
        // SSL connection closed gracefully (ZERO_RETURN) or error
        log_trace("ssl-err %s",
          ERR_error_string(ERR_get_error(), NULL));

#ifdef HAVE_HTTP_TRACE
        // Emit trace events for SSL connections
        if (is_tracing_enabled()) {
          uint64_t duration_us = 0;
          if (pfe->req_start_ts > 0) {
            uint64_t now = get_timestamp_ns();
            duration_us = (now - pfe->req_start_ts) / 1000;
          }

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[TRACE_SSL_EOF_CHECK] fd=%d odir=%d root_span=%016lx | "
                    "SSL connection closed, checking trace emission",
                    pfe->fd, pfe->odir, pfe->root_span_id);
#endif

          if (pfe->odir == 1) {
            // Backend connection (odir=1) - emit UP_END
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[TRACE_EVENT_UP_END_SSL] fd=%d odir=%d | "
                      "trace_id=%016lx%016lx root_span=%016lx | "
                      "timestamp=%lu duration_us=%lu",
                      pfe->fd, pfe->odir,
                      pfe->trace_id_hi, pfe->trace_id_lo, pfe->root_span_id,
                      get_timestamp_ns(), duration_us);
#endif
            emit_trace_event(pfe, LXB_EVENT_UP_END, duration_us);
          } else if (pfe->odir == 0 && pfe->root_span_id != 0) {
            // Frontend connection (odir=0) - emit REQ_END
            // Only emit once by checking and clearing root_span_id
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[TRACE_EVENT_REQ_END_SSL] fd=%d odir=%d | "
                      "trace_id=%016lx%016lx root_span=%016lx | "
                      "timestamp=%lu duration_us=%lu",
                      pfe->fd, pfe->odir,
                      pfe->trace_id_hi, pfe->trace_id_lo, pfe->root_span_id,
                      get_timestamp_ns(), duration_us);
#endif
            emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);
            // Clear root_span_id to prevent duplicate emission
            pfe->root_span_id = 0;
          }
        }
#endif

        /* As on the plaintext path: a kept start of a response head first. */
        proxy_resp_head_backend_end(pfe);

        // CRITICAL FIX: Implement graceful shutdown for SSL path too
        if (pfe->n_rfd > 0 && pfe->rfd_ent[0]) {
          proxy_fd_ent_t *peer_pfe = pfe->rfd_ent[0];

          // Check if peer has pending cached data
          if (peer_pfe->cache_count > 0) {
            // DEFER CLOSE: Peer still has data to send
            peer_pfe->peer_eof = 1;
            peer_pfe->eof_timestamp = time(NULL);

            // METRICS: Track graceful close with cache drain (TIER 3, Metric #12)
            atomic_fetch_add(&global_stats.peer_eof_graceful, 1);

            log_debug("[SSL_EOF_DEFERRED] fd=%d SSL closed, but peer fd=%d has cache_count=%u (%.2f MB) - "
                     "Deferring shutdown until peer cache drains",
                     pfe->fd, peer_pfe->fd,
                     peer_pfe->cache_count, peer_pfe->cache_total_size / (1024.0 * 1024.0));

            // Shutdown SSL and READ side only
            SSL_shutdown(pfe->ssl);
            shutdown(pfe->fd, SHUT_RD);

            /* Same as the plaintext deferral: disarm the level-triggered
             * RDHUP so the worker doesn't spin; the fd stays registered and
             * the peer's teardown finishes the cleanup. */
            notify_disarm_ent(proxy_struct->ns, pfe->fd);

            // Return 1 to keep connection tracked
            return 1;
          }
        }

        // No peer or peer cache empty, close immediately
        SSL_shutdown(pfe->ssl);
        shutdown(pfe->fd, SHUT_RDWR);
        return -1;
    }
  }

  /* Not reached */
  return -1;
}

/* HTTP/HTTPS Tracing catalog + emit functions moved to sockproxy_trace.c */


/*
 * proxy_ssl_accept - run one frontend TLS handshake on the listener shard
 *
 * The handshake runs to completion or to the end of its budget,
 * SP_TLS_HS_SYNC_BUDGET_MS of wall-clock time counted from the accept
 * (start_ms, proxy_mono_ms()). The budget is time, not a number of
 * SSL_accept calls: a client that sends its flights in many segments, or
 * that has the server ask again for its key share, gets the same time as
 * one that sends each flight whole. The listener shard does nothing else
 * while this waits, so the budget is also the longest one handshake holds
 * up the accepts of every listener.
 *
 * The thread's OpenSSL error queue is cleared before each SSL_accept and
 * left empty on every return, so SSL_get_error() reads this call's outcome
 * and the next connection handled on this thread reads its own. Nothing is
 * shut down on a handshake that failed: a close_notify there helps nobody
 * and would queue another error.
 *
 * Returns 0 when the handshake completed. Otherwise -1, with *end set to
 * why (enum sp_tls_hs_end) and, for SP_TLS_HS_END_ERROR, the first queued
 * OpenSSL error in errbuf ("" when there was none).
 */
static int
proxy_ssl_accept(void *ssl, int fd, uint64_t start_ms, int *end,
                 char *errbuf, size_t errlen)
{
  struct pollfd pfds = { .fd = fd };

  errbuf[0] = '\0';
  for (;;) {
    int ssl_rc, ssl_err, sys_errno, left, prc;
    unsigned long queued;

    ERR_clear_error();
    errno = 0;
    ssl_rc = SSL_accept(ssl);
    if (ssl_rc > 0) {
      /* kTLS offload for TLS 1.2; TLS 1.3 stays in user space. */
      if (SSL_version(ssl) == TLS1_2_VERSION) {
        int ktls_ret __attribute__((unused)) = ktls_try_offload(ssl, fd, 0 /* server side */);
      }
      ERR_clear_error();
      return 0;
    }
    sys_errno = errno;
    ssl_err = SSL_get_error(ssl, ssl_rc);
    queued = ERR_peek_error();

    if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE) {
      *end = sp_tls_hs_classify(ssl_err, sys_errno, queued);
      if (*end == SP_TLS_HS_END_ERROR && queued) {
        ERR_error_string_n(queued, errbuf, errlen);
      }
      ERR_clear_error();
      return -1;
    }

    left = sp_tls_hs_remaining_ms(start_ms, proxy_mono_ms(), SP_TLS_HS_SYNC_BUDGET_MS);
    if (left <= 0) {
      *end = SP_TLS_HS_END_DEADLINE;
      ERR_clear_error();
      return -1;
    }
    log_trace("ssl-accept fd=%d want-%s, %d ms left", fd,
              ssl_err == SSL_ERROR_WANT_READ ? "read" : "write", left);
    pfds.events = ssl_err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
    pfds.revents = 0;
    prc = poll(&pfds, 1, left);
    if (prc == 0) {
      *end = SP_TLS_HS_END_DEADLINE;
      ERR_clear_error();
      return -1;
    }
    if (prc < 0 && errno != EINTR) {
      snprintf(errbuf, errlen, "poll: %s", strerror(errno));
      *end = SP_TLS_HS_END_ERROR;
      ERR_clear_error();
      return -1;
    }
    /* Readable, writable, a hangup SSL_accept will report, or a signal: one
     * more SSL_accept, even when the budget ran out while poll waited, so
     * the bytes that woke it are never left unread. */
  }
}

/* One log line per second for each way a handshake ends, carrying how many
 * more ended that way since the previous line. */
static sp_tls_hs_logrl_t tls_hs_log_rl[SP_TLS_HS_END_N];

/* "ip:port" of a peer, for the handshake log; "?:0" when it is not known. */
static void
proxy_tls_hs_peer_text(const struct sockaddr_storage *ss, char *buf, size_t len)
{
  char ip[INET6_ADDRSTRLEN] = "?";
  unsigned port = 0;

  if (ss && ss->ss_family == AF_INET) {
    const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
    inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
    port = ntohs(a->sin_port);
  } else if (ss && ss->ss_family == AF_INET6) {
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
    inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
    port = ntohs(a->sin6_port);
  }
  snprintf(buf, len, "%s:%u", ip, port);
}

/*
 * proxy_tls_hs_note - account a frontend handshake that did not complete
 *
 * Counted in global_stats.tls_hs_drops[end], or tls_hs_evicted for one cut to
 * make room at the pending bound (exported as
 * loxilb_proxy_tls_handshake_drops_total{reason}). A deadline, an error or an
 * eviction is logged at warn with the client address, the listener and the
 * time since the accept, which is what an operator needs to tell a slow client
 * from a scanner without a packet capture. A peer that closed is logged at
 * debug only: TCP and TLS-hello probes end that way all day. Everything is
 * passed by value, so a caller can let go of the connection first.
 */
static void
proxy_tls_hs_note(const char *peer, uint32_t lip, uint16_t lport, int end,
                  uint64_t elapsed_ms, const char *err)
{
  char lis[INET_ADDRSTRLEN] = "?";
  uint64_t skipped = 0;

  if (end < 0 || end >= SP_TLS_HS_END_N) {
    end = SP_TLS_HS_END_ERROR;
  }
  if (end == SP_TLS_HS_END_EVICTED) {
    atomic_fetch_add_explicit(&global_stats.tls_hs_evicted, 1, memory_order_relaxed);
  } else {
    atomic_fetch_add_explicit(&global_stats.tls_hs_drops[end], 1, memory_order_relaxed);
  }
  if (!sp_tls_hs_log_due(&tls_hs_log_rl[end], (int64_t)time(NULL), &skipped)) {
    return;
  }
  inet_ntop(AF_INET, &lip, lis, sizeof(lis));

  if (end == SP_TLS_HS_END_PEER_CLOSED) {
    log_debug("[TLS_HS] peer=%s listener=%s:%u dropped after %llu ms (%s), %llu more since the last line",
              peer, lis, ntohs(lport), (unsigned long long)elapsed_ms,
              sp_tls_hs_end_name(end), (unsigned long long)skipped);
    return;
  }
  log_warn("[TLS_HS] peer=%s listener=%s:%u dropped after %llu ms (%s%s%s), %llu more since the last line",
           peer, lis, ntohs(lport), (unsigned long long)elapsed_ms,
           sp_tls_hs_end_name(end), err && err[0] ? ": " : "", err ? err : "",
           (unsigned long long)skipped);
}

/* The same for a client leg whose handshake was running on its own. */
static void
proxy_tls_hs_note_pfe(const proxy_fd_ent_t *pfe, int end, const char *err)
{
  const proxy_map_ent_t *ent = pfe->head;

  proxy_tls_hs_note(pfe->tls_hs_peer[0] ? pfe->tls_hs_peer : "?:0",
                    ent ? ent->key.xip : 0, ent ? ent->key.xport : 0, end,
                    proxy_mono_ms() - pfe->tls_hs_accept_ms, err);
}

/*
 * Frontend TLS handshakes run off the listener shard.
 *
 * The listener shard accepts a client of a TLS listener and publishes it at
 * once, its handshake not started (proxy_tls_hs_begin). The worker that owns
 * the leg then drives SSL_accept one step per event of the leg
 * (proxy_tls_hs_event), never waiting, and completes the leg when the
 * handshake is done. So the listener shard accepts every listener's clients
 * at the pace of accept(), and a handshake holds no thread while it waits for
 * its client. The leg has no receive buffer until then.
 *
 * Each such handshake is bounded twice. In time: by its listener's
 * header-completion deadline (timeoutTcpInspect), counted from the accept and
 * enforced by the health pass (proxy_tls_hs_deadline_pass). In number: the
 * waiting ones sit on one FIFO, tls_hs_q, and a new one past
 * LLB_TLS_HS_MAX_PENDING evicts the one that has waited longest, so new
 * clients keep being taken.
 *
 * Its end is decided once. tls_hs_tok holds the leg's generation + 1, and the
 * one that takes it -- the worker completing the handshake or seeing the
 * client go, the health pass at the deadline, the listener shard evicting --
 * is the only one that counts the end; a taker presents the generation it
 * dispatched or read, so a shell that has moved on to its next connection is
 * never taken by mistake. One that loses only stops watching the leg's reads:
 * the winner's shutdown brings the hangup that tears it down.
 *
 * tls_hs_q.lock is a leaf: nothing else is taken under it, nothing is logged
 * under it. It nests inside PROXY_LOCK (the release) and is taken alone
 * elsewhere. A leg leaves the queue before its socket is closed (the release
 * dequeues first), so an fd the evictor shuts under the lock is still the
 * leg's.
 *
 * LLB_TLS_HS_SYNC=1 runs every handshake on the listener shard instead, to
 * its end or for SP_TLS_HS_SYNC_BUDGET_MS (proxy_ssl_accept), as before this
 * change; so does a listener that is not TCP or that uses N2 selection.
 */
#define SP_HDR_STREAM_TLS_HS (-2)   /* the header clock armed for a handshake */

static sp_tls_hs_q_t tls_hs_q = SP_TLS_HS_Q_INIT(tls_hs_q);

static inline proxy_fd_ent_t *
tls_hs_pfe_of(sp_tls_hs_link_t *l)
{
  return (proxy_fd_ent_t *)((char *)l - offsetof(proxy_fd_ent_t, tls_hs_link));
}

static int
proxy_tls_hs_sync_mode(void)
{
  static _Atomic int mode = -1;
  int m = atomic_load_explicit(&mode, memory_order_relaxed);

  if (m < 0) {
    m = sp_tls_hs_resolve_sync(getenv("LLB_TLS_HS_SYNC"));
    atomic_store_explicit(&mode, m, memory_order_relaxed);
    if (m) {
      log_info("[TLS_HS] LLB_TLS_HS_SYNC=1: TLS handshakes run on the listener shard (%d ms each at most)",
               SP_TLS_HS_SYNC_BUDGET_MS);
    }
  }
  return m;
}

static uint32_t
proxy_tls_hs_max_pending(void)
{
  static _Atomic uint32_t cap;
  uint32_t c = atomic_load_explicit(&cap, memory_order_relaxed);

  if (!c) {
    c = sp_tls_hs_resolve_max(getenv("LLB_TLS_HS_MAX_PENDING"));
    atomic_store_explicit(&cap, c, memory_order_relaxed);
  }
  return c;
}

uint64_t
proxy_tls_hs_pending(void)
{
  uint64_t n;

  pthread_mutex_lock(&tls_hs_q.lock);
  n = tls_hs_q.n;
  pthread_mutex_unlock(&tls_hs_q.lock);
  return n;
}

/* The eviction's take: the oldest leg's token, with its current generation
 * (a leg on the queue has not been released, so it is still that
 * connection's). */
static int
tls_hs_evict_take(sp_tls_hs_link_t *l, void *ctx)
{
  proxy_fd_ent_t *v = tls_hs_pfe_of(l);

  (void)ctx;
  return sp_tls_hs_tok_take(&v->tls_hs_tok,
                            atomic_load_explicit(&v->gen, memory_order_acquire));
}

/* Publish a just-accepted client leg as a handshake in progress. Runs on the
 * listener shard before the leg is registered with the notifier: from the
 * registration on, its worker may drive the handshake. */
static void
proxy_tls_hs_begin(proxy_fd_ent_t *pfe, uint64_t accept_ms,
                   const struct sockaddr_storage *peer)
{
  uint64_t gen = atomic_load_explicit(&pfe->gen, memory_order_relaxed);
  sp_tls_hs_link_t *victim;
  char v_peer[sizeof(pfe->tls_hs_peer)];
  uint32_t v_lip = 0;
  uint16_t v_lport = 0;
  uint64_t v_ms = 0;

  pfe->tls_hs_accept_ms = accept_ms;
  proxy_tls_hs_peer_text(peer, pfe->tls_hs_peer, sizeof(pfe->tls_hs_peer));
  sp_tls_hs_tok_set(&pfe->tls_hs_tok, gen);
  proxy_hdr_arm(pfe, time(NULL), SP_HDR_STREAM_TLS_HS);
  atomic_store_explicit(&pfe->tls_hs, 1, memory_order_release);

  pthread_mutex_lock(&tls_hs_q.lock);
  victim = sp_tls_hs_q_evict_locked(&tls_hs_q, proxy_tls_hs_max_pending(),
                                    tls_hs_evict_take, NULL);
  if (victim) {
    proxy_fd_ent_t *v = tls_hs_pfe_of(victim);
    const proxy_map_ent_t *vent = v->head;

    sp_hdr_disarm(&v->l7_hdr);
    memcpy(v_peer, v->tls_hs_peer, sizeof(v_peer));
    v_peer[sizeof(v_peer) - 1] = '\0';
    v_lip = vent ? vent->key.xip : 0;
    v_lport = vent ? vent->key.xport : 0;
    v_ms = proxy_mono_ms() - v->tls_hs_accept_ms;
    if (v->fd > 0) {
      shutdown(v->fd, SHUT_RDWR);   /* its worker sees the hangup and tears it down */
    }
  }
  sp_tls_hs_q_push_locked(&tls_hs_q, &pfe->tls_hs_link);
  pthread_mutex_unlock(&tls_hs_q.lock);

  if (victim) {
    proxy_tls_hs_note(v_peer[0] ? v_peer : "?:0", v_lip, v_lport,
                      SP_TLS_HS_END_EVICTED, v_ms, NULL);
  }
}

static void
proxy_tls_hs_dequeue(proxy_fd_ent_t *pfe)
{
  pthread_mutex_lock(&tls_hs_q.lock);
  sp_tls_hs_q_del_locked(&tls_hs_q, &pfe->tls_hs_link);
  pthread_mutex_unlock(&tls_hs_q.lock);
}

/* The release of a client leg (proxy_release_fd_ctx): off the queue, and its
 * token dropped, as nothing is left to count. tls_hs stays set until the
 * shell is reused, so an event still dispatched to the leg keeps away from
 * the relay path, which expects a completed session and a receive buffer. */
void
proxy_tls_hs_abandon(proxy_fd_ent_t *pfe)
{
  proxy_tls_hs_dequeue(pfe);
  atomic_store_explicit(&pfe->tls_hs_tok, 0, memory_order_release);
  sp_hdr_disarm(&pfe->l7_hdr);
}

/*
 * proxy_tls_hs_established - what a client leg needs from a completed handshake
 *
 * Whether kTLS took the socket, the TLS_HS trace event, and the protocol ALPN
 * chose: an HTTP/2 session for "h2", HTTP/1.1 otherwise (and for plaintext).
 * Runs where the handshake completed: on the listener shard for a handshake
 * run there, on the leg's worker otherwise.
 */
static void
proxy_tls_hs_established(proxy_fd_ent_t *pfe)
{
  SSL *ssl = pfe->ssl;

  pfe->ktls_enabled = (ssl && ktls_is_active(pfe->fd)) ? 1 : 0;

#ifdef HAVE_HTTP_TRACE
  // Emit frontend TLS handshake event (for HTTPS→* proxy modes)
  if (ssl && is_tracing_enabled()) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[TRACE_EVENT_TLS_HS_FRONTEND] fd=%d odir=%d | "
              "trace_id=%016lx%016lx parent_span=%016lx root_span=%016lx | "
              "timestamp=%lu flags=0x%02x (TLS_FRONTEND will be set) | "
              "client_ssl=YES ktls=%d proxy_mode=HTTPS→*",
              pfe->fd, pfe->odir,
              pfe->trace_id_hi, pfe->trace_id_lo, pfe->parent_span_id, pfe->root_span_id,
              get_timestamp_ns(), pfe->trace_flags,
              pfe->ktls_enabled);
#endif
    emit_trace_event(pfe, LXB_EVENT_TLS_HS, 0);
  }
#endif

  pfe->protocol_version = 1;
  if (ssl) {
    const unsigned char *alpn_proto = NULL;
    unsigned int alpn_len = 0;

    SSL_get0_alpn_selected(ssl, &alpn_proto, &alpn_len);
    if (alpn_proto && alpn_len == 2 && memcmp(alpn_proto, "h2", 2) == 0) {
      if (proxy_check_and_setup_h2(pfe) != 0) {
        pfe->protocol_version = 1;
      }
    }
  }
}

/* The handshake of a leg completed on its worker, which took the token. */
static void
proxy_tls_hs_complete(int fd, proxy_fd_ent_t *pfe, uint64_t gen)
{
  proxy_tls_hs_dequeue(pfe);
  sp_hdr_disarm(&pfe->l7_hdr);   /* before an HTTP/2 session arms it again */
  if (pfe_rcvbuf_alloc(pfe)) {
    log_error("[TLS_HS] fd=%d: no receive buffer for the completed connection", fd);
    notify_disarm_ent(proxy_struct->ns, fd);
    shutdown(fd, SHUT_RDWR);
    return;
  }
  if (SSL_version(pfe->ssl) == TLS1_2_VERSION) {
    int ktls_ret __attribute__((unused)) = ktls_try_offload(pfe->ssl, fd, 0 /* server side */);
  }
  ERR_clear_error();
  atomic_store_explicit(&pfe->tls_hs, 0, memory_order_release);
  proxy_tls_hs_established(pfe);
  /* Back to the relay's events. A request sent with the client's Finished is
   * still in the socket (no read-ahead), so the level-triggered read reports
   * it on the next round. */
  sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe, gen);
}

int
proxy_tls_hs_event(int fd, proxy_fd_ent_t *pfe, int type, uint64_t gen)
{
  SSL *ssl = pfe->ssl;
  char errbuf[160] = "";
  unsigned long queued;
  int rc, err, sys_errno, end;

  if (type & (NOTI_TYPE_HUP | NOTI_TYPE_ERROR)) {
    /* The notifier tears the leg down after this callback. */
    if (sp_tls_hs_tok_take(&pfe->tls_hs_tok, gen)) {
      sp_hdr_disarm(&pfe->l7_hdr);
      proxy_tls_hs_note_pfe(pfe, SP_TLS_HS_END_PEER_CLOSED, NULL);
    }
    return 0;
  }
  if (!ssl || !sp_tls_hs_tok_held(&pfe->tls_hs_tok, gen)) {
    /* Ended elsewhere (deadline, eviction, release): the hangup is coming. */
    notify_disarm_ent(proxy_struct->ns, fd);
    return 0;
  }

  ERR_clear_error();
  errno = 0;
  rc = SSL_accept(ssl);
  if (rc > 0) {
    ERR_clear_error();
    if (!sp_tls_hs_tok_take(&pfe->tls_hs_tok, gen)) {
      notify_disarm_ent(proxy_struct->ns, fd);
      return 0;
    }
    proxy_tls_hs_complete(fd, pfe, gen);
    return 0;
  }
  sys_errno = errno;
  err = SSL_get_error(ssl, rc);
  queued = ERR_peek_error();
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    sp_notify_arm(proxy_struct->ns, fd,
                  err == SSL_ERROR_WANT_WRITE ? NOTI_TYPE_IN | NOTI_TYPE_OUT | NOTI_TYPE_HUP
                                              : NOTI_TYPE_IN | NOTI_TYPE_HUP,
                  pfe, gen);
    return 0;
  }

  end = sp_tls_hs_classify(err, sys_errno, queued);
  if (end == SP_TLS_HS_END_ERROR && queued) {
    ERR_error_string_n(queued, errbuf, sizeof(errbuf));
  }
  ERR_clear_error();
  if (sp_tls_hs_tok_take(&pfe->tls_hs_tok, gen)) {
    sp_hdr_disarm(&pfe->l7_hdr);
    proxy_tls_hs_note_pfe(pfe, end, errbuf);
  }
  notify_disarm_ent(proxy_struct->ns, fd);
  shutdown(fd, SHUT_RDWR);   /* the hangup tears the leg down */
  return 0;
}

int
proxy_tls_hs_deadline_pass(const proxy_map_ent_t *listener, proxy_fd_ent_t *pfe, time_t now)
{
  int64_t age;

  if (!proxy_hdr_deadline_expired(listener, pfe, now, &age)) {
    return 0;
  }
  if (!sp_tls_hs_tok_take(&pfe->tls_hs_tok,
                          atomic_load_explicit(&pfe->gen, memory_order_acquire))) {
    return 0;
  }
  sp_hdr_disarm(&pfe->l7_hdr);
  proxy_tls_hs_note_pfe(pfe, SP_TLS_HS_END_DEADLINE, NULL);
  if (pfe->fd > 0) {
    shutdown(pfe->fd, SHUT_RDWR);   /* its worker sees the hangup */
  }
  return 1;
}

#ifdef HAVE_MTLS
/**
 * mtls_validate_client_cn - Validate client certificate CN against configured pattern
 * @ssl: SSL connection object
 * @pfe: Proxy FD entry with service configuration
 * @tepval: Service endpoint configuration (unused - kept for API compatibility)
 *
 * Validates that the client certificate CN matches the configured pattern.
 * Called after proxy path is set up and we know which service this connection is for.
 * Returns 0 on success (CN valid), -1 on validation failure.
 *
 * Implementation: Uses mtls_match_cn_pattern() from sockproxy_mtls.c which provides
 * fnmatch-based wildcard support (*.example.com). The pattern is the one the
 * connection's SSL_CTX owns (mtls_fe_policy_t), stored by mtls_configure_frontend().
 */
static int
mtls_validate_client_cn(SSL *ssl, proxy_fd_ent_t *pfe, proxy_epval_t *tepval)
{
  X509 *peer_cert = NULL;
  SSL_CTX *ssl_ctx = NULL;
  const mtls_fe_policy_t *policy = NULL;

  (void)tepval;  // Unused parameter - kept for API compatibility

  if (!ssl || !pfe) {
    return 0;  // No validation needed
  }

  // Get peer certificate
  peer_cert = SSL_get_peer_certificate(ssl);
  if (!peer_cert) {
    // No certificate - mode enforcement already happened in SSL_accept via mtls_configure_frontend
    log_debug("[mTLS] No client certificate presented for fd=%d", pfe->fd);
    return 0;
  }

  // Get SSL_CTX to retrieve mTLS configuration
  ssl_ctx = SSL_get_SSL_CTX(ssl);
  if (!ssl_ctx) {
    log_error("[mTLS] REJECT fd=%d: Cannot get SSL_CTX", pfe->fd);
    X509_free(peer_cert);
    return -1;
  }

  // The policy the context owns (g_ssl_ctx_fe_policy_index, sockproxy_mtls.c)
  log_debug("[mTLS] Retrieving config for fd=%d: ssl=%p ctx=%p index=%d",
            pfe->fd, (void*)ssl, (void*)ssl_ctx, g_ssl_ctx_fe_policy_index);

  policy = SSL_CTX_get_ex_data(ssl_ctx, g_ssl_ctx_fe_policy_index);

  if (!policy) {
    // No mTLS config stored - accept connection
    log_debug("[mTLS] No mTLS config in SSL_CTX for fd=%d, accepting", pfe->fd);
    X509_free(peer_cert);
    return 0;
  }

  log_debug("[mTLS] Retrieved config for fd=%d: require_client_cn=%d pattern='%s'",
            pfe->fd, policy->require_client_cn, policy->client_cn_pattern);

  // Check if CN pattern matching is required
  if (!policy->require_client_cn || policy->client_cn_pattern[0] == '\0') {
    // CN pattern matching not required
    log_debug("[mTLS] CN pattern matching not required for fd=%d", pfe->fd);
    X509_free(peer_cert);
    return 0;
  }

  // Validate CN against pattern using sockproxy_mtls.c function
  if (!mtls_match_cn_pattern(peer_cert, policy->client_cn_pattern)) {
    char cn_buf[256] = {0};
    X509_NAME *subject = X509_get_subject_name(peer_cert);
    if (subject) {
      X509_NAME_get_text_by_NID(subject, NID_commonName, cn_buf, sizeof(cn_buf));
    }
    log_error("[mTLS] REJECT fd=%d: CN='%s' does not match pattern='%s'",
              pfe->fd, cn_buf, policy->client_cn_pattern);
    X509_free(peer_cert);
    atomic_fetch_add(&global_stats.mtls_frontend_verify_failures, 1);
    return -1;
  }

  // CN matches pattern - accept connection
  log_debug("[mTLS] CN pattern validated successfully for fd=%d", pfe->fd);
  X509_free(peer_cert);
  atomic_fetch_add(&global_stats.mtls_frontend_verify_success, 1);
  return 0;
}
#endif /* HAVE_MTLS */

/* The per-connection acceleration decisions once BOTH legs are connected:
 * kTLS offload on either side, then the sockmap or peer_map pairing of the
 * pair. Split out of setup_proxy_path because a leg whose connect was left
 * in flight runs this from its writable event instead: the kernel refuses a
 * socket that is not yet established for sockmap, and the backend's tuple is
 * not known before the handshake completes. */
static void
setup_proxy_leg_accel(smap_key_t *key, smap_key_t *rkey, proxy_fd_ent_t *pfe,
                      proxy_fd_ent_t *npfe2, proxy_map_ent_t *ent,
                      proxy_epval_t *tepval, int protocol, int epprotocol, int taken)
{
  int ep_cfd = npfe2->fd;
  void *ssl = npfe2->ssl;

  // Sockmap offload configuration:
  // - HTTP→HTTP (plaintext): Sockmap enabled (zero-copy kernel forwarding)
  // - HTTPS→HTTP (TLS termination): Sockmap disabled (kTLS only)
  // - HTTPS→HTTPS (TLS transit): Sockmap disabled (kTLS only)
  // - HTTP→HTTPS (TLS origination): Sockmap disabled
  //
  // Rationale: Only HTTP→HTTP is supported for simplicity and reliability.
  // kTLS provides sufficient performance for HTTPS scenarios without sockmap complexity.

  int sockmap_eligible = 0;
  int ktls_client_enabled __attribute__((unused)) = 0;
  int ktls_backend_enabled __attribute__((unused)) = 0;

  if (protocol == IPPROTO_TCP && epprotocol == IPPROTO_TCP) {
    // Case 1: HTTP→HTTP (plaintext only) - SOCKMAP ENABLED
    if (!pfe->ssl && !ssl) {
#if defined(HAVE_SOCKOPS)
      uint8_t accel_mode = tepval ? tepval->sockmap_en : ent->val.sockmap_en;
#else
      uint8_t accel_mode = ent->val.sockmap_en;
#endif
      /* Under a hold-mode rule, a client that has already sent its FIN is not
       * paired (sp_hold_pairing_allowed). Asked only where a pair could be
       * installed, so other rules pay nothing for it. The rule's mode is read
       * from tepval, not pfe->epv: on a connection's first leg the client's
       * epv is set only after this runs. */
      sockmap_eligible = !accel_mode ||
                         sp_hold_pairing_allowed(pfe, tepval ? tepval :
                                                      (proxy_epval_t *)pfe->epv);
    }
    // Case 2: HTTPS→HTTP (TLS termination) - SOCKMAP DISABLED, kTLS ONLY
    else if (pfe->ssl && !ssl && g_ktls_cfg.enabled) {
      // Try to enable kTLS on client side for hardware-accelerated decryption
      if (ktls_try_offload(pfe->ssl, pfe->fd, 0 /* server side */) == 0) {
        ktls_client_enabled = 1;
        pfe->ktls_enabled = 1;
      } else if (ktls_is_active(pfe->fd)) {
        ktls_client_enabled = 1;
        pfe->ktls_enabled = 1;
      }
    }
    // Case 3: HTTPS→HTTPS (TLS transit) - SOCKMAP DISABLED, kTLS ONLY
    else if (pfe->ssl && ssl && g_ktls_cfg.enabled) {
      // Try to enable kTLS on client side
      if (ktls_try_offload(pfe->ssl, pfe->fd, 0 /* server side */) == 0) {
        ktls_client_enabled = 1;
        pfe->ktls_enabled = 1;
      } else if (ktls_is_active(pfe->fd)) {
        ktls_client_enabled = 1;
        pfe->ktls_enabled = 1;
      }

      // Try to enable kTLS on backend side
      /* a leg from the pool was offered at its dial: only its state is read */
      if (!taken && ktls_try_offload(ssl, ep_cfd, 1 /* client side */) == 0) {
        ktls_backend_enabled = 1;
      } else if (ktls_is_active(ep_cfd)) {
        ktls_backend_enabled = 1;
      }
    }

    // Register to sockmap ONLY for HTTP→HTTP plaintext.
    // HAVE_SOCKOPS builds populate the sockhash from the kernel sockops
    // callbacks; userspace must not re-register the same sockets into the
    // shared map (BPF_NOEXIST collisions). Pairing is expressed via peer_map
    // below instead.
#if !defined(HAVE_SOCKOPS)
    if (sockmap_eligible && proxy_struct->sockmap_cb && ent->val.sockmap_en &&
        !proxy_sockmap_l7_rewrites_requests(ent, tepval)) {
      int ret1 = proxy_struct->sockmap_cb(rkey, pfe->fd, 1);
      int ret2 = proxy_struct->sockmap_cb(key, ep_cfd, 1);
      if (ret1 != 0 || ret2 != 0) {
        if (ret1 == 0) {
          proxy_struct->sockmap_cb(rkey, pfe->fd, 0);
        }
        if (ret2 == 0) {
          proxy_struct->sockmap_cb(key, ep_cfd, 0);
        }
        log_error("Sockmap: Registration failed! client_ret=%d, backend_ret=%d", ret1, ret2);
      } else {
        hc_note_accel(pfe, HC_ACCEL_REQ | HC_ACCEL_RESP);
      }
    }
#endif
  }


  // Check if kTLS was enabled on backend connection
  if (ssl && ktls_is_active(ep_cfd)) {
    npfe2->ktls_enabled = 1;
  } else {
    npfe2->ktls_enabled = 0;
  }

#if defined(HAVE_SOCKOPS)
  uint8_t sockmap_mode = tepval ? tepval->sockmap_en : ent->val.sockmap_en;

  /* Second gate on the pairing, per connection and per direction. The control
   * plane accepts or refuses a sockMapMode by the same split when the rule is
   * written, but an L7 policy can be attached while connections are already
   * live, and a direction paired past its declaration would skip
   * l7_inject_req_headers_h1 and ai_strip_upstream_api_key from the second
   * keep-alive request on, carrying the tenant's key upstream and leaving a
   * client-supplied X-Forwarded-For unrewritten. Taking an owned direction
   * away costs nothing the rule was entitled to: that direction stays on the
   * userspace relay, which is exactly the byte path it needs. The other
   * direction is kept, so a service that declares api_key_auth and nothing
   * else pairs its responses while every request still reaches the admission
   * gate. */
  if (sockmap_mode) {
    int own_req, own_resp;
    uint8_t asked = sockmap_mode;

    proxy_sockmap_owned_dirs(ent, tepval, &own_req, &own_resp);
    sockmap_mode = sockmap_gate_reduce(asked, own_req, own_resp);
    if (sockmap_mode != asked) {
      log_debug("Sockmap: pairing fd=%d/%d with mode %u instead of %u, the rule owns "
                "the %s direction (l7_policy=%u); it stays on the userspace relay",
                pfe->fd, ep_cfd, sockmap_mode, asked,
                own_req && own_resp ? "request and response" : own_req ? "request" : "response",
                l7_policy_on(ent));
    }
  }

  if (sockmap_eligible && proxy_struct->peer_map_cb && proxy_struct->verdict_map_cb &&
      sockmap_mode) {
    /* sockmap_en is a directional mode:
     *   1 = both, 2 = request-only, 3 = response-only.
     * The request direction ([client]=backend) lets the sk_skb verdict
     * redirect client ingress straight to the backend; the response
     * direction ([backend]=client) redirects backend ingress to the client.
     * Install only the entries that the mode asks for; the other direction
     * stays on the userspace proxy path.
     * key  = backend socket tuple as seen from the client side (self=client)
     * rkey = client socket tuple as seen from the backend side (self=backend)
     *
     * An installed entry does nothing until its socket is also added to
     * sock_verdict_map (sockops no longer adds it; see llb_kern_sockmap.c).
     * The backend socket is added right away: the request has not been sent
     * yet, so no response byte can be in userspace or on the way. The client
     * socket is added by proxy_peer_map_activate_req once userspace has handed
     * the backend every client byte it holds, so later client bytes cannot
     * overtake the request that is still being forwarded. */
    uint8_t dir = sockmap_mode;
    int do_req = (dir == 1 || dir == 2);
    int do_resp = (dir == 1 || dir == 3);
    int ret1 = do_req ? proxy_struct->peer_map_cb(key, rkey, 1, NULL) : 0;
    int ret2 = do_resp ? proxy_struct->peer_map_cb(rkey, key, 1, NULL) : 0;

    if (ret1 != 0 || ret2 != 0) {
      if (do_req && ret1 == 0) {
        proxy_struct->peer_map_cb(key, NULL, 0, NULL);
      }
      if (do_resp && ret2 == 0) {
        proxy_struct->peer_map_cb(rkey, NULL, 0, NULL);
      }
      log_error("Sockmap: peer_map registration failed! mode=%u client_ret=%d, backend_ret=%d",
                dir, ret1, ret2);
    } else {
      if (do_req) {
        proxy_skmap_snapshot_store(&npfe2->peer_map_client_key, key);
        npfe2->peer_map_req_installed = 1;
        npfe2->peer_map_req_pending = 1;
      }
      if (do_resp) {
        proxy_skmap_snapshot_store(&npfe2->peer_map_backend_key, rkey);
        int vret = proxy_struct->verdict_map_cb(rkey, ep_cfd, 1);
        if (vret == 0) {
          npfe2->peer_map_resp_installed = 1;
          npfe2->peer_map_resp_verdict = 1;
          hc_note_accel(pfe, HC_ACCEL_RESP);
          /* The client's answers now go by the kernel: no status reaches
           * userspace, so its teardown cannot tell an answered request from
           * one that ended before any answer. Kept for the connection. */
          pfe->resp_kernel = 1;
        } else {
          proxy_struct->peer_map_cb(rkey, NULL, 0, NULL);
          log_error("Sockmap: sock_verdict_map add failed for backend fd=%d (%d), "
                    "response direction stays on the userspace relay", ep_cfd, vret);
        }
      }
      npfe2->peer_map_pair_installed =
          (npfe2->peer_map_req_installed || npfe2->peer_map_resp_installed) ? 1 : 0;
    }
  }
#endif
}

/* A refusal that ends the client's connection: nothing more is read from
 * this client. The socket's teardown comes with a later event, and a read
 * already queued is handled before it: the latch (the read entry of
 * handle_client_data turns every later read away) and the emptied buffer keep
 * that read from being parsed and relayed. Both belong to the worker that
 * owns the descriptor; a refusal on another thread (the listener's, for a
 * rule whose backend path is set up at accept) leaves them alone. */
static void
sp_client_refused_latch(proxy_fd_ent_t *pfe)
{
  int owner = notify_owner_thr(proxy_struct->ns, pfe->fd);

  if (owner < 0 || owner != notify_worker_id()) {
    log_debug("[REFUSED] fd=%d not latched: owner worker %d, refused on worker %d",
              pfe->fd, owner, notify_worker_id());
    return;
  }
  pfe->rcv_off = 0;
  pfe->parsed_off = 0;
  pfe->ai_gw_denied = 1;
}

static void
sp_client_refused_close(proxy_fd_ent_t *pfe)
{
  sp_client_refused_latch(pfe);
  shutdown(pfe->fd, SHUT_RDWR);
}

static int
setup_proxy_path(smap_key_t *key, smap_key_t *rkey, proxy_fd_ent_t *pfe, const char *flt_url)
{
  proxy_ep_sel_t ep_sel = { 0 };
  // int j, n_eps = 0, seltype = 0;   // TODO: Change Me. Current default select type is 0 (PROXY_SEL_RR)
  int j, n_eps = 0, seltype = PROXY_SEL_STICKY;
  int epprotocol, protocol;
  uint32_t rid = 0;
  proxy_fd_ent_t *npfe1 = pfe;
  proxy_fd_ent_t *npfe2 = NULL;
  proxy_epval_t *tepval = NULL;
  proxy_map_ent_t *ent;
  void *ssl = NULL;
  int retry = 0;
  int connecting_legs = 0;

  ent = pfe->head;
  assert(ent);

  log_debug("[SETUP_PROXY_PATH] fd=%d: Called with prefix_hash=0x%lx, conv_id=%s, seltype=%d",
            pfe->fd, pfe->prefix_key.hash,
            pfe->has_conv_id ? pfe->conversation_id : "(none)",
            pfe->seltype);

  if (proxy_skmap_key_from_fd(pfe->fd, key, &protocol)) {
    log_error("skmap key from fd failed");
    return -1;
  }

  memset(&ep_sel, 0, sizeof(ep_sel));

  // NEW: Pass custom session header value (if extracted).
  // Fallback priority: X-Conversation-Id/custom header → JSON "user" field.
  // This enables per-conversation stickiness for normal (non-P/D) AI GW mode
  // even when the client uses the OpenAI "user" field instead of a header.
  const char *custom_header = NULL;
  if (pfe->has_custom_session_header && pfe->custom_session_header_value[0] != '\0') {
    custom_header = pfe->custom_session_header_value;
  } else if (pfe->has_user_id && pfe->user_id[0] != '\0') {
    /* JSON "user" field: use as session key when no explicit session header */
    custom_header = pfe->user_id;
  }

  log_debug("[NS_SETUP_PATH] fd=%d session_hdr='%s' has_custom=%d custom_val='%s' has_user=%d user='%s'",
           pfe->fd, pfe->session_header_name[0] ? pfe->session_header_name : "(none)",
           pfe->has_custom_session_header,
           pfe->has_custom_session_header ? pfe->custom_session_header_value : "",
           pfe->has_user_id, pfe->has_user_id ? pfe->user_id : "");

  /* PROXY protocol v2 (L7 fullproxy, mandatory when enabled on the rule): build the
   * 28-byte v4 header once from the client socket's addresses. key->dip/dport = the
   * real client (getpeername), key->sip/sport = the VIP the client dialed
   * (getsockname). It is sent as the first bytes of each backend connection by
   * proxy_setup_ep_connect(), before any client payload and before backend TLS.
   * The setting is the rule's, kept on its pool: the header is built here, before
   * the pool is selected, and sent or not by the selected pool's setting (the
   * selection below takes pp2len by value and clears it for a pool without it). */
  uint8_t pp2buf[28];
  int pp2len = 0;
  if (protocol == IPPROTO_TCP) {
    pp2len = proxy_build_ppv2_v4(pp2buf, sizeof(pp2buf),
                                 key->dip, (uint16_t)key->dport,   /* src = client */
                                 key->sip, (uint16_t)key->sport);  /* dst = VIP */
  }

  /* key->sport carries the net-order VIP port in its low 16 bits (low-half
   * convention, see proxy_skmap_key_from_fd); the catalog xport is net-order
   * too (llb_conv_nat2proxy: pent->xport = nat_key->dport), so pass it as-is.
   * NEVER reintroduce `>> 16` here: it yields xport=0 and every fullproxy
   * connection gets an empty response. */
  if (pfe->mcp_retry_pending) seltype = 0;
  int psep_rc = pfe->mcp_retry_pending ?
      proxy_setup_mcp_retry(pfe, &ep_sel, &tepval, &rid,
                            (pp2len ? pp2buf : NULL), pp2len) :
      proxy_setup_ep__(key->sip, (uint16_t)key->sport, (uint8_t)(protocol),
                       flt_url,
                       pfe->http_path_ok ? pfe->request_path : "/",  // P6: Pass request path
                       pfe->has_conv_id ? pfe->conversation_id : NULL,  // P0.3: Pass conversation ID
                       pfe->prefix_key.hash,  // P1.3: Pass prefix hash for CHWBL
                       custom_header,  // NEW: Pass custom session header value
                       &ep_sel, &tepval, &seltype, &rid, proxy_ent_epctx(ent), &ssl, key->dip, pfe,
                       (pp2len ? pp2buf : NULL), pp2len);
  /* A connect left pending sends this copy of the header when it completes:
   * the selected pool decides it, as it did for the connects made above. */
  if (!tepval || !tepval->ppv2) pp2len = 0;
  /* bounded backpressured admission. The request was enqueued onto a
   * per-EP parked FIFO inside proxy_setup_ep__/pd_select_prefill. SUSPEND the client
   * fd (EPOLLIN-pause, HUP-only — the exact form at the backpressure pause site) and
   * hold it open. Do NOT proxy_destroy_eps, do NOT shutdown. The caller translates
   * PD_SETUP_PARKED into "keep fd, do NOT forward to backend, do NOT close". The
   * dequeue+resume (re-arm EPOLLIN + re-drive) is not wired yet. */
  if (psep_rc && pfe->pd_reply.active) {
    proxy_destroy_eps(pfe->fd, &ep_sel);
    return PD_SETUP_KEPT; /* terminal response is still flushing on its owner */
  }
  if (psep_rc == PD_SETUP_PARKED) {
    if (!pfe->read_paused) {
      pfe->read_paused = 1;
      sp_notify_arm(proxy_struct->ns, pfe->fd, NOTI_TYPE_HUP, pfe, pfe->gen);
    }
    pfe->pd_phase = PD_PHASE_PARKED;
    hc_note_park(pfe, HC_ENTRY_SETUP_PARK);
    log_debug("[PD_ADMISSION] fd=%d SUSPENDED (parked ep=%d) — EPOLLIN-paused, held open",
             pfe->fd, pfe->park_ep_idx);
    return PD_SETUP_PARKED;
  }
  /* Refused by the capacity gate with the connection kept: the response
   * is written, the request state reset, nothing to wire. */
  if (psep_rc == PD_SETUP_KEPT) {
    return PD_SETUP_KEPT;
  }
  if (psep_rc) {
    proxy_log_always("no endpoint", key);

#ifdef HAVE_HTTP_TRACE
    // CRITICAL: Emit REQ_END with error status before closing connection
    // This ensures traces show up in Jaeger for backend failure scenarios
    if (pfe->root_span_id != 0 && is_tracing_enabled()) {
      uint64_t duration_us = 0;
      if (pfe->req_start_ts > 0) {
        uint64_t now = get_timestamp_ns();
        duration_us = (now - pfe->req_start_ts) / 1000;
      }

      // Set HTTP 502 Bad Gateway status for backend connection failure
      pfe->http_status_code = 502;

      log_info("[TRACE_ERROR] fd=%d: Emitting REQ_END with status 502 (backend unavailable) duration=%luμs trace=%016lx%016lx",
               pfe->fd, duration_us, pfe->trace_id_hi, pfe->trace_id_lo);

      emit_trace_event(pfe, LXB_EVENT_REQ_END, duration_us);

      // Clear root_span_id to prevent duplicate REQ_END emission during cleanup
      pfe->root_span_id = 0;
    }
#endif

    /* Selection/connect failed. Every rule-matched failure path now emits an
     * HTTP error body first (P/D 429/503, generalized connect-retry 502,
     * all-down 503) and marks lb_err_body_sent — so this counter now ticks
     * ONLY for a genuinely silent raw reset (no-rule paths, or a new failure
     * path that forgot its error body). Nonzero == contract gap. */
    if (!pfe->lb_err_body_sent) {
      atomic_fetch_add(&global_stats.lb_select_failure_shutdown, 1);
    } else if (pfe->ssl) {
      /* The error body is the last thing this connection carries. A TLS
       * client that is not told so reads the close below as a cut-off
       * response, although it has all of it. */
      (void)SSL_shutdown(pfe->ssl);
    }
    pfe->lb_err_body_sent = 0;
    proxy_destroy_eps(pfe->fd, &ep_sel);
    sp_client_refused_close(pfe);
    return -1;
  }

  n_eps = ep_sel.n_eps;

  // Session Learning: If proxy_setup_ep__ marked connection for learning, set up npfe1
  if (ep_sel.n_eps > 0 && ep_sel.ep_cfds[0].needs_learning) {
    npfe1->needs_session_learning = 1;
    strncpy(npfe1->session_header_name, ep_sel.session_header_name,
            sizeof(npfe1->session_header_name) - 1);
    npfe1->session_header_name[sizeof(npfe1->session_header_name) - 1] = '\0';
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SESSION_LEARN_SETUP_CLIENT] Client fd=%d marked for learning '%s'",
              npfe1->fd, npfe1->session_header_name);
#endif
  }

  for (j = 0; j < n_eps; j++) {
    int ep_cfd = ep_sel.ep_cfds[j].ep_cfd;
    int ep_num = ep_sel.ep_cfds[j].ep_num;
    int connecting = ep_sel.ep_cfds[j].connect_pending;
    proxy_fd_ent_t *parked = ep_sel.ep_cfds[j].pooled;   /* taken from the pool: its shell is the leg's */
    if (ep_cfd < 0) {
      assert(0);
    }

    /* A leg still connecting has no peer tuple yet and cannot be paired or
     * offloaded: its writable event does that (proxy_backend_connect_event). */
    if (connecting) {
      epprotocol = IPPROTO_TCP;
      memset(rkey, 0, sizeof(*rkey));
      connecting_legs++;
    } else if (proxy_skmap_key_from_fd(ep_cfd, rkey, &epprotocol)) {
      char lost_ep[INET_ADDRSTRLEN + 16] = "?";

      log_error("skmap key from ep_cfd failed");
      /* The leg was connected, and a TLS leg had finished its handshake, and
       * it has no peer any more: the endpoint reset it before the request
       * could be written. A TLS 1.3 server that refuses the client
       * certificate does that, and this is the earliest of the three places
       * the gateway can learn of it (the write of the request and the read
       * of an answer are the other two). The request has no answer and
       * cannot get one, so the client is told what a failed connect tells
       * it before its connection is closed. Only a client that is owed an
       * answer is given one: a request of its was framed and not answered
       * yet, which a connection that carries no HTTP never has. An HTTP/2
       * client and a request in a prefill/decode phase are answered by
       * their own paths. */
      if (tepval && ep_num >= 0 && ep_num < tepval->n_eps) {
        char lost_ip[INET_ADDRSTRLEN] = "";

        inet_ntop(AF_INET, &tepval->eps[ep_num].xip, lost_ip, sizeof(lost_ip));
        snprintf(lost_ep, sizeof(lost_ep), "%s:%u", lost_ip,
                 ntohs(tepval->eps[ep_num].xport));
      }
      if (ssl) {
        log_error("ssl-setup %s(failed after handshake, before any response): "
                  "connection reset before the request was written", lost_ep);
      } else {
        log_error("setup %s(failed after connect, before any response): "
                  "connection reset before the request was written", lost_ep);
      }
      if (!(pfe->h2_session && pfe->h2_session->h2_enabled) &&
          pfe->pd_phase == PD_PHASE_NONE &&
          atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) >
          atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed) &&
          proxy_send_backend_unreachable(pfe,
              "the backend endpoint closed the connection before it answered") == 0 &&
          pfe->ssl) {
        /* The answer says Connection: close; a TLS client is told the
         * stream ended here. */
        (void)SSL_shutdown(pfe->ssl);
      }
      proxy_destroy_eps(pfe->fd, &ep_sel);
      if (parked) {
        proxy_bepool_end_leg(parked);
      } else if (ssl) {
        SSL_shutdown(ssl);
      }

#ifdef HAVE_DP_GPU_ROUTING
      // CRITICAL FIX: Decrement CHWBL/WRR_HASH load on skmap key extraction failure
      // Connection was established but failed to get socket metadata
      if (tepval && ep_num >= 0) {
        if ((tepval->select == PROXY_SEL_CHWBL || tepval->select == PROXY_SEL_WRR_HASH) && tepval->chwbl_config) {
          chwbl_dec_runtime(tepval, ep_num);
          log_debug("CHWBL/WRR_HASH: Decremented load for EP%d after skmap key extraction failure", ep_num);
        }
      }
#endif /* HAVE_DP_GPU_ROUTING */

      sp_client_refused_close(pfe);
      return -1;
    }

    if (!connecting) {
      proxy_log("connected", rkey);
    }

    /* D2 root fix: pooled pfe shell. A leg still connecting takes it without
     * the receive buffer, which is attached when the handshake completes. */
    npfe2 = parked ? parked : connecting ? pfe_alloc_bare() : pfe_alloc();
    assert(npfe2);
    npfe2->stype = PROXY_SOCK_ACTIVE;
    npfe2->fd = ep_cfd;
    if (g_bepool.on && tepval && ep_num >= 0 && ep_num < tepval->n_eps) {
      /* What the pool's rule asks of a leg when its client lets it go: the
       * address its connect was made to, which a leg from the pool keeps. */
      if (!parked) {
        npfe2->bepool_xip = ep_sel.ep_cfds[j].addr.xip;
        npfe2->bepool_xport = ep_sel.ep_cfds[j].addr.xport;
        npfe2->bepool_proto = ep_sel.ep_cfds[j].addr.protocol;
      }
      npfe2->bepool_base = atomic_load_explicit(&npfe1->cresp_completed, memory_order_relaxed);
      sp_pool_hold(&npfe2->bepool_epv, tepval);
    }
    npfe2->seltype = seltype;
    if (!parked) {
      npfe2->ep_num = -1;  // P1.3: Backend FD should NOT decrement load (only client FD decrements)
      npfe2->pd_decode_ep_idx = -1;
      npfe2->odir = 1;
    }
    npfe2->_id = rid;
    sp_pool_hold(&npfe2->epv, NULL);  // P1.3: Backend FD should NOT have epv reference

#ifdef HAVE_HTTP_TRACE
    // CRITICAL: Copy trace context AND client connection info from frontend to backend
    // This ensures UP_END and backend TLS_HS events have the correct trace_id and client_ip
    npfe2->trace_id_hi = npfe1->trace_id_hi;
    npfe2->trace_id_lo = npfe1->trace_id_lo;
    npfe2->parent_span_id = npfe1->parent_span_id;
    npfe2->root_span_id = npfe1->root_span_id;
    npfe2->trace_flags = npfe1->trace_flags;
    npfe2->has_traceparent = npfe1->has_traceparent;
    npfe2->req_start_ts = npfe1->req_start_ts;
    npfe2->client_ip = npfe1->client_ip;      // Copy original client IP
    npfe2->client_port = npfe1->client_port;  // Copy original client port
#ifdef HAVE_PROXY_EXTRA_DEBUG
    char client_ip_str[INET_ADDRSTRLEN];
    struct in_addr addr = { .s_addr = npfe1->client_ip };
    inet_ntop(AF_INET, &addr, client_ip_str, sizeof(client_ip_str));
    log_debug("[TRACE_CONTEXT_COPY] Backend fd=%d inherited trace_id=%016lx%016lx client=%s:%u from frontend fd=%d",
              npfe2->fd, npfe2->trace_id_hi, npfe2->trace_id_lo, client_ip_str, npfe1->client_port, npfe1->fd);
#endif

    // Emit UP_START event (upstream connection established)
    // NOTE: Must be emitted AFTER trace context is copied so root_span_id is set correctly
    if (is_tracing_enabled()) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[TRACE_EVENT_UP_START] fd=%d odir=%d | "
                "trace_id=%016lx%016lx parent_span=%016lx root_span=%016lx | "
                "timestamp=%lu flags=0x%02x",
                npfe2->fd, npfe2->odir,
                npfe2->trace_id_hi, npfe2->trace_id_lo, npfe2->parent_span_id, npfe2->root_span_id,
                get_timestamp_ns(), npfe2->trace_flags);
#endif
      emit_trace_event(npfe2, LXB_EVENT_UP_START, 0);
    }
#endif

    // Session Learning: Copy learning parameters from client to backend connection
    if (npfe1->needs_session_learning) {
      npfe2->needs_session_learning = 1;
      /* ep_num alone cannot be bound: it indexes ONE pool's eps[] and every
       * model pool on this service starts at 0. Carry the pool that owns it
       * (epv stays NULL here by the P1.3 load-accounting rule above). */
      sp_pool_hold(&npfe2->learn_epv, tepval);
      strncpy(npfe2->session_header_name, npfe1->session_header_name,
              sizeof(npfe2->session_header_name) - 1);
      npfe2->session_header_name[sizeof(npfe2->session_header_name) - 1] = '\0';
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[SESSION_LEARN_SETUP] Backend fd=%d will learn '%s' → ep[%d]",
                ep_cfd, npfe2->session_header_name, ep_num);
#endif
    }
    npfe2->head = ent;
    if (!parked) {
      npfe2->ssl = ssl;
    }

    /* A leg from the pool is on its rule's list already: what a walk of that
     * list reads or writes of it is set under the list's lock, its client
     * and the count (n_rfd) that lets a walk follow the pointer last. */
    if (parked) {
      PROXY_LOCK();
    }
    if (npfe1->needs_session_learning) {
      npfe2->ep_num = ep_num;  // Store endpoint number for learning (from loop variable)
    }
    // Initialize cache tracking for backend connection
    npfe2->cache_count = 0;
    npfe2->cache_total_size = 0;
    npfe2->cache_backpressure = 0;
    npfe2->read_paused = 0;
    npfe2->qos_parked = 0;    /* pfe shells are pool-recycled, never re-zeroed */
    npfe2->qos_park_ns = 0;
    npfe2->qos_was_parked = 0;
    npfe2->qos_park_seen_ts = 0;
    npfe2->rfd[0] = npfe1->fd;
    __atomic_store_n(&npfe2->rfd_ent[0], npfe1, __ATOMIC_RELEASE);
    npfe2->n_rfd++;
    if (parked) {
      PROXY_UNLOCK();
    }

    if (connecting) {
      /* Linked and registered like any other leg, so a client teardown in
       * the meantime releases it the ordinary way; the writable event
       * completes it and sends the PROXY header it carries. */
      npfe2->connect_pp2_len = (uint8_t)pp2len;
      if (pp2len > 0) {
        memcpy(npfe2->connect_pp2, pp2buf, (size_t)pp2len);
      }
      npfe2->connect_deadline_ms = (uint32_t)proxy_ep_connect_deadline_ms(pfe);
      npfe2->connect_start_ms = proxy_mono_ms();
      proxy_connect_pending_mark(npfe2);
    } else {
      setup_proxy_leg_accel(key, rkey, pfe, npfe2, ent, tepval, protocol, epprotocol,
                            parked != NULL);
    }

    if (!parked) {
      proxy_conn_list_add(ent, npfe2, "backend");
      /* In use before the notifier can hand the leg's first event, and with
       * it a teardown, to its worker: a release that finds the count at zero
       * neither frees nor unlinks. */
      npfe2->used++;
    }

    npfe1->_id = rid;
    npfe1->ep_num = ep_num;  // P1.3: Store endpoint number for load decrement
    sp_pool_hold(&npfe1->epv, tepval);     // P1.3: Store epv pointer for CHWBL config access
    npfe1->rfd[npfe1->n_rfd] = ep_cfd;
    npfe1->rfd_ent[npfe1->n_rfd] = npfe2;
    npfe1->n_rfd++;

    /* A leg from the pool is registered already, on this worker. */
    for (retry = 0; !parked && retry < PROXY_MAPFD_RETRIES; retry++) {
      /* Option A: pin the backend fd to the CLIENT fd's (npfe1) notify
       * worker so both legs of this connection serialize on one thread (prevents
       * the cross-thread pfe use-after-free wedge). Not P/D-specific — covers
       * every proxied connection's client+backend pair. */
      if (notify_add_ent_pinned(proxy_struct->ns, ep_cfd,
          connecting ? (NOTI_TYPE_OUT|NOTI_TYPE_HUP) : (NOTI_TYPE_IN|NOTI_TYPE_HUP),
          npfe2, npfe2->gen, npfe1->fd) == 0)  {
        break;
      }
      ep_cfd = get_mapped_proxy_fd(ep_cfd, 0);
      npfe2->fd = ep_cfd;
      if (npfe2->ssl) {
        SSL_set_fd(npfe2->ssl, ep_cfd);
      }
    }

    if (retry >= PROXY_MAPFD_RETRIES) {
      /* The leg is already linked into the rule's connection list and into
       * the client's leg table. Take both back before the shell returns to
       * the pool: a pooled shell that stays linked is handed out again while
       * the list still reaches it, and the client's teardown would release a
       * leg it no longer owns. */
      proxy_conn_list_del(ent, npfe2);
      if (npfe1->n_rfd > 0 && npfe1->rfd_ent[npfe1->n_rfd - 1] == npfe2) {
        npfe1->n_rfd--;
        __atomic_store_n(&npfe1->rfd_ent[npfe1->n_rfd], NULL, __ATOMIC_RELEASE);
        npfe1->rfd[npfe1->n_rfd] = -1;
      }
      proxy_destroy_eps(pfe->fd, &ep_sel);
      proxy_release_fd_ctx(npfe2, 0);
      proxy_peer_map_delete(npfe2);
      if (npfe2->ssl) {
        SSL_shutdown(npfe2->ssl);
        SSL_free(npfe2->ssl);
        npfe2->ssl = NULL;
      }
      pfe_recycle(npfe2);   /* D2 root fix: pool the shell (frees rcvbuf, bumps gen) */

#ifdef HAVE_DP_GPU_ROUTING
      // CRITICAL FIX: Decrement CHWBL/WRR_HASH load on notify_add_ent failure
      // Connection was established but failed to register with notification system
      if (npfe1->epv && npfe1->ep_num >= 0) {
        proxy_epval_t *epv = (proxy_epval_t *)npfe1->epv;
        if ((epv->select == PROXY_SEL_CHWBL || epv->select == PROXY_SEL_WRR_HASH) && epv->chwbl_config) {
          chwbl_dec_runtime(epv, npfe1->ep_num);
          log_debug("CHWBL/WRR_HASH: Decremented load for EP%d after notify registration failure", npfe1->ep_num);
        }
      }
#endif /* HAVE_DP_GPU_ROUTING */

      sp_client_refused_close(pfe);
      log_error("failed to add epcfd %d", ep_cfd);
      return -1;
    }
  }

#ifdef HAVE_MTLS
  // Validate client certificate CN now that we know which service this is for
  if (pfe->ssl && tepval) {
    if (mtls_validate_client_cn((SSL *)pfe->ssl, pfe, tepval) != 0) {
      log_info("[mTLS] Client certificate validation failed for fd=%d", pfe->fd);
      proxy_destroy_eps(pfe->fd, &ep_sel);
      sp_client_refused_close(pfe);
      return -1;
    }
  }
#endif

  if (connecting_legs) {
    /* The request stays in rcvbuf and the client's reads pause until the
     * leg's writable event completes it (EPOLLIN-pause, HUP-only: the form
     * the admission park uses). */
    if (!pfe->read_paused) {
      pfe->read_paused = 1;
      sp_notify_arm(proxy_struct->ns, pfe->fd, NOTI_TYPE_HUP, pfe, pfe->gen);
    }
    pfe->connect_wait = 1;
    return SP_SETUP_CONNECTING;
  }

  return 0;
}

int
handle_on_message_begin(llhttp_t* parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe;

  pfe = settings->uarg;
  assert(pfe);

  /* A new request head on the client leg: clear the per-request header
   * captures so a keep-alive request cannot inherit the previous request's
   * credentials or model hint — handle_header_val only overwrites these when
   * the header is present, so without this reset a keyless request N+1 on a
   * reused connection would be validated with request N's key. */
  if (pfe->odir == 0) {
    if (pfe->http_body_complete && !pfe->json_guard_streaming) {
      pfe->http_pipelined = 1;
    }
    pfe->http_hdrs_done = 0;   /* request N+1's header block starts here */
    pfe->http_header_len = 0;
    pfe->http_content_type_field = 0;
    pfe->http_body_media = 0;
    pfe->http_content_type_count = 0;
    pfe->host_lines = pfe->host_val = 0;
    pfe->http_corr_field = 0;
    pfe->json_guard_active = pfe->json_guard_streaming = 0;
    pfe->json_guard_chunked = pfe->json_guard_tail_len = 0;
    pfe->body_pass = 0;
    sp_json_scan_init(&pfe->json_scan);
    /* ... and so does its header clock. On request 1 the read path armed
     * it at the first byte already. */
    if (!sp_hdr_armed(&pfe->l7_hdr))
      proxy_hdr_arm(pfe, time(NULL), -1);
    pfe->mcp_retry_pending = 0;
    pfe->mcp_retry_excluded = 0;
    /* Request N may have left an unsettled claim (no countable usage came
     * back, or its response was cut). Zeroing it here would strand it in the
     * quota store until the window rolls; release it so request N+1 on this
     * same connection is admitted against real headroom. Releasing before
     * response N settles is safe: the claim is zeroed with it, so a later
     * settle simply charges the actual tokens with nothing to give back.
     * The release runs BEFORE the identity clears below — the claim is
     * request N's and must be handed back to request N's user/key buckets,
     * not to whatever request N+1 later authenticates as. */
    /* Request N's capacity unit, if its response-complete site never ran
     * (a response cut short is still torn down through pd_cleanup; this
     * covers a keep-alive boundary reached with the permit still held). */
    fc_permit_release(&pfe->fc);
    if (pfe->ai_gw_mode && pfe->usage_reserved_toks &&
        pfe->tenant_id[0] != '\0') {
      char rel_svc_ident[64];
      proxy_pfe_svc_ident(pfe, rel_svc_ident, sizeof(rel_svc_ident));
      llb_ai_token_quota_consume((char *)pfe->tenant_id,
                                 (char *)proxy_effective_model(pfe),
                                 (char *)pfe->auth_user_id,
                                 (char *)pfe->auth_key_id,
                                 rel_svc_ident,
                                 0, 0, 0, (int)pfe->usage_reserved_toks,
                                 pfe->usage_res_epoch,
                                 (char *)proxy_request_id(pfe),
                                 notify_worker_id(),
                                 (int)pfe->auth_src,
                                 (char *)pfe->auth_net_identity, NULL,
                                 proxy_request_corr(pfe));
    }
    pfe->usage_reserved_toks = 0;
    pfe->usage_res_epoch = 0;
    /* Request N's response completed without a readable usage object. Report
     * it before the identity and the accounting flags below are cleared —
     * the counter is labelled with request N's tenant and model, not with
     * whatever request N+1 turns out to be. Reporting only; nothing is
     * charged, exactly as on the connection-teardown twin in proxy_pdestroy. */
    /* Request N+1 on this connection proves response N finished. If its
     * completion is still owed, no usage object is coming — write it now,
     * with the counts it has, before the identity below is cleared. */
    proxy_ai_record_completion(pfe);
    if (proxy_usage_went_unreported(pfe)) {
      /* RESPONSE_COMPLETE — the strongest of the three boundaries. Reaching
       * this reset means the client sent request N+1 on this connection, so
       * response N demonstrably finished and the backend simply did not put a
       * usage object in it. No teardown race, no possible client cut. */
      llb_ai_record_usage_missing((char *)pfe->tenant_id,
                                  (char *)proxy_effective_model(pfe),
                                  LLB_AI_UMISS_RESPONSE_COMPLETE);
      pfe->metric_ai_recorded = 0;   /* reported once */
    }
    /* Request N's trace and session correlation: its release and its
     * completion above were its last readers. */
    sp_corr_reset(&pfe->http_corr);
    pfe->http_corr_whole = 0;
    /* The release and the completion above were the last readers of request
     * N's key: forgotten here unless an answer to an earlier request was
     * owed when this request began. Before the status below is cleared: it
     * is read. */
    proxy_request_id_request_begin(pfe);
    pfe->metric_response_status = 0;
    pfe->metric_ai_recorded = 0;
    pfe->metric_req_start_ns = get_timestamp_ns();
    resp_note_rearm(&pfe->metric_resp_noted);
    pfe->x_api_key_raw[0] = '\0';
    pfe->bearer_raw[0] = '\0';
    pfe->bearer_len = 0;
    pfe->bearer_capturing = 0;
    pfe->bearer_oversize = 0;
    pfe->auth_user_id[0] = '\0';
    pfe->auth_key_id[0] = '\0';
    pfe->auth_net_identity[0] = '\0';
    pfe->auth_src = 0;
    pfe->auth_strip_authz = 0;
    pfe->auth_fwd_identity = 0;
    pfe->auth_jwt_capable = 0;
    pfe->auth_netid_fwd = 0;
    sp_obj_hint_reset(&pfe->obj_hint);
    sp_ttl_hint_reset(&pfe->ttl_hint);
    pfe->adm_priority = 0;
    pfe->adm_class = 0;
    pfe->adm_class_set = 0;
    pfe->adm_objective_denied = 0;
    pfe->adm_hint_not_applied = 0;
    pfe->adm_objective[0] = '\0';
    pfe->adm_objective_req[0] = '\0';
    pfe->class_expose_pending = 0;
    pfe->x_model_header[0] = '\0';
    pfe->effective_model[0] = '\0';
    pfe->json_stream_route_pending = 0;
    pfe->json_stream_continue_sent = 0;
    /* The routing keys the body of request N yielded are request N's too.
     * user_id (the JSON "user" field) is the Tier-0 session key fallback and
     * the normal-mode session key; it was set once and never cleared, so a
     * keyless request N+1 on this connection — a different user behind the
     * same upstream proxy — was pinned to request N's session and endpoint.
     * is_chat/body_off/body_len locate the body for the KV-exact tokenize
     * stage and were only ever assigned when a body was present, so a
     * bodyless request N+1 could hand the tokenizer request N's span. */
    pfe->user_id[0] = '\0';
    pfe->has_user_id = 0;
    pfe->is_chat = 0;
    pfe->body_off = 0;
    pfe->body_len = 0;
    radix_req_reset(pfe->radix_req);   /* the prefix-routing key is request N's too */
    pfe->radix_decided = 0;
    /* Token-accounting state is per-response: without this reset, request
     * N+1 on a reused connection would inherit request N's consumed flag
     * (never charging again) or its stale counts. */
    pfe->usage_tail_len = 0;
    pfe->usage_consumed = 0;
    pfe->usage_prompt_toks = 0;
    pfe->usage_complet_toks = 0;
    pfe->usage_est_prompt = 0;
    pfe->usage_sse_events = 0;
  }
  return 0;
}

/* The refusals that keep their raw write are whole texts of a few hundred
 * bytes; this is the room one is given with its mark. */
#define SP_RAW_REFUSAL_MAX 1024

/* sp_raw_status_write for a refusal decided at `stage`, before any backend
 * was chosen: the same text with the refusal mark after its status line
 * (sockproxy_refusal_mark.h), the stage that refused and the request's own
 * ID. A text that cannot take the mark goes out as it is. The record is the
 * caller's, as for sp_raw_status_write (check_local_answers.sh rule 1b).
 *
 * Every caller answers a request that was not forwarded, one of them a
 * request that could not be parsed: the echo is the live field, the ID of
 * the request in hand. A request with no ID of its own yet is answered with
 * the stage alone. The connect event's 502 passes AI_GW_STAGE_NONE: an
 * outage names no stage and gets the ID alone. */
static ssize_t
sp_raw_refusal_write(proxy_fd_ent_t *pfe, const void *buf, size_t len,
                     int flags, int stage)
{
  char marked[SP_RAW_REFUSAL_MAX + SP_REFUSAL_MARK_MAX];
  size_t ml = sp_refusal_mark_splice(marked, sizeof(marked), buf, len,
                                     sp_refusal_stage_name(stage),
                                     SP_REFUSAL_LIVE_RID(pfe));

  if (ml > 0)
    return sp_raw_status_write(pfe, marked, ml, flags);
  return sp_raw_status_write(pfe, buf, len, flags);
}

/* Write an AI-gateway refusal to the client and shut the socket down. The
 * three wire shapes are the ones the inlined gate always produced: the
 * {"error","retry_after"} body for rate/reserve refusals, the
 * {"error","message"} body otherwise, Retry-After when the gate set one.
 * Emission goes through the bounded local sender so a TLS-terminated
 * listener answers with a TLS record, never plaintext on the raw fd.
 * Records the response; the request record is the caller's: the gate's
 * verdict frame (ai_gw_admit), or sp_h1_send_framing_deny. `stage` is the
 * stage of that record, which the response names in the refusal mark
 * (sockproxy_refusal_mark.h); AI_GW_STAGE_NONE, for an answer written after
 * a backend saw request bytes, names none. Either way the response carries
 * the request's own ID when the request has one. */
void
sp_h1_send_admit_deny(proxy_fd_ent_t *pfe, int stage, int status,
                      int retry_after, int retry_body, const char *code,
                      const char *msg)
{
  /* This sender always ends the client request. Queued readable events
   * must not re-enter admission after its single deny record was emitted. */
  pfe->ai_gw_denied = 1;
  char resp_buf[640 + SP_REFUSAL_MARK_MAX];
  int n;
  n = sp_h1_format_admit_deny(resp_buf, sizeof(resp_buf), status,
                              retry_after, retry_body, code, msg,
                              sp_refusal_stage_name(stage),
                              SP_REFUSAL_LIVE_RID(pfe));
  if (n > 0 && n < (int)sizeof(resp_buf)) {
    proxy_note_local_refusal(pfe, (uint16_t)status);
    if (proxy_send_local_response_and_shutdown(pfe, resp_buf, (size_t)n) != 0)
      log_error("[AIGateway] fd=%d failed to send complete bounded %d "
                "refusal", pfe->fd, status);
  } else {
    shutdown(pfe->fd, SHUT_RDWR);
  }
}

/* A refusal of a request that cannot be admitted as framed (FRAMING stage):
 * an oversized body, or one whose model is out of reach. Decided outside the
 * gate's verdict frame, so the deny record is taken here. */
static void
sp_h1_send_framing_deny(proxy_fd_ent_t *pfe, int status, const char *code,
                        const char *msg)
{
  proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, status, code);
  sp_h1_send_admit_deny(pfe, AI_GW_STAGE_FRAMING, status, 0, 0, code, msg);
}

/* A capacity refusal: the request passed policy and there is no room for it.
 * 429 carries Retry-After and the admission headers an upstream router reads
 * (inflight, queued, limit); 503 says no healthy endpoint has capacity at
 * all, or that the process is draining. A request whose class was resolved
 * (`cls`) also carries its class and its band's wait window in force.
 * It names its stage, capacity, and the request's own ID in the refusal
 * mark (sockproxy_refusal_mark.h).
 * Emitted through the bounded TLS-aware sender like every refusal. With
 * `keep` the response is framed with its length and the connection stays
 * open for the next request: under overload a refusal that closes turns
 * into a reconnect storm. Returns 0 when the whole response was written; on
 * a partial write the connection cannot carry another response and the
 * caller closes it. */
int
sp_h1_send_capacity_deny(proxy_fd_ent_t *pfe, int status, const char *code,
                         const char *msg, uint32_t inflight, uint32_t queued,
                         uint32_t limit, uint32_t retry_after, int keep,
                         const char *cls, uint32_t band_wait_ms,
                         const char *dropped_reason)
{
  char body[256];
  char resp_buf[960 + SP_REFUSAL_MARK_MAX];
  char band_hdrs[128] = "";
  char reason_hdr[64] = "";
  char mark[SP_REFUSAL_MARK_MAX + 1];
  const char *status_line = status == 503 ? "503 Service Unavailable"
                                          : "429 Too Many Requests";
  int blen, n, rc = -1;

  if (status == 503) {
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"message\":\"%s\",\"retry_after\":%u}\r\n",
                    code, msg ? msg : "", retry_after);
  } else {
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"retry_after\":%u,\"jitter_hint_ms\":250}\r\n",
                    code, retry_after);
  }
  if (blen < 0 || blen >= (int)sizeof(body)) {
    blen = 0;
    body[0] = '\0';
  }
  if (cls)
    snprintf(band_hdrs, sizeof(band_hdrs),
             "X-Loxilb-Admission-Class: %s\r\n"
             "X-Loxilb-Admission-Band-Wait-Ms: %u\r\n", cls, band_wait_ms);
  if (dropped_reason)
    snprintf(reason_hdr, sizeof(reason_hdr), SP_LLMD_REASON_HDR ": %s\r\n",
             dropped_reason);
  (void)sp_refusal_mark_h1(mark, sizeof(mark),
                           sp_refusal_stage_name(AI_GW_STAGE_CAPACITY),
                           SP_REFUSAL_LIVE_RID(pfe)); /* always fits `mark` */
  n = snprintf(resp_buf, sizeof(resp_buf),
    "HTTP/1.1 %s\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: %d\r\n"
    "Retry-After: %u\r\n"
    "X-Loxilb-Admission-Inflight: %u\r\n"
    "X-Loxilb-Admission-Queued: %u\r\n"
    "X-Loxilb-Admission-Limit: %u\r\n"
    "%s%s%s"
    "Connection: %s\r\n"
    "\r\n"
    "%s",
    status_line, blen, retry_after, inflight, queued, limit, band_hdrs,
    reason_hdr, mark, keep ? "keep-alive" : "close", body);
  if (n > 0 && n < (int)sizeof(resp_buf)) {
    /* The request record is the caller's (ai_gw_record_capacity_deny). */
    proxy_note_local_refusal(pfe, (uint16_t)status);
    rc = keep ? proxy_send_local_response(pfe, resp_buf, (size_t)n)
              : proxy_send_local_response_and_shutdown(pfe, resp_buf, (size_t)n);
    if (rc != 0)
      log_error("[AIGateway] fd=%d failed to send complete bounded %d "
                "capacity refusal", pfe->fd, status);
  } else {
    sp_client_refused_close(pfe);
  }
  pfe->lb_err_body_sent = 1;
  return rc;
}

/* ---- capacity admission at the HTTP/1 dispatch site -------------------------
 *
 * The policy gate (ai_gw_admit) ran at message-complete and left the identity
 * on the connection. The pool, and with it the ceilings, is only known once
 * endpoint setup has resolved it, so the capacity permit is taken there: the
 * service unit before any selector runs, the endpoint unit after the pick and
 * before the connect. Every refusal is answered on the client socket and
 * recorded on the audit trail with the identity the policy gate resolved. */

_Static_assert(FC_MAX_EP == MAX_PROXY_EP, "fc endpoint table mirrors MAX_PROXY_EP");

/* An endpoint that may take a normal-role unit: a normal-role member that is
 * up and not circuit-broken. Shared with the HTTP/2 site. */
int
sp_fc_normal_eligible(void *ctx, int ep)
{
  proxy_epval_t *tepval = ctx;

  if (!tepval || ep < 0 || ep >= tepval->n_eps)
    return 0;
  if (tepval->ep_role[ep] != 0 || tepval->eps[ep].inv)
    return 0;
  return is_endpoint_healthy(tepval, ep);
}

/* The same, restricted to the members of the request's FORWARD route
 * (ctx: sp_mcp_fc_scope). Shared with the HTTP/2 site. */
int
sp_fc_route_eligible(void *ctx, int ep)
{
  sp_mcp_fc_scope *scope = ctx;

  return sp_route_allows(scope->request, ep) && sp_fc_normal_eligible(scope->pool, ep);
}

/* Whether a refusal may leave this connection open for its next request:
 * only when the whole request body sits in the buffer (the parser saw the
 * message complete and nothing was streamed), so no unread bytes are left
 * that the next parse would take for a new request. And only when no
 * request is in the buffer past the refused one, begun (the framer is in
 * it) or whole (the routing parser began it after the refused one ended):
 * the kept reset empties the buffer, which would drop that request
 * unanswered and let the next answer be read as its own. Answers still owed
 * to earlier requests do not matter here. */
static int
sp_h1_refusal_keeps_connection(const proxy_fd_ent_t *pfe)
{
  return pfe->odir == 0 && !pfe->h2_session && pfe->http_body_complete &&
         !pfe->is_streamable && !pfe->reap_resp &&
         !pfe->creq_blk.open && !pfe->http_pipelined;
}

/* Per-request state after a refusal that keeps the connection: what the
 * post-forward keep-alive reset clears for the parser and the request
 * captures, minus what belongs to a response in flight (there is none).
 * The next request parses from a clean buffer; handle_on_message_begin
 * clears the identity and hands back the token reservation when it comes. */
static void
sp_h1_kept_request_reset(proxy_fd_ent_t *pfe)
{
  pfe->rcv_off = 0;
  pfe->parsed_off = 0;
  pfe->http_pok = 0;
  pfe->http_hok = 0;
  pfe->http_hvok = 0;
  pfe->host_url[0] = '\0';
  pfe->http_hdrs_done = 0;
  pfe->http_body_complete = 0;
  pfe->http_content_length = 0;
  pfe->is_streamable = 0;
  pfe->ai_gw_stream_gated = 0;
  pfe->json_stream_route_pending = 0;
  pfe->json_stream_continue_sent = 0;
  pfe->effective_model[0] = '\0';
  memset(&pfe->prefix_key, 0, sizeof(pfe->prefix_key));
  pfe->has_conv_id = 0;
  memset(pfe->conversation_id, 0, sizeof(pfe->conversation_id));
  pfe->custom_session_header_value[0] = '\0';
  pfe->has_custom_session_header = 0;
  pfe->x_model_header[0] = '\0';
  sp_obj_hint_reset(&pfe->obj_hint);
  sp_ttl_hint_reset(&pfe->ttl_hint);
  l7_origin_reset(pfe);
  pfe->vllm_request_id[0] = '\0';
  pfe->has_vllm_request_id = 0;
  pfe->request_id_injected = 0;
  pfe->lb_err_body_sent = 0;
  pfe->ka_reparse = 0;
  pfe->ka_keep_leg = 0;
  /* The slot carries the next request: the EPP stream of the previous one
   * must be over (reported) by now; if not, the abort goes out here. */
  epp_request_end(pfe);
  llhttp_init(&pfe->parser, HTTP_REQUEST, &pfe->settings);
}

/* Park this connection until a unit frees: reads paused, HUP-only interest
 * so a client that leaves is noticed, the request held in its buffer. The
 * same suspension the prefill ring uses; pd_resume_parked lifts it. */
static void
sp_fc_h1_park(proxy_fd_ent_t *pfe)
{
  if (!pfe->read_paused) {
    pfe->read_paused = 1;
    sp_notify_arm(proxy_struct->ns, pfe->fd, NOTI_TYPE_HUP, pfe, pfe->gen);
  }
  pfe->pd_phase = PD_PHASE_PARKED;
  hc_note_park(pfe, HC_ENTRY_FC_PARK);
}

/* The gate found no room (or the process drains): park the request when
 * the pool queues and it may wait, else answer it. Returns SP_FC_H1_QUEUED,
 * SP_FC_H1_KEPT or SP_FC_H1_REFUSED. */
static int
sp_fc_h1_refuse(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, fc_verdict_t v,
                int role, int may_wait)
{
  char svc_ident[64];
  fc_state_t *fc = &tepval->fc;
  int status = 429;
  const char *code = "admission_capacity";
  const char *msg = "";
  uint32_t inflight, queued, limit, retry_after = 1;
  int woken = pfe->fc.woken;
  int queue_full = 0;
  int tenant_full = 0;
  int keep;

  /* A sheddable request that may not wait is shed, whichever ceiling it
   * met (the service gate already says so for its own). */
  v = fc_band_verdict(fc, &pfe->fc, v);

  /* Whatever the service level granted before the refusal goes back now:
   * the teardown that follows would do it too, but a refused request must
   * not hold a unit for even the length of its own close, and a parked one
   * holds nothing while it waits. Nobody is woken here: a request that
   * parks again failed the ceiling a woken one would meet, so a wake would
   * only pass the turn around the queue; one that is refused wakes the
   * next waiting request below, once it is out of the way. */
  fc_permit_release_nowake(&pfe->fc);

  /* FC_QUEUE is the service gate's verdict with a depth in force; FC_SHED
   * from an endpoint ceiling waits too when the pool queues. A request that
   * may not wait here (a role leg, a stream) takes the refusal below. */
  if ((v == FC_QUEUE || v == FC_SHED) && may_wait && fc_queue_enabled(fc) &&
      !pfe->h2_session) {
    /* The client's TTL rides this push (read only with fc_llmd_headers on). */
    pfe->fc.q_ttl_ms = fc->cfg.llmd_headers ? sp_ttl_hint_ms(&pfe->ttl_hint) : 0;
    int prc = fc_queue_push(fc, &pfe->fc, pfe->fd,
                            atomic_load_explicit(&pfe->gen, memory_order_acquire),
                            qos_now_ns(), woken);
    if (prc == 0) {
      log_debug("[AIGateway] fd=%d parked: role=%d inflight=%u queued=%u "
                "depth=%u%s", pfe->fd, role, fc_inflight(fc), fc_queued(fc),
                fc->cfg.max_queue_depth, woken ? " (back at the head)" : "");
      return SP_FC_H1_QUEUED;
    }
    /* The push counted what refused it: the queue at its depth, or the
     * tenant at its share of the queue. */
    if (prc == -2)
      tenant_full = 1;
    else
      queue_full = 1;
    retry_after = fc_retry_after_s(fc);
  }
  /* A woken request refused here (a sheddable one whose pool stopped
   * letting it wait while it waited) ends its park: its wait is observed
   * once, as an admission or an expiry would. Nothing for a request that
   * never parked. */
  fc_queue_wait_end(fc, &pfe->fc, qos_now_ns());
  if (v == FC_NO_CAPACITY) {
    status = 503;
    code = "admission_no_capacity";
    msg = "no healthy endpoint has capacity";
  } else if (v == FC_DRAINING) {
    status = 503;
    code = "gateway_draining";
    msg = "the gateway is draining for maintenance";
    retry_after = 5;
    fc_count(fc, FC_R_DRAINING);
  } else if (v == FC_TENANT_SHARE || tenant_full) {
    code = "admission_tenant_share";
    msg = "the tenant holds its share of this service";
    if (!tenant_full)
      fc_count(fc, FC_R_TENANT_SHARE);
  } else if (v == FC_BAND_SHED) {
    code = "admission_shed";
    fc_count_band(fc, FC_R_SHED, pfe->fc.band);
  } else if (!queue_full) {
    fc_count(fc, FC_R_CAPACITY_SHED);
  }
  inflight = fc_inflight(fc);
  queued = fc_queued(fc);
  limit = fc_limit_for(fc, role);
  /* Only a 429 keeps the connection: a 503 says this node has nothing for
   * the client (no healthy capacity, or a drain moving traffic away), and a
   * kept connection would bring the next request straight back. */
  keep = status == 429 && may_wait && sp_h1_refusal_keeps_connection(pfe);

  proxy_pfe_svc_ident(pfe, svc_ident, sizeof(svc_ident));
  if (sp_h1_send_capacity_deny(pfe, status, code, msg, inflight, queued, limit,
                               retry_after, keep,
                               pfe->adm_class_set ? sp_class_name(pfe->adm_class) : NULL,
                               fc_band_wait_ms(fc, pfe->fc.band),
                               fc->cfg.llmd_headers ? sp_llmd_reason_of(code) : NULL) != 0 && keep) {
    /* A refusal cut short leaves the connection mid-response: it cannot
     * carry the next request. */
    sp_client_refused_close(pfe);
    keep = 0;
  }
  ai_gw_record_capacity_deny(proxy_request_id(pfe), notify_worker_id(),
                             svc_ident, proxy_effective_model(pfe),
                             pfe->tenant_id, pfe->auth_key_id,
                             pfe->auth_user_id, status, code,
                             pfe->l7_peer_ip, proxy_origin_ip(pfe),
                             (int)proxy_origin_trusted_hops(pfe),
                             (int)pfe->auth_src, pfe->auth_net_identity,
                             (int)pfe->adm_priority,
                             AI_GW_CLASS_INFO(pfe->adm_class_set, pfe->adm_class,
                                              pfe->adm_objective_denied,
                                              pfe->adm_hint_not_applied),
                             pfe->adm_objective, proxy_refusal_corr(pfe));
  log_debug("[AIGateway] fd=%d capacity refused: status=%d code=%s role=%d "
           "inflight=%u queued=%u limit=%u%s tenant=%s model=%s%s",
           pfe->fd, status, code, role, inflight, queued, limit,
           queue_full ? " (queue full)" : "", pfe->tenant_id,
           proxy_effective_model(pfe), keep ? " (connection kept)" : "");
  /* This request is out of the way: whatever it handed back is the next
   * waiting request's turn. */
  fc_queue_wake_one(fc);
  if (keep) {
    cresp_note_local_answer(pfe);
    sp_h1_kept_request_reset(pfe);
    PROXY_ENT_LOCK(pfe);
    sp_h1_hold_done(pfe);
    PROXY_ENT_UNLOCK(pfe);
    return SP_FC_H1_KEPT;
  }
  return SP_FC_H1_REFUSED;
}

int
sp_fc_h1_gate_service(proxy_fd_ent_t *pfe, proxy_epval_t *tepval)
{
  fc_verdict_t v;
  int woken;

  if (!pfe || !tepval || pfe->odir != 0)
    return 0;
  /* The class headers have their own trigger: a request is given a class
   * whether or not its pool has a ceiling. */
  pfe->class_expose_pending =
    (pfe->adm_class_set && tepval->fc.cfg.expose_headers) ? 1 : 0;
  /* The request already holds its permit: this is the same request driven
   * again (a backend connect that completed asynchronously re-enters the
   * dispatch), not a new one. A new request always passes the message-begin
   * boundary first, which hands the previous permit back, so an executing
   * permit here is this request's own; releasing and re-taking it would count
   * the request admitted twice and could refuse it on a unit another request
   * took in between. */
  if (pfe->fc.state == FC_P_EXECUTING && pfe->fc.fc == &tepval->fc)
    return 0;
  pfe->fc_expose_pending = 0;
  /* A request just woken from the pool's queue takes its unit ahead of
   * newcomers, and goes back to the head when it finds none. */
  woken = pfe->fc.state == FC_P_NONE && pfe->fc.fc == &tepval->fc &&
          pfe->fc.woken;
  /* A permit left over from an earlier request on this connection (its
   * release site never ran) is handed back before the new one is taken, so
   * a keep-alive connection can never accumulate units. */
  fc_permit_release(&pfe->fc);
  if (fc_active(&tepval->fc) &&
      !(tepval->mcp_stateless && pfe->http_is_post) &&
      !fc_is_inference_request(pfe->http_is_post, pfe->request_path)) {
    fc_bypass(&tepval->fc, &pfe->fc);
    return 0;
  }
  /* Admitted as the tenant the credential resolved to (the admission gate
   * ran before dispatch); no tenant is the keyless pseudo-tenant. The band
   * is the class the gate resolved; a request it gave none is standard. */
  v = fc_service_acquire_h1_band(&tepval->fc, &pfe->fc, woken,
                                 fc_tenant_key(pfe->tenant_id),
                                 fc_band_of(pfe->adm_class));
  if (v == FC_ADMIT) {
    pfe->fc_expose_pending = 1;
    return 0;
  }
  pfe->fc.woken = (uint8_t)woken;
  return sp_fc_h1_refuse(pfe, tepval, v, -1, 1);
}

int
sp_fc_h1_gate_endpoint(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int sel)
{
  fc_verdict_t v = FC_ADMIT;
  int ep;

  if (!pfe || !tepval || pfe->odir != 0)
    return sel;
  if (pfe->fc.state != FC_P_EXECUTING)
    return sel;                          /* off, bypassed, or already refused */
  if (pfe->fc.ep[FC_ROLE_PREFILL] >= 0 || pfe->fc.ep[FC_ROLE_DECODE] >= 0)
    return sel;                          /* a P/D request: its role legs hold the units */
  sp_mcp_fc_scope mcp_scope={.pool=tepval,.request=pfe};
  ep = fc_ep_acquire_any(&tepval->fc, &pfe->fc, FC_ROLE_NORMAL, sel,
                         tepval->n_eps,
                         tepval->mcp_stateless ? sp_mcp_fc_eligible :
                         sp_route_subset(pfe, tepval) ? sp_fc_route_eligible : sp_fc_normal_eligible,
                         tepval->mcp_stateless || sp_route_subset(pfe, tepval) ?
                         (void *)&mcp_scope : (void *)tepval, &v);
  if (ep < 0)
    return sp_fc_h1_refuse(pfe, tepval, v, FC_ROLE_NORMAL, 1);
  return ep;
}

int
sp_fc_h1_gate_role(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int ep, int role,
                   int may_wait)
{
  if (!pfe || !tepval || pfe->odir != 0 || pfe->fc.state != FC_P_EXECUTING)
    return 0;
  if (fc_ep_acquire(&tepval->fc, &pfe->fc, ep, role) == FC_SHED)
    return sp_fc_h1_refuse(pfe, tepval, FC_SHED, role, may_wait);
  return 0;
}

/* The two role units of a P/D request, prefill then decode, each taken
 * under its own ceiling. A request that meets a full role ceiling waits
 * for a unit when the pool queues, as at the service and endpoint
 * ceilings: whatever it took goes back first (sp_fc_h1_refuse), so a
 * prefill unit granted before a refused decode is not held while it
 * waits, and its wake drives the whole dispatch again. A request that
 * waited in the P/D prefill park first carries that park's start
 * (pd_resume_parked), and the queue counts its wait from then. Returns 0
 * with both units held, else SP_FC_H1_QUEUED, SP_FC_H1_KEPT or
 * SP_FC_H1_REFUSED. */
int
sp_fc_h1_gate_pd_roles(proxy_fd_ent_t *pfe, proxy_epval_t *tepval,
                       int prefill_ep, int decode_ep)
{
  int rc = sp_fc_h1_gate_role(pfe, tepval, prefill_ep, FC_ROLE_PREFILL, 1);

  if (rc == 0)
    rc = sp_fc_h1_gate_role(pfe, tepval, decode_ep, FC_ROLE_DECODE, 1);
  return rc;
}

/* The queue's wake: the popped entry's connection is driven again on its
 * owner worker through the resume ring, the path the prefill ring uses.
 * Non-zero when the wake could not be queued; the entry then keeps its
 * place. The generation is checked on the owner (pd_resume_parked). */
static int
sp_fc_wake(int fd, uint64_t gen)
{
  int owner;

  (void)gen;
  if (!proxy_struct || !proxy_struct->ns || fd <= 0)
    return -1;
  owner = notify_owner_thr(proxy_struct->ns, fd);
  if (owner < 0)
    return -1;
  return notify_wake_worker(proxy_struct->ns, owner, fd) == 0 ? 0 : -1;
}

/* Endpoints an in-place update brought back into service (a slot that was
 * empty or marked down and is now up): each ramps up over the pool's
 * warm-up window. */
static void
sp_fc_warm_returning(proxy_epval_t *tepval, const proxy_ent_t *old_eps,
                     int old_n)
{
  uint64_t now;
  int n;

  if ((!tepval->ai_gw_mode && !tepval->mcp_stateless) || tepval->fc.cfg.warmup_ms == 0)
    return;
  now = fc_now_ns();
  n = tepval->n_eps < FC_MAX_EP ? tepval->n_eps : FC_MAX_EP;
  for (int i = 0; i < n; i++) {
    int was_up = i < old_n && !old_eps[i].inv;

    if (!tepval->eps[i].inv && !was_up)
      fc_ep_warm_start(&tepval->fc, i, now);
  }
}

/* The first data event of a streamed response. Only a stream shows the
 * time to first token: a buffered response's headers come when the whole
 * completion is done, so its first byte says how long the answer was, not
 * how soon the engine started on it. */
void
sp_fc_ttft_first_event(proxy_fd_ent_t *pfe)
{
  fc_permit_ttft(&pfe->fc);
}

/* What an adapting pool's endpoints said within its telemetry window:
 * whether any reported at all (a scraped depth or a TTFT sample), whether
 * a fresh one has requests waiting, and whether a fresh TTFT estimate is
 * over the target. A depth never reported is no evidence, unlike for the
 * P/D scorers, which read it as zero. */
void
sp_fc_adapt_signal(proxy_epval_t *tepval, uint64_t now_s, uint64_t now_ns,
                   fc_signal_t *sig)
{
  uint64_t win_ms = tepval->fc.cfg.telemetry_stale_ms;
  int n = tepval->n_eps < FC_MAX_EP ? tepval->n_eps : FC_MAX_EP;

  memset(sig, 0, sizeof(*sig));
  for (int i = 0; i < n; i++) {
    ep_load_tracker_t *ld = &tepval->pd_ep_loads[i];
    uint64_t ts = atomic_load(&ld->last_update_ts);
    int t_fresh = 0;

    if (ts != 0 && now_s >= ts && (now_s - ts) * 1000ULL <= win_ms) {
      sig->fresh = 1;
      if (atomic_load(&ld->queued_requests) > 0)
        sig->queued = 1;
    }
    if (fc_ttft_over(&tepval->fc, i, now_ns, &t_fresh))
      sig->ttft_over = 1;
    if (t_fresh)
      sig->fresh = 1;
  }
}

/* The rule's admission settings over the process defaults, on create and
 * on every in-place refresh (a health update or a rule replace arrives the
 * same way). Each non-zero rule value replaces the environment's, and the
 * source of every value is kept for the read-back. Changes are applied to
 * the live pool with the entries waiting kept in order, and the waiters a
 * change lets through (more units, or no longer enforcing) are woken at
 * once rather than one per periodic kick. The depth is answered for: each
 * waiting request parks a client connection holding about a megabyte of
 * receive buffer, so a depth that could park more than half of the node's
 * memory is said once, loudly, and left to the operator (connectionLimit
 * and LLB_PD_MAX_TOTAL_INFLIGHT bound the connections themselves). */
static void
sp_fc_apply_rule(proxy_epval_t *tepval, const proxy_arg_t *arg,
                 const proxy_ent_t *key, int created)
{
  fc_cfg_t env, cfg;
  fc_rule_cfg_t rule;
  uint32_t old_depth;

  if (!tepval || !arg)
    return;
  memset(&rule, 0, sizeof(rule));
  rule.mode = arg->fc_mode;
  rule.max_outstanding = arg->fc_max_outstanding;
  rule.ep_cap[FC_ROLE_NORMAL] = arg->fc_ep_max_inflight;
  rule.ep_cap[FC_ROLE_PREFILL] = arg->fc_prefill_max_inflight;
  rule.ep_cap[FC_ROLE_DECODE] = arg->fc_decode_max_inflight;
  rule.max_queue_depth = arg->fc_max_queue_depth;
  rule.max_queue_wait_ms = arg->fc_max_queue_wait_ms;
  rule.telemetry_stale_ms = arg->fc_telemetry_stale_ms;
  rule.adaptive = arg->fc_adaptive;
  rule.warmup_ms = arg->fc_warmup_ms;
  rule.ttft_target_ms = arg->fc_ttft_target_ms;
  rule.tenant_share_pct = arg->fc_tenant_share_pct;
  rule.expose_headers = arg->fc_expose_headers;
  rule.wake_policy = arg->fc_wake_policy;
  rule.shed_queue = arg->fc_shed_queue;
  rule.tenant_wake = arg->fc_tenant_wake;
  rule.llmd_headers = arg->fc_llmd_headers;
  rule.critical_reserve_pct = arg->fc_critical_reserve_pct;
  for (int b = 0; b < FC_BANDS; b++) {
    rule.band_weight[b] = arg->fc_band_weight[b];
    rule.band_min_share_pct[b] = arg->fc_band_min_share_pct[b];
    rule.band_queue_pct[b] = arg->fc_band_queue_pct[b];
    rule.band_wait_ms[b] = arg->fc_band_wait_ms[b];
  }
  fc_cfg_from_env(&env);
  fc_cfg_resolve(&cfg, &env, &rule);
  /* What the control plane refuses a rule to declare, the gate does not
   * run when the rule inherits it either. */
  fc_cfg_band_guard(&cfg, (arg->sockmap_en == 1 || arg->sockmap_en == 2) &&
                          !arg->ai_gw_mode);
  if (!created && fc_cfg_equal(&cfg, &tepval->fc.cfg))
    return;
  if (cfg.band_fallback != FC_BAND_FB_NONE)
    log_warn("[AIGateway] %s:%u (%s) admission bands run on fallback (%s): "
             "wake=%s(%s) runs %s, shed_queue=%s(%s) runs %s, "
             "tenant_wake=%s(%s) runs %s",
             inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
             tepval->ephash_key, fc_band_fallback_name(cfg.band_fallback),
             cfg.wake_policy_cfg == FC_WAKE_WEIGHTED ? "weighted" : "strict",
             fc_src_name(cfg.src[FC_L_WAKE_POLICY]),
             cfg.wake_policy == FC_WAKE_WEIGHTED ? "weighted" : "strict",
             cfg.shed_queue_cfg ? "on" : "off",
             fc_src_name(cfg.src[FC_L_SHED_QUEUE]),
             cfg.shed_queue ? "on" : "off",
             cfg.tenant_wake_cfg == FC_TENANT_WAKE_RR ? "rr" : "fifo",
             fc_src_name(cfg.src[FC_L_TENANT_WAKE]),
             cfg.tenant_wake == FC_TENANT_WAKE_RR ? "rr" : "fifo");
  old_depth = tepval->fc.cfg.max_queue_depth;
  fc_state_apply(&tepval->fc, &cfg);
  if (!created)
    fc_queue_wake_room(&tepval->fc);
  if (!created || cfg.max_queue_depth > 0 || cfg.src[FC_L_MODE] == FC_SRC_RULE ||
      cfg.adaptive || cfg.warmup_ms || cfg.tenant_share_pct ||
      cfg.expose_headers || cfg.bands || cfg.llmd_headers) {
    log_info("[AIGateway] %s:%u (%s) admission: mode=%s max_outstanding=%u "
             "ep=%u/%u/%u queue depth=%u wait=%ums telemetry_stale=%ums "
             "adaptive=%s warmup=%ums ttft_target=%ums tenant_share=%u%% "
             "expose_headers=%s",
             inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
             tepval->ephash_key, fc_mode_name(tepval->fc.cfg.mode),
             tepval->fc.cfg.max_outstanding,
             tepval->fc.cfg.ep_cap[FC_ROLE_NORMAL],
             tepval->fc.cfg.ep_cap[FC_ROLE_PREFILL],
             tepval->fc.cfg.ep_cap[FC_ROLE_DECODE],
             tepval->fc.cfg.max_queue_depth, tepval->fc.cfg.max_queue_wait_ms,
             tepval->fc.cfg.telemetry_stale_ms,
             tepval->fc.cfg.adaptive ? "on" : "off", tepval->fc.cfg.warmup_ms,
             tepval->fc.cfg.ttft_target_ms, tepval->fc.cfg.tenant_share_pct,
             tepval->fc.cfg.expose_headers ? "on" : "off");
  }
  if (tepval->fc.cfg.bands || tepval->fc.cfg.llmd_headers) {
    const fc_cfg_t *c = &tepval->fc.cfg;
    uint32_t t[FC_BANDS];
    char weights[40], min_share[40], wait[40], queue_share[40];

    /* Triples printed as operators write them (fc_band_triple_fmt). */
    for (int b = 0; b < FC_BANDS; b++)
      t[b] = c->band_weight[b];
    fc_band_triple_fmt(weights, sizeof(weights), t);
    for (int b = 0; b < FC_BANDS; b++)
      t[b] = c->band_min_share_pct[b];
    fc_band_triple_fmt(min_share, sizeof(min_share), t);
    fc_band_triple_fmt(wait, sizeof(wait), c->band_wait_ms);
    for (int b = 0; b < FC_BANDS; b++)
      t[b] = c->band_queue_pct[b];
    fc_band_triple_fmt(queue_share, sizeof(queue_share), t);
    log_info("[AIGateway] %s:%u (%s) admission bands: wake=%s weights=%s "
             "min_share=%s%% reserve=%u%% wait=%sms queue_share=%s%% "
             "shed_queue=%s tenant_wake=%s llmd_headers=%s",
             inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
             tepval->ephash_key,
             c->wake_policy == FC_WAKE_WEIGHTED ? "weighted" : "strict",
             weights, min_share, c->critical_reserve_pct, wait, queue_share,
             c->shed_queue ? "on" : "off",
             c->tenant_wake == FC_TENANT_WAKE_RR ? "rr" : "fifo",
             c->llmd_headers ? "on" : "off");
  }
  if (created || tepval->fc.cfg.max_queue_depth != old_depth) {
    uint64_t bytes = fc_queue_memory_bytes(tepval->fc.cfg.max_queue_depth);
    uint64_t node = fc_node_memory_bytes();

    if (bytes > 0 && node > 0 && bytes > node / 2) {
      log_warn("[AIGateway] %s:%u (%s) fc_max_queue_depth=%u may park up to "
               "%llu MiB of client receive buffers (about 1 MiB per waiting "
               "request), more than half of this node's %llu MiB; bound the "
               "connections with connectionLimit or LLB_PD_MAX_TOTAL_INFLIGHT",
               inet_ntoa(*(struct in_addr *)&key->xip), ntohs(key->xport),
               tepval->ephash_key, tepval->fc.cfg.max_queue_depth,
               (unsigned long long)(bytes >> 20),
               (unsigned long long)(node >> 20));
    }
  }
}

/* The connection's copies of a rule's kind and limits are those of the rule
 * its request in hand goes to. The health thread reads two of the limits. */
static void
sp_conn_follow_rule(proxy_fd_ent_t *pfe, const proxy_epval_t *pool)
{
  pfe->ai_gw_mode = pool->ai_gw_mode;
  pfe->sse_mode = pool->sse_mode;
  pfe->apikey_auth = pool->apikey_auth;
  pfe->pd_rule = pool->pd_disagg_enabled ? 1 : 0;
  pfe->backend_keepalive_sec = pool->backend_keepalive_sec;
  __atomic_store_n(&pfe->max_stream_duration_sec, pool->max_stream_duration_sec, __ATOMIC_RELAXED);
  __atomic_store_n(&pfe->inactive_timeout_sec, pool->inactive_timeout_sec, __ATOMIC_RELAXED);
}

/* The request is routed to a rule that enforces a credential, and its gate
 * ran for one that does not (0 and 2) or that asks for another kind. */
static int
sp_gate_skipped(const proxy_fd_ent_t *pfe, const proxy_epval_t *pool)
{
  return pool->apikey_auth != 0 && pool->apikey_auth != 2 &&
         pfe->apikey_auth != pool->apikey_auth;
}

/* The rule the request in hand is gated by: its own (sp_route_gate_pool). */
static proxy_epval_t *
sp_h1_rule_pool(const proxy_fd_ent_t *pfe)
{
  char host_only[256];

  if (pfe->http_hvok)
    strip_port_from_hostname(pfe->host_url, host_only, sizeof(host_only));
  return sp_route_gate_pool((proxy_map_ent_t *)pfe->head, pfe->http_hvok ? host_only : NULL,
                            pfe->http_path_ok ? pfe->request_path : "/", pfe->x_model_header,
                            pfe->json_guard_active && pfe->json_scan.model[0] ?
                            pfe->json_scan.model : pfe->prefix_key.model);
}

static int sp_answer_owed_before(proxy_fd_ent_t *pfe, uint32_t *before);
/* The same at a gate site, where the connection starts to follow that rule.
 * Not while an earlier answer is owed: that answer is read by the copies of
 * its own rule, and only what the gate runs with is noted. */
static proxy_epval_t *
sp_h1_gate_pool(proxy_fd_ent_t *pfe)
{
  proxy_epval_t *pool = sp_h1_rule_pool(pfe);
  uint32_t before;

  if (pool && sp_listener_gates_by_request((proxy_map_ent_t *)pfe->head) &&
      !sp_answer_owed_before(pfe, &before))
    sp_conn_follow_rule(pfe, pool);
  else if (pool)
    pfe->apikey_auth = pool->apikey_auth;
  /* No gate runs to replace an earlier request's tenant. */
  if (pool && !pool->ai_gw_mode && pfe->tenant_id[0] && !sp_answer_owed_before(pfe, &before))
    pfe->tenant_id[0] = '\0';
  return pool;
}

/* Dispatch has fixed the request's rule (proxy_setup_ep__) and chosen no
 * backend yet: the connection follows it. -1, the answer written, when the
 * rule enforces a credential and the request's gate did not check that kind. */
int
sp_h1_dispatch_rule(proxy_fd_ent_t *pfe, proxy_epval_t *pool)
{
  int owner = notify_owner_thr(proxy_struct->ns, pfe->fd);

  /* Not HTTP/2's, and the owner worker's only (a path set up at accept is not). */
  if (pfe->h2_session || owner < 0 || owner != notify_worker_id()) {
    log_debug("[AIGateway] fd=%d keeps its rule copies at dispatch: h2 %d, owner worker %d, on worker %d",
              pfe->fd, pfe->h2_session != NULL, owner, notify_worker_id());
    return 0;
  }
  int skipped = sp_listener_gates_by_request((proxy_map_ent_t *)pfe->head) &&
                sp_gate_skipped(pfe, pool);
  sp_conn_follow_rule(pfe, pool);
  if (!skipped)
    return 0;
  log_warn("[AIGateway] fd=%d refused 503: routed to a rule that enforces a credential "
           "(%s), gated for another", pfe->fd, pool->ephash_key);
  proxy_record_local_deny(pfe, AI_GW_STAGE_AUTH, 503, "policy_store_unavailable");
  sp_h1_send_admit_deny(pfe, AI_GW_STAGE_AUTH, 503, 5, 0, "policy_store_unavailable",
                        "the credential was not checked against the request's rule");
  pfe->lb_err_body_sent = 1;
  return -1;
}

/* The H1 side of the AI admission gate: run ai_gw_admit on the request
 * view the caller assembled, then apply the verdict to this connection.
 * Two callers share it so one policy reaches every H1 request whatever
 * its framing: handle_on_message_complete for a body the parser completed,
 * and the streamed dispatch site for a body it never will (an oversized
 * upload is forwarded from its first read, and message-complete does not
 * fire for it before dispatch).
 *
 * Returns 0 when the request may proceed (admitted, or unmetered on a
 * non-enforcing service) with the identity, model resolution, reservation
 * and upstream-hygiene switches persisted on the connection; -1 when it
 * was refused, the refusal already written and the client socket shut. */
static int
sp_h1_admit_apply(proxy_fd_ent_t *pfe, proxy_map_ent_t *hent,
                  ai_gw_req_ctx_t *req, const char *site, proxy_epval_t *pool0)
{
  char adm_svc_ident[64];
  ai_gw_admit_result_t adm;

  ai_gw_svc_ident(hent->key.xip, hent->key.xport,
                  adm_svc_ident, sizeof(adm_svc_ident));
  req->svc_ident = adm_svc_ident;
  /* Whether a network-identity binding can name this request's tenant is a
   * property of the service; with none the gate does not look for one. */
  req->netid_bound = ai_gw_netid_bound(adm_svc_ident);
  /* The interface the connection arrived on, for a binding that matches on
   * one. Read at accept while such a binding exists; a connection accepted
   * before the first one was configured is read here, once. */
  if (req->netid_bound)
    req->in_ifindex = sp_in_ifindex_cached(&pfe->l7_in_ifindex, pfe->fd,
                                           ai_gw_netid_ifmatch());
  /* The request ID exists before the gate decides, so a refusal carries the
   * same key its completion and settle would have. A client-supplied
   * X-Request-Id was adopted at header capture; anything else is minted
   * here and injected upstream at dispatch. Cleared with the rest of the
   * request state at the keep-alive boundary. */
  if (pfe->vllm_request_id[0] == '\0')
    generate_vllm_request_id(pfe, NULL, NULL);
  req->request_id = pfe->vllm_request_id;
  req->producer_id = notify_worker_id();
  ai_gw_admit(req, &adm);
  req->svc_ident = NULL;   /* borrowed from this frame */

  if (adm.verdict == AI_GW_ADMIT_UNMETERED) {
    /* Served, but neither authenticated nor attributable to a tenant.
     * Report it so the operator can see the consequence of the default
     * rather than infer it from a bill. The legacy model derivation
     * also stays in force: pfe->effective_model is deliberately not
     * written for keyless traffic. A request the gate admitted as a
     * network tenant is not this case, on any service: it comes back
     * ALLOW and takes the admitted path below, model resolution
     * included. */
    char um_vip[INET6_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &hent->key.xip, um_vip, sizeof(um_vip));
    llb_ai_record_unmetered(um_vip);
    /* Not an earlier request's tenant, unless its answer is still owed. */
    uint32_t before;
    if (!sp_answer_owed_before(pfe, &before))
      pfe->tenant_id[0] = '\0';
    return 0;
  }

  if (adm.verdict == AI_GW_ADMIT_DENY) {
    sp_h1_send_admit_deny(pfe, adm.stage, adm.http_status, adm.retry_after,
                          adm.retry_body, adm.error_code, adm.error_msg);
    switch (adm.stage) {
    case AI_GW_STAGE_CONFLICT:
      log_debug("[AIGateway] fd=%d %s model conflict: tenant=%s X-Model=%s",
               pfe->fd, site, adm.tenant_id, pfe->x_model_header);
      break;
    case AI_GW_STAGE_RATELIMIT:
      log_debug("[AIGateway] fd=%d %s rate-limited: key=%s tenant=%s error=%s retry=%d",
               pfe->fd, site, adm.key_id, adm.tenant_id, adm.error_code,
               adm.retry_after);
      break;
    case AI_GW_STAGE_RESERVE:
      log_debug("[AIGateway] fd=%d %s pre-admission denied: tenant=%s want=%u error=%s retry=%d",
               pfe->fd, site, adm.tenant_id, adm.reserved_toks,
               adm.error_code, adm.retry_after);
      break;
    default:
      if (adm.net_identity[0])
        log_debug("[AIGateway] fd=%d %s rejected: status=%d error=%s tenant=%s net_identity=%s",
                 pfe->fd, site, adm.http_status, adm.error_code,
                 adm.tenant_id, adm.net_identity);
      else
        log_debug("[AIGateway] fd=%d %s rejected: status=%d key=%.8s...",
                 pfe->fd, site, adm.http_status, pfe->x_api_key_raw);
      break;
    }
    return -1;
  }

  /* Admitted. Persist the identity for SSE token accounting and
   * metrics, the gate's model resolution for routing and
   * response-phase consumers, the token reservation for the settle
   * call, and the deciding arm's upstream-hygiene switches for
   * the dispatch-time strip/inject. */
  strncpy(pfe->tenant_id, adm.tenant_id, sizeof(pfe->tenant_id) - 1);
  pfe->tenant_id[sizeof(pfe->tenant_id) - 1] = '\0';
  strncpy(pfe->auth_user_id, adm.user_id, sizeof(pfe->auth_user_id) - 1);
  pfe->auth_user_id[sizeof(pfe->auth_user_id) - 1] = '\0';
  strncpy(pfe->auth_key_id, adm.key_id, sizeof(pfe->auth_key_id) - 1);
  pfe->auth_key_id[sizeof(pfe->auth_key_id) - 1] = '\0';
  snprintf(pfe->auth_net_identity, sizeof(pfe->auth_net_identity), "%s",
           adm.net_identity);
  pfe->auth_src = adm.auth_src;
  pfe->auth_strip_authz = (adm.auth_flags & AI_GW_AUTHF_STRIP_AUTHZ) ? 1 : 0;
  if (pfe->auth_strip_authz && pfe->auth_src != AI_GW_AUTH_SRC_BEARER)
    pfe->buf_bearer_key = 1;
  pfe->auth_fwd_identity = (adm.auth_flags & AI_GW_AUTHF_FWD_IDENTITY) ? 1 : 0;
  pfe->auth_jwt_capable = pool0 &&
    (pool0->apikey_auth == 3 || pool0->apikey_auth == 4) ? 1 : 0;
  pfe->auth_netid_fwd = adm.net_forward_identity ? 1 : 0;
  strncpy(pfe->effective_model, adm.effective_model,
          sizeof(pfe->effective_model) - 1);
  pfe->effective_model[sizeof(pfe->effective_model) - 1] = '\0';
  if (adm.res_epoch != 0) {
    pfe->usage_reserved_toks = adm.reserved_toks;
    pfe->usage_res_epoch = adm.res_epoch;
  }
  /* The class the gate found, for the queue, the response head and the
   * records. A service_tier the gate read as a hint is the gateway's, not
   * the engine's: its value becomes null, in place, before the body is
   * forwarded. req->body points into this connection's receive buffer. */
  pfe->adm_class_set = req->class_on ? 1 : 0;
  pfe->adm_priority = adm.priority;
  pfe->adm_class = adm.priority_class;
  pfe->adm_objective_denied = adm.objective_denied;
  pfe->adm_hint_not_applied = adm.hint_not_applied;
  snprintf(pfe->adm_objective, sizeof(pfe->adm_objective), "%s", adm.objective);
  snprintf(pfe->adm_objective_req, sizeof(pfe->adm_objective_req), "%s",
           adm.objective_denied ? adm.objective_requested : "");
  if (req->body &&
      (const uint8_t *)req->body >= pfe->rcvbuf &&
      (const uint8_t *)req->body + req->body_len <= pfe->rcvbuf + pfe->rcv_off) {
    if (adm.tier_consumed)
      (void)json_null_top_key((char *)(uintptr_t)req->body, req->body_len,
                              "service_tier", 12);
    /* Where the class stage ran, a client-supplied engine priority is the
     * gateway's to neutralise: the top-level `priority` is renamed in
     * place to a key no engine reads (sockproxy_native_prio.h has why it
     * is not written as 0); a nested one is no engine field and stays. The
     * header goes at dispatch (sp_native_priority_strip). */
    if (req->class_on &&
        json_rename_top_key((char *)(uintptr_t)req->body, req->body_len,
                            SP_NATIVE_PRIO_BODY_KEY,
                            sizeof(SP_NATIVE_PRIO_BODY_KEY) - 1,
                            SP_NATIVE_PRIO_RENAMED,
                            sizeof(SP_NATIVE_PRIO_RENAMED) - 1) > 0)
      sp_native_prio_note(pool0 ? &pool0->fc : NULL, adm_svc_ident, 0, 1);
  }
  return 0;
}

/* Fill the header-derived half of the gate's request view: credentials,
 * the model hint, the rule's enforcement mode, and where the request came
 * from. Body fields stay zero for the caller to set.
 *
 * All three H1 gate sites build their view here, so the refusal record
 * carries the same attribution from each of them. */
int
sp_resv_default_tokens_of(void *arg, const char *model)
{
  sp_resv_route_t *r = arg;
  char host_only[256];

  if (!r || !r->ent)
    return 0;
  if (!r->host)
    return sp_resv_default_tokens_route(r->ent, NULL, r->path, model);
  strip_port_from_hostname(r->host, host_only, sizeof(host_only));
  return sp_resv_default_tokens_route(r->ent, host_only, r->path, model);
}

int
sp_resv_objective_strict_of(void *arg, const char *model)
{
  sp_resv_route_t *r = arg;
  char host_only[256];

  if (!r || !r->ent)
    return 0;
  if (!r->host)
    return sp_resv_objective_strict_route(r->ent, NULL, r->path, model);
  strip_port_from_hostname(r->host, host_only, sizeof(host_only));
  return sp_resv_objective_strict_route(r->ent, host_only, r->path, model);
}

static void
sp_h1_admit_req_from_headers(const proxy_fd_ent_t *pfe,
                             const proxy_map_ent_t *hent,
                             ai_gw_req_ctx_t *req, sp_resv_route_t *route,
                             const proxy_epval_t *pool0)
{
  memset(req, 0, sizeof(*req));
  /* The default reservation is the routed rule's: the same host and path
   * dispatch will look the pool up by, and the model the gate resolves. */
  route->ent = (proxy_map_ent_t *)hent;
  route->host = pfe->http_hvok ? pfe->host_url : NULL;
  route->path = pfe->http_path_ok ? pfe->request_path : "/";
  req->default_tokens_of = sp_resv_default_tokens_of;
  req->default_tokens_arg = route;
  _Static_assert(sizeof(pfe->x_api_key_raw) == AI_GW_API_KEY_CAP, "key capture size");
  req->api_key = pfe->x_api_key_raw;
  req->bearer = pfe->bearer_raw;
  req->bearer_oversize = pfe->bearer_oversize;
  /* The request's rule, as its gate site read it; a rule deleted under this
   * request leaves a credential required (1), never none. */
  req->jwt_profile = pool0 ? pool0->jwt_auth_profile : "";
  req->prefix_model = pfe->prefix_key.model;
  if (pfe->json_guard_active) {
    req->parsed_body_model = pfe->json_scan.model;
    req->model_parse_result = pfe->json_scan.error;
  }
  req->hdr_model = pfe->x_model_header;
  req->class_on = ai_gw_class_on();
  req->objective_hint = pfe->obj_hint.name;
  req->objective_strict_of = sp_resv_objective_strict_of;
  req->auth_mode = pool0 ? pool0->apikey_auth : 1;
  /* The gate runs before the header splice, so a refused request normally
   * has no derived origin and proxy_origin_ip returns "" — which says "not
   * derived" and must not be read as the peer. The peer is known from
   * accept. */
  req->client_ip = pfe->l7_peer_ip;
  req->origin_ip = proxy_origin_ip(pfe);
  req->trusted_hops = (int)proxy_origin_trusted_hops(pfe);
  /* The request being admitted is the one in hand, whatever key its ID
   * is minted under afterwards: its live capture (none on a read that held
   * a second request). */
  req->corr = pfe->http_pipelined ? NULL : &pfe->http_corr.rec;   /* whole: after headers */
}

/* True when the rule's admission policy enforces a credential. Mirrors the
 * gate's own reading of the wire value: 0 and 2 are the two DECLARED
 * non-enforcing values, everything else enforces (fail-closed). */
static inline int
sp_h1_rule_enforces(const proxy_epval_t *pool0)
{
  int mode = pool0 ? pool0->apikey_auth : 1;   /* none left: fail closed */
  return mode != 0 && mode != 2;
}

/* Gate a STREAMED request before its first backend byte.
 *
 * A request whose body will be relayed rather than buffered (Content-Length
 * above the streaming threshold: any non-JSON body, or a JSON body above
 * the inspect cap) is dispatched from the read that completed its headers.
 * llhttp has not seen message-complete for it and never will before the
 * backend does, so the gate in handle_on_message_complete cannot run — on
 * an enforcing service the oversized request used to reach the backend
 * with no credential check, no model authorization and no quota claim.
 *
 * The gate runs here on what the headers and the bounded body prefix
 * provide: the credential, the model resolved from the prefix (or the
 * X-Model header), and the declared body length, which sizes the token
 * reservation in place of the messages array the prefix cannot show. A
 * non-JSON body carries no prompt, so it reserves nothing from bytes.
 *
 * Returns 0 when dispatch may proceed and -1 when the request was refused
 * (response written, socket shut). */
static int
sp_h1_pre_dispatch_admit(int fd, proxy_fd_ent_t *pfe)
{
  proxy_map_ent_t *hent = (proxy_map_ent_t *)pfe->head;
  ai_gw_req_ctx_t req;
  sp_resv_route_t route;

  proxy_epval_t *pool0 = pfe->odir == 0 ? sp_h1_gate_pool(pfe) : NULL;
  if (!pool0 || !pool0->ai_gw_mode)
    return 0;

  sp_h1_admit_req_from_headers(pfe, hent, &req, &route, pool0);
  req.prefix_only = 1;
  if (pfe->json_stream_route_pending) {
    const uint8_t *route_body = NULL;
    size_t route_body_len = 0;
    int route_body_at_limit = 0;

    if (sp_json_route_body_prefix(pfe->rcvbuf, pfe->rcv_off, &route_body,
                                  &route_body_len,
                                  &route_body_at_limit) == 0 &&
        route_body_len > 0) {
      req.body = (const char *)route_body;
      req.body_len = route_body_len;
    }
    req.declared_content_length = pfe->http_content_length;
  }

  log_debug("[AIGateway] fd=%d streamed request gated before dispatch: "
            "content_length=%zu prefix=%zu model='%s'",
            fd, pfe->http_content_length, req.body_len,
            pfe->prefix_key.model);
  return sp_h1_admit_apply(pfe, hent, &req, "streamed", pool0);
}

/* A streamed request is gated before message-complete, which is where a
 * request's response record is re-opened (handle_on_message_complete); on a
 * kept connection the latch still holds the previous request's, and a
 * refusal here would be a latched no-op. Re-opened before the gate. The
 * store cannot lose the previous response's record, pipelined or not: that
 * record is owed only while the latch reads 0, which the store leaves 0. If a
 * refusal then takes the latch first, the previous reply is never recorded,
 * and never delivered either: a streamed request cannot keep its connection
 * after a refusal (sp_h1_refusal_keeps_connection). The rest of the request's metric fields are still re-armed
 * at message-complete. */
static void
sp_h1_stream_response_rearm(proxy_fd_ent_t *pfe)
{
  if (pfe->odir == 0)
    resp_note_rearm(&pfe->metric_resp_noted);
}

/* An oversized JSON request whose top-level model did not appear inside
 * the bounded routing prefix. On an enforcing service the model is what
 * the credential is authorized against, so without it the request cannot
 * be admitted at all: the credential is still checked first (an
 * unauthenticated probe learns nothing but 401), then the request is
 * refused 413 with zero backend bytes. Non-enforcing services keep the
 * routing contract's 400 unchanged. Always ends the request: the response
 * is written and the socket shut. */
static void
sp_h1_stream_model_unresolvable(int fd, proxy_fd_ent_t *pfe)
{
  proxy_map_ent_t *hent = (proxy_map_ent_t *)pfe->head;

  proxy_epval_t *pool0 = pfe->odir == 0 ? sp_h1_gate_pool(pfe) : NULL;
  if (pool0 && pool0->ai_gw_mode && sp_h1_rule_enforces(pool0)) {
    ai_gw_req_ctx_t req;
    sp_resv_route_t route;
    char msg[128];

    sp_h1_admit_req_from_headers(pfe, hent, &req, &route, pool0);
    req.prefix_only = 1;          /* no body, no length: nothing is reserved */
    req.prefix_model = "";
    if (sp_h1_admit_apply(pfe, hent, &req, "streamed", pool0) != 0)
      return;                     /* refused on the credential/rate ladder */

    snprintf(msg, sizeof(msg),
             "model must appear within the first %u body bytes",
             SP_JSON_ROUTE_PREFIX_MAX);
    sp_h1_send_framing_deny(pfe, 413, "request_too_large_for_admission", msg);
    log_debug("[AIGateway] fd=%d streamed request refused 413: no top-level "
             "model within %u buffered body bytes (content_length=%zu)",
             fd, SP_JSON_ROUTE_PREFIX_MAX, pfe->http_content_length);
    return;
  }

  {
    static const char model_late[] = SP_MODEL_REQUIRED_EARLY_RESPONSE;
    char marked[sizeof(model_late) + SP_REFUSAL_MARK_MAX];
    size_t ml = sp_refusal_mark_splice(marked, sizeof(marked), model_late,
                                       sizeof(model_late) - 1,
                                       sp_refusal_stage_name(AI_GW_STAGE_FRAMING),
                                       SP_REFUSAL_LIVE_RID(pfe));
    proxy_note_local_refusal(pfe, 400);
    proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, 400, "model_required_early");
    if (proxy_send_local_response_and_shutdown(
            pfe, ml ? marked : model_late,
            ml ? ml : sizeof(model_late) - 1) != 0)
      log_error("[JSON_STREAM_MODEL] fd=%d failed to send "
                "complete bounded 400 response", fd);
    sp_client_refused_latch(pfe);
    log_debug("[JSON_STREAM_MODEL] fd=%d no complete top-level "
             "model within %u buffered body bytes", fd,
             SP_JSON_ROUTE_PREFIX_MAX);
  }
}

/* Explicit MCP mode validates before selecting a backend. */
static int sp_mcp_enabled(const proxy_fd_ent_t *pfe)
{
  const proxy_map_ent_t *ent = pfe ? pfe->head : NULL;
  const proxy_epval_t *pool0 = sp_pool_first(ent);
  return pfe && pfe->odir == 0 && pool0 && pool0->mcp_stateless;
}
static int sp_mcp_h1_refuse(proxy_fd_ent_t *pfe, int status)
{
  struct sp_mcp_capture *c=pfe->mcp_capture;
  size_t blen=0;
  char *body=sp_mcp_error_json(c?&c->req:NULL,status,c?c->body:NULL,c?c->len:0,&blen);
  size_t cap=blen+256+SP_REFUSAL_MARK_MAX;
  char *response=malloc(cap);
  const char *reason = status == 405 ? "Method Not Allowed" : status == 413 ? "Content Too Large" :
                       status == 503 ? "Service Unavailable" : "Bad Request";
  /* A 4xx refuses the request as framed and names its stage; the 503 is an
   * outage and names none. Both carry the request's own ID when it has one
   * (sockproxy_refusal_mark.h). Always fits `mark`. */
  char mark[SP_REFUSAL_MARK_MAX + 1] = "";
  (void)sp_refusal_mark_h1(mark, sizeof(mark),
                           status < 500 ? sp_refusal_stage_name(AI_GW_STAGE_FRAMING) : NULL,
                           SP_REFUSAL_LIVE_RID(pfe));
  int n=response ? snprintf(response,cap,
      "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
      "%s%sConnection: close\r\n\r\n%s",status,reason,blen,status==405?"Allow: POST\r\n":"",mark,body?body:""):-1;
  pfe->ai_gw_denied=1;
  pfe->lb_err_body_sent=1;
  /* Recorded by what the status means (F-20): a 4xx refuses the request as
   * framed, the 503 (no capture could be allocated) is an outage. */
  if (status >= 500)
    proxy_record_local_completion(pfe, (uint16_t)status);
  else {
    proxy_note_local_refusal(pfe, (uint16_t)status);
    proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, status,
                            sp_mcp_refusal_code(status));
  }
  if (n>0 && (size_t)n<cap) proxy_send_local_response_and_shutdown(pfe,response,(size_t)n);
  else shutdown(pfe->fd,SHUT_RDWR);
  free(response);free(body);
  return -1;
}
/* A known, bounded Content-Length can be consumed by the normal nonblocking
 * parser before closing. No synchronous drain or unbounded upload wait. For
 * oversized/ambiguous framing, keep the immediate fail-closed denial. */
static int sp_mcp_h1_header_refuse(proxy_fd_ent_t *pfe,int status)
{
  if (pfe->mcp_capture && pfe->http_content_length<=SP_MCP_PROXY_BODY_MAX) {
    pfe->mcp_capture->refusal_status=status;
    return proxy_send_local_100_continue(pfe);
  }
  return sp_mcp_h1_refuse(pfe,status);
}
static int
sp_h1_json_refuse(proxy_fd_ent_t *pfe, const char *code)
{
  if (pfe->ai_gw_denied)
    return -1;
  if (pfe->json_guard_streaming) {
    snprintf(pfe->vllm_request_id, sizeof(pfe->vllm_request_id), "%s", pfe->resp_request_id);
    snprintf(pfe->prefix_key.model, sizeof(pfe->prefix_key.model), "%s", pfe->json_scan.model);
  }
  if (!pfe->vllm_request_id[0])
    generate_vllm_request_id(pfe, NULL, NULL);
  for (int i = 0; i < pfe->n_rfd; i++) {
    if (pfe->rfd[i] > 0) {
      struct linger reset = { .l_onoff = 1, .l_linger = 0 };
      setsockopt(pfe->rfd[i], SOL_SOCKET, SO_LINGER, &reset, sizeof(reset));
    }
  }
  /* The stream was policy-admitted before its tail was known. Return its
   * unused claim without a response settlement: this request is refused. */
  if (pfe->usage_reserved_toks) {
    char svc_ident[64];
    proxy_pfe_svc_ident(pfe, svc_ident, sizeof(svc_ident));
    llb_ai_token_quota_release(pfe->tenant_id, (char *)proxy_effective_model(pfe),
                              pfe->auth_user_id, pfe->auth_key_id, svc_ident,
                              (int)pfe->usage_reserved_toks, pfe->usage_res_epoch);
    pfe->usage_reserved_toks = 0;
    pfe->usage_res_epoch = 0;
  }
  proxy_release_rfd_ctx(pfe);
  pfe->ai_gw_denied = 1;
  pfe->lb_err_body_sent = 1;
  {
    const char *msg = strcmp(code, "invalid_model_field") == 0 ?
      "model must be a JSON string of at most 127 bytes" :
      strcmp(code, "header_name_too_long") == 0 ?
      "a header name is longer than the gateway reads" :
      strcmp(code, "duplicate_host") == 0 || strcmp(code, "empty_host") == 0 ?
      "a request carries one Host header, with a value" :
      "ambiguous or invalid JSON request";

    if (pfe->json_guard_streaming) {
      /* The body was relayed to a backend as it arrived and only its tail
       * was held: this refusal comes after request bytes reached that
       * backend (its leg is reset above). The deny record is the same, at
       * FRAMING; the answer names no stage, which is for a request no
       * backend saw, and carries the request's ID, restored to the live
       * field above (sockproxy_refusal_mark.h). */
      proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, 400, code);
      sp_h1_send_admit_deny(pfe, AI_GW_STAGE_NONE, 400, 0, 0, code, msg);
    } else {
      sp_h1_send_framing_deny(pfe, 400, code, msg);
    }
  }
  return -1;
}

static int
sp_h1_json_scan_result(proxy_fd_ent_t *pfe, int rc)
{
  if (!rc)
    return 0;
  const char *code = rc == SP_JSON_DUPLICATE_MODEL ? "duplicate_model_field" :
                     rc == SP_JSON_DUPLICATE_USER ? "duplicate_user_field" :
                     rc == SP_JSON_INVALID_MODEL ? "invalid_model_field" : "invalid_json_body";
  return sp_h1_json_refuse(pfe, code);
}

static int
sp_h1_json_chunk_header(llhttp_t *parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings->uarg;
  if (pfe->json_guard_active && parser->content_length == 0)
    return sp_h1_json_scan_result(pfe, sp_json_scan_finish(&pfe->json_scan));
  return 0;
}

static int sp_mcp_h1_body(llhttp_t *parser, const char *at, size_t len)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings ? settings->uarg : NULL;
  if (!sp_mcp_enabled(pfe)) {
    if (pfe->json_guard_active) {
      int rc = sp_json_scan_feed(&pfe->json_scan, at, len);
      if (rc == SP_JSON_NOT_OBJECT) {
        pfe->json_guard_active = 0; /* ordinary JSON arrays/scalars retain their relay path */
        return 0;
      }
      return sp_h1_json_scan_result(pfe, rc);
    }
    return 0;
  }
  int status = sp_mcp_capture_body(pfe->mcp_capture, at, len);
  return status ? sp_mcp_h1_refuse(pfe, status) : 0;
}
static int sp_mcp_h1_headers(proxy_fd_ent_t *pfe, llhttp_t *parser)
{
  struct phr_header headers[256];
  size_t nh = sizeof(headers)/sizeof(headers[0]), ml, pl;
  const char *method, *path; int minor;
  if (!pfe->mcp_capture) {
    pfe->mcp_capture = calloc(1, sizeof(*pfe->mcp_capture));
    if (!pfe->mcp_capture) return sp_mcp_h1_header_refuse(pfe, 503);
  }
  sp_mcp_capture_reset(pfe->mcp_capture);
  if (parser->method != HTTP_POST) return sp_mcp_h1_header_refuse(pfe, 405);
  if (pfe->http_content_length > SP_MCP_PROXY_BODY_MAX) return sp_mcp_h1_header_refuse(pfe, 413);
  int off = phr_parse_request((const char *)pfe->rcvbuf, pfe->rcv_off,
      &method, &ml, &path, &pl, &minor, headers, &nh, 0);
  if (off < 0 || (size_t)off > 128U*1024U) return sp_mcp_h1_header_refuse(pfe, 400);
  if (pl >= sizeof(pfe->url_path)) return sp_mcp_h1_header_refuse(pfe, 413);
  memcpy(pfe->url_path,path,pl); pfe->url_path[pl]=0;
  size_t path_len=0;
  while (path_len<pl && path[path_len]!='?') path_len++;
  if (path_len>=sizeof(pfe->request_path)) return sp_mcp_h1_header_refuse(pfe, 413);
  memcpy(pfe->request_path,path,path_len); pfe->request_path[path_len]=0;
  pfe->http_path_ok=pfe->http_is_post=1;
  pfe->host_url[0]=0;
  unsigned host_count=0;
  /* Full fields avoid split llhttp name/value callbacks and prefix matches. */
  pfe->n_l7_headers = 0;
  struct sp_mcp_media media = {0};
  proxy_map_ent_t *head = pfe->head;
  for (size_t i=0; i<nh; i++) {
    if (!headers[i].name) return sp_mcp_h1_header_refuse(pfe, 400);
    /* MCP-Name is validated and normalized after decoding the full body;
     * its encoded wire value may be longer than its representable L7 value. */
    int mirrored_name=headers[i].name_len==8 &&
      !strncasecmp(headers[i].name,"mcp-name",8);
    int used=l7_mcp_header_used(head,headers[i].name,headers[i].name_len);
    if (used &&
        (headers[i].name_len>=L7_HDR_NAME_MAX ||
         (!mirrored_name && headers[i].value_len>=L7_HDR_VALUE_MAX)))
      return sp_mcp_h1_header_refuse(pfe,413);
    if (headers[i].name_len==4 && !strncasecmp(headers[i].name,"host",4)) {
      if (++host_count!=1 || !headers[i].value_len || headers[i].value_len>=sizeof(pfe->host_url))
        return sp_mcp_h1_header_refuse(pfe,400);
      memcpy(pfe->host_url,headers[i].value,headers[i].value_len);
      pfe->host_url[headers[i].value_len]=0;
    }
    sp_mcp_media_header(&media, headers[i].name, headers[i].name_len, headers[i].value, headers[i].value_len);
    sp_mcp_header(&pfe->mcp_capture->req, headers[i].name, headers[i].name_len,
                  headers[i].value, headers[i].value_len);
    if (used) {
      if (pfe->n_l7_headers>=L7_MAX_CAPTURED_HEADERS) return sp_mcp_h1_header_refuse(pfe,413);
      l7_store_header_n(pfe, NULL, headers[i].name, headers[i].name_len,
                        headers[i].value, headers[i].value_len);
    }
  }
  if (host_count!=1 || !sp_mcp_media_valid(&media)) return sp_mcp_h1_header_refuse(pfe, 400);
  pfe->http_hok=pfe->http_hvok=1;
  if (pfe->mcp_capture->req.error) return sp_mcp_h1_header_refuse(pfe, pfe->mcp_capture->req.error);
  /* The body is withheld for validation; unblock Expect clients locally. */
  return proxy_send_local_100_continue(pfe);
}
static int sp_mcp_h1_complete(proxy_fd_ent_t *pfe, llhttp_t *parser)
{
  struct sp_mcp_capture *c = pfe->mcp_capture;
  if (!c) return sp_mcp_h1_refuse(pfe, 400);
  if (c->refusal_status) return sp_mcp_h1_refuse(pfe,c->refusal_status);
  int status = sp_mcp_validate(&c->req, llhttp_method_name(parser->method), c->body, c->len);
  if (status) return sp_mcp_h1_refuse(pfe, status);
  proxy_map_ent_t *ent = pfe->head;
  if (l7_policy_on(ent)) {
    int name_used=l7_mcp_header_used(ent,"mcp-name",8);
    if (name_used && (c->req.name_len >= L7_HDR_VALUE_MAX || memchr(c->req.name, 0, c->req.name_len)))
      return sp_mcp_h1_refuse(pfe, 413);
    int method_found=!l7_mcp_header_used(ent,"mcp-method",10), name_found=!name_used || !c->req.name_seen;
    for (uint16_t i=0; i<pfe->n_l7_headers; i++) {
      if (!strcasecmp(pfe->l7_headers[i].name, "mcp-method")) method_found=1;
      if (!strcasecmp(pfe->l7_headers[i].name, "mcp-name")) {
        memcpy(pfe->l7_headers[i].value, c->req.name, c->req.name_len);
        pfe->l7_headers[i].value[c->req.name_len]=0; name_found=1;
      }
    }
    if (!method_found || !name_found) return sp_mcp_h1_refuse(pfe, 413);
  }
  pfe->has_conv_id = pfe->has_custom_session_header = pfe->has_user_id = 0;
  atomic_store_explicit(&pfe->mcp_inflight, 1, memory_order_release);
  return 0;
}

static int sp_answer_owed_unsent(proxy_fd_ent_t *pfe, uint32_t held, uint32_t *before);
static int sp_l7_end_owed(proxy_fd_ent_t *pfe, uint32_t fwd);

/* HTTP/1.1 keep-alive routing (sockproxy_ep.c). Declared here, its one
 * caller, rather than in sockproxy_ep.h. */
int sp_route_keepalive_moves(proxy_fd_ent_t *pfe, proxy_map_ent_t *node);

/* Whether a rule that declares api_key_auth takes one request a read. A read
 * with several requests is served only where no header is set or removed by a
 * single request's verdict. Whoever adds such a header edit adds its term
 * here, or applies the edit to every head of the read. The terms: a
 * prefill/decode rule (sp_pd_multi_read), a rule that takes a JWT, one that
 * forwards network identity, one with fc_llmd_headers on, and an AI-gateway
 * rule while the class stage is on. A rule that declares nothing is not
 * asked. */
static int
sp_rule_one_request_a_read(proxy_map_ent_t *node)
{
  const proxy_epval_t *pool0 = sp_pool_first(node);

  if (!pool0 || !ai_security_should_strip_api_key(pool0->apikey_auth))
    return 0;
  return pool0->pd_disagg_enabled ||
         pool0->apikey_auth == 3 || pool0->apikey_auth == 4 ||
         proxy_svc_forwards_netid(node) ||
         pool0->fc.cfg.llmd_headers ||
         (pool0->ai_gw_mode && ai_gw_class_on());
}

/* Whether a read carrying more than one request is refused on this listener:
 * one with an L7 policy, or, before a protocol switch, one whose rules route
 * each request by its host, path or model, or one whose rule takes one
 * request a read. On any other rule each request of the read is checked on
 * its own before the read is forwarded. The first rule's declaration is the
 * listener's: with a second rule the listener routes by request. */
static int
sp_multi_read_refused(proxy_map_ent_t *node, int h1_switched)
{
  return l7_policy_on(node) ||
         (!h1_switched && (sp_listener_routes_by_request(node) ||
                           sp_rule_one_request_a_read(node)));
}

/* A request head the gateway does not read as sent (a header name longer
 * than it keeps, a second or an empty Host): refused 400 before any byte of
 * it is relayed, and the connection closed. With an earlier request's answer
 * still owed, or its bytes still queued for the client, a status written now
 * would land inside that answer: nothing is written, and the connection ends
 * as it does when a policy answers a request then (sp_l7_end_owed). */
static int
sp_h1_head_refuse(proxy_fd_ent_t *pfe, const char *code)
{
  uint32_t before;

  if (sp_answer_owed_unsent(pfe, pfe->buf_reqs_done + !pfe->creq_blk.open, &before)) {
    log_debug("[H1_HEAD_REFUSE] fd=%d %s while an answer is owed: nothing written, "
              "the connection ends", pfe->fd, code);
    (void)sp_l7_end_owed(pfe, before);
    return -1;
  }
  return sp_mcp_enabled(pfe) ? sp_mcp_h1_refuse(pfe, 400) : sp_h1_json_refuse(pfe, code);
}

static int
handle_on_headers_complete(llhttp_t* parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings ? settings->uarg : NULL;

  if (!pfe) {
    return 0;
  }
  /* The whole header block (through its CRLF CRLF) has been parsed. This is
   * the only writer of http_hdrs_done; the header-completion deadline reads
   * it. http_hok cannot stand in for it: it flips on the first "Host:" name,
   * which is the first line every HTTP/1.1 client -- and every slowloris --
   * sends. */
  if (pfe->odir == 0) {
    sp_hdr_disarm(&pfe->l7_hdr);   /* the block is complete, whatever the parse returns */
    pfe->http_corr_whole = 1;      /* every header line has reached the capture */
    pfe->http_content_length = (parser->flags & F_CONTENT_LENGTH) ?
                              parser->content_length : 0;
  }
  pfe->http_hdrs_done = 1;
  if (pfe->odir == 0 && pfe->host_lines == 1 && !pfe->host_val)
    return sp_h1_head_refuse(pfe, "empty_host");
  if (pfe->odir == 0 && pfe->http_content_type_count > 1 && !sp_mcp_enabled(pfe))
    return sp_h1_json_refuse(pfe, "duplicate_content_type");
  pfe->json_guard_chunked = (parser->flags & F_CHUNKED) != 0;
  /* A JSON or form body is read for a model only where the request's rule
   * routes by what it holds. A build with a body scanner compiled
   * in goes on reading every body. */
#if !defined(HAVE_PII_DETECTION) && !defined(HAVE_LLAMAFIREWALL)
  if (pfe->odir == 0 && pfe->http_body_media && pfe->head) {
    char host[256];

    if (pfe->http_hvok)
      strip_port_from_hostname(pfe->host_url, host, sizeof(host));
    pfe->body_pass = !sp_route_reads_body((proxy_map_ent_t *)pfe->head, pfe->http_hvok ? host : NULL,
                                          pfe->http_path_ok ? pfe->request_path : "/");
  }
#endif
  if (pfe->odir == 0 && (pfe->http_body_media & SP_H1_MEDIA_JSON) &&
      !sp_mcp_enabled(pfe) && !pfe->body_pass &&
      (pfe->http_content_length || pfe->json_guard_chunked))
    pfe->json_guard_active = 1;
  if (sp_mcp_enabled(pfe)) return sp_mcp_h1_headers(pfe, parser);
  return 0;                          /* 0: parse the body that follows */
}

/* A body whose type is not read is relayed as it comes above this length and
 * held whole up to it: asked by the read path and by the gate. */
#define SP_H1_BODY_STREAMS(pfe) ((pfe)->http_content_length > 64 * 1024)

/* The body of the complete request in rcvbuf; NULL when it has none. */
static const char *
sp_h1_buffered_body(const proxy_fd_ent_t *pfe, size_t *len)
{
  const uint8_t *end = pfe->http_content_length > 0 && pfe->rcv_off > 4 ?
                       memmem(pfe->rcvbuf, pfe->rcv_off, "\r\n\r\n", 4) : NULL;

  *len = end ? pfe->rcv_off - (size_t)(end + 4 - pfe->rcvbuf) : 0;
  return end ? (const char *)(end + 4) : NULL;
}

int
handle_on_message_complete(llhttp_t* parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe;

  pfe = settings->uarg;
  assert(pfe);

  /* Later pipelined headers may replace the live captures. Retain the first
   * message's framing for the native P/D body check, without skipping any
   * per-request authentication, quota or capacity reset. */
  if (pfe->odir == 0 && !pfe->http_pipelined) {
    pfe->http_first_content_length = pfe->http_content_length;
    pfe->http_first_body_media = pfe->http_body_media;
    pfe->http_first_chunked = pfe->json_guard_chunked;
  }
  if (pfe->odir == 0)
    pfe->buf_reqs_done++;
  pfe->http_pok = 1;
  pfe->http_body_complete = 1;
  if (pfe->json_guard_active &&
      sp_h1_json_scan_result(pfe, sp_json_scan_finish(&pfe->json_scan)))
    return -1;
  /* A streamed body (a JSON body under the guard, or a chunked body that
   * needs no inspection) was admitted and dispatched at its headers. Its end
   * is found here; the read path relays up to it and parses what follows as
   * the next request. */
  if (pfe->json_guard_streaming)
    return HPE_PAUSED;
  if (sp_mcp_enabled(pfe) && sp_mcp_h1_complete(pfe, parser)) return -1;
  // L7 Metrics: capture request start timestamp for TTFB. Kept independent of
  // HAVE_HTTP_TRACE — the metric_* fields and record_latency_sample() are always
  // compiled (see sockproxy.h "L7 Metrics (independent of Jaeger tracing)"), so
  // the TTFB histogram must record in default builds like the status counters do.
  if (pfe->odir == 0) {
    pfe->metric_req_start_ns = get_timestamp_ns();
    pfe->metric_response_status = 0;
    pfe->metric_ai_recorded = 0;   // re-arm per request (keep-alive connection reuse)
    resp_note_rearm(&pfe->metric_resp_noted);
  }

  // AI Gateway: Enforce X-Api-Key validation and per-key / per-tenant RPS limits.
  // Applied only to inbound client requests (odir==0) on AI Gateway connections
  // (i.e., when ai_gw_mode==1, set by SSEMode or PDDisaggMode on the service rule).
  if (pfe->odir == 0 && pfe->head) {
    proxy_map_ent_t *hent = (proxy_map_ent_t *)pfe->head;
    size_t gate_body_len = 0;
    const char *gate_body = NULL;

    /* A body sent without a JSON type names its model for the gate as it does
     * for dispatch, which reads it from the same bodies (extract_llm_prefix):
     * a form, and any other type up to the size that is streamed. */
    if (!pfe->json_guard_active && !pfe->body_pass && !sp_mcp_enabled(pfe) &&
        (pfe->http_body_media || !SP_H1_BODY_STREAMS(pfe)) &&
        sp_listener_gates_by_request(hent)) {
      gate_body = sp_h1_buffered_body(pfe, &gate_body_len);
      (void)extract_model_field(gate_body, gate_body_len, pfe->prefix_key.model,
                                sizeof(pfe->prefix_key.model));
    }
    proxy_epval_t *pool0 = sp_h1_gate_pool(pfe);
    if (pool0 && pool0->ai_gw_mode) {
      /* The body feeds the gate's body-first model resolution and the
       * pre-admission token reservation. */
      if (!gate_body)
        gate_body = sp_h1_buffered_body(pfe, &gate_body_len);

      /* One gate, shared across protocol parsers: every policy decision --
       * enforcement mode, credential validation, the body-first effective
       * model and its conflict rule, RPS, token reservation -- lives in
       * ai_gw_admit (sockproxy_ai_admit.c). The H1 response emission and
       * the pfe wiring live in sp_h1_admit_apply, shared with the streamed
       * dispatch site so a body this parser never completes is gated by
       * the same code. */
      ai_gw_req_ctx_t adm_req;
      sp_resv_route_t adm_route;
      sp_h1_admit_req_from_headers(pfe, hent, &adm_req, &adm_route, pool0);
      adm_req.body = gate_body;
      adm_req.body_len = gate_body_len;
      if (sp_h1_admit_apply(pfe, hent, &adm_req, "complete", pool0) != 0) {
        /* Deny: stop the parser. A bare `return` here once left an
         * INDETERMINATE errno for llhttp_execute, and whenever the garbage
         * value happened to be 0 a rejected request went to the backend
         * anyway; -1 is the documented callback error value. The flag is
         * the second half of that fix: -1 surfaces as a PARSE error, whose
         * fallback branch relays the buffer raw -- the flag lets the read
         * loop tell a policy denial from malformed traffic. */
        pfe->ai_gw_denied = 1;
        return -1;
      }
    }
  }

#ifdef HAVE_PII_DETECTION
  // Perform PII scanning and store masked result for deferred application
  // SAFE: We scan and store the result, but DON'T modify rcvbuf until proxy_try_epxmit()
  presidio_config_shm_t *pii_cfg = presidio_config_get();
  if (pii_cfg && pii_cfg->enabled && pfe->http_content_length > 0 && pfe->rcv_off > 0) {
    if (pfe->http_content_length >= pii_cfg->min_body_size &&
        pfe->http_content_length <= pii_cfg->max_body_size) {

      // Find body start
      const char *body_start = NULL;
      size_t body_len = 0;
      for (size_t i = 0; i < pfe->rcv_off - 3; i++) {
        if (pfe->rcvbuf[i] == '\r' && pfe->rcvbuf[i+1] == '\n' &&
            pfe->rcvbuf[i+2] == '\r' && pfe->rcvbuf[i+3] == '\n') {
          body_start = (const char *)(pfe->rcvbuf + i + 4);
          body_len = pfe->rcv_off - (i + 4);
          break;
        }
      }

      if (body_start && body_len > 0) {
        // Check URL patterns
        int should_scan = 1;
        if (pii_cfg->num_url_patterns > 0 && pfe->request_path[0] != '\0') {
          should_scan = 0;
          for (int i = 0; i < pii_cfg->num_url_patterns; i++) {
            if (fnmatch(pii_cfg->url_patterns[i].pattern, pfe->request_path, FNM_PATHNAME) == 0) {
              should_scan = !pii_cfg->url_patterns[i].is_exclude;
              break;
            }
          }
        }

        if (should_scan && presidio_is_initialized()) {
          int is_json = pfe->http_body_media & SP_H1_MEDIA_JSON;

          // Scan with Presidio (JSON-aware or text mode)
          presidio_operators_t ops = {0};
          ops.default_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.default_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.default_op.params) - 1);

          // Set entity-specific operators (required for structured anonymization)
          ops.email_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.email_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.email_op.params) - 1);

          ops.ssn_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.ssn_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.ssn_op.params) - 1);

          ops.credit_card_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.credit_card_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.credit_card_op.params) - 1);

          ops.phone_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.phone_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.phone_op.params) - 1);

          ops.person_op.type = PRESIDIO_OP_REPLACE;
          strncpy(ops.person_op.params, "{\"new_value\":\"***PII***\"}",
                  sizeof(ops.person_op.params) - 1);

          pii_scan_result_v2_t *scan_result_v2 = NULL;
          int scan_rc;

          if (is_json && presidio_json_enabled()) {
            // JSON-aware anonymization
            log_debug("[PII_JSON] Using JSON mode for request");
            scan_rc = presidio_anonymize_json(body_start, body_len, &ops, &scan_result_v2);
          } else {
            // Text-based anonymization (existing)
            scan_rc = presidio_scan_v2(body_start, body_len, &ops, &scan_result_v2);
          }

          if (scan_rc == 0 && scan_result_v2 && scan_result_v2->anonymized_text &&
              scan_result_v2->anonymized_len > 0) {

            log_info("[PII_DETECTED] fd=%d path=%s entities=%d",
                    pfe->fd, pfe->request_path, scan_result_v2->entity_count);

#ifdef HAVE_PROXY_EXTRA_DEBUG
            // Show original body preview (first 200 chars)
            char orig_preview[201];
            size_t orig_preview_len = body_len > 200 ? 200 : body_len;
            memcpy(orig_preview, body_start, orig_preview_len);
            orig_preview[orig_preview_len] = '\0';
            log_debug("[PII_ORIGINAL] fd=%d: Original body (first 200): %s",
                     pfe->fd, orig_preview);

            // Show masked body preview (first 200 chars)
            char masked_preview[201];
            size_t masked_preview_len = scan_result_v2->anonymized_len > 200 ? 200 : scan_result_v2->anonymized_len;
            memcpy(masked_preview, scan_result_v2->anonymized_text, masked_preview_len);
            masked_preview[masked_preview_len] = '\0';
            log_debug("[PII_MASKED] fd=%d: Masked body (first 200): %s",
                     pfe->fd, masked_preview);
#endif

            // Store masked text for deferred application
            if (pii_cfg->mode != PRESIDIO_MODE_DETECT_ONLY) {
              pfe->pii_masked_text = malloc(scan_result_v2->anonymized_len + 1);
              if (pfe->pii_masked_text) {
                memcpy(pfe->pii_masked_text, scan_result_v2->anonymized_text,
                       scan_result_v2->anonymized_len);
                pfe->pii_masked_text[scan_result_v2->anonymized_len] = '\0';
                pfe->pii_masked_len = scan_result_v2->anonymized_len;
                pfe->pii_needs_masking = 1;

                log_debug("[PII_DEFERRED] fd=%d: Stored masked text %zu→%zu bytes",
                        pfe->fd, body_len, pfe->pii_masked_len);
              }
            }
          }

          if (scan_result_v2) {
            presidio_free_result_v2(scan_result_v2);
          }
        }
      }
    }
  }
#endif

#ifdef HAVE_LLAMAFIREWALL
  // LlamaFirewall AI Security Scanning - AFTER Presidio PII masking
  // Purpose: Scan for security threats (injection attacks, jailbreaks) in PII-safe content
  // Architecture: Presidio masks PII → LlamaFirewall blocks attacks → Backend processes safe content

  // DEBUG: Log scanning entry conditions
  int lf_initialized = llamafirewall_is_initialized();
  log_debug("[LlamaFirewall-DEBUG] Scan check: fd=%d initialized=%d content_len=%d rcv_off=%d",
            pfe->fd, lf_initialized, pfe->http_content_length, pfe->rcv_off);

  if (lf_initialized && pfe->http_content_length > 0 && pfe->rcv_off > 0) {
    // Determine which content to scan: PII-masked (preferred) or original
    const char *scan_content = NULL;
    size_t scan_len = 0;
    int scanning_masked_content = 0;

    // Priority 1: Use Presidio-masked content if available
    if (pfe->pii_needs_masking && pfe->pii_masked_text && pfe->pii_masked_len > 0) {
      scan_content = pfe->pii_masked_text;
      scan_len = pfe->pii_masked_len;
      scanning_masked_content = 1;
      log_debug("[LlamaFirewall] Scanning PII-masked content (%zu bytes)", scan_len);
    } else {
      // Priority 2: Fall back to original content if no PII masking occurred
      const char *body_start = NULL;
      size_t body_len = 0;
      for (size_t i = 0; i < pfe->rcv_off - 3; i++) {
        if (pfe->rcvbuf[i] == '\r' && pfe->rcvbuf[i+1] == '\n' &&
            pfe->rcvbuf[i+2] == '\r' && pfe->rcvbuf[i+3] == '\n') {
          body_start = (const char *)&pfe->rcvbuf[i + 4];
          body_len = pfe->rcv_off - (i + 4);
          break;
        }
      }

      if (body_start && body_len > 0) {
        scan_content = body_start;
        scan_len = body_len;
        log_debug("[LlamaFirewall] Scanning original content (%zu bytes, no PII detected)", scan_len);
      }
    }

    if (scan_content && scan_len > 0) {
      // Scan for security threats
      security_scan_result_t scan_result = {0};

      // Use request_path (HTTP path) and HTTP method from parser
      uint8_t http_method = llhttp_get_method(&pfe->parser);
      const char *method = llhttp_method_name(http_method);
      const char *path = pfe->request_path[0] != '\0' ? pfe->request_path : "/";

      int scan_rc = sockproxy_llamafirewall_scan_request(method, path, scan_content, &scan_result);

      if (scan_rc == 0) {
        if (sockproxy_llamafirewall_should_block(&scan_result)) {
          log_info("[LlamaFirewall] BLOCKED: fd=%d path=%s decision=%s score=%.2f masked=%d reason=%s",
                  pfe->fd, path, sockproxy_llamafirewall_decision_str(scan_result.decision),
                  scan_result.score, scanning_masked_content,
                  scan_result.reason ? scan_result.reason : "N/A");

          // Send 403 Forbidden response and close connection
          const char *block_response =
            "HTTP/1.1 403 Forbidden\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n"
            "X-LlamaFirewall-Decision: BLOCK\r\n"
            "\r\n"
            "{\"error\":\"Request blocked by LlamaFirewall\",\"reason\":\"Security threat detected\"}\r\n";

          size_t response_len = strlen(block_response);
          /* A refusal before any backend was chosen, recorded as every
           * answer the gateway writes itself, at its own stage. */
          proxy_note_local_refusal(pfe, 403);
          proxy_record_local_deny(pfe, AI_GW_STAGE_SECURITY, 403, "llamafirewall_block");
          ssize_t sent = sp_raw_refusal_write(pfe, block_response, response_len,
                                              MSG_NOSIGNAL, AI_GW_STAGE_SECURITY);

          if (sent > 0) {
            log_info("[LlamaFirewall] Sent 403 response: fd=%d sent=%zd bytes", pfe->fd, sent);
          } else {
            log_error("[LlamaFirewall] Failed to send 403 response: fd=%d error=%s",
                     pfe->fd, strerror(errno));
          }

          // Close the connection immediately
          shutdown(pfe->fd, SHUT_RDWR);

          // Free allocated memory before returning
          sockproxy_llamafirewall_free_result(&scan_result);
          /* Same indeterminate-return hazard as the AI gate above. */
          return -1;  // Don't process this request further
        } else {
          log_debug("[LlamaFirewall] ALLOWED: fd=%d path=%s score=%.2f masked=%d",
                   pfe->fd, path, scan_result.score, scanning_masked_content);
        }
      } else {
        log_debug("[LlamaFirewall] Scan error: fd=%d path=%s error=%s",
                 pfe->fd, path, scan_result.error_msg);
      }

      // Free allocated memory
      sockproxy_llamafirewall_free_result(&scan_result);
    }
  }
#endif

#ifdef HAVE_HTTP_TRACE
  // CRITICAL: Only perform deep inspection if tracing is dynamically enabled
  // This check prevents performance overhead when tracing is disabled via API
  // (curl -X POST http://localhost:11111/netlox/v1/config/trace/enable)
  // CRITICAL FIX: Declare catalog_id OUTSIDE if block (needed for defer_req_start logic)
  uint16_t catalog_id = 0;
  if (is_tracing_enabled()) {
    // Look up catalog_id from proxy entry BEFORE emitting REQ_START
    // This ensures body capture can be triggered if catalog matches
    catalog_id = pfe->catalog_id;

    // If catalog_id not set yet, try to get it from proxy entry now
    if (catalog_id == 0 && pfe->request_path[0] != '\0' && pfe->head != NULL) {
      proxy_map_ent_t *ent = (proxy_map_ent_t *)pfe->head;
      if (ent->catalog_id > 0) {
        catalog_id = ent->catalog_id;
        pfe->catalog_id = catalog_id;
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[CATALOG_EARLY_SET] Set pfe->catalog_id=%d from proxy entry before REQ_START", catalog_id);
#endif
      }
    }

    // Step 2: Sampling decision
    int should_sample = 0;
    int body_captured = 0;
    if (catalog_id > 0) {
      should_sample = lxb_should_sample(catalog_id);
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[HTTP_TRACE] Sampling decision: catalog_id=%d should_sample=%d sample_rate=%d%%",
                catalog_id, should_sample, g_catalog_sample_rates[catalog_id]);
#endif

      // Step 3: Body capture (if sampled and body exists in rcvbuf)
      if (should_sample && pfe->http_content_length > 0 && pfe->rcv_off > 0) {
        // Find body start by searching for "\r\n\r\n" (end of headers)
        const char *body_start = NULL;
        size_t body_len = 0;

        for (size_t i = 0; i < pfe->rcv_off - 3; i++) {
          if (pfe->rcvbuf[i] == '\r' && pfe->rcvbuf[i+1] == '\n' &&
              pfe->rcvbuf[i+2] == '\r' && pfe->rcvbuf[i+3] == '\n') {
            body_start = (const char *)(pfe->rcvbuf + i + 4);
            body_len = pfe->rcv_off - (i + 4);
            break;
          }
        }

        if (body_start && body_len > 0) {
          // Generate root_span_id BEFORE body capture to avoid filename collision
          // (Multiple concurrent requests would all use 0000000000000000 otherwise)
          if (pfe->root_span_id == 0) {
            pfe->root_span_id = lxb_gen_span_id();
          }

          char filename[32];
          snprintf(filename, sizeof(filename), "lxb-body-%016lx.json", pfe->root_span_id);

          int result = lxb_capture_body_to_tmpfs(
            pfe->trace_id_hi,
            pfe->root_span_id,
            body_start,
            body_len,
            catalog_id
          );

          if (result >= 0) {
            strncpy(pfe->body_file_path, filename, sizeof(pfe->body_file_path) - 1);
            pfe->body_file_path[sizeof(pfe->body_file_path) - 1] = '\0';
            pfe->has_body_file = 1;
            body_captured = 1;
          }

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[HTTP_TRACE] Body captured from rcvbuf: path=/dev/shm/%s size=%zu result=%d",
                    filename, body_len, result);
#endif
        }
      }  // End of should_sample && content_length check

#ifdef HAVE_PROXY_EXTRA_DEBUG
      // Debug log to show the sampling/capture decision
      log_debug("[TRACE_EVENT_REQ_START] fd=%d odir=%d | "
                "catalog_id=%d sampled=%d body_captured=%d | "
                "proxy_mode=%s ssl=%p ktls=%d",
                pfe->fd, pfe->odir, catalog_id, should_sample, body_captured,
                pfe->ssl ? (pfe->ktls_enabled ? "HTTPS(kTLS)" : "HTTPS") : "HTTP",
                pfe->ssl, pfe->ktls_enabled);
#endif
    }  // End of catalog_id > 0 check
  }  // End of is_tracing_enabled() check

  // Emit REQ_START event (HTTP request headers complete)
  // Body capture happens best-effort from cache before this point
  emit_trace_event(pfe, LXB_EVENT_REQ_START, 0);
#endif

  /* P/D prefill completion detection (backend response complete, odir==1).
   * Body rewriting for client requests (odir==0) is handled AFTER setup_proxy_path()
   * in proxy_try_read() because pfe->epv is not yet set at this point. */
  if (pfe->odir == 1 && pfe->rfd_ent[0]) {
      proxy_fd_ent_t *client_pfe = pfe->rfd_ent[0];
      if (client_pfe->pd_phase == PD_PHASE_PREFILL_WAITING) {
        client_pfe->pd_phase = PD_PHASE_PREFILL_DONE;
        log_debug("Prefill complete — client_fd=%d backend_fd=%d "
                 "resp_len=%zu",
                 client_pfe->fd, pfe->fd, client_pfe->pd_prefill_resp_len);

        /* Trigger decode phase — connect to decode EP and send request */
        int dec_rc = pd_initiate_decode(client_pfe);
        if (dec_rc == PD_DECODE_ANSWERED) {
          /* Answered from the prefill leg: record the request here. */
          PROXY_ENT_LOCK(client_pfe);
          proxy_ai_record_completion(client_pfe);
          PROXY_ENT_UNLOCK(client_pfe);
        } else if (dec_rc < 0) {
          log_error("Failed to initiate decode — client_fd=%d",
                    client_pfe->fd);
          atomic_fetch_add(&global_stats.pd_decode_ep_died, 1);
          /* Record P/D decode failure metrics before cleanup */
          {
            const char *pd_dec_model = proxy_effective_model(client_pfe);
            int64_t d_prefill_ms = 0;
            if (client_pfe->pd_prefill_start_ns > 0 &&
                client_pfe->pd_decode_start_ns > 0) {
              d_prefill_ms = (int64_t)((client_pfe->pd_decode_start_ns -
                                        client_pfe->pd_prefill_start_ns) /
                                        1000000ULL);
            } else if (client_pfe->pd_prefill_start_ns > 0) {
              struct timespec _pdts;
              clock_gettime(CLOCK_MONOTONIC, &_pdts);
              uint64_t d_now = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                               (uint64_t)_pdts.tv_nsec;
              d_prefill_ms = (int64_t)((d_now - client_pfe->pd_prefill_start_ns) /
                                        1000000ULL);
            }
            int d_kv = (client_pfe->pd_kv_params_len > 0) ? 1 : 0;
            log_debug(" llb_ai_pd_record (decode error): model=%s prefill=%lldms kv=%d",
                     pd_dec_model, (long long)d_prefill_ms, d_kv);
            sp_pd_record(client_pfe, pd_dec_model, d_prefill_ms, 0, d_kv, 2);
          }
          /* P5-fix: 503 (not 502) — decode response processing failure means
           * the P/D backend pool is unavailable, not a proxy protocol error. */
          {
            static const char pd_decode_err[] =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"pd_pool_unavailable\",\"detail\":\"decode response processing failed\"}";
            /* The client's answer: completed with the status written. */
            proxy_record_local_completion(client_pfe, 503);
            if (client_pfe->fd > 0) {
              /* Through SSL_write on a TLS client, never plaintext inside the
               * TLS stream (T9 fix). */
              sp_raw_status_write(client_pfe, pd_decode_err, sizeof(pd_decode_err) - 1,
                                  MSG_DONTWAIT | MSG_NOSIGNAL);
            }
          }
          client_pfe->pd_phase = PD_PHASE_ERROR;
          pd_cleanup(client_pfe);
        }
      }

    }

#ifdef HAVE_PROXY_EXTRA_DEBUG
	log_debug("http completed %p!\n", settings->uarg);
#endif
	return sp_mcp_enabled(pfe) ? HPE_PAUSED : 0;
}

/* ---------------------------------------------------------------------------
 * response-leg HTTP_RESPONSE parser path (pd_framing_v2).
 *
 * The three callbacks below + pd_resp_parser_init() are the ONE framer that
 * replaces the three hand-rolled memmem detectors (sockproxy_http.c:1085-1355)
 * on the backend (decode/prefill) response leg. They run BEHIND pd_framing_v2:
 * with the flag OFF none of this is consulted and the legacy detectors own
 * completion byte-for-byte ( deletion is , gated on the live oracle).
 *
 * Registered on a BACKEND pfe (odir==1) initialized with HTTP_RESPONSE (NOT
 * HTTP_BOTH) so 1xx/204/304/HEAD framing rules key off parser->type correctly
 * (RESEARCH anti-pattern). The parser is fed only the NEW response bytes as they
 * arrive (llhttp retains its own incremental state across llhttp_execute calls);
 * relay to the client is UNCHANGED — these callbacks only OBSERVE framing.
 * --------------------------------------------------------------------------- */

/* on_headers_complete seam — the fragmentation-immune replacement for the
 * single-read "Content-Type: text/event-stream" memmem sniff at :1157 (the
 * Bug-A response-splitting source). OBSERVE-only here; the SSE-gauge
 * side effects stay on the legacy detectors until . */
static int
handle_resp_headers_complete(llhttp_t *parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings ? settings->uarg : NULL;
  if (!pfe) {
    return 0;
  }
  pfe->http_hok = 1;
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[RESP_FRAMING] fd=%d headers complete (HTTP_RESPONSE parser)", pfe->fd);
#endif
  return 0;
}

/* on_body seam — [DONE] is ORDINARY body data under the parser path (no longer a
 * completion gate; case demoted per). OBSERVE-only; relay is unchanged. */
static int
handle_resp_body(llhttp_t *parser, const char *at, size_t length)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings ? settings->uarg : NULL;
  (void)at;
  (void)length;
  if (!pfe) {
    return 0;
  }
  return 0;
}

/* on_message_complete — the ONE completion consumer on the response leg. Fires
 * exactly once per response message (chunked last-chunk / CL satisfied /
 * conn-close), proven fragmentation-immune by test_resp_framing.c cases 1-4.
 *
 * Reaper interlock (Pitfall #3): set stream_end_ts on the CLIENT pfe
 * so the sockproxy_health.c:451 graceful-[DONE] reaper short-circuits
 * (pd_should_graceful_complete returns 0 when stream_end_ts != 0,
 * sockproxy_pd_leak.h:240) — the framed case must NOT also be reaped (no
 * double-completion). The reaper STAYS unchanged; it nets the no-terminator
 * keep-alive-silent case llhttp cannot frame (test_resp_framing.c case 5).
 *
 * Teardown discipline (Pitfall #4, — the conc=128 cross-thread pfe
 * UAF): this callback is a teardown TRIGGER only. It does NOT free the pfe — a
 * relay may still be in flight on another notify worker. The existing two-leg
 * teardown machinery (pd_cleanup / proxy_release_fd_ctx) owns the free, on the
 * notify worker both legs are pinned to ( notify_add_ent_pinned, already
 * landed at :4980). Do NOT pre-fold any additional pinning here — only the live
 * oracle ( trapdoor) may demand it. */
static int
handle_resp_message_complete(llhttp_t *parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings ? settings->uarg : NULL;
  if (!pfe) {
    return 0;
  }
  pfe->http_pok = 1;
  pfe->http_body_complete = 1;
  /* The client has its answer, so a half-close from here on is an ordinary close.
   * This runs on the RESPONSE leg: pfe is a backend leg, and every backend leg —
   * the ordinary pair, and the P/D decode, drain and dual-dispatch legs — points
   * back at its client through rfd_ent[0].
   *
   * It must not live in handle_on_message_complete. That callback belongs to the
   * CLIENT's request parser and fires before the request is even forwarded; there
   * pfe is the client and rfd_ent[0] its backend, so it cleared the wrong flag and
   * the client's was never cleared at all. Every close after a first request was
   * then deferred, on every FullProxy rule, which delayed releasing per-endpoint
   * load at teardown and moved load-aware selection. */
  if (pfe->n_rfd > 0 && pfe->rfd_ent[0]) {
    pfe->rfd_ent[0]->resp_outstanding = 0;
  }

  /* Reaper interlock: latch stream_end_ts on the CLIENT pfe (rfd_ent[0]) — the
   * entry the reaper iterates and gates on (it carries pd_phase /
   * sse_active / stream_end_ts). Only latch when not already set so we never
   * stomp a real [DONE] timestamp the legacy SSE scanner recorded. */
  if (pfe->odir == 1 && pfe->n_rfd > 0 && pfe->rfd_ent[0]) {
    proxy_fd_ent_t *client_pfe = pfe->rfd_ent[0];
    if (client_pfe->stream_end_ts == 0) {
      client_pfe->stream_end_ts = time(NULL);
    }
  }
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[RESP_FRAMING] fd=%d message complete (single completion consumer)",
            pfe->fd);
#endif
  return 0;
}

/* Lazily (idempotently) initialize a backend pfe's HTTP_RESPONSE parser + the
 * three response callbacks the first time the pd_framing_v2 path sees response
 * bytes for it. Mirrors the request-leg init shape (:6118-6125) but uses
 * HTTP_RESPONSE, NOT HTTP_BOTH. Idempotent via resp_parser_inited so we never
 * re-init mid-message (which would discard llhttp's incremental state). */
/* ---------------------------------------------------------------------------
 * Response framing on the client entry (see proxy_fd_ent_t.cresp_parser).
 *
 * Counts responses as they finish so the client entry can say whether it is
 * still owed one. Observation only: nothing here changes what is relayed, and
 * no caller consults the counters yet.
 * ------------------------------------------------------------------------- */

/* The HEAD queue, written by both of a connection's workers: the client's when a
 * request is framed, the backend's when the matching response's headers are.
 * Packed into one word so each side can do its half with a compare-exchange and
 * neither has to hold a lock. Saturates at 8 outstanding rather than wrapping. */
static void
cresp_head_push(proxy_fd_ent_t *pfe, int is_head)
{
  uint16_t cur = atomic_load_explicit(&pfe->cresp_head, memory_order_relaxed);

  for (;;) {
    uint8_t q = (uint8_t)(cur & 0xFF);
    uint8_t n = (uint8_t)(cur >> 8);
    uint16_t nxt;

    if (n >= 8) {
      return;                      /* deeper than the queue: lose the hint only */
    }
    if (is_head) {
      q |= (uint8_t)(1u << n);
    }
    nxt = (uint16_t)q | (uint16_t)((n + 1) << 8);
    if (atomic_compare_exchange_weak_explicit(&pfe->cresp_head, &cur, nxt,
                                              memory_order_relaxed,
                                              memory_order_relaxed)) {
      return;
    }
  }
}

/* Takes the oldest bit. Returns 1 if that request was a HEAD, 0 if it was not or
 * the queue is empty (deeper than 8 outstanding, where the hint was dropped). */
static int
cresp_head_pop(proxy_fd_ent_t *pfe)
{
  uint16_t cur = atomic_load_explicit(&pfe->cresp_head, memory_order_relaxed);

  for (;;) {
    uint8_t q = (uint8_t)(cur & 0xFF);
    uint8_t n = (uint8_t)(cur >> 8);
    int was_head;
    uint16_t nxt;

    if (n == 0) {
      return 0;
    }
    was_head = q & 1;
    nxt = (uint16_t)(q >> 1) | (uint16_t)((n - 1) << 8);
    if (atomic_compare_exchange_weak_explicit(&pfe->cresp_head, &cur, nxt,
                                              memory_order_relaxed,
                                              memory_order_relaxed)) {
      return was_head;
    }
  }
}

/* Whether this client's requests are taken one at a time: the next one waits
 * until the answer before it is out (sp_h1_hold_next). So it is where the
 * listener checks or routes each request. Not where a rule's answers cannot
 * be followed here (the kernel carries them) or its requests are decided by
 * their own arm (prefill/decode, MCP, an L7 policy). */
static int
sp_h1_one_at_a_time(proxy_fd_ent_t *pfe)
{
  proxy_map_ent_t *node = (proxy_map_ent_t *)pfe->head;
  const sp_pool_index_t *ix = node ? sp_pool_index(node) : NULL;

  return ix && ix->n && !ix->no_hold && !node->val.sockmap_en && !l7_policy_on(node) &&
         !atomic_load_explicit(&pfe->hc_accel, memory_order_relaxed) &&
         (ix->first->ai_gw_mode || ix->routes_by_request || proxy_svc_forwards_netid(node));
}

static int
creq_on_message_complete(llhttp_t *parser)
{
  proxy_fd_ent_t *pfe = parser->data;

  if (!pfe) {
    return 0;
  }
  creq_block_msg_done(&pfe->creq_blk);
  pfe->creq_ka_prev = pfe->creq_ka;
  pfe->creq_ka = llhttp_should_keep_alive(parser) != 0;
  atomic_store_explicit(&pfe->creq_framing_lost, 0, memory_order_relaxed);
  atomic_fetch_add_explicit(&pfe->cresp_forwarded, 1, memory_order_relaxed);
  /* A response to HEAD carries no body however its Content-Length reads, and
   * llhttp in response mode cannot know the method. Queue the bit for the
   * response framer. */
  cresp_head_push(pfe, parser->method == HTTP_HEAD);
  hc_req_done(pfe);
  log_debug("[CRESP_REQ] fd=%d request framed, forwarded=%u completed=%u", pfe->fd,
            atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed),
            atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed));
  /* The framer stops here, so that the read is cut at the request's end. An
   * upgrade request stops it by itself. */
  return !parser->upgrade && sp_h1_one_at_a_time(pfe) ? HPE_PAUSED : 0;
}

/* The rest of the request framer's callbacks feed the half-close
 * observation only: which request is current, and its User-Agent. */
static int
creq_on_message_begin(llhttp_t *parser)
{
  if (parser->data) {
    proxy_fd_ent_t *pfe = parser->data;

    /* Whether an earlier request is still unanswered, read here because this
     * is the last point at which the counters do not include the request
     * that begins: its message complete, later in this same read when it
     * arrives whole, counts it. handle_on_message_begin keeps the earlier
     * request's ID for its answer when this says one is owed. */
    pfe->rid_prev_owed =
        atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) !=
        atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed);
    creq_block_msg_begin(&pfe->creq_blk);
    hc_req_begin(parser->data);
  }
  return 0;
}

static int
creq_on_header_field(llhttp_t *parser, const char *at, size_t len)
{
  if (parser->data) {
    hc_req_header_field(parser->data, at, len);
  }
  return 0;
}

static int
creq_on_header_field_complete(llhttp_t *parser)
{
  if (parser->data) {
    hc_req_header_field_done(parser->data);
  }
  return 0;
}

static int
creq_on_header_value(llhttp_t *parser, const char *at, size_t len)
{
  if (parser->data) {
    hc_req_header_value(parser->data, at, len);
  }
  return 0;
}

static int
creq_on_header_value_complete(llhttp_t *parser)
{
  if (parser->data) {
    hc_req_header_value_done(parser->data);
  }
  return 0;
}

static int
creq_on_headers_complete(llhttp_t *parser)
{
  if (parser->data) {
    creq_block_hdrs_done(&((proxy_fd_ent_t *)parser->data)->creq_blk);
    hc_req_headers_done(parser->data);
  }
  return 0;                          /* a request's body follows its framing */
}

static void
creq_settings_fill(llhttp_settings_t *s)
{
  s->on_message_begin = creq_on_message_begin;
  s->on_header_field = creq_on_header_field;
  s->on_header_field_complete = creq_on_header_field_complete;
  s->on_header_value = creq_on_header_value;
  s->on_header_value_complete = creq_on_header_value_complete;
  s->on_headers_complete = creq_on_headers_complete;
  s->on_message_complete = creq_on_message_complete;
}

/* One for every connection, filled once before the first parser uses it. */
SP_PARSER_SETTINGS_ONCE(creq, creq_settings_fill)

static void
creq_parser_init(proxy_fd_ent_t *pfe)
{
  llhttp_init(&pfe->creq_parser, HTTP_REQUEST, creq_settings_get());
  pfe->creq_parser.data = pfe;
  pfe->creq_parser_inited = 1;
  creq_block_reset(&pfe->creq_blk);
}

/* Feeds the bytes a client just sent to its own request framer. Runs on that
 * client's worker, beside the read, so no lock is taken or needed.
 *
 * It also leaves, in creq_blk.hdr_block, where this read stands in its
 * request (sockproxy_creq_block.h). The relay path asks that before it
 * treats a read as a header block; a blank line in a body is not one. The
 * parse phase asks creq_block_route_gate() before the routing parser runs.
 *
 * test_h1_route_gate.c copies this function's framer lines (begin, execute,
 * on an error re-init and read_end(0), else read_end(1), and the buffer-start
 * latch): a change here is a change there. */
static enum llhttp_errno
creq_feed(proxy_fd_ent_t *client, const void *msg, size_t len)
{
  enum llhttp_errno rerr;

  if (!client || len == 0) {
    return HPE_OK;
  }
  client->creq_take = (uint32_t)len;
  if (!client->creq_parser_inited) {
    creq_parser_init(client);
  }
  creq_block_read_begin(&client->creq_blk);
  if (client->rcv_off == 0)
    creq_block_buf_start(&client->creq_blk);
  /* Before this read's requests are counted: what a connection whose pool
   * is gone still owes answers for (sockproxy_held_conn.h). */
  client->creq_fwd_at_read = atomic_load_explicit(&client->cresp_forwarded, memory_order_relaxed);
  if (llhttp_get_errno(&client->creq_parser) == HPE_PAUSED_UPGRADE) {
    /* The connection switched protocols (sp_h1_switched): these bytes are
     * the other protocol's, and no read is a header block any more. */
    atomic_store_explicit(&client->creq_framing_lost, 1, memory_order_relaxed);
    creq_block_read_end(&client->creq_blk, 0);
    return HPE_PAUSED_UPGRADE;
  }
  rerr = llhttp_execute(&client->creq_parser, (const char *)msg, len);
  if (rerr == HPE_PAUSED) {
    /* Stopped at a request's end (creq_on_message_complete). */
    client->creq_take = (uint32_t)(llhttp_get_error_pos(&client->creq_parser) - (const char *)msg);
    llhttp_resume(&client->creq_parser);
    rerr = HPE_OK;
  }
  if (rerr == HPE_PAUSED_UPGRADE) {
    /* An upgrade request. It is framed like any other, and the framer stays
     * paused until the client's next read, when sp_h1_switched() looks at
     * the answer. */
    atomic_store_explicit(&client->h1_upgrade_asked, 1, memory_order_relaxed);
    creq_block_read_end(&client->creq_blk, 1);
    return rerr;
  }
  if (rerr != HPE_OK && rerr != HPE_PAUSED) {
    log_debug("[CREQ_FRAMING] fd=%d llhttp err=%d (%s) — framer reset",
              client->fd, rerr, llhttp_errno_name(rerr));
    creq_parser_init(client);
    atomic_store_explicit(&client->creq_framing_lost, 1, memory_order_relaxed);
    creq_block_read_end(&client->creq_blk, 0);
    return rerr;
  }
  creq_block_read_end(&client->creq_blk, 1);
  return rerr;
}

/* A response that answers the request. 101 ends HTTP on the connection, so it
 * answers too; the other 1xx do not. */
static int
cresp_is_answer(int status)
{
  return resp_status_is_answer(status);
}

static void
proxy_sse_activate(proxy_fd_ent_t *pfe)
{
  if (!pfe || pfe->sse_mode != 1 || pfe->sse_active) return;
  pfe->sse_active = 1;
  pfe->stream_start_ts = time(NULL);
  {
    struct timespec _sse_ts;
    clock_gettime(CLOCK_MONOTONIC, &_sse_ts);
    pfe->stream_start_mono_ns = (uint64_t)_sse_ts.tv_sec * 1000000000ULL +
                                    (uint64_t)_sse_ts.tv_nsec;
  }
  /* Effective model: X-Model header > JSON body model > reset-boundary
   * snapshot > "" */
  const char *sse_model = proxy_effective_model(pfe);
  llb_ai_stream_start("", (char *)sse_model);
  log_debug("[SSE_ACTIVATED] client_fd=%d backend_fd=%d model=%s",
           pfe->fd, -1, sse_model);

  /* P/D decode streaming transition — decode EP is now streaming */
  if (pfe->pd_phase == PD_PHASE_DECODE_SENDING) {
    pfe->pd_phase = PD_PHASE_DECODE_STREAMING;
    pfe->pd_phase_start_ts = time(NULL); /* reset for decode stream timeout */
    /* arm the backend-idle clock for the graceful-[DONE] safety-net
     * reaper. This read carried the activation bytes, so "now" is the last
     * backend activity. Refreshed per byte in the [DONE] scanner below. */
    pfe->pd_last_decode_ts = time(NULL);
    log_debug("Decode streaming started — client_fd=%d backend_fd=%d",
             pfe->fd, -1);
  }
}

static int
cresp_on_message_begin(llhttp_t *parser)
{
  proxy_fd_ent_t *pfe = parser->data;
  if (pfe) {
    memset(&pfe->cresp_sse, 0, sizeof(pfe->cresp_sse));
    /* A new response proves nothing yet. */
    atomic_store_explicit(&pfe->pd_client_finished, 0, memory_order_release);
    if (pfe->pd_client_finish) {
      sp_pd_finish_reset(pfe->pd_client_finish);
    }
    creq_block_msg_begin(&pfe->cresp_blk);
    sp_answer_msg_begin(&pfe->cresp_in_msg);
  }
  return 0;
}
static int cresp_on_field(llhttp_t *parser, const char *at, size_t len)
{
  proxy_fd_ent_t *pfe = parser->data;
  if (pfe) sp_sse_field(&pfe->cresp_sse, at, len);
  return 0;
}
static int cresp_on_value(llhttp_t *parser, const char *at, size_t len)
{
  proxy_fd_ent_t *pfe = parser->data;
  if (pfe) sp_sse_value(&pfe->cresp_sse, at, len);
  return 0;
}
static int cresp_on_value_done(llhttp_t *parser)
{
  proxy_fd_ent_t *pfe = parser->data;
  if (pfe) sp_sse_header_done(&pfe->cresp_sse);
  return 0;
}
static int cresp_on_body(llhttp_t *parser, const char *at, size_t len)
{
  proxy_fd_ent_t *pfe = parser->data;
  if (pfe) {
    pfe->cresp_payload_observed = 1;
    if (pfe->ai_gw_mode && !pfe->usage_consumed)
      proxy_usage_tail_update(pfe, (const uint8_t *)at, len);
    /* MON-01: the decode answer's first streamed event, stamped where the
     * framer sees it (every stream recognised by its Content-Type, whatever
     * sse_mode says, and never a chunk-size line), once per P/D request.
     * The time goes out on the request's lifecycle record (sp_pd_record),
     * not across the boundary here. */
    if (sp_sse_body(&pfe->cresp_sse, at, len) && pfe->pd_first_event_ns == 0 &&
        pfe->pd_decode_start_ns > 0 &&
        (pfe->pd_phase == PD_PHASE_DECODE_SENDING ||
         pfe->pd_phase == PD_PHASE_DECODE_STREAMING)) {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      pfe->pd_first_event_ns = (uint64_t)ts.tv_sec * 1000000000ULL +
                               (uint64_t)ts.tv_nsec;
    }
    /* The finish evidence of a P/D decode stream, from the events the client
     * receives (never a chunk-size line: this is the framed body). The
     * tracker is allocated on the stream's first body bytes; without it a
     * stream proves nothing, and an idle or closed one stays the engine's. */
    if (pfe->cresp_sse.is_sse && pfe->pd_phase == PD_PHASE_DECODE_STREAMING) {
      if (!pfe->pd_client_finish) {
        pfe->pd_client_finish = calloc(1, sizeof(*pfe->pd_client_finish));
      }
      if (pfe->pd_client_finish) {
        sp_pd_finish_feed(pfe->pd_client_finish, at, len);
        atomic_store_explicit(&pfe->pd_client_finished,
                              pfe->pd_client_finish->finished,
                              memory_order_release);
      }
    }
  }
  return 0;
}

static int
cresp_on_headers_complete(llhttp_t *parser)
{
  proxy_fd_ent_t *pfe = parser->data;

  if (!pfe) {
    return 0;
  }
  creq_block_hdrs_done(&pfe->cresp_blk);
  /* An interim response (100 Continue, 103 Early Hints) is not the answer:
   * llhttp completes it as a message of its own, and the final response to
   * the same request follows. It takes no HEAD bit and completes nothing. */
  if (!cresp_is_answer(parser->status_code)) {
    return 0;
  }
  /* The answer's record (status, class counter, TTFB sample). The capture
   * in proxy_try_epxmit sniffs the status line from the first bytes of a
   * read, and misses one split across reads: "HTTP/1.1 200" is too short
   * and " OK\r\n…" is no status line. The framer assembles it whatever the
   * read boundaries, so it records too; the once-per-request latch makes
   * whichever of the two runs second a no-op. The feed site skips the legs
   * whose bytes never reach the client (the P/D prefill leg, the SGLang
   * drain), as the capture does (MON-02-EDGE). */
  {
    uint16_t status = (uint16_t)parser->status_code;
    if (proxy_note_client_response(pfe, status))
      proxy_origin_status_feed(pfe, status);
  }
  pfe->metric_response_status = parser->status_code;
#ifdef HAVE_HTTP_TRACE
  if (pfe->response_status_code == 0)
    pfe->response_status_code = (uint16_t)parser->status_code;
#endif
  if (pfe->cresp_sse.is_sse) proxy_sse_activate(pfe);
  hc_resp_headers(pfe);
  sp_hold_answer_began(pfe);
  epp_report_resp_headers(pfe, parser->status_code);
  /* A response with neither Content-Length nor chunked framing runs until the
   * backend closes, so its completion arrives as that EOF rather than from
   * llhttp. Record it now, while the flags are the ones for this message. */
  atomic_store_explicit(&pfe->cresp_unframed,
                        (parser->flags & (F_CONTENT_LENGTH | F_CHUNKED)) ? 0 : 1,
                        memory_order_relaxed);
  atomic_store_explicit(&pfe->cresp_eof_ended, 0, memory_order_relaxed);

  /* llhttp handles the body-less statuses itself; HEAD it cannot know about, so
   * the oldest outstanding request's bit says whether to skip the body. */
  if (cresp_head_pop(pfe)) {
    atomic_store_explicit(&pfe->cresp_unframed, 0, memory_order_relaxed);
    return 1;                        /* no body follows */
  }
  return 0;
}

static int
cresp_on_message_complete(llhttp_t *parser)
{
  proxy_fd_ent_t *pfe = parser->data;

  /* The read that completes a streamed answer records the stream's end
   * (the scanner in proxy_try_epxmit reads cresp_sse.done), so the client's
   * next request on this connection is a request boundary, not bytes sent
   * into a running stream. */
  if (pfe) {
    creq_block_msg_done(&pfe->cresp_blk);
    sp_sse_message_done(&pfe->cresp_sse);
    sp_answer_msg_done(&pfe->cresp_in_msg);
  }
  if (pfe && cresp_is_answer(parser->status_code)) {
    /* Capture ownership survives a policy change and names modern H1
     * requests independently of the AI accounting marker. Release execution
     * before admitting the client's next request; the framer holds its lock. */
    if (pfe->mcp_capture) fc_permit_release(&pfe->fc);
    atomic_store_explicit(&pfe->mcp_inflight, 0, memory_order_release);
    pfe->cresp_ka = llhttp_should_keep_alive(parser) != 0;
    atomic_fetch_add_explicit(&pfe->cresp_completed, 1, memory_order_relaxed);
    atomic_store_explicit(&pfe->cresp_unframed, 0, memory_order_relaxed);
    hc_resp_done(pfe);
    sp_hold_answer_ended(pfe);
    epp_report_resp_eos(pfe);
  }
  return 0;
}

/* The proxy answered a request itself on a connection it keeps, in place of
 * the backend: the capacity 429's keep branch, the only such answer. The
 * response framer never sees it, so the answer is counted here, and the
 * request's HEAD bit is taken so the next backend response does not read it
 * as its own. Runs on the client's worker, not the backend's; both counter
 * updates are atomic read-modify-writes, so a second writer is safe. */
static void
cresp_note_local_answer(proxy_fd_ent_t *client)
{
  atomic_store_explicit(&client->mcp_inflight, 0, memory_order_release);
  (void)cresp_head_pop(client);
  atomic_fetch_add_explicit(&client->cresp_completed, 1, memory_order_relaxed);
}

static void
cresp_settings_fill(llhttp_settings_t *s)
{
  s->on_message_begin = cresp_on_message_begin;
  s->on_header_field = cresp_on_field;
  s->on_header_value = cresp_on_value;
  s->on_header_value_complete = cresp_on_value_done;
  s->on_body = cresp_on_body;
  s->on_headers_complete = cresp_on_headers_complete;
  s->on_message_complete = cresp_on_message_complete;
}

/* One for every connection, filled once before the first parser uses it: the
 * entry lock held here is per connection and does not order two workers'
 * first connections. */
SP_PARSER_SETTINGS_ONCE(cresp, cresp_settings_fill)

/* Initialises the client entry's response framer. Called with the entry locked. */
static void
cresp_parser_init(proxy_fd_ent_t *pfe)
{
  llhttp_init(&pfe->cresp_parser, HTTP_RESPONSE, cresp_settings_get());
  creq_block_reset(&pfe->cresp_blk);
  pfe->cresp_parser.data = pfe;
  pfe->cresp_parser_inited = 1;
}

/* Feeds response bytes to the client entry's framer. MUST be called with that
 * entry locked — the relay already holds it here, which is the point. */
static void
cresp_feed(proxy_fd_ent_t *client, const void *msg, size_t len)
{
  enum llhttp_errno rerr;

  if (!client || len == 0) {
    return;
  }
  if (!client->cresp_parser_inited) {
    cresp_parser_init(client);
  }
  if (llhttp_get_errno(&client->cresp_parser) == HPE_PAUSED_UPGRADE) {
    /* After a 101 the backend speaks another protocol. Nothing it sends is
     * a response head any more: none is framed, and none is edited (its
     * frames may carry text that reads like one, such as a tunnelled
     * HTTP response). */
    creq_block_read_begin(&client->cresp_blk);
    creq_block_read_end(&client->cresp_blk, 0);
    return;
  }
  epp_resp_head_feed(client, msg, len);
  /* Where this read stands in its response, for the one edit made to a
   * backend's header block (sp_resp_strip_api_key). */
  creq_block_read_begin(&client->cresp_blk);
  rerr = llhttp_execute(&client->cresp_parser, (const char *)msg, len);
  creq_block_read_end(&client->cresp_blk, 1);
  if (rerr == HPE_PAUSED_UPGRADE) {
    /* A 101: the framer stays paused for the rest of the connection. That
     * pause is what sp_h1_switched() reads. */
    return;
  }
  if (rerr != HPE_OK && rerr != HPE_PAUSED) {
    /* Observation only: a framing error must never disturb the relay. Reset so
     * the next response on this connection is framed from a clean state, and
     * leave the counters alone — a response we could not frame is one we cannot
     * count, which keeps owed conservative (still owed) rather than wrong. */
    log_debug("[CRESP_FRAMING] fd=%d llhttp err=%d (%s) — relay unaffected, framer reset",
              client->fd, rerr, llhttp_errno_name(rerr));
    cresp_parser_init(client);
    creq_block_read_end(&client->cresp_blk, 0);
    /* What follows may still be the middle of an answer: no status line goes
     * out until a message is framed to its end. */
    sp_answer_framing_lost(&client->cresp_in_msg);
    client->cresp_lost = 1;   /* its end is not seen: nothing waits for it */
  }
}

/* Whether an HTTP/1.1 client's connection has switched protocols (WebSocket
 * and the like). Asked at each client read, before anything frames it.
 *
 * - The request framer stops at an upgrade request: an Upgrade header, with
 *   "upgrade" among the Connection tokens, both read from the header block
 *   by llhttp.
 * - The response framer stops at a 101.
 * - At the client's next read, a 101 means the connection switched, and it
 *   stays switched. Its bytes are then relayed as they come: nothing parses,
 *   frames or edits them in either direction.
 * - Any other answer means the backend declined the switch. The request
 *   framer resumes, and the connection goes on as HTTP/1.1 with every
 *   per-request step it had.
 *
 * A client sends nothing before the answer reaches it, and the answer is
 * framed before it is relayed (proxy_try_epxmit), so the next read finds the
 * answer framed. Bytes sent before it, against the protocol, are framed as
 * HTTP: the connection then stays on the per-request path. Runs on the
 * client's worker, which owns the request framer; the response framer is
 * read under the entry lock it is written under. */
static int
sp_h1_switched(proxy_fd_ent_t *pfe)
{
  int sw;

  if (pfe->odir != 0 || pfe->h2_session || !pfe->creq_parser_inited ||
      llhttp_get_errno(&pfe->creq_parser) != HPE_PAUSED_UPGRADE)
    return 0;
  PROXY_ENT_LOCK(pfe);
  sw = pfe->cresp_parser_inited &&
       llhttp_get_errno(&pfe->cresp_parser) == HPE_PAUSED_UPGRADE;
  PROXY_ENT_UNLOCK(pfe);
  if (!sw)
    llhttp_resume_after_upgrade(&pfe->creq_parser);
  return sw;
}

/* The answer on this HTTP/1 client was delimited by its backend's EOF, and
 * that EOF has come (or the leg is going without it, which ends it the same
 * way). */
static int
sp_answer_ended_by_eof(proxy_fd_ent_t *client)
{
  if (!client || client->h2_session || !client->cresp_parser_inited) {
    return 0;
  }
  return atomic_load_explicit(&client->cresp_eof_ended, memory_order_relaxed) ||
         atomic_load_explicit(&client->cresp_unframed, memory_order_relaxed);
}

/* A P/D leg is closing after its flow completed (pd_phase NONE). The client
 * stays open for its next request unless this leg carried an answer that only
 * its EOF could end. The drain leg's bytes never reach the client. */
static int
pd_decode_eof_keeps_client(proxy_fd_ent_t *leg, proxy_fd_ent_t *client)
{
  if (client->pd_phase != PD_PHASE_NONE) {
    return 0;
  }
  if (leg->pd_sg_drain) {
    return 1;
  }
  return leg->is_pd_decode_backend && !sp_answer_ended_by_eof(client);
}

/* The backend closed. A response that was delimited by that EOF is complete. */
static void
cresp_note_backend_eof(proxy_fd_ent_t *client)
{
  if (!client || !client->cresp_parser_inited) {
    return;
  }
  /* Take the flag, then count. The exchange is what makes this safe to run
   * without the entry lock the framer holds: only the caller that actually
   * clears it counts the completion, so two legs closing cannot count one
   * response twice. */
  if (client->mcp_capture) {
    /* EOF also ends execution when a final HTTP boundary never arrived.
     * This backend-worker site normally has no client-entry lock. */
    PROXY_ENT_LOCK(client);
    fc_permit_release(&client->fc);
    atomic_store_explicit(&client->mcp_inflight, 0, memory_order_release);
    PROXY_ENT_UNLOCK(client);
  } else {
    atomic_store_explicit(&client->mcp_inflight, 0, memory_order_release);
  }
  if (atomic_exchange_explicit(&client->cresp_unframed, 0, memory_order_relaxed)) {
    atomic_fetch_add_explicit(&client->cresp_completed, 1, memory_order_relaxed);
    atomic_store_explicit(&client->cresp_eof_ended, 1, memory_order_relaxed);
    hc_resp_done(client);
    sp_hold_answer_ended(client);
    epp_report_resp_eos(client);
    sp_answer_msg_done(&client->cresp_in_msg);
  }
}

void
pd_resp_parser_init(proxy_fd_ent_t *pfe)
{
  if (!pfe || pfe->resp_parser_inited) {
    return;
  }
  llhttp_settings_init(&pfe->settings);
  pfe->settings.on_headers_complete = handle_resp_headers_complete;
  pfe->settings.on_body            = handle_resp_body;
  pfe->settings.on_message_complete = handle_resp_message_complete;
  pfe->settings.uarg               = pfe;
  llhttp_init(&pfe->parser, HTTP_RESPONSE, &pfe->settings);
  pfe->resp_parser_inited = 1;
}

/* llhttp can split a field or value across reads. Its spans refer to the
 * retained receive buffer, so remember offsets until the complete callback. */
static void
sp_h1_header_span(proxy_fd_ent_t *pfe, const char *at, size_t len)
{
  if (len == 0)
    return;
  uintptr_t base = (uintptr_t)pfe->rcvbuf, ptr = (uintptr_t)at;
  assert(ptr >= base && ptr - base <= pfe->rcv_off);
  size_t offset = (size_t)(ptr - base);
  assert(len <= pfe->rcv_off - offset);
  if (pfe->http_header_len == 0)
    pfe->http_header_start = offset;
  pfe->http_header_len = offset + len - pfe->http_header_start;
}

static int
sp_h1_header_field_complete(llhttp_t *parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings->uarg;
  static const char field[] = "Content-Type";

  if (pfe->odir == 0 && !pfe->http_hdrs_done) {
    const char *name = (const char *)pfe->rcvbuf + pfe->http_header_start;
    pfe->http_content_type_field = pfe->http_header_len == sizeof(field) - 1 &&
                                  strncasecmp(name, field, sizeof(field) - 1) == 0;
    if (pfe->http_content_type_field && pfe->http_content_type_count < 2)
      pfe->http_content_type_count++;
    pfe->http_corr_field = (uint8_t)sp_corr_field(name, pfe->http_header_len);
    pfe->http_header_len = 0;
  }
  return 0;
}

static int
sp_h1_header_value_complete(llhttp_t *parser)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe = settings->uarg;
  static const char json[] = "application/json";
  static const char form[] = "application/x-www-form-urlencoded";

  if (pfe->odir == 0 && !pfe->http_hdrs_done && pfe->http_content_type_field &&
      pfe->http_header_len != 0) {
    const char *value = (const char *)pfe->rcvbuf + pfe->http_header_start;
    const char *end = memchr(value, ';', pfe->http_header_len);
    if (!end)
      end = value + pfe->http_header_len;
    while (value < end && (*value == ' ' || *value == '\t'))
      value++;
    while (end > value && (end[-1] == ' ' || end[-1] == '\t'))
      end--;

    size_t len = (size_t)(end - value);
    if (len == sizeof(json) - 1 && strncasecmp(value, json, len) == 0)
      pfe->http_body_media = SP_H1_MEDIA_JSON;
    if (len == sizeof(form) - 1 && strncasecmp(value, form, len) == 0)
      pfe->http_body_media = SP_H1_MEDIA_FORM;
    pfe->http_header_len = 0;
  }
  /* traceparent / X-Client-Session-Id, on the whole value however many reads
   * it came in. An empty value has no span and is still a line received. */
  if (pfe->odir == 0 && !pfe->http_hdrs_done && pfe->http_corr_field) {
    sp_corr_value(&pfe->http_corr, pfe->http_corr_field,
                  (const char *)pfe->rcvbuf + pfe->http_header_start,
                  pfe->http_header_len);
    pfe->http_header_len = 0;
  }
  return 0;
}

int
handle_header_name(llhttp_t *parser, const char *at, size_t length)
{
  char str[256];
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe;

  pfe = settings->uarg;
  assert(pfe);
  if (pfe->odir == 0 && (parser->flags & F_TRAILING) && !sp_mcp_enabled(pfe)) return 0;
  /* Trailers must never replace already-validated routing operands. */
  if (sp_mcp_enabled(pfe) && (parser->flags & F_TRAILING))
    return sp_mcp_h1_refuse(pfe, 400);
  if (pfe->odir == 0 && !pfe->http_hdrs_done)
    sp_h1_header_span(pfe, at, length);

  /* Each value is credited to the name before it (last_header_name). A
   * name the gateway cannot keep would leave the previous one there. */
  if (pfe->odir == 0 && length >= sizeof(pfe->last_header_name))
    return sp_h1_head_refuse(pfe, "header_name_too_long");
  if (length >= sizeof(str)-1) {
    return 0;
  }
  strncpy(str, at, length);
  str[length] = '\0';
  if (pfe->odir == 0 && length == 4 && !strcasecmp(str, "Host") &&
      ++pfe->host_lines > 1)
    return sp_h1_head_refuse(pfe, "duplicate_host");

#ifdef HAVE_PROXY_EXTRA_DEBUG
  // Debug log for header name parsing
  log_debug("[HTTP_HEADER] fd=%d odir=%d header_name='%s' (len=%zu)",
            pfe->fd, pfe->odir, str, length);
#endif

  // Store header name for later value matching
  if (length < sizeof(pfe->last_header_name)) {
    strncpy(pfe->last_header_name, at, length);
    pfe->last_header_name[length] = '\0';
  }

  // A new header name ends any in-progress Authorization value
  // accumulation (handle_header_val appends across value fragments).
  pfe->bearer_capturing = 0;
  sp_obj_hint_name(&pfe->obj_hint);
  sp_ttl_hint_name(&pfe->ttl_hint);

  if (strncasecmp("Host", str, length) == 0) {
    pfe->http_hok = 1;
  }

	return 0;
}

int
handle_header_val(llhttp_t *parser, const char *at, size_t length)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe;

  pfe = settings->uarg;
  assert(pfe);
  if (pfe->odir == 0 && (parser->flags & F_TRAILING) && !sp_mcp_enabled(pfe)) return 0;
  if (pfe->odir == 0 && !pfe->http_hdrs_done &&
      (pfe->http_content_type_field || pfe->http_corr_field))
    sp_h1_header_span(pfe, at, length);

#ifdef HAVE_PROXY_EXTRA_DEBUG
  // Debug log for header value parsing
  char value_preview[128];
  size_t preview_len = (length < sizeof(value_preview) - 1) ? length : sizeof(value_preview) - 1;
  strncpy(value_preview, at, preview_len);
  value_preview[preview_len] = '\0';
  log_debug("[HTTP_HEADER] fd=%d odir=%d header_value='%s: %s' (len=%zu)",
            pfe->fd, pfe->odir, pfe->last_header_name, value_preview, length);
#endif

  // P0.3: Check for conversation/session ID headers (multiple formats supported)
  // X-Conversation-ID: Standard conversation tracking
  // X-Session-ID: Alternative session tracking
  // X-Trace-ID: Distributed tracing ID (can be used for affinity)
  // X-Request-Id is NOT one: it names a single request and is the
  // correlation key below, never an affinity key (sockproxy_conv_hdr.h).
  if (sp_h1_conv_id_header(pfe->last_header_name)) {
    if (length < sizeof(pfe->conversation_id)) {
      strncpy(pfe->conversation_id, at, length);
      pfe->conversation_id[length] = '\0';
      pfe->has_conv_id = 1;
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("P0.3: Extracted conversation ID from header '%s': %s",
                pfe->last_header_name, pfe->conversation_id);
#endif
    }
  }

  /* X-Request-Id is the request's correlation key: stored in vllm_request_id
   * for the audit trail, the echo on a gateway-written answer and P/D
   * propagation. */
  if (!strcasecmp(pfe->last_header_name, "X-Request-Id")) {
    size_t copy_len = length < sizeof(pfe->vllm_request_id) - 1
                    ? length : sizeof(pfe->vllm_request_id) - 1;
    memcpy(pfe->vllm_request_id, at, copy_len);
    pfe->vllm_request_id[copy_len] = '\0';
    pfe->has_vllm_request_id = 1;
  }

  // Generic custom session header extraction with PREFIX ROUTING
  // Supports multiple session affinity methods:
  //   1. Regular header: "X-Session-ID" → extracts full header value
  //   2. Cookie: "cookie:JSESSIONID" → extracts specific cookie value
  //   3. Query param: "query:sessionid" → extracts from URL query string
  //   4. Basic Auth: "basic-auth" → extracts username from Authorization header

  if (pfe->session_header_name[0] != '\0') {

    // ROUTE 1: Cookie-specific extraction (cookie:NAME)
    if (strncmp(pfe->session_header_name, "cookie:", 7) == 0) {
      // Only process Cookie header
      if (!strcasecmp(pfe->last_header_name, "Cookie")) {
        const char *cookie_name = pfe->session_header_name + 7;  // Skip "cookie:"

        // Build full Cookie header string for parsing
        char cookie_header[2048];
        snprintf(cookie_header, sizeof(cookie_header), "Cookie: %.*s", (int)length, at);

        char cookie_value[256];
        if (extract_cookie_by_name(cookie_header, cookie_name,
                                   cookie_value, sizeof(cookie_value)) == 0) {
          // Successfully extracted cookie value
          strncpy(pfe->custom_session_header_value, cookie_value,
                  sizeof(pfe->custom_session_header_value) - 1);
          pfe->custom_session_header_value[sizeof(pfe->custom_session_header_value) - 1] = '\0';
          pfe->has_custom_session_header = 1;

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[SESSION_COOKIE] fd=%d: Extracted cookie '%s'='%s' for session affinity",
                   pfe->fd, cookie_name, cookie_value);
#endif
        }
      }
    }

    // ROUTE 2: Query parameter extraction (query:NAME)
    else if (strncmp(pfe->session_header_name, "query:", 6) == 0) {
      // Extract from URL in request line (stored during http_on_url callback)
      if (pfe->url_path[0] != '\0') {
        const char *param_name = pfe->session_header_name + 6;  // Skip "query:"

        char param_value[256];
        if (extract_query_param_value(pfe->url_path, param_name,
                                      param_value, sizeof(param_value)) == 0) {
          strncpy(pfe->custom_session_header_value, param_value,
                  sizeof(pfe->custom_session_header_value) - 1);
          pfe->custom_session_header_value[sizeof(pfe->custom_session_header_value) - 1] = '\0';
          pfe->has_custom_session_header = 1;

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[SESSION_QUERY] fd=%d: Extracted query param '%s'='%s' from URL '%s'",
                   pfe->fd, param_name, param_value, pfe->url_path);
#endif
        }
      }
    }

    // ROUTE 3: HTTP Basic Auth username extraction (basic-auth)
    else if (strcmp(pfe->session_header_name, "basic-auth") == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[BASICAUTH_ROUTE] fd=%d: Checking header '%s' against 'Authorization'",
               pfe->fd, pfe->last_header_name);
#endif
      // Only process Authorization header
      if (!strcasecmp(pfe->last_header_name, "Authorization")) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[BASICAUTH_MATCH] fd=%d: Authorization header matched, value length=%zu",
                 pfe->fd, length);
#endif
        // 'at' points to header value: "Basic dXNlcm5hbWU6cGFzc3dvcmQ="
        // Pass it directly to extraction function
        char auth_value[2048];
        if (length < sizeof(auth_value)) {
          strncpy(auth_value, at, length);
          auth_value[length] = '\0';

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[BASICAUTH_BEFORE_EXTRACT] fd=%d: auth_value='%s'",
                   pfe->fd, auth_value);
#endif

          char username[256];
          int extract_result = extract_basic_auth_username(auth_value, username, sizeof(username));

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[BASICAUTH_AFTER_EXTRACT] fd=%d: extract_result=%d",
                   pfe->fd, extract_result);
#endif

          if (extract_result == 0) {
            strncpy(pfe->custom_session_header_value, username,
                    sizeof(pfe->custom_session_header_value) - 1);
            pfe->custom_session_header_value[sizeof(pfe->custom_session_header_value) - 1] = '\0';
            pfe->has_custom_session_header = 1;

#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[SESSION_BASICAUTH] fd=%d: Extracted username='%s' from Basic Auth",
                     pfe->fd, username);
#endif
          }
        }
      }
    }

    // ROUTE 4: Regular header extraction (default behavior - backward compatible)
    else {
      size_t header_name_len = strlen(pfe->session_header_name);

      // Case-insensitive comparison with configured header name
      if (header_name_len == strlen(pfe->last_header_name) &&
          !strncasecmp(pfe->session_header_name,
                      pfe->last_header_name,
                      header_name_len)) {

        /* Match found. A value that does not fit is reduced to a digest of
         * the whole value rather than dropped: the previous "only if it
         * fits" guard silently disabled stickiness for every long value,
         * which is exactly the documented session_header_name
         * "authorization" case, where the value is a bearer token. */
        if (length > 0 &&
            conv_pool_store_id(pfe->custom_session_header_value,
                               sizeof(pfe->custom_session_header_value),
                               at, length) == 0) {
          pfe->has_custom_session_header = 1;

#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[SESSION_HEADER] fd=%d: Extracted header '%s'='%.*s' (bound as '%s') for session affinity",
                   pfe->fd, pfe->session_header_name, (int)length, at,
                   pfe->custom_session_header_value);
#endif
        }
      }
    }
  }

  // Criterion A: Extract X-Model header for model-based endpoint pool selection
  // Priority: X-Model header (fast path) > JSON body "model" field > "" (wildcard)
  if (!strcasecmp(pfe->last_header_name, "X-Model")) {
    if (length > 0 && length < sizeof(pfe->x_model_header)) {
      strncpy(pfe->x_model_header, at, length);
      pfe->x_model_header[length] = '\0';
    }
  }

  // The objective the request asks for, by name. Appended across value
  // fragments; the whole header name is compared.
  if (!pfe->odir)
    sp_obj_hint_val(&pfe->obj_hint,
                    sp_obj_hint_which(pfe->last_header_name,
                                      strlen(pfe->last_header_name)),
                    at, length);

  // The client's TTL, kept whole; it is read at the park and only when the
  // rule runs with fc_llmd_headers on.
  if (!pfe->odir &&
      sp_ttl_hint_which(pfe->last_header_name, strlen(pfe->last_header_name)))
    sp_ttl_hint_val(&pfe->ttl_hint, at, length);

  // AI Gateway: Extract X-Api-Key header for data-plane enforcement
  if (!strcasecmp(pfe->last_header_name, "X-Api-Key")) {
    if (length > 0 && length < sizeof(pfe->x_api_key_raw)) {
      strncpy(pfe->x_api_key_raw, at, length);
      pfe->x_api_key_raw[length] = '\0';
    }
  }

  // AI Gateway: accumulate the Authorization value for the JWT admission
  // arm. llhttp is fed per read and keeps state across llhttp_execute
  // calls, so one header value may arrive as SEVERAL fragments — and a
  // 2-4 KB JWT is long enough that a fragment boundary inside it is an
  // expected event, not a corner case. This capture therefore APPENDS,
  // unlike the short single-shot captures above, and stores the value RAW
  // (scheme tag included): the admission gate strips the Bearer prefix
  // after reassembly, so a boundary can never split the tag the dispatch
  // keys on. A new header name resets the accumulator (bearer_capturing
  // is cleared in handle_header_name), which also gives a repeated
  // Authorization header last-one-wins semantics, matching the captures
  // above. A value over the 4 KB cap is NOT stored truncated: a truncated
  // JWT would fail verification anyway, but as an indistinguishable
  // bad_signature — the oversize flag keeps the 401 reason honest.
  if (!strcasecmp(pfe->last_header_name, "Authorization")) {
    if (!pfe->bearer_capturing) {
      pfe->bearer_capturing = 1;
      pfe->bearer_len = 0;
      pfe->bearer_oversize = 0;
      pfe->bearer_raw[0] = '\0';
    }
    if (!pfe->bearer_oversize && length > 0) {
      if ((size_t)pfe->bearer_len + length >= sizeof(pfe->bearer_raw)) {
        pfe->bearer_oversize = 1;
        pfe->bearer_raw[0] = '\0';
        pfe->bearer_len = 0;
      } else {
        memcpy(pfe->bearer_raw + pfe->bearer_len, at, length);
        pfe->bearer_len += (uint16_t)length;
        pfe->bearer_raw[pfe->bearer_len] = '\0';
      }
    }
  }

  // FIXED: Properly match Host header using last_header_name instead of flawed http_hok/http_hvok logic
  // This prevents capturing wrong header values (e.g., User-Agent) as the hostname
  if (!strcasecmp(pfe->last_header_name, "Host")) {
    if (pfe->odir == 0 && length > 0)
      pfe->host_val = 1;
    if (length < sizeof(pfe->host_url)) {
      strncpy(pfe->host_url, at, length);
      pfe->host_url[length] = '\0';
      pfe->http_hvok = 1;  // Mark that we have the host value
    }
  }

#ifdef HAVE_HTTP_TRACE
  // Parse W3C Trace Context traceparent header (: Protocol Analyzer)
  // Format: 00-<trace_id>-<parent_id>-<flags>
  // Example: 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01
  if (!strcasecmp(pfe->last_header_name, "traceparent")) {
    if (is_tracing_enabled()) {
      char header_buf[128];
      if (length < sizeof(header_buf) - 1) {
        strncpy(header_buf, at, length);
        header_buf[length] = '\0';

        // Parse traceparent header
        uint8_t flags = 0;
        int ret = lxb_parse_traceparent(header_buf,
                                        &pfe->trace_id_hi,
                                        &pfe->trace_id_lo,
                                        &pfe->parent_span_id,
                                        &flags);
        if (ret == 0) {
          pfe->trace_flags = flags;
          pfe->has_traceparent = 1;
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[HTTP_TRACE] Parsed traceparent: trace_id=%016lx%016lx parent=%016lx flags=%02x",
                   pfe->trace_id_hi, pfe->trace_id_lo, pfe->parent_span_id, flags);
#endif
        } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[HTTP_TRACE] Failed to parse traceparent header: %s", header_buf);
#endif
        }
      }
    }
  }
#endif

#ifdef HAVE_PROXY_EXTRA_DEBUG
	// Show actual header value (first 50 chars) instead of always showing host_url
	char debug_val[64];
	size_t copy_len = (length < 50) ? length : 50;
	strncpy(debug_val, at, copy_len);
	debug_val[copy_len] = '\0';
	log_debug("Header val rcvd %s: %s%s!", pfe->last_header_name, debug_val,
	         (length > 50) ? "..." : "");
#endif

  // append EVERY parsed header into the bounded generic L7
  // store so l7_policy_evaluate (Plan 03/04) can match arbitrary HEADER/COOKIE
  // conditions, not just the ~8 named headers special-cased above. The named
  // cascade is left untouched (the AI path + existing CICD depend on it);
  // re-storing those names here is harmless. `at`/`length` are NOT NUL-terminated
  // (llhttp), and pfe->last_header_name IS NUL-terminated (set in handle_header_field),
  // so use the length-aware helper. The store is bounded (overflow dropped).
  l7_store_header_n(pfe, &pfe->l7_inbound_hops,
                    pfe->last_header_name, strlen(pfe->last_header_name),
                    at, length);

	return 0;
}

int
handle_url(llhttp_t *parser, const char *at, size_t length)
{
  llhttp_settings_t *settings = parser->settings;
  proxy_fd_ent_t *pfe;

  pfe = settings->uarg;
  assert(pfe);

  // Store full URL with query string (for query parameter extraction)
  if (length < sizeof(pfe->url_path)) {
    strncpy(pfe->url_path, at, length);
    pfe->url_path[length] = '\0';
  }

  // Store request path (pattern matches handle_header_val for Host)
  if (length < sizeof(pfe->request_path)) {
    strncpy(pfe->request_path, at, length);
    pfe->request_path[length] = '\0';
    pfe->http_path_ok = 1;  // Mark that we have the path
    /* Capacity permits apply to inference POSTs only; the method is read
     * here, where llhttp has it, for every request on the connection. */
    pfe->http_is_post = (parser->method == HTTP_POST) ? 1 : 0;

    // Store HTTP method for trace events (method is reliably available here)
    // This must be done during URL parsing before parser state is cleared
    // Note: Always call llhttp_method_name() rather than checking parser->method first,
    // as some methods (like DELETE) may have timing issues where parser->method appears
    // as 0 during the check but becomes valid immediately after
#ifdef HAVE_HTTP_TRACE
    const char *method_str = llhttp_method_name(parser->method);
    if (method_str && method_str[0] != '\0') {
      strncpy(pfe->http_method, method_str, sizeof(pfe->http_method) - 1);
      pfe->http_method[sizeof(pfe->http_method) - 1] = '\0';
      log_debug("[METHOD_STORE] fd=%d method_str='%s' stored='%s'",
                pfe->fd, method_str, pfe->http_method);
    } else {
      log_debug("[METHOD_STORE_SKIP] fd=%d method_str=%p (null or empty)",
                pfe->fd, method_str);
    }

#ifdef HAVE_PROXY_EXTRA_DEBUG
    // Enhanced debug log with method information
    log_debug("[HTTP_REQUEST] fd=%d odir=%d method=%s path='%s'",
              pfe->fd, pfe->odir, pfe->http_method, pfe->request_path);
#endif
#endif
  }

  return 0;
}
/* JSON functions (jsoneq, json_extract_string, compute_*_hash, extract_llm_prefix, compute_prefix_hash) moved to sockproxy_json.c */


/* CHWBL ring algorithms moved to sockproxy_lb.c */

/* Universal health mgmt moved to sockproxy_health.c */

/*
 * handle_new_connection - Accept and initialize new client connections
 *
 * Extracted from proxy_notifier to improve debuggability.
 * Handles: accept(), SSL handshake, ALPN negotiation, HTTP/2 setup,
 * session initialization, and registration with notification system.
 *
 * @param fd: Listen socket file descriptor
 * @param pfe: Proxy file descriptor entry for listen socket
 * @param ent: Proxy map entry containing config (SSL context, etc.)
 * @param key: Sockmap key (output parameter)
 * @param rkey: Reverse sockmap key (output parameter)
 * @param ep_sel: Endpoint selection data (output parameter)
 *
 * Runs on the listener shard, which polls listening sockets only, so the
 * TLS handshake and the registration below never hold up a relay worker.
 *
 * Returns: PROXY_ACCEPT_OK (accepted), PROXY_ACCEPT_NEXT (this connection
 * dropped, try the next one), PROXY_ACCEPT_DONE (backlog drained or accept
 * gated for this round), PROXY_ACCEPT_RESTART (restart the dispatch)
 */
int
handle_new_connection(int fd, proxy_fd_ent_t *pfe, proxy_map_ent_t *ent,
                      struct llb_sockmap_key *key, struct llb_sockmap_key *rkey,
                      proxy_ep_sel_t *ep_sel)
{
  int new_sd;
  int protocol;
  int retry;
  proxy_fd_ent_t *npfe1 = NULL;
  SSL *ssl = NULL;
  uint8_t fe_counted = 0;  /* this accept holds one fe_conns unit (connectionLimit) */

  /* : global total-footprint ingress backpressure (knob
   * LLB_PD_MAX_TOTAL_INFLIGHT). BEFORE accept(), if the bound is enabled
   * (pd_max_total_inflight() > 0, i.e. LLB_PD_MAX_TOTAL_INFLIGHT set) and the
   * global in-flight gauge has reached it, REFUSE this accept() — return WITHOUT
   * calling accept() so the SYN stays in the listen backlog and the kernel
   * applies natural TCP backpressure. This is the XDP-safest primitive under
   * --net=host: it touches NO established-conn epoll/XDP state and does NOT delete
   * the listener from the pollset. It pauses the listener instead: the poll slot
   * stays and only its events are held, so a backlog that will not be accepted
   * is not reported on every poll round (which spun the listener shard), and the
   * release of a context re-arms it once the gauge is under the bound again
   * (pfe_recycle; the health pass is the backstop). blocked counts the pauses.
   * A pause that cannot be taken falls back to declining this round. With the bound unset
   * (== 0) pd_admission_should_accept() always returns 1 ⇒ this whole block is a
   * no-op ⇒ the accept path is byte-identical to today. */
  {
    uint32_t total_bound = pd_max_total_inflight();
    if (total_bound > 0) {
      uint64_t cur = atomic_load_explicit(
          &global_stats.pd_admission_total_inflight, memory_order_relaxed);
      if (!pd_admission_should_accept(cur, total_bound)) {
        int prc = notify_pause_ent(proxy_struct->ns, fd, pd_accept_valve_open);
        if (prc != 0) {
          uint64_t blk = atomic_fetch_add_explicit(
              &global_stats.pd_admission_total_blocked, 1, memory_order_relaxed) + 1;
          /* Rate-limit the log so a sustained flood does not spam: every 1024th. */
          if ((blk & 1023u) == 1u) {
            log_debug("[PD_ADMISSION] accept gated: total_inflight=%lu >= bound=%u "
                     "(blocked_total=%lu, listener %s) — SYN held in listen backlog",
                     (unsigned long)cur, total_bound, (unsigned long)blk,
                     prc > 0 ? "paused" : "not paused");
          }
        }
        return PROXY_ACCEPT_DONE; // SYN stays queued in the backlog.
      }
    }
  }

  // Accept new connection. accept4(SOCK_CLOEXEC) rather than accept(): accepted
  // fds do NOT inherit the listener's close-on-exec flag, so a plain accept()
  // leaks every live client connection into any helper loxilb forks, holding
  // those connections open past their proxy session.
  struct sockaddr_storage peer_ss = { 0 };   /* for the handshake log only */
  socklen_t peer_sl = sizeof(peer_ss);
  new_sd = accept4(fd, (struct sockaddr *)&peer_ss, &peer_sl, SOCK_CLOEXEC);

  if (new_sd < 0) {
    if (errno != EWOULDBLOCK && errno != EAGAIN) {
      log_error("accept failed %s", strerror(errno));
    }
    return PROXY_ACCEPT_DONE; // backlog drained, or an error poll re-reports
  }
  /* The TLS handshake budget counts from here (proxy_ssl_accept). */
  uint64_t accept_ms = proxy_mono_ms();

  /* connectionLimit of the rule (proxy_map_ent.fe_conn_limit): the per-rule
   * client-connection ceiling the NAT datapath enforces at SYN time for NAT
   * rules and could never see for this listener. The unit is taken here, the
   * one point where a client leg comes into being, with a single fetch_add so
   * concurrent accept shards cannot both slip under the ceiling; it is
   * released once, in proxy_release_fd_ctx(reset=1), keyed on fe_counted.
   * Over the ceiling the connection is reset at once (SO_LINGER 0): an LLM
   * client learns in one RTT instead of waiting on a timeout, and no
   * listener pause/re-arm state is needed. With the limit unset (0) the unit
   * is still taken and nothing is ever refused: the gauge is what
   * activeConnections reports for a fullproxy rule, limit or no limit. */
  {
    uint32_t fe_lim = atomic_load_explicit(&ent->fe_conn_limit, memory_order_relaxed);
    uint64_t refused = 0;
    enum fe_limit_rc fe_rc = fe_limit_take(&ent->fe_conns, fe_lim,
                                           &ent->fe_conn_refused, &refused);
    if (fe_rc == FE_LIMIT_REFUSED) {
      struct linger lg = { .l_onoff = 1, .l_linger = 0 };
      setsockopt(new_sd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
      close(new_sd);
      if ((refused & 1023u) == 1u) {
        log_info("[FE_CONN_LIMIT] %s:%u refused accept at limit=%u "
                 "(refused_total=%lu)",
                 inet_ntoa(*(struct in_addr *)&ent->key.xip), ntohs(ent->key.xport),
                 fe_lim, (unsigned long)refused);
      }
      return PROXY_ACCEPT_NEXT;
    }
    fe_counted = (fe_rc == FE_LIMIT_TAKEN);
  }

  new_sd = get_mapped_proxy_fd(new_sd, 1);

  if (proxy_skmap_key_from_fd(new_sd, key, &protocol)) {
    log_error("skmap key from fd failed");
    if (ssl) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
    }
    close(new_sd);
    if (fe_counted) {
      fe_limit_release(&ent->fe_conns);
    }
    return PROXY_ACCEPT_NEXT;
  }

  proxy_sock_set_opts(new_sd, protocol);

  // SSL handshake if configured
  /* Read once: a rule taking over a kept listener replaces the context. */
  void *front_ctx = __atomic_load_n(&ent->val.ssl_ctx, __ATOMIC_ACQUIRE);
  /* A TCP listener's handshake runs on the leg's worker (proxy_tls_hs_begin),
   * unless LLB_TLS_HS_SYNC=1 or N2 selection keeps it here. */
  int hs_async = front_ctx && protocol == IPPROTO_TCP &&
                 pfe->seltype != PROXY_SEL_N2 && !proxy_tls_hs_sync_mode();
  if (front_ctx && hs_async) {
    ssl = SSL_new(front_ctx);
    assert(ssl);
    SSL_set_fd(ssl, new_sd);
    SSL_set_accept_state(ssl);
  } else if (front_ctx) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SSL_HANDSHAKE_START] fd=%d: ssl_ctx=%p, starting SSL_accept", new_sd, front_ctx);
#endif
    ssl = SSL_new(front_ctx);
    assert(ssl);
    SSL_set_fd(ssl, new_sd);
    int hs_end = SP_TLS_HS_END_ERROR;
    char hs_err[160];
    if (proxy_ssl_accept(ssl, new_sd, accept_ms, &hs_end, hs_err, sizeof(hs_err)) < 0) {
      char hs_peer[64];
      proxy_tls_hs_peer_text(&peer_ss, hs_peer, sizeof(hs_peer));
      proxy_tls_hs_note(hs_peer, ent->key.xip, ent->key.xport, hs_end,
                        proxy_mono_ms() - accept_ms, hs_err);
      SSL_free(ssl);
      close(new_sd);
      ssl = NULL;
      if (fe_counted) {
        fe_limit_release(&ent->fe_conns);
      }
      return PROXY_ACCEPT_NEXT;
    }
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[SSL_HANDSHAKE_OK] fd=%d: SSL_accept succeeded, ssl=%p", new_sd, ssl);
#endif

    // Note: Frontend TLS_HS event will be emitted later when we have pfe context
    // (after npfe1 is fully initialized below)
  } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[NO_SSL] fd=%d: No ssl_ctx configured (plaintext connection)", new_sd);
#endif
  }

  proxy_log("new accept()", key);
  log_trace("newfd = %d", new_sd);

  // Allocate and initialize new proxy entry. A leg whose handshake is still
  // to run gets its receive buffer when the handshake completes.
  npfe1 = hs_async ? pfe_alloc_bare() : pfe_alloc();   /* D2 root fix: pooled pfe shell */
  assert(npfe1);

  npfe1->stype = PROXY_SOCK_ACTIVE;
  npfe1->fd = new_sd;
  npfe1->seltype = pfe->seltype;
  npfe1->ep_num = -1;
  npfe1->pd_decode_ep_idx  = -1;  // Must be -1 so pd_select_decode falls through to min-load
  npfe1->pd_prefill_ep_idx = -1;  // Bug4-fix: prevent spurious active_conns decrement on early cleanup
  npfe1->head = ent;
  proxy_epval_t *ent_pool0 = sp_pool_first(ent);  /* the listener's first pool, read once */
  npfe1->ssl = ssl;
  npfe1->odir = 0;  // Client-facing connection
  npfe1->fe_counted = fe_counted;  // the fe_conns unit now belongs to this leg

  /* The address this connection came from, in text, for everything that
   * reports a request on it. Captured HERE rather than where the header
   * splice already reads it, because the splice runs only on a listener with
   * an L7 policy attached while every record on this connection wants the
   * address its request arrived from; and once, because a socket peer cannot
   * change over the life of a connection.
   *
   * The family is checked rather than assumed: a peer that is not IPv4
   * leaves the field EMPTY, which reads as "not known" and never as an
   * address. That matches the attribution walk, which cannot place an IPv6
   * hop in a range either. */
  {
    struct sockaddr_in cpeer;
    socklen_t cplen = sizeof(cpeer);
    if (getpeername(new_sd, (struct sockaddr *)&cpeer, &cplen) == 0 &&
        cpeer.sin_family == AF_INET) {
      inet_ntop(AF_INET, &cpeer.sin_addr, npfe1->l7_peer_ip,
                sizeof(npfe1->l7_peer_ip));
    }
  }

  /* The interface it arrived on, the other half of what a network-identity
   * binding matches. Read only while a binding that matches on an interface
   * exists: with none, a connection costs no system call for it. */
  if (ai_gw_netid_ifmatch())
    npfe1->l7_in_ifindex = sp_in_ifindex_read(new_sd);

  /* kTLS, the TLS_HS trace event and the protocol: for a handshake done
   * here (or no TLS) now, for one still to run when it completes. */
  if (hs_async) {
    npfe1->protocol_version = 1;
  } else {
    proxy_tls_hs_established(npfe1);
  }

  // Initialize session affinity fields
  npfe1->sticky_server_id = -1;
  npfe1->is_sticky = 0;
  npfe1->session_key[0] = '\0';
  npfe1->session_created = 0;
  npfe1->last_activity = 0;
  npfe1->idle_since = time(NULL);   /* the inactiveTimeout clock starts at accept */
  npfe1->affinity_type = PROXY_AFFINITY_NONE;

  // Initialize custom session header fields
  npfe1->custom_session_header_value[0] = '\0';
  npfe1->has_custom_session_header = 0;
  npfe1->session_header_name[0] = '\0';

  // Link to service entry and copy session header config
  npfe1->head = ent;
  if (ent && ent_pool0 && ent_pool0->session_header_enabled) {
    strncpy(npfe1->session_header_name, ent_pool0->session_header_name,
            sizeof(npfe1->session_header_name) - 1);
    npfe1->session_header_name[sizeof(npfe1->session_header_name) - 1] = '\0';
    log_debug("[NS_CONN_INIT] fd=%d session_header_name='%s' (sticky enabled)",
             new_sd, npfe1->session_header_name);
  } else {
    log_debug("[NS_CONN_INIT] fd=%d no session header (ent=%p ephash=%p enabled=%d)",
             new_sd, (void*)ent, ent ? (void*)ent_pool0 : NULL,
             (ent && ent_pool0) ? ent_pool0->session_header_enabled : 0);
  }

  // Copy SSE rule configuration to per-connection state (A-7)
  npfe1->sse_mode = 0;
  npfe1->ai_gw_mode = 0;           // AI-gateway connection marker (drives request accounting)
  npfe1->apikey_auth = 0;          // per-service X-Api-Key policy (drives the auth gate)
  npfe1->effective_model[0] = '\0'; // gate model resolution (pfe shells are pool-recycled)
  npfe1->resp_model[0] = '\0';
  npfe1->metric_ai_recorded = 0;   // per-request request-accounting dedup guard
  npfe1->max_stream_duration_sec = 0;
  npfe1->backend_keepalive_sec = 0;
  npfe1->inactive_timeout_sec = 0;
  npfe1->sse_active = 0;
  npfe1->stream_start_ts = 0;
  npfe1->bp_since = 0;
  npfe1->abandon_reason = 0;
  npfe1->end_cause = 0;
  npfe1->stream_end_ts = 0;
  memset(npfe1->sse_tail, 0, sizeof(npfe1->sse_tail));
  npfe1->sse_tail_len = 0;
  if (ent && ent_pool0) {
    npfe1->sse_mode = ent_pool0->sse_mode;
    npfe1->ai_gw_mode = ent_pool0->ai_gw_mode;
    npfe1->apikey_auth = ent_pool0->apikey_auth;
    npfe1->pd_rule = ent_pool0->pd_disagg_enabled ? 1 : 0;
    npfe1->max_stream_duration_sec = ent_pool0->max_stream_duration_sec;
    npfe1->backend_keepalive_sec = ent_pool0->backend_keepalive_sec;
    npfe1->inactive_timeout_sec = ent_pool0->inactive_timeout_sec;
  }

  // Initialize vLLM request ID state for new connection
  npfe1->vllm_request_id[0] = '\0';
  npfe1->has_vllm_request_id = 0;
  npfe1->request_id_injected = 0;
  npfe1->resp_request_id[0] = '\0';
  npfe1->resp_corr_set = 0;

  /* C-7: Frontend socket keepalive — override TCP_KEEPIDLE on the client-facing
   * socket so that aggressive cloud NAT tables on the client side also stay alive.
   * SO_KEEPALIVE is already enabled by proxy_sock_set_opts() above.
   * Failure is non-fatal: log and continue. */
  if (npfe1->backend_keepalive_sec > 0 && protocol == IPPROTO_TCP) {
    int kv = (int)npfe1->backend_keepalive_sec;
    if (setsockopt(new_sd, IPPROTO_TCP, TCP_KEEPIDLE, &kv, sizeof(kv)) != 0) {
      log_warn("[SSE] setsockopt(TCP_KEEPIDLE) on frontend fd=%d failed: %s",
               new_sd, strerror(errno));
    }
  }

  // Initialize cache tracking
  npfe1->cache_count = 0;
  npfe1->cache_total_size = 0;
  npfe1->cache_backpressure = 0;
  npfe1->read_paused = 0;
  npfe1->qos_parked = 0;      /* pfe shells are pool-recycled, never re-zeroed */
  npfe1->qos_park_ns = 0;
  npfe1->qos_was_parked = 0;
  npfe1->qos_park_seen_ts = 0;

  // Initialize HTTP parser
  llhttp_settings_init(&npfe1->settings);
  npfe1->settings.on_message_begin = handle_on_message_begin;
  npfe1->settings.on_headers_complete = handle_on_headers_complete;
  npfe1->settings.on_body = sp_mcp_h1_body;
  npfe1->settings.on_chunk_header = sp_h1_json_chunk_header;
  npfe1->settings.on_message_complete = handle_on_message_complete;
  npfe1->settings.on_header_field = handle_header_name;
  npfe1->settings.on_header_field_complete = sp_h1_header_field_complete;
  npfe1->settings.on_header_value = handle_header_val;
  npfe1->settings.on_header_value_complete = sp_h1_header_value_complete;
  npfe1->settings.on_url = handle_url;
  npfe1->settings.uarg = npfe1;
  llhttp_init(&npfe1->parser, HTTP_REQUEST, &npfe1->settings);
  
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[HTTP_PARSER_INIT] fd=%d: Parser initialized, ready for HTTP data", new_sd);
#endif

  /* Mark the shell in use and link it into the rule's connection list BEFORE
   * the fd is registered with the notifier. Registration publishes the shell
   * to the worker that owns the fd (fd modulo worker count, usually not this
   * thread); from that moment that worker can run the whole request and tear
   * the connection down. A teardown that found the shell unlinked recycled it
   * while this thread went on to link it, so the pool later handed out a node
   * that was still on the list, the list was cut at that node and finally
   * closed into a cycle every walker spun on under the global lock. */
  npfe1->used++;
  if (hs_async) {
    proxy_tls_hs_begin(npfe1, accept_ms, &peer_ss);
  }
  proxy_conn_list_add(ent, npfe1, "client");

  // Register with notification system (with retry for fd mapping)
  for (retry = 0; retry < PROXY_MAPFD_RETRIES; retry++) {
    if (sp_notify_arm(proxy_struct->ns, new_sd,
            NOTI_TYPE_IN|NOTI_TYPE_HUP, npfe1, npfe1->gen) == 0)  {
      break;
    }
    new_sd = get_mapped_proxy_fd(new_sd, 0);
    npfe1->fd = new_sd;
    if (npfe1->ssl) {
      SSL_set_fd(npfe1->ssl, new_sd);
    }
  }

  if (retry >= PROXY_MAPFD_RETRIES) {
    /* Nothing was published, so this thread still owns the connection: end
     * it as a full teardown does, under PROXY_LOCK like proxy_pdestroy. The
     * HTTP/2 session ALPN may have set up goes first. The release with
     * reset=1 then unlinks the shell, gives back the fe_conns unit, closes
     * the socket and frees the SSL object; with reset=0 it did only the
     * shutdowns, and the shell went back to the pool while the socket, the
     * SSL object and the connectionLimit unit stayed held for good. This
     * path runs when the notifier refuses the registration, which is under
     * load, where a unit lost per connection is worst. The release unlinks,
     * so there is no separate proxy_conn_list_del (unlinking twice logs an
     * [FDLIST] unlink miss). */
    log_error("failed to add new_sd %d", new_sd);
    proxy_destroy_eps(new_sd, ep_sel);
    PROXY_LOCK();
    proxy_h2_cleanup_session(npfe1);
    proxy_release_fd_ctx(npfe1, 1);
    PROXY_UNLOCK();
    pfe_recycle(npfe1);
    return PROXY_ACCEPT_NEXT;
  }

  // Setup backend path for certain protocols
  if (pfe->seltype == PROXY_SEL_N2 || protocol == IPPROTO_SCTP) {
    /* N2/SCTP is NOT a P/D path, so PD_SETUP_PARKED never arises here.
     * Capture rc defensively and treat any non-zero (parked included, though it
     * cannot occur) as a setup failure — these protocols have no parked-resume. */
    int sp_rc = setup_proxy_path(key, rkey, npfe1, NULL);
    if (sp_rc) {
      log_error("proxy setup failed %d - proto %d(sel %d)", fd, protocol, pfe->seltype);
      return PROXY_ACCEPT_RESTART;
    }
  }

  return PROXY_ACCEPT_OK;
}

/* (R1): pd_setup_and_forward return contract — the dispatch+forward
 * sequence (setup_proxy_path + P/D body-rewrite + backend forward) factored out of
 * handle_client_data so the bounded-admission RESUME path (pd_resume_parked) re-drives
 * the EXACT same code as a fresh dispatch (charged<=>dispatched holds; no divergent
 * second copy). */
#define SP_FWD_DONE      0   /* forwarded — caller breaks the read loop */
#define SP_FWD_RESTART  (-1) /* error — caller returns -1 (restart/close) */
#define SP_FWD_PARKED    2   /* held/suspended — caller keeps fd, does NOT forward/close */
#define SP_FWD_KEPT      7   /* refused by the capacity gate, connection kept for its next request */
#define SP_FWD_NOBACKEND 1   /* setup ok but rfd[0]<=0 — caller falls through (no forward) */
#define SP_FWD_CONNECTING 3  /* leg connecting — caller keeps fd; the writable event forwards */

static int pd_setup_and_forward(int fd, proxy_fd_ent_t *pfe,
                                struct llb_sockmap_key *key,
                                struct llb_sockmap_key *rkey,
                                const char *phurl);

/* (R1): dispatch + forward, factored verbatim out of handle_client_data
 * (was the inline `Setup backend connection` + `NOW forward accumulated data` block).
 * Used by BOTH the fresh-dispatch site and the bounded-admission resume so the two
 * paths can never diverge. Returns SP_FWD_PARKED / SP_FWD_RESTART / SP_FWD_DONE /
 * SP_FWD_NOBACKEND (see the #defines above). */
static int
pd_setup_and_forward(int fd, proxy_fd_ent_t *pfe,
                     struct llb_sockmap_key *key,
                     struct llb_sockmap_key *rkey,
                     const char *phurl)
{
  /* Keep-alive gate re-arm: both flags are consumed here. ka_keep_leg says
   * the framed request rides the previous request's backend leg; otherwise
   * the leg was already released and selection runs as for a first request.
   * Cleared before dispatch so a parked/resumed request and the next
   * boundary start clean. */
  int ka_keep_leg = pfe->ka_keep_leg && pfe->rfd[0] > 0 && pfe->n_rfd > 0 &&
                    pfe->rfd_ent[0] != NULL;
  pfe->ka_reparse = 0;
  pfe->ka_keep_leg = 0;

  /* EPP decisions and native P/D role selection run for every request.
   * The kept backend leg of the previous
   * request would carry this one to the same endpoint behind the EPP's
   * back. Give the leg up and take the setup path, where the EPP stage is.
   * Only for a NEXT request (the previous one's EPP phase is reported):
   * a leg whose connect just completed re-enters here for the SAME request
   * (proxy_backend_connect_event) and must ride on. */
  if (ka_keep_leg && pfe->epv &&
      (((proxy_epval_t *)pfe->epv)->epp_mode != EPP_MODE_OFF ||
       ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled) &&
      (pfe->epp_sid == 0 || pfe->epp_reported)) {
    log_debug("[PD_SETUP] fd=%d reselecting roles or EPP for the next request", pfe->fd);
    proxy_release_rfd_ctx(pfe);
    ka_keep_leg = 0;
  }

  if (ka_keep_leg) {
#ifdef HAVE_HTTP_TRACE
    /* The leg carries the request's trace identity and start time (copied at
     * setup for a fresh leg); refresh them for this request. */
    proxy_fd_ent_t *ka_be = pfe->rfd_ent[0];
    ka_be->trace_id_hi = pfe->trace_id_hi;
    ka_be->trace_id_lo = pfe->trace_id_lo;
    ka_be->parent_span_id = pfe->parent_span_id;
    ka_be->root_span_id = pfe->root_span_id;
    ka_be->trace_flags = pfe->trace_flags;
    ka_be->has_traceparent = pfe->has_traceparent;
    ka_be->req_start_ts = pfe->req_start_ts;
#endif
    log_trace("[KA_FIX] fd=%d forwarding on kept backend leg fd=%d",
              pfe->fd, pfe->rfd[0]);
    /* A kept leg is a transport, never a permit: this request takes its
     * own service and endpoint units before a byte rides the leg. A
     * refusal is answered on the client socket and closes the connection
     * (the leg goes with it). */
    if (pfe->epv && (((proxy_epval_t *)pfe->epv)->ai_gw_mode ||
                     ((proxy_epval_t *)pfe->epv)->mcp_stateless)) {
      proxy_epval_t *ka_epv = (proxy_epval_t *)pfe->epv;
      int g = sp_fc_h1_gate_service(pfe, ka_epv);
      if (g == 0)
        g = sp_fc_h1_gate_role(pfe, ka_epv, pfe->ep_num, FC_ROLE_NORMAL, 1);
      if (g == SP_FC_H1_QUEUED) {
        /* Parked: the kept leg is let go so the resumed request selects
         * afresh (the way the P/D boundary releases a stale leg), and the
         * client is suspended until its turn. The endpoint pin goes with
         * the leg: the resumed request runs setup_proxy_path, whose
         * selection takes a fresh bounded-load unit and overwrites ep_num,
         * and the parse-phase stale-unit guard does not run on the resume
         * path — so the unit this connection holds on ep_num is handed
         * back here, exactly as that guard would have. */
        proxy_release_rfd_ctx(pfe);
#ifdef HAVE_DP_GPU_ROUTING
        if (pfe->ep_num >= 0 && pfe->epv) {
          if ((ka_epv->select == PROXY_SEL_CHWBL ||
               ka_epv->select == PROXY_SEL_WRR_HASH) &&
              ka_epv->chwbl_config) {
            chwbl_dec_runtime(ka_epv, pfe->ep_num);
          }
          pfe->ep_num = -1;
          sp_pool_hold(&pfe->epv, NULL);
        }
#endif
        sp_fc_h1_park(pfe);
        return SP_FWD_PARKED;
      }
      if (g == SP_FC_H1_KEPT)
        return SP_FWD_KEPT;
      if (g != 0) {
        sp_client_refused_latch(pfe);
        return SP_FWD_RESTART;
      }
    }
  } else {
    // Setup backend connection. The request is framed and held in rcvbuf,
    // so the leg may be wired from the connect's writable event: the client
    // pauses until then and this forward runs from that event instead
    // (proxy_backend_connect_event re-enters here on the kept leg).
    pfe->connect_async_ok = 1;
    int sp_rc = setup_proxy_path(key, rkey, pfe, phurl);
    pfe->connect_async_ok = 0;
    /* parked = held/suspended. Keep the fd, do NOT forward
     * to a backend (there is none yet), do NOT close. resumes it. */
    if (sp_rc == PD_SETUP_PARKED) return SP_FWD_PARKED;
    if (sp_rc == PD_SETUP_KEPT) return SP_FWD_KEPT;
    if (sp_rc == SP_SETUP_CONNECTING) return SP_FWD_CONNECTING;
    if (sp_rc) {
      return SP_FWD_RESTART; // Restart
    }
  }

  // NOW forward accumulated data to backend
  if (pfe->rfd[0] > 0) {  // Backend connected successfully

    /* The proxy already acknowledged this expectation locally so it could
     * obtain the authoritative body model before endpoint selection. Never
     * forward the header and expose the client to a duplicate backend 100. */
    if (pfe->json_stream_continue_sent) {
      size_t old_len = pfe->rcv_off;
      int removed = sp_http_strip_expect_100_continue(pfe->rcvbuf,
                                                       &pfe->rcv_off);
      log_debug("[JSON_STREAM_CONTINUE] fd=%d stripped %d upstream Expect "
               "header(s), request bytes %zu->%zu", pfe->fd, removed,
               old_len, pfe->rcv_off);
    }

    /* Native P/D was prepared before its first connect. Plain forwarding
     * still adds response-usage accounting to its original request here. */
    if (pfe->pd_phase == PD_PHASE_NONE && !pfe->pd_sg_active)
      pd_request_usage_prepare(pfe, (proxy_epval_t *)pfe->epv);

    /* The request's head is whole at the buffer's first byte (the routing
     * parser framed it: http_hdrs_done). A rule with forwarded_for writes
     * X-Forwarded-For, -Proto and -Host itself, below, after the listener's
     * L7 policy; every other request on an HTTPS listener gets -Proto and
     * -Host added here, chunked or not, whatever its body. */
    int fwd_for = sp_pool_forwards_for(pfe->epv);

    if (!fwd_for && pfe->http_hdrs_done) {
      pfe->rcv_off = inject_forwarded_headers(pfe->rcvbuf, pfe->rcv_off, SP_SOCK_MSG_LEN,
                                              pfe->ssl != NULL || pfe->ktls_enabled);
      pfe_rcv_note(pfe);
    }

    /* NEW L7-gated request-header
     * injection — X-Forwarded-For (the inbound chain replaced by the real TCP
     * peer, or extended with it where the listener names the ranges its own
     * upstreams occupy) +
     * X-Forwarded-Port/Proto + insertHeaders SET/ADD/REMOVE. Gated on
 * node->has_l7_policy: a pure no-op for the AI peer /
     * un-configured listeners (has_l7_policy==0), so that path is
 * byte-for-byte unchanged. Runs AFTER inject_forwarded_headers and
 * before a rule's forwarded_for rewrite. */
    {
      proxy_map_ent_t *l7node = (proxy_map_ent_t *)pfe->head;
      if (l7node && l7_policy_on(l7node)) {
        pfe->rcv_off = l7_inject_req_headers_h1(pfe, l7node, pfe->rcvbuf,
                                                pfe->rcv_off, SP_SOCK_MSG_LEN, fd);
        pfe_rcv_note(pfe);
      }
    }

    /* The rule's own X-Forwarded-* last of the header edits that may write
     * those names, so the L7 policy's cannot outlive it: every request head
     * in the buffer, pipelined ones included (sockproxy_fwd_for.h). A buffer
     * whose heads cannot all be found is not forwarded, and the connection
     * ends: the client's values must not reach the backend. */
    if (fwd_for) {
      size_t ff_len = pfe->rcv_off;

      if (!pfe->http_hdrs_done || sp_fwd_for_apply(pfe, pfe->rcvbuf, &ff_len) < 0) {
        log_debug("[FWD_FOR] fd=%d the request heads cannot be rewritten whole: "
                  "nothing forwarded, closing", pfe->fd);
        sp_client_refused_close(pfe);
        return SP_FWD_RESTART;
      }
      pfe->rcv_off = ff_len;
      pfe_rcv_note(pfe);
    }

    /* Drop the tenant credential before it leaves the gateway. Runs after the
     * header policy so an operator-configured rule cannot re-add it. */
    if (pfe->http_pipelined) {
      size_t key_len = pfe->rcv_off;

      if (sp_strip_key_later_heads(pfe, pfe->rcvbuf, &key_len) < 0) {
        sp_client_refused_close(pfe);
        return SP_FWD_RESTART;
      }
      pfe->rcv_off = key_len;
    }
    pfe->rcv_off = ai_strip_upstream_api_key(pfe, pfe->rcvbuf, pfe->rcv_off,
                                             SP_SOCK_MSG_LEN, 1);
    pfe->rcv_off = sp_llmd_forward_headers(pfe, pfe->rcvbuf, pfe->rcv_off,
                                           SP_SOCK_MSG_LEN, 1);
    pfe->rcv_off = sp_native_priority_strip(pfe, pfe->rcvbuf, pfe->rcv_off);

    /* P/D request-ID override — generate with prefill/decode addresses
 * so vllm-router can route correctly. Must happen BEFORE normal path. */
    if (pfe->pd_phase == PD_PHASE_PREFILL_SENDING && pfe->epv) {
      proxy_epval_t *pd_epval = (proxy_epval_t *)pfe->epv;
      int p_idx = pfe->pd_prefill_ep_idx;
      int d_idx = pfe->pd_decode_ep_idx;
      if (p_idx >= 0 && d_idx >= 0 &&
          p_idx < pd_epval->n_eps && d_idx < pd_epval->n_eps) {
        char p_addr[64], d_addr[64];
        struct in_addr p_in = { .s_addr = pd_epval->eps[p_idx].xip };
        struct in_addr d_in = { .s_addr = pd_epval->eps[d_idx].xip };
        /* Use NIXL side-channel port if configured, else fall back to HTTP port */
        uint16_t p_port = pd_epval->eps[p_idx].nixl_port ?
                          ntohs(pd_epval->eps[p_idx].nixl_port) :
                          ntohs(pd_epval->eps[p_idx].xport);
        uint16_t d_port = pd_epval->eps[d_idx].nixl_port ?
                          ntohs(pd_epval->eps[d_idx].nixl_port) :
                          ntohs(pd_epval->eps[d_idx].xport);
        snprintf(p_addr, sizeof(p_addr), "%s:%u",
                 inet_ntoa(p_in), p_port);
        snprintf(d_addr, sizeof(d_addr), "%s:%u",
                 inet_ntoa(d_in), d_port);
        /* Override: generate P/D-aware request ID with endpoint addresses */
        pfe->vllm_request_id[0] = '\0';
        pfe->request_id_injected = 0;
        generate_vllm_request_id(pfe, p_addr, d_addr);

        /* Update Content-Length for rewritten prefill body */
        pd_update_content_length(pfe->rcvbuf, &pfe->rcv_off,
                                 SP_SOCK_MSG_LEN, pfe->pd_prefill_body_len);
        pfe_rcv_note(pfe);
        /* R2 [FRAME_MISMATCH] instrument (log-only): rewritten prefill CL site.
         * decl_cl uses the rewritten body len so candidate-2
         * (CL-rewrite divergence) is distinguishable from the
         * parser-owned CL logged at the forward site below. */
        pd_frame_mismatch_log(pfe, pfe->rcvbuf, pfe->rcv_off,
                              pfe->pd_prefill_body_len,
                              "cl_rewrite_prefill");
      }
    } else {
      /* Auto-generate vLLM request ID if absent (AI Gateway mode only).
       * Must happen after setup_proxy_path (which sets epv) and after
       * inject_forwarded_headers, but before proxy_multiplexor forwards data. */
      if (pfe->epv) {
        proxy_epval_t *tepval = (proxy_epval_t *)pfe->epv;
        if (tepval->ai_gw_mode && pfe->vllm_request_id[0] == '\0') {
          generate_vllm_request_id(pfe, NULL, NULL);
        }
      }
    }

    /* Inject X-Request-Id header if auto-generated.
     * Skip injection when client provided the header (has_vllm_request_id=1). */
    if (pfe->vllm_request_id[0] != '\0' &&
        !pfe->has_vllm_request_id && !pfe->request_id_injected) {
      size_t inject_len = pfe->rcv_off;
      int rc_inj = inject_request_id_header(pfe->rcvbuf, &inject_len,
                                            SP_SOCK_MSG_LEN,
                                            pfe->vllm_request_id);
      if (rc_inj == 0) {
        pfe->rcv_off = inject_len;
        pfe_rcv_note(pfe);
        pfe->request_id_injected = 1;
      }
    }

    /* Save complete headers (with X-Request-Id) for decode phase (vLLM) or
     * for the pair-retry re-injection (SGLang dual dispatch) */
    if ((pfe->pd_phase == PD_PHASE_PREFILL_SENDING || pfe->pd_sg_active) &&
        !pfe->pd_saved_headers) {
      uint8_t *hdr_end = memmem(pfe->rcvbuf, pfe->rcv_off, "\r\n\r\n", 4);
      if (hdr_end) {
        size_t hdr_len = (size_t)(hdr_end + 4 - pfe->rcvbuf);
        pfe->pd_saved_headers = malloc(hdr_len);
        if (pfe->pd_saved_headers) {
          memcpy(pfe->pd_saved_headers, pfe->rcvbuf, hdr_len);
          pfe->pd_saved_headers_len = hdr_len;
        }
      }
    }

    PROXY_ENT_LOCK(pfe);
    pfe_ent_accouting(pfe, pfe->rcv_off, 0);
    PROXY_ENT_UNLOCK(pfe);

    /* [PD_DECISION] R3 hang-RCA instrument (LOG-ONLY, 2026-06-26). Emits ONE line per
     * forwarded request recording the P/D-vs-plain routing decision and the exact fields
     * that discriminate the two hang mechanisms found in the timeout=260 discriminator:
     *   M-i  is_streamable (>64KB body) → JSON body-scan bypass → P/D skipped → PLAIN
     *   M-ii keep-alive re-entry / stale ep/rfd → 2nd req mis-routed PLAIN
     * decision=PLAIN with disagg=1 is the bug signature (request that SHOULD be P/D but
     * fell to the un-reaped plain path). Correlate reqid with the client x-request-id to
     * map the 13–17 hung requests onto these decisions. Unconditional log_info so the
     * evidence is present regardless of HAVE_PROXY_EXTRA_DEBUG. */
    {
      int pd_dis = (pfe->epv &&
                    ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled) ? 1 : 0;
      log_debug("[PD_DECISION] fd=%d reqid=%s has_reqid=%d cl=%zu streamable=%d "
               "disagg=%d odir=%d pd_phase=%d n_rfd=%d ep_num=%d decision=%s",
               pfe->fd,
               pfe->vllm_request_id[0] ? pfe->vllm_request_id : "-",
               pfe->has_vllm_request_id, pfe->http_content_length,
               pfe->is_streamable, pd_dis, pfe->odir, (int)pfe->pd_phase,
               pfe->n_rfd, pfe->ep_num,
               pfe->pd_phase == PD_PHASE_PREFILL_SENDING ? "PD_PREFILL" :
               (pfe->pd_sg_active && pfe->pd_phase == PD_PHASE_NONE) ?
                   "PD_SG_DUAL" : "PLAIN");
    }

    /* P/D-aware forwarding — dialect dispatch, or normal multiplexor. The
     * dialect states below are only reachable after the prepare step ran
     * under a live epval, so the cached ops pointer is always present. */
    /* A streamable request skipped body buffering, so bootstrap injection is
     * impossible. On an SGLang-dialect disagg rule a bootstrap-less PLAIN
     * relay is never servable (disaggregation-mode engines reject or park
     * it), so refuse it fail-closed before any backend bytes move. vLLM
     * dialect rules keep their fail-open PLAIN degradation — a standalone
     * relay is served there. */
    if (pfe->epv && pfe->is_streamable &&
        !pfe->pd_sg_active && pfe->pd_phase == PD_PHASE_NONE &&
        ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled &&
        ((proxy_epval_t *)pfe->epv)->pd_engine == PD_ENGINE_SGLANG) {
      pd_sg_oversize_reject(pfe);
    } else if (pfe->epv && ((proxy_epval_t *)pfe->epv)->pd_ops &&
        (pfe->pd_phase == PD_PHASE_PREFILL_SENDING ||
         (pfe->pd_sg_active && pfe->pd_phase == PD_PHASE_NONE))) {
      /* As in the plain branch below: the ID is taken across before a byte
       * is written. The SGLang dispatch writes to its prefill leg while the
       * phase is still NONE, so a leg failing in that write is answered by
       * proxy_backend_leg_unanswered like a plain one. */
      proxy_request_id_forward_snapshot(pfe);
      ((proxy_epval_t *)pfe->epv)->pd_ops->dispatch(pfe);
    } else {
      /* R2 [FRAME_MISMATCH] instrument (log-only): generic multiplexor forward
       * site — declared (parser-owned) CL vs actual relayed body. */
      pd_frame_mismatch_log(pfe, pfe->rcvbuf, pfe->rcv_off,
                            pfe->http_content_length, "multiplexor");
      /* The request's ID is taken across BEFORE its first byte is written
       * to a backend: a leg that fails during that write, or right after it,
       * is answered for this request by the ID it is forwarded under
       * (proxy_send_backend_unreachable_forwarded), and the reset below has
       * not run yet. The reset takes the same snapshot again. */
      proxy_request_id_forward_snapshot(pfe);
      if (proxy_multiplexor(pfe, pfe->rcvbuf, pfe->rcv_off)) {
        return SP_FWD_RESTART; // Restart
      }
    }

    /* F-GPU-4: a STREAMED request (early-backend-connect) reaches this reset
     * with only its headers (+ any first-segment body fragment) forwarded —
     * http_pok==0 because llhttp never saw message-complete. The reset below
     * erases every marker of that in-flight body, so without this tracker the
     * next read (a) trips the KA-FIX stale-leg release (rcv_off==0 looks like
     * a request boundary), and (b) re-enters the parse phase, where body bytes
     * become garbage "requests" sprayed across Tier-2 backends (live signature:
     * backend 400 "Invalid HTTP request received" / json_invalid, one fresh
     * backend conn per 64KB chunk). Record the outstanding body byte count;
     * the read path relays exactly that many bytes before parsing again. */
    pfe->stream_body_remaining = 0;
    if (pfe->is_streamable && !pfe->http_pok && pfe->http_content_length > 0) {
      uint8_t *sb_hdr_end = memmem(pfe->rcvbuf, pfe->rcv_off, "\r\n\r\n", 4);
      size_t sb_hdr_len = sb_hdr_end ? (size_t)(sb_hdr_end + 4 - pfe->rcvbuf)
                                     : pfe->rcv_off;
      size_t sb_body_fwd = pfe->rcv_off > sb_hdr_len ?
                           pfe->rcv_off - sb_hdr_len : 0;
      if (pfe->http_content_length > sb_body_fwd) {
        pfe->stream_body_remaining =
            sp_stream_body_remaining(pfe->http_content_length,
                                     sb_body_fwd + pfe->json_guard_tail_len);
        log_debug("[STREAM_BODY_TRACK] fd=%d streamed request: %zu of %zu body "
                 "bytes forwarded with headers, %zu outstanding — relay mode "
                 "until drained", pfe->fd, sb_body_fwd,
                 pfe->http_content_length, pfe->stream_body_remaining);
      }
    }

    // Reset buffer and parser for next request (HTTP keep-alive)
    pfe->rcv_off = 0;
    pfe->parsed_off = 0;
    pfe->http_pok = 0;
    pfe->http_hok = 0;
    pfe->http_hvok = 0;
    pfe->host_url[0] = '\0';
    pfe->http_hdrs_done = 0;
    pfe->http_body_complete = 0;
    pfe->http_content_length = 0;
    pfe->is_streamable = 0;
    pfe->ai_gw_stream_gated = 0;
    pfe->json_stream_route_pending = 0;
    pfe->json_stream_continue_sent = 0;

    /* Snapshot the effective model BEFORE the model sources are cleared below:
     * the backend response has not arrived yet, and its consumers (SSE
     * activation/[DONE] metrics, stream cap/reaper, P/D completion records)
     * resolve the model via proxy_effective_model() → resp_model. */
    if (pfe->effective_model[0] != '\0') {
      strncpy(pfe->resp_model, pfe->effective_model, sizeof(pfe->resp_model) - 1);
    } else if (pfe->x_model_header[0] != '\0') {
      strncpy(pfe->resp_model, pfe->x_model_header, sizeof(pfe->resp_model) - 1);
    } else {
      strncpy(pfe->resp_model, pfe->prefix_key.model, sizeof(pfe->resp_model) - 1);
    }
    pfe->resp_model[sizeof(pfe->resp_model) - 1] = '\0';
    pfe->effective_model[0] = '\0';  // per-request, like the captures below

    memset(&pfe->prefix_key, 0, sizeof(pfe->prefix_key));  // P0.2: Reset prefix
    pfe->has_conv_id = 0;  // P0.3: Reset conversation ID flag
    memset(pfe->conversation_id, 0, sizeof(pfe->conversation_id));  // P0.3: Clear conversation ID

    // Reset custom session header for next request on same connection
    // Each request must extract its own session header independently
    pfe->custom_session_header_value[0] = '\0';
    pfe->has_custom_session_header = 0;
    pfe->x_model_header[0] = '\0';  // Reset X-Model header for next request
    sp_obj_hint_reset(&pfe->obj_hint);
    sp_ttl_hint_reset(&pfe->ttl_hint);


    /* Snapshot the correlation key BEFORE the reset below clears it, for the
     * same reason resp_model is snapshotted above: this request has only been
     * forwarded, and its response-phase consumers — the completion record, the
     * token settle, the teardown release — all run after this point and
     * resolve the key via proxy_request_id() → resp_request_id. */
    proxy_request_id_forward_snapshot(pfe);
    /* The derived origin needs carrying across for the same reason and at the
     * same moment: this request has only been forwarded, and the record that
     * reports where it came from is written in its response phase. */
    l7_origin_snapshot(pfe);
    l7_origin_reset(pfe);

    // Reset vLLM request ID for next request on keep-alive connection
    pfe->vllm_request_id[0] = '\0';
    pfe->has_vllm_request_id = 0;
    pfe->request_id_injected = 0;

    // TRUNCATION FIX: reset per-request SSE/streaming state at the keep-alive
    // boundary. The resets above clear HTTP-parse + (below) P/D-orchestration state, but
    // NOTHING clears the SSE stream fields — neither this boundary nor pd_cleanup(). So on
    // a REUSED keep-alive connection request N+1 inherited request N's sse_active=1 and
    // stream_end_ts!=0 (and a stale sse_tail). That made the SSE-activation block
    // (~:1335, gated on !sse_active) AND the data:[DONE] scanner (~:1380, gated on
    // stream_end_ts==0) BOTH skip for N+1 → its decode stream never advanced to
    // DECODE_STREAMING and its [DONE] terminator was never detected → loxilb never
    // completed the response → client truncation (ClientPayloadError / ServerDisconnected).
    // Discriminator-proven keep-alive-only (FRESH=0%, REUSE=13-22%) with the decode EP calm
    // (0 aborts, peak 12 conc) — i.e. NOT decode pressure/topology, a pure state-reset miss.
    // These fields belong to request N's (now-finished) response stream; N+1's response has
    // not begun (we just forwarded N+1's prefill), so the reset is unconditional and safe.
    if (pfe->sse_active || pfe->stream_end_ts != 0 || pfe->sse_tail_len) {
      log_debug("[KA_SSE_RESET] fd=%d clearing stale stream state before next keep-alive "
               "request (sse_active=%d stream_end_ts=%ld sse_tail_len=%d)",
               pfe->fd, pfe->sse_active, (long)pfe->stream_end_ts, pfe->sse_tail_len);
    }
    if (pfe->sse_active) {
      /* The stream never reached its terminator; end it here rather than
       * leave the active-streams gauge counting it. */
      llb_ai_stream_end("", (char *)proxy_effective_model(pfe));
    }
    pfe->sse_active = 0;
    pfe->stream_start_ts = 0;
    pfe->bp_since = 0;
    pfe->abandon_reason = 0;
    pfe->end_cause = 0;
    pfe->stream_end_ts = 0;
    pfe->sse_tail_len = 0;
    pfe->pd_last_decode_ts = 0;

    // Reset P/D state ONLY when not in active P/D flow.
    // During P/D, the prefill phase sets pd_phase=PREFILL_WAITING
    // and we must preserve it until the decode phase completes.
    // load-signal fix: ALSO preserve an in-flight single-role KV load
    // unit (kv_sr_load_held). This keep-alive reset runs right AFTER forwarding
    // the request, BEFORE the backend generates. pd_cleanup() here releases the
    // single-role active_conns unit — so previously the unit lived only for the
    // sub-millisecond forward window and the adaptive/CHWBL selector saw a
    // near-zero load signal (proven live: a 20s in-flight HIT contributed 0 to
    // the selector's totalLoad), collapsing to a single-EP hot-spot. Like P/D
    // state, the unit must survive this boundary and span the generation; it is
    // released at the NEXT request's selection (prior response provably done —
    // release-before-acquire in sockproxy_ep.c) or at connection teardown
    // (proxy_release_fd_ctx -> pd_cleanup). P/D is unaffected: kv_sr_load_held
    // is 0 on every P/D connection.
    if ((pfe->pd_phase == PD_PHASE_NONE ||
         pfe->pd_phase == PD_PHASE_ERROR) &&
        !pfe->kv_sr_load_held) {
      pd_cleanup(pfe);
      pfe->pd_phase = PD_PHASE_NONE;
    }

    if (!pfe->json_guard_streaming)
      llhttp_init(&pfe->parser, HTTP_REQUEST, &pfe->settings);

    /* The backend now owns this request, so until its response is framed the
     * client is owed an answer. A half-close arriving in that window must not
     * tear the pair down; one arriving outside it is an ordinary close. */
    pfe->resp_outstanding = 1;

#if defined(HAVE_SOCKOPS)
    /* The request is handed to the backend and rcvbuf is reset; the request
     * direction can be activated unless a streamed body is still outstanding
     * or the backend's send cache is not empty yet (the cache drain and the
     * body relay retry). */
    proxy_peer_map_activate_req(pfe);
#endif

    // CRITICAL FIX: Break read loop after forwarding request to backend
    // We must wait for backend response, not continue reading from client
    // The client has sent its full request and is waiting for response
    // Continuing to read would cause EIO on kTLS sockets
    return SP_FWD_DONE;
  }

  return SP_FWD_NOBACKEND;  /* setup ok but backend not connected */
}

/* (R1): RESUME a parked client fd — runs ON THE PARKED FD'S OWNER WORKER
 * (registered as notify_cbs.resume; the slot-freeing thread only enqueued the fd +
 * woke this worker). All pfe mutation/dispatch therefore stays on the owner thread =
 * the Phase-89/90 cross-thread UAF invariant.
 *
 * Resumability (design §9 verify-before-build #1 — CONFIRMED): no extra park-time
 * state was needed. setup_proxy_path() itself rebuilds `key` from the fd via
 * proxy_skmap_key_from_fd(pfe->fd,...); `rkey` is unused on the P/D path; `flt_url`
 * is recoverable as pfe->host_url (gated by pfe->http_hvok). The full request bytes
 * are still buffered in pfe->rcvbuf (the request was fully read+parsed BEFORE the
 * park; park only set read_paused + HUP-only + pd_phase=PARKED and returned, never
 * resetting rcv_off). So resume RE-DRIVES (does not re-read).
 *
 * Steps: resolve the pfe (gen-validated via the notifier's captured gen), confirm it
 * is still PARKED, un-pause + re-arm EPOLLIN|HUP capturing the CURRENT gen, clear the
 * park markers + pd_phase, then re-drive pd_setup_and_forward — the SAME dispatch path
 * a fresh request takes. If it parks again (still capped) that's fine; if it errors,
 * close cleanly. */
void
pd_resume_parked(int fd)
{
  if (fd <= 0 || !proxy_struct || !proxy_struct->ns) {
    return;
  }

  uint64_t reg_gen = 0;
  proxy_fd_ent_t *pfe = (proxy_fd_ent_t *)notify_priv_of_fd(proxy_struct->ns, fd, &reg_gen);
  if (!pfe) {
    /* fd no longer registered (closed/recycled since wake was queued) — drop. */
    return;
  }

  /* Staleness guards (Phase-89): the slot must still be THIS fd and THIS generation,
   * and still in the PARKED state we enqueued. A recycle (gen bump / fd mismatch) or
   * a state change means the parked identity is gone — drop the resume safely. */
  if (pfe->fd != fd) {
    return;
  }
  if (atomic_load_explicit(&pfe->gen, memory_order_acquire) != reg_gen) {
    log_warn("[PD_ADMISSION] resume fd=%d: gen mismatch (slot recycled) — drop", fd);
    return;
  }

  if (pfe->pd_reply.active)
    return; /* no admission/QoS wake may re-enter a terminal refusal */

  /* A response the reaper thread owes this client (pd_reap_respond): it is
   * written here, on the socket's owner, and the connection ends. Before the
   * park gate, because the reaper ends parked clients too. */
  if (pfe->reap_resp) {
    sp_reap_finish(pfe);
    return;
  }

  /* Tier-1 shaper wake rides the same owner-worker resume path. A QoS park
   * never consumed the pending payload, so re-arming EPOLLIN is the whole
   * resume — level-triggered poll re-drives handle_client_data with a
   * refilled bucket. Handled before the P/D-park gate below (a QoS-parked
   * fd is not in PD_PHASE_PARKED). */
  if (qos_resume_reader(fd, pfe)) {
    return;
  }

  if (pfe->pd_phase != PD_PHASE_PARKED) {
    /* Already resumed/reaped/torn down by another edge — idempotent no-op. */
    return;
  }

  /* A request evicted from the capacity queue for a higher band
   * (fc_shed_queue) is woken for its answer: claimed here, on the socket's
   * owner, it gets 429 admission_shed with its wait and the connection goes
   * on to its next request, as a queue-full 429 leaves it. Only a request
   * whose connection cannot carry another (its body not whole in the
   * buffer) is answered with a close and ended. Whoever claims the eviction
   * first owns the answer: this resume, the 1 Hz pass for a wake that was
   * lost (it cannot drive the connection on, so it closes), a drain, or the
   * client's own departure, which drops it. */
  /* One compare-and-swap on the permit's state decides a request in the
   * capacity queue (fc_queue_owner_resume): a resume that comes after the
   * 1 Hz pass, the deadline or a drain decided it does nothing, and the
   * answer that path owes arrives on its own. */
  int fc_resume = fc_queue_owner_resume(pfe->fc.fc, &pfe->fc, qos_now_ns());
  if (fc_resume == FC_RESUME_DECIDED || fc_resume == FC_RESUME_WAIT) {
    return;
  }
  if (fc_resume == FC_RESUME_EVICTED) {
    if (sp_h1_refusal_keeps_connection(pfe)) {
      if (sp_fc_shed_answer_kept(pfe) == 0) {
        pfe->park_ep_idx   = -1;
        pfe->park_start_ts = 0;
        pfe->pd_phase      = PD_PHASE_NONE;
        cresp_note_local_answer(pfe);
        sp_h1_kept_request_reset(pfe);
        pfe->read_paused = 0;
        sp_notify_arm(proxy_struct->ns, pfe->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                      pfe, pfe->gen);
        PROXY_ENT_LOCK(pfe);
        sp_h1_hold_done(pfe);
        PROXY_ENT_UNLOCK(pfe);
        return;
      }
      return;                      /* answered with a close, or cut short: ended */
    }
    pfe->pd_phase = PD_PHASE_ERROR;
    pfe->reap_resp = SP_REAP_FC_SHED;
    sp_reap_finish(pfe);
    return;
  }

  /* A request waiting in the capacity queue is resumed only for its turn
   * (FC_RESUME_WAIT returned above): it stays parked as it is (reads paused,
   * hang-up armed) until its turn, its deadline or its client's departure. */

  /* The same for the P/D FIFO: its entry is popped for its turn (a slot
   * returned, a drain) before the wake. A wake of another kind meanwhile (a
   * late one of an earlier request on this connection: the generation is the
   * connection's) finds the entry still there, and leaving the park now would
   * strand the entry: a later pop would wake whatever request the connection
   * holds then, out of turn, and the head's turn would be spent on it. */
  if (pd_parked_turn_pending((proxy_epval_t *)pfe->epv, pfe)) {
    return;
  }

  /* Un-pause + re-arm EPOLLIN|HUP, capturing the CURRENT gen (gen-guard preserved). */
  pfe->read_paused = 0;
  sp_notify_arm(proxy_struct->ns, pfe->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe, pfe->gen);

  /* A request parked by the capacity gate: its turn came (a unit was
   * released and its entry popped). The wait is recorded and the permit
   * leaves the queue state marked woken, so the gate it re-runs below takes
   * the unit ahead of newcomers. Ordered after the reaper's and the
   * shaper's resumes above and before the prefill park below: a connection
   * is in at most one of these states at a time. */
  if (fc_resume == FC_RESUME_TURN) {
    uint64_t q_now = qos_now_ns();
    log_debug("[AIGateway] fd=%d woken after %llu ms in the queue", fd,
              (unsigned long long)((q_now > pfe->fc.q_enqueue_ns ?
                                    q_now - pfe->fc.q_enqueue_ns : 0) / 1000000ULL));
  }

  /* Clear park markers; the conn re-enters dispatch as a fresh request. pd_phase back
   * to NONE so pd_setup_and_forward's P/D entry block (gated on PD_PHASE_NONE) runs.
   * A request leaving the P/D prefill park hands its start to the capacity
   * queue, should a role ceiling make it wait there (sp_fc_h1_gate_pd_roles):
   * one wait, counted from its first park. Both clocks are CLOCK_MONOTONIC.
   * The next binding of the permit (the push, or the next request's
   * service gate) clears it. */
  pfe->fc.q_first_ns = pfe->park_start_ts;
  pfe->park_ep_idx   = -1;
  pfe->park_start_ts = 0;
  pfe->pd_phase      = PD_PHASE_NONE;

  /* Reconstruct the dispatch from the pfe alone (see Resumability note). */
  struct llb_sockmap_key key = { 0 };
  struct llb_sockmap_key rkey = { 0 };
  const char *phurl = pfe->http_hvok ? pfe->host_url : NULL;

  log_debug("[PD_ADMISSION] fd=%d RESUME (owner worker) — re-driving dispatch", fd);

  int fwd_rc = pd_setup_and_forward(fd, pfe, &key, &rkey, phurl);
  if (fwd_rc == SP_FWD_PARKED || fwd_rc == SP_FWD_CONNECTING || fwd_rc == SP_FWD_KEPT) {
    /* Still all-capped — re-parked (held again), or held for the backend
     * leg's connect: nothing more to do here, the next slot-free wake or
     * the leg's writable event drives it on. */
    return;
  }
  if (fwd_rc == SP_FWD_RESTART) {
    /* Real error on re-dispatch — close cleanly via the standard path (deregister +
     * single-owner free). Mirrors the caller's `return -1 // Restart` semantics. */
    log_error("[PD_ADMISSION] fd=%d resume re-dispatch failed — closing", fd);
    notify_delete_ent(proxy_struct->ns, fd, 0);  /* evict=0 => cascades proxy_pdestroy (single owner) */
    return;
  }
  /* SP_FWD_DONE / SP_FWD_NOBACKEND: dispatched (or setup ok, awaiting backend) —
   * normal relay proceeds on this owner worker. */
}

/* The writable or error event of a backend leg whose connect setup_proxy_path
 * left in flight. Runs on the worker that owns both legs (the leg was pinned
 * to the client's worker), the thread that would have run the rest of the
 * setup had the connect been synchronous, and consumes the event whole.
 *
 * Connected: the PROXY header goes first, then the acceleration decisions
 * the setup deferred, then the leg switches to relay events, the client's
 * reads resume and the request it held is forwarded on the kept leg through
 * pd_setup_and_forward: the tail a synchronous setup would have run.
 *
 * Failed (refused, the handshake deadline, the backstop's shutdown): the
 * endpoint's circuit breaker records the failure, the client gets the 502 a
 * refused synchronous connect gave it, and the leg's ordinary destroy path
 * tears the pair down. */
int
proxy_backend_connect_event(int fd, proxy_fd_ent_t *pfe, int type)
{
  proxy_fd_ent_t *client = pfe->n_rfd > 0 ? pfe->rfd_ent[0] : NULL;
  proxy_map_ent_t *ent = (proxy_map_ent_t *)pfe->head;
  proxy_epval_t *epv = client ? (proxy_epval_t *)client->epv : NULL;
  smap_key_t key = { 0 };
  smap_key_t rkey = { 0 };
  int protocol = 0;
  int epprotocol = 0;
  int err;
  int preconnect_error = 0;
  socklen_t error_len = sizeof(preconnect_error);
  /* SO_ERROR proves handshake failure before any HTTP bytes are forwarded.
   * A successful connection that later closes is never replayed. */
  if (epv && epv->mcp_stateless) {
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &preconnect_error, &error_len) != 0)
    preconnect_error = errno;
  if (!preconnect_error && (type & (NOTI_TYPE_HUP | NOTI_TYPE_ERROR))) {
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0)
      preconnect_error = ETIMEDOUT;
  }
  }

  proxy_connect_pending_clear(pfe);

  err = preconnect_error ? preconnect_error : proxy_setup_ep_connect_complete(fd, pfe->connect_pp2_len ? pfe->connect_pp2 : NULL,
                                        pfe->connect_pp2_len);
  if (err == 0 && (type & (NOTI_TYPE_HUP | NOTI_TYPE_ERROR))) {
    /* No socket error but the leg is gone: the backstop's shutdown. */
    err = ETIMEDOUT;
  }
  if (err == 0 && (!client || client->fd <= 0 ||
                   proxy_skmap_key_from_fd(client->fd, &key, &protocol) ||
                   proxy_skmap_key_from_fd(fd, &rkey, &epprotocol))) {
    err = ENOTCONN;
  }
  if (err == 0 && pfe_rcvbuf_alloc(pfe)) {
    err = ENOMEM;
  }

  if (err) {
    if (epv && client->ep_num >= 0 && client->ep_num < epv->n_eps) {
      log_error("connect %s:%u(%s)",
                inet_ntoa(*(struct in_addr *)&epv->eps[client->ep_num].xip),
                ntohs(epv->eps[client->ep_num].xport), strerror(err));
      circuit_breaker_record_failure(epv, client->ep_num);
    } else {
      log_error("connect backend fd=%d(%s)", fd, strerror(err));
    }
    /* A reset can follow a successful accept before the event is consumed.
     * Restrict replay to unambiguous handshake failures, never ECONNRESET. */
    if ((preconnect_error == ECONNREFUSED || preconnect_error == ETIMEDOUT ||
         preconnect_error == ENETUNREACH || preconnect_error == EHOSTUNREACH) &&
        client && client->fd > 0 && epv &&
        epv->mcp_stateless && client->ep_num >= 0 &&
        client->ep_num < epv->n_eps && client->ep_num < MAX_PROXY_EP) {
      client->mcp_retry_excluded |= UINT32_C(1) << client->ep_num;
      client->mcp_retry_pending = 1;
      /* Both legs have the same notifier owner. Detach the failed leg and
       * keep the client request buffer + service permit intact. Its deferred
       * destroy sees no client peer; the stale event generation cannot destroy
       * a newly registered replacement. */
      proxy_release_rfd_ctx(client);
      client->connect_wait = 0;
      client->read_paused = 0;
      sp_notify_arm(proxy_struct->ns, client->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                    client, client->gen);
      const char *phurl = client->http_hvok ? client->host_url : NULL;
      int rc = pd_setup_and_forward(client->fd, client, &key, &rkey, phurl);
      if (rc == SP_FWD_RESTART)
        notify_delete_ent(proxy_struct->ns, client->fd, 0);
      return 0;
    }
    if (client && client->fd > 0) {
#define SP_LB_502_BODY                                                         \
          "{\"error\":\"backend_unreachable\","                                 \
          "\"detail\":\"the selected backend endpoint did not accept the connection\"}\r\n"
      static const char lb_502[] =
          "HTTP/1.1 502 Bad Gateway\r\n"
          "Content-Type: application/json\r\n"
          "Content-Length: 104\r\n"
          "Connection: close\r\n"
          "\r\n"
          SP_LB_502_BODY;
      _Static_assert(sizeof(SP_LB_502_BODY) - 1 == 104,
                     "lb_502's Content-Length is its body's length");
#undef SP_LB_502_BODY
      /* No backend took the request: completed with the status written,
       * as proxy_send_backend_unreachable records it. An outage, so no
       * stage; like every answer the gateway writes it names the request
       * (sockproxy_refusal_mark.h). The request has not been forwarded, so
       * the live field still holds its ID. */
      proxy_record_local_completion(client, 502);
      sp_raw_refusal_write(client, lb_502, sizeof(lb_502) - 1,
                           MSG_DONTWAIT | MSG_NOSIGNAL, AI_GW_STAGE_NONE);
      client->connect_wait = 0;
    }
    if (!(type & (NOTI_TYPE_HUP | NOTI_TYPE_ERROR))) {
      /* A pending error without a HUP in the event: run the leg's destroy
       * here; with a HUP the dispatcher runs it after we return. */
      notify_delete_ent(proxy_struct->ns, fd, 0);
    }
    return 0;
  }

  proxy_log("connected", &rkey);
  if (epv && client->ep_num >= 0 && client->ep_num < epv->n_eps) {
    circuit_breaker_record_success(epv, client->ep_num);
  }
  setup_proxy_leg_accel(&key, &rkey, client, pfe, ent, epv, protocol, epprotocol, 0);

  /* Relay events from here on; same priv, so the mask is updated in place. */
  sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe, pfe->gen);

  client->connect_wait = 0;
  client->read_paused = 0;
  sp_notify_arm(proxy_struct->ns, client->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                client, client->gen);

  /* The held request rides the leg just wired: no re-selection. */
  client->ka_keep_leg = 1;
  {
    const char *phurl = client->http_hvok ? client->host_url : NULL;
    int fwd_rc = pd_setup_and_forward(client->fd, client, &key, &rkey, phurl);
    if (fwd_rc == SP_FWD_RESTART) {
      log_error("[CONNECT] fd=%d: forward on the completed leg failed — closing",
                client->fd);
      notify_delete_ent(proxy_struct->ns, client->fd, 0);
    }
  }
  return 0;
}
/* Bytes of an earlier answer still queued for the client in the gateway (its
 * transmit cache, or a drain in progress): a status line written now would
 * overtake them and the close would cut them, so an answer is still owed. */
static int
sp_client_tx_queued(proxy_fd_ent_t *pfe)
{
  int q;

  PROXY_ENT_LOCK(pfe);
  q = pfe->cache_head != NULL || pfe->cache_draining;
  PROXY_ENT_UNLOCK(pfe);
  return q;
}

/* Whether an answer to an earlier request is still owed when the request
 * being decided is answered here: more requests framed before it than
 * answers completed, or bytes of an earlier answer still queued for the
 * client. The framer counts a request at its message end, so the one being
 * decided is among the framed only once the framer has seen it end; while its
 * body is still arriving it is not. *before is the count framed before it. */
static int
sp_answer_owed_before(proxy_fd_ent_t *pfe, uint32_t *before)
{
  uint32_t fwd = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed);
  uint32_t self = pfe->creq_blk.open ? 0 : 1;

  /* No path is known in which nothing was framed and the framer stands
   * between two requests; the count is 0 there, never a wrap. */
  *before = fwd >= self ? fwd - self : 0;
  return *before > atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed) ||
         sp_client_tx_queued(pfe);
}

/* The same with `held` of the framed requests still in the buffer, the one
 * being decided included: none was sent, so none is owed an answer. */
static int
sp_answer_owed_unsent(proxy_fd_ent_t *pfe, uint32_t held, uint32_t *before)
{
  uint32_t fwd = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed);

  *before = fwd > held ? fwd - held : 0;
  if (*before > atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed))
    return 1;
  return sp_client_tx_queued(pfe);
}

/* A request decided while an earlier request's answer is still owed ends the
 * connection without writing into that answer: the request (and whatever of
 * it is buffered) is dropped, the requests framed past `fwd` were never
 * forwarded, and nothing more is read from the client (ai_gw_denied): the
 * connection is held until the owed answer is out where the hold applies,
 * and closed at once elsewhere, cutting that answer. Returns 1
 * when the connection is kept for that answer, -1 when it is torn down. */
static int
sp_l7_end_owed(proxy_fd_ent_t *pfe, uint32_t fwd)
{
  atomic_store_explicit(&pfe->cresp_forwarded, fwd, memory_order_relaxed);
  pfe->rcv_off = 0;
  pfe->ai_gw_denied = 1; /* latched: no later byte from this client is parsed or relayed */
  /* A head refused in its callbacks ends before headers-complete, which would
   * have disarmed the header clock its begin armed. Nothing more is read, so
   * no header deadline applies; a held connection is bounded by the hold. */
  sp_hdr_disarm(&pfe->l7_hdr);
  if (sp_client_eof_keep(pfe))
    return 1;
  shutdown(pfe->fd, SHUT_RDWR); /* no hold: the connection ends now */
  return -1;
}

/* Whether a read is refused for carrying more than one request only because
 * its prefill/decode rule declares api_key_auth: the prefill/decode path has
 * its own answer to it. A listener refused for another reason
 * (sp_multi_read_refused) keeps the framing 400. */
static int
sp_pd_multi_read(const proxy_fd_ent_t *pfe)
{
  const proxy_map_ent_t *node = pfe->head;
  const proxy_epval_t *pool0 = sp_pool_first(node);
  const creq_block_t *blk = &pfe->creq_blk;

  return pool0 && pool0->pd_disagg_enabled &&
         ka_read_multi(blk->rd_msgs, blk->at_start) &&
         !l7_policy_on(node) && !sp_listener_routes_by_request(node);
}

/* A client read the request framer refused (creq_framing_verdict), acted on
 * before any byte of it is relayed. Returns -1 when the connection is torn
 * down, 1 when it is kept for an answer it is still owed.
 *
 * CREQ_CLOSE: not HTTP, on a listener with an L7 policy - nothing to answer.
 * CREQ_REFUSE: a request that cannot be framed. With an earlier request's
 * answer still owed nothing is written into it: the read is dropped (the
 * requests it framed were never forwarded, so the count goes back to where
 * the read began) and nothing more is read from the client (ai_gw_denied):
 * the connection is held until the owed answer is out where the hold applies,
 * and closed at once elsewhere, cutting that answer. With
 * nothing owed the client gets the 400 and the close (1 while a
 * prefill/decode rule's answer is still going out). `fwd_before` is the
 * count of requests framed before the read. */
static int
sp_h1_framing_refuse(proxy_fd_ent_t *pfe, int verdict, enum llhttp_errno err,
                     uint32_t fwd_before)
{
  /* The AI branch of the parse phase answers the same event with the same
   * text (smuggle_400 there). */
  static const char smuggle_400[] =
    "HTTP/1.1 400 Bad Request\r\n"
    "Content-Type: application/json\r\n"
    "Connection: close\r\n"
    "\r\n"
    "{\"error\":\"bad_request\",\"message\":\"unparseable or "
    "ambiguously framed request refused before admission\"}\r\n";

  if (verdict == CREQ_CLOSE) {
    log_debug("[CREQ_REFUSE] fd=%d not HTTP on a listener with an L7 policy "
              "(llhttp err=%d): closed", pfe->fd, err);
    shutdown(pfe->fd, SHUT_RDWR);
    return -1;
  }
  if (fwd_before >
      atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed) ||
      sp_client_tx_queued(pfe)) {
    atomic_store_explicit(&pfe->cresp_forwarded, fwd_before,
                          memory_order_relaxed);
    log_debug("[CREQ_REFUSE] fd=%d request cannot be framed (llhttp err=%d) "
              "while an answer is owed: nothing written, nothing more read",
              pfe->fd, err);
    /* The read is dropped: bytes of a head begun in an earlier read would be
     * a residue the hold refuses, and its header clock would cut the held
     * answer at the deadline. */
    pfe->rcv_off = 0;
    sp_hdr_disarm(&pfe->l7_hdr);
    pfe->ai_gw_denied = 1; /* latched: no later byte from this client is parsed or relayed */
    if (sp_client_eof_keep(pfe))
      return 1;
    shutdown(pfe->fd, SHUT_RDWR); /* no hold: the connection ends now */
    return -1;
  }
  log_debug("[CREQ_REFUSE] fd=%d request cannot be framed (llhttp err=%d): 400",
            pfe->fd, err);
  /* Refused before its message begin: the earlier request's ID is forgotten
   * as a begin with nothing owed forgets it, so this refusal is not recorded
   * under it. Nothing is owed here (the owed case returned above), and the
   * framer began this request at its first byte, whatever that byte was, so
   * rid_prev_owed is this request's - or, in a read with a second one, that
   * one's, and the ID stays. The tenant, key and user stay in either case.
   * So the record of a request the routing parser has not begun (it stands
   * between two requests, and no body streams past it) names nobody. */
  pfe->refused_unbegun = pfe->parsed_off == 0 && pfe->stream_body_remaining == 0 &&
                         pfe->parser.finish != HTTP_FINISH_UNSAFE;
  proxy_request_id_request_begin(pfe);
  if (sp_mcp_enabled(pfe))
    return sp_mcp_h1_refuse(pfe, 400);
  if (sp_pd_multi_read(pfe)) {
    /* The routing parser has not seen the second request: say so, with no
     * body of the first left to drain, for the answer to be the same. */
    pfe->http_pipelined = 1;
    pfe->http_first_content_length = 0;
    pfe->http_first_chunked = 0;
    (void)pd_check_request_body(pfe);
    if (pfe->pd_reply.active)
      return 1; /* still going out; its sender closes the connection */
    sp_client_refused_close(pfe);
    return -1;
  }
  proxy_note_local_refusal(pfe, 400);
  proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, 400, "bad_request");
  sp_raw_refusal_write(pfe, smuggle_400, sizeof(smuggle_400) - 1,
                       MSG_NOSIGNAL, AI_GW_STAGE_FRAMING);
  sp_client_refused_close(pfe);
  return -1;
}


/*
 * handle_client_data - Process data from active client connections
 *
 * Extracted from proxy_notifier to improve debuggability.
 * Handles: burst read loop, backpressure checks, HTTP/2 detection,
 * HTTP/1.1 parsing, LLM prefix extraction, routing, and data forwarding.
 *
 * @param fd: Client socket file descriptor
 * @param pfe: Proxy file descriptor entry for client
 * @param key: Sockmap key (for routing)
 * @param rkey: Reverse sockmap key (for routing)
 *
 * Returns: 0 on success, -1 to restart
 */
/* Relay a read of a streamed request body (json_guard_streaming). The parser
 * keeps reading it, to find where the request ends and, under the JSON guard,
 * to scan it. Under the guard a fixed suffix from the previous read is
 * retained until the HTTP framing and the JSON scanner both complete, so a
 * backend never holds a whole request the scan would refuse. A chunked body
 * that needs no inspection retains nothing. */
static int
sp_h1_json_stream_read(proxy_fd_ent_t *pfe, const uint8_t *data, size_t len,
                       size_t *consumed)
{
  if (pfe->rfd[0] <= 0)
    return -1;
  enum llhttp_errno err = llhttp_execute(&pfe->parser, (const char *)data, len);
  int complete = err == HPE_PAUSED;
  if (err != HPE_OK && !complete) {
    if (pfe->json_guard_active && !pfe->ai_gw_denied)
      sp_h1_json_refuse(pfe, "invalid_json_framing");
    else if (!pfe->json_guard_active)
      log_debug("[H1_CHUNK_STREAM] fd=%d invalid chunked framing in a streamed "
                "body (%s) - closing", pfe->fd, llhttp_errno_name(err));
    return -1;
  }
  *consumed = complete ?
      (size_t)(llhttp_get_error_pos(&pfe->parser) - (const char *)data) : len;
  assert(*consumed <= len);
  size_t old = pfe->json_guard_tail_len;
  size_t keep = complete || !pfe->json_guard_active ? 0 :
                pfe->json_guard_chunked ? 5 : 1;
  size_t total = old + *consumed;
  if (keep > total)
    keep = total;
  size_t forward = total - keep;
  size_t send_old = forward < old ? forward : old;
  size_t send_new = forward - send_old;
  if (forward) {
    PROXY_ENT_LOCK(pfe);
    pfe_ent_accouting(pfe, forward, 0);
    PROXY_ENT_UNLOCK(pfe);
  }
  if ((send_old && proxy_multiplexor(pfe, pfe->json_guard_tail, send_old)) ||
      (send_new && proxy_multiplexor(pfe, (uint8_t *)data, send_new)))
    return -1;
  memmove(pfe->json_guard_tail, pfe->json_guard_tail + send_old, old - send_old);
  memcpy(pfe->json_guard_tail + old - send_old, data + send_new,
         *consumed - send_new);
  pfe->json_guard_tail_len = keep;
  if (!pfe->json_guard_chunked) {
    assert(*consumed <= pfe->stream_body_remaining);
    pfe->stream_body_remaining -= *consumed;
  }
  if (complete) {
    pfe->json_guard_active = pfe->json_guard_streaming = 0;
    pfe->json_guard_chunked = 0;
    pfe->stream_body_remaining = 0;
    pfe->http_hdrs_done = pfe->http_pok = pfe->http_body_complete = 0;
    llhttp_init(&pfe->parser, HTTP_REQUEST, &pfe->settings);
  }
  return 0;
}

/* An earlier request's answer is not out yet: not framed to its end, or bytes
 * of it still queued for the client. The entry is locked. */
static int
sp_h1_answer_owed(proxy_fd_ent_t *pfe)
{
  return !pfe->cresp_lost &&
         (atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) >
            atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed) ||
          pfe->cache_head != NULL || pfe->cache_draining);
}

/* Asked before each client read: 1 when the next request is here (in the rest
 * of the last read, or in the socket) and an earlier answer is not out yet.
 * The client is then not read: its request waits, and a client that leaves is
 * seen by the hang-up. OUT stays armed for answer bytes still queued. */
static int
sp_h1_hold_next(proxy_fd_ent_t *pfe)
{
  int hold = 0;
  uint8_t c;

  if (pfe->odir || pfe->h2_session || pfe->rcv_off || pfe->creq_blk.open)
    return 0;
  PROXY_ENT_LOCK(pfe);
  if (sp_h1_answer_owed(pfe) &&
      (pfe->creq_rest ||
       (sp_h1_one_at_a_time(pfe) &&
        llhttp_get_errno(&pfe->creq_parser) != HPE_PAUSED_UPGRADE &&   /* not a switched protocol */
        ((pfe->ssl && SSL_pending(pfe->ssl) > 0) ||
         recv(pfe->fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) > 0)))) {
    hold = pfe->creq_held = pfe->read_paused = 1;
    sp_notify_arm(proxy_struct->ns, pfe->fd,
                  NOTI_TYPE_HUP | (pfe->cache_head ? NOTI_TYPE_OUT : 0), pfe, pfe->gen);
  }
  PROXY_ENT_UNLOCK(pfe);
  return hold;
}

/* Where an answer has gone out, with the entry locked: the client's next
 * request is taken if none is owed any more. Armed for OUT, which comes at
 * once: bytes kept here or in the TLS library raise no read event. */
void
sp_h1_hold_done(proxy_fd_ent_t *pfe)
{
  if ((pfe->creq_held || pfe->creq_rest ||
       (pfe->ssl && !pfe->odir && !pfe->h2_session && !pfe->read_paused &&   /* a pause has its own wake */
        sp_h1_one_at_a_time(pfe) && SSL_pending(pfe->ssl) > 0)) && !sp_h1_answer_owed(pfe)) {
    pfe->creq_held = 1;
    sp_notify_arm(proxy_struct->ns, pfe->fd,
                  NOTI_TYPE_IN | NOTI_TYPE_OUT | NOTI_TYPE_HUP, pfe, pfe->gen);
  }
}

/* A client read: the rest of an earlier read first, a piece at a time so that
 * many small requests in one read do not copy all of it for each. */
static int
sp_h1_client_read(proxy_fd_ent_t *pfe, int fd, uint8_t *buf, size_t len)
{
  size_t n = pfe->creq_rest_len - pfe->creq_rest_off;

  if (!pfe->creq_rest)
    return proxy_sock_read(pfe, fd, buf, len);
  if (n > len)
    n = len;
  if (n > 16 * 1024)
    n = 16 * 1024;
  memcpy(buf, pfe->creq_rest + pfe->creq_rest_off, n);
  pfe->creq_rest_off += (uint32_t)n;
  return (int)n;
}

/* After creq_feed: what the read holds past its request's end is kept for
 * later (empty lines are not). Returns the bytes that stay, -1 on no memory. */
static int
sp_h1_cut_read(proxy_fd_ent_t *pfe, const uint8_t *rd, int rc)
{
  uint32_t left = (uint32_t)rc - pfe->creq_take;

  while (left && (rd[rc - left] == '\r' || rd[rc - left] == '\n'))
    left--;
  if (pfe->creq_rest) {
    pfe->creq_rest_off -= left;      /* the read came from there */
  } else if (left) {
    if (!(pfe->creq_rest = malloc(left)))
      return -1;
    memcpy(pfe->creq_rest, rd + rc - left, left);
    pfe->creq_rest_off = 0;
    pfe->creq_rest_len = left;
  }
  if (pfe->creq_rest && pfe->creq_rest_off == pfe->creq_rest_len) {
    free(pfe->creq_rest);
    pfe->creq_rest = NULL;
  }
  return (int)pfe->creq_take;
}

int
handle_client_data(int fd, proxy_fd_ent_t *pfe,
                   struct llb_sockmap_key *key, struct llb_sockmap_key *rkey)
{
  int j;

  /* A refusal is terminal even if queued readable events arrive before
   * teardown. Do not parse the same callback error and record it again. */
  if (!pfe->odir && pfe->ai_gw_denied)
    return -1;

  /* The reaper thread owes this client a response (pd_reap_respond) and has
   * paused its reads without touching the poll set, so a readable event can
   * reach this owner worker before the ring wake does. Either arrival writes
   * the response here, on the owner; nothing more is read or dispatched. */
  if (pfe->odir == 0 && pfe->reap_resp) {
    sp_reap_finish(pfe);
    return 0;
  }

  if (pfe->creq_held) {   /* whether it goes on waiting is asked again below */
    pfe->creq_held = 0;
    pfe->read_paused = pfe->qos_parked;
    sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_IN | NOTI_TYPE_HUP, pfe, pfe->gen);
  }

  // CRITICAL: Bidirectional backpressure check (inter-event check)
  // This runs BEFORE starting a new burst loop to prevent reading when destination is full
  int has_backpressure = 0;

  // Check all connected endpoints - if ANY has backpressure, pause reading
  // This works for both upload and download:
  // - Upload: client (pfe, odir=0) reads, backend (rfd_ent, odir=1) buffers → check rfd_ent cache
  // - Download: backend (pfe, odir=1) reads, client (rfd_ent, odir=0) buffers → check rfd_ent cache

  for (j = 0; j < pfe->n_rfd; j++) {
    if (pfe->rfd_ent[j]) {
      // SAFETY: Clear backpressure if cache is actually empty (prevents stuck state)
      // A QoS park is NOT backpressure: clearing read_paused here would
      // disengage the shaper — only the shaper's refill wake may do that.
      if (pfe->rfd_ent[j]->cache_backpressure && pfe->rfd_ent[j]->cache_total_size == 0 &&
          !pfe->rfd_ent[j]->qos_parked) {
        pfe->rfd_ent[j]->cache_backpressure = 0;
        pfe->rfd_ent[j]->read_paused = 0;
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_warn("⚠️  [INTER_EVENT_STUCK] fd=%d: Cleared stuck backpressure flag "
                 "(cache was empty but flag was set)", pfe->rfd_ent[j]->fd);
#endif
      }

      // If the destination has backpressure, stop reading from source
      if (pfe->rfd_ent[j]->cache_backpressure) {
        has_backpressure = 1;
        break;
      }
    }
  }

  // Skip reading if destination is under backpressure
  if (has_backpressure && !pfe->creq_rest) {
    // CRITICAL FIX: Disable EPOLLIN to prevent infinite event loop
    // Without this, epoll keeps firing because the EPOLLIN event is never consumed
    if (!pfe->read_paused) {
      pfe->read_paused = 1;
      sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_HUP, pfe, pfe->gen);
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_warn("[BACKPRESSURE_PAUSE_READ] fd=%d (odir=%d): DISABLED EPOLLIN due to destination backpressure | "
               "This will BLOCK data flow until cache drains below %.2f MB",
               fd, pfe->odir, PROXY_CACHE_LOW_WATER / (1024.0 * 1024.0));
#endif
    } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[ALREADY_PAUSED] fd=%d (odir=%d): Read already paused, skipping event",
                fd, pfe->odir);
#endif
    }
    return 0; // Success (handled by pausing)
  } else {
    // Re-enable reads if they were paused — unless the pause belongs to the
    // Tier-1 shaper: a QoS park is released only by the refill wake.
    if (pfe->read_paused && !pfe->qos_parked) {
      pfe->read_paused = 0;
      sp_notify_arm(proxy_struct->ns, fd, NOTI_TYPE_IN|NOTI_TYPE_HUP, pfe, pfe->gen);
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_warn("[BACKPRESSURE_RESUME_READ] fd=%d (odir=%d): RE-ENABLED EPOLLIN after backpressure cleared",
               fd, pfe->odir);
#endif
    }
  }

  // 🔍 DEBUG: Log start of burst loop
  log_trace("burst-start fd=%d odir=%d", fd, pfe->odir);

  /* Tier-1 byte shaper: resolve this direction's bucket once per burst.
   * odir 0 reads client->backend payload against qos_up; odir 1 reads
   * backend->client payload against qos_down — independent buckets, each
   * gated by its own qos_cfg.dir bit. An H2 connection is never shaped (a
   * connection-level pause head-of-line-blocks every stream on it). The
   * token check sits INSIDE the burst loop and clamps the read length —
   * one readiness event can otherwise drain up to 1024 x 1MB unshaped. */
  struct proxy_qos_bucket *qos_b = qos_bucket_for_pfe(pfe);

  for (j = 0; j < PROXY_NUM_BURST_RX; j++) {
    int sret;
    size_t rd_want = SP_SOCK_MSG_LEN - pfe->rcv_off;
    uint64_t qos_grant = 0;

    if (sp_h1_hold_next(pfe))
      goto burst_break;
    int shaped = qos_b && !pfe->creq_rest;   /* kept bytes were charged when read */

    if (pfe->json_stream_route_pending)
      rd_want = sp_json_route_read_want(pfe->rcvbuf, pfe->rcv_off, rd_want);

    if (shaped && rd_want > 0) {
      qos_grant = qos_bucket_take(qos_b, rd_want);
      if (qos_grant == 0) {
        if (qos_park_reader(qos_b, pfe, fd) == 0) {
          /* parked: the pending payload stays in the socket buffer; the
           * refill wake re-arms EPOLLIN and this loop re-runs */
          goto burst_break;
        }
        /* park ring full — pass unshaped this burst rather than stall */
        qos_grant = rd_want;
      }
      rd_want = (size_t)qos_grant;
    }

    int rc = sp_h1_client_read(pfe, fd, pfe->rcvbuf + pfe->rcv_off, rd_want);
    int saved_errno = errno;  // Save errno immediately after recv()
    int h1_switched = 0;      /* this client read belongs to a switched protocol */
    if (rc > 0) {
      pfe_rcv_note_len(pfe, pfe->rcv_off + (size_t)rc);
      pfe->leg_rx_seen = 1;
      if (pfe->odir == 0) {
        pfe->idle_since = time(NULL);   /* client bytes: the inactiveTimeout clock restarts */
      }
    }

    if (shaped) {
      if (rc > 0) {
        if ((uint64_t)rc < qos_grant) {
          /* short read: return the unread part of the grant */
          qos_bucket_credit(qos_b, qos_grant - (uint64_t)rc);
        }
        atomic_fetch_add_explicit(&qos_b->bytes_pass, (uint64_t)rc,
                                  memory_order_relaxed);
        if (pfe->qos_was_parked) {
          pfe->qos_was_parked = 0;
          atomic_fetch_add_explicit(&qos_b->bytes_delayed, (uint64_t)rc,
                                    memory_order_relaxed);
        }
      } else if (qos_grant) {
        /* nothing read (EAGAIN/EOF/error): the whole grant goes back */
        qos_bucket_credit(qos_b, qos_grant);
      }
    }

    // Log only errors and EOF for debugging
#ifdef HAVE_PROXY_EXTRA_DEBUG
    if (rc == 0) {
      log_debug("🔌 [EOF_READ] fd=%d (odir=%d): Connection closed by peer (EOF)",
               fd, pfe->odir);
    } else if (rc < 0 && saved_errno != EAGAIN && saved_errno != EWOULDBLOCK) {
      log_debug("⚠️  [READ_ERROR] fd=%d (odir=%d): Read error %d (%s)",
                fd, pfe->odir, saved_errno, strerror(saved_errno));
    }
#endif

    /* [PD_STUCK] R3 hang-RCA instrument (LOG-ONLY, 2026-06-26). When the CLIENT side (odir==0)
     * hits EOF — i.e. the client gave up (request-timeout) — dump this connection's P/D state.
     * A hung request appears here with its stuck pd_phase: pd_phase=0(NONE) ⇒ it was on the
     * un-reaped PLAIN path (the confirmed root cause); pd_phase=4(DECODE_SENDING) ⇒ decode-handoff
     * stall; pd_phase_start_ts/n_rfd/ep_num expose why no reaper gate matched. Correlate reqid with
     * the client x-request-id. Unconditional so evidence survives any build-flag config. */
    if (rc == 0 && pfe->odir == 0) {
      log_debug("[PD_STUCK] fd=%d reqid=%s pd_phase=%d n_rfd=%d ep_num=%d sse_active=%d "
               "pd_phase_start_ts=%ld disagg=%d",
               fd, pfe->vllm_request_id[0] ? pfe->vllm_request_id : "-",
               (int)pfe->pd_phase, pfe->n_rfd, pfe->ep_num, pfe->sse_active,
               (long)pfe->pd_phase_start_ts,
               (pfe->epv && ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled) ? 1 : 0);
    }

    // CRITICAL FIX: Handle EAGAIN/EWOULDBLOCK properly (not an error, just no more data)
    // rc < 0 ONLY: recv()==0 is an orderly EOF and does NOT set errno, so a
    // stale EAGAIN from an earlier syscall must never reclassify an EOF as
    // "no more data" — that skips proxy_sock_read_err entirely, leaving the
    // fd armed while POLLIN(EOF) is level-triggered: the worker spins on the
    // dead connection until an unrelated syscall happens to change errno.
    // (Masked historically because the FIN's POLLRDHUP was treated as a fatal
    // HUP and tore the pair down — the response-truncation bug.)
    if (rc < 0 && (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK)) {
      // No more data available - this is NORMAL for non-blocking sockets
      // Break out of read loop and wait for next NOTI_TYPE_IN event
      log_trace("📭 [NO_MORE_DATA] fd=%d (odir=%d): No more data available (EAGAIN/EWOULDBLOCK), exiting burst loop",
                fd, pfe->odir);
      break;
    }

    if (rc<=0 && pfe->backend_h2_session &&
        ((backend_h2_session_t *)pfe->backend_h2_session)->bridge_h1) {
      proxy_h2_h1_backend_eof(pfe,rc==0); /* reset is not a valid close delimiter */
      return -1;
    }
    /* An HTTP/2 leg's end is answered for where it is seen, not only at the
     * teardown that follows: from here no new stream is put on the leg. */
    if (rc<=0 && pfe->backend_h2_session) {
      proxy_h2_backend_leg_end(pfe);
    }

    if (rc <= 0 && !pfe->odir && pfe->h2_session)
      proxy_h2_client_end_mark(pfe, rc == 0 ? SP_H2_END_CLIENT_EOF : SP_H2_END_CLIENT_ERROR,
                               rc == 0 ? 0 : saved_errno, NULL);
    errno = saved_errno;  // Restore errno before error checking

#ifdef HAVE_PROXY_EXTRA_DEBUG
    if (rc <= 0) {
      log_debug("[BEFORE_SOCK_READ_ERR] fd=%d odir=%d rc=%d | About to call proxy_sock_read_err()",
                fd, pfe->odir, rc);
    }
#endif

    if ((sret = proxy_sock_read_err(pfe, rc))) {
      // CRITICAL FIX: Break out of burst read loop when EOF is deferred
      // If proxy_sock_read_err returns 1 (keep alive), it means peer has cached data
      // We should NOT continue reading (rc=0 will loop forever)
      // Instead, break out and return to epoll - peer will trigger EPOLLOUT when cache drains
      break;
    }

    if (!pfe->odir) {  // Client → Proxy direction (odir=0)
      const char *phurl = "";
      llhttp_t ff_cont;     /* the framer before this read, when it is inside a body */
      int ff_cont_ok = 0;

      /* After a 101 the client's bytes are relayed as they come: no gate
       * re-arm, no parse, no header edit (sp_h1_switched). */
      h1_switched = rc > 0 && sp_h1_switched(pfe);
      if (h1_switched && pfe->rfd[0] <= 0)
        return -1;  /* the backend leg is gone; nothing else can carry them */

      /* Count what the client asked for. Fed here, from the read, because the
       * routing parser below runs only in the PARSING PHASE — with a backend leg
       * already up and no gate re-arm, requests 2..N never reach it. H/2 carries
       * its own framing and is counted by nghttp2, not here. */
      if (!pfe->h2_session && rc > 0) {
        uint32_t fwd_before = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed);
        /* On a forwarded_for pool every request boundary goes back to the
         * parse phase, which must begin at a request. A read that lands on
         * an empty buffer while the framer is inside a request's body is
         * that body's rest, the head having gone already (a pipelined
         * request whose body was still to come). Where the request ends in
         * the read is found below on a copy of the framer as it stands now,
         * before the read moves it (sp_fwd_for_cont_len). */
        if (pfe->rcv_off == 0 && !h1_switched && pfe->creq_parser_inited &&
            pfe->creq_blk.open && !pfe->creq_blk.in_head &&
            pfe->stream_body_remaining == 0 && !pfe->json_guard_streaming &&
            llhttp_get_errno(&pfe->creq_parser) == HPE_OK &&
            sp_pool_forwards_for(pfe->epv)) {
          ff_cont = pfe->creq_parser;
          ff_cont_ok = 1;
        }
        enum llhttp_errno ferr = creq_feed(pfe, (char *)pfe->rcvbuf + pfe->rcv_off, (size_t)rc);
        /* A request the framer refuses is refused here, before the parse
         * phase and the relay: no byte of it reaches a backend. */
        int framed = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed) > 0;
        int fv = creq_framing_verdict(ferr, framed, pfe->creq_not_http,
                                      l7_policy_on((proxy_map_ent_t *)pfe->head));
        /* A stream relayed as not HTTP stays so, whatever its later bytes
         * look like. */
        if (fv == CREQ_RELAY && !framed && ferr == HPE_INVALID_METHOD)
          pfe->creq_not_http = 1;
        if (fv != CREQ_RELAY) {
          if (sp_h1_framing_refuse(pfe, fv, ferr, fwd_before) > 0)
            goto burst_break;
          return -1;
        }
        rc = sp_h1_cut_read(pfe, pfe->rcvbuf + pfe->rcv_off, rc);
        if (rc < 0) {
          sp_client_refused_close(pfe);
          return -1;
        }
        /* On a listener with an L7 policy, one whose rules route each
         * request by its host, path or model, or one whose rule takes one
         * request a read, a read carrying more than one is refused the same
         * way: the parse phase would route and decide it by its last
         * request. */
        if (pfe->head && ka_read_multi(pfe->creq_blk.rd_msgs, pfe->creq_blk.at_start) &&
            sp_multi_read_refused((proxy_map_ent_t *)pfe->head, h1_switched)) {
          if (sp_h1_framing_refuse(pfe, CREQ_REFUSE, ferr, fwd_before) > 0)
            goto burst_break;
          return -1;
        }
      }

      // Week 3: Check if this is HTTP/2 connection
      if (pfe->h2_session && pfe->h2_session->h2_enabled) {
        pfe->rcv_off += rc;

        /* Header-completion deadline (slowloris guard). The anchor is set
         * when the session is created and when a header block begins
         * (proxy_h2_on_begin_headers_callback) and cleared on END_HEADERS
         * (proxy_h2_on_frame_recv_callback), so it only measures header
         * blocks, never the frames of a live stream. */
        {
          proxy_map_ent_t *h2ent = (proxy_map_ent_t *)pfe->head;
          int64_t hdr_age;
          if (proxy_hdr_deadline_expired(h2ent, pfe, time(NULL), &hdr_age)) {
            sp_hdr_disarm(&pfe->l7_hdr);   /* counted once; teardown follows */
            atomic_fetch_add(&global_stats.hdr_deadline_drops, 1);
            proxy_h2_client_end_mark_deadline(pfe, SP_HDR_CHECK_H2_READ, hdr_age,
                                              proxy_hdr_deadline_ms(h2ent));
            log_debug("[TCP_INSPECT] fd=%d (h2): header-completion deadline %ums exceeded "
                     "(slowloris guard) — dropping connection", fd,
                     proxy_hdr_deadline_ms(h2ent));
            shutdown(pfe->fd, SHUT_RDWR);   /* as at the HTTP/1.1 deadline below */
            return -1;
          }
        }

        if (proxy_h2_handle_client_data(pfe) < 0) {
          proxy_h2_client_end_mark(pfe, SP_H2_END_SESSION_ERROR, 0, NULL);
          log_error("[HTTP/2] fd=%d: Failed to handle client data", fd);
          return -1; // Restart
        }
        pfe->rcv_off = 0;

        // HTTP/2 handler manages its own state, skip HTTP/1.1 parsing
        continue;
      }

      /* F-GPU-4: outstanding body of a STREAMED request — these bytes are BODY,
       * not a new request. Relay them raw to the already-connected backend leg;
       * do NOT let the KA-FIX below release that leg (rcv_off==0 here is the
       * streamed-forward reset, not a request boundary) and do NOT re-enter the
       * parser (which would turn body bytes into garbage Tier-2 "requests").
       * Bytes past the declared Content-Length in the same read are the next
       * pipelined request: shift them to the buffer head and fall through. */
      if (pfe->json_guard_streaming && rc > 0) {
        size_t consumed = 0;
        if (sp_h1_json_stream_read(pfe, pfe->rcvbuf, (size_t)rc, &consumed))
          return -1;
        if (consumed == (size_t)rc)
          continue;
        memmove(pfe->rcvbuf, pfe->rcvbuf + consumed, (size_t)rc - consumed);
        rc -= (int)consumed;
        creq_block_rebase(&pfe->creq_blk);
      }
      if (pfe->stream_body_remaining > 0 && rc > 0) {
        if (pfe->rfd[0] <= 0) {
          /* backend leg died mid-body: the request is unrecoverable (its
           * framing lives on that leg) — drop the connection cleanly. */
          log_error("[STREAM_BODY_TRACK] fd=%d backend leg gone with %zu body "
                    "bytes outstanding — closing", pfe->fd,
                    pfe->stream_body_remaining);
          return -1;
        }
        size_t sb_take = ((size_t)rc <= pfe->stream_body_remaining) ?
                         (size_t)rc : pfe->stream_body_remaining;
        PROXY_ENT_LOCK(pfe);
        pfe_ent_accouting(pfe, sb_take, 0);
        PROXY_ENT_UNLOCK(pfe);
        if (proxy_multiplexor(pfe, pfe->rcvbuf, sb_take)) {
          log_error("[STREAM_BODY_TRACK] fd=%d relay of %zu body bytes failed",
                    pfe->fd, sb_take);
          return -1;
        }
        pfe->stream_body_remaining -= sb_take;
        if (pfe->stream_body_remaining == 0) {
          log_debug("[STREAM_BODY_TRACK] fd=%d streamed body fully relayed",
                   pfe->fd);
        }
        if ((size_t)rc > sb_take) {
          memmove(pfe->rcvbuf, pfe->rcvbuf + sb_take, (size_t)rc - sb_take);
          rc = (int)((size_t)rc - sb_take);
          creq_block_rebase(&pfe->creq_blk);
          /* fall through: remaining bytes start the next request (parse) */
        } else {
#if defined(HAVE_SOCKOPS)
          /* no-op until the body is fully relayed and the backend cache is empty */
          proxy_peer_map_activate_req(pfe);
#endif
          continue;   /* body chunk fully consumed — next burst read */
        }
      }
      /* forwarded_for: the rest of a request whose head has gone (see the
       * copy above). It is relayed as it came, up to the request's end; the
       * bytes after it begin the next request and go on, at the buffer's
       * first byte, to the gate re-arm and the parse phase below, which
       * would otherwise take the body bytes for a request of their own. */
      if (ff_cont_ok && rc > 0) {
        size_t ff_take = 0;
        int ff_ends = sp_fwd_for_cont_len(&ff_cont, pfe->rcvbuf, (size_t)rc, &ff_take);

        if (ff_ends < 0 || pfe->rfd[0] <= 0) {
          log_debug("[FWD_FOR] fd=%d the rest of a request whose head has gone: %s, closing",
                    pfe->fd, ff_ends < 0 ? "does not parse" : "no backend leg");
          sp_client_refused_close(pfe);
          return -1;
        }
        if (ff_take > 0) {
          PROXY_ENT_LOCK(pfe);
          pfe_ent_accouting(pfe, ff_take, 0);
          PROXY_ENT_UNLOCK(pfe);
          if (proxy_multiplexor(pfe, pfe->rcvbuf, ff_take)) {
            log_error("[FWD_FOR] fd=%d relay of %zu body bytes failed", pfe->fd, ff_take);
            return -1;
          }
        }
        if (ff_take == (size_t)rc)
          continue;   /* the request goes on, or ended with the read */
        memmove(pfe->rcvbuf, pfe->rcvbuf + ff_take, (size_t)rc - ff_take);
        rc -= (int)ff_take;
        creq_block_rebase(&pfe->creq_blk);
      }

      /* KA-FIX : release the stale backend leg of a COMPLETED P/D request
       * before parsing the next keep-alive request. rfd[]/n_rfd are cleared ONLY by
       * proxy_release_rfd_ctx (via proxy_pdestroy = full close); pd_cleanup() leaves
       * them set. Without this, request N+1 on a reused connection sees rfd[0]>0,
       * SKIPS the rfd[0]<=0 parse phase below, and is mis-framed (cl=0) -> headers-only
       * PLAIN forward -> backend waits for a body that never comes -> client hang.
       * (RCA : REUSE ~22% hangs vs FRESH 0%.) pd_phase==NONE (set by pd_cleanup at
       * decode-completion, sockproxy_http.c:1468/1556) + n_rfd>0 + disagg uniquely marks
       * a completed P/D request with a stale leg; rcv_off==0 confines this to a request
       * boundary (mid-body relay has rcv_off>0; mid-P/D has pd_phase!=NONE) and
       * stream_body_remaining==0 above excludes the streamed-forward mid-body reset
       * (F-GPU-4). Runs on the
       * client fd's worker holding no lock; proxy_release_rfd_ctx locks only each backend.
       * After release rfd[0]==-1 so this SAME read falls into the parse branch and reframes
       * cleanly. No race with the Phase-89-pinned decode path: req N+1 only arrives after
       * req N's response fully drained, so pd_phase already went COMPLETE->NONE. */
      /* AI-gateway arm of the same boundary: on an ai_gw_mode connection
       * EVERY keep-alive request must re-enter the parse phase, or the
       * auth/RPS/model gate (and the TPM charge) runs only on request #1 of
       * the connection and a client that holds one connection open bypasses
       * enforcement entirely. Same boundary guards as the P/D arm (rcv_off==0
       * request boundary; streamed-forward mid-body excluded above), plus
       * sse_active==0 so an in-flight streamed response is never disturbed
       * by an early (pipelined) next request. This arm does NOT release the
       * leg: it sets ka_reparse, which keys the parse phase below while
       * rfd[0] stays live, and the dispatch step decides whether the framed
       * request rides that leg or selects an endpoint afresh
       * (sockproxy_ka_leg.h: released when the pinned endpoint is unhealthy
       * or the request names another model). Releasing here cost one
       * backend connect per request — TIME-WAIT toward the backends grew
       * with the request rate until the ephemeral port range ran out. Like
       * the P/D arm, this assumes the client does not pipeline request N+1
       * before N's response drains. */
      int ai_gw_boundary = 0;
      int ai_gw_conn = 0;
      int mcp_boundary = sp_mcp_enabled(pfe);
      if (mcp_boundary && atomic_load_explicit(&pfe->mcp_inflight, memory_order_acquire))
        return sp_mcp_h1_refuse(pfe, 400);
      if (pfe->head) {
        proxy_map_ent_t *ka_hent = (proxy_map_ent_t *)pfe->head;
        proxy_epval_t *ka_pool0 = sp_pool_first(ka_hent);
        if (ka_pool0 && ka_pool0->ai_gw_mode) {
          ai_gw_conn = 1;
          if (pfe->sse_active == 0)
            ai_gw_boundary = 1;
        }
      }
      /* An L7 policy decides every request on its listener: each one is
       * framed again and decided at its dispatch (ka_l7_action). An
       * AI-gateway connection keeps its own condition on a running stream,
       * whose client bytes end the connection (STREAM_INTRUSION). */
      int l7_boundary = pfe->head && l7_policy_on((proxy_map_ent_t *)pfe->head) &&
                        (!ai_gw_conn || ai_gw_boundary);
      /* A service whose binding forwards identity owns the X-Auth-* family
       * on every request, and only the parse phase can keep that: it frames
       * the request and strips its header block once, wherever the reads
       * fall. On the relay path a header block split over two reads would
       * pass unstripped. So such a service re-enters the parse phase at
       * each boundary too when it is not an AI-gateway service. One that is
       * has the arm above, with its condition on a running stream. A rule
       * with forwarded_for owns X-Forwarded-For, -Proto and -Host the same
       * way, and so does the pool this connection rides: its next request
       * rides it too unless the parse phase releases the leg. */
      /* A connection that is to end because its pool is gone: nothing it
       * sends is relayed any more (sockproxy_held_conn.h). */
      if (atomic_load_explicit(&pfe->held_end, memory_order_relaxed)) {
        pfe->rcv_off = 0;   /* the bytes are dropped: the next read lands at the head */
        continue;
      }
      if (!h1_switched && pfe->rcv_off == 0 && pfe->n_rfd > 0 &&
          pfe->pd_phase == PD_PHASE_NONE) {
        /* The pool this connection was routed to is out of the listener's
         * table: its rule was deleted, or replaced by one with a new pool.
         * A request beginning in this read must not ride the old leg, which
         * reaches the old endpoint past whatever the listener has now. It
         * is routed like a first request (a new rule's gate and endpoint, or
         * the 503 of a listener with no rule), or, when an earlier answer is
         * still owed, not relayed: the owed answers go out, then the
         * connection ends. A read that ends a request under way and begins
         * the next is not relayed either, and the connection ends now.
         * Ahead of every other arm, which would keep or re-arm the old leg. */
        int held_act = sp_held_boundary(sp_pool_is_unlinked((proxy_epval_t *)pfe->epv),
                                        pfe->creq_blk.at_start,
                                        pfe->creq_blk.rd_msgs > 0,
                                        pfe->creq_fwd_at_read !=
                                          atomic_load_explicit(&pfe->cresp_completed,
                                                               memory_order_relaxed));
        if (held_act == SP_HELD_REROUTE) {
          log_debug("[HELD] fd=%d the rule's pool is gone: releasing the backend leg "
                    "(n_rfd=%d rfd0=%d), the request is routed afresh",
                    pfe->fd, pfe->n_rfd, pfe->rfd[0]);
          proxy_release_rfd_ctx(pfe);
        } else if (held_act == SP_HELD_SHUT) {
          log_debug("[HELD] fd=%d the rule's pool is gone and a read that ends a request "
                    "begins the next: not relayed, closing", pfe->fd);
          sp_client_refused_close(pfe);
          return -1;
        } else if (held_act == SP_HELD_END) {
          int end_now;

          PROXY_ENT_LOCK(pfe);
          pfe->held_end_upto = pfe->creq_fwd_at_read;
          atomic_store_explicit(&pfe->held_end, 1, memory_order_release);
          end_now = sp_pool_held_end_due(pfe);
          PROXY_ENT_UNLOCK(pfe);
          log_debug("[HELD] fd=%d the rule's pool is gone with an answer owed: the request "
                    "is not relayed, the connection ends after the owed answer%s",
                    pfe->fd, end_now ? " (already out)" : "");
          if (end_now) {
            shutdown(pfe->fd, SHUT_RDWR);
            return -1;
          }
          pfe->rcv_off = 0;   /* this read is dropped too */
          continue;
        } else if (pfe->epv && ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled) {
          log_debug("[KA_FIX] fd=%d releasing stale backend leg before next keep-alive "
                   "request (n_rfd=%d rfd0=%d) — reframe",
                   pfe->fd, pfe->n_rfd, pfe->rfd[0]);
          proxy_release_rfd_ctx(pfe);
        } else if (pfe->epv && ((proxy_epval_t *)pfe->epv)->epp_mode != EPP_MODE_OFF &&
                   (pfe->epp_sid == 0 || pfe->epp_reported)) {
          /* EPP arm: the Endpoint Picker decides every request, so the next
           * one must be framed and dispatched afresh — the leg to the last
           * decision's endpoint is given up (one backend connect per request;
           * the P/D arm's trade). Only once the previous request's EPP phase
           * is over (reported): never under a response still in flight. */
          log_debug("[EPP] fd=%d keep-alive boundary on an EPP rule: releasing the backend leg "
                    "(n_rfd=%d rfd0=%d)", pfe->fd, pfe->n_rfd, pfe->rfd[0]);
          proxy_release_rfd_ctx(pfe);
        } else if (mcp_boundary || ai_gw_boundary || l7_boundary ||
                   (!ai_gw_conn &&
                    (proxy_svc_forwards_netid((proxy_map_ent_t *)pfe->head) ||
                     sp_pool_forwards_for(pfe->epv) ||
                     /* Rules that route each request by its host, path or
                      * model: the request is framed and routed at dispatch,
                      * which keeps the leg only for the leg's own rule. Only
                      * at a read that begins a request: a body still arriving
                      * on a leg set up before the listener had such rules is
                      * relayed on. */
                     (pfe->creq_blk.at_start &&
                      sp_listener_routes_by_request((proxy_map_ent_t *)pfe->head))))) {
          log_trace("[KA_FIX] fd=%d gate re-arm on live backend leg "
                    "(n_rfd=%d rfd0=%d)", pfe->fd, pfe->n_rfd, pfe->rfd[0]);
          pfe->ka_reparse = 1;
        }
      }

      if (!h1_switched && (pfe->rfd[0] <= 0 || pfe->ka_reparse)) {  // No backend connection yet, or gate re-arm - PARSING PHASE
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[FIRST_DATA] fd=%d: First data received (rfd[0]=%d), rc=%zd, ssl=%p, ktls_enabled=%d",
                  fd, pfe->rfd[0], rc, pfe->ssl, pfe->ktls_enabled);
#endif
        // Accumulate data in buffer
        pfe->rcv_off += rc;

        /* Header-completion deadline (slowloris guard), every listener.
         * Anchor at the first byte of the in-progress request (never on a
         * body read: the block is complete; request N+1's clock starts in
         * handle_on_message_begin), then drop the
         * connection if the listener's deadline elapses before http_hok
         * flips. The \r\n\r\n terminator is reflected by pfe->http_hok after
         * llhttp_execute below; the deadline is evaluated here, before
         * re-parsing, against the anchor set on the previous partial read.
         * The health pass evaluates the same deadline for a client that
         * stops sending altogether. */
        {
          proxy_map_ent_t *hent = (proxy_map_ent_t *)pfe->head;
          int64_t hdr_age;
          if (!sp_hdr_armed(&pfe->l7_hdr)) {
            if (!pfe->http_hdrs_done)
              proxy_hdr_arm(pfe, time(NULL), -1);  /* at the first partial-header byte */
          } else if (!pfe->http_hdrs_done &&
                     proxy_hdr_deadline_expired(hent, pfe, time(NULL), &hdr_age)) {
            sp_hdr_disarm(&pfe->l7_hdr);   /* counted once; teardown follows */
            atomic_fetch_add(&global_stats.hdr_deadline_drops, 1);
            proxy_h2_client_end_mark_deadline(pfe, SP_HDR_CHECK_H1_READ, hdr_age,
                                              proxy_hdr_deadline_ms(hent));
            log_debug("[TCP_INSPECT] fd=%d: header-completion deadline %ums exceeded "
                     "(slowloris guard) — dropping connection", fd,
                     proxy_hdr_deadline_ms(hent));
            /* The -1 alone only ends this read: the notifier restarts its
             * loop with the event consumed, and the next byte would arm the
             * deadline again. The shutdown is what closes. */
            sp_client_refused_close(pfe);
            return -1;  /* partial headers dropped at the deadline */
          }
        }

        // P6 FIX: Detect HTTP/2 prior knowledge (plaintext HTTP/2)
        // HTTP/2 connection preface: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes)
        if (pfe->rcv_off >= 24 && !pfe->h2_session) {
          const char *preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
          if (memcmp(pfe->rcvbuf, preface, 24) == 0) {
            // Initialize HTTP/2 session
            if (proxy_check_and_setup_h2(pfe) == 0) {
              /* Hand rcvbuf to nghttp2 now, as the h2 branch above does.
               * The read that completed the preface may also hold the
               * client SETTINGS and the first HEADERS. A client that writes
               * them together and then waits (no SETTINGS ACK, no
               * WINDOW_UPDATE) sends nothing more to wake this loop, so
               * leaving them for the next read left the first stream
               * unanswered until the client gave up.
               *
               * A preface split across reads has already been fed to llhttp
               * in part (it knows PRI and waits mid-preface with HPE_OK).
               * The h2 branch owns the connection from here, so that parser
               * state is dead; reset it with parsed_off anyway so nothing
               * later reads a half-parsed request. The slowloris anchor set
               * above stays: nghttp2 clears it on the first complete
               * HEADERS, and until then the h2 branch times from the first
               * byte. */
              pfe->parsed_off = 0;
              llhttp_init(&pfe->parser, HTTP_REQUEST, &pfe->settings);
              if (proxy_h2_handle_client_data(pfe) < 0) {
                proxy_h2_client_end_mark(pfe, SP_H2_END_SESSION_ERROR, 0, NULL);
                log_error("[HTTP/2] fd=%d: Failed to handle client data", fd);
                return -1; // Restart
              }
              pfe->rcv_off = 0;
              continue;
            } else {
              log_error("[HTTP/2] Failed to initialize HTTP/2 session for plaintext connection");
              return -1; // Restart
            }
          }
        }

        /* The routing parser decides on the fields its callbacks hand it,
         * and hands a field that spans two reads as two pieces. So it is
         * fed a head only once the framer, fed every read above, has seen
         * that head end, and never a read the framer refused or a buffer
         * that begins inside a request (sockproxy_creq_block.h).
         * `fresh`: the routing parser would begin a request at the buffer's
         * first byte. Not when it is inside a message (a body read after
         * the head was forwarded; test_h1_route_gate pins this term). Not
         * when it has parsed part of this buffer already (parsed_off > 0):
         * it then continues a buffer whose start the gate has judged. No
         * row pins the parsed_off term; no path found reaches the gate
         * with parsed_off > 0 outside a message in a buffer whose start was
         * not latched. It is kept so that such a path is not refused. */
        int route_gate = creq_block_route_gate(&pfe->creq_blk,
            pfe->parsed_off == 0 && pfe->parser.finish != HTTP_FINISH_UNSAFE);
        /* Under WAIT the routing parser has not begun the request whose head
         * is arriving, so its message begin has not armed the header clock,
         * and http_hdrs_done is still the request before it. The clock
         * follows the framer's head here: armed while a head is open, and
         * started again when the head it waits on began in this read. */
        if (creq_block_clock_restart(&pfe->creq_blk, route_gate,
                                     sp_hdr_armed(&pfe->l7_hdr)))
          proxy_hdr_arm(pfe, time(NULL), -1);
        /* A completed request held behind that head waits at most twice
         * the header deadline, however often a new head begins. */
        pfe->creq_held_since = creq_block_held_since(&pfe->creq_blk, route_gate,
                                                     pfe->creq_held_since, time(NULL));
        if (creq_block_held_expired(pfe->creq_held_since, time(NULL),
              (proxy_hdr_deadline_ms((proxy_map_ent_t *)pfe->head) + 999) / 1000)) {
          sp_client_refused_close(pfe);
          return -1;
        }

        if (pfe->parsed_off == 0) {
          pfe->buf_bearer_key = 0;
          pfe->buf_reqs_done = 0;
        }
        // Reset flags before parsing
        if (pfe->parsed_off == 0)
          pfe->http_pipelined = 0;
        int json_stream_was_pending = pfe->json_stream_route_pending;
        int hdrs_were_done = pfe->http_hdrs_done;  /* header block completed in an earlier read */
        pfe->http_pok = 0;
        pfe->http_hok = 0;
        /* The gate runs inside the parser: the Host of a head completed in an
         * earlier read is this request's (cleared where a request ends). */
        pfe->http_hvok = pfe->http_hdrs_done && pfe->host_url[0] != '\0';
        pfe->http_body_complete = 0;
        pfe->is_streamable = 0;

        // Parse only the NEW data (incremental parsing)
        size_t to_parse = pfe->rcv_off - pfe->parsed_off;

#ifdef HAVE_PROXY_EXTRA_DEBUG
        // Show first 200 bytes of data being parsed
        char parse_preview[256];
        size_t preview_len = to_parse < 200 ? to_parse : 200;
        memcpy(parse_preview, (char *)pfe->rcvbuf + pfe->parsed_off, preview_len);
        parse_preview[preview_len] = '\0';
        // Replace non-printable with '.'
        for (size_t i = 0; i < preview_len; i++) {
          if (parse_preview[i] < 32 || parse_preview[i] > 126) parse_preview[i] = '.';
        }
        log_debug("[PARSE_DATA] fd=%d: Parsing %zu bytes starting at offset %zu: %.200s",
                  fd, to_parse, pfe->parsed_off, parse_preview);
#endif

        /* WAIT parses nothing and leaves parsed_off: the read takes the
         * partial-request path, as an unfinished head always has. REFUSED
         * takes the parse-error path below without running the parser. */
        enum llhttp_errno err = route_gate == CREQ_ROUTE_WAIT ? HPE_OK :
                                route_gate == CREQ_ROUTE_REFUSED ? HPE_USER :
            llhttp_execute(&pfe->parser,
                           (char *)pfe->rcvbuf + pfe->parsed_off, to_parse);

        if (sp_mcp_enabled(pfe) && err == HPE_PAUSED) {
          const char *end = llhttp_get_error_pos(&pfe->parser);
          if (end != (const char *)pfe->rcvbuf + pfe->rcv_off)
            return sp_mcp_h1_refuse(pfe, 400); /* pipelining refused before any delivery */
          llhttp_resume(&pfe->parser); err = HPE_OK;
        }

        /* An upgrade request (WebSocket and the like) is a whole HTTP/1.1
         * request, routed by its host and path and forwarded as any other.
         * It used to take the parse-error branch below, which routes without
         * the host and so missed a host|path rule. The parser pauses after
         * it. Resume it, so that if the backend declines the switch, the next
         * request is parsed as usual; sp_h1_switched() decides at the
         * client's next read. An AI-gateway or MCP service still refuses the
         * request below, as it refuses any request it cannot gate. */
        if (err == HPE_PAUSED_UPGRADE && !sp_mcp_enabled(pfe)) {
          proxy_epval_t *up_pool0 = sp_h1_rule_pool(pfe);
          if (!up_pool0 || (!up_pool0->ai_gw_mode && !up_pool0->mcp_stateless)) {
            llhttp_resume_after_upgrade(&pfe->parser);
            err = HPE_OK;
          }
        }

        // Update how much we've parsed
        if (route_gate == CREQ_ROUTE_PARSE)
          pfe->parsed_off = pfe->rcv_off;

        /* llhttp reports the Host callbacks only while parsing the headers.
         * A continuation read of the same request — an oversize JSON request
         * waiting for its body model, or any request whose header block
         * completed in an earlier read and whose body arrives in this one —
         * sees none of them, so restore the already-proven header state.
         * Without it the body read selects with no Host and bypasses model
         * routing. host_url is cleared at every request boundary, so it holds
         * this request's Host or nothing. */
        if (json_stream_was_pending || pfe->http_hdrs_done) {
          pfe->http_hok = 1;
          pfe->http_hvok = pfe->host_url[0] != '\0';
        }

        if (err == HPE_OK) {
          /* headers complete — clear the accumulation anchor so the tcp_inspect
           * deadline never bounds the body-upload phase (it guards header accumulation only).
           * Keyed on the header block being complete, not on http_hok: that flag
           * flips on the first "Host:" name, so a slowloris that sends "Host:" first
           * had its anchor cleared on its first partial read and was never dropped. */
          if (pfe->http_hdrs_done && route_gate != CREQ_ROUTE_WAIT) {
            sp_hdr_disarm(&pfe->l7_hdr);
            /* arm the member-data idle baseline. The request is now fully received and
             * about to be relayed to the member, so the timeoutMemberData deadline must start counting
             * "time waiting for the member to send data". The idle pass (sockproxy_health.c) only
             * evaluates when last_activity>0, but last_activity was historically set ONLY for sticky
             * sessions — so a plain L7 FORWARD never armed the deadline and a slow/blackhole member ran
 * the full backend delay. Stamp it here, gated on the SAME condition the idle pass
             * uses (has_l7_policy + timeout_member_data_ms>0), so it is a pure no-op for the AI peer /
 * un-configured listeners. A response that arrives inside the window completes
             * normally before the idle pass ticks; a member that stalls is cut at the configured ms. */
            {
              proxy_map_ent_t *l7ent = (proxy_map_ent_t *)pfe->head;
              if (l7ent && l7_policy_on(l7ent) && l7ent->arg_ptr &&
                  l7ent->arg_ptr->timeout_member_data_ms > 0 && pfe->last_activity == 0) {
                pfe->last_activity = time(NULL);
              }
            }
          }
          // CRITICAL FIX: Early backend connection for uploads with Content-Length
          // Establish backend connection after parsing headers, don't wait for full body
          // This enables streaming and prevents buffer overflow for ANY sized upload (64KB+)
          //
          // Why 64KB threshold:
          // - Most small API requests (<64KB) complete in first packet → no streaming needed
          // - File uploads (>64KB) benefit from streaming → prevents buffer overflow
          // - Conservative threshold ensures we catch 250KB uploads (customer case)

          // upload detection instrument: one line per request, so debug level only.
          // Logged on the read that completes the header block: the header state
          // is restored on every later read of the request, so http_hok alone
          // would repeat it for each buffered body read.
          if (pfe->http_hdrs_done && !hdrs_were_done) {
            log_debug("[UPLOAD_DEBUG] fd=%d: pok=%d hok=%d hvok=%d Content-Length=%zu threshold=%d",
                     fd, pfe->http_pok, pfe->http_hok, pfe->http_hvok,
                     pfe->http_content_length, (64 * 1024));
          }
          
          // CRITICAL FIX: Early backend connection for LARGE CONTENT (streaming mode)
          // 
          // STRATEGY: Whitelist types that need body inspection, stream everything else
          // - application/json: MUST buffer fully (intelligent routing inspects body)
          // - application/x-www-form-urlencoded: MUST buffer fully (form data routing)
          // - Everything else: SAFE to stream (no body-based routing logic)
          // 
          // This includes: multipart/form-data, text/html, text/plain, text/css, 
          //                application/octet-stream, image/*, video/*, application/pdf, etc.
          // 
          int needs_body_inspection = sp_mcp_enabled(pfe) ||
              (pfe->http_body_media && !pfe->body_pass);
          proxy_epval_t *ins_pool0 = sp_pool_first((proxy_map_ent_t *)pfe->head);
          int l7_streams = ka_l7_body_streams(pfe->ka_reparse,
              pfe->head && l7_policy_on((proxy_map_ent_t *)pfe->head),
              ins_pool0 && ins_pool0->ai_gw_mode, sp_mcp_enabled(pfe));

          // a JSON body larger than SP_JSON_INSPECT_MAX can NEVER finish
          // buffering — rcvbuf is SP_SOCK_MSG_LEN and the partial-request path
          // below hard-fails ("return -1", connection reset) at 95% fill. Before
          // this cap, a long-context request above ~972KB (coding-assistant
          // window dumps) was therefore KILLED, not served. Above the cap we
          // stream it like any other large upload: body inspection (prefix
          // extraction / KV-exact tokenize) is skipped and routing falls
          // through to Tier-2 — fail-open, same degradation contract as every
          // other KV miss path. Requires Content-Length (chunked TE has none;
          // those already skip inspection via the content_length==0 gate).
          int json_stream_fallback = pfe->json_stream_route_pending;
          if (!sp_mcp_enabled(pfe) && needs_body_inspection &&
              pfe->http_content_length > SP_JSON_INSPECT_MAX) {
            if (!pfe->json_stream_route_pending) {
              log_debug("[JSON_STREAM_FALLBACK] fd=%d: JSON Content-Length=%zu > "
                       "inspect cap %d - bounded model routing before streaming "
                       "(Tier-2 fail-open)",
                       fd, pfe->http_content_length, SP_JSON_INSPECT_MAX);
            }
            pfe->json_stream_route_pending = 1;
            json_stream_fallback = 1;
            needs_body_inspection = 0;
          }

          if (pfe->json_guard_active && pfe->json_guard_chunked) {
            pfe->json_stream_route_pending = 1;
            json_stream_fallback = 1;
            needs_body_inspection = 0;
          }

          int is_streamable = !needs_body_inspection;

          /* A chunked body that needs no inspection (not JSON, not a form,
           * not MCP) streams from its headers on, as a Content-Length upload
           * above 64 KiB does. Its length is unknown, so buffering it meant
           * holding it whole, and one larger than the request buffer was cut
           * at 95% of it: a reset without an answer, or a 413 on an
           * AI-gateway service. The parser keeps reading the streamed bytes
           * to find where the request ends (sp_h1_json_stream_read). A
           * request whose last chunk is already in the buffer is complete
           * (http_pok) and is forwarded whole, as before. */
          int chunked_stream = is_streamable && pfe->json_guard_chunked &&
                               !pfe->json_guard_active && !pfe->http_pok;

          if (pfe->http_hdrs_done && is_streamable &&
              (SP_H1_BODY_STREAMS(pfe) ||
               (pfe->json_guard_active && pfe->json_guard_chunked) ||
               chunked_stream)) {
            if (json_stream_fallback) {
              const uint8_t *route_body = NULL;
              size_t route_body_len = 0;
              int route_body_at_limit = 0;
              int body_rc = sp_json_route_body_prefix(
                  pfe->rcvbuf, pfe->rcv_off, &route_body, &route_body_len,
                  &route_body_at_limit);
              char body_model[MAX_MODEL_LEN] = {0};
              int model_rc;
              if (pfe->json_guard_active && pfe->json_scan.model_invalid)
                return sp_h1_json_scan_result(pfe, SP_JSON_INVALID_MODEL);
              if (pfe->json_guard_active) {
                model_rc = pfe->json_scan.model_ready ? 0 : 1;
                snprintf(body_model, sizeof(body_model), "%s", pfe->json_scan.model);
              } else {
                model_rc = body_rc == 0 ?
                    extract_model_field_prefix((const char *)route_body, route_body_len,
                                               body_model, sizeof(body_model)) : 1;
              }

              /* A later request on a policy listener streams without a model. */
              int no_model = model_rc != 0 && l7_streams && route_body_at_limit;
              if (model_rc != 0 && !no_model) {
                if (proxy_send_local_100_continue(pfe) != 0)
                  return -1;
                if (route_body_at_limit) {
                  sp_h1_stream_response_rearm(pfe);
                  sp_h1_stream_model_unresolvable(fd, pfe);
                  pfe->lb_err_body_sent = 1;
                  return -1;
                }
                continue;
              }

              if (!no_model)
                sp_store_authoritative_body_model(
                    pfe->prefix_key.model, sizeof(pfe->prefix_key.model),
                    pfe->x_model_header, body_model);
              log_debug("[JSON_STREAM_MODEL] fd=%d model='%s' resolved from %zu "
                       "buffered body bytes", fd, pfe->prefix_key.model,
                       route_body_len);
            }

            log_debug("🚀 [EARLY_BACKEND_CONNECT] fd=%d: LARGE CONTENT detected (Content-Length=%zu bytes, %.2f KB) - "
                     "Streaming mode enabled (not application/json or form-urlencoded, no body inspection needed)",
                     fd, pfe->http_content_length, pfe->http_content_length / 1024.0);

            // Mark body as "complete" to trigger backend connection
            // Even though full body hasn't arrived yet, we have enough info to route
            pfe->http_body_complete = 1;

            // Mark as streamable to skip JSON body parsing below
            pfe->is_streamable = 1;

            // Fall through to backend setup code below
            // Remaining body will be streamed via proxy_multiplexor in burst loop
          }

          /* A later chunked body on a policy listener that cannot end in
           * the buffer streams from here, as one that streams from its head. */
          if (l7_streams && pfe->json_guard_chunked && pfe->http_hdrs_done &&
              !pfe->http_pok &&
              ka_l7_chunked_cannot_end(pfe->rcv_off >= (SP_SOCK_MSG_LEN * 95 / 100),
                  pfe->json_stream_route_pending, pfe->json_guard_active)) {
            pfe->http_body_complete = 1;
            pfe->is_streamable = 1;
            chunked_stream = 1;
          }

          // Backend setup conditions:
          // 1. STREAMING MODE: hok=1 + early body_complete=1 (for large non-JSON content)
          // 2. BUFFERING MODE: pok=1 + body_complete=1 (for JSON/form data needing body inspection)
          if ((pfe->http_hok && pfe->http_body_complete && pfe->is_streamable) ||
              (pfe->http_pok && pfe->http_body_complete && !pfe->is_streamable)) {
            // Now we have the complete HTTP request (or early trigger for large streamable content)

            /* More than one request in the buffer, each whole one past the
             * gate. Refused 400, nothing relayed, when a Bearer value was the
             * API key of one, and on a rule that enforces api_key_auth when
             * the last request's body has not all arrived: the gate decides a
             * request behind another once it is whole. None of the buffer's
             * own requests is owed an answer. */
            if (pfe->http_pipelined &&
                (pfe->buf_bearer_key ||
                 (pfe->creq_blk.open && ins_pool0 &&
                  ins_pool0->apikey_auth != 0 && ins_pool0->apikey_auth != 2))) {
              uint32_t framed = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed);
              uint32_t before = framed > pfe->buf_reqs_done ? framed - pfe->buf_reqs_done : 0;

              if (sp_h1_framing_refuse(pfe, CREQ_REFUSE, HPE_OK, before) > 0)
                goto burst_break;
              return -1;
            }

            /* Admission before the first backend byte, for the request
             * shape the parser's own gate cannot see: a streamed body is
             * dispatched here with http_pok still 0, so
             * handle_on_message_complete (and the gate inside it) has not
             * run. Every later step of this block — the kept-leg re-arm,
             * selection, pd_setup_and_forward — assumes an admitted
             * request, so the gate goes first. Once per request: a
             * dispatch re-entered for the same request must not reserve
             * twice. A body the parser DID complete (http_pok) was gated
             * in the callback and is not gated again. */
            if (pfe->is_streamable && !pfe->http_pok &&
                !pfe->ai_gw_stream_gated) {
              sp_h1_stream_response_rearm(pfe);
              if (sp_h1_pre_dispatch_admit(fd, pfe) != 0) {
                pfe->lb_err_body_sent = 1;
                return -1;   /* refused: response sent, socket shut */
              }
              pfe->ai_gw_stream_gated = 1;
            }

            // P0.2: Extract LLM prefix from JSON body
            // SKIP for streamable content - only inspect JSON/form data
            if (!sp_mcp_enabled(pfe) && !pfe->is_streamable && pfe->http_content_length > 0 && pfe->rcv_off > 0) {
              // Find start of body (after headers)
              // The parser has consumed headers, body starts at current parse position
              // For llhttp, we need to find body start by looking for "\r\n\r\n"
              const char *body_start = NULL;
              size_t body_len = 0;

              // Search for end of headers marker
              for (size_t search_idx = 0; search_idx < pfe->rcv_off - 3; search_idx++) {
                if (pfe->rcvbuf[search_idx] == '\r' &&
                    pfe->rcvbuf[search_idx + 1] == '\n' &&
                    pfe->rcvbuf[search_idx + 2] == '\r' &&
                    pfe->rcvbuf[search_idx + 3] == '\n') {
                  body_start = (const char *)(pfe->rcvbuf + search_idx + 4);
                  body_len = pfe->rcv_off - (search_idx + 4);
                  break;
                }
              }

              log_debug("[BODY_SEARCH] fd=%d: body_start=%p, body_len=%zu", fd, body_start, body_len);

              if (body_start && body_len > 0) {
#ifdef HAVE_HTTP_TRACE
                // CRITICAL FIX: Capture body for deep inspection BEFORE protocol-specific parsing
                // This ensures MCP, GraphQL, and other non-OpenAI protocols get body capture
                // SKIP if body was already captured at REQ_START to prevent duplicate files
                if (pfe->catalog_id > 0 && is_tracing_enabled() && !pfe->has_body_file) {
                    int should_sample = lxb_should_sample(pfe->catalog_id);
                    if (should_sample && pfe->root_span_id != 0) {
                      char body_path[256];
                      char filename[32];
                      // Use only root_span_id for shorter filename (fits in 32 bytes)
                      snprintf(filename, sizeof(filename), "lxb-body-%016lx.json", pfe->root_span_id);
                      snprintf(body_path, sizeof(body_path), "/dev/shm/%s", filename);

                      int result = lxb_capture_body_to_tmpfs(
                        pfe->trace_id_hi,
                        pfe->root_span_id,
                        (const char *)body_start,
                        body_len,
                        pfe->catalog_id
                      );

                      if (result >= 0) {
                        // Store ONLY filename (Go will prepend /dev/shm/)
                        strncpy(pfe->body_file_path, filename, sizeof(pfe->body_file_path) - 1);
                        pfe->body_file_path[sizeof(pfe->body_file_path) - 1] = '\0';
                        pfe->has_body_file = 1;
                      }

#ifdef HAVE_PROXY_EXTRA_DEBUG
                      log_debug("[HTTP_TRACE] Body captured: catalog_id=%d size=%zu result=%d path=%s",
                                pfe->catalog_id, body_len, result, body_path);
#endif
                    }
                }
#endif

                // (B1): chat-routing signal + raw-body locator for
                // the KV-exact tokenize stage. body_start points INTO pfe->rcvbuf
                // (== rcvbuf + header_end + 4), so we pin the body as an
                // (offset,len) pair within rcvbuf; pd_kv_exact_select rebuilds the
                // pointer as (char *)pfe->rcvbuf + pfe->body_off. Set BEFORE the
                // backend setup / pd_kv_exact_select path runs.
                // is_chat: exact match on the parsed request path. Default 0
                // (completions/other) is fail-safe to the existing single-text
                // tokenize path (threat). Reuse the parsed pfe->request_path
                // (set by the on_url parser callback) rather than re-scanning rcvbuf.
                pfe->is_chat = sp_is_chat_path(pfe->request_path) ? 1 : 0;
                pfe->body_off = (size_t)(body_start - (const char *)pfe->rcvbuf);
                pfe->body_len = body_len;
                log_debug("[KV_CHAT_DETECT] fd=%d path=%s is_chat=%u body_off=%zu body_len=%zu",
                          fd, pfe->request_path, pfe->is_chat, pfe->body_off, pfe->body_len);

                // Try to extract LLM prefix from JSON (OpenAI-specific, optional)
                log_debug("[PREFIX_EXTRACT_ATTEMPT] fd=%d: Trying to extract prefix from JSON body_len=%zu",
                          fd, body_len);
                int prefix_rc = pfe->body_pass ? -1 : pfe->json_guard_active ?
                    extract_llm_prefix_scanned(body_start, body_len, &pfe->json_scan,
                                               &pfe->prefix_key) :
                    extract_llm_prefix(body_start, body_len, &pfe->prefix_key);
                if (prefix_rc == SP_JSON_DUPLICATE_MODEL || prefix_rc == SP_JSON_DUPLICATE_USER)
                  return sp_h1_json_scan_result(pfe, prefix_rc);
                if (prefix_rc == 0) {

                  // P1.1: Compute hash for CHWBL routing using xxHash
                  uint64_t prefix_hash = compute_prefix_hash(&pfe->prefix_key);
                  pfe->prefix_key.hash = prefix_hash;
                  log_debug("[PREFIX_EXTRACTED] fd=%d: prefix_hash=0x%lx, model=%s, prefix_len=%zu",
                            fd, prefix_hash, pfe->prefix_key.model,
                            strnlen(pfe->prefix_key.prefix, sizeof(pfe->prefix_key.prefix)));

                  // P0.3: Generate conversation ID if not provided by client
                  if (!pfe->has_conv_id && pfe->prefix_key.valid) {
                    // FIX #1 CORRECTED: Salt by prefix hash, not fd
                    // This ensures same user gets same conversation ID across turns
                    // but different users with similar queries get different IDs
                    uint64_t user_salt = XXH64(pfe->prefix_key.prefix,
                                                strlen(pfe->prefix_key.prefix),
                                                0xCAFEBABE);
                    snprintf(pfe->conversation_id, sizeof(pfe->conversation_id),
                             "auto-%016lx-%08lx", prefix_hash, (unsigned long)(user_salt & 0xFFFFFFFF));
                    pfe->has_conv_id = 1;
                  }
                } else {
                  log_debug("[PREFIX_EXTRACT_FAILED] fd=%d: Extraction failed (returned non-zero)", fd);
                }

                // P/D Session stickiness: extract "user" field from JSON body.
                // Note: pfe->epv is not yet set (assigned in setup_proxy_path),
                // so we extract unconditionally. Harmless for non-P/D services.
                if (pfe->json_guard_active) {
                  snprintf(pfe->user_id, sizeof(pfe->user_id), "%s", pfe->json_scan.user);
                  pfe->has_user_id = pfe->user_id[0] != 0;
                } else if (!pfe->body_pass &&
                           extract_user_id(body_start, body_len,
                                           pfe->user_id, sizeof(pfe->user_id)) == 0) {
                  pfe->has_user_id = 1;
                }
              } else {
                log_debug("[NO_BODY_DATA] fd=%d: body_start=%p, body_len=%zu - cannot extract prefix",
                          fd, body_start, body_len);
              }
            } else {
              log_debug("[NO_CONTENT_LENGTH] fd=%d: http_content_length=%zu, rcv_off=%zu - skipping prefix extraction",
                        fd, pfe->http_content_length, pfe->rcv_off);
            }

            if (pfe->http_hvok) {
              phurl = pfe->host_url;
            } else {
              phurl = NULL;
            }

            /* Keep-alive gate re-arm: the request is framed and admitted, so
             * decide now whether it rides the leg the previous request used.
             * A kept leg keeps its endpoint pin and load accounting (the
             * connection is still one connection on that endpoint); a
             * released one goes through selection exactly as a first request. */
            pfe->ka_keep_leg = 0;
            if (pfe->ka_reparse) {
              int ka_reason = KA_LEG_KEPT;
              ka_leg_ctx_t ka_ctx = {
                .leg_live   = (pfe->rfd[0] > 0 && pfe->n_rfd > 0 &&
                               pfe->rfd_ent[0] != NULL),
                .ep_pinned  = (pfe->epv != NULL && pfe->ep_num >= 0),
                .ep_healthy = (pfe->epv != NULL && pfe->ep_num >= 0 &&
                               is_endpoint_healthy((proxy_epval_t *)pfe->epv,
                                                   pfe->ep_num)),
                .prev_model = pfe->resp_model,
                .next_model = proxy_effective_model(pfe),
                .tls_ctx_stale = (pfe->n_rfd > 0 &&
                                  proxy_leg_tls_stale((proxy_map_ent_t *)pfe->head,
                                                      pfe->rfd_ent[0])),
                .pool_gone  = sp_pool_is_unlinked((proxy_epval_t *)pfe->epv),
              };
              int ka_keep = !sp_mcp_enabled(pfe) && ka_leg_reusable(&ka_ctx, &ka_reason);
              /* The listener's L7 policy decides this request too, before it
               * may ride the leg the previous one set up. */
              int ka_l7 = KA_L7_AS_TODAY;
              if (l7_policy_on((proxy_map_ent_t *)pfe->head)) {
                int l7_refs = 0;
                int l7_v = l7_route_verdict(pfe, (proxy_map_ent_t *)pfe->head, &l7_refs);
                uint32_t l7_before;
                int l7_owed = sp_answer_owed_before(pfe, &l7_before);
                ka_l7 = ka_l7_action(l7_v == L7_DISPATCH_TERMINATED ? KA_L7_VERDICT_TERMINAL :
                                     l7_v == L7_DISPATCH_FORWARD ? KA_L7_VERDICT_FORWARD :
                                     KA_L7_VERDICT_NONE, l7_refs, l7_owed);
                if (ka_l7 == KA_L7_ANSWER) {
                  /* REJECT, REDIRECT or no route matched: answered as a
                   * first request is, and the connection ends. */
                  (void)l7_route_dispatch(pfe, (proxy_map_ent_t *)pfe->head, NULL);
                  return -1;
                }
                if (ka_l7 == KA_L7_END) {
                  log_debug("[L7_POLICY] fd=%d request %u decided while an answer is owed: "
                            "nothing written, the connection ends", pfe->fd, l7_before + 1);
                  if (sp_l7_end_owed(pfe, l7_before) > 0)
                    goto burst_break;
                  return -1;
                }
              }
              if (ka_l7 == KA_L7_RELEASE)
                ka_keep = 0;
              /* Rules that route each request by its host, path or model: a
               * request the lookup of a first request routes to another rule
               * than the leg's, or to none, does not ride the leg. It is
               * selected afresh, as a first request is, which answers it when
               * it reaches no rule. With an earlier answer still owed (a
               * client that sent it before that answer came) it is not
               * relayed: nothing more from the client is, and the connection
               * ends once the owed answers are out, as one whose pool is gone
               * does (held_end, sockproxy_held_conn.h). */
              int ka_route = ka_keep && ka_l7 == KA_L7_AS_TODAY &&
                             sp_route_keepalive_moves(pfe, (proxy_map_ent_t *)pfe->head);
              /* A changed model gives the leg up too: not under an owed answer. */
              if (ka_route || (ka_reason == KA_LEG_MODEL && !sp_mcp_enabled(pfe) &&
                               !l7_policy_on((proxy_map_ent_t *)pfe->head))) {
                uint32_t rt_before;

                if (sp_answer_owed_unsent(pfe, pfe->buf_reqs_done ? pfe->buf_reqs_done :
                                          !pfe->creq_blk.open, &rt_before)) {
                  int end_now;

                  atomic_store_explicit(&pfe->cresp_forwarded, rt_before,
                                        memory_order_relaxed);
                  pfe->rcv_off = 0;
                  sp_hdr_disarm(&pfe->l7_hdr);
                  PROXY_ENT_LOCK(pfe);
                  pfe->held_end_upto = rt_before;
                  atomic_store_explicit(&pfe->held_end, 1, memory_order_release);
                  end_now = sp_pool_held_end_due(pfe);
                  PROXY_ENT_UNLOCK(pfe);
                  log_debug("[KA_ROUTE] fd=%d request %u goes to another rule or model while an "
                            "answer is owed: not relayed, the connection ends after "
                            "the owed answer%s", pfe->fd, rt_before + 1,
                            end_now ? " (already out)" : "");
                  if (end_now) {
                    shutdown(pfe->fd, SHUT_RDWR);
                    return -1;
                  }
                  goto burst_break;
                }
                ka_keep = 0;
              }
              /* Prefix routing: a kept leg is released only when this request,
               * on a new connection, would get a radix HIT that excludes the
               * kept endpoint; it then takes the release a model change takes. */
              int ka_radix = ka_keep &&
                  sp_radix_keepalive_moves(pfe, (const proxy_map_ent_t *)pfe->head);
              if (ka_keep && !ka_radix) {
                pfe->ka_keep_leg = 1;
                log_trace("[KA_FIX] fd=%d keeping backend leg fd=%d ep=%d",
                          pfe->fd, pfe->rfd[0], pfe->ep_num);
              } else if (ka_ctx.leg_live) {
                log_debug("[KA_FIX] fd=%d releasing backend leg fd=%d ep=%d (%s) "
                         "before re-selecting", pfe->fd, pfe->rfd[0],
                         pfe->ep_num, ka_l7 == KA_L7_RELEASE ? "l7 route members" :
                         ka_route ? "another rule" :
                         ka_radix ? "prefix route" : ka_leg_reason_str(ka_reason));
                /* The reason as the gate found it; the pool's rule reads it. */
                const bepool_why_t at_gate = { .site = BEPOOL_AT_GATE, .ka_reason = ka_reason,
                                               .ka_radix = ka_radix, .ka_l7 = ka_l7,
                                               .ka_route = ka_route };
                proxy_release_rfd_why(pfe, &at_gate);
              }
            }

#ifdef HAVE_DP_GPU_ROUTING
            /* PRODUCTION FIX: HTTP keep-alive double-increment guard.
             * When a client reuses a TCP connection for a second request,
             * pfe->ep_num still holds the endpoint selected for the PREVIOUS
             * request.  setup_proxy_path() calls chwbl_select_endpoint() which
             * increments active_conns AGAIN for the new request without ever
             * decrementing the old one — because ep_num gets overwritten and
             * proxy_release_fd_ctx() only decrements the final ep_num.
             * Fix: decrement the stale counter before the new selection.
             * A kept leg is not re-selected, so its counter stays. */
            if (!pfe->ka_keep_leg && pfe->ep_num >= 0 && pfe->epv) {
              proxy_epval_t *old_epv = (proxy_epval_t *)pfe->epv;
              if ((old_epv->select == PROXY_SEL_CHWBL ||
                   old_epv->select == PROXY_SEL_WRR_HASH) &&
                  old_epv->chwbl_config) {
                chwbl_dec_runtime(old_epv, pfe->ep_num);
#ifdef HAVE_PROXY_EXTRA_DEBUG
                log_debug("[CHWBL_KEEPALIVE_DEC] fd=%d ep=%d: decremented stale"
                          " active_conns before keep-alive re-select",
                          fd, pfe->ep_num);
#endif
              }
              pfe->ep_num = -1;
              sp_pool_hold(&pfe->epv, NULL);
            }
#endif

            /* The streamed chunked body: from here every read is relayed
             * through the parser until its last chunk (and trailer). Nothing
             * is held back: there is no scan to wait for. */
            if (chunked_stream && !pfe->json_guard_streaming) {
              pfe->json_guard_streaming = 1;
              pfe->json_guard_tail_len = 0;
              log_debug("[H1_CHUNK_STREAM] fd=%d request_id=%s chunked body "
                        "streams from its headers (%zu bytes buffered)",
                        fd, proxy_request_id(pfe), pfe->rcv_off);
            }

            if (pfe->json_guard_active && !pfe->http_pok &&
                !pfe->json_guard_streaming) {
              size_t hold = pfe->json_guard_chunked ? 5 : 1;
              if (!sp_json_tail_holdable(pfe->rcvbuf, pfe->rcv_off, hold)) {
                log_debug("[JSON_GUARD_WAIT] fd=%d need %zu body bytes before dispatch", fd, hold);
                /* model_ready dispatch currently guarantees more body bytes
                 * than hold. Unit tests exercise this defensive wait directly.
                 * Preserve scanner/parsed_off for the next burst read. */
                continue;
              } else {
                pfe->json_guard_streaming = 1;
                assert(pfe->rcv_off >= hold); /* documented by the runtime body-span guard */
                memcpy(pfe->json_guard_tail, pfe->rcvbuf + pfe->rcv_off - hold, hold);
                pfe->json_guard_tail_len = hold;
                pfe->rcv_off -= hold;
                log_debug("[JSON_GUARD_STREAM] fd=%d request_id=%s json_guard_streaming=1 hold=%zu",
                          fd, proxy_request_id(pfe), hold);
              }
            }

            // Setup backend connection + forward.: the dispatch+forward
            // sequence is factored into pd_setup_and_forward() so the bounded-admission
            // RESUME path (pd_resume_parked) re-drives the EXACT same code as a fresh
            // dispatch. PARKED => held/suspended (keep fd, no forward, no close —
            // resumes via the owner-worker wake). DONE => forwarded (break the loop).
            {
              int fwd_rc = pd_setup_and_forward(fd, pfe, key, rkey, phurl);
              if (fwd_rc == SP_FWD_PARKED)  return 0;   /* held — parked admission */
              if (fwd_rc == SP_FWD_KEPT)    return 0;   /* refused, answered, connection kept */
              if (fwd_rc == SP_FWD_CONNECTING) return 0; /* held — the leg's writable event forwards */
              if (fwd_rc == SP_FWD_RESTART) return -1;  /* error — restart/close */
              if (fwd_rc == SP_FWD_DONE && pfe->creq_rest) continue; /* the next one waits */
              if (fwd_rc == SP_FWD_DONE)    break;      /* forwarded — wait for backend */
              /* SP_FWD_NOBACKEND: setup ok but rfd[0]<=0 — fall through to `continue`. */
            }
          } else {
            // Partial request - check buffer overflow
            // Threshold at 95% to allow some headroom for final chunks
            // With 1MB buffer, this gives 972KB usable space before overflow protection.
            // Only a body that is buffered whole gets here: one that needs
            // inspection (JSON outside the guard, a form, MCP) without a
            // streamable Content-Length. A streamable body, with a
            // Content-Length above 64 KiB or chunked, is dispatched at its
            // headers above.
            if (pfe->rcv_off >= (SP_SOCK_MSG_LEN * 95 / 100)) {
              if (sp_mcp_enabled(pfe)) return sp_mcp_h1_refuse(pfe,413);
              /* On an AI-gateway service the client gets a deterministic
               * answer before the reset: a chunked (or length-less) body
               * that outgrows the buffer is refused 413, not cut mid-upload
               * with no HTTP response. The buffered maximum is a documented
               * contract of the service; a bare reset made it look like a
               * network fault. Non-AI listeners keep the raw reset. */
              proxy_epval_t *ovf_pool0 = sp_h1_rule_pool(pfe);
              if (pfe->odir == 0 && ovf_pool0 && ovf_pool0->ai_gw_mode) {
                sp_h1_send_framing_deny(pfe, 413, "request_body_too_large",
                                        "request body exceeds the gateway's "
                                        "buffered maximum; send a Content-Length");
                pfe->lb_err_body_sent = 1;
                log_debug("[AIGateway] fd=%d request refused 413: %zu buffered "
                         "bytes without a streamable Content-Length "
                         "(content_length=%zu hok=%d)", fd, pfe->rcv_off,
                         pfe->http_content_length, pfe->http_hok);
                return -1;
              }
              log_error("⚠️  BUFFER OVERFLOW: Request too large (%zu/%d bytes, 95%% full) - "
                       "Content-Length header missing or upload exceeds buffer capacity! fd=%d",
                       pfe->rcv_off, SP_SOCK_MSG_LEN, fd);
              log_error("   Parse state: pok=%d hok=%d body_complete=%d content_len=%zu",
                       pfe->http_pok, pfe->http_hok, pfe->http_body_complete, pfe->http_content_length);
              log_error("   Parsed: %zu bytes, Content-Length: %zu, Body complete: %d",
                       pfe->parsed_off, pfe->http_content_length, pfe->http_body_complete);
              sp_client_refused_close(pfe);   /* the -1 alone only ends this read */
              return -1; // Restart
            }
          }
          // Continue reading more data in next iteration
          continue;

        } else if (pfe->ai_gw_denied) {
          /* Not malformed HTTP — the AI gate refused this request from inside
           * on_message_complete, already answered the client and shut its
           * socket down. From llhttp's point of view that callback -1 is the
           * same errno as garbage traffic, but the two must part ways HERE:
           * the parse-error branch below is the not-actually-HTTP fallback,
           * and it resets the parser, runs setup_proxy_path anyway, and lets
           * this same iteration relay the buffer raw to the endpoint it just
           * connected. Every denial — 401, 403, 429, 503 — escaped upstream
           * through exactly that door, carrying its full body, while the
           * client sat holding a refusal. Tear the connection down instead;
           * there is nothing left to salvage on a socket the gate has
           * already shut. */
          return -1; // Restart; keep the terminal refusal latched
        } else {
          // Parse error.
          //
          // The branch below is the not-actually-HTTP fallback: it resets
          // the parser and relays the buffer raw to the backend, which is
          // correct for a plain L7 service fronting a non-HTTP protocol.
          // But on an AI-gateway ENFORCING service (ai_gw_mode set) every
          // request must pass ai_gw_admit in on_message_complete, and a
          // request that never parses to completion never reaches that
          // callback — so relaying it raw hands the backend a request the
          // admission gate never saw. That is an authentication bypass and
          // an HTTP request-smuggling primitive: a client sending
          // Content-Length together with Transfer-Encoding (llhttp refuses
          // the pair, HPE error) took exactly this door to a JWT-only
          // backend, credential-free. Fail closed instead: answer 400 and
          // tear the connection down. Scoped to ai_gw_mode services, so
          // non-AI L7/L4 passthrough keeps the raw-relay fallback.
          {
            proxy_map_ent_t *perr_head = (proxy_map_ent_t *)pfe->head;
            proxy_epval_t *perr_pool0 = sp_pool_first(perr_head);
            if (pfe->odir == 0 && perr_pool0 &&
                (perr_pool0->ai_gw_mode || perr_pool0->mcp_stateless)) {
              if (sp_mcp_enabled(pfe)) return sp_mcp_h1_refuse(pfe, 400);
              static const char smuggle_400[] =
                "HTTP/1.1 400 Bad Request\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"bad_request\",\"message\":\"unparseable or "
                "ambiguously framed request refused before admission\"}\r\n";
              /* Refused as framed: its 400 is a response the client
               * received and a refusal at the framing stage, recorded as
               * every answer the gateway writes (F-20). */
              proxy_note_local_refusal(pfe, 400);
              proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, 400,
                                      "bad_request");
              sp_raw_refusal_write(pfe, smuggle_400, sizeof(smuggle_400) - 1,
                                   MSG_NOSIGNAL, AI_GW_STAGE_FRAMING);
              sp_client_refused_close(pfe);
              log_debug("[AIGateway] fd=%d parse error on an enforcing "
                       "service — refused before admission (no raw relay)",
                       pfe->fd);
              return -1; // Restart — never relay an ungated request
            }
          }
          pfe->rcv_off = 0;
          pfe->parsed_off = 0;
          pfe->http_pok = 0;
          pfe->http_hok = 0;
          pfe->http_hvok = 0;
          pfe->host_url[0] = '\0';
          pfe->http_hdrs_done = 0;
          pfe->http_body_complete = 0;
          pfe->http_content_length = 0;
          pfe->ai_gw_stream_gated = 0;
          pfe->json_stream_route_pending = 0;
          pfe->json_stream_continue_sent = 0;
          memset(&pfe->prefix_key, 0, sizeof(pfe->prefix_key));  // P0.2: Reset prefix
          pfe->has_conv_id = 0;  // P0.3: Reset conversation ID flag
          memset(pfe->conversation_id, 0, sizeof(pfe->conversation_id));  // P0.3: Clear conversation ID

          // Reset custom session header on parse error
          pfe->custom_session_header_value[0] = '\0';
          pfe->has_custom_session_header = 0;

          // Reset vLLM request ID on parse error. The snapshot goes with it:
          // this request was never forwarded, so no response record can be
          // owed one, and leaving the previous request's key behind would
          // let a later settle name the wrong request.
          pfe->vllm_request_id[0] = '\0';
          pfe->has_vllm_request_id = 0;
          pfe->request_id_injected = 0;
          pfe->resp_request_id[0] = '\0';
          pfe->resp_corr_set = 0;

          // TRUNCATION FIX: also clear stale SSE/streaming state on the parse-error reset
          // path (same omission as the success-path keep-alive reset above).
          if (pfe->sse_active) {
            llb_ai_stream_end("", (char *)proxy_effective_model(pfe));
          }
          pfe->sse_active = 0;
          pfe->stream_start_ts = 0;
          pfe->bp_since = 0;
          pfe->abandon_reason = 0;
          pfe->end_cause = 0;
          pfe->stream_end_ts = 0;
          pfe->sse_tail_len = 0;
          pfe->pd_last_decode_ts = 0;

          // Reset P/D state on parse error
          pd_cleanup(pfe);
          pfe->pd_phase = PD_PHASE_NONE;

          llhttp_init(&pfe->parser, HTTP_REQUEST, &pfe->settings);
          phurl = NULL;
        }

        {
          int sp_rc = setup_proxy_path(key, rkey, pfe, phurl);
          /* parked = held/suspended. Keep the fd, do NOT forward, do
           * NOT close. dequeues+resumes when a prefill slot frees. */
          if (sp_rc == PD_SETUP_PARKED) return 0;
          if (sp_rc == PD_SETUP_KEPT) return 0;
          if (sp_rc) {
            return -1; // Restart
          }
          /* The raw relay below hands the backend bytes the gateway could not
           * frame as a request, so it cannot write a rule's X-Forwarded-*
           * into them. A rule with forwarded_for answers 400 instead and the
           * connection ends: a backend more lenient than the framer would
           * otherwise read the client's own values. */
          if (pfe->odir == 0 && sp_pool_forwards_for(pfe->epv)) {
            static const char fwd_for_400[] =
              "HTTP/1.1 400 Bad Request\r\n"
              "Content-Type: application/json\r\n"
              "Connection: close\r\n"
              "\r\n"
              "{\"error\":\"bad_request\",\"message\":\"unparseable request "
              "refused\"}\r\n";
            proxy_note_local_refusal(pfe, 400);
            proxy_record_local_deny(pfe, AI_GW_STAGE_FRAMING, 400, "bad_request");
            sp_raw_refusal_write(pfe, fwd_for_400, sizeof(fwd_for_400) - 1,
                                 MSG_NOSIGNAL, AI_GW_STAGE_FRAMING);
            sp_client_refused_close(pfe);
            log_debug("[FWD_FOR] fd=%d parse error on a rule that writes "
                      "X-Forwarded-*: refused, nothing relayed", pfe->fd);
            return -1;
          }
        }
      }
    } else {
      // Backend → Proxy direction (odir=1) - response forwarding
      // CRITICAL FIX: Check if this is HTTP/2 backend response
      // For HTTP/2 transit mode, backend responses must go through nghttp2 processing
      // Backend pfe (odir=1) doesn't have h2_session - check client pfe instead
      proxy_fd_ent_t *client_pfe = (pfe->odir == 1 && pfe->n_rfd > 0) ? pfe->rfd_ent[0] : NULL;
      if (client_pfe && client_pfe->h2_session && client_pfe->h2_session->h2_enabled) {
        // HTTP/2 backend response path - use nghttp2 to process frames
        // Accumulate data in buffer for nghttp2 processing
        pfe->rcv_off += rc;

        // Process HTTP/2 frames from backend and forward to client
        if (proxy_h2_handle_backend_data(pfe) < 0) {
          log_error("[HTTP/2 Backend] fd=%d: Failed to handle backend response", fd);
          proxy_h2_backend_leg_end(pfe);   /* the leg is done: answer for it now */
          return -1; // Restart
        }

        // Reset buffer after processing (nghttp2 or llhttp consumed all data)
        pfe->rcv_off = 0;
        if (pfe->read_paused) break; /* bridge high-water: wait for low-water re-arm */

        // HTTP/2 handler manages state, skip HTTP/1.1 forwarding below
        continue;
      }

      // HTTP/1.1 backend response - parse headers for session learning
      if (rc > 0) {
        /* The head is copied only for session learning, its one reader. */
        if (pfe->rcv_off == 0 && rc > 10 && pfe->needs_session_learning &&
            memcmp(pfe->rcvbuf, "HTTP/", 5) == 0) {
          char *header_end = memmem(pfe->rcvbuf, (size_t)rc, "\r\n\r\n", 4);
          if (header_end) {
            size_t header_len = (header_end + 4) - (char *)pfe->rcvbuf;
            char headers[2048];
            size_t copy_len = header_len < sizeof(headers) - 1 ? header_len : sizeof(headers) - 1;
            memcpy(headers, pfe->rcvbuf, copy_len);
            headers[copy_len] = '\0';

            // Session Learning: Extract session header from backend response
            // Only attempt if: (1) needs_session_learning flag set, (2) session_header_name configured
            if (pfe->needs_session_learning && pfe->session_header_name[0] != '\0') {
              // Parse response headers line by line to find session header
              char *line_start = strchr(headers, '\n');  // Skip HTTP status line
              if (line_start) {
                line_start++;  // Move past newline
                while (line_start && line_start < headers + copy_len) {
                  char *line_end = strstr(line_start, "\r\n");
                  if (!line_end || line_end == line_start) break;  // End of headers

                  // Check if this line contains our session header
                  char *colon = strchr(line_start, ':');
                  if (colon && colon < line_end) {
                    size_t header_name_len = colon - line_start;
                    size_t session_name_len = strlen(pfe->session_header_name);

                    // Case-insensitive header name comparison
                    if (header_name_len == session_name_len &&
                        strncasecmp(line_start, pfe->session_header_name, header_name_len) == 0) {
                      // Found session header! Extract value
                      char *value_start = colon + 1;
                      while (value_start < line_end && (*value_start == ' ' || *value_start == '\t')) {
                        value_start++;  // Skip whitespace
                      }

                      size_t value_len = line_end - value_start;
                      if (value_len > 0 && value_len < sizeof(pfe->learned_session_id) - 1) {
                        // Store learned session ID
                        memcpy(pfe->learned_session_id, value_start, value_len);
                        pfe->learned_session_id[value_len] = '\0';

                        // Get service entry and store binding in conversation map
                        proxy_map_ent_t *ent = (proxy_map_ent_t *)pfe->head;
                        if (ent && pfe->ep_num >= 0) {
                          // Create conversation ID from header name + value
                          char conv_id[MAX_CONV_ID_LEN];
                          // CRITICAL FIX: Validate combined length before storing
                          size_t total_len = strlen("custom__") + strlen(pfe->session_header_name) +
                                             strlen(pfe->learned_session_id) + 1;
                          if (total_len >= MAX_CONV_ID_LEN) {
                            log_warn("[SESSION_LEARN_OVERFLOW] Session ID too long (%zu bytes), truncating to %d",
                                     total_len, MAX_CONV_ID_LEN);
                          }
                          snprintf(conv_id, sizeof(conv_id), "custom_%s_%s",
                                   pfe->session_header_name, pfe->learned_session_id);

                          // Store mapping: session_id → endpoint_index
                          /* Backend leg: the pool rides on learn_epv, not epv. */
                          if (store_conversation_endpoint(ent, conv_id, pfe->ep_num,
                                                          (const proxy_epval_t *)pfe->learn_epv) == 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
                            log_debug("[SESSION_LEARNED] Backend returned '%s: %s' → bound to endpoint[%d]",
                                     pfe->session_header_name, pfe->learned_session_id, pfe->ep_num);
#endif
                          }
                        }

                        pfe->needs_session_learning = 0;  // Learning complete
                      }
                      break;  // Found and processed session header
                    }
                  }

                  line_start = line_end + 2;  // Move to next line
                }
              }

              // If we didn't find session header in response, that's OK (backward compat)
              // Just clear the learning flag and continue with IP-based routing
              if (pfe->needs_session_learning) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
                log_debug("[SESSION_LEARN_SKIP] Backend response missing '%s' header, continuing with IP-based routing",
                          pfe->session_header_name);
#endif
                pfe->needs_session_learning = 0;
              }
            }
          }
        }
      }
    }

    // Normal forwarding (backend already connected OR backend→client)
    if (pfe->rfd[0] > 0) {
      /* Client bytes while a streamed answer is running. The request that
       * is being answered was framed, admitted and forwarded whole, so these
       * belong to no admitted request: relayed, they would reach the backend
       * behind that request without the admission gate (a second request
       * sent early is served with no credential checked and nothing
       * charged). HTTP/1.1 has no way to answer them before the answer in
       * progress ends, so the connection is closed; the stream ends as one
       * its client left. A client that waits for its answer never comes
       * here: the stream's end is recorded before its last bytes are sent
       * (proxy_try_epxmit), and the next request is then a boundary the
       * parse phase takes. */
      if (!pfe->odir && pfe->sse_active) {
        proxy_map_ent_t *enode = (proxy_map_ent_t *)pfe->head;
        char esvc[64] = "";

        /* Counted and said once: the connection does not come back. */
        if (enode)
          ai_gw_svc_ident(enode->key.xip, enode->key.xport, esvc, sizeof(esvc));
        llb_ai_record_stream_early_close(esvc);
        log_debug("[STREAM_INTRUSION] fd=%d svc=%s: %zd client bytes while a "
                  "streamed answer is running; closing, nothing relayed",
                  fd, esvc, (ssize_t)rc);
        /* The return alone only ends this read; the shutdown is what
         * closes, as on the other refusals of this loop. */
        sp_client_refused_close(pfe);
        return -1;
      }
      /* A rule with forwarded_for: its X-Forwarded-* are written below. */
      int relay_fwd_for = !pfe->odir && !h1_switched && sp_pool_forwards_for(pfe->epv);

      /* X-Forwarded-Proto and -Host on a keep-alive request of an HTTPS
       * listener, as on the first: a read the request framer marked as a
       * header block (it opens with a whole head; its body and anything
       * after it may follow in the same read), never a body read and never
       * the bytes of a protocol the connection switched to. A head split
       * over two reads is not marked and goes without them. */
      if (!pfe->odir && !relay_fwd_for && !h1_switched && pfe->creq_blk.hdr_block &&
          (pfe->ssl != NULL || pfe->ktls_enabled)) {
        rc = (ssize_t)inject_forwarded_headers(pfe->rcvbuf, (size_t)rc, SP_SOCK_MSG_LEN, 1);
      }

      /* NEW L7-gated request-header injection on
       * the keep-alive/burst egress too (H1 parity with the first-data path above).
 * Gated on has_l7_policy — no-op for the AI peer / un-configured
 * listeners. Runs after inject_forwarded_headers (above). */
      {
        proxy_map_ent_t *l7node = (proxy_map_ent_t *)pfe->head;
        if (!h1_switched && l7node && l7_policy_on(l7node)) {
          rc = (ssize_t)l7_inject_req_headers_h1(pfe, l7node, pfe->rcvbuf,
                                                 (size_t)rc, SP_SOCK_MSG_LEN, fd);
        }
      }

      /* A rule with forwarded_for owns X-Forwarded-For, -Proto and -Host on
       * every request, after the L7 policy's edits as on the first.
       * Its requests take the parse phase at each keep-alive
       * boundary, so a request begins in a relayed read only where that
       * boundary was not taken. Such a read is rewritten when it opens with
       * a whole head (the framer's mark), every head in it; any other read
       * in which a request begins ends the connection unrelayed: its head
       * cannot be found whole, and the client's values must not pass. */
      if (relay_fwd_for && pfe->creq_blk.rd_msgs > 0) {
        size_t ff_len = (size_t)rc;

        if (!pfe->creq_blk.hdr_block || sp_fwd_for_apply(pfe, pfe->rcvbuf, &ff_len) < 0) {
          log_debug("[FWD_FOR] fd=%d a request begins in a relayed read whose heads "
                    "cannot be rewritten whole: closing, nothing relayed", fd);
          sp_client_refused_close(pfe);
          return -1;
        }
        rc = (ssize_t)ff_len;
      }

      /* Same strip for a request that reaches the backend on the relay path,
       * so it cannot carry the key upstream. Only a read the request framer
       * marked as a header block is one: every other client read here is the
       * rest of a request (a body may hold a blank line, and a line that
       * looks like a header), and a backend's bytes are never a request.
       * Nothing is injected: no gate admitted this read. */
      if (!pfe->odir && pfe->creq_blk.hdr_block) {
        if (pfe->creq_blk.rd_msgs > 1) {
          size_t key_len = (size_t)rc;

          if (sp_strip_key_later_heads(pfe, pfe->rcvbuf, &key_len) < 0) {
            sp_client_refused_close(pfe);
            return -1;
          }
          rc = (ssize_t)key_len;
        }
        rc = (ssize_t)ai_strip_upstream_api_key(pfe, pfe->rcvbuf, (size_t)rc,
                                                SP_SOCK_MSG_LEN, 0);
        rc = (ssize_t)sp_llmd_forward_headers(pfe, pfe->rcvbuf, (size_t)rc,
                                              SP_SOCK_MSG_LEN, 0);
        rc = (ssize_t)sp_native_priority_strip(pfe, pfe->rcvbuf, (size_t)rc);
      }

      PROXY_ENT_LOCK(pfe);
      pfe_ent_accouting(pfe, rc, 0);
      PROXY_ENT_UNLOCK(pfe);

      if (proxy_multiplexor(pfe, pfe->rcvbuf, rc)) {
        log_error("[BURST_MULTIPLEXOR_FAIL] fd=%d: proxy_multiplexor failed, closing connection", fd);
        return -1; // Restart
      }

#if defined(HAVE_SOCKOPS)
      if (!pfe->odir) {
        /* client bytes that arrived before activation were just relayed */
        proxy_peer_map_activate_req(pfe);
      }
#endif

      // CRITICAL: Check backpressure AFTER forwarding each packet in burst
      // If destination cache just crossed high water mark, stop reading immediately
      // This prevents cache overflow during high-throughput bursts
      for (int k = 0; k < pfe->n_rfd; k++) {
        if (pfe->rfd_ent[k] && pfe->rfd_ent[k]->cache_backpressure && !pfe->creq_rest) {
          goto burst_break;
        }
      }
    }
  }

burst_break:
  // 🔍 DEBUG: Log burst loop exit
  log_trace("burst-end fd=%d", fd);

  return 0; // Success
}
