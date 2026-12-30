/*
 * Copyright (c) 2022 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * sockproxy_health.c - Universal endpoint health management, circuit breaker,
 *                      and drain management for LoxiLB proxy.
 *
 * Extracted from sockproxy.c as of the refactoring plan.
 * Contains:
 *   - proxy_drain_checker_thread (background drain thread)
 *   - Drain management: count_active_connections_to_endpoint,
 *     force_close_endpoint_connections, cleanup_endpoint_sessions,
 *     check_draining_endpoints
 *   - Circuit breaker: circuit_breaker_init, circuit_breaker_should_skip,
 *     circuit_breaker_record_failure, circuit_breaker_record_success
 *   - Universal health: is_endpoint_healthy, find_next_healthy_endpoint,
 *     select_healthy_endpoint
 */

#include "uthash.h"
#include "log.h"
#include <linux/types.h>
#include <stdatomic.h>
#include <bpf.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "common_pdi.h"
#include "llb_dpapi.h"
#include "sockproxy_internal.h"
#include "sockproxy_epp.h"
#include "sockproxy_ai_admit.h"   /* the refusal record of a request ended while it waited */
#include "sockproxy_refusal_mark.h" /* the stage and request ID a refusal names */
#include "sockproxy_conn.h"
#include "circuit_breaker_heal.h"  /* (D1): shared proactive-heal predicate (also unit-tested) */
static int circuit_breaker_heal_guarded(circuit_breaker_t *cb, time_t now);
#include "circuit_breaker_origin.h"  /* origin-5xx demotion predicate (also unit-tested) */
#include "sockproxy_health.h"
#include "sockproxy_radix_route.h" /* non-P/D prefix routing: purge, counters line */
#include "sockproxy_radix_cfg.h"   /* the pool's active radix state */
#include "sockproxy_ai_gw.h"
#include "sockproxy_hold.h"
#include "notify.h"
/* pure two-leg teardown helper shared with the unit TU.
 * Included AFTER the headers that define `struct proxy_fd_ent` and
 * notify_delete_ent so the helper's pfe* signature resolves here. */
#include "sockproxy_pd_leak.h"
#include "sockproxy_end_cause.h"
#include "sockproxy_held_conn.h"

/* Forward declaration for internal use (defined later in this file) */
static void check_draining_endpoints(void);
static void finish_deferred_closes(uint64_t now_ms);
static void reap_pending_connects(uint64_t now_ms);
/* Deferred teardown timing; the reasoning is on finish_deferred_closes below. */
#define DEFERRED_CLOSE_MS 50
#define DEFERRED_CLOSE_TICK_MS 25

/* (conc=128 single-owner teardown) — replaces the
 * `pd_teardown_legs(pfe, notify_delete_ent_adapter, ns) + proxy_release_fd_ctx(pfe,1)`
 * pair at all four reaper sites below.
 *
 * Root cause it fixes (gdb-confirmed live): pd_teardown_legs() called
 * notify_delete_ent() per leg, which ALWAYS invokes cbs.pdestroy ->
 * proxy_pdestroy(). Inside the reaper (holding PROXY_LOCK) that re-acquired
 * PROXY_LOCK and ran proxy_release_rfd_ctx() -> proxy_release_fd_ctx(client)
 * once per backend leg — plus the reaper's own release at the end. Those N+1
 * releases of the same client pfe double-freed a non-idempotent buffer, the
 * next free aborted with "corrupted size vs. prev_size", the SIGABRT was
 * swallowed on the C thread, and the reaper never released PROXY_LOCK -> every
 * serving worker wedged (post_smoke=000, no restart).
 *
 * Single-owner contract here: deregister each fd WITHOUT pdestroy
 * (notify_deregister_ent), then release+free each backend leg exactly once and
 * the client exactly once. proxy_release_fd_ctx(reset=1) unlinks the pfe from
 * ent->val.fdlist and closes its fd; proxy_try_free_fd_ctx owns the node free
 * (used==1 here). Backends are inserted head-ward of the client in fdlist, so
 * freeing them is pfe_next-safe (they sit behind the reaper's cursor). Does NOT
 * re-acquire PROXY_LOCK, so it is safe to call while the reaper holds it.
 *
 * r2 (gdb-confirmed live wedge under decode-slowdown teardown churn):
 * the single-owner free above is NOT actually single-owner. notify_deregister_ent
 * only clears the notifier's earr[fd] entry; the matching free was done here
 * UNCONDITIONALLY, ignoring its return. But a notify worker can win the earr
 * clear first: notify_run -> notify_delete_ent__(fd) clears earr[fd] (passing
 * its own ent->fd>0 guard), commits to cbs.pdestroy=proxy_pdestroy(pfe), then
 * BLOCKS on the PROXY_LOCK the reaper holds. Our notify_deregister_ent then
 * returns -ENOENT (entry already cleared) yet we still freed the pfe -> when the
 * reaper releases PROXY_LOCK the worker's proxy_pdestroy frees the SAME pfe again
 * -> double-free -> glibc abort() -> SIGABRT swallowed on the C thread (Go
 * runtime badsignal) -> PROXY_LOCK never released -> total serving wedge
 * (aborts=0, restarts=0, both VIPs 000). earr[fd] IS the ownership token: free a
 * leg here ONLY if our notify_deregister_ent returned 0 (we cleared it first). On
 * -ENOENT the worker owns proxy_pdestroy()+free for that fd — skip our free. We
 * still detach the cross-references first so the worker's proxy_release_rfd_ctx
 * cannot cascade back into the client. */
/* Is this entry part of an HTTP/2 connection (its client, or one of its
 * legs, bridge or HTTP/2)? Read under PROXY_LOCK; a worker sets h2_session
 * without it, so a client switching right now reads as HTTP/1.1, the same
 * exposure every HTTP/1.1 client has under the inline teardown below. */
static int
pd_h2_conn(const proxy_fd_ent_t *e)
{
  return e && (e->h2_session || (e->odir == 1 && e->backend_h2_session));
}

/* The active-streams gauge side of a client this thread frees. The inline
 * free skips proxy_pdestroy, whose settle ends a stream still open, so a
 * reaper that reaches an active stream (ERR-01 or the idle reaper, when the
 * decode idle cap is at or above the stream timeout) left the gauge counting
 * it until the process restarts. Every ender clears sse_active, so a stream
 * ends once. Called under PROXY_LOCK, as the health thread's other enders. */
static void
pd_teardown_stream_end(proxy_fd_ent_t *e)
{
  if (e && e->odir == 0 && e->sse_active) {
    llb_ai_stream_end("", (char *)proxy_effective_model(e));
    e->sse_active = 0;
    e->stream_end_ts = time(NULL);
  }
}

static int
pd_teardown_conn(proxy_fd_ent_t *client)
{
  if (client == NULL) {
    return 1;
  }

  /* Any entry of an HTTP/2 connection (the client, or one of its legs) is
   * ended by its own worker, never here. That worker walks the client's
   * HTTP/2 session with no lock held, so a teardown from this thread races
   * it; and the inline free below knows nothing of the session: it skipped
   * the streams' settles and left the session allocated. The shutdown wakes
   * the owner with a hangup: a leg answers its streams and is detached from
   * its client (the client goes on), a client goes through its own full
   * teardown. Safe under PROXY_LOCK: the fd is closed only by that teardown,
   * which needs the lock.
   *
   * Returns 1 when the entry passed in was freed here (the caller's list
   * changed under it), 0 when it was not: handed off, or already claimed by
   * a worker blocked on our lock, which frees it once we let go.
   *
   * The cause is recorded before the hangup, which the owner reads as the
   * client leaving. A leg records nothing: its client goes on. */
  if (pd_h2_conn(client)) {
    proxy_h2_client_end_mark(client, SP_H2_END_TEARDOWN, 0, NULL);
    if (client->fd > 0) {
      shutdown(client->fd, SHUT_RDWR);
    }
    return 0;
  }
  /* Nor through a peer: an HTTP/1.1 leg whose client switched to HTTP/2 (the
   * prior-knowledge preface after an HTTP/1.1 request) would free that
   * client below. Its own worker tears the pair down instead. */
  for (int i = 0; i < client->n_rfd && i < MAX_PROXY_EP; i++) {
    if (pd_h2_conn(client->rfd_ent[i])) {
      proxy_h2_client_end_mark(client->rfd_ent[i], SP_H2_END_TEARDOWN, 0, client);
      if (client->fd > 0) {
        shutdown(client->fd, SHUT_RDWR);
      }
      return 0;
    }
  }
  proxy_h2_client_end_mark(client, SP_H2_END_TEARDOWN, 0, NULL);

  for (int i = 0; i < client->n_rfd && i < MAX_PROXY_EP; i++) {
    proxy_fd_ent_t *be = client->rfd_ent[i];
    int be_fd = client->rfd[i];

    /* own the free only if WE cleared earr[be_fd] (deregister==0); on -ENOENT a
     * notify worker already claimed it and owns proxy_pdestroy(be)+free. */
    int be_owned = 1;
    if (be_fd > 0) {
      be_owned = (notify_deregister_ent(proxy_struct->ns, be_fd) == 0);
    }
    client->rfd[i] = -1;

    if (be != NULL) {
      /* detach the client<->backend cross-references both ways first (always
       * safe under PROXY_LOCK; lets a racing worker's proxy_release_rfd_ctx(be)
       * not cascade into this client) */
      for (int j = 0; j < be->n_rfd && j < MAX_PROXY_EP; j++) {
        if (be->rfd_ent[j] == client) {
          be->rfd_ent[j] = NULL;
        }
      }
      be->n_rfd = 0;
      client->rfd_ent[i] = NULL;

      /* Called with a backend leg (the force-close matches legs by endpoint
       * too): the connection ending with it is the client on the other side. */
      if (client->odir) {
        proxy_h2_client_end_mark(be, SP_H2_END_TEARDOWN, 0, client);
        if (be_owned)
          proxy_h2_client_end_log(be);
      }
      if (be_owned) {
        pd_teardown_stream_end(be);    /* the client, when called with a leg */
        proxy_release_fd_ctx(be, 1);   /* reset: unlink fdlist + close be->fd */
        proxy_try_free_fd_ctx(be);     /* used-- -> free (single owner) */
      }
      /* else: notify worker owns proxy_pdestroy(be)+free (blocked on our
       * PROXY_LOCK); freeing here too would double-free. */
    }
  }
  client->n_rfd = 0;

  int client_owned = 1;
  if (client->fd > 0) {
    client_owned = (notify_deregister_ent(proxy_struct->ns, client->fd) == 0);
  }
  if (client_owned) {
    /* This thread frees it, so proxy_pdestroy never runs: log its end here. */
    proxy_h2_client_end_log(client);
    pd_teardown_stream_end(client);
    proxy_release_fd_ctx(client, 1);   /* reset: unlink fdlist + close client->fd */
    proxy_try_free_fd_ctx(client);     /* used-- -> free (single owner) */
  }
  /* else: a notify worker owns the client's proxy_pdestroy()+free — skip. */
  return client_owned;
}

/* The text of every response this thread owes a client it ends, by kind
 * (enum sp_reap_resp). Emitted by the fd's owner worker through the bounded
 * TLS-aware sender (sp_reap_finish), or by the plaintext fallback below when
 * that worker cannot be woken. `teardown` selects how the connection ends:
 * the single-owner teardown of a request, or a shutdown of a stream the event
 * loop then cleans up. */
typedef struct sp_reap_text {
  const char *text;
  size_t len;
  uint8_t teardown;
  uint8_t body;      /* an event inside a response in progress, not a response */
} sp_reap_text_t;

#define SP_REAP_TEXT(s, td, body) { (s), sizeof(s) - 1, (td), (body) }

/* The bodies of the capacity-queue fallbacks, named so their Content-Length
 * is checked where the table ends. */
#define SP_REAP_FC_QUEUE_TIMEOUT_BODY "{\"error\":\"admission_queue_timeout\"}"
#define SP_REAP_FC_DRAINED_BODY       "{\"error\":\"admission_drained\"}"
#define SP_REAP_FC_SHED_BODY          "{\"error\":\"admission_shed\"}"
#define SP_REAP_FC_TTL_BODY           "{\"error\":\"admission_ttl_expired\"}"

static const sp_reap_text_t sp_reap_texts[SP_REAP_KINDS] = {
  [SP_REAP_NONE] = { NULL, 0, 0 },
  [SP_REAP_SSE_CAP] =
      SP_REAP_TEXT("data: {\"error\":\"max_stream_duration_exceeded\"}\n\n", 0, 1),
  [SP_REAP_PD_PREFILL_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 504 Gateway Timeout\r\n"
                   "Content-Type: application/json\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   "{\"error\":\"pd_prefill_timeout\"}", 1, 0),
  [SP_REAP_PD_DECODE_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 504 Gateway Timeout\r\n"
                   "Content-Type: application/json\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   "{\"error\":\"pd_decode_timeout\"}", 1, 0),
  [SP_REAP_PD_PARK_TIMEOUT] =
      /* A refusal: the request was parked for capacity and never
       * dispatched. Its stage is on the text; the owner worker adds the
       * request's ID (sp_reap_refusal_wire), the health thread nothing. */
      SP_REAP_TEXT("HTTP/1.1 504 Gateway Timeout\r\n"
                   "X-Loxilb-Refusal-Stage: queue\r\n"
                   "Content-Type: application/json\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   "{\"error\":\"pd_admission_park_timeout\"}", 1, 0),
  [SP_REAP_PD_GRACEFUL_DONE] = SP_REAP_TEXT("data: [DONE]\n\n", 1, 1),
  [SP_REAP_PD_STREAM_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 502 Bad Gateway\r\n"
                   "Content-Type: application/json\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   "{\"error\":\"pd_decode_stream_timeout\"}", 1, 0),
  [SP_REAP_PD_IDLE_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 504 Gateway Timeout\r\n"
                   "Content-Type: application/json\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   "{\"error\":\"pd_idle_timeout\"}", 1, 0),
  /* The capacity-queue endings are formatted on the owner worker with the
   * wait and the admission headers (sp_reap_finish); these are the plain
   * fallbacks for a socket the reaper has to end itself. Each is a whole
   * response on its own: its length, and the stage every ending in the
   * queue names. From the health thread that is all a client gets: no
   * request ID, no counts, no wait. */
  [SP_REAP_FC_QUEUE_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 504 Gateway Timeout\r\n"
                   "X-Loxilb-Refusal-Stage: queue\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 35\r\n"
                   "Retry-After: 1\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   SP_REAP_FC_QUEUE_TIMEOUT_BODY, 1, 0),
  [SP_REAP_FC_DRAINED] =
      SP_REAP_TEXT("HTTP/1.1 503 Service Unavailable\r\n"
                   "X-Loxilb-Refusal-Stage: queue\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 29\r\n"
                   "Retry-After: 5\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   SP_REAP_FC_DRAINED_BODY, 1, 0),
  [SP_REAP_EPP_TIMEOUT] =
      SP_REAP_TEXT("HTTP/1.1 503 Service Unavailable\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 86\r\n"
                   "Connection: close\r\n\r\n"
                   "{\"error\":\"epp_unavailable\",\"detail\":\"the endpoint picker did not decide in time\"}\r\n", 1, 0),
  [SP_REAP_EPP_EVICT_429] =
      SP_REAP_TEXT("HTTP/1.1 429 Too Many Requests\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 80\r\n"
                   "Connection: close\r\n\r\n"
                   "{\"error\":\"epp_evicted\",\"detail\":\"the endpoint picker shed this request\"}\r\n", 1, 0),
  [SP_REAP_EPP_EVICT_CUT] = { "", 0, 1, 0 },
  [SP_REAP_SSE_STALL] =
      SP_REAP_TEXT("data: {\"error\":\"client_stalled\"}\n\n", 0, 1),
  [SP_REAP_FC_SHED] =
      SP_REAP_TEXT("HTTP/1.1 429 Too Many Requests\r\n"
                   "X-Loxilb-Refusal-Stage: queue\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 26\r\n"
                   "Retry-After: 1\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   SP_REAP_FC_SHED_BODY, 1, 0),
  [SP_REAP_FC_TTL] =
      SP_REAP_TEXT("HTTP/1.1 429 Too Many Requests\r\n"
                   "X-Loxilb-Refusal-Stage: queue\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: 33\r\n"
                   "Retry-After: 1\r\n"
                   "Connection: close\r\n"
                   "\r\n"
                   SP_REAP_FC_TTL_BODY, 1, 0),
};

_Static_assert(sizeof(SP_REAP_FC_QUEUE_TIMEOUT_BODY) - 1 == 35 &&
               sizeof(SP_REAP_FC_DRAINED_BODY) - 1 == 29 &&
               sizeof(SP_REAP_FC_SHED_BODY) - 1 == 26 &&
               sizeof(SP_REAP_FC_TTL_BODY) - 1 == 33,
               "update the Content-Length of the capacity-queue fallback texts");

/* Whether the answer this client is being sent is chunked, read from the
 * client's own response framer: its parser's flags while it is inside that
 * answer. Never from a backend leg. A P/D client's prefill leg sits in slot 0
 * and its decode leg in a later slot, and either may already be unlinked, so
 * the first leg's flag left the terminator unframed inside a chunked body
 * (the client never decoded it and saw the body cut). */
static int
sp_reap_client_chunked(proxy_fd_ent_t *pfe)
{
  return atomic_load_explicit(&pfe->cresp_answer_open, memory_order_relaxed) &&
         (pfe->cresp_parser.flags & F_CHUNKED) != 0;
}

/* The bytes a body kind (an SSE event, the synthesised [DONE]) is written as:
 * on a chunked answer, its last chunk followed by the terminator, or the
 * client decodes neither. Returns the framed length in `out`, 0 to write the
 * text as it is. */
static size_t
sp_reap_body_frame(proxy_fd_ent_t *pfe, const sp_reap_text_t *t, char *out,
                   size_t cap)
{
  int n;

  if (!t->text || !t->body || !sp_reap_client_chunked(pfe))
    return 0;
  n = snprintf(out, cap, "%zx\r\n%s\r\n0\r\n\r\n", t->len, t->text);
  return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

/* End a client this thread decided against, answering it first.
 *
 * This thread runs under PROXY_LOCK while the fd's owner worker holds no lock
 * in its event path, so a write from here races the worker's own writes, and
 * on a TLS listener it is a plaintext write inside the TLS stream (SSL_write
 * is not safe off the owner either). The response is therefore handed to the
 * owner worker: the kind goes on pfe->reap_resp, client reads are paused so
 * no further request bytes are dispatched meanwhile, and the worker is woken
 * through the resume ring; sp_reap_finish then emits the text through the
 * bounded TLS-aware sender and ends the connection. Only when the worker
 * cannot be woken (no owner, ring full) does this thread end the connection
 * itself: a plaintext socket still gets the text, a TLS socket gets a clean
 * close with no body rather than bytes the record layer cannot decode. Either
 * way nothing leaks.
 *
 * The caller has already moved the connection out of every pass of this
 * thread (pd_phase ERROR or COMPLETE, or sse_active cleared), so the worker
 * owing the response is never reaped a second time. */
_Static_assert(PD_PHASE_PREFILL_SENDING == 1 && PD_PHASE_PREFILL_DONE == 3 &&
               PD_PHASE_DECODE_SENDING == 4 && PD_PHASE_DECODE_STREAMING == 5,
               "pd_reap_error_phase (sockproxy_pd_leak.h) reads these numbers");

/* The lifecycle record of a P/D request a reaper ends, made once. The request
 * then moves to ERROR, outside every in-flight phase, so no later pass (the
 * sweep, ERR-01, the generic reaper) and no decode EOF records it again. A
 * connection with no P/D request in flight has nothing to record. The decode
 * duration is not sampled: it would run to the reap, idle wait included. The
 * prefill duration is known once decode was dispatched. */
static void
pd_reap_lifecycle(proxy_fd_ent_t *pfe, int error_phase)
{
  int64_t prefill_ms = 0;

  if (pd_reap_error_phase(pfe->pd_phase) < 0) {
    return;
  }
  if (pfe->pd_prefill_start_ns > 0 &&
      pfe->pd_decode_start_ns > pfe->pd_prefill_start_ns) {
    prefill_ms = (int64_t)((pfe->pd_decode_start_ns -
                            pfe->pd_prefill_start_ns) / 1000000ULL);
  }
  sp_pd_record(pfe, proxy_effective_model(pfe), prefill_ms, 0,
                   (pfe->pd_kv_params_len > 0) ? 1 : 0, error_phase);
  pfe->pd_phase = PD_PHASE_ERROR;
}

/* A refusal the owner worker still sends as its plain text (a P/D park
 * timeout, or a capacity-queue ending whose formatted answer did not fit):
 * the text, which already names its stage, with the request's own ID after
 * the status line (sockproxy_refusal_mark.h). Owner worker only: the health
 * thread's fallback (pd_reap_respond) sends the text as it is and reads
 * nothing of the request. Any other kind, an outage or an event inside an
 * answer, is not a refusal: 0. Returns the length written into `out`, 0 to
 * send the text as it is. */
static size_t
sp_reap_refusal_wire(proxy_fd_ent_t *pfe, uint8_t kind, char *out, size_t cap)
{
  const sp_reap_text_t *t = &sp_reap_texts[kind];

  switch (kind) {
  case SP_REAP_FC_QUEUE_TIMEOUT:
  case SP_REAP_FC_DRAINED:
  case SP_REAP_FC_SHED:
  case SP_REAP_FC_TTL:
  case SP_REAP_PD_PARK_TIMEOUT:
    return sp_refusal_mark_splice(out, cap, t->text, t->len, NULL,
                                  SP_REFUSAL_LIVE_RID(pfe));
  default:
    return 0;
  }
}

static void
pd_reap_respond(proxy_fd_ent_t *pfe, uint8_t kind)
{
  const sp_reap_text_t *t = &sp_reap_texts[kind];

  /* Recorded before either path: the owner that finishes the hand-off sees
   * only its own shutdown and the hangup, which would name the wrong actor. */
  proxy_h2_client_end_mark(pfe, SP_H2_END_REAPER, 0, NULL);
  if (pfe->fd > 0 && proxy_struct->ns) {
    int owner = notify_owner_thr(proxy_struct->ns, pfe->fd);

    if (owner >= 0) {
      pfe->reap_resp = kind;
      pfe->read_paused = 1;
      if (notify_wake_worker(proxy_struct->ns, owner, pfe->fd) == 0) {
        return;
      }
      pfe->reap_resp = SP_REAP_NONE;
      log_warn("[REAPER] fd=%d: owner worker %d could not be woken, ending "
               "the connection from the health thread", pfe->fd, owner);
    }
  }

  /* The end is this thread's. A teardown kind frees the client inline, so
   * the record sp_reap_record writes on the owner path is not written: a
   * dispatch of this fd that passed its lookup before pd_teardown_conn's
   * deregistration may still be running on the owner worker, with no lock,
   * and record the request itself (the relay's completion and [DONE]
   * records), so a record from here could be the request's second. A
   * shutdown kind is recorded by the event loop's teardown, as on the owner
   * path. Every end taken here is counted. */
  atomic_fetch_add(&global_stats.reap_fallback, 1);

  if (pfe->fd > 0 && t->text) {
    if (!t->body && sp_answer_started(pfe)) {
      /* An answer is in progress: a status line would land in its body. */
      log_warn("[REAPER] fd=%d: answer in progress, closed without the "
               "status line (no owner hand-off)", pfe->fd);
    } else if (pfe->ssl) {
      log_warn("[REAPER] fd=%d: TLS client ended without the response body "
               "(no owner hand-off)", pfe->fd);
    } else {
      char framed[512];
      size_t fl = sp_reap_body_frame(pfe, t, framed, sizeof(framed));

      /* A refusal goes out as its text, which names its stage and nothing
       * of the request: no field of it is read on this thread. */
      send(pfe->fd, fl ? framed : t->text, fl ? fl : t->len,
           MSG_DONTWAIT | MSG_NOSIGNAL);
    }
  }
  if (t->teardown) {
    pd_teardown_conn(pfe);
  } else if (pfe->fd > 0) {
    shutdown(pfe->fd, SHUT_RDWR);
  }
}

void
sp_reap_request(proxy_fd_ent_t *pfe, uint8_t kind)
{
  if (!pfe || kind == SP_REAP_NONE || kind >= SP_REAP_KINDS) {
    return;
  }
  pd_reap_respond(pfe, kind);
}

/* Owner-worker half of pd_reap_respond, reached through the resume ring
 * (pd_resume_parked). The text goes out through the bounded TLS-aware sender
 * on the thread that owns the socket, then the connection ends the way this
 * thread would have ended it: the single-owner teardown under PROXY_LOCK for
 * a request, a shutdown for a stream the event loop cleans up. The kind is
 * cleared first, so a second wake for the same fd finds nothing to do. */
/* A request ended while it waited in the capacity queue (the deadline, a
 * drain, or an eviction for a higher band): the response says how long it
 * waited and what the pool looks like, and the refusal is recorded on the
 * trail like every other decision of the gate. An eviction is answered
 * like any shed, 429 admission_shed with its body shape and the wait. The
 * response is framed with its length; `keep` says whether the connection
 * stays open for its next request (only an eviction answered by the
 * request's own worker keeps it, sp_fc_shed_answer_kept). It carries the
 * refusal mark (sockproxy_refusal_mark.h): stage "queue", and the request's
 * own ID. Owner worker only. Returns the length written into `out`, 0 to
 * use the plain text. */
static size_t
sp_reap_fc_format(proxy_fd_ent_t *pfe, uint8_t kind, int keep, char *out,
                  size_t cap)
{
  char svc_ident[64];
  char body[160];
  fc_state_t *fc = pfe->fc.fc;
  struct timespec ts;
  uint64_t now_ns, queued_ms = 0;
  uint32_t inflight = fc_inflight(fc), queued = fc_queued(fc);
  uint32_t limit = fc ? fc_svc_cap(fc) : 0;
  uint32_t retry_after = kind == SP_REAP_FC_DRAINED ? 5 : fc_retry_after_s(fc);
  int status = kind == SP_REAP_FC_DRAINED ? 503
             : (kind == SP_REAP_FC_SHED || kind == SP_REAP_FC_TTL) ? 429 : 504;
  const char *code = kind == SP_REAP_FC_DRAINED ? "admission_drained"
                   : kind == SP_REAP_FC_SHED ? "admission_shed"
                   : kind == SP_REAP_FC_TTL ? "admission_ttl_expired"
                   : "admission_queue_timeout";
  const char *reason = fc && fc->cfg.llmd_headers ? sp_llmd_reason_of(code) : NULL;
  char reason_hdr[64] = "";
  const char *status_line = status == 503 ? "503 Service Unavailable"
                          : status == 429 ? "429 Too Many Requests"
                          : "504 Gateway Timeout";
  char band_hdrs[128] = "";
  char mark[SP_REFUSAL_MARK_MAX + 1];
  int blen, n;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  if (pfe->fc.q_enqueue_ns > 0 && now_ns > pfe->fc.q_enqueue_ns) {
    queued_ms = (now_ns - pfe->fc.q_enqueue_ns) / 1000000ULL;
  }
  if (pfe->adm_class_set)
    snprintf(band_hdrs, sizeof(band_hdrs),
             "X-Loxilb-Admission-Class: %s\r\n"
             "X-Loxilb-Admission-Band-Wait-Ms: %u\r\n",
             sp_class_name(pfe->adm_class), fc_band_wait_ms(fc, pfe->fc.band));
  if (reason)
    snprintf(reason_hdr, sizeof(reason_hdr), SP_LLMD_REASON_HDR ": %s\r\n", reason);
  (void)sp_refusal_mark_h1(mark, sizeof(mark), SP_REFUSAL_STAGE_QUEUE,
                           SP_REFUSAL_LIVE_RID(pfe));   /* always fits `mark` */
  if (status == 429)
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"retry_after\":%u,\"jitter_hint_ms\":250,"
                    "\"queued_ms\":%llu}\r\n",
                    code, retry_after, (unsigned long long)queued_ms);
  else
    blen = snprintf(body, sizeof(body),
                    "{\"error\":\"%s\",\"queued_ms\":%llu,\"retry_after\":%u}\r\n",
                    code, (unsigned long long)queued_ms, retry_after);
  if (blen < 0 || blen >= (int)sizeof(body))
    n = 0;
  else
    n = snprintf(out, cap,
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
                 status_line, blen, retry_after, inflight, queued, limit,
                 band_hdrs, reason_hdr, mark, keep ? "keep-alive" : "close", body);
  proxy_pfe_svc_ident(pfe, svc_ident, sizeof(svc_ident));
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
  log_info("[AIGateway] fd=%d ended while queued: status=%d code=%s "
           "queued_ms=%llu inflight=%u queued=%u tenant=%s model=%s%s",
           pfe->fd, status, code, (unsigned long long)queued_ms, inflight,
           queued, pfe->tenant_id, proxy_effective_model(pfe),
           keep ? " (connection kept)" : "");
  return (n > 0 && n < (int)cap) ? (size_t)n : 0;
}

/* The records of a reaper answer that is a whole response, as for every
 * answer the gateway writes itself (sockproxy_http.c, "responses the gateway
 * writes itself"). A request still queued or parked never reached a backend:
 * its ending is a capacity refusal. A P/D request that timed out on its legs
 * was dispatched: its ending is a completion with the status written, unless
 * a response had already begun (the guards make that a no-op, and the answer
 * begun is recorded below). The SSE events are body bytes inside a response in
 * progress, not a response; their connection is shut, not freed here, and its
 * teardown writes what it owes. */
static int
sp_reap_end(uint8_t kind)
{
  switch (kind) {
  case SP_REAP_PD_STREAM_TIMEOUT:
    return SP_END_STREAM_TIMEOUT;
  case SP_REAP_PD_IDLE_TIMEOUT:
    return SP_END_IDLE_TIMEOUT;
  default:      /* the sweep's clean end; the rest end no answer in progress */
    return SP_END_NONE;
  }
}

static void
sp_reap_record(proxy_fd_ent_t *pfe, uint8_t kind)
{
  switch (kind) {
  case SP_REAP_FC_QUEUE_TIMEOUT:      /* deny record: sp_reap_fc_format */
    proxy_note_local_refusal(pfe, 504);
    break;
  case SP_REAP_FC_DRAINED:            /* deny record: sp_reap_fc_format */
    proxy_note_local_refusal(pfe, 503);
    break;
  case SP_REAP_FC_SHED:               /* deny record: sp_reap_fc_format */
  case SP_REAP_FC_TTL:
    proxy_note_local_refusal(pfe, 429);
    break;
  case SP_REAP_PD_PARK_TIMEOUT:
    proxy_note_local_refusal(pfe, 504);
    proxy_record_local_deny(pfe, AI_GW_STAGE_CAPACITY, 504,
                            "pd_admission_park_timeout");
    break;
  case SP_REAP_PD_PREFILL_TIMEOUT:
  case SP_REAP_PD_DECODE_TIMEOUT:
  case SP_REAP_PD_IDLE_TIMEOUT:
    proxy_record_local_completion(pfe, 504);
    break;
  case SP_REAP_PD_STREAM_TIMEOUT:
    proxy_record_local_completion(pfe, 502);
    break;
  default:
    break;
  }
  /* A teardown kind frees the client inline (pd_teardown_conn), so the record
   * a teardown owes is never written there. An answer the client was already
   * receiving is recorded here, once, with the status the client received:
   * completed after the sweep's terminator, aborted by the gateway after a
   * stream-silence or idle cut. Anything recorded above owes nothing more. */
  if (sp_reap_texts[kind].teardown) {
    proxy_record_reaped_answer(pfe, sp_reap_end(kind));
  }
}

/* An evicted request answered by its own worker (pd_resume_parked) on a
 * connection that may carry its next request: the 429 admission_shed goes
 * out with Connection: keep-alive, as the queue-full 429 does. A 429 is a
 * retry signal; closing on it would make every shed client reconnect while
 * the gateway is shedding. Returns 0 when the whole answer went out and the
 * connection is kept. Otherwise the client was answered with a close (or
 * the write was cut short) and the connection is ended here, as
 * sp_reap_finish ends it. */
int
sp_fc_shed_answer_kept(proxy_fd_ent_t *pfe)
{
  const sp_reap_text_t *t = &sp_reap_texts[SP_REAP_FC_SHED];
  char framed[1024];
  size_t len = sp_reap_fc_format(pfe, SP_REAP_FC_SHED, 1, framed, sizeof(framed));

  /* Both answers below are the 429; the deny record is the formatter's. */
  proxy_note_local_refusal(pfe, 429);
  if (len > 0 && proxy_send_local_response(pfe, framed, len) == 0)
    return 0;
  if (len == 0) {
    if (proxy_send_local_response_and_shutdown(pfe, t->text, t->len) != 0)
      log_error("[AIGateway] fd=%d failed to send complete bounded shed "
                "answer", pfe->fd);
  } else {
    log_error("[AIGateway] fd=%d failed to send complete bounded shed "
              "answer", pfe->fd);
    shutdown(pfe->fd, SHUT_RDWR);
  }
  pfe->pd_phase = PD_PHASE_ERROR;
  PROXY_LOCK();
  pd_teardown_conn(pfe);
  PROXY_UNLOCK();
  return -1;
}

void
sp_reap_finish(proxy_fd_ent_t *pfe)
{
  uint8_t kind = pfe->reap_resp;
  const sp_reap_text_t *t;
  char framed[1024];
  const char *buf;
  size_t len;

  pfe->reap_resp = SP_REAP_NONE;
  if (kind == SP_REAP_NONE || kind >= SP_REAP_KINDS) {
    return;
  }
  t = &sp_reap_texts[kind];
  buf = t->text;
  len = t->len;
  if (kind == SP_REAP_FC_QUEUE_TIMEOUT || kind == SP_REAP_FC_DRAINED ||
      kind == SP_REAP_FC_SHED || kind == SP_REAP_FC_TTL) {
    size_t fl = sp_reap_fc_format(pfe, kind, 0, framed, sizeof(framed));
    if (fl > 0) {
      buf = framed;
      len = fl;
    }
  }
  /* A refusal still going out as its plain text (a P/D park timeout, or a
   * queue ending whose formatted answer did not fit) names the request,
   * when the request has an ID of its own. */
  if (buf && buf == t->text) {
    size_t rl = sp_reap_refusal_wire(pfe, kind, framed, sizeof(framed));
    if (rl > 0) {
      buf = framed;
      len = rl;
    }
  }
  /* An event written into a response in progress is body bytes: on a chunked
   * answer the client decodes chunks, so the event goes out as the last chunk
   * followed by the terminator, or the client never sees an event at all. */
  if (buf) {
    size_t fl = sp_reap_body_frame(pfe, t, framed, sizeof(framed));
    if (fl > 0) {
      buf = framed;
      len = fl;
    }
  }
  if (pfe->fd > 0 && buf) {
    sp_reap_record(pfe, kind);
    if (!t->body && sp_answer_started(pfe)) {
      /* A whole response cannot follow the answer the client is reading:
       * end that answer instead (sockproxy_answer.h). */
      sp_end_started_answer(pfe, buf, len);
    } else if (proxy_send_local_response_and_shutdown(pfe, buf, len) != 0) {
      log_error("[REAPER] fd=%d failed to send complete bounded response "
                "(kind %u)", pfe->fd, kind);
    } else {
      log_debug("[REAPER] fd=%d: response kind %u (%zu bytes%s) written by "
                "the owner worker", pfe->fd, kind, len,
                buf == framed ? ", chunk-framed" : "");
    }
  }
  if (t->teardown) {
    PROXY_LOCK();
    pd_teardown_conn(pfe);
    PROXY_UNLOCK();
  }
}

/* prefill-timeout default with an env override (LLB_PD_PREFILL_TIMEOUT_SEC).
 * Unset/invalid => 30s (the production default, behaviour-identical). The override
 * exists so the prefill-timeout reaper — the path that drives pd_teardown_conn,
 * i.e. the conc=128 corruption fix — can be exercised DETERMINISTICALLY under load in
 * validation (e.g. =3 so saturated prefills time out and the reaper fires every tick),
 * instead of relying on prefill stochastically exceeding 30s. Cached (getenv once). */
/* LLB_SSE_STALL_ABORT_SEC: how long a streamed response's client may sit at
 * the relay cache's high-water mark before the gateway ends the stream
 * (sockproxy_abandon.h). 0 (the default) never aborts: the behaviour the
 * proxy always had. Bounded at a day; garbage keeps 0. Cached (getenv once). */
uint32_t
sp_sse_stall_abort_sec(void)
{
  static uint32_t cached = 0;      /* 0 = not yet resolved */
  static int resolved = 0;
  if (__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
    return cached;
  }
  uint32_t v = 0;
  const char *e = getenv("LLB_SSE_STALL_ABORT_SEC");
  if (e && *e) {
    char *end = NULL;
    long n = strtol(e, &end, 10);
    if (end && *end == '\0' && n > 0 && n <= 86400) {
      v = (uint32_t)n;
    } else {
      log_error("LLB_SSE_STALL_ABORT_SEC=%s is not in 1..86400, stalled-client abort stays off", e);
    }
  }
  cached = v;
  __atomic_store_n(&resolved, 1, __ATOMIC_RELEASE);
  if (v) {
    log_info("sockproxy: streams whose client stops reading for %u s are ended (LLB_SSE_STALL_ABORT_SEC)", v);
  }
  return cached;
}

static uint32_t
pd_prefill_timeout_default(void)
{
  static uint32_t cached = 0;  /* 0 = not yet resolved */
  uint32_t v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
  if (v != 0) {
    return v;
  }
  v = 30;
  const char *e = getenv("LLB_PD_PREFILL_TIMEOUT_SEC");
  if (e && *e) {
    long n = strtol(e, NULL, 10);
    if (n > 0 && n < 100000) {
      v = (uint32_t)n;
    }
  }
  __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
  return v;
}

// P2: Periodic draining check thread
void *
proxy_drain_checker_thread(void *arg)
{
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */
 
  while (1) {
    /* Tick at 1Hz.: timeoutMemberData is enforced inside
     * check_draining_endpoints' per-rule idle pass, and documented the deadline as
     * "rounded UP to whole seconds because this pass ticks once per second". The loop previously
     * slept 5s, so a sub-5s member stall (e.g. the gate's 3s slow backend with a 1500ms→2s deadline)
     * completed BEFORE the next pass and was never cut. All work here is wall-clock-threshold based
     * (drain timeout, SSE max-duration cap, PD prefill timeout, per-rule idle deadline — each an
     * `elapsed >= threshold` against time(NULL)), so a finer 1Hz cadence only makes those deadlines
     * fire more promptly; it never changes WHICH connections are eligible. This realises the
     * documented 1-second granularity the timeoutMemberData feature was specified against. */
    /* Fast tick for deferred teardowns (see DEFERRED_CLOSE_MS). It costs one
     * atomic read while nothing is deferred; only then does it take PROXY_LOCK
     * and walk connections. Everything below keeps its once-a-second cadence. */
    usleep(DEFERRED_CLOSE_TICK_MS * 1000);
    if (proxy_defer_close_pending() > 0) {
      PROXY_LOCK();
      finish_deferred_closes(proxy_mono_ms());
      PROXY_UNLOCK();
    }
    if (proxy_connect_pending_legs() > 0) {
      PROXY_LOCK();
      reap_pending_connects(proxy_mono_ms());
      PROXY_UNLOCK();
    }
    {
      static uint64_t last_drain_ms;
      uint64_t now_ms = proxy_mono_ms();
      if (now_ms - last_drain_ms < 1000) {
        continue;
      }
      last_drain_ms = now_ms;
    }
    /* Half-close holds: expiry on the idle bound, an operator's release, and
     * the oldest-hold gauge. An atomic read while nothing is held. */
    if (sp_hold_sweep_due()) {
      PROXY_LOCK();
      sp_hold_sweep();
      PROXY_UNLOCK();
    }
    /* Client connections whose backend leg was made under a backend TLS
     * policy that has since been replaced. An atomic read while none was. */
    if (proxy_betls_drain_due()) {
      PROXY_LOCK();
      proxy_betls_drain_sweep();
      PROXY_UNLOCK();
    }
    check_draining_endpoints();

    /* : bounded-footprint soak observability. Every ~10s emit a
     * single line carrying the pfe-pool high-water gauges + the global admission
     * gauge/blocked counter so soak_footprint.sh can sample pfe_pool_live (and the
     * accept-gate activity) from `docker logs` alongside RSS. Observability-only:
     * a plain read of leaf-mutex statics + relaxed atomics — it changes NO relay /
     * accept behavior.
     *
     * (default-off): gated on the total-inflight bound being enabled
     * (LLB_PD_MAX_TOTAL_INFLIGHT > 0). With the knob unset the health thread takes
     * NO extra pfe_pool_lock and emits nothing ⇒ byte-identical to pre-. The
     * soak harness sets the bound to observe pfe_pool_live / accept-gate activity. */
    if (pd_max_total_inflight() != 0) {
      static unsigned int fp_tick;
      /* backstop for the accept valve: a listener paused at the bound is
       * re-armed here if no release has done it */
      pd_accept_valve_rearm();
      if ((++fp_tick % 10u) == 0u) {
        unsigned long live = 0, total = 0;
        pfe_pool_snapshot(&live, &total);
        log_info("[PD_FOOTPRINT] pfe_pool_live=%lu pfe_pool_total=%lu "
                 "admission_inflight=%lu admission_blocked=%lu",
                 live, total,
                 (unsigned long)atomic_load_explicit(
                     &global_stats.pd_admission_total_inflight, memory_order_relaxed),
                 (unsigned long)atomic_load_explicit(
                     &global_stats.pd_admission_total_blocked, memory_order_relaxed));
      }
    }
  }

  return NULL;
}


// P2: Helper function - Count active connections to specific endpoint
uint32_t
count_active_connections_to_endpoint(proxy_map_ent_t *ent, int ep_index)
{
  proxy_fd_ent_t *fd_ent;
  uint32_t count = 0;
  
  if (!ent) return 0;
  
  fd_ent = ent->val.fdlist;
  while (fd_ent) {
    // Check if this connection is to the specified endpoint
    // Only count established remote connections (rfd[*] > 0)
    if (fd_ent->ep_num == ep_index && fd_ent->n_rfd > 0) {
      for (int i = 0; i < fd_ent->n_rfd; i++) {
        if (fd_ent->rfd[i] > 0) {
          count++;
          break; // Count this fd_ent only once
        }
      }
    }
    fd_ent = fd_ent->next;
  }
  
  return count;
}

// P2: Helper function - Force-close all connections to specified endpoint
//
// I5 fix (2026-06-24): this used to tear down each leg via
// notify_delete_ent(..., evict=0), which invokes cbs.pdestroy -> proxy_pdestroy()
// -> PROXY_LOCK(). But BOTH callers already hold PROXY_LOCK:
// check_draining_endpoints (the TIMED drain-timeout path) and proxy_update_ep_health
// (the DRAIN_POLICY_IMMEDIATE path). proxy_struct->lock is a non-recursive
// pthread_rwlock_t, so the re-acquire self-deadlocks; and pdestroy(client) + the
// trailing proxy_release_fd_ctx(client,1) double-release the client (N+1). This is
// the EXACT wedge class Phase-90 fixed for the P/D reaper (see notify.c:417-431,
// which names this very path) — force_close was simply never converted. Latent only
// because the KV campaigns never administratively drain endpoints mid-run.
//
// Fix: tear down via pd_teardown_conn (the Phase-90 single-owner primitive) — it
// deregisters each fd WITHOUT pdestroy (no PROXY_LOCK re-entry) and owns the free
// exactly once, so it is safe under PROXY_LOCK. pd_teardown_conn frees the matched
// pfe AND its cross-referenced peer legs and unlinks them from ent->val.fdlist, so
// the cursor must NOT be advanced across a freed node — re-scan from the live head
// after each teardown. SSE-suppressed connections are skipped without triggering a
// restart, so the loop terminates (each restart removes >=1 matchable connection).
// Note: a backend pfe can carry ep_num==ep_index (sockproxy_http.c:5065, h2:2898),
// so a matched fd_ent may be either a client or a backend; pd_teardown_conn tears
// down the whole connection pair from either entry point and the head re-scan then
// skips the freed partner.
void
force_close_endpoint_connections(proxy_map_ent_t *ent, int ep_index)
{
  proxy_fd_ent_t *fd_ent;
  uint32_t closed_count = 0, handed_count = 0;

  if (!ent) return;

restart:
  for (fd_ent = ent->val.fdlist; fd_ent != NULL; fd_ent = fd_ent->next) {
    // Check if this connection is to the specified endpoint
    if (fd_ent->ep_num != ep_index) {
      continue;
    }

    /* C-2: SSE eviction suppression — do not force-close an active SSE stream
     * when the backend endpoint is being drained.  The max-duration enforcer
     * in check_draining_endpoints handles stream lifetime limits. */
    if (fd_ent->sse_active == 1 && fd_ent->stream_end_ts == 0) {
      log_info("[SSE_EVICT_SUPPRESS] fd=%d: active SSE stream, deferring force-close",
               fd_ent->fd);
      continue;
    }

    /* An HTTP/2 client's ep_num is only where its latest stream went: the
     * endpoint going away ends the client's legs to it, matched below, and
     * the client goes on over its other legs. */
    if (fd_ent->h2_session) {
      continue;
    }

    /* Single-owner teardown (no pdestroy, no PROXY_LOCK re-entry). Frees fd_ent
     * and its peer legs and unlinks them from fdlist, so re-scan from the head.
     * When fd_ent was not freed (an HTTP/2 entry handed to its worker, or an
     * entry a worker already claimed) it is still linked and would match
     * again: the scan goes on past it instead, its neighbours kept by the
     * unlinks under this lock. */
    if (!pd_teardown_conn(fd_ent)) {
      handed_count++;
      continue;
    }
    closed_count++;
    goto restart;
  }

  if (closed_count > 0 || handed_count > 0) {
    log_info("[DRAIN] ep[%d]: force-closed %u connection(s), %u handed to their worker",
             ep_index, closed_count, handed_count);
  }
}

// P2: Proactive session cleanup - Remove all conversation mappings for inactive endpoint
// This prevents memory waste and re-learning overhead when endpoints go down
//
// Scoped to ONE pool: conv_map is shared by every pool on the VIP and an
// endpoint index is only meaningful inside its own pool's eps[]. Matching on
// the index alone evicted every other pool's conversations that happened to
// sit at the same index - different, still-healthy endpoints.
uint32_t
cleanup_endpoint_sessions(proxy_map_ent_t *ent, int ep_index,
                          const proxy_epval_t *epv)
{
  conversation_mapping_t *mapping, *tmp;
  uint64_t pool_tag;
  uint32_t removed = 0;
  
  if (!ent || ep_index < 0) {
    return 0;
  }

  pool_tag = conv_pool_tag_of_key(epv ? epv->ephash_key : NULL);
  if (pool_tag == CONV_POOL_TAG_UNKNOWN) {
    return 0;
  }
  
  pthread_rwlock_wrlock(&ent->val.conv_lock);
  
  HASH_ITER(hh, ent->val.conv_map, mapping, tmp) {
    if (mapping->ep_idx == ep_index &&
        conv_pool_tag_matches(mapping->pool_tag, pool_tag)) {
      HASH_DEL(ent->val.conv_map, mapping);
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[CONV_EP_DOWN] Removed stale session mapping '%s' → ep[%d] (proactive cleanup)",
                mapping->conv_id, ep_index);
#endif
      free(mapping);
      removed++;
    }
  }
  
  pthread_rwlock_unlock(&ent->val.conv_lock);
  
  if (removed > 0) {
    log_info("[CONV_EP_DOWN] Proactively removed %u stale session mappings for endpoint[%d]",
             removed, ep_index);
  }
  
  return removed;
}

/* DEFERRED_CLOSE_MS (defined at the top) — how long a teardown deferred by proxy_sock_read_err waits
 * before this thread finishes it.
 *
 * What it has to outlast is short. A BACKEND whose response direction is
 * accelerated is waiting only for the kernel to deliver bytes it already took for
 * redirect, which its workqueue does in microseconds. A CLIENT that half-closed
 * mid-request is normally closed well before this by the backend finishing; for
 * it this is the backstop against a backend that never answers.
 *
 * It was one second, riding the once-a-second drain pass. That was measurably too
 * long: every accelerated connection outlived its close by 1-2 s, which showed up
 * as sockhash residue a later check could see and would cost fds and pfe shells
 * under connection churn. The deferral now has its own fast tick. */

/* Finishes the teardowns proxy_sock_read_err deferred. Called with PROXY_LOCK
 * held.
 *
 * Closing is all it does: shutdown() on both legs, exactly as the admin teardown
 * and the stream-timeout reaper do, so the owning worker sees POLLHUP and runs
 * the ordinary destroy. The fds were disarmed when the close was deferred, but
 * poll() reports POLLHUP regardless of the event mask, so they still come back.
 * fdlist carries clients as well as backends, so both kinds of deferral are
 * reached by the same walk.
 */
static void
finish_deferred_closes(uint64_t now_ms)
{
  proxy_map_ent_t *node;
  proxy_fd_ent_t *pfe;

  for (node = proxy_struct->head; node; node = node->next) {
    for (pfe = node->val.fdlist; pfe; pfe = pfe->next) {
      if (pfe->defer_close_ms == 0 ||
          now_ms - pfe->defer_close_ms < DEFERRED_CLOSE_MS) {
        continue;
      }
      log_debug("[DEFERRED_CLOSE] fd=%d (odir=%d, half_closed=%u): finishing the "
                "teardown deferred %llu ms ago",
                pfe->fd, pfe->odir, pfe->client_half_closed,
                (unsigned long long)(now_ms - pfe->defer_close_ms));
      proxy_defer_close_clear(pfe);
      proxy_h2_client_end_mark(pfe, SP_H2_END_DEFERRED, 0, NULL);
      if (pfe->fd > 0) {
        shutdown(pfe->fd, SHUT_RDWR);
      }
      /* One load of the leg pointer: a worker's proxy_release_rfd_ctx clears
       * client->rfd_ent[] holding no lock this pass shares (see the note at
       * the QoS pass below), so re-reading it between the test and the use
       * dereferences NULL. */
      proxy_fd_ent_t *leg0 = __atomic_load_n(&pfe->rfd_ent[0], __ATOMIC_ACQUIRE);
      if (pfe->n_rfd > 0 && leg0 && leg0->fd > 0) {
        shutdown(leg0->fd, SHUT_RDWR);
      }
    }
  }
}

/* Backstop for a backend connect the kernel deadline did not end. The
 * deadline is checked only when the SYN retransmit timer fires, and a kernel
 * that does not apply TCP_USER_TIMEOUT to the handshake would let the SYN
 * retry for minutes with the client's request held. Shuts the leg down so
 * its owner worker sees POLLHUP and fails the request from
 * proxy_backend_connect_event; nothing is freed here. Called with
 * PROXY_LOCK held. */
#define PENDING_CONNECT_REAP_SLACK_MS 1500

static void
reap_pending_connects(uint64_t now_ms)
{
  proxy_map_ent_t *node;
  proxy_fd_ent_t *pfe;

  for (node = proxy_struct->head; node; node = node->next) {
    for (pfe = node->val.fdlist; pfe; pfe = pfe->next) {
      if (!pfe->connect_pending || pfe->fd <= 0) {
        continue;
      }
      if (now_ms - pfe->connect_start_ms <
          (uint64_t)pfe->connect_deadline_ms + PENDING_CONNECT_REAP_SLACK_MS) {
        continue;
      }
      log_warn("[CONNECT] backend fd=%d: handshake still pending after %llu ms "
               "(deadline %u ms), cutting it",
               pfe->fd, (unsigned long long)(now_ms - pfe->connect_start_ms),
               pfe->connect_deadline_ms);
      shutdown(pfe->fd, SHUT_RDWR);
    }
  }
}

/* One waiter of a capacity queue: its connection is waiting for its turn,
 * not idle. Runs under the queue's lock (fc_queue_visit), so the anchor
 * writes are ordered before the pop that ends the wait and before every
 * write the connection's worker makes after its resume. The entry's
 * generation names the connection that parked: a shell that has moved on
 * since is left alone. */
static void
sp_fc_park_idle_visit(void *ctx, const fc_queue_ent_t *e)
{
  time_t now = *(const time_t *)ctx;
  uint64_t reg_gen = 0;
  proxy_fd_ent_t *pfe;

  pfe = (proxy_fd_ent_t *)notify_priv_of_fd(proxy_struct->ns, e->fd, &reg_gen);
  if (!pfe || reg_gen != e->gen ||
      atomic_load_explicit(&pfe->gen, memory_order_acquire) != e->gen) {
    return;
  }
  pfe->idle_since = now;
  if (pfe->last_activity > 0) {
    pfe->last_activity = now;
  }
}

/* The pools of every rule, for the deadline pass: one atomic read each
 * (fc_queue_next_deadline); a queue is entered only once its earliest
 * deadline has passed. PROXY_LOCK held by the caller. */
static void
sp_fc_deadline_pools(void *ctx, fc_pool_visit_fn visit, void *vctx)
{
  proxy_map_ent_t *node;
  proxy_epval_t *ep, *tmp;

  (void)ctx;
  for (node = proxy_struct->head; node; node = node->next) {
    HASH_ITER(hh, node->val.ephash, ep, tmp) {
      visit(vctx, &ep->fc);
    }
  }
}

/* A waiting request whose deadline has passed, by its queue entry. The
 * connection is found by its fd and must still be the one that parked (the
 * generation the entry carries), still waiting in this pool. Whichever of
 * the pop, the client's departure and this pass takes the entry out first
 * owns what happens to the connection: the take fails when its turn or its
 * cancellation came first, and then nothing is done. The 504 (429 when the
 * client's own TTL ended the wait on a rule that speaks llm-d) and the
 * teardown go through pd_reap_respond, written by the socket's owner
 * worker. PROXY_LOCK held by the caller. */
static void
sp_fc_deadline_expire(void *ctx, fc_state_t *fc, const fc_queue_ent_t *e,
                      uint64_t now_ns)
{
  proxy_fd_ent_t *pfe;
  uint64_t reg_gen = 0;
  int ttl_end;

  (void)ctx;
  if (!proxy_struct || !proxy_struct->ns || e->fd <= 0)
    return;
  pfe = (proxy_fd_ent_t *)notify_priv_of_fd(proxy_struct->ns, e->fd, &reg_gen);
  if (!pfe || pfe->fd != e->fd ||
      atomic_load_explicit(&pfe->gen, memory_order_acquire) != e->gen)
    return;                      /* the connection that parked is gone */
  if (pfe->odir != 0 || pfe->fc.state != FC_P_QUEUED || pfe->fc.fc != fc ||
      pfe->fc.q_deadline_ns == 0 || now_ns < pfe->fc.q_deadline_ns)
    return;
  if (!fc_queue_take(fc, &pfe->fc))
    return;                      /* its turn or its cancellation came first */
  ttl_end = pfe->fc.q_ttl_cut && fc->cfg.llmd_headers;
  fc_count_band(fc, FC_R_QUEUE_TIMEOUT, pfe->fc.band);
  fc_queue_wait_end(fc, &pfe->fc, now_ns);
  log_info("[AIGateway] fd=%d queue deadline: waited %llu ms >= %u ms "
           "with the pool still full (inflight=%u queued=%u) — %s",
           pfe->fd,
           (unsigned long long)((now_ns - pfe->fc.q_enqueue_ns) / 1000000ULL),
           fc_band_wait_ms(fc, pfe->fc.band), fc_inflight(fc), fc_queued(fc),
           ttl_end ? "429 (the client's x-llm-d-inference-ttl)" : "504");
  /* fc_queue_take moved the permit out of QUEUED (FC_P_ENDED) before it
   * took the entry: a late resume of the owner does nothing. */
  pfe->pd_phase = PD_PHASE_ERROR;
  pd_reap_respond(pfe, ttl_end ? SP_REAP_FC_TTL : SP_REAP_FC_QUEUE_TIMEOUT);
}

/* The deadline thread: asleep on the timer until the earliest pending
 * queue deadline (FC_DEADLINE_GRAIN_NS granularity), then one pass over the
 * pools; never woken while nobody waits. The pass re-arms the timer. A
 * timer that could not be opened leaves the deadlines to the 1 Hz pass
 * (check_draining_endpoints). */
void *
proxy_fc_deadline_thread(void *arg)
{
  fc_deadline_t *d = fc_deadline_global();

  (void)arg;
  g_llb_proxy_worker = 1;
  /* The timer was opened by proxy_main before this thread was created (the
   * open and the drain checker's read of tfd must not race); no timer, no
   * thread: the 1 Hz pass owes the deadlines then. */
  if (d->tfd <= 0)
    return NULL;
  log_info("[AIGateway] queue deadline timer on: windows are enforced at %llu ms "
           "granularity", (unsigned long long)(FC_DEADLINE_GRAIN_NS / 1000000ULL));
  for (;;) {
    if (fc_deadline_wait(d, -1) <= 0)
      continue;
    PROXY_LOCK();
    (void)fc_deadline_pass(d, fc_now_ns(), sp_fc_deadline_pools,
                           sp_fc_deadline_expire, NULL);
    PROXY_UNLOCK();
  }
  return NULL;
}

/* Non-P/D prefix routing counters, names and counts only, at most every
 * RADIX_STATS_PERIOD_MS per pool and only when they changed, at debug level
 * (the metrics exporter carries the decisions and learn outcomes). */
#define RADIX_STATS_PERIOD_MS 5000

static void
radix_stats_log(const proxy_map_ent_t *node, proxy_epval_t *tepval, uint64_t now_ms)
{
  char line[1024];
  char ip[INET_ADDRSTRLEN];
  radix_pool_t *r = sp_radix_active(tepval);

  if (!r || !radix_pool_stats_take(r, now_ms, RADIX_STATS_PERIOD_MS, line, sizeof(line)))
    return;
  if (!inet_ntop(AF_INET, &node->key.xip, ip, sizeof(ip)))
    snprintf(ip, sizeof(ip), "?");
  log_debug("[RADIX_STATS] pool=%s:%u/%s %s", ip, (unsigned)ntohs(node->key.xport),
            tepval->ephash_key, line);
}

static void
check_draining_endpoints(void)
{
  proxy_map_ent_t *node;
  proxy_epval_t *tepval, *tmp_epval;
  time_t now = time(NULL);
  struct timespec rts;
  uint64_t radix_now_ms;

  clock_gettime(CLOCK_MONOTONIC, &rts);
  radix_now_ms = (uint64_t)rts.tv_sec * 1000u + (uint64_t)rts.tv_nsec / 1000000u;
  
  PROXY_LOCK();
  
  node = proxy_struct->head;
  while (node) {
    HASH_ITER(hh, node->val.ephash, tepval, tmp_epval) {
      radix_stats_log(node, tepval, radix_now_ms);
      // Check each endpoint for draining state
      for (int ep_idx = 0; ep_idx < tepval->n_eps; ep_idx++) {
        if (tepval->drain_state[ep_idx].is_draining) {
          time_t elapsed = now - tepval->drain_state[ep_idx].drain_start_ts;
          
          if (elapsed >= tepval->drain_timeout_sec) {
            // Timeout exceeded - force-close connections
            uint32_t active_conns = count_active_connections_to_endpoint(node, ep_idx);
            
            if (active_conns > 0) {
              force_close_endpoint_connections(node, ep_idx);
            }
            
            // Mark draining complete
            tepval->drain_state[ep_idx].is_draining = 0;

          }
        }

        /* (D1): proactive circuit-breaker recovery in the 1 Hz health pass.
         *
         * The P/D selection path reads circuit_breakers[].state RAW (== CB_STATE_OPEN
         * -> skip) at every tier (sockproxy_pd.c:934/978/1010/1029/1055/1106/1121/1239,
         * sockproxy_ep.c:647) and NEVER calls circuit_breaker_should_skip() — the only
         * site that performs the OPEN->HALF_OPEN timeout transition (this file, :794-802).
         * So a prefill EP whose breaker latched OPEN during its restart is skipped by the
         * P/D path PERMANENTLY, regardless of open_timeout_sec or traffic; recovery
         * (circuit_breaker_record_success) needs a successful relay that can never happen
         * because the EP is never selected. RR self-heals (it routes via
         * is_endpoint_healthy->should_skip); KV/PD does not. See 93-CONTEXT.md T1 map.
         *
         * Fix: drive OPEN->HALF_OPEN here, off the relay/teardown path, after the same
         * open_timeout_sec the should_skip path uses. This makes state != CB_STATE_OPEN,
         * so the tiers stop skipping the EP — it (inv=0, 0 conns => least-loaded) is picked
         * again and the next GENUINE relay success closes the breaker. Safety: a still-down
         * EP keeps inv=1 (Go control-plane health) and is skipped by the tiers regardless
         * of CB state (sockproxy_pd.c:1118); an up-but-failing EP fails the half-open
         * request -> record_failure -> clean re-OPEN (no oscillation, no synthetic probe
         * under PROXY_LOCK). Mirrors the transition at :797-799 exactly. */
        if (tepval->cb_enabled) {
          circuit_breaker_t *cb = &tepval->circuit_breakers[ep_idx];
          circuit_breaker_lock();
          time_t open_for = now - cb->open_ts;  /* captured before the transition for the log */
          uint32_t open_timeout = cb->open_timeout_sec;
          circuit_breaker_unlock();
          if (circuit_breaker_heal_guarded(cb, now)) {
            atomic_fetch_add(&global_stats.pd_cb_flips, 1);          /* OBS-03: OPEN->HALF_OPEN */
            atomic_fetch_add(&global_stats.pd_cb_proactive_heal, 1); /* : health-pass heal */
            log_info("[CB heal] ep[%d] OPEN->HALF_OPEN driven by 1Hz health pass "
                     "(open %lds >= %us) — EP re-enters rotation, next relay success closes it",
                     ep_idx, (long)open_for, open_timeout);
          }
        }
      }
    }
    node = node->next;
  }

  /* Tier-1 shaper idle-accounting guard — must run BEFORE every reaper
   * below. A QoS-parked connection is throttled, not idle: the shaper is
   * deliberately holding its reads, so the activity anchors the reapers
   * key on (last_activity, pd_last_decode_ts) freeze while the
   * start-anchored wall-clock caps (stream_start_ts, pd_phase_start_ts)
   * keep counting — left alone, the idle/session reapers and the SSE /
   * P-D duration caps would manufacture disconnects against healthy
   * shaped streams. A park on EITHER side starves the whole connection
   * (a parked reader also stops the relay writes that advance its peer's
   * anchors), so the group is examined: this pfe or any rfd peer parked.
   * While parked: refresh the activity anchors (only when armed — the
   * ==0 disarmed semantics of last_activity/pd_last_decode_ts are
   * preserved) and slide the start anchors forward by the pause span
   * observed between passes, excluding paused time from the caps. The
   * span between park and the first pass that sees it (<1s) still
   * counts — conservative by design. An un-parked idle connection is
   * untouched, so the reapers stay fully armed for genuine idlers.
   * Runs under the PROXY_LOCK already held by this pass. */
  {
    proxy_map_ent_t *qp_node = proxy_struct->head;
    while (qp_node) {
      proxy_fd_ent_t *pfe = qp_node->val.fdlist;
      while (pfe) {
        int qp_parked = pfe->qos_parked;
        int qj;
        if (!qp_parked) {
          /* A worker's proxy_release_rfd_ctx (the keep-alive boundary arm in
           * sockproxy_http.c) clears client->rfd_ent[qj] holding no lock this
           * pass shares, so a pointer loaded once for the NULL test and again
           * for the dereference faulted in between. Load it exactly once; the
           * pfe pool keeps a recycled shell mapped, so a stale peer read is a
           * wrong QoS hint for one tick, never a fault. */
          for (qj = 0; qj < pfe->n_rfd && qj < MAX_PROXY_EP; qj++) {
            proxy_fd_ent_t *peer = __atomic_load_n(&pfe->rfd_ent[qj], __ATOMIC_ACQUIRE);
            if (peer && peer->qos_parked) {
              qp_parked = 1;
              break;
            }
          }
        }
        if (qp_parked) {
          time_t qp_span = 0;
          if (pfe->qos_park_seen_ts > 0 && now > pfe->qos_park_seen_ts) {
            qp_span = now - pfe->qos_park_seen_ts;
          }
          pfe->qos_park_seen_ts = now;
          if (pfe->last_activity > 0) {
            pfe->last_activity = now;
          }
          if (pfe->pd_last_decode_ts > 0) {
            pfe->pd_last_decode_ts = now;
          }
          pfe->stream_start_ts =
              qos_slide_anchor(pfe->stream_start_ts, qp_span, now);
          pfe->pd_phase_start_ts =
              qos_slide_anchor(pfe->pd_phase_start_ts, qp_span, now);
        } else {
          pfe->qos_park_seen_ts = 0;
        }
        pfe = pfe->next;
      }
      qp_node = qp_node->next;
    }
  }

  /* Capacity-queue idle guard — also BEFORE the idle reapers. A request
   * parked in a pool's capacity queue has sent its request and waits for a
   * unit: its reads are paused and its client sends nothing more, so its
   * idle anchors stand still from its last byte. Left alone, the per-rule
   * inactiveTimeout (and the L7 member-data deadline) shut it with no
   * answer whenever the queue's wait window is longer than they are; the
   * wait is bounded by the queue's own deadline, which answers 504. So each
   * pass refreshes the anchors of every waiting request (the disarmed
   * last_activity == 0 is kept), and a resumed request's idle clock starts
   * at most one pass before its resume. The walk is over the queues, not
   * the connections: a pool with nobody waiting costs one atomic read. A
   * departed client is not kept: a parked connection keeps its hang-up
   * events armed, and its teardown takes its entry out of the queue. Runs
   * under the PROXY_LOCK already held by this pass. */
  {
    proxy_map_ent_t *fp_node;
    proxy_epval_t *fp_ep, *fp_tmp;

    for (fp_node = proxy_struct->head; fp_node; fp_node = fp_node->next) {
      HASH_ITER(hh, fp_node->val.ephash, fp_ep, fp_tmp) {
        if (fc_queued(&fp_ep->fc) > 0)
          fc_queue_visit(&fp_ep->fc, sp_fc_park_idle_visit, &now);
      }
    }
  }

  /* C-3: SSE max-duration enforcement — walk all live client connections and
   * force-terminate SSE streams that have exceeded their configured cap.
   *
   * effective_cap = min(max_stream_duration_sec, PROXY_SSE_HARD_CAP_SEC) when
   * max_stream_duration_sec > 0, else PROXY_SSE_HARD_CAP_SEC (24 h hard cap). */
  {
    proxy_map_ent_t *sse_node = proxy_struct->head;
    while (sse_node) {
      proxy_fd_ent_t *pfe = sse_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        /* Stalled client: the relay cache for this stream has sat at the
         * high-water mark since bp_since (backpressure paused the backend
         * reads; the engine keeps generating into its own buffer). With the
         * knob set, end the stream once the stall has lasted that long —
         * the same shape as the duration cap below. The decision itself is
         * the pure function in sockproxy_abandon.h. */
        if (pfe->sse_active == 1 && pfe->stream_end_ts == 0) {
          int stall_abort = 0;
          pfe->bp_since = (time_t)abandon_stall_tick(pfe->cache_backpressure,
                                                     (long)pfe->bp_since, (long)now,
                                                     (long)sp_sse_stall_abort_sec(),
                                                     &stall_abort);
          if (stall_abort) {
            log_warn("[SSE_STALL] fd=%d: client has not drained its stream for %lds "
                     "(cache %zu bytes), ending it", pfe->fd, (long)(now - pfe->bp_since),
                     pfe->cache_total_size);
            abandon_record(&global_stats.stream_abandon, ABANDON_STALL_ABORT,
                           pfe->stream_start_ts > 0 ? (long)(now - pfe->stream_start_ts) : 0);
            pfe->abandon_reason = ABANDON_STALL_ABORT + 1;
            pfe->end_cause = SP_END_CLIENT_STALL;
            llb_ai_stream_end("", (char *)proxy_effective_model(pfe));
            pfe->stream_end_ts = now;
            pfe->sse_active = 0;
            pfe->bp_since = 0;
            /* A P/D stream ended for its stalled client: the client's
             * abort, not the engine's: aborted (9), as for a client that
             * left. The request record (the event loop's teardown) names
             * client_stall. */
            pd_reap_lifecycle(pfe, 9 /*aborted*/);
            pd_reap_respond(pfe, SP_REAP_SSE_STALL);
            pfe = pfe_next;
            continue;
          }
        }

        if (pfe->sse_active == 1 && pfe->stream_end_ts == 0 &&
            pfe->stream_start_ts > 0) {
          time_t elapsed = now - pfe->stream_start_ts;
          time_t cap = (time_t)PROXY_SSE_HARD_CAP_SEC;
          uint32_t rule_cap = __atomic_load_n(&pfe->max_stream_duration_sec, __ATOMIC_RELAXED);
          if (rule_cap > 0 && (time_t)rule_cap < cap) {
            cap = (time_t)rule_cap;
          }

          if (elapsed >= cap) {
            log_debug("[SSE_CAP] fd=%d: elapsed=%lds >= cap=%lds, terminating stream",
                     pfe->fd, (long)elapsed, (long)cap);
            /* Decrement the active-streams gauge BEFORE clearing sse_active.
             * PROXY_LOCK() is held throughout check_draining_endpoints, so the
             * call is safe without copying the model field (idempotent CAS inside).
             * Model must resolve exactly as llb_ai_stream_start did — ending
             * with a bare x_model_header leaks the per-model gauge whenever
             * the model came from the request body or the reset-boundary
             * snapshot. */
            llb_ai_stream_end("", (char *)proxy_effective_model(pfe));
            pfe->stream_end_ts = now;
            pfe->sse_active = 0;  /* Reset so eviction suppression no longer blocks cleanup */
            /* The client did not get the whole answer: the event loop's
             * teardown records it aborted, by the gateway's cap. */
            pfe->end_cause = SP_END_DURATION_CAP;
            /* An error SSE event so the client can react, then both
             * directions shut; the event loop cleans up. Written by the
             * socket's owner worker (pd_reap_respond). A P/D answer the
             * duration cap ended: decode/truncated, the gateway's policy
             * ended it, not the engine. */
            pd_reap_lifecycle(pfe, 8 /*decode truncated*/);
            pd_reap_respond(pfe, SP_REAP_SSE_CAP);
          }
        }

        pfe = pfe_next;
      }
      sse_node = sse_node->next;
    }
  }

  /* Header-completion deadline for a client that stopped sending. The read
   * path evaluates the deadline only when a byte arrives, so a connection
   * that opened, sent part of its request headers and went silent would keep
   * its fd, epoll slot and buffers until the idle deadline, which only counts
   * from an armed last_activity. Same deadline, evaluated on the clock.
   * The clock is armed only while a header block is open, on HTTP/1.1 and
   * HTTP/2 alike, and it is published for this thread: it is all this pass
   * reads of the connection's protocol state. */
  {
    proxy_map_ent_t *hd_node = proxy_struct->head;
    while (hd_node) {
      uint32_t hd_ms = proxy_hdr_deadline_ms(hd_node);
      proxy_fd_ent_t *pfe = hd_ms ? hd_node->val.fdlist : NULL;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;
        int64_t hdr_age;
        if (pfe->odir == 0 && pfe->fd > 0 && pfe->fd != hd_node->val.main_fd &&
            atomic_load_explicit(&pfe->tls_hs, memory_order_acquire)) {
          /* A TLS handshake still in progress: the same deadline, counted
           * from the accept, and its own count and log. */
          proxy_tls_hs_deadline_pass(hd_node, pfe, now);
        } else if (pfe->odir == 0 && pfe->fd > 0 && pfe->fd != hd_node->val.main_fd &&
            proxy_hdr_deadline_expired(hd_node, pfe, now, &hdr_age)) {
          atomic_fetch_add(&global_stats.hdr_deadline_drops, 1);
          log_debug("[TCP_INSPECT] fd=%d: header-completion deadline %ums exceeded "
                   "with no further client bytes — dropping connection", pfe->fd, hd_ms);
          /* Recorded before the hangup the worker will see. */
          proxy_h2_client_end_mark_deadline(pfe, SP_HDR_CHECK_CLOCK, hdr_age, hd_ms);
          sp_hdr_disarm(&pfe->l7_hdr);   /* counted once; the close event tears it down */
          shutdown(pfe->fd, SHUT_RDWR);
        }
        pfe = pfe_next;
      }
      hd_node = hd_node->next;
    }
  }

  /* C-4: Per-rule idle timeout enforcement — terminate connections that have been
   * idle (no data received) for longer than the rule's inactiveTimeOut setting.
   * Suppressed when sse_active=1 so active SSE streams are not killed by idle
 * timeout (the whole point of sse_mode suppression in).
   * Only enforced when inactive_timeout_sec > 0; setting is sourced from the
   * dat->ito field of dp_proxy_tacts via llb_conv_nat2proxy. */
  {
    proxy_map_ent_t *ito_node = proxy_struct->head;
    while (ito_node) {
      /* (Open-Q1/): timeoutMemberData is enforced HERE, aliased onto the
       * existing per-rule idle deadline (this is THE single chosen member-side relay-idle site —
       * the run loop's one idle-disconnect pass, semantics match A5). When the listener has an
       * L7_POLICY attached (has_l7_policy==1) and a non-zero timeout_member_data_ms is configured,
       * the L7 listener's member-side idle deadline (milliseconds) governs and TIGHTENS/overrides
       * the seconds-granularity inactive_timeout_sec for its connections; the deadline is rounded
       * UP to whole seconds (this pass ticks once per second, so sub-second ms cannot be honoured
       * finer than 1s here — documented). For the AI peer / un-configured listeners (has_l7_policy
 * ==0 or timeout_member_data_ms==0) behaviour is byte-for-byte unchanged. */
      uint32_t l7_data_to_s = 0;
      if (l7_policy_on(ito_node) && ito_node->arg_ptr &&
          ito_node->arg_ptr->timeout_member_data_ms > 0) {
        /* ms → seconds, rounded up so a sub-second deadline still expires after one tick */
        l7_data_to_s = (ito_node->arg_ptr->timeout_member_data_ms + 999) / 1000;
      }
      proxy_fd_ent_t *pfe = ito_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        /* L7 member-data deadline overrides the per-rule idle deadline when configured. */
        uint32_t idle_to_s = (l7_data_to_s > 0) ? l7_data_to_s :
            __atomic_load_n(&pfe->inactive_timeout_sec, __ATOMIC_RELAXED);
        /* Two clocks: the L7 member-data deadline runs on last_activity (armed when a
         * request is fully received, cleared when the member answers); the per-rule
         * inactiveTimeout runs on idle_since (a client leg's last byte either way, armed
         * at accept). last_activity is otherwise the sticky-session clock, which a plain
         * connection never arms — keyed on it, the per-rule reap never ran for an
         * ordinary keep-alive connection. */
        time_t idle_anchor = (l7_data_to_s > 0) ? pfe->last_activity : pfe->idle_since;

        /* for the L7 timeoutMemberData deadline use >= so a deadline rounded UP to N whole
         * seconds fires AT the Nth 1Hz tick (e.g. 1500ms→2s fires at the 2s pass, landing inside the
         * gate's configured-ms window), rather than only after N+1 seconds. The legacy per-rule
         * inactive_timeout_sec path keeps its original strict > semantics (behaviour-preserving). */
        time_t idle_elapsed = now - idle_anchor;
        int idle_expired = (l7_data_to_s > 0)
                               ? (idle_elapsed >= (time_t)idle_to_s)
                               : (idle_elapsed > (time_t)idle_to_s);

        if (idle_to_s > 0 &&
            pfe->odir == 0 &&               /* a client's clocks; a leg has none */
            pfe->sse_active == 0 &&         /* do not kill active SSE streams */
            /* a TLS handshake in progress has its own deadline (above) */
            !atomic_load_explicit(&pfe->tls_hs, memory_order_acquire) &&
            idle_anchor > 0 &&
            idle_expired) {
          log_debug("[IDLE_TIMEOUT] fd=%d: idle=%lds >= timeout=%us%s, closing connection",
                   pfe->fd, (long)idle_elapsed, idle_to_s,
                   (l7_data_to_s > 0) ? " (L7 timeoutMemberData)" : "");
          proxy_h2_client_end_mark(pfe, SP_H2_END_IDLE, 0, NULL);
          if (pfe->fd > 0) {
            shutdown(pfe->fd, SHUT_RDWR);
          }
        }

        pfe = pfe_next;
      }
      ito_node = ito_node->next;
    }
  }

  /* Client connections whose pool is gone (sockproxy_held_conn.h). The read
   * path routes their next request afresh; this pass ends the ones that will
   * not send one, which otherwise keep the deleted pool and a backend
   * connection to its endpoint for as long as they stay open
   * (inactiveTimeOut 0: for ever). Only on a listener that has had no pool
   * for SP_HELD_EMPTY_MS: on one with a pool, or emptied for the moment
   * between the remove and the create of a replace, an idle connection
   * stays, and its next request goes to the pool there is. A connection
   * with a request open, an answer owed, a running stream, HTTP/2, P/D or a
   * protocol switch is never ended here, nor one the request framer does not
   * follow (no request framed to its end, or framing lost since: raw TCP). It also ends a connection marked
   * to end whose owed answer went out without a write to settle it. Like
   * the passes above, it only shuts the client's fd down under the lock; the
   * client's worker sees the hangup and tears the connection down, leg and
   * pool hold with it. */
  {
    proxy_map_ent_t *held_node = proxy_struct->head;
    while (held_node) {
      uint64_t empty_since = held_node->val.pools_empty_since_ms;
      proxy_fd_ent_t *pfe = held_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;
        proxy_epval_t *held = sp_pool_holder_peek(&pfe->epv);

        if (pfe->odir == 0 && pfe->fd > 0 && pfe->fd != held_node->val.main_fd) {
          uint32_t fwd = atomic_load_explicit(&pfe->cresp_forwarded, memory_order_relaxed);
          sp_held_conn_t hc = {
            .pool_unlinked = held && sp_pool_is_unlinked(held),
            .framed        = fwd > 0,
            .framing_lost  = atomic_load_explicit(&pfe->creq_framing_lost, memory_order_relaxed),
            .req_open      = __atomic_load_n(&pfe->creq_blk.open, __ATOMIC_RELAXED),
            .owed          = fwd != atomic_load_explicit(&pfe->cresp_completed, memory_order_relaxed),
            .stream        = pfe->sse_active != 0,
            .h2            = pfe->h2_session != NULL,
            .pd            = pfe->pd_phase != PD_PHASE_NONE,
            .upgrade       = atomic_load_explicit(&pfe->h1_upgrade_asked, memory_order_relaxed),
            .mcp           = atomic_load_explicit(&pfe->mcp_inflight, memory_order_relaxed),
          };
          int idle = sp_held_conn_idle(&hc);
          int end_due = sp_pool_held_end_due(pfe);

          if (end_due || sp_held_idle_close(empty_since, radix_now_ms, idle)) {
            log_debug("[HELD] fd=%d: %s, closing", pfe->fd,
                      end_due ? "marked to end and the owed answer is out"
                              : "idle on a listener with no rule");
            shutdown(pfe->fd, SHUT_RDWR);
          }
        }
        pfe = pfe_next;
      }
      /* The listening socket of an address without a rule goes the same way.
       * Its number is forgotten here, so the hangup takes down that one
       * entry and none of the address's clients; a rule that returns opens
       * another socket (proxy_takeover_prepare). */
      if (sp_held_listener_close(held_node->key.protocol, held_node->val.main_fd,
                                 empty_since, radix_now_ms)) {
        log_info("sockproxy : %s:%u has no rule, listener closed",
                 inet_ntoa(*(struct in_addr *)&held_node->key.xip),
                 ntohs(held_node->key.xport));
        shutdown(held_node->val.main_fd, SHUT_RDWR);
        held_node->val.main_fd = -1;
      }
      held_node = held_node->next;
    }
  }

  /* P/D prefill timeout enforcement — walk all client connections and
   * detect prefill phases that have exceeded their timeout.  Default is 30s
   * (typical prefill completes in 50-500ms). */
  {
    proxy_map_ent_t *pd_node = proxy_struct->head;
    while (pd_node) {
      proxy_fd_ent_t *pfe = pd_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        if (pfe->pd_phase >= PD_PHASE_PREFILL_SENDING &&
            pfe->pd_phase <= PD_PHASE_PREFILL_DONE &&
            pfe->pd_phase_start_ts > 0) {
          time_t elapsed = now - pfe->pd_phase_start_ts;
          uint32_t timeout = pd_prefill_timeout_default(); /* 30s, env-overridable */
          proxy_epval_t *epv = sp_pool_holder_peek(&pfe->epv);
          if (epv) {
            if (epv->pd_prefill_timeout_sec > 0) {
              timeout = epv->pd_prefill_timeout_sec;
            }
          }

          if (elapsed >= (time_t)timeout) {
            log_error("P/D prefill timeout — fd=%d elapsed=%lds >= timeout=%us",
                      pfe->fd, (long)elapsed, timeout);
            /* Record P/D timeout metrics before cleanup */
            {
              /* proxy_effective_model, not a hand-rolled fallback. It
               * resolves four sources in priority order and the first of them
               * -- the admission gate's effective_model -- is the AUTHORITATIVE
               * one: it is the model authorization was checked against.
               * Checking only x_model_header and prefix_key.model, as this
               * site used to, both skipped that authority and fell back to ""
               * where the resolver would have found resp_model. The result was
               * that a timed-out request was labelled with a different model
               * from every other lifecycle event for the SAME request, so a
               * per-model view of timeouts read zero while timeouts occurred. */
              const char *pd_tmo_model = proxy_effective_model(pfe);
              int64_t t_prefill_ms = 0;
              if (pfe->pd_prefill_start_ns > 0) {
                struct timespec _pdts;
                clock_gettime(CLOCK_MONOTONIC, &_pdts);
                uint64_t t_now = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                                 (uint64_t)_pdts.tv_nsec;
                t_prefill_ms = (int64_t)((t_now - pfe->pd_prefill_start_ns) /
                                          1000000ULL);
              }
              int t_kv = (pfe->pd_kv_params_len > 0) ? 1 : 0;
              log_info(" llb_ai_pd_record (prefill timeout): model=%s prefill=%lldms kv=%d",
                       pd_tmo_model, (long long)t_prefill_ms, t_kv);
              sp_pd_record(pfe, pd_tmo_model, t_prefill_ms, 0, t_kv, 1);
            }
            /* single-owner teardown (see pd_teardown_conn). Mark ERROR,
             * then deregister+close+free each backend leg and the client exactly
             * once. We hold PROXY_LOCK and pd_teardown_conn does NOT re-acquire it
             * (the Phase-87 pd_teardown_legs route did, via notify_del->pdestroy,
             * and double-freed the client per leg -> conc=128 corruption+wedge).
             * Iteration uses pfe_next and backends sit head-ward, so the frees are
             * pfe_next-safe. The 504 and the teardown go through
             * pd_reap_respond: written by the socket's owner worker. */
            pfe->pd_phase = PD_PHASE_ERROR;
            pd_reap_respond(pfe, SP_REAP_PD_PREFILL_TIMEOUT);
          }
        }

        /* Decode first-byte wedge — every P/D machine enters DECODE_SENDING
         * at decode dispatch, so the prefill-phase scan above can never see
         * it. A decode EP that accepts the connection but never answers (a
         * frozen container, a wedged engine) would otherwise park the client
         * until IT gives up: nothing else times this phase out once the
         * decode request bytes are written. For SGLang the same condition is
         * the dual-dispatch rendezvous wedge (prefill leg parked at the
         * engine's disaggregation timeout, decode in WaitingForInput) —
         * deliberately undercutting SGLANG_DISAGGREGATION_BOOTSTRAP_TIMEOUT
         * (300s). Fail fast either way: 504, record, tear down BOTH legs. */
        else if (pfe->pd_phase == PD_PHASE_DECODE_SENDING &&
                 pfe->pd_phase_start_ts > 0 &&
                 pfe->pd_last_decode_ts == 0 &&
                 pfe->pd_decode_bytes_received == 0 &&
                 pfe->pd_decode_content_length == 0) {
          time_t dec_elapsed = now - pfe->pd_phase_start_ts;
          uint32_t dec_timeout = pd_prefill_timeout_default();
          proxy_epval_t *dec_epv = sp_pool_holder_peek(&pfe->epv);
          if (dec_epv) {
            if (dec_epv->pd_prefill_timeout_sec > 0) {
              dec_timeout = dec_epv->pd_prefill_timeout_sec;
            }
          }
          if (dec_elapsed >= (time_t)dec_timeout) {
            if (pfe->pd_sg_active) {
              log_error("[PD_SG] rendezvous wedge — fd=%d room=%llu "
                        "elapsed=%lds >= timeout=%us, tearing down pair",
                        pfe->fd, (unsigned long long)pfe->pd_sg_room,
                        (long)dec_elapsed, dec_timeout);
              atomic_fetch_add(&global_stats.pd_sg_prefill_abort_decode, 1);
            } else {
              log_error("P/D decode first-byte timeout — fd=%d "
                        "elapsed=%lds >= timeout=%us, tearing down pair",
                        pfe->fd, (long)dec_elapsed, dec_timeout);
            }
            {
              /* Same resolver as the prefill-timeout site above, and for the
               * same reason: the reaper must label a request the way every
               * other site labels it, or the failure disappears from a
               * per-model view. */
              const char *dec_model = proxy_effective_model(pfe);
              if (pfe->pd_sg_active) {
                /* The SG rendezvous wedge is a PAIR failure, and the leg
                 * actually parked is the PREFILL one: it sits at the engine's
                 * disaggregation bootstrap timeout waiting for a decode worker
                 * that never arrived, while decode idles in WaitingForInput.
                 * Naming prefill here is the honest read of this branch, not
                 * an inherited default. SGLang never populates
                 * pd_kv_params_len (its KV handoff is engine-internal), so 0
                 * is the true kv answer here. */
                sp_pd_record(pfe, dec_model, 0, 0, 0,
                                 1 /*prefill timeout*/);
              } else {
                /* The sequential machines wedged on the DECODE leg: prefill
                 * completed (we are in DECODE_SENDING and its response was
                 * parsed), then the decode EP accepted and produced nothing.
                 * Record the leg that actually timed out -- mirroring what
                 * this block already does for the response body -- and read kv
                 * off the completed prefill as every other post-prefill site
                 * does. Hardcoding 0 would report a kv result the proxy
                 * already holds as "missing". */
                int dec_kv = (pfe->pd_kv_params_len > 0) ? 1 : 0;
                /* The prefill duration is KNOWN here and was being thrown
                 * away. On the sequential machines decode is dispatched only
                 * after prefill answered, so decode_start - prefill_start IS
                 * the prefill latency -- the same form the sibling decode-
                 * failure site uses (sockproxy_http.c, "decode error").
                 * Passing 0 meant loxilb_ai_pd_prefill_duration_seconds
                 * silently dropped every sample whose request later wedged on
                 * decode, biasing the histogram optimistic in exactly the
                 * conditions an operator consults it.
                 *
                 * Deliberately NOT done on the SGLang branch above: its legs
                 * are dispatched together, so the same subtraction is ~0
                 * unless the drain path backdated prefill_start after a clean
                 * prefill response -- which a rendezvous wedge never gets.
                 * There the prefill leg genuinely has no completed duration
                 * and 0 ("unknown") is the truthful answer. */
                int64_t dec_prefill_ms = 0;
                if (pfe->pd_prefill_start_ns > 0 &&
                    pfe->pd_decode_start_ns > pfe->pd_prefill_start_ns) {
                  dec_prefill_ms = (int64_t)((pfe->pd_decode_start_ns -
                                              pfe->pd_prefill_start_ns) /
                                             1000000ULL);
                }
                sp_pd_record(pfe, dec_model, dec_prefill_ms, 0, dec_kv,
                                 3 /*decode timeout*/);
              }
            }
            /* SG keeps its historical body; the sequential machines name
             * the leg that actually timed out. */
            pfe->pd_phase = PD_PHASE_ERROR;
            pd_reap_respond(pfe, pfe->pd_sg_active ? SP_REAP_PD_PREFILL_TIMEOUT
                                                   : SP_REAP_PD_DECODE_TIMEOUT);
          }
        }

        pfe = pfe_next;
      }
      pd_node = pd_node->next;
    }
  }

  /* (AC-5b): MAX-PARK REAP. A bounded-admission PARKED conn is
   * PD_PHASE_PARKED — INVISIBLE to the prefill-timeout scan above (which gates on
   * PD_PHASE_PREFILL_SENDING..PREFILL_DONE). Without this pass a conn that never gets
   * a slot-free dequeue would leak its fd + 1 MB rcvbuf until the client gives up.
   * This pass drops any parked conn older than LLB_PD_MAX_PARK_SEC, bounding the
   * worst-case park wait to O(max_park) instead of O(prefill_timeout). It funnels
   * through the SAME single-owner pd_teardown_conn as the other reapers (no
   * proxy_pdestroy, no PROXY_LOCK re-entry) with pfe_next-safe iteration (Shared
   * Pattern C). Default-off: pd_max_park_sec()==0 (and the queue feature off) ⇒ the
   * whole pass is skipped ⇒ byte-identical. Kept MINIMAL (max-park-only) so it does
   * not materially grow the O(n)-under-lock scan (Open Q3 — D2 sharding deferred). */
  {
    uint32_t max_park = pd_max_park_sec();
    /* Gate behind BOTH the queue feature AND a non-zero reap bound, so a deploy that
     * sets the FIFO depth but not the reap bound still bounds parked lifetime: if the
     * queue is on but LLB_PD_MAX_PARK_SEC is unset, default the reap to the prefill
     * timeout (the parked conn cannot outlive what an in-flight prefill would). */
    if (pd_queue_depth_per_ep() > 0) {
      if (max_park == 0) {
        max_park = pd_prefill_timeout_default();  /* sane fallback < typical client timeout */
      }
      struct timespec _mpts;
      clock_gettime(CLOCK_MONOTONIC, &_mpts);
      uint64_t mp_now_ns = (uint64_t)_mpts.tv_sec * 1000000000ULL + (uint64_t)_mpts.tv_nsec;
      uint64_t max_park_ns = (uint64_t)max_park * 1000000000ULL;

      proxy_map_ent_t *mp_node = proxy_struct->head;
      while (mp_node) {
        proxy_fd_ent_t *pfe = mp_node->val.fdlist;
        while (pfe) {
          proxy_fd_ent_t *pfe_next = pfe->next;  /* capture BEFORE teardown frees pfe */

          if (pfe->pd_phase == PD_PHASE_PARKED && pfe->epp_sid == 0 &&
              pfe->park_start_ts > 0 &&
              mp_now_ns >= pfe->park_start_ts &&
              (mp_now_ns - pfe->park_start_ts) >= max_park_ns) {

            log_error("[PD_ADMISSION] max-park reap — fd=%d parked %llums >= %us "
                      "(ep=%d) — 504 + teardown", pfe->fd,
                      (unsigned long long)((mp_now_ns - pfe->park_start_ts) / 1000000ULL),
                      max_park, pfe->park_ep_idx);

            /* Remove this conn from its EP's parked FIFO (it never dispatched). Under
             * pd_parked_lock; pd_parked_remove_fd is FIFO-order-safe. The fd may have
             * already been popped by a dequeue whose wake then failed — remove_fd then
             * simply returns "not found", which is fine. */
            proxy_epval_t *pev = sp_pool_holder_peek(&pfe->epv);
            if (pev && pfe->park_ep_idx >= 0) {
              if (pfe->park_ep_idx < pev->n_eps) {
                pthread_mutex_lock(&pev->pd_parked_lock);
                pd_parked_remove_fd(&pev->pd_parked[pfe->park_ep_idx], pfe->fd,
                                    atomic_load_explicit(&pfe->gen, memory_order_relaxed));
                pthread_mutex_unlock(&pev->pd_parked_lock);
              }
            }

            pfe->park_ep_idx   = -1;
            pfe->park_start_ts = 0;
            /* Single-owner teardown (see pd_teardown_conn): does NOT re-acquire
             * PROXY_LOCK, does NOT proxy_pdestroy. pfe_next captured above, so the
             * free is pfe_next-safe. A parked conn has NO backend leg (never
             * connected), so pd_teardown_conn just deregisters+closes+frees the
             * client exactly once. The 504 and the teardown go through
             * pd_reap_respond: written by the socket's owner worker. */
            pfe->pd_phase = PD_PHASE_ERROR;
            pd_reap_respond(pfe, SP_REAP_PD_PARK_TIMEOUT);
          }

          pfe = pfe_next;
        }
        mp_node = mp_node->next;
      }
    }
  }

  /* Endpoint Picker deadlines. Go always completes a submitted request
   * within the rule's eppTimeoutMs, so this pass only fires when that
   * promise broke (a Go panic, a wake that could not be queued): the client
   * gets 503 epp_unavailable and the connection ends through the owner
   * worker, like the other parks. Orphaned decisions in the side table are
   * swept here as well. */
  {
    uint64_t e_now_ns = epp_now_ns();
    proxy_map_ent_t *e_node = proxy_struct->head;

    while (e_node) {
      proxy_fd_ent_t *pfe = e_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        if (pfe->odir == 0 && pfe->epp_sid != 0 && !pfe->epp_decided &&
            pfe->pd_phase == PD_PHASE_PARKED && pfe->epp_deadline_ns > 0 &&
            e_now_ns >= pfe->epp_deadline_ns) {
          log_error("[EPP] fd=%d sid=%llu: no decision by the deadline (+grace) - 503 + teardown",
                    pfe->fd, (unsigned long long)pfe->epp_sid);
          pfe->epp_decided = 1;   /* no re-drive routes on a late decision */
          pfe->pd_phase = PD_PHASE_ERROR;
          pd_reap_respond(pfe, SP_REAP_EPP_TIMEOUT);
        }
        pfe = pfe_next;
      }
      e_node = e_node->next;
    }
    epp_pending_reap(60ULL * 1000000000ULL);
  }
  /* Capacity-queue deadlines are met by the deadline thread
   * (proxy_fc_deadline_thread), on a timer armed to the earliest pending
   * deadline: this pass runs them only in a process whose timer could not
   * be opened, at this pass's cadence, through the same pool-driven read. */
  if (fc_deadline_global()->tfd <= 0)
    (void)fc_deadline_pass(NULL, fc_now_ns(), sp_fc_deadline_pools,
                           sp_fc_deadline_expire, NULL);

  /* Capacity-queue turns. A released unit wakes the oldest waiting request
   * at once; this pass gives a turn again when that wake was lost on the
   * way (the owner could not be woken, or the woken connection went away
   * before it used the turn) and the pool has room with requests still
   * waiting. Without it such a pool would idle while its queue ran into
   * its deadlines. At most one wake per pool per pass. */
  {
    proxy_map_ent_t *k_node;
    proxy_epval_t *k_ep, *k_tmp;

    for (k_node = proxy_struct->head; k_node; k_node = k_node->next) {
      HASH_ITER(hh, k_node->val.ephash, k_ep, k_tmp) {
        if (k_ep->ai_gw_mode && fc_queued(&k_ep->fc) > 0)
          fc_queue_wake_one(&k_ep->fc);
      }
    }
  }

  /* Evicted waiters (fc_shed_queue) whose owner never claimed the answer:
   * the wake that carried it was lost (the resume ring was full, or the
   * owner was gone). One pass after the eviction, the 429 goes out through
   * pd_reap_respond like the deadline's 504, so an evicted client is
   * always answered. A pool with nobody owed costs one atomic read. */
  {
    proxy_map_ent_t *e_node;
    proxy_epval_t *e_ep, *e_tmp;
    struct timespec e_ts;
    uint64_t e_now_ns;

    clock_gettime(CLOCK_MONOTONIC, &e_ts);
    e_now_ns = (uint64_t)e_ts.tv_sec * 1000000000ULL + (uint64_t)e_ts.tv_nsec;
    for (e_node = proxy_struct->head; e_node; e_node = e_node->next) {
      HASH_ITER(hh, e_node->val.ephash, e_ep, e_tmp) {
        if (fc_queue_evicted(&e_ep->fc) > 0 && e_now_ns > 1000000000ULL)
          sp_fc_evicted_sweep(e_ep, e_now_ns - 1000000000ULL);
      }
    }
  }

  /* Adaptive service ceilings: one step per adapting pool per pass, on
   * what its endpoints reported within the pool's telemetry window. */
  {
    proxy_map_ent_t *a_node;
    proxy_epval_t *a_ep, *a_tmp;
    struct timespec a_ts;
    uint64_t a_now_ns = fc_now_ns();
    fc_signal_t sig;

    clock_gettime(CLOCK_MONOTONIC, &a_ts);
    for (a_node = proxy_struct->head; a_node; a_node = a_node->next) {
      HASH_ITER(hh, a_node->val.ephash, a_ep, a_tmp) {
        if (!a_ep->ai_gw_mode || !a_ep->fc.cfg.adaptive)
          continue;
        sp_fc_adapt_signal(a_ep, (uint64_t)a_ts.tv_sec, a_now_ns, &sig);
        fc_adapt_tick(&a_ep->fc, &sig);
      }
    }
  }

  /* (RESOLVED): graceful [DONE]-synthesis safety-net — the real
   * deliverable. Diagnosis: vLLM's P/D-disagg path FINISHES generation but omits
   * the closing "data: [DONE]" SSE chunk for ~2.5% of streams under concurrency
   * (loxilb's :1198 scanner completes 100% of TERMINATED streams — exonerated).
   * Such a stream sits in PD_PHASE_DECODE_STREAMING with sse_active==1 and its
 * backend leg silent forever, eventually hit by the 502 / 504
   * backstops below — both of which inject a malformed HTTP status line into a
   * body the client already saw "200 OK" for.
   *
 * This sweep runs FIRST (before) and, when the BACKEND leg has been
   * idle past PROXY_PD_DECODE_IDLE_CAP_SEC (gated on pd_last_decode_ts, refreshed
   * per relayed byte in sockproxy_http.c — NOT wall-clock-since-start, so a
   * slow-but-live stream is never truncated), synthesizes the protocol-correct
   * "data: [DONE]\n\n" terminator and completes the flow exactly as the :1198
   * SSE_DONE path would have: stream-end gauge, P/D metrics, COMPLETE, then the
   * same single-owner pd_teardown_conn as the other reapers.
   * Converts a forever-hang into a clean completion. */
  {
    proxy_map_ent_t *pd_node = proxy_struct->head;
    while (pd_node) {
      proxy_fd_ent_t *pfe = pd_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        uint32_t decode_idle_cap = PROXY_PD_DECODE_IDLE_CAP_SEC;
        proxy_epval_t *epv = sp_pool_holder_peek(&pfe->epv);
        if (epv) {
          if (epv->pd_decode_idle_cap_sec > 0) {
            decode_idle_cap = epv->pd_decode_idle_cap_sec;
          }
        }

        if (pd_should_graceful_complete(
                pfe->pd_phase == PD_PHASE_DECODE_STREAMING,
                pfe->sse_active, pfe->stream_end_ts, pfe->pd_last_decode_ts,
                now, decode_idle_cap)) {
          /* The stream's finish evidence (sockproxy_pd_terminal.h), written by
           * the response framer: a finish event for every choice, followed only
           * by choice-less events. With it the engine finished and lost only
           * its terminator; without it the engine went silent mid-generation. */
          int finished = atomic_load_explicit(&pfe->pd_client_finished,
                                              memory_order_acquire);
          log_debug("[PD_GRACEFUL_DONE] fd=%d backend-idle=%lds >= cap=%us — "
                   "synthesizing data: [DONE] (vLLM dropped terminator; %s)",
                   pfe->fd, (long)(now - pfe->pd_last_decode_ts), decode_idle_cap,
                   finished ? "the stream had finished" : "no finish evidence");

          const char *gc_model = proxy_effective_model(pfe);

          /* 1) The synthesized SSE terminator goes out before the teardown,
           * both written by the socket's owner worker (pd_reap_respond, step 4). */

          /* 2) End the active-streams gauge (balances llb_ai_stream_start at
           * SSE activation), then reset sse_active so eviction-suppression no
           * longer blocks cleanup — mirrors the [SSE_CAP] path. */
          llb_ai_stream_end("", (char *)gc_model);
          pfe->stream_end_ts = now;
          pfe->sse_active = 0;

          /* 3) Record P/D metrics. With finish evidence the lifecycle outcome
           * is a completion (0): the generation finished and only its
           * terminator was lost. Without it, decode/truncated (8), not a
           * success: the engine went silent and the gateway ended the answer.
           * Either way the client received a 200 stream, and the request
           * record says so; the lifecycle record says how it ended. */
          {
            struct timespec _pdts;
            clock_gettime(CLOCK_MONOTONIC, &_pdts);
            uint64_t pd_now_ns = (uint64_t)_pdts.tv_sec * 1000000000ULL +
                                 (uint64_t)_pdts.tv_nsec;
            int64_t prefill_ms = 0, decode_ms = 0;
            if (pfe->pd_prefill_start_ns > 0 && pfe->pd_decode_start_ns > 0) {
              prefill_ms = (int64_t)((pfe->pd_decode_start_ns -
                                      pfe->pd_prefill_start_ns) / 1000000ULL);
            }
            if (pfe->pd_decode_start_ns > 0) {
              decode_ms = (int64_t)((pd_now_ns - pfe->pd_decode_start_ns) /
                                    1000000ULL);
            }
            int pd_kv = (pfe->pd_kv_params_len > 0) ? 1 : 0;
            sp_pd_record(pfe, gc_model, prefill_ms, decode_ms, pd_kv,
                             finished ? 0 /*complete: finish evidence*/
                                      : 8 /*decode truncated*/);
          }

          /* 4) Mark COMPLETE and tear down with the same leak-proof sequence as
 * (held under PROXY_LOCK; pfe_next-safe). */
          pfe->pd_phase = PD_PHASE_COMPLETE;
          atomic_fetch_add(&global_stats.pd_terminator_synthesized, 1);
          pd_reap_respond(pfe, SP_REAP_PD_GRACEFUL_DONE);
        }

        pfe = pfe_next;
      }
      pd_node = pd_node->next;
    }
  }

  /* P/D decode stream timeout enforcement — walk all client connections
   * and detect decode streaming phases that have exceeded their timeout.
   * Default is 120s. When a decode EP crashes mid-stream, this prevents the
   * client from hanging until the 300s SO_RCVTIMEO fires. */
  {
    proxy_map_ent_t *pd_node = proxy_struct->head;
    while (pd_node) {
      proxy_fd_ent_t *pfe = pd_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        if (pfe->pd_phase == PD_PHASE_DECODE_STREAMING &&
            pfe->pd_phase_start_ts > 0) {
          /* Idle-based, NOT duration-based (F-GPU-6): pd_last_decode_ts is
           * refreshed on every relayed decode byte (sockproxy_http.c [DONE]
           * scanner), so an ACTIVE stream keeps pushing this deadline out no
           * matter how long the generation runs. Measuring from
           * pd_phase_start_ts truncated every legitimate >120s generation
           * mid-stream (8192-token SSE died at exactly 120s with no [DONE],
           * no finish_reason). Only a decode backend that has gone SILENT for
           * the full timeout — the EP-crash hang this sweep exists for —
           * still trips it. */
          time_t basis = pfe->pd_phase_start_ts;
          if (pfe->pd_last_decode_ts > basis) {
            basis = pfe->pd_last_decode_ts;
          }
          time_t elapsed = now - basis;
          uint32_t timeout = 120; /* default 120s decode-stream SILENCE */
          proxy_epval_t *epv = sp_pool_holder_peek(&pfe->epv);
          if (epv) {
            if (epv->pd_decode_timeout_sec > 0) {
              timeout = epv->pd_decode_timeout_sec;
            }
          }
          if (elapsed >= (time_t)timeout) {
            log_error("ERR-01: P/D decode stream timeout — fd=%d idle=%lds",
                      pfe->fd, (long)elapsed);
            /* real two-leg teardown (see above), the 502 first; both
             * written by the socket's owner worker (pd_reap_respond). The
             * engine went silent, the sweep's cause: decode/truncated. That
             * this answer was cut rather than given a terminator is what
             * pd_terminator_synthesized does not count. */
            pd_reap_lifecycle(pfe, 8 /*decode truncated*/);
            pfe->pd_phase = PD_PHASE_ERROR;
            pd_reap_respond(pfe, SP_REAP_PD_STREAM_TIMEOUT);
          }
        }

        pfe = pfe_next;
      }
      pd_node = pd_node->next;
    }
  }

  /* generic ESTABLISHED-but-idle P/D reaper — defense in depth.
 * The and sweeps only cover PREFILL_SENDING..PREFILL_DONE and
   * DECODE_STREAMING respectively; a pfe stuck in DECODE_SENDING (or any P/D
   * phase that wedged without advancing) would still leak ESTABLISHED-idle legs.
   * This sweep closes ANY pfe whose pd_phase is an in-flight P/D phase
   * (PREFILL_SENDING..DECODE_STREAMING, i.e. != NONE and not yet COMPLETE/ERROR)
   * whose pd_phase_start_ts has exceeded a conservative cap. Cap is an epv field
   * (pd_idle_cap_sec); when unset it defaults to max(prefill,decode)+slack. Same
   * saved-pfe_next iteration + the same single-owner pd_teardown_conn
   * (no full client-destroy path → no PROXY_LOCK re-entry). */
  {
    proxy_map_ent_t *pd_node = proxy_struct->head;
    while (pd_node) {
      proxy_fd_ent_t *pfe = pd_node->val.fdlist;
      while (pfe) {
        proxy_fd_ent_t *pfe_next = pfe->next;

        if (pfe->pd_phase >= PD_PHASE_PREFILL_SENDING &&
            pfe->pd_phase <= PD_PHASE_DECODE_STREAMING &&
            pfe->pd_phase_start_ts > 0) {
          /* Conservative cap: epv override, else max(prefill,decode)+slack. */
          uint32_t prefill_to = 30;  /* mirrors default */
          uint32_t decode_to = 120;  /* mirrors default */
          uint32_t idle_cap = 0;
          proxy_epval_t *epv = sp_pool_holder_peek(&pfe->epv);
          if (epv) {
            if (epv->pd_prefill_timeout_sec > 0) {
              prefill_to = epv->pd_prefill_timeout_sec;
            }
            if (epv->pd_decode_timeout_sec > 0) {
              decode_to = epv->pd_decode_timeout_sec;
            }
            if (epv->pd_idle_cap_sec > 0) {
              idle_cap = epv->pd_idle_cap_sec;
            }
          }
          if (idle_cap == 0) {
            uint32_t base = (prefill_to > decode_to) ? prefill_to : decode_to;
            idle_cap = base + 60; /* +60s slack beyond the specific reapers */
          }

          /* Same activity basis as ERR-01 (F-GPU-6): an actively-relaying
           * DECODE_STREAMING flow must not be reaped on total duration —
           * without this the +60s slack only bought a stream 180s before
           * this sweep killed what ERR-01 spared. */
          time_t basis = pfe->pd_phase_start_ts;
          if (pfe->pd_phase == PD_PHASE_DECODE_STREAMING &&
              pfe->pd_last_decode_ts > basis) {
            basis = pfe->pd_last_decode_ts;
          }
          time_t elapsed = now - basis;
          if (elapsed >= (time_t)idle_cap) {
            log_error("generic P/D idle reaper — fd=%d pd_phase=%d "
                      "elapsed=%lds >= cap=%us",
                      pfe->fd, (int)pfe->pd_phase, (long)elapsed, idle_cap);
            /* Named by the phase it wedged in (pd_reap_error_phase): a
             * silent stream is decode/truncated, as at ERR-01. */
            pd_reap_lifecycle(pfe, pd_reap_error_phase(pfe->pd_phase));
            pfe->pd_phase = PD_PHASE_ERROR;
            pd_reap_respond(pfe, SP_REAP_PD_IDLE_TIMEOUT);
          }
        }

        pfe = pfe_next;
      }
      pd_node = pd_node->next;
    }
  }

  PROXY_UNLOCK();
}


/* Global -> CB is the only nested order. Transition callbacks run after
 * releasing this dedicated guard, so parked-client drains may reenter it. */
static pthread_mutex_t cb_transition_lock = PTHREAD_MUTEX_INITIALIZER;
void circuit_breaker_lock(void) { pthread_mutex_lock(&cb_transition_lock); }
void circuit_breaker_unlock(void) { pthread_mutex_unlock(&cb_transition_lock); }
static int circuit_breaker_heal_guarded(circuit_breaker_t *cb, time_t now)
{
  circuit_breaker_lock();
  int changed = circuit_breaker_proactive_heal(cb, now);
  circuit_breaker_unlock();
  return changed;
}
int circuit_breaker_candidate(proxy_epval_t *pool, int ep)
{
  if (!pool || ep < 0 || ep >= pool->n_eps || ep >= MAX_PROXY_EP) return 0;
  if (!pool->cb_enabled) return 1;
  circuit_breaker_t *cb = &pool->circuit_breakers[ep];
  circuit_breaker_lock();
  int allow = cb->state == CB_STATE_CLOSED ||
      (cb->state == CB_STATE_OPEN && time(NULL)-cb->open_ts >= cb->open_timeout_sec) ||
      (cb->state == CB_STATE_HALF_OPEN && cb->half_open_requests < cb->half_open_max_requests);
  circuit_breaker_unlock();
  return allow;
}
/* Whether a request may go to `ep` without being counted by its breaker:
 * the breaker is off, or closed. */
int circuit_breaker_closed(proxy_epval_t *pool, int ep)
{
  if (!pool || ep < 0 || ep >= pool->n_eps || ep >= MAX_PROXY_EP) return 0;
  if (!pool->cb_enabled) return 1;
  circuit_breaker_lock();
  int closed = pool->circuit_breakers[ep].state == CB_STATE_CLOSED;
  circuit_breaker_unlock();
  return closed;
}
static void circuit_breaker_trip_actions(proxy_epval_t *pool, int ep, const char *reason)
{
  if (pool->pd_trie) {
    pthread_rwlock_wrlock(&pool->pd_trie_lock);
    pd_trie_remove_ep(pool->pd_trie, ep);
    pthread_rwlock_unlock(&pool->pd_trie_lock);
  }
  radix_pool_t *rradix = sp_radix_active(pool);
  if (rradix)
    radix_pool_purge_ep(rradix, (unsigned)ep);
  pd_parked_drain_ep(pool, ep, reason);
}

// P2 Task 2.3: Initialize circuit breaker for an endpoint
static void
circuit_breaker_init_locked(circuit_breaker_t *cb)
{
  if (!cb) return;
  
  /* Atomic state readers must not race a bytewise reset. */
  cb->failure_count = cb->success_count = cb->half_open_requests = 0;
  cb->last_failure_ts = cb->open_ts = 0;
  cb->origin_err_streak = cb->origin_tripped = 0;
  cb->state = CB_STATE_CLOSED;
  cb->failure_threshold = 5;      // Default: 5 consecutive failures
  cb->success_threshold = 1;       // Default: 1 success in HALF_OPEN to close
  cb->open_timeout_sec = 30;       // Default: 30 seconds
  cb->half_open_max_requests = 3;  // Default: 3 test requests in HALF_OPEN
}
void circuit_breaker_init(circuit_breaker_t *cb)
{
  circuit_breaker_lock();
  circuit_breaker_init_locked(cb);
  circuit_breaker_unlock();
}
/* Live configuration is one transaction, including enabled publication.
 * Never expose zero/default thresholds between reset and customization. */
void circuit_breaker_configure_pool(proxy_epval_t *pool, uint8_t enabled,
                                   uint32_t failure_threshold, uint32_t open_timeout_sec)
{
  if (!pool) return;
  circuit_breaker_lock();
  if (enabled) {
    for (int i=0; i<pool->n_eps && i<MAX_PROXY_EP; i++) {
      circuit_breaker_t *cb=&pool->circuit_breakers[i];
      circuit_breaker_init_locked(cb);
      if (failure_threshold) cb->failure_threshold=failure_threshold;
      if (open_timeout_sec) cb->open_timeout_sec=open_timeout_sec;
    }
  }
  pool->cb_enabled=enabled;
  circuit_breaker_unlock();
}

// P2 Task 2.3: Check if circuit breaker should skip this endpoint
// Returns: 1 = skip endpoint, 0 = allow traffic
static int
circuit_breaker_should_skip_locked(proxy_epval_t *tepval, int ep_index)
{
  circuit_breaker_t *cb;
  time_t now = time(NULL);
  
  if (!tepval || !tepval->cb_enabled || ep_index >= MAX_PROXY_EP) {
    return 0;  // Circuit breaker disabled or invalid index
  }
  
  cb = &tepval->circuit_breakers[ep_index];
  
  switch (cb->state) {
  case CB_STATE_CLOSED:
    // Normal operation - allow traffic
    return 0;
    
  case CB_STATE_OPEN:
    // Check if timeout expired → transition to HALF_OPEN
    if (now - cb->open_ts >= cb->open_timeout_sec) {
      cb->state = CB_STATE_HALF_OPEN;
      cb->half_open_requests = 1; /* The timeout winner consumes a probe too. */
      cb->success_count = 0;
      atomic_fetch_add(&global_stats.pd_cb_flips, 1);  /* OBS-03: OPEN→HALF_OPEN */
      return 0;  // Allow testing in HALF_OPEN
    }
    // Still within timeout - reject traffic
    return 1;
    
  case CB_STATE_HALF_OPEN:
    // Limited testing - allow only N requests
    if (cb->half_open_requests >= cb->half_open_max_requests) {
      return 1;  // Already testing, skip additional requests
    }
    cb->half_open_requests++;
    return 0;
  }
  
  return 0;
}

int circuit_breaker_should_skip(proxy_epval_t *pool, int ep)
{
  if (!pool || ep < 0 || ep >= pool->n_eps || ep >= MAX_PROXY_EP) return 1;
  circuit_breaker_lock();
  int skip = circuit_breaker_should_skip_locked(pool, ep);
  circuit_breaker_unlock();
  return skip;
}

// P2 Task 2.3: Record connection failure for circuit breaker
void
circuit_breaker_record_failure(proxy_epval_t *tepval, int ep_index)
{
  circuit_breaker_t *cb;
  int tripped = 0;
  time_t now = time(NULL);
  
  if (!tepval || !tepval->cb_enabled || ep_index < 0 || ep_index >= tepval->n_eps || ep_index >= MAX_PROXY_EP) {
    return;
  }
  
  cb = &tepval->circuit_breakers[ep_index];
  circuit_breaker_lock();
  cb->last_failure_ts = now;
  
  switch (cb->state) {
  case CB_STATE_CLOSED:
    cb->failure_count++;
    
    if (cb->failure_count >= cb->failure_threshold) {
      // Threshold exceeded - open circuit
      cb->state = CB_STATE_OPEN;
      cb->open_ts = now;
      atomic_fetch_add(&global_stats.pd_cb_flips, 1);  /* OBS-03: CLOSED→OPEN */
      log_info("Circuit breaker CLOSED → OPEN - ep[%d], %u failures",
               ep_index, cb->failure_count);
      tripped = 1;
    }
    break;
    
  case CB_STATE_HALF_OPEN:
    // Failure in HALF_OPEN → back to OPEN
    cb->state = CB_STATE_OPEN;
    cb->open_ts = now;
    cb->failure_count = cb->failure_threshold;  // Reset to threshold
    atomic_fetch_add(&global_stats.pd_cb_flips, 1);  /* OBS-03: HALF_OPEN→OPEN */
    log_info("Circuit breaker HALF_OPEN → OPEN - ep[%d], recovery failed",
             ep_index);
    tripped = 1;
    break;
    
  case CB_STATE_OPEN:
    // Already open - no action needed
    break;
  }
  circuit_breaker_unlock();
  if (tripped) circuit_breaker_trip_actions(tepval, ep_index, "cb-open");
}

// P2 Task 2.3: Record connection success for circuit breaker
void
circuit_breaker_record_success(proxy_epval_t *tepval, int ep_index)
{
  circuit_breaker_t *cb;
  
  if (!tepval || !tepval->cb_enabled || ep_index < 0 || ep_index >= tepval->n_eps || ep_index >= MAX_PROXY_EP) {
    return;
  }
  
  cb = &tepval->circuit_breakers[ep_index];
  circuit_breaker_lock();
  
  switch (cb->state) {
  case CB_STATE_CLOSED:
    // Reset failure count on success
    cb->failure_count = 0;
    break;
    
  case CB_STATE_HALF_OPEN:
    /* Origin-tripped breaker: the EP accepts TCP fine — that is exactly why
     * it tripped, so a connect success proves nothing. The HALF_OPEN probe's
     * ORIGIN status decides: <400 closes it (record_origin_success), a 5xx
     * re-trips immediately (record_origin_error). */
    if (circuit_breaker_origin_gates_connect_close(cb)) {
      break;
    }
    cb->success_count++;

    if (cb->success_count >= cb->success_threshold) {
      // Enough successes - close circuit
      cb->state = CB_STATE_CLOSED;
      cb->failure_count = 0;
      /* Back in service: its admission ceiling ramps up over the pool's
       * warm-up window instead of taking a full share of a burst cold. */
      fc_ep_warm_start(&tepval->fc, ep_index, 0);
      atomic_fetch_add(&global_stats.pd_cb_flips, 1);  /* OBS-03: HALF_OPEN→CLOSED */
      /* (D1): complete the recovery observability triad. The OPEN→HALF_OPEN
       * heal ([CB heal], sockproxy_health.c) and CLOSED→OPEN trip already log; this
       * makes the CLOSE observable too, so a full self-heal cycle is visible in the
       * docker logs without inferring it from the absence of misses (per
       * [[validation-harness-pitfalls]] — the live test must self-confirm). */
      log_info("[CB heal] ep[%d] HALF_OPEN->CLOSED on relay success — fully back in rotation",
               ep_index);
    }
    break;
    
  case CB_STATE_OPEN:
    // Success in OPEN state shouldn't happen, but log it
    break;
  }
  circuit_breaker_unlock();
}

/* Origin-error demotion threshold: consecutive origin 5xx responses from a
 * P/D backend before its breaker opens. Env LLB_PD_ORIGIN_ERR_THRESHOLD
 * overrides; 0 disables. */
#define PD_ORIGIN_ERR_THRESHOLD_DEFAULT 3
static int
pd_origin_err_threshold(void)
{
  static _Atomic int thr = -1;
  if (thr < 0) {
    const char *env = getenv("LLB_PD_ORIGIN_ERR_THRESHOLD");
    thr = env ? atoi(env) : PD_ORIGIN_ERR_THRESHOLD_DEFAULT;
    if (thr < 0) thr = 0;
  }
  return thr;
}

/* Record an origin-computed 5xx from a P/D backend leg. Connect-level
 * successes reset the breaker's failure_count on every request, so an
 * endpoint that accepts TCP but keeps answering 5xx never trips it — and
 * warm KV affinity then re-pins the erroring endpoint indefinitely. The
 * origin streak (see circuit_breaker_origin.h) is immune to that reset; at
 * the threshold the breaker opens with the same trip actions as a connect
 * failure: trie removal, parked-client drain, and every selection path
 * (including the KV-exact affinity guard) skips the endpoint until the
 * open-timeout heal cycle proves it recovered. */
void
circuit_breaker_record_origin_error(proxy_epval_t *tepval, int ep_index)
{
  circuit_breaker_t *cb;
  int thr = pd_origin_err_threshold();

  if (!tepval || !tepval->cb_enabled || thr <= 0 ||
      ep_index < 0 || ep_index >= tepval->n_eps || ep_index >= MAX_PROXY_EP) {
    return;
  }
  cb = &tepval->circuit_breakers[ep_index];
  circuit_breaker_lock();
  if (!circuit_breaker_origin_note_error(cb, thr)) {
    circuit_breaker_unlock();
    return;
  }
  cb->state = CB_STATE_OPEN;
  cb->open_ts = time(NULL);
  cb->last_failure_ts = cb->open_ts;
  cb->failure_count = cb->failure_threshold;
  circuit_breaker_unlock();
  atomic_fetch_add(&global_stats.pd_cb_flips, 1);
  log_warn("[CB_ORIGIN] ep[%d] -> OPEN after %d consecutive origin 5xx — "
           "demoted from selection and KV affinity", ep_index, thr);
  circuit_breaker_trip_actions(tepval, ep_index, "cb-origin-open");
}

/* Record an origin success (status < 400) from a backend leg: the
 * origin-error streak resets, and a HALF_OPEN probe on an ORIGIN-tripped
 * breaker closes it — the origin status is the recovery proof a connect
 * success cannot provide (the connect-success close is withheld for
 * origin-tripped breakers, see circuit_breaker_record_success). */
void
circuit_breaker_record_origin_success(proxy_epval_t *tepval, int ep_index)
{
  circuit_breaker_t *cb;

  if (!tepval || !tepval->cb_enabled ||
      ep_index < 0 || ep_index >= tepval->n_eps || ep_index >= MAX_PROXY_EP) {
    return;
  }
  cb = &tepval->circuit_breakers[ep_index];
  circuit_breaker_lock();
  if (circuit_breaker_origin_note_success(cb)) {
    cb->state = CB_STATE_CLOSED;
    cb->failure_count = 0;
    cb->success_count = 0;
    cb->origin_tripped = 0;
    fc_ep_warm_start(&tepval->fc, ep_index, 0);
    atomic_fetch_add(&global_stats.pd_cb_flips, 1);  /* HALF_OPEN→CLOSED */
    log_info("[CB_ORIGIN] ep[%d] HALF_OPEN->CLOSED on origin success — "
             "fully back in rotation", ep_index);
  }
  circuit_breaker_unlock();
}

// ============================================================================
// P2: Universal Endpoint Health Management
// These functions provide health-aware endpoint selection for ALL algorithms
// ============================================================================

// P2: Universal endpoint health checking - works for ALL selection algorithms
// Returns: 1 if endpoint is healthy, 0 if unhealthy
int is_endpoint_healthy(proxy_epval_t *tepval, int ep_idx)
{
  if (!tepval || ep_idx < 0 || ep_idx >= tepval->n_eps) {
    return 0;
  }
  
  // Primary health check: inv flag (0 = active, 1 = inactive)
  if (tepval->eps[ep_idx].inv != 0) {
    return 0;
  }
  
  // Circuit breaker check (integrated into universal health system)
  if (circuit_breaker_should_skip(tepval, ep_idx)) {
    return 0;
  }
  
  // Future: Additional checks can be added here:
  // - Connection limits  
  // - Response time thresholds
  // - Custom health predicates
  // - Rate limiting
  // - Geographic constraints
  
  return 1;  // Healthy
}

// P2: Universal healthy endpoint finder - works for ALL selection algorithms  
// Finds the next healthy endpoint starting from a given position
// Returns: endpoint index if found, -1 if no healthy endpoint available
int find_next_healthy_endpoint(proxy_epval_t *tepval, int start_idx)
{
  if (!tepval || tepval->n_eps == 0) {
    return -1;
  }
  
  // Try each endpoint starting from start_idx
  for (int i = 0; i < tepval->n_eps; i++) {
    int ep_idx = (start_idx + i) % tepval->n_eps;
    
    if (is_endpoint_healthy(tepval, ep_idx)) {
      return ep_idx;
    }
  }
  
  log_error("P2: No healthy endpoints available (checked all %d endpoints)", tepval->n_eps);
  return -1;
}

// P2: Universal endpoint selection wrapper
// Validates algorithm selection result and provides health-aware fallback
// This ensures ALL selection algorithms automatically get health awareness
int select_healthy_endpoint(proxy_epval_t *tepval, int algorithm_selection)
{
  
  if (!tepval) {
    log_error("P2: select_healthy_endpoint: tepval is NULL!");
    return -1;
  }
  
  // Validate n_eps is sane
  if (tepval->n_eps <= 0 || tepval->n_eps > MAX_PROXY_EP) {
    log_error("P2: Invalid n_eps=%d (must be 1-%d)", tepval->n_eps, MAX_PROXY_EP);
    return -1;
  }
  
  // If algorithm provided valid selection, check if it's healthy
  if (algorithm_selection >= 0 && algorithm_selection < tepval->n_eps) {
    if (is_endpoint_healthy(tepval, algorithm_selection)) {
      return algorithm_selection;
    }
  }
  
  int result = find_next_healthy_endpoint(tepval, 0);

  // Final bounds check (defense in depth)
  if (result >= 0 && result >= tepval->n_eps) {
    log_error("P2: find_next_healthy_endpoint returned out-of-bounds ep=%d (n_eps=%d)",
              result, tepval->n_eps);
    return -1;
  }
  
  return result;
}
