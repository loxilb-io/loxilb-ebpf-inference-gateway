/*
 * sockproxy_ka_leg.h - whether a keep-alive request may ride the backend leg
 * its predecessor used.
 *
 * On an AI-gateway connection every request has to pass the admission gate
 * (credential, rate, model, quota). The gate runs inside the request parser,
 * and the parser used to run only while the connection had no backend leg,
 * so the request boundary released the leg to force the parse. That made the
 * reconnect a by-product of the gate, at one ephemeral port per request:
 * TIME-WAIT toward the backends grew by the request rate, and at a few
 * thousand requests a second the port range ran out and the backends
 * answered with resets. The parse phase is now keyed on an explicit flag, so
 * the gate re-runs while the leg stays up, and THIS rule decides whether the
 * framed request may use that leg or must select an endpoint afresh.
 *
 * Keep the leg unless routing would have taken the request elsewhere:
 *   - there is no live leg (nothing to keep);
 *   - the pool the leg was selected from is out of the listener's table: its
 *     rule was deleted or replaced by one with a new pool, and the listener
 *     and its connections stay, so the leg reaches an endpoint the listener
 *     no longer routes to;
 *   - the leg is not pinned to a known endpoint (health cannot be judged);
 *   - the pinned endpoint is no longer healthy (health probe, circuit breaker);
 *   - the request names a different model than the one the leg was selected
 *     for (a model-routed pool may serve it from another endpoint);
 *   - the leg was made with a backend TLS context the listener has since
 *     replaced (a changed verification policy or certificate): the request
 *     in flight finished on it, the next one must not start on it.
 * A backend that closes its side ends the leg by itself, so it needs no case
 * here.
 *
 * Header-only and free of sockproxy.h on purpose, so the rule can be
 * exercised standalone (test_ka_leg.c) - the same shape as
 * sockproxy_teardown_settle.h.
 */
#ifndef __SOCKPROXY_KA_LEG_H__
#define __SOCKPROXY_KA_LEG_H__

#include <string.h>

/* Why a leg was released; KA_LEG_KEPT when it was not. */
#define KA_LEG_KEPT        0
#define KA_LEG_NO_LEG      1   /* rfd[0] <= 0: the previous request left none */
#define KA_LEG_UNPINNED    2   /* no endpoint index/pool on the connection */
#define KA_LEG_UNHEALTHY   3   /* the pinned endpoint failed its health check */
#define KA_LEG_MODEL       4   /* this request names a different model */
#define KA_LEG_TLS_CTX     5   /* the leg was made under a replaced TLS policy */
#define KA_LEG_POOL_GONE   6   /* the leg's pool is out of the listener's table */

/*
 * A connection reduced to what decides reuse. Mirrors the proxy_fd_ent_t
 * fields the decision reads, and nothing else, so the rule can be driven
 * without constructing a pfe.
 */
typedef struct {
  int leg_live;             /* rfd[0] > 0 && rfd_ent[0] != NULL */
  int ep_pinned;            /* epv != NULL && ep_num >= 0 */
  int ep_healthy;           /* is_endpoint_healthy(epv, ep_num) */
  const char *prev_model;   /* model the leg was selected for (resp_model) */
  const char *next_model;   /* this request's effective model */
  int tls_ctx_stale;        /* the leg's TLS context is no longer the listener's */
  int pool_gone;            /* sp_pool_is_unlinked(epv): the pool the leg was
                             * selected from is out of the listener's table
                             * (its rule deleted, or replaced by one with a
                             * new pool). This is the only guard for a
                             * request the parse phase gathers with the leg
                             * up, on a rule whose requests are framed again
                             * (AI gateway, MCP, identity forwarding): such a
                             * request can finish in a read that does not
                             * begin between requests, which the boundary arm
                             * of sockproxy_held_conn.h never sees. Relayed
                             * reads are that arm's. */
} ka_leg_ctx_t;

static inline int
ka_leg_model_differs(const char *prev, const char *next)
{
  const char *p = prev ? prev : "";
  const char *n = next ? next : "";
  return strcmp(p, n) != 0;
}

/* Returns 1 when the framed request may be forwarded on the existing leg,
 * 0 when the leg must be released and an endpoint selected afresh. *reason
 * names the case (KA_LEG_*). */
static inline int
ka_leg_reusable(const ka_leg_ctx_t *c, int *reason)
{
  int why = KA_LEG_KEPT;

  if (!c->leg_live) {
    why = KA_LEG_NO_LEG;
  } else if (c->pool_gone) {
    why = KA_LEG_POOL_GONE;
  } else if (!c->ep_pinned) {
    why = KA_LEG_UNPINNED;
  } else if (!c->ep_healthy) {
    why = KA_LEG_UNHEALTHY;
  } else if (ka_leg_model_differs(c->prev_model, c->next_model)) {
    why = KA_LEG_MODEL;
  } else if (c->tls_ctx_stale) {
    why = KA_LEG_TLS_CTX;
  }
  if (reason) {
    *reason = why;
  }
  return why == KA_LEG_KEPT;
}

static inline const char *
ka_leg_reason_str(int reason)
{
  switch (reason) {
  case KA_LEG_KEPT:      return "kept";
  case KA_LEG_NO_LEG:    return "no-leg";
  case KA_LEG_UNPINNED:  return "unpinned";
  case KA_LEG_UNHEALTHY: return "ep-unhealthy";
  case KA_LEG_MODEL:     return "model-changed";
  case KA_LEG_TLS_CTX:   return "tls-policy-changed";
  case KA_LEG_POOL_GONE: return "pool-gone";
  default:               return "?";
  }
}

/*
 * An L7 policy decides every request on its listener, not only the one that
 * set the leg up. On a listener with a policy each request is framed again at
 * its boundary, and before it rides the kept leg the policy's verdict on it
 * (evaluated without answering, l7_route_verdict) says what happens:
 *
 *   KA_L7_AS_TODAY  FORWARD to the listener's pool (or no policy): the leg
 *                   rule above decides, as for any re-framed request.
 *   KA_L7_RELEASE   FORWARD to members the route names: the leg is released
 *                   so the endpoint is selected among them.
 *   KA_L7_ANSWER    REJECT, REDIRECT or no route matched: the policy's answer
 *                   is written and the connection ends, as on a first request.
 *   KA_L7_END       the same, or a release, while an earlier request's answer
 *                   is still owed: nothing is written into that answer and the
 *                   connection ends as a client half-close does.
 */
#define KA_L7_VERDICT_NONE     0   /* no policy on the listener (fall through) */
#define KA_L7_VERDICT_FORWARD  1
#define KA_L7_VERDICT_TERMINAL 2   /* REJECT, REDIRECT, no route matched */

#define KA_L7_AS_TODAY 0
#define KA_L7_RELEASE  1
#define KA_L7_ANSWER   2
#define KA_L7_END      3

static inline int
ka_l7_action(int verdict, int fwd_refs, int owed)
{
  if (verdict == KA_L7_VERDICT_TERMINAL)
    return owed ? KA_L7_END : KA_L7_ANSWER;
  if (verdict == KA_L7_VERDICT_FORWARD && fwd_refs)
    return owed ? KA_L7_END : KA_L7_RELEASE;
  return KA_L7_AS_TODAY;
}

/*
 * A client read that carries more than one request: two requests begun in
 * it, or the end of one and the start of the next (it began inside a request
 * and a new one starts in it). On a listener with an L7 policy such a read is
 * refused: the parse phase routes a read by its last request, so the policy
 * would decide them all by that one. rd_msgs and at_start are the request
 * framer's view of the read (sockproxy_creq_block.h).
 */
static inline int
ka_read_multi(int rd_msgs, int at_start)
{
  return rd_msgs > 1 || (rd_msgs == 1 && !at_start);
}

/*
 * A later request on a listener with an L7 policy, neither an AI-gateway nor
 * an MCP listener: the policy decided it from its head, and no later decision
 * reads its body. A body the gateway would refuse at the model limit or close
 * at the buffer for its size streams to the chosen backend instead.
 */
static inline int
ka_l7_body_streams(int reparse, int policy_on, int ai_gw, int mcp)
{
  return reparse && policy_on && !ai_gw && !mcp;
}

/*
 * Such a body, chunked, cannot end in the buffer when the buffer is full, or
 * when its reads are capped at the routing prefix and no scan is left to find
 * a model in it (a JSON array or scalar).
 */
static inline int
ka_l7_chunked_cannot_end(int buf_full, int prefix_capped, int scanning)
{
  return buf_full || (prefix_capped && !scanning);
}

#endif /* __SOCKPROXY_KA_LEG_H__ */
