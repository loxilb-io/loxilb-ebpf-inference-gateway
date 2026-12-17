/* SPDX-License-Identifier: BSD-3-Clause
 *
 * sockproxy_be_pool.h - the shared pool of idle backend connections.
 *
 * A backend connection used to live and die with one client connection. With
 * the pool on, a leg whose client is done with it is parked on its worker and
 * the next request of any client on that worker, routed to the same endpoint
 * of the same pool, takes it in place of a connect.
 *
 * This file is the rule and the table: which leg may be parked, which
 * request may take one, and where parked legs are kept. One table per relay
 * worker; only that worker reads or writes it. Another thread never touches
 * a parked leg: a node carries the leg's generation, so a leg that was ended
 * behind the table's back is dropped at take and at the sweep, not used.
 *
 * Header-only and free of sockproxy.h on purpose, as sockproxy_ka_leg.h is,
 * so the rule can be exercised standalone (test_be_pool.c).
 */
#ifndef __SOCKPROXY_BE_POOL_H__
#define __SOCKPROXY_BE_POOL_H__

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>

#include "sockproxy_ka_leg.h"

#define BEPOOL_IDLE_MS_DEF   1000u   /* LLB_BACKEND_POOL_IDLE_MS, 1..BEPOOL_IDLE_MS_MAX */
#define BEPOOL_IDLE_MS_MAX   600000u
#define BEPOOL_MAX_IDLE_DEF  64u     /* LLB_BACKEND_POOL_MAX_IDLE: per endpoint address, per worker */
#define BEPOOL_MAX_IDLE_MAX  4096u
#define BEPOOL_LEG_REQS      1000u   /* requests a leg carries before it is closed */
#define BEPOOL_SWEEP_MS      100u
#define BEPOOL_BUCKETS       64u

/* Why a leg is not parked or a request does not take one. */
#define BEPOOL_OK      0
#define BEPOOL_OFF     1   /* the switch is off */
#define BEPOOL_WORKER  2   /* not on the relay worker that owns the connection */
#define BEPOOL_KIND    3   /* a rule kind or a leg that is never pooled */
#define BEPOOL_BUSY    4   /* a request or an answer is in progress, or none completed */
#define BEPOOL_NO_KA   5   /* the request or the answer ends its connection */
#define BEPOOL_LEG     6   /* the leg is not idle and clean */
#define BEPOOL_STALE   7   /* its pool left the listener, or its TLS policy was replaced */
#define BEPOOL_BOUND   8   /* requests per leg, or idle legs per endpoint address */
#define BEPOOL_SITE    9   /* the release is not one of the two that park */
#define BEPOOL_REASON  10  /* the keep-alive gate let the leg go for a reason that ends it */

/* Where a client lets its leg go. Every release is BEPOOL_AT_NONE and closes
 * the leg, but the two that say otherwise: the client's own end, and the
 * keep-alive gate when the next request is routed elsewhere. */
#define BEPOOL_AT_NONE        0
#define BEPOOL_AT_CLIENT_END  1
#define BEPOOL_AT_GATE        2

typedef struct {
  int site;        /* BEPOOL_AT_* */
  int ka_reason;   /* gate: ka_leg_reusable()'s reason, KA_LEG_* */
  int ka_radix;    /* gate: prefix routing moves a leg that was otherwise kept */
  int ka_l7;       /* gate: ka_l7_action()'s verdict, KA_L7_* */
  int ka_route;    /* gate: the request is routed to another rule than the leg's, or to none */
} bepool_why_t;

typedef struct {
  int on;
  uint32_t idle_ms;
  uint32_t max_idle;
} bepool_cfg_t;

static inline uint32_t
bepool_cfg_u32(const char *s, uint32_t lo, uint32_t hi, uint32_t def)
{
  char *end = NULL;
  unsigned long v;

  if (!s || s[0] < '0' || s[0] > '9') {
    return def;
  }
  errno = 0;
  v = strtoul(s, &end, 10);
  return (errno || *end || v < lo || v > hi) ? def : (uint32_t)v;
}

/* The three variables as the environment gave them; read once at start. The
 * pool is on when the switch is not set or is exactly 1; every other value
 * that is set, 0 and a word and an empty one, leaves it off. */
static inline void
bepool_cfg_read(bepool_cfg_t *c, const char *on, const char *idle_ms, const char *max_idle)
{
  c->on = !on || (on[0] == '1' && on[1] == '\0');
  c->idle_ms = bepool_cfg_u32(idle_ms, 1, BEPOOL_IDLE_MS_MAX, BEPOOL_IDLE_MS_DEF);
  c->max_idle = bepool_cfg_u32(max_idle, 1, BEPOOL_MAX_IDLE_MAX, BEPOOL_MAX_IDLE_DEF);
}

/* Which of the three was set to a value the reader did not take (bit 0, 1,
 * 2 in the order above): the start-up warning, so that a switch set to a
 * word is not silently off. The switch takes 1 and 0; a refused value of it
 * leaves the pool off. */
static inline int
bepool_cfg_refused(const char *on, const char *idle_ms, const char *max_idle)
{
  int bad = 0;

  if (on && !((on[0] == '0' || on[0] == '1') && on[1] == '\0')) {
    bad |= 1;
  }
  if (idle_ms && !bepool_cfg_u32(idle_ms, 1, BEPOOL_IDLE_MS_MAX, 0)) {
    bad |= 2;
  }
  if (max_idle && !bepool_cfg_u32(max_idle, 1, BEPOOL_MAX_IDLE_MAX, 0)) {
    bad |= 4;
  }
  return bad;
}

/* The pool is a relay worker's: the calling thread is one, and it is the
 * shard the connection is registered on. The listener shard's index is the
 * relay worker count, so it fails the range test. */
static inline int
bepool_worker_ok(int worker, int shard, int n_workers)
{
  return worker >= 0 && worker < n_workers && worker == shard;
}

/* The rule kinds that are pooled: an HTTP/1.1 full-proxy pool over TCP that
 * is none of the others. */
typedef struct {
  uint8_t tcp;         /* the endpoint's protocol is TCP */
  uint8_t pd;          /* pool: pd_disagg_enabled */
  uint8_t epp;         /* pool: epp_mode */
  uint8_t mcp;         /* pool, or the listener's first pool: mcp_stateless */
  uint8_t ppv2;        /* pool: ppv2 */
  uint8_t sockmap;     /* pool: sockmap_en */
  uint8_t l7_policy;   /* listener: l7_policy_on */
  uint8_t client_h2;   /* client: h2_session */
} bepool_kind_t;

static inline int
bepool_kind_ok(const bepool_kind_t *k)
{
  return k->tcp && !k->pd && !k->epp && !k->mcp && !k->ppv2 && !k->sockmap &&
         !k->l7_policy && !k->client_h2;
}

typedef struct {
  int on;
  int worker;          /* notify_worker_id() */
  int client_shard;    /* notify_ent_thr(client fd) */
  int n_workers;       /* proxy_num_workers() */
  bepool_kind_t kind;
  uint8_t creq_not_http;   /* client: its stream is relayed as bytes, not as requests */
  uint8_t cb_not_closed;   /* the endpoint's circuit breaker is on and not closed */
} bepool_take_ctx_t;

static inline int
bepool_may_take(const bepool_take_ctx_t *c)
{
  if (!c->on) {
    return BEPOOL_OFF;
  }
  if (!bepool_worker_ok(c->worker, c->client_shard, c->n_workers)) {
    return BEPOOL_WORKER;
  }
  if (!bepool_kind_ok(&c->kind) || c->creq_not_http) {
    return BEPOOL_KIND;
  }
  /* A breaker that is not closed counts connects: a probe opens its own. */
  return c->cb_not_closed ? BEPOOL_BUSY : BEPOOL_OK;
}

/* A client and its leg at the moment the client lets the leg go, reduced to
 * what decides whether the leg is parked. Every field mirrors one field or
 * call of the proxy, named beside it. */
typedef struct {
  int on;
  bepool_why_t why;           /* as the releasing call site passed it */
  int worker;                 /* notify_worker_id() */
  int leg_shard;              /* notify_ent_thr(leg fd) */
  int n_workers;              /* proxy_num_workers() */
  bepool_kind_t kind;
  /* the client's and the leg's own marks of a kind that is never pooled */
  uint8_t pd_phase;           /* client: pd_phase != PD_PHASE_NONE */
  uint8_t pd_decode_leg;      /* leg: is_pd_decode_backend */
  uint8_t pd_drain_leg;       /* leg: pd_sg_drain */
  uint8_t pp2_sent;           /* leg: connect_pp2_len */
  uint8_t peer_map;           /* leg: peer_map_pair/req/resp installed, pending or verdict */
  uint8_t be_h2;              /* leg: backend_h2_session */
  uint8_t ep_num_set;         /* leg: ep_num != -1 */
  uint8_t learning;           /* leg: needs_session_learning or learn_epv */
  uint8_t multi_leg;          /* client: n_rfd > 1 (one request on several legs) */
  uint8_t framing_v2;         /* pd_framing_v2_on(): the leg carries a response parser */
  /* nothing in progress on the client's two framers */
  uint8_t creq_open;          /* creq_blk.open */
  uint8_t cresp_open;         /* cresp_blk.open */
  uint8_t cresp_in_msg;
  uint8_t cresp_answer_open;
  uint8_t creq_not_http;
  uint8_t creq_framing_lost;
  uint8_t cresp_unframed;
  uint8_t cresp_eof_ended;
  uint8_t upgrade;            /* h1_upgrade_asked */
  uint32_t forwarded;         /* cresp_forwarded */
  uint32_t completed;         /* cresp_completed */
  /* llhttp_should_keep_alive, written only at a message's end: of the last
   * request framed, of the one before it, and of the last answer */
  uint8_t creq_ka;
  uint8_t creq_ka_prev;
  uint8_t cresp_ka;
  /* the leg */
  uint8_t fd_open;            /* fd > 0 */
  uint8_t connect_pending;
  uint8_t cache;              /* cache_count != 0 */
  uint8_t peer_eof;
  uint8_t ssl_err;
  uint8_t read_paused;
  uint8_t defer_close;        /* defer_close_ms != 0 */
  uint8_t eof_held;           /* sp_eof_held() */
  uint8_t rcv_off;            /* leg: rcv_off != 0, bytes read and not relayed */
  uint8_t parsed_off;         /* leg: parsed_off != 0 */
  uint8_t cache_draining;     /* leg: a drain of its queue was left unfinished */
  /* its pool, and the bounds */
  uint8_t pool_unlinked;      /* sp_pool_is_unlinked() */
  uint8_t tls_stale;          /* proxy_leg_tls_stale() */
  uint32_t leg_reqs;          /* requests the leg carried up to its last take */
  uint32_t leg_base;          /* cresp_completed when this client got the leg */
  uint32_t addr_idle;         /* bepool_addr_idle() */
  uint32_t max_idle;
} bepool_park_ctx_t;

/* Whether everything that went out on the leg has been answered. At the
 * client's end no request may be open or owed. At the gate the request being
 * decided is not on this leg: it is the open one, or, once the framer has
 * seen it end, the last one counted; every request before it must have its
 * answer. A read that carries more than the request being decided (its
 * successor's head, or all of it) counts as owed: the leg is closed, as
 * without the pool. */
static inline int
bepool_leg_answered(const bepool_park_ctx_t *c)
{
  uint32_t self, before;

  if (c->why.site != BEPOOL_AT_GATE) {
    return !c->creq_open && c->completed >= 1 && c->completed == c->forwarded;
  }
  self = c->creq_open ? 0 : 1;
  if (c->forwarded < self) {
    return 0;
  }
  before = c->forwarded - self;
  return before >= 1 && before == c->completed;
}

/* The gate parks a leg only when the next request goes elsewhere while the
 * leg itself is sound: another model, or a leg that was otherwise kept and is
 * moved by a prefix route or by the request's own rule (another rule of the
 * listener, or none). An unhealthy endpoint, a replaced TLS policy, a
 * pool that is gone, an unpinned connection and an L7 route end the leg. */
static inline int
bepool_gate_reason_ok(const bepool_why_t *w)
{
  if (w->ka_l7 != KA_L7_AS_TODAY) {
    return 0;
  }
  return w->ka_reason == KA_LEG_MODEL ||
         (w->ka_reason == KA_LEG_KEPT && (w->ka_radix || w->ka_route));
}

/* The requests the leg will have carried once it is parked. */
static inline uint32_t
bepool_leg_reqs_now(const bepool_park_ctx_t *c)
{
  return c->leg_reqs + (c->completed - c->leg_base);
}

static inline int
bepool_may_park(const bepool_park_ctx_t *c)
{
  int ka;

  if (!c->on) {
    return BEPOOL_OFF;
  }
  if (c->why.site != BEPOOL_AT_CLIENT_END && c->why.site != BEPOOL_AT_GATE) {
    return BEPOOL_SITE;
  }
  if (!bepool_worker_ok(c->worker, c->leg_shard, c->n_workers)) {
    return BEPOOL_WORKER;
  }
  if (c->why.site == BEPOOL_AT_GATE && !bepool_gate_reason_ok(&c->why)) {
    return BEPOOL_REASON;
  }
  if (!bepool_kind_ok(&c->kind) || c->pd_phase || c->pd_decode_leg || c->pd_drain_leg ||
      c->pp2_sent || c->peer_map || c->be_h2 || c->ep_num_set || c->learning ||
      c->multi_leg || c->framing_v2) {
    return BEPOOL_KIND;
  }
  if (c->cresp_open || c->cresp_in_msg || c->cresp_answer_open ||
      c->creq_not_http || c->creq_framing_lost || c->cresp_unframed || c->cresp_eof_ended ||
      c->upgrade || !bepool_leg_answered(c)) {
    return BEPOOL_BUSY;
  }
  /* the last request that went out on the leg: at the gate, with the request
   * being decided already counted, that is the one before it */
  ka = (c->why.site == BEPOOL_AT_GATE && !c->creq_open) ? c->creq_ka_prev : c->creq_ka;
  if (!ka || !c->cresp_ka) {
    return BEPOOL_NO_KA;
  }
  if (!c->fd_open || c->connect_pending || c->cache || c->peer_eof || c->ssl_err ||
      c->read_paused || c->defer_close || c->eof_held || c->rcv_off || c->parsed_off ||
      c->cache_draining) {
    return BEPOOL_LEG;
  }
  if (c->pool_unlinked || c->tls_stale) {
    return BEPOOL_STALE;
  }
  if (bepool_leg_reqs_now(c) >= BEPOOL_LEG_REQS || c->addr_idle >= c->max_idle) {
    return BEPOOL_BOUND;
  }
  return BEPOOL_OK;
}

/* The liveness peek of a parked leg, from a non-blocking one-byte MSG_PEEK:
 * only "would block" is a live idle leg. End of stream, a byte nobody asked
 * for and every other error, a reset included, end the leg. */
#define BEPOOL_PEEK_ALIVE  0
#define BEPOOL_PEEK_RETRY  1
#define BEPOOL_PEEK_DEAD   2

static inline int
bepool_peek_class(long rc, int err)
{
  if (rc < 0 && (err == EAGAIN || err == EWOULDBLOCK)) {
    return BEPOOL_PEEK_ALIVE;
  }
  return (rc < 0 && err == EINTR) ? BEPOOL_PEEK_RETRY : BEPOOL_PEEK_DEAD;
}

/* Whether a backend leg that ended under the whole request it was to
 * answer, before any byte of an answer, is answered 502 by the gateway: on
 * an AI-gateway rule, as before the pool; on any other rule for a leg that
 * was taken from the pool, until it is parked again, because the backend may
 * have closed it while it was parked and the client would get a bare close
 * for it. The request is not sent again. */
static inline int
bepool_unanswered_502(int ai_gw, int taken)
{
  return ai_gw || taken;
}

/* A node is the table's word for a leg, not the leg: it is current only
 * while the leg still says it is parked and has the generation it was
 * parked with. */
static inline int
bepool_node_current(uint64_t node_gen, uint64_t leg_gen, int leg_parked)
{
  return leg_parked && node_gen == leg_gen;
}

typedef struct bepool_node {
  struct bepool_node *next;
  void *leg;
  uint64_t gen;        /* the leg's generation when it was parked */
  const void *ment;    /* the listener the leg is listed on */
  const void *pool;
  const void *tls;     /* the backend TLS context, NULL for a plain leg */
  uint64_t park_ms;
} bepool_node_t;

/* One endpoint address: its idle legs, newest first, whichever pool or
 * listener they belong to, and their count, which is what the bound counts. */
typedef struct bepool_addr {
  struct bepool_addr *next;
  uint32_t xip;
  uint16_t xport;
  uint32_t idle;
  bepool_node_t *lifo;
} bepool_addr_t;

typedef struct {
  bepool_addr_t *b[BEPOOL_BUCKETS];
  uint64_t last_sweep_ms;
  _Atomic uint32_t parked;   /* nodes in the lists; written by the owning worker only */
} bepool_tbl_t;

/* The calling worker's table, NULL for a thread that has none. */
static inline bepool_tbl_t *
bepool_tbl_of(bepool_tbl_t *tbls, int n_workers, int worker)
{
  return (tbls && worker >= 0 && worker < n_workers) ? &tbls[worker] : NULL;
}

/* The legs parked now on all workers: the sum of the tables' counts, read by
 * any thread. No list is walked and no node is read. */
static inline uint32_t
bepool_tbls_parked(bepool_tbl_t *tbls, int n_workers)
{
  uint32_t n = 0;

  for (int i = 0; tbls && i < n_workers; i++) {
    n += atomic_load_explicit(&tbls[i].parked, memory_order_relaxed);
  }
  return n;
}

static inline bepool_addr_t *
bepool_addr_find(bepool_tbl_t *t, uint32_t xip, uint16_t xport, int make)
{
  bepool_addr_t **h = &t->b[(xip ^ (xip >> 16) ^ xport) % BEPOOL_BUCKETS];
  bepool_addr_t *a;

  for (a = *h; a; a = a->next) {
    if (a->xip == xip && a->xport == xport) {
      return a;
    }
  }
  if (!make || !(a = calloc(1, sizeof(*a)))) {
    return NULL;
  }
  a->xip = xip;
  a->xport = xport;
  a->next = *h;
  *h = a;
  return a;
}

static inline uint32_t
bepool_addr_idle(bepool_tbl_t *t, uint32_t xip, uint16_t xport)
{
  bepool_addr_t *a = bepool_addr_find(t, xip, xport, 0);

  return a ? a->idle : 0;
}

/* Park a leg. -1 when the address is at its bound or memory is short: the
 * caller closes the leg. */
static inline int
bepool_put(bepool_tbl_t *t, uint32_t max_idle, uint32_t xip, uint16_t xport,
           const void *ment, const void *pool, const void *tls,
           void *leg, uint64_t gen, uint64_t now_ms)
{
  bepool_addr_t *a = bepool_addr_find(t, xip, xport, 1);
  bepool_node_t *n;

  if (!a || a->idle >= max_idle || !(n = calloc(1, sizeof(*n)))) {
    return -1;
  }
  n->leg = leg;
  n->gen = gen;
  n->ment = ment;
  n->pool = pool;
  n->tls = tls;
  n->park_ms = now_ms;
  n->next = a->lifo;
  a->lifo = n;
  a->idle++;
  atomic_fetch_add_explicit(&t->parked, 1, memory_order_relaxed);
  return 0;
}

/* Unlink the newest leg of the address that matches `leg` (when given) or
 * the whole key. Returns the leg, its parked generation in *gen. */
static inline void *
bepool_unlink(bepool_tbl_t *t, uint32_t xip, uint16_t xport, const void *leg,
              const void *ment, const void *pool, const void *tls, uint64_t *gen)
{
  bepool_addr_t *a = bepool_addr_find(t, xip, xport, 0);
  bepool_node_t **pp, *n;
  void *found;

  for (pp = a ? &a->lifo : NULL; pp && (n = *pp); pp = &n->next) {
    if (leg ? n->leg == leg : (n->ment == ment && n->pool == pool && n->tls == tls)) {
      *pp = n->next;
      a->idle--;
      atomic_fetch_sub_explicit(&t->parked, 1, memory_order_relaxed);
      found = n->leg;
      if (gen) {
        *gen = n->gen;
      }
      free(n);
      return found;
    }
  }
  return NULL;
}

/* Take: the newest idle leg of this listener, pool, address and TLS context. */
static inline void *
bepool_get(bepool_tbl_t *t, uint32_t xip, uint16_t xport, const void *ment,
           const void *pool, const void *tls, uint64_t *gen)
{
  return bepool_unlink(t, xip, xport, NULL, ment, pool, tls, gen);
}

/* A parked leg that ends by itself (end of stream, a stray byte) leaves. */
static inline int
bepool_del(bepool_tbl_t *t, uint32_t xip, uint16_t xport, const void *leg)
{
  return bepool_unlink(t, xip, xport, leg, NULL, NULL, NULL, NULL) != NULL;
}

/* Non-zero: this node leaves whatever its age (its leg is no longer current,
 * its pool is unlinked, its TLS policy was replaced). */
typedef int (*bepool_dead_fn)(const bepool_node_t *n, void *arg);
/* The node has left the table; the worker ends the leg if it is current. */
typedef void (*bepool_evict_fn)(void *leg, uint64_t gen, void *arg);

/* The owning worker's sweep, on the table's own clock: -1 when it is not due,
 * else the number of legs it removed. Empty address records go with them. */
static inline int
bepool_sweep(bepool_tbl_t *t, uint32_t idle_ms, uint64_t now_ms,
             bepool_dead_fn dead, bepool_evict_fn evict, void *arg)
{
  int n_out = 0;

  if (now_ms - t->last_sweep_ms < BEPOOL_SWEEP_MS) {
    return -1;
  }
  t->last_sweep_ms = now_ms;
  for (unsigned i = 0; i < BEPOOL_BUCKETS; i++) {
    bepool_addr_t **ap = &t->b[i], *a;

    while ((a = *ap)) {
      bepool_node_t **pp = &a->lifo, *n;

      while ((n = *pp)) {
        if (now_ms - n->park_ms >= idle_ms || (dead && dead(n, arg))) {
          *pp = n->next;
          a->idle--;
          atomic_fetch_sub_explicit(&t->parked, 1, memory_order_relaxed);
          evict(n->leg, n->gen, arg);
          free(n);
          n_out++;
        } else {
          pp = &n->next;
        }
      }
      if (!a->lifo) {
        *ap = a->next;
        free(a);
      } else {
        ap = &a->next;
      }
    }
  }
  return n_out;
}

/* One slot of a pool's endpoints, as the sweep copies it. */
typedef struct {
  uint32_t xip;
  uint16_t xport;
  uint8_t inv;         /* the endpoint is marked inactive */
  uint8_t cb_open;     /* its circuit breaker is on and not closed */
} bepool_slot_t;

/* Whether a pool no longer serves the address of a parked leg. The leg stays
 * while some slot has its address, is active and has its breaker closed:
 * selection may pick that slot and the take is allowed. Otherwise no request
 * takes the leg and the sweep ends it. The match is by address: a pool
 * refreshed in place moves its slots. A count below 0 means that no snapshot
 * of the pool was taken: the leg stays and a later pass decides. */
static inline int
bepool_ep_gone(const bepool_slot_t *s, int n, uint32_t xip, uint16_t xport)
{
  if (n < 0) {
    return 0;
  }
  for (int i = 0; i < n; i++) {
    if (s[i].xip == xip && s[i].xport == xport && !s[i].inv && !s[i].cb_open) {
      return 0;
    }
  }
  return 1;
}

#endif /* __SOCKPROXY_BE_POOL_H__ */
