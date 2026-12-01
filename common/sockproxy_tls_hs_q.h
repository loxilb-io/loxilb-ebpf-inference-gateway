/* SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 2026 LoxiLB Authors
 *
 * sockproxy_tls_hs_q.h — frontend TLS handshakes in progress: the token that
 * decides how one ends, and the queue that bounds how many wait. Free of
 * OpenSSL and of project includes, so sockproxy.h can embed it in the
 * connection shell and the unit (sockproxy_tls_hs_test.c) can run it alone.
 */
#ifndef __SOCKPROXY_TLS_HS_Q_H__
#define __SOCKPROXY_TLS_HS_Q_H__

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef SP_TLS_HS_MAX_PENDING_DEFAULT
#define SP_TLS_HS_MAX_PENDING_DEFAULT 1024
#endif
#define SP_TLS_HS_MAX_PENDING_LIMIT (1u << 20)

static inline void
sp_tls_hs_tok_set(_Atomic uint64_t *tok, uint64_t gen)
{
  atomic_store_explicit(tok, gen + 1, memory_order_release);
}

static inline int
sp_tls_hs_tok_take(_Atomic uint64_t *tok, uint64_t gen)
{
  uint64_t want = gen + 1;

  return atomic_compare_exchange_strong_explicit(tok, &want, 0,
                                                 memory_order_acq_rel,
                                                 memory_order_acquire);
}

static inline int
sp_tls_hs_tok_held(_Atomic uint64_t *tok, uint64_t gen)
{
  return atomic_load_explicit(tok, memory_order_acquire) == gen + 1;
}

typedef struct sp_tls_hs_link {
  struct sp_tls_hs_link *prev;
  struct sp_tls_hs_link *next;
  uint8_t listed;
} sp_tls_hs_link_t;

typedef struct sp_tls_hs_q {
  pthread_mutex_t lock;
  sp_tls_hs_link_t head;
  uint32_t n;
} sp_tls_hs_q_t;

#define SP_TLS_HS_Q_INIT(q) { PTHREAD_MUTEX_INITIALIZER, { &(q).head, &(q).head, 0 }, 0 }

static inline void
sp_tls_hs_q_push_locked(sp_tls_hs_q_t *q, sp_tls_hs_link_t *l)
{
  if (l->listed)
    return;
  l->prev = q->head.prev;
  l->next = &q->head;
  q->head.prev->next = l;
  q->head.prev = l;
  l->listed = 1;
  q->n++;
}

static inline void
sp_tls_hs_q_del_locked(sp_tls_hs_q_t *q, sp_tls_hs_link_t *l)
{
  if (!l->listed)
    return;
  l->prev->next = l->next;
  l->next->prev = l->prev;
  l->prev = NULL;
  l->next = NULL;
  l->listed = 0;
  q->n--;
}

static inline sp_tls_hs_link_t *
sp_tls_hs_q_evict_locked(sp_tls_hs_q_t *q, uint32_t cap,
                         int (*take)(sp_tls_hs_link_t *l, void *ctx), void *ctx)
{
  while (q->n >= cap && q->head.next != &q->head) {
    sp_tls_hs_link_t *l = q->head.next;

    sp_tls_hs_q_del_locked(q, l);
    if (take(l, ctx))
      return l;
  }
  return NULL;
}

static inline uint32_t
sp_tls_hs_resolve_max(const char *env)
{
  char *end = NULL;
  long v;

  if (!env || !*env)
    return SP_TLS_HS_MAX_PENDING_DEFAULT;
  v = strtol(env, &end, 10);
  if (!end || *end != '\0' || v <= 0)
    return SP_TLS_HS_MAX_PENDING_DEFAULT;
  if ((unsigned long)v > SP_TLS_HS_MAX_PENDING_LIMIT)
    return SP_TLS_HS_MAX_PENDING_LIMIT;
  return (uint32_t)v;
}

static inline int
sp_tls_hs_resolve_sync(const char *env)
{
  return env && strcmp(env, "1") == 0;
}

#endif /* __SOCKPROXY_TLS_HS_Q_H__ */
