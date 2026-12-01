/* SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 2026 LoxiLB Authors
 *
 * sockproxy_tls_hs.h — the frontend TLS handshake budget, why a handshake
 * ended, and the rate limit of its log line. Free of project includes but its
 * OpenSSL-free half (sockproxy_tls_hs_q.h), so the unit
 * (sockproxy_tls_hs_test.c) runs without the proxy object graph.
 */
#ifndef __SOCKPROXY_TLS_HS_H__
#define __SOCKPROXY_TLS_HS_H__

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "sockproxy_tls_hs_q.h"

#ifndef SP_TLS_HS_SYNC_BUDGET_MS
#define SP_TLS_HS_SYNC_BUDGET_MS 1000
#endif

enum sp_tls_hs_end {
  SP_TLS_HS_END_DEADLINE = 0,
  SP_TLS_HS_END_ERROR = 1,
  SP_TLS_HS_END_PEER_CLOSED = 2,
  SP_TLS_HS_END_EVICTED = 3,
  SP_TLS_HS_END_N = 4,
};
#define SP_TLS_HS_DROPS_N 3

static inline const char *
sp_tls_hs_end_name(int end)
{
  switch (end) {
  case SP_TLS_HS_END_DEADLINE:    return "deadline";
  case SP_TLS_HS_END_ERROR:       return "error";
  case SP_TLS_HS_END_PEER_CLOSED: return "peer_closed";
  case SP_TLS_HS_END_EVICTED:     return "evicted";
  default:                        return "unknown";
  }
}

static inline int
sp_tls_hs_remaining_ms(uint64_t start_ms, uint64_t now_ms, uint32_t budget_ms)
{
  uint64_t spent = now_ms > start_ms ? now_ms - start_ms : 0;

  return spent >= budget_ms ? 0 : (int)(budget_ms - spent);
}

static inline int
sp_tls_hs_classify(int ssl_err, int sys_errno, unsigned long queued)
{
  switch (ssl_err) {
  case SSL_ERROR_ZERO_RETURN:
    return SP_TLS_HS_END_PEER_CLOSED;
  case SSL_ERROR_SYSCALL:
    if (queued == 0 &&
        (sys_errno == 0 || sys_errno == ECONNRESET || sys_errno == EPIPE))
      return SP_TLS_HS_END_PEER_CLOSED;
    return SP_TLS_HS_END_ERROR;
  case SSL_ERROR_SSL:
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (ERR_GET_LIB(queued) == ERR_LIB_SSL &&
        ERR_GET_REASON(queued) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
      return SP_TLS_HS_END_PEER_CLOSED;
#endif
    return SP_TLS_HS_END_ERROR;
  default:
    return SP_TLS_HS_END_ERROR;
  }
}

typedef struct sp_tls_hs_logrl {
  _Atomic int64_t last_sec;
  _Atomic uint64_t suppressed;
} sp_tls_hs_logrl_t;

static inline int
sp_tls_hs_log_due(sp_tls_hs_logrl_t *rl, int64_t now_sec, uint64_t *skipped)
{
  int64_t last = atomic_load_explicit(&rl->last_sec, memory_order_relaxed);

  if (last != now_sec &&
      atomic_compare_exchange_strong_explicit(&rl->last_sec, &last, now_sec,
                                              memory_order_relaxed,
                                              memory_order_relaxed)) {
    *skipped = atomic_exchange_explicit(&rl->suppressed, 0, memory_order_relaxed);
    return 1;
  }
  atomic_fetch_add_explicit(&rl->suppressed, 1, memory_order_relaxed);
  return 0;
}

#endif /* __SOCKPROXY_TLS_HS_H__ */
