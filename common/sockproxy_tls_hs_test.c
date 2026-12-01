/* SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 2026 LoxiLB Authors
 *
 * sockproxy_tls_hs_test.c — the frontend TLS handshake budget and why a
 * handshake ended (sockproxy_tls_hs.h).
 *
 *   T1  the budget is wall-clock time from accept: the time left falls with
 *       the clock and is never negative; a clock read before the start
 *       leaves the whole budget.
 *   T2  the end reasons: a peer that closed (close_notify, a reset, an EOF
 *       OpenSSL reports as an error) is not counted as an error; a protocol
 *       failure is; a reason from another library is not mistaken for the
 *       EOF reason.
 *   T3  the same, from a real SSL_accept over a socketpair: the client
 *       closes before its ClientHello, and the client sends bytes that are
 *       not TLS. Pins the mapping to how the linked OpenSSL reports them.
 *   T4  the log rate limit: one line per second per reason, carrying how
 *       many were held back in between.
 *   T5  (threads, built with TSan too) several threads ending handshakes in
 *       the same second: exactly one logs, and every other one is counted
 *       as held back.
 *   T6  the token that decides how a handshake ends: taken once; never by a
 *       taker that presents another generation, so a shell that moved on to
 *       its next connection is not taken for its previous one; a fresh
 *       shell's generation 0 still makes a token (1).
 *   T7  (threads, TSan too) the worker, the health pass and the evictor
 *       taking the same tokens at once: exactly one wins each.
 *   T8  the pending queue: FIFO order, a leg removed twice is removed once,
 *       and at the bound the evictor drops the legs whose end is already
 *       decided and takes the oldest one still waiting, so the queue never
 *       holds more than the bound.
 *   T9  the settings: LLB_TLS_HS_MAX_PENDING (0, negative, garbage: the
 *       default; a value past the limit: the limit) and LLB_TLS_HS_SYNC.
 *
 * Build + run: make test_tlshs (ASan + UBSan, then TSan).
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sockproxy_tls_hs.h"

static int g_failures = 0;

#define CHECK(cond, what)                                                     \
  do {                                                                        \
    if (cond) {                                                               \
      printf("  ok   %s\n", what);                                            \
    } else {                                                                  \
      printf("  FAIL %s (%s:%d)\n", what, __FILE__, __LINE__);                \
      g_failures++;                                                           \
    }                                                                         \
  } while (0)

static void
t1_budget(void)
{
  printf("T1 budget\n");
  CHECK(sp_tls_hs_remaining_ms(1000, 1000, 1000) == 1000, "nothing spent: the whole budget");
  CHECK(sp_tls_hs_remaining_ms(1000, 1250, 1000) == 750, "250 ms spent: 750 left");
  CHECK(sp_tls_hs_remaining_ms(1000, 1999, 1000) == 1, "999 ms spent: 1 left");
  CHECK(sp_tls_hs_remaining_ms(1000, 2000, 1000) == 0, "budget spent: 0");
  CHECK(sp_tls_hs_remaining_ms(1000, 9000, 1000) == 0, "far past the budget: 0, not negative");
  CHECK(sp_tls_hs_remaining_ms(1000, 900, 1000) == 1000, "a clock read before the start: the whole budget");
  CHECK(SP_TLS_HS_SYNC_BUDGET_MS == 1000, "the listener-shard budget is 1 s");
}

static void
t2_classify(void)
{
  unsigned long eof = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);
  unsigned long wrong = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_WRONG_VERSION_NUMBER);
  unsigned long other_lib = ERR_PACK(ERR_LIB_SYS, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);

  printf("T2 end reasons\n");
  CHECK(sp_tls_hs_classify(SSL_ERROR_ZERO_RETURN, 0, 0) == SP_TLS_HS_END_PEER_CLOSED,
        "close_notify: peer closed");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SYSCALL, 0, 0) == SP_TLS_HS_END_PEER_CLOSED,
        "EOF with no errno: peer closed");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SYSCALL, ECONNRESET, 0) == SP_TLS_HS_END_PEER_CLOSED,
        "connection reset: peer closed");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SYSCALL, EPIPE, 0) == SP_TLS_HS_END_PEER_CLOSED,
        "broken pipe: peer closed");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SYSCALL, ENOMEM, 0) == SP_TLS_HS_END_ERROR,
        "another errno: error");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SYSCALL, 0, wrong) == SP_TLS_HS_END_ERROR,
        "a syscall failure with a queued error: error");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SSL, 0, eof) == SP_TLS_HS_END_PEER_CLOSED,
        "unexpected EOF while reading: peer closed");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SSL, 0, wrong) == SP_TLS_HS_END_ERROR,
        "wrong version number: error");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SSL, 0, other_lib) == SP_TLS_HS_END_ERROR,
        "the EOF reason code from another library: error");
  CHECK(sp_tls_hs_classify(SSL_ERROR_SSL, 0, 0) == SP_TLS_HS_END_ERROR,
        "an SSL error with nothing queued: error");
  CHECK(sp_tls_hs_classify(SSL_ERROR_WANT_X509_LOOKUP, 0, 0) == SP_TLS_HS_END_ERROR,
        "a callback asking to retry: error");
  CHECK(strcmp(sp_tls_hs_end_name(SP_TLS_HS_END_DEADLINE), "deadline") == 0 &&
        strcmp(sp_tls_hs_end_name(SP_TLS_HS_END_ERROR), "error") == 0 &&
        strcmp(sp_tls_hs_end_name(SP_TLS_HS_END_PEER_CLOSED), "peer_closed") == 0 &&
        strcmp(sp_tls_hs_end_name(SP_TLS_HS_END_EVICTED), "evicted") == 0,
        "the reason names are the metric labels");
  CHECK(SP_TLS_HS_DROPS_N == 3 && SP_TLS_HS_END_EVICTED == SP_TLS_HS_DROPS_N,
        "evicted is counted apart from the three drops of the snapshot array");
}

/* One SSL_accept on the server end of a socketpair, after the client end
 * did `client` to it. Returns the end reason, or -1 when the handshake
 * did not fail the way the case needs. */
static int
real_accept(SSL_CTX *ctx, const void *bytes, size_t len)
{
  int sv[2];
  SSL *ssl;
  int rc, err, sys_errno, end;
  unsigned long queued;

  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    return -1;
  }
  if (len > 0 && write(sv[1], bytes, len) != (ssize_t)len) {
    close(sv[0]);
    close(sv[1]);
    return -1;
  }
  close(sv[1]);   /* the client is gone after what it sent */

  ssl = SSL_new(ctx);
  SSL_set_fd(ssl, sv[0]);
  ERR_clear_error();
  errno = 0;
  rc = SSL_accept(ssl);
  sys_errno = errno;
  err = SSL_get_error(ssl, rc);
  queued = ERR_peek_error();
  end = rc > 0 ? -1 : sp_tls_hs_classify(err, sys_errno, queued);
  ERR_clear_error();
  SSL_free(ssl);
  close(sv[0]);
  return end;
}

static void
t3_real_openssl(void)
{
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  static const char not_tls[] = "GET / HTTP/1.1\r\nHost: example\r\n\r\n";

  printf("T3 a real SSL_accept (%s)\n", OpenSSL_version(OPENSSL_VERSION));
  CHECK(ctx != NULL, "server context");
  if (!ctx) {
    return;
  }
  CHECK(real_accept(ctx, NULL, 0) == SP_TLS_HS_END_PEER_CLOSED,
        "the client closes before its ClientHello: peer closed");
  CHECK(real_accept(ctx, "\x16\x03\x01", 3) == SP_TLS_HS_END_PEER_CLOSED,
        "the client closes inside its first record: peer closed");
  CHECK(real_accept(ctx, not_tls, sizeof(not_tls) - 1) == SP_TLS_HS_END_ERROR,
        "plain HTTP on the TLS port: error");
  CHECK(ERR_peek_error() == 0, "the error queue is left empty");
  SSL_CTX_free(ctx);
}

static void
t4_rate_limit(void)
{
  sp_tls_hs_logrl_t rl = { 0 };
  uint64_t skipped = 99;

  printf("T4 log rate limit\n");
  CHECK(sp_tls_hs_log_due(&rl, 100, &skipped) == 1 && skipped == 0,
        "the first end logs, nothing held back");
  CHECK(sp_tls_hs_log_due(&rl, 100, &skipped) == 0, "a second one in the same second is held back");
  CHECK(sp_tls_hs_log_due(&rl, 100, &skipped) == 0, "and a third");
  CHECK(sp_tls_hs_log_due(&rl, 101, &skipped) == 1 && skipped == 2,
        "the next second logs and carries the 2 held back");
  CHECK(sp_tls_hs_log_due(&rl, 101, &skipped) == 0, "then holds back again");
  CHECK(sp_tls_hs_log_due(&rl, 105, &skipped) == 1 && skipped == 1,
        "a later second carries the 1 held back");
}

#define T5_THREADS 8
#define T5_CALLS 2000

static sp_tls_hs_logrl_t t5_rl;
static _Atomic uint64_t t5_due;
static _Atomic uint64_t t5_skipped_reported;

static void *
t5_worker(void *arg)
{
  (void)arg;
  for (int i = 0; i < T5_CALLS; i++) {
    uint64_t skipped = 0;
    if (sp_tls_hs_log_due(&t5_rl, 500, &skipped)) {
      atomic_fetch_add(&t5_due, 1);
      atomic_fetch_add(&t5_skipped_reported, skipped);
    }
  }
  return NULL;
}

static void
t5_threads(void)
{
  pthread_t th[T5_THREADS];
  uint64_t skipped = 0;

  printf("T5 threads in one second\n");
  for (int i = 0; i < T5_THREADS; i++) {
    pthread_create(&th[i], NULL, t5_worker, NULL);
  }
  for (int i = 0; i < T5_THREADS; i++) {
    pthread_join(th[i], NULL);
  }
  CHECK(atomic_load(&t5_due) == 1, "exactly one line in the second");
  CHECK(sp_tls_hs_log_due(&t5_rl, 501, &skipped) == 1 &&
        skipped == (uint64_t)T5_THREADS * T5_CALLS - 1,
        "the next line carries every one held back");
}

static void
t6_token(void)
{
  _Atomic uint64_t tok = 0;

  printf("T6 token\n");
  sp_tls_hs_tok_set(&tok, 0);
  CHECK(atomic_load(&tok) == 1, "a fresh shell (generation 0) holds token 1");
  CHECK(sp_tls_hs_tok_held(&tok, 0), "held for its generation");
  CHECK(!sp_tls_hs_tok_take(&tok, 7), "another generation does not take it");
  CHECK(atomic_load(&tok) == 1, "and leaves it");
  CHECK(sp_tls_hs_tok_take(&tok, 0), "its generation takes it");
  CHECK(!sp_tls_hs_tok_take(&tok, 0), "once");
  CHECK(!sp_tls_hs_tok_held(&tok, 0), "then it is gone");
  /* The shell is reused: the next connection has generation 1. */
  sp_tls_hs_tok_set(&tok, 1);
  CHECK(!sp_tls_hs_tok_take(&tok, 0), "the previous connection's taker cannot take the next one's");
  CHECK(sp_tls_hs_tok_take(&tok, 1), "the next connection's own taker can");
}

#define T7_TOKENS 20000
#define T7_TAKERS 3

static _Atomic uint64_t t7_tok[T7_TOKENS];
static _Atomic uint64_t t7_wins[T7_TOKENS];

static void *
t7_taker(void *arg)
{
  (void)arg;
  for (int i = 0; i < T7_TOKENS; i++) {
    if (sp_tls_hs_tok_take(&t7_tok[i], (uint64_t)i)) {
      atomic_fetch_add(&t7_wins[i], 1);
    }
  }
  return NULL;
}

static void
t7_race(void)
{
  pthread_t th[T7_TAKERS];
  int once = 1;

  printf("T7 takers racing\n");
  for (int i = 0; i < T7_TOKENS; i++) {
    sp_tls_hs_tok_set(&t7_tok[i], (uint64_t)i);
  }
  for (int i = 0; i < T7_TAKERS; i++) {
    pthread_create(&th[i], NULL, t7_taker, NULL);
  }
  for (int i = 0; i < T7_TAKERS; i++) {
    pthread_join(th[i], NULL);
  }
  for (int i = 0; i < T7_TOKENS; i++) {
    once = once && atomic_load(&t7_wins[i]) == 1;
  }
  CHECK(once, "every token taken exactly once");
}

struct t8_leg {
  sp_tls_hs_link_t link;
  _Atomic uint64_t tok;
  uint64_t gen;
  int id;
};

static int
t8_take(sp_tls_hs_link_t *l, void *ctx)
{
  struct t8_leg *g = (struct t8_leg *)((char *)l - offsetof(struct t8_leg, link));

  (void)ctx;
  return sp_tls_hs_tok_take(&g->tok, g->gen);
}

static int
t8_id(sp_tls_hs_link_t *l)
{
  return l ? ((struct t8_leg *)((char *)l - offsetof(struct t8_leg, link)))->id : -1;
}

static void
t8_reset(struct t8_leg *g, int n)
{
  memset(g, 0, sizeof(*g) * (size_t)n);
  for (int i = 0; i < n; i++) {
    g[i].id = i;
    g[i].gen = 10 + (uint64_t)i;
    sp_tls_hs_tok_set(&g[i].tok, g[i].gen);
  }
}

static void
t8_queue(void)
{
  sp_tls_hs_q_t q = SP_TLS_HS_Q_INIT(q);
  struct t8_leg g[6];
  sp_tls_hs_link_t *v;
  int over = 0;

  printf("T8 pending queue\n");
  t8_reset(g, 6);
  for (int i = 0; i < 4; i++) {
    sp_tls_hs_q_push_locked(&q, &g[i].link);
  }
  sp_tls_hs_q_push_locked(&q, &g[0].link);
  CHECK(q.n == 4, "four waiting; pushing a listed leg again adds nothing");
  CHECK(t8_id(q.head.next) == 0 && t8_id(q.head.prev) == 3, "oldest first, newest last");
  sp_tls_hs_q_del_locked(&q, &g[2].link);
  sp_tls_hs_q_del_locked(&q, &g[2].link);
  CHECK(q.n == 3 && !g[2].link.listed, "a leg removed twice is removed once");
  CHECK(t8_id(q.head.next->next) == 1 && t8_id(q.head.next->next->next) == 3,
        "the others keep their order");

  v = sp_tls_hs_q_evict_locked(&q, 4, t8_take, NULL);
  CHECK(v == NULL && q.n == 3, "under the bound nothing is evicted");

  /* Leg 0, the oldest, has ended elsewhere: dropping it makes the room. */
  sp_tls_hs_tok_take(&g[0].tok, g[0].gen);
  v = sp_tls_hs_q_evict_locked(&q, 3, t8_take, NULL);
  CHECK(v == NULL && q.n == 2 && !g[0].link.listed && g[1].link.listed,
        "at the bound, a decided leg at the head is dropped and nothing waiting is cut");

  v = sp_tls_hs_q_evict_locked(&q, 2, t8_take, NULL);
  CHECK(t8_id(v) == 1 && q.n == 1 && !g[1].link.listed,
        "at the bound with every leg waiting, the oldest is evicted");
  CHECK(!sp_tls_hs_tok_held(&g[1].tok, g[1].gen), "and its token is taken");

  /* [3 4 5], 3 and 4 decided: both dropped, then 5 evicted. */
  sp_tls_hs_q_push_locked(&q, &g[4].link);
  sp_tls_hs_q_push_locked(&q, &g[5].link);
  sp_tls_hs_tok_take(&g[3].tok, g[3].gen);
  sp_tls_hs_tok_take(&g[4].tok, g[4].gen);
  v = sp_tls_hs_q_evict_locked(&q, 1, t8_take, NULL);
  CHECK(t8_id(v) == 5 && q.n == 0, "decided legs are dropped until a waiting one is evicted");

  /* [0 1], both decided: dropped, nothing evicted. */
  t8_reset(g, 6);
  sp_tls_hs_q_push_locked(&q, &g[0].link);
  sp_tls_hs_q_push_locked(&q, &g[1].link);
  sp_tls_hs_tok_take(&g[0].tok, g[0].gen);
  sp_tls_hs_tok_take(&g[1].tok, g[1].gen);
  v = sp_tls_hs_q_evict_locked(&q, 1, t8_take, NULL);
  CHECK(v == NULL && q.n == 0 && q.head.next == &q.head,
        "every leg decided: all dropped, none evicted, the queue empty");

  t8_reset(g, 6);
  for (int i = 0; i < 6; i++) {
    sp_tls_hs_q_evict_locked(&q, 3, t8_take, NULL);
    sp_tls_hs_q_push_locked(&q, &g[i].link);
    over = over || q.n > 3;
  }
  CHECK(!over && q.n == 3 && t8_id(q.head.next) == 3 && t8_id(q.head.prev) == 5,
        "six through a bound of three: never more than three, the newest three kept");
  CHECK(!sp_tls_hs_tok_held(&g[0].tok, g[0].gen) && !sp_tls_hs_tok_held(&g[2].tok, g[2].gen) &&
        sp_tls_hs_tok_held(&g[3].tok, g[3].gen),
        "the three evicted lost their tokens, the kept ones did not");
}

static void
t9_settings(void)
{
  char big[32];

  printf("T9 settings\n");
  snprintf(big, sizeof(big), "%u", SP_TLS_HS_MAX_PENDING_LIMIT + 1);
  CHECK(sp_tls_hs_resolve_max(NULL) == SP_TLS_HS_MAX_PENDING_DEFAULT, "unset: the default");
  CHECK(sp_tls_hs_resolve_max("") == SP_TLS_HS_MAX_PENDING_DEFAULT, "empty: the default");
  CHECK(sp_tls_hs_resolve_max("0") == SP_TLS_HS_MAX_PENDING_DEFAULT, "0: the default, never unbounded");
  CHECK(sp_tls_hs_resolve_max("-5") == SP_TLS_HS_MAX_PENDING_DEFAULT, "negative: the default");
  CHECK(sp_tls_hs_resolve_max("12x") == SP_TLS_HS_MAX_PENDING_DEFAULT, "garbage: the default");
  CHECK(sp_tls_hs_resolve_max("256") == 256, "a value is taken as given");
  CHECK(sp_tls_hs_resolve_max(big) == SP_TLS_HS_MAX_PENDING_LIMIT, "past the limit: the limit");
  CHECK(sp_tls_hs_resolve_sync("1") && !sp_tls_hs_resolve_sync("0") &&
        !sp_tls_hs_resolve_sync(NULL) && !sp_tls_hs_resolve_sync("yes"),
        "LLB_TLS_HS_SYNC is on only for 1");
}

int
main(void)
{
  /* An alert written to a client that is gone must not end the run. */
  signal(SIGPIPE, SIG_IGN);
  t1_budget();
  t2_classify();
  t3_real_openssl();
  t4_rate_limit();
  t5_threads();
  t6_token();
  t7_race();
  t8_queue();
  t9_settings();
  if (g_failures) {
    printf("FAILED: %d\n", g_failures);
    return 1;
  }
  printf("PASS\n");
  return 0;
}
