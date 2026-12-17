/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_be_pool.c - the shared pool of idle backend connections: which leg is
 * parked, which request takes one, and the per-worker table that keeps them.
 *
 * The rule lives in sockproxy_be_pool.h and is driven here without a proxy.
 * Every term of the park and of the take predicate has a row of its own: the
 * row starts from a connection that is parked (or a request that takes),
 * changes that one term, and expects the refusal and its reason.
 *
 * Build (wired into `make test_bepool`, plain, ASan + UBSan and TSan):
 *   gcc -Wall -Wextra -Werror -o test_be_pool test_be_pool.c -I. -pthread
 */

#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "sockproxy_be_pool.h"

static int failures = 0;
static int checks   = 0;

static void
expect_int(const char *name, long got, long want)
{
  checks++;
  if (got != want) {
    printf("FAIL %s: want %ld got %ld\n", name, want, got);
    failures++;
  } else {
    printf("ok   %s\n", name);
  }
}

/* ---- the three variables ------------------------------------------------ */

static void
cfg_rows(void)
{
  bepool_cfg_t c;

  bepool_cfg_read(&c, NULL, NULL, NULL);
  expect_int("cfg: unset is on", c.on, 1);
  expect_int("cfg: unset idle time is 1000 ms", c.idle_ms, 1000);
  expect_int("cfg: unset bound is 64", c.max_idle, 64);
  bepool_cfg_read(&c, "1", "250", "8");
  expect_int("cfg: 1 is on", c.on, 1);
  expect_int("cfg: idle time 250", c.idle_ms, 250);
  expect_int("cfg: bound 8", c.max_idle, 8);
  bepool_cfg_read(&c, "0", "0", "0");
  expect_int("cfg: 0 is off", c.on, 0);
  expect_int("cfg: idle time 0 falls back", c.idle_ms, 1000);
  expect_int("cfg: bound 0 falls back", c.max_idle, 64);
  bepool_cfg_read(&c, "", NULL, NULL);
  expect_int("cfg: an empty switch is off", c.on, 0);
  bepool_cfg_read(&c, "true", "abc", "-5");
  expect_int("cfg: a word is off", c.on, 0);
  expect_int("cfg: junk idle time falls back", c.idle_ms, 1000);
  expect_int("cfg: negative bound falls back", c.max_idle, 64);
  bepool_cfg_read(&c, "11", "600001", "4097");
  expect_int("cfg: 11 is off", c.on, 0);
  expect_int("cfg: idle time above its range falls back", c.idle_ms, 1000);
  expect_int("cfg: bound above its range falls back", c.max_idle, 64);
  bepool_cfg_read(&c, "1", "12x", " 9");
  expect_int("cfg: trailing junk falls back", c.idle_ms, 1000);
  expect_int("cfg: leading space falls back", c.max_idle, 64);
  bepool_cfg_read(&c, "1", "600000", "4096");
  expect_int("cfg: idle time at its upper end", c.idle_ms, 600000);
  expect_int("cfg: bound at its upper end", c.max_idle, 4096);
  expect_int("cfg: nothing set, nothing refused", bepool_cfg_refused(NULL, NULL, NULL), 0);
  expect_int("cfg: 1, 250 and 8 are taken", bepool_cfg_refused("1", "250", "8"), 0);
  expect_int("cfg: 0 is taken as off", bepool_cfg_refused("0", NULL, NULL), 0);
  expect_int("cfg: a word for the switch is refused", bepool_cfg_refused("true", NULL, NULL), 1);
  expect_int("cfg: an empty switch is refused", bepool_cfg_refused("", NULL, NULL), 1);
  expect_int("cfg: idle time 0 is refused", bepool_cfg_refused("1", "0", NULL), 2);
  expect_int("cfg: a bound above its range is refused", bepool_cfg_refused("1", "1000", "4097"), 4);
  expect_int("cfg: all three refused", bepool_cfg_refused("on", "1s", "many"), 7);
}

/* ---- take --------------------------------------------------------------- */

#define N_WORKERS 4

static bepool_take_ctx_t
take_base(void)
{
  bepool_take_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.on = 1;
  c.worker = 2;
  c.client_shard = 2;
  c.n_workers = N_WORKERS;
  c.kind.tcp = 1;
  return c;
}

struct kind_row {
  const char *name;
  size_t off;
  uint8_t val;
};

static const struct kind_row kind_rows[] = {
  { "an endpoint that is not TCP",  offsetof(bepool_kind_t, tcp), 0 },
  { "a P/D pool",                   offsetof(bepool_kind_t, pd), 1 },
  { "an EPP pool",                  offsetof(bepool_kind_t, epp), 1 },
  { "an MCP pool",                  offsetof(bepool_kind_t, mcp), 1 },
  { "a PROXY-protocol pool",        offsetof(bepool_kind_t, ppv2), 1 },
  { "a sockmap pool",               offsetof(bepool_kind_t, sockmap), 1 },
  { "a listener with an L7 policy", offsetof(bepool_kind_t, l7_policy), 1 },
  { "an HTTP/2 client",             offsetof(bepool_kind_t, client_h2), 1 },
};

static void
take_rows(void)
{
  bepool_take_ctx_t c = take_base();
  char name[128];

  expect_int("take: a pooled kind on its relay worker", bepool_may_take(&c), BEPOOL_OK);
  c.on = 0;
  expect_int("take: switch off", bepool_may_take(&c), BEPOOL_OFF);
  c = take_base();
  c.worker = -1;
  expect_int("take: a thread that is not a notify worker", bepool_may_take(&c), BEPOOL_WORKER);
  c = take_base();
  c.worker = N_WORKERS;
  c.client_shard = N_WORKERS;
  expect_int("take: the listener shard (index = worker count)", bepool_may_take(&c), BEPOOL_WORKER);
  c = take_base();
  c.worker = N_WORKERS + 3;
  c.client_shard = N_WORKERS + 3;
  expect_int("take: a worker index above the table size", bepool_may_take(&c), BEPOOL_WORKER);
  c = take_base();
  c.client_shard = 1;
  expect_int("take: the client is registered on another shard", bepool_may_take(&c), BEPOOL_WORKER);
  c = take_base();
  c.client_shard = -1;
  expect_int("take: the client is not registered", bepool_may_take(&c), BEPOOL_WORKER);
  c = take_base();
  c.creq_not_http = 1;
  expect_int("take: the client's stream is not HTTP", bepool_may_take(&c), BEPOOL_KIND);
  c = take_base();
  c.cb_not_closed = 1;
  expect_int("take: the endpoint's circuit breaker is not closed", bepool_may_take(&c), BEPOOL_BUSY);
  for (size_t i = 0; i < sizeof(kind_rows) / sizeof(kind_rows[0]); i++) {
    c = take_base();
    ((uint8_t *)&c.kind)[kind_rows[i].off] = kind_rows[i].val;
    snprintf(name, sizeof(name), "take: %s", kind_rows[i].name);
    expect_int(name, bepool_may_take(&c), BEPOOL_KIND);
  }
}

/* ---- park --------------------------------------------------------------- */

static bepool_park_ctx_t
park_base(void)
{
  bepool_park_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.on = 1;
  c.worker = 1;
  c.leg_shard = 1;
  c.n_workers = N_WORKERS;
  c.why.site = BEPOOL_AT_CLIENT_END;
  c.kind.tcp = 1;
  c.forwarded = 1;
  c.completed = 1;
  c.creq_ka = 1;
  c.cresp_ka = 1;
  c.fd_open = 1;
  c.leg_reqs = 0;
  c.leg_base = 0;
  c.addr_idle = 0;
  c.max_idle = 64;
  return c;
}

/* The gate deciding request 4 of a kept connection, whole in its read, the
 * three before it answered on the leg, and naming another model. */
static bepool_park_ctx_t
gate_base(void)
{
  bepool_park_ctx_t c = park_base();

  c.why.site = BEPOOL_AT_GATE;
  c.why.ka_reason = KA_LEG_MODEL;
  c.why.ka_l7 = KA_L7_AS_TODAY;
  c.forwarded = 4;
  c.completed = 3;
  c.creq_ka = 0;        /* the request being decided: not the leg's */
  c.creq_ka_prev = 1;
  return c;
}

struct park_row {
  const char *name;
  size_t off;
  uint8_t val;
  int want;
};

#define P(f) offsetof(bepool_park_ctx_t, f)

static const struct park_row park_rows[] = {
  { "the client is in a P/D phase",                 P(pd_phase), 1, BEPOOL_KIND },
  { "a P/D decode leg",                             P(pd_decode_leg), 1, BEPOOL_KIND },
  { "a P/D drain leg",                              P(pd_drain_leg), 1, BEPOOL_KIND },
  { "a leg that sent a PROXY header",               P(pp2_sent), 1, BEPOOL_KIND },
  { "a sockmap-paired leg",                         P(peer_map), 1, BEPOOL_KIND },
  { "an HTTP/2 backend leg",                        P(be_h2), 1, BEPOOL_KIND },
  { "a leg with an endpoint number (it learned)",   P(ep_num_set), 1, BEPOOL_KIND },
  { "a leg still learning a session",               P(learning), 1, BEPOOL_KIND },
  { "a client with more than one leg",              P(multi_leg), 1, BEPOOL_KIND },
  { "the response parser of framing v2 is on",      P(framing_v2), 1, BEPOOL_KIND },
  { "a request in progress",                        P(creq_open), 1, BEPOOL_BUSY },
  { "an answer block in progress",                  P(cresp_open), 1, BEPOOL_BUSY },
  { "the answer framer inside a message",           P(cresp_in_msg), 1, BEPOOL_BUSY },
  { "an answer open",                               P(cresp_answer_open), 1, BEPOOL_BUSY },
  { "a stream relayed as not HTTP",                 P(creq_not_http), 1, BEPOOL_BUSY },
  { "request framing lost",                         P(creq_framing_lost), 1, BEPOOL_BUSY },
  { "an answer delimited by the backend's close",   P(cresp_unframed), 1, BEPOOL_BUSY },
  { "an answer ended by the backend's close",       P(cresp_eof_ended), 1, BEPOOL_BUSY },
  { "an upgrade was asked",                         P(upgrade), 1, BEPOOL_BUSY },
  { "the request ends its connection",              P(creq_ka), 0, BEPOOL_NO_KA },
  { "the answer ends its connection",               P(cresp_ka), 0, BEPOOL_NO_KA },
  { "the leg's socket is gone",                     P(fd_open), 0, BEPOOL_LEG },
  { "the leg is still connecting",                  P(connect_pending), 1, BEPOOL_LEG },
  { "request bytes are queued for the backend",     P(cache), 1, BEPOOL_LEG },
  { "the leg saw its peer's end of stream",         P(peer_eof), 1, BEPOOL_LEG },
  { "the leg had a TLS error",                      P(ssl_err), 1, BEPOOL_LEG },
  { "the leg's reads are paused",                   P(read_paused), 1, BEPOOL_LEG },
  { "the leg has a deferred close",                 P(defer_close), 1, BEPOOL_LEG },
  { "the client is held past its end of stream",    P(eof_held), 1, BEPOOL_LEG },
  { "bytes read from the leg and not relayed",      P(rcv_off), 1, BEPOOL_LEG },
  { "the leg's parse offset is not at zero",        P(parsed_off), 1, BEPOOL_LEG },
  { "a drain of the leg's queue left unfinished",   P(cache_draining), 1, BEPOOL_LEG },
  { "the pool left the listener",                   P(pool_unlinked), 1, BEPOOL_STALE },
  { "the leg's TLS policy was replaced",            P(tls_stale), 1, BEPOOL_STALE },
};

static void
park_rows_run(void)
{
  bepool_park_ctx_t c = park_base();
  char name[128];

  expect_int("park: an idle leg of a pooled kind on its worker", bepool_may_park(&c), BEPOOL_OK);
  c.on = 0;
  expect_int("park: switch off", bepool_may_park(&c), BEPOOL_OFF);
  c = park_base();
  c.worker = -1;
  expect_int("park: a thread that is not a notify worker", bepool_may_park(&c), BEPOOL_WORKER);
  c = park_base();
  c.worker = N_WORKERS;
  c.leg_shard = N_WORKERS;
  expect_int("park: the listener shard", bepool_may_park(&c), BEPOOL_WORKER);
  c = park_base();
  c.leg_shard = 3;
  expect_int("park: the leg is registered on another shard", bepool_may_park(&c), BEPOOL_WORKER);
  for (size_t i = 0; i < sizeof(kind_rows) / sizeof(kind_rows[0]); i++) {
    c = park_base();
    ((uint8_t *)&c.kind)[kind_rows[i].off] = kind_rows[i].val;
    snprintf(name, sizeof(name), "park: %s", kind_rows[i].name);
    expect_int(name, bepool_may_park(&c), BEPOOL_KIND);
  }
  for (size_t i = 0; i < sizeof(park_rows) / sizeof(park_rows[0]); i++) {
    c = park_base();
    ((uint8_t *)&c)[park_rows[i].off] = park_rows[i].val;
    snprintf(name, sizeof(name), "park: %s", park_rows[i].name);
    expect_int(name, bepool_may_park(&c), park_rows[i].want);
  }
  c = park_base();
  c.forwarded = 0;
  c.completed = 0;
  expect_int("park: no request completed on this connection", bepool_may_park(&c), BEPOOL_BUSY);
  c = park_base();
  c.forwarded = 2;
  expect_int("park: an answer is owed", bepool_may_park(&c), BEPOOL_BUSY);
  c = park_base();
  c.forwarded = 3;
  c.completed = 3;
  expect_int("park: three requests, three answers", bepool_may_park(&c), BEPOOL_OK);
  c = park_base();
  c.leg_reqs = BEPOOL_LEG_REQS - 2;
  expect_int("park: 998 requests before this client and its one", bepool_may_park(&c), BEPOOL_OK);
  c.leg_reqs = BEPOOL_LEG_REQS - 1;
  expect_int("park: 999 requests before this client and its one", bepool_may_park(&c), BEPOOL_BOUND);
  c = park_base();
  c.forwarded = 1005;
  c.completed = 1005;
  c.leg_base = 6;
  expect_int("park: one client, 999 requests on the leg", bepool_may_park(&c), BEPOOL_OK);
  c.leg_base = 5;
  expect_int("park: one client, 1,000 requests on the leg", bepool_may_park(&c), BEPOOL_BOUND);
  c = park_base();
  c.forwarded = 9;
  c.completed = 9;
  c.leg_base = 8;
  c.leg_reqs = 3;
  expect_int("park: the count after this park", bepool_leg_reqs_now(&c), 4);
  c = park_base();
  c.addr_idle = 63;
  expect_int("park: 63 idle legs at the address", bepool_may_park(&c), BEPOOL_OK);
  c.addr_idle = 64;
  expect_int("park: 64 idle legs at the address", bepool_may_park(&c), BEPOOL_BOUND);
}

/* ---- the release site, and the keep-alive gate --------------------------- */

static void
site_rows(void)
{
  static const struct { const char *name; int reason; int radix; int l7; int want; } why[] = {
    { "another model",                           KA_LEG_MODEL,     0, KA_L7_AS_TODAY, BEPOOL_OK },
    { "a prefix route moves a kept leg",         KA_LEG_KEPT,      1, KA_L7_AS_TODAY, BEPOOL_OK },
    { "kept, no prefix move (nothing to park)",  KA_LEG_KEPT,      0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "no leg",                                  KA_LEG_NO_LEG,    0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "the connection is unpinned",              KA_LEG_UNPINNED,  0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "the endpoint is unhealthy",               KA_LEG_UNHEALTHY, 0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "the TLS policy was replaced",             KA_LEG_TLS_CTX,   0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "the pool is gone",                        KA_LEG_POOL_GONE, 0, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "an L7 route names other members",         KA_LEG_KEPT,      0, KA_L7_RELEASE,  BEPOOL_REASON },
    { "an L7 route, and another model",          KA_LEG_MODEL,     0, KA_L7_RELEASE,  BEPOOL_REASON },
    { "an L7 answer",                            KA_LEG_MODEL,     0, KA_L7_ANSWER,   BEPOOL_REASON },
    { "an L7 end",                               KA_LEG_MODEL,     0, KA_L7_END,      BEPOOL_REASON },
    { "a reason this file does not know",        99,               0, KA_L7_AS_TODAY, BEPOOL_REASON },
  };
  /* the request is routed to another rule than the leg's, or to none */
  static const struct { const char *name; int reason; int l7; int want; } route[] = {
    { "routed to another rule",                  KA_LEG_KEPT,      KA_L7_AS_TODAY, BEPOOL_OK },
    { "routed to no rule",                       KA_LEG_KEPT,      KA_L7_AS_TODAY, BEPOOL_OK },
    { "another rule, the endpoint unhealthy",    KA_LEG_UNHEALTHY, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "another rule, the pool is gone",          KA_LEG_POOL_GONE, KA_L7_AS_TODAY, BEPOOL_REASON },
    { "another rule under an L7 route",          KA_LEG_KEPT,      KA_L7_RELEASE,  BEPOOL_REASON },
  };
  bepool_park_ctx_t c;
  char name[128];

  c = park_base();
  c.why.site = BEPOOL_AT_NONE;
  expect_int("site: a release that names no site never parks", bepool_may_park(&c), BEPOOL_SITE);
  memset(&c.why, 0, sizeof(c.why));
  expect_int("site: a zeroed reason is that default", bepool_may_park(&c), BEPOOL_SITE);
  c.why.site = 7;
  expect_int("site: an unknown site never parks", bepool_may_park(&c), BEPOOL_SITE);
  c = gate_base();
  c.why.site = BEPOOL_AT_NONE;
  expect_int("site: the gate's values without the gate's site", bepool_may_park(&c), BEPOOL_SITE);

  for (size_t i = 0; i < sizeof(why) / sizeof(why[0]); i++) {
    c = gate_base();
    c.why.ka_reason = why[i].reason;
    c.why.ka_radix = why[i].radix;
    c.why.ka_l7 = why[i].l7;
    snprintf(name, sizeof(name), "gate reason: %s", why[i].name);
    expect_int(name, bepool_may_park(&c), why[i].want);
  }
  for (size_t i = 0; i < sizeof(route) / sizeof(route[0]); i++) {
    c = gate_base();
    c.why.ka_reason = route[i].reason;
    c.why.ka_l7 = route[i].l7;
    c.why.ka_route = 1;
    snprintf(name, sizeof(name), "gate reason: %s", route[i].name);
    expect_int(name, bepool_may_park(&c), route[i].want);
  }
  c = park_base();
  c.why.ka_reason = KA_LEG_UNHEALTHY;
  c.why.ka_l7 = KA_L7_RELEASE;
  expect_int("gate reason: not read at the client's end", bepool_may_park(&c), BEPOOL_OK);

  /* what the client's counters say at the gate, after the read was framed */
  c = gate_base();
  expect_int("gate: the request whole in its read, the one before answered", bepool_may_park(&c), BEPOOL_OK);
  /* a request routed to another rule: the same counters decide */
  c = gate_base();
  c.why.ka_reason = KA_LEG_KEPT;
  c.why.ka_route = 1;
  expect_int("gate: routed to another rule, the one before answered", bepool_may_park(&c), BEPOOL_OK);
  c.forwarded = 5;
  expect_int("gate: routed to another rule while the one before is owed its answer",
             bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 3;
  c.creq_open = 1;
  c.creq_ka = 1;
  c.creq_ka_prev = 0;
  expect_int("gate: the request's body still arriving", bepool_may_park(&c), BEPOOL_OK);
  c = gate_base();
  c.forwarded = 5;
  expect_int("gate: the request arrived while the one before is owed its answer",
             bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 4;
  c.creq_open = 1;
  c.creq_ka = 1;
  expect_int("gate: the same with the request's body still arriving", bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.creq_open = 1;
  c.creq_ka = 1;
  expect_int("gate: one read with the request and the head of the next (closed, as without the pool)",
             bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 5;
  expect_int("gate: one read with the request and all of the next", bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 4;
  c.completed = 3;
  c.creq_open = 1;
  c.creq_ka = 1;
  expect_int("gate: one read with the end of the request on the leg and the head of the next",
             bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 1;
  c.completed = 0;
  expect_int("gate: the first request of a connection (nothing went out on a leg)",
             bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.forwarded = 0;
  c.completed = 0;
  expect_int("gate: nothing framed and no request open", bepool_may_park(&c), BEPOOL_BUSY);
  c = gate_base();
  c.cresp_in_msg = 1;
  expect_int("gate: an answer in progress", bepool_may_park(&c), BEPOOL_BUSY);

  /* the client's end: the rule of a connection that is going */
  c = park_base();
  c.forwarded = 4;
  c.completed = 3;
  expect_int("client end: the gate's counts are an answer owed", bepool_may_park(&c), BEPOOL_BUSY);
  c = park_base();
  c.creq_open = 1;
  expect_int("client end: a request sent in part", bepool_may_park(&c), BEPOOL_BUSY);

  /* which request's keep-alive is the leg's */
  c = gate_base();
  c.creq_ka = 1;
  c.creq_ka_prev = 0;
  expect_int("keep-alive at the gate, request counted: the one before decides (it ended its connection)",
             bepool_may_park(&c), BEPOOL_NO_KA);
  c = gate_base();
  c.creq_ka = 0;
  c.creq_ka_prev = 1;
  expect_int("keep-alive at the gate, request counted: its own does not", bepool_may_park(&c), BEPOOL_OK);
  c = gate_base();
  c.forwarded = 3;
  c.creq_open = 1;
  c.creq_ka = 0;
  c.creq_ka_prev = 1;
  expect_int("keep-alive at the gate, request open: the last one framed decides",
             bepool_may_park(&c), BEPOOL_NO_KA);
  c = park_base();
  c.creq_ka = 0;
  c.creq_ka_prev = 1;
  expect_int("keep-alive at the client's end: the last one framed decides", bepool_may_park(&c), BEPOOL_NO_KA);
  c = park_base();
  c.creq_ka_prev = 0;
  expect_int("keep-alive at the client's end: the one before does not", bepool_may_park(&c), BEPOOL_OK);
}

/* ---- the peek and the generation --------------------------------------- */

static void
unanswered_rows(void)
{
  expect_int("502: plain rule, leg not taken: no", bepool_unanswered_502(0, 0), 0);
  expect_int("502: plain rule, leg taken: yes", bepool_unanswered_502(0, 1), 1);
  expect_int("502: AI-gateway rule, leg not taken: yes", bepool_unanswered_502(1, 0), 1);
  expect_int("502: AI-gateway rule, leg taken: yes", bepool_unanswered_502(1, 1), 1);
}

static void
peek_rows(void)
{
  expect_int("peek: would block is alive", bepool_peek_class(-1, EAGAIN), BEPOOL_PEEK_ALIVE);
  expect_int("peek: EWOULDBLOCK is alive", bepool_peek_class(-1, EWOULDBLOCK), BEPOOL_PEEK_ALIVE);
  expect_int("peek: EINTR is tried again", bepool_peek_class(-1, EINTR), BEPOOL_PEEK_RETRY);
  expect_int("peek: end of stream ends the leg", bepool_peek_class(0, 0), BEPOOL_PEEK_DEAD);
  expect_int("peek: a byte nobody asked for ends the leg", bepool_peek_class(1, 0), BEPOOL_PEEK_DEAD);
  expect_int("peek: a reset ends the leg", bepool_peek_class(-1, ECONNRESET), BEPOOL_PEEK_DEAD);
  expect_int("peek: any other error ends the leg", bepool_peek_class(-1, ENOTCONN), BEPOOL_PEEK_DEAD);
  expect_int("peek: a byte with a stale EAGAIN ends the leg", bepool_peek_class(1, EAGAIN), BEPOOL_PEEK_DEAD);
  expect_int("node: parked with its generation is current", bepool_node_current(7, 7, 1), 1);
  expect_int("node: a recycled leg (generation moved) is not", bepool_node_current(7, 8, 1), 0);
  expect_int("node: a leg no longer marked parked is not", bepool_node_current(7, 7, 0), 0);
}

/* ---- the table ---------------------------------------------------------- */

static int ment_a, ment_b, pool_a, pool_b, tls_a, tls_b;
static int legs[256];

struct evicted {
  int n;
  void *leg[256];
  uint64_t gen[256];
};

static void
note_evict(void *leg, uint64_t gen, void *arg)
{
  struct evicted *e = arg;

  e->leg[e->n] = leg;
  e->gen[e->n] = gen;
  e->n++;
}

static int
dead_if_pool_b(const bepool_node_t *n, void *arg)
{
  (void)arg;
  return n->pool == &pool_b;
}

#define IP1 0x0a000001u
#define IP2 0x0a000002u

static void
table_rows(void)
{
  bepool_tbl_t tbls[N_WORKERS];
  bepool_tbl_t *t;
  struct evicted ev;
  uint64_t gen = 0;
  int i;

  memset(tbls, 0, sizeof(tbls));
  expect_int("table: a worker's own table", bepool_tbl_of(tbls, N_WORKERS, 2) == &tbls[2], 1);
  expect_int("table: none for a thread that is not a worker", bepool_tbl_of(tbls, N_WORKERS, -1) == NULL, 1);
  expect_int("table: none at the table size", bepool_tbl_of(tbls, N_WORKERS, N_WORKERS) == NULL, 1);
  expect_int("table: none above the table size", bepool_tbl_of(tbls, N_WORKERS, N_WORKERS + 1) == NULL, 1);
  expect_int("table: none before the tables exist", bepool_tbl_of(NULL, N_WORKERS, 0) == NULL, 1);
  t = &tbls[0];

  /* the key */
  expect_int("key: nothing parked, nothing taken",
             bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: park", bepool_put(t, 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[0], 11, 100), 0);
  expect_int("key: another address", bepool_get(t, IP2, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: another port", bepool_get(t, IP1, 81, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: another pool", bepool_get(t, IP1, 80, &ment_a, &pool_b, NULL, &gen) == NULL, 1);
  expect_int("key: another listener", bepool_get(t, IP1, 80, &ment_b, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: a TLS context where the leg has none",
             bepool_get(t, IP1, 80, &ment_a, &pool_a, &tls_a, &gen) == NULL, 1);
  expect_int("key: another worker's table",
             bepool_get(&tbls[1], IP1, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: the whole key takes the leg",
             bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == &legs[0], 1);
  expect_int("key: with the generation it was parked with", (long)gen, 11);
  expect_int("key: taken once", bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: park a TLS leg", bepool_put(t, 64, IP1, 80, &ment_a, &pool_a, &tls_a, &legs[1], 12, 100), 0);
  expect_int("key: another TLS context", bepool_get(t, IP1, 80, &ment_a, &pool_a, &tls_b, &gen) == NULL, 1);
  expect_int("key: no TLS context where the leg has one",
             bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_int("key: its TLS context takes it",
             bepool_get(t, IP1, 80, &ment_a, &pool_a, &tls_a, &gen) == &legs[1], 1);

  /* newest first */
  for (i = 0; i < 3; i++) {
    bepool_put(t, 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[10 + i], 20 + i, 100 + i);
  }
  expect_int("order: the newest leg first", bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == &legs[12], 1);
  expect_int("order: then the one before", bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == &legs[11], 1);
  expect_int("order: the oldest last", bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen) == &legs[10], 1);

  /* the bound is the address's, whichever pool parked */
  for (i = 0; i < 64; i++) {
    if (bepool_put(t, 64, IP1, 80, &ment_a, (i & 1) ? &pool_a : &pool_b, NULL, &legs[100 + i], i, 200)) {
      break;
    }
  }
  expect_int("bound: 64 legs of two pools at one address", i, 64);
  expect_int("bound: the address counts 64", bepool_addr_idle(t, IP1, 80), 64);
  expect_int("bound: the 65th is refused, either pool",
             bepool_put(t, 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[200], 1, 200), -1);
  expect_int("bound: another address is not bound by it",
             bepool_put(t, 64, IP2, 80, &ment_a, &pool_a, NULL, &legs[201], 1, 200), 0);
  expect_int("bound: another worker's table is not bound by it",
             bepool_put(&tbls[1], 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[202], 1, 200), 0);
  expect_int("bound: a lower bound refuses at once",
             bepool_put(t, 1, IP2, 80, &ment_a, &pool_a, NULL, &legs[203], 1, 200), -1);

  /* a leg that ends by itself */
  expect_int("leave: a parked leg leaves by itself", bepool_del(t, IP1, 80, &legs[100]), 1);
  expect_int("leave: once", bepool_del(t, IP1, 80, &legs[100]), 0);
  expect_int("leave: the address counts 63", bepool_addr_idle(t, IP1, 80), 63);
  expect_int("leave: a leg that was never parked", bepool_del(t, IP1, 80, &legs[250]), 0);

  /* the sweep: the table's own clock, the idle time, the dead legs */
  memset(&ev, 0, sizeof(ev));
  t->last_sweep_ms = 200;
  expect_int("sweep: not due before 100 ms", bepool_sweep(t, 1000, 299, NULL, note_evict, &ev), -1);
  expect_int("sweep: due, nothing old enough", bepool_sweep(t, 1000, 300, NULL, note_evict, &ev), 0);
  expect_int("sweep: a leg of pool b leaves whatever its age",
             bepool_sweep(t, 1000, 400, dead_if_pool_b, note_evict, &ev), 31);
  expect_int("sweep: the other legs stay", bepool_addr_idle(t, IP1, 80), 32);
  expect_int("sweep: the other worker's table is untouched", bepool_addr_idle(&tbls[1], IP1, 80), 1);
  ev.n = 0;
  expect_int("sweep: one ms short of the idle time", bepool_sweep(t, 1000, 1199, NULL, note_evict, &ev), 0);
  expect_int("sweep: at the idle time every leg leaves", bepool_sweep(t, 1000, 1300, NULL, note_evict, &ev), 33);
  expect_int("sweep: each handed to the worker once", ev.n, 33);
  expect_int("sweep: the address is empty", bepool_addr_idle(t, IP1, 80), 0);
  expect_int("sweep: its record is gone", bepool_addr_find(t, IP1, 80, 0) == NULL, 1);
  expect_int("sweep: an empty table", bepool_sweep(t, 1000, 2000, NULL, note_evict, &ev), 0);
  ev.n = 0;
  tbls[1].last_sweep_ms = 0;
  expect_int("sweep: the other worker sweeps its own", bepool_sweep(&tbls[1], 1000, 5000, NULL, note_evict, &ev), 1);
  expect_int("sweep: and got its own leg", ev.leg[0] == &legs[202], 1);
  expect_int("sweep: with the generation it was parked with", (long)ev.gen[0], 1);
}

/* ---- the count of parked legs ------------------------------------------- */

static long
nodes_walked(bepool_tbl_t *tbls)
{
  long c = 0;

  for (int w = 0; w < N_WORKERS; w++) {
    for (unsigned i = 0; i < BEPOOL_BUCKETS; i++) {
      for (bepool_addr_t *a = tbls[w].b[i]; a; a = a->next) {
        for (bepool_node_t *n = a->lifo; n; n = n->next) {
          c++;
        }
      }
    }
  }
  return c;
}

/* The sum of the tables' counts is the nodes their lists hold, and that is
 * `want`. */
static void
expect_parked(const char *name, bepool_tbl_t *tbls, long want)
{
  expect_int(name, (long)bepool_tbls_parked(tbls, N_WORKERS), nodes_walked(tbls));
  expect_int("parked: the lists hold what the row says", nodes_walked(tbls), want);
}

static void
parked_rows(void)
{
  bepool_tbl_t tbls[N_WORKERS];
  struct evicted ev;
  uint64_t gen = 0;

  memset(tbls, 0, sizeof(tbls));
  memset(&ev, 0, sizeof(ev));
  expect_parked("parked: nothing parked", tbls, 0);
  bepool_put(&tbls[0], 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[0], 1, 100);
  expect_parked("parked: a put counts", tbls, 1);
  bepool_put(&tbls[2], 64, IP1, 80, &ment_a, &pool_b, NULL, &legs[1], 1, 100);
  expect_parked("parked: a put on another worker's table counts in the sum", tbls, 2);
  expect_int("parked: a put at the bound is refused",
             bepool_put(&tbls[0], 1, IP1, 80, &ment_a, &pool_a, NULL, &legs[2], 1, 100), -1);
  expect_parked("parked: a refused put does not count", tbls, 2);
  expect_int("parked: a take that finds nothing",
             bepool_get(&tbls[1], IP1, 80, &ment_a, &pool_a, NULL, &gen) == NULL, 1);
  expect_parked("parked: a take that finds nothing does not count", tbls, 2);
  expect_int("parked: a take", bepool_get(&tbls[0], IP1, 80, &ment_a, &pool_a, NULL, &gen) == &legs[0], 1);
  expect_parked("parked: a take counts down", tbls, 1);
  for (int i = 0; i < 3; i++) {
    bepool_put(&tbls[1], 64, IP2, 80, &ment_a, &pool_a, NULL, &legs[10 + i], 1, 100);
  }
  expect_parked("parked: three more on a third table", tbls, 4);
  expect_int("parked: the sweep takes three out by idle time",
             bepool_sweep(&tbls[1], 1000, 1100, NULL, note_evict, &ev), 3);
  expect_parked("parked: the sweep counts down by what it took out", tbls, 1);
  bepool_put(&tbls[2], 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[3], 1, 5000);
  expect_parked("parked: one more beside the leg of pool b", tbls, 2);
  expect_int("parked: the sweep takes the leg of pool b out by the rule",
             bepool_sweep(&tbls[2], BEPOOL_IDLE_MS_MAX, 5050, dead_if_pool_b, note_evict, &ev), 1);
  expect_parked("parked: the sweep by the rule counts down", tbls, 1);
  expect_int("parked: a leg that was never parked does not leave", bepool_del(&tbls[2], IP1, 80, &legs[250]), 0);
  expect_parked("parked: and does not count", tbls, 1);
  expect_int("parked: a parked leg leaves by itself", bepool_del(&tbls[2], IP1, 80, &legs[3]), 1);
  expect_parked("parked: and counts down", tbls, 0);
  /* The two address records left empty go with a sweep. */
  (void)bepool_sweep(&tbls[0], 1000, 6000, NULL, note_evict, &ev);
  (void)bepool_sweep(&tbls[2], 1000, 6000, NULL, note_evict, &ev);
}

/* ---- two workers, each on its own table --------------------------------- */

struct worker_arg {
  bepool_tbl_t *tbls;
  int id;
  long taken;
};

static void
drop_evict(void *leg, uint64_t gen, void *arg)
{
  (void)leg;
  (void)gen;
  (void)arg;
}

static void *
worker_main(void *p)
{
  struct worker_arg *w = p;
  bepool_tbl_t *t = bepool_tbl_of(w->tbls, N_WORKERS, w->id);
  uint64_t gen;

  for (int i = 0; i < 20000; i++) {
    bepool_put(t, 64, IP1, 80, &ment_a, &pool_a, NULL, &legs[w->id], (uint64_t)i, (uint64_t)i);
    if (i % 3 == 0 && bepool_get(t, IP1, 80, &ment_a, &pool_a, NULL, &gen)) {
      w->taken++;
    }
    bepool_sweep(t, 50, (uint64_t)i, NULL, drop_evict, NULL);
  }
  bepool_sweep(t, 0, 1u << 30, NULL, drop_evict, NULL);
  return NULL;
}

static void
worker_rows(void)
{
  bepool_tbl_t tbls[N_WORKERS];
  struct worker_arg w[N_WORKERS];
  pthread_t th[N_WORKERS];

  memset(tbls, 0, sizeof(tbls));
  for (int i = 0; i < N_WORKERS; i++) {
    w[i].tbls = tbls;
    w[i].id = i;
    w[i].taken = 0;
    pthread_create(&th[i], NULL, worker_main, &w[i]);
  }
  for (int i = 0; i < N_WORKERS; i++) {
    pthread_join(th[i], NULL);
    expect_int("workers: each took from its own table", w[i].taken > 0, 1);
    expect_int("workers: and left it empty", bepool_addr_find(&tbls[i], IP1, 80, 0) == NULL, 1);
  }
}

/* ---- an endpoint the pool no longer serves ------------------------------ */

static void
ep_rows(void)
{
  static const bepool_slot_t two[] = { { IP1, 80, 0, 0 }, { IP2, 80, 0, 0 } };
  static const bepool_slot_t down[] = { { IP1, 80, 1, 0 }, { IP2, 80, 0, 0 } };
  static const bepool_slot_t twice[] = { { IP1, 80, 1, 0 }, { IP1, 80, 0, 0 } };
  static const bepool_slot_t twice_down[] = { { IP1, 80, 1, 0 }, { IP1, 80, 1, 0 } };
  static const bepool_slot_t open0[] = { { IP1, 80, 0, 1 }, { IP2, 80, 0, 0 } };
  static const bepool_slot_t open1[] = { { IP1, 80, 0, 0 }, { IP2, 80, 0, 1 } };
  static const bepool_slot_t twice_open0[] = { { IP1, 80, 1, 1 }, { IP1, 80, 0, 0 } };
  static const bepool_slot_t twin_open0[] = { { IP1, 80, 0, 1 }, { IP1, 80, 0, 0 } };

  expect_int("ep: an active slot has the address: stays", bepool_ep_gone(two, 2, IP1, 80), 0);
  expect_int("ep: no slot has the address: goes", bepool_ep_gone(two, 2, 0x0a000003u, 80), 1);
  expect_int("ep: the address at another port is another endpoint: goes", bepool_ep_gone(two, 2, IP1, 81), 1);
  expect_int("ep: its slot is inactive: goes", bepool_ep_gone(down, 2, IP1, 80), 1);
  expect_int("ep: two slots, one active: stays", bepool_ep_gone(twice, 2, IP1, 80), 0);
  expect_int("ep: two slots, both inactive: goes", bepool_ep_gone(twice_down, 2, IP1, 80), 1);
  expect_int("ep: its breaker is not closed: goes", bepool_ep_gone(open0, 2, IP1, 80), 1);
  expect_int("ep: another endpoint's breaker is not closed: stays", bepool_ep_gone(open1, 2, IP1, 80), 0);
  expect_int("ep: the breaker of an inactive slot does not count: stays",
             bepool_ep_gone(twice_open0, 2, IP1, 80), 0);
  expect_int("ep: a pool with no endpoints: goes", bepool_ep_gone(two, 0, IP1, 80), 1);
  expect_int("ep: a slot past the count is not read: goes", bepool_ep_gone(two, 1, IP2, 80), 1);
  expect_int("ep: two active slots, one breaker not closed: stays", bepool_ep_gone(twin_open0, 2, IP1, 80), 0);
  expect_int("ep: no snapshot: stays", bepool_ep_gone(two, -1, IP1, 80), 0);
}

int
main(void)
{
  cfg_rows();
  take_rows();
  park_rows_run();
  site_rows();
  peek_rows();
  unanswered_rows();
  table_rows();
  parked_rows();
  worker_rows();
  ep_rows();
  printf("%d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
