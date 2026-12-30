/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_held_conn.c - what an HTTP/1.1 client connection does once the pool it
 * was routed to is out of its listener's table (sockproxy_held_conn.h).
 *
 * Five tables:
 *   - the client read: pool unlinked x read begins between requests x read
 *     begins a request x answer owed;
 *   - whether a connection is idle for the 1 Hz pass;
 *   - a connection marked to end: when its owed answers are out;
 *   - the 1 Hz pass: how long the listener has had no pool x idle;
 *   - the 1 Hz pass: when it closes the listener itself.
 *
 * Build (wired into `make test_heldconn`):
 *   gcc -Wall -Wextra -Werror -o test_held_conn test_held_conn.c -I.
 */

#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>

#include "sockproxy_held_conn.h"

static int checks, failures;

#define CHECK(cond, ...) do {                                        \
    checks++;                                                        \
    if (cond) {                                                      \
      printf("ok %d - ", checks); printf(__VA_ARGS__); printf("\n"); \
    } else {                                                         \
      failures++;                                                    \
      printf("FAIL %d - ", checks); printf(__VA_ARGS__);             \
      printf("  (%s:%d)\n", __FILE__, __LINE__);                     \
    }                                                                \
  } while (0)

static const char *
act_str(int a)
{
  switch (a) {
  case SP_HELD_RELAY:   return "relay";
  case SP_HELD_REROUTE: return "reroute";
  case SP_HELD_END:     return "end after the owed answer";
  case SP_HELD_SHUT:    return "end now";
  default:              return "?";
  }
}

static void
test_boundary(void)
{
  static const struct {
    int unlinked, at_start, begun, owed, want;
    const char *what;
  } rows[] = {
    { 0, 0, 0, 0, SP_HELD_RELAY,   "live pool, read inside a request" },
    { 0, 0, 0, 1, SP_HELD_RELAY,   "live pool, read inside a request, answer owed" },
    { 0, 0, 1, 1, SP_HELD_RELAY,   "live pool, read ending a request and beginning the next: relayed as before" },
    { 0, 1, 1, 0, SP_HELD_RELAY,   "live pool, next request: rides the leg as before" },
    { 0, 1, 1, 1, SP_HELD_RELAY,   "live pool, pipelined request: relayed as before" },
    { 1, 0, 0, 0, SP_HELD_RELAY,   "pool gone, body of an upload under way: delivered" },
    { 1, 0, 0, 1, SP_HELD_RELAY,   "pool gone, rest of a request under way, answer owed: delivered" },
    { 1, 0, 1, 0, SP_HELD_SHUT,    "pool gone, read ending a request and beginning the next: nothing relayed, ended now" },
    { 1, 0, 1, 1, SP_HELD_SHUT,    "pool gone, the same with an earlier answer owed: nothing relayed, ended now" },
    { 1, 1, 1, 0, SP_HELD_REROUTE, "pool gone, next request: routed like a first request" },
    { 1, 1, 1, 1, SP_HELD_END,     "pool gone, pipelined request: not relayed, ends after the owed answer" },
    { 1, 1, 0, 0, SP_HELD_REROUTE, "pool gone, next request's first bytes only: routed like a first request" },
  };

  for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    int got = sp_held_boundary(rows[i].unlinked, rows[i].at_start, rows[i].begun, rows[i].owed);

    CHECK(got == rows[i].want, "client read, %s: %s (got %s)", rows[i].what,
          act_str(rows[i].want), act_str(got));
  }
}

static void
test_end_due(void)
{
  CHECK(!sp_held_end_due(0, 1, 5, 5), "not marked: never ended here");
  CHECK(!sp_held_end_due(1, 1, 4, 5), "marked, one answer still owed: kept");
  CHECK(!sp_held_end_due(1, 0, 5, 5), "marked, answer framed but still in the relay cache: kept");
  CHECK(sp_held_end_due(1, 1, 5, 5), "marked, owed answer out: ended");
  CHECK(sp_held_end_due(1, 1, 6, 5), "marked, past the mark: ended");
  CHECK(sp_held_end_due(1, 1, 0u, 0xffffffffu), "marked, counters wrapped past the mark: ended");
  CHECK(!sp_held_end_due(1, 1, 0xfffffffeu, 0xffffffffu), "marked, one owed before the wrap: kept");
}

static void
test_idle(void)
{
  const sp_held_conn_t base = {
    .pool_unlinked = 1, .framed = 1,
  };
  sp_held_conn_t c;

  c = base;
  CHECK(sp_held_conn_idle(&c), "pool gone, a request framed to its end, nothing under way: idle");
  c = base; c.pool_unlinked = 0;
  CHECK(!sp_held_conn_idle(&c), "pool live: not idle");
  c = base; c.framed = 0;
  CHECK(!sp_held_conn_idle(&c), "no request ever framed to its end (raw TCP, or a request still coming): not idle");
  c = base; c.framing_lost = 1;
  CHECK(!sp_held_conn_idle(&c), "the framer gave up since the last request (bytes it cannot follow): not idle");
  c = base; c.req_open = 1;
  CHECK(!sp_held_conn_idle(&c), "a request open: not idle");
  c = base; c.owed = 1;
  CHECK(!sp_held_conn_idle(&c), "an answer owed: not idle");
  c = base; c.stream = 1;
  CHECK(!sp_held_conn_idle(&c), "a stream running: not idle");
  c = base; c.h2 = 1;
  CHECK(!sp_held_conn_idle(&c), "HTTP/2: not idle");
  c = base; c.pd = 1;
  CHECK(!sp_held_conn_idle(&c), "P/D phase: not idle");
  c = base; c.upgrade = 1;
  CHECK(!sp_held_conn_idle(&c), "an upgrade asked for: not idle");
  c = base; c.mcp = 1;
  CHECK(!sp_held_conn_idle(&c), "MCP request in flight: not idle");
}

static void
test_idle_close(void)
{
  const uint64_t t = 100000;

  CHECK(!sp_held_idle_close(0, t, 1), "listener with a pool: idle connection kept");
  CHECK(!sp_held_idle_close(t, t, 1), "listener empty just now: kept");
  CHECK(!sp_held_idle_close(t, t + SP_HELD_EMPTY_MS - 1, 1),
        "listener empty for less than 2 s (a replace's remove and create): kept");
  CHECK(sp_held_idle_close(t, t + SP_HELD_EMPTY_MS, 1), "listener empty for 2 s: idle connection ended");
  CHECK(sp_held_idle_close(t, t + 60000, 1), "listener empty for a minute: idle connection ended");
  CHECK(!sp_held_idle_close(t, t + 60000, 0),
        "listener empty for a minute, connection not idle (request, answer, stream): kept");
  CHECK(!sp_held_idle_close(t + 1, t, 1), "empty time ahead of the clock: kept");
  CHECK(SP_HELD_EMPTY_MS == 2000u, "the bound is 2 s");
}

static void
test_listener_close(void)
{
  const uint64_t t = 100000;
  const int fd = 7;

  CHECK(!sp_held_listener_close(IPPROTO_TCP, fd, 0, t), "listener with a pool: open");
  CHECK(!sp_held_listener_close(IPPROTO_TCP, fd, t, t), "listener empty just now: open");
  CHECK(!sp_held_listener_close(IPPROTO_TCP, fd, t, t + SP_HELD_EMPTY_MS - 1),
        "listener empty for less than 2 s (a replace's remove and create): open");
  CHECK(sp_held_listener_close(IPPROTO_TCP, fd, t, t + SP_HELD_EMPTY_MS), "listener empty for 2 s: closed");
  CHECK(sp_held_listener_close(IPPROTO_TCP, fd, t, t + 60000), "listener empty for a minute: closed");
  CHECK(!sp_held_listener_close(IPPROTO_TCP, fd, t + 1, t), "empty time ahead of the clock: open");
  CHECK(!sp_held_listener_close(IPPROTO_SCTP, fd, t, t + 60000), "SCTP listener empty for a minute: never closed");
  CHECK(!sp_held_listener_close(IPPROTO_TCP, -1, t, t + 60000), "listener closed already: not closed again");
  CHECK(!sp_held_listener_close(IPPROTO_TCP, 0, t, t + 60000), "listener without a socket number: not closed");
}

int
main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  test_boundary();
  test_end_due();
  test_idle();
  test_idle_close();
  test_listener_close();
  printf("%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
