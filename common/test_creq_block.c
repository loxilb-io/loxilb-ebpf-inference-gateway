/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_creq_block.c - a request's header block is edited once, and a body
 * read is never edited.
 *
 * The relay path used to treat any client read that held a blank line as a
 * header block: it stripped "header" lines from it and spliced the forwarded
 * identity in. A body may hold a blank line (JSON written with CRLF line
 * ends, the last chunk of a chunked body, any text), so body bytes were
 * removed and a header line was written into them. The relay path now asks
 * the request framer where the read stands (sockproxy_creq_block.h), strips
 * only a read that opens a request, and injects nothing.
 *
 * This unit drives the real llhttp request framer over reads cut the way a
 * socket cuts them, and applies the same header edits the gateway applies
 * (sockproxy_h1_hdr.h), each read in a heap buffer of its exact size so the
 * address sanitizer sees any step outside it.
 *
 * THE ORACLE IS SELF-VERIFYING. A body case counts only when the shipped
 * rule leaves the read byte for byte AND `prefix_relay` below -- the pre-fix
 * rule kept verbatim -- changes it.
 *
 * Build: `make test_creq` (this file with -Wall -Wextra -Werror, the
 * vendored framer without; address and undefined-behaviour sanitizers on).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "llhttp.h"
#include "sockproxy_creq_block.h"

#define log_error(...) ((void)0)
#include "sockproxy_l7hdr_guard.h"
#include "sockproxy_h1_hdr.h"

static int failures = 0;
static int checks   = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; printf("  FAIL "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("  ok   "); printf(__VA_ARGS__); printf("\n"); } \
  } while (0)

/* ---- one client connection: the framer and the per-read answer ---- */
typedef struct conn {
  llhttp_t parser;
  creq_block_t blk;
  int framed;           /* header blocks framed on the connection (cresp_forwarded) */
} conn_t;

static llhttp_settings_t settings;

static int on_begin(llhttp_t *p)     { creq_block_msg_begin(&((conn_t *)p->data)->blk); return 0; }
static int on_hdrs_done(llhttp_t *p) { ((conn_t *)p->data)->framed++; creq_block_hdrs_done(&((conn_t *)p->data)->blk); return 0; }
static int on_done(llhttp_t *p)      { creq_block_msg_done(&((conn_t *)p->data)->blk); return 0; }

static void
conn_init(conn_t *c)
{
  llhttp_settings_init(&settings);
  settings.on_message_begin = on_begin;
  settings.on_headers_complete = on_hdrs_done;
  settings.on_message_complete = on_done;
  llhttp_init(&c->parser, HTTP_REQUEST, &settings);
  c->parser.data = c;
  creq_block_reset(&c->blk);
  c->framed = 0;
}

/* The gateway's creq_feed, step for step. Returns the framer's verdict on
 * the read, as creq_feed does. */
static enum llhttp_errno
feed(conn_t *c, const char *rd, size_t len)
{
  enum llhttp_errno e;

  creq_block_read_begin(&c->blk);
  if (llhttp_get_errno(&c->parser) == HPE_PAUSED_UPGRADE) {
    creq_block_read_end(&c->blk, 0);
    return HPE_PAUSED_UPGRADE;
  }
  e = llhttp_execute(&c->parser, rd, len);
  if (e == HPE_PAUSED_UPGRADE) {
    creq_block_read_end(&c->blk, 1);
    return e;
  }
  if (e != HPE_OK && e != HPE_PAUSED) {
    llhttp_init(&c->parser, HTTP_REQUEST, &settings);
    c->parser.data = c;
    creq_block_read_end(&c->blk, 0);
    return e;
  }
  creq_block_read_end(&c->blk, 1);
  return e;
}

/* sp_h1_switched's part on the request framer, asked before each client
 * read: the framer holds an upgrade request, and the backend answered it
 * with a 101 (switched, from now on) or with something else (resumed). */
static int
next_read(conn_t *c, int answered_101)
{
  if (llhttp_get_errno(&c->parser) != HPE_PAUSED_UPGRADE)
    return 0;
  if (!answered_101)
    llhttp_resume_after_upgrade(&c->parser);
  return answered_101;
}

/* A read in a heap buffer with `room` spare bytes behind it. */
static uint8_t *
heap_read(const char *rd, size_t len, size_t room)
{
  uint8_t *b = malloc(len + room);
  if (!b) { perror("malloc"); exit(2); }
  memcpy(b, rd, len);
  return b;
}

/* The shipped relay rule: strip only, and only a read that opens a request. */
static uint8_t *
shipped_relay(conn_t *c, const char *rd, size_t *len)
{
  uint8_t *b;

  feed(c, rd, *len);
  b = heap_read(rd, *len, 0);
  if (c->blk.hdr_block) {
    size_t cur = *len;
    if (l7h1_strip_header(b, &cur, "X-Api-Key") &&
        l7h1_strip_header_prefix(b, &cur, "X-Auth-"))
      *len = cur;
  }
  return b;
}

/* The PRE-FIX relay rule, verbatim in what it decides: a blank line anywhere
 * makes the read a header block; strip, then splice the identity unless the
 * read itself names a chunked body. */
#define PREFIX_ROOM 64
static uint8_t *
prefix_relay(const char *rd, size_t *len)
{
  uint8_t *b = heap_read(rd, *len, PREFIX_ROOM);
  size_t cur = *len;

  if (*len < 4 || !memmem(b, *len, "\r\n\r\n", 4))
    return b;
  if (!l7h1_strip_header(b, &cur, "X-Api-Key") ||
      !l7h1_strip_header_prefix(b, &cur, "X-Auth-"))
    return b;
  if (!memmem(b, cur < 2048 ? cur : 2048, "Transfer-Encoding: chunked", 26))
    (void)l7h1_splice_header(b, &cur, *len + PREFIX_ROOM, "X-Auth-Tenant", "t-1");
  *len = cur;
  return b;
}

static int
same(const uint8_t *a, size_t alen, const char *b, size_t blen)
{
  return alen == blen && memcmp(a, b, blen) == 0;
}

#define HEAD_CL(n) \
  "POST /v1/chat/completions HTTP/1.1\r\nHost: a\r\nX-Auth-Tenant: spoof\r\n" \
  "X-Api-Key: sk-client\r\nX-Authority: keep\r\nContent-Length: " n "\r\n\r\n"
#define HEAD_CL_CLEAN(n) \
  "POST /v1/chat/completions HTTP/1.1\r\nHost: a\r\nX-Authority: keep\r\nContent-Length: " n "\r\n\r\n"
/* 62 bytes: a blank CRLF line, and lines that look like the stripped headers */
#define BODY "line one\r\nX-Auth-Canary: 1\r\nX-Api-Key: in-body\r\n\r\nafter blank\r\n"
#define BODY_LEN "62"

/* a body-only read: the shipped rule must leave it, the pre-fix rule must not */
static void
body_read_case(const char *name, const char *before, const char *rd)
{
  conn_t c;
  size_t len = strlen(rd), plen = strlen(rd);
  uint8_t *got, *old;

  conn_init(&c);
  if (before)
    feed(&c, before, strlen(before));
  got = shipped_relay(&c, rd, &len);
  old = prefix_relay(rd, &plen);
  CHECK(c.blk.hdr_block == 0, "%s: the read is not a header block", name);
  CHECK(same(got, len, rd, strlen(rd)), "%s: relayed byte for byte", name);
  CHECK(!same(old, plen, rd, strlen(rd)), "%s: the pre-fix rule changed it (the case proves something)", name);
  free(got);
  free(old);
}

static void
test_header_helpers(void)
{
  char req[] = HEAD_CL(BODY_LEN) BODY;
  size_t len = strlen(req), room = 64;
  uint8_t *b = heap_read(req, len, room);

  printf("header edits stay inside the header block\n");
  CHECK(l7h1_strip_header(b, &len, "x-api-key") != NULL, "strip by name, any letter case");
  CHECK(!memmem(b, len, "sk-client", 9), "the header line is gone");
  CHECK(memmem(b, len, "X-Api-Key: in-body", 18) != NULL, "the body line of the same name stays");
  CHECK(l7h1_strip_header_prefix(b, &len, "X-Auth-") != NULL, "strip a family");
  CHECK(!memmem(b, len, "spoof", 5), "the family's header line is gone");
  CHECK(memmem(b, len, "X-Authority: keep", 17) != NULL, "a name that only starts like the family stays");
  CHECK(memmem(b, len, "X-Auth-Canary: 1", 16) != NULL, "the body line of the family stays");
  CHECK(len == strlen(HEAD_CL_CLEAN(BODY_LEN) BODY) &&
        memcmp(b, HEAD_CL_CLEAN(BODY_LEN) BODY, len) == 0, "what is left is the request without the two lines");
  CHECK(l7h1_splice_header(b, &len, len + room, "X-Auth-Tenant", "t-1") == 0, "splice with room");
  {
    const uint8_t *h = memmem(b, len, "X-Auth-Tenant: t-1\r\n\r\n", 22);
    const uint8_t *body = memmem(b, len, BODY, strlen(BODY));
    CHECK(h && body && h + 22 == body, "the line is the last of the header block, the body follows whole");
  }
  CHECK(l7h1_splice_header(b, &len, len, "X-Auth-User", "u") == -1, "splice with no room is refused");
  CHECK(l7h1_splice_header(b, &len, len + room, "X-Auth-User", "u\r\nX-Evil: 1") == -1, "a value with a line break is refused");
  free(b);
  {
    char nob[] = "no blank line here\r\nX-Api-Key: x\r\n";
    size_t n = strlen(nob);
    uint8_t *q = heap_read(nob, n, 0);
    CHECK(l7h1_strip_header(q, &n, "X-Api-Key") == NULL && n == strlen(nob), "no header terminator: nothing is touched");
    free(q);
  }
}

static void
test_request_start(void)
{
  conn_t c;
  size_t len;
  uint8_t *got;

  printf("a read that opens a request is stripped, once\n");
  conn_init(&c);
  len = strlen(HEAD_CL(BODY_LEN) BODY);
  got = shipped_relay(&c, HEAD_CL(BODY_LEN) BODY, &len);
  CHECK(c.blk.hdr_block == 1, "header block and body in one read: a header block");
  CHECK(same(got, len, HEAD_CL_CLEAN(BODY_LEN) BODY, strlen(HEAD_CL_CLEAN(BODY_LEN) BODY)),
        "its two header lines are gone and the body is whole");
  free(got);

  /* the next request of the same connection, its body in a read of its own */
  len = strlen(HEAD_CL(BODY_LEN));
  got = shipped_relay(&c, HEAD_CL(BODY_LEN), &len);
  CHECK(c.blk.hdr_block == 1, "second request, header block alone: a header block");
  CHECK(same(got, len, HEAD_CL_CLEAN(BODY_LEN), strlen(HEAD_CL_CLEAN(BODY_LEN))), "stripped");
  free(got);
  len = strlen(BODY);
  got = shipped_relay(&c, BODY, &len);
  CHECK(c.blk.hdr_block == 0, "its body: not a header block");
  CHECK(same(got, len, BODY, strlen(BODY)), "relayed byte for byte");
  free(got);

  /* two requests in one read: the first header block is the read's */
  conn_init(&c);
  feed(&c, "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n", 54);
  CHECK(c.blk.hdr_block == 1, "two requests in one read: the read opens a request");
  /* a read that begins in a body and ends in the next request's header block */
  conn_init(&c);
  feed(&c, HEAD_CL("4") "ab", strlen(HEAD_CL("4") "ab"));
  feed(&c, "cdGET /b HTTP/1.1\r\nHost: a\r\n\r\n", 30);
  CHECK(c.blk.hdr_block == 0, "a read that begins inside a body is never a header block, whatever follows");
}

static void
test_body_reads(void)
{
  printf("a body read is relayed byte for byte\n");
  body_read_case("Content-Length body with a blank line", HEAD_CL(BODY_LEN), BODY);
  body_read_case("the rest of a body", HEAD_CL(BODY_LEN) "line one\r\n", "X-Auth-Canary: 1\r\nX-Api-Key: in-body\r\n\r\nafter blank\r\n");
  body_read_case("the last chunk of a chunked body",
                 "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", "0\r\n\r\n");
  body_read_case("chunk data with a blank line",
                 "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", "3e\r\n" BODY "\r\n");
  body_read_case("the rest of a header block cut in two",
                 "POST / HTTP/1.1\r\nHost: a\r\n", "X-Auth-Tenant: spoof\r\nContent-Length: 0\r\n\r\n");
  body_read_case("bytes that are no request", NULL, "not a request\r\nX-Auth-Canary: 1\r\n\r\ntail\r\n");
}

static void
test_recovers_after_garbage(void)
{
  conn_t c;

  printf("the framer starts over after bytes it refused\n");
  conn_init(&c);
  feed(&c, "not a request\r\n\r\n", 17);
  CHECK(c.blk.hdr_block == 0 && c.blk.open == 0, "refused bytes: no header block, nothing open");
  feed(&c, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 27);
  CHECK(c.blk.hdr_block == 1, "the next read, a request: a header block");
}

/* every way a socket can cut one request in two, and one byte at a time */
static void
test_every_cut(void)
{
  const char *req = HEAD_CL(BODY_LEN) BODY;
  const char *body = BODY;
  size_t n = strlen(req), head = n - strlen(body), k, bad_body = 0, bad_count = 0, i;

  printf("every cut of a request\n");
  for (k = 1; k < n; k++) {
    conn_t c;
    size_t l1 = k, l2 = n - k, flagged = 0;
    uint8_t *a, *b, *all;

    conn_init(&c);
    a = shipped_relay(&c, req, &l1);
    flagged += c.blk.hdr_block;
    b = shipped_relay(&c, req + k, &l2);
    flagged += c.blk.hdr_block;
    all = malloc(l1 + l2);
    memcpy(all, a, l1);
    memcpy(all + l1, b, l2);
    /* the body is the last strlen(body) bytes, whatever the header lost */
    if (l1 + l2 < strlen(body) || memcmp(all + l1 + l2 - strlen(body), body, strlen(body)) != 0)
      bad_body++;
    if (flagged > 1 || (flagged == 1 && k < head))
      bad_count++;
    if (k >= head && !same(a, l1, HEAD_CL_CLEAN(BODY_LEN) BODY, l1))
      bad_count++;                 /* header block whole in the first read: it must be the stripped one */
    free(a); free(b); free(all);
  }
  CHECK(bad_body == 0, "%zu cuts: the body reaches the backend whole in every one", n - 1);
  CHECK(bad_count == 0, "at most one read is a header block, and only one that holds the whole block");
  {
    conn_t c;
    size_t flagged = 0;
    conn_init(&c);
    for (i = 0; i < n; i++) {
      feed(&c, req + i, 1);
      flagged += c.blk.hdr_block;
    }
    CHECK(flagged == 0 && c.blk.open == 0, "one byte a read: no read is a header block, and the request ends");
  }
}

#define WSREQ "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
#define KEYREQ "GET /next HTTP/1.1\r\nHost: a\r\nX-Api-Key: sk-client\r\n\r\n"

static void
feed_str(conn_t *c, const char *rd)
{
  feed(c, rd, strlen(rd));
}

static void
test_upgrade(void)
{
  conn_t c;

  printf("an upgrade request, then the other protocol or HTTP again:\n");
  conn_init(&c);
  CHECK(!next_read(&c, 0), "a fresh connection has not switched");
  feed_str(&c, WSREQ);
  CHECK(c.blk.hdr_block == 1, "the upgrade request's read is a header block");
  CHECK(next_read(&c, 1), "answered with a 101: the connection has switched");
  feed_str(&c, KEYREQ);
  CHECK(c.blk.hdr_block == 0,
        "a read after the 101 is not a header block, though it reads like a request");
  CHECK(next_read(&c, 1), "and the connection stays switched");

  conn_init(&c);
  feed_str(&c, WSREQ);
  CHECK(!next_read(&c, 0), "answered otherwise: the connection has not switched");
  feed_str(&c, KEYREQ);
  CHECK(c.blk.hdr_block == 1,
        "the next request is a header block again, so its strips still run");

  conn_init(&c);
  feed_str(&c, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\n\r\n");
  CHECK(llhttp_get_errno(&c.parser) == HPE_OK,
        "Connection: Upgrade without an Upgrade header: an ordinary request");
  conn_init(&c);
  feed_str(&c, "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
               "Connection: keep-alive, upgrade\r\n\r\n");
  CHECK(llhttp_get_errno(&c.parser) == HPE_PAUSED_UPGRADE,
        "upgrade among the Connection tokens, in any case: an upgrade request");
  conn_init(&c);
  feed_str(&c, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 19\r\n\r\n"
               "Connection: Upgrade");
  CHECK(llhttp_get_errno(&c.parser) == HPE_OK,
        "a body that says Connection: Upgrade: no upgrade");
}

/* ---- a read the framer refuses: 400 and the close, before any byte of it
 * reaches a backend; only a stream that was never HTTP keeps the raw relay,
 * and only on a listener without an L7 policy ---- */

/* One read on a fresh connection; the verdict the read loop acts on. */
static int
verdict_of(const char *rd, size_t len, int policy)
{
  conn_t c;
  enum llhttp_errno e;

  conn_init(&c);
  e = feed(&c, rd, len);
  return creq_framing_verdict(e, c.framed > 0, 0, policy);
}

#define V(s, pol) verdict_of((s), sizeof(s) - 1, (pol))
#define FEED(c, s) feed((c), (s), sizeof(s) - 1)

static void
test_framing_verdict(void)
{
  conn_t c;
  enum llhttp_errno e;
  int lost;

  CHECK(V("GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0) == CREQ_RELAY, "a valid request is relayed");
  CHECK(V("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 0) == CREQ_REFUSE,
        "Content-Length then Transfer-Encoding is refused");
  CHECK(V("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n", 0) == CREQ_REFUSE,
        "Transfer-Encoding then Content-Length is refused");
  CHECK(V("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", 0) == CREQ_REFUSE,
        "a duplicate Content-Length is refused");
  CHECK(V("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", 0) == CREQ_REFUSE,
        "a Transfer-Encoding that does not end in chunked is refused");
  CHECK(V("GET / HTTP/1.1\r\nHost: a\r\nX-A: a\r\n b\r\n\r\n", 0) == CREQ_REFUSE, "an obs-fold is refused");
  CHECK(V("GET / HTTP/1.1\r\nHost: a\r\nX-A\x01: a\r\n\r\n", 0) == CREQ_REFUSE, "an invalid header character is refused");
  CHECK(V("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n", 0) == CREQ_REFUSE, "a bad chunk size is refused");
  CHECK(V("GET / HTTX/1.1\r\n\r\n", 0) == CREQ_REFUSE, "a malformed request line after a method is refused");
  CHECK(V("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\nGET / HTTP/1.1\r\n\r\n", 0) == CREQ_REFUSE,
        "bytes after a request that said Connection: close are refused");
  CHECK(V("HELLO-NOT-HTTP \x00\x01\r\n", 0) == CREQ_RELAY, "a stream that is not HTTP from its first byte is relayed (no L7 policy)");
  CHECK(V("HELLO-NOT-HTTP \x00\x01\r\n", 1) == CREQ_CLOSE, "and closed, nothing written, on a listener with an L7 policy");
  CHECK(V("GET /a HTTP/1.1\r\nHost: a\r\n\r\nXYZ /b HTTP/1.1\r\n\r\n", 0) == CREQ_REFUSE,
        "a complete request and an unframeable one in one read are refused whole: the first is not relayed");
  CHECK(creq_framing_verdict(HPE_OK, 0, 1, 1) == CREQ_CLOSE,
        "a stream already relayed as not HTTP is closed once its listener has an L7 policy");
  CHECK(creq_framing_verdict(HPE_OK, 0, 1, 0) == CREQ_RELAY,
        "and keeps its relay on a listener without one");
  CHECK(V("\x16\x03\x01\x00\x10", 0) == CREQ_RELAY, "a TLS record on a plaintext port is a stream that is not HTTP");
  CHECK(V("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 0) == CREQ_RELAY, "an HTTP/2 preface keeps today's path");
  CHECK(V("GET / HTTP/1.1\r\nHost: a\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", 0) == CREQ_RELAY,
        "an empty line between two requests is not a malformed request");
  CHECK(V("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", 0) == CREQ_RELAY, "nor one before the first");

  /* A connection that was HTTP: garbage after a request is a malformed request. */
  conn_init(&c);
  e = FEED(&c, "GET / HTTP/1.1\r\nHost: a\r\n\r\n");
  CHECK(creq_framing_verdict(e, c.framed > 0, 0, 0) == CREQ_RELAY, "keep-alive: the first request is relayed");
  e = FEED(&c, "XYZ /admin\r\n\r\n");
  CHECK(creq_framing_verdict(e, c.framed > 0, 0, 0) == CREQ_REFUSE, "keep-alive: garbage as the next request is refused");
  conn_init(&c);
  e = FEED(&c, "GET / HTTP/1.1\r\nHost: a\r\n\r\nXYZ /admin\r\n\r\n");
  CHECK(creq_framing_verdict(e, c.framed > 0, 0, 0) == CREQ_REFUSE, "the same, both in one read");

  /* A stream already relayed as not HTTP stays relayed, whatever its later
   * bytes look like. */
  conn_init(&c);
  e = FEED(&c, "HELLO\r\n");
  lost = creq_framing_verdict(e, c.framed > 0, 0, 0) == CREQ_RELAY && e != HPE_OK;
  e = FEED(&c, "GET / HTTP/1.1\r\n\r\n");
  CHECK(lost && creq_framing_verdict(e, c.framed > 0, lost, 0) == CREQ_RELAY,
        "a stream that was not HTTP stays on the raw relay");

  /* After a 101 the framer is paused and the read is not framed. */
  conn_init(&c);
  e = FEED(&c, "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
  CHECK(e == HPE_PAUSED_UPGRADE && creq_framing_verdict(e, c.framed > 0, 0, 1) == CREQ_RELAY, "an upgrade request is relayed");
  (void)next_read(&c, 1);
  e = FEED(&c, "\x81\x85garbage");
  CHECK(creq_framing_verdict(e, c.framed > 0, 0, 1) == CREQ_RELAY, "bytes after a 101 are relayed");
}

/* ---- the header clock while the gate waits (handle_client_data) ----
 * The read path's two steps on the clock, in its order, for one read at
 * `now` (whole seconds, the clock's resolution), deadline 3 s: the judgment
 * before the parse (a head the routing parser is in), then the arm while the
 * gate waits. The routing parser's
 * own steps (its message begin arms an unarmed clock, its headers complete
 * disarms it) are taken when the gate lets it parse. */
typedef struct clk { int armed; long start; int hdrs_done; } clk_t;

static int
clk_read(conn_t *c, clk_t *k, const char *rd, long now)
{
  feed(c, rd, strlen(rd));
  int gate = creq_block_route_gate(&c->blk, 0);
  if (k->armed && !k->hdrs_done && now - k->start > 3)
    return -1;                                   /* refused at the deadline */
  if (creq_block_clock_restart(&c->blk, gate, k->armed)) {
    k->armed = 1;
    k->start = now;
  }
  if (gate == CREQ_ROUTE_PARSE && !c->blk.in_head) {
    k->hdrs_done = 1;                            /* the routing parser saw the head end */
    k->armed = 0;
  }
  return 0;
}

static void
test_hdr_clock(void)
{
  conn_t c;
  clk_t k;

  printf("the header clock while the gate waits:\n");
  /* a: head A takes 2.5 s; the read that completes it begins head B, which
   * completes 1 s later. */
  conn_init(&c); memset(&k, 0, sizeof(k));
  CHECK(clk_read(&c, &k, "GET /ok HTTP/1.1\r\nHo", 0) == 0 && k.armed && k.start == 0,
        "a: head A's first read starts the clock");
  CHECK(clk_read(&c, &k, "st: a\r\n\r\nGET /ok HTTP/1.1\r\nHo", 2) == 0 && k.start == 2,
        "a: the read that ends A and begins B restarts the clock for B");
  CHECK(clk_read(&c, &k, "st: a\r\n\r\n", 4) == 0,
        "a: B, complete 2 s after it began, is not refused (A began 4 s ago)");
  /* the body upload is never judged */
  conn_init(&c); memset(&k, 0, sizeof(k));
  clk_read(&c, &k, "POST /ok HTTP/1.1\r\nHost: a\r\nContent-Length: 40\r\n\r\n", 0);
  int ok = 1;
  for (long t = 1; t <= 40; t++)
    ok &= clk_read(&c, &k, "x", t / 4) == 0 && !k.armed;
  CHECK(ok, "a 40-byte body one byte per read over 10 s: never judged, no clock");
  /* one head over many reads keeps its first start */
  conn_init(&c); memset(&k, 0, sizeof(k));
  clk_read(&c, &k, "GET /ok HTT", 0);
  clk_read(&c, &k, "P/1.1\r\n", 1);
  clk_read(&c, &k, "Host: a\r\n", 2);
  CHECK(k.start == 0, "a head over three reads keeps the start of its first byte");
  CHECK(clk_read(&c, &k, "X-A: b\r\n", 4) == -1, "and is refused once it is older than the deadline");

  /* A request the framer completed, held because the read that ended it
   * began the next head, waits at most twice the deadline (3 s here). The
   * clock reads 100 + t; 0 means nothing is held. */
  long held = 0;
  conn_init(&c);
  creq_block_t *b = &c.blk;
  feed_str(&c, "GET /1 HTT");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 100);
  CHECK(held == 0, "rwait: a head still arriving holds nothing");
  int closed_at = -1;
  for (long t = 2; t <= 20 && closed_at < 0; t += 2) {
    char rd[64];
    snprintf(rd, sizeof(rd), "P/1.1\r\nHost: a\r\n\r\nGET /%ld HTT", t);
    feed(&c, rd, strlen(rd));
    held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 100 + t);
    if (creq_block_held_expired(held, 100 + t, 3))
      closed_at = (int)t;
  }
  CHECK(held == 102, "rwait: the first request completed at 2 s is held from then");
  CHECK(closed_at == 10, "rwait: closed at the first read past twice the deadline (got %d)", closed_at);
  conn_init(&c); b = &c.blk; held = 0;
  feed_str(&c, "GET /a HTTP/1.1\r\nHo");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 100);
  feed_str(&c, "st: a\r\n\r\nGET /b HTTP/1.1\r\nHo");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 102);
  CHECK(held == 102 && !creq_block_held_expired(held, 102, 3), "row a: A held from 2 s");
  feed_str(&c, "st: a\r\n\r\n");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 103);
  CHECK(held == 0, "row a: B complete, the gate parses: nothing held");
  conn_init(&c); b = &c.blk; held = 0;
  feed_str(&c, "POST /1 HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 100);
  feed_str(&c, "cdGET /b HTTP/1.1\r\nHo");
  held = creq_block_held_since(b, creq_block_route_gate(b, 0), held, 100);
  CHECK(held == 100 && b->rd_done == 1, "row b: request 1 ended in the read that began B: held from 0 s");
  CHECK(!creq_block_held_expired(held, 104, 3), "row b: B complete 4 s later is inside twice the deadline");
  CHECK(creq_block_held_expired(held, 107, 3), "row b: past twice the deadline it would close");
}

int
main(void)
{
  test_header_helpers();
  test_request_start();
  test_body_reads();
  test_recovers_after_garbage();
  test_every_cut();
  test_upgrade();
  test_framing_verdict();
  test_hdr_clock();
  printf("%d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
