/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h1_head_agree.c - the request framer and the routing parser put the
 * end of a request's head, and the end of the request, at the same byte.
 *
 * The routing parser is fed a request's head only once the request framer
 * has seen that head end. That is sound only if the two never disagree on
 * where a head or a request ends, or on whether the bytes are a request at
 * all, for any input, valid or not. They are two llhttp parsers set up as
 * the gateway sets them up on the client side: the framer HTTP_REQUEST
 * (creq_parser_init), the routing parser HTTP_REQUEST (every client-side
 * llhttp_init(&pfe->parser, ...) in sockproxy_http.c), both with llhttp's
 * default (strict) leniency; the gateway sets no lenient flag. The routing
 * parser was HTTP_BOTH, which read a response-shaped input as a message the
 * framer refuses; the row "a response-shaped input" fails for that type.
 *
 * Each row is fed to each parser one byte at a time, so the offset at which
 * a callback fires is exact, and once whole, so a parser's answer does not
 * depend on how the bytes were cut. A row passes when both parsers report
 * the same head ends, the same request ends, and the same verdict (accepted,
 * or refused at the same byte).
 *
 * Build: `make test_h1_head_agree` (-Wall -Wextra -Werror; address and
 * undefined-behaviour sanitizers on).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "llhttp.h"

/* The client-side routing parser's type, as sockproxy_http.c sets it. */
#define ROUTING_TYPE HTTP_REQUEST

static int failures = 0;
static int checks   = 0;

#define MAXEV 8

typedef struct run {
  llhttp_t p;
  size_t pos;              /* bytes fed before the byte being fed */
  size_t len;              /* bytes in the byte being fed (1 or the whole) */
  int nh, nm;
  size_t head_end[MAXEV];  /* offset just past the byte that ended a head */
  size_t msg_end[MAXEV];
  enum llhttp_errno err;   /* first error, HPE_OK if none */
  size_t err_at;           /* offset of the byte that raised it */
} run_t;

static int
on_hdrs(llhttp_t *p)
{
  run_t *r = p->data;
  if (r->nh < MAXEV) r->head_end[r->nh] = r->pos + r->len;
  r->nh++;
  return 0;
}

static int
on_msg(llhttp_t *p)
{
  run_t *r = p->data;
  if (r->nm < MAXEV) r->msg_end[r->nm] = r->pos + r->len;
  r->nm++;
  return 0;
}

static llhttp_settings_t st;

/* Feeds buf to a fresh parser of type t, step bytes per execute (0 = all at
 * once). An upgrade pause is treated as the end of HTTP on the connection,
 * as both the framer and the parse phase treat it. */
static void
run(run_t *r, llhttp_type_t t, const char *buf, size_t n, size_t step)
{
  memset(r, 0, sizeof(*r));
  llhttp_settings_init(&st);
  st.on_headers_complete = on_hdrs;
  st.on_message_complete = on_msg;
  llhttp_init(&r->p, t, &st);
  r->p.data = r;
  r->err = HPE_OK;
  for (size_t off = 0; off < n; ) {
    size_t k = step ? step : n;
    if (k > n - off) k = n - off;
    r->pos = off;
    r->len = k;
    enum llhttp_errno e = llhttp_execute(&r->p, buf + off, k);
    if (e == HPE_PAUSED_UPGRADE) {
      r->err = e;
      r->err_at = off + (size_t)(llhttp_get_error_pos(&r->p) - (buf + off));
      return;
    }
    if (e != HPE_OK) {
      r->err = e;
      r->err_at = off + (size_t)(llhttp_get_error_pos(&r->p) - (buf + off));
      return;
    }
    off += k;
  }
}

static void
show(const char *who, const run_t *r)
{
  printf("        %-8s heads", who);
  for (int i = 0; i < r->nh && i < MAXEV; i++) printf(" %zu", r->head_end[i]);
  printf("; requests");
  for (int i = 0; i < r->nm && i < MAXEV; i++) printf(" %zu", r->msg_end[i]);
  if (r->err != HPE_OK)
    printf("; %s at %zu", llhttp_errno_name(r->err), r->err_at);
  printf("\n");
}

static int
same(const run_t *a, const run_t *b)
{
  if (a->nh != b->nh || a->nm != b->nm || a->err != b->err)
    return 0;
  if (a->err != HPE_OK && a->err_at != b->err_at)
    return 0;
  for (int i = 0; i < a->nh && i < MAXEV; i++)
    if (a->head_end[i] != b->head_end[i]) return 0;
  for (int i = 0; i < a->nm && i < MAXEV; i++)
    if (a->msg_end[i] != b->msg_end[i]) return 0;
  return 1;
}

/* A whole feed reports every callback at the end of the bytes, so only its
 * verdict and its counts are compared with the byte-at-a-time feed. */
static int
same_verdict(const run_t *a, const run_t *b)
{
  return a->nh == b->nh && a->nm == b->nm && a->err == b->err;
}

static void
row(const char *name, const char *buf, size_t n)
{
  run_t fb, rb, fw, rw;

  run(&fb, HTTP_REQUEST, buf, n, 1);
  run(&rb, ROUTING_TYPE, buf, n, 1);
  run(&fw, HTTP_REQUEST, buf, n, 0);
  run(&rw, ROUTING_TYPE, buf, n, 0);

  checks++;
  int agree = same(&fb, &rb);
  int whole = same_verdict(&fb, &fw) && same_verdict(&rb, &rw);
  if (agree && whole) {
    printf("  ok   %s\n", name);
  } else {
    failures++;
    printf("  FAIL %s:%s%s\n", name, agree ? "" : " framer and routing parser disagree",
           whole ? "" : " a parser's answer depends on the cut");
  }
  show("framer", &fb);
  show("routing", &rb);
  if (!whole) {
    show("framer*", &fw);
    show("routing*", &rw);
  }
}

#define ROW(name, lit) row(name, lit, sizeof(lit) - 1)

int
main(void)
{
  static const char nul_in_value[] = "GET / HTTP/1.1\r\nHost: a\r\nX-A: a\0b\r\n\r\n";
  static const char at_end[] = "GET /x HTTP/1.1\r\nHost: a\r\n\r\n";

  printf("the framer (HTTP_REQUEST) and the routing parser (%s) agree\n",
         ROUTING_TYPE == HTTP_REQUEST ? "HTTP_REQUEST" : "HTTP_BOTH");
  ROW("a plain GET", "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("bare LF line ends", "GET /ok HTTP/1.1\nHost: a\n\n");
  ROW("bare LF after CR-LF lines", "GET /ok HTTP/1.1\r\nHost: a\n\r\n");
  ROW("obs-fold (a value continued on the next line)", "GET / HTTP/1.1\r\nHost: a\r\nX-A: one\r\n two\r\n\r\n");
  ROW("a header line with no colon", "GET / HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n");
  row("a NUL in a header value", nul_in_value, sizeof(nul_in_value) - 1);
  ROW("a control byte in a header value", "GET / HTTP/1.1\r\nHost: a\r\nX-A: a\x01" "b\r\n\r\n");
  ROW("a control byte in the path", "GET /a\x01" "b HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("whitespace before the colon", "GET / HTTP/1.1\r\nHost : a\r\n\r\n");
  ROW("duplicate Content-Length, equal", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab");
  ROW("duplicate Content-Length, different", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc");
  ROW("Content-Length and Transfer-Encoding", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
  ROW("chunked with a trailer", "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\nX-T: 1\r\n\r\n");
  ROW("chunked with a chunk extension", "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2;e=1\r\nab\r\n0\r\n\r\n");
  ROW("an absolute-form target", "GET http://a.example/ok HTTP/1.1\r\nHost: a.example\r\n\r\n");
  ROW("an asterisk target", "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("HTTP/1.0", "GET /ok HTTP/1.0\r\nHost: a\r\n\r\n");
  ROW("HTTP/1.0 POST with Content-Length", "POST /ok HTTP/1.0\r\nContent-Length: 2\r\n\r\nab");
  ROW("HTTP/0.9-style request line", "GET /ok\r\n\r\n");
  ROW("leading CRLF before the request", "\r\nGET /ok HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("two requests in one write (pipelined)", "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("an Upgrade request", "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nraw");
  ROW("h2c upgrade request", "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n");
  ROW("CONNECT", "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n");
  ROW("Expect: 100-continue", "POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nab");
  ROW("the HTTP/2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
  ROW("a PROXY protocol v1 header", "PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("a response-shaped input", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  ROW("bytes that are not HTTP", "\x16\x03\x01\x00\x05hello");
  ROW("a lower-case method", "get / HTTP/1.1\r\nHost: a\r\n\r\n");
  ROW("an unknown method", "FOO / HTTP/1.1\r\nHost: a\r\n\r\n");
  row("a head that ends exactly at the end of the bytes", at_end, sizeof(at_end) - 1);

  printf("\n%d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
