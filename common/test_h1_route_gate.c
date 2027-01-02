/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h1_route_gate.c - the routing parser never sees part of a head.
 *
 * The gateway decides on what the routing parser's URL and header callbacks
 * hand it (the policy's operands, rule selection by Host and path, the API
 * key, the forwarded chain). llhttp hands a field that spans two execute
 * calls as two callbacks, and the handlers keep the last one: a request whose
 * head arrived in two reads was decided on a fragment. The parse phase now
 * feeds the routing parser only when the request framer, fed every read
 * first, is not inside a head it has not seen end (sockproxy_creq_block.h),
 * and does not run it at all on a read the framer refused.
 *
 * This unit drives the real llhttp framer with the creq_block callbacks and
 * a routing parser the way the parse phase does (sockproxy_http.c, client
 * side), over reads cut at every byte, and checks the property directly:
 * every URL, header name and header value of a head reaches the routing
 * parser in ONE callback, equal to the whole field.
 *
 * Built against the header of native main before PR F, which has no gate,
 * the decision is main's: the routing parser is fed every read. The field
 * rows then fail, which is the defect.
 *
 * Build: `make test_h1_route_gate` (-Wall -Wextra -Werror; address and
 * undefined-behaviour sanitizers on).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "llhttp.h"
#include "sockproxy_creq_block.h"

/* The decision is the product's: creq_block_route_gate() in
 * sockproxy_creq_block.h, which the parse phase in sockproxy_http.c calls
 * after creq_feed and branches on exactly as client_read() below does. The
 * test does not decide; it only feeds the bytes and records what the routing
 * parser was handed.
 *
 * Native main before PR F has no such function: its parse phase feeds the
 * routing parser every read (llhttp_execute from parsed_off on every client
 * read). Built against that header, the decision below is main's, so the
 * rows show main's defect. */
#ifdef CREQ_BLOCK_ROUTE_GATE
#define ROUTE_GATE(b, fresh) creq_block_route_gate(b, fresh)
#define MODEL "the parse phase with creq_block_route_gate()"
#else
enum { CREQ_ROUTE_PARSE = 0, CREQ_ROUTE_WAIT, CREQ_ROUTE_REFUSED };
#define ROUTE_GATE(b, fresh) ((void)(b), (void)(fresh), CREQ_ROUTE_PARSE)
#define MODEL "the parse phase of native main (every read fed)"
#endif

static int failures = 0;
static int checks   = 0;

#define MAXF 64

typedef struct field {
  int kind;            /* 'U' url, 'N' header name, 'V' header value */
  char text[256];
  int pieces;          /* callbacks that delivered it */
} field_t;

typedef struct conn {
  llhttp_t framer;
  creq_block_t blk;
  llhttp_t route;
  char buf[4096];
  size_t rcv_off, parsed_off;
  int refused_reads;   /* reads the gate handed to the parse-error path */
  int route_errors;    /* reads the routing parser itself refused */
  int heads;           /* heads the routing parser completed */
  field_t f[MAXF];
  int nf;
  int in_head;         /* the routing parser is inside a head */
  int last_kind;
  int msgs;            /* messages the routing parser completed */
  int fwd_model;       /* rewind after a parse that completed a message */
  int fwd_head;        /* rewind after a parse that completed a head, the
                        * routing parser kept inside the message */
  char furl[8][256];   /* each request's URL as the framer framed it */
  int nfu, fu_open;
} conn_t;

/* ---- the framer: the creq_block callbacks, as creq_settings_fill ---- */
static llhttp_settings_t fset, rset;

static int f_begin(llhttp_t *p) { creq_block_msg_begin(&((conn_t *)p->data)->blk); return 0; }
static int f_hdrs(llhttp_t *p)  { creq_block_hdrs_done(&((conn_t *)p->data)->blk); return 0; }
static int f_done(llhttp_t *p)  { creq_block_msg_done(&((conn_t *)p->data)->blk); return 0; }
/* The test's own observer on the framer: each request's URL, to compare with
 * what the routing parser was handed. Not a product callback. */
static int
f_url(llhttp_t *p, const char *at, size_t len)
{
  conn_t *c = p->data;
  if (!c->fu_open) {
    if (c->nfu >= 8) return 0;
    c->furl[c->nfu++][0] = '\0';
    c->fu_open = 1;
  }
  char *u = c->furl[c->nfu - 1];
  size_t have = strlen(u);
  if (have + len < 256) { memcpy(u + have, at, len); u[have + len] = '\0'; }
  return 0;
}
static int f_url_end(llhttp_t *p) { ((conn_t *)p->data)->fu_open = 0; return 0; }

/* ---- the routing parser: records each field and how many callbacks ---- */
static int
r_data(llhttp_t *p, int kind, const char *at, size_t len)
{
  conn_t *c = p->data;
  if (!c->in_head)
    return 0;                  /* trailers are not this unit's subject */
  if (c->nf > 0 && c->last_kind == kind) {
    field_t *f = &c->f[c->nf - 1];
    size_t have = strlen(f->text);
    if (have + len < sizeof(f->text)) {
      memcpy(f->text + have, at, len);
      f->text[have + len] = '\0';
    }
    f->pieces++;
    return 0;
  }
  if (c->nf < MAXF) {
    field_t *f = &c->f[c->nf++];
    f->kind = kind;
    f->pieces = 1;
    if (len >= sizeof(f->text)) len = sizeof(f->text) - 1;
    memcpy(f->text, at, len);
    f->text[len] = '\0';
  }
  c->last_kind = kind;
  return 0;
}
static int r_url(llhttp_t *p, const char *at, size_t len) { return r_data(p, 'U', at, len); }
static int r_name(llhttp_t *p, const char *at, size_t len) { return r_data(p, 'N', at, len); }
static int r_val(llhttp_t *p, const char *at, size_t len) { return r_data(p, 'V', at, len); }
/* A field ends at its *_complete callback: the next fragment of the same
 * kind starts a new field (two header values in a row are two headers). */
static int r_end(llhttp_t *p) { ((conn_t *)p->data)->last_kind = 0; return 0; }
static int r_begin(llhttp_t *p) { ((conn_t *)p->data)->in_head = 1; ((conn_t *)p->data)->last_kind = 0; return 0; }
static int r_hdrs(llhttp_t *p) { conn_t *c = p->data; c->in_head = 0; c->heads++; return 0; }
static int r_msg(llhttp_t *p) { ((conn_t *)p->data)->msgs++; return 0; }

static void
conn_init(conn_t *c)
{
  memset(c, 0, sizeof(*c));
  llhttp_settings_init(&fset);
  fset.on_message_begin = f_begin;
  fset.on_headers_complete = f_hdrs;
  fset.on_message_complete = f_done;
  fset.on_url = f_url;
  fset.on_url_complete = f_url_end;
  llhttp_init(&c->framer, HTTP_REQUEST, &fset);
  c->framer.data = c;
  creq_block_reset(&c->blk);

  llhttp_settings_init(&rset);
  rset.on_message_begin = r_begin;
  rset.on_url = r_url;
  rset.on_url_complete = r_end;
  rset.on_header_field = r_name;
  rset.on_header_field_complete = r_end;
  rset.on_header_value = r_val;
  rset.on_header_value_complete = r_end;
  rset.on_headers_complete = r_hdrs;
  rset.on_message_complete = r_msg;
  llhttp_init(&c->route, HTTP_REQUEST, &rset);
  c->route.data = c;
}

/* One read, as handle_client_data takes it: the framer first (creq_feed),
 * then the parse phase. `relayed`: the read is relayed without the parse
 * phase (a streamed answer is owed), as the relay path does: the framer
 * still sees it, the buffer does not keep it.
 *
 * The framer lines below copy creq_feed (sockproxy_http.c), which takes
 * gateway types: begin, the buffer-start latch, execute, on an error re-init
 * and read_end(0), else read_end(1). The gate's call and its `fresh`
 * argument copy the parse phase in handle_client_data. A change to one is a
 * change to the other. Not copied: where requests are taken one at a time a
 * read ends with its request (sp_h1_cut_read; test_multi_read_refusal.py).
 * body_at_head_row pins the `finish` term of `fresh`;
 * no row pins its parsed_off term (see the comment at the product line). */
static void
client_read_(conn_t *c, const char *rd, size_t len, int relayed)
{
  enum llhttp_errno e;

  if (!relayed)
    memcpy(c->buf + c->rcv_off, rd, len);
  creq_block_read_begin(&c->blk);
#ifdef CREQ_BLOCK_ROUTE_GATE
  if (relayed || c->rcv_off == 0)    /* a relayed read lands at offset 0 */
    creq_block_buf_start(&c->blk);
#endif
  e = llhttp_execute(&c->framer, rd, len);
  if (e != HPE_OK && e != HPE_PAUSED && e != HPE_PAUSED_UPGRADE) {
    llhttp_init(&c->framer, HTTP_REQUEST, &fset);
    c->framer.data = c;
    creq_block_read_end(&c->blk, 0);
  } else {
    creq_block_read_end(&c->blk, 1);
  }
  if (relayed)
    return;
  c->rcv_off += len;

  switch (ROUTE_GATE(&c->blk, c->parsed_off == 0 && c->route.finish != HTTP_FINISH_UNSAFE)) {
  case CREQ_ROUTE_REFUSED:
    /* the parse-error path: the routing parser is reset, nothing parsed */
    c->refused_reads++;
    llhttp_init(&c->route, HTTP_REQUEST, &rset);
    c->route.data = c;
    c->rcv_off = c->parsed_off = 0;
    return;
  case CREQ_ROUTE_WAIT:
    return;                          /* wait for the rest of the head */
  default:
    break;
  }
  int before = c->msgs, heads_before = c->heads;
  e = llhttp_execute(&c->route, c->buf + c->parsed_off, c->rcv_off - c->parsed_off);
  if (e != HPE_OK && e != HPE_PAUSED && e != HPE_PAUSED_UPGRADE) {
    /* the routing parser refused bytes: the parse-error path */
    c->route_errors++;
    llhttp_init(&c->route, HTTP_REQUEST, &rset);
    c->route.data = c;
    c->rcv_off = c->parsed_off = 0;
    return;
  }
  c->parsed_off = c->rcv_off;
  if (c->fwd_head && c->heads > heads_before && c->msgs == before) {
    /* the head goes to the backend at its end, its body still to come: the
     * buffer is rewound, the routing parser is not re-initialised (as the
     * forward leaves it when the JSON stream guard keeps the message open) */
    c->rcv_off = c->parsed_off = 0;
    return;
  }
  if (c->fwd_model && c->msgs > before) {
    /* the forward (pd_setup_and_forward): the whole buffer goes to the
     * backend, the buffer is rewound and the routing parser re-initialised */
    llhttp_init(&c->route, HTTP_REQUEST, &rset);
    c->route.data = c;
    c->rcv_off = c->parsed_off = 0;
  }
}

static void
client_read(conn_t *c, const char *rd, size_t len)
{
  client_read_(c, rd, len, 0);
}

/* Feeds msg in two reads cut at `cut` (0 = one read) and checks that every
 * field of every head reached the routing parser whole, in one callback, and
 * that the heads seen equal `heads`. */
static int
split_ok(const char *msg, size_t n, size_t cut, int heads, char *why, size_t whylen)
{
  conn_t c;
  conn_init(&c);
  if (cut) {
    client_read(&c, msg, cut);
    client_read(&c, msg + cut, n - cut);
  } else {
    client_read(&c, msg, n);
  }
  if (c.heads != heads) {
    snprintf(why, whylen, "%d heads parsed, want %d", c.heads, heads);
    return 0;
  }
  for (int i = 0; i < c.nf; i++) {
    if (c.f[i].pieces != 1) {
      snprintf(why, whylen, "%c field \"%s\" reached the routing parser in %d callbacks",
               c.f[i].kind, c.f[i].text, c.f[i].pieces);
      return 0;
    }
  }
  return 1;
}

static void
sweep(const char *name, const char *msg, int heads)
{
  size_t n = strlen(msg);
  int bad = 0;
  char why[400] = "", first[400] = "";
  size_t first_cut = 0;

  for (size_t cut = 0; cut < n; cut++) {
    if (!split_ok(msg, n, cut, heads, why, sizeof(why))) {
      if (!bad) { memcpy(first, why, sizeof(first)); first_cut = cut; }
      bad++;
    }
  }
  checks++;
  if (bad) {
    failures++;
    printf("  FAIL %s: %d of %zu cuts (first at %zu: %s)\n", name, bad, n, first_cut, first);
  } else {
    printf("  ok   %s: every field whole at all %zu cuts\n", name, n);
  }
}

static void
refused_row(void)
{
#ifndef CREQ_BLOCK_ROUTE_GATE
  /* Main has no gate to ask; the row would fail by construction, which is
   * not evidence. It is run and counted only against the gate. */
  printf("  --   a read the framer refuses: not run on main (no gate to ask)\n");
  return;
#else
  conn_t c;
  conn_init(&c);
  client_read(&c, "\x16\x03\x01\x00\x05hello", 10);
  int refused = c.refused_reads;
  int fields = c.nf;
  client_read(&c, "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n", 39);
  checks++;
  int ok;
  /* refused without running the routing parser; the next read is judged
   * afresh (no latch): the framer has reset and frames the request */
  ok = refused == 1 && fields == 0 && c.heads == 1 && c.refused_reads == 1;
  if (!ok) failures++;
  printf("  %s a read the framer refuses is not parsed; the next request is (%d refused, %d fields from the refused read, %d heads after)\n",
         ok ? "ok  " : "FAIL", c.refused_reads, fields, c.heads);
#endif
}

/* The routing parser was handed only heads the framer framed: the URLs it
 * saw, in order, are the framer's, and it never refused bytes itself (which
 * it does only when handed part of a head). A read the gate refuses is not
 * a failure here: the gate kept the bytes from the routing parser. */
static int
same_heads(const conn_t *c, char *why, size_t whylen)
{
  int k = 0;
  for (int i = 0; i < c->nf; i++) {
    if (c->f[i].kind != 'U') continue;
    if (k >= c->nfu || strcmp(c->f[i].text, c->furl[k]) != 0) {
      snprintf(why, whylen, "the routing parser parsed a head for \"%s\"; the framer framed \"%s\"",
               c->f[i].text, k < c->nfu ? c->furl[k] : "(none)");
      return 0;
    }
    k++;
  }
  if (c->route_errors) {
    snprintf(why, whylen, "the routing parser was handed part of a head and refused it (%d reads)", c->route_errors);
    return 0;
  }
  return 1;
}

/* Request 1 and the first bytes of request 2 in one read, the rest in a
 * later one, with the forward modelled; and request 2 begun in bytes relayed
 * while a streamed answer was owed. */
static void
start_row(const char *name, const char *r1, const char *r2a, const char *r2b, int relay)
{
  conn_t c;
  char why[400] = "";
  conn_init(&c);
  c.fwd_model = 1;
  if (relay) {
    client_read(&c, r1, strlen(r1));
    client_read_(&c, r2a, strlen(r2a), 1);
  } else {
    char a[1024];
    snprintf(a, sizeof(a), "%s%s", r1, r2a);
    client_read(&c, a, strlen(a));
  }
  client_read(&c, r2b, strlen(r2b));
  checks++;
  int ok = same_heads(&c, why, sizeof(why));
  if (!ok) failures++;
  printf("  %s %s%s%s\n", ok ? "ok  " : "FAIL", name, ok ? "" : ": ", why);
}

/* A head forwarded at its end, its body read later at the buffer's first
 * byte: the routing parser is inside the message with parsed_off == 0, the
 * read did not begin a request, and it must be parsed, not refused. Then a
 * second request. This is the read the `finish` term of `fresh` exists for. */
static void
body_at_head_row(void)
{
  conn_t c;
  conn_init(&c);
  c.fwd_head = 1;
  c.fwd_model = 1;
  const char *h = "POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nContent-Length: 11\r\n\r\n";
  client_read(&c, h, strlen(h));
  client_read(&c, "{\"a\":", 5);
  client_read(&c, "\"bcd\"}", 6);
  client_read(&c, "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n", 39);
  checks++;
  int ok = c.refused_reads == 0 && c.route_errors == 0 && c.msgs == 2 && c.heads == 2;
  if (!ok) failures++;
  printf("  %s a body read at the buffer's first byte inside a forwarded request is parsed, then request 2 (%d refused, %d routing errors, %d messages, %d heads)\n",
         ok ? "ok  " : "FAIL", c.refused_reads, c.route_errors, c.msgs, c.heads);
}

int
main(void)
{
  printf("%s: every head field reaches the routing parser whole\n", MODEL);
  sweep("HEADER value", "GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Smuggled: admin\r\n\r\n", 1);
  sweep("Host", "GET /ok HTTP/1.1\r\nHost: admin.example\r\n\r\n", 1);
  sweep("path", "GET /admin/x HTTP/1.1\r\nHost: app.example\r\n\r\n", 1);
  sweep("query", "GET /ok?role=admin HTTP/1.1\r\nHost: app.example\r\n\r\n", 1);
  sweep("cookie", "GET /ok HTTP/1.1\r\nHost: app.example\r\nCookie: role=admin\r\n\r\n", 1);
  sweep("X-Api-Key", "GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Api-Key: k-0123456789\r\n\r\n", 1);
  sweep("identity header", "GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Auth-User: someone\r\n\r\n", 1);
  sweep("X-Forwarded-For", "GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-For: 203.0.113.66, 10.0.0.1\r\n\r\n", 1);
  sweep("a POST with a body", "POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nContent-Length: 11\r\n\r\n{\"a\":\"bcd\"}", 1);
  sweep("a request and a trailing CRLF", "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n\r\n", 1);
  sweep("request 2 pipelined behind request 1",
        "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\nGET /ok HTTP/1.1\r\nHost: app.example\r\nX-Smuggled: admin\r\n\r\n", 2);
  sweep("request 2 behind a chunked request 1",
        "POST /ok HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        "GET /admin HTTP/1.1\r\nHost: admin.example\r\n\r\n", 2);
  refused_row();
  body_at_head_row();
  start_row("request 2 cut across the forward of request 1, the rest alone a request",
            "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Pad: ",
            "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n", 0);
  start_row("request 2 cut across the forward of request 1, in its request line",
            "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET /adm", "in HTTP/1.1\r\nHost: app.example\r\n\r\n", 0);
  start_row("request 2 begun in bytes relayed during a streamed answer",
            "GET /stream HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Pad: ",
            "GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n", 1);
  printf("\n%d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
