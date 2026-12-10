/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_fwd_for.c - a rule's X-Forwarded-For, -Proto and -Host on HTTP/1.1
 * (sockproxy_fwd_for.h).
 *
 * Each case hands sp_fwd_for_rewrite a buffer the parse phase could forward,
 * in a heap buffer of exactly the gateway's capacity for the case, so the
 * address sanitizer sees any step outside it. The oracle reads the result
 * back with the real llhttp, as a backend would: the same number of
 * requests, each with its own method, path and body byte for byte, and of
 * the three names exactly the gateway's lines -- the peer, the scheme and the
 * request's own Host -- or, where the case says so, none.
 *
 *   F1  a request with none of the names gets all three
 *   F2  the client's lines are removed, every one, whatever their case
 *   F3  no Host, or two: no X-Forwarded-Host; the client's is still removed
 *   F4  pipelined requests in one buffer, bodies holding blank lines and
 *       header-like text, a chunked body: every head is rewritten and no
 *       body byte changes
 *   F5  the last request's body does not end in the buffer
 *   F6  the CRLF a client may send between two requests
 *   F7  no room: the client's lines are removed and none is written
 *   F8  no peer: X-Forwarded-For is removed and not written
 *   F9  an upgrade request followed by another request: both rewritten
 *   F10 bytes that are not a request, a head that does not end, more
 *       requests than the limit: refused (-1)
 *   F11 sp_fwd_for_cont_len: where a request whose body a framer is inside
 *       ends in the next read (Content-Length, chunked, not in the read,
 *       bytes that do not parse), and the framer is left as it was
 *
 * Build: `make test_fwdfor` (this file with -Wall -Wextra -Werror, the
 * vendored framer without; address and undefined-behaviour sanitizers on).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "llhttp.h"

#define log_error(...) ((void)0)
#include "sockproxy_l7hdr_guard.h"
#include "sockproxy_h1_hdr.h"
#include "sockproxy_fwd_for.h"

static int failures = 0;
static int checks   = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; printf("  FAIL "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("  ok   "); printf(__VA_ARGS__); printf("\n"); } \
  } while (0)

/* ---- the read-back: what a backend parses out of the bytes ---- */
#define MAXMSG 80
#define FLD 512

typedef struct msg {
  char method[16];
  char url[128];
  char body[4096];
  size_t body_len;
  int n_xff, n_xfp, n_xfh;
  char xff[FLD], xfp[FLD], xfh[FLD];
} msg_t;

typedef struct rb {
  msg_t m[MAXMSG];
  int n;
  char field[FLD];
  size_t field_len;
  char value[FLD];
  size_t value_len;
  int in_value;
} rb_t;

static void
rb_field_done(rb_t *r)
{
  msg_t *m = &r->m[r->n];

  r->field[r->field_len] = '\0';
  r->value[r->value_len] = '\0';
  if (!strcasecmp(r->field, "X-Forwarded-For")) {
    m->n_xff++;
    snprintf(m->xff, sizeof(m->xff), "%s", r->value);
  } else if (!strcasecmp(r->field, "X-Forwarded-Proto")) {
    m->n_xfp++;
    snprintf(m->xfp, sizeof(m->xfp), "%s", r->value);
  } else if (!strcasecmp(r->field, "X-Forwarded-Host")) {
    m->n_xfh++;
    snprintf(m->xfh, sizeof(m->xfh), "%s", r->value);
  }
  r->field_len = r->value_len = 0;
  r->in_value = 0;
}

static int
rb_begin(llhttp_t *p)
{
  rb_t *r = p->data;

  if (r->n >= MAXMSG)
    return -1;
  memset(&r->m[r->n], 0, sizeof(r->m[r->n]));
  r->field_len = r->value_len = 0;
  r->in_value = 0;
  return 0;
}

static int
rb_url(llhttp_t *p, const char *at, size_t len)
{
  msg_t *m = &((rb_t *)p->data)->m[((rb_t *)p->data)->n];
  size_t cur = strlen(m->url);

  if (cur + len >= sizeof(m->url))
    return -1;
  memcpy(m->url + cur, at, len);
  m->url[cur + len] = '\0';
  return 0;
}

static int
rb_field(llhttp_t *p, const char *at, size_t len)
{
  rb_t *r = p->data;

  if (r->in_value)
    rb_field_done(r);
  if (r->field_len + len >= FLD)
    return -1;
  memcpy(r->field + r->field_len, at, len);
  r->field_len += len;
  return 0;
}

static int
rb_value(llhttp_t *p, const char *at, size_t len)
{
  rb_t *r = p->data;

  r->in_value = 1;
  if (r->value_len + len >= FLD)
    return -1;
  memcpy(r->value + r->value_len, at, len);
  r->value_len += len;
  return 0;
}

static int
rb_headers_done(llhttp_t *p)
{
  rb_t *r = p->data;
  msg_t *m = &r->m[r->n];

  if (r->in_value)
    rb_field_done(r);
  snprintf(m->method, sizeof(m->method), "%s",
           llhttp_method_name((llhttp_method_t)llhttp_get_method(p)));
  return 0;
}

static int
rb_body(llhttp_t *p, const char *at, size_t len)
{
  msg_t *m = &((rb_t *)p->data)->m[((rb_t *)p->data)->n];

  if (m->body_len + len > sizeof(m->body))
    return -1;
  memcpy(m->body + m->body_len, at, len);
  m->body_len += len;
  return 0;
}

static int
rb_done(llhttp_t *p)
{
  ((rb_t *)p->data)->n++;
  return 0;
}

static void
rb_settings(llhttp_settings_t *s)
{
  llhttp_settings_init(s);
  s->on_message_begin = rb_begin;
  s->on_url = rb_url;
  s->on_header_field = rb_field;
  s->on_header_value = rb_value;
  s->on_headers_complete = rb_headers_done;
  s->on_body = rb_body;
  s->on_message_complete = rb_done;
}

/* Reads buf back as requests. Messages complete in buf count; the last one
 * may be partial (complete_last 0) and is counted too. */
static int
read_back(const uint8_t *buf, size_t len, rb_t *r, int complete_last)
{
  llhttp_settings_t s;
  llhttp_t p;
  enum llhttp_errno e;
  size_t pos = 0;

  memset(r, 0, sizeof(*r));
  rb_settings(&s);
  llhttp_init(&p, HTTP_REQUEST, &s);
  p.data = r;
  for (;;) {
    e = llhttp_execute(&p, (const char *)buf + pos, len - pos);
    if (e == HPE_PAUSED_UPGRADE) {
      const char *at = llhttp_get_error_pos(&p);
      llhttp_resume_after_upgrade(&p);
      pos = (size_t)(at - (const char *)buf);
      continue;
    }
    break;
  }
  if (e != HPE_OK)
    return -1;
  if (!complete_last)
    r->n++;   /* the partial last message */
  return r->n;
}

/* ---- one case ---- */
typedef struct want {
  const char *method;
  const char *url;
  const char *body;     /* NULL: empty */
  size_t body_len;      /* 0 with a body: strlen */
  const char *xfh;      /* NULL: no X-Forwarded-Host */
} want_t;

static const char *peer = "10.20.30.40";

/* Runs the rewrite on in[0, strlen) in a buffer of cap bytes (0: the input
 * plus 4 KiB) and checks the read-back against w[0, nw). */
static void
run(const char *name, const char *in, size_t cap, const sp_fwd_for_vals_t *v,
    int want_rc, const want_t *w, int nw, int complete_last)
{
  size_t len = strlen(in);
  uint8_t *buf;
  rb_t *orig, *got;
  int rc, n;

  if (!cap)
    cap = len + 4096;
  buf = malloc(cap);
  orig = calloc(1, sizeof(*orig));
  got = calloc(1, sizeof(*got));
  if (!buf || !orig || !got) {
    printf("  FAIL %s: out of memory\n", name);
    failures++;
    goto out;
  }
  memcpy(buf, in, len);
  n = read_back(buf, len, orig, complete_last);
  rc = sp_fwd_for_rewrite(buf, &len, cap, v);
  CHECK(rc == want_rc, "%s: rewrite answers %d (got %d)", name, want_rc, rc);
  if (want_rc < 0 || rc < 0)
    goto out;
  CHECK(len < cap, "%s: the result stays inside the buffer", name);
  CHECK(read_back(buf, len, got, complete_last) == nw && n == nw,
        "%s: %d request(s) before and after (got %d, %d)", name, nw, n, got->n);
  for (int i = 0; i < nw && i < got->n; i++) {
    const msg_t *m = &got->m[i];
    size_t bl = w[i].body ? (w[i].body_len ? w[i].body_len : strlen(w[i].body)) : 0;

    CHECK(!strcmp(m->method, w[i].method) && !strcmp(m->url, w[i].url),
          "%s: request %d is %s %s", name, i + 1, w[i].method, w[i].url);
    CHECK(m->body_len == bl && (!bl || !memcmp(m->body, w[i].body, bl)) &&
          m->body_len == orig->m[i].body_len &&
          !memcmp(m->body, orig->m[i].body, m->body_len),
          "%s: request %d body unchanged (%zu bytes)", name, i + 1, bl);
    if (v->peer && want_rc == 0)
      CHECK(m->n_xff == 1 && !strcmp(m->xff, v->peer),
            "%s: request %d X-Forwarded-For is the peer only", name, i + 1);
    else
      CHECK(m->n_xff == 0, "%s: request %d has no X-Forwarded-For", name, i + 1);
    if (want_rc == 0)
      CHECK(m->n_xfp == 1 && !strcmp(m->xfp, v->proto),
            "%s: request %d X-Forwarded-Proto is %s only", name, i + 1, v->proto);
    else
      CHECK(m->n_xfp == 0, "%s: request %d has no X-Forwarded-Proto", name, i + 1);
    if (w[i].xfh && want_rc == 0)
      CHECK(m->n_xfh == 1 && !strcmp(m->xfh, w[i].xfh),
            "%s: request %d X-Forwarded-Host is %s only", name, i + 1, w[i].xfh);
    else
      CHECK(m->n_xfh == 0, "%s: request %d has no X-Forwarded-Host", name, i + 1);
  }
out:
  free(buf);
  free(orig);
  free(got);
}

int
main(void)
{
  sp_fwd_for_vals_t v = { peer, "https" };
  sp_fwd_for_vals_t v_http = { peer, "http" };
  sp_fwd_for_vals_t v_nopeer = { NULL, "http" };

  printf("F1: a request with none of the names gets all three\n");
  {
    want_t w[] = { { "GET", "/a", NULL, 0, "app.example.com" } };
    run("F1 get", "GET /a HTTP/1.1\r\nHost: app.example.com\r\nAccept: */*\r\n\r\n",
        0, &v, 0, w, 1, 1);
    want_t w2[] = { { "GET", "/a", NULL, 0, "app.example.com:8443" } };
    run("F1 host with port", "GET /a HTTP/1.1\r\nhost:   app.example.com:8443  \r\n\r\n",
        0, &v_http, 0, w2, 1, 1);
  }

  printf("F2: the client's lines are removed, every one\n");
  {
    want_t w[] = { { "POST", "/p", "{\"a\":1}", 0, "h.example" } };
    run("F2 spoofed",
        "POST /p HTTP/1.1\r\nHost: h.example\r\nX-Forwarded-For: 1.1.1.1\r\n"
        "x-forwarded-for: 2.2.2.2, 3.3.3.3\r\nX-FORWARDED-PROTO: http\r\n"
        "X-Forwarded-Host: evil.example\r\nx-forwarded-host: evil2\r\n"
        "Content-Length: 7\r\n\r\n{\"a\":1}",
        0, &v, 0, w, 1, 1);
    want_t w2[] = { { "GET", "/", NULL, 0, "h" } };
    run("F2 look-alike names kept",
        "GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For-Extra: keep\r\n"
        "X-Forwarded-Port: 1\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n",
        0, &v, 0, w2, 1, 1);
  }

  printf("F3: no Host, or two\n");
  {
    want_t w[] = { { "GET", "/", NULL, 0, NULL } };
    run("F3 no host", "GET / HTTP/1.1\r\nX-Forwarded-Host: evil\r\n\r\n", 0, &v, 0, w, 1, 1);
    run("F3 two hosts", "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nX-Forwarded-Host: evil\r\n\r\n",
        0, &v, 0, w, 1, 1);
    run("F3 empty host", "GET / HTTP/1.1\r\nHost: \r\n\r\n", 0, &v, 0, w, 1, 1);
  }

  printf("F4: pipelined requests in one buffer\n");
  {
    static const char body2[] = "line1\r\n\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n";
    static const char chunked_body[] = "GET / HTTP/1.1\r\nX-Forwarded-For: 7.7.7.7\r\n\r\n";
    char in[2048];
    snprintf(in, sizeof(in),
             "GET /one HTTP/1.1\r\nHost: one\r\nX-Forwarded-For: 5.5.5.5\r\n\r\n"
             "POST /two HTTP/1.1\r\nHost: two\r\nContent-Length: %zu\r\n"
             "X-Forwarded-Proto: gopher\r\n\r\n%s"
             "PUT /three HTTP/1.1\r\nHost: three\r\nTransfer-Encoding: chunked\r\n"
             "X-Forwarded-Host: evil\r\n\r\n%zx\r\n%s\r\n0\r\n\r\n"
             "DELETE /four HTTP/1.1\r\nHost: four\r\nX-Forwarded-For: 8.8.8.8\r\n\r\n",
             strlen(body2), body2, strlen(chunked_body), chunked_body);
    want_t w[] = {
      { "GET", "/one", NULL, 0, "one" },
      { "POST", "/two", body2, 0, "two" },
      { "PUT", "/three", chunked_body, 0, "three" },
      { "DELETE", "/four", NULL, 0, "four" },
    };
    run("F4 four requests", in, 0, &v, 0, w, 4, 1);
  }

  printf("F5: the last request's body does not end in the buffer\n");
  {
    want_t w[] = {
      { "GET", "/one", NULL, 0, "one" },
      { "POST", "/two", "{\"partial\":", 0, "two" },
    };
    run("F5 partial body",
        "GET /one HTTP/1.1\r\nHost: one\r\n\r\n"
        "POST /two HTTP/1.1\r\nHost: two\r\nX-Forwarded-For: 4.4.4.4\r\n"
        "Content-Length: 100\r\n\r\n{\"partial\":",
        0, &v, 0, w, 2, 0);
  }

  printf("F6: the CRLF between two requests\n");
  {
    want_t w[] = {
      { "POST", "/one", "ab", 0, "one" },
      { "GET", "/two", NULL, 0, "two" },
    };
    run("F6 crlf",
        "POST /one HTTP/1.1\r\nHost: one\r\nContent-Length: 2\r\n\r\nab"
        "\r\n\r\nGET /two HTTP/1.1\r\nHost: two\r\nX-Forwarded-For: 3.3.3.3\r\n\r\n",
        0, &v, 0, w, 2, 1);
    want_t w1[] = { { "GET", "/one", NULL, 0, "one" } };
    run("F6 trailing crlf only", "GET /one HTTP/1.1\r\nHost: one\r\n\r\n\r\n",
        0, &v, 0, w1, 1, 1);
  }

  printf("F7: no room\n");
  {
    static const char in[] =
      "GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n";
    want_t w[] = { { "GET", "/", NULL, 0, NULL } };
    /* room for less than the three lines once the client's one is gone */
    run("F7 tight", in, strlen(in) + 8, &v, 1, w, 1, 1);
    /* exactly the bytes the input needs and nothing more */
    run("F7 exact", in, strlen(in), &v, 1, w, 1, 1);
  }

  printf("F8: no peer\n");
  {
    want_t w[] = { { "GET", "/", NULL, 0, "h" } };
    run("F8 no peer", "GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n",
        0, &v_nopeer, 0, w, 1, 1);
  }

  printf("F9: an upgrade request followed by another request\n");
  {
    want_t w[] = {
      { "GET", "/ws", NULL, 0, "ws" },
      { "GET", "/after", NULL, 0, "after" },
    };
    run("F9 upgrade",
        "GET /ws HTTP/1.1\r\nHost: ws\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "X-Forwarded-For: 1.1.1.1\r\n\r\n"
        "GET /after HTTP/1.1\r\nHost: after\r\nX-Forwarded-For: 2.2.2.2\r\n\r\n",
        0, &v, 0, w, 2, 1);
  }

  printf("F10: refused\n");
  {
    char *many;
    size_t i, off = 0;
    static const char one[] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";

    run("F10 not a request", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", 0, &v, -1, NULL, 0, 1);
    run("F10 head does not end",
        "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: b\r\nX-Forwarded-For: 1.1.1.1\r\n",
        0, &v, -1, NULL, 0, 1);
    many = malloc(sizeof(one) * (SP_FWD_FOR_MAX_REQS + 1) + 1);
    for (i = 0; i < SP_FWD_FOR_MAX_REQS + 1; i++) {
      memcpy(many + off, one, sizeof(one) - 1);
      off += sizeof(one) - 1;
    }
    many[off] = '\0';
    run("F10 more requests than the limit", many, 0, &v, -1, NULL, 0, 1);
    off = (sizeof(one) - 1) * SP_FWD_FOR_MAX_REQS;
    many[off] = '\0';
    {
      want_t *w = calloc(SP_FWD_FOR_MAX_REQS, sizeof(*w));
      for (i = 0; i < SP_FWD_FOR_MAX_REQS; i++)
        w[i] = (want_t){ "GET", "/", NULL, 0, "h" };
      run("F10 exactly the limit", many, off + SP_FWD_FOR_MAX_REQS * 96, &v, 0, w,
          SP_FWD_FOR_MAX_REQS, 1);
      free(w);
    }
    free(many);
  }

  printf("F11: the rest of a request in the next read\n");
  {
    static const struct {
      const char *name, *before, *read;
      int want;
      size_t taken;
    } c[] = {
      { "F11 content-length, next request after",
        "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc",
        "defghijGET /b HTTP/1.1\r\nHost: b\r\n\r\n", 1, 7 },
      { "F11 content-length, ends with the read",
        "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc",
        "defghij", 1, 7 },
      { "F11 content-length, goes on past the read",
        "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc",
        "def", 0, 3 },
      { "F11 chunked, next request after",
        "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        "cde\r\n0\r\n\r\nGET /b HTTP/1.1\r\n", 1, 10 },
      { "F11 chunked, a body that reads as a head",
        "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
        "1c\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n\r\n0\r\n\r\n", 1, 39 },
      { "F11 chunked, goes on past the read",
        "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        "cde\r\n3\r\nx", 0, 9 },
      { "F11 chunked, bytes that do not parse",
        "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        "cdeZZ", -1, 0 },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
      llhttp_settings_t st;
      llhttp_t fr;
      rb_t *r = calloc(1, sizeof(*r));
      size_t taken = 0, rl = strlen(c[i].read);
      int got, n_before;
      enum llhttp_errno e;

      rb_settings(&st);
      llhttp_init(&fr, HTTP_REQUEST, &st);
      fr.data = r;
      e = llhttp_execute(&fr, c[i].before, strlen(c[i].before));
      n_before = r->n;
      size_t body_before = r->m[r->n].body_len;
      got = sp_fwd_for_cont_len(&fr, (const uint8_t *)c[i].read, rl, &taken);
      CHECK(e == HPE_OK && got == c[i].want && (got < 0 || taken == c[i].taken),
            "%s: %d, %zu bytes (want %d, %zu)", c[i].name, got, taken, c[i].want,
            c[i].taken);
      CHECK(r->n == n_before && r->m[r->n].body_len == body_before &&
            llhttp_get_errno(&fr) == HPE_OK && fr.data == r,
            "%s: the framer and its callbacks are untouched", c[i].name);
      if (got == 1) {
        /* The framer, fed the same read, ends the request where the copy did. */
        e = llhttp_execute(&fr, c[i].read, taken);
        CHECK(e == HPE_OK && r->n == n_before + 1,
              "%s: the framer completes the request on the same bytes", c[i].name);
      }
      free(r);
    }
    CHECK(sp_fwd_for_cont_len(NULL, (const uint8_t *)"x", 1, &(size_t){0}) == -1,
          "F11 no framer: -1");
  }

  printf("\n%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
