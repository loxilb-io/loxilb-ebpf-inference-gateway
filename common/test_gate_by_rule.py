#!/usr/bin/env python3
"""What is checked and removed for a request follows the request's rule, not
the listener's first rule (sockproxy_http.c, cut from the source and run).

A listener can hold a plain rule and an AI-gateway rule, in either order. A
request is routed to its own rule; these rows hold that the rest follows it:

  strip    X-Api-Key is removed from a request head, and from a backend's
           answer, when the request's rule declares api_key_auth, whatever
           the first rule declares; a plain rule's backend owns the header.
  gate     a streamed request is gated when its rule is an AI-gateway rule,
           and is not when its rule is plain.
  follow   the connection's copies of the rule's kind and limits (idle
           timeout, stream cap, backend keep-alive) are the request's rule's.
  guard    a request routed to a rule that enforces a credential, on a
           connection whose gate ran for a rule that does not, is refused.
  host     the gate's lookup takes the Host as dispatch's lookup does, cut
           by the same function.
  dispatch the connection follows the routed rule only on the worker that
           owns it and not on an HTTP/2 connection; a refusal by the guard
           is one record and one answer.
  reads    the same Host whether a request arrives in one read or its body in
           later ones: the bundled llhttp, with the read path's own flag
           lines around it and the lines that end a request behind it.
  tenant   a request served with no credential is counted to no tenant,
           also behind one that was served for a tenant; not cleared while
           that one's answer is owed. A request to a plain rule has none,
           also once the listener's last AI-gateway rule is gone.
  size     a body with no JSON type is held whole or streamed by one length:
           the gate and dispatch read a model from it on the same side.
  owed     a request that names another model, or that goes to another rule,
           does not release the backend connection an earlier answer is
           still owed on: it is not relayed and the connection ends after
           that answer. The keep-alive decision's own lines.
  llmd     the class and the tenant are forwarded (fc_llmd_headers) for a
           request whose own rule has the option on, not for one that follows
           such a request on the connection to another rule.
  multi    a read carrying more than one request is not refused for its rule's
           api_key_auth: each request is checked on its own. It is where a
           rule that declares it takes one request a read (prefill/decode,
           jwt, apikey-or-jwt, network identity forwarded, fc_llmd_headers,
           the class stage), and on a listener that routes by request. The
           bundled llhttp frames the reads.
  capture  which X-Api-Key values are kept: non-empty, under 256 bytes.
  static   what the guard rests on, read from the source: a request is
           complete at one place, every gate site resolves the request's
           rule before it reads the rule's kind, and that one pool is
           handed on (no second lookup).

Each group is a program of its own: one that does not build is reported by
its rows and does not hide the others."""
from pathlib import Path
import os, re, subprocess, sys, tempfile
root = Path(__file__).resolve().parent
http = (root / 'sockproxy_http.c').read_text()
sec = (root / 'sockproxy_ai_security.c').read_text()
ep = (root / 'sockproxy_ep.c').read_text()

def body(src, start):
    i = src.index(start)
    return src[i:src.index('\n}\n', i) + 3]

prefix = r'''
#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define log_error(...) ((void)0)
#define log_debug(...) ((void)0)
#define log_warn(...) ((void)0)
#include "sockproxy_l7hdr_guard.h"
#include "sockproxy_h1_hdr.h"
typedef struct { struct { uint8_t llmd_headers; } cfg; } fc_state_t;
typedef struct {
  uint8_t apikey_auth, ai_gw_mode, sse_mode, pd_disagg_enabled;
  uint32_t max_stream_duration_sec, backend_keepalive_sec, inactive_timeout_sec;
  fc_state_t fc;
} proxy_epval_t;
typedef struct { proxy_epval_t *first; struct { uint32_t xip; } key; } proxy_map_ent_t;
typedef struct { const char *body; size_t body_len, declared_content_length; int prefix_only; } ai_gw_req_ctx_t;
typedef struct { int unused; } sp_resv_route_t;
typedef struct {
  int odir, auth_jwt_capable, auth_strip_authz, auth_fwd_identity, auth_netid_fwd;
  int json_guard_chunked, json_stream_route_pending;
  char tenant_id[32], auth_user_id[32];
  struct { int hdr_block; } cresp_blk;
  struct { char model[64]; } prefix_key;
  uint8_t *rcvbuf;
  size_t rcv_off, http_content_length;
  int fd, http_hvok, http_path_ok, json_guard_active;
  uint8_t lb_err_body_sent;
  void *h2_session;
  char host_url[256], request_path[256], x_model_header[64];
  struct { char model[128]; } json_scan;
  void *head, *epv;                 /* the listener; the pool the request was routed to */
  uint8_t apikey_auth, ai_gw_mode, sse_mode, pd_rule;   /* the connection's copies */
  uint32_t max_stream_duration_sec, backend_keepalive_sec, inactive_timeout_sec;
  /* the read path's state of the request in hand (group reads) */
  size_t parsed_off;
  int http_hok, http_pok, http_hdrs_done, http_body_complete, http_pipelined, host_val;
  int is_streamable, ai_gw_stream_gated, json_stream_continue_sent;
  char last_header_name[256];
  /* requests framed and answers completed (group tenant) */
  _Atomic uint32_t cresp_forwarded, cresp_completed;
  struct { uint8_t open; } creq_blk;
  /* the capacity permit and the class of the request (group llmd) */
  struct { fc_state_t *fc; } fc;
  uint8_t adm_class, adm_class_set;
} proxy_fd_ent_t;
static proxy_epval_t first_pool, rule_pool;
static proxy_map_ent_t listener = { .first = &first_pool };
static proxy_epval_t *sp_pool_first(const proxy_map_ent_t *n) { return n ? n->first : NULL; }
static int svc_fwd;
static int proxy_svc_forwards_netid(proxy_map_ent_t *node) { (void)node; return svc_fwd; }
int ai_security_should_strip_api_key(uint8_t policy);
static int rows, bad;
static void row(int ok, const char *what)
{
  rows++; bad += !ok;
  printf("%s %s\n", ok ? "PASS" : "FAIL", what);
}
/* A connection whose request in hand was routed to rule_pool. */
static proxy_fd_ent_t conn(void)
{
  proxy_fd_ent_t c;
  memset(&c, 0, sizeof(c));
  c.head = &listener; c.epv = &rule_pool;
  c.apikey_auth = rule_pool.apikey_auth; c.ai_gw_mode = rule_pool.ai_gw_mode;
  return c;
}
'''

strip_rows = r'''
#define REQ  "POST /x HTTP/1.1\r\nHost: app.example\r\nX-Api-Key: lxb_client\r\nContent-Length: 2\r\n\r\n{}"
#define RESP "HTTP/1.1 200 OK\r\nX-Api-Key: lxb_backend\r\nContent-Length: 2\r\n\r\n{}"
static int key_in(int answer, int first, int rule, int at_gate)
{
  uint8_t buf[512];
  const char *in = answer ? RESP : REQ;
  size_t n = strlen(in);
  proxy_fd_ent_t c;

  memset(&first_pool, 0, sizeof(first_pool)); memset(&rule_pool, 0, sizeof(rule_pool));
  first_pool.apikey_auth = (uint8_t)first; rule_pool.apikey_auth = (uint8_t)rule;
  c = conn(); c.cresp_blk.hdr_block = 1;
  memcpy(buf, in, n);
  n = answer ? sp_resp_strip_api_key(&c, buf, n) : ai_strip_upstream_api_key(&c, buf, n, sizeof(buf), at_gate);
  return memmem(buf, n, "X-Api-Key", 9) != NULL;
}
int main(void)
{
  /* api_key_auth: 0 not declared (a plain rule), 1 required, 2 declared disabled */
  row(key_in(0, 1, 1, 1) == 0, "strip request: both rules declare a key: removed (as a one-rule listener)");
  row(key_in(0, 0, 0, 1) == 1, "strip request: no rule declares a key: relayed (as a one-rule listener)");
  row(key_in(0, 0, 1, 1) == 0, "strip request: first rule plain, the request's rule requires a key: removed at dispatch");
  row(key_in(0, 0, 1, 0) == 0, "strip request: first rule plain, the request's rule requires a key, on the relay path: removed");
  row(key_in(0, 0, 2, 1) == 0, "strip request: first rule plain, the request's rule declares the key disabled: removed");
  row(key_in(0, 1, 0, 1) == 1, "strip request: first rule requires a key, the request's rule is plain: the header is its backend's, relayed");
  row(key_in(0, 1, 0, 0) == 1, "strip request: first rule requires a key, the request's rule is plain, on the relay path: relayed");
  row(key_in(1, 1, 1, 0) == 0, "strip answer: both rules declare a key: removed (as a one-rule listener)");
  row(key_in(1, 0, 0, 0) == 1, "strip answer: no rule declares a key: relayed (as a one-rule listener)");
  row(key_in(1, 0, 1, 0) == 0, "strip answer: first rule plain, the request's rule requires a key: a backend's key is removed");
  row(key_in(1, 1, 0, 0) == 1, "strip answer: first rule requires a key, the request's rule is plain: the backend's header passes");
  printf("group strip: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

gate_rows = r'''
static int applied;
/* Variadic: the source hands its gate site's pool on as a last argument; a
 * source that does not still builds, and its rows are comparable. */
static void sp_h1_admit_req_from_headers(const proxy_fd_ent_t *pfe, const proxy_map_ent_t *hent,
                                         ai_gw_req_ctx_t *req, sp_resv_route_t *route, ...)
{ (void)pfe; (void)hent; (void)route; memset(req, 0, sizeof(*req)); }
static int sp_h1_admit_apply(proxy_fd_ent_t *pfe, proxy_map_ent_t *hent, ai_gw_req_ctx_t *req, const char *site, ...)
{ (void)pfe; (void)hent; (void)req; (void)site; applied++; return 0; }
static int sp_json_route_body_prefix(const uint8_t *b, size_t n, const uint8_t **o, size_t *ol, int *lim)
{ (void)b; (void)n; (void)o; (void)ol; (void)lim; return -1; }
/* The rule a request is gated by, where the source asks for it by this name. */
static proxy_epval_t *sp_h1_gate_pool(proxy_fd_ent_t *pfe) { return pfe ? (proxy_epval_t *)pfe->epv : NULL; }
/* GATE */
static int gated(int first_ai, int rule_ai)
{
  proxy_fd_ent_t c;

  memset(&first_pool, 0, sizeof(first_pool)); memset(&rule_pool, 0, sizeof(rule_pool));
  first_pool.ai_gw_mode = (uint8_t)first_ai; rule_pool.ai_gw_mode = (uint8_t)rule_ai;
  c = conn();
  applied = 0;
  (void)sp_h1_pre_dispatch_admit(5, &c);
  return applied;
}
int main(void)
{
  row(gated(1, 1) == 1, "gate streamed: both rules AI-gateway: gated (as a one-rule listener)");
  row(gated(0, 0) == 0, "gate streamed: both rules plain: not gated (as a one-rule listener)");
  row(gated(0, 1) == 1, "gate streamed: first rule plain, the request's rule AI-gateway: gated");
  row(gated(1, 0) == 0, "gate streamed: first rule AI-gateway, the request's rule plain: not gated");
  printf("group gate: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

multi_rows = r'''
#include "sockproxy_creq_block.h"
#include "sockproxy_ka_leg.h"
static int l7_on, routes, pd, llmd, class_on, ai = 1;
int ai_gw_class_on(void) { return class_on; }
static int l7_policy_on(const proxy_map_ent_t *n) { (void)n; return l7_on; }
static int sp_listener_routes_by_request(const proxy_map_ent_t *n) { (void)n; return routes; }
/* MULTI */
#define R1 "POST /a HTTP/1.1\r\nHost: a\r\nX-Api-Key: k\r\nContent-Length: 4\r\n\r\nbody"
#define R2 "GET /b HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer k\r\n\r\n"
static int f_begin(llhttp_t *p) { creq_block_msg_begin(p->data); return 0; }
static int f_hdrs(llhttp_t *p) { creq_block_hdrs_done(p->data); return 0; }
static int f_done(llhttp_t *p) { creq_block_msg_done(p->data); return 0; }
/* The request framer over the reads, as creq_feed runs it; 1 when the last
 * read is refused, -1 when an earlier one is. */
static int refused(int policy, int switched, const char *const *reads, int n)
{
  llhttp_settings_t s;
  llhttp_t p;
  creq_block_t b;
  int r = 0;

  llhttp_settings_init(&s);
  s.on_message_begin = f_begin; s.on_headers_complete = f_hdrs; s.on_message_complete = f_done;
  llhttp_init(&p, HTTP_REQUEST, &s); p.data = &b;
  creq_block_reset(&b);
  memset(&first_pool, 0, sizeof(first_pool)); first_pool.apikey_auth = (uint8_t)policy;
  first_pool.pd_disagg_enabled = (uint8_t)pd;
  first_pool.fc.cfg.llmd_headers = (uint8_t)llmd; first_pool.ai_gw_mode = (uint8_t)ai;
  for (int i = 0; i < n; i++) {
    if (r) return -1;
    creq_block_read_begin(&b);
    if (llhttp_execute(&p, reads[i], strlen(reads[i])) != HPE_OK) return -2;
    creq_block_read_end(&b, 1);
    r = ka_read_multi(b.rd_msgs, b.at_start) && sp_multi_read_refused(&listener, switched);
  }
  return r;
}
#define READS(...) (const char *const[]){ __VA_ARGS__ }, (int)(sizeof((const char *const[]){ __VA_ARGS__ }) / sizeof(char *))
int main(void)
{
  row(refused(1, 0, READS(R1 R2)) == 0, "multi: required, one rule that takes every request: two requests in one read: not refused");
  row(refused(2, 0, READS(R1 R2)) == 0, "multi: disabled: not refused");
  for (int policy = 3; policy <= 4; policy++) {
    static const char *const names[] = { "jwt", "apikey-or-jwt" };
    char what[120];
#define JROW(want, reads, text) do { \
    snprintf(what, sizeof(what), "multi: %s, %s", names[policy - 3], text); \
    row(refused(policy, 0, reads) == (want), what); } while (0)
    JROW(1, READS(R1 R2), "two requests in one read: refused");
    JROW(1, READS(R1, R2 R1), "two requests in a later read: refused");
    JROW(1, READS("POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo", "dy" R2),
         "the end of a body and the next request in one read: refused");
    JROW(1, READS(R1 "GET /b HT"), "a request and the start of the next in one read: refused");
    JROW(0, READS(R1, R2, R1), "keep-alive requests, each in its own read: not refused");
    JROW(0, READS("POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo", "dy", R2),
         "a body cut over two reads: not refused");
    JROW(0, READS(R2 "\r\n", R2), "an empty line behind a request: not refused");
  }
  row(refused(1, 0, READS(R1, R2 R1)) == 0, "multi: required, two requests in a later read: not refused");
  row(refused(1, 0, READS("POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo", "dy" R2)) == 0,
      "multi: required, the end of a body and the next request in one read: not refused");
  row(refused(1, 0, READS(R1 "GET /b HT")) == 0, "multi: required, a request and the start of the next in one read: not refused");
  row(refused(0, 0, READS(R1 R2)) == 0, "multi: api_key_auth not declared: not refused, as before");
  row(refused(1, 0, READS(R1)) == 0, "multi: required, one request in one read: not refused");
  row(refused(1, 0, READS(R1, R2, R1)) == 0, "multi: required, keep-alive requests, each in its own read: not refused");
  row(refused(1, 0, READS("GET /b HTTP/1.1\r\nHo", "st: a\r\n\r\n", R2)) == 0, "multi: required, a head cut over two reads: not refused");
  row(refused(1, 0, READS("POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo", "dy", R2)) == 0,
      "multi: required, a body cut over two reads: not refused");
  row(refused(1, 0, READS(R2 "\r\n", R2)) == 0, "multi: required, an empty line behind a request: not refused");
  row(refused(1, 1, READS(R1 R2)) == 0, "multi: required, after a protocol switch: not refused");
  pd = 1;
  row(refused(1, 0, READS(R1 R2)) == 1, "multi: a prefill/decode rule, required: refused, as before");
  row(refused(2, 0, READS(R1, R2 R1)) == 1, "multi: a prefill/decode rule, disabled, two requests in a later read: refused, as before");
  row(refused(1, 0, READS(R1)) == 0, "multi: a prefill/decode rule, required, one request in one read: not refused");
  row(refused(0, 0, READS(R1 R2)) == 0, "multi: a prefill/decode rule, api_key_auth not declared: not refused, as before");
  pd = 0;
  /* The other terms, each alone: a rule that declares api_key_auth, one that
   * does not, and one request in the read. */
  for (int k = 0; k < 3; k++) {
    static const char *const terms[] = { "network identity forwarded", "fc_llmd_headers on", "the class stage on" };
    char what[120];
    svc_fwd = k == 0; llmd = k == 1; class_on = k == 2;
#define TROW(want, policy, reads, text) do { \
    snprintf(what, sizeof(what), "multi: %s, %s", terms[k], text); \
    row(refused(policy, 0, reads) == (want), what); } while (0)
    TROW(1, 1, READS(R1 R2), "required: refused");
    TROW(1, 2, READS(R1 R2), "disabled: refused");
    TROW(0, 0, READS(R1 R2), "api_key_auth not declared: not refused, as before");
    TROW(0, 1, READS(R1), "required, one request in one read: not refused");
  }
  ai = 0;
  row(refused(2, 0, READS(R1 R2)) == 0, "multi: the class stage on, disabled, not an AI-gateway rule: not refused");
  ai = 1; svc_fwd = llmd = class_on = 0;
  routes = 1;
  row(refused(0, 0, READS(R1 R2)) == 1, "multi: a listener that routes by request: refused, as before");
  row(refused(0, 1, READS(R1 R2)) == 0, "multi: the same after a protocol switch: not refused, as before");
  printf("group multi: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

capture_rows = r'''
#include <strings.h>
typedef struct { char last_header_name[256]; char x_api_key_raw[256]; } cap_t;
static const char *h1_kept(size_t length)
{
  static cap_t c;
  cap_t *pfe = &c;
  static char at[400];

  memset(at, 'k', sizeof(at)); memset(&c, 0, sizeof(c));
  strcpy(c.last_header_name, "x-api-key");
/* CAPTURE */
  return c.x_api_key_raw;
}
int main(void)
{
  /* What is kept is what the admission gate calls a present X-Api-Key, on
   * every mode; what is not kept is absent to it (test_ai_admit_identity). */
  row(strlen(h1_kept(1)) == 1, "capture: an X-Api-Key of 1 byte is kept");
  row(strlen(h1_kept(255)) == 255, "capture: an X-Api-Key of 255 bytes is kept whole");
  row(strlen(h1_kept(256)) == 0, "capture: an X-Api-Key of 256 bytes is not kept, nor a part of it");
  row(strlen(h1_kept(0)) == 0, "capture: an empty X-Api-Key is not kept");
  printf("group capture: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

follow_rows = r'''
/* FOLLOW */
static int guard(int routed, int copy)
{
  proxy_fd_ent_t c;

  memset(&rule_pool, 0, sizeof(rule_pool));
  rule_pool.apikey_auth = (uint8_t)routed;
  c = conn(); c.apikey_auth = (uint8_t)copy;
  return sp_gate_skipped(&c, &rule_pool) != 0;
}
int main(void)
{
  proxy_epval_t p = { .inactive_timeout_sec = 60 };
  proxy_epval_t q = { .apikey_auth = 1, .ai_gw_mode = 1, .sse_mode = 1, .pd_disagg_enabled = 1,
                      .max_stream_duration_sec = 30, .backend_keepalive_sec = 15, .inactive_timeout_sec = 3 };
  proxy_fd_ent_t c;

  first_pool = p; rule_pool = p; c = conn();
  sp_conn_follow_rule(&c, &p);            /* as at accept: the first rule's */
  row(c.inactive_timeout_sec == 60 && !c.ai_gw_mode, "follow: a request to the first rule: its idle timeout (60), plain");
  sp_conn_follow_rule(&c, &q);
  row(c.inactive_timeout_sec == 3, "follow: a request to the second rule: the idle timeout is that rule's (3), not the first rule's (60)");
  row(c.max_stream_duration_sec == 30 && c.backend_keepalive_sec == 15, "follow: the stream cap and the backend keep-alive are that rule's");
  row(c.ai_gw_mode == 1 && c.sse_mode == 1 && c.apikey_auth == 1 && c.pd_rule == 1, "follow: the rule's kind and credential policy are that rule's");
  sp_conn_follow_rule(&c, &p);
  row(c.inactive_timeout_sec == 60 && c.max_stream_duration_sec == 0 && c.backend_keepalive_sec == 0 &&
      !c.ai_gw_mode && !c.sse_mode && !c.apikey_auth && !c.pd_rule, "follow: the next request to the first rule: all of them are the first rule's again");
  /* api_key_auth: 0 and 2 do not enforce; every other value does */
  row(guard(1, 0) == 1, "guard: routed to a rule that requires a key, gated for a plain rule: refused");
  row(guard(3, 2) == 1, "guard: routed to a rule that enforces (3), gated for one declared disabled: refused");
  row(guard(3, 1) == 1, "guard: routed to a rule that asks for a token, gated by a key: refused");
  row(guard(1, 3) == 1, "guard: routed to a rule that asks for a key, gated by a token: refused");
  row(guard(1, 1) == 0, "guard: routed to the rule it was gated for: served");
  row(guard(0, 1) == 0, "guard: routed to a plain rule, gated for an enforcing one: served (the stricter gate ran)");
  row(guard(2, 0) == 0, "guard: routed to a rule that does not enforce: served");
  printf("group follow and guard: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''
FOLLOW_ROWS = 12

host_rows = r'''
static char got_host[256];
static int got_null;
static proxy_epval_t *sp_route_gate_pool(proxy_map_ent_t *ent, const char *host, const char *path,
                                         const char *hdr_model, const char *body_model)
{
  (void)ent; (void)path; (void)hdr_model; (void)body_model;
  got_null = host == NULL;
  snprintf(got_host, sizeof(got_host), "%s", host ? host : "");
  return &rule_pool;
}
/* HOST */
/* want: the text looked up by; NULL: only "the text dispatch looks up by". */
static int host_is(const char *sent, const char *want)
{
  proxy_fd_ent_t c = conn();
  char cut[256];

  c.http_hvok = 1;
  snprintf(c.host_url, sizeof(c.host_url), "%s", sent);
  (void)sp_h1_rule_pool(&c);
  strip_port_from_hostname(sent, cut, sizeof(cut));
  return !got_null && strcmp(got_host, cut) == 0 && (!want || strcmp(got_host, want) == 0);
}
int main(void)
{
  proxy_fd_ent_t c = conn();

  row(host_is("app.example", "app.example"), "host: a name: looked up as sent, as dispatch does");
  row(host_is("app.example:8080", "app.example"), "host: a name and a port: the port is cut, as dispatch does");
  row(host_is("[2001:db8::1]", "[2001:db8::1]"), "host: a bracketed IPv6 address: looked up whole, as dispatch does");
  row(host_is("[2001:db8::1]:8080", "[2001:db8::1]"), "host: a bracketed IPv6 address and a port: the port is cut, as dispatch does");
  row(host_is("2001:db8::1", NULL), "host: a bare IPv6 address: the text dispatch looks up by");
  got_null = 0; (void)sp_h1_rule_pool(&c);
  row(got_null == 1, "host: no Host header: looked up with no host, as dispatch does");
  printf("group host: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''
HOST_ROWS = 6

dispatch_rows = r'''
#define AI_GW_STAGE_AUTH 1
static struct { void *ns; } proxy_store, *proxy_struct = &proxy_store;
static int owner_of, on_worker, by_request, records, answers, other;
static int notify_owner_thr(void *ctx, int fd) { (void)ctx; (void)fd; return owner_of; }
static int notify_worker_id(void) { return on_worker; }
static int sp_listener_gates_by_request(const proxy_map_ent_t *n) { (void)n; return by_request; }
static void proxy_record_local_deny(proxy_fd_ent_t *pfe, int stage, int status, const char *code)
{
  (void)pfe;
  if (stage == AI_GW_STAGE_AUTH && status == 503 && !strcmp(code, "policy_store_unavailable")) records++;
  else other++;
}
static void sp_h1_send_admit_deny(proxy_fd_ent_t *pfe, int stage, int status, int retry_after, int retry_body,
                                  const char *code, const char *msg)
{
  (void)pfe; (void)retry_body; (void)msg;
  if (stage == AI_GW_STAGE_AUTH && status == 503 && retry_after == 5 && !strcmp(code, "policy_store_unavailable")) answers++;
  else other++;
}
/* DISPATCH */
static proxy_fd_ent_t c;
static int rc;
/* A connection gated for a rule whose api_key_auth is `copy` (plain, idle
 * timeout 60), dispatched to an AI-gateway rule whose api_key_auth is
 * `routed` (idle timeout 3). */
static void dispatch(int owner, int worker, int h2, int listener_by_request, int routed, int copy)
{
  static int session;

  memset(&rule_pool, 0, sizeof(rule_pool));
  rule_pool.apikey_auth = (uint8_t)routed; rule_pool.ai_gw_mode = 1; rule_pool.inactive_timeout_sec = 3;
  c = conn();
  c.apikey_auth = (uint8_t)copy; c.ai_gw_mode = 0; c.inactive_timeout_sec = 60;
  c.h2_session = h2 ? &session : NULL;
  owner_of = owner; on_worker = worker; by_request = listener_by_request;
  records = answers = other = 0;
  rc = sp_h1_dispatch_rule(&c, &rule_pool);
}
static int untouched(void)
{
  return rc == 0 && c.inactive_timeout_sec == 60 && !c.ai_gw_mode && c.apikey_auth == 0 &&
         !records && !answers && !other && !c.lb_err_body_sent;
}
int main(void)
{
  dispatch(2, 0, 0, 1, 1, 0);
  row(untouched(), "dispatch: on a thread that is not the connection's owner worker (a path set up at accept): nothing written, no answer, no record");
  dispatch(-1, 0, 0, 1, 1, 0);
  row(untouched(), "dispatch: no owner worker known: nothing written, no answer, no record");
  dispatch(0, 0, 1, 1, 1, 0);
  row(untouched(), "dispatch: an HTTP/2 connection: nothing written, no answer, no record");
  dispatch(0, 0, 0, 1, 1, 1);
  row(rc == 0 && c.inactive_timeout_sec == 3 && c.ai_gw_mode == 1 && !records && !answers && !other && !c.lb_err_body_sent,
      "dispatch: the owner worker, gated for the rule it is routed to: the connection follows that rule, served");
  dispatch(0, 0, 0, 1, 1, 0);
  row(rc == -1 && records == 1 && answers == 1 && !other && c.lb_err_body_sent == 1,
      "guard fires: exactly one deny record and one answer (503 policy_store_unavailable, stage auth), the body marked sent, refused (-1)");
  dispatch(0, 0, 0, 0, 1, 0);
  row(rc == 0 && c.inactive_timeout_sec == 3 && !records && !answers && !other,
      "guard: a listener that does not gate by request: not asked, the connection follows the rule");
  printf("group dispatch: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''
DISPATCH_ROWS = 6

reads_rows = r'''
#include <assert.h>
#include <strings.h>
#include "llhttp.h"
static char got_host[256];
static int got_null;
static proxy_epval_t *sp_route_gate_pool(proxy_map_ent_t *ent, const char *host, const char *path,
                                         const char *hdr_model, const char *body_model)
{
  (void)ent; (void)path; (void)hdr_model; (void)body_model;
  got_null = host == NULL;
  snprintf(got_host, sizeof(got_host), "%s", host ? host : "");
  return &rule_pool;
}
/* HOST */
static int gates, hvok_at_gate;
static proxy_fd_ent_t *entry(llhttp_t *p) { return ((llhttp_settings_t *)p->settings)->uarg; }
static int on_begin(llhttp_t *p) { entry(p)->http_hdrs_done = 0; return 0; }
static int on_name(llhttp_t *p, const char *at, size_t length)
{
  snprintf(entry(p)->last_header_name, sizeof(entry(p)->last_header_name), "%.*s", (int)length, at);
  return 0;
}
static int on_value(llhttp_t *p, const char *at, size_t length)
{
  proxy_fd_ent_t *pfe = entry(p);
/* HOSTVAL */
  return 0;
}
static int on_headers(llhttp_t *p) { entry(p)->http_hdrs_done = 1; return 0; }
/* The gate runs here, inside the parser. */
static int on_complete(llhttp_t *p)
{
  proxy_fd_ent_t *pfe = entry(p);

  pfe->http_pok = 1;
  gates++;
  hvok_at_gate = pfe->http_hvok;
  (void)sp_h1_rule_pool(pfe);
  return 0;
}
static proxy_fd_ent_t c;
static llhttp_t parser;
static llhttp_settings_t settings;
static uint8_t buf[2048];
static void connection(void)
{
  c = conn(); c.rcvbuf = buf;
  llhttp_settings_init(&settings);
  settings.on_message_begin = on_begin;
  settings.on_header_field = on_name;
  settings.on_header_value = on_value;
  settings.on_headers_complete = on_headers;
  settings.on_message_complete = on_complete;
  settings.uarg = &c;
  llhttp_init(&parser, HTTP_REQUEST, &settings);
}
/* One read of the client, as the parse phase takes it. */
static void rd(const char *bytes, size_t n)
{
  proxy_fd_ent_t *pfe = &c;

  assert(pfe->rcv_off + n <= sizeof(buf));
  memcpy(buf + pfe->rcv_off, bytes, n);
  pfe->rcv_off += n;
/* RESET */
  (void)hdrs_were_done;
  assert(llhttp_execute(&parser, (char *)buf + pfe->parsed_off, pfe->rcv_off - pfe->parsed_off) == HPE_OK);
  pfe->parsed_off = pfe->rcv_off;
/* RESTORE */
}
static void forwarded(void)               /* the request in hand was sent to its backend */
{
  proxy_fd_ent_t *pfe = &c;
/* BOUNDARY */
}
static void refused_kept(void)            /* the request in hand was refused, the connection kept */
{
  proxy_fd_ent_t *pfe = &c;
/* KEPT */
  llhttp_init(&parser, HTTP_REQUEST, &settings);
}
/* A request written in pieces of the head whole, then `parts` reads of body;
 * parts 0: head and body in one read. want NULL: gated with no Host.
 * ended: what ends the request. */
static int req_ended(const char *host_line, int parts, const char *want, void (*ended)(void))
{
  char w[1024];
  int n = snprintf(w, sizeof(w), "POST /v1/chat HTTP/1.1\r\n%sContent-Length: 12\r\n\r\n", host_line);
  int ok;

  gates = 0; hvok_at_gate = got_null = -1; got_host[0] = '\0';
  memcpy(w + n, "{\"a\":\"bcde\"}", 12);
  if (parts == 0)
    rd(w, (size_t)n + 12);
  else {
    rd(w, (size_t)n);
    for (int i = 0; i < parts; i++)
      rd(w + n + i * (12 / parts), (size_t)(12 / parts));
  }
  ok = gates == 1 && (want ? got_null == 0 && hvok_at_gate == 1 && strcmp(got_host, want) == 0
                           : got_null == 1 && hvok_at_gate == 0);
  if (!ok)
    printf("     gate ran %d times, by host '%s'%s\n", gates, got_host, got_null == 1 ? " (none)" : "");
  ended();
  return ok;
}
static int req(const char *host_line, int parts, const char *want) { return req_ended(host_line, parts, want, forwarded); }
#define A "Host: app.example\r\n"
#define B "Host: other.example\r\n"
int main(void)
{
  connection();
  row(req(A, 0, "app.example"), "reads: head and body in one read: gated by its Host");
  connection();
  row(req(A, 1, "app.example"), "reads: the body in a second read: gated by its Host, as in one read");
  connection();
  row(req(A, 3, "app.example"), "reads: the body in three more reads: gated by its Host");
  connection();
  row(req("Host: app.example:8080\r\n", 1, "app.example"), "reads: a Host with a port, the body in a second read: the port is cut");
  connection();
  row(req("", 1, NULL), "reads: no Host, the body in a second read: gated with none");
  connection();
  (void)req(A, 0, "app.example");
  row(req(B, 1, "other.example"), "reads: the second request of a connection, the body in a second read: gated by its own Host");
  row(req("", 1, NULL), "reads: the third, with no Host, the body in a second read: gated with none, not with the Host before it");
  row(req("", 0, NULL), "reads: the fourth, with no Host, in one read: gated with none");
  connection();
  (void)req_ended(A, 0, "app.example", refused_kept);
  row(req("", 1, NULL), "reads: no Host, the body in a second read, after a refusal that kept the connection: gated with none");
  printf("group reads: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

tenant_rows = r'''
#include <arpa/inet.h>
enum { AI_GW_ADMIT_ALLOW, AI_GW_ADMIT_UNMETERED, AI_GW_ADMIT_DENY };
static int queued, unmetered, asked, by_request = 1;
static const char *held = "tenant-1";
static int sp_client_tx_queued(proxy_fd_ent_t *pfe) { (void)pfe; asked++; return queued; }
static void llb_ai_record_unmetered(char *vip) { (void)vip; unmetered++; }
/* OWED */
static int apply(proxy_fd_ent_t *pfe, proxy_map_ent_t *hent, int verdict)
{
  struct { int verdict; } adm = { verdict };

/* UNMETERED */
  return 1;
}
static proxy_epval_t *sp_h1_rule_pool(const proxy_fd_ent_t *pfe) { return (proxy_epval_t *)pfe->epv; }
static int sp_listener_gates_by_request(const proxy_map_ent_t *n) { (void)n; return by_request; }
/* GATEPOOL */
/* A request at its gate site, on the same connection. asked: whether the
 * connection was looked at for an answer still owed. */
static int at_gate(int rule_ai, uint32_t framed, uint32_t answered, int tx, const char *want)
{
  proxy_fd_ent_t c;

  memset(&rule_pool, 0, sizeof(rule_pool));
  rule_pool.ai_gw_mode = (uint8_t)rule_ai;
  c = conn();
  snprintf(c.tenant_id, sizeof(c.tenant_id), "%s", held);
  atomic_store(&c.cresp_forwarded, framed);
  atomic_store(&c.cresp_completed, answered);
  queued = tx; asked = 0;
  return sp_h1_gate_pool(&c) == &rule_pool && strcmp(c.tenant_id, want) == 0;
}
/* A request with no credential to a rule that asks for none, on a connection
 * whose earlier requests were served for a tenant. */
static int tenant(uint32_t framed, uint32_t answered, int open, int tx, const char *want)
{
  proxy_fd_ent_t c = conn();

  snprintf(c.tenant_id, sizeof(c.tenant_id), "tenant-1");
  atomic_store(&c.cresp_forwarded, framed);
  atomic_store(&c.cresp_completed, answered);
  c.creq_blk.open = (uint8_t)open;
  queued = tx; unmetered = 0;
  return apply(&c, &listener, AI_GW_ADMIT_UNMETERED) == 0 && unmetered == 1 && strcmp(c.tenant_id, want) == 0;
}
int main(void)
{
  row(tenant(2, 1, 0, 0, ""), "tenant: every earlier answer is out: the request is counted to no tenant");
  row(tenant(1, 1, 1, 0, ""), "tenant: the same for a body still arriving: counted to no tenant");
  row(tenant(2, 0, 0, 0, "tenant-1"), "tenant: an earlier answer is owed: its tenant stays, it is charged by it");
  row(tenant(2, 1, 0, 1, "tenant-1"), "tenant: bytes of an earlier answer are queued for the client: its tenant stays");
  row(at_gate(0, 2, 1, 0, ""), "tenant: a request to a plain rule, every earlier answer out: it has no tenant");
  row(at_gate(0, 2, 0, 0, "tenant-1"), "tenant: a request to a plain rule, an earlier answer owed: its tenant stays");
  row(at_gate(0, 2, 1, 1, "tenant-1"), "tenant: a request to a plain rule, bytes of an earlier answer queued: its tenant stays");
  row(at_gate(1, 2, 1, 0, "tenant-1"), "tenant: a request to an AI-gateway rule: left to its gate's verdict");
  by_request = 0;   /* one rule left, or none of the AI-gateway kind */
  row(at_gate(0, 2, 1, 0, "") && asked > 0, "tenant: the last AI-gateway rule is gone, every earlier answer out: it has no tenant");
  row(at_gate(0, 2, 0, 0, "tenant-1"), "tenant: the last AI-gateway rule is gone, an earlier answer owed: its tenant stays");
  row(at_gate(1, 2, 1, 0, "tenant-1"), "tenant: the listener's only rule is an AI-gateway rule: left to its gate's verdict");
  held = "";
  row(at_gate(0, 2, 1, 0, "") && asked == 0, "tenant: no tenant held on such a listener: the connection is not looked at");
  printf("group tenant: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

llmd_rows = r'''
#include "sockproxy_obj_hint.h"
#include "sockproxy_llmd_fwd.h"
/* FORWARD */
#define OBJ "x-llm-d-inference-objective: "
#define FAIR "x-llm-d-inference-fairness-id: "
static proxy_epval_t other_pool;
/* A request that carries the client's own two headers. own: its permit is
 * bound to its own rule's pool, else to another rule's; the pool it is bound to
 * has the option as `on` says. want 1: the gateway's values, 0: as sent, -1:
 * both removed (the relay path writes none). */
static int sent(int own, int on, int pool, int permit, int at_gate, int want)
{
  static const char in[] = "POST /x HTTP/1.1\r\nHost: app.example\r\n" OBJ "client\r\n" FAIR "client\r\nContent-Length: 2\r\n\r\n{}";
  char buf[1024];
  size_t n = sizeof(in) - 1;
  proxy_fd_ent_t c;
  int obj, fair, theirs;

  memset(&rule_pool, 0, sizeof(rule_pool)); memset(&other_pool, 0, sizeof(other_pool));
  (own ? &rule_pool : &other_pool)->fc.cfg.llmd_headers = (uint8_t)on;
  c = conn();
  if (!pool) c.epv = NULL;
  c.fc.fc = !permit ? NULL : own ? &rule_pool.fc : &other_pool.fc;
  c.adm_class = 1; c.adm_class_set = 1;
  snprintf(c.tenant_id, sizeof(c.tenant_id), "tenant-1");
  memset(buf, 0, sizeof(buf)); memcpy(buf, in, n);
  n = sp_llmd_forward_headers(&c, (uint8_t *)buf, n, sizeof(buf) - 1, at_gate);
  buf[n] = '\0';
  if (want == 0)
    return n == sizeof(in) - 1 && !memcmp(buf, in, n);
  obj = strstr(buf, OBJ "critical\r\n") != NULL;
  fair = strstr(buf, FAIR "tenant-1\r\n") != NULL;
  theirs = strstr(buf, "client\r\n") != NULL;
  return !theirs && obj == (want == 1) && fair == (want == 1);
}
int main(void)
{
  row(sent(1, 1, 1, 1, 1, 1) && sent(1, 1, 1, 1, 0, -1), "llmd: the permit is the request's own rule's, the option on: the gateway's values at dispatch, the client's removed on the relay path");
  row(sent(1, 0, 1, 1, 1, 0), "llmd: the permit is the request's own rule's, the option off: relayed as sent");
  row(sent(0, 1, 1, 1, 1, 0), "llmd: the permit is still another rule's, with the option on: relayed as sent, nothing written");
  row(sent(0, 1, 1, 1, 0, 0), "llmd: the same on the relay path: nothing removed");
  row(sent(0, 1, 0, 1, 1, 0), "llmd: the request has no pool: relayed as sent");
  row(sent(1, 1, 1, 0, 1, 0), "llmd: no permit was ever bound: relayed as sent");
  printf("group llmd: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

# The gate's block at message-complete and the read path's two conditions, cut
# from the source: the model each of them takes from a body with no JSON type.
size_rows = r'''
#define SP_H1_MEDIA_JSON 1
#define sp_mcp_enabled(p) 0
#define sp_listener_gates_by_request(h) 1
#define extract_model_field(b, n, out, cap) \
  ((b) && memmem((b), (n), "\"model\":\"m1\"", 12) ? snprintf((out), (cap), "m1") : 0)
struct req { int json_guard_active, body_pass, http_body_media, http_hdrs_done, json_guard_chunked, is_streamable;
  size_t http_content_length, rcv_off; uint8_t *rcvbuf; struct { char model[64]; } prefix_key; };
/* STREAMS */
#define proxy_fd_ent_t struct req
/* BODY */
static void gate(struct req *pfe)
{
  const char *gate_body = NULL; size_t gate_body_len = 0;
/* GATE */
}
static int read_for_dispatch(struct req *pfe)
{
  int is_streamable = 1, chunked_stream = 0;        /* neither JSON nor a form */
  if (/* STREAM */) pfe->is_streamable = 1;
  return /* READ */;
}
static void sized(size_t len, int want)
{
  static uint8_t buf[70000];
  struct req r;
  int n = snprintf((char *)buf, sizeof(buf), "POST / HTTP/1.1\r\nContent-Length: %zu\r\n\r\n", len), d;
  memset(&r, 0, sizeof(r));
  memset(buf + n, ' ', len);
  memcpy(buf + n, "{\"model\":\"m1\"}", 14); buf[n + 13] = ' '; buf[n + len - 1] = '}';
  r.rcvbuf = buf; r.rcv_off = (size_t)n + len; r.http_content_length = len; r.http_hdrs_done = 1;
  gate(&r);
  d = read_for_dispatch(&r);
  row((r.prefix_key.model[0] != 0) == want && d == want, want ?
      "size: a body of 65536 bytes with no JSON type is held whole: the gate and dispatch both read its model" :
      "size: one of 65537 is streamed: neither does");
}
int main(void)
{
  sized(65536, 1);
  sized(65537, 0);
  printf("group size: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

owed_rows = r'''
#include <sys/socket.h>
#include "sockproxy_ka_leg.h"
#define PROXY_ENT_LOCK(e) ((void)0)
#define PROXY_ENT_UNLOCK(e) ((void)0)
#define proxy_fd_ent_t struct owed_conn
#define shutdown(fd, how) ((void)(shut = 1))
struct owed_conn { int fd, l7_hdr; size_t rcv_off; void *head; _Atomic uint32_t cresp_forwarded;
  uint32_t held_end_upto; _Atomic uint8_t held_end; uint32_t buf_reqs_done; struct { uint8_t open; } creq_blk; };
static int moves, owed, out_already, l7, mcp, shut;
static int sp_route_keepalive_moves(proxy_fd_ent_t *c, proxy_map_ent_t *n) { (void)c; (void)n; return moves; }
static int sp_answer_owed_unsent(proxy_fd_ent_t *c, uint32_t held, uint32_t *before) { *before = c->cresp_forwarded - held; return owed; }
static int sp_pool_held_end_due(proxy_fd_ent_t *c) { (void)c; return out_already; }
static int l7_policy_on(proxy_map_ent_t *n) { (void)n; return l7; }
static int sp_mcp_enabled(proxy_fd_ent_t *c) { (void)c; return mcp; }
static void sp_hdr_disarm(int *h) { *h = 0; }
enum { KEPT, RELEASED, RELEASED_RULE, HELD, CLOSED };
static int lines(proxy_fd_ent_t *pfe, int ka_keep, int ka_reason)
{
  int ka_l7 = KA_L7_AS_TODAY;
/* DECIDE */
  return ka_keep ? KEPT : ka_route ? RELEASED_RULE : RELEASED;
burst_break:
  return HELD;
}
/* A request behind another on a live backend connection. */
static int behind(const char *prev, const char *next, int healthy, int stale)
{
  ka_leg_ctx_t c = { .leg_live = 1, .ep_pinned = 1, .ep_healthy = healthy, .prev_model = prev, .next_model = next,
                     .tls_ctx_stale = stale };
  struct owed_conn e;
  int reason, keep, got;

  memset(&e, 0, sizeof(e));
  e.rcv_off = 10; e.cresp_forwarded = 2; shut = 0;
  keep = !mcp && ka_leg_reusable(&c, &reason);
  got = lines(&e, keep, reason);
  if (got == -1) got = shut ? CLOSED : -1;
  if ((got == HELD || got == CLOSED) != (e.held_end == 1 && e.held_end_upto == 1 && e.rcv_off == 0 && e.cresp_forwarded == 1))
    return -2;
  return got;
}
int main(void)
{
  owed = 1;
  row(behind("a", "b", 1, 0) == HELD, "owed: another model while an answer is owed: the backend connection is not released, the request is not relayed");
  row(behind("", "b", 1, 0) == HELD, "owed: the same behind a request that named no model");
  moves = 1;
  row(behind("a", "b", 1, 0) == HELD, "owed: the same, the request also goes to another rule");
  row(behind("a", "a", 1, 0) == HELD, "owed: one model, another rule: as the same");
  out_already = 1;
  row(behind("a", "b", 1, 0) == CLOSED, "owed: another model, the owed answer out by now: the connection ends at once");
  out_already = moves = 0;
  row(behind("a", "a", 1, 0) == KEPT, "owed: one model, one rule: relayed on the connection, as before");
  row(behind("a", "a", 0, 0) == RELEASED && behind("a", "a", 1, 1) == RELEASED,
      "owed: an unhealthy endpoint or a replaced TLS policy: released, as before");
  l7 = 1; row(behind("a", "b", 1, 0) == RELEASED, "owed: a listener with an L7 policy: as before");
  l7 = 0; mcp = 1; row(behind("a", "b", 1, 0) == RELEASED, "owed: an MCP listener: as before");
  mcp = 0; owed = 0;
  row(behind("a", "b", 1, 0) == RELEASED, "owed: nothing owed, another model: released and selected afresh, as before");
  moves = 1;
  row(behind("a", "a", 1, 0) == RELEASED_RULE, "owed: nothing owed, another rule: released for the rule, as before");
  printf("group owed: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''

def between(src, start, end):
    """The source from start through the first end after it; start is there once."""
    if src.count(start) != 1:
        raise ValueError(start)
    i = src.index(start)
    return src[i:src.index(end, i) + len(end)]

def static_rows():
    """Read from the source, not run. Returns the count of failed rows."""
    out = []
    def srow(ok, what):
        out.append(bool(ok))
        print("%s %s" % ("PASS" if ok else "FAIL", what))
    def fn(sig):
        try:
            return body(http, sig)
        except ValueError:
            return ''
    done = fn('int\nhandle_on_message_complete(')
    resp = fn('static int\nhandle_resp_message_complete(')
    init = fn('void\npd_resp_parser_init(')
    sets = re.compile(r'http_pok\s*=\s*1\s*;')
    total = sum(len(sets.findall(p.read_text())) for p in sorted(root.glob('sockproxy*.c')))
    srow(total == 2 and len(sets.findall(done)) == 1 and len(sets.findall(resp)) == 1 and
         http.count('= handle_resp_message_complete;') == 1 and
         '= handle_resp_message_complete;' in init and 'HTTP_RESPONSE' in init,
         "static: a request is marked complete (http_pok = 1) at one place, handle_on_message_complete; "
         "the only other assignment is the response parser's, on a backend leg (%d assignments)" % total)
    sites = [fn('int\nhandle_on_message_complete('), fn('static int\nsp_h1_pre_dispatch_admit('),
             fn('static void\nsp_h1_stream_model_unresolvable(')]
    srow(all(s.count('sp_h1_gate_pool(pfe)') == 1 and 'sp_pool_first(' not in s and
             0 < s.find('sp_h1_gate_pool(pfe)') < s.find('pool0->ai_gw_mode') for s in sites),
         "static: the gate at message-complete, the streamed gate and the refusal of a model out of the prefix "
         "each resolve the request's rule (sp_h1_gate_pool) once, before they read the rule's kind")
    srow(0 < done.find('extract_model_field(') < done.find('sp_h1_gate_pool(pfe)'),
         "static: at message-complete the body's model is read, whatever its Content-Type, before the request's rule is resolved")
    view = fn('static void\nsp_h1_admit_req_from_headers(')
    apply_ = fn('static int\nsp_h1_admit_apply(')
    views = re.findall(r'sp_h1_admit_req_from_headers\(pfe, hent, &\w+, &\w+(, pool0)?\);', http)
    applies = re.findall(r'sp_h1_admit_apply\(pfe, hent, &\w+, "\w+"(, pool0)?\)', http)
    srow(view and apply_ and all('sp_h1_rule_pool(' not in s and 'sp_pool_first(' not in s for s in (view, apply_)) and
         len(views) == 3 and all(views) and len(applies) == 3 and all(applies),
         "static: the gate site's pool is handed to the request view and to the verdict's apply at all three "
         "sites; neither looks a rule up again")
    read = fn('int\nhandle_client_data(')
    order = [read.find(t) for t in ('        pfe->http_hok = 0;\n', 'llhttp_execute(&pfe->parser,',
                                    'if (json_stream_was_pending || pfe->http_hdrs_done) {')]
    srow(0 < order[0] < order[1] < order[2] and read.count('llhttp_execute(&pfe->parser,') == 1,
         "static: the read path clears the request's flags, runs the parser (and the gate inside it), then restores "
         "them: the order group reads runs its lines in")
    print("group static: %d rows, %d failed" % (len(out), out.count(False)))
    return out.count(False)

def build_and_run(name, src, d, extra=()):
    c = Path(d) / (name + '.c')
    c.write_text(src)
    cc = os.environ.get('CC', 'cc')
    r = subprocess.run([cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                        '-Wno-unused-parameter', '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined',
                        '-I', str(root), '-o', str(Path(d) / name), str(c)] + [str(root / f) for f in extra], stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        print("group %s: DOES NOT BUILD: %s" % (name, (r.stderr.strip().splitlines() or ["?"])[0]))
        return 1
    return subprocess.run([str(Path(d) / name)]).returncode

failed = 0
with tempfile.TemporaryDirectory() as d:
    sys.stdout.flush()
    pred = body(sec, 'int\nai_security_should_strip_api_key(')
    strips = body(http, 'static size_t\nsp_resp_strip_api_key(') + body(http, 'static size_t\nai_strip_upstream_api_key(')
    failed += build_and_run('strip', prefix + pred + strips + strip_rows, d) != 0
    sys.stdout.flush()
    gate = body(http, 'static int\nsp_h1_pre_dispatch_admit(')
    failed += build_and_run('gate', prefix + gate_rows.replace('/* GATE */', gate), d) != 0
    sys.stdout.flush()
    try:
        follow = body(http, 'static void\nsp_conn_follow_rule(') + body(http, 'static int\nsp_gate_skipped(')
    except ValueError:
        print("group follow and guard: DOES NOT BUILD: sp_conn_follow_rule or sp_gate_skipped is not in sockproxy_http.c "
              "(%d rows not run)" % FOLLOW_ROWS)
        failed += 1
    else:
        failed += build_and_run('follow', prefix + follow_rows.replace('/* FOLLOW */', follow), d) != 0
    sys.stdout.flush()
    try:
        host = body(ep, 'void\nstrip_port_from_hostname(') + body(http, 'static proxy_epval_t *\nsp_h1_rule_pool(')
    except ValueError:
        print("group host: DOES NOT BUILD: sp_h1_rule_pool is not in sockproxy_http.c (%d rows not run)" % HOST_ROWS)
        failed += 1
    else:
        failed += build_and_run('host', prefix + host_rows.replace('/* HOST */', host), d) != 0
    sys.stdout.flush()
    try:
        dispatch = follow + body(http, 'int\nsp_h1_dispatch_rule(')
    except (NameError, ValueError):
        print("group dispatch: DOES NOT BUILD: sp_h1_dispatch_rule is not in sockproxy_http.c (%d rows not run)" % DISPATCH_ROWS)
        failed += 1
    else:
        failed += build_and_run('dispatch', prefix + dispatch_rows.replace('/* DISPATCH */', dispatch), d) != 0
    sys.stdout.flush()
    try:
        reads = (reads_rows.replace('/* HOST */', host)
                 .replace('/* HOSTVAL */', between(http, '  if (!strcasecmp(pfe->last_header_name, "Host")) {\n', '\n  }\n'))
                 .replace('/* RESET */', between(http, '        if (pfe->parsed_off == 0)\n          pfe->http_pipelined = 0;\n',
                                                 '        pfe->is_streamable = 0;\n'))
                 .replace('/* RESTORE */', between(http, '        if (json_stream_was_pending || pfe->http_hdrs_done) {\n', '\n        }\n'))
                 .replace('/* BOUNDARY */', between(http, '    // Reset buffer and parser for next request (HTTP keep-alive)\n',
                                                    '    pfe->json_stream_continue_sent = 0;\n'))
                 .replace('/* KEPT */', between(body(http, 'static void\nsp_h1_kept_request_reset('), '  pfe->rcv_off = 0;\n',
                                                '  pfe->json_stream_continue_sent = 0;\n')))
    except (NameError, ValueError) as e:
        print("group reads: DOES NOT BUILD: not in sockproxy_http.c: %s" % str(e).strip())
        failed += 1
    else:
        failed += build_and_run('reads', prefix + reads, d, ('llhttp.c', 'httpapi.c', 'http.c')) != 0
    sys.stdout.flush()
    tenant = (tenant_rows.replace('/* OWED */', body(http, 'static int\nsp_answer_owed_before(proxy_fd_ent_t *pfe, uint32_t *before)\n{'))
              .replace('/* UNMETERED */', between(http, '  if (adm.verdict == AI_GW_ADMIT_UNMETERED) {\n', '\n  }\n'))
              .replace('/* GATEPOOL */', follow + body(http, 'static proxy_epval_t *\nsp_h1_gate_pool(')))
    failed += build_and_run('tenant', prefix + tenant, d) != 0
    sys.stdout.flush()
    llmd = llmd_rows.replace('/* FORWARD */', body(http, 'static size_t\nsp_llmd_forward_headers('))
    failed += build_and_run('llmd', prefix + llmd, d) != 0
    sys.stdout.flush()
    one = 'static int\nsp_rule_one_request_a_read('
    multi = (body(http, one) if one in http else '') + body(http, 'static int\nsp_multi_read_refused(')
    failed += build_and_run('multi', prefix + pred + multi_rows.replace('/* MULTI */', multi), d, ('llhttp.c', 'httpapi.c', 'http.c')) != 0
    sys.stdout.flush()
    capture = between(http, '  // AI Gateway: Extract X-Api-Key header for data-plane enforcement\n', '\n  }\n')
    failed += build_and_run('capture', prefix + capture_rows.replace('/* CAPTURE */', capture), d) != 0
    sys.stdout.flush()
    try:
        stream = between(http, '          if (pfe->http_hdrs_done && is_streamable &&\n', 'chunked_stream)')
        size = (size_rows.replace('/* STREAMS */', between(http, '#define SP_H1_BODY_STREAMS(pfe)', '\n'))
                .replace('/* BODY */', body(http, 'static const char *\nsp_h1_buffered_body('))
                .replace('/* GATE */', between(http, '    if (!pfe->json_guard_active && !pfe->body_pass && !sp_mcp_enabled(pfe) &&\n', '\n    }\n'))
                .replace('/* STREAM */', stream.split('if (', 1)[1])
                .replace('/* READ */', between(http, '!sp_mcp_enabled(pfe) && !pfe->is_streamable && pfe->http_content_length > 0', 'pfe->rcv_off > 0')))
    except ValueError as e:
        print("group size: DOES NOT BUILD: not in sockproxy_http.c: %s" % str(e).strip())
        failed += 1
    else:
        failed += build_and_run('size', prefix + size, d) != 0
    sys.stdout.flush()
    decide = between(http, '              int ka_route = ', '              /* Prefix routing:')[:-len('              /* Prefix routing:')]
    failed += build_and_run('owed', prefix + owed_rows.replace('/* DECIDE */', decide), d) != 0
    sys.stdout.flush()
    failed += static_rows() != 0
print("test_gate_by_rule: ok" if not failed else "test_gate_by_rule: FAILED (%d of 13 groups)" % failed)
sys.exit(1 if failed else 0)
