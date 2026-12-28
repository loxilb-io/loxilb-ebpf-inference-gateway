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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define log_error(...) ((void)0)
#define log_debug(...) ((void)0)
#define log_warn(...) ((void)0)
#include "sockproxy_l7hdr_guard.h"
#include "sockproxy_h1_hdr.h"
typedef struct {
  uint8_t apikey_auth, ai_gw_mode, sse_mode, pd_disagg_enabled;
  uint32_t max_stream_duration_sec, backend_keepalive_sec, inactive_timeout_sec;
} proxy_epval_t;
typedef struct { proxy_epval_t *first; } proxy_map_ent_t;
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
} proxy_fd_ent_t;
static proxy_epval_t first_pool, rule_pool;
static proxy_map_ent_t listener = { &first_pool };
static proxy_epval_t *sp_pool_first(const proxy_map_ent_t *n) { return n ? n->first : NULL; }
static int proxy_svc_forwards_netid(proxy_map_ent_t *node) { (void)node; return 0; }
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
  row(guard(1, 1) == 0, "guard: routed to the rule it was gated for: served");
  row(guard(0, 1) == 0, "guard: routed to a plain rule, gated for an enforcing one: served (the stricter gate ran)");
  row(guard(2, 0) == 0, "guard: routed to a rule that does not enforce: served");
  printf("group follow and guard: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''
FOLLOW_ROWS = 10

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
    view = fn('static void\nsp_h1_admit_req_from_headers(')
    apply_ = fn('static int\nsp_h1_admit_apply(')
    views = re.findall(r'sp_h1_admit_req_from_headers\(pfe, hent, &\w+, &\w+(, pool0)?\);', http)
    applies = re.findall(r'sp_h1_admit_apply\(pfe, hent, &\w+, "\w+"(, pool0)?\)', http)
    srow(view and apply_ and all('sp_h1_rule_pool(' not in s and 'sp_pool_first(' not in s for s in (view, apply_)) and
         len(views) == 3 and all(views) and len(applies) == 3 and all(applies),
         "static: the gate site's pool is handed to the request view and to the verdict's apply at all three "
         "sites; neither looks a rule up again")
    print("group static: %d rows, %d failed" % (len(out), out.count(False)))
    return out.count(False)

def build_and_run(name, src, d):
    c = Path(d) / (name + '.c')
    c.write_text(src)
    cc = os.environ.get('CC', 'cc')
    r = subprocess.run([cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                        '-Wno-unused-parameter', '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined',
                        '-I', str(root), '-o', str(Path(d) / name), str(c)], stderr=subprocess.PIPE, text=True)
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
    failed += static_rows() != 0
print("test_gate_by_rule: ok" if not failed else "test_gate_by_rule: FAILED (%d of 6 groups)" % failed)
sys.exit(1 if failed else 0)
