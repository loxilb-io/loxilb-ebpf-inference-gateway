#!/usr/bin/env python3
"""A backend leg that goes away under the whole HTTP/1.1 request it was to
answer, before any answer, on any rule that is not P/D: the client
gets the 502 a refused connect gives it, once, and the request is recorded by
proxy_send_backend_unreachable_forwarded (completed, 502, named by the ID the
request was forwarded under), as the TLS leg's failure is.
Without it the client got the bare close (F-18).

Nothing is sent, and the teardown's rule decides the record, when:
  - the connection's answers go by the kernel (no status is seen, the answer
    may be out);
  - the rule is P/D, or a P/D request is in flight (the P/D paths answer
    with their own status), or the client is HTTP/2 (its streams are
    answered in proxy_h2_backend_leg_end);
  - the leg is an SGLang drain leg, whose bytes never reach the client;
  - no whole request reached the gate, an answer already began, a status or
    a record already accounts for the request, or a reaper or stall named
    the end;
  - the client has no socket.
A leg taken from the pool and one opened for the request are answered alike.
A TLS client is also told the stream ended (SSL_shutdown).

global_stats.bepool_unanswered counts the 502 sent for a leg taken from the
pool, here and in the TLS leg's function (proxy_backend_leg_unanswered, also
run against the stubs): once for a taken leg, not at all for a leg that was
not taken, though its client gets the 502 as well, nor where no 502 is sent.

The production function runs against stubs; proxy_pdestroy is checked to
call it with nothing held, before it takes PROXY_LOCK."""
from pathlib import Path
import os, re, subprocess, sys, tempfile
root = Path(__file__).resolve().parent
http = (root / 'sockproxy_http.c').read_text()
if os.environ.get('LEG_TEST_HTTP'):
    http = Path(os.environ['LEG_TEST_HTTP']).read_text()

def body(src, start):
    i = src.index(start)
    return src[i:src.index('\n}\n', i) + 3]

fn = body(http, 'static void\nproxy_backend_leg_ended_unanswered(')
tls_fn = body(http, 'static int\nproxy_backend_leg_unanswered(')
pd = body(http, 'void\nproxy_pdestroy(')
call = pd.find('  proxy_backend_leg_ended_unanswered(pfe);\n')
lock = pd.find('  PROXY_LOCK();\n')
assert call >= 0, 'proxy_pdestroy no longer answers an HTTP/1.1 leg ending before any answer'
assert lock >= 0 and call < lock, 'proxy_pdestroy answers the leg after taking PROXY_LOCK'
assert pd.find('  proxy_h2_backend_leg_end(pfe);\n') < call, \
    'proxy_pdestroy answers the HTTP/1.1 leg before the HTTP/2 leg end'

prefix = r'''
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define INET_ADDRSTRLEN 16
#define PD_PHASE_NONE 0
#define PROXY_LEG_NOT_ANSWERED 0
#define PROXY_LEG_ANSWERED_H1  1
#define PROXY_LEG_ANSWERED_H2  2
#define SSL_ERROR_SSL 1
static struct { _Atomic uint64_t bepool_unanswered; } global_stats;
typedef struct proxy_fd_ent {
  int odir, fd, n_rfd, pd_phase;
  uint8_t pd_sg_drain, ai_gw_mode, pd_rule, resp_kernel, metric_ai_recorded, end_cause;
  uint8_t bepool_taken, leg_rx_seen;
  uint16_t metric_response_status;
  uint64_t metric_req_start_ns;
  struct { int h2_enabled; } *h2_session;
  void *ssl;
  int started, locked;
  struct proxy_fd_ent *rfd_ent[2];
} proxy_fd_ent_t;
static int sent, shut, named, locks;
#define PROXY_ENT_LOCK(p) do { assert(!(p)->locked); (p)->locked = 1; locks++; } while (0)
#define PROXY_ENT_UNLOCK(p) do { assert((p)->locked); (p)->locked = 0; } while (0)
#define log_error(...) ((void)0)
static int sp_answer_started(proxy_fd_ent_t *p) { return p->started; }
static void proxy_backend_leg_name(proxy_fd_ent_t *l, proxy_fd_ent_t *c, char *o, size_t n) {
  (void)l; (void)c; snprintf(o, n, "10.0.0.2:8000"); named++;
}
/* The product's sender for a request already forwarded, as
 * test_backend_failure_audit.py runs it: the 502 is written with the ID the
 * request was forwarded under, the status latched and, on an AI-gateway rule,
 * the request recorded completed. Called with the client's lock held. */
static int proxy_send_backend_unreachable_forwarded(proxy_fd_ent_t *p, const char *d) {
  (void)d; assert(p->locked); assert(p->odir == 0);
  sent++; p->metric_response_status = 502; if (p->ai_gw_mode) p->metric_ai_recorded = 1; return 0;
}
static void cresp_note_local_answer(proxy_fd_ent_t *p) { p->started = 1; }
static int SSL_shutdown(void *s) { (void)s; shut++; return 0; }
static unsigned long ERR_peek_error(void) { return 0; }
static void ERR_error_string_n(unsigned long e, char *o, size_t n) { (void)e; snprintf(o, n, "-"); }
static int proxy_h2_backend_leg_unanswered(proxy_fd_ent_t *c, proxy_fd_ent_t *l) { (void)c; (void)l; return 0; }
#define COUNTED ((int)atomic_load(&global_stats.bepool_unanswered))
'''
test = r'''
static proxy_fd_ent_t cl, leg;
static void reset(void) {
  memset(&cl, 0, sizeof(cl)); memset(&leg, 0, sizeof(leg));
  cl.odir = 0; cl.fd = 7; cl.ai_gw_mode = 1; cl.metric_req_start_ns = 100;
  leg.odir = 1; leg.fd = 8; leg.n_rfd = 1; leg.rfd_ent[0] = &cl;
  sent = shut = named = locks = 0;
  atomic_store(&global_stats.bepool_unanswered, 0);
}
#define NONE(what, setup) do { reset(); setup; proxy_backend_leg_ended_unanswered(&leg); \
  printf("  %-44s -> %d 502(s)\n", what, sent); if (sent != 0 || COUNTED != 0) bad = 1; } while (0)
int main(void) {
  int bad = 0;
  reset();
  proxy_backend_leg_ended_unanswered(&leg);
  printf("  %-44s -> %d 502(s), status %d, recorded %d\n", "not P/D, the leg ends before any answer",
         sent, cl.metric_response_status, cl.metric_ai_recorded);
  if (sent != 1 || cl.metric_response_status != 502 || !cl.metric_ai_recorded || !cl.started ||
      shut != 0 || cl.locked || named != 1) bad = 1;
  proxy_backend_leg_ended_unanswered(&leg);   /* a second end owes nothing */
  printf("  %-44s -> %d 502(s)\n", "the same leg's end seen again", sent);
  if (sent != 1) bad = 1;
  reset(); cl.ssl = (void *)1;
  proxy_backend_leg_ended_unanswered(&leg);
  printf("  %-44s -> %d 502(s), %d TLS shutdown\n", "a TLS client", sent, shut);
  if (sent != 1 || shut != 1) bad = 1;
  NONE("answers by the kernel", cl.resp_kernel = 1);
  NONE("P/D rule", cl.pd_rule = 1);
  NONE("P/D request in flight", cl.pd_phase = 2);
  NONE("HTTP/2 client", cl.h2_session = (void *)1);
  NONE("SGLang drain leg", leg.pd_sg_drain = 1);
  NONE("no whole request", cl.metric_req_start_ns = 0);
  NONE("answer begun", cl.started = 1);
  NONE("a status already sent", cl.metric_response_status = 200);
  NONE("already recorded", cl.metric_ai_recorded = 1);
  NONE("a reaper named the end", cl.end_cause = 6);
  reset(); cl.ai_gw_mode = 0;
  proxy_backend_leg_ended_unanswered(&leg);
  printf("  %-44s -> %d 502(s), status %d, recorded %d, counted %d\n", "not AI gateway, leg not taken from the pool",
         sent, cl.metric_response_status, cl.metric_ai_recorded, COUNTED);
  if (sent != 1 || cl.metric_response_status != 502 || cl.metric_ai_recorded || COUNTED != 0) bad = 1;
  reset(); cl.ai_gw_mode = 0; leg.bepool_taken = 1;
  proxy_backend_leg_ended_unanswered(&leg);
  printf("  %-44s -> %d 502(s), status %d, recorded %d\n", "not AI gateway, leg taken from the pool",
         sent, cl.metric_response_status, cl.metric_ai_recorded);
  if (sent != 1 || cl.metric_response_status != 502 || cl.metric_ai_recorded) bad = 1;
  printf("  %-44s -> counted %d\n", "not AI gateway, leg taken from the pool", COUNTED);
  if (COUNTED != 1) bad = 1;
  reset();
  proxy_backend_leg_ended_unanswered(&leg);
  printf("  %-44s -> %d 502(s), counted %d\n", "AI gateway, leg not taken from the pool", sent, COUNTED);
  if (sent != 1 || COUNTED != 0) bad = 1;
  reset(); leg.bepool_taken = 1;
  int r = proxy_backend_leg_unanswered(&leg, 0, "ssl-read", 0);
  printf("  %-44s -> %d 502(s), counted %d\n", "the TLS leg's function, leg taken", sent, COUNTED);
  if (r != PROXY_LEG_ANSWERED_H1 || sent != 1 || COUNTED != 1) bad = 1;
  reset();
  r = proxy_backend_leg_unanswered(&leg, 0, "ssl-read", 0);
  printf("  %-44s -> %d 502(s), counted %d\n", "the TLS leg's function, leg not taken", sent, COUNTED);
  if (r != PROXY_LEG_ANSWERED_H1 || sent != 1 || COUNTED != 0) bad = 1;
  reset(); leg.bepool_taken = 1; cl.started = 1;
  r = proxy_backend_leg_unanswered(&leg, 0, "ssl-read", 0);
  printf("  %-44s -> %d 502(s), counted %d\n", "the TLS leg's function, taken, answer begun", sent, COUNTED);
  if (r != PROXY_LEG_NOT_ANSWERED || sent != 0 || COUNTED != 0) bad = 1;
  NONE("leg taken, a status already sent", cl.ai_gw_mode = 0; leg.bepool_taken = 1; cl.metric_response_status = 200);
  NONE("leg taken, answer begun", cl.ai_gw_mode = 0; leg.bepool_taken = 1; cl.started = 1);
  NONE("client has no socket", cl.fd = -1);
  NONE("client leg unlinked", leg.n_rfd = 0);
  NONE("called on a client entry", leg.odir = 0);
  printf(bad ? "FAILED\n" : "test_leg_ended_unanswered: ok\n");
  return bad;
}
'''
with tempfile.TemporaryDirectory() as d:
    src = Path(d) / 'test.c'
    src.write_text(prefix + fn + tls_fn + test)
    cc = os.environ.get('CC', 'cc')
    subprocess.run([cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                    '-Wno-unused-parameter', '-fsanitize=address,undefined',
                    '-o', str(Path(d) / 't'), str(src)], check=True)
    r = subprocess.run([str(Path(d) / 't')])
    sys.exit(r.returncode)
