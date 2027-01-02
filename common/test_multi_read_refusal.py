#!/usr/bin/env python3
"""A read refused at the framer with nothing owed: what its record names, and
what a prefill/decode rule answers.

The production framer (creq_feed and its callbacks), the block of
handle_client_data that acts on its verdict, the refusal, the deny record and
the raw writer are cut from sockproxy_http.c and compiled with the real
connection struct; the client is one end of a socket pair. Rows:

  record  the deny record of a request refused before the routing parser has
          begun it names no request ID, tenant, key, user, network identity,
          class, model or origin: on a kept connection those are still the
          earlier request's. A request the routing parser has begun keeps
          its own.
  settle  the refusal changes nothing the earlier request is still settled by.
  pd      a read with more than one request on a prefill/decode rule that
          declares api_key_auth gets the answer pd_check_request_body gives
          the same client, and nothing is relayed; a listener that routes
          by request, or whose rule takes a JWT, gets bad_request. A rule
          with required or disabled alone does not refuse the read here
          (test_multi_read_served.c).
  one     a listener whose requests are taken one at a time: which it is, a
          read cut at its request's end at every place a stream can be cut,
          when a client is left unread, and what its resume waits for.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
source = (root / "sockproxy_http.c").read_text()


def cut(begin, last):
    """From the text `begin` to the end of the function `last`."""
    i = source.index(begin)
    j = source.index(last, i)
    return source[i:source.index("\n}\n", j) + 3]


def func(decl):
    return cut(decl, decl)


# Which rules take one request a read, where the tree has it.
ONE = "static int\nsp_rule_one_request_a_read("
defines = "\n".join(re.findall(r"^#define (?:RID_FWD_TAKEN|RID_FWD_PREV_SEEN|SP_RAW_REFUSAL_MAX)\s+\w+", source, re.M))
parts = [
    defines,
    func("void\nproxy_pfe_svc_ident("),
    func("static int\nproxy_owes_completion("),
    cut("static void\nproxy_ai_record_completion_(", "\nproxy_ai_record_completion("),
    func("static int\nproxy_note_response_("),
    func("int\nproxy_note_local_answer("),
    func("ssize_t\nsp_raw_status_write("),
    cut("static const char *\nproxy_refused_model(", "\nproxy_record_local_deny("),
    func("int\nproxy_note_local_refusal("),
    func("static void\nproxy_request_id_request_begin("),
    func("static void\nsp_client_refused_latch("),
    func("static void\nsp_client_refused_close("),
    func("static ssize_t\nsp_raw_refusal_write("),
    func("static int sp_mcp_enabled("),
    *([func(ONE)] if ONE in source else []),
    func("static int\nsp_multi_read_refused("),
    cut("static void\ncresp_head_push(", "\ncreq_feed("),
    func("static int\nsp_client_tx_queued("),
    func("static int\nsp_h1_answer_owed("),
    func("static int\nsp_h1_hold_next("),
    func("void\nsp_h1_hold_done("),
    func("static int\nsp_h1_client_read("),
    func("static int\nsp_h1_cut_read("),
]
# The answer of a prefill/decode rule, where the tree has it.
PD = "static int\nsp_pd_multi_read("
if PD in source:
    parts.append(func(PD))
parts.append(func("static int\nsp_h1_framing_refuse("))
i = source.index("        enum llhttp_errno ferr = creq_feed(pfe,")
j = source.index("        if (pfe->head && ka_read_multi(", i)
site = source[i:source.index("          return -1;\n        }\n", j) + len("          return -1;\n        }\n")]

fixture = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include "uthash.h"
#include "log.h"
#include "notify.h"
#include "llhttp.h"
#include "sockproxy_ai_gw.h"
#include "sockproxy_internal.h"
#include "sockproxy_hold.h"
#include "sockproxy_hc.h"
#include "sockproxy_pd.h"
#include "sockproxy_ka_leg.h"
#include "sockproxy_parser_once.h"
#include "sockproxy_ai_admit.h"
#include "sockproxy_refusal_mark.h"
#include "sockproxy_end_cause.h"

static proxy_struct_t context;
proxy_struct_t *proxy_struct = &context;
static proxy_epval_t pool;
static int routes, netid, denies, armed, arm_type;
static sp_pool_index_t pools;   /* the listener's index: none unless a row says so */
static int with_index;
static char pd_text[1024];
static struct {
  char id[256], model[256], tenant[128], key[64], user[128], net[64], origin[64], objective[64], code[64];
  int stage, status, hops, src, prio, cls, corr;
} rec;
static struct { char id[256], tenant[128], key[64], user[128]; int n, status; } done;   /* the completion record */

int notify_worker_id(void) { return 0; }
int notify_owner_thr(void *ctx, int fd) { (void)ctx; (void)fd; return 0; }
int sp_client_eof_keep(proxy_fd_ent_t *p) { (void)p; return 0; }
int sp_answer_started(proxy_fd_ent_t *p) { (void)p; return 0; }
void sp_end_started_answer(proxy_fd_ent_t *p, const void *b, size_t n) { (void)p; (void)b; (void)n; }
void hc_req_begin(proxy_fd_ent_t *p) { (void)p; }
void hc_req_done(proxy_fd_ent_t *p) { (void)p; }
void hc_req_header_field(proxy_fd_ent_t *p, const char *a, size_t n) { (void)p; (void)a; (void)n; }
void hc_req_header_field_done(proxy_fd_ent_t *p) { (void)p; }
void hc_req_header_value(proxy_fd_ent_t *p, const char *a, size_t n) { (void)p; (void)a; (void)n; }
void hc_req_header_value_done(proxy_fd_ent_t *p) { (void)p; }
void hc_req_headers_done(proxy_fd_ent_t *p) { (void)p; }
proxy_epval_t *sp_pool_first(const proxy_map_ent_t *e) { return e ? &pool : NULL; }
int sp_listener_routes_by_request(const proxy_map_ent_t *n) { (void)n; return routes; }
int ai_security_should_strip_api_key(uint8_t policy) { return policy != 0; }
int proxy_svc_forwards_netid(proxy_map_ent_t *n) { (void)n; return netid; }
const sp_pool_index_t *sp_pool_index(const proxy_map_ent_t *n) { (void)n; return with_index ? &pools : NULL; }
int proxy_sock_read(proxy_fd_ent_t *p, int fd, void *buf, size_t len)
{ (void)p; return (int)recv(fd, buf, len, MSG_DONTWAIT); }
int ai_gw_class_on(void) { return 0; }
/* The TLS library is a stub: no row runs over real TLS. */
static int tls_pending;
#define SSL_pending(s) ((void)(s), tls_pending)
uint64_t get_timestamp_ns(void) { return 1; }
/* Named by a part of sockproxy_pd_core.c no row reaches; a sanitizer build keeps it. */
int extract_usage_tokens(const char *b, size_t n, int *pt, int *ct) { (void)b; (void)n; (void)pt; (void)ct; return 0; }
void *notify_priv_of_fd(void *ctx, int fd, uint64_t *gen) { (void)ctx; (void)fd; (void)gen; return NULL; }
int notify_delete_ent(void *ctx, int fd, int evict) { (void)ctx; (void)fd; (void)evict; return 0; }
int sp_notify_arm(void *ns, int fd, notify_type_t t, proxy_fd_ent_t *p, uint64_t g)
{ (void)ns; (void)fd; (void)p; (void)g; armed++; arm_type = (int)t; return 0; }
/* The class counters' writer: only its latch matters here. */
static int resp_note_write_(uint8_t *noted, uint64_t start, uint16_t status, int ttfb)
{ (void)start; (void)status; (void)ttfb; if (*noted) return 0; *noted = 1; return 1; }
void llb_ai_record_request(char *tenant, char *model, int status, int64_t ms, int pt, int ct, int ss, int se,
                           char *err, char *id, char *user, char *key, char *svc, int stream, int producer,
                           char *client, char *origin, int hops, int src, char *net, int prio, int cls,
                           char *objective, ai_corr_t *corr)
{
  (void)model; (void)ms; (void)pt; (void)ct; (void)ss; (void)se; (void)err; (void)svc; (void)stream; (void)producer;
  (void)client; (void)origin; (void)hops; (void)src; (void)net; (void)prio; (void)cls; (void)objective; (void)corr;
  done.n++; done.status = status;
  snprintf(done.id, sizeof(done.id), "%s", id); snprintf(done.tenant, sizeof(done.tenant), "%s", tenant);
  snprintf(done.key, sizeof(done.key), "%s", key); snprintf(done.user, sizeof(done.user), "%s", user);
}
void ai_gw_svc_ident(uint32_t ip, uint16_t port, char *b, size_t n) { (void)ip; (void)port; snprintf(b, n, "svc"); }
void ai_gw_record_local_deny(int stage, const char *id, int producer, const char *svc, const char *model,
                             const char *tenant, const char *key, const char *user, int status,
                             const char *code, const char *client, const char *origin, int hops, int src,
                             const char *net, int prio, int cls, const char *objective, const ai_corr_t *corr)
{
  (void)producer;
  assert(!strcmp(svc, "svc") && !strcmp(client, "192.0.2.1"));  /* the connection's own, always there */
  denies++;
  memset(&rec, 0, sizeof(rec));
  snprintf(rec.id, sizeof(rec.id), "%s", id); snprintf(rec.model, sizeof(rec.model), "%s", model);
  snprintf(rec.tenant, sizeof(rec.tenant), "%s", tenant); snprintf(rec.key, sizeof(rec.key), "%s", key);
  snprintf(rec.user, sizeof(rec.user), "%s", user); snprintf(rec.net, sizeof(rec.net), "%s", net);
  snprintf(rec.origin, sizeof(rec.origin), "%s", origin); snprintf(rec.code, sizeof(rec.code), "%s", code);
  snprintf(rec.objective, sizeof(rec.objective), "%s", objective);
  rec.stage = stage; rec.status = status; rec.hops = hops; rec.src = src;
  rec.prio = prio; rec.cls = cls; rec.corr = corr != NULL;
}
/* The MCP answer: the record is the real one, the JSON-RPC text is not. */
static int sp_mcp_h1_refuse(proxy_fd_ent_t *p, int status)
{
  proxy_record_local_deny(p, AI_GW_STAGE_FRAMING, status, "mcp");
  return -1;
}
/* PRODUCTION */

/* One client read, as handle_client_data takes it up to the parse phase and
 * the relay: 0 when it would go on to them. */
static int client_read(proxy_fd_ent_t *pfe, const char *bytes)
{
  ssize_t rc = (ssize_t)strlen(bytes);
  int h1_switched = 0;
  uint32_t fwd_before = atomic_load(&pfe->cresp_forwarded);

  memcpy(pfe->rcvbuf + pfe->rcv_off, bytes, (size_t)rc);
/* SITE */
  return 0;
burst_break:
  return 1;
}

static int rows, bad, client;
static char got[2048];
static void row(int ok, const char *what)
{
  rows++;
  if (!ok) bad++;
  printf("%s %s\n", ok ? "ok  " : "FAIL", what);
}
static proxy_fd_ent_t *conn(void)
{
  static proxy_map_ent_t listener;
  proxy_fd_ent_t *p = calloc(1, sizeof(*p));
  int sv[2];

  assert(p && !socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
  p->rcvbuf = calloc(1, SP_SOCK_MSG_LEN);
  assert(p->rcvbuf);
  p->fd = sv[0]; client = sv[1];
  assert(!fcntl(p->fd, F_SETFL, O_NONBLOCK));   /* as every client socket of the gateway */
  p->head = &listener; p->ai_gw_mode = 1;
  pthread_rwlock_init(&p->lock, NULL);
  llhttp_init(&p->parser, HTTP_REQUEST, &p->settings);
  snprintf(p->l7_peer_ip, sizeof(p->l7_peer_ip), "192.0.2.1");
  denies = armed = 0; memset(&rec, 0, sizeof(rec)); memset(&done, 0, sizeof(done));
  return p;
}
/* Everything the client received, to the close. */
static void finish(proxy_fd_ent_t *p)
{
  size_t n = 0;
  ssize_t r;

  shutdown(p->fd, SHUT_WR);
  while (n < sizeof(got) - 1 && (r = read(client, got + n, sizeof(got) - 1 - n)) > 0) n += (size_t)r;
  got[n] = 0;
  close(p->fd); close(client); free(p->creq_rest); free(p->rcvbuf); free(p);
}
#define SET(f, v) snprintf(p->f, sizeof(p->f), "%s", v)
#define R1 "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody"
#define R2 "GET /b HTTP/1.1\r\nHost: a\r\n\r\n"
static void identity(proxy_fd_ent_t *p, const char *who)
{
  SET(tenant_id, who); SET(auth_key_id, who); SET(auth_user_id, who); SET(auth_net_identity, who);
  SET(adm_objective, who); SET(effective_model, who);
  p->auth_src = 1; p->adm_priority = 7; p->adm_class = 1; p->adm_class_set = 1;
}
/* A request read, forwarded, answered whole; the state the keep-alive reset
 * leaves until the next request's message begin. */
static void served(proxy_fd_ent_t *p)
{
  assert(client_read(p, R1) == 0);
  p->rcv_off = p->parsed_off = 0;
  atomic_store(&p->cresp_completed, atomic_load(&p->cresp_forwarded));
  SET(resp_request_id, "earlier"); SET(resp_origin_ip, "198.51.100.9");
  p->resp_corr_set = 1; p->http_corr_whole = 1; p->resp_trusted_hops = 1;
  p->metric_response_status = 200; p->metric_resp_noted = 1;   /* no usage object: its completion is still to write */
  identity(p, "earlier");
}
static int names_nobody(void)
{
  int ok = !rec.id[0] && !rec.tenant[0] && !rec.key[0] && !rec.user[0] && !rec.net[0] && !rec.src &&
           !rec.model[0] && !rec.origin[0] && !rec.hops && !rec.prio && !rec.cls && !rec.objective[0] && !rec.corr;
  if (!ok)
    printf("     recorded: id=%s tenant=%s key=%s user=%s net=%s model=%s origin=%s\n",
           rec.id, rec.tenant, rec.key, rec.user, rec.net, rec.model, rec.origin);
  return ok && denies == 1 && rec.stage == AI_GW_STAGE_FRAMING && rec.status == 400;
}
static int early(const char *code)
{
  return denies == 1 && !strcmp(rec.code, code) && !strncmp(got, "HTTP/1.1 400 Bad Request\r\n", 26) && strstr(got, code);
}
static int pd_answer(void)
{
  return early("pd_pipelining_unsupported") && !strcmp(got, pd_text) && names_nobody();
}
static void rule(int policy, int pd, int by_request, int mcp)
{
  memset(&pool, 0, sizeof(pool));
  pool.apikey_auth = (uint8_t)policy; pool.pd_disagg_enabled = (uint8_t)pd; pool.mcp_stateless = (uint8_t)mcp;
  routes = by_request;
}
/* A listener with an index: one AI-gateway rule, no key check. */
static void one_rule(void)
{
  rule(0, 0, 0, 0);
  memset(&pools, 0, sizeof(pools));
  pool.ai_gw_mode = 1; pools.n = 1; pools.first = &pool; with_index = 1; netid = 0;
}
static int taken_n, owed_max;
static char taken[8][128];
/* The client's readable event as handle_client_data takes it: asked whether
 * to read, the read, the framing and the cut; a request that is whole is
 * forwarded and the buffer starts again. 1: the client was left unread. */
static int event(proxy_fd_ent_t *p)
{
  static char rd[4096];
  int n;

  p->creq_held = p->read_paused = 0;
  for (;;) {
    uint32_t fwd = atomic_load(&p->cresp_forwarded);

    if (sp_h1_hold_next(p)) return 1;
    n = sp_h1_client_read(p, p->fd, (uint8_t *)rd, sizeof(rd) - 1);
    if (n <= 0) return 0;
    rd[n] = 0;
    assert(client_read(p, rd) == 0);
    p->rcv_off += p->creq_take;
    if (atomic_load(&p->cresp_forwarded) == fwd) continue;
    if ((int)(atomic_load(&p->cresp_forwarded) - atomic_load(&p->cresp_completed)) > owed_max)
      owed_max = (int)(atomic_load(&p->cresp_forwarded) - atomic_load(&p->cresp_completed));
    assert(taken_n < 8 && p->rcv_off < sizeof(taken[0]));
    snprintf(taken[taken_n++], sizeof(taken[0]), "%.*s", (int)p->rcv_off, (char *)p->rcvbuf);
    p->rcv_off = p->parsed_off = 0;
  }
}
static void answered(proxy_fd_ent_t *p)
{
  atomic_fetch_add(&p->cresp_completed, 1);
  sp_h1_hold_done(p);
}
static int same(const char *got_, const char *want)
{
  return !strcmp(got_ + strspn(got_, "\r\n"), want);   /* an empty line before a request is no part of it */
}
#define R3 "POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
#define UP "GET /u HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n"
static void one_at_a_time(void)
{
  static const char all[] = R1 "\r\n" R2 R3;
  proxy_fd_ent_t *p;
  proxy_map_ent_t *node;
  int good = 0, cuts = 0, r;

  one_rule();
  p = conn(); node = (proxy_map_ent_t *)p->head;
  row(sp_h1_one_at_a_time(p), "one: an AI-gateway rule: yes");
  pools.no_hold = 1;
  row(!sp_h1_one_at_a_time(p), "one: with a prefill/decode, MCP or accelerated rule on the listener: no");
  pools.no_hold = 0; node->val.sockmap_en = 1;
  row(!sp_h1_one_at_a_time(p), "one: acceleration switched on later: no");
  node->val.sockmap_en = 0; atomic_store(&p->hc_accel, 1);
  row(!sp_h1_one_at_a_time(p), "one: a connection the kernel was given: no");
  atomic_store(&p->hc_accel, 0); pool.ai_gw_mode = 0;
  row(!sp_h1_one_at_a_time(p), "one: a single plain rule: no");
  pools.routes_by_request = 1;
  row(sp_h1_one_at_a_time(p), "one: plain rules that route each request: yes");
  pools.routes_by_request = 0; netid = 1;
  row(sp_h1_one_at_a_time(p), "one: a plain rule that forwards network identity: yes");
  with_index = 0;
  row(!sp_h1_one_at_a_time(p), "one: a listener without a rule: no");
  finish(p);

  /* Three requests and an empty line, in two reads cut at every place. */
  one_rule();
  for (size_t c = 0; c < sizeof(all); c++, cuts++) {
    int ok;

    p = conn(); taken_n = owed_max = 0;
    assert(write(client, all, c) == (ssize_t)c);
    event(p);
    assert(write(client, all + c, sizeof(all) - 1 - c) == (ssize_t)(sizeof(all) - 1 - c));
    ok = event(p) == 1 && taken_n == 1 && same(taken[0], R1);
    answered(p); ok = ok && p->creq_held && event(p) == 1 && taken_n == 2 && same(taken[1], R2);
    answered(p); ok = ok && p->creq_held && event(p) == 0 && taken_n == 3 && same(taken[2], R3);
    armed = 0; answered(p);
    ok = ok && !armed && !p->creq_held && !p->creq_rest && owed_max == 1 && !denies;
    good += ok;
    if (!ok) printf("     cut at %zu: %d taken, at most %d owed\n", c, taken_n, owed_max);
    finish(p);
  }
  printf("     %d of %d cuts\n", good, cuts);
  row(good == cuts && cuts == (int)sizeof(all), "one: three requests cut at every place: each alone, whole, after the answer before it");

  p = conn(); assert(write(client, R2, strlen(R2)) > 0);
  row(!sp_h1_hold_next(p) && !armed && !p->read_paused, "one: nothing owed: the client is read");
  atomic_store(&p->cresp_forwarded, 1);
  row(sp_h1_hold_next(p) && p->creq_held && p->read_paused && arm_type == NOTI_TYPE_HUP,
      "one: an answer owed and bytes there: left unread, the hang-up armed");
  armed = 0; sp_h1_hold_done(p);
  row(!armed, "one: its resume waits for the answer");
  atomic_store(&p->cresp_completed, 1); p->cache_head = (void *)p; sp_h1_hold_done(p);
  row(!armed, "one: and for the answer's bytes that are still queued");
  row(sp_h1_hold_next(p) && arm_type == (NOTI_TYPE_HUP | NOTI_TYPE_OUT),
      "one: with bytes queued the client is left unread and OUT stays armed");
  p->cache_head = NULL; armed = 0; sp_h1_hold_done(p);
  row(armed == 1 && p->creq_held && arm_type == (NOTI_TYPE_IN | NOTI_TYPE_OUT | NOTI_TYPE_HUP),
      "one: the answer is out: armed for an event that comes at once");
  atomic_store(&p->cresp_forwarded, 2); p->cresp_lost = 1;
  row(!sp_h1_hold_next(p), "one: an answer that could not be framed is not waited for");
  p->cresp_lost = 0; p->creq_blk.open = 1;
  row(!sp_h1_hold_next(p), "one: a request under way is read to its end");
  finish(p);
  p = conn(); atomic_store(&p->cresp_forwarded, 1); armed = 0;
  row(!sp_h1_hold_next(p) && !armed, "one: an answer owed and no bytes: the client stays armed for reading");
  atomic_store(&p->cresp_completed, 1); sp_h1_hold_done(p);
  row(!armed, "one: nothing waits: an answer's end arms nothing");
  assert(client_read(p, UP) == 0 && write(client, "x", 1) == 1);
  row(!sp_h1_hold_next(p), "one: behind an upgrade request the client is read");
  finish(p);
  /* The next request is in the TLS library alone: none of it was read. */
  p = conn(); p->ssl = p; tls_pending = 5; armed = 0;
  atomic_store(&p->cresp_forwarded, 1); sp_h1_hold_done(p); r = armed;
  atomic_store(&p->cresp_completed, 1); sp_h1_hold_done(p);
  row(!r && armed == 1 && p->creq_held && arm_type == (NOTI_TYPE_IN | NOTI_TYPE_OUT | NOTI_TYPE_HUP),
      "one: TLS library a stub: bytes in it alone are taken once the answer is out");
  p->creq_held = armed = 0;
  p->read_paused = 1; sp_h1_hold_done(p); p->read_paused = 0;
  p->h2_session = (void *)p; sp_h1_hold_done(p); p->h2_session = NULL;
  p->odir = 1; sp_h1_hold_done(p); p->odir = 0;
  pools.no_hold = 1; sp_h1_hold_done(p); pools.no_hold = 0;
  tls_pending = 0; sp_h1_hold_done(p);
  row(!armed && !p->creq_held, "one: TLS library a stub: not for a client paused otherwise, HTTP/2, a backend, "
      "another listener, or with nothing in it");
  finish(p);
  with_index = 0;
}
int main(void)
{
  proxy_fd_ent_t *p;
  int r;

  log_set_quiet(1);
  context.ns = &context;
  rule(1, 0, 1, 0);
  p = conn(); served(p); r = client_read(p, R2 R1); finish(p);
  row(r == -1 && early("bad_request") && names_nobody(), "record: a served request, then two requests in one read: the 400 names nobody");
  p = conn(); served(p); r = client_read(p, "\x01\x02 / HTTP/1.1\r\n\r\n"); finish(p);
  row(r == -1 && early("bad_request") && names_nobody(), "record: a served request, then one that cannot be parsed: the 400 names nobody");
  p = conn(); served(p);
  assert(client_read(p, "GET /b HTTP/1.1\r\nHo") == 0); p->rcv_off = 19;   /* held until the head ends */
  r = client_read(p, "st: a\r\n\r\n" R1); finish(p);
  row(r == -1 && early("bad_request") && names_nobody(), "record: a head cut over two reads, the second with the next request: the 400 names nobody");
  /* The refusal's record is about the refused request only: what the
   * connection still has to settle for the earlier one is as it was. */
  for (int k = 0; k < 2; k++) {
    p = conn(); served(p);
    r = client_read(p, k ? "\x01\x02 / HTTP/1.1\r\n\r\n" : R2 R1);
    proxy_ai_record_completion(p); finish(p);
    row(r == -1 && done.n == 1 && done.status == 200 && !strcmp(done.tenant, "earlier") &&
        !strcmp(done.key, "earlier") && !strcmp(done.user, "earlier"),
        k ? "settle: after the refusal of one that cannot be parsed, the same" :
            "settle: after the refused read the earlier request's completion carries its own tenant, key and user");
  }
  rule(1, 0, 1, 1);
  p = conn(); served(p); r = client_read(p, R2 R1); finish(p);
  row(r == -1 && names_nobody(), "record: the same on an MCP rule: the refusal names nobody");
  rule(1, 0, 1, 0);
  p = conn(); r = client_read(p, R1 R2); finish(p);
  row(r == -1 && early("bad_request") && names_nobody(), "record: two requests in a connection's first read: the 400 names nobody");
  /* The routing parser has begun request 2: ID and identity are its own. */
  p = conn(); served(p);
  assert(client_read(p, "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo") == 0);
  p->rcv_off = p->parsed_off = 50; p->parser.finish = HTTP_FINISH_UNSAFE;
  p->resp_request_id[0] = 0; SET(vllm_request_id, "own"); identity(p, "");
  r = client_read(p, "dy" R2); finish(p);
  row(r == -1 && early("bad_request") && !strcmp(rec.id, "own") && !rec.tenant[0],
      "record: a buffered request, then its end with the next one: the 400 names that request");
  p = conn(); served(p);
  assert(client_read(p, "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo") == 0);
  p->stream_body_remaining = 2; SET(resp_request_id, "own"); identity(p, "own");
  r = client_read(p, "dy" R2); finish(p);
  row(r == -1 && early("bad_request") && !strcmp(rec.id, "own") && !strcmp(rec.tenant, "own"),
      "record: an admitted request whose body streams, then its end with the next one: the 400 names that request");

  p = conn(); p->http_pipelined = 1; assert(pd_check_request_body(p) == -1); finish(p);
  memcpy(pd_text, got, sizeof(pd_text) - 1);   /* the prefill/decode path's own answer, as the client gets it */
  assert(strstr(pd_text, "\"max_body_bytes\":786432}") && strstr(pd_text, "Content-Length: ") &&
         strstr(pd_text, "Connection: close\r\n") && strstr(pd_text, "\"detail\":"));
  rule(1, 1, 0, 0);
  p = conn(); r = client_read(p, R1 R2); finish(p);
  row(r == -1 && pd_answer(), "pd: two requests in one read: pd_pipelining_unsupported, nothing relayed");
  p = conn(); served(p); r = client_read(p, R2 R1); finish(p);
  row(r == -1 && pd_answer(), "pd: two requests in a later read: the same");
  p = conn(); r = client_read(p, R1 "GET /b HT"); finish(p);
  row(r == -1 && pd_answer(), "pd: a request and the start of the next in one read: the same");
  p = conn(); assert(client_read(p, "GET /b HTTP/1.1\r\nHo") == 0); p->rcv_off = 19;
  r = client_read(p, "st: a\r\n\r\n" R1); finish(p);
  row(r == -1 && pd_answer(), "pd: the end of a request and the next in one read: the same");
  p = conn(); assert(client_read(p, R1) == 0); p->rcv_off = 0; r = client_read(p, R2 R1); finish(p);
  row(r == -1 && !got[0] && !denies, "pd: two requests in a read under an answer still owed: nothing written, nothing relayed");
  p = conn();
  while (send(p->fd, got, sizeof(got), MSG_DONTWAIT) > 0) ;
  r = client_read(p, R1 R2);
  row(r == 1 && p->pd_reply.active && p->read_paused && armed == 1 && denies == 1,
      "pd: a client that is not reading: the answer waits for it, nothing relayed");
  finish(p);
  p = conn(); r = client_read(p, R1); finish(p);
  row(r == 0 && !got[0] && !denies, "pd: one request in one read: not refused");
  p = conn(); served(p); r = client_read(p, "\x01\x02 / HTTP/1.1\r\n\r\n"); finish(p);
  row(r == -1 && early("bad_request"), "pd: a request that cannot be parsed: bad_request, as before");
  rule(0, 1, 0, 0);
  p = conn(); r = client_read(p, R1 R2); finish(p);
  row(r == 0 && !got[0], "pd: api_key_auth not declared: left to the prefill/decode path, as before");
  rule(1, 1, 1, 0);
  p = conn(); r = client_read(p, R1 R2); finish(p);
  row(r == -1 && early("bad_request"), "pd: on a listener that routes by request: bad_request, as before");
  for (int policy = 1; policy <= 4; policy++) {
    char what[96];
    rule(policy, 0, 0, 0);
    p = conn(); r = client_read(p, R1 R2); finish(p);
    snprintf(what, sizeof(what), "pd: not a prefill/decode rule, api_key_auth mode %d: %s", policy,
             policy <= 2 ? "left to the parse phase" : "bad_request, the 400 names nobody");
    row(policy <= 2 ? r == 0 && !got[0] && !denies : r == -1 && early("bad_request") && names_nobody(), what);
    rule(policy, 0, 1, 0);
    p = conn(); r = client_read(p, R1 R2); finish(p);
    snprintf(what, sizeof(what), "pd: the same on a listener that routes by request, mode %d: bad_request", policy);
    row(r == -1 && early("bad_request"), what);
  }
  one_at_a_time();
  sp_pd_refusal_tick();
  printf("test_multi_read_refusal: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
'''
fixture = fixture.replace("/* PRODUCTION */", "\n".join(parts)).replace("/* SITE */", site)
with tempfile.TemporaryDirectory(prefix="multi-read-refusal-") as directory:
    test = Path(directory) / "test.c"
    binary = Path(directory) / "test"
    test.write_text(fixture)
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
        "-g", "-Wall", "-Wno-unused-function", "-ffunction-sections", "-fdata-sections",
        "-Wl,--gc-sections", "-I", str(root), str(test)] +
        [str(root / f) for f in ("sockproxy_pd_core.c", "sockproxy_refusal.c", "sockproxy_fc.c", "log.c", "llhttp.c", "httpapi.c", "http.c")] +
        ["-o", str(binary), "-lpthread", "-lssl", "-lcrypto"], check=True)
    sys.exit(subprocess.run([str(binary)]).returncode)
