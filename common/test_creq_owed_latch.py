#!/usr/bin/env python3
"""A request refused while an earlier answer is owed: nothing is counted,
recorded or written, and nothing more is read from the client.

Compiles the production sp_h1_framing_refuse (and sp_l7_end_owed where the
tree has it) and the read-entry guard of handle_client_data against stubs
that count every side effect. Rows: a plain rule and an AI-gateway rule, the
hold declined and the hold taken; then 64 queued read events, none of which
may be parsed. Control: with nothing owed, the 400 is counted once, as before.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parent
source = (root / "sockproxy_http.c").read_text()
header = (root / "sockproxy.h").read_text()


def func(decl):
    start = source.index(decl)
    end = source.index("\n}\n", start) + 3
    return source[start:end]


refuse = func("static int\nsp_h1_framing_refuse(")
# The close of a refusal with nothing owed: it latches the connection too,
# on the worker that owns the descriptor (the fixture's caller is the owner).
refused_close = func("static void\nsp_client_refused_latch(") + func("static void\nsp_client_refused_close(")
# What is queued for the client decides "an answer is owed" too, where the
# tree has it; the request ID's snapshot is forgotten as a request begin does.
has_txq = "static int\nsp_client_tx_queued(" in source
txq = func("static int\nsp_client_tx_queued(") if has_txq else ""
i = header.index("static inline void\nproxy_request_id_response_done(")
rid_done = header[i:header.index("\n}\n", i) + 3]
# The refusal forgets the snapshot through the one place a request begin
# forgets it (proxy_request_id_request_begin), where the tree routes it so.
has_rid_begin = "proxy_request_id_request_begin(pfe);" in refuse
rid_begin = func("static void\nproxy_request_id_request_begin(") if has_rid_begin else ""
has_r2 = "static int\nsp_l7_end_owed(" in source
end_owed = func("static int\nsp_l7_end_owed(") if has_r2 else ""
# A request head refused in the routing parser's callbacks (two Hosts, an
# empty Host, a header name too long), where the tree has it.
has_head = has_r2 and "static int\nsp_h1_head_refuse(" in source
head_refuse = func("static int\nsp_h1_head_refuse(") if has_head else ""
# Whether an earlier answer is owed, with the request being decided counted
# only once the framer has seen it end, where the tree has it.
has_owed_before = "static int\nsp_answer_owed_before(" in source
owed_before = func("static int\nsp_answer_owed_before(") if has_owed_before else ""
# With the requests of its buffer that were not sent left out, where the tree
# has it: the head refusal asks that one then, and the other is not built.
if "static int\nsp_answer_owed_unsent(" in source:
    owed_before = func("static int\nsp_answer_owed_unsent(")
start = source.index("int\nhandle_client_data(")
start = source.index("  if (!pfe->odir && pfe->ai_gw_denied)", start)
guard = source[start:source.index("\n\n", start)]

fixture = r'''
#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
enum llhttp_errno { HPE_OK = 0, HPE_INVALID_METHOD = 6 };
#define CREQ_RELAY  0
#define CREQ_REFUSE 1
#define CREQ_CLOSE  2
#define AI_GW_STAGE_FRAMING 7
#define MSG_NOSIGNAL 0x4000
#define SHUT_RD 0
#define SHUT_RDWR 2
#define log_debug(...) ((void)sizeof(printf(__VA_ARGS__)))  /* arguments used, never evaluated */
#define PROXY_ENT_LOCK(e) ((void)(e))
#define PROXY_ENT_UNLOCK(e) ((void)(e))
typedef struct {
  int fd, odir, ai_gw_mode;
  uint8_t ai_gw_denied;
  size_t rcv_off, parsed_off;
  _Atomic uint32_t cresp_forwarded, cresp_completed;
  void *cache_head;              /* client-bound bytes queued in the gateway */
  int cache_draining;
  char resp_request_id[64];      /* the request ID's snapshot */
  int resp_corr_set;
  uint8_t rid_fwd;
  uint8_t rid_prev_owed;         /* an earlier answer was owed when the request began */
  uint16_t metric_response_status;
  struct { int armed; } l7_hdr;  /* the header-completion clock */
  uint8_t refused_unbegun;       /* the record names nobody (test_multi_read_refusal.py) */
  size_t stream_body_remaining;
  struct { int finish; } parser;
  struct { int active; } pd_reply;
  uint8_t http_pipelined, http_first_chunked;
  size_t http_first_content_length;
  struct { uint8_t open; } creq_blk;   /* the framer: a request begun and not ended */
  uint32_t buf_reqs_done;        /* requests of this buffer the parser completed, none sent */
} proxy_fd_ent_t;
static inline void sp_hdr_disarm(void *c) { ((struct { int armed; } *)c)->armed = 0; }
#define RID_FWD_TAKEN     0x01
#define RID_FWD_UNSURE    0x02
#define RID_FWD_PREV_SEEN 0x04
static char rid_at_record[64];
static unsigned notes, denies, writes, mcp, shut_rdwr, parsed;
static int hold;
static int shutdown(int fd, int how) { (void)fd; assert(how == SHUT_RDWR); shut_rdwr++; return 0; }
/* As the production hold: bytes left in the buffer are a residue, never held. */
static int sp_client_eof_keep(proxy_fd_ent_t *pfe) { return hold && pfe->rcv_off == 0; }
#define HTTP_FINISH_UNSAFE 2
/* No prefill/decode rule here: its answer is test_multi_read_refusal.py's. */
static int sp_pd_multi_read(proxy_fd_ent_t *pfe) { (void)pfe; return 0; }
static int pd_check_request_body(proxy_fd_ent_t *pfe) { (void)pfe; return -1; }
static int sp_mcp_enabled(proxy_fd_ent_t *pfe) { (void)pfe; return 0; }
static int sp_mcp_h1_refuse(proxy_fd_ent_t *pfe, int s) { (void)pfe; (void)s; mcp++; return -1; }
static int proxy_note_local_refusal(proxy_fd_ent_t *pfe, uint16_t s) { (void)pfe; (void)s; notes++; return 1; }
static void proxy_record_local_deny(proxy_fd_ent_t *pfe, int stage, int s, const char *c) {
  (void)stage; (void)s; (void)c;
  if (!pfe->ai_gw_mode) return;    /* the production record returns early on a plain rule */
  denies++;
  snprintf(rid_at_record, sizeof(rid_at_record), "%s", pfe->resp_request_id);  /* proxy_request_id's fallback */
}
/* PRODUCTION_RID_DONE */
/* PRODUCTION_RID_BEGIN */
/* PRODUCTION_TXQ */
static long sp_raw_refusal_write(proxy_fd_ent_t *pfe, const void *b, size_t n, int f, int st) {
  (void)pfe; (void)b; (void)f; (void)st; writes++; return (long)n;
}
static struct { void *ns; } proxy_ctx, *proxy_struct = &proxy_ctx;
static int notify_owner_thr(void *ctx, int fd) { (void)ctx; (void)fd; return 0; }
static int notify_worker_id(void) { return 0; }
/* PRODUCTION_REFUSED_CLOSE */
/* PRODUCTION_REFUSE */
/* PRODUCTION_END_OWED */
#ifdef HAVE_HEAD_REFUSE
/* what the refusal writes with nothing owed: the gateway's JSON 400 */
static int sp_h1_json_refuse(proxy_fd_ent_t *pfe, const char *code) {
  (void)code;
  if (pfe->ai_gw_denied) return -1;
  pfe->ai_gw_denied = 1; writes++; shutdown(pfe->fd, SHUT_RDWR);
  return -1;
}
/* PRODUCTION_OWED_BEFORE */
/* PRODUCTION_HEAD_REFUSE */
#endif
static int read_event(proxy_fd_ent_t *pfe) {
/* PRODUCTION_GUARD */
  parsed++;
  return 0;
}
static void reset(void) { notes = denies = writes = mcp = shut_rdwr = parsed = 0; }
static void owed(const char *what, int ai, int held, int r2) {
  proxy_fd_ent_t c = { .fd = 70, .ai_gw_mode = ai, .rcv_off = 9 };
  atomic_store(&c.cresp_forwarded, 3);   /* 2 answered, 1 owed, 1 framed by this read */
  atomic_store(&c.cresp_completed, 1);
  reset(); hold = held;
  c.l7_hdr.armed = 1;
  int rc;
#ifdef HAVE_END_OWED
  rc = r2 ? sp_l7_end_owed(&c, 2) : sp_h1_framing_refuse(&c, CREQ_REFUSE, HPE_INVALID_METHOD, 2);
#else
  (void)r2;
  rc = sp_h1_framing_refuse(&c, CREQ_REFUSE, HPE_INVALID_METHOD, 2);
#endif
  assert(rc == (held ? 1 : -1));
  assert(c.ai_gw_denied == 1);
  assert(atomic_load(&c.cresp_forwarded) == 2);
  assert(notes == 0 && denies == 0 && writes == 0 && mcp == 0);
  assert(shut_rdwr == (held ? 0u : 1u));
  for (int e = 0; e < 64; e++) assert(read_event(&c) == -1);
  assert(parsed == 0);
  assert(c.l7_hdr.armed == 0);   /* no header deadline on a latched, held connection */
  printf("ok %s\n", what);
}
int main(void) {
  owed("R1 plain rule, no hold: closed, nothing counted", 0, 0, 0);
  owed("R1 plain rule, held", 0, 1, 0);
  owed("R1 AI-gateway rule, no hold", 1, 0, 0);
  owed("R1 AI-gateway rule, held", 1, 1, 0);
#ifdef HAVE_END_OWED
  owed("R2 plain rule, no hold", 0, 0, 1);
  owed("R2 plain rule, held", 0, 1, 1);
  owed("R2 AI-gateway rule, no hold", 1, 0, 1);
  owed("R2 AI-gateway rule, held", 1, 1, 1);
#endif
  /* control: nothing owed, a plain rule - the 400 as before, counted once as
   * a local answer, no AI-gateway deny record; the connection is latched */
  proxy_fd_ent_t p = { .fd = 71 };
  atomic_store(&p.cresp_forwarded, 1); atomic_store(&p.cresp_completed, 1);
  reset();
  assert(sp_h1_framing_refuse(&p, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
  assert(notes == 1 && denies == 0 && writes == 1 && shut_rdwr == 1 && p.ai_gw_denied == 1);
  /* the same on an AI-gateway rule records the framing deny */
  proxy_fd_ent_t a = { .fd = 72, .ai_gw_mode = 1 };
  atomic_store(&a.cresp_forwarded, 1); atomic_store(&a.cresp_completed, 1);
  reset();
  assert(sp_h1_framing_refuse(&a, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
  assert(notes == 1 && denies == 1 && writes == 1);
  /* Q1, Q2: the counters say nothing is owed, but the client has bytes of
   * the earlier answer still queued in the gateway (or being drained): a 400
   * written now would overtake them and the close would cut them. It is the
   * owed path: nothing written, nothing counted, nothing more read. */
  for (int draining = 0; draining <= 1; draining++) {
    proxy_fd_ent_t q = { .fd = 74 };
    atomic_store(&q.cresp_forwarded, 1); atomic_store(&q.cresp_completed, 1);
    static int queued;
    if (draining) q.cache_draining = 1; else q.cache_head = &queued;
    reset(); hold = 0;
    assert(sp_h1_framing_refuse(&q, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
    assert(writes == 0 && notes == 0 && denies == 0 && q.ai_gw_denied == 1 && shut_rdwr == 1);
    printf("ok Q%d refusal with client-bound bytes %s: the owed path, nothing written\n",
           draining + 1, draining ? "being drained" : "still queued");
  }
  /* ID1: an AI-gateway rule, nothing owed or queued, the earlier request's ID
   * still in the snapshot: the refusal's deny record carries no ID of an
   * earlier request (a request refused before it has an ID of its own). */
  proxy_fd_ent_t r = { .fd = 75, .ai_gw_mode = 1 };
  atomic_store(&r.cresp_forwarded, 1); atomic_store(&r.cresp_completed, 1);
  snprintf(r.resp_request_id, sizeof(r.resp_request_id), "capRGk-first");
  reset(); rid_at_record[0] = 'x'; rid_at_record[1] = 0;
  assert(sp_h1_framing_refuse(&r, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
  assert(denies == 1 && writes == 1);
  assert(rid_at_record[0] == '\0');
  puts("ok ID1 the refusal is not recorded under the earlier request's ID");
#ifdef HAVE_HEAD_REFUSE
  /* H1-H4: a head refused in the routing parser's callbacks while an earlier
   * answer is owed (the counters) or its bytes are still queued: nothing is
   * written into that answer; latched; closed, or held where the rule holds.
   * The counters count the refused request itself (framed before it is
   * parsed), as at a policy answer. */
  for (int k = 0; k < 4; k++) {
    proxy_fd_ent_t h = { .fd = 77 };
    static int queued_h;
    int by_queue = k & 1, held = (k >> 1) & 1;
    if (by_queue) { atomic_store(&h.cresp_forwarded, 2); atomic_store(&h.cresp_completed, 1); h.cache_head = &queued_h; }
    else { atomic_store(&h.cresp_forwarded, 3); atomic_store(&h.cresp_completed, 1); }
    reset(); hold = held; h.l7_hdr.armed = 1;
    assert(sp_h1_head_refuse(&h, "duplicate_host") == -1);
    assert(h.l7_hdr.armed == 0);   /* the clock its begin armed is not left to cut the held answer */
    assert(writes == 0 && notes == 0 && denies == 0 && mcp == 0);
    assert(h.ai_gw_denied == 1);
    assert(shut_rdwr == (held ? 0u : 1u));
    assert(atomic_load(&h.cresp_forwarded) == (by_queue ? 1u : 2u));
    for (int e = 0; e < 64; e++) assert(read_event(&h) == -1);
    assert(parsed == 0);
    printf("ok H%d head refusal with an answer %s%s: nothing written\n", k + 1,
           by_queue ? "still queued" : "owed", held ? ", held" : "");
  }
  /* H5, control: nothing owed or queued: the 400, once */
  proxy_fd_ent_t h5 = { .fd = 78 };
  atomic_store(&h5.cresp_forwarded, 2); atomic_store(&h5.cresp_completed, 1);
  reset(); hold = 0;
  assert(sp_h1_head_refuse(&h5, "duplicate_host") == -1);
  assert(writes == 1 && h5.ai_gw_denied == 1 && shut_rdwr == 1);
  puts("ok H5 head refusal with nothing owed: the 400");
  /* H6: request 1 still owed (framed, not completed); request 2's head
   * refused while its body is still arriving, so the framer has not counted
   * it: an answer is owed, nothing is written, and the count is left at
   * request 1. */
  proxy_fd_ent_t h6 = { .fd = 79 };
  h6.creq_blk.open = 1;
  atomic_store(&h6.cresp_forwarded, 1); atomic_store(&h6.cresp_completed, 0);
  reset(); hold = 0;
  assert(sp_h1_head_refuse(&h6, "duplicate_host") == -1);
  assert(writes == 0 && h6.ai_gw_denied == 1 && shut_rdwr == 1);
  assert(atomic_load(&h6.cresp_forwarded) == 1u);
  puts("ok H6 head refused while its body is still arriving, request 1 owed: nothing written");
  /* H7: nothing framed at all and the framer between two requests: the
   * count before is 0, not a wrap, so nothing is owed and the 400 is
   * written. */
  proxy_fd_ent_t h7 = { .fd = 80 };
  atomic_store(&h7.cresp_forwarded, 0); atomic_store(&h7.cresp_completed, 0);
  reset(); hold = 0;
  assert(sp_h1_head_refuse(&h7, "duplicate_host") == -1);
  assert(writes == 1 && shut_rdwr == 1);
  puts("ok H7 nothing framed, framer between requests: not owed, the 400");
  /* H8: a whole request and the refused head in one buffer, the answers
   * before them all in: the whole one was not sent, so nothing is owed. H9:
   * the same with an answer owed: the count is left at the requests sent. */
  proxy_fd_ent_t h8 = { .fd = 81, .buf_reqs_done = 1 };
  atomic_store(&h8.cresp_forwarded, 3); atomic_store(&h8.cresp_completed, 1);
  reset(); hold = 0;
  assert(sp_h1_head_refuse(&h8, "duplicate_host") == -1);
  assert(writes == 1 && shut_rdwr == 1);
  puts("ok H8 head refused behind a request of its buffer, nothing owed: the 400");
  proxy_fd_ent_t h9 = { .fd = 82, .buf_reqs_done = 1 };
  atomic_store(&h9.cresp_forwarded, 4); atomic_store(&h9.cresp_completed, 1);
  reset(); hold = 0;
  assert(sp_h1_head_refuse(&h9, "duplicate_host") == -1);
  assert(writes == 0 && h9.ai_gw_denied == 1 && atomic_load(&h9.cresp_forwarded) == 2u);
  puts("ok H9 the same with an answer owed: nothing written, the count at the requests sent");
#endif
  /* a backend leg is never gated by the flag */
  proxy_fd_ent_t b = { .fd = 73, .odir = 1, .ai_gw_denied = 1 };
  reset(); assert(read_event(&b) == 0 && parsed == 1);
  puts("PASS refusal while an answer is owed: no count, record or write; no later read parsed");
}
'''
fixture = (fixture.replace("/* PRODUCTION_RID_DONE */", rid_done)
           .replace("/* PRODUCTION_RID_BEGIN */", rid_begin)
           .replace("/* PRODUCTION_TXQ */", txq)
           .replace("/* PRODUCTION_REFUSED_CLOSE */", refused_close)
           .replace("/* PRODUCTION_REFUSE */", refuse)
           .replace("/* PRODUCTION_END_OWED */", end_owed)
           .replace("/* PRODUCTION_OWED_BEFORE */", owed_before)
           .replace("/* PRODUCTION_HEAD_REFUSE */", head_refuse)
           .replace("/* PRODUCTION_GUARD */", guard))
if has_r2:
    fixture = "#define HAVE_END_OWED 1\n" + fixture
if has_head:
    fixture = "#define HAVE_HEAD_REFUSE 1\n" + fixture
with tempfile.TemporaryDirectory(prefix="creq-owed-latch-") as directory:
    test = Path(directory) / "test.c"
    binary = Path(directory) / "test"
    test.write_text(fixture)
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
        "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
        str(test), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
