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


def func(decl):
    start = source.index(decl)
    end = source.index("\n}\n", start) + 3
    return source[start:end]


refuse = func("static int\nsp_h1_framing_refuse(")
has_r2 = "static int\nsp_l7_end_owed(" in source
end_owed = func("static int\nsp_l7_end_owed(") if has_r2 else ""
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
typedef struct {
  int fd, odir, ai_gw_mode;
  uint8_t ai_gw_denied;
  size_t rcv_off;
  _Atomic uint32_t cresp_forwarded, cresp_completed;
} proxy_fd_ent_t;
static unsigned notes, denies, writes, mcp, shut_rdwr, parsed;
static int hold;
static int shutdown(int fd, int how) { (void)fd; assert(how == SHUT_RDWR); shut_rdwr++; return 0; }
static int sp_client_eof_keep(proxy_fd_ent_t *pfe) { (void)pfe; return hold; }
static int sp_mcp_enabled(proxy_fd_ent_t *pfe) { (void)pfe; return 0; }
static int sp_mcp_h1_refuse(proxy_fd_ent_t *pfe, int s) { (void)pfe; (void)s; mcp++; return -1; }
static int proxy_note_local_refusal(proxy_fd_ent_t *pfe, uint16_t s) { (void)pfe; (void)s; notes++; return 1; }
static void proxy_record_local_deny(proxy_fd_ent_t *pfe, int stage, int s, const char *c) {
  (void)stage; (void)s; (void)c;
  if (pfe->ai_gw_mode) denies++;   /* the production record returns early on a plain rule */
}
static long sp_raw_refusal_write(proxy_fd_ent_t *pfe, const void *b, size_t n, int f, int st) {
  (void)pfe; (void)b; (void)f; (void)st; writes++; return (long)n;
}
/* PRODUCTION_REFUSE */
/* PRODUCTION_END_OWED */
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
   * a local answer, no AI-gateway deny record */
  proxy_fd_ent_t p = { .fd = 71 };
  atomic_store(&p.cresp_forwarded, 1); atomic_store(&p.cresp_completed, 1);
  reset();
  assert(sp_h1_framing_refuse(&p, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
  assert(notes == 1 && denies == 0 && writes == 1 && shut_rdwr == 1 && p.ai_gw_denied == 0);
  /* the same on an AI-gateway rule records the framing deny */
  proxy_fd_ent_t a = { .fd = 72, .ai_gw_mode = 1 };
  atomic_store(&a.cresp_forwarded, 1); atomic_store(&a.cresp_completed, 1);
  reset();
  assert(sp_h1_framing_refuse(&a, CREQ_REFUSE, HPE_INVALID_METHOD, 1) == -1);
  assert(notes == 1 && denies == 1 && writes == 1);
  /* a backend leg is never gated by the flag */
  proxy_fd_ent_t b = { .fd = 73, .odir = 1, .ai_gw_denied = 1 };
  reset(); assert(read_event(&b) == 0 && parsed == 1);
  puts("PASS refusal while an answer is owed: no count, record or write; no later read parsed");
}
'''
fixture = (fixture.replace("/* PRODUCTION_REFUSE */", refuse)
           .replace("/* PRODUCTION_END_OWED */", end_owed)
           .replace("/* PRODUCTION_GUARD */", guard))
if has_r2:
    fixture = "#define HAVE_END_OWED 1\n" + fixture
with tempfile.TemporaryDirectory(prefix="creq-owed-latch-") as directory:
    test = Path(directory) / "test.c"
    binary = Path(directory) / "test"
    test.write_text(fixture)
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
        "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
        str(test), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
