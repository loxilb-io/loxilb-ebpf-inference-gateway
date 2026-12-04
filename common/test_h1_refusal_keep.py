#!/usr/bin/env python3
"""A kept local refusal keeps the connection only for the request it answers.

Compiles the production sp_h1_refusal_keeps_connection against a stub entry.
Rows, each with request 1 whole in the buffer and refused:
  K1 nothing after it: kept.
  K2 a later request framed whole in the same buffer: not kept.
  K3 a later request begun and not ended (its head still arriving): not kept.
  K4 request 1's body not whole (control): not kept.
A kept connection's reset empties the buffer, so a later request kept behind
the refusal would be dropped unanswered and the next answer read as its own.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
source = (root / "sockproxy_http.c").read_text()
decl = "static int\nsp_h1_refusal_keeps_connection("
start = source.index(decl)
keep = source[start:source.index("\n}\n", start) + 3]

prefix = r'''
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { uint8_t open; } creq_block_t;
typedef struct proxy_fd_ent {
  int odir;
  void *h2_session;
  uint8_t http_body_complete, is_streamable, reap_resp;
  creq_block_t creq_blk;
  _Atomic uint32_t cresp_forwarded, cresp_completed;
} proxy_fd_ent_t;
'''
test = r'''
static proxy_fd_ent_t one(uint32_t fwd, uint8_t open, uint8_t whole) {
  proxy_fd_ent_t p = { .odir = 0, .http_body_complete = whole };
  p.creq_blk.open = open;
  atomic_store(&p.cresp_forwarded, fwd);   /* requests framed whole */
  atomic_store(&p.cresp_completed, 4);     /* answered before request 1 */
  return p;
}
int main(void) {
  int bad = 0;
  proxy_fd_ent_t p;
#define ROW(name, want, ...) do { p = one(__VA_ARGS__); \
    int got = sp_h1_refusal_keeps_connection(&p); \
    printf("%s %s\n", got == (want) ? "ok  " : "FAIL", name); bad |= got != (want); } while (0)
  ROW("K1 request 1 alone: kept", 1, 5, 0, 1);
  ROW("K2 a later request framed whole behind it: not kept", 0, 6, 0, 1);
  ROW("K3 a later request begun behind it: not kept", 0, 5, 1, 1);
  ROW("K4 request 1's body not whole: not kept", 0, 5, 0, 0);
  puts(bad ? "FAILED" : "test_h1_refusal_keep: ok");
  return bad;
}
'''
with tempfile.TemporaryDirectory() as d:
    c = Path(d) / "t.c"
    c.write_text(prefix + keep + test)
    cc = os.environ.get("CC", "cc")
    r = subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-o", str(Path(d) / "t"), str(c)])
    if r.returncode:
        print("FAIL: the fixture does not compile against the tree")
        sys.exit(1)
    sys.exit(subprocess.run([str(Path(d) / "t")]).returncode)
