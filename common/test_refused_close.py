#!/usr/bin/env python3
"""A refusal that ends the client's connection: nothing the client sends
after it is parsed or relayed.

A local refusal writes its answer and shuts the socket, but the socket's
teardown comes with a later event. A read that is already queued is handled
first; unless the refusal latched the connection, that read is parsed as a new
request, or relayed with the refused request's bytes still in the buffer.

Rows:
  HELPER     sp_client_refused_close and sp_client_refused_latch (the
             production functions, compiled against stubs): on the worker
             that owns the descriptor the buffer offsets are zeroed and the
             latch is set before the socket is shut, and 64 queued read
             events are all turned away at the read entry of
             handle_client_data. On any other thread (HELPER-NOT-OWNER, and
             HELPER-NO-WORKER for a thread that is no worker) the three
             fields are left as they are and the socket is still shut.
             LATCH-OWNER: the latch alone sets them and shuts nothing.
             CLOSE-SHAPE: the close is the latch and the shutdown, and
             writes no field itself.
  SITE-*     each refusal that ends the connection closes through it:
             the failure exits of setup_proxy_path (no endpoint among
             them), the framer's 400 with nothing owed, a model that cannot
             be found in a streamed body, a capacity refusal that ends the
             connection, and the closes of handle_client_data (the header
             deadline, a full buffer, the parse 400, the closes of a rule
             that writes X-Forwarded-*, a held connection whose pool is
             gone, client bytes while a streamed answer runs).
  SENDER-*   the admission gate's sender and the MCP refusal set the latch
             themselves.
  LIST       every other bare shutdown of the client socket in the functions
             of the client read path is on the list below, with the reason
             it needs no latch. A new one fails this row until it is either
             routed through the helper or listed.

The two sites whose sender has shut the socket already (a model that cannot
be found in a streamed body, the capacity exit on a kept backend connection)
call the latch alone.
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
HELPER = "sp_client_refused_close"
LATCHER = "sp_client_refused_latch"
BARE = re.compile(r"(?<![A-Za-z_])shutdown\(pfe->fd,\s*SHUT_RDWR\)")
LATCH = re.compile(r"pfe->ai_gw_denied\s*=\s*1;")
failed = []


def row(name, ok, what):
    print("%s %s: %s" % ("ok" if ok else "FAIL", name, what))
    if not ok:
        failed.append(name)


def func(decl):
    start = source.index(decl)
    return source[start:source.index("\n}\n", start) + 3]


def between(text, begin, end):
    """The text from `begin` to the first `end` after it, or None."""
    i = text.find(begin)
    j = text.find(end, i + len(begin)) if i >= 0 else -1
    return text[i:j + len(end)] if j >= 0 else None


# ---- HELPER: the production functions and the production read-entry guard
decl = "static void\n%s(proxy_fd_ent_t *pfe)" % HELPER
latch_decl = "static void\n%s(proxy_fd_ent_t *pfe)" % LATCHER
CASES = (("HELPER", "owner", "offsets zeroed and latch set before the shutdown; 64 queued reads turned away"),
         ("HELPER-NOT-OWNER", "other", "on another worker the three fields are untouched and the socket is shut"),
         ("HELPER-NO-WORKER", "none", "on a thread that is no worker, with no owner known, the same"),
         ("LATCH-OWNER", "latch", "the latch alone sets the three fields and shuts nothing"))
if decl not in source:
    for name, _, what in CASES:
        row(name, False, "no %s in sockproxy_http.c" % HELPER)
else:
    start = source.index("int\nhandle_client_data(")
    start = source.index("  if (!pfe->odir && pfe->ai_gw_denied)", start)
    guard = source[start:source.index("\n\n", start)]
    has_latch = latch_decl in source
    fixture = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SHUT_RDWR 2
typedef struct { int fd, odir; uint8_t ai_gw_denied; size_t rcv_off, parsed_off; } proxy_fd_ent_t;
static struct { void *ns; } proxy_ctx, *proxy_struct = &proxy_ctx;
static int owner_thr, worker_id;        /* what the notifier answers */
static proxy_fd_ent_t *closing;
static unsigned shut, parsed, skipped, latched_at_shut;
__attribute__((unused)) static int notify_owner_thr(void *ctx, int fd) {
  assert(ctx == proxy_struct->ns && fd == closing->fd);
  return owner_thr;
}
__attribute__((unused)) static int notify_worker_id(void) { return worker_id; }
#define log_debug(...) (skipped++)
static int shutdown(int fd, int how) {
  assert(how == SHUT_RDWR && fd == closing->fd);
  latched_at_shut = closing->ai_gw_denied == 1 && closing->rcv_off == 0 && closing->parsed_off == 0;
  shut++;
  return 0;
}
/* PRODUCTION_HELPER */
static int read_event(proxy_fd_ent_t *pfe) {
/* PRODUCTION_GUARD */
  parsed++;
  return 0;
}
int main(int argc, char **argv) {
  proxy_fd_ent_t c = { .fd = 70, .rcv_off = 417, .parsed_off = 212 };
  const char *arm = argc > 1 ? argv[1] : "";
  closing = &c;
  if (!strcmp(arm, "owner")) {
    owner_thr = 1; worker_id = 1;
    assert(read_event(&c) == 0 && parsed == 1);    /* control: an open connection is read */
    sp_client_refused_close(&c);
    /* latched and emptied BEFORE the socket is shut */
    assert(shut == 1 && latched_at_shut && skipped == 0);
    assert(c.ai_gw_denied == 1 && c.rcv_off == 0 && c.parsed_off == 0);
    parsed = 0;
    for (int e = 0; e < 64; e++) assert(read_event(&c) == -1);
    assert(parsed == 0);
    proxy_fd_ent_t b = { .fd = 71, .odir = 1, .ai_gw_denied = 1 };
    assert(read_event(&b) == 0 && parsed == 1);    /* a backend leg is never gated by the latch */
    return 0;
  }
  if (!strcmp(arm, "other") || !strcmp(arm, "none")) {
    /* the listener's thread (worker 2 of two relay workers), or a thread
     * that is no worker asking about a descriptor the notifier cannot place */
    owner_thr = arm[0] == 'o' ? 0 : -1; worker_id = arm[0] == 'o' ? 2 : -1;
    sp_client_refused_close(&c);
    assert(shut == 1 && !latched_at_shut);
    assert(c.ai_gw_denied == 0 && c.rcv_off == 417 && c.parsed_off == 212);
    assert(skipped == 1);                          /* and it says so, once */
    assert(read_event(&c) == 0 && parsed == 1);    /* the owner goes on reading until the teardown */
    return 0;
  }
#ifdef HAVE_LATCH
  if (!strcmp(arm, "latch")) {
    owner_thr = 1; worker_id = 1;
    sp_client_refused_latch(&c);
    assert(shut == 0 && skipped == 0);
    assert(c.ai_gw_denied == 1 && c.rcv_off == 0 && c.parsed_off == 0);
    return 0;
  }
#endif
  return 2;
}
""".replace("/* PRODUCTION_HELPER */", (func(latch_decl) if has_latch else "") + func(decl)
            ).replace("/* PRODUCTION_GUARD */", guard)
    with tempfile.TemporaryDirectory(prefix="refused-close-") as directory:
        test = Path(directory) / "test.c"
        binary = Path(directory) / "test"
        test.write_text(fixture)
        built = subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
            "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined"] +
            (["-DHAVE_LATCH"] if has_latch else []) + [str(test), "-o", str(binary)])
        for name, arm, what in CASES:
            ran = built.returncode == 0 and subprocess.run([str(binary), arm]).returncode == 0
            row(name, ran, what)
    close = func(decl)
    row("CLOSE-SHAPE", has_latch and LATCHER + "(pfe);" in close and bool(BARE.search(close)) and
        close.index(LATCHER + "(pfe);") < BARE.search(close).start() and "pfe->rcv_off" not in close and
        "pfe->parsed_off" not in close and not LATCH.search(close),
        "the close is the latch, then the shutdown; it writes no field itself")

# ---- SITE-*: (name, the function, where the refusal's close begins, where it ends)
SITES = [
    ("SITE-NO-ENDPOINT", "static int\nsetup_proxy_path(",
     'proxy_log_always("no endpoint", key);', "return -1;"),
    ("SITE-FRAMING-400", "static int\nsp_h1_framing_refuse(",
     "sp_raw_refusal_write(pfe, smuggle_400", "return -1;"),
    ("SITE-MODEL-EARLY", "static void\nsp_h1_stream_model_unresolvable(",
     '"model_required_early");', "\n}\n"),
    ("SITE-FWD-FOR-PARSE", "int\nhandle_client_data(",
     "static const char fwd_for_400[]", "return -1;"),
    ("SITE-FWD-FOR-HEADS", "static int\npd_setup_and_forward(int fd, proxy_fd_ent_t *pfe,\n",
     "the request heads cannot be rewritten whole", "return SP_FWD_RESTART;"),
    ("SITE-KEPT-LEG-CAPACITY", "static int\npd_setup_and_forward(int fd, proxy_fd_ent_t *pfe,\n",
     "if (g != 0)", "return SP_FWD_RESTART;"),
    ("SITE-BACKEND-METADATA", "static int\nsetup_proxy_path(",
     "after skmap key extraction failure", "return -1;"),
    ("SITE-BACKEND-REGISTER", "static int\nsetup_proxy_path(",
     "after notify registration failure", "return -1;"),
    ("SITE-MTLS-CN", "static int\nsetup_proxy_path(",
     "Client certificate validation failed for fd", "return -1;"),
    ("SITE-CAPACITY-UNFORMATTED", "int\nsp_h1_send_capacity_deny(",
     '"capacity refusal", pfe->fd, status);', "lb_err_body_sent = 1;"),
    ("SITE-CAPACITY-CUT-SHORT", "static int\nsp_fc_h1_refuse(",
     "A refusal cut short leaves", "keep = 0;"),
    ("SITE-FWD-FOR-REST", "int\nhandle_client_data(",
     "the rest of a request whose head has gone: %s", "return -1;"),
    ("SITE-HELD-NEXT-REQUEST", "int\nhandle_client_data(",
     "begins the next: not relayed, closing", "return -1;"),
    ("SITE-HEADER-DEADLINE", "int\nhandle_client_data(",
     "fd=%d: header-completion deadline %ums exceeded", "return -1;"),
    ("SITE-HELD-BEHIND-HEAD", "int\nhandle_client_data(",
     "if (creq_block_held_expired(", "return -1;"),
    ("SITE-BUFFER-FULL", "int\nhandle_client_data(",
     "BUFFER OVERFLOW: Request too large", "return -1;"),
    ("SITE-PARSE-400", "int\nhandle_client_data(",
     "received and a refusal at the framing stage", "return -1;"),
    ("SITE-STREAM-INTRUSION", "int\nhandle_client_data(",
     "[STREAM_INTRUSION] fd=%d svc=%s", "return -1;"),
    ("SITE-FWD-FOR-RELAY", "int\nhandle_client_data(",
     "a request begins in a relayed read whose heads", "return -1;"),
]
# The two sites whose sender has shut the socket already call the latch alone.
LATCH_ONLY = ("SITE-MODEL-EARLY", "SITE-KEPT-LEG-CAPACITY")
for name, decl, begin, end in SITES:
    part = between(func(decl), begin, end)
    if part is None:
        row(name, False, "the site was not found by its text")
        continue
    # The model refusal keeps its own sender, which shuts the socket; the
    # latch follows it.
    own = BARE.search(part) or (name != "SITE-MODEL-EARLY" and "_and_shutdown(" in part)
    if name in LATCH_ONLY:
        row(name, LATCHER + "(pfe);" in part and HELPER + "(pfe);" not in part and not own,
            "%s alone: its sender has shut the socket" % LATCHER)
    else:
        row(name, HELPER + "(pfe);" in part and not own,
            "closes through %s, with no shutdown of its own" % HELPER)
# What stood before a close stays before it: the TLS close notify of the
# no-endpoint path, the model path's own sender, the endpoint release of the
# mTLS path.
for name, site, before in (("SITE-NO-ENDPOINT-TLS", 0, "SSL_shutdown(pfe->ssl)"),
                           ("SITE-MODEL-EARLY-SENDER", 2, "proxy_send_local_response_and_shutdown("),
                           ("SITE-MTLS-CN-RELEASE", 8, "proxy_destroy_eps(pfe->fd, &ep_sel)")):
    part = between(func(SITES[site][1]), SITES[site][2], SITES[site][3]) or ""
    after = LATCHER if SITES[site][0] in LATCH_ONLY else HELPER
    row(name, before in part and after in part and part.index(before) < part.index(after),
        "%s is still written before the close" % before.split("(")[0])

# ---- SENDER-*
for name, decl in (("SENDER-ADMIT-DENY", "void\nsp_h1_send_admit_deny("),
                   ("SENDER-MCP-REFUSE", "static int sp_mcp_h1_refuse(")):
    row(name, bool(LATCH.search(func(decl).replace("denied=1", "denied = 1"))), "sets the latch")

# ---- LIST: function -> the bare shutdowns it keeps. Each is latched above,
# or follows held_end (every later read is dropped), or is out of this
# check's scope (HTTP/2, a listener with an L7 policy, a body scanner).
LIST = {
    "static int\nsetup_proxy_path(": [],
    "void\nsp_h1_send_admit_deny(": ["latched above: at the function's top"],
    "int\nsp_h1_send_capacity_deny(": [],
    "static int\nsp_fc_h1_refuse(": [],
    "static int sp_mcp_h1_refuse(": ["latched above: before the answer is formatted"],
    "static void\nsp_h1_stream_model_unresolvable(": [],
    "int\nhandle_on_message_complete(": ["out of scope: the LlamaFirewall block (a body scanner)"],
    "static int\npd_setup_and_forward(int fd, proxy_fd_ent_t *pfe,\n": [],
    "static int\nsp_l7_end_owed(": ["latched above: with the read dropped"],
    "static int\nsp_h1_framing_refuse(": [
        "out of scope: not HTTP on a listener with an L7 policy",
        "latched above: an answer is owed, the read dropped",
    ],
    "int\nhandle_client_data(": [
        "out of scope: the HTTP/2 header deadline",
        "held_end set: the pool is gone and the owed answer is out",
        "held_end set: the request routes to another rule and the owed answer is out",
    ],
}
for decl, reasons in LIST.items():
    name = re.search(r"([A-Za-z0-9_]+)\($", decl.split("(")[0] + "(").group(1)
    n = len(BARE.findall(func(decl))) if decl in source else -1
    row("LIST " + name, n == len(reasons),
        "bare shutdowns of the client socket: %d, listed %d" % (n, len(reasons)))

if failed:
    print("FAILED rows: %d (%s)" % (len(failed), ", ".join(failed)))
    sys.exit(1)
print("PASS a refusal that ends the connection latches it: no later read is parsed or relayed")
