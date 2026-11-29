#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""test_ppv2_pool_wiring.py - the PROXY protocol v2 setting is the pool's.

The setting belongs to the rule, so it is kept on the rule's pool and every
backend connection takes it from the pool it is dialled for. The HTTP/2 path
is covered by behaviour (test_h2_ppv2_pool.c). The HTTP/1.1 and MCP retry
paths build the header before the pool is known and clear it by the pool's
setting; a missed clear would still compile and send the header, so this
check reads the real sources:

  1. the listener carries no setting: no `val.ppv2` and no `ppv2` member in
     struct proxy_val;
  2. both pool-creation sites set the pool's setting from the rule;
  3. proxy_setup_ep__ clears the header by the pool's setting after the pool
     is fixed and before any backend connect, in both modes;
  4. proxy_setup_mcp_retry clears it by the held pool's setting before its
     connect;
  5. setup_proxy_path clears its own copy (sent by a pending connect) by the
     selected pool's setting before the leg keeps it.

Each check also runs on a mutated copy, where it must fail.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def func_body(src, name):
    """The text of C function `name`, from its definition to its closing brace."""
    m = re.search(r"^(?:[A-Za-z_][\w \*]*\s)?" + re.escape(name) + r"\s*\([^;{]*\)\s*\{", src, re.M)
    if not m:
        return None
    i = m.end() - 1
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start():j + 1]
    return None


CLEAR = r"if\s*\(\s*!\s*(tepval|pool)->ppv2\s*\)\s*pp2len\s*=\s*0\s*;"
CONNECT = r"proxy_setup_ep_connect(_async)?\s*\(|epp_pin\s*\("


def clear_before_connect(body, after):
    """A clear of pp2len by the pool's setting after the regex `after`, and
    before the next backend connect."""
    m = re.search(after, body, re.S)
    if not m:
        return False
    rest = body[m.end():]
    c = re.search(CLEAR, rest)
    d = re.search(CONNECT, rest)
    return bool(c) and (not d or c.start() < d.start())


def checks(srcs):
    h, http, ep = srcs["sockproxy.h"], srcs["sockproxy_http.c"], srcs["sockproxy_ep.c"]
    out = []
    pv = re.search(r"typedef struct proxy_val \{(.*?)\} proxy_val_t;", h, re.S)
    every = "".join(srcs.values())
    out.append(("the listener carries no setting",
                bool(pv) and not re.search(r"\bppv2\b", pv.group(1)) and
                not re.search(r"\bval\s*\.\s*ppv2\b", every)))
    out.append(("both pool-creation sites set the pool's setting from the rule",
                len(re.findall(r"tepval->ppv2\s*=\s*arg->ppv2", http)) == 2))
    body = func_body(ep, "proxy_setup_ep__") or ""
    out.append(("proxy_setup_ep__ (rule-routed mode) clears the header by the pool's setting before any connect",
                clear_before_connect(body, r"l7_have_tepval:.*?if\s*\(\s*tepval\s*==\s*NULL\s*\)\s*\{.*?break;\s*\}")))
    out.append(("proxy_setup_ep__ (all-traffic mode) clears the header by the pool's setting before any connect",
                clear_before_connect(body, r"PROXY_MODE_ALL\)\s*\{.*?tepval\s*=\s*sp_pool_first\(node\);")))
    body = func_body(ep, "proxy_setup_mcp_retry") or ""
    out.append(("proxy_setup_mcp_retry clears the header by the held pool's setting before its connect",
                clear_before_connect(body, r"pool\s*=\s*\(proxy_epval_t \*\)pfe->epv;")))
    body = func_body(http, "setup_proxy_path") or ""
    m = re.search(r"proxy_setup_ep__\s*\(", body)
    keep = body.find("connect_pp2_len")
    c = re.search(r"if\s*\(\s*!tepval\s*\|\|\s*!tepval->ppv2\s*\)\s*pp2len\s*=\s*0\s*;", body)
    out.append(("setup_proxy_path clears its pending-connect copy by the selected pool's setting",
                bool(m and c) and m.start() < c.start() and (keep < 0 or c.start() < keep)))
    return out


def mutate(srcs, f, old, new):
    s = dict(srcs)
    assert old in s[f], (f, old)
    s[f] = s[f].replace(old, new, 1)
    return s


def main():
    names = ["sockproxy.h", "sockproxy_http.c", "sockproxy_ep.c", "sockproxy_h2.c",
             "sockproxy_pd_sglang.c", "sockproxy_pd_vllm.c"]
    srcs = {n: read(n) for n in names}
    fail = 0
    real = checks(srcs)
    for what, ok in real:
        print("[%s] %s" % ("PASS" if ok else "FAIL", what))
        fail += not ok
    ok_all = all(ok for _, ok in real)
    print("[%s] the real sources" % ("PASS" if ok_all else "FAIL"))
    # Negative controls: each mutation must make exactly its check fail.
    controls = [
        (0, "the listener carries the setting again",
         lambda s: mutate(s, "sockproxy.h", "  int have_epssl;\n  int sched_free;",
                          "  int have_epssl;\n  int ppv2;\n  int sched_free;")),
        (1, "one pool-creation site does not set the setting",
         lambda s: mutate(s, "sockproxy_http.c", "tepval->ppv2 = arg->ppv2", "tepval->no_ep_status = tepval->no_ep_status")),
        (2, "rule-routed mode misses its clear",
         lambda s: mutate(s, "sockproxy_ep.c", "        if (!tepval->ppv2) pp2len = 0;\n", "")),
        (3, "all-traffic mode misses its clear",
         lambda s: mutate(s, "sockproxy_ep.c", "        if (!tepval->ppv2) pp2len = 0;  /* the pool's own setting, as above */\n", "")),
        (4, "the MCP retry misses its clear",
         lambda s: mutate(s, "sockproxy_ep.c", "  if (!pool->ppv2) pp2len = 0;  /* the held pool's own setting */\n", "")),
        (5, "setup_proxy_path misses the pending-connect clear",
         lambda s: mutate(s, "sockproxy_http.c", "  if (!tepval || !tepval->ppv2) pp2len = 0;\n", "")),
    ]
    for idx, what, mk in controls:
        try:
            res = checks(mk(srcs))
            caught = not res[idx][1]
        except AssertionError as e:
            print("[FAIL] negative control: %s (cannot apply: %s)" % (what, e))
            fail += 1
            continue
        print("[%s] negative control: %s" % ("PASS" if caught else "FAIL", what))
        fail += not caught
    print("test_ppv2_pool_wiring: %s" % ("PASS" if fail == 0 else "FAIL"))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
