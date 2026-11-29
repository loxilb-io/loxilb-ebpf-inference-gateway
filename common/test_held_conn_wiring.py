#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""test_held_conn_wiring.py - a connection whose pool is gone, in the sources.

test_held_conn.c drives the rules of sockproxy_held_conn.h. Where they are
called from is checked here, in the real sources, because a missed or
misplaced call still compiles:

  1. at the client read, a connection marked to end relays nothing;
  2. the boundary arm comes first in the keep-alive boundary block, ahead of
     the P/D, EPP and gate re-arm arms, which would keep or re-arm the leg;
  3. the boundary arm reads the request framer's at_start and rd_msgs: it
     reroutes or ends on a read that begins between requests, and shuts a
     read that ends a request under way and begins the next; it relays
     nothing of such a read;
  4. both writes that can empty a client's relay cache end a marked
     connection whose owed answer is out;
  5. the 1 Hz pass's block for these connections only shuts fds down: it
     releases no leg and no pool hold, and closes no fd itself;
  6. the dispatch's keep-alive leg context sets pool_gone from the
     connection's pool: on a rule whose requests are framed again with the
     leg up (the parse phase gathers them, the boundary arm never sees
     them), it is the only thing that keeps such a request off the old leg;
  7. the pass's idle takes the framer's state: the give-up is recorded at
     both refusals of creq_feed and cleared when a request is framed.

Each check also runs on a mutated copy, where it must fail.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def held_pass_block(health):
    """The 1 Hz pass's block for connections whose pool is gone."""
    m = re.search(r"/\* Client connections whose pool is gone.*?\n  \{\n(.*?)\n  \}\n", health, re.S)
    return m.group(1) if m else None


def checks(srcs):
    http, cache, health = srcs["sockproxy_http.c"], srcs["sockproxy_cache.c"], srcs["sockproxy_health.c"]
    out = []
    out.append(("a connection marked to end relays nothing it reads",
                bool(re.search(r"if\s*\(\s*atomic_load_explicit\(\s*&pfe->held_end,[^)]*\)\s*\)\s*\{\s*pfe->rcv_off = 0;[^\n]*\n\s*continue;", http))))
    blk = re.search(r"pfe->pd_phase == PD_PHASE_NONE\)\s*\{(.*?)\n      \}\n", http, re.S)
    body = blk.group(1) if blk else ""
    arm = body.find("sp_held_boundary(")
    pd = body.find("pd_disagg_enabled")
    epp = body.find("epp_mode")
    rearm = body.find("ka_reparse = 1")
    out.append(("the boundary arm comes ahead of the P/D, EPP and gate re-arm arms",
                arm >= 0 and pd > arm and epp > arm and rearm > arm))
    call = re.search(r"sp_held_boundary\((.*?)\);", body, re.S)
    shut = re.search(r"held_act == SP_HELD_SHUT\)\s*\{[^}]*shutdown\(pfe->fd, SHUT_RDWR\);\s*return -1;", body)
    out.append(("the boundary arm reads at_start and rd_msgs, and shuts a read that begins a request mid-request",
                bool(call) and "pfe->creq_blk.at_start" in call.group(1) and
                "pfe->creq_blk.rd_msgs > 0" in call.group(1) and
                "sp_pool_is_unlinked" in call.group(1) and bool(shut)))
    end_http = re.search(r"sp_hold_settle\(rfd_ent\)\)\s*\{[^}]*\}\s*else if\s*\(\s*sp_pool_held_end_due\(rfd_ent\)\s*\)\s*\{\s*shutdown\(", http)
    end_cache = re.search(r"else if\s*\(\s*sp_pool_held_end_due\(ent\)\s*\)\s*\{[^}]*shutdown\(ent->fd,\s*SHUT_RDWR\);", cache, re.S)
    out.append(("both writes that empty a client's cache end a marked connection that was answered",
                bool(end_http) and bool(end_cache)))
    pb = held_pass_block(health)
    forbidden = r"proxy_release_rfd_ctx|sp_pool_hold\s*\(|sp_pool_put\s*\(|sp_pool_release_conn|\bclose\s*\(|proxy_pdestroy|notify_delete"
    out.append(("the 1 Hz pass only shuts fds down for these connections",
                pb is not None and "shutdown(pfe->fd, SHUT_RDWR)" in pb and
                "sp_held_idle_close(" in pb and not re.search(forbidden, pb)))
    feed = re.search(r"\ncreq_feed\(proxy_fd_ent_t \*client.*?\n\}\n", http, re.S)
    done = re.search(r"\ncreq_on_message_complete\(llhttp_t \*parser\).*?\n\}\n", http, re.S)
    disp = re.search(r"if \(pfe->ka_reparse\) \{\s*int ka_reason = KA_LEG_KEPT;\s*ka_leg_ctx_t ka_ctx = \{(.*?)\};\s*int ka_keep = [^;]*ka_leg_reusable\(&ka_ctx,", http, re.S)
    out.append(("the dispatch's keep-alive leg context sets pool_gone from the connection's pool",
                bool(disp) and bool(re.search(r"\.pool_gone\s*=\s*sp_pool_is_unlinked\(\s*\(proxy_epval_t \*\)pfe->epv\s*\),", disp.group(1)))))
    out.append(("the pass's idle follows the framer: give-up recorded at both refusals, cleared per request",
                pb is not None and "sp_held_conn_idle(" in pb and ".framing_lost" in pb and ".framed" in pb and
                bool(feed) and feed.group(0).count("creq_framing_lost, 1,") == 2 and
                bool(done) and "creq_framing_lost, 0," in done.group(0)))
    return out


def mutate(srcs, f, old, new):
    s = dict(srcs)
    assert old in s[f], (f, old)
    s[f] = s[f].replace(old, new, 1)
    return s


def main():
    names = ["sockproxy_http.c", "sockproxy_cache.c", "sockproxy_health.c"]
    srcs = {n: read(n) for n in names}
    fail = 0
    real = checks(srcs)
    for what, ok in real:
        print("[%s] %s" % ("PASS" if ok else "FAIL", what))
        fail += not ok
    print("[%s] the real sources" % ("PASS" if all(ok for _, ok in real) else "FAIL"))
    controls = [
        (0, "a marked connection's reads are relayed",
         lambda s: mutate(s, "sockproxy_http.c",
                          "        pfe->rcv_off = 0;   /* the bytes are dropped: the next read lands at the head */\n        continue;\n", "      }\n")),
        (1, "the boundary arm moved behind the P/D arm",
         lambda s: mutate(s, "sockproxy_http.c", "int held_act = sp_held_boundary(",
                          "int held_act = pfe->epv && ((proxy_epval_t *)pfe->epv)->pd_disagg_enabled ? 0 : sp_held_boundary(")),
        (2, "the boundary arm ignores where the read begins",
         lambda s: mutate(s, "sockproxy_http.c", "pfe->creq_blk.at_start,", "1,")),
        (2, "the boundary arm ignores a request begun mid-read",
         lambda s: mutate(s, "sockproxy_http.c", "pfe->creq_blk.rd_msgs > 0,", "0,")),
        (2, "the straddling read is relayed instead of shut",
         lambda s: mutate(s, "sockproxy_http.c", "} else if (held_act == SP_HELD_SHUT) {", "} else if (0) {")),
        (3, "the cache drain does not end a marked connection",
         lambda s: mutate(s, "sockproxy_cache.c", "} else if (sp_pool_held_end_due(ent)) {", "} else if (0) {")),
        (3, "the direct write does not end a marked connection",
         lambda s: mutate(s, "sockproxy_http.c", "} else if (sp_pool_held_end_due(rfd_ent)) {", "} else if (0) {")),
        (4, "the 1 Hz pass releases the leg",
         lambda s: mutate(s, "sockproxy_health.c", "            shutdown(pfe->fd, SHUT_RDWR);\n          }\n        }\n        pfe = pfe_next;",
                          "            proxy_release_rfd_ctx(pfe);\n          }\n        }\n        pfe = pfe_next;")),
        (6, "the framer's give-up is not recorded on a parse error",
         lambda s: mutate(s, "sockproxy_http.c", "    creq_parser_init(client);\n    atomic_store_explicit(&client->creq_framing_lost, 1, memory_order_relaxed);\n",
                          "    creq_parser_init(client);\n")),
        (6, "the give-up is never cleared",
         lambda s: mutate(s, "sockproxy_http.c", "  atomic_store_explicit(&pfe->creq_framing_lost, 0, memory_order_relaxed);\n", "")),
        (6, "the pass ignores the framer's state",
         lambda s: mutate(s, "sockproxy_health.c", "            .framing_lost  = atomic_load_explicit(&pfe->creq_framing_lost, memory_order_relaxed),\n", "")),
        (5, "the keep-alive leg rule is not given the pool-gone term",
         lambda s: mutate(s, "sockproxy_http.c", ".pool_gone  = sp_pool_is_unlinked((proxy_epval_t *)pfe->epv),", "")),
        (5, "the dispatch's pool_gone is set to 0",
         lambda s: mutate(s, "sockproxy_http.c", ".pool_gone  = sp_pool_is_unlinked((proxy_epval_t *)pfe->epv),",
                          ".pool_gone  = 0,")),
        (5, "the dispatch's pool_gone reads another pool",
         lambda s: mutate(s, "sockproxy_http.c", ".pool_gone  = sp_pool_is_unlinked((proxy_epval_t *)pfe->epv),",
                          ".pool_gone  = sp_pool_is_unlinked(sp_pool_first((proxy_map_ent_t *)pfe->head)),")),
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
    print("test_held_conn_wiring: %s" % ("PASS" if fail == 0 else "FAIL"))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
