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
     both refusals of creq_feed and cleared when a request is framed;
  8. the pass closes a listener without a rule by its rule only: it shuts
     the socket down, then forgets its number, and closes no fd itself;
  9. a rule that returns to a closed listener gets its socket in the step
     that can fail, says so when it cannot, and gives the socket back when a
     later step fails;
 10. the listening entry of a socket opened again is linked, registered and
     counted like the first one, before the rule's pool is published;
 11. both TLS read-backs report no listener while there is no socket;
 12. the teardown takes an fd for the listener's only while the listener has
     a socket: an entry that was closed already has fd -1, and so has a
     listener without one.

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


def function(src, start):
    """A function from its name at the start of a line to its closing brace."""
    m = re.search(r"\n" + re.escape(start) + r"\(.*?\n\}\n", src, re.S)
    return m.group(0) if m else ""


def in_order(text, *parts):
    """Every part is in the text, each one after the one before."""
    at = 0
    for p in parts:
        at = text.find(p, at)
        if at < 0:
            return False
        at += len(p)
    return True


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
    shut = re.search(r"held_act == SP_HELD_SHUT\)\s*\{[^}]*sp_client_refused_close\(pfe\);\s*return -1;", body)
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
    close = re.search(r"if \(sp_held_listener_close\(held_node->key\.protocol, held_node->val\.main_fd,\s*empty_since, radix_now_ms\)\) \{(.*?)\n      \}\n", pb or "", re.S)
    out.append(("the 1 Hz pass closes a listener without a rule by its rule only, and only shuts it down",
                bool(close) and pb.count("main_fd = -1;") == 1 and pb.count("shutdown(held_node->val.main_fd") == 1 and
                in_order(close.group(1), "shutdown(held_node->val.main_fd, SHUT_RDWR);", "held_node->val.main_fd = -1;") and
                not re.search(forbidden, pb)))
    prep, drop = function(http, "proxy_takeover_prepare"), function(http, "proxy_takeover_drop")
    out.append(("a rule that returns to a closed listener gets a socket in the step that can fail, given back when a later one fails",
                in_order(prep, "if (ent->val.main_fd <= 0) {", "t->lsd = proxy_sock_init(", "if (t->lsd <= 0) {",
                         "sock-init failed", "proxy_takeover_drop(t);") and
                in_order(drop, "if (t->lsd > 0) {", "close(t->lsd);")))
    reopen, add = function(http, "proxy_listener_reopen"), function(http, "proxy_add_entry")
    out.append(("the entry of a listener opened again is linked, registered and counted, before the pool is published",
                in_order(reopen, "pfe_alloc()", "proxy_fdlist_link(ent, ", "->stype = PROXY_SOCK_LISTEN;",
                         "notify_add_ent_listener(", "->used++;", "ent->val.main_fd = ") and
                in_order(add, "proxy_takeover_prepare(ent, arg, &takeover)", "proxy_listener_reopen(ent, arg, &takeover)",
                         "sp_pool_link(ent, tepval)")))
    no_socket = "if (ent->val.main_fd <= 0) {\n      break;\n    }"
    out.append(("both TLS read-backs report no listener while there is no socket",
                all(in_order(function(http, f), "int ret = -ENOENT;", "cmp_proxy_ent(&ent->key, key)", no_socket, "ret = 0;")
                    for f in ("proxy_get_backend_tls_state", "proxy_get_frontend_tls_state"))))
    out.append(("clients of the address are not ended by the teardown of an entry that was closed already",
                http.count("is_listener = 1;") == 1 and
                "if (ent->val.main_fd > 0 && pfe->fd == ent->val.main_fd) {\n      is_listener = 1;" in http))
    return out


def mutate(srcs, f, old, new):
    s = dict(srcs)
    assert old in s[f], (f, old)
    s[f] = s[f].replace(old, new, 1)
    return s


def mutate_in(srcs, f, start, old, new):
    """The same, in one function."""
    body = function(srcs[f], start)
    assert old in body, (f, start, old)
    return mutate(srcs, f, body, body.replace(old, new, 1))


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
        (7, "the pass closes a listener as soon as it has no rule",
         lambda s: mutate(s, "sockproxy_health.c", "if (sp_held_listener_close(", "if (empty_since || sp_held_listener_close(")),
        (7, "the pass keeps the number of the socket it shut down",
         lambda s: mutate(s, "sockproxy_health.c", "held_node->val.main_fd = -1;", "")),
        (7, "the pass closes the listening socket itself",
         lambda s: mutate(s, "sockproxy_health.c", "shutdown(held_node->val.main_fd, SHUT_RDWR);", "close(held_node->val.main_fd);")),
        (8, "a rule that returns gets no socket",
         lambda s: mutate_in(s, "sockproxy_http.c", "proxy_takeover_prepare", "if (ent->val.main_fd <= 0) {", "if (0) {")),
        (8, "the socket is not given back when a later step fails",
         lambda s: mutate_in(s, "sockproxy_http.c", "proxy_takeover_drop", "close(t->lsd);", "")),
        (9, "the entry of a listener opened again is not counted",
         lambda s: mutate_in(s, "sockproxy_http.c", "proxy_listener_reopen", "->used++;", "->used;")),
        (10, "the backend TLS read-back reports a closed listener",
         lambda s: mutate_in(s, "sockproxy_http.c", "proxy_get_backend_tls_state", "if (ent->val.main_fd <= 0) {", "if (0) {")),
        (10, "the frontend TLS read-back reports a closed listener",
         lambda s: mutate_in(s, "sockproxy_http.c", "proxy_get_frontend_tls_state", "if (ent->val.main_fd <= 0) {", "if (0) {")),
        (11, "a closed entry and a listener without a socket are taken for each other",
         lambda s: mutate(s, "sockproxy_http.c", "if (ent->val.main_fd > 0 && pfe->fd == ent->val.main_fd) {",
                          "if (pfe->fd == ent->val.main_fd) {")),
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
