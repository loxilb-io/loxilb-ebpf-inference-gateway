#!/usr/bin/env python3
"""A request the framer refuses is refused before any byte of it is relayed.

In handle_client_data the framer's verdict (creq_framing_verdict) is taken
right after creq_feed and acted on before the parse phase and before the
relay (proxy_multiplexor). sp_h1_framing_refuse writes nothing into an answer
still owed, and the 400 only when nothing is owed. A refusal while an answer
is owed latches ai_gw_denied before anything else, which handle_client_data
checks before it reads: no later byte from that client is parsed or relayed,
whatever the kernel still returns after a shutdown. Without a hold the
connection ends at once.

Run with --self-test to check that each mutation below turns the check red."""
import re, sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / 'sockproxy_http.c'


def body(src, name):
    m = re.search(r'\n' + name + r'\(', src)
    if not m:
        return None
    i = src.index('\n{', m.start())
    depth, j = 0, i + 1
    while j < len(src):
        if src[j] == '{':
            depth += 1
        elif src[j] == '}':
            depth -= 1
            if depth == 0:
                return src[i:j + 1]
        j += 1
    return None


def check(src):
    errs = []
    h = body(src, 'handle_client_data')
    if not h:
        return ['handle_client_data not found']
    feed = h.find('creq_feed(pfe')
    verd = h.find('creq_framing_verdict(')
    act = h.find('sp_h1_framing_refuse(pfe, fv')
    parse = h.find('if (!h1_switched && (pfe->rfd[0] <= 0 || pfe->ka_reparse))')
    relay = h.find('proxy_multiplexor(pfe, pfe->rcvbuf, rc)')
    gate = h.find('if (!pfe->odir && pfe->ai_gw_denied)')
    if gate < 0 or (feed >= 0 and gate > feed):
        errs.append('handle_client_data does not drop a refused client before it reads')
    if min(feed, verd, act, parse, relay) < 0:
        errs.append('a site is missing (feed %d verdict %d act %d parse %d relay %d)' %
                    (feed, verd, act, parse, relay))
    elif not feed < verd < act < parse < relay:
        errs.append('order is not feed < verdict < refuse < parse phase < relay')
    f = body(src, 'sp_h1_framing_refuse')
    if not f:
        errs.append('sp_h1_framing_refuse not found')
    else:
        owed = f.find('fwd_before >')
        keep = f.find('sp_client_eof_keep(pfe)')
        write = f.find('sp_raw_refusal_write(')
        mcp = f.find('sp_mcp_h1_refuse(')
        if min(owed, keep, write, mcp) < 0:
            errs.append('sp_h1_framing_refuse lost a branch')
        elif not owed < keep < mcp < write:
            errs.append('the owed-answer branch must return before any 400 is written')
        latch = f.find('pfe->ai_gw_denied = 1;')
        end = f.find('shutdown(pfe->fd, SHUT_RDWR); /* no hold')
        if not (0 <= owed < latch < keep < end < mcp):
            errs.append('the owed-answer branch must latch the refusal before the hold '
                        'and end the connection when no hold applies')
        if 'cresp_forwarded, fwd_before' not in f:
            errs.append('the requests of the dropped read are still counted as forwarded')
    return errs


MUTATIONS = {
    'refusal moved after the relay': (
        '        if (fv != CREQ_RELAY) {\n          if (sp_h1_framing_refuse(pfe, fv, ferr, fwd_before) > 0)\n            goto burst_break;\n          return -1;\n        }\n',
        ''),
    'verdict never taken': ('creq_framing_verdict(ferr,', 'CREQ_RELAY + 0*(ferr,'),
    'a 400 written while an answer is owed': (
        '    if (sp_client_eof_keep(pfe))\n      return 1;\n    shutdown(pfe->fd, SHUT_RDWR); /* no hold: the connection ends now */\n    return -1;\n  }\n',
        '  }\n'),
    'refusal not latched (later bytes read again)': (
        '    pfe->ai_gw_denied = 1; /* latched: no later byte from this client is parsed or relayed */\n    if (sp_client_eof_keep',
        '    if (sp_client_eof_keep'),
    'no hold: connection left open': (
        '    shutdown(pfe->fd, SHUT_RDWR); /* no hold: the connection ends now */\n    return -1;\n  }\n',
        '    return -1;\n  }\n'),
    'refused client read again (entry gate gone)': (
        '  if (!pfe->odir && pfe->ai_gw_denied)\n    return -1;\n', ''),
    'dropped requests still counted': (
        '    atomic_store_explicit(&pfe->cresp_forwarded, fwd_before,\n                          memory_order_relaxed);\n',
        ''),
}


def main():
    src = SRC.read_text()
    errs = check(src)
    for e in errs:
        print('FAIL: ' + e)
    if errs:
        return 1
    print('check_creq_refuse_order: ok')
    if '--self-test' in sys.argv:
        bad = 0
        for name, (a, b) in MUTATIONS.items():
            if src.count(a) != 1:
                print('SELF-TEST: mutation anchor not unique: ' + name)
                bad += 1
                continue
            killed = bool(check(src.replace(a, b)))
            print(('killed: ' if killed else 'SURVIVED: ') + name)
            bad += 0 if killed else 1
        print('check_creq_refuse_order mutations: %d/%d killed' % (len(MUTATIONS) - bad, len(MUTATIONS)))
        return 1 if bad else 0
    return 0


sys.exit(main())
