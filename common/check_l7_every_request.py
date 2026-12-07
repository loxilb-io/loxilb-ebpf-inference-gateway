#!/usr/bin/env python3
"""An L7 policy decides every request on its listener.

In handle_client_data: a listener with a policy re-arms the parse phase at
each boundary (l7_boundary); a read carrying more than one request is refused
right after creq_feed, before the parse phase and the relay; the policy's
verdict (l7_route_verdict) is taken before the kept-leg rule and acts first.
Nothing is written into an answer still owed, and a request the policy
ends while an answer is owed latches ai_gw_denied in sp_l7_end_owed before
the hold, so no later byte from that client is parsed or relayed; without a
hold the connection ends at once.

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
    if 'mcp_boundary || ai_gw_boundary || l7_boundary ||' not in h:
        errs.append('the boundary does not re-arm on a listener with an L7 policy')
    if 'l7_policy_on((proxy_map_ent_t *)pfe->head) &&' not in h or 'int l7_boundary' not in h:
        errs.append('l7_boundary is not computed from the listener\'s policy')
    feed = h.find('creq_feed(pfe')
    multi = h.find('ka_read_multi(pfe->creq_blk.rd_msgs')
    parse = h.find('if (!h1_switched && (pfe->rfd[0] <= 0 || pfe->ka_reparse))')
    relay = h.find('proxy_multiplexor(pfe, pfe->rcvbuf, rc)')
    if min(feed, multi, parse, relay) < 0 or not feed < multi < parse < relay:
        errs.append('the multi-request refusal is not between the feed and the parse phase')
    verd = h.find('l7_route_verdict(pfe')
    use = h.find('if (ka_keep && !ka_radix)')
    if min(verd, use) < 0 or not verd < use:
        errs.append('the policy verdict is not taken before the leg is kept or released')
    if 'if (ka_l7 == KA_L7_RELEASE)\n                ka_keep = 0;' not in h:
        errs.append('a policy release does not stop the leg from being kept')
    end = h.find('if (ka_l7 == KA_L7_END) {')
    if end < 0 or 'l7_route_dispatch' in h[end:h.find('int ka_keep', end)]:
        errs.append('an answer is written while one is owed')
    ow = h.find('int l7_owed =')
    if ow < 0 or 'sp_answer_owed_before(pfe, &l7_before)' not in h[ow:h.find(';', ow)]:
        errs.append('a policy answer does not decide "owed" through sp_answer_owed_before')
    ob = body(src, 'sp_answer_owed_before')
    if not ob or 'sp_client_tx_queued(pfe)' not in ob:
        errs.append('a policy answer does not count client-bound bytes still queued as an answer owed')
    if not ob or 'pfe->creq_blk.open ? 0 : 1' not in ob:
        errs.append('a policy answer counts the request it decides before the framer has seen it end')
    m = h.find('ka_read_multi(pfe->creq_blk.rd_msgs')
    if m < 0 or 'sp_h1_framing_refuse(pfe, CREQ_REFUSE, ferr, fwd_before)' not in h[m:m + 300]:
        errs.append('the multi-request refusal does not go through sp_h1_framing_refuse')
    o = body(src, 'sp_l7_end_owed')
    if not o:
        errs.append('sp_l7_end_owed not found')
    else:
        latch = o.find('pfe->ai_gw_denied = 1;')
        keep = o.find('sp_client_eof_keep(pfe)')
        shut = o.find('shutdown(pfe->fd, SHUT_RDWR); /* no hold')
        if not 0 <= latch < keep < shut:
            errs.append('sp_l7_end_owed must latch the refusal before the hold and end '
                        'the connection when no hold applies')
    lim = h.find('if (route_body_at_limit) {')
    if lim < 0 or 'l7_streams' not in h[h.rfind('model_rc', 0, lim) - 400:lim]:
        errs.append('a later request on a policy listener is refused at the model limit '
                    'instead of streaming')
    setup = h.find('if ((pfe->http_hok && pfe->http_body_complete && pfe->is_streamable) ||')
    fill = h.rfind('l7_streams && pfe->json_guard_chunked', 0, setup)
    if setup < 0 or fill < 0 or 'SP_SOCK_MSG_LEN * 95 / 100' not in h[fill:setup]:
        errs.append('a later chunked body on a policy listener is closed at the buffer '
                    'instead of streaming')
    if setup < 0 or fill < 0 or 'pfe->json_stream_route_pending, pfe->json_guard_active' not in h[fill:setup]:
        errs.append('a later chunked body on a policy listener whose reads are capped '
                    'at the routing prefix is closed instead of streaming')
    if 'ka_l7_body_streams(pfe->ka_reparse' not in h:
        errs.append('the body decision does not ask ka_l7_body_streams')
    return errs


MUTATIONS = {
    'no re-arm on a policy listener': ('mcp_boundary || ai_gw_boundary || l7_boundary ||', 'mcp_boundary || ai_gw_boundary ||'),
    'no multi-request refusal': ('ka_read_multi(pfe->creq_blk.rd_msgs, pfe->creq_blk.at_start)', '0'),
    'verdict ignored for the leg': ('              if (ka_l7 == KA_L7_RELEASE)\n                ka_keep = 0;\n', ''),
    'policy answer written while owed': ('                  if (sp_l7_end_owed(pfe, l7_before) > 0)',
                                         '                  (void)l7_route_dispatch(pfe, (proxy_map_ent_t *)pfe->head, NULL);\n                  if (sp_l7_end_owed(pfe, l7_before) > 0)'),
    'owed policy end not latched': ('  pfe->rcv_off = 0;\n  pfe->ai_gw_denied = 1; /* latched: no later byte from this client is parsed or relayed */\n',
                                    '  pfe->rcv_off = 0;\n'),
    'owed policy end, no hold: left open': ('  shutdown(pfe->fd, SHUT_RDWR); /* no hold: the connection ends now */\n  return -1;\n}', '  return -1;\n}'),
    'queued answer bytes not counted as owed': (' ||\n         sp_client_tx_queued(pfe);', ';'),
    'the decided request counted while it is still arriving': ('pfe->creq_blk.open ? 0 : 1', '1'),
    'refused at the model limit': ('l7_streams && route_body_at_limit', '0 && route_body_at_limit'),
    'closed at the buffer': ('if (l7_streams && pfe->json_guard_chunked', 'if (0 && pfe->json_guard_chunked'),
    'closed at the routing prefix': ('pfe->json_stream_route_pending, pfe->json_guard_active)', '0, pfe->json_guard_active)'),
    'multi refusal answered elsewhere': ('          if (sp_h1_framing_refuse(pfe, CREQ_REFUSE, ferr, fwd_before) > 0)', '          if (0)'),
}


def main():
    src = SRC.read_text()
    errs = check(src)
    for e in errs:
        print('FAIL: ' + e)
    if errs:
        return 1
    print('check_l7_every_request: ok')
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
        print('check_l7_every_request mutations: %d/%d killed' % (len(MUTATIONS) - bad, len(MUTATIONS)))
        return 1 if bad else 0
    return 0


sys.exit(main())
