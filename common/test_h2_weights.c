/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h2_weights.c - which endpoint an HTTP/2 stream goes to when nothing
 * but the rule's own selection decides.
 *
 *   weights    a weighted rule: 9 to 1 gives 9 to 1
 *   alternate  two round-robin rules used in strict alternation: each
 *              reaches all its endpoints
 *
 * The REAL forward path (sockproxy_h2.c) runs over the shared HTTP/2 fixture
 * (test_h2_fixture.h); h2fx_lpm names the rule of the next stream.
 *
 * Build: make test_h2weights (ASan + UBSan, the gateway object included).
 */
#define _GNU_SOURCE
#include <assert.h>
#include <string.h>

#include "test_h2_fixture.h"

#define NV(n, v) { (uint8_t *)(n), (uint8_t *)(v), sizeof(n) - 1, sizeof(v) - 1, NGHTTP2_NV_FLAG_NONE }

/* n streams, each answered before the next, the i-th to rule i % rules;
 * got[r][e]: how many of rule r's reached its endpoint e. */
static void
streams(proxy_epval_t **rule, int rules, int n, int got[2][2])
{
  nghttp2_nv ok[] = { NV(":status", "200"), NV("content-length", "0") };

  memset(got, 0, 2 * sizeof(got[0]));
  for (int i = 0; i < n; i++) {
    int before[H2FX_MAX_BACKENDS] = { 0 }, be;
    int32_t id;

    for (be = 0; be < h2fx_n_be; be++)
      before[be] = h2fx_be[be].streams;
    h2fx_lpm = rule[i % rules];
    id = h2fx_submit("m1", NULL, 0);
    assert(h2fx_gw_read() == 0);
    for (be = 0; be < h2fx_n_be && h2fx_be[be].streams == before[be]; be++)
      ;
    assert(be < h2fx_n_be && h2fx_leg(be)->epv == rule[i % rules]);
    got[i % rules][h2fx_leg(be)->ep_num]++;
    assert(nghttp2_submit_response(h2fx_be[be].srv, h2fx_be[be].stream, ok, 2, NULL) == 0);
    assert(h2fx_be_send(be) == 0 && h2fx_status[id / 2] == 200);
  }
}

int
main(void)
{
  proxy_epval_t *rule[2];
  int got[2][2];

  setvbuf(stdout, NULL, _IOLBF, 0);
  h2fx_init();
  rule[0] = h2fx_pool("weights.example", 2);
  rule[0]->select = PROXY_SEL_WRR;
  rule[0]->eps[0].weight = 9;
  rule[0]->eps[1].weight = 1;
  streams(rule, 1, 20, got);
  CHECK(got[0][0] == 18 && got[0][1] == 2, "weights: 20 streams at 9 to 1: %d and %d", got[0][0], got[0][1]);

  rule[0] = h2fx_pool("a.example", 2);
  rule[1] = h2fx_pool("b.example", 2);
  streams(rule, 2, 40, got);
  CHECK(got[0][0] == 10 && got[0][1] == 10, "alternate: the first rule's 20 streams: %d and %d", got[0][0], got[0][1]);
  CHECK(got[1][0] == 10 && got[1][1] == 10, "alternate: the second rule's 20 streams: %d and %d", got[1][0], got[1][1]);

  h2fx_fini();
  return h2fx_result();
}
