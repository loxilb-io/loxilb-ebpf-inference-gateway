/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h2_slots.c - an HTTP/2 client connection reaches more backend
 * connections over its life than it has slots.
 *
 * A client connection has MAX_PROXY_EP slots, one for each (pool, endpoint)
 * its streams reached. A leg kept its slot until its backend closed it, so a
 * connection that had filled them all had every stream to another pool or
 * endpoint reset until the client opened a new connection. Now a leg with no
 * stream in flight makes room when no slot is free.
 *
 * This drives the REAL forward (proxy_h2_handle_client_data) over the shared
 * fixture (test_h2_fixture.h), one case a process:
 *   versions  a rule replaced 39 times, a request after each; an answer that
 *             has started on the first version's leg arrives whole at the end
 *   pairs     two rules of 20 endpoints, each reached twice; the same
 *   tls       the backend TLS context replaced 39 times
 *   choice    the leg that can take no new stream goes, not the idle ones a
 *             later request will use
 *   queued    an answer complete at the backend that still waits for the
 *             client's window: its leg is the one given up, and the answer
 *             arrives whole and in order
 *   busy      every leg carries a stream: a further one is refused with
 *             REFUSED_STREAM, none is cut, and it is served once a leg is idle
 *   refused   the new backend does not accept: 503, and no leg was given up
 *   answered  that 503 waits for the client's window and another frame of the
 *             client arrives: the request is not forwarded, or answered, again
 *
 * Build: make test_h2slots (ASan + UBSan, the gateway object included).
 */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "test_h2_fixture.h"

#define NV(n, v) { (uint8_t *)(n), (uint8_t *)(v), sizeof(n) - 1, sizeof(v) - 1, NGHTTP2_NV_FLAG_NONE }
#define REFUSED (NGHTTP2_REFUSED_STREAM + 1)

static int served, resets, wrong;   /* of the requests of request() */

/* Legs to backends below this one were made under a replaced TLS context. */
static int tls_stale_below;

int
proxy_leg_tls_stale(const proxy_map_ent_t *ent, const proxy_fd_ent_t *bpfe)
{
  (void)ent;
  for (int i = 0; i < tls_stale_below; i++)
    if (h2fx_be[i].gw_fd == bpfe->fd)
      return 1;
  return 0;
}

static int
slots_held(void)
{
  int n = 0;

  for (int i = 0; i < MAX_PROXY_EP; i++)
    n += h2fx_pfe->rfd_ent[i] != NULL;
  return n;
}

/* A request, up to its backend: the backend that got it, or -1. */
static int
send_request(int32_t *id)
{
  int before[H2FX_MAX_BACKENDS] = { 0 };

  for (int i = 0; i < h2fx_n_be; i++)
    before[i] = h2fx_be[i].streams;
  *id = h2fx_submit("m1", NULL, 0);
  if (h2fx_gw_read() != 0)
    return -1;
  for (int i = 0; i < h2fx_n_be; i++)
    if (h2fx_be[i].streams != before[i])
      return i;
  return -1;
}

static void
answer(int be, int32_t id)
{
  nghttp2_nv ok[] = { NV(":status", "200"), NV("content-length", "0") };

  assert(nghttp2_submit_response(h2fx_be[be].srv, h2fx_be[be].stream, ok, 2, NULL) == 0);
  if (h2fx_be_send(be) == 0 && h2fx_status[id / 2] == 200)
    served++;
  else
    wrong++;
}

/* A request answered at once. */
static int
request(void)
{
  int32_t id;
  int be = send_request(&id);

  if (be >= 0)
    answer(be, id);
  else if (h2fx_reset[id / 2] == REFUSED)
    resets++;
  else
    wrong++;
  return be;
}

/* The slow answer: its head and first half at once, the rest at the end. */
static const char slow_text[] = "first half, second half";
static size_t slow_off, slow_upto = 10;
static int32_t slow_id, slow_be_stream;
static int slow_be;

static ssize_t
slow_read(nghttp2_session *s, int32_t id, uint8_t *buf, size_t len,
          uint32_t *flags, nghttp2_data_source *src, void *u)
{
  size_t n = slow_upto - slow_off;

  (void)s; (void)id; (void)src; (void)u;
  if (!n)
    return NGHTTP2_ERR_DEFERRED;
  assert(n <= len);
  memcpy(buf, slow_text + slow_off, n);
  slow_off += n;
  if (slow_off == sizeof(slow_text) - 1)
    *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (ssize_t)n;
}

static void
slow_start(void)
{
  nghttp2_nv ok[] = { NV(":status", "200") };
  nghttp2_data_provider prd = { .read_callback = slow_read };

  slow_be = send_request(&slow_id);
  assert(slow_be == 0);
  slow_be_stream = h2fx_be[0].stream;
  assert(nghttp2_submit_response(h2fx_be[0].srv, slow_be_stream, ok, 1, &prd) == 0);
  assert(h2fx_be_send(0) == 0 && h2fx_status[slow_id / 2] == 200);
}

static void
slow_end(void)
{
  CHECK(h2fx_leg(0) && h2fx_mapping(0, slow_id), "the leg with the started answer kept its slot");
  if (h2fx_leg(0)) {
    slow_upto = sizeof(slow_text) - 1;
    assert(nghttp2_session_resume_data(h2fx_be[0].srv, slow_be_stream) == 0);
    assert(h2fx_be_send(0) == 0);
  }
  CHECK(!strcmp(h2fx_body(slow_id), slow_text) && !h2fx_reset[slow_id / 2] && !h2fx_stream(slow_id),
        "and its answer arrived whole ('%s')", h2fx_body(slow_id));
}

static void
all_served(const char *what, int n)
{
  CHECK(served == n && !resets && !wrong, "%s: %d of %d served, %d reset, %d other", what,
        served, n, resets, wrong);
  served = resets = wrong = 0;
}

static void
case_versions(void)
{
  proxy_epval_t *v = h2fx_lpm = h2fx_pool("all.example", 1);

  slow_start();
  for (int i = 0; i < 39; i++) {
    h2fx_pool_unlink(v);
    v = h2fx_lpm = h2fx_pool("all.example", 1);
    request();
  }
  all_served("a request after each of 39 replacements", 39);
  slow_end();
}

static void
case_pairs(void)
{
  proxy_epval_t *a = h2fx_pool("a.example", 20), *b = h2fx_pool("b.example", 20);

  h2fx_lpm = a;
  slow_start();
  for (int round = 1; round <= 2; round++) {
    h2fx_lpm = a;
    for (int i = round == 1; i < 20; i++)
      request();
    h2fx_lpm = b;
    for (int i = 0; i < 20; i++)
      request();
    all_served(round == 1 ? "40 endpoints of two rules, first round" : "second round",
               round == 1 ? 39 : 40);
  }
  slow_end();
}

static void
case_tls(void)
{
  h2fx_lpm = h2fx_pool("all.example", 1);
  slow_start();
  for (int i = 0; i < 39; i++) {
    tls_stale_below = h2fx_n_be;
    request();
  }
  all_served("a request after each of 39 replaced TLS contexts", 39);
  slow_end();
}

static void
case_choice(void)
{
  proxy_epval_t *live = h2fx_pool("live.example", MAX_PROXY_EP - 1);
  proxy_epval_t *old = h2fx_pool("old.example", 1), *next = h2fx_pool("next.example", 1);
  int be;

  h2fx_lpm = live;
  for (int i = 0; i < MAX_PROXY_EP - 1; i++)
    request();
  h2fx_lpm = old;
  be = request();
  all_served("every slot is filled", MAX_PROXY_EP);
  assert(slots_held() == MAX_PROXY_EP && be == MAX_PROXY_EP - 1);
  h2fx_pool_unlink(old);
  h2fx_lpm = next;
  request();
  all_served("a request to one endpoint more", 1);
  CHECK(!h2fx_leg(be) && h2fx_legs_given_up == 1,
        "the leg to the removed rule's pool made room, and no other (%d given up)", h2fx_legs_given_up);
  h2fx_lpm = live;
  be = h2fx_connect_calls;
  for (int i = 0; i < MAX_PROXY_EP - 1; i++)
    request();
  all_served("the endpoints in service again", MAX_PROXY_EP - 1);
  CHECK(h2fx_connect_calls == be, "over the connections they had (%d new)", h2fx_connect_calls - be);
}

/* The client's stream window: 0 holds the body of an answer at the gateway. */
static void
window(uint32_t w)
{
  nghttp2_settings_entry e = { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, w };

  assert(nghttp2_submit_settings(h2fx_cl, NGHTTP2_FLAG_NONE, &e, 1) == 0);
  h2fx_to_gateway();
}

static void
case_queued(void)
{
  proxy_epval_t *all = h2fx_pool("all.example", MAX_PROXY_EP), *next = h2fx_pool("next.example", 1);
  int32_t ids[MAX_PROXY_EP];

  window(0);
  h2fx_lpm = all;
  slow_start();
  for (int i = 1; i < MAX_PROXY_EP; i++)
    assert(send_request(&ids[i]) == i);
  slow_upto = sizeof(slow_text) - 1;
  assert(nghttp2_session_resume_data(h2fx_be[0].srv, slow_be_stream) == 0);
  assert(h2fx_be_send(0) == 0);
  CHECK(h2fx_leg(0) && !h2fx_mapping(0, slow_id) && h2fx_stream(slow_id) && !*h2fx_body(slow_id),
        "an answer is complete at its backend and waits for the client's window");
  h2fx_lpm = next;
  request();
  all_served("every other leg carries a stream: a request to one endpoint more", 1);
  CHECK(h2fx_be[0].gw_fd < 0 && h2fx_legs_given_up == 1, "in the slot of the waiting answer's leg (%d given up)",
        h2fx_legs_given_up);
  CHECK(h2fx_stream(slow_id) && !*h2fx_body(slow_id) && !h2fx_reset[slow_id / 2], "the answer still waits");
  window(65535);
  CHECK(!strcmp(h2fx_body(slow_id), slow_text) && !h2fx_reset[slow_id / 2] && !h2fx_stream(slow_id),
        "the window opens: it arrives whole and in order ('%s')", h2fx_body(slow_id));
  for (int i = 1; i < MAX_PROXY_EP; i++)
    answer(i, ids[i]);
  all_served("the others are answered", MAX_PROXY_EP - 1);
}

static void
case_busy(void)
{
  proxy_epval_t *all = h2fx_pool("all.example", MAX_PROXY_EP), *next = h2fx_pool("next.example", 1);
  int32_t ids[MAX_PROXY_EP], id;
  int bes[MAX_PROXY_EP], n = 0;

  h2fx_lpm = all;
  for (int i = 0; i < MAX_PROXY_EP; i++) {
    bes[i] = send_request(&ids[i]);
    assert(bes[i] == i);
  }
  h2fx_lpm = next;
  CHECK(send_request(&id) < 0 && h2fx_reset[id / 2] == REFUSED && !h2fx_status[id / 2],
        "every leg carries a stream: one more is refused with REFUSED_STREAM (code + 1: %u)",
        h2fx_reset[id / 2]);
  for (int i = 0; i < MAX_PROXY_EP; i++)
    n += h2fx_leg(i) && h2fx_mapping(i, ids[i]) && !h2fx_reset[ids[i] / 2];
  CHECK(n == MAX_PROXY_EP && !h2fx_legs_given_up, "and no other is touched (%d of %d there)", n, MAX_PROXY_EP);
  answer(5, ids[5]);
  all_served("one is answered", 1);
  request();
  all_served("the refused one, sent again", 1);
  CHECK(h2fx_be[5].gw_fd < 0 && h2fx_legs_given_up == 1, "in the slot of the idle leg");
  for (int i = 0; i < MAX_PROXY_EP; i++)
    if (i != 5)
      answer(i, ids[i]);
  all_served("the others are answered", MAX_PROXY_EP - 1);
}

static void
case_refused(void)
{
  proxy_epval_t *all = h2fx_pool("all.example", MAX_PROXY_EP), *next = h2fx_pool("next.example", 1);
  int32_t id;

  h2fx_lpm = all;
  for (int i = 0; i < MAX_PROXY_EP; i++)
    request();
  all_served("every slot is filled", MAX_PROXY_EP);
  h2fx_lpm = next;
  h2fx_connect_refuse = 1;
  send_request(&id);
  CHECK(h2fx_status[id / 2] == 503, "a backend that does not accept: 503 (status %d, reset %u)",
        h2fx_status[id / 2], h2fx_reset[id / 2]);
  CHECK(slots_held() == MAX_PROXY_EP && !h2fx_legs_given_up, "and no leg was given up for it (%d held)",
        slots_held());
}

static void
case_answered(void)
{
  int32_t id;
  void *body;

  window(0);
  h2fx_lpm = h2fx_pool("all.example", 1);
  h2fx_connect_refuse = 1;
  send_request(&id);
  assert(h2fx_connect_calls == 1 && h2fx_stream(id));
  body = h2fx_stream(id)->deny_body_ctx;
  CHECK(h2fx_status[id / 2] == 503 && body && !*h2fx_body(id),
        "a backend that does not accept: the 503's head is out, its body waits for the client's window");
  assert(nghttp2_submit_ping(h2fx_cl, NGHTTP2_FLAG_NONE, NULL) == 0);
  assert(h2fx_gw_read() == 0);
  CHECK(h2fx_connect_calls == 1, "another frame arrives: no further connect (%d in all)", h2fx_connect_calls);
  CHECK(h2fx_stream(id) && h2fx_stream(id)->deny_body_ctx == body, "and no second answer");
  window(65535);
  CHECK(strstr(h2fx_body(id), "backend_unreachable") && !h2fx_reset[id / 2] && !h2fx_stream(id),
        "the window opens: the 503 arrives whole ('%s', reset %u)", h2fx_body(id), h2fx_reset[id / 2]);
}

int
main(int argc, char **argv)
{
  static const struct { const char *name; void (*run)(void); } cases[] = {
    { "versions", case_versions }, { "pairs", case_pairs }, { "tls", case_tls },
    { "choice", case_choice }, { "queued", case_queued }, { "busy", case_busy },
    { "refused", case_refused }, { "answered", case_answered },
  };

  assert(argc == 2);
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    if (strcmp(argv[1], cases[i].name))
      continue;
    h2fx_init();
    h2fx_allow_completion = 1;
    printf("case %s\n", argv[1]);
    cases[i].run();
    h2fx_fini();
    return h2fx_result();
  }
  assert(0 && "no such case");
  return 1;
}
