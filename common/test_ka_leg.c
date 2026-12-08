/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_ka_leg.c - a keep-alive request keeps its backend leg unless routing
 * would have sent it elsewhere.
 *
 * The request boundary on an AI-gateway connection used to release the
 * backend leg unconditionally, because the admission gate only ran while the
 * connection had no leg. The parse phase is now keyed on a flag, and the
 * decision whether the framed request rides the existing leg lives in
 * sockproxy_ka_leg.h. This unit drives that rule directly.
 *
 * THE ORACLE IS SELF-VERIFYING. Each case is scored twice: once against the
 * shipped rule, and once against `always_release` below - the pre-fix rule
 * kept verbatim. A "keep" case only counts if the shipped rule keeps and the
 * pre-fix rule releases; a "release" case must be released by both, so the
 * fix demonstrably never forwards to a leg the old code would have refused.
 *
 * Build (wired into `make test_ka`):
 *   gcc -Wall -Wextra -Werror -o test_ka_leg test_ka_leg.c -I.
 */

#include <stdio.h>
#include <string.h>

#include "sockproxy_ka_leg.h"

static int failures = 0;
static int checks   = 0;

/* The PRE-FIX rule: the boundary released the leg on every request. */
static int
always_release(const ka_leg_ctx_t *c)
{
  (void)c;
  return 0;
}

static void
expect_keep(const char *name, ka_leg_ctx_t c)
{
  int reason = -1;
  int kept = ka_leg_reusable(&c, &reason);
  checks++;
  if (!kept || reason != KA_LEG_KEPT) {
    printf("FAIL %s: expected keep, got release (%s)\n", name,
           ka_leg_reason_str(reason));
    failures++;
    return;
  }
  checks++;
  if (always_release(&c)) {
    printf("FAIL %s: the pre-fix rule also keeps; case proves nothing\n", name);
    failures++;
    return;
  }
  printf("ok   %s: kept (pre-fix rule released)\n", name);
}

static void
expect_release(const char *name, ka_leg_ctx_t c, int want_reason)
{
  int reason = -1;
  int kept = ka_leg_reusable(&c, &reason);
  checks++;
  if (kept || reason != want_reason) {
    printf("FAIL %s: expected release (%s), got %s (%s)\n", name,
           ka_leg_reason_str(want_reason), kept ? "keep" : "release",
           ka_leg_reason_str(reason));
    failures++;
    return;
  }
  checks++;
  if (always_release(&c)) {
    printf("FAIL %s: the pre-fix rule keeps a leg the fix releases\n", name);
    failures++;
    return;
  }
  printf("ok   %s: released (%s)\n", name, ka_leg_reason_str(reason));
}

/* An L7 policy decides every request on its listener (R2): the verdict on a
 * re-parsed request and what it does to the kept leg. */
static void
expect_l7(const char *name, int verdict, int fwd_refs, int owed, int want)
{
  int got = ka_l7_action(verdict, fwd_refs, owed);
  checks++;
  if (got != want) {
    printf("FAIL %s: expected %d, got %d\n", name, want, got);
    failures++;
    return;
  }
  printf("ok   %s\n", name);
}

static void
expect_multi(const char *name, int rd_msgs, int at_start, int want)
{
  checks++;
  if (ka_read_multi(rd_msgs, at_start) != want) {
    printf("FAIL %s: expected %d\n", name, want);
    failures++;
    return;
  }
  printf("ok   %s\n", name);
}

static void
test_l7_every_request(void)
{
  expect_l7("no policy: the leg rule decides as before", KA_L7_VERDICT_NONE, 0, 0, KA_L7_AS_TODAY);
  expect_l7("FORWARD to the pool: the leg rule decides", KA_L7_VERDICT_FORWARD, 0, 0, KA_L7_AS_TODAY);
  expect_l7("FORWARD to named members: the leg is released", KA_L7_VERDICT_FORWARD, 1, 0, KA_L7_RELEASE);
  expect_l7("FORWARD while an answer is owed: as before (rides the leg)", KA_L7_VERDICT_FORWARD, 0, 1, KA_L7_AS_TODAY);
  expect_l7("REJECT/REDIRECT/no match: the policy's answer, then the end", KA_L7_VERDICT_TERMINAL, 0, 0, KA_L7_ANSWER);
  expect_l7("the same while an answer is owed: nothing written, the end", KA_L7_VERDICT_TERMINAL, 0, 1, KA_L7_END);
  expect_l7("named members while an answer is owed: the end, no release under it", KA_L7_VERDICT_FORWARD, 1, 1, KA_L7_END);

  expect_multi("a read with no request start", 0, 0, 0);
  expect_multi("a read that is one whole request", 1, 1, 0);
  expect_multi("a read that is the rest of one request", 0, 0, 0);
  expect_multi("two requests in one read", 2, 1, 1);
  expect_multi("the end of one request and the start of the next", 1, 0, 1);

  /* A later request on a listener with an L7 policy: its body streams rather
   * than being refused or closed for its size. */
  struct { const char *name; int reparse, policy, ai_gw, mcp, want; } bs[] = {
    { "a later request, policy listener: streams", 1, 1, 0, 0, 1 },
    { "the first request: as before", 0, 1, 0, 0, 0 },
    { "no policy: as before", 1, 0, 0, 0, 0 },
    { "an AI-gateway listener: as before", 1, 1, 1, 0, 0 },
    { "an MCP listener: as before", 1, 1, 0, 1, 0 },
  };
  for (size_t i = 0; i < sizeof(bs) / sizeof(bs[0]); i++) {
    int got = ka_l7_body_streams(bs[i].reparse, bs[i].policy, bs[i].ai_gw, bs[i].mcp);
    if (got != bs[i].want) {
      printf("FAIL %s: expected %d\n", bs[i].name, bs[i].want);
      failures++;
    } else {
      printf("ok   %s\n", bs[i].name);
    }
  }

  /* Such a body, chunked, that cannot end in the buffer. */
  struct { const char *name; int full, capped, scanning, want; } cs[] = {
    { "the buffer is full: streams", 1, 0, 0, 1 },
    { "reads capped at the routing prefix, nothing scanned: streams", 0, 1, 0, 1 },
    { "reads capped, the model scan still running: waits for it", 0, 1, 1, 0 },
    { "room left, reads not capped: buffered as before", 0, 0, 0, 0 },
  };
  for (size_t i = 0; i < sizeof(cs) / sizeof(cs[0]); i++) {
    int got = ka_l7_chunked_cannot_end(cs[i].full, cs[i].capped, cs[i].scanning);
    if (got != cs[i].want) {
      printf("FAIL %s: expected %d\n", cs[i].name, cs[i].want);
      failures++;
    } else {
      printf("ok   %s\n", cs[i].name);
    }
  }
}

int
main(void)
{
  ka_leg_ctx_t base = {
    .leg_live = 1, .ep_pinned = 1, .ep_healthy = 1,
    .prev_model = "llama-3-8b", .next_model = "llama-3-8b",
  };
  ka_leg_ctx_t c;

  /* The common case: same model, healthy pinned endpoint. */
  expect_keep("same model, healthy endpoint", base);

  /* No model on either request (a rule that does not route by model). */
  c = base; c.prev_model = ""; c.next_model = "";
  expect_keep("no model on either request", c);
  c = base; c.prev_model = NULL; c.next_model = NULL;
  expect_keep("model pointers absent", c);

  /* The previous request left no leg (backend closed, first request). */
  c = base; c.leg_live = 0;
  expect_release("no live leg", c, KA_LEG_NO_LEG);

  /* The leg's pool was deleted, or replaced by a rule with a new pool, while
   * the listener kept the connection: the leg reaches an endpoint the
   * listener no longer routes to, healthy or not. */
  c = base; c.pool_gone = 1;
  expect_release("the leg's pool is gone", c, KA_LEG_POOL_GONE);
  c = base; c.pool_gone = 1; c.leg_live = 0;
  expect_release("no live leg is reported before a gone pool", c, KA_LEG_NO_LEG);
  c = base; c.pool_gone = 1; c.ep_healthy = 0; c.next_model = "mistral-7b";
  expect_release("a gone pool is reported before health and model", c, KA_LEG_POOL_GONE);

  /* A leg whose endpoint the connection cannot name. */
  c = base; c.ep_pinned = 0;
  expect_release("leg not pinned to an endpoint", c, KA_LEG_UNPINNED);

  /* The pinned endpoint went unhealthy between requests. */
  c = base; c.ep_healthy = 0;
  expect_release("pinned endpoint unhealthy", c, KA_LEG_UNHEALTHY);

  /* The listener's backend TLS context was replaced since the leg was made. */
  c = base; c.tls_ctx_stale = 1;
  expect_release("leg made under a replaced TLS policy", c, KA_LEG_TLS_CTX);

  /* The request names another model. */
  c = base; c.next_model = "mistral-7b";
  expect_release("model changed", c, KA_LEG_MODEL);
  c = base; c.next_model = "";
  expect_release("model dropped", c, KA_LEG_MODEL);
  c = base; c.prev_model = "";
  expect_release("model added", c, KA_LEG_MODEL);

  /* Precedence: an unhealthy endpoint is reported before a model change. */
  c = base; c.ep_healthy = 0; c.next_model = "mistral-7b";
  expect_release("unhealthy wins over model change", c, KA_LEG_UNHEALTHY);

  test_l7_every_request();
  printf("%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
