/* test_gate_route.c - the rule a request is gated by, before it is dispatched.
 *
 * A listener can hold a plain rule and an AI-gateway rule. The credential
 * check runs before dispatch, so the rule it follows is looked up there by
 * the lookup dispatch runs: host, path and model. Built as test_model_routing
 * is. */

#include <stdio.h>
#include <string.h>

#include "uthash.h"
#include "sockproxy_internal.h"
#include "sockproxy_routing.h"
#include "sockproxy_radix_cfg.h"

/* sockproxy_routing.c; declared where they are used. */
int sp_listener_gates_by_request(const proxy_map_ent_t *node);
proxy_epval_t *sp_route_gate_pool(proxy_map_ent_t *ent, const char *host,
                                  const char *path, const char *hdr_model,
                                  const char *body_model);

static int rows, bad;

static void
row(int ok, const char *what)
{
  rows++;
  bad += !ok;
  printf("%s %s\n", ok ? "PASS" : "FAIL", what);
}

/* kind: 0 a plain rule, 1 an AI-gateway rule; auth: the rule's api_key_auth
 * (0 not declared, 1 required, 2 declared disabled). */
static void
add_pool(proxy_map_ent_t *l, proxy_epval_t *pool, const char *key, int kind,
         int auth)
{
  memset(pool, 0, sizeof(*pool));
  strncpy(pool->ephash_key, key, sizeof(pool->ephash_key) - 1);
  pool->path_match_mode = 1;
  pool->ai_gw_mode = (uint8_t)kind;
  pool->apikey_auth = (uint8_t)auth;
  HASH_ADD_STR(l->val.ephash, ephash_key, pool);
  if (sp_pool_index_publish(l) != 0) {
    printf("FAIL setup: the pool index was not published\n");
    bad++;
  }
}

#define H "app.example"

int
main(void)
{
  proxy_map_ent_t pa = {0}, ap = {0}, api = {0}, one = {0}, plain2 = {0}, two = {0};
  proxy_epval_t pa_p, pa_a, ap_a, ap_p, api_p, api_a, one_a, pl_1, pl_2, two_a, two_b;

  /* A restored mix: the AI-gateway rule requires a key, the plain rule
   * declares none. pa: plain first. ap: AI-gateway first. */
  add_pool(&pa, &pa_p, H "|/p", 0, 0);
  add_pool(&pa, &pa_a, H "|/v1|m1", 1, 1);
  add_pool(&ap, &ap_a, H "|/v1|m1", 1, 1);
  add_pool(&ap, &ap_p, H "|/p", 0, 0);
  /* The mix the API accepts: no credential on either rule. */
  add_pool(&api, &api_p, H "|/p", 0, 0);
  add_pool(&api, &api_a, H "|/v1|m1", 1, 0);
  add_pool(&one, &one_a, H "|/v1|m1", 1, 1);
  add_pool(&plain2, &pl_1, H "|/p", 0, 0);
  add_pool(&plain2, &pl_2, H "|/q", 0, 0);
  /* Two AI-gateway rules by model; only the second requires a key. */
  add_pool(&two, &two_a, H "||ma", 1, 0);
  add_pool(&two, &two_b, H "||mb", 1, 1);

  row(sp_listener_gates_by_request(&pa) == 1 && sp_listener_gates_by_request(&ap) == 1 &&
      sp_listener_gates_by_request(&api) == 1 && sp_listener_gates_by_request(&two) == 1,
      "listener: more than one rule and an AI-gateway rule among them: the gate asks for the request's rule");
  row(sp_listener_gates_by_request(&one) == 0, "listener: one rule: no lookup ahead of the gate");
  row(sp_listener_gates_by_request(&plain2) == 0, "listener: plain rules only: no lookup ahead of the gate");
  row(sp_route_gate_pool(&one, H, "/zzz", "", "") == &one_a, "one rule: every request is gated by it, as before");
  row(sp_route_gate_pool(&plain2, H, "/q/x", "", "") == &pl_1, "plain rules only: the first rule, as before");

  row(sp_route_gate_pool(&pa, H, "/v1/chat/completions", "", "m1") == &pa_a,
      "plain rule first: a request to the AI-gateway rule is gated by the AI-gateway rule");
  row(sp_route_gate_pool(&pa, H, "/p/x", "", "") == &pa_p,
      "plain rule first: a request to the plain rule is gated by the plain rule");
  row(sp_route_gate_pool(&ap, H, "/v1/chat/completions", "", "m1") == &ap_a,
      "AI-gateway rule first: a request to the AI-gateway rule is gated by the AI-gateway rule");
  row(sp_route_gate_pool(&ap, H, "/p/x", "", "") == &ap_p,
      "AI-gateway rule first: a request to the plain rule is gated by the plain rule");
  row(sp_route_gate_pool(&ap, H, "/p/x", "", "some-model") == &ap_p,
      "AI-gateway rule first: a request to the plain rule that names a model is gated by the plain rule");
  row(sp_route_gate_pool(&pa, H, "/v1/chat/completions", "m1", "") == &pa_a,
      "the lookup takes the host as dispatch's does, its port cut by the caller; the model may come from X-Model");

  row(sp_route_gate_pool(&pa, H, "/zzz/x", "", "m1") == &pa_a,
      "no rule, plain rule first: gated by the listener's first rule that enforces a credential");
  row(sp_route_gate_pool(&ap, H, "/zzz/x", "", "") == &ap_a,
      "no rule, AI-gateway rule first: gated by the listener's first rule that enforces a credential");
  row(sp_route_gate_pool(&api, H, "/zzz/x", "", "") == &api_p,
      "no rule, no rule of the listener enforces a credential: the first rule, as before");
  row(sp_route_gate_pool(&pa, "other.example", "/v1/chat/completions", "", "m1") == &pa_a,
      "another host (no rule): gated by the first rule that enforces a credential");
  row(sp_route_gate_pool(&pa, NULL, "/v1/chat/completions", "", "m1") == &pa_a,
      "no usable Host, the model names a rule: gated by that rule");
  row(sp_route_gate_pool(&pa, NULL, "/p/x", "", "") == &pa_a,
      "no usable Host and no model on a listener whose rules name models (refused at dispatch): the first enforcing rule");

  row(sp_route_gate_pool(&two, H, "/v1/x", "ma", "ma") == &two_a, "X-Model and the body agree: that model's rule");
  row(sp_route_gate_pool(&two, H, "/v1/x", "ma", "") == &two_a, "X-Model alone: its rule");
  row(sp_route_gate_pool(&two, H, "/v1/x", "", "mb") == &two_b, "the body's model alone: its rule");
  row(sp_route_gate_pool(&two, H, "/v1/x", "ma", "mb") == &two_b,
      "X-Model names an open rule, the body an enforcing one: the enforcing rule gates");
  row(sp_route_gate_pool(&two, H, "/v1/x", "mb", "ma") == &two_b,
      "X-Model names an enforcing rule, the body an open one: the enforcing rule gates");

  printf("test_gate_route: %d rows, %d failed\n", rows, bad);
  return bad != 0;
}
