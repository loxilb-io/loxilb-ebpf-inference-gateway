/* test_model_routing.c - model-aware hostname/path lookup regressions. */

#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "uthash.h"
#include "sockproxy_internal.h"
#include "sockproxy_routing.h"
#include "sockproxy_radix_cfg.h"

/* sockproxy_routing.c; declared where it is used, not in sockproxy_routing.h. */
int sp_listener_routes_by_request(const proxy_map_ent_t *node);

static void
add_pool(proxy_map_ent_t *service, proxy_epval_t *pool, const char *key,
         uint32_t id)
{
  memset(pool, 0, sizeof(*pool));
  pool->_id = id;
  strncpy(pool->ephash_key, key, sizeof(pool->ephash_key) - 1);
  HASH_ADD_STR(service->val.ephash, ephash_key, pool);
  /* Lookups read the published index, as the workers do. */
  assert(sp_pool_index_publish(service) == 0);
}

static void
del_pool(proxy_map_ent_t *service, proxy_epval_t *pool)
{
  HASH_DEL(service->val.ephash, pool);
  assert(sp_pool_index_publish(service) == 0);
}

static void
test_hostname_only_model_pool(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t model_pool;

  add_pool(&service, &model_pool,
           "inference.example||Qwen/Qwen2.5-7B-Instruct", 101);

  proxy_epval_t *got = find_endpoint_lpm(
      &service, "inference.example", "/v1/completions",
      "Qwen/Qwen2.5-7B-Instruct");
  assert(got == &model_pool);

  del_pool(&service, &model_pool);
}

static void
test_model_pool_precedes_wildcard_path(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t model_pool;
  proxy_epval_t wildcard_path;

  add_pool(&service, &model_pool, "inference.example||model-a", 201);
  add_pool(&service, &wildcard_path, "inference.example|/v1", 202);

  proxy_epval_t *got = find_endpoint_lpm(
      &service, "inference.example", "/v1/completions", "model-a");
  assert(got == &model_pool);

  del_pool(&service, &model_pool);
  del_pool(&service, &wildcard_path);
}

static void
test_unknown_model_uses_wildcard_path(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t wildcard_path;

  add_pool(&service, &wildcard_path, "inference.example|/v1", 301);

  proxy_epval_t *got = find_endpoint_lpm(
      &service, "inference.example", "/v1/completions", "unknown-model");
  assert(got == &wildcard_path);

  del_pool(&service, &wildcard_path);
}

/* An exact pool may win the full path, never an ancestor candidate. */
static void
test_exact_path_does_not_match_children(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t exact, root;
  add_pool(&service, &exact, "inference.example|/v1/exact|model-a", 401);
  exact.path_match_mode = 2;
  add_pool(&service, &root, "inference.example|/|model-a", 402);
  root.path_match_mode = 1;
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact", "model-a") == &exact);
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact?probe=1", "model-a") == &exact);
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact/child", "model-a") == &root);
  del_pool(&service, &root);
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact/child", "model-a") == NULL);
  del_pool(&service, &exact);
}

static void
test_wildcard_exact_and_root_are_exact(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t exact, prefix, root;
  add_pool(&service, &exact, "inference.example|/v1/exact", 501);
  exact.path_match_mode = 2;
  add_pool(&service, &prefix, "inference.example|/v1", 502);
  prefix.path_match_mode = 1;
  add_pool(&service, &root, "inference.example|/", 503);
  root.path_match_mode = 2;
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact", "unknown") == &exact);
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact?probe=1", "unknown") == &exact);
  assert(find_endpoint_lpm(&service, "inference.example", "/v1/exact/child", "unknown") == &prefix);
  assert(find_endpoint_lpm(&service, "inference.example", "/", "unknown") == &root);
  assert(find_endpoint_lpm(&service, "inference.example", "/?probe=1", "unknown") == &root);
  assert(find_endpoint_lpm(&service, "inference.example", "/other", "unknown") == NULL);
  assert(find_endpoint_lpm(&service, "inference.example", "/other", "") == NULL);
  del_pool(&service, &exact);
  del_pool(&service, &prefix);
  del_pool(&service, &root);
}

static void
set_listener(proxy_map_ent_t *service)
{
  assert(inet_pton(AF_INET, "127.0.0.1", &service->key.xip) == 1);
  service->key.xport = htons(2086);
}

static void
test_listener_model_root_and_longest_path(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t root, prefix, longer;
  set_listener(&service);
  add_pool(&service, &root, "127.0.0.1:2086|/|model-a", 601);
  add_pool(&service, &prefix, "127.0.0.1:2086|/v1|model-a", 602);
  add_pool(&service, &longer, "127.0.0.1:2086|/v1/chat|model-a", 603);
  assert(find_endpoint_lpm(&service, "floating.example", "/v1/chat/completions", "model-a") == &longer);
  assert(find_endpoint_lpm(&service, "floating.example", "/v1/other", "model-a") == &prefix);
  assert(find_endpoint_lpm(&service, "floating.example", "/other", "model-a") == &root);
  assert(find_endpoint_lpm(&service, "floating.example", "/v1/chat", "wrong-model") == NULL);
  del_pool(&service, &longer);
  del_pool(&service, &prefix);
  del_pool(&service, &root);
}

static void
test_listener_exact_query_and_wrong_path(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t exact;
  set_listener(&service);
  add_pool(&service, &exact, "127.0.0.1:2086|/v1/exact|model-a", 701);
  exact.path_match_mode = 2;
  assert(find_endpoint_lpm(&service, "client.example", "/v1/exact", "model-a") == &exact);
  assert(find_endpoint_lpm(&service, "client.example", "/v1/exact?probe=1", "model-a") == &exact);
  assert(find_endpoint_lpm(&service, "client.example", "/v1/exact/child", "model-a") == NULL);
  assert(find_endpoint_lpm(&service, "client.example", "/other", "model-a") == NULL);
  assert(find_endpoint_lpm(&service, "client.example", "/v1/exact", "wrong-model") == NULL);
  del_pool(&service, &exact);
}

static void
test_listener_wildcard_path_and_host_precedence(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t model, wildcard, explicit_host;
  set_listener(&service);
  add_pool(&service, &model, "127.0.0.1:2086|/v1|model-a", 801);
  add_pool(&service, &wildcard, "127.0.0.1:2086|/v1/chat", 802);
  add_pool(&service, &explicit_host, "client.example|/|model-a", 803);
  assert(find_endpoint_lpm(&service, "other.example", "/v1/chat/completions", "model-a") == &model);
  assert(find_endpoint_lpm(&service, "other.example", "/v1/chat/completions", "unknown") == &wildcard);
  assert(find_endpoint_lpm(&service, "other.example", "/outside", "unknown") == NULL);
  assert(find_endpoint_lpm(&service, "client.example", "/v1/chat/completions", "model-a") == &explicit_host);
  del_pool(&service, &explicit_host);
  del_pool(&service, &wildcard);
  del_pool(&service, &model);
}

static void
test_listener_without_path_remains_supported(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t model, wildcard;
  set_listener(&service);
  add_pool(&service, &model, "127.0.0.1:2086||model-a", 901);
  add_pool(&service, &wildcard, "127.0.0.1:2086", 902);
  assert(find_endpoint_lpm(&service, "client.example", "/any", "model-a") == &model);
  assert(find_endpoint_lpm(&service, "client.example", "/any", "unknown") == &wildcard);
  del_pool(&service, &wildcard);
  del_pool(&service, &model);
}

/* The admission gate asks for the default reservation of the rule a request
 * routes to: the pool this lookup selects, whichever was installed first. */
static void
test_default_reservation_is_the_routed_pools(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t first_off, model_on, model_third, wildcard;

  add_pool(&service, &first_off, "inference.example||model-off", 901);
  add_pool(&service, &model_on, "inference.example||model-on", 902);
  add_pool(&service, &model_third, "inference.example||model-third", 903);
  model_on.ai_default_tokens = 800;
  model_third.ai_default_tokens = 300;

  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-off") == 0);
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-on") == 800);
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-third") == 300);
  /* no pool for the model and no wildcard: no rule, nothing reserved by default */
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-none") == 0);
  assert(sp_resv_default_tokens_route(&service, "other.example", "/", "model-on") == 0);
  /* a wildcard pool takes the models that have none of their own */
  add_pool(&service, &wildcard, "inference.example|/", 904);
  wildcard.ai_default_tokens = 64;
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-none") == 64);
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "") == 64);
  assert(sp_resv_default_tokens_route(&service, "inference.example", "/v1/chat/completions", "model-on") == 800);
  /* no usable Host: dispatch takes the pool that names the model, and so
   * does this; a request that names none is refused, nothing reserved */
  first_off.ai_default_tokens = 5;
  assert(sp_resv_default_tokens_route(&service, NULL, "/", "model-on") == 800);
  assert(sp_resv_default_tokens_route(&service, NULL, NULL, NULL) == 0);
  assert(sp_resv_default_tokens_route(&service, NULL, "/", "model-none") == 0);
  assert(sp_resv_default_tokens_route(NULL, "inference.example", "/", "model-on") == 0);

  HASH_CLEAR(hh, service.val.ephash);
  /* As the last delete does: an empty index retires the published one. */
  assert(sp_pool_index_publish(&service) == 0);
}

/* A request with no usable Host (ROUTE-01's second defence): on a listener
 * whose pools name models, the pool that names the request's model, or a
 * refusal; never the first pool. A listener with no model pool keeps the
 * first pool. */
static void
test_hostless_route(void)
{
  proxy_map_ent_t service = {0}, plain = {0}, empty = {0};
  proxy_epval_t a, b, b2, c, w, p1, p2;
  proxy_epval_t *got = (proxy_epval_t *)1;

  add_pool(&service, &a, "inference.example||model-a", 1001);
  add_pool(&service, &b, "inference.example||model-b", 1002);
  add_pool(&service, &w, "inference.example|/", 1003);
  add_pool(&service, &b2, "other.example||model-b", 1004);
  add_pool(&service, &c, "inference.example|/v1|Qwen/Qwen2.5-7B", 1005);
  assert(sp_route_hostless(&service, "model-b", &got) == SP_HOSTLESS_MODEL && got == &b);
  assert(sp_route_hostless(&service, "model-a", &got) == SP_HOSTLESS_MODEL && got == &a);
  /* a pool keyed with a path, and a model name with a slash */
  assert(sp_route_hostless(&service, "Qwen/Qwen2.5-7B", &got) == SP_HOSTLESS_MODEL && got == &c);
  /* a model no pool names, or none at all: refused, even with a wildcard pool */
  assert(sp_route_hostless(&service, "model-z", &got) == SP_HOSTLESS_REFUSE && got == NULL);
  got = (proxy_epval_t *)1;
  assert(sp_route_hostless(&service, "", &got) == SP_HOSTLESS_REFUSE && got == NULL);
  assert(sp_route_hostless(&service, NULL, &got) == SP_HOSTLESS_REFUSE && got == NULL);
  /* the reservation mirrors follow the same decision */
  b.ai_objective_strict = 1;
  assert(sp_resv_objective_strict_route(&service, NULL, "/", "model-b") == 1);
  assert(sp_resv_objective_strict_route(&service, NULL, "/", "model-z") == 0);

  /* every pool a wildcard: the first pool, as before */
  add_pool(&plain, &p1, "plain.example|/v1", 1101);
  add_pool(&plain, &p2, "plain.example|/", 1102);
  assert(sp_route_hostless(&plain, "model-a", &got) == SP_HOSTLESS_FIRST && got == &p1);
  assert(sp_route_hostless(&plain, NULL, &got) == SP_HOSTLESS_FIRST && got == &p1);
  /* no pool at all */
  got = (proxy_epval_t *)1;
  assert(sp_route_hostless(&empty, "model-a", &got) == SP_HOSTLESS_FIRST && got == NULL);

  HASH_CLEAR(hh, service.val.ephash);
  assert(sp_pool_index_publish(&service) == 0);
  HASH_CLEAR(hh, plain.val.ephash);
  assert(sp_pool_index_publish(&plain) == 0);
}

/* Wildcard hosts, Gateway API semantics: exact host, then the longer wildcard
 * suffix, then the shorter, then the listener's host-less rules. A candidate
 * whose rules match no path passes the request on to the next candidate. */
static void
test_wildcard_host_precedence(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t exact, wide, narrow, hostless;

  set_listener(&service);
  add_pool(&service, &exact, "a.example.com|/api", 1201);
  add_pool(&service, &wide, "*.example.com|/", 1202);
  add_pool(&service, &narrow, "*.b.example.com|/x", 1203);
  add_pool(&service, &hostless, "127.0.0.1:2086|/", 1204);
  assert(sp_pool_index(&service)->n_wildcard == 2);

  assert(find_endpoint_lpm(&service, "a.example.com", "/api/1", NULL) == &exact);
  /* the exact host has no rule for this path: the next candidate answers */
  assert(find_endpoint_lpm(&service, "a.example.com", "/other", NULL) == &wide);
  assert(find_endpoint_lpm(&service, "c.b.example.com", "/x/1", NULL) == &narrow);
  assert(find_endpoint_lpm(&service, "c.b.example.com", "/y", NULL) == &wide);
  /* a wildcard never matches its own suffix */
  assert(find_endpoint_lpm(&service, "example.com", "/", NULL) == &hostless);
  /* more than one label in front still matches */
  assert(find_endpoint_lpm(&service, "x.y.example.com", "/z", NULL) == &wide);
  assert(find_endpoint_lpm(&service, "x.y.b.example.com", "/x", NULL) == &narrow);
  /* a host that only shares a tail, not a label boundary, does not match */
  assert(find_endpoint_lpm(&service, "aexample.com", "/", NULL) == &hostless);

  /* deleting a wildcard rule hands its requests to the next candidate */
  del_pool(&service, &narrow);
  assert(sp_pool_index(&service)->n_wildcard == 1);
  assert(find_endpoint_lpm(&service, "c.b.example.com", "/x/1", NULL) == &wide);
  del_pool(&service, &wide);
  assert(sp_pool_index(&service)->n_wildcard == 0);
  assert(find_endpoint_lpm(&service, "a.example.com", "/other", NULL) == &hostless);
  del_pool(&service, &hostless);
  assert(find_endpoint_lpm(&service, "a.example.com", "/other", NULL) == NULL);
  del_pool(&service, &exact);
}

/* Inside a wildcard candidate, path and model rank as for an exact host. */
static void
test_wildcard_host_path_and_model(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t model, path, root;

  add_pool(&service, &model, "*.inf.example|/v1|model-a", 1301);
  add_pool(&service, &path, "*.inf.example|/v1", 1302);
  add_pool(&service, &root, "*.inf.example|/", 1303);

  assert(find_endpoint_lpm(&service, "svc-ns.inf.example", "/v1/chat", "model-a") == &model);
  assert(find_endpoint_lpm(&service, "svc-ns.inf.example", "/v1/chat", "model-b") == &path);
  assert(find_endpoint_lpm(&service, "svc-ns.inf.example", "/v2", NULL) == &root);
  /* no host-less rule on this listener: nothing else answers */
  assert(find_endpoint_lpm(&service, "svc.other.example", "/v1", NULL) == NULL);
  del_pool(&service, &root);
  del_pool(&service, &path);
  del_pool(&service, &model);
}

/* Hosts compare without regard to case; paths and model names keep theirs. */
static void
test_host_case_folding(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t lower, mixed, wild;
  char key[512];

  build_ephash_key(key, sizeof(key), "API.Example.com", "/V1", "Model-A");
  assert(strcmp(key, "api.example.com|/V1|Model-A") == 0);
  build_ephash_key(key, sizeof(key), "API.Example.com", "", "");
  assert(strcmp(key, "api.example.com") == 0);

  add_pool(&service, &lower, "api.example.com|/", 1401);
  build_ephash_key(key, sizeof(key), "Mixed.Example.com", "/Path", "");
  add_pool(&service, &mixed, key, 1402);
  add_pool(&service, &wild, "*.wild.example.com|/", 1403);

  assert(find_endpoint_lpm(&service, "API.EXAMPLE.COM", "/", NULL) == &lower);
  assert(find_endpoint_lpm(&service, "mixed.example.com", "/Path/x", NULL) == &mixed);
  /* the path still compares with its case */
  assert(find_endpoint_lpm(&service, "mixed.example.com", "/path/x", NULL) == NULL);
  assert(find_endpoint_lpm(&service, "Svc.WILD.Example.Com", "/", NULL) == &wild);
  del_pool(&service, &wild);
  del_pool(&service, &mixed);
  del_pool(&service, &lower);
}

/* The model check is the request's rule's: a body is read where the rule the
 * request reaches (host and path; a model is not known yet) routes, checks or
 * balances by what the body holds, or where a rule that names a model can be
 * reached by it. Every row is printed, so a run shows each request the rule
 * gets wrong, not only the first. */
static int body_fail;

static void
body_req_row(const char *name, proxy_map_ent_t *ent, const char *host, const char *path, int want)
{
  int got = sp_route_reads_body(ent, host, path);

  printf("%s reads_body %-60s want %d got %d\n",
         got == want ? "ok  " : "FAIL", name, want, got);
  if (got != want)
    body_fail++;
}

/* A request to app.example/a. */
static void
body_row(const char *name, proxy_map_ent_t *ent, int want)
{
  body_req_row(name, ent, "app.example", "/a", want);
}

/* One plain pool beside a pool that has the named reader: a request to each. */
static void
body_reader_row(const char *name, void (*set)(proxy_epval_t *))
{
  proxy_map_ent_t l = {0};
  proxy_epval_t plain, reader;
  char what[96];

  add_pool(&l, &plain, "app.example|/a", 1601);
  add_pool(&l, &reader, "app.example|/b", 1602);
  set(&reader);
  assert(sp_pool_index_publish(&l) == 0);
  snprintf(what, sizeof(what), "%s: to that pool", name);
  body_req_row(what, &l, "app.example", "/b/x", 1);
  snprintf(what, sizeof(what), "%s: to the plain pool", name);
  body_req_row(what, &l, "app.example", "/a/x", 0);
  HASH_CLEAR(hh, l.val.ephash);
  assert(sp_pool_index_publish(&l) == 0);
}

static void set_ai_gw(proxy_epval_t *p)   { p->ai_gw_mode = 1; }
static void set_pd(proxy_epval_t *p)      { p->pd_disagg_enabled = 1; }
static void set_mcp(proxy_epval_t *p)     { p->mcp_stateless = 1; }
static void set_epp(proxy_epval_t *p)     { p->epp_mode = 1; }
static void set_kv(proxy_epval_t *p)      { p->kv_exact_mode = 3; }
static void set_session(proxy_epval_t *p) { p->session_header_enabled = 1; }
static void set_chwbl(proxy_epval_t *p)   { p->select = PROXY_SEL_CHWBL; }
static void set_gpu(proxy_epval_t *p)     { p->select = PROXY_SEL_GPU_AWARE; }
static void set_wrrh(proxy_epval_t *p)    { p->select = PROXY_SEL_WRR_HASH; }

/* Prefix routing switched on and off on one pool through the rule's own
 * writer: the object stays when it is off, and the listener passes the
 * body again. */
static void
body_radix_rows(void)
{
  proxy_map_ent_t l = {0};
  proxy_epval_t plain, r;
  proxy_arg_t arg;

  memset(&arg, 0, sizeof(arg));
  add_pool(&l, &plain, "app.example|/a", 1641);
  add_pool(&l, &r, "app.example|/b", 1642);
  arg.prefix_affinity_mode = SP_PREFIX_AFFINITY_OFF;
  assert(sp_radix_apply(&r, &arg) == SP_RADIX_NONE);
  body_row("plain pool and a pool, prefix routing off", &l, 0);
  arg.prefix_affinity_mode = SP_PREFIX_AFFINITY_RADIX;
  assert(sp_radix_apply(&r, &arg) == SP_RADIX_CREATED);
  body_req_row("the same pool, prefix routing switched on", &l, "app.example", "/b", 1);
  body_row("the plain pool beside it", &l, 0);
  arg.prefix_affinity_mode = SP_PREFIX_AFFINITY_OFF;
  assert(sp_radix_apply(&r, &arg) == SP_RADIX_DISABLED && r.radix != NULL);
  body_row("the same pool, prefix routing switched off", &l, 0);
  radix_pool_free(r.radix);
  r.radix = NULL;
  HASH_CLEAR(hh, l.val.ephash);
  assert(sp_pool_index_publish(&l) == 0);
}

/* A model rule beside the plain rule a request reaches with no model known:
 * read exactly where the lookup reaches the model rule, for every kind of host
 * and path match. The plain rule's host is phost, the listener 10.0.0.1:8080. */
static void
body_match_row(const char *name, const char *phost, const char *mkey, int mode,
               const char *host, const char *path, int want)
{
  proxy_map_ent_t l = {0};
  proxy_epval_t p, m;
  char row[96];

  inet_pton(AF_INET, "10.0.0.1", &l.key.xip);
  l.key.xport = htons(8080);
  add_pool(&l, &p, phost, 1651);
  add_pool(&l, &m, mkey, 1652);
  m.path_match_mode = (uint8_t)mode;
  assert(find_endpoint_lpm(&l, host, path, "") == &p);
  if (!strstr(mkey, "|x"))
    assert((find_endpoint_lpm(&l, host, path, "model-a") == &m) == want);
  snprintf(row, sizeof(row), "match: %s", name);
  body_req_row(row, &l, host, path, want);
  del_pool(&l, &m);
  del_pool(&l, &p);
}

static void
body_match_rows(void)
{
  const char *h = "app.example", *own = "10.0.0.1:8080", *w = "*.wild.example";

  body_match_row("exact host", h, "app.example||model-a", 0, h, "/x", 1);
  body_match_row("a host that differs only in case", h, "app.example||model-a", 0, "APP.Example", "/x", 1);
  body_match_row("a longer host that begins as the rule's", w, "a.wild||model-a", 0, "a.wild.example", "/x", 0);
  body_match_row("a wildcard host", w, "*.wild.example||model-a", 0, "a.b.wild.example", "/x", 1);
  body_match_row("a wildcard host of another domain", h, "*.wild.example||model-a", 0, h, "/x", 0);
  body_match_row("the listener's own address", own, "10.0.0.1:8080||model-a", 0, h, "/x", 1);
  body_match_row("the same with a path", own, "10.0.0.1:8080|/v1|model-a", 1, h, "/v1/x", 1);
  body_match_row("the same behind the host's own plain rule", h, "10.0.0.1:8080||model-a", 0, h, "/x", 0);
  for (int mode = 0; mode <= 1; mode++) {
    body_match_row(mode ? "path mode prefix: the path" : "path mode 0: the path", h, "app.example|/v1|model-a", mode, h, "/v1", 1);
    body_match_row(mode ? "path mode prefix: below it" : "path mode 0: below it", h, "app.example|/v1|model-a", mode, h, "/v1/x", 1);
    body_match_row(mode ? "path mode prefix: /v10" : "path mode 0: /v10", h, "app.example|/v1|model-a", mode, h, "/v10", 0);
  }
  body_match_row("path mode prefix: with a query", h, "app.example|/v1|model-a", 1, h, "/v1?q=1", 1);
  body_match_row("path mode exact: the path", h, "app.example|/v1|model-a", 2, h, "/v1", 1);
  body_match_row("path mode exact: with a query", h, "app.example|/v1|model-a", 2, h, "/v1?q=1", 1);
  body_match_row("path mode exact: below it", h, "app.example|/v1|model-a", 2, h, "/v1/x", 0);
  body_match_row("a path that holds '|'", h, "app.example|/a|b|model-a", 1, h, "/a|b/x", 1);
  body_match_row("a model that holds '|'", h, "app.example|/v1|model-a|x", 1, h, "/v1", 1);
  body_match_row("path /", h, "app.example|/|model-a", 1, h, "/x", 1);
  body_match_row("path /, an empty request path", h, "app.example|/|model-a", 1, h, "", 1);
  body_match_row("path / exact, an empty request path", h, "app.example|/|model-a", 2, h, "", 1);
}

static void
test_listener_reads_body(void)
{
  static const int by_address[] = { PROXY_SEL_RR, PROXY_SEL_HASH, PROXY_SEL_N2,
                                    PROXY_SEL_STICKY, PROXY_SEL_WRR };
  proxy_map_ent_t empty = {0}, one = {0}, three = {0}, mixed = {0};
  proxy_map_ent_t hostmodel = {0}, pipe = {0}, policy = {0}, sel = {0};
  proxy_epval_t p1, p2, p3, p4, p5, m1, m2, pp, pl, ps;

  /* No pool is known: nothing says the body may pass unread. */
  body_row("no pool", &empty, 1);

  /* Plain rules: host only, host and path, any number of them. */
  add_pool(&one, &p1, "app.example", 1611);
  body_row("one plain pool, host only", &one, 0);
  add_pool(&three, &p2, "app.example|/a", 1612);
  add_pool(&three, &p3, "app.example|/b", 1613);
  add_pool(&three, &p4, "other.example", 1614);
  body_row("three plain pools, host and path", &three, 0);
  for (size_t i = 0; i < sizeof(by_address) / sizeof(by_address[0]); i++) {
    char name[64];

    add_pool(&sel, &ps, "app.example", 1615);
    ps.select = by_address[i];
    snprintf(name, sizeof(name), "one plain pool, select %d", by_address[i]);
    body_row(name, &sel, 0);
    del_pool(&sel, &ps);
  }

  /* A pool that names a model, with a path and without one. */
  add_pool(&mixed, &p5, "app.example|/a", 1621);
  add_pool(&mixed, &m1, "app.example|/v1|model-a", 1622);
  body_row("plain pool and a path|model pool: to the plain pool", &mixed, 0);
  body_req_row("the same: to the model pool's path", &mixed, "app.example", "/v1/x", 1);
  body_req_row("the same: to no pool", &mixed, "other.example", "/zzz", 1);
  body_req_row("the same: with no usable Host", &mixed, NULL, "/a", 1);
  /* The rule follows the listener's pools: the model rule is deleted. */
  del_pool(&mixed, &m1);
  body_row("the same listener after the model pool is deleted", &mixed, 0);
  /* A model rule on the plain rule's own host and path: only the body says. */
  add_pool(&mixed, &m1, "app.example|/a|model-a", 1625);
  body_row("plain pool and a model pool on one host and path", &mixed, 1);
  del_pool(&mixed, &m1);
  add_pool(&mixed, &m1, "app.example|/a/deep|model-a", 1626);
  body_req_row("a model pool below the plain pool's path: a request below it", &mixed, "app.example", "/a/deep/x", 1);
  body_row("the same: a request above it", &mixed, 0);
  del_pool(&mixed, &m1);
  /* A model rule on every path of the host, and one on another host. */
  add_pool(&mixed, &m1, "app.example||model-a", 1627);
  body_row("plain pool and a host||model pool of its host", &mixed, 1);
  del_pool(&mixed, &m1);
  add_pool(&mixed, &m1, "other.example||model-a", 1628);
  body_row("plain pool and a host||model pool of another host", &mixed, 0);
  del_pool(&mixed, &m1);
  del_pool(&mixed, &p5);
  add_pool(&hostmodel, &m2, "app.example||model-a", 1623);
  body_row("one host||model pool", &hostmodel, 1);
  del_pool(&hostmodel, &m2);

  /* A path that holds '|' reads as a pool with a model (the key's third
   * field): such a listener keeps reading the body, as it does today. */
  add_pool(&pipe, &pp, "app.example|/a|b", 1624);
  body_row("plain pool whose path holds '|'", &pipe, 1);
  del_pool(&pipe, &pp);

  body_match_rows();
  /* Every pool names a model or is an AI-gateway one: no request is left out. */
  add_pool(&hostmodel, &m1, "app.example|/a|model-a", 1629);
  add_pool(&hostmodel, &m2, "app.example|/b|model-b", 1630);
  body_req_row("two model pools: to no pool", &hostmodel, "other.example", "/zzz", 1);
  del_pool(&hostmodel, &m2);
  del_pool(&hostmodel, &m1);

  /* Every other reader of the body, one at a time beside a plain pool. */
  body_reader_row("plain pool and an AI-gateway pool", set_ai_gw);
  body_reader_row("plain pool and a P/D pool", set_pd);
  body_reader_row("plain pool and an MCP pool", set_mcp);
  body_reader_row("plain pool and an EPP pool", set_epp);
  body_reader_row("plain pool and a KV-exact pool", set_kv);
  body_radix_rows();
  body_reader_row("plain pool and a session-header pool", set_session);
  body_reader_row("plain pool and a select CHWBL pool", set_chwbl);
  body_reader_row("plain pool and a select GPU-aware pool", set_gpu);
  body_reader_row("plain pool and a select WRR-hash pool", set_wrrh);

  /* A listener with an L7 policy is left as it is. */
  add_pool(&policy, &pl, "app.example", 1631);
  policy.has_l7_policy = 1;
  body_row("one plain pool under an L7 policy", &policy, 1);
  del_pool(&policy, &pl);

  HASH_CLEAR(hh, one.val.ephash);
  assert(sp_pool_index_publish(&one) == 0);
  HASH_CLEAR(hh, three.val.ephash);
  assert(sp_pool_index_publish(&three) == 0);
}

/* HTTP/1.1 keep-alive: a listener routes each request when a request can
 * reach another rule than the one before it, or none. One rule that takes
 * every request (no host, path or model: its key is the listener itself, or
 * empty) does not; every other listener does. */
static void
test_listener_routes_by_request(void)
{
  proxy_map_ent_t service = {0};
  proxy_epval_t a, b;

  inet_pton(AF_INET, "10.0.0.1", &service.key.xip);
  service.key.xport = htons(8080);

  assert(sp_listener_routes_by_request(&service) == 0);      /* no rule */
  add_pool(&service, &a, "10.0.0.1:8080", 1);
  assert(sp_listener_routes_by_request(&service) == 0);      /* the listener's own key */
  del_pool(&service, &a);
  add_pool(&service, &a, "", 2);
  assert(sp_listener_routes_by_request(&service) == 0);      /* the empty key */
  del_pool(&service, &a);
  add_pool(&service, &a, "10.0.0.1:8080|/a", 3);
  assert(sp_listener_routes_by_request(&service) == 1);      /* a path */
  del_pool(&service, &a);
  add_pool(&service, &a, "10.0.0.1:8080|/", 4);
  assert(sp_listener_routes_by_request(&service) == 1);      /* "/" counts as routing */
  del_pool(&service, &a);
  add_pool(&service, &a, "a.example", 5);
  assert(sp_listener_routes_by_request(&service) == 1);      /* a host */
  del_pool(&service, &a);
  add_pool(&service, &a, "10.0.0.1:8080||model-a", 6);
  assert(sp_listener_routes_by_request(&service) == 1);      /* a model */
  del_pool(&service, &a);
  add_pool(&service, &a, "10.0.0.2:8080", 7);
  assert(sp_listener_routes_by_request(&service) == 1);      /* another listener's key */
  del_pool(&service, &a);
  service.key.xport = htons(8081);
  add_pool(&service, &a, "10.0.0.1:8080", 8);
  assert(sp_listener_routes_by_request(&service) == 1);      /* another port's key */
  del_pool(&service, &a);
  service.key.xport = htons(8080);
  add_pool(&service, &a, "10.0.0.1:8080", 9);
  add_pool(&service, &b, "", 10);
  assert(sp_listener_routes_by_request(&service) == 1);      /* two rules */
  del_pool(&service, &b);
  assert(sp_listener_routes_by_request(&service) == 0);      /* back to one */
  del_pool(&service, &a);
}

int
main(void)
{
  test_listener_routes_by_request();
  test_listener_reads_body();
  test_hostless_route();
  test_exact_path_does_not_match_children();
  test_wildcard_exact_and_root_are_exact();
  test_hostname_only_model_pool();
  test_model_pool_precedes_wildcard_path();
  test_unknown_model_uses_wildcard_path();
  test_listener_model_root_and_longest_path();
  test_listener_exact_query_and_wrong_path();
  test_listener_wildcard_path_and_host_precedence();
  test_listener_without_path_remains_supported();
  test_default_reservation_is_the_routed_pools();
  test_wildcard_host_precedence();
  test_wildcard_host_path_and_model();
  test_host_case_folding();
  if (body_fail) {
    printf("test_model_routing: %d reads_body rows FAIL\n", body_fail);
    return 1;
  }
  puts("test_model_routing: ALL PASS");
  return 0;
}
