/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h2_gate_rule.c - an HTTP/2 stream is checked by its own rule.
 *
 * A listener can hold a plain rule and an AI-gateway rule, in either order,
 * and rules that ask for different credentials. What is checked, counted and
 * removed for a stream, and the limits its connection gets, are those of the
 * rule the stream is routed to, not those of the listener's first rule.
 *
 * The REAL gate and forward path (sockproxy_h2.c) run over the shared HTTP/2
 * fixture (test_h2_fixture.h). The gate's lookup and dispatch's are the
 * test's: h2fx_gate and h2fx_lpm name the pool each answers.
 *
 * Build: make test_h2gaterule (ASan + UBSan, the gateway object included).
 */
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "test_h2_fixture.h"

/* What the gate was asked with, kept from its last call. */
static struct { int mode; char profile[64], ident[64]; } asked;
static int verdict = AI_GW_ADMIT_ALLOW;

static void
admit(const ai_gw_req_ctx_t *req, ai_gw_admit_result_t *res)
{
  asked.mode = req->auth_mode;
  snprintf(asked.profile, sizeof(asked.profile), "%s", req->jwt_profile ? req->jwt_profile : "");
  snprintf(asked.ident, sizeof(asked.ident), "%s", req->svc_ident ? req->svc_ident : "");
  res->verdict = verdict;
}

/* The rest of the gateway these streams reach. */
void
ai_gw_svc_ident(uint32_t xip_be, uint16_t xport_be, char *buf, size_t len)
{
  (void)xip_be; (void)xport_be;
  snprintf(buf, len, "the-service");
}

static int unmetered;
void llb_ai_record_unmetered(char *vip);
void llb_ai_record_unmetered(char *vip) { (void)vip; unmetered++; }

static int denied;
void
ai_gw_record_local_deny(int stage, const char *request_id, int producer_id, const char *svc_ident,
                        const char *model, const char *tenant_id, const char *key_id, const char *user_id,
                        int http_status, const char *error_code, const char *client_ip, const char *origin_ip,
                        int trusted_hops, int auth_src, const char *net_identity, int priority,
                        int class_info, const char *objective, const ai_corr_t *corr)
{
  (void)stage; (void)request_id; (void)producer_id; (void)svc_ident; (void)model; (void)tenant_id;
  (void)key_id; (void)user_id; (void)http_status; (void)error_code; (void)client_ip; (void)origin_ip;
  (void)trusted_hops; (void)auth_src; (void)net_identity; (void)priority; (void)class_info;
  (void)objective; (void)corr;
  denied++;
}

int
extract_model_field(const char *body, size_t len, char *out, size_t cap)
{
  if (!body || !memmem(body, len, "\"model\":\"m1\"", 12))
    return -1;
  snprintf(out, cap, "m1");
  return 0;
}

static proxy_epval_t *
pool(const char *key, int n, int ai, int mode, const char *profile)
{
  proxy_epval_t *p = h2fx_pool(key, 1);

  p->eps[0].xip = htonl(0x0a000a00u + (uint32_t)n);   /* a backend of its own */
  p->ai_gw_mode = (uint8_t)ai;
  p->apikey_auth = (uint8_t)mode;
  snprintf(p->jwt_auth_profile, sizeof(p->jwt_auth_profile), "%s", profile);
  return p;
}

/* One stream gated by gate and routed to route: its id. */
static int32_t
stream(proxy_epval_t *gate, proxy_epval_t *route, const char *ctype, const char *body)
{
  int32_t id = h2fx_submit_req("/v1/x?q=1", ctype, NULL, "m1", (const uint8_t *)body, body ? strlen(body) : 0);

  memset(&asked, 0, sizeof(asked));
  asked.mode = -1;
  h2fx_gate = gate;
  h2fx_lpm = route;
  unmetered = denied = 0;
  (void)h2fx_gw_read();
  h2fx_deliver();
  return id;
}

static int
streams_seen(void)
{
  int n = 0;

  for (int i = 0; i < h2fx_n_be; i++)
    n += h2fx_be[i].streams;
  return n;
}

int
main(void)
{
  proxy_epval_t *plain, *key, *key2, *jwt_a, *jwt_b, *off, *slow, *never;
  proxy_h2_stream_t *s;
  int32_t id;
  int before;

  h2fx_init();
  h2fx_admit = admit;
  h2fx_allow_completion = 1;
  plain = pool("all.example|/p", 1, 0, 0, "");         /* the listener's first rule */
  key   = pool("all.example|/v1", 2, 1, 1, "");
  key2  = pool("all.example|/v2", 3, 1, 1, "");
  jwt_a = pool("all.example|/a", 4, 1, 3, "prof-a");
  jwt_b = pool("all.example|/b", 5, 1, 3, "prof-b");
  off   = pool("all.example|/o", 6, 1, 2, "");
  slow  = pool("all.example|/s", 7, 0, 0, "");
  never = pool("all.example|/n", 8, 0, 0, "");
  plain->inactive_timeout_sec = 60;
  key->inactive_timeout_sec = 3;
  key2->inactive_timeout_sec = key->inactive_timeout_sec;
  jwt_a->inactive_timeout_sec = jwt_b->inactive_timeout_sec = off->inactive_timeout_sec = 3;
  slow->inactive_timeout_sec = 600;
  never->inactive_timeout_sec = 0;
  key->backend_keepalive_sec = 15;
  /* As at accept: the connection's copies are the first rule's. */
  h2fx_pfe->inactive_timeout_sec = 60;

  /* The gate. */
  id = stream(key, key, NULL, NULL);
  CHECK(asked.mode == 1, "gate: a stream to the rule that asks for a key is asked for one (mode %d)", asked.mode);
  CHECK(!strcmp(asked.ident, "the-service"), "gate: and is accounted to the service (ident '%s')", asked.ident);
  CHECK(!strcmp(h2fx_gate_host, "all.example") && !strcmp(h2fx_gate_path, "/v1/x?q=1"),
        "gate: the rule is looked up by the stream's host and path ('%s' '%s')", h2fx_gate_host, h2fx_gate_path);
  CHECK(h2fx_pfe->backend_keepalive_sec == 15, "limits: the backend connection has the rule's keep-alive (%u)",
        h2fx_pfe->backend_keepalive_sec);
  CHECK(h2fx_pfe->inactive_timeout_sec == 3, "limits: the idle timeout is that of the rule the streams reached (%u)",
        h2fx_pfe->inactive_timeout_sec);
  s = h2fx_stream(id);
  CHECK(s && s->resp_strip_api_key == 1, "strip: X-Api-Key is the gateway's on that stream (%d)",
        s ? s->resp_strip_api_key : -1);
  (void)stream(jwt_a, jwt_a, NULL, NULL);
  CHECK(asked.mode == 3 && !strcmp(asked.profile, "prof-a"), "gate: a token is checked by the rule's profile (mode %d, '%s')",
        asked.mode, asked.profile);
  (void)stream(jwt_b, jwt_b, NULL, NULL);
  CHECK(asked.mode == 3 && !strcmp(asked.profile, "prof-b"), "gate: and by the other rule's for a stream to that one (mode %d, '%s')",
        asked.mode, asked.profile);
  id = stream(plain, plain, NULL, NULL);
  CHECK(asked.mode <= 0 && !asked.ident[0], "gate: a stream to the plain rule is asked for nothing (mode %d, ident '%s')",
        asked.mode, asked.ident);
  s = h2fx_stream(id);
  CHECK(s && s->resp_strip_api_key == 0, "strip: X-Api-Key is the plain rule's backend's (%d)", s ? s->resp_strip_api_key : -1);

  /* The accounting of a stream served with no credential. */
  verdict = AI_GW_ADMIT_UNMETERED;
  (void)stream(off, off, NULL, NULL);
  CHECK(unmetered == 1, "count: a stream to an AI-gateway rule served with no credential is counted (%d)", unmetered);
  (void)stream(plain, plain, NULL, NULL);
  CHECK(unmetered == 0, "count: one to the plain rule is not (%d)", unmetered);
  verdict = AI_GW_ADMIT_ALLOW;

  /* The model of a body sent with no JSON type is the gate's too. */
  (void)stream(plain, plain, "text/plain", "{\"model\":\"m1\"}");
  CHECK(!strcmp(h2fx_gate_body_model, "m1"), "gate: a body's model is read whatever its type ('%s')", h2fx_gate_body_model);

  /* A stream the gate checked for another rule than it is routed to. */
#define GUARD(gate, route, refused, what) do {                                                        \
    before = streams_seen();                                                                          \
    id = stream(gate, route, NULL, NULL);                                                             \
    CHECK((h2fx_status[id / 2] == 503 && streams_seen() == before) == (refused),                      \
          "guard: %s (status %d, streams at a backend %+d)", what, h2fx_status[id / 2],               \
          streams_seen() - before);                                                                   \
  } while (0)
  GUARD(plain, key, 1, "gated for a plain rule, routed to one that asks for a key: refused");
  GUARD(off, key, 1, "gated for a rule that declares no key, routed to one that asks for it: refused");
  GUARD(key, jwt_a, 1, "gated by a key, routed to a rule that asks for a token: refused");
  GUARD(jwt_a, jwt_b, 1, "gated by one profile, routed to a rule of another: refused");
  GUARD(key, key2, 0, "gated for a rule that asks for the same: served");
  GUARD(key, plain, 0, "gated by a key, routed to a plain rule: served");
  /* Only a rule replaced between the two lookups gives this one: neither rule
   * asks for a credential, and the header rules are the gate's rule's. */
  GUARD(plain, off, 0, "gated for a plain rule, routed to one that declares no key: served");
  s = h2fx_stream(id);
  CHECK(s && s->resp_strip_api_key == 0, "guard: and X-Api-Key stays as for the plain rule (%d)",
        s ? s->resp_strip_api_key : -1);

  /* The deny record of a refusal outside the gate: the stream's rule's kind,
   * whatever the first rule's is. */
  h2fx_pfe->ai_gw_mode = 0;
  id = stream(key, NULL, NULL, NULL);
  CHECK(h2fx_status[id / 2] == 503 && denied == 1, "record: no rule for the model, gated by the AI-gateway rule: one deny record (%d, status %d)",
        denied, h2fx_status[id / 2]);
  h2fx_pfe->ai_gw_mode = 1;
  id = stream(plain, NULL, NULL, NULL);
  CHECK(h2fx_status[id / 2] == 503 && denied == 0, "record: the same gated by the plain rule: none (%d, status %d)",
        denied, h2fx_status[id / 2]);

  /* The idle timeout: the longest of the rules the streams reached. */
  (void)stream(slow, slow, NULL, NULL);
  CHECK(h2fx_pfe->inactive_timeout_sec == 600, "limits: a stream to a rule with a longer idle timeout lengthens it (%u)",
        h2fx_pfe->inactive_timeout_sec);
  (void)stream(key, key, NULL, NULL);
  CHECK(h2fx_pfe->inactive_timeout_sec == 600, "limits: one to a rule with a shorter one does not shorten it (%u)",
        h2fx_pfe->inactive_timeout_sec);
  (void)stream(never, never, NULL, NULL);
  CHECK(h2fx_pfe->inactive_timeout_sec == 0, "limits: one to a rule with none ends it (%u)", h2fx_pfe->inactive_timeout_sec);
  (void)stream(key, key, NULL, NULL);
  CHECK(h2fx_pfe->inactive_timeout_sec == 0, "limits: for the connection's life (%u)", h2fx_pfe->inactive_timeout_sec);

  h2fx_fini();
  return h2fx_result();
}
