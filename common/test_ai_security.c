/* SPDX-License-Identifier: GPL-2.0 */

/*
 * HTTP/2 credential-handling unit. Admission itself lives in ai_gw_admit
 * (covered by test_ai_admit_identity); this unit pins the header-hygiene
 * half: the bounded credential copy, the X-Api-Key namespace rules, and
 * the upstream hygiene (client X-Auth-* strip, consumed-Authorization
 * strip, verified-identity injection).
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "sockproxy_ai_security.h"

static void
test_bounded_copy(void)
{
  char dst[256];
  char fit[255];
  char overflow[256];

  memset(fit, 'a', sizeof(fit));
  memset(overflow, 'b', sizeof(overflow));
  assert(ai_security_copy_api_key(dst, sizeof(dst),
                                  (const uint8_t *)fit, sizeof(fit)) == 0);
  assert(strlen(dst) == 255);
  assert(ai_security_copy_api_key(dst, sizeof(dst),
                                  (const uint8_t *)overflow,
                                  sizeof(overflow)) == -1);
  assert(dst[0] == '\0'); /* oversize becomes a missing-key denial */
}

static nghttp2_nv
nv(char *name, char *value)
{
  nghttp2_nv item = {
    .name = (uint8_t *)name,
    .value = (uint8_t *)value,
    .namelen = strlen(name),
    .valuelen = strlen(value),
    .flags = NGHTTP2_NV_FLAG_NONE,
  };
  return item;
}

static int
has_header(const nghttp2_nv *set, size_t n, const char *name,
           const char *value /* NULL = any */)
{
  for (size_t i = 0; i < n; i++) {
    if (set[i].namelen == strlen(name) &&
        strncasecmp((const char *)set[i].name, name, set[i].namelen) == 0) {
      if (!value)
        return 1;
      return set[i].valuelen == strlen(value) &&
             memcmp(set[i].value, value, set[i].valuelen) == 0;
    }
  }
  return 0;
}

static void
test_header_filter(void)
{
  nghttp2_nv input[] = {
    nv(":method", "POST"),
    nv("x-api-key", "secret"),
    nv("content-type", "application/json"),
  };
  nghttp2_nv output[3];
  const struct {
    uint8_t policy;
    size_t want;
  } cases[] = {
    {0, 3}, /* undeclared: backend-owned credential passes through */
    {1, 2}, /* required: gateway credential is consumed and stripped */
    {2, 2}, /* declared disabled: namespace is still reserved */
    {99, 2}, /* unknown: fail closed and do not forward credential bytes */
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    assert(ai_security_should_strip_api_key(cases[i].policy) ==
           (cases[i].policy != 0));
    assert(ai_security_filter_h2_headers(input, 3, output, 3,
                                         cases[i].policy) == cases[i].want);
    assert(strncmp((char *)output[0].name, ":method",
                   output[0].namelen) == 0);
    if (cases[i].want == 2)
      assert(strncmp((char *)output[1].name, "content-type",
                     output[1].namelen) == 0);
    else {
      assert(strncmp((char *)output[1].name, "x-api-key",
                     output[1].namelen) == 0);
      assert(output[1].valuelen == sizeof("secret") - 1);
      assert(memcmp(output[1].value, "secret", sizeof("secret") - 1) == 0);
    }
  }
}

static void
test_upstream_hygiene(void)
{
  nghttp2_nv input[] = {
    nv(":method", "POST"),
    nv("authorization", "Bearer tok"),
    nv("x-auth-tenant", "spoofed-t"),
    nv("x-auth-user", "spoofed-u"),
    nv("content-type", "application/json"),
  };
  nghttp2_nv output[7];
  size_t n;

  /* JWT-capable + strip_authz + forward_identity: client X-Auth-* gone,
   * Authorization gone, VERIFIED identity injected. */
  n = ai_security_h2_upstream_hygiene(input, 5, output, 7,
                                      3 /* jwt */, 1, 0, 1, 1,
                                      "tenant-1", "alice");
  assert(n == 4); /* :method + content-type + 2 injected */
  assert(!has_header(output, n, "authorization", NULL));
  assert(has_header(output, n, "x-auth-tenant", "tenant-1"));
  assert(has_header(output, n, "x-auth-user", "alice"));
  assert(!has_header(output, n, "x-auth-tenant", "spoofed-t"));
  assert(!has_header(output, n, "x-auth-user", "spoofed-u"));

  /* Passthrough profile (strip_authz=0): Authorization rides through, the
   * spoofed X-Auth-* still never does. */
  n = ai_security_h2_upstream_hygiene(input, 5, output, 7,
                                      3, 1, 0, 0, 0, "", "");
  assert(n == 3);
  assert(has_header(output, n, "authorization", "Bearer tok"));
  assert(!has_header(output, n, "x-auth-tenant", NULL));
  assert(!has_header(output, n, "x-auth-user", NULL));

  /* Not JWT-capable (plain API-key service): none of the JWT hygiene runs —
   * exact legacy behaviour, headers untouched apart from the key strip. */
  n = ai_security_h2_upstream_hygiene(input, 5, output, 7,
                                      1, 0, 0, 0, 0, NULL, NULL);
  assert(n == 5);
  assert(has_header(output, n, "authorization", "Bearer tok"));
  assert(has_header(output, n, "x-auth-tenant", "spoofed-t"));

  /* The same service, a request whose key was the Bearer value: the gate
   * marked it consumed, so it goes no further. Nothing else changes. */
  n = ai_security_h2_upstream_hygiene(input, 5, output, 7,
                                      1, 0, 0, 1, 0, NULL, NULL);
  assert(n == 4);
  assert(!has_header(output, n, "authorization", NULL));
  assert(has_header(output, n, "x-auth-tenant", "spoofed-t"));
  assert(has_header(output, n, "x-auth-user", "spoofed-u"));

  /* forward_identity with no user: only the tenant is injected. */
  n = ai_security_h2_upstream_hygiene(input, 5, output, 7,
                                      3, 1, 0, 1, 1, "tenant-1", "");
  assert(n == 3);
  assert(has_header(output, n, "x-auth-tenant", "tenant-1"));
  assert(!has_header(output, n, "x-auth-user", NULL));

  /* Injection respects the output cap: no room, no write past the end. */
  nghttp2_nv tight[2];
  n = ai_security_h2_upstream_hygiene(input, 5, tight, 2,
                                      3, 1, 0, 1, 1, "tenant-1", "alice");
  assert(n == 2);
}

/* A service with a network-identity binding that forwards identity: the
 * whole X-Auth-* family a client sent is gone whatever the rule's auth
 * type, and the gate's tenant goes upstream only when the matched binding
 * asked for it. */
static void
test_netid_forward_hygiene(void)
{
  nghttp2_nv input[] = {
    nv(":method", "POST"),
    nv("authorization", "Bearer tok"),
    nv("x-auth-tenant", "spoofed-t"),
    nv("X-Auth-Roles", "admin"),
    nv("x-auth-", "edge"),
    nv("x-authority", "kept"),
    nv("x-api-key", "backend-owned"),
  };
  nghttp2_nv output[9];
  size_t n;

  /* No auth declared on the rule (policy 0), the matched binding forwards:
   * the family is stripped, the tenant injected, nothing else touched. */
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      0, 0, 1, 0, 1, "line-1", "");
  assert(n == 5);
  assert(has_header(output, n, "x-auth-tenant", "line-1"));
  assert(!has_header(output, n, "x-auth-tenant", "spoofed-t"));
  assert(!has_header(output, n, "X-Auth-Roles", "admin"));
  assert(!has_header(output, n, "x-auth-", "edge"));
  assert(has_header(output, n, "x-authority", "kept"));
  assert(has_header(output, n, "authorization", "Bearer tok"));
  assert(has_header(output, n, "x-api-key", "backend-owned"));

  /* The same service, a request no forwarding binding matched: stripped,
   * and nothing is injected in the client's place, also when the request
   * has a tenant of its own. */
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      0, 0, 1, 0, 0, "", "");
  assert(n == 4);
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      0, 0, 1, 0, 0, "key-tenant", "alice");
  assert(n == 4);
  assert(!has_header(output, n, "x-auth-tenant", "key-tenant"));
  assert(!has_header(output, n, "x-auth-user", "alice"));
  assert(!has_header(output, n, "x-auth-tenant", "spoofed-t"));
  assert(!has_header(output, n, "X-Auth-Roles", "admin"));

  /* A forwarding binding with no tenant to name injects nothing. */
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      0, 0, 1, 0, 1, "", "alice");
  assert(n == 4);

  /* Beside a credential that named a user: both go upstream, once. */
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      3, 1, 1, 0, 1, "tenant-1", "alice");
  assert(n == 5); /* x-api-key and the family gone, two injected */
  assert(has_header(output, n, "x-auth-tenant", "tenant-1"));
  assert(has_header(output, n, "x-auth-user", "alice"));

  /* A service with no such binding is as it was: nothing of the family
   * is stripped on a rule that is not JWT-capable. */
  n = ai_security_h2_upstream_hygiene(input, 7, output, 9,
                                      0, 0, 0, 0, 1, "line-1", "");
  assert(n == 7);
  assert(has_header(output, n, "x-auth-tenant", "spoofed-t"));
}

static void
test_drop_native_priority(void)
{
  nghttp2_nv input[] = {
    nv(":method", "POST"),
    nv("x-vllm-priority", "-100"),
    nv("content-type", "application/json"),
    nv("X-VLLM-PRIORITY", "7"),
    nv("x-vllm-priority-hint", "1"),
  };
  nghttp2_nv output[5];
  size_t n;
  int dropped = -1;

  /* Every spelling goes; a longer name with the same prefix stays; the
   * order of the rest holds. */
  n = ai_security_h2_drop_native_priority(input, 5, output, 5, &dropped);
  assert(n == 3);
  assert(dropped == 1);
  assert(!has_header(output, n, "x-vllm-priority", NULL));
  assert(has_header(output, n, "x-vllm-priority-hint", "1"));
  assert(output[0].namelen == 7 && memcmp(output[0].name, ":method", 7) == 0);
  assert(output[1].namelen == 12 && memcmp(output[1].name, "content-type", 12) == 0);

  /* Without the header: a copy, and dropped says so. */
  {
    nghttp2_nv plain[] = { nv(":method", "POST"), nv("content-type", "a") };
    n = ai_security_h2_drop_native_priority(plain, 2, output, 5, &dropped);
    assert(n == 2 && dropped == 0);
    assert(has_header(output, n, "content-type", "a"));
  }

  /* dropped may be NULL; a tight output holds what fits. */
  n = ai_security_h2_drop_native_priority(input, 5, output, 2, NULL);
  assert(n == 2);
  assert(!has_header(output, n, "x-vllm-priority", NULL));
}

int
main(void)
{
  test_bounded_copy();
  test_header_filter();
  test_upstream_hygiene();
  test_netid_forward_hygiene();
  test_drop_native_priority();
  puts("PASS: AI credential handling and upstream header hygiene");
  return 0;
}
