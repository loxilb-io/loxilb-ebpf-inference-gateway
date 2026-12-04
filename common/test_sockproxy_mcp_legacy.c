/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#include <assert.h>
#include <stdio.h>

#include "sockproxy_mcp_legacy.h"
#include "sockproxy_mcp_capture.h"

#define RPC "{\"jsonrpc\":\"2.0\","
#define REQUEST(method) RPC "\"id\":1,\"method\":\"" method "\"}"
#define TOOL_PREFIX RPC "\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\""
#define TOOL_SUFFIX "\"}}"

_Static_assert(SP_MCP_LEGACY_BODY_MAX == SP_MCP_PROXY_BODY_MAX, "legacy and proxy body limits");

static unsigned checks, failures;
static char method_buffer[SP_MCP_LEGACY_BODY_MAX];

static void header(struct sp_mcp_legacy_headers *headers, const char *name, const char *value)
{
  sp_mcp_legacy_header(headers, name, strlen(name), value, strlen(value));
}

static struct sp_mcp_legacy_headers current_headers(void)
{
  struct sp_mcp_legacy_headers headers = {0};
  header(&headers, "MCP-Protocol-Version", SP_MCP_LEGACY_VERSION);
  return headers;
}

static struct sp_mcp_legacy_request
expect(const struct sp_mcp_legacy_headers *headers, const char *method, const char *body,
       size_t len, int status)
{
  struct sp_mcp_legacy_request request;
  int got = sp_mcp_legacy_validate(headers, method, body, len, method_buffer,
                                   sizeof(method_buffer), &request);
  if (got != status) {
    fprintf(stderr, "%s: expected %d, got %d for %.*s\n", method, status, got,
            body ? (int)(len < 128 ? len : 128) : 0, body ? body : "");
    failures++;
  }
  checks++;
  return request;
}

static struct sp_mcp_legacy_request
post(const struct sp_mcp_legacy_headers *headers, const char *body, int status)
{
  return expect(headers, "POST", body, strlen(body), status);
}

static void expect_span(struct sp_mcp_legacy_span span, const char *value)
{
  if (!span.data || span.len != strlen(value) || memcmp(span.data, value, span.len)) {
    fprintf(stderr, "expected method %s, got %.*s\n", value,
            span.data ? (int)(span.len < 128 ? span.len : 128) : 0, span.data ? span.data : "");
    failures++;
  }
}

static void test_revisions(void)
{
  const char *versions[] = {NULL, SP_MCP_LEGACY_VERSION, "2026-07-28"};
  const char *params[] = {SP_MCP_LEGACY_VERSION, "2025-03-26"};
  const enum sp_mcp_legacy_revision expected[][2] = {
    {SP_MCP_LEGACY_CURRENT, SP_MCP_LEGACY_INITIALIZE_MISMATCH},
    {SP_MCP_LEGACY_CURRENT, SP_MCP_LEGACY_INITIALIZE_MISMATCH},
    {SP_MCP_LEGACY_VERSION_PROBE, SP_MCP_LEGACY_VERSION_PROBE},
  };
  char body[256];
  for (size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
    struct sp_mcp_legacy_headers headers = {0};
    if (versions[i]) header(&headers, "mCp-PrOtOcOl-VeRsIoN", versions[i]);
    for (size_t k = 0; k < sizeof(params) / sizeof(params[0]); k++) {
      snprintf(body, sizeof(body), RPC "\"id\":1,\"method\":\"initialize\","
               "\"params\":{\"protocolVersion\":\"%s\"}}", params[k]);
      struct sp_mcp_legacy_request request = post(&headers, body, 0);
      expect_span(request.method, "initialize");
      assert(request.message == SP_MCP_LEGACY_REQUEST && request.revision == expected[i][k]);
      assert(request.initialize_version.len == strlen(params[k]) + 2);
      assert(request.initialize_version.data[0] == '"');
      assert(!memcmp(request.initialize_version.data + 1, params[k], strlen(params[k])));
    }
  }

  struct sp_mcp_legacy_headers absent = {0}, current = current_headers(), other = {0};
  header(&other, "Mcp-Protocol-Version", " \t2026-07-28\t ");
  assert(other.version.len == 10 && !memcmp(other.version.data, "2026-07-28", 10));
  assert(post(&absent, REQUEST("server/discover"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  assert(post(&current, REQUEST("server/discover"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  assert(post(&other, REQUEST("tools/list"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  assert(post(&other, REQUEST("tools/call"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  post(&other, RPC "\"method\":\"server/discover\"}", 400);
  post(&other, "[]", 400);
  post(&absent, REQUEST("tools/list"), 400);
  post(&current, REQUEST("tools/call"), 400);
  assert(post(&absent, REQUEST("initialize"), 0).revision == SP_MCP_LEGACY_INITIALIZE_MISMATCH);
  struct sp_mcp_legacy_request request = post(&current,
      RPC "\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":null}}", 0);
  assert(request.revision == SP_MCP_LEGACY_INITIALIZE_MISMATCH);
  assert(request.initialize_version.len == 4 && !memcmp(request.initialize_version.data, "null", 4));
  assert(post(&absent, RPC "\"id\":1,\"method\":\"initialize\","
                           "\"params\":{\"protocolVersion\":\"2025-11-\\u00325\"}}", 0).revision ==
         SP_MCP_LEGACY_CURRENT);

  struct sp_mcp_legacy_headers empty = {0};
  sp_mcp_legacy_header(&empty, "Mcp-Protocol-Version", strlen("Mcp-Protocol-Version"), NULL, 0);
  assert(post(&empty, REQUEST("tools/list"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  struct sp_mcp_legacy_headers unknown = {0};
  header(&unknown, "Mcp-Protocol-Version", "unknown-revision");
  assert(post(&unknown, REQUEST("tools/list"), 0).revision == SP_MCP_LEGACY_VERSION_PROBE);
  header(&current, "mcp-protocol-version", SP_MCP_LEGACY_VERSION);
  post(&current, REQUEST("tools/list"), 400);
}

static void test_envelopes(void)
{
  struct sp_mcp_legacy_headers headers = current_headers();
  header(&headers, "Mcp-Method", "ping");
  struct sp_mcp_legacy_request request = post(&headers, REQUEST("tools/list"), 0);
  expect_span(request.method, "tools/list");
  assert(request.message == SP_MCP_LEGACY_REQUEST);
  post(&headers, RPC "\"id\":-1,\"method\":\"ping\"}", 0);
  post(&headers, RPC "\"id\":\"call-1\",\"method\":\"ping\"}", 0);

  request = post(&headers, RPC "\"method\":\"notifications\\/initialized\"}", 0);
  assert(request.message == SP_MCP_LEGACY_NOTIFICATION && request.revision == SP_MCP_LEGACY_CURRENT);
  request = post(&headers, RPC "\"method\":\"notifications/cancelled\"}", 0);
  assert(request.message == SP_MCP_LEGACY_NOTIFICATION);
  struct sp_mcp_legacy_headers absent = {0};
  post(&absent, RPC "\"method\":\"notifications/initialized\"}", 400);

  char extended_method[301], extended_request[384];
  memset(extended_method, 'x', sizeof(extended_method) - 1);
  extended_method[sizeof(extended_method) - 1] = '\0';
  snprintf(extended_request, sizeof(extended_request), REQUEST("%s"), extended_method);
  request = post(&headers, extended_request, 0);
  expect_span(request.method, extended_method);

  const char *bad[] = {
    "", "null", "[]", "[" REQUEST("ping") "]", "{", "{}", REQUEST("ping") " {}",
    "{\"method\":\"ping\",\"id\":1}", "{\"jsonrpc\":\"1.0\",\"method\":\"ping\",\"id\":1}",
    RPC "\"id\":1}", RPC "\"method\":false,\"id\":1}", REQUEST(""),
    RPC "\"id\":1,\"result\":{}}", RPC "\"id\":1,\"error\":{}}",
    RPC "\"id\":1,\"method\":\"ping\",\"result\":{}}",
    RPC "\"id\":1,\"method\":\"ping\",\"error\":{}}",
    RPC "\"method\":\"ping\"}", RPC "\"method\":\"tools/call\"}",
    RPC "\"method\":\"ping\",\"id\":null}", RPC "\"method\":\"ping\",\"id\":true}",
    RPC "\"method\":\"ping\",\"id\":{}}", RPC "\"method\":\"ping\",\"id\":[]}",
    RPC "\"method\":\"ping\",\"id\":01}", RPC "\"method\":\"ping\",\"id\":1,\"\\u0069d\":2}",
    REQUEST("notifications/initialized"), RPC "\"method\":\"notifications/\"}",
    RPC "\"method\":\"ping\",\"id\":1,\"\\u006dethod\":\"tools/list\"}",
    TOOL_PREFIX "\\ud800" TOOL_SUFFIX, TOOL_PREFIX "\\q" TOOL_SUFFIX,
  };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) post(&headers, bad[i], 400);
  expect(&headers, "POST", NULL, 0, 400);
  for (size_t len = 0; len < strlen(REQUEST("tools/list")); len++) {
    expect(&headers, "POST", REQUEST("tools/list"), len, 400);
  }

  header(&headers, "mCp-SeSsIoN-iD", "");
  assert(headers.session_seen);
  post(&headers, REQUEST("ping"), 400);
  post(&headers, REQUEST("server/discover"), 400);
  expect(&headers, "GET", "[]", 2, 405);
  expect(&headers, "DELETE", REQUEST("ping"), strlen(REQUEST("ping")), 405);
  expect(&absent, "PUT", REQUEST("ping"), strlen(REQUEST("ping")), 405);
}

static void test_limits(void)
{
  struct sp_mcp_legacy_headers headers = current_headers();
  const size_t cap = SP_MCP_LEGACY_BODY_MAX;
  char *body = malloc(cap + 1);
  assert(body);
  size_t prefix_len = strlen(REQUEST("tools/list"));
  memcpy(body, REQUEST("tools/list"), prefix_len);
  memset(body + prefix_len, ' ', cap + 1 - prefix_len);
  expect(&headers, "POST", body, cap - 1, 0);
  expect(&headers, "POST", body, cap, 0);
  expect(&headers, "POST", body, cap + 1, 413);

  const char method_prefix[] = RPC "\"id\":1,\"method\":\"";
  const char method_suffix[] = "\"}";
  prefix_len = sizeof(method_prefix) - 1;
  size_t suffix_len = sizeof(method_suffix) - 1;
  size_t method_len = cap - prefix_len - suffix_len;
  memcpy(body, method_prefix, prefix_len);
  memset(body + prefix_len, 'm', method_len);
  memcpy(body + cap - suffix_len, method_suffix, suffix_len);
  struct sp_mcp_legacy_request request = expect(&headers, "POST", body, cap, 0);
  assert(request.method.len == method_len);
  assert(!memcmp(request.method.data, body + prefix_len, method_len));
  free(body);

  char name[SP_MCP_LEGACY_TOOL_MAX + 2];
  memset(name, 'x', sizeof(name) - 1);
  name[sizeof(name) - 1] = '\0';
  char call[256];
  snprintf(call, sizeof(call), TOOL_PREFIX "%.127s" TOOL_SUFFIX, name);
  request = post(&headers, call, 0);
  assert(strlen(request.tool) == SP_MCP_LEGACY_TOOL_MAX);
  snprintf(call, sizeof(call), TOOL_PREFIX "%s" TOOL_SUFFIX, name);
  post(&headers, call, 400);

  /* An escaped three-byte scalar leaves room for exactly 124 ASCII bytes. */
  snprintf(call, sizeof(call), TOOL_PREFIX "%.124s\\uD55C" TOOL_SUFFIX, name);
  request = post(&headers, call, 0);
  assert(strlen(request.tool) == SP_MCP_LEGACY_TOOL_MAX);
  assert(!memcmp(request.tool + 124, "\xed\x95\x9c", 3));
  snprintf(call, sizeof(call), TOOL_PREFIX "%.125s\\uD55C" TOOL_SUFFIX, name);
  post(&headers, call, 400);
  request = post(&headers, TOOL_PREFIX "e\\u0063ho" TOOL_SUFFIX, 0);
  assert(!strcmp(request.tool, "echo"));
  post(&headers, TOOL_PREFIX "" TOOL_SUFFIX, 400);
  post(&headers, TOOL_PREFIX "a\\u0000b" TOOL_SUFFIX, 400);
  post(&headers, TOOL_PREFIX "a\\u007fb" TOOL_SUFFIX, 400);
  post(&headers, TOOL_PREFIX "a\\nb" TOOL_SUFFIX, 400);
  post(&headers, TOOL_PREFIX "\xc0\xaf" TOOL_SUFFIX, 400);
  post(&headers, RPC "\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":5}}", 400);
}

static void test_method_spellings(void)
{
  struct sp_mcp_legacy_headers headers = current_headers();
  const char *tool_calls[] = {
    TOOL_PREFIX "echo" TOOL_SUFFIX,
    RPC "\"id\":1,\"method\":\"tools/c\\u0061ll\","
        "\"params\":{\"name\":\"echo\",\"arguments\":{\"choice\":true}}}",
  };
  for (size_t i = 0; i < sizeof(tool_calls) / sizeof(tool_calls[0]); i++) {
    struct sp_mcp_legacy_request request = post(&headers, tool_calls[i], 0);
    expect_span(request.method, "tools/call");
    assert(!strcmp(request.tool, "echo"));
  }

  const char *notifications[] = {
    RPC "\"method\":\"notifications/initialized\"}",
    RPC "\"method\":\"notifications\\/initializ\\u0065d\"}",
  };
  for (size_t i = 0; i < sizeof(notifications) / sizeof(notifications[0]); i++) {
    struct sp_mcp_legacy_request request = post(&headers, notifications[i], 0);
    expect_span(request.method, "notifications/initialized");
    assert(request.message == SP_MCP_LEGACY_NOTIFICATION);
  }

  expect_span(post(&headers, REQUEST("tools/call-extension"), 0).method, "tools/call-extension");
  expect_span(post(&headers, REQUEST("tools/c\\u0061ll-extension"), 0).method, "tools/call-extension");
}

static void test_method_storage(void)
{
  struct sp_mcp_legacy_headers headers = current_headers();
  char body[] = REQUEST("tools/c\\u0061ll\\u0000-extension");
  const char expected[] = "tools/call\0-extension";
  char method_bytes[sizeof(expected) - 1];
  struct sp_mcp_legacy_request request;
  assert(sp_mcp_legacy_validate(&headers, "POST", body, strlen(body), method_bytes,
                                sizeof(method_bytes), &request) == 0);
  checks++;
  memset(body, 0, sizeof(body));
  assert(request.method.data == method_bytes && request.method.len == sizeof(method_bytes));
  assert(!memcmp(request.method.data, expected, request.method.len));

  memset(method_bytes, 'x', sizeof(method_bytes));
  assert(sp_mcp_legacy_validate(&headers, "POST", REQUEST("ping"), strlen(REQUEST("ping")),
                                method_bytes, 3, &request) == 503);
  checks++;
  assert(!request.method.data && !request.method.len && method_bytes[3] == 'x');
}

static void test_request_ids(void)
{
  struct sp_mcp_legacy_headers headers = current_headers();
  const struct { const char *id; int status; } ids[] = {
    {"\"string-id\"", 0}, {"-42", 0}, {"1.25", 400}, {"1e-1", 400},
    {"100e-3", 400}, {"1.2300e1", 400}, {"9007199254740993.0000000000000001", 400},
    {"-42.000", 0}, {"100e-2", 0}, {"-1.2300e+2", 0}, {"1.2E00001", 0},
    {"184467440737095516160000001.000", 0}, {"1e9999999999999999999999999", 0},
    {"1e-9999999999999999999999999", 400}, {"-0.000e-9999999999999999999999999", 0},
  };
  char body[160];
  for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
    snprintf(body, sizeof(body), RPC "\"id\":%s,\"method\":\"ping\"}", ids[i].id);
    post(&headers, body, ids[i].status);
  }
}

static void test_params_shape(void)
{
  struct sp_mcp_legacy_headers headers = current_headers(), alternate = {0};
  header(&alternate, "Mcp-Protocol-Version", "2026-07-28");
  post(&headers, REQUEST("ping"), 0);
  post(&headers, RPC "\"id\":1,\"method\":\"ping\",\"params\":{}}", 0);
  post(&headers, RPC "\"method\":\"notifications/initialized\"}", 0);
  post(&headers, RPC "\"method\":\"notifications/initialized\",\"params\":{}}", 0);

  const char *invalid[] = {"5", "\"text\"", "false", "null", "[]"};
  char body[176];
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    snprintf(body, sizeof(body), RPC "\"id\":1,\"method\":\"ping\",\"params\":%s}", invalid[i]);
    post(&headers, body, 400);
    snprintf(body, sizeof(body), RPC "\"method\":\"notifications/initialized\",\"params\":%s}", invalid[i]);
    post(&headers, body, 400);
  }
  post(&alternate, RPC "\"id\":1,\"method\":\"initialize\",\"params\":[]}", 400);
  post(&alternate, RPC "\"method\":\"notifications/initialized\",\"params\":false}", 400);
}

int main(void)
{
  test_revisions();
  test_envelopes();
  test_limits();
  test_method_spellings();
  test_method_storage();
  test_request_ids();
  test_params_shape();
  if (failures) {
    fprintf(stderr, "FAIL %u checks across %u legacy MCP validator cases\n", failures, checks);
    return 1;
  }
  printf("PASS %u legacy MCP validator cases\n", checks);
  return 0;
}
