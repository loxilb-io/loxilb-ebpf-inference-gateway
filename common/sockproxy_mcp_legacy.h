/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#ifndef SOCKPROXY_MCP_LEGACY_H
#define SOCKPROXY_MCP_LEGACY_H

#include "sockproxy_mcp.h"

#define SP_MCP_LEGACY_VERSION "2025-11-25"
#define SP_MCP_LEGACY_BODY_MAX (768U * 1024U)
#define SP_MCP_LEGACY_TOOL_MAX 127U

struct sp_mcp_legacy_span {
  const char *data;
  size_t len;
};

struct sp_mcp_legacy_headers {
  struct sp_mcp_legacy_span version; /* Borrowed, with outer whitespace removed. */
  int session_seen;
  int duplicate_version;
};

enum sp_mcp_legacy_message {
  SP_MCP_LEGACY_REQUEST,
  SP_MCP_LEGACY_NOTIFICATION,
};

enum sp_mcp_legacy_revision {
  SP_MCP_LEGACY_CURRENT,
  SP_MCP_LEGACY_VERSION_PROBE,
  SP_MCP_LEGACY_INITIALIZE_MISMATCH,
};

struct sp_mcp_legacy_request {
  struct sp_mcp_legacy_span method; /* Decoded UTF-8 in the caller's method buffer. */
  char tool[SP_MCP_LEGACY_TOOL_MAX + 1];
  struct sp_mcp_legacy_span initialize_version; /* Borrowed JSON value; zero if absent. */
  enum sp_mcp_legacy_message message;
  enum sp_mcp_legacy_revision revision;
};

/* Feed complete, HTTP-validated fields. Keep their storage through validation
 * and any later use of the borrowed version value. */
static inline void
sp_mcp_legacy_header(struct sp_mcp_legacy_headers *headers, const char *name,
                     size_t name_len, const char *value, size_t value_len)
{
  if (name_len == sizeof("mcp-session-id") - 1 &&
      !strncasecmp(name, "mcp-session-id", name_len)) {
    headers->session_seen = 1;
    return;
  }
  if (name_len != sizeof("mcp-protocol-version") - 1 ||
      strncasecmp(name, "mcp-protocol-version", name_len)) return;
  if (headers->version.data) {
    headers->duplicate_version = 1;
    return;
  }
  while (value_len && (*value == ' ' || *value == '\t')) {
    value++;
    value_len--;
  }
  while (value_len && (value[value_len - 1] == ' ' || value[value_len - 1] == '\t')) value_len--;
  headers->version = (struct sp_mcp_legacy_span){value ? value : "", value_len};
}

static inline int
sp_mcp_legacy_decode_string(const struct sp_mcp_json *j, const struct sp_mcp_token *token,
                            char *out, size_t cap, size_t *written)
{
  size_t at = token->start, len = 0;
  while (at < token->end) {
    uint32_t cp;
    if (sp_mcp_scalar(j->s, token->end, &at, &cp)) return -1;
    size_t bytes = kv_json__utf8_len(cp);
    if (bytes > cap - len) return -1;
    len += kv_json__utf8_emit(cp, out + len);
  }
  *written = len;
  return 0;
}

static inline int
sp_mcp_legacy_tool_name(const struct sp_mcp_json *j, unsigned index, char *out, size_t cap)
{
  size_t len;
  if (index >= j->used || j->tokens[index].type != 's' ||
      sp_mcp_legacy_decode_string(j, &j->tokens[index], out, cap - 1, &len) ||
      !len || sp_mcp_safe_name(out, len)) return 400;
  out[len] = '\0';
  return 0;
}

static inline int
sp_mcp_legacy_valid_id(const struct sp_mcp_json *j, unsigned id)
{
  if (id >= j->used) return 0;
  const struct sp_mcp_token *token = &j->tokens[id];
  if (token->type == 's') return 1;
  if (token->type != 'p') return 0;
  size_t at = token->start;
  char first = j->s[at];
  if (first != '-' && (first < '0' || first > '9')) return 0;
  if (first == '-') at++;

  /* The tokenizer checked number syntax. The exponent moves the decimal
   * point; trailing zeroes can cover digits left to its right. */
  size_t digits = 0, fractional = 0, trailing_zeroes = 0;
  int after_point = 0;
  for (; at < token->end && j->s[at] != 'e' && j->s[at] != 'E'; at++) {
    if (j->s[at] == '.') {
      after_point = 1;
      continue;
    }
    digits++;
    fractional += after_point;
    trailing_zeroes = j->s[at] == '0' ? trailing_zeroes + 1 : 0;
  }
  if (trailing_zeroes == digits) return 1;

  size_t exponent = 0;
  int negative_exponent = 0;
  if (at < token->end) {
    at++;
    negative_exponent = j->s[at] == '-';
    if (negative_exponent || j->s[at] == '+') at++;
    /* No decimal position or zero count can exceed the token length. The
     * bounded body keeps this multiply safe even as the exponent passes it. */
    size_t limit = token->end - token->start;
    for (; at < token->end && exponent <= limit; at++)
      exponent = exponent * 10 + (size_t)(j->s[at] - '0');
  }
  if (negative_exponent)
    return trailing_zeroes >= fractional && exponent <= trailing_zeroes - fractional;
  return trailing_zeroes >= fractional || exponent >= fractional - trailing_zeroes;
}

static inline int
sp_mcp_legacy_validate_json(const struct sp_mcp_legacy_headers *headers,
                            struct sp_mcp_json *j, char *method_buf, size_t method_cap,
                            struct sp_mcp_legacy_request *request)
{
  if (sp_mcp_parse(j, 0)) return j->error;
  sp_mcp_ws(j);
  if (j->at != j->n || j->tokens[0].type != '{') return 400;

  unsigned rpc = sp_mcp_find(j, 0, "jsonrpc");
  unsigned method = sp_mcp_find(j, 0, "method");
  unsigned params = sp_mcp_find(j, 0, "params");
  if (rpc >= j->used || !sp_mcp_literal(j, rpc, "2.0") ||
      method >= j->used || j->tokens[method].type != 's' ||
      j->tokens[method].start == j->tokens[method].end ||
      (params < j->used && j->tokens[params].type != '{') ||
      sp_mcp_find(j, 0, "result") < j->used || sp_mcp_find(j, 0, "error") < j->used) return 400;

  size_t method_len;
  if (!method_buf || sp_mcp_legacy_decode_string(j, &j->tokens[method], method_buf,
                                                 method_cap, &method_len)) return 503;
  request->method = (struct sp_mcp_legacy_span){method_buf, method_len};
  unsigned id = sp_mcp_find(j, 0, "id");
  const char notification_prefix[] = "notifications/";
  size_t prefix_len = sizeof(notification_prefix) - 1;
  if (method_len > prefix_len && !memcmp(method_buf, notification_prefix, prefix_len)) {
    if (id < j->used) return 400;
    request->message = SP_MCP_LEGACY_NOTIFICATION;
  } else if (!sp_mcp_legacy_valid_id(j, id)) return 400;

  int initialize = sp_mcp_literal(j, method, "initialize");
  unsigned version = SP_MCP_TOKENS_MAX;
  if (initialize) {
    version = sp_mcp_find(j, params, "protocolVersion");
    if (version < j->used) {
      const struct sp_mcp_token *token = &j->tokens[version];
      size_t quoted = token->type == 's';
      request->initialize_version.data = j->s + token->start - quoted;
      request->initialize_version.len = token->end - token->start + 2 * quoted;
    }
  }

  const struct sp_mcp_legacy_span *header = &headers->version;
  if (sp_mcp_literal(j, method, "server/discover") ||
      (header->data && (header->len != sizeof(SP_MCP_LEGACY_VERSION) - 1 ||
                        memcmp(header->data, SP_MCP_LEGACY_VERSION, header->len)))) {
    request->revision = SP_MCP_LEGACY_VERSION_PROBE;
    return 0;
  }
  if (!initialize && !header->data) return 400;
  if (initialize && (version >= j->used || !sp_mcp_literal(j, version, SP_MCP_LEGACY_VERSION))) {
    request->revision = SP_MCP_LEGACY_INITIALIZE_MISMATCH;
    return 0;
  }
  if (sp_mcp_literal(j, method, "tools/call")) {
    unsigned tool = sp_mcp_find(j, params, "name");
    return sp_mcp_legacy_tool_name(j, tool, request->tool, sizeof(request->tool));
  }
  return 0;
}

/* A zero return supplies a component classification. Use the method span's
 * byte length: decoded JSON may contain zero bytes, and no terminator is added.
 * Its storage is caller-owned until the buffer is reused or released. Provide
 * separate storage from the body; a capacity of len always suffices. A short
 * buffer yields 503. initialize_version still borrows from the body.
 * The serving stage handles bearer admission and revision replies. */
static inline int
sp_mcp_legacy_validate(const struct sp_mcp_legacy_headers *headers, const char *http_method,
                       const char *body, size_t len, char *method_buf, size_t method_cap,
                       struct sp_mcp_legacy_request *request)
{
  *request = (struct sp_mcp_legacy_request){0};
  if (!http_method || strcmp(http_method, "POST")) return 405;
  if (headers->session_seen || headers->duplicate_version) return 400;
  if (len > SP_MCP_LEGACY_BODY_MAX) return 413;
  if (!body || !len) return 400;

  struct sp_mcp_json *j = malloc(sizeof(*j));
  if (!j) return 503;
  j->s = body;
  j->n = len;
  j->at = 0;
  j->used = 0;
  j->error = 400;
  int status = sp_mcp_legacy_validate_json(headers, j, method_buf, method_cap, request);
  free(j);
  return status;
}

#endif
