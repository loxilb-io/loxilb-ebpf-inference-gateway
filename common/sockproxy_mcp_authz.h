/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#ifndef SOCKPROXY_MCP_AUTHZ_H
#define SOCKPROXY_MCP_AUTHZ_H

#include <stdint.h>

#define SP_MCP_AUTHZ_ABI_V1 1u
#define SP_MCP_METHOD_MAX   786432u
enum sp_mcp_mode { SP_MCP_NONE = 0, SP_MCP_STATELESS_2026 = 1,
                   SP_MCP_MANAGED_2025 = 2 };
enum sp_mcp_kind { SP_MCP_RESULT_UNSET = 0, SP_MCP_ALLOW = 1,
                   SP_MCP_DENY = 2, SP_MCP_NEED_ASYNC = 3 };
enum sp_mcp_upstream { SP_MCP_UP_NONE = 0, SP_MCP_UP_EXPIRING = 1,
                       SP_MCP_UP_STATIC = 2 };
enum sp_mcp_call_rc { SP_MCP_CALL_OK = 0, SP_MCP_CALL_INVALID = -1,
                      SP_MCP_CALL_ABI = -2 };

struct dp_nat_key;
struct dp_proxy_tacts;
struct sp_managed_owner;

struct sp_mcp_install_v1 {
    uint32_t abi;
    uint32_t mcp_authz_id;
    uint8_t  mode;
    uint8_t  reserved[3];
};
struct sp_mcp_authz_ctx {
    uint32_t abi;
    uint32_t rule_id;
    char request_id[64];
    char svc_ident[64];
};
struct sp_managed_token {
    uint64_t generation;
    uint32_t slot;
    uint32_t reserved;
};
struct sp_mcp_authz_result {
    uint32_t abi;
    uint8_t kind, upstream_kind;
    uint16_t http_status, retry_after;
    char error_code[64];
    uint8_t reserved[6];
    int64_t token_exp_unix_ns;
    int64_t upstream_exp_unix_ns;
    char upstream_authz[4200];
    char user[128];
};

int32_t llb_mcp_authorize(const struct sp_mcp_authz_ctx *ctx,
    const char *bearer, uint32_t authz_id,
    const uint8_t *method_bytes, uint32_t method_len,
    const char *tool, struct sp_mcp_authz_result *out);
uint64_t llb_mcp_authz_submit(struct sp_managed_owner *owner,
    const struct sp_managed_token *slot, const struct sp_mcp_authz_ctx *ctx,
    const char *bearer, uint32_t authz_id,
    const uint8_t *method_bytes, uint32_t method_len, const char *tool);
void llb_mcp_authz_cancel(uint64_t job_id);

struct sp_mcp_callbacks_v1 {
    uint32_t abi, size;
    __typeof__(&llb_mcp_authorize) authorize;
    __typeof__(&llb_mcp_authz_submit) submit;
    __typeof__(&llb_mcp_authz_cancel) cancel;
};
uint32_t llb_mcp_proxy_abi_v1(void);
int32_t llb_mcp_register_v1(const struct sp_mcp_callbacks_v1 *callbacks);
int32_t llb_add_proxy_mcp_v1(const struct dp_nat_key *key,
    const struct dp_proxy_tacts *action, const struct sp_mcp_install_v1 *install);
int32_t llb_mcp_publish_v1(struct sp_managed_owner *owner,
    const struct sp_managed_token *slot, const struct sp_mcp_authz_result *result);

#endif
