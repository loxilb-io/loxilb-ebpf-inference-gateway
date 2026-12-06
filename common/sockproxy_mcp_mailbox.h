/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#ifndef SOCKPROXY_MCP_MAILBOX_H
#define SOCKPROXY_MCP_MAILBOX_H

#include <stdatomic.h>
#include "sockproxy_mcp_authz.h"

#define SP_MCP_SLOTS 8u

struct sp_mcp_slot {
    _Atomic uint64_t tag;
    uint64_t job_id; /* owner thread only */
    struct sp_mcp_authz_result result;
};

struct sp_managed_owner {
    struct sp_mcp_slot slots[SP_MCP_SLOTS];
    int wake_fd; /* initialized before publication; kept open until jobs drain */
    uint8_t ingress, waiting; /* owner thread only */
};

enum sp_mcp_body_credit {
    SP_MCP_BODY_NONE, SP_MCP_BODY_INGRESS, SP_MCP_BODY_WAITING,
};

struct sp_managed_owner *sp_mcp_worker_owner(void);
int sp_mcp_ready(void);
int sp_mcp_install_check(const struct sp_mcp_install_v1 *, uint32_t rule_id);
int sp_mcp_body_acquire(struct sp_managed_owner *, enum sp_mcp_body_credit *);
void sp_mcp_body_release(struct sp_managed_owner *, enum sp_mcp_body_credit *);
int sp_mcp_park(struct sp_managed_owner *, enum sp_mcp_body_credit *,
                struct sp_managed_token *);
int sp_mcp_slot_ready(const struct sp_managed_owner *,
                      const struct sp_managed_token *);
void sp_mcp_set_job(struct sp_managed_owner *, const struct sp_managed_token *,
                    uint64_t);
int sp_mcp_take(struct sp_managed_owner *, const struct sp_managed_token *,
                struct sp_mcp_authz_result *);
void sp_mcp_detach(struct sp_managed_owner *, const struct sp_managed_token *);
void sp_mcp_reap(struct sp_managed_owner *);

#endif
