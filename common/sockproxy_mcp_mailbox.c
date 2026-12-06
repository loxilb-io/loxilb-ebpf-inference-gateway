/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#include "sockproxy_mcp_mailbox.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(struct sp_mcp_install_v1) == 12, "MCP install ABI");
_Static_assert(sizeof(struct sp_mcp_authz_ctx) == 136, "MCP context ABI");
_Static_assert(sizeof(struct sp_managed_token) == 16, "MCP slot token ABI");
_Static_assert(sizeof(struct sp_mcp_callbacks_v1) == 32, "MCP callback ABI");
_Static_assert(offsetof(struct sp_mcp_authz_result, token_exp_unix_ns) == 80, "client expiry");
_Static_assert(offsetof(struct sp_mcp_authz_result, upstream_exp_unix_ns) == 88, "upstream expiry");
_Static_assert(sizeof(struct sp_mcp_authz_result) == 4424, "MCP result ABI");
_Static_assert(sizeof(struct sp_mcp_slot) == 4440, "MCP mailbox slot ABI");
_Static_assert(__atomic_always_lock_free(sizeof(uint64_t), 0), "MCP mailbox tag must be lock-free");

#ifdef SP_MCP_MAILBOX_TEST
void test_mcp_after_claim(struct sp_managed_owner *, const struct sp_managed_token *);
#endif

/* Registration is write-once. Readers see the table only after publication. */
static struct sp_mcp_callbacks_v1 bridge;
static _Atomic unsigned registration;

uint32_t
llb_mcp_proxy_abi_v1(void)
{
    return SP_MCP_AUTHZ_ABI_V1;
}

int32_t
llb_mcp_register_v1(const struct sp_mcp_callbacks_v1 *callbacks)
{
    unsigned empty = 0;
    if (!callbacks || callbacks->abi != SP_MCP_AUTHZ_ABI_V1 ||
        callbacks->size != sizeof(*callbacks))
        return SP_MCP_CALL_ABI;
    if (!callbacks->authorize || !callbacks->submit || !callbacks->cancel ||
        !atomic_compare_exchange_strong(&registration, &empty, 1))
        return SP_MCP_CALL_INVALID;
    bridge = *callbacks;
    atomic_store_explicit(&registration, 2, memory_order_release);
    return SP_MCP_CALL_OK;
}

int
sp_mcp_ready(void)
{
    return atomic_load_explicit(&registration, memory_order_acquire) == 2;
}

int
sp_mcp_install_check(const struct sp_mcp_install_v1 *install, uint32_t rule_id)
{
    if (!install || !rule_id || !install->mcp_authz_id || install->mode != SP_MCP_MANAGED_2025 ||
        install->reserved[0] || install->reserved[1] || install->reserved[2])
        return -EINVAL;
    if (install->abi != SP_MCP_AUTHZ_ABI_V1 || !sp_mcp_ready())
        return -EPROTONOSUPPORT;
    return 0;
}

static int
valid_input(const struct sp_mcp_authz_ctx *ctx, const char *bearer, uint32_t authz_id,
            const uint8_t *method, uint32_t len, const char *tool)
{
    if (!ctx || !ctx->rule_id || !authz_id || !method || !len ||
        len > SP_MCP_METHOD_MAX || !bearer || !tool)
        return SP_MCP_CALL_INVALID;
    if (ctx->abi != SP_MCP_AUTHZ_ABI_V1)
        return SP_MCP_CALL_ABI;
    return SP_MCP_CALL_OK;
}

static int
empty_field(const void *field, size_t size)
{
    const unsigned char *bytes = field;
    for (size_t i = 0; i < size; i++)
        if (bytes[i])
            return 0;
    return 1;
}

static int
valid_result_bearer(const struct sp_mcp_authz_result *result)
{
    static const char prefix[] = "Bearer ";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t max_token = 4096;
    const char *header = result->upstream_authz;
    size_t len = strnlen(header, sizeof(result->upstream_authz));
    if (len <= prefix_len || len > prefix_len + max_token ||
        memcmp(header, prefix, prefix_len))
        return 0;
    for (size_t i = prefix_len; i < len; i++) {
        unsigned char byte = (unsigned char)header[i];
        if (byte <= ' ' || byte == 0x7f)
            return 0;
    }
    return 1;
}

static int
valid_deny(const struct sp_mcp_authz_result *result)
{
    // Keep the ABI's refusal codes and status pairs in sync with mcpauthz.Code.
    static const struct { uint16_t status; const char *code; } denials[] = {
        {401, "missing_token"}, {401, "invalid_token"}, {401, "token_expired"},
        {403, "mcp_route_unmapped"}, {403, "mcp_method_not_permitted"},
        {403, "mcp_tool_not_permitted"}, {503, "mcp_authz_unavailable"},
        {503, "mcp_authz_busy"}, {503, "mcp_upstream_credential_unavailable"},
    };
    if ((result->retry_after && result->http_status != 503) ||
        !memchr(result->error_code, 0, sizeof(result->error_code)))
        return 0;
    for (size_t i = 0; i < sizeof(denials) / sizeof(denials[0]); i++)
        if (result->http_status == denials[i].status &&
            !strcmp(result->error_code, denials[i].code))
            return 1;
    return 0;
}

static int
valid_result(const struct sp_mcp_authz_result *result, int terminal)
{
    if (!result)
        return SP_MCP_CALL_INVALID;
    if (result->abi != SP_MCP_AUTHZ_ABI_V1)
        return SP_MCP_CALL_ABI;
    if (!empty_field(result->reserved, sizeof(result->reserved)))
        return SP_MCP_CALL_INVALID;
    if (result->kind == SP_MCP_ALLOW) {
        if (result->http_status != 200 || result->retry_after || !result->token_exp_unix_ns ||
            !empty_field(result->error_code, sizeof(result->error_code)) ||
            !memchr(result->user, 0, sizeof(result->user)))
            return SP_MCP_CALL_INVALID;
        switch (result->upstream_kind) {
        case SP_MCP_UP_NONE:
            if (!result->upstream_exp_unix_ns &&
                empty_field(result->upstream_authz, sizeof(result->upstream_authz)))
                return SP_MCP_CALL_OK;
            break;
        case SP_MCP_UP_EXPIRING:
        case SP_MCP_UP_STATIC:
            if (!!result->upstream_exp_unix_ns == (result->upstream_kind == SP_MCP_UP_EXPIRING) &&
                valid_result_bearer(result))
                return SP_MCP_CALL_OK;
            break;
        }
        return SP_MCP_CALL_INVALID;
    }
    if (result->token_exp_unix_ns || result->upstream_exp_unix_ns ||
        result->upstream_kind != SP_MCP_UP_NONE ||
        !empty_field(result->upstream_authz, sizeof(result->upstream_authz)) ||
        !empty_field(result->user, sizeof(result->user)))
        return SP_MCP_CALL_INVALID;
    if (result->kind == SP_MCP_DENY && valid_deny(result))
        return SP_MCP_CALL_OK;
    if (result->kind == SP_MCP_NEED_ASYNC && !terminal && !result->http_status &&
        !result->retry_after && empty_field(result->error_code, sizeof(result->error_code)))
        return SP_MCP_CALL_OK;
    return SP_MCP_CALL_INVALID;
}

enum slot_state { FREE, RESERVED, WRITING, READY, WRITING_CANCELLED, CANCELLED_READY };

#define STATE_BITS 3
#define GENERATION_MAX (UINT64_MAX >> STATE_BITS)

static uint64_t
slot_tag(const struct sp_managed_token *id, enum slot_state state)
{
    return (id->generation << STATE_BITS) | state;
}

static struct sp_mcp_slot *
slot_for(struct sp_managed_owner *owner, const struct sp_managed_token *id)
{
    if (!owner || !id || id->reserved || id->slot >= SP_MCP_SLOTS ||
        !id->generation || id->generation > GENERATION_MAX)
        return NULL;
    return &owner->slots[id->slot];
}

int32_t
llb_mcp_authorize(const struct sp_mcp_authz_ctx *ctx, const char *bearer,
                  uint32_t authz_id, const uint8_t *method_bytes, uint32_t method_len,
                  const char *tool, struct sp_mcp_authz_result *out)
{
    if (!out)
        return SP_MCP_CALL_INVALID;
    memset(out, 0, sizeof(*out));
    int rc = valid_input(ctx, bearer, authz_id, method_bytes, method_len, tool);
    if (rc)
        return rc;
    if (!sp_mcp_ready())
        return SP_MCP_CALL_ABI;
    rc = bridge.authorize(ctx, bearer, authz_id, method_bytes, method_len, tool, out);
    if (!rc)
        rc = valid_result(out, 0);
    if (rc)
        memset(out, 0, sizeof(*out));
    return rc;
}

uint64_t
llb_mcp_authz_submit(struct sp_managed_owner *owner, const struct sp_managed_token *id,
                     const struct sp_mcp_authz_ctx *ctx, const char *bearer,
                     uint32_t authz_id, const uint8_t *method_bytes, uint32_t method_len,
                     const char *tool)
{
    struct sp_mcp_slot *slot = slot_for(owner, id);
    if (!slot || !sp_mcp_ready() ||
        atomic_load_explicit(&slot->tag, memory_order_acquire) != slot_tag(id, RESERVED) ||
        valid_input(ctx, bearer, authz_id, method_bytes, method_len, tool))
        return 0;
    return bridge.submit(owner, id, ctx, bearer, authz_id, method_bytes, method_len, tool);
}

void
llb_mcp_authz_cancel(uint64_t job_id)
{
    if (job_id && sp_mcp_ready())
        bridge.cancel(job_id);
}

int32_t
llb_mcp_publish_v1(struct sp_managed_owner *owner, const struct sp_managed_token *id,
                    const struct sp_mcp_authz_result *result)
{
    struct sp_mcp_slot *slot = slot_for(owner, id);
    if (!slot)
        return SP_MCP_CALL_INVALID;
    int rc = valid_result(result, 1);
    if (rc)
        return rc;
    uint64_t expected = slot_tag(id, RESERVED);
    if (!atomic_compare_exchange_strong_explicit(&slot->tag, &expected, slot_tag(id, WRITING),
                                                 memory_order_acq_rel, memory_order_relaxed))
        return 1;
#ifdef SP_MCP_MAILBOX_TEST
    test_mcp_after_claim(owner, id);
#endif
    slot->result = *result;
    expected = slot_tag(id, WRITING);
    if (!atomic_compare_exchange_strong_explicit(&slot->tag, &expected, slot_tag(id, READY),
                                                 memory_order_release, memory_order_relaxed)) {
        atomic_store_explicit(&slot->tag, slot_tag(id, CANCELLED_READY), memory_order_release);
        rc = 1;
    }
    if (owner->wake_fd >= 0) {
        uint64_t one = 1;
        /* Coalescing wake. The owner can still poll its slots on a tick. */
        (void)write(owner->wake_fd, &one, sizeof(one));
    }
    return rc;
}

int
sp_mcp_body_acquire(struct sp_managed_owner *owner, enum sp_mcp_body_credit *credit)
{
    if (owner->ingress || *credit != SP_MCP_BODY_NONE)
        return 0;
    owner->ingress = 1;
    *credit = SP_MCP_BODY_INGRESS;
    return 1;
}

void
sp_mcp_body_release(struct sp_managed_owner *owner, enum sp_mcp_body_credit *credit)
{
    if (*credit == SP_MCP_BODY_INGRESS)
        owner->ingress = 0;
    else if (*credit == SP_MCP_BODY_WAITING)
        owner->waiting--;
    *credit = SP_MCP_BODY_NONE;
}

int
sp_mcp_park(struct sp_managed_owner *owner, enum sp_mcp_body_credit *credit,
            struct sp_managed_token *id)
{
    if (*credit != SP_MCP_BODY_INGRESS || owner->waiting == SP_MCP_SLOTS)
        return 0;
    for (uint32_t i = 0; i < SP_MCP_SLOTS; i++) {
        struct sp_mcp_slot *slot = &owner->slots[i];
        uint64_t tag = atomic_load_explicit(&slot->tag, memory_order_acquire);
        uint64_t generation = tag >> STATE_BITS;
        if ((tag & 7) != FREE || generation == GENERATION_MAX)
            continue;
        *id = (struct sp_managed_token){.generation = generation + 1, .slot = i};
        atomic_store_explicit(&slot->tag, slot_tag(id, RESERVED), memory_order_release);
        owner->waiting++;
        owner->ingress = 0;
        *credit = SP_MCP_BODY_WAITING;
        return 1;
    }
    return 0;
}

int
sp_mcp_slot_ready(const struct sp_managed_owner *owner, const struct sp_managed_token *id)
{
    struct sp_mcp_slot *slot = slot_for((struct sp_managed_owner *)owner, id);
    return slot && atomic_load_explicit(&slot->tag, memory_order_acquire) == slot_tag(id, READY);
}

void
sp_mcp_set_job(struct sp_managed_owner *owner, const struct sp_managed_token *id, uint64_t job)
{
    struct sp_mcp_slot *slot = slot_for(owner, id);
    if (slot && atomic_load_explicit(&slot->tag, memory_order_acquire) >> STATE_BITS == id->generation)
        slot->job_id = job;
}

static void
slot_release(struct sp_mcp_slot *slot, uint64_t free_tag)
{
    memset(&slot->result, 0, sizeof(slot->result));
    slot->job_id = 0;
    atomic_store_explicit(&slot->tag, free_tag, memory_order_release);
}

int
sp_mcp_take(struct sp_managed_owner *owner, const struct sp_managed_token *id,
            struct sp_mcp_authz_result *out)
{
    if (!out || !sp_mcp_slot_ready(owner, id))
        return 0;
    struct sp_mcp_slot *slot = &owner->slots[id->slot];
    *out = slot->result;
    slot_release(slot, slot_tag(id, FREE));
    return 1;
}

void
sp_mcp_detach(struct sp_managed_owner *owner, const struct sp_managed_token *id)
{
    struct sp_mcp_slot *slot = slot_for(owner, id);
    if (!slot)
        return;
    uint64_t tag = atomic_load_explicit(&slot->tag, memory_order_acquire);
    while (tag >> STATE_BITS == id->generation) {
        uint64_t job = slot->job_id;
        switch (tag & 7) {
        case RESERVED:
            if (!atomic_compare_exchange_strong(&slot->tag, &tag, slot_tag(id, FREE)))
                continue;
            slot->job_id = 0;
            break;
        case WRITING:
            if (!atomic_compare_exchange_strong(&slot->tag, &tag, slot_tag(id, WRITING_CANCELLED)))
                continue;
            slot->job_id = 0;
            break;
        case READY:
            slot_release(slot, slot_tag(id, FREE));
            break;
        default:
            return;
        }
        llb_mcp_authz_cancel(job);
        return;
    }
}

void
sp_mcp_reap(struct sp_managed_owner *owner)
{
    for (unsigned i = 0; i < SP_MCP_SLOTS; i++) {
        struct sp_mcp_slot *slot = &owner->slots[i];
        uint64_t tag = atomic_load_explicit(&slot->tag, memory_order_acquire);
        if ((tag & 7) == CANCELLED_READY)
            slot_release(slot, tag & ~UINT64_C(7));
    }
}
