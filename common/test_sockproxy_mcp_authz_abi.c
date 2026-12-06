/* Copyright (c) 2026 LoxiLB Authors; SPDX-License-Identifier: BSD-3-Clause */
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include "sockproxy_mcp_mailbox.h"

static uint64_t cancelled;
static int detach_after_claim;
static const struct sp_mcp_authz_result *callback_result;

void
test_mcp_after_claim(struct sp_managed_owner *owner, const struct sp_managed_token *slot)
{
    if (detach_after_claim)
        sp_mcp_detach(owner, slot);
}

static int32_t
authorize(const struct sp_mcp_authz_ctx *ctx, const char *bearer, uint32_t profile,
          const uint8_t *method, uint32_t len, const char *tool, struct sp_mcp_authz_result *out)
{
    assert(ctx->rule_id == 41 && profile == 7 && *bearer && *tool);
    if (callback_result) {
        *out = *callback_result;
        return 0;
    }
    out->abi = SP_MCP_AUTHZ_ABI_V1;
    if (len == 4 && !memcmp(method, "ping", len)) {
        out->kind = SP_MCP_ALLOW;
        out->http_status = 200;
        out->token_exp_unix_ns = 50;
    } else {
        out->kind = SP_MCP_DENY;
        out->http_status = 403;
        strcpy(out->error_code, "mcp_method_not_permitted");
    }
    return 0;
}

static uint64_t
submit(struct sp_managed_owner *owner, const struct sp_managed_token *slot,
       const struct sp_mcp_authz_ctx *ctx, const char *bearer, uint32_t profile,
       const uint8_t *method, uint32_t len, const char *tool)
{
    struct sp_mcp_authz_result result = {0};
    assert(authorize(ctx, bearer, profile, method, len, tool, &result) == 0);
    assert(llb_mcp_publish_v1(owner, slot, &result) == 0);
    return 1;
}

static void
cancel(uint64_t job)
{
    cancelled = job;
}

static void
check_result(const char *name, const struct sp_mcp_authz_result *input, int sync_rc, int publish_rc)
{
    struct sp_mcp_authz_ctx ctx = {.abi = 1, .rule_id = 41};
    struct sp_managed_owner owner = {.wake_fd = -1};
    enum sp_mcp_body_credit credit = SP_MCP_BODY_NONE;
    struct sp_managed_token slot;
    struct sp_mcp_authz_result got;
    const struct sp_mcp_authz_result zero = {0};

    callback_result = input;
    assert(llb_mcp_authorize(&ctx, "fixture", 7, (const uint8_t *)"ping", 4, "tool", &got) == sync_rc);
    callback_result = NULL;
    assert(!memcmp(&got, sync_rc ? &zero : input, sizeof(got)));
    assert(sp_mcp_body_acquire(&owner, &credit) && sp_mcp_park(&owner, &credit, &slot));
    assert(llb_mcp_publish_v1(&owner, &slot, input) == publish_rc);
    if (publish_rc) {
        /* Validation precedes the slot claim. A good terminal result can
         * still publish into the original reservation. */
        assert(!sp_mcp_take(&owner, &slot, &got));
        const struct sp_mcp_authz_result replacement = {
            .abi = 1, .kind = SP_MCP_DENY, .http_status = 503,
            .error_code = "mcp_authz_unavailable",
        };
        assert(llb_mcp_publish_v1(&owner, &slot, &replacement) == 0);
        assert(sp_mcp_take(&owner, &slot, &got) && got.kind == SP_MCP_DENY);
    } else {
        assert(sp_mcp_take(&owner, &slot, &got));
        assert(!memcmp(&got, input, sizeof(got)));
    }
    sp_mcp_body_release(&owner, &credit);
    assert(!owner.ingress && !owner.waiting);
    printf("PASS result %s sync=%d publish=%d\n", name, sync_rc, publish_rc);
}

static void
test_result_validation(void)
{
    const struct sp_mcp_authz_result allow = {
        .abi = 1, .kind = SP_MCP_ALLOW, .http_status = 200, .token_exp_unix_ns = 50,
        .user = "user",
    };
    const struct sp_mcp_authz_result expiring = {
        .abi = 1, .kind = SP_MCP_ALLOW, .http_status = 200, .token_exp_unix_ns = 50,
        .upstream_kind = SP_MCP_UP_EXPIRING, .upstream_exp_unix_ns = 30,
        .upstream_authz = "Bearer fixture",
    };
    const struct sp_mcp_authz_result deny = {
        .abi = 1, .kind = SP_MCP_DENY, .http_status = 403, .error_code = "mcp_tool_not_permitted",
    };
    const struct sp_mcp_authz_result async = {.abi = 1, .kind = SP_MCP_NEED_ASYNC};
    struct sp_mcp_authz_result bounded = expiring;
    memset(bounded.upstream_authz + 7, 'x', 4096);
    bounded.upstream_authz[7 + 4096] = 0;

    check_result("absent upstream", &allow, 0, 0);
    check_result("expiring upstream", &expiring, 0, 0);
    check_result("4096-byte upstream", &bounded, 0, 0);
    check_result("deny", &deny, 0, 0);
    check_result("need async only synchronously", &async, 0, SP_MCP_CALL_INVALID);

#define BAD_RESULT(name, base, change) do { \
    struct sp_mcp_authz_result bad = base; \
    change; \
    check_result(name, &bad, SP_MCP_CALL_INVALID, SP_MCP_CALL_INVALID); \
} while (0)
    BAD_RESULT("unset kind", allow, bad.kind = SP_MCP_RESULT_UNSET);
    BAD_RESULT("unknown upstream kind", allow, bad.upstream_kind = 3);
    BAD_RESULT("allow status", allow, bad.http_status = 503);
    BAD_RESULT("allow retry", allow, bad.retry_after = 1);
    BAD_RESULT("allow error", allow, bad.error_code[0] = 'x');
    BAD_RESULT("reserved byte", allow, bad.reserved[5] = 1);
    BAD_RESULT("unterminated user", allow, memset(bad.user, 'x', sizeof(bad.user)));
    BAD_RESULT("missing client expiry", allow, bad.token_exp_unix_ns = 0);
    BAD_RESULT("absent upstream with deadline", allow, bad.upstream_exp_unix_ns = 1);
    BAD_RESULT("absent upstream with bytes", allow, bad.upstream_authz[1] = 'x');
    BAD_RESULT("static upstream with deadline", expiring, bad.upstream_kind = SP_MCP_UP_STATIC);
    BAD_RESULT("missing upstream expiry", expiring, bad.upstream_exp_unix_ns = 0);
    BAD_RESULT("missing upstream header", expiring, memset(bad.upstream_authz, 0, sizeof(bad.upstream_authz)));
    BAD_RESULT("wrong upstream scheme", expiring, bad.upstream_authz[0] = 'b');
    BAD_RESULT("empty upstream value", expiring, bad.upstream_authz[7] = 0);
    BAD_RESULT("upstream newline", expiring, bad.upstream_authz[7] = '\n');
    BAD_RESULT("4097-byte upstream", bounded, bad.upstream_authz[7 + 4096] = 'x');
    BAD_RESULT("unterminated upstream", expiring, memset(bad.upstream_authz + 7, 'x', sizeof(bad.upstream_authz) - 7));
    BAD_RESULT("wrong deny status for code", deny, bad.http_status = 401);
    BAD_RESULT("retry on a 403", deny, bad.retry_after = 1);
    BAD_RESULT("deny user", deny, bad.user[0] = 'x');
    BAD_RESULT("deny client expiry", deny, bad.token_exp_unix_ns = 1);
    BAD_RESULT("deny upstream", deny, bad.upstream_authz[0] = 'x');
    BAD_RESULT("missing deny code", deny, bad.error_code[0] = 0);
    BAD_RESULT("unterminated deny code", deny, memset(bad.error_code, 'x', sizeof(bad.error_code)));
    BAD_RESULT("async status", async, bad.http_status = 200);
    BAD_RESULT("async retry", async, bad.retry_after = 1);
    BAD_RESULT("async error", async, bad.error_code[0] = 'x');
    BAD_RESULT("async expiry", async, bad.upstream_exp_unix_ns = 1);
#undef BAD_RESULT
    bounded.abi = 2;
    check_result("result ABI mismatch", &bounded, SP_MCP_CALL_ABI, SP_MCP_CALL_ABI);
}

int main(void)
{
    struct sp_mcp_callbacks_v1 table = {1, sizeof(table), authorize, submit, cancel};
    struct sp_managed_owner owner = {.wake_fd = -1};
    struct sp_mcp_authz_ctx ctx = {.abi = 1, .rule_id = 41};
    struct sp_mcp_install_v1 install = {.abi = 1, .mcp_authz_id = 7, .mode = SP_MCP_MANAGED_2025};
    struct sp_mcp_authz_result result;
    const uint8_t method[] = "ping";

    printf("C layout size/align: install=%zu/%zu context=%zu/%zu token=%zu/%zu "
           "callbacks=%zu/%zu result=%zu/%zu slot=%zu/%zu; expiry offsets=%zu/%zu\n",
           sizeof(install), _Alignof(struct sp_mcp_install_v1),
           sizeof(ctx), _Alignof(struct sp_mcp_authz_ctx),
           sizeof(struct sp_managed_token), _Alignof(struct sp_managed_token),
           sizeof(table), _Alignof(struct sp_mcp_callbacks_v1),
           sizeof(result), _Alignof(struct sp_mcp_authz_result),
           sizeof(struct sp_mcp_slot), _Alignof(struct sp_mcp_slot),
           offsetof(struct sp_mcp_authz_result, token_exp_unix_ns),
           offsetof(struct sp_mcp_authz_result, upstream_exp_unix_ns));
    assert(atomic_is_lock_free(&owner.slots[0].tag));
    assert(llb_mcp_proxy_abi_v1() == 1 && sp_mcp_install_check(&install, 41) == -EPROTONOSUPPORT);
    table.abi = 2;
    assert(llb_mcp_register_v1(&table) == SP_MCP_CALL_ABI);
    table.abi = 1;
    table.size--;
    assert(llb_mcp_register_v1(&table) == SP_MCP_CALL_ABI);
    table.size++;
    assert(llb_mcp_register_v1(&table) == SP_MCP_CALL_OK);
    assert(llb_mcp_register_v1(&table) == SP_MCP_CALL_INVALID);
    assert(sp_mcp_install_check(&install, 41) == 0);
    assert(sp_mcp_install_check(&install, 0) == -EINVAL);
    assert(llb_mcp_authorize(&ctx, "bearer", 7, NULL, 4, "tool", &result) == SP_MCP_CALL_INVALID);
    assert(llb_mcp_authorize(&ctx, "bearer", 7, method, 0, "tool", &result) == SP_MCP_CALL_INVALID);
    assert(llb_mcp_authorize(&ctx, "bearer", 7, method, SP_MCP_METHOD_MAX + 1, "tool", &result) ==
           SP_MCP_CALL_INVALID);
    assert(llb_mcp_authorize(&ctx, "bearer", 7, method, 4, "tool", &result) == 0);
    assert(result.kind == SP_MCP_ALLOW && result.token_exp_unix_ns == 50);
    test_result_validation();

    struct sp_managed_token slots[SP_MCP_SLOTS], next;
    enum sp_mcp_body_credit parked[SP_MCP_SLOTS] = {0}, ingress = SP_MCP_BODY_NONE;
    for (unsigned i = 0; i < SP_MCP_SLOTS; i++) {
        assert(sp_mcp_body_acquire(&owner, &parked[i]));
        assert(sp_mcp_park(&owner, &parked[i], &slots[i]));
        sp_mcp_set_job(&owner, &slots[i], i + 10);
    }
    assert(sp_mcp_body_acquire(&owner, &ingress));
    assert(!sp_mcp_park(&owner, &ingress, &next));
    assert(owner.waiting == SP_MCP_SLOTS && owner.ingress == 1);
    sp_mcp_body_release(&owner, &parked[0]); /* all slots are still live */
    assert(!sp_mcp_park(&owner, &ingress, &next));
    assert(owner.waiting == SP_MCP_SLOTS - 1 && owner.ingress == 1);
    sp_mcp_detach(&owner, &slots[0]);
    assert(cancelled == 10 && sp_mcp_park(&owner, &ingress, &next));
    assert(next.slot == slots[0].slot && next.generation != slots[0].generation);
    assert(llb_mcp_publish_v1(&owner, &slots[0], &result) == 1);
    assert(llb_mcp_authz_submit(&owner, &next, &ctx, "bearer", 7, method, 4, "tool") == 1);
    assert(llb_mcp_publish_v1(&owner, &next, &result) == 1);
    assert(sp_mcp_take(&owner, &next, &result) && result.kind == SP_MCP_ALLOW);
    assert(!sp_mcp_take(&owner, &next, &result));
    sp_mcp_body_release(&owner, &ingress);
    for (unsigned i = 1; i < SP_MCP_SLOTS; i++) {
        sp_mcp_detach(&owner, &slots[i]);
        sp_mcp_body_release(&owner, &parked[i]);
    }
    assert(!owner.waiting && !owner.ingress);
    owner.wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(owner.wake_fd >= 0);
    assert(sp_mcp_body_acquire(&owner, &ingress) && sp_mcp_park(&owner, &ingress, &next));
    sp_mcp_set_job(&owner, &next, 99);
    detach_after_claim = 1;
    assert(llb_mcp_publish_v1(&owner, &next, &result) == 1);
    assert(cancelled == 99 && !sp_mcp_take(&owner, &next, &result));
    uint64_t wakes = 0;
    assert(read(owner.wake_fd, &wakes, sizeof(wakes)) == sizeof(wakes) && wakes == 1);
    sp_mcp_reap(&owner);
    sp_mcp_body_release(&owner, &ingress);
    assert(sp_mcp_body_acquire(&owner, &ingress) && sp_mcp_park(&owner, &ingress, &slots[0]));
    assert(slots[0].slot == next.slot && slots[0].generation > next.generation);
    assert(llb_mcp_publish_v1(&owner, &next, &result) == 1);
    sp_mcp_detach(&owner, &slots[0]);
    sp_mcp_body_release(&owner, &ingress);
    close(owner.wake_fd);
    puts("PASS MCP native ABI, registration, mailbox generation and body credits");
    return 0;
}
