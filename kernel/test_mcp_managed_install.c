/* SPDX-License-Identifier: BSD-3-Clause */
#include <arpa/inet.h>

#include "loxilb_libdp.h"
#include "../common/uthash.h"
#include "../common/sockproxy.h"
#include "../common/sockproxy_internal.h"
#include "../common/sockproxy_mcp_authz.h"
#include "../common/sockproxy_pool.h"

/* This fixture installs rules through the real native control plane. Run it
 * only inside the private mount and loopback network namespaces. It sends no
 * traffic. The process owns its listeners, proxy workers and TLS contexts. */
static int32_t
unexpected_authorize(const struct sp_mcp_authz_ctx *ctx, const char *bearer, uint32_t profile,
                     const uint8_t *method, uint32_t len, const char *tool,
                     struct sp_mcp_authz_result *out)
{
    (void)ctx; (void)bearer; (void)profile; (void)method; (void)len; (void)tool; (void)out;
    abort();
}

static uint64_t
unexpected_submit(struct sp_managed_owner *owner, const struct sp_managed_token *token,
                  const struct sp_mcp_authz_ctx *ctx, const char *bearer, uint32_t profile,
                  const uint8_t *method, uint32_t len, const char *tool)
{
    (void)owner; (void)token; (void)ctx; (void)bearer; (void)profile; (void)method; (void)len; (void)tool;
    abort();
}

static void
unexpected_cancel(uint64_t job)
{
    (void)job;
    abort();
}

static proxy_map_ent_t *
find_listener(const struct dp_nat_key *key)
{
    for (proxy_map_ent_t *ent = proxy_struct->head; ent; ent = ent->next) {
        if (ent->key.xip == key->daddr[0] && ent->key.xport == key->dport &&
            ent->key.protocol == key->l4proto)
            return ent;
    }
    return NULL;
}

static void
expect_binding(const struct dp_nat_key *key, const char *path, uint32_t rule, uint32_t profile)
{
    struct sp_mcp_rule_binding binding = {0};
    PROXY_RDLOCK();
    proxy_map_ent_t *listener = find_listener(key);
    proxy_epval_t *pool = sp_pool_mcp_select(listener, "mcp.fixture", path, &binding);
    if (rule) {
        assert(pool && pool->_id == rule && binding.rule_id == rule && binding.profile_id == profile);
        sp_pool_put(pool);
    } else {
        assert(!pool && !binding.rule_id && !binding.profile_id);
    }
    PROXY_UNLOCK();
    printf("  selected %s (%u,%u)\n", path, binding.rule_id, binding.profile_id);
}

static void
expect_status(const char *step, int got, int want)
{
    printf("%s returned %d (expected %d)\n", step, got, want);
    assert(got == want);
}

int
main(void)
{
    setbuf(stdout, NULL);
    struct ebpfcfg cfg = {.have_noebpf = 1, .loglevel = LOG_INFO};
    assert(loxilb_main(&cfg) == 0);

    struct dp_nat_key key = {.l4proto = IPPROTO_TCP, .dport = htons(19443)};
    assert(inet_pton(AF_INET, "127.0.0.1", &key.daddr[0]) == 1);
    struct dp_nat_key unmanaged = key;
    unmanaged.dport = htons(19444);
    struct dp_proxy_tacts first = {
        .ca = {.act_type = DP_SET_FULLPROXY, .cidx = 41},
        .host_url = "mcp.fixture", .path_prefix = "/one", .path_match_mode = 2,
        .sec_mode = SEC_MODE_HTTPS_E2E, .sel_type = NAT_LB_SEL_RR, .nxfrm = 1,
    };
    first.nxfrms[0].nat_xip[0] = key.daddr[0];
    first.nxfrms[0].nat_xport = htons(19445);
    struct dp_proxy_tacts sibling = first;
    sibling.ca.cidx = 47;
    strcpy((char *)sibling.path_prefix, "/two");
    struct sp_mcp_install_v1 install = {
        .abi = SP_MCP_AUTHZ_ABI_V1, .mode = SP_MCP_MANAGED_2025, .mcp_authz_id = 7,
    };
    const struct sp_mcp_callbacks_v1 callbacks = {
        SP_MCP_AUTHZ_ABI_V1, sizeof(callbacks), unexpected_authorize, unexpected_submit, unexpected_cancel,
    };

    expect_status("managed install before registration", llb_add_proxy_mcp_v1(&key, &first, &install), -EPROTONOSUPPORT);
    expect_binding(&key, "/one", 0, 0);
    expect_status("register v1", llb_mcp_register_v1(&callbacks), 0);
    expect_status("first managed install", llb_add_proxy_mcp_v1(&key, &first, &install), 0);
    expect_binding(&key, "/one", 41, 7);
    expect_binding(&key, "/two", 0, 0);
    expect_status("managed sibling install", llb_add_proxy_mcp_v1(&key, &sibling, &install), 0);
    expect_binding(&key, "/one", 41, 7);
    expect_binding(&key, "/two", 47, 7);

    install.mcp_authz_id = 8;
    expect_status("same-key managed repoint", llb_add_proxy_mcp_v1(&key, &first, &install), 0);
    expect_binding(&key, "/one", 41, 8);
    expect_binding(&key, "/two", 47, 7);
    expect_status("legacy replacement of managed rule", llb_add_map_elem(LL_DP_NAT_MAP, &key, &first), -EFAULT);
    expect_binding(&key, "/one", 41, 8);
    expect_binding(&key, "/two", 47, 7);

    expect_status("unmanaged control install", llb_add_map_elem(LL_DP_NAT_MAP, &unmanaged, &first), 0);
    install.mcp_authz_id = 9;
    /* The listener already has a backend TLS context. Changing verify to
     * true without a CA reaches the real replacement preparation failure. */
    struct dp_proxy_tacts bad = first;
    bad.mtls_backend_verify = 1;
    strcpy(bad.backend_ca_cert_id, "missing-fixture-ca");
    expect_status("managed TLS preparation failure", llb_add_proxy_mcp_v1(&key, &bad, &install), PROXY_ADD_ETLS);
    expect_binding(&key, "/one", 41, 8);
    expect_binding(&key, "/two", 47, 7);
    expect_status("unmanaged TLS preparation failure", llb_add_map_elem(LL_DP_NAT_MAP, &unmanaged, &bad), -EFAULT);
    expect_binding(&unmanaged, "/one", 0, 0);

    PROXY_RDLOCK();
    proxy_map_ent_t *legacy_listener = find_listener(&unmanaged);
    assert(legacy_listener && legacy_listener->val.be_tls_gen == 0);
    proxy_epval_t *old_pool = sp_pool_index_find(sp_pool_index(legacy_listener), "mcp.fixture|/one");
    assert(old_pool && old_pool->_id == 41);
    PROXY_UNLOCK();
    puts("PASS managed install, repoint, preparation rollback and legacy errno control");
    return 0;
}
