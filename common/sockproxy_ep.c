/*
 * Copyright (c) 2024-2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */
/*
 * sockproxy_ep.c -- Endpoint selection, session affinity, conversation mapping
 * Extracted from sockproxy.c refactoring.
 * Functions: session_key_hash, lookup/store/get conversation_endpoint,
 *            strip_port_from_hostname, proxy_setup_ep__,
 *            proxy_conversation_cleanup_thread, proxy_run
 */
#define _GNU_SOURCE
/* Verbose datapath debug logging. Compile it out for performance or CPU
 * measurement with: make EXTRA_CFLAGS="-DHAVE_SOCKOPS -DHAVE_PROXY_NO_EXTRA_DEBUG" */
#ifndef HAVE_PROXY_NO_EXTRA_DEBUG
#define HAVE_PROXY_EXTRA_DEBUG
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "log.h"
#include "uthash.h"
#include "notify.h"
#include "sockproxy.h"
#include "sockproxy_pd_reservation.h"
#include "sockproxy_internal.h"
#include "sockproxy_no_ep.h"     /* the answer of a rule with no endpoints */
#include "sockproxy_h2_load.h"   /* bounded-load units follow a moved pick */
#include "sockproxy_metrics.h"
#include "sockproxy_cache.h"    /* cmp_proxy_ent */
#include "sockproxy_health.h"   /* is_endpoint_healthy */
#include "sockproxy_ep_health.h" /* ep_health_addr_matches */
#include "sockproxy_fc.h"        /* fc_ep_acquire */
#include "sockproxy_pd.h"        /* pd_update_content_length */
#include "sockproxy_epp.h"
#include "sockproxy_conn.h"     /* proxy_setup_ep_connect */
#include "sockproxy_routing.h"  /* find_endpoint_lpm */
#include "sockproxy_l7policy.h" /* l7_route_dispatch (L7 content routing) */
#include "sockproxy_lb.h"       /* wrr_select_endpoint, chwbl_select_endpoint, chwbl_dec_load */
#include "sockproxy_health.h"   /* is_endpoint_healthy, circuit_breaker_record_failure/success */
#include "sockproxy_kv_exact.h" /* pd_kv_exact_select (single-role Tier-1.5 branch) */
#include "sockproxy_conv_pool.h" /* conv_pool_tag_of_key, conv_pool_tag_matches */
#define SP_MCP_PROXY_SELECTOR
#include "sockproxy_mcp_rr.h"
#include "sockproxy_ep.h"       /* own header */
#include "sockproxy_pd.h"
#include "sockproxy_ai_admit.h" /* AI_GW_STAGE_* of a local refusal */
#include "sockproxy_ns_overlay.h" /* session-header/IP overlay resolution + G-1 P/D gate */
#include "sockproxy_radix_route.h" /* non-P/D prefix routing decision */
#include "sockproxy_radix_cfg.h"   /* the pool's active radix state */

#define XXH_STATIC_LINKING_ONLY
/* XXH_IMPLEMENTATION is defined ONLY in sockproxy_lb.c -- see sockproxy_refactoring_plan.md P4 */
#include "xxhash.h"
#include <assert.h>
/* AI GW CGO bridge: normal-mode session-stickiness hit counter (declared in sockproxy_ai_gw.h) */
extern void llb_ai_normal_session_hit(char *model_name);
/* P/D disaggregation: pd_select_prefill, pd_select_decode, pd_session_store,
 * pd_session_evict, pd_trie_evict_lru are declared in sockproxy.h */

/* The single-role Tier-1.5 KV load unit (pd_ep_loads[].active_conns, one
 * per request on a KV hit, claimed through kv_sr_load_held) is taken at the
 * hit, before the capacity gate. These two keep it honest across the gate's
 * outcomes; pd_cleanup's __atomic_exchange release stays the teardown owner
 * and is a no-op once the flag is cleared here. */
static void
sp_kv_sr_unit_release(proxy_fd_ent_t *pfe, proxy_epval_t *tepval)
{
  if (!pfe || !tepval)
    return;
  if (__atomic_exchange_n(&pfe->kv_sr_load_held, 0, __ATOMIC_ACQ_REL)) {
    int ep = pfe->kv_sr_ep_idx;
    if (ep >= 0 && ep < tepval->n_eps) {
      uint32_t cur = atomic_load(&tepval->pd_ep_loads[ep].active_conns);
      if (cur > 0)
        atomic_fetch_sub(&tepval->pd_ep_loads[ep].active_conns, 1);
    }
    pfe->kv_sr_ep_idx = -1;
  }
}

static void
sp_kv_sr_unit_move(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int to)
{
  if (!pfe || !tepval || !pfe->kv_sr_load_held || to < 0 || to >= tepval->n_eps ||
      pfe->kv_sr_ep_idx == to)
    return;
  sp_kv_sr_unit_release(pfe, tepval);
  atomic_fetch_add(&tepval->pd_ep_loads[to].active_conns, 1);
  pfe->kv_sr_load_held = 1;
  pfe->kv_sr_ep_idx = to;
}

/* Only the modern connect-retry path calls this: it keeps the original
 * service permit, but an endpoint unit must precede each new socket dial.
 * fc_permit_move reserves with CAS and does not admit the request twice. */
static int
sp_mcp_retry_reserve(proxy_epval_t *pool, proxy_fd_ent_t *pfe, int candidate)
{
  if (candidate < 0 || candidate >= pool->n_eps || candidate >= MAX_PROXY_EP ||
      (pfe->mcp_route_active &&
       !(pfe->mcp_route_mask & (UINT32_C(1) << candidate))))
    return 0;
  if (fc_permit_move(&pfe->fc, FC_ROLE_NORMAL, candidate) != 0)
    return 0;                         /* full: never open this backend socket */
  if (!sp_mcp_reserve_probe(pool, candidate)) {
    fc_release_role(&pfe->fc, FC_ROLE_NORMAL);
    return 0;
  }
  return 1;
}

/* Retry only the held request whose first TCP handshake failed. The base
 * pool and route mask are the original validated dispatch snapshot. */
int
proxy_setup_mcp_retry(proxy_fd_ent_t *pfe, proxy_ep_sel_t *out,
                      proxy_epval_t **epv, uint32_t *rid,
                      const void *pp2hdr, int pp2len)
{
  proxy_epval_t *pool = (proxy_epval_t *)pfe->epv;
  if (proxy_ent_epctx(pfe->head)) return -1; /* async retry is plaintext-only */
  if (!pool || !pool->mcp_stateless || pool->n_eps <= 0 ||
      pool->n_eps > MAX_PROXY_EP || !pfe->mcp_retry_pending)
    return -1;
  if (!pool->ppv2) pp2len = 0;  /* the held pool's own setting */
  fc_release_role(&pfe->fc, FC_ROLE_NORMAL);
  for (int a = 1; a <= pool->n_eps; a++) {
    int c = (pfe->ep_num + a) % pool->n_eps;
    uint32_t bit = UINT32_C(1) << c;
    if (pfe->mcp_retry_excluded & bit) continue;
    pfe->mcp_retry_excluded |= bit; /* every candidate considered at most once */
    if (!sp_mcp_candidate(pool, c) || !sp_mcp_retry_reserve(pool, pfe, c))
      continue;
    int pending = 0;
    int fd = proxy_setup_ep_connect_async(pool->eps[c].xip, pool->eps[c].xport,
                                           pool->eps[c].protocol, pfe,
                                           pp2hdr, pp2len, &pending);
    if (fd < 0) {
      fc_release_role(&pfe->fc, FC_ROLE_NORMAL);
      circuit_breaker_record_failure(pool, c);
      continue;
    }
    out->ep_cfds[0].ep_cfd = fd;
    out->ep_cfds[0].ep_num = c;
    out->ep_cfds[0].connect_pending = pending;
    out->n_eps = 1;
    *epv = pool;
    *rid = pool->_id;
    pfe->mcp_retry_pending = 0;
    if (!pending) circuit_breaker_record_success(pool, c);
    atomic_fetch_add(&global_stats.pd_connect_failover, 1);
    return 0;
  }
  pfe->mcp_retry_pending = 0;
  proxy_send_backend_unreachable(pfe,
      "no eligible backend endpoint accepted the connection");
  pfe->lb_err_body_sent = 1;
  return -1;
}

/* =========================================================================
 * sockproxy HA state-sync emit helper (conversation_mapping_t).
 *
 * Mirrors the pd_session_build_event helper in sockproxy_pd.c but for
 * conversation_mapping_t (synced state #2 — PRD table). All emit call
 * sites live AFTER pthread_rwlock_unlock(&ent->val.conv_lock) — never
 * nested inside the wrlock. Service-key resolution walks proxy_struct
 * under PROXY_RDLOCK (Pri-1); safe because conv_lock (Pri-3) has been
 * released by then.
 *
 * Returns 1 on emit-ready, 0 on resolution miss (caller MUST not emit).
 * ========================================================================= */

static int
conv_build_sync_event(proxy_sync_event_t *ev,
                      const proxy_map_ent_t *ent,
                      int kind,
                      const char *conv_id,
                      int ep_idx,
                      uint64_t created_ts, uint64_t last_access_ts,
                      uint32_t request_count)
{
  uint32_t xip;

  if (!ev || !ent || !conv_id || conv_id[0] == '\0')
    return 0;

  memset(ev, 0, sizeof(*ev));
  ev->kind           = kind;
  ev->prefill_ep_idx = -1;
  ev->decode_ep_idx  = -1;
  ev->ep_idx         = ep_idx;
  ev->created_ts     = created_ts;
  ev->last_access_ts = last_access_ts;
  ev->request_count  = request_count;

  strncpy(ev->conv_id, conv_id, sizeof(ev->conv_id) - 1);
  ev->conv_id[sizeof(ev->conv_id) - 1] = '\0';

  /* No further locking needed: caller passes ent by-pointer; ent's lifetime
   * is bounded by proxy_struct itself which we are not removing. */
  xip = ent->key.xip;
  snprintf(ev->service_key, sizeof(ev->service_key), "%u.%u.%u.%u:%u:%u",
           (xip >> 24) & 0xFF, (xip >> 16) & 0xFF,
           (xip >> 8) & 0xFF,  xip & 0xFF,
           (unsigned)ent->key.xport,
           (unsigned)ent->key.protocol);
  return 1;
}

// Session hash and server selection
uint32_t
session_key_hash(const char *session_key)
{
  uint32_t hash = 5381;
  for (int i = 0; session_key[i]; i++) {
    hash = ((hash << 5) + hash) + session_key[i];
  }
  return hash;
}

/* proxy_setup_ep_connect moved to sockproxy_conn.c */

// P0.3: Find existing conversation mapping
static int __attribute__((unused))
lookup_conversation_endpoint(proxy_map_ent_t *ent, 
                              const char *conv_id,
                              int *ep_idx,
                              const proxy_epval_t *epv)
{
  conversation_mapping_t *mapping = NULL;
  time_t now = time(NULL);
  uint64_t want_tag;
  char hkey[CONV_POOL_KEY_MAX];
  int found = 0;
  
  if (!conv_id || conv_id[0] == '\0') {
    return -1;
  }

  want_tag = conv_pool_tag_of_key(epv ? epv->ephash_key : NULL);
  conv_pool_make_key(hkey, sizeof(hkey), want_tag, conv_id);
  
  // CRITICAL-2 FIX: Use WRITE lock since we modify mapping fields
  pthread_rwlock_wrlock(&ent->val.conv_lock);
  /* Keyed by (pool, conv_id): another pool's binding for the same
   * conversation id lives in its own row and is invisible here. */
  HASH_FIND_STR(ent->val.conv_map, hkey, mapping);

  if (mapping && !conv_pool_tag_matches(mapping->pool_tag, want_tag)) {
    mapping = NULL;
  }

  if (mapping) {
    *ep_idx = mapping->ep_idx;
    mapping->last_access_ts = now;        // Safe under WRITE lock
    mapping->request_count++;             // Safe under WRITE lock
    found = 1;

    // METRICS: Track conversation hit (TIER 1, Metric #2)
    atomic_fetch_add(&global_stats.conversation_hits, 1);
  } else {
    // METRICS: Track conversation miss (TIER 1, Metric #2)
    atomic_fetch_add(&global_stats.conversation_misses, 1);
  }

  pthread_rwlock_unlock(&ent->val.conv_lock);
  return found ? 0 : -1;
}

// P0.3: Get conversation mapping with full metadata (for smart validation)
conversation_mapping_t*
get_conversation_mapping(proxy_map_ent_t *ent, const char *conv_id,
                         const proxy_epval_t *epv)
{
  conversation_mapping_t *mapping = NULL;
  uint64_t want_tag;
  char hkey[CONV_POOL_KEY_MAX];
  
  if (!conv_id || conv_id[0] == '\0') {
    return NULL;
  }

  want_tag = conv_pool_tag_of_key(epv ? epv->ephash_key : NULL);
  conv_pool_make_key(hkey, sizeof(hkey), want_tag, conv_id);
  
  pthread_rwlock_rdlock(&ent->val.conv_lock);
  /* Keyed by (pool, conv_id): this pool sees only its OWN binding for the
   * conversation, so it neither consumes nor evicts another pool's row. The
   * tag check below is belt-and-braces against a key collision. */
  HASH_FIND_STR(ent->val.conv_map, hkey, mapping);
  if (mapping && !conv_pool_tag_matches(mapping->pool_tag, want_tag)) {
    mapping = NULL;
  }
  pthread_rwlock_unlock(&ent->val.conv_lock);
  
  return mapping;
}

// P0.3: Update conversation validation state (after GPU check)
static void __attribute__((unused))
update_conversation_validation(proxy_map_ent_t *ent,
                                const char *conv_id,
                                uint64_t metrics_version,
                                uint8_t is_healthy,
                                const proxy_epval_t *epv)
{
  conversation_mapping_t *mapping = NULL;
  uint64_t want_tag;
  char hkey[CONV_POOL_KEY_MAX];
  
  if (!conv_id || conv_id[0] == '\0') {
    return;
  }

  want_tag = conv_pool_tag_of_key(epv ? epv->ephash_key : NULL);
  conv_pool_make_key(hkey, sizeof(hkey), want_tag, conv_id);
  
  pthread_rwlock_wrlock(&ent->val.conv_lock);
  HASH_FIND_STR(ent->val.conv_map, hkey, mapping);
  
  /* Health validated against this pool says nothing about another pool's
   * endpoint of the same index. */
  if (mapping && !conv_pool_tag_matches(mapping->pool_tag, want_tag)) {
    mapping = NULL;
  }

  if (mapping) {
    mapping->cached_metrics_version = metrics_version;
    mapping->validated_healthy = is_healthy;
    mapping->last_access_ts = time(NULL);
  }
  
  pthread_rwlock_unlock(&ent->val.conv_lock);
}

// P0.3: Store new conversation mapping
int 
store_conversation_endpoint(proxy_map_ent_t *ent,
                            const char *conv_id,
                            int ep_idx,
                            const proxy_epval_t *epv)
{
  conversation_mapping_t *mapping;
  conversation_mapping_t *existing = NULL;
  time_t now = time(NULL);
  uint64_t pool_tag;
  char hkey[CONV_POOL_KEY_MAX];
  
  if (!conv_id || conv_id[0] == '\0') {
    return -1;
  }

  /* An index stored without its pool can never be applied again (every
   * lookup fails closed), so refuse the store outright rather than filling
   * the table with dead rows. */
  pool_tag = conv_pool_tag_of_key(epv ? epv->ephash_key : NULL);
  if (pool_tag == CONV_POOL_TAG_UNKNOWN) {
    return -1;
  }
  conv_pool_make_key(hkey, sizeof(hkey), pool_tag, conv_id);
  
  pthread_rwlock_wrlock(&ent->val.conv_lock);
  
  /* Keyed by (pool, conv_id): "already exists" means THIS pool already bound
   * this conversation. Another pool's row for the same id is a different key
   * and is left untouched. */
  HASH_FIND_STR(ent->val.conv_map, hkey, existing);
  
  if (existing) {
    /* capture state under wrlock for emit-after-unlock. */
    uint64_t emit_created_ts    = existing->created_ts;
    uint64_t emit_last_access   = existing->last_access_ts;
    uint32_t emit_request_count = existing->request_count;

    // Update existing mapping instead of creating duplicate
    existing->ep_idx = ep_idx;
    /* Re-stamp: this conv_id is being (re-)bound to THIS pool, so the row's
     * owner changes with the index it carries. The two must move together. */
    existing->pool_tag = pool_tag;
    existing->last_access_ts = now;
    existing->request_count++;
    existing->cached_metrics_version = 0;  // Reset validation state
    existing->validated_healthy = 0;
    /* re-capture incremented value for emit */
    emit_request_count = existing->request_count;
    emit_last_access   = existing->last_access_ts;

    pthread_rwlock_unlock(&ent->val.conv_lock);
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[CONV_UPDATE] Updated existing mapping '%s' → endpoint[%d] (request_count=%u)",
              conv_id, ep_idx, existing->request_count);
#endif
    /* EMIT SITE #1 (sockproxy_ep.c) [PHASE_70_EMIT_EP_001] — conversation UPDATE.
     * Emit-after-unlock: conv_lock released by the line above. */
    {
      proxy_sync_event_t _ev70;
      if (conv_build_sync_event(&_ev70, ent, SYNC_CONV_UPDATE, conv_id, ep_idx,
                                emit_created_ts, emit_last_access, emit_request_count))
        llb_sockproxy_emit_sync_event(&_ev70);
    }
    return 0;
  }

  // Create new mapping
  mapping = calloc(1, sizeof(*mapping));
  if (!mapping) {
    pthread_rwlock_unlock(&ent->val.conv_lock);
    return -1;
  }

  strncpy(mapping->conv_id, conv_id, sizeof(mapping->conv_id)-1);
  mapping->conv_id[sizeof(mapping->conv_id)-1] = '\0';
  memcpy(mapping->hkey, hkey, sizeof(mapping->hkey));
  mapping->ep_idx = ep_idx;
  mapping->pool_tag = pool_tag;
  mapping->created_ts = now;
  mapping->last_access_ts = now;
  mapping->request_count = 1;

  // Initialize smart validation state
  mapping->cached_metrics_version = 0;  // Will be set on first validation
  mapping->validated_healthy = 0;       // Not yet validated

  HASH_ADD_STR(ent->val.conv_map, hkey, mapping);
  /* capture state under wrlock for emit-after-unlock. */
  {
    uint64_t emit_created_ts    = mapping->created_ts;
    uint64_t emit_last_access   = mapping->last_access_ts;
    uint32_t emit_request_count = mapping->request_count;
    int      emit_ep_idx        = mapping->ep_idx;
    pthread_rwlock_unlock(&ent->val.conv_lock);

#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_debug("[CONV_NEW] Created new mapping '%s' → endpoint[%d]", conv_id, ep_idx);
#endif

    /* EMIT SITE #2 (sockproxy_ep.c) [PHASE_70_EMIT_EP_002] — conversation CREATE.
     * Emit-after-unlock: conv_lock released by the line above. */
    {
      proxy_sync_event_t _ev70;
      if (conv_build_sync_event(&_ev70, ent, SYNC_CONV_CREATE, conv_id, emit_ep_idx,
                                emit_created_ts, emit_last_access, emit_request_count))
        llb_sockproxy_emit_sync_event(&_ev70);
    }
  }

  return 0;
}

// Helper function to strip port from hostname for endpoint lookup
// Example: "example.com:9090" → "example.com"
//          "example.com" → "example.com" (unchanged)
//          "[2001:db8::1]:8080" → "[2001:db8::1]" (IPv6)
void
strip_port_from_hostname(const char *host_with_port, char *host_only, size_t host_only_size)
{
  if (!host_with_port || !host_only || host_only_size == 0) return;
  
  // Find the last colon (IPv6 addresses may have multiple colons)
  const char *port_start = strrchr(host_with_port, ':');
  
  if (port_start) {
    // Check if this is an IPv6 address (contains ']' after last ':')
    const char *bracket = strchr(port_start, ']');
    if (bracket) {
      // IPv6 with port: [2001:db8::1]:8080 - keep everything including bracket
      size_t len = bracket - host_with_port + 1;
      if (len < host_only_size) {
        strncpy(host_only, host_with_port, len);
        host_only[len] = '\0';
      } else {
        strncpy(host_only, host_with_port, host_only_size - 1);
        host_only[host_only_size - 1] = '\0';
      }
    } else {
      // Regular hostname with port - strip the :port part
      size_t len = port_start - host_with_port;
      if (len < host_only_size) {
        strncpy(host_only, host_with_port, len);
        host_only[len] = '\0';
      } else {
        strncpy(host_only, host_with_port, host_only_size - 1);
        host_only[host_only_size - 1] = '\0';
      }
    }
  } else {
    // No port - copy as-is
    strncpy(host_only, host_with_port, host_only_size - 1);
    host_only[host_only_size - 1] = '\0';
  }
}

/* ---- Endpoint Picker (EPP) request stage ---------------------------------
 * Runs after the capacity gate and before the rule's own selector. First
 * pass: the whole buffered request goes to Go and the client parks. Second
 * pass (the owner worker's re-drive after the decision landed): the
 * decision is taken out of the side table and routed on. Returns
 * EPP_STAGE_LADDER to go on with the rule's selector (FailOpen, or no
 * candidate applied yet), EPP_STAGE_PARKED to park, EPP_STAGE_ERR when the
 * request was answered here (lb_err_body_sent) and the fd should close. */
enum { EPP_STAGE_LADDER = 0, EPP_STAGE_PARKED = 1, EPP_STAGE_ERR = -1 };

/* Grace the reaper gives Go past the rule's deadline before it answers
 * 503 itself and ends the connection. */
#define EPP_REAP_GRACE_NS (2ULL * 1000000000ULL)

static size_t
epp_head_len(const uint8_t *buf, size_t len)
{
  const uint8_t *p;
  if (!buf || len < 4) return 0;
  p = memmem(buf, len, "\r\n\r\n", 4);
  return p ? (size_t)(p - buf) + 4 : 0;
}

/* "ip:port,ip:port" of the endpoints this proxy would accept right now:
 * configured, not marked down, healthy by the local prober / breaker. */
static int
epp_subset_build(proxy_epval_t *tepval, char *out, size_t cap)
{
  size_t off = 0;
  for (int i = 0; i < tepval->n_eps && i < MAX_PROXY_EP; i++) {
    struct in_addr a;
    char ip[INET_ADDRSTRLEN];
    int n;
    if (tepval->eps[i].inv) continue;
    if (!is_endpoint_healthy(tepval, i)) continue;
    a.s_addr = tepval->eps[i].xip;
    if (!inet_ntop(AF_INET, &a, ip, sizeof(ip))) continue;
    n = snprintf(out + off, cap - off, "%s%s:%u", off ? "," : "", ip,
                 (unsigned)ntohs(tepval->eps[i].xport));
    if (n < 0 || (size_t)n >= cap - off) break;
    off += (size_t)n;
  }
  return (int)off;
}

static int
epp_fail(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, int status,
         const char *code, const char *detail)
{
  /* The request-phase outcome, when C decides it (Go counts the decisions
   * it received: immediate, error). "epp_unavailable" before a stream id
   * is a refused submit; after one it is Go's error, counted there. */
  if (!strcmp(code, "epp_no_endpoint"))
    llb_epp_metric_outcome((char *)"no_endpoint");
  else if (!strcmp(code, "epp_body_too_large"))
    llb_epp_metric_outcome((char *)"body_too_large");
  else if (!strcmp(code, "epp_unavailable") && pfe->epp_sid == 0)
    llb_epp_metric_outcome((char *)"refused");
  if (tepval->epp_mode == EPP_MODE_FAIL_OPEN) {
    log_info("[EPP] fd=%d sid=%llu %s (%s): FailOpen - the rule's own selector decides",
             pfe->fd, (unsigned long long)pfe->epp_sid, code, detail ? detail : "");
    return EPP_STAGE_LADDER;
  }
  epp_send_error(pfe, status, code, detail);
  return EPP_STAGE_ERR;
}

static int
epp_stage(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, epp_pending_t **out)
{
  uint64_t gen = atomic_load_explicit(&pfe->gen, memory_order_acquire);

  if (pfe->epp_decided) {
    /* A decided stream id on entry: either the SAME request re-entering
     * the setup (a re-gate, a connect completion) — its decision was
     * applied, go on with the selector — or the previous request of this
     * keep-alive connection, whose response ended (reported) before the
     * client sent this one: close its EPP bookkeeping and start fresh. */
    if (!pfe->epp_reported)
      return EPP_STAGE_LADDER;
    epp_request_end(pfe);
  }

  if (pfe->epp_sid != 0) {
    /* The re-drive after a wake: the decision should be in the table. A
     * wake for another reason while the EPP is still deciding parks again. */
    epp_pending_t *p = epp_pending_take(pfe->epp_sid, pfe->fd, gen);
    const struct epp_result *r;
    int rc;

    if (!p) {
      log_debug("[EPP] fd=%d sid=%llu woken without a decision - parked again",
                pfe->fd, (unsigned long long)pfe->epp_sid);
      return EPP_STAGE_PARKED;
    }
    pfe->epp_decided = 1;
    pfe->epp_deadline_ns = 0;
    r = epp_pending_result(p);
    switch (r->status) {
    case EPP_RES_OK:
      log_info("[EPP] fd=%d sid=%llu decision: %d candidate(s)%s%s%s%s, body %s",
               pfe->fd, (unsigned long long)pfe->epp_sid, r->ncands,
               r->ncands > 0 ? " [" : "", r->ncands > 0 ? r->cands[0] : "",
               r->ncands > 1 ? ", ..." : "", r->ncands > 0 ? "]" : "",
               r->new_body_len > 0 ? "rewritten" : "unchanged");
      /* The caller applies the mutations and pins a candidate (epp_pin). */
      *out = p;
      return EPP_STAGE_LADDER;
    case EPP_RES_IMMEDIATE:
      epp_send_immediate(pfe, r);
      rc = EPP_STAGE_ERR;
      break;
    default:
      rc = epp_fail(pfe, tepval, 503, "epp_unavailable",
                    "the endpoint picker did not answer");
      break;
    }
    epp_pending_free(p);
    return rc;
  }

  /* First pass. The EPP decides on the complete request (decision D5): a
   * request whose body is not wholly buffered here cannot be submitted. */
  {
    size_t head = epp_head_len(pfe->rcvbuf, pfe->rcv_off);
    size_t body_len;
    char subset[MAX_PROXY_EP * 24];
    int subset_len;
    uint64_t sid;

    if (head == 0)
      return epp_fail(pfe, tepval, 400, "epp_bad_request", "request head not found");
    body_len = pfe->rcv_off - head;
    if (!pfe->http_body_complete || body_len < pfe->http_content_length)
      return epp_fail(pfe, tepval, 413, "epp_body_too_large",
                      "the request body exceeds what the endpoint picker path buffers");
    subset_len = epp_subset_build(tepval, subset, sizeof(subset));
    sid = llb_epp_submit(tepval->epp_svc_id, proxy_struct->ns, pfe->fd, gen,
                         (char *)pfe->rcvbuf, (int)head,
                         (char *)pfe->rcvbuf + head, (int)body_len,
                         subset, subset_len);
    if (sid == 0)
      return epp_fail(pfe, tepval, 503, "epp_unavailable",
                      "the endpoint picker refused the request");
    pfe->epp_sid = sid;
    pfe->epp_decided = 0;
    pfe->epp_pinned = 0;
    pfe->epp_reported = 0;
    pfe->epp_deadline_ns = epp_now_ns() +
        (uint64_t)tepval->epp_timeout_ms * 1000000ULL + EPP_REAP_GRACE_NS;
    pfe->park_start_ts = epp_now_ns();
    log_debug("[EPP] fd=%d sid=%llu submitted (head %zu, body %zu, subset %d bytes) - parked",
              pfe->fd, (unsigned long long)sid, head, body_len, subset_len);
    return EPP_STAGE_PARKED;
  }
}

/* One "name: value\r\n" or "name\r\n" line out of an ABI header list. */
static int
epp_next_line(const char **p, const char *end, char *name, size_t ncap,
              char *value, size_t vcap)
{
  const char *line = *p, *eol, *colon;
  size_t n;
  if (line >= end) return 0;
  eol = memchr(line, '\n', (size_t)(end - line));
  *p = eol ? eol + 1 : end;
  if (!eol) eol = end;
  if (eol > line && eol[-1] == '\r') eol--;
  colon = memchr(line, ':', (size_t)(eol - line));
  n = (size_t)((colon ? colon : eol) - line);
  if (n == 0 || n >= ncap) return -1;
  memcpy(name, line, n);
  name[n] = '\0';
  value[0] = '\0';
  if (colon && value) {
    const char *v = colon + 1;
    while (v < eol && *v == ' ') v++;
    n = (size_t)(eol - v);
    if (n >= vcap) return -1;
    memcpy(value, v, n);
    value[n] = '\0';
  }
  return 1;
}

/* Apply the EPP's request mutations to the buffered request: header
 * removals, header sets, then the replaced body with its Content-Length.
 * -1 when the request cannot carry them (no room, malformed). */
static int
epp_apply_mutations(proxy_fd_ent_t *pfe, const struct epp_result *r)
{
  size_t len = pfe->rcv_off;
  char name[L7_HDR_NAME_MAX], value[L7_HDR_VALUE_MAX];
  const char *p, *end;
  int rc;

  p = r->hdr_del; end = p ? p + r->hdr_del_len : NULL;
  while (p && (rc = epp_next_line(&p, end, name, sizeof(name), value, sizeof(value))) != 0) {
    if (rc < 0) continue;
    if (sp_h1_req_header_remove(pfe->rcvbuf, &len, name) != 0)
      return -1;
  }
  p = r->hdr_set; end = p ? p + r->hdr_set_len : NULL;
  while (p && (rc = epp_next_line(&p, end, name, sizeof(name), value, sizeof(value))) != 0) {
    if (rc < 0) {
      log_warn("[EPP] fd=%d header mutation too long for the data plane; skipped", pfe->fd);
      continue;
    }
    if (sp_h1_req_header_set(pfe->rcvbuf, &len, SP_SOCK_MSG_LEN, name, value) != 0)
      return -1;
  }
  if (r->new_body_len > 0 && r->new_body) {
    size_t head = epp_head_len(pfe->rcvbuf, len);
    size_t n = (size_t)r->new_body_len;
    char cl[24];
    if (head == 0 || head + n > SP_SOCK_MSG_LEN)
      return -1;
    memcpy(pfe->rcvbuf + head, r->new_body, n);
    len = head + n;
    pfe->http_content_length = n;
    snprintf(cl, sizeof(cl), "%zu", n);
    if (pd_update_content_length(pfe->rcvbuf, &len, SP_SOCK_MSG_LEN, n) != 0 &&
        sp_h1_req_header_set(pfe->rcvbuf, &len, SP_SOCK_MSG_LEN, "Content-Length", cl) != 0)
      return -1;
  }
  pfe->rcv_off = len;
  pfe_rcv_note(pfe);
  return 0;
}

/* "ip:port" -> index in tepval->eps[], or -1 when the EPP named an
 * endpoint this rule does not have (decision D7). */
static int
epp_resolve_idx(proxy_epval_t *tepval, const char *cand)
{
  char ip[INET_ADDRSTRLEN];
  const char *colon = strrchr(cand, ':');
  struct in_addr a;
  uint16_t port;
  size_t n;

  if (!colon || colon == cand) return -1;
  n = (size_t)(colon - cand);
  if (n >= sizeof(ip)) return -1;
  memcpy(ip, cand, n);
  ip[n] = '\0';
  if (inet_pton(AF_INET, ip, &a) != 1) return -1;
  port = htons((uint16_t)atoi(colon + 1));
  for (int i = 0; i < tepval->n_eps && i < MAX_PROXY_EP; i++) {
    if (ep_health_addr_matches(tepval->eps[i].xip, tepval->eps[i].xport, a.s_addr, port))
      return i;
  }
  return -1;
}

/* Why a candidate the rule does have cannot take the request now, NULL
 * when it can (configured, not disabled by the controller, healthy by the
 * prober and the breaker). */
static const char *
epp_cand_rejected(proxy_epval_t *tepval, int i)
{
  if (tepval->eps[i].inv) return "down";
  if (PD_CTRL_STATE(atomic_load(&tepval->pd_ctrl_ep[i])) == PD_CTRL_ST_DISABLED)
    return "disabled";
  if (!is_endpoint_healthy(tepval, i)) return "unhealthy";
  return NULL;
}

enum { EPP_PIN_LADDER = 0, EPP_PIN_OK = 1, EPP_PIN_ERR = -1 };

/* Route on the EPP's decision: apply its mutations, then take its
 * candidates in order — each must be an endpoint of this rule, pass the
 * local checks and the capacity gate, and accept the connection; a
 * candidate that fails any of these is skipped for the next. EPP_PIN_OK:
 * *sel and ep_sel->ep_cfds[0] are set, the load unit is held as the
 * single-role KV path holds it. Otherwise the failure mode decides:
 * EPP_PIN_LADDER (FailOpen) or EPP_PIN_ERR (answered, close). */
static int
epp_pin(proxy_fd_ent_t *pfe, proxy_epval_t *tepval, const struct epp_result *r,
        proxy_ep_sel_t *ep_sel, void *ssl_ctx, void **ssl,
        const void *pp2hdr, int pp2len, int *sel)
{
  if (epp_apply_mutations(pfe, r) != 0) {
    int frc = epp_fail(pfe, tepval, 413, "epp_body_too_large",
                       "the endpoint picker's request mutation does not fit the request buffer");
    return frc == EPP_STAGE_LADDER ? EPP_PIN_LADDER : EPP_PIN_ERR;
  }
  if (r->ncands == 0) {
    int frc = epp_fail(pfe, tepval, 503, "epp_no_endpoint",
                       "the endpoint picker named no endpoint");
    return frc == EPP_STAGE_LADDER ? EPP_PIN_LADDER : EPP_PIN_ERR;
  }
  for (int c = 0; c < r->ncands; c++) {
    int idx = epp_resolve_idx(tepval, r->cands[c]);
    const char *why;
    int fd;

    if (idx < 0) {
      log_info("[EPP] fd=%d sid=%llu candidate %s: not an endpoint of this rule - skipped",
               pfe->fd, (unsigned long long)pfe->epp_sid, r->cands[c]);
      llb_epp_metric_rejected((char *)"unknown");
      continue;
    }
    why = epp_cand_rejected(tepval, idx);
    if (why) {
      log_info("[EPP] fd=%d sid=%llu candidate %s (ep%d): %s - skipped",
               pfe->fd, (unsigned long long)pfe->epp_sid, r->cands[c], idx, why);
      llb_epp_metric_rejected((char *)why);
      continue;
    }
    /* The endpoint's capacity ceiling, taken for this endpoint only: a
     * unit that is not there sends the request to the next candidate, not
     * to an endpoint the EPP did not name. */
    if (tepval->ai_gw_mode && pfe->fc.state == FC_P_EXECUTING &&
        pfe->fc.ep[FC_ROLE_PREFILL] < 0 && pfe->fc.ep[FC_ROLE_DECODE] < 0 &&
        fc_ep_acquire(&tepval->fc, &pfe->fc, idx, FC_ROLE_NORMAL) == FC_SHED) {
      log_info("[EPP] fd=%d sid=%llu candidate %s (ep%d): at capacity - skipped",
               pfe->fd, (unsigned long long)pfe->epp_sid, r->cands[c], idx);
      llb_epp_metric_rejected((char *)"capacity");
      continue;
    }
    fd = proxy_setup_ep_connect(tepval->eps[idx].xip, tepval->eps[idx].xport,
                                tepval->eps[idx].protocol, ssl_ctx, ssl, pfe,
                                pp2hdr, pp2len);
    if (fd < 0) {
      circuit_breaker_record_failure(tepval, idx);
      log_info("[EPP] fd=%d sid=%llu candidate %s (ep%d): connect failed - next",
               pfe->fd, (unsigned long long)pfe->epp_sid, r->cands[c], idx);
      llb_epp_metric_rejected((char *)"connect");
      continue;
    }
    /* Load unit, the single-role KV shape: one active_conns unit held
     * on the endpoint until the connect-failure release or pd_cleanup
     * claims it (kv_sr_load_held, single owner). A keep-alive connection
     * may still hold the previous request's unit: release it first. */
    if (__atomic_exchange_n(&pfe->kv_sr_load_held, 0, __ATOMIC_ACQ_REL)) {
      int prev = pfe->kv_sr_ep_idx;
      if (prev >= 0 && prev < tepval->n_eps) {
        uint32_t cur = atomic_load(&tepval->pd_ep_loads[prev].active_conns);
        if (cur > 0) atomic_fetch_sub(&tepval->pd_ep_loads[prev].active_conns, 1);
      }
    }
    atomic_fetch_add(&tepval->pd_ep_loads[idx].active_conns, 1);
    pfe->kv_sr_load_held = 1;
    pfe->kv_sr_ep_idx = idx;
    if (!pfe->epv) sp_pool_hold(&pfe->epv, tepval);
#ifdef HAVE_DP_GPU_ROUTING
    /* CHWBL/WRR_HASH charge their bounded-load unit inside selection and
     * teardown gives it back by ep_num (proxy_release_fd_ctx). A candidate
     * pinned here never went through selection, so take the unit now —
     * the same pairing the mid-cycle failover re-apply keeps — or the
     * release steals a unit another connection holds (underflow at 0)
     * and a FailOpen fallback selects on a load lower than the truth. */
    chwbl_inc_runtime(tepval, idx);
#endif /* HAVE_DP_GPU_ROUTING */
    ep_sel->ep_cfds[0].ep_cfd = fd;
    ep_sel->ep_cfds[0].connect_pending = 0;
    *sel = idx;
    /* On a pd_disagg rule the EPP's pick is served plainly: the EPP (and the
     * decode pod's routing sidecar) orchestrate the prefill leg, so the
     * gateway's own P/D machine must not rewrite this request. Only a
     * FailOpen ladder fall-through (no pin) reaches the P/D ladder. */
    pfe->epp_pinned = 1;
    log_info("[EPP] fd=%d sid=%llu -> %s (ep%d, candidate %d of %d)",
             pfe->fd, (unsigned long long)pfe->epp_sid, r->cands[c], idx, c + 1, r->ncands);
    llb_epp_metric_outcome((char *)"ok");
    return EPP_PIN_OK;
  }
  {
    int frc = epp_fail(pfe, tepval, 503, "epp_no_endpoint",
                       "no endpoint named by the endpoint picker is usable");
    return frc == EPP_STAGE_LADDER ? EPP_PIN_LADDER : EPP_PIN_ERR;
  }
}

/* The model a request routes by, with or without a Host:
 *   0. the admission gate's body-first resolution. On enforcing services this
 *      is the model authorization was checked against; routing by anything
 *      else re-opens the authorize-A-serve-B split the gate's conflict rule
 *      closes.
 *   1. the X-Model header (fast path, set during header parsing)
 *   2. the JSON body "model" field (extract_llm_prefix)
 *   3. "" (wildcard, backward compatible)
 * The same value llb_ai_validate_key checks AllowedModels against. */
static const char *
sp_route_model(const proxy_fd_ent_t *pfe)
{
  if (pfe && pfe->effective_model[0] != '\0') {
    return pfe->effective_model;
  } else if (pfe && pfe->x_model_header[0] != '\0') {
    return pfe->x_model_header;
  } else if (pfe && pfe->prefix_key.model[0] != '\0') {
    return pfe->prefix_key.model;
  }
  return "";
}

_Static_assert(MAX_PROXY_EP == RADIX_MAX_EP,
               "a radix endpoint mask covers every endpoint of a pool");

void
sp_radix_gather(proxy_fd_ent_t *pfe, proxy_epval_t *pool,
                const proxy_map_ent_t *node, int selector_pick, int pinned,
                int at_keepalive, radix_route_in_t *in, uint32_t *inflight)
{
  int n = pool->n_eps < MAX_PROXY_EP ? pool->n_eps : MAX_PROXY_EP;
  const char *model = sp_route_model(pfe);

  memset(in, 0, sizeof(*in));
  in->pool_id = pool;
  in->n_eps = (unsigned)(n > 0 ? n : 0);
  in->eligible = sp_radix_eligible(pfe, pool, n, inflight);
  in->inflight = inflight;
  /* creq_on_message_begin read it when this request began: an answer to an
   * earlier request was still owed (a pipelining client) */
  in->pipelined = pfe->rid_prev_owed ? 1 : 0;
  in->route_subset = sp_route_subset(pfe, pool) ? 1 : 0;
  in->pinned = pinned ? 1 : 0;
  in->sticky_select = pool->select == PROXY_SEL_STICKY ? 1 : 0;
  in->ai_gw_mode = pool->ai_gw_mode ? 1 : 0;
  in->fc_active = fc_active(&pool->fc) ? 1 : 0;
  in->chunked = (pfe->json_guard_active && pfe->json_guard_chunked) ? 1 : 0;
  in->over_inspect = (pfe->json_stream_route_pending ||
                      pfe->http_content_length > SP_JSON_INSPECT_MAX) ? 1 : 0;
  if (pfe->rcvbuf && pfe->body_len && pfe->body_off + pfe->body_len <= pfe->rcv_off) {
    in->body = (const char *)pfe->rcvbuf + pfe->body_off;
    in->body_len = pfe->body_len;
  }
  in->salt_invalid = pfe->prefix_key.cache_salt_invalid ? 1 : 0;
  in->not_chat = pfe->is_chat ? 0 : 1;
  if (pfe->prefix_key.flags & PREFIX_HAS_CACHE_SALT) {
    in->salt = pfe->prefix_key.cache_salt;
    in->salt_len = strnlen(pfe->prefix_key.cache_salt, sizeof(pfe->prefix_key.cache_salt));
  }
  in->model = model;
  in->model_len = strlen(model);
  if (pfe->tenant_id[0]) {
    in->tenant = pfe->tenant_id;
    in->tenant_len = strnlen(pfe->tenant_id, sizeof(pfe->tenant_id));
  }
  in->selector_pick = selector_pick;
  in->now = radix_now();
  in->decided = &pfe->radix_decided;
  /* Selection applies the session overlay, an EPP pin and a route subset
   * before radix; none of them is resolved where the keep-alive leg is
   * decided, so a pool that can have one keeps its leg, as today. */
  if (at_keepalive)
    in->gates_unknown = (pool->session_header_enabled || pool->select == PROXY_SEL_STICKY ||
                         pool->epp_mode != EPP_MODE_OFF || pool->mcp_stateless ||
                         pfe->mcp_route_active || (node && l7_policy_on(node))) ? 1 : 0;
}

int
sp_radix_keepalive_moves(proxy_fd_ent_t *pfe, const proxy_map_ent_t *node)
{
  proxy_epval_t *pool = pfe ? (proxy_epval_t *)pfe->epv : NULL;
  radix_pool_t *rpool = sp_radix_active(pool);
  radix_route_in_t in;
  uint32_t inflight[MAX_PROXY_EP];

  if (!rpool || pool->pd_disagg_enabled || pfe->ep_num < 0)
    return 0;
  sp_radix_gather(pfe, pool, node, pfe->ep_num, 0, 1, &in, inflight);
  return radix_route_keepalive(rpool, &pfe->radix_req, &in, pfe->ep_num, NULL);
}

/* HTTP/1.1 keep-alive: 1 when the request framed on a kept leg is routed to a
 * pool other than the leg's, or to none, by the lookup a first request takes
 * on a listener without an L7 policy (proxy_setup_ep__: the request's Host,
 * path and model). The leg is then released and the request selected as a
 * first request is, which answers it there when it reaches no rule. 0 on a
 * listener with an L7 policy, whose FORWARD always goes to the listener's
 * pool (ka_l7_action decides those), and when the request is routed to the
 * leg's own pool. Nothing is written or counted here. Declared in
 * sockproxy_http.c, its one caller. */
int
sp_route_keepalive_moves(proxy_fd_ent_t *pfe, proxy_map_ent_t *node)
{
  proxy_epval_t *pool = NULL;
  const char *model;

  if (!pfe || !node || l7_policy_on(node))
    return 0;
  model = sp_route_model(pfe);
  if (!pfe->http_hvok) {
    if (sp_route_hostless(node, model, &pool) == SP_HOSTLESS_REFUSE)
      return 1;
  } else {
    char host_only[256];

    strip_port_from_hostname(pfe->host_url, host_only, sizeof(host_only));
    pool = find_endpoint_lpm(node, host_only,
                             pfe->http_path_ok ? pfe->request_path : "/", model);
  }
  return pool != (proxy_epval_t *)pfe->epv;
}

int sp_h1_dispatch_rule(proxy_fd_ent_t *pfe, proxy_epval_t *pool);   /* sockproxy_http.c */
int
proxy_setup_ep__(uint32_t xip, uint16_t xport, uint8_t protocol,
                 const char *host_str,
                 const char *request_path,  // P6: NEW PARAMETER for path-based routing
                 const char *conv_id,  // P0.3: NEW PARAMETER for conversation ID
                 uint64_t prefix_hash, // P1.3: NEW PARAMETER for CHWBL routing
                 const char *custom_session_header,  // NEW: Custom session header value
                 proxy_ep_sel_t *ep_sel,
                 proxy_epval_t **epv, int *seltype, uint32_t *rid,
                 void *ssl_ctx, void **ssl, uint32_t client_ip,
                 proxy_fd_ent_t *pfe,  // NEW: For tracing context
                 const void *pp2hdr, int pp2len)  // PROXY protocol v2 header (L7 fullproxy)
{
  int sel = 0;
  if (pfe) pfe->mcp_route_active=0;
  uint32_t epip;
  uint16_t epport;
  uint8_t epprotocol;
  proxy_ent_t ent = { 0 };
  struct proxy_epval *tepval;
  proxy_map_ent_t *node = proxy_struct->head;
  proxy_map_ent_t *found_ent = NULL;  // Track found entry for catalog_id
  (void)found_ent;  // Suppress unused warning

#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[CATALOG_ENTRY] proxy_setup_ep__ called: xip=%08x xport=%04x pfe=%p", xip, xport, pfe);
#endif
#endif

  ent.xip = xip;
  ent.xport = xport;
  ent.protocol = protocol;
  
#ifdef HAVE_HTTP_TRACE
  // Note: catalog_id will be loaded after finding the proxy entry
#endif

  while (node) {   
    if (cmp_proxy_ent(&node->key, &ent)) {
      found_ent = node;  // Save for catalog_id lookup
      if (pfe && node->val.ephash == NULL) {
        /* A listener kept after its last rule was deleted (the rule delete
         * keeps the socket for about 2 s so a client sees an HTTP error, not
         * a refused connection, while a rule is replaced), or a connection
         * that is older than the close. Say that,
         * not "no pool for this model": the request named a model the
         * operator may well serve elsewhere, and the "model_unavailable"
         * answer sent operators to the pools instead of the rule table.
         * No backend is chosen here, so the answer names the stage every
         * no_route answer names (sockproxy_refusal_mark.h); the line is
         * part of the text, and the record stays the outage's. */
        static const char no_rule_resp[] =
            "HTTP/1.1 503 Service Unavailable\r\n"
            "X-Loxilb-Refusal-Stage: route\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n"
            "\r\n"
            "{\"error\":\"no_route\","
            "\"detail\":\"no rule on this listener (kept open after its last rule was deleted)\"}\r\n";
        sp_send_local_outage(pfe, 503, no_rule_resp, sizeof(no_rule_resp) - 1);
        log_info("[PROXY_NO_ROUTE] 503 sent: listener %s:%u has no rule (kept after delete), fd=%d",
                 inet_ntoa(*(struct in_addr *)&node->key.xip), ntohs(node->key.xport), pfe->fd);
        pfe->lb_err_body_sent = 1;
        return -1;
      }
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[CATALOG_MATCH] Found proxy entry: xip=%08x xport=%04x proxy_mode=%d", 
                xip, xport, node->val.proxy_mode);
#endif
#endif
      if (node->val.proxy_mode == PROXY_MODE_DFL) {
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
        log_debug("[CATALOG_DFLMODE] Entering PROXY_MODE_DFL block, host_str=%s request_path=%s", 
                  host_str ? host_str : "(null)", request_path ? request_path : "(null)");
#endif
#endif
        // Criterion A/C: the model, resolved once for both branches.
        const char *effective_model = sp_route_model(pfe);

        if (host_str == NULL) {
          /* No usable Host (ROUTE-01): never "the first pool" on a listener
           * whose pools name models. After ROUTE-01's fix no HTTP request
           * reaches here on such a listener; route_host_missing says one
           * did. */
          int hl = sp_route_hostless(node, effective_model, &tepval);

          if (hl != SP_HOSTLESS_FIRST) {
            atomic_fetch_add(&global_stats.route_host_missing, 1);
          }
          if (hl == SP_HOSTLESS_REFUSE && pfe) {
            char response_buf[512];
            int named = effective_model[0] != '\0';
            const char *code = named ? "model_unavailable" : "no_route";

            snprintf(response_buf, sizeof(response_buf),
                     "HTTP/1.1 503 Service Unavailable\r\n"
                     "Content-Type: application/json\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "{\"error\":\"%s\",\"model\":\"%s\","
                     "\"detail\":\"no Host, and %s\"}\r\n",
                     code, effective_model,
                     named ? "no backend pool for this model" : "no model to route by");
            sp_send_local_refusal(pfe, AI_GW_STAGE_ROUTE, 503, code,
                                  response_buf, strlen(response_buf));
            log_info("[MODEL_ROUTING] 503 sent: no Host, model='%s' names no pool on fd=%d",
                     effective_model, pfe->fd);
            pfe->lb_err_body_sent = 1;
            return -1;
          }
        } else {
          // Strip port from hostname before lookup (e.g., "example.com:9090" → "example.com")
          char host_only[256];
          strip_port_from_hostname(host_str, host_only, sizeof(host_only));

          // L7 content-routing discriminator + dispatch — the H1
          // seam. Runs AFTER the AI-GW auth/QUOTA gate (handle_on_message_complete,
          // sockproxy_http.c:4532-4593, untouched) and BEFORE the AI model
          // selection. When no L7_POLICY is attached (has_l7_policy==0, the default
          // for every AI service) l7_route_dispatch is a PURE NO-OP returning
          // L7_DISPATCH_FALLTHROUGH, so the model path below runs byte-for-byte
          // unchanged (Pitfall 5). The SAME shared helper is invoked at the
          // H2 seam (sockproxy_h2.c) — parity.
          if (node && l7_policy_on(node)) {
            proxy_epval_t *l7_tepval = NULL;
            int l7_rc = l7_route_dispatch(pfe, node, &l7_tepval);
            if (l7_rc == L7_DISPATCH_TERMINATED) {
              // REJECT / REDIRECT / no-match already emitted on the client fd.
              return -1;
            } else if (l7_rc == L7_DISPATCH_FORWARD) {
              // FORWARD: a plain pool was resolved; re-enter the existing intra-pool
              // EP-select below WITHOUT touching the AI model engine.
              tepval = l7_tepval;
              if (!tepval) {
                // FORWARD with no usable pool -> no-route (mirror the AI 503 idiom).
                if (pfe) {
                  const char *l7_no_pool_resp =
                      "HTTP/1.1 503 Service Unavailable\r\n"
                      "Content-Type: application/json\r\n"
                      "Connection: close\r\n"
                      "\r\n"
                      "{\"error\":\"no_route\","
                      "\"detail\":\"L7 FORWARD resolved no backend pool\"}\r\n";
                  sp_send_local_refusal(pfe, AI_GW_STAGE_ROUTE, 503, "no_route",
                                        l7_no_pool_resp, strlen(l7_no_pool_resp));
                  pfe->lb_err_body_sent = 1;
                }
                return -1;
              }
              goto l7_have_tepval;
            }
            // L7_DISPATCH_FALLTHROUGH (defensive: dispatch is itself a no-op when
            // has_l7_policy==0) — fall through to the unchanged AI/LPM path.
          }

          // Criterion B: find_endpoint_lpm tries model-specific pool first, then
          // wildcard pool (empty model_name).  Returns NULL only when both lookups fail.
          tepval = find_endpoint_lpm(node, host_only, request_path, effective_model);

          if (!tepval) {
            // 503 when a model was specified but no pool (specific or wildcard) was found
            if (pfe && effective_model[0] != '\0') {
              char response_buf[512];
              snprintf(response_buf, sizeof(response_buf),
                       "HTTP/1.1 503 Service Unavailable\r\n"
                       "Content-Type: application/json\r\n"
                       "Connection: close\r\n"
                       "\r\n"
                       "{\"error\":\"model_unavailable\",\"model\":\"%s\","
                       "\"detail\":\"no backend pool for this model\"}\r\n",
                       effective_model);
              sp_send_local_refusal(pfe, AI_GW_STAGE_ROUTE, 503, "model_unavailable",
                                    response_buf, strlen(response_buf));
              log_info("[MODEL_ROUTING] 503 sent for model='%s' on fd=%d",
                       effective_model, pfe->fd);
              pfe->lb_err_body_sent = 1;
              return -1;
            }
            // PB-4 FIX: When find_endpoint_lpm returns NULL (no path prefix matched,
            // no hostname-only rule, no empty-hostname rule), send 503 instead of
            // falling back to an arbitrary first hash entry.  A NULL return from
            // find_endpoint_lpm means the request path genuinely has no matching rule.
            if (pfe) {
              const char *no_route_resp =
                  "HTTP/1.1 503 Service Unavailable\r\n"
                  "Content-Type: application/json\r\n"
                  "Connection: close\r\n"
                  "\r\n"
                  "{\"error\":\"no_route\","
                  "\"detail\":\"no routing rule matched the request path\"}\r\n";
              sp_send_local_refusal(pfe, AI_GW_STAGE_ROUTE, 503, "no_route",
                                  no_route_resp, strlen(no_route_resp));
              log_info("[PROXY_NO_ROUTE] 503 sent: no prefix match for path='%s' on fd=%d",
                       request_path ? request_path : "", pfe->fd);
              pfe->lb_err_body_sent = 1;
              return -1;
            }
            // Non-HTTP path (raw TCP, no pfe): keep backward-compat fallback
            tepval = sp_pool_first(node);
            if (!tepval) {
              /* Production fix: all rules deleted for this VIP:port but listener
               * kept open.  Return HTTP 503 so callers get a clean error instead
               * of a silent connection-reset. */
              if (pfe) {
                const char *no_rule_resp =
                    "HTTP/1.1 503 Service Unavailable\r\n"
                    "Content-Type: application/json\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "{\"error\":\"no_rules\","
                    "\"detail\":\"all routing rules have been removed for this service\"}\r\n";
                sp_send_local_refusal(pfe, AI_GW_STAGE_ROUTE, 503, "no_rules",
                                    no_rule_resp, strlen(no_rule_resp));
                log_info("[PROXY_NO_RULES] 503 sent on fd=%d (empty ephash)", pfe->fd);
              } else {
                log_error("Default endpoint (ephash) is NULL!");
              }
            }
          }
        }

      l7_have_tepval:  // L7 FORWARD jumps here with a resolved plain pool
        if (tepval == NULL) {
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[CATALOG_NOTEPVAL] tepval is NULL, breaking early");
#endif
#endif
          break;
        }
        /* The pool is fixed from here on: every backend connection below is
         * this rule's, and carries the header only when the rule asks for it. */
        if (!tepval->ppv2) pp2len = 0;
        /* The connection's kind and limits follow it, before any connect. */
        if (pfe && sp_h1_dispatch_rule(pfe, tepval) != 0)
          return -1;

        /* A rule installed with no endpoints (sockproxy_no_ep.h): the
         * request it takes is answered here and goes to no other rule. No
         * admission gate, picker or selector below sees an empty pool. A
         * connection with no HTTP request (no pfe) is closed. */
        if (tepval->n_eps <= 0) {
          if (pfe) {
            char no_ep_resp[256];
            int no_ep_len = sp_no_ep_h1_text(tepval->no_ep_status, no_ep_resp,
                                             sizeof(no_ep_resp));
            if (no_ep_len > 0) {
              sp_send_local_outage(pfe,
                  (uint16_t)sp_no_ep_answer(tepval->no_ep_status).status,
                  no_ep_resp, (size_t)no_ep_len);
              pfe->lb_err_body_sent = 1;
            }
            log_info("[PROXY_NO_EP] %d sent: rule %u has no endpoints, fd=%d",
                     sp_no_ep_answer(tepval->no_ep_status).status, tepval->_id,
                     pfe->fd);
          }
          return -1;
        }
        
        /* Capacity admission, service level. The pool and its ceilings are
         * known here and no selector has run yet; a refusal is answered on
         * the client socket and ends the request before any backend byte.
         * Only AI-gateway pools take the gate, so a plain rule's dispatch
         * is byte for byte what it was. */
        if (pfe && (tepval->ai_gw_mode || tepval->mcp_stateless)) {
          int fc_rc = sp_fc_h1_gate_service(pfe, tepval);
          if (fc_rc == SP_FC_H1_QUEUED)
            return PD_SETUP_PARKED;      /* parked: the caller suspends the client */
          if (fc_rc == SP_FC_H1_KEPT)
            return PD_SETUP_KEPT;        /* refused, answered, connection kept */
          if (fc_rc != 0)
            return -1;
        }

        // Endpoint selection based on algorithm
        int algorithm_selection = -1;
        /* A FORWARD route's members (l7_route_pool): selected here, and none
         * of the pool's own modes below runs for the request. */
        int l7_subset = sp_route_subset(pfe, tepval);
        if (pfe && (tepval->mcp_stateless || l7_subset)) {
          algorithm_selection=sp_mcp_request_select(tepval,pfe);
          if (algorithm_selection<0 && l7_subset) {
            static const char subset_down[] =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"no_healthy_backend\","
                "\"detail\":\"every endpoint of the route is down or circuit-broken\"}\r\n";
            fc_permit_release(&pfe->fc);
            pfe->lb_err_body_sent=1;
            sp_send_local_outage(pfe,503,subset_down,sizeof(subset_down)-1);
            return -1;
          }
          if (algorithm_selection<0) {
            static const char unavailable[]="HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            fc_permit_release(&pfe->fc);
            pfe->lb_err_body_sent=1;
            sp_send_local_outage(pfe,503,unavailable,sizeof(unavailable)-1);
            return -1;
          }
        }

        /* L7 session-header stickiness overlay (default-off). Populated at the
         * selection point below (after the algorithmic selectors) so a learned
         * binding takes precedence. Reuses the branch-agnostic conv_map helpers;
         * this is the DFL home for what used to live in PROXY_MODE_ALL. */
        int  ns_used_learned = 0;
        ns_overlay_kind_t radix_nsk = NS_OVERLAY_NONE;  /* radix applies only when NONE */
        char ns_session_key[CONV_POOL_ID_MAX];
        ns_session_key[0] = '\0';

        /* Endpoint Picker stage (Phase 1): submit and park, or route on the
         * decision the re-drive finds — its mutations applied, its first
         * usable candidate connected (goto the common success path). With
         * no usable candidate FailOpen continues into the rule's own
         * selector below. Only a rule that names an EPP takes it, so every
         * other rule's dispatch is byte for byte what it was. */
        if (pfe && tepval->epp_mode != EPP_MODE_OFF) {
          epp_pending_t *epp_dec = NULL;
          int epp_rc = epp_stage(pfe, tepval, &epp_dec);
          if (epp_rc == EPP_STAGE_PARKED)
            return PD_SETUP_PARKED;      /* parked: the caller suspends the client */
          if (epp_rc < 0)
            return -1;                   /* answered here; the caller closes */
          if (epp_dec) {
            int pin = epp_pin(pfe, tepval, epp_pending_result(epp_dec), ep_sel,
                              ssl_ctx, ssl, pp2hdr, pp2len, &sel);
            epp_pending_free(epp_dec);
            if (pin == EPP_PIN_OK)
              goto pd_failover_ok;
            if (pin < 0)
              return -1;
          }
        }

        if (!l7_subset && tepval->pd_disagg_enabled && pfe) {
          if (pd_check_request_body(pfe) != 0)
            return -1;
          if (pfe->http_content_length == 0) {
            /* Metadata requests use the first healthy decode in configured
             * order. Take no P/D reservations and never retry another role. */
            for (sel = 0; sel < tepval->n_eps; sel++) {
              if (tepval->ep_role[sel] != 2 || !is_endpoint_healthy(tepval, sel))
                continue;
              int gate = sp_fc_h1_gate_role(pfe, tepval, sel, FC_ROLE_NORMAL, 1);
              if (gate == SP_FC_H1_QUEUED)
                return PD_SETUP_PARKED;
              if (gate == SP_FC_H1_KEPT)
                return PD_SETUP_KEPT;
              if (gate != 0)
                return -1;
              proxy_ent_t md_ep = tepval->eps[sel];   /* one read: connected to and recorded */
              int fd = proxy_setup_ep_connect(md_ep.xip, md_ep.xport, md_ep.protocol,
                  ssl_ctx, ssl, pfe, pp2hdr, pp2len);
              if (fd < 0) {
                fc_release_role(&pfe->fc, FC_ROLE_NORMAL);
                circuit_breaker_record_failure(tepval, sel);
                continue;
              }
              chwbl_inc_runtime(tepval, sel);
              ep_sel->ep_cfds[0].ep_cfd = fd;
              ep_sel->ep_cfds[0].addr = md_ep;
              ep_sel->ep_cfds[0].connect_pending = 0;
              goto pd_failover_ok;
            }
            static const char unavailable[] =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\nConnection: close\r\n\r\n"
                "{\"error\":\"pd_pool_unavailable\","
                "\"detail\":\"no healthy decode endpoint accepted the request\"}\r\n";
            sp_send_local_outage(pfe, 503, unavailable, sizeof(unavailable) - 1);
            pfe->lb_err_body_sent = 1;
            return -1;
          }
        }

#ifdef HAVE_DP_GPU_ROUTING
        // Check selection algorithm
        if (!l7_subset)
        switch (tepval->select) {
          case PROXY_SEL_CHWBL:
            {              
              uint64_t routing_hash = 0;
              if (pfe) {
                int policy_rc = chwbl_hash_and_select_runtime(
                    tepval, &pfe->prefix_key, &algorithm_selection);
                if (policy_rc == -2) {
                  static const char bad_salt[] =
                      "HTTP/1.1 400 Bad Request\r\n"
                      "Content-Type: application/json\r\nConnection: close\r\n\r\n"
                      "{\"error\":\"invalid_cache_salt\",\"detail\":\"cache_salt must be a non-empty JSON string of at most 63 bytes\"}\r\n";
                  sp_send_local_refusal(pfe, AI_GW_STAGE_FRAMING, 400, "invalid_cache_salt",
                                        bad_salt, sizeof(bad_salt) - 1);
                  return -1;
                }
                if (policy_rc == 0)
                  break;
              }
              
              // Determine routing hash from available sources
              // PRIMARY: prefix_hash (model+prompt content) for KV cache locality
              // FALLBACK: conv_id for session stickiness (multi-turn conversations)
              // LAST: round-robin
              if (prefix_hash != 0) {
                // Use content-based prefix hash (model name + prompt prefix)
                routing_hash = prefix_hash;
              } else if (conv_id && conv_id[0] != '\0') {
                // Fallback: use conversation ID for session stickiness
                routing_hash = XXH64(conv_id, strlen(conv_id), 0);
              } else {
                // Last resort: round-robin
                routing_hash = XXH64(&tepval->ep_sel, sizeof(tepval->ep_sel), 0);
                tepval->ep_sel++;
              }
              
              {
                if (chwbl_select_runtime(tepval, routing_hash,
                                         &algorithm_selection) < 0) {
                  log_error("P1.3: CHWBL selection failed, falling back to round-robin");
                  algorithm_selection = -1;
                }
              }
            }
            break;
          
          case PROXY_SEL_GPU_AWARE:
            if (prefix_hash != 0) {
              algorithm_selection = (int)(prefix_hash % (uint64_t)tepval->n_eps);
            } else if (conv_id && conv_id[0] != '\0') {
              uint64_t hash = XXH64(conv_id, strlen(conv_id), 0);
              algorithm_selection = (int)(hash % (uint64_t)tepval->n_eps);
            } else {
              algorithm_selection = -1;
            }
            break;
          
          case PROXY_SEL_WRR:  // P3: Weighted Round-Robin
            if (!tepval->mcp_stateless) algorithm_selection = wrr_select_endpoint(tepval);
            if (algorithm_selection < 0) {
              log_error("P3: WRR selection failed, falling back to round-robin");
              algorithm_selection = -1;
            }
#ifdef HAVE_PROXY_EXTRA_DEBUG
            else {
              log_info("P3: WRR selected EP%d (weight=%d)",
                       algorithm_selection, tepval->eps[algorithm_selection].weight);
            }
#endif
            break;
          
          case PROXY_SEL_WRR_HASH:  // P3.5: Weighted Consistent Hash + Bounded Loads
            {
              uint64_t routing_hash = 0;
              if (pfe) {
                int policy_rc = chwbl_hash_and_select_runtime(
                    tepval, &pfe->prefix_key, &algorithm_selection);
                if (policy_rc == -2) {
                  static const char bad_salt[] =
                      "HTTP/1.1 400 Bad Request\r\n"
                      "Content-Type: application/json\r\nConnection: close\r\n\r\n"
                      "{\"error\":\"invalid_cache_salt\",\"detail\":\"cache_salt must be a non-empty JSON string of at most 63 bytes\"}\r\n";
                  sp_send_local_refusal(pfe, AI_GW_STAGE_FRAMING, 400, "invalid_cache_salt",
                                        bad_salt, sizeof(bad_salt) - 1);
                  return -1;
                }
                if (policy_rc == 0)
                  break;
              }
              
              // Determine routing hash from available sources (same priority as CHWBL)
              // PRIMARY: prefix_hash (model+prompt content) for KV cache locality
              if (prefix_hash != 0) {
                routing_hash = prefix_hash;
              } else if (conv_id && conv_id[0] != '\0') {
                // Fallback to conversation ID for session stickiness
                routing_hash = XXH64(conv_id, strlen(conv_id), 0);
              } else {
                // Last resort: round-robin
                routing_hash = XXH64(&tepval->ep_sel, sizeof(tepval->ep_sel), 0);
                tepval->ep_sel++;
              }
              
              int wrr_hash_ep = -1;
              if (chwbl_select_runtime(tepval, routing_hash, &wrr_hash_ep) == 0) {
                algorithm_selection = wrr_hash_ep;
#ifdef HAVE_PROXY_EXTRA_DEBUG
                log_info("P3.5: WRR_HASH selected EP%d (weight=%d, hash=0x%016lx)",
                         wrr_hash_ep, tepval->eps[wrr_hash_ep].weight, routing_hash);
#endif
              } else {
                log_error("P3.5: WRR_HASH selection failed, falling back to round-robin");
              }
            }
            break;
            
          default:
            // Modern RR was selected with an atomic request ticket above.
            if (!tepval->mcp_stateless) algorithm_selection = -1;
            break;
        }
#else
        // P3: WRR support (without HAVE_DP_GPU_ROUTING flag)
        if (!l7_subset && tepval->select == PROXY_SEL_WRR) {
          if (!tepval->mcp_stateless) algorithm_selection = wrr_select_endpoint(tepval);
          if (algorithm_selection < 0) {
            log_error("P3: WRR selection failed, falling back to round-robin");
            algorithm_selection = -1;
          }
#ifdef HAVE_PROXY_EXTRA_DEBUG
          else {
            log_info("P3: WRR selected EP%d (weight=%d)",
                     algorithm_selection, tepval->eps[algorithm_selection].weight);
          }
#endif
        }
#endif /* HAVE_DP_GPU_ROUTING */

        /* US-PD804: 3-tier P/D selection (replaces first-healthy stub) */
        if (!l7_subset && tepval->pd_disagg_enabled) {
          int pd_prefill = -1, pd_decode = -1;

          /* KV-T15 /.3: seed the exclusion mask with health/CB state so the
           * Tier-1.5 Go argmax (llb_ai_kv_best_worker) SKIPS down/CB-open EPs and
 * returns the genuine 2nd-best-overlap prefill — the contract
           * ("excluded winner falls to 2nd-best PREFILL EP, not Tier-2 RR").
           * Previously first-attempt selection passed 0 and inv/CB were only
           * checked POST-argmax (GUARD_G -> miss -> Tier-2 RR), so a down winner
           * could never fall to the 2nd-best-overlap EP. The mask is also honored
           * by tiers 0/1/2 (session/trie/min-load), where skipping unhealthy EPs
           * is already the semantic. */
          uint32_t pd_excl = 0;
          for (int pe = 0; pe < tepval->n_eps && pe < 32; pe++) {
            if (tepval->eps[pe].inv ||
                tepval->circuit_breakers[pe].state == CB_STATE_OPEN) {
              pd_excl |= (1u << (unsigned)pe);
            }
          }

          /* capture the prefill rc so the in-flight-cap "no capacity"
           * verdict (PD_PREFILL_NO_CAPACITY) sheds a retriable 429 before any
           * load counters move. A missing role makes the pool unavailable. */
          int pf_rc = -1;
          if (tepval->n_prefill_eps > 0 && tepval->n_decode_eps > 0)
            pf_rc = pd_reserve_prefill(tepval, pfe, &pd_prefill, pd_excl, 1);
          /* bounded backpressured admission. PARKED means the request
           * was already ENQUEUED onto a per-EP FIFO inside pd_select_prefill (it
           * held + stamped park_start_ts there). Do NOT connect, do NOT 429, do NOT
           * active_conns++. Propagate PD_SETUP_PARKED so setup_proxy_path SUSPENDS
           * the client fd (EPOLLIN-pause) and holds it open; the caller keeps the fd.
           * Checked BEFORE the NO_CAPACITY 429 fork (NO_CAPACITY is now overflow-only). */
          if (pf_rc == PD_PREFILL_PARKED) {
            /* The enqueue + park_start_ts stamp already happened in the selector;
             * mark epv so a later teardown ( max-park reap) can find the EP. */
            if (pfe && !pfe->epv) sp_pool_hold(&pfe->epv, tepval);
            return PD_SETUP_PARKED;
          }
          if (pf_rc == PD_PREFILL_NO_CAPACITY) {
            if (pfe) {
              const char *pd_429_resp =
                "HTTP/1.1 429 Too Many Requests\r\n"
                "Content-Type: application/json\r\n"
                "Retry-After: 1\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"pd_overloaded\","
                "\"detail\":\"all prefill endpoints at in-flight capacity\"}\r\n";
              sp_send_local_refusal(pfe, AI_GW_STAGE_CAPACITY, 429, "pd_overloaded",
                                    pd_429_resp, strlen(pd_429_resp));
              pfe->lb_err_body_sent = 1;
            }
            return -1;
          }
          if (pf_rc != 0 ||
              pd_select_decode(tepval, pfe, &pd_decode) != 0) {
            if (pf_rc == 0)
              pd_load_put(tepval, pd_prefill);
            /* A P/D request requires both roles, including after EPP FailOpen. */
            log_error("US-PD804: P/D selection failed — no healthy prefill or decode");
            if (pfe) {
              const char *pd_503_resp =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"pd_pool_unavailable\","
                "\"detail\":\"no healthy prefill or decode endpoint\"}\r\n";
              sp_send_local_outage(pfe, 503, pd_503_resp, strlen(pd_503_resp));
              pfe->lb_err_body_sent = 1;
              /* A decode hint the Tier-0 lookup may have written is not a
               * unit (none was taken); see the role-gate exit below. */
              pfe->pd_decode_ep_idx = -1;
            }
            return -1;
          }

          /* Capacity admission, role level: one prefill unit and one decode
           * unit for this request, each a CAS under its own ceiling, taken
           * BEFORE the load counters move so a refusal leaves them untouched.
           * The legacy count above passes a request the role ceiling may
           * still hold full (another request holds the unit and is not yet
           * counted, or the legacy cap is above the ceiling): the request
           * then waits at the gate, as at every other ceiling. */
          int fc_pd = pfe ? sp_fc_h1_gate_pd_roles(pfe, tepval, pd_prefill, pd_decode) : 0;
          if (fc_pd != 0) {
            /* The decode pick pd_select_decode (or the Tier-0 hint before it)
             * wrote into the connection is not held yet: the units are taken
             * below, after the gate. Left in place, pd_cleanup — on this
             * teardown, on a park reap, on the next request of a kept
             * connection, or on the dispatch its wake drives again — would
             * hand back a decode unit this request never took, stealing it
             * from the request that holds it. The prefill reservation the
             * selector took is returned here on every exit: a parked request
             * selects, and reserves, again when its wake drives it. */
            pd_load_put(tepval, pd_prefill);
            pfe->pd_decode_ep_idx = -1;
            pfe->pd_prefill_ep_idx = -1;
            if (fc_pd == SP_FC_H1_QUEUED)
              return PD_SETUP_PARKED;    /* waits at the gate: the caller suspends the client */
            if (fc_pd == SP_FC_H1_KEPT) {
              /* The pool hold a prefill park took goes with this request:
               * the connection's next request may route to another pool,
               * and pd_cleanup counts against the pool the hold names. */
              sp_pool_hold(&pfe->epv, NULL);
              return PD_SETUP_KEPT;      /* refused, answered, connection kept */
            }
            return -1;
          }
          /* P was reserved by the selector, before connection/rewrite work. */
          if (!pd_load_try_reserve(tepval, pd_decode, 0)) {
            pd_load_put(tepval, pd_prefill);
            pfe->pd_decode_ep_idx = -1;
            return -1;
          }
          pd_load_commit(tepval, &pfe->pd_prefill_load_token, pd_prefill);
          pd_load_commit(tepval, &pfe->pd_decode_load_token, pd_decode);

          algorithm_selection = pd_prefill;
          if (pfe) {
            pfe->pd_prefill_ep_idx = pd_prefill;
            pfe->pd_decode_ep_idx = pd_decode;
            /* Bug1-fix: set epv now so pd_cleanup() can decrement active_conns
             * if the prefill TCP connect fails before epv is set at line ~9102 */
            if (!pfe->epv) sp_pool_hold(&pfe->epv, tepval);
          }

          /* INTG-04: Store session AFTER both EPs known.
           * Priority: user_id first, then client-provided conv_id (skip auto-generated). */
          if (pfe) {
            const char *session_key = NULL;
            if (pfe->has_user_id && pfe->user_id[0] != '\0')
              session_key = pfe->user_id;
            if (pfe->has_conv_id && pfe->conversation_id[0] != '\0' &&
                strncmp(pfe->conversation_id, "auto-", 5) != 0)
              session_key = pfe->conversation_id;
            if (session_key)
              pd_session_store(tepval, session_key, pd_prefill, pd_decode);
          }

          log_info("US-PD804: P/D EP selected — prefill=EP%d decode=EP%d", pd_prefill, pd_decode);
          if (pd_prepare_before_connect(pfe, tepval) != 0)
            return -1;
        } else if (!l7_subset && tepval->kv_exact_mode == KV_EXACT_MODE_SINGLE_ROLE && pfe) {
          /* single-role Tier-1.5 KV-exact selection — the
           * SIBLING of the P/D block above, structurally parallel and textually
           * independent (at kv_exact_mode == 1 this branch is provably never
           * entered; the P/D path stays byte-identical). A role-less service
           * reaches pd_kv_exact_select with the same health/CB exclusion mask
           * the P/D ladder builds; inside pd_kv_exact_select the candidate mask
           * admits ALL non-excluded EPs at this mode (ep_role[] is all-zero on
           * single-role services).
           *   HIT  -> route to the KV winner + hold one active_conns unit.
           *           Unified CHWBL hard-cap and adaptive ε/λ key on
           *           pd_ep_loads[].active_conns — without this accounting the
           * blend runs blind (the hot-spot, RESEARCH Pitfall 1).
           *   MISS -> algorithm_selection is left untouched, so the rule's own
           *           configured selector (CHWBL/adaptive/RR — already run in
           *           the select switch above) is the natural fallback ladder.
           *           No Tier-0/1/2 duplication, no 429/503/park (P/D-only). */
          uint32_t sr_excl = 0;
          for (int pe = 0; pe < tepval->n_eps && pe < 32; pe++) {
            if (tepval->eps[pe].inv ||
                tepval->circuit_breakers[pe].state == CB_STATE_OPEN) {
              sr_excl |= (1u << (unsigned)pe);
            }
          }
          int kv_sr_ep = -1;
          if (pd_kv_exact_select(tepval, pfe, &kv_sr_ep, sr_excl) == 0 &&
              kv_sr_ep >= 0 && kv_sr_ep < tepval->n_eps) {
            /* Load accounting on hit (Pitfall 1): increment now; the paired
             * decrement is claimed EXACTLY once via __atomic_exchange on
             * kv_sr_load_held (pd_free_claim single-owner shape) — either by
             * the backend connect-failure path below or by pd_cleanup() at
             * generic teardown (sockproxy_http.c). */
            /* load-signal fix (release-before-acquire): a REUSED
             * keep-alive connection can still hold the PRIOR request's
             * single-role unit here — that request's response has completed (the
             * client could not have sent THIS request otherwise). Release it
             * before acquiring this request's unit; without this the prior unit
             * would leak (and kv_sr_ep_idx would be overwritten) now that the
             * unit is preserved across the keep-alive request-forward boundary
             * (see the matching !kv_sr_load_held guard in sockproxy_http.c). The
             * two changes together make the unit span the backend generation, so
             * the adaptive/CHWBL selector once again sees real concurrency
             * instead of a near-zero load signal (the single-role sibling of the
             * blind-blend hot-spot). __atomic_exchange keeps single-owner
             * discipline vs the connect-failure / teardown claimants. */
            if (__atomic_exchange_n(&pfe->kv_sr_load_held, 0, __ATOMIC_ACQ_REL)) {
              int prev_sr_ep = pfe->kv_sr_ep_idx;
              if (prev_sr_ep >= 0 && prev_sr_ep < tepval->n_eps) {
                uint32_t prev_cur =
                    atomic_load(&tepval->pd_ep_loads[prev_sr_ep].active_conns);
                if (prev_cur > 0)
                  atomic_fetch_sub(&tepval->pd_ep_loads[prev_sr_ep].active_conns, 1);
              }
            }
            atomic_fetch_add(&tepval->pd_ep_loads[kv_sr_ep].active_conns, 1);
            algorithm_selection = kv_sr_ep;
            pfe->kv_sr_load_held = 1;
            pfe->kv_sr_ep_idx = kv_sr_ep;
            /* Bug1-fix idiom (P/D block above): set epv now so pd_cleanup()
             * can decrement even if the backend TCP connect fails before epv
             * is normally set. */
            if (!pfe->epv) sp_pool_hold(&pfe->epv, tepval);
            log_debug("[KV_SR] fd=%d single-role Tier-1.5 HIT -> EP%d",
                     pfe->fd, kv_sr_ep);
          }
        }

        /* L7 session-header / IP-persist stickiness overlay (default-off).
         * A configured session header pins the backend to a previously
         * learned binding (PRIORITY 0), else a deterministic hash of the
         * header value (PRIORITY 1); with no header, RR_PERSIST pins on the
         * client IP (PRIORITY 2). The priority ORDERING and the G-1 P/D gate
         * live in ns_overlay_resolve (sockproxy_ns_overlay.h) so they are
         * unit-tested; this block only resolves the live-map dependencies
         * (lookup, health, hashes) the pure function consumes. On a P/D rule
         * the gate skips the whole overlay — the ladder's prefill selection,
         * with its paired active_conns accounting, is authoritative. */
        {
          ns_overlay_in_t nso = {
            .pd_disagg_enabled = tepval->pd_disagg_enabled,
            .session_header_enabled = tepval->session_header_enabled,
            .header_present = (custom_session_header &&
                               custom_session_header[0] != '\0'),
            .learned_ep = -1, .learned_ok = 0,
            .hash_ep = -1, .hash_ok = 0,
            .sel_sticky = (tepval->select == PROXY_SEL_STICKY),
            .ip_ep = -1, .ip_ok = 0,
          };
          if (!nso.pd_disagg_enabled && nso.session_header_enabled &&
              nso.header_present) {
            snprintf(ns_session_key, sizeof(ns_session_key), "custom_%s_%s",
                     tepval->session_header_name, custom_session_header);
            int ns_bound = -1;
            if (lookup_conversation_endpoint(node, ns_session_key, &ns_bound,
                                             tepval) == 0 &&
                ns_bound >= 0 && ns_bound < tepval->n_eps &&
                tepval->eps[ns_bound].inv == 0 &&
                is_endpoint_healthy(tepval, ns_bound) && sp_route_allows(pfe, ns_bound)) {
              nso.learned_ep = ns_bound;
              nso.learned_ok = 1;
            } else {
              /* Health check includes the circuit breaker: a condemned EP
               * leaves the candidate unhealthy so the round-robin fallback
               * below picks a healthy one; the hash re-pins once it heals. */
              int h = (int)(session_key_hash(ns_session_key) %
                            (uint32_t)tepval->n_eps);
              if (is_endpoint_healthy(tepval, h) && sp_route_allows(pfe, h)) {
                nso.hash_ep = h;
                nso.hash_ok = 1;
              }
            }
          } else if (!nso.pd_disagg_enabled && nso.sel_sticky &&
                     algorithm_selection < 0) {
            char ns_ipkey[64];
            snprintf(ns_ipkey, sizeof(ns_ipkey), "ip_%s",
                     inet_ntoa(*(struct in_addr *)(&client_ip)));
            int h = (int)(session_key_hash(ns_ipkey) % (uint32_t)tepval->n_eps);
            if (is_endpoint_healthy(tepval, h)) {
              nso.ip_ep = h;
              nso.ip_ok = 1;
            }
          }
          ns_overlay_kind_t nsk;
          algorithm_selection = ns_overlay_resolve(algorithm_selection, &nso, &nsk);
          radix_nsk = nsk;
          if (nsk == NS_OVERLAY_LEARNED) {
            ns_used_learned = 1;
            /* Record the normal-mode session hit metric here, on the DFL
             * path that actually serves L7 stickiness. The twin call on the
             * PROXY_MODE_ALL path cannot fire for L7 rules (that branch is
             * non-L7 only, so no parsed session header ever reaches it),
             * which left this counter dead while [NS_STICKY_HIT] logged. */
            if (pfe) {
              const char *sh_model = "";
              if (pfe->x_model_header[0] != '\0') sh_model = pfe->x_model_header;
              else if (pfe->prefix_key.model[0] != '\0') sh_model = pfe->prefix_key.model;
              llb_ai_normal_session_hit((char *)sh_model);
            }
            log_info("[NS_STICKY_HIT] key='%s' -> ep[%d] (DFL)", ns_session_key,
                     nso.learned_ep);
          }
        }

        // If algorithm didn't select an endpoint, use round-robin
        if (algorithm_selection < 0) {
          int attempts = 0;
          int found_active = 0;
          sel = -1;
          
          for (attempts = 0; attempts < tepval->n_eps; attempts++) {
            int candidate = (tepval->ep_sel + attempts) % tepval->n_eps;
            if (candidate >= MAX_PROXY_EP) break;
            
            /* Honor the circuit breaker too — every other selector path
             * (CHWBL/sticky/h2) goes through is_endpoint_healthy; checking
             * inv alone kept feeding CB-condemned endpoints until the
             * health prober flipped inv. */
            if (is_endpoint_healthy(tepval, candidate)) {
              sel = candidate;
              found_active = 1;
              tepval->ep_sel = candidate + 1;  // Update for next round-robin
              break;
            }
          }
          
          if (!found_active) {
            log_error("proxy_find_ep: All endpoints inactive for service %s:%u",
                      inet_ntoa(*(struct in_addr *)(&xip)), ntohs(xport));
            /* A real HTTP error, not a raw reset — the whole pool
             * is down/CB-open at selection time (the detection-window shape on
             * a small rule: one dead EP can be the entire pool). */
            if (pfe) {
              const char *lb_all_down_503 =
                  "HTTP/1.1 503 Service Unavailable\r\n"
                  "Content-Type: application/json\r\n"
                  "Connection: close\r\n"
                  "\r\n"
                  "{\"error\":\"no_healthy_backend\","
                  "\"detail\":\"all backend endpoints down or circuit-broken\"}\r\n";
              sp_send_local_outage(pfe, 503, lb_all_down_503, strlen(lb_all_down_503));
              pfe->lb_err_body_sent = 1;
            }
            return -1;  // No active endpoints available
          }
        } else {
          // Use algorithm-selected endpoint
          sel = algorithm_selection;
        }
        /* Non-P/D prefix routing: after the pool's own selector, the session
         * overlay and the round-robin fallback, before the admission gate. A
         * HIT replaces the pick; the bounded-load unit the selector counted
         * follows it (the same move the admission gate makes below). */
        int radix_hit = 0;
        radix_pool_t *rpool = pfe ? sp_radix_active(tepval) : NULL;
        if (rpool && !tepval->pd_disagg_enabled) {
          radix_route_in_t rin;
          radix_route_out_t rout;
          uint32_t rinflight[MAX_PROXY_EP];
          sp_radix_gather(pfe, tepval, node, sel, radix_nsk != NS_OVERLAY_NONE, 0,
                          &rin, rinflight);
          int rsel = radix_route_decide(rpool, &pfe->radix_req, &rin, &rout);
          if (rsel >= 0) {
            radix_hit = 1;
            if (rsel != sel) {
              if (h2_load_units_active(tepval)) {
                chwbl_dec_runtime(tepval, sel);
                chwbl_inc_runtime(tepval, rsel);
              }
              sel = rsel;
            }
          }
        }
        /* The pool's own selector takes its bounded-load unit; the route's
         * does not, and the connection gives one back at its teardown. */
        if (l7_subset && h2_load_units_active(tepval))
          chwbl_inc_runtime(tepval, sel);

        /* Capacity admission, endpoint level: the pick above is a preference,
         * the unit is the decision. A pick over its ceiling moves to another
         * eligible endpoint with room, or the request is refused. */
        if (pfe && (tepval->ai_gw_mode || tepval->mcp_stateless)) {
          int fc_sel = sp_fc_h1_gate_endpoint(pfe, tepval, sel);
          if (fc_sel < 0 && h2_load_units_active(tepval)) {
            /* Bounded-load selectors counted the pick as a connection unit,
             * and a request that parks, is refused or keeps its connection
             * for the next one never reaches the endpoint: the unit goes
             * back here (the connection's teardown cannot, its endpoint is
             * not set yet). */
            chwbl_dec_runtime(tepval, sel);
          }
          if (fc_sel < 0) {
            /* The single-role KV unit was taken at the Tier-1.5 hit above,
             * before this gate, so it follows the same rule as the CHWBL
             * unit: a request that parks, is refused or keeps its connection
             * never reaches the endpoint and holds nothing. A parked request
             * re-selects on resume and takes the unit again on a hit; a kept
             * connection's next request does the same. Without this the KV
             * endpoint carried phantom load for the park, and a kept
             * connection held the unit until its next hit or teardown. */
            sp_kv_sr_unit_release(pfe, tepval);
          }
          if (fc_sel == SP_FC_H1_QUEUED)
            return PD_SETUP_PARKED;
          if (fc_sel == SP_FC_H1_KEPT)
            return PD_SETUP_KEPT;
          if (fc_sel < 0)
            return -1;
          if (fc_sel != sel) {
            /* Bounded-load selectors counted the original pick as a
             * connection unit; the unit follows the request. */
            if (h2_load_units_active(tepval)) {
              chwbl_dec_runtime(tepval, sel);
              chwbl_inc_runtime(tepval, fc_sel);
            }
            /* So does the single-role KV unit: the request executes on
             * fc_sel, and that is the endpoint whose concurrency it adds to. */
            sp_kv_sr_unit_move(pfe, tepval, fc_sel);
            if (radix_hit)
              radix_route_note_moved(rpool);
            log_info("[AIGateway] fd=%d capacity moved the pick: ep[%d] -> ep[%d]",
                     pfe->fd, sel, fc_sel);
            sel = fc_sel;
          }
        }

        /* The selector only looked at the breaker; the pick takes its
         * half-open probe here, or is refused. */
        if ((tepval->mcp_stateless || l7_subset) && !sp_mcp_reserve_probe(tepval,sel)) {
          if (l7_subset && h2_load_units_active(tepval))
            chwbl_dec_runtime(tepval, sel);
          static const char unavailable[]="HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
          fc_permit_release(&pfe->fc);
          pfe->lb_err_body_sent=1;
          sp_send_local_outage(pfe,503,unavailable,sizeof(unavailable)-1);
          return -1;
        }
        epip = tepval->eps[sel].xip;
        epport = tepval->eps[sel].xport;
        epprotocol = tepval->eps[sel].protocol;
        
        /* The relay path leaves the handshake in flight and wires the leg
         * from its writable event; anything that needs the socket connected
         * here (a TLS backend, the P/D machines, a caller that did not opt
         * in) keeps the synchronous connect. */
        ep_sel->ep_cfds[0].connect_pending = 0;
        /* An idle connection to this endpoint, parked on this worker, in
         * place of a connect (sockproxy_be_pool.h). */
        proxy_fd_ent_t *parked = proxy_bepool_take(pfe, tepval, sel, epip, epport,
                                                   (uint8_t)epprotocol, ssl_ctx);
        ep_sel->ep_cfds[0].addr.xip = epip;
        ep_sel->ep_cfds[0].addr.xport = epport;
        ep_sel->ep_cfds[0].addr.protocol = (uint8_t)epprotocol;
        ep_sel->ep_cfds[0].pooled = parked;
        if (parked) {
          ep_sel->ep_cfds[0].ep_cfd = parked->fd;
          if (ssl) {
            *ssl = parked->ssl;
          }
        } else if (pfe && pfe->connect_async_ok && !ssl_ctx && !tepval->pd_disagg_enabled) {
          ep_sel->ep_cfds[0].ep_cfd =
              proxy_setup_ep_connect_async(epip, epport, (uint8_t)epprotocol, pfe,
                                           pp2hdr, pp2len,
                                           &ep_sel->ep_cfds[0].connect_pending);
        } else {
          ep_sel->ep_cfds[0].ep_cfd = proxy_setup_ep_connect(epip, epport, (uint8_t)epprotocol,
                                                             ssl_ctx, ssl, pfe, pp2hdr, pp2len);
        }

        /* Same-EP reconnect on transient connect failure (affinity-bearing
         * services only — pd_connect_retry_budget returns 0 for plain LB, so
         * their fast failover below is byte-identical). connect() completing
         * is a kernel handshake: one 500ms poll timeout does NOT mean the EP
         * is down (SYN loss / accept-path stall under load), and the failover
         * below would exclude the KV cache-owner and silently demote the
         * request to Tier-2. Bounded budget (default 1, env
         * LLB_PD_CONNECT_RETRY_SAME_EP 0..3); each attempt costs at most one
         * more connect poll. Circuit-breaker accounting is unchanged: still
         * exactly ONE recorded failure per request, on FINAL failure below —
         * a retry that succeeds proves the EP alive, and double-counting
         * would halve the effective trip threshold. */
        if (ep_sel->ep_cfds[0].ep_cfd < 0) {
          /* single policy site: returns 0 for plain LB (no affinity) */
          uint32_t rt_budget = pd_connect_retry_budget(
              tepval->pd_disagg_enabled, tepval->kv_exact_mode);
          for (uint32_t rt = 0; rt < rt_budget &&
               ep_sel->ep_cfds[0].ep_cfd < 0; rt++) {
            atomic_fetch_add(&global_stats.pd_connect_retry_same_ep, 1);
            log_info("[PD_CONN_RETRY] fd=%d ep=%d attempt=%u/%u — transient "
                     "backend connect failure, retrying SAME EP to preserve "
                     "affinity", pfe ? pfe->fd : -1, sel, rt + 1, rt_budget);
            ep_sel->ep_cfds[0].ep_cfd =
                proxy_setup_ep_connect(epip, epport, (uint8_t)epprotocol,
                                       ssl_ctx, ssl, pfe, pp2hdr, pp2len);
            if (ep_sel->ep_cfds[0].ep_cfd >= 0) {
              atomic_fetch_add(&global_stats.pd_connect_retry_same_ep_ok, 1);
              log_info("[PD_CONN_RETRY] fd=%d ep=%d attempt=%u succeeded — "
                       "affinity preserved", pfe ? pfe->fd : -1, sel, rt + 1);
            }
          }
        }

        if (ep_sel->ep_cfds[0].ep_cfd < 0) {
          // P2 Task 2.3: Record connection failure for circuit breaker
          circuit_breaker_record_failure(tepval, sel);
          
#ifdef HAVE_HTTP_TRACE
          // Store backend info for trace even when connection fails
          // This ensures REQ_END events include backend details for 502 errors
          if (pfe) {
            pfe->backend_ip = epip;
            pfe->backend_port = ntohs(epport);  // Convert to host byte order
            pfe->ep_num = sel;
          }
#endif
          
#ifdef HAVE_DP_GPU_ROUTING
          // CRITICAL FIX: Decrement CHWBL/WRR_HASH load counter on connection failure
          // Without this, failed connections leak load forever!
          chwbl_dec_runtime(tepval, sel);
          log_debug("CHWBL/WRR_HASH: Released load for EP%d after connection failure", sel);
#endif /* HAVE_DP_GPU_ROUTING */

          /* single-role KV load — release the held
           * active_conns unit immediately on backend connect failure (failed
           * connections must not leak load forever — the chwbl_dec_load idiom
           * above). __atomic_exchange claims kv_sr_load_held so pd_cleanup()
           * at the later teardown can never double-decrement (single-owner). */
          if (pfe &&
              __atomic_exchange_n(&pfe->kv_sr_load_held, 0, __ATOMIC_ACQ_REL)) {
            int sr_fail_ep = pfe->kv_sr_ep_idx;
            if (sr_fail_ep >= 0 && sr_fail_ep < tepval->n_eps) {
              /* Bug3-fix shape: guard against uint32_t underflow */
              uint32_t cur_sr =
                  atomic_load(&tepval->pd_ep_loads[sr_fail_ep].active_conns);
              if (cur_sr > 0)
                atomic_fetch_sub(&tepval->pd_ep_loads[sr_fail_ep].active_conns, 1);
              log_debug("[KV_SR] fd=%d released load for EP%d after connection failure",
                        pfe->fd, sr_fail_ep);
            }
            pfe->kv_sr_ep_idx = -1;
          }

          /* US-PD804 Option-B: P/D mid-cycle failover.
           * The health-check cycle runs every 60 s, so when a prefill EP is
           * stopped (e.g. docker stop) its inv flag is not set yet.  Rather
           * than returning an error immediately, try every remaining healthy
           * prefill EP while recording TCP failures in the circuit breaker.
           * A 503 is sent only when all prefill EPs are exhausted. */
          /* A route's request took no P/D pair (it selects plainly). */
          if (tepval->pd_disagg_enabled && pfe && pfe->pd_prefill_load_token &&
              !sp_route_subset(pfe, tepval)) {
            /* Undo active_conns for the original failed EP pair so the
             * counters remain consistent regardless of retry outcome. */
            pd_load_release(tepval, &pfe->pd_prefill_load_token);
            pd_load_release(tepval, &pfe->pd_decode_load_token);
            pfe->pd_prefill_ep_idx = pfe->pd_decode_ep_idx = -1;

            uint32_t pd_excluded = 1u << (unsigned)sel;  /* exclude original EP */

            for (int pd_retry = 0; pd_retry < tepval->n_prefill_eps; pd_retry++) {
              int fc_prefill = -1, fc_decode = -1;
              /* Reset decode hint so pd_select_prefill/pd_select_decode pick
               * a fresh pair unconstrained by the now-evicted session. */
              pfe->pd_decode_ep_idx = -1;
              if (pd_reserve_prefill(tepval, pfe, &fc_prefill, pd_excluded, 0) != 0)
                break;  /* no more healthy prefill candidates */
              pd_load_commit(tepval, &pfe->pd_prefill_load_token, fc_prefill);
              if (pd_select_decode(tepval, pfe, &fc_decode) != 0 ||
                  !pd_load_try_reserve(tepval, fc_decode, 0)) {
                pd_load_release(tepval, &pfe->pd_prefill_load_token);
                pfe->pd_decode_ep_idx = -1;
                break;
              }
              pd_load_commit(tepval, &pfe->pd_decode_load_token, fc_decode);

              if (pfe->pd_sg_active) {
                pfe->pd_prefill_ep_idx = fc_prefill;
                pfe->pd_decode_ep_idx = fc_decode;
                if (pd_prepare_before_connect(pfe, tepval) != 0)
                  return -1;
              }
              int fc_fd = proxy_setup_ep_connect(
                  tepval->eps[fc_prefill].xip,
                  tepval->eps[fc_prefill].xport,
                  tepval->eps[fc_prefill].protocol,
                  ssl_ctx, ssl, pfe, pp2hdr, pp2len);
              if (fc_fd >= 0) {
                /* Retry succeeded — update tracking state */
                pfe->pd_prefill_ep_idx = fc_prefill;
                pfe->pd_decode_ep_idx  = fc_decode;
                /* Re-pin session to healthy EP pair */
                { const char *sk = NULL;
                  if (pfe->has_user_id && pfe->user_id[0] != '\0') sk = pfe->user_id;
                  if (pfe->has_conv_id && pfe->conversation_id[0] != '\0' &&
                      strncmp(pfe->conversation_id, "auto-", 5) != 0) sk = pfe->conversation_id;
                  if (sk) pd_session_store(tepval, sk, fc_prefill, fc_decode); }
                ep_sel->ep_cfds[0].ep_cfd = fc_fd;
                sel = fc_prefill;
                log_info("US-PD804: P/D mid-cycle failover → prefill=EP%d decode=EP%d (attempt %d)",
                         fc_prefill, fc_decode, pd_retry + 1);
                /* Counted HERE, not at pd_failover_ok — the normal
                 * connect-success path falls through that label too. */
                atomic_fetch_add(&global_stats.pd_connect_failover, 1);
                goto pd_failover_ok;
              }
              /* Release each candidate once before trying another one. */
              pd_load_release(tepval, &pfe->pd_prefill_load_token);
              pd_load_release(tepval, &pfe->pd_decode_load_token);
              circuit_breaker_record_failure(tepval, fc_prefill);
              pd_excluded |= 1u << (unsigned)fc_prefill;
            }

            /* All prefill EPs exhausted — respond with 503 */
            log_error("US-PD804: P/D mid-cycle failover exhausted all prefill EPs — 503");
            { const char *pd_503 =
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
                "\r\n"
                "{\"error\":\"pd_pool_unavailable\","
                "\"detail\":\"all prefill endpoints unreachable\"}\r\n";
              sp_send_local_outage(pfe, 503, pd_503, strlen(pd_503)); }
            /* Clear EP indices so pd_cleanup() skips double-decrement */
            pfe->pd_prefill_ep_idx = -1;
            pfe->pd_decode_ep_idx  = -1;
            pfe->lb_err_body_sent = 1;
          } else if (pfe) {
            /* Generic mid-cycle failover for non-P/D rules — the sibling of
             * the US-PD804 block above. Until now a backend connect failure on
             * a single-role/normal rule during the health-detection window was
             * a raw shutdown with NO HTTP error and NO retry: every request
             * routed to the dead EP became a TCP reset. The failed selection's
             * load state is already unwound above (CB record, chwbl_dec_load,
             * single-role unit release), so walk the remaining healthy EPs
             * round-robin; a successful connect re-applies the selector's load
             * accounting for the replacement (paired with the ep_num-keyed
             * teardown decrements). Only when every candidate is exhausted
             * does the client get an HTTP 502. */
            int nx_orig = sel;
            uint32_t nx_excluded =
                (sel >= 0 && sel < 32) ? (1u << (unsigned)sel) : 0;
            int nx_fd = -1, nx_sel = -1;
            if (tepval->mcp_stateless) {
              fc_release_role(&pfe->fc, FC_ROLE_NORMAL); /* failed original dial */
              pfe->mcp_retry_excluded |= nx_excluded;
            }

            for (int nx_try = 0; nx_try < tepval->n_eps; nx_try++) {
              int cand = -1;
              for (int a = 0; a < tepval->n_eps && a < 32; a++) {
                int c = tepval->mcp_stateless ?
                    (sel + 1 + a) % tepval->n_eps :
                    (tepval->ep_sel + a) % tepval->n_eps;
                if (c < 0 || c >= 32) continue;
                if (!sp_route_allows(pfe, c)) continue;
                if (nx_excluded & (1u << (unsigned)c)) continue;
                if (tepval->mcp_stateless ? !sp_mcp_candidate(tepval,c) :
                    !is_endpoint_healthy(tepval,c)) continue;
                cand = c;
                break;
              }
              if (cand < 0) break;  /* no healthy candidates left */

              if (tepval->mcp_stateless && !sp_mcp_retry_reserve(tepval,pfe,cand)) {
                nx_excluded |= UINT32_C(1)<<cand;
                continue;
              }
              if (tepval->mcp_stateless)
                pfe->mcp_retry_excluded |= UINT32_C(1) << cand;
              proxy_ent_t nx_ep = tepval->eps[cand];   /* one read: connected to and recorded */
              if (tepval->mcp_stateless && pfe->connect_async_ok && !ssl_ctx) {
                nx_fd = proxy_setup_ep_connect_async(nx_ep.xip, nx_ep.xport, nx_ep.protocol, pfe,
                    pp2hdr, pp2len, &ep_sel->ep_cfds[0].connect_pending);
              } else nx_fd = proxy_setup_ep_connect(nx_ep.xip, nx_ep.xport, nx_ep.protocol,
                                             ssl_ctx, ssl, pfe, pp2hdr, pp2len);
              if (nx_fd >= 0) {
                nx_sel = cand;
                ep_sel->ep_cfds[0].addr = nx_ep;
                if (!tepval->mcp_stateless)
                  tepval->ep_sel = cand + 1;  /* keep legacy RR rotation moving */
                break;
              }
              /* This candidate is also unreachable — its endpoint unit goes
               * back before another candidate is tried; service stays held. */
              if (tepval->mcp_stateless)
                fc_release_role(&pfe->fc, FC_ROLE_NORMAL);
              circuit_breaker_record_failure(tepval, cand);
              nx_excluded |= 1u << (unsigned)cand;
            }

            if (nx_fd >= 0) {
#ifdef HAVE_DP_GPU_ROUTING
              /* CHWBL/WRR_HASH charge their load inside selection; teardown
               * decrements by ep_num — re-apply for the replacement so the
               * pairing holds (the failed EP's unit was released above). */
              chwbl_inc_runtime(tepval, nx_sel);
#endif /* HAVE_DP_GPU_ROUTING */
              /* Single-role Tier-1.5: re-claim the active_conns unit on the
               * replacement so the adaptive/CHWBL blend keeps a true load
               * signal (the failed EP's unit was released above). */
              if (tepval->kv_exact_mode == KV_EXACT_MODE_SINGLE_ROLE) {
                atomic_fetch_add(&tepval->pd_ep_loads[nx_sel].active_conns, 1);
                pfe->kv_sr_load_held = 1;
                pfe->kv_sr_ep_idx = nx_sel;
                if (!pfe->epv) sp_pool_hold(&pfe->epv, tepval);
              }
              ep_sel->ep_cfds[0].ep_cfd = nx_fd;
              sel = nx_sel;
              log_info("LB mid-cycle failover: EP%d unreachable -> EP%d (fd=%d)",
                       nx_orig, nx_sel, pfe->fd);
              /* Same counting rule as the P/D block: inside the retry path,
               * never at the shared fall-through label. */
              atomic_fetch_add(&global_stats.pd_connect_failover, 1);
              goto pd_failover_ok;
            }

            /* All candidates exhausted — a real HTTP error, not a raw reset. */
            log_error("LB mid-cycle failover exhausted all EPs (orig=EP%d) — 502",
                      nx_orig);
            proxy_send_backend_unreachable(pfe,
                "no healthy backend endpoint accepted the connection");
            pfe->lb_err_body_sent = 1;
          }

          return -1;
        }

pd_failover_ok: /* NORMAL success path falls through this label too — the
                 * goto above only skips the connect-failure handling block. */
        // P2 Task 2.3: Record connection success for circuit breaker. A
        // connect still in flight has not succeeded yet: its writable event
        // records the outcome (a success here would reset the failure count
        // ahead of every refusal and the breaker could never trip).
        if (!ep_sel->ep_cfds[0].connect_pending && !ep_sel->ep_cfds[0].pooled) {
          circuit_breaker_record_success(tepval, sel);
        }

        *seltype = 0;
        *rid = tepval->_id;
        *epv = tepval;
        ep_sel->ep_cfds[0].ep_num = sel;
        ep_sel->n_eps = 1;

        /* The endpoint that takes the request, for the EPP's response phase
         * (x-gateway-destination-endpoint-served) — the pinned candidate or
         * the rule's own pick on FailOpen alike. */
        if (pfe && pfe->epp_sid != 0 && sel >= 0 && sel < tepval->n_eps) {
          struct in_addr sa;
          char sip[INET_ADDRSTRLEN];
          sa.s_addr = tepval->eps[sel].xip;
          if (inet_ntop(AF_INET, &sa, sip, sizeof(sip)))
            snprintf(pfe->epp_served, sizeof(pfe->epp_served), "%s:%u", sip,
                     (unsigned)ntohs(tepval->eps[sel].xport));
        }

        /* L7 session-header stickiness: on a fresh selection, persist the binding
         * immediately (so a client-supplied id hits PRIORITY 0 next turn) and mark
         * the connection so a server-issued id (e.g. MCP's Mcp-Session-Id) carried
         * in the backend response is learned too. Branch-agnostic ep_sel plumbing
         * (sockproxy_http.c) consumes needs_learning/session_header_name. */
        if (ns_overlay_should_learn(tepval->pd_disagg_enabled,
                                    tepval->session_header_enabled,
                                    ns_used_learned)) {
          if (ns_session_key[0] != '\0') {
            store_conversation_endpoint(node, ns_session_key, sel, tepval);
          }
          ep_sel->ep_cfds[0].needs_learning = 1;
          strncpy(ep_sel->session_header_name, tepval->session_header_name,
                  sizeof(ep_sel->session_header_name) - 1);
          ep_sel->session_header_name[sizeof(ep_sel->session_header_name) - 1] = '\0';
        }

#ifdef HAVE_HTTP_TRACE
        // CRITICAL FIX: Set catalog_id in PROXY_MODE_DFL path
        // Previously only set in PROXY_MODE_ALL path, causing catalog_id=0 for DFL mode
        if (pfe && found_ent && found_ent->catalog_id > 0) {
          pfe->catalog_id = found_ent->catalog_id;
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[CATALOG_ASSIGNED_DFL] Set pfe->catalog_id=%d from proxy entry (PROXY_MODE_DFL path)",
                    pfe->catalog_id);
#endif
        }
#ifdef HAVE_PROXY_EXTRA_DEBUG
        else {
          log_debug("[CATALOG_SKIP_DFL] Not setting catalog_id: pfe=%p found_ent=%p catalog_id=%d",
                    pfe, found_ent, found_ent ? found_ent->catalog_id : 0);
        }
#endif
#endif

        return 0;
      } else if (node->val.proxy_mode == PROXY_MODE_ALL) {
        int ep = 0;
        tepval = sp_pool_first(node);
        if (tepval == NULL) break;
        if (!tepval->ppv2) pp2len = 0;  /* the pool's own setting, as above */
        /* No endpoint to hash over: closed (sockproxy_no_ep.h). */
        if (tepval->n_eps <= 0) return -1;

        /* PROXY_MODE_ALL is dedicated to N2 / non-L7 protocols only and is never
         * TLS-terminated. All L7 proxy behaviour (session stickiness, E2E-HTTPS,
         * AI routing) now lives entirely in PROXY_MODE_DFL; this invariant guards
         * that split — L7 traffic must never reach this branch. */
        assert(ssl_ctx == NULL);

        // Session stickiness with custom header support
        // PROXY_SEL_STICKY: IP-based fallback for first request (backward compatible)
        // PROXY_SEL_RR: Round-robin fallback for first request (better load balancing)
        // also enter when an L7 HTTP_COOKIE route is active, so
        // the stateless cookie read-back pin runs regardless of the base select
        // mode; on a cookie miss the existing RR/IP fallback below selects the
        // backend (the cookie pin is purely additive — miss->rehash).
        if (tepval->select == PROXY_SEL_STICKY ||
            (tepval->select == PROXY_SEL_RR && tepval->session_header_enabled) ||
            (l7_policy_on(node) && pfe && l7_cookie_persist_active(pfe, node))) {
          /* Sized by the conv key contract, not by hand: an id longer than
           * this is not truncated on the way into conv_map, it is MERGED
           * with whatever else shares its prefix. */
          char session_key[CONV_POOL_ID_MAX];
          int selected_ep = -1;
          int using_learned_session = 0;
          int cookie_pinned = 0;   // 1 if a valid LB cookie pinned selected_ep

          /* STATELESS HTTP_COOKIE read-back pin.
           * When the matched L7 route enables cookie_persist and the request
           * carries a valid LB cookie, re-derive + constant-time-match the token
           * against the LIVE member set and PIN selected_ep to that member — the
           * existing connect loop below honours selected_ep. On a forged/stale
           * token (or no cookie) l7_cookie_node_match returns L7_COOKIE_MISS and
 * we fall through to the normal hash/RR selection (: NEVER an
           * arbitrary backend). Nothing is read from / written to proxy_fd_ent
 * state — the cookie value IS the binding, so this works
           * identically on an HA peer that never saw the original request. */
          if (l7_policy_on(node) && pfe &&
              l7_cookie_persist_active(pfe, node)) {
            char presented[LB_COOKIE_TOKEN_MAX];
            if (l7_cookie_read_presented(pfe, presented, sizeof(presented)) == 0) {
              int cep = l7_cookie_node_match(node, tepval, presented);
              if (cep != L7_COOKIE_MISS && cep >= 0 && cep < tepval->n_eps &&
                  tepval->eps[cep].inv == 0 && is_endpoint_healthy(tepval, cep)) {
                selected_ep = cep;
                cookie_pinned = 1;
                log_info("[COOKIE_PIN] valid LB cookie -> ep[%d] (PROXY_AFFINITY_COOKIE)",
                         cep);
              } else {
                log_info("[COOKIE_MISS] no live-member match for presented cookie -> rehash");
              }
            }
          }

          // PRIORITY 0: Check if we have a learned session binding (highest priority)
          if (tepval->session_header_enabled && 
              custom_session_header && 
              custom_session_header[0] != '\0') {
            
            // Build conversation ID to lookup
            // CRITICAL FIX: Validate combined length to prevent truncation
            size_t total_len = strlen("custom__") + strlen(tepval->session_header_name) + 
                               strlen(custom_session_header) + 1;
            if (total_len >= MAX_CONV_ID_LEN) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_warn("[CONV_OVERFLOW] Session header too long (%zu bytes), truncating to %d",
                       total_len, MAX_CONV_ID_LEN);
#endif
            }
            snprintf(session_key, sizeof(session_key), "custom_%s_%s", 
                     tepval->session_header_name,
                     custom_session_header);
            
            // Try to lookup learned session binding
            if (lookup_conversation_endpoint(node, session_key, &selected_ep,
                                             tepval) == 0) {
              // CRITICAL FIX: Validate learned endpoint before using
              if (selected_ep >= 0 && selected_ep < tepval->n_eps) {
                // Check if endpoint is still active/healthy
                if (tepval->eps[selected_ep].inv == 0 && 
                    is_endpoint_healthy(tepval, selected_ep)) {
                  // Valid and healthy - use learned binding
                  using_learned_session = 1;
                  /* Record normal-mode session hit metric (mirrors P/D Tier-0 hit) */
                  if (pfe) {
                    const char *sh_model = "";
                    if (pfe->x_model_header[0] != '\0') sh_model = pfe->x_model_header;
                    else if (pfe->prefix_key.model[0] != '\0') sh_model = pfe->prefix_key.model;
                    llb_ai_normal_session_hit((char *)sh_model);
                  }
                  log_info("[NS_STICKY_HIT] key='%s' → ep[%d] (session binding used, metric recorded)",
                           session_key, selected_ep);
                } else {
                  // CRITICAL FIX: Endpoint failed/inactive - DELETE stale mapping to force re-learning
                  // This prevents repeatedly trying failed endpoints and allows learning new healthy endpoint
                  log_warn("[NS_STICKY_STALE] key='%s' → ep[%d] inv=%d unhealthy; deleting stale mapping",
                           session_key, selected_ep, tepval->eps[selected_ep].inv);
                  pthread_rwlock_wrlock(&node->val.conv_lock);
                  conversation_mapping_t *stale_mapping = NULL;
                  char stale_hkey[CONV_POOL_KEY_MAX];
                  conv_pool_make_key(stale_hkey, sizeof(stale_hkey),
                                     conv_pool_tag_of_key(tepval->ephash_key),
                                     session_key);
                  HASH_FIND_STR(node->val.conv_map, stale_hkey, stale_mapping);
                  /* The lock was dropped since the lookup above, so the row may
                   * have been re-bound to another pool meanwhile. Only this
                   * pool's own stale row may be deleted. */
                  if (stale_mapping &&
                      !conv_pool_tag_matches(stale_mapping->pool_tag,
                                             conv_pool_tag_of_key(tepval->ephash_key))) {
                    stale_mapping = NULL;
                  }
                  /* capture state under wrlock for emit-after-unlock. */
                  int      emit_stale_present = 0;
                  uint64_t emit_stale_created_ts = 0;
                  int      emit_stale_ep_idx = -1;
                  if (stale_mapping) {
                    emit_stale_present = 1;
                    emit_stale_created_ts = stale_mapping->created_ts;
                    emit_stale_ep_idx = stale_mapping->ep_idx;
                    HASH_DEL(node->val.conv_map, stale_mapping);
                    free(stale_mapping);
                  }
                  pthread_rwlock_unlock(&node->val.conv_lock);
                  /* EMIT SITE #3 (sockproxy_ep.c) [PHASE_70_EMIT_EP_003] — stale-mapping DELETE.
                   * Emit-after-unlock: conv_lock released by the line above. */
                  if (emit_stale_present) {
                    proxy_sync_event_t _ev70;
                    if (conv_build_sync_event(&_ev70, node, SYNC_CONV_DELETE, session_key,
                                              emit_stale_ep_idx, emit_stale_created_ts,
                                              (uint64_t)time(NULL), 0))
                      llb_sockproxy_emit_sync_event(&_ev70);
                  }
                  // Fall through to normal selection and re-learning
                }
              } else {
                // CRITICAL FIX: Out of bounds - DELETE invalid mapping
                pthread_rwlock_wrlock(&node->val.conv_lock);
                conversation_mapping_t *invalid_mapping = NULL;
                char invalid_hkey[CONV_POOL_KEY_MAX];
                conv_pool_make_key(invalid_hkey, sizeof(invalid_hkey),
                                 conv_pool_tag_of_key(tepval->ephash_key),
                                 session_key);
                HASH_FIND_STR(node->val.conv_map, invalid_hkey, invalid_mapping);
                /* Same re-bind window as the stale branch above. */
                if (invalid_mapping &&
                    !conv_pool_tag_matches(invalid_mapping->pool_tag,
                                           conv_pool_tag_of_key(tepval->ephash_key))) {
                  invalid_mapping = NULL;
                }
                /* capture state under wrlock for emit-after-unlock. */
                int      emit_inv_present = 0;
                uint64_t emit_inv_created_ts = 0;
                int      emit_inv_ep_idx = -1;
                if (invalid_mapping) {
                  emit_inv_present = 1;
                  emit_inv_created_ts = invalid_mapping->created_ts;
                  emit_inv_ep_idx = invalid_mapping->ep_idx;
                  HASH_DEL(node->val.conv_map, invalid_mapping);
                  free(invalid_mapping);
                  log_error("[CONV_DELETE_INVALID] Deleted invalid mapping '%s' → ep[%d] (out of bounds, n_eps=%d)",
                            session_key, selected_ep, tepval->n_eps);
                }
                pthread_rwlock_unlock(&node->val.conv_lock);
                /* EMIT SITE #4 (sockproxy_ep.c) [PHASE_70_EMIT_EP_004] — invalid-mapping DELETE. */
                if (emit_inv_present) {
                  proxy_sync_event_t _ev70;
                  if (conv_build_sync_event(&_ev70, node, SYNC_CONV_DELETE, session_key,
                                            emit_inv_ep_idx, emit_inv_created_ts,
                                            (uint64_t)time(NULL), 0))
                    llb_sockproxy_emit_sync_event(&_ev70);
                }
              }
            } else {
              log_info("[NS_STICKY_MISS] key='%s' not found in conv_map (Turn 1 or mapping expired)",
                       session_key);
            }
          }
          
          // PRIORITY 1: If no learned session, try hash-based custom header stickiness
          // a valid LB cookie pin (cookie_pinned) takes precedence over the
          // hash/RR fallbacks — selected_ep is already set to the pinned member.
          if (!cookie_pinned && !using_learned_session &&
              tepval->session_header_enabled &&
              custom_session_header &&
              custom_session_header[0] != '\0') {
            
            // Use custom header value for session key
            snprintf(session_key, sizeof(session_key), "custom_%s_%s", 
                     tepval->session_header_name,  // Include header name for uniqueness
                     custom_session_header);
            
            uint32_t hash = session_key_hash(session_key);
            selected_ep = hash % tepval->n_eps;
            
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_info("[STICKY_CUSTOM] Header '%s'='%s' → hash=%u → endpoint[%d]",
                     tepval->session_header_name, custom_session_header, 
                     hash, selected_ep);
#endif
          }
          // PRIORITY 2: Fallback strategy depends on selection mode
          else if (!cookie_pinned && !using_learned_session) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_info("[FALLBACK] No custom header, tepval->select=%d (RR=%d, STICKY=%d)",
                     tepval->select, PROXY_SEL_RR, PROXY_SEL_STICKY);
#endif
            if (tepval->select == PROXY_SEL_RR) {
              // Round-robin for new sessions (better load balancing with session learning)
              selected_ep = tepval->ep_sel;
              tepval->ep_sel = (tepval->ep_sel + 1) % tepval->n_eps;
              
              snprintf(session_key, sizeof(session_key), "new_session_rr");
              
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_info("[RR_NEW] New session without header → round-robin endpoint[%d]",
                       selected_ep);
#endif
            } else {
              // PROXY_SEL_STICKY: IP-based for backward compatibility
              snprintf(session_key, sizeof(session_key), "ip_%s", 
                       inet_ntoa(*(struct in_addr *)(&client_ip)));
              
              uint32_t hash = session_key_hash(session_key);
              selected_ep = hash % tepval->n_eps;
              
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_info("[STICKY_IP] Client IP '%s' → hash=%u → endpoint[%d]",
                       inet_ntoa(*(struct in_addr *)(&client_ip)), 
                       hash, selected_ep);
#endif
            }
          }
          
          // P2 Health: Find active endpoint starting from hashed position and retry on connect failure
          int attempts = 0;
          int found_active = 0;
          (void)found_active;  // May be used in future health check logic
          int connect_success = 0;
          
          for (attempts = 0; attempts < tepval->n_eps; attempts++) {
            int candidate = (selected_ep + attempts) % tepval->n_eps;
            
            // Skip inactive endpoints (health check marked them down)
            if (tepval->eps[candidate].inv != 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_debug("[STICKY_RETRY] Skipping inactive endpoint[%d]", candidate);
#endif
              continue;
            }
            
            // Try to connect to this endpoint
            epip = tepval->eps[candidate].xip;
            epport = tepval->eps[candidate].xport;
            epprotocol = tepval->eps[candidate].protocol;
            
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_info("[STICKY_TRY] Attempting endpoint[%d]: %s:%u (session_key='%s', attempt=%d/%d)",
                     candidate, 
                     inet_ntoa(*(struct in_addr *)(&epip)), 
                     ntohs(epport),
                     session_key,
                     attempts + 1,
                     tepval->n_eps);
#endif
            
            ep_sel->ep_cfds[0].ep_cfd = proxy_setup_ep_connect(epip, epport, (uint8_t)epprotocol, 
                                                               NULL, NULL, pfe, pp2hdr, pp2len);
            ep_sel->ep_cfds[0].addr.xip = epip;
            ep_sel->ep_cfds[0].addr.xport = epport;
            ep_sel->ep_cfds[0].addr.protocol = (uint8_t)epprotocol;
            
            if (ep_sel->ep_cfds[0].ep_cfd > 0) {
              // Connection successful!
              selected_ep = candidate;
              found_active = 1;
              connect_success = 1;
              
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_debug("[STICKY_SUCCESS] Connected to endpoint[%d]: %s:%u",
                       selected_ep, 
                       inet_ntoa(*(struct in_addr *)(&epip)), 
                       ntohs(epport));
#endif
              
              // P2 Task 2.3: Record connection success
              circuit_breaker_record_success(tepval, selected_ep);
              break;
            } else {
              // Connection failed - try next endpoint
              log_warn("[STICKY_FAIL] Connection failed to endpoint[%d] %s:%u, trying next...",
                       candidate,
                       inet_ntoa(*(struct in_addr *)(&epip)), 
                       ntohs(epport));
              
              // P2 Task 2.3: Record connection failure
              circuit_breaker_record_failure(tepval, candidate);
              
#ifdef HAVE_HTTP_TRACE
              // Store last attempted backend for tracing (will be used if all attempts fail)
              if (pfe) {
                pfe->backend_ip = epip;
                pfe->backend_port = ntohs(epport);  // Convert to host byte order
                pfe->ep_num = candidate;
              }
#endif
            }
          }
          
          if (!connect_success) {
            log_error("[STICKY] All endpoints failed for session (tried %d endpoints)", attempts);
            if (pfe) {
              const char *err_503 =
                  "HTTP/1.1 503 Service Unavailable\r\n"
                  "Content-Type: application/json\r\n"
                  "Connection: close\r\n"
                  "\r\n"
                  "{\"error\":\"service_unavailable\","
                  "\"detail\":\"all backend endpoints unreachable\"}\r\n";
              sp_send_local_outage(pfe, 503, err_503, strlen(err_503));
            }
            return -1;
          }
          
          // Setup successful connection
          ep_sel->ep_cfds[0].ep_num = selected_ep;
          sel = 1;

          // AI GW immediate session binding: store custom_session_header → ep NOW.
          // Normal (non-P/D) mode: vLLM backends do NOT return session IDs in their
          // responses, so the normal "learn from backend response" path never fires.
          // By storing here (on request, after a successful TCP connect) we guarantee
          // that Turn 2 of the same conversation hits PRIORITY 0 (learned binding)
          // instead of falling back to PRIORITY 1 (hash re-computation).
          if (tepval->session_header_enabled && !using_learned_session &&
              custom_session_header && custom_session_header[0] != '\0') {
            char imm_key[CONV_POOL_ID_MAX];
            snprintf(imm_key, sizeof(imm_key), "custom_%s_%s",
                     tepval->session_header_name, custom_session_header);
            if (store_conversation_endpoint(node, imm_key, selected_ep, tepval) == 0) {
              log_info("[NS_STICKY_STORE] stored '%s' → ep[%d]", imm_key, selected_ep);
            } else {
              log_warn("[NS_STICKY_STORE] FAILED to store '%s' → ep[%d] (calloc/lock failed?)", imm_key, selected_ep);
            }
          }

          // Session Learning: Store parameters in ep_sel to pass back to caller
          // Caller will mark CLIENT connection, which will be copied to BACKEND connection
          // CRITICAL FIX: Enable re-learning when previous learned endpoint failed (using_learned_session=0)
          // This allows sessions to be re-bound to healthy endpoints after failures
          // Conditions: (1) session_header_enabled, (2) not using valid learned session
          if (tepval->session_header_enabled && !using_learned_session) {
            // Store flag in ep_sel - caller will check this and set up learning
            ep_sel->ep_cfds[0].needs_learning = 1;
            strncpy(ep_sel->session_header_name, tepval->session_header_name, 
                    sizeof(ep_sel->session_header_name) - 1);
            ep_sel->session_header_name[sizeof(ep_sel->session_header_name) - 1] = '\0';
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[SESSION_LEARN_PENDING] Backend will learn '%s' → ep[%d] (relearn=%s)",
                      tepval->session_header_name, selected_ep,
                      custom_session_header ? "yes" : "no");
#endif
          }
        } else {
          // Original logic - connect to all ACTIVE endpoints (skip inactive)
          for (ep = 0; ep < tepval->n_eps; ep++) {
            // P2 Health: Skip inactive endpoints
            if (tepval->eps[ep].inv != 0) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
              log_debug("proxy_find_ep: Skipping inactive endpoint[%d] %s:%u",
                        ep, inet_ntoa(*(struct in_addr *)(&tepval->eps[ep].xip)), 
                        ntohs(tepval->eps[ep].xport));
#endif
              continue;
            }
            
            epip = tepval->eps[ep].xip;
            epport = tepval->eps[ep].xport;
            epprotocol = tepval->eps[ep].protocol;
            ep_sel->ep_cfds[sel].ep_cfd = proxy_setup_ep_connect(epip, epport, (uint8_t)epprotocol, 
                                                                 NULL, NULL, pfe, pp2hdr, pp2len);
            if (ep_sel->ep_cfds[sel].ep_cfd > 0) {
              ep_sel->ep_cfds[sel].ep_num = sel;
              sel++;
            } else {
#ifdef HAVE_HTTP_TRACE
              // Store last attempted backend for tracing
              if (pfe) {
                pfe->backend_ip = epip;
                pfe->backend_port = ntohs(epport);  // Convert to host byte order
                pfe->ep_num = ep;
              }
#endif
            }
          }
        }

        *rid = tepval->_id;
        *epv = tepval;
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG

#endif
#endif
        if (!sel && pfe) {
          const char *err_503 =
              "HTTP/1.1 503 Service Unavailable\r\n"
              "Content-Type: application/json\r\n"
              "Connection: close\r\n"
              "\r\n"
              "{\"error\":\"service_unavailable\","
              "\"detail\":\"all backend endpoints unreachable\"}\r\n";
          sp_send_local_outage(pfe, 503, err_503, strlen(err_503));
        }
        if (sel) {
          ep_sel->n_eps = sel;
          *seltype = tepval->select;
          
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
          log_debug("[CATALOG_CHECK] Before catalog assignment: sel=%d pfe=%p found_ent=%p", 
                    sel, pfe, found_ent);
          if (found_ent) {
            log_debug("[CATALOG_CHECK] found_ent->catalog_id=%d xip=%08x xport=%04x", 
                      found_ent->catalog_id, found_ent->key.xip, found_ent->key.xport);
          }
#endif
          // Load catalog_id from proxy_map_ent (simple, no eBPF complexity)
          if (pfe && found_ent) {
            pfe->catalog_id = found_ent->catalog_id;
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[CATALOG] pfe->catalog_id SET to %d for service %08x:%04x", 
                      pfe->catalog_id, xip, xport);
#endif
          } else {
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[CATALOG_WARNING] NOT setting catalog_id: pfe=%p found_ent=%p", pfe, found_ent);
#endif
          }
#endif
          
          return 0;
        }
#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG

#endif
#endif
        return -1;
      }
    }
    node = node->next;
  }

#ifdef HAVE_HTTP_TRACE
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_debug("[CATALOG_NOMATCH] No matching proxy entry found (xip=%08x xport=%04x)", xip, xport);
#endif
#endif
  return -1;
}

/* proxy_sock_init moved to sockproxy_conn.c */

/* proxy_drain_checker_thread moved to sockproxy_health.c */

// Conversation mapping cleanup thread - removes stale/expired mappings
void *
proxy_conversation_cleanup_thread(void *arg)
{
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */
  time_t now;
  uint32_t total_removed;
  
  while (proxy_struct->run) {
    // Cleanup every CONVERSATION_CLEANUP_INTERVAL seconds
    sleep(CONVERSATION_CLEANUP_INTERVAL);
    
    now = time(NULL);
    total_removed = 0;
    
    /* .1 — / two-pass gather-then-evict for P/D-enabled
     * ephash entries. Closes the recursive-rwlock UB documented in
     *.planning/phases/70-sockproxy-ha-sync/70-REVIEW.md.
     *
     * Lock hierarchy: sockproxy_internal.h:89-100 declares Pri-1 (proxy_struct->lock)
     * is the lowest-priority lock that any thread may hold. pd_session_evict()
     * internally re-acquires Pri-1 (rdlock) via pd_session_resolve_service_key().
     * POSIX rwlock recursion is undefined behaviour — so we MUST release
     * PROXY_LOCK() before calling pd_session_evict().
     *
     * The victims are used after PROXY_UNLOCK(): each is gathered with a
     * reference taken under the lock (sockproxy_pool.h), so a rule deleted
     * between the gather and the evict keeps its pool until the reference
     * is given back after the evict. */
    #define PROXY_PD_EVICT_GATHER_N 64
    proxy_epval_t *victims_stack[PROXY_PD_EVICT_GATHER_N];
    proxy_epval_t **victims = victims_stack;
    size_t n_v = 0, cap_v = PROXY_PD_EVICT_GATHER_N;

    PROXY_LOCK();

    proxy_map_ent_t *node = proxy_struct->head;
    while (node) {
      uint32_t node_removed = 0;

      /* conv_map two-pass block — scoped so its local `victims[]` struct
       * array does NOT shadow the outer P/D gather `victims` pointer below
 * (Pri-3 sibling pattern, predates). */
      {
        conversation_mapping_t *mapping, *tmp;
        /* Landmine L-6 batch list for emit-after-unlock. Bounded
         * to 256 victims per pass; further evictions land in the next 30s tick. */
        #define CONV_CLEANUP_EMIT_BATCH 256
        struct {
          char     conv_id[MAX_CONV_ID_LEN];
          int      ep_idx;
          uint64_t created_ts;
        } victims[CONV_CLEANUP_EMIT_BATCH];
        uint32_t n_victims = 0;

        pthread_rwlock_wrlock(&node->val.conv_lock);

        HASH_ITER(hh, node->val.conv_map, mapping, tmp) {
          // Remove mappings that haven't been accessed within TTL
          if (now - mapping->last_access_ts > CONVERSATION_MAPPING_TTL) {
            /* capture victim for emit-after-unlock. */
            if (n_victims < CONV_CLEANUP_EMIT_BATCH) {
              strncpy(victims[n_victims].conv_id, mapping->conv_id, MAX_CONV_ID_LEN - 1);
              victims[n_victims].conv_id[MAX_CONV_ID_LEN - 1] = '\0';
              victims[n_victims].ep_idx = mapping->ep_idx;
              victims[n_victims].created_ts = mapping->created_ts;
              n_victims++;
            }
            HASH_DEL(node->val.conv_map, mapping);
#ifdef HAVE_PROXY_EXTRA_DEBUG
            log_debug("[CONV_EXPIRE] Removed stale mapping '%s' → ep[%d] (last_access=%ld seconds ago, requests=%u)",
                      mapping->conv_id, mapping->ep_idx,
                      now - mapping->last_access_ts, mapping->request_count);
#endif
            free(mapping);
            node_removed++;

            // METRICS: Track conversation TTL expirations (TIER 3, Metric #13)
            atomic_fetch_add(&global_stats.conversation_ttl_expirations, 1);
          }
        }

        pthread_rwlock_unlock(&node->val.conv_lock);
        total_removed += node_removed;

        /* EMIT SITE #5 (sockproxy_ep.c) [PHASE_70_EMIT_EP_005] — cleanup-thread bulk DELETE.
         * Emit-after-unlock: conv_lock released above. Landmine L-6 compliant. */
        for (uint32_t i = 0; i < n_victims; i++) {
          proxy_sync_event_t _ev70;
          if (conv_build_sync_event(&_ev70, node, SYNC_CONV_DELETE, victims[i].conv_id,
                                    victims[i].ep_idx, victims[i].created_ts,
                                    (uint64_t)now, 0))
            llb_sockproxy_emit_sync_event(&_ev70);
        }
        #undef CONV_CLEANUP_EMIT_BATCH
      }

      /* P/D Session stickiness: GATHER P/D-enabled tepvals here (under
       * PROXY_LOCK Pri-1 wrlock). pd_session_evict() is called AFTER the
       * PROXY_UNLOCK() below to avoid recursive Pri-1 rdlock via
       * pd_session_resolve_service_key. See block-header comment for the
 * full lock-hierarchy rationale. */
      {
        proxy_epval_t *tepval, *tv_tmp;
        HASH_ITER(hh, node->val.ephash, tepval, tv_tmp) {
          if (tepval->pd_disagg_enabled) {
            if (n_v == cap_v) {
              cap_v *= 2;
              if (victims == victims_stack) {
                proxy_epval_t **heap = malloc(cap_v * sizeof *heap);
                if (!heap) {
                  /* Allocation failure: skip this tepval; the next 30s tick
                   * will retry. Do NOT abort the cleanup pass — best-effort
                   * eviction is preferable to dropping the whole tick. */
                  log_warn("[CONV_CLEANUP] gather array malloc failed at n_v=%zu cap_v=%zu — skipping spill",
                           n_v, cap_v);
                  cap_v = n_v;  /* stop trying to spill this tick */
                  goto skip_pd_gather;
                }
                memcpy(heap, victims_stack, n_v * sizeof *heap);
                victims = heap;
              } else {
                proxy_epval_t **heap = realloc(victims, cap_v * sizeof *heap);
                if (!heap) {
                  log_warn("[CONV_CLEANUP] gather array realloc failed at n_v=%zu cap_v=%zu — skipping spill",
                           n_v, cap_v);
                  cap_v = n_v;
                  goto skip_pd_gather;
                }
                victims = heap;
              }
            }
            sp_pool_get(tepval);
            victims[n_v++] = tepval;
          }
          skip_pd_gather:
          /* trie LRU eviction safety net. STAYS inline under PROXY_LOCK
           * — pd_trie_lock (Pri-5) does NOT recurse into proxy_struct->lock,
           * so the Pri-1 → Pri-5 hierarchy is preserved (RESEARCH Pitfall 11). */
          if (tepval->pd_trie) {
            pthread_rwlock_wrlock(&tepval->pd_trie_lock);
            pd_trie_evict_lru(tepval->pd_trie, 8192);
            pthread_rwlock_unlock(&tepval->pd_trie_lock);
          }
        }
      }

      node = node->next;
    }

    PROXY_UNLOCK();

    /* Pri-1 fully released — pd_session_evict() can safely re-acquire Pri-1
     * rdlock via pd_session_resolve_service_key(). Pri-1 alone is never a
     * hierarchy violation per sockproxy_internal.h:89-100. The gathered
     * pools are held by the references taken at the gather. */
    for (size_t i = 0; i < n_v; i++) {
      pd_session_evict(victims[i]);
      sp_pool_put(victims[i]);
    }
    if (victims != victims_stack) free(victims);
    #undef PROXY_PD_EVICT_GATHER_N

    if (total_removed > 0) {
      log_info("[CONV_CLEANUP] Removed %u expired conversation mappings (TTL=%d seconds)",
               total_removed, CONVERSATION_MAPPING_TTL);
    }
  }
  
  return NULL;
}

void *
proxy_run(void *arg)
{
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */
  // Start notification system for socket events (this blocks)
  notify_start(proxy_struct->ns);
  return NULL;
}

/* proxy_find_ep moved to sockproxy_conn.c */
/* alpn_select_callback moved to sockproxy_ssl.c */

/* proxy_free_fd_ctx, proxy_try_free_fd_ctx, proxy_delete_entry__ moved to sockproxy_conn.c */
/* SSL context management moved to sockproxy_ssl.c */
/* WRR algorithms moved to sockproxy_lb.c */

/* US-PD801: Old P/D RR/WRR selection functions (pd_rr_select_from_role,
 * pd_wrr_select_from_role, pd_select_worker_pair) have been deleted.
 * will implement pd_select_prefill/pd_select_decode with 3-tier logic.
 */
