/*
 * Copyright (c) 2024 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */

/*
 * sockproxy_metrics.c - Prometheus metrics collection and global statistics.
 *
 * Moved from sockproxy.c section 5 (lines ~305-515 in the original monolith).
 * See sockproxy_refactoring_plan.md §6.8 and §3.P7.
 *
 * Contents:
 *   - global_stats authoritative definition
 *   - proxy_set_service_catalog (catalog deep-inspection API)
 *   - proxy_get_metrics (CGO export to Go prometheus scraper)
 *   - record_latency_sample (TTFB histogram helper)
 */

/* Standard library */
#include <stdatomic.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

/* uthash MUST precede sockproxy.h (provides UT_hash_handle, HASH_COUNT) */
#include "uthash.h"

/* Logging */
#include "log.h"

/* Internal shared types */
#include "sockproxy_internal.h"    /* proxy_struct_t, proxy_struct, PROXY_LOCK */
#include "sockproxy_metrics.h"
#include "sockproxy_kv_exact.h"    /* KV_STAGE_* enum + record_kv_stage contract */
#include "sockproxy_hc.h"          /* hc_metrics_fill */
#include "sockproxy_hold.h"        /* sp_hold_metrics_fill */

/* =========================================================================
 * Internal forward declarations
 * ========================================================================= */

/*
 * cmp_proxy_ent - compare two proxy_ent_t for equality (xip/xport/proto).
 * Defined (non-static) in sockproxy.c; moves to sockproxy_conn.c in.
 * See sockproxy_refactoring_plan.md §6.2
 */
bool cmp_proxy_ent(proxy_ent_t *e1, proxy_ent_t *e2);

/* =========================================================================
 * Global statistics authoritative definition.
 * Declared extern in sockproxy.h so all TUs that include sockproxy.h
 * can write counters via atomic_fetch_add without an additional include.
 * ========================================================================= */
proxy_global_stats_t global_stats = {0};

/* P/D buffer overflow counter increment — called from sockproxy_pd.c */
void pd_kv_overflow_inc(void) {
  atomic_fetch_add(&global_stats.pd_kv_params_overflow, 1);
}

/* =========================================================================
 * Catalog / deep-inspection API
 * ========================================================================= */

/*
 * proxy_set_service_catalog - associate catalog_id with a service entry.
 * Called from Go CGO to arm per-service deep inspection.
 */
int proxy_set_service_catalog(uint32_t xip, uint16_t xport, uint8_t protocol,
                               uint16_t catalog_id) {
  if (!proxy_struct) {
    log_error("[CATALOG] proxy_struct not initialized");
    return -1;
  }

  proxy_ent_t key = {0};
  key.xip = xip;
  key.xport = xport;
  key.protocol = protocol;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (cmp_proxy_ent(&node->key, &key)) {
      node->catalog_id = catalog_id;
      PROXY_UNLOCK();
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[CATALOG] Set catalog_id=%d for service %08x:%04x proto=%d",
                catalog_id, xip, xport, protocol);
#endif
      return 0;
    }
    node = node->next;
  }
  PROXY_UNLOCK();

  log_error("[CATALOG] Service not found: %08x:%04x proto=%d", xip, xport, protocol);
  return -1;
}

/* =========================================================================
 * Prometheus metrics export
 * ========================================================================= */

/*
 * proxy_get_metrics - return a flat snapshot of all runtime counters and gauges.
 * Called by Go CGO (api/prometheus/sockproxy_metrics.go) on every scrape cycle.
 *
 * ABI contract: field order in proxy_metrics_snapshot_t MUST match the CGO block
 * in sockproxy_metrics.go.  See sockproxy_refactoring_plan.md §3.P7.
 */
proxy_metrics_snapshot_t proxy_get_metrics(void) {
    proxy_metrics_snapshot_t snapshot = {0};

    /* TIER 1 + TIER 2 + TIER 3: Copy atomic counters (lock-free reads) */
    snapshot.cache_high_water_events = atomic_load(&global_stats.cache_high_water_triggers);
    snapshot.conversation_hits = atomic_load(&global_stats.conversation_hits);
    snapshot.conversation_misses = atomic_load(&global_stats.conversation_misses);
    snapshot.h2_total_streams = atomic_load(&global_stats.h2_total_streams);
    snapshot.chunked_responses = atomic_load(&global_stats.chunked_responses);
    snapshot.cache_drain_partial = atomic_load(&global_stats.cache_drain_partial);
    snapshot.peer_eof_graceful = atomic_load(&global_stats.peer_eof_graceful);
    snapshot.conversation_ttl_expired = atomic_load(&global_stats.conversation_ttl_expirations);

    /* L7 Metrics: HTTP Response Counters */
    snapshot.http_responses_total = atomic_load(&global_stats.http_responses_total);
    snapshot.http_status_2xx = atomic_load(&global_stats.http_status_2xx);
    snapshot.http_status_3xx = atomic_load(&global_stats.http_status_3xx);
    snapshot.http_status_4xx = atomic_load(&global_stats.http_status_4xx);
    snapshot.http_status_5xx = atomic_load(&global_stats.http_status_5xx);

    /* L7 Metrics: TTFB Latency Histogram Buckets */
    for (int i = 0; i < 12; i++) {
        snapshot.latency_bucket[i] = atomic_load(&global_stats.latency_bucket[i]);
    }
    snapshot.latency_sum_us = atomic_load(&global_stats.latency_sum_us);
    snapshot.latency_count = atomic_load(&global_stats.latency_count);

    /* GAUGES: Count current runtime state (requires traversal) */
    snapshot.active_connections = 0;
    snapshot.active_ssl_connections = 0;
    snapshot.cache_backpressure_active = 0;
    snapshot.conversation_sessions = 0;
    snapshot.h2_sessions = atomic_load(&global_stats.h2_sessions);

    /* Relay-cache footprint. Backpressure is decided per connection against
     * PROXY_CACHE_HIGH_WATER, so the aggregate the process holds is reported
     * nowhere else. Summed in the walk that is already happening rather than
     * kept as a running atomic: the cache add/drain path is hot and this is a
     * scrape-rate gauge. cache_total_size is read without the per-entry cache
     * lock, as cache_backpressure already is just below — a gauge tolerates a
     * torn read, and taking the entry lock under PROXY_LOCK would invert the
     * order the drain path takes them in. */
    snapshot.cache_bytes_total = 0;
    snapshot.cache_bytes_max_conn = 0;
    snapshot.cache_conns_queued = 0;

    PROXY_LOCK();
    proxy_map_ent_t *node = proxy_struct->head;
    while (node) {
        proxy_fd_ent_t *pfe = node->val.fdlist;
        while (pfe) {
            snapshot.active_connections++;
            /* A leg still in its handshake has no TLS session yet. */
            if (pfe->ssl && !atomic_load_explicit(&pfe->tls_hs, memory_order_relaxed)) {
                snapshot.active_ssl_connections++;
            }
            if (pfe->cache_backpressure) {
                snapshot.cache_backpressure_active++;
            }
            if (pfe->cache_total_size) {
                uint64_t cb = (uint64_t)pfe->cache_total_size;
                snapshot.cache_bytes_total += cb;
                snapshot.cache_conns_queued++;
                if (cb > snapshot.cache_bytes_max_conn) {
                    snapshot.cache_bytes_max_conn = cb;
                }
            }
            pfe = pfe->next;
        }

        /* Count conversation sessions */
        pthread_rwlock_rdlock(&node->val.conv_lock);
        snapshot.conversation_sessions += HASH_COUNT(node->val.conv_map);
        pthread_rwlock_unlock(&node->val.conv_lock);

        /* OBS-01: Count active P/D sessions and trie nodes */
        {
            proxy_epval_t *tepval, *tmp_epval;
            HASH_ITER(hh, node->val.ephash, tepval, tmp_epval) {
                if (tepval->pd_disagg_enabled) {
                    /* Endpoint occupancy is independent of cached session count. */
                    for (int ep = 0; ep < tepval->n_eps; ep++) {
                        uint64_t units = atomic_load(&tepval->pd_ep_loads[ep].active_conns);
                        if (tepval->ep_role[ep] == 1) {
                            snapshot.pd_prefill_inflight += units;
                        } else if (tepval->ep_role[ep] == 2) {
                            snapshot.pd_decode_inflight += units;
                        }
                    }
                    /* Clients parked on a prefill endpoint's queue: the per-EP
                     * FIFO's live count under its own lock (taken under
                     * PROXY_LOCK here as at every other site). A connection's
                     * pd_phase is the owner worker's and is not read here. */
                    pthread_mutex_lock(&tepval->pd_parked_lock);
                    for (int ep = 0; ep < tepval->n_eps; ep++) {
                        snapshot.pd_parked_connections += tepval->pd_parked[ep].count;
                    }
                    pthread_mutex_unlock(&tepval->pd_parked_lock);
                    pthread_rwlock_rdlock(&tepval->pd_session_lock);
                    snapshot.pd_sessions_active += HASH_COUNT(tepval->pd_session_map);
                    pthread_rwlock_unlock(&tepval->pd_session_lock);
                    if (tepval->pd_trie) {
                        pthread_rwlock_rdlock(&tepval->pd_trie_lock);
                        snapshot.pd_trie_nodes += pd_trie_node_count(tepval->pd_trie);
                        pthread_rwlock_unlock(&tepval->pd_trie_lock);
                    }
                }
            }
        }

        node = node->next;
    }
    PROXY_UNLOCK();

    /* CHWBL load imbalance (optional - GPU routing) */
    snapshot.chwbl_load_imbalance_ratio = 0.0f;
#ifdef HAVE_DP_GPU_ROUTING
    /* Implementation deferred -- see GPU integration */

    /* P/D Disaggregation counters */
    snapshot.pd_kv_params_overflow = atomic_load(&global_stats.pd_kv_params_overflow);
    snapshot.pd_cb_flips           = atomic_load(&global_stats.pd_cb_flips);
    snapshot.pd_fallback_to_normal = atomic_load(&global_stats.pd_fallback_to_normal);
#endif

    /* P/D Buffer overflow counter */
    snapshot.pd_kv_params_overflow = atomic_load(&global_stats.pd_kv_params_overflow);

    /* P/D Production Hardening counters */
    snapshot.pd_cb_flips = atomic_load(&global_stats.pd_cb_flips);
    snapshot.pd_fallback_to_normal = atomic_load(&global_stats.pd_fallback_to_normal);

    /* Failover observability counters */
    snapshot.pd_prefill_ep_died         = atomic_load(&global_stats.pd_prefill_ep_died);
    snapshot.pd_decode_ep_died          = atomic_load(&global_stats.pd_decode_ep_died);
    snapshot.pd_decode_zero_byte_eof    = atomic_load(&global_stats.pd_decode_zero_byte_eof);
    snapshot.pd_connect_failover        = atomic_load(&global_stats.pd_connect_failover);
    snapshot.lb_select_failure_shutdown = atomic_load(&global_stats.lb_select_failure_shutdown);
    snapshot.hdr_deadline_drops         = atomic_load(&global_stats.hdr_deadline_drops);

    /* Same-EP reconnect counters (tail-appended snapshot fields). */
    snapshot.pd_connect_retry_same_ep    = atomic_load(&global_stats.pd_connect_retry_same_ep);
    snapshot.pd_connect_retry_same_ep_ok = atomic_load(&global_stats.pd_connect_retry_same_ep_ok);

    /* SGLang P/D dual-dispatch counters */
    snapshot.pd_sg_prefill_abort_decode = atomic_load(&global_stats.pd_sg_prefill_abort_decode);
    snapshot.pd_sg_decode_close_drain   = atomic_load(&global_stats.pd_sg_decode_close_drain);
    snapshot.pd_sg_room_retry           = atomic_load(&global_stats.pd_sg_room_retry);
    snapshot.pd_sg_prefill_reject_relay = atomic_load(&global_stats.pd_sg_prefill_reject_relay);
    snapshot.pd_sg_oversize_reject      = atomic_load(&global_stats.pd_sg_oversize_reject);

    /* TRT-LLM sequential-dialect counters */
    snapshot.pd_trt_ctx_early_exit      = atomic_load(&global_stats.pd_trt_ctx_early_exit);
    /* P/D session and trie gauges — populated from PROXY_LOCK ephash walk above */

    /* KV Tier 1.5 routing diagnostics — storage only in plan 42-01; */
    /* increments land in plan 42-02 when pd_kv_exact_select guards call atomic_fetch_add. */
    snapshot.pd_kv_t15_miss_mode_off     = atomic_load(&global_stats.pd_kv_t15_miss_mode_off);
    snapshot.pd_kv_t15_miss_warmup       = atomic_load(&global_stats.pd_kv_t15_miss_warmup);
    snapshot.pd_kv_t15_miss_text_empty   = atomic_load(&global_stats.pd_kv_t15_miss_text_empty);
    snapshot.pd_kv_t15_miss_model_empty  = atomic_load(&global_stats.pd_kv_t15_miss_model_empty);
    snapshot.pd_kv_t15_miss_tokenize     = atomic_load(&global_stats.pd_kv_t15_miss_tokenize);
    snapshot.pd_kv_t15_miss_hashes       = atomic_load(&global_stats.pd_kv_t15_miss_hashes);
    snapshot.pd_kv_t15_miss_no_worker    = atomic_load(&global_stats.pd_kv_t15_miss_no_worker);
    snapshot.pd_kv_t15_miss_excluded     = atomic_load(&global_stats.pd_kv_t15_miss_excluded);
    snapshot.pd_kv_t15_miss_shallow      = atomic_load(&global_stats.pd_kv_t15_miss_shallow);
    snapshot.pd_kv_t15_miss_not_ready    = atomic_load(&global_stats.pd_kv_t15_miss_not_ready);
    snapshot.pd_kv_t15_miss_api_mode     = atomic_load(&global_stats.pd_kv_t15_miss_api_mode);
    snapshot.pd_kv_t15_miss_unsupported  = atomic_load(&global_stats.pd_kv_t15_miss_unsupported);
    snapshot.pd_kv_t15_miss_runtime_fault = atomic_load(&global_stats.pd_kv_t15_miss_runtime_fault);
    snapshot.pd_kv_t15_fallthrough_total = atomic_load(&global_stats.pd_kv_t15_fallthrough_total);

    /* (OBS-01): CB proactive heal (global_stats) + per-EP
 * admission counters (file-static in sockproxy_pd.c — exported
     * via the pd_admission_stats_get accessor; see sockproxy_metrics.h). */
    snapshot.pd_cb_proactive_heal = atomic_load(&global_stats.pd_cb_proactive_heal);
    snapshot.pd_admission_shed    = pd_admission_stats_get(0);
    snapshot.pd_admission_queued  = pd_admission_stats_get(1);
    /* Struct position differs from these two (tail-append contract) but the
     * source is the same accessor seam. */
    snapshot.pd_admission_overflow_shed = pd_admission_stats_get(2);

    snapshot.proxy_context_inflight = atomic_load(&global_stats.pd_admission_total_inflight);
    snapshot.proxy_accept_blocked   = atomic_load(&global_stats.pd_admission_total_blocked);
    snapshot.proxy_accept_bound     = pd_max_total_inflight();

    hc_metrics_fill(&snapshot);
    sp_hold_metrics_fill(&snapshot);

    /* Tier-1.5 per-stage cost and match depth (cumulative le buckets,
     * populated by record_kv_stage / record_kv_blocks). */
    for (int s = 0; s < KV_N_STAGES; s++) {
        for (int o = 0; o < KV_N_STAGE_OUTCOMES; o++) {
            for (int i = 0; i < KV_STAGE_N_BUCKETS; i++) {
                snapshot.kv_stage_bucket[s][o][i] =
                    atomic_load(&global_stats.kv_stage_buckets[s][o][i]);
            }
            snapshot.kv_stage_sum_us[s][o] = atomic_load(&global_stats.kv_stage_sum_us[s][o]);
            snapshot.kv_stage_count[s][o]  = atomic_load(&global_stats.kv_stage_count[s][o]);
        }
    }
    for (int k = 0; k < KV_N_BLOCKS_KINDS; k++) {
        for (int i = 0; i < KV_BLOCKS_N_BUCKETS; i++) {
            snapshot.kv_blocks_bucket[k][i] = atomic_load(&global_stats.kv_blocks_bucket[k][i]);
        }
        snapshot.kv_blocks_sum[k]   = atomic_load(&global_stats.kv_blocks_sum[k]);
        snapshot.kv_blocks_count[k] = atomic_load(&global_stats.kv_blocks_count[k]);
    }

    /* Unfinished streams by reason, with age at the end. */
    for (int r = 0; r < ABANDON_REASONS; r++) {
        snapshot.stream_abandon_total[r] = atomic_load(&global_stats.stream_abandon.total[r]);
        for (int i = 0; i < ABANDON_N_BUCKETS; i++) {
            snapshot.stream_abandon_age_bucket[r][i] =
                atomic_load(&global_stats.stream_abandon.age_bucket[r][i]);
        }
        snapshot.stream_abandon_age_sum_s[r] = atomic_load(&global_stats.stream_abandon.age_sum_s[r]);
        snapshot.stream_abandon_age_count[r] = atomic_load(&global_stats.stream_abandon.age_count[r]);
    }
    snapshot.stream_stall_abort_sec = sp_sse_stall_abort_sec();
    sp_pool_counts(&snapshot.pools_live, &snapshot.pools_freed_total);
    snapshot.pd_terminator_synthesized = atomic_load(&global_stats.pd_terminator_synthesized);
    snapshot.reap_fallback = atomic_load(&global_stats.reap_fallback);
    snapshot.route_host_missing = atomic_load(&global_stats.route_host_missing);
    for (int r = 0; r < 3; r++) {
        snapshot.tls_hs_drops[r] = atomic_load(&global_stats.tls_hs_drops[r]);
    }
    snapshot.tls_hs_pending = proxy_tls_hs_pending();
    snapshot.tls_hs_evicted = atomic_load(&global_stats.tls_hs_evicted);
    snapshot.bepool_reuse = atomic_load(&global_stats.bepool_reuse);
    snapshot.bepool_idle = proxy_bepool_parked_count();
    snapshot.bepool_unanswered = atomic_load(&global_stats.bepool_unanswered);

    return snapshot;
}

/* =========================================================================
 * Queue-depth update (COMP-07)
 * ========================================================================= */

/*
 * llb_ai_update_ep_queue_depth - update per-EP queued_requests from Go vLLM scraper.
 * Iterates proxy_struct to find the service matching (service_ip, service_port)
 * and atomically stores queued_requests for the given ep_index.
 */
void
llb_ai_update_ep_queue_depth(uint32_t service_ip, uint16_t service_port,
                             int ep_index, uint32_t queued_requests)
{
  if (!proxy_struct || ep_index < 0 || ep_index >= MAX_PROXY_EP) return;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (node->key.xip == service_ip && node->key.xport == service_port) {
      proxy_epval_t *tepval = node->val.ephash;
      /* A P/D pool's scorers read the depth; an AI pool's adaptive
       * ceiling does too (sp_fc_adapt_signal). */
      if (tepval && (tepval->pd_disagg_enabled || tepval->ai_gw_mode) &&
          ep_index < tepval->n_eps) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        atomic_store(&tepval->pd_ep_loads[ep_index].queued_requests, queued_requests);
        /* H-17: stamp freshness so scorers can distrust a value the scraper
         * has stopped refreshing (dead/unreachable EP). */
        atomic_store(&tepval->pd_ep_loads[ep_index].last_update_ts,
                     (uint64_t)ts.tv_sec);
      }
      PROXY_UNLOCK();
      return;
    }
    node = node->next;
  }
  PROXY_UNLOCK();
}

/*
 * llb_ai_update_ep_capacity - update per-EP advertised KV capacity
 * (num_gpu_blocks) from the Go vLLM scraper. It shares the TRAVERSAL shape of
 * llb_ai_update_ep_queue_depth above (PROXY_LOCK + atomic_store, MAX_PROXY_EP
 * bound, pd_disagg + n_eps guard), but it is deliberately NOT a mirror of it:
 * this writer does not stamp last_update_ts, and must not start.
 *
 * The asymmetry is load-bearing. There is exactly ONE last_update_ts per
 * endpoint and it carries a single meaning - when the scraper last refreshed
 * queued_requests - with pd_queued_is_fresh as its only reader. Stamping it
 * here would let a live capacity push keep the timestamp fresh while
 * queue-depth scraping was dead, so a stale queued_requests would read as
 * FRESH and the staleness guard would silently stop working: a dead endpoint
 * whose last report was queue=0 goes back to looking least-loaded forever,
 * which is the exact failure that guard exists to prevent. If num_gpu_blocks
 * ever needs a freshness guard of its own, it needs its OWN timestamp field.
 *
 * A 0 advertisement is stored as-is and clamped to 1 at read time by
 * pd_kv_clamp_capacity (never divide-by-zero).
 */
void
llb_ai_update_ep_capacity(uint32_t service_ip, uint16_t service_port,
                          int ep_index, uint32_t num_gpu_blocks)
{
  if (!proxy_struct || ep_index < 0 || ep_index >= MAX_PROXY_EP) return;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (node->key.xip == service_ip && node->key.xport == service_port) {
      proxy_epval_t *tepval = node->val.ephash;
      if (tepval && tepval->pd_disagg_enabled && ep_index < tepval->n_eps) {
        atomic_store(&tepval->pd_ep_loads[ep_index].num_gpu_blocks, num_gpu_blocks);
      }
      PROXY_UNLOCK();
      return;
    }
    node = node->next;
  }
  PROXY_UNLOCK();
}

/*
 * llb_ai_update_ep_kv_usage - update per-EP decode KV-cache pressure from the
 * Go vLLM scraper. Same traversal shape as llb_ai_update_ep_capacity above
 * (PROXY_LOCK + atomic_store, MAX_PROXY_EP bound, pd_disagg + n_eps guard) and
 * the same deliberate asymmetry: this writer does NOT stamp last_update_ts
 * (see the capacity bridge's comment for why that would break the staleness
 * guard). The queue-depth bridge, called from the same scraper sample, owns
 * the stamp, so a kv value is exactly as fresh as the queue depth beside it.
 *
 * Encoding: the cgo contract is 0..100 or PD_KV_USAGE_UNKNOWN (0xFF). The
 * field stores pct + 1 so that 0 — the value of a zero-filled pool that no
 * scraper has ever written (sp_pool_alloc memset; pd_ep_loads[] has no init
 * site) — means "unknown". Any out-of-range input is stored as unknown rather
 * than clamped: a broken signal must never look like a reading.
 */
void
llb_ai_update_ep_kv_usage(uint32_t service_ip, uint16_t service_port,
                          int ep_index, uint32_t kv_usage_pct)
{
  uint8_t enc = (kv_usage_pct <= 100) ? (uint8_t)(kv_usage_pct + 1) : 0;

  if (!proxy_struct || ep_index < 0 || ep_index >= MAX_PROXY_EP) return;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (node->key.xip == service_ip && node->key.xport == service_port) {
      proxy_epval_t *tepval = node->val.ephash;
      if (tepval && tepval->pd_disagg_enabled && ep_index < tepval->n_eps) {
        atomic_store(&tepval->pd_ep_loads[ep_index].kv_usage_enc, enc);
      }
      PROXY_UNLOCK();
      return;
    }
    node = node->next;
  }
  PROXY_UNLOCK();
}

/*
 * llb_ai_ctrl_update_ep -: store the global-controller advisory
 * packed instruction word for one EP (state bits 31-24, weight bits 7-0 — see
 * PD_CTRL_* in sockproxy.h). Byte-for-byte mirror of llb_ai_update_ep_queue_depth
 * above (PROXY_LOCK + atomic_store, MAX_PROXY_EP bound, pd_disagg + n_eps guard)
 * — the only differences are the field stored (pd_ctrl_ep[ep_index]) and the
 * value source (the Go applier's merged snapshot, validated Go-side in :
 * weight<=100, state in the aictrl.v1 enum). This function and
 * llb_ai_ctrl_set_mode below are the SOLE writers of the pd_ctrl_* fields; the
 * selection path only ever atomic_load's them. No malloc/free/pointer swap —
 * the Phase-89/90/93 UAF class is structurally excluded.
 */
void
llb_ai_ctrl_update_ep(uint32_t service_ip, uint16_t service_port,
                      int ep_index, uint32_t packed)
{
  if (!proxy_struct || ep_index < 0 || ep_index >= MAX_PROXY_EP) return;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (node->key.xip == service_ip && node->key.xport == service_port) {
      proxy_epval_t *tepval = node->val.ephash;
      if (tepval && tepval->pd_disagg_enabled && ep_index < tepval->n_eps) {
        atomic_store(&tepval->pd_ctrl_ep[ep_index], packed);
      }
      PROXY_UNLOCK();
      return;
    }
    node = node->next;
  }
  PROXY_UNLOCK();
}

/*
 * llb_ai_ctrl_set_mode -: store the per-service controller mode
 * ladder scalar (0 = controller absent/autonomous => pd_select_prefill skips ALL
 * controller work, the G3 byte-identical hot path). Byte-for-byte mirror of
 * llb_ai_update_ep_queue_depth above (PROXY_LOCK + atomic_store, pd_disagg
 * guard) — the only differences are the field stored (pd_ctrl_mode, a service-
 * level _Atomic uint8_t, so there is no ep_index parameter/bounds pair) and the
 * value source (the Go applier's mode ladder). Sole writer discipline as
 * llb_ai_ctrl_update_ep.
 */
void
llb_ai_ctrl_set_mode(uint32_t service_ip, uint16_t service_port, uint8_t mode)
{
  if (!proxy_struct) return;

  PROXY_LOCK();
  proxy_map_ent_t *node = proxy_struct->head;
  while (node) {
    if (node->key.xip == service_ip && node->key.xport == service_port) {
      proxy_epval_t *tepval = node->val.ephash;
      if (tepval && tepval->pd_disagg_enabled) {
        atomic_store(&tepval->pd_ctrl_mode, mode);
      }
      PROXY_UNLOCK();
      return;
    }
    node = node->next;
  }
  PROXY_UNLOCK();
}

/* =========================================================================
 * Latency histogram helper
 * ========================================================================= */

/* Bucket upper boundaries in microseconds (must match Go CGO bucketBounds) */
static const uint64_t latency_bucket_bounds_us[12] = {
    1000, 5000, 10000, 25000, 50000, 100000,
    250000, 500000, 1000000, 2500000, 5000000, 10000000
};

/*
 * get_timestamp_ns - current wall-clock time in nanoseconds (CLOCK_REALTIME).
 * Lives here (always-compiled metrics unit) rather than sockproxy_trace.c so the
 * TTFB path resolves it in default builds; the trace subsystem (HAVE_HTTP_TRACE)
 * is optional but the TTFB histogram is a first-class L7 metric.
 */
uint64_t get_timestamp_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/*
 * record_latency_sample - record one TTFB latency data point.
 * Called from proxy_try_epxmit; will move to sockproxy_http.c in.
 * Non-static so sockproxy.c can call it until extraction.
 */
void record_latency_sample(uint64_t latency_us) {
    for (int i = 0; i < 12; i++) {
        if (latency_us <= latency_bucket_bounds_us[i]) {
            atomic_fetch_add(&global_stats.latency_bucket[i], 1);
        }
    }
    atomic_fetch_add(&global_stats.latency_sum_us, latency_us);
    atomic_fetch_add(&global_stats.latency_count, 1);
}

/* =========================================================================
 * Per-stage hot-path histogram
 * ========================================================================= */

/*
 * record_kv_stage - accumulate one per-stage µs timing for (stage, outcome).
 *
 * The C3 routing-overhead breakdown: each of the 4 Tier-1.5 stages
 * (tokenize / CBOR+hash / CGO best_worker / scan) carries its own 12-bucket
 * µs histogram, split by the hit/miss outcome so the per-stage cost can be
 * reported on BOTH the cache-hit and the cache-miss (Tier-2 fallthrough) path.
 *
 * Off-path accumulation ONLY — a fixed-bucket atomic_fetch_add mirror of
 * record_latency_sample with NO synchronous logging (: a fprintf in
 * the timed path would perturb the very latency C3 measures). The bucket bounds
 * reuse latency_bucket_bounds_us[] so the "must match Go CGO bucketBounds"
 * parity note above covers the per-stage histograms too.
 *
 * Bounds-checked: an out-of-range stage or outcome is a silent no-op (V5 — a
 * caller bug must not index past the fixed arrays).
 */
void record_kv_stage(int stage, int is_hit, uint64_t latency_us) {
    if (stage < 0 || stage >= KV_N_STAGES) return;
    int outcome = is_hit ? KV_STAGE_OUTCOME_HIT : KV_STAGE_OUTCOME_MISS;
    if (outcome < 0 || outcome >= KV_N_STAGE_OUTCOMES) return;  /* defensive */
    /* Cumulative (Prometheus le-bucket) form, byte-identical to
     * record_latency_sample: increment EVERY bucket whose bound >= latency. */
    for (int i = 0; i < KV_STAGE_N_BUCKETS; i++) {
        if (latency_us <= latency_bucket_bounds_us[i]) {
            atomic_fetch_add(&global_stats.kv_stage_buckets[stage][outcome][i], 1);
        }
    }
    atomic_fetch_add(&global_stats.kv_stage_sum_us[stage][outcome], latency_us);
    atomic_fetch_add(&global_stats.kv_stage_count[stage][outcome], 1);
}

/* Match-depth bucket upper bounds in BLOCKS (must match kvBlocksBounds in
 * api/prometheus/kv_exact_metrics.go). Powers of two from one block to the
 * 2048-block chain a 32k-token prompt makes at block size 16; the 4096-token
 * KV_MAX_TOKENS cap puts every prompt at or under 256 for block size 16, the
 * wider bounds cover smaller block sizes and future caps. */
static const uint64_t kv_blocks_bucket_bounds[KV_BLOCKS_N_BUCKETS] = {
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048
};

static void record_kv_blocks_one(int kind, uint64_t blocks) {
    for (int i = 0; i < KV_BLOCKS_N_BUCKETS; i++) {
        if (blocks <= kv_blocks_bucket_bounds[i]) {
            atomic_fetch_add(&global_stats.kv_blocks_bucket[kind][i], 1);
        }
    }
    atomic_fetch_add(&global_stats.kv_blocks_sum[kind], blocks);
    atomic_fetch_add(&global_stats.kv_blocks_count[kind], 1);
}

void record_kv_blocks(int prompt_blocks, int overlap_blocks) {
    if (prompt_blocks < 0) return;
    if (overlap_blocks < 0) overlap_blocks = 0;
    if (overlap_blocks > prompt_blocks) overlap_blocks = prompt_blocks;
    record_kv_blocks_one(KV_BLOCKS_PROMPT, (uint64_t)prompt_blocks);
    record_kv_blocks_one(KV_BLOCKS_OVERLAP, (uint64_t)overlap_blocks);
}
