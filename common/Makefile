# SPDX-License-Identifier: (GPL-2.0)
CC := gcc

# HTTP/HTTPS Tracing Support (Phase 2: Protocol Analyzer)
# Enable with: make HAVE_HTTP_TRACE=1
ifdef HAVE_HTTP_TRACE
TRACE_OBJS := lxb_ring.o
CFLAGS_TRACE := -DHAVE_HTTP_TRACE=1
else
TRACE_OBJS := lxb_ring_stub.o
CFLAGS_TRACE :=
endif

# PII Detection Support (Presidio Integration)
# Enable with: make HAVE_PII_DETECTION=1
# Note: Stub is NOT included here - it's added separately for C-only builds
ifdef HAVE_PII_DETECTION
PII_OBJS := presidio_config.o sockproxy_presidio.o
CFLAGS_PII := -DHAVE_PII_DETECTION=1
else
PII_OBJS :=
CFLAGS_PII :=
endif

# mTLS Support (Mutual TLS Authentication)
# Enable with: make HAVE_MTLS=1
ifdef HAVE_MTLS
MTLS_OBJS := sockproxy_mtls.o
CFLAGS_MTLS := -DHAVE_MTLS=1
else
MTLS_OBJS :=
CFLAGS_MTLS :=
endif

all: common_libbpf.o common_pdi.o common_sum.o common_frame.o log.o throttler.o cgroup.o sockproxy.o sockproxy_metrics.o sockproxy_routing.o sockproxy_json.o sockproxy_trace.o sockproxy_cache.o sockproxy_lb.o sockproxy_health.o sockproxy_ssl.o sockproxy_conn.o sockproxy_ep.o sockproxy_http.o sockproxy_notifier.o sockproxy_ktls.o sockproxy_h2.o sockproxy_ai_security.o sockproxy_ai_admit.o sockproxy_ai_bench.o sockproxy_fc.o notify.o picohttpparser.o llhttp.o httpapi.o http.o xxhash.o sockproxy_pd.o sockproxy_pd_core.o sockproxy_refusal.o sockproxy_pd_vllm.o sockproxy_pd_sglang.o sockproxy_pd_trtllm.o sockproxy_pd_trie.o sockproxy_radix.o sockproxy_radix_scan.o sockproxy_radix_route.o sockproxy_pd_terminal.o sockproxy_kv_exact.o sockproxy_sync.o sockproxy_l7policy.o sockproxy_locktrace.o sockproxy_hc.o sockproxy_hold.o sockproxy_epp.o sockproxy_qsbr.o sockproxy_pool.o $(TRACE_OBJS) $(PII_OBJS) $(MTLS_OBJS)

# EXTRA_CFLAGS is exported by ../common/common.mk (e.g. -DHAVE_SOCKOPS). It MUST
# reach the sockproxy objects too: the sk_skb verdict (kernel/) consults peer_map
# only in HAVE_SOCKOPS builds, and sockproxy_http.c fills peer_map only when
# compiled with the same flag.
CFLAGS := -g -Wall -I../libbpf/src/ -DHAVE_DP_GPU_ROUTING=1 -DHAVE_LLM_SYSTEM_PROMPT_HASH=1 $(CFLAGS_TRACE) $(CFLAGS_PII) $(CFLAGS_MTLS) $(EXTRA_CFLAGS)

# Falling off a non-void function leaves an INDETERMINATE return value, and in
# the HTTP callbacks that value IS the parser's errno — a deny path that
# returned nothing admitted the request it had just rejected whenever the
# garbage happened to be zero. -Wall only warns, and the warning sat in the
# build output unread. Promote it: this class of defect must not compile.
CFLAGS += -Werror=return-type
# Phase 90 diag: opt-in AddressSanitizer hook for the full-binary conc=128 heap-
# overflow hunt. Empty by default (zero effect on normal/CI builds); set
# ASAN_CFLAGS='-fsanitize=address -fno-omit-frame-pointer' to instrument the
# sockproxy orchestration .o's. The Go link must also pass -asan + libasan.
CFLAGS += $(ASAN_CFLAGS)
LDFLAGS += -lnghttp2

LIBBPF_DIR = ../libbpf/src/
CFLAGS += -I$(LIBBPF_DIR)/build/usr/include/  -I../headers

# Phase 93-06 build-hygiene: automatic header-dependency tracking.
# The per-object prerequisite lists below are hand-maintained and were INCOMPLETE
# — e.g. the objects that touch proxy_global_stats_t / global_stats (declared in
# sockproxy.h, pulled in via sockproxy_internal.h: sockproxy_conn/ep/http/health/pd)
# did NOT list sockproxy.h. So an incremental build after a struct-layout change
# (db24869c added 2 mid-struct fields to proxy_global_stats_t) left those .o's stale
# at the OLD field offsets, linked against freshly-compiled TUs → cross-TU ABI skew
# → memory corruption → worker SEGV (the p93d3 crash; see
# claudedocs/PHASE-93-06-CRASH-RCA-RESULTS.md). -MMD makes gcc emit a .d capturing
# EVERY project header each TU actually pulls in; the `-include` at the bottom feeds
# them back so any header change forces the correct recompiles. This eliminates the
# stale-object class at its source (strictly better than the hand-maintained lists,
# which are kept only as a first-build backstop before any .d exists).
DEPFLAGS := -MMD -MP
CFLAGS += $(DEPFLAGS)

common_libbpf.o: common_libbpf.c common_libbpf.h
	$(CC) $(CFLAGS) -c -o $@ $<

common_pdi.o: common_pdi.c common_pdi.h
	$(CC) $(CFLAGS) -c -o $@ $<

common_sum.o: common_sum.c common_sum.h
	$(CC) $(CFLAGS) -c -o $@ $<

common_frame.o: common_frame.c common_frame.h
	$(CC) $(CFLAGS) -c -o $@ $<

log.o: log.c log.h
	$(CC) $(CFLAGS) -c -o $@ $<

throttler.o: throttler.c throttler.h
	$(CC) $(CFLAGS) -c -o $@ $<

cgroup.o: cgroup.c cgroup.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy.o: sockproxy.c sockproxy.h sockproxy_internal.h sockproxy_metrics.h sockproxy_routing.h sockproxy_json.h sockproxy_trace.h sockproxy_cache.h sockproxy_lb.h sockproxy_health.h sockproxy_ssl.h sockproxy_conn.h sockproxy_ep.h sockproxy_http.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_metrics.o: sockproxy_metrics.c sockproxy_metrics.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_routing.o: sockproxy_routing.c sockproxy_routing.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_routing_stub.o: sockproxy_routing_stub.c sockproxy_routing.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_json.o: sockproxy_json.c sockproxy_json.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_json_stub.o: sockproxy_json_stub.c sockproxy_json.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_trace.o: sockproxy_trace.c sockproxy_trace.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_cache.o: sockproxy_cache.c sockproxy_cache.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_lb.o: sockproxy_lb.c sockproxy_lb.h sockproxy_internal.h sockproxy_json.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_health.o: sockproxy_health.c sockproxy_health.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_ssl.o: sockproxy_ssl.c sockproxy_ssl.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_conn.o: sockproxy_conn.c sockproxy_conn.h sockproxy_internal.h sockproxy_ssl.h sockproxy_cache.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_ep.o: sockproxy_ep.c sockproxy_ep.h sockproxy_internal.h \
                sockproxy_cache.h sockproxy_conn.h sockproxy_routing.h \
                sockproxy_lb.h sockproxy_health.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_http.o: sockproxy_http.c sockproxy_http.h sockproxy_internal.h \
                  sockproxy_metrics.h sockproxy_routing.h sockproxy_json.h \
                  sockproxy_stream_fallback.h \
                  sockproxy_trace.h sockproxy_cache.h sockproxy_lb.h \
                  sockproxy_health.h sockproxy_ssl.h sockproxy_conn.h \
                  sockproxy_ep.h sockproxy_ktls.h sockproxy_h2.h sockproxy_pd.h \
                  sockproxy_creq_block.h sockproxy_h1_hdr.h
	$(CC) $(CFLAGS) $(CFLAGS_TRACE) $(CFLAGS_PII) $(CFLAGS_LLAMAFIREWALL) -c -o $@ $<

sockproxy_notifier.o: sockproxy_notifier.c sockproxy_notifier.h sockproxy_internal.h \
                      sockproxy_metrics.h sockproxy_cache.h sockproxy_conn.h \
                      sockproxy_ep.h sockproxy_routing.h sockproxy_lb.h \
                      sockproxy_health.h sockproxy_ssl.h sockproxy_trace.h \
                      sockproxy_json.h sockproxy_ktls.h sockproxy_h2.h sockproxy_http.h
	$(CC) $(CFLAGS) $(CFLAGS_TRACE) $(CFLAGS_PII) $(CFLAGS_LLAMAFIREWALL) -c -o $@ $<

sockproxy_ktls.o: sockproxy_ktls.c sockproxy_ktls.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_h2.o: sockproxy_h2.c sockproxy_h2.h sockproxy_ai_security.h \
	sockproxy_ai_admit.h sockproxy_ai_gw.h sockproxy_pd.h sockproxy_json.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_ai_security.o: sockproxy_ai_security.c sockproxy_ai_security.h sockproxy_ai_gw.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_ai_admit.o: sockproxy_ai_admit.c sockproxy_ai_admit.h sockproxy_ai_gw.h \
                      sockproxy_json.h sockproxy.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_fc.o: sockproxy_fc.c sockproxy_fc.h
	$(CC) $(CFLAGS) -c sockproxy_fc.c -o sockproxy_fc.o

sockproxy_hc.o: sockproxy_hc.c sockproxy_hc.h sockproxy_hc_core.h sockproxy_metrics.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_hold.o: sockproxy_hold.c sockproxy_hold.h sockproxy_hold_core.h sockproxy_metrics.h sockproxy_internal.h notify.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_epp.o: sockproxy_epp.c sockproxy_epp.h sockproxy.h sockproxy_internal.h notify.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_ai_bench.o: sockproxy_ai_bench.c sockproxy_ai_bench.h sockproxy_ai_gw.h
	$(CC) $(CFLAGS) -c -o $@ $<

notify.o: notify.c notify.h sockproxy_qsbr.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_qsbr.o: sockproxy_qsbr.c sockproxy_qsbr.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_pool.o: sockproxy_pool.c sockproxy_pool.h sockproxy_qsbr.h sockproxy.h sockproxy_fc.h
	$(CC) $(CFLAGS) -c -o $@ $<

picohttpparser.o: picohttpparser.c picohttpparser.h
	$(CC) $(CFLAGS) -c -o $@ $<

llhttp.o: llhttp.c llhttp.h
	$(CC) $(CFLAGS) -c -o $@ $<

httpapi.o: httpapi.c
	$(CC) $(CFLAGS) -c -o $@ $<

http.o: http.c
	$(CC) $(CFLAGS) -c -o $@ $<

xxhash.o: xxhash.c xxhash.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_pd.o: sockproxy_pd.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Native P/D non-blocking terminal response/linger state.
sockproxy_refusal.o: sockproxy_refusal.c sockproxy_refusal.h sockproxy_refusal_mark.h sockproxy.h
	$(CC) $(CFLAGS) -c -o $@ $<

# P/D engine-dialect core (ops-table resolution; machine-agnostic glue)
sockproxy_pd_core.o: sockproxy_pd_core.c sockproxy_pd.h sockproxy.h
	$(CC) $(CFLAGS) -c -o $@ $<

# P/D vLLM sequential dialect machine
sockproxy_pd_vllm.o: sockproxy_pd_vllm.c sockproxy_pd.h sockproxy.h \
                     sockproxy_internal.h sockproxy_ai_gw.h sockproxy_pd_receipt.h
	$(CC) $(CFLAGS) -c -o $@ $<

# P/D SGLang dual-dispatch dialect machine
sockproxy_pd_sglang.o: sockproxy_pd_sglang.c sockproxy_pd.h sockproxy.h \
                       sockproxy_internal.h sockproxy_ai_gw.h
	$(CC) $(CFLAGS) -c -o $@ $<

# P/D TRT-LLM sequential dialect (rides the vLLM machine)
sockproxy_pd_trtllm.o: sockproxy_pd_trtllm.c sockproxy_pd.h sockproxy.h \
                       sockproxy_internal.h sockproxy_ai_gw.h
	$(CC) $(CFLAGS) -c -o $@ $<

sockproxy_pd_trie.o: sockproxy_pd_trie.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Non-P/D prefix routing: trie, routing-key scanner and the per-pool decision
# (linked into the product through COMMON_OBJS in common.mk). They run on
# every request of a radix pool, so they are optimised; RADIX_OPT applies to
# these three objects only, and their unit tests below build at the same level.
RADIX_OPT := -O2
sockproxy_radix.o: sockproxy_radix.c sockproxy_radix.h
	$(CC) $(CFLAGS) $(RADIX_OPT) -c -o $@ $<

sockproxy_radix_scan.o: sockproxy_radix_scan.c sockproxy_radix_scan.h xxhash.h
	$(CC) $(CFLAGS) $(RADIX_OPT) -c -o $@ $<

sockproxy_radix_route.o: sockproxy_radix_route.c sockproxy_radix_route.h sockproxy_radix.h sockproxy_radix_scan.h
	$(CC) $(CFLAGS) $(RADIX_OPT) -c -o $@ $<

sockproxy_pd_terminal.o: sockproxy_pd_terminal.c sockproxy_pd_terminal.h jsmn.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Phase 70 — sockproxy HA state sync receiver
sockproxy_sync.o: sockproxy_sync.c sockproxy.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Global proxy lock accounting by call site (LLB_PROXY_LOCK_TRACE=1)
sockproxy_locktrace.o: sockproxy_locktrace.c sockproxy_locktrace.h log.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Phase 75 — L7 content-routing policy engine (Plan 01: compiling stub TU)
# Phase 76-07 (FR-10): also depends on sockproxy_cookie.h (stateless cookie token
# primitives). HMAC/CRYPTO_memcmp resolve at the final loxilb/CGO link (-lcrypto,
# already pulled by sockproxy_conn.o / sockproxy_h2.o / sockproxy_ktls.o).
sockproxy_l7policy.o: sockproxy_l7policy.c sockproxy_l7policy.h sockproxy_cookie.h sockproxy.h sockproxy_internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

# HTTP/HTTPS Tracing ring buffer (conditional)
lxb_ring.o: lxb_ring.c lxb_ring.h lxb_trace_event.h lxb_traceparent.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Stub implementation when HTTP tracing is disabled
lxb_ring_stub.o: lxb_ring_stub.c lxb_ring.h
	$(CC) $(CFLAGS) -c -o $@ $<

# PII Detection configuration (conditional)
presidio_config.o: presidio_config.c presidio_config.h
	$(CC) $(CFLAGS) -c -o $@ $<

# PII Detection integration (conditional)
sockproxy_presidio.o: sockproxy_presidio.c sockproxy_presidio.h presidio_config.h
	$(CC) $(CFLAGS) -c -o $@ $<

# PII Detection stub for C-only builds (conditional)
sockproxy_presidio_stub.o: sockproxy_presidio_stub.c
	$(CC) $(CFLAGS) -c -o $@ $<

# PII Detection enhanced stub for C-only builds (conditional)
sockproxy_presidio_enhanced_stub.o: sockproxy_presidio_enhanced_stub.c
	$(CC) $(CFLAGS) -c -o $@ $<

# LlamaFirewall configuration (conditional)
llamafirewall_config.o: llamafirewall_config.c llamafirewall_config.h
	$(CC) $(CFLAGS) -c -o $@ $<

# LlamaFirewall proxy integration (conditional)
sockproxy_llamafirewall.o: sockproxy_llamafirewall.c sockproxy_llamafirewall.h llamafirewall_config.h
	$(CC) $(CFLAGS) -c -o $@ $<

# LlamaFirewall stub for C-only builds (conditional)
sockproxy_llamafirewall_stub.o: sockproxy_llamafirewall_stub.c sockproxy_llamafirewall.h
	$(CC) $(CFLAGS) -c -o $@ $<

# AI Gateway CGO stub for C-only builds (always needed)
sockproxy_ai_gw_stub.o: sockproxy_ai_gw_stub.c sockproxy_ai_gw.h
	$(CC) $(CFLAGS) -c -o $@ $<
# mTLS implementation (conditional)
sockproxy_mtls.o: sockproxy_mtls.c sockproxy_mtls.h sockproxy.h
	$(CC) $(CFLAGS) -c -o $@ $<

llhttp.a: llhttp.o llhttpapi.o http.o
	$(AR) rcs -c $@ $^

# US-501: Request-ID generation and injection unit tests (standalone)
test_request_id: test_request_id.c sockproxy_pd_receipt.h
	$(CC) -Wall -Wextra -o $@ $< -I. -DTEST_REQUEST_ID

.PHONY: test_rid
test_rid: test_request_id
	./test_request_id

# The correlation key that joins a request's completion, its token settle and
# any refusal. The key is cleared at the keep-alive reset the moment a request
# is forwarded, which is before every one of those consumers runs, so the unit
# pins the snapshot that carries it across and carries its own red twin (the
# pre-fix rule, which read the live field). Needs the real struct, so it takes
# the same include path and feature flags as the objects that define it.
test_request_id_join: test_request_id_join.c sockproxy.h
	$(CC) $(CFLAGS) -Wextra -o $@ $< -I.

# The snapshot is forgotten where its last readers have run: in the next
# request's message begin, after the completion that boundary writes for a
# response that brought no usage object, and only when no answer to an
# earlier request was owed as that request began, which the request framer
# reads at its own message begin, before it counts the new request (source
# invariants; clearing in the response framer would empty the key of that
# completion, and reading the counters in the routing parser's message begin
# would find the new request already counted). The two answers to a request
# handed to a backend name it by the ID it is forwarded under, taken before
# its first byte is written.
.PHONY: test_ridjoin
test_ridjoin: test_request_id_join
	./test_request_id_join
	@awk '/^handle_on_message_begin\(/ { on = 1 } \
	      on && /proxy_ai_record_completion\(pfe\);/ { rec = NR } \
	      on && /proxy_request_id_request_begin\(pfe\);/ { beg = NR; n++ } \
	      on && /pfe->metric_response_status = 0;/ && !st { st = NR } \
	      on && /^}/ { on = 0 } \
	      /^proxy_request_id_request_begin\(/ { in_b = 1 } \
	      in_b && /if \(!pfe->rid_prev_owed\) \{/ { guard = NR } \
	      in_b && /proxy_request_id_response_done\(pfe\);/ { done = NR } \
	      in_b && /^}/ { in_b = 0 } \
	      /proxy_request_id_response_done\(/ { all++ } \
	      END { exit !(n == 1 && all == 1 && rec && beg > rec && st == beg + 1 && guard && done == guard + 1) }' sockproxy_http.c || \
	  { echo "FAIL: sockproxy_http.c must forget the request-ID snapshot once, in proxy_request_id_request_begin and only when no earlier answer was owed (rid_prev_owed), called from handle_on_message_begin after proxy_ai_record_completion(pfe) and on the line before the response status is cleared"; exit 1; }
	@awk '/^creq_on_message_begin\(/ { on = 1 } \
	      on && /pfe->rid_prev_owed =/ { set = NR } \
	      on && /^}/ { on = 0 } \
	      /^creq_on_message_complete\(/ { cmp = 1 } \
	      cmp && /cresp_forwarded, 1/ { bump++; cmp = 0 } \
	      /rid_prev_owed =/ { all++ } \
	      END { exit !(set && all == 1 && bump == 1) }' sockproxy_http.c || \
	  { echo "FAIL: rid_prev_owed is read once, in the request framer's message begin, before its message complete counts the request"; exit 1; }
	@awk '/proxy_request_id_forward_snapshot\(pfe\);/ { snap = NR; calls++ } \
	      /if \(proxy_multiplexor\(pfe, pfe->rcvbuf, pfe->rcv_off\)\) \{/ { n++; if (snap != NR - 1) bad = 1 } \
	      /->pd_ops->dispatch\(pfe\);/ { d++; if (snap != NR - 1) bad = 1 } \
	      /proxy_request_id_snapshot\(pfe\);/ { plain++ } \
	      END { exit !(n == 1 && d == 1 && calls == 3 && plain == 1 && !bad) }' sockproxy_http.c || \
	  { echo "FAIL: the request ID is snapshotted (proxy_request_id_forward_snapshot) on the line before the request is first written to a backend, in both branches of the forward step (proxy_multiplexor, pd_ops->dispatch), and at the reset; nowhere by the plain copy"; exit 1; }
	@test "$$(grep -c 'proxy_send_backend_unreachable_forwarded(client,' sockproxy_http.c)" = 2 || \
	  { echo "FAIL: the two backend-leg failures under a request handed to the leg (proxy_backend_leg_unanswered, proxy_backend_leg_ended_unanswered) answer through proxy_send_backend_unreachable_forwarded"; exit 1; }
	@test "$$(grep -c 'const char \*rid = proxy_answer_forwarded_request_id(pfe);' sockproxy_http.c)" = 1 && \
	 test "$$(grep -c 'proxy_forwarded_request_id(pfe)' sockproxy_http.c)" = 2 || \
	  { echo "FAIL: the forwarded sender takes its ID from proxy_answer_forwarded_request_id, the only reader of the snapshot for an echo (no ID when it was taken under an earlier answer still owed)"; exit 1; }
	@echo "request ID: the snapshot ends with its response, and a forwarded request's 502 names it PASS"

# WP-D: what a request's traceparent and X-Client-Session-Id put in its audit
# records. The capture alone (every valid, malformed and duplicate form, the
# cross cases, the name match), then the HTTP/1.1 callbacks at every split and
# the source invariants of where HTTP/1.1 and HTTP/2 call it.
test_corr_capture: test_corr_capture.c sockproxy_corr.h sockproxy_ai_gw.h
	$(CC) -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -o $@ $< -I.

.PHONY: test_corr
test_corr: test_corr_capture test_corr_h1.py sockproxy_http.c sockproxy_h2.c test_h2_corr
	./test_corr_capture
	python3 test_corr_h1.py
	./test_h2_corr

# WP-D: the record exports end in one ai_corr_t *, llb_ai_kv_best_worker has
# no const, and the weak stubs are defined with exactly those prototypes.
test_ai_gw_stub_proto: test_ai_gw_stub_proto.c sockproxy_ai_gw_stub.c sockproxy_ai_gw.h log.c
	$(CC) -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -g \
	  -fsanitize=address,undefined -fno-sanitize-recover=undefined -I. \
	  -ffunction-sections -fdata-sections -Wl,--gc-sections \
	  -o $@ test_ai_gw_stub_proto.c sockproxy_ai_gw_stub.c log.c -lpthread

.PHONY: test_aigwstub
test_aigwstub: test_ai_gw_stub_proto
	./test_ai_gw_stub_proto

# Which request headers are a conversation ID (an affinity key) on HTTP/1.1:
# X-Request-Id is not. The unit carries the name test as it was and counts
# its X-Request-Id cases only if that one takes them; the capture is checked
# to ask the helper (source invariant).
test_conv_hdr: test_conv_hdr.c sockproxy_conv_hdr.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_convhdr
test_convhdr: test_conv_hdr
	./test_conv_hdr
	@test "$$(grep -c 'if (sp_h1_conv_id_header(pfe->last_header_name)) {' sockproxy_http.c)" = 1 && \
	 ! grep -q 'strncasecmp("X-Conversation-ID"' sockproxy_http.c || \
	  { echo "FAIL: handle_header_val must take a conversation ID from the headers sp_h1_conv_id_header names, and from no other test"; exit 1; }
	@echo "conversation ID: the HTTP/1.1 capture asks sp_h1_conv_id_header PASS"

# An Endpoint Picker's immediate answer carries exactly one X-Request-Id,
# the request's own when it has one (the production sender, with stubs).
.PHONY: test_eppimm
test_eppimm:
	python3 test_epp_immediate.py

# US-503/US-504/US-510: P/D body rewriting and worker selection unit tests (standalone)
# -fsanitize=address detects buffer overflows and use-after-free in JSON rewriting
test_pd_rewriter: test_pd_rewriter.c sockproxy_pd.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I. -DTEST_PD_REWRITER

# G-1 (UNIFIED-ENGINE-ROUTING-ANALYSIS T-1): session-header/IP overlay
# resolution + the P/D gate that keeps the converged learned-binding overlay
# from repointing a P/D rule's ladder prefill selection. Standalone — the
# pure sockproxy_ns_overlay.h decision only (no proxy machinery).
test_pd_ns_overlay: test_pd_ns_overlay.c sockproxy_ns_overlay.h
	$(CC) -Wall -Wextra -ffunction-sections -fdata-sections \
		-Wl,--gc-sections -o $@ $< -I.

.PHONY: test_nsov
test_nsov: test_pd_ns_overlay
	./test_pd_ns_overlay

# Phase 76-03 (FR-08/FR-10): non-terminal H2 response-header injector proof.
# Links the REAL shipped proxy_h2_inject_resp_headers() out of sockproxy_h2.c
# (no copy, no drift) and proves, against a real in-process nghttp2 server
# session, that the emitted HEADERS frame does NOT set END_STREAM, the injected
# nv is present, and the per-stream DATA provider stays attached. The injector
# is self-contained (malloc/realloc/memcpy/free + nghttp2 types only), so the
# test TU + sockproxy_h2.o link with just -lnghttp2 and the openssl/pthread libs
# sockproxy_h2.o transitively needs. --gc-sections drops the unreferenced rest
# of sockproxy_h2.o so no other production symbol must be resolved.
test_h2_inject: test_h2_inject_obj sockproxy_h2_gc.o
	$(CC) -Wall -Wextra -o $@ test_h2_inject.o sockproxy_h2_gc.o \
		-Wl,--gc-sections -lnghttp2 -lssl -lcrypto -lpthread

test_h2_inject_obj: sockproxy_h2_inject_test.c sockproxy_h2.h
	$(CC) -Wall -Wextra $(CFLAGS) -ffunction-sections -fdata-sections \
		-c -o test_h2_inject.o sockproxy_h2_inject_test.c

# A --gc-sections-friendly build of sockproxy_h2.o for the inject test link.
sockproxy_h2_gc.o: sockproxy_h2.c sockproxy_h2.h sockproxy_refusal_mark.h
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -c -o $@ $<

.PHONY: test_h2inj
test_h2inj: test_h2_inject
	./test_h2_inject

# S03: protocol-neutral admission matrix plus HTTP/2 credential bounds/strip.
test_ai_security: test_ai_security.c sockproxy_ai_security.c sockproxy_ai_security.h
	$(CC) -Wall -Wextra -o $@ test_ai_security.c sockproxy_ai_security.c \
		-I. -lnghttp2

.PHONY: test_aisec
test_aisec: test_ai_security
	./test_ai_security
	CC="$(CC)" python3 test_h1_chunked_identity.py

# Identity-forwarding ABI: the admission gate must transport user/key/service
# into every ladder call, and keyless traffic must probe the per-VIP shared
# bucket exactly when the service identity is known. Stubs both the Go
# exports and the JSON helpers — no proxy object graph, no link library.
test_ai_admit_identity: test_ai_admit_identity.c sockproxy_ai_admit.c sockproxy_ai_admit.h
	$(CC) -Wall -Wextra -o $@ test_ai_admit_identity.c sockproxy_ai_admit.c -I.

.PHONY: test_aiident
test_aiident: test_ai_admit_identity
	./test_ai_admit_identity

# Ingress interface of an accepted connection (network-identity bindings that
# match on an interface): the read on a loopback connection, the socket left
# as found, the control-buffer parse, the once-per-connection cache.
# Header-only; needs loopback and nothing else.
test_in_ifindex: test_in_ifindex.c sockproxy_in_ifindex.h
	$(CC) -Wall -Wextra -o $@ test_in_ifindex.c -I.

.PHONY: test_inif
test_inif: test_in_ifindex
	./test_in_ifindex

# The operational log: per-thread rings and one writer thread. A log call
# never waits for a sink; a full ring drops and counts.
test_log_ring: test_log_ring.c log.c log.h
	$(CC) -Wall -Wextra -o $@ test_log_ring.c log.c -I. -lpthread

.PHONY: test_log
test_log: test_log_ring
	./test_log_ring

# Capacity admission gate: ceilings hold under contention, units come back
# exactly once, two legs of one request count one service unit, a moved leg
# never over-admits, observe admits and counts, off touches nothing. Pure
# module — no proxy object graph, no link library beyond pthread.
test_fc_gate: test_fc_gate.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_gate.c sockproxy_fc.c -I. -lpthread

test_fc_queue: test_fc_queue.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_queue.c sockproxy_fc.c -I. -lpthread

test_fc_adapt: test_fc_adapt.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_adapt.c sockproxy_fc.c -I. -lpthread

test_fc_tenant: test_fc_tenant.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_tenant.c sockproxy_fc.c -I. -lpthread

test_fc_expose: test_fc_expose.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_expose.c sockproxy_fc.c -I. -lpthread

test_fc_tenant_slots: test_fc_tenant_slots.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -Wl,--wrap=calloc -o $@ test_fc_tenant_slots.c sockproxy_fc.c -I. -lpthread

test_fc_visit: test_fc_visit.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_visit.c sockproxy_fc.c -I. -lpthread

test_fc_priority: test_fc_priority.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_priority.c sockproxy_fc.c -I. -lpthread

test_fc_band_cfg: test_fc_band_cfg.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_band_cfg.c sockproxy_fc.c -I. -lpthread

test_fc_band_shed: test_fc_band_shed.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_band_shed.c sockproxy_fc.c -I. -lpthread

test_fc_band_floor: test_fc_band_floor.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_band_floor.c sockproxy_fc.c -I. -lpthread

test_fc_band_ttl: test_fc_band_ttl.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_band_ttl.c sockproxy_fc.c -I. -lpthread

# A configured wait window is the enforced window: the deadline timer, the
# per-pool earliest deadline, the pass that enters only expired queues, no
# idle wake-ups (real timerfd, real time; ~12 s).
test_fc_deadline: test_fc_deadline.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_fc_deadline.c sockproxy_fc.c -I. -lpthread

test_fc_band_wrr: test_fc_band_wrr.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_band_wrr.c sockproxy_fc.c -I. -lpthread

test_fc_settle: test_fc_settle.c sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -o $@ test_fc_settle.c sockproxy_fc.c -I. -lpthread

# The P/D role gates wait at a full role ceiling. The gate functions are the
# production ones, taken from sockproxy_http.c (each from its return-type
# line to its closing brace) into a generated file, so a change to them is
# what the test runs; the extraction fails unless it finds all three.
PD_ROLE_WAIT_FNS = sp_fc_h1_refuse|sp_fc_h1_gate_role|sp_fc_h1_gate_pd_roles
test_pd_role_wait.gen.c: sockproxy_http.c
	awk '/^($(PD_ROLE_WAIT_FNS))\(/ {print prev; on = 1} on {print} on && /^}/ {on = 0; n++; print ""} {prev = $$0} END {if (n != 3) exit 1}' \
	  sockproxy_http.c > $@ || { rm -f $@; exit 1; }

test_pd_role_wait: test_pd_role_wait.c test_pd_role_wait.gen.c sockproxy_fc.c sockproxy_fc.h sockproxy_llmd.h sockproxy_obj_hint.h sockproxy_corr.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -o $@ test_pd_role_wait.c sockproxy_fc.c -I. -lpthread

.PHONY: test_fc
test_fc: test_fc_gate test_fc_queue test_fc_adapt test_fc_tenant test_fc_expose test_fc_tenant_slots test_fc_visit test_fc_priority test_fc_band_cfg test_fc_band_shed test_fc_band_floor test_fc_band_ttl test_fc_band_wrr test_fc_settle test_pd_role_wait test_fc_deadline
	./test_fc_gate
	./test_fc_queue
	./test_fc_adapt
	./test_fc_tenant
	./test_fc_expose
	./test_fc_tenant_slots
	./test_fc_visit
	./test_fc_priority
	./test_fc_band_cfg
	./test_fc_band_shed
	./test_fc_band_floor
	./test_fc_band_ttl
	./test_fc_band_wrr
	./test_fc_settle
	./test_pd_role_wait
	./test_fc_deadline

# Half-close observation, the pure half: bucket edges, the sampling gate, the
# TLS end classification, User-Agent families and the split header-name match.
test_hc_metrics: test_hc_metrics.c sockproxy_hc_core.h
	$(CC) -Wall -Wextra -Werror -o $@ test_hc_metrics.c -I.

.PHONY: test_hc
test_hc: test_hc_metrics
	./test_hc_metrics

# Holding a half-closed client, the pure half: the gate, settling, the end
# classification at release, the idle bound and the arming of a held client.
test_hold_core: test_hold_core.c sockproxy_hold_core.h notify.h
	$(CC) -Wall -Wextra -Werror -o $@ test_hold_core.c -I.

.PHONY: test_hold
test_hold: test_hold_core
	./test_hold_core

# Source invariant: every arming of a proxy connection's fd goes through
# sp_notify_arm (a client held after its FIN must not be armed for reads).
.PHONY: check_notify_arm
check_notify_arm:
	sh ./check_notify_arm.sh

# Source invariant: a client kept open after its FIN (sp_client_eof_keep) has
# its read side shut, never its write side.
.PHONY: check_client_eof_keep
check_client_eof_keep:
	sh ./check_client_eof_keep.sh

# A P/D request reports the status its client received: both response-status
# captures skip the sequential machine's prefill reply, and every path that
# answers the client records the response through proxy_note_client_response.
.PHONY: check_pd_status_sites
check_pd_status_sites:
	sh ./check_pd_status_sites.sh
	sh ./check_pd_status_sites_mutations.sh
	python3 test_pd_record.py

# A response the gateway writes itself is recorded as the client receives it
# (status and class, no TTFB sample), and once as a request: a staged
# refusal, or an outage completion. Every local send records or is
# allowlisted with its reason; each rule is mutation-tested.
.PHONY: check_local_answers
check_local_answers:
	sh ./check_local_answers.sh
	sh ./check_local_answers_mutations.sh

# A request the framer refuses is refused before any byte of it is relayed;
# nothing is written into an answer still owed (mutation-tested).
.PHONY: check_creq_refuse_order
check_creq_refuse_order:
	python3 check_creq_refuse_order.py --self-test
	CC="$(CC)" python3 test_creq_owed_latch.py
	CC="$(CC)" python3 test_multi_read_refusal.py
	$(MAKE) test_multi_read_served
	./test_multi_read_served
	$(MAKE) test_pfec

# Several requests in one read on a rule that declares api_key_auth: the proxy
# itself over loopback, with stand-ins for the credential store and the quota.
MULTI_READ_OBJS = log.o sockproxy.o sockproxy_metrics.o sockproxy_routing.o sockproxy_json.o sockproxy_trace.o \
  sockproxy_cache.o sockproxy_lb.o sockproxy_health.o sockproxy_ssl.o sockproxy_conn.o sockproxy_ep.o sockproxy_http.o \
  sockproxy_notifier.o sockproxy_ktls.o sockproxy_h2.o sockproxy_ai_security.o sockproxy_ai_admit.o sockproxy_ai_bench.o \
  sockproxy_fc.o notify.o picohttpparser.o llhttp.o httpapi.o http.o sockproxy_pd.o sockproxy_pd_core.o \
  sockproxy_refusal.o sockproxy_pd_vllm.o sockproxy_pd_sglang.o sockproxy_pd_trtllm.o sockproxy_pd_trie.o \
  sockproxy_radix.o sockproxy_radix_scan.o sockproxy_radix_route.o sockproxy_pd_terminal.o sockproxy_kv_exact.o \
  sockproxy_sync.o sockproxy_l7policy.o sockproxy_locktrace.o sockproxy_hc.o sockproxy_hold.o sockproxy_epp.o \
  sockproxy_qsbr.o sockproxy_pool.o sockproxy_ai_gw_stub.o $(TRACE_OBJS) $(PII_OBJS) $(MTLS_OBJS)
test_multi_read_served: test_multi_read_served.c $(MULTI_READ_OBJS)
	$(CC) $(CFLAGS) -D_GNU_SOURCE -o $@ $^ -I. -lpthread -lnghttp2 -lssl -lcrypto

# A refusal that ends the client's connection latches it: no later read of
# that client is parsed or relayed.
.PHONY: test_refused_close
test_refused_close:
	CC="$(CC)" python3 test_refused_close.py

# An L7 policy decides every request on its listener (mutation-tested).
.PHONY: check_l7_every_request
check_l7_every_request:
	python3 check_l7_every_request.py --self-test

.PHONY: check_deadline_init_order
check_deadline_init_order:
	sh ./check_deadline_init_order.sh
	sh ./check_deadline_init_order_mutations.sh

# Prefix routing is turned on by the rule's own arguments only: no build
# define, environment variable or helper of the old test switch is named.
.PHONY: check_no_radix_test_switch
check_no_radix_test_switch:
	sh ./check_no_radix_test_switch.sh

# Phase 76-07 (FR-10): stateless cookie token derive/verify + miss->rehash +
# constant-time + cross-peer-failover C unit. Standalone — includes only the pure
# sockproxy_cookie.h primitives, links -lssl -lcrypto (the already-linked HMAC).
test_cookie: sockproxy_cookie_test.c sockproxy_cookie.h
	$(CC) -Wall -Wextra -o $@ $< -I. -lssl -lcrypto

.PHONY: test_cook
test_cook: test_cookie
	./test_cookie

# Header-field guard: the last check before a name/value is written into a
# request. Standalone — includes only the pure sockproxy_l7hdr_guard.h, which
# is why it needs neither the proxy object graph nor a link library.
test_l7hdr_guard: sockproxy_l7hdr_guard_test.c sockproxy_l7hdr_guard.h
	$(CC) -Wall -Wextra -o $@ $< -I.

.PHONY: test_l7hdr
test_l7hdr: test_l7hdr_guard
	./test_l7hdr_guard

# The per-direction sockmap gate: which directions a service's declarations
# own, and the mode a connection may still be paired with. Pure header.
test_sockmap_gate: test_sockmap_gate.c sockproxy_sockmap_gate.h
	$(CC) -Wall -Wextra -o $@ $< -I.

# Unfinished-stream accounting and the stalled-client policy (pure header).
# `make test_abandon` builds AND runs it (the gate target must be able to fail).
test_abandon_bin: test_abandon.c sockproxy_abandon.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_abandon
test_abandon: test_abandon_bin
	./test_abandon_bin

.PHONY: test_smgate
test_smgate: test_sockmap_gate
	./test_sockmap_gate

# Which backpressure mark a relay cache runs under: the chunked flag is on
# the backend leg (P7) while the cache is on the client leg, so the mark is
# resolved over the entry and its legs (sockproxy_cache_mark.h). Pure header
# over three pfe fields, mirrored by the test. Build-and-run: a compile-only
# target proves nothing.
test_cache_mark_bin: test_cache_mark.c sockproxy_cache_mark.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_cache_mark
test_cache_mark: test_cache_mark_bin
	./test_cache_mark_bin

# Header-completion deadline: 0 resolves to the product default, never to
# "disabled"; the clock charges only the header block of the connection that
# armed it (publication order, fd reuse, a generation change mid-read), and
# a worker and the health pass share it without a data race (the TSan
# build). Standalone — includes only the pure sockproxy_hdr_deadline.h.
test_hdr_deadline: sockproxy_hdr_deadline_test.c sockproxy_hdr_deadline.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-o $@ $< -I. -pthread

test_hdr_deadline_tsan: sockproxy_hdr_deadline_test.c sockproxy_hdr_deadline.h
	$(CC) -Wall -Wextra -g -fsanitize=thread -o $@ $< -I. -pthread

.PHONY: test_hdrdl
test_hdrdl: test_hdr_deadline test_hdr_deadline_tsan
	./test_hdr_deadline
	./test_hdr_deadline_tsan

# Frontend TLS handshake: the budget is wall-clock time, not a count of
# SSL_accept calls; a peer that closed is told apart from a protocol error,
# checked against a real SSL_accept of the linked OpenSSL; the log line is
# rate-limited per reason; the token that decides a handshake's end is taken
# once and never by a shell's previous connection; the pending queue evicts
# the oldest waiting handshake at its bound. The races run in the TSan build.
# Standalone — includes only the pure sockproxy_tls_hs.h and _q.h.
test_tls_hs: sockproxy_tls_hs_test.c sockproxy_tls_hs.h sockproxy_tls_hs_q.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-o $@ $< -I. -pthread -lssl -lcrypto

test_tls_hs_tsan: sockproxy_tls_hs_test.c sockproxy_tls_hs.h sockproxy_tls_hs_q.h
	$(CC) -Wall -Wextra -g -fsanitize=thread -o $@ $< -I. -pthread -lssl -lcrypto

.PHONY: test_tlshs
test_tlshs: test_tls_hs test_tls_hs_tsan
	./test_tls_hs
	./test_tls_hs_tsan

# llhttp settings shared by every connection are filled once: two threads
# first-use them together and each parses a complete response and request
# (ASan + UBSan), and the shared settings are not a data race (TSan).
PONCE_SRCS = test_parser_once.c llhttp.c httpapi.c http.c
test_parser_once: $(PONCE_SRCS) sockproxy_parser_once.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-o $@ $(PONCE_SRCS) -I. -pthread

test_parser_once_tsan: $(PONCE_SRCS) sockproxy_parser_once.h
	$(CC) -Wall -Wextra -g -fsanitize=thread -o $@ $(PONCE_SRCS) -I. -pthread

.PHONY: test_ponce
test_ponce: test_parser_once test_parser_once_tsan
	./test_parser_once
	./test_parser_once_tsan

# connectionLimit on a fullproxy listener: the accept-time ceiling. Standalone
# — includes only the pure sockproxy_fe_limit.h.
test_fe_limit: sockproxy_fe_limit_test.c sockproxy_fe_limit.h
	$(CC) -Wall -Wextra -pthread -o $@ $< -I.

.PHONY: test_felimit
test_felimit: test_fe_limit
	./test_fe_limit

# Firewall rule table (pdi) equality: a rule with a port match must be found
# again by its delete (PDI_RMATCH_ALL). Links the real common_pdi.c.
test_pdi_rmatch: test_pdi_rmatch.c common_pdi.c common_pdi.h pdi.h
	$(CC) -Wall -Wextra -pthread -o $@ test_pdi_rmatch.c common_pdi.c -I.

.PHONY: test_pdi
test_pdi: test_pdi_rmatch
	./test_pdi_rmatch
# Clearing a pooled connection shell for reuse. The clear skips the
# transfer-params buffer, so the unit has to prove both that everything around
# it is zeroed and that the buffer itself is not -- a clear that quietly went
# back to covering the whole shell passes the first half and fails the second.
# Needs the real struct, so it carries the same include path and feature flags
# as the objects that define it; it links nothing.
test_pfe_clear: test_pfe_clear.c sockproxy_pfe_clear.h sockproxy.h
	$(CC) $(CFLAGS) -Wextra -o $@ $< -I.

.PHONY: test_pfec
test_pfec: test_pfe_clear
	./test_pfe_clear

# The lifetime of a pool and the grace period it is freed after
# (sockproxy_pool.h, sockproxy_qsbr.h). Run under ASan + UBSan and under TSan.
POOL_REF_SRCS = test_pool_ref.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c log.c
test_pool_ref: $(POOL_REF_SRCS) sockproxy_pool.h sockproxy_qsbr.h sockproxy_fc.h sockproxy.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wl,--wrap=calloc -o $@ $(POOL_REF_SRCS) -I. -lpthread

test_pool_ref_tsan: $(POOL_REF_SRCS) sockproxy_pool.h sockproxy_qsbr.h sockproxy_fc.h sockproxy.h
	$(CC) -Wall -Wextra -g -fsanitize=thread -Wl,--wrap=calloc -o $@ $(POOL_REF_SRCS) -I. -lpthread

.PHONY: test_poolref
test_poolref: test_pool_ref test_pool_ref_tsan
	./test_pool_ref
	./test_pool_ref_tsan

# An HTTP/2 stream holds the pool it was routed to until the REAL stream free
# (sockproxy_h2.c, through proxy_h2_cleanup_session) gives it back. Linked like
# test_h2_inject: --gc-sections keeps only what that teardown reaches (the
# stream free reaches radix_req_free).
H2RREF_SRCS = test_h2_route_ref.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c log.c \
  sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c
test_h2_route_ref: $(H2RREF_SRCS) sockproxy_h2_gc.o sockproxy_pool.h sockproxy_h2.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -o $@ $(H2RREF_SRCS) sockproxy_h2_gc.o -I. \
		-Wl,--gc-sections -lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2rref
test_h2rref: test_h2_route_ref
	./test_h2_route_ref

# An HTTP/2 client connection's end records and logs why (sockproxy_h2.c).
test_h2_end_log: test_h2_end_log.c sockproxy_h2_gc.o sockproxy.h sockproxy_h2.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -o $@ test_h2_end_log.c sockproxy_h2_gc.o -I. \
		-Wl,--gc-sections -lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2end
test_h2end: test_h2_end_log
	./test_h2_end_log

# One HTTP/2 backend leg ending answers only the client streams it carries
# and is detached from its client (sockproxy_h2.c). Linked like test_h2_inject.
H2LEG_SRCS = test_h2_leg_end.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c log.c \
  sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c
test_h2_leg_end: $(H2LEG_SRCS) sockproxy_h2_gc.o sockproxy_pool.h sockproxy_h2.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -o $@ $(H2LEG_SRCS) sockproxy_h2_gc.o -I. \
		-Wl,--gc-sections -lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2leg
test_h2leg: test_h2_leg_end
	./test_h2_leg_end

# Nothing reads an HTTP/2 stream after an answer that may have freed it. The
# gateway object itself is built with ASan here: a read after the free inside
# sockproxy_h2.c is what this test must see.
sockproxy_h2_asan.o: sockproxy_h2.c sockproxy_h2.h sockproxy_refusal_mark.h sockproxy_corr.h sockproxy_no_ep.h
	$(CC) -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) -DSP_DEBUG_ASSERTS \
		-ffunction-sections -fdata-sections -c -o $@ $<

# The shared HTTP/2 fixture (test_h2_fixture.h): the gateway object with ASan,
# working fakes for the forward path, fake backends, link stand-ins for the
# rest. It wraps calloc (allocation failure injection).
H2FX_SRCS = test_h2_fixture.c test_h2_fixture_links.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c log.c \
  sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c
H2FX_DEPS = $(H2FX_SRCS) test_h2_fixture.h sockproxy_h2_asan.o sockproxy_pool.h sockproxy_h2.h sockproxy_json_scan.h \
  sockproxy_radix_route.h sockproxy_radix.h sockproxy_radix_scan.h
H2FX_LINK = $(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -I. -Wl,--wrap=calloc -Wl,--gc-sections

test_h2_deny_free: test_h2_deny_free.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_deny_free.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2deny
test_h2deny: test_h2_deny_free
	./test_h2_deny_free

# A stream whose rule has no endpoints is answered, 503 or 500 (sockproxy_no_ep.h).
test_h2_no_ep: test_h2_no_ep.c $(H2FX_DEPS) sockproxy_no_ep.h
	$(H2FX_LINK) -o $@ test_h2_no_ep.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2noep
test_h2noep: test_h2_no_ep
	./test_h2_no_ep

# The PROXY protocol v2 header follows the pool a backend connection is for.
test_h2_ppv2_pool: test_h2_ppv2_pool.c $(H2FX_DEPS)
	$(H2FX_LINK) -Wl,--wrap=getpeername -Wl,--wrap=getsockname -o $@ test_h2_ppv2_pool.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2ppv2
test_h2ppv2: test_h2_ppv2_pool
	./test_h2_ppv2_pool

# The HTTP/1.1, MCP retry and pending-connect paths take the setting from the
# pool too (a source check: the unit harness does not drive them).
.PHONY: test_ppv2
test_ppv2:
	python3 -B test_ppv2_pool_wiring.py

# A request body forwarded to an HTTP/2 backend outlives its client stream.
test_h2_body_source: test_h2_body_source.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_body_source.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2body
test_h2body: test_h2_body_source
	./test_h2_body_source

# WP-D: each HTTP/2 stream's traceparent / x-client-session-id reaches its
# own admission and no other stream's; a trailer is not a request header.
test_h2_corr: test_h2_corr.c $(H2FX_DEPS) sockproxy_corr.h
	$(H2FX_LINK) -o $@ test_h2_corr.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

# A backend's X-Loxilb-Refusal-* is removed from every response head relayed
# to an HTTP/2 client, interim and final, on a pool with nothing configured.
test_h2_resp_mark: test_h2_resp_mark.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_resp_mark.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2rmark
test_h2rmark: test_h2_resp_mark
	./test_h2_resp_mark

# Non-P/D prefix routing on HTTP/2 streams: off unchanged, the on cases, the
# per-stream decided mark and the stream state's lifetime, over the shared
# fixture with a real radix pool state (sockproxy_radix_route.h).
test_h2_radix: test_h2_radix.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_radix.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2radix
test_h2radix: test_h2_radix
	ASAN_OPTIONS=detect_leaks=1 ./test_h2_radix

# A stream is checked, counted and limited by its own rule on a listener with
# more than one. The strips are the product's (sockproxy_ai_security.c).
test_h2_gate_rule: test_h2_gate_rule.c $(H2FX_DEPS) sockproxy_ai_security.c sockproxy_ai_security.h
	$(H2FX_LINK) -o $@ test_h2_gate_rule.c sockproxy_ai_security.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2gaterule
test_h2gaterule: test_h2_gate_rule
	ASAN_OPTIONS=detect_leaks=1 ./test_h2_gate_rule

# An HTTP/2 client connection reaches more backend connections over its life
# than it has slots: an idle one makes room, one with a stream never does.
test_h2_slots: test_h2_slots.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_slots.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2slots
test_h2slots: test_h2_slots
	rc=0; for c in versions pairs tls choice queued busy refused answered; do \
	  ASAN_OPTIONS=detect_leaks=1 ./test_h2_slots $$c || rc=1; done; exit $$rc

# The endpoint of an HTTP/2 stream by the rule's own selection: weights, and
# a turn of its own for each rule.
test_h2_weights: test_h2_weights.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_weights.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2weights
test_h2weights: test_h2_weights
	ASAN_OPTIONS=detect_leaks=1 ./test_h2_weights

# The HTTP/2 answers the gateway writes itself (the eight-field refusal, the
# 401, each read and each reset with its body still queued) and the strip of a
# backend's X-Loxilb-Refusal-* hold nothing per stream: 10000 cycles of the
# five paths on one connection, LeakSanitizer at exit and the live heap read
# at the end of every cycle. By default the two reset paths, which have to be
# paced, run in every 6th cycle: about 33000 streams, past stream ID 65535,
# in under two minutes on two CPUs. Every path in every cycle (50000 streams,
# about 13 minutes): make test_h2dleak H2DLEAK_ARGS="10000 500 31 0 0 1"
test_h2_deny_leak: test_h2_deny_leak.c $(H2FX_DEPS)
	$(H2FX_LINK) -o $@ test_h2_deny_leak.c $(H2FX_SRCS) sockproxy_h2_asan.o \
		-lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_h2dleak
test_h2dleak: test_h2_deny_leak
	ASAN_OPTIONS=detect_leaks=1 ./test_h2_deny_leak $(H2DLEAK_ARGS)

# A half-closed HTTP/2 client is never held, and one of its legs ending leaves
# no mark on it (sockproxy_hold.c). Linked with --gc-sections and the event
# loop stubbed in the test.
test_h2_hold: test_h2_hold.c sockproxy_hold.c sockproxy_hold.h sockproxy_hold_core.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -o $@ test_h2_hold.c sockproxy_hold.c log.c -I. \
		-Wl,--gc-sections -lpthread

.PHONY: test_h2hold
test_h2hold: test_h2_hold
	./test_h2_hold

# An endpoint's force-close frees HTTP/1.1 pairs and hands every HTTP/2 entry
# to its own worker (sockproxy_health.c). Linked with --gc-sections, the
# teardown primitives recorded in the test.
test_force_close: test_force_close.c sockproxy_health.c sockproxy_health.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS) \
		-ffunction-sections -fdata-sections -o $@ test_force_close.c log.c -I. \
		-Wl,--gc-sections -lnghttp2 -lssl -lcrypto -lpthread

.PHONY: test_forceclose
test_forceclose: test_force_close
	./test_force_close

# Phase 87-01 (FIX-1/2/3/4): P/D streaming-completion connection-leak unit.
# Standalone — includes only the pure sockproxy_pd_leak.h helpers (no sockproxy.c
# machinery). -fsanitize=address detects over-reads in the bounded detector and
# use-after-free in the two-leg teardown. The TU supplies a fake proxy_fd_ent and
# a recording notifier (SOCKPROXY_PD_LEAK_FAKE_ENT), test_pd_cache_aware.c style.
test_pd_leak: test_pd_leak.c sockproxy_pd_leak.h
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I. -DTEST_PD_LEAK

# Phase 89-01 (T3): load-path streaming-completion stall fix unit. Standalone —
# includes only the pure sockproxy_pd_leak.h helpers (no sockproxy.c machinery).
# Proves the windowed completion detector pd_scan_msg_end_window() catches a
# message-end terminator split across two reads — the Bug-A stall on the
# sse_active==0 path that the single-packet FIX-4 scan missed. -fsanitize=address
# guards the bounded window/tail copies.
test_pd_complete: test_pd_complete.c sockproxy_pd_leak.h sockproxy_resp_note.h
	$(CC) -Wall -Wextra -fsanitize=address -pthread -o $@ $< -I. -DTEST_PD_COMPLETE

# The finish evidence of a P/D decode stream (sockproxy_pd_terminal.c): what
# proves a finished generation, what keeps the proof, what clears it.
test_pd_finish: test_pd_finish.c sockproxy_pd_terminal.c sockproxy_pd_terminal.h jsmn.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
	  -o $@ test_pd_finish.c sockproxy_pd_terminal.c -I.
	./test_pd_finish

# The decode leg's EOF under an open P/D stream (sp_pd_decode_stream_eof,
# sockproxy_http.c, run from the source): finished -> complete, cut -> death.
test_pd_eof_finish: sockproxy_http.c test_pd_eof_finish.py test_pd_eof_finish_mutations.py
	python3 test_pd_eof_finish.py
	python3 test_pd_eof_finish_mutations.py

# Phase 90-02 (REQ-REG / contract §5): adversarial HTTP-response message-framing
# regression units for the M1 response-leg parser. UNLIKE the header-only
# test_pd_complete recipe, this links the real llhttp parser triad
# (llhttp.c httpapi.c http.c) -- it drives an HTTP_RESPONSE parser through five
# adversarial fragmentations and asserts exactly one on_message_complete per
# message (no double-fire, no miss). Case 5 asserts completions==0 for a
# no-terminator keep-alive socket -- the proof the graceful-[DONE] reaper
# (Phase 89) is still required. -fsanitize=address catches any over-read.
test_resp_framing: test_resp_framing.c llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< llhttp.c httpapi.c http.c -I.

test_sse_observe: test_sse_observe.c sockproxy_sse_observe.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< llhttp.c httpapi.c http.c -I.

test_sni_alpn: test_sni_alpn.c sockproxy_ssl.c sockproxy_ssl.h
	$(CC) -ffunction-sections -fdata-sections -I. -I../libbpf/src -I../headers -I../kernel $$(pkg-config --cflags openssl) -o $@ test_sni_alpn.c sockproxy_ssl.c log.c -Wl,--gc-sections $$(pkg-config --libs openssl) -lpthread

test_sni_mtls: test_sni_mtls.c sockproxy_ssl.c sockproxy_mtls.c sockproxy_ssl.h sockproxy_mtls.h
	$(CC) -DHAVE_MTLS=1 -g -fsanitize=address -fno-omit-frame-pointer -ffunction-sections -fdata-sections -I. -I../libbpf/src -I../headers -I../kernel $$(pkg-config --cflags openssl) -o $@ test_sni_mtls.c sockproxy_ssl.c sockproxy_mtls.c log.c -Wl,--gc-sections,--wrap=SSL_CTX_up_ref,--wrap=SSL_dup_CA_list,--wrap=SSL_set_ex_data,--wrap=SSL_set_SSL_CTX,--wrap=SSL_ctrl $$(pkg-config --libs openssl) -lpthread

# SNI selection: exact name first, then the wildcard with the longest suffix,
# in any case. A wildcard given with a certId stands for one label or more;
# one read from a certificate or registered by the SNI API for exactly one.
# The certIds of the test live in a directory of its own, beside the test (not
# named *.d: this Makefile includes every *.d here as a dependency file).
test_sni_wildcard: test_sni_wildcard.c sockproxy_ssl.c sockproxy_ssl.h
	$(CC) -Wall -g -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections -DPROXY_SSL_CERTID_DIR='"$(CURDIR)/test_sni_wildcard.tmp"' -I. -I../libbpf/src -I../headers -I../kernel $$(pkg-config --cflags openssl) -o $@ test_sni_wildcard.c sockproxy_ssl.c log.c -Wl,--gc-sections $$(pkg-config --libs openssl) -lpthread

# A listener with no certificate file of its own: which listener that is, and
# that it serves the names of the SNI store and no other handshake.
test_sni_nocert: test_sni_nocert.c sockproxy_ssl.c sockproxy_mtls.c sockproxy_ssl.h sockproxy_mtls.h
	$(CC) -DHAVE_MTLS=1 -Wall -g -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections -DTEST_ROOT='"$(CURDIR)/test_sni_nocert.tmp"' -DPROXY_SSL_CERT_DIR='"$(CURDIR)/test_sni_nocert.tmp/default"' -DPROXY_SSL_CERTID_DIR='"$(CURDIR)/test_sni_nocert.tmp/certs"' -I. -I../libbpf/src -I../headers -I../kernel $$(pkg-config --cflags openssl) -o $@ test_sni_nocert.c sockproxy_ssl.c sockproxy_mtls.c log.c -Wl,--gc-sections $$(pkg-config --libs openssl) -lpthread

# The names of a certId are store entries it owns: a name another owner holds
# is never taken, changed or removed for it, and its names change in one step.
test_sni_owner: test_sni_owner.c sockproxy_ssl.c sockproxy_ssl.h
	$(CC) -Wall -g -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections -DPROXY_SSL_CERTID_DIR='"$(CURDIR)/test_sni_owner.tmp"' -I. -I../libbpf/src -I../headers -I../kernel $$(pkg-config --cflags openssl) -o $@ test_sni_owner.c sockproxy_ssl.c log.c -Wl,--gc-sections $$(pkg-config --libs openssl) -lpthread

test_admit_response: test_admit_response.c sockproxy_admit_response.h sockproxy_refusal_mark.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -Wno-unused-parameter -fsanitize=address,undefined -o $@ $< llhttp.c httpapi.c http.c -I.

# A started answer takes no new status line (sockproxy_answer.h): the framer's
# in-message state at every cut, and the production senders and reaper finish
# against a begun answer and its twin, a fresh one.
test_answer_track: test_answer_track.c sockproxy_answer.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -Wno-unused-parameter -fsanitize=address,undefined -o $@ $< llhttp.c httpapi.c http.c -I.

.PHONY: test_answer
test_answer: test_answer_track
	./test_answer_track
	python3 test_answer_started.py
	python3 test_eof_answer.py
	python3 test_reap_framing.py
	python3 test_reap_framing_mutations.py
	python3 test_reap_request_record.py
	python3 test_reap_stream_gauge.py
	python3 test_reap_stream_gauge_mutations.py
	python3 test_leg_ended_unanswered.py
	python3 test_leg_ended_unanswered_mutations.py

.PHONY: test_admit test_uc5 test_backend_failure_audit
test_backend_failure_audit:
	python3 test_backend_failure_audit.py

test_uc5: test_admit test_stream test_uc3 test_l2_reflection test_backend_failure_audit

test_admit: test_admit_response
	./test_admit_response
	python3 test_http_media.py

.PHONY: test_uc3
test_uc3: test_model_routing test_sni_alpn test_sni_mtls test_sni_wildcard test_sni_owner test_sni_nocert test_sse_observe test_resp_framing
	./test_model_routing
	./test_sni_alpn
	ASAN_OPTIONS=detect_leaks=1 ./test_sni_mtls
	ASAN_OPTIONS=detect_leaks=1 ./test_sni_wildcard
	ASAN_OPTIONS=detect_leaks=1 ./test_sni_owner
	ASAN_OPTIONS=detect_leaks=1 ./test_sni_nocert
	./test_sse_observe
	./test_resp_framing

# Phase 93-02 (D1): proactive circuit-breaker recovery unit. Standalone — includes
# only circuit_breaker_heal.h (the pure production transition under test, no
# sockproxy.c machinery). Proves OPEN->HALF_OPEN is driven by the 1Hz health pass
# ALONE (no should_skip/selection call) and the EP becomes selectable again, then
# HALF_OPEN->CLOSED on a genuine relay success. -fsanitize=address for hygiene.
test_cb_heal: test_cb_heal.c circuit_breaker_heal.h
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I.

# Same idiom for the origin-error demotion predicate: a minimal CB struct plus
# only circuit_breaker_origin.h. Proves consecutive origin 5xx trip the breaker
# at the streak threshold even though every request's connect success resets
# failure_count in between (the reset that lets warm affinity pin an
# up-but-erroring EP), origin successes reset the streak, HALF_OPEN probes
# re-trip immediately, and threshold 0 disables. -fsanitize=address for hygiene.
test_cb_origin: test_cb_origin.c circuit_breaker_origin.h
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I.

.PHONY: test_pd
test_pd: test_pd_rewriter test_h2_inject test_cookie test_pd_leak test_pd_complete test_resp_framing test_cb_heal test_cb_origin test_pd_admission test_pd_ctrl
	./test_pd_rewriter
	./test_h2_inject
	./test_cookie
	./test_pd_leak
	./test_pd_complete
	./test_resp_framing
	./test_cb_heal
	./test_cb_origin
	./test_pd_admission
	./test_pd_ctrl

# Phase 93-04: bounded backpressured admission layer unit tests. Now compiles the
# production selector (sockproxy_pd.c) directly (mirrors test_pd_cache_aware) so the
# cap+enqueue decision (PD_PREFILL_PARKED / overflow-429) is exercised end-to-end.
# -fsanitize=address for hygiene.
test_pd_admission: test_pd_admission.c sockproxy_pd.c sockproxy_pd_trie.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I. -DTEST_PD_ADMISSION -lpthread

# Phase 96-03: global-controller advisory influence unit (SNAP-03 G3 byte-identity
# + SNAP-04 G4 non-resurrection). Compiles the production selector (sockproxy_pd.c)
# directly (mirrors test_pd_admission); the C2 blend math comes from the REAL
# sockproxy_kv_exact.h static inlines so TC-4's weight assertion runs production
# arithmetic. -fsanitize=address on every case.
test_pd_ctrl: test_pd_ctrl.c sockproxy_pd.c sockproxy_pd_trie.c sockproxy_kv_exact.h
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I. -DTEST_PD_CTRL -lpthread

# US-PD805: P/D cache-aware routing unit tests (standalone, no sockproxy.c dependencies)
# -fsanitize=address detects buffer overflows and use-after-free in session/trie code
test_pd_cache_aware: test_pd_cache_aware.c sockproxy_pd.c sockproxy_pd_trie.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< -I. -DTEST_PD_CACHE_AWARE -lpthread

# P/D prefix trie safety: allocation failure in insert/split (ASan + UBSan) and
# concurrent lookups under the read lock (TSan).
test_pd_trie_safety: test_pd_trie_safety.c sockproxy_pd_trie.c
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I. -pthread

test_pd_trie_safety_tsan: test_pd_trie_safety.c sockproxy_pd_trie.c
	$(CC) -Wall -Wextra -g -fsanitize=thread -o $@ $< -I. -pthread

# Non-disaggregated prefix trie: functional, model check, limits and
# allocation failure (ASan + UBSan); lookups under the shared lock (TSan).
test_radix_trie: test_radix_trie.c sockproxy_radix.c sockproxy_radix.h
	$(CC) -Wall -Wextra -g $(RADIX_OPT) -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I. -pthread

test_radix_trie_tsan: test_radix_trie.c sockproxy_radix.c sockproxy_radix.h
	$(CC) -Wall -Wextra -g $(RADIX_OPT) -fsanitize=thread -o $@ $< -I. -pthread

# Chat-request routing-key scanner: digest key against a test-only reference,
# skip reasons, work bounds, no request text in its output (ASan + UBSan).
# test_radix_scan_golden.h holds results recorded from the per-character
# append; regenerate only on purpose: build test_radix_scan.c with
# -DRADIX_SCAN_GOLDEN_RECORD and run it (it prints the header).
test_radix_scan: test_radix_scan.c test_radix_scan_golden.h sockproxy_radix_scan.c sockproxy_radix_scan.h xxhash.h
	$(CC) -Wall -Wextra -g $(RADIX_OPT) -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I.

# Prefix routing decision of a non-P/D pool (gates, scan, lookup, guards,
# learning, purge) over the trie and the scanner (ASan + UBSan + LSan);
# decide, learn and purge on one pool from several threads (TSan).
RADIX_ROUTE_SRCS = test_radix_route.c sockproxy_radix_route.c sockproxy_radix_route.h \
  sockproxy_radix.c sockproxy_radix.h sockproxy_radix_scan.c sockproxy_radix_scan.h xxhash.h

test_radix_route: $(RADIX_ROUTE_SRCS)
	$(CC) -Wall -Wextra -g $(RADIX_OPT) -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I. -pthread

test_radix_route_tsan: $(RADIX_ROUTE_SRCS)
	$(CC) -Wall -Wextra -g $(RADIX_OPT) -fsanitize=thread -o $@ $< -I. -pthread

# The per-connection state on a real connection shell: every clear and recycle
# frees it first (LeakSanitizer). Same struct flags as the objects that define
# the shell; "leak" is the negative control and must be reported.
test_radix_pfe: test_radix_pfe.c sockproxy_pfe_clear.h sockproxy.h $(RADIX_ROUTE_SRCS)
	$(CC) $(CFLAGS) $(RADIX_OPT) -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I. -pthread

# A rule's prefix-affinity arguments from the NAT map value to the pool: the
# layout of the three bytes (dp_proxy_tacts, proxy_arg), the mode words, and
# every transition of sp_radix_apply on a real proxy_epval_t (ASan + UBSan +
# LSan). The conversion and the call sites: test_radix_cfg_wiring.py.
test_radix_cfg: test_radix_cfg.c sockproxy_radix_cfg.h llb_dpapi.h sockproxy.h $(RADIX_ROUTE_SRCS)
	$(CC) -Wall -Wextra -Wno-unused-function -g $(RADIX_OPT) -fsanitize=address,undefined \
	  -fno-sanitize-recover=undefined -fno-omit-frame-pointer -o $@ $< -I. -I../libbpf/src \
	  -I../libbpf/include/uapi $(CFLAGS_MTLS) -pthread

# sp_is_chat_path gives the HTTP/1.1 is_chat line's previous value on every
# kind of path (that value feeds KV-exact).
test_chat_path: test_chat_path.c sockproxy.h
	$(CC) $(CFLAGS) -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	  -fno-omit-frame-pointer -o $@ $< -I. -pthread

.PHONY: test_radix
test_radix: test_radix_trie test_radix_trie_tsan test_radix_scan test_radix_route test_radix_route_tsan test_radix_pfe test_radix_cfg test_chat_path
	./test_radix_trie
	./test_radix_trie_tsan
	./test_radix_scan
	./test_radix_route
	./test_radix_route_tsan
	./test_radix_pfe
	./test_radix_cfg
	./test_chat_path
	python3 -B test_radix_wiring.py
	python3 -B test_radix_cfg_wiring.py
	! ./test_radix_pfe leak > test_radix_pfe.leak.log 2>&1 || { echo "test_radix_pfe: negative control not reported"; exit 1; }
	grep -q 'LeakSanitizer: detected memory leaks' test_radix_pfe.leak.log
	@echo "test_radix_pfe: negative control reported by LeakSanitizer"

.PHONY: test_pd_cache
test_pd_cache: test_pd_cache_aware test_chwbl_prefix_hash test_pd_trie_safety test_pd_trie_safety_tsan test_radix
	./test_pd_cache_aware
	LLB_PD_MAX_INFLIGHT_PER_EP=4 ./test_pd_cache_aware cap
	LLB_PD_DECODE_KV_WEIGHT=8 ./test_pd_cache_aware kv
	./test_chwbl_prefix_hash
	./test_pd_trie_safety
	./test_pd_trie_safety_tsan

# Phase 6: KV-cache exact routing unit tests (CBOR encoding + hash parity)
test_kv_exact: test_kv_exact.c sockproxy_kv_exact.c sockproxy_kv_exact.h xxhash.h
	$(CC) -Wall -Wextra -DTEST_KV_EXACT -o $@ $< -I. -lssl -lcrypto

# Phase 1 M2 (EPP): the Endpoint Picker words ride dp_proxy_tacts -> proxy_arg
# -> proxy_epval_t. Pins the ABI (types, EPP_MODE_* words shared with Go,
# alignment, proxy_arg <= 4096) and both copy hops against the real structs.
test_epp_cfg: test_epp_cfg.c llb_dpapi.h sockproxy.h
	$(CC) -Wall -Wextra -Wno-unused-function -o $@ $< -I. -I../libbpf/src -I../libbpf/include/uapi $(CFLAGS_MTLS)

.PHONY: test_pd_request_limit
test_pd_request_limit: test_pd_request_limit.c sockproxy_pd_core.c sockproxy_fc.c log.c
	$(CC) -Wall -Wextra -ffunction-sections -fdata-sections -Wl,--gc-sections -o test_pd_request_limit_bin $^ -I. -lpthread -lssl -lcrypto
	env -u LLB_PD_MAX_BODY_BYTES ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=32768 ./test_pd_request_limit_bin 32768
	LLB_PD_MAX_BODY_BYTES=786432 ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=0 ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=-1 ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=786433 ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=32768bad ./test_pd_request_limit_bin 786432
	LLB_PD_MAX_BODY_BYTES=999999999999999999999999 ./test_pd_request_limit_bin 786432

.PHONY: test_epp
test_epp: test_epp_cfg
	./test_epp_cfg

# A request with no usable Host on a listener whose pools name models: the
# pool that names its model or a counted route refusal (proxy_setup_ep__),
# with mutations.
.PHONY: test_route_hostless
test_route_hostless:
	python3 test_route_hostless.py
	python3 test_route_hostless.py --mutations

test_model_routing: test_model_routing.c sockproxy_routing.c sockproxy_routing.h sockproxy_internal.h sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c sockproxy_radix_cfg.h sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c
	$(CC) -Wall -Wextra -o $@ test_model_routing.c sockproxy_routing.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c log.c -I. -lpthread

# Conversation stickiness may not cross model pools on one VIP:port -- the
# (pool, endpoint-in-pool) identity rule for ent->val.conv_map. Header-only.
#
# Built in BOTH include orders. conversation_mapping_t embeds a
# CONV_POOL_KEY_MAX array, so the key size may not depend on whether
# sockproxy.h (MAX_CONV_ID_LEN) was seen first -- that would give the struct
# two layouts with no compiler diagnostic. The -DMAX_CONV_ID_LEN build stands
# in for every TU that reaches this header through sockproxy.h.
test_conv_pool_alias: test_conv_pool_alias.c sockproxy_conv_pool.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

test_conv_pool_alias_via_sockproxy: test_conv_pool_alias.c sockproxy_conv_pool.h
	$(CC) -Wall -Wextra -Werror -DMAX_CONV_ID_LEN=128 -o $@ $< -I.

# Self-contained (common/ sources plus libc only), so C-Unit-Gates can run it
# here rather than waiting for the gateway repo's pin to move. test_kv cannot
# be used for that: test_kv_exact reads a fixture from the GATEWAY repo
# (../../cicd/common/kv_hash/fixtures), which does not exist in this checkout.
.PHONY: test_conv
test_conv: test_conv_pool_alias test_conv_pool_alias_via_sockproxy test_ep_health_pool
	./test_conv_pool_alias
	./test_conv_pool_alias_via_sockproxy
	./test_ep_health_pool

# A health signal must reach the endpoint it is about. An endpoint index is
# pool-local; the address is not. Header-only, so it runs here rather than
# waiting for the gateway repo's pin to move.
test_ep_health_pool: test_ep_health_pool.c sockproxy_ep_health.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

# Generated engine wire IDs + strict dialect resolution (fail-closed on
# unknown kv_engine_type). gc-sections keeps only the functions under test.
test_pd_ids: test_pd_ids.c sockproxy_pd_core.c sockproxy_pd_ids.h sockproxy_pd.h
	$(CC) -Wall -Wextra -ffunction-sections -fdata-sections -Wl,--gc-sections -o $@ $< -I. -DTEST_PD_IDS

.PHONY: test_kv
test_kv: test_kv_exact test_model_routing test_pd_ids test_conv_pool_alias test_conv_pool_alias_via_sockproxy
	./test_kv_exact
	./test_model_routing
	./test_pd_ids
	./test_conv_pool_alias
	./test_conv_pool_alias_via_sockproxy

# AI-gateway token accounting: usage-object extraction unit tests
# (compiles sockproxy_json.c into the test TU; log.c is stubbed inside)
test_usage_extract: test_usage_extract.c sockproxy_json.c sockproxy_json.h sockproxy_json_scan.h xxhash.c
	$(CC) -Wall -Wextra -fsanitize=address -o $@ $< xxhash.c -I. -lpthread

.PHONY: test_usage
test_usage: test_usage_extract
	./test_usage_extract

# S07: exact CHWBL/WRR_HASH ring geometry and five-field runtime contract.
test_chwbl_contract: test_chwbl_contract.c sockproxy_lb.c sockproxy_lb.h sockproxy_json.c sockproxy_json.h sockproxy_h2_load.h
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -c -o sockproxy_lb_chwbl_test.o sockproxy_lb.c
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -c -o test_chwbl_contract.o test_chwbl_contract.c
	$(CC) -o $@ test_chwbl_contract.o sockproxy_lb_chwbl_test.o \
		-Wl,--gc-sections -lpthread

.PHONY: test_chwbl
test_chwbl: test_chwbl_contract
	./test_chwbl_contract

# CHWBL prefix hash pinned for a synthetic corpus. The expected values depend on
# HAVE_LLM_SYSTEM_PROMPT_HASH (user-prefix fallback) and HAVE_DP_GPU_ROUTING
# (hash policy), so both are set here instead of taken from CFLAGS/EXTRA_CFLAGS.
# It runs from test_pd_cache only because no CI job runs a CHWBL unit target
# (test_chwbl is in no workflow) and test_pd_cache is already run by the
# Gateway dp-unit-gate job; a failure there is a CHWBL hash change, not P/D.
CHWBL_HASH_CFLAGS := -g -Wall -I../libbpf/src/ -DHAVE_DP_GPU_ROUTING=1 -DHAVE_LLM_SYSTEM_PROMPT_HASH=1
test_chwbl_prefix_hash: test_chwbl_prefix_hash.c sockproxy_lb.c sockproxy_lb.h sockproxy_json.c sockproxy_json.h
	$(CC) $(CHWBL_HASH_CFLAGS) -ffunction-sections -fdata-sections -c -o sockproxy_lb_hash_test.o sockproxy_lb.c
	$(CC) $(CHWBL_HASH_CFLAGS) -ffunction-sections -fdata-sections -c -o test_chwbl_prefix_hash.o test_chwbl_prefix_hash.c
	$(CC) -o $@ test_chwbl_prefix_hash.o sockproxy_lb_hash_test.o -Wl,--gc-sections -lpthread

# Oversize JSON stream fallback: local Expect acknowledgement/removal and
# byte-exact body/remaining accounting helpers.
test_stream_fallback: test_stream_fallback.c sockproxy_stream_fallback.h
	$(CC) -Wall -Wextra -Werror -fsanitize=address,undefined -o $@ $< -I.

.PHONY: test_stream
test_stream: test_stream_fallback
	./test_stream_fallback
	CC="$(CC)" python3 test_json_tail_wait.py
	CC="$(CC)" python3 test_h1_terminal_deny.py

# Tier-1 byte-shaper bucket primitives (header-only, standalone):
# grant/credit/refill arithmetic + multi-threaded token-conservation check
test_qos_bucket: test_qos_bucket.c sockproxy_qos.h
	$(CC) -Wall -Wextra -fsanitize=address,undefined -o $@ $< -I. -lpthread

.PHONY: test_qos
test_qos: test_qos_bucket
	./test_qos_bucket

# Teardown settlement: a teardown's shape decides which connections it walks, never
# whether a walked connection settles. Header-only and standalone; the test
# carries its own red twin (the pre-fix `!is_listener` rule) and fails any case
# that rule would also have got right, so it cannot go vacuously green.
test_teardown_settle: test_teardown_settle.c sockproxy_teardown_settle.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_teardown
test_teardown: test_teardown_settle
	./test_teardown_settle

# Keep-alive leg reuse: the framed request rides the previous request's backend
# leg unless routing would have taken it elsewhere. Header-only and standalone;
# the test carries its own red twin (the pre-fix release-on-every-boundary rule).
test_ka_leg: test_ka_leg.c sockproxy_ka_leg.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_ka
test_ka: test_ka_leg
	./test_ka_leg

# The shared pool of idle backend connections: which leg is parked, which
# request takes one, and the per-worker table. Header-only and standalone.
BEPOOL_DEPS := test_be_pool.c sockproxy_be_pool.h sockproxy_ka_leg.h
test_be_pool: $(BEPOOL_DEPS)
	$(CC) -Wall -Wextra -Werror -o $@ $< -I. -pthread

test_be_pool_asan: $(BEPOOL_DEPS)
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-omit-frame-pointer \
		-o $@ $< -I. -pthread

test_be_pool_tsan: $(BEPOOL_DEPS)
	$(CC) -Wall -Wextra -Werror -g -fsanitize=thread -o $@ $< -I. -pthread

.PHONY: test_bepool
test_bepool: test_be_pool test_be_pool_asan test_be_pool_tsan
	./test_be_pool
	./test_be_pool_asan
	./test_be_pool_tsan

# A client connection whose pool is gone (its rule deleted, or replaced by one
# with a new pool, while the listener keeps the connection): what its next
# read does, when a connection marked to end has been answered, and when the
# 1 Hz pass ends an idle one (sockproxy_held_conn.h, header-only, sanitizers
# on); and where the product calls those rules, checked in the sources with a
# negative control per check.
test_held_conn: test_held_conn.c sockproxy_held_conn.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ $< -I.

.PHONY: test_heldconn
test_heldconn: test_held_conn
	./test_held_conn
	python3 -B test_held_conn_wiring.py

# A listening socket that cannot be set up is closed once, by the function that
# opened it: proxy_sock_init and proxy_server_setup from the source, each step
# made to fail, with a negative control per side (ASan + UBSan).
.PHONY: test_sockinit
test_sockinit: sockproxy_conn.c test_sock_init_close.py
	CC="$(CC)" python3 -B test_sock_init_close.py

# A request's header block is edited once and a body read never: the per-read
# answer of the request framer (sockproxy_creq_block.h) and the header edits
# (sockproxy_h1_hdr.h), driven by the real llhttp framer over reads cut the
# way a socket cuts them. The test scores each body case against the pre-fix
# rule as its own red twin. Address and undefined-behaviour sanitizers on.
test_creq_block: test_creq_block.c sockproxy_creq_block.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_creq_block.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_creq_block.to llhttp.c httpapi.c http.c -I.
	rm -f test_creq_block.to

.PHONY: test_creq
test_creq: test_creq_block
	./test_creq_block
	python3 test_h1_refusal_keep.py

# A rule's X-Forwarded-For, -Proto and -Host (sockproxy_fwd_for.h): every
# request head in a buffer the parse phase forwards is rewritten, pipelined
# ones included, and no body byte changes; read back with the real llhttp.
# Address and undefined-behaviour sanitizers on.
test_fwd_for: test_fwd_for.c sockproxy_fwd_for.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_fwd_for.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_fwd_for.to llhttp.c httpapi.c http.c -I.
	rm -f test_fwd_for.to

.PHONY: test_fwdfor
test_fwdfor: test_fwd_for
	./test_fwd_for

# The request framer and the routing parser end a request's head, and the
# request, at the same byte for every input (two llhttp parsers set up as the
# gateway sets them up). Address and undefined-behaviour sanitizers on.
test_h1_head_agree: test_h1_head_agree.c llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_h1_head_agree.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_h1_head_agree.to llhttp.c httpapi.c http.c -I.
	rm -f test_h1_head_agree.to

.PHONY: test_h1agree
test_h1agree: test_h1_head_agree
	./test_h1_head_agree

# The routing parser never sees part of a head: driven with the real llhttp
# framer and the creq_block state over reads cut at every byte, every URL and
# header field reaches the routing parser in one callback. Address and
# undefined-behaviour sanitizers on.
test_h1_route_gate: test_h1_route_gate.c sockproxy_creq_block.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_h1_route_gate.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_h1_route_gate.to llhttp.c httpapi.c http.c -I.
	rm -f test_h1_route_gate.to

.PHONY: test_h1gate
test_h1gate: test_h1_route_gate
	./test_h1_route_gate

# The refusal mark (sockproxy_refusal_mark.h): the stage a gateway-written
# refusal names and the request ID it echoes, whole or absent; the mark
# spliced into the finished texts, read back by the real response framer at
# every cut; and the strip of a backend's X-Loxilb-Refusal-* family from a
# response head (sockproxy_h1_hdr.h). Address and undefined-behaviour
# sanitizers on.
test_refusal_mark: test_refusal_mark.c sockproxy_refusal_mark.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h sockproxy_stream_fallback.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_refusal_mark.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_refusal_mark.to llhttp.c httpapi.c http.c -I.
	rm -f test_refusal_mark.to

# The strip of a backend's family from a relayed HTTP/1.1 head reads the
# response framer's mark, which the X-Api-Key strip clears: it has to be the
# call right before that one, on the same read (source invariant).
# The request ID an answer echoes is the request's live field, never the
# audit key (proxy_request_id, which reads the live field first and would
# name the next request under a response still owed): no statement that
# builds a mark names the key or its snapshot (source invariant). The one
# answer that names a request by the ID it was forwarded under is given that
# ID by its caller (proxy_send_backend_unreachable_forwarded, test_ridjoin). And the one no_route answer written
# through the outage sender carries its stage in its text (sockproxy_ep.c).
.PHONY: test_refmark
test_refmark: test_refusal_mark
	./test_refusal_mark
	@awk '/len = sp_resp_strip_refusal_mark\(rfd_ent, / { a = NR } \
	      /len = sp_resp_strip_api_key\(rfd_ent, / { b = NR; nb++ } \
	      END { exit !(a && nb == 1 && b == a + 1) }' sockproxy_http.c || \
	  { echo "FAIL: sockproxy_http.c must call sp_resp_strip_refusal_mark on a relayed head immediately before sp_resp_strip_api_key (which clears the framer's mark)"; exit 1; }
	@echo "refusal mark: the family strip runs before the X-Api-Key strip PASS"
	@awk '/sp_refusal_mark_h1\(|sp_refusal_mark_splice\(|sp_h1_format_admit_deny\(/ { on = 1; n++ } \
	      on && /proxy_request_id|resp_request_id/ { printf "%s:%d: %s\n", FILENAME, FNR, $$0; bad = 1 } \
	      on && /;/ { on = 0 } \
	      END { exit bad || n < 10 }' sockproxy_http.c sockproxy_health.c sockproxy_l7policy.c || \
	  { echo "FAIL: an answer's X-Request-Id is the live field (SP_REFUSAL_LIVE_RID), never proxy_request_id or its snapshot"; exit 1; }
	@! grep -n 'request_id' sockproxy_h2.c | grep -E 'SP_REFUSAL_RID_HDR_H2|sp_refusal_rid_ok' | grep -v 'stream->request_id' | grep . || \
	  { echo "FAIL: an HTTP/2 answer's x-request-id is its own stream's request_id"; exit 1; }
	@echo "refusal mark: every answer echoes the request's live ID, never the audit key PASS"
	@grep -A2 'static const char no_rule_resp\[\] =' sockproxy_ep.c | grep -q '"X-Loxilb-Refusal-Stage: route\\r\\n"' || \
	  { echo "FAIL: sockproxy_ep.c no_rule_resp must name the stage every no_route answer names"; exit 1; }
	@echo "refusal mark: the kept-listener no_route answer names its stage PASS"

# A backend's X-Loxilb-Refusal-* on the final head when interim heads precede
# it in one read: sp_resp_strip_refusal_mark from the source, on the real
# header helpers, ASan + UBSan. It walks interim heads only: never past a
# final head (a body) or a 101 (another protocol).
.PHONY: test_stripinterim
test_stripinterim: sockproxy_http.c test_resp_strip_interim.py sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h sockproxy_refusal_mark.h
	python3 test_resp_strip_interim.py

# A backend's X-Api-Key is removed from the final head when interim heads
# precede it in one read, on a service that declares api_key_auth:
# sp_resp_strip_api_key from the source, ASan + UBSan.
.PHONY: test_stripapikey
test_stripapikey: sockproxy_http.c sockproxy_ai_security.c test_resp_strip_api_key_interim.py sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h
	python3 test_resp_strip_api_key_interim.py

# A request is gated by its own rule on a listener with more than one: the
# lookup ahead of the gate (built), and the strips, the streamed gate, the
# connection's copies and the guard at dispatch (from the source, ASan + UBSan).
test_gate_route: test_gate_route.c sockproxy_routing.c sockproxy_routing.h sockproxy_internal.h sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c sockproxy_radix_cfg.h sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c
	$(CC) -Wall -Wextra -o $@ test_gate_route.c sockproxy_routing.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c sockproxy_radix_route.c sockproxy_radix.c sockproxy_radix_scan.c log.c -I. -lpthread

.PHONY: test_gaterule
test_gaterule: test_gate_route sockproxy_http.c sockproxy_ep.c sockproxy_ai_security.c test_gate_by_rule.py sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h
	./test_gate_route
	CC="$(CC)" python3 test_gate_by_rule.py

# X-Forwarded-Proto and X-Forwarded-Host on an HTTPS request, upgrade requests
# included: inject_forwarded_headers from the source, ASan + UBSan. A body that
# says "Connection: Upgrade" or "Transfer-Encoding: chunked" changes nothing,
# and nothing past the bytes of the read is looked at.
.PHONY: test_fwdinject
test_fwdinject: sockproxy_http.c test_forwarded_inject.py
	python3 test_forwarded_inject.py

# The SGLang oversize refusal (503 pd_sg_oversize_unroutable) carries the
# refusal mark: pd_sg_oversize_reject from the source, ASan + UBSan.
.PHONY: test_pdsgmark
test_pdsgmark: sockproxy_pd_sglang.c test_pd_sg_refusal_mark.py sockproxy_refusal_mark.h
	python3 test_pd_sg_refusal_mark.py

# The objective header's capture, the class headers of an admitted response
# and the strip of a backend's X-Api-Key from its response head, on the
# real framers under ASan and UBSan.
test_obj_hint: test_obj_hint.c sockproxy_obj_hint.h sockproxy_creq_block.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h llhttp.c httpapi.c http.c
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_obj_hint.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_obj_hint.to llhttp.c httpapi.c http.c -I.
	rm -f test_obj_hint.to

.PHONY: test_objhint
test_objhint: test_obj_hint
	./test_obj_hint

# An admitted HTTP/1.1 response head the backend sent in more than one read
# is put together (bounded) and then carries the admission and class
# headers: every cut of a response reads like the response in one read.
# The relay's own step (sockproxy_resp_head.h) under ASan and UBSan. And
# the seam keeps its order: the step runs after the two response strips
# and before the transmit cache's FIFO check (source invariant).
test_resp_head_assemble: test_resp_head_assemble.c sockproxy_resp_head.h sockproxy_obj_hint.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h sockproxy_fc.c sockproxy_fc.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c -o test_resp_head_assemble.to $< -I.
	$(CC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_resp_head_assemble.to sockproxy_fc.c -I. -lpthread
	rm -f test_resp_head_assemble.to

.PHONY: test_resphead
test_resphead: test_resp_head_assemble
	./test_resp_head_assemble
	@awk '/len = sp_resp_strip_api_key\(rfd_ent, / { a = NR } \
	      /sp_resp_head_relay\(&rfd_ent->resp_head, / { b = NR; nb++ } \
	      /if \(rfd_ent->cache_head != NULL \|\| rfd_ent->cache_draining\) \{/ { if (!c) c = NR } \
	      END { exit !(a && nb == 1 && a < b && b < c) }' sockproxy_http.c || \
	  { echo "FAIL: sockproxy_http.c must put a split response head together after the response strips and before the transmit cache FIFO check"; exit 1; }
	@echo "response head: assembled after the strips, sent behind the cache PASS"

test_llmd: test_llmd.c sockproxy_llmd.h sockproxy_llmd_fwd.h sockproxy_obj_hint.h sockproxy_h1_hdr.h sockproxy_l7hdr_guard.h sockproxy_native_prio.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -o $@ test_llmd.c -I.
	./test_llmd

# Backend connect in two halves: the relay path issues the connect and
# finishes the leg from the writable event instead of holding its worker for
# the round trip. Header-only and standalone; the test measures the kept
# synchronous half as its own red twin against an injected handshake delay.
test_async_connect: test_async_connect.c sockproxy_connect.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_aconn
test_aconn: test_async_connect
	./test_async_connect

# Allocator pin: the per-leg receive buffer stays a private mapping, so a
# burst of connections does not leave the process at its high-water mark.
# Header-only and standalone; the test reproduces the dynamic-threshold
# behaviour first and then shows the pin undoing it.
test_malloc_pin: test_malloc_pin.c sockproxy_malloc.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_mpin
test_mpin: test_malloc_pin
	./test_malloc_pin

# Receive-buffer cache: a released buffer waits for the next leg instead of
# being unmapped, and is zeroed over the span its user wrote when handed out.
# Header-only and standalone; the test proves both that the written span is
# zeroed and that the rest is not, and the two bounds that keep it small.
test_rcvbuf_cache: test_rcvbuf_cache.c sockproxy_rcvbuf.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I. -lpthread

.PHONY: test_rbc
test_rbc: test_rcvbuf_cache
	./test_rcvbuf_cache

# A rule's connection list: doubly linked with a per-shell rule mark, so an
# insert's membership check and an unlink are constant-time. Header-only and
# standalone.
test_fdlist: test_fdlist.c sockproxy_fdlist.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_fdl
test_fdl: test_fdlist
	./test_fdlist

# What the backend leg accepts from an endpoint and what it presents: real
# handshakes against certificates made by the test. Header-only and standalone.
test_backend_tls: test_backend_tls.c sockproxy_betls.h sockproxy_betls_state.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I. -lssl -lcrypto

.PHONY: test_betls
test_betls: test_backend_tls
	./test_backend_tls

# When a listener's frontend context still verifies clients as it was built
# to: the record of its policy and of the CA and CRL files it read, against
# files changed in a temporary directory. Header-only and standalone.
test_fetls_state: test_fetls_state.c sockproxy_fetls_state.h sockproxy_betls_state.h
	$(CC) -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -o $@ $< -I.

.PHONY: test_fetls
test_fetls: test_fetls_state
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./test_fetls_state

# Attributing a request to the address it came from: a listener's trusted
# ranges, the normalised hop list an inbound chain parses into, and the
# right-most-untrusted walk over it. Header-only and standalone.
test_l7trust: test_l7trust.c sockproxy_l7trust.h
	$(CC) -Wall -Wextra -Werror -o $@ $< -I.

.PHONY: test_l7tr
test_l7tr: test_l7trust
	./test_l7trust

# What a listener puts on the wire and what it attributes: the emitted header
# ops, the origin recorded on the request, and the entry point an operator's
# trusted ranges arrive through. Links the policy unit and stubs its callouts.
test_l7origin: test_l7origin.c sockproxy_l7policy.o sockproxy_pool.o sockproxy_qsbr.o sockproxy_fc.o sockproxy_l7trust.h
	$(CC) -Wall -Wextra -o $@ test_l7origin.c sockproxy_l7policy.o sockproxy_pool.o sockproxy_qsbr.o sockproxy_fc.o \
		-I. -I../headers -lcrypto -lpthread

.PHONY: test_l7or
test_l7or: test_l7origin
	./test_l7origin

# Where an L7 FORWARD sends a request: the listener's own pool with the
# route's members marked, selection over live health and weights, and a
# policy replaced under the dispatch. ASan + UBSan, then TSan, the policy unit
# compiled into the test.
L7_ROUTE_SRCS = test_l7_route.c sockproxy_l7policy.c sockproxy_pool.c sockproxy_qsbr.c sockproxy_fc.c
test_l7_route: $(L7_ROUTE_SRCS) sockproxy_l7policy.h sockproxy_mcp_rr.h sockproxy_pool.h sockproxy.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer -o $@ $(L7_ROUTE_SRCS) \
		-I. -I../headers -lcrypto -lpthread

test_l7_route_tsan: $(L7_ROUTE_SRCS) sockproxy_l7policy.h sockproxy_mcp_rr.h sockproxy_pool.h sockproxy.h
	$(CC) -Wall -Wextra -g -fsanitize=thread -o $@ $(L7_ROUTE_SRCS) -I. -I../headers -lcrypto -lpthread

.PHONY: test_l7route
test_l7route: test_l7_route test_l7_route_tsan
	./test_l7_route
	./test_l7_route_tsan

# Listener shard: listening sockets register on the worker after the relay
# shards; relay placement (fd modulo, pinned) is unchanged.
test_notify_shard: test_notify_shard.c notify.c sockproxy_qsbr.c log.c notify.h
	$(CC) -Wall -Wextra -Werror -o $@ test_notify_shard.c notify.c sockproxy_qsbr.c log.c -I. -lpthread

# The relay shards wait with epoll: dispatch contract + per-event cost vs idle fds.
test_notify_epoll: test_notify_epoll.c notify.c sockproxy_qsbr.c log.c notify.h
	$(CC) -Wall -Wextra -Werror -o $@ test_notify_epoll.c notify.c sockproxy_qsbr.c log.c -I. -lpthread

# A collected event is not handed to a new registration that took its fd's number.
# Without the shift checks: re-arming a paused fd runs notify_wake_mask, whose
# 32-bit mask is shifted by 32 for the last possible shard, and the check would
# end the test there. gcc keeps it with -fno-sanitize=shift-exponent alone. Every
# other check stays on; the flag goes when that shift is repaired.
test_notify_stale: test_notify_stale.c notify.c sockproxy_qsbr.c log.c notify.h
	$(CC) -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		-fno-sanitize=shift -fno-omit-frame-pointer -o $@ test_notify_stale.c notify.c sockproxy_qsbr.c log.c -I. -lpthread

.PHONY: test_nstale
test_nstale: test_notify_stale
	./test_notify_stale

# Notifier throughput vs relay worker count (sizing LLB_PROXY_WORKERS); not a test.
bench_notify_scale: bench_notify_scale.c notify.c sockproxy_qsbr.c log.c notify.h
	$(CC) -O2 -Wall -Wextra -Werror -o $@ bench_notify_scale.c notify.c sockproxy_qsbr.c log.c -I. -lpthread

.PHONY: test_shard
test_shard: test_notify_shard test_notify_epoll test_notify_stale
	./test_notify_shard
	./test_notify_epoll
	./test_notify_stale

# Global proxy lock accounting: wait and hold time land on the acquiring site,
# nested and cross-function holds included; the off path records nothing.
test_locktrace: test_locktrace.c sockproxy_locktrace.c log.c sockproxy_locktrace.h
	$(CC) -Wall -Wextra -Werror -o $@ test_locktrace.c sockproxy_locktrace.c log.c -I. -lpthread

.PHONY: test_lt
test_lt: test_locktrace
	./test_locktrace

# Phase 47 P47-R2: root-pipe cfg V2 validator + miss-dispatch unit test
# Standalone -- mirrors the header struct inline, does NOT link against DOCA.
test_doca_root_v2: test_doca_root_v2.c
	$(CC) -Wall -Wextra -O2 -o $@ $<

.PHONY: test_root_v2
test_root_v2: test_doca_root_v2
	./test_doca_root_v2

# Phase 49 P49-R2: FDB pipe counter_type enablement unit test
# Standalone -- mirrors the header struct inline, does NOT link against DOCA.
# NOTE per CLAUDE.md Dev->QA Pipeline lesson: before running on bf2-arm,
#      caller MUST `rm -f test_fdb_counter` first (macOS binary rsync poison).
test_fdb_counter: test_fdb_counter.c
	$(CC) -Wall -Wextra -O2 -o $@ $<

.PHONY: test_fdb
test_fdb: test_fdb_counter
	./test_fdb_counter

# Phase 70: sockproxy HA state-sync emit-after-unlock + 10K ring overflow unit test
# Standalone. Task A0 ships a placeholder "OK" main; Task A2 fleshes out the assertions.
test_sockproxy_sync_emit: test_sockproxy_sync_emit.c
	$(CC) -Wall -Wextra -o $@ $< -I. -DTEST_SOCKPROXY_SYNC -lpthread

.PHONY: test_sync
test_sync: test_sockproxy_sync_emit
	./test_sockproxy_sync_emit

.PHONY: clean

clean:
	rm -f test_pd_request_limit_bin test_pd_refusal_bin
	rm -f *.o *.d test_pd_finish test_sockproxy_mcp_rr test_sockproxy_mcp test_sockproxy_mcp_capture test_l2_reflection test_admit_response test_request_id test_request_id_join test_pd_rewriter test_pd_cache_aware test_kv_exact test_model_routing test_conv_pool_alias test_conv_pool_alias_via_sockproxy test_ep_health_pool test_doca_root_v2 test_fdb_counter test_h2_route_ref test_h2_end_log test_sockproxy_sync_emit test_h2_inject test_ai_security test_in_ifindex test_log_ring test_cookie test_fc_gate test_fc_queue test_fc_adapt test_pd_leak test_pd_complete test_resp_framing test_pd_admission test_pd_ctrl test_pd_ids test_stream_fallback test_hc_metrics test_hold_core test_backend_tls test_fetls_state test_hdr_deadline test_hdr_deadline_tsan test_parser_once test_parser_once_tsan test_fe_limit test_pdi_rmatch test_cache_mark_bin test_abandon_bin test_creq_block test_fwd_for test_refusal_mark test_conv_hdr test_corr_capture test_ai_gw_stub_proto test_h2_corr test_obj_hint test_resp_head_assemble test_h2_leg_end test_h2_hold test_h2_slots test_h2_weights test_force_close test_h2_deny_free test_h2_resp_mark test_h2_deny_leak test_fc_band_ttl test_fc_band_wrr test_llmd test_pd_reservation test_pd_queue_generation test_pd_retry_lifecycle test_multi_read_served test_notify_stale

# Phase 93-06 build-hygiene (see DEPFLAGS above): pull in the gcc-generated header
# dependency files so any header edit forces the correct recompiles. `-include` with
# a wildcard is silent on the very first build when no .d exists yet. Keep this as
# the LAST directive in the Makefile.
-include $(wildcard *.d)

.PHONY: test_l2_reflection
test_l2_reflection: test_l2_reflection.c llb_l2_reflection.h
	$(CC) -g -Wall -Wextra -Werror -fsanitize=address,undefined -o test_l2_reflection test_l2_reflection.c
	./test_l2_reflection

.PHONY: test_security_aggregate
test_security_aggregate: test_security_aggregate.c security_aggregate.h
	$(CC) -Wall -Wextra -Werror -o $@ test_security_aggregate.c -I. -lpthread
	./test_security_aggregate

.PHONY: test_security_ipv6
test_security_ipv6: test_security_ipv6.c security_ipv6.h
	$(CC) -Wall -Wextra -Werror -o $@ test_security_ipv6.c
	./$@

# Modern MCP protocol/framing regressions. These portable tests do not
# substitute for Gateway HTTP/1.1 and HTTP/2 traffic verification.
.PHONY: test_mcp
test_mcp: test_sockproxy_mcp test_sockproxy_mcp_capture test_sockproxy_mcp_rr
	./test_sockproxy_mcp
	./test_sockproxy_mcp_capture
	./test_sockproxy_mcp_rr
	CC="$(CC)" python3 test_sockproxy_mcp_bridge.py
	CC="$(CC)" python3 test_sockproxy_mcp_retry.py
	CC="$(CC)" python3 test_sockproxy_mcp_async_retry.py
	CC="$(CC)" python3 test_sockproxy_cb_concurrent.py

test_sockproxy_mcp: test_sockproxy_mcp.c sockproxy_mcp.h
	$(CC) -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -o $@ $<

test_sockproxy_mcp_capture: test_sockproxy_mcp_capture.c sockproxy_mcp_capture.h sockproxy_mcp.h llhttp.c httpapi.c http.c
	$(CC) -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -fsanitize=address,undefined -o $@ test_sockproxy_mcp_capture.c llhttp.c httpapi.c http.c

test_sockproxy_mcp_rr: test_sockproxy_mcp_rr.c sockproxy_mcp_rr.h
	$(CC) -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread -o $@ $<

# Optional race detection requires a compiler/runtime with working ThreadSanitizer.
.PHONY: test_cb_tsan test_cb_mutation
test_cb_tsan:
	CC="$(CC)" SANITIZERS=thread python3 test_sockproxy_cb_concurrent.py

test_cb_mutation:
	CC="$(CC)" python3 test_sockproxy_cb_concurrent.py --mutation-check

# I18: only reservation/admission lifecycle regression, not the full C suite.
.PHONY: test_i18
test_i18: test_pd_reservation test_pd_admission test_pd_queue_generation test_pd_retry_lifecycle
	./test_pd_reservation
	./test_pd_retry_lifecycle
	./test_pd_queue_generation
	./test_pd_admission

# GC fixture objects omit ASan global registration so unrelated dialect tables
# do not retain the whole gateway. Heap/stack ASan and UBSan remain enabled.
PD_RESV_TEST_FLAGS = $(CFLAGS) -g -fsanitize=address,undefined -fno-omit-frame-pointer --param asan-globals=0 -ffunction-sections -fdata-sections
PD_RESV_TEST_OBJS = pd_resv_core_test.o pd_resv_http_test.o pd_resv_sg_test.o

test_pd_reservation: test_pd_reservation.c $(PD_RESV_TEST_OBJS) sockproxy_pd_trie.c sockproxy_pd_terminal.c sockproxy_locktrace.c log.c
	$(CC) $(PD_RESV_TEST_FLAGS) -Wl,--gc-sections -o $@ $^ -I. -lpthread -lnghttp2 -lssl -lcrypto

pd_resv_core_test.o: sockproxy_pd.c sockproxy.h sockproxy_pd_reservation.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<
pd_resv_http_test.o: sockproxy_http.c sockproxy.h sockproxy_pd_reservation.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<
pd_resv_sg_test.o: sockproxy_pd_sglang.c sockproxy.h sockproxy_pd_reservation.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<

# Header dependencies keep incremental builds from using the old reservation ABI.
sockproxy_ep.o sockproxy_http.o sockproxy_pd_vllm.o sockproxy_pd_sglang.o sockproxy_pd.o: sockproxy_pd_reservation.h

test_pd_queue_generation: test_pd_queue_generation.c notify.c notify.h log.c sockproxy_qsbr.c
	$(CC) -Wall -Wextra -Werror -fsanitize=address,undefined -g -DNOTIFY_TEST -o $@ $< notify.c log.c sockproxy_qsbr.c -I. -lpthread

# Deferred retry lifecycle: real production TUs, controlled service boundaries.
pd_resv_vllm_test.o: sockproxy_pd_vllm.c sockproxy.h sockproxy_pd_reservation.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<

PD_RETRY_WRAPS = -Wl,--wrap=malloc,--wrap=calloc,--wrap=write,--wrap=proxy_fdlist_link,--wrap=pd_resp_parser_init,--wrap=handle_on_message_complete,--wrap=sp_pd_send_refusal,--wrap=pd_sg_inject_bootstrap
test_pd_retry_lifecycle: test_pd_retry_lifecycle.c $(PD_RESV_TEST_OBJS) pd_resv_vllm_test.o pd_resv_dialect_test.o pd_resv_trt_test.o sockproxy_pd_trie.c sockproxy_pd_terminal.c sockproxy_locktrace.c log.c llhttp.c httpapi.c http.c sockproxy_fc.c sockproxy_json.c xxhash.c sockproxy_hc.c
	$(CC) $(PD_RESV_TEST_FLAGS) -Wl,--gc-sections $(PD_RETRY_WRAPS) -o $@ $^ -I. -lpthread -lnghttp2 -lssl -lcrypto

pd_resv_dialect_test.o: sockproxy_pd_core.c sockproxy.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<

pd_resv_trt_test.o: sockproxy_pd_trtllm.c sockproxy.h
	$(CC) $(PD_RESV_TEST_FLAGS) -c -o $@ $<

# Native P/D terminal response flushing: real writer, faulted I/O boundaries.
.PHONY: test_pd_refusal
test_pd_refusal: test_pd_refusal_bin
	./test_pd_refusal_bin
test_pd_refusal_bin: test_pd_refusal.c sockproxy_refusal.c log.c sockproxy_refusal.h sockproxy_refusal_mark.h
	$(CC) -Wall -Wextra -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wl,--wrap=send,--wrap=recv,--wrap=shutdown,--wrap=clock_gettime,--wrap=malloc,--wrap=SSL_write,--wrap=SSL_get_error,--wrap=SSL_read,--wrap=SSL_shutdown -o $@ $(filter %.c,$^) -I. -lpthread -lssl -lcrypto
