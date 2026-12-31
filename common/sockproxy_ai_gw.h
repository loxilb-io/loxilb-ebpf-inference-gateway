/*
 * Copyright (c) 2025 LoxiLB Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef __SOCKPROXY_AI_GW_H__
#define __SOCKPROXY_AI_GW_H__

#include <stdint.h>

/*
 * AI Gateway decision structure.
 *
 * Populated by llb_ai_validate_key (Go CGO export in ai_gateway_dp.go).
 * The struct layout must stay in sync with the CGO preamble in that file.
 *
 * decision values:
 *   0  – allow the request to proceed
 *   1  – deny with 401 (missing / disabled / expired API key)
 *   2  – deny with 403 (model not in key's AllowedModels list)
 *   3  – deny with 429 (rate limit exceeded; retry_after set in seconds)
 *   4  – deny with 503 (policy store unavailable: the service's api_key_auth
 *        policy requires a key and the store cannot answer. Deliberately NOT
 *        a 401 -- a client must be able to tell "your key is wrong" from "the
 *        gateway cannot tell right now", because only the second is worth
 *        retrying.)
 */
typedef struct {
    int  decision;
    int  retry_after;
    char tenant_id[128];
    char model_name[128];
    char key_id[64];
    char error_code[64];
    /* Per-user identity from the deciding credential arm. The JWT arm fills
     * it from the profile's user claim (usually sub); the API-key arm leaves
     * it empty today (keys do not map to users) but the field is shared so
     * the QoS ladder's user dimension reads ONE place regardless of arm. */
    char user_id[128];
    /* Upstream-hygiene switches resolved by the deciding arm (bits from
     * AI_GW_AUTHF_*). Only the JWT validator sets them. On the API-key arm
     * the admission gate itself adds STRIP_AUTHZ when the key was the Bearer
     * value; the X-Api-Key strip stays keyed on the rule's apikey_auth
     * declaration. */
    int  auth_flags;
} ai_gw_decision_t;

/*
 * A request's trace and session correlation, as its audit records carry it
 * (deny, completion, settle). Each field is NUL-terminated and "" when
 * absent: the header was not sent, was not valid, or was received more than
 * once (sockproxy_corr.h says which values are valid). A value is never cut
 * or rewritten to fit.
 *
 *   trace_id        the 32 lower-case hex digits of the request's traceparent
 *   parent_span_id  its 16 lower-case hex digits of parent-id: the client's
 *                   span for this attempt (the gateway has no span of its own)
 *   session_id      X-Client-Session-Id, 1-128 bytes of A-Z a-z 0-9 . _ : -
 *
 * The record exports take an ai_corr_t * as their last parameter; NULL means
 * all three absent. The struct layout must stay in sync with the Go side,
 * which reads it as C.ai_corr_t through this header.
 */
typedef struct {
    char trace_id[33];
    char parent_span_id[17];
    char session_id[129];
} ai_corr_t;

/* auth_flags bits */
#define AI_GW_AUTHF_STRIP_AUTHZ  0x1  /* strip Authorization before dispatch */
#define AI_GW_AUTHF_FWD_IDENTITY 0x2  /* inject X-Auth-Tenant/X-Auth-User upstream */

/* bearer_flags bits for llb_ai_validate_bearer */
#define AI_GW_BEARERF_OVERSIZE   0x1  /* capture exceeded the 4 KB cap; token dropped */

/*
 * llb_ai_validate_key – validate an API key.
 *
 * Parameters:
 *   raw_key    an X-Api-Key value the gateway keeps, non-empty and under 256
 *              bytes; otherwise the Bearer value of Authorization, scheme
 *              tag stripped ("" when neither; NUL-terminated C string)
 *   model_name model name parsed from the request body; pass "" if absent
 *   result     output structure filled on both allow and deny paths
 *
 * Returns:
 *    0  request is allowed; result->decision == 0
 *   -1  request must be rejected; inspect result->decision for HTTP status
 */
extern int llb_ai_validate_key(char *raw_key, char *model_name, ai_gw_decision_t *result);

/*
 * llb_ai_validate_bearer – validate an Authorization: Bearer JWT.
 *
 * The JWT sibling of llb_ai_validate_key, deciding the Bearer arm of
 * apikey_auth modes 3 (jwt) and 4 (apikey-or-jwt). Verification runs
 * against the named JWT auth profile's live JWKS keyset in the Go layer;
 * the claim mapping there yields the tenant (metering identity), the user
 * (QoS identity) and the token's model accept-list.
 *
 * Parameters:
 *   bearer       compact JWS from the Authorization header, scheme tag
 *                already stripped ("" when the header was absent)
 *   model_name   effective model from the request; "" if absent
 *   profile_name the rule's jwt_auth_profile ("" is an invariant violation
 *                on modes 3/4 and denies 503 — fail closed, never open)
 *   bearer_flags AI_GW_BEARERF_* bits from the capture (oversize denies 401
 *                invalid_token, counted under its own reason)
 *   result       output structure filled on both allow and deny paths;
 *                user_id and auth_flags are meaningful on allow
 *
 * Returns:
 *    0  request is allowed; result->decision == 0
 *   -1  request must be rejected; result->decision selects the HTTP status
 *       (1=401 missing/invalid/expired token, 2=403 model denied,
 *        4=503 keyset never fetched / store unavailable — deliberately NOT
 *        a 401: only the 503 is worth the client retrying)
 */
extern int llb_ai_validate_bearer(char *bearer, char *model_name,
                                  char *profile_name, int bearer_flags,
                                  ai_gw_decision_t *result);

/*
 * llb_ai_ratelimit_check – enforce per-key and per-tenant RPS limits.
 *
 * The check is performed in two stages: first the per-key bucket is consulted,
 * then the per-tenant shared bucket. Either stage can deny the request.
 *
 * Parameters:
 *   key_id    the validated API key's key_id string ("" on the JWT arm and on
 *             keyless calls)
 *   tenant_id the deciding credential arm's tenant_id string ("" on keyless
 *             calls)
 *   user_id   the deciding credential arm's per-user identity ("" when the
 *             arm mapped none — API keys do not map to users today)
 *   svc_ident the service identity the request arrived on, formatted
 *             "VIP:port" ("" when unknown); selects the rule-scope defaults
 *             row and, on keyless calls, the opt-in per-VIP shared bucket
 *   model     the request's body-bound model name (may be empty); selects the
 *             tenant|model token bucket for the token-quota stage
 *   result    output structure; on denial, decision is set to 3 (429),
 *             retry_after is set in seconds, and error_code is populated
 *
 * A fully-empty identity (key_id, tenant_id and user_id all "") is the
 * keyless probe: with a svc_ident it consults only the per-VIP shared
 * bucket (absent bucket or unknowable defaults admit — the bucket is
 * opt-in), and with no svc_ident it always admits.
 *
 * Parameter order mirrors the Go-side rateLimitCheckInternal so the CGO
 * export is a position-for-position pass-through.
 *
 * Returns:
 *    0  request is within rate limits; proceed
 *   -1  request is rate-limited; inspect result->decision and result->retry_after
 */
extern int llb_ai_ratelimit_check(char *key_id, char *tenant_id,
                                  char *user_id, char *svc_ident,
                                  char *model, ai_gw_decision_t *result);

/*
 * llb_ai_ratelimit_update – synchronously refresh in-memory rate-limit buckets.
 *
 * Call this from the control plane whenever the operator changes the rate-limit
 * configuration so that the data plane applies the new limits immediately.
 *
 * Parameters:
 *   key_id    API key's key_id; pass "" to skip key update
 *   tenant_id tenant ID; pass "" to skip tenant update
 *   rps       new rate in requests per second (0 removes the limit)
 *   burst     new burst size; if <= 0 defaults to rps
 *
 * Returns 0 on success.
 */
extern int llb_ai_ratelimit_update(char *key_id, char *tenant_id, int rps, int burst);

/*
 * llb_ai_record_request – record a completed AI Gateway request for Prometheus metrics.
 *
 * C sockproxy calls this once on response completion (or on SSE stream open/close
 * events). The Go implementation sanitises label values and increments the
 * appropriate promauto counters and gauges.
 *
 * Parameters:
 *   tenant_id:      tenant identifier from the validated API key (NUL-terminated)
 *   model_name:     effective model name (X-Model header > JSON body > "")
 *   status_code:    HTTP response status code (200, 401, 403, 429, 500, …)
 *   latency_ms:     request latency in milliseconds; 0 when unknown
 *   prompt_tokens:  token count from the request body; 0 when absent
 *   complet_tokens: token count from the response body; 0 when absent
 *   stream_start:   1 when opening an SSE stream, 0 otherwise
 *   stream_end:     1 when closing an SSE stream, 0 otherwise
 *   error_code:     for 429 responses, the specific denial reason from
 *                   ai_gw_decision_t ("rate_limit_exceeded", "tenant_quota_exceeded",
 *                   "token_quota_exceeded"). For an answer the client did not
 *                   get whole, how it ended: a code of sp_end_codes
 *                   (sockproxy_end_cause.h: "client_abort", "backend_died",
 *                   "pd_decode_stream_timeout", ...), which the gateway counts
 *                   as outcome="aborted" with its cause. "" otherwise
 *   request_id:     the request's correlation key, the one its admission and
 *                   settle carried ("" when the request had none)
 *   user_id:        per-user identity from the deciding credential arm ("")
 *   key_id:         key identifier from the deciding credential arm ("")
 *   svc_ident:      "VIP:port" of the rule ("" when unknown)
 *   is_stream:      1 when the response was an SSE stream, 0 otherwise
 *   producer_id:    notify_worker_id() of the calling thread; -1 when unknown
 *   client_ip:      the socket peer of the connection the request arrived on,
 *                   in text ("" when not known). Nothing a client sends can
 *                   change it
 *   origin_ip:      the address the request is ATTRIBUTED to: the peer at the
 *                   edge, or the right-most hop of the forwarding chain that
 *                   is not one of our own upstreams, on a listener that names
 *                   the ranges they occupy. "" means no attribution ran for
 *                   this request, which a reader must NOT read as "the origin
 *                   is the peer" — nothing was decided
 *   trusted_hops:   how many hops of ours the attribution walk stepped past.
 *                   Read as a pair with origin_ip: it is the only thing that
 *                   tells an origin that resolved back to the peer apart from
 *                   a client that connected directly, since both report
 *                   origin_ip == client_ip. 0 when nothing was derived
 *   auth_src:       what decided tenant_id: 0 an API key (or nothing), 1 a
 *                   network-identity binding, 2 a validated bearer token
 *                   (AI_GW_AUTH_SRC_* in sockproxy_ai_admit.h)
 *   net_identity:   name of the network-identity binding that matched the
 *                   request's source, "" when none did. Set with auth_src 0
 *                   or 2 when a credential decided and the binding was only
 *                   matched beside it
 *   priority:       the request's priority after the cap (0 when the class
 *                   stage did not run)
 *   class_info:     AI_GW_CLASSF_* bits around the AI_GW_CLASS_* value; 0
 *                   when the class stage did not run for the request
 *   objective:      the hint that was applied: an objective name,
 *                   "tier:<value>", or ""
 *   corr:           the request's trace and session correlation (ai_corr_t);
 *                   NULL when the caller has none. Read only, never kept
 *
 * Returns void.
 */
#define AI_GW_CLASSF_MASK        0x03   /* AI_GW_CLASS_* */
#define AI_GW_CLASSF_SET         0x04   /* the class stage ran */
#define AI_GW_CLASSF_DENIED      0x08   /* the header named an objective the request may not use */
#define AI_GW_CLASSF_HINT_UNREAD 0x10   /* a body hint could not be read (streamed body) */
#define AI_GW_CLASS_INFO(set, cls, denied, unread)                         \
  ((set) ? (AI_GW_CLASSF_SET | ((cls) & AI_GW_CLASSF_MASK) |              \
            ((denied) ? AI_GW_CLASSF_DENIED : 0) |                         \
            ((unread) ? AI_GW_CLASSF_HINT_UNREAD : 0)) : 0)
extern void llb_ai_record_request(char *tenant_id, char *model_name, int status_code,
                                  int64_t latency_ms, int prompt_tokens, int complet_tokens,
                                  int stream_start, int stream_end, char *error_code,
                                  char *request_id, char *user_id, char *key_id,
                                  char *svc_ident, int is_stream, int producer_id,
                                  char *client_ip, char *origin_ip,
                                  int trusted_hops, int auth_src,
                                  char *net_identity,
                                  int priority, int class_info,
                                  char *objective, ai_corr_t *corr);

/*
 * llb_ai_record_deny – record one request refused at the admission gate.
 *
 * Called once per refusal, from the gate's single verdict frame, for every
 * deny arm (credential, model authorization, model conflict, rate limit,
 * token reservation) on both protocol paths, and from
 * ai_gw_record_local_deny for a refusal made outside it, before any backend
 * was chosen (capacity, route, framing). The identity fields carry what
 * the deciding arm resolved before refusing: a refused model names its
 * tenant, an unknown credential names nothing. The credential itself is
 * never passed.
 *
 * Parameters:
 *   request_id:   the request's correlation key, minted or adopted before
 *                 the gate ("" only when the caller had none)
 *   producer_id:  notify_worker_id() of the deciding thread; -1 when unknown
 *   svc_ident:    "VIP:port" of the rule ("" when unknown)
 *   model_name:   the model the request named ("" when none)
 *   tenant_id, key_id, user_id: identity resolved before the refusal
 *   stage:        ai_gw_admit_stage_t of the refusing arm
 *   http_status:  the status the caller answers with
 *   error_code:   the refusal's error code (NUL-terminated)
 *   client_ip, origin_ip, trusted_hops: where the request came from, with
 *                 exactly the meanings llb_ai_record_request documents. A
 *                 refusal is the record most likely to be read as "who did
 *                 this", so it carries the same attribution a completion
 *                 does. Note that the gate runs BEFORE the header splice, so
 *                 on a refused request origin_ip is normally "" — not
 *                 derived — while client_ip is always known
 *   auth_src, net_identity: what decided the tenant and the binding that
 *                 matched, as llb_ai_record_request documents. A refusal
 *                 the binding itself caused (another tenant's credential,
 *                 a model the binding does not allow) names it here
 *   priority, class_info, objective: the class the request had when it was
 *                 refused, with exactly the meanings llb_ai_record_request
 *                 documents, so that the records of one request agree.
 *                 class_info is 0 for a refusal made before the class stage
 *                 ran (no tenant yet, or nothing configured)
 *   corr:         the request's correlation, as llb_ai_record_request
 *                 documents. A refusal made before the request's headers
 *                 were complete has none: NULL, or fields that are ""
 */
extern void llb_ai_record_deny(char *request_id, int producer_id,
                               char *svc_ident, char *model_name,
                               char *tenant_id, char *key_id, char *user_id,
                               int stage, int http_status, char *error_code,
                               char *client_ip, char *origin_ip,
                               int trusted_hops, int auth_src,
                               char *net_identity,
                               int priority, int class_info,
                               char *objective, ai_corr_t *corr);

/*
 * llb_ai_stream_start – record the opening of an SSE stream.
 *
 * Call once when the Content-Type: text/event-stream response header is
 * observed. Increments the loxilb_ai_active_streams Prometheus gauge and the
 * per-model in-flight counter in the Go layer.
 *
 * Parameters:
 *   tenant_id  validated tenant identifier (NUL-terminated)
 *   model_name effective model name (NUL-terminated)
 *
 * Returns 0 on success.
 */
extern int llb_ai_stream_start(char *tenant_id, char *model_name);

/*
 * llb_ai_stream_end – record the closing of an SSE stream.
 *
 * Call once when data:[DONE]\n\n is observed or the stream is terminated.
 * Decrements the loxilb_ai_active_streams Prometheus gauge with an
 * idempotency guard that prevents the gauge going below zero.
 *
 * Parameters:
 *   tenant_id  validated tenant identifier (NUL-terminated)
 *   model_name effective model name (NUL-terminated)
 *
 * Returns 0 when the gauge was decremented; 1 when the call was spurious
 * (stream_end called more times than stream_start for the given model).
 */
extern int llb_ai_stream_end(char *tenant_id, char *model_name);

/*
 * llb_ai_token_quota_consume – record token usage after a completed response.
 *
 * C sockproxy calls this after an SSE stream completes (data:[DONE]\n\n) or
 * after a full non-streaming response is received. Token counts are extracted
 * by the existing jsmn parser from the final SSE usage chunk or the response
 * body.
 *
 * If both prompt_tokens and complet_tokens are 0 (absent usage chunk), the
 * loxilb_ai_tokens_missing_total counter is incremented and the quota is NOT
 * charged (best-effort accounting mode, B-2). Operators should set
 * stream_options:{include_usage:true} on OpenAI-compatible clients to enable
 * accurate per-request accounting.
 *
 * If quota is exceeded after consumption the tenant's exceeded flag is set;
 * the NEXT request's llb_ai_ratelimit_check will return decision=3 (HTTP 429).
 * The current response is already complete and is NOT interrupted.
 *
 * Parameters:
 *   tenant_id      tenant identifier from the validated API key (NUL-terminated)
 *   model_name     effective model name (NUL-terminated; pass "" if unknown)
 *   user_id        per-user identity established at admission ("" when none);
 *                  charges the user and user|model buckets next to the
 *                  tenant aggregate
 *   key_id         the admitting key's key_id ("" on the JWT arm); charges
 *                  the key's own tokens-per-minute bucket
 *   svc_ident      service identity "VIP:port" ("" when unknown); selects
 *                  rule-scope defaults and the per-VIP shared bucket
 *   prompt_tokens  token count from the request body; 0 when absent
 *   complet_tokens token count from the response body; 0 when absent
 *   estimated      1 when the counts come from the estimate net (request-size
 *                  prompt estimate + SSE chunk count) rather than an extracted
 *                  usage object; feeds the estimated-tokens split metric
 *   reserved_toks  the admission-time reservation made for this request by
 *                  llb_ai_token_quota_reserve (prompt estimate + max_tokens);
 *                  released here and replaced by the real charge. Pass 0 when
 *                  no reservation was made. Must be passed even when both
 *                  token counts are 0 — an uncounted response still has to
 *                  give its claim back.
 *   res_epoch      the reservation's window tag returned by
 *                  llb_ai_token_quota_reserve; the release is skipped when
 *                  the window has already rolled over (the rollover wiped the
 *                  claim). Pass 0 when no reservation was made.
 *   auth_src, net_identity  what decided tenant_id and the network-identity
 *                  binding that matched, as llb_ai_record_request documents:
 *                  the charge's record names the same actor the request's
 *                  other records do
 *   result         output structure; decision may be set to 3 when quota exceeded
 *   corr           the request's correlation for its settle record, as
 *                  llb_ai_record_request documents (NULL: none)
 *
 * Returns:
 *    0  quota not exceeded (or no quota configured)
 *   -1  quota exceeded; result->decision == 3 and result->retry_after is set
 */
extern int llb_ai_token_quota_consume(char *tenant_id, char *model_name,
                                      char *user_id, char *key_id,
                                      char *svc_ident,
                                      int prompt_tokens, int complet_tokens,
                                      int estimated, int reserved_toks,
                                      int64_t res_epoch,
                                      char *request_id, int producer_id,
                                      int auth_src, char *net_identity,
                                      ai_gw_decision_t *result,
                                      ai_corr_t *corr);

/* Cancel an unused claim after a late framing refusal. No token charge or
 * data.ai.settle is emitted; the caller records the single sec.ai.deny and
 * clears its saved amount/epoch before teardown. */
extern void llb_ai_token_quota_release(char *tenant_id, char *model_name,
                                       char *user_id, char *key_id, char *svc_ident,
                                       int reserved_toks, int64_t res_epoch);

/*
 * llb_ai_token_quota_reserve – pre-admission token reservation.
 *
 * Called at the AI gate (message-complete, after the key and RPS checks
 * pass) with the request's worst-case token spend: the prompt estimated
 * from the body's messages/prompt byte extent plus the declared
 * max_tokens/max_completion_tokens ceiling. When the tenant's remaining
 * per-minute quota cannot cover it, the request is denied 429 BEFORE it is
 * dispatched to a backend — no GPU prefill is burned on a request whose
 * quota is already spoken for.
 *
 * On admission the caller must stash the reserved amount and *res_epoch on
 * the connection and echo both to llb_ai_token_quota_consume at response
 * completion, which credits the pessimistic claim back and charges the real
 * usage. A reservation orphaned by an aborted request self-heals at the
 * next window rollover (bounded at one 60-second window).
 *
 * A denial does NOT latch the tenant's exceeded flag: it is sized to this
 * request, and a smaller request may still be admitted in the same window.
 *
 * Parameters:
 *   tenant_id   tenant identifier from the validated API key (NUL-terminated)
 *   model_name  effective model name (NUL-terminated; pass "" if unknown)
 *   user_id     per-user identity established at admission ("" when none);
 *               reserves against the user and user|model buckets too
 *   key_id      the admitting key's key_id ("" on the JWT arm); reserves
 *               against the key's tokens-per-minute bucket
 *   svc_ident   service identity "VIP:port" ("" when unknown); selects
 *               rule-scope defaults and the per-VIP shared bucket
 *   prompt_est  prompt-token estimate from the request body; 0 when unknown
 *   max_tokens  declared completion ceiling from the request body; 0 when
 *               the client did not declare one
 *   default_tokens  the rule's default reservation, passed only when
 *               max_tokens is 0; 0 = off (the prompt estimate alone is
 *               reserved). It is an elastic claim: each bucket shrinks it to
 *               what it still holds, down to nothing, and it is never the
 *               reason for a denial
 *   res_epoch   output: the reservation's window tag to echo at settlement;
 *               0 when nothing was reserved (no quota configured)
 *   granted     output: the tokens held on every bucket after the call —
 *               prompt_est + max_tokens, plus what was left of
 *               default_tokens. This, not the asked amount, is what the
 *               caller echoes at settlement. Meaningful when *res_epoch != 0
 *   result      output structure; on denial decision=3 and error_code is
 *               "token_quota_would_exceed" with retry_after >= 1, or
 *               "token_reservation_too_large" with retry_after 0 when the
 *               claim is larger than a bucket can ever hold (both distinct
 *               from the post-hoc "token_quota_exceeded" latch denial)
 *
 * Returns:
 *    0  admitted (or no quota configured); *res_epoch tags the reservation
 *   -1  denied; respond 429 and do NOT dispatch
 */
extern int llb_ai_token_quota_reserve(char *tenant_id, char *model_name,
                                      char *user_id, char *key_id,
                                      char *svc_ident,
                                      int prompt_est, int max_tokens,
                                      int default_tokens,
                                      int64_t *res_epoch, int *granted,
                                      ai_gw_decision_t *result);

/*
 * ai_gw_netid_t - what llb_ai_netid_resolve found for a request's source.
 * Zeroed memory is "no binding", which is also what a failed call leaves.
 */
typedef struct ai_gw_netid {
    int  matched;            /* 0 = no binding matches this source on this service */
    int  enforce;            /* 0 advisory, 1 strict */
    int  credential_network; /* 1 = the binding admits a request with no credential */
    int  model_ok;           /* the model is in the binding's allowlist (or it has none) */
    int  forward_identity;   /* the binding asks for the tenant to be forwarded upstream */
    char tenant_id[128];     /* the binding's tenant */
    char binding[64];        /* the binding's name, for records */
} ai_gw_netid_t;

/*
 * llb_ai_netid_resolve - find the network-identity binding of a request's
 * source: the one that names the tenant of traffic from a CIDR or an
 * ingress interface on this service.
 *
 * Called from the admission gate, at most once per request, and only for a
 * service the control plane marked as bound (ai_gw_netid_bound): a service
 * with no binding never makes this call. It must not block: it reads an
 * immutable snapshot.
 *
 * Parameters:
 *   client_ip   the socket peer, dotted IPv4 (NUL-terminated; "" when unknown)
 *   in_ifindex  the interface the connection arrived on; 0 when not read
 *   svc_ident   service identity "VIP:port" (NUL-terminated)
 *   model       effective model name, for model_ok ("" when the request
 *               names none)
 *   out         output structure, zeroed by the caller
 *
 * Returns:
 *    0  answered; out->matched says whether a binding matches
 *   -1  the resolver could not answer (no snapshot, internal error). The
 *       gate reads this as "no binding": it never admits on a failure. A
 *       service that asked to fail closed refuses the request instead (503).
 */
extern int llb_ai_netid_resolve(char *client_ip, int in_ifindex,
                                char *svc_ident, char *model,
                                ai_gw_netid_t *out);

/*
 * ai_gw_class_t - the class llb_ai_class_resolve found for a request.
 * Zeroed memory is "standard, nothing applied", which is also what a failed
 * call leaves.
 */
/* The body's service_tier as a hint (extract_service_tier). */
#define AI_TIER_NONE     0
#define AI_TIER_FLEX     1   /* "flex" */
#define AI_TIER_PRIORITY 2   /* "priority" */
#define AI_TIER_FAST     3   /* "fast" */

#define AI_GW_CLASS_STANDARD  0
#define AI_GW_CLASS_CRITICAL  1
#define AI_GW_CLASS_SHEDDABLE 2
typedef struct ai_gw_class {
    int32_t priority;          /* the priority in force, after the cap */
    uint8_t priority_class;    /* AI_GW_CLASS_*: the sign of priority */
    uint8_t objective_denied;  /* the header named an objective this request may not use */
    uint8_t pad[2];
    char    objective[64];     /* the hint applied: an objective name, "tier:<value>", or "" */
} ai_gw_class_t;

/*
 * llb_ai_class_resolve - the class of a request whose tenant is decided.
 *
 * Called by the admission gate at most once per request, and only while
 * ai_gw_class_on() says classes are configured at all.
 *
 *   tenant          the request's tenant
 *   key_id          its API key's id ("" when no key decided it)
 *   binding         the network-identity binding that named the tenant ("")
 *   profile         the JWT profile that verified its token ("")
 *   svc_ident       service identity "VIP:port"
 *   objective_hint  the objective name the request's header asks for ("")
 *   tier_hint       AI_TIER_* read from the body (0 = none)
 *   out             output structure, zeroed by the caller
 *
 * Returns 0 when it answered, -1 when it could not; the gate then treats
 * the request as standard. It reads immutable snapshots and takes no lock.
 */
extern int llb_ai_class_resolve(char *tenant, char *key_id, char *binding,
                                char *profile, char *svc_ident,
                                char *objective_hint, int tier_hint,
                                ai_gw_class_t *out);

/*
 * llb_ai_pd_record – record a P/D disaggregation lifecycle event.
 *
 * C sockproxy calls this at P/D completion (success or error) to record
 * prefill/decode latencies and kv_params status for Prometheus metrics.
 *
 * Parameters:
 *   model_name         effective model name (NUL-terminated)
 *   prefill_latency_ms prefill phase duration in milliseconds; 0 when unknown
 *   decode_latency_ms  the decode leg, dispatch to the end of its response,
 *                      in milliseconds; 0 when unknown or not sampled (a
 *                      reaped request). The time to the first streamed
 *                      event is llb_ai_pd_record_extra's.
 *   kv_params_found    1 when kv_transfer_params found, 0 otherwise
 *   error_phase        the lifecycle outcome, naming the leg that failed
 *                      AND how it failed. The pair is exported verbatim
 *                      as {phase,status} on loxilb_ai_pd_requests_total,
 *                      so a value naming the wrong leg or the wrong
 *                      failure mode is an operator-visible lie:
 *                        0 = complete / success
 *                        1 = prefill  / timeout   (prefill leg ran out of time)
 *                        2 = decode   / error     (the engine died: it closed its
 *                                                  connection, or the decode leg
 *                                                  broke, before its answer was
 *                                                  complete, an EOF mid-stream
 *                                                  included. Never a reaper's:
 *                                                  the cause is the engine's
 *                                                  death, seen by the decode leg)
 *                        3 = decode   / timeout   (decode leg produced no byte)
 *                        4 = prefill  / error     (prefill leg failed or died)
 *                        5 = prefill  / rejected  (origin refused; relayed verbatim)
 *                        6 = decode   / rejected  (origin refused; relayed verbatim)
 *                        7 = decode   / unknown   (decode completed; its status
 *                                                  line was never read)
 *                        8 = decode   / truncated (the gateway ended or cut an
 *                                                  in-progress answer for a cause
 *                                                  other than engine death: engine
 *                                                  silence (the graceful-[DONE]
 *                                                  sweep, the stream timeout, the
 *                                                  idle cap) or a policy cap (the
 *                                                  duration cap). Whether it wrote
 *                                                  a terminator or cut the answer
 *                                                  with an error is what
 *                                                  pd_terminator_synthesized
 *                                                  counts. A client that left or
 *                                                  stopped reading is 9)
 *                        9 = aborted  / client    (the client left, at any stage:
 *                                                  before any answer (the
 *                                                  prefill, or the decode leg's
 *                                                  first byte still to come),
 *                                                  with its answer open, or it
 *                                                  stopped reading. The request
 *                                                  record names
 *                                                  client_abort_before_answer
 *                                                  (status 0: none was sent),
 *                                                  client_abort or client_stall)
 *
 * Returns void.
 */
extern void llb_ai_pd_record(char *model_name, int64_t prefill_latency_ms,
                              int64_t decode_latency_ms, int kv_params_found,
                              int error_phase);

/*
 * llb_ai_pd_record_extra – the rest of one P/D lifecycle record.
 *
 * Made by sp_pd_record (sockproxy_http.c) right after llb_ai_pd_record, for the
 * same request and the same completion event, every time and with nothing
 * between the two calls: one record crosses as two calls, and no path makes
 * one without the other. The values are the request's, consumed by that
 * record, so a second record for the same request carries 0/0.
 *
 * Parameters:
 *   model_name      the same effective model name as llb_ai_pd_record's
 *   decode_ttft_us  decode dispatch to the first streamed event (the first
 *                   SSE data object, a role-only delta included), in
 *                   microseconds; 0 when the answer streamed no event or the
 *                   request is not a streamed one
 *   fallback_reason why the prefill was recomputed on the decode leg; 0 when
 *                   it was not (PD_FB_* in sockproxy_pd_leak.h):
 *                     1 = origin_5xx  2 = origin_408  3 = origin_429
 *                     4 = no_status   5 = truncated (a cut 2xx)   6 = other
 */
extern void llb_ai_pd_record_extra(char *model_name, int64_t decode_ttft_us,
                                   int fallback_reason);

/*
 * llb_ai_pd_session_hit – record a P/D session-stickiness cache hit.
 *
 * C sockproxy calls this when Tier-0 session lookup succeeds, meaning a
 * returning user is pinned to the same prefill/decode EP pair.
 *
 * Parameters:
 *   model_name  effective model name (NUL-terminated)
 */
extern void llb_ai_pd_session_hit(char *model_name);

/*
 * llb_ai_pd_tier_selected – record the terminal P/D routing-tier decision.
 *
 * C sockproxy calls this exactly once per successful prefill selection, at
 * the terminal return of the tier that produced the endpoint. Admission
 * outcomes (parked, no-capacity) and pre-routing failures never call it, so
 * per window: accepted P/D selections == sum over the four tiers.
 *
 * Parameters:
 *   model_name  effective model name (NUL-terminated; "" for model-less)
 *   tier        0=Tier-0 session, 1=Tier-1 trie, 15=Tier-1.5 KV-exact,
 *               2=Tier-2 min-load
 */
extern void llb_ai_pd_tier_selected(char *model_name, int tier);

/*
 * llb_ai_pd_decode_selected – record one terminal P/D decode selection.
 *
 * C sockproxy calls this exactly once per successful pd_select_decode: at
 * admission, at the mid-cycle prefill-connect failover and at the SGLang pair
 * retry. The vLLM connect-time path (pd_connect_decode) re-reads the admission
 * choice through pd_select_decode_excluding and records nothing: that call is
 * a confirmation of a selection already counted, not a selection. Admission
 * outcomes (parked, no-capacity) and a selector that found no decode EP never
 * call it, so per window: decode selections == sum over the three paths.
 *
 * Parameters:
 *   model_name  effective model name (NUL-terminated; "" for model-less),
 *               the same fallback as llb_ai_pd_tier_selected
 *   path        0 = hint: the session-pinned decode EP was kept;
 *               1 = score: the min-load scorer picked (with
 *                   LLB_PD_DECODE_KV_WEIGHT unset, every scored pick);
 *               2 = score_kv: the weight is set and the KV-pressure term
 *                   changed the set of minimum-score candidates, so the
 *                   pick is one the shipped scorer would not have made
 *   kv_fill     1 when the weight is set and at least one scored candidate
 *               had no fresh KV reading and took the neutral fill (the
 *               "signal is broken" indicator); 0 otherwise, and always 0 on
 *               the hint path, which scores nothing
 */
extern void llb_ai_pd_decode_selected(char *model_name, int path, int kv_fill);

/*
 * llb_ai_normal_session_hit – record a normal-mode session-stickiness cache hit.
 *
 * C sockproxy calls this when PRIORITY 0 (learned conv_map lookup) succeeds
 * in PROXY_SEL_STICKY mode, meaning a returning conversation is pinned to the
 * same backend EP (per-conversation stickiness for non-P/D AI GW rules).
 *
 * Parameters:
 *   model_name  effective model name (NUL-terminated)
 */
extern void llb_ai_normal_session_hit(char *model_name);

/*
 * llb_ai_record_unmetered – record an AI request admitted without a credential.
 *
 * C sockproxy calls this from the AI gate when a connection has ai_gw_mode=1
 * but the service's apikey_auth policy is 0, so no X-Api-Key was validated and
 * no tenant was established. The request is served; this only makes the
 * absence of metering visible to the operator who chose it.
 *
 * Parameters:
 *   vip  service VIP the request arrived on (NUL-terminated)
 */
extern void llb_ai_record_unmetered(char *vip);

/*
 * llb_ai_record_stream_early_close – record an HTTP/1.1 connection closed
 * because its client sent bytes while a streamed answer was running on it.
 *
 * Called from the relay path at the close, once per connection.
 *
 * Parameters:
 *   svc_ident  service identity "VIP:port" (NUL-terminated)
 */
extern void llb_ai_record_stream_early_close(char *svc_ident);

/*
 * Reason values for llb_ai_record_usage_missing's reason parameter. Each names
 * the REPORTING BOUNDARY the report fired at, because that boundary is the only
 * thing the data plane actually knows — not an interpretation of why the usage
 * object was absent. The control plane carries these verbatim into the
 * loxilb_ai_tokens_missing_total reason label and rejects anything else, so a
 * new value must be added on BOTH sides.
 *
 * RESPONSE_COMPLETE  the H1 keep-alive boundary: the client sent the NEXT
 *                    request on this same connection, which proves the previous
 *                    exchange finished. A 2xx that completed with no usage
 *                    object is the backend's omission, nothing else.
 * H2_STREAM_CLOSE    an HTTP/2 client stream closed. nghttp2 runs the same
 *                    close for a completed response and for a stream aborted
 *                    after its 2xx headers, and no error code is plumbed
 *                    through, so the two are NOT distinguishable here.
 * CONNECTION_CLOSE   the connection itself was destroyed while the last
 *                    response (H1) or an in-flight stream (H2) had a 2xx status
 *                    and no usage read. A non-conforming backend on a
 *                    "Connection: close" response and a client that took the
 *                    2xx and cut both land here.
 *
 * Operationally the split exists so the two policy cases can be told apart:
 * RESPONSE_COMPLETE is a backend conformance problem and staying free is
 * right, while CONNECTION_CLOSE is the bucket where a single tenant running
 * materially above the fleet baseline would be a behavioural signal. Neither
 * charges anything today.
 */
#define LLB_AI_UMISS_RESPONSE_COMPLETE  "response_complete"
#define LLB_AI_UMISS_H2_STREAM_CLOSE    "h2_stream_close"
#define LLB_AI_UMISS_CONNECTION_CLOSE   "connection_close"

/*
 * llb_ai_record_usage_missing – record a completed response that carried no
 * readable usage object. Charges nothing.
 *
 * The SSE path reaches the missing-usage counter through the quota charge's
 * estimated arm. A non-streamed response has no such route: its accounting
 * runs only when a dialect extracts a usage object, so a body without one
 * charged nothing AND reported nothing, leaving the condition the counter
 * exists to expose invisible for that shape. This reports it.
 *
 * Accounting-only on purpose, and these responses stay free by decision
 * rather than by omission: charging an estimate was considered and rejected,
 * because it can deny a tenant's next request for traffic that is free today
 * and a non-streamed response carries no completion-side signal to estimate
 * from. The counter is what would reopen that with data.
 *
 * Parameters:
 *   tenant_id   verified tenant the response belonged to (NUL-terminated)
 *   model_name  effective model of the request (NUL-terminated)
 *   reason      one of the LLB_AI_UMISS_* literals above, naming the boundary
 *               this report fired at (NUL-terminated; never NULL)
 */
extern void llb_ai_record_usage_missing(char *tenant_id, char *model_name,
                                        char *reason);

/**
 * llb_ai_pd_record_ep – record per-endpoint P/D latency for Prometheus histogram.
 * New export — does NOT replace llb_ai_pd_record.
 *
 * Parameters:
 *   model_name         effective model name (NUL-terminated)
 *   prefill_latency_ms prefill phase duration in milliseconds; 0 when unknown
 *   decode_latency_ms  decode phase TTFT in milliseconds; 0 when unknown
 *   kv_params_found    1 when kv_transfer_params found, 0 otherwise
 *   error_phase        the lifecycle outcome, naming the leg that failed
 *                      AND how it failed. The pair is exported verbatim
 *                      as {phase,status} on loxilb_ai_pd_requests_total,
 *                      so a value naming the wrong leg or the wrong
 *                      failure mode is an operator-visible lie:
 *                        0 = complete / success
 *                        1 = prefill  / timeout   (prefill leg ran out of time)
 *                        2 = decode   / error     (decode leg failed or died)
 *                        3 = decode   / timeout   (decode leg produced no byte)
 *                        4 = prefill  / error     (prefill leg failed or died)
 *                        5 = prefill  / rejected  (origin refused; relayed verbatim)
 *   prefill_ep_ip      prefill endpoint IP (network byte order uint32)
 *   decode_ep_ip       decode endpoint IP (network byte order uint32)
 */
extern void llb_ai_pd_record_ep(char *model_name, int64_t prefill_latency_ms,
                                int64_t decode_latency_ms, int kv_params_found,
                                int error_phase, uint32_t prefill_ep_ip,
                                uint32_t decode_ep_ip);

/**
 * llb_ai_update_ep_queue_depth – update per-EP queue depth from vLLM scraper.
 *
 * Parameters:
 *   service_ip   service VIP (identifies which proxy_epval_t)
 *   service_port service port
 *   ep_index     endpoint index within the service
 *   queued_requests number of requests waiting in vLLM queue
 */
extern void llb_ai_update_ep_queue_depth(uint32_t service_ip, uint16_t service_port,
                                         int ep_index, uint32_t queued_requests);

/**
 * llb_ai_update_ep_capacity – update per-EP advertised KV capacity
 * (vLLM cache_config_info num_gpu_blocks) from the Go vLLM scraper. Mirrors
 * llb_ai_update_ep_queue_depth exactly (PROXY_LOCK + atomic_store, MAX_PROXY_EP
 * bound, pd_disagg + n_eps guard) so pd_select_prefill's capacity-weighted
 * bounded-load scorer can read live per-EP capacity. A 0 advertisement is
 * stored as-is and clamped to 1 at read time (V5 — never divide-by-zero).
 *
 * Parameters:
 *   service_ip     service VIP (identifies which proxy_epval_t)
 *   service_port   service port
 *   ep_index       endpoint index within the service
 *   num_gpu_blocks vLLM-advertised KV blocks (capacity); 0 = not advertised
 */
extern void llb_ai_update_ep_capacity(uint32_t service_ip, uint16_t service_port,
                                      int ep_index, uint32_t num_gpu_blocks);

/**
 * llb_ai_update_ep_kv_usage – update per-EP decode KV-cache pressure from the
 * Go vLLM scraper (vllm:kv_cache_usage_perc / gpu_cache_usage_perc /
 * sglang:token_usage, mean across DP children, as a percentage). Same traversal
 * and locking as llb_ai_update_ep_capacity (PROXY_LOCK + atomic_store,
 * MAX_PROXY_EP bound, pd_disagg + n_eps guard) and, like it, does NOT stamp
 * last_update_ts: the queue-depth bridge called from the same scraper sample
 * owns that stamp, so pd_queued_is_fresh is the freshness guard for this
 * value too. Consumed by pd_select_decode_excluding when
 * LLB_PD_DECODE_KV_WEIGHT > 0.
 *
 * Parameters:
 *   service_ip   service VIP (identifies which proxy_epval_t)
 *   service_port service port
 *   ep_index     endpoint index within the service
 *   kv_usage_pct 0..100 = reported percentage; PD_KV_USAGE_UNKNOWN (0xFF) =
 *                the sample carried no usage family. Stored as pct + 1 so the
 *                zero-filled pool reads as unknown (any value > 100 is unknown).
 */
extern void llb_ai_update_ep_kv_usage(uint32_t service_ip, uint16_t service_port,
                                      int ep_index, uint32_t kv_usage_pct);

/**
 * llb_ai_ctrl_update_ep –: store the global-AI-controller
 * advisory packed instruction word for one EP. Mirrors
 * llb_ai_update_ep_queue_depth exactly (PROXY_LOCK + atomic_store, MAX_PROXY_EP
 * bound, pd_disagg + n_eps guard). Sole writer (with llb_ai_ctrl_set_mode) of
 * proxy_epval_t.pd_ctrl_ep[] — the selection path reads lock-free.
 *
 * Parameters:
 *   service_ip   service VIP (identifies which proxy_epval_t)
 *   service_port service port
 *   ep_index     endpoint index within the service
 *   packed       instruction word: state bits 31-24 (PD_CTRL_ST_*, lockstep
 *                with the frozen aictrl.v1 EpState enum), weight bits 7-0
 *                [0,100]. 0 = no instruction (every selector guard skips).
 */
extern void llb_ai_ctrl_update_ep(uint32_t service_ip, uint16_t service_port,
                                  int ep_index, uint32_t packed);

/**
 * llb_ai_ctrl_set_mode –: store the per-service controller mode
 * scalar. 0 = controller absent/autonomous — pd_select_prefill performs ZERO
 * controller work (the G3 byte-identical hot path). Mirrors
 * llb_ai_update_ep_queue_depth exactly minus the ep_index pair (pd_ctrl_mode is
 * service-level).
 *
 * Parameters:
 *   service_ip   service VIP (identifies which proxy_epval_t)
 *   service_port service port
 *   mode         0 = absent/autonomous; non-zero = controller instructions live
 */
extern void llb_ai_ctrl_set_mode(uint32_t service_ip, uint16_t service_port,
                                 uint8_t mode);

/* KV-Cache Exact Routing CGO exports */

/* Typed bridge return codes: LLB_KV_TOK_ERR_* live in
 * sockproxy_kv_exact.h (the tokenize call sites and the GUARD_E counter
 * classification also compile in the TEST_KV_EXACT unit build, which never
 * sees this header). Included here so every consumer of these externs has
 * the code vocabulary in scope. */
#include "sockproxy_kv_exact.h"

/*
 * llb_ai_kv_tokenize — tokenize a prompt using a HuggingFace tokenizer.
 *
 * Parameters:
 *   text        prompt text to tokenize (NUL-terminated)
 *   model_name  model name for tokenizer lookup (NUL-terminated)
 *   out_ids     output array for token IDs
 *   max_ids     maximum number of token IDs to return
 *   svc_id      calling rule identity (proxy_epval.kv_svc_id; 0 = legacy)
 *   binding_gen contract generation from the kv_exact_contract word loaded
 *               by THIS request (0 = legacy/no contract). Rides the CGO call
 *               so Go resolves exactly one immutable binding snapshot — late
 *               in-flight requests are correct-by-snapshot across a fence.
 *
 * Returns: number of token IDs written to out_ids, or a negative
 *   LLB_KV_TOK_ERR_* code.
 */
extern int llb_ai_kv_tokenize(char *text, char *model_name,
                               uint32_t *out_ids, int max_ids,
                               uint32_t svc_id, uint32_t binding_gen);

/*
 * llb_ai_kv_tokenize_chat — tokenize a /v1/chat/completions request to vLLM
 * apply_chat_template parity.
 *
 * Unlike llb_ai_kv_tokenize (which takes a single pre-extracted prompt string),
 * this takes the RAW chat request body (the full JSON carrying messages[]) and
 * the model name. The Go side parses messages in order, renders
 * the model's chat template (ChatML/Qwen2.5 + default-system injection + the
 * generation prompt), and Encodes with WithEncodeSpecialTokens — so the token
 * ids and therefore the 16-token KV block boundaries match vLLM exactly.
 *
 * Parameters:
 *   raw_body    raw chat request JSON body (NUL-terminated; contains messages[])
 *   model_name  model name for tokenizer + template lookup (NUL-terminated)
 *   out_ids     output array for token IDs
 *   max_ids     maximum number of token IDs to return
 *
 *   svc_id / binding_gen — as in llb_ai_kv_tokenize above.
 *
 * Returns: number of token IDs written to out_ids, or a negative
 *   LLB_KV_TOK_ERR_* code (no messages / no known chat template / tokenize
 *   fail / typed strict-path faults). On ANY negative return the C caller
 *   MUST fall back and NOT route the request through KV-exact (a mis-hashed
 *   prefix would route to the wrong worker).
 */
extern int llb_ai_kv_tokenize_chat(char *raw_body, char *model_name,
                                    uint32_t *out_ids, int max_ids,
                                    uint32_t svc_id, uint32_t binding_gen);

/*
 * llb_ai_kv_best_worker — find the prefill EP with maximum KV block overlap.
 *
 * Parameters:
 *   block_hashes   array of block hash bytes (n_hashes * hash_size bytes)
 *   hash_size      bytes per hash (32 for sha256, 16 for xxhash128)
 *   n_hashes       number of block hashes
 *   model_name     model name for service lookup (NUL-terminated)
 *   prefill_mask   bitmask of absolute EP indices that have ep_role==prefill
 *                  (bit i set iff ep_role[i]==1; MAX_PROXY_EP=32 so uint32_t
 *                  has exact 1:1 coverage of bits 0..31)
 *   excluded_mask  bitmask of EPs already excluded upstream (e.g., dead
 *                  endpoints); these are skipped before scoring
 *   ep_load        per-EP live in-flight load (active_conns) indexed by the
 *                  ABSOLUTE epIdx 0..n_ep_slots-1 (same index space as
 * prefill_mask/excluded_mask bits). (Option B): this
 *                  is loxilb's OWN balancer-tracked load from
 *                  tepval->pd_ep_loads[i].active_conns — NOT the dead vLLM
 *                  workerMetrics scraper. NULL = legacy no-load behavior
 *                  (selector degenerates to pure overlap-argmax).
 *   ep_cap         per-EP advertised capacity (num_gpu_blocks) indexed by the
 *                  same absolute epIdx. 0/NULL = capacity unknown; the Go side
 *                  clamps to [1,MAX] before any divide (kvClampCapacity).
 * ep_weight: per-EP controller weight [0,100] indexed by
 *                  the same absolute epIdx, sourced from the pd_ctrl_ep[]
 *                  atomics (packed==0 mapped to 100 == no instruction). NULL
 *                  when pd_ctrl_mode==0 (controller absent) — the Go side then
 *                  treats every weight as 100, the byte-identical G3 path.
 *                  Applied to capacity BEFORE kvClampCapacity so weight=0 +
 *                  ACTIVE degrades to the smallest positive share, never zero.
 *   n_ep_slots     number of valid entries in ep_load[]/ep_cap[]/ep_weight[]
 *                  (0..32). The Go side bounds-checks every epIdx against this
 *                  length.
 * svc_id (SGL-04): the calling rule's identity
 *                  (tepval->kv_svc_id == the Go-side rule number, kvServices
 *                  key). Non-zero ⇒ the Go selector scores ONLY that rule's
 *                  inventories (closes the cross-VIP contamination seam,
 *                  RESEARCH Pitfall 2). 0 ⇒ "no identity" — the Go side keeps
 *                  today's all-services loop VERBATIM (legacy/uninitialized
 *                  structs behave as before; independently default-off, the
 *                  Phase-96 kv_weight nil-guard precedent). Twin-lockstep
 *                  discipline: this prototype, the Go //export signature
 *                  (ai_kv_subscriber.go) and the C call site
 *                  (sockproxy_kv_exact.c) change in the SAME commit.
 * kv_exact_mode (§9 relief default): the calling rule's
 *                  tepval->kv_exact_mode. The Go side uses ONLY the
 *                  single-role predicate (== KV_EXACT_MODE_SINGLE_ROLE 3) to
 *                  gate the Phase-95 fleet-wide pressure-relief pass by
 *                  default (LOXILB_KV_SPILL_RELIEF unset ⇒ relief ON for
 *                  single-role, OFF for P/D — the Phase-95 substrate verdict
 *                  preserved; explicit env on/off overrides globally). A hot
 *                  single-cached prefix yields a SINGLETON positive-overlap
 *                  candidate set whose self-cap (1+ε)·L ≥ L can never spill —
 * relief is the only unpin mechanism ( §9 evidence:
 *                  goodput 0.22→0.95 at rate 1.0). 0 (legacy/uninitialized)
 *                  ⇒ not single-role ⇒ byte-identical pre-99 behavior.
 *                  Twin-lockstep discipline: this prototype, the Go //export
 *                  signature and the C call site change in the SAME commit.
 *   out_score      output: number of matching blocks for the best EP
 *
 * Returns: absolute EP index (0-based) with max overlap, or -1 on error/no match.
 */
extern int llb_ai_kv_best_worker(uint8_t *block_hashes, int hash_size,
                                  int n_hashes, char *model_name,
                                  uint32_t prefill_mask, uint32_t excluded_mask,
                                  uint32_t *ep_load, uint32_t *ep_cap,
                                  uint32_t *ep_weight,
                                  int n_ep_slots, uint32_t kv_svc_id,
                                  uint32_t kv_exact_mode,
                                  int *out_score);

#endif /* __SOCKPROXY_AI_GW_H__ */
