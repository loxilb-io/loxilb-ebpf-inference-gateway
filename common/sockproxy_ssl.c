/*
 * Copyright (c) 2022 NetLOX Inc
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

/*
 * sockproxy_ssl.c - SSL/TLS context management, SNI certificate CRUD,
 *                   and ALPN/SNI callbacks for LoxiLB proxy.
 *
 * Extracted from sockproxy.c as of the refactoring plan.
 * Contains:
 *   - alpn_select_callback (ALPN protocol selection during TLS handshake)
 *   - sni_servername_callback (SNI certificate selection callback)
 *   - proxy_server_ssl_ctx_init / proxy_ssl_cfg_opts
 *   - proxy_client_ssl_ctx_init
 *   - proxy_load_ssl_ctx_for_host
 *   - SNI certificate management: proxy_add_sni_certificate,
 *     proxy_remove_sni_certificate, proxy_list_sni_certificates
 *   - proxy_get_ssl_ctx_for_hostname
 */

#include "uthash.h"
#include "log.h"
#include <linux/types.h>
#include <stdatomic.h>
#include <bpf.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "common_pdi.h"
#include "llb_dpapi.h"
#include "sockproxy_internal.h"
#include "sockproxy_ssl.h"
#ifdef HAVE_MTLS
#include "sockproxy_mtls.h"
#endif /* HAVE_MTLS */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <sys/stat.h>


/**
 * ALPN selection callback (server mode)
 * Called by OpenSSL during TLS handshake to select application protocol
 * 
 * HTTP/2 TRANSIT MODE - FULLY IMPLEMENTED ✅
 * ========================================
 * Implementation Status (as of 2025-11-26):
 *   ✅ HTTP/2 client connection handling (nghttp2 server mode)
 *   ✅ HTTP/2 backend connection handling (nghttp2 client mode)
 *   ✅ HTTP/2 request forwarding (client → backend)
 *   ✅ HTTP/2 response forwarding (backend → client)
 *   ✅ Stream multiplexing and mapping
 *   ✅ Event loop integration for backend responses
 *   ✅ All critical bug fixes applied
 * 
 * Protocol Selection Strategy:
 *   Respects backend_protocol_cap configuration:
 *   - backend_protocol_cap == 0: HTTP/1.1 only (force HTTP/1.1)
 *   - backend_protocol_cap == 1: HTTP/2 (h2) only (force HTTP/2)
 *   - backend_protocol_cap == 2: HTTP/2 preferred, HTTP/1.1 fallback (default)
 * 
 * See: HTTP2_TRANSIT_MODE_CRITICAL_FIXES.md for implementation details
 */
/* Certificate contexts are shared across listeners. Keep the listener's ALPN
 * capability on the connection before SNI switches contexts; never mutate a
 * shared certificate context with a listener-owned callback argument. */
static pthread_once_t alpn_conn_once = PTHREAD_ONCE_INIT;
static int alpn_conn_index = -1;

static void
alpn_conn_index_init(void)
{
  alpn_conn_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

int
alpn_select_callback(SSL *ssl,
                      const unsigned char **out,
                      unsigned char *outlen,
                      const unsigned char *in,
                      unsigned int inlen,
                      void *arg)
{
  // Extract frontend protocol capability from the listener. Modern MCP may
  // advertise H2 while its independent backend leg uses HTTP/1.1.
  uint8_t *backend_cap_ptr = (uint8_t *)arg;
  uint8_t backend_cap = backend_cap_ptr ? *backend_cap_ptr : 2;  // Default: h2+http/1.1
  pthread_once(&alpn_conn_once, alpn_conn_index_init);
  if (ssl && alpn_conn_index >= 0) {
    uintptr_t saved = (uintptr_t)SSL_get_ex_data(ssl, alpn_conn_index);
    if (saved)
      backend_cap = (uint8_t)(saved - 1);
  }
  
  // backend_protocol_cap == 0: HTTP/1.1 only
  if (backend_cap == 0) {
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                               (const unsigned char *)"\x08http/1.1", 9,
                               in, inlen) == OPENSSL_NPN_NEGOTIATED) {
      return SSL_TLSEXT_ERR_OK;
    }
    // Client doesn't support HTTP/1.1 - force it anyway (shouldn't happen)
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("[ALPN] Backend is http/1.1 only, but client doesn't advertise it - forcing HTTP/1.1");
#endif
    *out = (const unsigned char *)"http/1.1";
    *outlen = 8;
    return SSL_TLSEXT_ERR_OK;
  }
  
  // backend_protocol_cap == 1: HTTP/2 only
  if (backend_cap == 1) {
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                               (const unsigned char *)"\x02h2", 3,
                               in, inlen) == OPENSSL_NPN_NEGOTIATED) {
      return SSL_TLSEXT_ERR_OK;
    }
    // Client doesn't support HTTP/2 - fail negotiation
    log_error("[ALPN] Backend is h2 only, but client doesn't support it - negotiation failed");
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  
  // backend_protocol_cap == 2 (or default): HTTP/2 preferred, HTTP/1.1 fallback
  // Try HTTP/2 first (preferred protocol for modern clients)
  if (SSL_select_next_proto((unsigned char **)out, outlen,
                             (const unsigned char *)"\x02h2", 3,
                             in, inlen) == OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_OK;
  }
  
  // Fallback to HTTP/1.1 if client doesn't support HTTP/2
  if (SSL_select_next_proto((unsigned char **)out, outlen,
                             (const unsigned char *)"\x08http/1.1", 9,
                             in, inlen) == OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_OK;
  }
  
  // No common protocol - default to HTTP/1.1 for maximum compatibility
#ifdef HAVE_PROXY_EXTRA_DEBUG
  log_warn("[ALPN] No common protocol (client sent %u bytes), defaulting to HTTP/1.1", inlen);
#endif
  *out = (const unsigned char *)"http/1.1";
  *outlen = 8;
  return SSL_TLSEXT_ERR_OK;
}


// Default cipher strings (preserved verbatim from the historical hardcoded
// behaviour). Used as the fallback when a L7 rule does NOT pin
// arg->tls_ciphers, so the AI peer (has_l7_policy==0) and un-configured L7
// listeners keep byte-for-byte identical TLS (-COMPAT).
static const char *proxy_default_tls13_ciphers =
  "TLS_AES_256_GCM_SHA384:"           // Strongest (256-bit)
  "TLS_CHACHA20_POLY1305_SHA256:"     // Best for mobile/ARM
  "TLS_AES_128_GCM_SHA256";           // Fastest (128-bit)
static const char *proxy_default_tls12_ciphers =
  "ECDHE-RSA-AES256-GCM-SHA384:"      // Strong (256-bit)
  "ECDHE-ECDSA-AES256-GCM-SHA384:"    // Strong (ECDSA)
  "ECDHE-RSA-AES128-GCM-SHA256:"      // Fast (128-bit, allows kTLS if enabled)
  "ECDHE-ECDSA-AES128-GCM-SHA256:"    // Fast (ECDSA)
  "ECDHE-RSA-CHACHA20-POLY1305:"      // Mobile-optimized
  "ECDHE-ECDSA-CHACHA20-POLY1305";    // Mobile-optimized (ECDSA)

/**
 * proxy_tls_proto_from_ordinal - map a proxy_arg low-byte version ordinal to the
 * OpenSSL TLS*_VERSION constant. TLS versions are 0x03xx, so the stored low byte
 * (TLS1_0=0x01 .. TLS1_3=0x04) reconstitutes as (0x03 << 8 | ordinal):
 *   0x01 → 0x0301 (TLS1.0), 0x02 → 0x0302 (TLS1.1),
 *   0x03 → 0x0303 (TLS1.2), 0x04 → 0x0304 (TLS1.3).
 * Returns 0 for a 0/unknown ordinal so callers keep their hardcoded default.
 */
static int
proxy_tls_proto_from_ordinal(uint8_t ord)
{
  if (ord == 0)
    return 0;                       // unset ⇒ caller keeps today's literal
  return (0x03 << 8) | ord;         // 0x03xx family
}

/**
 * proxy_apply_tls_version_cipher -: pin TLS version range
 * + cipher strings on @ctx from @arg when the L7 rule sets them; otherwise apply
 * today's hardcoded TLS1.2..TLS1.3 + default cipher lists. Shared by the frontend
 * (proxy_server_ssl_ctx_init) and backend (proxy_client_ssl_ctx_init) builders so
 * both legs are pinned identically.
 *
 * @arg may be NULL (frontend default-CTX path / proxy_load_ssl_ctx_for_host) — in
 * which case the hardcoded defaults are applied, preserving legacy behaviour.
 * No allowlist pre-validation: an empty cipher intersection is rejected by the
 * existing `!= 1` failure path (faithful Octavia semantics).
 *
 * Returns 0 on success, -1 on failure (caller frees the ctx).
 */
static int
proxy_apply_tls_version_cipher(SSL_CTX *ctx, const proxy_arg_t *arg)
{
  int vmin = arg ? proxy_tls_proto_from_ordinal(arg->tls_version_min) : 0;
  int vmax = arg ? proxy_tls_proto_from_ordinal(arg->tls_version_max) : 0;

  // pin min/max version when the rule sets them; else today's
  // TLS1.2..TLS1.3 range (0 ⇒ literal default).
  SSL_CTX_set_min_proto_version(ctx, vmin ? vmin : TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx, vmax ? vmax : TLS1_3_VERSION);

  // when arg->tls_ciphers is set, pass it to BOTH the TLS1.3
  // ciphersuites and the TLS1.2 cipher_list; else keep the hardcoded defaults.
  // Pinning BOTH on every leg. No allowlist — the `!= 1` reject below
  // is the no-overlap rejection (faithful Octavia).
  const char *cfg_ciphers = (arg && arg->tls_ciphers[0] != '\0')
                              ? arg->tls_ciphers : NULL;
  const char *tls13_ciphers = cfg_ciphers ? cfg_ciphers : proxy_default_tls13_ciphers;
  const char *tls12_ciphers = cfg_ciphers ? cfg_ciphers : proxy_default_tls12_ciphers;

  if (SSL_CTX_set_ciphersuites(ctx, tls13_ciphers) != 1) {
    log_error("[SSL] Failed to set TLS 1.3 cipher suites%s",
              cfg_ciphers ? " (configured)" : "");
    return -1;
  }
  if (SSL_CTX_set_cipher_list(ctx, tls12_ciphers) != 1) {
    log_error("[SSL] Failed to set TLS 1.2 cipher list%s",
              cfg_ciphers ? " (configured)" : "");
    return -1;
  }
  return 0;
}

SSL_CTX *
proxy_server_ssl_ctx_init(const proxy_arg_t *arg)
{
    const SSL_METHOD *method;
    SSL_CTX *ctx;

    method = TLS_server_method();

    ctx = SSL_CTX_new(method);
    if (!ctx) {
      log_error("sockproxy: ssl-ctx creation failed");
      return NULL;
    }
    /* Also installed on certificate-only SNI contexts. The connection's
     * snapshot supplies its policy after SSL_set_SSL_CTX. */
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_callback, NULL);

    // version-range + cipher pinning from the L7 rule when
    // set; falls back to today's TLS1.2..TLS1.3 + hardcoded ciphers when arg is
    // NULL or the fields are unset (AI peer / un-configured listener unchanged).
    if (proxy_apply_tls_version_cipher(ctx, arg) != 0) {
      SSL_CTX_free(ctx);
      return NULL;
    }

    // Enable kTLS support in OpenSSL context (actual usage controlled by --ktlssupport flag)
    // OpenSSL will attempt kTLS if: runtime flag enabled + TLS 1.2 + AES-GCM + kernel support
    // For TLS 1.3, OpenSSL uses userspace crypto (kTLS not supported by kernel yet)
    SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);

    // Security hardening
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);  // Prevent CRIME attack
    SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);  // Incompatible with kTLS

    // Session resumption (works for both TLS 1.2 and 1.3)
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_timeout(ctx, 300);  // 5 minutes

    // Disable TLS 1.3 early data (0-RTT) for safety
    // Early data is vulnerable to replay attacks, not safe for POST requests
    SSL_CTX_set_max_early_data(ctx, 0);

   
    // ALPN callback will be configured per-proxy with backend-specific protocol capability
    // (moved to proxy_add_entry where we know backend capabilities)

    return ctx;
}

/* The write modes both legs need on a non-blocking socket: SSL_write may
 * return a partial count, and a retry may come from a different buffer. */
int
proxy_ssl_cfg_modes(SSL_CTX *ctx)
{
  if (!SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)) {
    log_error("sockproxy: SSL_MODE flags failed");
    return -EINVAL;
  }
  return 0;
}

int
proxy_ssl_cfg_opts(SSL_CTX *ctx, const char *site_path, int mtls_en)
{
  char fpath[512] = {0};
  /* If site_path is an absolute path (starts with '/'), use it directly as the
   * certificate directory without prepending PROXY_SSL_CERT_DIR.  This handles
   * the case where the REST API caller passes a full path such as
   * "/opt/loxilb/cert/11.11.11.254" instead of just the hostname "11.11.11.254".
   */
  int site_is_abs = (site_path && site_path[0] == '/');

  if (mtls_en) {
    if (site_is_abs)
      snprintf(fpath, sizeof(fpath), "%s", site_path);
    else
      snprintf(fpath, sizeof(fpath), "%s/%s", PROXY_SSL_CERT_DIR, site_path?:"");
    if (SSL_CTX_load_verify_locations(ctx, NULL, fpath) <= 0) {
      log_error("Unable to set verify locations %s",
        ERR_error_string(ERR_get_error(), NULL));
      return -EINVAL;
    }
  }

  if (site_is_abs)
    snprintf(fpath, sizeof(fpath), "%s/%s", site_path, "server.crt");
  else
    snprintf(fpath, sizeof(fpath), "%s/%s/%s", PROXY_SSL_CERT_DIR, site_path?:"", "server.crt");
  if (site_path && !access(fpath, F_OK)) {
    // Use certificate_chain_file to load full chain (leaf + intermediate CAs)
    // This ensures intermediate certificates are sent to clients during TLS handshake
    if (SSL_CTX_use_certificate_chain_file(ctx, fpath) <= 0) {
      log_error("sockproxy: cert chain (%s) load failed - %s", fpath,
                ERR_error_string(ERR_get_error(), NULL));
      return -EINVAL;
    }
    if (site_is_abs)
      snprintf(fpath, sizeof(fpath), "%s/%s", site_path, "server.key");
    else
      snprintf(fpath, sizeof(fpath), "%s/%s/%s", PROXY_SSL_CERT_DIR, site_path, "server.key");
    if (SSL_CTX_use_PrivateKey_file(ctx, fpath, SSL_FILETYPE_PEM) <= 0 ) {
      log_error("sockproxy: privkey (%s) load failed - %s", fpath,
                ERR_error_string(ERR_get_error(), NULL));
      return -EINVAL;
    }
  } else {
    sprintf(fpath, "%s/%s", PROXY_SSL_CERT_DIR, "server.crt");
    // Use certificate_chain_file to load full chain (leaf + intermediate CAs)
    // This ensures intermediate certificates are sent to clients during TLS handshake
    if (SSL_CTX_use_certificate_chain_file(ctx, fpath) <= 0) {
      log_error("sockproxy: cert chain (%s) load failed - %s", fpath,
                ERR_error_string(ERR_get_error(), NULL));
      return -EINVAL;
    }
    sprintf(fpath, "%s/%s", PROXY_SSL_CERT_DIR, "server.key");
    if (SSL_CTX_use_PrivateKey_file(ctx, fpath, SSL_FILETYPE_PEM) <= 0 ) {
      log_error("sockproxy: privkey (%s) load failed - %s", fpath,
                ERR_error_string(ERR_get_error(), NULL));
      return -EINVAL;
    }
  }

  if (!SSL_CTX_check_private_key(ctx)) {
    log_error("sockproxy: privkey mismatch with public certificate");
    return -EINVAL;
  }
  if (mtls_en) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT|
      SSL_VERIFY_CLIENT_ONCE, 0);
  }

#if 0
  if (!SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF)) {
    log_error("sockproxy: SSL_OP_IGNORE_UNEXPECTED_EOF failed");
    return -EINVAL;
  }
#endif

  return proxy_ssl_cfg_modes(ctx);
}

/* Whether path names a regular file (a link to one counts). A directory in
 * its place does not: a container runtime makes one where a file that was to
 * be mounted is missing. */
static int
ssl_path_is_file(const char *path)
{
  struct stat st;

  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* Load the pair in dir into ctx: server.crt (the full chain, leaf and
 * intermediates, so that the intermediates go to the client) and server.key.
 * Only this directory is read. Returns 0, or -EINVAL with the reason logged. */
static int
ssl_ctx_use_pair(SSL_CTX *ctx, const char *dir)
{
  char fpath[640];

  snprintf(fpath, sizeof(fpath), "%s/%s", dir, "server.crt");
  if (SSL_CTX_use_certificate_chain_file(ctx, fpath) <= 0) {
    log_error("sockproxy: cert chain (%s) load failed - %s", fpath,
              ERR_error_string(ERR_get_error(), NULL));
    return -EINVAL;
  }
  snprintf(fpath, sizeof(fpath), "%s/%s", dir, "server.key");
  if (SSL_CTX_use_PrivateKey_file(ctx, fpath, SSL_FILETYPE_PEM) <= 0) {
    log_error("sockproxy: privkey (%s) load failed - %s", fpath,
              ERR_error_string(ERR_get_error(), NULL));
    return -EINVAL;
  }
  if (!SSL_CTX_check_private_key(ctx)) {
    log_error("sockproxy: privkey mismatch with public certificate (%s)", dir);
    return -EINVAL;
  }
  return 0;
}

int
proxy_ssl_cfg_listener(SSL_CTX *ctx, const char *site_path)
{
  char dir[600];
  char fpath[640];
  int have = 0;

  if (site_path && site_path[0] != '\0') {
    /* An absolute site path is the directory itself (see proxy_ssl_cfg_opts). */
    if (site_path[0] == '/')
      snprintf(dir, sizeof(dir), "%s", site_path);
    else
      snprintf(dir, sizeof(dir), "%s/%s", PROXY_SSL_CERT_DIR, site_path);
    snprintf(fpath, sizeof(fpath), "%s/%s", dir, "server.crt");
    have = ssl_path_is_file(fpath);
  }
  if (!have) {
    snprintf(dir, sizeof(dir), "%s", PROXY_SSL_CERT_DIR);
    snprintf(fpath, sizeof(fpath), "%s/%s", dir, "server.crt");
    have = ssl_path_is_file(fpath);
  }
  if (!have) {
    log_info("sockproxy: no certificate file for the listener (host '%s'): it serves the names of the SNI store only",
             site_path && site_path[0] != '\0' ? site_path : "(default)");
    return proxy_ssl_cfg_modes(ctx);
  }

  if (ssl_ctx_use_pair(ctx, dir) != 0)
    return -EINVAL;
  return proxy_ssl_cfg_modes(ctx);
}

/**
 * proxy_client_ssl_ctx_init - Initialize client-side SSL context with mTLS support
 * @arg: Proxy configuration (includes backend mTLS settings), NULL for default config
 * 
 * Creates SSL_CTX for backend (upstream) connections with:
 * - TLS 1.2/1.3 support
 * - Strong cipher suites
 * - ALPN for HTTP/2
 * - Optional backend server certificate verification (mTLS)
 * - Optional client certificate for backend authentication (mTLS)
 * 
 * Returns: SSL_CTX pointer on success, NULL on failure
 */
SSL_CTX *
proxy_client_ssl_ctx_init(proxy_arg_t *arg)
{
  const SSL_METHOD *method;
  SSL_CTX *ctx;

  method = TLS_client_method();
  ctx = SSL_CTX_new(method);
  if (!ctx) {
    log_error("sockproxy: ssl-ctx creation failed");
    return NULL;
  }

  // pin the SAME version range + cipher strings on the backend
  // (re-encryption) leg as the frontend listener, driven from arg when set; else
  // today's TLS1.2..TLS1.3 + hardcoded ciphers. arg is non-NULL here (the caller
  // always passes the rule's proxy_arg), so an L7 rule pins both legs.
  if (proxy_apply_tls_version_cipher(ctx, arg) != 0) {
    SSL_CTX_free(ctx);
    return NULL;
  }

  // Enable kTLS (conditional on TLS 1.2)
  SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);

  // Security hardening
  SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
  SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
  
  // Configure ALPN for HTTP/2 support (client mode - to backend).
  // gate the advertised list on the pool's backend_protocol_cap.
  // loxilb has NO h2→h1 backend downgrade engine, so h2 must NEVER be advertised
  // to an h1-only pool (an h2 client + h1-only pool would otherwise yield an empty
  // body — RESEARCH Pitfall 2). The cap is mapped from Octavia alpn_protocols in
  // the control plane (the design); here the data plane HONORS it:
  //   cap==0 → http/1.1 only   cap==1 → h2 only   cap==2 → h2 + http/1.1
  // arg==NULL ⇒ legacy unconditional h2+http/1.1 (AI peer byte-for-byte unchanged).
  static const unsigned char alpn_both[]  = "\x02h2\x08http/1.1";
  static const unsigned char alpn_h2[]    = "\x02h2";
  static const unsigned char alpn_h1[]    = "\x08http/1.1";
  const unsigned char *alpn_protos = alpn_both;
  unsigned int alpn_protos_len = sizeof(alpn_both) - 1;
  if (arg != NULL) {
    if (arg->backend_protocol_cap == 0) {        // http/1.1-only pool: never offer h2
      alpn_protos = alpn_h1;
      alpn_protos_len = sizeof(alpn_h1) - 1;
    } else if (arg->backend_protocol_cap == 1) { // h2-only pool
      alpn_protos = alpn_h2;
      alpn_protos_len = sizeof(alpn_h2) - 1;
    }
    // cap==2 (or any other value): keep h2 + http/1.1 (today's default)
  }
  if (SSL_CTX_set_alpn_protos(ctx, alpn_protos, alpn_protos_len) != 0) {
    log_error("[sockproxy] Failed to set ALPN protocols for client SSL context");
  }

#ifdef HAVE_MTLS
  // ============================================================================
  // Backend mTLS Integration
  // ============================================================================
  if (arg != NULL) {
    // Configure backend mTLS (server cert verification + client cert).
    // the backend material is referenced by certId;
    // mtls_configure_backend resolves the certId → managed-dir paths.
    if (arg->backend_verify_cert || arg->backend_client_cert_id[0] != '\0' ||
        arg->backend_tls_server_name[0] != '\0') {
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[mTLS] Backend mTLS enabled in proxy_client_ssl_ctx_init");
      log_debug("[mTLS]   verify_server_cert=%d", arg->backend_verify_cert);
      log_debug("[mTLS]   backend_ca_cert_id=%s", arg->backend_ca_cert_id[0] ? arg->backend_ca_cert_id : "(none)");
      log_debug("[mTLS]   backend_client_cert_id=%s", arg->backend_client_cert_id[0] ? arg->backend_client_cert_id : "(none)");
#endif
      if (mtls_configure_backend(ctx, arg) != 0) {
        log_error("[mTLS] Failed to configure backend mTLS in proxy_client_ssl_ctx_init");
        SSL_CTX_free(ctx);
        return NULL;
      }
      log_info("[mTLS] Backend mTLS configured successfully in proxy_client_ssl_ctx_init");
#ifdef HAVE_PROXY_EXTRA_DEBUG
      log_debug("[mTLS] SSL_CTX backend verify mode: %d", SSL_CTX_get_verify_mode(ctx));
#endif
    }
  }
#endif /* HAVE_MTLS */

  return ctx;
}

/*
 * The SNI store is keyed by the lower-case form of a name. DNS names compare
 * without regard to case (RFC 4343), so the name a client sends and the name a
 * certificate lists must meet in one form for the hash lookup to be the
 * comparison. Only ASCII letters fold: SNI carries A-labels.
 * Returns 0, or -1 when the name does not fit a key of out_sz bytes.
 */
int
sni_store_key(const char *name, char *out, size_t out_sz)
{
  size_t i;

  if (out_sz == 0)
    return -1;
  for (i = 0; name[i] != '\0'; i++) {
    unsigned char c = (unsigned char)name[i];

    if (i + 1 >= out_sz)
      return -1;
    out[i] = (char)(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  }
  out[i] = '\0';
  return 0;
}

/*
 * The store entry that serves a client's SNI name. The entry for the name
 * itself comes first. Failing that, the labels come off the left one at a
 * time and "*.<what is left>" is looked up each time, so the wildcard with the
 * longest suffix is the one found.
 *
 * What a wildcard entry stands for depends on where its name came from:
 *   - a name given with a certId (wild_labels): one label or more, so
 *     "*.example.com" serves "a.example.com" and "a.b.example.com", and
 *     "*.com" serves "example.com";
 *   - a name read from a certificate, or registered by the SNI API: exactly
 *     one label (RFC 6125 6.4.3), and never over a single remaining label
 *     ("*.com" serves no one). Such an entry that does not serve the name is
 *     passed over and the search goes on to the shorter suffixes.
 * No wildcard serves its own suffix ("example.com").
 *
 * A name with a "*" in it, or with an empty label ahead of the suffix, is no
 * host name and selects nothing. Called with global_cert_lock held.
 */
static ssl_cert_entry_t *
sni_store_find(const char *servername)
{
  char key[sizeof(((ssl_cert_entry_t *)0)->hostname)];
  char wild[sizeof(key) + 1];
  ssl_cert_entry_t *entry = NULL;
  const char *label = key;
  const char *rest;
  int stripped = 0;

  if (strchr(servername, '*') || sni_store_key(servername, key, sizeof(key)) != 0)
    return NULL;
  HASH_FIND_STR(proxy_struct->global_cert_map, key, entry);
  if (entry)
    return entry;

  while ((rest = strchr(label, '.')) != NULL) {
    if (rest == label)
      return NULL;
    stripped++;
    snprintf(wild, sizeof(wild), "*%s", rest);
    HASH_FIND_STR(proxy_struct->global_cert_map, wild, entry);
    if (entry && (entry->wild_labels ||
                  (stripped == 1 && strchr(rest + 1, '.'))))
      return entry;
    label = rest + 1;
  }
  return NULL;
}

/**
 * SNI (Server Name Indication) callback for dynamic certificate selection (GLOBAL STORE)
 *
 * Called by OpenSSL during TLS handshake when client sends SNI extension.
 * Looks up certificate in GLOBAL certificate store (shared by all proxies):
 * the name itself first, then the wildcard with the longest suffix that
 * serves it, without regard to case (sni_store_find).
 *
 * @param ssl    OpenSSL SSL connection object
 * @param ad     TLS alert on fatal error
 * @param arg    User-defined argument (unused - we use global store)
 * @return SSL_TLSEXT_ERR_OK after selection, SSL_TLSEXT_ERR_NOACK for the
 *         default certificate, or SSL_TLSEXT_ERR_ALERT_FATAL if selection
 *         or policy preservation fails.
 */
int
sni_servername_callback(SSL *ssl, int *ad, void *arg)
{
  ssl_cert_entry_t *cert_entry = NULL;
  const char *servername = NULL;

  if (!ssl) {
    log_error("SNI callback: Invalid SSL object");
    if (ad) *ad = SSL_AD_INTERNAL_ERROR;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  pthread_once(&alpn_conn_once, alpn_conn_index_init);
  if (alpn_conn_index < 0 ||
      SSL_set_ex_data(ssl, alpn_conn_index,
                     (void *)(uintptr_t)((arg ? *(uint8_t *)arg : 2) + 1)) != 1) {
    log_error("SNI callback: cannot preserve listener ALPN policy");
    if (ad) *ad = SSL_AD_INTERNAL_ERROR;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }

  // Extract hostname from SNI extension
  servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

  if (!servername || servername[0] == '\0') {
    return SSL_TLSEXT_ERR_NOACK;
  }

  // Keep a reference before unlocking the store. Rotation can replace or
  // delete this entry while this handshake selects its certificate.
  SSL_CTX *selected = NULL;
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  cert_entry = sni_store_find(servername);
  if (cert_entry && cert_entry->ssl_ctx) {
    selected = (SSL_CTX *)cert_entry->ssl_ctx;
    if (SSL_CTX_up_ref(selected) != 1) {
      pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
      if (ad) *ad = SSL_AD_INTERNAL_ERROR;
      return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  if (!selected) {
    return SSL_TLSEXT_ERR_NOACK;
  }

  int result = SSL_TLSEXT_ERR_ALERT_FATAL;
#ifdef HAVE_MTLS
  SSL_CTX *listener = SSL_get_SSL_CTX(ssl);
  int verify_mode = SSL_get_verify_mode(ssl);
  int verify_depth = SSL_get_verify_depth(ssl);
  SSL_verify_cb verify_cb = SSL_get_verify_callback(ssl);
  X509_STORE *store = NULL;
  STACK_OF(X509_NAME) *ca_names = NULL;
  if (listener && (verify_mode & SSL_VERIFY_PEER)) {
    if (g_ssl_proxy_arg_index < 0 || g_ssl_ctx_fe_policy_index < 0) {
      goto out;
    }
    // Keep the original listener policy across repeated SNI callbacks.
    // OpenSSL 3.0.2 cannot read the per-SSL verification store back.
    mtls_ssl_conn_state_t *state = SSL_get_ex_data(ssl, g_ssl_proxy_arg_index);
    if (!state) {
      const mtls_fe_policy_t *policy = SSL_CTX_get_ex_data(listener, g_ssl_ctx_fe_policy_index);
      X509_STORE *listener_store = SSL_CTX_get_cert_store(listener);
      if (!policy || !listener_store) {
        goto out;
      }
      state = calloc(1, sizeof(*state));
      if (!state) {
        goto out;
      }
      if (X509_STORE_up_ref(listener_store) != 1) {
        free(state);
        goto out;
      }
      state->verify_store = listener_store;
      state->require_client_cn = policy->require_client_cn;
      memcpy(state->client_cn_pattern, policy->client_cn_pattern,
             sizeof(state->client_cn_pattern));
      if (SSL_set_ex_data(ssl, g_ssl_proxy_arg_index, state) != 1) {
        X509_STORE_free(state->verify_store);
        free(state);
        goto out;
      }
    }
    store = state->verify_store;
    STACK_OF(X509_NAME) *names = SSL_get_client_CA_list(ssl);
    if (names) {
      ca_names = SSL_dup_CA_list(names);
      if (!ca_names) {
        goto out;
      }
    }
  }
#endif
  if (!SSL_set_SSL_CTX(ssl, selected)) {
    goto out;
  }
#ifdef HAVE_MTLS
  if (store && SSL_set1_verify_cert_store(ssl, store) != 1) {
    goto out;
  }
  if (ca_names) {
    SSL_set_client_CA_list(ssl, ca_names);
    ca_names = NULL;
  }
  SSL_set_verify(ssl, verify_mode, verify_cb);
  SSL_set_verify_depth(ssl, verify_depth);
#endif
  result = SSL_TLSEXT_ERR_OK;

out:
#ifdef HAVE_MTLS
  sk_X509_NAME_pop_free(ca_names, X509_NAME_free);
#endif
  SSL_CTX_free(selected);
  if (result == SSL_TLSEXT_ERR_ALERT_FATAL) {
    log_error("SNI callback: could not switch certificate and preserve client verification");
    if (ad) *ad = SSL_AD_INTERNAL_ERROR;
  }
  return result;
}

/**
 * Load SSL context for specific hostname
 *
 * Creates new SSL_CTX and loads certificate/key from hostname-specific directory:
 * /opt/loxilb/cert/{host_url}/server.crt
 * /opt/loxilb/cert/{host_url}/server.key
 *
 * @param host_url  Hostname (e.g., "api.example.com")
 * @param mtls_en   Enable mutual TLS (client certificate verification)
 * @return Configured SSL_CTX on success, NULL on failure
 */
static SSL_CTX*
proxy_load_ssl_ctx_for_host(const char *host_url, int mtls_en)
{
  SSL_CTX *ctx = NULL;

  if (!host_url || host_url[0] == '\0') {
    log_error("proxy_load_ssl_ctx_for_host: Invalid hostname");
    return NULL;
  }

  // Create new SSL context with kTLS support.
  // NULL arg ⇒ legacy default version/cipher (this hostname-keyed loader is the
  // SNI default-CTX path; per-rule pinning happens at proxy_add_entry).
  ctx = proxy_server_ssl_ctx_init(NULL);
  if (!ctx) {
    log_error("Failed to create SSL context for hostname '%s'", host_url);
    return NULL;
  }

  // Load certificates from /opt/loxilb/cert/{host_url}/
  if (proxy_ssl_cfg_opts(ctx, host_url, mtls_en) != 0) {
    log_error("Failed to load certificates for hostname '%s'", host_url);
    SSL_CTX_free(ctx);
    return NULL;
  }

  return ctx;
}

/**
 * Cleanup function removed - certificates now stored globally
 * (No longer needed per-proxy cleanup)
 */

/**
 * Register SNI certificate in GLOBAL certificate store
 * Called by REST API: POST /api/v1/sni/certificates
 * 
 * Multiple loadbalancer rules can share the same certificate by hostname.
 * The certificate is stored independently and looked up during TLS handshake.
 *
 * @param hostname    Hostname for SNI matching (e.g., "api.example.com"), or a
 *                    wildcard for one left-most label ("*.example.com"). It is
 *                    stored in lower case (sni_store_key).
 * @param cert_path   Optional certificate path (defaults to /opt/loxilb/cert/{hostname})
 * @return 0 on success, -EEXIST when the name is in the store already (whoever
 *         holds it), another negative error code on failure
 */
int
proxy_add_sni_certificate(const char *hostname, const char *cert_path)
{
  ssl_cert_entry_t *cert_entry = NULL;
  ssl_cert_entry_t *held = NULL;
  char key[sizeof(cert_entry->hostname)];

  if (!hostname || hostname[0] == '\0' ||
      sni_store_key(hostname, key, sizeof(key)) != 0) {
    log_error("proxy_add_sni_certificate: Invalid hostname");
    return -EINVAL;
  }

  // Check if certificate already registered (globally)
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_cert_map, key, cert_entry);
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  if (cert_entry) {
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("proxy_add_sni_certificate: Certificate for '%s' already registered globally",
             hostname);
#endif
    return -EEXIST;
  }

  // Create new certificate entry
  cert_entry = calloc(1, sizeof(*cert_entry));
  if (!cert_entry) {
    log_error("proxy_add_sni_certificate: Memory allocation failed");
    return -ENOMEM;
  }

  memcpy(cert_entry->hostname, key, strlen(key) + 1);

  // Store the cert_path (use provided path or default to hostname, as given:
  // the directory name keeps its case)
  const char *actual_cert_path = cert_path ? cert_path : hostname;
  strncpy(cert_entry->cert_path, actual_cert_path, sizeof(cert_entry->cert_path) - 1);
  cert_entry->cert_path[sizeof(cert_entry->cert_path) - 1] = '\0';
  
  cert_entry->ref_count = 0;  // Will be incremented when proxies use it
  cert_entry->loaded_ts = time(NULL);

  // Load certificate from filesystem
  // If cert_path provided, use it; otherwise default to hostname
  cert_entry->ssl_ctx = proxy_load_ssl_ctx_for_host(
    actual_cert_path, 0
  );

  if (!cert_entry->ssl_ctx) {
    log_error("proxy_add_sni_certificate: Failed to load certificate for '%s'",
              hostname);
    free(cert_entry);
    return -ENOENT;  // Certificate files not found
  }

  // Add to GLOBAL certificate map. The name may have been taken while the
  // certificate loaded, so it is looked up again under the write lock: the
  // entry that is there stays, whoever holds it.
  pthread_rwlock_wrlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_cert_map, key, held);
  if (!held)
    HASH_ADD_STR(proxy_struct->global_cert_map, hostname, cert_entry);
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  if (held) {
    SSL_CTX_free((SSL_CTX *)cert_entry->ssl_ctx);
    free(cert_entry);
    return -EEXIST;
  }
  return 0;
}

/**
 * Unregister SNI certificate from GLOBAL certificate store
 * Called by REST API: DELETE /api/v1/sni/certificates
 *
 * @param hostname    Hostname to remove
 * @return 0 on success, -ENOENT when the store has no such entry, -EBUSY when
 *         a certId holds the name (the entry stays: it goes with its certId,
 *         or when that certId's names are set without it)
 */
int
proxy_remove_sni_certificate(const char *hostname)
{
  ssl_cert_entry_t *cert_entry = NULL;
  char key[sizeof(cert_entry->hostname)];

  if (!hostname || hostname[0] == '\0' ||
      sni_store_key(hostname, key, sizeof(key)) != 0) {
    log_error("proxy_remove_sni_certificate: Invalid hostname");
    return -EINVAL;
  }

  // Find certificate in global map
  pthread_rwlock_wrlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_cert_map, key, cert_entry);

  if (!cert_entry) {
    pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
#ifdef HAVE_PROXY_EXTRA_DEBUG
    log_warn("proxy_remove_sni_certificate: Certificate for '%s' not found",
             hostname);
#endif
    return -ENOENT;
  }

  if (cert_entry->owner[0] != '\0') {
    pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
    return -EBUSY;
  }

  // Remove from hash table
  HASH_DEL(proxy_struct->global_cert_map, cert_entry);
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  // Free SSL context and entry
  if (cert_entry->ssl_ctx) {
    SSL_CTX_free((SSL_CTX *)cert_entry->ssl_ctx);
  }
  free(cert_entry);

  return 0;
}

int
proxy_sni_certificate_owner(const char *hostname, char *owner, size_t owner_sz)
{
  ssl_cert_entry_t *cert_entry = NULL;
  char key[sizeof(cert_entry->hostname)];
  int rc = -ENOENT;

  if (!hostname || hostname[0] == '\0' || !owner || owner_sz == 0 ||
      sni_store_key(hostname, key, sizeof(key)) != 0)
    return -EINVAL;

  owner[0] = '\0';
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_cert_map, key, cert_entry);
  if (cert_entry) {
    snprintf(owner, owner_sz, "%s", cert_entry->owner);
    rc = 0;
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  return rc;
}

/**
 * List all SNI certificates in GLOBAL certificate store
 * Called by REST API: GET /api/v1/sni/certificates
 *
 * @param callback    Callback function called for each certificate
 * @param user_data   User data passed to callback
 * @return Number of certificates listed, or negative error code
 */
int
proxy_list_sni_certificates(void (*callback)(const char *hostname, void *data),
                            void *user_data)
{
  ssl_cert_entry_t *cert_entry, *tmp;
  int count = 0;

  if (!callback) {
    log_error("proxy_list_sni_certificates: Invalid callback");
    return -EINVAL;
  }

  // Iterate over global certificate map (read lock)
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_ITER(hh, proxy_struct->global_cert_map, cert_entry, tmp) {
    callback(cert_entry->hostname, user_data);
    count++;
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  return count;
}

/**
 * List all SNI certificates from GLOBAL certificate store with cert_path
 * Called by REST API: GET /api/v1/sni/certificates
 *
 * @param callback    Callback function called for each certificate with hostname and cert_path
 * @param user_data   User data passed to callback
 * @return Number of certificates listed, or negative error code
 */
int
proxy_list_sni_certificates_with_path(void (*callback)(const char *hostname, const char *cert_path, void *data),
                                      void *user_data)
{
  ssl_cert_entry_t *cert_entry, *tmp;
  int count = 0;

  if (!callback) {
    log_error("proxy_list_sni_certificates_with_path: Invalid callback");
    return -EINVAL;
  }

  // Iterate over global certificate map (read lock)
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_ITER(hh, proxy_struct->global_cert_map, cert_entry, tmp) {
    callback(cert_entry->hostname, cert_entry->cert_path, user_data);
    count++;
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  return count;
}

/**
 * Get SSL context for hostname (internal function for SNI callback)
 *
 * @param hostname  Hostname to lookup, selected as the SNI callback selects
 * @return SSL_CTX pointer if found, NULL otherwise
 */
void *
proxy_get_ssl_ctx_for_hostname(const char *hostname)
{
  ssl_cert_entry_t *cert_entry = NULL;
  void *ssl_ctx = NULL;

  if (!hostname || hostname[0] == '\0') {
    return NULL;
  }

  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  cert_entry = sni_store_find(hostname);
  if (cert_entry) {
    ssl_ctx = cert_entry->ssl_ctx;
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  return ssl_ctx;
}

// ============================================================================
// certId registry LAYERED OVER the SNI store.
//
// The certId is the canonical management handle for ALL TLS material (frontend
// certs, backend CA/client certs), referenced by short id instead of inline
// path strings. Selection at handshake stays BY HOSTNAME (the SNI callback);
// a certId only drives upload, rotation, deletion and backend resolution.
//
// What holds, whenever global_cert_lock is not held for writing:
//   - a store entry whose owner is a certId is one of the names that certId
//     lists, and every name a certId lists is such an entry. A name another
//     owner holds is never listed, changed or removed on a certId's behalf;
//   - the entries of one certId share one SSL_CTX, each with a reference of
//     its own, so a rotation reads the material once.
//
// Concurrency: the certId map shares proxy_struct->global_cert_lock with the SNI
// store (one lock domain, lock priority 8). Material is read and contexts are
// built outside the lock; the owners are checked and the maps changed inside
// ONE write-locked section, so a handshake sees a certId's names either all as
// they were or all as they are now, and a call that is refused changes nothing.
// ============================================================================

/**
 * proxy_certid_dir - Compose the managed dir path for a certId.
 */
static void
proxy_certid_dir(const char *certId, char *out, size_t out_sz)
{
  snprintf(out, out_sz, "%s/%s", PROXY_SSL_CERTID_DIR, certId);
}

static int
certid_ok(const char *certId)
{
  return certId && certId[0] != '\0' && strlen(certId) < CERTID_MAX;
}

/* Whether a name given with a certId can be a store key: 1 to 255 bytes, no
 * space or control byte, and a "*" only as the whole left-most label with a
 * name after it ("*.example.com"). The caller checks the rest of its shape. */
static int
certid_given_name_ok(const char *name)
{
  size_t i, len = strlen(name);

  if (len == 0 || len > 255)
    return 0;
  for (i = 0; i < len; i++) {
    unsigned char c = (unsigned char)name[i];

    if (c <= 0x20 || c == 0x7f)
      return 0;
    if (c == '*' && (i != 0 || name[1] != '.' || name[2] == '\0'))
      return 0;
  }
  return 1;
}

/* Add key to a list of at most CERTID_MAX_HOSTNAMES keys, each there once.
 * Returns 0 (added, or there already) or -E2BIG. */
static int
certid_names_add(char (*keys)[256], int *n, const char *key)
{
  int i;

  for (i = 0; i < *n; i++)
    if (!strcmp(keys[i], key))
      return 0;
  if (*n >= CERTID_MAX_HOSTNAMES)
    return -E2BIG;
  snprintf(keys[*n], sizeof(keys[*n]), "%s", key);
  (*n)++;
  return 0;
}

/* The names given with a certId (one a line, empty lines passed over) as
 * store keys. Returns 0, -EINVAL for a name that cannot be a key, -E2BIG. */
static int
certid_names_parse(const char *list, char (*keys)[256], int *n)
{
  const char *p = list;

  *n = 0;
  while (*p != '\0') {
    const char *eol = strchr(p, '\n');
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    char name[256];
    char key[256];
    int rc;

    if (len > 255)
      return -EINVAL;
    if (len > 0) {
      memcpy(name, p, len);
      name[len] = '\0';
      if (!certid_given_name_ok(name) ||
          sni_store_key(name, key, sizeof(key)) != 0)
        return -EINVAL;
      rc = certid_names_add(keys, n, key);
      if (rc != 0)
        return rc;
    }
    if (!eol)
      break;
    p = eol + 1;
  }
  return 0;
}

/* The store key of a name a certificate lists. -1 for a name that cannot be
 * one: empty, 256 bytes or more, or with a NUL or a control byte in it (a NUL
 * would cut the name short of what the certificate says). */
static int
certid_leaf_name_key(const unsigned char *name, int len, char *key, size_t key_sz)
{
  char buf[256];
  int i;

  if (!name || len <= 0 || len > 255)
    return -1;
  for (i = 0; i < len; i++)
    if (name[i] < 0x20 || name[i] == 0x7f)
      return -1;
  memcpy(buf, name, (size_t)len);
  buf[len] = '\0';
  return sni_store_key(buf, key, key_sz);
}

/* The names the leaf certificate at <dir>/server.crt lists, as store keys:
 * every SAN-DNS entry, or the CN when it has none (a certificate with SAN-DNS
 * entries is not read for its CN: RFC 6125). The names are read off the
 * certificate here, not matched against it: the registry needs the list of
 * names the certificate speaks for. A wildcard among them keeps the meaning a
 * certificate gives it (one label).
 * Returns 0, -EIO when the file cannot be read as a certificate, -E2BIG when
 * it lists more than CERTID_MAX_HOSTNAMES names, -EINVAL when it lists none.
 * With first_only a certificate that lists more keeps the first
 * CERTID_MAX_HOSTNAMES and is not refused: the way a certificate that was
 * accepted when fewer names were kept is put back at start-up, so that no
 * name it served stops being served. */
static int
certid_names_from_leaf(const char *dir_path, char (*keys)[256], int *n, int first_only)
{
  char crt_path[512];
  char key[256];
  FILE *fp;
  X509 *cert;
  GENERAL_NAMES *sans;
  int rc = 0;

  *n = 0;
  snprintf(crt_path, sizeof(crt_path), "%s/%s", dir_path, "server.crt");
  fp = fopen(crt_path, "r");
  if (!fp) {
    log_error("proxy_certid: cannot open leaf cert %s", crt_path);
    return -EIO;
  }
  cert = PEM_read_X509(fp, NULL, NULL, NULL);
  fclose(fp);
  if (!cert) {
    log_error("proxy_certid: cannot parse leaf cert %s", crt_path);
    ERR_clear_error();
    return -EIO;
  }

  sans = (GENERAL_NAMES *)X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
  if (sans) {
    int san_count = sk_GENERAL_NAME_num(sans);

    for (int i = 0; i < san_count && rc == 0; i++) {
      const GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);

      if (gn->type != GEN_DNS)
        continue;
      if (certid_leaf_name_key(ASN1_STRING_get0_data(gn->d.dNSName),
                               ASN1_STRING_length(gn->d.dNSName),
                               key, sizeof(key)) != 0) {
        log_warn("proxy_certid: a SAN-DNS entry of %s cannot be a name and is passed over", crt_path);
        continue;
      }
      rc = certid_names_add(keys, n, key);
      if (rc == -E2BIG && first_only) {
        log_warn("proxy_certid: %s lists more than %d names: the first %d are registered",
                 crt_path, CERTID_MAX_HOSTNAMES, CERTID_MAX_HOSTNAMES);
        rc = 0;
        break;
      }
    }
    GENERAL_NAMES_free(sans);
  }

  if (rc == 0 && *n == 0) {
    X509_NAME *subj = X509_get_subject_name(cert);
    char cn[256] = {0};
    int cn_len = subj ? X509_NAME_get_text_by_NID(subj, NID_commonName, NULL, 0) : -1;

    if (cn_len > 0 && cn_len < (int)sizeof(cn) &&
        X509_NAME_get_text_by_NID(subj, NID_commonName, cn, sizeof(cn)) == cn_len &&
        certid_leaf_name_key((const unsigned char *)cn, cn_len, key, sizeof(key)) == 0)
      rc = certid_names_add(keys, n, key);
  }

  X509_free(cert);
  if (rc == 0 && *n == 0) {
    log_error("proxy_certid: leaf cert %s has no SAN-DNS or CN name", crt_path);
    rc = -EINVAL;
  }
  return rc;
}

/* Append "<name>\t<owner>\n" to a report of names held by others, when the
 * line fits whole. */
static void
certid_report_add(char *out, size_t out_sz, size_t *used,
                  const char *name, const char *owner)
{
  int w;

  if (!out || *used >= out_sz)
    return;
  w = snprintf(out + *used, out_sz - *used, "%s\t%s\n", name, owner);
  if (w < 0 || (size_t)w >= out_sz - *used)
    out[*used] = '\0';
  else
    *used += (size_t)w;
}

/* The context the names of a certId share, built from the pair in its managed
 * dir and from nothing else: a certId whose material does not load gets no
 * context (the loader of the SNI API's entries would turn to the default
 * certificate). The version range and ciphers are those of every store entry
 * (proxy_server_ssl_ctx_init without a rule). NULL when the pair does not
 * load. */
static SSL_CTX *
certid_ctx_load(const char *dir_path)
{
  SSL_CTX *ctx = proxy_server_ssl_ctx_init(NULL);

  if (!ctx)
    return NULL;
  if (ssl_ctx_use_pair(ctx, dir_path) != 0 || proxy_ssl_cfg_modes(ctx) != 0) {
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return NULL;
  }
  return ctx;
}

/* A store entry for one name of a certId, with a reference of its own on the
 * certId's context. */
static ssl_cert_entry_t *
certid_entry_new(const char *key, const char *certId, const char *dir_path,
                 SSL_CTX *ctx, int given)
{
  ssl_cert_entry_t *e = calloc(1, sizeof(*e));

  if (!e)
    return NULL;
  if (SSL_CTX_up_ref(ctx) != 1) {
    free(e);
    return NULL;
  }
  snprintf(e->hostname, sizeof(e->hostname), "%s", key);
  snprintf(e->cert_path, sizeof(e->cert_path), "%s", dir_path);
  snprintf(e->owner, sizeof(e->owner), "%s", certId);
  e->wild_labels = given ? 1 : 0;
  e->ssl_ctx = ctx;
  e->loaded_ts = time(NULL);
  return e;
}

static void
certid_entry_free(ssl_cert_entry_t *e)
{
  if (!e)
    return;
  if (e->ssl_ctx)
    SSL_CTX_free((SSL_CTX *)e->ssl_ctx);
  free(e);
}

int
proxy_register_cert_names(const char *certId, const char *names, int skip_taken,
                          char *conflicts, size_t conflicts_sz)
{
  cert_id_entry_t *cid = NULL;
  cert_id_entry_t *held = NULL;
  ssl_cert_entry_t **ents = NULL;
  ssl_cert_entry_t *e;
  char (*keys)[256] = NULL;
  unsigned char *taken = NULL;
  SSL_CTX *ctx = NULL;
  char dir_path[256];
  size_t used = 0;
  int given = 0, n = 0, n_taken = 0, i, rc = 0;

  if (conflicts && conflicts_sz > 0)
    conflicts[0] = '\0';
  else
    conflicts = NULL;

  if (!certid_ok(certId)) {
    log_error("proxy_register_cert: invalid certId");
    return -EINVAL;
  }

  // Reject duplicate registration (use rotate to refresh material). Looked up
  // again under the write lock below; this one spares the load.
  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, held);
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  if (held) {
    log_warn("proxy_register_cert: certId '%s' already registered (use rotate)", certId);
    return -EEXIST;
  }

  proxy_certid_dir(certId, dir_path, sizeof(dir_path));

  keys = calloc(CERTID_MAX_HOSTNAMES, sizeof(*keys));
  taken = calloc(CERTID_MAX_HOSTNAMES, sizeof(*taken));
  if (!keys || !taken) {
    rc = -ENOMEM;
    goto out;
  }
  if (names && names[0] != '\0')
    rc = certid_names_parse(names, keys, &n);
  if (rc == 0 && n > 0)
    given = 1;
  else if (rc == 0)
    rc = certid_names_from_leaf(dir_path, keys, &n, skip_taken);
  if (rc != 0)
    goto out;

  ctx = certid_ctx_load(dir_path);
  if (!ctx) {
    rc = -EIO;
    goto out;
  }

  // Everything the write-locked section puts in place is made before it.
  cid = calloc(1, sizeof(*cid));
  ents = calloc((size_t)n, sizeof(*ents));
  if (cid)
    cid->hostnames = calloc((size_t)n, sizeof(*cid->hostnames));
  if (!cid || !ents || !cid->hostnames) {
    rc = -ENOMEM;
    goto out;
  }
  for (i = 0; i < n; i++) {
    ents[i] = certid_entry_new(keys[i], certId, dir_path, ctx, given);
    if (!ents[i]) {
      rc = -ENOMEM;
      goto out;
    }
  }
  snprintf(cid->certId, sizeof(cid->certId), "%s", certId);
  snprintf(cid->dir_path, sizeof(cid->dir_path), "%s", dir_path);
  cid->names_given = given;
  cid->loaded_ts = time(NULL);

  pthread_rwlock_wrlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, held);
  if (held) {
    rc = -EEXIST;
  } else {
    for (i = 0; i < n; i++) {
      HASH_FIND_STR(proxy_struct->global_cert_map, keys[i], e);
      if (e) {
        certid_report_add(conflicts, conflicts_sz, &used, keys[i], e->owner);
        taken[i] = 1;
        n_taken++;
      }
    }
    if (n_taken > 0 && !skip_taken) {
      rc = -EBUSY;
    } else {
      for (i = 0; i < n; i++) {
        if (taken[i])
          continue;
        e = ents[i];
        ents[i] = NULL;
        HASH_ADD_STR(proxy_struct->global_cert_map, hostname, e);
        memcpy(cid->hostnames[cid->n_hostnames++], keys[i], sizeof(keys[i]));
      }
      rc = cid->n_hostnames;
      HASH_ADD_STR(proxy_struct->global_certid_map, certId, cid);
      cid = NULL;
    }
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  if (rc >= 0)
    log_info("proxy_register_cert: certId '%s' registered (%d of %d name(s), %s)",
             certId, rc, n, given ? "given" : "from the leaf");
  else if (rc == -EBUSY)
    log_warn("proxy_register_cert: certId '%s' not registered: %d of its %d name(s) held by another owner",
             certId, n_taken, n);
  else
    log_warn("proxy_register_cert: certId '%s' not registered (%d)", certId, rc);

out:
  if (ents) {
    for (i = 0; i < n; i++)
      certid_entry_free(ents[i]);
    free(ents);
  }
  if (cid) {
    free(cid->hostnames);
    free(cid);
  }
  if (ctx)
    SSL_CTX_free(ctx);   /* each entry holds a reference of its own */
  free(taken);
  free(keys);
  return rc;
}

int
proxy_rotate_cert_names(const char *certId, const char *names,
                        char *conflicts, size_t conflicts_sz)
{
  cert_id_entry_t *cid = NULL;
  ssl_cert_entry_t **ents = NULL;                 /* an entry for each name of the new set */
  ssl_cert_entry_t *gone[CERTID_MAX_HOSTNAMES];   /* entries taken out of the store */
  SSL_CTX *old_ctx[CERTID_MAX_HOSTNAMES];         /* contexts that were swapped out */
  ssl_cert_entry_t *e;
  char (*keys)[256] = NULL;
  char (*list)[256] = NULL;                       /* the certId's list of names to be */
  char (*old_list)[256] = NULL;
  SSL_CTX *ctx = NULL;
  char dir_path[256];
  size_t used = 0;
  int given = 0, n = 0, n_gone = 0, n_old = 0, n_busy = 0;
  int i, j, rc = 0, leaf_rc = 0;
  time_t now;

  if (conflicts && conflicts_sz > 0)
    conflicts[0] = '\0';
  else
    conflicts = NULL;

  if (!certid_ok(certId)) {
    log_error("proxy_rotate_cert: invalid certId");
    return -EINVAL;
  }

  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, cid);
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);
  if (!cid) {
    log_error("proxy_rotate_cert: certId '%s' not found", certId);
    return -ENOENT;
  }
  cid = NULL;   /* looked up again under the write lock */

  proxy_certid_dir(certId, dir_path, sizeof(dir_path));

  keys = calloc(CERTID_MAX_HOSTNAMES, sizeof(*keys));
  if (!keys) {
    rc = -ENOMEM;
    goto out;
  }
  if (names && names[0] != '\0') {
    rc = certid_names_parse(names, keys, &n);
    if (rc != 0)
      goto out;
  }
  if (n > 0) {
    given = 1;
  } else {
    // No names with the call. Whether the new leaf's names are the new set is
    // the certId's to say (names_given), and that is read under the write
    // lock; the leaf is read here, where reading may take its time.
    leaf_rc = certid_names_from_leaf(dir_path, keys, &n, 0);
    if (leaf_rc != 0)
      n = 0;
  }

  // The fresh context is built OUTSIDE the lock (the load is the slow part).
  ctx = certid_ctx_load(dir_path);
  if (!ctx) {
    rc = -EIO;
    goto out;
  }

  if (n > 0) {
    ents = calloc((size_t)n, sizeof(*ents));
    list = calloc((size_t)n, sizeof(*list));
    if (!ents || !list) {
      rc = -ENOMEM;
      goto out;
    }
    for (i = 0; i < n; i++) {
      ents[i] = certid_entry_new(keys[i], certId, dir_path, ctx, given);
      if (!ents[i]) {
        rc = -ENOMEM;
        goto out;
      }
    }
    memcpy(list, keys, (size_t)n * sizeof(*list));
  }

  now = time(NULL);
  pthread_rwlock_wrlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, cid);
  if (!cid) {
    rc = -ENOENT;
  } else if (!given && cid->names_given) {
    // Names that were given stay the set: each takes the new context. The
    // references are taken first so that the swap itself cannot stop midway.
    for (i = 0; i < cid->n_hostnames; i++)
      if (SSL_CTX_up_ref(ctx) != 1)
        break;
    if (i < cid->n_hostnames) {
      while (i-- > 0)
        SSL_CTX_free(ctx);
      rc = -ENOMEM;
    } else {
      for (i = 0; i < cid->n_hostnames; i++) {
        HASH_FIND_STR(proxy_struct->global_cert_map, cid->hostnames[i], e);
        if (e && !strcmp(e->owner, certId)) {
          old_ctx[n_old++] = (SSL_CTX *)e->ssl_ctx;
          e->ssl_ctx = ctx;
          e->loaded_ts = now;
        } else {
          old_ctx[n_old++] = ctx;   /* no entry to take it: the reference goes back */
        }
      }
      cid->loaded_ts = now;
    }
  } else if (!given && leaf_rc != 0) {
    rc = leaf_rc;
  } else {
    for (i = 0; i < n; i++) {
      HASH_FIND_STR(proxy_struct->global_cert_map, keys[i], e);
      if (e && strcmp(e->owner, certId) != 0) {
        certid_report_add(conflicts, conflicts_sz, &used, keys[i], e->owner);
        n_busy++;
      }
    }
    if (n_busy > 0) {
      rc = -EBUSY;
    } else {
      // Names left out of the new set leave the store.
      for (i = 0; i < cid->n_hostnames; i++) {
        for (j = 0; j < n; j++)
          if (!strcmp(cid->hostnames[i], keys[j]))
            break;
        if (j < n)
          continue;
        HASH_FIND_STR(proxy_struct->global_cert_map, cid->hostnames[i], e);
        if (e && !strcmp(e->owner, certId)) {
          HASH_DEL(proxy_struct->global_cert_map, e);
          gone[n_gone++] = e;
        }
      }
      // Names kept take the new context; names added enter the store.
      for (i = 0; i < n; i++) {
        HASH_FIND_STR(proxy_struct->global_cert_map, keys[i], e);
        if (e) {
          void *was = e->ssl_ctx;

          e->ssl_ctx = ents[i]->ssl_ctx;
          ents[i]->ssl_ctx = was;   /* freed below with the entry not used */
          e->wild_labels = given ? 1 : 0;
          e->loaded_ts = now;
        } else {
          e = ents[i];
          ents[i] = NULL;
          HASH_ADD_STR(proxy_struct->global_cert_map, hostname, e);
        }
      }
      old_list = cid->hostnames;
      cid->hostnames = list;
      list = NULL;
      cid->n_hostnames = n;
      cid->names_given = given;
      cid->loaded_ts = now;
    }
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  // What left the store is freed after the lock: a handshake that selected an
  // old context holds a reference of its own (sni_servername_callback).
  for (i = 0; i < n_gone; i++)
    certid_entry_free(gone[i]);
  for (i = 0; i < n_old; i++)
    SSL_CTX_free(old_ctx[i]);

  if (rc == 0)
    log_info("proxy_rotate_cert: certId '%s' rotated (%d name(s) removed)", certId, n_gone);
  else if (rc == -EBUSY)
    log_warn("proxy_rotate_cert: certId '%s' not rotated: %d name(s) of the new set held by another owner",
             certId, n_busy);
  else
    log_warn("proxy_rotate_cert: certId '%s' not rotated (%d)", certId, rc);

out:
  if (ents) {
    for (i = 0; i < n; i++)
      certid_entry_free(ents[i]);
    free(ents);
  }
  if (ctx)
    SSL_CTX_free(ctx);
  free(list);
  free(old_list);
  free(keys);
  return rc;
}

int
proxy_cert_names(const char *certId, char *out, size_t out_sz, int *given)
{
  cert_id_entry_t *cid = NULL;
  ssl_cert_entry_t *e;
  size_t used = 0;
  int i, n = 0, rc = 0;

  if (!certid_ok(certId) || !out || out_sz == 0)
    return -EINVAL;
  out[0] = '\0';

  pthread_rwlock_rdlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, cid);
  if (!cid) {
    rc = -ENOENT;
  } else {
    if (given)
      *given = cid->names_given;
    for (i = 0; i < cid->n_hostnames; i++) {
      int w;

      // Read off the store: a name counts when its entry is this certId's.
      HASH_FIND_STR(proxy_struct->global_cert_map, cid->hostnames[i], e);
      if (!e || strcmp(e->owner, certId) != 0)
        continue;
      w = snprintf(out + used, out_sz - used, "%s\n", cid->hostnames[i]);
      if (w < 0 || (size_t)w >= out_sz - used) {
        rc = -ENOSPC;
        break;
      }
      used += (size_t)w;
      n++;
    }
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  if (rc != 0) {
    out[0] = '\0';
    return rc;
  }
  return n;
}

/* The calls as they were before names could be given: the names are the
 * leaf's. Registration here keeps what it did for a certificate that lists a
 * name already in the store: the certId is registered, and the earlier owner
 * keeps that name. (It no longer counts the name as the certId's own, so the
 * name does not go when this certId is deleted.) */
int
proxy_register_cert(const char *certId)
{
  size_t sz = (size_t)CERTID_MAX_HOSTNAMES * (256 + CERTID_MAX + 2);
  char *skipped = malloc(sz);
  int rc = proxy_register_cert_names(certId, NULL, 1, skipped, skipped ? sz : 0);

  if (rc >= 0 && skipped) {
    char *line = skipped;
    char *eol;

    while ((eol = strchr(line, '\n')) != NULL) {
      char *tab = memchr(line, '\t', (size_t)(eol - line));

      *eol = '\0';
      if (tab) {
        *tab = '\0';
        log_warn("proxy_register_cert: certId '%s' does not get '%s': %s%s holds it",
                 certId, line, tab[1] ? "certId " : "the SNI API", tab + 1);
      }
      line = eol + 1;
    }
  }
  free(skipped);
  return rc;
}

int
proxy_rotate_cert(const char *certId)
{
  return proxy_rotate_cert_names(certId, NULL, NULL, 0);
}

/**
 * proxy_delete_cert - delete entry point. Removes this certId's own names
 * from the SNI store and frees the registry entry.
 */
int
proxy_delete_cert(const char *certId)
{
  cert_id_entry_t *cid = NULL;
  ssl_cert_entry_t *gone[CERTID_MAX_HOSTNAMES];
  ssl_cert_entry_t *e;
  int i, n_gone = 0;

  if (!certid_ok(certId)) {
    log_error("proxy_delete_cert: invalid certId");
    return -EINVAL;
  }

  pthread_rwlock_wrlock(&proxy_struct->global_cert_lock);
  HASH_FIND_STR(proxy_struct->global_certid_map, certId, cid);
  if (cid) {
    HASH_DEL(proxy_struct->global_certid_map, cid);
    for (i = 0; i < cid->n_hostnames; i++) {
      HASH_FIND_STR(proxy_struct->global_cert_map, cid->hostnames[i], e);
      if (e && !strcmp(e->owner, certId)) {
        HASH_DEL(proxy_struct->global_cert_map, e);
        gone[n_gone++] = e;
      }
    }
  }
  pthread_rwlock_unlock(&proxy_struct->global_cert_lock);

  if (!cid) {
    log_warn("proxy_delete_cert: certId '%s' not found", certId);
    return -ENOENT;
  }

  for (i = 0; i < n_gone; i++)
    certid_entry_free(gone[i]);
  log_info("proxy_delete_cert: certId '%s' deleted (%d name(s))", certId, n_gone);
  free(cid->hostnames);
  free(cid);
  return 0;
}

/**
 * proxy_certid_resolve_backend -: resolve a backend certId into
 * the managed-dir CA / client-cert / client-key paths. A path is emitted only
 * when its file exists under PROXY_SSL_CERTID_DIR/<certId>/; absent files yield
 * "" and the backend builder decides what an absent file means (no CA / no
 * client cert). This is the per-service-with-certId-references landing (
 * sanctioned fallback); a true per-pool backend SSL_CTX cache is a documented
 * residual (Open Question 1).
 */
int
proxy_certid_resolve_backend(const char *certId,
                             char *ca_path_out,
                             char *client_cert_path_out,
                             char *client_key_path_out,
                             size_t out_sz)
{
  char dir_path[256];
  char fpath[512];

  if (!ca_path_out || !client_cert_path_out || !client_key_path_out || out_sz == 0)
    return -EINVAL;

  ca_path_out[0] = '\0';
  client_cert_path_out[0] = '\0';
  client_key_path_out[0] = '\0';

  // empty certId ⇒ no backend material (today's behaviour when paths were empty).
  if (!certId || certId[0] == '\0')
    return 0;
  if (strlen(certId) >= CERTID_MAX)
    return -EINVAL;

  proxy_certid_dir(certId, dir_path, sizeof(dir_path));

  snprintf(fpath, sizeof(fpath), "%s/%s", dir_path, "ca.crt");
  if (!access(fpath, F_OK))
    snprintf(ca_path_out, out_sz, "%s", fpath);

  snprintf(fpath, sizeof(fpath), "%s/%s", dir_path, "client.crt");
  if (!access(fpath, F_OK))
    snprintf(client_cert_path_out, out_sz, "%s", fpath);

  snprintf(fpath, sizeof(fpath), "%s/%s", dir_path, "client.key");
  if (!access(fpath, F_OK))
    snprintf(client_key_path_out, out_sz, "%s", fpath);

  return 0;
}
