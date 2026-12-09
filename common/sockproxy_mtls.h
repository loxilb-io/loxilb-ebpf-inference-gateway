/*
 * Copyright (c) 2024-2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */

#ifndef __SOCKPROXY_MTLS_H__
#define __SOCKPROXY_MTLS_H__

#ifdef HAVE_MTLS

#include <openssl/ssl.h>
#include "sockproxy.h"

/**
 * mtls_configure_frontend - Configure frontend (client-facing) mTLS
 * @ctx: SSL_CTX for frontend connections
 * @arg: Proxy configuration with mTLS settings
 * 
 * Configures client certificate verification based on proxy_arg_t settings.
 * Modes:
 *   0 (disabled): No client cert verification
 *   1 (optional): Accept connections with or without client cert
 *   2 (required): Reject connections without valid client cert
 *
 * Call it once, on a context no connection uses yet: handshakes read the
 * policy it stores without a lock. The context keeps a copy of the name
 * check, never @arg itself, so the caller may free @arg at any time.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mtls_configure_frontend(SSL_CTX *ctx, proxy_arg_t *arg);

/**
 * mtls_configure_backend - Configure backend (upstream) mTLS
 * @ctx: SSL_CTX for backend connections
 * @arg: Proxy configuration with mTLS settings
 * 
 * Configures:
 *   - Backend server certificate verification (if backend_verify_cert=1)
 *   - Client certificate presentation to backend (if paths specified)
 * 
 * Returns: 0 on success, negative error code on failure
 */
int mtls_configure_backend(SSL_CTX *ctx, proxy_arg_t *arg);

/**
 * mtls_backend_set_identity - name the endpoint a backend connection expects
 * @ssl: the connection's handle, before its handshake
 * @epip: the dialled IPv4 address, network byte order
 *
 * Sends the rule's server name as SNI when it has one. On a verifying context
 * the endpoint's certificate must then carry that name, or without one the
 * dialled address.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mtls_backend_set_identity(SSL *ssl, uint32_t epip);

/**
 * mtls_backend_installed - what a backend context built from @arg now is
 * @arg: the rule
 * @out: the policy and the identity of the certificate files behind it
 */
void mtls_backend_installed(const proxy_arg_t *arg, struct betls_installed *out);

/**
 * mtls_frontend_installed - what a frontend context built from @arg verifies
 * @arg: the rule
 * @out: the client certificate policy and the identity of the CA and CRL
 *       files behind it; all zero when the rule verifies no client
 *
 * Call it before the context is built: a file replaced in between is then
 * seen as a change the next time.
 */
void mtls_frontend_installed(const proxy_arg_t *arg, struct fetls_installed *out);

/**
 * mtls_match_cn_pattern - Match certificate CN against pattern
 * @cert: X509 certificate
 * @pattern: Pattern to match (supports wildcards like "*.example.com")
 * 
 * Returns: 1 if matches, 0 if not
 */
int mtls_match_cn_pattern(X509 *cert, const char *pattern);

/**
 * mtls_fe_policy_t - the client name check of a frontend context.
 *
 * Owned by the context: mtls_configure_frontend() stores a copy of the rule's
 * values in the context's ex_data at g_ssl_ctx_fe_policy_index, and OpenSSL
 * frees it with the context. A handshake that holds the context reads what
 * the context was built with, whatever happens to the rule afterwards.
 */
typedef struct {
    uint8_t require_client_cn;
    char    client_cn_pattern[256];
} mtls_fe_policy_t;

/**
 * g_ssl_ctx_fe_policy_index - SSL_CTX ex_data index of a frontend context's
 * mtls_fe_policy_t. Read by the verify, SNI and post-handshake CN checks.
 */
extern int g_ssl_ctx_fe_policy_index;

/**
 * mtls_ssl_conn_state_t - Per-SSL-connection mTLS configuration snapshot.
 *
 * This struct is allocated in sni_servername_callback() as an OWNED copy of the
 * listener context's mtls_fe_policy_t, which mtls_client_verify_callback() needs.
 *
 * Motivation: the SNI callback calls SSL_set_SSL_CTX() to swap in a per-hostname
 * SSL_CTX. That new SSL_CTX has no policy in its ex_data (it is stored on the
 * listener's SSL_CTX). The connection owns a copy of the CN policy
 * and a reference to the listener verification store. Both survive context
 * switches and repeated SNI callbacks. SSL_free() invokes the registered
 * cleanup callback for g_ssl_proxy_arg_index.
 *
 * Lifecycle:
 *   alloc:  sni_servername_callback()    — on the first SNI context switch
 *   free:   mtls_ssl_conn_state_cleanup() — called by SSL_free()
 */
typedef struct {
    X509_STORE *verify_store;        /* owned reference to the listener CA and CRL store */
    uint8_t require_client_cn;       /* copy of mtls_fe_policy_t::require_client_cn */
    char    client_cn_pattern[256];  /* copy of mtls_fe_policy_t::client_cn_pattern */
} mtls_ssl_conn_state_t;

/**
 * g_ssl_proxy_arg_index - OpenSSL SSL-level ex_data index for
 *                         mtls_ssl_conn_state_t storage.
 *
 * Stores a per-connection OWNED snapshot (mtls_ssl_conn_state_t) that is
 * allocated in sni_servername_callback() and freed automatically by the
 * mtls_ssl_conn_state_cleanup() callback when the SSL connection is destroyed.
 *
 * This is the production-safe replacement for storing the raw proxy_arg_t*,
 * which would be a use-after-free hazard when the rule is deleted while a
 * TLS handshake is still in progress.
 */
extern int g_ssl_proxy_arg_index;

#endif /* HAVE_MTLS */

#endif /* __SOCKPROXY_MTLS_H__ */
