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

#ifndef __SOCKPROXY_SSL_H__
#define __SOCKPROXY_SSL_H__

#include "sockproxy.h"
#include <openssl/ssl.h>

/* SSL path / size constants */
#define PROXY_SSL_FNAME_SZ 128
#ifndef PROXY_SSL_CERT_DIR     /* a unit test builds with a directory of its own */
#define PROXY_SSL_CERT_DIR "/opt/loxilb/cert"
#endif
#define PROXY_SSL_CA_DIR   "/etc/ssl/certs"

/* managed dir for certId-referenced TLS material.
 * Each certId lives under PROXY_SSL_CERTID_DIR/<certId>/ holding the PEM material
 * persisted by the Go REST handler : server.crt + server.key for frontend
 * certs; ca.crt + client.crt + client.key for backend re-encryption. The
 * Go handler owns dir creation with restrictive perms (0700 dir / 0600 keys,
 *); the C side only reads. */
#ifndef PROXY_SSL_CERTID_DIR   /* a unit test builds with a directory of its own */
#define PROXY_SSL_CERTID_DIR "/etc/loxilb/certs"
#endif

/* SSL context initialization / configuration */
/* @arg drives version-range + cipher pinning; pass NULL
 * for the legacy default-CTX path (today's hardcoded TLS1.2..1.3 + ciphers). */
SSL_CTX *proxy_server_ssl_ctx_init(const proxy_arg_t *arg);
int proxy_ssl_cfg_opts(SSL_CTX *ctx, const char *site_path, int mtls_en);
SSL_CTX *proxy_client_ssl_ctx_init(proxy_arg_t *arg);
int proxy_ssl_cfg_modes(SSL_CTX *ctx);
/* The certificate of a listener's own context: the rule's host directory when
 * its server.crt is a regular file, else the default directory when its
 * server.crt is one, else none: such a listener serves only the names of the
 * SNI store. A server.crt that is there and cannot be loaded, or whose key
 * cannot, is an error. Returns 0, or a negative errno. */
int proxy_ssl_cfg_listener(SSL_CTX *ctx, const char *site_path);

/* TLS callbacks (used as function pointer arguments in proxy_add_entry) */
int alpn_select_callback(SSL *ssl,
                          const unsigned char **out,
                          unsigned char *outlen,
                          const unsigned char *in,
                          unsigned int inlen,
                          void *arg);
int sni_servername_callback(SSL *ssl, int *ad, void *arg);

/* Hostname-based SSL context lookup (returns void* to avoid SSL_CTX exposure) */
void *proxy_get_ssl_ctx_for_hostname(const char *hostname);

/* SNI certificate management. A name a certId holds is not removed here:
 * proxy_remove_sni_certificate returns -EBUSY and leaves it. */
int proxy_add_sni_certificate(const char *hostname, const char *cert_path);
int proxy_remove_sni_certificate(const char *hostname);
/* The owner of a store entry: the certId that holds the name, or "" for a
 * name registered here. Returns 0, -ENOENT when the store has no such entry. */
int proxy_sni_certificate_owner(const char *hostname, char *owner, size_t owner_sz);
int proxy_list_sni_certificates(void (*callback)(const char *hostname, void *data),
                                void *user_data);
int proxy_list_sni_certificates_with_path(void (*callback)(const char *hostname,
                                                            const char *cert_path,
                                                            void *data),
                                           void *user_data);

/* =========================================================================
 * (..13): certId registry — management handle layered
 * OVER the hostname-keyed SNI store. The CGO layer drives these after
 * persisting the inline-PEM upload to PROXY_SSL_CERTID_DIR/<certId>/. Selection
 * at handshake stays by hostname (the SNI callback is unchanged); certId is
 * purely the upload/rotate/delete handle.
 * ========================================================================= */

/* The names of a certId are entries of the SNI store that it owns. A call
 * that would take a name another owner holds changes nothing and returns
 * -EBUSY; `conflicts` then holds a line "<name>\t<owner certId>\n" for each
 * such name that fits (the owner is empty for a name the SNI API registered).
 *
 * Results common to the calls below:
 *   -EINVAL  the certId or a name is not valid, or the leaf names no host
 *   -E2BIG   more than CERTID_MAX_HOSTNAMES names
 *   -EBUSY   a name is held by another owner (see above)
 *   -EIO     the material in the managed dir cannot be read or loaded
 *   -ENOMEM
 */

/* proxy_register_cert_names - Register a certId whose material is in its
 * managed dir (server.crt, server.key).
 * @names: the names it serves, one a line; NULL or "" reads them from the
 *         leaf's SAN-DNS entries (its CN when there are none). A "*." name
 *         given here stands for one label or more, one read from the leaf for
 *         exactly one.
 * @skip_taken: 0 registers all the names or none. 1 is the start-up path: it
 *         registers the names that are free and lists the others in
 *         `conflicts` (an earlier certId keeps a name both would serve), and a
 *         leaf that lists more than CERTID_MAX_HOSTNAMES names gives its first
 *         CERTID_MAX_HOSTNAMES and is not refused.
 * Returns: the number of names registered, -EEXIST when the certId is
 * registered already, or a result above. */
int proxy_register_cert_names(const char *certId, const char *names, int skip_taken,
                              char *conflicts, size_t conflicts_sz);

/* proxy_rotate_cert_names - Put the material now in the managed dir in place
 * for a registered certId, and set its names.
 * @names: the new set of names, one a line: names kept get the new
 *         certificate, names added are registered, names left out are removed,
 *         all in one step. NULL or "" keeps the set of a certId whose names
 *         were given, and reads the new leaf again for one whose names came
 *         from its leaf.
 * Connections in a handshake or open keep the certificate they began with.
 * Returns: 0, -ENOENT when the certId is not registered, or a result above. */
int proxy_rotate_cert_names(const char *certId, const char *names,
                            char *conflicts, size_t conflicts_sz);

/* proxy_cert_names - The names a certId holds now, one a line, into `out`.
 * @given: set to 1 when its names came with a request, 0 when from its leaf.
 * Returns: the number of names, -ENOENT when the certId is not registered,
 * -ENOSPC when they do not fit. */
int proxy_cert_names(const char *certId, char *out, size_t out_sz, int *given);

/* proxy_register_cert, proxy_rotate_cert - the calls above with no names and
 * no report: the names are the leaf's. */
int proxy_register_cert(const char *certId);
int proxy_rotate_cert(const char *certId);

/* proxy_delete_cert - Remove a certId and the names it holds. A name another
 * owner holds is not touched.
 * Returns: 0 on success, -ENOENT when the certId is not registered. */
int proxy_delete_cert(const char *certId);

/* proxy_certid_resolve_backend -: resolve a backend certId into
 * the managed-dir CA / client-cert / client-key paths for the backend SSL_CTX
 * builder. Writes ca.crt / client.crt / client.key under
 * PROXY_SSL_CERTID_DIR/<certId>/ into the caller buffers (each >= 512 bytes).
 * A path is left empty ("") when its file is absent. certId == NULL/empty ⇒ all
 * outputs empty (today's "no backend material" behaviour).
 * Returns: 0 on success (even when files absent), negative errno on bad args. */
int proxy_certid_resolve_backend(const char *certId,
                                 char *ca_path_out,
                                 char *client_cert_path_out,
                                 char *client_key_path_out,
                                 size_t out_sz);

#endif /* __SOCKPROXY_SSL_H__ */
