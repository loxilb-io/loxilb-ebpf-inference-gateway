/* SPDX-License-Identifier: BSD-3-Clause
 *
 * sockproxy_fetls_state.h - the client certificate policy a listener has
 * installed.
 *
 * A listener's frontend context is built once and verifies every client
 * that connects. The files it read can be replaced under the same path: a
 * CA kept under a certificate ID is rewritten in place when the ID is
 * updated. So the listener remembers what its context was built from,
 * including the identity of those files, and builds a new context only when
 * that differs.
 *
 * Standalone (no OpenSSL, no sockproxy.h).
 */
#ifndef __SOCKPROXY_FETLS_STATE_H__
#define __SOCKPROXY_FETLS_STATE_H__

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sockproxy_betls_state.h"  /* struct betls_fp, betls_fp_stat */

#define FETLS_FP_CA  0
#define FETLS_FP_CRL 1

/* All zero: the context verifies no client certificate. */
struct fetls_installed {
  uint8_t mode;                 /* 1 optional, 2 required */
  uint8_t require_cn;           /* the client's name is checked against cn_pattern */
  char cn_pattern[256];
  char ca_path[256];
  /* The revocation list the context reads: the one the rule names, or else
   * crl.pem beside the CA. fp[FETLS_FP_CRL] is all zero when there is none. */
  char crl_path[512];
  struct betls_fp fp[2];
};

/* Fill *out from what a context built with these arguments reads now. The
 * revocation list beside the CA is named as mtls_derive_crl_path names it,
 * whether or not the file is there: one that appears later is a change. */
static inline void
fetls_installed_from(uint8_t mode, uint8_t require_cn, const char *cn_pattern,
                     const char *ca_path, const char *crl_path,
                     struct fetls_installed *out)
{
  memset(out, 0, sizeof(*out));
  if (mode == 0) {
    return;
  }
  out->mode = mode;
  out->require_cn = require_cn ? 1 : 0;
  if (out->require_cn && cn_pattern) {
    snprintf(out->cn_pattern, sizeof(out->cn_pattern), "%s", cn_pattern);
  }
  if (ca_path) {
    snprintf(out->ca_path, sizeof(out->ca_path), "%s", ca_path);
  }
  if (crl_path && crl_path[0] != '\0') {
    snprintf(out->crl_path, sizeof(out->crl_path), "%s", crl_path);
  } else if (out->ca_path[0] != '\0') {
    const char *slash = strrchr(out->ca_path, '/');
    int dir_len = slash ? (int)(slash - out->ca_path) : 0;

    if (dir_len > 0) {
      snprintf(out->crl_path, sizeof(out->crl_path), "%.*s/crl.pem", dir_len, out->ca_path);
    } else {
      snprintf(out->crl_path, sizeof(out->crl_path), "crl.pem");
    }
  }
  betls_fp_stat(out->ca_path, &out->fp[FETLS_FP_CA]);
  betls_fp_stat(out->crl_path, &out->fp[FETLS_FP_CRL]);
}

/* 1 when a context built from b would verify clients as the one built from a. */
static inline int
fetls_installed_same(const struct fetls_installed *a, const struct fetls_installed *b)
{
  return a->mode == b->mode &&
         a->require_cn == b->require_cn &&
         strncmp(a->cn_pattern, b->cn_pattern, sizeof(a->cn_pattern)) == 0 &&
         strncmp(a->ca_path, b->ca_path, sizeof(a->ca_path)) == 0 &&
         strncmp(a->crl_path, b->crl_path, sizeof(a->crl_path)) == 0 &&
         memcmp(a->fp, b->fp, sizeof(a->fp)) == 0;
}

#endif /* __SOCKPROXY_FETLS_STATE_H__ */
