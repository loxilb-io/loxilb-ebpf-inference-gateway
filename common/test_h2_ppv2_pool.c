/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_h2_ppv2_pool.c - the PROXY protocol v2 header a backend connection
 * gets is the setting of the pool it is dialled for.
 *
 * The setting belongs to the rule, so it is kept on the rule's pool, not on
 * the listener the rule shares:
 *   - two pools on one listener, one with the setting and one without: a
 *     connection for the first gets the 28-byte header, one for the second
 *     gets none;
 *   - a pool a client still holds after its rule is replaced on the listener
 *     (taken out, another pool put in): a connection dialled for it later
 *     still gets the held pool's setting, not the new rule's.
 *
 * This drives the REAL proxy_h2_forward_to_backend over a REAL gateway
 * session (the shared HTTP/2 fixture, test_h2_fixture.h); the fake backend
 * connect records the header length it is given. The fixture's client end is
 * a socketpair, and the gateway builds the header from the client socket's
 * IPv4 addresses, so this test (and only this one) wraps getpeername and
 * getsockname to answer an IPv4 client and VIP for that one socket.
 *
 * Build: make test_h2ppv2 (ASan + UBSan, the gateway object included).
 */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "test_h2_fixture.h"

int __real_getpeername(int fd, struct sockaddr *a, socklen_t *l);
int __real_getsockname(int fd, struct sockaddr *a, socklen_t *l);

static int
fx_v4(struct sockaddr *a, socklen_t *l, const char *ip, uint16_t port)
{
  struct sockaddr_in in;

  memset(&in, 0, sizeof(in));
  in.sin_family = AF_INET;
  in.sin_port = htons(port);
  inet_pton(AF_INET, ip, &in.sin_addr);
  if (*l < (socklen_t)sizeof(in))
    return -1;
  memcpy(a, &in, sizeof(in));
  *l = sizeof(in);
  return 0;
}

int
__wrap_getpeername(int fd, struct sockaddr *a, socklen_t *l)
{
  if (h2fx_pfe && fd == h2fx_pfe->fd)
    return fx_v4(a, l, "192.0.2.10", 40000);   /* the client */
  return __real_getpeername(fd, a, l);
}

int
__wrap_getsockname(int fd, struct sockaddr *a, socklen_t *l)
{
  if (h2fx_pfe && fd == h2fx_pfe->fd)
    return fx_v4(a, l, "192.0.2.1", 443);      /* the VIP it dialled */
  return __real_getsockname(fd, a, l);
}

/* The header builder is a link stand-in for the other fixture tests (it
 * aborts when reached); here it builds a header of the real length, so the
 * fake connect sees 28 bytes whenever the gateway asks for one. */
int
proxy_build_ppv2_v4(uint8_t *buf, size_t bufsz, uint32_t sip, uint16_t sport,
                    uint32_t dip, uint16_t dport)
{
  static const uint8_t sig[12] = { 0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d,
                                   0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a };

  (void)sip; (void)sport; (void)dip; (void)dport;
  if (bufsz < 28)
    return 0;
  memset(buf, 0, 28);
  memcpy(buf, sig, sizeof(sig));
  return 28;
}

static void
dialled(proxy_epval_t *pool, int want_len, const char *what)
{
  proxy_h2_stream_t *st;
  int32_t id;
  int n = h2fx_n_be;

  h2fx_lpm = pool;
  id = h2fx_submit("", NULL, 0);
  h2fx_to_gateway();
  st = h2fx_stream(id);
  CHECK(st && st->headers_complete, "%s: the request is complete on stream %d", what, id);
  if (!st)
    return;
  proxy_h2_forward_to_backend(h2fx_pfe, st);
  h2fx_deliver();
  CHECK(h2fx_n_be == n + 1, "%s: one new backend connection (got %d)", what, h2fx_n_be - n);
  if (h2fx_n_be != n + 1)
    return;
  CHECK(h2fx_be[n].pp2len == want_len, "%s: header length %d (got %d)", what, want_len,
        h2fx_be[n].pp2len);
}

int
main(void)
{
  proxy_epval_t *on, *off, *held, *next;

  h2fx_init();

  /* Two rules on one listener that differ. */
  on = h2fx_pool("on.example|/|", 1);
  on->ppv2 = 1;
  off = h2fx_pool("off.example|/|", 1);
  off->ppv2 = 0;
  dialled(on, 28, "two pools on one listener, the one with the setting");
  dialled(off, 0, "two pools on one listener, the one without");

  /* A held pool across a replace of its rule: the client keeps a reference,
   * the pool is taken out and the new rule's pool put in. */
  held = h2fx_pool("held.example|/|", 1);
  held->ppv2 = 1;
  sp_pool_get(held);
  h2fx_pool_unlink(held);
  next = h2fx_pool("held.example|/|", 1);
  next->ppv2 = 0;
  dialled(held, 28, "the held pool after its rule was replaced keeps its setting");
  dialled(next, 0, "the new rule's pool has its own setting");

  h2fx_fini();
  sp_pool_put(held);
  for (int i = 0; i < 16 && sp_qsbr_pending(); i++)
    sp_qsbr_run_ready();
  return h2fx_result();
}
