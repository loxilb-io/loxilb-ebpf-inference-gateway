/* SPDX-License-Identifier: (GPL-2.0-or-later OR BSD-2-Clause) */
/*
 * sockproxy_fwd_for.h - a rule's X-Forwarded-For, X-Forwarded-Proto and
 * X-Forwarded-Host on HTTP/1.1.
 *
 * A rule with forwarded_for set owns the three names. Every request it takes
 * leaves with X-Forwarded-For naming the client socket's peer,
 * X-Forwarded-Proto naming the scheme the client used, and X-Forwarded-Host
 * repeating the request's own Host. Whatever the client sent under those
 * names is removed, every line of it.
 *
 * The parse phase hands over a buffer that begins at a request's first byte
 * and in which every request head is whole: the request framer holds a
 * completed request behind a head that has not ended yet
 * (sockproxy_creq_block.h). The buffer may hold more than one request, since
 * a client may pipeline and the gateway forwards the buffer as it stands. So
 * every head in it is rewritten, not only the first. The heads are found by
 * walking the buffer with a parser of its own, set up as the routing parser
 * is: the same bytes end each request at the same place.
 *
 * Removing only shrinks a head. Writing needs room in the buffer. When a
 * head has no room for all three lines, none of them is written: it leaves
 * with the names removed, never with the client's values.
 *
 * Header-only and free of gateway types, so test_fwd_for.c drives it with
 * the real llhttp. The includer provides log_error, and includes
 * sockproxy_l7hdr_guard.h and sockproxy_h1_hdr.h before this file.
 */
#ifndef __SOCKPROXY_FWD_FOR_H__
#define __SOCKPROXY_FWD_FOR_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "llhttp.h"

/* Requests one buffer may hold. More is refused (-1), not half rewritten. */
#define SP_FWD_FOR_MAX_REQS 64
/* The longest Host value repeated as X-Forwarded-Host. A longer one is not
 * repeated: the request leaves without X-Forwarded-Host. */
#define SP_FWD_FOR_HOST_MAX 255

#define SP_FWD_FOR_XFF  "X-Forwarded-For"
#define SP_FWD_FOR_XFP  "X-Forwarded-Proto"
#define SP_FWD_FOR_XFH  "X-Forwarded-Host"

typedef struct sp_fwd_for_vals {
  const char *peer;   /* the client socket's peer address; NULL: not known, not written */
  const char *proto;  /* "http" or "https" */
} sp_fwd_for_vals_t;

/* The value of the head's one Host line, without the whitespace around it.
 * head[0, hlen) is the head through the CRLF that ends its last field line.
 * 1 when the head has exactly one Host line and its value fits out;
 * 0 otherwise (no Host, two of them, or one too long). */
static inline int
sp_fwd_for_host(const uint8_t *head, size_t hlen, char *out, size_t outsz)
{
  const uint8_t *line, *end = head + hlen;
  const uint8_t *val = NULL, *vend = NULL;
  int found = 0;

  line = memmem(head, hlen, "\r\n", 2);   /* past the request line */
  while (line && line + 2 < end) {
    const uint8_t *fld = line + 2;
    const uint8_t *eol = memmem(fld, (size_t)(end - fld), "\r\n", 2);

    if (!eol)
      break;
    if ((size_t)(eol - fld) > 4 && strncasecmp((const char *)fld, "Host", 4) == 0 &&
        fld[4] == ':') {
      if (++found > 1)
        return 0;
      val = fld + 5;
      vend = eol;
    }
    line = eol;
  }
  if (found != 1)
    return 0;
  while (val < vend && (*val == ' ' || *val == '\t'))
    val++;
  while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t'))
    vend--;
  if (vend == val || (size_t)(vend - val) >= outsz ||
      (size_t)(vend - val) > SP_FWD_FOR_HOST_MAX)
    return 0;
  memcpy(out, val, (size_t)(vend - val));
  out[vend - val] = '\0';
  return 1;
}

/* "<name>: <value>\r\n" */
static inline size_t
sp_fwd_for_line_len(const char *name, const char *value)
{
  return strlen(name) + 2 + strlen(value) + 2;
}

/* Rewrites the head of the request that begins at buf[off]. The CR and LF a
 * client may send between two requests are passed over, as the parser passes
 * over them. 0: the lines were written; 1: the client's lines were removed
 * and no room was left to write the gateway's; -1: no whole head at off, and
 * the buffer must not leave. *len follows every byte removed or written. */
static inline int
sp_fwd_for_head(uint8_t *buf, size_t *len, size_t bufsize, size_t off,
                const sp_fwd_for_vals_t *v)
{
  char host[SP_FWD_FOR_HOST_MAX + 1];
  uint8_t *m, *hend;
  size_t mlen, need;
  int has_host, ok;

  while (off < *len && (buf[off] == '\r' || buf[off] == '\n'))
    off++;
  if (off == *len)
    return 0;   /* only the CRLF a client may send after a request */
  m = buf + off;
  mlen = *len - off;
  hend = memmem(m, mlen, "\r\n\r\n", 4);
  if (!hend)
    return -1;
  has_host = sp_fwd_for_host(m, (size_t)(hend - m) + 2, host, sizeof(host));

  ok = l7h1_strip_header(m, &mlen, SP_FWD_FOR_XFF) != NULL &&
       l7h1_strip_header(m, &mlen, SP_FWD_FOR_XFP) != NULL &&
       l7h1_strip_header(m, &mlen, SP_FWD_FOR_XFH) != NULL;
  *len = off + mlen;
  if (!ok)
    return -1;

  need = sp_fwd_for_line_len(SP_FWD_FOR_XFP, v->proto);
  if (v->peer)
    need += sp_fwd_for_line_len(SP_FWD_FOR_XFF, v->peer);
  if (has_host)
    need += sp_fwd_for_line_len(SP_FWD_FOR_XFH, host);
  /* l7h1_splice_header writes while *len + line < bufsize */
  if (off >= bufsize || mlen + need >= bufsize - off)
    return 1;

  if (v->peer &&
      l7h1_splice_header(m, &mlen, bufsize - off, SP_FWD_FOR_XFF, v->peer) != 0)
    ok = 0;
  if (l7h1_splice_header(m, &mlen, bufsize - off, SP_FWD_FOR_XFP, v->proto) != 0)
    ok = 0;
  if (has_host &&
      l7h1_splice_header(m, &mlen, bufsize - off, SP_FWD_FOR_XFH, host) != 0)
    ok = 0;
  *len = off + mlen;
  return ok ? 0 : 1;
}

static __attribute__((unused)) int
sp_fwd_for_msg_done(llhttp_t *p)
{
  (void)p;
  return HPE_PAUSED;   /* stop at each request's end, to note where the next begins */
}

/* Where each request in buf[0, len) begins; the first begins at 0. Set up as
 * the routing parser is, upgrade included: the routing parser resumes after
 * an upgrade request, so the bytes after one are read as requests here too.
 * The number of requests, or -1 when the bytes do not parse as requests or
 * hold more than max. The last request need not end inside the buffer. */
static inline int
sp_fwd_for_starts(const uint8_t *buf, size_t len, size_t *starts, int max)
{
  llhttp_settings_t st;
  llhttp_t p;
  size_t pos = 0;
  int n = 0, rounds = 0;

  if (max < 1)
    return -1;
  llhttp_settings_init(&st);
  st.on_message_complete = sp_fwd_for_msg_done;
  llhttp_init(&p, HTTP_REQUEST, &st);
  starts[n++] = 0;
  while (pos < len) {
    enum llhttp_errno e = llhttp_execute(&p, (const char *)buf + pos, len - pos);
    const char *at;
    size_t end;

    if (e == HPE_OK)
      break;
    if ((e != HPE_PAUSED && e != HPE_PAUSED_UPGRADE) || ++rounds > 4 * max)
      return -1;
    at = llhttp_get_error_pos(&p);
    if (!at || at < (const char *)buf + pos || at > (const char *)buf + len)
      return -1;
    end = (size_t)(at - (const char *)buf);
    if (e == HPE_PAUSED) {
      llhttp_resume(&p);
      if (end < len) {
        if (n == max)
          return -1;
        starts[n++] = end;
      }
    } else {
      llhttp_resume_after_upgrade(&p);
    }
    pos = end;
  }
  return n;
}

/* Where a request already begun ends in buf[0, len). `framer` is the parser
 * that framed every byte before buf and stands inside that request's body.
 * A copy of it is run over buf with settings that stop at the request's end
 * and call nothing else; the framer itself is not touched. 1 with *taken the
 * request's last byte + 1, 0 with *taken = len when the request goes on past
 * buf, -1 when the bytes do not parse as the rest of the request. */
static inline int
sp_fwd_for_cont_len(const llhttp_t *framer, const uint8_t *buf, size_t len,
                    size_t *taken)
{
  llhttp_settings_t st;
  llhttp_t p;
  enum llhttp_errno e;
  const char *at;

  if (!framer || !buf || !taken)
    return -1;
  llhttp_settings_init(&st);
  st.on_message_complete = sp_fwd_for_msg_done;
  p = *framer;
  p.settings = &st;
  p.data = NULL;
  e = llhttp_execute(&p, (const char *)buf, len);
  if (e == HPE_OK) {
    *taken = len;
    return 0;
  }
  if (e != HPE_PAUSED)
    return -1;
  at = llhttp_get_error_pos(&p);
  if (!at || at < (const char *)buf || at > (const char *)buf + len)
    return -1;
  *taken = (size_t)(at - (const char *)buf);
  return 1;
}

/* Rewrites every request head in buf[0, *len), which begins at a request's
 * first byte (sp_fwd_for_head). The number of heads left with the names
 * removed and nothing written for want of room, or -1 when a head could not
 * be found: the buffer must not leave. The heads are rewritten from the
 * last: a rewrite moves only the bytes after it. */
static inline int
sp_fwd_for_rewrite(uint8_t *buf, size_t *len, size_t bufsize,
                   const sp_fwd_for_vals_t *v)
{
  size_t starts[SP_FWD_FOR_MAX_REQS];
  int n, i, no_room = 0;

  if (!buf || !len || !v || !v->proto || *len == 0 || *len > bufsize)
    return -1;
  n = sp_fwd_for_starts(buf, *len, starts, SP_FWD_FOR_MAX_REQS);
  if (n < 0)
    return -1;
  for (i = n - 1; i >= 0; i--) {
    int r = sp_fwd_for_head(buf, len, bufsize, starts[i], v);

    if (r < 0)
      return -1;
    no_room += r;
  }
  return no_room;
}

/* Whether an HTTP/2 field name is one of the three (HTTP/2 names are lower
 * case; the comparison does not depend on it). */
static inline int
sp_fwd_for_h2_owned(const uint8_t *name, size_t namelen)
{
  static const char *const owned[] = { "x-forwarded-for", "x-forwarded-proto",
                                       "x-forwarded-host" };
  for (size_t i = 0; i < sizeof(owned) / sizeof(owned[0]); i++)
    if (namelen == strlen(owned[i]) &&
        strncasecmp((const char *)name, owned[i], namelen) == 0)
      return 1;
  return 0;
}

#endif /* __SOCKPROXY_FWD_FOR_H__ */
