/* SPDX-License-Identifier: (GPL-2.0-or-later OR BSD-2-Clause) */
/*
 * Where a client read stands in its HTTP/1.1 request.
 *
 * The relay path hands the gateway one socket read at a time. Whether such a
 * read is a request's header block cannot be told from its bytes: a body may
 * carry a blank line, and the last chunk of a chunked body is one. So the
 * question is answered by the request framer, which has seen every byte of
 * the connection in order, and kept here per connection:
 *
 *   creq_block_read_begin()  before a read is fed to the framer
 *   creq_block_msg_begin()   the framer saw a request's first byte
 *   creq_block_hdrs_done()   the framer saw the end of a header block
 *   creq_block_msg_done()    the framer saw a request's last byte
 *   creq_block_read_end()    after the read was fed; ok = the framer took it
 *
 * After read_end, hdr_block is 1 only when the read began at a request's
 * first byte and that request's header block ends inside it. A read that
 * began inside a request (the rest of a header block, body bytes), and a
 * read the framer refused, read 0. A caller that rewrites header lines acts
 * on a read only when hdr_block is 1, and then on the read's first header
 * block only: that is once per request and never on body bytes.
 *
 * The same state decides when the routing parser may run
 * (creq_block_route_gate): it is handed a request's head only whole, never
 * part of one, and never a read the framer refused.
 *
 *   creq_block_buf_start()   a read landed at the buffer's first byte
 *   creq_block_rebase()      the buffer was shifted to start where the
 *                            framer ended a request in this read
 *
 * Header-only and free of gateway types so the unit test drives it with the
 * real framer.
 */
#ifndef __SOCKPROXY_CREQ_BLOCK_H__
#define __SOCKPROXY_CREQ_BLOCK_H__

#include <stdint.h>

#include "llhttp.h"

typedef struct creq_block {
  uint8_t open;       /* a request's first byte has been framed and its last has not */
  uint8_t at_start;   /* the read being framed began between two requests */
  uint8_t rd_hdrs;    /* the first request begun in this read ended its header block in it */
  uint8_t rd_msgs;    /* requests begun in this read */
  uint8_t hdr_block;  /* the answer for the read last framed */
  uint8_t in_head;    /* a request's first byte has been framed and its head's end has not */
  uint8_t refused;    /* the framer refused the read last framed */
  uint8_t buf_start;  /* the buffer's first byte began between two requests */
  uint8_t rd_done;    /* requests ended in this read */
} creq_block_t;

/* What the parse phase does with the buffer after a read was framed. */
enum {
  CREQ_ROUTE_PARSE = 0,  /* feed the routing parser from where it stopped */
  CREQ_ROUTE_WAIT,       /* a head is unfinished: read on, parse nothing */
  CREQ_ROUTE_REFUSED,    /* the parse-error path, the routing parser not run */
};
#define CREQ_BLOCK_ROUTE_GATE 1

static inline void
creq_block_reset(creq_block_t *b)
{
  b->open = 0;
  b->at_start = 0;
  b->rd_hdrs = 0;
  b->rd_msgs = 0;
  b->hdr_block = 0;
  b->in_head = 0;
  b->refused = 0;
  b->buf_start = 0;
  b->rd_done = 0;
}

static inline void
creq_block_read_begin(creq_block_t *b)
{
  b->at_start = !b->open;
  b->rd_hdrs = 0;
  b->rd_msgs = 0;
  b->rd_done = 0;
  b->hdr_block = 0;
  b->refused = 0;
}

static inline void
creq_block_msg_begin(creq_block_t *b)
{
  b->open = 1;
  b->in_head = 1;
  if (b->rd_msgs < UINT8_MAX)
    b->rd_msgs++;
}

static inline void
creq_block_hdrs_done(creq_block_t *b)
{
  b->in_head = 0;
  /* Only the header block that opens the read counts: a second request in
   * the same read has its header block somewhere after the first one's
   * body, where no caller looks. */
  if (b->at_start && b->rd_msgs == 1)
    b->rd_hdrs = 1;
}

static inline void
creq_block_msg_done(creq_block_t *b)
{
  b->open = 0;
  b->in_head = 0;
  if (b->rd_done < UINT8_MAX)
    b->rd_done++;
}

static inline void
creq_block_read_end(creq_block_t *b, int ok)
{
  if (!ok) {
    /* Not a request the framer can follow: nothing in it is a header block,
     * and the framer starts over on the next read. */
    creq_block_reset(b);
    b->refused = 1;
    return;
  }
  b->hdr_block = (uint8_t)(b->at_start && b->rd_hdrs);
}

/* After read_begin, for a read that lands at the buffer's first byte: the
 * buffer starts where this read starts. Kept until the buffer is rewound,
 * whatever later reads append. */
static inline void
creq_block_buf_start(creq_block_t *b)
{
  b->buf_start = b->at_start;
}

/* After read_end, when the bytes past a streamed request's end were moved to
 * the buffer's first byte. They begin between two requests if the framer
 * began a request in this read or stands between two: a read that only
 * continued a request it had not ended cannot hold the start of another. */
static inline void
creq_block_rebase(creq_block_t *b)
{
  b->buf_start = (uint8_t)(b->rd_msgs > 0 || !b->open);
}

/* The gate before the routing parser, asked after every client read the
 * parse phase takes. `fresh`: the routing parser would begin a request at
 * the buffer's first byte (nothing of the buffer parsed, and it stands
 * between two requests).
 *
 *   - a read the framer refused takes the parse-error path, unparsed;
 *   - a parse that would begin at a buffer whose first byte did not begin
 *     between two requests does too: the routing parser would read part of
 *     a head as a head of its own;
 *   - while the framer is inside a head it has not seen end, nothing is
 *     parsed: the head is parsed once, whole, when it has ended;
 *   - otherwise the routing parser is fed. */
static inline int
creq_block_route_gate(const creq_block_t *b, int fresh)
{
  if (b->refused)
    return CREQ_ROUTE_REFUSED;
  if (fresh && !b->buf_start)
    return CREQ_ROUTE_REFUSED;
  if (b->in_head)
    return CREQ_ROUTE_WAIT;
  return CREQ_ROUTE_PARSE;
}

/* What the read loop does with a client read, from the framer's verdict on
 * it (creq_feed). A read the framer refuses is a request the gateway cannot
 * frame; relaying it would hand the backend bytes no rule, policy or header
 * edit of the gateway has seen, so it is refused before any of it is
 * relayed. Two streams keep the raw relay: a connection switched by a 101
 * (the framer is paused and does not frame the read), and a stream that was
 * not HTTP from its first byte - no request framed on the connection and no
 * method at its start - unless the listener carries an L7 policy, whose
 * every request has to be checked; there it is closed.
 *
 *   err             the framer's verdict on the read
 *   framed          the connection has framed a request, this read included
 *   not_http        the stream was already relayed as not HTTP
 *   policy_listener the listener carries an L7 policy */
#define CREQ_RELAY  0  /* relay the read */
#define CREQ_REFUSE 1  /* a request that cannot be framed: 400 and the close */
#define CREQ_CLOSE  2  /* not HTTP on a listener with an L7 policy: close, write nothing */

static inline int
creq_framing_verdict(int err, int framed, int not_http, int policy_listener)
{
  if (not_http)  /* a policy attached since the stream began closes it too */
    return policy_listener ? CREQ_CLOSE : CREQ_RELAY;
  switch (err) {
  case HPE_OK:
  case HPE_PAUSED:
  case HPE_PAUSED_UPGRADE:
  case HPE_PAUSED_H2_UPGRADE:
    return CREQ_RELAY;
  default:
    break;
  }
  if (err == HPE_INVALID_METHOD && !framed)
    return policy_listener ? CREQ_CLOSE : CREQ_RELAY;
  return CREQ_REFUSE;
}

/* The header clock while the gate waits. The routing parser has not begun
 * the head the framer is in, so the clock follows the framer's head: after
 * the gate, the clock starts now when the gate waits on a head that has no
 * clock yet, or on one that began in this read (the head before it ended in
 * this read, on its own clock). */
static inline int
creq_block_clock_restart(const creq_block_t *b, int gate, int armed)
{
  return gate == CREQ_ROUTE_WAIT && b->in_head && (!armed || b->rd_msgs > 0);
}

/* A request the framer has completed waits undispatched while the gate waits
 * on the head behind it. creq_block_held_since(): after the gate, the time it
 * has waited from (0: nothing waits); creq_block_held_expired(): it has waited
 * longer than twice the header deadline (whole seconds, as the clock). */
static inline int64_t
creq_block_held_since(const creq_block_t *b, int gate, int64_t since, int64_t now)
{
  if (gate != CREQ_ROUTE_WAIT)
    return 0;
  return since ? since : (b->rd_done ? now : 0);
}

static inline int
creq_block_held_expired(int64_t since, int64_t now, int64_t deadline_s)
{
  return since && deadline_s > 0 && now - since > 2 * deadline_s;
}

#endif /* __SOCKPROXY_CREQ_BLOCK_H__ */
