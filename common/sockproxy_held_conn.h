/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 *
 * sockproxy_held_conn.h - an HTTP/1.1 client connection that outlives the
 * pool it was routed to.
 *
 * Deleting a rule takes its pool out of the listener's table, and a replace
 * that re-creates the pool does the same to the old one, but the client
 * connections stay, and for SP_HELD_EMPTY_MS the listening socket does too.
 * A connection keeps a reference to the pool it
 * was routed to (pfe->epv) and its backend leg to that pool's endpoint. Its
 * next request used to ride that leg: it reached the deleted rule's endpoint,
 * past any gate the listener now has.
 *
 * The rules here decide what such a connection does, and nothing else, so
 * they can be driven without a connection (test_held_conn.c):
 *
 *   sp_held_boundary()   at a client read, for a connection with a backend leg
 *   sp_held_end_due()    whether a connection marked to end has been answered
 *   sp_held_conn_idle()  whether a connection counts as idle for the 1 Hz pass
 *   sp_held_idle_close() whether the 1 Hz pass ends an idle connection
 *   sp_held_listener_close() whether the 1 Hz pass closes the listening socket
 *
 * Two guards keep a request off the old leg, each on its own path:
 *   - sp_held_boundary(), at the keep-alive boundary block, covers the reads
 *     that are relayed as they come (the client read with nothing gathered,
 *     rcv_off 0);
 *   - the pool_gone term of ka_leg_reusable() (sockproxy_ka_leg.h), at the
 *     dispatch, covers a request the parse phase gathers with the leg up on a
 *     rule whose requests are framed again (AI gateway, MCP, identity
 *     forwarding). Such a request can finish in a read that does not begin
 *     between requests and finds bytes already gathered, so the boundary
 *     block does not see it; the dispatch then releases the leg.
 */
#ifndef __SOCKPROXY_HELD_CONN_H__
#define __SOCKPROXY_HELD_CONN_H__

#include <stdint.h>
#include <netinet/in.h>

/* What the client read does. */
#define SP_HELD_RELAY      0  /* as before: the read goes on as it would have */
#define SP_HELD_REROUTE    1  /* release the leg; the request is routed like a first request */
#define SP_HELD_END        2  /* the read is not relayed; the connection ends once the
                               * answers owed for the requests before it are out */
#define SP_HELD_SHUT       3  /* the read is not relayed; the connection ends now */

/*
 * pool_unlinked: the pool the connection holds is out of its listener's table.
 * at_start:      the read began between two requests (the request framer's
 *                creq_blk.at_start; 0 for a read the framer refused).
 * begun:         a request began in this read (creq_blk.rd_msgs > 0; 0 for a
 *                read the framer refused).
 * owed:          an answer is still owed for a request framed before this read.
 *
 * Only a read that begins a request is acted on: a read that only continues
 * one (header block continued, body bytes of an upload) is relayed, so a
 * request under way when the pool went is delivered.
 *   - A read that begins between requests: the request is routed afresh, or,
 *     while an earlier answer is still owed (pipelining), which routing
 *     afresh would reorder, it is not relayed and the connection ends after
 *     the owed answers.
 *   - A read that ends a request under way and begins the next one: relayed
 *     whole, its second request would reach the old endpoint. It is not
 *     relayed, and the connection ends now: the first request is cut short,
 *     so its answer cannot come and there is nothing to wait for.
 */
static inline int
sp_held_boundary(int pool_unlinked, int at_start, int begun, int owed)
{
  if (!pool_unlinked)
    return SP_HELD_RELAY;
  if (at_start)
    return owed ? SP_HELD_END : SP_HELD_REROUTE;
  return begun ? SP_HELD_SHUT : SP_HELD_RELAY;
}

/*
 * A connection marked SP_HELD_END closes once every answer owed for the
 * requests framed before the marking read has been framed to its end
 * (completed has reached upto) and the relay holds nothing more for it.
 */
static inline int
sp_held_end_due(int marked, int cache_empty, uint32_t completed, uint32_t upto)
{
  return marked && cache_empty && (int32_t)(completed - upto) >= 0;
}

/* A client connection as the 1 Hz pass sees it. */
typedef struct {
  int pool_unlinked;   /* the pool it holds is out of its listener's table */
  int framed;          /* at least one request framed to its end */
  int framing_lost;    /* the request framer gave up since the last one was */
  int req_open;        /* a request begun and not framed to its end */
  int owed;            /* an answer owed */
  int stream;          /* a streamed answer running */
  int h2;              /* HTTP/2 */
  int pd;              /* a P/D phase */
  int upgrade;         /* an upgrade request was framed */
  int mcp;             /* an MCP request in flight */
} sp_held_conn_t;

/*
 * Idle: it holds a gone pool and the request framer has followed it to a
 * request boundary with nothing under way. A connection the framer does not
 * follow is never idle here, whatever its counters say: a raw TCP session,
 * or one whose bytes stopped being HTTP, has no request framed (or lost the
 * framing since) while its data still flows, and it is left as it was.
 */
static inline int
sp_held_conn_idle(const sp_held_conn_t *c)
{
  return c->pool_unlinked && c->framed && !c->framing_lost &&
         !c->req_open && !c->owed && !c->stream && !c->h2 && !c->pd &&
         !c->upgrade && !c->mcp;
}

/* How long a listener must have had no pool before the 1 Hz pass ends its
 * idle connections and closes its socket. A replace that re-creates a pool
 * is a remove and a create queued one after the other, so the listener is
 * empty for the moment between them; a pass landing there must leave the
 * connections and the socket alone. */
#define SP_HELD_EMPTY_MS 2000u

/*
 * empty_since_ms: when the listener lost its last pool (monotonic ms), 0
 *                 while it has one.
 * idle:           sp_held_conn_idle().
 */
static inline int
sp_held_idle_close(uint64_t empty_since_ms, uint64_t now_ms, int idle)
{
  if (!idle || empty_since_ms == 0 || now_ms < empty_since_ms)
    return 0;
  return now_ms - empty_since_ms >= SP_HELD_EMPTY_MS;
}

/*
 * protocol: the listener's; only a TCP listener is closed.
 * main_fd:  its socket, not above 0 when it has none.
 */
static inline int
sp_held_listener_close(int protocol, int main_fd, uint64_t empty_since_ms, uint64_t now_ms)
{
  if (protocol != IPPROTO_TCP || main_fd <= 0)
    return 0;
  if (empty_since_ms == 0 || now_ms < empty_since_ms)
    return 0;
  return now_ms - empty_since_ms >= SP_HELD_EMPTY_MS;
}

#endif /* __SOCKPROXY_HELD_CONN_H__ */
