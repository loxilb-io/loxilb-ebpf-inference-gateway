/*
 * Copyright (c) 2024-2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */
#ifndef __NOTIFY_H__
#define __NOTIFY_H__

#include <stdint.h>

/* The most relay shards a context may run (plus one listener shard). The
 * proxy's PROXY_MAX_THREADS must not exceed it; sockproxy_notifier.c holds
 * the two together at compile time. */
#define NOTIFY_MAX_RELAY_SHARDS 32

typedef enum {
  NOTI_TYPE_IN     = 0x1 << 0,
  NOTI_TYPE_HUP    = 0x1 << 1,
  NOTI_TYPE_OUT    = 0x1 << 2,
  NOTI_TYPE_ERROR  = 0x1 << 3,
  NOTI_TYPE_SHUT   = 0x1 << 4,
  /* Peer half-close (POLLRDHUP): the peer shut its write side, but data may
   * still be queued ahead of the FIN and OUR write side is still usable. Unlike
   * NOTI_TYPE_HUP this is NOT fatal — the dispatcher must not auto-destroy the
   * connection on it, or a relay tears down with undelivered payload still in
   * its xmit cache and in the socket buffer. */
  NOTI_TYPE_RDHUP  = 0x1 << 5,
} notify_type_t;

typedef struct notify_cbs {
  /* D2 root fix (pfe pool + generation): `gen` is the generation stamp captured
   * for `priv` when its fd was registered (notify_add_ent). The callback compares
   * it against the pfe's CURRENT generation and drops the event if they differ
   * (the pfe slot was recycled since this event was queued). `gen` is opaque to
   * the notifier core — it only shuttles it from add-time to dispatch-time. */
  int (*notify)(int fd, notify_type_t type, void *priv, uint64_t gen);
  void (*pdestroy)(void *priv);
  /* (R1, bounded admission resume): invoked ON THE OWNER WORKER when a
   * parked client fd is woken (notify_wake_worker). The callback re-arms EPOLLIN and
   * re-drives setup_proxy_path for `fd` on its own thread (never cross-thread — the
   * Phase-89/90 UAF invariant). NULL when the admission layer is not wired. The fd
   * is the parked client fd queued by the slot-freeing thread. */
  void (*resume)(int fd);
  /* Periodic maintenance hook: invoked from EVERY worker's poll loop on each
   * iteration (event-bearing or timeout — under sustained load poll never
   * times out, and time-based work must not starve). The callee rate-limits
   * itself; the common case must be near-free. NULL when unused. */
  void (*tick)(int thread);
} notify_cbs_t ;

int notify_check_slot(void *ctx, int fd);
int notify_delete_ent(void *ctx, int fd, int evict);
/* (conc=128 single-owner teardown): remove a fd's poll/earr entry
 * WITHOUT invoking cbs.pdestroy. Unlike notify_delete_ent(evict=0), it never
 * cascades into proxy_pdestroy — the caller owns closing the fd and freeing the
 * pfe exactly once. Used by the reaper's pd_teardown_conn(). */
int notify_deregister_ent(void *ctx, int fd);
/* Disarm poll events for a registered fd WITHOUT removing its entry: the fd
 * stays owned/tracked (the evict-based final cleanup still works) but poll
 * stops watching IN/OUT/RDHUP for it. epoll still reports EPOLLHUP/EPOLLERR
 * regardless of the requested mask, so a hard peer reset is never missed.
 * Used to park a half-closed source whose reads are backpressure-paused: a
 * level-triggered POLLRDHUP would otherwise spin the worker. Re-arm with
 * notify_add_ent (same priv updates the mask in place). */
int notify_disarm_ent(void *ctx, int fd);
/* Pause a registered fd: the worker stops reporting it (HUP/ERR still come
 * through) until notify_rearm_paused restores its events. The accept valve
 * pauses a listener at its bound, where a readable backlog it will not accept
 * would otherwise be reported on every poll round. `gate` answers whether the
 * pause is still wanted to end; it is asked once after the pause, and if it
 * is open already every paused fd is re-armed at once. Returns 1 when the fd
 * was paused and stays paused, 0 when it was already paused or re-armed at
 * once, <0 on error (unregistered fd, pause table full). One event polled
 * before the pause may still dispatch after it. */
int notify_pause_ent(void *ctx, int fd, int (*gate)(void));
/* Re-arm every paused fd when `gate` is open, and wake their workers.
 * Nothing paused costs one atomic load; `gate` is not called. Returns the
 * number re-armed. Callable from any thread that does not hold the notifier. */
int notify_rearm_paused(void *ctx, int (*gate)(void));
/* How many fds are paused now. */
int notify_paused_count(void *ctx);
/* D2 root fix: `gen` is the pfe's generation stamp at registration time; it is
 * stored on the notify entry and handed back to cbs.notify at dispatch so the
 * callback can detect a recycled-slot stale event. Pass 0 for non-pooled priv. */
int notify_add_ent(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen);
/* Option A: like notify_add_ent but pins fd to pin_fd's notify worker. */
int notify_add_ent_pinned(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen, int pin_fd);
/* Register a listening socket on the listener shard: the worker after the
 * n_thrs relay shards, which polls listeners only. Accepted connections are
 * registered by the accept path with notify_add_ent / _pinned as before. */
int notify_add_ent_listener(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen);
/* The shard `fd` is registered on (-1 when not registered), and the listener
 * shard's index (== n_thrs). */
int notify_ent_thr(void *ctx, int fd);
/* The notify worker index of the calling thread, or -1 when the caller is
 * not a notify worker (a listener, health or Go runtime thread). */
int notify_worker_id(void);
int notify_current_wake_fd(void *ctx);
int notify_listener_thr(void *ctx);
/* (R1): which notify worker owns `fd` (its `fd % n_thrs` shard, or the
 * pinned thr_id if registered). Returns -1 if ctx invalid. Lets the slot-freeing
 * thread route a parked fd's resume to its OWNER worker (never re-dispatch off-owner). */
int notify_owner_thr(void *ctx, int fd);
/* (R1): the registered priv (pfe) for `fd` + its registration gen, read
 * under NOTI_LOCK. NULL if fd not registered. Lets the owner-worker resume callback
 * recover the parked pfe from the fd handed to it. */
void *notify_priv_of_fd(void *ctx, int fd, uint64_t *gen_out);
/* (R1): enqueue `fd` onto worker `thr_id`'s MPSC resume-pending queue and
 * wake that worker (eventfd). The worker drains the queue in notify_run and invokes
 * cbs.resume(fd) on its own thread. Returns 0 on success, <0 on error (bad thr_id,
 * queue full, or wake-fd write failure). MPSC-safe: any thread may call it. */
int notify_wake_worker(void *ctx, int thr_id, int fd);
/* Generation-qualified legacy P/D queue wake; stale fd reuse is dropped on owner. */
int notify_wake_worker_gen(void *ctx, int thr_id, int fd, uint64_t gen);
int notify_start(void *ctx);
void *notify_ctx_new(notify_cbs_t *cbs, int n_thrs);

#ifdef NOTIFY_TEST
void notify_test_drain(void *ctx, int thread);
unsigned notify_test_resume_limit(void);
#endif

#endif
