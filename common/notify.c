/*
 * Copyright (c) 2024-2025 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <getopt.h>
#include <stdbool.h>
#include <fcntl.h>

#include <locale.h>
#include <unistd.h>
#include <time.h>
#include <assert.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <netdb.h>
#include <poll.h>
#include <sys/epoll.h>
#include <ifaddrs.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/types.h>
#include <linux/tls.h>
#include <linux/tcp.h>
#include "log.h"
#include "notify.h"
#include "sockproxy_qsbr.h"

#define MAX_NOTIFY_FDS 65535
/* Per-worker registration bound. It was the size of the pollfd array a
 * worker copied and scanned on every wakeup; with epoll it is only a cap on
 * how many fds one shard owns (the kernel holds the interest list). */
#define MAX_NOTIFY_POLL_FDS 8192
/* How many ready events one epoll_wait returns at most. Level-triggered, so
 * whatever is still ready after this batch is returned by the next call. */
#define MAX_NOTIFY_EVENTS 1024
/* Relay shards plus the listener shard (NOTIFY_MAX_RELAY_SHARDS, notify.h). */
#define MAX_NOTIFY_THREADS (NOTIFY_MAX_RELAY_SHARDS + 1)
#define MAX_NOTIFY_POLL_TIMEO (10)
_Static_assert(MAX_NOTIFY_THREADS <= SP_QSBR_MAX_THREADS, "every notify thread has a reader slot");

/* (R1): bound on the per-worker resume-pending MPSC ring. A parked conn
 * occupies one slot from wake-enqueue until the owner worker drains it (sub-ms). The
 * ring is sized well above any plausible simultaneous-resume burst (depth-per-EP is
 * <= PD_MAX_QUEUE_DEPTH=64 and resumes are one-per-slot-free); overflow degrades to
 * "the next slot-free re-attempts" (the conn stays parked), never to a wedge. */
#define MAX_NOTIFY_RESUME_PENDING 4096

/* Bound on the listeners the accept valve can hold paused at once (one per
 * listening socket; a full table falls back to the unpaused decline). */
#define MAX_NOTIFY_PAUSED 1024

typedef struct notify_ent {
  int fd;
  notify_type_t type;
  /* The epoll interest mask this fd is armed with right now (0 while
   * paused or disarmed; EPOLLHUP/EPOLLERR are reported regardless). */
  uint32_t events;
  int thr_id;
  void *priv;
  uint64_t gen;   /* D2 root fix: pfe generation stamp at registration time */
  /* eviction is requested per REGISTRATION (this fd, this gen), not per poll
   * slot: slots are compacted on every delete, so a flag left on a slot index
   * lands on whatever fd occupies that slot by the time the worker looks
   * (the worker then tore down a live, newer registration). */
  uint8_t evict;
  /* Paused by notify_pause_ent: its poll events are held in paused_events
   * and restored by notify_rearm_paused. Reset with the registration. */
  uint8_t paused;
  uint32_t paused_events;
  /* Which registration this is (reg_seq). gen cannot say: it counts per shell. */
  uint32_t reg;
} notify_ent_t;

#define NOTI_LOCK(C) pthread_rwlock_wrlock(&(C)->lock)
/* The read side, for lookups that change nothing: the dispatch of every
 * event takes it to pair a fd with its registration, so with one write lock
 * every worker's dispatch serialized against every other's. Readers run
 * together; a registration change still waits for them and excludes them. */
#define NOTI_RDLOCK(C) pthread_rwlock_rdlock(&(C)->lock)
#define NOTI_UNLOCK(C) pthread_rwlock_unlock(&(C)->lock)

typedef struct notify_thr {
  void *ctx;
  int thrid;
} notify_thr_t;

typedef struct notify_poll_ctx {
  /* Registrations on this shard (bounded by MAX_NOTIFY_POLL_FDS). */
  int n_pfds;
  /* This shard's epoll instance. Created with the context so a fd can be
   * registered before the worker runs; the worker only waits on it. */
  int epfd;
#ifdef HAVE_NOTIFY_EVICT
  /* fds whose teardown was requested by notify_delete_ent(evict=1); the
   * owner worker synthesizes an error event for them at its next idle tick. */
  int evict_fds[MAX_NOTIFY_EVENTS];
  int n_evict_fds;
#endif

  /* (R1): per-worker wake primitive + resume-pending MPSC ring.
   * wake_fd is an eventfd in THIS worker's epoll set (so the wait returns on
   * a wake). Any thread appends a parked client fd to rq[] under rq_lock and writes
   * wake_fd; the owner worker drains rq[] in notify_run and calls cbs.resume(fd) on
   * its own thread — keeping all dispatch on the owning worker (Phase-89/90 UAF
   * invariant). Default-off: when the admission layer never wakes a worker, wake_fd
   * sits in poll() idle (one extra fd, never readable) — zero relay-path overhead. */
  int wake_fd;                          /* eventfd; -1 until inited */
  pthread_mutex_t rq_lock;              /* guards rq[]/rq_head/rq_tail/rq_count */
  uint64_t rq_gen[MAX_NOTIFY_RESUME_PENDING]; /* 0 = legacy unqualified wake */
  int rq[MAX_NOTIFY_RESUME_PENDING];    /* ring of parked client fds awaiting resume */
  int rq_head, rq_tail, rq_count;
} notify_poll_ctx_t;

typedef struct notify_ctx {
  pthread_rwlock_t lock;
  notify_ent_t earr[MAX_NOTIFY_FDS];
  int n_fds;
  uint32_t reg_seq;   /* registrations made so far, under the lock */
  int thr_sel;
  int n_thrs;
  /* The listener shard. Listening sockets are polled by a worker of their
   * own, after the n_thrs relay shards, so a connect burst is accepted at the
   * pace of accept() and not at the pace of the relay loop it used to share
   * (one accept per poll round, behind that round's relay events). */
  int acc_thr;
  /* Paused registrations (fds, under the lock; an entry whose registration
   * was released meanwhile is skipped and dropped) and how many are paused
   * now (read without the lock on the re-arm fast path). */
  int paused_fds[MAX_NOTIFY_PAUSED];
  int n_paused_fds;
  atomic_int n_paused;
  notify_cbs_t cbs;
  notify_poll_ctx_t poll_ctx[MAX_NOTIFY_THREADS];
} notify_ctx_t ;

static uint32_t
notify_conv2poll_events(notify_type_t type)
{
  uint32_t events = 0;
  if (type & NOTI_TYPE_IN) {
    events |= EPOLLIN;
  }
  if (type & NOTI_TYPE_OUT) {
    events |= EPOLLOUT;
  }
  if (type & NOTI_TYPE_HUP) {
    events |= (EPOLLRDHUP|EPOLLHUP);
  }
  if (type & NOTI_TYPE_ERROR) {
    events |= EPOLLERR;
  }
  return events;
}

/* One epoll_ctl on a shard's instance. ADD/MOD carry the mask; DEL ignores
 * it. A DEL on a fd the kernel already dropped (closed before the delete)
 * answers EBADF/ENOENT and is not an error for the caller. The event carries
 * the registration's count above the fd: a number can be reused in a batch. */
static int
notify_ep_ctl(notify_poll_ctx_t *pctx, int op, int fd, uint32_t reg, uint32_t events)
{
  struct epoll_event ev;

  memset(&ev, 0, sizeof(ev));
  ev.events = events;
  ev.data.u64 = (uint64_t)reg << 32 | (uint32_t)fd;
  if (pctx->epfd < 0) {
    return -EBADF;
  }
  if (epoll_ctl(pctx->epfd, op, fd, &ev) < 0) {
    return -errno;
  }
  return 0;
}

static notify_type_t
notify_conv4mpoll_events(uint32_t events)
{
  notify_type_t type = 0;

  if (events & EPOLLIN) {
    type |= NOTI_TYPE_IN;
  }
  if (events & EPOLLOUT) {
    type |= NOTI_TYPE_OUT;
  }
  /* EPOLLHUP (peer fully gone / reset) stays fatal; EPOLLRDHUP is only a
   * half-close — data can still be queued ahead of the FIN, and our write
   * side is still open. Mapping RDHUP to the fatal HUP type made the
   * dispatcher cascade proxy_pdestroy on a backend's FIN while the (slow)
   * client's xmit cache still held up to a full high-water mark of
   * undelivered response — the client saw a truncated body. */
  if (events & EPOLLHUP) {
    type |= NOTI_TYPE_HUP;
  }
  if (events & EPOLLRDHUP) {
    type |= NOTI_TYPE_RDHUP;
  }
  if (events & EPOLLERR) {
    type |= NOTI_TYPE_ERROR;
  }

  return type;
}

void *
notify_ctx_new(notify_cbs_t *cbs, int n_thrs)
{
  notify_ctx_t *nc = calloc(1, sizeof(notify_ctx_t));
  assert(nc);

  if (cbs) {
    nc->cbs.notify = cbs->notify;
    nc->cbs.pdestroy = cbs->pdestroy;
    nc->cbs.resume = cbs->resume;   /* (R1): owner-worker resume hook */
    nc->cbs.tick = cbs->tick;       /* per-loop maintenance hook (self-rate-limited) */
  }

  /* n_thrs relay shards plus the listener shard. */
  if (n_thrs <= 0 || n_thrs + 1 > MAX_NOTIFY_THREADS) {
    free(nc);
    return NULL;
  }

  nc->n_thrs = n_thrs;
  nc->acc_thr = n_thrs;

  /* (R1): init each worker's resume-pending ring lock + mark wake_fd
   * uninited. The eventfd itself is created lazily on the worker thread in
   * notify_run (so the fd lives on / is polled by exactly that worker). */
  for (int t = 0; t < MAX_NOTIFY_THREADS; t++) {
    pthread_mutex_init(&nc->poll_ctx[t].rq_lock, NULL);
    nc->poll_ctx[t].wake_fd = -1;
    nc->poll_ctx[t].epfd = -1;
    nc->poll_ctx[t].rq_head = nc->poll_ctx[t].rq_tail = nc->poll_ctx[t].rq_count = 0;
  }

  /* One epoll instance per shard (relay shards and the listener shard),
   * created here rather than on the worker so registrations made before
   * notify_start (listeners, the first accepts) land in the interest list. */
  for (int t = 0; t < n_thrs + 1; t++) {
    nc->poll_ctx[t].epfd = epoll_create1(EPOLL_CLOEXEC);
    if (nc->poll_ctx[t].epfd < 0) {
      char estr[128];
      log_error("notify:epoll_create1:error(%s)", strerror_r(errno, estr, sizeof(estr)));
      for (int u = 0; u < t; u++) {
        close(nc->poll_ctx[u].epfd);
      }
      free(nc);
      return NULL;
    }
  }

  return nc;
}

/* (R1): the owner worker of `fd` is its `fd % n_thrs` shard unless the
 * fd is already registered with a pinned thr_id (Phase-89 pin). Returns -1 on bad
 * ctx/fd. The slot-freeing thread uses this to route a parked fd's resume. */
int
notify_owner_thr(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  if (!nctx || fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -1;
  }
  int thr;
  NOTI_RDLOCK(nctx);
  if (nctx->earr[fd].fd > 0) {
    thr = nctx->earr[fd].thr_id;       /* registered (possibly pinned) owner */
  } else {
    thr = (nctx->n_thrs > 0) ? (fd % nctx->n_thrs) : 0;  /* default shard */
  }
  NOTI_UNLOCK(nctx);
  return thr;
}

/* (R1): return the registered priv (pfe) for `fd`, with its captured
 * gen, UNDER NOTI_LOCK — the same provably-live read the dispatcher uses. The owner
 * worker's resume callback uses this to recover the parked pfe from the fd it was
 * handed. *gen_out receives the registration gen (for the caller's staleness check).
 * Returns NULL if fd is not registered. */
void *
notify_priv_of_fd(void *ctx, int fd, uint64_t *gen_out)
{
  notify_ctx_t *nctx = ctx;
  void *priv = NULL;
  if (!nctx || fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return NULL;
  }
  NOTI_RDLOCK(nctx);
  if (nctx->earr[fd].fd > 0) {
    priv = nctx->earr[fd].priv;
    if (gen_out) *gen_out = nctx->earr[fd].gen;
  }
  NOTI_UNLOCK(nctx);
  return priv;
}

/* (R1): append `fd` to worker `thr_id`'s resume-pending ring and wake it
 * by writing its eventfd. MPSC-safe (rq_lock). Returns 0 ok, <0 on bad args / ring
 * full / not-yet-inited wake_fd. On ring-full the caller leaves the conn parked; the
 * next slot-free retries — no loss of correctness, only of promptness. */
int notify_wake_worker_gen(void *ctx, int thr_id, int fd, uint64_t gen)
{
  notify_ctx_t *nctx = ctx;
  notify_poll_ctx_t *pctx;
  int wfd;

  if (!nctx || thr_id < 0 || thr_id >= nctx->n_thrs || fd <= 0) {
    return -EINVAL;
  }
  pctx = &nctx->poll_ctx[thr_id];

  pthread_mutex_lock(&pctx->rq_lock);
  if (pctx->rq_count >= MAX_NOTIFY_RESUME_PENDING) {
    pthread_mutex_unlock(&pctx->rq_lock);
    log_error("notify_wake_worker: resume ring full (thr %d) — leaving fd %d parked", thr_id, fd);
    return -ENOSPC;
  }
  pctx->rq_gen[pctx->rq_tail] = gen;
  pctx->rq[pctx->rq_tail] = fd;
  pctx->rq_tail = (pctx->rq_tail + 1) % MAX_NOTIFY_RESUME_PENDING;
  pctx->rq_count++;
  wfd = pctx->wake_fd;
  pthread_mutex_unlock(&pctx->rq_lock);

  if (wfd >= 0) {
    uint64_t one = 1;
    ssize_t w = write(wfd, &one, sizeof(one));
    (void)w;  /* eventfd counter is coalescing; a missed wake is caught next poll() tick */
  }
  return 0;
}

int notify_wake_worker(void *ctx, int thr_id, int fd)
{
  return notify_wake_worker_gen(ctx, thr_id, fd, 0);
}

int
notify_check_slot(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;

  assert(ctx);

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return 0;
  }

  NOTI_RDLOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd > 0) {
    NOTI_UNLOCK(nctx);
    return 0;
  }

  NOTI_UNLOCK(nctx);
  return 1;
}

/* (conc=128 wedge fix, Option A): core add with optional worker pinning.
 * When pin_fd is a live, already-registered fd, the new fd inherits pin_fd's worker
 * thread (thr_id) instead of the historic `fd % n_thrs` shard. This serializes both
 * legs of one logical connection (client fd + backend rfd) on a SINGLE notify worker,
 * so the relay path (proxy_notifier) and the teardown/free path (proxy_pdestroy) for
 * that connection can never run concurrently — eliminating the cross-thread pfe
 * use-after-free that permanently wedged loxilb under load. pin_fd<=0 => historic
 * behaviour. The earr[pin_fd] read happens under NOTI_LOCK (held below). */
static int
__notify_add_ent(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen,
                 int pin_fd, int want_thr)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  notify_poll_ctx_t *pctx;
  uint32_t events;
  int tslot = 0;
  int rc;

  assert(ctx);

  /* earr[] has MAX_NOTIFY_FDS entries, so the last valid fd is one below. */
  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -EINVAL;
  }
  if (want_thr >= MAX_NOTIFY_THREADS) {
    return -EINVAL;
  }

  events = notify_conv2poll_events(type);
  if (!events) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd > 0) {
    pctx = &nctx->poll_ctx[ent->thr_id];
    assert(pctx);
    if (ent->priv == priv) {
      if (ent->paused) {
        ent->paused_events = events;   /* applied when it is re-armed */
      } else if (ent->events != events) {
        rc = notify_ep_ctl(pctx, EPOLL_CTL_MOD, fd, ent->reg, events);
        if (rc < 0) {
          NOTI_UNLOCK(nctx);
          log_error("notify:epoll_ctl(MOD):fd %d error %d", fd, rc);
          return rc;
        }
        ent->events = events;
      }
      NOTI_UNLOCK(nctx);
      return 0;
    }
    NOTI_UNLOCK(nctx); 
    //log_debug("events exist %d", fd);
    return -EEXIST;
  }

  //nctx->thr_sel++;
  //tslot = ctx->thr_sel % nctx->n_thrs;
  /* A listener goes to the listener shard; anything else to pin_fd's worker
   * when that is a live registered fd, else to its fd modulo shard. */
  if (want_thr >= 0) {
    tslot = want_thr;
  } else if (pin_fd > 0 && pin_fd < MAX_NOTIFY_FDS && nctx->earr[pin_fd].fd > 0) {
    tslot = nctx->earr[pin_fd].thr_id;
    log_debug("notify-pin: fd %d -> worker %d (pinned to fd %d)", fd, tslot, pin_fd);
  } else {
    tslot = fd % nctx->n_thrs;
    if (pin_fd > 0) {
      log_error("notify-pin-FAIL: fd %d pin_fd %d not registered (earr.fd=%d) -> fallback worker %d",
                fd, pin_fd, (pin_fd > 0 && pin_fd < MAX_NOTIFY_FDS) ? nctx->earr[pin_fd].fd : -1, tslot);
    }
  }
  pctx = &nctx->poll_ctx[tslot];
  if (pctx->n_pfds >= MAX_NOTIFY_POLL_FDS) {
    NOTI_UNLOCK(nctx);
    log_error("notify no slots exist %d", fd);
    return -EINVAL;
  }

  ent->reg = ++nctx->reg_seq;
  rc = notify_ep_ctl(pctx, EPOLL_CTL_ADD, fd, ent->reg, events);
  if (rc < 0) {
    NOTI_UNLOCK(nctx);
    log_error("notify:epoll_ctl(ADD):fd %d error %d", fd, rc);
    return rc;
  }

  ent->type = type;
  ent->fd = fd;
  ent->events = events;
  ent->priv = priv;
  ent->gen = gen;
  ent->thr_id = tslot;
  ent->evict = 0;
  ent->paused = 0;

  nctx->n_fds++;
  pctx->n_pfds++;

  //log_trace("notify - add fd  %d tslot %d %d:%d", fd, tslot, nctx->n_fds, pctx->n_pfds);

  NOTI_UNLOCK(nctx);

  return 0;
}

int
notify_add_ent(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen)
{
  return __notify_add_ent(ctx, fd, type, priv, gen, -1, -1);
}

/* Option A: register fd on the SAME notify worker as pin_fd (its owning
 * client fd), so a connection's client and backend legs serialize on one thread. */
int
notify_add_ent_pinned(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen, int pin_fd)
{
  return __notify_add_ent(ctx, fd, type, priv, gen, pin_fd, -1);
}

/* Register a listening socket on the listener shard. The connections it
 * accepts are registered by the accept path as usual, so their relay
 * ownership (fd modulo relay shards, or pinned) is unchanged. */
int
notify_add_ent_listener(void *ctx, int fd, notify_type_t type, void *priv, uint64_t gen)
{
  notify_ctx_t *nctx = ctx;

  assert(ctx);
  return __notify_add_ent(ctx, fd, type, priv, gen, -1, nctx->acc_thr);
}

/* The shard a fd is registered on, -1 when it is not registered. */
int
notify_ent_thr(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  int thr = -1;

  if (!nctx || fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -1;
  }
  NOTI_RDLOCK(nctx);
  if (nctx->earr[fd].fd > 0) {
    thr = nctx->earr[fd].thr_id;
  }
  NOTI_UNLOCK(nctx);
  return thr;
}

/* The listener shard's index (== the relay shard count). */
int
notify_listener_thr(void *ctx)
{
  notify_ctx_t *nctx = ctx;

  return nctx ? nctx->acc_thr : -1;
}

/* A registration that goes away (or is disarmed) is no longer paused. Its fd
 * may stay in paused_fds; the re-arm skips it. Caller holds the lock. */
static void
notify_forget_pause(notify_ctx_t *nctx, notify_ent_t *ent)
{
  if (ent->paused) {
    ent->paused = 0;
    atomic_fetch_sub(&nctx->n_paused, 1);
  }
}

int
__notify_delete_ent(void *ctx, int fd, uint32_t reg, int check_reg)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  notify_poll_ctx_t *pctx;
  int tslot;
  void *priv;

  assert(ctx); 

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd <= 0) {
    NOTI_UNLOCK(nctx);
    return -ENOENT;
  }
  /* The event that asked for this delete was captured against a registration
   * (fd, reg). If the fd has since been closed and re-registered by a newer
   * connection, that registration is not ours to destroy (under connection
   * churn fd numbers are reused within the same poll round). */
  if (check_reg && ent->reg != reg) {
    NOTI_UNLOCK(nctx);
    return -ESTALE;
  }

  priv = ent->priv;
  tslot = ent->thr_id;

  if (tslot < 0 || tslot >= MAX_NOTIFY_THREADS) {
    NOTI_UNLOCK(nctx);
    assert(0);
  }

  ent->fd = -1;
  ent->type = 0;
  ent->events = 0;
  ent->priv = NULL;
  ent->thr_id = 0;
  notify_forget_pause(nctx, ent);

  pctx = &nctx->poll_ctx[tslot];
  /* A fd closed before its delete was dropped by the kernel already. */
  (void)notify_ep_ctl(pctx, EPOLL_CTL_DEL, fd, 0, 0);

  nctx->n_fds--;
  pctx->n_pfds--;

  //log_trace("notify del fd %d tslot %d %d:%d", fd, tslot, nctx->n_fds, pctx->n_pfds);

  NOTI_UNLOCK(nctx);

  if (priv) {
    if (nctx->cbs.pdestroy) {
      nctx->cbs.pdestroy(priv);
    }
  }

  return 0;
}

static int
notify_delete_ent__(void *ctx, int fd)
{
  return __notify_delete_ent(ctx, fd, 0, 0);
}

/* delete only the registration the event was captured against */
static int
notify_delete_ent_reg__(void *ctx, int fd, uint32_t reg)
{
  return __notify_delete_ent(ctx, fd, reg, 1);
}

#ifdef HAVE_NOTIFY_EVICT
static int
notify_delete_ent_evict__(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  notify_poll_ctx_t *pctx;
  int tslot;

  assert(ctx);

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd <= 0) {
    NOTI_UNLOCK(nctx);
    assert(0);
    return -ENOENT;
  }

  tslot = ent->thr_id;
  if (tslot < 0 || tslot >= MAX_NOTIFY_THREADS) {
    NOTI_UNLOCK(nctx);
    assert(0);
  }

  pctx = &nctx->poll_ctx[tslot];
  if (!ent->evict) {
    if (pctx->n_evict_fds >= MAX_NOTIFY_EVENTS) {
      NOTI_UNLOCK(nctx);
      return -ENOSPC;
    }
    pctx->evict_fds[pctx->n_evict_fds++] = fd;
    ent->evict = 1;
  }
  NOTI_UNLOCK(nctx);

  return 0;
}

#else

static int
notify_delete_ent_evict__(void *ctx, int fd)
{
  (void)ctx;
  (void)fd;
  return 0;
}

#endif

int
notify_delete_ent(void *ctx, int fd, int evict)
{
  int rc;

  if (evict) {
    rc = notify_delete_ent_evict__(ctx, fd);
  } else {
    rc = notify_delete_ent__(ctx, fd);
  }

  return rc;
}

/* (conc=128 single-owner teardown): deregister a fd from the notifier
 * WITHOUT invoking cbs.pdestroy. Identical to notify_delete_ent__ except it
 * neither reads ent->priv nor calls cbs.pdestroy(priv).
 *
 * Why this exists: the prefill/decode reapers (check_draining_endpoints) used to
 * tear down a P/D connection's legs via notify_delete_ent(), which ALWAYS calls
 * cbs.pdestroy -> proxy_pdestroy(). Inside the reaper (which holds PROXY_LOCK)
 * that (a) re-acquired PROXY_LOCK, and (b) ran proxy_release_rfd_ctx() ->
 * proxy_release_fd_ctx(client) once per backend leg, plus the reaper's own
 * release — N+1 releases of the same client pfe. The repeated non-idempotent
 * frees corrupted an adjacent heap chunk -> "corrupted size vs. prev_size"
 * abort on the next free; the SIGABRT was swallowed on the C thread so the
 * reaper never released PROXY_LOCK and every serving worker wedged (live gdb:
 * drain-checker in _int_free holding PROXY_LOCK, 38 workers blocked on it).
 * The caller (pd_teardown_conn) now owns close()+free of each leg exactly once. */
int
notify_deregister_ent(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  notify_poll_ctx_t *pctx;
  int tslot;

  assert(ctx);

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd <= 0) {
    NOTI_UNLOCK(nctx);
    return -ENOENT;
  }

  tslot = ent->thr_id;

  if (tslot < 0 || tslot >= MAX_NOTIFY_THREADS) {
    NOTI_UNLOCK(nctx);
    assert(0);
  }

  ent->fd = -1;
  ent->type = 0;
  ent->events = 0;
  ent->priv = NULL;
  ent->thr_id = 0;
  notify_forget_pause(nctx, ent);

  pctx = &nctx->poll_ctx[tslot];
  (void)notify_ep_ctl(pctx, EPOLL_CTL_DEL, fd, 0, 0);

  nctx->n_fds--;
  pctx->n_pfds--;

  NOTI_UNLOCK(nctx);

  return 0;
}

/* Disarm poll events for a registered fd WITHOUT removing its entry (see
 * notify.h). The worker dispatches a batch it already collected, so one queued event
 * may still dispatch after this returns; callers must tolerate that. */
int
notify_disarm_ent(void *ctx, int fd)
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  notify_poll_ctx_t *pctx;

  assert(ctx);

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd <= 0) {
    NOTI_UNLOCK(nctx);
    return -ENOENT;
  }
  if (ent->thr_id < 0 || ent->thr_id >= MAX_NOTIFY_THREADS) {
    NOTI_UNLOCK(nctx);
    return -EINVAL;
  }
  ent->type = 0;
  notify_forget_pause(nctx, ent);
  pctx = &nctx->poll_ctx[ent->thr_id];
  /* An empty mask keeps the fd in the interest list; EPOLLHUP/EPOLLERR are
   * still reported for it, as POLLHUP/POLLERR were. */
  if (ent->events != 0) {
    (void)notify_ep_ctl(pctx, EPOLL_CTL_MOD, fd, ent->reg, 0);
    ent->events = 0;
  }
  NOTI_UNLOCK(nctx);

  return 0;
}

/* Wake the workers in `mask` so a re-armed fd is polled now rather than at
 * the next poll timeout. */
static void
notify_wake_mask(notify_ctx_t *nctx, unsigned mask)
{
  for (int t = 0; t < MAX_NOTIFY_THREADS; t++) {
    int wfd = nctx->poll_ctx[t].wake_fd;
    if ((mask & (1u << t)) && wfd >= 0) {
      uint64_t one = 1;
      ssize_t w = write(wfd, &one, sizeof(one));
      (void)w;  /* coalescing counter; a missed wake is caught at the poll timeout */
    }
  }
}

/* Restore every paused registration. Caller holds the lock; returns how many
 * were re-armed and ORs their workers into *mask. */
static int
notify_rearm_locked(notify_ctx_t *nctx, unsigned *mask)
{
  int n = 0;

  for (int i = 0; i < nctx->n_paused_fds; i++) {
    notify_ent_t *ent = &nctx->earr[nctx->paused_fds[i]];
    if (ent->fd <= 0 || !ent->paused) {
      continue;   /* released (and maybe registered again) since its pause */
    }
    (void)notify_ep_ctl(&nctx->poll_ctx[ent->thr_id], EPOLL_CTL_MOD,
                        ent->fd, ent->reg, ent->paused_events);
    ent->events = ent->paused_events;
    ent->paused = 0;
    atomic_fetch_sub(&nctx->n_paused, 1);
    *mask |= 1u << ent->thr_id;
    n++;
  }
  nctx->n_paused_fds = 0;
  return n;
}

/* Pause a registered fd (see notify.h), then ask `gate` once more: when it
 * is open already, whatever freed the room may have looked for paused fds
 * before this one was paused, so re-arm here. The fence pairs with the one
 * in notify_rearm_paused: either this side sees the room, or the releasing
 * side sees the pause. */
int
notify_pause_ent(void *ctx, int fd, int (*gate)(void))
{
  notify_ctx_t *nctx = ctx;
  notify_ent_t *ent;
  unsigned mask = 0;
  int n;

  assert(ctx);

  if (fd <= 0 || fd >= MAX_NOTIFY_FDS || !gate) {
    return -EINVAL;
  }

  NOTI_LOCK(nctx);
  ent = &nctx->earr[fd];
  if (ent->fd <= 0) {
    NOTI_UNLOCK(nctx);
    return -ENOENT;
  }
  if (ent->paused) {
    NOTI_UNLOCK(nctx);
    return 0;   /* an event polled before the pause */
  }
  if (nctx->n_paused_fds >= MAX_NOTIFY_PAUSED) {
    /* drop the entries whose registration went away */
    int j = 0;
    for (int i = 0; i < nctx->n_paused_fds; i++) {
      notify_ent_t *p = &nctx->earr[nctx->paused_fds[i]];
      if (p->fd > 0 && p->paused) {
        nctx->paused_fds[j++] = nctx->paused_fds[i];
      }
    }
    nctx->n_paused_fds = j;
    if (j >= MAX_NOTIFY_PAUSED) {
      NOTI_UNLOCK(nctx);
      return -ENOSPC;
    }
  }
  ent->paused_events = ent->events;
  (void)notify_ep_ctl(&nctx->poll_ctx[ent->thr_id], EPOLL_CTL_MOD, fd, ent->reg, 0);
  ent->events = 0;
  ent->paused = 1;
  nctx->paused_fds[nctx->n_paused_fds++] = fd;
  atomic_fetch_add(&nctx->n_paused, 1);
  NOTI_UNLOCK(nctx);

  atomic_thread_fence(memory_order_seq_cst);
  if (!gate()) {
    return 1;
  }
  NOTI_LOCK(nctx);
  n = notify_rearm_locked(nctx, &mask);
  NOTI_UNLOCK(nctx);
  if (n) {
    notify_wake_mask(nctx, mask);
  }
  return 0;
}

/* Re-arm every paused registration when `gate` is open (see notify.h). */
int
notify_rearm_paused(void *ctx, int (*gate)(void))
{
  notify_ctx_t *nctx = ctx;
  unsigned mask = 0;
  int n;

  if (!nctx || !gate) {
    return 0;
  }
  atomic_thread_fence(memory_order_seq_cst);
  if (atomic_load(&nctx->n_paused) == 0 || !gate()) {
    return 0;
  }
  NOTI_LOCK(nctx);
  n = notify_rearm_locked(nctx, &mask);
  NOTI_UNLOCK(nctx);
  if (n) {
    notify_wake_mask(nctx, mask);
  }
  return n;
}

/* How many registrations are paused now. */
int
notify_paused_count(void *ctx)
{
  notify_ctx_t *nctx = ctx;

  return nctx ? atomic_load(&nctx->n_paused) : 0;
}

/* (R1): drain THIS worker's resume-pending ring and re-drive each parked
 * fd via cbs.resume — ON THIS (the owner) worker thread. Called from notify_run after
 * the wake eventfd fires. Snapshots fds under rq_lock, then calls cbs.resume OUTSIDE
 * the lock (resume re-drives setup_proxy_path, which itself takes other locks). The
 * eventfd counter is also drained here. No-op when nothing is pending / cbs.resume
 * is NULL (admission layer not wired). */
static void
notify_drain_resume(notify_ctx_t *nctx, int thread)
{
  notify_poll_ctx_t *pctx = &nctx->poll_ctx[thread];

  /* Drain the eventfd counter (coalescing — one read clears all pending wakes). */
  if (pctx->wake_fd >= 0) {
    uint64_t cnt;
    while (read(pctx->wake_fd, &cnt, sizeof(cnt)) == (ssize_t)sizeof(cnt)) {
      /* loop until EAGAIN (NONBLOCK) */
    }
  }

  for (;;) {
    int fd = -1;
    uint64_t gen = 0;
    pthread_mutex_lock(&pctx->rq_lock);
    if (pctx->rq_count > 0) {
      gen = pctx->rq_gen[pctx->rq_head];
      fd = pctx->rq[pctx->rq_head];
      pctx->rq_head = (pctx->rq_head + 1) % MAX_NOTIFY_RESUME_PENDING;
      pctx->rq_count--;
    }
    pthread_mutex_unlock(&pctx->rq_lock);

    if (fd < 0) {
      break;  /* ring drained */
    }
    if (gen) {
      uint64_t registered_gen = 0;
      if (!notify_priv_of_fd(nctx, fd, &registered_gen) || registered_gen != gen)
        continue;
    }
    if (nctx->cbs.resume) {
      nctx->cbs.resume(fd);   /* re-drive dispatch on THIS owner worker */
    }
  }
}

#ifdef NOTIFY_TEST
void notify_test_drain(void *ctx, int thread)
{
  notify_drain_resume(ctx, thread);
}
unsigned notify_test_resume_limit(void)
{
  return MAX_NOTIFY_RESUME_PENDING;
}
#endif

static void
notify_run(void *ctx, int thread)
{
  int rc = 0;
  int nproc = 0;
  int i = 0;
  int n_evs = 0;
  void *priv = NULL;
  uint64_t gen = 0;
  char estr[128];
  struct epoll_event *evs;
  notify_ent_t *ent;
  notify_ctx_t *nctx = ctx;
  notify_poll_ctx_t *pctx;

  assert(nctx);

  if (thread >= MAX_NOTIFY_THREADS) {
    assert(0);
  }
  pctx = &nctx->poll_ctx[thread];
  assert(pctx->epfd >= 0);

  evs = calloc(MAX_NOTIFY_EVENTS, sizeof(struct epoll_event));
  assert(evs);

  /* (R1): create THIS worker's wake eventfd and add it to this worker's
   * epoll set so the wait returns when another thread writes it. Created on
   * the worker thread (here) so it is owned/polled by exactly this worker. When the
   * admission layer never wakes a worker, the eventfd sits idle — never
   * readable — so the relay path is byte-identical to pre- (default-off). */
  {
    int wfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wfd < 0) {
      log_error("notify:eventfd:error(%s) — worker %d resume-wake disabled",
                strerror_r(errno, estr, sizeof(estr)), thread);
    } else {
      NOTI_LOCK(nctx);
      /* It has NO earr[] entry (not a relayed fd) — the dispatch below
       * special-cases wake_fd before the earr lookup. */
      if (pctx->n_pfds < MAX_NOTIFY_POLL_FDS &&
          notify_ep_ctl(pctx, EPOLL_CTL_ADD, wfd, 0, EPOLLIN) == 0) {
        pctx->wake_fd = wfd;
        pctx->n_pfds++;
      } else {
        close(wfd);
        log_error("notify: worker %d could not add its wake fd — resume-wake disabled", thread);
      }
      NOTI_UNLOCK(nctx);
    }
  }

  while(1) {

    nproc = 0;
    /* Only the ready fds come back: the cost of a wakeup no longer grows
     * with the number of idle connections the shard owns. */
    /* Offline while waiting: an idle worker holds back no grace period
     * (sockproxy_qsbr.h). Coming back online is this worker's quiescent
     * point: nothing it read before the wait is carried past it. */
    sp_qsbr_offline();
    rc = epoll_wait(pctx->epfd, evs, MAX_NOTIFY_EVENTS, MAX_NOTIFY_POLL_TIMEO);
    sp_qsbr_online();
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      log_error("notify:epoll_wait:error(%s)", strerror_r(errno, estr, sizeof(estr)));
      usleep(200*1000);
      continue;
    }
    n_evs = rc;

    /* maintenance hook runs on every iteration, not just the timeout branch:
     * under sustained event load the wait never times out, and the hook's work
     * (e.g. shaper refill/wake) must not starve behind traffic */
    if (nctx->cbs.tick && thread != nctx->acc_thr) {
      nctx->cbs.tick(thread);
    }

    if (rc == 0) {
      int evict = 0;

#ifdef HAVE_NOTIFY_EVICT
      /* Synthesize an error event for each registration whose teardown was
       * requested, so it is dispatched and released on its owner worker. */
      NOTI_LOCK(nctx);
      for (i = 0; i < pctx->n_evict_fds && n_evs < MAX_NOTIFY_EVENTS; i++) {
        int efd = pctx->evict_fds[i];
        if (efd > 0 && efd < MAX_NOTIFY_FDS &&
            nctx->earr[efd].fd == efd && nctx->earr[efd].evict) {
          evs[n_evs].events = EPOLLERR;
          evs[n_evs].data.u64 = (uint64_t)nctx->earr[efd].reg << 32 | (uint32_t)efd;
          n_evs++;
          evict = 1;
        }
      }
      pctx->n_evict_fds = 0;
      NOTI_UNLOCK(nctx);
#endif
      if (!evict) {
        //log_trace("notify:epoll:timeout");
        continue;
      }
    }

    for (i = 0 ; i < n_evs; i++) {
      int fd = (int)(uint32_t)evs[i].data.u64;
      uint32_t reg = evs[i].data.u64 >> 32;
      notify_type_t type = notify_conv4mpoll_events(evs[i].events);
      if (type == 0) {
        continue;
      }

      /* (R1): the wake eventfd has NO earr entry — handle it BEFORE
       * the earr lookup below. A readable wake_fd means parked fds are pending for
       * this owner worker: drain the ring + re-drive each via cbs.resume on THIS
       * thread, then move on (never fall through to the relay dispatch). */
      if (pctx->wake_fd >= 0 && fd == pctx->wake_fd) {
        notify_drain_resume(nctx, thread);
        nproc++;
        continue;
      }

      if (fd <= 0 || fd >= MAX_NOTIFY_FDS) {
        log_trace("notify:epoll:fd invalid (%d)", fd);
        continue;
      }

      /* Read side: the lookup pairs the fd with its live registration and
       * captures priv + gen; nothing is written. Registration changes take
       * the write side and wait for in-flight lookups, as before. */
      NOTI_RDLOCK(nctx);
      ent = &nctx->earr[fd];
      if (ent->fd <= 0 || ent->reg != reg) {
        /* Released after this batch was collected (its delete already
         * removed it from the epoll set), its number perhaps registered
         * again: nothing to dispatch. */
        NOTI_UNLOCK(nctx);
        log_trace("notify:epoll:ent fd %d released", fd);
        continue;
      }
      priv = ent->priv;
      /* D2 root fix (I2): capture the generation stamp atomically with priv,
       * UNDER NOTI_LOCK — while the pfe is provably still published/alive. The
       * close path must take NOTI_LOCK to clear earr[fd] before it can recycle
       * (and bump the gen of) this pfe, so the value captured here is the live
       * generation. The dispatch below compares it against the pfe's CURRENT
       * gen, dropping the event if the slot was recycled in the meantime. */
      gen = ent->gen;
      NOTI_UNLOCK(nctx);

      if (nctx->cbs.notify) {
        if (type & NOTI_TYPE_OUT) {
          type |= NOTI_TYPE_IN;
        }
        nctx->cbs.notify(fd, type, priv, gen);
      }

      if (type & (NOTI_TYPE_HUP|NOTI_TYPE_ERROR)) {
        //log_trace("notify:hup %d", fd);
        notify_delete_ent_reg__(nctx, fd, reg);   /* only the registration this event belongs to */
      }
      nproc++;
    }
  }
}

/* Stage 1 fail-loud: mark this raw pthread as a proxy worker so a fatal signal on
 * it crashes loud+fast (the handler in sockproxy_notifier.c) instead of being
 * swallowed by the Go runtime → ~30s lock-wedge. */
extern __thread volatile sig_atomic_t g_llb_proxy_worker;

/* Which notify worker this thread is. Set once at worker start, outside any
 * build-time feature guard, so a consumer that attributes work to the
 * emitting thread (the audit producer sequence) can rely on it in every
 * build; the trace ring consumes the same identity below instead of owning
 * it. -1 on a thread that is not a notify worker. */
__thread int sp_worker_id = -1;

int
notify_worker_id(void)
{
  return sp_worker_id;
}

static void *
notify_run_worker(void *arg)
{
  notify_thr_t *targ = arg;
  g_llb_proxy_worker = 1;
  sp_worker_id = targ->thrid;
  
#ifdef HAVE_HTTP_TRACE
  /* Trace rings exist per relay shard; the listener shard has none. */
  if (targ->thrid != ((notify_ctx_t *)targ->ctx)->acc_thr) {
    extern void lxb_ring_set_worker_id(int worker_id);
    lxb_ring_set_worker_id(sp_worker_id);
  }
#endif
  
  sp_qsbr_register(targ->thrid);
  notify_run(targ->ctx, targ->thrid);
  sp_qsbr_unregister();
  return NULL;
}

int
notify_start(void *ctx)
{
  int i = 0;
  pthread_t *ptarr;
  notify_thr_t *nthr;
  notify_ctx_t *nctx = ctx;

  /* the relay shards and, last, the listener shard */
  ptarr = calloc(1, (nctx->n_thrs + 1)*sizeof(pthread_t));

  for (i = 0; i < nctx->n_thrs + 1; i++) {
    nthr = calloc(1, sizeof(*nthr));
    assert(nthr);

    nthr->ctx = ctx;
    nthr->thrid = i;
    pthread_create(&ptarr[i], NULL, notify_run_worker, nthr);
  }

  while (1) {
    sleep(1);
  }
}
