/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_notify_stale.c - an event belongs to the registration it was collected
 * for, not to whatever holds its fd number at dispatch.
 *
 * A worker collects up to 1024 ready events with one epoll_wait and dispatches
 * them one by one. A callback, or another thread, may meanwhile close a fd
 * whose event is still waiting in that batch, and a new connection may take
 * the number. The old event must not reach the new connection: a stale hang-up
 * would delete its registration and tear it down with no answer.
 *
 * The rows run the real notifier on real epoll. The batch is forced: the
 * shard's worker is held inside a callback while two fds of the shard are made
 * ready, so its next epoll_wait returns both. Whichever is dispatched first
 * replaces the other: deregister, close, a new socket on the same number, a
 * registration with another priv. The order of the two does not matter.
 * Every registration carries the same gen: the proxy counts it per connection
 * shell, so two shells can carry equal values and gen cannot tell them apart.
 *
 * The control rows change the event mask in place in each way the notifier
 * offers; the fd's events must still be dispatched afterwards.
 *
 * A setup step that fails exits 2 and says nothing about the notifier.
 *
 * Run by `make test_nstale` (ASan + UBSan) and `make test_shard`.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <signal.h>
#include <stdatomic.h>
#include <pthread.h>
#include <semaphore.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>

#include "notify.h"

__thread volatile sig_atomic_t g_llb_proxy_worker = 0;

#define N_RELAY 2
#define GEN     1
/* Fixed numbers, far above what the process opens: the shard of an unpinned
 * fd is its number modulo N_RELAY. */
#define FD_HOLD  200              /* shard 0 */
#define FD_OTHER 201              /* shard 1 */
#define FD_A     210
#define FD_B     212

static int failures = 0;
static int checks   = 0;

static void
check(const char *row, const char *name, int ok, long got)
{
  checks++;
  if (!ok) {
    failures++;
  }
  printf("%s %-10s %s (%ld)\n", ok ? "ok  " : "FAIL", row, name, got);
}

#define SETUP(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      printf("SETUP failed at line %d: %s\n", __LINE__, #cond);                \
      fflush(stdout);                                                          \
      _exit(2);                                                                \
    }                                                                          \
  } while (0)

typedef struct conn {
  int fd;                         /* the registered end */
  int peer;                       /* the end the test drives */
  atomic_int events;              /* dispatches that carried this priv */
  atomic_int bytes;
  atomic_int worker;              /* the worker of the last dispatch */
  atomic_int destroyed;
} conn_t;

static void *g_ns;
static conn_t *g_hold, *g_other;  /* one fd of each shard, never replaced */
static atomic_int g_block;        /* the next dispatch of g_hold waits */
static sem_t g_held, g_go;

/* The replacement the first dispatched of g_pair[] makes, once a row. */
static atomic_int g_armed;
static conn_t *_Atomic g_pair[2]; /* a late callback reads it as a row sets it */
static int g_replace_self;
static int g_pin_fd;
static conn_t *g_new;
static sem_t g_replaced;

/* A socket pair whose registered end sits on number `fd`. */
static conn_t *
conn_on(int fd)
{
  conn_t *c = calloc(1, sizeof(*c));
  int sv[2];

  SETUP(c != NULL);
  SETUP(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  SETUP(dup2(sv[0], fd) == fd);
  SETUP(close(sv[0]) == 0);
  c->fd = fd;
  c->peer = sv[1];
  atomic_store(&c->worker, -1);
  return c;
}

static void
conn_end(conn_t *c)
{
  (void)notify_deregister_ent(g_ns, c->fd);
  close(c->fd);
  if (c->peer >= 0) {
    close(c->peer);
  }
}

static void
replace(conn_t *old)
{
  SETUP(notify_deregister_ent(g_ns, old->fd) == 0);
  SETUP(close(old->fd) == 0);
  g_new = conn_on(old->fd);
  SETUP(notify_add_ent_pinned(g_ns, g_new->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                              g_new, GEN, g_pin_fd) == 0);
  sem_post(&g_replaced);
}

static int
cb_notify(int fd, notify_type_t type, void *priv, uint64_t gen)
{
  conn_t *c = priv;
  char buf[64];
  ssize_t n;

  (void)type;
  (void)gen;
  n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
  atomic_store(&c->worker, notify_worker_id());
  if (n > 0) {
    atomic_fetch_add(&c->bytes, (int)n);
  }
  atomic_fetch_add(&c->events, 1);

  if (c == g_hold && atomic_exchange(&g_block, 0)) {
    sem_post(&g_held);
    while (sem_wait(&g_go) != 0) {
    }
  } else if ((c == g_pair[0] || c == g_pair[1]) && atomic_exchange(&g_armed, 0)) {
    replace(g_replace_self ? c : (c == g_pair[0] ? g_pair[1] : g_pair[0]));
  }
  return 0;
}

static void
cb_destroy(void *priv)
{
  conn_t *c = priv;

  atomic_fetch_add(&c->destroyed, 1);
}

static void *
run_shards(void *arg)
{
  notify_start(arg);
  return NULL;
}

static int
wait_for(atomic_int *v, int want, int ms)
{
  struct timespec ts = { 0, 1000000L };

  for (int i = 0; i < ms && atomic_load(v) < want; i++) {
    nanosleep(&ts, NULL);
  }
  return atomic_load(v) >= want;
}

static void
wait_sem(sem_t *s)
{
  struct timespec ts;

  SETUP(clock_gettime(CLOCK_REALTIME, &ts) == 0);
  ts.tv_sec += 5;
  SETUP(sem_timedwait(s, &ts) == 0);
}

static int
send_byte(conn_t *c)
{
  return send(c->peer, "x", 1, MSG_NOSIGNAL) == 1;
}

/* One byte through the held fd: once it is dispatched, the batch its worker
 * was in when the byte was sent is done, deletes after callbacks included. */
static void
fence(void)
{
  int want = atomic_load(&g_hold->bytes) + 1;

  SETUP(send_byte(g_hold));
  SETUP(wait_for(&g_hold->bytes, want, 5000));
}

static void
hold_worker(void)
{
  atomic_store(&g_block, 1);
  SETUP(send_byte(g_hold));
  wait_sem(&g_held);
}

/* Two fds of the held worker's shard, both ready before it waits again. */
static void
ready_pair(int hangup)
{
  g_pair[0] = conn_on(FD_A);
  g_pair[1] = conn_on(FD_B);
  for (int i = 0; i < 2; i++) {
    SETUP(notify_add_ent_pinned(g_ns, g_pair[i]->fd, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                                g_pair[i], GEN, FD_HOLD) == 0);
  }
  hold_worker();
  for (int i = 0; i < 2; i++) {
    struct pollfd p = { .fd = g_pair[i]->fd, .events = POLLIN };

    if (hangup) {
      SETUP(close(g_pair[i]->peer) == 0);
      g_pair[i]->peer = -1;
    } else {
      SETUP(send_byte(g_pair[i]));
    }
    SETUP(poll(&p, 1, 1000) == 1);
  }
}

static void
later_byte(const char *row, conn_t *c)
{
  int want = atomic_load(&c->bytes) + 1;
  int ok;

  SETUP(send_byte(c));
  ok = wait_for(&c->bytes, want, 1000);
  check(row, "a byte sent to it later is dispatched", ok, atomic_load(&c->bytes));
}

static void
row_control(void)
{
  ready_pair(0);
  sem_post(&g_go);
  wait_for(&g_pair[0]->bytes, 1, 1000);
  wait_for(&g_pair[1]->bytes, 1, 1000);
  check("control", "both fds of one batch are dispatched",
        atomic_load(&g_pair[0]->bytes) == 1 && atomic_load(&g_pair[1]->bytes) == 1,
        atomic_load(&g_pair[0]->bytes) + atomic_load(&g_pair[1]->bytes));
  conn_end(g_pair[0]);
  conn_end(g_pair[1]);
}

/* The first dispatched of two replaces the other, whose event is waiting. */
static void
row_stale(const char *row, int hangup, int pin_fd)
{
  conn_t *old;

  g_replace_self = 0;
  g_pin_fd = pin_fd;
  ready_pair(hangup);
  atomic_store(&g_armed, 1);
  sem_post(&g_go);
  wait_sem(&g_replaced);
  fence();
  check(row, "the new registration gets no event of the old one",
        atomic_load(&g_new->events) == 0, atomic_load(&g_new->events));
  if (hangup) {
    check(row, "it is still registered", notify_ent_thr(g_ns, g_new->fd) >= 0,
          notify_ent_thr(g_ns, g_new->fd));
    check(row, "it was not destroyed", atomic_load(&g_new->destroyed) == 0,
          atomic_load(&g_new->destroyed));
  }
  if (pin_fd == FD_OTHER) {
    int want = atomic_load(&g_new->bytes) + 1;
    int thr = notify_ent_thr(g_ns, FD_OTHER);
    int ok;

    SETUP(thr != notify_ent_thr(g_ns, FD_HOLD));
    SETUP(send_byte(g_new));
    ok = wait_for(&g_new->bytes, want, 1000) && atomic_load(&g_new->worker) == thr;
    check(row, "a byte sent to it later is dispatched on its own shard", ok,
          atomic_load(&g_new->worker));
  } else {
    later_byte(row, g_new);
  }
  /* the replaced one is closed already; its number is the new one's */
  old = g_new->fd == g_pair[0]->fd ? g_pair[0] : g_pair[1];
  if (old->peer >= 0) {
    close(old->peer);
  }
  conn_end(old == g_pair[0] ? g_pair[1] : g_pair[0]);
  conn_end(g_new);
}

/* A callback replaces its own fd during a hang-up; the delete the notifier
 * makes after the callback is for the old registration. */
static void
row_own_hup(void)
{
  const char *row = "own-hup";

  g_replace_self = 1;
  g_pin_fd = FD_HOLD;
  g_pair[0] = g_pair[1] = conn_on(FD_A);
  SETUP(notify_add_ent_pinned(g_ns, FD_A, NOTI_TYPE_IN | NOTI_TYPE_HUP,
                              g_pair[0], GEN, FD_HOLD) == 0);
  atomic_store(&g_armed, 1);
  SETUP(close(g_pair[0]->peer) == 0);
  wait_sem(&g_replaced);
  fence();
  check(row, "it is still registered", notify_ent_thr(g_ns, g_new->fd) >= 0,
        notify_ent_thr(g_ns, g_new->fd));
  check(row, "it was not destroyed", atomic_load(&g_new->destroyed) == 0,
        atomic_load(&g_new->destroyed));
  later_byte(row, g_new);
  conn_end(g_new);
}

static int
gate_closed(void)
{
  return 0;
}

static int
gate_open(void)
{
  return 1;
}

/* The mask of a live registration changed in place: its events still come. */
static void
rows_mask(void)
{
  conn_t *c;

  c = conn_on(FD_A);
  SETUP(notify_add_ent(g_ns, FD_A, NOTI_TYPE_HUP, c, GEN) == 0);
  SETUP(notify_add_ent(g_ns, FD_A, NOTI_TYPE_IN | NOTI_TYPE_HUP, c, GEN) == 0);
  later_byte("mask", c);
  conn_end(c);

  c = conn_on(FD_A);
  SETUP(notify_add_ent(g_ns, FD_A, NOTI_TYPE_IN | NOTI_TYPE_HUP, c, GEN) == 0);
  SETUP(notify_disarm_ent(g_ns, FD_A) == 0);
  SETUP(notify_add_ent(g_ns, FD_A, NOTI_TYPE_IN | NOTI_TYPE_HUP, c, GEN) == 0);
  later_byte("disarm", c);
  conn_end(c);

  c = conn_on(FD_A);
  SETUP(notify_add_ent(g_ns, FD_A, NOTI_TYPE_IN | NOTI_TYPE_HUP, c, GEN) == 0);
  SETUP(notify_pause_ent(g_ns, FD_A, gate_closed) == 1);
  SETUP(notify_rearm_paused(g_ns, gate_open) == 1);
  later_byte("pause", c);
  conn_end(c);
}

int
main(void)
{
  notify_cbs_t cbs = { .notify = cb_notify, .pdestroy = cb_destroy };
  pthread_t thr;

  setvbuf(stdout, NULL, _IOLBF, 0);
  SETUP(sem_init(&g_held, 0, 0) == 0 && sem_init(&g_go, 0, 0) == 0 &&
        sem_init(&g_replaced, 0, 0) == 0);
  g_ns = notify_ctx_new(&cbs, N_RELAY);
  SETUP(g_ns != NULL);
  g_hold = conn_on(FD_HOLD);
  g_other = conn_on(FD_OTHER);
  SETUP(notify_add_ent(g_ns, FD_HOLD, NOTI_TYPE_IN | NOTI_TYPE_HUP, g_hold, GEN) == 0);
  SETUP(notify_add_ent(g_ns, FD_OTHER, NOTI_TYPE_IN | NOTI_TYPE_HUP, g_other, GEN) == 0);
  SETUP(pthread_create(&thr, NULL, run_shards, g_ns) == 0);

  row_control();
  row_stale("in", 0, FD_HOLD);
  row_stale("hup", 1, FD_HOLD);
  row_stale("shard", 0, FD_OTHER);
  row_own_hup();
  rows_mask();

  printf("\n%d checks, %d failures\n", checks, failures);
  fflush(stdout);
  /* The notifier has no destroy call and its workers still run. */
  _exit(failures ? 1 : 0);
}
