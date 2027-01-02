/* SPDX-License-Identifier: GPL-2.0 */

/* test_multi_read_served.c - several HTTP/1.1 requests in one read on a rule
 * that declares api_key_auth.
 *
 * The proxy itself runs here (proxy_main, proxy_add_entry): its framer, gate,
 * header edits and relay, over loopback sockets, with one rule and no host,
 * path or model per listener. Only the credential store and the token quota
 * are stand-ins. The backend records every byte that reaches it.
 *
 * Which listeners take the requests one at a time, each answered before the
 * next is looked at: sp_h1_one_at_a_time in sockproxy_http.c. */

#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "uthash.h"
#include "sockproxy_internal.h"
#include "sockproxy_notifier.h"
#include "sockproxy_ai_gw.h"
#include "sockproxy_ai_admit.h"
#include "sockproxy_fc.h"
#include "log.h"

/* ---- the credential store and the quota --------------------------------- */

/* Each token claim has an epoch of its own, so that one given back twice
 * does not make up for one left open. */
#define MAX_CLAIMS 4096
static _Atomic int claims;
static _Atomic int given_back[MAX_CLAIMS + 1];

static void
give_back(int64_t epoch)
{
  if (epoch > 0 && epoch <= MAX_CLAIMS)
    given_back[epoch]++;
}

static int
claims_open(void)
{
  int open = 0;

  for (int i = 1; i <= claims; i++)
    open += !given_back[i];
  return open;
}

/* "valid" may use every model; "limited" is known and may use none here. */
int
llb_ai_validate_key(char *key, char *model, ai_gw_decision_t *res)
{
  (void)model;
  if (!strcmp(key, "valid") || !strcmp(key, "limited"))
    strcpy(res->tenant_id, "tenant-1");
  if (!strcmp(key, "valid"))
    return 0;
  res->decision = strcmp(key, "limited") ? 1 : 2;
  return -1;
}

int
llb_ai_validate_bearer(char *bearer, char *model, char *profile, int flags,
                       ai_gw_decision_t *res)
{
  (void)model; (void)profile; (void)flags;
  if (!strcmp(bearer, "token")) {
    strcpy(res->tenant_id, "tenant-1");
    res->auth_flags = AI_GW_AUTHF_STRIP_AUTHZ;   /* a profile's default */
    return 0;
  }
  res->decision = 1;
  return -1;
}

int
llb_ai_token_quota_reserve(char *tenant, char *model, char *user, char *key,
                           char *svc, int prompt, int max, int dflt,
                           int64_t *epoch, int *granted, ai_gw_decision_t *res)
{
  (void)tenant; (void)model; (void)user; (void)key; (void)svc; (void)res;
  *epoch = ++claims;
  assert(*epoch <= MAX_CLAIMS);
  *granted = prompt + max + dflt;
  return 0;
}

void
llb_ai_token_quota_release(char *tenant, char *model, char *user, char *key,
                           char *svc, int toks, int64_t epoch)
{
  (void)tenant; (void)model; (void)user; (void)key; (void)svc; (void)toks;
  give_back(epoch);
}

int
llb_ai_token_quota_consume(char *tenant, char *model, char *user, char *key,
                           char *svc, int prompt, int complet, int estimated,
                           int toks, int64_t epoch, char *rid, int producer,
                           int auth_src, char *netid, ai_gw_decision_t *res,
                           ai_corr_t *corr)
{
  (void)tenant; (void)model; (void)user; (void)key; (void)svc; (void)prompt;
  (void)complet; (void)estimated; (void)toks; (void)rid; (void)producer;
  (void)auth_src; (void)netid; (void)res; (void)corr;
  give_back(epoch);
  return 0;
}

/* ---- the backend -------------------------------------------------------- */

#define CAP (1 << 20)
static pthread_mutex_t seen_lock = PTHREAD_MUTEX_INITIALIZER;
static char seen[CAP];
static size_t seen_len;

/* Length of the first whole request in b, 0 when it is not whole yet;
 * *head gets the length of its head, the empty lines before it included. A
 * chunked body ends at its first empty chunk. */
static size_t
one_request(const char *b, size_t n, size_t *head)
{
  size_t skip = 0, body = 0;
  const char *e;

  while (skip < n && (b[skip] == '\r' || b[skip] == '\n'))
    skip++;
  e = memmem(b + skip, n - skip, "\r\n\r\n", 4);
  if (!e)
    return 0;
  *head = (size_t)(e - b) + 4;
  for (const char *l = b + skip; l < e; l = strchr(l, '\n') + 1) {
    if (!strncasecmp(l, "Content-Length:", 15))
      body = strtoul(l + 15, NULL, 10);
    if (!strncasecmp(l, "Transfer-Encoding:", 18)) {
      const char *z = memmem(e + 2, n - *head + 2, "\r\n0\r\n\r\n", 7);
      if (!z)
        return 0;
      body = (size_t)(z - b) + 7 - *head;
    }
  }
  return *head + body <= n ? *head + body : 0;
}

static void *
backend_conn(void *arg)
{
  int fd = (int)(intptr_t)arg;
  char *b = calloc(1, CAP);
  size_t n = 0, len, head;
  ssize_t r;

  assert(b);
  while (n < CAP - 1 && (r = recv(fd, b + n, CAP - 1 - n, 0)) > 0) {
    pthread_mutex_lock(&seen_lock);
    if (seen_len + (size_t)r < sizeof(seen)) {
      memcpy(seen + seen_len, b + n, (size_t)r);
      seen_len += (size_t)r;
    }
    pthread_mutex_unlock(&seen_lock);
    n += (size_t)r;
    while ((len = one_request(b, n, &head)) > 0) {
      static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
      if (memmem(b, head, "X-Slow:", 7))
        usleep(600000);
      if (send(fd, ok, sizeof(ok) - 1, MSG_NOSIGNAL) < 0)
        break;
      memmove(b, b + len, n - len);
      n -= len;
      b[n] = '\0';
    }
  }
  close(fd);
  free(b);
  return NULL;
}

static void *
backend_accept(void *arg)
{
  int lfd = (int)(intptr_t)arg, fd;
  pthread_t t;

  while ((fd = accept(lfd, NULL, NULL)) >= 0) {
    assert(!pthread_create(&t, NULL, backend_conn, (void *)(intptr_t)fd));
    pthread_detach(t);
  }
  return NULL;
}

/* ---- the listeners ------------------------------------------------------ */

static int
bound_socket(uint16_t *port)
{
  struct sockaddr_in a = { .sin_family = AF_INET };
  socklen_t l = sizeof(a);
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(fd >= 0 && !bind(fd, (struct sockaddr *)&a, sizeof(a)));
  assert(!getsockname(fd, (struct sockaddr *)&a, &l));
  *port = a.sin_port;
  return fd;
}

/* api_key_auth: 0 not declared, 1 required, 2 disabled, 3 jwt,
 * 4 apikey-or-jwt. sse is the rule's sse_mode; ai_gw_mode as the rule's
 * conversion derives it; llmd is its fc_llmd_headers. */
static uint16_t
listener_llmd(int policy, int sse, int llmd, uint16_t be_port)
{
  static uint32_t id;
  proxy_arg_t *arg = calloc(1, sizeof(*arg));
  proxy_ent_t key = { .xip = htonl(INADDR_LOOPBACK), .protocol = IPPROTO_TCP };
  int fd = bound_socket(&key.xport);

  assert(arg);
  close(fd);
  arg->_id = ++id;
  arg->n_eps = 1;
  arg->eps[0] = (proxy_ent_t){ .xip = htonl(INADDR_LOOPBACK), .xport = be_port,
                               .protocol = IPPROTO_TCP, .weight = 1 };
  arg->apikey_auth = (uint8_t)policy;
  arg->sse_mode = (uint8_t)sse;
  arg->ai_gw_mode = sse || (policy != 0 && policy != 2);
  arg->fc_llmd_headers = llmd ? FC_RULE_SWITCH_ON : FC_RULE_SWITCH_INHERIT;
  assert(proxy_add_entry(&key, arg) == 0);
  return key.xport;
}

static uint16_t
listener(int policy, int sse, uint16_t be_port)
{
  return listener_llmd(policy, sse, 0, be_port);
}

/* A network-identity binding that forwards identity names these services. */
static void
forward_identity(const uint16_t *ports, int n)
{
  static char ident[4][64];
  const char *list[4];
  uint8_t flags[4];

  assert(n <= 4);
  for (int i = 0; i < n; i++) {
    ai_gw_svc_ident(htonl(INADDR_LOOPBACK), ports[i], ident[i], sizeof(ident[i]));
    list[i] = ident[i];
    flags[i] = AI_GW_NETID_BOUND | AI_GW_NETID_FWD;
  }
  ai_gw_netid_bound_set(list, flags, n, 0);
}

/* ---- the client --------------------------------------------------------- */

static int rows, bad;

static void
row(int ok, const char *name, const char *what)
{
  rows++;
  bad += !ok;
  printf("%s %s: %s\n", ok ? "PASS" : "FAIL", name, what);
}

static double
now(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int
dial(uint16_t port)
{
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = port };
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(fd >= 0 && !connect(fd, (struct sockaddr *)&a, sizeof(a)));
  return fd;
}

/* The status codes that come back, "200 200 "; stops at `want` answers of
 * 200, at the end of the connection (*eof) or after 5 seconds. */
static void
answers(int fd, int want, char *out, size_t cap, int *eof)
{
  char b[32768];
  size_t n = 0;
  double end = now() + 5;

  *eof = 0;
  out[0] = '\0';
  while (now() < end && n < sizeof(b) - 1) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int got = 0;

    if (poll(&p, 1, 100) > 0) {
      ssize_t r = recv(fd, b + n, sizeof(b) - 1 - n, 0);
      if (r <= 0) {
        *eof = 1;
        break;
      }
      n += (size_t)r;
    }
    b[n] = '\0';
    for (char *s = b; (s = strstr(s, "\r\n\r\nok")); s++)
      got++;
    if (got >= want)
      break;
  }
  b[n] = '\0';
  for (char *s = b; (s = strstr(s, "HTTP/1.1 ")); s += 9)
    snprintf(out + strlen(out), cap - strlen(out), "%.3s ", s + 9);
}

static void
put(int fd, const char *s)
{
  assert(send(fd, s, strlen(s), MSG_NOSIGNAL) == (ssize_t)strlen(s));
}

/* Requests, heads that name `field`, and whether the bodies are, in order,
 * the bytes of `bodies`. */
static void
backend_saw(int *reqs, const char *field, int *named, const char *bodies, int *same)
{
  static char b[CAP], got[CAP];
  size_t n, off = 0, len, head, g = 0;

  pthread_mutex_lock(&seen_lock);
  memcpy(b, seen, seen_len);
  n = seen_len;
  pthread_mutex_unlock(&seen_lock);
  b[n] = '\0';
  *reqs = *named = 0;
  while (off < n && (len = one_request(b + off, n - off, &head)) > 0) {
    ++*reqs;
    for (const char *l = b + off; l < b + off + head - 2; l = strchr(l, '\n') + 1)
      *named += !strncasecmp(l, field, strlen(field));
    memcpy(got + g, b + off + head, len - head);
    g += len - head;
    off += len;
  }
  got[g] = '\0';
  while (off < n && (b[off] == '\r' || b[off] == '\n'))
    off++;     /* an empty line after the last request */
  *same = off == n && !strcmp(got, bodies);
}

static void
forget(void)
{
  pthread_mutex_lock(&seen_lock);
  seen_len = 0;
  pthread_mutex_unlock(&seen_lock);
}

/* n requests answered 200, all at the backend with `keys` X-Api-Key and
 * `authz` Authorization fields left in their heads and the bodies as sent. */
static void
served_on(int fd, const char *name, int n, int keys, int authz, const char *bodies)
{
  char st[320], want[320] = "", what[800];
  int eof, reqs, k, a, same;

  for (int i = 0; i < n; i++)
    strcat(want, "200 ");
  answers(fd, n, st, sizeof(st), &eof);
  backend_saw(&reqs, "X-Api-Key:", &k, bodies, &same);
  backend_saw(&reqs, "Authorization:", &a, bodies, &same);
  snprintf(what, sizeof(what), "answers %s(want %s) backend: %d requests, %d X-Api-Key (want %d), "
           "%d Authorization (want %d), bodies %s", st, want, reqs, k, keys, a, authz,
           same ? "as sent" : "CHANGED");
  row(!strcmp(st, want) && reqs == n && k == keys && a == authz && same, name, what);
}

static void
served(uint16_t port, const char *name, const char *sent, int n, int keys, int authz,
       const char *bodies)
{
  int fd = dial(port);

  forget();
  put(fd, sent);
  served_on(fd, name, n, keys, authz, bodies);
  close(fd);
}

/* The same requests in two reads. */
static void
served_in_two(uint16_t port, const char *name, const char *sent, const char *rest,
              int n, int keys, int authz, const char *bodies)
{
  int fd = dial(port);

  forget();
  put(fd, sent);
  usleep(100000);
  put(fd, rest);
  served_on(fd, name, n, keys, authz, bodies);
  close(fd);
}

/* Claims still open after at most 3 seconds. */
static int
claims_settle(void)
{
  double end = now() + 3;

  while (claims_open() && now() < end)
    usleep(10000);
  return claims_open();
}

static size_t
backend_bytes(void)
{
  size_t n;

  pthread_mutex_lock(&seen_lock);
  n = seen_len;
  pthread_mutex_unlock(&seen_lock);
  return n;
}

static int
backend_count(const char *text)
{
  int n = 0;

  pthread_mutex_lock(&seen_lock);
  for (size_t i = 0; i + strlen(text) <= seen_len; i++)
    n += !strncasecmp(seen + i, text, strlen(text));
  pthread_mutex_unlock(&seen_lock);
  return n;
}

/* On an open connection: n requests are answered 200, then the next one gets
 * `code` and the connection ends. `code` is "" where the next one has not all
 * arrived: no more is answered and the connection stays open. The backend has
 * the n requests, with `bodies` (NULL: a part of the next one is there too),
 * no credential, and no token claim is left open. `rest` as in refused_on. */
static void
in_turn_on(int fd, const char *name, const char *sent, const char *rest, int n,
           const char *code, const char *bodies)
{
  char st[64], want[64] = "", what[320];
  int eof, more, reqs, k, same, creds, open;

  put(fd, sent);
  if (rest) {
    usleep(100000);
    put(fd, rest);
  }
  for (int i = 0; i < n; i++)
    strcat(want, "200 ");
  if (*code)
    strcat(strcat(want, code), " ");
  answers(fd, n + (*code != 0), st, sizeof(st), &eof);
  more = !eof && poll(&(struct pollfd){ .fd = fd, .events = POLLIN }, 1, 500) > 0;
  backend_saw(&reqs, "X-Api-Key:", &k, bodies ? bodies : "", &same);
  creds = backend_count("X-Api-Key:") + backend_count("Authorization:");
  close(fd);
  usleep(50000);
  open = claims_settle();
  snprintf(what, sizeof(what), "answers %s(want %s) %s (want %s), backend: %d requests (want %d), "
           "bodies %s, %d credentials, %d token claims left open", st, want,
           eof ? "closed" : more ? "MORE SENT" : "open", *code ? "closed" : "open", reqs, n,
           !bodies ? "not compared" : same ? "as sent" : "CHANGED", creds, open);
  row(!strcmp(st, want) && eof == (*code != 0) && !more && reqs == n && (same || !bodies) &&
      !creds && !open, name, what);
}

/* The same as a connection's first read. */
static void
in_turn(uint16_t port, const char *name, const char *sent, const char *rest, int n,
        const char *code, const char *bodies)
{
  forget();
  in_turn_on(dial(port), name, sent, rest, n, code, bodies);
}

/* On an open connection: one answer `code` (none when it is ""), the
 * connection ended, no byte more at the backend, and no token claim left
 * open. `rest`, if any, is sent as a second read. */
static void
refused_on(int fd, const char *name, const char *sent, const char *rest, const char *code)
{
  char st[64], what[200];
  int eof, open, c0 = claims;
  size_t before = backend_bytes(), more;

  put(fd, sent);
  if (rest) {
    usleep(100000);
    put(fd, rest);
  }
  answers(fd, 2, st, sizeof(st), &eof);
  close(fd);
  usleep(50000);
  open = claims_settle();
  more = backend_bytes() - before;
  snprintf(what, sizeof(what), "answer %s(want %s) %s, %zu bytes at the backend, "
           "%d of %d token claims left open", st, code,
           eof ? "closed" : "STILL OPEN", more, open, claims - c0);
  row(!strncmp(st, code, 3) && strlen(st) == (*code ? 4 : 0) && eof && !more && !open, name, what);
}

/* The same as a connection's first read. */
static void
refused(uint16_t port, const char *name, const char *sent, const char *rest,
        const char *code)
{
  char what[160];
  int open = claims_settle();

  if (open) {
    snprintf(what, sizeof(what), "not run: %d token claims of earlier rows are still open", open);
    row(0, name, what);
    return;
  }
  forget();
  refused_on(dial(port), name, sent, rest, code);
}

#define BODY "{\"model\":\"m\",\"max_tokens\":8,\"prompt\":\"hi\"}"
_Static_assert(sizeof(BODY) - 1 == 42, "the Content-Length below");
#define POST(h) "POST /v1/completions HTTP/1.1\r\nHost: h\r\n" \
                "Content-Type: application/json\r\nContent-Length: 42\r\n" h "\r\n" BODY
#define GET(h)  "GET /v1/models HTTP/1.1\r\nHost: h\r\n" h "\r\n"
#define KEY     "X-Api-Key: valid\r\n"
#define LIMITED "X-Api-Key: limited\r\n"
#define WRONG   "X-Api-Key: wrong\r\n"
#define BEARER  "Authorization: Bearer valid\r\n"
#define TOKEN   "Authorization: Bearer token\r\n"
/* A body whose lines look like a head with a key in it. */
#define TRAP    "\r\nX-Api-Key: valid\r\n\r\nGET / HTTP/1.1\r\nX-Api-Key: valid\r\n\r\n"
_Static_assert(sizeof(TRAP) - 1 == 58, "the Content-Length below");
#define PUT(h)  "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n" \
                "Content-Length: 58\r\n" h "\r\n" TRAP

/* A chunked body, whole; its chunks as they are sent. */
#define CHUNKS  "2a\r\n" BODY "\r\n0\r\n\r\n"
#define CHUNKED(type, h) "POST /v1/completions HTTP/1.1\r\nHost: h\r\nContent-Type: " type \
                "\r\nTransfer-Encoding: chunked\r\n" h "\r\n"

/* A last request whose body is cut over two reads. */
#define CUT_HEAD(h) "POST /v1/completions HTTP/1.1\r\nHost: h\r\n" \
                    "Content-Type: application/json\r\nContent-Length: 42\r\n" h "\r\n"
#define CUT_FIRST POST(KEY) CUT_HEAD(KEY) "{\"model\":\"m\","
#define CUT_REST  "\"max_tokens\":8,\"prompt\":\"hi\"}"

/* The shapes of several requests a listener that declares nothing relays as
 * they come: each is served on `port` too, with `keys` fields per request
 * left at the backend. ai: the rule counts as an AI gateway's. */
static void
shapes(uint16_t port, const char *rule, int keys, int ai)
{
  static char near_limit[768 * 1024 + 1024], sent[sizeof(near_limit)], name[192];
  /* TestEppPdNonPdPipeline: a body 64 bytes under the inspected size, cut 64
   * bytes before its end; the rest comes with the next request. */
  const size_t blen = 768 * 1024 - 64;
  const char *open = "{\"model\":\"alias\",\"prompt\":\"", *end = "\",\"max_tokens\":16}";
  static char rest[1024];
  int h;

#define NAME(what) (snprintf(name, sizeof(name), "%s: %s", rule, what), name)
  served(port, NAME("a chunked JSON request, then one"),
         CHUNKED("application/json", KEY) CHUNKS GET(KEY), 2, 2 * keys, 0, CHUNKS);
  served(port, NAME("a chunked text request, then one"),
         CHUNKED("text/plain", KEY) CHUNKS GET(KEY), 2, 2 * keys, 0, CHUNKS);
  served_in_two(port, NAME("a last request whose body has arrived in part"),
                CUT_FIRST, CUT_REST, 2, 2 * keys, 0, BODY BODY);
  served(port, NAME("empty lines between the requests and after them"),
         POST(KEY) "\r\n" GET(KEY) "\r\n\r\n" GET(KEY) "\r\n", 3, 3 * keys, 0, BODY);
  served(port, NAME("the last one closes the connection"),
         POST(KEY) GET(KEY "Connection: close\r\n"), 2, 2 * keys, 0, BODY);

  memset(near_limit, 'x', blen);
  memcpy(near_limit, open, strlen(open));
  memcpy(near_limit + blen - strlen(end), end, strlen(end));
  near_limit[blen] = '\0';
  h = snprintf(sent, sizeof(sent), "POST /v1/completions HTTP/1.1\r\nHost: h\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\n" KEY "\r\n", blen);
  memcpy(sent + h, near_limit, blen - 64);
  sent[(size_t)h + blen - 64] = '\0';
  snprintf(rest, sizeof(rest), "%s%s", near_limit + blen - 64,
           "GET /v1/models HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n" KEY
           "Connection: close\r\n\r\n");
  /* Without the AI gateway's parse the second read is relayed as it comes,
   * and one that begins inside a body keeps the key of a later head. */
  if (ai || keys)
    served_in_two(port, NAME("the end of a body near the size limit, then one"),
                  sent, rest, 2, 2 * keys, 0, near_limit);
  else
    served_in_two(port, NAME("the end of a body near the size limit, then one: KNOWN "
                             "LIMITATION, the second X-Api-Key is not removed"),
                  sent, rest, 2, 1, 0, near_limit);
#undef NAME
}

/* A request whose body is relayed as it comes, then the end of that body and
 * the next request in one read: the first is at the backend already, the
 * second is checked and stripped on its own. `first` and `next` are the
 * credential lines. */
static void
after_stream(uint16_t port, const char *rule, int kind, const char *first, const char *next,
             const char *what)
{
  static const char *const kinds[] = { "text by length", "chunked text", "chunked JSON" };
  static char body[100400], start[1024], tail[2048], name[160];
  static const char json[] = "{\"model\":\"m\",\"prompt\":\"";
  size_t cut, len;
  int fd = dial(port), h;

  h = snprintf(start, sizeof(start), "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: %s\r\n%s\r\n%s\r\n",
               kind == 2 ? "application/json" : "text/plain",
               kind ? "Transfer-Encoding: chunked" : "Content-Length: 100000", first);
  assert(h < (int)sizeof(start));
  if (kind) {
    /* 100000 = 0x186a0 */
    memset(body, 'b', sizeof(body));
    memcpy(body, "186a0\r\n", 7);
    if (kind == 2) {
      memcpy(body + 7, json, sizeof(json) - 1);
      memcpy(body + 7 + 100000 - 2, "\"}", 2);
    }
    memcpy(body + 7 + 100000, "\r\n0\r\n\r\n", 8);
    len = 100014;
  } else {
    memset(body, 'b', 100000);
    len = 100000;
  }
  body[len] = '\0';
  cut = len - 100;
  forget();
  put(fd, start);
  assert(send(fd, body, cut, MSG_NOSIGNAL) == (ssize_t)cut);
  usleep(300000);
  assert(snprintf(tail, sizeof(tail), "%sGET /v1/models HTTP/1.1\r\nHost: h\r\n%s\r\n",
                  body + cut, next) < (int)sizeof(tail));
  snprintf(name, sizeof(name), "%s, the end of a streamed body (%s), then the next: %s",
           rule, kinds[kind], what);
  put(fd, tail);
  served_on(fd, name, 2, 0, 0, body);
  close(fd);
}

/* On a rule that enforces api_key_auth: a read with several requests, the
 * last of which has not all arrived. The ones before it are answered; it is
 * decided once it is whole, and a large text body goes on as it comes. */
static void
unfinished_last(uint16_t port)
{
#define LARGE(h) "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n" \
                 "Content-Length: 100000\r\n" h "\r\nbbbb"
  static const char text[] = LARGE(KEY);
  static char sent[1024];
  int fd;

#define NAME(what) "required, a last request whose body has arrived in part, " what ": the ones before it answered"
  in_turn(port, NAME("no key"), POST(KEY) CUT_HEAD("") "{", NULL, 1, "", BODY);
  in_turn(port, NAME("a restricted key"), POST(KEY) CUT_HEAD(LIMITED) "{", NULL, 1, "", BODY);
  assert(snprintf(sent, sizeof(sent), "%s%s", POST(KEY), text) < (int)sizeof(sent));
  in_turn(port, NAME("a large text body"), sent, NULL, 1, "", NULL);
  in_turn(port, NAME("the third of three"), POST(KEY) GET(KEY) CUT_HEAD(KEY) "{", NULL, 2, "", BODY);
  in_turn(port, NAME("its head cut over two reads"), POST(KEY) "POST /v1/compl",
          "etions HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
          "Content-Length: 42\r\n" KEY "\r\n{", 1, "", BODY);
  fd = dial(port);
  forget();
  put(fd, GET(KEY));
  served_on(fd, "required, kept connection, before an unfinished last request", 1, 0, 0, "");
  forget();
  in_turn_on(fd, NAME("in a later read of a kept connection"), POST(KEY) CUT_HEAD(KEY) "{",
             NULL, 1, "", BODY);
  /* No byte of it is at the backend before its key is checked: not while its
   * body is awaited, not once that is whole, and not of a large text body,
   * which is checked at its head. */
  in_turn(port, NAME("a wrong key"), POST(KEY) CUT_HEAD(WRONG) "{", NULL, 1, "", BODY);
  in_turn(port, NAME("a wrong key, then the rest of the body: the gate's answer"), POST(KEY) CUT_HEAD(WRONG)
          "{\"model\":\"m\",", CUT_REST, 1, "401", BODY);
  in_turn(port, NAME("a large text body, no key: the gate's answer"), POST(KEY) LARGE(""), NULL, 1, "401", BODY);
  in_turn(port, NAME("a large text body, a wrong key: the gate's answer"), POST(KEY) LARGE(WRONG), NULL,
          1, "401", BODY);
  refused(port, "required, none, then one whose body has arrived in part: the gate's answer",
          POST("") CUT_HEAD(KEY) "{", NULL, "401");
#undef LARGE
#undef NAME
}

/* A rule whose gate or header edit takes one request at a time: one is served,
 * and two in a read are, one after the other. `cred` is the credential line. */
static void
one_a_read(uint16_t port, const char *rule, const char *cred)
{
  static char one[512], two[1024], name[160];
  int fd;

  assert(snprintf(one, sizeof(one), "GET /v1/models HTTP/1.1\r\nHost: h\r\n%s\r\n", cred) <
         (int)sizeof(one));
  assert(snprintf(two, sizeof(two), "%s%s", one, one) < (int)sizeof(two));
#define NAME(what) (snprintf(name, sizeof(name), "%s: %s", rule, what), name)
  served(port, NAME("one request"), one, 1, 0, 0, "");
  served(port, NAME("two requests in one read"), two, 2, 0, 0, "");
  fd = dial(port);
  forget();
  put(fd, one);
  served_on(fd, NAME("kept connection, first request"), 1, 0, 0, "");
  forget();
  put(fd, one);
  served_on(fd, NAME("kept connection, the next in its own read"), 1, 0, 0, "");
  forget();
  put(fd, two);
  served_on(fd, NAME("kept connection, two requests in a later read"), 2, 0, 0, "");
  close(fd);
#undef NAME
}

/* A later read of a kept connection whose requests are none of them sent yet:
 * no answer is owed to the ones before the last. `cred` is the credential
 * line. */
#define BODY_N "{\"model\":\"n\",\"max_tokens\":8,\"prompt\":\"hi\"}"
#define POST_N(h) "POST /v1/completions HTTP/1.1\r\nHost: h\r\n" \
                "Content-Type: application/json\r\nContent-Length: 42\r\n" h "\r\n" BODY_N
static void
unsent(uint16_t port, const char *rule, const char *cred)
{
  static char m[512], n[512], get[256], two_hosts[512], sent[1536], name[160];
  int fd;

  snprintf(m, sizeof(m), "%s%s\r\n%s", "POST /v1/completions HTTP/1.1\r\nHost: h\r\n"
           "Content-Type: application/json\r\nContent-Length: 42\r\n", cred, BODY);
  snprintf(n, sizeof(n), "%s%s\r\n%s", "POST /v1/completions HTTP/1.1\r\nHost: h\r\n"
           "Content-Type: application/json\r\nContent-Length: 42\r\n", cred, BODY_N);
  snprintf(get, sizeof(get), "GET /v1/models HTTP/1.1\r\nHost: h\r\n%s\r\n", cred);
  snprintf(two_hosts, sizeof(two_hosts), "GET /v1/models HTTP/1.1\r\nHost: h\r\nHost: i\r\n%s\r\n", cred);
#define NAME(what) (snprintf(name, sizeof(name), "%s, kept connection, %s", rule, what), name)
#define KEPT(what, a, b, bodies) do {                                       \
    fd = dial(port);                                                        \
    forget();                                                               \
    put(fd, m);                                                             \
    served_on(fd, NAME("the first request"), 1, 0, 0, BODY);                \
    forget();                                                               \
    snprintf(sent, sizeof(sent), "%s%s", a, b);                             \
    put(fd, sent);                                                          \
    served_on(fd, NAME(what), 2, 0, 0, bodies);                             \
    close(fd);                                                              \
  } while (0)
  KEPT("two of one model in a read", m, m, BODY BODY);
  KEPT("two in a read, the last names another model", m, n, BODY BODY_N);
  KEPT("two in a read, the last a GET", m, get, BODY);
  fd = dial(port);
  forget();
  put(fd, m);
  served_on(fd, NAME("the first request"), 1, 0, 0, BODY);
  snprintf(sent, sizeof(sent), "%s%s", m, two_hosts);
  forget();
  in_turn_on(fd, NAME("a request and one with a second Host in a read: answered, then the 400"),
             sent, NULL, 1, "400", BODY);
#undef KEPT
#undef NAME
}

/* The same with an answer that is owed: the requests behind it wait for it.
 * n, code and bodies as in in_turn_on, the owed request counted. */
static void
unsent_behind_owed(uint16_t port, const char *name, const char *sent, int n, const char *code,
                   const char *bodies)
{
  int fd = dial(port);

  forget();
  put(fd, POST(""));
  served_on(fd, "with sse_mode, kept connection, the first request", 1, 0, 0, BODY);
  forget();
  put(fd, POST("X-Slow: 1\r\n"));
  usleep(200000);
  in_turn_on(fd, name, sent, NULL, n, code, bodies);
}

int
main(void)
{
  uint16_t be_port, none, required, disabled, disabled_sse, none_sse, jwt, either, fwd[2], llmd[2];
  int be = bound_socket(&be_port), fd;
  pthread_t t;
  static char many[8192];

  setvbuf(stdout, NULL, _IOLBF, 0);
  signal(SIGPIPE, SIG_IGN);
  log_set_level(LOG_FATAL);
  assert(!listen(be, 64));
  assert(!pthread_create(&t, NULL, backend_accept, (void *)(intptr_t)be));
  assert(proxy_main(NULL, NULL, NULL, 0) == 0);
  none = listener(0, 0, be_port);
  required = listener(1, 0, be_port);
  disabled = listener(2, 0, be_port);
  jwt = listener(3, 0, be_port);
  either = listener(4, 0, be_port);
  disabled_sse = listener(2, 1, be_port);
  none_sse = listener(0, 1, be_port);
  for (int i = 0; i < 2; i++) {
    fwd[i] = listener(i + 1, 0, be_port);
    llmd[i] = listener_llmd(i + 1, i, 1, be_port);
  }
  forward_identity(fwd, 2);

  /* One request a read: the controls. */
  served(required, "one request, X-Api-Key", POST(KEY), 1, 0, 0, BODY);
  served(required, "one request, Bearer key", POST(BEARER), 1, 0, 0, BODY);
  refused(required, "one request, no key", POST(""), NULL, "401");
  served(disabled, "disabled, one request, X-Api-Key", POST(KEY), 1, 0, 0, BODY);

  served(none, "not declared, two requests", POST(KEY) GET(KEY), 2, 2, 0, BODY);
  served(none, "not declared, two Bearer values", POST(BEARER) GET(BEARER), 2, 0, 2, BODY);
  served(disabled, "disabled, no key", POST("") GET(""), 2, 0, 0, BODY);
  served(disabled, "disabled, X-Api-Key on both", POST(KEY) GET(KEY), 2, 0, 0, BODY);
  served(disabled, "disabled, a Bearer value is not the gateway's", POST(BEARER) GET(BEARER),
         2, 0, 2, BODY);
  served(required, "required, valid and valid", POST(KEY) GET(KEY), 2, 0, 0, BODY);
  in_turn(required, "required, valid then none", POST(KEY) GET(""), NULL, 1, "401", BODY);
  in_turn(required, "required, valid then restricted", POST(KEY) GET(LIMITED), NULL, 1, "403", BODY);
  refused(required, "required, none then valid", POST("") GET(KEY), NULL, "401");
  refused(required, "required, restricted then valid", POST(LIMITED) GET(KEY), NULL, "403");

  served(required, "required, three heads", POST(KEY) POST(KEY) GET(KEY), 3, 0, 0, BODY BODY);
  served(required, "required, the key twice in the later heads",
         GET(KEY) GET(KEY KEY) GET("A: b\r\n" KEY "x-api-key: valid\r\n"), 3, 0, 0, "");
  served(required, "required, a body that looks like a head", PUT(KEY) PUT(KEY) GET(KEY),
         3, 0, 0, TRAP TRAP);
  served(disabled, "disabled, a body that looks like a head", PUT(KEY) PUT(KEY), 2, 0, 0,
         TRAP TRAP);
  served(required, "required, an Authorization for the engine stays",
         POST(KEY TOKEN) GET(KEY TOKEN), 2, 0, 2, BODY);

  /* The heads of at most 64 requests are found in one read. */
  many[0] = '\0';
  for (int i = 0; i < 64; i++)
    strcat(many, GET(KEY));
  served(disabled, "disabled, 64 requests", many, 64, 0, 0, "");
  strcat(many, GET(KEY));
  refused(disabled, "disabled, 65 requests: closed, nothing relayed", many, NULL, "");

  assert(snprintf(many, sizeof(many), "%s", POST(KEY)) < (int)sizeof(many));
  for (int i = 0; i < 64; i++)
    strcat(many, GET(KEY));
  served(required, "required, 65 requests: each alone, so no such limit", many, 65, 0, 0, BODY);

  /* A Bearer value is the gateway's key for one of them: removed there. */
  served(required, "Bearer, Bearer", POST(BEARER) GET(BEARER), 2, 0, 0, BODY);
  served(required, "X-Api-Key, Bearer", POST(KEY) GET(BEARER), 2, 0, 0, BODY);
  served(required, "Bearer, X-Api-Key", POST(BEARER) GET(KEY), 2, 0, 0, BODY);
  served(required, "X-Api-Key, Bearer, X-Api-Key", POST(KEY) GET(BEARER) GET(KEY), 3, 0, 0, BODY);
  served(required, "Bearer, X-Api-Key with bodies", POST(BEARER) POST(KEY), 2, 0, 0, BODY BODY);
  in_turn(required, "Bearer then none: the gate's answer", POST(BEARER) GET(""), NULL, 1, "401", BODY);
  in_turn(required, "Bearer then restricted: the gate's answer", POST(BEARER) GET(LIMITED), NULL,
          1, "403", BODY);
  refused(required, "none then Bearer: the gate's answer", POST("") GET(BEARER), NULL, "401");
  served_in_two(required, "Bearer, and a later head cut over two reads", POST(BEARER) "GET /v1/mod",
                "els HTTP/1.1\r\nHost: h\r\n" KEY "\r\n", 2, 0, 0, BODY);
  in_turn(required, "Bearer, and a later request whose body has arrived in part",
          POST(BEARER) "POST /v1/completions HTTP/1.1\r\nHost: h\r\n"
          "Content-Type: application/json\r\nContent-Length: 42\r\n" KEY "\r\n{", NULL, 1, "", BODY);
  unfinished_last(required);

  /* Rules whose gate or header edit takes one request at a time. */
  served(jwt, "jwt, two tokens", POST(TOKEN) GET(TOKEN), 2, 0, 0, BODY);
  served(either, "apikey-or-jwt, two keys", POST(KEY) GET(KEY), 2, 0, 0, BODY);
  one_a_read(jwt, "jwt", TOKEN);
  one_a_read(either, "apikey-or-jwt, a token", TOKEN);
  one_a_read(either, "apikey-or-jwt, a key", KEY);
  for (int kind = 0; kind < 3; kind++) {
    after_stream(jwt, "jwt", kind, TOKEN, TOKEN, "a token, a token");
    after_stream(either, "apikey-or-jwt", kind, KEY, TOKEN, "a key, a token");
  }
  one_a_read(fwd[0], "required, network identity forwarded", KEY);
  one_a_read(fwd[1], "disabled, network identity forwarded", KEY);
  one_a_read(llmd[0], "required, fc_llmd_headers on", KEY);
  one_a_read(llmd[1], "disabled with sse_mode, fc_llmd_headers on", KEY);
  ai_gw_class_on_set(1);
  one_a_read(required, "required, the class stage on", KEY);
  one_a_read(disabled_sse, "disabled with sse_mode, the class stage on", KEY);
  ai_gw_class_on_set(0);

  /* A later read of a kept connection. On this rule it is relayed. */
  fd = dial(disabled);
  forget();
  put(fd, GET(KEY));
  served_on(fd, "disabled, kept connection, first request", 1, 0, 0, "");
  forget();
  put(fd, POST(KEY) GET(KEY) GET(KEY));
  served_on(fd, "disabled, kept connection, three requests in a later read", 3, 0, 0, BODY);
  close(fd);
  /* A connection that is kept starts clean: what one read held is not
   * remembered in the next. */
  fd = dial(required);
  forget();
  put(fd, POST(BEARER));
  served_on(fd, "required, kept connection, Bearer alone", 1, 0, 0, BODY);
  forget();
  put(fd, POST(KEY) POST(KEY));
  served_on(fd, "required, kept connection, then two X-Api-Key requests", 2, 0, 0, BODY BODY);
  close(fd);

  for (int kind = 0; kind < 3; kind++) {
    after_stream(required, "required", kind, KEY, KEY, "X-Api-Key, X-Api-Key");
    after_stream(required, "required", kind, KEY, BEARER, "X-Api-Key, Bearer");
    after_stream(required, "required", kind, BEARER, KEY, "Bearer, X-Api-Key");
    after_stream(required, "required", kind, BEARER, BEARER, "Bearer, Bearer");
  }

  /* What an undeclared rule serves, one with disabled or required serves. */
  shapes(none, "not declared", 1, 0);
  shapes(disabled, "disabled", 0, 0);
  shapes(disabled_sse, "disabled with sse_mode", 0, 1);
  shapes(required, "required", 0, 1);
  unsent(none_sse, "with sse_mode", "");
  unsent(disabled_sse, "disabled with sse_mode", KEY);
  unsent(required, "required", KEY);
  unsent_behind_owed(none_sse, "with sse_mode, one that names another model behind an owed answer", POST_N(""), 2, "", BODY BODY_N);
  unsent_behind_owed(none_sse, "with sse_mode, two in a read behind an owed answer", POST("") POST_N(""), 3, "", BODY BODY BODY_N);
  unsent_behind_owed(none_sse, "with sse_mode, one with a second Host behind an owed answer",
                     "GET /v1/models HTTP/1.1\r\nHost: h\r\nHost: i\r\n\r\n", 1, "400", BODY);
  /* The control: nothing is declared, so api_key_auth plays no part. */
  served_in_two(none_sse, "not declared, with sse_mode: a last request whose body has arrived in part",
                CUT_FIRST, CUT_REST, 2, 2, 0, BODY BODY);

  snprintf(many, sizeof(many), "%d of %d left open", claims_settle(), (int)claims);
  row(claims_open() == 0, "every token claim of the run is given back", many);

  printf("test_multi_read_served: %d rows, %d failed\n", rows, bad);
  fflush(stdout);
  _exit(bad != 0);
}
