/* A listener with no certificate file of its own.
 *
 * Its context is built with no certificate and serves the names of the SNI
 * store: a handshake that names one is served that certificate, any other
 * handshake ends with a handshake_failure alert. Which listener has "no
 * certificate file" is decided by proxy_ssl_cfg_listener: the rule's host
 * directory when its server.crt is a regular file, else the default
 * directory when its server.crt is one, else none.
 *
 * The listener context is put together here as proxy_frontend_ctx_build puts
 * it together, and the handshakes are real ones, both sides in this process.
 * The directories are this test's own: PROXY_SSL_CERT_DIR and
 * PROXY_SSL_CERTID_DIR of this build, both under TEST_ROOT. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "uthash.h"
#include "sockproxy_internal.h"
#include "sockproxy_mtls.h"
#include "sockproxy_ssl.h"

proxy_struct_t *proxy_struct;
proxy_global_stats_t global_stats;

#define HANDSHAKE_FAILURE 40   /* TLS alert description (RFC 8446 6) */

/* A self-signed certificate whose CN names it, written with its key as
 * <dir>/<stem>.crt and <dir>/<stem>.key. With stray_key the key written is
 * another one. */
static void put_pair(const char *dir, const char *stem, const char *cn, int stray_key)
{
  char path[600];
  FILE *fp;
  EVP_PKEY *key = EVP_EC_gen("P-256");
  EVP_PKEY *other = stray_key ? EVP_EC_gen("P-256") : NULL;
  X509 *crt = X509_new();
  X509_NAME *name;

  mkdir(dir, 0700);
  assert(key && crt);
  assert(ASN1_INTEGER_set(X509_get_serialNumber(crt), 1) == 1);
  assert(X509_gmtime_adj(X509_getm_notBefore(crt), 0));
  assert(X509_gmtime_adj(X509_getm_notAfter(crt), 3600));
  assert(X509_set_pubkey(crt, key) == 1);
  name = X509_get_subject_name(crt);
  assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)cn, -1, -1, 0) == 1);
  assert(X509_set_issuer_name(crt, name) == 1);
  assert(X509_sign(crt, key, EVP_sha256()) > 0);

  snprintf(path, sizeof(path), "%s/%s.crt", dir, stem);
  assert((fp = fopen(path, "w")));
  assert(PEM_write_X509(fp, crt) == 1);
  fclose(fp);
  snprintf(path, sizeof(path), "%s/%s.key", dir, stem);
  assert((fp = fopen(path, "w")));
  assert(PEM_write_PrivateKey(fp, other ? other : key, NULL, NULL, 0, NULL, NULL) == 1);
  fclose(fp);
  X509_free(crt);
  EVP_PKEY_free(key);
  EVP_PKEY_free(other);
}

static const char *in_dir(const char *dir, const char *name)
{
  static char path[4][600];
  static int at;
  char *out = path[at++ % 4];

  snprintf(out, sizeof(path[0]), "%s/%s", dir, name);
  return out;
}

static void drop_dir(const char *path)
{
  static const char *files[] = {"server.crt", "server.key", "client.crt", "client.key"};
  char dir[600];

  snprintf(dir, sizeof(dir), "%s", path);   /* path may be one of in_dir's */
  for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    unlink(in_dir(dir, files[i]));
  rmdir(dir);
}

/* A listener's context as proxy_frontend_ctx_build makes it: the store's
 * default version range and ciphers, the listener's own certificate when
 * there is a file for one, the SNI callback and, with client_ca, client
 * certificates required from that CA. NULL when the certificate step fails. */
static SSL_CTX *listener_new(const char *site, const char *client_ca)
{
  SSL_CTX *ctx = proxy_server_ssl_ctx_init(NULL);

  assert(ctx);
  if (proxy_ssl_cfg_listener(ctx, site) != 0) {
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return NULL;
  }
  assert(SSL_CTX_set_tlsext_servername_callback(ctx, sni_servername_callback) == 1);
  assert(SSL_CTX_set_tlsext_servername_arg(ctx, NULL) == 1);
  if (client_ca) {
    proxy_arg_t *args = calloc(1, sizeof(*args));

    assert(args);
    args->frontend_mtls_mode = 2;
    snprintf(args->client_ca_path, sizeof(args->client_ca_path), "%s", client_ca);
    assert(mtls_configure_frontend(ctx, args) == 0);
    free(args);
  }
  return ctx;
}

/* The CN of a listener's own certificate, "none" when it has none and
 * "refused" when the context could not be built. */
static const char *own_cert(const char *site)
{
  static char cn[64];
  SSL_CTX *ctx = listener_new(site, NULL);
  X509 *crt;

  if (!ctx)
    return "refused";
  crt = SSL_CTX_get0_certificate(ctx);
  if (!crt)
    snprintf(cn, sizeof(cn), "none");
  else
    assert(X509_NAME_get_text_by_NID(X509_get_subject_name(crt), NID_commonName,
                                     cn, sizeof(cn)) > 0);
  SSL_CTX_free(ctx);
  return cn;
}

struct shake {
  int done;        /* both sides finished the handshake */
  int alert;       /* the alert the client read, -1 when none */
  int hellos;      /* ClientHello messages the client wrote */
  char cn[64];     /* CN of the certificate the client was shown, "" when none */
};

static void on_info(const SSL *ssl, int where, int ret)
{
  if (where & SSL_CB_READ_ALERT)
    ((struct shake *)SSL_get_app_data(ssl))->alert = ret & 0xff;
}

static void on_msg(int write_p, int version, int content_type, const void *buf,
                   size_t len, SSL *ssl, void *arg)
{
  (void)version;
  (void)ssl;
  if (write_p && content_type == SSL3_RT_HANDSHAKE && len > 0 &&
      ((const unsigned char *)buf)[0] == SSL3_MT_CLIENT_HELLO)
    ((struct shake *)arg)->hellos++;
}

/* One handshake step: 1 finished, 0 waiting for the peer, -1 ended in error. */
static int step(SSL *ssl)
{
  int rc = SSL_do_handshake(ssl);
  int err;

  if (rc == 1)
    return 1;
  err = SSL_get_error(ssl, rc);
  return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ? 0 : -1;
}

/* A handshake against the listener: the client names sni (NULL: no SNI) and
 * speaks one TLS version. With retry the server takes only a group the client
 * has sent no key share for, so a TLS 1.3 handshake goes through a
 * HelloRetryRequest and a second ClientHello. */
static struct shake shake(SSL_CTX *listener, SSL_CTX *client_ctx, const char *sni,
                          int version, int retry)
{
  struct shake sh = {.alert = -1};
  SSL *c = SSL_new(client_ctx), *s = SSL_new(listener);
  BIO *cb, *sb;
  X509 *peer;
  int cs = 0, ss = 0, after = 0;
  char byte;

  assert(c && s);
  assert(BIO_new_bio_pair(&cb, 0, &sb, 0) == 1);
  SSL_set_bio(c, cb, cb);
  SSL_set_bio(s, sb, sb);
  SSL_set_connect_state(c);
  SSL_set_accept_state(s);
  SSL_set_app_data(c, &sh);
  SSL_set_info_callback(c, on_info);
  SSL_set_msg_callback(c, on_msg);
  SSL_set_msg_callback_arg(c, &sh);
  assert(SSL_set_min_proto_version(c, version) == 1);
  assert(SSL_set_max_proto_version(c, version) == 1);
  if (sni)
    assert(SSL_set_tlsext_host_name(c, sni) == 1);
  if (retry) {
    assert(SSL_set1_groups_list(c, "X25519:P-384") == 1);
    assert(SSL_set1_groups_list(s, "P-384") == 1);
  }

  for (int i = 0; i < 40 && after < 3; i++) {
    if (cs == 0)
      cs = step(c);
    if (ss == 0)
      ss = step(s);
    if (cs == 1 && ss == 1)
      break;
    if (cs != 0 || ss != 0)
      after++;   /* one side is through or out: the other gets a few more turns */
  }
  /* A TLS 1.3 client is through before the server has judged its
   * certificate; what the server then says arrives as the next record. */
  if (cs == 1 && ss == -1)
    (void)SSL_read(c, &byte, 1);
  sh.done = cs == 1 && ss == 1;
  peer = SSL_get0_peer_certificate(c);
  if (peer)
    assert(X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName,
                                     sh.cn, sizeof(sh.cn)) > 0);
  if (sh.done)
    assert(SSL_version(c) == version && SSL_version(s) == version);
  ERR_clear_error();
  SSL_free(c);
  SSL_free(s);
  return sh;
}

static const int versions[] = {TLS1_3_VERSION, TLS1_2_VERSION};
#define N_VERSIONS (sizeof(versions) / sizeof(versions[0]))

/* Every handshake that names sni, in both versions, is served this CN. */
static void serves(SSL_CTX *listener, SSL_CTX *client, const char *sni, const char *cn)
{
  for (size_t v = 0; v < N_VERSIONS; v++) {
    struct shake sh = shake(listener, client, sni, versions[v], 0);

    assert(sh.done && sh.alert == -1 && sh.hellos == 1);
    assert(!strcmp(sh.cn, cn));
  }
}

/* Every such handshake ends with a handshake_failure alert and no
 * certificate shown. */
static void refuses(SSL_CTX *listener, SSL_CTX *client, const char *sni)
{
  for (size_t v = 0; v < N_VERSIONS; v++) {
    struct shake sh = shake(listener, client, sni, versions[v], 0);

    assert(!sh.done && sh.alert == HANDSHAKE_FAILURE && sh.cn[0] == '\0');
  }
}

int main(void)
{
  proxy_struct_t state = {0};
  const char *site_abs = TEST_ROOT "/abs";       /* a host directory given by its path */
  const char *client_dir = TEST_ROOT "/client";
  SSL_CTX *listener, *client, *client_cert;
  struct shake sh;

  proxy_struct = &state;
  assert(pthread_rwlock_init(&state.global_cert_lock, NULL) == 0);
  assert((client = SSL_CTX_new(TLS_client_method())));

  /* The directories this build reads: neither is there yet. */
  mkdir(TEST_ROOT, 0700);
  mkdir(PROXY_SSL_CERTID_DIR, 0700);
  assert(access(PROXY_SSL_CERT_DIR, F_OK) != 0);

  /* --- which listener has a certificate of its own ------------------------ */
  /* No file anywhere: none. A rule's host directory that is not there, or
   * holds no server.crt, is the same. */
  assert(!strcmp(own_cert(NULL), "none"));
  assert(!strcmp(own_cert(""), "none"));
  assert(!strcmp(own_cert("host.a"), "none"));
  assert(!strcmp(own_cert(site_abs), "none"));
  mkdir(PROXY_SSL_CERT_DIR, 0700);
  mkdir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), 0700);
  assert(!strcmp(own_cert("host.a"), "none"));
  /* A directory called server.crt (what a container runtime leaves where a
   * file to be mounted is missing) is no certificate file, and neither is a
   * link to nothing. */
  mkdir(in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.crt"), 0700);
  assert(!strcmp(own_cert("host.a"), "none"));
  mkdir(in_dir(PROXY_SSL_CERT_DIR, "server.crt"), 0700);
  assert(!strcmp(own_cert("host.a"), "none"));
  assert(!strcmp(own_cert(NULL), "none"));
  rmdir(in_dir(PROXY_SSL_CERT_DIR, "server.crt"));
  rmdir(in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.crt"));
  assert(symlink("nothing-here", in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.crt")) == 0);
  assert(!strcmp(own_cert("host.a"), "none"));
  unlink(in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.crt"));

  /* The default directory's pair, for a rule with no host directory and for
   * one whose host directory holds none. */
  put_pair(PROXY_SSL_CERT_DIR, "server", "default", 0);
  assert(!strcmp(own_cert(NULL), "default"));
  assert(!strcmp(own_cert("host.a"), "default"));
  assert(!strcmp(own_cert("host.b"), "default"));
  assert(!strcmp(own_cert(site_abs), "default"));
  /* The host directory's pair comes first. An absolute path is the
   * directory itself. */
  put_pair(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server", "host-a", 0);
  assert(!strcmp(own_cert("host.a"), "host-a"));
  assert(!strcmp(own_cert("host.b"), "default"));
  put_pair(site_abs, "server", "abs", 0);
  assert(!strcmp(own_cert(site_abs), "abs"));
  /* A link to a regular file is one. */
  mkdir(in_dir(PROXY_SSL_CERT_DIR, "host.l"), 0700);
  assert(symlink(in_dir(site_abs, "server.crt"),
                 in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.l"), "server.crt")) == 0);
  assert(symlink(in_dir(site_abs, "server.key"),
                 in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.l"), "server.key")) == 0);
  assert(!strcmp(own_cert("host.l"), "abs"));
  /* A certificate file that is there and does not load, or whose key does
   * not, is an error: the rule is refused, not served by another
   * certificate or by none. */
  unlink(in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.key"));
  assert(!strcmp(own_cert("host.a"), "refused"));
  put_pair(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server", "host-a", 1);
  assert(!strcmp(own_cert("host.a"), "refused"));
  {
    FILE *fp = fopen(in_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"), "server.crt"), "w");

    assert(fp);
    fputs("not a certificate\n", fp);
    fclose(fp);
  }
  assert(!strcmp(own_cert("host.a"), "refused"));
  unlink(in_dir(PROXY_SSL_CERT_DIR, "server.key"));
  assert(!strcmp(own_cert(NULL), "refused"));
  assert(!strcmp(own_cert("host.b"), "refused"));

  /* Back to no file anywhere for the handshakes below. */
  drop_dir(in_dir(PROXY_SSL_CERT_DIR, "host.a"));
  drop_dir(in_dir(PROXY_SSL_CERT_DIR, "host.l"));
  drop_dir(PROXY_SSL_CERT_DIR);
  assert(access(PROXY_SSL_CERT_DIR, F_OK) != 0);

  /* --- a listener with no certificate serves the store, and only it ------- */
  put_pair(in_dir(PROXY_SSL_CERTID_DIR, "n1"), "server", "n1", 0);
  assert(proxy_register_cert_names("n1", "in.nocert.test\n*.w.nocert.test", 0, NULL, 0) == 2);
  assert((listener = listener_new(NULL, NULL)));
  assert(SSL_CTX_get0_certificate(listener) == NULL);
  serves(listener, client, "in.nocert.test", "n1");
  serves(listener, client, "IN.NoCert.Test", "n1");
  serves(listener, client, "a.b.w.nocert.test", "n1");
  refuses(listener, client, "out.nocert.test");
  refuses(listener, client, "w.nocert.test");
  refuses(listener, client, NULL);
  /* A TLS 1.3 handshake that takes two ClientHello messages is served too:
   * the name is looked up for each. */
  sh = shake(listener, client, "in.nocert.test", TLS1_3_VERSION, 1);
  assert(sh.done && sh.hellos == 2 && !strcmp(sh.cn, "n1"));
  sh = shake(listener, client, "out.nocert.test", TLS1_3_VERSION, 1);
  assert(!sh.done && sh.alert == HANDSHAKE_FAILURE && sh.cn[0] == '\0');
  /* What the store holds when the handshake arrives is what counts. */
  put_pair(in_dir(PROXY_SSL_CERTID_DIR, "n1"), "server", "n1v2", 0);
  assert(proxy_rotate_cert_names("n1", "in.nocert.test\nlate.nocert.test", NULL, 0) == 0);
  serves(listener, client, "in.nocert.test", "n1v2");
  serves(listener, client, "late.nocert.test", "n1v2");
  refuses(listener, client, "a.b.w.nocert.test");
  /* A name of the SNI API is served the same way. */
  put_pair(site_abs, "server", "api", 0);
  assert(proxy_add_sni_certificate("api.nocert.test", site_abs) == 0);
  serves(listener, client, "api.nocert.test", "api");
  assert(proxy_remove_sni_certificate("api.nocert.test") == 0);
  refuses(listener, client, "api.nocert.test");
  SSL_CTX_free(listener);

  /* --- client certificates on such a listener are asked for as on any ----- */
  put_pair(client_dir, "client", "client", 0);
  assert((client_cert = SSL_CTX_new(TLS_client_method())));
  assert(SSL_CTX_use_certificate_file(client_cert, in_dir(client_dir, "client.crt"),
                                      SSL_FILETYPE_PEM) == 1);
  assert(SSL_CTX_use_PrivateKey_file(client_cert, in_dir(client_dir, "client.key"),
                                     SSL_FILETYPE_PEM) == 1);
  assert((listener = listener_new(NULL, in_dir(client_dir, "client.crt"))));
  assert(SSL_CTX_get0_certificate(listener) == NULL);
  serves(listener, client_cert, "in.nocert.test", "n1v2");
  for (size_t v = 0; v < N_VERSIONS; v++) {
    /* No client certificate: shown the server's, then turned away. */
    sh = shake(listener, client, "in.nocert.test", versions[v], 0);
    assert(!sh.done && sh.alert != -1);
    assert(!strcmp(sh.cn, "n1v2"));
  }
  /* A name the store does not hold ends before any certificate is asked. */
  refuses(listener, client_cert, "out.nocert.test");
  refuses(listener, client_cert, NULL);
  SSL_CTX_free(listener);
  SSL_CTX_free(client_cert);

  /* --- a listener with a certificate of its own is as it was -------------- */
  mkdir(PROXY_SSL_CERT_DIR, 0700);
  put_pair(PROXY_SSL_CERT_DIR, "server", "default", 0);
  assert((listener = listener_new(NULL, NULL)));
  serves(listener, client, "in.nocert.test", "n1v2");
  serves(listener, client, "out.nocert.test", "default");
  serves(listener, client, NULL, "default");
  SSL_CTX_free(listener);

  assert(proxy_delete_cert("n1") == 0);
  assert(state.global_cert_map == NULL);
  assert(state.global_certid_map == NULL);

  drop_dir(PROXY_SSL_CERT_DIR);
  drop_dir(in_dir(PROXY_SSL_CERTID_DIR, "n1"));
  rmdir(PROXY_SSL_CERTID_DIR);
  drop_dir(site_abs);
  drop_dir(client_dir);
  assert(rmdir(TEST_ROOT) == 0);
  SSL_CTX_free(client);
  pthread_rwlock_destroy(&state.global_cert_lock);
  puts("A listener with no certificate file serves the SNI store only: PASS");
  return 0;
}
