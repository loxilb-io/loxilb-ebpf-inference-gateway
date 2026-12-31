/* The names of a certId are store entries it owns.
 *
 * A registration or rotation that would take a name another owner holds
 * changes nothing and reports the name with its owner; a certId's names can
 * be given with it or read from its leaf; rotation sets the names in one
 * step; deletion and the SNI API leave other owners' entries alone.
 *
 * The material is made here, in a managed directory of this test's own
 * (PROXY_SSL_CERTID_DIR of this build), and goes through the registry's entry
 * points; the handshake side is the SNI callback
 * itself. */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "uthash.h"
#include "sockproxy_internal.h"
#include "sockproxy_ssl.h"

proxy_struct_t *proxy_struct;

static SSL_CTX *listener;

#define REPORT_SZ (CERTID_MAX_HOSTNAMES * (256 + CERTID_MAX + 2))
#define NAMES_SZ  (CERTID_MAX_HOSTNAMES * 256 + 1)

static void write_file(const char *dir, const char *name, const char *text)
{
  char path[600];
  FILE *fp;

  snprintf(path, sizeof(path), "%s/%s", dir, name);
  assert((fp = fopen(path, "w")));
  fputs(text, fp);
  fclose(fp);
}

/* A self-signed certificate with this CN (none when it is "") and, when sans
 * is not NULL, these SAN entries ("DNS:a.test,DNS:b.test"), written with its key as server.crt
 * and server.key into dir. With stray_key the key written is another one. */
static void put_pair(const char *dir, const char *cn, const char *sans, int stray_key)
{
  char path[600];
  FILE *fp;
  EVP_PKEY *key = EVP_EC_gen("P-256");
  EVP_PKEY *other = stray_key ? EVP_EC_gen("P-256") : NULL;
  X509 *crt = X509_new();
  X509_NAME *name;

  mkdir(dir, 0700);
  assert(key && crt);
  assert(X509_set_version(crt, 2) == 1);
  assert(ASN1_INTEGER_set(X509_get_serialNumber(crt), 1) == 1);
  assert(X509_gmtime_adj(X509_getm_notBefore(crt), 0));
  assert(X509_gmtime_adj(X509_getm_notAfter(crt), 3600));
  assert(X509_set_pubkey(crt, key) == 1);
  name = X509_get_subject_name(crt);
  if (cn[0] != '\0')
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                      (const unsigned char *)cn, -1, -1, 0) == 1);
  assert(X509_set_issuer_name(crt, name) == 1);
  if (sans) {
    X509V3_CTX v3;
    X509_EXTENSION *ext;

    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, crt, crt, NULL, NULL, 0);
    assert((ext = X509V3_EXT_conf_nid(NULL, &v3, NID_subject_alt_name, sans)));
    assert(X509_add_ext(crt, ext, -1) == 1);
    X509_EXTENSION_free(ext);
  }
  assert(X509_sign(crt, key, EVP_sha256()) > 0);

  snprintf(path, sizeof(path), "%s/server.crt", dir);
  assert((fp = fopen(path, "w")));
  assert(PEM_write_X509(fp, crt) == 1);
  fclose(fp);
  snprintf(path, sizeof(path), "%s/server.key", dir);
  assert((fp = fopen(path, "w")));
  assert(PEM_write_PrivateKey(fp, other ? other : key, NULL, NULL, 0, NULL, NULL) == 1);
  fclose(fp);
  X509_free(crt);
  EVP_PKEY_free(key);
  EVP_PKEY_free(other);
}

static const char *certid_dir(const char *certId)
{
  static char dir[512];

  snprintf(dir, sizeof(dir), "%s/%s", PROXY_SSL_CERTID_DIR, certId);
  return dir;
}

/* The material of a certId: its CN tells the versions apart. */
static void material(const char *certId, const char *cn, const char *sans)
{
  put_pair(certid_dir(certId), cn, sans, 0);
}

static void drop_dir(const char *dir)
{
  char path[600];

  snprintf(path, sizeof(path), "%s/server.crt", dir);
  unlink(path);
  snprintf(path, sizeof(path), "%s/server.key", dir);
  unlink(path);
  rmdir(dir);
}

/* The CN of the certificate a handshake naming sni would be served, or
 * "listener" when the callback leaves the listener's own. */
static const char *served_r(const char *sni, char *cn, size_t cn_sz)
{
  uint8_t h1 = 0;
  SSL *ssl = SSL_new(listener);
  int rc;

  assert(ssl);
  assert(SSL_set_tlsext_host_name(ssl, sni) == 1);
  rc = sni_servername_callback(ssl, NULL, &h1);
  if (rc == SSL_TLSEXT_ERR_NOACK) {
    assert(SSL_get_SSL_CTX(ssl) == listener);
    snprintf(cn, cn_sz, "listener");
  } else {
    X509 *crt;

    assert(rc == SSL_TLSEXT_ERR_OK);
    assert((crt = SSL_CTX_get0_certificate(SSL_get_SSL_CTX(ssl))));
    assert(X509_NAME_get_text_by_NID(X509_get_subject_name(crt), NID_commonName,
                                     cn, (int)cn_sz) > 0);
  }
  SSL_free(ssl);
  return cn;
}

static const char *served(const char *sni)
{
  static char cn[64];

  return served_r(sni, cn, sizeof(cn));
}

/* The names a certId holds, one a line, or "!<errno>". */
static int names_given;
static const char *names_of(const char *certId)
{
  static char out[NAMES_SZ];
  int rc = proxy_cert_names(certId, out, sizeof(out), &names_given);

  if (rc < 0)
    snprintf(out, sizeof(out), "!%d", -rc);
  return out;
}

static const char *owner_of(const char *name)
{
  static char owner[CERTID_MAX + 8];
  int rc = proxy_sni_certificate_owner(name, owner, sizeof(owner));

  if (rc < 0)
    snprintf(owner, sizeof(owner), "!%d", -rc);
  return owner;
}

static int store_n;
static void count_one(const char *hostname, void *data)
{
  (void)hostname;
  (void)data;
  store_n++;
}

static int store_count(void)
{
  store_n = 0;
  assert(proxy_list_sni_certificates(count_one, NULL) >= 0);
  return store_n;
}

/* A handshake side that runs while the names of a certId are set anew: a
 * name that is in the set before and after is served by that certId's
 * certificate at every moment. */
static atomic_int reader_stop;
static atomic_int reader_bad;
static atomic_long reader_n;

static void *reader(void *arg)
{
  char cn[64];

  (void)arg;
  while (!atomic_load(&reader_stop)) {
    if (strncmp(served_r("stay.turn.test", cn, sizeof(cn)), "turn", 4) != 0)
      atomic_fetch_add(&reader_bad, 1);
    atomic_fetch_add(&reader_n, 1);
  }
  return NULL;
}

int main(void)
{
  proxy_struct_t state = {0};
  char report[REPORT_SZ];
  char sni_dir[] = "/tmp/sni-owner-XXXXXX";
  char *big;
  size_t big_sz = 102 * 32, off;
  pthread_t th;
  int i;

  proxy_struct = &state;
  assert(pthread_rwlock_init(&state.global_cert_lock, NULL) == 0);
  assert((listener = SSL_CTX_new(TLS_server_method())));
  mkdir(PROXY_SSL_CERTID_DIR, 0700);
  assert(mkdtemp(sni_dir));
  put_pair(sni_dir, "sni", NULL, 0);

  /* --- names read from the leaf ------------------------------------------ */
  material("c1", "c1", "DNS:A.own.test,DNS:b.own.test,DNS:a.OWN.test,IP:192.0.2.1");
  assert(proxy_register_cert_names("c1", NULL, 0, report, sizeof(report)) == 2);
  assert(report[0] == '\0');
  assert(!strcmp(names_of("c1"), "a.own.test\nb.own.test\n") && names_given == 0);
  assert(!strcmp(served("a.own.test"), "c1"));
  assert(!strcmp(served("B.Own.Test"), "c1"));
  assert(!strcmp(owner_of("A.own.test"), "c1"));
  assert(proxy_register_cert_names("c1", NULL, 0, NULL, 0) == -EEXIST);
  /* No SAN-DNS entry: the CN is the name. */
  material("cn1", "Cn.own.test", NULL);
  assert(proxy_register_cert_names("cn1", "", 0, NULL, 0) == 1);
  assert(!strcmp(names_of("cn1"), "cn.own.test\n") && names_given == 0);
  assert(proxy_delete_cert("cn1") == 0);
  assert(!strcmp(owner_of("cn.own.test"), "!2"));

  /* --- all the names or none ---------------------------------------------- */
  material("c2", "c2", "DNS:b.own.test,DNS:c.own.test");
  assert(proxy_register_cert_names("c2", NULL, 0, report, sizeof(report)) == -EBUSY);
  assert(!strcmp(report, "b.own.test\tc1\n"));
  assert(!strcmp(names_of("c2"), "!2"));
  assert(!strcmp(served("c.own.test"), "listener"));
  assert(!strcmp(served("b.own.test"), "c1"));
  assert(store_count() == 2);
  /* The report is the caller's to ask for, and a short one holds what fits. */
  assert(proxy_register_cert_names("c2", NULL, 0, NULL, 0) == -EBUSY);
  assert(proxy_register_cert_names("c2", NULL, 0, report, 8) == -EBUSY);
  assert(report[0] == '\0');
  assert(store_count() == 2);

  /* --- names given with the certId: the leaf is not asked ----------------- */
  assert(proxy_register_cert_names("c2", "C.own.test\n\n*.Wild.own.test\nc.OWN.test\n",
                                   0, report, sizeof(report)) == 2);
  assert(!strcmp(names_of("c2"), "c.own.test\n*.wild.own.test\n") && names_given == 1);
  assert(!strcmp(served("c.own.test"), "c2"));
  assert(!strcmp(served("x.y.wild.own.test"), "c2"));
  assert(!strcmp(served("b.own.test"), "c1"));

  /* A name the SNI API registered has an owner too: no certId. */
  assert(proxy_add_sni_certificate("s.own.test", sni_dir) == 0);
  assert(!strcmp(owner_of("s.own.test"), ""));
  material("c3", "c3", "DNS:unused.own.test");
  assert(proxy_register_cert_names("c3", "d.own.test\ns.own.test\nb.own.test", 0,
                                   report, sizeof(report)) == -EBUSY);
  assert(!strcmp(report, "s.own.test\t\nb.own.test\tc1\n"));
  assert(!strcmp(served("d.own.test"), "listener"));
  /* And the other way round: the SNI API does not take a certId's name. */
  assert(proxy_add_sni_certificate("B.own.test", sni_dir) == -EEXIST);
  assert(!strcmp(served("b.own.test"), "c1"));

  /* --- start-up: the names that are free, the others reported ------------- */
  assert(proxy_register_cert_names("c3", "d.own.test\ns.own.test\nb.own.test", 1,
                                   report, sizeof(report)) == 1);
  assert(!strcmp(report, "s.own.test\t\nb.own.test\tc1\n"));
  assert(!strcmp(names_of("c3"), "d.own.test\n") && names_given == 1);
  assert(!strcmp(served("d.own.test"), "c3"));
  assert(!strcmp(served("s.own.test"), "sni"));
  /* The call without names does the same for a leaf's names, every one of
   * them taken here: the certId is registered and holds none. */
  material("c4", "c4", "DNS:a.own.test,DNS:c.own.test");
  assert(proxy_register_cert("c4") == 0);
  assert(!strcmp(names_of("c4"), "") && names_given == 0);
  assert(!strcmp(served("a.own.test"), "c1"));
  /* Deleting it removes nothing of the others'. */
  assert(proxy_delete_cert("c4") == 0);
  assert(!strcmp(served("a.own.test"), "c1"));
  assert(!strcmp(served("c.own.test"), "c2"));
  assert(store_count() == 6);

  /* --- rotation: the same names, new material ----------------------------- */
  material("c1", "c1v2", "DNS:a.own.test,DNS:b.own.test");
  assert(proxy_rotate_cert_names("c1", NULL, report, sizeof(report)) == 0);
  assert(!strcmp(served("a.own.test"), "c1v2"));
  assert(!strcmp(served("b.own.test"), "c1v2"));
  assert(!strcmp(served("c.own.test"), "c2"));
  /* Names from the leaf follow the new leaf: one leaves, one enters. */
  material("c1", "c1v3", "DNS:a.own.test,DNS:e.own.test");
  assert(proxy_rotate_cert("c1") == 0);
  assert(!strcmp(names_of("c1"), "a.own.test\ne.own.test\n") && names_given == 0);
  assert(!strcmp(served("a.own.test"), "c1v3"));
  assert(!strcmp(served("e.own.test"), "c1v3"));
  assert(!strcmp(served("b.own.test"), "listener"));
  assert(!strcmp(owner_of("b.own.test"), "!2"));
  /* A new leaf that lists another owner's name: nothing changes, the names
   * kept do not get the new certificate either. */
  material("c1", "c1v4", "DNS:a.own.test,DNS:c.own.test,DNS:s.own.test");
  assert(proxy_rotate_cert_names("c1", NULL, report, sizeof(report)) == -EBUSY);
  assert(!strcmp(report, "c.own.test\tc2\ns.own.test\t\n"));
  assert(!strcmp(names_of("c1"), "a.own.test\ne.own.test\n"));
  assert(!strcmp(served("a.own.test"), "c1v3"));
  assert(!strcmp(served("e.own.test"), "c1v3"));
  assert(!strcmp(served("c.own.test"), "c2"));
  /* Material that does not load: nothing changes. */
  write_file(certid_dir("c1"), "server.crt", "not a certificate\n");
  assert(proxy_rotate_cert("c1") == -EIO);
  assert(proxy_rotate_cert_names("c1", "a.own.test", NULL, 0) == -EIO);
  put_pair(certid_dir("c1"), "c1v5", "DNS:a.own.test,DNS:e.own.test", 1);
  assert(proxy_rotate_cert("c1") == -EIO);
  assert(!strcmp(served("a.own.test"), "c1v3"));
  assert(!strcmp(names_of("c1"), "a.own.test\ne.own.test\n"));

  /* --- rotation of a certId whose names were given ------------------------ */
  /* Without names the set stays, whatever the new leaf lists. */
  material("c2", "c2v2", "DNS:a.own.test");
  assert(proxy_rotate_cert("c2") == 0);
  assert(!strcmp(names_of("c2"), "c.own.test\n*.wild.own.test\n") && names_given == 1);
  assert(!strcmp(served("c.own.test"), "c2v2"));
  assert(!strcmp(served("q.wild.own.test"), "c2v2"));
  /* With names the set is replaced in one step. */
  material("c2", "c2v3", NULL);
  assert(proxy_rotate_cert_names("c2", "f.own.test\nC.own.test", report, sizeof(report)) == 0);
  assert(!strcmp(names_of("c2"), "f.own.test\nc.own.test\n") && names_given == 1);
  assert(!strcmp(served("f.own.test"), "c2v3"));
  assert(!strcmp(served("c.own.test"), "c2v3"));
  assert(!strcmp(served("q.wild.own.test"), "listener"));
  /* A set with another owner's name in it: nothing changes. */
  material("c2", "c2v4", NULL);
  assert(proxy_rotate_cert_names("c2", "c.own.test\ng.own.test\na.own.test",
                                 report, sizeof(report)) == -EBUSY);
  assert(!strcmp(report, "a.own.test\tc1\n"));
  assert(!strcmp(names_of("c2"), "f.own.test\nc.own.test\n"));
  assert(!strcmp(served("c.own.test"), "c2v3"));
  assert(!strcmp(served("g.own.test"), "listener"));
  /* Names given to a certId that read them from its leaf: from then on they
   * are the set, and a rotation without names keeps them. */
  material("c1", "c1v6", "DNS:a.own.test,DNS:e.own.test");
  assert(proxy_rotate_cert_names("c1", "a.own.test\n*.h.own.test", NULL, 0) == 0);
  assert(!strcmp(names_of("c1"), "a.own.test\n*.h.own.test\n") && names_given == 1);
  assert(!strcmp(served("e.own.test"), "listener"));
  assert(!strcmp(served("x.y.h.own.test"), "c1v6"));
  material("c1", "c1v7", "DNS:zz.own.test");
  assert(proxy_rotate_cert("c1") == 0);
  assert(!strcmp(names_of("c1"), "a.own.test\n*.h.own.test\n"));
  assert(!strcmp(served("a.own.test"), "c1v7"));
  assert(!strcmp(served("zz.own.test"), "listener"));

  /* --- the SNI API and deletion leave other owners' entries --------------- */
  assert(proxy_remove_sni_certificate("A.own.test") == -EBUSY);
  assert(!strcmp(served("a.own.test"), "c1v7"));
  assert(proxy_delete_cert("c3") == 0);
  assert(!strcmp(served("d.own.test"), "listener"));
  assert(!strcmp(served("s.own.test"), "sni"));
  assert(!strcmp(served("a.own.test"), "c1v7"));
  assert(!strcmp(names_of("c3"), "!2"));
  assert(proxy_delete_cert("c3") == -ENOENT);
  assert(proxy_rotate_cert("c3") == -ENOENT);
  assert(proxy_rotate_cert_names("c3", "d.own.test", NULL, 0) == -ENOENT);
  assert(proxy_remove_sni_certificate("s.own.test") == 0);
  /* The name is free again. */
  material("c2", "c2v5", NULL);
  assert(proxy_rotate_cert_names("c2", "f.own.test\nc.own.test\ns.own.test", NULL, 0) == 0);
  assert(!strcmp(served("s.own.test"), "c2v5"));

  /* --- names that cannot be keys, and the limit --------------------------- */
  material("c5", "c5", "DNS:k.own.test");
  assert(proxy_register_cert_names("c5", "ok.own.test\nnot ok.own.test", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "*", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "*.", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "a.*.own.test", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "*x.own.test", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "tab\t.own.test", 0, NULL, 0) == -EINVAL);
  assert((big = malloc(big_sz)));
  memset(big, 'a', 256);
  big[256] = '\0';
  assert(proxy_register_cert_names("c5", big, 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("", "k.own.test", 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names(NULL, "k.own.test", 0, NULL, 0) == -EINVAL);
  assert(!strcmp(names_of("c5"), "!2"));
  /* One name more than the limit, given or listed by the leaf. */
  for (off = 0, i = 0; i <= CERTID_MAX_HOSTNAMES; i++)
    off += (size_t)snprintf(big + off, big_sz - off, "n%d.big.test\n", i);
  assert(proxy_register_cert_names("c5", big, 0, NULL, 0) == -E2BIG);
  assert(proxy_rotate_cert_names("c2", big, NULL, 0) == -E2BIG);
  for (off = 0, i = 0; i <= CERTID_MAX_HOSTNAMES; i++)
    off += (size_t)snprintf(big + off, big_sz - off, "%sDNS:n%d.big.test", i ? "," : "", i);
  material("c6", "c6", big);
  assert(proxy_register_cert_names("c6", NULL, 0, NULL, 0) == -E2BIG);
  assert(!strcmp(served("n0.big.test"), "listener"));
  /* At start-up such a certificate is not refused: it was accepted when
   * fewer names were kept. Its first CERTID_MAX_HOSTNAMES names are served,
   * and none of the rest. */
  assert(proxy_register_cert_names("c6", NULL, 1, report, sizeof(report)) == CERTID_MAX_HOSTNAMES);
  assert(report[0] == '\0');
  assert(!strcmp(served("n0.big.test"), "c6"));
  assert(!strcmp(served("n99.big.test"), "c6"));
  assert(!strcmp(served("n100.big.test"), "listener"));
  /* Its rotation reads the leaf as an upload does, and changes nothing. */
  assert(proxy_rotate_cert_names("c6", NULL, NULL, 0) == -E2BIG);
  assert(!strcmp(served("n99.big.test"), "c6"));
  assert(proxy_delete_cert("c6") == 0);
  assert(!strcmp(served("n0.big.test"), "listener"));
  assert(proxy_register_cert("c6") == CERTID_MAX_HOSTNAMES);
  assert(proxy_delete_cert("c6") == 0);
  /* The limit itself is served, every name of it. */
  for (off = 0, i = 0; i < CERTID_MAX_HOSTNAMES; i++)
    off += (size_t)snprintf(big + off, big_sz - off, "n%d.big.test\n", i);
  assert(proxy_register_cert_names("c6", big, 0, NULL, 0) == CERTID_MAX_HOSTNAMES);
  assert(!strcmp(served("n0.big.test"), "c6"));
  assert(!strcmp(served("n99.big.test"), "c6"));
  assert(!strcmp(names_of("c6"), big));
  assert(proxy_delete_cert("c6") == 0);
  assert(!strcmp(served("n99.big.test"), "listener"));
  free(big);

  /* --- material that is not there, or does not load ----------------------- */
  assert(proxy_register_cert_names("absent", NULL, 0, NULL, 0) == -EIO);
  assert(proxy_register_cert_names("absent", "k.own.test", 0, NULL, 0) == -EIO);
  put_pair(certid_dir("c5"), "c5", "DNS:k.own.test", 1);
  assert(proxy_register_cert_names("c5", NULL, 0, NULL, 0) == -EIO);
  assert(proxy_register_cert_names("c5", "k.own.test", 0, NULL, 0) == -EIO);
  assert(!strcmp(served("k.own.test"), "listener"));
  /* A leaf that names no host. */
  material("c5", "", "IP:192.0.2.9");
  assert(proxy_register_cert_names("c5", NULL, 0, NULL, 0) == -EINVAL);
  assert(proxy_register_cert_names("c5", "k.own.test", 0, NULL, 0) == 1);
  assert(proxy_delete_cert("c5") == 0);

  /* --- a handshake never sees the names of a certId half set -------------- */
  material("turn", "turn0", NULL);
  assert(proxy_register_cert_names("turn", "stay.turn.test\nold.turn.test", 0, NULL, 0) == 2);
  assert(pthread_create(&th, NULL, reader, NULL) == 0);
  for (i = 1; i <= 40; i++) {
    char cn[32];

    snprintf(cn, sizeof(cn), "turn%d", i);
    material("turn", cn, NULL);
    assert(proxy_rotate_cert_names("turn", i % 2 ? "new.turn.test\nstay.turn.test"
                                                 : "stay.turn.test\nold.turn.test",
                                   NULL, 0) == 0);
    assert(!strcmp(served("stay.turn.test"), cn));
    assert(!strcmp(served(i % 2 ? "new.turn.test" : "old.turn.test"), cn));
    assert(!strcmp(served(i % 2 ? "old.turn.test" : "new.turn.test"), "listener"));
  }
  atomic_store(&reader_stop, 1);
  assert(pthread_join(th, NULL) == 0);
  assert(atomic_load(&reader_n) > 0 && atomic_load(&reader_bad) == 0);
  assert(proxy_delete_cert("turn") == 0);

  /* --- nothing is left ---------------------------------------------------- */
  assert(proxy_delete_cert("c1") == 0);
  assert(proxy_delete_cert("c2") == 0);
  assert(state.global_cert_map == NULL);
  assert(state.global_certid_map == NULL);

  drop_dir(sni_dir);
  drop_dir(certid_dir("c1"));
  drop_dir(certid_dir("c2"));
  drop_dir(certid_dir("c3"));
  drop_dir(certid_dir("c4"));
  drop_dir(certid_dir("c5"));
  drop_dir(certid_dir("c6"));
  drop_dir(certid_dir("cn1"));
  drop_dir(certid_dir("turn"));
  rmdir(PROXY_SSL_CERTID_DIR);
  SSL_CTX_free(listener);
  pthread_rwlock_destroy(&state.global_cert_lock);
  puts("SNI name ownership, all-or-nothing registration and rotation: PASS");
  return 0;
}
