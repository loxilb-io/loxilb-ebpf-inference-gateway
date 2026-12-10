/* SPDX-License-Identifier: BSD-3-Clause
 *
 * test_fetls_state.c - when a listener's frontend context still verifies
 * clients as it was built to (sockproxy_fetls_state.h).
 *
 * A rule update rebuilds the context only when the installed record and the
 * one taken now differ. Each case takes two records around one change, of an
 * argument or of a file on disk, and checks that the change is seen, or that
 * an argument the context does not use is not.
 *
 * Build (wired into `make test_fetls`):
 *   gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o test_fetls_state \
 *       test_fetls_state.c -I.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>

#include "sockproxy_fetls_state.h"

static int failures = 0;
static int checks = 0;
static char dir[] = "/tmp/test_fetls_XXXXXX";

static void
check(const char *what, int ok)
{
  checks++;
  if (!ok) {
    failures++;
    printf("FAIL: %s\n", what);
  }
}

static const char *
path_of(const char *name)
{
  static char paths[4][512];
  static int next;
  char *p = paths[next++ % 4];

  snprintf(p, sizeof(paths[0]), "%s/%s", dir, name);
  return p;
}

static void
write_file(const char *name, const char *body)
{
  FILE *f = fopen(path_of(name), "w");

  if (!f || fputs(body, f) < 0 || fclose(f) != 0) {
    perror(name);
    exit(2);
  }
}

/* Replace name with a new file of the same size, as a certificate update
 * does: written aside, then renamed over it. */
static void
replace_file(const char *name, const char *body)
{
  char tmp[64];

  snprintf(tmp, sizeof(tmp), "%s.new", name);
  write_file(tmp, body);
  if (rename(path_of(tmp), path_of(name)) != 0) {
    perror("rename");
    exit(2);
  }
}

static void
take(uint8_t mode, uint8_t require_cn, const char *pattern, const char *crl,
     struct fetls_installed *out)
{
  fetls_installed_from(mode, require_cn, pattern, path_of("ca.crt"), crl, out);
}

int
main(void)
{
  struct fetls_installed a, b;

  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 2;
  }
  write_file("ca.crt", "CA one\n");

  /* No verification: nothing is read and nothing else counts. */
  fetls_installed_from(0, 1, "*.a.test", path_of("ca.crt"), "", &a);
  memset(&b, 0, sizeof(b));
  check("mode 0 records nothing", memcmp(&a, &b, sizeof(a)) == 0);

  take(2, 1, "*.a.test", "", &a);
  take(2, 1, "*.a.test", "", &b);
  check("the same arguments and files are the same", fetls_installed_same(&a, &b));
  check("the CA file is identified", a.fp[FETLS_FP_CA].ino != 0 && a.fp[FETLS_FP_CA].size == 7);

  take(1, 1, "*.a.test", "", &b);
  check("another mode is a change", !fetls_installed_same(&a, &b));
  take(2, 1, "*.b.test", "", &b);
  check("another name pattern is a change", !fetls_installed_same(&a, &b));
  take(2, 0, "*.a.test", "", &a);
  take(2, 0, "*.b.test", "", &b);
  check("the pattern does not count without the name check", fetls_installed_same(&a, &b));
  check("the pattern is not kept without the name check", a.cn_pattern[0] == '\0');

  /* The revocation list beside the CA is named whether or not it is there. */
  take(2, 0, "", "", &a);
  check("the sibling CRL is named", strcmp(a.crl_path, path_of("crl.pem")) == 0);
  check("an absent CRL has no identity", a.fp[FETLS_FP_CRL].ino == 0);
  write_file("crl.pem", "CRL one\n");
  take(2, 0, "", "", &b);
  check("a CRL that appears beside the CA is a change", !fetls_installed_same(&a, &b));
  take(2, 0, "", "", &a);
  check("then the same again", fetls_installed_same(&a, &b));

  /* A file replaced under the same path, of the same size. */
  replace_file("ca.crt", "CA two\n");
  take(2, 0, "", "", &b);
  check("a CA replaced by rename is a change", !fetls_installed_same(&a, &b));
  take(2, 0, "", "", &a);
  replace_file("crl.pem", "CRL two\n");
  take(2, 0, "", "", &b);
  check("a CRL replaced by rename is a change", !fetls_installed_same(&a, &b));

  /* A file rewritten in place: another size, or the same size later. */
  take(2, 0, "", "", &a);
  write_file("ca.crt", "CA three, longer\n");
  take(2, 0, "", "", &b);
  check("a CA rewritten in place is a change", !fetls_installed_same(&a, &b));
  take(2, 0, "", "", &a);
  {
    struct timespec later[2] = {{0, UTIME_OMIT}, {0, 0}};

    later[1].tv_sec = time(NULL) + 60;
    if (utimensat(AT_FDCWD, path_of("ca.crt"), later, 0) != 0) {
      perror("utimensat");
      return 2;
    }
  }
  take(2, 0, "", "", &b);
  check("a CA touched in place is a change", !fetls_installed_same(&a, &b));

  /* A CRL the rule names is used instead of the sibling one. */
  write_file("named.crl", "CRL named\n");
  take(2, 0, "", path_of("named.crl"), &a);
  check("a named CRL replaces the sibling", strcmp(a.crl_path, path_of("named.crl")) == 0);
  take(2, 0, "", "", &b);
  check("a named CRL is not the sibling one", !fetls_installed_same(&a, &b));

  /* A CA without a directory, as mtls_derive_crl_path names it. */
  fetls_installed_from(2, 0, "", "ca.crt", "", &a);
  check("a bare CA name has a bare CRL name", strcmp(a.crl_path, "crl.pem") == 0);
  fetls_installed_from(2, 0, "", "/ca.crt", "", &a);
  check("a CA at the root has a bare CRL name", strcmp(a.crl_path, "crl.pem") == 0);

  unlink(path_of("ca.crt"));
  unlink(path_of("crl.pem"));
  unlink(path_of("named.crl"));
  rmdir(dir);
  printf("test_fetls_state: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
