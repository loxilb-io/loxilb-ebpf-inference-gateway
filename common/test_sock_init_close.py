#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""A listening socket that cannot be set up is closed once (sockproxy_conn.c).

proxy_sock_init opens the socket and proxy_server_setup sets it up. When both
close it on a failure, the second close hits whatever another thread opened
under that number in between: a client's or a backend's connection.

Both functions are cut from the source and run (ASan + UBSan). Each step that
can fail is made to fail: the bind by a port that is taken, the others by the
call's result. The first close is followed by another open, which gets the
same number, as another thread's would. Each row holds that the socket was
closed exactly once and that the other descriptor is still open. A socket that
was set up is not closed, and listens. The SCTP rows run on a TCP socket.

The same rows run on two mutated copies, where they must fail."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

SRC = (Path(__file__).resolve().parent / "sockproxy_conn.c").read_text()

HARNESS = r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define log_error(...) ((void)0)
#define log_info(...) ((void)0)
#define HAVE_SCTP_STREAM_CONF 1
#define SCTP_INITMSG 2
struct sctp_initmsg {
  uint16_t sinit_num_ostreams, sinit_max_instreams, sinit_max_attempts, sinit_max_init_timeo;
};

enum { F_NONE, F_INITMSG, F_REUSEADDR, F_LISTEN, F_FREEBIND };
static int fail_at, opened, closes, other;

static int t_socket(int family, int type, int protocol)
{
  (void)protocol;
  opened = socket(family, type, 0);
  return opened;
}

static int t_setsockopt(int fd, int level, int name, const void *val, socklen_t len)
{
  if (level == IPPROTO_SCTP)
    return fail_at == F_INITMSG ? -1 : 0;
  if ((level == SOL_SOCKET && name == SO_REUSEADDR && fail_at == F_REUSEADDR) ||
      (level == IPPROTO_IP && name == IP_FREEBIND && fail_at == F_FREEBIND))
    return -1;
  return setsockopt(fd, level, name, val, len);
}

static int t_listen(int fd, int backlog)
{
  return fail_at == F_LISTEN ? -1 : listen(fd, backlog);
}

static int t_close(int fd)
{
  int rc = close(fd);
  if (++closes == 1)
    other = open("/dev/null", O_RDONLY | O_CLOEXEC);
  return rc;
}

#define socket t_socket
#define setsockopt t_setsockopt
#define listen t_listen
#define close t_close
/* FUNCTIONS */
#undef socket
#undef setsockopt
#undef listen
#undef close

static int bad;

static void row(const char *what, int fail, uint16_t port, uint8_t protocol, uint8_t freebind, int want_ok)
{
  int fd, ok, on = 0;
  socklen_t len = sizeof(on);

  fail_at = fail;
  opened = other = -1;
  closes = 0;
  fd = proxy_sock_init(htonl(INADDR_LOOPBACK), port, protocol, freebind);
  if (want_ok)
    ok = fd >= 0 && fd == opened && closes == 0 &&
         getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &on, &len) == 0 && on;
  else
    ok = fd == -1 && opened >= 0 && closes == 1 && other == opened &&
         fcntl(other, F_GETFD) != -1;
  bad += !ok;
  printf("[%s] %s (closed %d time%s)\n", ok ? "PASS" : "FAIL", what, closes, closes == 1 ? "" : "s");
  if (fd >= 0)
    close(fd);
  if (other >= 0 && fcntl(other, F_GETFD) != -1)
    close(other);
}

int main(void)
{
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t len = sizeof(a);
  int taken = socket(AF_INET, SOCK_STREAM, 0);

  if (taken < 0 || bind(taken, (struct sockaddr *)&a, len) || listen(taken, 1) ||
      getsockname(taken, (struct sockaddr *)&a, &len)) {
    perror("SETUP FAULT");
    return 3;
  }
  row("the port is taken: closed once", F_NONE, a.sin_port, IPPROTO_TCP, 0, 0);
  row("the listen fails: closed once", F_LISTEN, 0, IPPROTO_TCP, 0, 0);
  row("the address reuse option fails: closed once", F_REUSEADDR, 0, IPPROTO_TCP, 0, 0);
  row("the SCTP stream option fails: closed once", F_INITMSG, 0, IPPROTO_SCTP, 0, 0);
  row("the freebind option fails: closed once", F_FREEBIND, 0, IPPROTO_TCP, 1, 0);
  row("a socket that was set up stays open and listens", F_NONE, 0, IPPROTO_TCP, 0, 1);
  row("the same with freebind", F_NONE, 0, IPPROTO_TCP, 1, 1);
  row("the same with the SCTP stream option", F_NONE, 0, IPPROTO_SCTP, 0, 1);
  close(taken);
  return bad ? 1 : 0;
}
'''


def body(start):
    i = SRC.index(start)
    return SRC[i:SRC.index("\n}\n", i) + 3]


def run(functions, tmp, name):
    """Exit code and output: 0 every row passes, 1 a row fails, else a fault."""
    src, exe = os.path.join(tmp, name + ".c"), os.path.join(tmp, name)
    Path(src).write_text(HARNESS.replace("/* FUNCTIONS */", functions))
    cc = os.environ.get("CC", "cc").split()
    b = subprocess.run(cc + ["-Wall", "-Wextra", "-Werror", "-g", "-fsanitize=address,undefined",
                             "-fno-sanitize-recover=undefined", "-o", exe, src],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    if b.returncode:
        return 2, "DOES NOT BUILD\n" + b.stdout
    r = subprocess.run([exe], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=60)
    return r.returncode, r.stdout


def main():
    setup = body("static int\nproxy_server_setup(int fd")
    init = body("int\nproxy_sock_init(uint32_t IP")
    fail = 0
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run(setup + "\n" + init, tmp, "source")
        print(out, end="")
        print("[%s] the source" % ("PASS" if rc == 0 else "FAIL"))
        fail += rc != 0
        controls = [
            ("the setup closes the socket too",
             re.subn(r'(log_error\("bind failed [^\n]*\n)(\s*return -1;)', r"\1    close(fd);\n\2", setup), (init, 1)),
            ("nobody closes the socket",
             (setup, 1), re.subn(r"\n    close\(listen_sd\);[ ]*\n  \}\n", "\n  }\n", init)),
        ]
        for i, (what, (s, ns), (n, nn)) in enumerate(controls):
            if ns != 1 or nn != 1:
                print("[FAIL] negative control: %s (cannot apply)" % what)
                fail += 1
                continue
            rc, out = run(s + "\n" + n, tmp, "control%d" % i)
            caught = rc == 1 and "[FAIL] the port is taken" in out
            print("[%s] negative control: %s" % ("PASS" if caught else "FAIL", what))
            if rc not in (0, 1):
                print(out, end="")
            fail += not caught
    print("test_sock_init_close: %s" % ("PASS" if fail == 0 else "FAIL"))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
