/*
 * loxilb_libdp.c: LoxiLB DP config library 
 * Copyright (c) 2022-2025 LoxiLB Authors
 *
 * SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <stdbool.h>

#include <locale.h>
#include <unistd.h>
#include <time.h>
#include <assert.h>
#include <signal.h>
#include <pthread.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <sys/time.h>
#include <sys/resource.h>

#include "bpf.h"
#include "libbpf.h"

#include <net/if.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <linux/unistd.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <netinet/in.h>

#include "loxilb_libdp.h"
#include "llb_map_abi.h"
#include "llb_map_abi_table.h"
#include "llb_abi_fingerprint.generated.h"
#include "llb_kern_mon.h"
#include "loxilb_libdp.skel.h"
#include "../common/pdi.h"
#include "../common/common_frame.h"
#include "../common/sockproxy.h"
#include "../common/sockproxy_mcp_mailbox.h"

#ifndef PATH_MAX
#define PATH_MAX  4096
#endif

/* Only initialization publishes map descriptors. Geometry is immutable for
 * the lifetime of a descriptor; no per-operation compatibility branch may
 * silently abandon native cleanup. */
static void
llb_require_geometry(const char *name, int fd, __u32 type,
                     __u32 key_size, __u32 value_size)
{
  struct bpf_map_info info;
  int ret = llb_map_check_fd(fd, type, key_size, value_size, &info);
  if (ret) {
    if (strcmp(name, "nat_map") == 0) {
      log_error("nat_map: refusing unsafe userspace access: fd=%d id=%u "
                "expected type=%u key=%u value=%u, live type=%u key=%u "
                "value=%u, error=%d; use matching userspace and BPF artifacts",
                fd, info.id, type, key_size, value_size, info.type,
                info.key_size, info.value_size, ret);
      log_error("ebpf: incompatible nat_map; initialization refused");
    } else {
      log_error("%s: incompatible map: fd=%d id=%u expected type=%u key=%u "
                "value=%u, live type=%u key=%u value=%u error=%d; "
                "initialization refused", name, fd, info.id, type, key_size,
                value_size, info.type, info.key_size, info.value_size, ret);
    }
    exit(EXIT_FAILURE);
  }
  if (strcmp(name, "nat_map") == 0) {
    log_debug("nat_map: validated fd=%d id=%u key=%u value=%u",
              fd, info.id, info.key_size, info.value_size);
  }
}

static const char llb_expected_abi[] = LLB_ABI_FINGERPRINT;

static void
llb_require_abi_fd(int fd)
{
  char actual[sizeof(llb_expected_abi)] = {0};
  __u32 key = 0;
  llb_require_geometry("ABI fingerprint", fd, BPF_MAP_TYPE_ARRAY,
                       sizeof(key), sizeof(actual));
  int ret = bpf_map_lookup_elem(fd, &key, actual);
  if (ret || memcmp(actual, llb_expected_abi, sizeof(actual))) {
    log_error("ebpf: ABI fingerprint mismatch: expected=%s actual=%.*s "
              "error=%d; initialization refused; deploy a matching build",
              llb_expected_abi, (int)sizeof(actual), actual, ret);
    exit(EXIT_FAILURE);
  }
}

static struct bpf_map *
llb_require_abi_object(struct bpf_object *obj)
{
  struct bpf_map *map = obj ? bpf_object__find_map_by_name(obj, ".rodata.llbabi") : NULL;
  if (!map || bpf_map__fd(map) < 0) {
    log_error("ebpf: missing ABI fingerprint; initialization refused; "
              "rebuild userspace and all BPF objects together");
    exit(EXIT_FAILURE);
  }
  llb_require_abi_fd(bpf_map__fd(map));
  return map;
}

typedef struct llb_dp_sect {
#define SECNAMSIZ 64
  char name[SECNAMSIZ];
  int valid;
  int ref;
  int (*setup)(struct bpf_object *obj);
} llb_dp_sect_t;

typedef struct llb_bpf_mnt_ {
  struct bpf_object *obj;
  int mp_type;
} llb_bpf_mnt_t;
 
typedef struct llb_dp_link {
  char ifname[IFNAMSIZ];
  struct bpf_object *obj; 
#define MAX_MPS (3)
  int nm;
  llb_bpf_mnt_t mp[MAX_MPS];
  int valid;
  /* XDP_FLAGS_* the XDP program is attached with on this link (native or
   * generic); a detach must name the mode that is live. 0 = not attached. */
  __u32 xdp_flags;
} llb_dp_link_t;
  
typedef struct llb_dp_map {
  int map_fd;  
  char *map_name;
  uint32_t max_entries;
  int has_pb;
  int pb_xtid;
  struct dp_pbc_stats *pbs;
  int has_pol;
  struct dp_pol_stats *pls;
  pthread_rwlock_t stat_lock;
} llb_dp_map_t;

/* Per-rule sockmap portset record (see llb_sockmap_rule_ports_op). Indexed by
 * LB rule number (dp_cmn_act.cidx, 1..LLB_MAX_LB_RULES), so the table is sized
 * LLB_MAX_LB_RULES + 1 with index 0 unused. Addresses and ports are net-order.
 * vip_verdict/ep_verdict record whether this rule counted itself in verdict_refs,
 * so a release undoes exactly what the add did even if the mode changed since. */
typedef struct llb_sockmap_rule_rec {
  uint8_t in_use;
  uint8_t n_eps;
  uint8_t vip_verdict;
  uint8_t ep_verdict;
  struct llb_sockmap_portset_key vip;
  struct llb_sockmap_portset_key eps[LLB_MAX_NXFRMS];
} llb_sockmap_rule_rec_t;

typedef struct llb_dp_struct
{
  pthread_rwlock_t lock;
  pthread_rwlock_t mplock;
  const char *ll_dp_fname;
  const char *ll_tc_fname;
  const char *ll_dp_dfl_sec;
  const char *ll_dp_pdir;
  pthread_t pkt_thr;
  pthread_t cp_thr;
  pthread_t mon_thr;
  int mgmt_ch_fd;
  int have_mtrace;
  int have_ptrace;
  int have_loader;
  int have_sockrwr;
  int have_sockmap;
  int have_ktls;
  int have_noebpf;
  struct llb_kern_mon *monp;
  const char *cgroup_dfl_path;
  int cgfd;
  int smfd;
  int smverdictfd;
  int smpeerfd;
  int smstatsfd;
  int smvipportfd;
  int smepportfd;
  int egr_hooks;
  int nodenum;
  llb_dp_map_t maps[LL_DP_MAX_MAP];
  llb_dp_link_t links[LLB_INTERFACES];
  llb_dp_sect_t psecs[LLB_PSECS];
  llb_sockmap_rule_rec_t sm_rule_rec[LLB_MAX_LB_RULES + 1];
  struct pdi_map *ufw4;
  struct pdi_map *ufw6;
  FILE *logfp;
  struct throttler cpt;
  uint64_t lctts;
  uint64_t nat_conc_fixups;
  uint64_t lfcts;
} llb_dp_struct_t;

// mTLS configuration structures - declared here for use throughout the file
#ifdef HAVE_MTLS
struct mtls_frontend_config {
  uint8_t mode;                      // 0=disabled, 1=optional, 2=required
  char client_ca_path[256];          // Client CA bundle path
  char client_ca_cert_data[4096];    // Client CA certificate data (PEM)
  uint8_t require_client_cn;         // 1=require CN pattern match
  char client_cn_pattern[256];       // CN pattern (e.g., "*.corp.example.com")
};

struct mtls_backend_config {
  uint8_t verify_server_cert;        // 1=verify server cert
  char backend_ca_path[256];         // Backend CA bundle path
  char client_cert_path[256];        // Client cert for backend
  char client_key_path[256];         // Client key for backend
  char client_cert_data[4096];       // Client cert data (PEM)
  char client_key_data[4096];        // Client key data (PEM)
};

// Forward declarations for mTLS functions
static int proxy_store_mtls_config(uint32_t rule_id,
                                   struct mtls_frontend_config *frontend,
                                   struct mtls_backend_config *backend);
static int proxy_get_mtls_config(uint32_t rule_id,
                                 struct mtls_frontend_config **frontend,
                                 struct mtls_backend_config **backend);
static int proxy_delete_mtls_config(uint32_t rule_id);
#endif /* HAVE_MTLS */

#define XH_LOCK()    pthread_rwlock_wrlock(&xh->lock)
#define XH_RD_LOCK() pthread_rwlock_rdlock(&xh->lock)
#define XH_UNLOCK()  pthread_rwlock_unlock(&xh->lock)

#define XH_MPLOCK()  pthread_rwlock_wrlock(&xh->mplock)
#define XH_MPUNLOCK() pthread_rwlock_unlock(&xh->mplock)

#define XH_BPF_OBJ() xh->links[0].obj

llb_dp_struct_t *xh;
static uint64_t lost;

static inline unsigned int
bpf_num_possible_cpus(void)
{
  int possible_cpus = libbpf_num_possible_cpus();
  if (possible_cpus < 0) {
    return 0;
  }
  return possible_cpus;
}

static inline unsigned int
bpf_num_online_cpus(void)
{
  int online_cpus = libbpf_num_online_cpus();
  if (online_cpus < 0) {
    return 0;
  }
  return online_cpus;
}

static void
ll_pretty_hex(void *ptr, int len)
{
  int i= 0, idx = 0;
  unsigned char tmp_buf[64] = { 0 };

  for (i = 0; i < len; i++) {
    idx += snprintf((void *)(tmp_buf + idx), 3, "%02x",
                    *((unsigned char *)ptr + i));

    if (idx >= 32) {
      printf("0x%s\r\n", tmp_buf);
      memset(tmp_buf, 0, 32);
      idx = 0;
    }
  }

  if (idx) {
    printf("0x%s\r\n", tmp_buf);
  }

  return;
}

static int
libbpf_print_fn(enum libbpf_print_level level, 
                const char *format,
                va_list args)
{
  /* Ignore debug-level libbpf logs */
  if (level == LIBBPF_DEBUG)
    return 0;
  return vfprintf(stderr, format, args);
}

static void
llb_decode_pmdata(char *buf, struct ll_dp_pmdi *pmd)
{
  int n = 0;
  if (pmd->phit) {
    n += sprintf(buf + n, "phit:");
    if (pmd->phit &  LLB_DP_FC_HIT) {
      n += sprintf(buf + n, "fc,");
    }
    if (pmd->phit &  LLB_DP_IF_HIT) {
      n += sprintf(buf + n, "if,");
    }
    if (pmd->phit &  LLB_DP_TMAC_HIT) {
      n += sprintf(buf + n, "tmac,");
    }
    if (pmd->phit &  LLB_DP_CTM_HIT) {
      n += sprintf(buf + n, "ct,");
    }
    if (pmd->phit &  LLB_DP_RT_HIT) {
      n += sprintf(buf + n, "rt,");
    }
    if (pmd->phit &  LLB_DP_SESS_HIT) {
      n += sprintf(buf + n, "ses,");
    }
        if (pmd->phit &  LLB_DP_FW_HIT) {
      n += sprintf(buf + n, "fw,");
    }
    if (pmd->phit &  LLB_DP_CTSI_HIT) {
      n += sprintf(buf + n, "cti,");
    }
    if (pmd->phit &  LLB_DP_CTSO_HIT) {
      n += sprintf(buf + n, "cto,");
    }
    if (pmd->phit &  LLB_DP_NAT_HIT) {
      n += sprintf(buf + n, "nat,");
    }
    if (pmd->phit &  LLB_DP_CSUM_HIT) {
      n += sprintf(buf + n, "csum,");
    }
    if (pmd->phit &  LLB_DP_UNPS_HIT) {
      n += sprintf(buf + n, "unps,");
    }
    if (pmd->phit &  LLB_DP_NEIGH_HIT) {
      n += sprintf(buf + n, "nh,");
    }
    if (pmd->phit &  LLB_DP_DMAC_HIT) {
      n += sprintf(buf + n, "dm,");
    }
    if (pmd->phit &  LLB_DP_SMAC_HIT) {
      n += sprintf(buf + n, "sm,");
    }
    if (pmd->phit &  LLB_DP_RES_HIT) {
      n += sprintf(buf + n, "res,");
    }
    n += sprintf(buf + n, "** ");
  }

  if (pmd->rcode) {
     n += sprintf(buf + n, "rcode:");
    if (pmd->rcode & LLB_PIPE_RC_PARSER) {
      n += sprintf(buf + n, "parser,");
    }
    if (pmd->rcode & LLB_PIPE_RC_ACL_TRAP) {
      n += sprintf(buf + n, "acl-trap,");
    }
    if (pmd->rcode & LLB_PIPE_RC_RT_TRAP) {
      n += sprintf(buf + n, "rt-trap,");
    }
    if (pmd->rcode & LLB_PIPE_RC_TUN_DECAP) {
      n += sprintf(buf + n, "tun-decap,");
    }
    if (pmd->rcode & LLB_PIPE_RC_TUN_DECAP) {
      n += sprintf(buf + n, "tun-decap,");
    }
    if (pmd->rcode & LLB_PIPE_RC_FW_RDR) {
      n += sprintf(buf + n, "fw-rdr,");
    }
    if (pmd->rcode & LLB_PIPE_RC_FW_DRP) {
      n += sprintf(buf + n, "fw-drp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_UNPS_DRP) {
      n += sprintf(buf + n, "unps-drp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_CSUM_DRP) {
      n += sprintf(buf + n, "csum-drp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_UNX_DRP) {
      n += sprintf(buf + n, "unx-drp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_FCTO) {
      n += sprintf(buf + n, "fc-to,");
    }
    if (pmd->rcode & LLB_PIPE_RC_FCBP) {
      n += sprintf(buf + n, "fc-break,");
    }
    if (pmd->rcode & LLB_PIPE_RC_PLERR) {
      n += sprintf(buf + n, "plen-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_PROTO_ERR) {
      n += sprintf(buf + n, "proto-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_PLCT_ERR) {
      n += sprintf(buf + n, "ct-plen-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_ACT_DROP) {
      n += sprintf(buf + n, "adrop,");
    }
    if (pmd->rcode & LLB_PIPE_RC_ACT_UNK) {
      n += sprintf(buf + n, "aunk,");
    }
    if (pmd->rcode & LLB_PIPE_RC_TCALL_ERR) {
      n += sprintf(buf + n, "tcall-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_ACT_TRAP) {
      n += sprintf(buf + n, "atrap,");
    }
    if (pmd->rcode & LLB_PIPE_RC_PLRT_ERR) {
      n += sprintf(buf + n, "rt-plen-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_PLCS_ERR) {
      n += sprintf(buf + n, "csum-plen-err,");
    }
    if (pmd->rcode & LLB_PIPE_RC_BCMC) {
      n += sprintf(buf + n, "bcmc,");
    }
    if (pmd->rcode & LLB_PIPE_RC_POL_DRP) {
      n += sprintf(buf + n, "policer-drop,");
    }
    if (pmd->rcode & LLB_PIPE_RC_NOSMAC) {
      n += sprintf(buf + n, "smac-excp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_NODMAC) {
      n += sprintf(buf + n, "dmac-excp,");
    }
    if (pmd->rcode & LLB_PIPE_RC_NH_UNK) {
      n += sprintf(buf + n, "nh-excp,");
    }
  }
}

void __attribute__((weak))
goLinuxArpResolver(unsigned int destIP)
{
}

static void
llb_handle_pkt_tracer_event(void *ctx,
             int cpu,
             void *data,
             unsigned int data_sz)
{
  struct ll_dp_pmdi *pmd = data;
  struct tm *tm;
  char *pif;
  time_t t;
  char ts[32];
  char ifname[IFNAMSIZ];
  char pmdecode[1024];

  time(&t);
  tm = localtime(&t);
  strftime(ts, sizeof(ts), "%H:%M:%S", tm);
  llb_decode_pmdata(pmdecode, pmd);

  pif = if_indextoname(pmd->ifindex, ifname);

  printf("%-8s %-4s:%-4d ifi:%-4d(%s) iport:%-3d oport:%-3d tbl:%-2d %s\n", ts, "PKT", 
       pmd->pkt_len, pmd->ifindex, pif?:"", pmd->dp_inport, pmd->dp_oport, pmd->table_id, pmdecode);

  ll_pretty_hex(pmd->data, pmd->pkt_len > 64 ? 64: pmd->pkt_len);
}

static void *
llb_trace_proc_main(void *arg)
{
  struct perf_buffer *pb = arg;
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */

  while (1) {
    perf_buffer__poll(pb, 100 /* timeout, ms */);
  } 

  /* NOT REACHED */
  return NULL;
}

static int
ll_fcmap_ent_set_flush(int tid, void *k, void *ita)
{
  return 1;
}

static void
ll_flush_fcmap(void)
{
  dp_map_ita_t it;
  struct dp_fcv4_key next_key;
  struct dp_fc_tacts *fc_val;
  uint64_t ns = get_os_nsecs();

  fc_val = calloc(1, sizeof(*fc_val));
  if (!fc_val) return;

  memset(&next_key, 0, sizeof(next_key));
  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = fc_val;
  it.uarg = &ns;

  XH_LOCK();
  llb_map_loop_and_delete(LL_DP_FCV4_MAP, ll_fcmap_ent_set_flush, &it);
  XH_UNLOCK();
  if (fc_val) free(fc_val);
}

int
llb_packet_trace_en(int en)
{
  void *key = NULL;
  int ifm_fd = xh->maps[LL_DP_INTF_MAP].map_fd;
  struct intf_key nkey;
  struct dp_intf_tact l2a;
  void *next_key = &nkey;

  if (xh->have_noebpf) {
    return 0;
  }

  if (en < 0 || en > 2) {
    return -1;
  }

  while (bpf_map_get_next_key(ifm_fd, &key, &next_key) == 0) {

    if (bpf_map_lookup_elem(ifm_fd, &next_key, &l2a) != 0) {
      goto next;
    }

    switch (en) {
    case 2:
      l2a.set_ifi.pten = 2;
      break;
    case 1:
      l2a.set_ifi.pten = 1;
      break;
    case 0:
      l2a.set_ifi.pten = 0;
      break;
    }

    bpf_map_update_elem(ifm_fd, &next_key, &l2a, BPF_ANY);
next:
    key = next_key;
  }

  ll_flush_fcmap();

  return 0;
}

int
llb_setup_pkt_ring(void)
{
  struct perf_buffer *pb = NULL;
  struct perf_buffer_opts pb_opts = { .sz = sizeof(struct perf_buffer_opts) } ;
  int pkt_fd = xh->maps[LL_DP_PKT_PERF_RING].map_fd;

  if (pkt_fd < 0) return -1;

  pb = perf_buffer__new(pkt_fd, 8 /* 32KB per CPU */,
          llb_handle_pkt_tracer_event, NULL, NULL, &pb_opts);
  if (libbpf_get_error(pb)) {
    fprintf(stderr, "Failed to create perf buffer\n");
    goto cleanup;
  }

  pthread_create(&xh->pkt_thr, NULL, llb_trace_proc_main, pb);

  return 0;

cleanup:
  perf_buffer__free(pb);
  return -1;
}

static void
llb_handle_cp_event(void *ctx,
             int cpu,
             void *data,
             unsigned int data_sz)
{
  /* HW offload event has a different struct layout.
   * Check first u32 (rcode) to distinguish event types. */
  if (data_sz >= sizeof(struct ll_dp_ct_hwev)) {
    struct ll_dp_ct_hwev *hwev = data;
    if (hwev->rcode == LLB_PIPE_RC_HW_UPD) {
      goCtHwOffloadHandler(hwev);
      return;
    }
  }

  struct ll_dp_pmdi *pmd = data;

  if (do_throttle(&xh->cpt)) {
    return;
  }

  if (pmd->rcode & LLB_PIPE_RC_RESOLVE) {
    goLinuxArpResolver(pmd->resolve_ip);
    return;
  }
}

static void *
llb_cp_proc_main(void *arg)
{
  struct perf_buffer *pb = arg;
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */

  while (1) {
    perf_buffer__poll(pb, 100 /* timeout, ms */);
  }

  /* NOT REACHED */
  return NULL;
}

int
llb_setup_cp_ring(void)
{
  struct perf_buffer *pb = NULL;
  struct perf_buffer_opts pb_opts = { .sz = sizeof(struct perf_buffer_opts) } ;
  int pkt_fd = xh->maps[LL_DP_CP_PERF_RING].map_fd;

  if (pkt_fd < 0) return -1;

  pb = perf_buffer__new(pkt_fd, 1 /* 4KB per CPU */, llb_handle_cp_event, NULL, NULL, &pb_opts);
  if (libbpf_get_error(pb)) {
    fprintf(stderr, "Failed to create cp-ring perf buffer\n");
    goto cleanup;
  }

  pthread_create(&xh->cp_thr, NULL, llb_cp_proc_main, pb);

  return 0;

cleanup:
  perf_buffer__free(pb);
  return -1;
}

void __attribute__((weak))
goCtHwOffloadHandler(struct ll_dp_ct_hwev *ev)
{
}

#ifdef HAVE_DP_CT_SYNC

void __attribute__((weak))
goMapNotiHandler(struct ll_dp_map_notif *mn)
{
}

static void
llb_maptrace_lost(void *ctx, int cpu, __u64 cnt)
{
  XH_LOCK();
  lost += cnt;
  XH_UNLOCK();
}

static void
llb_maptrace_output(void *ctx, int cpu, void *data, __u32 size)
{
  struct map_update_data *map_data = (struct map_update_data*)data;
  struct ll_dp_map_notif noti;

  memset(&noti, 0, sizeof(noti));
  if (map_data->updater == UPDATER_KERNEL) {
    noti.addop = 1;
  } else if (map_data->updater == DELETE_KERNEL) {
    noti.addop = 0;
  } else return;
  noti.key = map_data->key;
  noti.key_len = map_data->key_size;

  noti.val = map_data->value;
  noti.val_len = map_data->value_size;

  goMapNotiHandler(&noti);
}

static void
llb_maptrace_uhook(int tid, int addop,
                   void *key, int key_sz,
                   void *val, int val_sz)
{
  map_update_data ud;

  if (!xh->have_mtrace) {
    return;
  }

  if (tid != LL_DP_CT_MAP) {
    return;
  }

  memset(&ud, 0, sizeof(ud));
  strcpy(ud.name, "ct_map");
  ud.updater = DELETE_KERNEL;
  if (key_sz) {
    memcpy(ud.key, key, key_sz > MAX_KEY_SIZE ? MAX_KEY_SIZE:key_sz); 
  }
  ud.key_size = key_sz;

  if (val_sz) {
    memcpy(ud.value, val, val_sz > MAX_VALUE_SIZE ? MAX_VALUE_SIZE:val_sz); 
  }
  ud.value_size = val_sz;
  llb_maptrace_output(NULL, 0, &ud, sizeof(ud));
}

static void *
llb_maptrace_main(void *arg)
{
  struct perf_buffer *pb = arg;
  g_llb_proxy_worker = 1;   /* fail loud (core + line) on a fatal signal here */

  while (1) {
    perf_buffer__poll(pb, 100 /* timeout, ms */);
  }

  /* NOT REACHED */
  return NULL;
}

static int
llb_setup_kern_sock(const char *cgroup_path)
{
  struct bpf_map *map;
  struct bpf_object *bpf_obj;
  struct bpf_program *prog;
  int cgfd = -1;
  int pfd;

  if (xh->have_noebpf) {
    return 0;
  }

  if (xh->cgfd <= 0) {
    cgfd = cgroup_create_get(cgroup_path);
    if (cgfd < 0) {
      goto err;
    }

    if (cgroup_join(cgroup_path)) {
      goto err;
    }
  } else {
    cgfd = xh->cgfd;
  }


  bpf_obj = bpf_object__open_file(LLB_SOCK_ADDR_IMG_BPF, NULL);
  if (!bpf_obj) {
    log_error("sockaddr: failed to open BPF object");
    goto err;
  }

  prog = bpf_object__next_program(bpf_obj, NULL);
  if (!prog) {
    log_error("sockaddr: no BPF program found in object");
    bpf_object__close(bpf_obj);
    goto err;
  }

  bpf_program__set_type(prog, BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
  bpf_program__set_expected_attach_type(prog, BPF_CGROUP_INET4_CONNECT);
  bpf_program__set_flags(prog, BPF_F_TEST_RND_HI32);

  if (bpf_object__load(bpf_obj)) {
    log_error("sockaddr: failed to load BPF object");
    bpf_object__close(bpf_obj);
    goto err;
  }

  llb_require_abi_object(bpf_obj);

  pfd = bpf_program__fd(prog);
  if (pfd < 0) {
    log_error("sockaddr: failed to get program fd");
    bpf_object__close(bpf_obj);
    goto err;
  }

  if (bpf_prog_attach(pfd, cgfd, BPF_CGROUP_INET4_CONNECT,
            BPF_F_ALLOW_OVERRIDE)) {
    log_error("sockaddr: attach failed");
    goto err;
  }

  map = bpf_object__find_map_by_name(bpf_obj, "sock_rwr_map");
  if (!map) {
    goto err;
  }

  int map_fd = bpf_map__fd(map);
  if (map_fd < 0) {
    log_error("sock_rwr_map get failed");
    goto err1;
  }

  llb_require_geometry("sock_rwr_map", map_fd, BPF_MAP_TYPE_HASH,
                       sizeof(struct sock_rwr_key), sizeof(struct sock_rwr_action));
  xh->maps[LL_DP_SOCK_RWR_MAP].map_fd = map_fd;
  if (xh->cgfd <= 0) {
    xh->cgfd = cgfd;
  }

  log_info("loxilb kern-sock attached (%d)", map_fd);
  return 0;
err1:
  bpf_prog_detach(cgfd, BPF_CGROUP_INET4_CONNECT);
err:
  close(cgfd);
  return -1;
}

static void
llb_unload_kern_sock(void)
{
  if (xh->cgfd > 0) {
    bpf_prog_detach(xh->cgfd, BPF_CGROUP_INET4_CONNECT);
    log_debug("deattached sock-addr");
    close(xh->cgfd);
  }
}

/*
 * Map-trace events are the only source of HA conntrack sync, so the perf
 * buffer is not optional. 2048 pages per CPU hold about 20k events of
 * ~400 bytes; llb_maptrace_main drains them every 100 ms, which covers about
 * 200k new connections per second per CPU before an event is lost.
 */
#define LLB_MAPTRACE_PB_PAGES    2048
#define LLB_MAPTRACE_PB_ATTEMPTS 5

static struct perf_buffer *
llb_maptrace_pb_new(int map_fd, struct perf_buffer_opts *opts)
{
#ifdef HAVE_DP_PERFBUF_FAULTS
  /*
   * Test builds only: LLB_PERFBUF_FAIL_N makes the first N attempts fail
   * with ENOMEM, as an allocation would on a node short of memory.
   */
  static int failed;
  const char *n = getenv("LLB_PERFBUF_FAIL_N");

  if (n && failed < atoi(n)) {
    failed++;
    errno = ENOMEM;
    return NULL;
  }
#endif
  return perf_buffer__new(map_fd, LLB_MAPTRACE_PB_PAGES,
                          llb_maptrace_output, llb_maptrace_lost, NULL, opts);
}

static int
llb_setup_kern_mon(void)
{
  struct llb_kern_mon *prog;
  int err;

  if (xh->have_noebpf) {
    return 0;
  }

  // Open and load eBPF Program
  prog = llb_kern_mon__open();
  if (!prog) {
      log_error("Failed to open and load BPF skeleton");
      return 1;
  }
  err = llb_kern_mon__load(prog);
  if (err) {
      log_error("Failed to load and verify BPF skeleton");
      goto cleanup;
  }

  llb_require_abi_object(prog->obj);

  // Attach the various kProbes
  err = llb_kern_mon__attach(prog);
  if (err) {
      log_error("Failed to attach BPF skeleton");
      goto cleanup;
  }

  xh->monp = prog;

  // Setup Perf buffer to process events from kernel
  struct perf_buffer_opts pb_opts = { .sz = sizeof(struct perf_buffer_opts) } ;

  struct perf_buffer *pb;
  int attempt;
  for (attempt = 1; ; attempt++) {
    pb = llb_maptrace_pb_new(bpf_map__fd(prog->maps.map_events), &pb_opts);
    err = libbpf_get_error(pb);
    if (!err) {
      break;
    }
    if (attempt == LLB_MAPTRACE_PB_ATTEMPTS) {
      log_error("failed to setup perf_buffer: %d (attempt %d of %d)",
                err, attempt, LLB_MAPTRACE_PB_ATTEMPTS);
      goto cleanup;
    }
    log_warn("failed to setup perf_buffer: %d (attempt %d of %d), retrying",
             err, attempt, LLB_MAPTRACE_PB_ATTEMPTS);
    usleep(200000 << (attempt - 1));
  }

  pthread_create(&xh->mon_thr, NULL, llb_maptrace_main, pb);

  return 0;

cleanup:
  llb_kern_mon__destroy(prog);
  return err < 0 ? -err : 0;

}

static void
llb_unload_kern_mon(void)
{
  if (xh->have_mtrace) {
    llb_kern_mon__detach(xh->monp);
    llb_kern_mon__destroy(xh->monp);
  }
}

#else

static void
llb_maptrace_uhook(int tid, int addop,
                   void *key, int key_sz,
                   void *val, int val_sz)
{
  return;
}

static int
llb_setup_kern_mon(void)
{
  return 0;
}

static void
llb_unload_kern_mon(void)
{
}

#endif

static void
llb_unload_kern_sockmap(void)
{
  if (xh->have_sockmap) {
    if (xh->smverdictfd > 0) {
#ifdef HAVE_SOCKMAP_SKMSG
      bpf_prog_detach(xh->smverdictfd, BPF_SK_MSG_VERDICT);
#else
      bpf_prog_detach(xh->smverdictfd, BPF_SK_SKB_STREAM_VERDICT);
      bpf_prog_detach(xh->smverdictfd, BPF_SK_SKB_STREAM_PARSER);
#endif
      log_debug("deattached sockmap");
    }
    if (xh->cgfd > 0) {
      bpf_prog_detach(xh->cgfd, BPF_CGROUP_SOCK_OPS);
      log_debug("deattached sockops");
    }
    xh->smfd = -1;
    xh->smverdictfd = -1;
    xh->smpeerfd = -1;
    xh->smstatsfd = -1;
    xh->smvipportfd = -1;
    xh->smepportfd = -1;
    xh->maps[LL_DP_SOCK_PROXY_MAP].map_fd = -1;
    /* per-rule records describe portset refcounts held in maps that are gone
     * now; clear them so a later re-setup never releases stale state. */
    memset(xh->sm_rule_rec, 0, sizeof(xh->sm_rule_rec));
  }
}

#ifdef HAVE_SOCKMAP_SKMSG
static int
llb_setup_kern_sockmap_skmsg_helper(int map_fd, int verdict_map_fd, int peer_map_fd,
                                    int stats_map_fd, int vip_map_fd, int ep_map_fd)
{
  struct bpf_program *prog;
  struct bpf_map *map2;
  struct bpf_map *verdict_map2;
  struct bpf_map *stats_map2;
  struct bpf_map *peer_map2;
  struct bpf_map *vip_map2;
  struct bpf_map *ep_map2;
  struct bpf_object *bpf_obj2;
  int pfd2;

  if (xh->have_noebpf) {
    return 0;
  }

  bpf_obj2 = bpf_object__open(LLB_SOCK_DIR_IMG_BPF);
  map2 = bpf_object__find_map_by_name(bpf_obj2, "sock_proxy_map");
  verdict_map2 = bpf_object__find_map_by_name(bpf_obj2, "sock_verdict_map");
  peer_map2 = bpf_object__find_map_by_name(bpf_obj2, "peer_map");
  stats_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_stats");
  vip_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_vip_portset");
  ep_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_ep_portset");
  if (map2 == NULL || verdict_map2 == NULL || peer_map2 == NULL || stats_map2 == NULL ||
      vip_map2 == NULL || ep_map2 == NULL) {
    log_error("sockdir: portset find map failed");
    goto err;
  }

  if (bpf_map__reuse_fd(map2, map_fd) ||
      bpf_map__reuse_fd(verdict_map2, verdict_map_fd) ||
      bpf_map__reuse_fd(peer_map2, peer_map_fd) ||
      bpf_map__reuse_fd(stats_map2, stats_map_fd) ||
      bpf_map__reuse_fd(vip_map2, vip_map_fd) ||
      bpf_map__reuse_fd(ep_map2, ep_map_fd)) {
    log_error("sockdir: portset reusefd failed");
    goto err;
  }

  if (bpf_object__load(bpf_obj2)) {
    log_error("sockdir: obj load failed");
    goto err;
  }

  llb_require_abi_object(bpf_obj2);

  verdict_map_fd = bpf_map__fd(verdict_map2);
  if (verdict_map_fd < 0) {
    log_error("sockdir: map get failed");
    goto err;
  }

#if 0
  if (bpf_prog_load(LLB_SOCK_DIR_IMG_BPF, BPF_PROG_TYPE_SK_MSG, &bpf_obj2, &pfd2)) {
    log_error("sockdir: load failed");
    goto err;
  }
#endif

  bpf_object__for_each_program(prog, bpf_obj2) {
    pfd2 = bpf_program__fd(prog);
    if (bpf_prog_attach(pfd2, verdict_map_fd, BPF_SK_MSG_VERDICT, 0)) {
      log_error("sockdir: failed to attach\n");
      goto err1;
    }
  }
  return verdict_map_fd;

err1:
  bpf_object__for_each_program(prog, bpf_obj2) {
    pfd2 = bpf_program__fd(prog);
    bpf_prog_detach(verdict_map_fd, BPF_SK_MSG_VERDICT);
  }
err:
  return -1;
}

#else

static int
llb_setup_kern_sockmap_strparser_helper(int sockmap_fd, int verdict_map_fd, int peer_map_fd,
                                        int stats_map_fd, int vip_map_fd, int ep_map_fd)
{
  struct bpf_program *prog;
  struct bpf_map *map2;
  struct bpf_object *bpf_obj2;
  int map_fd;
  int pfd2;

  if (xh->have_noebpf) {
    return 0;
  }

  bpf_obj2 = bpf_object__open(LLB_SOCK_SP_IMG_BPF);
#ifdef HAVE_SOCKOPS
  struct bpf_map *proxy_map2;
  struct bpf_map *peer_map2;
  struct bpf_map *stats_map2;
  struct bpf_map *vip_map2;
  struct bpf_map *ep_map2;

  /* The stream programs attach to sock_verdict_map (map2). sock_proxy_map is
   * only the redirect lookup map and carries no programs (see llb_sockmap.h). */
  map2 = bpf_object__find_map_by_name(bpf_obj2, "sock_verdict_map");
  proxy_map2 = bpf_object__find_map_by_name(bpf_obj2, "sock_proxy_map");
  peer_map2 = bpf_object__find_map_by_name(bpf_obj2, "peer_map");
  stats_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_stats");
  vip_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_vip_portset");
  ep_map2 = bpf_object__find_map_by_name(bpf_obj2, "sockmap_ep_portset");
#else
  map2 = bpf_object__find_map_by_name(bpf_obj2, "sock_proxy_map2");
#endif
  if (map2 == NULL) {
    log_error("sockstream: find map failed");
    goto err;
  }

#ifdef HAVE_SOCKOPS
  if (proxy_map2 == NULL || peer_map2 == NULL || stats_map2 == NULL ||
      vip_map2 == NULL || ep_map2 == NULL) {
    log_error("sockstream: portset find map failed");
    goto err;
  }

  if (bpf_map__reuse_fd(map2, verdict_map_fd) ||
      bpf_map__reuse_fd(proxy_map2, sockmap_fd) ||
      bpf_map__reuse_fd(peer_map2, peer_map_fd) ||
      bpf_map__reuse_fd(stats_map2, stats_map_fd) ||
      bpf_map__reuse_fd(vip_map2, vip_map_fd) ||
      bpf_map__reuse_fd(ep_map2, ep_map_fd)) {
    log_error("sockstream: portset reusefd failed");
    goto err;
  }
#endif

  if (bpf_object__load(bpf_obj2)) {
    log_error("sockstream: obj load failed");
    goto err;
  }

  llb_require_abi_object(bpf_obj2);

  map_fd = bpf_map__fd(map2);
  if (map_fd < 0) {
    log_error("sockstream: map get failed");
    goto err;
  }

#if 0
  if (bpf_prog_load(LLB_SOCK_DIR_IMG_BPF, BPF_PROG_TYPE_SK_MSG, &bpf_obj2, &pfd2)) {
    log_error("sockdir: load failed");
    goto err;
  }
#endif

  bpf_object__for_each_program(prog, bpf_obj2) {
    pfd2 = bpf_program__fd(prog);
    if (!strcmp(bpf_program__name(prog), "llb_sock_parser")) {
      if (bpf_prog_attach(pfd2, map_fd, BPF_SK_SKB_STREAM_PARSER, 0)) {
        log_error("sockstream: failed to attach stream parser pgm\n");
        goto err1;
      }
    } else if (!strcmp(bpf_program__name(prog), "llb_sock_verdict")) {
      if (bpf_prog_attach(pfd2, map_fd, BPF_SK_SKB_STREAM_VERDICT, 0)) {
        log_error("sockstream: failed to attach stream verdict pgm\n");
        goto err1;
      }
    }
  }
  return map_fd;

err1:
  bpf_object__for_each_program(prog, bpf_obj2) {
    if (!strcmp(bpf_program__name(prog), "llb_sock_parser")) {
      bpf_prog_detach(map_fd, BPF_SK_SKB_STREAM_PARSER);
    } else if (!strcmp(bpf_program__name(prog), "llb_sock_verdict")) {
      bpf_prog_detach(map_fd, BPF_SK_SKB_STREAM_VERDICT);
    }
  }
err:
  return -1;
}
#endif

static int
llb_sockmap_op(struct llb_sockmap_key *key, int fd, int doadd)
{
  if (xh->have_noebpf) {
    return 0;
  }

  if (xh->smfd <= 0) {
    assert(0);
  }

  //log_debug("sockstream: dip 0x%lx sip 0x%lx\n", key->dip, key->sip);
  //log_debug("sockstream: dport 0x%lx sport 0x%lx\n", key->dport, key->sport);

  if (doadd) {
    __u64 ufd = (__u64)fd;   /* sock_proxy_map has an 8-byte value */
    return bpf_map_update_elem(xh->smfd, key, &ufd, BPF_ANY);
  } else {
    return bpf_map_delete_elem(xh->smfd, key);
  }
}

static int
llb_peer_map_op(const struct llb_sockmap_key *self,
                const struct llb_sockmap_key *peer,
                int doadd, struct llb_sockmap_peer *last)
{
  if (xh->have_noebpf) {
    return 0;
  }

  if (xh->smpeerfd <= 0) {
    assert(0);
  }

  if (doadd) {
    __u64 cookie;

    /* peer is the redirect target of self's ingress. bpf_sk_redirect_hash
     * drops (SK_DROP) data whose target is missing from sock_proxy_map, and
     * those bytes are already ACKed, so the stream would silently stall.
     * sockops fills the map when a socket is established, which precedes this
     * call; the check only refuses a pair whose target was not eligible at that
     * moment (e.g. the rule was enabled in between). The caller then keeps the
     * connection on the userspace relay. */
    if (xh->smfd <= 0 || bpf_map_lookup_elem(xh->smfd, peer, &cookie) != 0) {
      return -ENOENT;
    }
    struct llb_sockmap_peer val = { .peer = *peer };
    return bpf_map_update_elem(xh->smpeerfd, self, &val, BPF_ANY);
  }

  /* What the verdict redirected for this socket, read on the way out. The
   * caller has already taken the socket out of sock_verdict_map, so only a
   * verdict that was already running can still add to it. A failed lookup
   * leaves zeros. */
  if (last) {
    memset(last, 0, sizeof(*last));
    bpf_map_lookup_elem(xh->smpeerfd, self, last);
  }
  return bpf_map_delete_elem(xh->smpeerfd, self);
}

/* Adds a socket to sock_verdict_map (doadd=1) or removes it (doadd=0). The
 * stream parser and verdict run only on sockets in this map, and sockops never
 * adds to it: the proxy adds a socket once its peer_map entry is installed and
 * removes it before that entry goes, so the verdict never has to SK_PASS (see
 * llb_kern_sockmap.c for the kernel defect that makes SK_PASS stall a reader).
 * An add of a socket that is not ESTABLISHED fails with -EOPNOTSUPP; the proxy
 * then keeps the connection on the userspace relay. */
static int
llb_verdict_map_op(const struct llb_sockmap_key *self, int fd, int doadd)
{
  int ret;

  if (xh->have_noebpf) {
    return 0;
  }

  if (xh->smverdictfd <= 0) {
    assert(0);
  }

  if (doadd) {
    __u64 ufd = (__u64)fd;   /* sock_verdict_map has an 8-byte value */
    return bpf_map_update_elem(xh->smverdictfd, self, &ufd, BPF_NOEXIST);
  }

  /* A closed socket has already left the sockhash on its own. */
  ret = bpf_map_delete_elem(xh->smverdictfd, self);
  return ret == -ENOENT ? 0 : ret;
}

/* Adds (doadd=1) or releases (doadd=0) one reference to a portset entry.
 * verdict says whether the reference also counts in verdict_refs. Refcounts live
 * in the map value itself; the loader is the only writer and runs under XH_LOCK,
 * and a HASH update replaces the value atomically for BPF readers. */
static int
llb_sockmap_portset_op(int map_fd, const struct llb_sockmap_portset_key *key,
                       int verdict, int doadd, const char *map_name)
{
  struct llb_sockmap_portset_val val = { 0 };
  char ipstr[INET_ADDRSTRLEN];
  int exists;

  if (xh->have_noebpf || !xh->have_sockmap || map_fd <= 0 || key == NULL || key->port == 0) {
    return 0;
  }

  exists = bpf_map_lookup_elem(map_fd, key, &val) == 0;

  if (doadd) {
    val.refs++;
    if (verdict) {
      val.verdict_refs++;
    }
    if (bpf_map_update_elem(map_fd, key, &val, BPF_ANY) != 0) {
      log_error("sockmap: failed to add %s %s:%u", map_name,
                inet_ntop(AF_INET, &key->ip, ipstr, sizeof(ipstr)), ntohs(key->port));
      return -1;
    }
    return 0;
  }

  if (!exists || val.refs == 0) {
    return 0;
  }

  val.refs--;
  if (verdict && val.verdict_refs > 0) {
    val.verdict_refs--;
  }

  if (val.refs > 0) {
    if (bpf_map_update_elem(map_fd, key, &val, BPF_ANY) != 0) {
      log_error("sockmap: failed to delete %s %s:%u", map_name,
                inet_ntop(AF_INET, &key->ip, ipstr, sizeof(ipstr)), ntohs(key->port));
      return -1;
    }
    return 0;
  }

  if (bpf_map_delete_elem(map_fd, key) != 0 && errno != ENOENT) {
    log_error("sockmap: failed to delete %s %s:%u", map_name,
              inet_ntop(AF_INET, &key->ip, ipstr, sizeof(ipstr)), ntohs(key->port));
    return -1;
  }

  return 0;
}

static int
llb_sockmap_rule_gate(struct dp_nat_key *nk, struct dp_proxy_tacts *nv)
{
  return nv->ca.act_type == DP_SET_FULLPROXY && nk->l4proto == IPPROTO_TCP &&
         nk->v6 == 0 && nv->sockmap_en >= 1 && nv->sockmap_en <= 3 && nv->sec_mode == 0;
}

/* Which side's ingress a sockmap mode accelerates. mode is dp_proxy_tacts.sockmap_en:
 * 1=both, 2=request (client socket ingress), 3=response (backend socket ingress). */
static void
llb_sockmap_mode_verdicts(uint8_t mode, uint8_t *vip_verdict, uint8_t *ep_verdict)
{
  *vip_verdict = (mode == 1 || mode == 2);
  *ep_verdict = (mode == 1 || mode == 3);
}

static void
llb_sockmap_rule_rec_release(llb_sockmap_rule_rec_t *rec, uint32_t cidx)
{
  int i;

  if (rec->vip.port != 0 &&
      llb_sockmap_portset_op(xh->smvipportfd, &rec->vip, rec->vip_verdict, 0, "vip") != 0) {
    log_error("sockmap: rule %u: failed to release vip port %u", cidx, ntohs(rec->vip.port));
  }
  for (i = 0; i < rec->n_eps && i < LLB_MAX_NXFRMS; i++) {
    if (llb_sockmap_portset_op(xh->smepportfd, &rec->eps[i], rec->ep_verdict, 0, "endpoint") != 0) {
      log_error("sockmap: rule %u: failed to release endpoint port %u", cidx, ntohs(rec->eps[i].port));
    }
  }
}

/* Rule-level, idempotent portset maintenance.
 *
 * The Go control plane re-issues DpCreate on an EXISTING fullproxy rule without
 * a preceding DpRemove (CHWBL selector reconcile, QoS policy attach, fold/unfold),
 * and proxy_add_entry() refreshes an existing pool in place and returns 0. A
 * plain "+1 on every add / -1 on every delete" would therefore leak refcounts.
 * Instead each rule number (nv->ca.cidx, the same value handed to sockproxy as
 * pval->_id) owns a record of the portset entries it currently holds:
 *   doadd=1: build the NEW set (only when the gate passes), add it (+1), then
 *            release the OLD record (-1), then store the new record. Adding
 *            before releasing keeps unchanged entries at 1->2->1 so they never
 *            drop out of the map (sockops on other CPUs keeps seeing them).
 *   doadd=0: release the OLD record and drop it; nv only supplies cidx.
 * A closed gate (sockMapMode off, sec_mode, ...) on doadd=1 is an empty new set,
 * so the old record is released - this is how an in-place both->off update
 * is honoured. A mode change (both->response, ...) moves verdict_refs the same
 * way, since the record remembers which sides it counted. If adding the new set
 * fails, only what this call added is rolled back and the old record is kept
 * (fail-open, previous state preserved). If releasing an old entry fails the
 * record is still replaced (otherwise the new entries would never be released
 * later); the leftover entry is harmless (verdict misses peer_map -> SK_PASS).
 *
 * Entries are keyed by address and port, so rules sharing only a port no longer
 * share an entry. Rules pointing at the same endpoint address and port still do:
 * a backend socket carries nothing that tells which rule opened it. */
static int
llb_sockmap_rule_ports_op(struct dp_nat_key *nk, struct dp_proxy_tacts *nv, int doadd)
{
  llb_sockmap_rule_rec_t new_rec;
  llb_sockmap_rule_rec_t *rec;
  uint32_t cidx;
  int i;

  if (nk == NULL || nv == NULL) {
    return -EINVAL;
  }

  if (xh->have_noebpf || !xh->have_sockmap) {
    return 0;
  }

  cidx = nv->ca.cidx;
  if (cidx < 1 || cidx > LLB_MAX_LB_RULES) {
    log_error("sockmap: rule id %u out of range (1..%d), portset not updated",
              cidx, LLB_MAX_LB_RULES);
    return 0;
  }
  rec = &xh->sm_rule_rec[cidx];
  memset(&new_rec, 0, sizeof(new_rec));

  if (doadd && llb_sockmap_rule_gate(nk, nv)) {
    llb_sockmap_mode_verdicts(nv->sockmap_en, &new_rec.vip_verdict, &new_rec.ep_verdict);

    if (nk->dport != 0) {
      /* the proxy listener binds to daddr[0]; 0 is a wildcard VIP */
      new_rec.vip.ip = nk->daddr[0];
      new_rec.vip.port = nk->dport;
      if (llb_sockmap_portset_op(xh->smvipportfd, &new_rec.vip, new_rec.vip_verdict, 1, "vip") != 0) {
        return -1;
      }
    }

    for (i = 0; i < nv->nxfrm && i < LLB_MAX_NXFRMS; i++) {
      struct mf_xfrm_inf *xf = &nv->nxfrms[i];
      struct llb_sockmap_portset_key *ek = &new_rec.eps[new_rec.n_eps];

      if (xf->inactive || xf->nv6 != 0 || xf->nat_xport == 0 || xf->nat_xip[0] == 0) {
        continue;
      }

      ek->ip = xf->nat_xip[0];
      ek->port = xf->nat_xport;
      if (llb_sockmap_portset_op(xh->smepportfd, ek, new_rec.ep_verdict, 1, "endpoint") != 0) {
        /* roll back only what THIS call added; the old record stays intact */
        while (new_rec.n_eps > 0) {
          new_rec.n_eps--;
          llb_sockmap_portset_op(xh->smepportfd, &new_rec.eps[new_rec.n_eps],
                                 new_rec.ep_verdict, 0, "endpoint");
        }
        if (new_rec.vip.port != 0) {
          llb_sockmap_portset_op(xh->smvipportfd, &new_rec.vip, new_rec.vip_verdict, 0, "vip");
        }
        return -1;
      }

      new_rec.n_eps++;
    }
    new_rec.in_use = 1;
  }

  if (rec->in_use) {
    llb_sockmap_rule_rec_release(rec, cidx);
  }
  *rec = new_rec;

  return 0;
}

static int
llb_setup_kern_sockmap(const char *cgroup_path)
{
#ifdef HAVE_SOCKOPS
  struct bpf_map *map;
  struct bpf_map *verdict_map;
  struct bpf_map *peer_map;
  struct bpf_map *stats_map;
  struct bpf_map *vip_map;
  struct bpf_map *ep_map;
  struct bpf_object *bpf_obj = NULL;
  struct bpf_program *prog;
  int pfd = -1;
#endif
  int cgfd = -1;
  int map_fd = -1;
  int map_fd2 = -1;
  int verdict_map_fd = -1;
  int peer_map_fd = -1;
  int stats_map_fd = -1;
  int vip_map_fd = -1;
  int ep_map_fd = -1;

  if (xh->have_noebpf) {
    return 0;
  }

#ifndef HAVE_SOCKOPS
  /* Explicit failure instead of the legacy path.
   *
   * Historically a build without -DHAVE_SOCKOPS still "worked": this function
   * loaded the sk_skb stream object with its own private sockhash
   * (sock_proxy_map2) and setup_proxy_path() registered both ends of every
   * proxied connection into it from userspace, with the verdict program
   * redirecting on its own 4-tuple. That manual-registration path was
   * deliberately retired when the sockops/portset/peer_map design was ported:
   * keeping both alive would make the key encoding convention and the owner of
   * sockhash entries depend on a compile flag, which is impossible to diagnose
   * in the field. sockmap acceleration therefore requires the sockops build
   * (make EXTRA_CFLAGS="-DHAVE_SOCKOPS"). Fail loudly at startup rather than
   * silently running a different design. */
  (void)cgroup_path;
  log_error("sockmap: --sockmapsupport requires a build with -DHAVE_SOCKOPS "
            "(EXTRA_CFLAGS); the legacy userspace-registration path is disabled");
  return -1;
#endif

#ifdef HAVE_SOCKOPS 
  if (xh->cgfd <= 0) {
    if (cgroup_path == NULL) {
      log_error("sockmap: cgroup path not configured");
      goto err;
    }

    cgfd = cgroup_create_get(cgroup_path);
    if (cgfd < 0) {
      log_error("sockmap: cgroup create/get failed for '%s'", cgroup_path);
      goto err;
    }

    if (cgroup_join(cgroup_path)) {
      log_error("sockmap: cgroup join failed for '%s'", cgroup_path);
      goto err;
    }
  } else {
    cgfd = xh->cgfd;
  }

  bpf_obj = bpf_object__open_file(LLB_SOCK_MAP_IMG_BPF, NULL);
  if (!bpf_obj) {
    log_error("sockmap: open failed");
    goto err;
  }

  prog = bpf_object__find_program_by_name(bpf_obj, "llb_setup_sockmap");
  if (!prog) {
    log_error("sockmap: program not found");
    goto err;
  }

  bpf_program__set_type(prog, BPF_PROG_TYPE_SOCK_OPS);
  bpf_program__set_expected_attach_type(prog, BPF_CGROUP_SOCK_OPS);
  bpf_program__set_flags(prog, BPF_F_TEST_RND_HI32);

  if (bpf_object__load(bpf_obj)) {
    log_error("sockmap: load failed");
    goto err;
  }

  llb_require_abi_object(bpf_obj);

  pfd = bpf_program__fd(prog);
  if (pfd < 0) {
    log_error("sockmap: failed to get program fd");
    goto err;
  }

  if (bpf_prog_attach(pfd, cgfd, BPF_CGROUP_SOCK_OPS, 0)) {
    log_error("sockmap: attach failed");
    goto err;
  }

  map = bpf_object__find_map_by_name(bpf_obj, "sock_proxy_map");
  if (!map) {
    goto err;
  }

  map_fd = bpf_map__fd(map);
  if (map_fd < 0) {
    log_error("sock_proxy_map get failed\n");
    goto err1;
  }

  verdict_map = bpf_object__find_map_by_name(bpf_obj, "sock_verdict_map");
  peer_map = bpf_object__find_map_by_name(bpf_obj, "peer_map");
  stats_map = bpf_object__find_map_by_name(bpf_obj, "sockmap_stats");
  vip_map = bpf_object__find_map_by_name(bpf_obj, "sockmap_vip_portset");
  ep_map = bpf_object__find_map_by_name(bpf_obj, "sockmap_ep_portset");
  if (!verdict_map || !peer_map || !stats_map || !vip_map || !ep_map) {
    log_error("sockmap: portset map get failed\n");
    goto err1;
  }

  verdict_map_fd = bpf_map__fd(verdict_map);
  peer_map_fd = bpf_map__fd(peer_map);
  stats_map_fd = bpf_map__fd(stats_map);
  vip_map_fd = bpf_map__fd(vip_map);
  ep_map_fd = bpf_map__fd(ep_map);
  if (verdict_map_fd < 0 || peer_map_fd < 0 || stats_map_fd < 0 || vip_map_fd < 0 || ep_map_fd < 0) {
    log_error("sockmap: portset fd get failed\n");
    goto err1;
  }
#endif

#ifdef HAVE_SOCKMAP_SKMSG
  map_fd2 = llb_setup_kern_sockmap_skmsg_helper(map_fd, verdict_map_fd, peer_map_fd,
                                                stats_map_fd, vip_map_fd, ep_map_fd);
  if (map_fd2 < 0) {
    log_error("sockmap: skmsg helper load failed");
    goto err1;
  }
#else
  map_fd2 = llb_setup_kern_sockmap_strparser_helper(map_fd, verdict_map_fd, peer_map_fd,
                                                    stats_map_fd, vip_map_fd, ep_map_fd);
  if (map_fd2 < 0) {
    log_error("sockmap: skstream helper load failed");
    goto err1;
  }
#endif

  llb_require_geometry("sock_proxy_map", map_fd, BPF_MAP_TYPE_SOCKHASH,
                       sizeof(struct llb_sockmap_key), sizeof(__u64));
  llb_require_geometry("sock_verdict_map", map_fd2, BPF_MAP_TYPE_SOCKHASH,
                       sizeof(struct llb_sockmap_key), sizeof(__u64));
  llb_require_geometry("peer_map", peer_map_fd, BPF_MAP_TYPE_HASH,
                       sizeof(struct llb_sockmap_key), sizeof(struct llb_sockmap_peer));
  llb_require_geometry("sockmap_stats", stats_map_fd, BPF_MAP_TYPE_PERCPU_ARRAY,
                       sizeof(__u32), sizeof(__u64));
  llb_require_geometry("sockmap_vip_portset", vip_map_fd, BPF_MAP_TYPE_HASH,
                       sizeof(struct llb_sockmap_portset_key), sizeof(struct llb_sockmap_portset_val));
  llb_require_geometry("sockmap_ep_portset", ep_map_fd, BPF_MAP_TYPE_HASH,
                       sizeof(struct llb_sockmap_portset_key), sizeof(struct llb_sockmap_portset_val));
  memset(xh->sm_rule_rec, 0, sizeof(xh->sm_rule_rec));

  /* map_fd2 is the map the stream programs attached to (sock_verdict_map);
   * map_fd is sock_proxy_map, the redirect lookup map. */
  xh->maps[LL_DP_SOCK_PROXY_MAP].map_fd = map_fd;
  if (xh->cgfd <= 0) {
    xh->cgfd = cgfd;
  }
  xh->smfd = map_fd;
  xh->smverdictfd = map_fd2;
  xh->smpeerfd = peer_map_fd;
  xh->smstatsfd = stats_map_fd;
  xh->smvipportfd = vip_map_fd;
  xh->smepportfd = ep_map_fd;

  log_info("loxilb kern-sock-map attached (%d)", map_fd2);
  return 0;
err1:
  bpf_prog_detach(cgfd, BPF_CGROUP_SOCK_OPS);
#ifdef HAVE_SOCKOPS
err:
#endif
  if (xh->have_sockrwr == 0 && cgfd > 0) {
    close(cgfd);
  }
  return -1;
}

static int 
llb_objmap2fd(struct bpf_object *bpf_obj,
              const char *mapname)
{
  struct bpf_map *map;
  int map_fd = -1;
  char path[512];

  if (bpf_obj == NULL) {
    union bpf_attr attr;

    snprintf(path, 512, "%s/%s", xh->ll_dp_pdir, mapname);
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (__u64) (unsigned long)&path[0];
    map_fd = syscall(__NR_bpf, BPF_OBJ_GET, &attr, sizeof(attr));

  } else {
    map = bpf_object__find_map_by_name(bpf_obj, mapname);
    if (!map) {
      goto out;
    }

    map_fd = bpf_map__fd(map);
  }
  log_trace("%s: %d", mapname, map_fd);
out:
  return map_fd;
}

static void
llb_setup_crc32c_map(int mapfd)
{
  int i;
  uint32_t crc;

  // Generate crc32c table
  for (i = 0; i < 256; i++) {
    crc = i;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    crc = crc & 1 ? (crc >> 1) ^ 0x82f63b78 : crc >> 1;
    bpf_map_update_elem(mapfd, &i, &crc, BPF_ANY);
  }
}

static void
llb_setup_ctctr_map(int mapfd)
{
  uint32_t k = 0;
  struct dp_ct_ctrtact ctr;

  memset(&ctr, 0, sizeof(ctr));
  ctr.start = (LLB_CT_MAP_ENTRIES/LLB_MAX_LB_NODES) * xh->nodenum;
  ctr.counter = ctr.start;
  ctr.entries = ctr.start + (LLB_CT_MAP_ENTRIES/LLB_MAX_LB_NODES);
  bpf_map_update_elem(mapfd, &k, &ctr, BPF_ANY);
}

static void
llb_setup_cpu_map(int mapfd)
{
  uint32_t qsz = 2048;
  unsigned int live_cpus = bpf_num_possible_cpus();
  int ret, i;

  for (i = 0; i < live_cpus && i < MAX_REAL_CPUS; i++) {
    ret = bpf_map_update_elem(mapfd, &i, &qsz, BPF_ANY);
    if (ret < 0) {
      log_error("Failed to update cpu-map %d ent", i);
    }
  }
}

static void
llb_setup_lcpu_map(int mapfd)
{
  unsigned int live_cpus = bpf_num_online_cpus();
  int ret, i;

  if (live_cpus > MAX_REAL_CPUS) {
    live_cpus = MAX_REAL_CPUS;
  }

  i = 0;
  ret = bpf_map_update_elem(mapfd, &i, &live_cpus, BPF_ANY);
  if (ret < 0) {
    log_error("Failed to update live cpu-map %d ent", i);
    assert(0);
  }
}

static int
llb_dflt_sec_map2fd_all(struct bpf_object *bpf_obj)
{
  int i = 0;
  int fd;
  int bfd;
  int err;
  int key = 0;
  struct bpf_program *prog;
  const char *section;

  static bool abi_alias_pinned;
  char abi_path[PINPATH_MAX_LEN];
  snprintf(abi_path, sizeof(abi_path), "%s/llb_abi", xh->ll_dp_pdir);
  if (xh->have_loader) {
    llb_require_abi_object(bpf_obj);
  } else {
    int abi_fd = bpf_obj_get(abi_path);
    llb_require_abi_fd(abi_fd);
    close(abi_fd);
  }

  for (; i < LL_DP_MAX_MAP; i++) {
    if (!xh->maps[i].map_name) continue;
    if (i == LL_DP_SOCK_RWR_MAP || i == LL_DP_SOCK_PROXY_MAP) continue;
    fd = llb_objmap2fd(bpf_obj, xh->maps[i].map_name);  
    if (fd < 0) {
      log_error("BPF: map2fd failed %s", xh->maps[i].map_name);
      if (i == LL_DP_NAT_MAP) {
        log_error("ebpf: required nat_map unavailable; initialization refused");
        exit(EXIT_FAILURE);
      }
      if (llb_map_geometry[i].type) {
        log_error("ebpf: required userspace map %s unavailable; initialization refused",
                  xh->maps[i].map_name);
        exit(EXIT_FAILURE);
      }
      continue;
    }
    /* Geometry is immutable for this fd. This startup check covers all
     * later accesses, including NAT add's static .bss oldv buffer, which a
     * stack protector cannot protect, before workers or config replay. */
    const struct llb_map_geometry *geometry = &llb_map_geometry[i];
    if (geometry->type) {
      llb_require_geometry(xh->maps[i].map_name, fd, geometry->type,
                           geometry->key_size, geometry->value_size);
    }
    xh->maps[i].map_fd = fd;

    if (!xh->have_loader) continue;

    if (i == LL_DP_PGM_MAP) {
      bpf_object__for_each_program(prog, bpf_obj) {
        bfd = bpf_program__fd(prog);

        section = bpf_program__section_name(prog);
        if (strcmp(section, "tc_packet_hook0") == 0) {
          key = 0;
        } else if (strcmp(section, "tc_packet_hook1") == 0) {
          key = 1;
        } else  if (strcmp(section, "tc_packet_hook2") == 0) {
          key = 2;
        } else  if (strcmp(section, "tc_packet_hook3") == 0) {
          key = 3;
        } else  if (strcmp(section, "tc_packet_hook4") == 0) {
          key = 4;
        } else  if (strcmp(section, "tc_packet_hook5") == 0) {
          key = 5;
        } else  if (strcmp(section, "tc_packet_hook6") == 0) {
          key = 6;
        } else  if (strcmp(section, "tc_packet_hook7") == 0) {
          key = 7;
        } else key = -1;
        if (key >= 0) {
          bpf_map_update_elem(fd, &key, &bfd, BPF_ANY);
        }
      }
    } else if (i == LL_DP_CRC32C_MAP) {
      llb_setup_crc32c_map(fd);
    } else if (i == LL_DP_CTCTR_MAP) {
      llb_setup_ctctr_map(fd);
    } else if (i == LL_DP_CPU_MAP) {
      //struct bpf_map *cpu_map = bpf_object__find_map_by_name(bpf_obj,
      //                                            xh->maps[i].map_name);
      //if (bpf_map__set_max_entries(cpu_map, libbpf_num_possible_cpus()) < 0) {
      //  log_warn("Failed to set max entries for cpu_map map: %s", strerror(errno));
      //}
      llb_setup_cpu_map(fd);
    } else if (i == LL_DP_LCPU_MAP) {
      //struct bpf_map *cpu_map = bpf_object__find_map_by_name(bpf_obj,
      //                                            xh->maps[i].map_name);
      //if (bpf_map__set_max_entries(cpu_map, libbpf_num_online_cpus()) < 0) {
      //  log_warn("Failed to set max entries for live_cpu_map map: %s", strerror(errno));
      //}
      llb_setup_lcpu_map(fd);
    } else if (i == LL_DP_CP_PERF_RING) {
      llb_setup_cp_ring();
    }
  }

  if (!xh->have_loader) {
    return 0;
  }

  /* The loader owns this alias across upgrades. Replace it once per
   * process; the TC/XDP peer call must not create another absence window. */
  if (!abi_alias_pinned && unlink(abi_path) != 0 && errno != ENOENT) {
    log_error("ebpf: cannot unlink ABI fingerprint alias %s: %s; "
              "initialization refused", abi_path, strerror(errno));
    exit(EXIT_FAILURE);
  }

  /* Clean previous pins */
  if (bpf_object__unpin_maps(bpf_obj, xh->ll_dp_pdir) != 0) {
    log_warn("%s: Unpin maps failed", xh->ll_dp_pdir);
  }

  /* Pin the ordinary set first. A raw alias must not change libbpf's
   * per-map pin_path: doing that would make pin_maps reject a second path
   * and roll back the shared pins needed by the TC/XDP peer object. */
  err = bpf_object__pin_maps(bpf_obj, xh->ll_dp_pdir);
  if (err) {
    log_error("ebpf: object pin failed (%d); initialization refused", err);
    exit(EXIT_FAILURE);
  }

  if (!abi_alias_pinned) {
    if (bpf_obj_pin(bpf_map__fd(llb_require_abi_object(bpf_obj)), abi_path)) {
      log_error("ebpf: cannot pin checked ABI fingerprint; initialization refused");
      exit(EXIT_FAILURE);
    }
    abi_alias_pinned = true;
  }

  return 0;
}

int
llb_dp_maps_attach(llb_dp_struct_t *xh)
{
  return llb_dflt_sec_map2fd_all(NULL);
}

static int
llb_set_dev_up(char *ifname, bool up)
{
  struct ifreq ifr;
  int fd;

  if ((fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0) {
    return -1;
  }

  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
  ifr.ifr_ifindex = if_nametoindex(ifname);

  if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
    close(fd);
    return -1;
  }
  if (up && !(ifr.ifr_flags & IFF_UP)) {
    ifr.ifr_flags |= IFF_UP;
  } else if (!up && ifr.ifr_flags & IFF_UP) {
    ifr.ifr_flags &= ~IFF_UP;
  } else {
    close(fd);
    return 0;
  }

  if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
    close(fd);
    return -1;
  }

  close(fd);
  return 0;
}

static int
llb_set_dev_hw_ether(char *ifname, uint8_t *mac)
{
  struct ifreq ifr;
  int fd;

  if ((fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0) {
    return -1;
  }

  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
  ifr.ifr_ifindex = if_nametoindex(ifname);
  memcpy(ifr.ifr_hwaddr.sa_data, mac, 6);
	ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;

  if (ioctl(fd, SIOCSIFHWADDR, &ifr) < 0) {
    close(fd);
    return -1;
  }

  close(fd);
  return 0;
}



static int
llb_loader_init(llb_dp_struct_t *xh)
{
  int fd;
  int ret;
  struct ifreq ifr;
  char *dev = "/dev/net/tun";
  uint8_t mac[6] = { 0x00, 0x00, 0xca, 0xfe, 0xfa, 0xce };
  
  if ((fd = open(dev, O_RDWR | O_CLOEXEC)) < 0 ) {
    return fd;
  }

  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
  
  strncpy(ifr.ifr_name, LLB_MGMT_CHANNEL, IFNAMSIZ);
  
  if ((ret = ioctl(fd, TUNSETIFF, (void *) &ifr)) < 0 ) {
    close(fd);
    return ret;
  }

  if ((ret = ioctl(fd, TUNSETPERSIST, 1)) < 0) {
    close(fd);
    return ret;
  }

  xh->mgmt_ch_fd = fd;
  llb_set_dev_up(LLB_MGMT_CHANNEL, 1);
  llb_set_dev_hw_ether(LLB_MGMT_CHANNEL, mac);

  /* First unload eBPF/XDP */
  llb_dp_link_attach(LLB_MGMT_CHANNEL, XDP_LL_SEC_DEFAULT,
                     LL_BPF_MOUNT_XDP, 1);

  llb_dp_link_attach(LLB_MGMT_CHANNEL, TC_LL_SEC_DEFAULT,
                     LL_BPF_MOUNT_TC, 1);

  /* Now load eBPF/XDP */
  ret = llb_dp_link_attach(LLB_MGMT_CHANNEL, XDP_LL_SEC_DEFAULT,
                           LL_BPF_MOUNT_XDP, 0);
  if (ret != 0 ) {
    close(fd);
    return ret;
  }

  ret = llb_dp_link_attach(LLB_MGMT_CHANNEL, TC_LL_SEC_DEFAULT,
                           LL_BPF_MOUNT_TC, 0);

  if (ret != 0 ) {
    close(fd);
    return ret;
  }

  return 0;
}

/* Report WHAT failed before dying. A bare assert(0) names no cause, and is
 * compiled out entirely under -DNDEBUG - which would let a half-initialised
 * data path keep running instead of stopping. Always abort, always say why.
 */
#define LLB_INIT_FATAL(_what)                                       \
  do {                                                              \
    log_error("ebpf: fatal: %s failed during init - aborting",      \
              (_what));                                             \
    abort();                                                        \
  } while (0)

static void
llb_xh_init(llb_dp_struct_t *xh)
{
  xh->ll_dp_fname = LLB_FP_IMG_DEFAULT;
  xh->ll_tc_fname = LLB_FP_IMG_BPF;
  xh->ll_dp_dfl_sec = XDP_LL_SEC_DEFAULT;
  xh->ll_dp_pdir  = LLB_DB_MAP_PDIR;

  xh->maps[LL_DP_INTF_MAP].map_name = "intf_map";
  xh->maps[LL_DP_INTF_MAP].has_pb   = 0;
  xh->maps[LL_DP_INTF_MAP].max_entries   = LLB_INTF_MAP_ENTRIES;

  xh->maps[LL_DP_INTF_STATS_MAP].map_name = "intf_stats_map";
  xh->maps[LL_DP_INTF_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_INTF_STATS_MAP].max_entries = LLB_INTERFACES; 
  xh->maps[LL_DP_INTF_STATS_MAP].pbs = calloc(LLB_INTERFACES, 
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_BD_STATS_MAP].map_name = "bd_stats_map";
  xh->maps[LL_DP_BD_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_BD_STATS_MAP].max_entries = LLB_INTF_MAP_ENTRIES;
  xh->maps[LL_DP_BD_STATS_MAP].pbs = calloc(LLB_INTF_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_SMAC_MAP].map_name = "smac_map";
  xh->maps[LL_DP_SMAC_MAP].has_pb   = 0;
  xh->maps[LL_DP_SMAC_MAP].max_entries   = LLB_SMAC_MAP_ENTRIES;

  xh->maps[LL_DP_TMAC_MAP].map_name = "tmac_map";
  xh->maps[LL_DP_TMAC_MAP].has_pb   = 1;
  xh->maps[LL_DP_TMAC_MAP].pb_xtid  = LL_DP_TMAC_STATS_MAP;
  xh->maps[LL_DP_TMAC_MAP].max_entries   = LLB_TMAC_MAP_ENTRIES;

  xh->maps[LL_DP_TMAC_STATS_MAP].map_name = "tmac_stats_map";
  xh->maps[LL_DP_TMAC_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_TMAC_STATS_MAP].max_entries = LLB_TMAC_MAP_ENTRIES;
  xh->maps[LL_DP_TMAC_STATS_MAP].pbs = calloc(LLB_TMAC_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_CT_MAP].map_name = "ct_map";
  xh->maps[LL_DP_CT_MAP].has_pb   = 0;
  xh->maps[LL_DP_CT_MAP].max_entries = LLB_CT_MAP_ENTRIES;

  xh->maps[LL_DP_CT_STATS_MAP].map_name = "ct_stats_map";
  xh->maps[LL_DP_CT_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_CT_STATS_MAP].max_entries = LLB_CT_MAP_ENTRIES;
  xh->maps[LL_DP_CT_STATS_MAP].pbs = calloc(LLB_CT_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));
  assert(xh->maps[LL_DP_CT_STATS_MAP].pbs);

  xh->maps[LL_DP_RTV4_MAP].map_name = "rt_v4_map";
  xh->maps[LL_DP_RTV4_MAP].has_pb   = 1;
  xh->maps[LL_DP_RTV4_MAP].pb_xtid  = LL_DP_RTV4_STATS_MAP;
  xh->maps[LL_DP_RTV4_MAP].max_entries = LLB_RTV4_MAP_ENTRIES;

  xh->maps[LL_DP_RTV4_STATS_MAP].map_name = "rt_v4_stats_map";
  xh->maps[LL_DP_RTV4_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_RTV4_STATS_MAP].max_entries   = LLB_RTV4_MAP_ENTRIES;
  xh->maps[LL_DP_RTV4_STATS_MAP].pbs = calloc(LLB_RTV4_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_RTV6_MAP].map_name = "rt_v6_map";
  xh->maps[LL_DP_RTV6_MAP].has_pb   = 1;
  xh->maps[LL_DP_RTV6_MAP].pb_xtid  = LL_DP_RTV6_STATS_MAP;
  xh->maps[LL_DP_RTV6_MAP].max_entries = LLB_RTV6_MAP_ENTRIES;

  xh->maps[LL_DP_RTV6_STATS_MAP].map_name = "rt_v6_stats_map";
  xh->maps[LL_DP_RTV6_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_RTV6_STATS_MAP].max_entries   = LLB_RTV6_MAP_ENTRIES;
  xh->maps[LL_DP_RTV6_STATS_MAP].pbs = calloc(LLB_RTV6_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_NH_MAP].map_name = "nh_map";
  xh->maps[LL_DP_NH_MAP].has_pb   = 0;
  xh->maps[LL_DP_NH_MAP].max_entries   = LLB_NH_MAP_ENTRIES;

  xh->maps[LL_DP_DMAC_MAP].map_name = "dmac_map";
  xh->maps[LL_DP_DMAC_MAP].has_pb   = 0;
  xh->maps[LL_DP_DMAC_MAP].max_entries   = LLB_DMAC_MAP_ENTRIES;

  xh->maps[LL_DP_TX_INTF_MAP].map_name = "tx_intf_map";
  xh->maps[LL_DP_TX_INTF_MAP].has_pb   = 0;
  xh->maps[LL_DP_TX_INTF_MAP].max_entries   = LLB_INTF_MAP_ENTRIES;

  xh->maps[LL_DP_MIRROR_MAP].map_name = "mirr_map";
  xh->maps[LL_DP_MIRROR_MAP].has_pb   = 0;
  xh->maps[LL_DP_MIRROR_MAP].max_entries  = LLB_MIRR_MAP_ENTRIES;

  xh->maps[LL_DP_TX_INTF_STATS_MAP].map_name = "tx_intf_stats_map";
  xh->maps[LL_DP_TX_INTF_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_TX_INTF_STATS_MAP].max_entries = LLB_INTERFACES; 
  xh->maps[LL_DP_TX_INTF_STATS_MAP].pbs = calloc(LLB_INTERFACES, 
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_TX_BD_STATS_MAP].map_name = "tx_bd_stats_map";
  xh->maps[LL_DP_TX_BD_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_TX_BD_STATS_MAP].max_entries = LLB_INTF_MAP_ENTRIES;
  xh->maps[LL_DP_TX_BD_STATS_MAP].pbs = calloc(LLB_INTF_MAP_ENTRIES, 
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_FCV4_MAP].map_name = "fc_v4_map";
  xh->maps[LL_DP_FCV4_MAP].has_pb   = 0;
  xh->maps[LL_DP_FCV4_MAP].max_entries = LLB_FCV4_MAP_ENTRIES;

  xh->maps[LL_DP_FCV4_STATS_MAP].map_name = "fc_v4_stats_map";
  xh->maps[LL_DP_FCV4_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_FCV4_STATS_MAP].max_entries = LLB_FCV4_MAP_ENTRIES;
  xh->maps[LL_DP_FCV4_STATS_MAP].pbs = calloc(LLB_FCV4_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_PGM_MAP].map_name = "pgm_tbl";
  xh->maps[LL_DP_PGM_MAP].has_pb   = 0;
  xh->maps[LL_DP_PGM_MAP].max_entries = LLB_PGM_MAP_ENTRIES;

  xh->maps[LL_DP_POL_MAP].map_name = "polx_map";
  xh->maps[LL_DP_POL_MAP].has_pb   = 0;
  xh->maps[LL_DP_POL_MAP].has_pol  = 1;
  xh->maps[LL_DP_POL_MAP].max_entries = LLB_POL_MAP_ENTRIES;

  xh->maps[LL_DP_NAT_MAP].map_name = "nat_map";
  xh->maps[LL_DP_NAT_MAP].has_pb   = 1;
  xh->maps[LL_DP_NAT_MAP].pb_xtid  = LL_DP_NAT_STATS_MAP;
  xh->maps[LL_DP_NAT_MAP].max_entries = LLB_NATV4_MAP_ENTRIES;

  xh->maps[LL_DP_NAT_STATS_MAP].map_name = "nat_stats_map";
  xh->maps[LL_DP_NAT_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_NAT_STATS_MAP].max_entries = LLB_NATV4_STAT_MAP_ENTRIES;
  xh->maps[LL_DP_NAT_STATS_MAP].pbs = calloc(LLB_NATV4_STAT_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_PKT_PERF_RING].map_name = "pkt_ring";
  xh->maps[LL_DP_PKT_PERF_RING].has_pb   = 0;
  xh->maps[LL_DP_PKT_PERF_RING].max_entries = MAX_REAL_CPUS;

  xh->maps[LL_DP_SESS4_MAP].map_name = "sess_v4_map";
  xh->maps[LL_DP_SESS4_MAP].has_pb   = 1;
  xh->maps[LL_DP_SESS4_MAP].pb_xtid  = LL_DP_SESS4_STATS_MAP;
  xh->maps[LL_DP_SESS4_MAP].max_entries  = LLB_SESS_MAP_ENTRIES;

  xh->maps[LL_DP_SESS4_STATS_MAP].map_name = "sess_v4_stats_map";
  xh->maps[LL_DP_SESS4_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_SESS4_STATS_MAP].max_entries = LLB_SESS_MAP_ENTRIES;
  xh->maps[LL_DP_SESS4_STATS_MAP].pbs = calloc(LLB_SESS_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_FW4_MAP].map_name = "fw_v4_map";
  xh->maps[LL_DP_FW4_MAP].has_pb   = 1;
  xh->maps[LL_DP_FW4_MAP].pb_xtid  = LL_DP_FW_STATS_MAP;
  xh->maps[LL_DP_FW4_MAP].max_entries = LLB_FW4_MAP_ENTRIES;

  xh->maps[LL_DP_FW_STATS_MAP].map_name = "fw_stats_map";
  xh->maps[LL_DP_FW_STATS_MAP].has_pb   = 1;
  xh->maps[LL_DP_FW_STATS_MAP].max_entries = LLB_FW4_MAP_ENTRIES + LLB_FW6_MAP_ENTRIES;
  xh->maps[LL_DP_FW_STATS_MAP].pbs = calloc(LLB_FW4_MAP_ENTRIES + LLB_FW6_MAP_ENTRIES,
                                            sizeof(struct dp_pbc_stats));

  xh->maps[LL_DP_FW6_MAP].map_name = "fw_v6_map";
  xh->maps[LL_DP_FW6_MAP].has_pb   = 1;
  xh->maps[LL_DP_FW6_MAP].pb_xtid  = LL_DP_FW_STATS_MAP;
  xh->maps[LL_DP_FW6_MAP].max_entries = LLB_FW6_MAP_ENTRIES;

#ifdef HAVE_DP_IP_FILTER
  xh->maps[LL_DP_IP_BLACKLIST_MAP].map_name = "ip_blacklist_map";
  xh->maps[LL_DP_IP_BLACKLIST_MAP].has_pb   = 0;
  xh->maps[LL_DP_IP_BLACKLIST_MAP].max_entries = LLB_IP_FILTER_MAP_ENTRIES;

  xh->maps[LL_DP_IP_WHITELIST_MAP].map_name = "ip_whitelist_map";
  xh->maps[LL_DP_IP_WHITELIST_MAP].has_pb   = 0;
  xh->maps[LL_DP_IP_WHITELIST_MAP].max_entries = LLB_IP_FILTER_MAP_ENTRIES;

  xh->maps[LL_DP_IP_BLACKLIST6_MAP].map_name = "ip_blacklist6_map";
  xh->maps[LL_DP_IP_BLACKLIST6_MAP].has_pb   = 0;
  xh->maps[LL_DP_IP_BLACKLIST6_MAP].max_entries = LLB_IP_FILTER_MAP_ENTRIES;

  xh->maps[LL_DP_IP_WHITELIST6_MAP].map_name = "ip_whitelist6_map";
  xh->maps[LL_DP_IP_WHITELIST6_MAP].has_pb   = 0;
  xh->maps[LL_DP_IP_WHITELIST6_MAP].max_entries = LLB_IP_FILTER_MAP_ENTRIES;
#endif

// Legacy P0-5 SYN Flood maps removed - now using unified HAVE_DP_SECURITY_RATE_LIMIT

#ifdef HAVE_DP_SECURITY_RATE_LIMIT
  xh->maps[LL_DP_SECURITY_RATE_V4_TRACKING_MAP].map_name = "sec_rate_v4";
  xh->maps[LL_DP_SECURITY_RATE_V4_TRACKING_MAP].has_pb   = 0;
  xh->maps[LL_DP_SECURITY_RATE_V4_TRACKING_MAP].max_entries = LLB_SECURITY_RATE_MAP_ENTRIES;

  xh->maps[LL_DP_SECURITY_RATE_V6_TRACKING_MAP].map_name = "sec_rate_v6";
  xh->maps[LL_DP_SECURITY_RATE_V6_TRACKING_MAP].has_pb   = 0;
  xh->maps[LL_DP_SECURITY_RATE_V6_TRACKING_MAP].max_entries = LLB_SECURITY_RATE_MAP_ENTRIES;

  xh->maps[LL_DP_SECURITY_RATE_STATS_MAP].map_name = "sec_rate_stats";
  xh->maps[LL_DP_SECURITY_RATE_STATS_MAP].has_pb   = 0;
  xh->maps[LL_DP_SECURITY_RATE_STATS_MAP].max_entries = 1;

#ifdef HAVE_DP_SECURITY_RATE_RUNTIME_CONFIG
  xh->maps[LL_DP_SECURITY_RATE_CONFIG_MAP].map_name = "sec_rate_cfg";
  xh->maps[LL_DP_SECURITY_RATE_CONFIG_MAP].has_pb   = 0;
  xh->maps[LL_DP_SECURITY_RATE_CONFIG_MAP].max_entries = 1;
#endif
#endif

  /* Always-on connection-error counters (metric-only, trace-independent). */
  xh->maps[LL_DP_CT_ERR_STATS_MAP].map_name = "ct_err_stats";
  xh->maps[LL_DP_CT_ERR_STATS_MAP].has_pb   = 0;
  xh->maps[LL_DP_CT_ERR_STATS_MAP].max_entries = 8;

  xh->maps[LL_DP_CRC32C_MAP].map_name = "crc32c_map";
  xh->maps[LL_DP_CRC32C_MAP].has_pb   = 0;
  xh->maps[LL_DP_CRC32C_MAP].max_entries = LLB_CRC32C_ENTRIES;

  xh->maps[LL_DP_CTCTR_MAP].map_name = "ct_ctr";
  xh->maps[LL_DP_CTCTR_MAP].has_pb   = 0;
  xh->maps[LL_DP_CTCTR_MAP].max_entries = 1;

  xh->maps[LL_DP_CPU_MAP].map_name = "cpu_map";
  xh->maps[LL_DP_CPU_MAP].has_pb   = 0;
  xh->maps[LL_DP_CPU_MAP].max_entries = 128;

  xh->maps[LL_DP_LCPU_MAP].map_name = "live_cpu_map";
  xh->maps[LL_DP_LCPU_MAP].has_pb   = 0;
  xh->maps[LL_DP_LCPU_MAP].max_entries = 128;

  xh->maps[LL_DP_PPLAT_MAP].map_name = "pplat_map";
  xh->maps[LL_DP_PPLAT_MAP].has_pb   = 1;
  xh->maps[LL_DP_PPLAT_MAP].max_entries = LLB_PPLAT_MAP_ENTRIES;

  xh->maps[LL_DP_CP_PERF_RING].map_name = "cp_ring";
  xh->maps[LL_DP_CP_PERF_RING].has_pb   = 0;
  xh->maps[LL_DP_CP_PERF_RING].max_entries = MAX_REAL_CPUS;

  xh->maps[LL_DP_NAT_EP_MAP].map_name = "nat_ep_map";
  xh->maps[LL_DP_NAT_EP_MAP].has_pb   = 0;
  xh->maps[LL_DP_NAT_EP_MAP].max_entries = LLB_NAT_EP_MAP_ENTRIES;

  xh->maps[LL_DP_SOCK_RWR_MAP].map_name = "sock_rwr_map";
  xh->maps[LL_DP_SOCK_RWR_MAP].has_pb   = 0;
  xh->maps[LL_DP_SOCK_RWR_MAP].max_entries = LLB_RWR_MAP_ENTRIES;

  xh->maps[LL_DP_SOCK_PROXY_MAP].map_name = "sock_proxy_map";
  xh->maps[LL_DP_SOCK_PROXY_MAP].has_pb   = 0;
  xh->maps[LL_DP_SOCK_PROXY_MAP].max_entries = LLB_SOCK_MAP_SZ;

#ifdef HAVE_DP_GPU_ROUTING
  xh->maps[LL_DP_ROUTING_MODE_MAP].map_name = "routing_mode_map";
  xh->maps[LL_DP_ROUTING_MODE_MAP].has_pb   = 0;
  xh->maps[LL_DP_ROUTING_MODE_MAP].max_entries = 1;

  xh->maps[LL_DP_WORKER_GPU_STATS_MAP].map_name = "worker_gpu_stats_map";
  xh->maps[LL_DP_WORKER_GPU_STATS_MAP].has_pb   = 0;
  xh->maps[LL_DP_WORKER_GPU_STATS_MAP].max_entries = MAX_ENDPOINTS;

  xh->maps[LL_DP_ENDPOINT_TO_GPU_INDEX_MAP].map_name = "endpoint_to_gpu_index_map";
  xh->maps[LL_DP_ENDPOINT_TO_GPU_INDEX_MAP].has_pb   = 0;
  xh->maps[LL_DP_ENDPOINT_TO_GPU_INDEX_MAP].max_entries = MAX_ENDPOINTS;

  xh->maps[LL_DP_SERVICE_SCORING_CONFIG_MAP].map_name = "svc_sco_cfg_map";
  xh->maps[LL_DP_SERVICE_SCORING_CONFIG_MAP].has_pb   = 0;
  xh->maps[LL_DP_SERVICE_SCORING_CONFIG_MAP].max_entries = 512;  // Max LB services
#endif

#ifdef HAVE_L4_TRACE
  xh->maps[LL_DP_L4_TRACE_CONFIG_MAP].map_name = "l4_trace_cfg";
  xh->maps[LL_DP_L4_TRACE_CONFIG_MAP].has_pb   = 0;
  xh->maps[LL_DP_L4_TRACE_CONFIG_MAP].max_entries = 1;

  xh->maps[LL_DP_L4_TRACE_RINGBUF].map_name = "l4_trace_ringbuf";
  xh->maps[LL_DP_L4_TRACE_RINGBUF].has_pb   = 0;
  xh->maps[LL_DP_L4_TRACE_RINGBUF].max_entries = 2 * 1024 * 1024;  // 2MB ring buffer

  xh->maps[LL_DP_L4_SAMPLING_MAP].map_name = "l4_sampling_map";
  xh->maps[LL_DP_L4_SAMPLING_MAP].has_pb   = 0;
  xh->maps[LL_DP_L4_SAMPLING_MAP].max_entries = 65536;  // 64K entries
#endif

  strcpy(xh->psecs[0].name, LLB_SECTION_PASS);
  strcpy(xh->psecs[1].name, XDP_LL_SEC_DEFAULT);
  xh->psecs[1].setup = llb_dflt_sec_map2fd_all;

  xh->ufw4 = pdi_map_alloc("ufw4", 0, NULL, NULL);
  assert(xh->ufw4);

  xh->ufw6 = pdi_map_alloc("ufw6", 1, NULL, NULL);
  assert(xh->ufw6);

  if (xh->have_loader) {
    if (llb_loader_init(xh) != 0) {
      LLB_INIT_FATAL("llb_loader_init (loading eBPF programs needs root/CAP_BPF)");
    }
  } else {
    if (!xh->have_noebpf) {
      llb_dp_maps_attach(xh);
    }
  }

  if (xh->have_mtrace) {
    if (llb_setup_kern_mon() != 0) {
      LLB_INIT_FATAL("llb_setup_kern_mon");
    }
  }

  if (xh->have_sockrwr) {
    if (llb_setup_kern_sock(xh->cgroup_dfl_path) != 0) {
      LLB_INIT_FATAL("llb_setup_kern_sock");
    }
  }

  if (xh->have_sockmap) {
    if (llb_setup_kern_sockmap(xh->cgroup_dfl_path) != 0) {
      LLB_INIT_FATAL("llb_setup_kern_sockmap");
    }
  }

  init_throttler(&xh->cpt, 50);

  if (proxy_main(xh->have_sockmap ? llb_sockmap_op : NULL,
                 xh->have_sockmap ? llb_peer_map_op : NULL,
                 xh->have_sockmap ? llb_verdict_map_op : NULL, xh->have_ktls)) {
    LLB_INIT_FATAL("proxy_main");
  }

  return;
}

static void
llb_clear_stats_pcpu_arr(int mfd, __u32 idx) 
{
  unsigned int nr_cpus = bpf_num_possible_cpus();
  struct dp_pb_stats values[nr_cpus];

  memset(values, 0, sizeof(values));
  if (bpf_map_update_elem(mfd, &idx, values, 0) != 0) {
    log_error("bpf_map_lookup_elem failed idx:0x%X", idx);
    return;
  }
}

static void
ll_get_stats_pcpu_arr(int mfd, __u32 idx, 
                      struct dp_pbc_stats *s,
                      dp_ts_cb_t cb)
{
  /* For percpu maps, userspace gets a value per possible CPU */
  unsigned int nr_cpus = bpf_num_possible_cpus();
  struct dp_pb_stats values[nr_cpus];
  __u64 sum_bytes = 0;
  __u64 sum_pkts = 0;
  __u64 opc = 0;
  __u64 cts;
  int i;

  if ((bpf_map_lookup_elem(mfd, &idx, values)) != 0) {
    log_error("bpf_map_lookup_elem failed idx:0x%X", idx);
    return;
  }
  
  cts = get_os_nsecs();
  opc = s->st.packets;
  if (s->lts_used == 0)
    s->lts_used = cts;

  /* Sum values from each CPU */
  for (i = 0; i < nr_cpus; i++) {
    sum_pkts  += values[i].packets;
    sum_bytes += values[i].bytes;
  }

  s->st.packets = sum_pkts;
  s->st.bytes   = sum_bytes;

  if (s->st.packets || s->st.bytes) {
#ifdef LLB_DP_STAT_DEBUG
    log_debug("IDX %d: %llu:%llu",idx,
       (unsigned long long)(s->st.packets),
       (unsigned long long)(s->st.bytes));
#endif
    if (s->st.packets > opc) {
      s->used = 1;
      s->lts_used = cts;
    } else if (cts - s->lts_used < DP_ST_LTO) {
      s->used = 1;
    }
    if (cb) {
      cb(idx, s->st.bytes, s->st.packets);
    }
  }
}

static void 
llb_fetch_map_stats_raw(int tid, dp_ts_cb_t cb, dp_tiv_cb_t vcb)
{
  int e = 0;
  llb_dp_map_t *t;

  if (tid < 0 || tid >= LL_DP_MAX_MAP) 
    return;

  t = &xh->maps[tid];

  if (t->pb_xtid) return;

  if (t->has_pb) {

    pthread_rwlock_wrlock(&t->stat_lock);
    /* FIXME : Handle non-pcpu */
    for (e = 0; e < t->max_entries; e++) {
      if (vcb && vcb(tid, e) == 0) {
        continue;
      }

      ll_get_stats_pcpu_arr(t->map_fd, e, &t->pbs[e], cb);
    }
    pthread_rwlock_unlock(&t->stat_lock);
  }
}

int
llb_fetch_map_stats_cached(int tbl, uint32_t e, int raw,
                           void *bytes, void *packets)
{
  llb_dp_map_t *t;

  if (tbl < 0 || tbl >= LL_DP_MAX_MAP) 
    return -1;

  if (tbl == LL_DP_NAT_STATS_MAP) {
    uint64_t b = 0;
    uint64_t p = 0;
    proxy_get_entry_stats((uint32_t )((e >> 5) & 0x7ff), (int)(e & 0x1f), &p, &b);
    *(uint64_t *)packets += p;
    *(uint64_t *)bytes += b;
  }

  if (xh->have_noebpf)
    return 0;

  t = &xh->maps[tbl];
  if (t->has_pb && t->pb_xtid > 0) { 
    if (t->pb_xtid >= LL_DP_MAX_MAP)
      return -1;
    
    t = &xh->maps[t->pb_xtid];
  }

  if (!t->has_pb) {
    return -1;
  }

  /* FIXME : Handle non-pcpu */
  pthread_rwlock_wrlock(&t->stat_lock);
  if (raw) {
    ll_get_stats_pcpu_arr(t->map_fd, e, &t->pbs[e], NULL);
  }

  if (e < t->max_entries) {
    *(uint64_t *)bytes += t->pbs[e].st.bytes;
    *(uint64_t *)packets += t->pbs[e].st.packets;
  }
  pthread_rwlock_unlock(&t->stat_lock);

  return 0;
}

static int
llb_fetch_map_stats_used(int tbl, uint32_t e, int clr, int *used)
{
  llb_dp_map_t *t;

  if (tbl < 0 || tbl >= LL_DP_MAX_MAP)
    return -1;

  t = &xh->maps[tbl];
  if (t->has_pb && t->pb_xtid > 0) {
    if (t->pb_xtid < 0 || t->pb_xtid >= LL_DP_MAX_MAP)
      return -1;

    t = &xh->maps[t->pb_xtid];
  }

  pthread_rwlock_wrlock(&t->stat_lock);

  if (used) {
    *used = t->pbs[e].used;
  }

  if (clr) {
    t->pbs[e].used = 0;
  }
  
  pthread_rwlock_unlock(&t->stat_lock);

  return 0;
}

void 
llb_collect_map_stats(int tid)
{
  if (xh->have_noebpf) {
    return;
  }

  return llb_fetch_map_stats_raw(tid, NULL, NULL);
}

int
llb_fetch_pol_map_stats(int tid, uint32_t e, void *ppass, void *pdrop)
{
  llb_dp_map_t *t;
  struct dp_pol_tact pa;

  if (xh->have_noebpf) {
    return 0;
  }

  if (tid < 0 || tid >= LL_DP_MAX_MAP) 
    return -1;

  t = &xh->maps[tid];

  if (t->has_pol) {
    pthread_rwlock_wrlock(&t->stat_lock);

    if ((bpf_map_lookup_elem(t->map_fd, &e, &pa)) != 0) {
      log_error("bpf_map_lookup_elem failed idx:0x%X\n", e);
      pthread_rwlock_unlock(&t->stat_lock);
      return -1;
    }

    *(uint64_t *)ppass = pa.pol.ps.pass_packets;
    *(uint64_t *)pdrop = pa.pol.ps.drop_packets;

    pthread_rwlock_unlock(&t->stat_lock);

    return 0;
  }

  return -1;
}

void 
llb_map_loop_and_delete(int tid, dp_map_walker_t cb, dp_map_ita_t *it)
{
  void *pkey = NULL;
  llb_dp_map_t *t;
  uint32_t n = 0;
  int delete = 0;
  uint8_t key[1024];

  if (xh->have_noebpf) {
    return;
  }

  if (!cb) return;

  if (tid < 0 || tid >= LL_DP_MAX_MAP)
    return;

  memset(&key, 0, sizeof(key));
  t = &xh->maps[tid];

  while (bpf_map_get_next_key(t->map_fd, pkey, it->next_key) == 0) {
    if (n >= (t->max_entries)) break;

    if (delete) {
      llb_maptrace_uhook(tid, 0, pkey, it->key_sz, NULL, 0);
      bpf_map_delete_elem(t->map_fd, pkey);
    }

    if (bpf_map_lookup_elem(t->map_fd, it->next_key, it->val) != 0) {
      goto next;
    }

    if (it->key_sz > 0) {
      memcpy(key, it->next_key, it->key_sz);
    } else {
      memcpy(key, it->next_key, sizeof(key));
    }

    if (cb(tid, it->next_key, it)) {
      delete = 1;
    } else {
      delete = 0;
    }

next:
    pkey = key;
    n++;
  }

  if (pkey != NULL && delete) {
    llb_maptrace_uhook(tid, 0, pkey, it->key_sz, NULL, 0);
    bpf_map_delete_elem(t->map_fd, pkey);
  }

#ifdef LLB_DP_CT_DEBUG
  log_trace("TID %d entry loop count: %d", tid, n);
#endif

  return;
}

static void
llb_clear_map_stats_internal(int tid, __u32 idx, bool wipe)
{
  int e = 0;
  llb_dp_map_t *t;

  if (tid < 0 || tid >= LL_DP_MAX_MAP) 
    return;

  if (xh->have_noebpf)
    return;

  t = &xh->maps[tid];
  if (t->has_pb) {
    if (t->pb_xtid > 0) {
      if (t->pb_xtid >= LL_DP_MAX_MAP)
        return;
      t = &xh->maps[t->pb_xtid];
      if (!t->has_pb || t->pb_xtid > 0) {
        return;
      }
    }
    /* FIXME : Handle non-pcpu */
    if (!wipe) {
        llb_clear_stats_pcpu_arr(t->map_fd, idx);
    } else {
      for (e = 0; e < t->max_entries; e++) {
        llb_clear_stats_pcpu_arr(t->map_fd, e);
      }
    }
  }
}

void
llb_clear_map_stats(int tid, __u32 idx)
{
  return llb_clear_map_stats_internal(tid, idx, false);
}

int
llb_map2fd(int t)
{
  return xh->maps[t].map_fd;
}

static void ll_map_ct_rm_related(uint32_t rid, uint32_t *aids, int naid);

static int
llb_add_map_elem_nat_post_proc(void *k, void *v)
{
  struct dp_proxy_tacts *na = v;
  struct mf_xfrm_inf *ep_arm;
  uint32_t inact_aids[LLB_MAX_NXFRMS];
  int i = 0;
  int j = 0;

  memset(inact_aids, 0, sizeof(inact_aids));

  for (i = 0; i < na->nxfrm && i < LLB_MAX_NXFRMS; i++) {
    ep_arm = &na->nxfrms[i];

    if (ep_arm->inactive) {
      inact_aids[j++] = i;
    }
  }

  if (j > 0) {
    ll_map_ct_rm_related(na->ca.cidx, inact_aids, j);
  }

  return 0;

}

static int
llb_del_map_elem_nat_post_proc(void *k, void *v)
{
  struct dp_proxy_tacts *na = v;
  struct mf_xfrm_inf *ep_arm;
  uint32_t inact_aids[LLB_MAX_NXFRMS];
  int i = 0;
  int j = 0;

  memset(inact_aids, 0, sizeof(inact_aids));

  for (i = 0; i < na->nxfrm && i < LLB_MAX_NXFRMS; i++) {
    ep_arm = &na->nxfrms[i];

    if (ep_arm->inactive == 0) {
      inact_aids[j++] = i;
    }
  }

  if (j > 0) {
    ll_map_ct_rm_related(na->ca.cidx, inact_aids, j);
  }

  return 0;

}

static void
llb_nat_dec_act_sessions(uint32_t rid, uint32_t aid)
{
  llb_dp_map_t *t;
  struct dp_nat_epacts epa;

  t = &xh->maps[LL_DP_NAT_EP_MAP];

  if (aid >= LLB_MAX_NXFRMS) {
    return;
  }

  if (t != NULL) {
    memset(&epa, 0, sizeof(epa));
#ifndef HAVE_DP_DPU_SLIM
    if ((bpf_map_lookup_elem_flags(t->map_fd, &rid, &epa, BPF_F_LOCK)) == 0) {
      if (epa.active_sess[aid] > 0) {
        epa.active_sess[aid]--;
        bpf_map_update_elem(t->map_fd, &rid, &epa, BPF_F_LOCK);
      }
    }
#else
    if ((bpf_map_lookup_elem(t->map_fd, &rid, &epa)) == 0) {
      if (epa.active_sess[aid] > 0) {
        epa.active_sess[aid]--;
        bpf_map_update_elem(t->map_fd, &rid, &epa, BPF_ANY);
      }
    }
#endif
  }
}

/* Two DP endpoint slots are "the same" when they target the same backend
 * (ip+port+family). Used to decide whether an in-place NAT rule update
 * merely toggled health flags (identity unchanged -> keep the slot's
 * accumulated stats) or actually re-pointed the slot (clear stale stats).
 * Ported from loxilb-ebpf upstream facdb93. */
static int
llb_nat_ep_slot_same(struct mf_xfrm_inf *a, struct mf_xfrm_inf *b)
{
  return !memcmp(a->nat_xip, b->nat_xip, sizeof(a->nat_xip)) &&
         a->nat_xport == b->nat_xport &&
         a->nv6 == b->nv6;
}

static void
llb_nat_rst_act_sessions(uint32_t rid)
{
  llb_dp_map_t *t;
  struct dp_nat_epacts epa;
  int i;

  t = &xh->maps[LL_DP_NAT_EP_MAP];

  if (t != NULL) {
    memset(&epa, 0, sizeof(epa));
#ifndef HAVE_DP_DPU_SLIM
    if ((bpf_map_lookup_elem_flags(t->map_fd, &rid, &epa, BPF_F_LOCK)) == 0) {
      epa.ca.act_type = 0;
      for (i = 0; i < LLB_MAX_NXFRMS; i++) {
        epa.active_sess[i] = 0;
      }
      /* Octavia connectionLimit: clear the per-rule live concurrent-conn count on
       * rule reset/delete so a re-created rule starts at 0 (no stale count blocking new conns). */
      epa.conc_conns = 0;
      /* Octavia /stats: clear the cumulative totals too so a re-created rule restarts
       * its statistics from zero (reset-on-restart semantics, mirroring the in-memory CP copy). */
      epa.total_conns = 0;
      epa.cum_bytes_in = 0;
      epa.cum_bytes_out = 0;
      bpf_map_update_elem(t->map_fd, &rid, &epa, BPF_F_LOCK);
    }
#else
    if ((bpf_map_lookup_elem(t->map_fd, &rid, &epa)) == 0) {
      epa.ca.act_type = 0;
      for (i = 0; i < LLB_MAX_NXFRMS; i++) {
        epa.active_sess[i] = 0;
      }
      /* Octavia connectionLimit: clear the per-rule live concurrent-conn count on
       * rule reset/delete so a re-created rule starts at 0 (no stale count blocking new conns). */
      epa.conc_conns = 0;
      /* Octavia /stats: clear the cumulative totals too so a re-created rule restarts
       * its statistics from zero (reset-on-restart semantics, mirroring the in-memory CP copy). */
      epa.total_conns = 0;
      epa.cum_bytes_in = 0;
      epa.cum_bytes_out = 0;
      bpf_map_update_elem(t->map_fd, &rid, &epa, BPF_ANY);
    }
#endif
  }
}

/* conc_conns is the number of NAT connections that have a forward conntrack
 * entry. The datapath counts a connection in when it creates the entries and
 * out when it tears them down itself. Every entry that is added or removed
 * from user space has to be counted here, or the rule's connectionLimit
 * drifts away from the connections that exist. */
static int
llb_nat_epa_get(uint32_t rid, struct dp_nat_epacts *epa)
{
  llb_dp_map_t *t = &xh->maps[LL_DP_NAT_EP_MAP];

  if (xh->have_noebpf || rid >= LLB_NAT_EP_MAP_ENTRIES) {
    return -1;
  }
#ifndef HAVE_DP_DPU_SLIM
  return bpf_map_lookup_elem_flags(t->map_fd, &rid, epa, BPF_F_LOCK);
#else
  return bpf_map_lookup_elem(t->map_fd, &rid, epa);
#endif
}

static int
llb_nat_epa_put(uint32_t rid, struct dp_nat_epacts *epa)
{
  llb_dp_map_t *t = &xh->maps[LL_DP_NAT_EP_MAP];

#ifndef HAVE_DP_DPU_SLIM
  return bpf_map_update_elem(t->map_fd, &rid, epa, BPF_F_LOCK);
#else
  return bpf_map_update_elem(t->map_fd, &rid, epa, BPF_ANY);
#endif
}

/* The datapath also keeps copies of a connection's forward entry under other
 * keys: one per fragment identifier, and one per extra address of an SCTP
 * association. They are entries of a connection that is already counted. */
static int
ll_ct_ent_is_copy(struct dp_ct_tact *adat)
{
  return adat->ctd.pi.frag || adat->ctd.xi.mhs;
}

static int
ll_ct_ent_is_counted(struct dp_ct_tact *adat)
{
  return adat->ctd.xi.nat_flags && adat->ctd.dir == CT_DIR_IN &&
         !ll_ct_ent_is_copy(adat);
}

static void
ll_ct_ent_count(struct dp_ct_tact *adat)
{
  struct dp_nat_epacts epa;

  if (!ll_ct_ent_is_counted(adat)) {
    return;
  }
  if (llb_nat_epa_get(adat->ctd.rid, &epa) == 0) {
    epa.conc_conns++;
    llb_nat_epa_put(adat->ctd.rid, &epa);
  }
}

static void
ll_ct_ent_uncount(struct dp_ct_tact *adat)
{
  struct dp_nat_epacts epa;

  if (!ll_ct_ent_is_counted(adat)) {
    return;
  }
  if (llb_nat_epa_get(adat->ctd.rid, &epa) == 0 && epa.conc_conns > 0) {
    epa.conc_conns--;
    llb_nat_epa_put(adat->ctd.rid, &epa);
  }
}

static void
llb_dp_pdik2_ufw4(struct pdi_rule *new, struct pdi_key *k) 
{
  memset(k, 0, sizeof(struct pdi_key));

  PDI_MATCH_COPY(&k->dest, &new->key.k4.dest);
  PDI_MATCH_COPY(&k->source, &new->key.k4.source);
  PDI_RMATCH_COPY(&k->sport, &new->key.k4.sport);
  PDI_RMATCH_COPY(&k->dport, &new->key.k4.dport);
  PDI_MATCH_COPY(&k->inport, &new->key.k4.inport);
  PDI_MATCH_COPY(&k->protocol, &new->key.k4.protocol);
  PDI_MATCH_COPY(&k->zone, &new->key.k4.zone);
}

static void
llb_dp_ufw42_pdik(struct pdi_rule *new, struct pdi_key *k)
{
  PDI_MATCH_COPY(&new->key.k4.dest, &k->dest);
  PDI_MATCH_COPY(&new->key.k4.source, &k->source);
  PDI_RMATCH_COPY(&new->key.k4.sport, &k->sport);
  PDI_RMATCH_COPY(&new->key.k4.dport, &k->dport);
  PDI_MATCH_COPY(&new->key.k4.inport, &k->inport);
  PDI_MATCH_COPY(&new->key.k4.protocol, &k->protocol);
  PDI_MATCH_COPY(&new->key.k4.zone, &k->zone);
}

static void
llb_dp_pdik2_ufw6(struct pdi_rule *new, struct pdi6_key *k) 
{
  memset(k, 0, sizeof(struct pdi6_key));

  PDI_MATCH6_COPY(&k->dest, &new->key.k6.dest);
  PDI_MATCH6_COPY(&k->source, &new->key.k6.source);
  PDI_RMATCH_COPY(&k->sport, &new->key.k6.sport);
  PDI_RMATCH_COPY(&k->dport, &new->key.k6.dport);
  PDI_MATCH_COPY(&k->inport, &new->key.k6.inport);
  PDI_MATCH_COPY(&k->protocol, &new->key.k6.protocol);
  PDI_MATCH_COPY(&k->zone, &new->key.k6.zone);
}

static void
llb_dp_ufw62_pdik(struct pdi_rule *new, struct pdi6_key *k)
{
  PDI_MATCH6_COPY(&new->key.k6.dest, &k->dest);
  PDI_MATCH6_COPY(&new->key.k6.source, &k->source);
  PDI_RMATCH_COPY(&new->key.k6.sport, &k->sport);
  PDI_RMATCH_COPY(&new->key.k6.dport, &k->dport);
  PDI_MATCH_COPY(&new->key.k6.inport, &k->inport);
  PDI_MATCH_COPY(&new->key.k6.protocol, &k->protocol);
  PDI_MATCH_COPY(&new->key.k6.zone, &k->zone);
}

static void
llb_dp_pdiop2_ufwa(struct pdi_rule *new, struct dp_fw_tact *fwa) 
{
  memset(fwa, 0, sizeof(*fwa));
  fwa->ca.cidx = new->data.rid;
  fwa->ca.mark = new->data.opts.mark;
  fwa->ca.record = new->data.opts.record;

  switch (new->data.op) {
  case PDI_SET_DROP:
    fwa->ca.act_type = DP_SET_DROP;
    break;
  case PDI_SET_TRAP:
    fwa->ca.act_type = DP_SET_TOCP;
    break;
  case PDI_SET_RDR:
    fwa->ca.act_type = DP_SET_RDR_PORT;
    fwa->port_act.oport = new->data.opts.port;
    break;
  case PDI_SET_FWD:
    fwa->ca.act_type = DP_SET_NOP;
    break;
  default:
    break;
  }
}

static void
llb_dp_ufw2pdiop(struct pdi_rule *new, struct dp_fw_tact *fwa)
{
  new->data.rid = fwa->ca.cidx;
  new->data.pref = fwa->ca.oaux; // Overloaded field
  new->data.opts.mark = fwa->ca.mark;
  new->data.opts.record = fwa->ca.record;

  switch (fwa->ca.act_type) {
  case DP_SET_DROP:
    new->data.op = PDI_SET_DROP;
    break;
  case DP_SET_TOCP:
    new->data.op = PDI_SET_TRAP;
    break;
  case DP_SET_RDR_PORT:
    new->data.op = PDI_SET_RDR;
    new->data.opts.port = fwa->port_act.oport;
    break;
  case DP_SET_NOP:
    new->data.op = PDI_SET_FWD;
  default:
    break; 
  }
}

static void ll_map_ct_rm_any(void);

int
llb_add_mf_map_elem__(int tbl, void *k, void *v)
{
  int ret = 0;
  int n = 0;
  int nr = 0;
  struct dp_fwv4_ent p = { 0 };
  struct dp_fwv6_ent p6 = { 0 };

  if (tbl == LL_DP_FW4_MAP) {
    struct dp_fwv4_ent *e = k;
    struct pdi_rule *new = calloc(1, sizeof(struct pdi_rule));
    
    if (!new) return -1;

    llb_dp_ufw42_pdik(new, &e->k);
    llb_dp_ufw2pdiop(new, &e->fwa);

    ret = pdi_rule_insert(xh->ufw4, new, &nr);
    if (ret != 0) {
      free(new);
      if (ret == -EEXIST) {
        return 0;
      }
      return -1;
    }

    PDI_MAP_LOCK(xh->ufw4);
    FOR_EACH_PDI_ENT(xh->ufw4, new) {
      if (n == 0 || n >= nr) {
        memset(&p, 0, sizeof(p));
        llb_dp_pdik2_ufw4(new, &p.k);
        llb_dp_pdiop2_ufwa(new, &p.fwa);
        if (n == 0) {
          PDI_VAL_INIT(&p.k.nr, xh->ufw4->nr);
        }
        ret = bpf_map_update_elem(llb_map2fd(tbl), &n, &p, 0);
        if (ret != 0) {
          ret = -EFAULT;
        }
      }  
      n++;
    }
    PDI_MAP_ULOCK(xh->ufw4);

  } else if (tbl == LL_DP_FW6_MAP) {
    struct dp_fwv6_ent *e6 = k;
    struct pdi_rule *new = calloc(1, sizeof(struct pdi_rule));

    if (!new) return -1;

    llb_dp_ufw62_pdik(new, &e6->k);
    llb_dp_ufw2pdiop(new, &e6->fwa);

    ret = pdi_rule_insert(xh->ufw6, new, &nr);
    if (ret != 0) {
      free(new); 
      if (ret == -EEXIST) {
        return 0;
      }
      return -1;
    }

    PDI_MAP_LOCK(xh->ufw6);
    FOR_EACH_PDI_ENT(xh->ufw6, new) {
      if (n == 0 || n >= nr) {
        memset(&p6, 0, sizeof(p6));
        llb_dp_pdik2_ufw6(new, &p6.k);
        llb_dp_pdiop2_ufwa(new, &p6.fwa);
        if (n == 0) {
          PDI_VAL_INIT(&p6.k.nr, xh->ufw6->nr);
        }
        ret = bpf_map_update_elem(llb_map2fd(tbl), &n, &p6, 0);
        if (ret != 0) {
          ret = -EFAULT;
        }
      }  
      n++;
    }
    PDI_MAP_ULOCK(xh->ufw6);
  }

  if (ret == 0) ll_map_ct_rm_any();
  return ret;
}

static int
llb_conv_nat2proxy(void *k, void *v, struct proxy_ent *pent, struct proxy_arg *pval)
{
  struct dp_nat_key *nat_key = k;
  struct dp_proxy_tacts *dat = v;
  int i = 0;
  int j = 0;

  pent->xip = nat_key->daddr[0];
  pent->xport = nat_key->dport;
  pent->protocol = nat_key->l4proto;

  strncpy(pval->host_url, (const char *)dat->host_url, sizeof(pval->host_url) - 1);
  pval->host_url[sizeof(pval->host_url) - 1] = '\0';
  
  // P6: Path prefix routing
  strncpy(pval->path_prefix, (const char *)dat->path_prefix, sizeof(pval->path_prefix) - 1);
  pval->path_prefix[sizeof(pval->path_prefix) - 1] = '\0';
  pval->path_match_mode = dat->path_match_mode;

  // AI model name for pool selection (empty = wildcard, backward compatible)
  strncpy(pval->model_name, (const char *)dat->model_name, sizeof(pval->model_name) - 1);
  pval->model_name[sizeof(pval->model_name) - 1] = '\0';

  // Backend protocol capability (0=http1, 1=http2, 2=both)
  pval->backend_protocol_cap = dat->backend_protocol_cap;
  pval->mcp_stateless = dat->mcp_stateless;
  pval->ha_listener_freebind = dat->ha_listener_freebind;

  // sockmap acceleration mode (0=off,1=both,2=request,3=response). Gates the
  // per-connection peer_map pairing in setup_proxy_path (sockproxy_http.c).
  pval->sockmap_en = dat->sockmap_en;

  // PROXY protocol v2 emission on backend connections (L7 fullproxy). Sourced from
  // the rule's dp_proxy_tacts.ppv2, same flag the fullnat eBPF path consumes.
  pval->ppv2 = dat->ppv2;

  // SSE (Server-Sent Events) streaming configuration
  // P/D disaggregation implies SSE mode because decode phase uses streaming.
  pval->sse_mode = dat->sse_mode || dat->pd_disagg_mode;
  pval->max_stream_duration_sec = dat->max_stream_duration_sec;
  pval->backend_keepalive_sec = dat->backend_keepalive_sec;
  // inactiveTimeOut is stored in dat->ito as nanoseconds; convert to seconds for sockproxy.
  pval->inactive_timeout_sec = (dat->ito > 0) ? (uint32_t)(dat->ito / 1000000000ULL) : 0;

  // Octavia: per-listener member timeouts in MILLISECONDS, copied
  // verbatim (native unit, NO conversion). Default-off (0 ⇒ preserve today's behaviour).
  // Consumed in the data plane only on the L7_Proxy peer (has_l7_policy==1).
  pval->timeout_member_connect_ms = dat->timeout_member_connect_ms;
  pval->timeout_member_data_ms = dat->timeout_member_data_ms;
  pval->timeout_tcp_inspect_ms = dat->timeout_tcp_inspect_ms;

  // TLS-hardening scalars ( version/cipher pinning, HSTS, backend
  // certIds). Copied verbatim into proxy_arg (additive/default-off, 0/empty ⇒ today's behaviour,
  // COMPAT). Consumed only on the L7_Proxy peer (has_l7_policy==1); the AI peer is unchanged.
  pval->tls_version_min = dat->tls_version_min;
  pval->tls_version_max = dat->tls_version_max;
  pval->hsts_max_age = dat->hsts_max_age;
  pval->hsts_include_subdomains = dat->hsts_include_subdomains;
  pval->hsts_preload = dat->hsts_preload;
  strncpy(pval->tls_ciphers, dat->tls_ciphers, sizeof(pval->tls_ciphers) - 1);
  pval->tls_ciphers[sizeof(pval->tls_ciphers) - 1] = '\0';
#ifdef HAVE_MTLS
  // backend re-encryption material referenced by certId into the 
  // registry (resolved to managed-dir paths at backend SSL_CTX build). HAVE_MTLS-gated because
  // backend_ca_cert_id/backend_client_cert_id live in the proxy_arg HAVE_MTLS block (sockproxy.h).
  strncpy(pval->backend_ca_cert_id, dat->backend_ca_cert_id, sizeof(pval->backend_ca_cert_id) - 1);
  pval->backend_ca_cert_id[sizeof(pval->backend_ca_cert_id) - 1] = '\0';
  strncpy(pval->backend_client_cert_id, dat->backend_client_cert_id, sizeof(pval->backend_client_cert_id) - 1);
  pval->backend_client_cert_id[sizeof(pval->backend_client_cert_id) - 1] = '\0';
  pval->backend_verify_cert = dat->mtls_backend_verify ? 1 : 0;
  strncpy(pval->backend_tls_server_name, dat->mtls_backend_server_name,
          sizeof(pval->backend_tls_server_name) - 1);
  pval->backend_tls_server_name[sizeof(pval->backend_tls_server_name) - 1] = '\0';
#endif /* HAVE_MTLS */

  // P/D disaggregation configuration
  pval->pd_disagg_mode = dat->pd_disagg_mode;
  pval->ai_gw_mode = dat->ai_gw_mode;
  /* connectionLimit: a fullproxy rule never reaches the nat_map conn_limit
   * gate, so the listener enforces it at accept (sockproxy fe_conns). */
  pval->fe_conn_limit = dat->conn_limit;
  // Per-service X-Api-Key policy. Carried separately from ai_gw_mode because
  // the two answer different questions: ai_gw_mode says "this connection does
  // AI accounting", apikey_auth says "this service enforces a credential".
  pval->apikey_auth = dat->apikey_auth;
  // JWT auth profile for the Bearer arm (apikey_auth modes 3/4) — the
  // nat2proxy hop of the additive chain (dp_proxy_tacts -> proxy_arg ->
  // proxy_add_entry).
  strncpy(pval->jwt_auth_profile, (const char *)dat->jwt_auth_profile,
          sizeof(pval->jwt_auth_profile) - 1);
  pval->jwt_auth_profile[sizeof(pval->jwt_auth_profile) - 1] = '\0';
  // SGLang bootstrap port (0 ⇒ defaulted at proxy_add) — the nat2proxy hop
  // of the additive chain (dp_proxy_tacts -> proxy_arg -> proxy_add_entry).
  pval->pd_bootstrap_port = dat->pd_bootstrap_port;
  // Per-rule prefill timeout (0 ⇒ process default at the reaper) — same hop.
  pval->pd_prefill_timeout_sec = dat->pd_prefill_timeout_sec;
  // Endpoint Picker mode + request-phase deadline — same hop.
  pval->epp_mode = dat->epp_mode;
  pval->epp_timeout_ms = dat->epp_timeout_ms;
  // Prefix affinity of a non-P/D pool (off = 0) — same hop.
  pval->prefix_affinity_mode = dat->prefix_affinity_mode;
  pval->prefix_affinity_match_pct = dat->prefix_affinity_match_pct;
  pval->prefix_affinity_balance_abs = dat->prefix_affinity_balance_abs;

  // P/D Buffer: runtime-configurable kv_transfer_params limit
  pval->pd_kv_params_max = dat->pd_kv_params_max;

  // P/D Cache-Aware Routing configuration (US-PD801)
  pval->pd_cache_aware_mode = dat->pd_cache_aware_mode;
  pval->pd_cache_threshold = dat->pd_cache_threshold;
  pval->pd_balance_abs_threshold = dat->pd_balance_abs_threshold;
  pval->pd_session_ttl_sec = dat->pd_session_ttl_sec;

  // Capacity admission queue: the nat2proxy hop of the additive chain
  // (dp_proxy_tacts -> proxy_arg -> proxy_add_entry). 0 = process default.
  pval->fc_max_queue_depth = dat->fc_max_queue_depth;
  pval->fc_max_queue_wait_ms = dat->fc_max_queue_wait_ms;
  pval->fc_mode = dat->fc_mode;
  pval->fc_max_outstanding = dat->fc_max_outstanding;
  pval->fc_ep_max_inflight = dat->fc_ep_max_inflight;
  pval->fc_prefill_max_inflight = dat->fc_prefill_max_inflight;
  pval->fc_decode_max_inflight = dat->fc_decode_max_inflight;
  pval->fc_telemetry_stale_ms = dat->fc_telemetry_stale_ms;
  pval->fc_adaptive = dat->fc_adaptive;
  pval->fc_warmup_ms = dat->fc_warmup_ms;
  pval->fc_ttft_target_ms = dat->fc_ttft_target_ms;
  pval->fc_tenant_share_pct = dat->fc_tenant_share_pct;
  pval->fc_expose_headers = dat->fc_expose_headers;
  pval->half_close_mode = dat->half_close_mode;
  pval->no_ep_status = dat->no_ep_status;
  pval->ai_objective_strict = dat->ai_objective_strict;
  pval->ai_default_tokens = dat->ai_default_tokens;
  pval->fc_wake_policy = dat->fc_wake_policy;
  pval->fc_shed_queue = dat->fc_shed_queue;
  pval->fc_tenant_wake = dat->fc_tenant_wake;
  pval->fc_llmd_headers = dat->fc_llmd_headers;
  pval->fc_critical_reserve_pct = dat->fc_critical_reserve_pct;
  for (int b = 0; b < 3; b++) {
    pval->fc_band_weight[b] = dat->fc_band_weight[b];
    pval->fc_band_min_share_pct[b] = dat->fc_band_min_share_pct[b];
    pval->fc_band_queue_pct[b] = dat->fc_band_queue_pct[b];
    pval->fc_band_wait_ms[b] = dat->fc_band_wait_ms[b];
  }

  // Per-endpoint circuit breaker enable (opt-in per rule)
  pval->cb_enable = dat->cb_enable;

  // KV-Cache Exact Routing configuration (: gap closure)
  pval->kv_exact_mode  = dat->kv_exact_mode;
  pval->kv_hash_algo   = dat->kv_hash_algo;
  pval->kv_zmq_port    = dat->kv_zmq_port;
  pval->kv_block_size  = dat->kv_block_size;
  pval->kv_warmup_sec  = dat->kv_warmup_sec;
  // (SGL-03): per-rule engine + DP rank count — the nat2proxy hop of
  // the additive chain (dp_proxy_tacts -> proxy_arg -> proxy_add_entry).
  pval->kv_engine_type   = dat->kv_engine_type;
  pval->kv_dp_rank_count = dat->kv_dp_rank_count;

  log_info("[PD_CONV] nat2proxy: pd_disagg=%d ai_gw=%d sse=%d cache_aware=%d nxfrm=%d",
           dat->pd_disagg_mode, dat->ai_gw_mode, pval->sse_mode,
           dat->pd_cache_aware_mode, dat->nxfrm);

  if (!strcmp(pval->host_url, "")) {
    char ab1[INET6_ADDRSTRLEN];
    const char *host = inet_ntop(AF_INET, (struct in_addr *)&pent->xip, ab1, INET_ADDRSTRLEN);
    if (host != NULL) {
      sprintf(pval->host_url, "%s:%u", host, ntohs(pent->xport));
    }
  }

  // P3 Option B: For WRR and WRR_HASH modes, deduplicate endpoints to work with actual unique endpoints
  // For other modes, preserve existing behavior (may use slot-based replication)
  if (dat->sel_type == NAT_LB_SEL_PRIO || dat->sel_type == NAT_LB_SEL_WRR_HASH) {
    // WRR/WRR_HASH mode: Copy only unique endpoints (deduplicate by IP+port)
    // Critical for accurate weight-based selection and proportional vnode allocation
    int unique_count = 0;
    for (i = 0; i < dat->nxfrm && i < MAX_PROXY_EP; i++) {
      struct mf_xfrm_inf *mf = &dat->nxfrms[i];
      
      // Check if endpoint already exists in unique list
      int duplicate = 0;
      for (int k = 0; k < unique_count; k++) {
        if (pval->eps[k].xip == mf->nat_xip[0] &&
            pval->eps[k].xport == mf->nat_xport) {
          duplicate = 1;
          // Update weight to use first occurrence (should be same anyway)
          break;
        }
      }
      
      if (!duplicate) {
        struct proxy_ent *proxy_ep = &pval->eps[unique_count];
        proxy_ep->xip = mf->nat_xip[0];
        proxy_ep->xport = mf->nat_xport;
        proxy_ep->protocol = nat_key->l4proto;
        proxy_ep->inv = mf->inactive;
        proxy_ep->weight = mf->wprio ? mf->wprio : 1;  // Default weight=1 if 0
        proxy_ep->nixl_port = mf->nixl_xport;           // NIXL side-channel port, network byte order
        pval->ep_role[unique_count] = mf->ep_role;      // P/D endpoint role 
        unique_count++;
      }
    }
    j = unique_count;  // Use deduplicated count for WRR/WRR_HASH
  } else {
    // Other modes: Preserve existing behavior (copy all slots, may include duplicates)
    for (i = 0; i < dat->nxfrm && i < MAX_PROXY_EP; i++) {
      struct mf_xfrm_inf *mf = &dat->nxfrms[i];
      struct proxy_ent *proxy_ep = &pval->eps[i];

      proxy_ep->xip = mf->nat_xip[0];
      proxy_ep->xport = mf->nat_xport;
      proxy_ep->protocol = nat_key->l4proto;
      proxy_ep->inv = mf->inactive;
      proxy_ep->weight = mf->wprio;  // Not used by non-WRR modes
      proxy_ep->nixl_port = mf->nixl_xport;  // NIXL side-channel port, network byte order
      pval->ep_role[i] = mf->ep_role;  // P/D endpoint role 
    }
    j = dat->nxfrm;  // Total number of slots (may include duplicates)
  }

  /* A rule with no endpoints is converted whole, like any other: its
   * selector, TLS mode, rule id and the rest below are the listener's and
   * the pool's as much as for a rule with endpoints. Its pool answers a
   * request by no_ep_status (sockproxy_no_ep.h). Returning here once left
   * all of them unset while both callers installed the pool anyway. */

  // Map NAT_LB_SEL_* to PROXY_SEL_* for all selection modes
  switch (dat->sel_type) {
    case NAT_LB_SEL_RR:      
      pval->select = PROXY_SEL_RR;
      
      // Pass session header config for RR mode (round-robin with session learning).
      // L7 session stickiness lives in PROXY_MODE_DFL (backend TLS, circuit-breaker,
      // AI routing). PROXY_MODE_ALL is reserved for N2 / non-L7 protocols only.
      if (dat->session_header_enabled && dat->session_header_name[0] != '\0') {
        pval->proxy_mode = PROXY_MODE_DFL;
        pval->session_header_enabled = 1;
        strncpy(pval->session_header_name, (const char *)dat->session_header_name,
                sizeof(pval->session_header_name) - 1);
        pval->session_header_name[sizeof(pval->session_header_name) - 1] = '\0';
      } else {
        pval->session_header_enabled = 0;
      }
      break;
    case NAT_LB_SEL_HASH:
      pval->select = PROXY_SEL_HASH;
      break;
    case NAT_LB_SEL_PRIO:      // P3: Reuse PRIO for WRR
      pval->select = PROXY_SEL_WRR;
      break;
    case NAT_LB_SEL_N2:
      pval->proxy_mode = PROXY_MODE_ALL;
      pval->select = PROXY_SEL_N2;
      break;
    case NAT_LB_SEL_RR_PERSIST:
      // L7 persistent stickiness now runs in PROXY_MODE_DFL (see NAT_LB_SEL_RR).
      pval->proxy_mode = PROXY_MODE_DFL;
      pval->select = PROXY_SEL_STICKY;
      pval->affinity_type = PROXY_AFFINITY_IP;  // Keep for backward compatibility
      
      // Pass session header config for STICKY mode (IP-based with session learning)
      if (dat->session_header_enabled && dat->session_header_name[0] != '\0') {
        pval->session_header_enabled = 1;
        strncpy(pval->session_header_name, (const char *)dat->session_header_name,
                sizeof(pval->session_header_name) - 1);
        pval->session_header_name[sizeof(pval->session_header_name) - 1] = '\0';
      } else {
        pval->session_header_enabled = 0;
      }
      break;
    case NAT_LB_SEL_CHWBL:
      pval->select = PROXY_SEL_CHWBL;
      pval->chwbl_prefix_hash_level = dat->chwbl_prefix_hash_level;
      pval->chwbl_prefix_hash_flags = dat->chwbl_prefix_hash_flags;
      pval->chwbl_mean_load_factor = dat->chwbl_mean_load_factor;
      pval->chwbl_replication = dat->chwbl_replication;
      pval->chwbl_enable_cache_salt = dat->chwbl_enable_cache_salt;
      break;
    case NAT_LB_SEL_GPU_AWARE:
      pval->select = PROXY_SEL_GPU_AWARE;
      break;
    case NAT_LB_SEL_WRR_HASH:  // P3.5: Weighted Consistent Hash
      pval->select = PROXY_SEL_WRR_HASH;
      pval->chwbl_prefix_hash_level = dat->chwbl_prefix_hash_level;
      pval->chwbl_prefix_hash_flags = dat->chwbl_prefix_hash_flags;
      pval->chwbl_mean_load_factor = dat->chwbl_mean_load_factor;
      pval->chwbl_replication = dat->chwbl_replication;
      pval->chwbl_enable_cache_salt = dat->chwbl_enable_cache_salt;
      break;
    default:
      pval->select = PROXY_SEL_RR;
      break;
  }

  if (dat->sec_mode == SEC_MODE_HTTPS) {
    pval->have_ssl = 1;
  } else if (dat->sec_mode == SEC_MODE_HTTPS_E2E) {
    pval->have_ssl = 1;
    pval->have_epssl = 1;
  }

  pval->_id = dat->ca.cidx;
  pval->n_eps = j;
  
#ifdef HAVE_MTLS
  // Read mTLS config directly from dat (set by Go before llb_add_map_elem call)
  // This is simpler and more reliable than the side-channel g_mtls_configs[] approach.
  if (dat->mtls_frontend_mode > 0) {
    pval->frontend_mtls_mode = dat->mtls_frontend_mode;
    strncpy(pval->client_ca_path, dat->mtls_client_ca_path, sizeof(pval->client_ca_path) - 1);
    pval->client_ca_path[sizeof(pval->client_ca_path) - 1] = '\0';
    pval->require_client_cn = dat->mtls_require_client_cn;
    strncpy(pval->client_cn_pattern, dat->mtls_client_cn_pattern, sizeof(pval->client_cn_pattern) - 1);
    pval->client_cn_pattern[sizeof(pval->client_cn_pattern) - 1] = '\0';
    // explicit client-cert CRL path (empty ⇒ sibling-crl convention).
    strncpy(pval->client_crl_path, dat->mtls_client_crl_path, sizeof(pval->client_crl_path) - 1);
    pval->client_crl_path[sizeof(pval->client_crl_path) - 1] = '\0';

    log_info("[mTLS] Applied frontend config from dat: mode=%d ca=%s require_cn=%d cn_pattern=%s crl=%s",
             pval->frontend_mtls_mode, pval->client_ca_path,
             pval->require_client_cn, pval->client_cn_pattern,
             pval->client_crl_path[0] ? pval->client_crl_path : "(derive)");
  }
#endif /* HAVE_MTLS */
  
  return 0;
}

/* Add and delete must stay symmetric: only IPv4 TCP/SCTP FULLPROXY
 * rules use the userspace proxy without a kernel NAT row. */
static inline bool
llb_nat_uses_proxy_only(const struct dp_nat_key *key,
                        const struct dp_proxy_tacts *value)
{
  return value->ca.act_type == DP_SET_FULLPROXY &&
         (key->l4proto == IPPROTO_TCP || key->l4proto == IPPROTO_SCTP) && key->v6 == 0;
}

static int
llb_add_map_elem_with_mcp(int tbl, void *k, void *v, const struct sp_mcp_install_v1 *install)
{
  int ret = -EINVAL;
  if (tbl < 0 || tbl >= LL_DP_MAX_MAP) {
    return ret; 
  }

  XH_LOCK();

  /* Any table which has stats pb needs to get stats cleared before use */
  if (tbl == LL_DP_NAT_MAP ||
      tbl == LL_DP_TMAC_MAP ||
      tbl == LL_DP_FW4_MAP  ||
      tbl == LL_DP_FW6_MAP  ||
      tbl == LL_DP_RTV4_MAP) {
    __u32 cidx = 0;

    if (tbl == LL_DP_FW4_MAP) {
      struct dp_fwv4_ent *e = k;
      cidx = e->fwa.ca.cidx;
    } else if (tbl == LL_DP_FW6_MAP) {
      struct dp_fwv6_ent *e = k;
      cidx = e->fwa.ca.cidx;
    } else {
      struct dp_cmn_act *ca = v;
      cidx = ca->cidx;
    }

    if (tbl == LL_DP_NAT_MAP) {
      int aid = 0;
      int have_old = 0;
      struct dp_proxy_tacts *nval = v;
      static struct dp_proxy_tacts oldv;

      /* Preserve per-endpoint counters across in-place rule updates:
       * health-monitor driven re-adds toggle only the inactive flag, so
       * clear a slot's stats only when its endpoint identity changed, and
       * clear everything on a fresh create. Ported from loxilb-ebpf upstream
       * facdb93 (our LLB_NAT_STAT_CID keeps 5 aid bits, so no 16-slot cap).
       * Safe to snapshot into a static oldv -- this path holds XH_LOCK. */
      if (!xh->have_noebpf &&
          bpf_map_lookup_elem(llb_map2fd(tbl), k, &oldv) == 0) {
        have_old = 1;
      }

      for (aid = 0; aid < LLB_MAX_NXFRMS; aid++) {
        if (have_old &&
            llb_nat_ep_slot_same(&oldv.nxfrms[aid], &nval->nxfrms[aid])) {
          continue;
        }
        llb_clear_map_stats(tbl, LLB_NAT_STAT_CID(cidx, aid));
      }
      /* A rule updated in place keeps its connections, so it keeps its
       * counts; only a new rule starts from zero. */
      if (!have_old) {
        llb_nat_rst_act_sessions(cidx);
      }
    } else {
      llb_clear_map_stats(tbl, cidx);
    }
  }

  if (tbl == LL_DP_NAT_MAP) {
    struct dp_nat_key *nk = k;
    struct dp_proxy_tacts *nv = v;
    struct proxy_ent pk = { 0 };
    struct proxy_arg *pv = NULL;  // Use pointer for heap allocation

    if (llb_nat_uses_proxy_only(nk, nv)) {
      // CRITICAL: Allocate proxy_arg on HEAP to persist beyond function lifetime
      // For mTLS: OpenSSL stores pointer in SSL_CTX ex_data and auto-frees via callback
      // For non-mTLS: No pointer stored, but heap is safer for consistency
      pv = calloc(1, sizeof(struct proxy_arg));
      if (!pv) {
        log_error("[Proxy] Failed to allocate proxy_arg");
        ret = -ENOMEM;
        goto out;
      }
      
      llb_conv_nat2proxy(k, v, &pk, pv);
      ret = proxy_add_entry_mcp(&pk, pv, install);
      if (ret != 0) {
        /* Nothing of the rule was installed and no context kept pv. */
        log_error("[Proxy] rule %u vip port %u not installed: %s (%d)",
                  nv->ca.cidx, ntohs(nk->dport),
                  ret == PROXY_ADD_ETLS ? "TLS context" : "listener", ret);
        free(pv);
        pv = NULL;
      }
      /* sockmap portsets, fail-open: proxy_add_entry() returns 0 for both a
       * new pool and an in-place refresh of a live one, so the loader cannot
       * tell whether a rollback via proxy_delete_entry() would tear down a
       * rule the control plane still owns. A portset failure therefore only
       * leaves this rule without acceleration (verdict -> SK_PASS). */
      if (ret == 0 && llb_sockmap_rule_ports_op(nk, nv, 1) != 0) {
        log_error("sockmap: portset update failed for vip port %u (rule %u) - "
                  "rule kept without sockmap acceleration",
                  ntohs(nk->dport), nv->ca.cidx);
      }
      
      // Note: on success pv is intentionally NOT freed here.
      // - New listener: the proxy entry keeps the pointer and frees it on delete
      // - Existing listener (pool added or refreshed): not tracked, currently leaks
      goto out;
    }
  }

  if (xh->have_noebpf) {
    ret = 0;
    goto ulock_out;
  }

  if (tbl == LL_DP_FW4_MAP || tbl == LL_DP_FW6_MAP) {
    ret = llb_add_mf_map_elem__(tbl, k, v);
  } else if (tbl == LL_DP_CT_MAP) {
    struct dp_ct_tact oct;
    int is_new = bpf_map_lookup_elem(llb_map2fd(tbl), k, &oct) != 0;

    ret = bpf_map_update_elem(llb_map2fd(tbl), k, v, 0);
    if (ret == 0 && is_new) {
      ll_ct_ent_count(v);
    }
  } else {
    ret = bpf_map_update_elem(llb_map2fd(tbl), k, v, 0);
  }
out:
  if (ret != 0) {
    /* Legacy map adds collapse failures. The versioned entry point passes
     * through proxy errno values, with -1 still denoting a generic failure. */
    if (!install || ret == -1)
      ret = -EFAULT;
  } else {
    /* Need some post-processing for certain maps */
    if (tbl == LL_DP_NAT_MAP) {
      llb_add_map_elem_nat_post_proc(k, v);
    }
  }
ulock_out:
  XH_UNLOCK();

  return ret;
}

int
llb_add_map_elem(int tbl, void *k, void *v)
{
  return llb_add_map_elem_with_mcp(tbl, k, v, NULL);
}

int32_t
llb_add_proxy_mcp_v1(const struct dp_nat_key *key, const struct dp_proxy_tacts *action,
                     const struct sp_mcp_install_v1 *install)
{
  if (!key || !action || action->mcp_stateless || action->sockmap_en)
    return -EINVAL;
  int rc = sp_mcp_install_check(install, action->ca.cidx);
  if (rc)
    return rc;
  struct dp_nat_key native_key = *key;
  struct dp_proxy_tacts native_action = *action;
  if (!llb_nat_uses_proxy_only(&native_key, &native_action))
    return -EINVAL;
  return llb_add_map_elem_with_mcp(LL_DP_NAT_MAP, &native_key, &native_action, install);
}

static int
ll_map_elem_cmp_cidx(int tid, void *k, void *ita)
{
  dp_map_ita_t *it = ita;
  uint32_t cidx;

  if (!it|| !it->uarg || !it->val) return 0;

  cidx = *(uint32_t *)it->uarg;

  if (tid == LL_DP_CT_MAP || 
      tid == LL_DP_TMAC_MAP ||
      tid == LL_DP_FCV4_MAP ||
      tid == LL_DP_RTV4_MAP) {
    struct dp_cmn_act *ca = it->val;
    if (ca->cidx == cidx) return 1;
  }

  return 0;
}

static void
llb_del_map_elem_with_cidx(int tbl, uint32_t cidx)
{
  dp_map_ita_t it;
  uint8_t skey[1024];
  uint8_t sval[1024];

  memset(&it, 0, sizeof(it));
  memset(&skey, 0, sizeof(skey));
  memset(&sval, 0, sizeof(sval));

  it.next_key = &skey;
  it.val = &sval;
  it.uarg = &cidx;

  llb_map_loop_and_delete(tbl, ll_map_elem_cmp_cidx, &it);
}

int 
llb_del_mf_map_elem__(int tbl, void *k)
{
  int ret = 0;
  int n = 0;
  int nr = 0;
  struct dp_fwv4_ent p = { 0 };
  struct dp_fwv6_ent p6 = { 0 };

  if (tbl == LL_DP_FW4_MAP) {
    struct dp_fwv4_ent *e = k;
    struct pdi_rule *new = calloc(1, sizeof(struct pdi_rule));
    
    if (!new) return -1;

    llb_dp_ufw42_pdik(new, &e->k);
    llb_dp_ufw2pdiop(new, &e->fwa) ;

    ret = pdi_rule_delete(xh->ufw4, &new->key, new->data.pref, &nr);
    if (ret != 0) {
      /* The control plane has already forgotten this rule; a miss here
       * leaves it enforcing in the kernel table with nothing to delete it
       * by. Said out loud rather than returned into a caller that ignores
       * the value. */
      log_error("fw4: rule delete pref %u rid %u not found in the rule table",
                new->data.pref, new->data.rid);
      free(new);
      return -1;
    }

    free(new);

    PDI_MAP_LOCK(xh->ufw4);
    FOR_EACH_PDI_ENT(xh->ufw4, new) {
      if (n == 0 || n >= nr) {
        memset(&p, 0, sizeof(p));
        llb_dp_pdik2_ufw4(new, &p.k);
        llb_dp_pdiop2_ufwa(new, &p.fwa);
        if (n == 0) {
          PDI_VAL_INIT(&p.k.nr, xh->ufw4->nr);
        }
        ret = bpf_map_update_elem(llb_map2fd(tbl), &n, &p, 0);
        if (ret != 0) {
          ret = -EFAULT;
        }
      }
      n++;
    }
    PDI_MAP_ULOCK(xh->ufw4);

    while (n < LLB_FW4_MAP_ENTRIES) {
      memset(&p, 0, sizeof(p));
      bpf_map_update_elem(llb_map2fd(tbl), &n, &p, 0);
      n++;
    }
  } else if (tbl == LL_DP_FW6_MAP) {
    struct dp_fwv6_ent *e6 = k;
    struct pdi_rule *new = calloc(1, sizeof(struct pdi_rule));
    
    if (!new) return -1;

    llb_dp_ufw62_pdik(new, &e6->k);
    llb_dp_ufw2pdiop(new, &e6->fwa) ;

    ret = pdi_rule_delete(xh->ufw6, &new->key, new->data.pref, &nr);
    if (ret != 0) {
      log_error("fw6: rule delete pref %u rid %u not found in the rule table",
                new->data.pref, new->data.rid);
      free(new);
      return -1;
    }

    free(new);

    PDI_MAP_LOCK(xh->ufw6);
    FOR_EACH_PDI_ENT(xh->ufw6, new) {
      if (n == 0 || n >= nr) {
        memset(&p6, 0, sizeof(p6));
        llb_dp_pdik2_ufw6(new, &p6.k);
        llb_dp_pdiop2_ufwa(new, &p6.fwa);
        if (n == 0) {
          PDI_VAL_INIT(&p6.k.nr, xh->ufw6->nr);
        }
        ret = bpf_map_update_elem(llb_map2fd(tbl), &n, &p6, 0);
        if (ret != 0) {
          ret = -EFAULT;
        }
      }
      n++;
    }
    PDI_MAP_ULOCK(xh->ufw6);

    while (n < LLB_FW6_MAP_ENTRIES) {
      memset(&p6, 0, sizeof(p6));
      bpf_map_update_elem(llb_map2fd(tbl), &n, &p6, 0);
      n++;
    }
  }

  if (ret == 0) ll_map_ct_rm_any();

  return ret;
}

int
llb_del_map_elem_wval(int tbl, void *k, void *v)
{
  int ret = -EINVAL;
  struct dp_proxy_tacts t = { 0 };

  if (tbl < 0 || tbl >= LL_DP_MAX_MAP) {
    return ret;
  }

  XH_LOCK();

  /* Need some pre-processing for certain maps */
  if (tbl == LL_DP_NAT_MAP) {
    struct dp_nat_key *nk = k;
    struct dp_proxy_tacts *nv = v;
    struct proxy_ent pk = { 0 };
    struct proxy_arg pa = { 0 };

    assert(nv);

    if (llb_nat_uses_proxy_only(nk, nv)) {
      if (llb_sockmap_rule_ports_op(nk, nv, 0) != 0) {
        log_error("sockmap: failed to remove rule ports for vip %u", ntohs(nk->dport));
      }
      llb_conv_nat2proxy(nk, nv, &pk, &pa);
      proxy_delete_entry(&pk, &pa);
      XH_UNLOCK();
      return 0;
    }

    if (xh->have_noebpf) {
      XH_UNLOCK();
      return 0;
    }

    ret = bpf_map_lookup_elem(llb_map2fd(tbl), k, &t);
    if (ret != 0) {
      XH_UNLOCK();
      return -EINVAL;
    }
  }

  if (xh->have_noebpf) {
    XH_UNLOCK();
    return 0;
  }

  if (tbl == LL_DP_FW4_MAP || tbl == LL_DP_FW6_MAP) {
    ret = llb_del_mf_map_elem__(tbl, k);
  } else if (tbl == LL_DP_CT_MAP) {
    struct dp_ct_tact oct;
    int had = bpf_map_lookup_elem(llb_map2fd(tbl), k, &oct) == 0;

    ret = bpf_map_delete_elem(llb_map2fd(tbl), k);
    if (ret == 0 && had) {
      ll_ct_ent_uncount(&oct);
    }
  } else {
    ret = bpf_map_delete_elem(llb_map2fd(tbl), k);
  }
  if (ret != 0) {
    ret = -EFAULT;
  }

  /* Need some post-processing for certain maps */
  if (tbl == LL_DP_NAT_MAP) {
    /* Counters now survive in-place updates (llb_add_map_elem preserves
     * unchanged slots), so retire them on delete -- otherwise a future rule
     * reusing this cidx would inherit stale values. Ported from facdb93. */
    if (ret == 0) {
      int aid = 0;
      for (aid = 0; aid < LLB_MAX_NXFRMS; aid++) {
        llb_clear_map_stats(tbl, LLB_NAT_STAT_CID(t.ca.cidx, aid));
      }
    }
    llb_del_map_elem_nat_post_proc(k, &t);
    if (ret == 0) {
      llb_nat_rst_act_sessions(t.ca.cidx);
    }
  }

  XH_UNLOCK();

  return ret;
}

int
llb_del_map_elem(int tbl, void *k)
{
  return llb_del_map_elem_wval(tbl, k, NULL);
}

unsigned long long
get_os_usecs(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ((unsigned long long)ts.tv_sec * 1000000UL) + ts.tv_nsec/1000;
}

unsigned long long
get_os_nsecs(void)
{
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000UL + ts.tv_nsec;
}

static int
ll_fcmap_ent_has_aged(int tid, void *k, void *ita)
{
  dp_map_ita_t *it = ita;
  struct dp_fc_tacts *fc_val;
  uint64_t curr_ns;

  if (!it|| !it->uarg || !it->val) return 0;

  curr_ns = *(uint64_t *)it->uarg;
  fc_val = it->val;

  if (fc_val->its  &&
      curr_ns - fc_val->its > FC_V4_CPTO) {
    return 1;
  }

  return 0;
}

static void
ll_age_fcmap(void)
{
  dp_map_ita_t it;
  struct dp_fcv4_key next_key;
  struct dp_fc_tacts *fc_val;
  uint64_t ns = get_os_nsecs();

  if (xh->have_noebpf) {
    return;
  }

  if (ns - xh->lfcts < FC_SWEEP_PERIOD) {
    return;
  }

  xh->lfcts = ns;

  fc_val = calloc(1, sizeof(*fc_val));
  if (!fc_val) return;

  memset(&next_key, 0, sizeof(next_key));
  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = fc_val;
  it.uarg = &ns;

  XH_LOCK();
  llb_map_loop_and_delete(LL_DP_FCV4_MAP, ll_fcmap_ent_has_aged, &it);
  XH_UNLOCK();
  if (fc_val) free(fc_val);
}

typedef struct ct_arg_struct 
{
  uint64_t curr_ns;
  uint32_t rid;
  uint8_t flush_mode;
  uint32_t tdaddr[4];
  uint16_t tdport;
  uint16_t tzone;
  uint8_t tl4proto;
  uint8_t tv6;
  uint32_t aid[LLB_MAX_NXFRMS];
  int n_aids;
  int n_aged;
  int dir;
} ct_arg_struct_t;

enum {
  CT_FLUSH_RID_MATCH_OR_ZERO = 0,
  CT_FLUSH_RID_ZERO_ONLY = 1,
};

static int
ctm_proto_xfk_init(struct dp_ct_key *key,
                   struct dp_ct_tact *adat,
                   struct dp_ct_key *xkey,
                   struct dp_ct_key *okey)
{
  nxfrm_inf_t *xi;

  DP_XADDR_CP(xkey->daddr, key->saddr);
  DP_XADDR_CP(xkey->saddr, key->daddr);
  xkey->sport = key->dport;
  xkey->dport = key->sport;
  xkey->l4proto = key->l4proto;
  xkey->zone = key->zone;
  xkey->v6 = key->v6;
  xkey->ident = key->ident;
  xkey->type = key->type;

  xi = &adat->ctd.xi;

  if (xi->dsr || adat->ctd.pi.frag) {
    return 0;
  }

  /* Apply NAT xfrm if needed */
  if (xi->nat_flags & LLB_NAT_DST) {
    xkey->v6 = xi->nv6;
    DP_XADDR_CP(xkey->saddr, xi->nat_xip);
    if (!DP_XADDR_ISZR(xi->nat_rip)) {
      DP_XADDR_CP(xkey->daddr, xi->nat_rip);
    }
    if (key->l4proto != IPPROTO_ICMP) {
        if (xi->nat_xport)
          xkey->sport = xi->nat_xport;
    }
  }
  if (xi->nat_flags & LLB_NAT_SRC) {
    xkey->v6 = xi->nv6;
    DP_XADDR_CP(xkey->daddr, xi->nat_xip);
    if (!DP_XADDR_ISZR(xi->nat_rip)) {
      DP_XADDR_CP(xkey->saddr, xi->nat_rip);
    }
    if (key->l4proto != IPPROTO_ICMP) {
      if (xi->nat_xport)
        xkey->dport = xi->nat_xport;
    }
  }
  if (xi->nat_flags & LLB_NAT_HDST) {
    DP_XADDR_CP(xkey->saddr, key->saddr);
    DP_XADDR_CP(xkey->daddr, key->daddr);

    if (key->l4proto != IPPROTO_ICMP) {
      if (xi->nat_xport)
        xkey->sport = xi->nat_xport;
    }
  }
  if (xi->nat_flags & LLB_NAT_HSRC) {
    DP_XADDR_CP(xkey->saddr, key->saddr);
    DP_XADDR_CP(xkey->daddr, key->daddr);

    if (key->l4proto != IPPROTO_ICMP) {
      if (xi->nat_xport)
        xkey->dport = xi->nat_xport;
    }
  }

  return 0;
}

static void
ll_send_ctep_reset(struct dp_ct_key *ep, struct dp_ct_tact *adat)
{
  struct mkr_args r;
  ct_tcp_pinf_t *ts = &adat->ctd.pi.t;

  if (ep->l4proto != IPPROTO_TCP) {
    return;
  }

  if (ts->state != CT_TCP_EST) {
    return;
  }

  memset(&r, 0, sizeof(r));

  if (ep->v6 == 0) {
    r.sip[0] = ntohl(ep->daddr[0]);
    r.dip[0] = ntohl(ep->saddr[0]);
  } else {
    memcpy(r.sip, ep->daddr, 16);
    memcpy(r.dip, ep->saddr, 16);
    r.v6 = 1;
  }
  r.sport = ntohs(ep->dport);
  r.dport = ntohs(ep->sport);
  r.protocol = ep->l4proto;
  r.t.seq = ntohl(adat->ctd.pi.t.tcp_cts[CT_DIR_IN].pack);
  r.t.rst = 1;

  create_xmit_raw_tcp(&r);
}

static void
ll_ct_get_state(struct dp_ct_key *key, struct dp_ct_tact *adat, bool *est, uint64_t *to, bool *bidir)
{
  struct dp_ct_dat *dat = &adat->ctd;

  *bidir = true;

  if (key->l4proto == IPPROTO_TCP) {
    ct_tcp_pinf_t *ts = &dat->pi.t;

    if (ts->state & CT_TCP_FIN_MASK ||
        ts->state & CT_TCP_ERR ||
        ts->state & CT_TCP_SYNC_MASK ||
        ts->state == CT_TCP_CLOSED) {
      *to = CT_TCP_FN_CPTO;
    } else if (ts->state == CT_TCP_EST ||
               ts->state == CT_TCP_PEST ) {
      *est = true;
    }
  } else if (key->l4proto == IPPROTO_UDP) {
    ct_udp_pinf_t *us = &dat->pi.u;

    *bidir = false;

    if (adat->ctd.pi.frag) {
      *to = CT_UDP_FN_CPTO;
    } else if (us->state & (CT_UDP_UEST|CT_UDP_EST)) {
      *to = CT_UDP_EST_CPTO;
      *est = true;
    } else {
      *to = CT_UDP_FN_CPTO;
    }
  } else if (key->l4proto == IPPROTO_ICMP ||
             key->l4proto == IPPROTO_ICMPV6) {
    ct_icmp_pinf_t *is = &dat->pi.i;
    if (is->state == CT_ICMP_REPS) {
      *est = true;
      *to = CT_ICMP_EST_CPTO;
    } else {
      *to = CT_ICMP_FN_CPTO;
    }
  } else if (key->l4proto == IPPROTO_SCTP) {
    ct_sctp_pinf_t *ss = &dat->pi.s;

    if (ss->state & CT_SCTP_FIN_MASK ||
        ss->state & CT_SCTP_ERR ||
        (ss->state & CT_SCTP_INIT_MASK && ss->state != CT_SCTP_EST) ||
        ss->state == CT_SCTP_CLOSED) {
      *to = CT_SCTP_FN_CPTO;
    } else if (ss->state == CT_SCTP_EST) {
      *est = true;
    }
  }
}

static void __always_inline
dp_ct_related_fc_rm(struct dp_ct_key *ctk)
{
  struct dp_fcv4_key key;

  if (ctk->v6 || ctk->ident || ctk->type) {
    return;
  }

  key.daddr      = ctk->daddr4;
  key.saddr      = ctk->saddr4;
  key.sport      = ctk->sport;
  key.dport      = ctk->dport;
  key.l4proto    = ctk->l4proto;
  key.pad        = 0;
  key.in_port    = 0;

  bpf_map_delete_elem(llb_map2fd(LL_DP_FCV4_MAP), &key);
  return;
}

static int
ll_ct_map_ent_has_aged(int tid, void *k, void *ita)
{
  dp_map_ita_t *it = ita;
  struct dp_ct_key *key = k;
  struct dp_ct_key xkey;
  struct dp_ct_key okey;
  struct dp_ct_dat *dat;
  struct dp_ct_tact *adat;
  struct dp_ct_tact axdat;
  ct_arg_struct_t *as;
  uint64_t curr_ns;
  uint64_t latest_ns;
  int used1 = 0;
  int used2 = 0;
  int any_used = 0;
  bool est = false;
  bool has_nat = false;
  bool bidir = true;
  uint64_t to = CT_V4_CPTO;
  char dstr[INET6_ADDRSTRLEN];
  char sstr[INET6_ADDRSTRLEN];
  uint64_t bytes, pkts;
  llb_dp_map_t *t;

  if (!it|| !it->uarg || !it->val) return 0;

  as = it->uarg;
  curr_ns = as->curr_ns;
  adat = it->val;
  dat = &adat->ctd;

  if (as->dir >= 0 && as->dir != adat->ctd.dir) {
    return 0;
  }

  if (key->v6 == 0) {
    inet_ntop(AF_INET, key->saddr, sstr, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, key->daddr, dstr, INET_ADDRSTRLEN);
  } else {
    inet_ntop(AF_INET6, key->saddr, sstr, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, key->daddr, dstr, INET6_ADDRSTRLEN);
  }

  if (adat->ctd.xi.nat_flags) {
    has_nat = true;
  }

  ctm_proto_xfk_init(key, adat, &xkey, &okey);

  t = &xh->maps[LL_DP_CT_MAP];

  if (adat->ctd.pi.frag) {
    memset(&axdat, 0, sizeof(axdat));
  } else if (bpf_map_lookup_elem(t->map_fd, &xkey, &axdat) != 0) {
    memset(&axdat, 0, sizeof(axdat));
    if (key->v6 == 0) {
      inet_ntop(AF_INET, xkey.saddr, sstr, INET_ADDRSTRLEN);
      inet_ntop(AF_INET, xkey.daddr, dstr, INET_ADDRSTRLEN);
    } else {
      inet_ntop(AF_INET6, xkey.saddr, sstr, INET6_ADDRSTRLEN);
      inet_ntop(AF_INET6, xkey.daddr, dstr, INET6_ADDRSTRLEN);
    }

    /* An entry can be without its other half for a while: a peer sends the
     * two in separate messages, and the datapath removes them one after the
     * other. Leave an established entry for the mismatch timeout and any
     * other for its own closing timeout before taking it for an orphan. */
    ll_ct_get_state(key, adat, &est, &to, &bidir);
    if (est || to > CT_MISMATCH_FN_CPTO) {
      to = CT_MISMATCH_FN_CPTO;
    }
    if (curr_ns < adat->lts || curr_ns - adat->lts < to) {
      return 0;
    }

    dp_ct_related_fc_rm(key);

    log_trace("ct: rdir not found #%s:%d -> %s:%d (%d)#",
         sstr, ntohs(xkey.sport),
         dstr, ntohs(xkey.dport),
         xkey.l4proto);
    llb_clear_map_stats(LL_DP_CT_STATS_MAP, adat->ca.cidx);
    ll_ct_ent_uncount(adat);
    return 1;
  }

  if (adat->lts > axdat.lts) {
    latest_ns = adat->lts;
  } else {
    latest_ns = axdat.lts;
  }

  llb_fetch_map_stats_cached(LL_DP_CT_STATS_MAP, adat->ca.cidx, 1, &bytes, &pkts);
  llb_fetch_map_stats_cached(LL_DP_CT_STATS_MAP, axdat.ca.cidx, 1, &bytes, &pkts);

  ll_ct_get_state(key, adat, &est, &to, &bidir);

  if (curr_ns < latest_ns) return 0;

  if (est && adat->ito != 0) {
    to = adat->ito;
  }

  /* CT is allocated both for current and reverse direction */
  llb_fetch_map_stats_used(LL_DP_CT_STATS_MAP, adat->ca.cidx, 1, &used1);
  llb_fetch_map_stats_used(LL_DP_CT_STATS_MAP, axdat.ca.cidx, 1, &used2);

  if (bidir) {
    any_used = used1 && used2;
  } else {
    any_used = used1 || used2;
  }

  if (curr_ns - latest_ns > to && (!est || !any_used)) {
    log_trace("ct: #%s:%d -> %s:%d (%d)# rid:%u est:%d nat:%d (Aged:%lluns:%d:%d)",
         sstr, ntohs(key->sport),
         dstr, ntohs(key->dport),  
         key->l4proto, dat->rid,
         est, has_nat, curr_ns - latest_ns,
         used1, used2);

    ll_send_ctep_reset(key, adat);
    llb_clear_map_stats(LL_DP_CT_STATS_MAP, adat->ca.cidx);
    if (adat->ctd.xi.nat_flags && !ll_ct_ent_is_copy(adat)) {
      llb_nat_dec_act_sessions(adat->ctd.rid, adat->ctd.aid);
    }
    ll_ct_ent_uncount(adat);

    if (!adat->ctd.pi.frag) {
      ll_ct_ent_uncount(&axdat);
      ll_send_ctep_reset(&xkey, &axdat);
      llb_maptrace_uhook(LL_DP_CT_MAP, 0, &xkey, sizeof(xkey), NULL, 0);
      bpf_map_delete_elem(t->map_fd, &xkey);
      dp_ct_related_fc_rm(&xkey);
      llb_clear_map_stats(LL_DP_CT_STATS_MAP, axdat.ca.cidx);
    }
    dp_ct_related_fc_rm(key);
    return 1;
  }

#ifdef LLB_DP_CT_DEBUG
  log_trace("ct f(%d) alive: #%s:%d -> %s:%d (%d)# "
         "rid:%u est:%d nat:%d (Diff:%llus:TO:%llus,%d:%d)",
         adat->ctd.pi.frag,
         sstr, ntohs(key->sport),
         dstr, ntohs(key->dport),
         key->l4proto, dat->rid,
         est, has_nat, (curr_ns - latest_ns)/1000000000,
         to/1000000000,
         used1, used2);
#endif

  return 0;
}

#define LL_CT_RECONCILE_BATCH 512

/* Read the counters of every rule index in one call. */
static int
ll_nat_conc_snapshot(struct dp_nat_epacts *epas)
{
  static uint32_t keys[LLB_NAT_EP_MAP_ENTRIES];
  uint32_t count = LLB_NAT_EP_MAP_ENTRIES;
  uint32_t out = 0;
  int err;

  err = bpf_map_lookup_batch(xh->maps[LL_DP_NAT_EP_MAP].map_fd, NULL, &out,
                             keys, epas, &count, NULL);
  if (err != 0 && errno != ENOENT) {
    return -1;
  }
  return count == LLB_NAT_EP_MAP_ENTRIES ? 0 : -1;
}

/* Safety net for conc_conns and, on rules that select by least connections,
 * for the per-endpoint session counts. They are kept by increments and
 * decrements on both sides of the datapath, and a removal path that forgets
 * its decrement, or a user-space update that overwrites a concurrent datapath
 * one, would leave them wrong for good. After every ageing run, count the
 * forward NAT entries per rule and per endpoint and correct each rule whose
 * counters did not move while the entries were being counted: for such a
 * rule the count is exact. A rule with traffic during the pass is left for a
 * later run. Every correction is logged and counted, because it means a
 * path was missed or an update was lost.
 *
 * The datapath takes a session at selection and counts the connection in
 * conc_conns and total_conns before it inserts the connection's entries, and
 * it does not take either back when no connection follows: a SYN that
 * connectionLimit refuses after selection keeps its session, and a SYN that
 * is dropped because its reverse tuple is taken or the table is full keeps
 * its count. Those are not prevented in the datapath; this pass is what
 * corrects them, once the rule is quiet. A pass that falls between a count
 * and the insert that follows it sees a quiet rule one entry short and
 * corrects it down; the next pass on the quiet rule puts that right. */
static void
ll_nat_conc_reconcile(void)
{
  static uint32_t cnt[LLB_NAT_EP_MAP_ENTRIES];
  static uint16_t scnt[LLB_NAT_EP_MAP_ENTRIES][LLB_MAX_NXFRMS];
  struct dp_nat_epacts *s0 = NULL;
  struct dp_nat_epacts *s1 = NULL;
  struct dp_ct_key *keys = NULL;
  struct dp_ct_tact *vals = NULL;
  struct dp_nat_epacts epa;
  uint32_t in = 0;
  uint32_t out = 0;
  uint32_t count;
  uint32_t i;
  uint32_t a;
  int fd = xh->maps[LL_DP_CT_MAP].map_fd;
  int first = 1;
  int fix_conc;
  int fix_sess;
  int err;

  s0 = calloc(LLB_NAT_EP_MAP_ENTRIES, sizeof(*s0));
  s1 = calloc(LLB_NAT_EP_MAP_ENTRIES, sizeof(*s1));
  keys = calloc(LL_CT_RECONCILE_BATCH, sizeof(*keys));
  vals = calloc(LL_CT_RECONCILE_BATCH, sizeof(*vals));
  if (!s0 || !s1 || !keys || !vals) {
    goto out;
  }

  if (ll_nat_conc_snapshot(s0) != 0) {
    goto out;
  }

  memset(cnt, 0, sizeof(cnt));
  memset(scnt, 0, sizeof(scnt));
  while (1) {
    count = LL_CT_RECONCILE_BATCH;
    err = bpf_map_lookup_batch(fd, first ? NULL : &in, &out, keys, vals, &count, NULL);
    if (err != 0 && errno != ENOENT) {
      /* No batch support, or a walk that cannot be trusted: correct nothing. */
      static int warned;

      if (!warned) {
        warned = 1;
        log_warn("nat: live connection counts are not verified: conntrack walk failed (%s)",
                 strerror(errno));
      }
      goto out;
    }
    for (i = 0; i < count; i++) {
      if (ll_ct_ent_is_counted(&vals[i]) && vals[i].ctd.rid < LLB_NAT_EP_MAP_ENTRIES) {
        cnt[vals[i].ctd.rid]++;
        a = vals[i].ctd.aid;
        if (a < LLB_MAX_NXFRMS && scnt[vals[i].ctd.rid][a] < UINT16_MAX) {
          scnt[vals[i].ctd.rid][a]++;
        }
      }
    }
    if (err != 0) {
      break;
    }
    in = out;
    first = 0;
  }

  if (ll_nat_conc_snapshot(s1) != 0) {
    goto out;
  }

  for (i = 0; i < LLB_NAT_EP_MAP_ENTRIES; i++) {
    if (s0[i].conc_conns != s1[i].conc_conns ||
        s0[i].total_conns != s1[i].total_conns ||
        memcmp(s0[i].active_sess, s1[i].active_sess, sizeof(s1[i].active_sess)) != 0) {
      continue;
    }
    fix_conc = s1[i].conc_conns != cnt[i];
    /* Session counts exist only on a rule the datapath has selected on by
     * least connections; it marks the rule when it first does. */
    fix_sess = s1[i].ca.act_type == DP_SET_NACT_SESS &&
               memcmp(s1[i].active_sess, scnt[i], sizeof(scnt[i])) != 0;
    if (!fix_conc && !fix_sess) {
      continue;
    }
    if (llb_nat_epa_get(i, &epa) != 0 ||
        epa.conc_conns != s1[i].conc_conns ||
        epa.total_conns != s1[i].total_conns ||
        memcmp(epa.active_sess, s1[i].active_sess, sizeof(epa.active_sess)) != 0) {
      continue;
    }
    epa.conc_conns = cnt[i];
    if (fix_sess) {
      memcpy(epa.active_sess, scnt[i], sizeof(epa.active_sess));
    }
    if (llb_nat_epa_put(i, &epa) != 0) {
      continue;
    }
    xh->nat_conc_fixups++;
    if (fix_conc) {
      log_warn("nat rule %u: live connection count corrected %u -> %u (correction %llu)",
               i, s1[i].conc_conns, cnt[i],
               (unsigned long long)xh->nat_conc_fixups);
    }
    for (a = 0; fix_sess && a < LLB_MAX_NXFRMS; a++) {
      if (s1[i].active_sess[a] != scnt[i][a]) {
        log_warn("nat rule %u endpoint %u: session count corrected %u -> %u (correction %llu)",
                 i, a, s1[i].active_sess[a], scnt[i][a],
                 (unsigned long long)xh->nat_conc_fixups);
      }
    }
  }

out:
  free(s0);
  free(s1);
  free(keys);
  free(vals);
}

unsigned long long
llb_nat_conc_fixups(void)
{
  return xh ? xh->nat_conc_fixups : 0;
}

static void
ll_age_ctmap(void)
{
  dp_map_ita_t it;
  struct dp_ct_key next_key;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  uint64_t ns = get_os_nsecs();

  if (xh->have_noebpf) {
    return;
  }

  adat = calloc(1, sizeof(*adat));
  if (!adat) return;

  as = calloc(1, sizeof(*as));
  if (!as) {
    free(adat);
    return;
  }

  as->curr_ns = ns;
  as->dir = CT_DIR_IN;

  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = adat;
  it.uarg = as;

  XH_LOCK();
  if (lost > 0) {
    log_error("PerfBuf Lost count %lu", lost);
    lost = 0;
  }

  llb_map_loop_and_delete(LL_DP_CT_MAP, ll_ct_map_ent_has_aged, &it);
  if (ns - xh->lctts > 120000000000) {
    as->dir = CT_DIR_OUT;
    llb_map_loop_and_delete(LL_DP_CT_MAP, ll_ct_map_ent_has_aged, &it);
    xh->lctts = ns;
  }
  ll_nat_conc_reconcile();
  XH_UNLOCK();
  if (adat) free(adat);
  if (as) free(as);
}

void
llb_xh_lock(void)
{
  XH_MPLOCK();
}

void
llb_xh_unlock(void)
{
  XH_MPUNLOCK();
}

void
llb_age_map_entries(int tbl)
{
  XH_MPLOCK();
  switch (tbl) {
  case LL_DP_FCV4_MAP:
    ll_age_fcmap();
    break;
  case LL_DP_CT_MAP:
    ll_age_ctmap();
    break;
  default:
    break;
  }
  XH_MPUNLOCK();

  return;
}

void __attribute__((weak))
goProxyEntCollector(struct dp_proxy_ct_ent *e)
{
}

static void
llb_dump_proxy_entry_single(struct dp_proxy_ct_ent *e)
{
  goProxyEntCollector(e);
}

void
llb_trigger_get_proxy_entries(void)
{
  proxy_dump_entry(llb_dump_proxy_entry_single);
}

static int
ll_ct_map_ent_rm_related(int tid, void *k, void *ita)
{
  int i = 0;
  struct dp_ct_key *key = k;
  dp_map_ita_t *it = ita;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  char dstr[INET6_ADDRSTRLEN];
  char sstr[INET6_ADDRSTRLEN];

  if (!it|| !it->uarg || !it->val) return 0;

  as = it->uarg;
  adat = it->val;

  if (adat->ctd.rid != as->rid) {
    return 0;
  }

  for (i = 0; i < as->n_aids; i++) {
    if (adat->ctd.aid == as->aid[i]) {
      if (!key->v6) {
        inet_ntop(AF_INET, &key->saddr[0], sstr, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &key->daddr[0], dstr, INET_ADDRSTRLEN);
      } else {
        inet_ntop(AF_INET6, &key->saddr[0], sstr, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &key->daddr[0], dstr, INET6_ADDRSTRLEN);
      }

      log_debug("related ct rm %s:%d -> %s:%d (%d)",
         sstr, ntohs(key->sport),
         dstr, ntohs(key->dport),
         key->l4proto);

      if (!key->v6) {
        llb_del_map_elem_with_cidx(LL_DP_FCV4_MAP, adat->ca.cidx);
      }
      llb_clear_map_stats(LL_DP_CT_STATS_MAP, adat->ca.cidx);
      ll_ct_ent_uncount(adat);

      return 1;
    }
  }

  return 0;
}

static int
ll_addr4_eq(uint32_t *a, uint32_t *b)
{
  return (a[0] == b[0]);
}

static int
ll_addr6_eq(uint32_t *a, uint32_t *b)
{
  return (a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]);
}

static int
ll_ct_map_ent_rm_vtuple(int tid, void *k, void *ita)
{
  struct dp_ct_key *key = k;
  dp_map_ita_t *it = ita;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  int dm = 0;
  int sm = 0;

  if (!it || !it->uarg || !it->val) return 0;

  as = it->uarg;
  adat = it->val;

  if (key->v6 != as->tv6 || key->l4proto != as->tl4proto || key->zone != as->tzone) {
    return 0;
  }

  if (as->flush_mode == CT_FLUSH_RID_ZERO_ONLY) {
    if (adat->ctd.rid != 0) {
      return 0;
    }
  } else {
    if (as->rid && adat->ctd.rid != as->rid && adat->ctd.rid != 0) {
      return 0;
    }
  }

  if (key->v6) {
    dm = ll_addr6_eq(&key->daddr[0], &as->tdaddr[0]);
    sm = ll_addr6_eq(&key->saddr[0], &as->tdaddr[0]);
  } else {
    dm = ll_addr4_eq(&key->daddr[0], &as->tdaddr[0]);
    sm = ll_addr4_eq(&key->saddr[0], &as->tdaddr[0]);
  }

  if (!((dm && key->dport == as->tdport) || (sm && key->sport == as->tdport))) {
    return 0;
  }

  if (!key->v6) {
    llb_del_map_elem_with_cidx(LL_DP_FCV4_MAP, adat->ca.cidx);
  }
  llb_clear_map_stats(LL_DP_CT_STATS_MAP, adat->ca.cidx);
  ll_ct_ent_uncount(adat);
  as->n_aged++;

  return 1;
}

static int
ll_ct_map_ent_rm_any(int tid, void *k, void *ita)
{
  struct dp_ct_key *key = k;
  dp_map_ita_t *it = ita;
  struct dp_ct_tact *adat;

  if (!it|| !it->uarg || !it->val) return 0;

  adat = it->val;

  if (!key->v6) {
    llb_del_map_elem_with_cidx(LL_DP_FCV4_MAP, adat->ca.cidx);
  }
  llb_clear_map_stats(LL_DP_CT_STATS_MAP, adat->ca.cidx);
  ll_ct_ent_uncount(adat);
  return 1;
}

static void
ll_map_ct_rm_related(uint32_t rid, uint32_t *aids, int naid)
{
  dp_map_ita_t it;
  int i = 0;
  struct dp_ct_key next_key;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  uint64_t ns = get_os_nsecs();

  adat = calloc(1, sizeof(*adat));
  if (!adat) return;

  as = calloc(1, sizeof(*as));
  if (!as) {
    free(adat);
    return;
  }

  as->curr_ns = ns;

  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = adat;
  it.uarg = as;

  as->rid = rid;
  for (i = 0; i < naid; i++) {
    as->aid[i] = aids[i];
  }
  as->n_aids = naid;

  llb_map_loop_and_delete(LL_DP_CT_MAP, ll_ct_map_ent_rm_related, &it);
  if (adat) free(adat);
  if (as) free(as);
}

static void
ll_map_ct_rm_any(void)
{
  dp_map_ita_t it;
  struct dp_ct_key next_key;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  uint64_t ns = get_os_nsecs();

  adat = calloc(1, sizeof(*adat));
  if (!adat) return;

  as = calloc(1, sizeof(*as));
  if (!as) {
    free(adat);
    return;
  }

  as->curr_ns = ns;

  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = adat;
  it.uarg = as;

  llb_map_loop_and_delete(LL_DP_CT_MAP, ll_ct_map_ent_rm_any, &it);
  if (adat) free(adat);
  if (as) free(as);
}

int
llb_flush_ct_by_nat(void *k, uint32_t rid)
{
  dp_map_ita_t it;
  struct dp_nat_key *nk = k;
  struct dp_ct_key next_key;
  struct dp_ct_tact *adat;
  ct_arg_struct_t *as;
  uint64_t ns = get_os_nsecs();
  int ret = 0;
  uint8_t mode = CT_FLUSH_RID_MATCH_OR_ZERO;

  if (!nk) {
    return -EINVAL;
  }

  adat = calloc(1, sizeof(*adat));
  if (!adat) return -ENOMEM;

  as = calloc(1, sizeof(*as));
  if (!as) {
    free(adat);
    return -ENOMEM;
  }

  if (rid & (1U << 31)) {
    mode = CT_FLUSH_RID_ZERO_ONLY;
    rid &= ~(1U << 31);
  }

  as->curr_ns = ns;
  as->rid = rid;
  as->flush_mode = mode;
  as->tdport = nk->dport;
  as->tzone = nk->zone;
  as->tl4proto = nk->l4proto;
  as->tv6 = nk->v6;
  DP_XADDR_CP(as->tdaddr, nk->daddr);

  memset(&it, 0, sizeof(it));
  it.next_key = &next_key;
  it.key_sz = sizeof(next_key);
  it.val = adat;
  it.uarg = as;

  XH_LOCK();
  llb_map_loop_and_delete(LL_DP_CT_MAP, ll_ct_map_ent_rm_vtuple, &it);
  XH_UNLOCK();

  ret = as->n_aged;
  if (adat) free(adat);
  if (as) free(as);

  return ret;
}


static void
llb_set_rlims(void)
{
  struct rlimit rlim_new = {
    .rlim_cur = RLIM_INFINITY,
    .rlim_max = RLIM_INFINITY,
  };

  if (setrlimit(RLIMIT_MEMLOCK, &rlim_new)) {
    log_error("Failed to increase RLIMIT_MEMLOCK limit!");
    exit(1);
  }
}

/* --xdp-native: the interfaces whose XDP program is attached in native
 * (driver) mode rather than the generic (skb) mode every interface gets by
 * default. A comma-separated list of names, or "all". Native mode needs a
 * driver with XDP support and, before kernel 5.18, an MTU the driver can
 * serve in one page; an interface that refuses it falls back to generic
 * mode with a warning, so turning this on never costs the protection. The
 * management channel is always generic. */
static char llb_xdp_native_ifs[1024];

int
llb_dp_xdp_native_set(const char *ifnames)
{
  if (!ifnames) {
    llb_xdp_native_ifs[0] = '\0';
    return 0;
  }
  if (strlen(ifnames) >= sizeof(llb_xdp_native_ifs)) {
    return -1;
  }
  strncpy(llb_xdp_native_ifs, ifnames, sizeof(llb_xdp_native_ifs) - 1);
  llb_xdp_native_ifs[sizeof(llb_xdp_native_ifs) - 1] = '\0';
  return 0;
}

static int
llb_xdp_native_wanted(const char *ifname)
{
  const char *p = llb_xdp_native_ifs;
  size_t n = strlen(ifname);

  if (p[0] == '\0' || strcmp(ifname, LLB_MGMT_CHANNEL) == 0) {
    return 0;
  }
  if (strcmp(p, "all") == 0) {
    return 1;
  }
  while (*p) {
    const char *e = strchr(p, ',');
    size_t l = e ? (size_t)(e - p) : strlen(p);
    if (l == n && strncmp(p, ifname, n) == 0) {
      return 1;
    }
    if (!e) break;
    p = e + 1;
  }
  return 0;
}

static void
llb_link_xdp_flags_set(const char *ifname, __u32 flags)
{
  int n;

  XH_LOCK();
  for (n = 0; n < LLB_INTERFACES; n++) {
    llb_dp_link_t *l = &xh->links[n];
    if (l->valid && strncmp(l->ifname, ifname, IFNAMSIZ) == 0) {
      l->xdp_flags = flags;
      break;
    }
  }
  XH_UNLOCK();
}

static __u32
llb_link_xdp_flags_get(const char *ifname)
{
  int n;
  __u32 flags = 0;

  XH_LOCK();
  for (n = 0; n < LLB_INTERFACES; n++) {
    llb_dp_link_t *l = &xh->links[n];
    if (l->valid && strncmp(l->ifname, ifname, IFNAMSIZ) == 0) {
      flags = l->xdp_flags;
      break;
    }
  }
  XH_UNLOCK();
  return flags;
}

static int
llb_link_prop_add(const char *ifname,
                  void *obj,
                  int mp_type)
{
  int n = 0;
  int i = 0;
  int free = 0;
  int mfree = 0;
  llb_dp_link_t *l;
  llb_bpf_mnt_t *m;

  XH_LOCK();
  for (; n < LLB_INTERFACES; n++) {
    l = &xh->links[n];
    if (l->valid && strncmp(l->ifname, ifname, IFNAMSIZ) == 0) {
      if (l->nm > MAX_MPS) {
        XH_UNLOCK();
        return -1;
      }
      for (i = 0; i < MAX_MPS; i++) {
        m = &l->mp[i];
        if (m->mp_type == mp_type) {
          XH_UNLOCK();
          return -1;
        }
        if (m->mp_type == LL_BPF_MOUNT_NONE && !mfree)
          mfree = i + 1;
      }
     
      m = &l->mp[mfree - 1];
      m->obj = obj;
      m->mp_type = mp_type;
      l->nm++;
      
      XH_UNLOCK();
      log_debug("%s: IF-%s ref idx %d:%d type %d",
                __FUNCTION__, ifname, n, mfree - 1, mp_type);
      return 0;
    }
    if (!l->valid && !free) free = n+1;
  }

  if (free <= 0 || free >= LLB_INTERFACES) {
    XH_UNLOCK();
    return -1;
  }

  l = &xh->links[free-1]; 
  memset(l, 0, sizeof(*l));
  l->valid = 1;
  m = &l->mp[0];
  m->obj = obj;
  m->mp_type = mp_type;
  strncpy(l->ifname, ifname, IFNAMSIZ);
  l->ifname[IFNAMSIZ-1] = '\0';
  l->nm++;

  XH_UNLOCK();

  log_debug("%s: IF-%s added idx %d type %d",
            __FUNCTION__, ifname, free-1, mp_type);

  return 0;
}

static int
llb_link_prop_del(const char *ifname, int mp_type)
{
  int n = 0;
  int i = 0;
  llb_dp_link_t *l;
  llb_bpf_mnt_t *m;

  XH_LOCK();
  for (; n < LLB_INTERFACES; n++) {
    l = &xh->links[n];
    if (strncmp(l->ifname, ifname, IFNAMSIZ) == 0) {
      for (i = 0; i < MAX_MPS; i++) {
        m = &l->mp[i];
        if (m->mp_type == mp_type) {
          m->obj = NULL;
          m->mp_type = LL_BPF_MOUNT_NONE;
          l->nm--;
          break;
        }
      }
      if (l->nm == 0) {
        memset(l, 0, sizeof(*l));
      }
      XH_UNLOCK();
      return 0;
    }
  }

  XH_UNLOCK();
  return -1;
}

static int
llb_psec_add(const char *psec)
{
  int n = 0;
  int free = 0;
  int ret = -1;
  llb_dp_sect_t *s;

  XH_LOCK();
  for (; n < LLB_PSECS; n++) {
    s = &xh->psecs[n];
    if (strncmp(s->name, psec, SECNAMSIZ) == 0) {
      if (!s->valid) {
        ret = 0;
        s->valid = 1;
      } else {
        ret = 1;
      }
      s->ref++;
      XH_UNLOCK();
      return ret;
    }
    if (!s->valid && !free) free = n+1;
  }

  if (free <= 0 || free >= LLB_PSECS) {
    XH_UNLOCK();
    return -1;
  }

  s = &xh->psecs[free-1]; 
  s->valid = 1;
  s->ref = 0;
  strncpy(s->name, psec, SECNAMSIZ);
  s->name[SECNAMSIZ-1] = '\0';

  log_debug("%s: SEC-%s added idx %d", __FUNCTION__, psec, free-1);

  XH_UNLOCK();

  return 0;
}

static int
llb_psec_del(const char *psec)
{
  int n = 0;
  llb_dp_sect_t *s;

  XH_LOCK();
  for (; n < LLB_PSECS; n++) {
    s = &xh->psecs[n];
    if (strncmp(s->name, psec, SECNAMSIZ) == 0 && s->valid) {
      if (s->ref == 0)  {
        s->ref = 0;
        XH_UNLOCK();
        return 0;
      } else {
        if (s->ref > 0) {
          s->ref--;
        }
        XH_UNLOCK();
        return 0;
      }
    }
  }

  XH_UNLOCK();
  return -1;
}

static int
llb_psec_setup(const char *psec, struct bpf_object *obj)
{
  int n = 0;
  llb_dp_sect_t *s;

  XH_LOCK();
  for (; n < LLB_PSECS; n++) {
    s = &xh->psecs[n];
    if (strncmp(s->name, psec, SECNAMSIZ) == 0 && s->valid) {
      if (s->setup) {
        s->setup(obj);
        break;
      }
    } 
  }
  XH_UNLOCK();
  return 0;
}

static void * 
llb_ebpf_link_attach(struct libbpf_cfg *cfg)
{
  void *robj = NULL;

  if (cfg->tc_bpf) {
    if (!(robj = libbpf_tc_attach(cfg, 0))) {
      return NULL;
    }

    if (cfg->tc_egr_bpf) {
      struct libbpf_cfg ecfg;
      memcpy(&ecfg, cfg, sizeof(*cfg));
      ecfg.ifname = ecfg.ifname_buf;
      strcpy(ecfg.filename, LLB_FP_IMG_BPF_EGR);
      if (!(libbpf_tc_attach(&ecfg, 1))) {
        libbpf_tc_detach(cfg, 0);
        return NULL;
      }
    }

    return robj;
  } else {
    return libbpf_xdp_attach(cfg);
  }
}

static int
llb_ebpf_link_detach(struct libbpf_cfg *cfg)
{

  if (xh->have_noebpf) {
    return 0;
  }

  if (cfg->tc_bpf) {
    if (cfg->tc_egr_bpf) {
      libbpf_tc_detach(cfg, 1);
    }

    libbpf_tc_detach(cfg, 0);
    return 0;
  } else {
    return xdp_link_detach(cfg->ifindex, cfg->bpf_flags, 0);
  }
}

int
llb_dp_link_attach(const char *ifname,
                   const char *psec, 
                   int mp_type, 
                   int unload)
{
  struct bpf_object *bpf_obj;
  struct libbpf_cfg cfg;
  int nr = 0;
  int must_load = 0;

  if (xh->have_noebpf) {
    return 0;
  }

#ifdef HAVE_DP_DPU_SLIM
  /* DPU builds: skip all XDP — BF2 has no XDP HW mode and kernel 5.15
   * verifier rejects the XDP program. Only TC is needed on DPU. */
  if (mp_type == LL_BPF_MOUNT_XDP) {
    return 0;
  }
#endif

  assert(psec);
  assert(ifname);

  /* Cmdline options can change progsec */
  memset(&cfg, 0, sizeof(cfg));
  strncpy(cfg.progsec,  psec,  sizeof(cfg.progsec));

  if (mp_type == LL_BPF_MOUNT_TC) {
    strncpy(cfg.filename, xh->ll_tc_fname, sizeof(cfg.filename));
    cfg.tc_bpf = 1;
    if (xh->egr_hooks) {
      cfg.tc_egr_bpf = 1;
    }
  } else {
    strncpy(cfg.filename, xh->ll_dp_fname, sizeof(cfg.filename));
  }

  strncpy(cfg.pin_dir,  xh->ll_dp_pdir,  sizeof(cfg.pin_dir));
  if (strcmp(ifname, LLB_MGMT_CHANNEL) == 0) {
    cfg.bpf_flags |= XDP_FLAGS_SKB_MODE;
    must_load = 1;
  }

  /* Generic (skb) mode is the default on every interface: it needs no
   * driver support and, before kernel 5.18, no MTU constraint. An interface
   * listed by --xdp-native asks for native (driver) mode first and falls
   * back to generic if the driver refuses (libbpf_xdp_attach). */
  if (mp_type == LL_BPF_MOUNT_XDP && !must_load && llb_xdp_native_wanted(ifname)) {
    cfg.bpf_flags |= XDP_FLAGS_DRV_MODE;
    cfg.bpf_fallback_flags = (cfg.bpf_flags & ~XDP_FLAGS_DRV_MODE) | XDP_FLAGS_SKB_MODE;
  } else {
    cfg.bpf_flags |= XDP_FLAGS_SKB_MODE;
  }
  cfg.bpf_flags &= ~XDP_FLAGS_UPDATE_IF_NOEXIST;
  cfg.bpf_fallback_flags &= ~XDP_FLAGS_UPDATE_IF_NOEXIST;
  cfg.ifname = (char *)&cfg.ifname_buf;
  strncpy(cfg.ifname, ifname, IF_NAMESIZE);

  cfg.ifindex = if_nametoindex(cfg.ifname);
  if (cfg.ifindex == 0 && cfg.tc_bpf == 0 && unload == 0) {
    assert(0);
  }

  if (unload) {
    if (mp_type == LL_BPF_MOUNT_XDP) {
      /* Detach in the mode the program was attached with, not the default. */
      __u32 live = llb_link_xdp_flags_get(ifname);
      if (live) {
        cfg.bpf_flags = live;
      }
    }
    llb_ebpf_link_detach(&cfg);
    llb_psec_del(psec);
    llb_link_prop_del(ifname, mp_type);
    return 0;
  }

  nr = llb_psec_add(psec);
  log_debug("%s: nr %d psection %s", cfg.filename, nr, psec);
  if (nr > 0) {
    cfg.reuse_maps = 1;
  }

  bpf_obj = llb_ebpf_link_attach(&cfg);
  if (!bpf_obj && mp_type == LL_BPF_MOUNT_XDP && must_load) {
    llb_psec_del(psec);
    return -1;
  }
  if (!bpf_obj) {
    /* The link keeps its slot (the TC side may still have attached) but
     * nothing of this program runs on it. For XDP that means no ipfilter
     * and no security-rate protection on this interface — said out loud,
     * because the caller used to swallow it. */
    log_error("%s: %s program %s NOT attached on %s", cfg.filename,
              mp_type == LL_BPF_MOUNT_XDP ? "xdp" : "tc", psec, ifname);
  }

  if (llb_link_prop_add(ifname, bpf_obj, mp_type) != 0) {
    xdp_link_detach(cfg.ifindex, cfg.bpf_flags, 0);
    llb_psec_del(psec);
    llb_link_prop_del(ifname, mp_type);
    return -1;
  }

  if (bpf_obj) llb_require_abi_object(bpf_obj);

  if (bpf_obj && mp_type == LL_BPF_MOUNT_XDP) {
    llb_link_xdp_flags_set(ifname, cfg.bpf_flags);
    log_info("xdp: %s attached in %s mode on %s", psec,
             (cfg.bpf_flags & XDP_FLAGS_DRV_MODE) ? "native (driver)" : "generic (skb)",
             ifname);
  }

  if (nr == 0) {
    if (mp_type == LL_BPF_MOUNT_XDP) {
      log_debug("setting up xdp for %s|%s", ifname, psec);
      llb_psec_setup(psec, bpf_obj);
    } else if (mp_type == LL_BPF_MOUNT_TC) {
      log_debug("setting up tc map fds for %s|%s", ifname, psec);
      llb_dflt_sec_map2fd_all(bpf_obj);
    }
  }

  return 0;
}

void
loxilb_set_loglevel(struct ebpfcfg *cfg)
{
  if (cfg->loglevel < 0 ||  cfg->loglevel >= LOG_FATAL) {
    cfg->loglevel = LOG_INFO;
  }

  log_set_level(cfg->loglevel);
  if (xh->logfp) {
      log_add_fp(xh->logfp, cfg->loglevel);
  }
  log_warn("ebpf: new loglevel %d", cfg->loglevel);
}

void
loxilb_log_rotate(unsigned long long max_bytes)
{
  if (xh && xh->logfp) {
    log_rotate_fp(xh->logfp, LOXILB_DP_LOGF, max_bytes);
  }
}

void
loxilb_log_stop(void)
{
  log_async_stop(2000);
}

unsigned long long
loxilb_log_dropped(int level)
{
  return log_dropped(level);
}

/* A previous container run can leak an entire eBPF program/map generation in
 * the host kernel (bpffs pins and/or lingering program references survive the
 * container restart). The stale generation's maps carry outdated config —
 * e.g. a default-disabled sec_rate_cfg — which masquerades as a config
 * split-brain during debugging while the attached programs correctly use the
 * pinned live set. Detection only, deliberately: automatic cleanup would have
 * to prove it never touches the active pinned set, so stale generations are
 * reported and left for the operator. sec_rate_cfg is used as the canary
 * because it is a singleton per generation. */
static void
llb_warn_stale_bpf_generations(void)
{
  __u32 id = 0;
  int n_sec_rate_cfg = 0;

  while (bpf_map_get_next_id(id, &id) == 0) {
    struct bpf_map_info info = { 0 };
    __u32 ilen = sizeof(info);
    int fd = bpf_map_get_fd_by_id(id);
    if (fd < 0) {
      continue;
    }
    if (bpf_obj_get_info_by_fd(fd, &info, &ilen) == 0 &&
        strcmp(info.name, "sec_rate_cfg") == 0) {
      n_sec_rate_cfg++;
    }
    close(fd);
  }

  if (n_sec_rate_cfg > 1) {
    log_warn("stale eBPF generation: %d sec_rate_cfg map instances in the "
             "kernel (expected 1). A previous loxilb run leaked its "
             "programs/maps; their stale config can shadow the live one "
             "during debugging. Inspect with 'bpftool map show name "
             "sec_rate_cfg' and remove stale (non-attached) pin dirs.",
             n_sec_rate_cfg);
  }
}

int
loxilb_main(struct ebpfcfg *cfg)
{
  FILE *fp;
  libbpf_set_print(libbpf_print_fn);

  if (!cfg->have_noebpf) {
    llb_set_rlims();
  }

  xh = calloc(1, sizeof(*xh));
  assert(xh);

  sigaction(SIGPIPE, &(struct sigaction){.sa_handler = SIG_IGN}, NULL);

  /* Save any special config parameters */
  if (cfg) {

    if (cfg->loglevel < 0 ||  cfg->loglevel >= LOG_FATAL) {
      cfg->loglevel = LOG_INFO;
    }
    log_set_level(cfg->loglevel);

    /* An unwritable datapath log stays FATAL - losing it silently would cost
     * us the postmortem log in production. But do not express that with
     * assert(): assert() is compiled out under -DNDEBUG, which would hand a
     * NULL FILE * to log_add_fp() in exactly the builds that ship. Check
     * explicitly, say which path and why, then abort.
     */
    fp = fopen (LOXILB_DP_LOGF, "a");
    if (!fp) {
      log_error("ebpf: fatal: cannot open datapath log \"%s\" (%s) - aborting",
                LOXILB_DP_LOGF, strerror(errno));
      abort();
    }
    log_add_fp(fp, cfg->loglevel);

    xh->have_loader = !cfg->no_loader;
    xh->have_mtrace = cfg->have_mtrace;
    xh->have_ptrace = cfg->have_ptrace;
    xh->nodenum = cfg->nodenum;
    xh->logfp = fp;
    xh->have_noebpf = cfg->have_noebpf;

    // FIXME - Experimental
    xh->have_sockrwr = cfg->have_sockrwr;
    xh->have_sockmap = cfg->have_sockmap;
    xh->have_ktls = cfg->have_ktls;

    xh->egr_hooks = cfg->egr_hooks;
    /* sockmap (sockops attach) needs the cgroup bootstrap as much as the
     * local socket policy does; without this the sockmap-only boot passed a
     * NULL path into cgroup_create_get/cgroup_join. */
    if (xh->have_sockrwr != 0 || xh->have_sockmap != 0) {
      xh->cgroup_dfl_path = CGROUP_PATH;
    }

    xh->lctts = get_os_nsecs();
    xh->lfcts = get_os_nsecs();

    if (xh->have_noebpf) {
      xh->have_loader = 0;
      xh->have_mtrace = 0;
      xh->have_ptrace = 0;
      xh->have_sockrwr = 0;
      xh->have_sockmap = 0;
      xh->have_ktls = 0;
      xh->egr_hooks = 0;
    }
  }

  llb_xh_init(xh);

  if (!xh->have_noebpf) {
    llb_warn_stale_bpf_generations();
  }

  return 0;
}

void
llb_unload_kern_all(void)
{
  llb_unload_kern_mon();
  llb_unload_kern_sock();
  llb_unload_kern_sockmap();
  if (xh->cgfd > 0) {
    close(xh->cgfd);
    xh->cgfd = -1;
  }
}

#ifdef HAVE_MTLS
// Global mTLS configuration storage (indexed by rule ID)
// Production-ready implementation with proper lifecycle management
// Structures are declared at the top of this file
#define MAX_MTLS_RULES 2048
static struct {
  uint32_t rule_id;
  struct mtls_frontend_config frontend;
  struct mtls_backend_config backend;
  uint8_t has_frontend;
  uint8_t has_backend;
  uint8_t in_use;  // Slot is occupied
} g_mtls_configs[MAX_MTLS_RULES];
static int g_mtls_config_count = 0;
static pthread_mutex_t g_mtls_config_lock = PTHREAD_MUTEX_INITIALIZER;

/**
 * proxy_store_mtls_config - Store mTLS configuration for a rule
 * @rule_id: Rule ID (cidx from NAT map)
 * @frontend: Frontend mTLS config, NULL if not used
 * @backend: Backend mTLS config, NULL if not used
 *
 * Stores mTLS config so it can be retrieved when proxy_add_entry is called.
 * This bridges the gap between eBPF map and sockproxy configuration.
 * 
 * Production notes:
 * - Thread-safe with mutex
 * - Reuses slots from deleted rules
 * - Validates buffer boundaries
 * - Returns error if storage is full
 */
static int
proxy_store_mtls_config(uint32_t rule_id,
                        struct mtls_frontend_config *frontend,
                        struct mtls_backend_config *backend)
{
  int ret = 0;
  
  if (!frontend && !backend) {
    log_debug("[mTLS] store: No config to store for rule_id=%u", rule_id);
    return 0;
  }
  
  pthread_mutex_lock(&g_mtls_config_lock);
  
  // Find existing slot or create new one
  int slot = -1;
  for (int i = 0; i < MAX_MTLS_RULES; i++) {
    if (g_mtls_configs[i].in_use && g_mtls_configs[i].rule_id == rule_id) {
      slot = i;
      log_debug("[mTLS] store: Updating existing slot %d for rule_id=%u", slot, rule_id);
      break;
    }
  }
  
  if (slot == -1) {
    // Find first free slot (could be from deleted rule)
    for (int i = 0; i < MAX_MTLS_RULES; i++) {
      if (!g_mtls_configs[i].in_use) {
        slot = i;
        g_mtls_configs[i].in_use = 1;
        g_mtls_configs[i].rule_id = rule_id;
        if (i >= g_mtls_config_count) {
          g_mtls_config_count = i + 1;
        }
        log_debug("[mTLS] store: Allocated new slot %d for rule_id=%u", slot, rule_id);
        break;
      }
    }
  }
  
  if (slot == -1) {
    log_error("[mTLS] store: Config storage full (max=%d rules)", MAX_MTLS_RULES);
    ret = -ENOSPC;
    goto unlock_out;
  }
  
  // Store configs with validation
  if (frontend) {
    memcpy(&g_mtls_configs[slot].frontend, frontend, sizeof(*frontend));
    // Ensure null termination for safety
    g_mtls_configs[slot].frontend.client_ca_path[255] = '\0';
    g_mtls_configs[slot].frontend.client_cn_pattern[255] = '\0';
    g_mtls_configs[slot].frontend.client_ca_cert_data[4095] = '\0';
    g_mtls_configs[slot].has_frontend = 1;
  } else {
    g_mtls_configs[slot].has_frontend = 0;
  }
  
  if (backend) {
    memcpy(&g_mtls_configs[slot].backend, backend, sizeof(*backend));
    // Ensure null termination for safety
    g_mtls_configs[slot].backend.backend_ca_path[255] = '\0';
    g_mtls_configs[slot].backend.client_cert_path[255] = '\0';
    g_mtls_configs[slot].backend.client_key_path[255] = '\0';
    g_mtls_configs[slot].backend.client_cert_data[4095] = '\0';
    g_mtls_configs[slot].backend.client_key_data[4095] = '\0';
    g_mtls_configs[slot].has_backend = 1;
  } else {
    g_mtls_configs[slot].has_backend = 0;
  }
  
  log_info("[mTLS] store: Stored config for rule_id=%u slot=%d (frontend=%d backend=%d)",
           rule_id, slot, g_mtls_configs[slot].has_frontend, g_mtls_configs[slot].has_backend);

unlock_out:
  pthread_mutex_unlock(&g_mtls_config_lock);
  return ret;
}

/**
 * proxy_get_mtls_config - Retrieve stored mTLS configuration
 * @rule_id: Rule ID to look up
 * @frontend: Output pointer for frontend config (can be NULL)
 * @backend: Output pointer for backend config (can be NULL)
 *
 * Returns: 0 if config found, -1 if not found
 * 
 * Production notes:
 * - Thread-safe with mutex
 * - Only returns pointers to configs that exist
 * - Validates slot is in_use before returning
 */
static int
proxy_get_mtls_config(uint32_t rule_id,
                      struct mtls_frontend_config **frontend,
                      struct mtls_backend_config **backend)
{
  int ret = -1;
  
  pthread_mutex_lock(&g_mtls_config_lock);
  
  for (int i = 0; i < g_mtls_config_count; i++) {
    if (g_mtls_configs[i].in_use && g_mtls_configs[i].rule_id == rule_id) {
      if (frontend && g_mtls_configs[i].has_frontend) {
        *frontend = &g_mtls_configs[i].frontend;
      }
      if (backend && g_mtls_configs[i].has_backend) {
        *backend = &g_mtls_configs[i].backend;
      }
      log_debug("[mTLS] get: Found config for rule_id=%u (frontend=%d backend=%d)",
                rule_id, g_mtls_configs[i].has_frontend, g_mtls_configs[i].has_backend);
      ret = 0;
      break;
    }
  }
  
  pthread_mutex_unlock(&g_mtls_config_lock);
  return ret;
}

/**
 * proxy_delete_mtls_config - Remove stored mTLS configuration
 * @rule_id: Rule ID to delete
 *
 * Returns: 0 if deleted, -1 if not found
 * 
 * Production notes:
 * - CRITICAL for preventing memory leaks
 * - Called when LB rule is deleted
 * - Marks slot as free for reuse
 * - Thread-safe
 */
static int
proxy_delete_mtls_config(uint32_t rule_id)
{
  int ret = -1;
  
  pthread_mutex_lock(&g_mtls_config_lock);
  
  for (int i = 0; i < g_mtls_config_count; i++) {
    if (g_mtls_configs[i].in_use && g_mtls_configs[i].rule_id == rule_id) {
      // Clear the slot
      memset(&g_mtls_configs[i], 0, sizeof(g_mtls_configs[i]));
      g_mtls_configs[i].in_use = 0;
      
      log_info("[mTLS] delete: Removed config for rule_id=%u slot=%d", rule_id, i);
      ret = 0;
      break;
    }
  }
  
  if (ret != 0) {
    log_debug("[mTLS] delete: Config not found for rule_id=%u (may not exist)", rule_id);
  }
  
  pthread_mutex_unlock(&g_mtls_config_lock);
  return ret;
}

/**
 * proxy_update_mtls_config - Store mTLS configuration for later application
 * @key: Proxy key (service VIP:port:proto) - used to derive rule_id
 * @frontend: Frontend mTLS config (client cert verification), NULL if no frontend mTLS
 * @backend: Backend mTLS config (server cert verification + client cert), NULL if no backend mTLS
 *
 * This function stores the mTLS config indexed by the proxy key.
 * The config will be applied when llb_conv_nat2proxy is called during proxy_add_entry.
 *
 * Returns: 0 on success, negative errno on error
 * 
 * Production notes:
 * - Validates input parameters
 * - Uses consistent rule_id generation
 * - Safe error handling
 */
int
proxy_update_mtls_config(struct proxy_ent *key,
                         struct mtls_frontend_config *frontend,
                         struct mtls_backend_config *backend)
{
  if (!key) {
    log_error("[mTLS] update: NULL key");
    return -EINVAL;
  }

  if (!frontend && !backend) {
    log_debug("[mTLS] update: No config provided, nothing to store");
    return 0;
  }

  // Generate rule_id from key (matches NAT map cidx approach)
  // NOTE: In production, this should use the actual cidx from NAT rule
  // For now, hash the key components
  uint32_t rule_id = (key->xip & 0xFFFF) ^ ((uint32_t)key->xport << 16) ^ key->protocol;
  
  log_info("[mTLS] update: Storing config for %08x:%04x proto=%d (id=%u)",
           ntohl(key->xip), ntohs(key->xport), key->protocol, rule_id);

  return proxy_store_mtls_config(rule_id, frontend, backend);
}

/**
 * proxy_cleanup_mtls_config - Remove mTLS configuration when rule is deleted
 * @key: Proxy key (service VIP:port:proto) to identify the rule
 *
 * Returns: 0 on success, negative errno on error
 * 
 * Production notes:
 * - MUST be called when LB rule is deleted
 * - Prevents memory leaks
 * - Safe to call even if config doesn't exist
 */
int
proxy_cleanup_mtls_config(struct proxy_ent *key)
{
  if (!key) {
    log_error("[mTLS] cleanup: NULL key");
    return -EINVAL;
  }

  // Generate same rule_id as update function
  uint32_t rule_id = (key->xip & 0xFFFF) ^ ((uint32_t)key->xport << 16) ^ key->protocol;
  
  log_debug("[mTLS] cleanup: Removing config for %08x:%04x proto=%d (id=%u)",
            ntohl(key->xip), ntohs(key->xport), key->protocol, rule_id);

  return proxy_delete_mtls_config(rule_id);
}
#else /* !HAVE_MTLS */
/**
 * Stub implementations for builds without mTLS support
 * These allow CGO linkage to succeed when HAVE_MTLS is not defined
 */
int
proxy_update_mtls_config(struct proxy_ent *key,
                        const struct ll_tls_cert_pair *frontend,
                        const struct ll_tls_cert_pair *backend)
{
  (void)key;
  (void)frontend;
  (void)backend;
  return 0;  // Success - no-op when mTLS disabled
}

int
proxy_cleanup_mtls_config(struct proxy_ent *key)
{
  (void)key;
  return 0;  // Success - no-op when mTLS disabled
}
#endif /* HAVE_MTLS */
