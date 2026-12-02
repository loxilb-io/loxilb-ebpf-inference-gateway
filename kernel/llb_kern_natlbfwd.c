/*
 *  llb_kern_nat.c: LoxiLB Kernel eBPF Stateful NAT/LB Processing
 *  Copyright (c) 2022-2025 LoxiLB Authors
 * 
 * SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
 */
static void __always_inline
dp_do_dec_nat_sess(void *ctx, struct xfi *xf, __u32 rule, __u16 aid)
{
  struct dp_nat_epacts *epa;
  epa = bpf_map_lookup_elem(&nat_ep_map, &rule);
  if (epa != NULL && epa->ca.act_type == DP_SET_NACT_SESS) {
#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_lock(&epa->lock);
#endif
    if (aid < LLB_MAX_NXFRMS && epa->active_sess[aid] > 0) {
      epa->active_sess[aid]--;
    }
#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_unlock(&epa->lock);
#endif
  }
}

static int __always_inline
dp_sel_nat_ep(void *ctx, struct xfi *xf, struct dp_proxy_tacts *act)
{
  uint16_t sel = -1;
  uint16_t n = 0;
  uint16_t i = 0;
  struct mf_xfrm_inf *nxfrm_act;
  __u16 rule_num = act->ca.cidx;

  /* NAT_LB_SEL_PRIO (WRR) is realized as plain round-robin over the
   * weight-replicated nxfrms slots that the control plane already expanded
   * (see rules.go LB2DP prio branch: each EP gets weight*MAX/100 slots). The
   * kern selector has no dedicated PRIO case, so without this a sel_type=2 rule
   * falls through with sel=-1 -> xf->pm.nf=0 -> SYN dropped (no DNAT). */
  if (act->sel_type == NAT_LB_SEL_RR || act->sel_type == NAT_LB_SEL_PRIO) {
    BPF_TRACE_PRINTK("[NAT-LB] Round Robin selection");
#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_lock(&act->lock);
#endif
    i = act->sel_hint;

    while (n < LLB_MAX_NXFRMS) {
      if (i >= 0 && i < LLB_MAX_NXFRMS) {
        nxfrm_act = &act->nxfrms[i];
        if (nxfrm_act->inactive == 0) {
          act->sel_hint = (i + 1) % LLB_MAX_NXFRMS;
          sel = i;
          break;
        }
      }
      i++;
      if (i >= LLB_MAX_NXFRMS)  i = 0;
      n++;
    }
#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_unlock(&act->lock);
#endif
  } else if (act->sel_type == NAT_LB_SEL_HASH) {
    sel = dp_get_pkt_hash(ctx) % act->nxfrm;
    if (sel >= 0 && sel < LLB_MAX_NXFRMS) {
      /* Fall back if hash selection gives us a deadend */
      if (act->nxfrms[sel].inactive) {
        sel = (uint16_t)(-1);  // Reset to indicate no active found
        for (i = 0; i < LLB_MAX_NXFRMS; i++) {
          if (act->nxfrms[i].inactive == 0) {
            sel = i;
            break;
          }
        }
      }
    }
#ifndef HAVE_DP_DPU_SLIM
  } else if (act->sel_type == NAT_LB_SEL_N3) {
    if (xf->tm.tun_type == LLB_TUN_GTP) {
      sel = dp_get_tun_hash(xf) % act->nxfrm;
      if (sel >= 0 && sel < LLB_MAX_NXFRMS) {
        /* Fall back if hash selection gives us a deadend */
        if (act->nxfrms[sel].inactive) {
          for (i = 0; i < LLB_MAX_NXFRMS; i++) {
            if (act->nxfrms[i].inactive == 0) {
              sel = i;
              break;
            }
          }
        }
      }
    }
#endif
  } else if (act->sel_type == NAT_LB_SEL_RR_PERSIST) {
    __u64 now = bpf_ktime_get_ns();
    __u64 base;
    __u64 tfc = 0;

#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_lock(&act->lock);
#endif
    if (act->base_to == 0 || now - act->lts > act->pto) {
      act->base_to = now;
    }
    base = act->base_to;
    if (act->pto) {
      tfc = base/act->pto;
    } else {
      act->pto = NAT_LB_PERSIST_TIMEOUT;
      tfc = base/NAT_LB_PERSIST_TIMEOUT;
    }
#ifdef HAVE_DP_PERSIST_TFC
    sel = (xf->l34m.saddr4 & 0xff) ^  ((xf->l34m.saddr4 >> 24) & 0xff) ^ (tfc & 0xff);
#else
    sel = (xf->l34m.saddr4 & 0xff) ^ ((xf->l34m.saddr4 >> 24) & 0xff);
#endif
    sel %= act->nxfrm;
    act->lts = now;
#ifndef HAVE_DP_DPU_SLIM
    bpf_spin_unlock(&act->lock);
#endif
    if (sel >= 0 && sel < LLB_MAX_NXFRMS) {
      if (act->nxfrms[sel].inactive) {
#ifdef HAVE_DP_PERSIST_TFC
        sel = ((xf->l34m.saddr4 >> 8) & 0xff) ^  ((xf->l34m.saddr4 >> 16) & 0xff) ^ (tfc & 0xff);
#else
        sel = ((xf->l34m.saddr4 >> 8) & 0xff) ^  ((xf->l34m.saddr4 >> 16) & 0xff);
#endif
        sel %= act->nxfrm;
        if (sel >= 0 && sel < LLB_MAX_NXFRMS) {
          /* Fall back if two-level hash selection gives us a deadend */
          if (act->nxfrms[sel].inactive) {
            for (i = 0; i < LLB_MAX_NXFRMS; i++) {
              if (act->nxfrms[i].inactive == 0) {
                sel = i;
                break;
              }
            }
          }
        }
      }
    }
  } else if (act->sel_type == NAT_LB_SEL_LC) {
    struct dp_nat_epacts *epa;
    __u32 key = rule_num;
    __u32 lc = 0;
    epa = bpf_map_lookup_elem(&nat_ep_map, &key);
    if (epa != NULL) {
      epa->ca.act_type = DP_SET_NACT_SESS;
#ifndef HAVE_DP_DPU_SLIM
      bpf_spin_lock(&epa->lock);
#endif
      for (i = 0; i < LLB_MAX_NXFRMS/2; i++) {
        nxfrm_act = &act->nxfrms[i];
        if (nxfrm_act->inactive == 0) {
          __u32 as = epa->active_sess[i];
          if (lc > as || sel == (uint16_t)(-1)) {
            sel = i;
            lc = as;
          }
        }
      }
      if (sel >= 0 && sel < LLB_MAX_NXFRMS/2) {
        epa->active_sess[sel]++;
      }
#ifndef HAVE_DP_DPU_SLIM
      bpf_spin_unlock(&epa->lock);
#endif
    }
  }

  BPF_TRACE_PRINTK("[NAT] lb-sel %d", sel);

  return sel;
}

static int __always_inline
dp_do_nat(void *ctx, struct xfi *xf)
{
  struct dp_nat_key key;
  struct mf_xfrm_inf *nxfrm_act;
  struct dp_proxy_tacts *act;
  int sel;

  if (xf->pm.l4fin || xf->pm.il4fin) {
    return 0;
  }

  memset(&key, 0, sizeof(key));
  key.mark = xf->pm.dp_mark;

  if (!(key.mark & LLB_MARK_NAT)) {
    DP_XADDR_CP(key.daddr, xf->l34m.daddr);
    if (xf->l34m.nw_proto != IPPROTO_ICMP) {
      key.dport = xf->l34m.dest;
    } else {
      key.dport = 0;
    }
    key.zone = xf->pm.zone;
    key.l4proto = xf->l34m.nw_proto;
    if (xf->l2m.dl_type == bpf_ntohs(ETH_P_IPV6)) {
      key.v6 = 1;
    }

    if (key.mark & (LLB_MARK_SRC | LLB_MARK_SNAT_EGR | LLB_MARK_NAT)) {
      key.mark = 0;
    }
  }

  BPF_TRACE_PRINTK("[NAT] lookup--");

  xf->pm.table_id = LL_DP_NAT_MAP;

  act = bpf_map_lookup_elem(&nat_map, &key);
  if (!act) {
    /* Default action - Nothing to do */
    BPF_DBG_PRINTK("[NAT] lkup miss");
    xf->pm.nf &= ~LLB_NAT_SRC;
    return 0;
  }

  xf->pm.phit |= LLB_DP_NAT_HIT;
  BPF_TRACE_PRINTK("[NAT] action %d pipe %x",
                   act->ca.act_type, xf->pm.pipe_act);

  if (act->opflags & NAT_LB_OP_CHKSRC) {
    __u32 bm = (1 << act->ca.cidx) & 0xffffff;
    if (!(xf->pm.dp_mark & bm)) {
      LLBS_PPLN_DROPC(xf, LLB_PIPE_RC_ACT_UNK);
      return 1;
    }
  }

  if (act->ca.act_type == DP_SET_SNAT ||
      act->ca.act_type == DP_SET_DNAT) {
    int at_limit = 0;

    /* Octavia connectionLimit gate: refuse-by-drop at SYN time.
     * act->conn_limit == 0 means unlimited (legacy / back-compat). The live per-rule
     * concurrent-connection count (conc_conns) lives in the rule-index-keyed nat_ep_map
     * and is maintained selector-agnostically on CT-create/teardown (llb_kern_ct.c). When
     * it has reached the configured ceiling, sel stays -1 so control falls into the no-EP
     * refuse branch below (xf->pm.nf = 0): the SYN is not NAT'd, not forwarded, and NO CT is
     * created — so conc_conns is NOT incremented for the refused SYN and the N in-flight
     * connections are untouched. A slot frees on the next CT-teardown decrement. This is the
     * SAME live count the stats active_connections endpoint reads.
     *
     * The gate comes before the endpoint is selected, and a refused SYN selects none. A
     * selector takes something for the SYN it picks an endpoint for: least-connections
     * counts a session on that endpoint (active_sess), round robin moves its hint on. A
     * refused SYN creates no CT, so no teardown gives that back. Selected first, each
     * refused SYN, and each retransmission of it, left a session no connection holds:
     * least-connections saw that endpoint busier than it was until user space next
     * compared the rule with its connections and corrected the count. */
    sel = (uint16_t)(-1);
    if (act->conn_limit != 0) {
      __u32 climit_key = act->ca.cidx;
      struct dp_nat_epacts *cepa = bpf_map_lookup_elem(&nat_ep_map, &climit_key);
      if (cepa != NULL && cepa->conc_conns >= act->conn_limit) {
        at_limit = 1;
        BPF_TRACE_PRINTK("[NAT] conn-limit hit: conc=%u limit=%u",
                         cepa->conc_conns, act->conn_limit);
      }
    }
    if (!at_limit) {
      sel = dp_sel_nat_ep(ctx, xf, act);
    }

    xf->nm.dsr = act->ca.oaux ? 1: 0;
    xf->nm.cdis = act->cdis ? 1: 0;
    xf->nm.ppv2 = act->ppv2 ? 1: 0;
    xf->pm.nf = act->ca.act_type == DP_SET_SNAT ? LLB_NAT_SRC : LLB_NAT_DST;
    xf->nm.npmhh = act->npmhh;
    xf->nm.pmhh[0] = act->pmhh[0];
    xf->nm.pmhh[1] = act->pmhh[1];
    xf->nm.pmhh[2] = act->pmhh[2];  // LLB_MAX_MHOSTS

    xf->pm.dp_mark &= ~LLB_MARK_SNAT_EGR;

    /* FIXME - Do not select inactive end-points 
     * Need multi-passes for selection
     */
    if (sel >= 0 && sel < LLB_MAX_NXFRMS) {
      nxfrm_act = &act->nxfrms[sel];

      DP_XADDR_CP(xf->nm.nxip, nxfrm_act->nat_xip);
      DP_XADDR_CP(xf->nm.nrip, nxfrm_act->nat_rip);
      xf->nm.nxport = nxfrm_act->nat_xport;
      xf->nm.nv6 = nxfrm_act->nv6 ? 1: 0;
      xf->nm.sel_aid = sel;
      xf->nm.ito = act->ito;
      xf->pm.rule_id =  act->ca.cidx;
      /* Rule-attached policer: dp_ing has already run (and consumed the port
       * ipolid), so a rule polid discovered here is enforced by a separate
       * policer call after the CT stage. CT-create persists it per-flow.
       */
      xf->qm.rpolid = act->polid;
      BPF_TRACE_PRINTK("[NAT] action %x", xf->pm.nf);
      /* Special case related to host-dnat */
      if (!xf->nm.nv6 && xf->l34m.saddr4 == xf->nm.nxip4 && xf->pm.nf == LLB_NAT_DST) {
        xf->nm.nxip4 = 0;
      }
    } else {
      /* Backend selection failed - no L4 trace here, will be caught in CT */
      xf->pm.nf = 0;
    }

  } else { 
    LLBS_PPLN_DROPC(xf, LLB_PIPE_RC_ACT_UNK);
  }

  return 1;
}
