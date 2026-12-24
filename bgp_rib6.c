/*
 * bgp_rib6.c - IPv6 unicast (RFC 4760, RFC 2545)
 *
 * The routes of the peers that negotiated IPv6 unicast, and our own
 * networks (bgp ipv6-unicast network). One path per peer and prefix; the
 * best path (bgp_rib6_select_best) goes into the main IPv6 table (when install is
 * on), with equal paths beside it ("bgp ipv6-unicast maximum-paths",
 * bgp_rib6_multipath), and to the other IPv6 peers, in MP_REACH_NLRI with an IPv6 next hop:
 *   to eBGP, or for our own networks: our address (bgp ipv6-unicast
 *   next-hop, else the first global IPv6 address of the interface towards
 *   the peer); to iBGP: unchanged.
 * iBGP routes go to iBGP peers only by route reflection (RFC 4456, as for
 * IPv4: bgp_rr.c), with ORIGINATOR_ID and CLUSTER_LIST.
 * Inbound and outbound filters: bgp_policy.c. NO_EXPORT and NO_ADVERTISE apply.
 * Not kept over graceful restart: the paths go with the session.
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip6.h>

static inline bgp_rib6_path_t *
bgp_rib6_path (u32 i)
{
  return i == ~0 ? 0 : pool_elt_at_index (bgp_get_main ()->rib6_paths, i);
}

static bgp_rib6_prefix_t *
bgp_rib6_find (ip6_address_t *prefix, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_key_t k = { .prefix = *prefix, .len = len };
  uword *p;

  if (!bm->rib6_hash_ready)
    return 0;
  p = mhash_get (&bm->rib6_hash, &k);
  return p ? pool_elt_at_index (bm->rib6_prefixes, p[0]) : 0;
}

/* A path the decision process may use: not RPKI invalid with
 * reject-invalid on (bgp_rpki.c), and its next hop is not reached through the
 * route itself (RFC 4271 9.1.2.1) */
u8
bgp_rib6_usable (bgp_rib6_path_t *p)
{
  return !p->nh_self && !(p->rpki == BGP_RPKI_INVALID && !p->local &&
			  bgp_get_main ()->rpki_reject_invalid);
}

/* Is the global next hop an address in the path's own prefix? */
static u8
bgp_rib6_nh_inside (bgp_rib6_path_t *p)
{
  ip6_address_t m, a = p->nh, b = p->prefix;

  if (p->local || ip6_address_is_zero (&p->nh))
    return 0;
  ip6_address_mask_from_width (&m, p->len);
  ip6_address_mask (&a, &m);
  ip6_address_mask (&b, &m);
  return ip6_address_is_equal (&a, &b);
}

/* For such a path: does nothing more specific than its prefix lead to the next
 * hop? Then the route would, once it is in the FIB. As for IPv4 (bgp_nh_resolve,
 * bgp_rib_path_usable), but a connected subnet wins from the route. */
static u8
bgp_rib6_nh_self (bgp_rib6_path_t *p)
{
  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP6, .fp_len = 128,
		       .fp_addr.ip6 = p->nh };
  fib_node_index_t fei = fib_table_lookup (0, &pfx);

  /* Made by the FIB to track a next hop: it forwards as its cover does */
  while (fei != FIB_NODE_INDEX_INVALID &&
	 fib_entry_get_best_source (fei) == FIB_SOURCE_RR)
    {
      const fib_prefix_t *e = fib_entry_get_prefix (fei);
      if (!e->fp_len)
	break;
      fei = fib_table_get_less_specific (0, e);
    }
  if (fei == FIB_NODE_INDEX_INVALID)
    return 1;
  u16 len = fib_entry_get_prefix (fei)->fp_len;
  return len < p->len ||
	 (len == p->len &&
	  !(fib_entry_get_flags (fei) & FIB_ENTRY_FLAG_CONNECTED));
}

/* < 0: a is better, on the steps before MED: not long-lived stale (RFC 9494
 * 4.2), local preference, our own, AS
 * path length, origin. */
static int
bgp_rib6_cmp_pre_med (bgp_rib6_path_t *a, bgp_rib6_path_t *b)
{
  /* Confederation segments are not counted (RFC 5065 5.3), an AS_SET is 1 */
  u32 la = vec_len (a->as_path) - a->confed_len + a->as_set;
  u32 lb = vec_len (b->as_path) - b->confed_len + b->as_set;

  int ll_a = (a->wk & BGP_WK_LLGR_STALE) != 0;
  int ll_b = (b->wk & BGP_WK_LLGR_STALE) != 0;

  if (ll_a != ll_b)
    return ll_a - ll_b;
  if (a->local_pref != b->local_pref)
    return a->local_pref > b->local_pref ? -1 : 1;
  if (a->local != b->local)
    return a->local ? -1 : 1;
  if (la != lb)
    return la < lb ? -1 : 1;
  return (int) a->origin - (int) b->origin;
}

/* After MED: external over internal (iBGP, and the confederation: RFC 5065
 * 5.3), BGP identifier (the ORIGINATOR_ID of a reflected route, RFC 4456 9),
 * shorter CLUSTER_LIST, peer address. */
static int
bgp_rib6_cmp_tiebreak (bgp_rib6_path_t *a, bgp_rib6_path_t *b)
{
  int na = a->from_ibgp || a->from_confed, nb = b->from_ibgp || b->from_confed;
  u32 ia = clib_net_to_host_u32 (a->originator_id ? a->originator_id :
						     a->peer_bgp_id);
  u32 ib = clib_net_to_host_u32 (b->originator_id ? b->originator_id :
						     b->peer_bgp_id);

  if (na != nb)
    return na - nb;
  if (ia != ib)
    return ia < ib ? -1 : 1;
  if (a->cluster_len != b->cluster_len)
    return a->cluster_len < b->cluster_len ? -1 : 1;
  return bgp_addr_cmp (&a->peer_addr, &b->peer_addr);
}

/* MED only orders paths of one neighbouring AS: a path beaten on MED is
 * dropped first, else the result would depend on the order of arrival (as
 * bgp_rib_select_best). */
static u32
bgp_rib6_select_best (u32 *paths)
{
  u32 best = ~0, *pi, *pj;

  vec_foreach (pi, paths)
    {
      bgp_rib6_path_t *e = bgp_rib6_path (*pi), *b = bgp_rib6_path (best);
      u8 med_beaten = 0;
      int c;

      if (!bgp_rib6_usable (e))
	continue;
      vec_foreach (pj, paths)
	{
	  bgp_rib6_path_t *o = bgp_rib6_path (*pj);
	  if (bgp_rib6_usable (o) && o->neighbor_as == e->neighbor_as &&
	      o->med < e->med &&
	      bgp_rib6_cmp_pre_med (o, e) == 0)
	    med_beaten = 1;
	}
      if (med_beaten)
	continue;
      if (b)
	{
	  if (!(c = bgp_rib6_cmp_pre_med (e, b)))
	    c = bgp_rib6_cmp_tiebreak (e, b);
	  if (c > 0)
	    continue;
	}
      best = *pi;
    }
  return best;
}

static void
bgp_rib6_why_path (bgp_rib6_path_t *p, bgp_why_path_t *w)
{
  *w = (bgp_why_path_t){
    .peer = &p->peer_addr,
    .local_pref = p->local_pref,
    .as_len = vec_len (p->as_path) - p->confed_len + p->as_set,
    .med = p->med,
    .neighbor_as = p->neighbor_as,
    .id = p->originator_id ? p->originator_id : p->peer_bgp_id,
    .cluster_len = p->cluster_len,
    .own = p->local,
    .llgr = (p->wk & BGP_WK_LLGR_STALE) != 0,
    .origin = p->origin,
    .internal = p->from_ibgp || p->from_confed,
    .v6 = 1,
  };
}

/* Why path pi of rp is, or is not, the best (as bgp_rib6_select_best) */
u8 *
format_bgp_rib6_why (u8 *s, va_list *args)
{
  bgp_rib6_prefix_t *rp = va_arg (*args, bgp_rib6_prefix_t *);
  u32 pi = va_arg (*args, u32);
  bgp_rib6_path_t *p = bgp_rib6_path (pi), *o;
  u32 *rest = 0, *pj, other = ~0;
  bgp_why_path_t wp, wo;

  if (p->nh_self)
    return format (s, "not used: next hop %U resolves through this prefix",
		   format_ip6_address, &p->nh);
  if (!bgp_rib6_usable (p))
    return format (s, "not used: RPKI invalid, and reject-invalid is on");
  if (p->multipath)
    s = format (s, "multipath, in the FIB with the best path; ");
  bgp_rib6_why_path (p, &wp);
  if (pi == rp->best)
    {
      vec_foreach (pj, rp->paths)
	if (*pj != pi)
	  vec_add1 (rest, *pj);
      other = bgp_rib6_select_best (rest);
      vec_free (rest);
      if (other == ~0)
	return format (s, "best: the only path");
      bgp_rib6_why_path (bgp_rib6_path (other), &wo);
      return bgp_why_step (format (s, "best: "), &wp, &wo, 1);
    }
  vec_foreach (pj, rp->paths)
    {
      o = bgp_rib6_path (*pj);
      if (bgp_rib6_usable (o) && o->neighbor_as == p->neighbor_as &&
	  o->med < p->med && bgp_rib6_cmp_pre_med (o, p) == 0 &&
	  (other == ~0 || o->med < bgp_rib6_path (other)->med))
	other = *pj;
    }
  if (other == ~0)
    other = rp->best;
  if (other == ~0)
    return format (s, "not best: no path is selected");
  bgp_rib6_why_path (bgp_rib6_path (other), &wo);
  return bgp_why_step (format (s, "not best: "), &wp, &wo, 0);
}

/* May the path go to this session? */
static u8
bgp_rib6_may_advertise (bgp_session_t *to, bgp_rib6_path_t *p)
{
  if (!to->mp_reach_ipv6_unicast || to->state != BGP_STATE_ESTABLISHED)
    return 0;
  if (p->local)
    return 1;
  if (p->wk & BGP_WK_NO_ADVERTISE)
    return 0;
  /* RFC 9494 4.3: to LLGR speakers only */
  if ((p->wk & BGP_WK_LLGR_STALE) && !to->peer_llgr)
    return 0;
  if (bgp_wk_no_export (p->wk, to))
    return 0;
  if (to->session_index == p->session_index)
    return 0;
  /* iBGP to iBGP: only reflected (RFC 4456) */
  return !(p->from_ibgp && bgp_session_is_ibgp (to)) ||
	 bgp_rr_may_reflect (p->session_index, to);
}

/* Our IPv6 next hop towards a session: the configured one, else our end of
 * an IPv6 session, else the first
 * global address of the interface the peer is reached through. */
int
bgp_rib6_local_nh (bgp_session_t *s, ip6_address_t *nh)
{
  bgp_main_t *bm = bgp_get_main ();
  ip6_address_t *a;

  if (!ip6_address_is_zero (&s->source_ip6))
    {
      *nh = s->source_ip6;
      return 1;
    }
  if (!ip6_address_is_zero (&bm->ipv6_next_hop))
    {
      *nh = bm->ipv6_next_hop;
      return 1;
    }
  if (!ip46_address_is_ip4 (&s->local_addr))
    {
      *nh = s->local_addr.ip6;
      return 1;
    }
  u32 sw_if_index = bgp_addr_egress (&s->remote_addr);
  if (sw_if_index == ~0)
    return 0;
  a = ip6_interface_first_address (&ip6_main, sw_if_index);
  if (!a)
    return 0;
  *nh = *a;
  return 1;
}

static inline u8
bgp_rib6_is_internal (bgp_rib6_path_t *p)
{
  return p->from_ibgp || p->from_confed;
}

/* ECMP ("bgp ipv6-unicast maximum-paths"), as bgp_rib_multipath for IPv4:
 * the paths of rp that go in the FIB with the best, best first. A path
 * qualifies when it is as good as the best up to the tie-breakers: same
 * LOCAL_PREF, AS_PATH length and ORIGIN, both internal or both external,
 * from the same neighbouring AS with the same MED (with "relax": from any
 * AS, not beaten on MED within its own), and has another next hop. Our own
 * routes are not combined. */
static u32 *
bgp_rib6_multipath (bgp_rib6_prefix_t *rp)
{
  static u32 *mp; /* main thread only */
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *b = bgp_rib6_path (rp->best), *e, *o, *m;
  u32 *pi, *pj, i, j;

  vec_reset_length (mp);
  if (!b)
    return mp;
  vec_add1 (mp, rp->best);
  if (bm->ipv6_max_paths <= 1 || b->local)
    return mp;

  vec_foreach (pi, rp->paths)
    {
      u8 skip = 0;
      if (*pi == rp->best)
	continue;
      e = bgp_rib6_path (*pi);
      if (e->local || !bgp_rib6_usable (e) || bgp_rib6_cmp_pre_med (e, b) ||
	  bgp_rib6_is_internal (e) != bgp_rib6_is_internal (b))
	continue;
      if (e->neighbor_as == b->neighbor_as)
	skip = e->med != b->med;
      else if (!bm->ipv6_multipath_relax)
	skip = 1;
      else
	vec_foreach (pj, rp->paths)
	  {
	    o = bgp_rib6_path (*pj);
	    if (bgp_rib6_usable (o) && o->neighbor_as == e->neighbor_as &&
		o->med < e->med && bgp_rib6_cmp_pre_med (o, e) == 0)
	      skip = 1;
	  }
      for (i = 0; i < vec_len (mp) && !skip; i++)
	{
	  m = bgp_rib6_path (mp[i]);
	  skip = ip6_address_is_equal (&m->nh, &e->nh) &&
		 ip6_address_is_equal (&m->nh_ll, &e->nh_ll);
	}
      if (!skip)
	vec_add1 (mp, *pi);
    }

  /* The rest in tie-breaker order, then the first maximum-paths */
  for (i = 2; i < vec_len (mp); i++)
    for (j = i; j > 1 && bgp_rib6_cmp_tiebreak (bgp_rib6_path (mp[j]),
						 bgp_rib6_path (mp[j - 1])) < 0;
	 j--)
      {
	u32 t = mp[j];
	mp[j] = mp[j - 1];
	mp[j - 1] = t;
      }
  if (vec_len (mp) > bm->ipv6_max_paths)
    vec_set_len (mp, bm->ipv6_max_paths);
  return mp;
}

static void
bgp_rib6_fib_unprogram (bgp_rib6_prefix_t *rp)
{
  bgp_main_t *bm = bgp_get_main ();
  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP6,
		       .fp_len = rp->len,
		       .fp_addr.ip6 = rp->prefix };

  if (!rp->installed)
    return;
  bgp_main_thread_lock ();
  fib_table_entry_delete (0, &pfx, bm->ipv4_fib_source);
  bgp_main_thread_unlock ();
  rp->installed = 0;
  bm->rib6_installed--;
  vec_free (rp->inst);
}

/* The FIB entry: the best path and its multipaths (mp, best first) */
static void
bgp_rib6_fib_program (bgp_rib6_prefix_t *rp, u32 *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *best = bgp_rib6_path (rp->best), *p;
  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP6,
		       .fp_len = rp->len,
		       .fp_addr.ip6 = rp->prefix };
  fib_route_path_t *paths = 0, *path;
  ip6_address_t *want = 0;
  u32 *pi;

  if (!best || best->local || bm->ipv6_install_off)
    {
      bgp_rib6_fib_unprogram (rp);
      return;
    }
  vec_foreach (pi, mp)
    {
      p = bgp_rib6_path (*pi);
      vec_add1 (want, p->nh);
      vec_add1 (want, p->nh_ll);
    }
  if (rp->installed && vec_is_equal (want, rp->inst))
    {
      vec_free (want);
      return;
    }

  vec_foreach (pi, mp)
    {
      p = bgp_rib6_path (*pi);
      vec_add2 (paths, path, 1);
      clib_memset (path, 0, sizeof (*path));
      path->frp_proto = DPO_PROTO_IP6;
      path->frp_weight = 1;
      path->frp_fib_index = 0;
      if (!ip6_address_is_zero (&p->nh))
	{
	  /* Global next hop: recursive */
	  path->frp_addr.ip6 = p->nh;
	  path->frp_sw_if_index = ~0;
	}
      else
	{
	  /* Link-local only (RFC 2545): through the interface towards the
	   * peer */
	  path->frp_addr.ip6 = p->nh_ll;
	  bgp_session_t *s = bgp_session_get (p->session_index, 0);
	  path->frp_sw_if_index =
	    bgp_addr_egress (s ? &s->remote_addr : &p->peer_addr);
	}
    }
  bgp_main_thread_lock ();
  fib_table_entry_update (0, &pfx, bm->ipv4_fib_source, FIB_ENTRY_FLAG_NONE,
			  paths);
  bgp_main_thread_unlock ();
  vec_free (paths);
  if (!rp->installed)
    bm->rib6_installed++;
  rp->installed = 1;
  vec_free (rp->inst);
  rp->inst = want;
}

/* The FIB follows the best path and its multipaths, and the paths know since
 * when they are in it */
static void
bgp_rib6_fib_sync (bgp_rib6_prefix_t *rp)
{
  u32 *mp = bgp_rib6_multipath (rp), *pi;
  f64 now = vlib_time_now (vlib_get_main ());

  bgp_rib6_fib_program (rp, mp);
  vec_foreach (pi, rp->paths)
    {
      bgp_rib6_path_t *p = bgp_rib6_path (*pi);
      u8 in = rp->installed && vec_search (mp, *pi) != ~0;
      p->multipath = in && *pi != rp->best;
      if (!in)
	p->installed = 0;
      else if (!p->installed)
	p->installed = now;
    }
}

/* The path to a session, if it may have it. 0: not sent. path_id: for an
 * ADD-PATH peer. */
static int
bgp_rib6_announce (bgp_session_t *s, bgp_rib6_path_t *best, u32 path_id)
{
  bgp_policy_route_t r;

  if (!best || !bgp_rib6_may_advertise (s, best) || !bgp_policy_out6 (s, best, &r))
    return 0;
  int sent = bgp_send_ipv6_announce (s, best, &r, path_id);
  bgp_policy_route_free (&r);
  return sent;
}

/* default-originate: the peer gets our ::/0, not a learned one */
static inline u8
bgp_rib6_ours_instead (bgp_session_t *s, bgp_rib6_prefix_t *rp)
{
  return !rp->len && bgp_default_originated (s, 1);
}

/* --- ADD-PATH send (RFC 7911), as bgp_rib.c for IPv4 -------------------
 *
 * A peer with ADD-PATH send for IPv6 gets every usable path of a prefix, each
 * with path ID = its pool index + 1, not only the best. rp->adv_ids holds the
 * paths offered last time, the same for every such peer: an ID that leaves
 * it is withdrawn. */

static void
bgp_rib6_candidates (bgp_rib6_prefix_t *rp, u32 **cand)
{
  u32 *pi;

  vec_reset_length (*cand);
  vec_foreach (pi, rp->paths)
    if (bgp_rib6_usable (bgp_rib6_path (*pi)))
      vec_add1 (*cand, *pi);
}

/* One ADD-PATH peer: send the paths in cand (all, or only those new or
 * changed since old), withdraw the IDs in old that are gone or not allowed */
static void
bgp_rib6_addpath_send (bgp_session_t *s, bgp_rib6_prefix_t *rp, u32 *cand,
		       u32 *old, u32 changed, u8 all)
{
  u32 *pi;

  vec_foreach (pi, cand)
    {
      u8 was = vec_search (old, *pi) != ~0;
      if (!all && was && *pi != changed)
	continue; /* unchanged, sent before */
      if (!bgp_rib6_announce (s, bgp_rib6_path (*pi), *pi + 1) && was)
	bgp_send_ipv6_withdraw (s, &rp->prefix, rp->len, *pi + 1);
    }
  vec_foreach (pi, old)
    if (vec_search (cand, *pi) == ~0)
      bgp_send_ipv6_withdraw (s, &rp->prefix, rp->len, *pi + 1);
}

static u8
bgp_rib6_addpath_peers (void)
{
  bgp_session_t *s;

  bgp_foreach_session (s)
    if (s->state == BGP_STATE_ESTABLISHED && s->addpath_tx_ipv6)
      return 1;
  return 0;
}

/* A path of the prefix changed (changed: its index, or ~0) */
static void
bgp_rib6_addpath_update (bgp_rib6_prefix_t *rp, u32 changed)
{
  static u32 *cand;
  bgp_session_t *s;

  if (!bgp_rib6_addpath_peers ())
    {
      clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
      vec_free (rp->adv_ids);
      bgp_mem_pop_heap (oldheap);
      return;
    }
  bgp_rib6_candidates (rp, &cand);
  bgp_foreach_session (s)
    if (s->state == BGP_STATE_ESTABLISHED && s->addpath_tx_ipv6 &&
	!bgp_rib6_ours_instead (s, rp))
      bgp_rib6_addpath_send (s, rp, cand, rp->adv_ids, changed, 0);
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  vec_reset_length (rp->adv_ids);
  vec_append (rp->adv_ids, cand);
  bgp_mem_pop_heap (oldheap);
}

/* For show commands: paths from the peer */
u32
bgp_rib6_received (bgp_session_t *s)
{
  bgp_rib6_path_t *p;
  u32 n = 0;

  pool_foreach (p, bgp_get_main ()->rib6_paths)
    n += !p->local && p->session_index == s->session_index;
  return n;
}

/* The number of routes the peer has from us; and the routes, if wanted */
u32
bgp_rib6_advertised (bgp_session_t *s, bgp_adv_route6_t **routes)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *rp;
  u32 n = 0;

  static u32 *cand;
  u32 *pi;

  if (!s->mp_reach_ipv6_unicast)
    return 0;
  pool_foreach (rp, bm->rib6_prefixes)
    {
      if (s->addpath_tx_ipv6)
	bgp_rib6_candidates (rp, &cand);
      else
	{
	  vec_reset_length (cand);
	  if (rp->best != ~0)
	    vec_add1 (cand, rp->best);
	}
      vec_foreach (pi, cand)
	{
	  bgp_rib6_path_t *p = bgp_rib6_path (*pi);
	  bgp_adv_route6_t a = { .prefix = rp->prefix, .len = rp->len };
	  bgp_policy_route_t r;

	  if (!bgp_rib6_may_advertise (s, p) || !bgp_policy_out6 (s, p, &r))
	    continue;
	  if (bgp_ipv6_next_hop (s, p, &r, &a.next_hop))
	    {
	      a.origin = p->origin;
	      a.local_pref = r.lp_set ? r.local_pref : p->local_pref;
	      if (routes)
		vec_add1 (*routes, a);
	      n++;
	    }
	  bgp_policy_route_free (&r);
	}
    }
  return n;
}

/* The best path changed (or the path given): FIB and peers. Frees a prefix
 * without paths. */
static void
bgp_rib6_update (bgp_rib6_prefix_t *rp, u32 changed)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;
  u32 old = rp->best, *pi;

  rp->best = bgp_rib6_select_best (rp->paths);
  vec_foreach (pi, rp->paths)
    bgp_rib6_path (*pi)->best = *pi == rp->best;

  bgp_rib6_fib_sync (rp);

  if (rp->best != old || (rp->best != ~0 && rp->best == changed))
    {
      bgp_rib6_path_t *best = bgp_rib6_path (rp->best);
      bgp_foreach_session (s)
	{
	  if (s->state != BGP_STATE_ESTABLISHED || !s->mp_reach_ipv6_unicast ||
	      s->addpath_tx_ipv6 || bgp_rib6_ours_instead (s, rp))
	    continue;
	  if (!bgp_rib6_announce (s, best, 0) && old != ~0)
	    bgp_send_ipv6_withdraw (s, &rp->prefix, rp->len, 0);
	}
    }
  bgp_rib6_addpath_update (rp, changed);

  if (vec_len (rp->paths) == 0)
    {
      bgp_rib6_key_t k = { .prefix = rp->prefix, .len = rp->len };
      clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
      mhash_unset (&bm->rib6_hash, &k, 0);
      vec_free (rp->paths);
      vec_free (rp->inst);
      vec_free (rp->adv_ids);
      pool_put (bm->rib6_prefixes, rp);
      bgp_mem_pop_heap (oldheap);
    }
}

/* A path is (session, ADD-PATH path ID) */
static inline u8
bgp_rib6_path_is (bgp_rib6_path_t *p, u32 session_index, u32 path_id)
{
  return p->session_index == session_index && p->path_id == path_id;
}

u8
bgp_rib6_has_path (ip6_address_t *prefix, u8 len, u32 session_index,
		   u32 path_id)
{
  bgp_rib6_prefix_t *rp = bgp_rib6_find (prefix, len);
  u32 *pi;

  if (rp)
    vec_foreach (pi, rp->paths)
      if (bgp_rib6_path_is (bgp_rib6_path (*pi), session_index, path_id))
	return 1;
  return 0;
}

/* A path from a session (or local: session_index ~0) */
void
bgp_rib6_add (bgp_rib6_path_t *a)
{
  f64 received = vlib_time_now (vlib_get_main ()), installed = 0;
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *rp;
  bgp_rib6_path_t *p = 0;
  u32 *pi, index = ~0;
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();

  if (!bm->rib6_hash_ready)
    {
      mhash_init (&bm->rib6_hash, sizeof (uword), sizeof (bgp_rib6_key_t));
      bm->rib6_hash_ready = 1;
    }
  rp = bgp_rib6_find (&a->prefix, a->len);
  if (!rp)
    {
      bgp_rib6_key_t k = { .prefix = a->prefix, .len = a->len };
      pool_get_zero (bm->rib6_prefixes, rp);
      rp->prefix = a->prefix;
      rp->len = a->len;
      rp->best = ~0;
      mhash_set (&bm->rib6_hash, &k, rp - bm->rib6_prefixes, 0);
    }
  vec_foreach (pi, rp->paths)
    if (bgp_rib6_path_is (bgp_rib6_path (*pi), a->session_index, a->path_id))
      index = *pi;
  if (index == ~0)
    {
      pool_get_zero (bm->rib6_paths, p);
      index = p - bm->rib6_paths;
      vec_add1 (rp->paths, index);
      bm->rib6_n_paths++;
      if (!a->local)
	bgp_ipv6_account (&a->peer_addr, 1);
    }
  else
    {
      p = bgp_rib6_path (index);
      u8 same_nh = ip6_address_is_equal (&p->nh, &a->nh) &&
		   ip6_address_is_equal (&p->nh_ll, &a->nh_ll);
      if (same_nh)
	installed = p->installed;
      /* Re-sent unchanged: it keeps its age */
      if (same_nh && p->local_pref == a->local_pref && p->med == a->med &&
	  p->origin == a->origin && p->wk == a->wk &&
	  p->confed_len == a->confed_len && p->as_set == a->as_set &&
	  vec_is_equal (p->as_path, a->as_path) &&
	  vec_is_equal (p->pass_attrs, a->pass_attrs))
	received = p->timestamp;
      vec_free (p->as_path);
      vec_free (p->pass_attrs);
      bm->rib6_n_nh_inside -= p->nh_inside;
    }
  *p = *a;
  p->as_path = vec_dup (a->as_path);
  p->pass_attrs = vec_dup (a->pass_attrs);
  p->neighbor_as =
    vec_len (p->as_path) > p->confed_len ? p->as_path[p->confed_len] : 0;
  bgp_rr_attrs (p->pass_attrs, &p->originator_id, &p->cluster_len, 0);
  /* RPKI origin validation (bgp_rpki.c) */
  p->rpki = p->local ? BGP_RPKI_NOT_FOUND :
		       bgp_rpki_validate6 (&p->prefix, p->len,
					   bgp_rpki_origin (p->as_path,
							    p->confed_len,
							    p->as_set));
  p->timestamp = received;
  p->installed = installed;
  p->nh_inside = bgp_rib6_nh_inside (p);
  bm->rib6_n_nh_inside += p->nh_inside;
  bgp_mem_pop_heap (oldheap);
  p->nh_self = p->nh_inside && bgp_rib6_nh_self (p);

  bgp_rib6_update (rp, index);
}

int
bgp_rib6_del (ip6_address_t *prefix, u8 len, u32 session_index, u32 path_id)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *rp = bgp_rib6_find (prefix, len);
  u32 *pi;

  if (!rp)
    return -1;
  vec_foreach (pi, rp->paths)
    {
      bgp_rib6_path_t *p = bgp_rib6_path (*pi);
      if (!bgp_rib6_path_is (p, session_index, path_id))
	continue;
      if (!p->local)
	bgp_ipv6_account (&p->peer_addr, -1);
      bm->rib6_n_nh_inside -= p->nh_inside;
      clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
      vec_free (p->as_path);
      vec_free (p->pass_attrs);
      pool_put (bm->rib6_paths, p);
      vec_del1 (rp->paths, pi - rp->paths);
      bgp_mem_pop_heap (oldheap);
      bm->rib6_n_paths--;
      bgp_rib6_update (rp, ~0);
      return 0;
    }
  return -1;
}

/* Remove a peer's paths: all of them, or only those still marked stale. */
static u32
bgp_rib6_delete_peer (u32 session_index, u8 stale_only)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *p;
  struct
  {
    bgp_rib6_key_t k;
    u32 path_id;
  } *gone = 0, *g;
  u32 n;

  pool_foreach (p, bm->rib6_paths)
    if (!p->local && p->session_index == session_index &&
	(!stale_only || p->stale))
      {
	vec_add2 (gone, g, 1);
	g->k.prefix = p->prefix;
	g->k.len = p->len;
	g->path_id = p->path_id;
      }
  vec_foreach (g, gone)
    bgp_rib6_del (&g->k.prefix, g->k.len, session_index, g->path_id);
  n = vec_len (gone);
  vec_free (gone);
  return n;
}

/* The session went down: its IPv6 paths go. */
u32
bgp_rib6_peer_down (u32 session_index)
{
  return bgp_rib6_delete_peer (session_index, 0);
}

/* Enhanced Route Refresh (RFC 7313), as bgp_rib_mark_peer_stale and
 * bgp_rib_purge_peer_stale for IPv4: BoRR marks, bgp_rib6_add clears the mark,
 * EoRR removes what is left */
void
bgp_rib6_mark_peer_stale (u32 session_index)
{
  bgp_rib6_path_t *p;

  pool_foreach (p, bgp_get_main ()->rib6_paths)
    if (!p->local && p->session_index == session_index)
      p->stale = 1;
}

u32
bgp_rib6_purge_peer_stale (u32 session_index)
{
  return bgp_rib6_delete_peer (session_index, 1);
}

/* Long-lived graceful restart, as bgp_rib_peer_llgr for IPv4 */
u32
bgp_rib6_peer_llgr (u32 session_index, u32 *gone)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *p;
  u32 *mark = 0, *i, n;

  *gone = 0;
  pool_foreach (p, bm->rib6_paths)
    if (!p->local && p->session_index == session_index && p->stale)
      vec_add1 (mark, p - bm->rib6_paths);
  n = vec_len (mark);
  vec_foreach (i, mark)
    {
      p = bgp_rib6_path (*i);
      if (p->wk & BGP_WK_NO_LLGR)
	{
	  ip6_address_t prefix = p->prefix;
	  bgp_rib6_del (&prefix, p->len, session_index, p->path_id);
	  (*gone)++;
	  continue;
	}
      p->wk |= BGP_WK_LLGR_STALE;
      bgp_rib6_update (bgp_rib6_find (&p->prefix, p->len), *i);
    }
  vec_free (mark);
  return n - *gone;
}

/* --- Adj-RIB-In (soft-reconfiguration inbound), as bgp.c for IPv4 ------ */

typedef struct
{
  ip6_address_t prefix;
  u8 len;
  u8 pad[3];
  u32 path_id;
} bgp_rib6_adj_key_t;

static bgp_rib6_adj_key_t
bgp_rib6_adj_key (ip6_address_t *prefix, u8 len, u32 path_id)
{
  bgp_rib6_adj_key_t k;
  clib_memset (&k, 0, sizeof (k));
  k.prefix = *prefix;
  k.len = len;
  k.path_id = path_id;
  return k;
}

static void
bgp_rib6_adj_entry_free (bgp_rib6_path_t *e)
{
  vec_free (e->as_path);
  vec_free (e->pass_attrs);
}

/* A received path, before policy */
void
bgp_rib6_adj_in_set (bgp_session_t *s, bgp_rib6_path_t *a)
{
  bgp_rib6_adj_key_t k = bgp_rib6_adj_key (&a->prefix, a->len, a->path_id);
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  bgp_rib6_path_t *e;
  uword *p;

  if (!s->adj_rib_in6_ready)
    {
      mhash_init (&s->adj_rib_in6_hash, sizeof (uword), sizeof (k));
      s->adj_rib_in6_ready = 1;
    }
  if ((p = mhash_get (&s->adj_rib_in6_hash, &k)))
    {
      e = pool_elt_at_index (s->adj_rib_in6, p[0]);
      bgp_rib6_adj_entry_free (e);
    }
  else
    {
      pool_get (s->adj_rib_in6, e);
      mhash_set (&s->adj_rib_in6_hash, &k, e - s->adj_rib_in6, 0);
    }
  *e = *a;
  e->as_path = vec_dup (a->as_path);
  e->pass_attrs = vec_dup (a->pass_attrs);
  e->timestamp = vlib_time_now (vlib_get_main ());
  e->stale = 0;
  bgp_mem_pop_heap (oldheap);
}

void
bgp_rib6_adj_in_del (bgp_session_t *s, ip6_address_t *prefix, u8 len,
		     u32 path_id)
{
  bgp_rib6_adj_key_t k = bgp_rib6_adj_key (prefix, len, path_id);
  uword *p;

  if (!s->adj_rib_in6_ready || !(p = mhash_get (&s->adj_rib_in6_hash, &k)))
    return;
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  bgp_rib6_adj_entry_free (pool_elt_at_index (s->adj_rib_in6, p[0]));
  pool_put_index (s->adj_rib_in6, p[0]);
  mhash_unset (&s->adj_rib_in6_hash, &k, 0);
  bgp_mem_pop_heap (oldheap);
}

/* As bgp_adj_rib_in_mark_stale and bgp_adj_rib_in_purge_stale */
void
bgp_rib6_adj_in_mark_stale (bgp_session_t *s)
{
  bgp_rib6_path_t *e;

  pool_foreach (e, s->adj_rib_in6)
    e->stale = 1;
}

void
bgp_rib6_adj_in_purge_stale (bgp_session_t *s)
{
  bgp_rib6_path_t *e;
  u32 *gone = 0, *i;

  pool_foreach (e, s->adj_rib_in6)
    if (e->stale)
      vec_add1 (gone, e - s->adj_rib_in6);
  vec_foreach (i, gone)
    {
      ip6_address_t prefix;

      e = pool_elt_at_index (s->adj_rib_in6, *i);
      prefix = e->prefix;
      bgp_rib6_adj_in_del (s, &prefix, e->len, e->path_id);
    }
  vec_free (gone);
}

void
bgp_rib6_adj_in_free (bgp_session_t *s)
{
  bgp_rib6_path_t *e;

  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  pool_foreach (e, s->adj_rib_in6)
    bgp_rib6_adj_entry_free (e);
  pool_free (s->adj_rib_in6);
  if (s->adj_rib_in6_ready)
    bgp_mhash_free (&s->adj_rib_in6_hash);
  s->adj_rib_in6_ready = 0;
  bgp_mem_pop_heap (oldheap);
}

/* clear bgp soft <peer> inbound: the stored paths through the inbound
 * policy again. Returns how many were applied; skipped: refused by the
 * limits (bgp_ipv6_admit). */
u32
bgp_rib6_soft_in (bgp_session_t *s, bgp_peer_config_t *peer, u32 *skipped)
{
  bgp_rib6_path_t *e;
  u32 n = 0;

  *skipped = 0;
  pool_foreach (e, s->adj_rib_in6)
    {
      bgp_rib6_path_t p = *e; /* the vectors are copied by bgp_rib6_add */
      bgp_policy_route_t r;

      if (bgp_ipv6_admit (s, &e->prefix, e->len, e->path_id))
	{
	  (*skipped)++;
	  continue;
	}
      p.session_index = s->session_index;
      if (bgp_policy_in6 (peer, &p, &r))
	bgp_rib6_add (&p);
      else
	bgp_rib6_del (&e->prefix, e->len, s->session_index, e->path_id);
      bgp_policy_route_free (&r);
      n++;
    }
  return n;
}

static void
bgp_rib6_add_network (ip6_address_t *prefix, u8 len)
{
  bgp_rib6_path_t p = {
    .prefix = *prefix,
    .len = len,
    .session_index = ~0,
    .local = 1,
    .local_pref = BGP_DEFAULT_LOCAL_PREF,
    .origin = 0,
  };
  bgp_rib6_add (&p);
}

/* The RIB is in the BGP heap, which "bgp enable" creates and "bgp disable"
 * destroys; our networks are configuration and stay (before the first
 * "enable" they are in VPP's heap). Around both: empty the RIB, FIB routes
 * included, and return our networks; then bgp_rib6_put_networks. */
bgp_rib6_key_t *
bgp_rib6_take_networks (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_key_t *ours = 0, *k;
  bgp_rib6_prefix_t *rp;
  bgp_rib6_path_t *p;

  pool_foreach (p, bm->rib6_paths)
    if (p->local)
      {
	vec_add2 (ours, k, 1);
	k->prefix = p->prefix;
	k->len = p->len;
      }
  pool_foreach (rp, bm->rib6_prefixes)
    {
      rp->best = ~0;
      bgp_rib6_fib_sync (rp);
    }
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  pool_foreach (p, bm->rib6_paths)
    {
      vec_free (p->as_path);
      vec_free (p->pass_attrs);
    }
  pool_foreach (rp, bm->rib6_prefixes)
    {
      vec_free (rp->paths);
      vec_free (rp->inst);
      vec_free (rp->adv_ids);
    }
  pool_free (bm->rib6_paths);
  pool_free (bm->rib6_prefixes);
  if (bm->rib6_hash_ready)
    bgp_mhash_free (&bm->rib6_hash);
  bgp_mem_pop_heap (oldheap);
  bm->rib6_hash_ready = 0;
  bm->rib6_n_paths = 0;
  bm->rib6_n_nh_inside = 0;
  bgp_peer_config_t *peer;
  vec_foreach (peer, bm->peers)
    {
      peer->counters.ipv6_routes = 0;
      peer->max_ipv6_warned = 0;
    }
  return ours;
}

/* Frees them */
void
bgp_rib6_put_networks (bgp_rib6_key_t *ours)
{
  bgp_rib6_key_t *k;

  vec_foreach (k, ours)
    bgp_rib6_add_network (&k->prefix, k->len);
  vec_free (ours);
}

/* Every best path to a session that came up (or asks for a refresh) */
void
bgp_rib6_advertise_all (bgp_session_t *s)
{
  bgp_rib6_prefix_t *rp;

  if (!s->mp_reach_ipv6_unicast)
    return;
  if (s->addpath_tx_ipv6)
    {
      static u32 *cand;
      pool_foreach (rp, bgp_get_main ()->rib6_prefixes)
	{
	  bgp_rib6_candidates (rp, &cand);
	  if (!bgp_rib6_ours_instead (s, rp))
	    bgp_rib6_addpath_send (s, rp, cand, 0, ~0, 1);
	  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
	  vec_reset_length (rp->adv_ids);
	  vec_append (rp->adv_ids, cand);
	  bgp_mem_pop_heap (oldheap);
	}
      return;
    }
  pool_foreach (rp, bgp_get_main ()->rib6_prefixes)
    if (!bgp_rib6_ours_instead (s, rp))
      bgp_rib6_announce (s, bgp_rib6_path (rp->best), 0);
}

/* The learned paths of one prefix to a session again (default-originate
 * was turned off) */
void
bgp_rib6_readvertise (bgp_session_t *s, ip6_address_t *prefix, u8 len)
{
  bgp_rib6_prefix_t *rp = bgp_rib6_find (prefix, len);
  static u32 *cand;

  if (!rp || !s->mp_reach_ipv6_unicast || bgp_rib6_ours_instead (s, rp))
    return;
  if (s->addpath_tx_ipv6)
    {
      bgp_rib6_candidates (rp, &cand);
      bgp_rib6_addpath_send (s, rp, cand, 0, ~0, 1);
    }
  else
    bgp_rib6_announce (s, bgp_rib6_path (rp->best), 0);
}

/* The outbound filter or next-hop-self changed: announce what the peer may
 * have now, withdraw the rest */
void
bgp_rib6_advertise_policy (bgp_session_t *s)
{
  bgp_rib6_prefix_t *rp;

  if (!s->mp_reach_ipv6_unicast)
    return;
  if (s->addpath_tx_ipv6)
    {
      static u32 *cand;
      pool_foreach (rp, bgp_get_main ()->rib6_prefixes)
	{
	  bgp_rib6_candidates (rp, &cand);
	  /* all: each path sent again, or withdrawn if now denied */
	  if (!bgp_rib6_ours_instead (s, rp))
	    bgp_rib6_addpath_send (s, rp, cand, cand, ~0, 1);
	}
      return;
    }
  pool_foreach (rp, bgp_get_main ()->rib6_prefixes)
    if (!bgp_rib6_ours_instead (s, rp) &&
	!bgp_rib6_announce (s, bgp_rib6_path (rp->best), 0))
      bgp_send_ipv6_withdraw (s, &rp->prefix, rp->len, 0);
}

/* bgp-process, every second: other routes may lead to the next hops that are
 * inside their own prefix now, or no longer */
void
bgp_rib6_nh_tick (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *p;
  u32 *todo = 0, *pi;

  if (!bm->rib6_n_nh_inside)
    return;
  pool_foreach (p, bm->rib6_paths)
    if (p->nh_inside && bgp_rib6_nh_self (p) != p->nh_self)
      vec_add1 (todo, p - bm->rib6_paths);
  vec_foreach (pi, todo)
    {
      p = bgp_rib6_path (*pi);
      p->nh_self = bgp_rib6_nh_self (p);
      bgp_rib6_update (bgp_rib6_find (&p->prefix, p->len), *pi);
    }
  vec_free (todo);
}

/* RPKI (bgp_rpki.c): the VRPs changed (all = 0) or reject-invalid was
 * switched (all = 1): validate the peers' paths again, and run the decision
 * process where that matters (as bgp_rib_rpki_walk) */
void
bgp_rib6_rpki_walk (u8 all)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *rp;
  u32 *todo = 0, *ti, *pi;

  pool_foreach (rp, bm->rib6_prefixes)
    {
      u32 changed = ~0;
      vec_foreach (pi, rp->paths)
	{
	  bgp_rib6_path_t *p = bgp_rib6_path (*pi);
	  u8 st;
	  if (p->local)
	    continue;
	  st = bgp_rpki_validate6 (&rp->prefix, rp->len,
				   bgp_rpki_origin (p->as_path, p->confed_len,
						    p->as_set));
	  if (st != p->rpki || (all && st == BGP_RPKI_INVALID))
	    {
	      if ((st == BGP_RPKI_INVALID) != (p->rpki == BGP_RPKI_INVALID) ||
		  all)
		changed = *pi;
	      p->rpki = st;
	    }
	}
      if (changed != ~0)
	{
	  vec_add1 (todo, rp - bm->rib6_prefixes);
	  vec_add1 (todo, changed);
	}
    }
  for (ti = todo; ti < vec_end (todo); ti += 2)
    if (!pool_is_free_index (bm->rib6_prefixes, ti[0]))
      bgp_rib6_update (pool_elt_at_index (bm->rib6_prefixes, ti[0]), ti[1]);
  vec_free (todo);
}

/* install on|off, maximum-paths: the FIB follows */
static void
bgp_rib6_resync (void)
{
  bgp_rib6_prefix_t *rp;
  pool_foreach (rp, bgp_get_main ()->rib6_prefixes)
    bgp_rib6_fib_sync (rp);
}

/* ---- CLI ---------------------------------------------------------------- */

clib_error_t *
bgp_ctl_ipv6_network (u8 is_add, ip6_address_t *prefix, u32 len)
{
  ip6_address_t a = *prefix, m;
  clib_error_t *err = 0;

  if (len > 128)
    return clib_error_return (0, "prefix length > 128");
  ip6_address_mask_from_width (&m, len);
  ip6_address_mask (&a, &m);
  bgp_main_thread_lock ();
  if (is_add)
    bgp_rib6_add_network (&a, len);
  else if (bgp_rib6_del (&a, len, ~0, 0) < 0)
    err = clib_error_return (0, "no such network");
  bgp_main_thread_unlock ();
  return err;
}

/* nh: zero: the interface's address */
void
bgp_ctl_ipv6_next_hop (ip6_address_t *nh)
{
  bgp_get_main ()->ipv6_next_hop = *nh;
}

void
bgp_ctl_ipv6_install (u8 on)
{
  bgp_main_thread_lock ();
  bgp_get_main ()->ipv6_install_off = !on;
  bgp_rib6_resync ();
  bgp_main_thread_unlock ();
}

clib_error_t *
bgp_ctl_peer_ipv6_unicast (ip46_address_t *addr, u8 on)
{
  BGP_GET_PEER (peer, addr);
  peer->afi_ipv6_unicast = on != 0;
  return 0;
}

clib_error_t *
bgp_ctl_peer_extended_nexthop (ip46_address_t *addr, u8 on)
{
  BGP_GET_PEER (peer, addr);
  peer->ext_nexthop = on != 0;
  return 0;
}

/* ECMP: "bgp ipv6-unicast maximum-paths <n> [relax]" (bgp_rib6_multipath) */
clib_error_t *
bgp_ctl_ipv6_max_paths (u32 n, u8 relax)
{
  bgp_main_t *bm = bgp_get_main ();

  if (n < 1 || n > BGP_MAX_PATHS)
    return clib_error_return (0, "maximum-paths must be 1 to %u",
			      BGP_MAX_PATHS);
  bgp_main_thread_lock ();
  bm->ipv6_max_paths = n;
  bm->ipv6_multipath_relax = relax != 0;
  if (bgp_is_enabled ())
    bgp_rib6_resync ();
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_ipv6_unicast_command, "bgp ipv6-unicast",
	 "bgp ipv6-unicast network <prefix>/<len> [del] | "
	 "next-hop <ip6>|auto | install on|off | maximum-paths <1-64> [relax]")
{
  ip6_address_t a;
  u32 len, n;

  if (unformat (input, "network %U/%u", unformat_ip6_address, &a, &len))
    return bgp_ctl_ipv6_network (!unformat (input, "del"), &a, len);
  if (unformat (input, "maximum-paths %u", &n))
    return bgp_ctl_ipv6_max_paths (n, unformat (input, "relax"));
  if (unformat (input, "next-hop %U", unformat_ip6_address, &a))
    bgp_ctl_ipv6_next_hop (&a);
  else if (unformat (input, "next-hop auto"))
    {
      clib_memset (&a, 0, sizeof (a));
      bgp_ctl_ipv6_next_hop (&a);
    }
  else if (unformat (input, "install on"))
    bgp_ctl_ipv6_install (1);
  else if (unformat (input, "install off"))
    bgp_ctl_ipv6_install (0);
  else
    return bgp_cli_unknown (input);
  return 0;
}

/* bgp peer ipv6-unicast <addr> on|off, bgp peer extended-nexthop <addr>
 * on|off: offered in the next OPEN */
static clib_error_t *
bgp_peer_v6_command_fn (vlib_main_t *vm, unformat_input_t *input,
		    vlib_cli_command_t *cmd)
{
  ip46_address_t addr;
  clib_error_t *err;
  u8 on;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if (!unformat (input, "%U", unformat_bgp_on_off, &on))
    return clib_error_return (0, "on|off required");
  if ((err = cmd->function_arg ? bgp_ctl_peer_extended_nexthop (&addr, on) :
				 bgp_ctl_peer_ipv6_unicast (&addr, on)))
    return err;
  vlib_cli_output (vm, "Applies when the session next comes up");
  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_ipv6_command, static) = {
  .path = "bgp peer ipv6-unicast",
  .short_help = "bgp peer ipv6-unicast <addr> on|off",
  .function = bgp_peer_v6_command_fn,
  .function_arg = 0,
};

VLIB_CLI_COMMAND (bgp_peer_ext_nh_command, static) = {
  .path = "bgp peer extended-nexthop",
  .short_help = "bgp peer extended-nexthop <addr> on|off  (RFC 8950)",
  .function = bgp_peer_v6_command_fn,
  .function_arg = 1,
};
