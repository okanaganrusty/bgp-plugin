/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief BGP RIB (Routing Information Base) for IPv4 unicast
 *
 * Every path every peer announces is kept: one per (prefix, peer). A path
 * leaves the RIB only when its peer withdraws it, does not re-send it in an
 * enhanced route refresh, or its session goes down.
 *
 * Which routing tables a path may go to is decided by its route targets and
 * the tables' policy (bgp_ipv4_table.c). Each change to a path or a policy
 * re-runs the decision process for the prefix: once per table, among the
 * paths that table imports, and once for what the other peers are told. A
 * new best path replaces the old one in a single FIB update; the prefix is
 * removed from a table, or withdrawn from the peers, only when no path is
 * left for it.
 *
 * Next hops (RFC 4271 9.1.2.1): a path is used only if its next hop
 * resolves in the main table through a route other than the default drop,
 * and not only through the path's own prefix. Each next hop is resolved
 * once (bgp_get_main ()->nhs) and re-checked every second by bgp-process; a change
 * re-runs the decision for the prefixes whose paths use it.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/fib/fib_path.h>
#include <vnet/fib/fib_path_list.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/dpo/dpo.h>

/* Generate hash key from prefix and length */
static inline u64
bgp_rib_make_key (ip4_address_t *prefix, u8 prefix_len)
{
  u64 key = (u64) prefix->as_u32;
  key = (key << 8) | prefix_len;
  return key;
}

static inline bgp_rib_entry_t *
bgp_rib_path (u32 index)
{
  return index == ~0 ? 0 : pool_elt_at_index (bgp_get_main ()->rib_table.entries, index);
}

/* ---- next hops ------------------------------------------------------------ */

static void bgp_rib_prefix_update (bgp_rib_prefix_t *rp, u32 changed);

/* The best preference of the paths that are up */
static fib_path_list_walk_rc_t
bgp_nh_cost_cb (fib_node_index_t pl, fib_node_index_t pi, void *arg)
{
  u16 *cost = arg;
  if (fib_path_is_resolved (pi))
    *cost = clib_min (*cost, fib_path_get_preference (pi));
  return FIB_PATH_LIST_WALK_CONTINUE;
}

static void
bgp_nh_resolve (bgp_nh_t *nh)
{
  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP4, .fp_len = 32, .fp_addr.ip4 = nh->addr };
  fib_node_index_t fei = fib_table_lookup (0, &pfx);
  const fib_prefix_t *via;

  nh->reachable = 0;
  nh->via.as_u32 = 0;
  nh->via_len = 0;
  nh->cost = 0;
  /* An entry the FIB made only to track a recursive next hop (ours, once a
   * path through it is installed) forwards as its cover does: look there. */
  while (fei != FIB_NODE_INDEX_INVALID && fib_entry_get_best_source (fei) == FIB_SOURCE_RR)
    {
      const fib_prefix_t *p = fib_entry_get_prefix (fei);
      if (!p->fp_len)
	break;
      fei = fib_table_get_less_specific (0, p);
    }
  /* One of our own addresses is no next hop (RFC 4271 9.1.2.1) */
  if (fei == FIB_NODE_INDEX_INVALID ||
      fib_entry_get_best_source (fei) == FIB_SOURCE_DEFAULT_ROUTE ||
      (fib_entry_get_flags (fei) & FIB_ENTRY_FLAG_LOCAL) || !fib_entry_is_resolved (fei))
    return;
  via = fib_entry_get_prefix (fei);
  nh->reachable = 1;
  nh->via = via->fp_addr.ip4;
  nh->via_len = via->fp_len;
  nh->cost = (u16) ~0;
  fib_path_list_walk (fib_entry_get_path_list (fei), bgp_nh_cost_cb, &nh->cost);
}

static u32
bgp_nh_get (ip4_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *p = hash_get (bm->nh_by_addr, addr->as_u32);
  bgp_nh_t *nh;

  if (p)
    {
      nh = pool_elt_at_index (bm->nhs, p[0]);
      nh->refcount++;
      return p[0];
    }
  pool_get_zero (bm->nhs, nh);
  nh->addr = *addr;
  nh->refcount = 1;
  bgp_nh_resolve (nh);
  hash_set (bm->nh_by_addr, addr->as_u32, nh - bm->nhs);
  return nh - bm->nhs;
}

static void
bgp_nh_put (u32 index)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_nh_t *nh;

  if (index == ~0 || pool_is_free_index (bm->nhs, index))
    return;
  nh = pool_elt_at_index (bm->nhs, index);
  if (--nh->refcount)
    return;
  hash_unset (bm->nh_by_addr, nh->addr.as_u32);
  pool_put (bm->nhs, nh);
}

/* May the decision process use this path? */
int
bgp_rib_path_usable (bgp_rib_prefix_t *rp, bgp_rib_entry_t *e)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_nh_t *nh;
  u32 mask;

  if (e->flags & BGP_RIB_FLAG_DAMPED)
    return 0;
  if (e->rpki == BGP_RPKI_INVALID && bm->rpki_reject_invalid && e->source == BGP_RIB_SOURCE_PEER)
    return 0;
  if (e->nh_index == ~0)
    return 1;
  nh = pool_elt_at_index (bm->nhs, e->nh_index);
  if (!nh->reachable)
    return 0;
  /* Through its own prefix (or something less specific, which is what the
   * next hop falls back to once that prefix is withdrawn): not usable. */
  mask = rp->prefix_len ? clib_host_to_net_u32 (~0u << (32 - rp->prefix_len)) : 0;
  if ((nh->addr.as_u32 & mask) == rp->prefix.as_u32 && nh->via_len <= rp->prefix_len)
    return 0;
  return 1;
}

/* bgp-process, every second: re-resolve the next hops; re-run the decision
 * for prefixes with a path whose next hop changed. */
void
bgp_nh_tick (void)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *changed = 0;
  bgp_rib_prefix_t *rp;
  bgp_nh_t *nh;
  u32 *pi, *todo = 0, *ti;

  pool_foreach (nh, bm->nhs)
    {
      bgp_nh_t old = *nh;
      bgp_nh_resolve (nh);
      if (old.reachable != nh->reachable || old.via.as_u32 != nh->via.as_u32 ||
	  old.via_len != nh->via_len || old.cost != nh->cost)
	{
	  vlib_log_info (bm->log_class, "next hop %U: %s%s%U/%u cost %u", format_ip4_address,
			 &nh->addr, nh->reachable ? "reachable" : "unreachable",
			 nh->reachable ? " via " : "", format_ip4_address, &nh->via, nh->via_len,
			 nh->cost);
	  changed = clib_bitmap_set (changed, nh - bm->nhs, 1);
	}
    }
  if (!changed)
    return;

  pool_foreach (rp, bm->rib_table.prefixes)
    {
      vec_foreach (pi, rp->paths)
	{
	  u32 n = bgp_rib_path (*pi)->nh_index;
	  if (n != ~0 && clib_bitmap_get (changed, n))
	    {
	      vec_add1 (todo, rp - bm->rib_table.prefixes);
	      break;
	    }
	}
    }
  /* bgp_rib_prefix_update may free a prefix: by index, after the walk */
  vec_foreach (ti, todo)
    if (!pool_is_free_index (bm->rib_table.prefixes, *ti))
      bgp_rib_prefix_update (pool_elt_at_index (bm->rib_table.prefixes, *ti), ~0);
  vec_free (todo);
  clib_bitmap_free (changed);
}

void
bgp_rib_init (bgp_main_t *bm)
{
  /* The RIB lives in the BGP heap so its memory is accounted as BGP route
   * memory. The pools grow on demand, so every add/delete/cleanup site below
   * also pushes the BGP heap. FIB calls must run outside it. */
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  clib_memset (&bm->rib_table, 0, sizeof (bm->rib_table));
  bm->rib_table.prefix_hash = hash_create (0, sizeof (uword));
  bgp_mem_pop_heap (oldheap);
  bgp_ipv4_tables_init ();

  vlib_log_info (bgp_get_main ()->log_class, "BGP RIB initialized");
}

void
bgp_rib_cleanup (bgp_main_t *bm)
{
  bgp_rib_entry_t *entry;
  bgp_rib_prefix_t *rp;

  bgp_rib_clear_fib ();

  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  pool_foreach (entry, bm->rib_table.entries)
    {
      vec_free (entry->as_path);
      vec_free (entry->rts);
      vec_free (entry->pass_attrs);
    }
  pool_foreach (rp, bm->rib_table.prefixes)
    {
      bgp_rib_fib_t *f;
      vec_foreach (f, rp->fibs)
	{
	  vec_free (f->mpaths);
	  vec_free (f->next_hops);
	}
      vec_free (rp->paths);
      vec_free (rp->fibs);
    }
  pool_free (bm->rib_table.entries);
  pool_free (bm->rib_table.prefixes);
  hash_free (bm->rib_table.prefix_hash);
  bgp_mem_pop_heap (oldheap);

  bm->rib_table.n_routes = 0;
  bm->rib_table.n_best_routes = 0;
  bm->rib_table.n_fib_installed = 0;
  pool_free (bm->nhs);
  hash_free (bm->nh_by_addr);
  bm->bgp_heap_sampled_routes = 0;
  bm->bgp_heap_low = 0;
  {
    bgp_peer_config_t *peer;
    vec_foreach (peer, bm->peers)
      {
	peer->counters.ipv4_routes = 0;
	peer->max_ipv4_warned = 0;
      }
  }

  vlib_log_info (bgp_get_main ()->log_class, "BGP RIB cleaned up");
}

static bgp_rib_prefix_t *
bgp_rib_prefix_find (ip4_address_t *prefix, u8 prefix_len)
{
  bgp_rib_table_t *rt = &bgp_get_main ()->rib_table;
  uword *p = hash_get (rt->prefix_hash, bgp_rib_make_key (prefix, prefix_len));

  return p ? pool_elt_at_index (rt->prefixes, p[0]) : 0;
}

/* The path of one source for a prefix: index into entries, or ~0. */
static u32
bgp_rib_path_find (bgp_rib_prefix_t *rp, bgp_rib_source_t source, u32 peer_session_index,
		   u32 path_id)
{
  u32 *pi;

  vec_foreach (pi, rp->paths)
    {
      bgp_rib_entry_t *e = bgp_rib_path (*pi);
      if (e->source == source && e->peer_session_index == peer_session_index &&
	  e->path_id == path_id)
	return *pi;
    }
  return ~0;
}

/* ---------------------------------------------------------------- decision */

/* Compare two paths on the steps before MED. < 0: a is preferred. */
static int
bgp_rib_cmp_pre_med (bgp_rib_entry_t *a, bgp_rib_entry_t *b)
{
  /* Our own routes before any learned one */
  int local_a = a->source != BGP_RIB_SOURCE_PEER;
  int local_b = b->source != BGP_RIB_SOURCE_PEER;

  if (local_a != local_b)
    return local_b - local_a;
  /* Long-lived stale paths last (RFC 9494 4.2) */
  int ll_a = (a->wk & BGP_WK_LLGR_STALE) != 0;
  int ll_b = (b->wk & BGP_WK_LLGR_STALE) != 0;
  if (ll_a != ll_b)
    return ll_a - ll_b;
  if (a->local_pref != b->local_pref)
    return a->local_pref > b->local_pref ? -1 : 1;
  /* Confederation segments are not counted (RFC 5065 5.3), an AS_SET is 1 */
  u32 la = vec_len (a->as_path) - a->confed_len + a->as_set;
  u32 lb = vec_len (b->as_path) - b->confed_len + b->as_set;
  if (la != lb)
    return la < lb ? -1 : 1;
  return (int) a->origin - (int) b->origin;
}

/* Learned within the AS: iBGP, or another member AS of the confederation
 * (RFC 5065 5.3) */
static inline int
bgp_rib_is_internal (bgp_rib_entry_t *e)
{
  return e->from_ibgp || e->from_confed;
}

/* The IGP cost to the next hop: VPP's FIB has the path preference for it, 0 for
 * a connected route */
static inline u32
bgp_rib_igp_cost (bgp_rib_entry_t *e)
{
  return e->nh_index == ~0 ? 0 : pool_elt_at_index (bgp_get_main ()->nhs, e->nh_index)->cost;
}

/* Tie-breakers after MED: eBGP first, lowest IGP cost, lowest BGP identifier (the
 * ORIGINATOR_ID of a reflected route, RFC 4456 9), shortest CLUSTER_LIST,
 * lowest peer address. < 0: a is preferred. */
static int
bgp_rib_cmp_tiebreak (bgp_rib_entry_t *a, bgp_rib_entry_t *b)
{
  u32 ia = clib_net_to_host_u32 (a->originator_id ? a->originator_id : a->peer_bgp_id);
  u32 ib = clib_net_to_host_u32 (b->originator_id ? b->originator_id : b->peer_bgp_id);

  if (bgp_rib_is_internal (a) != bgp_rib_is_internal (b))
    return bgp_rib_is_internal (a) - bgp_rib_is_internal (b);
  if (bgp_rib_igp_cost (a) != bgp_rib_igp_cost (b))
    return bgp_rib_igp_cost (a) < bgp_rib_igp_cost (b) ? -1 : 1;
  if (ia != ib)
    return ia < ib ? -1 : 1;
  if (a->cluster_len != b->cluster_len)
    return a->cluster_len < b->cluster_len ? -1 : 1;
  if (!bgp_addr_eq (&a->peer_addr, &b->peer_addr))
    return bgp_addr_cmp (&a->peer_addr, &b->peer_addr);
  /* ADD-PATH: paths from one peer */
  return a->path_id < b->path_id ? -1 : a->path_id > b->path_id;
}

/* RFC 4271 9.1.2.2, among these paths of one prefix: highest LOCAL_PREF, shortest
 * AS_PATH, lowest ORIGIN, lowest MED among paths from the same neighbouring
 * AS, eBGP over iBGP, lowest IGP cost to the next hop, lowest BGP identifier,
 * lowest peer address.
 *
 * MED only orders paths of the same neighbouring AS, so comparing pairs in
 * sequence would depend on arrival order. A path beaten on MED is therefore
 * dropped first. */
static u32
bgp_rib_select_best (u32 *paths)
{
  u32 best = ~0, *pi, *pj;

  vec_foreach (pi, paths)
    {
      bgp_rib_entry_t *e = bgp_rib_path (*pi), *b = bgp_rib_path (best);
      u8 med_beaten = 0;
      int c;

      vec_foreach (pj, paths)
	{
	  bgp_rib_entry_t *o = bgp_rib_path (*pj);
	  if (o->neighbor_as == e->neighbor_as && o->med < e->med &&
	      bgp_rib_cmp_pre_med (o, e) == 0)
	    med_beaten = 1;
	}
      if (med_beaten)
	continue;
      if (b)
	{
	  if (!(c = bgp_rib_cmp_pre_med (e, b)))
	    c = bgp_rib_cmp_tiebreak (e, b);
	  if (c > 0)
	    continue;
	}
      best = *pi;
    }
  return best;
}

/* ---------------------------------------------------- why: best or not */

u8 *
bgp_why_who (u8 *s, bgp_why_path_t *p)
{
  if (p->own)
    return format (s, "our own route");
  s = format (s, "the path from %U", format_bgp_addr, p->peer);
  return p->path_id ? format (s, " id %u", p->path_id) : s;
}

/* The first step of the decision on which x and y differ, said of x: x_wins
 * says whether x is preferred. y is named as "than <y>". The order is that of
 * bgp_rib_cmp_pre_med, MED (same neighbouring AS only), then
 * bgp_rib_cmp_tiebreak; for IPv6 that of bgp_rib6.c. */
u8 *
bgp_why_step (u8 *s, bgp_why_path_t *x, bgp_why_path_t *y, u8 x_wins)
{
  static const char *origins[] = { "IGP", "EGP", "incomplete" };
  u8 *who = bgp_why_who (0, y);
#define W(better, worse) (x_wins ? (better) : (worse))
#define O(o)		 ((o) < 3 ? origins[o] : "?")

  if (!x->v6 && x->own != y->own)
    s = x->own ? format (s, "our own route, preferred to %v", who) :
		 format (s, "learned; our own route goes first");
  else if (x->llgr != y->llgr)
    s = x->llgr ? format (s,
			  "long-lived stale (RFC 9494); %v is not and goes "
			  "first",
			  who) :
		  format (s, "not long-lived stale, unlike %v (RFC 9494)", who);
  else if (x->local_pref != y->local_pref)
    s = format (s, "%s local-pref than %v (%u vs %u)", W ("higher", "lower"), who, x->local_pref,
		y->local_pref);
  else if (x->v6 && x->own != y->own)
    s = x->own ? format (s, "our own route, preferred to %v", who) :
		 format (s, "learned; our own route goes first");
  else if (x->as_len != y->as_len)
    s = format (s, "%s AS path than %v (%u vs %u)", W ("shorter", "longer"), who, x->as_len,
		y->as_len);
  else if (x->origin != y->origin)
    s = format (s, "%s origin than %v (%s vs %s)", W ("better", "worse"), who, O (x->origin),
		O (y->origin));
  else if (x->neighbor_as == y->neighbor_as && x->med != y->med)
    s = format (s, "%s MED than %v, both from AS %u (%u vs %u)", W ("lower", "higher"), who,
		x->neighbor_as, x->med, y->med);
  else if (x->internal != y->internal)
    s = x->internal ? format (s,
			      "learned over iBGP; %v, learned over eBGP, "
			      "goes first",
			      who) :
		      format (s,
			      "learned over eBGP, preferred to %v, learned "
			      "over iBGP",
			      who);
  else if (x->igp_cost != y->igp_cost)
    s = format (s, "%s IGP cost to the next hop than %v (%u vs %u)", W ("lower", "higher"), who,
		x->igp_cost, y->igp_cost);
  else if (x->id != y->id)
    s = format (s, "%s router ID than %v (%U vs %U)", W ("lower", "higher"), who,
		format_ip4_address, &x->id, format_ip4_address, &y->id);
  else if (x->cluster_len != y->cluster_len)
    s = format (s, "%s cluster list than %v (%u vs %u)", W ("shorter", "longer"), who,
		x->cluster_len, y->cluster_len);
  else if (!bgp_addr_eq (x->peer, y->peer))
    s = format (s, "%s peer address than %v", W ("lower", "higher"), who);
  else
    s = format (s, "%s path ID than %v", W ("lower", "higher"), who);
#undef W
#undef O
  vec_free (who);
  return s;
}

static void
bgp_rib_why_path (bgp_rib_entry_t *e, bgp_why_path_t *w)
{
  *w = (bgp_why_path_t) {
    .peer = &e->peer_addr,
    .path_id = e->path_id,
    .local_pref = e->local_pref,
    .as_len = vec_len (e->as_path) - e->confed_len + e->as_set,
    .med = e->med,
    .neighbor_as = e->neighbor_as,
    .id = e->originator_id ? e->originator_id : e->peer_bgp_id,
    .cluster_len = e->cluster_len,
    .igp_cost = bgp_rib_igp_cost (e),
    .own = e->source != BGP_RIB_SOURCE_PEER,
    .llgr = (e->wk & BGP_WK_LLGR_STALE) != 0,
    .origin = e->origin,
    .internal = bgp_rib_is_internal (e),
  };
}

/* Why path pi of rp is, or is not, the best path: one line, for "show bgp
 * rib ... detail" and bgp_route_dump. It follows bgp_rib_prefix_update: the
 * candidates are the usable paths a table we advertise imports. */
u8 *
format_bgp_rib_why (u8 *s, va_list *args)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_prefix_t *rp = va_arg (*args, bgp_rib_prefix_t *);
  u32 pi = va_arg (*args, u32);
  bgp_rib_entry_t *e = bgp_rib_path (pi), *o;
  u32 *cand = 0, *pj, other = ~0;
  bgp_why_path_t we, wo;
  bgp_ipv4_table_t *t;
  bgp_rib_fib_t *fib;
  u8 in_table = 0;

  if (e->flags & BGP_RIB_FLAG_DAMPED)
    return format (s, "not used: suppressed by flap damping (RFC 2439)");
  if (e->rpki == BGP_RPKI_INVALID && bm->rpki_reject_invalid && e->source == BGP_RIB_SOURCE_PEER)
    return format (s, "not used: RPKI invalid, and reject-invalid is on");
  if (!bgp_rib_path_usable (rp, e))
    {
      bgp_nh_t *nh = pool_elt_at_index (bm->nhs, e->nh_index);
      return format (s,
		     nh->reachable ? "not used: next hop %U resolves through this prefix" :
				     "not used: next hop %U is not reachable",
		     format_ip4_address, &nh->addr);
    }
  vec_foreach (t, bm->ipv4_tables)
    in_table |= bgp_ipv4_table_imports (t, e->rts);
  if (!in_table)
    return format (s, "not used: no routing table imports it (route-map, "
		      "route targets)");

  vec_foreach (pj, rp->paths)
    vec_foreach (t, bm->ipv4_tables)
      if (t->advertise && bgp_rib_path_usable (rp, bgp_rib_path (*pj)) &&
	  bgp_ipv4_table_imports (t, bgp_rib_path (*pj)->rts))
	{
	  vec_add1 (cand, *pj);
	  break;
	}
  if (vec_search (cand, pi) == ~0)
    {
      s = format (s, "not compared for the peers: only tables that are not "
		     "advertised import it");
      goto table;
    }
  if (e->flags & BGP_RIB_FLAG_MULTIPATH)
    s = format (s, "multipath, in the FIB with the best path; ");

  bgp_rib_why_path (e, &we);
  if (pi == rp->best)
    {
      vec_del1 (cand, vec_search (cand, pi));
      other = bgp_rib_select_best (cand);
      if (other == ~0)
	s = format (s, "best: the only path that can be used");
      else
	{
	  bgp_rib_why_path (bgp_rib_path (other), &wo);
	  s = format (s, "best: ");
	  s = bgp_why_step (s, &we, &wo, 1);
	}
      vec_free (cand);
      return s;
    }
  /* Beaten on MED by a path of the same neighbouring AS: dropped before the
   * others are compared (bgp_rib_select_best) */
  vec_foreach (pj, cand)
    {
      o = bgp_rib_path (*pj);
      if (o->neighbor_as == e->neighbor_as && o->med < e->med && bgp_rib_cmp_pre_med (o, e) == 0 &&
	  (other == ~0 || o->med < bgp_rib_path (other)->med))
	other = *pj;
    }
  if (other == ~0)
    other = rp->best;
  bgp_rib_why_path (bgp_rib_path (other), &wo);
  s = format (s, "not best: ");
  s = bgp_why_step (s, &we, &wo, 0);
table:
  vec_foreach (fib, rp->fibs)
    if (fib->path == pi)
      s =
	format (s, "; best of table %u", fib_table_get_table_id (fib->fib_index, FIB_PROTOCOL_IP4));
  vec_free (cand);
  return s;
}

/* ECMP ("bgp ipv4-unicast maximum-paths"): the paths of cand that go in the
 * FIB with best, best first. A path qualifies when it is as good as best
 * up to the tie-breakers: same LOCAL_PREF, AS_PATH length, ORIGIN, both
 * eBGP or both iBGP, same IGP cost, from the same neighbouring AS with the same MED (with
 * "relax": from any AS, not beaten on MED within its own), and has another
 * next hop. Our own routes are not combined. */
static u32 *
bgp_rib_multipath (u32 *cand, u32 best)
{
  static u32 *mp; /* main thread only */
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_entry_t *b = bgp_rib_path (best), *e, *o;
  u32 *pi, *pj, i, j;

  vec_reset_length (mp);
  if (!b)
    return mp;
  vec_add1 (mp, best);
  if (bm->ipv4_max_paths <= 1 || b->source != BGP_RIB_SOURCE_PEER)
    return mp;

  vec_foreach (pi, cand)
    {
      u8 skip = 0;
      if (*pi == best)
	continue;
      e = bgp_rib_path (*pi);
      if (e->source != BGP_RIB_SOURCE_PEER || bgp_rib_cmp_pre_med (e, b) ||
	  bgp_rib_is_internal (e) != bgp_rib_is_internal (b) ||
	  bgp_rib_igp_cost (e) != bgp_rib_igp_cost (b))
	continue;
      if (e->neighbor_as == b->neighbor_as)
	skip = e->med != b->med;
      else if (!bm->ipv4_multipath_relax)
	skip = 1;
      else
	vec_foreach (pj, cand)
	  {
	    o = bgp_rib_path (*pj);
	    if (o->neighbor_as == e->neighbor_as && o->med < e->med &&
		bgp_rib_cmp_pre_med (o, e) == 0)
	      skip = 1;
	  }
      for (i = 0; i < vec_len (mp) && !skip; i++)
	skip = bgp_rib_path (mp[i])->next_hop.as_u32 == e->next_hop.as_u32 &&
	       ip6_address_is_equal (&bgp_rib_path (mp[i])->next_hop6, &e->next_hop6);
      if (!skip)
	vec_add1 (mp, *pi);
    }

  /* The rest in tie-breaker order, then the first maximum-paths */
  for (i = 2; i < vec_len (mp); i++)
    for (j = i; j > 1 && bgp_rib_cmp_tiebreak (bgp_rib_path (mp[j]), bgp_rib_path (mp[j - 1])) < 0;
	 j--)
      {
	u32 t = mp[j];
	mp[j] = mp[j - 1];
	mp[j - 1] = t;
      }
  if (vec_len (mp) > bm->ipv4_max_paths)
    vec_set_len (mp, bm->ipv4_max_paths);
  return mp;
}

static int
bgp_rib_nh_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (ip46_address_t));
}

/* A path's next hop: IPv4, or IPv6 (RFC 8950) */
static inline ip46_address_t
bgp_rib_path_nh (bgp_rib_entry_t *e)
{
  ip46_address_t a;
  if (!ip6_address_is_zero (&e->next_hop6))
    a.ip6 = e->next_hop6;
  else
    ip46_address_set_ip4 (&a, &e->next_hop);
  return a;
}

/* --------------------------------------------------------------------- FIB */

/* Make one FIB table match the paths for it: use, best first (empty or
 * null: none). The new paths replace the old ones in one update, so there
 * is no moment without a route. */
static void
bgp_rib_fib_sync (bgp_rib_prefix_t *rp, u32 fib_index, u32 *use)
{
  bgp_main_t *bm = bgp_get_main ();
  static ip46_address_t *nhs; /* main thread only */
  bgp_rib_entry_t *e = vec_len (use) ? bgp_rib_path (use[0]) : 0;
  bgp_rib_fib_t *f, *cur = 0;
  clib_mem_heap_t *oldheap;
  u32 *pi;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = rp->prefix_len,
    .fp_addr.ip4 = rp->prefix,
  };

  vec_foreach (f, rp->fibs)
    if (f->fib_index == fib_index)
      cur = f;

  if (!e)
    {
      if (!cur)
	return;
      bgp_main_thread_lock ();
      fib_table_entry_delete (fib_index, &pfx, bm->ipv4_fib_source);
      bgp_main_thread_unlock ();
      oldheap = bgp_mem_push_heap ();
      vec_free (cur->mpaths);
      vec_free (cur->next_hops);
      bgp_mem_pop_heap (oldheap);
      vec_del1 (rp->fibs, cur - rp->fibs);
      bm->rib_table.n_fib_installed--;
      vlib_log_debug (bm->log_class, "FIB: removed %U/%u from table %u", format_ip4_address,
		      &rp->prefix, rp->prefix_len,
		      fib_table_get_table_id (fib_index, FIB_PROTOCOL_IP4));
      return;
    }

  vec_reset_length (nhs);
  vec_foreach (pi, use)
    vec_add1 (nhs, bgp_rib_path_nh (bgp_rib_path (*pi)));
  vec_sort_with_function (nhs, bgp_rib_nh_cmp);

  oldheap = bgp_mem_push_heap ();
  if (!cur)
    {
      vec_add2 (rp->fibs, cur, 1);
      /* vec_add2 does not zero: a slot freed by vec_del1 keeps old vectors */
      clib_memset (cur, 0, sizeof (*cur));
      cur->fib_index = fib_index;
      bm->rib_table.n_fib_installed++;
    }
  cur->path = use[0];
  vec_reset_length (cur->mpaths);
  vec_append (cur->mpaths, use);
  if (vec_len (cur->next_hops) == vec_len (nhs) && !memcmp (cur->next_hops, nhs, vec_bytes (nhs)))
    {
      bgp_mem_pop_heap (oldheap);
      return;
    }
  vec_reset_length (cur->next_hops);
  vec_append (cur->next_hops, nhs);
  bgp_mem_pop_heap (oldheap);

  /* One path per next hop, equal weights: ECMP when there are several */
  fib_route_path_t *paths = 0, *path;
  ip46_address_t *nh;
  vec_foreach (nh, nhs)
    {
      vec_add2 (paths, path, 1);
      clib_memset (path, 0, sizeof (*path));
      /* RFC 8950: an IPv6 next hop, resolved in the IPv6 main table */
      path->frp_proto = ip46_address_is_ip4 (nh) ? DPO_PROTO_IP4 : DPO_PROTO_IP6;
      path->frp_addr = *nh;
      path->frp_sw_if_index = ~0; /* resolved by the FIB ... */
      path->frp_fib_index = 0;	  /* ... in the main table, where the peers
				   * are, whatever table the route goes to */
      path->frp_weight = 1;
    }

  /* Callers run on the main thread, with or without the barrier: it nests. */
  bgp_main_thread_lock ();
  fib_table_entry_update (fib_index, &pfx, bm->ipv4_fib_source, FIB_ENTRY_FLAG_NONE, paths);
  bgp_main_thread_unlock ();
  vec_free (paths);
  vlib_log_debug (bm->log_class,
		  "FIB: %U/%u via %U%s in table %u (%u path(s) "
		  "in the RIB, %u in the FIB)",
		  format_ip4_address, &rp->prefix, rp->prefix_len, format_ip46_address, &nhs[0],
		  IP46_TYPE_ANY, vec_len (nhs) > 1 ? " and others" : "",
		  fib_table_get_table_id (fib_index, FIB_PROTOCOL_IP4), vec_len (rp->paths),
		  vec_len (nhs));
}

/* Take every BGP route out of the FIB (the RIB is about to go). */
void
bgp_rib_clear_fib (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_prefix_t *rp;
  bgp_rib_entry_t *e;

  bgp_main_thread_lock ();
  pool_foreach (rp, bm->rib_table.prefixes)
    {
      while (vec_len (rp->fibs))
	bgp_rib_fib_sync (rp, rp->fibs[0].fib_index, 0);
      rp->best = ~0;
      rp->has_best = 0;
    }
  pool_foreach (e, bm->rib_table.entries)
    {
      e->flags &= ~(BGP_RIB_FLAG_BEST | BGP_RIB_FLAG_FIB_INSTALLED);
      e->installed = 0;
    }
  bm->rib_table.n_best_routes = 0;
  bgp_agg_recount ();
  bgp_main_thread_unlock ();
}

/* Routes we have in one FIB table */
u32
bgp_rib_count_in_fib (u32 fib_index)
{
  bgp_rib_prefix_t *rp;
  bgp_rib_fib_t *f;
  u32 n = 0;

  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    vec_foreach (f, rp->fibs)
      n += f->fib_index == fib_index;
  return n;
}

/* ----------------------------------------------------------- advertisement */

/* May a path learned from that session go to this one? Not back to the peer
 * it came from, and not from one iBGP peer to another (RFC 4271 9.2 split
 * horizon: no route reflection). */
static inline u8
bgp_rib_may_advertise (bgp_session_t *to, u32 from_session_index, u8 from_ibgp, u8 wk)
{
  if (wk & BGP_WK_NO_ADVERTISE)
    return 0;
  /* RFC 9494 4.3: long-lived stale routes to LLGR speakers only */
  if ((wk & BGP_WK_LLGR_STALE) && !to->peer_llgr)
    return 0;
  if (bgp_wk_no_export (wk, to))
    return 0;
  if (to->session_index == from_session_index)
    return 0;
  /* iBGP to iBGP: only reflected (RFC 4456) */
  return !(from_ibgp && bgp_session_is_ibgp (to)) || bgp_rr_may_reflect (from_session_index, to);
}

/* A prefix we announce ourselves: the peer gets that route, not an aggregate
 * or a learned one (unless its table is not advertised, or it is a static
 * route the peer did not ask for). */
u8
bgp_ipv4_is_own (ip4_address_t *prefix, u8 len, bgp_session_t *s)
{
  bgp_prefix_t *p;

  /* default-originate: our 0.0.0.0/0 for that peer (bgp_redist.c) */
  if (!len && bgp_default_originated (s, 0))
    return 1;
  p = bgp_prefix_pool_find (prefix, len);
  return p && bgp_ipv4_prefix_is_advertised (p) && bgp_prefix_for_peer (p, s);
}

/* The peer has a route of ours for the prefix, not the learned one: its own
 * announcement, or an aggregate */
static u8
bgp_rib_prefix_is_announced (bgp_rib_prefix_t *rp, bgp_session_t *s)
{
  return bgp_ipv4_is_own (&rp->prefix, rp->prefix_len, s) ||
	 bgp_agg_is_active (&rp->prefix, rp->prefix_len, s);
}

/* Tell every peer about the (new) best path: announce it, or withdraw what we
 * sent before from a peer that may not have the new one. */
static void
bgp_rib_advertise_prefix (bgp_rib_prefix_t *rp)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_entry_t *best = bgp_rib_path (rp->best);
  bgp_session_t *session;
  bgp_prefix_t *own = bgp_prefix_pool_find (&rp->prefix, rp->prefix_len);

  if (own && !own->redist && bgp_ipv4_prefix_is_advertised (own))
    {
      rp->advertised = 0;
      return;
    }
  /* Under a summary-only aggregate: withdrawn from the peers */
  if (best && vec_len (bm->aggregates) && bgp_agg_suppressed (&rp->prefix, rp->prefix_len))
    best = 0;

  /* BGP sessions live on thread 0 */
  bgp_foreach_session (session)
  {
    if (session->state != BGP_STATE_ESTABLISHED || session->addpath_tx_ipv4 ||
	((own || !rp->prefix_len || vec_len (bm->aggregates)) &&
	 bgp_rib_prefix_is_announced (rp, session)))
      continue;
    if (best &&
	bgp_rib_may_advertise (session, best->peer_session_index, best->from_ibgp, best->wk) &&
	bgp_policy_out_entry (session, best, 0))
      bgp_send_rib_update_announce (session, best);
    else if (rp->advertised &&
	     bgp_rib_may_advertise (session, rp->adv_session_index, rp->adv_from_ibgp, rp->adv_wk))
      bgp_send_update_withdraw (session, &rp->prefix, rp->prefix_len);
  }

  rp->advertised = best != 0;
  if (best)
    {
      rp->adv_session_index = best->peer_session_index;
      rp->adv_from_ibgp = best->from_ibgp;
      rp->adv_wk = best->wk;
      best->flags |= BGP_RIB_FLAG_ADVERTISED;
    }
}

/* ---- ADD-PATH send (RFC 7911), IPv4 unicast ----
 * A peer with ADD-PATH send gets every path that may be advertised (the
 * candidates of the best-path selection for the peers), each with its own
 * path ID: the path's index + 1. Paths that go, or that this peer may no
 * longer have, are withdrawn by path ID. Peers without it get the best path
 * only (bgp_rib_advertise_prefix). */

/* The paths of a prefix that peers may be given: usable, in a table we
 * advertise. A peer that gets the prefix from us gets none of them. */
static void
bgp_rib_peer_candidates (bgp_rib_prefix_t *rp, u32 **cand)
{
  bgp_ipv4_table_t *t;
  u32 *pi;

  vec_reset_length (*cand);
  if (vec_len (bgp_get_main ()->aggregates) && bgp_agg_suppressed (&rp->prefix, rp->prefix_len))
    return;
  vec_foreach (pi, rp->paths)
    vec_foreach (t, bgp_get_main ()->ipv4_tables)
      if (t->advertise && bgp_rib_path_usable (rp, bgp_rib_path (*pi)) &&
	  bgp_ipv4_table_imports (t, bgp_rib_path (*pi)->rts))
	{
	  vec_add1 (*cand, *pi);
	  break;
	}
}

/* Established sessions with ADD-PATH send for IPv4 unicast */
u32
bgp_rib_addpath_peers (void)
{
  bgp_session_t *s;
  u32 n = 0;

  bgp_foreach_session (s) n += s->state == BGP_STATE_ESTABLISHED && s->addpath_tx_ipv4;
  return n;
}

static inline u8
bgp_rib_addpath_allowed (bgp_session_t *s, bgp_rib_prefix_t *rp, bgp_rib_entry_t *e)
{
  return bgp_rib_may_advertise (s, e->peer_session_index, e->from_ibgp, e->wk) &&
	 bgp_policy_out_entry (s, e, 0);
}

/* One ADD-PATH peer: send the paths in cand (all, or only those new or
 * changed since old), withdraw the IDs in old that are gone. */
static void
bgp_rib_addpath_send (bgp_session_t *s, bgp_rib_prefix_t *rp, u32 *cand, u32 *old, u32 changed,
		      u8 all)
{
  u32 *pi;

  vec_foreach (pi, cand)
    {
      bgp_rib_entry_t *e = bgp_rib_path (*pi);
      if (!bgp_rib_addpath_allowed (s, rp, e))
	bgp_send_update_withdraw_id (s, &rp->prefix, rp->prefix_len, *pi + 1);
      else if (all || *pi == changed || vec_search (old, *pi) == ~0)
	bgp_send_rib_update_announce (s, e);
    }
  vec_foreach (pi, old)
    if (vec_search (cand, *pi) == ~0)
      bgp_send_update_withdraw_id (s, &rp->prefix, rp->prefix_len, *pi + 1);
}

/* A path of the prefix changed, or (all) our own announcement of it: bring
 * the ADD-PATH peers in line. */
static void
bgp_rib_addpath_update (bgp_rib_prefix_t *rp, u32 changed, u8 all)
{
  bgp_main_t *bm = bgp_get_main ();
  static u32 *cand;
  bgp_session_t *s;

  if (!vec_len (bm->wrk) || !bgp_rib_addpath_peers ())
    {
      if (rp->adv_ids)
	{
	  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
	  vec_free (rp->adv_ids);
	  bgp_mem_pop_heap (oldheap);
	}
      return;
    }
  bgp_rib_peer_candidates (rp, &cand);
  bgp_foreach_session (s) if (s->state == BGP_STATE_ESTABLISHED && s->addpath_tx_ipv4)
  {
    if (!bgp_rib_prefix_is_announced (rp, s))
      bgp_rib_addpath_send (s, rp, cand, rp->adv_ids, changed, all);
    else if (all) /* it has ours now */
      bgp_rib_addpath_send (s, rp, 0, rp->adv_ids, ~0, 0);
  }
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  vec_reset_length (rp->adv_ids);
  vec_append (rp->adv_ids, cand);
  bgp_mem_pop_heap (oldheap);
}

/* Our own announcement of a prefix, or an aggregate, was added or removed:
 * the aggregate and the learned paths for it are hidden from, or shown to, the
 * peers again. */
void
bgp_rib_readvertise (ip4_address_t *prefix, u8 prefix_len)
{
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (prefix, prefix_len);

  bgp_agg_readvertise (prefix, prefix_len);
  if (rp)
    {
      bgp_rib_advertise_prefix (rp);
      bgp_rib_addpath_update (rp, ~0, 1);
    }
}

static void bgp_rib_advertise_all_ (bgp_session_t *session);

/* MRAI: the current state of a held-back prefix (bgp_mrai_tick) */
void
bgp_rib_send_current (bgp_session_t *s, ip4_address_t *prefix, u8 len)
{
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (prefix, len);
  bgp_rib_entry_t *best = rp ? bgp_rib_path (rp->best) : 0;
  u32 mrai = s->mrai;

  if (!best || bgp_rib_prefix_is_announced (rp, s) || bgp_agg_suppressed (prefix, len) ||
      !bgp_rib_may_advertise (s, best->peer_session_index, best->from_ibgp, best->wk))
    return;    /* withdrawn meanwhile: that was sent at once */
  s->mrai = 0; /* not held again */
  bgp_send_rib_update_announce (s, best);
  s->mrai = mrai;
  /* the interval starts again */
  hash_set (s->mrai_last, ((uword) prefix->as_u32 << 8) | len,
	    (u64) (vlib_time_now (vlib_get_main ()) * 1000));
}

/* Send every best path to one peer: the initial table, or a route refresh.
 * Prefixes with the same attributes share UPDATEs. */
void
bgp_rib_advertise_all (bgp_session_t *session)
{
  bgp_batch_begin (session);
  bgp_rib_advertise_all_ (session);
  bgp_batch_end (session);
}

static void
bgp_rib_advertise_all_ (bgp_session_t *session)
{
  bgp_rib_prefix_t *rp;

  if (session->addpath_tx_ipv4)
    {
      /* Every path; what the peers were given is the same for all of them */
      static u32 *cand;
      pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
	{
	  bgp_rib_peer_candidates (rp, &cand);
	  if (!bgp_rib_prefix_is_announced (rp, session))
	    bgp_rib_addpath_send (session, rp, cand, 0, ~0, 1);
	  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
	  vec_reset_length (rp->adv_ids);
	  vec_append (rp->adv_ids, cand);
	  bgp_mem_pop_heap (oldheap);
	}
      return;
    }
  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    {
      bgp_rib_entry_t *best = bgp_rib_path (rp->best);
      if (best &&
	  bgp_rib_may_advertise (session, best->peer_session_index, best->from_ibgp, best->wk) &&
	  !bgp_rib_prefix_is_announced (rp, session) &&
	  !bgp_agg_suppressed (&rp->prefix, rp->prefix_len))
	bgp_send_rib_update_announce (session, best);
    }
}

/* The IPv4 unicast routes the peer has from us, by the rules the routes are
 * sent by: our prefixes and the active aggregates, then the best learned
 * paths (every usable one with ADD-PATH send), each if split horizon, route
 * reflection, the well-known communities and the outbound filters let it go
 * to this peer. Returns their number; appends them to *routes when given.
 * Walks the RIB: for show commands. */
u32
bgp_ipv4_advertised (bgp_session_t *s, bgp_adv_route_t **routes)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *ours = hash_create (0, sizeof (uword));
  u32 *cand = 0, *pi, n = 0;
  bgp_policy_route_t pr;
  ip4_address_t none = { 0 };
  bgp_rib_prefix_t *rp;
  bgp_aggregate_t *a;
  bgp_prefix_t *p;

#define _add(pfx, l, nh, lp, org, id)                                                              \
  do                                                                                               \
    {                                                                                              \
      ip4_address_t _nh = (nh);                                                                    \
      if (!_nh.as_u32)                                                                             \
	break; /* not sent: no IPv4 next hop */                                                    \
      n++;                                                                                         \
      if (routes)                                                                                  \
	{                                                                                          \
	  bgp_adv_route_t _r = { .prefix = (pfx),                                                  \
				 .next_hop = _nh,                                                  \
				 .len = (l),                                                       \
				 .origin = (org),                                                  \
				 .local_pref = (lp),                                               \
				 .path_id = (id) };                                                \
	  vec_add1 (*routes, _r);                                                                  \
	}                                                                                          \
    }                                                                                              \
  while (0)

  if (s->state != BGP_STATE_ESTABLISHED || !s->mp_reach_ipv4_unicast)
    goto done;

  vec_foreach (p, bm->prefix_pool)
    {
      uword k = ((uword) p->prefix.as_u32 << 8) | p->prefix_len;
      if (!bgp_ipv4_prefix_is_advertised (p) || !bgp_prefix_for_peer (p, s) || hash_get (ours, k))
	continue;
      hash_set (ours, k, 1); /* hides learned paths, also when filtered */
      if (!bgp_policy_out (s, &p->prefix, p->prefix_len, 0, 0, &pr))
	continue;
      _add (p->prefix, p->prefix_len, bgp_ipv4_next_hop_out (s, 0, &p->next_hop, &pr),
	    pr.lp_set ? pr.local_pref : s->local_pref, p->origin, 0);
      bgp_policy_route_free (&pr);
    }
  vec_foreach (a, bm->aggregates)
    {
      uword k = ((uword) a->prefix.as_u32 << 8) | a->len;
      if (!a->n_contrib || !s->local_ip4.as_u32 || hash_get (ours, k))
	continue;
      hash_set (ours, k, 1);
      if (!bgp_policy_out (s, &a->prefix, a->len, 0, 0, &pr))
	continue;
      _add (a->prefix, a->len, bgp_ipv4_next_hop_out (s, 0, &none, &pr),
	    pr.lp_set ? pr.local_pref : s->local_pref, 0, 0);
      bgp_policy_route_free (&pr);
    }

  pool_foreach (rp, bm->rib_table.prefixes)
    {
      if (hash_get (ours, ((uword) rp->prefix.as_u32 << 8) | rp->prefix_len))
	continue;
      if (s->addpath_tx_ipv4)
	bgp_rib_peer_candidates (rp, &cand);
      else
	{
	  vec_reset_length (cand);
	  if (bgp_rib_path (rp->best) && !bgp_agg_suppressed (&rp->prefix, rp->prefix_len))
	    vec_add1 (cand, rp->best);
	}
      vec_foreach (pi, cand)
	{
	  bgp_rib_entry_t *e = bgp_rib_path (*pi);
	  if (!bgp_rib_may_advertise (s, e->peer_session_index, e->from_ibgp, e->wk) ||
	      !bgp_policy_out_entry (s, e, &pr))
	    continue;
	  _add (rp->prefix, rp->prefix_len, bgp_ipv4_next_hop_out (s, e, 0, &pr),
		pr.lp_set ? pr.local_pref : e->local_pref, e->origin,
		s->addpath_tx_ipv4 ? *pi + 1 : 0);
	  bgp_policy_route_free (&pr);
	}
    }
#undef _add
done:
  vec_free (cand);
  hash_free (ours);
  return n;
}

/* A peer's outbound filter or route reflection changed: announce what it
 * may have, withdraw what it may no longer have. */
void
bgp_rib_advertise_policy (bgp_session_t *session)
{
  bgp_rib_prefix_t *rp;

  if (session->addpath_tx_ipv4)
    {
      static u32 *cand;
      pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
	{
	  bgp_rib_peer_candidates (rp, &cand);
	  if (!bgp_rib_prefix_is_announced (rp, session))
	    bgp_rib_addpath_send (session, rp, cand, 0, ~0, 1);
	}
      return;
    }
  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    {
      bgp_rib_entry_t *best = bgp_rib_path (rp->best);
      if (!best || bgp_rib_prefix_is_announced (rp, session) ||
	  best->peer_session_index == session->session_index)
	continue;
      if (bgp_rib_may_advertise (session, best->peer_session_index, best->from_ibgp, best->wk) &&
	  !bgp_agg_suppressed (&rp->prefix, rp->prefix_len) &&
	  bgp_policy_out_entry (session, best, 0))
	bgp_send_rib_update_announce (session, best);
      else if (session->mp_reach_ipv4_unicast)
	bgp_send_update_withdraw (session, &rp->prefix, rp->prefix_len);
    }
}

/* ------------------------------------------------------------------- paths */

/* A path of this prefix was added, changed or removed, or a table's policy
 * changed: select the best paths again and bring the FIB and the peers in
 * line. changed is the index of a path whose attributes are new, or ~0. Frees
 * a prefix without paths. */
static void
bgp_rib_prefix_update (bgp_rib_prefix_t *rp, u32 changed)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_table_t *rt = &bm->rib_table;
  static u32 *cand; /* paths that may be used; main thread only */
  bgp_ipv4_table_t *t;
  bgp_rib_fib_t *f;
  u32 old = rp->best, *pi;
  u8 tell, has_best;

  /* Each table: the best of the paths it imports */
  vec_foreach (t, bm->ipv4_tables)
    {
      vec_reset_length (cand);
      if (t->install)
	vec_foreach (pi, rp->paths)
	  if (bgp_rib_path_usable (rp, bgp_rib_path (*pi)) &&
	      bgp_ipv4_table_imports (t, bgp_rib_path (*pi)->rts))
	    vec_add1 (cand, *pi);
      bgp_rib_fib_sync (rp, t->fib_index, bgp_rib_multipath (cand, bgp_rib_select_best (cand)));
    }

  /* The peers: the best of the paths in any table we advertise */
  vec_reset_length (cand);
  vec_foreach (pi, rp->paths)
    vec_foreach (t, bm->ipv4_tables)
      if (t->advertise && bgp_rib_path_usable (rp, bgp_rib_path (*pi)) &&
	  bgp_ipv4_table_imports (t, bgp_rib_path (*pi)->rts))
	{
	  vec_add1 (cand, *pi);
	  break;
	}
  rp->best = bgp_rib_select_best (cand);
  tell = rp->best != old || (rp->best != ~0 && rp->best == changed);

  vec_foreach (pi, rp->paths)
    bgp_rib_path (*pi)->flags &= ~(BGP_RIB_FLAG_BEST | BGP_RIB_FLAG_FIB_INSTALLED |
				   BGP_RIB_FLAG_MULTIPATH | (tell ? BGP_RIB_FLAG_ADVERTISED : 0));
  /* Multipath: in the FIB, and the best of no table */
  vec_foreach (f, rp->fibs)
    vec_foreach (pi, f->mpaths)
      bgp_rib_path (*pi)->flags |= BGP_RIB_FLAG_FIB_INSTALLED | BGP_RIB_FLAG_MULTIPATH;
  vec_foreach (f, rp->fibs)
    {
      bgp_rib_path (f->path)->flags |= BGP_RIB_FLAG_BEST;
      bgp_rib_path (f->path)->flags &= ~BGP_RIB_FLAG_MULTIPATH;
    }
  if (rp->best != ~0)
    bgp_rib_path (rp->best)->flags |= BGP_RIB_FLAG_BEST;
  vec_foreach (pi, rp->paths)
    {
      bgp_rib_entry_t *e = bgp_rib_path (*pi);
      if (!(e->flags & BGP_RIB_FLAG_FIB_INSTALLED))
	e->installed = 0;
      else if (!e->installed)
	e->installed = vlib_time_now (vlib_get_main ());
    }
  has_best = rp->best != ~0 || vec_len (rp->fibs) > 0;
  rt->n_best_routes += has_best - rp->has_best;
  rp->has_best = has_best;

  /* Aggregates (bgp_agg.c): before the peers are told, so a summary-only
   * aggregate hides this prefix from its first best path on */
  if ((rp->best != ~0) != (old != ~0) && vec_len (bm->aggregates))
    bgp_agg_contrib (&rp->prefix, rp->prefix_len, old != ~0 ? -1 : 1);

  if (tell)
    bgp_rib_advertise_prefix (rp);
  /* ADD-PATH peers: any path change, not only the best */
  bgp_rib_addpath_update (rp, changed, 0);

  if (vec_len (rp->paths) == 0)
    {
      clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
      hash_unset (rt->prefix_hash, bgp_rib_make_key (&rp->prefix, rp->prefix_len));
      vec_free (rp->paths);
      vec_free (rp->fibs);
      vec_free (rp->adv_ids);
      pool_put (rt->prefixes, rp);
      bgp_mem_pop_heap (oldheap);
    }
}

/* A table's policy changed: apply it to every stored path. */
void
bgp_rib_resync_all (void)
{
  bgp_rib_prefix_t *rp;

  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    bgp_rib_prefix_update (rp, ~0);
}

/* Does the peer have a path for the prefix (a replace, not a new route)? */
int
bgp_rib_has_path (ip4_address_t *prefix, u8 prefix_len, u32 peer_session_index, u32 path_id)
{
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (prefix, prefix_len);

  return rp && bgp_rib_path_find (rp, BGP_RIB_SOURCE_PEER, peer_session_index, path_id) != ~0;
}

/* Does the path have these attributes? */
int
bgp_rib_attrs_equal (bgp_rib_entry_t *e, bgp_rib_attrs_t *a)
{
  return e->next_hop.as_u32 == a->next_hop.as_u32 &&
	 ip6_address_is_equal (&e->next_hop6, &a->next_hop6) && e->local_pref == a->local_pref &&
	 e->med == a->med && e->origin == a->origin && vec_is_equal (e->as_path, a->as_path) &&
	 e->confed_len == a->confed_len && e->as_set == a->as_set &&
	 vec_is_equal (e->rts, a->rts) && e->wk == a->wk &&
	 vec_is_equal (e->pass_attrs, a->pass_attrs);
}

/* Add a path, or replace the one this source announced before (implicit
 * withdraw). Other sources' paths for the prefix stay. */
void
bgp_rib_add_entry (ip4_address_t *prefix, u8 prefix_len, bgp_rib_attrs_t *a, u32 peer_session_index,
		   bgp_rib_source_t source)
{
  bgp_rib_table_t *rt = &bgp_get_main ()->rib_table;
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (prefix, prefix_len);
  bgp_session_t *from = source == BGP_RIB_SOURCE_PEER ? bgp_session_get (peer_session_index, 0) : 0;
  bgp_rib_entry_t *entry;
  u32 index = ~0;
  u8 attr_changed = 0;

  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  if (!rp)
    {
      pool_get_zero (rt->prefixes, rp);
      rp->prefix = *prefix;
      rp->prefix_len = prefix_len;
      rp->best = ~0;
      hash_set (rt->prefix_hash, bgp_rib_make_key (prefix, prefix_len), rp - rt->prefixes);
    }
  else
    index = bgp_rib_path_find (rp, source, peer_session_index, a->path_id);

  if (index == ~0)
    {
      pool_get_aligned (rt->entries, entry, CLIB_CACHE_LINE_BYTES);
      clib_memset (entry, 0, sizeof (*entry));
      index = entry - rt->entries;
      vec_add1 (rp->paths, index);
      entry->prefix = *prefix;
      entry->prefix_len = prefix_len;
      entry->peer_session_index = peer_session_index;
      entry->source = source;
      entry->path_id = a->path_id;
      entry->nh_index = ~0;
      rt->n_routes++;
    }
  else
    {
      entry = bgp_rib_path (index);
      entry->flags &= ~BGP_RIB_FLAG_STALE;
      if (bgp_rib_attrs_equal (entry, a))
	{
	  bgp_mem_pop_heap (oldheap);
	  return; /* re-sent unchanged: it keeps its age */
	}
      /* Another next hop: a new FIB entry */
      if (entry->next_hop.as_u32 != a->next_hop.as_u32 ||
	  !ip6_address_is_equal (&entry->next_hop6, &a->next_hop6))
	entry->installed = 0;
      attr_changed = 1; /* flap damping, below (main heap) */
      vec_free (entry->as_path);
      vec_free (entry->rts);
      vec_free (entry->pass_attrs);
    }

  entry->next_hop = a->next_hop;
  entry->next_hop6 = a->next_hop6;
  entry->local_pref = a->local_pref;
  entry->med = a->med;
  entry->origin = a->origin;
  entry->as_path = vec_dup (a->as_path);
  entry->confed_len = a->confed_len;
  entry->as_set = a->as_set;
  entry->rts = vec_dup (a->rts);
  entry->pass_attrs = vec_dup (a->pass_attrs);
  entry->wk = a->wk;
  bgp_rr_attrs (a->pass_attrs, &entry->originator_id, &entry->cluster_len, 0);
  entry->flags |= BGP_RIB_FLAG_VALID;
  entry->timestamp = vlib_time_now (vlib_get_main ());
  if (from)
    {
      entry->peer_addr = from->remote_addr;
      entry->peer_bgp_id = from->remote_bgp_id;
      entry->from_ibgp = bgp_session_is_ibgp (from);
      entry->from_confed = bgp_session_is_confed (from);
    }
  /* The first AS after the confederation segments */
  entry->neighbor_as = vec_len (a->as_path) > a->confed_len ? a->as_path[a->confed_len] : 0;
  bgp_mem_pop_heap (oldheap);
  /* Next hop tracking (main heap): peers' paths only */
  {
    u32 old_nh = entry->nh_index;
    /* IPv6 next hops (RFC 8950) are left to the FIB: not tracked */
    entry->nh_index =
      from && ip6_address_is_zero (&entry->next_hop6) ? bgp_nh_get (&entry->next_hop) : ~0;
    bgp_nh_put (old_nh);
  }
  /* RPKI origin validation (bgp_rpki.c) */
  entry->rpki =
    from ? bgp_rpki_validate (prefix, prefix_len,
			      bgp_rpki_origin (entry->as_path, entry->confed_len, entry->as_set)) :
	   BGP_RPKI_NOT_FOUND;
  /* Flap damping: an attribute change; a path from a suppressed (peer,
   * prefix) */
  if (from && attr_changed && bgp_damp_event (from, prefix, prefix_len, 500))
    entry->flags |= BGP_RIB_FLAG_DAMPED;
  if (from && !(entry->flags & BGP_RIB_FLAG_DAMPED) &&
      bgp_damp_suppressed (&from->remote_addr, prefix, prefix_len))
    entry->flags |= BGP_RIB_FLAG_DAMPED;
  if (from && !(entry->flags & BGP_RIB_FLAG_COUNTED))
    {
      entry->flags |= BGP_RIB_FLAG_COUNTED;
      bgp_ipv4_account (&entry->peer_addr, 1);
    }

  bgp_rib_prefix_update (rp, index);
}

/* RPKI (bgp_rpki.c): the VRPs changed (all = 0) or reject-invalid was
 * switched (all = 1): validate the peers' paths again; run the decision
 * process for the prefixes where that matters. */
static void
bgp_rib_rpki_walk (u8 all)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_prefix_t *rp;
  u32 *todo = 0, *ti, *pi;

  pool_foreach (rp, bm->rib_table.prefixes)
    {
      u32 changed = ~0;
      vec_foreach (pi, rp->paths)
	{
	  bgp_rib_entry_t *e = bgp_rib_path (*pi);
	  u8 st;
	  if (e->source != BGP_RIB_SOURCE_PEER)
	    continue;
	  st = bgp_rpki_validate (&rp->prefix, rp->prefix_len,
				  bgp_rpki_origin (e->as_path, e->confed_len, e->as_set));
	  if (st != e->rpki || (all && st == BGP_RPKI_INVALID))
	    {
	      if ((st == BGP_RPKI_INVALID) != (e->rpki == BGP_RPKI_INVALID) || all)
		changed = *pi;
	      e->rpki = st;
	    }
	}
      if (changed != ~0)
	{
	  vec_add1 (todo, rp - bm->rib_table.prefixes);
	  vec_add1 (todo, changed);
	}
    }
  for (ti = todo; ti < vec_end (todo); ti += 2)
    if (!pool_is_free_index (bm->rib_table.prefixes, ti[0]))
      bgp_rib_prefix_update (pool_elt_at_index (bm->rib_table.prefixes, ti[0]), ti[1]);
  vec_free (todo);
}

void
bgp_rib_rpki_revalidate (void)
{
  bgp_rib_rpki_walk (0);
  bgp_rib6_rpki_walk (0);
}

void
bgp_rib_rpki_revalidate_all (void)
{
  bgp_rib_rpki_walk (1);
  bgp_rib6_rpki_walk (1);
}

/* Flap damping (bgp_damp.c): set or clear DAMPED on a peer's paths */
void
bgp_rib_damp_mark (ip46_address_t *peer, ip4_address_t *p, u8 len, u8 on)
{
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (p, len);
  u32 *pi, changed = ~0;

  if (!rp)
    return;
  vec_foreach (pi, rp->paths)
    {
      bgp_rib_entry_t *e = bgp_rib_path (*pi);
      if (e->source != BGP_RIB_SOURCE_PEER || !bgp_addr_eq (&e->peer_addr, peer) ||
	  !(e->flags & BGP_RIB_FLAG_DAMPED) == !on)
	continue;
      e->flags ^= BGP_RIB_FLAG_DAMPED;
      changed = *pi;
    }
  if (changed != ~0)
    bgp_rib_prefix_update (rp, changed);
}

/* Remove one peer's path. Returns -1 if it has none for the prefix. */
int
bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len, u32 peer_session_index, u32 path_id)
{
  bgp_rib_table_t *rt = &bgp_get_main ()->rib_table;
  bgp_rib_prefix_t *rp = bgp_rib_prefix_find (prefix, prefix_len);
  bgp_rib_entry_t *entry;
  u32 index;

  if (!rp ||
      (index = bgp_rib_path_find (rp, BGP_RIB_SOURCE_PEER, peer_session_index, path_id)) == ~0)
    return -1;

  entry = bgp_rib_path (index);
  if (entry->flags & BGP_RIB_FLAG_COUNTED)
    bgp_ipv4_account (&entry->peer_addr, -1);
  bgp_nh_put (entry->nh_index);
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  vec_free (entry->as_path);
  vec_free (entry->rts);
  vec_free (entry->pass_attrs);
  vec_del1 (rp->paths, vec_search (rp->paths, index));
  pool_put (rt->entries, entry);
  bgp_mem_pop_heap (oldheap);
  rt->n_routes--;

  bgp_rib_prefix_update (rp, ~0);
  return 0;
}

/* Remove a peer's paths: all of them, or only those still marked stale. */
static u32
bgp_rib_delete_peer (u32 peer_session_index, u8 stale_only)
{
  bgp_rib_entry_t *entry;
  typedef struct
  {
    ip4_address_t prefix;
    u8 prefix_len;
    u32 path_id;
  } gk_t;
  gk_t *gone = 0, *p;
  u32 n;

  /* Deleting changes the pool: collect first. */
  pool_foreach (entry, bgp_get_main ()->rib_table.entries)
    {
      if (entry->source == BGP_RIB_SOURCE_PEER && entry->peer_session_index == peer_session_index &&
	  (!stale_only || (entry->flags & BGP_RIB_FLAG_STALE)))
	{
	  gk_t k = { .prefix = entry->prefix,
		     .prefix_len = entry->prefix_len,
		     .path_id = entry->path_id };
	  vec_add1 (gone, k);
	}
    }
  n = vec_len (gone);
  if (n)
    {
      bgp_main_thread_lock ();
      vec_foreach (p, gone)
	bgp_rib_delete_entry (&p->prefix, p->prefix_len, peer_session_index, p->path_id);
      bgp_main_thread_unlock ();
    }
  vec_free (gone);
  return n;
}

/* The session went down: its paths go, other peers' paths take over. */
void
bgp_rib_cleanup_peer_routes (u32 peer_session_index)
{
  u32 n = bgp_rib_delete_peer (peer_session_index, 0);

  vlib_log_info (bgp_get_main ()->log_class, "Removed %u path(s) of peer session %u", n,
		 peer_session_index);
}

/* Long-lived graceful restart (RFC 9494): the peer's stale IPv4 paths become
 * LLGR_STALE (least preferred, sent to LLGR peers only), or go when they
 * carry NO_LLGR. Returns the number kept; *gone: removed. */
u32
bgp_rib_peer_llgr (u32 peer_session_index, u32 *gone)
{
  bgp_rib_entry_t *e;
  u32 *mark = 0, *i, n;
  typedef struct
  {
    ip4_address_t prefix;
    u8 len;
    u32 path_id;
  } pk_t;
  pk_t *dk = 0, *k;

  pool_foreach (e, bgp_get_main ()->rib_table.entries)
    {
      if (e->source != BGP_RIB_SOURCE_PEER || e->peer_session_index != peer_session_index ||
	  !(e->flags & BGP_RIB_FLAG_STALE))
	continue;
      if (e->wk & BGP_WK_NO_LLGR)
	{
	  vec_add2 (dk, k, 1);
	  k->prefix = e->prefix;
	  k->len = e->prefix_len;
	  k->path_id = e->path_id;
	}
      else
	vec_add1 (mark, e - bgp_get_main ()->rib_table.entries);
    }
  vec_foreach (k, dk)
    bgp_rib_delete_entry (&k->prefix, k->len, peer_session_index, k->path_id);
  vec_foreach (i, mark)
    {
      e = bgp_rib_path (*i);
      e->wk |= BGP_WK_LLGR_STALE;
      bgp_rib_prefix_t *rp = bgp_rib_prefix_find (&e->prefix, e->prefix_len);
      if (rp)
	bgp_rib_prefix_update (rp, *i);
    }
  *gone = vec_len (dk);
  n = vec_len (mark);
  vec_free (mark);
  vec_free (dk);
  return n;
}

/* Enhanced Route Refresh (RFC 7313), BoRR from a peer: its routes are stale
 * until re-sent (bgp_rib_add_entry clears the flag). They stay in use. */
void
bgp_rib_mark_peer_stale (u32 peer_session_index)
{
  bgp_rib_entry_t *entry;

  pool_foreach (entry, bgp_get_main ()->rib_table.entries)
    {
      if (entry->source == BGP_RIB_SOURCE_PEER && entry->peer_session_index == peer_session_index)
	entry->flags |= BGP_RIB_FLAG_STALE;
    }
}

/* EoRR from a peer: routes it did not re-send are withdrawn. */
u32
bgp_rib_purge_peer_stale (u32 peer_session_index)
{
  return bgp_rib_delete_peer (peer_session_index, 1);
}

u8 *
format_bgp_rib_source (u8 *s, va_list *args)
{
  bgp_rib_source_t source = va_arg (*args, bgp_rib_source_t);

  switch (source)
    {
    case BGP_RIB_SOURCE_PEER:
      return format (s, "peer");
    case BGP_RIB_SOURCE_LOCAL:
      return format (s, "local");
    case BGP_RIB_SOURCE_STATIC:
      return format (s, "static");
    default:
      return format (s, "unknown");
    }
}
