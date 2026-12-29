/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Our own IPv4 unicast prefixes (bm->prefix_pool), and the connected and
 * static routes redistributed into them ("bgp peer redistribute <addr>
 * connected | static").
 *
 * Connected: the subnets of the IPv4 addresses on interfaces that are up, and
 * on loopbacks. Static: the routes added to VPP by CLI or API. One is
 * announced while it is the active route for its prefix and it forwards
 * packets, or is an explicit drop; never the default route. Both: in the main
 * table and in the tables of "bgp ipv4-unicast table". Only the peers that
 * asked for a kind get it; the others keep what they have from us.
 *
 * VPP does not tell us when routes change. Once a second we list the
 * interface addresses, look up the static routes we know and compare the
 * tables' static route counts: a table is walked (it also holds every BGP
 * route) only when one of those shows a change. */
#include <bgp_evpn/bgp.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/load_balance.h>

/* ---- prefix pool -------------------------------------------------------- */

static inline uword
bgp_prefix_key (ip4_address_t *prefix, u8 len)
{
  return ((uword) prefix->as_u32 << 8) | len;
}

bgp_prefix_t *
bgp_prefix_pool_find (ip4_address_t *prefix, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *p = hash_get (bm->prefix_by_key, bgp_prefix_key (prefix, len));

  return p ? vec_elt_at_index (bm->prefix_pool, p[0]) : 0;
}

/* A new, zeroed entry; the prefix must not be in the pool */
bgp_prefix_t *
bgp_prefix_pool_add (ip4_address_t *prefix, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_prefix_t *p;

  if (!bm->prefix_by_key)
    bm->prefix_by_key = hash_create (0, sizeof (uword));
  vec_add2 (bm->prefix_pool, p, 1);
  clib_memset (p, 0, sizeof (*p));
  p->prefix = *prefix;
  p->prefix_len = len;
  hash_set (bm->prefix_by_key, bgp_prefix_key (prefix, len), p - bm->prefix_pool);
  bm->redist_dirty = 1;
  return p;
}

/* Moves the last entry into the place of this one */
void
bgp_prefix_pool_del (bgp_prefix_t *p)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 i = p - bm->prefix_pool;

  hash_unset (bm->prefix_by_key, bgp_prefix_key (&p->prefix, p->prefix_len));
  vec_del1 (bm->prefix_pool, i);
  if (i < vec_len (bm->prefix_pool))
    {
      p = vec_elt_at_index (bm->prefix_pool, i);
      hash_set (bm->prefix_by_key, bgp_prefix_key (&p->prefix, p->prefix_len), i);
    }
  if (!vec_len (bm->prefix_pool))
    hash_free (bm->prefix_by_key);
  bm->redist_dirty = 1;
}

/* May this peer have the prefix? Redistributed: only if it asked for it. */
int
bgp_prefix_for_peer (bgp_prefix_t *p, bgp_session_t *s)
{
  bgp_peer_config_t *peer;

  if (!p->redist)
    return 1;
  peer = bgp_peer_lookup (&s->remote_addr);
  return peer && (peer->redistribute_flags & p->redist);
}

/* May this peer have our EVPN route? A MAC from a static L2 FIB entry only
 * with redistribute static; a MAC a remote path won (MAC Mobility) not. */
int
bgp_evpn_route_for_peer (bgp_evpn_route_t *r, bgp_session_t *s)
{
  bgp_peer_config_t *peer;

  if (r->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT)
    return 1;
  if (r->mac_ip.yielded ||
      (r->mac_ip.learned && bgp_evpn_dup_mac_frozen (r->mac_ip.vni, r->mac_ip.mac_addr)))
    return 0;
  if (!r->mac_ip.static_mac)
    return 1;
  peer = bgp_peer_lookup (&s->remote_addr);
  return peer && (peer->redistribute_flags & BGP_REDISTRIBUTE_STATIC);
}

/* ---- redistributed routes ------------------------------------------------ */

static void
bgp_redist_send (bgp_prefix_t *p, u8 is_add)
{
  bgp_session_t *s;

  bgp_foreach_session (s)
  {
    if (s->state != BGP_STATE_ESTABLISHED || !bgp_prefix_for_peer (p, s))
      continue;
    if (is_add)
      bgp_send_update_announce (s, p);
    else if (p->advertised)
      bgp_send_update_withdraw (s, &p->prefix, p->prefix_len);
  }
}

/* Withdraw and forget a redistributed prefix */
void
bgp_redist_remove (bgp_prefix_t *p)
{
  ip4_address_t prefix = p->prefix;
  u8 len = p->prefix_len;

  bgp_redist_send (p, 0);
  bgp_prefix_pool_del (p);
  bgp_rib_readvertise (&prefix, len);
}

/* ---- static routes ------------------------------------------------------- */

static inline u8
bgp_static_is_sourced (fib_node_index_t fei)
{
  return fib_entry_is_sourced (fei, FIB_SOURCE_CLI) || fib_entry_is_sourced (fei, FIB_SOURCE_API);
}

/* Is the static route the active one, and of use to a peer? */
static u8
bgp_static_usable (fib_node_index_t fei)
{
  fib_source_t src = fib_entry_get_best_source (fei);
  fib_route_path_t *paths, *rp;
  u8 drop = 0;

  if (src != FIB_SOURCE_CLI && src != FIB_SOURCE_API)
    return 0; /* a connected subnet, for example */
  if (!load_balance_is_drop (fib_entry_contribute_ip_forwarding (fei)))
    return fib_entry_is_resolved (fei);

  /* It drops: on purpose, or for want of a next hop or an interface? */
  paths = fib_entry_encode (fei);
  vec_foreach (rp, paths)
    drop |= (rp->frp_flags & (FIB_ROUTE_PATH_DROP | FIB_ROUTE_PATH_EXCLUSIVE)) != 0;
  vec_free (paths);
  return drop;
}

static u32
bgp_static_count (u32 fib_index, fib_source_t src)
{
  /* The vector is only as long as the sources used so far need */
  u32 *n = fib_table_get (fib_index, FIB_PROTOCOL_IP4)->ft_src_route_counts;

  return src < vec_len (n) ? n[src] : 0;
}

typedef struct
{
  u32 fib_index, table_id;
} bgp_static_walk_t;

static fib_table_walk_rc_t
bgp_static_walk_cb (fib_node_index_t fei, void *arg)
{
  bgp_static_walk_t *w = arg;
  const fib_prefix_t *pfx;
  bgp_static_t *st;

  if (!bgp_static_is_sourced (fei))
    return FIB_TABLE_WALK_CONTINUE;
  pfx = fib_entry_get_prefix (fei);
  if (!pfx->fp_len)
    return FIB_TABLE_WALK_CONTINUE;
  vec_add2 (bgp_get_main ()->statics, st, 1);
  st->prefix = pfx->fp_addr.ip4;
  st->len = pfx->fp_len;
  st->fib_index = w->fib_index;
  st->table_id = w->table_id;
  st->usable = bgp_static_usable (fei);
  return FIB_TABLE_WALK_CONTINUE;
}

/* Have the tables' static routes changed since the last walk? */
static u8
bgp_static_tables_changed (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ipv4_table_t *t;

  if (vec_len (bm->static_tables) != vec_len (bm->ipv4_tables))
    return 1;
  vec_foreach (t, bm->ipv4_tables)
    {
      bgp_static_table_t *c = bm->static_tables + (t - bm->ipv4_tables);
      if (c->table_id != t->table_id || c->fib_index != t->fib_index ||
	  c->n_cli != bgp_static_count (t->fib_index, FIB_SOURCE_CLI) ||
	  c->n_api != bgp_static_count (t->fib_index, FIB_SOURCE_API))
	return 1;
    }
  return 0;
}

static void
bgp_static_walk (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ipv4_table_t *t;
  bgp_static_table_t *c;

  vec_reset_length (bm->statics);
  vec_reset_length (bm->static_tables);
  vec_foreach (t, bm->ipv4_tables)
    {
      bgp_static_walk_t w = { t->fib_index, t->table_id };

      fib_table_walk (t->fib_index, FIB_PROTOCOL_IP4, bgp_static_walk_cb, &w);
      vec_add2 (bm->static_tables, c, 1);
      c->fib_index = t->fib_index;
      c->table_id = t->table_id;
      c->n_cli = bgp_static_count (t->fib_index, FIB_SOURCE_CLI);
      c->n_api = bgp_static_count (t->fib_index, FIB_SOURCE_API);
    }
}

/* Bring bm->statics up to date. Returns 1 if anything changed. */
static u8
bgp_static_refresh (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_static_t *st;
  u8 changed = 0;

  if (bgp_static_tables_changed ())
    goto walk;
  vec_foreach (st, bm->statics)
    {
      fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP4,
			   .fp_len = st->len,
			   .fp_addr.ip4 = st->prefix };
      fib_node_index_t fei = fib_table_lookup_exact_match (st->fib_index, &pfx);
      u8 usable;

      if (fei == FIB_NODE_INDEX_INVALID || !bgp_static_is_sourced (fei))
	goto walk; /* replaced by another: the count is the same */
      usable = bgp_static_usable (fei);
      changed |= usable != st->usable;
      st->usable = usable;
    }
  return changed;
walk:
  bgp_static_walk ();
  return 1;
}

/* ---- connected routes ---------------------------------------------------- */

/* Up, or a loopback */
static u8
bgp_connected_usable (u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_sw_interface_t *si = vnet_get_sw_interface_or_null (vnm, sw_if_index);
  vnet_hw_interface_t *hw;

  if (!si)
    return 0;
  if (si->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP)
    return 1;
  if (si->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
    return 0;
  hw = vnet_get_hw_interface (vnm, si->hw_if_index);
  return !strcmp (vnet_get_device_class (vnm, hw->dev_class_index)->name, "Loopback");
}

/* Bring bm->connected up to date. Returns 1 if it changed. */
static u8
bgp_connected_refresh (void)
{
  bgp_main_t *bm = bgp_get_main ();
  ip_lookup_main_t *lm = &ip4_main.lookup_main;
  static bgp_connected_t *now; /* main thread only */
  bgp_connected_t *c, *tmp;
  ip_interface_address_t *ia;
  bgp_ipv4_table_t *t;

  vec_reset_length (now);
  vec_foreach (t, bm->ipv4_tables)
    pool_foreach (ia, lm->if_address_pool)
      {
	if (!ia->address_length ||
	    ip4_fib_table_get_index_for_sw_if_index (ia->sw_if_index) != t->fib_index ||
	    !bgp_connected_usable (ia->sw_if_index))
	  continue;
	vec_add2 (now, c, 1);
	clib_memset (c, 0, sizeof (*c)); /* compared with memcmp */
	c->prefix = *(ip4_address_t *) ip_interface_address_get_address (lm, ia);
	c->len = ia->address_length;
	c->table_id = t->table_id;
	ip4_address_normalize (&c->prefix, c->len);
      }
  if (vec_len (now) == vec_len (bm->connected) &&
      (!vec_len (now) || !memcmp (now, bm->connected, vec_len (now) * sizeof (now[0]))))
    return 0;
  tmp = bm->connected;
  bm->connected = now;
  now = tmp;
  return 1;
}

/* ---- both ---------------------------------------------------------------- */

typedef struct
{
  ip4_address_t prefix;
  u32 table_id;
  u8 len;
  u8 redist;
} bgp_redist_want_t;

/* One route per prefix: the first table that has it, the main one first. It
 * may be both connected (a loopback that is down) and static. */
static void
bgp_redist_want (bgp_redist_want_t **want, uword **by_key, ip4_address_t *prefix, u8 len,
		 u32 table_id, u8 redist)
{
  uword key = bgp_prefix_key (prefix, len);
  uword *v = hash_get (*by_key, key);
  bgp_redist_want_t w = { .prefix = *prefix, .table_id = table_id, .len = len, .redist = redist };

  if (!v)
    {
      hash_set (*by_key, key, vec_len (*want));
      vec_add1 (*want, w);
    }
  else if ((*want)[v[0]].table_id == table_id)
    (*want)[v[0]].redist |= redist;
}

/* Make the redistributed prefixes in the pool those of bm->connected and
 * bm->statics */
static void
bgp_redist_apply (void)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *by_key = hash_create (0, sizeof (uword)), *v;
  bgp_redist_want_t *want = 0, *w;
  bgp_connected_t *c;
  bgp_static_t *st;
  bgp_prefix_t *p;

  vec_foreach (c, bm->connected)
    bgp_redist_want (&want, &by_key, &c->prefix, c->len, c->table_id, BGP_REDISTRIBUTE_CONNECTED);
  vec_foreach (st, bm->statics)
    if (st->usable)
      bgp_redist_want (&want, &by_key, &st->prefix, st->len, st->table_id, BGP_REDISTRIBUTE_STATIC);

  for (int i = vec_len (bm->prefix_pool) - 1; i >= 0; i--)
    {
      p = vec_elt_at_index (bm->prefix_pool, i);
      if (!p->redist)
	continue;
      v = hash_get (by_key, bgp_prefix_key (&p->prefix, p->prefix_len));
      if (!v || want[v[0]].table_id != p->table_id || want[v[0]].redist != p->redist)
	bgp_redist_remove (p);
    }

  vec_foreach (w, want)
    {
      if (bgp_prefix_pool_find (&w->prefix, w->len))
	continue; /* announced already, maybe by "bgp announce" */
      p = bgp_prefix_pool_add (&w->prefix, w->len);
      p->local_pref = 100;
      /* Connected: IGP, static: INCOMPLETE; next hop: our address (0) */
      p->origin = w->redist & BGP_REDISTRIBUTE_CONNECTED ? 0 : 2;
      p->table_id = w->table_id;
      p->redist = w->redist;
      bgp_redist_send (p, 1);
      bgp_rib_readvertise (&w->prefix, w->len);
    }
  vec_free (want);
  hash_free (by_key);
}

/* Once a second, and when a peer's setting changes. Main thread, with the
 * BGP lock. */
void
bgp_redist_tick (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;
  u8 wanted = 0, changed = bm->redist_dirty;

  vec_foreach (peer, bm->peers)
    wanted |= peer->redistribute_flags;

  if (wanted & BGP_REDISTRIBUTE_CONNECTED)
    changed |= bgp_connected_refresh ();
  else if (bm->connected)
    {
      vec_free (bm->connected);
      changed = 1;
    }
  if (wanted & BGP_REDISTRIBUTE_STATIC)
    changed |= bgp_static_refresh ();
  else if (bm->static_tables)
    {
      vec_free (bm->statics);
      vec_free (bm->static_tables);
      changed = 1;
    }
  if (changed)
    bgp_redist_apply ();
  bm->redist_dirty = 0;
}

/* Turn kinds of routes (BGP_REDISTRIBUTE_*) on and off for a peer: at once,
 * also for an established session */
clib_error_t *
bgp_ctl_peer_redistribute (ip46_address_t *addr, u8 on, u8 off)
{
  bgp_main_t *bm = bgp_get_main ();
  BGP_GET_PEER (peer, addr);
  bgp_session_t *s;
  bgp_prefix_t *p;
  u8 was, is;
  was = peer->redistribute_flags;
  is = (was & ~off) | on;
  if (is == was)
    return 0;

  bgp_main_thread_lock ();
  peer->redistribute_flags = is;
  s = bgp_session_find_by_peer (addr);
  if (s && s->state == BGP_STATE_ESTABLISHED)
    vec_foreach (p, bm->prefix_pool)
      {
	u8 had = (p->redist & was) != 0, has = (p->redist & is) != 0;

	if (had == has)
	  continue;
	if (has)
	  bgp_send_update_announce (s, p);
	else if (p->advertised)
	  bgp_send_update_withdraw (s, &p->prefix, p->prefix_len);
	bgp_rib_readvertise (&p->prefix, p->prefix_len);
      }
  /* MACs of static L2 FIB entries, in L2VPN EVPN */
  if (s && s->state == BGP_STATE_ESTABLISHED && ((was ^ is) & BGP_REDISTRIBUTE_STATIC))
    {
      bgp_evpn_route_t *r;
      vec_foreach (r, bm->evpn_route_pool)
	if (r->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT && r->mac_ip.static_mac &&
	    !r->mac_ip.yielded)
	  {
	    if (is & BGP_REDISTRIBUTE_STATIC)
	      bgp_send_evpn_update_announce (s, r);
	    else
	      bgp_send_evpn_update_withdraw (s, r);
	  }
    }
  if (bgp_is_enabled ())
    bgp_redist_tick ();
  bgp_main_thread_unlock ();
  return 0;
}

/* ---- default-originate ------------------------------------------------------
 *
 * "bgp peer default-originate <addr> [ipv6-unicast]": the peer gets a default
 * route (0.0.0.0/0, ::/0) from us, with our next hop, whatever the RIB has.
 * The peer's outbound filters apply to it. A learned default route is not
 * sent to that peer (bgp_rib_prefix_is_announced, bgp_rib6_ours_instead). */

u8
bgp_default_originated (bgp_session_t *s, u8 is_ip6)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);

  return peer && (is_ip6 ? peer->default_originate6 : peer->default_originate4);
}

void
bgp_default_originate_send (bgp_session_t *s, u8 is_ip6, u8 is_add)
{
  if (s->state != BGP_STATE_ESTABLISHED)
    return;
  if (is_ip6)
    {
      bgp_rib6_path_t p = { .local = 1, .session_index = ~0, .local_pref = 100 };
      bgp_policy_route_t r;

      if (!s->mp_reach_ipv6_unicast)
	return;
      if (is_add && bgp_policy_out6 (s, &p, &r))
	{
	  bgp_send_ipv6_announce (s, &p, &r, 0);
	  bgp_policy_route_free (&r);
	}
      else if (!is_add)
	bgp_send_ipv6_withdraw (s, &p.prefix, 0, 0);
      return;
    }
  bgp_prefix_t d = { .local_pref = 100 };
  if (is_add)
    bgp_send_update_announce (s, &d);
  else if (s->mp_reach_ipv4_unicast)
    bgp_send_update_withdraw (s, &d.prefix, 0);
}

clib_error_t *
bgp_ctl_peer_default_originate (ip46_address_t *addr, u8 is_ip6, u8 on)
{
  BGP_GET_PEER (peer, addr);
  u8 *flag = is_ip6 ? &peer->default_originate6 : &peer->default_originate4;
  bgp_session_t *s;

  on = on != 0;
  if (*flag == on)
    return 0;
  bgp_main_thread_lock ();
  *flag = on;
  s = bgp_session_find_by_peer (addr);
  if (s && s->state == BGP_STATE_ESTABLISHED)
    {
      bgp_default_originate_send (s, is_ip6, on);
      if (!on)
	{
	  /* A learned default route may go to the peer again */
	  ip46_address_t zero = {};
	  if (is_ip6)
	    bgp_rib6_readvertise (s, &zero.ip6, 0);
	  else
	    bgp_rib_readvertise (&zero.ip4, 0);
	}
    }
  bgp_main_thread_unlock ();
  return 0;
}
