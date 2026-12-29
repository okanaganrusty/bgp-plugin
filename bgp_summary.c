/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief What BGP holds per address family: "show bgp" and bgp_family_dump.
 *
 * Counted from the tables when asked. Main thread only.
 */

#include <bgp_evpn/bgp.h>

static const char *bgp_family_names[BGP_FAMILY_N] = {
  [BGP_FAMILY_IPV4_UNICAST] = "IPv4 unicast",
  [BGP_FAMILY_IPV6_UNICAST] = "IPv6 unicast",
  [BGP_FAMILY_L2VPN_EVPN] = "L2VPN EVPN",
};

/* As shown: EVPN last, its route types follow */
static const u8 bgp_family_order[BGP_FAMILY_N] = { BGP_FAMILY_IPV4_UNICAST, BGP_FAMILY_IPV6_UNICAST,
						   BGP_FAMILY_L2VPN_EVPN };

static const char *bgp_evpn_type_names[6] = {
  [BGP_EVPN_ETHERNET_AUTO_DISCOVERY] = "1 Ethernet A-D",
  [BGP_EVPN_MAC_IP_ADVERTISEMENT] = "2 MAC/IP",
  [BGP_EVPN_INCLUSIVE_MULTICAST] = "3 Multicast",
  [BGP_EVPN_ETHERNET_SEGMENT] = "4 Ethernet segment",
  [BGP_EVPN_IP_PREFIX] = "5 IP prefix",
};

static u8
bgp_summary_session_up (bgp_session_t *s)
{
  return s->state == BGP_STATE_ESTABLISHED;
}

uword *
bgp_ipv4_exported (void)
{
  uword *seen = hash_create (0, sizeof (uword));
  bgp_adv_route_t *routes = 0, *r;
  bgp_session_t *s;

  bgp_foreach_session (s)
  {
    vec_reset_length (routes);
    bgp_ipv4_advertised (s, &routes);
    vec_foreach (r, routes)
      hash_set (seen, bgp_ipv4_key (&r->prefix, r->len), 1);
  }
  vec_free (routes);
  return seen;
}

static u32
bgp_summary_ipv6_exported (void)
{
  uword *seen = hash_create (0, sizeof (uword));
  bgp_adv_route6_t *routes = 0, *r;
  bgp_session_t *s;
  u32 n;

  bgp_foreach_session (s)
  {
    if (!bgp_summary_session_up (s))
      continue;
    vec_reset_length (routes);
    bgp_rib6_advertised (s, &routes);
    vec_foreach (r, routes) /* 64-bit hash, as in bgp_summary_evpn */
      hash_set (seen, hash_memory (&r->prefix, sizeof (r->prefix), r->len), 1);
  }
  n = hash_elts (seen);
  hash_free (seen);
  vec_free (routes);
  return n;
}

/* Every peer with the family has each of our routes, except those of a bridge
 * domain that does not exist now (bgp_send_evpn_update_announce) */
static u8
bgp_evpn_route_is_sent (bgp_evpn_route_t *r)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (bgp_evpn_route_vni (r));

  return !map || !map->bd_absent;
}

u32
bgp_evpn_advertised (bgp_session_t *s, bgp_evpn_route_t **routes)
{
  bgp_evpn_route_t *r;
  u32 n = 0;

  if (!bgp_summary_session_up (s) || !s->mp_evpn)
    return 0;
  vec_foreach (r, bgp_get_main ()->evpn_route_pool)
    if (bgp_evpn_route_is_sent (r))
      {
	if (routes)
	  vec_add1 (*routes, *r);
	n++;
      }
  return n;
}

static u8
bgp_evpn_has_peer_up (void)
{
  bgp_session_t *s;

  bgp_foreach_session (s) if (bgp_summary_session_up (s) && s->mp_evpn) return 1;
  return 0;
}

bgp_evpn_vni_usage_t *
bgp_evpn_vni_usage (void)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *by_vni = hash_create (0, sizeof (uword)), *p;
  bgp_evpn_vni_usage_t *usage = 0, *u;
  bgp_evpn_rib_entry_t *e;
  bgp_vni_bd_map_t *map;
  bgp_evpn_route_t *r;

  vec_foreach (map, bm->vni_bd_maps)
    {
      hash_set (by_vni, map->vni, vec_len (usage));
      vec_add2 (usage, u, 1);
      clib_memset (u, 0, sizeof (*u));
      u->vni = map->vni;
    }
  /* One pass for all VNIs */
  if (bm->evpn_rib.initialized)
    pool_foreach (e, bm->evpn_rib.entries)
      if (e->vni && (p = hash_get (by_vni, e->vni)))
	usage[p[0]].imported += bgp_evpn_rib_entry_imported (e) != 0;
  if (bgp_evpn_has_peer_up ())
    vec_foreach (r, bm->evpn_route_pool)
      if ((p = hash_get (by_vni, bgp_evpn_route_vni (r))))
	usage[p[0]].exported += bgp_evpn_route_is_sent (r);
  hash_free (by_vni);
  return usage;
}

static void
bgp_summary_ipv4 (bgp_family_summary_t *f)
{
  bgp_ipv4_table_t *t;
  uword *exported;
  bgp_rib_table_t *rt = &bgp_get_main ()->rib_table;
  bgp_rib_prefix_t *p;
  u32 *pi;

  pool_foreach (p, rt->prefixes)
    {
      u32 n = 0;
      vec_foreach (pi, p->paths)
	n += pool_elt_at_index (rt->entries, *pi)->source == BGP_RIB_SOURCE_PEER;
      f->paths += n;
      f->routes += n != 0;
      vec_foreach (t, bgp_get_main ()->ipv4_tables)
	if (bgp_ipv4_table_imports_prefix (t, p))
	  {
	    f->imported++;
	    break;
	  }
    }
  exported = bgp_ipv4_exported ();
  f->exported = hash_elts (exported);
  hash_free (exported);
  f->best = rt->n_best_routes;
  f->installed = rt->n_fib_installed;
  f->own = vec_len (bgp_get_main ()->prefix_pool);
}

static void
bgp_summary_ipv6 (bgp_family_summary_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *p;
  u32 *pi;

  pool_foreach (p, bm->rib6_prefixes)
    {
      u32 n = 0;
      vec_foreach (pi, p->paths)
	{
	  u8 local = pool_elt_at_index (bm->rib6_paths, *pi)->local;
	  n += !local;
	  f->own += local;
	}
      f->paths += n;
      f->routes += n != 0;
      f->best += p->best != ~0 && !pool_elt_at_index (bm->rib6_paths, p->best)->local;
    }
  f->installed = bm->rib6_installed;
  f->imported = f->best; /* one table, without a policy of its own */
  f->exported = bgp_summary_ipv6_exported ();
}

static void
bgp_summary_evpn (bgp_family_summary_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_route_t *r;
  uword *seen = hash_create (0, sizeof (uword));
  u8 up = bgp_evpn_has_peer_up ();
  int i;

  if (bm->evpn_rib.initialized)
    pool_foreach (e, bm->evpn_rib.entries)
      {
	bgp_evpn_type_summary_t *ts = f->evpn + (e->key.route_type % 6);
	bgp_evpn_rib_key_t k = e->key;
	u64 h;

	ts->paths++;
	ts->imported += bgp_evpn_rib_entry_imported (e);
	/* The same NLRI from another peer, or with another path ID, is another
	 * path of one route. A 64-bit hash: no collision worth a key store. */
	ip46_address_reset (&k.peer);
	k.path_id = 0;
	h = hash_memory (&k, sizeof (k), 0);
	if (!hash_get (seen, h))
	  {
	    hash_set (seen, h, 1);
	    ts->routes++;
	  }
      }
  hash_free (seen);
  vec_foreach (r, bm->evpn_route_pool)
    {
      f->evpn[r->route_type % 6].own++;
      f->evpn[r->route_type % 6].exported += up && bgp_evpn_route_is_sent (r);
    }

  f->evpn[BGP_EVPN_MAC_IP_ADVERTISEMENT].installed = pool_elts (bm->evpn_remote_macs);
  pool_foreach (t, bm->evpn_remote_vteps)
    f->evpn[BGP_EVPN_INCLUSIVE_MULTICAST].installed += t->imet;
  f->evpn[BGP_EVPN_IP_PREFIX].installed = pool_elts (bm->evpn_remote_prefixes);

  for (i = 1; i < 6; i++)
    {
      f->routes += f->evpn[i].routes;
      f->paths += f->evpn[i].paths;
      f->best += f->evpn[i].imported;
      f->installed += f->evpn[i].installed;
      f->own += f->evpn[i].own;
      f->exported += f->evpn[i].exported;
    }
  f->imported = f->best;
}

/* families: BGP_FAMILY_N elements */
void
bgp_family_summary (bgp_family_summary_t *families)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;
  int i;

  clib_memset (families, 0, BGP_FAMILY_N * sizeof (*families));
  bgp_main_thread_lock ();
  vec_foreach (peer, bm->peers)
    {
      bgp_session_t *s = bgp_session_find_by_peer (&peer->remote_addr);
      u8 up = s && s->state == BGP_STATE_ESTABLISHED;

      families[BGP_FAMILY_IPV4_UNICAST].peers += peer->afi_ipv4_unicast != 0;
      families[BGP_FAMILY_IPV6_UNICAST].peers += peer->afi_ipv6_unicast != 0;
      families[BGP_FAMILY_L2VPN_EVPN].peers += peer->afi_l2vpn_evpn != 0;
      if (!up)
	continue;
      families[BGP_FAMILY_IPV4_UNICAST].peers_up += s->mp_reach_ipv4_unicast != 0;
      families[BGP_FAMILY_IPV6_UNICAST].peers_up += s->mp_reach_ipv6_unicast != 0;
      families[BGP_FAMILY_L2VPN_EVPN].peers_up += s->mp_evpn != 0;
    }
  bgp_summary_ipv4 (families + BGP_FAMILY_IPV4_UNICAST);
  bgp_summary_ipv6 (families + BGP_FAMILY_IPV6_UNICAST);
  bgp_summary_evpn (families + BGP_FAMILY_L2VPN_EVPN);
  bgp_main_thread_unlock ();

  /* Routes may outlive the peers' setting (graceful restart) */
  for (i = 0; i < BGP_FAMILY_N; i++)
    families[i].enabled = families[i].peers || families[i].paths || families[i].own;
}

/* One row of "show bgp": routes learned (different prefixes or EVPN routes),
 * their paths (one per peer and path ID), what is in the FIB, ours, and what
 * the peers have from us. The API (bgp_family_dump) also has best and
 * imported, which rarely differ from installed. */
static void
bgp_show_family_row (vlib_main_t *vm, char *name, char *peers, u32 routes, u32 paths, u32 installed,
		     u32 own, u32 exported)
{
  vlib_cli_output (vm, "  %-22s %-9s %-10u %-10u %-10u %-11u %u", name, peers, routes, paths,
		   installed, own, exported);
}

void
bgp_show_families (vlib_main_t *vm)
{
  bgp_family_summary_t families[BGP_FAMILY_N], *f;
  u8 *off = 0, *s = 0;
  int i, j;

  bgp_family_summary (families);
  vlib_cli_output (vm, "Address Families");
  vlib_cli_output (vm, "  %-22s %-9s %-10s %-10s %-10s %-11s %s", "Family", "Peers Up", "Routes",
		   "Paths", "Installed", "Originated", "Advertised");
  for (i = 0; i < BGP_FAMILY_N; i++)
    {
      u8 id = bgp_family_order[i];
      f = families + id;
      if (!f->enabled)
	{
	  off = format (off, "%s%s", off ? ", " : "", bgp_family_names[id]);
	  continue;
	}
      vec_reset_length (s);
      s = format (s, "%u/%u%c", f->peers_up, f->peers, 0);
      bgp_show_family_row (vm, (char *) bgp_family_names[id], (char *) s, f->routes, f->paths,
			   f->installed, f->own, f->exported);
      if (id == BGP_FAMILY_L2VPN_EVPN)
	for (j = 1; j < 6; j++)
	  if (f->evpn[j].paths || f->evpn[j].own)
	    {
	      vec_reset_length (s);
	      s = format (s, "  %s%c", bgp_evpn_type_names[j], 0);
	      bgp_show_family_row (vm, (char *) s, "", f->evpn[j].routes, f->evpn[j].paths,
				   f->evpn[j].installed, f->evpn[j].own, f->evpn[j].exported);
	    }
    }
  vec_free (s);
  vlib_cli_output (vm, "  Routes: learned from peers, each counted once. "
		       "Paths: one per peer and path ID.");
  vlib_cli_output (vm, "  Installed: in the FIB (EVPN: MACs, flood tunnels "
		       "and prefixes).");
  if (off)
    vlib_cli_output (vm, "  Not enabled on any peer: %v", off);
  vec_free (off);
}
