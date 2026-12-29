/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* "show bgp config": the configuration as CLI commands.
 *
 * It is written from what the plugin has now, not from what was entered: so it
 * has what came from the bgp { } section of the startup configuration, the CLI
 * and the binary API alike, and nothing that is as by default. The commands
 * are in an order in which they can be run on a VPP without BGP configuration
 * (and with the same interfaces and bridge domains). What was not configured
 * is not here: dynamic neighbors, redistributed and learned routes.
 *
 * Secrets are never shown. A line that starts with "#" is a comment, also in a
 * file for "exec".
 */
#include <bgp_evpn/bgp.h>
#include <vnet/ethernet/ethernet.h>

/* The lines so far */
typedef struct
{
  u8 **lines;
  u8 secrets; /* one was left out */
} bgp_run_t;

static void
bgp_run_add (bgp_run_t *r, char *fmt, ...)
{
  va_list va;

  va_start (va, fmt);
  vec_add1 (r->lines, va_format (0, fmt, &va));
  va_end (va);
}

/* An empty line between two parts */
static void
bgp_run_part (bgp_run_t *r)
{
  if (vec_len (r->lines) && vec_len (vec_end (r->lines)[-1]))
    vec_add1 (r->lines, 0);
}

/* A name for an interface that is still there */
static int
bgp_run_if_ok (u32 sw_if_index)
{
  return vnet_get_sw_interface_or_null (vnet_get_main (), sw_if_index) != 0;
}

static u8 *
format_bgp_run_if (u8 *s, va_list *args)
{
  u32 sw_if_index = va_arg (*args, u32);

  return format (s, "%U", format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index);
}

static char *
bgp_run_on (u32 on)
{
  return on ? "on" : "off";
}

/* ---- global ------------------------------------------------------------- */

static void
bgp_run_global (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  u8 *s = 0;
  u32 *as;

  if (bm->heap_size && bm->heap_size != BGP_MEM_HEAP_SIZE)
    bgp_run_add (r, "bgp memory-size %lu", bm->heap_size >> 20);
  if (l->max_routes_per_bd != BGP_LIMIT_DEFAULT_ROUTES_PER_BD)
    s = format (s, " max-routes-per-bd %u", l->max_routes_per_bd);
  if (l->max_routes != BGP_LIMIT_DEFAULT_ROUTES)
    s = format (s, " max-routes %u", l->max_routes);
  if (l->max_tunnels != BGP_LIMIT_DEFAULT_TUNNELS)
    s = format (s, " max-tunnels %u", l->max_tunnels);
  if (l->min_free_memory != BGP_LIMIT_DEFAULT_MIN_FREE)
    s = format (s, " min-free-memory %lu", l->min_free_memory >> 20);
  if (l->max_ipv4_routes != BGP_LIMIT_DEFAULT_IPV4_ROUTES)
    s = format (s, " max-ipv4-routes %u", l->max_ipv4_routes);
  if (l->max_ipv6_routes != BGP_LIMIT_DEFAULT_IPV6_ROUTES)
    s = format (s, " max-ipv6-routes %u", l->max_ipv6_routes);
  if (s)
    bgp_run_add (r, "bgp limits%v", s);
  vec_free (s);

  if (bm->local_as)
    bgp_run_add (r, "bgp local-as %u", bm->local_as);
  if (bm->router_id)
    bgp_run_add (r, "bgp router-id %U", format_ip4_address, &bm->router_id);
  if (bm->cluster_id)
    bgp_run_add (r, "bgp cluster-id %U", format_ip4_address, &bm->cluster_id);
  if (bm->confed_id)
    bgp_run_add (r, "bgp confederation identifier %u", bm->confed_id);
  vec_foreach (as, bm->confed_peers)
    s = format (s, " %u", *as);
  if (s)
    bgp_run_add (r, "bgp confederation peers%v", s);
  vec_free (s);
  if (bm->ebgp_policy_off)
    bgp_run_add (r, "bgp ebgp-requires-policy off");
  if (bm->startup_retry_timeout != BGP_STARTUP_RETRY_DEFAULT)
    bgp_run_add (r, "# in startup.conf only: startup-retry-timeout %.0f",
		 bm->startup_retry_timeout);
}

static void
bgp_run_policies (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_prefix_list_t *pl;
  bgp_plist_entry_t *pe;
  bgp_community_list_t *cl;
  bgp_clist_entry_t *ce;
  bgp_aspath_list_t *al;
  bgp_aspath_entry_t *ae;
  bgp_route_policy_t *rp;
  bgp_rpol_entry_t *e;

  vec_foreach (pl, bm->prefix_lists)
    vec_foreach (pe, pl->entries)
      bgp_run_add (r, "bgp prefix-list %v %U", pl->name, format_bgp_plist_entry, pe);
  vec_foreach (cl, bm->community_lists)
    vec_foreach (ce, cl->entries)
      bgp_run_add (r, "bgp community-list %v %U", cl->name, format_bgp_clist_entry, ce);
  vec_foreach (al, bm->aspath_lists)
    vec_foreach (ae, al->entries)
      bgp_run_add (r, "bgp as-path-list %v %U", al->name, format_bgp_aspath_entry, ae);
  vec_foreach (rp, bm->route_policies)
    vec_foreach (e, rp->entries)
      bgp_run_add (r, "bgp route-policy %v %U", rp->name, format_bgp_rpol_entry, e);
}

static void
bgp_run_rpki_bmp (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vrp_key_t *k;
  bgp_tcpc_t *c;

  pool_foreach (c, bm->tcpcs)
    if (c->kind == BGP_TCPC_RTR)
      bgp_run_add (r, "bgp rpki cache %U port %u refresh %u retry %u expire %u", format_bgp_addr,
		   &c->addr, c->port, c->rtr_refresh, c->rtr_retry_int, c->rtr_expire);
  vec_foreach (k, bm->rpki_static)
    bgp_run_add (r, "bgp rpki roa %U/%u max-length %u origin-as %u",
		 k->is_ip6 ? (format_function_t *) format_ip6_address : format_ip4_address,
		 k->is_ip6 ? (void *) &k->prefix6 : (void *) &k->prefix, k->len, k->maxlen, k->asn);
  if (bm->rpki_reject_invalid)
    bgp_run_add (r, "bgp rpki reject-invalid on");
  pool_foreach (c, bm->tcpcs)
    if (c->kind == BGP_TCPC_BMP)
      bgp_run_add (r, "bgp bmp station %U port %u retry %u", format_bgp_addr, &c->addr, c->port,
		   c->retry);
}

/* ---- address families --------------------------------------------------- */

static void
bgp_run_route_maps (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ext_community_t *rt, *o;
  bgp_evpn_route_map_t *rm;

  vec_foreach (rm, bm->evpn_route_maps)
    {
      vec_foreach (rt, rm->import_rts)
	{
	  vec_foreach (o, rm->rt_list)
	    if (!memcmp (o, rt, sizeof (*o)))
	      break;
	  bgp_run_add (r, "bgp route-map %v route-target %U %s", rm->name, format_bgp_rt, rt,
		       o < vec_end (rm->rt_list) ? "both" : "import");
	}
      vec_foreach (rt, rm->rt_list)
	{
	  vec_foreach (o, rm->import_rts)
	    if (!memcmp (o, rt, sizeof (*o)))
	      break;
	  if (o == vec_end (rm->import_rts))
	    bgp_run_add (r, "bgp route-map %v route-target %U export", rm->name, format_bgp_rt, rt);
	}
    }
}

static void
bgp_run_ipv4 (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ipv4_table_t *t;
  bgp_aggregate_t *a;
  bgp_prefix_t *p;

  vec_foreach (t, bm->ipv4_tables)
    {
      if (!t->table_id && !t->route_map_name && t->install && t->advertise)
	continue;
      u8 *s = format (0, "bgp ipv4-unicast table %u", t->table_id);
      if (t->route_map_name)
	s = format (s, " route-map %v", t->route_map_name);
      if (!t->install)
	s = format (s, " install off");
      if (!t->advertise)
	s = format (s, " advertise off");
      vec_add1 (r->lines, s);
    }
  if (bm->ipv4_max_paths > 1 || bm->ipv4_multipath_relax)
    bgp_run_add (r, "bgp ipv4-unicast maximum-paths %u%s", bm->ipv4_max_paths,
		 bm->ipv4_multipath_relax ? " relax" : "");
  if (bm->damp_enabled)
    bgp_run_add (r,
		 "bgp ipv4-unicast dampening half-life %u reuse %u suppress %u "
		 "max-suppress %u",
		 bm->damp_half_life, bm->damp_reuse, bm->damp_suppress, bm->damp_max_suppress);
  vec_foreach (a, bm->aggregates)
    bgp_run_add (r, "bgp ipv4-unicast aggregate %U/%u%s", format_ip4_address, &a->prefix, a->len,
		 a->summary_only ? " summary-only" : "");
  vec_foreach (p, bm->prefix_pool)
    {
      if (p->redist)
	continue;
      u8 *s = format (0, "bgp announce %U/%u", format_ip4_address, &p->prefix, p->prefix_len);
      if (p->next_hop.as_u32)
	s = format (s, " next-hop %U", format_ip4_address, &p->next_hop);
      if (p->table_id)
	s = format (s, " table %u", p->table_id);
      vec_add1 (r->lines, s);
    }
}

static void
bgp_run_ipv6 (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_path_t *p;

  if (!ip6_address_is_zero (&bm->ipv6_next_hop))
    bgp_run_add (r, "bgp ipv6-unicast next-hop %U", format_ip6_address, &bm->ipv6_next_hop);
  if (bm->ipv6_install_off)
    bgp_run_add (r, "bgp ipv6-unicast install off");
  if (bm->ipv6_max_paths > 1 || bm->ipv6_multipath_relax)
    bgp_run_add (r, "bgp ipv6-unicast maximum-paths %u%s", bm->ipv6_max_paths,
		 bm->ipv6_multipath_relax ? " relax" : "");
  pool_foreach (p, bm->rib6_paths)
    if (p->local)
      bgp_run_add (r, "bgp ipv6-unicast network %U/%u", format_ip6_address, &p->prefix, p->len);
}

/* A route announced by hand */
static void
bgp_run_evpn_route (bgp_run_t *r, bgp_evpn_route_t *e)
{
  bgp_vni_bd_map_t *map;
  ip4_address_t vtep;
  u8 *s = 0;

  switch (e->route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      if (e->mac_ip.learned)
	return; /* or a static L2 FIB entry */
      s =
	format (0, "bgp evpn announce mac-ip mac %U", format_ethernet_address, e->mac_ip.mac_addr);
      if (e->mac_ip.ip_len)
	s = format (s, " ip %U", format_ip4_address, &e->mac_ip.ip_addr.ip4);
      s = format (s, " vni %u", e->mac_ip.vni);
      if (e->mac_ip.ethernet_tag)
	s = format (s, " tag %u", e->mac_ip.ethernet_tag);
      s = format (s, " next-hop %U", format_ip4_address, &e->mac_ip.next_hop);
      break;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      map = bgp_vni_bd_map_find_by_vni (e->imet.vni);
      vtep.as_u32 = 0;
      if (map && !map->is_l3vni)
	bgp_evpn_local_vtep (map, &vtep);
      if (vtep.as_u32 && vtep.as_u32 == e->imet.originating_router_ip.as_u32 &&
	  vtep.as_u32 == e->imet.next_hop.as_u32 && !e->imet.ethernet_tag)
	{
	  s = format (0, "bgp l2vpn evpn announce bd %u", map->bd_id);
	  break;
	}
      s = format (0, "bgp evpn announce imet vni %u", e->imet.vni);
      if (e->imet.ethernet_tag)
	s = format (s, " tag %u", e->imet.ethernet_tag);
      s = format (s, " originating-ip %U next-hop %U", format_ip4_address,
		  &e->imet.originating_router_ip, format_ip4_address, &e->imet.next_hop);
      break;
    case BGP_EVPN_IP_PREFIX:
      map = bgp_vni_bd_map_find_by_vni (e->prefix.vni);
      s = format (0, "%sbgp evpn announce prefix %U/%u l3vni %u",
		  map && !bgp_run_if_ok (map->bvi_sw_if_index) ? "# no BVI: " : "",
		  format_ip46_address, &e->prefix.prefix,
		  e->prefix.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, e->prefix.prefix_len,
		  e->prefix.vni);
      if (!ip46_address_is_zero (&e->prefix.gw))
	s = format (s, " gw %U", format_bgp_addr, &e->prefix.gw);
      break;
    default: /* Types 1 and 4 follow from "es" */
      return;
    }
  vec_add1 (r->lines, s);
}

static void
bgp_run_evpn (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  bgp_evpn_route_t *e;
  bgp_evpn_es_t *es, *o;

  if (bm->evpn_import_any)
    bgp_run_add (r, "bgp l2vpn evpn import-policy any");
  if (!bm->evpn_auto_rt_import)
    bgp_run_add (r, "bgp l2vpn evpn auto-rt disable import");
  if (bm->evpn_auto_rt_export ||
      (bm->evpn_auto_rt_import && (bm->evpn_auto_rt_any_as || bm->evpn_auto_rt_as)))
    {
      u8 *s =
	format (0, "bgp l2vpn evpn auto-rt enable%s%s%s", bm->evpn_auto_rt_import ? " import" : "",
		bm->evpn_auto_rt_any_as ? " any-as" : "", bm->evpn_auto_rt_export ? " export" : "");
      if (bm->evpn_auto_rt_as)
	s = format (s, " as %u", bm->evpn_auto_rt_as);
      vec_add1 (r->lines, s);
    }
  if (bm->evpn_dup_max_moves != BGP_EVPN_DUP_MOVES_DEFAULT ||
      bm->evpn_dup_time != BGP_EVPN_DUP_TIME_DEFAULT)
    bgp_run_add (r, "bgp l2vpn evpn dup-mac-detection max-moves %u time %u", bm->evpn_dup_max_moves,
		 bm->evpn_dup_time);
  if (bm->evpn_dup_off)
    bgp_run_add (r, "bgp l2vpn evpn dup-mac-detection disable");

  vec_foreach (map, bm->vni_bd_maps)
    {
      u8 *s = 0;

      if (map->is_l3vni)
	{
	  if (!bgp_run_if_ok (map->bvi_sw_if_index))
	    s = format (s, "# bgp l2vpn evpn l3vni %u bd %u: its BVI does not exist", map->vni,
			map->bd_id);
	  else
	    s = format (s, "bgp l2vpn evpn l3vni %u bd %u bvi %U", map->vni, map->bd_id,
			format_bgp_run_if, map->bvi_sw_if_index);
	}
      else
	{
	  s = format (s, "bgp l2vpn evpn vni %u bd %u", map->vni, map->bd_id);
	  if (map->route_map_name)
	    s = format (s, " route-map %v", map->route_map_name);
	  if (map->originating_if_index != ~0)
	    s = format (s, " originator %U", format_bgp_run_if, map->originating_if_index);
	}
      if (map->mpls)
	s = format (s, " encap mpls label %u", map->label);
      if (map->arp_suppress)
	s = format (s, " arp-suppress on");
      vec_add1 (r->lines, s);
    }

  pool_foreach (es, bm->evpn_es)
    {
      bgp_run_add (r, "bgp l2vpn evpn es %U interface %U%s", format_bgp_esi, es->esi,
		   format_bgp_run_if, es->sw_if_index, es->single_active ? " single-active" : "");
      if (!es->df.alg && es->df.pref == BGP_EVPN_DF_DEFAULT_PREF)
	continue;
      /* For the whole segment: once, after its first interface */
      pool_foreach (o, bm->evpn_es)
	if (!memcmp (o->esi, es->esi, sizeof (es->esi)))
	  break;
      if (o == es)
	bgp_run_add (r, "bgp l2vpn evpn es %U df-algorithm %U df-preference %u", format_bgp_esi,
		     es->esi, format_bgp_evpn_df_alg, (u32) es->df.alg, es->df.pref);
    }

  vec_foreach (e, bm->evpn_route_pool)
    bgp_run_evpn_route (r, e);
}

/* ---- peers --------------------------------------------------------------- */

static char *
bgp_run_add_path (u8 flags)
{
  static char *names[] = { "disable", "receive", "send", "both" };
  return names[flags & 3];
}

static int
bgp_run_key_eq (bgp_tcp_key_t *a, bgp_tcp_key_t *b)
{
  return a->alg == b->alg && a->send_id == b->send_id && a->recv_id == b->recv_id &&
	 a->exclude_options == b->exclude_options && vec_is_equal (a->secret, b->secret);
}

/* Is the key among these? */
static int
bgp_run_has_key (bgp_tcp_key_t *keys, bgp_tcp_key_t *key)
{
  bgp_tcp_key_t *k;

  vec_foreach (k, keys)
    if (bgp_run_key_eq (k, key))
      return 1;
  return 0;
}

/* Keys that base has and the peer does not go first: a peer has either a
 * TCP-MD5 password or TCP-AO keys */
static void
bgp_run_peer_keys (bgp_run_t *r, bgp_peer_config_t *p, bgp_peer_config_t *base)
{
  ip46_address_t *a = &p->remote_addr;
  bgp_tcp_key_t *k;

  vec_foreach (k, base->tcp_keys)
    if (bgp_run_has_key (p->tcp_keys, k))
      ;
    else if (k->alg == BGP_TCP_KEY_MD5)
      bgp_run_add (r, "bgp peer password %U none", format_bgp_addr, a);
    else
      bgp_run_add (r, "bgp peer tcp-ao %U send-id %u recv-id %u del", format_bgp_addr, a,
		   k->send_id, k->recv_id);
  vec_foreach (k, p->tcp_keys)
    {
      if (bgp_run_has_key (base->tcp_keys, k))
	continue;
      r->secrets = 1;
      if (k->alg == BGP_TCP_KEY_MD5)
	bgp_run_add (r, "bgp peer password %U <hidden>", format_bgp_addr, a);
      else
	bgp_run_add (r, "bgp peer tcp-ao %U %U secret <hidden>", format_bgp_addr, a,
		     format_bgp_auth_key, k);
    }
}

/* What the peer has that base does not */
static void
bgp_run_peer_settings (bgp_run_t *r, bgp_peer_config_t *p, bgp_peer_config_t *base)
{
  static const struct
  {
    bgp_policy_kind_t kind;
    char *name;
  } kinds[] = {
    { BGP_POLICY_PREFIX_LIST, "prefix-list" },
    { BGP_POLICY_COMMUNITY_LIST, "community-list" },
    { BGP_POLICY_ROUTE_POLICY, "route-policy" },
  };
  ip46_address_t *a = &p->remote_addr;
  u8 on, off;

/* "bgp peer <verb> <addr> <rest>" */
#define _(verb, fmt, ...)                                                                          \
  bgp_run_add (r, "bgp peer " verb " %U " fmt, format_bgp_addr, a, ##__VA_ARGS__)

  /* First, so that the peer is never without them */
  for (int af = 0; af < 2; af++)
    for (int in = 1; in >= 0; in--)
      for (int i = 0; i < ARRAY_LEN (kinds); i++)
	{
	  u8 *f = p->filters[af][in][kinds[i].kind], *b = base->filters[af][in][kinds[i].kind];

	  if (vec_is_equal (f, b))
	    continue;
	  if (f)
	    _ ("filter", "%s %s %s %v", af ? "ipv6-unicast" : "ipv4-unicast", in ? "in" : "out",
	       kinds[i].name, f);
	  else
	    _ ("filter", "%s %s %s none", af ? "ipv6-unicast" : "ipv4-unicast", in ? "in" : "out",
	       kinds[i].name);
	}
  if (p->connection_mode != base->connection_mode)
    _ ("mode", "%s", p->connection_mode == BGP_CONN_MODE_PASSIVE ? "passive" : "active");
  if (p->local_as != base->local_as || p->local_as_dual != base->local_as_dual ||
      p->local_as_prepend_in != base->local_as_prepend_in)
    {
      if (p->local_as)
	_ ("local-as", "%u%s%s", p->local_as, p->local_as_dual ? " dual-as" : "",
	   p->local_as_prepend_in ? " prepend-inbound" : "");
      else
	_ ("local-as", "none");
    }
  /* On before off: a peer always has one */
  for (int v = 1; v >= 0; v--)
    {
      if (p->afi_ipv6_unicast != base->afi_ipv6_unicast && p->afi_ipv6_unicast == v)
	_ ("ipv6-unicast", "%s", bgp_run_on (v));
      if (p->afi_ipv4_unicast != base->afi_ipv4_unicast && p->afi_ipv4_unicast == v)
	_ ("ipv4-unicast", "%s", bgp_run_on (v));
      if (p->afi_l2vpn_evpn != base->afi_l2vpn_evpn && p->afi_l2vpn_evpn == v)
	_ ("l2vpn-evpn", "%s", bgp_run_on (v));
    }
  if (p->local_pref != base->local_pref)
    _ ("local-pref", "%u", p->local_pref);
  if (p->next_hop_self != base->next_hop_self)
    _ ("next-hop-self", "%s", bgp_run_on (p->next_hop_self));
  if (p->enforce_first_as != base->enforce_first_as)
    _ ("enforce-first-as", "%s", bgp_run_on (p->enforce_first_as));
  if (p->allowas_in != base->allowas_in)
    _ ("allowas-in", "%u", p->allowas_in);
  if (p->update_source.sw_if_index != base->update_source.sw_if_index ||
      ip46_address_cmp (&p->update_source.addr, &base->update_source.addr))
    {
      if (!ip46_address_is_zero (&p->update_source.addr))
	_ ("update-source", "%U", format_bgp_addr, &p->update_source.addr);
      else if (p->update_source.sw_if_index == ~0)
	_ ("update-source", "none");
      else if (bgp_run_if_ok (p->update_source.sw_if_index))
	_ ("update-source", "%U", format_bgp_run_if, p->update_source.sw_if_index);
      else
	bgp_run_add (r, "# bgp peer update-source %U: its interface was deleted", format_bgp_addr,
		     a);
    }
  if (p->mrai != base->mrai)
    _ ("mrai", "%u", p->mrai);
  if (p->addpath_evpn != base->addpath_evpn)
    _ ("add-path", "l2vpn-evpn %s", bgp_run_add_path (p->addpath_evpn));
  if (p->addpath_ipv4 != base->addpath_ipv4)
    _ ("add-path", "ipv4-unicast %s", bgp_run_add_path (p->addpath_ipv4));
  if (p->addpath_ipv6 != base->addpath_ipv6)
    _ ("add-path", "ipv6-unicast %s", bgp_run_add_path (p->addpath_ipv6));
  if (p->ext_nexthop != base->ext_nexthop)
    _ ("extended-nexthop", "%s", bgp_run_on (p->ext_nexthop));
  if (p->default_originate4 != base->default_originate4)
    _ ("default-originate", "ipv4-unicast%s", p->default_originate4 ? "" : " off");
  if (p->default_originate6 != base->default_originate6)
    _ ("default-originate", "ipv6-unicast%s", p->default_originate6 ? "" : " off");
  if (p->gtsm_hops != base->gtsm_hops)
    {
      if (p->gtsm_hops)
	_ ("ttl-security", "hops %u", p->gtsm_hops);
      else
	_ ("ttl-security", "off");
    }
  bgp_run_peer_keys (r, p, base);
  if (p->soft_reconfig_inbound != base->soft_reconfig_inbound)
    _ ("soft-reconfiguration", "inbound%s", p->soft_reconfig_inbound ? "" : " no");
  if (p->max_routes != base->max_routes ||
      p->max_routes_warning_only != base->max_routes_warning_only)
    _ ("max-routes", "%u%s l2vpn-evpn", p->max_routes,
       p->max_routes_warning_only ? " warning-only" : "");
  if (p->max_ipv4_routes != base->max_ipv4_routes ||
      p->max_ipv4_warning_only != base->max_ipv4_warning_only)
    _ ("max-routes", "%u%s ipv4-unicast", p->max_ipv4_routes,
       p->max_ipv4_warning_only ? " warning-only" : "");
  if (p->max_ipv6_routes != base->max_ipv6_routes ||
      p->max_ipv6_warning_only != base->max_ipv6_warning_only)
    _ ("max-routes", "%u%s ipv6-unicast", p->max_ipv6_routes,
       p->max_ipv6_warning_only ? " warning-only" : "");
  on = p->redistribute_flags & ~base->redistribute_flags;
  off = base->redistribute_flags & ~p->redistribute_flags;
  if (on)
    _ ("redistribute", "%s",
       on == BGP_REDISTRIBUTE_STATIC	? "static" :
       on == BGP_REDISTRIBUTE_CONNECTED ? "connected" :
					  "connected static");
  if (off)
    _ ("redistribute", "%s%sno", off & BGP_REDISTRIBUTE_CONNECTED ? "connected " : "",
       off & BGP_REDISTRIBUTE_STATIC ? "static " : "");
  if (p->rr_client != base->rr_client)
    _ ("route-reflector-client", "%s", bgp_run_on (p->rr_client));
  if (p->remove_private != base->remove_private)
    _ ("remove-private-as", "%s", p->remove_private == 2 ? "all" : bgp_run_on (p->remove_private));
  if (p->gr_disabled != base->gr_disabled)
    _ ("graceful-restart", "%s", bgp_run_on (!p->gr_disabled));
  if (p->gr_restart_time != base->gr_restart_time)
    _ ("graceful-restart", "restart-time %u", p->gr_restart_time);
  if (p->gr_stale_time != base->gr_stale_time)
    _ ("graceful-restart", "stale-time %u", p->gr_stale_time);
  if (p->bfd != base->bfd || p->bfd_interval_ms != base->bfd_interval_ms ||
      p->bfd_multiplier != base->bfd_multiplier)
    _ ("bfd", "%s interval %u multiplier %u", bgp_run_on (p->bfd), p->bfd_interval_ms,
       p->bfd_multiplier);
#undef _
}

/* A peer that is not in a group: "bgp peer add" with its options, then the rest */
static void
bgp_run_peer (bgp_run_t *r, bgp_peer_config_t *p)
{
  bgp_peer_config_t base;
  bgp_ctl_peer_t a;
  u8 *s;

  bgp_ctl_peer_defaults (&a);
  a.remote = p->remote_addr;
  a.remote_as = p->remote_as;
  s = format (0, "bgp peer add remote %U remote-as %u", format_bgp_addr, &a.remote, a.remote_as);
  if (p->local_as)
    s = format (s, " local-as %u", a.local_as = p->local_as);
  if (!ip46_address_is_zero (&p->local_addr))
    s = format (s, " local %U", format_bgp_addr, &p->local_addr);
  if (p->sw_if_index != ~0 && bgp_run_if_ok (p->sw_if_index))
    s = format (s, " interface %U", format_bgp_run_if, p->sw_if_index);
  if (p->connection_mode != a.mode)
    s = format (s, " mode passive"), a.mode = p->connection_mode;
  if (p->hold_time != a.hold_time)
    s = format (s, " hold-time %u", p->hold_time);
  if (p->connect_retry_time != a.connect_retry)
    s = format (s, " connect-retry %u", p->connect_retry_time);
  vec_add1 (r->lines, s);
  if (p->sw_if_index != ~0 && !bgp_run_if_ok (p->sw_if_index))
    bgp_run_add (r, "# bgp peer %U: its interface was deleted", format_bgp_addr, &a.remote);
  bgp_peer_config_from (&base, &a);
  bgp_run_peer_settings (r, p, &base);
}

static void
bgp_run_peers (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *lr;
  bgp_peer_group_t *g;
  u8 **l;
  u32 i;

  for (i = 0; i < vec_len (bm->peer_groups); i++)
    {
      bgp_run_part (r);
      g = vec_elt_at_index (bm->peer_groups, i);
      bgp_run_add (r, "bgp peer-group %v %v", g->name, g->options);
      vec_foreach (l, g->settings)
	{
	  bgp_run_add (r, "bgp peer-group %v config %U", g->name, format_bgp_cfg_line, *l);
	  r->secrets |= bgp_auth_is_key_setting (*l);
	}
      vec_foreach (lr, bm->listen_ranges)
	if (lr->group == i + 1)
	  {
	    u8 *s =
	      format (0, "bgp listen range %U/%u peer-group %v", format_ip46_address, &lr->prefix,
		      lr->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, lr->len, g->name);
	    if (lr->limit)
	      s = format (s, " limit %u", lr->limit);
	    vec_add1 (r->lines, s);
	  }
    }

  for (i = 0; i < vec_len (bm->peers); i++)
    {
      bgp_peer_config_t *p = vec_elt_at_index (bm->peers, i), *base;

      if (p->dynamic)
	continue;
      bgp_run_part (r);
      if (!p->group)
	{
	  bgp_run_peer (r, p);
	  continue;
	}
      g = vec_elt_at_index (bm->peer_groups, p->group - 1);
      bgp_run_add (r, "bgp peer-group %v member %U", g->name, format_bgp_addr, &p->remote_addr);
      /* This may add a peer for a moment, which can move them all */
      base = bgp_peer_group_base (g, !ip46_address_is_ip4 (&p->remote_addr));
      p = vec_elt_at_index (bm->peers, i);
      if (base)
	bgp_run_peer_settings (r, p, base);
      else
	bgp_run_add (r, "# the group's settings can't be applied: this peer's own are not shown");
    }
}

/* The peers that are started. "bgp enable" does not start any. */
static void
bgp_run_start (bgp_run_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 on = bgp_is_enabled ();
  bgp_peer_config_t *p;

  if (on)
    bgp_run_add (r, "bgp enable");
  vec_foreach (p, bm->peers)
    if (p->enabled && !p->dynamic)
      bgp_run_add (r, "%sbgp peer enable %U",
		   on || p->connection_mode == BGP_CONN_MODE_PASSIVE ? "" : "# after bgp enable: ",
		   format_bgp_addr, &p->remote_addr);
}

/* One command each, without its end of line; an empty one between two parts.
 * The caller frees them. Main thread, in a process: it may run commands. */
u8 **
bgp_running_config (void)
{
  static void (*parts[]) (bgp_run_t *) = {
    bgp_run_global, bgp_run_policies, bgp_run_rpki_bmp, bgp_run_route_maps, bgp_run_ipv4,
    bgp_run_ipv6,   bgp_run_evpn,     bgp_run_peers,	bgp_run_start,
  };
  bgp_run_t r = { 0 };

  for (int i = 0; i < ARRAY_LEN (parts); i++)
    {
      bgp_run_part (&r);
      parts[i](&r);
    }
  if (vec_len (r.lines) && !vec_len (vec_end (r.lines)[-1]))
    vec_dec_len (r.lines, 1);
  if (r.secrets)
    {
      vec_insert (r.lines, 1, 0);
      r.lines[0] =
	format (0, "# Secrets are not shown: put them in place of <hidden> before you use this");
    }
  return r.lines;
}

BGP_CLI (bgp_show_config_command, "show bgp config", "show bgp config")
{
  u8 **lines = bgp_running_config (), **l;

  if (!vec_len (lines))
    vlib_cli_output (vm, "No BGP configuration");
  vec_foreach (l, lines)
    {
      if (vec_len (*l))
	vlib_cli_output (vm, "%v", *l);
      else
	bgp_show_blank (vm);
      vec_free (*l);
    }
  vec_free (lines);
  return 0;
}
