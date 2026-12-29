/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief Look up EVPN routes by MAC, IP, prefix, VNI, RD, route target or peer:
 * every path of a route, from every peer, and our own; which one is best, why
 * a path is not used, and what VPP forwards to.
 *
 * "show bgp l2vpn evpn paths" and bgp_evpn_route_dump. Main thread only.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/ethernet/ethernet.h>

/* The 2-octet number in the route distinguishers <router-id>:<number> of our
 * routes of a VNI (RFC 7432 7.9): the VNI when it fits. A VNI has 24 bits:
 * above 65535 its low 16 bits, or, when another VNI has that number, the
 * highest free one. A VNI keeps its number until VPP stops, so a withdraw has
 * the RD of the announcement. 0 is the per-ES routes'. Main thread only. */
u32
bgp_evpn_rd_number (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *p = hash_get (bm->evpn_rd_by_vni, vni);
  u32 n = vni & 0xFFFF;

  if (p)
    return p[0];
  if (!n || clib_bitmap_get (bm->evpn_rd_used, n))
    {
      for (n = 0xFFFF; n && clib_bitmap_get (bm->evpn_rd_used, n); n--)
	;
      if (!n)
	{
	  vlib_log_err (bm->log_class, "EVPN: no free route distinguisher for VNI %u", vni);
	  return vni & 0xFFFF;
	}
      vlib_log_info (bm->log_class, "EVPN: VNI %u: number %u in its route distinguisher", vni, n);
    }
  bm->evpn_rd_used = clib_bitmap_set (bm->evpn_rd_used, n, 1);
  hash_set (bm->evpn_rd_by_vni, vni, n);
  return n;
}

/* a:b of a route distinguisher, whatever its type; is_ip: <address>:<n> */
static void
bgp_evpn_rd_value (const u8 *rd, u32 *a, u32 *b, u8 *is_ip)
{
  *is_ip = rd[1] == 1;
  if (rd[1] == 0)
    {
      *a = (rd[2] << 8) | rd[3];
      *b = clib_net_to_host_u32 (clib_mem_unaligned (rd + 4, u32));
    }
  else
    {
      *a = clib_net_to_host_u32 (clib_mem_unaligned (rd + 2, u32));
      *b = (rd[6] << 8) | rd[7];
    }
}

static int
bgp_evpn_rd_match (const u8 *x, const u8 *y)
{
  u32 a1, b1, a2, b2;
  u8 ip1, ip2;

  if (!memcmp (x, y, 8))
    return 1;
  if (x[0] || y[0] || x[1] > 2 || y[1] > 2)
    return 0;
  bgp_evpn_rd_value (x, &a1, &b1, &ip1);
  bgp_evpn_rd_value (y, &a2, &b2, &ip2);
  return a1 == a2 && b1 == b2 && ip1 == ip2;
}

/* <address>:<n> or <AS>:<n> */
static uword
unformat_bgp_evpn_rd (unformat_input_t *input, va_list *args)
{
  u8 *rd = va_arg (*args, u8 *);
  bgp_ext_community_t rt;

  /* The same three forms as a route target */
  if (!unformat (input, "%U", unformat_bgp_rt, &rt) || rt.as == BGP_RT_ANY_AS)
    return 0;
  clib_memset (rd, 0, 8);
  rd[1] = rt.type;
  if (rt.type == 0)
    {
      rd[2] = rt.as >> 8;
      rd[3] = rt.as;
      clib_mem_unaligned (rd + 4, u32) = clib_host_to_net_u32 (rt.val);
    }
  else
    {
      clib_mem_unaligned (rd + 2, u32) = clib_host_to_net_u32 (rt.as);
      rd[6] = rt.val >> 8;
      rd[7] = rt.val;
    }
  return 1;
}

static int
bgp_evpn_rts_have (bgp_ext_community_t *rts, bgp_ext_community_t *want)
{
  bgp_ext_community_t *rt;

  vec_foreach (rt, rts)
    if (rt->subtype == BGP_EVPN_EXT_COM_RT && rt->val == want->val &&
	(want->as == BGP_RT_ANY_AS ||
	 (rt->as == want->as && ((rt->type & 0x3F) == 1) == ((want->type & 0x3F) == 1))))
      return 1;
  return 0;
}

static int
bgp_evpn_in_prefix (const u8 *addr, const u8 *pfx, u8 len)
{
  u8 bytes = len / 8, bits = len % 8;

  return !memcmp (addr, pfx, bytes) && (!bits || !((addr[bytes] ^ pfx[bytes]) >> (8 - bits)));
}

/* The route targets of a path: as received, or as our route is sent with.
 * The caller frees them. */
bgp_ext_community_t *
bgp_evpn_path_rts (bgp_evpn_path_t *p)
{
  bgp_ext_community_t *all = 0, *rts, *rt;
  u32 *vnis, *v;

  if (p->e)
    {
      /* The entry has the other extended communities too */
      vec_foreach (rt, p->e->rts)
	if (rt->subtype == BGP_EVPN_EXT_COM_RT)
	  vec_add1 (all, *rt);
      return all;
    }

  if (p->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    return 0; /* an ES-Import RT, not a route target */
  if (p->vni)
    return bgp_evpn_export_rts (p->vni);
  /* Ethernet A-D per ES: those of every VNI on the segment */
  vnis = bgp_evpn_es_vnis (p->esi);
  vec_foreach (v, vnis)
    {
      rts = bgp_evpn_export_rts (*v);
      vec_append (all, rts);
      vec_free (rts);
    }
  vec_free (vnis);
  return all;
}

/* Search by bridge domain: by the VNI it is mapped to. Without a mapping, by
 * the VNI of the same number, unless that is another bridge domain's. */
void
bgp_evpn_filter_set_bd (bgp_evpn_route_filter_t *f, u32 bd_id)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_id);

  f->have_bd = 1;
  f->bd_id = bd_id;
  f->bd_vni = map ? map->vni : bgp_vni_bd_map_find_by_vni (bd_id) ? 0 : bd_id;
}

/* Routes without a VNI (0) are in no bridge domain */
int
bgp_evpn_filter_vni_matches (bgp_evpn_route_filter_t *f, u32 vni)
{
  return (!f->vni || f->vni == vni) && (!f->have_bd || (vni && f->bd_vni == vni));
}

/* Say which VNI a bridge domain without a mapping was searched by */
void
bgp_evpn_show_filter_bd (vlib_main_t *vm, bgp_evpn_route_filter_t *f)
{
  bgp_vni_bd_map_t *map;

  if (!f->have_bd || bgp_vni_bd_map_find (f->bd_id))
    return;
  if (f->bd_vni)
    vlib_cli_output (vm, "Bridge domain %u has no VNI configured: showing VNI %u", f->bd_id,
		     f->bd_vni);
  else if ((map = bgp_vni_bd_map_find_by_vni (f->bd_id)))
    vlib_cli_output (vm,
		     "Bridge domain %u has no VNI configured (VNI %u is bridge "
		     "domain %u)",
		     f->bd_id, map->vni, map->bd_id);
  else
    vlib_cli_output (vm, "Bridge domain %u has no VNI configured", f->bd_id);
}

static int
bgp_evpn_path_matches (bgp_evpn_route_filter_t *f, bgp_evpn_path_t *p)
{
  if (f->route_type && f->route_type != p->route_type)
    return 0;
  if (!bgp_evpn_filter_vni_matches (f, p->vni))
    return 0;
  if (f->have_mac && (p->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT || memcmp (f->mac, p->mac, 6)))
    return 0;
  if (f->ip_len && (p->route_type == BGP_EVPN_IP_PREFIX || f->ip_len != p->ip_len ||
		    memcmp (f->ip, p->ip, f->ip_len / 8)))
    return 0;
  if (f->pfx_ip_len)
    {
      u8 len = p->route_type == BGP_EVPN_IP_PREFIX ? p->prefix_len : p->ip_len;
      if ((p->route_type != BGP_EVPN_IP_PREFIX && p->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT) ||
	  p->ip_len != f->pfx_ip_len || len < f->pfx_len ||
	  !bgp_evpn_in_prefix (p->ip, f->pfx, f->pfx_len))
	return 0;
    }
  if (f->have_rd && !bgp_evpn_rd_match (f->rd, p->rd))
    return 0;
  if (f->have_rt)
    {
      bgp_ext_community_t *rts = bgp_evpn_path_rts (p);
      int ok = bgp_evpn_rts_have (rts, &f->rt);
      vec_free (rts);
      if (!ok)
	return 0;
    }
  return 1;
}

/* By route, then the best path, ours, the other imported ones, and by peer,
 * RD, IP and path ID */
static int
bgp_evpn_path_cmp (void *a1, void *a2)
{
  bgp_evpn_path_t *a = a1, *b = a2;
  int c;

#define _(x, y)                                                                                    \
  if ((x) != (y))                                                                                  \
    return (x) < (y) ? -1 : 1;
  _ (a->route_type, b->route_type)
  _ (a->vni, b->vni)
  if ((c = memcmp (a->mac, b->mac, 6)))
    return c;
  if (a->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT)
    {
      if ((c = memcmp (a->ip, b->ip, 16)))
	return c;
      _ (a->prefix_len, b->prefix_len)
      if ((c = memcmp (a->esi, b->esi, 10)))
	return c;
      _ (a->ethernet_tag, b->ethernet_tag)
    }
  _ (b->best, a->best)
  _ (b->own != 0, a->own != 0)
  _ (b->imported, a->imported)
  if (a->e && b->e && (c = bgp_addr_cmp (&a->e->key.peer, &b->e->key.peer)))
    return c;
  if ((c = memcmp (a->rd, b->rd, 8)))
    return c;
  _ (a->ip_len, b->ip_len)
  if ((c = memcmp (a->ip, b->ip, 16)))
    return c;
  if (a->e && b->e)
    _ (a->e->key.path_id, b->e->key.path_id)
#undef _
  return 0;
}

/* Paths of one route: Type 2: a MAC in a VNI (VPP has one L2 FIB entry for
 * it, whatever the IP). Type 3: an originator, Type 5: a prefix in a VNI;
 * Type 1 and 4: an Ethernet segment. */
static int
bgp_evpn_path_same_route (bgp_evpn_path_t *a, bgp_evpn_path_t *b)
{
  if (a->route_type != b->route_type || a->vni != b->vni)
    return 0;
  if (a->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    return !memcmp (a->mac, b->mac, 6);
  if (a->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY ||
      a->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    return a->ethernet_tag == b->ethernet_tag && !memcmp (a->esi, b->esi, 10) &&
	   !memcmp (a->ip, b->ip, 16);
  return a->ip_len == b->ip_len && a->prefix_len == b->prefix_len && !memcmp (a->ip, b->ip, 16);
}

static void
bgp_evpn_path_from_own (bgp_evpn_route_t *r, bgp_evpn_path_t *p)
{
  u32 rd_hi, rd_lo;
  bgp_vni_bd_map_t *map;

  clib_memset (p, 0, sizeof (*p));
  p->route_type = r->route_type;
  p->own = r;
  if (r->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    {
      p->vni = r->mac_ip.vni;
      p->vtep = r->mac_ip.next_hop;
      p->ethernet_tag = r->mac_ip.ethernet_tag;
      p->learned = r->mac_ip.learned;
      clib_memcpy (p->mac, r->mac_ip.mac_addr, 6);
      p->ip_len = r->mac_ip.ip_len;
      if (p->ip_len == 32)
	clib_memcpy (p->ip, &r->mac_ip.ip_addr.ip4, 4);
      else if (p->ip_len == 128)
	clib_memcpy (p->ip, &r->mac_ip.ip_addr.ip6, 16);
      clib_memcpy (p->esi, r->mac_ip.esi, 10);
      p->mobility_seq = r->mac_ip.mobility_seq;
      rd_hi = r->mac_ip.rd_hi;
      rd_lo = r->mac_ip.rd_lo;
    }
  else if (r->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY)
    {
      p->vni = r->ad.vni;
      p->vtep = r->ad.next_hop;
      p->ethernet_tag = r->ad.ethernet_tag;
      clib_memcpy (p->esi, r->ad.esi, 10);
      rd_hi = r->ad.rd_hi;
      rd_lo = r->ad.rd_lo;
    }
  else if (r->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    {
      p->vtep = r->es.next_hop;
      p->ip_len = 32;
      clib_memcpy (p->ip, &r->es.originating_ip, 4);
      clib_memcpy (p->esi, r->es.esi, 10);
      rd_hi = r->es.rd_hi;
      rd_lo = r->es.rd_lo;
    }
  else if (r->route_type == BGP_EVPN_IP_PREFIX)
    {
      p->vni = r->prefix.vni;
      p->vtep = r->prefix.next_hop;
      p->ethernet_tag = r->prefix.ethernet_tag;
      p->ip_len = r->prefix.is_ip6 ? 128 : 32;
      if (r->prefix.is_ip6)
	clib_memcpy (p->ip, &r->prefix.prefix.ip6, 16);
      else
	clib_memcpy (p->ip, &r->prefix.prefix.ip4, 4);
      p->prefix_len = r->prefix.prefix_len;
      clib_memcpy (p->rmac, r->prefix.rmac, 6);
      rd_hi = r->prefix.rd_hi;
      rd_lo = r->prefix.rd_lo;
    }
  else
    {
      p->vni = r->imet.vni;
      p->vtep = r->imet.next_hop;
      p->ethernet_tag = r->imet.ethernet_tag;
      p->ip_len = 32;
      clib_memcpy (p->ip, &r->imet.originating_router_ip, 4);
      rd_hi = r->imet.rd_hi;
      rd_lo = r->imet.rd_lo;
    }
  map = bgp_vni_bd_map_find_by_vni (p->vni);
  if (map && map->mpls)
    {
      p->mpls = 1;
      p->label = map->label;
    }
  /* Type 1, as bgp_packet.c sends it */
  p->rd[1] = 1;
  clib_memcpy (p->rd + 2, &rd_hi, 4);
  p->rd[6] = rd_lo >> 8;
  p->rd[7] = rd_lo;
}

static void
bgp_evpn_path_from_rib (bgp_evpn_rib_entry_t *e, bgp_evpn_path_t *p)
{
  clib_memset (p, 0, sizeof (*p));
  p->route_type = e->key.route_type;
  p->e = e;
  p->vni = e->vni;
  p->vtep = e->vtep;
  p->mpls = e->mpls;
  p->label = bgp_evpn_rib_label (e);
  p->ethernet_tag = e->key.ethernet_tag;
  if (p->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    clib_memcpy (p->mac, e->key.mac, 6);
  p->ip_len = e->key.ip_len;
  clib_memcpy (p->ip, e->key.ip, 16);
  if (p->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY ||
      p->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    clib_memcpy (p->esi, e->key.esi, 10);
  else
    clib_memcpy (p->esi, e->esi, 10);
  p->prefix_len = e->key.prefix_len;
  clib_memcpy (p->rmac, e->rmac, 6);
  clib_memcpy (p->rd, e->key.rd, 8);
  p->mobility_seq = e->mobility_seq;
  p->sticky = e->sticky;
}

int
bgp_evpn_rib_entry_matches (bgp_evpn_route_filter_t *f, bgp_evpn_rib_entry_t *e)
{
  bgp_evpn_path_t p;

  if (!ip46_address_is_zero (&f->peer) && !bgp_addr_eq (&f->peer, &e->key.peer))
    return 0;
  bgp_evpn_path_from_rib (e, &p);
  return bgp_evpn_path_matches (f, &p);
}

/* Where VPP sends what a path is for: the MAC's interface and VTEP, the
 * flood tunnel, the prefix; and since when */
static void
bgp_evpn_path_forwarding (bgp_evpn_path_t *x)
{
  x->sw_if_index = x->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT ?
		     bgp_evpn_l2_mac_interface (x->vni, x->mac, &x->to) :
		   x->own || x->route_type != BGP_EVPN_INCLUSIVE_MULTICAST ?
		     ~0 :
		     bgp_evpn_l2_flood_interface (x->vni, &x->vtep, x->label, &x->to.installed);
  if (x->e && x->route_type == BGP_EVPN_IP_PREFIX)
    x->to.installed = bgp_evpn_l2_prefix_installed (x->vni, x->ip, x->ip_len, x->prefix_len, x->e);
}

/* A received path, with its state: imported, best, forwarding */
void
bgp_evpn_rib_path (bgp_evpn_rib_entry_t *e, bgp_evpn_path_t *p)
{
  bgp_evpn_path_from_rib (e, p);
  p->imported = bgp_evpn_rib_entry_imported (e);
  p->best = p->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT ?
	      bgp_evpn_rib_best_mac (e->vni, e->key.mac) == e :
	      p->imported;
  bgp_evpn_path_forwarding (p);
}

/* All matching paths, sorted. The vector (the caller frees it) points into
 * the RIB: use it before any route can change. */
bgp_evpn_path_t *
bgp_evpn_route_lookup (bgp_evpn_route_filter_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_path_t *paths = 0, p;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_route_t *r;

  if (bm->evpn_rib.initialized && f->only != BGP_EVPN_ONLY_OWN)
    pool_foreach (e, bm->evpn_rib.entries)
      {
	if (!bgp_evpn_rib_entry_matches (f, e))
	  continue;
	bgp_evpn_rib_path (e, &p);
	vec_add1 (paths, p);
      }
  if (ip46_address_is_zero (&f->peer) && f->only != BGP_EVPN_ONLY_RECEIVED)
    vec_foreach (r, bm->evpn_route_pool)
      {
	bgp_evpn_path_from_own (r, &p);
	if (bgp_evpn_path_matches (f, &p))
	  {
	    bgp_evpn_path_forwarding (&p);
	    vec_add1 (paths, p);
	  }
      }
  if (vec_len (paths) > 1)
    vec_sort_with_function (paths, bgp_evpn_path_cmp);
  return paths;
}

static const char *bgp_evpn_not_imported_reason (bgp_evpn_path_t *p);

/* Why a received path is used, or not: import policy, and for a MAC the
 * choice among its paths (bgp_evpn_rib_best_mac, RFC 7432 15) */
u8 *
format_bgp_evpn_why (u8 *s, va_list *args)
{
  bgp_evpn_path_t *p = va_arg (*args, bgp_evpn_path_t *);
  bgp_evpn_rib_entry_t *e = p->e, *x, *y, *o;
  u32 a, b;

  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);
  ip4_address_t ours;
  u32 seq;

  if (!e)
    return format (s, "ours");
  if (!p->imported)
    return format (s, "not imported: %s", bgp_evpn_not_imported_reason (p));
  switch (p->route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      break;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      if (p->sw_if_index != ~0)
	return format (s, "imported: floods to VTEP %U over %U", format_ip4_address, &p->vtep,
		       format_vnet_sw_if_index_name, vnet_get_main (), p->sw_if_index);
      return format (s, "imported, no flood tunnel: %s",
		     map && map->bd_absent ? "the bridge domain does not exist" :
					     "the tunnel could not be made "
					     "(show bgp l2vpn evpn limits)");
    case BGP_EVPN_IP_PREFIX:
      return format (s,
		     p->to.installed ? "imported: in the FIB of VNI %u" :
				       "imported, not in the FIB of VNI %u",
		     p->vni);
    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
      return format (s, "imported: PE %U is on ES %U (%s)", format_ip4_address, &p->vtep,
		     format_bgp_esi, p->esi,
		     p->ethernet_tag == BGP_EVPN_MAX_ET ? "per ES: aliasing, mass withdraw" :
							  "per EVI: aliasing");
    case BGP_EVPN_ETHERNET_SEGMENT:
      return format (s,
		     "imported: a PE of our ES %U, in its designated "
		     "forwarder election",
		     format_bgp_esi, p->esi);
    default:
      return format (s, "imported");
    }

  /* Type 2: a duplicate MAC is left as it is (RFC 7432 15.1) */
  if (bgp_evpn_dup_mac_frozen (e->vni, e->key.mac))
    return format (s, "not used: a duplicate MAC, frozen (RFC 7432 15.1): it "
		      "moved too often; clear bgp l2vpn evpn dup-mac releases "
		      "it");
  /* the MAC on a local port of ours can win over every remote path */
  o = bgp_evpn_rib_best_mac (e->vni, e->key.mac);
  switch (bgp_evpn_l2_local_mac_vs (e->vni, e->key.mac, o, &seq, &ours))
    {
    case BGP_EVPN_LOCAL_HIGHER_SEQ:
      return format (s,
		     "not used: the MAC is on a local port of ours, sent "
		     "with a higher MAC Mobility sequence than the best "
		     "remote path (%u vs %u)",
		     seq, o->mobility_seq);
    case BGP_EVPN_LOCAL_LOWER_VTEP:
      return format (s,
		     "not used: the MAC is on a local port of ours, sent "
		     "with the same sequence (%u) from a lower VTEP "
		     "(%U vs %U)",
		     seq, format_ip4_address, &ours, format_ip4_address, &o->vtep);
    case BGP_EVPN_LOCAL_LOSES:
      if (p->best)
	s = format (s,
		    "the MAC on a local port of ours (sequence %u) gave "
		    "way; ",
		    seq);
      break;
    default:
      break;
    }
  o = p->best ? bgp_evpn_rib_best_mac_but (e->vni, e->key.mac, e) :
		bgp_evpn_rib_best_mac (e->vni, e->key.mac);
  if (!o && !p->best)
    return format (s, "imported, not used: no VTEP");
  s = format (s, p->best ? "best: " : "not best: ");
  if (!o)
    s = format (s, "the only imported path");
  x = e, y = o;
  a = clib_net_to_host_u32 (x->vtep.as_u32);
  b = y ? clib_net_to_host_u32 (y->vtep.as_u32) : a;
#define W(better, worse) (p->best ? (better) : (worse))
  if (!o)
    ;
  else if (x->sticky != y->sticky)
    s = format (s,
		x->sticky ? "a static (sticky) MAC, %s" : "not static; %s is a static (sticky) MAC",
		x->sticky ? "before any other path" : "the best path");
  else if (x->mobility_seq != y->mobility_seq)
    s =
      format (s, "%s MAC Mobility sequence than the path from %U (%u vs %u)", W ("higher", "lower"),
	      format_bgp_addr, &y->key.peer, x->mobility_seq, y->mobility_seq);
  else if (a != b)
    s =
      format (s, "%s VTEP than the path from %U (%U vs %U)", W ("lower", "higher"), format_bgp_addr,
	      &y->key.peer, format_ip4_address, &x->vtep, format_ip4_address, &y->vtep);
  else if (!bgp_addr_eq (&x->key.peer, &y->key.peer))
    s = format (s, "%s peer address than the path from %U, same VTEP", W ("lower", "higher"),
		format_bgp_addr, &y->key.peer);
  else
    s =
      format (s, "%s path ID than path %u of the same peer", W ("lower", "higher"), y->key.path_id);
#undef W
  /* What the dataplane does with the best path */
  if (p->best && p->sw_if_index == ~0)
    s = format (s, "; not programmed%s",
		map && map->bd_absent ? ": the bridge domain does not exist" : "");
  else if (p->best && !p->to.addr.as_u32 && bgp_evpn_esi_is_zero (p->esi))
    s = format (s, "; not programmed: the static L2 FIB entry on %U is kept",
		format_vnet_sw_if_index_name, vnet_get_main (), p->sw_if_index);
  else if (p->best && !p->to.addr.as_u32)
    s = format (s, "; the ES is attached here: the MAC is on %U", format_vnet_sw_if_index_name,
		vnet_get_main (), p->sw_if_index);
  else if (p->best && p->to.addr.as_u32 != p->vtep.as_u32)
    s = format (s, "; sent to VTEP %U, another PE of ES %U (aliasing)", format_ip4_address,
		&p->to.addr, format_bgp_esi, p->esi);
  return s;
}

/* Why import policy refuses a route (see bgp_evpn_rib_entry_imported) */
static const char *
bgp_evpn_not_imported_reason (bgp_evpn_path_t *p)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);

  if (p->e && bgp_evpn_rib_entry_from_us (p->e))
    return "our own route, returned by a peer (its next hop or originator "
	   "is ours)";
  if (p->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    return "the Ethernet segment is not configured here";
  if (p->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY && p->ethernet_tag == BGP_EVPN_MAX_ET)
    return "no route target is in the import set of a layer 2 VNI";
  if (p->route_type == BGP_EVPN_IP_PREFIX && (!map || !map->is_l3vni))
    return "the VNI is not an L3VNI here";
  return !map && p->mpls ? "no route target is in an MPLS VNI's import set" :
	 !map		 ? "the VNI has no bridge domain here" :
	 map->is_l3vni && p->route_type != BGP_EVPN_IP_PREFIX ? "the VNI is an L3VNI here" :
	 map->mpls && !p->mpls ? "VXLAN encapsulation, the VNI uses MPLS here" :
	 !map->mpls && p->mpls ? "MPLS encapsulation, the VNI uses VXLAN here" :
				 "no route target is in the VNI's import set";
}

static u8 *
format_bgp_evpn_path_ip (u8 *s, va_list *args)
{
  bgp_evpn_path_t *p = va_arg (*args, bgp_evpn_path_t *);

  return p->ip_len == 32  ? format (s, "%U", format_ip4_address, p->ip) :
	 p->ip_len == 128 ? format (s, "%U", format_ip6_address, p->ip) :
			    s;
}

/* The heading of a route, and where VPP sends its MAC */
static void
bgp_evpn_show_route (vlib_main_t *vm, bgp_evpn_path_t *p, u32 n_paths)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);
  vnet_main_t *vnm = vnet_get_main ();
  u8 *s = 0;

  if (p->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    s = format (s, "MAC %U", format_ethernet_address, p->mac);
  else if (p->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    s = format (s, "Multicast, originator %U", format_bgp_evpn_path_ip, p);
  else if (p->route_type == BGP_EVPN_IP_PREFIX)
    s = format (s, "IP prefix %U/%u", format_bgp_evpn_path_ip, p, p->prefix_len);
  else if (p->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    s = format (s, "Ethernet segment %U, originator %U", format_bgp_esi, p->esi,
		format_bgp_evpn_path_ip, p);
  else
    s = format (s, "Ethernet A-D per %s, ESI %U", p->ethernet_tag == BGP_EVPN_MAX_ET ? "ES" : "EVI",
		format_bgp_esi, p->esi);
  if (p->vni)
    s = format (s, ", VNI %u", p->vni);
  if (map)
    s = format (s, ", bridge domain %u", map->bd_id);
  vlib_cli_output (vm, "%v: %u path(s)", s, n_paths);
  vec_free (s);
  if (p->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT)
    return;
  if (p->sw_if_index == ~0)
    vlib_cli_output (vm, "  Forwarding: not programmed by BGP");
  else if (p->to.label)
    vlib_cli_output (vm, "  Forwarding: %U to PE %U, MPLS label %u, installed for %U",
		     format_vnet_sw_if_index_name, vnm, p->sw_if_index, format_ip4_address,
		     &p->to.addr, p->to.label, format_bgp_since, p->to.installed);
  else if (p->to.addr.as_u32)
    vlib_cli_output (vm, "  Forwarding: %U to VTEP %U, installed for %U",
		     format_vnet_sw_if_index_name, vnm, p->sw_if_index, format_ip4_address,
		     &p->to.addr, format_bgp_since, p->to.installed);
  else if (p->to.installed) /* on an Ethernet segment of ours */
    vlib_cli_output (vm, "  Forwarding: %U (local), installed for %U", format_vnet_sw_if_index_name,
		     vnm, p->sw_if_index, format_bgp_since, p->to.installed);
  else
    vlib_cli_output (vm, "  Forwarding: %U (local)", format_vnet_sw_if_index_name, vnm,
		     p->sw_if_index);
}

static void
bgp_evpn_show_path (vlib_main_t *vm, bgp_evpn_path_t *p)
{
  u8 mac = p->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT;
  bgp_ext_community_t *rt;
  u8 *s = 0;

  if (p->own)
    {
      bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);
      s = format (s, "  %s%s", p->learned ? "Ours, learned on a local port" : "Ours, configured",
		  map && map->bd_absent ? ": not announced, the bridge domain does not exist" : "");
    }
  else
    {
      s = format (s, "  Peer %U", format_bgp_addr, &p->e->key.peer);
      if (p->e->key.path_id)
	s = format (s, " path-id %u", p->e->key.path_id);
      s = format (s, ": %U", format_bgp_evpn_why, p);
      if (p->e->stale)
	s = format (s, ", stale");
    }
  vlib_cli_output (vm, "%v", s);
  vec_reset_length (s);

  s = format (s, "    RD %U, Ethernet tag %u, VTEP %U", format_bgp_evpn_rd, p->rd, p->ethernet_tag,
	      format_ip4_address, &p->vtep);
  if (p->mpls)
    s = format (s, ", MPLS label %u", p->label);
  if (mac && p->ip_len)
    s = format (s, ", IP %U", format_bgp_evpn_path_ip, p);
  if (mac)
    s = format (s, ", sequence %u%s", p->mobility_seq, p->sticky ? " sticky" : "");
  if (p->route_type == BGP_EVPN_IP_PREFIX)
    s = format (s, ", router MAC %U", format_ethernet_address, p->rmac);
  if (mac && !bgp_evpn_esi_is_zero (p->esi))
    s = format (s, ", ESI %U", format_bgp_esi, p->esi);
  if (p->route_type == BGP_EVPN_INCLUSIVE_MULTICAST && p->sw_if_index != ~0)
    s =
      format (s, ", floods to %U", format_vnet_sw_if_index_name, vnet_get_main (), p->sw_if_index);
  vlib_cli_output (vm, "%v", s);
  vec_reset_length (s);

  bgp_ext_community_t *rts = bgp_evpn_path_rts (p);
  s = format (s, "    Route targets:%s", vec_len (rts) ? "" : " none");
  vec_foreach (rt, rts)
    s = format (s, " %U", format_bgp_rt, rt);
  vec_free (rts);
  if (p->e)
    s = format (s, "; received %U ago", format_bgp_since, p->e->timestamp);
  /* Type 2: in the Forwarding line, the same for all its paths */
  if (!mac && p->to.installed)
    s = format (s, ", installed for %U", format_bgp_since, p->to.installed);
  vlib_cli_output (vm, "%v", s);
  vec_free (s);
}

static uword
unformat_bgp_evpn_filter_ip (unformat_input_t *input, va_list *args)
{
  bgp_evpn_route_filter_t *f = va_arg (*args, bgp_evpn_route_filter_t *);

  if (unformat (input, "%U", unformat_ip4_address, f->ip))
    f->ip_len = 32;
  else if (unformat (input, "%U", unformat_ip6_address, (ip6_address_t *) f->ip))
    f->ip_len = 128;
  else
    return 0;
  return 1;
}

/* For a command below "show bgp": print an error. If it were returned, VPP would drop it and run
 * the parent command, "show bgp", instead. The rest of the input goes too: VPP would take it for
 * another command. */
clib_error_t *
bgp_show_error (vlib_main_t *vm, unformat_input_t *input, const char *text)
{
  if (text)
    vlib_cli_output (vm, "%s", text);
  else
    vlib_cli_output (vm, "unknown input '%U'", format_unformat_error, input);
  while (unformat_get_input (input) != UNFORMAT_END_OF_INPUT)
    ;
  return 0;
}

/* One argument of a search: mac, ip, prefix, multicast, type, vni,
 * bridge-domain, rd, route-target, peer */
uword
unformat_bgp_evpn_filter (unformat_input_t *input, va_list *args)
{
  bgp_evpn_route_filter_t *f = va_arg (*args, bgp_evpn_route_filter_t *);
  u32 x, len;

  if (unformat (input, "mac %U", unformat_ethernet_address, f->mac))
    f->have_mac = 1;
  else if (unformat (input, "ip %U", unformat_bgp_evpn_filter_ip, f))
    ;
  else if (unformat (input, "prefix %U/%u", unformat_ip4_address, f->pfx, &len))
    {
      if (len > 32)
	return 0;
      f->pfx_ip_len = 32;
      f->pfx_len = len;
    }
  else if (unformat (input, "prefix %U/%u", unformat_ip6_address, (ip6_address_t *) f->pfx, &len))
    {
      if (len > 128)
	return 0;
      f->pfx_ip_len = 128;
      f->pfx_len = len;
    }
  else if (unformat (input, "multicast"))
    {
      f->route_type = BGP_EVPN_INCLUSIVE_MULTICAST;
      (void) unformat (input, "%U", unformat_bgp_evpn_filter_ip, f);
    }
  else if (unformat (input, "type %u", &x))
    {
      if (x < 1 || x > 5)
	return 0;
      f->route_type = x;
    }
  else if (unformat (input, "vni %u", &f->vni))
    ;
  else if (unformat (input, "bridge-domain %u", &x) || unformat (input, "bd %u", &x))
    bgp_evpn_filter_set_bd (f, x);
  else if (unformat (input, "rd %U", unformat_bgp_evpn_rd, f->rd))
    f->have_rd = 1;
  else if (unformat (input, "route-target %U", unformat_bgp_rt, &f->rt) ||
	   unformat (input, "rt %U", unformat_bgp_rt, &f->rt))
    f->have_rt = 1;
  else if (unformat (input, "peer %U", unformat_bgp_addr, &f->peer))
    ;
  else
    return 0;
  return 1;
}

int
bgp_evpn_filter_is_set (bgp_evpn_route_filter_t *f)
{
  return f->route_type || f->have_mac || f->ip_len || f->pfx_ip_len || f->vni || f->have_bd ||
	 f->have_rd || f->have_rt || !ip46_address_is_zero (&f->peer);
}

BGP_CLI (bgp_show_evpn_route_command, "show bgp l2vpn evpn paths",
	 "show bgp l2vpn evpn paths [mac <mac>] [ip <ip>] "
	 "[prefix <prefix>/<len>] [multicast [<originator>]] [type <1-5>] "
	 "[vni <vni>] [bridge-domain <bd-id>] [rd <rd>] "
	 "[route-target <rt>|*:<n>] [peer <addr>]")
{
  bgp_evpn_route_filter_t f = { 0 };
  bgp_evpn_path_t *paths, *p;
  u32 n_routes = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (!unformat (input, "%U", unformat_bgp_evpn_filter, &f))
	return bgp_show_error (vm, input, 0);
    }
  if (f.route_type && f.route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT && f.have_mac)
    return bgp_show_error (vm, input,
			   "only type 2 routes have a MAC: either mac "
			   "or multicast");
  if (!bgp_evpn_filter_is_set (&f))
    return bgp_show_error (vm, input,
			   "what to search for is required: mac, ip, prefix, "
			   "multicast, type, vni, bridge-domain, rd, route-target "
			   "or peer");
  /* An IP alone is a host's, not an originator's */
  if (!f.route_type && f.ip_len)
    f.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;

  bgp_evpn_show_filter_bd (vm, &f);
  paths = bgp_evpn_route_lookup (&f);
  vec_foreach (p, paths)
    {
      if (p == paths || !bgp_evpn_path_same_route (p - 1, p))
	{
	  u32 n = 1;
	  while (p + n < vec_end (paths) && bgp_evpn_path_same_route (p, p + n))
	    n++;
	  if (n_routes)
	    bgp_show_blank (vm);
	  bgp_evpn_show_route (vm, p, n);
	  n_routes++;
	}
      bgp_evpn_show_path (vm, p);
    }
  if (n_routes)
    bgp_show_blank (vm);
  vlib_cli_output (vm, "%u route(s), %u path(s)", n_routes, vec_len (paths));
  vec_free (paths);
  return 0;
}
