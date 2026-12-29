/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief EVPN multihoming: local Ethernet Segments (RFC 7432 section 8,
 *        RFC 8365 section 8).
 *
 * A local ES attachment is an interface (in a bridge domain mapped to a VNI)
 * that connects to a CE also attached to other PEs. For it this file:
 *
 *   - advertises an Ethernet Segment route (Type 4) for discovery and DF
 *     election, a per-ES Ethernet A-D route (Type 1, tag MAX-ET, carrying the
 *     RTs of every VNI on the ES and the ESI Label community with the
 *     single-active flag), and a per-EVI A-D route per VNI (aliasing);
 *   - elects the Designated Forwarder per VNI: the ES members (us plus the
 *     originators of imported Type 4 routes for the ESI) in ascending
 *     address order, DF = member[VNI mod N], after a 3 second wait from
 *     configuration (RFC 7432 8.5 service carving, VNI as RFC 8365 8.2).
 *     When every member advertises the same other algorithm: HRW (RFC 8584 3)
 *     or the highest / lowest preference (RFC 9785);
 *   - filters traffic from the overlay to the CE in the bgp-evpn-es-filter
 *     node (interface-output arc, enabled only on ES attachments). For BUM
 *     (broadcast, multicast and unknown unicast) arriving on a BGP tunnel:
 *       * a non-DF drops it, so the CE gets one copy;
 *       * local bias (RFC 8365 8.3.1): BUM from another PE on the same ES is
 *         dropped even by the DF, because that PE already delivered it to
 *         the CE locally.
 *     Known unicast and traffic from local interfaces always pass.
 *
 * MACs learned on an attachment are advertised with its ESI (bgp_l2_mac.c),
 * and MACs other ES members advertise with our ESI are programmed on the
 * local attachment (MAC sync, bgp_evpn_recompute_mac).
 *
 * Control plane: BGP thread (main). Data plane: the filter node reads
 * bm->evpn_es_by_sw_if_index, es->is_df, es->peer_tunnel and
 * bm->evpn_tunnel_by_sw_if_index; they change only under the worker barrier.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>

#define BGP_EVPN_DF_WAIT 3.0 /* seconds, RFC 7432 section 8.5 */

/* ---- ESI parse / format: 10 bytes, "00:11:22:33:44:55:66:77:88:99" ---- */

uword
unformat_bgp_esi (unformat_input_t *input, va_list *args)
{
  u8 *esi = va_arg (*args, u8 *);
  u32 b[10];

  if (!unformat (input, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5],
		 &b[6], &b[7], &b[8], &b[9]))
    return 0;
  for (int i = 0; i < 10; i++)
    {
      if (b[i] > 0xFF)
	return 0;
      esi[i] = b[i];
    }
  return 1;
}

u8 *
format_bgp_esi (u8 *s, va_list *args)
{
  u8 *esi = va_arg (*args, u8 *);
  return format (s, "%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x", esi[0], esi[1], esi[2],
		 esi[3], esi[4], esi[5], esi[6], esi[7], esi[8], esi[9]);
}

/* ---- lookups ------------------------------------------------------------ */

bgp_evpn_es_t *
bgp_evpn_es_find_by_esi (const u8 *esi)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;

  pool_foreach (es, bm->evpn_es)
    if (!memcmp (es->esi, esi, 10))
      return es;
  return 0;
}

bgp_evpn_es_t *
bgp_evpn_es_find_attachment (const u8 *esi, u32 bd_index)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;

  if (bd_index == ~0)
    return 0;
  pool_foreach (es, bm->evpn_es)
    if (!memcmp (es->esi, esi, 10) && es->bd_index == bd_index)
      return es;
  return 0;
}

bgp_evpn_es_t *
bgp_evpn_es_find_by_sw_if_index (u32 sw_if_index)
{
  bgp_main_t *bm = bgp_get_main ();

  if (sw_if_index >= vec_len (bm->evpn_es_by_sw_if_index) ||
      bm->evpn_es_by_sw_if_index[sw_if_index] == ~0)
    return 0;
  return pool_elt_at_index (bm->evpn_es, bm->evpn_es_by_sw_if_index[sw_if_index]);
}

/* VNIs of the attachments of an ESI (RTs of its per-ES A-D route). */
u32 *
bgp_evpn_es_vnis (const u8 *esi)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  u32 *v = 0;

  pool_foreach (es, bm->evpn_es)
    if (!memcmp (es->esi, esi, 10) && es->vni)
      vec_add1 (v, es->vni);
  return v;
}

/* Address this PE uses for an ESI: its originating IP in Type 4 routes, its
 * entry in the DF member list, and what other members see as our VTEP. */
static void
bgp_evpn_es_self (bgp_evpn_es_t *es, ip4_address_t *out)
{
  bgp_vni_bd_map_t *map = es->vni ? bgp_vni_bd_map_find_by_vni (es->vni) : 0;

  out->as_u32 = bgp_get_main ()->router_id;
  if (map)
    bgp_evpn_local_vtep (map, out);
}

/* Bridge domain and VNI of an attachment, from the interface's L2 config. */
static u8
bgp_evpn_es_refresh_attachment (bgp_evpn_es_t *es)
{
  l2_input_config_t *cfg = bgp_l2_intf_config (es->sw_if_index);
  u32 bd_index = ~0, vni = 0;

  if (cfg && l2_input_is_bridge (cfg))
    {
      bd_index = cfg->bd_index;
      l2_bridge_domain_t *bd = l2input_bd_config (bd_index);
      bgp_vni_bd_map_t *map = bd ? bgp_vni_bd_map_find (bd->bd_id) : 0;
      /* With MPLS, a frame from the CE could come back to it through another
       * PE of the ES: that needs ESI labels, which VPP can't push per source
       * port. bgp_ctl_evpn_es and bgp_evpn_encap_check refuse it; this is an
       * interface that moved into such a bridge domain. */
      if (map && map->mpls)
	{
	  if (es->bd_index != bd_index)
	    vlib_log_err (bgp_get_main ()->log_class,
			  "EVPN ES %U: %U is in the bridge domain of MPLS VNI "
			  "%u, not supported: not DF there",
			  format_bgp_esi, es->esi, format_vnet_sw_if_index_name, vnet_get_main (),
			  es->sw_if_index, map->vni);
	}
      else if (map && !map->is_l3vni)
	vni = map->vni;
    }
  if (bd_index == es->bd_index && vni == es->vni)
    return 0;
  es->bd_index = bd_index;
  es->vni = vni;
  return 1;
}

static int
bgp_evpn_es_ip4_cmp (void *a, void *b)
{
  u32 x = clib_net_to_host_u32 (((ip4_address_t *) a)->as_u32);
  u32 y = clib_net_to_host_u32 (((ip4_address_t *) b)->as_u32);
  return x < y ? -1 : x > y;
}

/* Which BGP tunnels lead to other members of this ES (local bias). */
static void
bgp_evpn_es_compute_peer_tunnels (bgp_evpn_es_t *es)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_remote_vtep_t *t;
  ip4_address_t self, *m;

  bgp_evpn_es_self (es, &self);
  vec_reset_length (es->peer_tunnel);
  pool_foreach (t, bm->evpn_remote_vteps)
    {
      vec_foreach (m, es->members)
	{
	  if (m->as_u32 != self.as_u32 && m->as_u32 == t->remote_vtep.as_u32)
	    {
	      vec_validate (es->peer_tunnel, t->sw_if_index);
	      es->peer_tunnel[t->sw_if_index] = 1;
	    }
	}
    }
}

static const char *bgp_evpn_df_algs[] = { "modulo", "hrw", "highest-preference",
					  "lowest-preference" };

u8 *
format_bgp_evpn_df_alg (u8 *s, va_list *args)
{
  u32 a = va_arg (*args, u32);
  return a < ARRAY_LEN (bgp_evpn_df_algs) ? format (s, "%s", bgp_evpn_df_algs[a]) :
					    format (s, "algorithm-%u", a);
}

uword
unformat_bgp_evpn_df_alg (unformat_input_t *input, va_list *args)
{
  u8 *alg = va_arg (*args, u8 *);
  for (int i = 0; i < ARRAY_LEN (bgp_evpn_df_algs); i++)
    if (unformat (input, bgp_evpn_df_algs[i]))
      {
	*alg = i;
	return 1;
      }
  return 0;
}

/* RFC 8584 3.2: the CRC-32 of the Ethernet Tag and the ESI, 31 bits */
static u32
bgp_evpn_df_digest (u32 vni, const u8 *esi)
{
  u8 b[14] = { vni >> 24, vni >> 16, vni >> 8, vni };
  u32 crc = ~0;

  clib_memcpy (b + 4, esi, 10);
  for (int i = 0; i < 14; i++)
    {
      crc ^= b[i];
      for (int k = 0; k < 8; k++)
	crc = crc >> 1 ^ (crc & 1 ? 0xEDB88320 : 0);
    }
  return ~crc & 0x7fffffff;
}

static u32
bgp_evpn_df_hrw_weight (u32 digest, ip4_address_t *a)
{
  u32 x = 1103515245 * clib_net_to_host_u32 (a->as_u32) + 12345;
  return (1103515245 * (x ^ digest) + 12345) & 0x7fffffff;
}

/* The DF of a VNI among the members, which are in ascending address order: on
 * a tie the first one stays. */
static bgp_evpn_es_member_t *
bgp_evpn_df_choose (bgp_evpn_es_t *es, bgp_evpn_es_member_t *members)
{
  bgp_evpn_es_member_t *m, *best = members;
  u32 digest = bgp_evpn_df_digest (es->vni, es->esi);

  if (es->df_alg_used == BGP_EVPN_DF_MODULO)
    return members + es->vni % vec_len (members);
  vec_foreach (m, members)
    {
      i32 better;
      if (es->df_alg_used == BGP_EVPN_DF_HRW)
	better = (i32) bgp_evpn_df_hrw_weight (digest, &m->addr) -
		 (i32) bgp_evpn_df_hrw_weight (digest, &best->addr);
      else
	{
	  better = (i32) m->df.pref - best->df.pref;
	  if (es->df_alg_used == BGP_EVPN_DF_LOWEST_PREF)
	    better = -better;
	  /* RFC 9785 4.1: then the one with Don't Preempt */
	  if (!better)
	    better = !!(m->df.caps & BGP_EVPN_DF_CAP_DP) - !!(best->df.caps & BGP_EVPN_DF_CAP_DP);
	}
      if (better > 0)
	best = m;
    }
  return best;
}

/* DF election for one attachment. Caller holds the worker barrier. */
static void
bgp_evpn_es_elect (bgp_evpn_es_t *es, f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_member_t *members, *m;
  ip4_address_t self;
  u8 was = es->is_df;
  u32 n;

  bgp_evpn_es_self (es, &self);
  members = bgp_evpn_rib_es_members (es->esi);
  vec_foreach (m, members)
    if (m->addr.as_u32 == self.as_u32)
      break;
  if (m == vec_end (members))
    {
      vec_add2 (members, m, 1);
      m->addr = self;
    }
  m->df = es->df;
  /* addr is the first field */
  vec_sort_with_function (members, bgp_evpn_es_ip4_cmp);

  /* All must have the same algorithm, and AC-DF too, which we don't have: else
   * the default one (RFC 8584 2.2, RFC 9785 4.1) */
  es->df_alg_used = es->df.alg;
  vec_reset_length (es->members);
  vec_foreach (m, members)
    {
      vec_add1 (es->members, m->addr);
      if (m->df.alg != es->df.alg || (m->df.caps & BGP_EVPN_DF_CAP_AC_DF))
	es->df_alg_used = BGP_EVPN_DF_MODULO;
    }
  n = vec_len (members);
  es->is_df = now >= es->df_hold_until && es->vni &&
	      bgp_evpn_df_choose (es, members)->addr.as_u32 == self.as_u32;
  vec_free (members);

  bgp_evpn_es_compute_peer_tunnels (es);

  if (was != es->is_df)
    vlib_log_info (bm->log_class, "EVPN ES %U on %U VNI %u: %s (%u member(s))", format_bgp_esi,
		   es->esi, format_vnet_sw_if_index_name, vnet_get_main (), es->sw_if_index,
		   es->vni, es->is_df ? "DF" : "non-DF", n);
}

/* ES routes for an ESI changed (bgp-evpn-l2 node, barrier held). */
void
bgp_evpn_es_update (const u8 *esi)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  f64 now = vlib_time_now (vlib_get_main ());

  pool_foreach (es, bm->evpn_es)
    if (!memcmp (es->esi, esi, 10))
      bgp_evpn_es_elect (es, now);
}

/* Tunnels were created or removed (barrier held). */
void
bgp_evpn_es_tunnels_changed (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;

  pool_foreach (es, bm->evpn_es)
    bgp_evpn_es_compute_peer_tunnels (es);
}

/* ---- our own Type 1 / Type 4 routes -------------------------------------- */

/* The route targets the routes of these VNIs carry, as one number */
static u32
bgp_evpn_es_rts_hash (u32 *vnis)
{
  bgp_ext_community_t *rts, *rt;
  u32 h = 0, *v;

  vec_foreach (v, vnis)
    {
      rts = bgp_evpn_export_rts (*v);
      vec_foreach (rt, rts)
	{
	  u32 k[3] = { rt->type, rt->as, rt->val };
	  for (int i = 0; i < 3; i++)
	    h = (h ^ k[i]) * 0x9E3779B1u + (h >> 15);
	}
      vec_free (rts);
    }
  return h;
}

/* The same NLRI: b replaces a at the peers */
static int
bgp_evpn_es_same_nlri (bgp_evpn_route_t *a, bgp_evpn_route_t *b)
{
  if (a->route_type != b->route_type)
    return 0;
  if (a->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    return a->es.rd_hi == b->es.rd_hi &&
	   a->es.originating_ip.as_u32 == b->es.originating_ip.as_u32 &&
	   !memcmp (a->es.esi, b->es.esi, 10);
  return a->ad.rd_hi == b->ad.rd_hi && a->ad.rd_lo == b->ad.rd_lo &&
	 a->ad.ethernet_tag == b->ad.ethernet_tag && !memcmp (a->ad.esi, b->ad.esi, 10);
}

/* The rest of what we send for an NLRI is the same too */
static int
bgp_evpn_es_same_attrs (bgp_evpn_route_t *a, bgp_evpn_route_t *b)
{
  if (a->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    return a->es.next_hop.as_u32 == b->es.next_hop.as_u32 && a->es.df.alg == b->es.df.alg &&
	   a->es.df.caps == b->es.df.caps && a->es.df.pref == b->es.df.pref;
  return a->ad.next_hop.as_u32 == b->ad.next_hop.as_u32 && a->ad.vni == b->ad.vni &&
	 a->ad.single_active == b->ad.single_active && a->ad.rts_hash == b->ad.rts_hash;
}

/* Bring our ES routes in line with the ES config: withdraw those that are
 * gone, announce those that are new or changed. The others are not sent
 * again: a withdraw makes the other PEs move traffic and elect a DF. Called on
 * ES, VNI map and router-id changes. */
void
bgp_evpn_es_refresh_local_routes (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  bgp_evpn_route_t *r, *fresh = 0;
  bgp_evpn_route_t *old;
  u8 *seen = 0; /* ESIs already given Type 4 + per-ES routes */
  int i;

  pool_foreach (es, bm->evpn_es)
    bgp_evpn_es_refresh_attachment (es);

  pool_foreach (es, bm->evpn_es)
    {
      ip4_address_t self;
      u32 j, dup = 0;

      bgp_evpn_es_self (es, &self);
      for (j = 0; j < vec_len (seen); j += 10)
	dup |= !memcmp (seen + j, es->esi, 10);

      if (!dup)
	{
	  vec_add (seen, es->esi, 10);

	  /* Type 4: discovery and DF election, RD <self>:0 */
	  vec_add2 (fresh, r, 1);
	  clib_memset (r, 0, sizeof (*r));
	  r->route_type = r->es.route_type = BGP_EVPN_ETHERNET_SEGMENT;
	  r->es.rd_hi = self.as_u32;
	  clib_memcpy (r->es.esi, es->esi, 10);
	  r->es.originating_ip = self;
	  r->es.next_hop = self;
	  r->es.df = es->df;

	  /* Type 1 per-ES: tag MAX-ET, RTs of all VNIs on the ES */
	  vec_add2 (fresh, r, 1);
	  clib_memset (r, 0, sizeof (*r));
	  r->route_type = r->ad.route_type = BGP_EVPN_ETHERNET_AUTO_DISCOVERY;
	  r->ad.rd_hi = self.as_u32;
	  clib_memcpy (r->ad.esi, es->esi, 10);
	  r->ad.ethernet_tag = BGP_EVPN_MAX_ET;
	  r->ad.single_active = es->single_active;
	  r->ad.next_hop = self;
	  u32 *vnis = bgp_evpn_es_vnis (es->esi);
	  r->ad.rts_hash = bgp_evpn_es_rts_hash (vnis);
	  vec_free (vnis);
	}

      /* Type 1 per-EVI for this attachment's VNI (aliasing), with the same
       * RD as our MAC routes for the VNI. */
      if (es->vni)
	{
	  vec_add2 (fresh, r, 1);
	  clib_memset (r, 0, sizeof (*r));
	  r->route_type = r->ad.route_type = BGP_EVPN_ETHERNET_AUTO_DISCOVERY;
	  r->ad.rd_hi = bm->router_id;
	  r->ad.rd_lo = bgp_evpn_rd_number (es->vni);
	  clib_memcpy (r->ad.esi, es->esi, 10);
	  r->ad.ethernet_tag = 0;
	  r->ad.vni = es->vni;
	  r->ad.next_hop = self;
	  u32 *vni = 0;
	  vec_add1 (vni, es->vni);
	  r->ad.rts_hash = bgp_evpn_es_rts_hash (vni);
	  vec_free (vni);
	  /* Two interfaces of the ES in one bridge domain: one route */
	  vec_foreach (old, fresh)
	    if (old != r && bgp_evpn_es_same_nlri (old, r))
	      {
		vec_set_len (fresh, vec_len (fresh) - 1);
		break;
	      }
	}
    }

  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      old = vec_elt_at_index (bm->evpn_route_pool, i);
      if (old->route_type != BGP_EVPN_ETHERNET_AUTO_DISCOVERY &&
	  old->route_type != BGP_EVPN_ETHERNET_SEGMENT)
	continue;
      vec_foreach (r, fresh)
	if (bgp_evpn_es_same_nlri (old, r))
	  break;
      if (r == vec_end (fresh))
	{
	  bgp_evpn_send_all (old, 1);
	  vec_del1 (bm->evpn_route_pool, i);
	  continue;
	}
      if (!bgp_evpn_es_same_attrs (old, r))
	{
	  *old = *r;
	  bgp_evpn_send_all (old, 0);
	}
      vec_del1 (fresh, r - fresh);
    }
  vec_foreach (r, fresh)
    {
      vec_add1 (bm->evpn_route_pool, *r);
      bgp_evpn_send_all (r, 0);
    }
  vec_free (fresh);
  vec_free (seen);
}

/* bgp-process, once a second (barrier held): finish DF waits, and follow
 * attachments that moved bridge domain. */
void
bgp_evpn_es_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  u8 moved = 0;

  pool_foreach (es, bm->evpn_es)
    {
      if (bgp_evpn_es_refresh_attachment (es))
	{
	  moved = 1;
	  es->df_hold_until = now + BGP_EVPN_DF_WAIT;
	  es->is_df = 0;
	}
      if (!es->is_df && es->df_hold_until && now >= es->df_hold_until)
	{
	  es->df_hold_until = 0; /* elect once after the wait */
	  bgp_evpn_es_elect (es, now);
	}
    }
  if (moved)
    {
      bgp_evpn_es_refresh_local_routes ();
      bgp_evpn_l2_resync_all ();
    }
}

/* Take an attachment away; the caller refreshes the routes. Barrier held. */
static void
bgp_evpn_es_detach (bgp_evpn_es_t *es)
{
  bgp_main_t *bm = bgp_get_main ();

  vnet_feature_enable_disable ("interface-output", "bgp-evpn-es-filter", es->sw_if_index, 0, 0, 0);
  bm->evpn_es_by_sw_if_index[es->sw_if_index] = ~0;
  vec_free (es->members);
  vec_free (es->peer_tunnel);
  pool_put (bm->evpn_es, es);
}

/* The routes and MACs that depend on the attachments of an ES */
static void
bgp_evpn_es_changed (const u8 *esi)
{
  bgp_evpn_es_refresh_local_routes ();
  /* Type 4 import depends on local ESIs; MAC sync on attachments. */
  bgp_evpn_l2_mark_esi (esi);
  bgp_evpn_l2_resync_all ();
}

/* An interface is about to be deleted: its attachment goes with it. The index
 * is reused: another interface must not become the port of the ES. */
static clib_error_t *
bgp_evpn_es_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bgp_evpn_es_t *es;
  u8 esi[10];

  if (is_add || !(es = bgp_evpn_es_find_by_sw_if_index (sw_if_index)))
    return 0;
  clib_memcpy (esi, es->esi, 10);
  vlib_log_warn (bgp_get_main ()->log_class,
		 "EVPN ES %U: its interface %U was deleted, removed from the ES", format_bgp_esi,
		 esi, format_vnet_sw_if_index_name, vnm, sw_if_index);
  bgp_main_thread_lock ();
  bgp_evpn_es_detach (es);
  bgp_evpn_es_changed (esi);
  bgp_main_thread_unlock ();
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (bgp_evpn_es_interface_add_del);

/* ---- CLI ------------------------------------------------------------------ */

/* bgp l2vpn evpn es <esi> interface <if> [single-active] [del] */
clib_error_t *
bgp_ctl_evpn_es (u8 is_add, u8 *esi, u32 sw_if_index, u8 single_active)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  clib_error_t *err;

  if (sw_if_index == ~0)
    return clib_error_return (0, "interface required");
  if ((err = bgp_check_sw_if_index (sw_if_index)))
    return err;
  if (bgp_evpn_esi_is_zero (esi))
    return clib_error_return (0, "ESI 0 means single-homed");

  if (is_add)
    {
      l2_input_config_t *cfg = bgp_l2_intf_config (sw_if_index);
      l2_bridge_domain_t *bd = l2_input_is_bridge (cfg) ? l2input_bd_config (cfg->bd_index) : 0;
      bgp_vni_bd_map_t *map = bd ? bgp_vni_bd_map_find (bd->bd_id) : 0;
      if (map && map->mpls)
	return clib_error_return (0,
				  "VNI %u uses MPLS: no local Ethernet "
				  "Segment (no ESI label split horizon)",
				  map->vni);
    }

  es = bgp_evpn_es_find_by_sw_if_index (sw_if_index);

  bgp_main_thread_lock ();
  if (!is_add)
    {
      if (!es || memcmp (es->esi, esi, 10))
	{
	  bgp_main_thread_unlock ();
	  return clib_error_return (0, "no such ES attachment");
	}
      bgp_evpn_es_detach (es);
    }
  else
    {
      if (es && memcmp (es->esi, esi, 10))
	{
	  bgp_main_thread_unlock ();
	  return clib_error_return (0, "interface already attached to ES %U", format_bgp_esi,
				    es->esi);
	}
      if (!es)
	{
	  bgp_evpn_es_t *same = bgp_evpn_es_find_by_esi (esi);
	  bgp_evpn_df_t df = { .pref = BGP_EVPN_DF_DEFAULT_PREF };
	  if (same)
	    df = same->df;
	  pool_get_zero (bm->evpn_es, es);
	  es->df = df;
	  clib_memcpy (es->esi, esi, 10);
	  es->sw_if_index = sw_if_index;
	  es->bd_index = ~0;
	  vec_validate_init_empty (bm->evpn_es_by_sw_if_index, sw_if_index, ~0);
	  bm->evpn_es_by_sw_if_index[sw_if_index] = es - bm->evpn_es;
	  vnet_feature_enable_disable ("interface-output", "bgp-evpn-es-filter", sw_if_index, 1, 0,
				       0);
	}
      es->single_active = single_active;
      bgp_evpn_es_refresh_attachment (es);
      /* Non-DF until the wait timer expires (bgp_evpn_es_tick). */
      es->is_df = 0;
      es->df_hold_until = vlib_time_now (vlib_get_main ()) + BGP_EVPN_DF_WAIT;
    }

  bgp_evpn_es_changed (esi);
  bgp_main_thread_unlock ();
  return 0;
}

/* The DF election of an ES, for all its interfaces: bgp l2vpn evpn es <esi>
 * df-algorithm <alg> [df-preference <n>] */
clib_error_t *
bgp_ctl_evpn_es_df (u8 *esi, u8 alg, u16 pref)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  f64 now = vlib_time_now (vlib_get_main ());

  if (alg > BGP_EVPN_DF_LOWEST_PREF)
    return clib_error_return (0, "unknown DF algorithm %u", alg);
  if (!bgp_evpn_es_find_by_esi (esi))
    return clib_error_return (0, "no such ES");
  bgp_main_thread_lock ();
  pool_foreach (es, bm->evpn_es)
    if (!memcmp (es->esi, esi, 10))
      {
	es->df.alg = alg;
	es->df.pref = pref;
	bgp_evpn_es_elect (es, now);
      }
  bgp_evpn_es_refresh_local_routes ();
  bgp_main_thread_unlock ();
  return 0;
}

/* bgp l2vpn evpn es <esi> interface <if> [single-active] [del] */
BGP_CLI (bgp_evpn_es_command, "bgp l2vpn evpn es",
	 "bgp l2vpn evpn es <esi xx:..:xx> interface <if> "
	 "[single-active|all-active] [del] | <esi> df-algorithm "
	 "modulo|hrw|highest-preference|lowest-preference "
	 "[df-preference <0-65535>]")
{
  vnet_main_t *vnm = vnet_get_main ();
  u8 esi[10], have_esi = 0, single_active = 0, is_del = 0;
  u8 have_alg = 0, alg = 0;
  u32 sw_if_index = ~0, pref = BGP_EVPN_DF_DEFAULT_PREF;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_esi, esi))
	have_esi = 1;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface, vnm, &sw_if_index))
	;
      else if (unformat (input, "single-active"))
	single_active = 1;
      else if (unformat (input, "all-active"))
	single_active = 0;
      else if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "df-algorithm %U", unformat_bgp_evpn_df_alg, &alg))
	have_alg = 1;
      else if (unformat (input, "df-preference %u", &pref) && pref <= 65535)
	;
      else
	return bgp_cli_unknown (input);
    }

  if (have_alg && have_esi && sw_if_index == ~0 && !is_del && !single_active)
    return bgp_ctl_evpn_es_df (esi, alg, pref);
  if (have_alg)
    return clib_error_return (0, "df-algorithm is for the whole ES: give it "
				 "without an interface");
  if (!have_esi || sw_if_index == ~0)
    return clib_error_return (0, "usage: bgp l2vpn evpn es <esi> interface "
				 "<if> [single-active] [del]");
  return bgp_ctl_evpn_es (!is_del, esi, sw_if_index, single_active);
}

BGP_CLI (bgp_show_evpn_es_command, "show bgp l2vpn evpn es", "show bgp l2vpn evpn es")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  ip4_address_t *m;

  vlib_cli_output (vm, "EVPN Ethernet Segments");
  if (!pool_elts (bm->evpn_es))
    vlib_cli_output (vm, "  None configured");
  pool_foreach (es, bm->evpn_es)
    {
      u8 *ms = 0;
      vec_foreach (m, es->members)
	ms = format (ms, " %U", format_ip4_address, m);
      vlib_cli_output (vm,
		       "  ES %U interface %U VNI %u %s %s%s df %U%s "
		       "members:%v",
		       format_bgp_esi, es->esi, format_vnet_sw_if_index_name, vnet_get_main (),
		       es->sw_if_index, es->vni, es->single_active ? "single-active" : "all-active",
		       es->is_df ? "DF" : "non-DF", es->df_hold_until ? " (DF wait)" : "",
		       format_bgp_evpn_df_alg, (u32) es->df_alg_used,
		       es->df_alg_used != es->df.alg ? " (the members do not agree)" : "", ms);
      vec_free (ms);
    }
  return 0;
}

/* ---- data plane: BUM filter towards the CE --------------------------------- */

/* Kept short: "show errors" truncates reasons at about 35 characters. */
#define foreach_bgp_evpn_es_filter_error                                                           \
  _ (NON_DF, "BUM dropped: not DF for the ES")                                                     \
  _ (LOCAL_BIAS, "BUM dropped: local bias (ES peer)")

typedef enum
{
#define _(sym, str) BGP_EVPN_ES_FILTER_ERROR_##sym,
  foreach_bgp_evpn_es_filter_error
#undef _
    BGP_EVPN_ES_FILTER_N_ERROR,
} bgp_evpn_es_filter_error_t;

static char *bgp_evpn_es_filter_error_strings[] = {
#define _(sym, str) str,
  foreach_bgp_evpn_es_filter_error
#undef _
};

static uword
bgp_evpn_es_filter_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 drop_next = 0; /* error-drop, next 0 */

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 next0, tx = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      bgp_evpn_es_t *es;

      vnet_feature_next (&next0, b[0]);

      /* Only frames that came in on a BGP tunnel are filtered. */
      if (rx < vec_len (bm->evpn_tunnel_by_sw_if_index) && bm->evpn_tunnel_by_sw_if_index[rx] &&
	  (es = bgp_evpn_es_find_by_sw_if_index (tx)))
	{
	  ethernet_header_t *eh = vlib_buffer_get_current (b[0]);
	  u8 flooded = ethernet_address_cast (eh->dst_address);

	  if (!flooded)
	    {
	      /* Unicast not known on this port was flooded to it. */
	      /* Explicit 8_8 names: the BV() macros follow whichever bihash
	       * template was included last. */
	      clib_bihash_kv_8_8_t kv;
	      kv.key = l2fib_make_key (eh->dst_address, vnet_buffer (b[0])->l2.bd_index);
	      if (clib_bihash_search_8_8 (&l2fib_main.mac_table, &kv, &kv))
		flooded = 1;
	      else
		{
		  l2fib_entry_result_t r = { .raw = kv.value };
		  flooded = r.fields.sw_if_index != tx;
		}
	    }

	  if (flooded)
	    {
	      if (rx < vec_len (es->peer_tunnel) && es->peer_tunnel[rx])
		{
		  next0 = drop_next;
		  b[0]->error = node->errors[BGP_EVPN_ES_FILTER_ERROR_LOCAL_BIAS];
		}
	      else if (!es->is_df)
		{
		  next0 = drop_next;
		  b[0]->error = node->errors[BGP_EVPN_ES_FILTER_ERROR_NON_DF];
		}
	    }
	}

      next[0] = next0;
      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bgp_evpn_es_filter_node) = {
  .function = bgp_evpn_es_filter_fn,
  .name = "bgp-evpn-es-filter",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BGP_EVPN_ES_FILTER_N_ERROR,
  .error_strings = bgp_evpn_es_filter_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (bgp_evpn_es_filter_feature, static) = {
  .arc_name = "interface-output",
  .node_name = "bgp-evpn-es-filter",
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};
