/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief EVPN over MPLS (RFC 7432): labels, pseudowire-like tunnels, decap.
 *
 * Chosen per VNI next to VXLAN ("bgp l2vpn evpn vni <vni> bd <bd> encap
 * mpls [label <n>]"). The VNI number is then only the name of the EVPN
 * instance (its auto route target and RD); packets carry a label.
 *
 * Receive: one label per VNI, advertised in all its routes. In MPLS table 0:
 *   layer 2 VNI  label -> an interface in the bridge domain. It is in split
 *                horizon group 1 with learning off, as the tunnels are, and is
 *                never sent or flooded to.
 *   L3VNI        label -> IPv4 lookup in the tenant VRF.
 *
 * Send: an L2 MPLS tunnel per (VNI, remote PE, label the PE advertised). Its
 * path is recursive through the PE's address in the main table, so labels of
 * that route (an LSP) are stacked under it, and it follows the route. Type 5
 * prefixes are labelled recursive FIB paths, with no tunnel interface.
 *
 * A label needs a label-switched path under it: the route to the PE must have
 * an out-label (3, implicit-null, for a neighbour). VPP drops what is sent over a
 * plain IP route; bgp_evpn_mpls_tick () says so.
 *
 * A PE may use one label for its Type 2 and another for its Type 3 routes:
 * only tunnels a Type 3 route asks for are in the flood list.
 *
 * Everything here runs on the main thread; what changes forwarding is called
 * with the worker barrier held (bgp-evpn-l2).
 */

#include <bgp_evpn/bgp.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_path_ext.h>
#include <vnet/interface_funcs.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_input.h>
#include <vnet/mpls/mpls_tunnel.h>

/* ---- labels ---------------------------------------------------------------- */

/* The MPLS table 0, created if needed: "set interface mpls <if> enable" needs
 * it too. Held while a VNI uses MPLS. */
static u32
bgp_evpn_mpls_fib (void)
{
  bgp_main_t *bm = bgp_get_main ();

  if (bm->evpn_mpls_fib_index == ~0)
    bm->evpn_mpls_fib_index =
      fib_table_find_or_create_and_lock (FIB_PROTOCOL_MPLS, 0, bm->evpn_fib_source);
  return bm->evpn_mpls_fib_index;
}

static void
bgp_evpn_mpls_label_prefix (u32 label, mpls_eos_bit_t eos, u8 l3, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_MPLS;
  pfx->fp_len = 21;
  pfx->fp_label = label;
  pfx->fp_eos = eos;
  pfx->fp_payload_proto = l3 ? DPO_PROTO_IP4 : DPO_PROTO_ETHERNET;
}

/* Is the label free: no other VNI has it, and it isn't in MPLS table 0 for
 * someone else? */
static int
bgp_evpn_mpls_label_free (bgp_vni_bd_map_t *map, u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_mpls_rx_t *rx;
  bgp_vni_bd_map_t *m;
  u32 fib_index;

  vec_foreach (m, bm->vni_bd_maps)
    if (m != map && m->mpls && m->label == label)
      return 0;
  pool_foreach (rx, bm->evpn_mpls_rx)
    if (rx->label == label)
      return 1; /* ours: kept, or released before it is used again */
  fib_index = fib_table_find (FIB_PROTOCOL_MPLS, 0);
  if (fib_index != ~0)
    for (int eos = 0; eos < 2; eos++)
      {
	fib_prefix_t pfx;
	bgp_evpn_mpls_label_prefix (label, eos ? MPLS_EOS : MPLS_NON_EOS, 0, &pfx);
	if (fib_table_lookup_exact_match (fib_index, &pfx) != FIB_NODE_INDEX_INVALID)
	  return 0;
      }
  return 1;
}

static u32
bgp_evpn_mpls_label_auto (bgp_vni_bd_map_t *map)
{
  for (u32 l = BGP_EVPN_MPLS_LABEL_BASE; l <= BGP_EVPN_MPLS_LABEL_MAX; l++)
    if (bgp_evpn_mpls_label_free (map, l))
      return l;
  return 0;
}

/* May the VNI (map, NULL: new) of bridge domain bd_id get this encapsulation?
 * mpls: -1 keeps the current one (new: VXLAN). label 0: keep, or choose. */
clib_error_t *
bgp_evpn_encap_check (bgp_vni_bd_map_t *map, u32 bd_id, int mpls, u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_es_t *es;
  u32 bd_index;

  if (mpls < 0)
    mpls = map && map->mpls;
  if (!mpls)
    return label ? clib_error_return (0, "a label needs encap mpls") : 0;
  if (label && (label < BGP_EVPN_MPLS_LABEL_MIN || label > BGP_EVPN_MPLS_LABEL_MAX))
    return clib_error_return (0, "label must be %u-%u", BGP_EVPN_MPLS_LABEL_MIN,
			      BGP_EVPN_MPLS_LABEL_MAX);
  if (label && !bgp_evpn_mpls_label_free (map, label))
    return clib_error_return (0, "MPLS label %u is in use", label);
  if (!label && !(map && map->label) && !bgp_evpn_mpls_label_auto (map))
    return clib_error_return (0, "no free MPLS label");

  bd_index = bd_find_index (&bd_main, bd_id);
  pool_foreach (es, bm->evpn_es)
    if (bd_index != ~0 && es->bd_index == bd_index)
      return clib_error_return (0,
				"bridge-domain %u has a local Ethernet "
				"Segment: not supported with MPLS (no ESI "
				"label split horizon)",
				bd_id);
  return 0;
}

/* Apply it (after the check). Returns 1 if it changed. */
int
bgp_evpn_encap_set (bgp_vni_bd_map_t *map, int mpls, u32 label)
{
  u8 was_mpls = map->mpls;
  u32 was_label = map->label;

  if (mpls >= 0)
    map->mpls = mpls;
  if (!map->mpls)
    map->label = 0;
  else
    {
      bgp_evpn_mpls_fib ();
      if (label)
	map->label = label;
      else if (!map->label)
	map->label = bgp_evpn_mpls_label_auto (map);
    }
  return was_mpls != map->mpls || was_label != map->label;
}

/* The 3-octet label field of our routes for a VNI: the VNI (RFC 8365 5.1.3),
 * or with MPLS the label in the high-order 20 bits (RFC 7432 7), and the
 * bottom of stack bit in an NLRI. */
u32
bgp_evpn_label_field (u32 vni, u8 in_nlri)
{
  bgp_vni_bd_map_t *map = vni ? bgp_vni_bd_map_find_by_vni (vni) : 0;

  return map && map->mpls ? map->label << 4 | (in_nlri ? 1 : 0) : vni;
}

/* ---- tunnels to remote PEs -------------------------------------------------- */

fib_mpls_label_t *
bgp_evpn_mpls_label_stack (u32 label)
{
  fib_mpls_label_t *stack = 0, l = { .fml_value = label, .fml_ttl = 255 };

  vec_add1 (stack, l);
  return stack;
}

/* Into a bridge domain like every EVPN tunnel (see bgp_evpn_vtep_get_or_create
 * in bgp_l2_mac.c), in the flood list or not */
static void
bgp_evpn_mpls_bridge (u32 sw_if_index, u32 bd_index, u8 flood)
{
  vnet_main_t *vnm = vnet_get_main ();

  vnet_get_sw_interface (vnm, sw_if_index)->flood_class =
    flood ? VNET_FLOOD_CLASS_NORMAL : VNET_FLOOD_CLASS_NO_FLOOD;
  set_int_l2_mode (vlib_get_main (), vnm, MODE_L2_BRIDGE, sw_if_index, bd_index,
		   L2_BD_PORT_TYPE_NORMAL, 1 /* shg */, 0);
  l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_LEARN, 0);
}

static u32
bgp_evpn_mpls_interface (fib_route_path_t *path, u32 bd_index)
{
  fib_route_path_t *paths = 0;
  u32 sw_if_index = vnet_mpls_tunnel_create (1 /* l2_only */, 0, NULL);

  vec_add1 (paths, *path);
  /* Takes the label stack */
  vnet_mpls_tunnel_path_add (sw_if_index, paths);
  vec_free (paths);
  bgp_evpn_set_flags (sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);
  bgp_evpn_mpls_bridge (sw_if_index, bd_index, 0);
  return sw_if_index;
}

/* A tunnel to a PE for the label it advertised, in the bridge domain but not
 * in its flood list. ~0: not a usable label. */
u32
bgp_evpn_mpls_tunnel_add (ip4_address_t *pe, u32 label, u32 bd_index)
{
  fib_route_path_t path = {
    .frp_proto = DPO_PROTO_IP4,
    .frp_addr.ip4 = *pe,
    .frp_sw_if_index = ~0,
    .frp_fib_index = 0,
    .frp_weight = 1,
  };

  if (label < BGP_EVPN_MPLS_LABEL_MIN)
    return ~0;
  path.frp_label_stack = bgp_evpn_mpls_label_stack (label);
  return bgp_evpn_mpls_interface (&path, bd_index);
}

void
bgp_evpn_mpls_tunnel_del (u32 sw_if_index, u32 bd_index)
{
  mpls_tunnel_t *t;

  if (!vnet_get_sw_interface_or_null (vnet_get_main (), sw_if_index))
    return; /* somebody else deleted it */
  set_int_l2_mode (vlib_get_main (), vnet_get_main (), MODE_L3, sw_if_index, bd_index,
		   L2_BD_PORT_TYPE_NORMAL, 0, 0);
  /* vnet_mpls_tunnel_del () frees the path list, then deletes the interface:
   * if that is up, it is set down, which uses the freed path list. */
  bgp_evpn_set_flags (sw_if_index, 0);
  /* vnet_mpls_tunnel_del () leaks the path extensions (the label stack) */
  t = (mpls_tunnel_t *) mpls_tunnel_get (vnet_mpls_tunnel_get_index (sw_if_index));
  fib_path_ext_list_flush (&t->mt_path_exts);
  vnet_mpls_tunnel_del (sw_if_index);
}

/* A Type 3 route asks for the tunnel, or no longer does: into or out of the
 * flood list. The bridge domain's member list has the class of the interface
 * as it was when added, so it leaves and joins again. */
void
bgp_evpn_mpls_tunnel_flood (u32 sw_if_index, u32 bd_index, u8 on)
{
  vnet_sw_interface_t *si = vnet_get_sw_interface (vnet_get_main (), sw_if_index);
  vnet_flood_class_t want = on ? VNET_FLOOD_CLASS_NORMAL : VNET_FLOOD_CLASS_NO_FLOOD;
  l2_bridge_domain_t *bd = l2input_bd_config (bd_index);
  l2_flood_member_t member = {
    .sw_if_index = sw_if_index,
    .flags = L2_FLOOD_MEMBER_NORMAL,
    .shg = 1,
  };

  if (si->flood_class == want || !bd)
    return;
  bd_remove_member (bd, sw_if_index);
  si->flood_class = want;
  bd_add_member (bd, &member);
}

/* Is there no label-switched path to the PE: VPP drops what is sent? */
int
bgp_evpn_mpls_tunnel_no_lsp (u32 sw_if_index)
{
  return load_balance_is_drop (
    &mpls_tunnel_get (vnet_mpls_tunnel_get_index (sw_if_index))->mt_l2_lb);
}

/* ... to any PE of a Type 5 prefix */
int
bgp_evpn_mpls_prefix_no_lsp (bgp_evpn_remote_prefix_t *p)
{
  fib_prefix_t pfx = {
    .fp_proto = p->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
    .fp_len = p->prefix_len,
    .fp_addr = p->prefix,
  };
  fib_node_index_t fei = fib_table_lookup_exact_match (p->fib_index, &pfx);

  return p->mpls && vec_len (p->nhs) && fei != FIB_NODE_INDEX_INVALID &&
	 load_balance_is_drop (fib_entry_contribute_ip_forwarding (fei));
}

/* Every 5 s: log when tunnels or prefixes have lost, or never had, an LSP */
void
bgp_evpn_mpls_tick (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_remote_prefix_t *p;
  ip4_address_t pe = { 0 };
  u32 n = 0;

  pool_foreach (t, bm->evpn_remote_vteps)
    if (t->label && bgp_evpn_mpls_tunnel_no_lsp (t->sw_if_index))
      {
	n++;
	pe = t->remote_vtep;
      }
  pool_foreach (p, bm->evpn_remote_prefixes)
    if (bgp_evpn_mpls_prefix_no_lsp (p))
      {
	n++;
	pe = p->nhs[0].addr;
      }
  if (n > bm->evpn_mpls_no_lsp)
    vlib_log_warn (bm->mpls_log_class,
		   "EVPN: %u MPLS tunnel(s) or prefix(es) drop traffic: no "
		   "label-switched path to the PE, the last one %U. Its route "
		   "needs an out-label (3, implicit-null, for a neighbour)",
		   n, format_ip4_address, &pe);
  bm->evpn_mpls_no_lsp = n;
}

/* ---- receive ----------------------------------------------------------------- */

static void
bgp_evpn_mpls_rx_del (bgp_evpn_mpls_rx_t *rx)
{
  bgp_main_t *bm = bgp_get_main ();
  fib_prefix_t pfx;

  bgp_evpn_mpls_label_prefix (rx->label, MPLS_EOS, rx->is_l3vni, &pfx);
  fib_table_entry_delete (bgp_evpn_mpls_fib (), &pfx, bm->evpn_fib_source);
  if (rx->sw_if_index != ~0)
    {
      if (rx->sw_if_index < vec_len (bm->evpn_tunnel_by_sw_if_index))
	bm->evpn_tunnel_by_sw_if_index[rx->sw_if_index] = 0;
      bgp_evpn_mpls_tunnel_del (rx->sw_if_index, rx->bd_index);
    }
  vlib_log_info (bm->log_class, "EVPN: released MPLS label %u (VNI %u)", rx->label, rx->vni);
  pool_put (bm->evpn_mpls_rx, rx);
}

/* Bridge domain (layer 2) or VRF (L3VNI) the label of a VNI leads to */
static u32
bgp_evpn_mpls_rx_target (bgp_vni_bd_map_t *map)
{
  return map->is_l3vni ? bgp_evpn_bvi_fib_index (map, 0) : bd_find_index (&bd_main, map->bd_id);
}

static void
bgp_evpn_mpls_rx_add (bgp_vni_bd_map_t *map)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 fib_index = bgp_evpn_mpls_fib (), target = bgp_evpn_mpls_rx_target (map);
  bgp_evpn_mpls_rx_t *rx;
  fib_route_path_t *paths = 0, path = {
    .frp_sw_if_index = ~0,
    .frp_fib_index = ~0,
    .frp_weight = 1,
  };
  fib_prefix_t pfx;

  if (target == ~0)
    return; /* bgp_evpn_bd_sync: until the bridge domain or BVI exists */
  bgp_evpn_mpls_label_prefix (map->label, MPLS_EOS, map->is_l3vni, &pfx);
  if (fib_table_lookup_exact_match (fib_index, &pfx) != FIB_NODE_INDEX_INVALID)
    {
      if (!bm->evpn_retry)
	vlib_log_err (bm->log_class,
		      "EVPN: VNI %u: MPLS label %u has another route in MPLS "
		      "table 0, not receiving on it",
		      map->vni, map->label);
      bm->evpn_retry = 1; /* bgp_evpn_l2_tick tries again every 5 s */
      return;
    }

  pool_get_zero (bm->evpn_mpls_rx, rx);
  rx->vni = map->vni;
  rx->label = map->label;
  rx->is_l3vni = map->is_l3vni;
  rx->sw_if_index = ~0;
  if (map->is_l3vni)
    {
      rx->fib_index = target;
      path.frp_proto = DPO_PROTO_IP4; /* no next hop: look up in the VRF */
      path.frp_fib_index = target;
    }
  else
    {
      /* A path, if only a drop: VPP's mpls_tunnel_dump crashes on a tunnel
       * that has none. */
      fib_route_path_t drop = {
	.frp_proto = DPO_PROTO_IP4,
	.frp_sw_if_index = ~0,
	.frp_fib_index = ~0,
	.frp_weight = 1,
	.frp_flags = FIB_ROUTE_PATH_DROP,
      };
      rx->bd_index = target;
      rx->sw_if_index = bgp_evpn_mpls_interface (&drop, target);
      /* Read per packet by the ES filter and the MAC scanner */
      vec_validate (bm->evpn_tunnel_by_sw_if_index, rx->sw_if_index);
      bm->evpn_tunnel_by_sw_if_index[rx->sw_if_index] = 1;
      path.frp_proto = DPO_PROTO_ETHERNET;
      path.frp_flags = FIB_ROUTE_PATH_INTF_RX;
      path.frp_sw_if_index = rx->sw_if_index;
    }
  vec_add1 (paths, path);
  fib_table_entry_path_add2 (fib_index, &pfx, bm->evpn_fib_source, FIB_ENTRY_FLAG_NONE, paths);
  vec_free (paths);
  vlib_log_info (bm->log_class, "EVPN: receiving VNI %u on MPLS label %u", rx->vni, rx->label);
}

/* The bridge domain is about to be deleted (bgp_l2_mac.c) */
void
bgp_evpn_mpls_rx_release_bd (u32 bd_index)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_mpls_rx_t *rx;
  u32 *v = 0, *i;

  pool_foreach (rx, bm->evpn_mpls_rx)
    if (!rx->is_l3vni && rx->bd_index == bd_index)
      vec_add1 (v, rx - bm->evpn_mpls_rx);
  vec_foreach (i, v)
    bgp_evpn_mpls_rx_del (pool_elt_at_index (bm->evpn_mpls_rx, *i));
  vec_free (v);
}

/* Make the labels we receive on match the configuration. */
void
bgp_evpn_mpls_rx_sync (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_mpls_rx_t *rx;
  bgp_vni_bd_map_t *map;
  u32 *stale = 0, *i, n_mpls = 0;

  /* First what goes, so that a label can move to another VNI */
  pool_foreach (rx, bm->evpn_mpls_rx)
    {
      map = bgp_vni_bd_map_find_by_vni (rx->vni);
      if (!bgp_is_enabled () || !map || !map->mpls || map->label != rx->label ||
	  map->is_l3vni != rx->is_l3vni ||
	  bgp_evpn_mpls_rx_target (map) != (rx->is_l3vni ? rx->fib_index : rx->bd_index))
	vec_add1 (stale, rx - bm->evpn_mpls_rx);
    }
  vec_foreach (i, stale)
    bgp_evpn_mpls_rx_del (pool_elt_at_index (bm->evpn_mpls_rx, *i));
  vec_free (stale);

  vec_foreach (map, bm->vni_bd_maps)
    {
      u8 have = 0;
      if (!map->mpls)
	continue;
      n_mpls++;
      pool_foreach (rx, bm->evpn_mpls_rx)
	have |= rx->vni == map->vni;
      if (!have && bgp_is_enabled ())
	bgp_evpn_mpls_rx_add (map);
    }

  if (!n_mpls && bm->evpn_mpls_fib_index != ~0)
    {
      fib_table_unlock (bm->evpn_mpls_fib_index, FIB_PROTOCOL_MPLS, bm->evpn_fib_source);
      bm->evpn_mpls_fib_index = ~0;
    }
}

/* bgp disable (barrier held) */
void
bgp_evpn_mpls_rx_flush (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_mpls_rx_t *rx;
  u32 *all = 0, *i;

  pool_foreach (rx, bm->evpn_mpls_rx)
    vec_add1 (all, rx - bm->evpn_mpls_rx);
  vec_foreach (i, all)
    bgp_evpn_mpls_rx_del (pool_elt_at_index (bm->evpn_mpls_rx, *i));
  vec_free (all);
  pool_free (bm->evpn_mpls_rx);
}

u8 *
format_bgp_evpn_mpls_rx (u8 *s, va_list *args)
{
  bgp_evpn_route_filter_t *f = va_arg (*args, bgp_evpn_route_filter_t *);
  bgp_evpn_mpls_rx_t *rx;
  u8 *b = 0;
  u32 n = 0;

  pool_foreach (rx, bgp_get_main ()->evpn_mpls_rx)
    {
      if (!bgp_evpn_filter_vni_matches (f, rx->vni))
	continue;
      n++;
      if (rx->is_l3vni)
	b = format (b, "  label %u l3vni %u fib %u\n", rx->label, rx->vni, rx->fib_index);
      else
	b = format (b, "  label %u vni %u %U\n", rx->label, rx->vni, format_vnet_sw_if_index_name,
		    vnet_get_main (), rx->sw_if_index);
    }
  if (n)
    s = format (s, "\nMPLS labels received on (%u):\n%v", n, b);
  vec_free (b);
  return s;
}
