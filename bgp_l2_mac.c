/**
 * @file
 * @brief BGP L2 MAC Learning Integration
 *
 * This module integrates BGP EVPN with VPP's L2 FIB (forwarding information base).
 * It monitors MAC address learning events in bridge domains that have EVPN VNI
 * mappings and automatically announces Type 2 MAC/IP routes via BGP.
 */

#include <bgp_evpn/bgp.h>
/* Include the vxlan plugin header (for the add/del tunnel args struct and the
 * decap-next constant) BEFORE the L2 headers: vxlan.h pulls in a wider bihash
 * template, and the BV()/BVT() macros are "last include wins"; the L2 FIB
 * scanner below needs the 8_8 variant that l2_fib.h establishes. */
#include <vlib/unix/plugin.h>
#include <vxlan/vxlan.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_learn.h>
#include <vnet/l2/l2.api_enum.h>
#include <vnet/l2/l2.api_types.h>
#include <vnet/interface_funcs.h>
#include <vnet/ethernet/ethernet.h>
#include <vlibapi/api.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <dlfcn.h>

/* ===========================================================================
 * EVPN receive path: program the dataplane from the EVPN Adj-RIB-In.
 *
 * bgp_evpn_rib.c stores every received route and marks the affected keys
 * dirty. The bgp-evpn-l2 process node (main thread) drains those marks,
 * recomputes each key from the Adj-RIB-In and applies only the difference,
 * under the worker barrier:
 *
 *   (vni, mac):  the best imported Type 2 route picks the VTEP; the MAC gets a
 *                static L2 FIB entry on the tunnel to it. No route: removed.
 *   (vni, vtep): a tunnel exists while an imported Type 3 route or a
 *                programmed MAC needs it. It joins the VNI's bridge domain,
 *                so it is in the flood set.
 *   resync all:  after a config change (VNI map, originator, import policy,
 *                router-id). Tunnels whose VNI map, bridge domain or source
 *                address no longer match are removed with their MACs, then
 *                every key is recomputed.
 *
 * Bridge domains come and go while BGP runs (bgp_evpn_bd_sync). A VNI whose
 * bridge domain does not exist keeps its received routes, programs none, and
 * has its own routes withdrawn. When the bridge domain is created its tunnels,
 * MACs and labels are programmed and our routes are announced again. VPP
 * refuses to delete a bridge domain that has members, and our tunnels are
 * members: a VPP with bd_register_change_callback() tells us first, and we
 * take ours out if no other port is left (bgp_evpn_bd_change).
 *
 * Because state is recomputed from the table rather than counted per UPDATE,
 * a withdraw from one peer, path or RD never removes a MAC that another
 * route still provides, and a late withdraw after a MAC move cannot remove
 * the new location.
 *
 * A VNI configured with "encap mpls" uses L2 MPLS tunnels instead, one per
 * (vni, vtep, label the PE advertised): see bgp_evpn_mpls.c. What follows is
 * about VXLAN.
 *
 * Tunnels are created with the vxlan plugin's vnet_vxlan_add_del_tunnel(),
 * resolved at runtime via vlib_get_plugin_symbol() (plugins are dlopen'd
 * RTLD_LAZY, not RTLD_GLOBAL, and "bgp" loads before "vxlan"). A tunnel with
 * the same source, destination and VNI that already exists (for example made
 * by the dataplane agent) is adopted instead: used, but never deleted.
 * ======================================================================== */

/* Forward declaration (referenced by the enqueue helpers before its
 * VLIB_REGISTER_NODE below). Non-static to match the registration macro. */
vlib_node_registration_t bgp_evpn_l2_node;

void
bgp_evpn_l2_init (bgp_main_t *bm)
{
  /* Called once, from bgp_init. */
  bm->evpn_mpls_fib_index = ~0;
  bm->mpls_log_class = vlib_log_register_class ("bgp", "mpls");
  clib_spinlock_init (&bm->evpn_l2_lock);
  if (!bm->evpn_vtep_by_key.hash)
    mhash_init (&bm->evpn_vtep_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  if (!bm->evpn_mac_by_key.hash)
    mhash_init (&bm->evpn_mac_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  if (!bm->evpn_prefix_by_key.hash)
    mhash_init (&bm->evpn_prefix_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  if (!bm->evpn_local_mac_by_key.hash)
    mhash_init (&bm->evpn_local_mac_by_key, sizeof (uword),
		sizeof (bgp_evpn_l2_key_t));
  if (!bm->evpn_dup_mac_by_key.hash)
    mhash_init (&bm->evpn_dup_mac_by_key, sizeof (uword),
		sizeof (bgp_evpn_l2_key_t));
  bm->evpn_dup_max_moves = 5; /* RFC 7432 15.1: M = 5, N = 180 */
  bm->evpn_dup_time = 180;
  /* Own FIB source, so Type 5 paths never merge with operator API routes. */
  if (!bm->evpn_fib_source)
    bm->evpn_fib_source = fib_source_allocate ("bgp-evpn", FIB_SOURCE_PRIORITY_HI,
					       FIB_SOURCE_BH_API);
}

static void
bgp_evpn_l2_enqueue (bgp_evpn_l2_op_t *o)
{
  bgp_main_t *bm = bgp_get_main ();

  clib_spinlock_lock (&bm->evpn_l2_lock);
  vec_add1 (bm->evpn_l2_ops, *o);
  clib_spinlock_unlock (&bm->evpn_l2_lock);

  vlib_process_signal_event_mt (vlib_get_main (), bgp_evpn_l2_node.index,
				0 /* event type */, 0 /* data */);
}

static bgp_evpn_l2_key_t bgp_evpn_l2_key (u32 vni, const u8 *mac,
					  ip4_address_t *vtep, u32 label);

static void
bgp_evpn_l2_enqueue_key (bgp_evpn_l2_key_t *k)
{
  bgp_evpn_l2_op_t o = { .op = BGP_EVPN_L2_OP_KEY, .key = *k };
  bgp_evpn_l2_enqueue (&o);
}

void
bgp_evpn_l2_mark_mac (u32 vni, const u8 *mac)
{
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, mac, 0, 0);
  bgp_evpn_l2_enqueue_key (&k);
}

void
bgp_evpn_l2_mark_imet (u32 vni, ip4_address_t *vtep, u32 label)
{
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, 0, vtep, label);
  bgp_evpn_l2_enqueue_key (&k);
}

/* prefix: 4 (ip_len 32) or 16 (ip_len 128) bytes */
static bgp_evpn_l2_key_t
bgp_evpn_l2_prefix_key (u32 vni, const u8 *prefix, u8 ip_len, u8 len)
{
  bgp_evpn_l2_key_t k;
  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  k.kind = BGP_EVPN_KEY_PREFIX;
  k.pfx.is_ip6 = ip_len == 128;
  clib_memcpy (k.pfx.addr, prefix, k.pfx.is_ip6 ? 16 : 4);
  k.pfx.len = len;
  return k;
}

/* The bytes of a programmed prefix's address, and its ip_len */
#define BGP_EVPN_PFX_ARGS(p)                                                  \
  ((p)->is_ip6 ? (p)->prefix.ip6.as_u8 : (p)->prefix.ip4.as_u8),             \
    ((p)->is_ip6 ? 128 : 32), (p)->prefix_len

void
bgp_evpn_l2_mark_prefix (u32 vni, const u8 *prefix, u8 ip_len, u8 len)
{
  bgp_evpn_l2_key_t k = bgp_evpn_l2_prefix_key (vni, prefix, ip_len, len);
  bgp_evpn_l2_enqueue_key (&k);
}

void
bgp_evpn_l2_mark_esi (const u8 *esi)
{
  bgp_evpn_l2_op_t o = { .op = BGP_EVPN_L2_OP_ESI };
  clib_memcpy (o.esi, esi, 10);
  bgp_evpn_l2_enqueue (&o);
}

void
bgp_evpn_l2_resync_all (void)
{
  bgp_evpn_l2_op_t o = { .op = BGP_EVPN_L2_OP_RESYNC_ALL };
  bgp_evpn_l2_enqueue (&o);
}

/* Interface flags (admin up/down) for a tunnel of ours: a refusal is
 * logged, not returned (the tunnel stays as VPP leaves it) */
void
bgp_evpn_set_flags (u32 sw_if_index, vnet_sw_interface_flags_t flags)
{
  clib_error_t *e =
    vnet_sw_interface_set_flags (vnet_get_main (), sw_if_index, flags);

  if (e)
    vlib_log_warn (bgp_get_main ()->log_class,
		   "interface %u: admin %s refused: %U", sw_if_index,
		   flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP ? "up" : "down",
		   format_clib_error, e);
  clib_error_free (e);
}

/* ---- main-thread helpers (run from bgp_evpn_l2_process under the barrier) -- */

static bgp_evpn_l2_key_t
bgp_evpn_l2_key (u32 vni, const u8 *mac, ip4_address_t *vtep, u32 label)
{
  bgp_evpn_l2_key_t k;
  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  if (mac)
    {
      k.kind = BGP_EVPN_KEY_MAC;
      clib_memcpy (k.mac, mac, 6);
    }
  else if (vtep)
    {
      k.kind = BGP_EVPN_KEY_VTEP;
      k.vtep = *vtep;
      k.label = label;
    }
  return k;
}

/* Resolve the local VTEP source address for a VNI/BD mapping: the originating
 * interface's first IPv4 address if configured, else the BGP router-id. */
void
bgp_evpn_local_vtep (bgp_vni_bd_map_t *map, ip4_address_t *out)
{
  bgp_main_t *bm = bgp_get_main ();
  ip4_main_t *im4 = &ip4_main;
  ip_lookup_main_t *lm4 = &im4->lookup_main;

  out->as_u32 = bm->router_id;

  if (map->originating_if_index != ~0)
    {
      ip_interface_address_t *ia;
      ip4_address_t *address;
      foreach_ip_interface_address (
	lm4, ia, map->originating_if_index, 0 /* honor unnumbered */, ({
	  address = ip_interface_address_get_address (lm4, ia);
	  out->as_u32 = address->as_u32;
	  return;
	}));
    }
}

/* One of our VTEP addresses: the router-id or a VNI's originator address */
int
bgp_evpn_addr_is_ours (const ip4_address_t *a)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  ip4_address_t local;

  if (!a->as_u32)
    return 0;
  if (a->as_u32 == bm->router_id)
    return 1;
  vec_foreach (map, bm->vni_bd_maps)
    if (map->originating_if_index != ~0)
      {
	bgp_evpn_local_vtep (map, &local);
	if (local.as_u32 == a->as_u32)
	  return 1;
      }
  return 0;
}

/* Our own route, returned by a peer (an AS_PATH with our AS is accepted
 * with allowas-in, as in a fabric where every leaf has one AS): its next hop
 * or originator is ours. Stored but never used: it would compete with our
 * own MAC (MAC Mobility) or ask for a tunnel to ourselves. */
int
bgp_evpn_rib_entry_from_us (bgp_evpn_rib_entry_t *e)
{
  if (bgp_evpn_addr_is_ours (&e->vtep))
    return 1;
  return (e->key.route_type == BGP_EVPN_INCLUSIVE_MULTICAST ||
	  e->key.route_type == BGP_EVPN_ETHERNET_SEGMENT) &&
	 e->key.ip_len == 32 &&
	 bgp_evpn_addr_is_ours ((ip4_address_t *) e->key.ip);
}

static bgp_evpn_remote_vtep_t *
bgp_evpn_vtep_find (u32 vni, ip4_address_t *vtep, u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, 0, vtep, label);
  uword *p = mhash_get (&bm->evpn_vtep_by_key, &k);
  return p ? pool_elt_at_index (bm->evpn_remote_vteps, p[0]) : 0;
}

static bgp_evpn_remote_mac_t *
bgp_evpn_mac_find (u32 vni, const u8 *mac)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, mac, 0, 0);
  uword *p = mhash_get (&bm->evpn_mac_by_key, &k);
  return p ? pool_elt_at_index (bm->evpn_remote_macs, p[0]) : 0;
}

/* Where a MAC goes: the interface, and the VTEP if it is a tunnel (which may
 * differ from the best route's: aliasing). A local port: no VTEP. ~0: BGP has
 * nothing for it. */
u32
bgp_evpn_l2_mac_interface (u32 vni, const u8 *mac, bgp_evpn_nh_t *to)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_remote_mac_t *m = bgp_evpn_mac_find (vni, mac);
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, mac, 0, 0);
  uword *p;

  clib_memset (to, 0, sizeof (*to));
  if (m)
    {
      to->addr = m->remote_vtep;
      to->label = m->label;
      to->installed = m->installed;
      return m->sw_if_index;
    }
  p = mhash_get (&bm->evpn_local_mac_by_key, &k);
  return p ? pool_elt_at_index (bm->evpn_local_macs, p[0])->sw_if_index : ~0;
}

/* The tunnel a Type 3 route made us flood to, or ~0 */
u32
bgp_evpn_l2_flood_interface (u32 vni, ip4_address_t *vtep, u32 label, f64 *since)
{
  bgp_evpn_remote_vtep_t *t = bgp_evpn_vtep_find (vni, vtep, label);

  if (!t || !t->imet)
    return ~0;
  *since = t->flood_since;
  return t->sw_if_index;
}

typedef int (*bgp_vxlan_add_del_fn) (vnet_vxlan_add_del_tunnel_args_t *,
				     u32 *);

/* The vxlan plugin's API, resolved once by bgp_evpn_dataplane_detect. */
static bgp_vxlan_add_del_fn bgp_vxlan_add_del;
static vxlan_main_t *bgp_vxlan_main_p;

/* bgp_init: is there a VXLAN dataplane? The plugin is registered with
 * load_after vxlan_plugin.so, and every plugin is loaded before init
 * functions run, so the lookup sees vxlan when it is installed and enabled.
 * Without it (not installed, or disabled in "plugins { }") the EVPN
 * dataplane stays off and BGP runs as a speaker only. */
void
bgp_evpn_dataplane_detect (bgp_main_t *bm)
{
  bgp_vxlan_add_del =
    vlib_get_plugin_symbol ("vxlan_plugin.so", "vnet_vxlan_add_del_tunnel");
  bgp_vxlan_main_p = vlib_get_plugin_symbol ("vxlan_plugin.so", "vxlan_main");
  bm->evpn_dataplane = bgp_vxlan_add_del && bgp_vxlan_main_p;
  if (bm->evpn_dataplane)
    vlib_log_info (bm->log_class, "EVPN dataplane: VXLAN (vxlan_plugin.so)");
  else
    vlib_log_notice (bm->log_class,
		     "EVPN dataplane disabled: vxlan_plugin.so is not loaded "
		     "(or does not export its tunnel API). BGP runs as a "
		     "speaker: IPv4 unicast and L2VPN EVPN routes are "
		     "exchanged and stored, no VXLAN tunnel, L2FIB or EVPN FIB "
		     "entry is programmed (VNIs with encap mpls are)");
}

/* Add or delete a VXLAN tunnel through the vxlan plugin. Main thread. */
static int
bgp_evpn_vxlan_tunnel (int is_add, ip4_address_t *src, ip4_address_t *dst,
		       u32 vni, u32 *sw_if_indexp)
{
  bgp_vxlan_add_del_fn fn = bgp_vxlan_add_del;
  vnet_vxlan_add_del_tunnel_args_t a = { 0 };
  u32 sw_if_index = ~0;
  int rv;

  if (!fn)
    return -1; /* no dataplane: never reached, the L2 process is idle */

  a.is_add = is_add;
  a.is_ip6 = 0;
  a.instance = ~0;
  a.src.ip4 = *src;
  a.dst.ip4 = *dst;
  a.vni = vni;
  a.decap_next_index = VXLAN_INPUT_NEXT_L2_INPUT;
  a.encap_fib_index = 0;

  rv = fn (&a, &sw_if_index);
  if (sw_if_indexp)
    *sw_if_indexp = sw_if_index;
  return rv;
}

static vxlan_main_t *
bgp_evpn_vxlan_main (void)
{
  return bgp_vxlan_main_p;
}

/* Is sw_if_index a VXLAN tunnel (ours, adopted, or anyone's)? */
static int
bgp_evpn_is_vxlan_tunnel (u32 sw_if_index)
{
  vxlan_main_t *vxm = bgp_evpn_vxlan_main ();
  return vxm && sw_if_index < vec_len (vxm->tunnel_index_by_sw_if_index) &&
	 vxm->tunnel_index_by_sw_if_index[sw_if_index] != ~0;
}

/* Find an existing VXLAN tunnel (src, dst, vni) in the default encap table,
 * whoever created it. Returns its sw_if_index or ~0. */
static u32
bgp_evpn_vxlan_find (ip4_address_t *src, ip4_address_t *dst, u32 vni)
{
  vxlan_main_t *vxm = bgp_evpn_vxlan_main ();
  vxlan_tunnel_t *t;

  if (!vxm)
    return ~0;

  pool_foreach (t, vxm->tunnels)
    {
      if (t->vni == vni && t->encap_fib_index == 0 &&
	  ip46_address_is_ip4 (&t->src) && t->src.ip4.as_u32 == src->as_u32 &&
	  t->dst.ip4.as_u32 == dst->as_u32)
	return t->sw_if_index;
    }
  return ~0;
}

/* The VNI's map if its routes can be programmed: a VXLAN VNI needs the vxlan
 * plugin. NULL: nothing is, the routes stay in the RIB. */
static bgp_vni_bd_map_t *
bgp_evpn_map_programmable (u32 vni, u8 is_l3vni)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (vni);

  return map && map->is_l3vni == is_l3vni &&
	     (!is_l3vni || bgp_evpn_bvi_fib_index (map, 0) != ~0) &&
	     (map->mpls || bgp_get_main ()->evpn_dataplane) ?
	   map :
	   0;
}

/* Find-or-create the tunnel to a remote VTEP for a VNI and make it a member
 * of the VNI's bridge domain. label: MPLS, else 0. Does not touch reference
 * counts. */
static bgp_evpn_remote_vtep_t *
bgp_evpn_vtep_get_or_create (bgp_vni_bd_map_t *map, ip4_address_t *vtep,
			     u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  bgp_evpn_remote_vtep_t *t;
  u32 bd_index;
  u8 adopted = 0, bd_set = 0;

  t = bgp_evpn_vtep_find (map->vni, vtep, label);
  if (t)
    return t;

  if (vtep->as_u32 == 0 || vtep->as_u32 == 0xFFFFFFFF ||
      (map->mpls && label < BGP_EVPN_MPLS_LABEL_MIN))
    return NULL;

  /* max-tunnels and the free-memory floor (bgp_evpn_limits.c). Refused:
   * the routes stay stored and are retried when a tunnel frees up. */
  if (!bgp_evpn_tunnel_admit ())
    return NULL;

  bd_index = bd_find_index (&bd_main, map->bd_id);
  if (bd_index == ~0)
    return NULL; /* bgp_evpn_bd_sync programs it when there is one */

  ip4_address_t local;
  bgp_evpn_local_vtep (map, &local);

  /* A route that leads back to us (our own route returned, or a peer with
   * our address or router-id): a tunnel to ourselves would loop. */
  if (vtep->as_u32 == local.as_u32 || vtep->as_u32 == bm->router_id)
    {
      bm->evpn_own_vtep_refused++;
      vlib_log_warn (bm->log_class,
		     "EVPN: VNI %u: next hop %U is our own VTEP: no tunnel "
		     "(a loop)",
		     map->vni, format_ip4_address, vtep);
      return NULL;
    }

  u32 sw_if_index =
    map->mpls ? ~0 : bgp_evpn_vxlan_find (&local, vtep, map->vni);
  if (map->mpls)
    sw_if_index = bgp_evpn_mpls_tunnel_add (vtep, label, bd_index);
  else if (sw_if_index != ~0)
    {
      adopted = 1;
      l2_input_config_t *cfg = bgp_l2_intf_config (sw_if_index);
      if (cfg && l2_input_is_bridge (cfg) && cfg->bd_index != bd_index)
	{
	  /* Never move a tunnel someone else bridged elsewhere. */
	  vlib_log_warn (bm->log_class,
			 "EVPN: existing tunnel %U (VNI %u) is in another "
			 "bridge domain; not using it",
			 format_vnet_sw_if_index_name, vnm, sw_if_index,
			 map->vni);
	  return NULL;
	}
      if (!(cfg && l2_input_is_bridge (cfg)))
	bd_set = 1;
      else if (cfg->shg == 0)
	vlib_log_warn (bm->log_class,
		       "EVPN: adopted tunnel %U has split-horizon group 0: "
		       "BUM from other VTEPs will be re-flooded to it",
		       format_vnet_sw_if_index_name, vnm, sw_if_index);
    }
  else
    {
      if (bgp_evpn_vxlan_tunnel (1 /* add */, &local, vtep, map->vni,
				 &sw_if_index) != 0 ||
	  sw_if_index == ~0)
	{
	  vlib_log_warn (bm->log_class,
			 "EVPN: failed to create VXLAN tunnel src %U dst %U "
			 "vni %u",
			 format_ip4_address, &local, format_ip4_address, vtep,
			 map->vni);
	  return NULL;
	}
      bgp_evpn_set_flags (sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);
      bd_set = 1;
    }

  if (bd_set)
    {
      /* Split horizon (RFC 8365 / ingress replication): every tunnel in
       * group 1, so BUM received from one VTEP is never flooded to another
       * and nothing transits the overlay. No data-plane learning on
       * tunnels: remote MACs come from BGP only, and a learned one would be
       * advertised as ours. */
      set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, sw_if_index, bd_index,
		       L2_BD_PORT_TYPE_NORMAL, 1 /* shg */, 0 /* xc */);
      l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_LEARN, 0);
    }

  pool_get_zero (bm->evpn_remote_vteps, t);
  t->vni = map->vni;
  t->label = label;
  t->remote_vtep = *vtep;
  t->local_vtep = local;
  t->bd_id = map->bd_id;
  t->bd_index = bd_index;
  t->sw_if_index = sw_if_index;
  t->adopted = adopted;
  t->bd_set_by_bgp = bd_set;
  t->installed = vlib_time_now (vm);

  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (map->vni, 0, vtep, label);
  mhash_set (&bm->evpn_vtep_by_key, &k, t - bm->evpn_remote_vteps, 0);

  /* Read per packet by the ES filter (local bias): under the barrier. */
  vec_validate (bm->evpn_tunnel_by_sw_if_index, sw_if_index);
  bm->evpn_tunnel_by_sw_if_index[sw_if_index] = 1;
  bgp_evpn_es_tunnels_changed ();

  vlib_log_info (bm->log_class,
		 "EVPN: %s %s tunnel %U (sw_if_index %u) src %U dst %U "
		 "vni %u label %u in BD %u",
		 adopted ? "adopted" : "created", label ? "MPLS" : "VXLAN",
		 format_vnet_sw_if_index_name, vnm, sw_if_index, sw_if_index,
		 format_ip4_address, &local, format_ip4_address, vtep, map->vni,
		 label, map->bd_id);
  return t;
}

/* Is the tunnel as we left it? Somebody else may have deleted its interface,
 * or taken it out of the bridge domain. */
static int
bgp_evpn_tunnel_exists (bgp_evpn_remote_vtep_t *t)
{
  vxlan_main_t *vxm = bgp_evpn_vxlan_main ();
  vxlan_tunnel_t *vt;
  u32 i;

  if (t->label)
    return vnet_get_sw_interface_or_null (vnet_get_main (), t->sw_if_index) != 0;
  if (!bgp_evpn_is_vxlan_tunnel (t->sw_if_index))
    return 0;
  i = vxm->tunnel_index_by_sw_if_index[t->sw_if_index];
  if (pool_is_free_index (vxm->tunnels, i))
    return 0;
  vt = pool_elt_at_index (vxm->tunnels, i);
  return vt->sw_if_index == t->sw_if_index && vt->vni == t->vni &&
	 vt->dst.ip4.as_u32 == t->remote_vtep.as_u32 &&
	 vt->src.ip4.as_u32 == t->local_vtep.as_u32;
}

static int
bgp_evpn_tunnel_bridged (bgp_evpn_remote_vtep_t *t)
{
  l2_input_config_t *cfg = bgp_l2_intf_config (t->sw_if_index);

  return l2_input_is_bridge (cfg) && cfg->bd_index == t->bd_index;
}

static void
bgp_evpn_vtep_tunnel_del (bgp_evpn_remote_vtep_t *t)
{
  if (!bgp_evpn_tunnel_exists (t))
    return;
  if (t->label)
    {
      bgp_evpn_mpls_tunnel_del (t->sw_if_index, t->bd_index);
      return;
    }
  if (t->bd_set_by_bgp && bgp_evpn_tunnel_bridged (t))
    set_int_l2_mode (vlib_get_main (), vnet_get_main (), MODE_L3,
		     t->sw_if_index, t->bd_index, L2_BD_PORT_TYPE_NORMAL, 0, 0);
  if (!t->adopted)
    bgp_evpn_vxlan_tunnel (0 /* del */, &t->local_vtep, &t->remote_vtep,
			   t->vni, NULL);
}

/* Remove a tunnel nothing needs any more. Adopted tunnels are only taken out
 * of the bridge domain if BGP put them there, and are never deleted. */
static void
bgp_evpn_vtep_gc (bgp_evpn_remote_vtep_t *t)
{
  bgp_main_t *bm = bgp_get_main ();

  if (t->mac_refs != 0 || t->imet || t->l3_refs != 0)
    return;

  if (t->sw_if_index < vec_len (bm->evpn_tunnel_by_sw_if_index))
    bm->evpn_tunnel_by_sw_if_index[t->sw_if_index] = 0;

  bgp_evpn_vtep_tunnel_del (t);

  vlib_log_info (bm->log_class,
		 "EVPN: %s %s tunnel to %U vni %u label %u (BD %u)",
		 t->adopted ? "released adopted" : "removed",
		 t->label ? "MPLS" : "VXLAN", format_ip4_address,
		 &t->remote_vtep, t->vni, t->label, t->bd_id);

  bgp_evpn_l2_key_t k =
    bgp_evpn_l2_key (t->vni, 0, &t->remote_vtep, t->label);
  mhash_unset (&bm->evpn_vtep_by_key, &k, 0);
  pool_put (bm->evpn_remote_vteps, t);
  bgp_evpn_es_tunnels_changed ();

  /* A tunnel was refused earlier: there is room now, retry everything. */
  if (bm->evpn_tunnels_blocked)
    {
      bm->evpn_tunnels_blocked = 0;
      bgp_evpn_l2_resync_all ();
    }
}

/* --- ARP/ND suppression ----------------------------------------------------
 *
 * With "arp-suppress on" for a VNI, the IP addresses of the Type 2 MAC/IP
 * routes of each remote MAC (from the VTEP the MAC is programmed to) go
 * into the bridge domain's IP to MAC table, and ARP termination is turned on
 * in the bridge domain: VPP then answers ARP requests and IPv6 Neighbor
 * Solicitations for those addresses itself, instead of flooding them to
 * every VTEP. The VPP functions are looked up at run time: VPP 27.02 exports
 * them only with a patch (README, "VPP patches"). */

typedef u32 (*bgp_bd_ip_mac_fn) (u32, ip46_type_t, const ip46_address_t *,
				 const mac_address_t *, u8);
typedef u32 (*bgp_bd_set_flags_fn) (vlib_main_t *, u32, bd_flags_t, u32);
static bgp_bd_ip_mac_fn bgp_bd_ip_mac;
static bgp_bd_set_flags_fn bgp_bd_set_flags;

u8
bgp_evpn_arp_suppress_supported (void)
{
  return bgp_bd_ip_mac && bgp_bd_set_flags;
}

/* want: the addresses the MAC should have in the table (taken over), 0:
 * none */
static void
bgp_evpn_mac_ips_set (bgp_evpn_remote_mac_t *m, bgp_evpn_mac_ip_t *want)
{
  bgp_evpn_mac_ip_t *x, *y;
  mac_address_t mac;

  mac_address_from_bytes (&mac, m->mac);
  vec_foreach (x, m->ips)
    {
      vec_foreach (y, want)
	if (!memcmp (x, y, sizeof (*x)))
	  break;
      if (y == vec_end (want))
	bgp_bd_ip_mac (m->bd_index, x->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		       &x->ip, &mac, 0);
    }
  vec_foreach (y, want)
    {
      vec_foreach (x, m->ips)
	if (!memcmp (x, y, sizeof (*x)))
	  break;
      if (x == vec_end (m->ips))
	bgp_bd_ip_mac (m->bd_index, y->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		       &y->ip, &mac, 1);
    }
  vec_free (m->ips);
  m->ips = want;
}

/* The MAC's addresses in its bridge domain's ARP/ND table, as its routes
 * from the VTEP it is programmed to say (map 0: none) */
static void
bgp_evpn_mac_ips_sync (bgp_evpn_remote_mac_t *m, bgp_vni_bd_map_t *map)
{
  bgp_evpn_mac_ip_t *want = 0;

  if (!bgp_evpn_arp_suppress_supported () || (!m->ips && !map))
    return;
  if (map && map->arp_suppress && !m->on_local_es)
    {
      bgp_evpn_rib_mac_ips (m->vni, m->mac, &m->remote_vtep, &want);
      if (want)
	bgp_bd_set_flags (vlib_get_main (), m->bd_index, L2_ARP_TERM, 1);
    }
  bgp_evpn_mac_ips_set (m, want);
}

/* arp-suppress on|off for a VNI: its programmed MACs follow */
clib_error_t *
bgp_ctl_evpn_arp_suppress (u32 vni, u8 on)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  bgp_evpn_remote_mac_t *m;
  u32 bd_index;

  if (!bgp_evpn_arp_suppress_supported ())
    return clib_error_return (0, "this VPP does not export bd_add_del_ip_mac "
				 "and bd_set_flags (README, \"VPP patches\")");
  bgp_main_thread_lock ();
  if (!(map = bgp_vni_bd_map_find_by_vni (vni)) || map->is_l3vni)
    {
      bgp_main_thread_unlock ();
      return clib_error_return (0, "VNI %u is not configured", vni);
    }
  on = on != 0;
  if (map->arp_suppress != on)
    {
      map->arp_suppress = on;
      pool_foreach (m, bm->evpn_remote_macs)
	if (m->vni == vni)
	  bgp_evpn_mac_ips_sync (m, map);
      /* Off: ARP requests are flooded again */
      bd_index = bd_find_index (&bd_main, map->bd_id);
      if (!on && bd_index != ~0)
	bgp_bd_set_flags (vlib_get_main (), bd_index, L2_ARP_TERM, 0);
    }
  bgp_main_thread_unlock ();
  return 0;
}

static void
bgp_evpn_mac_remove (bgp_evpn_remote_mac_t *m)
{
  bgp_main_t *bm = bgp_get_main ();

  bgp_evpn_mac_ips_sync (m, 0);
  bgp_evpn_remote_vtep_t *t =
    m->on_local_es ? 0 : bgp_evpn_vtep_find (m->vni, &m->remote_vtep, m->label);

  /* Only if the entry is still ours: local learning may have moved the MAC
   * to a local port since (MAC mobility). */
  clib_bihash_kv_8_8_t kv;
  kv.key = l2fib_make_key (m->mac, m->bd_index);
  if (!clib_bihash_search_8_8 (&l2fib_main.mac_table, &kv, &kv) &&
      ((l2fib_entry_result_t) { .raw = kv.value }).fields.sw_if_index ==
	m->sw_if_index)
    l2fib_del_entry (m->mac, m->bd_index, m->sw_if_index);

  vlib_log_debug (bm->log_class, "EVPN: removed MAC %U VNI %u",
		 format_ethernet_address, m->mac, m->vni);

  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (m->vni, m->mac, 0, 0);
  mhash_unset (&bm->evpn_mac_by_key, &k, 0);
  pool_put (bm->evpn_remote_macs, m);

  if (t && t->mac_refs)
    {
      t->mac_refs--;
      bgp_evpn_vtep_gc (t);
    }
}

static u32
bgp_evpn_mac_hash (const u8 *mac)
{
  u32 h = 2166136261u; /* FNV-1a */
  for (int i = 0; i < 6; i++)
    h = (h ^ mac[i]) * 16777619u;
  return h;
}

/* MAC Mobility (RFC 7432 section 15): our MAC on a local port, learned or
 * static, against the best remote path. A remote sticky one wins; then the
 * higher sequence; with the same sequence the lower VTEP (15.1), as remote
 * PEs decide between us. *seq: the sequence we send, *vtep: our VTEP. */
bgp_evpn_local_vs_t
bgp_evpn_l2_local_mac_vs (u32 vni, const u8 *mac, bgp_evpn_rib_entry_t *best,
			  u32 *seq, ip4_address_t *vtep)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, mac, 0, 0);
  uword *p = mhash_get (&bm->evpn_local_mac_by_key, &k);
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (vni);
  bgp_evpn_local_mac_t *lm;

  if (!p)
    return BGP_EVPN_LOCAL_NONE;
  lm = pool_elt_at_index (bm->evpn_local_macs, p[0]);
  *seq = lm->seq;
  vtep->as_u32 = 0;
  if (map)
    bgp_evpn_local_vtep (map, vtep);
  if (!best)
    return BGP_EVPN_LOCAL_ONLY;
  if (best->sticky)
    return BGP_EVPN_LOCAL_LOSES;
  if (lm->seq != best->mobility_seq)
    return lm->seq > best->mobility_seq ? BGP_EVPN_LOCAL_HIGHER_SEQ :
					  BGP_EVPN_LOCAL_LOSES;
  return clib_net_to_host_u32 (vtep->as_u32) <=
	     clib_net_to_host_u32 (best->vtep.as_u32) ?
	   BGP_EVPN_LOCAL_LOWER_VTEP :
	   BGP_EVPN_LOCAL_LOSES;
}

/* The L2 FIB entry of (bd_index, mac) is static and not ours (not m's): the
 * operator made it, and we never replace it */
static int
bgp_evpn_l2fib_foreign_static (u32 bd_index, const u8 *mac,
			       bgp_evpn_remote_mac_t *m)
{
  clib_bihash_kv_8_8_t kv;
  l2fib_entry_result_t r;

  if (bd_index == ~0 || !l2fib_main.mac_table_initialized)
    return 0;
  kv.key = l2fib_make_key ((u8 *) mac, bd_index);
  if (clib_bihash_search_8_8 (&l2fib_main.mac_table, &kv, &kv))
    return 0;
  r.raw = kv.value;
  return l2fib_entry_result_is_set_STATIC (&r) &&
	 !l2fib_entry_result_is_set_BVI (&r) &&
	 !(m && m->sw_if_index == r.fields.sw_if_index &&
	   m->bd_index == bd_index);
}

static int bgp_evpn_dup_mac_check (u32 vni, const u8 *mac,
				   bgp_evpn_rib_entry_t *best);

/* Recompute one (vni, mac) from the Adj-RIB-In and apply the difference.
 *
 * The best route (bgp_evpn_rib_best_mac) gives the MAC and its ESI:
 *   ESI zero:             single-homed, use the route's VTEP.
 *   ESI of a local ES in  MAC sync: the CE is attached here too, so program
 *   this bridge domain:   the MAC on the local attachment interface.
 *   other ESI (remote):   aliasing (RFC 7432 8.4): any PE with per-ES and
 *                         per-EVI A-D routes for it can reach the MAC. VPP's
 *                         L2 FIB has one output per MAC, so MACs are spread
 *                         over those PEs by a hash of the MAC (per-MAC, not
 *                         per-flow, load sharing). Single-active ES: the
 *                         advertising PE, or the first remaining one as the
 *                         backup path. Withdrawing a PE's per-ES route moves
 *                         its MACs at once (mass withdraw).
 */
static void
bgp_evpn_recompute_mac (u32 vni, const u8 *mac)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map = bgp_evpn_map_programmable (vni, 0);
  bgp_evpn_rib_entry_t *best;
  bgp_evpn_remote_mac_t *m = bgp_evpn_mac_find (vni, mac);
  bgp_evpn_remote_vtep_t *t = 0;
  ip4_address_t vtep = { 0 };
  u32 sw_if_index = ~0, bd_index = ~0, label = 0, seq;
  u8 local = 0, sticky;

  best = map ? bgp_evpn_rib_best_mac (vni, mac) : 0;

  /* A duplicate MAC (RFC 7432 15.1): the dataplane keeps it where it is */
  if (map && bgp_evpn_dup_mac_check (vni, mac, best))
    return;

  /* MAC mobility (RFC 7432 section 15): the MAC is on a local port and ours
   * wins (bgp_evpn_l2_local_mac_vs), or the operator made it static here.
   * Drop the remote programming but leave the local entry alone. */
  if (bgp_evpn_l2_local_mac_vs (vni, mac, best, &seq, &vtep) >
	BGP_EVPN_LOCAL_LOSES ||
      (map &&
       bgp_evpn_l2fib_foreign_static (bd_find_index (&bd_main, map->bd_id),
				      mac, m)))
    {
      if (m)
	bgp_evpn_mac_remove (m);
      return;
    }
  vtep.as_u32 = 0;
  sticky = best && best->sticky;

  if (best)
    {
      vtep = best->vtep;
      label = bgp_evpn_rib_label (best);
      if (!bgp_evpn_esi_is_zero (best->esi))
	{
	  bgp_evpn_es_t *es = bgp_evpn_es_find_attachment (
	    best->esi, bd_find_index (&bd_main, map->bd_id));
	  if (es)
	    {
	      local = 1;
	      sw_if_index = es->sw_if_index;
	      bd_index = es->bd_index;
	    }
	  else
	    {
	      bgp_evpn_nh_t *set = 0, *x, *use = 0;
	      u8 single_active = 0, in = 0;
	      int n = bgp_evpn_rib_es_vteps (best->esi, vni, &set, &single_active);
	      if (n > 0)
		{
		  vec_foreach (x, set)
		    in |= x->addr.as_u32 == best->vtep.as_u32;
		  if (!single_active)
		    use = set + bgp_evpn_mac_hash (mac) % n;
		  else if (!in)
		    use = set;
		  /* The best route's own PE: its Type 2 label */
		  if (use && use->addr.as_u32 != best->vtep.as_u32)
		    {
		      vtep = use->addr;
		      label = use->label;
		    }
		}
	      vlib_log_debug (bm->log_class,
			      "EVPN: MAC %U vni %u ESI %U: %d PE(s)%s, using %U",
			      format_ethernet_address, mac, vni, format_bgp_esi,
			      best->esi, n, single_active ? " single-active" : "",
			      format_ip4_address, &vtep);
	      vec_free (set);
	    }
	}
      if (!local && (t = bgp_evpn_vtep_get_or_create (map, &vtep, label)))
	{
	  sw_if_index = t->sw_if_index;
	  bd_index = t->bd_index;
	}
    }

  if (sw_if_index == ~0)
    {
      if (m)
	bgp_evpn_mac_remove (m);
      return;
    }

  if (m && m->sw_if_index == sw_if_index && m->bd_index == bd_index &&
      m->sticky == sticky)
    {
      bgp_evpn_mac_ips_sync (m, map); /* its MAC/IP routes may have changed */
      return; /* already programmed as wanted */
    }

  /* No-age but not static: it never ages out, and local learning can still
   * move it to a local port when the host moves here (VPP never re-learns a
   * static MAC). The scanner then advertises it with a higher MAC Mobility
   * sequence. A sticky (static) route is programmed static: the MAC does not
   * move (RFC 7432 15.2). */
  l2fib_entry_result_flags_t flags =
    L2FIB_ENTRY_RESULT_FLAG_AGE_NOT |
    (sticky ? L2FIB_ENTRY_RESULT_FLAG_STATIC : 0);
  if (m)
    {
      /* Move: re-point the entry, then release what it used before. */
      u8 old_local = m->on_local_es;
      ip4_address_t old_vtep = m->remote_vtep;
      u32 old_label = m->label;
      bgp_evpn_mac_ips_sync (m, 0); /* out of the old place's table */
      if (m->bd_index != bd_index)
	l2fib_del_entry (m->mac, m->bd_index, m->sw_if_index);
      l2fib_add_entry ((u8 *) mac, bd_index, sw_if_index, flags);
      m->sticky = sticky;
      m->remote_vtep = local ? (ip4_address_t){ 0 } : vtep;
      m->label = local ? 0 : label;
      m->bd_index = bd_index;
      m->sw_if_index = sw_if_index;
      m->on_local_es = local;
      m->installed = vlib_time_now (vlib_get_main ());
      if (t)
	t->mac_refs++;
      bgp_evpn_mac_ips_sync (m, map);
      if (!old_local)
	{
	  bgp_evpn_remote_vtep_t *old = bgp_evpn_vtep_find (vni, &old_vtep, old_label);
	  if (old && old->mac_refs)
	    {
	      old->mac_refs--;
	      bgp_evpn_vtep_gc (old);
	    }
	}
      vlib_log_debug (bm->log_class, "EVPN: moved MAC %U VNI %u -> %U%s",
		     format_ethernet_address, mac, vni, format_ip4_address,
		     &vtep, local ? " (local ES)" : "");
      return;
    }

  l2fib_add_entry ((u8 *) mac, bd_index, sw_if_index, flags);

  pool_get_zero (bm->evpn_remote_macs, m);
  m->sticky = sticky;
  m->vni = vni;
  clib_memcpy (m->mac, mac, 6);
  m->remote_vtep = local ? (ip4_address_t){ 0 } : vtep;
  m->label = local ? 0 : label;
  m->bd_index = bd_index;
  m->sw_if_index = sw_if_index;
  m->on_local_es = local;
  m->installed = vlib_time_now (vlib_get_main ());
  if (t)
    t->mac_refs++;

  bgp_evpn_l2_key_t k = bgp_evpn_l2_key (vni, mac, 0, 0);
  mhash_set (&bm->evpn_mac_by_key, &k, m - bm->evpn_remote_macs, 0);
  bgp_evpn_mac_ips_sync (m, map);

  vlib_log_debug (bm->log_class, "EVPN: installed MAC %U VNI %u -> %U%s",
		 format_ethernet_address, mac, vni, format_ip4_address, &vtep,
		 local ? " (local ES)" : "");
}

/* --- Type 5 (IP prefix) programming, symmetric IRB ------------------------
 *
 * For each remote VTEP that advertises a prefix in an L3VNI: a VXLAN tunnel
 * in the L3VNI's bridge domain, a static L2 FIB entry for the VTEP's router
 * MAC on that tunnel, and a static neighbor (VTEP IP -> router MAC) on the
 * BVI without a host route. The prefix then gets one FIB path per VTEP via
 * the BVI in the BVI's VRF (ECMP across VTEPs).
 *
 * With MPLS: one labelled path per PE, recursive in the main table.
 *
 * With a gateway IP and no router MAC (RFC 9136 4.1): one path to the gateway,
 * recursive in the VRF: through the subnet of a BVI, where the gateway's Type 2
 * route says which tunnel, or its host route. */

/* The next hop of a route's prefix */
static bgp_evpn_nh_t
bgp_evpn_nh_of (bgp_evpn_rib_entry_t *e)
{
  bgp_evpn_nh_t nh = {};
  ip46_address_t *gw = bgp_evpn_rib_gateway (e);
  if (gw)
    nh.gw = *gw; /* the same path, whoever announces it */
  else
    {
      nh.addr = e->vtep;
      nh.label = bgp_evpn_rib_label (e);
    }
  return nh;
}

static int
bgp_evpn_nh_equal (bgp_evpn_nh_t *a, bgp_evpn_nh_t *b)
{
  return a->addr.as_u32 == b->addr.as_u32 && a->label == b->label &&
	 ip46_address_is_equal (&a->gw, &b->gw);
}

static bgp_evpn_remote_prefix_t *
bgp_evpn_prefix_find (u32 vni, const u8 *prefix, u8 ip_len, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_l2_key_t k = bgp_evpn_l2_prefix_key (vni, prefix, ip_len, len);
  uword *p = mhash_get (&bm->evpn_prefix_by_key, &k);
  return p ? pool_elt_at_index (bm->evpn_remote_prefixes, p[0]) : 0;
}

static void
bgp_evpn_l3_neighbor (bgp_evpn_remote_vtep_t *t, u32 bvi, int is_add)
{
  /* Zeroed: ip_address_set () writes only the 4 IPv4 bytes, and the
   * neighbor DB key compares the whole address. With stack garbage in the
   * rest, the adjacency for the VTEP never found this neighbor and stayed
   * incomplete (Type 5 traffic went out as ARP, not to the router MAC). */
  ip_address_t ip = {};
  mac_address_t mac;

  ip_address_set (&ip, &t->remote_vtep, AF_IP4);
  if (is_add)
    {
      mac_address_from_bytes (&mac, t->rmac);
      ip_neighbor_add (&ip, &mac, bvi,
		       IP_NEIGHBOR_FLAG_STATIC | IP_NEIGHBOR_FLAG_NO_FIB_ENTRY,
		       NULL);
    }
  else
    ip_neighbor_del (&ip, bvi);
}

/* Take a Type 5 reference on a tunnel; (re)program its router MAC. */
static void
bgp_evpn_l3_ref (bgp_evpn_remote_vtep_t *t, u32 bvi, const u8 *rmac)
{
  if (t->l3_refs == 0 || memcmp (t->rmac, rmac, 6))
    {
      if (t->l3_refs)
	l2fib_del_entry (t->rmac, t->bd_index, t->sw_if_index);
      clib_memcpy (t->rmac, rmac, 6);
      l2fib_add_entry (t->rmac, t->bd_index, t->sw_if_index,
		       L2FIB_ENTRY_RESULT_FLAG_STATIC |
			 L2FIB_ENTRY_RESULT_FLAG_AGE_NOT);
      bgp_evpn_l3_neighbor (t, bvi, 1);
    }
  t->l3_refs++;
}

static void
bgp_evpn_l3_unref (bgp_evpn_remote_vtep_t *t, u32 bvi)
{
  if (!t->l3_refs || --t->l3_refs)
    return;
  bgp_evpn_l3_neighbor (t, bvi, 0);
  l2fib_del_entry (t->rmac, t->bd_index, t->sw_if_index);
  bgp_evpn_vtep_gc (t);
}

static void
bgp_evpn_prefix_fib (bgp_evpn_remote_prefix_t *p, bgp_evpn_nh_t *nh,
		     int is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  /* An IPv6 prefix too has an IPv4 next hop: the VTEP, whose neighbor
   * entry on the BVI gives the router MAC for both families. */
  fib_prefix_t pfx = {
    .fp_proto = p->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
    .fp_len = p->prefix_len,
    .fp_addr = p->prefix,
  };
  fib_route_path_t *paths = 0, path = {
    .frp_proto = DPO_PROTO_IP4,
    .frp_addr.ip4 = nh->addr,
    .frp_sw_if_index = p->mpls ? ~0 : p->bvi_sw_if_index,
    .frp_fib_index = p->mpls ? 0 : ~0,
    .frp_weight = 1,
  };

  if (!ip46_address_is_zero (&nh->gw))
    {
      path.frp_proto = p->is_ip6 ? DPO_PROTO_IP6 : DPO_PROTO_IP4;
      path.frp_addr = nh->gw;
      path.frp_sw_if_index = ~0;
      path.frp_fib_index = p->fib_index;
    }
  if (p->mpls)
    path.frp_label_stack = bgp_evpn_mpls_label_stack (nh->label);
  vec_add1 (paths, path);
  if (is_add) /* takes the label stack */
    fib_table_entry_path_add2 (p->fib_index, &pfx, bm->evpn_fib_source,
			       FIB_ENTRY_FLAG_NONE, paths);
  else
    {
      fib_table_entry_path_remove2 (p->fib_index, &pfx, bm->evpn_fib_source,
				    paths);
      vec_free (paths[0].frp_label_stack);
    }
  vec_free (paths);
}

static void
bgp_evpn_prefix_remove (bgp_evpn_remote_prefix_t *p)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_nh_t *nh;

  vec_foreach (nh, p->nhs)
    {
      bgp_evpn_prefix_fib (p, nh, 0);
      bgp_evpn_remote_vtep_t *t =
	p->mpls ? 0 : bgp_evpn_vtep_find (p->vni, &nh->addr, 0);
      if (t)
	bgp_evpn_l3_unref (t, p->bvi_sw_if_index);
    }
  vec_free (p->nhs);
  bgp_evpn_l2_key_t k = bgp_evpn_l2_prefix_key (p->vni, BGP_EVPN_PFX_ARGS (p));
  mhash_unset (&bm->evpn_prefix_by_key, &k, 0);
  pool_put (bm->evpn_remote_prefixes, p);
}

/* When BGP put a Type 5 route's path in the FIB, 0: it is not there */
f64
bgp_evpn_l2_prefix_installed (u32 vni, const u8 *prefix, u8 ip_len, u8 len,
			      bgp_evpn_rib_entry_t *e)
{
  bgp_evpn_nh_t want = bgp_evpn_nh_of (e);
  bgp_evpn_remote_prefix_t *p =
    ip_len == 32 || ip_len == 128 ?
      bgp_evpn_prefix_find (vni, prefix, ip_len, len) :
      0;
  bgp_evpn_nh_t *nh;

  if (p)
    vec_foreach (nh, p->nhs)
      if (bgp_evpn_nh_equal (nh, &want))
	return nh->installed;
  return 0;
}

static void
bgp_evpn_recompute_prefix (u32 vni, const u8 *prefix, u8 ip_len, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map = bgp_evpn_map_programmable (vni, 1);
  bgp_evpn_rib_entry_t **paths = 0, **e;
  bgp_evpn_remote_prefix_t *p = bgp_evpn_prefix_find (vni, prefix, ip_len, len);
  u8 is_ip6 = ip_len == 128;
  int i;

  if (map)
    bgp_evpn_rib_prefix_paths (vni, prefix, ip_len, len, &paths);

  /* Drop paths no longer advertised. */
  if (p)
    for (i = vec_len (p->nhs) - 1; i >= 0; i--)
      {
	u8 keep = 0;
	vec_foreach (e, paths)
	  {
	    bgp_evpn_nh_t nh = bgp_evpn_nh_of (*e);
	    keep |= bgp_evpn_nh_equal (&nh, &p->nhs[i]);
	  }
	if (keep)
	  continue;
	bgp_evpn_prefix_fib (p, &p->nhs[i], 0);
	bgp_evpn_remote_vtep_t *t =
	  p->mpls ? 0 : bgp_evpn_vtep_find (vni, &p->nhs[i].addr, 0);
	if (t)
	  bgp_evpn_l3_unref (t, p->bvi_sw_if_index);
	vec_del1 (p->nhs, i);
      }

  if (!p && vec_len (paths))
    {
      u32 fib_index = fib_table_get_index_for_sw_if_index (
	is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, map->bvi_sw_if_index);
      pool_get_zero (bm->evpn_remote_prefixes, p);
      p->vni = vni;
      p->is_ip6 = is_ip6;
      if (is_ip6)
	clib_memcpy (&p->prefix.ip6, prefix, 16);
      else
	ip46_address_set_ip4 (&p->prefix, (ip4_address_t *) prefix);
      p->prefix_len = len;
      p->fib_index = fib_index;
      p->bvi_sw_if_index = map->bvi_sw_if_index;
      p->mpls = map->mpls;
      bgp_evpn_l2_key_t k = bgp_evpn_l2_prefix_key (vni, prefix, ip_len, len);
      mhash_set (&bm->evpn_prefix_by_key, &k, p - bm->evpn_remote_prefixes, 0);
    }

  /* Add new paths; follow router MAC changes on existing ones. */
  vec_foreach (e, paths)
    {
      bgp_evpn_nh_t *nh, new = bgp_evpn_nh_of (*e);
      u8 have = 0;
      new.installed = vlib_time_now (vlib_get_main ());
      vec_foreach (nh, p->nhs)
	have |= bgp_evpn_nh_equal (nh, &new);

      if (p->mpls || bgp_evpn_rib_gateway (*e))
	{
	  if (!have)
	    {
	      bgp_evpn_prefix_fib (p, &new, 1);
	      vec_add1 (p->nhs, new);
	    }
	  continue;
	}

      bgp_evpn_remote_vtep_t *t = bgp_evpn_vtep_find (vni, &new.addr, 0);
      if (have)
	{
	  if (t && memcmp (t->rmac, (*e)->rmac, 6))
	    {
	      /* same reference count, new MAC */
	      t->l3_refs--;
	      bgp_evpn_l3_ref (t, p->bvi_sw_if_index, (*e)->rmac);
	    }
	  continue;
	}
      if (!t && !(t = bgp_evpn_vtep_get_or_create (map, &new.addr, 0)))
	continue;
      bgp_evpn_l3_ref (t, p->bvi_sw_if_index, (*e)->rmac);
      bgp_evpn_prefix_fib (p, &new, 1);
      vec_add1 (p->nhs, new);
    }

  if (p && !vec_len (p->nhs))
    bgp_evpn_prefix_remove (p);
  else if (p)
    vlib_log_debug (bm->log_class, "EVPN: prefix %U/%u L3VNI %u via %u next hop(s)",
		   format_ip46_address, &p->prefix,
		   is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, len, vni,
		   vec_len (p->nhs));
  vec_free (paths);
}

/* Recompute the flood membership of one (vni, vtep, label). */
static void
bgp_evpn_recompute_imet (u32 vni, ip4_address_t *vtep, u32 label)
{
  bgp_vni_bd_map_t *map = bgp_evpn_map_programmable (vni, 0);
  u8 want = map && bgp_evpn_rib_want_imet (vni, vtep, label);
  bgp_evpn_remote_vtep_t *t = bgp_evpn_vtep_find (vni, vtep, label);

  if (want)
    {
      if (!t)
	t = bgp_evpn_vtep_get_or_create (map, vtep, label);
      if (t && !t->imet)
	{
	  t->imet = 1;
	  t->flood_since = vlib_time_now (vlib_get_main ());
	}
      if (t && label)
	bgp_evpn_mpls_tunnel_flood (t->sw_if_index, t->bd_index, 1);
    }
  else if (t && t->imet)
    {
      t->imet = 0;
      if (label)
	bgp_evpn_mpls_tunnel_flood (t->sw_if_index, t->bd_index, 0);
      bgp_evpn_vtep_gc (t);
    }
}

/* Remove every MAC programmed on a tunnel, then the tunnel. */
static void
bgp_evpn_vtep_remove_all (bgp_evpn_remote_vtep_t *t)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_remote_mac_t *m;
  u32 *v = 0, *i;
  u32 vni = t->vni, label = t->label;
  ip4_address_t vtep = t->remote_vtep;

  pool_foreach (m, bm->evpn_remote_macs)
    {
      if (m->vni == vni && m->remote_vtep.as_u32 == vtep.as_u32 &&
	  m->label == label)
	vec_add1 (v, m - bm->evpn_remote_macs);
    }
  /* Type 5 prefixes using this VTEP go too. */
  bgp_evpn_remote_prefix_t *p;
  u32 *pv = 0;
  pool_foreach (p, bm->evpn_remote_prefixes)
    {
      bgp_evpn_nh_t *nh;
      vec_foreach (nh, p->nhs)
	if (p->vni == vni && !p->mpls && nh->addr.as_u32 == vtep.as_u32)
	  {
	    vec_add1 (pv, p - bm->evpn_remote_prefixes);
	    break;
	  }
    }
  vec_foreach (i, pv)
    bgp_evpn_prefix_remove (pool_elt_at_index (bm->evpn_remote_prefixes, *i));
  vec_free (pv);
  t = bgp_evpn_vtep_find (vni, &vtep, label);
  if (!t)
    {
      vec_free (v); /* the prefixes took the tunnel and its MACs with them */
      return;
    }

  /* Each removal may garbage-collect the tunnel: clear the IMET pin first
   * and look the tunnel up again afterwards. */
  t->imet = 0;
  vec_foreach (i, v)
    bgp_evpn_mac_remove (pool_elt_at_index (bm->evpn_remote_macs, *i));
  vec_free (v);

  t = bgp_evpn_vtep_find (vni, &vtep, label);
  if (t)
    {
      t->mac_refs = 0;
      t->l3_refs = 0;
      bgp_evpn_vtep_gc (t);
    }
}

/* Config changed: drop programming that no longer matches the VNI maps, then
 * mark every key (stored routes and programmed state) for recompute. */
static void
bgp_evpn_resync_all (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_remote_mac_t *m;
  u32 *stale = 0, *i;
  bgp_evpn_remote_prefix_t *p;

  bgp_evpn_bd_sync ();
  bgp_evpn_rib_resolve_all ();

  /* Type 5 prefixes whose L3VNI map or BVI/VRF changed. */
  pool_foreach (p, bm->evpn_remote_prefixes)
    {
      bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);
      if (!map || !map->is_l3vni || map->mpls != p->mpls ||
	  map->bvi_sw_if_index != p->bvi_sw_if_index ||
	  bgp_evpn_bvi_fib_index (map, p->is_ip6) != p->fib_index)
	vec_add1 (stale, p - bm->evpn_remote_prefixes);
    }
  vec_foreach (i, stale)
    bgp_evpn_prefix_remove (pool_elt_at_index (bm->evpn_remote_prefixes, *i));
  vec_reset_length (stale);

  pool_foreach (t, bm->evpn_remote_vteps)
    {
      bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (t->vni);
      ip4_address_t local = { 0 };
      if (map)
	bgp_evpn_local_vtep (map, &local);
      if (!map || !bgp_evpn_tunnel_exists (t) || !bgp_evpn_tunnel_bridged (t) ||
	  map->mpls != (t->label != 0) ||
	  bd_find_index (&bd_main, map->bd_id) != t->bd_index ||
	  local.as_u32 != t->local_vtep.as_u32)
	vec_add1 (stale, t - bm->evpn_remote_vteps);
    }
  vec_foreach (i, stale)
    {
      if (!pool_is_free_index (bm->evpn_remote_vteps, *i))
	bgp_evpn_vtep_remove_all (pool_elt_at_index (bm->evpn_remote_vteps, *i));
    }
  vec_free (stale);

  bgp_evpn_mpls_rx_sync ();

  bgp_evpn_rib_mark_all_dirty ();
  pool_foreach (m, bm->evpn_remote_macs)
    bgp_evpn_l2_mark_mac (m->vni, m->mac);
  pool_foreach (t, bm->evpn_remote_vteps)
    {
      if (t->imet)
	bgp_evpn_l2_mark_imet (t->vni, &t->remote_vtep, t->label);
    }
  pool_foreach (p, bm->evpn_remote_prefixes)
    bgp_evpn_l2_mark_prefix (p->vni, BGP_EVPN_PFX_ARGS (p));
}

/* ---- bridge domains that come and go --------------------------------------- */

/* Our routes of a VNI */
static void
bgp_evpn_vni_routes_send (u32 vni, u8 withdraw)
{
  bgp_evpn_route_t *r;

  vec_foreach (r, bgp_get_main ()->evpn_route_pool)
    if (bgp_evpn_route_vni (r) == vni)
      bgp_evpn_send_all (r, withdraw);
}

/* The VRF of an L3VNI: the table of its BVI. ~0: the interface is gone */
u32
bgp_evpn_bvi_fib_index (bgp_vni_bd_map_t *map, u8 is_ip6)
{
  if (!vnet_get_sw_interface_or_null (vnet_get_main (), map->bvi_sw_if_index))
    return ~0;
  return fib_table_get_index_for_sw_if_index (
    is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, map->bvi_sw_if_index);
}

/* Our Type 5 routes carry the MAC address of the BVI */
static void
bgp_evpn_l3vni_rmac_sync (bgp_vni_bd_map_t *map)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, map->bvi_sw_if_index);
  bgp_evpn_route_t *r;

  if (vec_len (hi->hw_address) < 6)
    return;
  vec_foreach (r, bgp_get_main ()->evpn_route_pool)
    if (r->route_type == BGP_EVPN_IP_PREFIX && r->prefix.vni == map->vni &&
	memcmp (r->prefix.rmac, hi->hw_address, 6))
      {
	clib_memcpy (r->prefix.rmac, hi->hw_address, 6);
	bgp_evpn_send_all (r, 0);
      }
}

/* Look at the bridge domain of every VNI: withdraw our routes if it is gone,
 * announce them if it is back (bgp_send_evpn_update_announce sends none for a
 * VNI without one). Returns 1 if something changed and the programming must be
 * recomputed. Workers stopped. */
int
bgp_evpn_bd_sync (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  int changed = 0;

  vec_foreach (map, bm->vni_bd_maps)
    {
      u32 bd_index = bd_find_index (&bd_main, map->bd_id);
      u32 fib_index = ~0;
      u8 absent;

      changed |= bd_index != map->bd_index;
      map->bd_index = bd_index;

      /* The BVI was deleted and another one is in the bridge domain now */
      if (map->is_l3vni && bd_index != ~0)
	{
	  l2_bridge_domain_t *bd = l2input_bd_config (bd_index);
	  if (bd_is_valid (bd) && bd->bvi_sw_if_index != ~0 &&
	      bd->bvi_sw_if_index != map->bvi_sw_if_index)
	    {
	      map->bvi_sw_if_index = bd->bvi_sw_if_index;
	      vlib_log_notice (bm->log_class,
			       "EVPN: L3VNI %u: the BVI of bridge-domain %u is "
			       "now %U",
			       map->vni, map->bd_id, format_vnet_sw_if_index_name,
			       vnet_get_main (), map->bvi_sw_if_index);
	      changed = 1;
	    }
	}
      if (map->is_l3vni && (fib_index = bgp_evpn_bvi_fib_index (map, 0)) != ~0)
	bgp_evpn_l3vni_rmac_sync (map);
      changed |= fib_index != map->bvi_fib_index;
      map->bvi_fib_index = fib_index;
      if (map->is_l3vni)
	{
	  u32 fib6 = bgp_evpn_bvi_fib_index (map, 1);
	  changed |= fib6 != map->bvi_fib_index6;
	  map->bvi_fib_index6 = fib6;
	}

      /* An L3VNI with MPLS uses the VRF only */
      absent = map->is_l3vni ? fib_index == ~0 || (bd_index == ~0 && !map->mpls) :
			       bd_index == ~0;
      if (absent == map->bd_absent)
	continue;
      vlib_log_notice (bm->log_class, "EVPN: VNI %u: bridge-domain %u%s %s",
		       map->vni, map->bd_id, map->is_l3vni ? " or its BVI" : "",
		       !absent ? "exists again: our routes are announced" :
				 "does not exist: our routes are withdrawn, "
				 "received ones stay stored");
      if (absent)
	bgp_evpn_vni_routes_send (map->vni, 1);
      map->bd_absent = absent;
      if (!absent)
	bgp_evpn_vni_routes_send (map->vni, 0);
      changed = 1;
    }
  return changed;
}

/* A bridge domain is about to be deleted: if only our tunnels are left in it,
 * take them out so that it can be. Otherwise VPP refuses to delete it, and
 * nothing may change. */
static void
bgp_evpn_bd_release (u32 bd_index)
{
  bgp_main_t *bm = bgp_get_main ();
  l2_bridge_domain_t *bd = l2input_bd_config (bd_index);
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_remote_mac_t *m;
  bgp_evpn_mpls_rx_t *rx;
  l2_flood_member_t *member;
  uword *ours = 0;
  u32 *v = 0, *i;
  u8 others = 0;

  pool_foreach (t, bm->evpn_remote_vteps)
    if (t->bd_index == bd_index)
      {
	vec_add1 (v, t - bm->evpn_remote_vteps);
	if (t->label || t->bd_set_by_bgp)
	  ours = clib_bitmap_set (ours, t->sw_if_index, 1);
      }
  pool_foreach (rx, bm->evpn_mpls_rx)
    if (!rx->is_l3vni && rx->bd_index == bd_index)
      ours = clib_bitmap_set (ours, rx->sw_if_index, 1);
  vec_foreach (member, bd->members)
    others |= !clib_bitmap_get (ours, member->sw_if_index);
  clib_bitmap_free (ours);

  if (!others)
    {
      bgp_main_thread_lock ();
      vec_foreach (i, v)
	if (!pool_is_free_index (bm->evpn_remote_vteps, *i))
	  bgp_evpn_vtep_remove_all (
	    pool_elt_at_index (bm->evpn_remote_vteps, *i));
      vec_reset_length (v);
      /* MACs on a port of a local Ethernet Segment use no tunnel */
      pool_foreach (m, bm->evpn_remote_macs)
	if (m->bd_index == bd_index)
	  vec_add1 (v, m - bm->evpn_remote_macs);
      vec_foreach (i, v)
	bgp_evpn_mac_remove (pool_elt_at_index (bm->evpn_remote_macs, *i));
      bgp_evpn_mpls_rx_release_bd (bd_index);
      bgp_main_thread_unlock ();
    }
  vec_free (v);
}

/* From VPP: a bridge domain was created, or is about to be deleted. The rest
 * is done by the bgp-evpn-l2 process, when VPP has finished its part. */
static void
bgp_evpn_bd_change (u32 bd_id, u32 bd_index, u8 is_add)
{
  if (!bgp_is_enabled () || !bgp_vni_bd_map_find (bd_id))
    return;
  if (!is_add)
    bgp_evpn_bd_release (bd_index);
  bgp_evpn_l2_resync_all ();
}

/* bgp_init. The function comes with a patch (README, "VPP patches"): without
 * it changes are seen within a second, and VPP refuses to delete a bridge
 * domain with EVPN tunnels until its VNI is removed. */
void
bgp_evpn_bd_init (bgp_main_t *bm)
{
  void (*reg) (void (*) (u32, u32, u8)) =
    dlsym (RTLD_DEFAULT, "bd_register_change_callback");

  if (reg)
    reg (bgp_evpn_bd_change);
  else
    vlib_log_notice (bm->log_class,
		     "VPP has no bridge domain events: a bridge domain with EVPN "
		     "tunnels can only be deleted after its VNI is removed");
  bgp_bd_ip_mac = dlsym (RTLD_DEFAULT, "bd_add_del_ip_mac");
  bgp_bd_set_flags = dlsym (RTLD_DEFAULT, "bd_set_flags");
  if (!bgp_evpn_arp_suppress_supported ())
    vlib_log_notice (bm->log_class,
		     "VPP does not export bd_add_del_ip_mac and bd_set_flags: "
		     "no ARP/ND suppression");
}

/* bgp disable: remove everything BGP programmed. Main thread. */
void
bgp_evpn_l2_flush_all (void)
{
  bgp_main_t *bm = bgp_get_main ();
  vlib_main_t *vm = vlib_get_main ();
  bgp_evpn_remote_mac_t *m;
  bgp_evpn_remote_vtep_t *t;

  vlib_worker_thread_barrier_sync (vm);
  {
    bgp_evpn_remote_prefix_t *p;
    u32 *pv = 0, *i;
    pool_foreach (p, bm->evpn_remote_prefixes)
      vec_add1 (pv, p - bm->evpn_remote_prefixes);
    vec_foreach (i, pv)
      bgp_evpn_prefix_remove (pool_elt_at_index (bm->evpn_remote_prefixes, *i));
    vec_free (pv);
  }
  pool_foreach (m, bm->evpn_remote_macs)
    {
      l2fib_del_entry (m->mac, m->bd_index, m->sw_if_index);
      bgp_evpn_mac_ips_sync (m, 0);
    }
  pool_foreach (t, bm->evpn_remote_vteps)
    bgp_evpn_vtep_tunnel_del (t);
  bgp_evpn_mpls_rx_flush ();
  vlib_worker_thread_barrier_release (vm);

  pool_free (bm->evpn_remote_macs);
  pool_free (bm->evpn_remote_vteps);
  pool_free (bm->evpn_remote_prefixes);
  vec_free (bm->evpn_tunnel_by_sw_if_index);
  bgp_mhash_free (&bm->evpn_prefix_by_key);
  mhash_init (&bm->evpn_prefix_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  bgp_mhash_free (&bm->evpn_mac_by_key);
  bgp_mhash_free (&bm->evpn_vtep_by_key);
  mhash_init (&bm->evpn_vtep_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  mhash_init (&bm->evpn_mac_by_key, sizeof (uword), sizeof (bgp_evpn_l2_key_t));

  clib_spinlock_lock (&bm->evpn_l2_lock);
  vec_free (bm->evpn_l2_ops);
  clib_spinlock_unlock (&bm->evpn_l2_lock);

  /* Local MACs are learned again after re-enable. */
  for (int i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    if (bm->evpn_route_pool[i].route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT &&
	bm->evpn_route_pool[i].mac_ip.learned)
      vec_del1 (bm->evpn_route_pool, i);
  pool_free (bm->evpn_local_macs);
  bgp_mhash_free (&bm->evpn_local_mac_by_key);
  mhash_init (&bm->evpn_local_mac_by_key, sizeof (uword),
	      sizeof (bgp_evpn_l2_key_t));
}

u8 *
format_bgp_evpn_l2_state (u8 *s, va_list *args)
{
  bgp_evpn_route_filter_t *f = va_arg (*args, bgp_evpn_route_filter_t *);
  bgp_main_t *bm = bgp_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_remote_mac_t *m;
  u8 *b = 0; /* a section's lines: counted before its heading is written */
  u32 n = 0;

  pool_foreach (t, bm->evpn_remote_vteps)
    {
      if (!bgp_evpn_filter_vni_matches (f, t->vni))
	continue;
      n++;
      b = format (b, "  vni %u vtep %U src %U BD %u %U macs %u l3 %u%s%s",
		  t->vni, format_ip4_address, &t->remote_vtep, format_ip4_address,
		  &t->local_vtep, t->bd_id, format_vnet_sw_if_index_name, vnm,
		  t->sw_if_index, t->mac_refs, t->l3_refs,
		  t->imet ? " flood" : "", t->adopted ? " adopted" : "");
      if (t->label)
	b = format (b, " mpls label %u%s", t->label,
		    bgp_evpn_mpls_tunnel_no_lsp (t->sw_if_index) ? " no LSP" : "");
      b = format (b, " installed for %U\n", format_bgp_since, t->installed);
    }
  s = format (s, "Tunnels (%u):\n%v", n, b);
  vec_reset_length (b);
  n = 0;
  pool_foreach (m, bm->evpn_remote_macs)
    {
      if (!bgp_evpn_filter_vni_matches (f, m->vni))
	continue;
      n++;
      if (m->on_local_es)
	b = format (b, "  vni %u mac %U local ES %U", m->vni,
		    format_ethernet_address, m->mac,
		    format_vnet_sw_if_index_name, vnm, m->sw_if_index);
      else
	{
	  b = format (b, "  vni %u mac %U vtep %U", m->vni,
		      format_ethernet_address, m->mac, format_ip4_address,
		      &m->remote_vtep);
	  if (m->label)
	    b = format (b, " mpls label %u", m->label);
	}
      if (vec_len (m->ips))
	{
	  bgp_evpn_mac_ip_t *x;
	  b = format (b, " arp/nd");
	  vec_foreach (x, m->ips)
	    b = format (b, " %U", format_ip46_address, &x->ip,
			x->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4);
	}
      b = format (b, " installed for %U\n", format_bgp_since, m->installed);
    }
  s = format (s, "\nMACs (%u):\n%v", n, b);
  vec_reset_length (b);
  n = 0;
  bgp_evpn_remote_prefix_t *p;
  pool_foreach (p, bm->evpn_remote_prefixes)
    {
      bgp_evpn_nh_t *nh;
      f64 since = 0;
      if (!bgp_evpn_filter_vni_matches (f, p->vni))
	continue;
      n++;
      b = format (b, "  l3vni %u %U/%u fib %u via", p->vni,
		  format_ip46_address, &p->prefix,
		  p->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, p->prefix_len,
		  p->fib_index);
      vec_foreach (nh, p->nhs)
	{
	  if (ip46_address_is_zero (&nh->gw))
	    b = format (b, " %U", format_ip4_address, &nh->addr);
	  else
	    b = format (b, " gateway %U", format_ip46_address, &nh->gw,
			p->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4);
	  if (nh->label)
	    b = format (b, " mpls label %u", nh->label);
	  since = since ? clib_min (since, nh->installed) : nh->installed;
	}
      b = format (b, "%s installed for %U\n",
		  bgp_evpn_mpls_prefix_no_lsp (p) ? " no LSP" : "",
		  format_bgp_since, since);
    }
  s = format (s, "\nPrefixes (%u):\n%v", n, b);
  vec_reset_length (b);
  n = 0;
  vec_free (b);
  return format (s, "%U", format_bgp_evpn_mpls_rx, f);
}

/* Main-thread process node: drains the dirty keys, recomputes each once, and
 * applies the changes under the worker barrier. */
static uword
bgp_evpn_l2_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  mhash_t seen = { 0 }; /* mhash_init frees what the struct holds first */

  mhash_init (&seen, sizeof (uword), sizeof (bgp_evpn_l2_key_t));

  while (1)
    {
      vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, NULL);

      /* Let a burst of UPDATEs accumulate so each key is recomputed once. */
      vlib_process_suspend (vm, 10e-3);

      while (1)
	{
	  bgp_evpn_l2_op_t *batch, *o;
	  u8 resync = 0;

	  clib_spinlock_lock (&bm->evpn_l2_lock);
	  batch = bm->evpn_l2_ops;
	  bm->evpn_l2_ops = NULL;
	  clib_spinlock_unlock (&bm->evpn_l2_lock);

	  if (!batch)
	    break;

	  vec_foreach (o, batch)
	    resync |= o->op == BGP_EVPN_L2_OP_RESYNC_ALL;

	  vlib_worker_thread_barrier_sync (vm);

	  if (resync)
	    {
	      /* Re-marks every key; those are handled on the next pass. */
	      bgp_evpn_resync_all ();
	    }
	  else
	    {
	      u8 *esis = 0; /* 10 bytes per ESI handled in this batch */
	      vec_foreach (o, batch)
		{
		  if (o->op == BGP_EVPN_L2_OP_ESI)
		    {
		      u32 j, dup = 0;
		      for (j = 0; j < vec_len (esis); j += 10)
			dup |= !memcmp (esis + j, o->esi, 10);
		      if (dup)
			continue;
		      vec_add (esis, o->esi, 10);
		      /* MACs on the ES may change VTEP (queued for the next
		       * pass); a local ES re-runs DF election. */
		      bgp_evpn_rib_mark_esi_macs (o->esi);
		      bgp_evpn_es_update (o->esi);
		      continue;
		    }

		  if (mhash_get (&seen, &o->key))
		    continue;
		  mhash_set (&seen, &o->key, 1, 0);

		  switch (o->key.kind)
		    {
		    case BGP_EVPN_KEY_MAC:
		      bgp_evpn_recompute_mac (o->key.vni, o->key.mac);
		      break;
		    case BGP_EVPN_KEY_VTEP:
		      bgp_evpn_recompute_imet (o->key.vni, &o->key.vtep,
					       o->key.label);
		      break;
		    case BGP_EVPN_KEY_PREFIX:
		      bgp_evpn_recompute_prefix (
			o->key.vni, o->key.pfx.addr,
			o->key.pfx.is_ip6 ? 128 : 32, o->key.pfx.len);
		      break;
		    }
		}
	      vec_free (esis);
	      bgp_mhash_free (&seen);
	      mhash_init (&seen, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
	    }

	  vlib_worker_thread_barrier_release (vm);
	  vec_free (batch);
	}
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_evpn_l2_node) = {
  .function = bgp_evpn_l2_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-evpn-l2",
  /* Creating a VXLAN tunnel interface and editing the L2 forwarding graph is a
   * deep call chain; the default 32KB process stack overflows (esp. in debug
   * builds), so request 256KB. */
  .process_log2_n_stack_bytes = 18,
};

BGP_CLI (bgp_show_evpn_dataplane_command, "show bgp l2vpn evpn dataplane",
	 "show bgp l2vpn evpn dataplane [summary | [vni <vni>] "
	 "[bridge-domain <bd-id>]]")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_filter_t filter = { 0 };
  u32 bd_id;

  /* summary: counts only, cheap enough to poll at scale */
  if (unformat (input, "summary"))
    {
      bgp_evpn_remote_vtep_t *t;
      bgp_evpn_remote_mac_t *m;
      u32 flood = 0, adopted = 0, local = 0, pending;

      pool_foreach (t, bm->evpn_remote_vteps)
	{
	  flood += t->imet;
	  adopted += t->adopted;
	}
      pool_foreach (m, bm->evpn_remote_macs)
	local += m->on_local_es;
      clib_spinlock_lock (&bm->evpn_l2_lock);
      pending = vec_len (bm->evpn_l2_ops);
      clib_spinlock_unlock (&bm->evpn_l2_lock);

      vlib_cli_output (vm,
		       "tunnels %lu flood %u adopted %u macs %lu local-es-macs %u "
		       "prefixes %lu rib %lu pending %u",
		       pool_elts (bm->evpn_remote_vteps), flood, adopted,
		       pool_elts (bm->evpn_remote_macs), local,
		       pool_elts (bm->evpn_remote_prefixes),
		       bm->evpn_rib.initialized ? pool_elts (bm->evpn_rib.entries) : 0,
		       pending);
      return 0;
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (unformat (input, "bridge-domain %u", &bd_id) ||
	unformat (input, "bd %u", &bd_id))
      bgp_evpn_filter_set_bd (&filter, bd_id);
    else if (!unformat (input, "vni %u", &filter.vni))
      return bgp_show_error (vm, input, 0);
  bgp_evpn_show_filter_bd (vm, &filter);
  vlib_cli_output (vm, "%U", format_bgp_evpn_l2_state, &filter);
  return 0;
}

/* ---------------------------------------------------------------------------
 * Local MAC learning -> Type 2 advertisements
 *
 * Once a second the L2 FIB is walked for the MACs on local ports of bridge
 * domains mapped to a VNI: learned, added, and static ones (l2fib add ...
 * static), which go only to the peers with redistribute static. VXLAN
 * tunnels (any, not only BGP's), BGP's MPLS tunnels, BVIs and
 * the entries BGP programmed itself (a remote MAC on a local ES attachment)
 * are skipped: those MACs are remote or our own.
 *   - a new MAC is advertised: next hop = the VNI's local VTEP (the
 *     tunnels' source address), ESI of the port's Ethernet Segment if any,
 *     and MAC Mobility sequence = best remote sequence + 1 if the MAC was
 *     known elsewhere (RFC 7432 section 15), so remote PEs move it to us;
 *   - a MAC that moved to another local port, or became static or not, is
 *     re-advertised (its ESI may change, and who may have it);
 *   - a static MAC stays in the L2 FIB when a remote path wins (a higher
 *     sequence: the host moved there): ours is withdrawn and the operator's
 *     entry kept. It is announced again when no remote path wins;
 *   - a MAC no longer seen (aged out, or moved back to a tunnel because a
 *     remote PE advertised a higher sequence) is withdrawn.
 * Every change marks the MAC dirty, so the remote programming for it is
 * recomputed (bgp_evpn_recompute_mac lets a newer local MAC win).
 * ------------------------------------------------------------------------- */

static void
bgp_evpn_local_route_fill (bgp_evpn_route_t *route, bgp_vni_bd_map_t *map,
			   const u8 *mac, bgp_evpn_local_mac_t *lm)
{
  u32 sw_if_index = lm->sw_if_index;

  bgp_main_t *bm = bgp_get_main ();

  clib_memset (route, 0, sizeof (*route));
  route->route_type = route->mac_ip.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;
  route->mac_ip.rd_hi = bm->router_id;
  route->mac_ip.rd_lo = bgp_evpn_rd_number (map->vni);
  bgp_evpn_es_t *es = bgp_evpn_es_find_by_sw_if_index (sw_if_index);
  if (es)
    clib_memcpy (route->mac_ip.esi, es->esi, 10);
  clib_memcpy (route->mac_ip.mac_addr, mac, 6);
  route->mac_ip.mac_len = 48;
  route->mac_ip.mpls_label = map->vni;
  route->mac_ip.vni = map->vni;
  /* Remote PEs build their tunnel to this address and our tunnels are
   * sourced from it: the VNI's originator address, not the router-id. */
  bgp_evpn_local_vtep (map, &route->mac_ip.next_hop);
  route->mac_ip.mobility_seq = lm->seq;
  route->mac_ip.static_mac = lm->is_static;
  route->mac_ip.learned = 1;
}

static bgp_evpn_route_t *
bgp_evpn_local_route_find (u32 vni, const u8 *mac, u32 *index)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_t *r;

  vec_foreach (r, bm->evpn_route_pool)
    if (r->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT && r->mac_ip.learned &&
	r->mac_ip.vni == vni && !memcmp (r->mac_ip.mac_addr, mac, 6))
      {
	if (index)
	  *index = r - bm->evpn_route_pool;
	return r;
      }
  return 0;
}

/* A static MAC stays in the L2 FIB whatever remote PEs say: when a remote
 * path wins (the host moved there), withdraw ours; when none wins any more,
 * announce it again, above the remaining remote sequence */
static void
bgp_evpn_static_mac_yield (bgp_vni_bd_map_t *map, const u8 *mac,
			   bgp_evpn_local_mac_t *lm)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_rib_entry_t *best = bgp_evpn_rib_best_mac (map->vni, mac);
  bgp_evpn_route_t *route;
  ip4_address_t vtep;
  u32 seq;
  u8 yield = bgp_evpn_l2_local_mac_vs (map->vni, mac, best, &seq, &vtep) ==
	     BGP_EVPN_LOCAL_LOSES;

  /* Every scan, every static MAC: look for the route (a walk of all of them)
   * only when something changed */
  if (yield == lm->yielded ||
      !(route = bgp_evpn_local_route_find (map->vni, mac, 0)))
    return;
  lm->yielded = yield;
  if (yield)
    {
      vlib_log_info (bm->log_class,
		     "EVPN: static MAC %U VNI %u is at VTEP %U now (sequence "
		     "%u): withdrawing ours, keeping the L2 FIB entry",
		     format_ethernet_address, mac, map->vni, format_ip4_address,
		     &best->vtep, best->mobility_seq);
      bgp_evpn_send_all (route, 1);
      route->mac_ip.yielded = 1;
      return;
    }
  if (best && best->mobility_seq >= lm->seq)
    lm->seq = bgp_evpn_seq_next (best->mobility_seq);
  route->mac_ip.mobility_seq = lm->seq;
  route->mac_ip.yielded = 0;
  vlib_log_info (bm->log_class,
		 "EVPN: static MAC %U VNI %u: announcing it again (sequence %u)",
		 format_ethernet_address, mac, map->vni, lm->seq);
  bgp_evpn_send_all (route, 0);
}

static int
bgp_l2_mac_scan_cb (BVT (clib_bihash_kv) * kvp, void *arg)
{
  bgp_main_t *bm = bgp_get_main ();
  l2fib_entry_key_t key = { .raw = kvp->key };
  l2fib_entry_result_t result = { .raw = kvp->value };
  u32 sw_if_index = result.fields.sw_if_index;
  u8 is_static = l2fib_entry_result_is_set_STATIC (&result);

  /* Only MACs on local ports; a BVI's MAC is the router's */
  if (l2fib_entry_result_is_set_BVI (&result))
    return BIHASH_WALK_CONTINUE;
  if (bgp_evpn_is_vxlan_tunnel (sw_if_index) ||
      (sw_if_index < vec_len (bm->evpn_tunnel_by_sw_if_index) &&
       bm->evpn_tunnel_by_sw_if_index[sw_if_index]))
    return BIHASH_WALK_CONTINUE;

  l2_bridge_domain_t *bd_config = l2input_bd_config (key.fields.bd_index);
  if (!bd_config)
    return BIHASH_WALK_CONTINUE;
  /* Flushed (the port left, or the bridge domain was deleted and perhaps
   * created again) but not yet removed by VPP's ager */
  if (!(result.fields.flags & L2FIB_ENTRY_RESULT_FLAG_AGE_NOT) &&
      result.fields.sn !=
	l2_fib_mk_seq_num (bd_config->seq_num,
			   bgp_l2_intf_config (sw_if_index)->seq_num))
    return BIHASH_WALK_CONTINUE;
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_config->bd_id);
  if (!map || map->is_l3vni) /* L3VNI BDs only carry router MACs */
    return BIHASH_WALK_CONTINUE;

  u8 *mac = key.fields.mac;
  /* Programmed by us (a remote MAC on our attachment to its ES) */
  bgp_evpn_remote_mac_t *rm = bgp_evpn_mac_find (map->vni, mac);
  if (rm && rm->sw_if_index == sw_if_index &&
      rm->bd_index == key.fields.bd_index)
    return BIHASH_WALK_CONTINUE;
  bgp_evpn_l2_key_t lk = bgp_evpn_l2_key (map->vni, mac, 0, 0);
  uword *p = mhash_get (&bm->evpn_local_mac_by_key, &lk);
  bgp_evpn_local_mac_t *lm;
  bgp_evpn_route_t *route;

  if (p)
    {
      lm = pool_elt_at_index (bm->evpn_local_macs, p[0]);
      lm->epoch = bm->evpn_scan_epoch;
      if (lm->is_static)
	bgp_evpn_static_mac_yield (map, mac, lm);
      if (lm->sw_if_index == sw_if_index && lm->is_static == is_static)
	return BIHASH_WALK_CONTINUE;
      route = bgp_evpn_local_route_find (map->vni, mac, 0);
      /* Moved between local ports (the ESI may differ), or made static or
       * not (who may have it): withdraw and announce again */
      if (route && !route->mac_ip.yielded)
	bgp_evpn_send_all (route, 1);
      lm->sw_if_index = sw_if_index;
      lm->is_static = is_static;
      if (route)
	{
	  u8 yielded = route->mac_ip.yielded;
	  bgp_evpn_local_route_fill (route, map, mac, lm);
	  route->mac_ip.yielded = yielded;
	  bgp_evpn_send_all (route, 0);
	}
      bgp_evpn_l2_mark_mac (map->vni, mac);
      return BIHASH_WALK_CONTINUE;
    }

  /* New local MAC. If a remote route has it, out-sequence it so remote PEs
   * move the MAC to us. */
  bgp_evpn_rib_entry_t *remote = bgp_evpn_rib_best_mac (map->vni, mac);
  pool_get_zero (bm->evpn_local_macs, lm);
  lm->key = lk;
  lm->epoch = bm->evpn_scan_epoch;
  lm->sw_if_index = sw_if_index;
  lm->is_static = is_static;
  lm->seq = remote ? bgp_evpn_seq_next (remote->mobility_seq) : 0;
  mhash_set (&bm->evpn_local_mac_by_key, &lk, lm - bm->evpn_local_macs, 0);

  vec_add2 (bm->evpn_route_pool, route, 1);
  bgp_evpn_local_route_fill (route, map, mac, lm);
  bgp_evpn_send_all (route, 0);

  vlib_log_debug (bm->log_class,
		 "EVPN: %s MAC %U on %U (BD %u, VNI %u, seq %u)",
		 is_static ? "static" : "learned", format_ethernet_address, mac,
		 format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index,
		 bd_config->bd_id, map->vni, lm->seq);

  /* Our route may now beat the remote one: recompute its programming. */
  bgp_evpn_l2_mark_mac (map->vni, mac);
  return BIHASH_WALK_CONTINUE;
}

static void
bgp_l2_mac_scan (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  l2fib_main_t *fm = &l2fib_main;
  int i;

  if (vec_len (bm->vni_bd_maps) == 0 || !fm->mac_table_initialized)
    return;
  if (!bm->evpn_local_mac_by_key.hash)
    return; /* bgp not enabled yet */

  bm->evpn_scan_epoch++;
  BV (clib_bihash_foreach_key_value_pair) (&fm->mac_table, bgp_l2_mac_scan_cb, vm);

  /* Withdraw local MACs not seen in this walk. */
  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      bgp_evpn_route_t *r = vec_elt_at_index (bm->evpn_route_pool, i);
      if (r->route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT || !r->mac_ip.learned)
	continue;

      bgp_evpn_l2_key_t lk = bgp_evpn_l2_key (r->mac_ip.vni, r->mac_ip.mac_addr, 0, 0);
      uword *p = mhash_get (&bm->evpn_local_mac_by_key, &lk);
      bgp_evpn_local_mac_t *lm =
	p ? pool_elt_at_index (bm->evpn_local_macs, p[0]) : 0;
      if (lm && lm->epoch == bm->evpn_scan_epoch)
	continue;

      vlib_log_debug (bm->log_class, "EVPN: local MAC %U VNI %u gone: withdrawing",
		     format_ethernet_address, r->mac_ip.mac_addr, r->mac_ip.vni);
      bgp_evpn_send_all (r, 1);
      if (lm)
	{
	  mhash_unset (&bm->evpn_local_mac_by_key, &lk, 0);
	  pool_put (bm->evpn_local_macs, lm);
	}
      /* A remote route for it may apply again. */
      bgp_evpn_l2_mark_mac (r->mac_ip.vni, r->mac_ip.mac_addr);
      vec_del1 (bm->evpn_route_pool, i);
    }
}

/* ---------------------------------------------------------------------------
 * Duplicate MAC detection (RFC 7432 section 15.1)
 *
 * Each move raises the MAC's MAC Mobility sequence, ours or a remote PE's.
 * A MAC whose sequence went up more than max-moves (5) times in time (180)
 * seconds is a duplicate: two hosts with one MAC, or a loop. It is frozen:
 * our route for it is withdrawn and not sent, and received routes for it no
 * longer change the dataplane, which keeps it where it is. It stays frozen
 * until "clear bgp l2vpn evpn dup-mac" (or the API) releases it.
 * ------------------------------------------------------------------------- */

static bgp_evpn_dup_mac_t *
bgp_evpn_dup_mac_find (u32 vni, const u8 *mac)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_l2_key_t k;
  uword *p;

  if (!pool_elts (bm->evpn_dup_macs))
    return 0;
  k = bgp_evpn_l2_key (vni, mac, 0, 0);
  p = mhash_get (&bm->evpn_dup_mac_by_key, &k);
  return p ? pool_elt_at_index (bm->evpn_dup_macs, p[0]) : 0;
}

int
bgp_evpn_dup_mac_frozen (u32 vni, const u8 *mac)
{
  bgp_evpn_dup_mac_t *d = bgp_evpn_dup_mac_find (vni, mac);
  return d && d->frozen_at != 0;
}

static void
bgp_evpn_dup_mac_free (bgp_evpn_dup_mac_t *d)
{
  bgp_main_t *bm = bgp_get_main ();
  mhash_unset (&bm->evpn_dup_mac_by_key, &d->key, 0);
  pool_put (bm->evpn_dup_macs, d);
}

/* Count a move when the MAC's sequence goes up. 1: frozen, leave it. */
static int
bgp_evpn_dup_mac_check (u32 vni, const u8 *mac, bgp_evpn_rib_entry_t *best)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_dup_mac_t *d = bgp_evpn_dup_mac_find (vni, mac);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 seq = best ? best->mobility_seq : 0, ours;
  ip4_address_t vtep;
  bgp_evpn_route_t *r;

  if (d && d->frozen_at)
    return 1;
  if (bgp_evpn_l2_local_mac_vs (vni, mac, best, &ours, &vtep) !=
	BGP_EVPN_LOCAL_NONE &&
      ours > seq)
    seq = ours;
  if (bm->evpn_dup_off || !seq || (d && seq <= d->last_seq))
    return 0;
  if (!d)
    {
      pool_get_zero (bm->evpn_dup_macs, d);
      d->key = bgp_evpn_l2_key (vni, mac, 0, 0);
      mhash_set (&bm->evpn_dup_mac_by_key, &d->key, d - bm->evpn_dup_macs, 0);
      d->since = now;
    }
  else if (now - d->since > bm->evpn_dup_time)
    {
      d->since = now;
      d->moves = 0;
    }
  d->last_seq = seq;
  if (++d->moves <= bm->evpn_dup_max_moves)
    return 0;

  d->frozen_at = now;
  bm->evpn_dup_frozen_total++;
  vlib_log_warn (bm->log_class,
		 "EVPN: MAC %U VNI %u moved %u times in %us: a duplicate, "
		 "frozen (RFC 7432 15.1); clear bgp l2vpn evpn dup-mac "
		 "releases it",
		 format_ethernet_address, mac, vni, d->moves,
		 (u32) (now - d->since));
  if ((r = bgp_evpn_local_route_find (vni, mac, 0)))
    bgp_evpn_send_all (r, 1);
  return 1;
}

/* Forget the moves of MACs that are not frozen, once their window is over */
static void
bgp_evpn_dup_mac_gc (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_dup_mac_t *d;
  u32 *old = 0, *i;

  pool_foreach (d, bm->evpn_dup_macs)
    if (!d->frozen_at && now - d->since > bm->evpn_dup_time)
      vec_add1 (old, d - bm->evpn_dup_macs);
  vec_foreach (i, old)
    bgp_evpn_dup_mac_free (pool_elt_at_index (bm->evpn_dup_macs, *i));
  vec_free (old);
}

/* Release duplicate MACs: vni 0 any, mac 0 any. Their routes are applied and
 * ours sent again. Returns how many were frozen. */
u32
bgp_ctl_evpn_dup_mac_clear (u32 vni, const u8 *mac)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_dup_mac_t *d;
  bgp_evpn_l2_key_t *keys = 0, *k;
  u32 n = 0;

  /* Sends UPDATEs: walks the sessions of every worker */
  bgp_main_thread_lock ();
  pool_foreach (d, bm->evpn_dup_macs)
    if ((!vni || d->key.vni == vni) && (!mac || !memcmp (d->key.mac, mac, 6)))
      vec_add1 (keys, d->key);
  vec_foreach (k, keys)
    {
      bgp_evpn_route_t *r;
      d = bgp_evpn_dup_mac_find (k->vni, k->mac);
      u8 was_frozen = d->frozen_at != 0;
      n += was_frozen;
      if (was_frozen)
	vlib_log_notice (bm->log_class, "EVPN: MAC %U VNI %u released",
			 format_ethernet_address, k->mac, k->vni);
      bgp_evpn_dup_mac_free (d);
      /* Only a frozen MAC had its route withdrawn */
      if (was_frozen && (r = bgp_evpn_local_route_find (k->vni, k->mac, 0)))
	bgp_evpn_send_all (r, 0);
      bgp_evpn_l2_mark_mac (k->vni, k->mac);
    }
  vec_free (keys);
  bgp_main_thread_unlock ();
  return n;
}

clib_error_t *
bgp_ctl_evpn_dup_mac (u8 on, u32 max_moves, u32 time)
{
  bgp_main_t *bm = bgp_get_main ();

  if (on && (!max_moves || !time))
    return clib_error_return (0, "max-moves and time must be at least 1");
  bm->evpn_dup_off = !on;
  if (on)
    {
      bm->evpn_dup_max_moves = max_moves;
      bm->evpn_dup_time = time;
    }
  else
    bgp_ctl_evpn_dup_mac_clear (0, 0);
  return 0;
}

static clib_error_t *
bgp_evpn_dup_mac_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 moves = bm->evpn_dup_max_moves, time = bm->evpn_dup_time;
  u8 on = 1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (unformat (input, "max-moves %u", &moves) ||
	unformat (input, "time %u", &time) || unformat (input, "enable"))
      ;
    else if (unformat (input, "disable"))
      on = 0;
    else
      return bgp_cli_unknown (input);
  return bgp_ctl_evpn_dup_mac (on, moves, time);
}

VLIB_CLI_COMMAND (bgp_evpn_dup_mac_command, static) = {
  .path = "bgp l2vpn evpn dup-mac-detection",
  .short_help = "bgp l2vpn evpn dup-mac-detection [max-moves <n>] "
		"[time <seconds>] [enable | disable]  (5 moves in 180 s)",
  .function = bgp_evpn_dup_mac_command_fn,
};

static clib_error_t *
bgp_evpn_dup_mac_clear_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  u8 mac[6];
  u8 have_mac = 0;
  u32 vni = 0, n;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (unformat (input, "vni %u", &vni))
      ;
    else if (unformat (input, "mac %U", unformat_ethernet_address, mac))
      have_mac = 1;
    else if (!unformat (input, "all"))
      return bgp_cli_unknown (input);
  n = bgp_ctl_evpn_dup_mac_clear (vni, have_mac ? mac : 0);
  vlib_cli_output (vm, "%u duplicate MAC(s) released", n);
  return 0;
}

VLIB_CLI_COMMAND (bgp_evpn_dup_mac_clear_command, static) = {
  .path = "clear bgp l2vpn evpn dup-mac",
  .short_help = "clear bgp l2vpn evpn dup-mac [vni <n>] [mac <mac>] [all]",
  .function = bgp_evpn_dup_mac_clear_fn,
};

static clib_error_t *
bgp_evpn_dup_mac_show_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_dup_mac_t *d;
  u32 frozen = 0;

  pool_foreach (d, bm->evpn_dup_macs)
    frozen += d->frozen_at != 0;
  if (bm->evpn_dup_off)
    vlib_cli_output (vm, "Duplicate MAC detection (RFC 7432 15.1): off");
  else
    vlib_cli_output (vm,
		     "Duplicate MAC detection (RFC 7432 15.1): more than %u "
		     "moves in %us freezes a MAC",
		     bm->evpn_dup_max_moves, bm->evpn_dup_time);
  vlib_cli_output (vm, "  Frozen: %u, watched: %lu, frozen since start: %llu",
		   frozen, pool_elts (bm->evpn_dup_macs) - frozen,
		   bm->evpn_dup_frozen_total);
  if (!pool_elts (bm->evpn_dup_macs))
    return 0;
  vlib_cli_output (vm, "\n  %-10s%-20s%-8s%-10s%s", "VNI", "MAC", "Moves",
		   "Sequence", "State");
  pool_foreach (d, bm->evpn_dup_macs)
    vlib_cli_output (vm, "  %-10u%-20U%-8u%-10u%s %U", d->key.vni,
		     format_ethernet_address, d->key.mac, d->moves,
		     d->last_seq, d->frozen_at ? "frozen for" : "watched for",
		     format_bgp_since, d->frozen_at ? d->frozen_at : d->since);
  return 0;
}

VLIB_CLI_COMMAND (bgp_evpn_dup_mac_show_command, static) = {
  .path = "show bgp l2vpn evpn dup-mac",
  .short_help = "show bgp l2vpn evpn dup-mac",
  .function = bgp_evpn_dup_mac_show_fn,
};

/* bgp-process, once a second: follow bridge domains, and tunnels that somebody
 * else changed. Every 5 s: retry what was not possible, and follow a change of
 * a VNI's originator address. */
void
bgp_evpn_l2_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  static f64 last;
  bgp_vni_bd_map_t *map;
  bgp_evpn_remote_vtep_t *t;
  u8 resync = 0;

  resync = bgp_evpn_bd_sync ();
  pool_foreach (t, bm->evpn_remote_vteps)
    resync |= !bgp_evpn_tunnel_exists (t) || !bgp_evpn_tunnel_bridged (t);
  if (now - last < 5.0)
    {
      if (resync)
	bgp_evpn_l2_resync_all ();
      return;
    }
  last = now;

  bgp_evpn_dup_mac_gc (now);
  if (bm->evpn_retry)
    {
      bm->evpn_retry = 0; /* set again if still not possible */
      resync = 1;
    }
  vec_foreach (map, bm->vni_bd_maps)
    {
      ip4_address_t local;
      bgp_evpn_local_vtep (map, &local);
      if (map->last_local_vtep.as_u32 && local.as_u32 != map->last_local_vtep.as_u32)
	{
	  vlib_log_warn (bm->log_class,
			 "EVPN: VNI %u local VTEP changed %U -> %U: rebuilding tunnels",
			 map->vni, format_ip4_address, &map->last_local_vtep,
			 format_ip4_address, &local);
	  resync = 1;
	}
      map->last_local_vtep = local;
    }
  if (resync)
    bgp_evpn_l2_resync_all ();
  bgp_evpn_mpls_tick ();
}

/**
 * @brief Enable L2 MAC event monitoring for BGP EVPN
 *
 * Enables periodic scanning of the L2 FIB to detect new MACs
 * and announce them via BGP EVPN.
 */
clib_error_t *
bgp_l2_mac_enable (void)
{
  vlib_main_t *vm = vlib_get_main ();

  vlib_log_info (bgp_get_main ()->log_class,
                "Enabled L2 MAC learning integration for BGP EVPN");

  /* Initial scan to pick up existing MACs */
  bgp_l2_mac_scan (vm);

  return 0;
}

/**
 * @brief BGP L2 MAC scanner process
 *
 * Periodically scans L2 FIB for new MACs to announce
 */
static uword
bgp_l2_mac_scanner_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
                            vlib_frame_t *f)
{
  f64 scan_interval = 1.0; /* Scan every 1 second */

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, scan_interval);
      vlib_process_get_events (vm, NULL);

      /* Only scan if we have VNI mappings and BGP is enabled */
      if (bgp_is_enabled () && vec_len (bgp_get_main ()->vni_bd_maps) > 0)
        {
          bgp_l2_mac_scan (vm);
        }
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_l2_mac_scanner_process_node) = {
  .function = bgp_l2_mac_scanner_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-l2-mac-scanner",
};
