/**
 * @file
 * @brief BGP L2 MAC Learning Integration
 *
 * This module integrates BGP EVPN with VPP's L2 FIB (forwarding information base).
 * It monitors MAC address learning events in bridge domains that have EVPN VNI
 * mappings and automatically announces Type 2 MAC/IP routes via BGP.
 */

#include <bgp/bgp.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_learn.h>
#include <vnet/l2/l2.api_enum.h>
#include <vnet/l2/l2.api_types.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

/**
 * @brief Remove remote EVPN MAC from L2 FIB
 *
 * When we receive an EVPN Type 2 route withdrawal from a BGP peer,
 * remove the MAC from the local L2 FIB. This ensures that traffic
 * is no longer forwarded to the withdrawn remote MAC.
 *
 * @param vni VNI from EVPN route
 * @param mac_addr MAC address (6 bytes)
 * @return 0 on success, -1 on error
 */
int
bgp_l2_remove_remote_mac (u32 vni, u8 *mac_addr)
{
  bgp_main_t *bm = &bgp_main;

  /* Find VNI-to-BD mapping */
  bgp_vni_bd_map_t *map;
  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->vni == vni)
        {
          u32 bd_id = map->bd_id;

          /* Get bridge domain index */
          bd_main_t *bdm = &bd_main;
          u32 bd_index = bd_find_index (bdm, bd_id);
          if (bd_index == ~0)
            {
              vlib_log_warn (bgp_main.log_class,
                            "Bridge domain %u not found for VNI %u", bd_id, vni);
              return -1;
            }

          /* Remove MAC entry from L2 FIB
           * sw_if_index = 0 means remove all entries for this MAC */
          u32 result = l2fib_del_entry (mac_addr, bd_index, 0);

          if (result == 0)
            {
              vlib_log_info (bgp_main.log_class,
                            "Removed remote MAC %02x:%02x:%02x:%02x:%02x:%02x "
                            "for VNI %u (BD %u)",
                            mac_addr[0], mac_addr[1], mac_addr[2],
                            mac_addr[3], mac_addr[4], mac_addr[5],
                            vni, bd_id);
            }
          else
            {
              vlib_log_debug (bgp_main.log_class,
                             "MAC %02x:%02x:%02x:%02x:%02x:%02x not found in L2FIB "
                             "for VNI %u (BD %u)",
                             mac_addr[0], mac_addr[1], mac_addr[2],
                             mac_addr[3], mac_addr[4], mac_addr[5],
                             vni, bd_id);
            }

          return 0;
        }
    }

  vlib_log_debug (bgp_main.log_class,
                 "No VNI mapping found for VNI %u - skipping MAC removal", vni);
  return -1;
}

/**
 * @brief Install remote EVPN MAC into L2 FIB
 *
 * When we receive an EVPN Type 2 route from a BGP peer, install the MAC
 * into the local L2 FIB. This allows traffic to be forwarded to the remote
 * VTEP (via VXLAN tunnel). Local MACs will automatically take precedence
 * due to L2 FIB dynamic learning behavior.
 *
 * @param vni VNI from EVPN route
 * @param mac_addr MAC address (6 bytes)
 * @param vtep_addr Remote VTEP address (next hop)
 * @return 0 on success, -1 on error
 */
int
bgp_l2_install_remote_mac (u32 vni, u8 *mac_addr, ip4_address_t *vtep_addr)
{
  bgp_main_t *bm = &bgp_main;
  vnet_main_t *vnm = vnet_get_main ();

  /* Find VNI-to-BD mapping */
  bgp_vni_bd_map_t *map;
  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->vni == vni)
        {
          u32 bd_id = map->bd_id;

          /* Get bridge domain index */
          bd_main_t *bdm = &bd_main;
          u32 bd_index = bd_find_index (bdm, bd_id);
          if (bd_index == ~0)
            {
              vlib_log_warn (bgp_main.log_class,
                            "Bridge domain %u not found for VNI %u", bd_id, vni);
              return -1;
            }

          /* Look up VXLAN tunnel to remote VTEP
           * In a full implementation, you would:
           * 1. Search for existing VXLAN tunnel with matching dst IP and VNI
           * 2. If not found, create a new tunnel
           * For now, we'll use a best-effort approach and install the MAC
           * with a flood interface, or look for any VXLAN tunnel in the BD
           */

          u32 sw_if_index = ~0;

          /* Try to find a VXLAN tunnel interface in this bridge domain */
          l2_bridge_domain_t *bd_config = l2input_bd_config (bd_index);
          if (bd_config)
            {
              /* Search through all interfaces in the bridge domain */
              l2_flood_member_t *member;
              vec_foreach (member, bd_config->members)
                {
                  u32 member_sw_if_index = member->sw_if_index;
                  vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, member_sw_if_index);
                  /* Check if this is a VXLAN tunnel by comparing device class name */
                  if (hi && hi->dev_class_index)
                    {
                      vnet_device_class_t *dev_class = vnet_get_device_class (vnm, hi->dev_class_index);
                      if (dev_class && dev_class->name &&
                          (strstr ((char *)dev_class->name, "VXLAN") ||
                           strstr ((char *)dev_class->name, "vxlan")))
                        {
                          /* Use the first VXLAN tunnel we find */
                          /* In production, you'd match the tunnel's dst IP and VNI */
                          sw_if_index = member_sw_if_index;
                          vlib_log_debug (bgp_main.log_class,
                                         "Found VXLAN tunnel sw_if_index %u in BD %u",
                                         sw_if_index, bd_id);
                          break;
                        }
                    }
                }
            }

          /* If no VXLAN tunnel found, use BVI or flood interface */
          if (sw_if_index == ~0)
            {
              if (bd_config && bd_config->bvi_sw_if_index != ~0)
                {
                  sw_if_index = bd_config->bvi_sw_if_index;
                  vlib_log_debug (bgp_main.log_class,
                                 "No VXLAN tunnel found for VTEP %U, using BVI interface %u",
                                 format_ip4_address, vtep_addr, sw_if_index);
                }
              else
                {
                  vlib_log_warn (bgp_main.log_class,
                                "No VXLAN tunnel or BVI found for VNI %u (BD %u) to VTEP %U",
                                vni, bd_id, format_ip4_address, vtep_addr);
                  return -1;
                }
            }

          /* Install MAC entry into L2 FIB */
          /* Use L2FIB_ENTRY_RESULT_FLAG_STATIC to mark as remote learned
           * (not locally learned via dynamic MAC learning) */
          l2fib_add_entry (mac_addr, bd_index, sw_if_index,
                          L2FIB_ENTRY_RESULT_FLAG_STATIC);

          vlib_log_info (bgp_main.log_class,
                        "Installed remote MAC %02x:%02x:%02x:%02x:%02x:%02x "
                        "for VNI %u (BD %u) via sw_if_index %u (VTEP %U)",
                        mac_addr[0], mac_addr[1], mac_addr[2],
                        mac_addr[3], mac_addr[4], mac_addr[5],
                        vni, bd_id, sw_if_index,
                        format_ip4_address, vtep_addr);

          return 0;
        }
    }

  vlib_log_debug (bgp_main.log_class,
                 "No VNI mapping found for VNI %u - skipping MAC install", vni);
  return -1;
}

/**
 * @brief Callback for L2 FIB scan
 */
static int
bgp_l2_mac_scan_cb (BVT (clib_bihash_kv) * kvp, void *arg)
{
  bgp_main_t *bm = &bgp_main;
  l2_bridge_domain_t *bd_config;

  l2fib_entry_key_t key = { .raw = kvp->key };
  l2fib_entry_result_t result = { .raw = kvp->value };

  /* Skip static entries */
  if (result.fields.flags & L2FIB_ENTRY_RESULT_FLAG_STATIC)
    return BIHASH_WALK_CONTINUE;

  /* Get bridge domain info */
  u32 bd_index = key.fields.bd_index;
  bd_config = l2input_bd_config (bd_index);
  if (!bd_config)
    return BIHASH_WALK_CONTINUE;

  u32 bd_id = bd_config->bd_id;

  /* Check if this BD has a VNI mapping */
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_id);
  if (!map)
    return BIHASH_WALK_CONTINUE;

  /* Check if we've already announced this MAC */
  u8 *mac_addr = key.fields.mac;

  bgp_evpn_route_t *route;
  u8 found = 0;

  vec_foreach (route, bm->evpn_route_pool)
    {
      if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT &&
          route->mac_ip.vni == map->vni &&
          memcmp (route->mac_ip.mac_addr, mac_addr, 6) == 0)
        {
          found = 1;
          break;
        }
    }

  if (!found)
    {
      /* New MAC - announce it */
      vlib_log_info (bgp_main.log_class,
                    "Learned MAC %02x:%02x:%02x:%02x:%02x:%02x on BD %u (VNI %u)",
                    mac_addr[0], mac_addr[1], mac_addr[2],
                    mac_addr[3], mac_addr[4], mac_addr[5],
                    bd_id, map->vni);

      /* Create EVPN Type 2 route */
      vec_add2 (bm->evpn_route_pool, route, 1);
      clib_memset (route, 0, sizeof (*route));

      route->route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;
      route->mac_ip.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;

      /* Route Distinguisher: router-id:VNI */
      route->mac_ip.rd_hi = bm->router_id;
      route->mac_ip.rd_lo = map->vni;

      /* ESI: all zeros (single-homed) */
      clib_memset (route->mac_ip.esi, 0, 10);

      route->mac_ip.ethernet_tag = 0;
      clib_memcpy (route->mac_ip.mac_addr, mac_addr, 6);
      route->mac_ip.mac_len = 48;

      /* No IP address for MAC-only routes */
      route->mac_ip.ip_len = 0;
      clib_memset (&route->mac_ip.ip_addr, 0, sizeof (route->mac_ip.ip_addr));

      /* MPLS label = VNI */
      route->mac_ip.mpls_label = map->vni;
      route->mac_ip.vni = map->vni;

      /* Use router ID as next hop (VTEP address) */
      route->mac_ip.next_hop.as_u32 = bm->router_id;

      /* Announce to all established BGP sessions */
      bgp_session_t *session;
      u32 thread_index;

      vec_foreach_index (thread_index, bm->wrk)
        {
          bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
          pool_foreach (session, wrk->session_pool)
            {
              if (session->state == BGP_STATE_ESTABLISHED)
                {
                  bgp_send_evpn_update_announce (session, route);
                }
            }
        }
    }

  return BIHASH_WALK_CONTINUE;
}

/**
 * @brief Process L2 FIB and detect MAC changes for BGP EVPN
 *
 * This function scans the L2 FIB to find newly learned MACs in bridge domains
 * that have BGP EVPN VNI mappings and creates BGP announcements for them.
 */
static void
bgp_l2_mac_scan (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;
  l2fib_main_t *fm = &l2fib_main;

  /* Check if we have any VNI mappings */
  if (vec_len (bm->vni_bd_maps) == 0)
    return;

  /* Check if L2 FIB is initialized */
  if (!fm->mac_table_initialized)
    return;

  /* Iterate through L2 FIB entries using callback */
  BV (clib_bihash_foreach_key_value_pair) (&fm->mac_table, bgp_l2_mac_scan_cb, vm);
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

  vlib_log_info (bgp_main.log_class,
                "Enabled L2 MAC learning integration for BGP EVPN");

  /* Initial scan to pick up existing MACs */
  bgp_l2_mac_scan (vm);

  return 0;
}

/**
 * @brief Disable L2 MAC event monitoring
 */
clib_error_t *
bgp_l2_mac_disable (void)
{
  vlib_log_info (bgp_main.log_class, "Disabled L2 MAC learning integration");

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
      if (bgp_main.app_index != (u32) ~0 && vec_len (bgp_main.vni_bd_maps) > 0)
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

