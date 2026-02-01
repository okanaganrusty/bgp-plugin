#include <bgp/bgp.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>

#include <bgp/bgp.api_enum.h>
#include <bgp/bgp.api_types.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/ip4_fib.h>

#define REPLY_MSG_ID_BASE bm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bgp_enable_t_handler (vl_api_bgp_enable_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_enable_reply_t *rmp;
  int rv = 0;

  clib_error_t *error = bgp_enable (vlib_get_main ());
  if (error)
    {
      rv = -1;
      clib_error_free (error);
    }

  REPLY_MACRO (VL_API_BGP_ENABLE_REPLY);
}

static void
vl_api_bgp_disable_t_handler (vl_api_bgp_disable_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_disable_reply_t *rmp;
  int rv = 0;

  clib_error_t *error = bgp_disable (vlib_get_main ());
  if (error)
    {
      rv = -1;
      clib_error_free (error);
    }

  REPLY_MACRO (VL_API_BGP_DISABLE_REPLY);
}

static void
vl_api_bgp_set_local_as_t_handler (vl_api_bgp_set_local_as_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_set_local_as_reply_t *rmp;
  int rv = 0;

  bm->local_as = clib_net_to_host_u32 (mp->local_as);

  REPLY_MACRO (VL_API_BGP_SET_LOCAL_AS_REPLY);
}

static void
vl_api_bgp_set_router_id_t_handler (vl_api_bgp_set_router_id_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_set_router_id_reply_t *rmp;
  int rv = 0;
  ip4_address_t router_id;

  clib_memcpy (&router_id, &mp->router_id, sizeof (router_id));
  bm->router_id = router_id.as_u32;

  REPLY_MACRO (VL_API_BGP_SET_ROUTER_ID_REPLY);
}

static void
vl_api_bgp_peer_add_t_handler (vl_api_bgp_peer_add_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_peer_add_reply_t *rmp;
  bgp_peer_config_t *peer;
  int rv = 0;
  ip4_address_t remote_addr, local_addr;
  u32 remote_as;
  fib_prefix_t prefix;
  fib_node_index_t fei;

  /* Extract and validate parameters */
  clib_memcpy (&remote_addr, &mp->remote_addr, sizeof (ip4_address_t));
  clib_memcpy (&local_addr, &mp->local_addr, sizeof (ip4_address_t));
  remote_as = clib_net_to_host_u32 (mp->remote_as);

  /* Validate remote address */
  if (remote_addr.as_u32 == 0 || remote_addr.as_u32 == 0xFFFFFFFF ||
      (remote_addr.as_u8[0] == 127) || ((remote_addr.as_u8[0] & 0xF0) == 0xE0))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto done;
    }

  /* Validate AS number */
  if (remote_as == 0)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto done;
    }

  /* Check FIB for route to peer */
  clib_memset (&prefix, 0, sizeof (prefix));
  prefix.fp_proto = FIB_PROTOCOL_IP4;
  prefix.fp_len = 32;
  prefix.fp_addr.ip4.as_u32 = remote_addr.as_u32;

  fei = fib_table_lookup (0, &prefix);
  if (fei == FIB_NODE_INDEX_INVALID || !fib_entry_is_resolved (fei))
    {
      rv = VNET_API_ERROR_NO_SUCH_FIB;
      goto done;
    }

  vec_add2 (bm->peers, peer, 1);

  clib_memcpy (&peer->remote_addr, &remote_addr, sizeof (ip4_address_t));
  clib_memcpy (&peer->local_addr, &local_addr, sizeof (ip4_address_t));
  peer->remote_as = remote_as;
  peer->local_as = clib_net_to_host_u32 (mp->local_as);

  if (peer->local_as == 0)
    peer->local_as = bm->local_as;

  peer->sw_if_index = clib_net_to_host_u32 (mp->sw_if_index);
  peer->hold_time = BGP_HOLD_TIME_DEFAULT;
  peer->keepalive_time = BGP_KEEPALIVE_TIME_DEFAULT;
  peer->connect_retry_time = BGP_CONNECT_RETRY_TIME_DEFAULT;
  peer->connection_mode = mp->connection_mode;
  peer->enabled = 1;

  /* Initiate connection only for active mode */
  if (peer->connection_mode == BGP_CONN_MODE_ACTIVE)
    {
      rv = bgp_session_connect (vlib_get_main (), peer);
    }
  else
    {
      /* Passive mode - just configure and wait */
      rv = 0;
    }

done:
  REPLY_MACRO (VL_API_BGP_PEER_ADD_REPLY);
}

static void
vl_api_bgp_peer_del_t_handler (vl_api_bgp_peer_del_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_peer_del_reply_t *rmp;
  bgp_peer_config_t *peer;
  ip4_address_t remote_addr;
  int rv = -1;

  clib_memcpy (&remote_addr, &mp->remote_addr, sizeof (ip4_address_t));

  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
        {
          /* TODO: Disconnect active session */
          vec_del1 (bm->peers, peer - bm->peers);
          rv = 0;
          break;
        }
    }

  REPLY_MACRO (VL_API_BGP_PEER_DEL_REPLY);
}

static void
vl_api_bgp_announce_prefix_t_handler (vl_api_bgp_announce_prefix_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_announce_prefix_reply_t *rmp;
  bgp_prefix_t *prefix;
  int rv = 0;

  vec_add2 (bm->prefix_pool, prefix, 1);

  clib_memcpy (&prefix->prefix, &mp->prefix.address, sizeof (ip4_address_t));
  prefix->prefix_len = mp->prefix.len;
  clib_memcpy (&prefix->next_hop, &mp->next_hop, sizeof (ip4_address_t));
  prefix->local_pref = 100;
  prefix->origin = 0; /* IGP */

  /* TODO: Send UPDATE to all established peers */

  REPLY_MACRO (VL_API_BGP_ANNOUNCE_PREFIX_REPLY);
}

static void
vl_api_bgp_withdraw_prefix_t_handler (vl_api_bgp_withdraw_prefix_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_withdraw_prefix_reply_t *rmp;
  bgp_prefix_t *prefix;
  ip4_address_t pfx;
  u8 pfx_len;
  int rv = -1;

  clib_memcpy (&pfx, &mp->prefix.address, sizeof (ip4_address_t));
  pfx_len = mp->prefix.len;

  vec_foreach (prefix, bm->prefix_pool)
    {
      if (prefix->prefix.as_u32 == pfx.as_u32 &&
          prefix->prefix_len == pfx_len)
        {
          /* TODO: Send withdraw UPDATE to all established peers */
          vec_del1 (bm->prefix_pool, prefix - bm->prefix_pool);
          rv = 0;
          break;
        }
    }

  REPLY_MACRO (VL_API_BGP_WITHDRAW_PREFIX_REPLY);
}

static void
vl_api_bgp_peer_dump_t_handler (vl_api_bgp_peer_dump_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_registration_t *reg;
  bgp_peer_config_t *peer;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  vec_foreach (peer, bm->peers)
    {
      vl_api_bgp_peer_details_t *rmp;

      rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));

      rmp->_vl_msg_id = clib_host_to_net_u16 (VL_API_BGP_PEER_DETAILS +
                                              bm->msg_id_base);
      rmp->context = mp->context;

      clib_memcpy (&rmp->remote_addr, &peer->remote_addr,
                  sizeof (ip4_address_t));
      clib_memcpy (&rmp->local_addr, &peer->local_addr,
                  sizeof (ip4_address_t));
      rmp->remote_as = clib_host_to_net_u32 (peer->remote_as);
      rmp->local_as = clib_host_to_net_u32 (peer->local_as);
      rmp->state = 0; /* TODO: Get actual state from session */
      rmp->uptime = 0; /* TODO: Calculate uptime */

      vl_api_send_msg (reg, (u8 *)rmp);
    }
}

static void
vl_api_want_bgp_peer_state_change_events_t_handler (
  vl_api_want_bgp_peer_state_change_events_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_want_bgp_peer_state_change_events_reply_t *rmp;
  int rv = 0;

  /* TODO: Track clients interested in events */

  REPLY_MACRO (VL_API_WANT_BGP_PEER_STATE_CHANGE_EVENTS_REPLY);
}

void
bgp_api_send_peer_state_change (u32 peer_index, bgp_state_t state)
{
  /* TODO: Send to all registered clients */
  /* For now, this is a placeholder */
}

static void
vl_api_bgp_announce_evpn_mac_ip_t_handler (vl_api_bgp_announce_evpn_mac_ip_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_announce_evpn_mac_ip_reply_t *rmp;
  int rv = 0;
  bgp_evpn_route_t *route;

  /* Create EVPN route */
  vec_add2 (bm->evpn_route_pool, route, 1);
  clib_memset (route, 0, sizeof (*route));

  route->route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;
  route->mac_ip.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;

  /* Route Distinguisher Type 1 (IP:Assigned): router-id:VNI */
  route->mac_ip.rd_hi = bm->router_id; /* Router ID (IPv4 address) */
  route->mac_ip.rd_lo = clib_net_to_host_u32 (mp->vni); /* VNI as assigned number */

  /* ESI: all zeros for now (single-homed) */
  clib_memset (route->mac_ip.esi, 0, 10);

  route->mac_ip.ethernet_tag = clib_net_to_host_u32 (mp->ethernet_tag);
  clib_memcpy (route->mac_ip.mac_addr, mp->mac_addr, 6);
  route->mac_ip.mac_len = 48;

  route->mac_ip.ip_len = mp->ip_len;
  if (mp->ip_len > 0)
    {
      clib_memcpy (&route->mac_ip.ip_addr.ip4, mp->ip_addr, 4);
    }

  route->mac_ip.mpls_label = clib_net_to_host_u32 (mp->mpls_label);
  route->mac_ip.vni = clib_net_to_host_u32 (mp->vni);
  clib_memcpy (&route->mac_ip.next_hop, mp->next_hop, 4);
  bgp_session_t *session;
  u32 thread_index;

  vec_foreach_index (thread_index, bm->wrk)
    {
      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
        {
          if (session->state == BGP_STATE_ESTABLISHED)
            bgp_send_evpn_update_announce (session, route);
        }
    }

  REPLY_MACRO (VL_API_BGP_ANNOUNCE_EVPN_MAC_IP_REPLY);
}

static void
vl_api_bgp_announce_evpn_imet_t_handler (vl_api_bgp_announce_evpn_imet_t *mp)
{
  bgp_main_t *bm = &bgp_main;
  vl_api_bgp_announce_evpn_imet_reply_t *rmp;
  int rv = 0;
  bgp_evpn_route_t *route;

  /* Create EVPN route */
  vec_add2 (bm->evpn_route_pool, route, 1);
  clib_memset (route, 0, sizeof (*route));

  route->route_type = BGP_EVPN_INCLUSIVE_MULTICAST;
  route->imet.route_type = BGP_EVPN_INCLUSIVE_MULTICAST;

  /* Route Distinguisher Type 1 (IP:Assigned): router-id:(VNI | 0x8000)
   * Use high bit set to distinguish Type 3 RDs from Type 2 RDs */
  route->imet.rd_hi = bm->router_id;
  route->imet.rd_lo = clib_net_to_host_u32 (mp->vni) | 0x8000;

  route->imet.ethernet_tag = clib_net_to_host_u32 (mp->ethernet_tag);
  route->imet.ip_len = 32;
  clib_memcpy (&route->imet.originating_router_ip, mp->originating_router_ip, 4);
  route->imet.vni = clib_net_to_host_u32 (mp->vni);
  clib_memcpy (&route->imet.next_hop, mp->next_hop, 4);
  route->imet.origin = 0; /* IGP */

  /* Announce to all established peers */
  bgp_session_t *session;
  u32 thread_index;

  vec_foreach_index (thread_index, bm->wrk)
    {
      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
        {
          if (session->state == BGP_STATE_ESTABLISHED)
            bgp_send_evpn_update_announce (session, route);
        }
    }

  REPLY_MACRO (VL_API_BGP_ANNOUNCE_EVPN_IMET_REPLY);
}

#include <bgp/bgp.api.c>

clib_error_t *
bgp_api_init (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;

  bm->msg_id_base = setup_message_id_table ();

  return 0;
}
