#include <bgp/bgp.h>
#include <vnet/session/session.h>
#include <vlib/threads.h>

/* BGP Header Format:
 * 16 bytes: Marker (all ones)
 * 2 bytes: Length
 * 1 byte: Type
 */

static void
bgp_restart_peer_session_rpc (u8 *data)
{
  u32 peer_index = *(u32 *) data;
  bgp_main_t *bm = &bgp_main;

  if (peer_index >= vec_len (bm->peers))
    return;

  bgp_peer_config_t *peer = vec_elt_at_index (bm->peers, peer_index);
  if (!peer->enabled)
    return;

  bgp_session_connect (vlib_get_main (), peer);
}

static void
bgp_build_header (u8 *buffer, u16 length, u8 type)
{
  /* Marker - 16 bytes of 0xFF */
  clib_memset (buffer, 0xFF, BGP_MARKER_SIZE);

  /* Length - 2 bytes */
  *(u16 *)(buffer + 16) = clib_host_to_net_u16 (length);

  /* Type - 1 byte */
  buffer[18] = type;
}

static int
bgp_send_message (bgp_session_t *session, u8 *data, u32 len)
{
  session_t *s;
  svm_fifo_t *tx_fifo;
  u32 sent;

  if (session->vpp_session_handle == SESSION_INVALID_HANDLE)
    return -1;

  s = session_get_from_handle (session->vpp_session_handle);
  if (!s)
    return -1;

  tx_fifo = s->tx_fifo;
  if (!tx_fifo)
    {
      vlib_log_warn (bgp_main.log_class, "TX FIFO not available for session");
      return -1;
    }

  /* Enqueue data */
  sent = svm_fifo_enqueue (tx_fifo, len, data);

  if (sent != len)
    {
      vlib_log_warn (bgp_main.log_class, "Failed to send complete BGP message: %u/%u", sent, len);
      return -1;
    }

  /* Notify session of available data */
  if (svm_fifo_set_event (tx_fifo))
    session_send_io_evt_to_thread (tx_fifo, SESSION_IO_EVT_TX);

  return 0;
}

void
bgp_send_open (bgp_session_t *session)
{
  u8 buffer[4096];
  u32 offset = BGP_HEADER_LEN;
  u16 opt_param_len = 0;

  /* BGP OPEN message format:
   * 1 byte: Version
   * 2 bytes: My AS
   * 2 bytes: Hold Time
   * 4 bytes: BGP Identifier
   * 1 byte: Opt Param Len
   * Variable: Opt Parameters
   */

  buffer[offset++] = BGP_VERSION;

  /* My AS (2 bytes) - use 23456 for AS_TRANS if AS > 65535 */
  u16 my_as = session->local_as > 65535 ? 23456 : session->local_as;
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (my_as);
  offset += 2;

  /* Hold Time */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (session->hold_time);
  offset += 2;

  /* BGP Identifier */
  *(u32 *)(buffer + offset) = session->local_bgp_id;
  offset += 4;

  /* Optional Parameters */
  u8 *opt_len_ptr = buffer + offset;
  offset++; /* Reserve space for length */

  /* Capability: Multiprotocol Extensions for IPv4 Unicast */
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 6; /* Length */
  buffer[offset++] = 1; /* Capability Code: Multiprotocol */
  buffer[offset++] = 4; /* Capability Length */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV4);
  offset += 2;
  buffer[offset++] = 0; /* Reserved */
  buffer[offset++] = BGP_SAFI_UNICAST;

  /* Capability: Multiprotocol Extensions for L2VPN EVPN */
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 6; /* Length */
  buffer[offset++] = 1; /* Capability Code: Multiprotocol */
  buffer[offset++] = 4; /* Capability Length */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (BGP_AFI_L2VPN);
  offset += 2;
  buffer[offset++] = 0; /* Reserved */
  buffer[offset++] = BGP_SAFI_EVPN;

  /* Capability: Route Refresh (RFC 2918) */
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 2; /* Length */
  buffer[offset++] = BGP_CAP_ROUTE_REFRESH; /* Capability Code: Route Refresh */
  buffer[offset++] = 0; /* Capability Length */

  /* Set optional parameter length */
  opt_param_len = offset - (opt_len_ptr - buffer) - 1;
  *opt_len_ptr = opt_param_len;

  /* Build header */
  bgp_build_header (buffer, offset, BGP_MSG_OPEN);

  vlib_log_info (bgp_main.log_class,
                "Sending OPEN to peer %U (local-AS: %u, hold-time: %u, "
                "keepalive-time: %u, router-id: %U)",
                format_ip4_address, &session->remote_addr,
                session->local_as,
                session->hold_time,
                session->keepalive_time,
                format_ip4_address, &session->local_bgp_id);

  bgp_send_message (session, buffer, offset);
}

void
bgp_send_keepalive (bgp_session_t *session)
{
  u8 buffer[BGP_HEADER_LEN];

  /* KEEPALIVE is just a header */
  bgp_build_header (buffer, BGP_HEADER_LEN, BGP_MSG_KEEPALIVE);

  vlib_log_info (bgp_main.log_class, "Sending BGP KEEPALIVE to %U",
          format_ip4_address, &session->remote_addr);

  bgp_send_message (session, buffer, BGP_HEADER_LEN);
  session->last_keepalive_sent = vlib_time_now (vlib_get_main ());
}

void
bgp_send_route_refresh (bgp_session_t *session, u16 afi, u8 safi)
{
  u8 buffer[BGP_HEADER_LEN + 4];

  /* ROUTE-REFRESH format (RFC 2918):
   * 2 bytes: AFI (Address Family Identifier)
   * 1 byte: Reserved (must be 0)
   * 1 byte: SAFI (Subsequent Address Family Identifier)
   */

  *(u16 *)(buffer + BGP_HEADER_LEN) = clib_host_to_net_u16 (afi);
  buffer[BGP_HEADER_LEN + 2] = 0; /* Reserved */
  buffer[BGP_HEADER_LEN + 3] = safi;

  bgp_build_header (buffer, BGP_HEADER_LEN + 4, BGP_MSG_ROUTE_REFRESH);

  vlib_log_info (bgp_main.log_class,
                "Sending ROUTE-REFRESH to %U (AFI=%u, SAFI=%u)",
                format_ip4_address, &session->remote_addr, afi, safi);

  bgp_send_message (session, buffer, BGP_HEADER_LEN + 4);
}

void
bgp_send_notification (bgp_session_t *session, u8 error_code, u8 error_subcode)
{
  u8 buffer[BGP_HEADER_LEN + 2];

  /* NOTIFICATION format:
   * 1 byte: Error code
   * 1 byte: Error subcode
   */

  buffer[BGP_HEADER_LEN] = error_code;
  buffer[BGP_HEADER_LEN + 1] = error_subcode;

  bgp_build_header (buffer, BGP_HEADER_LEN + 2, BGP_MSG_NOTIFICATION);

  vlib_log_warn (bgp_main.log_class, "Sending BGP NOTIFICATION to %U (code=%u, subcode=%u)",
          format_ip4_address, &session->remote_addr, error_code, error_subcode);

  bgp_send_message (session, buffer, BGP_HEADER_LEN + 2);
}

void
bgp_send_update_announce (bgp_session_t *session, bgp_prefix_t *prefix)
{
  u8 buffer[4096];
  u32 offset = BGP_HEADER_LEN;
  u16 path_attr_len;
  u8 *path_attr_len_ptr;
  ip4_address_t nlri_prefix;

  /* UPDATE message format:
   * 2 bytes: Withdrawn Routes Length (0 for announcements)
   * Variable: Withdrawn Routes
   * 2 bytes: Total Path Attribute Length
   * Variable: Path Attributes
   * Variable: NLRI
   */

  /* Withdrawn Routes Length = 0 */
  *(u16 *)(buffer + offset) = 0;
  offset += 2;

  /* Path Attributes */
  path_attr_len_ptr = buffer + offset;
  offset += 2; /* Reserve space for length */

  /* Attribute: ORIGIN (Well-known, Mandatory) */
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_ORIGIN;
  buffer[offset++] = 1; /* Length */
  buffer[offset++] = prefix->origin; /* IGP = 0 */

  /* Attribute: AS_PATH (Well-known, Mandatory) */
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_AS_PATH;
  buffer[offset++] = 4; /* Length: 2-byte AS with segment header */
  buffer[offset++] = 0x02; /* Type: AS_SEQUENCE */
  buffer[offset++] = 0x01; /* Number of ASes */
  buffer[offset++] = (u8) ((session->local_as >> 8) & 0xFF);
  buffer[offset++] = (u8) (session->local_as & 0xFF);

  /* Attribute: NEXT_HOP (Well-known, Mandatory) */
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_NEXT_HOP;
  buffer[offset++] = 4; /* Length */

  /* Use configured next-hop or local address */
  if (prefix->next_hop.as_u32 != 0)
    *(u32 *)(buffer + offset) = prefix->next_hop.as_u32;
  else
    *(u32 *)(buffer + offset) = session->local_addr.as_u32;
  offset += 4;

  /* Set path attribute length */
  path_attr_len = offset - (path_attr_len_ptr - buffer) - 2;
  *(u16 *)path_attr_len_ptr = clib_host_to_net_u16 (path_attr_len);

  /* NLRI - Network Layer Reachability Information */
  buffer[offset++] = prefix->prefix_len;

  /* Copy prefix bytes (only significant bytes) */
  u32 prefix_bytes = (prefix->prefix_len + 7) / 8;
  nlri_prefix.as_u32 = prefix->prefix.as_u32;
  if (prefix->prefix_len == 0)
    nlri_prefix.as_u32 = 0;
  else
    {
      u32 mask = clib_host_to_net_u32 (~((1u << (32 - prefix->prefix_len)) - 1));
      nlri_prefix.as_u32 &= mask;
    }
  clib_memcpy (buffer + offset, &nlri_prefix, prefix_bytes);
  offset += prefix_bytes;

  /* Build header */
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);

  /* Detailed logging for debugging route advertisements */
  const char *origin_str = (prefix->origin == 0) ? "IGP" :
                            (prefix->origin == 1) ? "EGP" :
                            (prefix->origin == 2) ? "Incomplete" : "Unknown";

  vlib_log_info (bgp_main.log_class, "BGP UPDATE ANNOUNCEMENT to %U: NLRI %U/%u via %U (AS=%u, origin=%s)",
          format_ip4_address, &session->remote_addr,
          format_ip4_address, &nlri_prefix, prefix->prefix_len,
          format_ip4_address, &prefix->next_hop,
          session->local_as, origin_str);

  bgp_send_message (session, buffer, offset);

  /* Track advertised prefixes per session */
  {
    bgp_main_t *bm = &bgp_main;
    if (bm->prefix_pool)
      {
        uword prefix_index = prefix - bm->prefix_pool;
        if (prefix_index < vec_len (bm->prefix_pool))
          {
            u8 already_announced = 0;
            if (session->announced_prefixes)
              {
                u32 *idx;
                vec_foreach (idx, session->announced_prefixes)
                  {
                    if (*idx == (u32) prefix_index)
                      {
                        already_announced = 1;
                        break;
                      }
                  }
              }
            if (!already_announced)
              vec_add1 (session->announced_prefixes, (u32) prefix_index);
          }
      }
  }
}

int
bgp_parse_message (bgp_session_t *session, u8 *data, u32 len)
{
  u8 type;
  u16 msg_len;

  /* Verify marker */
  for (int i = 0; i < BGP_MARKER_SIZE; i++)
    {
      if (data[i] != 0xFF)
        {
          vlib_log_warn (bgp_main.log_class, "Invalid BGP marker from %U",
                        format_ip4_address, &session->remote_addr);
          bgp_send_notification (session, BGP_ERR_HEADER, 1);
          return -1;
        }
    }

  /* Get message length and type */
  msg_len = clib_net_to_host_u16 (*(u16 *)(data + 16));
  type = data[18];

  vlib_log_info (bgp_main.log_class, "Received BGP message type %u length %u from %U",
          type, msg_len, format_ip4_address, &session->remote_addr);

  switch (type)
    {
    case BGP_MSG_OPEN:
      {
        if (len < BGP_HEADER_LEN + 10)
          {
            bgp_send_notification (session, BGP_ERR_OPEN, 0);
            return -1;
          }

        u8 version = data[BGP_HEADER_LEN];
        u16 peer_as = clib_net_to_host_u16 (*(u16 *)(data + BGP_HEADER_LEN + 1));
        u16 hold_time = clib_net_to_host_u16 (*(u16 *)(data + BGP_HEADER_LEN + 3));
        u32 bgp_id = *(u32 *)(data + BGP_HEADER_LEN + 5);

        if (version != BGP_VERSION)
          {
            vlib_log_err (bgp_main.log_class,
                         "Peer %U: Unsupported BGP version %u (expected %u)",
                         format_ip4_address, &session->remote_addr,
                         version, BGP_VERSION);
            bgp_send_notification (session, BGP_ERR_OPEN, 1);
            return -1;
          }

        /* Validate AS number matches configuration */
        if (session->remote_as != 0 && session->remote_as != peer_as)
          {
            vlib_log_err (bgp_main.log_class,
                         "Peer %U: AS number mismatch - expected %u, received %u",
                         format_ip4_address, &session->remote_addr,
                         session->remote_as, peer_as);
            bgp_send_notification (session, BGP_ERR_OPEN, 2); /* Bad Peer AS */
            return -1;
          }

        session->remote_as = peer_as;
        session->remote_bgp_id = bgp_id;

        /* Validate hold time (RFC 4271: hold time must be 0 or >= 3) */
        if (hold_time != 0 && hold_time < 3)
          {
            vlib_log_err (bgp_main.log_class,
                         "Peer %U: Invalid hold time %u (must be 0 or >= 3)",
                         format_ip4_address, &session->remote_addr,
                         hold_time);
            bgp_send_notification (session, BGP_ERR_OPEN, 6);
            return -1;
          }

        /* Negotiate hold time (use minimum, or 0 if either side is 0) */
        if (session->hold_time == 0 || hold_time == 0)
          session->hold_time = 0;
        else if (hold_time < session->hold_time)
          session->hold_time = hold_time;

        /* Keepalive time is one-third of negotiated hold time (0 disables) */
        session->keepalive_time = session->hold_time ?
          clib_max ((u16) 1, (u16) (session->hold_time / 3)) : 0;

        vlib_log_info (bgp_main.log_class,
                      "Peer %U OPEN negotiated: hold-time %u, keepalive-time %u "
                      "(peer advertised hold-time: %u)",
                      format_ip4_address, &session->remote_addr,
                      session->hold_time,
                      session->keepalive_time,
                      hold_time);

        /* State transitions */
        if (session->state == BGP_STATE_CONNECT ||
            session->state == BGP_STATE_ACTIVE)
          {
            bgp_send_open (session);
            bgp_send_keepalive (session);
            bgp_session_state_change (session, BGP_STATE_OPEN_CONFIRM);
          }
        else if (session->state == BGP_STATE_OPEN_SENT)
          {
            bgp_send_keepalive (session);
            bgp_session_state_change (session, BGP_STATE_OPEN_CONFIRM);
          }
      }
      break;

    case BGP_MSG_KEEPALIVE:
      {
        vlib_log_info (bgp_main.log_class, "Received KEEPALIVE from %U",
                format_ip4_address, &session->remote_addr);

        if (session->state == BGP_STATE_OPEN_CONFIRM)
          {
            bgp_session_state_change (session, BGP_STATE_ESTABLISHED);
          }
      }
      break;

    case BGP_MSG_UPDATE:
      {
        vlib_log_info (bgp_main.log_class, "Received UPDATE from %U",
                format_ip4_address, &session->remote_addr);

        /* Parse UPDATE message and install routes in RIB */
        bgp_parse_update (session, data, len);
      }
      break;

    case BGP_MSG_ROUTE_REFRESH:
      {
        /* ROUTE-REFRESH format (RFC 2918):
         * 2 bytes: AFI
         * 1 byte: Reserved
         * 1 byte: SAFI
         */
        if (len < BGP_HEADER_LEN + 4)
          {
            vlib_log_err (bgp_main.log_class,
                         "Received malformed ROUTE-REFRESH from %U (length %u)",
                         format_ip4_address, &session->remote_addr, len);
            break;
          }

        u16 afi = clib_net_to_host_u16 (*(u16 *)(data + BGP_HEADER_LEN));
        u8 safi = data[BGP_HEADER_LEN + 3];

        vlib_log_info (bgp_main.log_class,
                      "Received ROUTE-REFRESH from %U (AFI=%u, SAFI=%u)",
                      format_ip4_address, &session->remote_addr, afi, safi);

        /* Re-advertise all routes for the requested AFI/SAFI */
        bgp_handle_route_refresh (session, afi, safi);
      }
      break;

    case BGP_MSG_NOTIFICATION:
      {
        if (len >= BGP_HEADER_LEN + 2)
          {
            u8 error_code = data[BGP_HEADER_LEN];
            u8 error_subcode = data[BGP_HEADER_LEN + 1];
            u8 *error_desc = format (0, "unknown");

            /* Decode common error codes */
            switch (error_code)
              {
              case 1: /* Message Header Error */
                error_desc = format (0, "Message Header Error");
                break;
              case 2: /* OPEN Message Error */
                if (error_subcode == 2)
                  error_desc = format (0, "Bad Peer AS");
                else if (error_subcode == 3)
                  error_desc = format (0, "Bad BGP Identifier");
                else
                  error_desc = format (0, "OPEN Message Error (subcode %u)", error_subcode);
                break;
              case 3: /* UPDATE Message Error */
                error_desc = format (0, "UPDATE Message Error");
                break;
              case 4: /* Hold Timer Expired */
                error_desc = format (0, "Hold Timer Expired");
                break;
              case 5: /* Finite State Machine Error */
                error_desc = format (0, "FSM Error");
                break;
              case 6: /* Cease */
                error_desc = format (0, "Cease");
                break;
              default:
                error_desc = format (0, "Error %u/%u", error_code, error_subcode);
                break;
              }

            vlib_log_err (bgp_main.log_class,
                         "Peer %U sent NOTIFICATION: %v",
                         format_ip4_address, &session->remote_addr,
                         error_desc);
            vec_free (error_desc);

            if (error_code == 6)
              {
                bgp_main_t *bm = &bgp_main;
                u32 peer_index;
                bgp_peer_config_t *peer;

                vec_foreach_index (peer_index, bm->peers)
                  {
                    peer = vec_elt_at_index (bm->peers, peer_index);
                    if (peer->remote_addr.as_u32 == session->remote_addr.as_u32)
                      {
                        if (peer->enabled)
                          {
                            if (vlib_get_thread_index () == 0)
                              bgp_session_connect (vlib_get_main (), peer);
                            else
                              vlib_rpc_call_main_thread (
                                bgp_restart_peer_session_rpc,
                                (u8 *) &peer_index,
                                sizeof (peer_index));
                          }
                        break;
                      }
                  }
              }
          }
        else
          {
            vlib_log_err (bgp_main.log_class,
                         "Peer %U sent malformed NOTIFICATION",
                         format_ip4_address, &session->remote_addr);
          }

        bgp_session_state_change (session, BGP_STATE_IDLE);
        return -1;
      }
      break;

    default:
      {
        vlib_log_warn (bgp_main.log_class, "Unknown BGP message type %u from %U", type,
                      format_ip4_address, &session->remote_addr);
        bgp_send_notification (session, BGP_ERR_HEADER, 3);
        return -1;
      }
    }

  return 0;
}

void
bgp_send_evpn_update_announce (bgp_session_t *session, bgp_evpn_route_t *route)
{
  u8 buffer[4096];
  u32 offset = BGP_HEADER_LEN;
  u32 attr_start, attr_len;

  /* Withdrawn Routes Length (2 bytes) - no withdrawals */
  *(u16 *)(buffer + offset) = 0;
  offset += 2;

  /* Total Path Attribute Length - fill in later */
  u32 *attr_len_ptr = (u32 *)(buffer + offset);
  offset += 2;
  attr_start = offset;

  /* Attribute: ORIGIN (Well-known, Mandatory) */
  // Always set origin to IGP for EVPN routes
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_ORIGIN;
  buffer[offset++] = 1; /* Length */
  buffer[offset++] = 0; // route->origin; /* IGP = 0 */

  /* Attribute: AS_PATH (Well-known, Mandatory) */
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_AS_PATH;
  buffer[offset++] = 4; /* Length: 2-byte AS with segment header */
  buffer[offset++] = 0x02; /* Type: AS_SEQUENCE */
  buffer[offset++] = 0x01; /* Number of ASes */
  buffer[offset++] = (u8) ((session->local_as >> 8) & 0xFF);
  buffer[offset++] = (u8) (session->local_as & 0xFF);

  /* Attribute: NEXT_HOP (Well-known, Mandatory)
   * Even though MP-BGP includes next hop in MP_REACH_NLRI,
   * some implementations require this for compatibility */
  buffer[offset++] = 0x40; /* Flags: Well-known */
  buffer[offset++] = BGP_ATTR_NEXT_HOP;
  buffer[offset++] = 4; /* Length: IPv4 address */

  /* Get next hop from route */
  ip4_address_t *nh = NULL;
  if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    nh = &route->mac_ip.next_hop;
  else if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    nh = &route->imet.next_hop;

  if (nh)
    clib_memcpy (buffer + offset, nh, 4);
  offset += 4;

  /* Attribute: Extended Communities (Route Target, Encapsulation) */
  buffer[offset++] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE;
  buffer[offset++] = BGP_ATTR_EXTENDED_COMMUNITIES;

  u8 *ext_com_len_ptr = buffer + offset;
  offset++; /* Reserve for 1-byte length */
  u32 ext_com_start = offset;

  /* Get VNI for route-map lookup */
  u32 vni = 0;
  if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    vni = route->mac_ip.vni;
  else if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    vni = route->imet.vni;

  /* Find route-map for this VNI/BD */
  bgp_main_t *bm = &bgp_main;
  bgp_vni_bd_map_t *map;
  bgp_evpn_route_map_t *rm = NULL;

  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->vni == vni)
        {
          rm = map->route_map;
          break;
        }
    }

  /* Add Route Target Extended Communities from route-map */
  if (rm && rm->rt_list)
    {
      bgp_ext_community_t *rt;
      vec_foreach (rt, rm->rt_list)
        {
          buffer[offset++] = rt->type;
          buffer[offset++] = rt->subtype;
          *(u16 *)(buffer + offset) = clib_host_to_net_u16 (rt->as & 0xFFFF);
          offset += 2;
          *(u32 *)(buffer + offset) = clib_host_to_net_u32 (rt->val);
          offset += 4;
        }
    }
  else
    {
      /* Default Route Target if no route-map: local-AS:VNI */
      buffer[offset++] = 0x00; /* Type: 2-octet AS specific */
      buffer[offset++] = 0x02; /* Sub-Type: Route Target */
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (bm->local_as & 0xFFFF);
      offset += 2;
      *(u32 *)(buffer + offset) = clib_host_to_net_u32 (vni);
      offset += 4;
    }

  *ext_com_len_ptr = (u8)(offset - ext_com_start);

  /* Attribute: MP_REACH_NLRI for L2VPN EVPN */
  buffer[offset++] = BGP_ATTR_FLAG_OPTIONAL;
  buffer[offset++] = BGP_ATTR_MP_REACH_NLRI;

  u8 *mp_reach_len_ptr = (u8 *)(buffer + offset);
  offset += 1; /* Reserve for 1-byte length */
  u32 mp_reach_start = offset;

  /* AFI: L2VPN (25) */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (BGP_AFI_L2VPN);
  offset += 2;

  /* SAFI: EVPN (70) */
  buffer[offset++] = BGP_SAFI_EVPN;

  /* Next Hop Length */
  buffer[offset++] = 4; /* IPv4 next hop */

  /* Next Hop */
  ip4_address_t *next_hop = NULL;
  if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    next_hop = &route->mac_ip.next_hop;
  else if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    next_hop = &route->imet.next_hop;

  // Our next hop must be 4 bytes.
  if (next_hop)
    clib_memcpy (buffer + offset, next_hop, 4);
  offset += 4;

  /* Reserved */
  buffer[offset++] = 0;

  /* NLRI (Network Layer Reachability Information) */
  if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    {
      bgp_evpn_mac_ip_route_t *mac_ip = &route->mac_ip;

      /* Route Type */
      buffer[offset++] = BGP_EVPN_MAC_IP_ADVERTISEMENT;

      /* Length (compute total) - includes all fields AFTER the length byte */
      u8 nlri_len = 8 + 10 + 4 + 1 + 6 + 1 + 3; /* RD + ESI + Ethernet Tag + MAC Length + MAC + IP Length + MPLS Label */
      if (mac_ip->ip_len > 0)
        nlri_len += (mac_ip->ip_len / 8); /* IP Address bytes */

      buffer[offset++] = nlri_len;

      /* Route Distinguisher Type 1 (IP:Assigned) - 8 bytes */
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (1); /* Type 1 */
      offset += 2;
      *(u32 *)(buffer + offset) = mac_ip->rd_hi; /* Router ID (already in network byte order) */
      offset += 4;
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (mac_ip->rd_lo & 0xFFFF); /* VNI (lower 16 bits) */
      offset += 2;

      /* ESI (10 bytes) */
      clib_memcpy (buffer + offset, mac_ip->esi, 10);
      offset += 10;

      /* Ethernet Tag ID (4 bytes) */
      *(u32 *)(buffer + offset) = clib_host_to_net_u32 (mac_ip->ethernet_tag);
      offset += 4;

      /* MAC Address Length */
      buffer[offset++] = 48; /* 48 bits */

      /* MAC Address (6 bytes) */
      clib_memcpy (buffer + offset, mac_ip->mac_addr, 6);
      offset += 6;

      /* IP Address Length */
      buffer[offset++] = mac_ip->ip_len;

      /* IP Address (if present) */
      if (mac_ip->ip_len == 32)
        {
          clib_memcpy (buffer + offset, &mac_ip->ip_addr.ip4, 4);
          offset += 4;
        }
      else if (mac_ip->ip_len == 128)
        {
          clib_memcpy (buffer + offset, &mac_ip->ip_addr.ip6, 16);
          offset += 16;
        }

      /* Encode VNI directly for our VXLAN */
      u32 vni = mac_ip->vni;
      buffer[offset++] = (vni >> 16) & 0xFF;
      buffer[offset++] = (vni >> 8) & 0xFF;
      buffer[offset++] = vni & 0xFF;
    }
  else if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    {
      bgp_evpn_imet_route_t *imet = &route->imet;
      u8 ip_len_bytes = (imet->ip_len == 32) ? 4 : 16; /* IPv4 or IPv6 */

      /* Route Type */
      buffer[offset++] = BGP_EVPN_INCLUSIVE_MULTICAST;

      /* Length: 8 (RD) + 4 (tag) + 1 (ip_len_field) + ip_len_bytes (IP) */
      u8 nlri_length = 8 + 4 + 1 + ip_len_bytes;
      buffer[offset++] = nlri_length;

      /* Route Distinguisher Type 1 (IP:Assigned) - 8 bytes */
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (1); /* Type 1 */
      offset += 2;
      *(u32 *)(buffer + offset) = imet->rd_hi; /* Router ID (already in network byte order) */
      offset += 4;
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (imet->rd_lo & 0xFFFF); /* VNI (lower 16 bits) */
      offset += 2;

      /* Ethernet Tag ID (4 bytes) */
      *(u32 *)(buffer + offset) = clib_host_to_net_u32 (imet->ethernet_tag);
      offset += 4;

      /* IP Address Length (in bits) */
      buffer[offset++] = imet->ip_len; /* 32 for IPv4, 128 for IPv6 */

      /* Originating Router's IP Address */
      clib_memcpy (buffer + offset, &imet->originating_router_ip, ip_len_bytes);
      offset += ip_len_bytes;
    }

  *mp_reach_len_ptr = (u8)(offset - mp_reach_start);

  /* Set Total Path Attribute Length */
  attr_len = offset - attr_start;
  *(u16 *)attr_len_ptr = clib_host_to_net_u16 (attr_len);

  /* Build header */
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);

  /* Send */
  bgp_send_message (session, buffer, offset);

  if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
    vlib_log_info (bgp_main.log_class, "Sent EVPN UPDATE (type 2) to %U",
            format_ip4_address, &session->remote_addr);
  else if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    vlib_log_info (bgp_main.log_class, "Sent EVPN UPDATE (type 3) to %U",
            format_ip4_address, &session->remote_addr);
  else
    vlib_log_info (bgp_main.log_class, "Sent EVPN UPDATE (type %u) to %U",
            route->route_type, format_ip4_address, &session->remote_addr);
}

/* Parse BGP UPDATE message and add routes to RIB */
int
bgp_parse_update (bgp_session_t *session, u8 *data, u32 len)
{
  u32 offset = BGP_HEADER_LEN;

  if (len < BGP_HEADER_LEN + 4)
    {
      vlib_log_warn (bgp_main.log_class, "UPDATE message too short: %u bytes", len);
      return -1;
    }

  /* Withdrawn Routes Length */
  u16 withdrawn_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
  offset += 2;

  /* Parse withdrawn routes and remove from RIB */
  bgp_main_t *bm = &bgp_main;
  u32 withdrawn_end = offset + withdrawn_len;
  while (offset < withdrawn_end && offset < len)
    {
      if (offset + 1 > len)
        break;

      u8 prefix_len = data[offset++];
      u8 prefix_bytes = (prefix_len + 7) / 8;

      if (offset + prefix_bytes > withdrawn_end)
        break;

      ip4_address_t prefix = {0};
      clib_memcpy (&prefix, data + offset, prefix_bytes);
      offset += prefix_bytes;

      /* Delete route from RIB and FIB */
      if (bgp_rib_delete_entry (&prefix, prefix_len) == 0)
        {
          vlib_log_info (bgp_main.log_class, "Withdrawn route from peer %U: %U/%u",
                  format_ip4_address, &session->remote_addr,
                  format_ip4_address, &prefix, prefix_len);
        }
    }

  if (offset + 2 > len)
    {
      vlib_log_warn (bgp_main.log_class, "Invalid UPDATE message: offset exceeds length");
      return -1;
    }

  /* Total Path Attribute Length */
  u16 attr_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
  offset += 2;

  u32 attr_end = offset + attr_len;

  /* Parse path attributes */
  ip4_address_t next_hop = {0};
  u32 local_pref = 100;
  u8 origin = 0;
  u32 *as_path = NULL;

  while (offset < attr_end && offset < len)
    {
      u8 attr_flags = data[offset++];
      u8 attr_type = data[offset++];
      u16 attr_value_len;

      /* Check for extended length */
      if (attr_flags & BGP_ATTR_FLAG_EXTENDED)
        {
          attr_value_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
          offset += 2;
        }
      else
        {
          attr_value_len = data[offset++];
        }

      if (offset + attr_value_len > len)
        {
          vlib_log_warn (bgp_main.log_class, "Invalid attribute length in UPDATE");
          vec_free (as_path);
          return -1;
        }

      switch (attr_type)
        {
        case BGP_ATTR_ORIGIN:
          if (attr_value_len == 1)
            origin = data[offset];
          break;

        case BGP_ATTR_AS_PATH:
          {
            /* Parse AS_PATH */
            u32 path_offset = 0;
            while (path_offset < attr_value_len)
              {
                u8 segment_type = data[offset + path_offset++];
                u8 segment_length = data[offset + path_offset++];

                if (segment_type == 2) /* AS_SEQUENCE */
                  {
                    for (u32 i = 0; i < segment_length; i++)
                      {
                        u32 as_num;
                        /* Handle 2-byte and 4-byte AS numbers */
                        if (attr_value_len >= (segment_length * 4))
                          {
                            as_num = clib_net_to_host_u32 (
                              *(u32 *)(data + offset + path_offset));
                            path_offset += 4;
                          }
                        else
                          {
                            as_num = clib_net_to_host_u16 (
                              *(u16 *)(data + offset + path_offset));
                            path_offset += 2;
                          }
                        vec_add1 (as_path, as_num);
                      }
                  }
              }
          }
          break;

        case BGP_ATTR_NEXT_HOP:
          if (attr_value_len == 4)
            clib_memcpy (&next_hop, data + offset, 4);
          break;

        case BGP_ATTR_LOCAL_PREF:
          if (attr_value_len == 4)
            local_pref = clib_net_to_host_u32 (*(u32 *)(data + offset));
          break;

        case BGP_ATTR_MED:
          /* MED handling - store but not used in simple implementation */
          break;

        case BGP_ATTR_EXTENDED_COMMUNITIES:
          {
            /* Parse Extended Communities to extract Route Targets */
            /* Each extended community is 8 bytes */
            u32 ec_offset = 0;
            vec_validate (session->received_route_targets, 0);
            vec_reset_length (session->received_route_targets);

            while (ec_offset + 8 <= attr_value_len)
              {
                u8 ec_type = data[offset + ec_offset];
                u8 ec_subtype = data[offset + ec_offset + 1];

                /* Check for Route Target (Type 0x00 or 0x02, Subtype 0x02) */
                if ((ec_type == 0x00 || ec_type == 0x02) && ec_subtype == 0x02)
                  {
                    bgp_ext_community_t rt;
                    rt.type = ec_type;
                    rt.subtype = ec_subtype;

                    /* Parse AS:VNI format (2-byte AS) */
                    if (ec_type == 0x00)
                      {
                        rt.as = clib_net_to_host_u16 (*(u16 *)(data + offset + ec_offset + 2));
                        rt.val = clib_net_to_host_u32 (*(u32 *)(data + offset + ec_offset + 4));
                      }
                    /* Parse IP:VNI format (Type 0x01) or 4-byte AS format (Type 0x02) */
                    else if (ec_type == 0x02)
                      {
                        rt.as = clib_net_to_host_u32 (*(u32 *)(data + offset + ec_offset + 2));
                        rt.val = clib_net_to_host_u16 (*(u16 *)(data + offset + ec_offset + 6));
                      }

                    vec_add1 (session->received_route_targets, rt);

                    vlib_log_debug (bgp_main.log_class,
                                   "Parsed Route Target: AS=%u VNI=%u",
                                   rt.as, rt.val);
                  }

                ec_offset += 8;
              }
          }
          break;

        case BGP_ATTR_MP_REACH_NLRI:
          {
            /* Parse MP_REACH_NLRI for EVPN routes */
            u32 mp_offset = 0;

            /* AFI (2 bytes) */
            u16 afi = clib_net_to_host_u16 (*(u16 *)(data + offset + mp_offset));
            mp_offset += 2;

            /* SAFI (1 byte) */
            u8 safi = data[offset + mp_offset++];

            /* Check if this is L2VPN EVPN */
            if (afi != BGP_AFI_L2VPN || safi != BGP_SAFI_EVPN)
              {
                vlib_log_info (bgp_main.log_class, "Skipping MP_REACH_NLRI for AFI=%u SAFI=%u", afi, safi);
                break;
              }

            /* Next Hop Length */
            u8 nh_len = data[offset + mp_offset++];

            /* Next Hop (VTEP address) */
            ip4_address_t vtep_addr = {0};
            if (nh_len == 4)
              clib_memcpy (&vtep_addr, data + offset + mp_offset, 4);
            mp_offset += nh_len;

            /* Reserved (1 byte) */
            mp_offset++;

            /* Parse EVPN NLRI */
            while (mp_offset < attr_value_len)
              {
                /* Route Type */
                u8 route_type = data[offset + mp_offset++];

                /* Length */
                u8 route_len = data[offset + mp_offset++];

                u32 route_start = mp_offset;

                if (route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
                  {
                    /* Parse Type 2 MAC/IP Advertisement */
                    /* RD (8 bytes) */
                    mp_offset += 8; /* Skip RD */

                    /* ESI (10 bytes) - skip */
                    mp_offset += 10;

                    /* Ethernet Tag (4 bytes) - skip */
                    mp_offset += 4;

                    /* MAC Address Length (1 byte) - skip, always 48 bits */
                    mp_offset++;

                    /* MAC Address */
                    u8 mac_addr[6];
                    clib_memcpy (mac_addr, data + offset + mp_offset, 6);
                    mp_offset += 6;

                    /* IP Address Length (1 byte) */
                    u8 ip_len = data[offset + mp_offset++];

                    /* IP Address (if present) */
                    if (ip_len > 0)
                      {
                        u32 ip_bytes = (ip_len + 7) / 8;
                        mp_offset += ip_bytes;
                      }

                    /* MPLS Label (3 bytes) - contains VNI */
                    u32 label = 0;
                    if (mp_offset + 3 <= offset + route_start + route_len)
                      {
                        label = (data[offset + mp_offset] << 16) |
                                (data[offset + mp_offset + 1] << 8) |
                                (data[offset + mp_offset + 2]);
                        label = label >> 4; /* Remove bottom-of-stack bit */
                        mp_offset += 3;
                      }

                    u32 vni = label; /* In VXLAN EVPN, MPLS label typically maps to VNI */

                    /* Check if we have a matching Route Target subscription */
                    u8 rt_match = 0;
                    bgp_vni_bd_map_t *map;
                    vec_foreach (map, bm->vni_bd_maps)
                      {
                        /* Check if VNI matches */
                        if (map->vni == vni)
                          {
                            /* If no route-map configured, accept all routes for this VNI */
                            if (!map->route_map || vec_len (map->route_map->rt_list) == 0)
                              {
                                rt_match = 1;
                                break;
                              }

                            /* Check if any received RT matches our route-map */
                            bgp_ext_community_t *rt;
                            vec_foreach (rt, session->received_route_targets)
                              {
                                bgp_ext_community_t *our_rt;
                                vec_foreach (our_rt, map->route_map->rt_list)
                                  {
                                    if (rt->as == our_rt->as && rt->val == our_rt->val)
                                      {
                                        rt_match = 1;
                                        break;
                                      }
                                  }
                                if (rt_match)
                                  break;
                              }
                            if (rt_match)
                              break;
                          }
                      }

                    if (rt_match)
                      {
                        /* Install remote MAC into L2 FIB */
                        bgp_l2_install_remote_mac (vni, mac_addr, &vtep_addr);

                        vlib_log_info (bgp_main.log_class, "Received EVPN Type 2 from %U: MAC %02x:%02x:%02x:%02x:%02x:%02x VNI %u VTEP %U",
                                format_ip4_address, &session->remote_addr,
                                mac_addr[0], mac_addr[1], mac_addr[2],
                                mac_addr[3], mac_addr[4], mac_addr[5],
                                vni, format_ip4_address, &vtep_addr);
                      }
                    else
                      {
                        vlib_log_debug (bgp_main.log_class,
                                       "Received EVPN Type 2 from %U but no matching RT subscription for VNI %u",
                                       format_ip4_address, &session->remote_addr, vni);
                      }
                  }
                else if (route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
                  {
                    /* Type 3 - log but don't process for now */
                    vlib_log_info (bgp_main.log_class, "Received EVPN Type 3 (IMET) from %U",
                            format_ip4_address, &session->remote_addr);
                  }

                /* Move to next route in NLRI */
                mp_offset = route_start + route_len;
              }
          }
          break;

        case BGP_ATTR_MP_UNREACH_NLRI:
          {
            /* Parse MP_UNREACH_NLRI for EVPN route withdrawals */
            u32 mp_offset = 0;

            /* AFI (2 bytes) */
            u16 afi = clib_net_to_host_u16 (*(u16 *)(data + offset + mp_offset));
            mp_offset += 2;

            /* SAFI (1 byte) */
            u8 safi = data[offset + mp_offset++];

            /* Check if this is L2VPN EVPN */
            if (afi != BGP_AFI_L2VPN || safi != BGP_SAFI_EVPN)
              {
                vlib_log_info (bgp_main.log_class, "Skipping MP_UNREACH_NLRI for AFI=%u SAFI=%u", afi, safi);
                break;
              }

            /* Parse Withdrawn Routes NLRI */
            while (mp_offset < attr_value_len)
              {
                /* Route Type */
                u8 route_type = data[offset + mp_offset++];

                /* Length */
                u8 route_len = data[offset + mp_offset++];

                u32 route_start = mp_offset;

                if (route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
                  {
                    /* Parse Type 2 MAC/IP Advertisement Withdrawal */
                    /* RD (8 bytes) */
                    mp_offset += 8; /* Skip RD */

                    /* ESI (10 bytes) - skip */
                    mp_offset += 10;

                    /* Ethernet Tag (4 bytes) - skip */
                    mp_offset += 4;

                    /* MAC Address Length (1 byte) - skip, always 48 bits */
                    mp_offset++;

                    /* MAC Address */
                    u8 mac_addr[6];
                    clib_memcpy (mac_addr, data + offset + mp_offset, 6);
                    mp_offset += 6;

                    /* IP Address Length (1 byte) */
                    u8 ip_len = data[offset + mp_offset++];

                    /* IP Address (if present) */
                    if (ip_len > 0)
                      {
                        u32 ip_bytes = (ip_len + 7) / 8;
                        mp_offset += ip_bytes;
                      }

                    /* MPLS Label (3 bytes) - contains VNI */
                    u32 label = 0;
                    if (mp_offset + 3 <= offset + route_start + route_len)
                      {
                        label = (data[offset + mp_offset] << 16) |
                                (data[offset + mp_offset + 1] << 8) |
                                (data[offset + mp_offset + 2]);
                        label = label >> 4; /* Remove bottom-of-stack bit */
                        mp_offset += 3;
                      }

                    u32 vni = label; /* In VXLAN EVPN, MPLS label typically maps to VNI */

                    /* Check if we have a matching Route Target subscription */
                    u8 rt_match = 0;
                    bgp_vni_bd_map_t *map;
                    vec_foreach (map, bm->vni_bd_maps)
                      {
                        /* Check if VNI matches */
                        if (map->vni == vni)
                          {
                            /* If no route-map configured, accept all routes for this VNI */
                            if (!map->route_map || vec_len (map->route_map->rt_list) == 0)
                              {
                                rt_match = 1;
                                break;
                              }

                            /* Check if any received RT matches our route-map */
                            bgp_ext_community_t *rt;
                            vec_foreach (rt, session->received_route_targets)
                              {
                                bgp_ext_community_t *our_rt;
                                vec_foreach (our_rt, map->route_map->rt_list)
                                  {
                                    if (rt->as == our_rt->as && rt->val == our_rt->val)
                                      {
                                        rt_match = 1;
                                        break;
                                      }
                                  }
                                if (rt_match)
                                  break;
                              }
                            if (rt_match)
                              break;
                          }
                      }

                    if (rt_match)
                      {
                        /* Remove remote MAC from L2 FIB */
                        bgp_l2_remove_remote_mac (vni, mac_addr);

                        vlib_log_info (bgp_main.log_class,
                                      "Received EVPN Type 2 withdrawal from %U: "
                                      "MAC %02x:%02x:%02x:%02x:%02x:%02x VNI %u",
                                      format_ip4_address, &session->remote_addr,
                                      mac_addr[0], mac_addr[1], mac_addr[2],
                                      mac_addr[3], mac_addr[4], mac_addr[5],
                                      vni);
                      }
                    else
                      {
                        vlib_log_debug (bgp_main.log_class,
                                       "Received EVPN Type 2 withdrawal from %U but no matching RT subscription for VNI %u",
                                       format_ip4_address, &session->remote_addr, vni);
                      }
                  }
                else if (route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
                  {
                    /* Type 3 withdrawal - log for now */
                    vlib_log_info (bgp_main.log_class, "Received EVPN Type 3 (IMET) withdrawal from %U",
                            format_ip4_address, &session->remote_addr);
                  }

                /* Move to next route in withdrawn NLRI */
                mp_offset = route_start + route_len;
              }
          }
          break;

        default:
          vlib_log_info (bgp_main.log_class, "Skipping attribute type %u", attr_type);
          break;
        }

      offset += attr_value_len;
    }

  /* Parse NLRI (Network Layer Reachability Information) */
  while (offset < len)
    {
      if (offset + 1 > len)
        break;

      u8 prefix_len = data[offset++];
      u8 prefix_bytes = (prefix_len + 7) / 8;

      if (offset + prefix_bytes > len)
        {
          vlib_log_warn (bgp_main.log_class, "Invalid NLRI in UPDATE");
          vec_free (as_path);
          return -1;
        }

      ip4_address_t prefix = {0};
      clib_memcpy (&prefix, data + offset, prefix_bytes);
      offset += prefix_bytes;

      /* Check if soft-reconfiguration inbound is enabled for this peer */
      bgp_peer_config_t *peer = NULL;
      vec_foreach (peer, bm->peers)
        {
          if (peer->remote_addr.as_u32 == session->remote_addr.as_u32)
            {
              if (peer->soft_reconfig_inbound)
                {
                  /* Store in adj-RIB-in before applying policy */
                  bgp_store_adj_rib_in (session, &prefix, prefix_len,
                                       &next_hop, local_pref, origin, as_path);
                }
              break;
            }
        }

      /* Add route to RIB */
      bgp_rib_entry_t *entry = bgp_rib_add_entry (
        &prefix, prefix_len, &next_hop, local_pref, origin, as_path,
        session->session_index, BGP_RIB_SOURCE_PEER);

      if (entry)
        {
          /* Advertise to other peers */
          bgp_rib_advertise_to_peers (entry);

          vlib_log_info (bgp_main.log_class, "Added route from peer %U: %U/%u via %U",
                  format_ip4_address, &session->remote_addr,
                  format_ip4_address, &prefix, prefix_len,
                  format_ip4_address, &next_hop);
        }
    }

  vec_free (as_path);
  return 0;
}

/* Send UPDATE from RIB entry */
void
bgp_send_rib_update_announce (bgp_session_t *session, bgp_rib_entry_t *entry)
{
  u8 buffer[4096];
  u32 offset = BGP_HEADER_LEN;

  /* Withdrawn Routes Length (2 bytes) - no withdrawals */
  *(u16 *)(buffer + offset) = 0;
  offset += 2;

  /* Total Path Attribute Length - fill in later */
  u16 *attr_len_ptr = (u16 *)(buffer + offset);
  offset += 2;
  u32 attr_start = offset;

  /* Attribute: ORIGIN */
  buffer[offset++] = BGP_ATTR_FLAG_TRANSITIVE;
  buffer[offset++] = BGP_ATTR_ORIGIN;
  buffer[offset++] = 1;
  buffer[offset++] = entry->origin;

  /* Attribute: AS_PATH */
  buffer[offset++] = BGP_ATTR_FLAG_TRANSITIVE;
  buffer[offset++] = BGP_ATTR_AS_PATH;

  /* Build AS_PATH with our AS prepended */
  u32 as_path_len = (entry->as_path ? vec_len (entry->as_path) : 0) + 1;
  u32 as_path_bytes = 2 + (as_path_len * 2); /* segment header + 2 bytes per AS */

  buffer[offset++] = as_path_bytes;
  buffer[offset++] = 0x02; /* AS_SEQUENCE */
  buffer[offset++] = (u8) as_path_len;

  /* Add our local AS */
  buffer[offset++] = (u8) ((session->local_as >> 8) & 0xFF);
  buffer[offset++] = (u8) (session->local_as & 0xFF);

  /* Add rest of AS path */
  if (entry->as_path)
    {
      for (u32 i = 0; i < vec_len (entry->as_path); i++)
        {
          buffer[offset++] = (u8) ((entry->as_path[i] >> 8) & 0xFF);
          buffer[offset++] = (u8) (entry->as_path[i] & 0xFF);
        }
    }

  /* Attribute: NEXT_HOP */
  buffer[offset++] = BGP_ATTR_FLAG_TRANSITIVE;
  buffer[offset++] = BGP_ATTR_NEXT_HOP;
  buffer[offset++] = 4;
  clib_memcpy (buffer + offset, &entry->next_hop, 4);
  offset += 4;


  /* Set Total Path Attribute Length */
  u16 attr_len = offset - attr_start;
  *attr_len_ptr = clib_host_to_net_u16 (attr_len);

  /* NLRI (Network Layer Reachability Information) */
  buffer[offset++] = entry->prefix_len;

  u8 prefix_bytes = (entry->prefix_len + 7) / 8;
  ip4_address_t nlri_prefix;
  nlri_prefix.as_u32 = entry->prefix.as_u32;
  if (entry->prefix_len == 0)
    nlri_prefix.as_u32 = 0;
  else
    {
      u32 mask = clib_host_to_net_u32 (~((1u << (32 - entry->prefix_len)) - 1));
      nlri_prefix.as_u32 &= mask;
    }
  clib_memcpy (buffer + offset, &nlri_prefix, prefix_bytes);
  offset += prefix_bytes;

  /* Build header */
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);

  /* Send */
  bgp_send_message (session, buffer, offset);

    vlib_log_info (bgp_main.log_class, "Sent UPDATE for %U/%u to %U",
      format_ip4_address, &nlri_prefix, entry->prefix_len,
          format_ip4_address, &session->remote_addr);
}

/* Handle ROUTE-REFRESH request from peer */
void
bgp_handle_route_refresh (bgp_session_t *session, u16 afi, u8 safi)
{
  bgp_main_t *bm = &bgp_main;

  vlib_log_info (bgp_main.log_class,
                "Processing ROUTE-REFRESH from %U (AFI=%u, SAFI=%u)",
                format_ip4_address, &session->remote_addr, afi, safi);

  /* Handle IPv4 Unicast */
  if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
    {
      /* Re-advertise all IPv4 unicast prefixes from the prefix pool */
      bgp_prefix_t *prefix;
      vec_foreach (prefix, bm->prefix_pool)
        {
          bgp_send_update_announce (session, prefix);
        }

      vlib_log_info (bgp_main.log_class,
                    "Re-advertised %u IPv4 unicast prefixes to %U",
                    vec_len (bm->prefix_pool),
                    format_ip4_address, &session->remote_addr);
    }
  /* Handle L2VPN EVPN */
  else if (afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN)
    {
      /* Re-advertise all EVPN routes */
      bgp_evpn_route_t *evpn_route;
      vec_foreach (evpn_route, bm->evpn_route_pool)
        {
          bgp_send_evpn_update_announce (session, evpn_route);
        }

      vlib_log_info (bgp_main.log_class,
                    "Re-advertised %u EVPN routes to %U",
                    vec_len (bm->evpn_route_pool),
                    format_ip4_address, &session->remote_addr);
    }
  else
    {
      vlib_log_warn (bgp_main.log_class,
                    "ROUTE-REFRESH for unsupported AFI/SAFI (%u/%u) from %U",
                    afi, safi, format_ip4_address, &session->remote_addr);
    }
}

