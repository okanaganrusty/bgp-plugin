#include <bgp_evpn/bgp.h>
#include <vnet/session/session.h>
#include <vlib/threads.h>

/* BGP Header Format:
 * 16 bytes: Marker (all ones)
 * 2 bytes: Length
 * 1 byte: Type
 */

void
bgp_build_header (u8 *buffer, u16 length, u8 type)
{
  /* Marker - 16 bytes of 0xFF */
  clib_memset (buffer, 0xFF, BGP_MARKER_SIZE);

  /* Length - 2 bytes */
  *(u16 *)(buffer + 16) = clib_host_to_net_u16 (length);

  /* Type - 1 byte */
  buffer[18] = type;
}

/* Enqueue as much as fits; returns the bytes taken (never a partial
 * failure: the caller keeps the rest, in order). */
static u32
bgp_tx_enqueue (bgp_session_t *session, u8 *data, u32 len)
{
  svm_fifo_t *f = session->tx_fifo;
  u32 n = clib_min (len, svm_fifo_max_enqueue_prod (f));
  int rv;

  /* The rest goes when the fifo is empty (bgp_tx_evt). Asked for before the
   * fifo is filled: a worker may drain it at once. */
  if (n < len)
    svm_fifo_add_want_deq_ntf (f, SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  if (!n)
    return 0;
  rv = svm_fifo_enqueue (f, n, data);
  if (rv <= 0)
    return 0;
  /* Notify the owning thread of available data (by handle: thread-safe) */
  if (svm_fifo_set_event (f))
    session_program_tx_io_evt (session->vpp_session_handle, SESSION_IO_EVT_TX);
  return rv;
}

/* Send what is queued in tx_pending. Returns 1 while some is left (a
 * dequeue notification is then armed, see bgp_app_tx_callback). */
int
bgp_session_tx_flush (bgp_session_t *session)
{
  u32 left, n;

  if (session->vpp_session_handle == SESSION_INVALID_HANDLE ||
      !session->tx_fifo)
    {
      vec_reset_length (session->tx_pending);
      session->tx_pending_off = 0;
      return 0;
    }
  left = vec_len (session->tx_pending) - session->tx_pending_off;
  if (!left)
    return 0;
  n = bgp_tx_enqueue (session, session->tx_pending + session->tx_pending_off,
		      left);
  session->tx_pending_off += n;
  if (session->tx_pending_off == vec_len (session->tx_pending))
    {
      vec_reset_length (session->tx_pending);
      session->tx_pending_off = 0;
      /* Give back a large backlog's memory */
      if (vec_mem_size (session->tx_pending) > (1 << 20))
	vec_free (session->tx_pending);
      return 0;
    }
  /* Compact once the sent part is the larger half */
  if (session->tx_pending_off > vec_len (session->tx_pending) / 2)
    {
      vec_delete (session->tx_pending, session->tx_pending_off, 0);
      session->tx_pending_off = 0;
    }
  return 1;
}

static int
bgp_send_message (bgp_session_t *session, u8 *data, u32 len)
{
  /* BGP thread only. Uses the fifo kept at attach time rather than looking the
   * VPP session up, because that lives in another thread's pool. */
  if (session->vpp_session_handle == SESSION_INVALID_HANDLE ||
      !session->tx_fifo || session->tx_overflow)
    return -1;

  /* Behind a backlog: queue, so messages stay in order. */
  u32 sent = 0;
  if (vec_len (session->tx_pending) == session->tx_pending_off)
    sent = bgp_tx_enqueue (session, data, len);
  if (sent == len)
    return 0;

  /* The rest waits for TCP to drain the fifo. A whole message or the tail of
   * one: the stream never loses or reorders bytes. */
  if (vec_len (session->tx_pending) - session->tx_pending_off + (len - sent) >
      BGP_TX_BACKLOG_MAX)
    {
      vlib_log_err (bgp_get_main ()->log_class,
		    "Peer %U: more than %u MB queued for sending (the peer "
		    "reads too slowly): resetting the session",
		    format_bgp_addr, &session->remote_addr,
		    BGP_TX_BACKLOG_MAX >> 20);
      session->tx_overflow = 1;
      return -1;
    }
  vec_add (session->tx_pending, data + sent, len - sent);
  session->tx_backlog_peak =
    clib_max (session->tx_backlog_peak,
	      vec_len (session->tx_pending) - session->tx_pending_off);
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

  /* My AS (2 bytes): AS_TRANS above 65535, the real one is in the 4-octet
   * AS capability (RFC 6793) */
  u16 my_as = session->local_as > 65535 ? BGP_AS_TRANS : session->local_as;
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

  /* Address families: only those configured for the peer (both by
   * default). The peer config is also read below for ADD-PATH. */
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  u8 afi_ipv4 = peer ? peer->afi_ipv4_unicast : 1;
  u8 afi_evpn = peer ? peer->afi_l2vpn_evpn : 1;

  /* Capability: Multiprotocol Extensions for IPv4 Unicast */
  if (afi_ipv4)
  {
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 6; /* Length */
  buffer[offset++] = 1; /* Capability Code: Multiprotocol */
  buffer[offset++] = 4; /* Capability Length */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV4);
  offset += 2;
  buffer[offset++] = 0; /* Reserved */
  buffer[offset++] = BGP_SAFI_UNICAST;
  }

  /* Capability: Multiprotocol Extensions for L2VPN EVPN */
  if (afi_evpn)
  {
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 6; /* Length */
  buffer[offset++] = 1; /* Capability Code: Multiprotocol */
  buffer[offset++] = 4; /* Capability Length */
  *(u16 *)(buffer + offset) = clib_host_to_net_u16 (BGP_AFI_L2VPN);
  offset += 2;
  buffer[offset++] = 0; /* Reserved */
  buffer[offset++] = BGP_SAFI_EVPN;
  }

  /* Capability: Multiprotocol Extensions for IPv6 Unicast (RFC 4760), when
   * configured for the peer */
  if (peer && peer->afi_ipv6_unicast)
    {
      buffer[offset++] = 2;
      buffer[offset++] = 6;
      buffer[offset++] = 1;
      buffer[offset++] = 4;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV6);
      offset += 2;
      buffer[offset++] = 0;
      buffer[offset++] = BGP_SAFI_UNICAST;
    }

  /* Capability: Extended Next Hop Encoding (RFC 8950): IPv4 unicast NLRI
   * with an IPv6 next hop */
  if (peer && peer->ext_nexthop && afi_ipv4)
    {
      buffer[offset++] = 2;
      buffer[offset++] = 8;
      buffer[offset++] = BGP_CAP_EXT_NEXTHOP;
      buffer[offset++] = 6;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV4);
      *(u16 *) (buffer + offset + 2) = clib_host_to_net_u16 (BGP_SAFI_UNICAST);
      *(u16 *) (buffer + offset + 4) = clib_host_to_net_u16 (BGP_AFI_IPV6);
      offset += 6;
    }

  /* Capability: Extended Message (RFC 8654): we accept UPDATEs up to
   * 65535 octets (ours stay within 4096) */
  buffer[offset++] = 2;
  buffer[offset++] = 2;
  buffer[offset++] = BGP_CAP_EXT_MESSAGE;
  buffer[offset++] = 0;

  /* Capability: Route Refresh (RFC 2918) */
  buffer[offset++] = 2; /* Type: Capability */
  buffer[offset++] = 2; /* Length */
  buffer[offset++] = BGP_CAP_ROUTE_REFRESH; /* Capability Code: Route Refresh */
  buffer[offset++] = 0; /* Capability Length */

  /* Capability: Enhanced Route Refresh (RFC 7313) */
  buffer[offset++] = 2;
  buffer[offset++] = 2;
  buffer[offset++] = BGP_CAP_ENHANCED_RR;
  buffer[offset++] = 0;

  /* Capability: 4-octet AS numbers (RFC 6793) */
  buffer[offset++] = 2;
  buffer[offset++] = 6;
  buffer[offset++] = BGP_CAP_AS4;
  buffer[offset++] = 4;
  *(u32 *) (buffer + offset) = clib_host_to_net_u32 (session->local_as);
  offset += 4;

  /* Capability: ADD-PATH (RFC 7911) for L2VPN EVPN and IPv4 unicast, as
   * configured */
  session->local_addpath_evpn = peer && afi_evpn ? peer->addpath_evpn : 0;
  session->local_addpath_ipv4 =
    peer && peer->afi_ipv4_unicast ? peer->addpath_ipv4 : 0;
  session->local_addpath_ipv6 =
    peer && peer->afi_ipv6_unicast ? peer->addpath_ipv6 : 0;
  if (session->local_addpath_evpn || session->local_addpath_ipv4 ||
      session->local_addpath_ipv6)
    {
      u8 n = (session->local_addpath_evpn != 0) +
	     (session->local_addpath_ipv4 != 0) +
	     (session->local_addpath_ipv6 != 0);
      buffer[offset++] = 2;	/* Type: Capability */
      buffer[offset++] = 2 + 4 * n; /* Length */
      buffer[offset++] = BGP_CAP_ADD_PATH;
      buffer[offset++] = 4 * n; /* AFI(2) SAFI(1) Send/Receive(1) each */
      if (session->local_addpath_ipv4)
	{
	  *(u16 *) (buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV4);
	  offset += 2;
	  buffer[offset++] = BGP_SAFI_UNICAST;
	  buffer[offset++] = session->local_addpath_ipv4;
	}
      if (session->local_addpath_ipv6)
	{
	  *(u16 *) (buffer + offset) = clib_host_to_net_u16 (BGP_AFI_IPV6);
	  offset += 2;
	  buffer[offset++] = BGP_SAFI_UNICAST;
	  buffer[offset++] = session->local_addpath_ipv6;
	}
      if (session->local_addpath_evpn)
	{
	  *(u16 *) (buffer + offset) = clib_host_to_net_u16 (BGP_AFI_L2VPN);
	  offset += 2;
	  buffer[offset++] = BGP_SAFI_EVPN;
	  buffer[offset++] = session->local_addpath_evpn;
	}
    }

  /* Capability: Graceful Restart (RFC 4724) */
  offset = bgp_gr_put_capability (session, buffer, offset);

  /* Set optional parameter length */
  opt_param_len = offset - (opt_len_ptr - buffer) - 1;
  *opt_len_ptr = opt_param_len;

  /* Build header */
  bgp_build_header (buffer, offset, BGP_MSG_OPEN);

  vlib_log_info (bgp_get_main ()->log_class,
                "Sending OPEN to peer %U (local-AS: %u, hold-time: %u, "
                "keepalive-time: %u, router-id: %U)",
                format_bgp_addr, &session->remote_addr,
                session->local_as,
                session->hold_time,
                session->keepalive_time,
                format_ip4_address, &session->local_bgp_id);

  vec_reset_length (session->bmp_open_tx);
  vec_add (session->bmp_open_tx, buffer, offset);
  bgp_send_message (session, buffer, offset);
}

void
bgp_send_keepalive (bgp_session_t *session)
{
  u8 buffer[BGP_HEADER_LEN];

  /* KEEPALIVE is just a header */
  bgp_build_header (buffer, BGP_HEADER_LEN, BGP_MSG_KEEPALIVE);

  vlib_log_debug (bgp_get_main ()->log_class, "Sending BGP KEEPALIVE to %U",
          format_bgp_addr, &session->remote_addr);

  bgp_send_message (session, buffer, BGP_HEADER_LEN);
  session->last_keepalive_sent = vlib_time_now (vlib_get_main ());
}

static void
bgp_send_route_refresh_subtype (bgp_session_t *session, u16 afi, u8 subtype,
				u8 safi)
{
  u8 buffer[BGP_HEADER_LEN + 4];

  /* AFI(2) Subtype(1, RFC 7313; reserved in RFC 2918) SAFI(1) */
  *(u16 *) (buffer + BGP_HEADER_LEN) = clib_host_to_net_u16 (afi);
  buffer[BGP_HEADER_LEN + 2] = subtype;
  buffer[BGP_HEADER_LEN + 3] = safi;
  bgp_build_header (buffer, BGP_HEADER_LEN + 4, BGP_MSG_ROUTE_REFRESH);
  bgp_send_message (session, buffer, BGP_HEADER_LEN + 4);
}

/* Ask the peer to re-send its routes. Returns -1 if the peer did not
 * advertise Route Refresh. */
int
bgp_send_route_refresh (bgp_session_t *session, u16 afi, u8 safi)
{
  if (!session->peer_route_refresh)
    return -1;
  vlib_log_info (bgp_get_main ()->log_class, "Sending ROUTE-REFRESH to %U (AFI=%u, SAFI=%u)",
		 format_bgp_addr, &session->remote_addr, afi, safi);
  bgp_send_route_refresh_subtype (session, afi, BGP_RR_NORMAL, safi);
  return 0;
}

/* End-of-RIB marker (RFC 4724 section 2): an empty UPDATE for IPv4 unicast,
 * an MP_UNREACH_NLRI with no NLRI for other AFI/SAFIs. */
void
bgp_send_end_of_rib (bgp_session_t *session, u16 afi, u8 safi)
{
  u8 buffer[BGP_HEADER_LEN + 4 + 6];
  u32 offset = BGP_HEADER_LEN;

  *(u16 *) (buffer + offset) = 0; /* withdrawn length */
  offset += 2;
  if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
    {
      *(u16 *) (buffer + offset) = 0;
      offset += 2;
    }
  else
    {
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (6);
      offset += 2;
      buffer[offset++] = BGP_ATTR_FLAG_OPTIONAL;
      buffer[offset++] = BGP_ATTR_MP_UNREACH_NLRI;
      buffer[offset++] = 3;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (afi);
      offset += 2;
      buffer[offset++] = safi;
    }
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);
  bgp_send_message (session, buffer, offset);
}

void
bgp_send_notification (bgp_session_t *session, u8 error_code, u8 error_subcode)
{
  u8 buffer[BGP_HEADER_LEN + 2 + 1 + 255];
  u32 len = BGP_HEADER_LEN + 2;
  bgp_main_t *bm = bgp_get_main ();

  /* NOTIFICATION format:
   * 1 byte: Error code
   * 1 byte: Error subcode
   */

  buffer[BGP_HEADER_LEN] = error_code;
  buffer[BGP_HEADER_LEN + 1] = error_subcode;

  /* RFC 9003: Administrative Shutdown / Reset with a message (length, then
   * UTF-8, at most 255 octets) */
  if (error_code == BGP_ERR_CEASE &&
      (error_subcode == BGP_ERR_CEASE_ADMIN_SHUTDOWN ||
       error_subcode == BGP_ERR_CEASE_ADMIN_RESET) &&
      vec_len (bm->shutdown_msg))
    {
      u8 n = clib_min (vec_len (bm->shutdown_msg), 255);
      buffer[len++] = n;
      clib_memcpy (buffer + len, bm->shutdown_msg, n);
      len += n;
      bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
      if (peer)
	{
	  vec_reset_length (peer->shutdown_tx);
	  vec_add (peer->shutdown_tx, bm->shutdown_msg, n);
	}
    }

  bgp_build_header (buffer, len, BGP_MSG_NOTIFICATION);
  bgp_bmp_notification (session, buffer, len, 1);

  session->last_error_code = error_code;
  session->last_error_subcode = error_subcode;
  session->notified = 1;

  vlib_log_warn (bgp_get_main ()->log_class, "Sending BGP NOTIFICATION to %U (code=%u, subcode=%u)",
          format_bgp_addr, &session->remote_addr, error_code, error_subcode);

  bgp_send_message (session, buffer, len);
}

/* Append one attribute to a pass-on list (see bgp_rib_entry_t), with the
 * shortest length field. Past BGP_PASS_ATTRS_MAX bytes it is dropped. */
static void
bgp_pass_attr_add (u8 **v, u8 flags, u8 type, u8 *val, u16 len)
{
  u8 hdr[4];
  u32 h = 0;

  if (vec_len (*v) + len + 4 > BGP_PASS_ATTRS_MAX)
    return;
  flags &= ~BGP_ATTR_FLAG_EXTENDED;
  if (len > 255)
    flags |= BGP_ATTR_FLAG_EXTENDED;
  hdr[h++] = flags;
  hdr[h++] = type;
  if (len > 255)
    {
      *(u16 *) (hdr + h) = clib_host_to_net_u16 (len);
      h += 2;
    }
  else
    hdr[h++] = len;
  vec_add (*v, hdr, h);
  if (len)
    vec_add (*v, val, len);
}

/* Write a pass-on list into an UPDATE. AGGREGATOR is stored with a 4-octet
 * AS: to a 2-octet speaker it goes as AS_TRANS plus AS4_AGGREGATOR. */
static u32
bgp_put_pass_attrs (bgp_session_t *session, u8 *buffer, u32 offset, u8 *pass)
{
  u32 o = 0, h, len;
  u8 *val;

  for (; (h = bgp_pass_next (pass, o, &val, &len)); o += h + len)
    {
      u8 flags = pass[o], type = pass[o + 1];

      /* Route reflection attributes: written by bgp_rr_put_attrs */
      if (type == BGP_ATTR_ORIGINATOR_ID || type == BGP_ATTR_CLUSTER_LIST)
	;
      else if (type == BGP_ATTR_AGGREGATOR && len == 8 && !session->as4)
	{
	  u32 as = clib_net_to_host_u32 (*(u32 *) val);
	  buffer[offset++] = flags;
	  buffer[offset++] = type;
	  buffer[offset++] = 6;
	  *(u16 *) (buffer + offset) =
	    clib_host_to_net_u16 (as > 65535 ? BGP_AS_TRANS : as);
	  clib_memcpy (buffer + offset + 2, val + 4, 4);
	  offset += 6;
	  if (as > 65535)
	    {
	      buffer[offset++] = flags;
	      buffer[offset++] = BGP_ATTR_AS4_AGGREGATOR;
	      buffer[offset++] = 8;
	      clib_memcpy (buffer + offset, val, 8);
	      offset += 8;
	    }
	}
      else
	{
	  clib_memcpy (buffer + offset, pass + o, h + len);
	  offset += h + len;
	}
    }
  return offset;
}

/* Parse the segments of an AS_PATH or AS4_PATH with width-octet ASNs.
 * AS_SEQUENCE members go to *seq in order, AS_SET members to *set;
 * confederation segments (3, 4) are skipped. *first_seq: the first segment
 * is a sequence. Returns -1 if malformed (RFC 7606 7.2). */
static int
bgp_parse_as_segments (u8 *v, u32 len, u8 width, u32 **seq, u32 **set,
		       u8 *first_seq, u32 **confed)
{
  u32 off = 0;
  u8 first = 1;

  while (off < len)
    {
      if (off + 2 > len)
	return -1;
      u8 type = v[off], n = v[off + 1];
      off += 2;
      if (!n || type < 1 || type > 4 || off + n * width > len)
	return -1;
      if (first && first_seq)
	*first_seq = type == 2;
      first = 0;
      for (u32 i = 0; i < n; i++, off += width)
	{
	  u32 as = width == 4 ? clib_net_to_host_u32 (*(u32 *) (v + off)) :
				clib_net_to_host_u16 (*(u16 *) (v + off));
	  if (type == 2)
	    vec_add1 (*seq, as);
	  else if (type == 1)
	    vec_add1 (*set, as);
	  else if (confed)
	    vec_add1 (*confed, as); /* RFC 5065 AS_CONFED_SEQUENCE / SET */
	}
    }
  return 0;
}

/* An AS_PATH or AS4_PATH attribute: an AS_CONFED_SEQUENCE (if confed has
 * any) then an AS_SEQUENCE (if seq has any). width 2 writes AS_TRANS for
 * an AS above 65535. A segment has at most 255 ASNs: more go into another one
 * of the same type (RFC 4271 5.1.2). A path too long for the attribute's length
 * is too long for any UPDATE: bgp_update_fits. */
static u32
bgp_put_as_segments (u8 *buffer, u32 offset, u8 flags, u8 type, u32 *confed,
		     u32 *seq, u8 width)
{
  u32 *segs[2] = { confed, seq }, n[2] = { vec_len (confed), vec_len (seq) };
  u32 len = width * (n[0] + n[1]) + 2 * ((n[0] + 254) / 255 + (n[1] + 254) / 255);

  if (len > 255)
    flags |= BGP_ATTR_FLAG_EXTENDED;
  buffer[offset++] = flags;
  buffer[offset++] = type;
  if (flags & BGP_ATTR_FLAG_EXTENDED)
    {
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (len);
      offset += 2;
    }
  else
    buffer[offset++] = len;
  for (int g = 0; g < 2; g++)
    {
      for (u32 i = 0; i < n[g]; i++)
	{
	  u32 as = segs[g][i];
	  if (i % 255 == 0)
	    {
	      buffer[offset++] = g ? 0x02 /* AS_SEQUENCE */ : 0x03 /* CONFED */;
	      buffer[offset++] = (u8) clib_min (n[g] - i, 255);
	    }
	  if (width == 4)
	    {
	      *(u32 *) (buffer + offset) = clib_host_to_net_u32 (as);
	      offset += 4;
	    }
	  else
	    {
	      *(u16 *) (buffer + offset) =
		clib_host_to_net_u16 (as > 65535 ? BGP_AS_TRANS : as);
	      offset += 2;
	    }
	}
    }
  return offset;
}

static u32 bgp_put_as_path_confed (bgp_session_t *session, u8 *buffer,
				   u32 offset, u32 *confed, u32 n_confed,
				   u32 *path, i64 lp);

static inline int
bgp_as_is_private (u32 as)
{
  return (as >= 64512 && as <= 65534) ||
	 (as >= 4200000000u && as <= 4294967294u);
}

/* AS_PATH and, to internal peers, LOCAL_PREF (RFC 4271 5.1.2, 5.1.5).
 *   iBGP: the route's path unchanged (empty for routes we originate), with
 *         its confederation segments; LOCAL_PREF: the route's, else the
 *         peer's local-pref.
 *   Confederation peer (RFC 5065): our member AS in front of the
 *         AS_CONFED_SEQUENCE, the rest unchanged; LOCAL_PREF too.
 *   eBGP: confederation segments removed; our AS (the confederation
 *         identifier, or the peer's local-as, then our real AS with
 *         dual-as), then the route's path, without private ASNs with
 *         remove-private-as; no LOCAL_PREF.
 * 4-octet ASNs when the session negotiated them; otherwise 2-octet, with
 * AS_TRANS for an AS above 65535 and the real AS_SEQUENCE in AS4_PATH (RFC
 * 6793 4.2.2; confederation segments are not put there). path: the ASNs of
 * a route learned from a peer (the first confed_len from its
 * AS_CONFED_SEQUENCE), NULL for one we originate. lp: its LOCAL_PREF, 0 for
 * ours. Returns the new offset. */
static u32
bgp_put_as_path_local_pref (bgp_session_t *session, u8 *buffer, u32 offset,
			    u32 *path, i64 lp)
{
  return bgp_put_as_path_confed (session, buffer, offset, 0, 0, path, lp);
}

static u32
bgp_put_as_path_confed (bgp_session_t *session, u8 *buffer, u32 offset,
			u32 *confed, u32 n_confed, u32 *path, i64 lp)
{
  bgp_main_t *bm = bgp_get_main ();
  int ibgp = bgp_session_is_ibgp (session);
  int cpeer = bgp_session_is_confed (session);
  static u32 *cs, *seq; /* main thread only */
  u32 i, n_path = vec_len (path);
  u8 big = 0;

  vec_reset_length (cs);
  vec_reset_length (seq);
  if (ibgp || cpeer)
    {
      if (cpeer)
	vec_add1 (cs, bm->local_as);
      vec_add (cs, confed, n_confed);
      vec_add (seq, path, n_path);
    }
  else
    {
      bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
      u8 rp = peer ? peer->remove_private : 0;
      vec_add1 (seq, session->local_as);
      if (peer && peer->local_as_dual && !bm->confed_id &&
	  session->local_as != bm->local_as)
	vec_add1 (seq, bm->local_as);
      if (rp == 1) /* only a path of private ASNs goes */
	{
	  for (i = 0; i < n_path && bgp_as_is_private (path[i]); i++)
	    ;
	  if (i == n_path)
	    n_path = 0;
	}
      for (i = 0; i < n_path; i++)
	if (rp != 2 || !bgp_as_is_private (path[i]))
	  vec_add1 (seq, path[i]);
    }

  offset = bgp_put_as_segments (buffer, offset, BGP_ATTR_FLAG_TRANSITIVE,
				BGP_ATTR_AS_PATH, cs, seq,
				session->as4 ? 4 : 2);
  if (!session->as4)
    {
      for (i = 0; i < vec_len (seq) && !big; i++)
	big = seq[i] > 65535;
      if (big)
	offset = bgp_put_as_segments (
	  buffer, offset, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE,
	  BGP_ATTR_AS4_PATH, 0, seq, 4);
    }

  if (ibgp || cpeer)
    {
      u32 v = clib_host_to_net_u32 (lp >= 0 ? (u32) lp : session->local_pref);
      buffer[offset++] = BGP_ATTR_FLAG_TRANSITIVE;
      buffer[offset++] = BGP_ATTR_LOCAL_PREF;
      buffer[offset++] = 4;
      clib_memcpy (buffer + offset, &v, 4);
      offset += 4;
    }
  return offset;
}

/* Extended Communities with these route targets; nothing if there are none.
 * Non-transitive ones (type bit 0x40) stay within the AS (RFC 4360). At most
 * 255, to fit the UPDATE. Returns the new offset. */
static u32
bgp_put_rt_attribute (bgp_session_t *session, u8 *buffer, u32 offset,
		      bgp_ext_community_t *rts)
{
  bgp_ext_community_t *rt;
  u32 start = offset, n = 0;
  u16 *len;

  buffer[offset++] =
    BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED;
  buffer[offset++] = BGP_ATTR_EXTENDED_COMMUNITIES;
  len = (u16 *) (buffer + offset);
  offset += 2;
  vec_foreach (rt, rts)
    {
      if (n == 255 || ((rt->type & 0x40) && !bgp_session_is_ibgp (session)))
	continue;
      offset = bgp_evpn_put_rt (buffer, offset, rt);
      n++;
    }
  if (!n)
    return start;
  *len = clib_host_to_net_u16 (n * 8);
  return offset;
}

/* ---- pieces of an UPDATE: each returns the offset after what it wrote ---- */

/* Path attributes start here: after the header, Withdrawn Routes Length (0) and
 * Total Path Attribute Length */
#define BGP_UPDATE_ATTRS (BGP_HEADER_LEN + 4)

static inline u32
bgp_put_u16 (u8 *buffer, u32 offset, u16 v)
{
  *(u16 *) (buffer + offset) = clib_host_to_net_u16 (v);
  return offset + 2;
}

static inline u32
bgp_put_u32 (u8 *buffer, u32 offset, u32 v)
{
  *(u32 *) (buffer + offset) = clib_host_to_net_u32 (v);
  return offset + 4;
}

/* An attribute's header; the value (len octets) follows */
static inline u32
bgp_put_attr (u8 *buffer, u32 offset, u8 flags, u8 type, u8 len)
{
  buffer[offset++] = flags;
  buffer[offset++] = type;
  buffer[offset++] = len;
  return offset;
}

static inline u32
bgp_put_origin (u8 *buffer, u32 offset, u8 origin)
{
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_ORIGIN, 1);
  buffer[offset++] = origin;
  return offset;
}

static inline u32
bgp_put_next_hop (u8 *buffer, u32 offset, ip4_address_t nh)
{
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_NEXT_HOP, 4);
  return bgp_put_u32 (buffer, offset, clib_net_to_host_u32 (nh.as_u32));
}

static inline u32
bgp_put_med (u8 *buffer, u32 offset, u32 med)
{
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_OPTIONAL, BGP_ATTR_MED, 4);
  return bgp_put_u32 (buffer, offset, med);
}

/* An IPv4 prefix, with its path ID for an ADD-PATH peer */
static u32
bgp_put_ipv4_nlri (bgp_session_t *session, u8 *buffer, u32 offset,
		   ip4_address_t prefix, u8 len, u32 path_id)
{
  if (session->addpath_tx_ipv4)
    offset = bgp_put_u32 (buffer, offset, path_id);
  buffer[offset++] = len;
  ip4_address_normalize (&prefix, len);
  /* 0-4 bytes: a plain loop. clib_memcpy's inlined wide copies read past
   * the 4-byte prefix, which -O3 rejects (-Wmaybe-uninitialized). */
  for (u32 i = 0; i < (len + 7) / 8; i++)
    buffer[offset++] = prefix.as_u8[i];
  return offset;
}

/* A buffer to build an UPDATE in: room for the longest one we can make, with
 * these pass-on attributes (the route-policy's communities included) and n_as
 * ASNs in the route's path; no other part grows without a limit. An ASN takes 4
 * octets, or 2 in AS_PATH and 4 in AS4_PATH, and its segments' headers less
 * than 1. The rest: the ASNs we add, 255 route targets (2044), under 500 more.
 * It can be longer than the peer takes: bgp_update_fits. Main thread only,
 * valid until the next call. */
#define BGP_UPDATE_BUFFER_FIXED 8192

static u8 *
bgp_update_buffer (u8 *pass_attrs, u32 n_as)
{
  static u8 *buffer;

  vec_validate (buffer,
		BGP_UPDATE_BUFFER_FIXED + vec_len (pass_attrs) + 7 * n_as);
  return buffer;
}

/* May the peer get an UPDATE of len octets? 4096, or 65535 when both ends have
 * the Extended Message capability (RFC 8654). If not the route is not sent,
 * and what the peer had is withdrawn (RFC 8654 4). */
static int
bgp_update_fits (bgp_session_t *session, u32 len)
{
  u32 max = session->ext_msg ? BGP_MAX_EXT_MESSAGE_SIZE : BGP_MAX_MESSAGE_SIZE;

  if (len <= max)
    return 1;
  vlib_log_warn (bgp_get_main ()->log_class,
		 "a route is not sent to %U: its UPDATE has %u octets, the "
		 "peer takes %u",
		 format_bgp_addr, &session->remote_addr, len, max);
  return 0;
}

/* The attributes end at attrs_end, the UPDATE at offset: fill in the lengths
 * and send it */
static void
bgp_update_send (bgp_session_t *session, u8 *buffer, u32 attrs_end, u32 offset)
{
  bgp_put_u16 (buffer, BGP_HEADER_LEN, 0); /* no withdrawn routes */
  bgp_put_u16 (buffer, BGP_HEADER_LEN + 2, attrs_end - BGP_UPDATE_ATTRS);
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);
  bgp_send_message (session, buffer, offset);
}

/* An IPv4 route can't go to an IPv6 peer: no IPv4 address to give as next hop.
 * It may have had it before (next-hop-self turned on). */
static void
bgp_no_ipv4_next_hop (bgp_session_t *session, ip4_address_t *prefix, u8 len)
{
  if (!session->nh4_warned)
    vlib_log_warn (bgp_get_main ()->log_class,
		   "IPv4 routes not sent to %U: no IPv4 address for the next hop "
		   "on the update-source or the interface towards it",
		   format_bgp_addr, &session->remote_addr);
  session->nh4_warned = 1;
  bgp_send_update_withdraw (session, prefix, len);
}

void
bgp_send_update_announce (bgp_session_t *session, bgp_prefix_t *prefix)
{
  ip4_address_t nh;
  if (!bgp_ipv4_prefix_is_advertised (prefix))
    return;
  prefix->advertised = 1;
  if (!bgp_prefix_for_peer (prefix, session))
    return;
  /* Outbound filter (bgp_policy.c) */
  bgp_policy_route_t pr;
  if (!bgp_policy_out (session, &prefix->prefix, prefix->prefix_len, 0, 0,
		       &pr))
    return;

  u8 *buffer = bgp_update_buffer (pr.pass_attrs, vec_len (pr.as_path));
  u32 offset = BGP_UPDATE_ATTRS, attrs_end;

  /* Only to peers that negotiated IPv4 unicast. */
  if (!session->mp_reach_ipv4_unicast)
    {
      bgp_policy_route_free (&pr);
      return;
    }

  offset = bgp_put_origin (buffer, offset, prefix->origin);

  /* Attributes: AS_PATH, LOCAL_PREF (iBGP), as the route-policy sets them */
  offset = bgp_put_as_path_local_pref (session, buffer, offset, pr.as_path,
				       pr.lp_set ? (i64) pr.local_pref : -1);

  nh = bgp_ipv4_next_hop_out (session, 0, &prefix->next_hop, &pr);
  if (!nh.as_u32)
    {
      bgp_no_ipv4_next_hop (session, &prefix->prefix, prefix->prefix_len);
      bgp_policy_route_free (&pr);
      return;
    }
  offset = bgp_put_next_hop (buffer, offset, nh);

  /* The export route targets of the prefix's table */
  offset = bgp_put_rt_attribute (session, buffer, offset,
				 bgp_ipv4_prefix_rts (prefix));

  /* Route-policy: MED, communities */
  if (pr.med_set)
    offset = bgp_put_med (buffer, offset, pr.med);
  offset = bgp_put_pass_attrs (session, buffer, offset, pr.pass_attrs);
  bgp_policy_route_free (&pr);

  attrs_end = offset;
  /* Our own route is path ID 0 for an ADD-PATH peer */
  offset = bgp_put_ipv4_nlri (session, buffer, offset, prefix->prefix,
			      prefix->prefix_len, 0);
  if (!bgp_update_fits (session, offset))
    {
      bgp_send_update_withdraw (session, &prefix->prefix, prefix->prefix_len);
      return;
    }

  /* Detailed logging for debugging route advertisements */
  const char *origin_str = (prefix->origin == 0) ? "IGP" :
                            (prefix->origin == 1) ? "EGP" :
                            (prefix->origin == 2) ? "Incomplete" : "Unknown";

  vlib_log_debug (bgp_get_main ()->log_class,
		 "BGP UPDATE ANNOUNCEMENT to %U: NLRI %U/%u via %U (AS=%u, origin=%s)",
          format_bgp_addr, &session->remote_addr,
          format_ip4_address, &prefix->prefix, prefix->prefix_len,
          format_ip4_address, &prefix->next_hop,
          session->local_as, origin_str);

  bgp_update_send (session, buffer, attrs_end, offset);
}

/* Apply one capability from the peer's OPEN. */
static void
bgp_open_capability (bgp_session_t *session, u8 code, u8 *v, u32 len, u8 *saw_mp)
{
  switch (code)
    {
    case BGP_CAP_MULTIPROTOCOL:
      if (len >= 4)
	{
	  u16 afi = clib_net_to_host_u16 (*(u16 *) v);
	  u8 safi = v[3];
	  *saw_mp = 1;
	  if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
	    session->mp_reach_ipv4_unicast = 1;
	  else if (afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST)
	    session->mp_reach_ipv6_unicast = 1;
	  else if (afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN)
	    session->mp_evpn = 1;
	}
      break;
    case BGP_CAP_EXT_MESSAGE:
      session->ext_msg = 1;
      break;
    case BGP_CAP_EXT_NEXTHOP:
      for (u32 o = 0; o + 6 <= len; o += 6)
	if (clib_net_to_host_u16 (*(u16 *) (v + o)) == BGP_AFI_IPV4 &&
	    clib_net_to_host_u16 (*(u16 *) (v + o + 2)) == BGP_SAFI_UNICAST &&
	    clib_net_to_host_u16 (*(u16 *) (v + o + 4)) == BGP_AFI_IPV6)
	  session->peer_ext_nh = 1;
      break;
    case BGP_CAP_ROUTE_REFRESH:
    case 128: /* pre-standard Cisco route refresh */
      session->peer_route_refresh = 1;
      break;
    case BGP_CAP_ENHANCED_RR:
      session->peer_enhanced_rr = 1;
      break;
    case BGP_CAP_AS4:
      if (len >= 4)
	{
	  session->as4 = 1;
	  session->peer_as4 = clib_net_to_host_u32 (*(u32 *) v);
	}
      break;
    case BGP_CAP_GRACEFUL_RESTART:
      bgp_gr_parse_capability (session, v, len);
      break;
    case BGP_CAP_LLGR:
      bgp_gr_parse_llgr (session, v, len);
      break;
    case BGP_CAP_ADD_PATH:
      for (u32 o = 0; o + 4 <= len; o += 4)
	{
	  u16 afi = clib_net_to_host_u16 (*(u16 *) (v + o));
	  if (afi == BGP_AFI_L2VPN && v[o + 2] == BGP_SAFI_EVPN)
	    session->peer_addpath_evpn = v[o + 3] & 3;
	  else if (afi == BGP_AFI_IPV4 && v[o + 2] == BGP_SAFI_UNICAST)
	    session->peer_addpath_ipv4 = v[o + 3] & 3;
	  else if (afi == BGP_AFI_IPV6 && v[o + 2] == BGP_SAFI_UNICAST)
	    session->peer_addpath_ipv6 = v[o + 3] & 3;
	}
      break;
    default:
      break;
    }
}

/* Parse the optional parameters of an OPEN (RFC 5492, with the RFC 9072
 * extended format) and settle what this connection negotiated. Returns -1 on
 * malformed parameters. */
static int
bgp_parse_open_capabilities (bgp_session_t *session, u8 *data, u32 len)
{
  u32 off = BGP_HEADER_LEN + 9; /* Opt Param Len */
  u32 end, plen_bytes = 1;
  u8 saw_mp = 0;

  session->mp_reach_ipv4_unicast = 0;
  session->mp_reach_ipv6_unicast = 0;
  session->mp_evpn = 0;
  session->peer_route_refresh = 0;
  session->peer_enhanced_rr = 0;
  session->peer_addpath_evpn = 0;
  session->peer_addpath_ipv4 = 0;
  session->peer_addpath_ipv6 = 0;
  session->peer_ext_nh = session->ext_nh = 0;
  session->ext_msg = 0;
  session->as4 = 0;
  session->peer_as4 = 0;

  /* What we offer (or will offer: on the passive side our OPEN is sent
   * after this one is parsed). Same source as bgp_send_open. */
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  session->local_addpath_evpn = peer ? peer->addpath_evpn : 0;
  session->local_addpath_ipv4 = peer ? peer->addpath_ipv4 : 0;
  session->local_addpath_ipv6 =
    peer && peer->afi_ipv6_unicast ? peer->addpath_ipv6 : 0;

  if (off + 1 > len)
    return -1;

  u32 opt_len = data[off++];
  if (opt_len == 255 && off < len && data[off] == 255)
    {
      /* RFC 9072 extended optional parameters */
      if (off + 3 > len)
	return -1;
      opt_len = clib_net_to_host_u16 (*(u16 *) (data + off + 1));
      off += 3;
      plen_bytes = 2;
    }
  end = off + opt_len;
  if (end > len)
    return -1;

  while (off < end)
    {
      if (off + 1 + plen_bytes > end)
	return -1;
      u8 ptype = data[off++];
      u32 plen = plen_bytes == 2 ?
		   clib_net_to_host_u16 (*(u16 *) (data + off)) :
		   data[off];
      off += plen_bytes;
      if (off + plen > end)
	return -1;

      if (ptype == 2) /* Capabilities */
	{
	  u32 c = off, cend = off + plen;
	  while (c + 2 <= cend)
	    {
	      u8 code = data[c], clen = data[c + 1];
	      if (c + 2 + clen > cend)
		return -1;
	      bgp_open_capability (session, code, data + c + 2, clen, &saw_mp);
	      c += 2 + clen;
	    }
	}
      off += plen;
    }

  /* RFC 4760: a peer that advertises no multiprotocol capability supports
   * IPv4 unicast only. */
  if (!saw_mp)
    session->mp_reach_ipv4_unicast = 1;

  /* A family is used only if both sides offered it (RFC 4760 section 8). */
  if (peer && !peer->afi_ipv4_unicast)
    session->mp_reach_ipv4_unicast = 0;
  if (peer && !peer->afi_l2vpn_evpn)
    session->mp_evpn = 0;
  if (!peer || !peer->afi_ipv6_unicast)
    session->mp_reach_ipv6_unicast = 0;
  session->ext_nh = session->mp_reach_ipv4_unicast && session->peer_ext_nh &&
		    peer && peer->ext_nexthop;

  /* RFC 7911 section 4: we may receive path IDs if we offered receive and
   * the peer offered send, and vice versa. */
  session->addpath_rx_evpn = session->mp_evpn &&
			     (session->local_addpath_evpn & BGP_ADDPATH_RECEIVE) &&
			     (session->peer_addpath_evpn & BGP_ADDPATH_SEND);
  session->addpath_tx_evpn = session->mp_evpn &&
			     (session->local_addpath_evpn & BGP_ADDPATH_SEND) &&
			     (session->peer_addpath_evpn & BGP_ADDPATH_RECEIVE);
  session->addpath_rx_ipv4 =
    session->mp_reach_ipv4_unicast &&
    (session->local_addpath_ipv4 & BGP_ADDPATH_RECEIVE) &&
    (session->peer_addpath_ipv4 & BGP_ADDPATH_SEND);
  session->addpath_tx_ipv4 =
    session->mp_reach_ipv4_unicast &&
    (session->local_addpath_ipv4 & BGP_ADDPATH_SEND) &&
    (session->peer_addpath_ipv4 & BGP_ADDPATH_RECEIVE);
  session->addpath_rx_ipv6 =
    session->mp_reach_ipv6_unicast &&
    (session->local_addpath_ipv6 & BGP_ADDPATH_RECEIVE) &&
    (session->peer_addpath_ipv6 & BGP_ADDPATH_SEND);
  session->addpath_tx_ipv6 =
    session->mp_reach_ipv6_unicast &&
    (session->local_addpath_ipv6 & BGP_ADDPATH_SEND) &&
    (session->peer_addpath_ipv6 & BGP_ADDPATH_RECEIVE);

  vlib_log_info (bgp_get_main ()->log_class,
		 "Peer %U capabilities: ipv4-unicast %u l2vpn-evpn %u "
		 "route-refresh %u enhanced %u add-path evpn rx %u tx %u "
		 "ipv4 rx %u tx %u ipv6 rx %u tx %u",
		 format_bgp_addr, &session->remote_addr,
		 session->mp_reach_ipv4_unicast, session->mp_evpn,
		 session->peer_route_refresh, session->peer_enhanced_rr,
		 session->addpath_rx_evpn, session->addpath_tx_evpn,
		 session->addpath_rx_ipv4, session->addpath_tx_ipv4,
		 session->addpath_rx_ipv6, session->addpath_tx_ipv6);
  return 0;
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
          vlib_log_warn (bgp_get_main ()->log_class, "Invalid BGP marker from %U",
                        format_bgp_addr, &session->remote_addr);
          bgp_send_notification (session, BGP_ERR_HEADER, 1);
          return -1;
        }
    }

  /* Get message length and type */
  msg_len = clib_net_to_host_u16 (*(u16 *)(data + 16));
  type = data[18];

  vlib_log_debug (bgp_get_main ()->log_class, "Received BGP message type %u length %u from %U",
          type, msg_len, format_bgp_addr, &session->remote_addr);

  /* FSM check: a message the current state does
   * not expect is answered with an FSM Error (RFC 6608 subcodes) and the
   * session is closed (the caller disconnects on -1). NOTIFICATION is
   * accepted in every state. */
  {
    u8 ok = 1;
    switch (type)
      {
      case BGP_MSG_OPEN:
        ok = session->state == BGP_STATE_CONNECT ||
             session->state == BGP_STATE_ACTIVE ||
             session->state == BGP_STATE_OPEN_SENT;
        break;
      case BGP_MSG_KEEPALIVE:
        ok = session->state == BGP_STATE_OPEN_CONFIRM ||
             session->state == BGP_STATE_ESTABLISHED;
        break;
      case BGP_MSG_UPDATE:
      case BGP_MSG_ROUTE_REFRESH:
        ok = session->state == BGP_STATE_ESTABLISHED;
        break;
      default:
        break;
      }

    if (!ok)
      {
        u8 sub = BGP_ERR_FSM_UNSPECIFIC;
        if (session->state == BGP_STATE_OPEN_SENT)
          sub = BGP_ERR_FSM_UNEX_OPENSENT;
        else if (session->state == BGP_STATE_OPEN_CONFIRM)
          sub = BGP_ERR_FSM_UNEX_OPENCONFIRM;
        else if (session->state == BGP_STATE_ESTABLISHED)
          sub = BGP_ERR_FSM_UNEX_ESTABLISHED;

        vlib_log_warn (bgp_get_main ()->log_class,
                       "Peer %U: unexpected message type %u in state %U",
                       format_bgp_addr, &session->remote_addr, type,
                       format_bgp_state, session->state);
        bgp_send_notification (session, BGP_ERR_FSM, sub);
        return -1;
      }
  }

  switch (type)
    {
    case BGP_MSG_OPEN:
      {
        vec_reset_length (session->bmp_open_rx);
        vec_add (session->bmp_open_rx, data, len);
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
            vlib_log_err (bgp_get_main ()->log_class,
                         "Peer %U: Unsupported BGP version %u (expected %u)",
                         format_bgp_addr, &session->remote_addr,
                         version, BGP_VERSION);
            bgp_send_notification (session, BGP_ERR_OPEN, 1);
            return -1;
          }

        /* RFC 6286: any value but 0 */
        if (bgp_id == 0)
          {
            vlib_log_err (bgp_get_main ()->log_class,
                         "Peer %U: BGP Identifier 0 in its OPEN",
                         format_bgp_addr, &session->remote_addr);
            bgp_send_notification (session, BGP_ERR_OPEN, 3);
            return -1;
          }
        /* RFC 6286 2.2: an internal peer with our BGP Identifier (two routers
         * with one router-id: their EVPN route distinguishers collide) */
        if (bgp_id == bgp_get_main ()->router_id &&
            bgp_session_is_ibgp (session))
          {
            vlib_log_err (bgp_get_main ()->log_class,
                          "Peer %U: an internal peer with our BGP Identifier "
                          "%U (check the router-ids)",
                          format_bgp_addr, &session->remote_addr,
                          format_ip4_address, &bgp_id);
            bgp_send_notification (session, BGP_ERR_OPEN, 3);
            return -1;
          }
        session->remote_bgp_id = bgp_id;

        /* Validate hold time (RFC 4271: hold time must be 0 or >= 3) */
        if (hold_time != 0 && hold_time < 3)
          {
            vlib_log_err (bgp_get_main ()->log_class,
                         "Peer %U: Invalid hold time %u (must be 0 or >= 3)",
                         format_bgp_addr, &session->remote_addr,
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

        vlib_log_info (bgp_get_main ()->log_class,
                      "Peer %U OPEN negotiated: hold-time %u, keepalive-time %u "
                      "(peer advertised hold-time: %u)",
                      format_bgp_addr, &session->remote_addr,
                      session->hold_time,
                      session->keepalive_time,
                      hold_time);

        /* Capabilities (RFC 5492). Malformed optional parameters are an
         * OPEN Message Error. */
        if (bgp_parse_open_capabilities (session, data, len) < 0)
          {
            vlib_log_err (bgp_get_main ()->log_class,
                          "Peer %U: malformed OPEN optional parameters",
                          format_bgp_addr, &session->remote_addr);
            bgp_send_notification (session, BGP_ERR_OPEN, 0);
            return -1;
          }

	/* The peer's AS: from the 4-octet AS capability if it sent one
	 * (the 2-octet field is then AS_TRANS above 65535), else the
	 * 2-octet field (RFC 6793 4.1). It must match the configured AS. */
	{
	  u32 as = session->as4 ? session->peer_as4 : peer_as;
	  bgp_peer_config_t *pc = bgp_peer_lookup (&session->remote_addr);
	  u32 want = pc ? pc->remote_as : session->remote_as;
	  if (session->as4 && peer_as != (as > 65535 ? BGP_AS_TRANS : as))
	    vlib_log_warn (bgp_get_main ()->log_class,
			   "Peer %U: OPEN My AS %u does not match its 4-octet "
			   "AS %u",
			   format_bgp_addr, &session->remote_addr, peer_as,
			   as);
	  if (want != 0 && want != as)
	    {
	      vlib_log_err (bgp_get_main ()->log_class,
			    "Peer %U: AS number mismatch - expected %u, "
			    "received %u%s",
			    format_bgp_addr, &session->remote_addr, want, as,
			    !session->as4 && want > 65535 ?
			      " (the peer does not support 4-octet AS)" :
			      "");
	      bgp_send_notification (session, BGP_ERR_OPEN, 2); /* Bad Peer AS */
	      return -1;
	    }
	  session->remote_as = as;
	}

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
        vlib_log_debug (bgp_get_main ()->log_class, "Received KEEPALIVE from %U",
                format_bgp_addr, &session->remote_addr);

        if (session->state == BGP_STATE_OPEN_CONFIRM)
          {
            bgp_session_state_change (session, BGP_STATE_ESTABLISHED);
          }
      }
      break;

    case BGP_MSG_UPDATE:
      {
        vlib_log_debug (bgp_get_main ()->log_class, "Received UPDATE from %U",
                format_bgp_addr, &session->remote_addr);
	/* The peer is Established too (BFD may start, bgp_bfd.c) */
	session->rx_update_seen = 1;
	bgp_bmp_route_monitor (session, data, len);

        /* Parse UPDATE message and install routes in RIB. A malformed
         * UPDATE has been answered with a NOTIFICATION: close. */
        if (bgp_parse_update (session, data, len) < 0)
          return -1;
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
            vlib_log_err (bgp_get_main ()->log_class,
                         "Received malformed ROUTE-REFRESH from %U (length %u)",
                         format_bgp_addr, &session->remote_addr, len);
            break;
          }

        u16 afi = clib_net_to_host_u16 (*(u16 *)(data + BGP_HEADER_LEN));
        u8 subtype = data[BGP_HEADER_LEN + 2]; /* RFC 7313 (reserved in 2918) */
        u8 safi = data[BGP_HEADER_LEN + 3];

        vlib_log_info (bgp_get_main ()->log_class,
                      "Received ROUTE-REFRESH from %U (AFI=%u, SAFI=%u, subtype %u)",
                      format_bgp_addr, &session->remote_addr, afi, safi,
                      subtype);

        if (subtype == BGP_RR_BORR)
          {
            /* Peer starts re-sending its routes: mark them stale. */
            if (afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN)
              bgp_evpn_rib_mark_peer_stale (&session->remote_addr);
            else if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
              {
                bgp_rib_mark_peer_stale (session->session_index);
                bgp_adj_rib_in_mark_stale (session);
              }
            else if (afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST)
              {
                bgp_rib6_mark_peer_stale (session->session_index);
                bgp_rib6_adj_in_mark_stale (session);
              }
          }
        else if (subtype == BGP_RR_EORR)
          {
            /* Routes the peer did not re-send are withdrawn. */
            u32 n = 0;
            if (afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN)
              n = bgp_evpn_rib_purge_peer_stale (&session->remote_addr);
            else if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
              {
                n = bgp_rib_purge_peer_stale (session->session_index);
                bgp_adj_rib_in_purge_stale (session);
              }
            else if (afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST)
              {
                n = bgp_rib6_purge_peer_stale (session->session_index);
                bgp_rib6_adj_in_purge_stale (session);
              }
            vlib_log_info (bgp_get_main ()->log_class,
                           "Enhanced route refresh from %U done: %u stale "
                           "route(s) removed",
                           format_bgp_addr, &session->remote_addr, n);
          }
        else
          {
            /* Re-advertise all routes for the requested AFI/SAFI */
            bgp_handle_route_refresh (session, afi, safi);
          }
      }
      break;

    case BGP_MSG_NOTIFICATION:
      {
        bgp_bmp_notification (session, data, len, 0);
        session->notified = 1;
        if (len >= BGP_HEADER_LEN + 2)
          {
            u8 error_code = data[BGP_HEADER_LEN];
            u8 error_subcode = data[BGP_HEADER_LEN + 1];
            u8 *error_desc = 0;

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
                error_desc = format (0, "Cease (subcode %u)", error_subcode);
                break;
              default:
                error_desc = format (0, "Error %u/%u", error_code, error_subcode);
                break;
              }

            /* RFC 9003 shutdown communication: printable text only */
            if (error_code == BGP_ERR_CEASE &&
                (error_subcode == BGP_ERR_CEASE_ADMIN_SHUTDOWN ||
                 error_subcode == BGP_ERR_CEASE_ADMIN_RESET) &&
                len > BGP_HEADER_LEN + 2)
              {
                u8 n = data[BGP_HEADER_LEN + 2];
                bgp_peer_config_t *peer =
                  bgp_peer_lookup (&session->remote_addr);
                if (n && BGP_HEADER_LEN + 3 + n <= len)
                  {
                    u8 *m = 0;
                    for (u32 i = 0; i < n; i++)
                      {
                        u8 ch = data[BGP_HEADER_LEN + 3 + i];
                        vec_add1 (m, (ch >= 0x20 && ch != 0x7f) ? ch : '?');
                      }
                    error_desc = format (error_desc, ": \"%v\"", m);
                    if (peer)
                      {
                        vec_free (peer->shutdown_rx);
                        peer->shutdown_rx = m;
                      }
                    else
                      vec_free (m);
                  }
              }
            vlib_log_err (bgp_get_main ()->log_class,
                         "Peer %U sent NOTIFICATION: %v",
                         format_bgp_addr, &session->remote_addr,
                         error_desc);
            vec_free (error_desc);

            session->last_error_code = error_code;
            session->last_error_subcode = error_subcode;

            /* No special case for Cease: the caller closes the session on
             * -1 and bgp_session_stop arms the reconnect with idle-hold
             * backoff (NOTIFICATION received -> Idle). Reconnecting
             * immediately used to bypass the backoff, so a peer that keeps
             * sending Cease caused a tight reconnect loop. */
          }
        else
          {
            vlib_log_err (bgp_get_main ()->log_class,
                         "Peer %U sent malformed NOTIFICATION",
                         format_bgp_addr, &session->remote_addr);
          }

        bgp_session_state_change (session, BGP_STATE_IDLE);
        return -1;
      }
      break;

    default:
      {
        vlib_log_warn (bgp_get_main ()->log_class, "Unknown BGP message type %u from %U", type,
                      format_bgp_addr, &session->remote_addr);
        bgp_send_notification (session, BGP_ERR_HEADER, 3);
        return -1;
      }
    }

  return 0;
}

static u32
bgp_evpn_put_label (u8 *buffer, u32 offset, u32 vni, u8 in_nlri)
{
  u32 l = bgp_evpn_label_field (vni, in_nlri);

  buffer[offset++] = (l >> 16) & 0xFF;
  buffer[offset++] = (l >> 8) & 0xFF;
  buffer[offset++] = l & 0xFF;
  return offset;
}

/* Encode a single EVPN NLRI (route-type byte, length byte, and route body) at
 * buffer+offset, returning the new offset. Shared by the MP_REACH (announce)
 * and MP_UNREACH (withdraw) encoders so the NLRI key is byte-identical in both
 * directions -- a peer matches a withdrawal to its prior advertisement by this
 * exact key. */
static u32
bgp_encode_evpn_nlri (u8 *buffer, u32 offset, bgp_evpn_route_t *route)
{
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
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (mac_ip->rd_lo & 0xFFFF);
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

      offset = bgp_evpn_put_label (buffer, offset, mac_ip->vni, 1);
    }
  else if (route->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY)
    {
      /* RD(8) ESI(10) Ethernet Tag(4) Label(3) */
      bgp_evpn_ad_route_t *ad = &route->ad;
      buffer[offset++] = BGP_EVPN_ETHERNET_AUTO_DISCOVERY;
      buffer[offset++] = 25;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (1);
      offset += 2;
      *(u32 *) (buffer + offset) = ad->rd_hi;
      offset += 4;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (ad->rd_lo & 0xFFFF);
      offset += 2;
      clib_memcpy (buffer + offset, ad->esi, 10);
      offset += 10;
      *(u32 *) (buffer + offset) = clib_host_to_net_u32 (ad->ethernet_tag);
      offset += 4;
      offset = bgp_evpn_put_label (buffer, offset, ad->vni, 1);
    }
  else if (route->route_type == BGP_EVPN_ETHERNET_SEGMENT)
    {
      /* RD(8) ESI(10) IP length(1) Originating router IP(4) */
      bgp_evpn_es_route_t *es = &route->es;
      buffer[offset++] = BGP_EVPN_ETHERNET_SEGMENT;
      buffer[offset++] = 23;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (1);
      offset += 2;
      *(u32 *) (buffer + offset) = es->rd_hi;
      offset += 4;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (es->rd_lo & 0xFFFF);
      offset += 2;
      clib_memcpy (buffer + offset, es->esi, 10);
      offset += 10;
      buffer[offset++] = 32;
      clib_memcpy (buffer + offset, &es->originating_ip, 4);
      offset += 4;
    }
  else if (route->route_type == BGP_EVPN_IP_PREFIX)
    {
      /* RD(8) ESI(10) Ethernet Tag(4) Prefix length(1) Prefix(4 or 16)
       * GW IP(4 or 16) Label(3) (RFC 9136 section 3.1) */
      bgp_evpn_prefix_route_t *pr = &route->prefix;
      u32 ip_bytes = pr->is_ip6 ? 16 : 4;
      buffer[offset++] = BGP_EVPN_IP_PREFIX;
      buffer[offset++] = 26 + 2 * ip_bytes;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (1);
      offset += 2;
      *(u32 *) (buffer + offset) = pr->rd_hi;
      offset += 4;
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (pr->rd_lo & 0xFFFF);
      offset += 2;
      clib_memcpy (buffer + offset, pr->esi, 10);
      offset += 10;
      *(u32 *) (buffer + offset) = clib_host_to_net_u32 (pr->ethernet_tag);
      offset += 4;
      buffer[offset++] = pr->prefix_len;
      clib_memcpy (buffer + offset,
		   pr->is_ip6 ? pr->prefix.ip6.as_u8 : pr->prefix.ip4.as_u8, ip_bytes);
      offset += ip_bytes;
      clib_memcpy (buffer + offset, pr->is_ip6 ? pr->gw.ip6.as_u8 : pr->gw.ip4.as_u8,
		   ip_bytes);
      offset += ip_bytes;
      offset = bgp_evpn_put_label (buffer, offset, pr->vni, 1);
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
      *(u16 *)(buffer + offset) = clib_host_to_net_u16 (imet->rd_lo & 0xFFFF);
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

  return offset;
}

/* One route target, in the layout of its type (RFC 4360). */
u32
bgp_evpn_put_rt (u8 *buffer, u32 offset, bgp_ext_community_t *rt)
{
  buffer[offset++] = rt->type;
  buffer[offset++] = BGP_EVPN_EXT_COM_RT;
  if ((rt->type & 0x3F) == 0x00)
    {
      *(u16 *) (buffer + offset) = clib_host_to_net_u16 (rt->as);
      *(u32 *) (buffer + offset + 2) = clib_host_to_net_u32 (rt->val);
    }
  else
    {
      *(u32 *) (buffer + offset) = clib_host_to_net_u32 (rt->as);
      *(u16 *) (buffer + offset + 4) = clib_host_to_net_u16 (rt->val);
    }
  return offset + 6;
}

/* The route targets our routes of a VNI carry: those of its route-map, and the
 * automatic one (bgp l2vpn evpn auto-rt); without either <local AS>:<VNI>.
 * The caller frees the vector. */
bgp_ext_community_t *
bgp_evpn_export_rts (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm =
    bgp_vni_route_map (bgp_vni_bd_map_find_by_vni (vni));
  bgp_ext_community_t *rts = rm ? vec_dup (rm->rt_list) : 0, *rt;
  bgp_ext_community_t as_vni = { .type = 0x00,
				 .subtype = BGP_EVPN_EXT_COM_RT,
				 .as = BGP_EVPN_RT_AS (bgp_evpn_auto_rt_as ()),
				 .val = vni };

  if (bm->evpn_auto_rt_export && bgp_evpn_vni_is_joined (vni))
    {
      vec_foreach (rt, rts)
	if (rt->type == as_vni.type && rt->as == as_vni.as && rt->val == vni)
	  return rts;
      vec_add1 (rts, as_vni);
    }
  if (!vec_len (rts))
    {
      as_vni.as = BGP_EVPN_RT_AS (bm->local_as);
      vec_add1 (rts, as_vni);
    }
  return rts;
}

/* No route target starts after this offset: what follows them in an EVPN UPDATE
 * (under 200 octets) must fit in 4096 too */
#define BGP_EVPN_RTS_END 3800

static u32
bgp_evpn_put_rts (u8 *buffer, u32 offset, u32 vni)
{
  bgp_ext_community_t *rts = bgp_evpn_export_rts (vni), *rt;

  vec_foreach (rt, rts)
    {
      if (offset > BGP_EVPN_RTS_END)
	{
	  vlib_log_warn (bgp_get_main ()->log_class,
			 "EVPN: VNI %u: too many route targets for one UPDATE, "
			 "the last %u are not sent",
			 vni, (u32) (vec_end (rts) - rt));
	  break;
	}
      offset = bgp_evpn_put_rt (buffer, offset, rt);
    }
  vec_free (rts);
  return offset;
}

/* One 8-byte EVPN extended community with a 6-byte value (ES-Import RT,
 * Router MAC). */
static u32
bgp_evpn_put_ec6 (u8 *buffer, u32 offset, u8 subtype, const u8 *v6)
{
  buffer[offset++] = BGP_EXT_COM_TYPE_EVPN;
  buffer[offset++] = subtype;
  clib_memcpy (buffer + offset, v6, 6);
  return offset + 6;
}

/* Next hop and VNI of a local route. */
static ip4_address_t *
bgp_evpn_route_nh (bgp_evpn_route_t *r)
{
  switch (r->route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      return &r->mac_ip.next_hop;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      return &r->imet.next_hop;
    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
      return &r->ad.next_hop;
    case BGP_EVPN_ETHERNET_SEGMENT:
      return &r->es.next_hop;
    case BGP_EVPN_IP_PREFIX:
      return &r->prefix.next_hop;
    }
  return 0;
}

u32
bgp_evpn_route_vni (bgp_evpn_route_t *r)
{
  switch (r->route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      return r->mac_ip.vni;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      return r->imet.vni;
    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
      return r->ad.vni;
    case BGP_EVPN_IP_PREFIX:
      return r->prefix.vni;
    }
  return 0;
}

/* ADD-PATH: we send one path per NLRI, with path ID 1 (RFC 7911) */
static u32
bgp_put_evpn_nlri (bgp_session_t *session, u8 *buffer, u32 offset,
		   bgp_evpn_route_t *route)
{
  if (session->addpath_tx_evpn)
    offset = bgp_put_u32 (buffer, offset, 1);
  return bgp_encode_evpn_nlri (buffer, offset, route);
}

void
bgp_send_evpn_update_announce (bgp_session_t *session, bgp_evpn_route_t *route)
{
  u8 buffer[4096];
  u32 offset = BGP_UPDATE_ATTRS;

  /* Only to peers that negotiated L2VPN EVPN, and may have it */
  if (!session->mp_evpn || !bgp_evpn_route_for_peer (route, session))
    return;

  bgp_vni_bd_map_t *map =
    bgp_vni_bd_map_find_by_vni (bgp_evpn_route_vni (route));
  u8 mpls = map && map->mpls;

  /* Announced when the bridge domain exists (bgp_evpn_bd_sync) */
  if (map && map->bd_absent)
    return;

  offset = bgp_put_origin (buffer, offset, 0 /* IGP */);

  /* Attributes: AS_PATH, LOCAL_PREF (iBGP). The EVPN next hop is the VTEP,
   * so next-hop-self does not apply. */
  offset = bgp_put_as_path_local_pref (session, buffer, offset, 0, -1);

  /* Attribute: NEXT_HOP (Well-known, Mandatory)
   * Even though MP-BGP includes next hop in MP_REACH_NLRI,
   * some implementations require this for compatibility */
  ip4_address_t *nhp = bgp_evpn_route_nh (route), nh = nhp ? *nhp : (ip4_address_t){ 0 };
  offset = bgp_put_next_hop (buffer, offset, nh);

  /* Attribute: Extended Communities (extended length: a per-ES A-D route
   * carries one RT per VNI on the ES) */
  buffer[offset++] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE |
		     BGP_ATTR_FLAG_EXTENDED;
  buffer[offset++] = BGP_ATTR_EXTENDED_COMMUNITIES;

  u8 *ext_com_len_ptr = buffer + offset;
  offset += 2; /* Reserve for 2-byte length */
  u32 ext_com_start = offset;

  switch (route->route_type)
    {
    case BGP_EVPN_ETHERNET_SEGMENT:
      /* Only the ES-Import RT, auto-derived from the ESI value's high-order
       * 6 bytes (RFC 7432 section 7.6). */
      offset = bgp_evpn_put_ec6 (buffer, offset, BGP_EVPN_SUB_ES_IMPORT,
				 route->es.esi + 1);
      /* Without the community we are a PE with the default algorithm */
      if (route->es.df.alg != BGP_EVPN_DF_MODULO)
	{
	  bgp_evpn_df_t *df = &route->es.df;
	  u16 pref = df->alg == BGP_EVPN_DF_HRW ? 0 : df->pref;
	  u8 ec[8] = { BGP_EXT_COM_TYPE_EVPN, BGP_EVPN_SUB_DF_ELECTION,
		       df->alg, df->caps >> 8, df->caps & 0xff, 0,
		       pref >> 8, pref & 0xff };
	  clib_memcpy (buffer + offset, ec, 8);
	  offset += 8;
	}
      break;

    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
      if (route->ad.ethernet_tag == BGP_EVPN_MAX_ET)
	{
	  /* Per-ES: RTs of every VNI on the ES, and the ESI Label community
	   * (flags bit 0 = single-active; label 0: VXLAN uses local bias). */
	  u32 *vnis = bgp_evpn_es_vnis (route->ad.esi), *v;
	  vec_foreach (v, vnis)
	    {
	      if (offset > 3000) /* keep the UPDATE within 4096 bytes */
		{
		  vlib_log_warn (bgp_get_main ()->log_class,
				 "EVPN: per-ES A-D route RT list truncated");
		  break;
		}
	      offset = bgp_evpn_put_rts (buffer, offset, *v);
	    }
	  vec_free (vnis);
	  buffer[offset++] = BGP_EXT_COM_TYPE_EVPN;
	  buffer[offset++] = BGP_EVPN_SUB_ESI_LABEL;
	  buffer[offset++] = route->ad.single_active ? 1 : 0;
	  clib_memset (buffer + offset, 0, 5);
	  offset += 5;
	}
      else
	offset = bgp_evpn_put_rts (buffer, offset, route->ad.vni);
      break;

    case BGP_EVPN_IP_PREFIX:
      offset = bgp_evpn_put_rts (buffer, offset, route->prefix.vni);
      /* Router MAC: the inner destination MAC remote PEs use (RFC 9135).
       * With MPLS the packet has no inner Ethernet header. A gateway IP is
       * the overlay index instead: not both (RFC 9136 3.2). */
      if (!mpls && ip46_address_is_zero (&route->prefix.gw))
	offset = bgp_evpn_put_ec6 (buffer, offset, BGP_EVPN_SUB_ROUTER_MAC,
				   route->prefix.rmac);
      break;

    default:
      offset = bgp_evpn_put_rts (buffer, offset, bgp_evpn_route_vni (route));
      /* MAC Mobility (RFC 7432 section 7.7) once the MAC has moved */
      if (route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT &&
	  route->mac_ip.mobility_seq)
	{
	  buffer[offset++] = BGP_EXT_COM_TYPE_EVPN;
	  buffer[offset++] = BGP_EVPN_SUB_MAC_MOBILITY;
	  buffer[offset++] = 0; /* flags: not sticky */
	  buffer[offset++] = 0;
	  *(u32 *) (buffer + offset) =
	    clib_host_to_net_u32 (route->mac_ip.mobility_seq);
	  offset += 4;
	}
      break;
    }

  /* Encapsulation extended community (RFC 9012): VXLAN, required for VXLAN
   * EVPN (RFC 8365 section 5.1.3), or MPLS */
  buffer[offset++] = 0x03; /* Opaque */
  buffer[offset++] = BGP_EVPN_EXT_COM_ENCAP;
  clib_memset (buffer + offset, 0, 4);
  offset += 4;
  *(u16 *) (buffer + offset) = clib_host_to_net_u16 (
    mpls ? BGP_EVPN_TUNNEL_TYPE_MPLS : BGP_EVPN_TUNNEL_TYPE_VXLAN);
  offset += 2;

  *(u16 *) ext_com_len_ptr = clib_host_to_net_u16 (offset - ext_com_start);

  /* Attribute: PMSI Tunnel for Type 3 (RFC 8365 section 5.1.3): ingress
   * replication to our VTEP, label = VNI or MPLS label. */
  if (route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
    {
      offset = bgp_put_attr (buffer, offset,
			     BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE,
			     BGP_ATTR_PMSI_TUNNEL, 9);
      buffer[offset++] = 0; /* flags */
      buffer[offset++] = 6; /* ingress replication */
      offset = bgp_evpn_put_label (buffer, offset, route->imet.vni, 0);
      clib_memcpy (buffer + offset, &route->imet.originating_router_ip, 4);
      offset += 4;
    }

  /* Attribute: MP_REACH_NLRI for L2VPN EVPN */
  u32 mp = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_OPTIONAL,
			 BGP_ATTR_MP_REACH_NLRI, 0);
  offset = bgp_put_u16 (buffer, mp, BGP_AFI_L2VPN);
  buffer[offset++] = BGP_SAFI_EVPN;
  buffer[offset++] = 4; /* next hop: IPv4 */
  clib_memcpy (buffer + offset, &nh, 4);
  offset += 4;
  buffer[offset++] = 0; /* reserved */
  offset = bgp_put_evpn_nlri (session, buffer, offset, route);
  buffer[mp - 1] = offset - mp;
  bgp_update_send (session, buffer, offset, offset);

  vlib_log_debug (bgp_get_main ()->log_class, "Sent EVPN UPDATE (type %u) to %U",
		 route->route_type, format_bgp_addr, &session->remote_addr);
}

/* Send an EVPN UPDATE that withdraws a single route via MP_UNREACH_NLRI.
 *
 * A withdrawal carries no reachability information, so unlike the announce
 * encoder it emits only the MP_UNREACH_NLRI attribute (AFI/SAFI + NLRI) and no
 * ORIGIN/AS_PATH/NEXT_HOP/Extended-Communities. The NLRI itself is the route
 * key the peer matches against, so it is encoded with the shared
 * bgp_encode_evpn_nlri() to stay byte-identical to the original advertisement. */
void
bgp_send_evpn_update_withdraw (bgp_session_t *session, bgp_evpn_route_t *route)
{
  u8 buffer[4096];
  u32 offset, mp;

  if (!session->mp_evpn)
    return;

  mp = bgp_put_attr (buffer, BGP_UPDATE_ATTRS, BGP_ATTR_FLAG_OPTIONAL,
		     BGP_ATTR_MP_UNREACH_NLRI, 0);
  offset = bgp_put_u16 (buffer, mp, BGP_AFI_L2VPN);
  buffer[offset++] = BGP_SAFI_EVPN;
  offset = bgp_put_evpn_nlri (session, buffer, offset, route);
  buffer[mp - 1] = offset - mp;
  bgp_update_send (session, buffer, offset, offset);

  vlib_log_debug (bgp_get_main ()->log_class,
		 "Sent EVPN UPDATE (withdraw type %u) to %U",
		 route->route_type, format_bgp_addr, &session->remote_addr);
}

/* ---------------------------------------------------------------------------
 * EVPN NLRI parsing (RFC 7432 section 7, RFC 8365, RFC 7911)
 * ------------------------------------------------------------------------- */

/* One EVPN route parsed from MP_REACH_NLRI, completed with the UPDATE's path
 * attributes once they are all parsed. */
typedef struct
{
  bgp_evpn_rib_entry_t e;
  u32 label;     /* Type 2 Label1 (raw 24 bits) */
  u32 label2;    /* Type 2 Label2, if has_label2 */
  u8 has_label2;
  u8 *nlri;      /* in the UPDATE, without the path ID */
  u32 nlri_len;
} bgp_evpn_parsed_t;

/* Parse one EVPN NLRI list (MP_REACH or MP_UNREACH). Every length is checked
 * against the attribute. Returns 0, or -1 if the list is malformed. */
static int
bgp_evpn_parse_nlri_list (bgp_session_t *session, u8 *p, u32 len,
			  u8 is_withdraw, bgp_evpn_parsed_t **out)
{
  u32 off = 0;

  while (off < len)
    {
      bgp_evpn_parsed_t r;
      clib_memset (&r, 0, sizeof (r));
      r.e.key.peer = session->remote_addr;
      r.e.next_same_key = ~0;

      if (session->addpath_rx_evpn)
	{
	  if (off + 4 > len)
	    return -1;
	  r.e.key.path_id = clib_net_to_host_u32 (*(u32 *) (p + off));
	  off += 4;
	}
      if (off + 2 > len)
	return -1;
      u8 type = p[off];
      u8 rlen = p[off + 1];
      off += 2;
      if (off + rlen > len)
	return -1;
      u8 *b = p + off;
      off += rlen;
      r.nlri = b - 2;
      r.nlri_len = 2 + rlen;

      if (type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
	{
	  /* Offsets: RD 0-7, ESI 8-17, ETag 18-21, MAC len 22, MAC 23-28,
	   * IP len 29, IP 30.., then Label1(3) [Label2(3)]. A withdraw may
	   * omit the label. */
	  if (rlen < 30)
	    return -1;
	  u8 ip_len = b[29];
	  u32 ip_bytes = ip_len == 0 ? 0 : ip_len == 32 ? 4 : ip_len == 128 ? 16 : ~0;
	  u32 need = 30 + (ip_bytes == ~0 ? 0 : ip_bytes) + (is_withdraw ? 0 : 3);
	  if (ip_bytes == ~0 || rlen < need || b[22] != 48)
	    return -1;

	  r.e.key.route_type = type;
	  clib_memcpy (r.e.key.rd, b, 8);
	  clib_memcpy (r.e.esi, b + 8, 10);
	  r.e.key.ethernet_tag = clib_net_to_host_u32 (*(u32 *) (b + 18));
	  clib_memcpy (r.e.key.mac, b + 23, 6);
	  r.e.key.ip_len = ip_len;
	  clib_memcpy (r.e.key.ip, b + 30, ip_bytes);
	  if (rlen >= 30 + ip_bytes + 3)
	    {
	      u8 *lb = b + 30 + ip_bytes;
	      r.label = (lb[0] << 16) | (lb[1] << 8) | lb[2];
	    }
	  /* Label2: the L3VNI of a MAC/IP route (RFC 9135 symmetric IRB) */
	  if (ip_bytes && rlen >= 30 + ip_bytes + 6)
	    {
	      u8 *lb = b + 30 + ip_bytes + 3;
	      r.label2 = (lb[0] << 16) | (lb[1] << 8) | lb[2];
	      r.has_label2 = 1;
	    }
	  vec_add1 (*out, r);
	}
      else if (type == BGP_EVPN_INCLUSIVE_MULTICAST)
	{
	  /* RD(8) ETag(4) IPlen(1) Originating router IP(4|16) */
	  if (rlen < 13)
	    return -1;
	  u8 ip_len = b[12];
	  u32 ip_bytes = ip_len == 32 ? 4 : ip_len == 128 ? 16 : ~0;
	  if (ip_bytes == ~0 || rlen < 13 + ip_bytes)
	    return -1;

	  r.e.key.route_type = type;
	  clib_memcpy (r.e.key.rd, b, 8);
	  r.e.key.ethernet_tag = clib_net_to_host_u32 (*(u32 *) (b + 8));
	  r.e.key.ip_len = ip_len;
	  clib_memcpy (r.e.key.ip, b + 13, ip_bytes);
	  vec_add1 (*out, r);
	}
      else if (type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY)
	{
	  /* RD(8) ESI(10) ETag(4) Label(3); a withdraw may omit the label */
	  if (rlen < (is_withdraw ? 22 : 25))
	    return -1;
	  r.e.key.route_type = type;
	  clib_memcpy (r.e.key.rd, b, 8);
	  clib_memcpy (r.e.key.esi, b + 8, 10);
	  clib_memcpy (r.e.esi, b + 8, 10);
	  r.e.key.ethernet_tag = clib_net_to_host_u32 (*(u32 *) (b + 18));
	  if (rlen >= 25)
	    r.label = (b[22] << 16) | (b[23] << 8) | b[24];
	  vec_add1 (*out, r);
	}
      else if (type == BGP_EVPN_ETHERNET_SEGMENT)
	{
	  /* RD(8) ESI(10) IPlen(1) Originating router IP(4|16) */
	  if (rlen < 19)
	    return -1;
	  u8 ip_len = b[18];
	  u32 ip_bytes = ip_len == 32 ? 4 : ip_len == 128 ? 16 : ~0;
	  if (ip_bytes == ~0 || rlen < 19 + ip_bytes)
	    return -1;
	  r.e.key.route_type = type;
	  clib_memcpy (r.e.key.rd, b, 8);
	  clib_memcpy (r.e.key.esi, b + 8, 10);
	  clib_memcpy (r.e.esi, b + 8, 10);
	  r.e.key.ip_len = ip_len;
	  clib_memcpy (r.e.key.ip, b + 19, ip_bytes);
	  vec_add1 (*out, r);
	}
      else if (type == BGP_EVPN_IP_PREFIX)
	{
	  /* RD(8) ESI(10) ETag(4) PrefixLen(1) Prefix GW Label(3):
	   * 34 bytes for IPv4, 58 for IPv6 (RFC 9136 section 3.1) */
	  u32 ab;
	  if (rlen == 34 || (is_withdraw && rlen == 31))
	    ab = 4;
	  else if (rlen == 58 || (is_withdraw && rlen == 55))
	    ab = 16;
	  else
	    return -1;
	  u8 plen = b[22];
	  if (plen > ab * 8)
	    return -1;
	  r.e.key.route_type = type;
	  clib_memcpy (r.e.key.rd, b, 8);
	  clib_memcpy (r.e.esi, b + 8, 10);
	  r.e.key.ethernet_tag = clib_net_to_host_u32 (*(u32 *) (b + 18));
	  r.e.key.prefix_len = plen;
	  r.e.key.ip_len = ab * 8;
	  clib_memcpy (r.e.key.ip, b + 23, ab);
	  if (ab == 4)
	    {
	      /* Normalise host bits so the key matches its withdraw. */
	      u32 mask = plen ? clib_host_to_net_u32 (~0u << (32 - plen)) : 0;
	      *(u32 *) r.e.key.ip &= mask;
	      if (!is_withdraw)
		clib_memcpy (&r.e.gw.ip4, b + 23 + ab, 4);
	    }
	  else
	    {
	      ip6_address_t m; /* the same for IPv6 */
	      ip6_address_mask_from_width (&m, plen);
	      ip6_address_mask ((ip6_address_t *) r.e.key.ip, &m);
	      if (!is_withdraw)
		clib_memcpy (&r.e.gw.ip6, b + 23 + ab, 16);
	    }
	  if (rlen >= 23 + 2 * ab + 3)
	    {
	      u8 *lb = b + 23 + 2 * ab;
	      r.label = (lb[0] << 16) | (lb[1] << 8) | lb[2];
	    }
	  vec_add1 (*out, r);
	}
    }
  return 0;
}

/* NLRI that cannot be parsed: treat-as-withdraw is not possible, the session
 * is reset (RFC 7606 5.3) with UPDATE Message Error / Invalid Network Field
 * (RFC 4271 6.3). Returns -1. */
static int
bgp_update_nlri_error (bgp_session_t *session, const char *what)
{
  vlib_log_warn (bgp_get_main ()->log_class,
		 "UPDATE from %U: invalid %s NLRI: closing the session",
		 format_bgp_addr, &session->remote_addr, what);
  bgp_send_notification (session, BGP_ERR_UPDATE, 10);
  return -1;
}

/* IPv6 unicast NLRI: add with the template's attributes, or (tmpl null)
 * withdraw. -1: the NLRI is invalid or the peer is over its limit; a
 * NOTIFICATION is sent and the caller closes the session. */
static int
bgp_ipv6_nlri (bgp_session_t *session, u8 *nb, u32 nend,
	       bgp_rib6_path_t *tmpl)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  u32 noff = 0;

  while (noff < nend)
    {
      u32 path_id = 0;
      if (session->addpath_rx_ipv6)
	{
	  /* RFC 7911 3: a path ID before each prefix */
	  if (noff + 5 > nend)
	    return bgp_update_nlri_error (session, "IPv6");
	  path_id = clib_net_to_host_u32 (*(u32 *) (nb + noff));
	  noff += 4;
	}
      u8 plen = nb[noff++];
      u8 bytes = (plen + 7) / 8;
      if (plen > 128 || noff + bytes > nend)
	{
	  return bgp_update_nlri_error (session, "IPv6");
	}
      ip6_address_t a = { 0 }, m;
      clib_memcpy (&a, nb + noff, bytes);
      noff += bytes;
      ip6_address_mask_from_width (&m, plen);
      ip6_address_mask (&a, &m);
      if (tmpl)
	{
	  bgp_rib6_path_t p = *tmpl;
	  bgp_policy_route_t r;

	  p.prefix = a;
	  p.len = plen;
	  p.path_id = path_id;
	  if (peer)
	    peer->counters.ipv6_received++;
	  /* Limits (bgp_evpn_limits.c): as for IPv4 */
	  int adm = bgp_ipv6_admit (session, &a, plen, path_id);
	  if (adm == BGP_DROP_PEER_LIMIT + 1)
	    {
	      vlib_log_err (bgp_get_main ()->limits_log_class,
			    "peer %U exceeded max-routes ipv6-unicast %u: closing "
			    "the session (Cease/Maximum Number of Prefixes Reached)",
			    format_bgp_addr, &session->remote_addr,
			    peer ? peer->max_ipv6_routes : 0);
	      bgp_send_notification (session, BGP_ERR_CEASE, 1);
	      return -1;
	    }
	  if (adm)
	    {
	      bgp_ipv6_record_drop (session, adm - 1);
	      continue;
	    }
	  /* Soft-reconfiguration inbound: keep the path before policy */
	  if (peer && peer->soft_reconfig_inbound)
	    bgp_rib6_adj_in_set (session, &p);
	  /* Denied: as withdrawn */
	  if (bgp_policy_in6 (peer, &p, &r))
	    bgp_rib6_add (&p);
	  else
	    bgp_rib6_del (&a, plen, session->session_index, path_id);
	  bgp_policy_route_free (&r);
	}
      else
	{
	  bgp_rib6_del (&a, plen, session->session_index, path_id);
	  bgp_rib6_adj_in_del (session, &a, plen, path_id);
	  if (peer)
	    peer->counters.ipv6_withdrawn++;
	}
    }
  return 0;
}

/* IPv4 unicast withdrawals (Withdrawn Routes, or MP_UNREACH_NLRI): only
 * the path this peer advertised goes. */
static int
bgp_ipv4_withdraw_nlri (bgp_session_t *session, bgp_peer_config_t *peer,
			u8 soft_in, u8 *nb, u32 noff, u32 nend)
{
  bgp_main_t *bm = bgp_get_main ();

  while (noff < nend)
    {
      u32 path_id = 0;
      if (session->addpath_rx_ipv4)
	{
	  if (noff + 5 > nend)
	    return bgp_update_nlri_error (session, "withdrawn IPv4");
	  path_id = clib_net_to_host_u32 (*(u32 *) (nb + noff));
	  noff += 4;
	}
      u8 prefix_len = nb[noff++];
      u8 prefix_bytes = (prefix_len + 7) / 8;

      if (prefix_len > 32 || noff + prefix_bytes > nend)
	return bgp_update_nlri_error (session, "withdrawn IPv4");

      ip4_address_t prefix = {0};
      clib_memcpy (&prefix, nb + noff, prefix_bytes);
      noff += prefix_bytes;
      /* Bits past the prefix length are irrelevant (RFC 4271 4.3) */
      ip4_address_normalize (&prefix, prefix_len);

      if (peer)
	peer->counters.ipv4_withdrawn++;
      if (soft_in)
	bgp_adj_rib_in_remove (session, &prefix, prefix_len, path_id);

      if (bgp_rib_delete_entry (&prefix, prefix_len, session->session_index,
				path_id) == 0)
        {
          bgp_damp_event (session, &prefix, prefix_len, 1000);
          vlib_log_debug (bm->log_class, "Withdrawn route from peer %U: %U/%u",
                  format_bgp_addr, &session->remote_addr,
                  format_ip4_address, &prefix, prefix_len);
        }
    }
  return 0;
}

int
bgp_parse_update (bgp_session_t *session, u8 *data, u32 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  u8 soft_in = peer && peer->soft_reconfig_inbound;
  u32 offset = BGP_HEADER_LEN;
  int rv = -1;

  if (len < BGP_HEADER_LEN + 4)
    {
      vlib_log_warn (bm->log_class, "UPDATE message too short: %u bytes", len);
      return -1;
    }

  /* IPv4 unicast End-of-RIB: an UPDATE with nothing in it */
  if (len == BGP_HEADER_LEN + 4 && !*(u32 *) (data + offset))
    {
      bgp_gr_end_of_rib (session, BGP_AFI_IPV4, BGP_SAFI_UNICAST);
      return 0;
    }

  /* Withdrawn Routes Length */
  u16 withdrawn_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
  offset += 2;
  u32 withdrawn_end = offset + withdrawn_len;
  if (withdrawn_end + 2 > len)
    {
      vlib_log_warn (bm->log_class, "Invalid UPDATE: withdrawn length %u",
		     withdrawn_len);
      bgp_send_notification (session, BGP_ERR_UPDATE, 1);
      return -1;
    }

  /* IPv4 unicast withdrawals. Only remove a route this peer advertised:
   * another peer's route for the same prefix stays. */
  if (bgp_ipv4_withdraw_nlri (session, peer, soft_in, data, offset,
			      withdrawn_end) < 0)
    return -1;
  offset = withdrawn_end;

  /* Total Path Attribute Length */
  u16 attr_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
  offset += 2;

  u32 attr_end = offset + attr_len;
  if (attr_end > len)
    {
      vlib_log_warn (bm->log_class, "Invalid UPDATE: attribute length %u",
		     attr_len);
      bgp_send_notification (session, BGP_ERR_UPDATE, 1);
      return -1;
    }

  /* Parse path attributes */
  bgp_ext_community_t *ipv4_rts = NULL; /* route targets only */
  ip4_address_t next_hop = {0};
  u32 local_pref = BGP_DEFAULT_LOCAL_PREF;
  u32 med = 0; /* RFC 4271 9.1.2.2: a missing MED is the lowest */
  u8 origin = 0;
  u32 *as_path = NULL;
  u8 have_as_path = 0, as_path_first_set = 0;
  u32 as_path_first = 0, as_path_own = 0; /* leftmost AS; times ours appears */
  u32 *as_set = 0, *as4_path = 0, *as4_set = 0;
  u8 as_path_first_seq = 0, as_path_malformed = 0;
  /* RFC 7606: an attribute error withdraws this UPDATE's routes (taw) or
   * drops the attribute; the session stays up. */
  const char *taw = 0, *ipv4_taw = 0;
  u8 have_origin = 0, have_next_hop = 0, wk = 0;
  u64 seen[4] = { 0 };
  u8 *pass_attrs = 0; /* see bgp_rib_entry_t */
  u32 agg_as = 0, as4_agg_as = 0;
  ip4_address_t agg_addr = { 0 };
  u8 have_agg = 0, have_as4_agg = 0;
  int ibgp_from = bgp_session_is_ibgp (session);

  /* Extended communities: route targets and MAC Mobility. */
  bgp_ext_community_t *recv_rts = NULL;
  u32 mobility_seq = 0;
  u8 sticky = 0;
  u8 esi_label_flags = 0, have_rmac = 0, rmac[6] = { 0 }, n_df = 0;
  bgp_evpn_df_t df = { 0 };

  /* PMSI Tunnel attribute (Type 3 VNI and flood VTEP). */
  u8 have_pmsi = 0;
  u32 pmsi_label = 0;
  ip4_address_t pmsi_vtep = { 0 };

  /* EVPN routes are completed after all attributes are parsed, since the
   * attributes they need (RTs, PMSI) may come after MP_REACH_NLRI. */
  bgp_evpn_parsed_t *evpn_reach = NULL;
  bgp_evpn_parsed_t *evpn_unreach = NULL;
  u8 *attrs_start = data + offset;
  u32 evpn_attrs = 0; /* bgp_evpn_attrs_get */
  ip4_address_t evpn_nh = { 0 };
  u32 *confed = 0; /* AS_CONFED_SEQUENCE members (RFC 5065) */
  u8 confed_len = 0;
  /* MP_REACH_NLRI / MP_UNREACH_NLRI for IPv4 or IPv6 unicast (RFC 4760;
   * IPv4 with an IPv6 next hop: RFC 8950) */
  u16 mp_afi = 0, mpu_afi = 0;
  u8 *mp_nlri = 0, *mpu_nlri = 0;
  u32 mp_nlri_len = 0, mpu_len = 0;
  ip4_address_t mp_nh4 = { 0 };
  ip6_address_t mp_nh6 = { 0 }, mp_ll = { 0 };
  const char *mp_taw = 0;

  while (offset < attr_end)
    {
      if (offset + 2 > attr_end)
	goto malformed;
      u8 attr_flags = data[offset++];
      u8 attr_type = data[offset++];
      u16 attr_value_len;

      /* Check for extended length */
      if (attr_flags & BGP_ATTR_FLAG_EXTENDED)
        {
	  if (offset + 2 > attr_end)
	    goto malformed;
          attr_value_len = clib_net_to_host_u16 (*(u16 *)(data + offset));
          offset += 2;
        }
      else
        {
	  if (offset + 1 > attr_end)
	    goto malformed;
          attr_value_len = data[offset++];
        }

      if (offset + attr_value_len > attr_end)
	goto malformed;

      u8 *v = data + offset;

      /* RFC 7606 3.g: a repeated attribute is discarded; a repeated
       * MP_REACH_NLRI or MP_UNREACH_NLRI is a malformed attribute list */
      if (seen[attr_type >> 6] & (1ULL << (attr_type & 63)))
	{
	  if (attr_type == BGP_ATTR_MP_REACH_NLRI ||
	      attr_type == BGP_ATTR_MP_UNREACH_NLRI)
	    goto malformed;
	  offset += attr_value_len;
	  continue;
	}
      seen[attr_type >> 6] |= 1ULL << (attr_type & 63);

      /* Well-known attributes: transitive, not optional (RFC 4271 4.3).
       * Wrong flags: treat-as-withdraw (RFC 7606 3.c). */
      if ((attr_type == BGP_ATTR_ORIGIN || attr_type == BGP_ATTR_AS_PATH ||
	   attr_type == BGP_ATTR_NEXT_HOP || attr_type == BGP_ATTR_LOCAL_PREF ||
	   attr_type == BGP_ATTR_ATOMIC_AGGREGATE) &&
	  (attr_flags & (BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE)) !=
	    BGP_ATTR_FLAG_TRANSITIVE)
	{
	  taw = "attribute flags";
	  offset += attr_value_len;
	  continue;
	}

      /* Optional attributes we know: the Optional and Transitive bits must be
       * the specified ones (RFC 7606 3.c). MP_REACH/UNREACH_NLRI: the session
       * is reset (RFC 7606 5.3); AGGREGATOR, AS4_PATH and AS4_AGGREGATOR: the
       * attribute is discarded (RFC 7606 7.7, RFC 6793 6); the others:
       * treat-as-withdraw. */
      {
	int want = -1; /* -1: not checked, else the expected bits */
	switch (attr_type)
	  {
	  case BGP_ATTR_MED:
	  case BGP_ATTR_ORIGINATOR_ID:
	  case BGP_ATTR_CLUSTER_LIST:
	  case BGP_ATTR_MP_REACH_NLRI:
	  case BGP_ATTR_MP_UNREACH_NLRI:
	    want = BGP_ATTR_FLAG_OPTIONAL;
	    break;
	  case BGP_ATTR_AGGREGATOR:
	  case BGP_ATTR_COMMUNITIES:
	  case BGP_ATTR_EXTENDED_COMMUNITIES:
	  case BGP_ATTR_AS4_PATH:
	  case BGP_ATTR_AS4_AGGREGATOR:
	  case BGP_ATTR_PMSI_TUNNEL:
	  case BGP_ATTR_LARGE_COMMUNITIES:
	    want = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE;
	    break;
	  }
	if (want >= 0 &&
	    (attr_flags & (BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE)) !=
	      want)
	  {
	    if (attr_type == BGP_ATTR_MP_REACH_NLRI ||
		attr_type == BGP_ATTR_MP_UNREACH_NLRI)
	      goto malformed;
	    vlib_log_warn (bm->log_class,
			   "UPDATE from %U: attribute %u with flags 0x%x: %s",
			   format_bgp_addr, &session->remote_addr, attr_type,
			   attr_flags,
			   (attr_type == BGP_ATTR_AGGREGATOR ||
			    attr_type == BGP_ATTR_AS4_PATH ||
			    attr_type == BGP_ATTR_AS4_AGGREGATOR) ?
			     "discarded" :
			     "routes treated as withdrawn");
	    if (!(attr_type == BGP_ATTR_AGGREGATOR ||
		  attr_type == BGP_ATTR_AS4_PATH ||
		  attr_type == BGP_ATTR_AS4_AGGREGATOR))
	      taw = "attribute flags";
	    offset += attr_value_len;
	    continue;
	  }
      }

      switch (attr_type)
        {
        case BGP_ATTR_ORIGIN:
          if (attr_value_len == 1 && v[0] <= 2)
	    {
	      origin = v[0];
	      have_origin = 1;
	    }
	  else
	    taw = "malformed ORIGIN";
          break;

	case BGP_ATTR_ATOMIC_AGGREGATE:
	  if (attr_value_len == 0) /* else discarded (RFC 7606 7.6) */
	    bgp_pass_attr_add (&pass_attrs, attr_flags, attr_type, v, 0);
	  break;

	case BGP_ATTR_AGGREGATOR:
	  /* Stored with a 4-octet AS (RFC 6793); wrong length: discarded
	   * (RFC 7606 7.7) */
	  if (attr_value_len == (session->as4 ? 8 : 6))
	    {
	      have_agg = 1;
	      agg_as = session->as4 ? clib_net_to_host_u32 (*(u32 *) v) :
				      clib_net_to_host_u16 (*(u16 *) v);
	      clib_memcpy (&agg_addr, v + attr_value_len - 4, 4);
	    }
	  break;

	case BGP_ATTR_AS4_AGGREGATOR:
	  if (!session->as4 && attr_value_len == 8)
	    {
	      have_as4_agg = 1;
	      as4_agg_as = clib_net_to_host_u32 (*(u32 *) v);
	    }
	  break;

	case BGP_ATTR_COMMUNITIES:
	  if (!attr_value_len || attr_value_len % 4)
	    {
	      taw = "malformed COMMUNITIES";
	      break;
	    }
	  for (u32 i = 0; i < attr_value_len; i += 4)
	    {
	      static u32 *one; /* main thread only */
	      vec_validate (one, 0);
	      one[0] = clib_net_to_host_u32 (*(u32 *) (v + i));
	      wk |= bgp_communities_wk (one);
	    }
	  bgp_pass_attr_add (&pass_attrs, attr_flags, attr_type, v,
			     attr_value_len);
	  break;

	case BGP_ATTR_ORIGINATOR_ID:
	  /* RFC 4456: iBGP only (from eBGP: discarded, RFC 7606 7.10) */
	  if (!bgp_session_is_ibgp (session))
	    break;
	  if (attr_value_len != 4)
	    taw = "malformed ORIGINATOR_ID";
	  else if (*(u32 *) v == bm->router_id)
	    taw = "ORIGINATOR_ID is our router-id (reflection loop)";
	  else
	    bgp_pass_attr_add (&pass_attrs, attr_flags, attr_type, v,
			       attr_value_len);
	  break;

	case BGP_ATTR_CLUSTER_LIST:
	  if (!bgp_session_is_ibgp (session))
	    break;
	  if (!attr_value_len || attr_value_len % 4)
	    {
	      taw = "malformed CLUSTER_LIST";
	      break;
	    }
	  for (u32 i = 0; i < attr_value_len; i += 4)
	    if (*(u32 *) (v + i) == bgp_cluster_id ())
	      taw = "our cluster ID in CLUSTER_LIST (reflection loop)";
	  if (!taw)
	    bgp_pass_attr_add (&pass_attrs, attr_flags, attr_type, v,
			       attr_value_len);
	  break;

	case BGP_ATTR_LARGE_COMMUNITIES:
	  if (!attr_value_len || attr_value_len % 12)
	    taw = "malformed LARGE_COMMUNITY";
	  else
	    bgp_pass_attr_add (&pass_attrs, attr_flags, attr_type, v,
			       attr_value_len);
	  break;

        case BGP_ATTR_AS_PATH:
	  /* 4-octet ASNs if negotiated, else 2-octet (RFC 6793) */
	  have_as_path = 1;
	  if (bgp_parse_as_segments (v, attr_value_len, session->as4 ? 4 : 2,
				     &as_path, &as_set, &as_path_first_seq,
				     &confed) < 0)
	    as_path_malformed = 1;
	  break;

	case BGP_ATTR_AS4_PATH:
	  /* Only from a 2-octet speaker; from a 4-octet one it is discarded
	   * (RFC 6793 4.1). Malformed: discarded (RFC 7606 7.2). */
	  if (!session->as4 &&
	      bgp_parse_as_segments (v, attr_value_len, 4, &as4_path, &as4_set,
				     0, 0) < 0)
	    {
	      vec_free (as4_path);
	      vec_free (as4_set);
	    }
	  break;

        case BGP_ATTR_NEXT_HOP:
          if (attr_value_len == 4)
	    {
	      clib_memcpy (&next_hop, v, 4);
	      have_next_hop = 1;
	    }
	  else
	    taw = "malformed NEXT_HOP";
          break;

        case BGP_ATTR_LOCAL_PREF:
          if (attr_value_len == 4)
            local_pref = clib_net_to_host_u32 (*(u32 *) v);
	  else if (ibgp_from) /* from eBGP it is ignored anyway */
	    taw = "malformed LOCAL_PREF";
          break;

        case BGP_ATTR_MED:
          if (attr_value_len == 4)
            med = clib_net_to_host_u32 (*(u32 *) v);
	  else
	    taw = "malformed MULTI_EXIT_DISC";
          break;

        case BGP_ATTR_EXTENDED_COMMUNITIES:
          {
            u32 ec_off = 0;
	    if (attr_value_len % 8)
	      {
		taw = "malformed EXTENDED_COMMUNITIES";
		break;
	      }
            while (ec_off + 8 <= attr_value_len)
              {
		u8 *ec_p = v + ec_off;
		if (ec_p[0] == BGP_EXT_COM_TYPE_EVPN &&
		    ec_p[1] == BGP_EVPN_SUB_MAC_MOBILITY)
		  {
		    /* MAC Mobility (RFC 7432 section 7.7) */
		    sticky = ec_p[2] & 0x01;
		    mobility_seq = clib_net_to_host_u32 (*(u32 *) (ec_p + 4));
		  }
		else if (ec_p[0] == BGP_EXT_COM_TYPE_EVPN &&
			 ec_p[1] == BGP_EVPN_SUB_ESI_LABEL)
		  esi_label_flags = ec_p[2];
		else if (ec_p[0] == BGP_EXT_COM_TYPE_EVPN &&
			 ec_p[1] == BGP_EVPN_SUB_ROUTER_MAC)
		  {
		    have_rmac = 1;
		    clib_memcpy (rmac, ec_p + 2, 6);
		  }
		else if (ec_p[0] == BGP_EXT_COM_TYPE_EVPN &&
			 ec_p[1] == BGP_EVPN_SUB_DF_ELECTION)
		  {
		    /* Twice is as good as none (RFC 8584 2.2) */
		    if (n_df++)
		      clib_memset (&df, 0, sizeof (df));
		    else
		      df = (bgp_evpn_df_t){
			.alg = ec_p[2] & 0x1f,
			.caps = ec_p[3] << 8 | ec_p[4],
			.pref = ec_p[6] << 8 | ec_p[7],
		      };
		  }
		else if (ec_p[0] == BGP_EXT_COM_TYPE_EVPN &&
			 ec_p[1] == BGP_EVPN_SUB_ES_IMPORT)
		  ; /* Type 4 import is decided by ESI (see bgp_evpn_rib.c) */
		else
		  {
		    /* Route targets: 2-octet AS specific (type 0x00) carry
		     * AS(2) + value(4); other encodings are kept but never
		     * match the AS:<VNI> template. */
		    bgp_ext_community_t ec = { 0 };
		    ec.type = ec_p[0];
		    ec.subtype = ec_p[1];
		    if ((ec.type & 0x3F) == 0x01 || (ec.type & 0x3F) == 0x02)
		      {
			/* IPv4 or 4-byte AS : 2-byte value */
			ec.as = clib_net_to_host_u32 (*(u32 *) (ec_p + 2));
			ec.val = clib_net_to_host_u16 (*(u16 *) (ec_p + 6));
		      }
		    else
		      {
			/* 2-byte AS : 4-byte value */
			ec.as = clib_net_to_host_u16 (*(u16 *) (ec_p + 2));
			ec.val = clib_net_to_host_u32 (*(u32 *) (ec_p + 4));
		      }
		    vec_add1 (recv_rts, ec);
		  }
                ec_off += 8;
              }
          }
          break;

	case BGP_ATTR_PMSI_TUNNEL:
	  /* Flags(1) Tunnel type(1) Label(3) Tunnel identifier */
	  if (attr_value_len >= 5)
	    {
	      have_pmsi = 1;
	      pmsi_label = (v[2] << 16) | (v[3] << 8) | v[4];
	      /* Ingress replication (type 6): identifier is the VTEP. */
	      if (v[1] == 6 && attr_value_len >= 9)
		clib_memcpy (&pmsi_vtep, v + 5, 4);
	    }
	  break;

        case BGP_ATTR_MP_REACH_NLRI:
          {
	    /* AFI(2) SAFI(1) NH len(1) NH Reserved(1) NLRI */
	    if (attr_value_len < 5)
	      goto malformed;
            u16 afi = clib_net_to_host_u16 (*(u16 *) v);
            u8 safi = v[2];

	    if (safi == BGP_SAFI_UNICAST &&
		((afi == BGP_AFI_IPV4 && session->mp_reach_ipv4_unicast) ||
		 (afi == BGP_AFI_IPV6 && session->mp_reach_ipv6_unicast)))
	      {
		u8 nhl = v[3];
		if (4 + nhl + 1 > attr_value_len)
		  goto malformed;
		if (afi == BGP_AFI_IPV4 && nhl == 4)
		  clib_memcpy (&mp_nh4, v + 4, 4);
		else if ((nhl == 16 || nhl == 32) &&
			 (afi == BGP_AFI_IPV6 || session->ext_nh))
		  {
		    clib_memcpy (&mp_nh6, v + 4, 16);
		    if (nhl == 32)
		      clib_memcpy (&mp_ll, v + 20, 16);
		    /* A global address of zero with a link-local one is
		     * allowed (RFC 2545 3) */
		    if (ip6_address_is_zero (&mp_nh6) &&
			ip6_address_is_zero (&mp_ll))
		      mp_taw = "invalid MP_REACH_NLRI next hop";
		    if (afi == BGP_AFI_IPV4 && ip6_address_is_zero (&mp_nh6))
		      mp_taw = "IPv4 with a link-local next hop only";
		  }
		else
		  mp_taw = "unsupported MP_REACH_NLRI next hop length";
		mp_afi = afi;
		mp_nlri = v + 4 + nhl + 1;
		mp_nlri_len = attr_value_len - (4 + nhl + 1);
		break;
	      }
            if (afi != BGP_AFI_L2VPN || safi != BGP_SAFI_EVPN ||
		!session->mp_evpn)
              {
                vlib_log_info (bm->log_class,
			       "Skipping MP_REACH_NLRI for AFI=%u SAFI=%u (not "
			       "negotiated with %U)", afi, safi,
			       format_bgp_addr, &session->remote_addr);
                break;
              }

            u8 nh_len = v[3];
	    if (4 + nh_len + 1 > attr_value_len)
	      goto malformed;
	    /* IPv4 VTEPs only: an IPv6 next hop leaves the VTEP unset, so the
	     * route is stored but never programmed. */
            if (nh_len == 4)
              clib_memcpy (&evpn_nh, v + 4, 4);

	    u32 nlri_off = 4 + nh_len + 1;
	    if (bgp_evpn_parse_nlri_list (session, v + nlri_off,
					  attr_value_len - nlri_off, 0,
					  &evpn_reach) < 0)
	      goto malformed;
          }
          break;

        case BGP_ATTR_MP_UNREACH_NLRI:
          {
	    /* AFI(2) SAFI(1) withdrawn NLRI (no next hop). An empty list is
	     * an End-of-RIB marker. */
	    if (attr_value_len < 3)
	      goto malformed;
            u16 afi = clib_net_to_host_u16 (*(u16 *) v);
            u8 safi = v[2];

	    if (safi == BGP_SAFI_UNICAST &&
		((afi == BGP_AFI_IPV4 && session->mp_reach_ipv4_unicast) ||
		 (afi == BGP_AFI_IPV6 && session->mp_reach_ipv6_unicast)))
	      {
		if (attr_value_len == 3)
		  bgp_gr_end_of_rib (session, afi, safi);
		mpu_afi = afi;
		mpu_nlri = v + 3;
		mpu_len = attr_value_len - 3;
		break;
	      }
            if (afi != BGP_AFI_L2VPN || safi != BGP_SAFI_EVPN ||
		!session->mp_evpn)
              break;
	    if (attr_value_len == 3)
	      bgp_gr_end_of_rib (session, afi, safi);

	    if (bgp_evpn_parse_nlri_list (session, v + 3, attr_value_len - 3, 1,
					  &evpn_unreach) < 0)
	      goto malformed;
          }
          break;

        default:
	  if (!(attr_flags & BGP_ATTR_FLAG_OPTIONAL))
	    {
	      /* RFC 4271 6.3: Unrecognized Well-known Attribute */
	      vlib_log_warn (bm->log_class,
			     "UPDATE from %U: unrecognized well-known attribute "
			     "%u",
			     format_bgp_addr, &session->remote_addr,
			     attr_type);
	      bgp_send_notification (session, BGP_ERR_UPDATE, 2);
	      rv = -1;
	      goto done;
	    }
	  /* Unknown optional transitive: passed on with Partial set (RFC
	   * 4271 5); non-transitive: ignored */
	  if (attr_flags & BGP_ATTR_FLAG_TRANSITIVE)
	    bgp_pass_attr_add (&pass_attrs,
			       attr_flags | BGP_ATTR_FLAG_PARTIAL, attr_type, v,
			       attr_value_len);
	  else
	    vlib_log_debug (bm->log_class, "Skipping attribute type %u",
			    attr_type);
          break;
        }

      offset += attr_value_len;
    }

  /* AGGREGATOR, with the 4-octet AS from a 2-octet speaker (RFC 6793) */
  if (have_agg)
    {
      u8 a[8];
      if (have_as4_agg && agg_as == BGP_AS_TRANS)
	agg_as = as4_agg_as;
      *(u32 *) a = clib_host_to_net_u32 (agg_as);
      clib_memcpy (a + 4, &agg_addr, 4);
      bgp_pass_attr_add (&pass_attrs,
			 BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE,
			 BGP_ATTR_AGGREGATOR, a, 8);
    }

  /* Mandatory attributes of routes (RFC 4271 5, RFC 7606 3.d) */
  if ((offset < len || vec_len (evpn_reach) || mp_nlri_len) &&
      (!have_origin || !have_as_path))
    taw = "missing ORIGIN or AS_PATH";
  if (offset < len && !have_next_hop)
    ipv4_taw = "missing NEXT_HOP";
  else if (offset < len)
    {
      /* RFC 4271 6.3: a NEXT_HOP that cannot be one (unspecified,
       * multicast, class E, broadcast or ours): the routes are ignored */
      u8 b0 = next_hop.as_u8[0];
      if (!next_hop.as_u32 || b0 >= 224 ||
	  bgp_session_is_our_ip4 (session, &next_hop))
	ipv4_taw = "invalid NEXT_HOP";
    }
  if (mp_afi == BGP_AFI_IPV4 && mp_nh4.as_u32 &&
      (mp_nh4.as_u8[0] >= 224 ||
       bgp_session_is_our_ip4 (session, &mp_nh4)))
    mp_taw = "invalid MP_REACH_NLRI next hop";
  if (mp_afi == BGP_AFI_IPV6 && !ip6_address_is_zero (&mp_nh6) &&
      (ip6_address_is_equal (&mp_nh6, &session->source_ip6) ||
       (!ip46_address_is_ip4 (&session->local_addr) &&
	ip6_address_is_equal (&mp_nh6, &session->local_addr.ip6))))
    mp_taw = "invalid MP_REACH_NLRI next hop";
  if (mp_afi == BGP_AFI_IPV4 && !mp_nh4.as_u32 &&
      ip6_address_is_zero (&mp_nh6))
    mp_taw = "invalid MP_REACH_NLRI next hop";

  if (peer)
    {
      peer->counters.evpn_received += vec_len (evpn_reach);
      peer->counters.evpn_withdrawn += vec_len (evpn_unreach);
    }

  /* iBGP / eBGP checks on the advertised routes (RFC 4271 9.1.2, 6.3).
   * A violation is treat-as-withdraw (RFC 7606): this UPDATE's routes are
   * removed, as if withdrawn, and counted; the session stays up.
   *   AS loop: our AS in the path more often than allowas-in.
   *   eBGP, enforce-first-as: the leftmost AS is not the peer's AS.
   * eBGP: the LOCAL_PREF is ours to choose (the peer's local-pref), the
   * peer's LOCAL_PREF attribute is ignored (RFC 4271 5.1.5). */
  int ibgp = bgp_session_is_ibgp (session);
  int confed_peer = bgp_session_is_confed (session);
  u8 as_path_bad = 0;

  /* A 2-octet speaker's path: AS4_PATH holds the real ASNs of its tail
   * (RFC 6793 4.2.3). Ignored if longer than AS_PATH. */
  if (vec_len (as4_path) && vec_len (as4_path) <= vec_len (as_path))
    {
      vec_set_len (as_path, vec_len (as_path) - vec_len (as4_path));
      vec_append (as_path, as4_path);
    }
  vec_append (as_set, as4_set);
  if (vec_len (as_path) && as_path_first_seq)
    {
      as_path_first_set = 1;
      as_path_first = as_path[0];
    }
  else if (have_as_path && (vec_len (as_path) || vec_len (as_set)))
    {
      as_path_first_set = 1;
      as_path_first = ~0; /* the path starts with a set */
    }
  /* Loop detection counts sets too (RFC 4271 9.1.2); AS_TRANS is never
   * ours. Ours: the session's AS (a per-peer local-as), our global AS (what
   * every other peer is sent) and the confederation ID. */
  {
    bgp_main_t *bm0 = bgp_get_main ();
    u32 *a;
#define _(x)                                                                  \
  ((x) == session->local_as || (x) == bm0->local_as ||                        \
   (bm0->confed_id && (x) == bm0->confed_id))
    vec_foreach (a, as_path)
      as_path_own += _ (*a);
    vec_foreach (a, as_set)
      as_path_own += _ (*a);
#undef _
    /* RFC 5065: our member AS in the confederation segments is a loop */
    vec_foreach (a, confed)
      as_path_own += *a == bgp_get_main ()->local_as;
  }
  /* The confederation segments go first in the stored path */
  if (vec_len (confed))
    {
      confed_len = clib_min (vec_len (confed), 255);
      vec_set_len (confed, confed_len);
      vec_append (confed, as_path);
      vec_free (as_path);
      as_path = confed;
      confed = 0;
    }

  if (taw)
    as_path_bad = 4;
  else if (as_path_malformed)
    as_path_bad = 3;
  else if (as_path_own > session->allowas_in)
    as_path_bad = 1;
  else if (!ibgp && !confed_peer && confed_len)
    as_path_bad = 3; /* confederation segments from outside it */
  else if (!ibgp && !confed_peer && session->enforce_first_as &&
	   have_as_path &&
	   (!as_path_first_set || as_path_first != session->remote_as))
    as_path_bad = 2;
  if (!ibgp && !confed_peer)
    local_pref = session->local_pref;
  /* local-as with prepend-inbound: the AS the peer sees goes on its paths */
  if (!ibgp && !confed_peer && peer && peer->local_as_prepend_in &&
      session->local_as != bgp_get_main ()->local_as)
    vec_insert_elts (as_path, &session->local_as, 1, confed_len);
  if (as_path_bad)
    {
      u32 n_ipv4 = 0;
      u8 ap = session->addpath_rx_ipv4 ? 4 : 0;
      for (u32 q = offset; q + ap < len;)
	{
	  q += ap + 1 + (data[q + ap] + 7) / 8;
	  n_ipv4++;
	}
      vlib_log_warn (bm->log_class,
		     "UPDATE from %U: %s (AS_PATH first AS %u, ours %u times):"
		     " %u EVPN and %u IPv4 route(s) treated as withdrawn",
		     format_bgp_addr, &session->remote_addr,
		     as_path_bad == 1 ? "AS loop" :
		     as_path_bad == 2 ? "leftmost AS is not the peer's" :
		     as_path_bad == 3 ? "malformed AS_PATH" :
					taw,
		     as_path_first, as_path_own, vec_len (evpn_reach), n_ipv4);
      if (peer)
	peer->counters.as_path_rejected += vec_len (evpn_reach) + n_ipv4;
      bgp_evpn_parsed_t *r;
      vec_foreach (r, evpn_reach)
	bgp_evpn_rib_withdraw (&r->e.key);
      vec_reset_length (evpn_reach);
    }

  /* EVPN withdrawals: matched by key, so no VNI or RT is needed. */
  {
    bgp_evpn_parsed_t *r;
    vec_foreach (r, evpn_unreach)
      bgp_evpn_rib_withdraw (&r->e.key);
  }

  /* EVPN advertisements: complete with this UPDATE's attributes and store.
   * Every route is stored, imported or not, so a later import policy or VNI
   * map change can be applied without a refresh. */
  {
    bgp_evpn_parsed_t *r;
    bgp_ext_community_t *ec;
    u8 encaps = 0;

    if (vec_len (evpn_reach))
      evpn_attrs = bgp_evpn_attrs_get (
	attrs_start, data + attr_end - attrs_start, session->as4);
    vec_foreach (ec, recv_rts)
      if (ec->type == 0x03 && ec->subtype == BGP_EVPN_EXT_COM_ENCAP)
	encaps |=
	  (ec->val & 0xFFFF) == BGP_EVPN_TUNNEL_TYPE_VXLAN ? BGP_EVPN_ENCAP_VXLAN :
	  (ec->val & 0xFFFF) == BGP_EVPN_TUNNEL_TYPE_MPLS  ? BGP_EVPN_ENCAP_MPLS :
							     BGP_EVPN_ENCAP_OTHER;
    vec_foreach (r, evpn_reach)
      {
	bgp_evpn_rib_entry_t *e = &r->e;
	e->rts = vec_dup (recv_rts);
	vec_add (e->nlri, r->nlri, r->nlri_len);
	e->attrs = evpn_attrs;
	e->label = r->label;
	e->encaps = encaps;
	if (e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
	  {
	    e->vtep = evpn_nh;
	    e->mobility_seq = mobility_seq;
	    e->sticky = sticky;
	    e->label2 = r->label2;
	    e->has_label2 = r->has_label2;
	    e->has_rmac = have_rmac;
	    clib_memcpy (e->rmac, rmac, 6);
	  }
	else if (e->key.route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY)
	  {
	    e->vtep = evpn_nh;
	    e->esi_label_flags = esi_label_flags;
	  }
	else if (e->key.route_type == BGP_EVPN_ETHERNET_SEGMENT)
	  {
	    if (e->key.ip_len == 32)
	      clib_memcpy (&e->vtep, e->key.ip, 4);
	    e->df = df;
	  }
	else if (e->key.route_type == BGP_EVPN_IP_PREFIX)
	  {
	    e->vtep = evpn_nh;
	    e->has_rmac = have_rmac;
	    clib_memcpy (e->rmac, rmac, 6);
	  }
	else
	  {
	    e->has_label = have_pmsi;
	    e->label = pmsi_label;
	    /* Flood VTEP: PMSI ingress-replication identifier, else the
	     * originating router IP, else the next hop. */
	    if (pmsi_vtep.as_u32)
	      e->vtep = pmsi_vtep;
	    else if (e->key.ip_len == 32)
	      clib_memcpy (&e->vtep, e->key.ip, 4);
	    else
	      e->vtep = evpn_nh;
	  }
	bgp_evpn_rib_resolve (e);

	vlib_log_debug (bm->log_class,
		       "EVPN: received type %u from %U path-id %u VNI %u VTEP %U",
		       e->key.route_type, format_bgp_addr,
		       &session->remote_addr, e->key.path_id, e->vni,
		       format_ip4_address, &e->vtep);
	/* Takes e->rts and e->nlri unless a limit refused the route (counted as
	 * dropped and freed below). */
	if (bgp_evpn_rib_update (e) == BGP_DROP_PEER_LIMIT + 1)
	  {
	    /* RFC 4486: Cease / Maximum Number of Prefixes Reached. The
	     * caller closes the session; it reconnects with idle-hold
	     * backoff. */
	    vlib_log_err (bm->limits_log_class,
			  "peer %U exceeded max-routes %u: closing the session "
			  "(Cease/Maximum Number of Prefixes Reached)",
			  format_bgp_addr, &session->remote_addr,
			  peer ? peer->max_routes : 0);
	    bgp_send_notification (session, BGP_ERR_CEASE, 1);
	    rv = -1;
	    goto done;
	  }
      }
  }

  /* IPv4 unicast NLRI (the rest of the message). Ignored when IPv4 unicast
   * was not negotiated (the peer should not send it). */
  if (!session->mp_reach_ipv4_unicast && offset < len)
    {
      vlib_log_info (bm->log_class,
		     "Ignoring IPv4 unicast NLRI from %U: not negotiated",
		     format_bgp_addr, &session->remote_addr);
      offset = len;
    }
  if (offset < len || (mp_afi == BGP_AFI_IPV4 && mp_nlri_len))
    {
      bgp_ext_community_t *ec;
      vec_foreach (ec, recv_rts)
	if (ec->subtype == BGP_EVPN_EXT_COM_RT && (ec->type & 0x3F) <= 0x02)
	  vec_add1 (ipv4_rts, *ec);
    }
  bgp_rib_attrs_t attrs = {
    .next_hop = next_hop,
    .local_pref = local_pref,
    .med = med,
    .origin = origin,
    .as_path = as_path,
    .rts = ipv4_rts,
    .pass_attrs = pass_attrs,
    .wk = wk,
    .confed_len = confed_len,
    .as_set = vec_len (as_set) != 0,
  };
  if (ipv4_taw && !as_path_bad && offset < len)
    vlib_log_warn (bm->log_class,
		   "UPDATE from %U: %s %U: IPv4 route(s) treated as withdrawn",
		   format_bgp_addr, &session->remote_addr, ipv4_taw,
		   format_ip4_address, &next_hop);
  /* MP_UNREACH_NLRI: IPv4 withdrawals */
  if (mpu_afi == BGP_AFI_IPV4)
    if (bgp_ipv4_withdraw_nlri (session, peer, soft_in, mpu_nlri, 0,
				mpu_len) < 0)
      goto done; /* rv is -1 */

  /* IPv4 routes: in the message body (NEXT_HOP), then in MP_REACH_NLRI (its
   * next hop: IPv4, or IPv6 with RFC 8950) */
  for (int src = 0; src < 2; src++)
    {
      u8 *nb = src ? mp_nlri : data;
      u32 noff = src ? 0 : offset;
      u32 nend = src ? (mp_afi == BGP_AFI_IPV4 ? mp_nlri_len : 0) : len;
      const char *cur_taw = src ? mp_taw : ipv4_taw;
      if (src)
	{
	  attrs.next_hop = mp_nh4;
	  attrs.next_hop6 = mp_nh6;
	  if (cur_taw && !as_path_bad && noff < nend)
	    vlib_log_warn (bm->log_class,
			   "UPDATE from %U: %s: IPv4 route(s) treated as "
			   "withdrawn",
			   format_bgp_addr, &session->remote_addr, cur_taw);
	}
    while (noff < nend)
      {
        if (session->addpath_rx_ipv4)
  	{
  	  if (noff + 5 > nend)
  	    {
  	      bgp_update_nlri_error (session, "IPv4");
  	      goto done;
  	    }
  	  attrs.path_id = clib_net_to_host_u32 (*(u32 *) (nb + noff));
  	  noff += 4;
  	}
        u8 prefix_len = nb[noff++];
        u8 prefix_bytes = (prefix_len + 7) / 8;

        if (prefix_len > 32 || noff + prefix_bytes > nend)
          {
            bgp_update_nlri_error (session, "IPv4");
  	  goto done;
          }

        ip4_address_t prefix = {0};
        clib_memcpy (&prefix, nb + noff, prefix_bytes);
        noff += prefix_bytes;
        /* Bits past the prefix length are irrelevant (RFC 4271 4.3) */
        ip4_address_normalize (&prefix, prefix_len);

        if (peer)
  	peer->counters.ipv4_received++;

        if (as_path_bad || cur_taw)
  	{
  	  /* Treat as withdraw (see above); not kept for soft-reconfig either,
  	   * since a replay does not re-run these checks. */
  	  if (soft_in)
  	    bgp_adj_rib_in_remove (session, &prefix, prefix_len,
  				   attrs.path_id);
  	  bgp_rib_delete_entry (&prefix, prefix_len, session->session_index,
  				attrs.path_id);
  	  continue;
  	}

        /* Limits (bgp_evpn_limits.c): a new route may be refused */
        int adm =
  	bgp_ipv4_admit (session, &prefix, prefix_len, attrs.path_id);
        if (adm == BGP_DROP_PEER_LIMIT + 1)
  	{
  	  /* RFC 4486: Cease / Maximum Number of Prefixes Reached; the caller
  	   * closes the session, which reconnects with idle-hold backoff. */
  	  vlib_log_err (bm->limits_log_class,
  			"peer %U exceeded max-routes ipv4-unicast %u: closing "
  			"the session (Cease/Maximum Number of Prefixes Reached)",
  			format_bgp_addr, &session->remote_addr,
  			peer ? peer->max_ipv4_routes : 0);
  	  bgp_send_notification (session, BGP_ERR_CEASE, 1);
  	  rv = -1;
  	  goto done;
  	}
        if (adm)
  	{
  	  bgp_ipv4_record_drop (session, adm - 1);
  	  continue;
  	}

        /* Soft-reconfiguration inbound: keep the route before policy */
        if (soft_in)
  	bgp_store_adj_rib_in (session, &prefix, prefix_len, &attrs);

        /* Inbound filters and route-policy (bgp_policy.c): denied is
         * withdrawn; the policy may change this prefix's attributes */
        bgp_rib_attrs_t pa = attrs;
        bgp_policy_route_t pr;
        if (!bgp_policy_in (peer, &prefix, prefix_len, &pa, &pr))
  	{
  	  bgp_rib_delete_entry (&prefix, prefix_len, session->session_index,
  				attrs.path_id);
  	  continue;
  	}

        /* Into the RIB; the FIB and the other peers follow the best path */
        vlib_log_debug (bm->log_class, "Route from peer %U: %U/%u via %U",
  		     format_bgp_addr, &session->remote_addr,
  		     format_ip4_address, &prefix, prefix_len, format_ip4_address,
  		     &next_hop);
        bgp_rib_add_entry (&prefix, prefix_len, &pa, session->session_index,
  			 BGP_RIB_SOURCE_PEER);
        bgp_policy_route_free (&pr);
      }

    }

  /* IPv6 unicast (bgp_rib6.c) */
  if (mpu_afi == BGP_AFI_IPV6)
    {
      if (bgp_ipv6_nlri (session, mpu_nlri, mpu_len, 0) < 0)
	goto done; /* rv is -1 */
    }
  if (mp_afi == BGP_AFI_IPV6 && mp_nlri_len)
    {
      bgp_rib6_path_t p6 = {
	.nh = mp_nh6,
	.nh_ll = mp_ll,
	.local_pref = local_pref,
	.med = med,
	.origin = origin,
	.as_path = as_path,
	.pass_attrs = pass_attrs,
	.wk = wk,
	.confed_len = confed_len,
	.as_set = vec_len (as_set) != 0,
	.from_ibgp = ibgp,
	.from_confed = confed_peer,
	.peer_bgp_id = session->remote_bgp_id,
	.peer_addr = session->remote_addr,
	.session_index = session->session_index,
      };
      if (as_path_bad || mp_taw)
	{
	  if (mp_taw && !as_path_bad)
	    vlib_log_warn (bm->log_class,
			   "UPDATE from %U: %s: IPv6 route(s) treated as "
			   "withdrawn",
			   format_bgp_addr, &session->remote_addr, mp_taw);
	  if (bgp_ipv6_nlri (session, mp_nlri, mp_nlri_len, 0) < 0)
	    goto done; /* rv is -1 */
	}
      else if (bgp_ipv6_nlri (session, mp_nlri, mp_nlri_len, &p6))
	{
	  rv = -1;
	  goto done;
	}
    }

  rv = 0;
  goto done;

malformed:
  /* RFC 4271 6.3: UPDATE Message Error / Malformed Attribute List. The
   * caller closes the session on -1. */
  vlib_log_warn (bm->log_class, "Malformed UPDATE from %U",
		 format_bgp_addr, &session->remote_addr);
  bgp_send_notification (session, BGP_ERR_UPDATE, 1);
  rv = -1;

done:
  {
    bgp_evpn_parsed_t *r;
    vec_foreach (r, evpn_reach)
      {
	/* only set if not handed to the RIB */
	vec_free (r->e.rts);
	vec_free (r->e.nlri);
      }
  }
  bgp_evpn_attrs_put (evpn_attrs);
  vec_free (evpn_reach);
  vec_free (evpn_unreach);
  vec_free (recv_rts);
  vec_free (ipv4_rts);
  vec_free (as_path);
  vec_free (confed);
  vec_free (as_set);
  vec_free (as4_path);
  vec_free (as4_set);
  vec_free (pass_attrs);
  return rv;
}

/* Withdraw one IPv4 unicast prefix (Withdrawn Routes field); with ADD-PATH
 * send, the path with that ID. */
void
bgp_send_update_withdraw_id (bgp_session_t *session, ip4_address_t *prefix,
			     u8 prefix_len, u32 path_id)
{
  u8 buffer[BGP_HEADER_LEN + 4 + 4 + 5];
  u32 offset = BGP_HEADER_LEN + 2;

  if (!session->mp_reach_ipv4_unicast)
    return;
  offset = bgp_put_ipv4_nlri (session, buffer, offset, *prefix, prefix_len, path_id);
  bgp_put_u16 (buffer, BGP_HEADER_LEN, offset - BGP_HEADER_LEN - 2);
  offset = bgp_put_u16 (buffer, offset, 0); /* no path attributes */
  bgp_build_header (buffer, offset, BGP_MSG_UPDATE);
  bgp_send_message (session, buffer, offset);
}

/* An aggregate (bgp_agg.c): ORIGIN IGP, our AS, our next hop,
 * ATOMIC_AGGREGATE and AGGREGATOR (RFC 4271 5.1.6, 5.1.7; AS4_AGGREGATOR to
 * a 2-octet speaker with a 4-octet AS, RFC 6793). */
void
bgp_send_aggregate_announce (bgp_session_t *session, bgp_aggregate_t *a)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 *buffer;
  u32 offset = BGP_UPDATE_ATTRS, attrs_end, as = session->local_as;
  ip4_address_t none = { 0 };
  bgp_policy_route_t pr;

  if (!session->mp_reach_ipv4_unicast || !session->local_ip4.as_u32 ||
      bgp_ipv4_is_own (&a->prefix, a->len, session) ||
      !bgp_policy_out (session, &a->prefix, a->len, 0, 0, &pr))
    return;
  buffer = bgp_update_buffer (pr.pass_attrs, vec_len (pr.as_path));
  offset = bgp_put_origin (buffer, offset, 0 /* IGP */);
  offset = bgp_put_as_path_local_pref (session, buffer, offset, pr.as_path,
				       pr.lp_set ? (i64) pr.local_pref : -1);
  offset = bgp_put_next_hop (buffer, offset,
			     bgp_ipv4_next_hop_out (session, 0, &none, &pr));
  if (pr.med_set)
    offset = bgp_put_med (buffer, offset, pr.med);
  /* ATOMIC_AGGREGATE: well-known discretionary, empty */
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_TRANSITIVE,
			 BGP_ATTR_ATOMIC_AGGREGATE, 0);
  /* AGGREGATOR: our AS and BGP identifier */
  offset = bgp_put_attr (buffer, offset,
			 BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE,
			 BGP_ATTR_AGGREGATOR, session->as4 ? 8 : 6);
  offset = session->as4 ?
	     bgp_put_u32 (buffer, offset, as) :
	     bgp_put_u16 (buffer, offset, as > 65535 ? BGP_AS_TRANS : as);
  clib_memcpy (buffer + offset, &bm->router_id, 4);
  offset += 4;
  if (!session->as4 && as > 65535)
    {
      offset = bgp_put_attr (buffer, offset,
			     BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE,
			     BGP_ATTR_AS4_AGGREGATOR, 8);
      offset = bgp_put_u32 (buffer, offset, as);
      clib_memcpy (buffer + offset, &bm->router_id, 4);
      offset += 4;
    }
  offset = bgp_put_pass_attrs (session, buffer, offset, pr.pass_attrs);
  bgp_policy_route_free (&pr);
  attrs_end = offset;
  offset = bgp_put_ipv4_nlri (session, buffer, offset, a->prefix, a->len, 0);
  if (!bgp_update_fits (session, offset))
    {
      bgp_send_update_withdraw (session, &a->prefix, a->len);
      return;
    }
  bgp_update_send (session, buffer, attrs_end, offset);
}

/* ---- IPv6 unicast (RFC 4760, RFC 2545) ---- */

/* The next hop an IPv6 route is sent with. r: what the route-policy set.
 * 0: none, there is no IPv6 address of ours towards the peer. */
int
bgp_ipv6_next_hop (bgp_session_t *s, bgp_rib6_path_t *p, bgp_policy_route_t *r,
		   ip6_address_t *nh)
{
  u8 self;

  *nh = p->nh;
  switch (r->nh_kind)
    {
    case BGP_POLICY_NH_ADDRESS:
      *nh = r->nh.ip6;
      self = 0;
      break;
    case BGP_POLICY_NH_SELF:
      self = 1;
      break;
    case BGP_POLICY_NH_UNCHANGED:
      self = p->local;
      break;
    default:
      self = p->local || s->next_hop_self ||
	     !(bgp_session_is_ibgp (s) || bgp_session_is_confed (s));
    }
  /* Never the peer's own address (RFC 4271 5.1.3) */
  if (self || ip6_address_is_zero (nh) ||
      (r->nh_kind && ip6_address_is_equal (nh, &s->remote_addr.ip6)))
    return bgp_rib6_local_nh (s, nh);
  return 1;
}

/* A long-lived stale route carries LLGR_STALE (RFC 9494 4.3) */
static void
bgp_put_llgr_stale (bgp_policy_route_t *r, u8 wk)
{
  u32 *c;

  if (!(wk & BGP_WK_LLGR_STALE))
    return;
  c = vec_dup (bgp_route_communities (r->pass_attrs));
  if (vec_search (c, BGP_COMM_LLGR_STALE) == ~0)
    {
      vec_add1 (c, BGP_COMM_LLGR_STALE);
      u8 *np = bgp_pass_with_communities (r->pass_attrs, c);
      if (r->pass_new)
	vec_free (r->pass_attrs);
      r->pass_attrs = np;
      r->pass_new = 1;
    }
  vec_free (c);
}

/* The best path of an IPv6 prefix, in MP_REACH_NLRI, as the route-policy
 * changed it (r). Next hop, unless the policy sets it: to eBGP or for our own
 * networks, ours (bgp_rib6_local_nh); to iBGP, unchanged. Returns 0 if it was
 * not sent. */
int
bgp_send_ipv6_announce (bgp_session_t *s, bgp_rib6_path_t *p,
			bgp_policy_route_t *r, u32 path_id)
{
  u8 ap = s->addpath_tx_ipv6 ? 4 : 0;
  u8 *buffer = bgp_update_buffer (r->pass_attrs, vec_len (p->as_path) +
						   vec_len (r->as_path));
  u32 offset = BGP_UPDATE_ATTRS;
  ip6_address_t nh;
  u8 bytes = (p->len + 7) / 8;

  if (!s->mp_reach_ipv6_unicast)
    return 0;
  if (!bgp_ipv6_next_hop (s, p, r, &nh))
    {
	vlib_log_warn (bgp_get_main ()->log_class,
		       "IPv6 %U/%u not sent to %U: no IPv6 address of ours "
		       "towards it (bgp ipv6-unicast next-hop)",
		       format_ip6_address, &p->prefix, p->len,
		       format_bgp_addr, &s->remote_addr);
	return 0;
    }

  offset = bgp_put_origin (buffer, offset, p->origin);
  {
    u32 cl = p->local ? 0 : clib_min (p->confed_len, vec_len (p->as_path));
    offset = bgp_put_as_path_confed (s, buffer, offset, p->as_path, cl, r->as_path,
				     r->lp_set ? (i64) r->local_pref :
				     p->local  ? -1 :
						 (i64) p->local_pref);
  }
  if (r->med_set || ((bgp_session_is_ibgp (s) || bgp_session_is_confed (s)) &&
		     p->med && !p->local))
    offset = bgp_put_med (buffer, offset, r->med_set ? r->med : p->med);
  /* MP_REACH_NLRI: AFI SAFI, next hop (global, 16), reserved, NLRI */
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_OPTIONAL,
			 BGP_ATTR_MP_REACH_NLRI,
			 2 + 1 + 1 + 16 + 1 + ap + 1 + bytes);
  offset = bgp_put_u16 (buffer, offset, BGP_AFI_IPV6);
  buffer[offset++] = BGP_SAFI_UNICAST;
  buffer[offset++] = 16;
  clib_memcpy (buffer + offset, &nh, 16);
  offset += 16;
  buffer[offset++] = 0;
  if (ap)
    offset = bgp_put_u32 (buffer, offset, path_id);
  buffer[offset++] = p->len;
  clib_memcpy (buffer + offset, &p->prefix, bytes);
  offset += bytes;
  bgp_put_llgr_stale (r, p->wk);
  offset = bgp_put_pass_attrs (s, buffer, offset, r->pass_attrs);
  /* Reflected: ORIGINATOR_ID, CLUSTER_LIST (RFC 4456) */
  if (!p->local)
    offset = bgp_rr_put (s, p->from_ibgp, p->pass_attrs, p->peer_bgp_id,
			 buffer, offset);
  if (!bgp_update_fits (s, offset))
    return 0; /* the caller withdraws what the peer had */
  bgp_update_send (s, buffer, offset, offset);
  return 1;
}

void
bgp_send_ipv6_withdraw (bgp_session_t *s, ip6_address_t *prefix, u8 len,
			u32 path_id)
{
  u8 buffer[BGP_HEADER_LEN + 4 + 3 + 3 + 4 + 1 + 16];
  u32 offset = BGP_UPDATE_ATTRS;
  u8 bytes = (len + 7) / 8, ap = s->addpath_tx_ipv6 ? 4 : 0;

  if (!s->mp_reach_ipv6_unicast)
    return;
  offset = bgp_put_attr (buffer, offset, BGP_ATTR_FLAG_OPTIONAL,
			 BGP_ATTR_MP_UNREACH_NLRI, 3 + ap + 1 + bytes);
  offset = bgp_put_u16 (buffer, offset, BGP_AFI_IPV6);
  buffer[offset++] = BGP_SAFI_UNICAST;
  if (ap)
    offset = bgp_put_u32 (buffer, offset, path_id);
  buffer[offset++] = len;
  clib_memcpy (buffer + offset, prefix, bytes);
  offset += bytes;
  bgp_update_send (s, buffer, offset, offset);
}

/* Our own prefix, or the best path: path ID 0 to an ADD-PATH peer */
void
bgp_send_update_withdraw (bgp_session_t *session, ip4_address_t *prefix,
			  u8 prefix_len)
{
  bgp_send_update_withdraw_id (session, prefix, prefix_len, 0);
}

/* ---- Update batching ---- */

static void
bgp_batch_flush (bgp_session_t *s)
{
  u32 alen = vec_len (s->batch_attrs), nlen = vec_len (s->batch_nlri);
  u32 len = BGP_HEADER_LEN + 4 + alen + nlen;
  u8 *m = 0;

  if (!nlen)
    return;
  vec_validate (m, len - 1);
  *(u16 *) (m + BGP_HEADER_LEN) = 0;
  *(u16 *) (m + BGP_HEADER_LEN + 2) = clib_host_to_net_u16 (alen);
  clib_memcpy (m + BGP_HEADER_LEN + 4, s->batch_attrs, alen);
  clib_memcpy (m + BGP_HEADER_LEN + 4 + alen, s->batch_nlri, nlen);
  bgp_build_header (m, len, BGP_MSG_UPDATE);
  bgp_send_message (s, m, len);
  vec_free (m);
  vec_reset_length (s->batch_nlri);
}

/* One prefix: into the UPDATE being built if its attributes are the same
 * and it fits in 4096 octets, else that one is sent first. */
static void
bgp_batch_add (bgp_session_t *s, u8 *attrs, u32 alen, u8 *nlri, u32 nlen)
{
  if (vec_len (s->batch_nlri) &&
      (vec_len (s->batch_attrs) != alen ||
       memcmp (s->batch_attrs, attrs, alen) ||
       BGP_HEADER_LEN + 4 + alen + vec_len (s->batch_nlri) + nlen >
	 BGP_MAX_MESSAGE_SIZE))
    bgp_batch_flush (s);
  if (!vec_len (s->batch_nlri))
    {
      vec_reset_length (s->batch_attrs);
      vec_add (s->batch_attrs, attrs, alen);
    }
  vec_add (s->batch_nlri, nlri, nlen);
}

void
bgp_batch_begin (bgp_session_t *s)
{
  s->batching = 1;
}

void
bgp_batch_end (bgp_session_t *s)
{
  bgp_batch_flush (s);
  s->batching = 0;
  vec_free (s->batch_attrs);
  vec_free (s->batch_nlri);
}

/* ---- MRAI ---- */

static inline uword
bgp_mrai_key (ip4_address_t *p, u8 len)
{
  return ((uword) p->as_u32 << 8) | len;
}

/* 1: held back (sent when the interval ends) */
static int
bgp_mrai_hold (bgp_session_t *s, ip4_address_t *p, u8 len)
{
  u64 now = (u64) (vlib_time_now (vlib_get_main ()) * 1000);
  uword key = bgp_mrai_key (p, len), *last;

  if (!s->mrai_last)
    {
      s->mrai_last = hash_create (0, sizeof (uword));
      s->mrai_pending = hash_create (0, sizeof (uword));
    }
  last = hash_get (s->mrai_last, key);
  if (last && now - last[0] < (u64) s->mrai * 1000)
    {
      hash_set (s->mrai_pending, key, 1);
      return 1;
    }
  hash_set (s->mrai_last, key, now);
  return 0;
}

/* bgp-process: the held prefixes whose interval ended get their current
 * state; old entries are forgotten. */
void
bgp_mrai_tick (bgp_session_t *s, f64 now_s)
{
  u64 now = (u64) (now_s * 1000), lim = (u64) s->mrai * 1000;
  uword key, val, *keys = 0, *k, *last;

  if (!s->mrai_pending || s->state != BGP_STATE_ESTABLISHED)
    return;
  hash_foreach (key, val, s->mrai_pending, ({
		  last = hash_get (s->mrai_last, key);
		  if (!last || now - last[0] >= lim)
		    vec_add1 (keys, key);
		}));
  vec_foreach (k, keys)
    {
      ip4_address_t p = { .as_u32 = (u32) (*k >> 8) };
      hash_unset (s->mrai_pending, *k);
      hash_unset (s->mrai_last, *k);
      bgp_rib_send_current (s, &p, *k & 0xff);
    }
  vec_free (keys);
  /* Forget prefixes not advertised for a while */
  if (hash_elts (s->mrai_last) > 1024)
    {
      hash_foreach (key, val, s->mrai_last, ({
		      if (now - val >= lim && !hash_get (s->mrai_pending, key))
			vec_add1 (keys, key);
		    }));
      vec_foreach (k, keys)
	hash_unset (s->mrai_last, *k);
      vec_free (keys);
    }
}

void
bgp_mrai_reset (bgp_session_t *s)
{
  hash_free (s->mrai_last);
  hash_free (s->mrai_pending);
}

/* Send UPDATE from RIB entry */
void
bgp_send_rib_update_announce (bgp_session_t *session, bgp_rib_entry_t *entry)
{
  u8 *buffer;
  u32 offset = BGP_UPDATE_ATTRS, attrs_end;

  /* MRAI (not with ADD-PATH send) */
  if (session->mrai && !session->addpath_tx_ipv4 &&
      bgp_mrai_hold (session, &entry->prefix, entry->prefix_len))
    return;

  /* Only to peers that negotiated IPv4 unicast, as the outbound filter
   * allows (bgp_policy.c) */
  /* The confederation segments stay apart; policy sees the real path */
  u32 cl = clib_min (entry->confed_len, vec_len (entry->as_path));
  int internal = bgp_session_is_ibgp (session) ||
		 bgp_session_is_confed (session);
  bgp_policy_route_t pr;
  if (!session->mp_reach_ipv4_unicast ||
      !bgp_policy_out_entry (session, entry, &pr))
    return;
  buffer = bgp_update_buffer (pr.pass_attrs, vec_len (entry->as_path) +
					       vec_len (pr.as_path));

  offset = bgp_put_origin (buffer, offset, entry->origin);

  /* Attributes: AS_PATH (our AS prepended to eBGP), LOCAL_PREF (iBGP) */
  offset = bgp_put_as_path_confed (session, buffer, offset, entry->as_path,
				   cl, pr.as_path,
				   pr.lp_set ? pr.local_pref : entry->local_pref);

  ip4_address_t nh = bgp_ipv4_next_hop_out (session, entry, 0, &pr);
  if (!nh.as_u32)
    {
      if (!session->addpath_tx_ipv4)
	bgp_no_ipv4_next_hop (session, &entry->prefix, entry->prefix_len);
      bgp_policy_route_free (&pr);
      return;
    }
  offset = bgp_put_next_hop (buffer, offset, nh);

  /* The route targets it came with */
  offset = bgp_put_rt_attribute (session, buffer, offset, entry->rts);

  /* MED: kept within the AS (RFC 4271 5.1.4), unless the route-policy
   * sets it */
  if ((internal && entry->med) || pr.med_set)
    offset = bgp_put_med (buffer, offset, pr.med_set ? pr.med : entry->med);

  bgp_put_llgr_stale (&pr, entry->wk);

  /* Communities, aggregation and unknown transitive attributes */
  offset = bgp_put_pass_attrs (session, buffer, offset, pr.pass_attrs);
  bgp_policy_route_free (&pr);
  /* Reflected: ORIGINATOR_ID, CLUSTER_LIST (RFC 4456) */
  offset = bgp_rr_put_attrs (session, entry, buffer, offset);

  attrs_end = offset;
  /* ADD-PATH: the path ID is the path's index + 1 (bgp_rib.c) */
  offset = bgp_put_ipv4_nlri (session, buffer, offset, entry->prefix, entry->prefix_len,
			      entry - bgp_get_main ()->rib_table.entries + 1);
  if (!bgp_update_fits (session, offset))
    {
      bgp_send_update_withdraw_id (
	session, &entry->prefix, entry->prefix_len,
	entry - bgp_get_main ()->rib_table.entries + 1);
      return;
    }

  if (session->batching)
    {
      bgp_batch_add (session, buffer + BGP_UPDATE_ATTRS,
		     attrs_end - BGP_UPDATE_ATTRS,
		     buffer + attrs_end, offset - attrs_end);
      return;
    }

  bgp_update_send (session, buffer, attrs_end, offset);

  vlib_log_debug (bgp_get_main ()->log_class, "Sent UPDATE for %U/%u to %U",
		 format_ip4_address, &entry->prefix, entry->prefix_len,
		 format_bgp_addr, &session->remote_addr);
}

/* Handle ROUTE-REFRESH request from peer: re-send our routes for that
 * AFI/SAFI, bracketed by BoRR/EoRR when Enhanced Route Refresh was
 * negotiated (RFC 7313), so the peer can drop anything we no longer send. */
void
bgp_handle_route_refresh (bgp_session_t *session, u16 afi, u8 safi)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 ipv4 = afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST;
  u8 ipv6 = afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST;
  u8 evpn = afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN;

  if (!(ipv4 && session->mp_reach_ipv4_unicast) &&
      !(ipv6 && session->mp_reach_ipv6_unicast) &&
      !(evpn && session->mp_evpn))
    {
      vlib_log_warn (bm->log_class,
                    "ROUTE-REFRESH for unsupported AFI/SAFI (%u/%u) from %U",
                    afi, safi, format_bgp_addr, &session->remote_addr);
      return;
    }

  if (session->peer_enhanced_rr)
    bgp_send_route_refresh_subtype (session, afi, BGP_RR_BORR, safi);

  if (ipv4)
    {
      bgp_prefix_t *prefix;
      vec_foreach (prefix, bm->prefix_pool)
        bgp_send_update_announce (session, prefix);
      bgp_rib_advertise_all (session);
      bgp_agg_advertise_all (session);
    }
  else if (ipv6)
    bgp_rib6_advertise_all (session);
  else
    {
      bgp_evpn_route_t *evpn_route;
      vec_foreach (evpn_route, bm->evpn_route_pool)
        bgp_send_evpn_update_announce (session, evpn_route);
    }
  if (!evpn && bgp_default_originated (session, ipv6))
    bgp_default_originate_send (session, ipv6, 1);

  if (session->peer_enhanced_rr)
    bgp_send_route_refresh_subtype (session, afi, BGP_RR_EORR, safi);

  vlib_log_info (bm->log_class, "Re-advertised %s routes to %U",
		 ipv4 ? "IPv4 unicast" :
		 ipv6 ? "IPv6 unicast" :
			"L2VPN EVPN",
		 format_bgp_addr,
		 &session->remote_addr);
}
