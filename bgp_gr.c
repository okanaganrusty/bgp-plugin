/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief Graceful restart (RFC 4724), receiving speaker ("helper").
 *
 * We advertise the Graceful Restart capability with our restart time and no
 * AFI/SAFI: we send End-of-RIB, and we do not claim to keep forwarding over
 * a restart of our own (a VPP restart loses its FIB).
 *
 * When a peer that advertised the capability for an AFI/SAFI restarts (the
 * Established session ends without a NOTIFICATION: TCP closed or reset, or
 * the hold timer expired), its routes of that AFI/SAFI are kept and marked
 * stale instead of removed, and stay in use. They are removed when:
 *   - the peer's restart time passes and the session is not back;
 *   - the session is back, but the peer no longer lists the AFI/SAFI or
 *     does not set its Forwarding State bit;
 *   - the peer sends End-of-RIB for it: what it did not re-send is gone;
 *   - the stale-path time (default 360 s) passes after the session is back;
 *   - the session ends again without one of these (RFC 4724 4.2), or for any
 *     other reason (NOTIFICATION, admin shutdown, BFD, peer deleted).
 *
 * IPv4 and IPv6 routes are kept per session (pool index): a session that holds stale
 * routes is kept when the connection closes, also for a passive peer, and
 * the peer's next connection reuses it.
 *
 * Long-lived graceful restart (RFC 9494), IPv4 and IPv6 unicast: when the
 * peer also lists the family in its LLGR capability, its stale routes are not
 * removed when the restart time ends (or at once, with no restart time):
 * they get LLGR_STALE, become least preferred, are sent only to peers that
 * have the LLGR capability (with the LLGR_STALE community), and stay for
 * the peer's long-lived stale time of the family. Routes with NO_LLGR are removed then.
 * EVPN routes are not kept long-lived. We advertise the LLGR capability with
 * no address family (we understand LLGR_STALE; we keep nothing over our own
 * restart).
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>

static u8
bgp_gr_afi_bit (u16 afi, u8 safi)
{
  if (afi == BGP_AFI_IPV4 && safi == BGP_SAFI_UNICAST)
    return BGP_GR_IPV4;
  if (afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST)
    return BGP_GR_IPV6;
  if (afi == BGP_AFI_L2VPN && safi == BGP_SAFI_EVPN)
    return BGP_GR_EVPN;
  return 0;
}

/* The families that can go long-lived, as in peer_llst */
static const u8 bgp_gr_ll_afi[2] = { BGP_GR_IPV4, BGP_GR_IPV6 };

static u8 *
format_bgp_gr_afis (u8 *s, va_list *va)
{
  u32 afis = va_arg (*va, u32);
  if (afis & BGP_GR_IPV4)
    s = format (s, " ipv4-unicast");
  if (afis & BGP_GR_IPV6)
    s = format (s, " ipv6-unicast");
  if (afis & BGP_GR_EVPN)
    s = format (s, " l2vpn-evpn");
  return s;
}

/* OPEN: our capability (code 64). Returns the new offset. */
u32
bgp_gr_put_capability (bgp_session_t *s, u8 *buf, u32 offset)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);

  if (!peer || peer->gr_disabled)
    return offset;
  buf[offset++] = 2; /* Capabilities parameter */
  buf[offset++] = 4;
  buf[offset++] = BGP_CAP_GRACEFUL_RESTART;
  buf[offset++] = 2;
  /* Restart flags 0, restart time (12 bits); no AFI/SAFI */
  *(u16 *) (buf + offset) = clib_host_to_net_u16 (peer->gr_restart_time & 0x0FFF);
  offset += 2;
  /* Long-Lived Graceful Restart (RFC 9494), no AFI/SAFI */
  buf[offset++] = 2;
  buf[offset++] = 2;
  buf[offset++] = BGP_CAP_LLGR;
  buf[offset++] = 0;
  return offset;
}

/* OPEN: the peer's capability. */
void
bgp_gr_parse_capability (bgp_session_t *s, u8 *v, u32 len)
{
  if (len < 2)
    return;
  s->peer_gr = 1;
  s->peer_gr_time = clib_net_to_host_u16 (*(u16 *) v) & 0x0FFF;
  s->peer_gr_afis = s->peer_gr_fwd = 0;
  for (u32 o = 2; o + 4 <= len; o += 4)
    {
      u8 bit = bgp_gr_afi_bit (clib_net_to_host_u16 (*(u16 *) (v + o)), v[o + 2]);
      s->peer_gr_afis |= bit;
      if (v[o + 3] & 0x80)
	s->peer_gr_fwd |= bit;
    }
}

/* OPEN: the peer's LLGR capability (RFC 9494 3) */
void
bgp_gr_parse_llgr (bgp_session_t *s, u8 *v, u32 len)
{
  s->peer_llgr = 1;
  s->peer_llgr_afis = s->peer_llgr_fwd = 0;
  for (u32 o = 0; o + 7 <= len; o += 7)
    {
      u8 bit = bgp_gr_afi_bit (clib_net_to_host_u16 (*(u16 *) (v + o)), v[o + 2]);
      s->peer_llgr_afis |= bit;
      if (v[o + 3] & 0x80)
	s->peer_llgr_fwd |= bit;
      for (int i = 0; i < 2; i++)
	if (bit == bgp_gr_ll_afi[i])
	  s->peer_llst[i] = (v[o + 4] << 16) | (v[o + 5] << 8) | v[o + 6];
    }
}

/* Remove the stale routes of some AFI/SAFIs. */
static void
bgp_gr_purge (bgp_session_t *s, u8 afis, const char *why)
{
  u32 n4 = 0, n6 = 0, ne = 0;

  afis &= s->gr_stale;
  if (!afis)
    return;
  if (afis & BGP_GR_IPV4)
    n4 = bgp_rib_purge_peer_stale (s->session_index);
  if (afis & BGP_GR_IPV6)
    n6 = bgp_rib6_purge_peer_stale (s->session_index);
  if ((afis & BGP_GR_EVPN) && bgp_get_main ()->evpn_rib.initialized)
    ne = bgp_evpn_rib_purge_peer_stale (&s->remote_addr);
  s->gr_stale &= ~afis;
  s->gr_llgr_active &= s->gr_stale;
  if (!s->gr_stale)
    s->gr_deadline = 0;
  vlib_log_info (bgp_get_main ()->log_class,
		 "Peer %U graceful restart:%U: %s, %u IPv4, %u IPv6 and %u "
		 "EVPN stale route(s) removed",
		 format_bgp_addr, &s->remote_addr, format_bgp_gr_afis, afis, why, n4, n6, ne);
}

void
bgp_gr_purge_all (bgp_session_t *s, const char *why)
{
  bgp_gr_purge (s, s->gr_stale, why);
}

/* The session goes Idle. Returns 1 when its routes are kept (stale), 0 when
 * the caller removes them. Uses the peer's capability: call before the
 * session's capabilities are reset. */
int
bgp_gr_session_down (bgp_session_t *s, bgp_state_t old_state)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
  u8 graceful = s->gr_graceful;
  u8 keep;

  s->gr_graceful = 0;
  if (!graceful)
    {
      bgp_gr_purge_all (s, "session down");
      return 0;
    }
  /* A reconnect attempt failed while the peer restarts: keep waiting (the
   * session has no other routes) */
  if (old_state != BGP_STATE_ESTABLISHED)
    return s->gr_stale != 0;
  /* Restarting again before End-of-RIB: the old stale routes go (4.2) */
  bgp_gr_purge_all (s, "session down again before End-of-RIB");
  if ((!s->peer_gr && !s->peer_llgr) || !peer || peer->gr_disabled || vlib_get_thread_index () != 0)
    return 0;
  u8 ll_ok = 0, afis = (s->mp_reach_ipv4_unicast ? BGP_GR_IPV4 : 0) |
		       (s->mp_reach_ipv6_unicast ? BGP_GR_IPV6 : 0) |
		       (s->mp_evpn ? BGP_GR_EVPN : 0);
  for (int i = 0; i < 2; i++)
    if (s->peer_llgr && s->peer_llst[i])
      ll_ok |= bgp_gr_ll_afi[i] & s->peer_llgr_afis & afis;
  keep = ((s->peer_gr ? s->peer_gr_afis : 0) & afis) | ll_ok;
  if (!keep)
    return 0;

  if (keep & BGP_GR_IPV4)
    bgp_rib_mark_peer_stale (s->session_index);
  else
    bgp_rib_cleanup_peer_routes (s->session_index);
  if (keep & BGP_GR_IPV6)
    bgp_rib6_mark_peer_stale (s->session_index);
  else
    bgp_rib6_peer_down (s->session_index);
  if (keep & BGP_GR_EVPN)
    bgp_evpn_rib_mark_peer_stale (&s->remote_addr);
  else
    bgp_evpn_rib_peer_down (&s->remote_addr);
  s->gr_stale = keep;
  s->gr_llgr_ok = ll_ok;
  s->gr_llst[0] = s->peer_llst[0];
  s->gr_llst[1] = s->peer_llst[1];
  s->gr_llgr_active = 0;
  /* Restart time; none (no GR, or 0) goes long-lived at the next tick */
  s->gr_deadline = vlib_time_now (vlib_get_main ()) + (s->peer_gr ? s->peer_gr_time : 0);
  s->gr_restarts++;
  vlib_log_warn (bgp_get_main ()->log_class,
		 "Peer %U restarting (graceful restart):%U routes kept as stale "
		 "for up to %u s",
		 format_bgp_addr, &s->remote_addr, format_bgp_gr_afis, keep, s->peer_gr_time);
  return 1;
}

/* Established again: keep the stale routes of the AFI/SAFIs whose forwarding
 * the peer kept, until End-of-RIB or the stale-path time. */
void
bgp_gr_session_established (bgp_session_t *s)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
  u8 fwd;

  if (!s->gr_stale)
    return;
  fwd = s->peer_gr ? s->peer_gr_fwd & s->peer_gr_afis : 0;
  /* Long-lived: the LLGR capability's Forwarding State bit (RFC 9494 4.2) */
  if (s->gr_llgr_active)
    fwd = (fwd & ~s->gr_llgr_active) |
	  (s->peer_llgr ? s->peer_llgr_fwd & s->peer_llgr_afis & s->gr_llgr_active : 0);
  s->gr_llgr_active = 0;
  bgp_gr_purge (s, s->gr_stale & ~fwd, "forwarding state not kept by the peer");
  if (s->gr_stale)
    s->gr_deadline =
      vlib_time_now (vlib_get_main ()) + (peer ? peer->gr_stale_time : BGP_GR_STALE_TIME_DEFAULT);
}

/* End-of-RIB from the peer. */
void
bgp_gr_end_of_rib (bgp_session_t *s, u16 afi, u8 safi)
{
  bgp_gr_purge (s, bgp_gr_afi_bit (afi, safi), "End-of-RIB");
}

/* bgp-process, every second. */
void
bgp_gr_tick (bgp_session_t *s, f64 now)
{
  u32 kept, gone;

  if (!s->gr_stale || !s->gr_deadline || now < s->gr_deadline)
    return;
  if (s->state != BGP_STATE_ESTABLISHED && (s->gr_llgr_active || (s->gr_llgr_ok & s->gr_stale)))
    {
      if (!s->gr_llgr_active)
	{
	  /* Restart time over: long-lived, and the other families go */
	  bgp_gr_purge (s, s->gr_stale & ~s->gr_llgr_ok, "restart time expired");
	  s->gr_llgr_active = s->gr_stale;
	  for (int i = 0; i < 2; i++)
	    {
	      if (!(s->gr_llgr_active & bgp_gr_ll_afi[i]))
		continue;
	      kept = i ? bgp_rib6_peer_llgr (s->session_index, &gone) :
			 bgp_rib_peer_llgr (s->session_index, &gone);
	      s->gr_ll_end[i] = now + s->gr_llst[i];
	      vlib_log_warn (bgp_get_main ()->log_class,
			     "Peer %U long-lived graceful restart: %u IPv%u "
			     "route(s) LLGR_STALE for up to %u s, %u with "
			     "NO_LLGR removed",
			     format_bgp_addr, &s->remote_addr, kept, i ? 6 : 4, s->gr_llst[i],
			     gone);
	    }
	}
      s->gr_deadline = 0;
      for (int i = 0; i < 2; i++)
	{
	  if (!(s->gr_llgr_active & bgp_gr_ll_afi[i]))
	    continue;
	  if (now >= s->gr_ll_end[i])
	    bgp_gr_purge (s, bgp_gr_ll_afi[i], "long-lived stale time expired");
	  else if (!s->gr_deadline || s->gr_ll_end[i] < s->gr_deadline)
	    s->gr_deadline = s->gr_ll_end[i];
	}
      return;
    }
  bgp_gr_purge_all (s, s->state == BGP_STATE_ESTABLISHED ? "stale-path time expired" :
							   "restart time expired");
}

void
bgp_gr_show (vlib_main_t *vm, bgp_peer_config_t *peer, bgp_session_t *s)
{
  f64 now = vlib_time_now (vm);

  if (peer->gr_disabled)
    {
      vlib_cli_output (vm, "    Graceful restart: off");
      return;
    }
  vlib_cli_output (vm,
		   "    Graceful restart: helper, restart time %u s, "
		   "stale-path time %u s",
		   peer->gr_restart_time, peer->gr_stale_time);
  if (!s)
    return;
  if (s->peer_gr)
    vlib_cli_output (vm, "      Peer: restart time %u s, preserves:%U%s", s->peer_gr_time,
		     format_bgp_gr_afis, s->peer_gr_afis, s->peer_gr_afis ? "" : " none");
  if (s->peer_llgr && s->peer_llst[0] && s->peer_llst[1] && s->peer_llst[0] != s->peer_llst[1])
    vlib_cli_output (vm,
		     "      Peer long-lived: stale time %u s for IPv4, %u "
		     "s for IPv6, preserves:%U",
		     s->peer_llst[0], s->peer_llst[1], format_bgp_gr_afis, s->peer_llgr_afis);
  else if (s->peer_llgr)
    vlib_cli_output (vm,
		     "      Peer long-lived: stale time %u s, "
		     "preserves:%U%s",
		     clib_max (s->peer_llst[0], s->peer_llst[1]), format_bgp_gr_afis,
		     s->peer_llgr_afis, s->peer_llgr_afis ? "" : " none");
  if (s->gr_stale)
    vlib_cli_output (vm, "      Keeping stale routes:%U%s (%U left)", format_bgp_gr_afis,
		     s->gr_stale, s->gr_llgr_active ? " long-lived" : "", format_bgp_duration,
		     s->gr_deadline - now);
  if (s->gr_restarts)
    vlib_cli_output (vm, "      Peer restarts: %u", s->gr_restarts);
}

/* ---- configuration ---------------------------------------------------- */

/* ~0 keeps a value */
clib_error_t *
bgp_ctl_peer_graceful_restart (ip46_address_t *addr, u32 on, u32 rt, u32 st)
{
  bgp_peer_config_t *peer;

  if (rt != ~0 && rt > 4095)
    return clib_error_return (0, "restart-time must be 0 to 4095 s");
  if (st != ~0 && (st < 1 || st > 3600))
    return clib_error_return (0, "stale-time must be 1 to 3600 s");
  if (!(peer = bgp_peer_lookup (addr)))
    return clib_error_return (0, "peer not found");

  bgp_main_thread_lock ();
  if (on != ~0)
    peer->gr_disabled = !on;
  if (rt != ~0)
    peer->gr_restart_time = rt;
  if (st != ~0)
    peer->gr_stale_time = st;
  if (peer->gr_disabled)
    {
      bgp_session_t *s = bgp_session_find_by_peer (addr);
      if (s)
	bgp_gr_purge_all (s, "graceful restart turned off");
    }
  bgp_main_thread_unlock ();
  /* The capability is in the next OPEN */
  return 0;
}

BGP_CLI (bgp_peer_gr_command, "bgp peer graceful-restart",
	 "bgp peer graceful-restart <addr> [on|off] "
	 "[restart-time <s>] [stale-time <s>]")
{
  ip46_address_t addr;
  u32 on = ~0, rt = ~0, st = ~0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "on"))
	on = 1;
      else if (unformat (input, "off"))
	on = 0;
      else if (unformat (input, "restart-time %u", &rt))
	;
      else if (unformat (input, "stale-time %u", &st))
	;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_peer_graceful_restart (&addr, on, rt, st);
}
