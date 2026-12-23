/*
 * The main "show bgp" commands, and helpers for the others.
 *
 * Layout of every show command:
 *   - a title line at the left margin, its lines indented by two spaces;
 *   - a blank line between sections. vlib_cli_output (vm, "") prints nothing:
 *     use bgp_show_blank();
 *   - tables have one header line, and columns wide enough for the addresses
 *     configured (IPv6 ones take up to 39 characters);
 *   - times are 1d5h24m30s, without the units that are 0 in front
 *     (format_bgp_duration, format_bgp_since);
 *   - nothing to show is said in words, not with empty output.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>

static const char *bgp_origin_names[] = { "IGP", "EGP", "Incomplete" };

static const char *
bgp_origin_name (u8 origin)
{
  return origin < ARRAY_LEN (bgp_origin_names) ? bgp_origin_names[origin] :
						 "Unknown";
}

void
bgp_show_blank (vlib_main_t *vm)
{
  vlib_cli_output (vm, "\n");
}

/* Seconds (f64) as 1d5h24m30s; 5m0s, 12s: from the first unit that is not 0 */
u8 *
format_bgp_duration (u8 *s, va_list *args)
{
  f64 t = va_arg (*args, f64);
  u64 sec = t > 0 ? (u64) t : 0;

  if (sec >= 86400)
    s = format (s, "%lud", sec / 86400);
  if (sec >= 3600)
    s = format (s, "%uh", (u32) (sec / 3600 % 24));
  if (sec >= 60)
    s = format (s, "%um", (u32) (sec / 60 % 60));
  return format (s, "%us", (u32) (sec % 60));
}

/* The time since then (f64, as vlib_time_now); "-" for 0, never */
u8 *
format_bgp_since (u8 *s, va_list *args)
{
  f64 t = va_arg (*args, f64);

  return t ? format (s, "%U", format_bgp_duration,
		     vlib_time_now (vlib_get_main ()) - t) :
	     format (s, "-");
}

/* The wider of the two */
static u32
bgp_show_wider (u32 width, u8 *s)
{
  width = clib_max (width, vec_len (s));
  vec_free (s);
  return width;
}

/* Column width for the addresses of the peers */
u32
bgp_show_peer_width (void)
{
  bgp_peer_config_t *p;
  u32 w = 15;

  vec_foreach (p, bgp_get_main ()->peers)
    w = bgp_show_wider (w, format (0, "%U", format_bgp_addr, &p->remote_addr));
  return w;
}

clib_error_t *
bgp_cli_unknown (unformat_input_t *input)
{
  return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
}

/* on | off */
uword
unformat_bgp_on_off (unformat_input_t *input, va_list *args)
{
  u8 *on = va_arg (*args, u8 *);

  *on = unformat (input, "on");
  return *on || unformat (input, "off");
}

/* A vector as a column, "%-13U": "%-13v" cuts a longer one, so that a count
 * loses digits. */
u8 *
format_bgp_col (u8 *s, va_list *args)
{
  u8 *v = va_arg (*args, u8 *);

  vec_append (s, v);
  return s;
}

static u8 *
format_bgp_as_list (u8 *s, va_list *args)
{
  u32 *as, *path = va_arg (*args, u32 *);

  vec_foreach (as, path)
    s = format (s, "%s%u", as == path ? "" : " ", *as);
  return s;
}

static bgp_session_t *
bgp_show_session (bgp_peer_config_t *peer)
{
  return bgp_is_enabled () ? bgp_session_find_by_peer (&peer->remote_addr) : 0;
}

/* ---- peers ---------------------------------------------------------------- */

/* One line for each peer. Counts are of routes now: IPv4 and IPv6
 * received (after the inbound filters) / sent; EVPN accepted = stored,
 * imported / sent, and stored, filtered = not imported, dropped = refused by a limit (total). */
static void
bgp_show_peer_table (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;
  u32 w = bgp_show_peer_width ();

  if (!vec_len (bm->peers))
    {
      vlib_cli_output (vm, "  No peers configured");
      return;
    }
  vlib_cli_output (vm, "  %-*s  %-10s  %-10s  %-7s  %-11s  %-13s  %-13s  %-13s  %-13s  %-18s  %s",
		   w, "Remote Address", "Remote AS", "Local AS", "Mode", "State",
		   "Uptime", "IPv4 Recv/Adv", "IPv6 Recv/Adv", "EVPN Imp/Adv",
		   "EVPN Acc/Filt/Drop", "Hold/Keep");
  vec_foreach (peer, bm->peers)
    {
      bgp_session_t *s = bgp_show_session (peer);
      u8 up = s && s->state == BGP_STATE_ESTABLISHED;
      u32 acc, imp, v4;
      u8 *state, *uptime, *ipv4, *ipv6, *evpn, *used;

      bgp_peer_route_counts (peer, &acc, &imp, &v4);
      state = format (0, "%U", format_bgp_state, s ? s->state : BGP_STATE_IDLE);
      uptime = format (0, "%U", format_bgp_since, up ? s->established_time : 0.0);
      ipv4 = format (0, "%u/%u", v4, s ? bgp_ipv4_advertised (s, 0) : 0);
      ipv6 = format (0, "%u/%u", s ? bgp_rib6_received (s) : 0,
		     s ? bgp_rib6_advertised (s, 0) : 0);
      evpn = format (0, "%u/%u/%lu", acc, acc - imp, bgp_peer_dropped_total (peer));
      used = format (0, "%u/%u", imp, s ? bgp_evpn_advertised (s, 0) : 0);
      vlib_cli_output (
	vm,
	"  %-*U  %-10u  %-10u  %-7s  %-11U  %-13U  %-13U  %-13U  %-13U  %-18U  %u/%u",
	w,
	format_bgp_addr, &peer->remote_addr, peer->remote_as, bgp_peer_local_as (peer),
	peer->connection_mode == BGP_CONN_MODE_PASSIVE ? "Passive" : "Active",
	format_bgp_col, state, format_bgp_col, uptime, format_bgp_col, ipv4,
	format_bgp_col, ipv6, format_bgp_col, used, format_bgp_col, evpn,
	s ? s->hold_time : 0, s ? s->keepalive_time : 0);
      vec_free (state);
      vec_free (uptime);
      vec_free (ipv4);
      vec_free (ipv6);
      vec_free (evpn);
      vec_free (used);
    }
}

BGP_CLI (bgp_show_peers_command, "show bgp peers", "show bgp peers")
{
  vlib_cli_output (vm, "BGP Peers");
  bgp_show_peer_table (vm);
  return 0;
}

static const char *
bgp_yes_no (u8 x)
{
  return x ? "yes" : "no";
}

/* "enabled, negotiated" for an address family of a peer */
static void
bgp_show_peer_family (vlib_main_t *vm, const char *name, u8 enabled,
		      bgp_session_t *s, u8 negotiated, const char *note)
{
  vlib_cli_output (vm, "    %s: %s%s%s", name, enabled ? "enabled" : "disabled",
		   s && s->state == BGP_STATE_ESTABLISHED ?
		     (negotiated ? ", negotiated" : ", not negotiated") :
		     "",
		   note);
}

static void
bgp_show_peer_source (vlib_main_t *vm, bgp_peer_config_t *peer, bgp_session_t *s)
{
  u8 *from;

  if (!ip46_address_is_zero (&peer->local_addr))
    from = format (0, "local address %U", format_bgp_addr, &peer->local_addr);
  else if (bgp_source_is_set (&peer->update_source))
    {
      ip46_address_t a = { 0 };
      u8 by_addr = !ip46_address_is_zero (&peer->update_source.addr);
      from = format (0, "update-source %U", format_bgp_source,
		     &peer->update_source);
      if (!bgp_source_address (&peer->update_source,
			       ip46_address_is_ip4 (&peer->remote_addr), &a))
	from = format (from, by_addr ? " (not an address of ours)" :
				       " (no address)");
      else if (!by_addr)
	from = format (from, " (%U)", format_bgp_addr, &a);
    }
  else
    from = format (0, "the egress interface's address");
  if (s && !ip46_address_is_zero (&s->local_addr) &&
      s->state >= BGP_STATE_OPEN_SENT)
    from = format (from, ", now %U", format_bgp_addr, &s->local_addr);
  vlib_cli_output (vm, "  Source: %v", from);
  vec_free (from);
  if (s && s->state == BGP_STATE_ESTABLISHED)
    {
      ip6_address_t nh6;
      from = s->local_ip4.as_u32 ?
	       format (0, "%U", format_ip4_address, &s->local_ip4) :
	       format (0, "no IPv4 address");
      if (bgp_rib6_local_nh (s, &nh6))
	from = format (from, ", %U", format_ip6_address, &nh6);
      vlib_cli_output (vm, "  Next hop self: %v", from);
      vec_free (from);
    }
}

static void
bgp_show_peer_timers (vlib_main_t *vm, bgp_peer_config_t *peer, bgp_session_t *s)
{
  f64 now = vlib_time_now (vm);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Timers");
  vlib_cli_output (vm, "    Configured: hold time %u s, keepalive %u s, "
		       "connect retry %u s",
		   peer->hold_time, peer->keepalive_time,
		   peer->connect_retry_time);
  if (s)
    {
      if (s->hold_timer)
	vlib_cli_output (vm, "    Hold timer expires in: %U", format_bgp_duration,
			 s->hold_timer - now);
      if (s->connect_retry_timer)
	vlib_cli_output (vm, "    %s in: %U",
			 s->state == BGP_STATE_CONNECT ? "Connect timeout" :
							 "Reconnect",
			 format_bgp_duration, s->connect_retry_timer - now);
      if (s->state == BGP_STATE_ESTABLISHED)
	{
	  vlib_cli_output (vm, "    Last read: %U ago", format_bgp_since,
			   s->last_msg_received);
	  vlib_cli_output (vm, "    Last write: %U ago", format_bgp_since,
			   s->last_keepalive_sent);
	}
    }
  vlib_cli_output (vm, "    Next idle-hold backoff: %u seconds",
		   peer->idle_hold_time ? peer->idle_hold_time :
					  BGP_IDLE_HOLD_INITIAL);
}

static void
bgp_show_peer_capabilities (vlib_main_t *vm, bgp_peer_config_t *peer,
			    bgp_session_t *s)
{
  static const char *ap[] = { "none", "receive", "send", "both" };
  u8 *c = 0;

#define _(on, name)                                                           \
  if (on)                                                                     \
    c = format (c, "%s%s", c ? ", " : "", name);
  _ (peer->afi_ipv4_unicast, "multiprotocol ipv4-unicast")
  _ (peer->afi_ipv6_unicast, "multiprotocol ipv6-unicast")
  _ (peer->afi_l2vpn_evpn, "multiprotocol l2vpn-evpn")
  _ (1, "route-refresh, enhanced-route-refresh, 4-octet-as")
  _ (peer->addpath_evpn, "add-path l2vpn-evpn")
  _ (peer->addpath_ipv4, "add-path ipv4-unicast")
  _ (peer->addpath_ipv6 && peer->afi_ipv6_unicast, "add-path ipv6-unicast")
#undef _
  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Capabilities");
  vlib_cli_output (vm, "    Advertised: %v", c);
  vec_free (c);
  if (!s || s->state < BGP_STATE_OPEN_CONFIRM)
    return;
  vlib_cli_output (vm,
		   "    Negotiated: ipv4-unicast %s, ipv6-unicast %s, "
		   "l2vpn-evpn %s, route-refresh %s%s, 4-octet-as %s",
		   bgp_yes_no (s->mp_reach_ipv4_unicast),
		   bgp_yes_no (s->mp_reach_ipv6_unicast), bgp_yes_no (s->mp_evpn),
		   bgp_yes_no (s->peer_route_refresh),
		   s->peer_enhanced_rr ? " (enhanced)" : "", bgp_yes_no (s->as4));
  vlib_cli_output (vm, "    ADD-PATH l2vpn-evpn: rx %s, tx %s (offered %s, peer %s)",
		   bgp_yes_no (s->addpath_rx_evpn), bgp_yes_no (s->addpath_tx_evpn),
		   ap[s->local_addpath_evpn & 3], ap[s->peer_addpath_evpn & 3]);
  vlib_cli_output (vm, "    ADD-PATH ipv4-unicast: rx %s, tx %s (offered %s, peer %s)",
		   bgp_yes_no (s->addpath_rx_ipv4), bgp_yes_no (s->addpath_tx_ipv4),
		   ap[s->local_addpath_ipv4 & 3], ap[s->peer_addpath_ipv4 & 3]);
  vlib_cli_output (vm, "    ADD-PATH ipv6-unicast: rx %s, tx %s (offered %s, peer %s)",
		   bgp_yes_no (s->addpath_rx_ipv6), bgp_yes_no (s->addpath_tx_ipv6),
		   ap[s->local_addpath_ipv6 & 3], ap[s->peer_addpath_ipv6 & 3]);
  vlib_cli_output (vm, "    Extended next hop (RFC 8950): %s",
		   bgp_yes_no (s->ext_nh));
  vlib_cli_output (vm, "    Extended message (RFC 8654): %s",
		   bgp_yes_no (s->ext_msg));
}

/* Received, withdrawn and dropped count since the peer was configured */
static void
bgp_show_peer_routes (vlib_main_t *vm, bgp_peer_config_t *peer, bgp_session_t *s)
{
  bgp_peer_counters_t *pc = &peer->counters;
  u32 acc, imp, v4;
  u64 v4_dropped = 0, v6_dropped = 0;

  bgp_peer_route_counts (peer, &acc, &imp, &v4);
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    {
      v4_dropped += pc->ipv4_dropped[i];
      v6_dropped += pc->ipv6_dropped[i];
    }

  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Routes");
  vlib_cli_output (vm,
		   "    IPv4 unicast routes: received %lu, withdrawn %lu, in RIB "
		   "%u, advertised %u, dropped %lu",
		   pc->ipv4_received, pc->ipv4_withdrawn, v4,
		   s ? bgp_ipv4_advertised (s, 0) : 0, v4_dropped);
#define _(sym, name, desc)                                                    \
  if (pc->ipv4_dropped[BGP_DROP_##sym])                                       \
    vlib_cli_output (vm, "      dropped %s: %lu", name,                       \
		     pc->ipv4_dropped[BGP_DROP_##sym]);
  foreach_bgp_drop_reason
#undef _
  if (peer->afi_ipv6_unicast)
    vlib_cli_output (vm,
		     "    IPv6 unicast routes: received %lu, withdrawn %lu, in RIB "
		     "%u, advertised %u, dropped %lu",
		     pc->ipv6_received, pc->ipv6_withdrawn,
		     s ? bgp_rib6_received (s) : 0,
		     s ? bgp_rib6_advertised (s, 0) : 0, v6_dropped);
#define _(sym, name, desc)                                                    \
  if (pc->ipv6_dropped[BGP_DROP_##sym])                                       \
    vlib_cli_output (vm, "      dropped %s: %lu", name,                       \
		     pc->ipv6_dropped[BGP_DROP_##sym]);
  foreach_bgp_drop_reason
#undef _
  vlib_cli_output (vm,
		   "    L2VPN EVPN routes: received %lu, withdrawn %lu, accepted "
		   "%u (now), imported %u, filtered %u, advertised %u, dropped %lu",
		   pc->evpn_received, pc->evpn_withdrawn, acc, imp, acc - imp,
		   s ? bgp_evpn_advertised (s, 0) : 0,
		   bgp_peer_dropped_total (peer));
#define _(sym, name, desc)                                                    \
  if (pc->evpn_dropped[BGP_DROP_##sym])                                       \
    vlib_cli_output (vm, "      dropped %s: %lu", name,                       \
		     pc->evpn_dropped[BGP_DROP_##sym]);
  foreach_bgp_drop_reason
#undef _
  vlib_cli_output (vm, "    AS_PATH rejected (AS loop or first AS): %lu",
		   pc->as_path_rejected);
  if (peer->max_ipv4_routes)
    vlib_cli_output (vm, "    Max routes (IPv4): %u%s", peer->max_ipv4_routes,
		     peer->max_ipv4_warning_only ? " (warning-only)" : "");
  if (peer->max_ipv6_routes)
    vlib_cli_output (vm, "    Max routes (IPv6): %u%s", peer->max_ipv6_routes,
		     peer->max_ipv6_warning_only ? " (warning-only)" : "");
  if (peer->max_routes)
    vlib_cli_output (vm, "    Max routes (EVPN): %u%s", peer->max_routes,
		     peer->max_routes_warning_only ? " (warning-only)" : "");
  if (s)
    vlib_cli_output (vm, "    Send queue: %u bytes (peak %lu)",
		     vec_len (s->tx_pending) - s->tx_pending_off,
		     s->tx_backlog_peak);
}

BGP_CLI (bgp_show_peer_command, "show bgp peer", "show bgp peer <addr>")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;
  bgp_session_t *s;
  ip46_address_t addr;
  u8 ibgp;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return bgp_show_error (vm, input, "expected the address of a peer");
  if (!(peer = bgp_peer_lookup (&addr)))
    {
      vlib_cli_output (vm, "Peer %U not found", format_bgp_addr, &addr);
      return 0;
    }
  s = bgp_show_session (peer);
  ibgp = bgp_peer_is_ibgp (peer, bm->local_as);

  vlib_cli_output (vm, "BGP neighbor is %U, remote AS %u, local AS %u, %s link",
		   format_bgp_addr, &addr, peer->remote_as, bgp_peer_local_as (peer),
		   ibgp ? "internal" : "external");
  vlib_cli_output (vm, "  BGP state = %U%s", format_bgp_state,
		   s ? s->state : BGP_STATE_IDLE,
		   bgp_is_enabled () ? "" : " (BGP is not enabled)");
  if (s)
    vlib_cli_output (vm, "  In this state for: %U", format_bgp_since,
		     s->state_since);
  if (s && s->state == BGP_STATE_ESTABLISHED)
    vlib_cli_output (vm, "  Uptime: %U", format_bgp_since, s->established_time);
  if (s && s->last_error_code)
    vlib_cli_output (vm, "  Last notification: code %u subcode %u",
		     s->last_error_code, s->last_error_subcode);
  if (vec_len (peer->shutdown_tx))
    vlib_cli_output (vm, "  Shutdown message sent: \"%v\"", peer->shutdown_tx);
  if (vec_len (peer->shutdown_rx))
    vlib_cli_output (vm, "  Shutdown message received: \"%v\"", peer->shutdown_rx);
  vlib_cli_output (vm,
		   "  Session: %s (%s), local-pref %u, next-hop-self %s, "
		   "enforce-first-as %s, allowas-in %u",
		   ibgp ? "iBGP" : "eBGP",
		   peer->connection_mode == BGP_CONN_MODE_PASSIVE ? "passive" :
								    "active",
		   peer->local_pref, peer->next_hop_self ? "on" : "off",
		   peer->enforce_first_as ? "on" : "off", peer->allowas_in);
  bgp_show_peer_source (vm, peer, s);
  if (s && s->state >= BGP_STATE_OPEN_CONFIRM)
    vlib_cli_output (vm, "  Router ID: remote %U, local %U", format_ip4_address,
		     &s->remote_bgp_id, format_ip4_address, &bm->router_id);
  else
    vlib_cli_output (vm, "  Router ID: remote unknown, local %U",
		     format_ip4_address, &bm->router_id);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Address families");
  bgp_show_peer_family (vm, "IPv4 unicast", peer->afi_ipv4_unicast, s,
			s && s->mp_reach_ipv4_unicast, "");
  bgp_show_peer_family (vm, "IPv6 unicast", peer->afi_ipv6_unicast, s,
			s && s->mp_reach_ipv6_unicast, "");
  bgp_show_peer_family (vm, "L2VPN EVPN", peer->afi_l2vpn_evpn, s, s && s->mp_evpn,
			bm->evpn_dataplane ?
			  "" :
			  " (control plane only: no VXLAN dataplane)");
  bgp_show_peer_routes (vm, peer, s);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Policy");
  bgp_policy_show_peer (vm, peer);
  vlib_cli_output (vm, "    Redistribute:%s%s%s",
		   peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED ?
		     " connected" :
		     "",
		   peer->redistribute_flags & BGP_REDISTRIBUTE_STATIC ? " static" :
									"",
		   peer->redistribute_flags ? "" : " nothing");
  vlib_cli_output (vm, "    Soft reconfiguration inbound: %s",
		   peer->soft_reconfig_inbound ? "on" : "off");
  if (peer->group)
    vlib_cli_output (vm, "    Peer group: %v%s",
		     bgp_get_main ()->peer_groups[peer->group - 1].name,
		     peer->dynamic ? " (dynamic neighbor)" : "");
  if (peer->default_originate4 || peer->default_originate6)
    vlib_cli_output (vm, "    Default route originated: %s%s%s",
		     peer->default_originate4 ? "ipv4-unicast" : "",
		     peer->default_originate4 && peer->default_originate6 ?
		       ", " : "",
		     peer->default_originate6 ? "ipv6-unicast" : "");
  if (peer->mrai)
    vlib_cli_output (vm, "    MRAI: %u s", peer->mrai);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "  Protection");
  bgp_gr_show (vm, peer, s);
  bgp_gtsm_show (vm, peer);
  bgp_auth_show (vm, peer);
  if (peer->bfd)
    vlib_cli_output (vm, "    BFD: %s, %u ms x %u%s, closed the session %u time(s)",
		     s ? bgp_bfd_state_str (s) : "off", peer->bfd_interval_ms,
		     peer->bfd_multiplier,
		     s && s->bfd_multihop && s->bfd_state != BGP_BFD_NONE ?
		       ", multihop" : "",
		     s ? s->bfd_downs : 0);

  bgp_show_peer_timers (vm, peer, s);
  bgp_show_peer_capabilities (vm, peer, s);
  return 0;
}

/* ---- show bgp ------------------------------------------------------------- */

BGP_CLI (bgp_show_command, "show bgp", "show bgp")
{
  bgp_main_t *bm = bgp_get_main_if_enabled ();
  bgp_session_t *s;
  u32 n_up = 0;

  if (!bm)
    {
      vlib_cli_output (vm, "BGP is not enabled");
      return 0;
    }

  vlib_cli_output (vm, "BGP Status");
  vlib_cli_output (vm, "  Local AS: %u", bm->local_as);
  vlib_cli_output (vm, "  Router ID: %U", format_ip4_address, &bm->router_id);
  vlib_cli_output (vm, "  EVPN dataplane: %s",
		   bm->evpn_dataplane ?
		     "VXLAN (vxlan_plugin.so), MPLS" :
		     "VXLAN disabled, BGP speaker only (vxlan_plugin.so not "
		     "loaded); MPLS");
  vlib_cli_output (vm, "  eBGP requires a policy (RFC 8212): %s",
		   bm->ebgp_policy_off ? "off" : "on");
  if (bm->refused_n)
    vlib_cli_output (vm,
		     "  Refused connections: %lu (not from a known peer; last "
		     "from %U: %s)",
		     bm->refused_n, format_bgp_addr, &bm->refused_last_addr,
		     bgp_refused_reasons[bm->refused_last_reason]);
  else
    vlib_cli_output (vm, "  Refused connections: 0");

  bgp_foreach_session (s)
    n_up += s->state == BGP_STATE_ESTABLISHED;
  bgp_show_blank (vm);
  vlib_cli_output (vm, "BGP Peers: %u configured, %u established",
		   vec_len (bm->peers), n_up);
  bgp_show_peer_table (vm);

  bgp_show_blank (vm);
  bgp_show_families (vm);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "BGP RIB (IPv4 unicast)");
  vlib_cli_output (vm, "  Paths: %u, best: %u, FIB installed: %u",
		   bm->rib_table.n_routes, bm->rib_table.n_best_routes,
		   bm->rib_table.n_fib_installed);

  bgp_show_blank (vm);
  vlib_cli_output (vm, "BGP RIB (IPv6 unicast)");
  vlib_cli_output (vm, "  Paths: %u, prefixes: %lu, FIB installed: %u",
		   bm->rib6_n_paths, pool_elts (bm->rib6_prefixes),
		   bm->rib6_installed);
  return 0;
}

/* ---- the RIBs --------------------------------------------------------------- */

/* The next hop column: IPv4, or IPv6 (RFC 8950) */
static u8 *
format_bgp_rib_nh (u8 *s, va_list *args)
{
  bgp_rib_entry_t *e = va_arg (*args, bgp_rib_entry_t *);
  if (!ip6_address_is_zero (&e->next_hop6))
    return format (s, "%U", format_ip6_address, &e->next_hop6);
  return format (s, "%U", format_ip4_address, &e->next_hop);
}

static u8 *
format_bgp_rib_flags (u8 *s, va_list *args)
{
  bgp_rib_prefix_t *rp = va_arg (*args, bgp_rib_prefix_t *);
  bgp_rib_entry_t *e = va_arg (*args, bgp_rib_entry_t *);

  return format (s, "%s%s%s%s%s%s%s%s%s%s", bgp_rib_path_usable (rp, e) ? "" : "U",
		 e->rpki == BGP_RPKI_VALID   ? "R" :
		 e->rpki == BGP_RPKI_INVALID ? "I" :
					       "",
		 (e->flags & BGP_RIB_FLAG_DAMPED) ? "d" : "",
		 (e->flags & BGP_RIB_FLAG_VALID) ? "V" : "",
		 (e->flags & BGP_RIB_FLAG_BEST) ? "B" : "",
		 (e->flags & BGP_RIB_FLAG_ADVERTISED) ? "A" : "",
		 (e->flags & BGP_RIB_FLAG_FIB_INSTALLED) ? "F" : "",
		 (e->flags & BGP_RIB_FLAG_STALE) ? "S" : "",
		 (e->flags & BGP_RIB_FLAG_MULTIPATH) ? "M" : "",
		 (e->wk & BGP_WK_LLGR_STALE) ? "L" : "");
}

static uword
unformat_bgp_show_family (unformat_input_t *input, va_list *args)
{
  u8 *f = va_arg (*args, u8 *);

  if (unformat (input, "ipv4-unicast") || unformat (input, "ipv4"))
    *f |= BGP_SHOW_IPV4;
  else if (unformat (input, "ipv6-unicast") || unformat (input, "ipv6"))
    *f |= BGP_SHOW_IPV6;
  else if (unformat (input, "l2vpn-evpn") || unformat (input, "evpn"))
    *f |= BGP_SHOW_EVPN;
  else
    return 0;
  return 1;
}

/* [ipv4-unicast] [ipv6-unicast] [<prefix>/<len> | <address>] [peer <addr>] */
static uword
unformat_bgp_show_filter (unformat_input_t *input, va_list *args)
{
  bgp_show_filter_t *f = va_arg (*args, bgp_show_filter_t *);
  u32 len;

  if (unformat (input, "%U", unformat_bgp_show_family, &f->families))
    return !(f->families & BGP_SHOW_EVPN);
  if (unformat (input, "peer %U", unformat_bgp_addr, &f->peer))
    return 1;
  if (unformat (input, "detail"))
    return f->detail = 1;
  (void) unformat (input, "prefix");
  if (unformat (input, "%U", unformat_ip4_address, &f->pfx.addr.ip4))
    f->pfx.is_ip6 = 0;
  else if (unformat (input, "%U", unformat_ip6_address, &f->pfx.addr.ip6))
    f->pfx.is_ip6 = 1;
  else
    return 0;
  if (unformat (input, "/%u", &len))
    {
      if (len > (f->pfx.is_ip6 ? 128 : 32))
	return 0;
      f->pfx.len = len;
      f->have_prefix = 1;
    }
  else
    f->have_addr = 1;
  return 1;
}

static int
bgp_show_in_prefix (const u8 *addr, const u8 *pfx, u32 len)
{
  u32 bytes = len / 8, bits = len % 8;

  return !memcmp (addr, pfx, bytes) &&
	 (!bits || !((addr[bytes] ^ pfx[bytes]) >> (8 - bits)));
}

int
bgp_show_match (bgp_show_filter_t *f, const void *prefix, u8 len, u8 is_ip6,
		ip46_address_t *peer)
{
  const u8 *want = is_ip6 ? f->pfx.addr.ip6.as_u8 : f->pfx.addr.ip4.as_u8;

  if (!ip46_address_is_zero (&f->peer) && !bgp_addr_eq (&f->peer, peer))
    return 0;
  if (f->have_prefix)
    return len >= f->pfx.len && bgp_show_in_prefix (prefix, want, f->pfx.len);
  if (f->have_addr)
    return bgp_show_in_prefix (want, prefix, len);
  return 1;
}

static void
bgp_show_rib_header (vlib_main_t *vm, u32 w, u32 wn, u32 wp)
{
  bgp_show_blank (vm);
  vlib_cli_output (vm, "  %-*s  %-*s  %-9s  %-10s  %-6s  %-*s  %-10s  %-13s  %-13s  %s",
		   w, "Prefix", wn, "Next Hop", "Source", "Local Pref", "Flags",
		   wp, "Peer", "MED", "Age", "Installed", "AS Path; Other");
}

/* After a table of paths */
static void
bgp_show_rib_footer (vlib_main_t *vm, bgp_show_filter_t *f, u32 n)
{
  if (f->have_prefix || f->have_addr || !ip46_address_is_zero (&f->peer))
    {
      if (n)
	bgp_show_blank (vm);
      vlib_cli_output (vm, "  Matching: %u path(s)", n);
    }
}

static void
bgp_show_rib4 (vlib_main_t *vm, bgp_show_filter_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_prefix_t *rp;
  bgp_rib_entry_t *e;
  u32 *pi, wp = bgp_show_peer_width (), wn = 15, n = 0;

  vlib_cli_output (vm, "BGP RIB (IPv4 unicast)");
  vlib_cli_output (vm, "  Paths: %u, best: %u, FIB installed: %u",
		   bm->rib_table.n_routes, bm->rib_table.n_best_routes,
		   bm->rib_table.n_fib_installed);
  pool_foreach (e, bm->rib_table.entries)
    if (!ip6_address_is_zero (&e->next_hop6))
      wn = bgp_show_wider (wn, format (0, "%U", format_bgp_rib_nh, e));

  pool_foreach (rp, bm->rib_table.prefixes)
    vec_foreach (pi, rp->paths)
      {
	e = pool_elt_at_index (bm->rib_table.entries, *pi);
	if (!bgp_show_match (f, &e->prefix, e->prefix_len, 0, &e->peer_addr))
	  continue;
	if (!n++)
	  bgp_show_rib_header (vm, 18, wn, wp);
	u8 *prefix = format (0, "%U/%u", format_ip4_address, &e->prefix,
			     e->prefix_len);
	u8 *flags = format (0, "%U", format_bgp_rib_flags, rp, e);
	u8 *info = format (0, "%U", format_bgp_as_list, e->as_path);
	u8 *age = format (0, "%U", format_bgp_since, e->timestamp);
	u8 *fib_time = format (0, "%U", format_bgp_since, e->installed);
	const char *sep = "; ";
	bgp_ext_community_t *ec;
	bgp_rib_fib_t *fib;

	if (!vec_len (e->as_path))
	  info = format (info, "(local AS)");
#define _(...)                                                                \
  do                                                                          \
    {                                                                         \
      info = format (info, "%s", sep);                                        \
      info = format (info, __VA_ARGS__);                                      \
      sep = " ";                                                              \
    }                                                                         \
  while (0)
	vec_foreach (ec, e->rts)
	  _ ("rt:%U", format_bgp_rt, ec);
	if (e->path_id)
	  _ ("id:%u", e->path_id);
	vec_foreach (fib, rp->fibs)
	  if (vec_search (fib->mpaths, *pi) != ~0)
	    _ ("table:%u", fib_table_get_table_id (fib->fib_index, FIB_PROTOCOL_IP4));
#undef _
	vlib_cli_output (vm, "  %-18U  %-*U  %-9U  %-10u  %-6U  %-*U  %-10u  %-13U  %-13U  %v",
			 format_bgp_col, prefix, wn, format_bgp_rib_nh, e, format_bgp_rib_source,
			 e->source, e->local_pref, format_bgp_col, flags, wp,
			 format_bgp_addr, &e->peer_addr, e->med, format_bgp_col, age,
			 format_bgp_col, fib_time, info);
	if (f->detail)
	  vlib_cli_output (vm, "    %U", format_bgp_rib_why, rp, *pi);
	vec_free (prefix);
	vec_free (flags);
	vec_free (info);
	vec_free (age);
	vec_free (fib_time);
      }
  bgp_show_rib_footer (vm, f, n);
}

static void
bgp_show_rib6 (vlib_main_t *vm, bgp_show_filter_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib6_prefix_t *rp;
  bgp_rib6_path_t *p;
  u32 *pi, w = 18, wn = 15, wp = bgp_show_peer_width (), n = 0;

  vlib_cli_output (vm, "BGP RIB (IPv6 unicast)");
  vlib_cli_output (vm, "  %u path(s), %lu prefix(es), %u in the FIB (install %s, "
		   "maximum-paths %u%s)",
		   bm->rib6_n_paths, pool_elts (bm->rib6_prefixes),
		   bm->rib6_installed, bm->ipv6_install_off ? "off" : "on",
		   clib_max (bm->ipv6_max_paths, 1),
		   bm->ipv6_multipath_relax ? " relax" : "");
  pool_foreach (rp, bm->rib6_prefixes)
    {
      w = bgp_show_wider (
	w, format (0, "%U/%u", format_ip6_address, &rp->prefix, rp->len));
      vec_foreach (pi, rp->paths)
	{
	  p = pool_elt_at_index (bm->rib6_paths, *pi);
	  wn = bgp_show_wider (wn, format (0, "%U", format_ip6_address, &p->nh));
	}
    }
  pool_foreach (rp, bm->rib6_prefixes)
    vec_foreach (pi, rp->paths)
      {
	p = pool_elt_at_index (bm->rib6_paths, *pi);
	if (!bgp_show_match (f, &rp->prefix, rp->len, 1, &p->peer_addr))
	  continue;
	if (!n++)
	  bgp_show_rib_header (vm, w, wn, wp);
	u8 *prefix = format (0, "%U/%u", format_ip6_address, &rp->prefix, rp->len);
	u8 *peer = p->local ? format (0, "-") :
			      format (0, "%U", format_bgp_addr, &p->peer_addr);
	u8 *path = format (0, "%U", format_bgp_as_list, p->as_path);
	u8 *age = format (0, "%U", format_bgp_since, p->timestamp);
	u8 *fib_time = format (0, "%U", format_bgp_since, p->installed);

	if (!vec_len (p->as_path))
	  path = format (path, "(local AS)");
	if (!ip6_address_is_zero (&p->nh_ll))
	  path = format (path, "; ll %U", format_ip6_address, &p->nh_ll);
	if (p->path_id)
	  path = format (path, " id:%u", p->path_id);
	u8 *fl = format (0, "%s%s%s%s",
			 p->multipath  ? "VMF" :
			 !p->best      ? "V" :
			 rp->installed ? "VBF" : "VB",
			 p->stale ? "S" : "",
			 (p->wk & BGP_WK_LLGR_STALE) ? "L" : "",
			 p->rpki == BGP_RPKI_VALID   ? "R" :
			 p->rpki == BGP_RPKI_INVALID ? "I" : "");
	vlib_cli_output (vm, "  %-*v  %-*U  %-9s  %-10u  %-6v  %-*v  %-10u  %-13v  %-13v  %v", w,
			 prefix, wn, format_ip6_address, &p->nh,
			 p->local ? "local" : "peer", p->local_pref, fl, wp, peer,
			 p->med, age, fib_time, path);
	if (f->detail)
	  vlib_cli_output (vm, "    %U", format_bgp_rib6_why, rp, *pi);
	vec_free (prefix);
	vec_free (peer);
	vec_free (path);
	vec_free (age);
	vec_free (fib_time);
	vec_free (fl);
      }
  bgp_show_rib_footer (vm, f, n);
}

static void
bgp_show_rib_legend (vlib_main_t *vm)
{
  bgp_show_blank (vm);
  vlib_cli_output (vm, "Flags: V valid, B best, A advertised, F in the FIB, "
		       "M multipath (in the FIB with the best),");
  vlib_cli_output (vm, "       U next hop unreachable (not used), S stale, "
		       "L long-lived stale (RFC 9494),");
  vlib_cli_output (vm, "       d dampened (RFC 2439), R/I RPKI valid/invalid "
		       "(RFC 6811)");
  vlib_cli_output (vm, "Age: since the peer sent the path, or last changed it; "
		       "Installed: how long it has been in the FIB");
  vlib_cli_output (vm, "detail: why each path is, or is not, the best path");
}

BGP_CLI (bgp_show_rib_command, "show bgp rib",
	 "show bgp rib [ipv4-unicast] [ipv6-unicast] "
	 "[<prefix>/<len> (and more specific) | <address> (covering it)] "
	 "[peer <addr>] [detail]")
{
  bgp_show_filter_t f = { 0 };

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (!unformat (input, "%U", unformat_bgp_show_filter, &f))
      return bgp_show_error (vm, input, 0);
  if (f.have_prefix || f.have_addr)
    {
      u8 af = f.pfx.is_ip6 ? BGP_SHOW_IPV6 : BGP_SHOW_IPV4;
      if (f.families && f.families != af)
	return bgp_show_error (vm, input, "the prefix is of the other address family");
      f.families = af;
    }
  if (!f.families)
    f.families = BGP_SHOW_IPV4 | BGP_SHOW_IPV6;
  if (!bgp_is_enabled ())
    return bgp_show_error (vm, input, "BGP is not enabled");

  if (f.families & BGP_SHOW_IPV4)
    bgp_show_rib4 (vm, &f);
  if (f.families == (BGP_SHOW_IPV4 | BGP_SHOW_IPV6))
    bgp_show_blank (vm);
  if (f.families & BGP_SHOW_IPV6)
    bgp_show_rib6 (vm, &f);
  bgp_show_rib_legend (vm);
  return 0;
}

BGP_CLI (bgp_show_ipv6_command, "show bgp ipv6",
	 "show bgp ipv6 [<prefix>/<len> | <address>] [peer <addr>] [detail]")
{
  bgp_show_filter_t f = { 0 };

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (!unformat (input, "%U", unformat_bgp_show_filter, &f))
      return bgp_show_error (vm, input, 0);
  if ((f.families & ~BGP_SHOW_IPV6) ||
      ((f.have_prefix || f.have_addr) && !f.pfx.is_ip6))
    return bgp_show_error (vm, input, "IPv6 only: see show bgp rib");
  bgp_show_rib6 (vm, &f);
  return 0;
}

/* ---- routes: ours, sent and received ---------------------------------------- */

/* Rows of prefix, next hop, LOCAL_PREF and origin, in columns as wide as needed */
typedef struct
{
  u8 *prefix, *next_hop;
  u32 local_pref, path_id;
  u8 origin;
  f64 received; /* 0: not a received route */
} bgp_show_row_t;

static void
bgp_show_add_row (bgp_show_row_t **rows, void *prefix, u8 len, void *nh, u8 is_ip6,
		  u32 local_pref, u8 origin, u32 path_id, f64 received)
{
  format_function_t *fn = is_ip6 ? format_ip6_address : format_ip4_address;
  bgp_show_row_t r = { .prefix = format (0, "%U/%u", fn, prefix, len),
		       .next_hop = format (0, "%U", fn, nh),
		       .local_pref = local_pref,
		       .origin = origin,
		       .path_id = path_id,
		       .received = received };
  vec_add1 (*rows, r);
}

/* Prints and frees them */
static void
bgp_show_rows (vlib_main_t *vm, bgp_show_row_t *rows)
{
  u32 w = 18, wn = 15;
  bgp_show_row_t *r;

  if (!vec_len (rows))
    {
      vlib_cli_output (vm, "  No routes");
      return;
    }
  vec_foreach (r, rows)
    {
      w = clib_max (w, vec_len (r->prefix));
      wn = clib_max (wn, vec_len (r->next_hop));
    }
  vlib_cli_output (vm, "  %-*s  %-*s  %-10s  %sOrigin", w, "Prefix", wn, "Next Hop",
		   "Local Pref", rows->received ? "Age            " : "");
  vec_foreach (r, rows)
    {
      u8 *id = r->path_id ? format (0, " id:%u", r->path_id) : 0;
      u8 *age = r->received ? format (0, "%U", format_bgp_since, r->received) : 0;
      while (age && vec_len (age) < 15)
	vec_add1 (age, ' ');
      vlib_cli_output (vm, "  %-*v  %-*v  %-10u  %v%s%v", w, r->prefix, wn,
		       r->next_hop, r->local_pref, age, bgp_origin_name (r->origin), id);
      vec_free (id);
      vec_free (age);
      vec_free (r->prefix);
      vec_free (r->next_hop);
    }
  vlib_cli_output (vm, "  Total: %u route(s)", vec_len (rows));
  vec_free (rows);
}

/* EVPN routes of ours */
static void
bgp_show_evpn_routes (vlib_main_t *vm, bgp_evpn_route_t *routes,
		      bgp_evpn_route_filter_t *f)
{
  static const char *types[] = { [1] = "1 Ethernet A-D", [2] = "2 MAC/IP",
				 [3] = "3 Multicast", [4] = "4 Ethernet Segment",
				 [5] = "5 IP Prefix" };
  bgp_evpn_route_t *r;
  u32 n = 0;

  if (!vec_len (routes))
    {
      vlib_cli_output (vm, "  No routes");
      return;
    }
  vlib_cli_output (vm, "  %-18s  %-8s  %-13s  %-15s  %s", "Type", "VNI",
		   "Bridge Domain", "Next Hop", "Route");
  vec_foreach (r, routes)
    {
      ip4_address_t *nh = 0;
      u32 vni = 0;
      u8 *d = 0;

      switch (r->route_type)
	{
	case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
	  vni = r->ad.vni;
	  nh = &r->ad.next_hop;
	  d = format (d, "ESI %U%s", format_bgp_esi, r->ad.esi,
		      r->ad.ethernet_tag == BGP_EVPN_MAX_ET ? " (per ES)" : "");
	  break;
	case BGP_EVPN_MAC_IP_ADVERTISEMENT:
	  vni = r->mac_ip.vni;
	  nh = &r->mac_ip.next_hop;
	  d = format (d, "MAC %U", format_ethernet_address, r->mac_ip.mac_addr);
	  if (r->mac_ip.ip_len)
	    d = format (d, " IP %U", format_ip46_address, &r->mac_ip.ip_addr,
			r->mac_ip.ip_len == 32 ? IP46_TYPE_IP4 : IP46_TYPE_IP6);
	  break;
	case BGP_EVPN_INCLUSIVE_MULTICAST:
	  vni = r->imet.vni;
	  nh = &r->imet.next_hop;
	  d = format (d, "originator %U", format_ip4_address,
		      &r->imet.originating_router_ip);
	  break;
	case BGP_EVPN_ETHERNET_SEGMENT:
	  nh = &r->es.next_hop;
	  d = format (d, "ESI %U originator %U", format_bgp_esi, r->es.esi,
		      format_ip4_address, &r->es.originating_ip);
	  break;
	case BGP_EVPN_IP_PREFIX:
	  vni = r->prefix.vni;
	  nh = &r->prefix.next_hop;
	  d = format (d, "prefix %U/%u router MAC %U", format_ip46_address,
		      &r->prefix.prefix,
		      r->prefix.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		      r->prefix.prefix_len,
		      format_ethernet_address, r->prefix.rmac);
	  break;
	default:
	  continue;
	}
      if (!bgp_evpn_filter_vni_matches (f, vni))
	{
	  vec_free (d);
	  continue;
	}
      bgp_vni_bd_map_t *map = vni ? bgp_vni_bd_map_find_by_vni (vni) : 0;
      u8 *v = vni ? format (0, "%u", vni) : format (0, "-");
      u8 *b = map ? format (0, "%u", map->bd_id) : format (0, "-");
      vlib_cli_output (vm, "  %-18s  %-8v  %-13v  %-15U  %v", types[r->route_type],
		       v, b, format_ip4_address, nh, d);
      n++;
      vec_free (v);
      vec_free (b);
      vec_free (d);
    }
  vlib_cli_output (vm, "  Total: %u route(s)", n);
}

/* The address families of a command, all of them if none is given, and a VNI or
 * bridge domain, which is for EVPN only. Returns an error's text, "" for input
 * that is not understood. */
static const char *
bgp_show_parse_families (unformat_input_t *input, u8 *families,
			 bgp_evpn_route_filter_t *f)
{
  u32 bd_id;

  *families = 0;
  clib_memset (f, 0, sizeof (*f));
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (unformat (input, "bridge-domain %u", &bd_id) ||
	unformat (input, "bd %u", &bd_id))
      bgp_evpn_filter_set_bd (f, bd_id);
    else if (!unformat (input, "vni %u", &f->vni) &&
	     !unformat (input, "%U", unformat_bgp_show_family, families))
      return "";
  if (f->vni || f->have_bd)
    {
      if (*families & ~BGP_SHOW_EVPN)
	return "vni and bridge-domain are for l2vpn-evpn only";
      *families = BGP_SHOW_EVPN;
    }
  if (!*families)
    *families = BGP_SHOW_IPV4 | BGP_SHOW_IPV6 | BGP_SHOW_EVPN;
  return bgp_is_enabled () ? 0 : "BGP is not enabled";
}

/* A title; with a blank line before it if it is not the first */
static void
bgp_show_title (vlib_main_t *vm, u32 *n, const char *what, bgp_peer_config_t *peer)
{
  if ((*n)++)
    bgp_show_blank (vm);
  if (peer)
    vlib_cli_output (vm, "%s %U", what, format_bgp_addr, &peer->remote_addr);
  else
    vlib_cli_output (vm, "%s", what);
}

BGP_CLI (bgp_show_routes_command, "show bgp routes",
	 "show bgp routes [ipv4-unicast] [ipv6-unicast] [l2vpn-evpn] "
	 "[vni <vni>] [bridge-domain <bd-id>]")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_show_row_t *rows = 0;
  bgp_rib6_path_t *p6;
  bgp_prefix_t *p;
  bgp_evpn_route_filter_t f;
  const char *err;
  u32 n = 0;
  u8 af;

  if ((err = bgp_show_parse_families (input, &af, &f)))
    return bgp_show_error (vm, input, err[0] ? err : 0);
  if (af & BGP_SHOW_IPV4)
    {
      bgp_show_title (vm, &n, "IPv4 Unicast Routes (ours)", 0);
      vec_foreach (p, bm->prefix_pool)
	bgp_show_add_row (&rows, &p->prefix, p->prefix_len, &p->next_hop, 0,
			  p->local_pref, p->origin, 0, 0);
      bgp_show_rows (vm, rows);
      rows = 0;
    }
  if (af & BGP_SHOW_IPV6)
    {
      bgp_show_title (vm, &n, "IPv6 Unicast Routes (ours)", 0);
      pool_foreach (p6, bm->rib6_paths)
	if (p6->local)
	  bgp_show_add_row (&rows, &p6->prefix, p6->len, &p6->nh, 1,
			    p6->local_pref, p6->origin, 0, 0);
      bgp_show_rows (vm, rows);
    }
  if (af & BGP_SHOW_EVPN)
    {
      bgp_show_title (vm, &n, "L2VPN EVPN Routes (ours)", 0);
      bgp_evpn_show_filter_bd (vm, &f);
      bgp_show_evpn_routes (vm, bm->evpn_route_pool, &f);
    }
  return 0;
}

/* "<peer> [family]..." and its session. 0: an error was printed */
static bgp_session_t *
bgp_show_parse_peer (vlib_main_t *vm, unformat_input_t *input,
		     bgp_peer_config_t **peer, u8 *families,
		     bgp_evpn_route_filter_t *f)
{
  ip46_address_t addr = { 0 };
  bgp_session_t *s;
  const char *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    err = "expected the address of a peer";
  else
    err = bgp_show_parse_families (input, families, f);
  if (err)
    {
      /* printed; it returns 0, not an error to report */
      clib_error_t *e = bgp_show_error (vm, input, err[0] ? err : 0);
      clib_error_free (e);
      return 0;
    }
  if (!(*peer = bgp_peer_lookup (&addr)))
    vlib_cli_output (vm, "Peer %U not found", format_bgp_addr, &addr);
  else if (!(s = bgp_show_session (*peer)))
    vlib_cli_output (vm, "No session with peer %U", format_bgp_addr, &addr);
  else
    return s;
  return 0;
}

BGP_CLI (bgp_show_advertised_routes_command, "show bgp routes advertised to",
	 "show bgp routes advertised to <peer-addr> [ipv4-unicast] "
	 "[ipv6-unicast] [l2vpn-evpn] [vni <vni>] [bridge-domain <bd-id>]")
{
  bgp_adv_route_t *routes = 0, *r;
  bgp_adv_route6_t *routes6 = 0, *r6;
  bgp_show_row_t *rows = 0;
  bgp_evpn_route_t *evpn = 0;
  bgp_peer_config_t *peer;
  bgp_session_t *s;
  bgp_evpn_route_filter_t f;
  u32 n = 0;
  u8 af;

  if (!(s = bgp_show_parse_peer (vm, input, &peer, &af, &f)))
    return 0;
  if (s->state != BGP_STATE_ESTABLISHED)
    {
      vlib_cli_output (vm, "The session with peer %U is not established (state: %U)",
		       format_bgp_addr, &peer->remote_addr, format_bgp_state,
		       s->state);
      return 0;
    }
  if (af & BGP_SHOW_IPV4)
    {
      bgp_show_title (vm, &n, "IPv4 Unicast Routes advertised to", peer);
      bgp_ipv4_advertised (s, &routes);
      vec_foreach (r, routes)
	bgp_show_add_row (&rows, &r->prefix, r->len, &r->next_hop, 0,
			  r->local_pref, r->origin, r->path_id, 0);
      vec_free (routes);
      bgp_show_rows (vm, rows);
      rows = 0;
    }
  if (af & BGP_SHOW_IPV6)
    {
      bgp_show_title (vm, &n, "IPv6 Unicast Routes advertised to", peer);
      bgp_rib6_advertised (s, &routes6);
      vec_foreach (r6, routes6)
	bgp_show_add_row (&rows, &r6->prefix, r6->len, &r6->next_hop, 1,
			  r6->local_pref, r6->origin, 0, 0);
      vec_free (routes6);
      bgp_show_rows (vm, rows);
    }
  if (af & BGP_SHOW_EVPN)
    {
      bgp_show_title (vm, &n, "L2VPN EVPN Routes advertised to", peer);
      bgp_evpn_show_filter_bd (vm, &f);
      bgp_evpn_advertised (s, &evpn);
      bgp_show_evpn_routes (vm, evpn, &f);
      vec_free (evpn);
    }
  return 0;
}

BGP_CLI (bgp_show_received_routes_command, "show bgp routes received from",
	 "show bgp routes received from <peer-addr> [ipv4-unicast] "
	 "[ipv6-unicast] [l2vpn-evpn] [vni <vni>] [bridge-domain <bd-id>]")
{
  bgp_show_row_t *rows = 0;
  bgp_peer_config_t *peer;
  bgp_rib_entry_t *e;
  bgp_session_t *s;
  bgp_evpn_route_filter_t f;
  u32 n = 0;
  u8 af;

  if (!(s = bgp_show_parse_peer (vm, input, &peer, &af, &f)))
    return 0;
  if (af & BGP_SHOW_IPV4)
    {
      bgp_show_title (vm, &n, "IPv4 Unicast Routes (before filters) received from",
		      peer);
      if (peer->soft_reconfig_inbound)
	{
	  pool_foreach (e, s->adj_rib_in)
	    bgp_show_add_row (&rows, &e->prefix, e->prefix_len, &e->next_hop, 0,
			      e->local_pref, e->origin, e->path_id, e->timestamp);
	  bgp_show_rows (vm, rows);
	}
      else
	{
	  vlib_cli_output (vm, "  Not kept: soft-reconfiguration inbound is off");
	  vlib_cli_output (vm,
			   "  Enable with: bgp peer soft-reconfiguration %U inbound",
			   format_bgp_addr, &peer->remote_addr);
	}
    }
  if (af & BGP_SHOW_IPV6)
    {
      bgp_rib6_path_t *e6;
      bgp_show_title (vm, &n, "IPv6 Unicast Routes (before filters) received from",
		      peer);
      if (peer->soft_reconfig_inbound)
	{
	  rows = 0; /* bgp_show_rows freed the IPv4 rows */
	  pool_foreach (e6, s->adj_rib_in6)
	    bgp_show_add_row (&rows, &e6->prefix, e6->len, &e6->nh, 1,
			      e6->local_pref, e6->origin, e6->path_id,
			      e6->timestamp);
	  bgp_show_rows (vm, rows);
	}
      else
	{
	  vlib_cli_output (vm, "  Not kept: soft-reconfiguration inbound is off");
	  vlib_cli_output (vm, "  After filters: show bgp rib ipv6-unicast peer %U",
			   format_bgp_addr, &peer->remote_addr);
	}
    }
  if (af & BGP_SHOW_EVPN)
    {
      bgp_show_title (vm, &n, "L2VPN EVPN Routes received from", peer);
      u8 *a = f.vni ? format (0, " vni %u", f.vni) : 0;
      if (f.have_bd)
	a = format (a, " bridge-domain %u", f.bd_id);
      vlib_cli_output (vm, "  All: show bgp l2vpn evpn rib peer %U%v",
		       format_bgp_addr, &peer->remote_addr, a);
      vec_free (a);
    }
  return 0;
}
