/**
 * @file
 * @brief BFD for BGP peers (RFC 5882): fast failure detection.
 *
 * With "bgp peer bfd <addr> on", a BFD session runs to the peer while the BGP
 * session is Established: single-hop (RFC 5881) when the peer is on a
 * connected network, else multihop (RFC 5883), e.g. between loopbacks. When BFD, having been Up, goes Down,
 * the BGP session is closed at once (Cease / BFD Down, RFC 9384) instead of
 * waiting for the hold timer, and reconnects with the usual idle-hold
 * backoff.
 *
 * VPP gates the adjacency of a single-hop BFD session on its state (adj_bfd):
 * from the session's creation until BFD is Up nothing is forwarded to that
 * neighbor, BGP included. So BFD starts only once the peer is known to be
 * Established (its first UPDATE or End-of-RIB arrived, or 5 s passed):
 * started earlier it would hold back the KEEPALIVE the peer waits for in
 * OpenConfirm. And a peer that does not bring BFD up within 10 s does not
 * run it: our session is deleted (the adjacency forwards again) and BFD is
 * not used until the next BGP session.
 *
 * A multihop session gates the routes that go via the peer's address, not
 * what is sent to the peer itself.
 *
 * VPP v26.10 has BFD in vnet, with a listener API: a state change wakes
 * bgp-process, which acts on it at once. From v27.02 BFD is a plugin
 * without one: its functions and bfd_main are looked up at run time, and
 * bgp-process polls the state every 100 ms while some peer uses BFD.
 * Without BFD "bfd on" is refused.
 *
 * "bfd off" must not look like a failure to the peer, which would close the
 * BGP session. So the peer is told (AdminDown, RFC 5880 6.8.16) before our
 * session is deleted: see bgp_bfd_stop_step. When the peer tells us, we stop
 * using BFD too. New timers change the running session.
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>
#if __has_include(<vnet/bfd/bfd_main.h>)
#define BGP_BFD_VNET 1
#include <vnet/bfd/bfd_main.h>
#include <vnet/bfd/bfd_api.h>
#else
#define BGP_BFD_VNET 0
#include <bfd/bfd_main.h>
#include <bfd/bfd_api.h>
#endif
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>

typedef vnet_api_error_t (*bgp_bfd_add_fn) (bool, u32, const ip46_address_t *,
					    const ip46_address_t *, u32, u32,
					    u8, u8, u32, u8);
typedef vnet_api_error_t (*bgp_bfd_del_fn) (bool, u32, const ip46_address_t *,
					    const ip46_address_t *);
typedef vnet_api_error_t (*bgp_bfd_mod_fn) (bool, u32, const ip46_address_t *,
					    const ip46_address_t *, u32, u32, u8);
typedef vnet_api_error_t (*bgp_bfd_flags_fn) (vlib_main_t *, bool, u32,
					      const ip46_address_t *,
					      const ip46_address_t *, u8);

static bgp_bfd_add_fn bgp_bfd_add;
static bgp_bfd_del_fn bgp_bfd_del;
static bgp_bfd_mod_fn bgp_bfd_mod;     /* these two may be missing: 27.02 */
static bgp_bfd_flags_fn bgp_bfd_flags; /* without our patch */
static bfd_main_t *bgp_bfd_main;

extern vlib_node_registration_t bgp_process_node;

#if BGP_BFD_VNET
/* BFD changed a session: let bgp-process look (it holds the barrier and
 * may close BGP sessions; this runs inside BFD) */
static void
bgp_bfd_listener (bfd_listen_event_e e, const bfd_session_t *bs)
{
  if (e == BFD_LISTEN_EVENT_UPDATE && bgp_is_enabled ())
    vlib_process_signal_event_mt (vlib_get_main (), bgp_process_node.index,
				  0, 0);
}
#endif

static int
bgp_bfd_available (void)
{
#if BGP_BFD_VNET
  if (!bgp_bfd_main)
    {
      bgp_bfd_add = bfd_udp_add_session;
      bgp_bfd_del = bfd_udp_del_session;
      bgp_bfd_mod = bfd_udp_mod_session;
      bgp_bfd_flags = bfd_udp_session_set_flags;
      bgp_bfd_main = &bfd_main;
      bfd_register_listener (bgp_bfd_listener);
    }
#endif
  if (!bgp_bfd_main)
    {
      bgp_bfd_add = vlib_get_plugin_symbol ("bfd_plugin.so",
					    "bfd_udp_add_session");
      bgp_bfd_del = vlib_get_plugin_symbol ("bfd_plugin.so",
					    "bfd_udp_del_session");
      bgp_bfd_mod = vlib_get_plugin_symbol ("bfd_plugin.so",
					    "bfd_udp_mod_session");
      bgp_bfd_flags = vlib_get_plugin_symbol ("bfd_plugin.so",
					      "bfd_udp_session_set_flags");
      if (bgp_bfd_add && bgp_bfd_del)
	bgp_bfd_main = vlib_get_plugin_symbol ("bfd_plugin.so", "bfd_main");
    }
  return bgp_bfd_main != 0;
}

/* On a connected network? The route to it says so. */
static int
bgp_bfd_peer_connected (ip46_address_t *a)
{
  u8 v4 = ip46_address_is_ip4 (a);
  fib_prefix_t pfx = { .fp_proto = v4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6,
		       .fp_len = v4 ? 32 : 128,
		       .fp_addr = *a };
  fib_node_index_t fei = fib_table_lookup (0, &pfx);

  return fei != FIB_NODE_INDEX_INVALID &&
	 (fib_entry_get_flags (fei) & FIB_ENTRY_FLAG_ATTACHED);
}

/* The BFD session of a BGP session, or 0. Walks the bfd pool: the bfd
 * plugin's lookup is internal, and the pool is small. */
static bfd_session_t *
bgp_bfd_find (bgp_session_t *s)
{
  bfd_session_t *bs;

  pool_foreach (bs, bgp_bfd_main->sessions)
    {
      bfd_udp_key_t *k = &bs->udp.key;
      if ((bs->transport == BFD_TRANSPORT_UDP4 ||
	   bs->transport == BFD_TRANSPORT_UDP6) &&
	  k->sw_if_index == (s->bfd_sw_if_index & 0xFFFF) &&
	  bgp_addr_eq (&k->peer_addr, &s->remote_addr) &&
	  bgp_addr_eq (&k->local_addr, &s->bfd_local))
	return bs;
    }
  return 0;
}

int
bgp_bfd_in_use (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;

  if (BGP_BFD_VNET) /* the listener wakes bgp-process */
    return 0;
  vec_foreach (peer, bm->peers)
    if (peer->bfd)
      return 1;
  return 0;
}

/* Delete the VPP session, if it is ours */
static void
bgp_bfd_delete (bgp_session_t *s)
{
  if (s->bfd_owned && bgp_bfd_available ())
    bgp_bfd_del (s->bfd_multihop, s->bfd_sw_if_index, &s->bfd_local, &s->remote_addr);
  s->bfd_owned = 0;
  s->bfd_stop = 0;
}

#define BGP_BFD_SLOW_US 1000000

/* "bfd off" with BFD up. VPP sends AdminDown up to a second after it is set,
 * by when a peer with fast timers has already found us gone. So:
 *  1  intervals of 1 s, and time for the peer to take them. Both ways: VPP
 *     looks at our transmit interval only when the receive one changes too.
 *  2  AdminDown, and time for the peer to hear it
 *  3  delete */
static void
bgp_bfd_stop_step (bgp_session_t *s, f64 now)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
  u32 us = peer ? clib_max (peer->bfd_interval_ms * 1000, BGP_BFD_SLOW_US) : 0;

  if (s->bfd_stop && now < s->bfd_stop_at)
    return;
  if (s->bfd_stop == 0 && bgp_bfd_mod && bgp_bfd_flags && peer &&
      !bgp_bfd_mod (s->bfd_multihop, s->bfd_sw_if_index, &s->bfd_local,
		    &s->remote_addr, us, us, clib_max (peer->bfd_multiplier, 3)))
    {
      s->bfd_stop = 1;
      s->bfd_stop_at = now + 2 + peer->bfd_interval_ms * 2e-3;
    }
  else if (s->bfd_stop == 1 && peer &&
	   !bgp_bfd_flags (vlib_get_main (), s->bfd_multihop, s->bfd_sw_if_index,
			   &s->bfd_local, &s->remote_addr, 0 /* AdminDown */))
    {
      s->bfd_stop = 2;
      s->bfd_stop_at = now + 3 + peer->bfd_interval_ms * 2e-3;
    }
  else
    bgp_bfd_delete (s);
}

/* Session Established: start BFD to the peer, if configured. */
void
bgp_bfd_session_up (bgp_session_t *s)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
  vnet_api_error_t rv;
  u32 sw_if_index, us;
  u8 multihop;

  if (!peer || !peer->bfd ||
      (s->bfd_state != BGP_BFD_NONE && s->bfd_state != BGP_BFD_PENDING) ||
      !bgp_bfd_available ())
    return;

  /* Single hop: on the interface the peer is reached on. Multihop: none. */
  sw_if_index = bgp_addr_egress (&s->remote_addr);
  multihop = sw_if_index != ~0 && !bgp_bfd_peer_connected (&s->remote_addr);
  if (sw_if_index == ~0)
    {
      vlib_log_warn (bm->log_class,
		     "Peer %U: BFD not started: no interface to the peer",
		     format_bgp_addr, &s->remote_addr);
      return;
    }
  us = peer->bfd_interval_ms * 1000;
  if (s->bfd_stop) /* turned off a moment ago */
    bgp_bfd_delete (s);
  if (multihop)
    sw_if_index = ~0;
  rv = bgp_bfd_add (multihop, sw_if_index, &s->local_addr, &s->remote_addr, us, us,
		    peer->bfd_multiplier, 0, 0, 0);
  if (rv && rv != VNET_API_ERROR_BFD_EEXIST)
    {
      vlib_log_warn (bm->log_class, "Peer %U: BFD not started (error %d)",
		     format_bgp_addr, &s->remote_addr, rv);
      return;
    }
  s->bfd_sw_if_index = sw_if_index;
  s->bfd_multihop = multihop;
  s->bfd_local = s->local_addr;
  /* Someone else's session (configured by hand): use it, never delete it */
  s->bfd_owned = rv == 0;
  s->bfd_state = BGP_BFD_WAIT_UP;
  s->bfd_started = vlib_time_now (vlib_get_main ());
  if (multihop)
    vlib_log_info (bm->log_class, "Peer %U: BFD started, multihop (%u ms x %u)",
		   format_bgp_addr, &s->remote_addr, peer->bfd_interval_ms,
		   peer->bfd_multiplier);
  else
    vlib_log_info (bm->log_class, "Peer %U: BFD started on %U (%u ms x %u)",
		   format_bgp_addr, &s->remote_addr,
		   format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index,
		   peer->bfd_interval_ms, peer->bfd_multiplier);
}

/* Session Established: BFD starts once the peer is too (bgp_bfd_poll). */
void
bgp_bfd_session_established (bgp_session_t *s)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);

  if (peer && peer->bfd && s->bfd_state == BGP_BFD_NONE)
    s->bfd_state = BGP_BFD_PENDING;
}

/* Session left Established (or BFD was turned off): stop BFD. */
void
bgp_bfd_session_down (bgp_session_t *s)
{
  bgp_bfd_delete (s);
  s->bfd_state = BGP_BFD_NONE;
}

/* bgp-process: follow each BFD session; Up -> Down closes the BGP session. */
void
bgp_bfd_poll (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;
  bfd_session_t *bs;
  f64 now = vlib_time_now (vlib_get_main ());

  bgp_foreach_session (s)
    {
      if (s->bfd_stop)
	bgp_bfd_stop_step (s, now);
      if (s->bfd_state == BGP_BFD_PENDING &&
	  s->state == BGP_STATE_ESTABLISHED &&
	  (s->rx_update_seen || now - s->established_time >= 5.0))
	bgp_bfd_session_up (s);
      if (s->bfd_state != BGP_BFD_WAIT_UP && s->bfd_state != BGP_BFD_UP)
	continue;
      bs = bgp_bfd_find (s);
      if (!bs)
	continue;
      if (s->bfd_state == BGP_BFD_WAIT_UP &&
	  bs->local_state != BFD_STATE_up && now - s->bfd_started >= 10.0)
	{
	  vlib_log_warn (bm->log_class,
			 "Peer %U: BFD did not come up in 10 s (the peer does "
			 "not run it?): not used for this session",
			 format_bgp_addr, &s->remote_addr);
	  bgp_bfd_session_down (s);
	  s->bfd_state = BGP_BFD_NO_ANSWER;
	  continue;
	}
      if (bs->local_state == BFD_STATE_up)
	{
	  if (s->bfd_state != BGP_BFD_UP)
	    vlib_log_info (bm->log_class, "Peer %U: BFD up",
			   format_bgp_addr, &s->remote_addr);
	  s->bfd_state = BGP_BFD_UP;
	}
      else if (s->bfd_state == BGP_BFD_UP &&
	       bs->local_state == BFD_STATE_down &&
	       bs->remote_state == BFD_STATE_admin_down)
	{
	  /* RFC 5882 3.2: not a failure. Deleted, so that VPP forwards to the
	   * peer again. */
	  vlib_log_notice (bm->log_class,
			   "Peer %U: the peer turned BFD off: not used for "
			   "this session",
			   format_bgp_addr, &s->remote_addr);
	  bgp_bfd_session_down (s);
	  s->bfd_state = BGP_BFD_NO_ANSWER;
	}
      else if (s->bfd_state == BGP_BFD_UP &&
	       bs->local_state == BFD_STATE_down)
	{
	  vlib_log_warn (bm->log_class,
			 "Peer %U: BFD down: closing the BGP session",
			 format_bgp_addr, &s->remote_addr);
	  s->bfd_downs++;
	  bgp_session_stop (s, BGP_ERR_CEASE, BGP_ERR_CEASE_BFD_DOWN,
			    BGP_RETRY_IDLE_HOLD);
	}
    }
}

const char *
bgp_bfd_state_str (bgp_session_t *s)
{
  static const char *n[] = { "off", "waiting for the peer", "up",
			     "starting", "no answer from the peer" };
  return n[s->bfd_state];
}

/* ---- configuration ---------------------------------------------------- */

clib_error_t *
bgp_ctl_peer_bfd (ip46_address_t *addr, u8 on, u32 interval_ms, u8 multiplier)
{
  BGP_GET_PEER (peer, addr);
  bgp_session_t *s;
  if (on && !bgp_bfd_available ())
    return clib_error_return (0, "the bfd plugin is not loaded");
  if (interval_ms && (interval_ms < 10 || interval_ms > 60000))
    return clib_error_return (0, "interval must be 10 to 60000 ms");
  if (multiplier && multiplier > 50)
    return clib_error_return (0, "multiplier must be 1 to 50");

  bgp_main_thread_lock ();
  s = bgp_session_find_by_peer (addr);
  peer->bfd = on;
  if (interval_ms)
    peer->bfd_interval_ms = interval_ms;
  if (multiplier)
    peer->bfd_multiplier = multiplier;
  if (s && s->bfd_state == BGP_BFD_UP && !on && s->bfd_owned)
    {
      s->bfd_state = BGP_BFD_NONE;
      bgp_bfd_stop_step (s, vlib_time_now (vlib_get_main ()));
    }
  else if (s && s->bfd_state == BGP_BFD_UP && on && s->bfd_owned && bgp_bfd_mod &&
	   !bgp_bfd_mod (s->bfd_multihop, s->bfd_sw_if_index, &s->bfd_local,
			 &s->remote_addr, peer->bfd_interval_ms * 1000, peer->bfd_interval_ms * 1000,
			 peer->bfd_multiplier))
    ; /* new timers for the running session */
  else if (s && (on || !s->bfd_stop))
    {
      bgp_bfd_session_down (s);
      if (on && s->state == BGP_STATE_ESTABLISHED)
	bgp_bfd_session_up (s);
    }
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_peer_bfd_command, "bgp peer bfd",
	 "bgp peer bfd <addr> on|off [interval <ms>] [multiplier <n>]")
{
  ip46_address_t addr;
  u32 on = ~0, interval = 0, mult = 0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "on"))
	on = 1;
      else if (unformat (input, "off"))
	on = 0;
      else if (unformat (input, "interval %u", &interval))
	;
      else if (unformat (input, "multiplier %u", &mult))
	;
      else
	return bgp_cli_unknown (input);
    }
  if (on == ~0)
    return clib_error_return (0, "on or off required");
  if (mult > 255)
    return clib_error_return (0, "multiplier must be 1 to 50");
  return bgp_ctl_peer_bfd (&addr, on, interval, mult);
}
