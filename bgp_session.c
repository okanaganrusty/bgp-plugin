/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

#include <bgp_evpn/bgp.h>
#include <vppinfra/random.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vlib/threads.h>

static inline bgp_worker_t *
bgp_worker_get (u32 thread_index)
{
  bgp_main_t *bm = bgp_get_main ();

  /* None while BGP is not enabled */
  return thread_index < vec_len (bm->wrk) ? vec_elt_at_index (bm->wrk, thread_index) : 0;
}

/* Forward declarations for helpers used before their definitions. */
static bgp_session_t *bgp_find_session_by_peer (ip46_address_t *peer_addr);
static bgp_peer_config_t *bgp_peer_config_find (ip46_address_t *addr);
static int bgp_session_do_connect (vlib_main_t *vm, bgp_session_t *session);
static void bgp_session_close_transport (bgp_session_t *session);

static void
bgp_rib_cleanup_peer_routes_rpc (u8 *data)
{
  u32 peer_session_index = *(u32 *) data;

  if (!bgp_is_enabled ())
    return; /* disabled since: the RIB is gone */
  /* Runs on the main thread: quiesce workers while we mutate the shared RIB. */
  bgp_main_thread_lock ();
  bgp_rib_cleanup_peer_routes (peer_session_index);
  bgp_main_thread_unlock ();
}

bgp_session_t *
bgp_session_alloc (u32 thread_index)
{
  /* Get the worker for the specified thread */
  bgp_worker_t *wrk = bgp_worker_get (thread_index);
  bgp_session_t *session;

  if (!wrk)
    return 0;
  /* VPP aborts when a fixed pool is full. bgp_ctl_peer_add keeps us below. */
  if (pool_elts (wrk->session_pool) >= BGP_MAX_PEERS)
    {
      vlib_log_err (bgp_get_main ()->log_class, "no room for a session: %u", BGP_MAX_PEERS);
      return 0;
    }
  pool_get_aligned (wrk->session_pool, session, CLIB_CACHE_LINE_BYTES);
  clib_memset (session, 0, sizeof (*session));

  session->session_index = session - wrk->session_pool;
  session->thread_index = thread_index;
  session->state = BGP_STATE_IDLE;
  session->conn_state = BGP_CONN_STATE_CLOSED;
  session->vpp_session_handle = SESSION_INVALID_HANDLE;
  session->timer_handle = ~0;
  session->connect_retry_time = BGP_CONNECT_RETRY_TIME_DEFAULT;
  session->connect_retry_timer = 0;
  session->last_connect_attempt = 0;
  session->adj_rib_in = 0; /* Initialize adj-RIB-in pool */

  return session;
}

void
bgp_session_free (bgp_session_t *session)
{
  /* Get the worker for the session's thread */
  bgp_worker_t *wrk = bgp_worker_get (session->thread_index);

  if (!wrk)
    return; /* BGP disabled: the sessions went with it */
  bgp_bfd_session_down (session);
  bgp_gr_purge_all (session, "session deleted");

  /* Close any transport still attached and drop its handle mapping, so a
   * later event for that transport cannot reach a reused pool slot. */
  bgp_session_close_transport (session);

  /* rx_buffer lives in the global heap (grown on the worker data path), so
   * free it with the global heap active. */
  vec_free (session->rx_buffer);
  vec_free (session->tx_pending);
  vec_free (session->bmp_open_tx);
  vec_free (session->bmp_open_rx);
  vec_free (session->bmp_down_pdu);
  bgp_mrai_reset (session);
  vec_free (session->batch_attrs);
  vec_free (session->batch_nlri);

  /* IPv4 and IPv6 Adj-RIB-In (soft-reconfiguration), in the BGP heap. */
  bgp_adj_rib_in_free (session);
  bgp_rib6_adj_in_free (session);

  /* pool_put on the fixed session pool only updates its free list - no heap
   * allocation - so it is safe under the global heap. */
  pool_put (wrk->session_pool, session);
}

u8 *
format_bgp_addr (u8 *s, va_list *args)
{
  ip46_address_t *a = va_arg (*args, ip46_address_t *);

  return format (s, "%U", format_ip46_address, a, IP46_TYPE_ANY);
}

uword
unformat_bgp_addr (unformat_input_t *input, va_list *args)
{
  ip46_address_t *a = va_arg (*args, ip46_address_t *);
  ip46_address_t t;

  clib_memset (&t, 0, sizeof (t));
  if (!unformat (input, "%U", unformat_ip4_address, &t.ip4) &&
      (!unformat (input, "%U", unformat_ip6_address, &t.ip6) || ip46_address_is_ip4 (&t) ||
       bgp_addr_is_mapped (&t.ip6)))
    return 0;
  *a = t;
  return 1;
}

u32
bgp_addr_egress (ip46_address_t *a)
{
  u8 v4 = ip46_address_is_ip4 (a);
  fib_prefix_t pfx = { .fp_proto = v4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6,
		       .fp_len = v4 ? 32 : 128,
		       .fp_addr = *a };
  fib_node_index_t fei = fib_table_lookup (0, &pfx);

  return fei == FIB_NODE_INDEX_INVALID ? ~0 : fib_entry_get_resolving_interface (fei);
}

/* The first address of an interface, of the family; not a link-local one */
static int
bgp_if_address (u32 sw_if_index, u8 is_ip4, ip46_address_t *a)
{
  ip46_address_reset (a);
  /* VPP's functions below need one that exists */
  if (!vnet_get_sw_interface_or_null (vnet_get_main (), sw_if_index))
    return 0;
  if (is_ip4)
    {
      ip4_address_t *a4 = ip4_interface_first_address (&ip4_main, sw_if_index, 0);
      if (a4)
	ip46_address_set_ip4 (a, a4);
      return a4 != 0;
    }
  ip6_address_t *a6 = ip6_interface_first_address (&ip6_main, sw_if_index);
  if (a6)
    a->ip6 = *a6;
  return a6 != 0;
}

u8
bgp_source_is_set (bgp_source_t *src)
{
  return src->sw_if_index != ~0 || !ip46_address_is_zero (&src->addr);
}

/* The address of this family that an update-source stands for. 0: it has
 * none, or (an address) it is not on an interface of ours that is up. */
int
bgp_source_address (bgp_source_t *src, u8 is_ip4, ip46_address_t *a)
{
  fib_node_index_t fei;
  fib_prefix_t pfx = { .fp_addr = src->addr };

  ip46_address_reset (a);
  if (ip46_address_is_zero (&src->addr))
    return src->sw_if_index != ~0 && bgp_if_address (src->sw_if_index, is_ip4, a);
  if (ip46_address_is_ip4 (&src->addr) != is_ip4)
    return 0;
  pfx.fp_proto = is_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
  pfx.fp_len = is_ip4 ? 32 : 128;
  fei = fib_table_lookup_exact_match (0, &pfx);
  if (fei == FIB_NODE_INDEX_INVALID || !(fib_entry_get_flags (fei) & FIB_ENTRY_FLAG_LOCAL))
    return 0;
  *a = src->addr;
  return 1;
}

u8 *
format_bgp_source (u8 *s, va_list *args)
{
  bgp_source_t *src = va_arg (*args, bgp_source_t *);
  if (ip46_address_is_zero (&src->addr) && src->sw_if_index == BGP_SOURCE_DELETED)
    return format (s, "a deleted interface");
  return ip46_address_is_zero (&src->addr) ?
	   format (s, "%U", format_vnet_sw_if_index_name, vnet_get_main (), src->sw_if_index) :
	   format (s, "%U", format_bgp_addr, &src->addr);
}

/* Our addresses as next hop on this session: update-source's, else the
 * session's own, else (the other family) that of the interface towards the
 * peer; the IPv6 fallbacks are in bgp_rib6_local_nh. A configured local
 * address goes before an update-source of its family. Returns 1 if they
 * changed. */
static u8
bgp_session_our_addresses (bgp_session_t *session)
{
  bgp_peer_config_t *peer = bgp_peer_config_find (&session->remote_addr);
  u8 is_ip4 = ip46_address_is_ip4 (&session->local_addr);
  u8 fixed = peer && !ip46_address_is_zero (&peer->local_addr);
  ip46_address_t a4 = { 0 }, a6 = { 0 };
  u32 sw_if_index;

  if (!fixed || !is_ip4)
    bgp_source_address (&session->update_source, 1, &a4);
  if (!fixed || is_ip4)
    bgp_source_address (&session->update_source, 0, &a6);
  if (!a4.ip4.as_u32)
    {
      if (is_ip4)
	a4 = session->local_addr;
      else if ((sw_if_index = bgp_addr_egress (&session->remote_addr)) != ~0)
	bgp_if_address (sw_if_index, 1, &a4);
      else /* no route now: no reason to change it */
	a4.ip4 = session->local_ip4;
    }
  if (a4.ip4.as_u32 == session->local_ip4.as_u32 &&
      ip6_address_is_equal (&a6.ip6, &session->source_ip6))
    return 0;
  session->local_ip4 = a4.ip4;
  session->source_ip6 = a6.ip6;
  session->nh4_warned = 0;
  return 1;
}

/* update-source, or the addresses of its interface, may have changed: send
 * the peer its routes again if our next hop did. The connection keeps its
 * source address until the next connect. */
void
bgp_session_refresh_source (bgp_session_t *session)
{
  if (bgp_session_our_addresses (session) && session->state == BGP_STATE_ESTABLISHED)
    {
      clib_error_t *err = bgp_ctl_peer_soft_out (&session->remote_addr);
      clib_error_free (err);
    }
}

/* bgp-process, once a second: follow the addresses of the update-sources */
void
bgp_source_tick (void)
{
  bgp_peer_config_t *peer;
  bgp_session_t *session;

  vec_foreach (peer, bgp_get_main ()->peers)
    if (bgp_source_is_set (&peer->update_source) &&
	(session = bgp_session_find_by_peer (&peer->remote_addr)) &&
	session->state == BGP_STATE_ESTABLISHED)
      bgp_session_refresh_source (session);
}

/* An interface is about to be deleted: no peer has it as update-source any
 * more, no VNI as originator (the router-id is used then). A peer keeps its
 * session until the hold time ends, and does not connect from another
 * address in its place. Main thread, workers stopped. */
static clib_error_t *
bgp_source_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  bgp_peer_config_t *peer;
  bgp_session_t *session;

  if (is_add)
    return 0;
  vec_foreach (peer, bm->peers)
    if (peer->update_source.sw_if_index == sw_if_index)
      {
	peer->update_source.sw_if_index = BGP_SOURCE_DELETED;
	if ((session = bgp_session_find_by_peer (&peer->remote_addr)))
	  session->update_source = peer->update_source;
	vlib_log_warn (bm->log_class, "Peer %U: its update-source interface was deleted",
		       format_bgp_addr, &peer->remote_addr);
      }
  vec_foreach (map, bm->vni_bd_maps)
    if (map->originating_if_index == sw_if_index)
      {
	map->originating_if_index = ~0;
	vlib_log_warn (bm->log_class,
		       "EVPN: VNI %u: its originator interface was deleted, "
		       "the router-id is used",
		       map->vni);
      }
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (bgp_source_interface_add_del);

/* The session runs over a connection from this address */
void
bgp_session_set_local (bgp_session_t *session, ip46_address_t *local)
{
  session->local_addr = *local;
  session->local_ip4.as_u32 = 0;
  session->nh4_warned = 0;
  bgp_session_our_addresses (session);
}

bgp_session_t *
bgp_session_find_by_peer (ip46_address_t *peer_addr)
{
  return bgp_find_session_by_peer (peer_addr);
}

bgp_peer_config_t *
bgp_peer_lookup (ip46_address_t *addr)
{
  return bgp_peer_config_find (addr);
}

bgp_session_t *
bgp_session_get (u32 session_index, u32 thread_index)
{
  /* Get the worker for the specified thread */
  bgp_worker_t *wrk = bgp_worker_get (thread_index);
  if (!wrk || session_index == ~0)
    return 0;
  if (session_index >= pool_len (wrk->session_pool))
    return 0;
  if (pool_is_free_index (wrk->session_pool, session_index))
    return 0;
  return pool_elt_at_index (wrk->session_pool, session_index);
}

void
bgp_session_state_change (bgp_session_t *session, bgp_state_t new_state)
{
  if (session->state == new_state)
    return;

  vlib_log_info (bgp_get_main ()->log_class, "BGP session %U state change: %U -> %U",
		 format_bgp_addr, &session->remote_addr, format_bgp_state, session->state,
		 format_bgp_state, new_state);

  bgp_state_t old_state = session->state;
  session->state = new_state;
  f64 now = vlib_time_now (vlib_get_main ());
  session->state_since = now;

  /* BMP (bgp_bmp.c) */
  if (old_state == BGP_STATE_ESTABLISHED)
    bgp_bmp_peer_down (session);
  else if (new_state == BGP_STATE_ESTABLISHED)
    bgp_bmp_peer_up (session);
  if (new_state == BGP_STATE_IDLE)
    session->bmp_down_reason = 0;

  /* bgp_peer_state_change_event to registered API clients */
  bgp_api_send_peer_state_change (&session->remote_addr, new_state);

  /* Timers are per state: every state that
   * waits on the peer has a deadline, so no state can be held forever. */
  session->hold_timer = 0;

  /* State-specific actions */
  switch (new_state)
    {
    case BGP_STATE_IDLE:
      session->conn_state = BGP_CONN_STATE_CLOSED;
      bgp_bfd_session_down (session);
      bgp_mrai_reset (session);
      /* What the peer sent in this session. The RIB keeps the stale routes of
       * a graceful restart. */
      bgp_adj_rib_in_free (session);
      bgp_rib6_adj_in_free (session);
      {
	/* A restarting peer's routes stay (stale); otherwise they go with
	 * the session. Before the capabilities are reset. */
	int kept = bgp_gr_session_down (session, old_state);
	if (!kept && vlib_get_thread_index () == 0)
	  bgp_rib6_peer_down (session->session_index);
	session->peer_gr = session->peer_gr_afis = session->peer_gr_fwd = 0;
	session->peer_llgr = session->peer_llgr_afis = 0;
	session->peer_llgr_fwd = 0;
	session->peer_llst[0] = session->peer_llst[1] = 0;
	if (kept)
	  {
	    session->mp_reach_ipv4_unicast = session->mp_evpn = 0;
	    session->peer_route_refresh = session->peer_enhanced_rr = 0;
	    session->addpath_rx_evpn = session->addpath_tx_evpn = 0;
	    session->peer_addpath_evpn = 0;
	    session->addpath_rx_ipv4 = session->addpath_tx_ipv4 = 0;
	    session->peer_addpath_ipv4 = 0;
	    session->addpath_rx_ipv6 = session->addpath_tx_ipv6 = 0;
	    session->peer_addpath_ipv6 = 0;
	    break;
	  }
      }
      /* Whoever moved us to Idle arms the reconnect afterwards
       * (bgp_session_stop). */
      session->connect_retry_timer = 0;
      /* Capabilities belong to the connection. */
      session->mp_reach_ipv4_unicast = session->mp_evpn = 0;
      session->peer_route_refresh = session->peer_enhanced_rr = 0;
      session->addpath_rx_evpn = session->addpath_tx_evpn = 0;
      session->peer_addpath_evpn = 0;
      session->addpath_rx_ipv4 = session->addpath_tx_ipv4 = 0;
      session->peer_addpath_ipv4 = 0;
      session->addpath_rx_ipv6 = session->addpath_tx_ipv6 = 0;
      session->peer_addpath_ipv6 = 0;
      /* The peer's EVPN routes go with the session: the dataplane is
       * recomputed for every key they touched. */
      bgp_evpn_rib_peer_down (&session->remote_addr);
      /* Clean up routes learned from this peer and re-run best path selection */
      if (vlib_get_thread_index () == 0)
	{
	  bgp_rib_cleanup_peer_routes (session->session_index);
	}
      else
	{
	  u32 peer_session_index = session->session_index;
	  vlib_rpc_call_main_thread (bgp_rib_cleanup_peer_routes_rpc, (u8 *) &peer_session_index,
				     sizeof (peer_session_index));
	}
      break;

    case BGP_STATE_CONNECT:
      session->conn_state = BGP_CONN_STATE_CONNECTING;
      /* Connect timeout: bgp-process gives up on the TCP connect and
       * retries if it has not completed by then. */
      session->connect_retry_timer = now + session->connect_retry_time;
      break;

    case BGP_STATE_ACTIVE:
      /* Passive side: TCP is up and we wait for the peer's OPEN. Use the
       * OpenSent hold timer so a peer that never sends OPEN cannot pin the
       * session (we answer the peer's OPEN rather than send ours first). */
      if (session->vpp_session_handle != SESSION_INVALID_HANDLE)
	session->hold_timer = now + BGP_HOLD_TIME_INITIAL;
      break;

    case BGP_STATE_OPEN_SENT:
      session->connect_retry_timer = 0;
      session->hold_timer = now + BGP_HOLD_TIME_INITIAL;
      bgp_send_open (session);
      break;

    case BGP_STATE_OPEN_CONFIRM:
      /* hold_time is the negotiated value here (set while parsing OPEN). */
      if (session->hold_time)
	session->hold_timer = now + session->hold_time;
      break;

    case BGP_STATE_ESTABLISHED:
      session->conn_state = BGP_CONN_STATE_ESTABLISHED;
      bgp_bfd_session_established (session);
      bgp_gr_session_established (session);
      session->last_keepalive_sent = now;
      session->last_msg_received = now;
      session->established_time = now;
      if (session->hold_time)
	session->hold_timer = now + session->hold_time;

      {
	bgp_main_t *bm = bgp_get_main ();
	bgp_prefix_t *prefix;
	u32 routes_announced = 0;

	vlib_log_info (bgp_get_main ()->log_class, "SESSION ESTABLISHED to %U", format_bgp_addr,
		       &session->remote_addr);
	bgp_policy_session_up (session);

	/* Our prefixes: configured, and redistributed for this peer */
	vlib_log_info (bgp_get_main ()->log_class, "Announcing %u prefix(es) to peer %U",
		       vec_len (bm->prefix_pool), format_bgp_addr, &session->remote_addr);

	vec_foreach (prefix, bm->prefix_pool)
	  {
	    vlib_log_info (bgp_get_main ()->log_class,
			   "  Announcing: %U/%u (next_hop: %U, origin: %s)", format_ip4_address,
			   &prefix->prefix, prefix->prefix_len, format_ip4_address,
			   &prefix->next_hop,
			   (prefix->origin == 0) ? "IGP" :
			   (prefix->origin == 1) ? "EGP" :
						   "Incomplete");
	    bgp_send_update_announce (session, prefix);
	    routes_announced++;
	  }
	/* ... and the best paths learned from other peers */
	{
	  bgp_peer_config_t *pc = bgp_peer_lookup (&session->remote_addr);
	  session->mrai = pc ? pc->mrai : 0;
	}
	bgp_rib_advertise_all (session);
	bgp_rib6_advertise_all (session);
	bgp_agg_advertise_all (session);
	/* default-originate (bgp_redist.c) */
	for (u8 v6 = 0; v6 < 2; v6++)
	  if (bgp_default_originated (session, v6))
	    bgp_default_originate_send (session, v6, 1);

	vlib_log_info (bgp_get_main ()->log_class, "Announced %u route(s) to peer %U",
		       routes_announced, format_bgp_addr, &session->remote_addr);

	/* Announce EVPN routes */
	bgp_evpn_route_t *evpn_route;
	u32 evpn_routes_announced = 0;
	vec_foreach (evpn_route, bm->evpn_route_pool)
	  {
	    bgp_send_evpn_update_announce (session, evpn_route);
	    evpn_routes_announced++;
	  }

	if (evpn_routes_announced > 0)
	  {
	    vlib_log_info (bgp_get_main ()->log_class, "Announced %u EVPN route(s) to peer %U",
			   evpn_routes_announced, format_bgp_addr, &session->remote_addr);
	  }

	/* End-of-RIB for each negotiated AFI/SAFI (RFC 4724): tells the
	 * peer the initial table is complete. */
	if (session->mp_reach_ipv4_unicast)
	  bgp_send_end_of_rib (session, BGP_AFI_IPV4, BGP_SAFI_UNICAST);
	if (session->mp_reach_ipv6_unicast)
	  bgp_send_end_of_rib (session, BGP_AFI_IPV6, BGP_SAFI_UNICAST);
	if (session->mp_evpn)
	  bgp_send_end_of_rib (session, BGP_AFI_L2VPN, BGP_SAFI_EVPN);
      }
      break;

    default:
      break;
    }
}

/* Look up the configured peer for a remote address (NULL if none). */
static bgp_peer_config_t *
bgp_peer_config_find (ip46_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;

  vec_foreach (peer, bm->peers)
    {
      if (bgp_addr_eq (&peer->remote_addr, addr))
	return peer;
    }
  return NULL;
}

/* Initiate an active TCP connection using an already-configured session.
 * This does NOT allocate a session, so it is safe to call while iterating the
 * session pool (e.g. from the connect-retry timer in bgp-process). */
static int
bgp_session_do_connect (vlib_main_t *vm, bgp_session_t *session)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_connect_args_t _a, *a = &_a;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (&sep, 0, sizeof (sep));

  sep.transport_proto = TRANSPORT_PROTO_TCP;
  sep.port = clib_host_to_net_u16 (BGP_PORT);
  sep.is_ip4 = ip46_address_is_ip4 (&session->remote_addr);
  sep.ip = session->remote_addr;

  if (session->sw_if_index != ~0)
    sep.sw_if_index = session->sw_if_index;

  /* Source address (the local end of the TCP connection): the peer's local
   * address, else the update-source (e.g. a loopback's address, when
   * the session is not sourced from the signaling interface), else VPP
   * picks the egress interface's address. The egress interface still comes
   * from the FIB route to the peer. */
  sep.peer.sw_if_index = ENDPOINT_INVALID_INDEX;
  sep.peer.is_ip4 = sep.is_ip4;
  if (!ip46_address_is_zero (&session->local_addr))
    sep.peer.ip = session->local_addr;
  else if (bgp_source_is_set (&session->update_source))
    {
      ip46_address_t src;
      if (!bgp_source_address (&session->update_source, sep.is_ip4, &src))
	{
	  vlib_log_warn (
	    bm->log_class, "peer %U: update-source %U %s yet; retrying", format_bgp_addr,
	    &session->remote_addr, format_bgp_source, &session->update_source,
	    !ip46_address_is_zero (&session->update_source.addr) ? "is not an address of ours" :
	    sep.is_ip4						 ? "has no IPv4 address" :
								   "has no IPv6 address");
	  bgp_session_stop (session, 0, 0, BGP_RETRY_CONNECT);
	  return -1;
	}
      sep.peer.ip = src;
    }

  a->sep_ext = sep;
  a->app_index = bm->app_index;
  /* Encode the thread/index of THIS session so the connected callback can
   * find it again. */
  a->api_context = (session->thread_index << 24) | (session->session_index & 0xFFFFFF);

  vlib_log_info (bgp_get_main ()->log_class, "Connecting to BGP peer %U", format_bgp_addr,
		 &session->remote_addr);

  /* vnet_connect2: connects run on the session layer's connect thread (the
   * first worker when there are workers); it forwards the request there.
   * A failure then comes back through the connected callback. */
  if (bgp_auth_connect (a, bgp_peer_config_find (&session->remote_addr)))
    {
      vlib_log_warn (bgp_get_main ()->log_class, "Failed to connect to peer %U", format_bgp_addr,
		     &session->remote_addr);
      /* Fall back to Idle with the connect-retry timer armed; the session
       * is kept so the bgp-process retry handler can try again. */
      bgp_session_stop (session, 0, 0, BGP_RETRY_CONNECT);
      return -1;
    }

  bgp_session_state_change (session, BGP_STATE_CONNECT);
  return 0;
}

/* Load the configured timers and AS numbers into a session. Called before
 * every connection attempt so values negotiated on a previous connection
 * (for example a peer's lower or zero hold time) never carry over. */
static void
bgp_session_apply_peer_config (bgp_session_t *session, bgp_peer_config_t *peer)
{
  bgp_main_t *bm = bgp_get_main ();

  clib_memcpy (&session->local_addr, &peer->local_addr, sizeof (session->local_addr));
  clib_memcpy (&session->remote_addr, &peer->remote_addr, sizeof (session->remote_addr));
  session->local_as = peer->local_as ? peer->local_as : bm->local_as;
  /* RFC 5065: to peers outside the confederation we are its identifier */
  if (bm->confed_id && session->local_as == bm->local_as && peer->remote_as != bm->local_as &&
      vec_search (bm->confed_peers, peer->remote_as) == ~0)
    session->local_as = bm->confed_id;
  session->remote_as = peer->remote_as;
  session->local_bgp_id = bm->router_id;
  session->hold_time = peer->hold_time;
  session->keepalive_time = peer->keepalive_time;
  session->connect_retry_time = peer->connect_retry_time;
  session->sw_if_index = peer->sw_if_index;
  session->local_pref = peer->local_pref;
  session->next_hop_self = peer->next_hop_self;
  session->enforce_first_as = peer->enforce_first_as;
  session->allowas_in = peer->allowas_in;
  session->update_source = peer->update_source;
}

/* Runs on the thread that owns the VPP session: close it. Also the
 * acknowledgement VPP waits for after a peer-initiated close; without it the
 * transport session is never freed. */
static void
bgp_xport_disconnect_rpc (void *arg)
{
  vnet_disconnect_args_t a = {
    .handle = (session_handle_t) pointer_to_uword (arg),
    .app_index = bgp_get_main ()->app_index,
  };
  if (a.app_index != (u32) ~0)
    vnet_disconnect_session (&a);
}

/* Close a VPP transport session by handle from the BGP thread, without
 * touching the owning worker's session pool. */
static void
bgp_xport_close_handle (session_handle_t handle)
{
  session_send_rpc_evt_to_thread_force (session_thread_from_handle (handle),
					bgp_xport_disconnect_rpc,
					uword_to_pointer (handle, void *));
}

/* Detach the bgp_session from its VPP transport session and close the
 * transport. Never frees the bgp_session.
 *
 * The handle is dropped from bm->session_by_handle first, so the
 * transport-closed and disconnect events that follow our close find nothing
 * and are ignored. */
static void
bgp_session_close_transport (bgp_session_t *session)
{
  bgp_main_t *bm = bgp_get_main ();

  if (session->vpp_session_handle != SESSION_INVALID_HANDLE)
    {
      hash_unset (bm->session_by_handle, session->vpp_session_handle);
      bgp_xport_close_handle (session->vpp_session_handle);
      session->vpp_session_handle = SESSION_INVALID_HANDLE;
    }
  session->rx_fifo = 0;
  session->tx_fifo = 0;

  vec_reset_length (session->rx_buffer);
  session->rx_buffer_len = 0;
  session->remote_bgp_id = 0;
  session->rx_update_seen = 0;
  /* Queued bytes belong to the connection */
  vec_free (session->tx_pending);
  session->tx_pending_off = 0;
  session->tx_overflow = 0;
}

/* Attach a bgp_session to a VPP transport session (BGP thread only). */
static void
bgp_session_attach_transport (bgp_session_t *session, session_handle_t handle, svm_fifo_t *rx_fifo,
			      svm_fifo_t *tx_fifo)
{
  bgp_main_t *bm = bgp_get_main ();

  session->vpp_session_handle = handle;
  session->rx_fifo = rx_fifo;
  session->tx_fifo = tx_fifo;
  session->conn_state = BGP_CONN_STATE_ESTABLISHED;
  hash_set (bm->session_by_handle, handle,
	    BGP_REF_MAKE (session->thread_index, session->session_index));
}

/* Return the current idle-hold delay for a peer and double it for the next
 * fault (entering Idle). */
static u32
bgp_peer_idle_hold_next (bgp_peer_config_t *peer)
{
  if (peer->idle_hold_time == 0)
    peer->idle_hold_time = BGP_IDLE_HOLD_INITIAL;
  u32 t = peer->idle_hold_time;
  peer->idle_hold_time = clib_min (t * 2, (u32) BGP_IDLE_HOLD_MAX);
  return t;
}

/* RFC 4271 10: 0.75 to 1 times the time, so that two routers that lost their
 * session together do not go on connecting at the same moment */
static f64
bgp_jitter (f64 t)
{
  static u32 seed;

  if (!seed)
    seed = (u32) clib_cpu_time_now () ^ bgp_get_main ()->router_id;
  return t * (0.75 + 0.25 * random_f64 (&seed));
}

/* Stop a session: optionally send a NOTIFICATION, close the transport, go to
 * Idle (which cleans up the peer's routes), then arm the reconnect according
 * to retry. This is the single exit path out of every non-Idle state, so
 * every stop leaves the session in a state the retry handler can act on.
 *
 * Reconnects are only armed for enabled peers in active mode; passive peers
 * wait for the next inbound connection. The session is never freed here, so
 * it is safe to call while iterating the session pools. */
void
bgp_session_stop (bgp_session_t *session, u8 error_code, u8 error_subcode, bgp_retry_t retry)
{
  f64 now = vlib_time_now (vlib_get_main ());

  /* A close without a NOTIFICATION, or the hold time expiring, may be the
   * peer restarting: graceful restart keeps its routes (bgp_gr.c). Any other
   * reason ends a restart already in progress. A NOTIFICATION on the
   * established session, ours (sent before the call) or the peer's, is such a
   * reason (RFC 4724 4); one while we connect again is not: the peer may not
   * be ready. */
  session->gr_graceful =
    (error_code == BGP_ERR_HOLD_TIMER ||
     (error_code == 0 && !(session->notified && session->state == BGP_STATE_ESTABLISHED))) &&
    !session->tx_overflow;
  if (!session->gr_graceful)
    bgp_gr_purge_all (session, "session closed");

  if (error_code && session->vpp_session_handle != SESSION_INVALID_HANDLE)
    {
      /* Queued ahead of the FIN: VPP TCP drains the tx fifo before closing. */
      bgp_send_notification (session, error_code, error_subcode);
    }

  bgp_session_close_transport (session);
  bgp_session_state_change (session, BGP_STATE_IDLE);
  session->gr_graceful = 0; /* used by the change to Idle only */
  session->notified = 0;

  bgp_peer_config_t *peer = bgp_peer_config_find (&session->remote_addr);
  if (!peer || !peer->enabled || peer->connection_mode != BGP_CONN_MODE_ACTIVE)
    return;

  f64 delay;
  switch (retry)
    {
    case BGP_RETRY_IDLE_HOLD:
      delay = bgp_jitter (bgp_peer_idle_hold_next (peer));
      break;
    case BGP_RETRY_CLEAR:
      peer->idle_hold_time = 0;
      delay = BGP_SESSION_CLEAR_DELAY;
      break;
    case BGP_RETRY_CONNECT:
      delay = bgp_jitter (session->connect_retry_time);
      break;
    case BGP_RETRY_NOW:
      delay = 0;
      break;
    case BGP_RETRY_NONE:
    default:
      return;
    }

  /* A non-zero deadline arms the retry handler; never arm "0". */
  session->connect_retry_timer = clib_max (now + delay, 1e-6);

  vlib_log_info (bgp_get_main ()->log_class, "Peer %U: reconnect in %.0fs", format_bgp_addr,
		 &session->remote_addr, delay);
}

int
bgp_session_connect (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  bgp_session_t *session;
  u32 thread_index = 0;
  /* Main thread, like every BGP state change: the CLI, the API, the timers
   * and the transport event handlers (bgp_accept_evt for an inbound
   * connection) all run there one at a time. bgp_accept_evt keeps at most
   * one session per peer (and see bgp_held_t for collisions). See docs/README.md, "Threading and
   * synchronization" and "Session state machine". */

  /* For passive mode, don't allocate session - it will be allocated in accept callback */
  if (peer->connection_mode == BGP_CONN_MODE_PASSIVE)
    {
      vlib_log_warn (bgp_get_main ()->log_class,
		     "BGP peer %U configured in passive mode - waiting for connection",
		     format_bgp_addr, &peer->remote_addr);
      /* Don't allocate session yet - wait for incoming connection */
      return 0;
    }

  /* Maintain a single session per peer. If one already exists, do not create a
   * duplicate: reuse it when it is idle, and leave it alone when a connection
   * is already up or in progress. This makes every connect trigger (CLI, API,
   * Cease NOTIFICATION, retry timer) converge on the same session. */
  session = bgp_find_session_by_peer (&peer->remote_addr);
  if (session)
    {
      if (session->state != BGP_STATE_IDLE && session->state != BGP_STATE_ACTIVE)
	{
	  /* CONNECT / OPEN_SENT / OPEN_CONFIRM / ESTABLISHED: already busy. */
	  vlib_log_info (bgp_get_main ()->log_class,
			 "Connect requested for peer %U but session is %U - ignoring",
			 format_bgp_addr, &peer->remote_addr, format_bgp_state, session->state);
	  return 0;
	}
    }
  else
    {
      /* Active mode - allocate the session on the current (main) thread.
       *
       * BGP allocates and drives its sessions on the main thread (thread 0);
       * the connected callback recovers the owning thread from the api_context
       * that bgp_session_do_connect encodes via BGP_REF_MAKE, so it does not
       * rely on the allocation thread matching the transport's thread.
       *
       * NB: this previously used app_wrk->wrk_index, which is an app-worker
       * pool index, NOT a VPP thread index; indexing bm->wrk with it read out
       * of bounds (e.g. SIGSEGV when VPP runs with no worker threads, so that
       * bm->wrk has a single entry). */
      thread_index = BGP_THREAD_INDEX;

      if (!(session = bgp_session_alloc (thread_index)))
	return -1;
    }

  /* (Re)configure session from peer config. */
  bgp_session_apply_peer_config (session, peer);
  session->last_connect_attempt = vlib_time_now (vm);

  return bgp_session_do_connect (vm, session);
}

static bgp_session_t *
bgp_find_session_by_peer (ip46_address_t *peer_addr)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_worker_t *wrk;
  bgp_session_t *session;

  /* Search across all worker threads */
  vec_foreach (wrk, bm->wrk)
    {
      pool_foreach (session, wrk->session_pool)
	{
	  if (bgp_addr_eq (&session->remote_addr, peer_addr))
	    return session;
	}
    }

  return NULL;
}

void
bgp_session_handle_connect_retry_timer (bgp_session_t *session)
{
  vlib_main_t *vm = vlib_get_main ();
  f64 now = vlib_time_now (vm);

  /* Check if we should retry connection */
  if (session->state == BGP_STATE_IDLE || session->state == BGP_STATE_ACTIVE)
    {
      /* Ensure a minimum interval between retries to prevent tight loops */
      if (session->connect_retry_timer != 0 && now >= session->connect_retry_timer &&
	  (now - session->last_connect_attempt) >= BGP_SESSION_CLEAR_DELAY)
	{
	  /* Only retry if the peer is still configured, enabled and active:
	   * its mode may have changed since the timer was set. */
	  bgp_peer_config_t *peer = bgp_peer_config_find (&session->remote_addr);
	  if (peer && peer->enabled && peer->connection_mode == BGP_CONN_MODE_ACTIVE)
	    {
	      vlib_log_info (bgp_get_main ()->log_class, "Retry connecting to BGP peer %U",
			     format_bgp_addr, &session->remote_addr);
	      session->connect_retry_timer = 0;
	      session->last_connect_attempt = now;
	      bgp_session_apply_peer_config (session, peer);
	      /* Reuse THIS session - do not allocate a new one. Allocating
	       * here would both leak the current (idle) session and mutate
	       * the session pool while bgp-process is iterating it. */
	      bgp_session_do_connect (vm, session);
	    }
	}
    }
}

u8 *
format_bgp_conn_mode (u8 *s, va_list *args)
{
  bgp_conn_mode_t mode = va_arg (*args, bgp_conn_mode_t);

  switch (mode)
    {
    case BGP_CONN_MODE_ACTIVE:
      return format (s, "Active");
    case BGP_CONN_MODE_PASSIVE:
      return format (s, "Passive");
    default:
      return format (s, "Unknown");
    }
}

/* Close a session after an error that has already been reported to the peer
 * (or needs no NOTIFICATION) and reconnect with idle-hold backoff. */
void
bgp_session_disconnect (bgp_session_t *session)
{
  bgp_session_stop (session, 0, 0, BGP_RETRY_IDLE_HOLD);
}

void
bgp_process_rx_data (bgp_session_t *session, u8 *data, u32 len)
{
  /* Append to RX buffer */
  vec_add (session->rx_buffer, data, len);
  session->rx_buffer_len = vec_len (session->rx_buffer);

  /* Process complete messages */
  while (session->rx_buffer_len >= BGP_HEADER_LEN)
    {
      u16 msg_len;

      /* Read message length from header */
      msg_len = clib_net_to_host_u16 (*(u16 *) (session->rx_buffer + 16));
      /* RFC 8654: up to 65535 once negotiated, except OPEN and KEEPALIVE */
      u8 type = session->rx_buffer[18];
      u32 max = session->ext_msg && type != BGP_MSG_OPEN && type != BGP_MSG_KEEPALIVE ?
		  BGP_MAX_EXT_MESSAGE_SIZE :
		  BGP_MAX_MESSAGE_SIZE;

      /* RFC 4271 6.1: the least an OPEN and an UPDATE can be; a KEEPALIVE is
       * a header and nothing else */
      u32 min = type == BGP_MSG_OPEN   ? BGP_HEADER_LEN + 10 :
		type == BGP_MSG_UPDATE ? BGP_HEADER_LEN + 4 :
					 BGP_HEADER_LEN;
      if (type == BGP_MSG_KEEPALIVE)
	max = BGP_HEADER_LEN;

      if (msg_len < min || msg_len > max)
	{
	  vlib_log_warn (bgp_get_main ()->log_class, "Invalid BGP message length: %u (type %u)",
			 msg_len, type);
	  bgp_send_notification (session, BGP_ERR_HEADER, 2);
	  bgp_session_disconnect (session);
	  return;
	}

      /* Wait for complete message */
      if (session->rx_buffer_len < msg_len)
	break;

      /* Parse message */
      if (bgp_parse_message (session, session->rx_buffer, msg_len) < 0)
	{
	  bgp_session_disconnect (session);
	  return;
	}

      /* Remove processed message from buffer */
      vec_delete (session->rx_buffer, msg_len, 0);
      session->rx_buffer_len -= msg_len;

      /* Update last received time and restart the hold timer. OpenConfirm
       * keeps the deadline set on entry: only a KEEPALIVE (which moves us
       * to Established) may satisfy it. */
      session->last_msg_received = vlib_time_now (vlib_get_main ());
      if (session->state == BGP_STATE_ESTABLISHED && session->hold_time)
	session->hold_timer = session->last_msg_received + session->hold_time;
    }
}

/* ---------------------------------------------------------------------------
 * Transport callbacks and the BGP thread.
 *
 * All BGP state (sessions, FSM, timers, RIB, peer config) is owned by one
 * thread, BGP_THREAD_INDEX (the main thread). VPP delivers the callbacks
 * below on the worker that owns each TCP connection (chosen by RSS /
 * rx-placement, not by us). The callbacks never touch BGP state: each one
 * captures what it needs from the VPP session on its own thread and posts an
 * event to the BGP thread with session_send_rpc_evt_to_thread_force. The
 * handlers run there in the session queue node, so they never run
 * concurrently with the CLI, the API or bgp-process, which also run on the
 * main thread.
 *
 * The BGP thread never reads a worker's session pool. It keeps the rx/tx fifo
 * pointers (single producer / single consumer, safe across threads), signals
 * TX and dequeue notifications by handle, and closes transports with an RPC
 * to the owning thread. Events for a handle that is no longer in
 * bm->session_by_handle (already closed by us) are ignored.
 * ------------------------------------------------------------------------- */

typedef struct
{
  session_handle_t handle; /* SESSION_INVALID_HANDLE for a failed connect */
  svm_fifo_t *rx_fifo;
  svm_fifo_t *tx_fifo;
  ip46_address_t lcl_ip;
  ip46_address_t rmt_ip;
  u32 api_context; /* connected: BGP_REF of the connecting bgp_session */
  session_error_t err;
  u8 won; /* accepted: it won the collision with our own connection */
} bgp_xport_evt_t;

static inline void
bgp_tc_addresses (transport_connection_t *tc, ip46_address_t *lcl, ip46_address_t *rmt)
{
  if (tc->is_ip4)
    {
      ip46_address_set_ip4 (lcl, &tc->lcl_ip.ip4);
      ip46_address_set_ip4 (rmt, &tc->rmt_ip.ip4);
    }
  else
    {
      *lcl = tc->lcl_ip;
      *rmt = tc->rmt_ip;
    }
}

static bgp_xport_evt_t *
bgp_xport_evt_alloc (session_t *s)
{
  bgp_xport_evt_t *e = clib_mem_alloc (sizeof (*e));
  clib_memset (e, 0, sizeof (*e));
  e->handle = SESSION_INVALID_HANDLE;
  if (s)
    {
      transport_connection_t *tc = session_get_transport (s);
      e->handle = session_handle (s);
      e->rx_fifo = s->rx_fifo;
      e->tx_fifo = s->tx_fifo;
      if (tc)
	{
	  bgp_tc_addresses (tc, &e->lcl_ip, &e->rmt_ip);
	}
    }
  return e;
}

static inline void
bgp_post (void *fp, void *arg)
{
  /* _force: always queue, even when already on the BGP thread (no workers),
   * so a handler never runs inside a VPP callback. */
  session_send_rpc_evt_to_thread_force (BGP_THREAD_INDEX, fp, arg);
}

bgp_session_t *
bgp_session_by_handle (session_handle_t handle)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *p;

  if (!bgp_is_enabled () || !(p = hash_get (bm->session_by_handle, handle)))
    return 0;
  return bgp_session_get (BGP_REF_INDEX (p[0]), BGP_REF_THREAD (p[0]));
}

/* Dequeue everything in the rx fifo and run it through the FSM. */
static void
bgp_session_rx (bgp_session_t *session)
{
  svm_fifo_t *rx_fifo = session->rx_fifo;
  session_handle_t handle = session->vpp_session_handle;
  u8 *data = 0;
  u32 n;

  if (!rx_fifo)
    return;

  n = svm_fifo_max_dequeue_cons (rx_fifo);
  if (n == 0)
    return;

  vec_validate (data, n - 1);
  n = svm_fifo_dequeue (rx_fifo, n, data);

  /* Let TCP reopen its receive window if it was waiting on us. Without this
   * a large burst of UPDATEs can leave the peer in zero-window probing. */
  if (svm_fifo_needs_deq_ntf (rx_fifo, n))
    {
      svm_fifo_clear_deq_ntf (rx_fifo);
      session_program_transport_io_evt (handle, SESSION_IO_EVT_RX);
    }

  if (n > 0)
    bgp_process_rx_data (session, data, n);

  vec_free (data);
}

/* --- BGP-thread handlers ------------------------------------------------- */

/* An accepted connection that gets no session */
void
bgp_accept_drop (void *arg)
{
  bgp_xport_evt_t *e = arg;

  bgp_xport_close_handle (e->handle);
  clib_mem_free (e);
}

/* Connection collision (RFC 4271 6.8): the peer connected while our own
 * connection to it is in Connect or OpenSent. If each side simply kept its own,
 * or the other's, both would be closed. So the peer's connection is held until
 * its OPEN is there, with the peer's BGP Identifier: the connection made by the
 * side with the higher one stays, and both sides choose the same. The peer sends
 * its OPEN without waiting for ours. */
typedef struct
{
  bgp_xport_evt_t *e;
  f64 since;
} bgp_held_t;

static bgp_held_t *bgp_held; /* BGP thread only */

/* Our own TCP connect may never complete: after this the peer's is taken */
#define BGP_HELD_CONNECT_TIME 3
/* No OPEN on the peer's connection, and ours is up: it is closed */
#define BGP_HELD_OPEN_TIME 10

/* The BGP Identifier in the OPEN that waits in the fifo. 1: there, 0: not yet,
 * -1: something else */
static int
bgp_held_peer_id (bgp_xport_evt_t *e, u32 *id)
{
  u8 b[BGP_HEADER_LEN + 9];

  if (!e->rx_fifo || svm_fifo_max_dequeue_cons (e->rx_fifo) < sizeof (b))
    return 0;
  svm_fifo_peek (e->rx_fifo, 0, sizeof (b), b);
  *id = clib_net_to_host_u32 (*(u32 *) (b + BGP_HEADER_LEN + 5));
  return b[18] == BGP_MSG_OPEN ? 1 : -1;
}

static void
bgp_held_check (u32 i, f64 now)
{
  bgp_held_t h = bgp_held[i];
  ip46_address_t *addr = &h.e->rmt_ip;
  bgp_session_t *s = bgp_find_session_by_peer (addr);
  bgp_peer_config_t *peer = bgp_peer_config_find (addr);
  u32 id = 0, ours = clib_net_to_host_u32 (bgp_get_main ()->router_id);
  int have, win = 0; /* the peer's connection */

  if (peer && peer->enabled && s &&
      (s->state == BGP_STATE_CONNECT || s->state == BGP_STATE_OPEN_SENT))
    {
      have = bgp_held_peer_id (h.e, &id);
      win = have > 0 && (id > ours || (id == ours && s->remote_as > s->local_as));
      if (have >= 0 && !win)
	{
	  if (s->state == BGP_STATE_CONNECT)
	    {
	      if (now - h.since < BGP_HELD_CONNECT_TIME)
		return;
	      win = 1;
	    }
	  else if (!have && now - h.since < BGP_HELD_OPEN_TIME)
	    return;
	}
      vlib_log_info (bgp_get_main ()->log_class, "Connection collision with %U: %s is kept",
		     format_bgp_addr, addr, win ? "the peer's connection" : "ours");
      if (!win)
	{
	  vec_delete (bgp_held, 1, i);
	  bgp_accept_drop (h.e);
	  return;
	}
      if (s->state == BGP_STATE_OPEN_SENT)
	bgp_send_notification (s, BGP_ERR_CEASE, BGP_ERR_CEASE_COLLISION);
      h.e->won = 1;
    }
  /* Else ours is gone, or another is up: decided as for a new connection */
  vec_delete (bgp_held, 1, i);
  bgp_accept_evt (h.e);
}

/* Also once a second */
void
bgp_held_tick (f64 now)
{
  for (int i = vec_len (bgp_held) - 1; i >= 0; i--)
    if (i < vec_len (bgp_held))
      bgp_held_check (i, now);
}

/* bgp disable: the connections went with the application */
void
bgp_held_flush (void)
{
  bgp_held_t *h;

  vec_foreach (h, bgp_held)
    clib_mem_free (h->e);
  vec_free (bgp_held);
}

static bgp_held_t *
bgp_held_find (session_handle_t handle, ip46_address_t *addr)
{
  bgp_held_t *h;

  vec_foreach (h, bgp_held)
    if (addr ? bgp_addr_eq (&h->e->rmt_ip, addr) : h->e->handle == handle)
      return h;
  return 0;
}

void
bgp_accept_evt (void *arg)
{
  bgp_xport_evt_t *e = arg;
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *session;
  bgp_peer_config_t *peer = 0;
  bgp_session_t *existing = 0;
  ip46_address_t remote_addr = e->rmt_ip;
  const char *reject = 0;

  if (!bgp_is_enabled ())
    goto done; /* BGP disabled: the transport went with the app */

  if (bm->router_id == 0)
    reject = "router-id not configured";
  else if (!(peer = bgp_peer_config_find (&remote_addr)))
    {
      if (bgp_peer_dynamic_accept (&remote_addr, e->handle, e, &reject))
	return; /* it comes back here with its settings */
    }
  else if (peer->dynamic && bgp_peer_is_pending (&remote_addr))
    reject = "session already in progress";
  else if (!peer->enabled)
    reject = "peer disabled";
  else if (!ip46_address_is_zero (&peer->local_addr) &&
	   !bgp_addr_eq (&peer->local_addr, &e->lcl_ip))
    reject = "not to the peer's local address";

  /* One session per peer:
   *   - Idle, or Active without a transport: nothing in progress, accept.
   *   - Connect, OpenSent: our own connection. The two collide: the new one is
   *     held until one is chosen (bgp_held_check). If ours loses in Connect and
   *     completes later, bgp_connected_evt rejects it.
   *   - Active with a transport, OpenConfirm, Established: a
   *     connection is already in progress, reject the new one. Every one of
   *     these states has a hold timer, so a stuck attempt is torn down within
   *     BGP_HOLD_TIME_INITIAL (or the negotiated hold time) and the peer's
   *     next connection is then accepted. */
  if (!reject)
    existing = bgp_find_session_by_peer (&remote_addr);
  if (existing)
    {
      switch (existing->state)
	{
	case BGP_STATE_IDLE:
	  break;
	case BGP_STATE_CONNECT:
	case BGP_STATE_OPEN_SENT:
	  if (e->won)
	    break;
	  if (bgp_held_find (0, &remote_addr))
	    {
	      reject = "session already in progress";
	      break;
	    }
	  {
	    bgp_held_t h = { .e = e, .since = vlib_time_now (vlib_get_main ()) };
	    vec_add1 (bgp_held, h);
	    bgp_held_check (vec_len (bgp_held) - 1, h.since);
	  }
	  return;
	case BGP_STATE_ACTIVE:
	  if (existing->vpp_session_handle != SESSION_INVALID_HANDLE)
	    reject = "session already Active";
	  break;
	default:
	  reject = "session already in progress";
	  break;
	}
    }

  if (reject)
    {
      vlib_log_warn (bm->log_class, "Rejecting connection from %U: %s", format_bgp_addr,
		     &remote_addr, reject);
      bgp_xport_close_handle (e->handle);
      goto done;
    }

  if (existing && existing->gr_stale)
    {
      /* A restarting peer: its stale routes belong to this session */
      bgp_session_close_transport (existing);
      session = existing;
    }
  else
    {
      if (existing)
	{
	  bgp_session_close_transport (existing);
	  bgp_session_state_change (existing, BGP_STATE_IDLE);
	  bgp_session_free (existing);
	}
      if (!(session = bgp_session_alloc (BGP_THREAD_INDEX)))
	{
	  bgp_xport_close_handle (e->handle);
	  goto done;
	}
    }
  bgp_session_apply_peer_config (session, peer);
  /* The accepted transport defines the local address actually in use. */
  bgp_session_set_local (session, &e->lcl_ip);
  bgp_session_attach_transport (session, e->handle, e->rx_fifo, e->tx_fifo);

  /* Passive side: wait for the peer's OPEN (hold timer armed on entry). */
  bgp_session_state_change (session, BGP_STATE_ACTIVE);

  /* Data that arrived before this handler ran produced rx events we ignored
   * (the handle was not mapped yet): read it now. */
  bgp_session_rx (session);

done:
  clib_mem_free (e);
}

static void
bgp_connected_evt (void *arg)
{
  bgp_xport_evt_t *e = arg;
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *session;

  if (!bgp_is_enabled ())
    goto done;

  /* api_context carries the connecting session's BGP_REF (set in
   * bgp_session_do_connect). */
  session = bgp_session_get (BGP_REF_INDEX (e->api_context), BGP_REF_THREAD (e->api_context));

  if (e->err)
    {
      /* Ignore a failure for a connect we already gave up on (timeout,
       * clear, collision): the session has moved on. */
      if (!session || session->state != BGP_STATE_CONNECT)
	goto done;

      vlib_log_warn (bm->log_class,
		     "Connection to peer %U failed: %U (local-AS: %u, remote-AS: %u)",
		     format_bgp_addr, &session->remote_addr, format_session_error, e->err,
		     session->local_as, session->remote_as);

      /* Keep enabled active peers' sessions for a retry; free the rest. */
      bgp_peer_config_t *peer = bgp_peer_config_find (&session->remote_addr);
      bgp_session_stop (session, 0, 0, BGP_RETRY_CONNECT);
      if (!(peer && peer->enabled && peer->connection_mode == BGP_CONN_MODE_ACTIVE))
	bgp_session_free (session);
      goto done;
    }

  /* Reject a connect that completes after we stopped waiting for it, or one
   * whose pool slot now belongs to another peer's session. */
  if (!session || session->state != BGP_STATE_CONNECT ||
      session->vpp_session_handle != SESSION_INVALID_HANDLE ||
      !bgp_addr_eq (&e->rmt_ip, &session->remote_addr))
    {
      vlib_log_warn (bm->log_class, "Dropping late TCP connect to %U", format_bgp_addr, &e->rmt_ip);
      bgp_xport_close_handle (e->handle);
      goto done;
    }

  /* The local address actually in use (configured, update-source, or the
   * egress interface's): what next-hop-self and the IPv4 next hop use. */
  bgp_session_set_local (session, &e->lcl_ip);
  bgp_session_attach_transport (session, e->handle, e->rx_fifo, e->tx_fifo);

  vlib_log_info (bm->log_class, "BGP connected to %U", format_bgp_addr, &session->remote_addr);

  bgp_session_state_change (session, BGP_STATE_OPEN_SENT);
  bgp_session_rx (session);

done:
  clib_mem_free (e);
  /* Our own connection is up or failed: one that waits for that */
  if (bgp_is_enabled ())
    bgp_held_tick (vlib_time_now (vlib_get_main ()));
}

static void
bgp_rx_evt (void *arg)
{
  bgp_session_t *session = bgp_session_by_handle ((session_handle_t) pointer_to_uword (arg));
  bgp_held_t *h;

  if (session)
    bgp_session_rx (session);
  else if ((h = bgp_held_find ((session_handle_t) pointer_to_uword (arg), 0)))
    bgp_held_check (h - bgp_held, vlib_time_now (vlib_get_main ()));
}

/* Peer closed or reset the transport (or it closed after our own close, in
 * which case the handle is no longer mapped and this is a no-op). */
static void
bgp_closed_evt (void *arg)
{
  session_handle_t handle = (session_handle_t) pointer_to_uword (arg);
  bgp_session_t *session = bgp_session_by_handle (handle);

  if (!session)
    {
      bgp_held_t *h = bgp_held_find (handle, 0);
      if (h)
	{
	  bgp_xport_evt_t *e = h->e;
	  vec_delete (bgp_held, 1, h - bgp_held);
	  bgp_accept_drop (e);
	}
      else if (bgp_is_enabled ())
	bgp_peer_pending_closed (handle);
      return;
    }

  vlib_log_warn (bgp_get_main ()->log_class,
		 "Peer %U disconnected (state: %U, local-AS: %u, remote-AS: %u)", format_bgp_addr,
		 &session->remote_addr, format_bgp_state, session->state, session->local_as,
		 session->remote_as);

  /* Read whatever the peer sent before closing (often a NOTIFICATION). */
  bgp_session_rx (session);
  if (session->vpp_session_handle != handle)
    return; /* the FSM already stopped the session */

  /* For an enabled active peer, keep the (single) session and arm the
   * reconnect (idle-hold backoff) rather than freeing it - otherwise there
   * would be no session left for bgp-process to reconnect from. Passive /
   * disabled / unconfigured peers are freed (passive peers get a new session
   * on the next inbound connection). bgp_session_stop also acknowledges the
   * close to VPP. */
  bgp_peer_config_t *peer = bgp_peer_config_find (&session->remote_addr);
  bgp_session_stop (session, 0, 0, BGP_RETRY_IDLE_HOLD);
  /* A passive session with stale routes stays for the next connection */
  if (!(peer && peer->enabled && peer->connection_mode == BGP_CONN_MODE_ACTIVE) &&
      !(peer && peer->enabled && session->gr_stale))
    bgp_session_free (session);
}

/* --- VPP callbacks (any thread) ------------------------------------------ */

const char *bgp_refused_reasons[] = {
  [BGP_REFUSED_UNKNOWN] = "not a configured peer",
  [BGP_REFUSED_DISABLED] = "peer disabled",
  [BGP_REFUSED_LOCAL_ADDR] = "not to the peer's local address",
};

/* Only known peers: the remote address must be a configured, enabled peer,
 * and the connection must arrive on the peer's local address when one is
 * configured. Runs on the worker that accepts: the peer table is only
 * changed under the worker barrier, so reading it here is safe. */
static u8
bgp_accept_refused (session_t *s)
{
  transport_connection_t *tc = session_get_transport (s);
  bgp_peer_config_t *peer;
  ip46_address_t lcl, rmt;

  if (!tc)
    return 0; /* the BGP thread decides */
  bgp_tc_addresses (tc, &lcl, &rmt);
  if (!(peer = bgp_peer_config_find (&rmt)))
    /* in a listen range: the BGP thread makes a dynamic neighbor */
    return bgp_listen_range_find (&rmt) ? 0 : BGP_REFUSED_UNKNOWN;
  if (!peer->enabled)
    return BGP_REFUSED_DISABLED;
  if (!ip46_address_is_zero (&peer->local_addr) && !bgp_addr_eq (&peer->local_addr, &lcl))
    return BGP_REFUSED_LOCAL_ADDR;
  return 0;
}

/* bgp-process, once a second: one log line for the connections refused
 * since the last one, at most once a minute (a scan must not flood the
 * log). */
void
bgp_refused_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  u64 n = bm->refused_n;

  if (n == bm->refused_logged_n || now - bm->refused_logged_at < 60)
    return;
  vlib_log_warn (bm->log_class,
		 "Refused %lu inbound connection(s) from unknown peers, the "
		 "last from %U (%s)",
		 n - bm->refused_logged_n, format_bgp_addr, &bm->refused_last_addr,
		 bgp_refused_reasons[bm->refused_last_reason]);
  bm->refused_logged_n = n;
  bm->refused_logged_at = now;
}

int
bgp_app_accept_callback (session_t *s)
{
  bgp_main_t *bm = bgp_get_main_if_enabled ();
  u8 why;

  if (!bm)
    return -1;
  /* opaque is unused: events carry the session handle. */
  s->opaque = BGP_REF_INVALID;
  /* Not a known peer: refused here, before anything reaches the BGP
   * thread. A non-zero return makes the session layer close the
   * connection and detach it from us. */
  if ((why = bgp_accept_refused (s)))
    {
      transport_connection_t *tc = session_get_transport (s);
      ip46_address_t lcl;
      if (tc)
	bgp_tc_addresses (tc, &lcl, &bm->refused_last_addr);
      bm->refused_last_reason = why;
      clib_atomic_fetch_add_relax (&bm->refused_n, 1);
      return -1;
    }
  /* The BGP thread checks again (the peer may change meanwhile) and
   * handles collisions. */
  /* The session layer sends nothing for a session still in ACCEPTING. */
  s->session_state = SESSION_STATE_READY;
  bgp_post (bgp_accept_evt, bgp_xport_evt_alloc (s));
  return 0;
}

int
bgp_app_session_connected_callback (u32 app_wrk_index, u32 api_context, session_t *s,
				    session_error_t err)
{
  bgp_xport_evt_t *e = bgp_xport_evt_alloc (err ? 0 : s);
  e->api_context = api_context;
  e->err = err;
  if (s && !err)
    s->opaque = BGP_REF_INVALID;
  bgp_post (bgp_connected_evt, e);
  return 0;
}

int
bgp_app_rx_callback (session_t *s)
{
  bgp_post (bgp_rx_evt, uword_to_pointer (session_handle (s), void *));
  return 0;
}

void
bgp_app_session_disconnect_callback (session_t *s)
{
  bgp_post (bgp_closed_evt, uword_to_pointer (session_handle (s), void *));
}

void
bgp_app_transport_closed_callback (session_t *s)
{
  bgp_post (bgp_closed_evt, uword_to_pointer (session_handle (s), void *));
}

/* TCP drained the tx fifo: send more of the backlog. */
static void
bgp_tx_evt (void *arg)
{
  bgp_session_t *session = bgp_session_by_handle ((session_handle_t) pointer_to_uword (arg));
  if (!session)
    return;
  /* The fifo notifies once, until this is reset */
  if (session->tx_fifo)
    svm_fifo_reset_has_deq_ntf (session->tx_fifo);
  bgp_session_tx_flush (session);
}

int
bgp_app_tx_callback (session_t *s)
{
  /* Armed by bgp_tx_enqueue when not everything fitted */
  bgp_post (bgp_tx_evt, uword_to_pointer (session_handle (s), void *));
  return 0;
}

int
bgp_app_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

int
bgp_app_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

void
bgp_app_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* Nothing to do: the BGP thread drops its handle mapping when it closes a
   * transport or handles the close event. */
}

void
bgp_app_half_open_cleanup_callback (session_t *s)
{
  /* Half-opens are not tracked; a late or failed connect is matched against
   * the session state in bgp_connected_evt. */
}
