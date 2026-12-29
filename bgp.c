/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

#include <bgp_evpn/bgp.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/ethernet/ethernet.h>
#include <vlib/threads.h>
#include <vnet/fib/fib_table.h>

/* Private to this file: the rest of the plugin has the accessors below. The
 * values are those of "not enabled", so that a read before bgp_init() never
 * takes BGP for enabled (an app_index of 0 is valid). */
static bgp_main_t bgp_main = {
  .msg_id_base = ~0,
  .app_index = ~0,
  .tcpc_app_index = ~0,
  .listener_handles = { SESSION_INVALID_HANDLE, SESSION_INVALID_HANDLE },
};

/* Never 0. Configuration (peers, lists, ...) is there from bgp_init() on; what
 * "bgp enable" creates (wrk, mheap, the RIB hashes, app_index) only after a
 * check with one of the functions below. */
bgp_main_t *
bgp_get_main (void)
{
  return &bgp_main;
}

/* 0 until bgp_init() is done */
bgp_main_t *
bgp_get_main_if_init (void)
{
  return bgp_main.is_init ? &bgp_main : 0;
}

/* 0 unless BGP is enabled, with all that "bgp enable" creates. For whatever
 * VPP calls: nodes, callbacks, RPCs that may run after "bgp disable". */
bgp_main_t *
bgp_get_main_if_enabled (void)
{
  bgp_main_t *bm = bgp_get_main_if_init ();

  return bm && bm->app_index != ~0 && bm->mheap && vec_len (bm->wrk) ? bm : 0;
}

/* Enter a main-thread BGP critical section.
 *
 * All BGP state is owned by the main thread (BGP_THREAD_INDEX); transport
 * callbacks on workers only post events to it. The barrier is therefore only
 * needed around work that touches state the workers read: FIB updates and
 * L2/VXLAN programming. Callers still take it around larger operations (CLI,
 * bgp-process), which is harmless.
 * Must be called only from the main thread; barrier sync/release nest as a
 * counted recursion, so it is safe if an outer barrier is already held. */
void
bgp_main_thread_lock (void)
{
  vlib_worker_thread_barrier_sync (vlib_get_main ());
}

void
bgp_main_thread_unlock (void)
{
  vlib_worker_thread_barrier_release (vlib_get_main ());
}

/* Make the dedicated BGP heap the active per-CPU heap and return the previous
 * one, which the caller must hand back to bgp_mem_pop_heap. If the heap has
 * not been created yet (BGP not enabled), this is a no-op so allocations fall
 * back to the global heap. */
clib_mem_heap_t *
bgp_mem_push_heap (void)
{
  bgp_main_t *bm = bgp_get_main ();

  if (!bm->mheap)
    return 0;

  return clib_mem_set_heap (bm->mheap);
}

void
bgp_mem_pop_heap (clib_mem_heap_t *old_heap)
{
  bgp_main_t *bm = bgp_get_main ();

  if (!bm->mheap)
    return;

  clib_mem_set_heap (old_heap);
}

u8 *
format_bgp_state (u8 *s, va_list *args)
{
  bgp_state_t state = va_arg (*args, bgp_state_t);

  switch (state)
    {
    case BGP_STATE_IDLE:
      return format (s, "Idle");
    case BGP_STATE_CONNECT:
      return format (s, "Connect");
    case BGP_STATE_ACTIVE:
      return format (s, "Active");
    case BGP_STATE_OPEN_SENT:
      return format (s, "OpenSent");
    case BGP_STATE_OPEN_CONFIRM:
      return format (s, "OpenConfirm");
    case BGP_STATE_ESTABLISHED:
      return format (s, "Established");
    default:
      return format (s, "Unknown");
    }
}

static session_cb_vft_t bgp_app_cb_vft = {
  .session_accept_callback = bgp_app_accept_callback,
  .session_disconnect_callback = bgp_app_session_disconnect_callback,
  .session_connected_callback = bgp_app_session_connected_callback,
  .session_reset_callback = bgp_app_session_disconnect_callback,
  .session_transport_closed_callback = bgp_app_transport_closed_callback,
  .session_cleanup_callback = bgp_app_cleanup_callback,
  .half_open_cleanup_callback = bgp_app_half_open_cleanup_callback,
  .add_segment_callback = bgp_app_add_segment_callback,
  .del_segment_callback = bgp_app_del_segment_callback,
  .builtin_app_rx_callback = bgp_app_rx_callback,
  .builtin_app_tx_callback = bgp_app_tx_callback,
};

static int
bgp_attach_to_vpp (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_app_attach_args_t _a, *a = &_a;
  u64 options[APP_OPTIONS_N_OPTIONS];

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->api_client_index = APP_INVALID_INDEX;
  a->name = format (0, "bgp");
  a->session_cb_vft = &bgp_app_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = 128 << 20;	/* 128MB - reasonable for BGP */
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 128 << 20; /* 128MB */
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = 64 << 10;	/* 64KB - BGP messages are small */
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = 64 << 10;	/* 64KB */
  a->options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;

  vlib_log_debug (bgp_get_main ()->log_class, "Attempting to attach to VPP session layer");

  if (vnet_application_attach (a))
    {
      vec_free (a->name);
      vlib_log_warn (bgp_get_main ()->log_class,
		     "Failed to attach BGP application to VPP session layer");
      return -1;
    }

  bm->app_index = a->app_index;
  vec_free (a->name);

  vlib_log_info (bgp_get_main ()->log_class, "Attached BGP to VPP (app_index=%u)", bm->app_index);

  return 0;
}

static int
bgp_listen_one (u8 is_ip4)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_listen_args_t _a, *a = &_a;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;

  clib_memset (a, 0, sizeof (*a));

  sep.transport_proto = TRANSPORT_PROTO_TCP;
  sep.port = clib_host_to_net_u16 (BGP_PORT);
  sep.is_ip4 = is_ip4; /* on any address */

  a->sep_ext = sep;
  a->app_index = bm->app_index;
  a->wrk_map_index =
    0; /* Always use worker 0 for listener - session layer will distribute connections */

  vlib_log_debug (bgp_get_main ()->log_class,
		  "Calling vnet_listen with app_index=%u, wrk_map_index=%u", bm->app_index,
		  a->wrk_map_index);

  u32 *indices;
  int rv = bgp_auth_endpoint (&a->sep_ext, 0 /* all peers */, &indices);
  if (!rv)
    {
      rv = vnet_listen (a);
      bgp_auth_done (&a->sep_ext, &indices);
    }
  if (rv)
    {
      vlib_log_warn (bgp_get_main ()->log_class, "Failed on vnet_listen with error code: %d", rv);
      return -1;
    }

  bm->listener_handles[!is_ip4] = a->handle;
  return 0;
}

static int
bgp_listen (vlib_main_t *vm)
{
  bgp_get_main ()->listener_handles[0] = bgp_get_main ()->listener_handles[1] =
    SESSION_INVALID_HANDLE;
  return bgp_listen_one (1) || bgp_listen_one (0) ? -1 : 0;
}

/* The TCP keys of the peers changed: the listener takes them when it is
 * created. Established sessions stay. Workers stopped. */
clib_error_t *
bgp_listen_update (void)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_unlisten_args_t _a, *a = &_a;

  for (int i = 0; i < ARRAY_LEN (bm->listener_handles); i++)
    if (bm->listener_handles[i] != SESSION_INVALID_HANDLE)
      {
	clib_memset (a, 0, sizeof (*a));
	a->handle = bm->listener_handles[i];
	a->app_index = bm->app_index;
	vnet_unlisten (a);
      }
  if (bgp_listen (vlib_get_main ()))
    return clib_error_return (0, "cannot listen with the new TCP keys: no peer "
				 "can connect to us (is the crypto engine "
				 "loaded?)");
  return 0;
}

/* The same, where there is nobody to return the error to */
void
bgp_listen_refresh (void)
{
  clib_error_t *err;

  if (!bgp_is_enabled ())
    return;
  bgp_main_thread_lock ();
  err = bgp_listen_update ();
  bgp_main_thread_unlock ();
  if (err)
    vlib_log_err (bgp_get_main ()->log_class, "%U", format_clib_error, err);
  clib_error_free (err);
}

clib_error_t *
bgp_enable (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  session_main_t *sm = &session_main;

  if (!bgp_get_main_if_init ())
    return clib_error_return (0, "the BGP plugin is not initialized");
  if (bm->app_index != ~0)
    return clib_error_return (0, "BGP is already enabled");

  /* Ensure session layer is enabled */
  if (!sm->is_enabled)
    {
      session_enable_disable_args_t args = {
	.is_en = 1,
	.rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
      };
      clib_error_t *err = vnet_session_enable_disable (vm, &args);
      if (err)
	{
	  clib_error_t *e =
	    clib_error_return (0, "Failed to enable session layer: %U", format_clib_error, err);
	  clib_error_free (err);
	  return e;
	}

      vlib_log_info (bgp_get_main ()->log_class, "Session layer enabled for BGP");
    }
  else
    {
      vlib_log_info (bgp_get_main ()->log_class, "Session layer already enabled");
    }

  /* VPP session handle -> bgp_session, BGP thread only. */
  hash_free (bm->session_by_handle);
  bm->session_by_handle = hash_create (0, sizeof (uword));

  /* Create the dedicated BGP heap that backs session and route allocations,
   * so their utilization can be reported via "show bgp memory". Must exist
   * before any session/RIB pool is allocated below. */
  bgp_rib6_key_t *networks = bgp_rib6_take_networks ();
  if (!bm->mheap)
    bm->mheap = clib_mem_create_heap (0, bm->heap_size ? bm->heap_size : BGP_MEM_HEAP_SIZE,
				      1 /* locked */, "bgp sessions and routes");
  bgp_rib6_put_networks (networks);
  if (!bm->mheap)
    return clib_error_return (0, "Failed to create BGP memory pool");

  /* BGP runs on all worker threads as async background app */
  /* Includes main thread (0) + all worker threads */
  vec_validate (bm->wrk, vlib_get_n_threads () - 1);

  /* Initialize per-worker event queues and session pools */
  bgp_worker_t *wrk;
  vec_foreach (wrk, bm->wrk)
    {
      u32 thread_index = wrk - bm->wrk;
      wrk->vpp_event_queue = session_main_get_vpp_event_queue (thread_index);

      /* The session pool, out of the BGP heap: only the BGP thread has
       * sessions (BGP_THREAD_INDEX), so only it has a pool. The pool
       * is fixed-size so it never reallocates; allocating it here is the only
       * heap operation for the pool backing store, and it is reclaimed when the
       * heap is destroyed in bgp_disable. */
      if (thread_index == BGP_THREAD_INDEX && !wrk->session_pool)
	{
	  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
	  pool_init_fixed (wrk->session_pool, BGP_MAX_PEERS);
	  bgp_mem_pop_heap (oldheap);
	}

      vlib_log_debug (bgp_get_main ()->log_class,
		      "Initialized event queue for worker %u (queue=%p)", thread_index,
		      wrk->vpp_event_queue);
    }

  /* Initialize RIB */
  bgp_rib_init (bm);
  bgp_evpn_rib_init ();

  /* Attach to VPP */
  if (bgp_attach_to_vpp (vm))
    {
      vlib_log_debug (bgp_get_main ()->log_class, "Failed to attach application to VPP");
      return clib_error_return (0, "Failed to attach to vpp");
    }

  vlib_log_info (bgp_get_main ()->log_class, "BGP attached to VPP (app_index=%u)", bm->app_index);

  /* Start listening - VPP automatically handles multi-worker with IS_BUILTIN flag */
  if (bgp_listen (vm))
    {
      clib_error_t *err = bgp_disable (vm); /* not half enabled */
      clib_error_free (err);
      return clib_error_return (0, "Failed to start listener");
    }

  /* Start the BGP process node (runs on main thread for timers and next-hop tracking) */
  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) "bgp-process");
  if (node)
    {
      vlib_node_set_state (vm, node->index, VLIB_NODE_STATE_POLLING);
      vlib_start_process (vm, node->runtime_index);
      vlib_log_info (bgp_get_main ()->log_class, "BGP process node started");
    }
  else
    {
      return clib_error_return (0, "BGP process node not found");
    }

  vlib_log_info (bgp_get_main ()->log_class, "BGP plugin enabled with multi-worker support");

  /* Receive on the MPLS labels of the VNIs configured so far */
  bgp_evpn_l2_resync_all ();

  return 0;
}

clib_error_t *
bgp_disable (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_app_detach_args_t _da, *da = &_da;

  if (bm->app_index == ~0)
    return clib_error_return (0, "BGP is not enabled, not disabling");

  /* Stop the BGP process node */
  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) "bgp-process");
  if (node)
    {
      vlib_node_set_state (vm, node->index, VLIB_NODE_STATE_DISABLED);
      vlib_log_info (bgp_get_main ()->log_class, "BGP process node stopped");

      /* Remove all BGP-installed routes from FIB */
      bgp_rib_clear_fib ();
    }

  /* Cleanup RIB */
  bgp_rib_cleanup (bm);

  /* EVPN: remove the tunnels and MACs BGP programmed, then the stored
   * routes. (Sessions are dropped by the detach below.) */
  bgp_evpn_l2_flush_all ();
  bgp_evpn_rib_reset ();

  /* Detach from VPP and tear down the per-worker pools with the workers
   * quiesced, so no worker-thread callback can be touching them. */
  da->app_index = bm->app_index;
  da->api_client_index = ~0;
  vnet_application_detach (da);

  bgp_main_thread_lock ();
  bgp_peer_pending_flush ();
  bgp_held_flush ();
  bm->app_index = ~0; /* queued transport events check this and drop out */
  hash_free (bm->session_by_handle);
  vec_free (bm->wrk);
  /* No sessions any more: this sends nothing */
  bgp_rib6_key_t *networks = bgp_rib6_take_networks ();
  bgp_main_thread_unlock ();

  /* Reclaim the BGP heap. This frees the backing store of the per-worker
   * session pools (and any session/route allocations still live in it) in one
   * shot, so they must no longer be referenced past this point. Done last, as
   * bgp_rib_cleanup above frees RIB allocations against this heap. */
  if (bm->mheap)
    {
      clib_mem_destroy_heap (bm->mheap);
      bm->mheap = 0;
    }
  bgp_rib6_put_networks (networks);

  vlib_log_info (bgp_get_main ()->log_class, "BGP plugin is disabled");

  return 0;
}

BGP_CLI (bgp_enable_command, "bgp enable", "bgp enable") { return bgp_enable (vm); }

BGP_CLI (bgp_disable_command, "bgp disable", "bgp disable") { return bgp_disable (vm); }

/**
 * @brief Validate peer configuration before adding
 * Checks IP address validity, reachability via FIB, and reserved addresses
 */
static clib_error_t *
bgp_validate_peer_config (ip46_address_t *remote_addr, u32 remote_as, ip46_address_t *local_addr,
			  u8 dynamic)
{
  if (local_addr && ip46_address_is_ip4 (local_addr) != ip46_address_is_ip4 (remote_addr))
    return clib_error_return (0, "the local address is not of the peer's "
				 "address family");
  if (!ip46_address_is_ip4 (remote_addr))
    {
      ip6_address_t *a6[] = { &remote_addr->ip6, local_addr ? &local_addr->ip6 : 0 };
      for (int i = 0; i < ARRAY_LEN (a6) && a6[i]; i++)
	{
	  if (ip6_address_is_link_local_unicast (a6[i]))
	    return clib_error_return (0, "link-local addresses are not supported");
	  if (ip6_address_is_multicast (a6[i]) || bgp_addr_is_mapped (a6[i]))
	    return clib_error_return (0, "not a unicast address");
	}
    }
  /* Check remote address is not zero */
  else if (remote_addr->ip4.as_u32 == 0)
    return clib_error_return (0, "remote address cannot be 0.0.0.0");

  /* Check remote address is not broadcast */
  else if (remote_addr->ip4.as_u32 == 0xFFFFFFFF)
    return clib_error_return (0, "remote address cannot be 255.255.255.255");

  /* Check remote address is not loopback (127.0.0.0/8) */
  else if (remote_addr->ip4.as_u8[0] == 127)
    return clib_error_return (0, "remote address cannot be loopback (127.0.0.0/8)");

  /* Check remote address is not multicast (224.0.0.0/4) */
  else if ((remote_addr->ip4.as_u8[0] & 0xF0) == 0xE0)
    return clib_error_return (0, "remote address cannot be multicast (224.0.0.0/4)");

  /* Check AS number is valid (0 is reserved, 23456 is AS_TRANS) */
  if (remote_as == 0)
    return clib_error_return (0, "remote AS cannot be 0");

  if (remote_as > 4294967295)
    return clib_error_return (0, "remote AS exceeds maximum value");

  /* Is there a route to the peer in the main table, and is it resolved? Not an
   * error: a control plane may provision the peer before the
   * underlay route exists, and the session keeps retrying until it does. */
  if (!dynamic && bgp_addr_egress (remote_addr) == ~0)
    vlib_log_warn (bgp_get_main ()->log_class,
		   "peer %U: no resolved route in the FIB yet; the session "
		   "connects once there is one",
		   format_bgp_addr, remote_addr);

  /* Validate local address if specified */
  if (local_addr && ip46_address_is_ip4 (local_addr))
    {
      /* Check local address is not multicast or broadcast */
      if ((local_addr->ip4.as_u8[0] & 0xF0) == 0xE0)
	return clib_error_return (0, "local address cannot be multicast");

      if (local_addr->ip4.as_u32 == 0xFFFFFFFF)
	return clib_error_return (0, "local address cannot be broadcast");
    }

  return 0;
}

/* ---- control-plane operations: peers ---------------------------------- */

void
bgp_ctl_peer_defaults (bgp_ctl_peer_t *a)
{
  clib_memset (a, 0, sizeof (*a));
  a->sw_if_index = ~0;
  a->hold_time = BGP_HOLD_TIME_DEFAULT;
  a->connect_retry = BGP_CONNECT_RETRY_TIME_DEFAULT;
  a->mode = BGP_CONN_MODE_ACTIVE;
  a->local_pref = BGP_DEFAULT_LOCAL_PREF;
  a->enforce_first_as = 1;
  a->update_source.sw_if_index = ~0;
  a->afi_ipv4_unicast = 1;
  a->afi_l2vpn_evpn = 1;
}

/* An interface can have addresses of both families; an address must be of the
 * session's, as it is the source of the connection. */
static clib_error_t *
bgp_source_check (ip46_address_t *remote, bgp_source_t *src)
{
  if (ip46_address_is_zero (&src->addr))
    return 0;
  if (ip46_address_is_ip4 (&src->addr) != ip46_address_is_ip4 (remote))
    return clib_error_return (0, "the update-source address is not of the "
				 "peer's address family (an interface can have "
				 "both)");
  return 0;
}

/* The peer that these options make */
void
bgp_peer_config_from (bgp_peer_config_t *peer, bgp_ctl_peer_t *a)
{
  clib_memset (peer, 0, sizeof (*peer)); /* counters start at zero */
  peer->remote_addr = a->remote;
  peer->local_addr = a->local;
  peer->remote_as = a->remote_as;
  peer->local_as = a->local_as; /* 0: the global AS, also after a change */
  peer->hold_time = a->hold_time;
  peer->keepalive_time =
    a->hold_time == BGP_HOLD_TIME_DEFAULT ? BGP_KEEPALIVE_TIME_DEFAULT : a->hold_time / 3;
  peer->connect_retry_time = a->connect_retry;
  peer->sw_if_index = a->sw_if_index;
  peer->connection_mode = a->mode;
  peer->addpath_evpn = a->add_path & 3;
  peer->bfd_interval_ms = 300;
  peer->gr_restart_time = BGP_GR_RESTART_TIME_DEFAULT;
  peer->gr_stale_time = BGP_GR_STALE_TIME_DEFAULT;
  peer->bfd_multiplier = 3;
  peer->max_routes = a->max_routes;
  peer->max_routes_warning_only = a->max_routes_warning_only;
  peer->soft_reconfig_inbound = a->soft_reconfig;
  peer->local_pref = a->local_pref;
  peer->next_hop_self = a->next_hop_self ? 1 : 0;
  peer->enforce_first_as = a->enforce_first_as ? 1 : 0;
  peer->allowas_in = a->allowas_in;
  peer->update_source = a->update_source;
  peer->afi_ipv4_unicast = a->afi_ipv4_unicast ? 1 : 0;
  peer->afi_l2vpn_evpn = a->afi_l2vpn_evpn ? 1 : 0;
  peer->afi_ipv6_unicast = !ip46_address_is_ip4 (&a->remote);
  peer->dynamic = a->dynamic;
}

clib_error_t *
bgp_ctl_peer_add (bgp_ctl_peer_t *a)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;
  clib_error_t *err;

  if (bgp_peer_lookup (&a->remote))
    return clib_error_return (0, "peer %U already exists", format_bgp_addr, &a->remote);
  if (vec_len (bm->peers) >= BGP_MAX_PEERS && !a->probe)
    return clib_error_return (0, "at most %u peers", BGP_MAX_PEERS);
  if (a->hold_time > 65535 || (a->hold_time != 0 && a->hold_time < 3))
    return clib_error_return (0, "hold-time must be 0 or 3-65535");
  if (a->connect_retry == 0 || a->connect_retry > 65535)
    return clib_error_return (0, "connect-retry must be 1-65535");
  if ((err = bgp_check_sw_if_index (a->sw_if_index)) ||
      (err = bgp_check_sw_if_index (a->update_source.sw_if_index)))
    return err;
  if (a->mode > BGP_CONN_MODE_PASSIVE)
    return clib_error_return (0, "mode must be active or passive");
  if (a->allowas_in > BGP_ALLOWAS_IN_MAX)
    return clib_error_return (0, "allowas-in must be 0-%u", BGP_ALLOWAS_IN_MAX);
  /* IPv6 unicast is on from the start with an IPv6 peer */
  if (!a->afi_ipv4_unicast && !a->afi_l2vpn_evpn && ip46_address_is_ip4 (&a->remote))
    return clib_error_return (0, "at least one address family (ipv4-unicast, "
				 "l2vpn-evpn) is required");
  if ((err = bgp_validate_peer_config (&a->remote, a->remote_as,
				       ip46_address_is_zero (&a->local) ? NULL : &a->local,
				       a->dynamic)) ||
      (err = bgp_source_check (&a->remote, &a->update_source)))
    return err;

  bgp_main_thread_lock ();
  vec_add2 (bm->peers, peer, 1);
  bgp_peer_config_from (peer, a);
  /* No longer an address that has the keys of a listen range */
  if (!peer->dynamic && bgp_auth_range_has_keys (&a->remote))
    bgp_listen_refresh ();
  bgp_main_thread_unlock ();

  return a->enable ? bgp_ctl_peer_enable (&a->remote, 1) : 0;
}

clib_error_t *
bgp_ctl_peer_delete (ip46_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  BGP_GET_PEER (peer, addr);

  bgp_main_thread_lock ();
  /* Tear the session down first, with Cease/Peer De-configured. */
  peer->enabled = 0;
  bgp_session_t *session = bgp_session_find_by_peer (addr);
  if (session)
    {
      bgp_session_stop (session, BGP_ERR_CEASE, BGP_ERR_CEASE_PEER_DECONFIGURED, BGP_RETRY_NONE);
      bgp_session_free (session);
    }
  bgp_peer_stats_remove (peer);
  for (int i = 0; i < 2 * 2 * ARRAY_LEN (peer->filters[0][0]); i++)
    vec_free (peer->filters[i / 8][i / 4 % 2][i % 4]);
  vec_free (peer->shutdown_tx);
  vec_free (peer->shutdown_rx);
  if (peer->gtsm_hops)
    {
      clib_error_t *e = bgp_gtsm_set (peer, 0); /* the barrier nests */
      if (e)
	vlib_log_warn (bm->log_class, "peer %U: GTSM off: %U", format_bgp_addr, addr,
		       format_clib_error, e);
      clib_error_free (e);
    }
  u8 had_keys = !peer->dynamic && (vec_len (peer->tcp_keys) != 0 || bgp_auth_range_has_keys (addr));
  bgp_auth_peer_free (peer);
  vec_delete (bm->peers, 1, peer - bm->peers);
  if (had_keys)
    bgp_listen_refresh ();
  bgp_main_thread_unlock ();
  return 0;
}

/* enable: start the session (active peers connect now, with a fresh
 * backoff); disable: Cease/Administrative Shutdown and no reconnect. */
clib_error_t *
bgp_ctl_peer_enable (ip46_address_t *addr, u8 enable)
{
  BGP_GET_PEER (peer, addr);
  clib_error_t *err = 0;
  if (enable && !bgp_is_enabled () && peer->connection_mode == BGP_CONN_MODE_ACTIVE)
    return clib_error_return (0, "BGP is not enabled (bgp enable)");

  bgp_main_thread_lock ();
  if (enable)
    {
      peer->enabled = 1;
      peer->idle_hold_time = 0;
      if (peer->connection_mode == BGP_CONN_MODE_ACTIVE &&
	  bgp_session_connect (vlib_get_main (), peer) < 0)
	err = clib_error_return (0,
				 "failed to start the connection to %U "
				 "(retrying)",
				 format_bgp_addr, addr);
    }
  else
    {
      peer->enabled = 0;
      bgp_session_t *session = bgp_session_find_by_peer (addr);
      if (session)
	{
	  bgp_session_stop (session, BGP_ERR_CEASE, BGP_ERR_CEASE_ADMIN_SHUTDOWN, BGP_RETRY_NONE);
	  bgp_session_free (session);
	}
    }
  bgp_main_thread_unlock ();
  return err;
}

clib_error_t *
bgp_ctl_peer_set_mode (ip46_address_t *addr, u8 mode)
{
  BGP_GET_PEER (peer, addr);
  if (mode > BGP_CONN_MODE_PASSIVE)
    return clib_error_return (0, "mode must be active or passive");
  peer->connection_mode = mode;
  return 0;
}

/* Applies when the session next comes up. */
clib_error_t *
bgp_ctl_peer_set_add_path (ip46_address_t *addr, u8 flags)
{
  BGP_GET_PEER (peer, addr);
  if (flags > (BGP_ADDPATH_RECEIVE | BGP_ADDPATH_SEND))
    return clib_error_return (0, "add-path flags: 0 none, 1 receive, 2 send, 3 both");
  peer->addpath_evpn = flags;
  return 0;
}

/* ADD-PATH for IPv4 unicast; applies when the session next comes up. */
clib_error_t *
bgp_ctl_peer_set_add_path_ipv4 (ip46_address_t *addr, u8 flags)
{
  BGP_GET_PEER (peer, addr);
  if (flags > (BGP_ADDPATH_RECEIVE | BGP_ADDPATH_SEND))
    return clib_error_return (0, "add-path flags: 0 none, 1 receive, 2 send, 3 both");
  peer->addpath_ipv4 = flags;
  return 0;
}

BGP_CLI (bgp_peer_default_originate_command, "bgp peer default-originate",
	 "bgp peer default-originate <addr> [ipv4-unicast|ipv6-unicast] [off]")
{
  ip46_address_t addr = { 0 };
  u8 on = 1, ip6 = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "ipv4-unicast"))
	ip6 = 0;
      else if (unformat (input, "ipv6-unicast"))
	ip6 = 1;
      else if (unformat (input, "off") || unformat (input, "del"))
	on = 0;
      else if (unformat (input, "on"))
	on = 1;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr))
    return clib_error_return (0, "remote address required");
  return bgp_ctl_peer_default_originate (&addr, ip6, on);
}

/* ADD-PATH for IPv6 unicast; applies when the session next comes up. */
clib_error_t *
bgp_ctl_peer_set_add_path_ipv6 (ip46_address_t *addr, u8 flags)
{
  BGP_GET_PEER (peer, addr);
  if (flags > (BGP_ADDPATH_RECEIVE | BGP_ADDPATH_SEND))
    return clib_error_return (0, "add-path flags: 0 none, 1 receive, 2 send, 3 both");
  peer->addpath_ipv6 = flags;
  return 0;
}

clib_error_t *
bgp_ctl_peer_set_soft_reconfig (ip46_address_t *addr, u8 enable)
{
  BGP_GET_PEER (peer, addr);
  peer->soft_reconfig_inbound = enable ? 1 : 0;
  return 0;
}

/* Change iBGP / eBGP settings. Inbound checks (enforce-first-as,
 * allowas-in) and the LOCAL_PREF given to eBGP routes apply to UPDATEs
 * received from now on; run "clear bgp soft <addr> inbound" (ROUTE-REFRESH)
 * to re-check routes already stored. What we send (local-pref,
 * next-hop-self) changes at once:
	the routes are sent again. Address families apply from the next OPEN. */
clib_error_t *
bgp_ctl_peer_set_options (ip46_address_t *addr, bgp_ctl_peer_opts_t *o)
{
  BGP_GET_PEER (peer, addr);
  bgp_session_t *session;
  clib_error_t *err;
  u8 resend;
  if (o->set_allowas_in && o->allowas_in > BGP_ALLOWAS_IN_MAX)
    return clib_error_return (0, "allowas-in must be 0-%u", BGP_ALLOWAS_IN_MAX);
  if (!(o->set_afi_ipv4_unicast ? o->afi_ipv4_unicast : peer->afi_ipv4_unicast) &&
      !(o->set_afi_l2vpn_evpn ? o->afi_l2vpn_evpn : peer->afi_l2vpn_evpn) &&
      !(o->set_afi_ipv6_unicast ? o->afi_ipv6_unicast : peer->afi_ipv6_unicast))
    return clib_error_return (0, "at least one address family (ipv4-unicast, "
				 "l2vpn-evpn, ipv6-unicast) is required");
  if (o->set_update_source && (err = bgp_source_check (addr, &o->update_source)))
    return err;

  bgp_main_thread_lock ();
  resend = (o->set_local_pref && o->local_pref != peer->local_pref) ||
	   (o->set_next_hop_self && !o->next_hop_self != !peer->next_hop_self);
  if (o->set_local_pref)
    peer->local_pref = o->local_pref;
  if (o->set_next_hop_self)
    peer->next_hop_self = o->next_hop_self ? 1 : 0;
  if (o->set_enforce_first_as)
    peer->enforce_first_as = o->enforce_first_as ? 1 : 0;
  if (o->set_allowas_in)
    peer->allowas_in = o->allowas_in;
  if (o->set_update_source)
    peer->update_source = o->update_source; /* the source: from the next connect */
  /* Address families are capabilities: they apply from the next OPEN
   * ("clear bgp session <ip>" to renegotiate now). */
  if (o->set_afi_ipv4_unicast)
    peer->afi_ipv4_unicast = o->afi_ipv4_unicast ? 1 : 0;
  if (o->set_afi_l2vpn_evpn)
    peer->afi_l2vpn_evpn = o->afi_l2vpn_evpn ? 1 : 0;
  if (o->set_afi_ipv6_unicast)
    peer->afi_ipv6_unicast = o->afi_ipv6_unicast ? 1 : 0;
  if ((session = bgp_session_find_by_peer (addr)))
    {
      session->local_pref = peer->local_pref;
      session->next_hop_self = peer->next_hop_self;
      session->enforce_first_as = peer->enforce_first_as;
      session->allowas_in = peer->allowas_in;
      session->update_source = peer->update_source;
      if (o->set_update_source)
	bgp_session_refresh_source (session); /* our next hop: at once */
      if (resend && session->state == BGP_STATE_ESTABLISHED)
	{
	  err = bgp_ctl_peer_soft_out (addr);
	  clib_error_free (err);
	}
    }
  bgp_main_thread_unlock ();
  return 0;
}

/* [local-pref <n>] [next-hop-self [on|off]] [enforce-first-as on|off]
 * [allowas-in <0-10>] [update-source <address>|<interface>|none], shared by
 * "bgp peer add", "bgp peer set" and "bgp peer <option>". */
static int
bgp_unformat_peer_opt (unformat_input_t *input, bgp_ctl_peer_opts_t *o)
{
  ip46_address_t a;
  u32 v;
  if (unformat (input, "ipv4-unicast off"))
    o->afi_ipv4_unicast = 0, o->set_afi_ipv4_unicast = 1;
  else if (unformat (input, "ipv4-unicast on"))
    o->afi_ipv4_unicast = 1, o->set_afi_ipv4_unicast = 1;
  else if (unformat (input, "l2vpn-evpn off"))
    o->afi_l2vpn_evpn = 0, o->set_afi_l2vpn_evpn = 1;
  else if (unformat (input, "l2vpn-evpn on"))
    o->afi_l2vpn_evpn = 1, o->set_afi_l2vpn_evpn = 1;
  else if (unformat (input, "update-source none"))
    o->update_source = (bgp_source_t) { .sw_if_index = ~0 }, o->set_update_source = 1;
  else if (unformat (input, "update-source %U", unformat_bgp_addr, &a))
    o->update_source = (bgp_source_t) { .sw_if_index = ~0, .addr = a }, o->set_update_source = 1;
  else if (unformat (input, "update-source %U", unformat_vnet_sw_interface, vnet_get_main (), &v))
    o->update_source = (bgp_source_t) { .sw_if_index = v }, o->set_update_source = 1;
  else if (unformat (input, "local-pref %u", &v))
    o->local_pref = v, o->set_local_pref = 1;
  else if (unformat (input, "next-hop-self off"))
    o->next_hop_self = 0, o->set_next_hop_self = 1;
  else if (unformat (input, "next-hop-self on") || unformat (input, "next-hop-self"))
    o->next_hop_self = 1, o->set_next_hop_self = 1;
  else if (unformat (input, "enforce-first-as off"))
    o->enforce_first_as = 0, o->set_enforce_first_as = 1;
  else if (unformat (input, "enforce-first-as on"))
    o->enforce_first_as = 1, o->set_enforce_first_as = 1;
  else if (unformat (input, "allowas-in %u", &v))
    o->allowas_in = v > 255 ? 255 : v, o->set_allowas_in = 1;
  else
    return 0;
  return 1;
}

BGP_CLI (bgp_peer_set_command, "bgp peer set",
	 "bgp peer set <addr> [local-pref <n>] [next-hop-self [on|off]] "
	 "[enforce-first-as on|off] [allowas-in <0-10>] "
	 "[update-source <address>|<interface>|none] [ipv4-unicast on|off] "
	 "[l2vpn-evpn on|off]")
{
  ip46_address_t addr = { 0 };
  bgp_ctl_peer_opts_t o = { 0 };

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    if (!bgp_unformat_peer_opt (input, &o))
      return bgp_cli_unknown (input);
  if (!(o.set_local_pref | o.set_next_hop_self | o.set_enforce_first_as | o.set_allowas_in |
	o.set_update_source | o.set_afi_ipv4_unicast | o.set_afi_l2vpn_evpn))
    return clib_error_return (0, "nothing to set");
  return bgp_ctl_peer_set_options (&addr, &o);
}

/* "bgp peer <option> <addr> <value>": one option of "bgp peer set" */
static clib_error_t *
bgp_peer_opt_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  ip46_address_t addr = { 0 };
  bgp_ctl_peer_opts_t o = { 0 };
  unformat_input_t in;
  u8 *value = 0;
  clib_error_t *err = 0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  if (!unformat (input, "%U", unformat_line, &value))
    value = 0;
  unformat_init_vector (&in, format (0, "%s %v", cmd->path + sizeof ("bgp peer ") - 1, value));
  if (!bgp_unformat_peer_opt (&in, &o) || unformat_check_input (&in) != UNFORMAT_END_OF_INPUT)
    err = bgp_cli_unknown (&in);
  unformat_free (&in);
  vec_free (value);
  return err ? err : bgp_ctl_peer_set_options (&addr, &o);
}

#define BGP_PEER_OPT_CLI(name, opt, values)                                                        \
  VLIB_CLI_COMMAND (name, static) = {                                                              \
    .path = "bgp peer " opt,                                                                       \
    .short_help = "bgp peer " opt " <addr> " values,                                               \
    .function = bgp_peer_opt_command_fn,                                                           \
  }

BGP_PEER_OPT_CLI (bgp_peer_local_pref_command, "local-pref", "<n>");
BGP_PEER_OPT_CLI (bgp_peer_next_hop_self_command, "next-hop-self", "[on|off]");
BGP_PEER_OPT_CLI (bgp_peer_first_as_command, "enforce-first-as", "on|off");
BGP_PEER_OPT_CLI (bgp_peer_allowas_in_command, "allowas-in", "<0-10>");
BGP_PEER_OPT_CLI (bgp_peer_update_source_command, "update-source", "<address>|<interface>|none");
BGP_PEER_OPT_CLI (bgp_peer_ipv4_unicast_command, "ipv4-unicast", "on|off");
BGP_PEER_OPT_CLI (bgp_peer_l2vpn_evpn_command, "l2vpn-evpn", "on|off");

/* Cease/Administrative Reset, routes removed, reconnect after 5 s. NULL:
 * every session that is not Idle. */
clib_error_t *
bgp_ctl_peer_clear (ip46_address_t *addr)
{
  bgp_session_t *session;
  u8 found = 0;

  if (!bgp_is_enabled ())
    return clib_error_return (0, "BGP is not enabled");

  bgp_main_thread_lock ();
  bgp_foreach_session (session)
  {
    if (addr ? !bgp_addr_eq (&session->remote_addr, addr) : session->state == BGP_STATE_IDLE)
      continue;
    bgp_session_stop (session, BGP_ERR_CEASE, BGP_ERR_CEASE_ADMIN_RESET, BGP_RETRY_CLEAR);
    found = 1;
  }
  bgp_main_thread_unlock ();

  if (addr && !found)
    return clib_error_return (0, "session to peer %U not found", format_bgp_addr, addr);
  return 0;
}

clib_error_t *
bgp_ctl_peer_route_refresh (ip46_address_t *addr, u16 afi, u8 safi)
{
  bgp_session_t *session;
  clib_error_t *err = 0;

  bgp_main_thread_lock ();
  session = bgp_session_find_by_peer (addr);
  if (!session || session->state != BGP_STATE_ESTABLISHED)
    err = clib_error_return (0, "peer not found or not established");
  else if (bgp_send_route_refresh (session, afi, safi) < 0)
    err = clib_error_return (0, "peer %U did not advertise route refresh", format_bgp_addr, addr);
  bgp_main_thread_unlock ();
  return err;
}

clib_error_t *
bgp_ctl_set_local_as (u32 as)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;

  if (as == 0)
    return clib_error_return (0, "AS number required");
  if (as == bm->local_as)
    return 0;
  bm->local_as = as;
  if (!bgp_is_enabled ())
    return 0;
  /* A session runs with the AS of its OPEN: the peers that use the global
   * AS start again with the new one (Cease/Other Configuration Change). */
  bgp_main_thread_lock ();
  bgp_foreach_session (s)
  {
    bgp_peer_config_t *p = bgp_peer_lookup (&s->remote_addr);
    if (s->state != BGP_STATE_IDLE && p && !p->local_as)
      bgp_session_stop (s, BGP_ERR_CEASE, BGP_ERR_CEASE_CONFIG_CHANGE, BGP_RETRY_CLEAR);
  }
  bgp_main_thread_unlock ();
  return 0;
}

/* Router-id change: VNIs without an originator use it as the tunnel source,
 * and our ES routes carry it. */
clib_error_t *
bgp_ctl_set_router_id (ip4_address_t *router_id)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 changed = bm->router_id != router_id->as_u32;

  if (!router_id->as_u32)
    return clib_error_return (0, "invalid router-id");
  bm->router_id = router_id->as_u32;
  if (changed)
    {
      bgp_evpn_l2_resync_all ();
      bgp_main_thread_lock ();
      bgp_evpn_es_refresh_local_routes ();
      bgp_main_thread_unlock ();
    }
  return 0;
}

/* IPv4 unicast announcement (is_add) or withdrawal, sent to every
 * established peer at once and kept for new sessions. */
clib_error_t *
bgp_ctl_ipv4_prefix (u8 is_add, ip4_address_t *prefix, u8 len, ip4_address_t *next_hop,
		     u32 table_id)
{
  bgp_prefix_t *found;
  bgp_session_t *session;
  ip4_address_t pfx = *prefix;

  if (len > 32)
    return clib_error_return (0, "prefix length must be 0-32");
  pfx.as_u32 &= len ? clib_host_to_net_u32 (~0u << (32 - len)) : 0;

  bgp_main_thread_lock ();
  found = bgp_prefix_pool_find (&pfx, len);

  if (!is_add)
    {
      if (!found || found->redist)
	{
	  bgp_main_thread_unlock ();
	  return clib_error_return (0, found ? "a redistributed route: turn "
					       "redistribution off" :
					       "prefix not announced");
	}
      bgp_foreach_session (session) if (session->state == BGP_STATE_ESTABLISHED)
	bgp_send_update_withdraw (session, &pfx, len);
      bgp_prefix_pool_del (found);
      bgp_rib_readvertise (&pfx, len);
      bgp_main_thread_unlock ();
      return 0;
    }

  if (table_id && !bgp_ipv4_table_find (table_id))
    {
      bgp_main_thread_unlock ();
      return clib_error_return (0,
				"table %u is not configured (bgp ipv4-unicast "
				"table)",
				table_id);
    }
  if (found && !found->redist && found->table_id != table_id)
    {
      /* One NLRI per prefix: IPv4 unicast has no route distinguisher */
      u32 other = found->table_id;
      bgp_main_thread_unlock ();
      return clib_error_return (0, "%U/%u is already announced from table %u", format_ip4_address,
				&pfx, len, other);
    }
  if (!found)
    found = bgp_prefix_pool_add (&pfx, len);
  clib_memset (found, 0, sizeof (*found));
  found->prefix = pfx;
  found->prefix_len = len;
  found->next_hop = next_hop ? *next_hop : (ip4_address_t) { 0 };
  found->local_pref = 100;
  found->origin = 0; /* IGP */
  found->table_id = table_id;
  bgp_foreach_session (session) if (session->state == BGP_STATE_ESTABLISHED)
    bgp_send_update_announce (session, found);
  bgp_rib_readvertise (&pfx, len);
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_config_add_peer_command, "bgp peer add",
	 "bgp peer add remote <addr> remote-as <asn> [local <addr>] "
	 "[local-as <asn>] [interface <name>] [mode <active|passive>] "
	 "[hold-time <0|3-65535>] [connect-retry <sec>] [local-pref <n>] "
	 "[next-hop-self] [enforce-first-as on|off] [allowas-in <0-10>] "
	 "[update-source <address>|<interface>] [ipv4-unicast on|off] "
	 "[l2vpn-evpn on|off]")
{
  bgp_ctl_peer_t a;
  clib_error_t *err;

  if ((err = bgp_peer_add_unformat (input, &a)) || (err = bgp_ctl_peer_add (&a)))
    return err;
  /* Added disabled: 'bgp peer connect' or 'bgp peer enable' starts it. */
  vlib_cli_output (vm, "Added BGP peer %U AS %u (mode: %U)", format_bgp_addr, &a.remote,
		   a.remote_as, format_bgp_conn_mode, a.mode);
  return 0;
}

/* The options of "bgp peer add" (also a peer group's, bgp_peer_group.c) */
clib_error_t *
bgp_peer_add_unformat (unformat_input_t *input, bgp_ctl_peer_t *ap)
{
  bgp_ctl_peer_t a;
  bgp_ctl_peer_opts_t o = { 0 };

  bgp_ctl_peer_defaults (&a);
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (bgp_unformat_peer_opt (input, &o))
	;
      else if (unformat (input, "remote %U", unformat_bgp_addr, &a.remote))
	;
      else if (unformat (input, "local %U", unformat_bgp_addr, &a.local))
	;
      else if (unformat (input, "remote-as %u", &a.remote_as))
	;
      else if (unformat (input, "local-as %u", &a.local_as))
	;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface, vnet_get_main (),
			 &a.sw_if_index))
	;
      else if (unformat (input, "mode active"))
	a.mode = BGP_CONN_MODE_ACTIVE;
      else if (unformat (input, "mode passive"))
	a.mode = BGP_CONN_MODE_PASSIVE;
      else if (unformat (input, "hold-time %u", &a.hold_time))
	;
      else if (unformat (input, "connect-retry %u", &a.connect_retry))
	;
      else
	return bgp_cli_unknown (input);
    }

  if (ip46_address_is_zero (&a.remote))
    return clib_error_return (0, "remote address required");
  if (a.remote_as == 0)
    return clib_error_return (0, "remote AS required");
  if (o.set_local_pref)
    a.local_pref = o.local_pref;
  if (o.set_next_hop_self)
    a.next_hop_self = o.next_hop_self;
  if (o.set_enforce_first_as)
    a.enforce_first_as = o.enforce_first_as;
  if (o.set_allowas_in)
    a.allowas_in = o.allowas_in;
  if (o.set_update_source)
    a.update_source = o.update_source;
  if (o.set_afi_ipv4_unicast)
    a.afi_ipv4_unicast = o.afi_ipv4_unicast;
  if (o.set_afi_l2vpn_evpn)
    a.afi_l2vpn_evpn = o.afi_l2vpn_evpn;
  *ap = a;
  return 0;
}

BGP_CLI (bgp_peer_connect_command, "bgp peer connect", "bgp peer connect <addr>")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  if ((err = bgp_ctl_peer_enable (&addr, 1)))
    return err;
  vlib_cli_output (vm, "Connecting to BGP peer %U", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_peer_delete_command, "bgp peer delete", "bgp peer delete <addr>")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  if ((err = bgp_ctl_peer_delete (&addr)))
    return err;
  vlib_cli_output (vm, "Deleted BGP peer %U", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_peer_mode_command, "bgp peer mode", "bgp peer mode <addr> <active|passive>")
{
  ip46_address_t addr = { 0 };
  u8 mode = BGP_CONN_MODE_ACTIVE;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "active"))
	mode = BGP_CONN_MODE_ACTIVE;
      else if (unformat (input, "passive"))
	mode = BGP_CONN_MODE_PASSIVE;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr))
    return clib_error_return (0, "remote address required");
  return bgp_ctl_peer_set_mode (&addr, mode);
}

/* "message <text>" (RFC 9003 shutdown communication): the rest of the line,
 * without surrounding quotes, at most 255 octets. Kept in
 * bgp_get_main ()->shutdown_msg for the NOTIFICATION the caller sends. */
static void
bgp_cli_shutdown_msg (unformat_input_t *input)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 *line = 0;

  vec_free (bm->shutdown_msg);
  if (!unformat (input, "message %U", unformat_line, &line))
    return;
  if (vec_len (line) >= 2 && line[0] == '"' && vec_end (line)[-1] == '"')
    {
      vec_delete (line, 1, 0);
      vec_dec_len (line, 1);
    }
  if (vec_len (line) > 255)
    vec_set_len (line, 255);
  bm->shutdown_msg = line;
}

BGP_CLI (bgp_peer_enable_command, "bgp peer enable", "bgp peer enable <addr>")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  if ((err = bgp_ctl_peer_enable (&addr, 1)))
    return err;
  vlib_cli_output (vm, "BGP peer %U enabled", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_peer_disable_command, "bgp peer disable",
	 "bgp peer disable <addr> [message <text>]  (RFC 9003)")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  bgp_cli_shutdown_msg (input);
  err = bgp_ctl_peer_enable (&addr, 0);
  vec_free (bgp_get_main ()->shutdown_msg);
  if (err)
    return err;
  vlib_cli_output (vm, "BGP peer %U disabled", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_config_local_as_command, "bgp local-as", "bgp local-as <asn>")
{
  u32 local_as = 0;

  if (!unformat (input, "%u", &local_as))
    return clib_error_return (0, "AS number required");
  return bgp_ctl_set_local_as (local_as);
}

BGP_CLI (bgp_config_router_id_command, "bgp router-id", "bgp router-id <address>")
{
  ip4_address_t router_id;

  if (!unformat (input, "%U", unformat_ip4_address, &router_id))
    return clib_error_return (0, "invalid router-id");
  return bgp_ctl_set_router_id (&router_id);
}

BGP_CLI (bgp_peer_redistribute_command, "bgp peer redistribute",
	 "bgp peer redistribute <addr> [connected] [static] [no]")
{
  ip46_address_t addr = { 0 };
  u8 flags = 0, no = 0;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "connected"))
	flags |= BGP_REDISTRIBUTE_CONNECTED;
      else if (unformat (input, "static"))
	flags |= BGP_REDISTRIBUTE_STATIC;
      else if (unformat (input, "no"))
	no = 1;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr))
    return clib_error_return (0, "remote address required");
  if (!flags)
    return clib_error_return (0, "must specify 'connected' or 'static'");
  if ((err = bgp_ctl_peer_redistribute (&addr, no ? 0 : flags, no ? flags : 0)))
    return err;
  vlib_cli_output (vm, "%s redistribution for peer %U", no ? "Disabled" : "Enabled",
		   format_bgp_addr, &addr);
  return 0;
}

/* bgp peer add-path <addr> <family> {receive | send | both | disable}
 *
 * ADD-PATH (RFC 7911). Takes effect when the session next comes up ("clear bgp
 * session <addr>" to apply now). */
BGP_CLI (bgp_peer_add_path_command, "bgp peer add-path",
	 "bgp peer add-path <addr> l2vpn-evpn|ipv4-unicast "
	 "{receive|send|both|disable}")
{
  ip46_address_t addr = { 0 };
  u8 flags = 0xFF, evpn = 0, ipv4 = 0, ipv6 = 0;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "l2vpn-evpn"))
	evpn = 1;
      else if (unformat (input, "ipv4-unicast"))
	ipv4 = 1;
      else if (unformat (input, "ipv6-unicast"))
	ipv6 = 1;
      else if (unformat (input, "receive"))
	flags = BGP_ADDPATH_RECEIVE;
      else if (unformat (input, "send"))
	flags = BGP_ADDPATH_SEND;
      else if (unformat (input, "both"))
	flags = BGP_ADDPATH_RECEIVE | BGP_ADDPATH_SEND;
      else if (unformat (input, "disable"))
	flags = 0;
      else
	return bgp_cli_unknown (input);
    }

  if (ip46_address_is_zero (&addr) || evpn + ipv4 + ipv6 != 1 || flags == 0xFF)
    return clib_error_return (0, "usage: bgp peer add-path <addr> "
				 "l2vpn-evpn|ipv4-unicast|ipv6-unicast "
				 "{receive|send|both|disable}");
  if ((err = ipv4 ? bgp_ctl_peer_set_add_path_ipv4 (&addr, flags) :
	     ipv6 ? bgp_ctl_peer_set_add_path_ipv6 (&addr, flags) :
		    bgp_ctl_peer_set_add_path (&addr, flags)))
    return err;
  vlib_cli_output (vm, "ADD-PATH %s for %U: applies when the session next comes up",
		   ipv4 ? "ipv4-unicast" : "l2vpn-evpn", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_peer_soft_reconfig_command, "bgp peer soft-reconfiguration",
	 "bgp peer soft-reconfiguration <addr> inbound [no]")
{
  ip46_address_t addr = { 0 };
  u8 enable = 1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "inbound"))
	;
      else if (unformat (input, "no"))
	enable = 0;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr))
    return clib_error_return (0, "remote address required");
  return bgp_ctl_peer_set_soft_reconfig (&addr, enable);
}

BGP_CLI (bgp_send_route_refresh_command, "bgp send route-refresh",
	 "bgp send route-refresh <addr> [ipv4-unicast|ipv6-unicast|l2vpn-evpn]")
{
  ip46_address_t addr = { 0 };
  u16 afi = BGP_AFI_IPV4;
  u8 safi = BGP_SAFI_UNICAST;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "ipv4-unicast"))
	afi = BGP_AFI_IPV4, safi = BGP_SAFI_UNICAST;
      else if (unformat (input, "l2vpn-evpn"))
	afi = BGP_AFI_L2VPN, safi = BGP_SAFI_EVPN;
      else if (unformat (input, "ipv6-unicast"))
	afi = BGP_AFI_IPV6, safi = BGP_SAFI_UNICAST;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr))
    return clib_error_return (0, "remote address required");
  if ((err = bgp_ctl_peer_route_refresh (&addr, afi, safi)))
    return err;
  vlib_cli_output (vm, "Sent ROUTE-REFRESH to %U (AFI=%u, SAFI=%u)", format_bgp_addr, &addr, afi,
		   safi);
  return 0;
}

BGP_CLI (bgp_announce_prefix_command, "bgp announce",
	 "bgp announce <prefix>/<len> [next-hop <addr>] [table <id>] [del]")
{
  ip4_address_t pfx = { 0 }, next_hop = { 0 };
  u32 len = ~0, table_id = 0;
  u8 is_del = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U/%u", unformat_ip4_address, &pfx, &len))
	;
      else if (unformat (input, "table %u", &table_id))
	;
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	;
      else if (unformat (input, "del"))
	is_del = 1;
      else
	return bgp_cli_unknown (input);
    }
  if (len > 32)
    return clib_error_return (0, "prefix required");
  return bgp_ctl_ipv4_prefix (!is_del, &pfx, len, &next_hop, table_id);
}

/* Route target text forms: <2-byte AS>:<value>, <4-byte AS>:<value 0-65535>,
 * <IPv4>:<value 0-65535>. */
uword
unformat_bgp_rt (unformat_input_t *input, va_list *args)
{
  bgp_ext_community_t *rt = va_arg (*args, bgp_ext_community_t *);
  ip4_address_t ip;
  u32 a, v;

  clib_memset (rt, 0, sizeof (*rt));
  rt->subtype = BGP_EVPN_EXT_COM_RT;
  if (unformat (input, "*:%u", &v))
    {
      /* Wildcard: any AS (2- or 4-byte) with this value. Import only. */
      rt->type = 0x00;
      rt->as = BGP_RT_ANY_AS;
      rt->val = v;
      return 1;
    }
  if (unformat (input, "%U:%u", unformat_ip4_address, &ip, &v))
    {
      if (v > 0xFFFF)
	return 0;
      rt->type = 0x01;
      rt->as = clib_net_to_host_u32 (ip.as_u32);
      rt->val = v;
      return 1;
    }
  if (unformat (input, "%u:%u", &a, &v))
    {
      if (a > 0xFFFF && v > 0xFFFF)
	return 0;
      rt->type = a > 0xFFFF ? 0x02 : 0x00;
      rt->as = a;
      rt->val = v;
      return 1;
    }
  return 0;
}

u8 *
format_bgp_rt (u8 *s, va_list *args)
{
  bgp_ext_community_t *rt = va_arg (*args, bgp_ext_community_t *);
  if ((rt->type & 0x3F) == 0x01)
    {
      ip4_address_t ip = { .as_u32 = clib_host_to_net_u32 (rt->as) };
      return format (s, "%U:%u", format_ip4_address, &ip, rt->val);
    }
  if (rt->as == BGP_RT_ANY_AS)
    return format (s, "*:%u", rt->val);
  return format (s, "%u:%u", rt->as, rt->val);
}

/* Route map lookup helper */
bgp_evpn_route_map_t *
bgp_route_map_find (u8 *name)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm;

  vec_foreach (rm, bm->evpn_route_maps)
    {
      if (vec_len (rm->name) == vec_len (name) && memcmp (rm->name, name, vec_len (name)) == 0)
	return rm;
    }
  return NULL;
}

bgp_evpn_route_map_t *
bgp_vni_route_map (bgp_vni_bd_map_t *map)
{
  return map && map->route_map_name ? bgp_route_map_find (map->route_map_name) : 0;
}

static int
bgp_rt_eq (bgp_ext_community_t *a, bgp_ext_community_t *b)
{
  return (a->type & 0x3F) == (b->type & 0x3F) && a->as == b->as && a->val == b->val;
}

static void
bgp_rt_list_add (bgp_ext_community_t **v, bgp_ext_community_t *rt)
{
  bgp_ext_community_t *x;
  vec_foreach (x, *v)
    if (bgp_rt_eq (x, rt))
      return;
  vec_add1 (*v, *rt);
}

static void
bgp_rt_list_del (bgp_ext_community_t **v, bgp_ext_community_t *rt)
{
  for (int i = vec_len (*v) - 1; i >= 0; i--)
    if (bgp_rt_eq (&(*v)[i], rt))
      vec_del1 (*v, i);
}

/* bgp l2vpn evpn route-map <name> route-target <rt> [import|export|both] [del]
 * bgp l2vpn evpn route-map <name> del
 *
 * Route targets for the VNIs that reference the route-map
 * (bgp l2vpn evpn vni ... route-map <name>). Import RTs widen the VNI's
 * import set; export RTs are attached to our routes for the VNI. Without a
 * direction, both. Changes apply at once to stored and announced routes. */
clib_error_t *
bgp_ctl_evpn_route_map_rt (u8 is_add, u8 *name, bgp_ext_community_t *rt, u8 imp, u8 exp)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm;

  if (!name || !vec_len (name))
    return clib_error_return (0, "route-map name required");
  if (vec_len (name) == 4 && !memcmp (name, "none", 4))
    return clib_error_return (0, "'none' is reserved (vni ... route-map none "
				 "clears a VNI's route-map)");
  if (!imp && !exp)
    imp = exp = 1;
  if (rt->as == BGP_RT_ANY_AS)
    {
      if (exp && !imp && is_add)
	return clib_error_return (0, "a wildcard route target (*:n) can only be "
				     "imported");
      exp = 0; /* both / no direction: import only */
    }

  bgp_main_thread_lock ();
  rm = bgp_route_map_find (name);
  if (!rm && is_add)
    {
      vec_add2 (bm->evpn_route_maps, rm, 1);
      clib_memset (rm, 0, sizeof (*rm));
      rm->name = vec_dup (name);
    }
  if (rm)
    {
      if (imp)
	(is_add ? bgp_rt_list_add : bgp_rt_list_del) (&rm->import_rts, rt);
      if (exp)
	(is_add ? bgp_rt_list_add : bgp_rt_list_del) (&rm->rt_list, rt);
    }
  bgp_evpn_readvertise_all ();
  bgp_ipv4_policy_changed ();
  bgp_main_thread_unlock ();
  bgp_evpn_l2_resync_all ();
  return 0;
}

clib_error_t *
bgp_ctl_evpn_route_map_del (u8 *name)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm;

  bgp_main_thread_lock ();
  if ((rm = bgp_route_map_find (name)))
    {
      vec_free (rm->name);
      vec_free (rm->rt_list);
      vec_free (rm->import_rts);
      vec_del1 (bm->evpn_route_maps, rm - bm->evpn_route_maps);
      bgp_evpn_readvertise_all ();
      bgp_ipv4_policy_changed ();
    }
  bgp_main_thread_unlock ();
  bgp_evpn_l2_resync_all ();
  return 0;
}

static clib_error_t *
bgp_evpn_route_map_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u8 *name = 0, is_del = 0, have_rt = 0, imp = 0, exp = 0;
  bgp_ext_community_t rt;
  clib_error_t *err;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "route-map name required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "route-target %U", unformat_bgp_rt, &rt))
	have_rt = 1;
      else if (unformat (input, "import"))
	imp = 1;
      else if (unformat (input, "export"))
	exp = 1;
      else if (unformat (input, "both"))
	imp = exp = 1;
      else if (unformat (input, "del"))
	is_del = 1;
      else
	{
	  vec_free (name);
	  return bgp_cli_unknown (input);
	}
    }
  if (have_rt)
    err = bgp_ctl_evpn_route_map_rt (!is_del, name, &rt, imp, exp);
  else if (is_del)
    err = bgp_ctl_evpn_route_map_del (name);
  else
    err = clib_error_return (0, "route-target <rt> or del required");
  vec_free (name);
  return err;
}

/* The same route-maps, under a name that fits their use for IPv4 tables */
VLIB_CLI_COMMAND (bgp_route_map_command, static) = {
  .path = "bgp route-map",
  .short_help = "bgp route-map <name> [route-target <asn:n | asn4:n | ip:n> "
		"[import|export|both]] [del]",
  .function = bgp_evpn_route_map_command_fn,
};
VLIB_CLI_COMMAND (bgp_evpn_route_map_command, static) = {
  .path = "bgp l2vpn evpn route-map",
  .short_help = "bgp l2vpn evpn route-map <name> [route-target <asn:n | asn4:n | ip:n> "
		"[import|export|both]] [del]",
  .function = bgp_evpn_route_map_command_fn,
};

BGP_CLI (bgp_show_evpn_route_map_command, "show bgp l2vpn evpn route-map",
	 "show bgp l2vpn evpn route-map")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm;
  bgp_vni_bd_map_t *map;
  bgp_ext_community_t *rt;

  vlib_cli_output (vm, "Route-maps and Route Targets");
  vlib_cli_output (vm, "  Import policy: %s",
		   bm->evpn_import_any ?
		     "any (no route-target check)" :
		     "route-target (a route needs one of its VNI's import RTs)");
  vlib_cli_output (vm, "  Auto RT <%u>:<VNI>: import %s, export %s",
		   BGP_EVPN_RT_AS (bgp_evpn_auto_rt_as ()),
		   !bm->evpn_auto_rt_import ? "off" :
		   bm->evpn_auto_rt_any_as  ? "on (any AS)" :
					      "on",
		   bm->evpn_auto_rt_export ? "on" : "off");
  if (!vec_len (bm->evpn_route_maps))
    vlib_cli_output (vm, "  No route-maps configured");
  vec_foreach (rm, bm->evpn_route_maps)
    {
      u8 *i = 0, *e = 0;
      vec_foreach (rt, rm->import_rts)
	i = format (i, " %U", format_bgp_rt, rt);
      vec_foreach (rt, rm->rt_list)
	e = format (e, " %U", format_bgp_rt, rt);
      vlib_cli_output (vm, "  route-map %v: import%v  export%v", rm->name, i, e);
      vec_free (i);
      vec_free (e);
    }
  vec_foreach (map, bm->vni_bd_maps)
    if (map->route_map_name)
      vlib_cli_output (vm, "  VNI %u (BD %u) uses route-map %v%s", map->vni, map->bd_id,
		       map->route_map_name,
		       bgp_vni_route_map (map) ? "" :
						 " (not defined: no RTs; clear with "
						 "'vni ... route-map none')");
  return 0;
}

/* bgp l2vpn evpn import-policy {route-target | any} */
clib_error_t *
bgp_ctl_evpn_import_policy (u8 any)
{
  bgp_get_main ()->evpn_import_any = any ? 1 : 0;
  bgp_evpn_l2_resync_all ();
  return 0;
}

BGP_CLI (bgp_evpn_import_policy_command, "bgp l2vpn evpn import-policy",
	 "bgp l2vpn evpn import-policy {route-target | any}")
{
  if (unformat (input, "route-target"))
    return bgp_ctl_evpn_import_policy (0);
  if (unformat (input, "any"))
    return bgp_ctl_evpn_import_policy (1);
  return clib_error_return (0, "route-target or any");
}

/* VNI/BD mapping lookup */
bgp_vni_bd_map_t *
bgp_vni_bd_map_find (u32 bd_id)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;

  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->bd_id == bd_id)
	return map;
    }
  return NULL;
}

/* AS number used for the auto route-target template (AS:<VNI>).
 * Falls back to the configured local-AS when no explicit template AS is set. */
u32
bgp_evpn_auto_rt_as (void)
{
  bgp_main_t *bm = bgp_get_main ();
  return bm->evpn_auto_rt_as ? bm->evpn_auto_rt_as : bm->local_as;
}

/* Return non-zero if we are joined towards this VXLAN VNI (i.e. there is a
 * VNI/BD mapping for it). */
int
bgp_evpn_vni_is_joined (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;

  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->vni == vni)
	return 1;
    }
  return 0;
}

/* Get IP address from loopback interface */
static int
bgp_get_ip_from_interface (u32 sw_if_index, ip4_address_t *addr)
{
  ip4_main_t *im4 = &ip4_main;
  ip_lookup_main_t *lm4 = &im4->lookup_main;
  ip_interface_address_t *ia;
  ip4_address_t *address;

  foreach_ip_interface_address (lm4, ia, sw_if_index, 0, ({
				  address = ip_interface_address_get_address (lm4, ia);
				  clib_memcpy (addr, address, sizeof (ip4_address_t));
				  return 0;
				}));

  return -1;
}

/* Withdraw and forget our own EVPN routes for a VNI (its mapping went away
 * or changed VNI). */
static void
bgp_evpn_local_routes_remove_vni (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  int i;

  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      bgp_evpn_route_t *r = vec_elt_at_index (bm->evpn_route_pool, i);
      /* ES routes (Type 1/4) are rebuilt by bgp_evpn_es_refresh_local_routes */
      if (r->route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY ||
	  r->route_type == BGP_EVPN_ETHERNET_SEGMENT || bgp_evpn_route_vni (r) != vni)
	continue;
      bgp_evpn_send_all (r, 1);
      vec_del1 (bm->evpn_route_pool, i);
    }
}

/* Outbound soft reconfiguration: re-send our EVPN routes, of one VNI or (0)
 * all (implicitly replacing them at the peer), after export policy changed:
 * a VNI's route-map, or auto-RT export. */
static void
bgp_evpn_readvertise (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *session;
  bgp_evpn_route_t *r;

  bgp_foreach_session (session)
  {
    if (session->state != BGP_STATE_ESTABLISHED)
      continue;
    vec_foreach (r, bm->evpn_route_pool)
      if (!vni || bgp_evpn_route_vni (r) == vni)
	bgp_send_evpn_update_announce (session, r);
  }
}

void
bgp_evpn_readvertise_all (void)
{
  bgp_evpn_readvertise (0);
}

/* Configure VNI to bridge domain mapping.
 *
 *   bgp l2vpn evpn vni <vni> bd <bd-id> [route-map <name>] [originator <if>]
 *	[encap vxlan | encap mpls [label <label>]]
 *   bgp l2vpn evpn vni <vni> bd <bd-id> del
 *
 * Any change re-evaluates the stored EVPN routes, so routes received before
 * the mapping existed are programmed now, and a removed or changed mapping
 * removes what no longer applies. Changing the VNI of a bridge domain, or
 * removing it, also withdraws our own routes for the old VNI. */
/* Map (is_add) or unmap a VNI to a bridge domain. originator_sw_if_index ~0
 * keeps the current originator; route_map NULL keeps the current route-map,
 * "none" clears it. mpls: 1 EVPN over MPLS, 0 VXLAN, -1 keeps the current one
 * (VXLAN at first); label 0 keeps the label, or chooses one. Stored routes are
 * re-evaluated and our routes re-sent. */
clib_error_t *
bgp_ctl_evpn_vni (u8 is_add, u32 vni, u32 bd_id, u32 originator_sw_if_index, u8 *route_map,
		  int mpls, u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map, *other;
  ip4_address_t test_addr;
  clib_error_t *err;

  if (vni == 0 || bd_id == 0)
    return clib_error_return (0, "vni and bd required");
  if (vni > 0xFFFFFF)
    return clib_error_return (0, "vni must be 1-16777215");

  map = bgp_vni_bd_map_find (bd_id);
  if (map && map->is_l3vni)
    return clib_error_return (0, "bridge-domain %u is an L3VNI bridge domain", bd_id);

  if (!is_add)
    {
      if (!map || map->vni != vni)
	return clib_error_return (0, "VNI %u is not mapped to bridge-domain %u", vni, bd_id);
      bgp_main_thread_lock ();
      bgp_evpn_local_routes_remove_vni (vni);
      vec_free (map->route_map_name);
      vec_del1 (bm->vni_bd_maps, map - bm->vni_bd_maps);
      bgp_evpn_es_refresh_local_routes ();
      bgp_main_thread_unlock ();
      bgp_evpn_l2_resync_all ();
      return 0;
    }

  /* One bridge domain per VNI: a received route must map to one BD. */
  other = bgp_vni_bd_map_find_by_vni (vni);
  if (other && other->bd_id != bd_id)
    return clib_error_return (0, "VNI %u is already mapped to bridge-domain %u", vni, other->bd_id);
  if ((err = bgp_check_sw_if_index (originator_sw_if_index)))
    return err;
  if (originator_sw_if_index != ~0 &&
      bgp_get_ip_from_interface (originator_sw_if_index, &test_addr) < 0)
    return clib_error_return (0, "interface has no IPv4 address");
  if ((err = bgp_evpn_encap_check (map, bd_id, mpls, label)))
    return err;

  u8 clear_rm = route_map && vec_len (route_map) == 4 && !memcmp (route_map, "none", 4);

  bgp_main_thread_lock ();
  if (!map)
    {
      vec_add2 (bm->vni_bd_maps, map, 1);
      clib_memset (map, 0, sizeof (*map));
      map->bd_id = bd_id;
      map->originating_if_index = ~0;
      map->vni = vni;
      if (vec_len (bm->vni_bd_maps) == 1)
	{
	  clib_error_t *e = bgp_l2_mac_enable ();
	  clib_error_free (e);
	}
    }
  else if (map->vni != vni)
    {
      /* The bridge domain moves to another VNI: our routes for the old VNI
       * no longer exist. */
      bgp_evpn_local_routes_remove_vni (map->vni);
      map->vni = vni;
    }
  bgp_evpn_encap_set (map, mpls, label);
  if (originator_sw_if_index != ~0)
    map->originating_if_index = originator_sw_if_index;
  if (clear_rm)
    vec_free (map->route_map_name); /* only the auto RT applies now */
  else if (route_map)
    {
      vec_free (map->route_map_name);
      map->route_map_name = vec_dup (route_map);
    }
  bgp_evpn_bd_sync ();
  /* ES attachments in this BD now have a (different) VNI. */
  bgp_evpn_es_refresh_local_routes ();
  bgp_main_thread_unlock ();

  /* Inbound: re-evaluate stored routes against the new mapping. Outbound:
   * our routes may now carry different RTs. */
  bgp_evpn_l2_resync_all ();
  bgp_main_thread_lock ();
  bgp_evpn_readvertise (vni);
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_vni_bd_command, "bgp l2vpn evpn vni",
	 "bgp l2vpn evpn vni <vni> bd <bd-id> [route-map <name> | "
	 "route-map none] [originator <interface>] "
	 "[encap vxlan | encap mpls [label <label>]] [arp-suppress on|off] "
	 "[del] | bgp l2vpn evpn vni <vni> arp-suppress on|off")
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 vni = 0, bd_id = 0, sw_if_index = ~0, label = 0;
  u8 *route_map_name = 0, is_del = 0, arp = 0xff;
  int mpls = -1;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%u", &vni))
	;
      else if (unformat (input, "bd %u", &bd_id))
	;
      else if (unformat (input, "route-map %v", &route_map_name))
	;
      else if (unformat (input, "originator %U", unformat_vnet_sw_interface, vnm, &sw_if_index))
	;
      else if (unformat (input, "encap mpls"))
	mpls = 1;
      else if (unformat (input, "encap vxlan"))
	mpls = 0;
      else if (unformat (input, "label %u", &label))
	;
      else if (unformat (input, "arp-suppress %U", unformat_bgp_on_off, &arp))
	;
      else if (unformat (input, "del") || unformat (input, "no"))
	is_del = 1;
      else
	{
	  vec_free (route_map_name);
	  return bgp_cli_unknown (input);
	}
    }

  /* Only arp-suppress, for a VNI configured before */
  if (arp != 0xff && !bd_id && !is_del && !route_map_name && sw_if_index == ~0 && mpls < 0)
    return bgp_ctl_evpn_arp_suppress (vni, arp);
  err = bgp_ctl_evpn_vni (!is_del, vni, bd_id, sw_if_index, route_map_name, mpls, label);
  if (!err && !is_del && arp != 0xff)
    err = bgp_ctl_evpn_arp_suppress (vni, arp);
  if (!err && !is_del)
    {
      if (route_map_name &&
	  !(vec_len (route_map_name) == 4 && !memcmp (route_map_name, "none", 4)) &&
	  !bgp_route_map_find (route_map_name))
	vlib_cli_output (vm, "Note: route-map %v not defined yet", route_map_name);
      bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_id);
      if (map->mpls)
	vlib_cli_output (vm,
			 "Configured VNI %u for bridge-domain %u, MPLS "
			 "label %u",
			 vni, bd_id, map->label);
      else
	vlib_cli_output (vm, "Configured VNI %u for bridge-domain %u", vni, bd_id);
      if (!map->mpls && !bgp_get_main ()->evpn_dataplane)
	vlib_cli_output (vm, "Note: no VXLAN dataplane (vxlan_plugin.so not "
			     "loaded): routes for this VNI are stored, not "
			     "programmed");
    }
  vec_free (route_map_name);
  return err;
}

/* bgp l2vpn evpn l3vni <vni> bd <bd-id> bvi <interface> [del]
 *
 * L3VNI for EVPN Type 5 routes (RFC 9136, symmetric IRB, interface-less):
 * the bridge domain carries routed traffic between PEs, its BVI is in the
 * tenant VRF (the BVI's IPv4 table), and the BVI MAC is our router MAC.
 * Received prefixes are installed in that VRF via the BVI.
 *
 * With "encap mpls" the packets between PEs are IP with a label: the BVI only
 * names the VRF, and no MAC is used. */
clib_error_t *
bgp_ctl_evpn_l3vni (u8 is_add, u32 vni, u32 bd_id, u32 bvi, int mpls, u32 label)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  clib_error_t *err;
  int changed;

  if (!vni || !bd_id || vni > 0xFFFFFF)
    return clib_error_return (0, "vni (1-16777215) and bd required");

  map = bgp_vni_bd_map_find (bd_id);
  if (!is_add)
    {
      if (!map || !map->is_l3vni || map->vni != vni)
	return clib_error_return (0, "L3VNI %u is not configured on bridge-domain %u", vni, bd_id);
      bgp_main_thread_lock ();
      bgp_evpn_local_routes_remove_vni (vni);
      vec_free (map->route_map_name);
      vec_del1 (bm->vni_bd_maps, map - bm->vni_bd_maps);
      bgp_main_thread_unlock ();
      bgp_evpn_l2_resync_all ();
      return 0;
    }

  if (bvi == ~0)
    return clib_error_return (0, "bvi interface required");
  if ((err = bgp_check_sw_if_index (bvi)))
    return err;
  if (map && !map->is_l3vni)
    return clib_error_return (0, "bridge-domain %u is mapped to L2 VNI %u", bd_id, map->vni);
  bgp_vni_bd_map_t *other = bgp_vni_bd_map_find_by_vni (vni);
  if (other && other->bd_id != bd_id)
    return clib_error_return (0, "VNI %u is already mapped to bridge-domain %u", vni, other->bd_id);
  if ((err = bgp_evpn_encap_check (map, bd_id, mpls, label)))
    return err;

  bgp_main_thread_lock ();
  if (!map)
    {
      vec_add2 (bm->vni_bd_maps, map, 1);
      clib_memset (map, 0, sizeof (*map));
      map->bd_id = bd_id;
      map->originating_if_index = ~0;
    }
  changed = bgp_evpn_encap_set (map, mpls, label);
  map->vni = vni;
  map->is_l3vni = 1;
  map->bvi_sw_if_index = bvi;
  bgp_evpn_bd_sync ();
  if (changed)
    bgp_evpn_readvertise_all ();
  bgp_main_thread_unlock ();
  bgp_evpn_l2_resync_all ();
  return 0;
}

BGP_CLI (bgp_l3vni_command, "bgp l2vpn evpn l3vni",
	 "bgp l2vpn evpn l3vni <vni> bd <bd-id> bvi <interface> "
	 "[encap vxlan | encap mpls [label <label>]] [del]")
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 vni = 0, bd_id = 0, bvi = ~0, label = 0;
  u8 is_del = 0;
  int mpls = -1;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%u", &vni))
	;
      else if (unformat (input, "bd %u", &bd_id))
	;
      else if (unformat (input, "bvi %U", unformat_vnet_sw_interface, vnm, &bvi))
	;
      else if (unformat (input, "encap mpls"))
	mpls = 1;
      else if (unformat (input, "encap vxlan"))
	mpls = 0;
      else if (unformat (input, "label %u", &label))
	;
      else if (unformat (input, "del"))
	is_del = 1;
      else
	return bgp_cli_unknown (input);
    }
  if ((err = bgp_ctl_evpn_l3vni (!is_del, vni, bd_id, bvi, mpls, label)))
    return err;
  if (!is_del)
    vlib_cli_output (vm, "L3VNI %u: bridge-domain %u, BVI %U (VRF table index %u)", vni, bd_id,
		     format_vnet_sw_if_index_name, vnm, bvi,
		     fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, bvi));
  return 0;
}

/* bgp evpn {announce|withdraw} prefix <ip/len> l3vni <vni> [gw <ip>] */
clib_error_t *
bgp_ctl_evpn_prefix (u8 is_add, u8 is_ip6, ip46_address_t *prefix_in, u8 len, u32 vni,
		     ip46_address_t *gw)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  ip46_address_t prefix = *prefix_in;
  bgp_vni_bd_map_t *map;
  u8 found = 0;
  int i;

  if (len > (is_ip6 ? 128 : 32) || !vni)
    return clib_error_return (0, "prefix and l3vni required");
  if (!ip46_address_is_zero (gw) && ip46_address_is_ip4 (gw) == is_ip6)
    return clib_error_return (0, "the gateway is not of the prefix's family");
  if (!(map = bgp_vni_bd_map_find_by_vni (vni)) || !map->is_l3vni)
    return clib_error_return (0, "VNI %u is not a configured L3VNI", vni);
  if (is_add && bgp_evpn_bvi_fib_index (map, 0) == ~0)
    return clib_error_return (0, "the BVI of L3VNI %u does not exist", vni);
  if (is_ip6)
    ip6_address_mask (&prefix.ip6, &ip6_main.fib_masks[len]);
  else
    prefix.ip4.as_u32 &= len ? clib_host_to_net_u32 (~0u << (32 - len)) : 0;

  bgp_main_thread_lock ();
  /* Replace or remove an existing announcement of the same prefix. */
  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      bgp_evpn_route_t *r = vec_elt_at_index (bm->evpn_route_pool, i);
      if (r->route_type == BGP_EVPN_IP_PREFIX && r->prefix.vni == vni &&
	  r->prefix.is_ip6 == is_ip6 && r->prefix.prefix_len == len &&
	  ip46_address_is_equal (&r->prefix.prefix, &prefix))
	{
	  found = 1;
	  if (!is_add)
	    bgp_evpn_send_all (r, 1);
	  vec_del1 (bm->evpn_route_pool, i);
	}
    }

  if (is_add)
    {
      bgp_evpn_route_t *r;
      vnet_sw_interface_t *si = vnet_get_sup_sw_interface (vnm, map->bvi_sw_if_index);
      vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, si->hw_if_index);

      vec_add2 (bm->evpn_route_pool, r, 1);
      clib_memset (r, 0, sizeof (*r));
      r->route_type = r->prefix.route_type = BGP_EVPN_IP_PREFIX;
      r->prefix.rd_hi = bm->router_id;
      r->prefix.rd_lo = bgp_evpn_rd_number (vni);
      r->prefix.is_ip6 = is_ip6;
      r->prefix.prefix = prefix;
      r->prefix.prefix_len = len;
      r->prefix.gw = *gw;
      r->prefix.vni = vni;
      if (vec_len (hi->hw_address) >= 6)
	clib_memcpy (r->prefix.rmac, hi->hw_address, 6);
      bgp_evpn_local_vtep (map, &r->prefix.next_hop);
      bgp_evpn_send_all (r, 0);
    }
  bgp_main_thread_unlock ();

  if (!is_add && !found)
    return clib_error_return (0, "prefix not announced");
  return 0;
}

static clib_error_t *
bgp_evpn_prefix_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  ip46_address_t prefix = { 0 }, gw = { 0 };
  u32 len = ~0, vni = 0;
  u8 is_ip6 = 0;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U/%u", unformat_ip4_address, &prefix.ip4, &len))
	is_ip6 = 0;
      else if (unformat (input, "%U/%u", unformat_ip6_address, &prefix.ip6, &len))
	is_ip6 = 1;
      else if (unformat (input, "l3vni %u", &vni))
	;
      else if (unformat (input, "gw %U", unformat_ip46_address, &gw, IP46_TYPE_ANY))
	;
      else
	return bgp_cli_unknown (input);
    }
  if (len > (is_ip6 ? 128 : 32))
    return clib_error_return (0, "prefix and l3vni required");
  if ((err = bgp_ctl_evpn_prefix (!cmd->function_arg, is_ip6, &prefix, len, vni, &gw)))
    return err;
  vlib_cli_output (vm, "%s Type 5 %U/%u L3VNI %u", cmd->function_arg ? "Withdrew" : "Announced",
		   format_ip46_address, &prefix, is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, len, vni);
  return 0;
}

VLIB_CLI_COMMAND (bgp_evpn_announce_prefix_command, static) = {
  .path = "bgp evpn announce prefix",
  .short_help = "bgp evpn announce prefix <ip/len> l3vni <vni> [gw <ip>]",
  .function = bgp_evpn_prefix_command_fn,
  .function_arg = 0,
};

VLIB_CLI_COMMAND (bgp_evpn_withdraw_prefix_command, static) = {
  .path = "bgp evpn withdraw prefix",
  .short_help = "bgp evpn withdraw prefix <ip/len> l3vni <vni>",
  .function = bgp_evpn_prefix_command_fn,
  .function_arg = 1,
};

/* Configure EVPN auto route-target sync (template AS:<VNI>) */
/* Auto route targets: full state. as 0 follows local-as. */
clib_error_t *
bgp_ctl_evpn_auto_rt (u8 import, u8 any_as, u8 export, u32 as)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 import_changed = bm->evpn_auto_rt_import != !!import || bm->evpn_auto_rt_any_as != !!any_as ||
		      bm->evpn_auto_rt_as != as;
  u8 export_changed = bm->evpn_auto_rt_export != !!export || bm->evpn_auto_rt_as != as;

  bm->evpn_auto_rt_import = !!import;
  bm->evpn_auto_rt_any_as = import && any_as;
  bm->evpn_auto_rt_export = !!export;
  bm->evpn_auto_rt_as = as;

  /* Soft reconfiguration both ways: re-evaluate the stored routes against the
   * new import policy, and re-send ours with the new export RTs. */
  if (import_changed)
    bgp_evpn_l2_resync_all ();
  if (export_changed)
    {
      bgp_main_thread_lock ();
      bgp_evpn_readvertise_all ();
      bgp_main_thread_unlock ();
    }
  return 0;
}

BGP_CLI (bgp_evpn_auto_rt_command, "bgp l2vpn evpn auto-rt",
	 "bgp l2vpn evpn auto-rt {enable | disable} [import [any-as]] [export] "
	 "[as <as>]")
{
  bgp_main_t *bm = bgp_get_main ();
  u8 enable = 1, have_action = 0, set_import = 0, set_export = 0, any_as = 0;
  u32 as = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	enable = 1, have_action = 1;
      else if (unformat (input, "disable"))
	enable = 0, have_action = 1;
      else if (unformat (input, "import"))
	set_import = 1;
      else if (unformat (input, "export"))
	set_export = 1;
      else if (unformat (input, "as %u", &as))
	;
      else if (unformat (input, "any-as"))
	any_as = 1;
      else
	return bgp_cli_unknown (input);
    }
  if (!have_action)
    return clib_error_return (0, "specify 'enable' or 'disable'");
  if (any_as && !enable)
    return clib_error_return (0, "any-as only applies to 'enable import'");
  if (!set_import && !set_export)
    set_import = set_export = 1;

  /* Unnamed directions keep their state. Every 'enable import' sets the
   * match mode (exact AS unless any-as); 'enable' sets the AS (0: local). */
  u8 imp = set_import ? enable : bm->evpn_auto_rt_import;
  u8 anyas = set_import ? (enable && any_as) : bm->evpn_auto_rt_any_as;
  u8 exp = set_export ? enable : bm->evpn_auto_rt_export;
  u32 tmpl = enable ? as : bm->evpn_auto_rt_as;

  bgp_ctl_evpn_auto_rt (imp, anyas, exp, tmpl);
  vlib_cli_output (vm, "EVPN auto route-target: import %s%s, export %s, template AS %u",
		   bm->evpn_auto_rt_import ? "on" : "off",
		   bm->evpn_auto_rt_any_as ? " (any AS)" : "",
		   bm->evpn_auto_rt_export ? "on" : "off", BGP_EVPN_RT_AS (bgp_evpn_auto_rt_as ()));
  return 0;
}

/* The route targets each joined VNI imports and sends, and how many routes, with those of its
 * route-map: what bgp_evpn_rt_import_match () and bgp_evpn_export_rts () use. */
BGP_CLI (bgp_show_evpn_auto_rt_command, "show bgp l2vpn evpn auto-rt",
	 "show bgp l2vpn evpn auto-rt")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_vni_usage_t *usage;
  bgp_vni_bd_map_t *map;
  u8 **imports = 0;
  u32 width = 20;
  u32 as = bgp_evpn_auto_rt_as (), tmpl_as = BGP_EVPN_RT_AS (as);

  vlib_cli_output (vm, "EVPN Automatic Route Targets");
  vlib_cli_output (vm, "  Import: %s%s",
		   !bm->evpn_auto_rt_import ? "disabled" :
		   bm->evpn_auto_rt_any_as  ? "enabled, any AS (<any>:<VNI>)" :
					      "enabled, template AS",
		   bm->evpn_import_any ? "; not used, import-policy is any" : "");
  if (bm->evpn_auto_rt_export)
    vlib_cli_output (vm, "  Export: enabled, added to a route-map's");
  else
    vlib_cli_output (vm,
		     "  Export: not added to a route-map's; without one, "
		     "%u:<VNI> (local-AS)",
		     BGP_EVPN_RT_AS (bm->local_as));
  vlib_cli_output (vm, "  Template: %u:<VNI>%s", tmpl_as,
		   bm->evpn_auto_rt_as ? "" : " (following local-AS)");
  if (as != tmpl_as)
    vlib_cli_output (vm, "  %u is the low 16 bits of AS %u", tmpl_as, as);

  if (vec_len (bm->vni_bd_maps) == 0)
    {
      vlib_cli_output (vm, "  No VNIs joined");
      return 0;
    }

  /* Routes: paths imported now, and ours that a peer has */
  usage = bgp_evpn_vni_usage ();
  vec_foreach (map, bm->vni_bd_maps)
    {
      bgp_evpn_route_map_t *rm = bgp_vni_route_map (map);
      bgp_ext_community_t *rt;
      u8 *im = 0;

      if (bm->evpn_import_any)
	im = format (0, "any");
      else
	{
	  if (bm->evpn_auto_rt_import && bm->evpn_auto_rt_any_as)
	    im = format (im, "*:%u", map->vni);
	  else if (bm->evpn_auto_rt_import)
	    im = format (im, "%u:%u", tmpl_as, map->vni);
	  if (rm)
	    vec_foreach (rt, rm->import_rts)
	      im = format (im, "%s%U", im ? " " : "", format_bgp_rt, rt);
	  if (!im)
	    im = format (0, "-");
	}
      width = clib_max (width, vec_len (im));
      vec_add1 (imports, im);
    }
  bgp_show_blank (vm);
  vlib_cli_output (vm, "  %-10s %-8s %-10s %-10s %-*s %s", "VNI", "BD", "Imported", "Exported",
		   width, "Import RTs", "Export RTs");
  vec_foreach (map, bm->vni_bd_maps)
    {
      bgp_evpn_vni_usage_t *u = vec_elt_at_index (usage, map - bm->vni_bd_maps);
      bgp_ext_community_t *rts = bgp_evpn_export_rts (map->vni), *rt;
      u8 *ex = 0;

      vec_foreach (rt, rts)
	ex = format (ex, "%s%U", ex ? " " : "", format_bgp_rt, rt);
      vlib_cli_output (vm, "  %-10u %-8u %-10u %-10u %-*U %v", map->vni, map->bd_id, u->imported,
		       u->exported, width, format_bgp_col, imports[map - bm->vni_bd_maps], ex);
      vec_free (imports[map - bm->vni_bd_maps]);
      vec_free (ex);
      vec_free (rts);
    }
  vec_free (imports);
  vec_free (usage);

  return 0;
}

/* Announce EVPN Type 3 route for a bridge domain. Again: replaces it. */
void
bgp_announce_evpn_type3_for_bd (vlib_main_t *vm, u32 bd_id)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_id);
  ip4_address_t orig = { .as_u32 = bm->router_id };
  clib_error_t *err;

  if (!map)
    {
      vlib_log_warn (bm->log_class, "No VNI mapping found for bridge-domain %u", bd_id);
      return;
    }
  /* The originator interface's address, or the router-id */
  if (map->originating_if_index != ~0 &&
      bgp_get_ip_from_interface (map->originating_if_index, &orig) < 0)
    {
      vlib_log_warn (bm->log_class, "Failed to get IP from interface, using router-id");
      orig.as_u32 = bm->router_id;
    }

  vlib_log_info (bm->log_class, "Announcing EVPN Type 3 for BD %u, VNI %u, originator %U", bd_id,
		 map->vni, format_ip4_address, &orig);
  if ((err = bgp_ctl_evpn_imet (1, map->vni, 0, &orig, &orig)))
    {
      vlib_log_warn (bm->log_class, "%U", format_clib_error, err);
      clib_error_free (err);
    }
}

/* Announce EVPN routes for bridge domain */
clib_error_t *
bgp_ctl_evpn_announce_bd (u32 bd_id)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find (bd_id);
  if (!map || map->is_l3vni)
    return clib_error_return (0, "bridge-domain %u has no L2 VNI mapping", bd_id);
  bgp_announce_evpn_type3_for_bd (vlib_get_main (), bd_id);
  return 0;
}

BGP_CLI (bgp_announce_evpn_bd_command, "bgp l2vpn evpn announce",
	 "bgp l2vpn evpn announce bd <bd-id>")
{
  u32 bd_id = 0;

  if (!unformat (input, "bd %u", &bd_id) || !bd_id)
    return clib_error_return (0, "bridge-domain id required");
  return bgp_ctl_evpn_announce_bd (bd_id);
}

/* IPv4 unicast Adj-RIB-In for soft-reconfiguration inbound.
 *
 * Pool, hash and AS paths live in the BGP heap, so every allocation and free
 * here runs with it pushed. The pool grows as needed (it used to be a fixed
 * 1024-entry pool, and pool_get on a full fixed pool asserts). */
static inline uword
bgp_adj_rib_in_key (ip4_address_t *prefix, u8 prefix_len)
{
  return ((uword) prefix->as_u32 << 8) | prefix_len;
}

void
bgp_store_adj_rib_in (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
		      bgp_rib_attrs_t *a)
{
  bgp_rib_entry_t *entry = 0;
  uword key = bgp_adj_rib_in_key (prefix, prefix_len);
  u32 i, head = ~0;
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();

  if (!session->adj_rib_in_hash)
    session->adj_rib_in_hash = hash_create (0, sizeof (uword));

  /* ADD-PATH: one entry per path ID, chained from the hash */
  uword *p = hash_get (session->adj_rib_in_hash, key);
  if (p)
    for (head = i = p[0]; i != ~0; i = pool_elt_at_index (session->adj_rib_in, i)->adj_next)
      if (pool_elt_at_index (session->adj_rib_in, i)->path_id == a->path_id)
	{
	  entry = pool_elt_at_index (session->adj_rib_in, i);
	  break;
	}
  if (entry && bgp_rib_attrs_equal (entry, a))
    {
      entry->flags &= ~BGP_RIB_FLAG_STALE;
      bgp_mem_pop_heap (oldheap);
      return; /* re-sent unchanged: it keeps its age */
    }
  if (entry)
    {
      vec_free (entry->as_path);
      vec_free (entry->rts);
      vec_free (entry->pass_attrs);
    }
  else
    {
      pool_get_zero (session->adj_rib_in, entry);
      entry->adj_next = head;
      hash_set (session->adj_rib_in_hash, key, entry - session->adj_rib_in);
      entry->prefix = *prefix;
      entry->prefix_len = prefix_len;
      entry->path_id = a->path_id;
    }

  entry->next_hop = a->next_hop;
  entry->next_hop6 = a->next_hop6;
  entry->local_pref = a->local_pref;
  entry->med = a->med;
  entry->origin = a->origin;
  entry->as_path = vec_dup (a->as_path);
  entry->confed_len = a->confed_len;
  entry->as_set = a->as_set;
  entry->rts = vec_dup (a->rts);
  entry->pass_attrs = vec_dup (a->pass_attrs);
  entry->wk = a->wk;
  entry->timestamp = vlib_time_now (vlib_get_main ());
  entry->flags = BGP_RIB_FLAG_VALID;
  bgp_mem_pop_heap (oldheap);
}

/* Withdrawn by the peer: drop it from the Adj-RIB-In too. */
void
bgp_adj_rib_in_remove (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len, u32 path_id)
{
  uword key = bgp_adj_rib_in_key (prefix, prefix_len);
  uword *p;

  if (!session->adj_rib_in_hash || !(p = hash_get (session->adj_rib_in_hash, key)))
    return;

  bgp_rib_entry_t *entry = 0, *prev = 0;
  for (u32 i = p[0]; i != ~0; i = entry->adj_next)
    {
      prev = entry;
      entry = pool_elt_at_index (session->adj_rib_in, i);
      if (entry->path_id == path_id)
	break;
    }
  if (!entry || entry->path_id != path_id)
    return;

  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  if (prev)
    prev->adj_next = entry->adj_next;
  else if (entry->adj_next != ~0)
    hash_set (session->adj_rib_in_hash, key, entry->adj_next);
  else
    hash_unset (session->adj_rib_in_hash, key);
  vec_free (entry->as_path);
  vec_free (entry->rts);
  vec_free (entry->pass_attrs);
  pool_put (session->adj_rib_in, entry);
  bgp_mem_pop_heap (oldheap);
}

/* Enhanced route refresh, as for the RIB: BoRR marks what is stored, a route
 * sent again loses the mark, EoRR removes the rest. The marks are separate
 * from those of the RIB, which does not have the routes a policy refused. */
void
bgp_adj_rib_in_mark_stale (bgp_session_t *session)
{
  bgp_rib_entry_t *entry;

  pool_foreach (entry, session->adj_rib_in)
    entry->flags |= BGP_RIB_FLAG_STALE;
}

void
bgp_adj_rib_in_purge_stale (bgp_session_t *session)
{
  bgp_rib_entry_t *entry;
  u32 *gone = 0, *i;

  pool_foreach (entry, session->adj_rib_in)
    if (entry->flags & BGP_RIB_FLAG_STALE)
      vec_add1 (gone, entry - session->adj_rib_in);
  vec_foreach (i, gone)
    {
      entry = pool_elt_at_index (session->adj_rib_in, *i);
      bgp_adj_rib_in_remove (session, &entry->prefix, entry->prefix_len, entry->path_id);
    }
  vec_free (gone);
}

void
bgp_adj_rib_in_free (bgp_session_t *session)
{
  bgp_rib_entry_t *entry;

  if (!session->adj_rib_in && !session->adj_rib_in_hash)
    return;
  clib_mem_heap_t *oldheap = bgp_mem_push_heap ();
  pool_foreach (entry, session->adj_rib_in)
    {
      vec_free (entry->as_path);
      vec_free (entry->rts);
      vec_free (entry->pass_attrs);
    }
  pool_free (session->adj_rib_in);
  hash_free (session->adj_rib_in_hash);
  bgp_mem_pop_heap (oldheap);
}

/* Soft inbound for one peer: re-evaluate its stored EVPN routes; IPv4 and
 * IPv6 from the stored Adj-RIB-In, or ROUTE-REFRESH when
 * soft-reconfiguration is off. */
clib_error_t *
bgp_ctl_peer_soft_in (ip46_address_t *addr)
{
  vlib_main_t *vm = vlib_get_main ();
  BGP_GET_PEER (peer, addr);
  bgp_session_t *session;
  bgp_rib_entry_t *entry;
  clib_error_t *err = 0;

  bgp_main_thread_lock ();
  session = bgp_session_find_by_peer (addr);
  if (!session || session->state != BGP_STATE_ESTABLISHED)
    {
      bgp_main_thread_unlock ();
      return clib_error_return (0, "no established session for peer");
    }

  bgp_evpn_rib_mark_peer_dirty (addr);
  vlib_cli_output (vm, "L2VPN EVPN: re-evaluating %u stored route(s)",
		   bgp_evpn_rib_count_peer (addr));

  if (peer->soft_reconfig_inbound)
    {
      u32 count = 0, skipped = 0;
      bgp_main_t *bm = bgp_get_main ();
      pool_foreach (entry, session->adj_rib_in)
	{
	  /* Same limits as a received route (bgp_ipv4_admit) */
	  if (!bgp_rib_has_path (&entry->prefix, entry->prefix_len, session->session_index,
				 entry->path_id) &&
	      ((bm->limits.max_ipv4_routes &&
		bm->rib_table.n_routes >= bm->limits.max_ipv4_routes) ||
	       bm->bgp_heap_low || bm->mem_low))
	    {
	      skipped++;
	      continue;
	    }
	  bgp_rib_attrs_t attrs = {
	    .next_hop = entry->next_hop,
	    .local_pref = entry->local_pref,
	    .med = entry->med,
	    .origin = entry->origin,
	    .as_path = entry->as_path,
	    .rts = entry->rts,
	    .pass_attrs = entry->pass_attrs,
	    .wk = entry->wk,
	    .path_id = entry->path_id,
	    .next_hop6 = entry->next_hop6,
	    .confed_len = entry->confed_len,
	    .as_set = entry->as_set,
	  };
	  bgp_policy_route_t pr;
	  if (!bgp_policy_in (peer, &entry->prefix, entry->prefix_len, &attrs, &pr))
	    {
	      bgp_rib_delete_entry (&entry->prefix, entry->prefix_len, session->session_index,
				    entry->path_id);
	      continue;
	    }
	  bgp_rib_add_entry (&entry->prefix, entry->prefix_len, &attrs, session->session_index,
			     BGP_RIB_SOURCE_PEER);
	  bgp_policy_route_free (&pr);
	  count++;
	}
      vlib_cli_output (vm, "IPv4 unicast: re-applied %u stored route(s)%s", count,
		       skipped ? ", some skipped: IPv4 limit or low memory" : "");
    }
  else if (session->mp_reach_ipv4_unicast)
    {
      if (bgp_send_route_refresh (session, BGP_AFI_IPV4, BGP_SAFI_UNICAST) == 0)
	vlib_cli_output (vm, "IPv4 unicast: sent ROUTE-REFRESH%s",
			 session->peer_enhanced_rr ? " (enhanced)" : "");
      else
	vlib_cli_output (vm, "IPv4 unicast: peer does not support route "
			     "refresh and soft-reconfiguration is off");
    }

  /* IPv6 unicast: the same, from the IPv6 Adj-RIB-In (bgp_rib6.c) */
  if (session->mp_reach_ipv6_unicast && peer->soft_reconfig_inbound)
    {
      u32 skipped, count = bgp_rib6_soft_in (session, peer, &skipped);
      vlib_cli_output (vm, "IPv6 unicast: re-applied %u stored route(s)%s", count,
		       skipped ? ", some skipped: IPv6 limit or low memory" : "");
    }
  else if (session->mp_reach_ipv6_unicast)
    {
      if (bgp_send_route_refresh (session, BGP_AFI_IPV6, BGP_SAFI_UNICAST) == 0)
	vlib_cli_output (vm, "IPv6 unicast: sent ROUTE-REFRESH%s",
			 session->peer_enhanced_rr ? " (enhanced)" : "");
      else
	vlib_cli_output (vm, "IPv6 unicast: peer does not support route "
			     "refresh and soft-reconfiguration is off");
    }
  bgp_main_thread_unlock ();
  return err;
}

BGP_CLI (bgp_clear_soft_inbound_command, "clear bgp soft", "clear bgp soft <addr> inbound|outbound")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  if (unformat (input, "outbound") || unformat (input, "out"))
    return bgp_ctl_peer_soft_out (&addr);
  /* Consume the direction: a token left unparsed is dispatched as a new
   * command by vlib_cli_input, which then fails the whole call. */
  if (!unformat (input, "inbound") && !unformat (input, "in") &&
      unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return bgp_cli_unknown (input);
  if ((err = bgp_ctl_peer_soft_in (&addr)))
    return err;
  return 0;
}

/* Report utilization of the dedicated BGP memory pool (the heap that backs the
 * per-worker session pools, the RIB entry pool + prefix hash, and per-session
 * adj-RIB-in pools). */
BGP_CLI (bgp_show_memory_command, "show bgp memory", "show bgp memory [trace]")
{
  bgp_main_t *bm = bgp_get_main ();
  clib_mem_usage_t usage;
  uword capacity, footprint;
  u32 n_sessions = 0;
  u32 thread_index;
  u8 trace = 0;

  if (!bm->mheap)
    return bgp_show_error (vm, input, "BGP is not enabled - no memory pool allocated");
  if (unformat (input, "trace"))
    trace = 1;

  /* Reserved capacity is the full heap size; usage reflects what is currently
   * carved out of it. (The dlmalloc backend does not track object_count, so we
   * report the BGP-level session/route counts below instead.) */
  capacity = clib_mem_get_heap_size (bm->mheap);
  clib_mem_get_heap_usage (bm->mheap, &usage);
  footprint = usage.bytes_used + usage.bytes_free; /* mapped from the OS so far */

  /* Count live sessions across all worker pools. */
  bgp_main_thread_lock ();
  vec_foreach_index (thread_index, bm->wrk)
    {
      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
      n_sessions += pool_elts (wrk->session_pool);
    }
  bgp_main_thread_unlock ();

  vlib_cli_output (vm, "BGP Memory Pool");
  vlib_cli_output (vm, "  Capacity (reserved) : %U", format_memory_size, capacity);
  vlib_cli_output (vm, "  Used                : %U", format_memory_size, usage.bytes_used);
  vlib_cli_output (vm, "  Free (in footprint) : %U", format_memory_size, usage.bytes_free);
  vlib_cli_output (vm, "  Footprint (mapped)  : %U", format_memory_size, footprint);

  /* Utilization as a percentage of the reserved capacity. */
  if (capacity)
    vlib_cli_output (vm, "  Utilization         : %.2f%% of capacity",
		     (f64) usage.bytes_used * 100.0 / (f64) capacity);

  vlib_cli_output (vm, "\n  Tracked objects");
  vlib_cli_output (vm, "    Sessions          : %u", n_sessions);
  vlib_cli_output (vm, "    RIB routes        : %u (best %u, FIB-installed %u)",
		   bm->rib_table.n_routes, bm->rib_table.n_best_routes,
		   bm->rib_table.n_fib_installed);

  /* Allocations made in the BGP heap since "bgp memory-trace on" that are
   * still live, by call stack. format_clib_mem_trace only reports while the
   * traced heap is the current one. */
  if (trace)
    {
      /* The text is built in the BGP heap (not traced while we do it, as
       * "show memory" does): copy it out, free it there. */
      uword was = clib_mem_trace_enable_disable (0);
      clib_mem_heap_t *old = bgp_mem_push_heap ();
      u8 *s = format (0, "%U", format_clib_mem_heap, bm->mheap, 1), *out;
      bgp_mem_pop_heap (old);
      out = vec_dup (s);
      old = bgp_mem_push_heap ();
      vec_free (s);
      bgp_mem_pop_heap (old);
      clib_mem_trace_enable_disable (was);
      vlib_cli_output (vm, "\n%v", out);
      vec_free (out);
    }
  return 0;
}

/* Debug: trace the BGP heap. VPP traces one heap at a time: while another
 * is traced ("memory-trace on main-heap"), enabling is refused. Only
 * exported vppinfra calls are used (a plugin cannot reach the rest). */
static int
bgp_heap_is_traced (void)
{
  /* format_clib_mem_heap lists the heap's flags, "traced" among them */
  uword was = clib_mem_trace_enable_disable (0);
  if (!bgp_get_main ()->mheap)
    {
      clib_mem_trace_enable_disable (was);
      return 0;
    }
  clib_mem_heap_t *old = bgp_mem_push_heap ();
  u8 *s = format (0, "%U%c", format_clib_mem_heap, bgp_get_main ()->mheap, 0, 0);
  int traced = strstr ((char *) s, ", traced") != 0;
  vec_free (s);
  bgp_mem_pop_heap (old);
  clib_mem_trace_enable_disable (was);
  return traced;
}

clib_error_t *
bgp_ctl_memory_trace (u8 on)
{
  bgp_main_t *bm = bgp_get_main ();

  if (!bm->mheap)
    return clib_error_return (0, "BGP is not enabled");
  if (on == bgp_heap_is_traced ())
    return 0;
  /* The trace's own tables are allocated in the current heap: the BGP
   * heap, as for the allocations it records. */
  {
    clib_mem_heap_t *old = bgp_mem_push_heap ();
    clib_mem_trace_heap (bm->mheap, on);
    bgp_mem_pop_heap (old);
  }
  if (on && !bgp_heap_is_traced ())
    return clib_error_return (0, "another heap is being traced");
  return 0;
}

BGP_CLI (bgp_memory_trace_command, "bgp memory-trace", "bgp memory-trace on|off")
{
  if (unformat (input, "on"))
    return bgp_ctl_memory_trace (1);
  if (unformat (input, "off"))
    return bgp_ctl_memory_trace (0);
  return clib_error_return (0, "expected on or off");
}

/* Our EVPN Type 2 / Type 3 routes (bgp evpn announce|withdraw ...). An
 * announcement replaces an earlier one with the same key; RD is
 * router-id:number (bgp_evpn_rd_number) and the label carries the VNI. */
/* To every established session */
void
bgp_evpn_send_all (bgp_evpn_route_t *route, u8 withdraw)
{
  bgp_session_t *session;

  bgp_foreach_session (session) if (session->state == BGP_STATE_ESTABLISHED)
  {
    if (withdraw)
      bgp_send_evpn_update_withdraw (session, route);
    else
      bgp_send_evpn_update_announce (session, route);
  }
}

clib_error_t *
bgp_ctl_evpn_mac_ip (u8 is_add, u8 *mac, ip4_address_t *ip, u32 vni, u32 ethernet_tag,
		     ip4_address_t *next_hop)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_t route = { 0 }, *r;
  int i, found = 0;

  if (!vni || vni > 0xFFFFFF)
    return clib_error_return (0, "VNI required (1-16777215)");
  if (is_add && (!next_hop || !next_hop->as_u32))
    return clib_error_return (0, "next-hop required");

  route.route_type = route.mac_ip.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;
  route.mac_ip.rd_hi = bm->router_id;
  route.mac_ip.rd_lo = bgp_evpn_rd_number (vni);
  route.mac_ip.ethernet_tag = ethernet_tag;
  clib_memcpy (route.mac_ip.mac_addr, mac, 6);
  route.mac_ip.mac_len = 48;
  if (ip && ip->as_u32)
    {
      route.mac_ip.ip_len = 32;
      route.mac_ip.ip_addr.ip4 = *ip;
    }
  route.mac_ip.mpls_label = vni;
  route.mac_ip.vni = vni;
  if (next_hop)
    route.mac_ip.next_hop = *next_hop;

  bgp_main_thread_lock ();
  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      r = vec_elt_at_index (bm->evpn_route_pool, i);
      if (r->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT && !r->mac_ip.learned &&
	  r->mac_ip.vni == vni && !memcmp (r->mac_ip.mac_addr, mac, 6))
	{
	  /* Withdraw the NLRI that was announced, not one built from this
	   * request: a withdraw by MAC alone must remove a MAC+IP route, and
	   * a replacement with another IP or tag is a different NLRI. */
	  bgp_evpn_route_t old = *r;
	  vec_del1 (bm->evpn_route_pool, i);
	  found = 1;
	  if (!is_add || old.mac_ip.ip_len != route.mac_ip.ip_len ||
	      old.mac_ip.ip_addr.ip4.as_u32 != route.mac_ip.ip_addr.ip4.as_u32 ||
	      old.mac_ip.ethernet_tag != route.mac_ip.ethernet_tag ||
	      old.mac_ip.rd_hi != route.mac_ip.rd_hi)
	    bgp_evpn_send_all (&old, 1);
	}
    }
  if (is_add)
    {
      vec_add1 (bm->evpn_route_pool, route);
      bgp_evpn_send_all (&route, 0);
    }
  bgp_main_thread_unlock ();

  if (!is_add && !found)
    return clib_error_return (0, "MAC/IP route not announced");
  return 0;
}

clib_error_t *
bgp_ctl_evpn_imet (u8 is_add, u32 vni, u32 ethernet_tag, ip4_address_t *originating_ip,
		   ip4_address_t *next_hop)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_t route = { 0 }, *r;
  int i, found = 0;

  if (!vni || vni > 0xFFFFFF)
    return clib_error_return (0, "VNI required (1-16777215)");
  if (!originating_ip || !originating_ip->as_u32)
    return clib_error_return (0, "originating-ip required");
  if (is_add && (!next_hop || !next_hop->as_u32))
    return clib_error_return (0, "next-hop required");

  route.route_type = route.imet.route_type = BGP_EVPN_INCLUSIVE_MULTICAST;
  route.imet.rd_hi = bm->router_id;
  route.imet.rd_lo = bgp_evpn_rd_number (vni);
  route.imet.ethernet_tag = ethernet_tag;
  route.imet.ip_len = 32;
  route.imet.originating_router_ip = *originating_ip;
  route.imet.vni = vni;
  if (next_hop)
    route.imet.next_hop = *next_hop;

  bgp_main_thread_lock ();
  for (i = vec_len (bm->evpn_route_pool) - 1; i >= 0; i--)
    {
      r = vec_elt_at_index (bm->evpn_route_pool, i);
      if (r->route_type == BGP_EVPN_INCLUSIVE_MULTICAST && r->imet.vni == vni &&
	  r->imet.originating_router_ip.as_u32 == originating_ip->as_u32)
	{
	  /* Withdraw the announced NLRI (its RD or tag may differ). */
	  bgp_evpn_route_t old = *r;
	  vec_del1 (bm->evpn_route_pool, i);
	  found = 1;
	  if (!is_add || old.imet.ethernet_tag != route.imet.ethernet_tag ||
	      old.imet.rd_hi != route.imet.rd_hi)
	    bgp_evpn_send_all (&old, 1);
	}
    }
  if (is_add)
    {
      vec_add1 (bm->evpn_route_pool, route);
      bgp_evpn_send_all (&route, 0);
    }
  bgp_main_thread_unlock ();

  if (!is_add && !found)
    return clib_error_return (0, "IMET route not announced");
  return 0;
}

static clib_error_t *
bgp_evpn_mac_ip_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u8 mac[6], have_mac = 0;
  ip4_address_t ip = { 0 }, next_hop = { 0 };
  u32 vni = 0, ethernet_tag = 0, label = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "mac %U", unformat_ethernet_address, mac))
	have_mac = 1;
      else if (unformat (input, "ip %U", unformat_ip4_address, &ip))
	;
      else if (unformat (input, "vni %u", &vni))
	;
      else if (unformat (input, "tag %u", &ethernet_tag))
	;
      else if (unformat (input, "label %u", &label))
	; /* accepted for compatibility: the label carries the VNI */
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	;
      else
	return bgp_cli_unknown (input);
    }
  (void) label; /* accepted for compatibility: the label carries the VNI */
  if (!have_mac)
    return clib_error_return (0, "MAC address required");
  return bgp_ctl_evpn_mac_ip (!cmd->function_arg, mac, &ip, vni, ethernet_tag, &next_hop);
}

VLIB_CLI_COMMAND (bgp_announce_evpn_mac_ip_command, static) = {
  .path = "bgp evpn announce mac-ip",
  .short_help = "bgp evpn announce mac-ip "
		"mac <mac> [ip <ip>] vni <vni> "
		"[tag <tag>] [label <label>] next-hop <ip>",
  .function = bgp_evpn_mac_ip_command_fn,
  .function_arg = 0,
};
VLIB_CLI_COMMAND (bgp_withdraw_evpn_mac_ip_command, static) = {
  .path = "bgp evpn withdraw mac-ip",
  .short_help = "bgp evpn withdraw mac-ip "
		"mac <mac> [ip <ip>] vni <vni> "
		"[tag <tag>] [label <label>]",
  .function = bgp_evpn_mac_ip_command_fn,
  .function_arg = 1,
};
static clib_error_t *
bgp_evpn_imet_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  ip4_address_t orig = { 0 }, next_hop = { 0 };
  u32 vni = 0, ethernet_tag = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "vni %u", &vni))
	;
      else if (unformat (input, "tag %u", &ethernet_tag))
	;
      else if (unformat (input, "originating-ip %U", unformat_ip4_address, &orig))
	;
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_evpn_imet (!cmd->function_arg, vni, ethernet_tag, &orig, &next_hop);
}

VLIB_CLI_COMMAND (bgp_announce_evpn_imet_command, static) = {
  .path = "bgp evpn announce imet",
  .short_help = "bgp evpn announce imet "
		"vni <vni> [tag <tag>] "
		"originating-ip <ip> next-hop <ip>",
  .function = bgp_evpn_imet_command_fn,
  .function_arg = 0,
};
VLIB_CLI_COMMAND (bgp_withdraw_evpn_imet_command, static) = {
  .path = "bgp evpn withdraw imet",
  .short_help = "bgp evpn withdraw imet "
		"vni <vni> [tag <tag>] "
		"originating-ip <ip>",
  .function = bgp_evpn_imet_command_fn,
  .function_arg = 1,
};
BGP_CLI (bgp_clear_session_command, "clear bgp session",
	 "clear bgp session <peer-addr> [message <text>]")
{
  ip46_address_t addr = { 0 };
  clib_error_t *err;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "remote address required");
  bgp_cli_shutdown_msg (input);
  err = bgp_ctl_peer_clear (&addr);
  vec_free (bgp_get_main ()->shutdown_msg);
  if (err)
    return err;
  vlib_cli_output (vm, "Clearing BGP session to %U", format_bgp_addr, &addr);
  return 0;
}

BGP_CLI (bgp_clear_all_sessions_command, "clear bgp sessions all", "clear bgp sessions all")
{
  return bgp_ctl_peer_clear (0);
}

/* Like every peer withdrawing: the FIB and the other peers follow. */
clib_error_t *
bgp_ctl_clear_rib (u32 *n_routes)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *session;

  if (!bgp_is_enabled ())
    return clib_error_return (0, "BGP is not enabled");
  *n_routes = bm->rib_table.n_routes;
  bgp_main_thread_lock ();
  bgp_foreach_session (session) bgp_rib_cleanup_peer_routes (session->session_index);
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_clear_rib_command, "clear bgp rib", "clear bgp rib")
{
  clib_error_t *err;
  u32 n;

  if ((err = bgp_ctl_clear_rib (&n)))
    return err;
  vlib_cli_output (vm, "Cleared %u routes from BGP RIB", n);
  return 0;
}

/* The bgp { } startup stanza is parsed in bgp_config.c. */

static clib_error_t *
bgp_init (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();

  bm->local_as = 0;
  bm->router_id = 0;
  bm->enable_from_config = 0;
  bgp_get_main ()->log_class = vlib_log_register_class ("bgp", 0);

  /* EVPN import needs a matching route target by default: the auto RT
   * <AS>:<VNI> is in every VNI's import set. */
  bm->evpn_auto_rt_import = 1;

  /* Memory guard rail defaults and the bgp/limits log class */
  bgp_limits_init ();

  /* The lock and indices that configuration touches, set up once here and
   * not in "bgp enable": router-id, VNI maps and the rest may be configured
   * before BGP is enabled (startup config, control plane), and they queue
   * L2 work under evpn_l2_lock. Initializing the lock again on re-enable
   * would also leak the old one. */
  bgp_evpn_l2_init (bm);
  bgp_evpn_dataplane_detect (bm);
  bgp_evpn_bd_init (bm);

  /* Initialize API */
  clib_error_t *err = bgp_api_init (vm);
  if (err)
    return err;

  bm->is_init = 1;

  vlib_log_info (bgp_get_main ()->log_class,
		 "BGP plugin initialized (use 'bgp enable' to activate)");

  return NULL;
}

VLIB_INIT_FUNCTION (bgp_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "BGP with L2VPN EVPN, IPv4 and IPv6 unicast",
  /* Load (and initialize) after the vxlan plugin, whose tunnel API the EVPN
   * dataplane uses. If it is not installed VPP logs the missing constraint
   * and loads this plugin anyway: BGP then runs as a speaker only (see
   * bgp_evpn_dataplane_detect). MPLS is part of libvnet, always loaded
   * first. */
  .load_after = "vxlan_plugin.so",
};
