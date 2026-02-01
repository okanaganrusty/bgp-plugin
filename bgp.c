#include <bgp/bgp.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/ethernet/ethernet.h>

bgp_main_t bgp_main;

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
  bgp_main_t *bm = &bgp_main;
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

  vlib_log_debug (bgp_main.log_class, "Attempting to attach to VPP session layer");

  if (vnet_application_attach (a))
    {
      vec_free (a->name);
      vlib_log_warn (bgp_main.log_class, "Failed to attach BGP application to VPP session layer");
      return -1;
    }

  bm->app_index = a->app_index;
  vec_free (a->name);

  vlib_log_info (bgp_main.log_class, "Attached BGP to VPP (app_index=%u %u)", bm->app_index);

  return 0;
}

static int
bgp_listen (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;
  vnet_listen_args_t _a, *a = &_a;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;

  clib_memset (a, 0, sizeof (*a));

  sep.transport_proto = TRANSPORT_PROTO_TCP;
  sep.port = clib_host_to_net_u16 (BGP_PORT);
  sep.is_ip4 = 1;
  clib_memset (&sep.ip.ip4, 0, sizeof (sep.ip.ip4));

  a->sep_ext = sep;
  a->app_index = bm->app_index;
  a->wrk_map_index =
    0; /* Always use worker 0 for listener - session layer will distribute connections */

  vlib_log_debug (bgp_main.log_class, "Calling vnet_listen with app_index=%u, wrk_map_index=%u",
		  bm->app_index, a->wrk_map_index);

  int rv = vnet_listen (a);
  if (rv)
    {
      vlib_log_warn (bgp_main.log_class, "Failed on vnet_listen with error code: %d", rv);
      return -1;
    }

  bm->listener_handle = a->handle;
  return 0;
}

clib_error_t *
bgp_enable (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;
  session_main_t *sm = &session_main;
  session_enable_disable_args_t session_args = { 0 };

  if (bm->app_index != (u32) ~0)
    return clib_error_return (0, "BGP is already enabled");

  /* Ensure session layer is enabled */
  if (!sm->is_enabled)
    {
      session_args.is_en = 1;
      session_args.rt_engine_type = RT_BACKEND_ENGINE_DISABLE;

      if (vnet_session_enable_disable (vm, &session_args) != 0)
	return clib_error_return (0, "Failed to enable session layer");

      vlib_log_info (bgp_main.log_class, "Session layer enabled for BGP");
    }
  else
    {
      vlib_log_info (bgp_main.log_class, "Session layer already enabled");
    }

  /* BGP runs on all worker threads as async background app */
  /* Includes main thread (0) + all worker threads */
  vec_validate (bm->wrk, vlib_get_n_threads () - 1);

  /* Initialize per-worker event queues and session pools */
  bgp_worker_t *wrk;
  vec_foreach (wrk, bm->wrk)
    {
      u32 thread_index = wrk - bm->wrk;
      wrk->vpp_event_queue = session_main_get_vpp_event_queue (thread_index);

      /* Initialize session pool for this worker */
      if (!wrk->session_pool)
	{
	  pool_init_fixed (wrk->session_pool, 256);
	}

      vlib_log_debug (bgp_main.log_class, "Initialized event queue for worker %u (queue=%p)",
		      thread_index, wrk->vpp_event_queue);
    }

  /* Initialize RIB */
  bgp_rib_init (bm);

  /* Attach to VPP */
  if (bgp_attach_to_vpp (vm))
    {
      vlib_log_debug (bgp_main.log_class, "Failed to attach application to VPP");
      return clib_error_return (0, "Failed to attach to vpp");
    }

  vlib_log_info (bgp_main.log_class, "BGP attached to VPP (app_index=%u %u)", bm->app_index);

  /* Start listening - VPP automatically handles multi-worker with IS_BUILTIN flag */
  if (bgp_listen (vm))
    return clib_error_return (0, "Failed to start listener");

  /* Start the BGP process node (runs on main thread for FIB sync and timers) */
  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) "bgp-process");
  if (node)
    {
      vlib_node_set_state (vm, node->index, VLIB_NODE_STATE_POLLING);
      vlib_start_process (vm, node->runtime_index);
      vlib_log_info (bgp_main.log_class, "BGP process node started");
    }
  else
    {
      return clib_error_return (0, "BGP process node not found");
    }

  vlib_log_info (bgp_main.log_class, "BGP plugin enabled with multi-worker support");

  return 0;
}

clib_error_t *
bgp_disable (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;
  vnet_app_detach_args_t _da, *da = &_da;

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "BGP is not enabled, not disabling");

  /* Stop the BGP process node */
  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) "bgp-process");
  if (node)
    {
      vlib_node_set_state (vm, node->index, VLIB_NODE_STATE_DISABLED);
      vlib_log_info (bgp_main.log_class, "BGP process node stopped");

      /* Remove all BGP-installed routes from FIB */
      bgp_rib_clear_fib ();
    }

  /* Cleanup RIB */
  bgp_rib_cleanup (bm);

  /* Detach from VPP */
  da->app_index = bm->app_index;
  da->api_client_index = ~0;
  vnet_application_detach (da);

  bm->app_index = ~0;
  vec_free (bm->wrk);

  vlib_log_info (bgp_main.log_class, "BGP plugin is disabled");

  return 0;
}

static clib_error_t *
bgp_enable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  return bgp_enable (vm);
}

VLIB_CLI_COMMAND (bgp_enable_command, static) = {
  .path = "bgp enable",
  .short_help = "bgp enable",
  .function = bgp_enable_command_fn,
};

static clib_error_t *
bgp_disable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  return bgp_disable (vm);
}

VLIB_CLI_COMMAND (bgp_disable_command, static) = {
  .path = "bgp disable",
  .short_help = "bgp disable",
  .function = bgp_disable_command_fn,
};

/**
 * @brief Validate peer configuration before adding
 * Checks IP address validity, reachability via FIB, and reserved addresses
 */
static clib_error_t *
bgp_validate_peer_config (ip4_address_t *remote_addr, u32 remote_as, ip4_address_t *local_addr)
{
  fib_prefix_t prefix;
  fib_node_index_t fei;
  u32 fib_index;

  /* Check remote address is not zero */
  if (remote_addr->as_u32 == 0)
    return clib_error_return (0, "remote address cannot be 0.0.0.0");

  /* Check remote address is not broadcast */
  if (remote_addr->as_u32 == 0xFFFFFFFF)
    return clib_error_return (0, "remote address cannot be 255.255.255.255");

  /* Check remote address is not loopback (127.0.0.0/8) */
  if (remote_addr->as_u8[0] == 127)
    return clib_error_return (0, "remote address cannot be loopback (127.0.0.0/8)");

  /* Check remote address is not multicast (224.0.0.0/4) */
  if ((remote_addr->as_u8[0] & 0xF0) == 0xE0)
    return clib_error_return (0, "remote address cannot be multicast (224.0.0.0/4)");

  /* Check AS number is valid (0 is reserved, 23456 is AS_TRANS) */
  if (remote_as == 0)
    return clib_error_return (0, "remote AS cannot be 0");

  if (remote_as > 4294967295)
    return clib_error_return (0, "remote AS exceeds maximum value");

  /* Check if we have a route to the peer in the FIB */
  /* Use FIB index 0 (default table) for now */
  fib_index = 0;

  clib_memset (&prefix, 0, sizeof (prefix));
  prefix.fp_proto = FIB_PROTOCOL_IP4;
  prefix.fp_len = 32;
  prefix.fp_addr.ip4.as_u32 = remote_addr->as_u32;

  /* Look up the peer address in the FIB */
  fei = fib_table_lookup (fib_index, &prefix);

  /* Check if route exists and is resolved */
  if (fei == FIB_NODE_INDEX_INVALID)
    return clib_error_return (0, "no route to peer address %U in FIB", format_ip4_address,
			      remote_addr);

  if (!fib_entry_is_resolved (fei))
    return clib_error_return (0, "route to peer address %U is not resolved", format_ip4_address,
			      remote_addr);

  /* Validate local address if specified */
  if (local_addr && local_addr->as_u32 != 0)
    {
      /* Check local address is not multicast or broadcast */
      if ((local_addr->as_u8[0] & 0xF0) == 0xE0)
	return clib_error_return (0, "local address cannot be multicast");

      if (local_addr->as_u32 == 0xFFFFFFFF)
	return clib_error_return (0, "local address cannot be broadcast");
    }

  return 0;
}

static clib_error_t *
bgp_config_add_peer_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_config_t *peer;
  ip4_address_t remote_addr, local_addr;
  u32 remote_as = 0, local_as = 0;
  u32 sw_if_index = ~0;
  u8 connection_mode = BGP_CONN_MODE_ACTIVE;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));
  clib_memset (&local_addr, 0, sizeof (local_addr));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "remote %U", unformat_ip4_address, &remote_addr))
	;
      else if (unformat (input, "local %U", unformat_ip4_address, &local_addr))
	;
      else if (unformat (input, "remote-as %u", &remote_as))
	;
      else if (unformat (input, "local-as %u", &local_as))
	;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface, vnet_get_main (),
			 &sw_if_index))
	;
      else if (unformat (input, "mode active"))
	connection_mode = BGP_CONN_MODE_ACTIVE;
      else if (unformat (input, "mode passive"))
	connection_mode = BGP_CONN_MODE_PASSIVE;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (remote_addr.as_u32 == 0)
    return clib_error_return (0, "remote address required");

  if (remote_as == 0)
    return clib_error_return (0, "remote AS required");

  /* Validate peer configuration before adding */
  clib_error_t *err =
    bgp_validate_peer_config (&remote_addr, remote_as, local_addr.as_u32 ? &local_addr : NULL);
  if (err)
    return err;

  /* Add peer configuration */
  vec_add2 (bm->peers, peer, 1);
  clib_memcpy (&peer->remote_addr, &remote_addr, sizeof (remote_addr));
  clib_memcpy (&peer->local_addr, &local_addr, sizeof (local_addr));
  peer->remote_as = remote_as;
  peer->local_as = local_as ? local_as : bm->local_as;
  peer->hold_time = BGP_HOLD_TIME_DEFAULT;
  peer->keepalive_time = BGP_KEEPALIVE_TIME_DEFAULT;
  peer->connect_retry_time = BGP_CONNECT_RETRY_TIME_DEFAULT;
  peer->sw_if_index = sw_if_index;
  peer->connection_mode = connection_mode;
  peer->enabled = 0;
  peer->redistribute_flags = 0;
  peer->soft_reconfig_inbound = 0;

  vlib_cli_output (vm, "Added BGP peer %U AS %u (mode: %U)", format_ip4_address, &remote_addr,
		   remote_as, format_bgp_conn_mode, connection_mode);

  return 0;
}

VLIB_CLI_COMMAND (bgp_config_add_peer_command, static) = {
  .path = "bgp peer add",
  .short_help = "bgp peer add remote <addr> remote-as <asn> [local <addr>] "
		"[local-as <asn>] [interface <name>] [mode <active|passive>]",
  .function = bgp_config_add_peer_command_fn,
};

static clib_error_t *
bgp_peer_connect_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u8 found = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  peer->enabled = 1;

	  /* Only actively connect for active mode peers */
	  if (peer->connection_mode == BGP_CONN_MODE_ACTIVE)
	    {
	      if (bgp_session_connect (vm, peer) < 0)
		return clib_error_return (0, "failed to connect to peer");

	      vlib_cli_output (vm, "Connecting to BGP peer %U", format_ip4_address, &remote_addr);
	    }
	  else
	    {
	      vlib_cli_output (vm, "BGP peer %U enabled in passive mode - waiting for connection",
			       format_ip4_address, &remote_addr);
	    }
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_connect_command, static) = {
  .path = "bgp peer connect",
  .short_help = "bgp peer connect <addr>",
  .function = bgp_peer_connect_command_fn,
};

static clib_error_t *
bgp_peer_delete_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u32 peer_index = ~0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Find the peer */
  vec_foreach_index (peer_index, bm->peers)
    {
      peer = vec_elt_at_index (bm->peers, peer_index);
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  vlib_cli_output (vm, "Deleted BGP peer %U", format_ip4_address, &remote_addr);
	  vec_delete (bm->peers, 1, peer_index);
	  return 0;
	}
    }

  return clib_error_return (0, "peer not found");
}

VLIB_CLI_COMMAND (bgp_peer_delete_command, static) = {
  .path = "bgp peer delete",
  .short_help = "bgp peer delete <addr>",
  .function = bgp_peer_delete_command_fn,
};

static clib_error_t *
bgp_peer_mode_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  bgp_conn_mode_t new_mode = BGP_CONN_MODE_ACTIVE;
  u8 found = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_ip4_address, &remote_addr))
	;
      else if (unformat (input, "active"))
	new_mode = BGP_CONN_MODE_ACTIVE;
      else if (unformat (input, "passive"))
	new_mode = BGP_CONN_MODE_PASSIVE;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (remote_addr.as_u32 == 0)
    return clib_error_return (0, "remote address required");

  /* Find and update the peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  peer->connection_mode = new_mode;
	  vlib_cli_output (vm, "BGP peer %U mode changed to %U", format_ip4_address, &remote_addr,
			   format_bgp_conn_mode, new_mode);
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_mode_command, static) = {
  .path = "bgp peer mode",
  .short_help = "bgp peer mode <addr> <active|passive>",
  .function = bgp_peer_mode_command_fn,
};

static clib_error_t *
bgp_peer_enable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u8 found = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Find and enable the peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  peer->enabled = 1;
	  vlib_cli_output (vm, "BGP peer %U enabled", format_ip4_address, &remote_addr);

	  /* Check if there's already a session for this peer */
	  bgp_worker_t *wrk;
	  bgp_session_t *session;
	  u8 has_session = 0;
	  vec_foreach (wrk, bm->wrk)
	    {
	      pool_foreach (session, wrk->session_pool)
		{
		  if (session->remote_addr.as_u32 == remote_addr.as_u32)
		    {
		      has_session = 1;
		      break;
		    }
		}
	      if (has_session)
		break;
	    }

	  /* If in active mode and no existing session, initiate connection */
	  if (peer->connection_mode == BGP_CONN_MODE_ACTIVE && !has_session)
	    {
	      if (bgp_session_connect (vm, peer) < 0)
		vlib_cli_output (vm, "Failed to initiate connection to peer %U", format_ip4_address,
				 &remote_addr);
	    }
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_enable_command, static) = {
  .path = "bgp peer enable",
  .short_help = "bgp peer enable <addr>",
  .function = bgp_peer_enable_command_fn,
};

static clib_error_t *
bgp_peer_disable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u8 found = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Find and disable the peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  peer->enabled = 0;
	  vlib_cli_output (vm, "BGP peer %U disabled", format_ip4_address, &remote_addr);

	  /* Close any existing session */
	  bgp_worker_t *wrk;
	  bgp_session_t *session_to_close = NULL;

	  vec_foreach (wrk, bm->wrk)
	    {
	      bgp_session_t *session;
	      pool_foreach (session, wrk->session_pool)
		{
		  if (session->remote_addr.as_u32 == remote_addr.as_u32)
		    {
		      session_to_close = session;
		      break;
		    }
		}
	      if (session_to_close)
		break;
	    }

	  /* Now close and free the session outside the loop */
	  if (session_to_close)
	    {
	      if (session_to_close->vpp_session_handle != SESSION_INVALID_HANDLE)
		{
		  u32 thread_index =
		    session_thread_from_handle (session_to_close->vpp_session_handle);
		  u32 session_index =
		    session_index_from_handle (session_to_close->vpp_session_handle);
		  session_t *s = session_get_if_valid (session_index, thread_index);
		  if (s)
		    session_transport_close (s);
		}
	      bgp_session_free (session_to_close);
	    }
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_disable_command, static) = {
  .path = "bgp peer disable",
  .short_help = "bgp peer disable <addr>",
  .function = bgp_peer_disable_command_fn,
};

static clib_error_t *
bgp_config_local_as_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  u32 local_as = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%u", &local_as))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (local_as == 0)
    return clib_error_return (0, "AS number required");

  bm->local_as = local_as;
  vlib_cli_output (vm, "Set local AS to %u", local_as);

  return 0;
}

VLIB_CLI_COMMAND (bgp_config_local_as_command, static) = {
  .path = "bgp local-as",
  .short_help = "bgp local-as <asn>",
  .function = bgp_config_local_as_command_fn,
};

static clib_error_t *
bgp_config_router_id_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t router_id;

  if (!unformat (input, "%U", unformat_ip4_address, &router_id))
    return clib_error_return (0, "invalid router-id");

  bm->router_id = router_id.as_u32;
  vlib_cli_output (vm, "Set router ID to %U", format_ip4_address, &router_id);

  return 0;
}

VLIB_CLI_COMMAND (bgp_config_router_id_command, static) = {
  .path = "bgp router-id",
  .short_help = "bgp router-id <address>",
  .function = bgp_config_router_id_command_fn,
};

static clib_error_t *
bgp_peer_redistribute_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u8 found = 0;
  u8 connected = 0, static_routes = 0;
  u8 no_flag = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_ip4_address, &remote_addr))
	;
      else if (unformat (input, "connected"))
	connected = 1;
      else if (unformat (input, "static"))
	static_routes = 1;
      else if (unformat (input, "no"))
	no_flag = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (remote_addr.as_u32 == 0)
    return clib_error_return (0, "remote address required");

  if (!connected && !static_routes)
    return clib_error_return (0, "must specify 'connected' or 'static'");

  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;

	  if (no_flag)
	    {
	      if (connected)
		peer->redistribute_flags &= ~BGP_REDISTRIBUTE_CONNECTED;
	      if (static_routes)
		peer->redistribute_flags &= ~BGP_REDISTRIBUTE_STATIC;
	      vlib_cli_output (vm, "Disabled redistribution for peer %U", format_ip4_address,
			       &remote_addr);
	    }
	  else
	    {
	      if (connected)
		peer->redistribute_flags |= BGP_REDISTRIBUTE_CONNECTED;
	      if (static_routes)
		peer->redistribute_flags |= BGP_REDISTRIBUTE_STATIC;
	      vlib_cli_output (vm, "Enabled redistribution for peer %U", format_ip4_address,
			       &remote_addr);
	    }
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_redistribute_command, static) = {
  .path = "bgp peer redistribute",
  .short_help = "bgp peer redistribute <addr> [connected] [static] [no]",
  .function = bgp_peer_redistribute_command_fn,
};

static clib_error_t *
bgp_peer_soft_reconfig_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  u8 found = 0;
  u8 enable = 1;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_ip4_address, &remote_addr))
	;
      else if (unformat (input, "inbound"))
	; /* Already the default */
      else if (unformat (input, "no"))
	enable = 0;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (remote_addr.as_u32 == 0)
    return clib_error_return (0, "remote address required");

  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  peer->soft_reconfig_inbound = enable ? 1 : 0;

	  if (enable)
	    vlib_cli_output (vm, "Enabled soft-reconfiguration inbound for peer %U",
			     format_ip4_address, &remote_addr);
	  else
	    vlib_cli_output (vm, "Disabled soft-reconfiguration inbound for peer %U",
			     format_ip4_address, &remote_addr);
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  return 0;
}

VLIB_CLI_COMMAND (bgp_peer_soft_reconfig_command, static) = {
  .path = "bgp peer soft-reconfiguration",
  .short_help = "bgp peer soft-reconfiguration <addr> inbound [no]",
  .function = bgp_peer_soft_reconfig_command_fn,
};

static clib_error_t *
bgp_send_route_refresh_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr = { 0 };
  u16 afi = BGP_AFI_IPV4;
  u8 safi = BGP_SAFI_UNICAST;
  u8 found = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_ip4_address, &remote_addr))
	;
      else if (unformat (input, "ipv4-unicast"))
	{
	  afi = BGP_AFI_IPV4;
	  safi = BGP_SAFI_UNICAST;
	}
      else if (unformat (input, "l2vpn-evpn"))
	{
	  afi = BGP_AFI_L2VPN;
	  safi = BGP_SAFI_EVPN;
	}
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (remote_addr.as_u32 == 0)
    return clib_error_return (0, "remote address required");

  /* Find session for peer */
  bgp_worker_t *wrk;
  bgp_session_t *session;

  vec_foreach (wrk, bm->wrk)
    {
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == remote_addr.as_u32 &&
	      session->state == BGP_STATE_ESTABLISHED)
	    {
	      found = 1;
	      bgp_send_route_refresh (session, afi, safi);
	      vlib_cli_output (vm, "Sent ROUTE-REFRESH to %U (AFI=%u, SAFI=%u)", format_ip4_address,
			       &remote_addr, afi, safi);
	      break;
	    }
	}
      if (found)
	break;
    }

  if (!found)
    return clib_error_return (0, "peer not found or not established");

  return 0;
}

VLIB_CLI_COMMAND (bgp_send_route_refresh_command, static) = {
  .path = "bgp send route-refresh",
  .short_help = "bgp send route-refresh <addr> [ipv4-unicast|l2vpn-evpn]",
  .function = bgp_send_route_refresh_command_fn,
};

static clib_error_t *
bgp_announce_prefix_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_prefix_t *prefix;
  ip4_address_t pfx, next_hop;
  u32 pfx_len = 0;

  clib_memset (&pfx, 0, sizeof (pfx));
  clib_memset (&next_hop, 0, sizeof (next_hop));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U/%u", unformat_ip4_address, &pfx, &pfx_len))
	;
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (pfx.as_u32 == 0 || pfx_len == 0)
    return clib_error_return (0, "prefix required");

  /* Add to prefix pool */
  vec_add2 (bm->prefix_pool, prefix, 1);
  clib_memcpy (&prefix->prefix, &pfx, sizeof (pfx));
  prefix->prefix_len = pfx_len;
  clib_memcpy (&prefix->next_hop, &next_hop, sizeof (next_hop));
  prefix->local_pref = 100;
  prefix->origin = 0; /* IGP */

  vlib_cli_output (vm, "Announced prefix %U/%u next-hop %U", format_ip4_address, &pfx, pfx_len,
		   format_ip4_address, &next_hop);

  /* TODO: Send UPDATE to all established peers */

  return 0;
}

VLIB_CLI_COMMAND (bgp_announce_prefix_command, static) = {
  .path = "bgp announce",
  .short_help = "bgp announce <prefix>/<len> [next-hop <addr>]",
  .function = bgp_announce_prefix_command_fn,
};

/* Route map lookup helper */
bgp_evpn_route_map_t *
bgp_route_map_find (u8 *name)
{
  bgp_main_t *bm = &bgp_main;
  bgp_evpn_route_map_t *rm;

  vec_foreach (rm, bm->evpn_route_maps)
    {
      if (vec_len (rm->name) == vec_len (name) && memcmp (rm->name, name, vec_len (name)) == 0)
	return rm;
    }
  return NULL;
}

/* VNI/BD mapping lookup */
bgp_vni_bd_map_t *
bgp_vni_bd_map_find (u32 bd_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vni_bd_map_t *map;

  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->bd_id == bd_id)
	return map;
    }
  return NULL;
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

/* Configure VNI to bridge domain mapping */
static clib_error_t *
bgp_vni_bd_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 vni = 0, bd_id = 0;
  u8 *route_map_name = 0;
  u32 sw_if_index = ~0;
  bgp_vni_bd_map_t *map;
  bgp_evpn_route_map_t *rm;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      // Our command is "bgp l2vpn evpn vni <vni> bd <bd-id> [route-map <name>] [originator
      // <interface>]"
      if (unformat (input, "%u", &vni))
	;
      else if (unformat (input, "bd %u", &bd_id))
	;
      else if (unformat (input, "route-map %s", &route_map_name))
	;
      else if (unformat (input, "originator %U", unformat_vnet_sw_interface, vnm, &sw_if_index))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (vni == 0 || bd_id == 0)
    return clib_error_return (0, "vni and bd required");

  /* Find or create mapping */
  map = bgp_vni_bd_map_find (bd_id);
  if (!map)
    {
      vec_add2 (bm->vni_bd_maps, map, 1);
      map->bd_id = bd_id;
      map->originating_if_index = ~0;

      /* If this is the first VNI mapping, enable L2 MAC learning events */
      if (vec_len (bm->vni_bd_maps) == 1)
	{
	  clib_error_t *error = bgp_l2_mac_enable ();
	  if (error)
	    {
	      vlib_cli_output (vm, "Warning: Failed to enable L2 MAC events: %U", format_clib_error,
			       error);
	      clib_error_free (error);
	    }
	  else
	    {
	      vlib_cli_output (vm, "Enabled L2 MAC learning event monitoring");
	    }
	}
    }

  map->vni = vni;

  if (sw_if_index != ~0)
    {
      /* Verify interface exists and has an IP */
      ip4_address_t test_addr;
      if (bgp_get_ip_from_interface (sw_if_index, &test_addr) < 0)
	return clib_error_return (0, "interface has no IPv4 address");

      map->originating_if_index = sw_if_index;
      vlib_cli_output (vm, "Using IP %U from interface", format_ip4_address, &test_addr);
    }

  /* Attach route-map if specified */
  if (route_map_name)
    {
      rm = bgp_route_map_find (route_map_name);
      if (!rm)
	{
	  vec_free (route_map_name);
	  return clib_error_return (0, "route-map not found");
	}
      map->route_map = rm;
      vec_free (route_map_name);
    }

  vlib_cli_output (vm, "Configured VNI %u for bridge-domain %u", vni, bd_id);

  return 0;
}

VLIB_CLI_COMMAND (bgp_vni_bd_command, static) = {
  .path = "bgp l2vpn evpn vni",
  .short_help = "bgp l2vpn evpn vni <vni> bd <bd-id> [route-map <name>] [originator <interface>]",
  .function = bgp_vni_bd_command_fn,
};

/* Announce EVPN Type 3 route for a bridge domain */
void
bgp_announce_evpn_type3_for_bd (vlib_main_t *vm, u32 bd_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vni_bd_map_t *map;
  bgp_evpn_route_t *route;
  bgp_worker_t *wrk;
  bgp_session_t *session;

  /* Find VNI mapping for this bridge domain */
  map = bgp_vni_bd_map_find (bd_id);
  if (!map)
    {
      vlib_log_warn (bgp_main.log_class, "No VNI mapping found for bridge-domain %u", bd_id);
      return;
    }

  /* Create EVPN Type 3 route */
  vec_add2 (bm->evpn_route_pool, route, 1);
  clib_memset (route, 0, sizeof (*route));

  route->route_type = BGP_EVPN_INCLUSIVE_MULTICAST;
  route->imet.route_type = BGP_EVPN_INCLUSIVE_MULTICAST;

  /* Route Distinguisher: router-id:VNI */
  route->imet.rd_hi = bm->router_id;
  route->imet.rd_lo = map->vni;

  route->imet.ethernet_tag = 0;
  route->imet.ip_len = 32;

  /* Resolve originating router IP from interface or use router-id */
  if (map->originating_if_index != ~0)
    {
      if (bgp_get_ip_from_interface (map->originating_if_index,
				     &route->imet.originating_router_ip) < 0)
	{
	  vlib_log_warn (bgp_main.log_class, "Failed to get IP from interface, using router-id");
	  clib_memcpy (&route->imet.originating_router_ip, &bm->router_id, sizeof (ip4_address_t));
	}
    }
  else
    {
      clib_memcpy (&route->imet.originating_router_ip, &bm->router_id, sizeof (ip4_address_t));
    }

  route->imet.vni = map->vni;
  route->imet.local_pref = 100;
  route->imet.origin = 0;

  clib_memcpy (&route->imet.next_hop, &route->imet.originating_router_ip, sizeof (ip4_address_t));

  vlib_log_info (bgp_main.log_class, "Announcing EVPN Type 3 for BD %u, VNI %u, originator %U",
		 bd_id, map->vni, format_ip4_address, &route->imet.originating_router_ip);

  /* Send to all established peers */
  vec_foreach (wrk, bm->wrk)
    {
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->state == BGP_STATE_ESTABLISHED)
	    {
	      bgp_send_evpn_update_announce (session, route);
	    }
	}
    }
}

/* Announce EVPN routes for bridge domain */
static clib_error_t *
bgp_announce_evpn_bd_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 bd_id = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "bd %u", &bd_id))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (bd_id == 0)
    return clib_error_return (0, "bridge-domain id required");

  bgp_announce_evpn_type3_for_bd (vm, bd_id);
  vlib_cli_output (vm, "Announced EVPN routes for bridge-domain %u", bd_id);

  return 0;
}

VLIB_CLI_COMMAND (bgp_announce_evpn_bd_command, static) = {
  .path = "bgp l2vpn evpn announce",
  .short_help = "bgp l2vpn evpn announce bd <bd-id>",
  .function = bgp_announce_evpn_bd_command_fn,
};

/* Store received route in adj-RIB-in for soft-reconfiguration */
void
bgp_store_adj_rib_in (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
		      ip4_address_t *next_hop, u32 local_pref, u8 origin, u32 *as_path)
{
  bgp_rib_entry_t *entry;

  /* Allocate pool if not yet created */
  if (!session->adj_rib_in)
    {
      pool_init_fixed (session->adj_rib_in, 1024);
    }

  /* Check if route already exists */
  pool_foreach (entry, session->adj_rib_in)
    {
      if (entry->prefix.as_u32 == prefix->as_u32 && entry->prefix_len == prefix_len)
	{
	  /* Update existing entry */
	  clib_memcpy (&entry->next_hop, next_hop, sizeof (ip4_address_t));
	  entry->local_pref = local_pref;
	  entry->origin = origin;
	  entry->timestamp = vlib_time_now (vlib_get_main ());
	  return;
	}
    }

  /* Add new entry */
  pool_get (session->adj_rib_in, entry);
  clib_memset (entry, 0, sizeof (*entry));
  clib_memcpy (&entry->prefix, prefix, sizeof (ip4_address_t));
  entry->prefix_len = prefix_len;
  clib_memcpy (&entry->next_hop, next_hop, sizeof (ip4_address_t));
  entry->local_pref = local_pref;
  entry->origin = origin;
  entry->timestamp = vlib_time_now (vlib_get_main ());
  entry->flags = BGP_RIB_FLAG_VALID;

  vlib_log_info (bgp_main.log_class, "Stored route in adj-RIB-in: %U/%u via %U", format_ip4_address,
		 prefix, prefix_len, format_ip4_address, next_hop);
}

/* Process adj-RIB-in entries (re-apply policies) */
static clib_error_t *
bgp_clear_soft_inbound_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  bgp_worker_t *wrk;
  bgp_session_t *session;
  bgp_rib_entry_t *entry;
  u8 found = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Find peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found = 1;
	  break;
	}
    }

  if (!found)
    return clib_error_return (0, "peer not found");

  if (!peer->soft_reconfig_inbound)
    return clib_error_return (0, "soft-reconfiguration inbound not enabled for peer");

  /* Find session for this peer */
  u8 found_session = 0;
  vec_foreach (wrk, bm->wrk)
    {
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == remote_addr.as_u32)
	    {
	      found_session = 1;

	      if (!session->adj_rib_in)
		{
		  vlib_cli_output (vm, "No stored routes for peer %U", format_ip4_address,
				   &remote_addr);
		  return 0;
		}

	      /* Reprocess all stored routes */
	      u32 count = 0;
	      pool_foreach (entry, session->adj_rib_in)
		{
		  /* Re-add to RIB (policies will be re-applied) */
		  bgp_rib_add_entry (&entry->prefix, entry->prefix_len, &entry->next_hop,
				     entry->local_pref, entry->origin, NULL, session->session_index,
				     BGP_RIB_SOURCE_PEER);
		  count++;
		}

	      vlib_cli_output (vm, "Soft reconfiguration inbound complete for peer %U (%u routes)",
			       format_ip4_address, &remote_addr, count);
	      break;
	    }
	}
      if (found_session)
	break;
    }

  if (!found_session)
    return clib_error_return (0, "no active session for peer");

  return 0;
}

VLIB_CLI_COMMAND (bgp_clear_soft_inbound_command, static) = {
  .path = "clear bgp soft",
  .short_help = "clear bgp soft <addr> inbound",
  .function = bgp_clear_soft_inbound_command_fn,
};

/* Collect and announce connected routes for a peer */
void
bgp_redistribute_connected (vlib_main_t *vm, bgp_session_t *session, bgp_peer_config_t *peer)
{
  bgp_main_t *bm = &bgp_main;
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  vnet_sw_interface_t *si;
  vnet_hw_interface_t *hw;
  ip4_main_t *im4 = &ip4_main;
  ip4_address_t *address;
  ip_lookup_main_t *lm4 = &im4->lookup_main;
  ip_interface_address_t *ia;
  u8 is_loopback;
  bgp_prefix_t *prefix;
  extern vnet_device_class_t ethernet_simulated_device_class;

  if (!(peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED))
    return;

  vlib_log_debug (bgp_main.log_class,
		  "=== REDISTRIBUTE CONNECTED: Starting for peer %U ===", format_ip4_address,
		  &peer->remote_addr);

  /* Iterate through all interfaces and add to prefix pool */
  pool_foreach (si, im->sw_interfaces)
    {
      /* Check if this is a loopback interface by examining the hardware interface */
      is_loopback = 0;
      if (si->type == VNET_SW_INTERFACE_TYPE_HARDWARE)
	{
	  hw = vnet_get_hw_interface (vnm, si->hw_if_index);
	  if (hw && hw->dev_class_index == ethernet_simulated_device_class.index)
	    is_loopback = 1;
	}

      /* Skip down interfaces, but always include loopback interfaces */
      if (!(si->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) && !is_loopback)
	{
	  vlib_log_debug (bgp_main.log_class, "Skipping interface (down, not loopback)");
	  continue;
	}

      /* Get IPv4 addresses on this interface */
      foreach_ip_interface_address (
	lm4, ia, si->sw_if_index, 0, ({
	  address = ip_interface_address_get_address (lm4, ia);
	  u8 prefix_len = ia->address_length;
	  ip4_address_t network_prefix;
	  u32 mask_host;
	  u32 mask_net;
	  u8 found = 0;

	  if (prefix_len == 0)
	    mask_host = 0;
	  else if (prefix_len == 32)
	    mask_host = 0xFFFFFFFFu;
	  else
	    mask_host = ~((1u << (32 - prefix_len)) - 1);

	  mask_net = clib_host_to_net_u32 (mask_host);
	  network_prefix.as_u32 = address->as_u32 & mask_net;

	  vlib_log_debug (bgp_main.log_class,
			  "  Checking interface address: %U/%u (network: %U/%u, loopback: %u)",
			  format_ip4_address, address, prefix_len, format_ip4_address,
			  &network_prefix, prefix_len, is_loopback);

	  /* Check if this prefix already exists in the pool */
	  vec_foreach (prefix, bm->prefix_pool)
	    {
	      if (prefix->prefix.as_u32 == network_prefix.as_u32 &&
		  prefix->prefix_len == prefix_len)
		{
		  found = 1;
		  break;
		}
	    }

	  /* If prefix doesn't exist, add it to the pool */
	  if (!found)
	    {
	      vec_add2 (bm->prefix_pool, prefix, 1);
	      clib_memset (prefix, 0, sizeof (*prefix));
	      prefix->prefix = network_prefix;
	      prefix->prefix_len = prefix_len;
	      prefix->next_hop = *address;
	      prefix->local_pref = 100;
	      prefix->origin = 0; /* IGP */

	      vlib_log_info (bgp_main.log_class,
			     "Added route %U/%u to prefix pool (index: %lu), details: next_hop=%U, "
			     "local_pref=%u, origin=IGP",
			     format_ip4_address, &network_prefix, prefix_len,
			     (u64) (prefix - bm->prefix_pool), format_ip4_address,
			     &prefix->next_hop, prefix->local_pref);
	    }
	  else
	    {
	      vlib_log_info (bgp_main.log_class, "Route %U/%u already in prefix pool, skipping",
			     format_ip4_address, &network_prefix, prefix_len);
	    }
	}));
    }

  vlib_log_debug (bgp_main.log_class,
		  "=== REDISTRIBUTE CONNECTED: Complete, total routes in pool: %u ===",
		  vec_len (bm->prefix_pool));
}

/* Helper to format uptime as HH:MM:SS */
static u8 *
format_uptime (u8 *s, va_list *args)
{
  f64 uptime_seconds = va_arg (*args, f64);
  u32 hours, minutes, seconds;

  if (uptime_seconds == 0)
    return format (s, "00:00:00");

  seconds = (u32) uptime_seconds % 60;
  minutes = ((u32) uptime_seconds / 60) % 60;
  hours = (u32) uptime_seconds / 3600;

  return format (s, "%02u:%02u:%02u", hours, minutes, seconds);
}

static clib_error_t *
bgp_show_peers_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_config_t *peer;
  bgp_session_t *session;
  u32 thread_index;

  vlib_cli_output (vm, "BGP Peers");
  vlib_cli_output (vm, "%-18s %-10s %-10s %-12s %-15s %-12s %-12s %-10s",
		   "Remote Address", "Remote AS", "Local AS", "Mode", "Session State",
		   "Recv/Adv", "Hold/Keep", "Uptime");

  vec_foreach (peer, bm->peers)
    {
      /* Find matching session */
      u8 *session_state = format (0, "Idle");
      bgp_session_t *peer_session = 0;
      u32 recv_count = 0;
      u32 adv_count = 0;
      vec_foreach_index (thread_index, bm->wrk)
	{
	  bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
	  pool_foreach (session, wrk->session_pool)
	    {
	      if (session->remote_addr.as_u32 == peer->remote_addr.as_u32)
		{
		  vec_free (session_state);
		  session_state = format (0, "%U", format_bgp_state, session->state);
		  peer_session = session;
		  break;
		}
	    }
	  if (peer_session)
	    break;
	}

      if (peer_session)
	{
	  recv_count = peer_session->adj_rib_in ? pool_elts (peer_session->adj_rib_in) : 0;
	  adv_count =
	    peer_session->announced_prefixes ? vec_len (peer_session->announced_prefixes) : 0;
	}

      /* Calculate uptime if session is established */
      f64 uptime = 0;
      if (peer_session && peer_session->state == BGP_STATE_ESTABLISHED)
	{
	  uptime = vlib_time_now (vm) - peer_session->established_time;
	}

      vlib_cli_output (
	vm, "%-18U %-10u %-10u %-12U %-15v %-12s %-12s %U", format_ip4_address,
	&peer->remote_addr, peer->remote_as, peer->local_as, format_bgp_conn_mode,
	peer->connection_mode, session_state,
	(char *) format (0, "%u/%u%c", recv_count, adv_count, 0),
	(char *) format (0, "%u/%u%c", peer_session ? peer_session->hold_time : 0,
			 peer_session ? peer_session->keepalive_time : 0, 0),
	format_uptime, uptime);

      vec_free (session_state);
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_peers_command, static) = {
  .path = "show bgp peers",
  .short_help = "show bgp peers",
  .function = bgp_show_peers_command_fn,
};

static clib_error_t *
bgp_show_peer_detail_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_config_t *peer;
  bgp_session_t *session;
  ip4_address_t peer_addr;
  u32 thread_index;
  u8 found_peer = 0;

  if (!unformat (input, "%U", unformat_ip4_address, &peer_addr))
    return clib_error_return (0, "Please specify peer IP address");

  /* Find the peer configuration */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == peer_addr.as_u32)
	{
	  found_peer = 1;
	  break;
	}
    }

  if (!found_peer)
    return clib_error_return (0, "Peer %U not found", format_ip4_address, &peer_addr);

  /* Find matching session */
  bgp_session_t *peer_session = 0;
  vec_foreach_index (thread_index, bm->wrk)
    {
      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == peer_addr.as_u32)
	    {
	      peer_session = session;
	      break;
	    }
	}
      if (peer_session)
	break;
    }

  /* Display peer details in Cisco/FRR style */
  vlib_cli_output (vm, "BGP neighbor is %U, remote AS %u, local AS %u, %s link",
		   format_ip4_address, &peer_addr, peer->remote_as, peer->local_as,
		   peer->connection_mode == BGP_CONN_MODE_ACTIVE ? "external" : "external");

  if (peer_session)
    vlib_cli_output (vm, "  BGP version 4, remote router ID %U, local router ID %U",
		     format_ip4_address, &peer_session->remote_bgp_id,
		     format_ip4_address, &bm->router_id);
  else
    vlib_cli_output (vm, "  BGP version 4, remote router ID unknown, local router ID %U",
		     format_ip4_address, &bm->router_id);

  vlib_cli_output (vm, "  BGP state = %U", format_bgp_state,
		   peer_session ? peer_session->state : BGP_STATE_IDLE);

  if (peer_session && peer_session->state == BGP_STATE_ESTABLISHED)
    {
      f64 uptime = vlib_time_now (vm) - peer_session->established_time;
      vlib_cli_output (vm, "  Uptime: %U", format_uptime, uptime);
      vlib_cli_output (vm, "  Last read: %.2f seconds ago",
		       vlib_time_now (vm) - peer_session->last_msg_received);
      vlib_cli_output (vm, "  Last write: %.2f seconds ago",
		       vlib_time_now (vm) - peer_session->last_keepalive_sent);
    }

  vlib_cli_output (vm, "  Neighbor capabilities:");
  vlib_cli_output (vm, "    4 Byte AS: %s", "advertised");
  vlib_cli_output (vm, "    Dynamic: %s", "received");

  /* Connection information */
  vlib_cli_output (vm, "  Connection mode: %U", format_bgp_conn_mode, peer->connection_mode);
  vlib_cli_output (vm, "  Local host: %U, Local port: %u", format_ip4_address, &peer->local_addr,
		   179);
  vlib_cli_output (vm, "  Foreign host: %U, Foreign port: %u", format_ip4_address,
		   &peer->remote_addr, 179);

  /* Timer information */
  vlib_cli_output (vm, "  Configured hold time: %u seconds, keepalive interval: %u seconds",
		   peer->hold_time, peer->keepalive_time);
  vlib_cli_output (vm, "  Connect retry time: %u seconds", peer->connect_retry_time);

  /* Route information */
  if (peer_session)
    {
      u32 recv_count = peer_session->adj_rib_in ? pool_elts (peer_session->adj_rib_in) : 0;
      u32 adv_count =
	peer_session->announced_prefixes ? vec_len (peer_session->announced_prefixes) : 0;

      vlib_cli_output (vm, "  Message statistics:");
      vlib_cli_output (vm, "    Routes received: %u", recv_count);
      vlib_cli_output (vm, "    Routes advertised: %u", adv_count);
    }

  /* Soft reconfiguration */
  vlib_cli_output (vm, "  Soft reconfiguration:");
  vlib_cli_output (vm, "    Inbound: %s", peer->soft_reconfig_inbound ? "enabled" : "disabled");

  /* Redistribution */
  vlib_cli_output (vm, "  Redistribution:");
  if (peer->redistribute_flags)
    {
      if (peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED)
	vlib_cli_output (vm, "    Connected routes: enabled");
      if (peer->redistribute_flags & BGP_REDISTRIBUTE_STATIC)
	vlib_cli_output (vm, "    Static routes: enabled");
      if (!(peer->redistribute_flags & (BGP_REDISTRIBUTE_CONNECTED | BGP_REDISTRIBUTE_STATIC)))
	vlib_cli_output (vm, "    (unknown redistribution configured)");
    }
  else
    {
      vlib_cli_output (vm, "    (none configured)");
    }

  /* Address families */
  vlib_cli_output (vm, "  Address families:");
  vlib_cli_output (vm, "    IPv4 Unicast: %s", peer->enabled ? "enabled" : "disabled");

  // We always have EVPN enabled.
  vlib_cli_output (vm, "    L2VPN EVPN: enabled");

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_peer_detail_command, static) = {
  .path = "show bgp peer",
  .short_help = "show bgp peer <peer-ip>",
  .function = bgp_show_peer_detail_command_fn,
};

static clib_error_t *
bgp_show_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_config_t *peer;
  bgp_session_t *session;
  u32 thread_index;
  u32 n_sessions = 0, n_established = 0;

  if (bm->app_index == (u32) ~0)
    {
      vlib_cli_output (vm, "BGP is not enabled");
      return 0;
    }

  /* BGP Status */
  vlib_cli_output (vm, "BGP Status");
  vlib_cli_output (vm, "  Local AS: %u", bm->local_as);
  vlib_cli_output (vm, "  Router ID: %U", format_ip4_address, &bm->router_id);
  vlib_cli_output (vm, "");

  /* Count sessions */
  vec_foreach_index (thread_index, bm->wrk)
    {
      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  n_sessions++;
	  if (session->state == BGP_STATE_ESTABLISHED)
	    n_established++;
	}
    }

  /* Peers Summary */
  vlib_cli_output (vm, "BGP Peers");
  vlib_cli_output (vm, "  Peers configured: %u", vec_len (bm->peers));
  vlib_cli_output (vm, "  Sessions (active/established): %u/%u\n", n_sessions, n_established);

  if (vec_len (bm->peers) > 0)
    {
      vlib_cli_output (vm, "  Detailed Peer Information\n");
      vlib_cli_output (vm, "    %-18s %-10s %-10s %-12s %-15s %-12s %-12s %-10s",
		       "Remote Address", "Remote AS", "Local AS", "Mode", "Session State",
		       "Recv/Adv", "Hold/Keep", "Uptime");

      vec_foreach (peer, bm->peers)
	{
	  /* Find matching session */
	  u8 *session_state = format (0, "Idle");
	  bgp_session_t *peer_session = 0;
	  u32 recv_count = 0;
	  u32 adv_count = 0;
	  vec_foreach_index (thread_index, bm->wrk)
	    {
	      bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
	      pool_foreach (session, wrk->session_pool)
		{
		  if (session->remote_addr.as_u32 == peer->remote_addr.as_u32)
		    {
		      vec_free (session_state);
		      session_state = format (0, "%U", format_bgp_state, session->state);
		      peer_session = session;
		      break;
		    }
		}
	      if (peer_session)
		break;
	    }

	  if (peer_session)
	    {
	      recv_count = peer_session->adj_rib_in ? pool_elts (peer_session->adj_rib_in) : 0;
	      adv_count =
		peer_session->announced_prefixes ? vec_len (peer_session->announced_prefixes) : 0;
	    }

	  /* Calculate uptime if session is established */
	  f64 uptime = 0;
	  if (peer_session && peer_session->state == BGP_STATE_ESTABLISHED)
	    {
	      uptime = vlib_time_now (vm) - peer_session->established_time;
	    }

	  vlib_cli_output (
	    vm, "    %-18U %-10u %-10u %-12U %-15v %-12s %-12s %U", format_ip4_address,
	    &peer->remote_addr, peer->remote_as, peer->local_as, format_bgp_conn_mode,
	    peer->connection_mode, session_state,
	    (char *) format (0, "%u/%u%c", recv_count, adv_count, 0),
	    (char *) format (0, "%u/%u%c", peer_session ? peer_session->hold_time : 0,
			     peer_session ? peer_session->keepalive_time : 0, 0),
	    format_uptime, uptime);

	  /* Show redistribute config if enabled */
	  if (peer->redistribute_flags)
	    {
	      u8 *redist_str = format (0, "  Redistribute:");
	      if (peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED)
		redist_str = format (redist_str, " connected");
	      if (peer->redistribute_flags & BGP_REDISTRIBUTE_STATIC)
		redist_str = format (redist_str, " static");
	      vlib_cli_output (vm, "%v", redist_str);
	      vec_free (redist_str);
	    }

	  /* Show soft-reconfiguration status */
	  if (peer->soft_reconfig_inbound)
	    vlib_cli_output (vm, "  Soft-reconfiguration: inbound");

	  vec_free (session_state);
	}
    }

  if (vec_len (bm->peers) > 0)
    {
      vlib_cli_output (vm, "\n");
    }

  /* RIB Summary */
  vlib_cli_output (vm, "BGP RIB");
  vlib_cli_output (vm, "  Best routes (total): %u (%u)", bm->rib_table.n_best_routes,
		   bm->rib_table.n_routes);
  vlib_cli_output (vm, "  FIB installed: %u", bm->rib_table.n_fib_installed);
  vlib_cli_output (vm, "  FIB synchronization: %s", bm->fib_sync_enabled ? "enabled" : "disabled");

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_command, static) = {
  .path = "show bgp",
  .short_help = "show bgp",
  .function = bgp_show_command_fn,
};

static clib_error_t *
bgp_show_routes_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_prefix_t *prefix;
  bgp_evpn_route_t *evpn_route;
  u8 af_ipv4 = 0, af_evpn = 0;
  u32 count = 0;

  /* Parse optional address family */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "ipv4-unicast"))
	af_ipv4 = 1;
      else if (unformat (input, "l2vpn-evpn"))
	af_evpn = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  /* Default to both address families if not specified */
  if (!af_ipv4 && !af_evpn)
    {
      af_ipv4 = 1;
      af_evpn = 1;
    }

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  /* Show IPv4 Unicast routes */
  if (af_ipv4)
    {
      if (vec_len (bm->prefix_pool) == 0)
	{
	  vlib_cli_output (vm, "IPv4 Unicast Routes: No routes");
	}
      else
	{
	  vlib_cli_output (vm, "IPv4 Unicast Routes");
	  vlib_cli_output (vm, "  %-20s %-16s %-12s %-12s", "Prefix", "Next Hop", "LocalPref",
			   "Origin");

	  vec_foreach (prefix, bm->prefix_pool)
	    {
	      const char *origin_str = (prefix->origin == 0) ? "IGP" :
				       (prefix->origin == 1) ? "EGP" :
				       (prefix->origin == 2) ? "Incomplete" :
							       "Unknown";
	      u8 *prefix_str = format (0, "%U/%u", format_ip4_address, &prefix->prefix,
				       prefix->prefix_len);
	      vlib_cli_output (vm, "  %-20v %-16U %-12u %s", prefix_str, format_ip4_address,
			       &prefix->next_hop, prefix->local_pref, origin_str);
	      vec_free (prefix_str);
	      count++;
	    }
	  vlib_cli_output (vm, "  Total: %u routes", count);
	}

	if (af_evpn)
	vlib_cli_output (vm, "\n");
    }

  /* Show L2VPN EVPN routes */
  if (af_evpn)
    {
      count = 0;
      if (vec_len (bm->evpn_route_pool) == 0)
	{
	  vlib_cli_output (vm, "L2VPN EVPN Routes: No routes");
	}
      else
	{
	  vlib_cli_output (vm, "L2VPN EVPN Routes");
	  vlib_cli_output (vm, "  %-6s %-10s %-42s %-16s", "Type", "VNI", "Route Details",
			   "Next Hop");

	  vec_foreach (evpn_route, bm->evpn_route_pool)
	    {
	      if (evpn_route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
		{
		  u8 *mac_str =
		    format (0, "%02x:%02x:%02x:%02x:%02x:%02x", evpn_route->mac_ip.mac_addr[0],
			    evpn_route->mac_ip.mac_addr[1], evpn_route->mac_ip.mac_addr[2],
			    evpn_route->mac_ip.mac_addr[3], evpn_route->mac_ip.mac_addr[4],
			    evpn_route->mac_ip.mac_addr[5]);
		  u8 *details = format (0, "MAC: %v  IP: %U", mac_str, format_ip46_address,
					&evpn_route->mac_ip.ip_addr, IP46_TYPE_ANY);
		  vlib_cli_output (vm, "  %-6u %-10u %-42v %U", evpn_route->route_type,
				   evpn_route->mac_ip.vni, details, format_ip4_address,
				   &evpn_route->mac_ip.next_hop);
		  vec_free (mac_str);
		  vec_free (details);
		}
	      else if (evpn_route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
		{
		  u8 *details = format (0, "IMET Originator: %U", format_ip4_address,
					&evpn_route->imet.originating_router_ip);
		  vlib_cli_output (vm, "  %-6u %-10u %-42v %U", evpn_route->route_type,
				   evpn_route->imet.vni, details, format_ip4_address,
				   &evpn_route->imet.next_hop);
		  vec_free (details);
		}
	      else
		{
		  vlib_cli_output (vm, "  %-6u %-10s %-42s %s", evpn_route->route_type, "-",
				   "Unknown route type", "-");
		}
	      count++;
	    }
	  vlib_cli_output (vm, "  Total: %u routes", count);
	}
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_routes_command, static) = {
  .path = "show bgp routes",
  .short_help = "show bgp routes [ipv4-unicast|l2vpn-evpn]",
  .function = bgp_show_routes_command_fn,
};

static clib_error_t *
bgp_announce_evpn_mac_ip_command_fn (vlib_main_t *vm, unformat_input_t *input,
				     vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_evpn_route_t *route;
  u8 mac[6];
  ip4_address_t ip;
  u32 vni = 0, ethernet_tag = 0, label = 100;
  ip4_address_t next_hop;
  u8 have_mac = 0, have_ip = 0, have_vni = 0, have_next_hop = 0;

  /* Parse command line */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "mac %U", unformat_ethernet_address, mac))
	have_mac = 1;
      else if (unformat (input, "ip %U", unformat_ip4_address, &ip))
	have_ip = 1;
      else if (unformat (input, "vni %u", &vni))
	have_vni = 1;
      else if (unformat (input, "tag %u", &ethernet_tag))
	;
      else if (unformat (input, "label %u", &label))
	;
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	have_next_hop = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (!have_mac)
    return clib_error_return (0, "MAC address required");
  if (!have_vni)
    return clib_error_return (0, "VNI required");
  if (!have_next_hop)
    return clib_error_return (0, "next-hop required");

  /* Create EVPN route */
  vec_add2 (bm->evpn_route_pool, route, 1);
  clib_memset (route, 0, sizeof (*route));

  route->route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;
  route->mac_ip.route_type = BGP_EVPN_MAC_IP_ADVERTISEMENT;

  /* Route Distinguisher: use router-id */
  route->mac_ip.rd_hi = bm->router_id;
  route->mac_ip.rd_lo = vni;

  /* ESI: all zeros for now (single-homed) */
  clib_memset (route->mac_ip.esi, 0, 10);

  route->mac_ip.ethernet_tag = ethernet_tag;
  clib_memcpy (route->mac_ip.mac_addr, mac, 6);
  route->mac_ip.mac_len = 48;

  if (have_ip)
    {
      route->mac_ip.ip_len = 32;
      route->mac_ip.ip_addr.ip4.as_u32 = ip.as_u32;
    }
  else
    {
      route->mac_ip.ip_len = 0;
    }

  route->mac_ip.mpls_label = label;
  route->mac_ip.vni = vni;
  route->mac_ip.next_hop.as_u32 = next_hop.as_u32;
  route->mac_ip.origin = 0; /* IGP */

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

  vlib_cli_output (vm, "Announced EVPN MAC/IP route: MAC %U IP %U VNI %u", format_ethernet_address,
		   mac, format_ip4_address, &ip, vni);

  return 0;
}

VLIB_CLI_COMMAND (bgp_announce_evpn_mac_ip_command, static) = {
  .path = "bgp evpn announce mac-ip",
  .short_help = "bgp evpn announce mac-ip mac <mac> [ip <ip>] vni <vni> "
		"[tag <tag>] [label <label>] next-hop <ip>",
  .function = bgp_announce_evpn_mac_ip_command_fn,
};

static clib_error_t *
bgp_announce_evpn_imet_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_evpn_route_t *route;
  u32 vni = 0, ethernet_tag = 0;
  ip4_address_t originating_ip, next_hop;
  u8 have_vni = 0, have_orig_ip = 0, have_next_hop = 0;

  /* Parse command line */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "vni %u", &vni))
	have_vni = 1;
      else if (unformat (input, "tag %u", &ethernet_tag))
	;
      else if (unformat (input, "originating-ip %U", unformat_ip4_address, &originating_ip))
	have_orig_ip = 1;
      else if (unformat (input, "next-hop %U", unformat_ip4_address, &next_hop))
	have_next_hop = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (!have_vni)
    return clib_error_return (0, "VNI required");
  if (!have_orig_ip)
    return clib_error_return (0, "originating-ip required");
  if (!have_next_hop)
    return clib_error_return (0, "next-hop required");

  /* Create EVPN route */
  vec_add2 (bm->evpn_route_pool, route, 1);
  clib_memset (route, 0, sizeof (*route));

  route->route_type = BGP_EVPN_INCLUSIVE_MULTICAST;
  route->imet.route_type = BGP_EVPN_INCLUSIVE_MULTICAST;

  /* Route Distinguisher: router-id:VNI */
  route->imet.rd_hi = bm->router_id;
  route->imet.rd_lo = vni;

  route->imet.ethernet_tag = ethernet_tag;
  route->imet.ip_len = 32;
  route->imet.originating_router_ip.as_u32 = originating_ip.as_u32;
  route->imet.vni = vni;
  route->imet.next_hop.as_u32 = next_hop.as_u32;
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

  vlib_cli_output (vm, "Announced EVPN IMET route: VNI %u Originating IP %U", vni,
		   format_ip4_address, &originating_ip);

  return 0;
}

VLIB_CLI_COMMAND (bgp_announce_evpn_imet_command, static) = {
  .path = "bgp evpn announce imet",
  .short_help = "bgp evpn announce imet vni <vni> [tag <tag>] "
		"originating-ip <ip> next-hop <ip>",
  .function = bgp_announce_evpn_imet_command_fn,
};

static clib_error_t *
bgp_show_rib_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  vlib_cli_output (vm, "BGP RIB:");
  vlib_cli_output (vm, "Total routes: %u, Best: %u, FIB installed: %u", bm->rib_table.n_routes,
		   bm->rib_table.n_best_routes, bm->rib_table.n_fib_installed);
  vlib_cli_output (vm, "");

  if (bm->rib_table.n_routes == 0)
    {
      vlib_cli_output (vm, "No routes in RIB");
      return 0;
    }

  vlib_cli_output (vm, "%-20s %-15s %-10s %-10s %-10s", "Prefix", "Next Hop", "Source", "LP",
		   "Flags");
  vlib_cli_output (vm, "%-20s %-15s %-10s %-10s %-10s", "------", "--------", "------", "--",
		   "-----");

  pool_foreach (entry, bm->rib_table.entries)
    {
      u8 *flags_str = format (0, "%s%s%s%s", (entry->flags & BGP_RIB_FLAG_VALID) ? "V" : "",
			      (entry->flags & BGP_RIB_FLAG_BEST) ? "B" : "",
			      (entry->flags & BGP_RIB_FLAG_ADVERTISED) ? "A" : "",
			      (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED) ? "F" : "");

      vlib_cli_output (vm, "%-20U %-15U %-10U %-10u %v", format_ip4_address, &entry->prefix,
		       format_ip4_address, &entry->next_hop, format_bgp_rib_source, entry->source,
		       entry->local_pref, flags_str);

      vec_free (flags_str);
    }

  vlib_cli_output (vm, "");
  vlib_cli_output (vm, "Flags: V=Valid, B=Best, A=Advertised, F=FIB-installed");

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_rib_command, static) = {
  .path = "show bgp rib",
  .short_help = "show bgp rib",
  .function = bgp_show_rib_command_fn,
};

static clib_error_t *
bgp_show_advertised_routes_command_fn (vlib_main_t *vm, unformat_input_t *input,
				       vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  bgp_worker_t *wrk;
  bgp_session_t *session;
  bgp_prefix_t *prefix;
  bgp_evpn_route_t *evpn_route;
  u32 thread_index;
  u8 af_ipv4 = 0, af_evpn = 0;
  u8 found_peer = 0, found_session = 0;
  u32 count = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Parse optional address family */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "ipv4-unicast"))
	af_ipv4 = 1;
      else if (unformat (input, "l2vpn-evpn"))
	af_evpn = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  /* Default to both address families if not specified */
  if (!af_ipv4 && !af_evpn)
    {
      af_ipv4 = 1;
      af_evpn = 1;
    }

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  /* Find peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found_peer = 1;
	  break;
	}
    }

  if (!found_peer)
    return clib_error_return (0, "peer %U not found", format_ip4_address, &remote_addr);

  /* Find session for this peer */
  vec_foreach_index (thread_index, bm->wrk)
    {
      wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == remote_addr.as_u32)
	    {
	      found_session = 1;
	      break;
	    }
	}
      if (found_session)
	break;
    }

  if (!found_session)
    {
      vlib_cli_output (vm, "No active session to peer %U", format_ip4_address, &remote_addr);
      return 0;
    }

  if (session->state != BGP_STATE_ESTABLISHED)
    {
      vlib_cli_output (vm, "Session to peer %U is not established (state: %U)", format_ip4_address,
		       &remote_addr, format_bgp_state, session->state);
      return 0;
    }

  vlib_cli_output (vm, "Routes Advertised to %U", format_ip4_address, &remote_addr);

  /* Show IPv4 Unicast routes */
  if (af_ipv4)
    {
      if (vec_len (bm->prefix_pool) == 0)
	{
	  vlib_cli_output (vm, "IPv4 Unicast: No routes");
	}
      else
	{
	  vlib_cli_output (vm, "IPv4 Unicast");
	  vlib_cli_output (vm, "%-20s %-16s %-12s %-12s", "Prefix", "Next Hop", "LocalPref",
			   "Origin");

	  vec_foreach (prefix, bm->prefix_pool)
	    {
	      const char *origin_str = (prefix->origin == 0) ? "IGP" :
				       (prefix->origin == 1) ? "EGP" :
				       (prefix->origin == 2) ? "Incomplete" :
							       "Unknown";
	      u8 *prefix_str = format (0, "%U/%u", format_ip4_address, &prefix->prefix,
				       prefix->prefix_len);
	      vlib_cli_output (vm, "%-20v %-16U %-12u %s", prefix_str, format_ip4_address,
			       &prefix->next_hop, prefix->local_pref, origin_str);
	      vec_free (prefix_str);
	      count++;
	    }
	  vlib_cli_output (vm, "Total: %u routes", count);
	}
      if (af_evpn)
	vlib_cli_output (vm, "");
    }

  /* Show EVPN routes */
  if (af_evpn)
    {
      count = 0;
      if (vec_len (bm->evpn_route_pool) == 0)
	{
	  vlib_cli_output (vm, "L2VPN EVPN: No routes");
	}
      else
	{
	  vlib_cli_output (vm, "L2VPN EVPN");
	  vlib_cli_output (vm, "%-6s %-10s %-42s %-16s", "Type", "VNI", "Route Details",
			   "Next Hop");

	  vec_foreach (evpn_route, bm->evpn_route_pool)
	    {
	      if (evpn_route->route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
		{
		  u8 *mac_str =
		    format (0, "%02x:%02x:%02x:%02x:%02x:%02x", evpn_route->mac_ip.mac_addr[0],
			    evpn_route->mac_ip.mac_addr[1], evpn_route->mac_ip.mac_addr[2],
			    evpn_route->mac_ip.mac_addr[3], evpn_route->mac_ip.mac_addr[4],
			    evpn_route->mac_ip.mac_addr[5]);
		  u8 *details = format (0, "MAC: %v  IP: %U", mac_str, format_ip46_address,
					&evpn_route->mac_ip.ip_addr, IP46_TYPE_ANY);
		  vlib_cli_output (vm, "%-6u %-10u %-42v %U", evpn_route->route_type,
				   evpn_route->mac_ip.vni, details, format_ip4_address,
				   &evpn_route->mac_ip.next_hop);
		  vec_free (mac_str);
		  vec_free (details);
		}
	      else if (evpn_route->route_type == BGP_EVPN_INCLUSIVE_MULTICAST)
		{
		  u8 *details = format (0, "IMET Originator: %U", format_ip4_address,
					&evpn_route->imet.originating_router_ip);
		  vlib_cli_output (vm, "%-6u %-10u %-42v %U", evpn_route->route_type,
				   evpn_route->imet.vni, details, format_ip4_address,
				   &evpn_route->imet.next_hop);
		  vec_free (details);
		}
	      else
		{
		  vlib_cli_output (vm, "%-6u %-10s %-42s %s", evpn_route->route_type, "-",
				   "Unknown route type", "-");
		}
	      count++;
	    }
	  vlib_cli_output (vm, "Total: %u routes", count);
	}
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_advertised_routes_command, static) = {
  .path = "show bgp routes advertised to",
  .short_help = "show bgp routes advertised to <peer-addr> [ipv4-unicast|l2vpn-evpn]",
  .function = bgp_show_advertised_routes_command_fn,
};

static clib_error_t *
bgp_show_received_routes_command_fn (vlib_main_t *vm, unformat_input_t *input,
				     vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_peer_config_t *peer;
  bgp_worker_t *wrk;
  bgp_session_t *session;
  bgp_rib_entry_t *entry;
  u32 thread_index;
  u8 af_ipv4 = 0, af_evpn = 0;
  u8 found_peer = 0, found_session = 0;
  u32 count = 0;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  /* Parse optional address family */
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "ipv4-unicast"))
	af_ipv4 = 1;
      else if (unformat (input, "l2vpn-evpn"))
	af_evpn = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  /* Default to both address families if not specified */
  if (!af_ipv4 && !af_evpn)
    {
      af_ipv4 = 1;
      af_evpn = 1;
    }

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  /* Find peer */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
	{
	  found_peer = 1;
	  break;
	}
    }

  if (!found_peer)
    return clib_error_return (0, "peer %U not found", format_ip4_address, &remote_addr);

  /* Find session for this peer */
  vec_foreach_index (thread_index, bm->wrk)
    {
      wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == remote_addr.as_u32)
	    {
	      found_session = 1;
	      break;
	    }
	}
      if (found_session)
	break;
    }

  if (!found_session)
    {
      vlib_cli_output (vm, "No active session to peer %U", format_ip4_address, &remote_addr);
      return 0;
    }

  /* Note: Received routes require soft-reconfiguration inbound to be enabled */
  if (!peer->soft_reconfig_inbound)
    {
      vlib_cli_output (vm, "Soft-reconfiguration inbound is not enabled for peer %U",
		       format_ip4_address, &remote_addr);
      vlib_cli_output (vm, "Enable with: bgp soft-reconfiguration inbound %U", format_ip4_address,
		       &remote_addr);
      return 0;
    }

  vlib_cli_output (vm, "Routes Received from %U", format_ip4_address, &remote_addr);

  /* Show IPv4 Unicast routes from adj-RIB-in */
  if (af_ipv4)
    {
      if (!session->adj_rib_in || pool_elts (session->adj_rib_in) == 0)
	{
	  vlib_cli_output (vm, "IPv4 Unicast: No routes");
	}
      else
	{
	  vlib_cli_output (vm, "IPv4 Unicast");
	  vlib_cli_output (vm, "%-20s %-16s %-12s %-12s", "Prefix", "Next Hop", "LocalPref",
			   "Origin");

	  pool_foreach (entry, session->adj_rib_in)
	    {
	      const char *origin_str = (entry->origin == 0) ? "IGP" :
				       (entry->origin == 1) ? "EGP" :
				       (entry->origin == 2) ? "Incomplete" :
							      "Unknown";
	      u8 *prefix_str = format (0, "%U/%u", format_ip4_address, &entry->prefix,
				       entry->prefix_len);
	      vlib_cli_output (vm, "%-20v %-16U %-12u %s", prefix_str, format_ip4_address,
			       &entry->next_hop, entry->local_pref, origin_str);
	      vec_free (prefix_str);
	      count++;
	    }
	  vlib_cli_output (vm, "Total: %u routes", count);
	}
      if (af_evpn)
	vlib_cli_output (vm, "");
    }

  /* Note: EVPN received routes are not yet tracked in this implementation */
  if (af_evpn)
    {
      vlib_cli_output (vm, "L2VPN EVPN: EVPN route tracking not yet implemented");
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_show_received_routes_command, static) = {
  .path = "show bgp routes received from",
  .short_help = "show bgp routes received from <peer-addr> [ipv4-unicast|l2vpn-evpn]",
  .function = bgp_show_received_routes_command_fn,
};

static clib_error_t *
bgp_clear_session_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  ip4_address_t remote_addr;
  bgp_worker_t *wrk;
  bgp_session_t *session;
  u32 thread_index;
  u8 found_session = 0;
  session_t *vpp_session;

  clib_memset (&remote_addr, 0, sizeof (remote_addr));

  if (!unformat (input, "%U", unformat_ip4_address, &remote_addr))
    return clib_error_return (0, "remote address required");

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  /* Find and close the session */
  vec_foreach_index (thread_index, bm->wrk)
    {
      wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  if (session->remote_addr.as_u32 == remote_addr.as_u32)
	    {
	      vlib_cli_output (vm, "Clearing BGP session to %U", format_ip4_address, &remote_addr);

	      /* Close the VPP session */
	      vpp_session = session_get_from_handle (session->vpp_session_handle);
	      if (vpp_session)
		session_close (vpp_session);

	      /* Mark session for cleanup on next FSM iteration */
	      session->state = BGP_STATE_IDLE;
	      session->conn_state = BGP_CONN_STATE_CLOSED;

	      found_session = 1;
	      break;
	    }
	}
      if (found_session)
	break;
    }

  if (!found_session)
    return clib_error_return (0, "session to peer %U not found", format_ip4_address, &remote_addr);

  return 0;
}

VLIB_CLI_COMMAND (bgp_clear_session_command, static) = {
  .path = "clear bgp session",
  .short_help = "clear bgp session <peer-addr>",
  .function = bgp_clear_session_command_fn,
};

static clib_error_t *
bgp_clear_all_sessions_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  bgp_worker_t *wrk;
  bgp_session_t *session;
  u32 thread_index;
  u32 count = 0;
  session_t *vpp_session;

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  /* Close all active sessions */
  vec_foreach_index (thread_index, bm->wrk)
    {
      wrk = vec_elt_at_index (bm->wrk, thread_index);
      pool_foreach (session, wrk->session_pool)
	{
	  /* Only close sessions that are not already idle or closed */
	  if (session->state != BGP_STATE_IDLE && session->conn_state != BGP_CONN_STATE_CLOSED)
	    {
	      vlib_cli_output (vm, "Clearing session to %U (state: %U)", format_ip4_address,
			       &session->remote_addr, format_bgp_state, session->state);

	      /* Close the VPP session */
	      vpp_session = session_get_from_handle (session->vpp_session_handle);
	      if (vpp_session)
		session_close (vpp_session);

	      /* Mark session for cleanup */
	      session->state = BGP_STATE_IDLE;
	      session->conn_state = BGP_CONN_STATE_CLOSED;
	      count++;
	    }
	}
    }

  vlib_cli_output (vm, "Cleared %u BGP session(s)", count);

  return 0;
}

VLIB_CLI_COMMAND (bgp_clear_all_sessions_command, static) = {
  .path = "clear bgp sessions all",
  .short_help = "clear bgp sessions all",
  .function = bgp_clear_all_sessions_command_fn,
};

static clib_error_t *
bgp_fib_sync_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;
  u8 enable = 1;
  u32 fib_table_id = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "table %u", &fib_table_id))
	bm->fib_table_id = fib_table_id;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  bm->fib_sync_enabled = enable;

  if (enable)
    {
      vlib_cli_output (vm, "FIB sync enabled for table %u", bm->fib_table_id);
      /* Trigger initial sync */
      bgp_rib_sync_from_fib ();
    }
  else
    {
      vlib_cli_output (vm, "FIB sync disabled");
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_fib_sync_command, static) = {
  .path = "bgp fib-sync",
  .short_help = "bgp fib-sync [enable|disable] [table <table-id>]",
  .function = bgp_fib_sync_command_fn,
};

static clib_error_t *
bgp_clear_rib_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = &bgp_main;

  if (bm->app_index == (u32) ~0)
    return clib_error_return (0, "bgp not enabled");

  u32 n_routes = bm->rib_table.n_routes;

  bgp_rib_cleanup (bm);
  bgp_rib_init (bm);

  vlib_cli_output (vm, "Cleared %u routes from BGP RIB", n_routes);

  return 0;
}

VLIB_CLI_COMMAND (bgp_clear_rib_command, static) = {
  .path = "clear bgp rib",
  .short_help = "clear bgp rib",
  .function = bgp_clear_rib_command_fn,
};

static clib_error_t *
bgp_config (vlib_main_t *vm, unformat_input_t *input)
{
  bgp_main_t *bm = &bgp_main;
  u8 enable = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "router-id %U", unformat_ip4_address, &bm->router_id))
	{
	  vlib_log_info (bgp_main.log_class, "BGP router-id set to %U from config",
			 format_ip4_address, &bm->router_id);
	}
      else if (unformat (input, "local-as %u", &bm->local_as))
	{
	  vlib_log_info (bgp_main.log_class, "BGP local-as set to %u from config", bm->local_as);
	}
      else if (unformat (input, "enable"))
	{
	  enable = 1;
	}
      else
	{
	  return clib_error_return (0, "unknown bgp config option '%U'", format_unformat_error,
				    input);
	}
    }

  /* Store flag to enable BGP after init completes */
  if (enable)
    {
      bm->enable_from_config = 1;
      vlib_log_info (bgp_main.log_class, "BGP will be enabled after initialization");
    }

  return 0;
}

VLIB_CONFIG_FUNCTION (bgp_config, "bgp");

static clib_error_t *
bgp_init (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;
  // clib_error_t *error = 0;

  bm->msg_id_base = ~0;
  bm->app_index = ~0;
  bm->local_as = 0;
  bm->router_id = 0;
  bm->enable_from_config = 0;
  bgp_main.log_class = vlib_log_register_class ("bgp", 0);

  /* Initialize API */
  bgp_api_init (vm);

  vlib_log_info (bgp_main.log_class, "BGP plugin initialized (use 'bgp enable' to activate)");

  return NULL;
}

VLIB_INIT_FUNCTION (bgp_init);

static clib_error_t *
bgp_main_loop_enter (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;

  /* Note: We no longer auto-enable BGP from config at startup.
   * BGP should only be enabled after network interfaces are configured and up.
   * Users should enable BGP manually via CLI 'bgp enable' after interface setup.
   * The config only sets router-id and local-as for later use. */
  if (bm->enable_from_config)
    {
      vlib_log_warn (bgp_main.log_class,
		     "BGP 'enable' in config is deprecated. "
		     "Configure interfaces first, then use 'bgp enable' command.");
      bm->enable_from_config = 0;
    }

  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bgp_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Border Gateway Protocol (BGP)",
};
