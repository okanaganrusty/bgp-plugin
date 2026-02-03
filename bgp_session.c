#include <bgp/bgp.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vlib/threads.h>

static inline bgp_worker_t *
bgp_worker_get (u32 thread_index)
{
  bgp_main_t *bm = &bgp_main;
  return &bm->wrk[thread_index];
}

static void
bgp_rib_cleanup_peer_routes_rpc (u8 *data)
{
  u32 peer_session_index = *(u32 *) data;
  bgp_rib_cleanup_peer_routes (peer_session_index);
}

bgp_session_t *
bgp_session_alloc (u32 thread_index)
{
  /* Get the worker for the specified thread */
  bgp_worker_t *wrk = bgp_worker_get (thread_index);
  bgp_session_t *session;

  pool_get_aligned (wrk->session_pool, session, CLIB_CACHE_LINE_BYTES);
  clib_memset (session, 0, sizeof (*session));

  session->session_index = session - wrk->session_pool;
  session->thread_index = thread_index;
  session->state = BGP_STATE_IDLE;
  session->conn_state = BGP_CONN_STATE_CLOSED;
  session->vpp_session_handle = SESSION_INVALID_HANDLE;
  session->timer_handle = ~0;
  session->connection_mode = BGP_CONN_MODE_ACTIVE;
  session->connect_retry_time = BGP_CONNECT_RETRY_TIME_DEFAULT;
  session->connect_retry_timer = 0;
  session->last_connect_attempt = 0;
  session->state_entered_time = vlib_time_now (vlib_get_main ());
  session->adj_rib_in = 0; /* Initialize adj-RIB-in pool */
  session->peer_index = ~0; /* No peer assigned yet */
  session->restart_count = 0;
  session->next_restart_attempt = 0;

  return session;
}

void
bgp_session_free (bgp_session_t *session)
{
  /* Get the worker for the session's thread */
  bgp_worker_t *wrk = bgp_worker_get (session->thread_index);

  vec_free (session->rx_buffer);
  vec_free (session->announced_prefixes);

  /* Free adj-RIB-in entries if soft-reconfig was enabled */
  if (session->adj_rib_in)
    pool_free (session->adj_rib_in);

  pool_put (wrk->session_pool, session);
}

bgp_session_t *
bgp_session_get (u32 session_index, u32 thread_index)
{
  /* Get the worker for the specified thread */
  bgp_worker_t *wrk = bgp_worker_get (thread_index);
  if (session_index == ~0)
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

  vlib_log_info (bgp_main.log_class, "BGP session %U state change: %U -> %U",
                format_ip4_address, &session->remote_addr,
                format_bgp_state, session->state,
                format_bgp_state, new_state);

  session->state = new_state;
  session->state_entered_time = vlib_time_now (vlib_get_main ());

  /* State-specific actions */
  switch (new_state)
    {
    case BGP_STATE_IDLE:
      session->conn_state = BGP_CONN_STATE_CLOSED;
      /* Clean up routes learned from this peer and re-run best path selection */
      if (vlib_get_thread_index () == 0)
        {
          bgp_rib_cleanup_peer_routes (session->session_index);
        }
      else
        {
          u32 peer_session_index = session->session_index;
          vlib_rpc_call_main_thread (bgp_rib_cleanup_peer_routes_rpc,
                                     (u8 *) &peer_session_index,
                                     sizeof (peer_session_index));
        }
      break;

    case BGP_STATE_CONNECT:
      session->conn_state = BGP_CONN_STATE_CONNECTING;
      break;

    case BGP_STATE_OPEN_SENT:
      bgp_send_open (session);
      break;

    case BGP_STATE_OPEN_CONFIRM:
      /* Send keepalive immediately upon entering OPEN_CONFIRM */
      bgp_send_keepalive (session);
      break;

    case BGP_STATE_ESTABLISHED:
      session->conn_state = BGP_CONN_STATE_ESTABLISHED;
      session->last_keepalive_sent = vlib_time_now (vlib_get_main ());
      session->last_msg_received = vlib_time_now (vlib_get_main ());
      session->established_time = vlib_time_now (vlib_get_main ());

      /* Reset restart count on successful connection */
      session->restart_count = 0;
      session->next_restart_attempt = 0;

      {
        bgp_main_t *bm = &bgp_main;
        bgp_prefix_t *prefix;
        bgp_peer_config_t *peer;
        u32 routes_announced = 0;

        vlib_log_info (bgp_main.log_class, "SESSION ESTABLISHED to %U",
                format_ip4_address, &session->remote_addr);

        /* First, redistribute connected routes if configured for this peer
         * This will add routes to the prefix_pool if they don't exist */
        vec_foreach (peer, bm->peers)
          {
            if (peer->remote_addr.as_u32 == session->remote_addr.as_u32)
              {
                if (peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED)
                  {
                    vlib_log_info (bgp_main.log_class, "Peer has redistribute connected enabled, populating prefix pool...");
                  }
                bgp_redistribute_connected (vlib_get_main (), session, peer);
                break;
              }
          }

        /* Now send all prefixes (both configured and redistributed) */
        vlib_log_info (bgp_main.log_class, "Announcing %u prefix(es) to peer %U",
                vec_len (bm->prefix_pool),
                format_ip4_address, &session->remote_addr);

        vec_foreach (prefix, bm->prefix_pool)
          {
            vlib_log_info (bgp_main.log_class, "  Announcing: %U/%u (next_hop: %U, origin: %s)",
                    format_ip4_address, &prefix->prefix,
                    prefix->prefix_len,
                    format_ip4_address, &prefix->next_hop,
                    (prefix->origin == 0) ? "IGP" :
                    (prefix->origin == 1) ? "EGP" : "Incomplete");
            bgp_send_update_announce (session, prefix);
            routes_announced++;
          }

        vlib_log_info (bgp_main.log_class, "Announced %u route(s) to peer %U",
                routes_announced,
                format_ip4_address, &session->remote_addr);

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
            vlib_log_info (bgp_main.log_class, "Announced %u EVPN route(s) to peer %U",
                    evpn_routes_announced,
                    format_ip4_address, &session->remote_addr);
          }
      }
      break;

    default:
      break;
    }
}

int
bgp_session_connect (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  bgp_main_t *bm = &bgp_main;
  vnet_connect_args_t _a, *a = &_a;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  application_t *app;
  app_worker_t *app_wrk;
  bgp_session_t *session;
  u32 thread_index = 0;
  /* THREAD SAFETY NOTE:
   * This function is called from CLI commands executing on thread 0.
   * Session allocation and subsequent operations are serialized on thread 0.
   * Even though concurrent incoming connections (bgp_app_accept_callback) may happen,
   * both paths execute sequentially on thread 0, preventing race conditions.
   * RFC 4271 collision detection in accept_callback handles conflicts.
   * See THREADING_AND_SYNCHRONIZATION.md for detailed analysis.
   */

  /* For passive mode, don't allocate session - it will be allocated in accept callback */
  if (peer->connection_mode == BGP_CONN_MODE_PASSIVE)
    {
      vlib_log_warn (bgp_main.log_class, "BGP peer %U configured in passive mode - waiting for connection",
              format_ip4_address, &peer->remote_addr);
      /* Don't allocate session yet - wait for incoming connection */
      return 0;
    }

  /* Active mode - allocate session and initiate connection */
  clib_memset (a, 0, sizeof (*a));
  clib_memset (&sep, 0, sizeof (sep));

  a->wrk_map_index = 0;
  app = application_get (bm->app_index);
  app_wrk = application_get_worker (app, a->wrk_map_index);
  if (app_wrk)
    thread_index = app_wrk->wrk_index;

  session = bgp_session_alloc (thread_index);

  /* Configure session */
  clib_memcpy (&session->local_addr, &peer->local_addr,
              sizeof (session->local_addr));
  clib_memcpy (&session->remote_addr, &peer->remote_addr,
              sizeof (session->remote_addr));
  session->local_as = peer->local_as;
  session->remote_as = peer->remote_as;
  session->local_bgp_id = bm->router_id;
  session->hold_time = peer->hold_time;
  session->keepalive_time = peer->keepalive_time;
  session->connect_retry_time = peer->connect_retry_time;
  session->sw_if_index = peer->sw_if_index;
  session->connection_mode = peer->connection_mode;

  /* Store peer index for reconnection after restarts */
  session->peer_index = peer - bm->peers;

  /* Active mode - initiate connection */
  /* Setup connection parameters */

  sep.transport_proto = TRANSPORT_PROTO_TCP;
  sep.port = clib_host_to_net_u16 (BGP_PORT);
  sep.is_ip4 = 1;
  clib_memcpy (&sep.ip.ip4, &peer->remote_addr, sizeof (ip4_address_t));

  if (peer->sw_if_index != ~0)
    sep.sw_if_index = peer->sw_if_index;

  a->sep_ext = sep;
  a->app_index = bm->app_index;
  a->api_context = (thread_index << 24) | (session->session_index & 0xFFFFFF);

  vlib_log_info (bgp_main.log_class, "Connecting to BGP peer %U",
          format_ip4_address, &peer->remote_addr);

  if (vnet_connect (a))
    {
      /* Use debug logging to avoid flooding logs on repeated failures */
      vlib_log_warn (bgp_main.log_class, "Failed to connect to peer %U",
               format_ip4_address, &peer->remote_addr);
      /* Set retry timer for active mode */
      session->connect_retry_timer = vlib_time_now (vm) + session->connect_retry_time;
      bgp_session_state_change (session, BGP_STATE_IDLE);
      /* Don't free session - keep it for retry */
      return -1;
    }

  bgp_session_state_change (session, BGP_STATE_CONNECT);

  return 0;
}

int
bgp_session_connect_active (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  /* Wrapper function to explicitly initiate active connection */
  return bgp_session_connect (vm, peer);
}

static bgp_session_t *
bgp_find_session_by_peer (ip4_address_t *peer_addr)
{
  bgp_main_t *bm = &bgp_main;
  bgp_worker_t *wrk;
  bgp_session_t *session;

  /* Search across all worker threads */
  vec_foreach (wrk, bm->wrk)
    {
      pool_foreach (session, wrk->session_pool)
        {
          if (session->remote_addr.as_u32 == peer_addr->as_u32)
            return session;
        }
    }

  return NULL;
}

void
bgp_session_handle_connect_retry_timer (bgp_session_t *session)
{
  bgp_main_t *bm = &bgp_main;
  vlib_main_t *vm = vlib_get_main ();
  f64 now = vlib_time_now (vm);

  /* Only retry in active mode */
  if (session->connection_mode != BGP_CONN_MODE_ACTIVE)
    return;

  /* Check if we should retry connection */
  if (session->state == BGP_STATE_IDLE || session->state == BGP_STATE_ACTIVE)
    {
      /* Ensure minimum 5 second interval between retries to prevent tight loops */
      if (session->connect_retry_timer != 0 && now >= session->connect_retry_timer &&
          (now - session->last_connect_attempt) >= 5.0)
        {
          /* Find the peer config for this session */
          bgp_peer_config_t *peer;
          vec_foreach (peer, bm->peers)
            {
              if (peer->remote_addr.as_u32 == session->remote_addr.as_u32 &&
                  peer->enabled)
                {
                  vlib_log_info (bgp_main.log_class, "Retry connecting to BGP peer %U",
                          format_ip4_address, &session->remote_addr);
                  session->connect_retry_timer = 0;
                  session->last_connect_attempt = now;
                  bgp_session_connect (vm, peer);
                  break;
                }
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

void
bgp_session_disconnect (bgp_session_t *session)
{
  bgp_main_t *bm = &bgp_main;
  vnet_disconnect_args_t _a, *a = &_a;

  if (session->vpp_session_handle == SESSION_INVALID_HANDLE)
    return;

  a->handle = session->vpp_session_handle;
  a->app_index = bm->app_index;

  vnet_disconnect_session (a);

  bgp_session_state_change (session, BGP_STATE_IDLE);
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
      msg_len = clib_net_to_host_u16 (*(u16 *)(session->rx_buffer + 16));

      if (msg_len < BGP_HEADER_LEN || msg_len > BGP_MAX_MESSAGE_SIZE)
        {
          vlib_log_warn (bgp_main.log_class, "Invalid BGP message length: %u", msg_len);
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

      /* Update last received time */
      session->last_msg_received = vlib_time_now (vlib_get_main ());
    }
}

/* Application callbacks */

int
bgp_app_accept_callback (session_t *s)
{
  bgp_main_t *bm = &bgp_main;
  bgp_session_t *session;
  bgp_peer_config_t *peer;
  u8 peer_found = 0;
  ip4_address_t remote_addr;

  /* Check if BGP is properly configured */
  if (bm->router_id == 0)
    {
      vlib_log_warn (bgp_main.log_class, "Rejecting connection - router-id not configured");
      return -1;
    }

  /* Extract peer info from VPP session */
  transport_connection_t *tc;
  tc = session_get_transport (s);

  if (!tc->is_ip4)
    {
      vlib_log_warn (bgp_main.log_class, "Rejecting non-IPv4 connection");
      return -1;
    }

  clib_memcpy (&remote_addr, &tc->rmt_ip.ip4, sizeof (ip4_address_t));

  /* Check if this peer is configured and enabled */
  vec_foreach (peer, bm->peers)
    {
      if (peer->remote_addr.as_u32 == remote_addr.as_u32)
        {
          peer_found = 1;
          break;
        }
    }

  if (!peer_found)
    {
      vlib_log_warn (bgp_main.log_class, "Rejecting connection from unconfigured peer %U",
                    format_ip4_address, &remote_addr);
      return -1;
    }

  if (!peer->enabled)
    {
      vlib_log_warn (bgp_main.log_class, "Rejecting connection from disabled peer %U",
                    format_ip4_address, &remote_addr);
      return -1;
    }

  /* Check if there's already an existing session for this peer (collision detection) */
  bgp_session_t *existing_session = bgp_find_session_by_peer (&remote_addr);
  if (existing_session)
    {
      /* If existing session is established, reject the new connection */
      if (existing_session->state == BGP_STATE_ESTABLISHED)
        {
          vlib_log_warn (bgp_main.log_class, "Rejecting connection from %U - session already ESTABLISHED",
                         format_ip4_address, &remote_addr);
          return -1;
        }

      /* If we're in the middle of connecting, use BGP ID for collision detection
       * Keep the connection from the peer with the higher BGP ID
       * For now, if we don't know remote BGP ID yet, prefer incoming connection
       */
      if (existing_session->state == BGP_STATE_CONNECT ||
          existing_session->state == BGP_STATE_OPEN_SENT)
        {
          if (existing_session->remote_bgp_id != 0)
            {
              /* We know the remote BGP ID, apply collision detection */
              if (clib_net_to_host_u32 (bm->router_id) >
                  clib_net_to_host_u32 (existing_session->remote_bgp_id))
                {
                  /* Keep existing outgoing connection */
                  return -1;
                }
              else
                {
                  /* Accept incoming, close existing */
                  /* Close the existing outgoing connection */
                  if (existing_session->vpp_session_handle != SESSION_INVALID_HANDLE)
                    {
                      session_t *existing_vpp_s = session_get_from_handle (existing_session->vpp_session_handle);
                      if (existing_vpp_s)
                        session_transport_close (existing_vpp_s);
                    }
                  bgp_session_free (existing_session);
                }
            }
          else
            {
              /* Remote BGP ID unknown, prefer incoming connection (simpler state) */
              if (existing_session->vpp_session_handle != SESSION_INVALID_HANDLE)
                {
                  session_t *existing_vpp_s = session_get_from_handle (existing_session->vpp_session_handle);
                  if (existing_vpp_s)
                    session_transport_close (existing_vpp_s);
                }
              bgp_session_free (existing_session);
            }
        }
      /* For other states (IDLE, ACTIVE), the existing session is not actively connecting,
       * so we can safely replace it with the incoming connection */
      else if (existing_session->state == BGP_STATE_IDLE ||
               existing_session->state == BGP_STATE_ACTIVE)
        {
          bgp_session_free (existing_session);
        }
      else
        {
          /* Unexpected state, log and reject */
          vlib_log_warn (bgp_main.log_class, "Unexpected session state %U for peer %U, rejecting connection",
                        format_bgp_state, existing_session->state,
                        format_ip4_address, &remote_addr);
          return -1;
        }
    }

  /* Allocate session on the same thread as the VPP session */
  session = bgp_session_alloc (s->thread_index);

  session->vpp_session_handle = session_handle (s);
  session->conn_state = BGP_CONN_STATE_ESTABLISHED;

  clib_memcpy (&session->remote_addr, &tc->rmt_ip.ip4,
              sizeof (ip4_address_t));
  clib_memcpy (&session->local_addr, &tc->lcl_ip.ip4,
              sizeof (ip4_address_t));

  session->local_bgp_id = bm->router_id;
  session->local_as = peer->local_as ? peer->local_as : bm->local_as;
  session->remote_as = peer->remote_as;
  session->hold_time = peer->hold_time;
  session->keepalive_time = peer->keepalive_time;
  session->connection_mode = peer->connection_mode;
  session->sw_if_index = peer->sw_if_index;
  session->peer_index = peer - bm->peers; /* Store for reconnection */
  session->connection_mode = peer->connection_mode;

  /* Set opaque data */
  s->opaque = session->session_index;

  /* For passive connections, we wait for the peer to send OPEN first.
   * Transition to ACTIVE state to indicate we're ready to receive the OPEN message.
   */
  bgp_session_state_change (session, BGP_STATE_ACTIVE);

  return 0;
}

void
bgp_app_session_disconnect_callback (session_t *s)
{
  bgp_worker_t *wrk;
  bgp_session_t *session;

  /* Check if session index is valid */
  if (s->opaque == ~0)
    return;

  /* Use the VPP session thread index for the worker pool */
  wrk = bgp_worker_get (s->thread_index);

  /* Verify the pool element is valid before accessing */
  if (pool_is_free_index (wrk->session_pool, s->opaque))
    return;

  session = bgp_session_get (s->opaque, s->thread_index);

  vlib_log_warn (bgp_main.log_class,
                 "Peer %U disconnected (state: %U, local-AS: %u, remote-AS: %u)",
                 format_ip4_address, &session->remote_addr,
                 format_bgp_state, session->state,
                 session->local_as, session->remote_as);

  bgp_session_state_change (session, BGP_STATE_IDLE);
  bgp_session_free (session);
}

int
bgp_app_session_connected_callback (u32 app_index, u32 api_context,
                                    session_t *s, session_error_t err)
{
  u32 session_index = api_context & 0xFFFFFF;
  u32 session_thread_index = (api_context >> 24) & 0xFF;
  bgp_session_t *session;

  if (err)
    {
      session = bgp_session_get (session_index, session_thread_index);
      if (!session)
        return -1;
      /* Use debug logging to avoid flooding logs on repeated failures */
      vlib_log_warn (bgp_main.log_class, "Connection to peer %U failed: %U (local-AS: %u, remote-AS: %u)",
               format_ip4_address, &session->remote_addr,
               format_session_error, err,
               session->local_as, session->remote_as);
      bgp_session_free (session);
      /* Mark opaque as invalid to prevent disconnect callback from accessing freed session */
      s->opaque = ~0;
      return -1;
    }

  /* BGP always runs on main thread */
  session = bgp_session_get (session_index, session_thread_index);
  if (!session)
    return -1;
  session->vpp_session_handle = session_handle (s);
  session->conn_state = BGP_CONN_STATE_ESTABLISHED;

  /* Set opaque data */
  s->opaque = session->session_index;

  vlib_log_info (bgp_main.log_class, "BGP connected to %U",
          format_ip4_address, &session->remote_addr);

  bgp_session_state_change (session, BGP_STATE_OPEN_SENT);

  return 0;
}

int
bgp_app_rx_callback (session_t *s)
{
  bgp_worker_t *wrk;
  bgp_session_t *session;
  svm_fifo_t *rx_fifo;
  u32 max_dequeue, len;
  u8 *data = 0;

  /* Check if session index is valid */
  if (s->opaque == ~0)
    return 0;

  /* Use the VPP session thread index for the worker pool */
  wrk = bgp_worker_get (s->thread_index);

  /* Verify the pool element is valid before accessing */
  if (pool_is_free_index (wrk->session_pool, s->opaque))
    return 0;

  session = bgp_session_get (s->opaque, s->thread_index);
  rx_fifo = s->rx_fifo;
  max_dequeue = svm_fifo_max_dequeue (rx_fifo);

  if (max_dequeue == 0)
    return 0;

  /* Read data from fifo */
  vec_validate (data, max_dequeue - 1);
  len = svm_fifo_dequeue (rx_fifo, max_dequeue, data);

  if (len > 0)
    {
      bgp_process_rx_data (session, data, len);
    }

  vec_free (data);

  return 0;
}

int
bgp_app_tx_callback (session_t *s)
{
  /* Currently not used - we push data directly */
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
bgp_app_transport_closed_callback (session_t *s)
{
  /* Treat transport closed like disconnect */
  bgp_app_session_disconnect_callback (s);
}

void
bgp_app_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* Cleanup is handled by disconnect callback */
  /* Nothing extra to do here */
}

void
bgp_app_half_open_cleanup_callback (session_t *s)
{
  /* Cleanup half-open connection state if needed */
  /* For BGP, we don't track half-open separately, so this is a no-op */
}
