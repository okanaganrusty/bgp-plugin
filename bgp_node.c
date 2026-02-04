#include <bgp/bgp.h>
#include <vlib/vlib.h>

/**
 * BGP Process Node
 *
 * This process node runs periodically on the main thread to handle:
 * - Keepalive timer checking and sending
 * - Hold timer checking for peer timeout detection
 * - Connect retry timer for failed active connections
 */
static uword
bgp_process_fn (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bgp_main_t *bm = &bgp_main;
  f64 timeout = 1.0; /* Check every second */
  uword *event_data = 0;

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, timeout);
      (void) vlib_process_get_events (vm, &event_data);

      f64 now = vlib_time_now (vm);

      /* Only process if BGP is enabled */
      if (bm->app_index == (u32) ~0)
        {
          vec_reset_length (event_data);
          continue;
        }

      /* Get the worker for main thread */
      if (vec_len (bm->wrk) > 0)
        {
          bgp_session_t *session;
          u32 thread_index = 0;

          /* Iterate through ALL workers - sessions can be on any worker thread */
          vec_foreach_index (thread_index, bm->wrk)
            {
              bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);

              pool_foreach (session, wrk->session_pool)
            {
              /* Check keepalive timer for established sessions */
              if (session->state == BGP_STATE_ESTABLISHED)
                {
                  /* Announce routes on first iteration after session established */
                  if (!session->initial_routes_announced)
                    {
                      bgp_prefix_t *prefix;
                      bgp_peer_config_t *peer;
                      u32 routes_announced = 0;

                      vlib_log_info (bgp_main.log_class, "Announcing initial routes to peer %U",
                              format_ip4_address, &session->remote_addr);

                      /* First, redistribute connected routes if configured for this peer */
                      vec_foreach (peer, bm->peers)
                        {
                          if (peer->remote_addr.as_u32 == session->remote_addr.as_u32)
                            {
                              if (peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED)
                                {
                                  vlib_log_info (bgp_main.log_class, "Peer has redistribute connected enabled, populating prefix pool...");
                                }
                              bgp_redistribute_connected (vm, session, peer);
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

                      session->initial_routes_announced = 1;
                    }

                  f64 elapsed = now - session->last_keepalive_sent;

                  /* Send keepalive if needed */
                  if (session->keepalive_time > 0 && session->hold_time > 0)
                    {
                      if (elapsed >= session->keepalive_time)
                        {
                          vlib_log_info (bgp_main.log_class, "Sending keepalive to %U (elapsed %.2f >= interval %u)",
                                  format_ip4_address, &session->remote_addr,
                                  elapsed, session->keepalive_time);
                          bgp_send_keepalive (session);
                        }
                    }

                  /* Check hold timer - if no message received, close session */
                  if (session->hold_time > 0 &&
                      (now - session->last_msg_received) >= session->hold_time)
                    {
                      /* Peer likely restarted - log and prepare for reconnection */
                      vlib_log_warn (bgp_main.log_class,
                                    "Hold timer expired for peer %U - no messages for %.1f seconds (threshold: %u). "
                                    "Peer may have restarted. Closing session and preparing reconnection.",
                                    format_ip4_address, &session->remote_addr,
                                    now - session->last_msg_received,
                                    session->hold_time);

                      /* Send notification before closing */
                      bgp_send_notification (session, BGP_ERR_HOLD_TIMER, 0);

                      /* Track restart for exponential backoff */
                      session->restart_count++;

                      /* Disconnect and transition to IDLE */
                      bgp_session_disconnect (session);

                      /* Schedule reconnection attempt with exponential backoff
                       * Wait time: min(connect_retry_time * 2^restart_count, 300 seconds) */
                      f64 backoff = session->connect_retry_time * (1 << (session->restart_count > 5 ? 5 : session->restart_count));
                      if (backoff > 300.0)
                        backoff = 300.0;

                      session->next_restart_attempt = now + backoff;
                      session->connect_retry_timer = now + backoff;

                      vlib_log_info (bgp_main.log_class,
                                    "Will attempt reconnection to %U in %.1f seconds (restart #%u)",
                                    format_ip4_address, &session->remote_addr,
                                    backoff, session->restart_count);
                    }
                }

              /* Check connect retry timer for failed connections in active mode */
              if (session->state == BGP_STATE_IDLE ||
                  session->state == BGP_STATE_ACTIVE)
                {
                  bgp_session_handle_connect_retry_timer (session);
                }

              /* Check for sessions stuck in OPEN_SENT or OPEN_CONFIRM for > 10 seconds */
              if (session->state == BGP_STATE_OPEN_SENT ||
                  session->state == BGP_STATE_OPEN_CONFIRM)
                {
                  f64 time_in_state = now - session->state_entered_time;
                  if (time_in_state >= 10.0)
                    {
                      vlib_log_warn (bgp_main.log_class,
                                    "BGP session %U stuck in %U state for %.1f seconds, resetting",
                                    format_ip4_address, &session->remote_addr,
                                    format_bgp_state, session->state,
                                    time_in_state);
                      /* Reset and attempt to re-establish */
                      bgp_session_disconnect (session);
                      bgp_session_state_change (session, BGP_STATE_IDLE);

                      /* Set retry timer to reconnect */
                      session->connect_retry_timer = now + session->connect_retry_time;
                    }
                }
              }
            }
        }

      /* Install best routes into FIB (runs every second on main thread, safe) */
      bgp_rib_install_best_routes ();

      /* Periodic FIB synchronization (every 60 seconds) */
      if (bm->fib_sync_enabled)
        {
          if ((now - bm->last_fib_sync) >= 60.0)
            {
              bgp_rib_sync_from_fib ();
            }
        }

      vec_reset_length (event_data);
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_process_node) = {
  .function = bgp_process_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-process",
};
