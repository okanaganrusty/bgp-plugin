#include <bgp_evpn/bgp.h>
#include <vlib/vlib.h>

/**
 * BGP Process Node
 *
 * This process node runs periodically on the main thread to handle:
 * - Keepalive timer checking and sending (OpenConfirm, Established)
 * - Hold timer checking in every state that waits on the peer
 * - TCP connect timeout, and reconnect (idle-hold backoff) for active peers
 */
static uword
bgp_process_fn (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  f64 timeout = 1.0; /* Check every second */
  f64 last_full = 0;
  uword *event_data = 0;

  while (1)
    {
      /* Every 100 ms while a peer uses BFD (its state is polled), the rest
       * of the work once a second */
      timeout = bgp_bfd_in_use () ? 0.1 : 1.0;
      vlib_process_wait_for_event_or_clock (vm, timeout);
      (void) vlib_process_get_events (vm, &event_data);

      f64 now = vlib_time_now (vm);

      /* Only process if BGP is enabled */
      if (!bgp_is_enabled ())
        {
          vec_reset_length (event_data);
          continue;
        }

      /* Quiesce all worker threads while we walk the per-worker session pools,
       * run best-path/FIB work, and (for keepalive/notification) enqueue to
       * transport TX fifos owned by other threads. The worker barrier makes
       * this mutually exclusive with the worker-thread session callbacks. */
      bgp_main_thread_lock ();

      bgp_bfd_poll ();
      /* New dynamic neighbors: their group's settings, at once */
      bgp_peer_group_pending ();
      if (now - last_full < 0.95)
	{
	  bgp_main_thread_unlock ();
	  vec_reset_length (event_data);
	  continue;
	}
      last_full = now;
      bgp_damp_tick (now);
      bgp_tcpc_tick (now);
      bgp_refused_tick (now);
      bgp_source_tick ();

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
              /* Keepalives are sent in OpenConfirm and Established. */
              if ((session->state == BGP_STATE_OPEN_CONFIRM ||
                   session->state == BGP_STATE_ESTABLISHED) &&
                  session->keepalive_time > 0 && session->hold_time > 0 &&
                  (now - session->last_keepalive_sent) >= session->keepalive_time)
                bgp_send_keepalive (session);

              /* Tx backlog: a peer that stopped reading is reset (no
               * NOTIFICATION: the stream may end inside a queued message);
               * otherwise send more of it (fallback for the drain
               * notification). */
              if (session->tx_overflow)
                {
                  bgp_session_stop (session, 0, 0, BGP_RETRY_IDLE_HOLD);
                  continue;
                }
              bgp_session_tx_flush (session);
              bgp_gr_tick (session, now);
              bgp_mrai_tick (session, now);

              /* Hold timer: armed in every state that waits on the peer
               * (passive Active with a transport, OpenSent, OpenConfirm,
               * Established). */
              if (session->hold_timer != 0 && now >= session->hold_timer)
                {
                  vlib_log_warn (bgp_get_main ()->log_class,
                                 "Hold timer expired for peer %U in %U",
                                 format_bgp_addr, &session->remote_addr,
                                 format_bgp_state, session->state);
                  bgp_session_stop (session, BGP_ERR_HOLD_TIMER, 0,
                                    BGP_RETRY_IDLE_HOLD);
                  continue;
                }

              /* Connect timeout: our TCP connect has not completed. Give up
               * on it and retry on the next tick; a late completion is
               * rejected in the connected callback. */
              if (session->state == BGP_STATE_CONNECT &&
                  session->connect_retry_timer != 0 &&
                  now >= session->connect_retry_timer)
                {
                  vlib_log_warn (bgp_get_main ()->log_class,
                                 "TCP connect to %U timed out",
                                 format_bgp_addr, &session->remote_addr);
                  bgp_session_stop (session, 0, 0, BGP_RETRY_NOW);
                  continue;
                }

              /* Reset the reconnect backoff once a session has stayed up
               * for the current idle-hold time. */
              if (session->state == BGP_STATE_ESTABLISHED)
                {
                  bgp_peer_config_t *peer;
                  vec_foreach (peer, bm->peers)
                    {
                      if (bgp_addr_eq (&peer->remote_addr, &session->remote_addr))
                        {
                          if (peer->idle_hold_time &&
                              (now - session->established_time) >=
                                peer->idle_hold_time)
                            peer->idle_hold_time = 0;
                          break;
                        }
                    }
                }

              /* Reconnect timer for active-mode peers in Idle/Active */
              if (session->state == BGP_STATE_IDLE ||
                  session->state == BGP_STATE_ACTIVE)
                {
                  bgp_session_handle_connect_retry_timer (session);
                }
              }
            }
        }

      /* EVPN multihoming: finish DF wait timers, follow attachments */
      bgp_evpn_es_tick (now);

      /* IPv4 next hops: re-resolve, re-run the decision on a change */
      bgp_nh_tick ();
      bgp_rib6_nh_tick ();

      /* Limits: memory sampling, drop events, refresh, stats gauges */
      bgp_limits_tick (now);

      /* EVPN: retry missing bridge domains, follow VTEP address changes */
      bgp_evpn_l2_tick (now);

      /* Connected and static routes for the peers that want them */
      bgp_redist_tick ();

      /* Dynamic neighbors whose sessions ended */
      bgp_peer_group_tick ();

      bgp_main_thread_unlock ();

      vec_reset_length (event_data);
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_process_node) = {
  .function = bgp_process_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-process",
};
