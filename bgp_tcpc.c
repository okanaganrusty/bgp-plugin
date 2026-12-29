/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_tcpc.c - TCP clients next to the BGP sessions: RPKI-RTR caches
 * (bgp_rpki.c) and BMP stations (bgp_bmp.c)
 *
 * A second built-in session-layer application, "bgp-aux", so the BGP
 * session callbacks are not involved. Same threading model as the BGP
 * sessions (bgp_session.c): the VPP callbacks run on any thread and post an
 * event to the BGP thread; fifos are read and written from the BGP thread;
 * a transport is closed with an RPC to the thread that owns it.
 *
 * A client connects while it is configured; bgp-process (bgp_tcpc_tick)
 * connects again retry seconds after a failure or a close.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>

typedef struct
{
  session_handle_t handle; /* SESSION_INVALID_HANDLE: connect failed */
  svm_fifo_t *rx_fifo, *tx_fifo;
  u32 index;
} bgp_tcpc_evt_t;

static inline void
bgp_tcpc_post (void *fp, void *arg)
{
  session_send_rpc_evt_to_thread_force (BGP_THREAD_INDEX, fp, arg);
}

static bgp_tcpc_t *
bgp_tcpc_by_handle (session_handle_t h)
{
  bgp_main_t *bm = bgp_get_main ();
  uword *p = hash_get (bm->tcpc_by_handle, h);
  return p ? pool_elt_at_index (bm->tcpcs, p[0]) : 0;
}

static void
bgp_tcpc_disconnect_rpc (void *arg)
{
  vnet_disconnect_args_t a = {
    .handle = (session_handle_t) pointer_to_uword (arg),
    .app_index = bgp_get_main ()->tcpc_app_index,
  };
  if (a.app_index != (u32) ~0)
    vnet_disconnect_session (&a);
}

static void
bgp_tcpc_close_transport (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();
  if (c->handle != SESSION_INVALID_HANDLE)
    {
      hash_unset (bm->tcpc_by_handle, c->handle);
      session_send_rpc_evt_to_thread_force (session_thread_from_handle (c->handle),
					    bgp_tcpc_disconnect_rpc,
					    uword_to_pointer (c->handle, void *));
    }
  c->handle = SESSION_INVALID_HANDLE;
  c->rx_fifo = c->tx_fifo = 0;
  vec_reset_length (c->rx);
  vec_reset_length (c->tx);
}

static void
bgp_tcpc_dispatch_down (bgp_tcpc_t *c)
{
  if (c->kind == BGP_TCPC_RTR)
    bgp_rpki_down (c);
  else
    bgp_bmp_down (c);
}

/* The connection is gone (closed by either end, or failed): again later */
void
bgp_tcpc_drop (bgp_tcpc_t *c, char *why)
{
  u8 was_up = c->state == BGP_TCPC_UP;
  bgp_tcpc_close_transport (c);
  c->state = BGP_TCPC_IDLE;
  c->retry_at = vlib_time_now (vlib_get_main ()) + c->retry;
  if (why)
    {
      vec_free (c->last_error);
      c->last_error = format (0, "%s", why);
    }
  if (was_up)
    {
      c->downs++;
      bgp_tcpc_dispatch_down (c);
    }
}

/* Its port changed: to the new one at the next tick */
void
bgp_tcpc_reconnect (bgp_tcpc_t *c, u16 port)
{
  if (c->state != BGP_TCPC_IDLE)
    bgp_tcpc_drop (c, "port changed");
  c->port = port;
  c->retry_at = 0;
}

/* Send what is queued */
static void
bgp_tcpc_flush (bgp_tcpc_t *c)
{
  svm_fifo_t *f = c->tx_fifo;
  u32 n;
  int rv;

  if (!f || !vec_len (c->tx))
    return;
  n = clib_min (vec_len (c->tx), svm_fifo_max_enqueue_prod (f));
  /* The rest goes when the fifo is empty (bgp_tcpc_tx_evt). Asked for before
   * the fifo is filled: a worker may drain it at once. */
  if (n < vec_len (c->tx))
    svm_fifo_add_want_deq_ntf (f, SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  if (n && (rv = svm_fifo_enqueue (f, n, c->tx)) > 0)
    {
      vec_delete (c->tx, rv, 0);
      if (svm_fifo_set_event (f))
	session_program_tx_io_evt (c->handle, SESSION_IO_EVT_TX);
    }
}

/* There may be room to send */
static void
bgp_tcpc_tx (bgp_tcpc_t *c)
{
  bgp_tcpc_flush (c);
  if (c->kind == BGP_TCPC_BMP)
    bgp_bmp_tx (c);
}

/* Queue data. A client that falls 16 MB behind is reset. */
void
bgp_tcpc_send (bgp_tcpc_t *c, u8 *data, u32 len)
{
  if (c->state != BGP_TCPC_UP)
    return;
  if (vec_len (c->tx) + len > (16 << 20))
    {
      bgp_tcpc_drop (c, "send backlog over 16 MB");
      return;
    }
  vec_add (c->tx, data, len);
  c->tx_bytes += len;
  bgp_tcpc_flush (c);
}

static void
bgp_tcpc_rx (bgp_tcpc_t *c)
{
  svm_fifo_t *f = c->rx_fifo;
  u32 n, old;
  int rv;

  if (!f)
    return;
  n = svm_fifo_max_dequeue_cons (f);
  if (!n)
    return;
  old = vec_len (c->rx);
  vec_validate (c->rx, old + n - 1);
  rv = svm_fifo_dequeue (f, n, c->rx + old);
  vec_set_len (c->rx, old + (rv > 0 ? rv : 0));
  if (rv <= 0)
    return;
  c->rx_bytes += rv;
  /* A reply for later: the fifo can take more */
  if (svm_fifo_needs_deq_ntf (f, rv))
    {
      svm_fifo_clear_deq_ntf (f);
      session_program_transport_io_evt (c->handle, SESSION_IO_EVT_RX);
    }
  if (c->kind == BGP_TCPC_RTR)
    bgp_rpki_rx (c);
  else
    bgp_bmp_rx (c);
}

/* --- events on the BGP thread ------------------------------------------- */

static void
bgp_tcpc_connected_evt (void *arg)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_tcpc_evt_t *e = arg;
  u32 index = e->index & 0xffff;
  bgp_tcpc_t *c = pool_is_free_index (bm->tcpcs, index) ? 0 : pool_elt_at_index (bm->tcpcs, index);

  if (c && c->connect_seq != (u16) (e->index >> 16))
    c = 0; /* an earlier attempt, or another client in the slot */

  if (e->handle == SESSION_INVALID_HANDLE)
    {
      if (c && c->state == BGP_TCPC_CONNECTING)
	bgp_tcpc_drop (c, "connect failed");
      goto done;
    }
  if (!c || c->state != BGP_TCPC_CONNECTING)
    {
      /* deleted or given up meanwhile */
      session_send_rpc_evt_to_thread_force (session_thread_from_handle (e->handle),
					    bgp_tcpc_disconnect_rpc,
					    uword_to_pointer (e->handle, void *));
      goto done;
    }
  c->handle = e->handle;
  c->rx_fifo = e->rx_fifo;
  c->tx_fifo = e->tx_fifo;
  c->state = BGP_TCPC_UP;
  c->ups++;
  c->up_since = vlib_time_now (vlib_get_main ());
  vec_free (c->last_error);
  hash_set (bm->tcpc_by_handle, c->handle, c - bm->tcpcs);
  if (c->kind == BGP_TCPC_RTR)
    bgp_rpki_up (c);
  else
    bgp_bmp_up (c);
  if (c->state == BGP_TCPC_UP)
    bgp_tcpc_rx (c);
done:
  clib_mem_free (e);
}

static void
bgp_tcpc_rx_evt (void *arg)
{
  bgp_tcpc_t *c = bgp_tcpc_by_handle ((session_handle_t) pointer_to_uword (arg));
  if (c)
    bgp_tcpc_rx (c);
}

static void
bgp_tcpc_tx_evt (void *arg)
{
  bgp_tcpc_t *c = bgp_tcpc_by_handle ((session_handle_t) pointer_to_uword (arg));
  if (!c)
    return;
  /* The fifo notifies once, until this is reset */
  if (c->tx_fifo)
    svm_fifo_reset_has_deq_ntf (c->tx_fifo);
  bgp_tcpc_tx (c);
}

static void
bgp_tcpc_closed_evt (void *arg)
{
  session_handle_t h = (session_handle_t) pointer_to_uword (arg);
  bgp_tcpc_t *c = bgp_tcpc_by_handle (h);
  if (!c)
    return;
  bgp_tcpc_rx (c);
  if (c->handle == h)
    bgp_tcpc_drop (c, "closed by the remote end");
}

/* --- VPP callbacks (any thread) ------------------------------------------ */

static int
bgp_tcpc_connected_cb (u32 app_wrk_index, u32 api_context, session_t *s, session_error_t err)
{
  bgp_tcpc_evt_t *e = clib_mem_alloc (sizeof (*e));
  clib_memset (e, 0, sizeof (*e));
  e->handle = SESSION_INVALID_HANDLE;
  e->index = api_context;
  if (s && !err)
    {
      e->handle = session_handle (s);
      e->rx_fifo = s->rx_fifo;
      e->tx_fifo = s->tx_fifo;
      s->opaque = ~0;
    }
  bgp_tcpc_post (bgp_tcpc_connected_evt, e);
  return 0;
}

static int
bgp_tcpc_accept_cb (session_t *s)
{
  return -1; /* clients only */
}

static int
bgp_tcpc_rx_cb (session_t *s)
{
  bgp_tcpc_post (bgp_tcpc_rx_evt, uword_to_pointer (session_handle (s), void *));
  return 0;
}

static int
bgp_tcpc_tx_cb (session_t *s)
{
  bgp_tcpc_post (bgp_tcpc_tx_evt, uword_to_pointer (session_handle (s), void *));
  return 0;
}

static void
bgp_tcpc_closed_cb (session_t *s)
{
  bgp_tcpc_post (bgp_tcpc_closed_evt, uword_to_pointer (session_handle (s), void *));
}

static void
bgp_tcpc_cleanup_cb (session_t *s, session_cleanup_ntf_t ntf)
{
}

static void
bgp_tcpc_half_open_cleanup_cb (session_t *s)
{
}

static int
bgp_tcpc_segment_cb (u32 client_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t bgp_tcpc_cb_vft = {
  .session_accept_callback = bgp_tcpc_accept_cb,
  .session_disconnect_callback = bgp_tcpc_closed_cb,
  .session_connected_callback = bgp_tcpc_connected_cb,
  .session_reset_callback = bgp_tcpc_closed_cb,
  .session_transport_closed_callback = bgp_tcpc_closed_cb,
  .session_cleanup_callback = bgp_tcpc_cleanup_cb,
  .half_open_cleanup_callback = bgp_tcpc_half_open_cleanup_cb,
  .add_segment_callback = bgp_tcpc_segment_cb,
  .del_segment_callback = bgp_tcpc_segment_cb,
  .builtin_app_rx_callback = bgp_tcpc_rx_cb,
  .builtin_app_tx_callback = bgp_tcpc_tx_cb,
};

static int
bgp_tcpc_attach (void)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_app_attach_args_t _a, *a = &_a;
  u64 options[APP_OPTIONS_N_OPTIONS];

  if (bm->tcpc_app_index != (u32) ~0)
    return 0;
  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));
  a->api_client_index = APP_INVALID_INDEX;
  a->name = format (0, "bgp-aux");
  a->session_cb_vft = &bgp_tcpc_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = 32 << 20;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = 256 << 10;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = 256 << 10;
  a->options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  if (vnet_application_attach (a))
    {
      vec_free (a->name);
      return -1;
    }
  bm->tcpc_app_index = a->app_index;
  vec_free (a->name);
  return 0;
}

static void
bgp_tcpc_connect (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();
  vnet_connect_args_t _a, *a = &_a;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;

  if (bgp_tcpc_attach ())
    {
      bgp_tcpc_drop (c, "cannot attach to the session layer");
      return;
    }
  clib_memset (a, 0, sizeof (*a));
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  sep.is_ip4 = ip46_address_is_ip4 (&c->addr);
  sep.ip = c->addr;
  sep.port = clib_host_to_net_u16 (c->port);
  sep.peer.sw_if_index = ENDPOINT_INVALID_INDEX;
  a->sep_ext = sep;
  a->app_index = bm->tcpc_app_index;
  /* The pool index and this attempt: a late answer to an earlier attempt,
   * or to a client deleted meanwhile whose slot was reused, is refused. */
  static u16 connect_seq; /* global: a reused slot is zeroed */
  ASSERT (c - bm->tcpcs < (1 << 16));
  c->connect_seq = ++connect_seq;
  a->api_context = (c - bm->tcpcs) | ((u32) c->connect_seq << 16);
  c->state = BGP_TCPC_CONNECTING;
  c->connect_at = vlib_time_now (vlib_get_main ());
  if (vnet_connect2 (a))
    bgp_tcpc_drop (c, "connect refused by the session layer");
}

/* bgp-process, once a second */
void
bgp_tcpc_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_tcpc_t *c;

  pool_foreach (c, bm->tcpcs)
    {
      if (c->state == BGP_TCPC_IDLE && now >= c->retry_at)
	bgp_tcpc_connect (c);
      else if (c->state == BGP_TCPC_CONNECTING && now - c->connect_at > 30)
	bgp_tcpc_drop (c, "connect timed out");
      else if (c->state == BGP_TCPC_UP && vec_len (c->tx))
	bgp_tcpc_tx (c); /* should the notification have been missed */
      if (c->kind == BGP_TCPC_RTR)
	bgp_rpki_tick (c, now);
      else
	bgp_bmp_tick (c, now);
    }
}

/* Can a client connect there? */
clib_error_t *
bgp_tcpc_check (ip46_address_t *addr)
{
  if (ip46_address_is_ip4 (addr))
    return 0;
  if (ip6_address_is_link_local_unicast (&addr->ip6))
    return clib_error_return (0, "link-local addresses are not supported");
  if (ip6_address_is_multicast (&addr->ip6) || bgp_addr_is_mapped (&addr->ip6))
    return clib_error_return (0, "not a unicast address");
  return 0;
}

bgp_tcpc_t *
bgp_tcpc_add (u8 kind, ip46_address_t *addr, u16 port, u32 retry)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_tcpc_t *c;

  pool_get_zero (bm->tcpcs, c);
  c->kind = kind;
  c->addr = *addr;
  c->port = port;
  c->retry = retry ? retry : 30;
  c->handle = SESSION_INVALID_HANDLE;
  c->state = BGP_TCPC_IDLE;
  c->retry_at = 0; /* at the next tick */
  return c;
}

void
bgp_tcpc_del (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_tcpc_close_transport (c);
  vec_free (c->rx);
  vec_free (c->tx);
  vec_free (c->last_error);
  vec_free (c->bmp_dump);
  pool_put (bm->tcpcs, c);
}

bgp_tcpc_t *
bgp_tcpc_find (u8 kind, ip46_address_t *addr, u16 port)
{
  bgp_tcpc_t *c;
  pool_foreach (c, bgp_get_main ()->tcpcs)
    if (c->kind == kind && bgp_addr_eq (&c->addr, addr) && (!port || c->port == port))
      return c;
  return 0;
}

u8 *
format_bgp_tcpc (u8 *s, va_list *args)
{
  bgp_tcpc_t *c = va_arg (*args, bgp_tcpc_t *);
  f64 now = vlib_time_now (vlib_get_main ());
  static char *st[] = { "idle", "connecting", "up" };

  s = format (s, "%U port %u: %s", format_bgp_addr, &c->addr, c->port, st[c->state]);
  if (c->state == BGP_TCPC_UP)
    s = format (s, " for %U", format_bgp_duration, now - c->up_since);
  else if (c->state == BGP_TCPC_IDLE && c->retry_at > now)
    s = format (s, ", retry in %.0f s", c->retry_at - now);
  if (c->last_error)
    s = format (s, " (%v)", c->last_error);
  s = format (s, ", %u up / %u down, %lu B in, %lu B out", c->ups, c->downs, c->rx_bytes,
	      c->tx_bytes);
  return s;
}
