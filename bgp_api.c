/*
 * BGP plugin binary API handlers (bgp_evpn.api).
 *
 * Configuration handlers translate the message and call the same bgp_ctl_*
 * operation as the CLI. Handlers run on the main thread, under the worker
 * barrier (not mp-safe), like the CLI. Every request is autoendian (bgp_evpn.api):
 * a handler gets it in host order, and vl_api_send_msg_end () and the *_END
 * reply macros convert what we send (message id included), so no field is
 * swapped here. Builds on VPP 26.10 and 27.02.
 */

#include <bgp_evpn/bgp.h>
#include <vlibapi/api.h>
#if __has_include(<vlib/api/api.h>)
/* VPP 27.02 and later: vl_api_send_msg_end () converts what it sends. */
#include <vlib/api/api.h>
#define BGP_SEND_END(reg, msg, type) vl_api_send_msg_end (reg, msg)
#else
/* VPP 26.10: convert with the message's generated endian function (only
 * messages with a handler have one registered, so call it by name). The
 * functions are defined by bgp_evpn.api.c, included at the end of this file. */
#include <vlibmemory/api.h>
#define BGP_ENDIAN_DECL(type)                                                 \
  static inline void vl_api_##type##_t_endian (vl_api_##type##_t *a,          \
					       bool to_net)
#define BGP_SEND_END(reg, msg, type)                                          \
  do                                                                          \
    {                                                                         \
      vl_api_##type##_t_endian (msg, 1 /* to network */);                     \
      vl_api_send_msg (reg, (u8 *) (msg));                                    \
    }                                                                         \
  while (0)
#endif
#include <vnet/ip/ip_types_api.h>
#if __has_include(<vnet/format_fns.h>)
/* VPP 26.10: format functions the generated bgp_evpn.api.c uses (27.02 has them
 * in the generated headers). */
#include <vnet/format_fns.h>
#endif
#include <vnet/l2/l2_input.h>
#include <vnet/fib/fib_table.h>

#include <bgp_evpn/bgp_evpn.api_enum.h>
#include <bgp_evpn/bgp_evpn.api_types.h>
#if !__has_include(<vlib/api/api.h>)
BGP_ENDIAN_DECL (bgp_as_path_list_entry_details);
BGP_ENDIAN_DECL (bgp_bmp_station_details);
BGP_ENDIAN_DECL (bgp_peer_group_details);
BGP_ENDIAN_DECL (bgp_listen_range_details);
BGP_ENDIAN_DECL (bgp_community_list_entry_details);
BGP_ENDIAN_DECL (bgp_ipv4_aggregate_details);
BGP_ENDIAN_DECL (bgp_ipv4_prefix_details);
BGP_ENDIAN_DECL (bgp_ipv6_network_details);
BGP_ENDIAN_DECL (bgp_peer_config_details);
BGP_ENDIAN_DECL (bgp_prefix_list_entry_details);
BGP_ENDIAN_DECL (bgp_route_policy_entry_details);
BGP_ENDIAN_DECL (bgp_rpki_cache_details);
BGP_ENDIAN_DECL (bgp_rpki_roa_details);
BGP_ENDIAN_DECL (bgp_rpki_roa6_details);
BGP_ENDIAN_DECL (bgp_rpki_vrp6_details);
BGP_ENDIAN_DECL (bgp_evpn_route_details);
BGP_ENDIAN_DECL (bgp_family_details);
BGP_ENDIAN_DECL (bgp_evpn_drop_event);
BGP_ENDIAN_DECL (bgp_evpn_es_details);
BGP_ENDIAN_DECL (bgp_evpn_es_df_details);
BGP_ENDIAN_DECL (bgp_evpn_rib_details);
BGP_ENDIAN_DECL (bgp_evpn_route_map_details);
BGP_ENDIAN_DECL (bgp_evpn_vni_details);
BGP_ENDIAN_DECL (bgp_ipv4_table_details);
BGP_ENDIAN_DECL (bgp_peer_details);
BGP_ENDIAN_DECL (bgp_peer_options_details);
BGP_ENDIAN_DECL (bgp_peer_state_change_event);
BGP_ENDIAN_DECL (bgp_peer_v2_details);
BGP_ENDIAN_DECL (bgp_startup_config_details);
BGP_ENDIAN_DECL (bgp_peer_tcp_key_details);
BGP_ENDIAN_DECL (bgp_route_details);
BGP_ENDIAN_DECL (bgp_evpn_tunnel_details);
BGP_ENDIAN_DECL (bgp_evpn_mac_details);
BGP_ENDIAN_DECL (bgp_evpn_fib_prefix_details);
BGP_ENDIAN_DECL (bgp_peer_stats_details);
BGP_ENDIAN_DECL (bgp_dampening_details);
BGP_ENDIAN_DECL (bgp_rpki_vrp_details);
BGP_ENDIAN_DECL (bgp_evpn_dup_mac_details);
#endif

#define REPLY_MSG_ID_BASE bm->msg_id_base
#include <vlibapi/api_helper_macros.h>

/* ---- helpers ------------------------------------------------------------- */

static u8 *bgp_api_last_error;

/* clib_error_t -> retval; the text is logged and kept for
 * bgp_get_last_error. */
static int
bgp_api_rv (clib_error_t *e)
{
  int rv = VNET_API_ERROR_INVALID_VALUE;
  u8 *what;

  if (!e)
    return 0;
  what = format (0, "%v%c", e->what, 0);
  if (strstr ((char *) what, "not found") || strstr ((char *) what, "no such") ||
      strstr ((char *) what, "is not mapped") || strstr ((char *) what, "not announced") ||
      strstr ((char *) what, "not configured"))
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  else if (strstr ((char *) what, "already"))
    rv = VNET_API_ERROR_VALUE_EXIST;
  vec_reset_length (bgp_api_last_error);
  bgp_api_last_error = format (bgp_api_last_error, "%v", e->what);
  vlib_log_warn (bgp_get_main ()->log_class, "API: %s", what);
  vec_free (what);
  clib_error_free (e);
  return rv;
}

/* Fixed-size API string -> vector (NULL if empty). */
static u8 *
bgp_api_str (u8 *s, u32 max)
{
  u32 n = strnlen ((char *) s, max);
  u8 *v = 0;
  if (n)
    vec_add (v, s, n);
  return v;
}

static void
bgp_api_str_out (u8 *dst, u32 max, u8 *v)
{
  u32 n = clib_min (vec_len (v), max - 1);
  clib_memset (dst, 0, max);
  if (n)
    clib_memcpy (dst, v, n);
}

static void
bgp_api_rt_in (vl_api_bgp_route_target_t *in, bgp_ext_community_t *rt)
{
  clib_memset (rt, 0, sizeof (*rt));
  rt->subtype = BGP_EVPN_EXT_COM_RT;
  rt->type = in->type;
  rt->as = in->any_as ? BGP_RT_ANY_AS : in->global_admin;
  rt->val = in->local_admin;
}

static void
bgp_api_rt_out (bgp_ext_community_t *rt, vl_api_bgp_route_target_t *out)
{
  out->type = rt->type & 0x3F;
  out->any_as = rt->as == BGP_RT_ANY_AS;
  out->global_admin = out->any_as ? 0 : rt->as;
  out->local_admin = rt->val;
}

static void
bgp_api_ip4_in (ip4_address_t *dst, u8 *src)
{
  clib_memcpy (dst, src, 4);
}

/* A peer address, IPv4 or IPv6. An IPv6 address that would read as an IPv4
 * one (::/96, see unformat_bgp_addr) becomes IPv4-mapped: never a peer. */
static ip46_address_t
bgp_api_addr (const vl_api_address_t *in)
{
  ip46_address_t a;

  ip46_address_reset (&a);
  if (ip_address_decode (in, &a) == IP46_TYPE_IP6 && !ip46_address_is_zero (&a) &&
      ip46_address_is_ip4 (&a))
    a.ip6.as_u16[5] = 0xffff;
  return a;
}

static void
bgp_api_addr_out (const ip46_address_t *a, vl_api_address_t *out)
{
  ip_address_encode (a, IP46_TYPE_ANY, out);
}

static u32
bgp_api_peer_state (bgp_peer_config_t *peer, bgp_session_t **sp)
{
  bgp_session_t *s = bgp_session_find_by_peer (&peer->remote_addr);
  if (sp)
    *sp = s;
  return s ? s->state : BGP_STATE_IDLE;
}

/* Whole seconds since then, 0 for never */
static u32
bgp_api_since (f64 t)
{
  return t ? vlib_time_now (vlib_get_main ()) - t : 0;
}

/* What most handlers share. BGP_API_HANDLER (msg, MSG): the body returns a
 * clib_error_t *, which becomes the reply's retval. BGP_API_DUMP (msg): the body
 * sends details to reg. Both bodies have mp and bm. */
#define BGP_API_HANDLER(msg, MSG)                                             \
  static clib_error_t *msg##_api (vl_api_##msg##_t *mp, bgp_main_t *bm);      \
  static void vl_api_##msg##_t_handler (vl_api_##msg##_t *mp)                 \
  {                                                                           \
    bgp_main_t *bm = bgp_get_main ();                                         \
    vl_api_##msg##_reply_t *rmp;                                              \
    int rv = bgp_api_rv (msg##_api (mp, bm));                                 \
    REPLY_MACRO_END (VL_API_##MSG##_REPLY);                                   \
  }                                                                           \
  static clib_error_t *msg##_api (vl_api_##msg##_t *mp, bgp_main_t *bm)

#define BGP_API_CALL(msg, MSG, call)                                          \
  BGP_API_HANDLER (msg, MSG) { return call; }

/* The same for a peer's address, addr */
#define BGP_API_PEER_CALL(msg, MSG, call)                                     \
  BGP_API_HANDLER (msg, MSG)                                                  \
  {                                                                           \
    ip46_address_t addr = bgp_api_addr (&mp->remote_addr);                    \
    return call;                                                              \
  }

#define BGP_API_DUMP(msg)                                                     \
  static void msg##_api (vl_api_##msg##_t *mp, bgp_main_t *bm,                \
			 vl_api_registration_t *reg);                         \
  static void vl_api_##msg##_t_handler (vl_api_##msg##_t *mp)                 \
  {                                                                           \
    vl_api_registration_t *reg =                                              \
      vl_api_client_index_to_registration (mp->client_index);                 \
    if (reg)                                                                  \
      msg##_api (mp, bgp_get_main (), reg);                                   \
  }                                                                           \
  static void msg##_api (vl_api_##msg##_t *mp, bgp_main_t *bm,                \
			 vl_api_registration_t *reg)

/* Declares rmp, a zeroed details message with extra bytes after it */
#define BGP_API_DETAILS(msg, MSG, extra)                                      \
  vl_api_##msg##_t *rmp = vl_msg_api_alloc (sizeof (*rmp) + (extra));         \
  clib_memset (rmp, 0, sizeof (*rmp) + (extra));                              \
  rmp->_vl_msg_id = VL_API_##MSG + bm->msg_id_base;                           \
  rmp->context = mp->context

#define BGP_API_STR_OUT(dst, v) bgp_api_str_out ((u8 *) (dst), sizeof (dst), v)
#define BGP_API_STR(src)	bgp_api_str (src, sizeof (src))

/* ---- event registrations -------------------------------------------------- */

typedef struct
{
  u32 client_index;
  u32 pid;
} bgp_api_client_t;

static bgp_api_client_t *bgp_api_state_clients;
static bgp_api_client_t *bgp_api_drop_clients;

static void
bgp_api_client_set (bgp_api_client_t **v, u32 client_index, u32 pid, u8 enable)
{
  for (int i = vec_len (*v) - 1; i >= 0; i--)
    if ((*v)[i].client_index == client_index)
      vec_del1 (*v, i);
  if (enable)
    {
      bgp_api_client_t c = { .client_index = client_index, .pid = pid };
      vec_add1 (*v, c);
    }
}

/* Main thread. */
void
bgp_api_send_peer_state_change (ip46_address_t *remote, bgp_state_t state)
{
  bgp_main_t *bm = bgp_get_main ();

  for (int i = vec_len (bgp_api_state_clients) - 1; i >= 0; i--)
    {
      bgp_api_client_t *c = &bgp_api_state_clients[i];
      vl_api_registration_t *reg = vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (bgp_api_state_clients, i);
	  continue;
	}
      vl_api_bgp_peer_state_change_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id =
	VL_API_BGP_PEER_STATE_CHANGE_EVENT + bm->msg_id_base;
      mp->client_index = c->client_index;
      mp->pid = c->pid;
      bgp_api_addr_out (remote, &mp->remote_addr);
      mp->state = state;
      BGP_SEND_END (reg, mp, bgp_peer_state_change_event);
    }
}

void
bgp_api_send_evpn_drop_event (u8 reason, ip46_address_t *peer, u32 vni,
			      u8 route_type, u64 dropped_total)
{
  bgp_main_t *bm = bgp_get_main ();

  for (int i = vec_len (bgp_api_drop_clients) - 1; i >= 0; i--)
    {
      bgp_api_client_t *c = &bgp_api_drop_clients[i];
      vl_api_registration_t *reg = vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (bgp_api_drop_clients, i);
	  continue;
	}
      vl_api_bgp_evpn_drop_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id = VL_API_BGP_EVPN_DROP_EVENT + bm->msg_id_base;
      mp->client_index = c->client_index;
      mp->pid = c->pid;
      mp->reason = reason;
      if (peer)
	bgp_api_addr_out (peer, &mp->peer);
      mp->vni = vni;
      mp->route_type = route_type;
      mp->dropped_total = dropped_total;
      BGP_SEND_END (reg, mp, bgp_evpn_drop_event);
    }
}

static void
vl_api_want_bgp_peer_state_change_events_t_handler (
  vl_api_want_bgp_peer_state_change_events_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_want_bgp_peer_state_change_events_reply_t *rmp;
  int rv = 0;

  bgp_api_client_set (&bgp_api_state_clients, mp->client_index,
		      mp->pid, mp->enable);
  REPLY_MACRO_END (VL_API_WANT_BGP_PEER_STATE_CHANGE_EVENTS_REPLY);
}

static void
vl_api_want_bgp_evpn_drop_events_t_handler (vl_api_want_bgp_evpn_drop_events_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_want_bgp_evpn_drop_events_reply_t *rmp;
  int rv = 0;

  bgp_api_client_set (&bgp_api_drop_clients, mp->client_index,
		      mp->pid, mp->enable);
  REPLY_MACRO_END (VL_API_WANT_BGP_EVPN_DROP_EVENTS_REPLY);
}

/* ---- global ---------------------------------------------------------------- */

BGP_API_HANDLER (bgp_enable, BGP_ENABLE)
{
  return bgp_enable (vlib_get_main ());
}

BGP_API_HANDLER (bgp_disable, BGP_DISABLE)
{
  return bgp_disable (vlib_get_main ());
}

BGP_API_HANDLER (bgp_set_local_as, BGP_SET_LOCAL_AS)
{
  return bgp_ctl_set_local_as (mp->local_as);
}

BGP_API_HANDLER (bgp_set_router_id, BGP_SET_ROUTER_ID)
{
  ip4_address_t rid;

  bgp_api_ip4_in (&rid, mp->router_id);
  return bgp_ctl_set_router_id (&rid);
}

static void
vl_api_bgp_get_config_t_handler (vl_api_bgp_get_config_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_get_config_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_BGP_GET_CONFIG_REPLY, ({
		  rmp->enabled = bgp_is_enabled ();
		  rmp->local_as = bm->local_as;
		  clib_memcpy (rmp->router_id, &bm->router_id, 4);
		  rmp->import_policy_any = bm->evpn_import_any;
		  rmp->auto_rt_import = bm->evpn_auto_rt_import;
		  rmp->auto_rt_any_as = bm->evpn_auto_rt_any_as;
		  rmp->auto_rt_export = bm->evpn_auto_rt_export;
		  rmp->auto_rt_as = bm->evpn_auto_rt_as;
		  rmp->max_routes_per_bd =
		    bm->limits.max_routes_per_bd;
		  rmp->max_routes = bm->limits.max_routes;
		  rmp->max_tunnels = bm->limits.max_tunnels;
		  rmp->min_free_memory_mb =
		    bm->limits.min_free_memory >> 20;
		  rmp->main_heap_free = bm->mem_free;
		  rmp->memory_low = bm->mem_low;
		}));
}

static void
vl_api_bgp_get_last_error_t_handler (vl_api_bgp_get_last_error_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_get_last_error_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_BGP_GET_LAST_ERROR_REPLY, ({
		  BGP_API_STR_OUT (rmp->error, bgp_api_last_error);
		}));
}

/* ---- peers ------------------------------------------------------------------ */

BGP_API_HANDLER (bgp_peer_add, BGP_PEER_ADD)
{
  bgp_ctl_peer_t a;

  bgp_ctl_peer_defaults (&a);
  bgp_api_ip4_in (&a.remote.ip4, mp->remote_addr);
  bgp_api_ip4_in (&a.local.ip4, mp->local_addr);
  a.remote_as = mp->remote_as;
  a.local_as = mp->local_as;
  a.sw_if_index = mp->sw_if_index;
  a.mode = mp->connection_mode;
  a.enable = 1; /* 0.1.0 behaviour: connect at once */
  return bgp_ctl_peer_add (&a);
}

BGP_API_HANDLER (bgp_peer_add_v2, BGP_PEER_ADD_V2)
{
  bgp_ctl_peer_t a;

  bgp_ctl_peer_defaults (&a);
  a.remote = bgp_api_addr (&mp->remote_addr);
  a.local = bgp_api_addr (&mp->local_addr);
  a.remote_as = mp->remote_as;
  a.local_as = mp->local_as;
  a.sw_if_index = mp->sw_if_index;
  a.mode = mp->mode;
  a.hold_time = mp->hold_time;
  a.connect_retry = mp->connect_retry;
  a.add_path = mp->add_path;
  a.max_routes = mp->max_routes;
  a.max_routes_warning_only = mp->max_routes_warning_only;
  a.soft_reconfig = mp->soft_reconfig_inbound;
  a.enable = mp->enable;
  return bgp_ctl_peer_add (&a);
}

BGP_API_PEER_CALL (bgp_peer_del, BGP_PEER_DEL, bgp_ctl_peer_delete (&addr))
BGP_API_PEER_CALL (bgp_peer_enable_disable, BGP_PEER_ENABLE_DISABLE,
		      bgp_ctl_peer_enable (&addr, mp->enable))
BGP_API_PEER_CALL (bgp_peer_set_mode, BGP_PEER_SET_MODE,
		      bgp_ctl_peer_set_mode (&addr, mp->mode))
BGP_API_PEER_CALL (bgp_peer_set_add_path, BGP_PEER_SET_ADD_PATH,
		      bgp_ctl_peer_set_add_path (&addr, mp->add_path))
BGP_API_PEER_CALL (bgp_peer_set_max_routes, BGP_PEER_SET_MAX_ROUTES,
		      bgp_ctl_peer_set_max_routes (&addr,
						   mp->max_routes,
						   mp->warning_only))
BGP_API_PEER_CALL (bgp_peer_set_soft_reconfig, BGP_PEER_SET_SOFT_RECONFIG,
		      bgp_ctl_peer_set_soft_reconfig (&addr, mp->enable))
BGP_API_PEER_CALL (bgp_peer_clear, BGP_PEER_CLEAR,
		      bgp_ctl_peer_clear (mp->all ? 0 : &addr))
BGP_API_PEER_CALL (bgp_peer_soft_in, BGP_PEER_SOFT_IN, bgp_ctl_peer_soft_in (&addr))
BGP_API_PEER_CALL (bgp_peer_soft_out, BGP_PEER_SOFT_OUT, bgp_ctl_peer_soft_out (&addr))
BGP_API_PEER_CALL (
  bgp_peer_route_refresh, BGP_PEER_ROUTE_REFRESH,
  mp->afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST ?
    bgp_ctl_peer_route_refresh (&addr, BGP_AFI_IPV6, BGP_SAFI_UNICAST) :
  mp->afi_safi == BGP_API_AFI_SAFI_L2VPN_EVPN ?
    bgp_ctl_peer_route_refresh (&addr, BGP_AFI_L2VPN, BGP_SAFI_EVPN) :
    bgp_ctl_peer_route_refresh (&addr, BGP_AFI_IPV4, BGP_SAFI_UNICAST))

BGP_API_DUMP (bgp_peer_dump)
{
  vlib_main_t *vm = vlib_get_main ();
  bgp_peer_config_t *peer;

  vec_foreach (peer, bm->peers)
    {
      if (!ip46_address_is_ip4 (&peer->remote_addr))
	continue;
      BGP_API_DETAILS (bgp_peer_details, BGP_PEER_DETAILS, 0);
      bgp_session_t *s;
      u32 state = bgp_api_peer_state (peer, &s);
      clib_memcpy (rmp->remote_addr, &peer->remote_addr.ip4, 4);
      clib_memcpy (rmp->local_addr, &peer->local_addr.ip4, 4);
      rmp->remote_as = peer->remote_as;
      rmp->local_as = bgp_peer_local_as (peer);
      rmp->state = state;
      if (s && state == BGP_STATE_ESTABLISHED)
	rmp->uptime = (u32) (vlib_time_now (vm) - s->established_time);
      BGP_SEND_END (reg, rmp, bgp_peer_details);
    }
}

BGP_API_DUMP (bgp_peer_v2_dump)
{
  vlib_main_t *vm = vlib_get_main ();
  bgp_peer_config_t *peer;
  ip46_address_t want;

  want = bgp_api_addr (&mp->remote_addr);

  vec_foreach (peer, bm->peers)
    {
      if (!ip46_address_is_zero (&want) && !bgp_addr_eq (&want, &peer->remote_addr))
	continue;

      BGP_API_DETAILS (bgp_peer_v2_details, BGP_PEER_V2_DETAILS, 0);
      bgp_peer_counters_t *pc = &peer->counters;
      bgp_session_t *s;
      u32 state = bgp_api_peer_state (peer, &s);
      u32 acc, imp, v4;
      f64 now = vlib_time_now (vm);

      bgp_peer_route_counts (peer, &acc, &imp, &v4);
      bgp_api_addr_out (&peer->remote_addr, &rmp->remote_addr);
      bgp_api_addr_out (&peer->local_addr, &rmp->local_addr);
      rmp->remote_as = peer->remote_as;
      rmp->local_as = bgp_peer_local_as (peer);
      rmp->mode = peer->connection_mode;
      rmp->enabled = peer->enabled;
      rmp->state = state;
      rmp->hold_time = peer->hold_time;
      rmp->connect_retry = peer->connect_retry_time;
      rmp->add_path = peer->addpath_evpn;
      rmp->max_routes = peer->max_routes;
      rmp->max_routes_warning_only = peer->max_routes_warning_only;
      rmp->soft_reconfig_inbound = peer->soft_reconfig_inbound;
      if (s)
	{
	  rmp->state_age = now - s->state_since;
	  if (state == BGP_STATE_ESTABLISHED)
	    rmp->uptime = now - s->established_time;
	  rmp->negotiated_hold_time = s->hold_time;
	  rmp->negotiated_keepalive = s->keepalive_time;
	  rmp->last_error_code = s->last_error_code;
	  rmp->last_error_subcode = s->last_error_subcode;
	  rmp->cap_ipv4_unicast = s->mp_reach_ipv4_unicast;
	  rmp->cap_l2vpn_evpn = s->mp_evpn;
	  rmp->cap_route_refresh = s->peer_route_refresh;
	  rmp->cap_enhanced_route_refresh = s->peer_enhanced_rr;
	  rmp->add_path_rx = s->addpath_rx_evpn;
	  rmp->add_path_tx = s->addpath_tx_evpn;
	}
      rmp->evpn_received = pc->evpn_received;
      rmp->evpn_withdrawn = pc->evpn_withdrawn;
      rmp->evpn_accepted = acc;
      rmp->evpn_imported = imp;
      rmp->evpn_filtered = acc - imp;
      for (int i = 0; i < BGP_DROP_N_REASONS && i < ARRAY_LEN (rmp->evpn_dropped); i++)
	rmp->evpn_dropped[i] = pc->evpn_dropped[i];
      rmp->ipv4_received = pc->ipv4_received;
      rmp->ipv4_withdrawn = pc->ipv4_withdrawn;
      rmp->ipv4_routes = v4;
      BGP_SEND_END (reg, rmp, bgp_peer_v2_details);
    }
}

static void
vl_api_bgp_peer_set_options_t_handler (vl_api_bgp_peer_set_options_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_peer_set_options_reply_t *rmp;
  ip46_address_t addr;
  bgp_ctl_peer_opts_t o = {
    .local_pref = mp->local_pref,
    .next_hop_self = mp->next_hop_self,
    .enforce_first_as = mp->enforce_first_as,
    .allowas_in = mp->allowas_in,
    .update_source = { .sw_if_index = mp->update_source_sw_if_index,
		       .addr = bgp_api_addr (&mp->update_source_addr) },
    .afi_ipv4_unicast = mp->afi_ipv4_unicast,
    .afi_l2vpn_evpn = mp->afi_l2vpn_evpn,
    .set_afi_ipv4_unicast = mp->set_afi_ipv4_unicast,
    .set_afi_l2vpn_evpn = mp->set_afi_l2vpn_evpn,
    .set_local_pref = mp->set_local_pref,
    .set_next_hop_self = mp->set_next_hop_self,
    .set_enforce_first_as = mp->set_enforce_first_as,
    .set_allowas_in = mp->set_allowas_in,
    .set_update_source = mp->set_update_source,
  };
  int rv = 0;

  addr = bgp_api_addr (&mp->remote_addr);
  if (!ip46_address_is_zero (&o.update_source.addr))
    o.update_source.sw_if_index = ~0;
  if (o.set_update_source && o.update_source.sw_if_index != ~0 &&
      !vnet_sw_if_index_is_api_valid (o.update_source.sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = bgp_api_rv (bgp_ctl_peer_set_options (&addr, &o));
  REPLY_MACRO_END (VL_API_BGP_PEER_SET_OPTIONS_REPLY);
}

BGP_API_DUMP (bgp_peer_options_dump)
{
  bgp_peer_config_t *peer;
  ip46_address_t want;

  want = bgp_api_addr (&mp->remote_addr);

  vec_foreach (peer, bm->peers)
    {
      if (!ip46_address_is_zero (&want) && !bgp_addr_eq (&want, &peer->remote_addr))
	continue;
      BGP_API_DETAILS (bgp_peer_options_details, BGP_PEER_OPTIONS_DETAILS, 0);
      ip46_address_t src = peer->local_addr;
      bgp_api_addr_out (&peer->remote_addr, &rmp->remote_addr);
      rmp->remote_as = peer->remote_as;
      rmp->local_as = bgp_peer_local_as (peer);
      rmp->is_ibgp = bgp_peer_is_ibgp (peer, bm->local_as);
      rmp->mode = peer->connection_mode;
      rmp->local_pref = peer->local_pref;
      rmp->next_hop_self = peer->next_hop_self;
      rmp->enforce_first_as = peer->enforce_first_as;
      rmp->allowas_in = peer->allowas_in;
      rmp->as_path_rejected = peer->counters.as_path_rejected;
      rmp->update_source_sw_if_index = peer->update_source.sw_if_index;
      bgp_api_addr_out (&peer->update_source.addr, &rmp->update_source_addr);
      if (ip46_address_is_zero (&src))
	bgp_source_address (&peer->update_source,
			    ip46_address_is_ip4 (&peer->remote_addr), &src);
      bgp_api_addr_out (&src, &rmp->source_addr);
      rmp->afi_ipv4_unicast = peer->afi_ipv4_unicast;
      rmp->afi_l2vpn_evpn = peer->afi_l2vpn_evpn;
      bgp_session_t *s;
      if (bgp_api_peer_state (peer, &s) == BGP_STATE_ESTABLISHED && s)
	{
	  rmp->negotiated_ipv4_unicast = s->mp_reach_ipv4_unicast;
	  rmp->negotiated_l2vpn_evpn = s->mp_evpn;
	  ip6_address_t nh6 = { 0 };
	  bgp_rib6_local_nh (s, &nh6);
	  clib_memcpy (rmp->next_hop_self_ip4, &s->local_ip4, 4);
	  clib_memcpy (rmp->next_hop_self_ip6, &nh6, 16);
	}
      BGP_SEND_END (reg, rmp, bgp_peer_options_details);
    }
}

static void
vl_api_bgp_get_features_t_handler (vl_api_bgp_get_features_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_get_features_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_BGP_GET_FEATURES_REPLY, ({
		      rmp->evpn_dataplane = bm->evpn_dataplane;
		      rmp->vxlan_loaded =
			vlib_get_plugin_symbol ("vxlan_plugin.so",
						"vnet_vxlan_add_del_tunnel") != 0;
		      rmp->tcp_auth = bgp_auth_supported ();
		    }));
}

/* ---- IPv4 unicast ------------------------------------------------------------ */

BGP_API_HANDLER (bgp_ipv4_table_add_del, BGP_IPV4_TABLE_ADD_DEL)
{
  u8 *rm = BGP_API_STR (mp->route_map);

  if (!rm)
    rm = format (0, "none");
  clib_error_t *err = bgp_ctl_ipv4_table (mp->is_add, mp->table_id, rm, mp->install, mp->advertise);

  vec_free (rm);
  return err;
}

BGP_API_DUMP (bgp_ipv4_table_dump)
{
  bgp_ipv4_table_t *t;
  uword *exported;
  u32 imp, exp;

  bgp_ipv4_tables_init ();
  exported = bgp_ipv4_exported ();
  vec_foreach (t, bm->ipv4_tables)
    {
      BGP_API_DETAILS (bgp_ipv4_table_details, BGP_IPV4_TABLE_DETAILS, 0);
      rmp->table_id = t->table_id;
      BGP_API_STR_OUT (rmp->route_map, t->route_map_name);
      rmp->route_map_defined =
	t->route_map_name && bgp_route_map_find (t->route_map_name);
      rmp->install = t->install;
      rmp->advertise = t->advertise;
      rmp->n_routes = bgp_rib_count_in_fib (t->fib_index);
      bgp_ipv4_table_counts (t, exported, &imp, &exp);
      rmp->imported = imp;
      rmp->exported = exp;
      BGP_SEND_END (reg, rmp, bgp_ipv4_table_details);
    }
  hash_free (exported);
}

BGP_API_HANDLER (bgp_ipv4_prefix_add_del, BGP_IPV4_PREFIX_ADD_DEL)
{
  ip4_address_t pfx, nh;

  bgp_api_ip4_in (&pfx, mp->prefix.address);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_ipv4_prefix (mp->is_add, &pfx, mp->prefix.len, &nh, mp->table_id);
}

BGP_API_HANDLER (bgp_announce_prefix, BGP_ANNOUNCE_PREFIX)
{
  ip4_address_t pfx, nh;

  bgp_api_ip4_in (&pfx, mp->prefix.address);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_ipv4_prefix (1, &pfx, mp->prefix.len, &nh, 0);
}

BGP_API_HANDLER (bgp_withdraw_prefix, BGP_WITHDRAW_PREFIX)
{
  ip4_address_t pfx;

  bgp_api_ip4_in (&pfx, mp->prefix.address);
  return bgp_ctl_ipv4_prefix (0, &pfx, mp->prefix.len, 0, 0);
}

/* ---- EVPN: VNIs, policy, limits ------------------------------------------------- */

/* -1: keep */
static int
bgp_api_encap_in (vl_api_bgp_evpn_encap_t e)
{
  return e == BGP_API_EVPN_ENCAP_KEEP ? -1 : e == BGP_API_EVPN_ENCAP_MPLS;
}

BGP_API_HANDLER (bgp_evpn_vni_add_del, BGP_EVPN_VNI_ADD_DEL)
{
  u8 *rm = 0;

  if (mp->route_map_op == BGP_API_ROUTE_MAP_SET)
    rm = BGP_API_STR (mp->route_map);
  else if (mp->route_map_op == BGP_API_ROUTE_MAP_CLEAR)
    rm = format (0, "none");
  clib_error_t *err = bgp_ctl_evpn_vni (mp->is_add, mp->vni, mp->bd_id,
					mp->originator_sw_if_index, rm, bgp_api_encap_in (mp->encap), mp->label);

  vec_free (rm);
  return err;
}

BGP_API_HANDLER (bgp_evpn_l3vni_add_del, BGP_EVPN_L3VNI_ADD_DEL)
{
  return bgp_ctl_evpn_l3vni (mp->is_add, mp->vni, mp->bd_id, mp->bvi_sw_if_index,
			     bgp_api_encap_in (mp->encap), mp->label);
}

BGP_API_DUMP (bgp_evpn_vni_dump)
{
  bgp_evpn_vni_usage_t *usage;
  bgp_vni_bd_map_t *map;

  usage = bgp_evpn_vni_usage ();
  vec_foreach (map, bm->vni_bd_maps)
    {
      BGP_API_DETAILS (bgp_evpn_vni_details, BGP_EVPN_VNI_DETAILS, 0);
      ip4_address_t local;
      u32 routes;
      u64 dropped;
      rmp->vni = map->vni;
      rmp->bd_id = map->bd_id;
      rmp->is_l3vni = map->is_l3vni;
      rmp->originator_sw_if_index = map->originating_if_index;
      rmp->bvi_sw_if_index =
	map->is_l3vni ? map->bvi_sw_if_index : ~0;
      bgp_evpn_local_vtep (map, &local);
      clib_memcpy (rmp->local_vtep, &local, 4);
      BGP_API_STR_OUT (rmp->route_map, map->route_map_name);
      rmp->route_map_defined = bgp_vni_route_map (map) != 0;
      rmp->encap =
	map->mpls ? BGP_API_EVPN_ENCAP_MPLS : BGP_API_EVPN_ENCAP_VXLAN;
      rmp->label = map->label;
      bgp_evpn_vni_route_counts (map->vni, &routes, &dropped);
      rmp->routes = routes;
      rmp->dropped = dropped;
      rmp->imported = usage[map - bm->vni_bd_maps].imported;
      rmp->exported = usage[map - bm->vni_bd_maps].exported;
      rmp->arp_suppress = map->arp_suppress;
      BGP_SEND_END (reg, rmp, bgp_evpn_vni_details);
    }
  vec_free (usage);
}

BGP_API_CALL (bgp_evpn_vni_set_arp_suppress, BGP_EVPN_VNI_SET_ARP_SUPPRESS,
		 bgp_ctl_evpn_arp_suppress (mp->vni, mp->enable))

BGP_API_HANDLER (bgp_evpn_route_map_rt_add_del, BGP_EVPN_ROUTE_MAP_RT_ADD_DEL)
{
  bgp_ext_community_t rt;
  u8 *name = BGP_API_STR (mp->name);

  bgp_api_rt_in (&mp->rt, &rt);
  clib_error_t *err = bgp_ctl_evpn_route_map_rt (mp->is_add, name, &rt,
						 mp->direction & BGP_API_RT_IMPORT, mp->direction & BGP_API_RT_EXPORT);

  vec_free (name);
  return err;
}

BGP_API_HANDLER (bgp_evpn_route_map_del, BGP_EVPN_ROUTE_MAP_DEL)
{
  u8 *name = BGP_API_STR (mp->name);
  clib_error_t *err = bgp_ctl_evpn_route_map_del (name);

  vec_free (name);
  return err;
}

BGP_API_DUMP (bgp_evpn_route_map_dump)
{
  bgp_evpn_route_map_t *rm;

  vec_foreach (rm, bm->evpn_route_maps)
    {
      u32 n = vec_len (rm->import_rts) + vec_len (rm->rt_list), k = 0;
      vl_api_bgp_evpn_route_map_details_t *rmp;
      bgp_ext_community_t *rt;

      rmp = vl_msg_api_alloc (sizeof (*rmp) + n * sizeof (rmp->rts[0]));
      clib_memset (rmp, 0, sizeof (*rmp) + n * sizeof (rmp->rts[0]));
      rmp->_vl_msg_id =
	VL_API_BGP_EVPN_ROUTE_MAP_DETAILS + bm->msg_id_base;
      rmp->context = mp->context;
      BGP_API_STR_OUT (rmp->name, rm->name);
      rmp->n_rts = n;
      vec_foreach (rt, rm->import_rts)
	{
	  bgp_api_rt_out (rt, &rmp->rts[k].rt);
	  rmp->rts[k++].direction = BGP_API_RT_IMPORT;
	}
      vec_foreach (rt, rm->rt_list)
	{
	  bgp_api_rt_out (rt, &rmp->rts[k].rt);
	  rmp->rts[k++].direction = BGP_API_RT_EXPORT;
	}
      BGP_SEND_END (reg, rmp, bgp_evpn_route_map_details);
    }
}

BGP_API_HANDLER (bgp_evpn_set_import_policy, BGP_EVPN_SET_IMPORT_POLICY)
{
  return bgp_ctl_evpn_import_policy (mp->any);
}

BGP_API_HANDLER (bgp_evpn_set_auto_rt, BGP_EVPN_SET_AUTO_RT)
{
  return bgp_ctl_evpn_auto_rt (mp->import_rt, mp->any_as, mp->export_rt, mp->template_as);
}

BGP_API_HANDLER (bgp_evpn_set_limits, BGP_EVPN_SET_LIMITS)
{
  bgp_limits_t l = {
    .max_routes_per_bd = mp->max_routes_per_bd,
    .max_routes = mp->max_routes,
    .max_tunnels = mp->max_tunnels,
    .min_free_memory = (u64) mp->min_free_memory_mb << 20,
    /* not in this message */
    .max_ipv4_routes = bm->limits.max_ipv4_routes,
    .max_ipv6_routes = bm->limits.max_ipv6_routes,
  };
  return bgp_ctl_evpn_limits (&l);
}

BGP_API_HANDLER (bgp_evpn_set_dup_mac_detection,
		 BGP_EVPN_SET_DUP_MAC_DETECTION)
{
  return bgp_ctl_evpn_dup_mac (mp->enable, mp->max_moves, mp->time);
}

static void
vl_api_bgp_evpn_get_dup_mac_detection_t_handler (
  vl_api_bgp_evpn_get_dup_mac_detection_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_evpn_get_dup_mac_detection_reply_t *rmp;
  bgp_evpn_dup_mac_t *d;
  u32 frozen = 0;
  int rv = 0;

  pool_foreach (d, bm->evpn_dup_macs)
    frozen += d->frozen_at != 0;
  REPLY_MACRO2_END (VL_API_BGP_EVPN_GET_DUP_MAC_DETECTION_REPLY, ({
		      rmp->enable = !bm->evpn_dup_off;
		      rmp->max_moves = bm->evpn_dup_max_moves;
		      rmp->time = bm->evpn_dup_time;
		      rmp->frozen = frozen;
		      rmp->watched = pool_elts (bm->evpn_dup_macs) - frozen;
		      rmp->frozen_total = bm->evpn_dup_frozen_total;
		    }));
}

BGP_API_DUMP (bgp_evpn_dup_mac_dump)
{
  f64 now = vlib_time_now (vlib_get_main ());
  bgp_evpn_dup_mac_t *d;

  pool_foreach (d, bm->evpn_dup_macs)
    {
      BGP_API_DETAILS (bgp_evpn_dup_mac_details, BGP_EVPN_DUP_MAC_DETAILS, 0);
      rmp->vni = d->key.vni;
      clib_memcpy (rmp->mac, d->key.mac, 6);
      rmp->moves = d->moves;
      rmp->seq = d->last_seq;
      rmp->frozen = d->frozen_at != 0;
      rmp->age = now - (d->frozen_at ? d->frozen_at : d->since);
      BGP_SEND_END (reg, rmp, bgp_evpn_dup_mac_details);
    }
}

BGP_API_HANDLER (bgp_evpn_dup_mac_clear, BGP_EVPN_DUP_MAC_CLEAR)
{
  static const u8 zero[6];
  bgp_ctl_evpn_dup_mac_clear (mp->vni,
			      memcmp (mp->mac, zero, 6) ? mp->mac : 0);
  return 0;
}

/* ---- EVPN: Ethernet Segments ---------------------------------------------------- */

BGP_API_HANDLER (bgp_evpn_es_add_del, BGP_EVPN_ES_ADD_DEL)
{
  return bgp_ctl_evpn_es (mp->is_add, mp->esi, mp->sw_if_index, mp->single_active);
}

BGP_API_DUMP (bgp_evpn_es_dump)
{
  bgp_evpn_es_t *es;

  pool_foreach (es, bm->evpn_es)
    {
      u32 n = vec_len (es->members);
      vl_api_bgp_evpn_es_details_t *rmp;
      l2_bridge_domain_t *bd = es->bd_index != ~0 ? l2input_bd_config (es->bd_index) : 0;

      rmp = vl_msg_api_alloc (sizeof (*rmp) + n * sizeof (rmp->members[0]));
      clib_memset (rmp, 0, sizeof (*rmp) + n * sizeof (rmp->members[0]));
      rmp->_vl_msg_id = VL_API_BGP_EVPN_ES_DETAILS + bm->msg_id_base;
      rmp->context = mp->context;
      clib_memcpy (rmp->esi, es->esi, 10);
      rmp->sw_if_index = es->sw_if_index;
      rmp->bd_id = bd ? bd->bd_id : ~0;
      rmp->vni = es->vni;
      rmp->single_active = es->single_active;
      rmp->is_df = es->is_df;
      rmp->df_wait = es->df_hold_until != 0;
      rmp->n_members = n;
      for (u32 i = 0; i < n; i++)
	clib_memcpy (rmp->members[i], &es->members[i], 4);
      BGP_SEND_END (reg, rmp, bgp_evpn_es_details);
    }
}

BGP_API_HANDLER (bgp_evpn_es_set_df, BGP_EVPN_ES_SET_DF)
{
  return bgp_ctl_evpn_es_df (mp->esi, mp->algorithm, mp->preference);
}

BGP_API_DUMP (bgp_evpn_es_df_dump)
{
  bgp_evpn_es_t *es;

  pool_foreach (es, bm->evpn_es)
    {
      BGP_API_DETAILS (bgp_evpn_es_df_details, BGP_EVPN_ES_DF_DETAILS, 0);
      clib_memcpy (rmp->esi, es->esi, 10);
      rmp->sw_if_index = es->sw_if_index;
      rmp->algorithm = es->df.alg;
      rmp->used = es->df_alg_used;
      rmp->preference = es->df.pref;
      rmp->is_df = es->is_df;
      BGP_SEND_END (reg, rmp, bgp_evpn_es_df_details);
    }
}

/* ---- EVPN: our routes ----------------------------------------------------------- */

BGP_API_HANDLER (bgp_evpn_mac_ip_add_del, BGP_EVPN_MAC_IP_ADD_DEL)
{
  ip4_address_t ip, nh;

  bgp_api_ip4_in (&ip, mp->ip);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_evpn_mac_ip (mp->is_add, mp->mac, &ip, mp->vni, mp->ethernet_tag, &nh);
}

BGP_API_HANDLER (bgp_evpn_imet_add_del, BGP_EVPN_IMET_ADD_DEL)
{
  ip4_address_t orig, nh;

  bgp_api_ip4_in (&orig, mp->originating_ip);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_evpn_imet (mp->is_add, mp->vni, mp->ethernet_tag, &orig, &nh);
}

BGP_API_HANDLER (bgp_evpn_prefix_add_del, BGP_EVPN_PREFIX_ADD_DEL)
{
  ip46_address_t pfx = { 0 }, gw = { 0 };

  bgp_api_ip4_in (&pfx.ip4, mp->prefix.address);
  bgp_api_ip4_in (&gw.ip4, mp->gw);
  return bgp_ctl_evpn_prefix (mp->is_add, 0, &pfx, mp->prefix.len, mp->l3vni, &gw);
}

BGP_API_HANDLER (bgp_evpn_prefix_add_del_v2, BGP_EVPN_PREFIX_ADD_DEL_V2)
{
  ip46_address_t pfx, gw;

  ip_address_decode (&mp->prefix.address, &pfx);
  ip_address_decode (&mp->gw, &gw);
  return bgp_ctl_evpn_prefix (mp->is_add, mp->prefix.address.af == ADDRESS_IP6, &pfx,
			      mp->prefix.len, mp->l3vni, &gw);
}

BGP_API_HANDLER (bgp_evpn_announce_bd, BGP_EVPN_ANNOUNCE_BD)
{
  return bgp_ctl_evpn_announce_bd (mp->bd_id);
}

BGP_API_HANDLER (bgp_announce_evpn_mac_ip, BGP_ANNOUNCE_EVPN_MAC_IP)
{
  ip4_address_t ip = { 0 }, nh;

  if (mp->ip_len)
    bgp_api_ip4_in (&ip, mp->ip_addr);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_evpn_mac_ip (1, mp->mac_addr, &ip, mp->vni, mp->ethernet_tag, &nh);
}

BGP_API_HANDLER (bgp_announce_evpn_imet, BGP_ANNOUNCE_EVPN_IMET)
{
  ip4_address_t orig, nh;

  bgp_api_ip4_in (&orig, mp->originating_router_ip);
  bgp_api_ip4_in (&nh, mp->next_hop);
  return bgp_ctl_evpn_imet (1, mp->vni, mp->ethernet_tag, &orig, &nh);
}

static void
vl_api_bgp_ipv6_get_config_t_handler (vl_api_bgp_ipv6_get_config_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_ipv6_get_config_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_BGP_IPV6_GET_CONFIG_REPLY, ({
		      clib_memcpy (rmp->next_hop, &bm->ipv6_next_hop, 16);
		      rmp->install = !bm->ipv6_install_off;
		      rmp->max_paths = clib_max (bm->ipv6_max_paths, 1);
		      rmp->multipath_relax = bm->ipv6_multipath_relax;
		    }));
}

/* ---- EVPN: state ----------------------------------------------------------------- */

static void
vl_api_bgp_evpn_dataplane_summary_t_handler (vl_api_bgp_evpn_dataplane_summary_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_evpn_dataplane_summary_reply_t *rmp;
  bgp_evpn_remote_vtep_t *t;
  bgp_evpn_remote_mac_t *m;
  u32 flood = 0, adopted = 0, local = 0;
  int rv = 0;

  pool_foreach (t, bm->evpn_remote_vteps)
    {
      flood += t->imet;
      adopted += t->adopted;
    }
  pool_foreach (m, bm->evpn_remote_macs)
    local += m->on_local_es;

  REPLY_MACRO2_END (VL_API_BGP_EVPN_DATAPLANE_SUMMARY_REPLY, ({
		  rmp->tunnels = pool_elts (bm->evpn_remote_vteps);
		  rmp->flood_tunnels = flood;
		  rmp->adopted_tunnels = adopted;
		  rmp->macs = pool_elts (bm->evpn_remote_macs);
		  rmp->local_es_macs = local;
		  rmp->prefixes = pool_elts (bm->evpn_remote_prefixes);
		  rmp->rib_routes = bm->evpn_rib.initialized ? pool_elts (bm->evpn_rib.entries) : 0;
		  rmp->pending = vec_len (bm->evpn_l2_ops);
		  for (int i = 0; i < BGP_DROP_N_REASONS && i < ARRAY_LEN (rmp->dropped); i++)
		    rmp->dropped[i] = bm->evpn_dropped[i];
		  rmp->tunnels_refused = bm->evpn_tunnels_refused;
		}));
}

static void
vl_api_bgp_evpn_rib_dump_t_handler (vl_api_bgp_evpn_rib_dump_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_registration_t *reg;
  bgp_evpn_rib_entry_t *e;
  ip46_address_t want;

  if (!(reg = vl_api_client_index_to_registration (mp->client_index)) ||
      !bm->evpn_rib.initialized)
    return;
  want = bgp_api_addr (&mp->peer);

  pool_foreach (e, bm->evpn_rib.entries)
    {
      if (!ip46_address_is_zero (&want) && !bgp_addr_eq (&want, &e->key.peer))
	continue;
      BGP_API_DETAILS (bgp_evpn_rib_details, BGP_EVPN_RIB_DETAILS, 0);
      bgp_api_addr_out (&e->key.peer, &rmp->peer);
      rmp->path_id = e->key.path_id;
      rmp->route_type = e->key.route_type;
      clib_memcpy (rmp->rd, e->key.rd, 8);
      clib_memcpy (rmp->esi, e->esi, 10);
      rmp->ethernet_tag = e->key.ethernet_tag;
      if (e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
	clib_memcpy (rmp->mac, e->key.mac, 6);
      rmp->ip_len = e->key.ip_len;
      clib_memcpy (rmp->ip, e->key.ip, 16);
      rmp->prefix_len = e->key.prefix_len;
      rmp->vni = e->vni;
      rmp->mpls = e->mpls;
      rmp->mpls_label = bgp_evpn_rib_label (e);
      clib_memcpy (rmp->vtep, &e->vtep, 4);
      rmp->mobility_seq = e->mobility_seq;
      rmp->sticky = e->sticky;
      rmp->imported = bgp_evpn_rib_entry_imported (e);
      rmp->best = e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT ?
		    bgp_evpn_rib_best_mac (e->vni, e->key.mac) == e :
		    rmp->imported;
      rmp->stale = e->stale;
      bgp_evpn_path_t p;
      bgp_evpn_rib_path (e, &p);
      u8 *why = format (0, "%U", format_bgp_evpn_why, &p);
      BGP_API_STR_OUT (rmp->reason, why);
      vec_free (why);
      BGP_SEND_END (reg, rmp, bgp_evpn_rib_details);
    }
}

BGP_API_DUMP (bgp_startup_config_dump)
{
  for (int i = 0; i < vec_len (bm->startup_lines); i++)
    {
      BGP_API_DETAILS (bgp_startup_config_details, BGP_STARTUP_CONFIG_DETAILS, 0);
      u8 *line = format (0, "%U", format_bgp_cfg_line, bm->startup_lines[i]);
      BGP_API_STR_OUT (rmp->command, line);
      vec_free (line);
      BGP_API_STR_OUT (rmp->status, bm->startup_status[i]);
      BGP_SEND_END (reg, rmp, bgp_startup_config_details);
    }
}

/* ---- 1.3.0 ------------------------------------------------------------------ */

/* These take what they get from a message as values */
static ip4_address_t
bgp_api_ip4 (u8 *src)
{
  ip4_address_t a;
  clib_memcpy (&a, src, 4);
  return a;
}

static ip6_address_t
bgp_api_ip6 (u8 *src)
{
  ip6_address_t a;
  clib_memcpy (&a, src, 16);
  return a;
}

static clib_error_t *
bgp_api_ok (void)
{
  return 0;
}

BGP_API_PEER_CALL (bgp_peer_set_redistribute, BGP_PEER_SET_REDISTRIBUTE,
		      bgp_ctl_peer_redistribute (
			&addr,
			(mp->connected ? BGP_REDISTRIBUTE_CONNECTED : 0) |
			  (mp->static_routes ? BGP_REDISTRIBUTE_STATIC : 0),
			BGP_REDISTRIBUTE_CONNECTED | BGP_REDISTRIBUTE_STATIC))
static clib_error_t *
bgp_api_add_path (ip46_address_t *addr, u8 afi_safi, u8 flags)
{
  if (afi_safi == BGP_API_AFI_SAFI_IPV4_UNICAST)
    return bgp_ctl_peer_set_add_path_ipv4 (addr, flags);
  if (afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST)
    return bgp_ctl_peer_set_add_path_ipv6 (addr, flags);
  if (afi_safi == BGP_API_AFI_SAFI_L2VPN_EVPN)
    return bgp_ctl_peer_set_add_path (addr, flags);
  return clib_error_return (0, "unknown address family");
}

static clib_error_t *
bgp_api_max_routes (ip46_address_t *addr, u8 afi_safi, u32 max, u8 warn)
{
  if (afi_safi == BGP_API_AFI_SAFI_IPV4_UNICAST)
    return bgp_ctl_peer_set_max_ipv4_routes (addr, max, warn);
  if (afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST)
    return bgp_ctl_peer_set_max_ipv6_routes (addr, max, warn);
  if (afi_safi == BGP_API_AFI_SAFI_L2VPN_EVPN)
    return bgp_ctl_peer_set_max_routes (addr, max, warn);
  return clib_error_return (0, "unknown address family");
}

static clib_error_t *
bgp_api_default_originate (ip46_address_t *addr, u8 afi_safi, u8 on)
{
  if (afi_safi != BGP_API_AFI_SAFI_IPV4_UNICAST &&
      afi_safi != BGP_API_AFI_SAFI_IPV6_UNICAST)
    return clib_error_return (0, "unknown address family: IPv4 or IPv6 "
				 "unicast only");
  return bgp_ctl_peer_default_originate (
    addr, afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST, on);
}

BGP_API_PEER_CALL (bgp_peer_set_default_originate,
		   BGP_PEER_SET_DEFAULT_ORIGINATE,
		   bgp_api_default_originate (&addr, mp->afi_safi, mp->enable))
BGP_API_PEER_CALL (bgp_peer_set_add_path_v2, BGP_PEER_SET_ADD_PATH_V2,
		      bgp_api_add_path (&addr, mp->afi_safi, mp->add_path))
BGP_API_PEER_CALL (bgp_peer_set_max_routes_v2, BGP_PEER_SET_MAX_ROUTES_V2,
		      bgp_api_max_routes (&addr, mp->afi_safi, mp->max_routes,
					  mp->warning_only))
BGP_API_PEER_CALL (bgp_peer_set_bfd, BGP_PEER_SET_BFD,
		      bgp_ctl_peer_bfd (&addr, mp->enable, mp->interval_ms,
					mp->multiplier))
BGP_API_PEER_CALL (bgp_peer_set_graceful_restart, BGP_PEER_SET_GRACEFUL_RESTART,
		      bgp_ctl_peer_graceful_restart (&addr, mp->enable,
						     mp->restart_time,
						     mp->stale_time))
BGP_API_PEER_CALL (bgp_peer_set_ttl_security, BGP_PEER_SET_TTL_SECURITY,
		      bgp_ctl_peer_ttl_security (&addr, mp->hops))
BGP_API_PEER_CALL (bgp_peer_set_ipv6_unicast, BGP_PEER_SET_IPV6_UNICAST,
		      bgp_ctl_peer_ipv6_unicast (&addr, mp->enable))
BGP_API_PEER_CALL (bgp_peer_set_extended_nexthop, BGP_PEER_SET_EXTENDED_NEXTHOP,
		      bgp_ctl_peer_extended_nexthop (&addr, mp->enable))
BGP_API_PEER_CALL (bgp_peer_set_route_reflector_client, BGP_PEER_SET_ROUTE_REFLECTOR_CLIENT,
		      bgp_ctl_peer_rr_client (&addr, mp->enable))
BGP_API_PEER_CALL (bgp_peer_set_remove_private_as, BGP_PEER_SET_REMOVE_PRIVATE_AS,
		      bgp_ctl_peer_remove_private_as (&addr, mp->mode))
BGP_API_PEER_CALL (bgp_peer_set_local_as, BGP_PEER_SET_LOCAL_AS,
		      bgp_ctl_peer_local_as (&addr, mp->local_as, mp->dual_as,
					     mp->prepend_inbound))
BGP_API_PEER_CALL (bgp_peer_set_mrai, BGP_PEER_SET_MRAI,
		      bgp_ctl_peer_mrai (&addr, mp->seconds))

BGP_API_HANDLER (bgp_peer_set_filter, BGP_PEER_SET_FILTER)
{
  ip46_address_t addr = bgp_api_addr (&mp->remote_addr);
  u8 *name = BGP_API_STR (mp->name);
  clib_error_t *err =
    mp->afi_safi == BGP_API_AFI_SAFI_L2VPN_EVPN ?
      clib_error_return (0, "EVPN has no filters") :
      bgp_ctl_peer_filter (&addr, mp->afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST,
			   mp->inbound, (bgp_policy_kind_t) mp->type, name);

  vec_free (name);
  return err;
}

BGP_API_HANDLER (bgp_peer_shutdown, BGP_PEER_SHUTDOWN)
{
  ip46_address_t addr = bgp_api_addr (&mp->remote_addr);

  vec_free (bm->shutdown_msg);
  bm->shutdown_msg = bgp_api_str (mp->message, sizeof (mp->message) - 1);
  clib_error_t *err = mp->reset ? bgp_ctl_peer_clear (&addr) : bgp_ctl_peer_enable (&addr, 0);

  vec_free (bm->shutdown_msg);
  return err;
}

BGP_API_DUMP (bgp_peer_config_dump)
{
  bgp_peer_config_t *peer;
  ip46_address_t want = bgp_api_addr (&mp->remote_addr);

  vec_foreach (peer, bm->peers)
    {
      if (!ip46_address_is_zero (&want) && !bgp_addr_eq (&want, &peer->remote_addr))
	continue;
      BGP_API_DETAILS (bgp_peer_config_details, BGP_PEER_CONFIG_DETAILS, 0);
      bgp_api_addr_out (&peer->remote_addr, &rmp->remote_addr);
      rmp->redistribute_connected =
	(peer->redistribute_flags & BGP_REDISTRIBUTE_CONNECTED) != 0;
      rmp->redistribute_static =
	(peer->redistribute_flags & BGP_REDISTRIBUTE_STATIC) != 0;
      rmp->add_path_ipv4 = peer->addpath_ipv4;
      rmp->add_path_ipv6 = peer->addpath_ipv6;
      rmp->default_originate_ipv4 = peer->default_originate4;
      rmp->default_originate_ipv6 = peer->default_originate6;
      if (peer->group)
	BGP_API_STR_OUT (rmp->peer_group,
			 bm->peer_groups[peer->group - 1].name);
      rmp->dynamic = peer->dynamic;
      rmp->add_path_evpn = peer->addpath_evpn;
      rmp->max_ipv4_routes = peer->max_ipv4_routes;
      rmp->max_ipv4_warning_only = peer->max_ipv4_warning_only;
      rmp->max_ipv6_routes = peer->max_ipv6_routes;
      rmp->max_ipv6_warning_only = peer->max_ipv6_warning_only;
      rmp->bfd = peer->bfd;
      rmp->bfd_interval_ms = peer->bfd_interval_ms;
      rmp->bfd_multiplier = peer->bfd_multiplier;
      rmp->graceful_restart = !peer->gr_disabled;
      rmp->restart_time = peer->gr_restart_time;
      rmp->stale_time = peer->gr_stale_time;
      rmp->ttl_security_hops = peer->gtsm_hops;
      rmp->afi_ipv6_unicast = peer->afi_ipv6_unicast;
      rmp->extended_nexthop = peer->ext_nexthop;
      rmp->route_reflector_client = peer->rr_client;
      rmp->remove_private_as = peer->remove_private;
      rmp->local_as = peer->local_as;
      rmp->dual_as = peer->local_as_dual;
      rmp->prepend_inbound = peer->local_as_prepend_in;
      rmp->mrai = peer->mrai;
      BGP_API_STR_OUT (rmp->prefix_list_in, peer->filters[0][1][BGP_POLICY_PREFIX_LIST]);
      BGP_API_STR_OUT (rmp->prefix_list_out, peer->filters[0][0][BGP_POLICY_PREFIX_LIST]);
      BGP_API_STR_OUT (rmp->community_list_in, peer->filters[0][1][BGP_POLICY_COMMUNITY_LIST]);
      BGP_API_STR_OUT (rmp->community_list_out, peer->filters[0][0][BGP_POLICY_COMMUNITY_LIST]);
      BGP_API_STR_OUT (rmp->route_policy_in, peer->filters[0][1][BGP_POLICY_ROUTE_POLICY]);
      BGP_API_STR_OUT (rmp->route_policy_out, peer->filters[0][0][BGP_POLICY_ROUTE_POLICY]);
      BGP_API_STR_OUT (rmp->ipv6_prefix_list_in, peer->filters[1][1][BGP_POLICY_PREFIX_LIST]);
      BGP_API_STR_OUT (rmp->ipv6_prefix_list_out, peer->filters[1][0][BGP_POLICY_PREFIX_LIST]);
      BGP_API_STR_OUT (rmp->ipv6_community_list_in, peer->filters[1][1][BGP_POLICY_COMMUNITY_LIST]);
      BGP_API_STR_OUT (rmp->ipv6_community_list_out,
		       peer->filters[1][0][BGP_POLICY_COMMUNITY_LIST]);
      BGP_API_STR_OUT (rmp->ipv6_route_policy_in, peer->filters[1][1][BGP_POLICY_ROUTE_POLICY]);
      BGP_API_STR_OUT (rmp->ipv6_route_policy_out, peer->filters[1][0][BGP_POLICY_ROUTE_POLICY]);
      BGP_SEND_END (reg, rmp, bgp_peer_config_details);
    }
}

/* Global */

static clib_error_t *
bgp_api_set_limits (vl_api_bgp_set_limits_t *mp)
{
  bgp_limits_t l = {
    .max_routes_per_bd = mp->max_routes_per_bd,
    .max_routes = mp->max_routes,
    .max_tunnels = mp->max_tunnels,
    .min_free_memory = (u64) mp->min_free_memory_mb << 20,
    .max_ipv4_routes = mp->max_ipv4_routes,
    .max_ipv6_routes = mp->max_ipv6_routes,
  };
  return bgp_ctl_evpn_limits (&l);
}

static clib_error_t *
bgp_api_cluster_id (ip4_address_t id)
{
  bgp_ctl_cluster_id (&id);
  return 0;
}

static clib_error_t *
bgp_api_clear_rib (void)
{
  u32 n;
  return bgp_ctl_clear_rib (&n);
}

BGP_API_CALL (bgp_set_limits, BGP_SET_LIMITS,
		 bgp_api_set_limits (mp))
BGP_API_CALL (bgp_set_memory_size, BGP_SET_MEMORY_SIZE,
		 bgp_ctl_memory_size ((u64) mp->size_mb << 20))
BGP_API_CALL (bgp_set_cluster_id, BGP_SET_CLUSTER_ID,
		 bgp_api_cluster_id (bgp_api_ip4 (mp->cluster_id)))
BGP_API_CALL (bgp_set_confederation_id, BGP_SET_CONFEDERATION_ID,
		 (bgp_ctl_confed_id (mp->confederation_id), bgp_api_ok ()))
BGP_API_CALL (bgp_confederation_peer_add_del, BGP_CONFEDERATION_PEER_ADD_DEL,
		 (bgp_ctl_confed_peer (mp->is_add, mp->member_as), bgp_api_ok ()))
BGP_API_CALL (bgp_clear_rib, BGP_CLEAR_RIB,
		 bgp_api_clear_rib ())

BGP_API_CALL (bgp_set_ebgp_requires_policy, BGP_SET_EBGP_REQUIRES_POLICY,
		 (bgp_ctl_ebgp_requires_policy (mp->enable), bgp_api_ok ()))

static void
vl_api_bgp_get_ebgp_requires_policy_t_handler (
  vl_api_bgp_get_ebgp_requires_policy_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_get_ebgp_requires_policy_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_BGP_GET_EBGP_REQUIRES_POLICY_REPLY,
		    ({ rmp->enable = !bm->ebgp_policy_off; }));
}

static void
vl_api_bgp_get_config_v2_t_handler (vl_api_bgp_get_config_v2_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_get_config_v2_reply_t *rmp;
  u32 n = vec_len (bm->confed_peers);
  int rv = 0;

  REPLY_MACRO3_END (
    VL_API_BGP_GET_CONFIG_V2_REPLY, n * sizeof (rmp->confederation_peers[0]),
    ({
      rmp->max_ipv4_routes = bm->limits.max_ipv4_routes;
      rmp->max_ipv6_routes = bm->limits.max_ipv6_routes;
      rmp->memory_size = bm->heap_size;
      clib_memcpy (rmp->cluster_id, &bm->cluster_id, 4);
      rmp->ipv4_max_paths = clib_max (bm->ipv4_max_paths, 1);
      rmp->ipv4_multipath_relax = bm->ipv4_multipath_relax;
      rmp->dampening = bm->damp_enabled;
      rmp->dampening_half_life = bm->damp_half_life;
      rmp->dampening_reuse = bm->damp_reuse;
      rmp->dampening_suppress = bm->damp_suppress;
      rmp->dampening_max_suppress = bm->damp_max_suppress;
      clib_memcpy (rmp->ipv6_next_hop, &bm->ipv6_next_hop, 16);
      rmp->ipv6_install = !bm->ipv6_install_off;
      rmp->rpki_reject_invalid = bm->rpki_reject_invalid;
      rmp->refused_connections = bm->refused_n;
      rmp->confederation_id = bm->confed_id;
      rmp->n_confederation_peers = n;
      for (u32 i = 0; i < n; i++)
	rmp->confederation_peers[i] = bm->confed_peers[i];
    }));
}

/* IPv4 and IPv6 unicast */

static clib_error_t *
bgp_api_aggregate (u8 is_add, ip4_address_t p, u8 len, u8 summary_only)
{
  return bgp_ctl_aggregate (is_add, &p, len, summary_only);
}

static clib_error_t *
bgp_api_ipv6_network (u8 is_add, ip6_address_t p, u8 len)
{
  return bgp_ctl_ipv6_network (is_add, &p, len);
}

static clib_error_t *
bgp_api_ipv6_options (ip6_address_t nh, u8 install)
{
  bgp_ctl_ipv6_next_hop (&nh);
  if (install != !bgp_get_main ()->ipv6_install_off)
    bgp_ctl_ipv6_install (install);
  return 0;
}

BGP_API_CALL (bgp_ipv4_set_max_paths, BGP_IPV4_SET_MAX_PATHS,
		 bgp_ctl_ipv4_max_paths (mp->max_paths, mp->relax))
BGP_API_CALL (bgp_ipv6_set_max_paths, BGP_IPV6_SET_MAX_PATHS,
		 bgp_ctl_ipv6_max_paths (mp->max_paths, mp->relax))
BGP_API_CALL (bgp_ipv4_aggregate_add_del, BGP_IPV4_AGGREGATE_ADD_DEL,
		 bgp_api_aggregate (mp->is_add,
				    bgp_api_ip4 (mp->prefix.address),
				    mp->prefix.len, mp->summary_only))
BGP_API_CALL (bgp_ipv4_set_dampening, BGP_IPV4_SET_DAMPENING,
		 bgp_ctl_dampening (mp->enable, mp->half_life, mp->reuse,
				    mp->suppress, mp->max_suppress))
BGP_API_CALL (bgp_clear_dampening, BGP_CLEAR_DAMPENING,
		 (bgp_ctl_clear_dampening (), bgp_api_ok ()))
BGP_API_CALL (bgp_ipv6_network_add_del, BGP_IPV6_NETWORK_ADD_DEL,
		 bgp_api_ipv6_network (mp->is_add,
				       bgp_api_ip6 (mp->prefix.address),
				       mp->prefix.len))
BGP_API_CALL (bgp_ipv6_set_options, BGP_IPV6_SET_OPTIONS,
		 bgp_api_ipv6_options (bgp_api_ip6 (mp->next_hop),
				       mp->install != 0))

BGP_API_DUMP (bgp_ipv4_prefix_dump)
{
  bgp_prefix_t *p;

  vec_foreach (p, bm->prefix_pool)
      {
	BGP_API_DETAILS (bgp_ipv4_prefix_details, BGP_IPV4_PREFIX_DETAILS, 0);
	clib_memcpy (rmp->prefix.address, &p->prefix, 4);
	rmp->prefix.len = p->prefix_len;
	clib_memcpy (rmp->next_hop, &p->next_hop, 4);
	rmp->origin = p->origin;
	rmp->table_id = p->table_id;
	rmp->is_connected = (p->redist & BGP_REDISTRIBUTE_CONNECTED) != 0;
	rmp->is_static = (p->redist & BGP_REDISTRIBUTE_STATIC) != 0;
	BGP_SEND_END (reg, rmp, bgp_ipv4_prefix_details);
      }
}

BGP_API_DUMP (bgp_ipv4_aggregate_dump)
{
  bgp_aggregate_t *a;

  vec_foreach (a, bm->aggregates)
      {
	BGP_API_DETAILS (bgp_ipv4_aggregate_details, BGP_IPV4_AGGREGATE_DETAILS, 0);
	clib_memcpy (rmp->prefix.address, &a->prefix, 4);
	rmp->prefix.len = a->len;
	rmp->summary_only = a->summary_only;
	rmp->n_contributing = a->n_contrib;
	BGP_SEND_END (reg, rmp, bgp_ipv4_aggregate_details);
      }
}

BGP_API_DUMP (bgp_ipv6_network_dump)
{
  bgp_rib6_path_t *p;

  pool_foreach (p, bm->rib6_paths)
      {
	if (!p->local)
	  continue;
	BGP_API_DETAILS (bgp_ipv6_network_details, BGP_IPV6_NETWORK_DETAILS, 0);
	clib_memcpy (rmp->prefix.address, &p->prefix, 16);
	rmp->prefix.len = p->len;
	BGP_SEND_END (reg, rmp, bgp_ipv6_network_details);
      }
}

/* Policy */

BGP_API_HANDLER (bgp_prefix_list_entry_add_del, BGP_PREFIX_LIST_ENTRY_ADD_DEL)
{
  u8 *name = BGP_API_STR (mp->name);
  bgp_plist_entry_t e = {
    .seq = mp->seq,
    .permit = mp->permit,
    .prefix = { .is_ip6 = mp->prefix.address.af == ADDRESS_IP6,
		.len = mp->prefix.len },
    .ge = mp->ge,
    .le = mp->le,
  };
  ip_address_decode (&mp->prefix.address, &e.prefix.addr);
  /* ~0 would delete the list */
  clib_error_t *err = mp->seq == ~0 ? clib_error_return (0, "seq required") :
	bgp_ctl_prefix_list (mp->is_add, name, &e);

  vec_free (name);
  return err;
}

static void
vl_api_bgp_community_list_entry_add_del_t_handler (
  vl_api_bgp_community_list_entry_add_del_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_community_list_entry_add_del_reply_t *rmp;
  u8 *name = BGP_API_STR (mp->name);
  bgp_clist_entry_t e = { .seq = mp->seq, .permit = mp->permit };
  int rv;

  if (mp->seq == ~0)
    rv = bgp_api_rv (clib_error_return (0, "seq required"));
  else
    {
      for (u32 i = 0; i < mp->n_communities; i++)
	vec_add1 (e.comms, mp->communities[i]);
      rv = bgp_api_rv (bgp_ctl_community_list (mp->is_add, name, &e));
    }
  vec_free (name);
  REPLY_MACRO_END (VL_API_BGP_COMMUNITY_LIST_ENTRY_ADD_DEL_REPLY);
}

BGP_API_HANDLER (bgp_as_path_list_entry_add_del, BGP_AS_PATH_LIST_ENTRY_ADD_DEL)
{
  u8 *name = BGP_API_STR (mp->name);
  u8 *regex = BGP_API_STR (mp->regex);
  clib_error_t *err = mp->seq == ~0 ? clib_error_return (0, "seq required") :
	bgp_ctl_aspath_list (mp->is_add, name, mp->seq, mp->permit, regex);

  vec_free (name);
  vec_free (regex);
  return err;
}

static void
vl_api_bgp_route_policy_entry_add_del_t_handler (
  vl_api_bgp_route_policy_entry_add_del_t *mp)
{
  bgp_main_t *bm = bgp_get_main ();
  vl_api_bgp_route_policy_entry_add_del_reply_t *rmp;
  vl_api_bgp_route_policy_entry_t *in = &mp->entry;
  u8 *name = BGP_API_STR (in->name);
  bgp_rpol_entry_t e = {
    .seq = in->seq,
    .permit = in->permit,
    .m_rpki = in->match_rpki,
    .set_lp = in->set_local_pref,
    .lp = in->local_pref,
    .set_med = in->set_med,
    .med = in->med,
    .prepend_as = in->prepend_as,
    .prepend_n = in->prepend_count,
    .comm_none = in->remove_communities,
    .nh_kind = in->next_hop_type,
    .nh = bgp_api_addr (&in->next_hop),
  };
  int rv;

  if (in->seq == ~0)
    rv = bgp_api_rv (clib_error_return (0, "seq required"));
  else
    {
      e.m_plist =
	BGP_API_STR (in->match_prefix_list);
      e.m_clist = BGP_API_STR (in->match_community_list);
      e.m_aslist =
	BGP_API_STR (in->match_as_path_list);
      for (u32 i = 0; i < in->n_communities; i++)
	if (in->communities[i].remove)
	  vec_add1 (e.comm_del, in->communities[i].community);
	else
	  vec_add1 (e.comm_add, in->communities[i].community);
      rv = bgp_api_rv (bgp_ctl_route_policy (mp->is_add, name, &e));
    }
  vec_free (name);
  REPLY_MACRO_END (VL_API_BGP_ROUTE_POLICY_ENTRY_ADD_DEL_REPLY);
}

BGP_API_HANDLER (bgp_policy_del, BGP_POLICY_DEL)
{
  u8 *name = BGP_API_STR (mp->name);
  clib_error_t *err;

  switch (mp->type)
    {
    case BGP_API_POLICY_PREFIX_LIST:
      {
	bgp_plist_entry_t e = { .seq = ~0 };
	err = bgp_ctl_prefix_list (0, name, &e);
	break;
      }
    case BGP_API_POLICY_COMMUNITY_LIST:
      {
	bgp_clist_entry_t e = { .seq = ~0 };
	err = bgp_ctl_community_list (0, name, &e);
	break;
      }
    case BGP_API_POLICY_AS_PATH_LIST:
      err = bgp_ctl_aspath_list (0, name, ~0, 0, 0);
      break;
    case BGP_API_POLICY_ROUTE_POLICY:
      {
	bgp_rpol_entry_t e = { .seq = ~0 };
	err = bgp_ctl_route_policy (0, name, &e);
	break;
      }
    default:
      err = clib_error_return (0, "unknown policy type");
    }
  vec_free (name);
  return err;
}

BGP_API_DUMP (bgp_prefix_list_entry_dump)
{
  bgp_prefix_list_t *l;
  bgp_plist_entry_t *e;

  vec_foreach (l, bm->prefix_lists)
    vec_foreach (e, l->entries)
      {
	BGP_API_DETAILS (bgp_prefix_list_entry_details, BGP_PREFIX_LIST_ENTRY_DETAILS, 0);
	BGP_API_STR_OUT (rmp->name, l->name);
	rmp->seq = e->seq;
	rmp->permit = e->permit;
	ip_address_encode (&e->prefix.addr,
			   e->prefix.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
			   &rmp->prefix.address);
	rmp->prefix.len = e->prefix.len;
	rmp->ge = e->ge;
	rmp->le = e->le;
	BGP_SEND_END (reg, rmp, bgp_prefix_list_entry_details);
      }
}

BGP_API_DUMP (bgp_community_list_entry_dump)
{
  bgp_community_list_t *l;
  bgp_clist_entry_t *e;

  vec_foreach (l, bm->community_lists)
    vec_foreach (e, l->entries)
      {
	BGP_API_DETAILS (bgp_community_list_entry_details,
			 BGP_COMMUNITY_LIST_ENTRY_DETAILS, vec_len (e->comms) * sizeof (u32));
	BGP_API_STR_OUT (rmp->name, l->name);
	rmp->seq = e->seq;
	rmp->permit = e->permit;
	rmp->n_communities = vec_len (e->comms);
	for (u32 i = 0; i < vec_len (e->comms); i++)
	  rmp->communities[i] = e->comms[i];
	BGP_SEND_END (reg, rmp, bgp_community_list_entry_details);
      }
}

BGP_API_DUMP (bgp_as_path_list_entry_dump)
{
  bgp_aspath_list_t *l;
  bgp_aspath_entry_t *e;

  vec_foreach (l, bm->aspath_lists)
    vec_foreach (e, l->entries)
      {
	BGP_API_DETAILS (bgp_as_path_list_entry_details, BGP_AS_PATH_LIST_ENTRY_DETAILS, 0);
	BGP_API_STR_OUT (rmp->name, l->name);
	rmp->seq = e->seq;
	rmp->permit = e->permit;
	BGP_API_STR_OUT (rmp->regex, e->src);
	BGP_SEND_END (reg, rmp, bgp_as_path_list_entry_details);
      }
}

BGP_API_DUMP (bgp_route_policy_entry_dump)
{
  bgp_route_policy_t *l;
  bgp_rpol_entry_t *e;
  u32 *c;

  vec_foreach (l, bm->route_policies)
    vec_foreach (e, l->entries)
      {
	BGP_API_DETAILS (bgp_route_policy_entry_details, BGP_ROUTE_POLICY_ENTRY_DETAILS,
			 (vec_len (e->comm_add) + vec_len (e->comm_del)) *
			   sizeof (vl_api_bgp_community_change_t));
	vl_api_bgp_route_policy_entry_t *o = &rmp->entry;
	BGP_API_STR_OUT (o->name, l->name);
	o->seq = e->seq;
	o->permit = e->permit;
	BGP_API_STR_OUT (o->match_prefix_list, e->m_plist);
	BGP_API_STR_OUT (o->match_community_list, e->m_clist);
	BGP_API_STR_OUT (o->match_as_path_list, e->m_aslist);
	o->match_rpki = e->m_rpki;
	o->set_local_pref = e->set_lp;
	o->local_pref = e->lp;
	o->set_med = e->set_med;
	o->med = e->med;
	o->prepend_as = e->prepend_as;
	o->prepend_count = e->prepend_n;
	o->remove_communities = e->comm_none;
	o->next_hop_type = e->nh_kind;
	bgp_api_addr_out (&e->nh, &o->next_hop);
	vec_foreach (c, e->comm_add)
	  o->communities[o->n_communities++].community = *c;
	vec_foreach (c, e->comm_del)
	  {
	    o->communities[o->n_communities].remove = 1;
	    o->communities[o->n_communities++].community = *c;
	  }
	BGP_SEND_END (reg, rmp, bgp_route_policy_entry_details);
      }
}

/* RPKI and BMP */

static clib_error_t *
bgp_api_rpki_roa (vl_api_bgp_rpki_roa_add_del_t *mp)
{
  ip4_address_t p = bgp_api_ip4 (mp->prefix.address);
  return bgp_ctl_rpki_roa (mp->is_add, &p, mp->prefix.len,
			   mp->max_length ? mp->max_length : ~0,
			   mp->origin_as);
}

static clib_error_t *
bgp_api_rpki_roa6 (vl_api_bgp_rpki_roa6_add_del_t *mp)
{
  ip6_address_t p = bgp_api_ip6 (mp->prefix.address);
  return bgp_ctl_rpki_roa6 (mp->is_add, &p, mp->prefix.len,
			    mp->max_length ? mp->max_length : ~0,
			    mp->origin_as);
}

static clib_error_t *
bgp_api_rpki_cache (vl_api_bgp_rpki_cache_add_del_t *mp)
{
  ip4_address_t a = bgp_api_ip4 (mp->address);
  return bgp_ctl_rpki_cache (mp->is_add, &a, mp->port, mp->refresh, mp->retry,
			     mp->expire);
}

static clib_error_t *
bgp_api_bmp_station (vl_api_bgp_bmp_station_add_del_t *mp)
{
  ip4_address_t a = bgp_api_ip4 (mp->address);
  return bgp_ctl_bmp_station (mp->is_add, &a, mp->port, mp->retry);
}

BGP_API_CALL (bgp_rpki_cache_add_del, BGP_RPKI_CACHE_ADD_DEL,
		 bgp_api_rpki_cache (mp))
BGP_API_CALL (bgp_rpki_roa6_add_del, BGP_RPKI_ROA6_ADD_DEL,
		 bgp_api_rpki_roa6 (mp))
BGP_API_CALL (bgp_rpki_roa_add_del, BGP_RPKI_ROA_ADD_DEL,
		 bgp_api_rpki_roa (mp))
BGP_API_CALL (bgp_rpki_set_reject_invalid, BGP_RPKI_SET_REJECT_INVALID,
		 (bgp_ctl_rpki_reject_invalid (mp->enable), bgp_api_ok ()))
BGP_API_CALL (bgp_bmp_station_add_del, BGP_BMP_STATION_ADD_DEL,
		 bgp_api_bmp_station (mp))

BGP_API_DUMP (bgp_rpki_cache_dump)
{
  bgp_tcpc_t *c;

  pool_foreach (c, bm->tcpcs)
      {
	if (c->kind != BGP_TCPC_RTR)
	  continue;
	BGP_API_DETAILS (bgp_rpki_cache_details, BGP_RPKI_CACHE_DETAILS, 0);
	clib_memcpy (rmp->address, &c->addr, 4);
	rmp->port = c->port;
	rmp->refresh = c->rtr_refresh;
	rmp->retry = c->rtr_retry_int;
	rmp->expire = c->rtr_expire;
	rmp->connected = c->state == BGP_TCPC_UP;
	rmp->has_data = c->rtr_have_data;
	rmp->n_roas = mhash_elts (&c->rtr_vrps);
	BGP_SEND_END (reg, rmp, bgp_rpki_cache_details);
      }
}

BGP_API_DUMP (bgp_rpki_roa_dump)
{
  bgp_vrp_key_t *k;

  vec_foreach (k, bm->rpki_static)
      {
	if (k->is_ip6)
	  continue;
	BGP_API_DETAILS (bgp_rpki_roa_details, BGP_RPKI_ROA_DETAILS, 0);
	clib_memcpy (rmp->prefix.address, &k->prefix, 4);
	rmp->prefix.len = k->len;
	rmp->max_length = k->maxlen;
	rmp->origin_as = k->asn;
	BGP_SEND_END (reg, rmp, bgp_rpki_roa_details);
      }
}

BGP_API_DUMP (bgp_rpki_roa6_dump)
{
  bgp_vrp_key_t *k;

  vec_foreach (k, bm->rpki_static)
      {
	if (!k->is_ip6)
	  continue;
	BGP_API_DETAILS (bgp_rpki_roa6_details, BGP_RPKI_ROA6_DETAILS, 0);
	clib_memcpy (rmp->prefix.address, &k->prefix6, 16);
	rmp->prefix.len = k->len;
	rmp->max_length = k->maxlen;
	rmp->origin_as = k->asn;
	BGP_SEND_END (reg, rmp, bgp_rpki_roa6_details);
      }
}

BGP_API_HANDLER (bgp_peer_group_add_del, BGP_PEER_GROUP_ADD_DEL)
{
  u8 *name = BGP_API_STR (mp->name), *opt = BGP_API_STR (mp->options);
  clib_error_t *err = bgp_ctl_peer_group_add_del (name, opt, mp->is_add);

  vec_free (name);
  vec_free (opt);
  return err;
}

BGP_API_HANDLER (bgp_peer_group_setting, BGP_PEER_GROUP_SETTING)
{
  u8 *name = BGP_API_STR (mp->name), *set = BGP_API_STR (mp->setting);
  clib_error_t *err = bgp_ctl_peer_group_setting (name, set, mp->is_add);

  vec_free (name);
  vec_free (set);
  return err;
}

BGP_API_HANDLER (bgp_peer_group_member_add_del, BGP_PEER_GROUP_MEMBER_ADD_DEL)
{
  u8 *name = BGP_API_STR (mp->name);
  ip46_address_t addr = bgp_api_addr (&mp->remote_addr);
  clib_error_t *err = bgp_ctl_peer_group_member (name, &addr, mp->is_add);

  vec_free (name);
  return err;
}

BGP_API_HANDLER (bgp_listen_range_add_del, BGP_LISTEN_RANGE_ADD_DEL)
{
  u8 *name = BGP_API_STR (mp->peer_group);
  ip_prefix_t p;
  clib_error_t *err;

  ip_prefix_decode2 (&mp->prefix, &p);
  err = bgp_ctl_listen_range (&p.addr.ip, p.len, p.addr.version == AF_IP6,
			      name, mp->limit, mp->is_add);
  vec_free (name);
  return err;
}

BGP_API_DUMP (bgp_peer_group_dump)
{
  bgp_peer_group_t *g;
  u8 **l;

  vec_foreach (g, bm->peer_groups)
    {
      u8 *all = 0;

      BGP_API_DETAILS (bgp_peer_group_details, BGP_PEER_GROUP_DETAILS, 0);
      BGP_API_STR_OUT (rmp->name, g->name);
      BGP_API_STR_OUT (rmp->options, g->options);
      rmp->n_members = bgp_peer_group_members (g, 0);
      rmp->n_dynamic = bgp_peer_group_members (g, 1);
      vec_foreach (l, g->settings)
	all = format (all, "%s%U", all ? "\n" : "", format_bgp_cfg_line, *l);
      BGP_API_STR_OUT (rmp->settings, all);
      vec_free (all);
      BGP_SEND_END (reg, rmp, bgp_peer_group_details);
    }
}

BGP_API_DUMP (bgp_listen_range_dump)
{
  bgp_listen_range_t *r;

  vec_foreach (r, bm->listen_ranges)
    {
      BGP_API_DETAILS (bgp_listen_range_details, BGP_LISTEN_RANGE_DETAILS, 0);
      ip_prefix_encode2 (&(ip_prefix_t){ .addr.ip = r->prefix,
					  .addr.version =
					    r->is_ip6 ? AF_IP6 : AF_IP4,
					  .len = r->len },
			 &rmp->prefix);
      BGP_API_STR_OUT (rmp->peer_group, bm->peer_groups[r->group - 1].name);
      rmp->limit = r->limit;
      rmp->refused = r->refused;
      BGP_SEND_END (reg, rmp, bgp_listen_range_details);
    }
}

BGP_API_DUMP (bgp_bmp_station_dump)
{
  bgp_tcpc_t *c;

  pool_foreach (c, bm->tcpcs)
      {
	if (c->kind != BGP_TCPC_BMP)
	  continue;
	BGP_API_DETAILS (bgp_bmp_station_details, BGP_BMP_STATION_DETAILS, 0);
	clib_memcpy (rmp->address, &c->addr, 4);
	rmp->port = c->port;
	rmp->retry = c->retry;
	rmp->connected = c->state == BGP_TCPC_UP;
	BGP_SEND_END (reg, rmp, bgp_bmp_station_details);
      }
}

/* ---- 1.4.0 ------------------------------------------------------------------ */

BGP_API_DUMP (bgp_evpn_route_dump)
{
  bgp_evpn_route_filter_t f = { .route_type = mp->route_type,
				.ip_len = mp->ip_len,
				.vni = mp->vni,
				.peer = bgp_api_addr (&mp->peer) };
  bgp_evpn_path_t *paths, *p;
  bgp_ext_community_t *rt;

  if (f.ip_len != 0 && f.ip_len != 32 && f.ip_len != 128)
    return;
  clib_memcpy (f.ip, mp->ip, 16);
  clib_memcpy (f.mac, mp->mac, 6);
  f.have_mac = !ethernet_mac_address_is_zero (f.mac);
  if (mp->use_prefix)
    {
      f.pfx_ip_len = mp->prefix.address.af == ADDRESS_IP6 ? 128 : 32;
      f.pfx_len = mp->prefix.len;
      clib_memcpy (f.pfx, &mp->prefix.address.un, f.pfx_ip_len / 8);
      if (f.pfx_len > f.pfx_ip_len)
	return;
    }
  if (mp->use_bd)
    bgp_evpn_filter_set_bd (&f, mp->bd_id);
  f.have_rd = mp->use_rd;
  clib_memcpy (f.rd, mp->rd, 8);
  if ((f.have_rt = mp->use_rt))
    bgp_api_rt_in (&mp->rt, &f.rt);
  f.only = mp->source; /* BGP_EVPN_ONLY_* are the API's values */

  paths = bgp_evpn_route_lookup (&f);
  vec_foreach (p, paths)
    {
      bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (p->vni);
      bgp_ext_community_t *rts = bgp_evpn_path_rts (p);

      BGP_API_DETAILS (bgp_evpn_route_details, BGP_EVPN_ROUTE_DETAILS,
		       vec_len (rts) * sizeof (rmp->rts[0]));
      rmp->own = p->own != 0;
      rmp->learned = p->learned;
      rmp->route_type = p->route_type;
      clib_memcpy (rmp->rd, p->rd, 8);
      clib_memcpy (rmp->esi, p->esi, 10);
      rmp->ethernet_tag = p->ethernet_tag;
      clib_memcpy (rmp->mac, p->mac, 6);
      rmp->ip_len = p->ip_len;
      clib_memcpy (rmp->ip, p->ip, 16);
      rmp->vni = p->vni;
      rmp->bd_id = map ? map->bd_id : ~0;
      clib_memcpy (rmp->vtep, &p->vtep, 4);
      rmp->mobility_seq = p->mobility_seq;
      rmp->imported = p->imported;
      rmp->best = p->best;
      rmp->sw_if_index = p->sw_if_index;
      clib_memcpy (rmp->forwarding_vtep, &p->to.addr, 4);
      rmp->forwarding_label = p->to.label;
      rmp->installed_for = bgp_api_since (p->to.installed);
      rmp->mpls = p->mpls;
      rmp->mpls_label = p->label;
      if (p->e)
	{
	  bgp_api_addr_out (&p->e->key.peer, &rmp->peer);
	  rmp->path_id = p->e->key.path_id;
	  rmp->sticky = p->e->sticky;
	  rmp->stale = p->e->stale;
	  rmp->age = bgp_api_since (p->e->timestamp);
	}
      u8 *why = format (0, "%U", format_bgp_evpn_why, p);
      BGP_API_STR_OUT (rmp->reason, why);
      vec_free (why);
      rmp->prefix_len = p->prefix_len;
      clib_memcpy (rmp->router_mac, p->rmac, 6);
      rmp->n_rts = vec_len (rts);
      vec_foreach (rt, rts)
	bgp_api_rt_out (rt, &rmp->rts[rt - rts]);
      vec_free (rts);
      BGP_SEND_END (reg, rmp, bgp_evpn_route_details);
    }
  vec_free (paths);
}

BGP_API_DUMP (bgp_family_dump)
{
  bgp_family_summary_t families[BGP_FAMILY_N], *f;

  bgp_family_summary (families);
  for (f = families; f < families + BGP_FAMILY_N; f++)
    {
      BGP_API_DETAILS (bgp_family_details, BGP_FAMILY_DETAILS, 0);
      rmp->family = f - families; /* BGP_FAMILY_* are the API's values */
      rmp->enabled = f->enabled;
      rmp->peers = f->peers;
      rmp->peers_up = f->peers_up;
      rmp->routes = f->routes;
      rmp->paths = f->paths;
      rmp->best = f->best;
      rmp->installed = f->installed;
      rmp->own = f->own;
      rmp->imported = f->imported;
      rmp->exported = f->exported;
      for (int i = 0; i < 5; i++)
	{
	  bgp_evpn_type_summary_t *t = f->evpn + i + 1;
	  rmp->evpn[i].routes = t->routes;
	  rmp->evpn[i].paths = t->paths;
	  rmp->evpn[i].imported = t->imported;
	  rmp->evpn[i].installed = t->installed;
	  rmp->evpn[i].own = t->own;
	  rmp->evpn[i].exported = t->exported;
	}
      BGP_SEND_END (reg, rmp, bgp_family_details);
    }
}

/* ---- 1.7.0 ------------------------------------------------------------------ */

BGP_API_HANDLER (bgp_peer_tcp_key_add_del, BGP_PEER_TCP_KEY_ADD_DEL)
{
  ip46_address_t addr = bgp_api_addr (&mp->remote_addr);
  bgp_tcp_key_t key = {
    .alg = mp->algorithm,
    .send_id = mp->send_id,
    .recv_id = mp->recv_id,
    .exclude_options = mp->exclude_options,
    .secret = BGP_API_STR (mp->secret),
  };
  return bgp_ctl_peer_tcp_key (&addr, mp->is_add, &key);
}

BGP_API_DUMP (bgp_peer_tcp_key_dump)
{
  bgp_peer_config_t *peer;
  bgp_tcp_key_t *k;

  vec_foreach (peer, bm->peers)
    vec_foreach (k, peer->tcp_keys)
      {
	BGP_API_DETAILS (bgp_peer_tcp_key_details, BGP_PEER_TCP_KEY_DETAILS, 0);
	bgp_api_addr_out (&peer->remote_addr, &rmp->remote_addr);
	rmp->algorithm = k->alg;
	rmp->send_id = k->send_id;
	rmp->recv_id = k->recv_id;
	rmp->exclude_options = k->exclude_options;
	BGP_SEND_END (reg, rmp, bgp_peer_tcp_key_details);
      }
}

/* ---- 2.1.0 ------------------------------------------------------------------ */

typedef struct
{
  ip46_address_t next_hop, *peer;
  ip6_address_t *next_hop_ll;
  u32 path_id, local_pref, med, *as_path, *tables;
  bgp_ext_community_t *rts;
  u8 is_ip6, nh_is_ip6, origin, local, wk, flags, usable, rpki, confed_len;
  f64 timestamp, installed; /* 0: not known, not installed */
  u8 *reason;		    /* RIB view */
} bgp_api_route_t;

static void
bgp_api_route_send (vl_api_registration_t *reg, vl_api_bgp_route_dump_t *mp,
		    const void *prefix, u8 len, bgp_api_route_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  ip46_address_t p = { 0 };

  BGP_API_DETAILS (bgp_route_details, BGP_ROUTE_DETAILS,
		   vec_len (r->as_path) * sizeof (u32));
  if (r->is_ip6)
    clib_memcpy (&p.ip6, prefix, 16);
  else
    clib_memcpy (&p.ip4, prefix, 4);
  ip_address_encode (&p, r->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		     &rmp->prefix.address);
  rmp->prefix.len = len;
  ip_address_encode (&r->next_hop, r->nh_is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		     &rmp->next_hop);
  if (r->next_hop_ll)
    clib_memcpy (rmp->next_hop_ll, r->next_hop_ll, 16);
  rmp->local = r->local;
  if (r->peer && !r->local)
    bgp_api_addr_out (r->peer, &rmp->peer);
  rmp->path_id = r->path_id;
  rmp->local_pref = r->local_pref;
  rmp->med = r->med;
  rmp->origin = r->origin;
  rmp->best = !!(r->flags & BGP_RIB_FLAG_BEST);
  rmp->usable = r->usable;
  rmp->advertised = !!(r->flags & BGP_RIB_FLAG_ADVERTISED);
  rmp->installed = !!(r->flags & BGP_RIB_FLAG_FIB_INSTALLED);
  rmp->multipath = !!(r->flags & BGP_RIB_FLAG_MULTIPATH);
  rmp->stale = !!(r->flags & BGP_RIB_FLAG_STALE);
  rmp->llgr_stale = !!(r->wk & BGP_WK_LLGR_STALE);
  rmp->damped = !!(r->flags & BGP_RIB_FLAG_DAMPED);
  rmp->rpki = r->rpki;
  rmp->age = bgp_api_since (r->timestamp);
  rmp->installed_for = bgp_api_since (r->installed);
  rmp->n_tables = clib_min (vec_len (r->tables), ARRAY_LEN (rmp->tables));
  for (int i = 0; i < rmp->n_tables; i++)
    rmp->tables[i] = r->tables[i];
  rmp->n_rts = clib_min (vec_len (r->rts), ARRAY_LEN (rmp->rts));
  for (int i = 0; i < rmp->n_rts; i++)
    bgp_api_rt_out (r->rts + i, rmp->rts + i);
  rmp->confed_len = r->confed_len;
  BGP_API_STR_OUT (rmp->reason, r->reason);
  rmp->n_as_path = vec_len (r->as_path);
  for (int i = 0; i < vec_len (r->as_path); i++)
    rmp->as_path[i] = r->as_path[i];
  BGP_SEND_END (reg, rmp, bgp_route_details);
}

static bgp_api_route_t
bgp_api_route4 (bgp_rib_entry_t *e)
{
  bgp_api_route_t r = { .peer = &e->peer_addr,
			.path_id = e->path_id,
			.local_pref = e->local_pref,
			.med = e->med,
			.as_path = e->as_path,
			.rts = e->rts,
			.origin = e->origin,
			.local = e->source != BGP_RIB_SOURCE_PEER,
			.confed_len = e->confed_len,
			.timestamp = e->timestamp,
			.installed = e->installed };

  r.nh_is_ip6 = !ip6_address_is_zero (&e->next_hop6);
  if (r.nh_is_ip6)
    r.next_hop.ip6 = e->next_hop6;
  else
    ip46_address_set_ip4 (&r.next_hop, &e->next_hop);
  return r;
}

static void
bgp_api_routes4 (vl_api_registration_t *reg, vl_api_bgp_route_dump_t *mp,
		 bgp_show_filter_t *f, bgp_session_t *s)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_adv_route_t *routes = 0, *a;
  bgp_rib_prefix_t *rp;
  bgp_rib_entry_t *e;
  bgp_rib_fib_t *fib;
  bgp_api_route_t r;
  u32 *pi, *tables = 0;

  if (mp->view == BGP_API_ROUTES_ADVERTISED)
    {
      bgp_ipv4_advertised (s, &routes);
      vec_foreach (a, routes)
	{
	  if (!bgp_show_match (f, &a->prefix, a->len, 0, &f->peer))
	    continue;
	  r = (bgp_api_route_t){ .path_id = a->path_id,
				 .local_pref = a->local_pref,
				 .origin = a->origin };
	  ip46_address_set_ip4 (&r.next_hop, &a->next_hop);
	  bgp_api_route_send (reg, mp, &a->prefix, a->len, &r);
	}
      vec_free (routes);
      return;
    }
  if (mp->view == BGP_API_ROUTES_RECEIVED)
    {
      pool_foreach (e, s->adj_rib_in)
	if (bgp_show_match (f, &e->prefix, e->prefix_len, 0, &f->peer))
	  {
	    r = bgp_api_route4 (e);
	    r.peer = &f->peer;
	    r.local = 0;
	    bgp_api_route_send (reg, mp, &e->prefix, e->prefix_len, &r);
	  }
      return;
    }
  pool_foreach (rp, bm->rib_table.prefixes)
    vec_foreach (pi, rp->paths)
      {
	e = pool_elt_at_index (bm->rib_table.entries, *pi);
	if (!bgp_show_match (f, &e->prefix, e->prefix_len, 0, &e->peer_addr))
	  continue;
	r = bgp_api_route4 (e);
	r.wk = e->wk;
	r.flags = e->flags;
	r.usable = bgp_rib_path_usable (rp, e);
	r.rpki = e->rpki + 1;
	vec_reset_length (tables);
	vec_foreach (fib, rp->fibs)
	  if (vec_search (fib->mpaths, *pi) != ~0)
	    vec_add1 (tables,
		      fib_table_get_table_id (fib->fib_index, FIB_PROTOCOL_IP4));
	r.tables = tables;
	r.reason = format (0, "%U", format_bgp_rib_why, rp, *pi);
	bgp_api_route_send (reg, mp, &e->prefix, e->prefix_len, &r);
	vec_free (r.reason);
      }
  vec_free (tables);
}

static void
bgp_api_routes6 (vl_api_registration_t *reg, vl_api_bgp_route_dump_t *mp,
		 bgp_show_filter_t *f, bgp_session_t *s)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_adv_route6_t *routes = 0, *a;
  bgp_rib6_prefix_t *rp;
  bgp_rib6_path_t *p;
  bgp_api_route_t r;
  u32 *pi;

  if (mp->view == BGP_API_ROUTES_ADVERTISED)
    {
      bgp_rib6_advertised (s, &routes);
      vec_foreach (a, routes)
	{
	  if (!bgp_show_match (f, &a->prefix, a->len, 1, &f->peer))
	    continue;
	  r = (bgp_api_route_t){ .is_ip6 = 1,
				 .nh_is_ip6 = 1,
				 .next_hop.ip6 = a->next_hop,
				 .local_pref = a->local_pref,
				 .origin = a->origin };
	  bgp_api_route_send (reg, mp, &a->prefix, a->len, &r);
	}
      vec_free (routes);
    }
  if (mp->view == BGP_API_ROUTES_RECEIVED && s)
    {
      /* The IPv6 Adj-RIB-In: kept with soft-reconfiguration inbound */
      pool_foreach (p, s->adj_rib_in6)
	if (bgp_show_match (f, &p->prefix, p->len, 1, &f->peer))
	  {
	    r = (bgp_api_route_t){ .is_ip6 = 1,
				   .nh_is_ip6 = 1,
				   .next_hop.ip6 = p->nh,
				   .next_hop_ll = &p->nh_ll,
				   .peer = &f->peer,
				   .path_id = p->path_id,
				   .local_pref = p->local_pref,
				   .med = p->med,
				   .origin = p->origin,
				   .as_path = p->as_path,
				   .confed_len = p->confed_len,
				   .wk = p->wk,
				   .timestamp = p->timestamp };
	    bgp_api_route_send (reg, mp, &p->prefix, p->len, &r);
	  }
      return;
    }
  if (mp->view != BGP_API_ROUTES_RIB)
    return;
  pool_foreach (rp, bm->rib6_prefixes)
    vec_foreach (pi, rp->paths)
      {
	p = pool_elt_at_index (bm->rib6_paths, *pi);
	if (!bgp_show_match (f, &rp->prefix, rp->len, 1, &p->peer_addr))
	  continue;
	r = (bgp_api_route_t){ .is_ip6 = 1,
			       .nh_is_ip6 = 1,
			       .path_id = p->path_id,
			       .next_hop.ip6 = p->nh,
			       .next_hop_ll = &p->nh_ll,
			       .peer = &p->peer_addr,
			       .local = p->local,
			       .local_pref = p->local_pref,
			       .med = p->med,
			       .origin = p->origin,
			       .as_path = p->as_path,
			       .confed_len = p->confed_len,
			       .wk = p->wk,
			       .usable = !(p->rpki == BGP_RPKI_INVALID &&
					   !p->local && bm->rpki_reject_invalid),
			       .rpki = p->rpki + 1,
			       .timestamp = p->timestamp,
			       .installed = p->installed };
	if (p->best)
	  r.flags = BGP_RIB_FLAG_BEST |
		    (rp->installed ? BGP_RIB_FLAG_FIB_INSTALLED : 0);
	else if (p->multipath)
	  r.flags = BGP_RIB_FLAG_MULTIPATH | BGP_RIB_FLAG_FIB_INSTALLED;
	if (p->stale)
	  r.flags |= BGP_RIB_FLAG_STALE;
	r.reason = format (0, "%U", format_bgp_rib6_why, rp, *pi);
	bgp_api_route_send (reg, mp, &rp->prefix, rp->len, &r);
	vec_free (r.reason);
      }
}

BGP_API_DUMP (bgp_route_dump)
{
  bgp_show_filter_t f = { .peer = bgp_api_addr (&mp->peer) };
  u8 is_ip6 = mp->afi_safi == BGP_API_AFI_SAFI_IPV6_UNICAST;
  bgp_session_t *s = 0;

  if (!bgp_is_enabled () ||
      (!is_ip6 && mp->afi_safi != BGP_API_AFI_SAFI_IPV4_UNICAST))
    return;
  if (mp->use_prefix)
    {
      f.pfx.is_ip6 = mp->prefix.address.af == ADDRESS_IP6;
      f.pfx.len = mp->prefix.len;
      if (f.pfx.is_ip6 != is_ip6 || mp->prefix.len > (is_ip6 ? 128 : 32))
	return;
      clib_memcpy (is_ip6 ? (void *) &f.pfx.addr.ip6 : (void *) &f.pfx.addr.ip4,
		   &mp->prefix.address.un, is_ip6 ? 16 : 4);
      f.have_addr = mp->covering;
      f.have_prefix = !mp->covering;
    }
  if (mp->view != BGP_API_ROUTES_RIB)
    {
      if (mp->view > BGP_API_ROUTES_RECEIVED ||
	  !(s = bgp_session_find_by_peer (&f.peer)) ||
	  (mp->view == BGP_API_ROUTES_ADVERTISED &&
	   s->state != BGP_STATE_ESTABLISHED))
	return;
    }
  if (is_ip6)
    bgp_api_routes6 (reg, mp, &f, s);
  else
    bgp_api_routes4 (reg, mp, &f, s);
}

/* The VNI and bridge domain of a dump, as for bgp_evpn_route_dump */
static bgp_evpn_route_filter_t
bgp_api_vni_filter (u32 vni, u8 use_bd, u32 bd_id)
{
  bgp_evpn_route_filter_t f = { .vni = vni };

  if (use_bd)
    bgp_evpn_filter_set_bd (&f, bd_id);
  return f;
}

static u32
bgp_api_vni_bd (u32 vni)
{
  bgp_vni_bd_map_t *map = bgp_vni_bd_map_find_by_vni (vni);

  return map ? map->bd_id : ~0;
}

BGP_API_DUMP (bgp_evpn_tunnel_dump)
{
  bgp_evpn_route_filter_t f = bgp_api_vni_filter (mp->vni, mp->use_bd, mp->bd_id);
  bgp_evpn_remote_vtep_t *t;

  pool_foreach (t, bm->evpn_remote_vteps)
    {
      if (!bgp_evpn_filter_vni_matches (&f, t->vni))
	continue;
      BGP_API_DETAILS (bgp_evpn_tunnel_details, BGP_EVPN_TUNNEL_DETAILS, 0);
      rmp->vni = t->vni;
      rmp->bd_id = t->bd_id;
      clib_memcpy (rmp->vtep, &t->remote_vtep, 4);
      clib_memcpy (rmp->local_vtep, &t->local_vtep, 4);
      rmp->sw_if_index = t->sw_if_index;
      rmp->macs = t->mac_refs;
      rmp->prefix_paths = t->l3_refs;
      rmp->flood = t->imet;
      rmp->adopted = t->adopted;
      rmp->label = t->label;
      rmp->no_lsp = t->label && bgp_evpn_mpls_tunnel_no_lsp (t->sw_if_index);
      rmp->installed_for = bgp_api_since (t->installed);
      BGP_SEND_END (reg, rmp, bgp_evpn_tunnel_details);
    }
}

BGP_API_DUMP (bgp_evpn_mac_dump)
{
  bgp_evpn_route_filter_t f = bgp_api_vni_filter (mp->vni, mp->use_bd, mp->bd_id);
  bgp_evpn_remote_mac_t *m;

  pool_foreach (m, bm->evpn_remote_macs)
    {
      if (!bgp_evpn_filter_vni_matches (&f, m->vni))
	continue;
      BGP_API_DETAILS (bgp_evpn_mac_details, BGP_EVPN_MAC_DETAILS, 0);
      rmp->vni = m->vni;
      rmp->bd_id = bgp_api_vni_bd (m->vni);
      clib_memcpy (rmp->mac, m->mac, 6);
      if (!m->on_local_es)
	{
	  clib_memcpy (rmp->vtep, &m->remote_vtep, 4);
	  rmp->label = m->label;
	}
      rmp->sw_if_index = m->sw_if_index;
      rmp->on_local_es = m->on_local_es;
      rmp->installed_for = bgp_api_since (m->installed);
      BGP_SEND_END (reg, rmp, bgp_evpn_mac_details);
    }
}

BGP_API_DUMP (bgp_evpn_fib_prefix_dump)
{
  bgp_evpn_route_filter_t f = bgp_api_vni_filter (mp->vni, mp->use_bd, mp->bd_id);
  bgp_evpn_remote_prefix_t *p;

  pool_foreach (p, bm->evpn_remote_prefixes)
    {
      if (!bgp_evpn_filter_vni_matches (&f, p->vni))
	continue;
      BGP_API_DETAILS (bgp_evpn_fib_prefix_details, BGP_EVPN_FIB_PREFIX_DETAILS,
		       vec_len (p->nhs) * sizeof (rmp->next_hops[0]));
      rmp->l3vni = p->vni;
      rmp->bd_id = bgp_api_vni_bd (p->vni);
      ip_prefix_encode2 (&(ip_prefix_t){ .addr.ip = p->prefix,
					  .addr.version =
					    p->is_ip6 ? AF_IP6 : AF_IP4,
					  .len = p->prefix_len },
			 &rmp->prefix);
      rmp->table_id = fib_table_get_table_id (
	p->fib_index, p->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4);
      rmp->no_lsp = bgp_evpn_mpls_prefix_no_lsp (p);
      rmp->n_next_hops = vec_len (p->nhs);
      for (int i = 0; i < vec_len (p->nhs); i++)
	{
	  clib_memcpy (rmp->next_hops[i].vtep, &p->nhs[i].addr, 4);
	  rmp->next_hops[i].label = p->nhs[i].label;
	  rmp->installed_for =
	    clib_max (rmp->installed_for, bgp_api_since (p->nhs[i].installed));
	}
      BGP_SEND_END (reg, rmp, bgp_evpn_fib_prefix_details);
    }
}

BGP_API_DUMP (bgp_peer_stats_dump)
{
  ip46_address_t addr = bgp_api_addr (&mp->remote_addr);
  f64 now = vlib_time_now (vlib_get_main ());
  bgp_peer_config_t *peer;
  bgp_session_t *s;

  vec_foreach (peer, bm->peers)
    {
      bgp_peer_counters_t *pc = &peer->counters;

      if (!ip46_address_is_zero (&addr) && !bgp_addr_eq (&addr, &peer->remote_addr))
	continue;
      BGP_API_DETAILS (bgp_peer_stats_details, BGP_PEER_STATS_DETAILS, 0);
      bgp_api_addr_out (&peer->remote_addr, &rmp->remote_addr);
      rmp->ipv6_received = pc->ipv6_received;
      rmp->ipv6_withdrawn = pc->ipv6_withdrawn;
      for (int i = 0; i < BGP_DROP_N_REASONS; i++)
	{
	  rmp->ipv4_dropped[i] = pc->ipv4_dropped[i];
	  rmp->ipv6_dropped[i] = pc->ipv6_dropped[i];
	}
      BGP_API_STR_OUT (rmp->shutdown_sent, peer->shutdown_tx);
      BGP_API_STR_OUT (rmp->shutdown_received, peer->shutdown_rx);
      s = bgp_is_enabled () ? bgp_session_find_by_peer (&peer->remote_addr) : 0;
      if (s)
	{
	  if (s->state >= BGP_STATE_OPEN_CONFIRM)
	    clib_memcpy (rmp->remote_id, &s->remote_bgp_id, 4);
	  rmp->ipv4_advertised = bgp_ipv4_advertised (s, 0);
	  rmp->ipv6_routes = bgp_rib6_received (s);
	  rmp->ipv6_advertised = bgp_rib6_advertised (s, 0);
	  rmp->evpn_advertised = bgp_evpn_advertised (s, 0);
	  if (s->state >= BGP_STATE_OPEN_CONFIRM)
	    {
	      rmp->cap_ipv6_unicast = !!s->mp_reach_ipv6_unicast;
	      rmp->cap_as4 = !!s->as4;
	      rmp->cap_extended_nexthop = !!s->ext_nh;
	      rmp->cap_extended_message = !!s->ext_msg;
	      rmp->add_path_ipv4_rx = !!s->addpath_rx_ipv4;
	      rmp->add_path_ipv4_tx = !!s->addpath_tx_ipv4;
	      rmp->add_path_ipv6_rx = !!s->addpath_rx_ipv6;
	      rmp->add_path_ipv6_tx = !!s->addpath_tx_ipv6;
	    }
	  if (s->hold_timer)
	    rmp->hold_remaining = clib_max (s->hold_timer - now, 0.0);
	  if (s->connect_retry_timer)
	    rmp->reconnect_in = clib_max (s->connect_retry_timer - now, 0.0);
	  rmp->send_queue = vec_len (s->tx_pending) - s->tx_pending_off;
	  rmp->send_queue_peak = s->tx_backlog_peak;
	  rmp->bfd_state = s->bfd_state; /* BGP_BFD_* are the API's values */
	  rmp->bfd_downs = s->bfd_downs;
	  rmp->peer_graceful_restart = !!s->peer_gr;
	  rmp->peer_restart_time = s->peer_gr ? s->peer_gr_time : 0;
	  rmp->peer_restarts = s->gr_restarts;
	  rmp->stale_ipv4 = !!(s->gr_stale & BGP_GR_IPV4);
	  rmp->stale_evpn = !!(s->gr_stale & BGP_GR_EVPN);
	  rmp->stale_ipv6 = !!(s->gr_stale & BGP_GR_IPV6);
	  if (s->gr_stale)
	    rmp->stale_remaining = clib_max (s->gr_deadline - now, 0.0);
	}
      BGP_SEND_END (reg, rmp, bgp_peer_stats_details);
    }
}

BGP_API_DUMP (bgp_dampening_dump)
{
  f64 now = vlib_time_now (vlib_get_main ());
  bgp_damp_t *d;

  if (!bm->damp_enabled)
    return;
  pool_foreach (d, bm->damps)
    {
      BGP_API_DETAILS (bgp_dampening_details, BGP_DAMPENING_DETAILS, 0);
      clib_memcpy (rmp->prefix.address, &d->prefix, 4);
      rmp->prefix.len = d->len;
      bgp_api_addr_out (&d->peer, &rmp->peer);
      rmp->penalty = bgp_damp_decay (d, now);
      rmp->flaps = d->flaps;
      rmp->suppressed = d->suppressed;
      rmp->reuse_in = bgp_damp_reuse_in (d, now);
      BGP_SEND_END (reg, rmp, bgp_dampening_details);
    }
}

static void
bgp_api_vrp_send (vl_api_registration_t *reg, vl_api_bgp_rpki_vrp_dump_t *mp,
		  bgp_vrp_key_t *k, bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();

  if (k->is_ip6)
    return;
  BGP_API_DETAILS (bgp_rpki_vrp_details, BGP_RPKI_VRP_DETAILS, 0);
  clib_memcpy (rmp->prefix.address, &k->prefix, 4);
  rmp->prefix.len = k->len;
  rmp->max_length = k->maxlen;
  rmp->origin_as = k->asn;
  if (c)
    clib_memcpy (rmp->cache, &c->addr, 4);
  BGP_SEND_END (reg, rmp, bgp_rpki_vrp_details);
}

BGP_API_DUMP (bgp_rpki_vrp_dump)
{
  bgp_vrp_key_t *k;
  bgp_tcpc_t *c;
  uword *v;

  vec_foreach (k, bm->rpki_static)
    bgp_api_vrp_send (reg, mp, k, 0);
  pool_foreach (c, bm->tcpcs)
    if (c->kind == BGP_TCPC_RTR)
      {
	mhash_foreach (k, v, &c->rtr_vrps, ({
			 (void) v;
			 bgp_api_vrp_send (reg, mp, k, c);
		       }));
      }
}

static void
bgp_api_vrp6_send (vl_api_registration_t *reg, vl_api_bgp_rpki_vrp6_dump_t *mp,
		   bgp_vrp_key_t *k, bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();

  if (!k->is_ip6)
    return;
  BGP_API_DETAILS (bgp_rpki_vrp6_details, BGP_RPKI_VRP6_DETAILS, 0);
  clib_memcpy (rmp->prefix.address, &k->prefix6, 16);
  rmp->prefix.len = k->len;
  rmp->max_length = k->maxlen;
  rmp->origin_as = k->asn;
  if (c)
    clib_memcpy (rmp->cache, &c->addr, 4);
  BGP_SEND_END (reg, rmp, bgp_rpki_vrp6_details);
}

BGP_API_DUMP (bgp_rpki_vrp6_dump)
{
  bgp_vrp_key_t *k;
  bgp_tcpc_t *c;
  uword *v;

  vec_foreach (k, bm->rpki_static)
    bgp_api_vrp6_send (reg, mp, k, 0);
  pool_foreach (c, bm->tcpcs)
    if (c->kind == BGP_TCPC_RTR)
      {
	mhash_foreach (k, v, &c->rtr_vrps, ({
			 (void) v;
			 bgp_api_vrp6_send (reg, mp, k, c);
		       }));
      }
}

static void
vl_api_bgp_rpki_validate6_t_handler (vl_api_bgp_rpki_validate6_t *mp)
{
  ip6_address_t p = bgp_api_ip6 (mp->prefix.address);
  vl_api_bgp_rpki_validate6_reply_t *rmp;
  bgp_main_t *bm = bgp_get_main ();
  u8 state = 0;
  int rv = bgp_api_rv (
    mp->prefix.len > 128 ? clib_error_return (0, "bad prefix length") : 0);

  if (!rv)
    state = bgp_rpki_validate6 (&p, mp->prefix.len, mp->origin_as) + 1;
  REPLY_MACRO2_END (VL_API_BGP_RPKI_VALIDATE6_REPLY, ({ rmp->state = state; }));
}

static void
vl_api_bgp_rpki_validate_t_handler (vl_api_bgp_rpki_validate_t *mp)
{
  ip4_address_t p = bgp_api_ip4 (mp->prefix.address);
  vl_api_bgp_rpki_validate_reply_t *rmp;
  bgp_main_t *bm = bgp_get_main ();
  u8 state = 0;
  int rv = bgp_api_rv (
    mp->prefix.len > 32 ? clib_error_return (0, "bad prefix length") : 0);

  if (!rv)
    state = bgp_rpki_validate (&p, mp->prefix.len, mp->origin_as) + 1;
  REPLY_MACRO2_END (VL_API_BGP_RPKI_VALIDATE_REPLY, ({ rmp->state = state; }));
}

static void
vl_api_bgp_get_memory_t_handler (vl_api_bgp_get_memory_t *mp)
{
  vl_api_bgp_get_memory_reply_t *rmp;
  bgp_main_t *bm = bgp_get_main ();
  clib_mem_usage_t usage = { 0 };
  int rv = 0;

  if (!bm->mem_free) /* before bgp-process took its first sample */
    {
      bgp_heap_sample ();
      bgp_main_heap_sample ();
    }
  if (bm->mheap)
    clib_mem_get_heap_usage (bm->mheap, &usage);
  REPLY_MACRO2_END (VL_API_BGP_GET_MEMORY_REPLY, ({
		      rmp->heap_size =
			bm->mheap ? clib_mem_get_heap_size (bm->mheap) : 0;
		      rmp->heap_used = usage.bytes_used;
		      rmp->heap_free = bm->mheap ? bm->bgp_heap_free : 0;
		      rmp->heap_reserve = bm->bgp_heap_reserve;
		      rmp->heap_low = bm->bgp_heap_low;
		      rmp->main_heap_free = bm->mem_free;
		      rmp->main_heap_low = bm->mem_low;
		      for (int i = 0; i < BGP_DROP_N_REASONS; i++)
			{
			  rmp->ipv4_dropped[i] = bm->ipv4_dropped[i];
			  rmp->ipv6_dropped[i] = bm->ipv6_dropped[i];
			  rmp->evpn_dropped[i] = bm->evpn_dropped[i];
			}
		    }));
}

BGP_API_CALL (bgp_set_memory_trace, BGP_SET_MEMORY_TRACE,
		 bgp_ctl_memory_trace (mp->enable))

#include <bgp_evpn/bgp_evpn.api.c>

clib_error_t *
bgp_api_init (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();

  bm->msg_id_base = setup_message_id_table ();

  return 0;
}
