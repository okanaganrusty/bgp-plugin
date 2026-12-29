/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief Route reflection (RFC 4456).
 *
 *   bgp cluster-id <a.b.c.d>                       (default: the router-id)
 *   bgp peer route-reflector-client <addr> on|off
 *
 * A route learned over iBGP is sent to iBGP peers when it is reflected:
 * from a client to every other iBGP peer, from a non-client to the clients.
 * Reflected routes carry ORIGINATOR_ID (set to the BGP identifier of the
 * peer it came from when absent) and CLUSTER_LIST (our cluster ID
 * prepended). Received routes with our router-id as ORIGINATOR_ID or our
 * cluster ID in CLUSTER_LIST are loops and are ignored (bgp_packet.c). From
 * eBGP both attributes are dropped. Best path: ORIGINATOR_ID stands in for
 * the BGP identifier, then the shorter CLUSTER_LIST wins (bgp_rib.c).
 *
 * Both attributes are kept in the route's pass-on list (pass_attrs), so they
 * follow it through the RIB, the Adj-RIB-In and replays; they are written
 * here, not passed on as they are.
 */

#include <bgp_evpn/bgp.h>

u32
bgp_cluster_id (void)
{
  return bgp_get_main ()->cluster_id ? bgp_get_main ()->cluster_id : bgp_get_main ()->router_id;
}

/* ORIGINATOR_ID (0: none), CLUSTER_LIST length and, if list, its IDs
 * (network order) from a pass-on list */
void
bgp_rr_attrs (u8 *pass, u32 *originator, u8 *cluster_len, u32 **list)
{
  u32 o = 0, h, len;
  u8 *val;

  *originator = 0;
  *cluster_len = 0;
  for (; (h = bgp_pass_next (pass, o, &val, &len)); o += h + len)
    {
      u8 type = pass[o + 1];
      if (type == BGP_ATTR_ORIGINATOR_ID && len == 4)
	*originator = *(u32 *) val;
      else if (type == BGP_ATTR_CLUSTER_LIST)
	{
	  *cluster_len = clib_min (len / 4, 255);
	  if (list)
	    for (u32 i = 0; i + 4 <= len; i += 4)
	      vec_add1 (*list, *(u32 *) (val + i));
	}
    }
}

static bgp_peer_config_t *
bgp_rr_session_peer (u32 session_index)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;

  if (!vec_len (bm->wrk) || pool_is_free_index (bm->wrk[0].session_pool, session_index))
    return 0;
  s = pool_elt_at_index (bm->wrk[0].session_pool, session_index);
  return bgp_peer_lookup (&s->remote_addr);
}

/* An iBGP-learned route from session from may go to iBGP session to */
int
bgp_rr_may_reflect (u32 from, bgp_session_t *to)
{
  bgp_peer_config_t *pf = bgp_rr_session_peer (from);
  bgp_peer_config_t *pt = bgp_peer_lookup (&to->remote_addr);

  return (pf && pf->rr_client) || (pt && pt->rr_client);
}

/* UPDATE to an iBGP peer of a route learned over iBGP (IPv4 or IPv6):
 * ORIGINATOR_ID and CLUSTER_LIST, from the route's pass-on list. Returns the
 * new offset. */
u32
bgp_rr_put (bgp_session_t *to, u8 from_ibgp, u8 *pass, u32 peer_bgp_id, u8 *buf, u32 offset)
{
  u32 orig, *list = 0, n;
  u8 clen;

  if (!bgp_session_is_ibgp (to) || !from_ibgp)
    return offset;
  bgp_rr_attrs (pass, &orig, &clen, &list);

  buf[offset++] = BGP_ATTR_FLAG_OPTIONAL;
  buf[offset++] = BGP_ATTR_ORIGINATOR_ID;
  buf[offset++] = 4;
  *(u32 *) (buf + offset) = orig ? orig : peer_bgp_id;
  offset += 4;

  /* Ours first; at most 60 IDs (the UPDATE is 4096 bytes) */
  n = clib_min (vec_len (list), 59) + 1;
  buf[offset++] = BGP_ATTR_FLAG_OPTIONAL;
  buf[offset++] = BGP_ATTR_CLUSTER_LIST;
  buf[offset++] = n * 4;
  *(u32 *) (buf + offset) = bgp_cluster_id ();
  for (u32 i = 1; i < n; i++)
    *(u32 *) (buf + offset + 4 * i) = list[i - 1];
  offset += n * 4;
  vec_free (list);
  return offset;
}

u32
bgp_rr_put_attrs (bgp_session_t *to, bgp_rib_entry_t *e, u8 *buf, u32 offset)
{
  if (e->source != BGP_RIB_SOURCE_PEER)
    return offset;
  return bgp_rr_put (to, e->from_ibgp, e->pass_attrs, e->peer_bgp_id, buf, offset);
}

/* Send every established peer what it may have now */
static void
bgp_rr_resync (void)
{
  bgp_session_t *s;

  bgp_foreach_session (s) if (s->state == BGP_STATE_ESTABLISHED && bgp_session_is_ibgp (s))
  {
    bgp_rib_advertise_policy (s);
    bgp_rib6_advertise_policy (s);
  }
}

clib_error_t *
bgp_ctl_peer_rr_client (ip46_address_t *addr, u8 on)
{
  BGP_GET_PEER (peer, addr);
  bgp_main_thread_lock ();
  peer->rr_client = on != 0;
  bgp_rr_resync ();
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_rr_client_command, "bgp peer route-reflector-client",
	 "bgp peer route-reflector-client <addr> on|off")
{
  ip46_address_t addr;
  u8 on;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if (!unformat (input, "%U", unformat_bgp_on_off, &on))
    return clib_error_return (0, "on or off required");
  return bgp_ctl_peer_rr_client (&addr, on);
}

/* 0: the router-id */
void
bgp_ctl_cluster_id (ip4_address_t *id)
{
  bgp_main_thread_lock ();
  bgp_get_main ()->cluster_id = id->as_u32;
  bgp_rr_resync ();
  bgp_main_thread_unlock ();
}

BGP_CLI (bgp_cluster_id_command, "bgp cluster-id", "bgp cluster-id <a.b.c.d>|none")
{
  ip4_address_t id = { 0 };

  if (!unformat (input, "none") && !unformat (input, "%U", unformat_ip4_address, &id))
    return clib_error_return (0, "cluster-id <a.b.c.d>|none required");
  bgp_ctl_cluster_id (&id);
  return 0;
}

/* ---- Confederations (RFC 5065), remove-private-AS, local-as ----------- */

/* 0: none. Applies to sessions from their next OPEN. */
void
bgp_ctl_confed_id (u32 as)
{
  bgp_get_main ()->confed_id = as;
}

void
bgp_ctl_confed_peer (u8 is_add, u32 as)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 i;

  bgp_main_thread_lock ();
  i = vec_search (bm->confed_peers, as);
  if (!is_add && i != ~0)
    vec_del1 (bm->confed_peers, i);
  else if (is_add && i == ~0)
    vec_add1 (bm->confed_peers, as);
  bgp_main_thread_unlock ();
}

BGP_CLI (bgp_confed_command, "bgp confederation",
	 "bgp confederation identifier <asn>|none | peers <asn>... "
	 "[del]  (RFC 5065; from the next OPEN)")
{
  u32 as, del = 0, *list = 0, *a;

  if (unformat (input, "identifier none"))
    {
      bgp_ctl_confed_id (0);
      return 0;
    }
  if (unformat (input, "identifier %u", &as))
    {
      bgp_ctl_confed_id (as);
      vlib_cli_output (vm, "Applies to sessions from their next OPEN");
      return 0;
    }
  if (!unformat (input, "peers"))
    return clib_error_return (0, "identifier <asn>|none | peers <asn>... "
				 "[del]");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%u", &as))
	vec_add1 (list, as);
      else if (unformat (input, "del"))
	del = 1;
      else
	{
	  vec_free (list);
	  return bgp_cli_unknown (input);
	}
    }
  vec_foreach (a, list)
    bgp_ctl_confed_peer (!del, *a);
  vec_free (list);
  return 0;
}

BGP_CLI (bgp_show_confed_command, "show bgp confederation", "show bgp confederation")
{
  bgp_main_t *bm = bgp_get_main ();
  u8 *s = 0;
  u32 *a;

  vec_foreach (a, bm->confed_peers)
    s = format (s, " %u", *a);
  if (!s)
    s = format (s, " none");
  if (!bm->confed_id)
    vlib_cli_output (vm, "Confederation: none");
  else
    vlib_cli_output (vm,
		     "Confederation: identifier %u, member AS %u, "
		     "peers:%v",
		     bm->confed_id, bm->local_as, s);
  vec_free (s);
  return 0;
}

/* bgp peer remove-private-as <addr> off|on|all: what eBGP peers get */
/* 0: off, 1: a path of private ASNs only, 2: every private AS */
clib_error_t *
bgp_ctl_peer_remove_private_as (ip46_address_t *addr, u8 mode)
{
  BGP_GET_PEER (peer, addr);
  if (mode > 2)
    return clib_error_return (0, "mode must be 0 (off), 1 (on) or 2 (all)");
  peer->remove_private = mode;
  return 0;
}

BGP_CLI (bgp_remove_private_command, "bgp peer remove-private-as",
	 "bgp peer remove-private-as <addr> off|on|all  (on: a path "
	 "of private ASNs only; all: every private AS)")
{
  ip46_address_t addr;
  clib_error_t *err;
  u8 mode;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if (unformat (input, "off"))
    mode = 0;
  else if (unformat (input, "on"))
    mode = 1;
  else if (unformat (input, "all"))
    mode = 2;
  else
    return clib_error_return (0, "off|on|all required");
  if ((err = bgp_ctl_peer_remove_private_as (&addr, mode)))
    return err;
  vlib_cli_output (vm, "Applies to UPDATEs sent from now on");
  return 0;
}

/* bgp peer local-as <addr> <asn>|none [dual-as] [prepend-inbound] */
/* as 0: none. Applies from the next OPEN. */
clib_error_t *
bgp_ctl_peer_local_as (ip46_address_t *addr, u32 as, u8 dual, u8 prepend_in)
{
  BGP_GET_PEER (peer, addr);
  peer->local_as = as; /* 0: the global AS */
  peer->local_as_dual = as && dual;
  peer->local_as_prepend_in = as && prepend_in;
  return 0;
}

BGP_CLI (bgp_peer_local_as_command, "bgp peer local-as",
	 "bgp peer local-as <addr> <asn>|none [dual-as] "
	 "[prepend-inbound]")
{
  ip46_address_t addr;
  clib_error_t *err;
  u32 as = 0;
  u8 dual = 0, pin = 0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if (!unformat (input, "none") && !unformat (input, "%u", &as))
    return clib_error_return (0, "<asn>|none required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "dual-as"))
	dual = 1;
      else if (unformat (input, "prepend-inbound"))
	pin = 1;
      else
	return bgp_cli_unknown (input);
    }
  if ((err = bgp_ctl_peer_local_as (&addr, as, dual, pin)))
    return err;
  vlib_cli_output (vm, "Applies from the next OPEN");
  return 0;
}

/* bgp peer mrai <addr> <seconds>: MinRouteAdvertisementInterval (RFC 4271
 * 9.2.1.1); 0 (the default) sends every change at once. Withdrawals are
 * never held back. Not applied with ADD-PATH send. */
clib_error_t *
bgp_ctl_peer_mrai (ip46_address_t *addr, u32 secs)
{
  bgp_peer_config_t *peer;
  bgp_session_t *s;

  if (secs > 600)
    return clib_error_return (0, "at most 600 s");
  if (!(peer = bgp_peer_lookup (addr)))
    return clib_error_return (0, "peer not found");
  bgp_main_thread_lock ();
  peer->mrai = secs;
  if ((s = bgp_session_find_by_peer (addr)))
    {
      s->mrai = secs;
      if (!secs)
	bgp_mrai_reset (s);
    }
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_peer_mrai_command, "bgp peer mrai", "bgp peer mrai <addr> <seconds>  (0: off)")
{
  ip46_address_t addr;
  u32 secs;

  if (!unformat (input, "%U %u", unformat_bgp_addr, &addr, &secs))
    return clib_error_return (0, "<addr> <seconds> required");
  return bgp_ctl_peer_mrai (&addr, secs);
}
