/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_bmp.c - BGP Monitoring Protocol (RFC 7854), version 3
 *
 *   bgp bmp station <addr> port <n> [retry <s>] | <addr> del
 *   show bgp bmp
 *
 * To each station that is up:
 *   Initiation (sysDescr, sysName);
 *   Peer Up for every Established session;
 *   the table dump: the sessions' IPv4 and IPv6 paths from the RIB as
 *     post-policy Route Monitoring (L flag), their EVPN routes from the
 *     Adj-RIB-In, as received, as pre-policy; after each AFI/SAFI an
 *     End-of-RIB for every session that has it. The dump goes on as the
 *     station reads (BMP_DUMP_BACKLOG), with live updates in between;
 *   from then on: Peer Up / Peer Down as sessions change, and each UPDATE
 *     received as pre-policy Route Monitoring (the UPDATE as it came, A flag
 *     when the session uses 2-octet AS numbers);
 *   after the dump, and every BMP_STATS_INTERVAL s: a Statistics Report for
 *     each Established peer, with the number of routes we hold from it (Stat
 *     Type 7) and the same for each AFI/SAFI (9);
 *   Termination when the station is deleted.
 * Stations are not read from (RFC 7854 3.3); what they send is dropped.
 * Peer Up carries 0 for the TCP ports (not kept by the plugin).
 *
 * BGP thread only.
 */

#include <bgp_evpn/bgp.h>

#define BMP_VERSION	3
#define BMP_ROUTE_MON	0
#define BMP_STATS	1
#define BMP_PEER_DOWN	2
#define BMP_PEER_UP	3
#define BMP_INITIATION	4
#define BMP_TERMINATION 5

/* The table dump waits while this much is queued: far less than what
 * bgp_tcpc_send resets a station for */
#define BMP_DUMP_BACKLOG (1 << 20)

#define BMP_STATS_INTERVAL 60

/* Tables of the dump, in this order */
#define BMP_DUMP_IPV4 0
#define BMP_DUMP_IPV6 1
#define BMP_DUMP_EVPN 2
#define BMP_DUMP_N    3

#define BMP_PEER_FLAG_V 0x80 /* IPv6 peer */
#define BMP_PEER_FLAG_L 0x40 /* post-policy */
#define BMP_PEER_FLAG_A 0x20 /* 2-octet AS_PATH */

static inline int
bgp_bmp_any_up (void)
{
  bgp_tcpc_t *c;
  pool_foreach (c, bgp_get_main ()->tcpcs)
    if (c->kind == BGP_TCPC_BMP && c->state == BGP_TCPC_UP)
      return 1;
  return 0;
}

/* Common header; the length is set by bmp_finish */
static u8 *
bmp_begin (u8 type)
{
  u8 *m = 0, h[6] = { BMP_VERSION, 0, 0, 0, 0, type };
  vec_add (m, h, 6);
  return m;
}

static void
bmp_finish (u8 *m)
{
  *(u32 *) (m + 1) = clib_host_to_net_u32 (vec_len (m));
}

static u8 *
bmp_peer_hdr (u8 *m, bgp_session_t *s, u8 flags)
{
  u8 h[42];
  f64 t = unix_time_now ();

  clib_memset (h, 0, sizeof (h));
  h[0] = 0; /* global instance peer */
  /* An IPv4 address is in the last 4 octets, as in ip46_address_t */
  h[1] = flags | (ip46_address_is_ip4 (&s->remote_addr) ? 0 : BMP_PEER_FLAG_V);
  clib_memcpy (h + 10, &s->remote_addr, 16);
  *(u32 *) (h + 26) = clib_host_to_net_u32 (s->remote_as);
  *(u32 *) (h + 30) = s->remote_bgp_id; /* network order */
  *(u32 *) (h + 34) = clib_host_to_net_u32 ((u32) t);
  *(u32 *) (h + 38) = clib_host_to_net_u32 ((u32) ((t - (u32) t) * 1e6));
  vec_add (m, h, 42);
  return m;
}

static void
bmp_send_one (bgp_tcpc_t *c, u8 *m)
{
  bmp_finish (m);
  bgp_tcpc_send (c, m, vec_len (m));
  c->bmp_msgs[m[5] & 7]++;
}

/* To every station that is up */
static void
bmp_send_all (u8 *m)
{
  bgp_tcpc_t *c;
  bmp_finish (m);
  pool_foreach (c, bgp_get_main ()->tcpcs)
    if (c->kind == BGP_TCPC_BMP && c->state == BGP_TCPC_UP)
      {
	bgp_tcpc_send (c, m, vec_len (m));
	c->bmp_msgs[m[5] & 7]++;
      }
}

static u8 *
bmp_peer_up_msg (bgp_session_t *s)
{
  u8 *m = bmp_begin (BMP_PEER_UP), a[20];

  m = bmp_peer_hdr (m, s, s->as4 ? 0 : BMP_PEER_FLAG_A);
  clib_memset (a, 0, sizeof (a));
  clib_memcpy (a, &s->local_addr, 16); /* local address, ports 0 */
  vec_add (m, a, 20);
  vec_append (m, s->bmp_open_tx);
  vec_append (m, s->bmp_open_rx);
  return m;
}

/* A session became Established */
void
bgp_bmp_peer_up (bgp_session_t *s)
{
  u8 *m;
  s->bmp_down_reason = 0;
  vec_reset_length (s->bmp_down_pdu);
  if (!bgp_bmp_any_up ())
    return;
  m = bmp_peer_up_msg (s);
  bmp_send_all (m);
  vec_free (m);
}

/* A session left Established */
void
bgp_bmp_peer_down (bgp_session_t *s)
{
  u8 *m, r;
  bgp_tcpc_t *c;

  /* Not in a dump any more: its next session is sent live from the start */
  pool_foreach (c, bgp_get_main ()->tcpcs)
    {
      u32 i = vec_search (c->bmp_dump, s->session_index);
      if (i != ~0)
	vec_del1 (c->bmp_dump, i);
    }
  if (!bgp_bmp_any_up ())
    return;
  m = bmp_begin (BMP_PEER_DOWN);
  m = bmp_peer_hdr (m, s, s->as4 ? 0 : BMP_PEER_FLAG_A);
  /* 1: we sent a NOTIFICATION; 3: the peer did; 4: closed, no data */
  r = s->bmp_down_reason ? s->bmp_down_reason : 4;
  vec_add1 (m, r);
  if (r == 1 || r == 3)
    vec_append (m, s->bmp_down_pdu);
  bmp_send_all (m);
  vec_free (m);
}

/* A NOTIFICATION sent (tx = 1) or received: the Peer Down reason */
void
bgp_bmp_notification (bgp_session_t *s, u8 *pdu, u32 len, u8 tx)
{
  if (s->bmp_down_reason)
    return; /* the first one tells why */
  s->bmp_down_reason = tx ? 1 : 3;
  vec_reset_length (s->bmp_down_pdu);
  vec_add (s->bmp_down_pdu, pdu, len);
}

/* An UPDATE received (pre-policy, as it came) */
void
bgp_bmp_route_monitor (bgp_session_t *s, u8 *pdu, u32 len)
{
  u8 *m;
  if (!bgp_bmp_any_up () || s->state != BGP_STATE_ESTABLISHED)
    return;
  m = bmp_begin (BMP_ROUTE_MON);
  m = bmp_peer_hdr (m, s, s->as4 ? 0 : BMP_PEER_FLAG_A);
  vec_add (m, pdu, len);
  bmp_send_all (m);
  vec_free (m);
}

/* An UPDATE of the post-policy dump, with 4-octet AS numbers: its header,
 * ORIGIN and AS_PATH */
static u8 *
bmp_update_begin (u8 origin, u32 *as_path, u8 confed_len)
{
  u8 *u = 0, h[BGP_HEADER_LEN + 4];
  u32 i, cl = clib_min (confed_len, vec_len (as_path));
  u32 nseq = vec_len (as_path) - cl;

  clib_memset (h, 0, sizeof (h));
  vec_add (u, h, sizeof (h));
  /* ORIGIN */
  {
    u8 a[4] = { BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_ORIGIN, 1, origin };
    vec_add (u, a, 4);
  }
  /* AS_PATH: confederation segment, then the sequence (each <= 255) */
  {
    u32 vlen = (cl ? 2 + 4 * clib_min (cl, 255) : 0) + (nseq ? 2 + 4 * clib_min (nseq, 255) : 0);
    u8 a[4] = { BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED, BGP_ATTR_AS_PATH, vlen >> 8,
		vlen & 0xff };
    vec_add (u, a, 4);
    if (cl)
      {
	u8 sh[2] = { 3, clib_min (cl, 255) };
	vec_add (u, sh, 2);
	for (i = 0; i < sh[1]; i++)
	  {
	    u32 as = clib_host_to_net_u32 (as_path[i]);
	    vec_add (u, (u8 *) &as, 4);
	  }
      }
    if (nseq)
      {
	u8 sh[2] = { 2, clib_min (nseq, 255) };
	vec_add (u, sh, 2);
	for (i = 0; i < sh[1]; i++)
	  {
	    u32 as = clib_host_to_net_u32 (as_path[cl + i]);
	    vec_add (u, (u8 *) &as, 4);
	  }
      }
  }
  return u;
}

static u8 *
bmp_put_u32_attr (u8 *u, u8 flags, u8 type, u32 v)
{
  u8 a[3] = { flags, type, 4 };
  v = clib_host_to_net_u32 (v);
  vec_add (u, a, 3);
  vec_add (u, (u8 *) &v, 4);
  return u;
}

static u8 *
bmp_put_path_id (u8 *u, u32 path_id)
{
  path_id = clib_host_to_net_u32 (path_id);
  vec_add (u, (u8 *) &path_id, 4);
  return u;
}

/* The path attributes end here; IPv4 NLRI may follow */
static void
bmp_update_attrs_end (u8 *u)
{
  *(u16 *) (u + BGP_HEADER_LEN + 2) = clib_host_to_net_u16 (vec_len (u) - BGP_HEADER_LEN - 4);
}

static u8 *
bmp_ipv4_update (bgp_session_t *s, bgp_rib_prefix_t *rp, bgp_rib_entry_t *e)
{
  u8 *u = bmp_update_begin (e->origin, e->as_path, e->confed_len);
  u8 nh6 = !ip6_address_is_zero (&e->next_hop6), bytes = (rp->prefix_len + 7) / 8;

  if (!nh6)
    u = bmp_put_u32_attr (u, BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_NEXT_HOP,
			  clib_net_to_host_u32 (e->next_hop.as_u32));
  if (e->med)
    u = bmp_put_u32_attr (u, BGP_ATTR_FLAG_OPTIONAL, BGP_ATTR_MED, e->med);
  if (e->from_ibgp || bgp_session_is_confed (s))
    u = bmp_put_u32_attr (u, BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_LOCAL_PREF, e->local_pref);
  vec_append (u, e->pass_attrs);
  if (nh6)
    {
      /* MP_REACH_NLRI with an IPv6 next hop (RFC 8950), the NLRI in it */
      u8 a[7] = { BGP_ATTR_FLAG_OPTIONAL,
		  BGP_ATTR_MP_REACH_NLRI,
		  4 + 16 + 1 + (s->addpath_rx_ipv4 ? 4 : 0) + 1 + bytes,
		  0,
		  BGP_AFI_IPV4,
		  BGP_SAFI_UNICAST,
		  16 };
      vec_add (u, a, 7);
      vec_add (u, (u8 *) &e->next_hop6, 16);
      vec_add1 (u, 0);
    }
  else
    bmp_update_attrs_end (u);
  if (s->addpath_rx_ipv4)
    u = bmp_put_path_id (u, e->path_id);
  vec_add1 (u, rp->prefix_len);
  vec_add (u, (u8 *) &rp->prefix, bytes);
  if (nh6)
    bmp_update_attrs_end (u);
  return u;
}

static u8 *
bmp_ipv6_update (bgp_session_t *s, bgp_rib6_path_t *p)
{
  u8 *u = bmp_update_begin (p->origin, p->as_path, p->confed_len);
  u8 bytes = (p->len + 7) / 8;
  u8 nhl = ip6_address_is_zero (&p->nh_ll) ? 16 : 32;
  u32 vlen = 4 + nhl + 1 + (s->addpath_rx_ipv6 ? 4 : 0) + 1 + bytes;

  if (p->med)
    u = bmp_put_u32_attr (u, BGP_ATTR_FLAG_OPTIONAL, BGP_ATTR_MED, p->med);
  if (p->from_ibgp || p->from_confed)
    u = bmp_put_u32_attr (u, BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_LOCAL_PREF, p->local_pref);
  vec_append (u, p->pass_attrs);
  {
    /* MP_REACH_NLRI: AFI, SAFI, next hop (RFC 2545), reserved, NLRI */
    u8 a[7] = { BGP_ATTR_FLAG_OPTIONAL, BGP_ATTR_MP_REACH_NLRI, vlen, 0,
		BGP_AFI_IPV6,		BGP_SAFI_UNICAST,	nhl };
    vec_add (u, a, 7);
  }
  vec_add (u, (u8 *) &p->nh, 16);
  if (nhl == 32)
    vec_add (u, (u8 *) &p->nh_ll, 16);
  vec_add1 (u, 0);
  if (s->addpath_rx_ipv6)
    u = bmp_put_path_id (u, p->path_id);
  vec_add1 (u, p->len);
  vec_add (u, (u8 *) &p->prefix, bytes);
  bmp_update_attrs_end (u);
  return u;
}

/* An EVPN route: the peer's own path attributes and NLRI */
static u8 *
bmp_evpn_update (bgp_session_t *s, bgp_evpn_rib_entry_t *e, bgp_evpn_attrs_t *a)
{
  u8 *u = 0, h[BGP_HEADER_LEN + 4];
  u32 mp;

  clib_memset (h, 0, sizeof (h));
  vec_add (u, h, sizeof (h));
  mp = vec_len (u) + a->mp_len_off;
  vec_add (u, a->data, vec_len (a->data) - 1);
  if (s->addpath_rx_evpn)
    u = bmp_put_path_id (u, e->key.path_id);
  vec_append (u, e->nlri);
  *(u16 *) (u + mp) = clib_host_to_net_u16 (vec_len (u) - mp - 2);
  bmp_update_attrs_end (u);
  return u;
}

/* Route Monitoring with this UPDATE, which is freed */
static void
bmp_send_update (bgp_tcpc_t *c, bgp_session_t *s, u8 flags, u8 *u)
{
  u8 *m = bmp_begin (BMP_ROUTE_MON);

  bgp_build_header (u, vec_len (u), BGP_MSG_UPDATE);
  m = bmp_peer_hdr (m, s, flags);
  vec_append (m, u);
  bmp_send_one (c, m);
  vec_free (m);
  vec_free (u);
}

/* End-of-RIB (RFC 4724 2), for a session that has the AFI/SAFI */
static void
bmp_send_eor (bgp_tcpc_t *c, bgp_session_t *s, u8 table)
{
  u8 *u = 0, h[BGP_HEADER_LEN + 4];

  if (!(table == BMP_DUMP_IPV4 ? s->mp_reach_ipv4_unicast :
	table == BMP_DUMP_IPV6 ? s->mp_reach_ipv6_unicast :
				 s->mp_evpn))
    return;
  clib_memset (h, 0, sizeof (h));
  vec_add (u, h, sizeof (h));
  if (table != BMP_DUMP_IPV4)
    {
      u16 afi = table == BMP_DUMP_IPV6 ? BGP_AFI_IPV6 : BGP_AFI_L2VPN;
      u8 a[6] = { BGP_ATTR_FLAG_OPTIONAL,
		  BGP_ATTR_MP_UNREACH_NLRI,
		  3,
		  afi >> 8,
		  afi & 0xff,
		  table == BMP_DUMP_IPV6 ? BGP_SAFI_UNICAST : BGP_SAFI_EVPN };
      vec_add (u, a, 6);
      bmp_update_attrs_end (u);
    }
  bmp_send_update (c, s,
		   table != BMP_DUMP_EVPN ? BMP_PEER_FLAG_L :
		   s->as4		  ? 0 :
					    BMP_PEER_FLAG_A,
		   u);
}

/* The session with this index, if it is in the dump */
static bgp_session_t *
bmp_dump_session (bgp_tcpc_t *c, u32 session_index)
{
  if (vec_search (c->bmp_dump, session_index) == ~0)
    return 0;
  return bgp_session_get (session_index, BGP_THREAD_INDEX);
}

/* What is at index i of the table the dump is at */
static void
bmp_dump_one (bgp_tcpc_t *c, u32 i)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;

  if (c->bmp_dump_table == BMP_DUMP_IPV4)
    {
      bgp_rib_prefix_t *rp;
      u32 *pi;
      if (pool_is_free_index (bm->rib_table.prefixes, i))
	return;
      rp = pool_elt_at_index (bm->rib_table.prefixes, i);
      vec_foreach (pi, rp->paths)
	{
	  bgp_rib_entry_t *e = pool_elt_at_index (bm->rib_table.entries, *pi);
	  if (e->source == BGP_RIB_SOURCE_PEER && (s = bmp_dump_session (c, e->peer_session_index)))
	    bmp_send_update (c, s, BMP_PEER_FLAG_L, bmp_ipv4_update (s, rp, e));
	}
    }
  else if (c->bmp_dump_table == BMP_DUMP_IPV6)
    {
      bgp_rib6_path_t *p;
      if (pool_is_free_index (bm->rib6_paths, i))
	return;
      p = pool_elt_at_index (bm->rib6_paths, i);
      if (!p->local && (s = bmp_dump_session (c, p->session_index)))
	bmp_send_update (c, s, BMP_PEER_FLAG_L, bmp_ipv6_update (s, p));
    }
  else
    {
      bgp_evpn_rib_t *rib = &bm->evpn_rib;
      bgp_evpn_rib_entry_t *e;
      u32 *si;
      if (pool_is_free_index (rib->entries, i))
	return;
      e = pool_elt_at_index (rib->entries, i);
      /* Stale: the peer sends it again, or it goes, which BMP is not told */
      if (!e->attrs || e->stale)
	return;
      vec_foreach (si, c->bmp_dump)
	if ((s = bgp_session_get (*si, BGP_THREAD_INDEX)) &&
	    bgp_addr_eq (&s->remote_addr, &e->key.peer))
	  {
	    bgp_evpn_attrs_t *a = pool_elt_at_index (rib->attrs, e->attrs - 1);
	    bmp_send_update (c, s, vec_end (a->data)[-1] ? 0 : BMP_PEER_FLAG_A,
			     bmp_evpn_update (s, e, a));
	    break;
	  }
    }
}

/* Go on with the table dump until enough is queued. A route that changes
 * meanwhile is sent live, so it does not matter which side of the position
 * its pool index is on. */
void
bgp_bmp_tx (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();

  while (c->state == BGP_TCPC_UP && vec_len (c->bmp_dump) && vec_len (c->tx) < BMP_DUMP_BACKLOG)
    {
      u32 *si, n = c->bmp_dump_table == BMP_DUMP_IPV4 ? pool_len (bm->rib_table.prefixes) :
		   c->bmp_dump_table == BMP_DUMP_IPV6 ? pool_len (bm->rib6_paths) :
							pool_len (bm->evpn_rib.entries);
      if (c->bmp_dump_next < n)
	{
	  bmp_dump_one (c, c->bmp_dump_next++);
	  continue;
	}
      /* A copy: a station that is reset loses its bmp_dump */
      u32 *sessions = vec_dup (c->bmp_dump);
      vec_foreach (si, sessions)
	{
	  bgp_session_t *s = bgp_session_get (*si, BGP_THREAD_INDEX);
	  if (s)
	    bmp_send_eor (c, s, c->bmp_dump_table);
	}
      vec_free (sessions);
      c->bmp_dump_next = 0;
      if (++c->bmp_dump_table == BMP_DUMP_N)
	vec_free (c->bmp_dump);
    }
}

/* A Statistics Report (RFC 7854 4.8). Only what we count as the RFC means it:
 * no Stat Type for the drops by our limits, for example. */
static u8 *
bmp_stats_msg (bgp_session_t *s, bgp_peer_counters_t *n)
{
  struct
  {
    u8 on;
    u16 afi;
    u8 safi;
    u32 routes;
  } fam[] = {
    { s->mp_reach_ipv4_unicast, BGP_AFI_IPV4, BGP_SAFI_UNICAST, n->ipv4_routes },
    { s->mp_reach_ipv6_unicast, BGP_AFI_IPV6, BGP_SAFI_UNICAST, n->ipv6_routes },
    { s->mp_evpn, BGP_AFI_L2VPN, BGP_SAFI_EVPN, n->evpn_routes },
  };
  u8 *m = bmp_peer_hdr (bmp_begin (BMP_STATS), s, 0), t[15];
  u32 count = 1;
  u64 total = 0;

  for (int i = 0; i < ARRAY_LEN (fam); i++)
    if (fam[i].on)
      {
	total += fam[i].routes;
	count++;
      }
  count = clib_host_to_net_u32 (count);
  vec_add (m, (u8 *) &count, 4);
  /* Type, length, 64-bit gauge */
  total = clib_host_to_net_u64 (total);
  t[0] = 0, t[1] = 7, t[2] = 0, t[3] = 8;
  clib_memcpy (t + 4, &total, 8);
  vec_add (m, t, 12);
  for (int i = 0; i < ARRAY_LEN (fam); i++)
    if (fam[i].on)
      {
	/* Type, length, AFI, SAFI, gauge */
	u64 v = clib_host_to_net_u64 (fam[i].routes);
	t[1] = 9, t[3] = 11, t[4] = 0, t[5] = fam[i].afi, t[6] = fam[i].safi;
	clib_memcpy (t + 7, &v, 8);
	vec_add (m, t, 15);
      }
  return m;
}

/* bgp-process, every second */
void
bgp_bmp_tick (bgp_tcpc_t *c, f64 now)
{
  bgp_session_t *s;

  if (c->state != BGP_TCPC_UP || vec_len (c->bmp_dump) || now < c->bmp_stats_at)
    return;
  c->bmp_stats_at = now + BMP_STATS_INTERVAL;
  bgp_foreach_session (s)
  {
    bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
    u8 *m;

    if (s->state != BGP_STATE_ESTABLISHED || !peer || c->state != BGP_TCPC_UP)
      continue;
    m = bmp_stats_msg (s, &peer->counters);
    bmp_send_one (c, m);
    vec_free (m);
  }
}

/* The station is up: Initiation, every Established peer, their routes */
void
bgp_bmp_up (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;
  u8 *m = bmp_begin (BMP_INITIATION), *v;

  vlib_log_notice (bm->log_class, "BMP station %U port %u up", format_bgp_addr, &c->addr, c->port);
  /* sysDescr (1), sysName (2) */
  v = format (0, "VPP %s BGP plugin, AS %u", VPP_BUILD_VER, bm->local_as);
  {
    u16 h[2] = { clib_host_to_net_u16 (1), clib_host_to_net_u16 (vec_len (v)) };
    vec_add (m, (u8 *) h, 4);
    vec_append (m, v);
  }
  vec_free (v);
  v = format (0, "%U", format_ip4_address, &bm->router_id);
  {
    u16 h[2] = { clib_host_to_net_u16 (2), clib_host_to_net_u16 (vec_len (v)) };
    vec_add (m, (u8 *) h, 4);
    vec_append (m, v);
  }
  vec_free (v);
  bmp_send_one (c, m);
  vec_free (m);

  vec_reset_length (c->bmp_dump);
  c->bmp_dump_table = 0;
  c->bmp_dump_next = 0;
  c->bmp_stats_at = 0;
  bgp_foreach_session (s)
  {
    if (s->state != BGP_STATE_ESTABLISHED || c->state != BGP_TCPC_UP)
      continue;
    m = bmp_peer_up_msg (s);
    bmp_send_one (c, m);
    vec_free (m);
    if (c->state == BGP_TCPC_UP)
      vec_add1 (c->bmp_dump, s->session_index);
  }
  bgp_bmp_tx (c);
}

void
bgp_bmp_down (bgp_tcpc_t *c)
{
  vec_free (c->bmp_dump);
  vlib_log_notice (bgp_get_main ()->log_class, "BMP station %U port %u down", format_bgp_addr,
		   &c->addr, c->port);
}

void
bgp_bmp_rx (bgp_tcpc_t *c)
{
  vec_reset_length (c->rx); /* nothing is expected from a station */
}

/* Termination: reason 0, administratively closed */
static void
bmp_send_termination (bgp_tcpc_t *c)
{
  u8 *m = bmp_begin (BMP_TERMINATION);
  u16 t[3] = { clib_host_to_net_u16 (1), clib_host_to_net_u16 (2), 0 };

  vec_add (m, (u8 *) t, 6);
  bmp_send_one (c, m);
  vec_free (m);
}

/* retry 0: 30 s */
clib_error_t *
bgp_ctl_bmp_station (u8 is_add, ip46_address_t *addr, u16 port, u32 retry)
{
  clib_error_t *err;
  bgp_tcpc_t *c;

  if (is_add && (err = bgp_tcpc_check (addr)))
    return err;
  if (is_add && !port)
    return clib_error_return (0, "port required");
  if (!retry)
    retry = 30;
  bgp_main_thread_lock ();
  c = bgp_tcpc_find (BGP_TCPC_BMP, addr, 0);
  if (!is_add)
    {
      if (c)
	{
	  if (c->state == BGP_TCPC_UP)
	    bmp_send_termination (c);
	  bgp_tcpc_del (c);
	}
      bgp_main_thread_unlock ();
      return c ? 0 : clib_error_return (0, "no such station");
    }
  if (!c)
    c = bgp_tcpc_add (BGP_TCPC_BMP, addr, port, retry);
  c->retry = retry;
  if (c->port != port)
    {
      if (c->state == BGP_TCPC_UP)
	bmp_send_termination (c);
      bgp_tcpc_reconnect (c, port);
    }
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_bmp_command, "bgp bmp station",
	 "bgp bmp station <addr> port <n> [retry <s>] | <addr> del  "
	 "(RFC 7854)")
{
  ip46_address_t addr;
  u32 port = 0, retry = 0, v;
  u8 del = 0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "station address required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "port %u", &v) && v && v < 65536)
	port = v;
      else if (unformat (input, "retry %u", &v) && v)
	retry = v;
      else if (unformat (input, "del"))
	del = 1;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_bmp_station (!del, &addr, port, retry);
}

BGP_CLI (bgp_show_bmp_command, "show bgp bmp", "show bgp bmp")
{
  bgp_tcpc_t *c;
  u32 n = 0;

  vlib_cli_output (vm, "BMP Stations");
  pool_foreach (c, bgp_get_main ()->tcpcs)
    {
      if (c->kind != BGP_TCPC_BMP)
	continue;
      n++;
      vlib_cli_output (vm, "  station %U", format_bgp_tcpc, c);
      vlib_cli_output (vm,
		       "    sent: %u route monitoring, %u statistics, %u peer "
		       "down, %u peer up, %u initiation, %u termination",
		       c->bmp_msgs[0], c->bmp_msgs[1], c->bmp_msgs[2], c->bmp_msgs[3],
		       c->bmp_msgs[4], c->bmp_msgs[5]);
    }
  if (!n)
    vlib_cli_output (vm, "  None configured");
  return 0;
}
