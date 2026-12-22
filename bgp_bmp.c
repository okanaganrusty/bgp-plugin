/*
 * bgp_bmp.c - BGP Monitoring Protocol (RFC 7854), version 3
 *
 *   bgp bmp station <addr> port <n> [retry <s>] | <addr> del
 *   show bgp bmp
 *
 * To each station that is up:
 *   Initiation (sysDescr, sysName);
 *   Peer Up for every Established session, then its paths from the RIB as
 *     post-policy Route Monitoring (L flag), then an End-of-RIB;
 *   from then on: Peer Up / Peer Down as sessions change, and each UPDATE
 *     received as pre-policy Route Monitoring (the UPDATE as it came, A flag
 *     when the session uses 2-octet AS numbers);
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
  *(u32 *) (h + 30) = clib_host_to_net_u32 (s->remote_bgp_id);
  *(u32 *) (h + 34) = clib_host_to_net_u32 ((u32) t);
  *(u32 *) (h + 38) =
    clib_host_to_net_u32 ((u32) ((t - (u32) t) * 1e6));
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

/* One RIB path as an UPDATE with 4-octet AS numbers (post-policy dump) */
static u8 *
bmp_rib_update (bgp_session_t *s, bgp_rib_prefix_t *rp, bgp_rib_entry_t *e)
{
  u8 *u = 0, h[BGP_HEADER_LEN + 4];
  u32 i, cl = clib_min (e->confed_len, vec_len (e->as_path));
  u32 nseq = vec_len (e->as_path) - cl, alen;
  u8 bytes = (rp->prefix_len + 7) / 8;

  clib_memset (h, 0, sizeof (h));
  vec_add (u, h, sizeof (h));
  /* ORIGIN */
  {
    u8 a[4] = { BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_ORIGIN, 1, e->origin };
    vec_add (u, a, 4);
  }
  /* AS_PATH: confederation segment, then the sequence (each <= 255) */
  {
    u32 vlen = (cl ? 2 + 4 * clib_min (cl, 255) : 0) +
	       (nseq ? 2 + 4 * clib_min (nseq, 255) : 0);
    u8 a[4] = { BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED,
		BGP_ATTR_AS_PATH, vlen >> 8, vlen & 0xff };
    vec_add (u, a, 4);
    if (cl)
      {
	u8 sh[2] = { 3, clib_min (cl, 255) };
	vec_add (u, sh, 2);
	for (i = 0; i < sh[1]; i++)
	  {
	    u32 as = clib_host_to_net_u32 (e->as_path[i]);
	    vec_add (u, (u8 *) &as, 4);
	  }
      }
    if (nseq)
      {
	u8 sh[2] = { 2, clib_min (nseq, 255) };
	vec_add (u, sh, 2);
	for (i = 0; i < sh[1]; i++)
	  {
	    u32 as = clib_host_to_net_u32 (e->as_path[cl + i]);
	    vec_add (u, (u8 *) &as, 4);
	  }
      }
  }
  /* NEXT_HOP */
  {
    u8 a[3] = { BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_NEXT_HOP, 4 };
    vec_add (u, a, 3);
    vec_add (u, (u8 *) &e->next_hop, 4);
  }
  if (e->med)
    {
      u8 a[3] = { BGP_ATTR_FLAG_OPTIONAL, BGP_ATTR_MED, 4 };
      u32 v = clib_host_to_net_u32 (e->med);
      vec_add (u, a, 3);
      vec_add (u, (u8 *) &v, 4);
    }
  if (e->from_ibgp || bgp_session_is_confed (s))
    {
      u8 a[3] = { BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_LOCAL_PREF, 4 };
      u32 v = clib_host_to_net_u32 (e->local_pref);
      vec_add (u, a, 3);
      vec_add (u, (u8 *) &v, 4);
    }
  vec_append (u, e->pass_attrs);
  alen = vec_len (u) - BGP_HEADER_LEN - 4;
  *(u16 *) (u + BGP_HEADER_LEN + 2) = clib_host_to_net_u16 (alen);
  if (s->addpath_rx_ipv4)
    {
      u32 id = clib_host_to_net_u32 (e->path_id);
      vec_add (u, (u8 *) &id, 4);
    }
  vec_add1 (u, rp->prefix_len);
  vec_add (u, (u8 *) &rp->prefix, bytes);
  bgp_build_header (u, vec_len (u), BGP_MSG_UPDATE);
  return u;
}

/* The station is up: Initiation, then every Established peer with its
 * paths */
void
bgp_bmp_up (bgp_tcpc_t *c)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s;
  u8 *m = bmp_begin (BMP_INITIATION), *v;

  vlib_log_notice (bm->log_class, "BMP station %U:%u up",
		   format_ip4_address, &c->addr, c->port);
  /* sysDescr (1), sysName (2) */
  v = format (0, "VPP %s BGP plugin, AS %u", VPP_BUILD_VER, bm->local_as);
  {
    u16 h[2] = { clib_host_to_net_u16 (1),
		 clib_host_to_net_u16 (vec_len (v)) };
    vec_add (m, (u8 *) h, 4);
    vec_append (m, v);
  }
  vec_free (v);
  v = format (0, "%U", format_ip4_address, &bm->router_id);
  {
    u16 h[2] = { clib_host_to_net_u16 (2),
		 clib_host_to_net_u16 (vec_len (v)) };
    vec_add (m, (u8 *) h, 4);
    vec_append (m, v);
  }
  vec_free (v);
  bmp_send_one (c, m);
  vec_free (m);

  bgp_foreach_session (s)
    {
      bgp_rib_prefix_t *rp;
      if (s->state != BGP_STATE_ESTABLISHED || c->state != BGP_TCPC_UP)
	continue;
      m = bmp_peer_up_msg (s);
      bmp_send_one (c, m);
      vec_free (m);
      pool_foreach (rp, bm->rib_table.prefixes)
	{
	  u32 *pi;
	  vec_foreach (pi, rp->paths)
	    {
	      bgp_rib_entry_t *e =
		pool_elt_at_index (bm->rib_table.entries, *pi);
	      u8 *u;
	      if (e->source != BGP_RIB_SOURCE_PEER ||
		  e->peer_session_index != s->session_index)
		continue;
	      u = bmp_rib_update (s, rp, e);
	      m = bmp_begin (BMP_ROUTE_MON);
	      m = bmp_peer_hdr (m, s, BMP_PEER_FLAG_L);
	      vec_append (m, u);
	      bmp_send_one (c, m);
	      vec_free (m);
	      vec_free (u);
	    }
	}
      /* End-of-RIB: an empty UPDATE */
      {
	u8 eor[BGP_HEADER_LEN + 4];
	clib_memset (eor, 0, sizeof (eor));
	bgp_build_header (eor, sizeof (eor), BGP_MSG_UPDATE);
	m = bmp_begin (BMP_ROUTE_MON);
	m = bmp_peer_hdr (m, s, BMP_PEER_FLAG_L);
	vec_add (m, eor, sizeof (eor));
	bmp_send_one (c, m);
	vec_free (m);
      }
    }
}

void
bgp_bmp_down (bgp_tcpc_t *c)
{
  vlib_log_notice (bgp_get_main ()->log_class, "BMP station %U:%u down",
		   format_ip4_address, &c->addr, c->port);
}

void
bgp_bmp_rx (bgp_tcpc_t *c)
{
  vec_reset_length (c->rx); /* nothing is expected from a station */
}

/* retry 0: 30 s */
clib_error_t *
bgp_ctl_bmp_station (u8 is_add, ip4_address_t *addr, u16 port, u32 retry)
{
  bgp_tcpc_t *c;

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
	    {
	      /* Termination: reason 0, administratively closed */
	      u8 *m = bmp_begin (BMP_TERMINATION);
	      u16 t[3] = { clib_host_to_net_u16 (1), clib_host_to_net_u16 (2),
			   0 };
	      vec_add (m, (u8 *) t, 6);
	      bmp_send_one (c, m);
	      vec_free (m);
	    }
	  bgp_tcpc_del (c);
	}
      bgp_main_thread_unlock ();
      return c ? 0 : clib_error_return (0, "no such station");
    }
  if (!c)
    c = bgp_tcpc_add (BGP_TCPC_BMP, addr, port, retry);
  c->port = port;
  c->retry = retry;
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_bmp_command, "bgp bmp station",
	 "bgp bmp station <addr> port <n> [retry <s>] | <addr> del  "
	 "(RFC 7854)")
{
  ip4_address_t addr;
  u32 port = 0, retry = 0, v;
  u8 del = 0;

  if (!unformat (input, "%U", unformat_ip4_address, &addr))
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
		       "    sent: %u route monitoring, %u peer down, %u peer "
		       "up, %u initiation, %u termination",
		       c->bmp_msgs[0], c->bmp_msgs[2], c->bmp_msgs[3],
		       c->bmp_msgs[4], c->bmp_msgs[5]);
    }
  if (!n)
    vlib_cli_output (vm, "  None configured");
  return 0;
}
