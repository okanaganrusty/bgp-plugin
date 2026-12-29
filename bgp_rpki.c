/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_rpki.c - RPKI origin validation of IPv4 and IPv6 routes (RFC 6811) with VRPs
 * from RPKI-RTR caches (RFC 8210, version 1; version 0, RFC 6810, when the
 * cache does not support 1) and static ROAs
 *
 *   bgp rpki cache <addr> [port <n>] [refresh <s>] [retry <s>] [expire <s>]
 *                         | <addr> del
 *   bgp rpki roa <prefix>/<len> max-length <n> origin-as <asn> [del]
 *                (an IPv4 or IPv6 prefix)
 *   bgp rpki reject-invalid on|off   invalid paths are not used
 *   show bgp rpki [vrps]
 *   show bgp rpki validate <prefix>/<len> origin-as <asn>
 *   route-policy ... match rpki valid|invalid|not-found
 *
 * The state of every path is set when it is added and again whenever the
 * VRP set changes (End of Data, static ROA change, expiry), for IPv4
 * (bgp_rib.c) and IPv6 (bgp_rib6.c) paths. Router Keys and ASPA PDUs are
 * ignored.
 *
 * BGP thread only.
 */

#include <bgp_evpn/bgp.h>

#define RTR_SERIAL_NOTIFY 0
#define RTR_SERIAL_QUERY  1
#define RTR_RESET_QUERY	  2
#define RTR_CACHE_RESP	  3
#define RTR_IPV4_PREFIX	  4
#define RTR_IPV6_PREFIX	  6
#define RTR_END_OF_DATA	  7
#define RTR_CACHE_RESET	  8
#define RTR_ROUTER_KEY	  9
#define RTR_ERROR	  10

#define RTR_ERR_NO_DATA	    2
#define RTR_ERR_BAD_VERSION 4

/* --- the VRP table ------------------------------------------------------ */

static inline u64
bgp_vrp_key (u32 prefix_net, u8 len)
{
  return ((u64) clib_net_to_host_u32 (prefix_net) << 8) | len;
}

/* The key of the IPv6 VRP index (mhash: zeroed) */
typedef struct
{
  ip6_address_t prefix;
  u8 len;
  u8 pad[3];
} bgp_vrp6_idx_t;

static void
bgp_vrp_insert (bgp_vrp_key_t *k)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vrp_t v = { .asn = k->asn, .maxlen = k->maxlen }, **l;
  bgp_vrp6_idx_t ik;
  u64 key = 0;
  uword *p;

  if (k->is_ip6)
    {
      clib_memset (&ik, 0, sizeof (ik));
      ik.prefix = k->prefix6;
      ik.len = k->len;
      p = mhash_get (&bm->vrp6_index, &ik);
    }
  else
    {
      key = bgp_vrp_key (k->prefix.as_u32, k->len);
      p = hash_get (bm->vrp_index, key);
    }
  if (!p)
    {
      vec_add2 (bm->vrp_lists, l, 1);
      *l = 0;
      if (k->is_ip6)
	mhash_set (&bm->vrp6_index, &ik, l - bm->vrp_lists, 0);
      else
	hash_set (bm->vrp_index, key, l - bm->vrp_lists);
    }
  else
    l = vec_elt_at_index (bm->vrp_lists, p[0]);
  vec_add1 (*l, v);
  bm->n_vrps++;
}

/* The VRP table again from the static ROAs and every cache's set; then
 * every path is validated again. */
void
bgp_rpki_rebuild (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vrp_t **l;
  bgp_vrp_key_t *k;
  bgp_tcpc_t *c;

  vec_foreach (l, bm->vrp_lists)
    vec_free (*l);
  vec_reset_length (bm->vrp_lists);
  hash_free (bm->vrp_index);
  bm->vrp_index = hash_create (0, sizeof (uword));
  if (bm->vrp6_ready)
    bgp_mhash_free (&bm->vrp6_index);
  mhash_init (&bm->vrp6_index, sizeof (uword), sizeof (bgp_vrp6_idx_t));
  bm->vrp6_ready = 1;
  bm->n_vrps = 0;

  vec_foreach (k, bm->rpki_static)
    bgp_vrp_insert (k);
  pool_foreach (c, bm->tcpcs)
    {
      bgp_vrp_key_t *key;
      uword *v;
      if (c->kind != BGP_TCPC_RTR || !c->rtr_have_data)
	continue;
      mhash_foreach (key, v, &c->rtr_vrps, ({
		       (void) v;
		       bgp_vrp_insert (key);
		     }));
    }
  bgp_rib_rpki_revalidate ();
}

/* RFC 6811 2: VALID if a VRP covers the prefix, allows its length and has
 * its origin AS; INVALID if one covers it but none matches; else NOT_FOUND.
 * origin 0 (none) is never VALID. */
u8
bgp_rpki_validate (ip4_address_t *p, u8 len, u32 origin)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 host = clib_net_to_host_u32 (p->as_u32);
  u8 covered = 0;
  bgp_vrp_t *v;
  uword *e;

  if (!bm->n_vrps)
    return BGP_RPKI_NOT_FOUND;
  for (int l = 0; l <= len; l++)
    {
      u32 m = l ? host & (~0u << (32 - l)) : 0;
      if (!(e = hash_get (bm->vrp_index, ((u64) m << 8) | l)))
	continue;
      vec_foreach (v, bm->vrp_lists[e[0]])
	{
	  covered = 1;
	  if (len <= v->maxlen && origin && v->asn == origin)
	    return BGP_RPKI_VALID;
	}
    }
  return covered ? BGP_RPKI_INVALID : BGP_RPKI_NOT_FOUND;
}

/* The same for an IPv6 prefix */
u8
bgp_rpki_validate6 (ip6_address_t *p, u8 len, u32 origin)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vrp6_idx_t ik;
  ip6_address_t m;
  u8 covered = 0;
  bgp_vrp_t *v;
  uword *e;

  if (!bm->n_vrps || !bm->vrp6_ready)
    return BGP_RPKI_NOT_FOUND;
  for (int l = 0; l <= len && l <= 128; l++)
    {
      clib_memset (&ik, 0, sizeof (ik));
      ip6_address_mask_from_width (&m, l);
      ik.prefix = *p;
      ip6_address_mask (&ik.prefix, &m);
      ik.len = l;
      if (!(e = mhash_get (&bm->vrp6_index, &ik)))
	continue;
      vec_foreach (v, bm->vrp_lists[e[0]])
	{
	  covered = 1;
	  if (len <= v->maxlen && origin && v->asn == origin)
	    return BGP_RPKI_VALID;
	}
    }
  return covered ? BGP_RPKI_INVALID : BGP_RPKI_NOT_FOUND;
}

/* A VRP as <prefix>/<len>-<max-length> AS <asn> */
u8 *
format_bgp_vrp (u8 *s, va_list *args)
{
  bgp_vrp_key_t *k = va_arg (*args, bgp_vrp_key_t *);

  if (k->is_ip6)
    s = format (s, "%U", format_ip6_address, &k->prefix6);
  else
    s = format (s, "%U", format_ip4_address, &k->prefix);
  return format (s, "/%u-%u AS %u", k->len, k->maxlen, k->asn);
}

/* The origin AS of a path (RFC 6811 2): the last AS of its AS_PATH, or
 * ours for a path with none (from our AS or confederation). 0, NONE, for a
 * path with an AS_SET: it may come from any of those */
u32
bgp_rpki_origin (u32 *as_path, u32 confed_len, u8 as_set)
{
  if (as_set)
    return 0;
  return vec_len (as_path) > confed_len ? vec_elt (as_path, vec_len (as_path) - 1) :
					  bgp_get_main ()->local_as;
}

u8 *
format_bgp_rpki_state (u8 *s, va_list *args)
{
  int st = va_arg (*args, int);
  return format (s, "%s",
		 st == BGP_RPKI_VALID	? "valid" :
		 st == BGP_RPKI_INVALID ? "invalid" :
					  "not-found");
}

/* --- RTR client ---------------------------------------------------------- */

static void rtr_full_abort (bgp_tcpc_t *c);

static void
rtr_send_query (bgp_tcpc_t *c)
{
  u8 m[12];
  m[0] = c->rtr_version;
  if (c->rtr_have_data && !c->rtr_need_full)
    {
      m[1] = RTR_SERIAL_QUERY;
      *(u16 *) (m + 2) = clib_host_to_net_u16 (c->rtr_session_id);
      *(u32 *) (m + 4) = clib_host_to_net_u32 (12);
      *(u32 *) (m + 8) = clib_host_to_net_u32 (c->rtr_serial);
      bgp_tcpc_send (c, m, 12);
      c->rtr_serial_queries++;
    }
  else
    {
      m[1] = RTR_RESET_QUERY;
      *(u16 *) (m + 2) = 0;
      *(u32 *) (m + 4) = clib_host_to_net_u32 (8);
      bgp_tcpc_send (c, m, 8);
      c->rtr_reset_queries++;
    }
  c->rtr_query_at = vlib_time_now (vlib_get_main ());
  c->rtr_next_query = 0;
  c->rtr_waiting = 1;
}

static void
rtr_error (bgp_tcpc_t *c, u16 code, char *text)
{
  u32 tl = clib_min (strlen (text), 64), len = 16 + tl;
  u8 m[16 + 64];
  m[0] = c->rtr_version;
  m[1] = RTR_ERROR;
  *(u16 *) (m + 2) = clib_host_to_net_u16 (code);
  *(u32 *) (m + 4) = clib_host_to_net_u32 (len);
  *(u32 *) (m + 8) = 0; /* no PDU */
  *(u32 *) (m + 12) = clib_host_to_net_u32 (tl);
  clib_memcpy (m + 16, text, tl);
  bgp_tcpc_send (c, m, len);
}

void
bgp_rpki_up (bgp_tcpc_t *c)
{
  vlib_log_notice (bgp_get_main ()->log_class, "RPKI cache %U port %u up (RTR v%u)",
		   format_bgp_addr, &c->addr, c->port, c->rtr_version);
  rtr_full_abort (c);
  c->rtr_in_response = 0;
  c->rtr_waiting = 0;
  rtr_send_query (c);
}

void
bgp_rpki_down (bgp_tcpc_t *c)
{
  vlib_log_notice (bgp_get_main ()->log_class, "RPKI cache %U port %u down", format_bgp_addr,
		   &c->addr, c->port);
  rtr_full_abort (c);
  /* Its VRPs stay until expire */
}

/* What a prefix PDU changes */
static mhash_t *
rtr_set (bgp_tcpc_t *c)
{
  return c->rtr_full ? &c->rtr_new : &c->rtr_vrps;
}

/* A full set that is not complete: the one before it stays */
static void
rtr_full_abort (bgp_tcpc_t *c)
{
  if (c->rtr_full)
    bgp_mhash_free (&c->rtr_new);
  c->rtr_full = 0;
}

void
bgp_rpki_free (bgp_tcpc_t *c)
{
  rtr_full_abort (c);
  bgp_mhash_free (&c->rtr_vrps);
}

static void
rtr_vrp (bgp_tcpc_t *c, u8 *pdu)
{
  bgp_vrp_key_t k;
  u8 flags = pdu[8];

  clib_memset (&k, 0, sizeof (k));
  k.len = pdu[9];
  k.maxlen = pdu[10];
  clib_memcpy (&k.prefix, pdu + 12, 4);
  k.asn = clib_net_to_host_u32 (*(u32 *) (pdu + 16));
  if (k.len > 32 || k.maxlen > 32 || k.maxlen < k.len)
    return;
  ip4_address_normalize (&k.prefix, k.len);
  if (flags & 1)
    mhash_set (rtr_set (c), &k, 1, 0);
  else
    mhash_unset (rtr_set (c), &k, 0);
}

/* IPv6 Prefix PDU (RFC 8210 5.7): flags, length, max length, zero, prefix
 * (16), AS */
static void
rtr_vrp6 (bgp_tcpc_t *c, u8 *pdu)
{
  bgp_vrp_key_t k;
  ip6_address_t m;
  u8 flags = pdu[8];

  clib_memset (&k, 0, sizeof (k));
  k.is_ip6 = 1;
  k.len = pdu[9];
  k.maxlen = pdu[10];
  clib_memcpy (&k.prefix6, pdu + 12, 16);
  k.asn = clib_net_to_host_u32 (*(u32 *) (pdu + 28));
  if (k.len > 128 || k.maxlen > 128 || k.maxlen < k.len)
    return;
  ip6_address_mask_from_width (&m, k.len);
  ip6_address_mask (&k.prefix6, &m);
  if (flags & 1)
    mhash_set (rtr_set (c), &k, 1, 0);
  else
    mhash_unset (rtr_set (c), &k, 0);
}

/* One PDU. 0: go on, -1: the connection was dropped */
static int
rtr_pdu (bgp_tcpc_t *c, u8 *pdu, u32 len)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 ver = pdu[0], type = pdu[1];
  u16 sid = clib_net_to_host_u16 (*(u16 *) (pdu + 2));

  if (type == RTR_ERROR)
    {
      u16 code = sid;
      u32 el = len >= 12 ? clib_net_to_host_u32 (*(u32 *) (pdu + 8)) : 0;
      u32 tl = 0;
      /* Both lengths come from the cache: el + 16 may wrap, len - 16 not */
      if (len >= 16 && el <= len - 16)
	tl = clib_net_to_host_u32 (*(u32 *) (pdu + 12 + el));
      vec_free (c->last_error);
      c->last_error = format (0, "RTR error %u", code);
      if (tl && tl <= len - 16 - el)
	c->last_error = format (c->last_error, ": %.*s", clib_min (tl, 200), pdu + 16 + el);
      if (code == RTR_ERR_BAD_VERSION && c->rtr_version > 0)
	{
	  c->rtr_version = 0; /* RFC 8210 7: try version 0 */
	  bgp_tcpc_drop (c, 0);
	  c->retry_at = 0;
	  return -1;
	}
      if (code == RTR_ERR_NO_DATA)
	{
	  /* No data yet: ask again after retry */
	  c->rtr_waiting = 0;
	  c->rtr_next_query = vlib_time_now (vlib_get_main ()) + c->rtr_retry_int;
	  return 0;
	}
      bgp_tcpc_drop (c, 0);
      return -1;
    }
  if (ver != c->rtr_version)
    {
      /* RFC 8210 7: the version is fixed by the first PDU */
      if (!c->rtr_ver_seen && ver < c->rtr_version)
	{
	  c->rtr_version = ver;
	}
      else
	{
	  rtr_error (c, RTR_ERR_BAD_VERSION, "unexpected version");
	  bgp_tcpc_drop (c, "RTR version mismatch");
	  return -1;
	}
    }
  c->rtr_ver_seen = 1;

  switch (type)
    {
    case RTR_SERIAL_NOTIFY:
      c->rtr_notifies++;
      if (!c->rtr_in_response)
	rtr_send_query (c);
      break;
    case RTR_CACHE_RESP:
      c->rtr_in_response = 1;
      c->rtr_waiting = 0;
      rtr_full_abort (c);
      if (!c->rtr_have_data || c->rtr_need_full || sid != c->rtr_session_id)
	{
	  /* A full set follows (answer to a Reset Query). What we have is
	   * used until it is complete. */
	  mhash_init (&c->rtr_new, sizeof (uword), sizeof (bgp_vrp_key_t));
	  c->rtr_full = 1;
	  c->rtr_need_full = 1; /* also if it is cut off */
	  c->rtr_session_id = sid;
	}
      break;
    case RTR_IPV4_PREFIX:
      if (len >= 20 && c->rtr_in_response)
	rtr_vrp (c, pdu);
      break;
    case RTR_IPV6_PREFIX:
      if (len >= 32 && c->rtr_in_response)
	{
	  c->rtr_v6_seen++;
	  rtr_vrp6 (c, pdu);
	}
      break;
    case RTR_END_OF_DATA:
      if (len < 12)
	break;
      c->rtr_serial = clib_net_to_host_u32 (*(u32 *) (pdu + 8));
      if (ver >= 1 && len >= 24)
	{
	  c->rtr_refresh = clib_net_to_host_u32 (*(u32 *) (pdu + 12));
	  c->rtr_retry_int = clib_net_to_host_u32 (*(u32 *) (pdu + 16));
	  c->rtr_expire = clib_net_to_host_u32 (*(u32 *) (pdu + 20));
	  /* RFC 8210 6: limits */
	  c->rtr_refresh = clib_max (1, clib_min (c->rtr_refresh, 86400));
	  c->rtr_retry_int = clib_max (1, clib_min (c->rtr_retry_int, 7200));
	  c->rtr_expire = clib_max (600, clib_min (c->rtr_expire, 172800));
	}
      if (c->rtr_full)
	{
	  bgp_mhash_free (&c->rtr_vrps);
	  c->rtr_vrps = c->rtr_new;
	  clib_memset (&c->rtr_new, 0, sizeof (c->rtr_new));
	  c->rtr_full = c->rtr_need_full = 0;
	}
      c->rtr_in_response = 0;
      c->rtr_have_data = 1;
      c->rtr_eods++;
      c->rtr_eod_at = vlib_time_now (vlib_get_main ());
      /* Before the data expires, whatever the cache says (RFC 8210 6: expire
       * must be longer than refresh) */
      c->rtr_next_query =
	c->rtr_eod_at + clib_min (c->rtr_refresh, clib_max (c->rtr_expire / 2, 1));
      bgp_rpki_rebuild ();
      vlib_log_info (bm->log_class, "RPKI cache %U: serial %u, %lu VRPs (all caches: %u)",
		     format_bgp_addr, &c->addr, c->rtr_serial, mhash_elts (&c->rtr_vrps),
		     bm->n_vrps);
      break;
    case RTR_CACHE_RESET:
      /* Our data stays, and ages, until the full set is here: the cache may
       * have none yet, just started */
      c->rtr_need_full = 1;
      rtr_send_query (c);
      break;
    default: /* Router Key, ASPA, ...: ignored */
      break;
    }
  return 0;
}

void
bgp_rpki_rx (bgp_tcpc_t *c)
{
  u32 off = 0;

  while (vec_len (c->rx) - off >= 8)
    {
      u8 *pdu = c->rx + off;
      u32 len = clib_net_to_host_u32 (*(u32 *) (pdu + 4));
      if (len < 8 || len > 65536)
	{
	  rtr_error (c, 0, "bad PDU length");
	  bgp_tcpc_drop (c, "bad RTR PDU length");
	  return;
	}
      if (vec_len (c->rx) - off < len)
	break;
      if (rtr_pdu (c, pdu, len) < 0 || c->state != BGP_TCPC_UP)
	return; /* rx was reset with the connection */
      off += len;
    }
  if (off)
    vec_delete (c->rx, off, 0);
}

/* How long a query may go without an answer: the retry interval (RFC 8210 6),
 * within reason */
#define RTR_ANSWER_MIN 10
#define RTR_ANSWER_MAX 60

/* Once a second: the refresh / retry queries, and expiry */
void
bgp_rpki_tick (bgp_tcpc_t *c, f64 now)
{
  if (c->state == BGP_TCPC_UP)
    {
      /* A cache that hangs keeps its connection: a new one, and until it has
       * the data again the old data ages */
      if (c->rtr_waiting &&
	  now - c->rtr_query_at > clib_clamp (c->rtr_retry_int, RTR_ANSWER_MIN, RTR_ANSWER_MAX))
	bgp_tcpc_drop (c, "no answer to a query");
      else if (!c->rtr_in_response && c->rtr_next_query && now >= c->rtr_next_query)
	rtr_send_query (c);
      else if (c->rtr_in_response && now - c->rtr_query_at > 600)
	bgp_tcpc_drop (c, "no End of Data in 600 s");
    }
  if (c->rtr_have_data && now - c->rtr_eod_at > c->rtr_expire)
    {
      /* An answer that is on its way changes the data that goes now */
      if (c->state == BGP_TCPC_UP)
	bgp_tcpc_drop (c, "data expired");
      vlib_log_warn (bgp_get_main ()->log_class, "RPKI cache %U: data expired (%u s)",
		     format_bgp_addr, &c->addr, c->rtr_expire);
      c->rtr_have_data = 0;
      bgp_mhash_free (&c->rtr_vrps);
      mhash_init (&c->rtr_vrps, sizeof (uword), sizeof (bgp_vrp_key_t));
      bgp_rpki_rebuild ();
    }
}

/* --- CLI ----------------------------------------------------------------- */

/* 0: the default (port 323, 3600 s, 600 s, 7200 s) */
clib_error_t *
bgp_ctl_rpki_cache (u8 is_add, ip46_address_t *addr, u16 port, u32 refresh, u32 retry, u32 expire)
{
  clib_error_t *err;
  bgp_tcpc_t *c;

  if (is_add && (err = bgp_tcpc_check (addr)))
    return err;
  port = port ? port : 323;
  refresh = refresh ? refresh : 3600;
  retry = retry ? retry : 600;
  expire = expire ? expire : 7200;
  bgp_main_thread_lock ();
  c = bgp_tcpc_find (BGP_TCPC_RTR, addr, 0);
  if (!is_add)
    {
      if (c)
	{
	  u8 had = c->rtr_have_data;
	  bgp_rpki_free (c);
	  bgp_tcpc_del (c);
	  if (had)
	    bgp_rpki_rebuild ();
	}
      bgp_main_thread_unlock ();
      return c ? 0 : clib_error_return (0, "no such cache");
    }
  if (!c)
    {
      c = bgp_tcpc_add (BGP_TCPC_RTR, addr, port, clib_min (retry, 30));
      c->rtr_version = 1;
      mhash_init (&c->rtr_vrps, sizeof (uword), sizeof (bgp_vrp_key_t));
    }
  if (c->port != port)
    {
      /* Another server: the data stays until we have its full set */
      bgp_tcpc_reconnect (c, port);
      c->rtr_version = 1;
      c->rtr_ver_seen = 0;
      c->rtr_need_full = 1;
    }
  c->rtr_refresh = refresh;
  c->rtr_retry_int = retry;
  c->rtr_expire = expire;
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_rpki_cache_command, "bgp rpki cache",
	 "bgp rpki cache <addr> [port <n>] [refresh <s>] [retry <s>] "
	 "[expire <s>] [del]  (RPKI-RTR, RFC 8210; port 323)")
{
  ip46_address_t addr;
  u32 port = 0, refresh = 0, retry = 0, expire = 0, v;
  u8 del = 0;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "cache address required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "port %u", &v) && v && v < 65536)
	port = v;
      else if (unformat (input, "refresh %u", &v) && v)
	refresh = v;
      else if (unformat (input, "retry %u", &v) && v)
	retry = v;
      else if (unformat (input, "expire %u", &v) && v)
	expire = v;
      else if (unformat (input, "del"))
	del = 1;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_rpki_cache (!del, &addr, port, refresh, retry, expire);
}

/* A static ROA, k zeroed and normalized */
static clib_error_t *
bgp_rpki_roa_key (u8 is_add, bgp_vrp_key_t *kp)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vrp_key_t k = *kp, *e;
  u32 i;
  u8 found = 0;

  is_add = is_add != 0;
  bgp_main_thread_lock ();
  for (i = 0; i < vec_len (bm->rpki_static); i++)
    {
      e = vec_elt_at_index (bm->rpki_static, i);
      if (!memcmp (e, &k, sizeof (k)))
	{
	  found = 1;
	  if (!is_add)
	    vec_del1 (bm->rpki_static, i);
	  break;
	}
    }
  if (!found && is_add)
    vec_add1 (bm->rpki_static, k);
  if (found != is_add)
    bgp_rpki_rebuild ();
  bgp_main_thread_unlock ();
  if (!is_add && !found)
    return clib_error_return (0, "no such ROA");
  return 0;
}

/* max_len ~0: len */
clib_error_t *
bgp_ctl_rpki_roa (u8 is_add, ip4_address_t *prefix, u32 len, u32 max_len, u32 asn)
{
  bgp_vrp_key_t k;

  if (max_len == ~0)
    max_len = len;
  if (len > 32 || max_len < len || max_len > 32)
    return clib_error_return (0, "need len <= max-length <= 32");
  clib_memset (&k, 0, sizeof (k));
  k.prefix = *prefix;
  k.len = len;
  k.maxlen = max_len;
  k.asn = asn;
  ip4_address_normalize (&k.prefix, len);
  return bgp_rpki_roa_key (is_add, &k);
}

clib_error_t *
bgp_ctl_rpki_roa6 (u8 is_add, ip6_address_t *prefix, u32 len, u32 max_len, u32 asn)
{
  bgp_vrp_key_t k;
  ip6_address_t m;

  if (max_len == ~0)
    max_len = len;
  if (len > 128 || max_len < len || max_len > 128)
    return clib_error_return (0, "need len <= max-length <= 128");
  clib_memset (&k, 0, sizeof (k));
  k.is_ip6 = 1;
  k.prefix6 = *prefix;
  k.len = len;
  k.maxlen = max_len;
  k.asn = asn;
  ip6_address_mask_from_width (&m, len);
  ip6_address_mask (&k.prefix6, &m);
  return bgp_rpki_roa_key (is_add, &k);
}

BGP_CLI (bgp_rpki_roa_command, "bgp rpki roa",
	 "bgp rpki roa <prefix>/<len> [max-length <n>] origin-as "
	 "<asn> [del]")
{
  ip4_address_t prefix;
  ip6_address_t prefix6;
  u32 len, maxlen = ~0, asn = ~0;
  u8 del = 0, is_ip6 = 0;

  if (unformat (input, "%U/%u", unformat_ip4_address, &prefix, &len) && len <= 32)
    ;
  else if (unformat (input, "%U/%u", unformat_ip6_address, &prefix6, &len) && len <= 128)
    is_ip6 = 1;
  else
    return clib_error_return (0, "<prefix>/<len> required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-length %u", &maxlen))
	;
      else if (unformat (input, "origin-as %u", &asn))
	;
      else if (unformat (input, "del"))
	del = 1;
      else
	return bgp_cli_unknown (input);
    }
  if (asn == ~0)
    return clib_error_return (0, "origin-as required");
  if (is_ip6)
    return bgp_ctl_rpki_roa6 (!del, &prefix6, len, maxlen, asn);
  return bgp_ctl_rpki_roa (!del, &prefix, len, maxlen, asn);
}

void
bgp_ctl_rpki_reject_invalid (u8 on)
{
  bgp_main_t *bm = bgp_get_main ();

  on = on != 0;
  bgp_main_thread_lock ();
  if (bm->rpki_reject_invalid != on)
    {
      bm->rpki_reject_invalid = on;
      bgp_rib_rpki_revalidate_all ();
    }
  bgp_main_thread_unlock ();
}

BGP_CLI (bgp_rpki_reject_command, "bgp rpki reject-invalid",
	 "bgp rpki reject-invalid on|off  (RPKI invalid paths are "
	 "not used)")
{
  u8 on;

  if (!unformat (input, "%U", unformat_bgp_on_off, &on))
    return clib_error_return (0, "on|off required");
  bgp_ctl_rpki_reject_invalid (on);
  return 0;
}

BGP_CLI (bgp_show_rpki_command, "show bgp rpki",
	 "show bgp rpki [vrps] | validate <prefix>/<len> origin-as "
	 "<asn>")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_tcpc_t *c;
  bgp_vrp_key_t *k;
  ip4_address_t p;
  ip6_address_t p6;
  u32 len, asn;

  if (unformat (input, "validate %U/%u origin-as %u", unformat_ip4_address, &p, &len, &asn) &&
      len <= 32)
    {
      vlib_cli_output (vm, "%U/%u origin AS %u: %U", format_ip4_address, &p, len, asn,
		       format_bgp_rpki_state, bgp_rpki_validate (&p, len, asn));
      return 0;
    }
  if (unformat (input, "validate %U/%u origin-as %u", unformat_ip6_address, &p6, &len, &asn) &&
      len <= 128)
    {
      vlib_cli_output (vm, "%U/%u origin AS %u: %U", format_ip6_address, &p6, len, asn,
		       format_bgp_rpki_state, bgp_rpki_validate6 (&p6, len, asn));
      return 0;
    }
  vlib_cli_output (vm, "RPKI: %u VRPs (%u static), reject-invalid %s", bm->n_vrps,
		   vec_len (bm->rpki_static), bm->rpki_reject_invalid ? "on" : "off");
  pool_foreach (c, bm->tcpcs)
    {
      if (c->kind != BGP_TCPC_RTR)
	continue;
      vlib_cli_output (vm, "  cache %U", format_bgp_tcpc, c);
      vlib_cli_output (vm, "    RTR v%u, session %u, serial %u, %lu VRPs%s, %u IPv6 prefix PDUs",
		       c->rtr_version, c->rtr_session_id, c->rtr_serial, mhash_elts (&c->rtr_vrps),
		       c->rtr_have_data ? "" : " (no data)", c->rtr_v6_seen);
      vlib_cli_output (vm, "    Intervals: refresh %u s, retry %u s, expire %u s", c->rtr_refresh,
		       c->rtr_retry_int, c->rtr_expire);
      vlib_cli_output (vm,
		       "    Messages: %u reset / %u serial queries, %u notifies, %u end-of-data",
		       c->rtr_reset_queries, c->rtr_serial_queries, c->rtr_notifies, c->rtr_eods);
    }
  if (unformat (input, "vrps"))
    {
      vec_foreach (k, bm->rpki_static)
	vlib_cli_output (vm, "  %U (static)", format_bgp_vrp, k);
      pool_foreach (c, bm->tcpcs)
	{
	  uword *v;
	  if (c->kind != BGP_TCPC_RTR)
	    continue;
	  mhash_foreach (k, v, &c->rtr_vrps, ({
			   (void) v;
			   vlib_cli_output (vm, "  %U (%U)", format_bgp_vrp, k, format_bgp_addr,
					    &c->addr);
			 }));
	}
    }
  return 0;
}
