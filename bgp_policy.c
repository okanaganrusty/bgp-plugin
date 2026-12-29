/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief IPv4 and IPv6 unicast route filters: prefix-lists, community-lists and
 * route-policies, applied per peer and address family, inbound and outbound.
 *
 *   bgp prefix-list <name> seq <n> permit|deny <prefix/len> [ge <n>] [le <n>]
 *   bgp community-list <name> seq <n> permit|deny <comm> [<comm> ...] | any
 *   bgp peer filter <addr> [ipv4-unicast|ipv6-unicast] in|out
 *     prefix-list|community-list|route-policy <name>|none
 *
 * A list or route-policy serves both families: a prefix-list entry only matches
 * routes of its own, and "set next-hop <address>" only changes them.
 *
 * A list is read in sequence order; the first entry that matches decides,
 * and a route no entry matches is denied. A prefix-list entry matches a
 * prefix inside its prefix: of exactly its length, or, with ge/le, of a
 * length in that range. A community-list entry matches a route that carries
 * all of its communities (any: every route). A filter naming a list or
 * route-policy that does not exist denies everything, so a mistyped or deleted
 * name never opens a peer. A route must pass both filters of its direction.
 *
 * RFC 8212: an eBGP peer with no filter at all in a direction exchanges no
 * IPv4 or IPv6 unicast route (each family for itself) in it, unless "bgp
 * ebgp-requires-policy off". Peers in our confederation are not eBGP here. EVPN
 * has its route targets instead.
 *
 * Inbound, a denied route is handled as withdrawn; the Adj-RIB-In
 * (soft-reconfiguration, IPv4 only) keeps it, so a changed filter applies to it.
 * A changed inbound filter is applied at once: from the Adj-RIB-In, or with a
 * ROUTE-REFRESH. Outbound, a denied route is not announced (or withdrawn);
 * this covers our own prefixes too. A changed outbound filter is applied at
 * once to the peer.
 *
 * A route-policy can set the next hop. Outbound: an address, "self" (our
 * address on the session) or "unchanged" (as learned, also to eBGP); it goes
 * before next-hop-self and the defaults (bgp_ipv4_next_hop_out). Inbound: an
 * address, or "peer-address".
 *
 * AS-path matches and prepending see the path without its confederation
 * segments, in both directions.
 *
 * Main thread only.
 */

#include <bgp_evpn/bgp.h>
#include <regex.h>

static bgp_prefix_list_t *
bgp_plist_find (u8 *name)
{
  bgp_prefix_list_t *l;
  vec_foreach (l, bgp_get_main ()->prefix_lists)
    if (!vec_cmp (l->name, name))
      return l;
  return 0;
}

static bgp_community_list_t *
bgp_clist_find (u8 *name)
{
  bgp_community_list_t *l;
  vec_foreach (l, bgp_get_main ()->community_lists)
    if (!vec_cmp (l->name, name))
      return l;
  return 0;
}

/* 1: permit. No filter (name 0) permits, a list that does not exist denies */
static int
bgp_plist_match (u8 *name, bgp_pfx_t *p)
{
  bgp_prefix_list_t *l;
  bgp_plist_entry_t *e;

  if (!name)
    return 1;
  if (!(l = bgp_plist_find (name)))
    return 0;
  vec_foreach (e, l->entries)
    {
      if (p->is_ip6 != e->prefix.is_ip6 || p->len < e->prefix.len ||
	  !(p->is_ip6 ? ip6_destination_matches_route (&ip6_main, &p->addr.ip6, &e->prefix.addr.ip6,
						       e->prefix.len) :
			ip4_destination_matches_route (&ip4_main, &p->addr.ip4, &e->prefix.addr.ip4,
						       e->prefix.len)))
	continue;
      if (e->ge || e->le)
	{
	  if ((e->ge && p->len < e->ge) || (e->le && p->len > e->le))
	    continue;
	}
      else if (p->len != e->prefix.len)
	continue;
      return e->permit;
    }
  return 0;
}

/* The route's standard communities (COMMUNITIES in its pass-on list) */
u32 *
bgp_route_communities (u8 *pass_attrs)
{
  static u32 *c;
  u32 o = 0;

  vec_reset_length (c);
  while (o + 3 <= vec_len (pass_attrs))
    {
      u8 flags = pass_attrs[o], type = pass_attrs[o + 1];
      u32 h = (flags & BGP_ATTR_FLAG_EXTENDED) ? 4 : 3;
      u32 len = (flags & BGP_ATTR_FLAG_EXTENDED) ?
		  clib_net_to_host_u16 (*(u16 *) (pass_attrs + o + 2)) :
		  pass_attrs[o + 2];
      if (o + h + len > vec_len (pass_attrs))
	break;
      if (type == BGP_ATTR_COMMUNITIES)
	for (u32 i = 0; i + 4 <= len; i += 4)
	  vec_add1 (c, clib_net_to_host_u32 (*(u32 *) (pass_attrs + o + h + i)));
      o += h + len;
    }
  return c;
}

/* BGP_WK_* of these communities */
u8
bgp_communities_wk (u32 *comms)
{
  u32 *c;
  u8 wk = 0;

  vec_foreach (c, comms)
    switch (*c)
      {
      case BGP_COMM_NO_EXPORT:
	wk |= BGP_WK_NO_EXPORT;
	break;
      case BGP_COMM_NO_EXPORT_SUBCONFED:
	wk |= BGP_WK_NO_EXPORT_SUBCONFED;
	break;
      case BGP_COMM_NO_ADVERTISE:
	wk |= BGP_WK_NO_ADVERTISE;
	break;
      case BGP_COMM_LLGR_STALE:
	wk |= BGP_WK_LLGR_STALE;
	break;
      case BGP_COMM_NO_LLGR:
	wk |= BGP_WK_NO_LLGR;
	break;
      }
  return wk;
}

static int
bgp_clist_match (u8 *name, u8 *pass_attrs)
{
  bgp_community_list_t *l;
  bgp_clist_entry_t *e;
  u32 *have, *want;

  if (!name)
    return 1;
  if (!(l = bgp_clist_find (name)))
    return 0;
  have = bgp_route_communities (pass_attrs);
  vec_foreach (e, l->entries)
    {
      u8 all = 1;
      vec_foreach (want, e->comms)
	if (vec_search (have, *want) == ~0)
	  all = 0;
      if (all)
	return e->permit;
    }
  return 0;
}

/* ---- AS-path lists -------------------------------------------------- */

static bgp_aspath_list_t *
bgp_aslist_find (u8 *name)
{
  bgp_aspath_list_t *l;
  vec_foreach (l, bgp_get_main ()->aspath_lists)
    if (!vec_cmp (l->name, name))
      return l;
  return 0;
}

/* The AS path as text, "65001 65002" ("" for our own routes) */
static u8 *
bgp_aspath_text (u32 *path)
{
  static u8 *s;
  u32 *as;

  vec_reset_length (s);
  vec_foreach (as, path)
    s = format (s, "%s%u", as == path ? "" : " ", *as);
  vec_add1 (s, 0);
  return s;
}

/* As bgp_plist_match */
static int
bgp_aslist_match (u8 *name, u32 *path)
{
  bgp_aspath_list_t *l;
  bgp_aspath_entry_t *e;
  u8 *s;

  if (!name)
    return 1;
  if (!(l = bgp_aslist_find (name)))
    return 0;
  s = bgp_aspath_text (path);
  vec_foreach (e, l->entries)
    if (regexec (&e->re, (char *) s, 0, 0, 0) == 0)
      return e->permit;
  return 0;
}

/* ---- route-policy ---------------------------------------------------- */

static bgp_route_policy_t *
bgp_rpol_find (u8 *name)
{
  bgp_route_policy_t *l;
  vec_foreach (l, bgp_get_main ()->route_policies)
    if (!vec_cmp (l->name, name))
      return l;
  return 0;
}

/* A new pass-on list: pass without COMMUNITIES, then COMMUNITIES = comms */
u8 *
bgp_pass_with_communities (u8 *pass, u32 *comms)
{
  u8 *out = 0;
  u32 o = 0, *c, h, len;
  u8 *val;

  for (; (h = bgp_pass_next (pass, o, &val, &len)); o += h + len)
    if (pass[o + 1] != BGP_ATTR_COMMUNITIES)
      vec_add (out, pass + o, h + len);
  if (vec_len (comms))
    {
      u32 len = vec_len (comms) * 4;
      u8 *v = 0;
      vec_foreach (c, comms)
	{
	  u32 n = clib_host_to_net_u32 (*c);
	  vec_add (v, (u8 *) &n, 4);
	}
      if (len > 255)
	{
	  u8 hdr[4] = { BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED,
			BGP_ATTR_COMMUNITIES };
	  *(u16 *) (hdr + 2) = clib_host_to_net_u16 (len);
	  vec_add (out, hdr, 4);
	}
      else
	{
	  u8 hdr[3] = { BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE, BGP_ATTR_COMMUNITIES,
			len };
	  vec_add (out, hdr, 3);
	}
      vec_append (out, v);
      vec_free (v);
    }
  return out;
}

/* RPKI state of the route (bgp_rpki.c) */
static u32
bgp_policy_rpki (bgp_pfx_t *p, bgp_policy_route_t *r)
{
  u32 origin = bgp_rpki_origin (r->as_path, 0, r->as_set);
  return p->is_ip6 ? bgp_rpki_validate6 (&p->addr.ip6, p->len, origin) :
		     bgp_rpki_validate (&p->addr.ip4, p->len, origin);
}

/* Run a route-policy on a route. 1: permit (r changed as the entry sets),
 * 0: deny, as a policy that does not exist does. Vectors in
 * r that the policy replaces are new: free them with bgp_policy_route_free
 * against the originals. */
static int
bgp_rpol_run (u8 *name, bgp_pfx_t *p, bgp_policy_route_t *r)
{
  bgp_route_policy_t *l;
  bgp_rpol_entry_t *e;

  if (!name)
    return 1;
  if (!(l = bgp_rpol_find (name)))
    return 0;
  vec_foreach (e, l->entries)
    {
      if (!bgp_plist_match (e->m_plist, p) || !bgp_clist_match (e->m_clist, r->pass_attrs) ||
	  !bgp_aslist_match (e->m_aslist, r->as_path) ||
	  (e->m_rpki && bgp_policy_rpki (p, r) != e->m_rpki - 1))
	continue;
      if (!e->permit)
	return 0;
      if (e->set_lp)
	r->local_pref = e->lp, r->lp_set = 1;
      if (e->set_med)
	r->med = e->med, r->med_set = 1;
      if (e->nh_kind &&
	  (e->nh_kind != BGP_POLICY_NH_ADDRESS || ip46_address_is_ip4 (&e->nh) == !p->is_ip6))
	r->nh_kind = e->nh_kind, r->nh = e->nh;
      if (e->prepend_n)
	{
	  u32 *np = 0;
	  for (u32 i = 0; i < e->prepend_n; i++)
	    vec_add1 (np, e->prepend_as);
	  vec_append (np, r->as_path);
	  r->as_path = np;
	  r->as_path_new = 1;
	}
      if (e->comm_none || vec_len (e->comm_add) || vec_len (e->comm_del))
	{
	  u32 *c = e->comm_none ? 0 : vec_dup (bgp_route_communities (r->pass_attrs));
	  u32 *x, i;
	  vec_foreach (x, e->comm_del)
	    if ((i = vec_search (c, *x)) != ~0)
	      vec_delete (c, 1, i);
	  vec_foreach (x, e->comm_add)
	    if (vec_search (c, *x) == ~0)
	      vec_add1 (c, *x);
	  u8 *np = bgp_pass_with_communities (r->pass_attrs, c);
	  if (r->pass_new)
	    vec_free (r->pass_attrs);
	  r->pass_attrs = np;
	  r->pass_new = 1;
	  r->wk = bgp_communities_wk (c);
	  vec_free (c);
	}
      return 1;
    }
  return 0;
}

void
bgp_policy_route_free (bgp_policy_route_t *r)
{
  if (r->as_path_new)
    vec_free (r->as_path);
  if (r->pass_new)
    vec_free (r->pass_attrs);
  r->as_path_new = r->pass_new = 0;
}

static int
bgp_policy_any (bgp_peer_config_t *peer, u8 is_ip6, u8 in)
{
  u8 **f = peer->filters[is_ip6][in];

  return f[BGP_POLICY_PREFIX_LIST] || f[BGP_POLICY_COMMUNITY_LIST] || f[BGP_POLICY_ROUTE_POLICY];
}

static inline bgp_pfx_t
bgp_pfx4 (ip4_address_t *p, u8 len)
{
  bgp_pfx_t x = { .len = len };
  x.addr.ip4 = *p;
  return x;
}

/* Every filter of the peer on a route: 1: permit, r changed by the
 * route-policy. r holds the route's attributes. */
static int
bgp_policy_run (bgp_peer_config_t *peer, u8 in, bgp_pfx_t *p, bgp_policy_route_t *r)
{
  u8 **f = peer->filters[p->is_ip6][in];

  return !bgp_policy_missing (peer, p->is_ip6, in) &&
	 bgp_plist_match (f[BGP_POLICY_PREFIX_LIST], p) &&
	 bgp_clist_match (f[BGP_POLICY_COMMUNITY_LIST], r->pass_attrs) &&
	 bgp_rpol_run (f[BGP_POLICY_ROUTE_POLICY], p, r);
}

/* RFC 8212: an eBGP peer without a filter in this direction */
int
bgp_policy_missing (bgp_peer_config_t *peer, u8 is_ip6, u8 in)
{
  bgp_main_t *bm = bgp_get_main ();

  if (bm->ebgp_policy_off || bgp_peer_is_ibgp (peer, bm->local_as) ||
      (bm->confed_id && vec_search (bm->confed_peers, peer->remote_as) != ~0))
    return 0;
  return !bgp_policy_any (peer, is_ip6, in);
}

/* A path without its leading confederation segments. Valid until the next
 * call; main thread only. */
static u32 *
bgp_policy_real_path (u32 *path, u32 confed_len)
{
  static u32 *real;
  u32 cl = clib_min (confed_len, vec_len (path));

  if (!cl)
    return path;
  vec_reset_length (real);
  vec_add (real, path + cl, vec_len (path) - cl);
  return real;
}

/* The part of bgp_policy_in and bgp_policy_in6 that has nothing to do with the
 * address family; a: a bgp_rib_attrs_t or bgp_rib6_path_t */
#define bgp_policy_in_run(peer, pfx, a, r)                                                         \
  ({                                                                                               \
    int ok_;                                                                                       \
    (r)->as_path = bgp_policy_real_path ((a)->as_path, (a)->confed_len);                           \
    (r)->pass_attrs = (a)->pass_attrs;                                                             \
    (r)->wk = (a)->wk;                                                                             \
    (r)->as_set = (a)->as_set;                                                                     \
    if ((ok_ = bgp_policy_run (peer, 1, pfx, r)))                                                  \
      {                                                                                            \
	if ((r)->as_path_new)                                                                      \
	  {                                                                                        \
	    /* Prepended: after the confederation segments */                                      \
	    if ((a)->confed_len)                                                                   \
	      vec_insert_elts ((r)->as_path, (a)->as_path, (a)->confed_len, 0);                    \
	    (a)->as_path = (r)->as_path;                                                           \
	  }                                                                                        \
	(a)->pass_attrs = (r)->pass_attrs;                                                         \
	(a)->wk = (r)->wk;                                                                         \
	if ((r)->lp_set)                                                                           \
	  (a)->local_pref = (r)->local_pref;                                                       \
	if ((r)->med_set)                                                                          \
	  (a)->med = (r)->med;                                                                     \
      }                                                                                            \
    else                                                                                           \
      bgp_policy_route_free (r);                                                                   \
    ok_;                                                                                           \
  })

/* Inbound: 1 when peer accepts the route; the route-policy may change a
 * (new vectors in a: free r with bgp_policy_route_free) */
int
bgp_policy_in (bgp_peer_config_t *peer, ip4_address_t *p, u8 len, bgp_rib_attrs_t *a,
	       bgp_policy_route_t *r)
{
  bgp_pfx_t pfx = bgp_pfx4 (p, len);

  clib_memset (r, 0, sizeof (*r));
  if (!peer)
    return 1;
  if (!bgp_policy_in_run (peer, &pfx, a, r))
    return 0;
  if (r->nh_kind == BGP_POLICY_NH_ADDRESS || r->nh_kind == BGP_POLICY_NH_PEER)
    {
      clib_memset (&a->next_hop6, 0, sizeof (a->next_hop6));
      a->next_hop = r->nh.ip4;
      if (r->nh_kind == BGP_POLICY_NH_PEER && ip46_address_is_ip4 (&peer->remote_addr))
	a->next_hop = peer->remote_addr.ip4;
      else if (r->nh_kind == BGP_POLICY_NH_PEER)
	{
	  a->next_hop.as_u32 = 0;
	  a->next_hop6 = peer->remote_addr.ip6;
	}
    }
  return 1;
}

static int
bgp_policy_out_path (bgp_session_t *to, ip4_address_t *p, u8 len, u32 *as_path, u8 as_set,
		     u8 *pass_attrs, bgp_policy_route_t *r)
{
  bgp_policy_route_t tmp;
  bgp_peer_config_t *peer;
  int ok;

  if (!r)
    r = &tmp;
  clib_memset (r, 0, sizeof (*r));
  r->as_path = as_path;
  r->as_set = as_set;
  r->pass_attrs = pass_attrs;
  if (!bgp_get_main ()->policy_out_in_use && bgp_get_main ()->ebgp_policy_off)
    return 1;
  peer = bgp_peer_lookup (&to->remote_addr);
  if (!peer)
    return 1;
  bgp_pfx_t pfx = bgp_pfx4 (p, len);
  ok = bgp_policy_run (peer, 0, &pfx, r);
  if (r == &tmp || !ok)
    bgp_policy_route_free (r);
  return ok;
}

/* Outbound: 1 when the route may go to the session's peer. r (optional):
 * the route's attributes, changed by the route-policy (free with
 * bgp_policy_route_free). */
int
bgp_policy_out (bgp_session_t *to, ip4_address_t *p, u8 len, u32 *as_path, u8 *pass_attrs,
		bgp_policy_route_t *r)
{
  return bgp_policy_out_path (to, p, len, as_path, 0, pass_attrs, r);
}

/* As bgp_policy_in, for an IPv6 route */
int
bgp_policy_in6 (bgp_peer_config_t *peer, bgp_rib6_path_t *a, bgp_policy_route_t *r)
{
  bgp_pfx_t pfx = { .is_ip6 = 1, .len = a->len, .addr.ip6 = a->prefix };

  clib_memset (r, 0, sizeof (*r));
  if (!peer)
    return 1;
  if (!bgp_policy_in_run (peer, &pfx, a, r))
    return 0;
  if (r->nh_kind == BGP_POLICY_NH_ADDRESS ||
      (r->nh_kind == BGP_POLICY_NH_PEER && !ip46_address_is_ip4 (&peer->remote_addr)))
    {
      a->nh = r->nh_kind == BGP_POLICY_NH_PEER ? peer->remote_addr.ip6 : r->nh.ip6;
      ip6_address_set_zero (&a->nh_ll);
    }
  return 1;
}

/* As bgp_policy_out_entry, for an IPv6 path (learned or our own) */
int
bgp_policy_out6 (bgp_session_t *to, bgp_rib6_path_t *p, bgp_policy_route_t *r)
{
  bgp_pfx_t pfx = { .is_ip6 = 1, .len = p->len, .addr.ip6 = p->prefix };
  bgp_peer_config_t *peer = bgp_peer_lookup (&to->remote_addr);

  clib_memset (r, 0, sizeof (*r));
  r->as_path = bgp_policy_real_path (p->as_path, p->confed_len);
  r->as_set = p->as_set;
  r->pass_attrs = p->pass_attrs;
  if (!peer || bgp_policy_run (peer, 0, &pfx, r))
    return 1;
  bgp_policy_route_free (r);
  return 0;
}

/* As bgp_policy_out, for a route in the RIB. r->as_path is valid until the
 * next call. */
int
bgp_policy_out_entry (bgp_session_t *to, bgp_rib_entry_t *e, bgp_policy_route_t *r)
{
  return bgp_policy_out_path (to, &e->prefix, e->prefix_len,
			      bgp_policy_real_path (e->as_path, e->confed_len), e->as_set,
			      e->pass_attrs, r);
}

/* The next hop a route is announced with: a learned one (e), or our own (own:
 * the configured next hop, or zero). r: what the route-policy set.
 *   route-policy, else next-hop-self, else
 *   learned: to eBGP our address, to iBGP and the confederation unchanged
 *   our own: the configured next hop, else our address
 * Our own route never has the peer's address as next hop (RFC 4271 5.1.3),
 * nor does a route-policy set it; an IPv6 next hop (RFC 8950) does not fit in
 * NEXT_HOP: both our address instead. Zero: we have none (an IPv6 session, and
 * no IPv4 address on its interface): the route can't be sent. */
ip4_address_t
bgp_ipv4_next_hop_out (bgp_session_t *to, bgp_rib_entry_t *e, ip4_address_t *own,
		       bgp_policy_route_t *r)
{
  ip4_address_t nh = e ? e->next_hop : *own;
  u8 kind = r->nh_kind, self;

  switch (kind)
    {
    case BGP_POLICY_NH_ADDRESS:
      nh = r->nh.ip4;
      self = 0;
      break;
    case BGP_POLICY_NH_SELF:
      self = 1;
      break;
    case BGP_POLICY_NH_UNCHANGED:
      self = 0;
      break;
    default:
      self = to->next_hop_self || (e && !bgp_session_is_ibgp (to) && !bgp_session_is_confed (to));
    }
  if (!nh.as_u32 ||
      ((!e || kind == BGP_POLICY_NH_ADDRESS || kind == BGP_POLICY_NH_UNCHANGED) &&
       ip46_address_is_ip4 (&to->remote_addr) && nh.as_u32 == to->remote_addr.ip4.as_u32))
    self = 1;
  return self ? to->local_ip4 : nh;
}

static void
bgp_policy_update_in_use (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;

  bm->policy_out_in_use = 0;
  vec_foreach (peer, bm->peers)
    if (bgp_policy_any (peer, 0 /* is_ip6 */, 0 /* in */))
      bm->policy_out_in_use = 1;
}

/* Apply a peer's filters of a family again after they (or a list they use)
 * changed */
static void
bgp_policy_apply (bgp_peer_config_t *peer, u8 is_ip6, u8 in, u8 out)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *s = bgp_session_find_by_peer (&peer->remote_addr);
  bgp_prefix_t *lp;
  bgp_aggregate_t *a;
  clib_error_t *err;

  if (!s || s->state != BGP_STATE_ESTABLISHED)
    return;
  if (is_ip6)
    {
      u32 skipped;
      /* From the stored Adj-RIB-In, else ROUTE-REFRESH */
      if (in && s->mp_reach_ipv6_unicast && peer->soft_reconfig_inbound)
	bgp_rib6_soft_in (s, peer, &skipped);
      else if (in && s->mp_reach_ipv6_unicast &&
	       bgp_send_route_refresh (s, BGP_AFI_IPV6, BGP_SAFI_UNICAST))
	vlib_log_warn (bm->log_class,
		       "Peer %U: no route refresh: the inbound IPv6 filter "
		       "applies to routes received from now on",
		       format_bgp_addr, &peer->remote_addr);
      if (out)
	bgp_rib6_advertise_policy (s);
      return;
    }
  if (in && (err = bgp_ctl_peer_soft_in (&peer->remote_addr)))
    {
      vlib_log_warn (bm->log_class, "Peer %U: inbound filter: %U", format_bgp_addr,
		     &peer->remote_addr, format_clib_error, err);
      clib_error_free (err);
    }
  if (!out)
    return;
  /* What the peer may have now, and what it must no longer have */
  vec_foreach (lp, bm->prefix_pool)
    if (!bgp_prefix_for_peer (lp, s))
      ; /* it has the learned route, if any */
    else if (bgp_policy_out (s, &lp->prefix, lp->prefix_len, 0, 0, 0))
      bgp_send_update_announce (s, lp);
    else
      bgp_send_update_withdraw (s, &lp->prefix, lp->prefix_len);
  bgp_rib_advertise_policy (s);
  if (s->mp_reach_ipv4_unicast)
    vec_foreach (a, bm->aggregates)
      {
	if (!a->n_contrib || bgp_ipv4_is_own (&a->prefix, a->len, s))
	  continue;
	if (bgp_policy_out (s, &a->prefix, a->len, 0, 0, 0))
	  bgp_send_aggregate_announce (s, a);
	else
	  bgp_send_update_withdraw (s, &a->prefix, a->len);
      }
}

/* clear bgp soft <addr> outbound: send the peer every route again, with the
 * settings and filters as they are now, without a session reset. */
clib_error_t *
bgp_ctl_peer_soft_out (ip46_address_t *addr)
{
  BGP_GET_PEER (peer, addr);
  bgp_evpn_route_t *er;
  bgp_session_t *s;
  s = bgp_session_find_by_peer (addr);
  if (!s || s->state != BGP_STATE_ESTABLISHED)
    return clib_error_return (0, "no established session for peer");
  bgp_main_thread_lock ();
  bgp_policy_apply (peer, 0, 0, 1);
  bgp_policy_apply (peer, 1, 0, 1);
  if (s->mp_evpn)
    vec_foreach (er, bgp_get_main ()->evpn_route_pool)
      bgp_send_evpn_update_announce (s, er);
  bgp_main_thread_unlock ();
  return 0;
}

/* A list or route-policy changed: apply the policy of every peer that has
 * one (lists are used by route-policies too) */
static void
bgp_policy_list_changed (u8 *name, u8 is_plist)
{
  bgp_peer_config_t *peer;

  vec_foreach (peer, bgp_get_main ()->peers)
    for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
      bgp_policy_apply (peer, is_ip6, bgp_policy_any (peer, is_ip6, 1),
			bgp_policy_any (peer, is_ip6, 0));
}

/* bgp ebgp-requires-policy: applied to every peer at once */
void
bgp_ctl_ebgp_requires_policy (u8 on)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer;

  if (bm->ebgp_policy_off == !on)
    return;
  bgp_main_thread_lock ();
  /* Who has no policy, seen with the requirement on */
  u8 *in = 0, *out = 0;
  bm->ebgp_policy_off = 0;
  vec_foreach (peer, bm->peers)
    for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
      {
	vec_add1 (in, bgp_policy_missing (peer, is_ip6, 1));
	vec_add1 (out, bgp_policy_missing (peer, is_ip6, 0));
      }
  bm->ebgp_policy_off = !on;
  vec_foreach (peer, bm->peers)
    for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
      {
	u32 i = 2 * (peer - bm->peers) + is_ip6;
	bgp_policy_apply (peer, is_ip6, in[i], out[i]);
      }
  vec_free (in);
  vec_free (out);
  bgp_main_thread_unlock ();
}

BGP_CLI (bgp_ebgp_policy_command, "bgp ebgp-requires-policy",
	 "bgp ebgp-requires-policy on|off  (RFC 8212, default on: no "
	 "IPv4 and IPv6 routes from or to an eBGP peer without a filter)")
{
  if (unformat (input, "on"))
    bgp_ctl_ebgp_requires_policy (1);
  else if (unformat (input, "off"))
    bgp_ctl_ebgp_requires_policy (0);
  else
    return clib_error_return (0, "on or off required");
  return 0;
}

/* A session came up: say why it has no IPv4 or IPv6 routes */
void
bgp_policy_session_up (bgp_session_t *s)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&s->remote_addr);
  u8 in, out;

  if (!peer)
    return;
  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      if (!(is_ip6 ? s->mp_reach_ipv6_unicast : s->mp_reach_ipv4_unicast))
	continue;
      in = bgp_policy_missing (peer, is_ip6, 1);
      out = bgp_policy_missing (peer, is_ip6, 0);
      if (in || out)
	vlib_log_warn (bgp_get_main ()->log_class,
		       "Peer %U: eBGP without %s filter: no %s unicast routes are "
		       "%s (RFC 8212; bgp peer filter, or bgp ebgp-requires-policy off)",
		       format_bgp_addr, &s->remote_addr,
		       in && out ? "a" :
		       in	 ? "an inbound" :
				   "an outbound",
		       is_ip6 ? "IPv6" : "IPv4",
		       in && out ? "accepted or sent" :
		       in	 ? "accepted" :
				   "sent");
    }
}

/* ---- CLI ------------------------------------------------------------- */

static clib_error_t *
bgp_plist_entry_check (bgp_plist_entry_t *e)
{
  u8 max = e->prefix.is_ip6 ? 128 : 32, len = e->prefix.len;

  if (len > max || (e->ge && (e->ge < len || e->ge > max)) ||
      (e->le && (e->le < clib_max (len, e->ge) || e->le > max)))
    return clib_error_return (0, "need len <= ge <= le <= %u", max);
  return 0;
}

/* Add, replace or delete an entry of a named list: every kind has name, and
 * entries with seq, in that order. Evaluates to 0 if a delete found nothing.
 * seq ~0: every entry, and the list. free_entry: what frees the entry x. */
#define bgp_policy_list_update(lists, l, lname, is_add, e, is_pfx, free_entry)                     \
  ({                                                                                               \
    typeof (&(l)->entries[0]) x __clib_unused = 0;                                                 \
    u32 n_;                                                                                        \
    u8 found_ = is_add;                                                                            \
    bgp_main_thread_lock ();                                                                       \
    for (int i_ = l ? (int) vec_len ((l)->entries) - 1 : -1; i_ >= 0; i_--)                        \
      if ((e).seq == ~0 || (l)->entries[i_].seq == (e).seq)                                        \
	{                                                                                          \
	  x = &(l)->entries[i_];                                                                   \
	  free_entry;                                                                              \
	  vec_delete ((l)->entries, 1, i_);                                                        \
	  found_ = 1;                                                                              \
	}                                                                                          \
    if (is_add)                                                                                    \
      {                                                                                            \
	if (!l)                                                                                    \
	  {                                                                                        \
	    vec_add2 (lists, l, 1);                                                                \
	    /* vec_add2 does not zero: vec_del1 left a stale copy of a list                        \
	     * (with its freed vectors) past the end */                                            \
	    clib_memset (l, 0, sizeof (*(l)));                                                     \
	    (l)->name = vec_dup (lname);                                                           \
	  }                                                                                        \
	for (n_ = 0; n_ < vec_len ((l)->entries); n_++)                                            \
	  if ((l)->entries[n_].seq > (e).seq)                                                      \
	    break;                                                                                 \
	vec_insert_elts ((l)->entries, &(e), 1, n_);                                               \
      }                                                                                            \
    else if ((e).seq == ~0)                                                                        \
      {                                                                                            \
	vec_free ((l)->name);                                                                      \
	vec_free ((l)->entries);                                                                   \
	vec_del1 (lists, (l) - (lists));                                                           \
	found_ = 1;                                                                                \
      }                                                                                            \
    if (found_)                                                                                    \
      bgp_policy_list_changed (lname, is_pfx);                                                     \
    bgp_main_thread_unlock ();                                                                     \
    found_;                                                                                        \
  })

#define BGP_POLICY_LIST_RESULT(found, seq)                                                         \
  ((found) ? 0 : clib_error_return (0, "seq %u not found", seq))

/* The entry with this sequence number, or every one (the list too) with
 * seq ~0, is deleted when !is_add. */
clib_error_t *
bgp_ctl_prefix_list (u8 is_add, u8 *name, bgp_plist_entry_t *entry)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_plist_entry_t e = *entry;
  bgp_prefix_list_t *l = bgp_plist_find (name);
  clib_error_t *err;

  if (!vec_len (name))
    return clib_error_return (0, "prefix-list name required");
  if (!is_add && !l)
    return clib_error_return (0, "prefix-list %v not found", name);
  if (is_add && e.seq == ~0)
    return clib_error_return (0, "seq required");
  if (is_add && (err = bgp_plist_entry_check (&e)))
    return err;

  e.permit = e.permit != 0;
  if (is_add && e.prefix.is_ip6)
    ip6_address_normalize (&e.prefix.addr.ip6, e.prefix.len);
  else if (is_add)
    ip4_address_normalize (&e.prefix.addr.ip4, e.prefix.len);
  return BGP_POLICY_LIST_RESULT (
    bgp_policy_list_update (bm->prefix_lists, l, name, is_add, e, 1, (void) 0), e.seq);
}

/* As bgp_ctl_prefix_list. Takes entry->comms (none: any route). */
clib_error_t *
bgp_ctl_community_list (u8 is_add, u8 *name, bgp_clist_entry_t *entry)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_clist_entry_t e = *entry;
  bgp_community_list_t *l = bgp_clist_find (name);
  clib_error_t *err = 0;

  if (!vec_len (name))
    err = clib_error_return (0, "community-list name required");
  else if (!is_add && !l)
    err = clib_error_return (0, "community-list %v not found", name);
  else if (is_add && e.seq == ~0)
    err = clib_error_return (0, "seq required");
  if (err)
    {
      vec_free (e.comms);
      return err;
    }

  e.permit = e.permit != 0;
  if (!is_add)
    vec_free (e.comms);
  return BGP_POLICY_LIST_RESULT (
    bgp_policy_list_update (bm->community_lists, l, name, is_add, e, 0, vec_free (x->comms)),
    e.seq);
}

/* name 0: none */
clib_error_t *
bgp_ctl_peer_filter (ip46_address_t *addr, u8 is_ip6, u8 in, bgp_policy_kind_t kind, u8 *name)
{
  BGP_GET_PEER (peer, addr);
  u8 **slot;
  if (kind != BGP_POLICY_PREFIX_LIST && kind != BGP_POLICY_COMMUNITY_LIST &&
      kind != BGP_POLICY_ROUTE_POLICY)
    return clib_error_return (0, "a filter is a prefix-list, community-list "
				 "or route-policy");
  slot = &peer->filters[is_ip6 != 0][in != 0][kind];
  bgp_main_thread_lock ();
  vec_free (*slot);
  if (vec_len (name))
    *slot = vec_dup (name);
  bgp_policy_update_in_use ();
  bgp_policy_apply (peer, is_ip6 != 0, in, !in);
  bgp_main_thread_unlock ();
  return 0;
}

/* The parsers of the list commands serve the CLI (check 0), and the startup
 * configuration, which only checks an entry (check 1: nothing is stored, and
 * "del" is refused). */
/* <prefix>/<len> of either family; the length is checked later */
static uword
unformat_bgp_pfx (unformat_input_t *input, va_list *args)
{
  bgp_pfx_t *p = va_arg (*args, bgp_pfx_t *);
  u32 *len = va_arg (*args, u32 *);

  clib_memset (p, 0, sizeof (*p));
  if (unformat (input, "%U/%u", unformat_ip4_address, &p->addr.ip4, len))
    return 1;
  p->is_ip6 = 1;
  return unformat (input, "%U/%u", unformat_ip6_address, &p->addr.ip6, len);
}

static clib_error_t *
bgp_prefix_list_parse (unformat_input_t *input, u8 check)
{
  bgp_plist_entry_t e = { 0 };
  u8 *name = 0, del = 0, action = 0;
  u32 seq = ~0, len = 0, ge = 0, le = 0;
  clib_error_t *err = 0;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "prefix-list name required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "seq %u", &seq))
	;
      else if (unformat (input, "permit %U", unformat_bgp_pfx, &e.prefix, &len))
	action = 2;
      else if (unformat (input, "deny %U", unformat_bgp_pfx, &e.prefix, &len))
	action = 1;
      else if (unformat (input, "ge %u", &ge))
	;
      else if (unformat (input, "le %u", &le))
	;
      else if (unformat (input, "del"))
	del = 1;
      else
	{
	  err = bgp_cli_unknown (input);
	  goto done;
	}
    }

  if (!del && (seq == ~0 || !action))
    {
      err = clib_error_return (0, "seq <n> and permit|deny <prefix> "
				  "required");
      goto done;
    }
  if (!del && (len > 128 || ge > 128 || le > 128))
    {
      err = clib_error_return (0, "need len <= ge <= le <= %u", e.prefix.is_ip6 ? 128 : 32);
      goto done;
    }
  e.seq = seq;
  e.permit = action == 2;
  e.prefix.len = len;
  e.ge = ge;
  e.le = le;
  if (!check)
    err = bgp_ctl_prefix_list (!del, name, &e);
  else
    err = del ? clib_error_return (0, "del not allowed here") : bgp_plist_entry_check (&e);
done:
  vec_free (name);
  return err;
}

BGP_CLI (bgp_prefix_list_command, "bgp prefix-list",
	 "bgp prefix-list <name> seq <n> permit|deny <prefix/len> "
	 "[ge <n>] [le <n>] | <name> [seq <n>] del")
{
  return bgp_prefix_list_parse (input, 0);
}

static uword
unformat_bgp_community (unformat_input_t *input, va_list *args)
{
  u32 *c = va_arg (*args, u32 *);
  u32 a, b;

  if (unformat (input, "no-export"))
    *c = BGP_COMM_NO_EXPORT;
  else if (unformat (input, "no-advertise"))
    *c = BGP_COMM_NO_ADVERTISE;
  else if (unformat (input, "%u:%u", &a, &b) && a <= 0xFFFF && b <= 0xFFFF)
    *c = (a << 16) | b;
  else
    return 0;
  return 1;
}

static clib_error_t *
bgp_community_list_parse (unformat_input_t *input, u8 check)
{
  bgp_clist_entry_t e = { 0 };
  u8 *name = 0, del = 0, action = 0, any = 0;
  u32 seq = ~0, c;
  clib_error_t *err = 0;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "community-list name required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "seq %u", &seq))
	;
      else if (unformat (input, "permit"))
	action = 2;
      else if (unformat (input, "deny"))
	action = 1;
      else if (unformat (input, "any"))
	any = 1;
      else if (unformat (input, "del"))
	del = 1;
      else if (action && unformat (input, "%U", unformat_bgp_community, &c))
	vec_add1 (e.comms, c);
      else
	{
	  err = bgp_cli_unknown (input);
	  goto done;
	}
    }

  if (!del && (seq == ~0 || !action || (!any && !vec_len (e.comms))))
    {
      err = clib_error_return (0, "seq <n> and permit|deny "
				  "<communities>|any required");
      goto done;
    }
  e.seq = seq;
  e.permit = action == 2;
  if (any)
    vec_reset_length (e.comms);
  if (check)
    err = del ? clib_error_return (0, "del not allowed here") : 0;
  else
    {
      err = bgp_ctl_community_list (!del, name, &e);
      e.comms = 0;
    }
done:
  vec_free (e.comms);
  vec_free (name);
  return err;
}

BGP_CLI (bgp_community_list_command, "bgp community-list",
	 "bgp community-list <name> seq <n> permit|deny "
	 "<asn:val|no-export|no-advertise>... | any | <name> [seq <n>] "
	 "del")
{
  return bgp_community_list_parse (input, 0);
}

BGP_CLI (bgp_peer_filter_command, "bgp peer filter",
	 "bgp peer filter <addr> [ipv4-unicast|ipv6-unicast] in|out "
	 "prefix-list|community-list|route-policy <name>|none")
{
  ip46_address_t addr;
  bgp_policy_kind_t kind;
  clib_error_t *err;
  u8 *name = 0, in, is_ip6;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  is_ip6 = unformat (input, "ipv6-unicast") != 0;
  if (!is_ip6)
    (void) unformat (input, "ipv4-unicast");
  if (unformat (input, "in"))
    in = 1;
  else if (unformat (input, "out"))
    in = 0;
  else
    return clib_error_return (0, "in or out required");
  if (unformat (input, "prefix-list"))
    kind = BGP_POLICY_PREFIX_LIST;
  else if (unformat (input, "community-list"))
    kind = BGP_POLICY_COMMUNITY_LIST;
  else if (unformat (input, "route-policy"))
    kind = BGP_POLICY_ROUTE_POLICY;
  else
    return clib_error_return (0, "prefix-list, community-list or "
				 "route-policy required");
  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "list name (or none) required");
  if (vec_len (name) == 4 && !memcmp (name, "none", 4))
    vec_free (name);
  err = bgp_ctl_peer_filter (&addr, is_ip6, in, kind, name);
  vec_free (name);
  return err;
}

static u8 *
format_bgp_filter_name (u8 *s, va_list *va)
{
  bgp_policy_kind_t kind = va_arg (*va, int);
  u8 *name = va_arg (*va, u8 *);

  if (!name)
    return format (s, "-");
  s = format (s, "%v", name);
  if (kind == BGP_POLICY_PREFIX_LIST	? !bgp_plist_find (name) :
      kind == BGP_POLICY_COMMUNITY_LIST ? !bgp_clist_find (name) :
					  !bgp_rpol_find (name))
    s = format (s, " (not defined: denies every route)");
  return s;
}

/* For "show bgp peer" */
void
bgp_policy_show_peer (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    for (int in = 1; in >= 0; in--)
      {
	u8 **f = peer->filters[is_ip6][in];
	const char *af = is_ip6 ? "IPv6 " : "", *dir = in ? "in" : "out";

	if (f[BGP_POLICY_ROUTE_POLICY])
	  vlib_cli_output (vm, "    %sRoute-policy %s: %U", af, dir, format_bgp_filter_name,
			   BGP_POLICY_ROUTE_POLICY, f[BGP_POLICY_ROUTE_POLICY]);
	if (f[BGP_POLICY_PREFIX_LIST] || f[BGP_POLICY_COMMUNITY_LIST])
	  vlib_cli_output (vm, "    %sFilter %s: prefix-list %U, community-list %U", af, dir,
			   format_bgp_filter_name, BGP_POLICY_PREFIX_LIST,
			   f[BGP_POLICY_PREFIX_LIST], format_bgp_filter_name,
			   BGP_POLICY_COMMUNITY_LIST, f[BGP_POLICY_COMMUNITY_LIST]);
      }
  bgp_policy_show_missing (vm, peer);
}

/* For "show bgp peer" */
void
bgp_policy_show_missing (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      const char *af = is_ip6 ? "IPv6" : "IPv4";

      if (!(is_ip6 ? peer->afi_ipv6_unicast : peer->afi_ipv4_unicast))
	continue;
      if (bgp_policy_missing (peer, is_ip6, 1))
	vlib_cli_output (vm,
			 "    No inbound filter on eBGP: no %s unicast route is "
			 "accepted (RFC 8212)",
			 af);
      if (bgp_policy_missing (peer, is_ip6, 0))
	vlib_cli_output (vm,
			 "    No outbound filter on eBGP: no %s unicast route is "
			 "sent (RFC 8212)",
			 af);
    }
}

/* Entries as the commands take them: "seq 10 permit 10.0.0.0/8 le 24" */
u8 *
format_bgp_plist_entry (u8 *s, va_list *args)
{
  bgp_plist_entry_t *e = va_arg (*args, bgp_plist_entry_t *);

  s = format (s, "seq %u %s %U/%u", e->seq, e->permit ? "permit" : "deny", format_ip46_address,
	      &e->prefix.addr, e->prefix.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, e->prefix.len);
  if (e->ge)
    s = format (s, " ge %u", e->ge);
  if (e->le)
    s = format (s, " le %u", e->le);
  return s;
}

u8 *
format_bgp_clist_entry (u8 *s, va_list *args)
{
  bgp_clist_entry_t *e = va_arg (*args, bgp_clist_entry_t *);
  u32 *c;

  s = format (s, "seq %u %s", e->seq, e->permit ? "permit" : "deny");
  vec_foreach (c, e->comms)
    s = format (s, " %u:%u", *c >> 16, *c & 0xFFFF);
  return vec_len (e->comms) ? s : format (s, " any");
}

u8 *
format_bgp_aspath_entry (u8 *s, va_list *args)
{
  bgp_aspath_entry_t *e = va_arg (*args, bgp_aspath_entry_t *);

  return format (s, "seq %u %s %v", e->seq, e->permit ? "permit" : "deny", e->src);
}

u8 *
format_bgp_rpol_entry (u8 *s, va_list *args)
{
  bgp_rpol_entry_t *e = va_arg (*args, bgp_rpol_entry_t *);
  u32 *c;

  s = format (s, "seq %u %s", e->seq, e->permit ? "permit" : "deny");
  if (e->m_plist)
    s = format (s, " match prefix-list %v", e->m_plist);
  if (e->m_clist)
    s = format (s, " match community-list %v", e->m_clist);
  if (e->m_aslist)
    s = format (s, " match as-path-list %v", e->m_aslist);
  if (e->m_rpki)
    s = format (s, " match rpki %U", format_bgp_rpki_state, e->m_rpki - 1);
  if (e->set_lp)
    s = format (s, " set local-pref %u", e->lp);
  if (e->set_med)
    s = format (s, " set med %u", e->med);
  if (e->prepend_n)
    s = format (s, " set as-path prepend %u %u", e->prepend_as, e->prepend_n);
  if (e->nh_kind == BGP_POLICY_NH_ADDRESS)
    s = format (s, " set next-hop %U", format_bgp_addr, &e->nh);
  else if (e->nh_kind)
    s = format (s, " set next-hop %s",
		e->nh_kind == BGP_POLICY_NH_SELF ? "self" :
		e->nh_kind == BGP_POLICY_NH_PEER ? "peer-address" :
						   "unchanged");
  if (e->comm_none)
    s = format (s, " set community none");
  if (vec_len (e->comm_add))
    {
      s = format (s, " set community add");
      vec_foreach (c, e->comm_add)
	s = format (s, " %u:%u", *c >> 16, *c & 0xFFFF);
    }
  if (vec_len (e->comm_del))
    {
      s = format (s, " set community delete");
      vec_foreach (c, e->comm_del)
	s = format (s, " %u:%u", *c >> 16, *c & 0xFFFF);
    }
  return s;
}

/* Returns how many there are */
static u32
bgp_show_lists (vlib_main_t *vm)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_prefix_list_t *pl;
  bgp_plist_entry_t *pe;
  bgp_community_list_t *cl;
  bgp_clist_entry_t *ce;
  u32 n_shown = 0;

  vec_foreach (pl, bm->prefix_lists)
    {
      if (n_shown++)
	bgp_show_blank (vm);
      vlib_cli_output (vm, "prefix-list %v", pl->name);
      vec_foreach (pe, pl->entries)
	vlib_cli_output (vm, "  %U", format_bgp_plist_entry, pe);
    }
  vec_foreach (cl, bm->community_lists)
    {
      if (n_shown++)
	bgp_show_blank (vm);
      vlib_cli_output (vm, "community-list %v", cl->name);
      vec_foreach (ce, cl->entries)
	vlib_cli_output (vm, "  %U", format_bgp_clist_entry, ce);
    }
  return n_shown;
}

BGP_CLI (bgp_show_lists_command, "show bgp lists", "show bgp lists")
{
  if (!bgp_show_lists (vm))
    vlib_cli_output (vm, "No prefix-lists or community-lists");
  return 0;
}

/* ---- AS-path lists and route-policies: CLI ---------------------------- */

/* "_": an AS boundary (start, end or a space), as in other BGP speakers */
static u8 *
bgp_aspath_regex (u8 *src)
{
  u8 *re = 0, *c;
  vec_foreach (c, src)
    if (*c == '_')
      re = format (re, "(^| |$)");
    else
      vec_add1 (re, *c);
  vec_add1 (re, 0);
  return re;
}

static clib_error_t *
bgp_aspath_compile (u8 *regex, regex_t *re)
{
  u8 *src = bgp_aspath_regex (regex);
  int rc = regcomp (re, (char *) src, REG_EXTENDED | REG_NOSUB);

  vec_free (src);
  return rc ? clib_error_return (0, "bad regular expression '%v'", regex) : 0;
}

/* As bgp_ctl_prefix_list */
clib_error_t *
bgp_ctl_aspath_list (u8 is_add, u8 *name, u32 seq, u8 permit, u8 *regex)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_aspath_list_t *l = bgp_aslist_find (name);
  bgp_aspath_entry_t e = { .seq = seq, .permit = permit != 0 };

  if (!vec_len (name))
    return clib_error_return (0, "as-path-list name required");
  if (!is_add && !l)
    return clib_error_return (0, "as-path-list %v not found", name);
  if (is_add)
    {
      clib_error_t *err;

      if (seq == ~0 || !vec_len (regex))
	return clib_error_return (0, "seq and a regular expression required");
      if ((err = bgp_aspath_compile (regex, &e.re)))
	return err;
      e.src = vec_dup (regex);
    }

  return BGP_POLICY_LIST_RESULT (bgp_policy_list_update (bm->aspath_lists, l, name, is_add, e, 0, ({
							   regfree (&x->re);
							   vec_free (x->src);
							 })),
				 seq);
}

static clib_error_t *
bgp_aspath_list_parse (unformat_input_t *input, u8 check)
{
  u8 *name = 0, *src = 0, del = 0, action = 0;
  u32 seq = ~0;
  clib_error_t *err = 0;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "as-path-list name required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "seq %u", &seq))
	;
      else if (!action && unformat (input, "permit %v", &src))
	action = 2;
      else if (!action && unformat (input, "deny %v", &src))
	action = 1;
      else if (unformat (input, "del"))
	del = 1;
      else
	{
	  err = bgp_cli_unknown (input);
	  goto done;
	}
    }
  if (!del && (seq == ~0 || !action))
    {
      err = clib_error_return (0, "seq <n> and permit|deny <regex> required");
      goto done;
    }
  if (!check)
    err = bgp_ctl_aspath_list (!del, name, seq, action == 2, src);
  else if (del)
    err = clib_error_return (0, "del not allowed here");
  else
    {
      regex_t re;
      if (!(err = bgp_aspath_compile (src, &re)))
	regfree (&re);
    }
done:
  vec_free (src);
  vec_free (name);
  return err;
}

BGP_CLI (bgp_aspath_list_command, "bgp as-path-list",
	 "bgp as-path-list <name> seq <n> permit|deny <regex> | "
	 "<name> [seq <n>] del  (regex on \"65001 65002\"; _ = AS "
	 "boundary)")
{
  return bgp_aspath_list_parse (input, 0);
}

static void
bgp_rpol_entry_free (bgp_rpol_entry_t *e)
{
  vec_free (e->m_plist);
  vec_free (e->m_clist);
  vec_free (e->m_aslist);
  vec_free (e->comm_add);
  vec_free (e->comm_del);
}

static clib_error_t *
bgp_rpol_entry_check (bgp_rpol_entry_t *e)
{
  if (e->m_rpki > BGP_RPKI_INVALID + 1)
    return clib_error_return (0, "unknown rpki state");
  if (e->nh_kind >= BGP_POLICY_NH_N)
    return clib_error_return (0, "unknown next hop type");
  /* AS 0 in an AS_PATH is malformed (RFC 7607): peers would drop the routes */
  if (e->prepend_n && !e->prepend_as)
    return clib_error_return (0, "AS 0 cannot be prepended");
  u8 b0 = e->nh.ip4.as_u8[0];
  if (e->nh_kind == BGP_POLICY_NH_ADDRESS &&
      (ip46_address_is_ip4 (&e->nh) ?
	 !b0 || b0 == 127 || b0 >= 224 :
	 ip6_address_is_multicast (&e->nh.ip6) || ip6_address_is_link_local_unicast (&e->nh.ip6) ||
	   bgp_addr_is_mapped (&e->nh.ip6)))
    return clib_error_return (0, "next hop %U is not a global unicast address", format_bgp_addr,
			      &e->nh);
  return 0;
}

/* As bgp_ctl_prefix_list. Takes the entry's vectors. */
clib_error_t *
bgp_ctl_route_policy (u8 is_add, u8 *name, bgp_rpol_entry_t *entry)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rpol_entry_t e = *entry;
  bgp_route_policy_t *l = bgp_rpol_find (name);
  clib_error_t *err = 0;

  if (!vec_len (name))
    err = clib_error_return (0, "route-policy name required");
  else if (!is_add && !l)
    err = clib_error_return (0, "route-policy %v not found", name);
  else if (is_add && e.seq == ~0)
    err = clib_error_return (0, "seq required");
  else if (is_add)
    err = bgp_rpol_entry_check (&e);
  if (err)
    {
      bgp_rpol_entry_free (&e);
      return err;
    }

  if (!is_add)
    bgp_rpol_entry_free (&e);
  e.permit = e.permit != 0;
  e.prepend_n = clib_min (e.prepend_n, 16);
  if (e.nh_kind != BGP_POLICY_NH_ADDRESS)
    ip46_address_reset (&e.nh);
  return BGP_POLICY_LIST_RESULT (
    bgp_policy_list_update (bm->route_policies, l, name, is_add, e, 0, bgp_rpol_entry_free (x)),
    e.seq);
}

static clib_error_t *
bgp_route_policy_parse (unformat_input_t *input, u8 check)
{
  bgp_rpol_entry_t e = { 0 };
  u8 *name = 0, del = 0, action = 0;
  u32 seq = ~0, v, n, c;
  clib_error_t *err = 0;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "route-policy name required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "seq %u", &seq))
	;
      else if (unformat (input, "permit"))
	action = 2;
      else if (unformat (input, "deny"))
	action = 1;
      else if (unformat (input, "del"))
	del = 1;
      else if (unformat (input, "match prefix-list %v", &e.m_plist))
	;
      else if (unformat (input, "match community-list %v", &e.m_clist))
	;
      else if (unformat (input, "match rpki valid"))
	e.m_rpki = BGP_RPKI_VALID + 1;
      else if (unformat (input, "match rpki invalid"))
	e.m_rpki = BGP_RPKI_INVALID + 1;
      else if (unformat (input, "match rpki not-found"))
	e.m_rpki = BGP_RPKI_NOT_FOUND + 1;
      else if (unformat (input, "match as-path-list %v", &e.m_aslist))
	;
      else if (unformat (input, "set local-pref %u", &v))
	e.set_lp = 1, e.lp = v;
      else if (unformat (input, "set med %u", &v))
	e.set_med = 1, e.med = v;
      else if (unformat (input, "set as-path prepend %u %u", &v, &n))
	e.prepend_as = v, e.prepend_n = clib_min (n, 16);
      else if (unformat (input, "set as-path prepend %u", &v))
	e.prepend_as = v, e.prepend_n = 1;
      else if (unformat (input, "set next-hop self"))
	e.nh_kind = BGP_POLICY_NH_SELF;
      else if (unformat (input, "set next-hop unchanged"))
	e.nh_kind = BGP_POLICY_NH_UNCHANGED;
      else if (unformat (input, "set next-hop peer-address"))
	e.nh_kind = BGP_POLICY_NH_PEER;
      else if (unformat (input, "set next-hop %U", unformat_bgp_addr, &e.nh))
	e.nh_kind = BGP_POLICY_NH_ADDRESS;
      else if (unformat (input, "set community none"))
	e.comm_none = 1;
      else if (unformat (input, "set community add"))
	while (unformat (input, "%U", unformat_bgp_community, &c))
	  vec_add1 (e.comm_add, c);
      else if (unformat (input, "set community delete"))
	while (unformat (input, "%U", unformat_bgp_community, &c))
	  vec_add1 (e.comm_del, c);
      else
	{
	  err = bgp_cli_unknown (input);
	  goto done;
	}
    }
  if (!del && (seq == ~0 || !action))
    {
      err = clib_error_return (0, "seq <n> and permit|deny required");
      goto done;
    }
  e.seq = seq;
  e.permit = action == 2;

  if (check)
    err = del ? clib_error_return (0, "del not allowed here") : bgp_rpol_entry_check (&e);
  else
    {
      err = bgp_ctl_route_policy (!del, name, &e);
      clib_memset (&e, 0, sizeof (e)); /* taken */
    }
done:
  bgp_rpol_entry_free (&e);
  vec_free (name);
  return err;
}

BGP_CLI (bgp_route_policy_command, "bgp route-policy",
	 "bgp route-policy <name> seq <n> permit|deny [match prefix-list|"
	 "community-list|as-path-list <name>] [match rpki valid|invalid|"
	 "not-found] [set local-pref <n>] [set med <n>] "
	 "[set next-hop <address>|self|unchanged|peer-address] "
	 "[set as-path prepend <asn> [<count>]] [set community add|delete "
	 "<comm>...] [set community none] | <name> [seq <n>] del")
{
  return bgp_route_policy_parse (input, 0);
}

/* Startup configuration: is "<name> seq <n> ..." an entry of this kind? */
clib_error_t *
bgp_policy_check_entry (bgp_policy_kind_t kind, u8 *line)
{
  unformat_input_t in;
  clib_error_t *err;

  unformat_init_string (&in, (char *) line, vec_len (line));
  err = kind == BGP_POLICY_PREFIX_LIST	  ? bgp_prefix_list_parse (&in, 1) :
	kind == BGP_POLICY_COMMUNITY_LIST ? bgp_community_list_parse (&in, 1) :
	kind == BGP_POLICY_ROUTE_POLICY	  ? bgp_route_policy_parse (&in, 1) :
					    bgp_aspath_list_parse (&in, 1);
  unformat_free (&in);
  return err;
}

BGP_CLI (bgp_show_policies_command, "show bgp policy",
	 "show bgp policy  (lists and route-policies)")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_aspath_list_t *al;
  bgp_aspath_entry_t *ae;
  bgp_route_policy_t *rp;
  bgp_rpol_entry_t *e;
  u32 n_shown;

  n_shown = bgp_show_lists (vm);
  vec_foreach (al, bm->aspath_lists)
    {
      if (n_shown++)
	bgp_show_blank (vm);
      vlib_cli_output (vm, "as-path-list %v", al->name);
      vec_foreach (ae, al->entries)
	vlib_cli_output (vm, "  %U", format_bgp_aspath_entry, ae);
    }
  vec_foreach (rp, bm->route_policies)
    {
      if (n_shown++)
	bgp_show_blank (vm);
      vlib_cli_output (vm, "route-policy %v", rp->name);
      vec_foreach (e, rp->entries)
	vlib_cli_output (vm, "  %U", format_bgp_rpol_entry, e);
    }
  if (!n_shown)
    vlib_cli_output (vm, "No lists or route-policies");
  return 0;
}
