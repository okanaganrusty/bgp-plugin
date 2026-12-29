/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Peer groups and dynamic neighbors.
 *
 * A peer group is a named template: the options of "bgp peer add" (without
 * the address) and per-peer settings, each written as a "bgp peer" command
 * without "bgp peer" and the address:
 *
 *   bgp peer-group LEAVES remote-as 65010 mode passive
 *   bgp peer-group LEAVES config route-reflector-client on
 *   bgp peer-group LEAVES config filter route-policy in LEAF-IN
 *   bgp peer-group LEAVES member 10.0.0.2
 *   bgp listen range 10.1.0.0/16 peer-group LEAVES limit 100
 *
 * A member is an ordinary peer: "bgp peer add remote <addr> <options>", then
 * "bgp peer <verb> <addr> <rest>" for each setting. A setting added to the
 * group goes to every member at once, and replaces an earlier one of the same
 * kind. A member can still have settings of its own; a later group setting of
 * the same kind replaces them.
 *
 * Dynamic neighbors: a connection from an address that is not a peer, in a
 * listen range, makes a passive member of the range's group (bgp_accept_evt).
 * It is deleted, routes and all, when its session ends (bgp_peer_group_tick).
 */
#include <bgp_evpn/bgp.h>

extern vlib_node_registration_t bgp_process_node;

static bgp_peer_group_t *
bgp_peer_group_get (u8 *name)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_group_t *g;

  vec_foreach (g, bm->peer_groups)
    if (vec_len (g->name) == vec_len (name) && !memcmp (g->name, name, vec_len (name)))
      return g;
  return 0;
}

#define BGP_GET_GROUP(g, name)                                                                     \
  bgp_peer_group_t *g = bgp_peer_group_get (name);                                                 \
  if (!g)                                                                                          \
  return clib_error_return (0, "no such peer group: %v", name)

/* Deletes a peer; nothing to report if it fails */
static void
bgp_peer_group_drop (ip46_address_t *addr)
{
  clib_error_t *err = bgp_ctl_peer_delete (addr);
  clib_error_free (err);
}

/* Runs one CLI line; the error, if any, with shown (0: the line) */
static clib_error_t *
bgp_peer_group_run (u8 *line, u8 *shown)
{
  unformat_input_t in;
  u8 *out = 0;
  clib_error_t *err = 0;
  int rv;

  vec_add1 (line, 0);
  unformat_init_string (&in, (char *) line, vec_len (line) - 1);
  rv = vlib_cli_input (vlib_get_main (), &in, bgp_cli_capture, (uword) &out);
  unformat_free (&in);
  if (rv)
    {
      vec_dec_len (line, 1);
      err = clib_error_return (0, "'%U': %v", format_bgp_cfg_line, shown ? shown : line, out);
    }
  vec_free (out);
  vec_free (line);
  return err;
}

/* "bgp peer <verb> <addr> <rest>" for the setting "<verb> <rest>" */
static clib_error_t *
bgp_peer_group_apply_line (u8 *setting, ip46_address_t *addr, u8 *shown)
{
  u8 *sp = memchr (setting, ' ', vec_len (setting));
  u32 n = sp ? sp - setting : vec_len (setting);

  u8 *line = format (0, "bgp peer %.*s %U", n, setting, format_bgp_addr, addr);

  vec_add (line, setting + n, vec_len (setting) - n);
  return bgp_peer_group_run (line, shown);
}

u32
bgp_peer_group_members (bgp_peer_group_t *g, u8 dynamic_only)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *p;
  u32 n = 0, gi = g - bm->peer_groups + 1;

  vec_foreach (p, bm->peers)
    n += p->group == gi && (!dynamic_only || p->dynamic);
  return n;
}

/* The group's settings for a member; on a failure the member goes */
static clib_error_t *
bgp_peer_group_apply (bgp_peer_group_t *g, ip46_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 gi = g - bm->peer_groups + 1, i;
  clib_error_t *err;

  /* a setting may change the group vector (it does not now): by index */
  for (i = 0; i < vec_len (bm->peer_groups[gi - 1].settings); i++)
    if ((err = bgp_peer_group_apply_line (bm->peer_groups[gi - 1].settings[i], addr, 0)))
      {
	bgp_peer_group_drop (addr);
	return err;
      }
  return 0;
}

/* A new member: the peer is made and every setting applied, or nothing is.
 * A dynamic neighbor is made in bgp_accept_evt, an RPC: CLI commands need a
 * process, so its settings follow in bgp-process (bgp_peer_group_pending),
 * and then the session */
static clib_error_t *
bgp_peer_group_join (bgp_peer_group_t *g, ip46_address_t *addr, u8 dynamic)
{
  u32 gi = g - bgp_get_main ()->peer_groups + 1;
  bgp_ctl_peer_t a;
  unformat_input_t in;
  clib_error_t *err;

  unformat_init_vector (&in, format (0, "%v remote %U%s", g->options, format_bgp_addr, addr,
				     dynamic ? " mode passive" : ""));
  err = bgp_peer_add_unformat (&in, &a);
  unformat_free (&in);
  a.dynamic = dynamic;
  if (err || (err = bgp_ctl_peer_add (&a)))
    return err;
  bgp_peer_lookup (addr)->group = gi;
  if (dynamic)
    {
      /* passive: the session is the connection being accepted */
      bgp_peer_lookup (addr)->enabled = 1;
      return 0;
    }
  if ((err = bgp_peer_group_apply (g, addr)))
    return err;
  /* Started now, like "bgp peer enable"; with BGP disabled, by it later */
  if (bgp_is_enabled () && (err = bgp_ctl_peer_enable (addr, 1)))
    {
      bgp_peer_group_drop (addr);
      return err;
    }
  return 0;
}

static void
bgp_peer_group_base_free (bgp_peer_group_t *g)
{
  bgp_tcp_key_t *k;

  for (int i = 0; i < 2; i++)
    if (g->base[i])
      {
	for (int f = 0; f < 2 * 2 * 4; f++)
	  vec_free (g->base[i]->filters[f / 8][f / 4 % 2][f % 4]);
	vec_foreach (k, g->base[i]->tcp_keys)
	  bgp_auth_key_free (k);
	vec_free (g->base[i]->tcp_keys);
	clib_mem_free (g->base[i]);
	g->base[i] = 0;
      }
}

/* A copy of a peer's configuration, for bgp_peer_group_base_free */
static bgp_peer_config_t *
bgp_peer_group_base_copy (bgp_peer_config_t *peer)
{
  bgp_peer_config_t *c = clib_mem_alloc (sizeof (*c));
  bgp_tcp_key_t *k;

  *c = *peer;
  c->shutdown_tx = c->shutdown_rx = 0;
  for (int f = 0; f < 2 * 2 * 4; f++)
    c->filters[f / 8][f / 4 % 2][f % 4] = vec_dup (peer->filters[f / 8][f / 4 % 2][f % 4]);
  c->tcp_keys = vec_dup (peer->tcp_keys);
  vec_foreach (k, c->tcp_keys)
    k->secret = vec_dup (k->secret);
  return c;
}

/* A member with these options, these settings and then this new one (0: none):
 * a peer that nobody sees, not enabled, dynamic (the listener does not change
 * for it), and gone before this returns. added: the options were taken. base: a
 * copy of its configuration. like: this member instead, with what it has of its
 * own that a setting can be refused for. */
static clib_error_t *
bgp_peer_group_probe (u8 *options, u8 **settings, u8 *setting, int is_ip6, u8 *added,
		      bgp_peer_config_t **base, ip46_address_t *like)
{
  static const ip46_address_t probe[2] = {
    { .pad = { 0, 0, 0 }, .ip4.as_u8 = { 240, 0, 0, 1 } },
    { .ip6.as_u8 = { [0] = 0x01, [15] = 1 } }, /* 100::1, RFC 6666 */
  };
  ip46_address_t addr = probe[is_ip6];
  bgp_peer_config_t *peer, *m;
  bgp_tcp_key_t *k;
  clib_error_t *err;
  unformat_input_t in;
  bgp_ctl_peer_t a;
  u8 **l;

  *added = 0;
  if (bgp_peer_lookup (&addr))
    return clib_error_return (0, "%U is a peer", format_bgp_addr, &addr);
  unformat_init_vector (&in, format (0, "%v remote %U", options, format_bgp_addr, &addr));
  err = bgp_peer_add_unformat (&in, &a);
  unformat_free (&in);
  a.dynamic = a.probe = 1;
  if (err)
    return err;
  bgp_main_thread_lock ();
  if (!(err = bgp_ctl_peer_add (&a)))
    {
      *added = 1;
      vec_foreach (l, settings)
	{
	  /* taken before; if not any more, it is not this one's fault */
	  clib_error_t *e = bgp_peer_group_apply_line (*l, &addr, *l);
	  clib_error_free (e);
	}
      if (like && (m = bgp_peer_lookup (like)) && (peer = bgp_peer_lookup (&addr)))
	{
	  peer->afi_ipv4_unicast = m->afi_ipv4_unicast;
	  peer->afi_ipv6_unicast = m->afi_ipv6_unicast;
	  peer->afi_l2vpn_evpn = m->afi_l2vpn_evpn;
	  peer->tcp_keys = vec_dup (m->tcp_keys);
	  vec_foreach (k, peer->tcp_keys)
	    k->secret = vec_dup (k->secret);
	}
      if (setting)
	err = bgp_peer_group_apply_line (setting, &addr, setting);
      if ((peer = bgp_peer_lookup (&addr)))
	{
	  if (base)
	    *base = bgp_peer_group_base_copy (peer);
	  bgp_peer_group_drop (&addr);
	}
    }
  bgp_main_thread_unlock ();
  return err;
}

/* What a new member would get now: for "show bgp config", which shows what a
 * member has of its own. 0: it can't be made. */
bgp_peer_config_t *
bgp_peer_group_base (bgp_peer_group_t *g, u8 is_ip6)
{
  u32 gi = g - bgp_get_main ()->peer_groups;
  bgp_peer_config_t *base = 0;
  clib_error_t *err;
  u8 added;

  if (g->base[is_ip6])
    return g->base[is_ip6];
  err = bgp_peer_group_probe (g->options, g->settings, 0, is_ip6, &added, &base, 0);
  clib_error_free (err);
  return bgp_get_main ()->peer_groups[gi].base[is_ip6] = base;
}

/* Would a member take these options and, after the settings, this new one (0:
 * none)? The group may be for one address family only, so either will do. */
static clib_error_t *
bgp_peer_group_try (u8 *options, u8 **settings, u8 *setting)
{
  clib_error_t *err = 0, *first = 0;
  u8 first_added = 0, added;

  for (int i = 0; i < 2; i++)
    {
      if (!(err = bgp_peer_group_probe (options, settings, setting, i, &added, 0, 0)))
	{
	  clib_error_free (first);
	  return 0;
	}
      /* The error of the family that got further */
      if (!first || (added && !first_added))
	{
	  clib_error_free (first);
	  first = err;
	  first_added = added;
	}
      else
	clib_error_free (err);
    }
  return first;
}

/* Would this member take the setting, with what it has of its own? */
static clib_error_t *
bgp_peer_group_try_member (ip46_address_t *member, u8 *setting)
{
  u8 *options = format (0, "remote-as 1"), added;
  clib_error_t *err, *e;

  err =
    bgp_peer_group_probe (options, 0, setting, !ip46_address_is_ip4 (member), &added, 0, member);
  vec_free (options);
  if (!err)
    return 0;
  e = clib_error_return (0, "member %U: %U", format_bgp_addr, member, format_clib_error, err);
  clib_error_free (err);
  return e;
}

clib_error_t *
bgp_ctl_peer_group_add_del (u8 *name, u8 *options, u8 is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_group_t *g = bgp_peer_group_get (name);
  bgp_listen_range_t *r;
  u8 **l;

  if (!vec_len (name))
    return clib_error_return (0, "peer group name required");
  if (!is_add)
    {
      if (!g)
	return clib_error_return (0, "no such peer group: %v", name);
      if (bgp_peer_group_members (g, 0))
	return clib_error_return (0, "peer group %v has members", name);
      vec_foreach (r, bm->listen_ranges)
	if (r->group == g - bm->peer_groups + 1)
	  return clib_error_return (0, "a listen range uses peer group %v", name);
      bgp_main_thread_lock ();
      vec_free (g->name);
      vec_free (g->options);
      vec_foreach (l, g->settings)
	vec_free (*l);
      vec_free (g->settings);
      bgp_peer_group_base_free (g);
      /* Members and ranges hold index + 1: renumber the ones after it */
      u32 gi = g - bm->peer_groups + 1;
      bgp_peer_config_t *p;
      vec_foreach (p, bm->peers)
	p->group -= p->group > gi;
      vec_foreach (r, bm->listen_ranges)
	r->group -= r->group > gi;
      vec_delete (bm->peer_groups, 1, gi - 1);
      bgp_main_thread_unlock ();
      return 0;
    }
  if (!options || !vec_len (options))
    return clib_error_return (0, "remote-as required");
  if (g && bgp_peer_group_members (g, 0))
    return clib_error_return (0,
			      "peer group %v has members: its 'bgp peer "
			      "add' options cannot change",
			      name);
  clib_error_t *err = bgp_peer_group_try (options, 0, 0);
  if (err)
    return err;
  bgp_main_thread_lock ();
  if (!g)
    {
      vec_add2 (bm->peer_groups, g, 1);
      g->name = vec_dup (name);
    }
  bgp_peer_group_base_free (g);
  vec_free (g->options);
  g->options = vec_dup (options);
  bgp_main_thread_unlock ();
  return 0;
}

/* The listener has the keys of the groups that listen ranges use */
static void
bgp_peer_group_keys_changed (u32 gi, u8 *setting)
{
  bgp_listen_range_t *r;

  if (!bgp_auth_is_key_setting (setting))
    return;
  vec_foreach (r, bgp_get_main ()->listen_ranges)
    if (r->group == gi)
      {
	bgp_listen_refresh ();
	return;
      }
}

/* A setting as it is kept: one space between words, and no "set " before a
 * single option ("set next-hop-self on" is "next-hop-self on"). */
static u8 *
bgp_peer_group_setting_canon (u8 *in)
{
  u8 *s = 0, *c;
  u32 words = 0;

  vec_foreach (c, in)
    {
      if (*c <= ' ')
	continue;
      words += c == in || c[-1] <= ' ';
      if (vec_len (s) && c[-1] <= ' ')
	vec_add1 (s, ' ');
      vec_add1 (s, *c);
    }
  if ((words == 2 || words == 3) && vec_len (s) > 4 && !memcmp (s, "set ", 4))
    vec_delete (s, 4, 0);
  return s;
}

static int
bgp_peer_group_same_verb (u8 *a, u8 *b)
{
  u32 na = vec_search (a, ' '), nb = vec_search (b, ' ');

  na = na == ~0 ? vec_len (a) : na;
  nb = nb == ~0 ? vec_len (b) : nb;
  return na == nb && !memcmp (a, b, na);
}

/* A setting that is one value: a new one replaces it. Others ("filter",
 * "tcp-ao", "max-routes") have one for each list, key or address family. */
static int
bgp_peer_group_one_value (u8 *setting)
{
  static const char *const verbs[] = {
    "allowas-in",
    "enforce-first-as",
    "extended-nexthop",
    "ipv4-unicast",
    "ipv6-unicast",
    "l2vpn-evpn",
    "local-as",
    "local-pref",
    "mode",
    "mrai",
    "next-hop-self",
    "password",
    "remove-private-as",
    "route-reflector-client",
    "soft-reconfiguration",
    "ttl-security",
    "update-source",
  };
  u32 n = vec_search (setting, ' ');

  n = n == ~0 ? vec_len (setting) : n;
  for (int i = 0; i < ARRAY_LEN (verbs); i++)
    if (n == strlen (verbs[i]) && !memcmp (setting, verbs[i], n))
      return 1;
  return 0;
}

/* Has the "set" line ("set local-pref 5 next-hop-self on") the option that the
 * setting is ("next-hop-self off")? */
static int
bgp_peer_group_set_has (u8 *line, u8 *setting)
{
  u32 n = vec_search (setting, ' ');

  n = n == ~0 ? vec_len (setting) : n;
  if (vec_len (line) < 4 || memcmp (line, "set ", 4))
    return 0;
  for (u32 i = 4; i + n <= vec_len (line); i++)
    if (line[i - 1] == ' ' && !memcmp (line + i, setting, n) &&
	(i + n == vec_len (line) || line[i + n] == ' '))
      return 1;
  return 0;
}

/* Can the setting later change what the setting s does? */
static int
bgp_peer_group_overrides (u8 *later, u8 *s)
{
  return bgp_peer_group_same_verb (later, s) || bgp_peer_group_set_has (later, s) ||
	 bgp_peer_group_set_has (s, later);
}

/* A setting for the group and all its members ("route-reflector-client on");
 * is_add 0 takes it out of the group, the members keep it */
clib_error_t *
bgp_ctl_peer_group_setting (u8 *name, u8 *setting, u8 is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  BGP_GET_GROUP (g, name);
  u32 gi = g - bm->peer_groups + 1, i, j;
  clib_error_t *err = 0;
  bgp_peer_config_t *p;
  ip46_address_t *addrs = 0, *a;

  setting = bgp_peer_group_setting_canon (setting);
  if (!vec_len (setting))
    return clib_error_return (0, "setting required");
  vec_foreach_index (i, g->settings)
    if (vec_is_equal (g->settings[i], setting))
      break;
  if (!is_add)
    {
      if (i == vec_len (g->settings))
	err = clib_error_return (0, "peer group %v has no setting '%U'", name, format_bgp_cfg_line,
				 setting);
      else
	{
	  vec_free (g->settings[i]);
	  vec_delete (g->settings, 1, i);
	  bgp_peer_group_base_free (g);
	  bgp_peer_group_keys_changed (gi, setting);
	}
      goto done;
    }
  if (i < vec_len (g->settings))
    {
      /* Nothing to do, unless another one came after it */
      for (j = i + 1; j < vec_len (g->settings); j++)
	if (bgp_peer_group_overrides (g->settings[j], setting))
	  break;
      if (j == vec_len (g->settings))
	goto done;
    }
  /* There may be no member to refuse it */
  if ((err = bgp_peer_group_try (g->options, g->settings, setting)))
    goto done;
  /* Members first: a setting that a member refuses is not kept, and no other
   * member gets it */
  vec_foreach (p, bm->peers)
    if (p->group == gi)
      vec_add1 (addrs, p->remote_addr);
  vec_foreach (a, addrs)
    if ((err = bgp_peer_group_try_member (a, setting)))
      goto done;
  vec_foreach (a, addrs)
    if ((err = bgp_peer_group_apply_line (setting, a, 0)))
      goto done;
  g = vec_elt_at_index (bm->peer_groups, gi - 1);
  /* It goes last, and what it replaces goes */
  for (i = vec_len (g->settings); i-- > 0;)
    if (vec_is_equal (g->settings[i], setting) ||
	(bgp_peer_group_one_value (setting) && bgp_peer_group_same_verb (g->settings[i], setting)))
      {
	vec_free (g->settings[i]);
	vec_delete (g->settings, 1, i);
      }
  vec_add1 (g->settings, setting);
  bgp_peer_group_base_free (g);
  bgp_peer_group_keys_changed (gi, setting);
  setting = 0;

done:
  vec_free (addrs);
  vec_free (setting);
  return err;
}

clib_error_t *
bgp_ctl_peer_group_member (u8 *name, ip46_address_t *addr, u8 is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  BGP_GET_GROUP (g, name);
  bgp_peer_config_t *p = bgp_peer_lookup (addr);

  if (!is_add)
    {
      if (!p || p->group != g - bm->peer_groups + 1)
	return clib_error_return (0, "%U is not a member of peer group %v", format_bgp_addr, addr,
				  name);
      return bgp_ctl_peer_delete (addr);
    }
  if (p)
    return clib_error_return (0, "peer %U already exists", format_bgp_addr, addr);
  return bgp_peer_group_join (g, addr, 0);
}

/* ---- dynamic neighbors -------------------------------------------------- */

u8
bgp_listen_range_has (bgp_listen_range_t *r, ip46_address_t *a)
{
  ip46_address_t m = *a;

  if (r->is_ip6 == ip46_address_is_ip4 (a))
    return 0;
  if (r->is_ip6)
    ip6_address_mask (&m.ip6, &ip6_main.fib_masks[r->len]);
  else
    m.ip4.as_u32 &= ip4_main.fib_masks[r->len];
  return ip46_address_cmp (&m, &r->prefix) == 0;
}

clib_error_t *
bgp_ctl_listen_range (ip46_address_t *prefix, u8 len, u8 is_ip6, u8 *group, u32 limit, u8 is_add)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *r, n = { .prefix = *prefix, .len = len, .is_ip6 = is_ip6, .limit = limit };
  u8 keys = bgp_auth_range_has_keys (0);

  if (len > (is_ip6 ? 128 : 32))
    return clib_error_return (0, "prefix length must be 0-%u", is_ip6 ? 128 : 32);
  if (is_ip6)
    ip6_address_mask (&n.prefix.ip6, &ip6_main.fib_masks[len]);
  else
    ip46_address_set_ip4 (
      &n.prefix, &(ip4_address_t) { .as_u32 = prefix->ip4.as_u32 & ip4_main.fib_masks[len] });
  vec_foreach (r, bm->listen_ranges)
    if (r->len == len && r->is_ip6 == is_ip6 && !ip46_address_cmp (&r->prefix, &n.prefix))
      break;
  if (!is_add)
    {
      if (r == vec_end (bm->listen_ranges))
	return clib_error_return (0, "no such listen range");
      /* Its dynamic neighbors stay until their sessions end */
      bgp_main_thread_lock ();
      vec_delete (bm->listen_ranges, 1, r - bm->listen_ranges);
      if (keys)
	bgp_listen_refresh ();
      bgp_main_thread_unlock ();
      return 0;
    }
  {
    BGP_GET_GROUP (g, group);
    n.group = g - bm->peer_groups + 1;
  }
  bgp_main_thread_lock ();
  if (r != vec_end (bm->listen_ranges))
    {
      n.refused = r->refused;
      *r = n;
    }
  else
    vec_add1 (bm->listen_ranges, n);
  if (keys || bgp_auth_range_has_keys (0))
    bgp_listen_refresh ();
  bgp_main_thread_unlock ();
  return 0;
}

/* The most specific listen range with the address, or 0. Also on a worker
 * (bgp_accept_refused): the ranges only change under the worker barrier. */
bgp_listen_range_t *
bgp_listen_range_find (ip46_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *r, *best = 0;

  vec_foreach (r, bm->listen_ranges)
    if (bgp_listen_range_has (r, addr) && (!best || r->len > best->len))
      best = r;
  return best;
}

/* bgp_accept_evt: a connection from an address that is not a peer. A peer of
 * the most specific listen range's group is made; 0, or why not. bgp-process
 * gives it the group's settings, then accept_evt goes to bgp_accept_evt again:
 * the OPEN depends on them. */
int
bgp_peer_dynamic_accept (ip46_address_t *addr, session_handle_t handle, void *accept_evt,
			 const char **why)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *best = bgp_listen_range_find (addr);
  bgp_peer_group_t *g;
  clib_error_t *err;

  if (!best)
    {
      *why = "unconfigured peer";
      return 0;
    }
  g = vec_elt_at_index (bm->peer_groups, best->group - 1);
  if (best->limit && bgp_peer_group_members (g, 1) >= best->limit)
    {
      best->refused++;
      *why = "dynamic neighbor limit reached";
      return 0;
    }
  if ((err = bgp_peer_group_join (g, addr, 1)))
    {
      vlib_log_err (bm->log_class, "dynamic neighbor %U: %U", format_bgp_addr, addr,
		    format_clib_error, err);
      clib_error_free (err);
      best->refused++;
      *why = "dynamic neighbor: peer group settings failed";
      return 0;
    }
  vlib_log_notice (bm->log_class, "dynamic neighbor %U (peer group %v)", format_bgp_addr, addr,
		   g->name);
  bgp_peer_pending_t n = { .addr = *addr, .handle = handle, .accept_evt = accept_evt };
  vec_add1 (bm->peer_group_pending, n);
  vlib_process_signal_event_mt (vlib_get_main (), bgp_process_node.index, 0, 0);
  return 1;
}

static bgp_peer_pending_t *
bgp_peer_pending_find (session_handle_t handle, ip46_address_t *addr)
{
  bgp_peer_pending_t *a;

  vec_foreach (a, bgp_get_main ()->peer_group_pending)
    if (addr ? bgp_addr_eq (&a->addr, addr) : a->handle == handle)
      return a;
  return 0;
}

/* Is it still without its settings? */
int
bgp_peer_is_pending (ip46_address_t *addr)
{
  return bgp_peer_pending_find (0, addr) != 0;
}

/* The connection closed meanwhile. bgp_peer_group_tick removes the peer. */
void
bgp_peer_pending_closed (session_handle_t handle)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_pending_t *a = bgp_peer_pending_find (handle, 0);

  if (!a)
    return;
  bgp_accept_drop (a->accept_evt);
  vec_delete (bm->peer_group_pending, 1, a - bm->peer_group_pending);
}

/* bgp disable: the connections went with the application */
void
bgp_peer_pending_flush (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_pending_t *a;

  vec_foreach (a, bm->peer_group_pending)
    clib_mem_free (a->accept_evt);
  vec_reset_length (bm->peer_group_pending);
}

/* bgp-process, on its wake-up: new dynamic neighbors get their group's
 * settings (CLI commands, which need a process), then their session */
void
bgp_peer_group_pending (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *p;
  bgp_peer_pending_t *all = bm->peer_group_pending, *a;

  bm->peer_group_pending = 0;
  vec_foreach (a, all)
    {
      clib_error_t *err;

      p = bgp_peer_lookup (&a->addr);
      if (!p || !p->group || !p->dynamic)
	{
	  bgp_accept_drop (a->accept_evt); /* deleted meanwhile */
	  continue;
	}
      if ((err = bgp_peer_group_apply (vec_elt_at_index (bm->peer_groups, p->group - 1), &a->addr)))
	{
	  vlib_log_err (bm->log_class, "dynamic neighbor %U removed: %U", format_bgp_addr, &a->addr,
			format_clib_error, err);
	  clib_error_free (err);
	  bgp_accept_drop (a->accept_evt);
	  continue;
	}
      bgp_accept_evt (a->accept_evt);
    }
  vec_free (all);
}

/* Once a second: a dynamic neighbor without a session in progress goes */
void
bgp_peer_group_tick (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *p;
  ip46_address_t *gone = 0, *a;

  vec_foreach (p, bm->peers)
    {
      bgp_session_t *s;

      if (!p->dynamic)
	continue;
      s = bgp_session_find_by_peer (&p->remote_addr);
      if (!s || s->state == BGP_STATE_IDLE ||
	  (s->state == BGP_STATE_ACTIVE && s->vpp_session_handle == SESSION_INVALID_HANDLE))
	vec_add1 (gone, p->remote_addr);
    }
  vec_foreach (a, gone)
    {
      vlib_log_notice (bm->log_class,
		       "dynamic neighbor %U: session ended, "
		       "removed",
		       format_bgp_addr, a);
      bgp_peer_group_drop (a);
    }
  vec_free (gone);
}

/* ---- CLI ----------------------------------------------------------------- */

BGP_CLI (bgp_peer_group_command, "bgp peer-group",
	 "bgp peer-group <name> remote-as <asn> [<bgp peer add options>] | "
	 "<name> config|unconfig <setting> | <name> member <addr> [del] | "
	 "<name> del")
{
  u8 *name = 0, *rest = 0;
  ip46_address_t addr = {};
  clib_error_t *err = 0;
  u8 del = 0;

  if (!unformat (input, "%v", &name))
    return clib_error_return (0, "peer group name required");
  if (unformat (input, "del") && unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
    err = bgp_ctl_peer_group_add_del (name, 0, 0);
  else if (unformat (input, "member %U", unformat_bgp_addr, &addr))
    {
      del = unformat (input, "del");
      err = unformat_check_input (input) != UNFORMAT_END_OF_INPUT ?
	      bgp_cli_unknown (input) :
	      bgp_ctl_peer_group_member (name, &addr, !del);
    }
  else if (unformat (input, "config %U", unformat_line, &rest))
    err = bgp_ctl_peer_group_setting (name, rest, 1);
  else if (unformat (input, "unconfig %U", unformat_line, &rest))
    err = bgp_ctl_peer_group_setting (name, rest, 0);
  else if (unformat (input, "%U", unformat_line, &rest))
    err = bgp_ctl_peer_group_add_del (name, rest, 1);
  else
    err = clib_error_return (0, "remote-as required");
  vec_free (name);
  vec_free (rest);
  return err;
}

BGP_CLI (bgp_listen_range_command, "bgp listen range",
	 "bgp listen range <prefix> peer-group <name> [limit <n>] [del]")
{
  ip46_address_t pfx = {};
  u8 *name = 0, del = 0, is_ip6 = 0, have_prefix = 0;
  u32 len = 0, limit = 0;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U/%u", unformat_ip4_address, &pfx.ip4, &len))
	is_ip6 = 0, have_prefix = 1;
      else if (unformat (input, "%U/%u", unformat_ip6_address, &pfx.ip6, &len))
	is_ip6 = 1, have_prefix = 1;
      else if (unformat (input, "peer-group %v", &name))
	;
      else if (unformat (input, "limit %u", &limit))
	;
      else if (unformat (input, "del"))
	del = 1;
      else
	{
	  vec_free (name);
	  return bgp_cli_unknown (input);
	}
    }
  if (!have_prefix)
    {
      vec_free (name);
      return clib_error_return (0, "prefix required");
    }
  if (!del && !name)
    return clib_error_return (0, "peer-group required");
  err = bgp_ctl_listen_range (&pfx, len > 255 ? 255 : len, is_ip6, name, limit, !del);
  vec_free (name);
  return err;
}

BGP_CLI (show_bgp_peer_groups_command, "show bgp peer-groups", "show bgp peer-groups")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_group_t *g;
  bgp_listen_range_t *r;
  bgp_peer_config_t *p;
  u8 **l;

  if (!vec_len (bm->peer_groups))
    vlib_cli_output (vm, "No peer groups.");
  vec_foreach (g, bm->peer_groups)
    {
      u32 gi = g - bm->peer_groups + 1;

      vlib_cli_output (vm, "Peer group %v: %u member(s), %u dynamic", g->name,
		       bgp_peer_group_members (g, 0), bgp_peer_group_members (g, 1));
      vlib_cli_output (vm, "  Options: %v", g->options);
      vec_foreach (l, g->settings)
	vlib_cli_output (vm, "  Setting: %U", format_bgp_cfg_line, *l);
      vec_foreach (p, bm->peers)
	if (p->group == gi)
	  vlib_cli_output (vm, "  Member: %U%s", format_bgp_addr, &p->remote_addr,
			   p->dynamic ? " (dynamic)" : "");
    }
  if (vec_len (bm->listen_ranges))
    vlib_cli_output (vm, "\nListen ranges:");
  vec_foreach (r, bm->listen_ranges)
    {
      u8 *lim = r->limit ? format (0, "%u", r->limit) : format (0, "none");
      vlib_cli_output (vm, "  %U/%u  peer group %v  limit %v  refused %u", format_ip46_address,
		       &r->prefix, IP46_TYPE_ANY, r->len, bm->peer_groups[r->group - 1].name, lim,
		       r->refused);
      vec_free (lim);
    }
  return 0;
}
