/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief Routing tables of the IPv4 unicast routes
 *
 * Each configured table has a route-map. Its import route targets decide
 * which received routes go into the table, its export route targets are
 * attached to the prefixes we announce from the table. The main table (0)
 * always has an entry: without a route-map it takes every route.
 *
 * Every received path stays in the RIB (bgp_rib.c) whether a table imports it
 * or not, so a policy change applies at once, without a route refresh.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/fib/fib_table.h>

/* Not from bgp_init: the FIB must have registered its own sources first. */
void
bgp_ipv4_tables_init (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ipv4_table_t *t;

  if (vec_len (bm->ipv4_tables))
    return;

  /* Our own FIB source, below API and CLI: a static route for the same prefix
   * wins, and BGP never changes or removes it. */
  bm->ipv4_fib_source = fib_source_allocate ("bgp", FIB_SOURCE_PRIORITY_LOW, FIB_SOURCE_BH_API);

  vec_add2 (bm->ipv4_tables, t, 1);
  clib_memset (t, 0, sizeof (*t));
  t->fib_index = fib_table_find_or_create_and_lock (FIB_PROTOCOL_IP4, 0, bm->ipv4_fib_source);
  t->install = t->advertise = 1;
}

bgp_ipv4_table_t *
bgp_ipv4_table_find (u32 table_id)
{
  bgp_ipv4_table_t *t;

  vec_foreach (t, bgp_get_main ()->ipv4_tables)
    if (t->table_id == table_id)
      return t;
  return 0;
}

/* Does the table import a route with these route targets? A route-map that is
 * not defined imports nothing. */
int
bgp_ipv4_table_imports (bgp_ipv4_table_t *t, bgp_ext_community_t *rts)
{
  bgp_evpn_route_map_t *rm;

  if (!t->route_map_name)
    return 1;
  rm = bgp_route_map_find (t->route_map_name);
  return rm && bgp_rt_list_match (rts, rm->import_rts);
}

/* Does the table import a learned path of the prefix? */
int
bgp_ipv4_table_imports_prefix (bgp_ipv4_table_t *t, bgp_rib_prefix_t *rp)
{
  u32 *pi;

  vec_foreach (pi, rp->paths)
    {
      bgp_rib_entry_t *e = pool_elt_at_index (bgp_get_main ()->rib_table.entries, *pi);
      if (e->source == BGP_RIB_SOURCE_PEER && bgp_rib_path_usable (rp, e) &&
	  bgp_ipv4_table_imports (t, e->rts))
	return 1;
    }
  return 0;
}

/* The table whose policy applies to a prefix of ours */
static bgp_ipv4_table_t *
bgp_ipv4_prefix_table (bgp_prefix_t *p)
{
  bgp_ipv4_table_t *t = bgp_ipv4_table_find (p->table_id);

  return t ? t : bgp_ipv4_table_find (0);
}

int
bgp_ipv4_prefix_is_advertised (bgp_prefix_t *p)
{
  bgp_ipv4_table_t *t = bgp_ipv4_prefix_table (p);

  return !t || t->advertise;
}

void
bgp_ipv4_table_counts (bgp_ipv4_table_t *t, uword *exported, u32 *n_imported, u32 *n_exported)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_rib_prefix_t *rp;
  bgp_prefix_t *p;

  *n_imported = *n_exported = 0;
  pool_foreach (rp, bm->rib_table.prefixes)
    *n_imported += bgp_ipv4_table_imports_prefix (t, rp);
  if (t->advertise)
    vec_foreach (p, bm->prefix_pool)
      *n_exported += bgp_ipv4_prefix_table (p) == t &&
		     hash_get (exported, bgp_ipv4_key (&p->prefix, p->prefix_len)) != 0;
}

/* The route targets to attach to a prefix of ours */
bgp_ext_community_t *
bgp_ipv4_prefix_rts (bgp_prefix_t *p)
{
  bgp_ipv4_table_t *t = bgp_ipv4_prefix_table (p);
  bgp_evpn_route_map_t *rm = t && t->route_map_name ? bgp_route_map_find (t->route_map_name) : 0;

  return rm ? rm->rt_list : 0;
}

/* A table or a route-map changed: apply it to the received routes and to what
 * we announced. */
void
bgp_ipv4_policy_changed (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_session_t *session;
  bgp_prefix_t *p;

  if (!bgp_is_enabled ())
    return; /* sessions start with the new policy */

  bgp_main_thread_lock ();
  vec_foreach (p, bm->prefix_pool)
    {
      u8 was = p->advertised;

      p->advertised = bgp_ipv4_prefix_is_advertised (p);
      bgp_foreach_session (session)
      {
	if (session->state != BGP_STATE_ESTABLISHED || !bgp_prefix_for_peer (p, session))
	  continue;
	if (p->advertised)
	  bgp_send_update_announce (session, p);
	else if (was)
	  bgp_send_update_withdraw (session, &p->prefix, p->prefix_len);
      }
      if (was != p->advertised)
	bgp_rib_readvertise (&p->prefix, p->prefix_len);
    }
  bgp_rib_resync_all ();
  bgp_main_thread_unlock ();
}

/* bgp ipv4-unicast table <id> ... route_map: NULL keeps the current one,
 * "none" clears it (main table only). install, advertise: -1 keeps. */
clib_error_t *
bgp_ctl_ipv4_table (u8 is_add, u32 table_id, u8 *route_map, int install, int advertise)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 clear = vec_len (route_map) == 4 && !memcmp (route_map, "none", 4);
  bgp_ipv4_table_t *t;

  bgp_ipv4_tables_init ();
  t = bgp_ipv4_table_find (table_id);

  if (!is_add && !t)
    return clib_error_return (0, "table %u is not configured", table_id);
  if (is_add && table_id && (clear || (!t && !vec_len (route_map))))
    return clib_error_return (0,
			      "table %u needs a route-map: only the main table "
			      "can import every route",
			      table_id);

  bgp_main_thread_lock ();
  if (!is_add && table_id)
    {
      /* Our prefixes in it: they must not go out without its policy. */
      for (int i = vec_len (bm->prefix_pool) - 1; i >= 0; i--)
	if (bm->prefix_pool[i].table_id != table_id)
	  ;
	else if (bm->prefix_pool[i].redist)
	  bgp_redist_remove (&bm->prefix_pool[i]);
	else
	  {
	    /* a prefix of the table: its deletion cannot be refused */
	    clib_error_t *e = bgp_ctl_ipv4_prefix (0, &bm->prefix_pool[i].prefix,
						   bm->prefix_pool[i].prefix_len, 0, table_id);
	    clib_error_free (e);
	  }
      t->install = t->advertise = 0;
      bgp_rib_resync_all ();
      fib_table_unlock (t->fib_index, FIB_PROTOCOL_IP4, bm->ipv4_fib_source);
      vec_free (t->route_map_name);
      vec_delete (bm->ipv4_tables, 1, t - bm->ipv4_tables);
      bgp_main_thread_unlock ();
      return 0;
    }

  if (!is_add) /* main table: the defaults */
    {
      clear = install = advertise = 1;
      route_map = 0;
    }
  if (!t)
    {
      vec_add2 (bm->ipv4_tables, t, 1);
      clib_memset (t, 0, sizeof (*t));
      t->table_id = table_id;
      /* Created if missing; our lock keeps it while we have routes in it. */
      t->fib_index =
	fib_table_find_or_create_and_lock (FIB_PROTOCOL_IP4, table_id, bm->ipv4_fib_source);
      t->install = t->advertise = 1;
    }
  if (clear || route_map)
    vec_free (t->route_map_name);
  if (!clear && route_map)
    t->route_map_name = vec_dup (route_map);
  if (install >= 0)
    t->install = install != 0;
  if (advertise >= 0)
    t->advertise = advertise != 0;
  bgp_ipv4_policy_changed ();
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_ipv4_table_command, "bgp ipv4-unicast table",
	 "bgp ipv4-unicast table <id> [route-map <name|none>] "
	 "[install on|off] [advertise on|off] [del]")
{
  u8 *rm = 0, is_del = 0;
  int install = -1, advertise = -1;
  clib_error_t *err = 0;
  u32 id;

  if (!unformat (input, "%u", &id))
    return clib_error_return (0, "table id required");
  while (!err && unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "route-map %v", &rm))
	;
      else if (unformat (input, "install on"))
	install = 1;
      else if (unformat (input, "install off"))
	install = 0;
      else if (unformat (input, "advertise on"))
	advertise = 1;
      else if (unformat (input, "advertise off"))
	advertise = 0;
      else if (unformat (input, "del"))
	is_del = 1;
      else
	err = bgp_cli_unknown (input);
    }
  if (!err)
    err = bgp_ctl_ipv4_table (!is_del, id, rm, install, advertise);
  vec_free (rm);
  return err;
}

BGP_CLI (bgp_show_ipv4_table_command, "show bgp ipv4-unicast table", "show bgp ipv4-unicast table")
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_ipv4_table_t *t;
  uword *exported;

  bgp_ipv4_tables_init ();
  exported = bgp_ipv4_exported ();
  vlib_cli_output (vm, "IPv4 Unicast Tables");
  vlib_cli_output (vm, "  %-10s %-8s %-10s %-10s %-10s %-10s %s", "Table", "Install", "Advertise",
		   "Imported", "Installed", "Exported", "Import Policy");
  vec_foreach (t, bm->ipv4_tables)
    {
      u8 *s = 0;
      u32 imp, exp;

      bgp_ipv4_table_counts (t, exported, &imp, &exp);
      if (!t->route_map_name)
	s = format (s, "every route");
      else
	s =
	  format (s, "route-map %v%s", t->route_map_name,
		  bgp_route_map_find (t->route_map_name) ? "" : " (not defined: imports nothing)");
      vlib_cli_output (vm, "  %-10u %-8s %-10s %-10u %-10u %-10u %v", t->table_id,
		       t->install ? "on" : "off", t->advertise ? "on" : "off", imp,
		       bgp_rib_count_in_fib (t->fib_index), exp, s);
      vec_free (s);
    }
  hash_free (exported);
  return 0;
}

/* ECMP: "bgp ipv4-unicast maximum-paths <n> [relax]" (bgp_rib.c,
 * bgp_rib_multipath) */
clib_error_t *
bgp_ctl_ipv4_max_paths (u32 n, u8 relax)
{
  bgp_main_t *bm = bgp_get_main ();

  if (n < 1 || n > BGP_MAX_PATHS)
    return clib_error_return (0, "maximum-paths must be 1 to %u", BGP_MAX_PATHS);
  bgp_main_thread_lock ();
  bm->ipv4_max_paths = n;
  bm->ipv4_multipath_relax = relax != 0;
  if (bgp_is_enabled ())
    bgp_rib_resync_all ();
  bgp_main_thread_unlock ();
  return 0;
}

BGP_CLI (bgp_ipv4_max_paths_command, "bgp ipv4-unicast maximum-paths",
	 "bgp ipv4-unicast maximum-paths <1-64> [relax]")
{
  u32 n = 0;
  u8 relax = 0;

  if (unformat (input, "%u", &n) && unformat (input, "relax"))
    relax = 1;
  if (n && unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return bgp_cli_unknown (input);
  return bgp_ctl_ipv4_max_paths (n, relax);
}
