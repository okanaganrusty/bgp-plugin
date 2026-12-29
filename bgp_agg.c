/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_agg.c - IPv4 route aggregation (RFC 4271 9.2.2.2)
 *
 * bgp ipv4-unicast aggregate <prefix>/<len> [summary-only]: while at least
 * one more specific prefix has a best path for the peers, we originate the
 * aggregate (ORIGIN IGP, our AS, ATOMIC_AGGREGATE, AGGREGATOR: our AS and
 * BGP identifier; next hop: ours). With summary-only the more specific
 * prefixes are withdrawn from the peers (they stay in the RIB and the FIB).
 * The aggregate is not installed in the FIB. For its own prefix the peers get
 * our announcement of it if there is one, else the aggregate while it is
 * active, else the learned route.
 *
 * Contributors are counted as the best paths change (bgp_rib_prefix_update
 * calls bgp_agg_contrib). BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>

static inline int
bgp_agg_covers (bgp_aggregate_t *a, ip4_address_t *p, u8 len)
{
  u32 mask;
  if (len <= a->len)
    return 0;
  mask = a->len ? clib_host_to_net_u32 (~0u << (32 - a->len)) : 0;
  return (p->as_u32 & mask) == a->prefix.as_u32;
}

/* Does the session's peer get an aggregate for exactly this prefix, or would
 * it, were it not for its policy? */
int
bgp_agg_is_active (ip4_address_t *p, u8 len, bgp_session_t *s)
{
  bgp_aggregate_t *a;

  if (!s->local_ip4.as_u32) /* not sent: no IPv4 next hop */
    return 0;
  vec_foreach (a, bgp_get_main ()->aggregates)
    if (a->n_contrib && a->len == len && a->prefix.as_u32 == p->as_u32)
      return 1;
  return 0;
}

/* The active aggregate for exactly this prefix, if any, to every peer */
void
bgp_agg_readvertise (ip4_address_t *p, u8 len)
{
  bgp_aggregate_t *a;
  bgp_session_t *s;

  vec_foreach (a, bgp_get_main ()->aggregates)
    if (a->n_contrib && a->len == len && a->prefix.as_u32 == p->as_u32)
      bgp_foreach_session (s) if (s->state == BGP_STATE_ESTABLISHED)
	bgp_send_aggregate_announce (s, a);
}

/* a became active (announce), or no longer is (or was removed): the peers get
 * it, or what we have for its prefix without it */
static void
bgp_agg_tell (bgp_aggregate_t *a, u8 announce)
{
  bgp_session_t *s;

  if (!announce)
    bgp_foreach_session (s) if (s->state == BGP_STATE_ESTABLISHED && s->mp_reach_ipv4_unicast &&
				!bgp_ipv4_is_own (&a->prefix, a->len, s))
      bgp_send_update_withdraw (s, &a->prefix, a->len);
  bgp_rib_readvertise (&a->prefix, a->len);
}

/* A prefix gained (+1) or lost (-1) its best path for the peers */
void
bgp_agg_contrib (ip4_address_t *p, u8 len, int delta)
{
  bgp_aggregate_t *a;

  vec_foreach (a, bgp_get_main ()->aggregates)
    {
      if (!bgp_agg_covers (a, p, len))
	continue;
      if (delta < 0 && !a->n_contrib)
	continue;
      a->n_contrib += delta;
      if (a->n_contrib == 1 && delta > 0)
	bgp_agg_tell (a, 1);
      else if (a->n_contrib == 0)
	bgp_agg_tell (a, 0);
    }
}

/* Summary-only: the prefix is not given to the peers */
int
bgp_agg_suppressed (ip4_address_t *p, u8 len)
{
  bgp_aggregate_t *a;

  vec_foreach (a, bgp_get_main ()->aggregates)
    if (a->summary_only && a->n_contrib && bgp_agg_covers (a, p, len))
      return 1;
  return 0;
}

/* Count the contributors again (aggregate added, RIB cleared) */
static u32
bgp_agg_count (bgp_aggregate_t *a)
{
  bgp_rib_prefix_t *rp;
  u32 n = 0;

  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    n += rp->best != ~0 && bgp_agg_covers (a, &rp->prefix, rp->prefix_len);
  return n;
}

void
bgp_agg_recount (void)
{
  bgp_aggregate_t *a;
  vec_foreach (a, bgp_get_main ()->aggregates)
    a->n_contrib = bgp_agg_count (a);
}

/* A session came up: the active aggregates */
void
bgp_agg_advertise_all (bgp_session_t *s)
{
  bgp_aggregate_t *a;
  vec_foreach (a, bgp_get_main ()->aggregates)
    if (a->n_contrib)
      bgp_send_aggregate_announce (s, a);
}

/* summary-only changed for a: the more specific prefixes again */
static void
bgp_agg_readvertise_covered (bgp_aggregate_t *a)
{
  bgp_rib_prefix_t *rp;

  pool_foreach (rp, bgp_get_main ()->rib_table.prefixes)
    if (bgp_agg_covers (a, &rp->prefix, rp->prefix_len))
      bgp_rib_readvertise (&rp->prefix, rp->prefix_len);
}

clib_error_t *
bgp_ctl_aggregate (u8 is_add, ip4_address_t *prefix, u32 len, u8 so)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_aggregate_t *a, n = { 0 };
  ip4_address_t p = *prefix;
  u32 i;
  u8 found = 0;

  if (len > 32)
    return clib_error_return (0, "prefix length must be 0-32");
  so = so != 0;
  ip4_address_normalize (&p, len);

  bgp_main_thread_lock ();
  for (i = 0; i < vec_len (bm->aggregates); i++)
    {
      a = vec_elt_at_index (bm->aggregates, i);
      if (a->prefix.as_u32 != p.as_u32 || a->len != len)
	continue;
      found = 1;
      if (!is_add)
	{
	  n = *a;
	  vec_del1 (bm->aggregates, i);
	  if (n.n_contrib)
	    bgp_agg_tell (&n, 0);
	  if (n.summary_only)
	    bgp_agg_readvertise_covered (&n);
	}
      else if (a->summary_only != so)
	{
	  a->summary_only = so;
	  bgp_agg_readvertise_covered (a);
	}
      break;
    }
  if (!found && is_add)
    {
      n.prefix = p;
      n.len = len;
      n.summary_only = so;
      vec_add1 (bm->aggregates, n);
      a = vec_end (bm->aggregates) - 1;
      a->n_contrib = bgp_agg_count (a);
      if (a->n_contrib)
	bgp_agg_tell (a, 1);
      if (so)
	bgp_agg_readvertise_covered (a);
    }
  bgp_main_thread_unlock ();
  if (!found && !is_add)
    return clib_error_return (0, "no such aggregate");
  return 0;
}

BGP_CLI (bgp_agg_command, "bgp ipv4-unicast aggregate",
	 "bgp ipv4-unicast aggregate <prefix>/<len> [summary-only] [del]")
{
  ip4_address_t p;
  u32 len;
  u8 del = 0, so = 0;

  if (!unformat (input, "%U/%u", unformat_ip4_address, &p, &len) || len > 32)
    return clib_error_return (0, "<prefix>/<len> required");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "summary-only"))
	so = 1;
      else if (unformat (input, "del"))
	del = 1;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_aggregate (!del, &p, len, so);
}

BGP_CLI (bgp_show_agg_command, "show bgp aggregates", "show bgp aggregates")
{
  bgp_aggregate_t *a;

  vlib_cli_output (vm, "IPv4 Aggregates");
  if (!vec_len (bgp_get_main ()->aggregates))
    vlib_cli_output (vm, "  None configured");
  vec_foreach (a, bgp_get_main ()->aggregates)
    vlib_cli_output (vm, "  %U/%u%s: %u more specific prefix(es), %s", format_ip4_address,
		     &a->prefix, a->len, a->summary_only ? " summary-only" : "", a->n_contrib,
		     a->n_contrib ? "advertised" : "not advertised");
  return 0;
}
