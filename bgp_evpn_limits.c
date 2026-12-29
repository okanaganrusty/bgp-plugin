/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/**
 * @file
 * @brief Memory guard rails, route accounting, drop events and metrics.
 *
 * Every received EVPN route is stored (bgp_evpn_rib.c), so without limits a
 * peer, or a burst of MACs in one bridge domain, could exhaust the main heap
 * and crash VPP. Before storing a new route bgp_evpn_admit() checks, in this
 * order:
 *
 *   peer-limit   the peer's max-routes. Exceeded: the session is closed with
 *                Cease / Maximum Number of Prefixes Reached (RFC 4486) and
 *                reconnects with idle-hold backoff, unless warning-only.
 *   total-limit  max-routes: all EVPN routes.
 *   bd-limit     max-routes-per-bd: EVPN routes for the route's VNI.
 *   low-memory   main heap free space below min-free-memory (sampled every
 *                5 s by bgp-process).
 *
 * A refused route is dropped (not stored). Replacing a stored route is
 * always allowed. Tunnel creation has its own limit (max-tunnels) and the
 * same memory check; a MAC whose tunnel was refused stays stored and is
 * programmed once a tunnel frees up.
 *
 * Visibility:
 *   - counters per reason, per peer and per VNI ("show bgp l2vpn evpn
 *     limits", "show bgp peers", "show bgp peer <addr>");
 *   - stats segment gauges for metrics and alerts (names below);
 *   - drop events: an error log in class bgp/limits for the first drop of an
 *     episode, then at most one summary every 10 s while drops continue.
 *
 * Recovery: when a VNI that dropped routes falls below 90% of its limits (or
 * memory recovers), the peers are asked to re-send (ROUTE-REFRESH
 * l2vpn-evpn), at most every 30 s, so the dropped routes come back without a
 * session reset.
 *
 * Stats segment (gauges; the cumulative ones only grow):
 *   /bgp/evpn/routes                       routes stored now
 *   /bgp/evpn/routes-dropped               cumulative, all reasons
 *   /bgp/evpn/routes-dropped/<reason>      cumulative, per reason
 *   /bgp/evpn/tunnels, /bgp/evpn/macs      programmed now
 *   /bgp/evpn/tunnels-refused              cumulative
 *   /bgp/memory/main-heap-free             bytes, sampled
 *   /bgp/peer/<addr>/evpn/received         cumulative NLRIs advertised
 *   /bgp/peer/<addr>/evpn/withdrawn        cumulative NLRIs withdrawn
 *   /bgp/peer/<addr>/evpn/accepted         stored now
 *   /bgp/peer/<addr>/evpn/imported         stored and passing import policy
 *   /bgp/peer/<addr>/evpn/filtered         stored but not imported
 *   /bgp/peer/<addr>/evpn/dropped          cumulative
 *   /bgp/evpn/vni/<vni>/routes, .../dropped
 *
 * IPv4 unicast (bgp_ipv4_admit): the peer's max-routes ipv4-unicast
 * (Cease, as above), max-ipv4-routes (all IPv4 paths), and free memory: the
 * main heap's min-free-memory (the FIB entries live there) and the BGP heap's
 * reserve (BGP_HEAP_RESERVE_DIV). The BGP heap holds the IPv4 RIB and
 * Adj-RIB-In and has a fixed size; it is sampled every 5 s and after every 4096 paths added or
 * removed, so a burst cannot use up the reserve between two samples. Dropped IPv4 routes are asked
 * for again (ROUTE-REFRESH ipv4-unicast) once there is room. /bgp/ipv4/routes,
 * /bgp/ipv4/routes-dropped, /bgp/memory/bgp-heap-free
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>
#include <vlib/stats/stats.h>

static char *bgp_drop_names[] = {
#define _(sym, name, desc) name,
  foreach_bgp_drop_reason
#undef _
};

static char *bgp_drop_descs[] = {
#define _(sym, name, desc) desc,
  foreach_bgp_drop_reason
#undef _
};

enum
{
  BGP_STAT_ROUTES,
  BGP_STAT_DROPPED,
  BGP_STAT_TUNNELS,
  BGP_STAT_MACS,
  BGP_STAT_TUNNELS_REFUSED,
  BGP_STAT_HEAP_FREE,
  BGP_STAT_IPV4_ROUTES,
  BGP_STAT_IPV4_DROPPED,
  BGP_STAT_IPV6_ROUTES,
  BGP_STAT_IPV6_DROPPED,
  BGP_STAT_BGP_HEAP_FREE,
  BGP_STAT_DROPPED_REASON, /* + reason */
  BGP_STAT_N = BGP_STAT_DROPPED_REASON + BGP_DROP_N_REASONS,
};

enum
{
  BGP_PEER_STAT_RECEIVED,
  BGP_PEER_STAT_WITHDRAWN,
  BGP_PEER_STAT_ACCEPTED,
  BGP_PEER_STAT_IMPORTED,
  BGP_PEER_STAT_FILTERED,
  BGP_PEER_STAT_DROPPED,
};

void
bgp_limits_init (void)
{
  bgp_main_t *bm = bgp_get_main ();

  bm->limits.max_routes_per_bd = BGP_LIMIT_DEFAULT_ROUTES_PER_BD;
  bm->limits.max_routes = BGP_LIMIT_DEFAULT_ROUTES;
  bm->limits.max_tunnels = BGP_LIMIT_DEFAULT_TUNNELS;
  bm->limits.min_free_memory = BGP_LIMIT_DEFAULT_MIN_FREE;
  bm->limits.max_ipv4_routes = BGP_LIMIT_DEFAULT_IPV4_ROUTES;
  bm->limits.max_ipv6_routes = BGP_LIMIT_DEFAULT_IPV6_ROUTES;
  bm->limits_log_class = vlib_log_register_class ("bgp", "limits");
}

static u32
bgp_stat_gauge (char *fmt, ...)
{
  va_list va;
  u8 *name;
  u32 index;

  va_start (va, fmt);
  name = va_format (0, fmt, &va);
  va_end (va);
  vec_add1 (name, 0);
  index = vlib_stats_add_gauge ("%s", (char *) name);
  vec_free (name);
  return index;
}

static bgp_evpn_vni_count_t *
bgp_evpn_vni_count (u32 vni, int create)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_vni_count_t *c;
  uword *p;

  if (!bm->evpn_vni_count_by_vni)
    bm->evpn_vni_count_by_vni = hash_create (0, sizeof (uword));
  if ((p = hash_get (bm->evpn_vni_count_by_vni, vni)))
    return pool_elt_at_index (bm->evpn_vni_counts, p[0]);
  if (!create)
    return 0;
  pool_get_zero (bm->evpn_vni_counts, c);
  c->vni = vni;
  c->stat_routes = c->stat_dropped = ~0;
  hash_set (bm->evpn_vni_count_by_vni, vni, c - bm->evpn_vni_counts);
  return c;
}

/* ---- admission and accounting -------------------------------------------- */

int
bgp_evpn_admit (bgp_evpn_rib_entry_t *r)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  bgp_peer_config_t *peer = bgp_peer_lookup (&r->key.peer);

  if (peer && peer->max_routes && peer->counters.evpn_routes >= peer->max_routes)
    {
      if (!peer->max_routes_warning_only)
	return BGP_DROP_PEER_LIMIT + 1;
      if (!peer->max_routes_warned)
	{
	  peer->max_routes_warned = 1;
	  vlib_log_warn (bm->limits_log_class,
			 "peer %U exceeded max-routes %u (warning-only: "
			 "accepting)",
			 format_bgp_addr, &peer->remote_addr, peer->max_routes);
	}
    }

  if (l->max_routes && pool_elts (bm->evpn_rib.entries) >= l->max_routes)
    return BGP_DROP_TOTAL_LIMIT + 1;

  if (l->max_routes_per_bd && r->vni)
    {
      bgp_evpn_vni_count_t *c = bgp_evpn_vni_count (r->vni, 0);
      if (c && c->routes >= l->max_routes_per_bd)
	return BGP_DROP_BD_LIMIT + 1;
    }

  u32 n = pool_elts (bm->evpn_rib.entries);
  if (n >= bm->mem_sampled_routes + 4096 || n + 4096 <= bm->mem_sampled_routes)
    bgp_main_heap_sample ();
  if (bm->mem_low)
    return BGP_DROP_MEMORY + 1;

  return 0;
}

/* Free space of the main heap (EVPN RIB, tunnels, FIB). Below min-free-memory,
 * plus room to grow the EVPN RIB pool (the new copy is allocated before the
 * old one is freed), new routes and tunnels are refused. Every 5 s, and after
 * every 4096 EVPN routes added or removed. */
void
bgp_main_heap_sample (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  clib_mem_heap_t *heap = clib_mem_get_heap ();
  clib_mem_usage_t u;
  uword size = clib_mem_get_heap_size (heap);
  u8 was = bm->mem_low;

  bm->mem_sampled_routes = pool_elts (bm->evpn_rib.entries);
  clib_mem_get_heap_usage (heap, &u);
  bm->mem_free = size > u.bytes_used ? size - u.bytes_used : 0;
  bm->mem_low = l->min_free_memory &&
		bm->mem_free < l->min_free_memory + 2 * (u64) vec_mem_size (bm->evpn_rib.entries);
  if (bm->mem_low != was)
    {
      if (bm->mem_low)
	vlib_log_err (bm->limits_log_class,
		      "main heap free %U below min-free-memory %U (plus room "
		      "for the EVPN RIB to grow): refusing new routes and "
		      "tunnels",
		      format_memory_size, bm->mem_free, format_memory_size, l->min_free_memory);
      else
	vlib_log_notice (bm->limits_log_class, "main heap free %U: accepting routes again",
			 format_memory_size, bm->mem_free);
    }
}

/* ---- IPv4 and IPv6 unicast ------------------------------------------------------------ */

static u32
bgp_heap_n_routes (void)
{
  return bgp_get_main ()->rib_table.n_routes + bgp_get_main ()->rib6_n_paths;
}

/* Can the BGP heap give all these blocks at the same time? They are allocated
 * and freed again, never written. Not traced ("bgp memory-trace on"): the trace
 * keeps its tables in the current heap, which must be the BGP heap for them,
 * and here it is the main heap. */
static int
bgp_heap_has_blocks (uword *sizes)
{
  bgp_main_t *bm = bgp_get_main ();
  static void **blocks;
  uword *n, was;
  void **b;

  was = clib_mem_trace_enable_disable (0);
  vec_reset_length (blocks);
  vec_foreach (n, sizes)
    {
      void *p = clib_mem_heap_alloc_or_null (bm->mheap, *n);
      if (!p)
	break;
      vec_add1 (blocks, p);
    }
  vec_foreach (b, blocks)
    clib_mem_heap_free (bm->mheap, *b);
  clib_mem_trace_enable_disable (was);
  return vec_len (blocks) == vec_len (sizes);
}

/* Free space of the BGP heap. mallinfo walks the heap: not on every route. */
void
bgp_heap_sample (void)
{
  bgp_main_t *bm = bgp_get_main ();
  clib_mem_usage_t u;
  static uword *grow;
  uword size;
  u8 was = bm->bgp_heap_low, split;

  bm->bgp_heap_sampled_routes = bgp_heap_n_routes ();
  if (!bm->mheap)
    {
      bm->bgp_heap_low = 0;
      return;
    }
  size = clib_mem_get_heap_size (bm->mheap);
  clib_mem_get_heap_usage (bm->mheap, &u);
  bm->bgp_heap_free = size > u.bytes_used ? size - u.bytes_used : 0;

  /* The largest block that may have to be reallocated soon: the RIB pools
   * and hash, and each session's Adj-RIB-In. A pool grows only when it has
   * no free slot (and never shrinks), a hash at 3/4 full (it shrinks as it
   * empties): count those that are near it. Counting every pool kept the
   * heap "low" for good after a flood was withdrawn, its pools still at
   * their peak size with nothing in them.
   * "Near": it may grow before the next sample, taken at the latest after
   * BGP_HEAP_SAMPLE_ROUTES more routes (twice that, to be safe). */
#define NEAR		  (2 * BGP_HEAP_SAMPLE_ROUTES)
#define POOL_NEAR_FULL(p) ((p) && pool_free_elts (p) < NEAR)
#define HASH_NEAR_FULL(h) ((h) && 4 * (hash_elts (h) + NEAR) > 3 * hash_capacity (h))
/* Growing allocates the new copy before the old one is freed: a vector grows
 * by half, a hash doubles. */
#define WILL_GROW(v, new_size)                                                                     \
  do                                                                                               \
    {                                                                                              \
      big = clib_max (big, vec_mem_size (v));                                                      \
      vec_add1 (grow, (new_size));                                                                 \
    }                                                                                              \
  while (0)
#define VEC_WILL_GROW(v)  WILL_GROW (v, vec_mem_size (v) / 2 * 3 + 4096)
#define HASH_WILL_GROW(h) WILL_GROW (h, vec_mem_size (h) * 2 + 4096)
  uword big = 0;
  bgp_session_t *s;
  vec_reset_length (grow);
  /* What the routes until the next sample need themselves */
  vec_add1 (grow, size / BGP_HEAP_RESERVE_DIV);
  if (POOL_NEAR_FULL (bm->rib_table.entries))
    VEC_WILL_GROW (bm->rib_table.entries);
  if (POOL_NEAR_FULL (bm->rib_table.prefixes))
    VEC_WILL_GROW (bm->rib_table.prefixes);
  if (HASH_NEAR_FULL (bm->rib_table.prefix_hash))
    HASH_WILL_GROW (bm->rib_table.prefix_hash);
  if (POOL_NEAR_FULL (bm->rib6_paths))
    VEC_WILL_GROW (bm->rib6_paths);
  if (POOL_NEAR_FULL (bm->rib6_prefixes))
    VEC_WILL_GROW (bm->rib6_prefixes);
  if (bm->rib6_hash_ready)
    {
      if (HASH_NEAR_FULL (bm->rib6_hash.hash))
	HASH_WILL_GROW (bm->rib6_hash.hash);
      /* the keys, reused once deleted */
      if (vec_len (bm->rib6_hash.key_vector_free_indices) < NEAR)
	VEC_WILL_GROW (bm->rib6_hash.key_vector_or_heap);
    }
  bgp_foreach_session (s)
  {
    if (POOL_NEAR_FULL (s->adj_rib_in))
      VEC_WILL_GROW (s->adj_rib_in);
    if (HASH_NEAR_FULL (s->adj_rib_in_hash))
      HASH_WILL_GROW (s->adj_rib_in_hash);
  }
#undef NEAR
#undef POOL_NEAR_FULL
#undef HASH_NEAR_FULL
#undef WILL_GROW
#undef VEC_WILL_GROW
#undef HASH_WILL_GROW
  bm->bgp_heap_reserve = size / BGP_HEAP_RESERVE_DIV + 2 * (u64) big;
  /* Enough free space is not enough: the copies the pools outgrew leave it in
   * pieces, and each new one needs a single block. */
  split = bm->bgp_heap_free >= bm->bgp_heap_reserve && !bgp_heap_has_blocks (grow);
  bm->bgp_heap_low = split || bm->bgp_heap_free < bm->bgp_heap_reserve;
  if (bm->bgp_heap_low != was)
    {
      if (split)
	vlib_log_err (bm->limits_log_class,
		      "BGP heap free %U of %U, in pieces too small for the RIB "
		      "to grow: refusing new IPv4 and IPv6 routes (raise 'bgp "
		      "memory-size', or lower max-ipv4-routes and "
		      "max-ipv6-routes)",
		      format_memory_size, bm->bgp_heap_free, format_memory_size, size);
      else if (bm->bgp_heap_low)
	vlib_log_err (bm->limits_log_class,
		      "BGP heap free %U of %U, below its reserve %U: refusing new "
		      "IPv4 and IPv6 routes (raise 'bgp memory-size', or lower "
		      "max-ipv4-routes and max-ipv6-routes)",
		      format_memory_size, bm->bgp_heap_free, format_memory_size, size,
		      format_memory_size, bm->bgp_heap_reserve);
      else
	vlib_log_notice (bm->limits_log_class,
			 "BGP heap free %U: accepting IPv4 and IPv6 routes again",
			 format_memory_size, bm->bgp_heap_free);
    }
}

/* Room in the heaps for a unicast path? Samples the BGP heap when enough of
 * them came or went. */
static int
bgp_heap_admit (void)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 n = bgp_heap_n_routes ();

  if (n >= bm->bgp_heap_sampled_routes + BGP_HEAP_SAMPLE_ROUTES ||
      n + BGP_HEAP_SAMPLE_ROUTES <= bm->bgp_heap_sampled_routes)
    bgp_heap_sample ();
  if (bm->bgp_heap_low || bm->mem_low)
    return BGP_DROP_MEMORY + 1;
  return 0;
}

int
bgp_ipv4_admit (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len, u32 path_id)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  u32 n = bm->rib_table.n_routes;

  /* Replacing a stored path never needs more room */
  if (bgp_rib_has_path (prefix, prefix_len, session->session_index, path_id))
    return 0;

  if (peer && peer->max_ipv4_routes && peer->counters.ipv4_routes >= peer->max_ipv4_routes)
    {
      if (!peer->max_ipv4_warning_only)
	return BGP_DROP_PEER_LIMIT + 1;
      if (!peer->max_ipv4_warned)
	{
	  peer->max_ipv4_warned = 1;
	  vlib_log_warn (bm->limits_log_class,
			 "peer %U exceeded max-routes ipv4-unicast %u "
			 "(warning-only: accepting)",
			 format_bgp_addr, &peer->remote_addr, peer->max_ipv4_routes);
	}
    }

  if (l->max_ipv4_routes && n >= l->max_ipv4_routes)
    return BGP_DROP_TOTAL_LIMIT + 1;

  return bgp_heap_admit ();
}

/* A stored IPv4 path of this peer was added (+1) or removed (-1). */
void
bgp_ipv4_account (ip46_address_t *peer_addr, int delta)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (peer_addr);

  if (!peer || (delta < 0 && !peer->counters.ipv4_routes))
    return;
  peer->counters.ipv4_routes += delta;
  if (delta < 0 && peer->counters.ipv4_routes < peer->max_ipv4_routes)
    peer->max_ipv4_warned = 0;
}

static u64
bgp_ipv4_dropped_total (void)
{
  u64 t = 0;
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    t += bgp_get_main ()->ipv4_dropped[i];
  return t;
}

void
bgp_ipv4_record_drop (bgp_session_t *session, bgp_drop_reason_t reason)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  f64 now = vlib_time_now (vlib_get_main ());

  bm->ipv4_dropped[reason]++;
  if (peer)
    peer->counters.ipv4_dropped[reason]++;
  bm->ipv4_refresh_wanted = 1;
  if (bm->ipv4_drop_last_event == 0 || now - bm->ipv4_drop_last_event >= 10.0)
    {
      bm->ipv4_drop_last_event = now;
      vlib_log_err (bm->limits_log_class,
		    "IPv4 route dropped (%s: %s) from peer %U; %lu dropped in "
		    "total, see show bgp limits",
		    bgp_drop_names[reason], bgp_drop_descs[reason], format_bgp_addr,
		    &session->remote_addr, bgp_ipv4_dropped_total ());
    }
}

int
bgp_ipv6_admit (bgp_session_t *session, ip6_address_t *prefix, u8 prefix_len, u32 path_id)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  u32 n = bm->rib6_n_paths;

  /* Replacing a stored path never needs more room */
  if (bgp_rib6_has_path (prefix, prefix_len, session->session_index, path_id))
    return 0;

  if (peer && peer->max_ipv6_routes && peer->counters.ipv6_routes >= peer->max_ipv6_routes)
    {
      if (!peer->max_ipv6_warning_only)
	return BGP_DROP_PEER_LIMIT + 1;
      if (!peer->max_ipv6_warned)
	{
	  peer->max_ipv6_warned = 1;
	  vlib_log_warn (bm->limits_log_class,
			 "peer %U exceeded max-routes ipv6-unicast %u "
			 "(warning-only: accepting)",
			 format_bgp_addr, &peer->remote_addr, peer->max_ipv6_routes);
	}
    }

  if (l->max_ipv6_routes && n >= l->max_ipv6_routes)
    return BGP_DROP_TOTAL_LIMIT + 1;

  return bgp_heap_admit ();
}

/* A stored IPv6 path of this peer was added (+1) or removed (-1). */
void
bgp_ipv6_account (ip46_address_t *peer_addr, int delta)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (peer_addr);

  if (!peer || (delta < 0 && !peer->counters.ipv6_routes))
    return;
  peer->counters.ipv6_routes += delta;
  if (delta < 0 && peer->counters.ipv6_routes < peer->max_ipv6_routes)
    peer->max_ipv6_warned = 0;
}

static u64
bgp_ipv6_dropped_total (void)
{
  u64 t = 0;
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    t += bgp_get_main ()->ipv6_dropped[i];
  return t;
}

void
bgp_ipv6_record_drop (bgp_session_t *session, bgp_drop_reason_t reason)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer = bgp_peer_lookup (&session->remote_addr);
  f64 now = vlib_time_now (vlib_get_main ());

  bm->ipv6_dropped[reason]++;
  if (peer)
    peer->counters.ipv6_dropped[reason]++;
  bm->ipv6_refresh_wanted = 1;
  if (bm->ipv6_drop_last_event == 0 || now - bm->ipv6_drop_last_event >= 10.0)
    {
      bm->ipv6_drop_last_event = now;
      vlib_log_err (bm->limits_log_class,
		    "IPv6 route dropped (%s: %s) from peer %U; %lu dropped in "
		    "total, see show bgp limits",
		    bgp_drop_names[reason], bgp_drop_descs[reason], format_bgp_addr,
		    &session->remote_addr, bgp_ipv6_dropped_total ());
    }
}

/* A stored route was added (+1) or removed (-1). */
void
bgp_evpn_account (bgp_evpn_rib_entry_t *e, int delta)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (&e->key.peer);

  if (peer && (delta > 0 || peer->counters.evpn_routes))
    peer->counters.evpn_routes += delta;
  if (peer && delta < 0 && peer->max_routes && peer->counters.evpn_routes < peer->max_routes)
    peer->max_routes_warned = 0;

  if (e->vni)
    {
      bgp_evpn_vni_count_t *c = bgp_evpn_vni_count (e->vni, delta > 0);
      if (c && (delta > 0 || c->routes))
	c->routes += delta;
    }
}

static u64
bgp_evpn_dropped_total (void)
{
  bgp_main_t *bm = bgp_get_main ();
  u64 t = 0;
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    t += bm->evpn_dropped[i];
  return t;
}

/* Error event: the first drop of an episode is logged at once; further drops
 * are summarized by bgp_limits_tick at most every 10 s. */
void
bgp_evpn_record_drop (bgp_evpn_rib_entry_t *r, bgp_drop_reason_t reason)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_peer_config_t *peer = bgp_peer_lookup (&r->key.peer);
  f64 now = vlib_time_now (vlib_get_main ());

  bm->evpn_dropped[reason]++;
  bm->evpn_last_drop_reason = reason;
  if (peer)
    peer->counters.evpn_dropped[reason]++;
  if (r->vni)
    {
      bgp_evpn_vni_count_t *c = bgp_evpn_vni_count (r->vni, 1);
      c->dropped++;
      if (reason != BGP_DROP_PEER_LIMIT)
	c->refresh_wanted = 1;
    }
  if (reason == BGP_DROP_MEMORY)
    bm->memory_refresh_wanted = 1;

  /* The first drop is always reported in full (peer, VNI, type); 0 means
   * none reported yet, which "now - 0 >= 10" missed in VPP's first 10 s. */
  if (bm->evpn_drop_last_event == 0 || now - bm->evpn_drop_last_event >= 10.0)
    {
      bm->evpn_drop_last_event = now;
      bm->evpn_dropped_reported = bgp_evpn_dropped_total ();
      vlib_log_err (bm->limits_log_class,
		    "EVPN route dropped (%s: %s) from peer %U, type %u, VNI %u; "
		    "counted in /bgp/evpn/routes-dropped",
		    bgp_drop_names[reason], bgp_drop_descs[reason], format_bgp_addr, &r->key.peer,
		    r->key.route_type, r->vni);
      bgp_api_send_evpn_drop_event (reason, &r->key.peer, r->vni, r->key.route_type,
				    bm->evpn_dropped_reported);
    }
}

/* May another VXLAN tunnel be created? */
int
bgp_evpn_tunnel_admit (void)
{
  bgp_main_t *bm = bgp_get_main ();
  static f64 last_log;

  if ((!bm->limits.max_tunnels || pool_elts (bm->evpn_remote_vteps) < bm->limits.max_tunnels) &&
      !bm->mem_low)
    return 1;

  bm->evpn_tunnels_refused++;
  bm->evpn_tunnels_blocked = 1;
  f64 now = vlib_time_now (vlib_get_main ());
  if (now - last_log >= 10.0)
    {
      last_log = now;
      vlib_log_err (bm->limits_log_class,
		    "VXLAN tunnel refused (%s); MACs needing it stay stored "
		    "and are programmed when a tunnel frees up",
		    bm->mem_low ? "low memory" : "max-tunnels reached");
    }
  return 0;
}

void
bgp_evpn_vni_route_counts (u32 vni, u32 *routes, u64 *dropped)
{
  bgp_evpn_vni_count_t *c = bgp_evpn_vni_count (vni, 0);
  *routes = c ? c->routes : 0;
  *dropped = c ? c->dropped : 0;
}

u64
bgp_peer_dropped_total (bgp_peer_config_t *peer)
{
  u64 t = 0;
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    t += peer->counters.evpn_dropped[i];
  return t;
}

/* Current EVPN routes stored / imported, and IPv4 routes in the RIB, from
 * this peer. Scans the RIBs: for show commands and the periodic gauges. */
void
bgp_peer_route_counts (bgp_peer_config_t *peer, u32 *accepted, u32 *imported, u32 *ipv4)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_rib_entry_t *e;
  bgp_rib_entry_t *r;
  bgp_session_t *session = bgp_session_find_by_peer (&peer->remote_addr);

  *accepted = peer->counters.evpn_routes;
  *imported = 0;
  *ipv4 = 0;
  if (bm->evpn_rib.initialized)
    pool_foreach (e, bm->evpn_rib.entries)
      {
	if (bgp_addr_eq (&e->key.peer, &peer->remote_addr) && bgp_evpn_rib_entry_imported (e))
	  (*imported)++;
      }
  if (session)
    pool_foreach (r, bm->rib_table.entries)
      {
	if (r->source == BGP_RIB_SOURCE_PEER && r->peer_session_index == session->session_index &&
	    (r->flags & BGP_RIB_FLAG_VALID))
	  (*ipv4)++;
      }
}

void
bgp_peer_stats_remove (bgp_peer_config_t *peer)
{
  if (!peer->counters.stats_created)
    return;
  for (int i = 0; i < ARRAY_LEN (peer->counters.stat); i++)
    vlib_stats_remove_entry (peer->counters.stat[i]);
  peer->counters.stats_created = 0;
}

/* ---- bgp-process, once a second (barrier held) ---------------------------- */

/* ROUTE-REFRESH to every peer with this address family */
static void
bgp_limits_refresh_peers (u16 afi, u8 safi)
{
  bgp_session_t *s;

  bgp_foreach_session (s) if (s->state == BGP_STATE_ESTABLISHED &&
			      (afi == BGP_AFI_L2VPN ? s->mp_evpn :
			       afi == BGP_AFI_IPV4  ? s->mp_reach_ipv4_unicast :
						      s->mp_reach_ipv6_unicast))
    bgp_send_route_refresh (s, afi, safi);
}

static void
bgp_limits_update_stats (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  static f64 last_peer_update;
  bgp_peer_config_t *peer;
  bgp_evpn_vni_count_t *c;

  if (!bm->stat_global)
    {
      vec_validate (bm->stat_global, BGP_STAT_N - 1);
      bm->stat_global[BGP_STAT_ROUTES] = bgp_stat_gauge ("/bgp/evpn/routes");
      bm->stat_global[BGP_STAT_DROPPED] = bgp_stat_gauge ("/bgp/evpn/routes-dropped");
      bm->stat_global[BGP_STAT_TUNNELS] = bgp_stat_gauge ("/bgp/evpn/tunnels");
      bm->stat_global[BGP_STAT_MACS] = bgp_stat_gauge ("/bgp/evpn/macs");
      bm->stat_global[BGP_STAT_TUNNELS_REFUSED] = bgp_stat_gauge ("/bgp/evpn/tunnels-refused");
      bm->stat_global[BGP_STAT_HEAP_FREE] = bgp_stat_gauge ("/bgp/memory/main-heap-free");
      bm->stat_global[BGP_STAT_IPV4_ROUTES] = bgp_stat_gauge ("/bgp/ipv4/routes");
      bm->stat_global[BGP_STAT_IPV4_DROPPED] = bgp_stat_gauge ("/bgp/ipv4/routes-dropped");
      bm->stat_global[BGP_STAT_IPV6_ROUTES] = bgp_stat_gauge ("/bgp/ipv6/routes");
      bm->stat_global[BGP_STAT_IPV6_DROPPED] = bgp_stat_gauge ("/bgp/ipv6/routes-dropped");
      bm->stat_global[BGP_STAT_BGP_HEAP_FREE] = bgp_stat_gauge ("/bgp/memory/bgp-heap-free");
      for (int i = 0; i < BGP_DROP_N_REASONS; i++)
	bm->stat_global[BGP_STAT_DROPPED_REASON + i] =
	  bgp_stat_gauge ("/bgp/evpn/routes-dropped/%s", bgp_drop_names[i]);
    }

  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_ROUTES], pool_elts (bm->evpn_rib.entries));
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_DROPPED], bgp_evpn_dropped_total ());
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_TUNNELS], pool_elts (bm->evpn_remote_vteps));
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_MACS], pool_elts (bm->evpn_remote_macs));
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_TUNNELS_REFUSED], bm->evpn_tunnels_refused);
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_HEAP_FREE], bm->mem_free);
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_IPV4_ROUTES], bm->rib_table.n_routes);
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_IPV4_DROPPED], bgp_ipv4_dropped_total ());
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_IPV6_ROUTES], bm->rib6_n_paths);
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_IPV6_DROPPED], bgp_ipv6_dropped_total ());
  vlib_stats_set_gauge (bm->stat_global[BGP_STAT_BGP_HEAP_FREE], bm->bgp_heap_free);
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    vlib_stats_set_gauge (bm->stat_global[BGP_STAT_DROPPED_REASON + i], bm->evpn_dropped[i]);

  pool_foreach (c, bm->evpn_vni_counts)
    {
      if (c->stat_routes == ~0)
	{
	  c->stat_routes = bgp_stat_gauge ("/bgp/evpn/vni/%u/routes", c->vni);
	  c->stat_dropped = bgp_stat_gauge ("/bgp/evpn/vni/%u/dropped", c->vni);
	}
      vlib_stats_set_gauge (c->stat_routes, c->routes);
      vlib_stats_set_gauge (c->stat_dropped, c->dropped);
    }

  /* Per-peer imported/filtered need a RIB scan: every 5 s. */
  if (now - last_peer_update < 5.0)
    return;
  last_peer_update = now;
  vec_foreach (peer, bm->peers)
    {
      bgp_peer_counters_t *pc = &peer->counters;
      u32 acc, imp, v4;
      static char *names[] = { "received", "withdrawn", "accepted",
			       "imported", "filtered",	"dropped" };

      if (!pc->stats_created)
	{
	  for (int i = 0; i < ARRAY_LEN (pc->stat); i++)
	    pc->stat[i] = bgp_stat_gauge ("/bgp/peer/%U/evpn/%s", format_bgp_addr,
					  &peer->remote_addr, names[i]);
	  pc->stats_created = 1;
	}
      bgp_peer_route_counts (peer, &acc, &imp, &v4);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_RECEIVED], pc->evpn_received);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_WITHDRAWN], pc->evpn_withdrawn);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_ACCEPTED], acc);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_IMPORTED], imp);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_FILTERED], acc - imp);
      vlib_stats_set_gauge (pc->stat[BGP_PEER_STAT_DROPPED], bgp_peer_dropped_total (peer));
    }
}

void
bgp_limits_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  static f64 last_mem, last_refresh;
  bgp_evpn_vni_count_t *c;

  /* Memory: mallinfo walks the heap under its lock, so sample, don't poll. */
  if (now - last_mem >= 5.0)
    {
      last_mem = now;
      bgp_heap_sample ();
      bgp_main_heap_sample ();
    }

  /* Drop event summary while drops continue. */
  u64 total = bgp_evpn_dropped_total ();
  if (total > bm->evpn_dropped_reported && now - bm->evpn_drop_last_event >= 10.0)
    {
      u8 *s = 0;
      for (int i = 0; i < BGP_DROP_N_REASONS; i++)
	if (bm->evpn_dropped[i])
	  s = format (s, " %s %lu", bgp_drop_names[i], bm->evpn_dropped[i]);
      vlib_log_err (bm->limits_log_class,
		    "%lu EVPN routes dropped in the last %.0fs (totals:%v); see "
		    "show bgp l2vpn evpn limits",
		    total - bm->evpn_dropped_reported, now - bm->evpn_drop_last_event, s);
      vec_free (s);
      bm->evpn_dropped_reported = total;
      bm->evpn_drop_last_event = now;
      bgp_api_send_evpn_drop_event (bm->evpn_last_drop_reason, 0, 0, 0, total);
    }

  /* Recovery: ask peers to re-send once there is room again. */
  if (now - last_refresh >= 30.0)
    {
      u8 room_total = !l->max_routes || pool_elts (bm->evpn_rib.entries) < l->max_routes * 9 / 10;
      u8 want = 0;
      pool_foreach (c, bm->evpn_vni_counts)
	{
	  if (c->refresh_wanted && room_total && !bm->mem_low &&
	      (!l->max_routes_per_bd || c->routes < l->max_routes_per_bd * 9 / 10))
	    {
	      c->refresh_wanted = 0;
	      want = 1;
	    }
	}
      if (bm->memory_refresh_wanted && !bm->mem_low)
	{
	  bm->memory_refresh_wanted = 0;
	  want = 1;
	}
      if (bm->ipv4_refresh_wanted && !bm->mem_low && !bm->bgp_heap_low &&
	  (!l->max_ipv4_routes || bm->rib_table.n_routes < (u64) l->max_ipv4_routes * 9 / 10))
	{
	  bm->ipv4_refresh_wanted = 0;
	  last_refresh = now;
	  vlib_log_notice (bm->limits_log_class, "room for dropped IPv4 routes again: sending "
						 "ROUTE-REFRESH to IPv4 unicast peers");
	  bgp_limits_refresh_peers (BGP_AFI_IPV4, BGP_SAFI_UNICAST);
	}
      if (bm->ipv6_refresh_wanted && !bm->mem_low && !bm->bgp_heap_low &&
	  (!l->max_ipv6_routes || bm->rib6_n_paths < (u64) l->max_ipv6_routes * 9 / 10))
	{
	  bm->ipv6_refresh_wanted = 0;
	  last_refresh = now;
	  vlib_log_notice (bm->limits_log_class, "room for dropped IPv6 routes again: sending "
						 "ROUTE-REFRESH to IPv6 unicast peers");
	  bgp_limits_refresh_peers (BGP_AFI_IPV6, BGP_SAFI_UNICAST);
	}
      if (want)
	{
	  last_refresh = now;
	  vlib_log_notice (bm->limits_log_class, "room for dropped EVPN routes again: sending "
						 "ROUTE-REFRESH to EVPN peers");
	  bgp_limits_refresh_peers (BGP_AFI_L2VPN, BGP_SAFI_EVPN);
	}
    }

  bgp_limits_update_stats (now);
}

/* ---- CLI ------------------------------------------------------------------- */

/* bgp l2vpn evpn limits [max-routes-per-bd <n>] [max-routes <n>]
 *                       [max-tunnels <n>] [min-free-memory <MB>] */
clib_error_t *
bgp_ctl_evpn_limits (bgp_limits_t *l)
{
  bgp_get_main ()->limits = *l;
  /* A raised limit may let blocked MACs get tunnels now. */
  bgp_evpn_l2_resync_all ();
  return 0;
}

/* bgp l2vpn evpn limits [max-routes-per-bd <n>] [max-routes <n>]
 *                       [max-tunnels <n>] [min-free-memory <MB>] */
static clib_error_t *
bgp_limits_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_limits_t l = bgp_get_main ()->limits;
  u32 v;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-routes-per-bd %u", &v))
	l.max_routes_per_bd = v;
      else if (unformat (input, "max-routes %u", &v))
	l.max_routes = v;
      else if (unformat (input, "max-tunnels %u", &v))
	l.max_tunnels = v;
      else if (unformat (input, "min-free-memory %u", &v))
	l.min_free_memory = (u64) v << 20;
      else if (unformat (input, "max-ipv4-routes %u", &v))
	l.max_ipv4_routes = v;
      else if (unformat (input, "max-ipv6-routes %u", &v))
	l.max_ipv6_routes = v;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_evpn_limits (&l);
}

VLIB_CLI_COMMAND (bgp_limits_command, static) = {
  .path = "bgp l2vpn evpn limits",
  .short_help = "bgp l2vpn evpn limits [max-routes-per-bd <n>] [max-routes <n>] "
		"[max-tunnels <n>] [min-free-memory <MB>] [max-ipv4-routes <n>] "
		"[max-ipv6-routes <n>]  (0 = no limit)",
  .function = bgp_limits_command_fn,
};
VLIB_CLI_COMMAND (bgp_limits_alias_command, static) = {
  .path = "bgp limits",
  .short_help = "bgp limits [max-routes-per-bd <n>] [max-routes <n>] "
		"[max-tunnels <n>] [min-free-memory <MB>] [max-ipv4-routes <n>] "
		"[max-ipv6-routes <n>]  (0 = no limit)",
  .function = bgp_limits_command_fn,
};

/* bgp memory-size <MB>: size of the BGP heap (IPv4 and IPv6 RIB, Adj-RIB-In,
 * sessions). Taken when BGP is enabled, so only while it is disabled. */
clib_error_t *
bgp_ctl_memory_size (u64 bytes)
{
  bgp_main_t *bm = bgp_get_main ();

  if (bm->mheap)
    return clib_error_return (0, "BGP is enabled: set memory-size before "
				 "'bgp enable', or disable BGP first");
  if (bytes < BGP_HEAP_MIN_SIZE)
    return clib_error_return (0, "memory-size must be at least %lu MB", BGP_HEAP_MIN_SIZE >> 20);
  bm->heap_size = bytes;
  return 0;
}

BGP_CLI (bgp_memory_size_command, "bgp memory-size",
	 "bgp memory-size <MB>  (BGP heap; while BGP is disabled)")
{
  u32 mb;

  if (!unformat (input, "%u", &mb))
    return clib_error_return (0, "size in MB required");
  return bgp_ctl_memory_size ((u64) mb << 20);
}

/* bgp peer max-routes <addr> <n> [warning-only] */
clib_error_t *
bgp_ctl_peer_set_max_routes (ip46_address_t *addr, u32 n, u8 warning_only)
{
  BGP_GET_PEER (peer, addr);
  peer->max_routes = n;
  peer->max_routes_warning_only = warning_only;
  peer->max_routes_warned = 0;
  return 0;
}

clib_error_t *
bgp_ctl_peer_set_max_ipv4_routes (ip46_address_t *addr, u32 n, u8 warning_only)
{
  BGP_GET_PEER (peer, addr);
  peer->max_ipv4_routes = n;
  peer->max_ipv4_warning_only = warning_only;
  peer->max_ipv4_warned = 0;
  return 0;
}

clib_error_t *
bgp_ctl_peer_set_max_ipv6_routes (ip46_address_t *addr, u32 n, u8 warning_only)
{
  BGP_GET_PEER (peer, addr);
  peer->max_ipv6_routes = n;
  peer->max_ipv6_warning_only = warning_only;
  peer->max_ipv6_warned = 0;
  return 0;
}

/* bgp peer max-routes <addr> <n> [warning-only]
 *                     [l2vpn-evpn|ipv4-unicast|ipv6-unicast] */
BGP_CLI (bgp_peer_max_routes_command, "bgp peer max-routes",
	 "bgp peer max-routes <addr> <n> [warning-only] "
	 "[l2vpn-evpn|ipv4-unicast|ipv6-unicast]")
{
  ip46_address_t addr = { 0 };
  u32 n = ~0;
  u8 warning_only = 0, ipv4 = 0, ipv6 = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_bgp_addr, &addr))
	;
      else if (unformat (input, "ipv4-unicast"))
	ipv4 = 1, ipv6 = 0;
      else if (unformat (input, "ipv6-unicast"))
	ipv6 = 1, ipv4 = 0;
      else if (unformat (input, "l2vpn-evpn"))
	ipv4 = ipv6 = 0;
      else if (unformat (input, "warning-only"))
	warning_only = 1;
      else if (unformat (input, "%u", &n))
	;
      else
	return bgp_cli_unknown (input);
    }
  if (ip46_address_is_zero (&addr) || n == ~0)
    return clib_error_return (0, "usage: bgp peer max-routes <addr> <n> "
				 "[warning-only] [l2vpn-evpn|ipv4-unicast|"
				 "ipv6-unicast]  (0 = no limit)");
  if (ipv6)
    return bgp_ctl_peer_set_max_ipv6_routes (&addr, n, warning_only);
  return ipv4 ? bgp_ctl_peer_set_max_ipv4_routes (&addr, n, warning_only) :
		bgp_ctl_peer_set_max_routes (&addr, n, warning_only);
}

static clib_error_t *
bgp_show_limits_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_limits_t *l = &bm->limits;
  bgp_evpn_vni_count_t *c;

  if (!bm->mem_free) /* before bgp-process took its first sample */
    {
      bgp_heap_sample ();
      bgp_main_heap_sample ();
    }

#define LIM(x) ((x) ? format (0, "%u%c", (x), 0) : format (0, "none%c", 0))
  u8 *a = LIM (l->max_routes_per_bd), *b = LIM (l->max_routes), *t = LIM (l->max_tunnels);
#undef LIM
  vlib_cli_output (vm, "BGP Limits");
  vlib_cli_output (vm,
		   "  Limits: max-routes-per-bd %s, max-routes %s, max-tunnels %s, "
		   "min-free-memory %U",
		   a, b, t, format_memory_size, l->min_free_memory);
  vec_free (a);
  vec_free (b);
  vec_free (t);
  vlib_cli_output (vm, "  Main heap free: %U%s (sampled every 5s)", format_memory_size,
		   bm->mem_free, bm->mem_low ? " LOW: refusing new routes" : "");
  vlib_cli_output (vm, "  EVPN routes: %lu stored, %lu dropped", pool_elts (bm->evpn_rib.entries),
		   bgp_evpn_dropped_total ());
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    vlib_cli_output (vm, "    dropped %-12s %lu  (%s)", bgp_drop_names[i], bm->evpn_dropped[i],
		     bgp_drop_descs[i]);
  vlib_cli_output (vm, "  IPv4 unicast: %u paths stored, limit %u%s, %lu dropped",
		   bm->rib_table.n_routes, l->max_ipv4_routes, l->max_ipv4_routes ? "" : " (none)",
		   bgp_ipv4_dropped_total ());
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    if (bm->ipv4_dropped[i])
      vlib_cli_output (vm, "    dropped %-12s %lu", bgp_drop_names[i], bm->ipv4_dropped[i]);
  vlib_cli_output (vm, "  IPv6 unicast: %u paths stored, limit %u%s, %lu dropped", bm->rib6_n_paths,
		   l->max_ipv6_routes, l->max_ipv6_routes ? "" : " (none)",
		   bgp_ipv6_dropped_total ());
  for (int i = 0; i < BGP_DROP_N_REASONS; i++)
    if (bm->ipv6_dropped[i])
      vlib_cli_output (vm, "    dropped %-12s %lu", bgp_drop_names[i], bm->ipv6_dropped[i]);
  vlib_cli_output (vm, "  BGP heap: %U free of %U, reserve %U%s", format_memory_size,
		   bm->bgp_heap_free, format_memory_size,
		   bm->mheap ? clib_mem_get_heap_size (bm->mheap) :
			       (bm->heap_size ? bm->heap_size : BGP_MEM_HEAP_SIZE),
		   format_memory_size, bm->bgp_heap_reserve,
		   bm->bgp_heap_low ? " LOW: refusing new IPv4 and IPv6 routes" : "");
  vlib_cli_output (vm, "  Tunnels: %lu programmed, %lu refused, %lu to our own VTEP (loop)",
		   pool_elts (bm->evpn_remote_vteps), bm->evpn_tunnels_refused,
		   bm->evpn_own_vtep_refused);
  bgp_show_blank (vm);
  vlib_cli_output (vm, "  %-10s %-10s %-10s %s", "VNI", "Routes", "Dropped", "Refresh pending");
  pool_foreach (c, bm->evpn_vni_counts)
    vlib_cli_output (vm, "  %-10u %-10u %-10lu %s", c->vni, c->routes, c->dropped,
		     c->refresh_wanted ? "yes" : "no");
  return 0;
}

VLIB_CLI_COMMAND (bgp_show_limits_command, static) = {
  .path = "show bgp l2vpn evpn limits",
  .short_help = "show bgp l2vpn evpn limits",
  .function = bgp_show_limits_command_fn,
};
VLIB_CLI_COMMAND (bgp_show_limits_alias_command, static) = {
  .path = "show bgp limits",
  .short_help = "show bgp limits",
  .function = bgp_show_limits_command_fn,
};
