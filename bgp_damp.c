/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_damp.c - IPv4 route flap damping (RFC 2439), eBGP paths only
 *
 * Each (peer, prefix) that flaps gets a penalty: +1000 for a withdrawal,
 * +500 for a change of its attributes. The penalty halves every half-life.
 * Above the suppress limit the peer's path is not used (best path, FIB,
 * peers: flag BGP_RIB_FLAG_DAMPED, see bgp_rib_path_usable) until the
 * penalty is below the reuse limit; it is held at most max-suppress
 * (the penalty is capped). Records below half the reuse limit are freed.
 *
 *   bgp ipv4-unicast dampening [half-life <s>] [reuse <n>] [suppress <n>]
 *                              [max-suppress <s>] | off
 *   show bgp dampening
 *   clear bgp dampening
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>
#include <vppinfra/mhash.h>
#include <math.h>

typedef struct
{
  ip46_address_t peer;
  ip4_address_t prefix;
  u32 len;
} bgp_damp_key_t;

static inline void
bgp_damp_key (bgp_damp_key_t *k, ip46_address_t *peer, ip4_address_t *p, u8 len)
{
  clib_memset (k, 0, sizeof (*k));
  k->peer = *peer;
  k->prefix = *p;
  k->len = len;
}

static void
bgp_damp_init_hash (void)
{
  bgp_main_t *bm = bgp_get_main ();
  if (!bm->damp_hash_init)
    {
      mhash_init (&bm->damp_hash, sizeof (uword), sizeof (bgp_damp_key_t));
      bm->damp_hash_init = 1;
    }
}

static bgp_damp_t *
bgp_damp_find (ip46_address_t *peer, ip4_address_t *p, u8 len)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_damp_key_t k;
  uword *v;

  if (!bm->damp_hash_init)
    return 0;
  bgp_damp_key (&k, peer, p, len);
  v = mhash_get (&bm->damp_hash, &k);
  return v ? pool_elt_at_index (bm->damps, v[0]) : 0;
}

/* The penalty now */
f64
bgp_damp_decay (bgp_damp_t *d, f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  f64 dt = now - d->updated;
  if (dt > 0)
    {
      d->penalty *= exp2 (-dt / bm->damp_half_life);
      d->updated = now;
    }
  return d->penalty;
}

static inline f64
bgp_damp_ceiling (void)
{
  bgp_main_t *bm = bgp_get_main ();
  return bm->damp_reuse * exp2 ((f64) bm->damp_max_suppress / bm->damp_half_life);
}

/* A flap of an eBGP path. Returns 1 if the path is now suppressed. */
int
bgp_damp_event (bgp_session_t *s, ip4_address_t *p, u8 len, u32 penalty)
{
  bgp_main_t *bm = bgp_get_main ();
  f64 now = vlib_time_now (vlib_get_main ());
  bgp_damp_t *d;

  if (!bm->damp_enabled || bgp_session_is_ibgp (s) || bgp_session_is_confed (s))
    return 0;
  if (!(d = bgp_damp_find (&s->remote_addr, p, len)))
    {
      bgp_damp_key_t k;
      bgp_damp_init_hash ();
      pool_get_zero (bm->damps, d);
      d->peer = s->remote_addr;
      d->prefix = *p;
      d->len = len;
      d->updated = now;
      bgp_damp_key (&k, &s->remote_addr, p, len);
      mhash_set (&bm->damp_hash, &k, d - bm->damps, 0);
    }
  bgp_damp_decay (d, now);
  d->penalty = clib_min (d->penalty + penalty, bgp_damp_ceiling ());
  d->flaps++;
  if (!d->suppressed && d->penalty >= bm->damp_suppress)
    {
      d->suppressed = 1;
      bm->damp_n_suppressed++;
      vlib_log_notice (bm->log_class, "dampening: %U/%u from %U suppressed (penalty %.0f)",
		       format_ip4_address, p, len, format_bgp_addr, &d->peer, d->penalty);
    }
  return d->suppressed;
}

/* A path being added: is its (peer, prefix) suppressed? */
int
bgp_damp_suppressed (ip46_address_t *peer, ip4_address_t *p, u8 len)
{
  bgp_damp_t *d;
  if (!bgp_get_main ()->damp_enabled)
    return 0;
  d = bgp_damp_find (peer, p, len);
  return d && d->suppressed;
}

static void
bgp_damp_free (bgp_damp_t *d)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_damp_key_t k;
  bgp_damp_key (&k, &d->peer, &d->prefix, d->len);
  mhash_unset (&bm->damp_hash, &k, 0);
  pool_put (bm->damps, d);
}

/* bgp-process, once a second: decay, reuse, forget */
void
bgp_damp_tick (f64 now)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_damp_t *d;
  u32 *gone = 0, *i;

  if (!pool_elts (bm->damps))
    return;
  pool_foreach (d, bm->damps)
    {
      bgp_damp_decay (d, now);
      if (d->suppressed && d->penalty < bm->damp_reuse)
	{
	  d->suppressed = 0;
	  bm->damp_n_suppressed--;
	  vlib_log_notice (bm->log_class, "dampening: %U/%u from %U reused", format_ip4_address,
			   &d->prefix, d->len, format_bgp_addr, &d->peer);
	  bgp_rib_damp_mark (&d->peer, &d->prefix, d->len, 0);
	}
      if (!d->suppressed && d->penalty < bm->damp_reuse / 2)
	vec_add1 (gone, d - bm->damps);
    }
  vec_foreach (i, gone)
    bgp_damp_free (pool_elt_at_index (bm->damps, *i));
  vec_free (gone);
}

/* Every record goes; suppressed paths are used again */
static void
bgp_damp_clear (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_damp_t *d;
  u32 *all = 0, *i;

  pool_foreach (d, bm->damps)
    vec_add1 (all, d - bm->damps);
  vec_foreach (i, all)
    {
      d = pool_elt_at_index (bm->damps, *i);
      if (d->suppressed)
	{
	  d->suppressed = 0;
	  bgp_rib_damp_mark (&d->peer, &d->prefix, d->len, 0);
	}
      bgp_damp_free (d);
    }
  bm->damp_n_suppressed = 0;
  vec_free (all);
}

/* 0: the default (900 s, 750, 2000, 3600 s) */
clib_error_t *
bgp_ctl_dampening (u8 enable, u32 hl, u32 reuse, u32 sup, u32 max)
{
  bgp_main_t *bm = bgp_get_main ();

  if (!enable)
    {
      bgp_main_thread_lock ();
      bgp_damp_clear ();
      bm->damp_enabled = 0;
      bgp_main_thread_unlock ();
      return 0;
    }
  hl = hl ? hl : 900;
  reuse = reuse ? reuse : 750;
  sup = sup ? sup : 2000;
  max = max ? max : 3600;
  if (sup <= reuse || max < hl)
    return clib_error_return (0, "need reuse < suppress, max-suppress >= "
				 "half-life");
  if ((f64) reuse * exp2 ((f64) max / hl) < sup)
    return clib_error_return (0, "max-suppress too short: the penalty "
				 "could never reach suppress");
  bgp_main_thread_lock ();
  bm->damp_half_life = hl;
  bm->damp_reuse = reuse;
  bm->damp_suppress = sup;
  bm->damp_max_suppress = max;
  bm->damp_enabled = 1;
  bgp_main_thread_unlock ();
  return 0;
}

void
bgp_ctl_clear_dampening (void)
{
  bgp_main_thread_lock ();
  bgp_damp_clear ();
  bgp_main_thread_unlock ();
}

BGP_CLI (bgp_damp_command, "bgp ipv4-unicast dampening",
	 "bgp ipv4-unicast dampening [half-life <s>] [reuse <n>] "
	 "[suppress <n>] [max-suppress <s>] | off  (RFC 2439; "
	 "defaults 900 750 2000 3600)")
{
  u32 hl = 0, reuse = 0, sup = 0, max = 0, v;

  if (unformat (input, "off"))
    return bgp_ctl_dampening (0, 0, 0, 0, 0);
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "half-life %u", &v) && v)
	hl = v;
      else if (unformat (input, "reuse %u", &v) && v)
	reuse = v;
      else if (unformat (input, "suppress %u", &v) && v)
	sup = v;
      else if (unformat (input, "max-suppress %u", &v) && v)
	max = v;
      else
	return bgp_cli_unknown (input);
    }
  return bgp_ctl_dampening (1, hl, reuse, sup, max);
}

/* Seconds until a suppressed route is used again, if it does not flap */
f64
bgp_damp_reuse_in (bgp_damp_t *d, f64 now)
{
  bgp_main_t *bm = bgp_get_main ();

  return d->suppressed ?
	   clib_max (bm->damp_half_life * log2 (bgp_damp_decay (d, now) / bm->damp_reuse), 0.0) :
	   0;
}

BGP_CLI (bgp_show_damp_command, "show bgp dampening", "show bgp dampening")
{
  bgp_main_t *bm = bgp_get_main ();
  f64 now = vlib_time_now (vm);
  bgp_damp_t *d;

  if (!bm->damp_enabled)
    {
      vlib_cli_output (vm, "Dampening: off");
      return 0;
    }
  vlib_cli_output (vm,
		   "Dampening: half-life %u s, reuse %u, suppress %u, "
		   "max-suppress %u s; %lu record(s), %u suppressed",
		   bm->damp_half_life, bm->damp_reuse, bm->damp_suppress, bm->damp_max_suppress,
		   pool_elts (bm->damps), bm->damp_n_suppressed);
  pool_foreach (d, bm->damps)
    {
      f64 pen = bgp_damp_decay (d, now);
      u8 *s = 0;
      if (d->suppressed)
	s =
	  format (0, ", suppressed, reuse in %U", format_bgp_duration, bgp_damp_reuse_in (d, now));
      vlib_cli_output (vm, "  %U/%u from %U: penalty %.0f, %u flap(s)%v", format_ip4_address,
		       &d->prefix, d->len, format_bgp_addr, &d->peer, pen, d->flaps, s);
      vec_free (s);
    }
  return 0;
}

BGP_CLI (bgp_clear_damp_command, "clear bgp dampening", "clear bgp dampening")
{
  bgp_ctl_clear_dampening ();
  return 0;
}
