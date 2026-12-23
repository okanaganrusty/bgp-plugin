/**
 * @file
 * @brief EVPN Adj-RIB-In: every EVPN route received from every peer.
 *
 * Routes are keyed per RFC 7432 section 7, RFC 9136 and RFC 7911:
 *   Type 1: (peer, path ID, RD, ESI, Ethernet tag)
 *   Type 2: (peer, path ID, RD, Ethernet tag, MAC, IP)
 *   Type 3: (peer, path ID, RD, Ethernet tag, originating router IP)
 *   Type 4: (peer, path ID, RD, ESI, originating router IP)
 *   Type 5: (peer, path ID, RD, Ethernet tag, IP prefix)
 * The ESI and labels are attributes, not part of the key. A re-advertisement
 * of the same key replaces the stored route (implicit withdraw), and a
 * withdraw removes exactly that route, so routes from different peers, RDs or
 * ADD-PATH paths never overwrite each other.
 *
 * The dataplane is derived from this table (bgp_l2_mac.c): this file only
 * maintains the table and its (VNI, MAC) / (VNI, VTEP) indices, and marks the
 * affected keys dirty on every change. Because the table is always kept, a
 * change of import policy or VNI mapping is applied by re-evaluating it: no
 * session reset or route refresh is needed (inbound soft reconfiguration for
 * EVPN is always on).
 *
 * BGP thread (main thread) only.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/ethernet/ethernet.h>

int
bgp_evpn_esi_is_zero (const u8 *esi)
{
  for (int i = 0; i < 10; i++)
    if (esi[i])
      return 0;
  return 1;
}

/* mhash has no 10-byte key size (it supports 2-8, then multiples of 4), so
 * by_esi keys are the ESI padded with zeros to 12 bytes. */
#define BGP_EVPN_RIB_ESI_KEY_BYTES 12
STATIC_ASSERT (sizeof (bgp_evpn_l2_key_t) >= BGP_EVPN_RIB_ESI_KEY_BYTES,
	       "by_esi keys are built in a bgp_evpn_l2_key_t");

static u32 bgp_evpn_rib_chain (mhash_t *idx, void *k);

static u32
bgp_evpn_rib_esi_chain (const u8 *esi)
{
  u8 k[BGP_EVPN_RIB_ESI_KEY_BYTES] = { 0 };
  clib_memcpy (k, esi, 10);
  return bgp_evpn_rib_chain (&bgp_get_main ()->evpn_rib.by_esi, k);
}

/* The index an entry lives in, and its key there. NULL: not indexed (an
 * IPv6 Type 5 prefix, stored but never programmed). Every entry is in at
 * most one index, chained through next_same_key. */
static void *
bgp_evpn_rib_index_of (bgp_evpn_rib_entry_t *e, mhash_t **idx,
		       bgp_evpn_l2_key_t *k)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;

  clib_memset (k, 0, sizeof (*k));
  k->vni = e->vni;
  switch (e->key.route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      k->kind = BGP_EVPN_KEY_MAC;
      clib_memcpy (k->mac, e->key.mac, 6);
      *idx = &rib->by_mac;
      return k;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      k->kind = BGP_EVPN_KEY_VTEP;
      k->vtep = e->vtep;
      k->label = bgp_evpn_rib_label (e);
      *idx = &rib->by_imet;
      return k;
    case BGP_EVPN_IP_PREFIX:
      if (e->key.ip_len != 32 && e->key.ip_len != 128)
	return 0;
      k->kind = BGP_EVPN_KEY_PREFIX;
      k->pfx.is_ip6 = e->key.ip_len == 128;
      clib_memcpy (k->pfx.addr, e->key.ip, k->pfx.is_ip6 ? 16 : 4);
      k->pfx.len = e->key.prefix_len;
      *idx = &rib->by_prefix;
      return k;
    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
    case BGP_EVPN_ETHERNET_SEGMENT:
      /* BGP_EVPN_RIB_ESI_KEY_BYTES: the ESI, then zeros (k is zeroed). */
      clib_memcpy ((u8 *) k, e->key.esi, 10);
      *idx = &rib->by_esi;
      return k;
    }
  return 0;
}

/* A Type 2 route with an IP and an L3VNI (label 2) is also a host route
 * in the L3VNI's VRF (RFC 9135): its key there, or 0. VXLAN only: the label
 * is the VNI. */
static bgp_evpn_l2_key_t *
bgp_evpn_rib_host_key (bgp_evpn_rib_entry_t *e, bgp_evpn_l2_key_t *k)
{
  if (e->key.route_type != BGP_EVPN_MAC_IP_ADVERTISEMENT || !e->has_label2 ||
      e->mpls || (e->key.ip_len != 32 && e->key.ip_len != 128))
    return 0;
  clib_memset (k, 0, sizeof (*k));
  k->vni = e->label2;
  k->kind = BGP_EVPN_KEY_PREFIX;
  k->pfx.is_ip6 = e->key.ip_len == 128;
  clib_memcpy (k->pfx.addr, e->key.ip, k->pfx.is_ip6 ? 16 : 4);
  k->pfx.len = e->key.ip_len;
  return k;
}

static void
bgp_evpn_rib_mark (bgp_evpn_rib_entry_t *e)
{
  bgp_evpn_l2_key_t hk;
  if (bgp_evpn_rib_host_key (e, &hk))
    bgp_evpn_l2_mark_prefix (hk.vni, hk.pfx.addr, e->key.ip_len, hk.pfx.len);

  switch (e->key.route_type)
    {
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
      bgp_evpn_l2_mark_mac (e->vni, e->key.mac);
      break;
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      bgp_evpn_l2_mark_imet (e->vni, &e->vtep, bgp_evpn_rib_label (e));
      break;
    case BGP_EVPN_IP_PREFIX:
      bgp_evpn_l2_mark_prefix (e->vni, e->key.ip, e->key.ip_len,
			       e->key.prefix_len);
      break;
    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
    case BGP_EVPN_ETHERNET_SEGMENT:
      bgp_evpn_l2_mark_esi (e->key.esi);
      break;
    }
}

static void
bgp_evpn_rib_link (u32 index)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e = pool_elt_at_index (rib->entries, index);
  bgp_evpn_l2_key_t kb;
  mhash_t *idx;
  void *k = bgp_evpn_rib_index_of (e, &idx, &kb);

  bgp_evpn_l2_key_t hk;
  uword *p;

  e->next_same_host = ~0;
  if (bgp_evpn_rib_host_key (e, &hk))
    {
      p = mhash_get (&rib->by_host, &hk);
      e->next_same_host = p ? p[0] : ~0;
      mhash_set (&rib->by_host, &hk, index, 0);
    }
  e->next_same_key = ~0;
  if (!k)
    return;
  p = mhash_get (idx, k);
  e->next_same_key = p ? p[0] : ~0;
  mhash_set (idx, k, index, 0);
}

static void
bgp_evpn_rib_unlink_host (u32 index)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e = pool_elt_at_index (rib->entries, index);
  bgp_evpn_l2_key_t hk;
  uword *p;
  u32 cur, prev = ~0;

  if (!bgp_evpn_rib_host_key (e, &hk) || !(p = mhash_get (&rib->by_host, &hk)))
    return;
  for (cur = p[0]; cur != ~0;
       prev = cur, cur = pool_elt_at_index (rib->entries, cur)->next_same_host)
    {
      if (cur != index)
	continue;
      if (prev != ~0)
	pool_elt_at_index (rib->entries, prev)->next_same_host =
	  e->next_same_host;
      else if (e->next_same_host == ~0)
	mhash_unset (&rib->by_host, &hk, 0);
      else
	mhash_set (&rib->by_host, &hk, e->next_same_host, 0);
      break;
    }
  e->next_same_host = ~0;
}

static void
bgp_evpn_rib_unlink (u32 index)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e = pool_elt_at_index (rib->entries, index);
  bgp_evpn_l2_key_t kb;
  mhash_t *idx;
  void *k = bgp_evpn_rib_index_of (e, &idx, &kb);
  uword *p;
  u32 cur, prev = ~0;

  bgp_evpn_rib_unlink_host (index);
  if (!k || !(p = mhash_get (idx, k)))
    return;

  for (cur = p[0]; cur != ~0;
       prev = cur, cur = pool_elt_at_index (rib->entries, cur)->next_same_key)
    {
      if (cur != index)
	continue;
      if (prev == ~0)
	{
	  if (e->next_same_key == ~0)
	    mhash_unset (idx, k, 0);
	  else
	    mhash_set (idx, k, e->next_same_key, 0);
	}
      else
	pool_elt_at_index (rib->entries, prev)->next_same_key = e->next_same_key;
      break;
    }
  e->next_same_key = ~0;
}

/* First entry of the chain for a key, or ~0. */
static u32
bgp_evpn_rib_chain (mhash_t *idx, void *k)
{
  uword *p;
  if (!bgp_get_main ()->evpn_rib.initialized || !(p = mhash_get (idx, k)))
    return ~0;
  return p[0];
}

void
bgp_evpn_rib_init (void)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;

  if (rib->initialized)
    return;
  mhash_init (&rib->by_key, sizeof (uword), sizeof (bgp_evpn_rib_key_t));
  mhash_init (&rib->by_mac, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  mhash_init (&rib->by_imet, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  mhash_init (&rib->by_prefix, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  mhash_init (&rib->by_host, sizeof (uword), sizeof (bgp_evpn_l2_key_t));
  mhash_init (&rib->by_esi, sizeof (uword), BGP_EVPN_RIB_ESI_KEY_BYTES);
  rib->attrs_by_data = hash_create_vec (0, sizeof (u8), sizeof (uword));
  rib->initialized = 1;
}

/* Drop every stored route without touching the dataplane (bgp disable,
 * after bgp_evpn_l2_flush_all). */
void
bgp_evpn_rib_reset (void)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_attrs_t *a;

  if (!rib->initialized)
    return;
  pool_foreach (e, rib->entries)
    {
      vec_free (e->rts);
      vec_free (e->nlri);
    }
  pool_free (rib->entries);
  hash_free (rib->attrs_by_data);
  pool_foreach (a, rib->attrs)
    vec_free (a->data);
  pool_free (rib->attrs);
  bgp_mhash_free (&rib->by_key);
  bgp_mhash_free (&rib->by_mac);
  bgp_mhash_free (&rib->by_imet);
  bgp_mhash_free (&rib->by_prefix);
  bgp_mhash_free (&rib->by_host);
  bgp_mhash_free (&rib->by_esi);
  clib_memset (rib, 0, sizeof (*rib));
}

/* The path attributes of an UPDATE with EVPN routes, to keep with them:
 * returns a reference (index + 1), which bgp_evpn_attrs_put gives back; 0
 * without an MP_REACH_NLRI. The caller has checked the lengths. */
u32
bgp_evpn_attrs_get (u8 *attrs, u32 len, u8 as4)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_attrs_t *a;
  u8 *data = 0, *mp = 0;
  u32 off, h, vlen, mp_len_off;
  uword *p;

  for (off = 0; off < len; off += h + vlen)
    {
      u8 *at = attrs + off;
      u8 ext = at[0] & BGP_ATTR_FLAG_EXTENDED;
      h = ext ? 4 : 3;
      vlen = ext ? clib_net_to_host_u16 (*(u16 *) (at + 2)) : at[2];
      if (at[1] == BGP_ATTR_MP_REACH_NLRI)
	mp = at + h;
      else if (at[1] != BGP_ATTR_MP_UNREACH_NLRI)
	vec_add (data, at, h + vlen);
    }
  if (!mp)
    {
      vec_free (data);
      return 0;
    }
  {
    u8 mh[4] = { BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTENDED,
		 BGP_ATTR_MP_REACH_NLRI, 0, 0 };
    vec_add (data, mh, 4);
    mp_len_off = vec_len (data) - 2;
    vec_add (data, mp, 4 + mp[3] + 1); /* AFI, SAFI, next hop, reserved */
    vec_add1 (data, as4 != 0);
  }

  bgp_evpn_rib_init ();
  p = hash_get_mem (rib->attrs_by_data, data);
  if (p)
    {
      vec_free (data);
      a = pool_elt_at_index (rib->attrs, p[0]);
    }
  else
    {
      pool_get_zero (rib->attrs, a);
      a->data = data;
      a->mp_len_off = mp_len_off;
      hash_set_mem (rib->attrs_by_data, a->data, a - rib->attrs);
    }
  a->refs++;
  return a - rib->attrs + 1;
}

void
bgp_evpn_attrs_put (u32 ref)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_attrs_t *a;

  if (!ref)
    return;
  a = pool_elt_at_index (rib->attrs, ref - 1);
  if (--a->refs)
    return;
  hash_unset_mem (rib->attrs_by_data, a->data);
  vec_free (a->data);
  pool_put (rib->attrs, a);
}

/* The same attributes, as received (vni and mpls are derived from them) */
static int
bgp_evpn_rib_same_route (bgp_evpn_rib_entry_t *a, bgp_evpn_rib_entry_t *b)
{
  return a->vtep.as_u32 == b->vtep.as_u32 && a->mobility_seq == b->mobility_seq &&
	 a->sticky == b->sticky && !memcmp (a->esi, b->esi, 10) &&
	 a->label == b->label && a->has_label == b->has_label &&
	 a->encaps == b->encaps && a->esi_label_flags == b->esi_label_flags &&
	 a->df.alg == b->df.alg && a->df.caps == b->df.caps &&
	 a->df.pref == b->df.pref &&
	 a->has_rmac == b->has_rmac && !memcmp (a->rmac, b->rmac, 6) &&
	 a->has_label2 == b->has_label2 && a->label2 == b->label2 &&
	 ip46_address_is_equal (&a->gw, &b->gw) && vec_is_equal (a->rts, b->rts);
}

/* Store or replace a received route. Returns 0 and takes ownership of
 * route->rts and route->nlri, or returns BGP_DROP_<reason> + 1 if a new route
 * was refused by a limit (bgp_evpn_admit); the caller then still owns them.
 * It takes its own reference to route->attrs.
 * Replacing a stored route is never refused. */
int
bgp_evpn_rib_update (bgp_evpn_rib_entry_t *route)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  uword *p;
  u32 index;

  f64 received = vlib_time_now (vlib_get_main ());

  bgp_evpn_rib_init ();
  p = mhash_get (&rib->by_key, &route->key);

  if (p)
    {
      /* Implicit withdraw: the old (vni, mac|vtep) may differ from the new. */
      index = p[0];
      e = pool_elt_at_index (rib->entries, index);
      bgp_evpn_rib_unlink (index);
      bgp_evpn_rib_mark (e);
      bgp_evpn_account (e, -1);
      if (bgp_evpn_rib_same_route (e, route))
	received = e->timestamp; /* re-sent unchanged: it keeps its age */
      vec_free (e->rts);
      vec_free (e->nlri);
      /* The caller has a reference: the same ones do not go away here */
      bgp_evpn_attrs_put (e->attrs);
    }
  else
    {
      int drop = bgp_evpn_admit (route);
      if (drop)
	{
	  bgp_evpn_record_drop (route, drop - 1);
	  return drop;
	}
      pool_get_zero (rib->entries, e);
      index = e - rib->entries;
      mhash_set (&rib->by_key, &route->key, index, 0);
    }

  *e = *route;
  e->stale = 0;
  e->timestamp = received;
  if (e->attrs)
    pool_elt_at_index (rib->attrs, e->attrs - 1)->refs++;
  route->rts = 0;
  route->nlri = 0;

  bgp_evpn_rib_link (index);
  bgp_evpn_rib_mark (e);
  bgp_evpn_account (e, 1);
  return 0;
}

static void
bgp_evpn_rib_delete_index (u32 index)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e = pool_elt_at_index (rib->entries, index);

  bgp_evpn_rib_unlink (index);
  bgp_evpn_rib_mark (e);
  bgp_evpn_account (e, -1);
  mhash_unset (&rib->by_key, &e->key, 0);
  vec_free (e->rts);
  vec_free (e->nlri);
  bgp_evpn_attrs_put (e->attrs);
  pool_put (rib->entries, e);
}

void
bgp_evpn_rib_withdraw (bgp_evpn_rib_key_t *key)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  uword *p;

  if (!rib->initialized || !(p = mhash_get (&rib->by_key, key)))
    return; /* never stored (or already gone): nothing to do */
  bgp_evpn_rib_delete_index (p[0]);
}

/* Collect the indices of a peer's entries (optionally only stale ones), so
 * they can be deleted without mutating the pool while iterating it. */
static u32 *
bgp_evpn_rib_peer_indices (ip46_address_t *peer, u8 stale_only)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  u32 *v = 0;

  if (!rib->initialized)
    return 0;
  pool_foreach (e, rib->entries)
    {
      if (bgp_addr_eq (&e->key.peer, peer) && (!stale_only || e->stale))
	vec_add1 (v, e - rib->entries);
    }
  return v;
}

/* Session to the peer went down: remove all its routes. */
void
bgp_evpn_rib_peer_down (ip46_address_t *peer)
{
  u32 *v = bgp_evpn_rib_peer_indices (peer, 0), *i;

  vec_foreach (i, v)
    bgp_evpn_rib_delete_index (*i);
  if (vec_len (v))
    vlib_log_info (bgp_get_main ()->log_class,
		   "EVPN: removed %u routes from peer %U", vec_len (v),
		   format_bgp_addr, peer);
  vec_free (v);
}

/* Enhanced Route Refresh: BoRR received. */
void
bgp_evpn_rib_mark_peer_stale (ip46_address_t *peer)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;

  if (!rib->initialized)
    return;
  pool_foreach (e, rib->entries)
    {
      if (bgp_addr_eq (&e->key.peer, peer))
	e->stale = 1;
    }
}

/* Enhanced Route Refresh: EoRR received. Routes the peer did not re-send are
 * gone. */
u32
bgp_evpn_rib_purge_peer_stale (ip46_address_t *peer)
{
  u32 *v = bgp_evpn_rib_peer_indices (peer, 1), *i, n = vec_len (v);

  vec_foreach (i, v)
    bgp_evpn_rib_delete_index (*i);
  vec_free (v);
  return n;
}

/* Inbound soft reconfiguration for one peer: re-evaluate its routes. */
void
bgp_evpn_rib_mark_peer_dirty (ip46_address_t *peer)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;

  if (!rib->initialized)
    return;
  pool_foreach (e, rib->entries)
    {
      if (bgp_addr_eq (&e->key.peer, peer))
	bgp_evpn_rib_mark (e);
    }
}

void
bgp_evpn_rib_mark_all_dirty (void)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;

  if (!rib->initialized)
    return;
  pool_foreach (e, rib->entries)
    bgp_evpn_rib_mark (e);
}

u32
bgp_evpn_rib_count_peer (ip46_address_t *peer)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  u32 n = 0;

  if (!rib->initialized)
    return 0;
  pool_foreach (e, rib->entries)
    {
      if (bgp_addr_eq (&e->key.peer, peer))
	n++;
    }
  return n;
}

bgp_vni_bd_map_t *
bgp_vni_bd_map_find_by_vni (u32 vni)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;

  vec_foreach (map, bm->vni_bd_maps)
    {
      if (map->vni == vni)
	return map;
    }
  return 0;
}

/* VXLAN EVPN (RFC 8365) carries the 24-bit VNI in the label fields (Type 2
 * Label1, Type 3 PMSI Tunnel label). Most implementations put the VNI there
 * as is; some put it in the top 20 bits like an MPLS label. Prefer the
 * reading that matches a configured VNI. */
u32
bgp_evpn_resolve_vni (u32 raw_label)
{
  if (bgp_vni_bd_map_find_by_vni (raw_label))
    return raw_label;
  if (bgp_vni_bd_map_find_by_vni (raw_label >> 4))
    return raw_label >> 4;
  return raw_label;
}

/* Does a route target name this VNI? <AS>:<VNI> with a 4-byte value
 * (type 0x00), including the RFC 8365 section 5.1.2.1 auto-derived form whose
 * top byte carries the A bit, type and domain-ID (VNI in the low 24 bits);
 * or a 2-byte value (type 0x02, 4-byte AS) when the VNI fits. */
static int
bgp_evpn_rt_names_vni (u8 type, u32 val, u32 vni)
{
  if (type == 0x00)
    return val == vni || (val & 0x00FFFFFF) == vni;
  if (type == 0x02)
    return vni <= 0xFFFF && val == vni;
  return 0;
}

/* Does a route with these route targets match an import list? *:<n> matches
 * any AS. */
int
bgp_rt_list_match (bgp_ext_community_t *rts, bgp_ext_community_t *import_rts)
{
  bgp_ext_community_t *rt, *irt;

  vec_foreach (rt, rts)
    {
      u8 type = rt->type & 0x3F;
      if (rt->subtype != BGP_EVPN_EXT_COM_RT || type > 0x02)
	continue;
      vec_foreach (irt, import_rts)
	{
	  if (irt->as == BGP_RT_ANY_AS)
	    {
	      if (type != 0x01 && irt->val == rt->val)
		return 1;
	    }
	  else if ((irt->type & 0x3F) == type && irt->as == rt->as &&
		   irt->val == rt->val)
	    return 1;
	}
    }
  return 0;
}

/* Route-target import check for a VNI. The import set of a VNI is:
 *   - the auto RT, unless auto-RT import is disabled:
 *       <auto-rt AS>:<VNI>, or with "auto-rt enable import any-as"
 *       <any AS>:<VNI>: any route whose RT names one of our mapped VNIs
 *       (eBGP fabrics where each leaf uses its own AS);
 *       of a 4-byte AS the low 16 bits (BGP_EVPN_RT_AS), or the AS itself in
 *       a 4-byte AS route target;
 *   - the import route targets of the VNI's route-map, if it has one
 *     (*:<n> matches any AS).
 * A route is imported when it carries at least one of them. With
 * import-policy any, every route passes (the old behaviour). */
static int
bgp_evpn_rts_in_import_set (bgp_ext_community_t *rts, u32 vni,
			    bgp_vni_bd_map_t *map)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_route_map_t *rm = bgp_vni_route_map (map);
  bgp_ext_community_t *rt;
  u32 auto_as = bgp_evpn_auto_rt_as ();

  vec_foreach (rt, rts)
    {
      u8 type = rt->type & 0x3F;
      if (rt->subtype != BGP_EVPN_EXT_COM_RT || type > 0x02)
	continue;
      if (bm->evpn_auto_rt_import && bgp_evpn_rt_names_vni (type, rt->val, vni) &&
	  (bm->evpn_auto_rt_any_as ||
	   rt->as == (type == 0x00 ? BGP_EVPN_RT_AS (auto_as) : auto_as)))
	return 1;
    }
  return rm && bgp_rt_list_match (rts, rm->import_rts);
}

int
bgp_evpn_rt_import_match (bgp_ext_community_t *rts, u32 vni)
{
  return bgp_get_main ()->evpn_import_any ||
	 bgp_evpn_rts_in_import_set (rts, vni, bgp_vni_bd_map_find_by_vni (vni));
}

/* VNI of a Type 3 route: the PMSI Tunnel label (RFC 8365 section 5.1.3);
 * else a non-zero Ethernet tag; else a route target whose value is a
 * configured VNI; else the low 16 bits of a type 1 RD (this plugin's own
 * RD encoding). */
static u32
bgp_evpn_imet_vni (bgp_evpn_rib_entry_t *e)
{
  bgp_ext_community_t *rt;

  if (e->has_label)
    return bgp_evpn_resolve_vni (e->label);
  if (e->key.ethernet_tag)
    return e->key.ethernet_tag;
  vec_foreach (rt, e->rts)
    {
      if (rt->subtype != BGP_EVPN_EXT_COM_RT)
	continue;
      if (bgp_vni_bd_map_find_by_vni (rt->val))
	return rt->val;
      /* RFC 8365 auto-derived RT: VNI in the low 24 bits */
      if ((rt->type & 0x3F) == 0x00 &&
	  bgp_vni_bd_map_find_by_vni (rt->val & 0x00FFFFFF))
	return rt->val & 0x00FFFFFF;
    }
  if (((e->key.rd[0] << 8) | e->key.rd[1]) == 1)
    return (e->key.rd[6] << 8) | e->key.rd[7];
  return 0;
}

/* The VNI here a received route belongs to, and whether its label is an MPLS
 * label.
 *   VXLAN: the label is the VNI, the same everywhere.
 *   MPLS (RFC 7432): the label only means something to the PE that sent it;
 *   the route targets name the VNI: the first MPLS VNI that imports one of
 *   them. A route without Encapsulation community can be either (RFC 8365
 *   5.1.3: the default is MPLS, or what is configured): MPLS if an MPLS VNI
 *   here imports it.
 * A Type 5 route with a gateway IP needs no label (RFC 9136 3.2): with label
 *   0, the VXLAN L3VNI that imports it. */
static inline u8
bgp_evpn_rib_vni_by_rt (bgp_evpn_rib_entry_t *e)
{
  return !e->label && bgp_evpn_rib_gateway (e) != 0;
}

void
bgp_evpn_rib_resolve (bgp_evpn_rib_entry_t *e)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;
  u8 l3 = e->key.route_type == BGP_EVPN_IP_PREFIX;
  u8 only_mpls = (e->encaps & BGP_EVPN_ENCAP_MPLS) &&
		 !(e->encaps & BGP_EVPN_ENCAP_VXLAN);

  e->vni = 0;
  e->mpls = 0;
  if (e->key.route_type == BGP_EVPN_ETHERNET_SEGMENT ||
      (e->key.route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY &&
       e->key.ethernet_tag == BGP_EVPN_MAX_ET))
    return; /* not tied to one VNI */

  if (!e->encaps || (e->encaps & BGP_EVPN_ENCAP_MPLS))
    {
      vec_foreach (map, bm->vni_bd_maps)
	if (map->mpls && map->is_l3vni == l3 &&
	    bgp_evpn_rts_in_import_set (e->rts, map->vni, map))
	  {
	    e->vni = map->vni;
	    e->mpls = 1;
	    return;
	  }
      if (only_mpls)
	{
	  /* Not imported. Name the VXLAN VNI it was meant for, to show it. */
	  e->mpls = 1;
	  vec_foreach (map, bm->vni_bd_maps)
	    if (map->is_l3vni == l3 &&
		bgp_evpn_rts_in_import_set (e->rts, map->vni, map))
	      {
		e->vni = map->vni;
		return;
	      }
	  return;
	}
    }
  if (bgp_evpn_rib_vni_by_rt (e))
    {
      vec_foreach (map, bm->vni_bd_maps)
	if (map->is_l3vni && !map->mpls &&
	    bgp_evpn_rts_in_import_set (e->rts, map->vni, map))
	  {
	    e->vni = map->vni;
	    return;
	  }
    }
  e->vni = e->key.route_type == BGP_EVPN_INCLUSIVE_MULTICAST ?
	     bgp_evpn_imet_vni (e) :
	     bgp_evpn_resolve_vni (e->label);
}

/* VNI maps, encapsulations or route targets changed: the stored routes that
 * are, or could be, MPLS may belong to another VNI now. */
void
bgp_evpn_rib_resolve_all (void)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_evpn_rib_t *rib = &bm->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_vni_bd_map_t *map;
  u8 have_mpls = 0;

  if (!rib->initialized)
    return;
  vec_foreach (map, bm->vni_bd_maps)
    have_mpls |= map->mpls;

  pool_foreach (e, rib->entries)
    {
      bgp_evpn_rib_entry_t new = *e;

      if (!e->mpls && !(e->encaps & BGP_EVPN_ENCAP_MPLS) &&
	  (e->encaps || !have_mpls) && !bgp_evpn_rib_vni_by_rt (e))
	continue;
      bgp_evpn_rib_resolve (&new);
      if (new.vni == e->vni && new.mpls == e->mpls)
	continue;
      bgp_evpn_rib_unlink (e - rib->entries);
      bgp_evpn_rib_mark (e);
      bgp_evpn_account (e, -1);
      e->vni = new.vni;
      e->mpls = new.mpls;
      bgp_evpn_rib_link (e - rib->entries);
      bgp_evpn_rib_mark (e);
      bgp_evpn_account (e, 1);
    }
}

/* Import policy, evaluated on every recompute so a policy change takes
 * effect on the stored routes:
 *   Type 2/3: the VNI is mapped to a (layer 2) bridge domain.
 *   Type 5:   the VNI is a configured L3VNI.
 *   Both:     its encapsulation is the VNI's (VXLAN or MPLS).
 *   Type 1:   per-EVI like Type 2; per-ES (tag MAX-ET) for any mapped VNI.
 *   Type 4:   the ESI is one of our local Ethernet Segments (the ES-Import
 *             RT is derived from the ESI, so this is the same test).
 * Types 1/2/3/5 also need a route target in the VNI's import set
 * (bgp_evpn_rt_import_match). */
int
bgp_evpn_rib_entry_imported (bgp_evpn_rib_entry_t *e)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_vni_bd_map_t *map;

  if (bgp_evpn_rib_entry_from_us (e))
    return 0; /* our own route, returned */

  switch (e->key.route_type)
    {
    case BGP_EVPN_ETHERNET_SEGMENT:
      return bgp_evpn_es_find_by_esi (e->key.esi) != 0;

    case BGP_EVPN_ETHERNET_AUTO_DISCOVERY:
      if (e->key.ethernet_tag == BGP_EVPN_MAX_ET)
	{
	  /* Per-ES: imported if its RTs match the import set of any layer 2
	   * VNI we have (it carries the RTs of every VNI on the ES). */
	  bgp_vni_bd_map_t *m;
	  vec_foreach (m, bm->vni_bd_maps)
	    if (!m->is_l3vni && bgp_evpn_rt_import_match (e->rts, m->vni))
	      return 1;
	  return 0;
	}
      /* per-EVI: fall through to the layer 2 rule */
    case BGP_EVPN_MAC_IP_ADVERTISEMENT:
    case BGP_EVPN_INCLUSIVE_MULTICAST:
      map = bgp_vni_bd_map_find_by_vni (e->vni);
      if (!map || map->is_l3vni)
	return 0;
      break;

    case BGP_EVPN_IP_PREFIX:
      map = bgp_vni_bd_map_find_by_vni (e->vni);
      if (!map || !map->is_l3vni)
	return 0;
      break;

    default:
      return 0;
    }

  if (e->mpls != map->mpls)
    return 0;
  return bgp_evpn_rt_import_match (e->rts, e->vni);
}

/* Best imported Type 2 route for (vni, mac), RFC 7432 section 15: a sticky
 * (static) MAC wins, then the highest MAC Mobility sequence, then the lowest
 * VTEP address. Peer and path ID break remaining ties so the choice is
 * stable. NULL if none. */
bgp_evpn_rib_entry_t *
bgp_evpn_rib_best_mac (u32 vni, const u8 *mac)
{
  return bgp_evpn_rib_best_mac_but (vni, mac, 0);
}

/* The IP addresses (Type 2 MAC/IP routes) imported for a MAC from one
 * VTEP, added to *ips without duplicates: ARP/ND suppression */
void
bgp_evpn_rib_mac_ips (u32 vni, const u8 *mac, ip4_address_t *vtep,
		      bgp_evpn_mac_ip_t **ips)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_mac_ip_t a, *x;
  bgp_evpn_l2_key_t k;
  uword *p;
  u32 i;

  if (!rib->initialized)
    return;
  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  k.kind = BGP_EVPN_KEY_MAC;
  clib_memcpy (k.mac, mac, 6);
  if (!(p = mhash_get (&rib->by_mac, &k)))
    return;
  for (i = p[0]; i != ~0; i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if ((e->key.ip_len != 32 && e->key.ip_len != 128) ||
	  e->vtep.as_u32 != vtep->as_u32 || !bgp_evpn_rib_entry_imported (e))
	continue;
      clib_memset (&a, 0, sizeof (a));
      a.is_ip6 = e->key.ip_len == 128;
      if (a.is_ip6)
	clib_memcpy (&a.ip.ip6, e->key.ip, 16);
      else
	clib_memcpy (&a.ip.ip4, e->key.ip, 4);
      vec_foreach (x, *ips)
	if (!memcmp (x, &a, sizeof (a)))
	  break;
      if (x == vec_end (*ips))
	vec_add1 (*ips, a);
    }
}

/* The same without one path (to say why the best path wins) */
bgp_evpn_rib_entry_t *
bgp_evpn_rib_best_mac_but (u32 vni, const u8 *mac, bgp_evpn_rib_entry_t *but)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e, *best = 0;
  bgp_evpn_l2_key_t k;
  uword *p;
  u32 i;

  if (!rib->initialized)
    return 0;
  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  k.kind = BGP_EVPN_KEY_MAC;
  clib_memcpy (k.mac, mac, 6);
  if (!rib->initialized || !(p = mhash_get (&rib->by_mac, &k)))
    return 0;

  for (i = p[0]; i != ~0; i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (e == but || e->vtep.as_u32 == 0 || !bgp_evpn_rib_entry_imported (e))
	continue;
      if (!best)
	{
	  best = e;
	  continue;
	}
      if (e->sticky != best->sticky)
	{
	  if (e->sticky)
	    best = e;
	  continue;
	}
      if (e->mobility_seq != best->mobility_seq)
	{
	  if (e->mobility_seq > best->mobility_seq)
	    best = e;
	  continue;
	}
      u32 a = clib_net_to_host_u32 (e->vtep.as_u32);
      u32 b = clib_net_to_host_u32 (best->vtep.as_u32);
      if (a != b)
	{
	  if (a < b)
	    best = e;
	  continue;
	}
      if (bgp_addr_cmp (&e->key.peer, &best->key.peer) < 0 ||
	  (bgp_addr_eq (&e->key.peer, &best->key.peer) &&
	   e->key.path_id < best->key.path_id))
	best = e;
    }
  return best;
}

/* Does any imported Type 3 route want a flood tunnel to (vni, vtep, label)? */
int
bgp_evpn_rib_want_imet (u32 vni, ip4_address_t *vtep, u32 label)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_l2_key_t k;
  uword *p;
  u32 i;

  if (!rib->initialized || vtep->as_u32 == 0)
    return 0;
  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  k.kind = BGP_EVPN_KEY_VTEP;
  k.vtep = *vtep;
  k.label = label;
  if (!rib->initialized || !(p = mhash_get (&rib->by_imet, &k)))
    return 0;

  for (i = p[0]; i != ~0; i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (bgp_evpn_rib_entry_imported (e))
	return 1;
    }
  return 0;
}

static int
bgp_evpn_nh_cmp (void *a, void *b)
{
  u32 x = clib_net_to_host_u32 (((bgp_evpn_nh_t *) a)->addr.as_u32);
  u32 y = clib_net_to_host_u32 (((bgp_evpn_nh_t *) b)->addr.as_u32);
  return x < y ? -1 : x > y;
}

static void
bgp_evpn_ip4_add_unique (ip4_address_t **v, ip4_address_t *a)
{
  ip4_address_t *x;
  vec_foreach (x, *v)
    if (x->as_u32 == a->as_u32)
      return;
  vec_add1 (*v, *a);
}

/* Remote Ethernet Segment, for aliasing and backup paths (RFC 7432 sections
 * 8.2 and 8.4). The PEs usable for (esi, vni) are those with an imported
 * per-EVI A-D route for the VNI AND a per-ES A-D route for the ESI:
 * withdrawing the per-ES route takes a PE out for every VNI at once (mass
 * withdraw). Returns the count (ascending in *out), or -1 if no per-ES A-D
 * route exists for the ESI at all (treat the MAC as single-homed).
 * *single_active: some PE marked the ES single-active. With MPLS, the label
 * to reach the MAC through that PE is the one in its per-EVI route. */
int
bgp_evpn_rib_es_vteps (const u8 *esi, u32 vni, bgp_evpn_nh_t **out,
		       u8 *single_active)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  ip4_address_t *per_es = 0;
  bgp_evpn_nh_t *per_evi = 0, *a;
  u32 i;

  *out = 0;
  *single_active = 0;
  for (i = bgp_evpn_rib_esi_chain (esi); i != ~0;
       i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (e->key.route_type != BGP_EVPN_ETHERNET_AUTO_DISCOVERY ||
	  e->vtep.as_u32 == 0 || !bgp_evpn_rib_entry_imported (e))
	continue;
      if (e->key.ethernet_tag == BGP_EVPN_MAX_ET)
	{
	  bgp_evpn_ip4_add_unique (&per_es, &e->vtep);
	  *single_active |= e->esi_label_flags & 1;
	}
      else if (e->vni == vni)
	{
	  bgp_evpn_nh_t nh = { .addr = e->vtep, .label = bgp_evpn_rib_label (e) };
	  u8 dup = 0;
	  vec_foreach (a, per_evi)
	    dup |= a->addr.as_u32 == nh.addr.as_u32;
	  if (!dup)
	    vec_add1 (per_evi, nh);
	}
    }

  if (!vec_len (per_es))
    {
      vec_free (per_evi);
      return -1;
    }

  vec_foreach (a, per_evi)
    {
      ip4_address_t *b;
      vec_foreach (b, per_es)
	if (b->as_u32 == a->addr.as_u32)
	  {
	    vec_add1 (*out, *a);
	    break;
	  }
    }
  vec_sort_with_function (*out, bgp_evpn_nh_cmp);
  vec_free (per_es);
  vec_free (per_evi);
  return vec_len (*out);
}

/* Other PEs attached to one of our local Ethernet Segments: originating IPs
 * of the imported Type 4 routes for the ESI. */
bgp_evpn_es_member_t *
bgp_evpn_rib_es_members (const u8 *esi)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_es_member_t *v = 0, *m;
  u32 i;

  for (i = bgp_evpn_rib_esi_chain (esi); i != ~0;
       i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (e->key.route_type == BGP_EVPN_ETHERNET_SEGMENT &&
	  e->vtep.as_u32 && bgp_evpn_rib_entry_imported (e))
	{
	  vec_foreach (m, v)
	    if (m->addr.as_u32 == e->vtep.as_u32)
	      break;
	  if (m == vec_end (v))
	    {
	      vec_add2 (v, m, 1);
	      m->addr = e->vtep;
	      m->df = e->df;
	    }
	}
    }
  return v;
}

/* Imported Type 5 routes for (L3VNI, prefix) that can be programmed: they
 * need a VTEP and a router MAC (interface-less model), a gateway IP, or a
 * usable label.
 * For a host prefix, also the Type 2 host routes of the L3VNI. */
void
bgp_evpn_rib_prefix_paths (u32 vni, const u8 *prefix, u8 ip_len, u8 len,
			   bgp_evpn_rib_entry_t ***out)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_l2_key_t k;
  u32 i;

  clib_memset (&k, 0, sizeof (k));
  k.vni = vni;
  k.kind = BGP_EVPN_KEY_PREFIX;
  k.pfx.is_ip6 = ip_len == 128;
  clib_memcpy (k.pfx.addr, prefix, k.pfx.is_ip6 ? 16 : 4);
  k.pfx.len = len;

  for (i = bgp_evpn_rib_chain (&rib->by_prefix, &k); i != ~0;
       i = e->next_same_key)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (e->vtep.as_u32 &&
	  (e->mpls ? bgp_evpn_rib_label (e) >= BGP_EVPN_MPLS_LABEL_MIN :
		     e->has_rmac || bgp_evpn_rib_gateway (e)) &&
	  bgp_evpn_rib_entry_imported (e))
	vec_add1 (*out, e);
    }

  /* Host routes: Type 2 MAC/IP routes with this L3VNI as label 2 (RFC 9135
   * symmetric IRB), imported by the L3VNI's route targets */
  if (len != ip_len)
    return;
  for (i = bgp_evpn_rib_chain (&rib->by_host, &k); i != ~0;
       i = e->next_same_host)
    {
      e = pool_elt_at_index (rib->entries, i);
      if (e->vtep.as_u32 && e->has_rmac && !bgp_evpn_rib_entry_from_us (e) &&
	  bgp_evpn_rt_import_match (e->rts, vni))
	vec_add1 (*out, e);
    }
}

/* ES routes changed: every MAC advertised with this ESI may change VTEP. */
void
bgp_evpn_rib_mark_esi_macs (const u8 *esi)
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;

  if (!rib->initialized)
    return;
  pool_foreach (e, rib->entries)
    {
      if (e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT &&
	  !memcmp (e->esi, esi, 10))
	bgp_evpn_l2_mark_mac (e->vni, e->key.mac);
    }
}

/* --- show bgp l2vpn evpn rib ------------------------------------------- */

u8 *
format_bgp_evpn_rd (u8 *s, va_list *args)
{
  u8 *rd = va_arg (*args, u8 *);
  u16 type = (rd[0] << 8) | rd[1];

  switch (type)
    {
    case 0:
      return format (s, "%u:%u", (rd[2] << 8) | rd[3],
		     clib_net_to_host_u32 (*(u32 *) (rd + 4)));
    case 1:
      return format (s, "%U:%u", format_ip4_address, rd + 2,
		     (rd[6] << 8) | rd[7]);
    case 2:
      return format (s, "%u:%u", clib_net_to_host_u32 (*(u32 *) (rd + 2)),
		     (rd[6] << 8) | rd[7]);
    default:
      return format (s, "type%u:%U", type, format_hex_bytes, rd + 2, 6);
    }
}

BGP_CLI (bgp_show_evpn_rib_command, "show bgp l2vpn evpn rib",
	 "show bgp l2vpn evpn rib [peer <addr>] [type <1-5>] "
	 "[mac <mac>] [ip <ip>] [prefix <prefix>/<len>] [vni <vni>] "
	 "[bridge-domain <bd-id>] [rd <rd>] [route-target <rt>|*:<n>] [detail]")
{
  bgp_evpn_rib_t *rib = &bgp_get_main ()->evpn_rib;
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_route_filter_t f = { 0 };
  u32 n = 0, w = bgp_show_peer_width ();
  u8 detail = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "detail"))
	detail = 1;
      else if (!unformat (input, "%U", unformat_bgp_evpn_filter, &f))
	return bgp_show_error (vm, input, 0);
    }

  bgp_evpn_show_filter_bd (vm, &f);
  vlib_cli_output (vm, "EVPN RIB (routes received)");
  if (!rib->initialized)
    {
      vlib_cli_output (vm, "  0 route(s)");
      return 0;
    }

  /* Key fields, then: vni, vtep, flags. "best" marks the Type 2 route the
   * dataplane uses for its (vni, mac); "imported" means it passes import
   * policy. */
  pool_foreach (e, rib->entries)
    {
      if (!bgp_evpn_rib_entry_matches (&f, e))
	continue;
      u8 imported = bgp_evpn_rib_entry_imported (e);
      u8 best = imported;
      u8 *lb = e->mpls && e->key.ethernet_tag != BGP_EVPN_MAX_ET ?
		 format (0, " mpls label %u", bgp_evpn_rib_label (e)) :
		 0;
      if (e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
	best = bgp_evpn_rib_best_mac (e->vni, e->key.mac) == e;

      if (e->key.route_type == BGP_EVPN_MAC_IP_ADVERTISEMENT)
	{
	  u8 *ip = 0;
	  if (e->key.ip_len == 32)
	    ip = format (0, " ip %U", format_ip4_address, e->key.ip);
	  else if (e->key.ip_len == 128)
	    ip = format (0, " ip %U", format_ip6_address, e->key.ip);
	  if (!bgp_evpn_esi_is_zero (e->esi))
	    ip = format (ip, " esi %U", format_bgp_esi, e->esi);
	  vlib_cli_output (
	    vm,
	    "  peer %-*U path-id %u type 2 rd %-21U etag %u mac %U%v vni %u vtep %U%v "
	    "seq %u%s%s%s%s age %U",
	    w, format_bgp_addr, &e->key.peer, e->key.path_id,
	    format_bgp_evpn_rd, e->key.rd, e->key.ethernet_tag,
	    format_ethernet_address, e->key.mac, ip, e->vni, format_ip4_address,
	    &e->vtep, lb, e->mobility_seq, e->sticky ? " sticky" : "",
	    imported ? " imported" : "", best ? " best" : "",
	    e->stale ? " stale" : "", format_bgp_since, e->timestamp);
	  vec_free (ip);
	}
      else if (e->key.route_type == BGP_EVPN_ETHERNET_AUTO_DISCOVERY)
	vlib_cli_output (
	  vm, "  peer %-*U path-id %u type 1 rd %-21U esi %U etag %u vni %u vtep %U%v%s%s%s age %U",
	  w, format_bgp_addr, &e->key.peer, e->key.path_id, format_bgp_evpn_rd,
	  e->key.rd, format_bgp_esi, e->key.esi, e->key.ethernet_tag, e->vni,
	  format_ip4_address, &e->vtep, lb,
	  e->key.ethernet_tag == BGP_EVPN_MAX_ET ?
	    (e->esi_label_flags & 1 ? " per-es single-active" : " per-es") :
	    " per-evi",
	  imported ? " imported" : "", e->stale ? " stale" : "", format_bgp_since, e->timestamp);
      else if (e->key.route_type == BGP_EVPN_ETHERNET_SEGMENT)
	vlib_cli_output (
	  vm, "  peer %-*U path-id %u type 4 rd %-21U esi %U orig %U df %U%s%s age %U",
	  w, format_bgp_addr, &e->key.peer, e->key.path_id, format_bgp_evpn_rd,
	  e->key.rd, format_bgp_esi, e->key.esi, format_ip4_address, &e->vtep,
	  format_bgp_evpn_df_alg, (u32) e->df.alg,
	  imported ? " imported" : "", e->stale ? " stale" : "", format_bgp_since, e->timestamp);
      else if (e->key.route_type == BGP_EVPN_IP_PREFIX)
	vlib_cli_output (
	  vm,
	  "  peer %-*U path-id %u type 5 rd %-21U prefix %U/%u vni %u vtep %U%v %s %U%s%s age %U",
	  w, format_bgp_addr, &e->key.peer, e->key.path_id, format_bgp_evpn_rd,
	  e->key.rd,
	  e->key.ip_len == 32 ? format_ip4_address : format_ip6_address,
	  e->key.ip, e->key.prefix_len, e->vni, format_ip4_address, &e->vtep, lb,
	  bgp_evpn_rib_gateway (e) ? "gateway" : "rmac",
	  !bgp_evpn_rib_gateway (e) ? format_ethernet_address :
	  e->key.ip_len == 32	    ? format_ip4_address :
				      format_ip6_address,
	  !bgp_evpn_rib_gateway (e) ? (void *) e->rmac :
	  e->key.ip_len == 32	    ? (void *) &e->gw.ip4 :
				      (void *) &e->gw.ip6,
	  imported ? " imported" : "",
	  e->stale ? " stale" : "", format_bgp_since, e->timestamp);
      else
	vlib_cli_output (
	  vm,
	  "  peer %-*U path-id %u type 3 rd %-21U etag %u orig %U vni %u vtep %U%v%s%s%s age %U",
	  w, format_bgp_addr, &e->key.peer, e->key.path_id, format_bgp_evpn_rd,
	  e->key.rd, e->key.ethernet_tag, format_ip4_address, e->key.ip,
	  e->vni, format_ip4_address, &e->vtep, lb, imported ? " imported" : "",
	  best ? " best" : "", e->stale ? " stale" : "", format_bgp_since, e->timestamp);
      if (detail)
	{
	  bgp_evpn_path_t p;
	  bgp_evpn_rib_path (e, &p);
	  vlib_cli_output (vm, "    %U", format_bgp_evpn_why, &p);
	}
      vec_free (lb);
      n++;
    }
  vlib_cli_output (vm, "  %u route(s)", n);
  return 0;
}
