/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_gtsm.c - Generalized TTL Security Mechanism (RFC 5082)
 *
 * bgp peer ttl-security <addr> hops <n>|off: TCP segments from the peer to
 * or from port 179 must arrive with a TTL of at least 256 - n (255 for a
 * directly connected peer); others are dropped before they reach TCP, by
 * the bgp-gtsm (IPv6: bgp-gtsm6) node (counted in "show errors"). It is on the
 * ip4-local arc of every interface: a packet with the peer's address can come
 * in on any of them, and only packets for us get there. We send with TTL 255:
 * VPP's TCP always does.
 *
 * The node reads bgp_get_main ()->gtsm_min_ttl (source address -> minimum TTL); it
 * is changed only with the workers stopped (bgp_main_thread_lock). For IPv6
 * gtsm6, a short vector, and the hop limit.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/feature/feature.h>
#include <vnet/tcp/tcp_packet.h>

#define foreach_bgp_gtsm_error _ (TTL, "BGP segment below the GTSM minimum TTL (RFC 5082)")

typedef enum
{
#define _(sym, str) BGP_GTSM_ERROR_##sym,
  foreach_bgp_gtsm_error
#undef _
    BGP_GTSM_N_ERROR,
} bgp_gtsm_error_t;

static char *bgp_gtsm_error_strings[] = {
#define _(sym, str) str,
  foreach_bgp_gtsm_error
#undef _
};

/* The TCP header of an IPv6 packet, also of a first fragment; 0: not TCP.
 * Other extension headers: ip6-local does not take TCP behind them. */
static inline tcp_header_t *
bgp_gtsm6_tcp (ip6_header_t *ip)
{
  ip6_frag_hdr_t *frag = (ip6_frag_hdr_t *) (ip + 1);

  if (ip->protocol == IP_PROTOCOL_TCP)
    return (tcp_header_t *) (ip + 1);
  if (ip->protocol == IP_PROTOCOL_IPV6_FRAGMENTATION && frag->next_hdr == IP_PROTOCOL_TCP &&
      ip6_frag_hdr_offset (frag) == 0)
    return (tcp_header_t *) (frag + 1);
  return 0;
}

/* Is this packet to or from the BGP port, and its TTL too low for its source? */
static inline u8
bgp_gtsm_drops (vlib_buffer_t *b, u8 is_ip6, u16 bgp_port)
{
  bgp_main_t *bm = bgp_get_main ();
  ip4_header_t *ip4 = vlib_buffer_get_current (b);
  ip6_header_t *ip6 = vlib_buffer_get_current (b);
  tcp_header_t *tcp;
  bgp_gtsm6_t *g;
  uword *p;

  if (is_ip6)
    {
      tcp = bgp_gtsm6_tcp (ip6);
      if (tcp && (tcp->dst_port == bgp_port || tcp->src_port == bgp_port))
	vec_foreach (g, bm->gtsm6)
	  if (ip6->hop_limit < g->min_ttl && ip6_address_is_equal (&ip6->src_address, &g->addr))
	    return 1;
      return 0;
    }
  if (ip4->protocol != IP_PROTOCOL_TCP || !bm->gtsm_min_ttl ||
      !(p = hash_get (bm->gtsm_min_ttl, ip4->src_address.as_u32)) || ip4->ttl >= p[0])
    return 0;
  tcp = ip4_next_header (ip4);
  return tcp->dst_port == bgp_port || tcp->src_port == bgp_port;
}

static_always_inline uword
bgp_gtsm_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u8 is_ip6)
{
  u32 *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE], bgp_port = clib_host_to_net_u16 (BGP_PORT);

  vlib_get_buffers (vm, from, bufs, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      u32 next;

      vnet_feature_next (&next, bufs[i]);
      if (bgp_gtsm_drops (bufs[i], is_ip6, bgp_port))
	{
	  next = 0;
	  bufs[i]->error = node->errors[BGP_GTSM_ERROR_TTL];
	}
      nexts[i] = next;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/* A node, and the feature that puts it before the lookup */
#define BGP_GTSM_NODE(id, node_str, ip, v6)                                                        \
  static uword id##_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)           \
  {                                                                                                \
    return bgp_gtsm_inline (vm, node, frame, v6);                                                  \
  }                                                                                                \
  VLIB_REGISTER_NODE (id##_node) = {                                                               \
    .function = id##_fn,                                                                           \
    .name = node_str,                                                                              \
    .vector_size = sizeof (u32),                                                                   \
    .type = VLIB_NODE_TYPE_INTERNAL,                                                               \
    .n_errors = BGP_GTSM_N_ERROR,                                                                  \
    .error_strings = bgp_gtsm_error_strings,                                                       \
    .n_next_nodes = 1,                                                                             \
    .next_nodes = { [0] = "error-drop" },                                                          \
  };                                                                                               \
  VNET_FEATURE_INIT (id##_feature, static) = {                                                     \
    .arc_name = ip "-local",                                                                       \
    .node_name = node_str,                                                                         \
    .runs_before = VNET_FEATURES (ip "-local-end-of-arc"),                                         \
  }

BGP_GTSM_NODE (bgp_gtsm, "bgp-gtsm", "ip4", 0);
BGP_GTSM_NODE (bgp_gtsm6, "bgp-gtsm6", "ip6", 1);

static void
bgp_gtsm_if (u32 sw_if_index, u8 is_ip4, u8 on)
{
  vnet_feature_enable_disable (is_ip4 ? "ip4-local" : "ip6-local",
			       is_ip4 ? "bgp-gtsm" : "bgp-gtsm6", sw_if_index, on, 0, 0);
}

/* A peer more (or less) of the family with GTSM: the first turns the node on */
static void
bgp_gtsm_count (u8 is_ip4, int add)
{
  bgp_main_t *bm = bgp_get_main ();
  u32 *n = &bm->gtsm_peers[!is_ip4];
  vnet_sw_interface_t *si;

  *n += add ? 1 : -1;
  if (*n != (add ? 1 : 0))
    return;
  pool_foreach (si, vnet_get_main ()->interface_main.sw_interfaces)
    bgp_gtsm_if (si->sw_if_index, is_ip4, add);
}

/* New interfaces get it too. A deleted one loses it: its index is reused. */
static clib_error_t *
bgp_gtsm_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bgp_main_t *bm = bgp_get_main ();

  for (int is_ip4 = 0; is_ip4 < 2; is_ip4++)
    if (bm->gtsm_peers[!is_ip4])
      bgp_gtsm_if (sw_if_index, is_ip4, is_add != 0);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (bgp_gtsm_interface_add_del);

/* min_ttl 0: forget the peer */
static void
bgp_gtsm_min_ttl (ip46_address_t *addr, u8 min_ttl)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_gtsm6_t *g;

  if (ip46_address_is_ip4 (addr))
    {
      if (min_ttl)
	hash_set (bm->gtsm_min_ttl, addr->ip4.as_u32, min_ttl);
      else
	hash_unset (bm->gtsm_min_ttl, addr->ip4.as_u32);
      return;
    }
  if (min_ttl)
    {
      vec_add2 (bm->gtsm6, g, 1);
      g->addr = addr->ip6;
      g->min_ttl = min_ttl;
      return;
    }
  vec_foreach (g, bm->gtsm6)
    if (ip6_address_is_equal (&g->addr, &addr->ip6))
      {
	vec_del1 (bm->gtsm6, g - bm->gtsm6);
	break;
      }
  if (!vec_len (bm->gtsm6))
    vec_free (bm->gtsm6);
}

/* hops 0: off. Main thread. */
clib_error_t *
bgp_gtsm_set (bgp_peer_config_t *peer, u32 hops)
{
  u8 is_ip4 = ip46_address_is_ip4 (&peer->remote_addr);

  if (hops > 254)
    return clib_error_return (0, "hops: 1 to 254");

  bgp_main_thread_lock ();
  if (peer->gtsm_hops)
    {
      bgp_gtsm_min_ttl (&peer->remote_addr, 0);
      bgp_gtsm_count (is_ip4, 0);
    }
  peer->gtsm_hops = hops;
  if (hops)
    {
      bgp_gtsm_min_ttl (&peer->remote_addr, 256 - hops);
      bgp_gtsm_count (is_ip4, 1);
    }
  bgp_main_thread_unlock ();
  return 0;
}

/* hops 0: off */
clib_error_t *
bgp_ctl_peer_ttl_security (ip46_address_t *addr, u32 hops)
{
  BGP_GET_PEER (peer, addr);
  return bgp_gtsm_set (peer, hops);
}

BGP_CLI (bgp_gtsm_command, "bgp peer ttl-security",
	 "bgp peer ttl-security <addr> hops <1-254> | off  "
	 "(RFC 5082 GTSM)")
{
  ip46_address_t addr;
  u32 hops;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if (unformat (input, "off"))
    hops = 0;
  else if (!unformat (input, "hops %u", &hops) || !hops)
    return clib_error_return (0, "hops <1-254> | off");
  return bgp_ctl_peer_ttl_security (&addr, hops);
}

void
bgp_gtsm_show (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  if (peer->gtsm_hops)
    vlib_cli_output (vm, "    TTL security (GTSM): %u hop(s), minimum TTL %u", peer->gtsm_hops,
		     256 - peer->gtsm_hops);
}
