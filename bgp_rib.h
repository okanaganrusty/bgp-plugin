#ifndef __BGP_RIB_H__
#define __BGP_RIB_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/fib/fib_entry.h>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/rbtree.h>

/* Address Family Identifiers (AFI) from RFC 1700 */
#define BGP_AFI_IPV4    1
#define BGP_AFI_IPV6    2
#define BGP_AFI_L2VPN   25

/* Subsequent Address Family Identifiers (SAFI) from RFC 4760 */
#define BGP_SAFI_UNICAST     1
#define BGP_SAFI_MULTICAST   2
#define BGP_SAFI_MPLS_VPN    128
#define BGP_SAFI_EVPN        70
#define BGP_SAFI_FLOWSPEC    133

/* Address Identifier (AID) - internal representation */
typedef enum bgp_aid_
{
  BGP_AID_UNSPEC = 0,
  BGP_AID_IPV4_UNICAST,
  BGP_AID_IPV6_UNICAST,
  BGP_AID_IPV4_VPN,
  BGP_AID_IPV6_VPN,
  BGP_AID_L2VPN_EVPN,
  BGP_AID_IPV4_FLOWSPEC,
  BGP_AID_IPV6_FLOWSPEC,
  BGP_AID_MAX
} bgp_aid_t;

/* EVPN Route Types (RFC 7432) */
#define BGP_EVPN_ROUTE_TYPE_ETHERNET_AD  1
#define BGP_EVPN_ROUTE_TYPE_MAC_IP       2
#define BGP_EVPN_ROUTE_TYPE_INCLUSIVE_MCAST 3
#define BGP_EVPN_ROUTE_TYPE_ETHERNET_SEG 4
#define BGP_EVPN_ROUTE_TYPE_IP_PREFIX    5

#define BGP_ESI_ADDR_LEN 10

/* EVPN Address */
typedef struct bgp_evpn_addr_
{
  union
  {
    ip4_address_t v4;
    ip6_address_t v6;
  };
  u32 ethernet_tag;
  u8 mac[6];
  u8 esi[BGP_ESI_ADDR_LEN];
  u8 aid;      /* AID_IPV4_UNICAST or AID_IPV6_UNICAST for IP */
  u8 type;     /* EVPN route type */
} bgp_evpn_addr_t;

/* BGP Address - unified structure for all address families */
typedef struct bgp_addr_
{
  union
  {
    ip4_address_t v4;
    ip6_address_t v6;
    bgp_evpn_addr_t evpn;
  };
  u64 route_distinguisher;  /* For VPN/EVPN routes */
  u32 scope_id;             /* IPv6 scope ID */
  u8 aid;                   /* Address family identifier */
  u8 label_len;             /* MPLS label stack length */
  u8 label_stack[18];       /* MPLS labels */
} bgp_addr_t;

/* Prefix Entry - represents a network prefix (similar to OpenBGPD's pt_entry) */
typedef struct bgp_pt_entry_
{
  /* RB tree linkage */
  rb_node_index_t rb_node;

  /* Reference count */
  u32 refcnt;

  /* Address and length */
  bgp_addr_t addr;
  u8 prefixlen;
  u8 aid;

  /* Adjout prefix list (for Adj-RIB-Out) */
  u32 *adjout_list;
} bgp_pt_entry_t;

/* AS Path */
typedef struct bgp_aspath_
{
  u32 source_as;
  u16 len;
  u16 seg_count;
  u8 *data;  /* AS path segments */
  u32 refcnt;
} bgp_aspath_t;

/* Community */
typedef struct bgp_community_
{
  u32 *communities;
  u32 count;
  u32 refcnt;
} bgp_community_t;

/* Nexthop */
typedef enum bgp_nexthop_state_
{
  BGP_NEXTHOP_LOOKUP,
  BGP_NEXTHOP_UNREACH,
  BGP_NEXTHOP_REACH
} bgp_nexthop_state_t;

typedef struct bgp_nexthop_
{
  rb_node_index_t rb_node;
  bgp_addr_t exit_nexthop;
  bgp_addr_t true_nexthop;
  bgp_nexthop_state_t state;
  i32 refcnt;
  u32 fib_index;
  u8 flags;
#define BGP_NEXTHOP_CONNECTED 0x01
#define BGP_NEXTHOP_VALID     0x80
} bgp_nexthop_t;

/* RDE AS Path (similar to OpenBGPD's rde_aspath) */
typedef struct bgp_rde_aspath_
{
  bgp_aspath_t *aspath;
  bgp_community_t *communities;
  u32 local_pref;
  u32 med;
  u32 weight;
  u16 rtlabel_id;
  u16 pftable_id;
  u8 origin;
  u8 flags;
  u32 refcnt;
} bgp_rde_aspath_t;

/* Prefix (route entry - similar to OpenBGPD's prefix) */
typedef struct bgp_prefix_
{
  /* Linkage in RIB entry's prefix list */
  u32 next_in_rib;
  u32 prev_in_rib;

  /* Linkage in nexthop's prefix list */
  u32 next_in_nh;

  /* Back-pointers */
  u32 rib_entry_index;
  u32 pt_entry_index;
  u32 peer_index;

  /* Path attributes */
  bgp_rde_aspath_t *aspath;
  bgp_community_t *communities;
  bgp_nexthop_t *nexthop;

  /* Path identifiers */
  u32 path_id;
  u32 path_id_tx;

  /* Timestamps and metrics */
  f64 last_change;
  u8 nhflags;
  u8 validation_state;
  u8 flags;
  i8 decision_metric;
} bgp_prefix_t;

#define BGP_PREFIX_FLAG_FILTERED  0x04
#define BGP_PREFIX_FLAG_ELIGIBLE  0x01

/* RIB Entry (similar to OpenBGPD's rib_entry) */
typedef struct bgp_rib_entry_
{
  /* RB tree linkage */
  rb_node_index_t rb_node;

  /* Prefix entry reference */
  u32 pt_entry_index;

  /* List of prefix entries (paths) */
  u32 prefix_head;
  u32 prefix_tail;

  /* RIB this entry belongs to */
  u16 rib_id;

  /* Lock and queue state */
  u8 lock;
  u8 queue_mode;
} bgp_rib_entry_t;

/* RIB (Routing Information Base - similar to OpenBGPD's rib) */
typedef struct bgp_rib_
{
  /* RIB name */
  u8 *name;

  /* RIB ID */
  u16 id;

  /* RB tree of rib entries */
  rb_tree_t rib_tree;

  /* Filter rules */
  u32 *in_rules;
  u32 *out_rules;

  /* FIB table ID for installation */
  u32 fib_table_id;

  /* Flags */
  u16 flags;
#define BGP_RIB_F_LOCAL       0x0001
#define BGP_RIB_F_NOEVALUATE  0x0002
#define BGP_RIB_F_NOFIB       0x0004
#define BGP_RIB_F_NOFIBSYNC   0x0008

  /* State */
  u8 state;
} bgp_rib_t;

/* Main BGP RIB state */
typedef struct bgp_rib_main_
{
  /* Memory pools */
  bgp_pt_entry_t *pt_entry_pool;
  bgp_rib_entry_t *rib_entry_pool;
  bgp_prefix_t *prefix_pool;
  bgp_nexthop_t *nexthop_pool;
  bgp_rde_aspath_t *aspath_pool;
  bgp_community_t *community_pool;

  /* RIBs array */
  bgp_rib_t **ribs;
  u32 rib_count;

  /* Hash tables for prefix tree */
  clib_bihash_24_8_t pt_hash_v4;
  clib_bihash_24_8_t pt_hash_v6;

  /* RB trees */
  rb_tree_t pt_tree;
  rb_tree_t nexthop_tree;

  /* FIB source */
  fib_source_t fib_source;

  /* Stats */
  u64 pt_entry_count;
  u64 rib_entry_count;
  u64 prefix_count;
  u64 nexthop_count;

} bgp_rib_main_t;

extern bgp_rib_main_t bgp_rib_main;

/* Function declarations */

/* RIB management */
u32 bgp_rib_create (u8 *name, u32 fib_table_id, u16 flags);
void bgp_rib_delete (u32 rib_id);
bgp_rib_t *bgp_rib_get (u32 rib_id);
u32 bgp_rib_find_by_name (u8 *name);

/* Prefix tree operations */
bgp_pt_entry_t *bgp_pt_get (bgp_addr_t *addr, u8 prefixlen);
bgp_pt_entry_t *bgp_pt_add (bgp_addr_t *addr, u8 prefixlen);
void bgp_pt_remove (bgp_pt_entry_t *pte);
bgp_pt_entry_t *bgp_pt_ref (bgp_pt_entry_t *pte);
void bgp_pt_unref (bgp_pt_entry_t *pte);

/* RIB entry operations */
bgp_rib_entry_t *bgp_rib_entry_get (u32 rib_id, bgp_pt_entry_t *pte);
bgp_rib_entry_t *bgp_rib_entry_add (u32 rib_id, bgp_pt_entry_t *pte);
void bgp_rib_entry_remove (bgp_rib_entry_t *re);

/* Prefix (path) operations */
int bgp_prefix_update (u32 rib_id, u32 peer_index, u32 path_id,
                       bgp_addr_t *addr, u8 prefixlen,
                       bgp_rde_aspath_t *aspath,
                       bgp_community_t *communities,
                       bgp_nexthop_t *nexthop, u8 nhflags);
int bgp_prefix_withdraw (u32 rib_id, u32 peer_index, u32 path_id,
                         bgp_addr_t *addr, u8 prefixlen);
bgp_prefix_t *bgp_prefix_get (u32 rib_id, u32 peer_index, u32 path_id,
                               bgp_addr_t *addr, u8 prefixlen);

/* Nexthop operations */
bgp_nexthop_t *bgp_nexthop_lookup (bgp_addr_t *addr);
bgp_nexthop_t *bgp_nexthop_get (bgp_addr_t *addr);
bgp_nexthop_t *bgp_nexthop_ref (bgp_nexthop_t *nh);
void bgp_nexthop_unref (bgp_nexthop_t *nh);
void bgp_nexthop_update (bgp_nexthop_t *nh, bgp_nexthop_state_t state);

/* AS path operations */
bgp_rde_aspath_t *bgp_aspath_ref (bgp_rde_aspath_t *asp);
void bgp_aspath_unref (bgp_rde_aspath_t *asp);
bgp_rde_aspath_t *bgp_aspath_get (void);
void bgp_aspath_put (bgp_rde_aspath_t *asp);

/* Community operations */
bgp_community_t *bgp_community_ref (bgp_community_t *comm);
void bgp_community_unref (bgp_community_t *comm);

/* Route decision engine */
void bgp_prefix_evaluate (bgp_rib_entry_t *re, bgp_prefix_t *new_prefix,
                          bgp_prefix_t *old_prefix);
bgp_prefix_t *bgp_prefix_best (bgp_rib_entry_t *re);
int bgp_prefix_eligible (bgp_prefix_t *p);

/* FIB synchronization */
void bgp_fib_install (u32 rib_id, bgp_rib_entry_t *re, bgp_prefix_t *p);
void bgp_fib_remove (u32 rib_id, bgp_rib_entry_t *re);

/* Utility functions */
int bgp_afi2aid (u16 afi, u8 safi, bgp_aid_t *aid);
int bgp_aid2afi (bgp_aid_t aid, u16 *afi, u8 *safi);
u8 *format_bgp_addr (u8 *s, va_list *args);
u8 *format_bgp_prefix (u8 *s, va_list *args);
u8 *format_bgp_rib_entry (u8 *s, va_list *args);

/* Initialization */
clib_error_t *bgp_rib_init (vlib_main_t *vm);

#endif /* __BGP_RIB_H__ */
