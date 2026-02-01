#ifndef __BGP_POLICY_H__
#define __BGP_POLICY_H__

#include <bgp/bgp_rib.h>

/* Filter actions */
typedef enum bgp_filter_action_
{
  BGP_FILTER_ACTION_NONE,
  BGP_FILTER_ACTION_PERMIT,
  BGP_FILTER_ACTION_DENY
} bgp_filter_action_t;

/* Filter direction */
typedef enum bgp_filter_direction_
{
  BGP_FILTER_DIR_IN = 1,
  BGP_FILTER_DIR_OUT
} bgp_filter_direction_t;

/* Comparison operators */
typedef enum bgp_comp_op_
{
  BGP_OP_NONE,
  BGP_OP_RANGE,
  BGP_OP_XRANGE,  /* exclusive range */
  BGP_OP_EQ,
  BGP_OP_NE,
  BGP_OP_LE,
  BGP_OP_LT,
  BGP_OP_GE,
  BGP_OP_GT
} bgp_comp_op_t;

/* AS filter types */
typedef enum bgp_as_filter_type_
{
  BGP_AS_ALL = 1,
  BGP_AS_SOURCE,
  BGP_AS_TRANSIT,
  BGP_AS_PEER
} bgp_as_filter_type_t;

/* Prefix list entry */
typedef struct bgp_prefix_list_entry_
{
  u32 next;
  u32 prev;
  u32 seq;
  bgp_addr_t prefix;
  u8 prefixlen;
  u8 min_len;
  u8 max_len;
  bgp_comp_op_t op;
  bgp_filter_action_t action;
} bgp_prefix_list_entry_t;

/* Prefix list */
typedef struct bgp_prefix_list_
{
  u8 *name;
  u32 head;
  u32 tail;
  u32 count;
  bgp_aid_t aid;
  u32 *entry_pool_indices;
} bgp_prefix_list_t;

/* AS Path filter */
typedef struct bgp_as_filter_
{
  u32 as_min;
  u32 as_max;
  bgp_comp_op_t op;
  bgp_as_filter_type_t type;
  u8 *as_set_name;
} bgp_as_filter_t;

/* Community filter */
typedef struct bgp_community_filter_
{
  u32 community;
  u32 flags;
} bgp_community_filter_t;

/* Prefix filter */
typedef struct bgp_prefix_filter_
{
  bgp_addr_t addr;
  u8 len;
  u8 len_min;
  u8 len_max;
  bgp_comp_op_t op;
} bgp_prefix_filter_t;

/* Nexthop filter */
typedef struct bgp_nexthop_filter_
{
  bgp_addr_t addr;
  u8 flags;
#define BGP_NH_FILTER_ADDR      0x01
#define BGP_NH_FILTER_NEIGHBOR  0x02
} bgp_nexthop_filter_t;

/* Filter match conditions */
typedef struct bgp_filter_match_
{
  bgp_prefix_filter_t prefix;
  bgp_nexthop_filter_t nexthop;
  bgp_as_filter_t as;
  bgp_community_filter_t community[8];  /* Max communities to match */
  u8 *prefix_set_name;
  u8 *origin_set_name;
  u16 prefix_set_flags;
#define BGP_PREFIX_SET_FLAG_LONGER 0x0001
  u32 max_communities;
  u32 max_ext_communities;
  u32 max_large_communities;
} bgp_filter_match_t;

/* Filter set actions */
typedef enum bgp_set_action_type_
{
  BGP_SET_ACTION_LOCALPREF,
  BGP_SET_ACTION_MED,
  BGP_SET_ACTION_WEIGHT,
  BGP_SET_ACTION_PREPEND_SELF,
  BGP_SET_ACTION_PREPEND_PEER,
  BGP_SET_ACTION_AS_OVERRIDE,
  BGP_SET_ACTION_NEXTHOP,
  BGP_SET_ACTION_NEXTHOP_SELF,
  BGP_SET_ACTION_NEXTHOP_PEER,
  BGP_SET_ACTION_NEXTHOP_REJECT,
  BGP_SET_ACTION_NEXTHOP_BLACKHOLE,
  BGP_SET_ACTION_COMMUNITY_ADD,
  BGP_SET_ACTION_COMMUNITY_DEL,
  BGP_SET_ACTION_ORIGIN,
  BGP_SET_ACTION_RTLABEL,
  BGP_SET_ACTION_PFTABLE
} bgp_set_action_type_t;

/* Filter set action */
typedef struct bgp_filter_set_
{
  u32 next;
  bgp_set_action_type_t type;
  union
  {
    u8 prepend;
    u8 origin;
    u16 id;
    u32 metric;
    i32 relative;
    u32 community;
    bgp_addr_t nexthop;
    bgp_nexthop_t *nh_ref;
    u8 *pftable;
    u8 *rtlabel;
  };
} bgp_filter_set_t;

/* Peer filter specification */
typedef struct bgp_filter_peers_
{
  u32 peer_id;
  u32 group_id;
  u32 remote_as;
  u8 ebgp;
  u8 ibgp;
} bgp_filter_peers_t;

/* Filter rule (route map entry) */
typedef struct bgp_filter_rule_
{
  u32 next;
  u32 prev;

  /* Rule identification */
  u32 seq;
  u8 *rib_name;

  /* Match criteria */
  bgp_filter_peers_t peer;
  bgp_filter_match_t match;

  /* Actions */
  u32 set_head;  /* List of bgp_filter_set_t */

  /* Rule properties */
  bgp_filter_action_t action;
  bgp_filter_direction_t direction;
  u8 quick;  /* Stop processing on match */

  /* Optimization */
  u32 skip[3];  /* Skip pointers for fast evaluation */
} bgp_filter_rule_t;

/* Route map (filter chain) */
typedef struct bgp_route_map_
{
  u8 *name;
  u32 head;
  u32 tail;
  u32 count;
} bgp_route_map_t;

/* Filter state during evaluation */
typedef struct bgp_filter_state_
{
  bgp_rde_aspath_t aspath;
  bgp_community_t *communities;
  bgp_nexthop_t *nexthop;
  u8 nexthop_flags;
  u8 validation_state;
} bgp_filter_state_t;

/* Main policy state */
typedef struct bgp_policy_main_
{
  /* Memory pools */
  bgp_prefix_list_t *prefix_list_pool;
  bgp_prefix_list_entry_t *prefix_list_entry_pool;
  bgp_filter_rule_t *filter_rule_pool;
  bgp_filter_set_t *filter_set_pool;
  bgp_route_map_t *route_map_pool;

  /* Hash tables */
  uword *prefix_list_by_name;
  uword *route_map_by_name;
  uword *as_set_by_name;

  /* Global filter lists */
  u32 *global_in_rules;
  u32 *global_out_rules;

} bgp_policy_main_t;

extern bgp_policy_main_t bgp_policy_main;

/* Function declarations */

/* Prefix list operations */
u32 bgp_prefix_list_create (u8 *name, bgp_aid_t aid);
void bgp_prefix_list_delete (u32 pl_index);
bgp_prefix_list_t *bgp_prefix_list_get (u32 pl_index);
u32 bgp_prefix_list_find_by_name (u8 *name);
int bgp_prefix_list_add_entry (u32 pl_index, u32 seq,
                                bgp_filter_action_t action,
                                bgp_addr_t *prefix, u8 prefixlen,
                                u8 min_len, u8 max_len,
                                bgp_comp_op_t op);
int bgp_prefix_list_del_entry (u32 pl_index, u32 seq);
int bgp_prefix_list_match (u32 pl_index, bgp_addr_t *prefix, u8 prefixlen);

/* Route map operations */
u32 bgp_route_map_create (u8 *name);
void bgp_route_map_delete (u32 rm_index);
bgp_route_map_t *bgp_route_map_get (u32 rm_index);
u32 bgp_route_map_find_by_name (u8 *name);
u32 bgp_route_map_add_rule (u32 rm_index, u32 seq,
                             bgp_filter_action_t action,
                             bgp_filter_direction_t direction);
int bgp_route_map_del_rule (u32 rm_index, u32 seq);

/* Filter rule configuration */
int bgp_filter_rule_set_peer (u32 rule_index, bgp_filter_peers_t *peer);
int bgp_filter_rule_set_prefix_match (u32 rule_index,
                                       bgp_prefix_filter_t *prefix);
int bgp_filter_rule_set_as_match (u32 rule_index, bgp_as_filter_t *as);
int bgp_filter_rule_set_community_match (u32 rule_index,
                                          bgp_community_filter_t *comm);
int bgp_filter_rule_add_set_action (u32 rule_index, bgp_filter_set_t *set);
int bgp_filter_rule_del_set_action (u32 rule_index, u32 set_index);

/* Filter evaluation */
bgp_filter_action_t bgp_filter_evaluate (u32 *filter_rules,
                                          u32 peer_index,
                                          bgp_addr_t *prefix, u8 prefixlen,
                                          bgp_filter_state_t *state);
int bgp_filter_match_prefix (bgp_prefix_filter_t *filter,
                             bgp_addr_t *prefix, u8 prefixlen);
int bgp_filter_match_as (bgp_as_filter_t *filter, bgp_aspath_t *aspath);
int bgp_filter_match_community (bgp_community_filter_t *filter,
                                 bgp_community_t *communities);

/* Filter action application */
void bgp_filter_apply_set_actions (u32 set_head, u32 peer_index,
                                    bgp_filter_state_t *state);

/* AS set operations */
u32 bgp_as_set_create (u8 *name);
void bgp_as_set_delete (u32 as_set_index);
int bgp_as_set_add_member (u32 as_set_index, u32 asn);
int bgp_as_set_del_member (u32 as_set_index, u32 asn);
int bgp_as_set_contains (u32 as_set_index, u32 asn);

/* Utility functions */
u8 *format_bgp_filter_action (u8 *s, va_list *args);
u8 *format_bgp_filter_rule (u8 *s, va_list *args);
u8 *format_bgp_route_map (u8 *s, va_list *args);
u8 *format_bgp_prefix_list (u8 *s, va_list *args);

/* Initialization */
clib_error_t *bgp_policy_init (vlib_main_t *vm);

#endif /* __BGP_POLICY_H__ */
