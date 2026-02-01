#include <bgp/bgp_policy.h>
#include <bgp/bgp_rib.h>
#include <vnet/ip/ip.h>
#include <vlib/vlib.h>

bgp_policy_main_t bgp_policy_main;

/* ========== Prefix List Implementation ========== */

u32
bgp_prefix_list_create (u8 *name, bgp_aid_t aid)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  uword *p;

  /* Check if already exists */
  p = hash_get_mem (bpm->prefix_list_by_name, name);
  if (p)
    return p[0];

  /* Allocate new prefix list */
  pool_get_zero (bpm->prefix_list_pool, pl);
  pl->name = format (0, "%s%c", name, 0);
  pl->aid = aid;
  pl->head = ~0;
  pl->tail = ~0;
  pl->count = 0;
  pl->entry_pool_indices = NULL;

  /* Add to hash table */
  hash_set_mem (bpm->prefix_list_by_name, pl->name, pl - bpm->prefix_list_pool);

  return pl - bpm->prefix_list_pool;
}

void
bgp_prefix_list_delete (u32 pl_index)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  u32 *entry_idx;

  if (pool_is_free_index (bpm->prefix_list_pool, pl_index))
    return;

  pl = pool_elt_at_index (bpm->prefix_list_pool, pl_index);

  /* Delete all entries */
  vec_foreach (entry_idx, pl->entry_pool_indices)
    {
      if (!pool_is_free_index (bpm->prefix_list_entry_pool, *entry_idx))
        pool_put_index (bpm->prefix_list_entry_pool, *entry_idx);
    }

  vec_free (pl->entry_pool_indices);
  hash_unset_mem (bpm->prefix_list_by_name, pl->name);
  vec_free (pl->name);
  pool_put (bpm->prefix_list_pool, pl);
}

u32
bgp_prefix_list_find_by_name (u8 *name)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  uword *p = hash_get_mem (bpm->prefix_list_by_name, name);
  return p ? p[0] : ~0;
}

int
bgp_prefix_list_add_entry (u32 pl_index, u32 seq, bgp_filter_action_t action,
                            bgp_addr_t *prefix, u8 prefixlen, u8 min_len,
                            u8 max_len, bgp_comp_op_t op)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  bgp_prefix_list_entry_t *entry, *prev, *curr;
  u32 entry_idx;

  if (pool_is_free_index (bpm->prefix_list_pool, pl_index))
    return -1;

  pl = pool_elt_at_index (bpm->prefix_list_pool, pl_index);

  /* Allocate new entry */
  pool_get_zero (bpm->prefix_list_entry_pool, entry);
  entry_idx = entry - bpm->prefix_list_entry_pool;

  entry->seq = seq;
  entry->action = action;
  entry->prefix = *prefix;
  entry->prefixlen = prefixlen;
  entry->min_len = min_len;
  entry->max_len = max_len;
  entry->op = op;
  entry->next = ~0;
  entry->prev = ~0;

  /* Insert in sorted order by sequence number */
  if (pl->head == ~0)
    {
      /* First entry */
      pl->head = entry_idx;
      pl->tail = entry_idx;
    }
  else
    {
      /* Find insertion point */
      prev = NULL;
      u32 curr_idx = pl->head;

      while (curr_idx != ~0)
        {
          curr = pool_elt_at_index (bpm->prefix_list_entry_pool, curr_idx);
          if (seq < curr->seq)
            break;
          prev = curr;
          curr_idx = curr->next;
        }

      if (prev == NULL)
        {
          /* Insert at head */
          entry->next = pl->head;
          curr = pool_elt_at_index (bpm->prefix_list_entry_pool, pl->head);
          curr->prev = entry_idx;
          pl->head = entry_idx;
        }
      else
        {
          /* Insert after prev */
          entry->next = prev->next;
          entry->prev = prev - bpm->prefix_list_entry_pool;
          prev->next = entry_idx;
          if (entry->next == ~0)
            pl->tail = entry_idx;
          else
            {
              curr = pool_elt_at_index (bpm->prefix_list_entry_pool,
                                        entry->next);
              curr->prev = entry_idx;
            }
        }
    }

  vec_add1 (pl->entry_pool_indices, entry_idx);
  pl->count++;

  return 0;
}

int
bgp_prefix_list_del_entry (u32 pl_index, u32 seq)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  bgp_prefix_list_entry_t *entry, *prev_entry, *next_entry;
  u32 entry_idx;
  int i;

  if (pool_is_free_index (bpm->prefix_list_pool, pl_index))
    return -1;

  pl = pool_elt_at_index (bpm->prefix_list_pool, pl_index);

  /* Find entry with matching sequence */
  entry_idx = pl->head;
  while (entry_idx != ~0)
    {
      entry = pool_elt_at_index (bpm->prefix_list_entry_pool, entry_idx);
      if (entry->seq == seq)
        {
          /* Remove from linked list */
          if (entry->prev == ~0)
            pl->head = entry->next;
          else
            {
              prev_entry = pool_elt_at_index (bpm->prefix_list_entry_pool,
                                              entry->prev);
              prev_entry->next = entry->next;
            }

          if (entry->next == ~0)
            pl->tail = entry->prev;
          else
            {
              next_entry = pool_elt_at_index (bpm->prefix_list_entry_pool,
                                              entry->next);
              next_entry->prev = entry->prev;
            }

          /* Remove from vector */
          vec_foreach_index (i, pl->entry_pool_indices)
            {
              if (pl->entry_pool_indices[i] == entry_idx)
                {
                  vec_del1 (pl->entry_pool_indices, i);
                  break;
                }
            }

          pool_put (bpm->prefix_list_entry_pool, entry);
          pl->count--;
          return 0;
        }
      entry_idx = entry->next;
    }

  return -1;
}

static int
bgp_prefix_match (bgp_addr_t *prefix1, u8 len1, bgp_addr_t *prefix2, u8 len2)
{
  /* Check if prefix2/len2 is within prefix1/len1 */
  if (len2 < len1)
    return 0;

  if (prefix1->aid == BGP_AID_IPV4_UNICAST ||
      prefix1->aid == BGP_AID_IPV4_VPN)
    {
      u32 mask = ~0U << (32 - len1);
      return (prefix1->v4.as_u32 & mask) ==
             (prefix2->v4.as_u32 & mask);
    }
  else if (prefix1->aid == BGP_AID_IPV6_UNICAST ||
           prefix1->aid == BGP_AID_IPV6_VPN)
    {
      int bytes = len1 / 8;
      int bits = len1 % 8;

      if (bytes > 0 &&
          memcmp (&prefix1->v6, &prefix2->v6, bytes) != 0)
        return 0;

      if (bits > 0)
        {
          u8 mask = (0xff << (8 - bits)) & 0xff;
          return (prefix1->v6.as_u8[bytes] & mask) ==
                 (prefix2->v6.as_u8[bytes] & mask);
        }

      return 1;
    }

  return 0;
}

int
bgp_prefix_list_match (u32 pl_index, bgp_addr_t *prefix, u8 prefixlen)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  bgp_prefix_list_entry_t *entry;
  u32 entry_idx;
  int match;

  if (pool_is_free_index (bpm->prefix_list_pool, pl_index))
    return BGP_FILTER_ACTION_DENY;

  pl = pool_elt_at_index (bpm->prefix_list_pool, pl_index);

  /* Walk entries in order */
  entry_idx = pl->head;
  while (entry_idx != ~0)
    {
      entry = pool_elt_at_index (bpm->prefix_list_entry_pool, entry_idx);

      /* Check prefix match */
      match = bgp_prefix_match (&entry->prefix, entry->prefixlen, prefix,
                                prefixlen);

      if (match)
        {
          /* Check length constraints */
          int len_ok = 1;

          if (entry->min_len > 0 && prefixlen < entry->min_len)
            len_ok = 0;
          if (entry->max_len > 0 && prefixlen > entry->max_len)
            len_ok = 0;

          /* Check operator constraints */
          switch (entry->op)
            {
            case BGP_OP_EQ:
              len_ok = (prefixlen == entry->prefixlen);
              break;
            case BGP_OP_LE:
              len_ok = (prefixlen <= entry->prefixlen);
              break;
            case BGP_OP_GE:
              len_ok = (prefixlen >= entry->prefixlen);
              break;
            default:
              break;
            }

          if (len_ok)
            return entry->action;
        }

      entry_idx = entry->next;
    }

  /* No match - default deny */
  return BGP_FILTER_ACTION_DENY;
}

/* ========== Route Map Implementation ========== */

u32
bgp_route_map_create (u8 *name)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;
  uword *p;

  /* Check if already exists */
  p = hash_get_mem (bpm->route_map_by_name, name);
  if (p)
    return p[0];

  /* Allocate new route map */
  pool_get_zero (bpm->route_map_pool, map);
  map->name = format (0, "%s%c", name, 0);
  map->head = ~0;
  map->tail = ~0;

  /* Add to hash table */
  hash_set_mem (bpm->route_map_by_name, map->name, map - bpm->route_map_pool);

  return map - bpm->route_map_pool;
}

void
bgp_route_map_delete (u32 rm_index)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;

  if (pool_is_free_index (bpm->route_map_pool, rm_index))
    return;

  map = pool_elt_at_index (bpm->route_map_pool, rm_index);

  /* TODO: Delete all rules */

  hash_unset_mem (bpm->route_map_by_name, map->name);
  vec_free (map->name);
  pool_put (bpm->route_map_pool, map);
}

u32
bgp_route_map_find_by_name (u8 *name)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  uword *p = hash_get_mem (bpm->route_map_by_name, name);
  return p ? p[0] : ~0;
}

u32
bgp_route_map_add_rule (u32 rm_index, u32 seq, bgp_filter_action_t action,
                        bgp_filter_direction_t direction)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;
  bgp_filter_rule_t *rule;
  u32 rule_idx;

  if (pool_is_free_index (bpm->route_map_pool, rm_index))
    return ~0;

  map = pool_elt_at_index (bpm->route_map_pool, rm_index);

  /* Allocate new rule */
  pool_get_zero (bpm->filter_rule_pool, rule);
  rule_idx = rule - bpm->filter_rule_pool;

  rule->seq = seq;
  rule->action = action;
  rule->direction = direction;
  rule->next = ~0;
  rule->prev = ~0;
  rule->set_head = ~0;

  /* Insert at tail for now - should sort by seq */
  if (map->tail == ~0)
    {
      map->head = rule_idx;
      map->tail = rule_idx;
    }
  else
    {
      bgp_filter_rule_t *tail_rule =
        pool_elt_at_index (bpm->filter_rule_pool, map->tail);
      tail_rule->next = rule_idx;
      rule->prev = map->tail;
      map->tail = rule_idx;
    }

  return rule_idx;
}

int
bgp_route_map_del_rule (u32 rm_index, u32 seq)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;
  bgp_filter_rule_t *rule, *prev_rule, *next_rule;
  u32 rule_idx;

  if (pool_is_free_index (bpm->route_map_pool, rm_index))
    return -1;

  map = pool_elt_at_index (bpm->route_map_pool, rm_index);

  /* Find rule with matching sequence */
  rule_idx = map->head;
  while (rule_idx != ~0)
    {
      rule = pool_elt_at_index (bpm->filter_rule_pool, rule_idx);
      if (rule->seq == seq)
        {
          /* Remove from linked list */
          if (rule->prev == ~0)
            map->head = rule->next;
          else
            {
              prev_rule =
                pool_elt_at_index (bpm->filter_rule_pool, rule->prev);
              prev_rule->next = rule->next;
            }

          if (rule->next == ~0)
            map->tail = rule->prev;
          else
            {
              next_rule =
                pool_elt_at_index (bpm->filter_rule_pool, rule->next);
              next_rule->prev = rule->prev;
            }

          /* TODO: Delete all set actions */

          pool_put (bpm->filter_rule_pool, rule);
          return 0;
        }
      rule_idx = rule->next;
    }

  return -1;
}

/* ========== AS Set Implementation ========== */

u32
bgp_as_set_create (u8 *name)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  uword *p = hash_get_mem (bpm->as_set_by_name, name);
  if (p)
    return p[0];

  /* Simple stub - return index */
  u32 index = hash_elts (bpm->as_set_by_name);
  u8 *name_copy = format (0, "%s%c", name, 0);
  hash_set_mem (bpm->as_set_by_name, name_copy, index);
  return index;
}

void
bgp_as_set_delete (u32 as_set_index)
{
  /* TODO: Implement AS set deletion */
}

int
bgp_as_set_add_member (u32 as_set_index, u32 asn)
{
  /* TODO: Implement AS set member addition */
  return 0;
}

int
bgp_as_set_del_member (u32 as_set_index, u32 asn)
{
  /* TODO: Implement AS set member deletion */
  return 0;
}

int
bgp_as_set_contains (u32 as_set_index, u32 asn)
{
  /* TODO: Implement AS set membership check */
  return 0;
}

/* ========== Filter Evaluation ========== */

bgp_filter_action_t
bgp_filter_evaluate (u32 *filter_rules, u32 peer_index, bgp_addr_t *prefix,
                     u8 prefixlen, bgp_filter_state_t *state)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_filter_rule_t *rule;
  u32 rule_idx;
  int i;

  if (!filter_rules)
    return BGP_FILTER_ACTION_PERMIT;

  /* Evaluate rules in order */
  vec_foreach_index (i, filter_rules)
    {
      rule_idx = filter_rules[i];
      if (pool_is_free_index (bpm->filter_rule_pool, rule_idx))
        continue;

      rule = pool_elt_at_index (bpm->filter_rule_pool, rule_idx);

      /* TODO: Check match conditions */
      /* For now, just return the first rule's action */
      return rule->action;
    }

  return BGP_FILTER_ACTION_PERMIT;
}

int
bgp_filter_match_prefix (bgp_prefix_filter_t *filter, bgp_addr_t *prefix,
                         u8 prefixlen)
{
  /* Match prefix against filter */
  return bgp_prefix_match (&filter->addr, filter->len, prefix, prefixlen);
}

int
bgp_filter_match_as (bgp_as_filter_t *filter, bgp_aspath_t *aspath)
{
  /* TODO: Implement AS path matching */
  return 0;
}

int
bgp_filter_match_community (bgp_community_filter_t *filter,
                             bgp_community_t *communities)
{
  /* TODO: Implement community matching */
  return 0;
}

void
bgp_filter_apply_set_actions (u32 set_head, u32 peer_index,
                               bgp_filter_state_t *state)
{
  /* TODO: Apply set actions to the filter state */
}

/* ========== Filter Rule Configuration ========== */

int
bgp_filter_rule_set_peer (u32 rule_index, bgp_filter_peers_t *peer)
{
  /* TODO: Set peer match condition */
  return 0;
}

int
bgp_filter_rule_set_prefix_match (u32 rule_index,
                                   bgp_prefix_filter_t *prefix)
{
  /* TODO: Set prefix match condition */
  return 0;
}

int
bgp_filter_rule_set_as_match (u32 rule_index, bgp_as_filter_t *as)
{
  /* TODO: Set AS path match condition */
  return 0;
}

int
bgp_filter_rule_set_community_match (u32 rule_index,
                                      bgp_community_filter_t *comm)
{
  /* TODO: Set community match condition */
  return 0;
}

int
bgp_filter_rule_add_set_action (u32 rule_index, bgp_filter_set_t *set)
{
  /* TODO: Add set action to rule */
  return 0;
}

int
bgp_filter_rule_del_set_action (u32 rule_index, u32 set_index)
{
  /* TODO: Delete set action from rule */
  return 0;
}

/* ========== Format Functions ========== */

u8 *
format_bgp_filter_action (u8 *s, va_list *args)
{
  bgp_filter_action_t action = va_arg (*args, bgp_filter_action_t);
  switch (action)
    {
    case BGP_FILTER_ACTION_NONE:
      s = format (s, "none");
      break;
    case BGP_FILTER_ACTION_PERMIT:
      s = format (s, "permit");
      break;
    case BGP_FILTER_ACTION_DENY:
      s = format (s, "deny");
      break;
    default:
      s = format (s, "unknown-%d", action);
      break;
    }
  return s;
}

u8 *
format_bgp_filter_rule (u8 *s, va_list *args)
{
  u32 rule_index = va_arg (*args, u32);
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_filter_rule_t *rule;

  if (pool_is_free_index (bpm->filter_rule_pool, rule_index))
    return format (s, "invalid-rule");

  rule = pool_elt_at_index (bpm->filter_rule_pool, rule_index);
  s = format (s, "seq %u %U", rule->seq, format_bgp_filter_action,
              rule->action);

  return s;
}

u8 *
format_bgp_route_map (u8 *s, va_list *args)
{
  u32 rm_index = va_arg (*args, u32);
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;
  bgp_filter_rule_t *rule;
  u32 rule_idx;

  if (pool_is_free_index (bpm->route_map_pool, rm_index))
    return format (s, "invalid-route-map");

  map = pool_elt_at_index (bpm->route_map_pool, rm_index);
  s = format (s, "route-map %s\n", map->name);

  rule_idx = map->head;
  while (rule_idx != ~0)
    {
      rule = pool_elt_at_index (bpm->filter_rule_pool, rule_idx);
      s = format (s, "  %U\n", format_bgp_filter_rule, rule_idx);
      rule_idx = rule->next;
    }

  return s;
}

u8 *
format_bgp_prefix_list (u8 *s, va_list *args)
{
  u32 pl_index = va_arg (*args, u32);
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  bgp_prefix_list_entry_t *entry;
  u32 entry_idx;

  if (pool_is_free_index (bpm->prefix_list_pool, pl_index))
    return format (s, "invalid-prefix-list");

  pl = pool_elt_at_index (bpm->prefix_list_pool, pl_index);
  s = format (s, "prefix-list %s (%u entries)\n", pl->name, pl->count);

  entry_idx = pl->head;
  while (entry_idx != ~0)
    {
      entry = pool_elt_at_index (bpm->prefix_list_entry_pool, entry_idx);
      s = format (s, "  seq %u %U %U/%u", entry->seq,
                  format_bgp_filter_action, entry->action,
                  format_bgp_addr, &entry->prefix, entry->prefixlen);

      if (entry->min_len > 0)
        s = format (s, " ge %u", entry->min_len);
      if (entry->max_len > 0)
        s = format (s, " le %u", entry->max_len);

      s = format (s, "\n");
      entry_idx = entry->next;
    }

  return s;
}


/* ========== CLI Commands ========== */

#include <bgp/bgp_policy.h>
#include <vlib/vlib.h>

/* ========== Prefix List Commands ========== */

static clib_error_t *
bgp_prefix_list_command_fn (vlib_main_t *vm, unformat_input_t *input,
                             vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u8 *name = NULL;
  bgp_aid_t aid = BGP_AID_IPV4_UNICAST;
  u32 seq = 10;
  bgp_filter_action_t action = BGP_FILTER_ACTION_PERMIT;
  bgp_addr_t prefix;
  u8 prefixlen = 0, min_len = 0, max_len = 0;
  int is_del = 0, is_add_entry = 0;
  u32 pl_index;
  clib_error_t *error = NULL;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  clib_memset (&prefix, 0, sizeof (prefix));

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "name %s", &name))
        ;
      else if (unformat (line_input, "ipv6"))
        aid = BGP_AID_IPV6_UNICAST;
      else if (unformat (line_input, "del"))
        is_del = 1;
      else if (unformat (line_input, "seq %u", &seq))
        is_add_entry = 1;
      else if (unformat (line_input, "permit"))
        {
          action = BGP_FILTER_ACTION_PERMIT;
          is_add_entry = 1;
        }
      else if (unformat (line_input, "deny"))
        {
          action = BGP_FILTER_ACTION_DENY;
          is_add_entry = 1;
        }
      else if (unformat (line_input, "%U/%u", unformat_ip4_address,
                         &prefix.v4, &prefixlen))
        {
          prefix.aid = BGP_AID_IPV4_UNICAST;
          is_add_entry = 1;
        }
      else if (unformat (line_input, "%U/%u", unformat_ip6_address,
                         &prefix.v6, &prefixlen))
        {
          prefix.aid = BGP_AID_IPV6_UNICAST;
          is_add_entry = 1;
        }
      else if (unformat (line_input, "ge %u", &min_len))
        ;
      else if (unformat (line_input, "le %u", &max_len))
        ;
      else
        {
          error = clib_error_return (0, "unknown input `%U'",
                                     format_unformat_error, line_input);
          goto done;
        }
    }

  if (!name)
    {
      error = clib_error_return (0, "prefix-list name required");
      goto done;
    }

  if (is_del)
    {
      pl_index = bgp_prefix_list_find_by_name (name);
      if (pl_index == ~0)
        {
          error = clib_error_return (0, "prefix-list not found");
          goto done;
        }

      if (is_add_entry)
        {
          /* Delete specific entry */
          if (bgp_prefix_list_del_entry (pl_index, seq) < 0)
            error = clib_error_return (0, "entry not found");
        }
      else
        {
          /* Delete entire prefix-list */
          bgp_prefix_list_delete (pl_index);
          vlib_cli_output (vm, "Deleted prefix-list %s", name);
        }
    }
  else if (is_add_entry)
    {
      /* Create or get prefix list */
      pl_index = bgp_prefix_list_find_by_name (name);
      if (pl_index == ~0)
        pl_index = bgp_prefix_list_create (name, aid);

      /* Add entry */
      if (bgp_prefix_list_add_entry (pl_index, seq, action, &prefix,
                                     prefixlen, min_len, max_len,
                                     BGP_OP_NONE) < 0)
        error = clib_error_return (0, "failed to add entry");
      else
        vlib_cli_output (vm, "Added entry to prefix-list %s", name);
    }
  else
    {
      /* Create empty prefix list */
      pl_index = bgp_prefix_list_create (name, aid);
      if (pl_index == ~0)
        error = clib_error_return (0, "prefix-list already exists");
      else
        vlib_cli_output (vm, "Created prefix-list %s", name);
    }

done:
  unformat_free (line_input);
  vec_free (name);
  return error;
}

VLIB_CLI_COMMAND (bgp_prefix_list_command, static) = {
  .path = "bgp prefix-list",
  .short_help = "bgp prefix-list name <name> [ipv6] [del] [seq <n>] "
                "[permit|deny] [<prefix>/<len>] [ge <n>] [le <n>]",
  .function = bgp_prefix_list_command_fn,
};

static clib_error_t *
show_bgp_prefix_list_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *cmd)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_prefix_list_t *pl;
  u8 *name = NULL;
  u32 pl_index;

  if (unformat (input, "%s", &name))
    {
      pl_index = bgp_prefix_list_find_by_name (name);
      if (pl_index == ~0)
        {
          vlib_cli_output (vm, "Prefix-list not found");
          vec_free (name);
          return 0;
        }

      vlib_cli_output (vm, "%U", format_bgp_prefix_list, pl_index);
    }
  else
    {
      /* Show all prefix lists */
      pool_foreach (pl, bpm->prefix_list_pool)
        {
          vlib_cli_output (vm, "%U", format_bgp_prefix_list,
                           pl - bpm->prefix_list_pool);
        }
    }

  vec_free (name);
  return 0;
}

VLIB_CLI_COMMAND (show_bgp_prefix_list_command, static) = {
  .path = "show bgp prefix-list",
  .short_help = "show bgp prefix-list [<name>]",
  .function = show_bgp_prefix_list_command_fn,
};

/* ========== Route Map Commands ========== */

static clib_error_t *
bgp_route_map_command_fn (vlib_main_t *vm, unformat_input_t *input,
                          vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u8 *name = NULL;
  u32 seq = 10;
  bgp_filter_action_t action = BGP_FILTER_ACTION_PERMIT;
  int is_del = 0;
  u32 rm_index, rule_index;
  clib_error_t *error = NULL;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "name %s", &name))
        ;
      else if (unformat (line_input, "seq %u", &seq))
        ;
      else if (unformat (line_input, "permit"))
        action = BGP_FILTER_ACTION_PERMIT;
      else if (unformat (line_input, "deny"))
        action = BGP_FILTER_ACTION_DENY;
      else if (unformat (line_input, "del"))
        is_del = 1;
      else
        {
          error = clib_error_return (0, "unknown input `%U'",
                                     format_unformat_error, line_input);
          goto done;
        }
    }

  if (!name)
    {
      error = clib_error_return (0, "route-map name required");
      goto done;
    }

  if (is_del)
    {
      rm_index = bgp_route_map_find_by_name (name);
      if (rm_index == ~0)
        {
          error = clib_error_return (0, "route-map not found");
          goto done;
        }

      bgp_route_map_delete (rm_index);
      vlib_cli_output (vm, "Deleted route-map %s", name);
    }
  else
    {
      /* Create or get route map */
      rm_index = bgp_route_map_find_by_name (name);
      if (rm_index == ~0)
        rm_index = bgp_route_map_create (name);

      /* Add rule */
      rule_index = bgp_route_map_add_rule (rm_index, seq, action,
                                           BGP_FILTER_DIR_IN);
      if (rule_index == ~0)
        error = clib_error_return (0, "failed to add rule");
      else
        vlib_cli_output (vm, "Added rule to route-map %s", name);
    }

done:
  unformat_free (line_input);
  vec_free (name);
  return error;
}

VLIB_CLI_COMMAND (bgp_route_map_command, static) = {
  .path = "bgp route-map",
  .short_help =
    "bgp route-map name <name> [del] [seq <n>] [permit|deny]",
  .function = bgp_route_map_command_fn,
};

static clib_error_t *
show_bgp_route_map_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                vlib_cli_command_t *cmd)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;
  bgp_route_map_t *map;
  u8 *name = NULL;
  u32 rm_index;

  if (unformat (input, "%s", &name))
    {
      rm_index = bgp_route_map_find_by_name (name);
      if (rm_index == ~0)
        {
          vlib_cli_output (vm, "Route-map not found");
          vec_free (name);
          return 0;
        }

      vlib_cli_output (vm, "%U", format_bgp_route_map, rm_index);
    }
  else
    {
      /* Show all route maps */
      pool_foreach (map, bpm->route_map_pool)
        {
          vlib_cli_output (vm, "%U", format_bgp_route_map,
                           map - bpm->route_map_pool);
        }
    }

  vec_free (name);
  return 0;
}

VLIB_CLI_COMMAND (show_bgp_route_map_command, static) = {
  .path = "show bgp route-map",
  .short_help = "show bgp route-map [<name>]",
  .function = show_bgp_route_map_command_fn,
};

/* ========== AS-Path Filter Commands ========== */

static clib_error_t *
bgp_as_path_filter_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                vlib_cli_command_t *cmd)
{
  u8 *name = NULL;
  u32 as_set_index;

  if (unformat (input, "name %s", &name))
    {
      as_set_index = bgp_as_set_create (name);
      vlib_cli_output (vm, "Created AS-path filter %s (index %u)", name,
                       as_set_index);
      vec_free (name);
    }
  else
    {
      return clib_error_return (0, "name required");
    }

  return 0;
}

VLIB_CLI_COMMAND (bgp_as_path_filter_command, static) = {
  .path = "bgp as-path-filter",
  .short_help = "bgp as-path-filter name <name>",
  .function = bgp_as_path_filter_command_fn,
};

/* ========== Community List Commands ========== */

static clib_error_t *
bgp_community_list_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                vlib_cli_command_t *cmd)
{
  vlib_cli_output (vm, "Community list configuration (not yet implemented)");
  return 0;
}

VLIB_CLI_COMMAND (bgp_community_list_command, static) = {
  .path = "bgp community-list",
  .short_help = "bgp community-list <name> [standard|extended]",
  .function = bgp_community_list_command_fn,
};

/* ========== Policy Summary Command ========== */

static clib_error_t *
show_bgp_policy_command_fn (vlib_main_t *vm, unformat_input_t *input,
                             vlib_cli_command_t *cmd)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;

  vlib_cli_output (vm, "BGP Policy Configuration:");
  vlib_cli_output (vm, "  Prefix Lists: %u",
                   pool_elts (bpm->prefix_list_pool));
  vlib_cli_output (vm, "  Route Maps: %u", pool_elts (bpm->route_map_pool));
  vlib_cli_output (vm, "  Filter Rules: %u",
                   pool_elts (bpm->filter_rule_pool));
  vlib_cli_output (vm, "  AS Sets: %u", hash_elts (bpm->as_set_by_name));

  return 0;
}

VLIB_CLI_COMMAND (show_bgp_policy_command, static) = {
  .path = "show bgp policy",
  .short_help = "show bgp policy",
  .function = show_bgp_policy_command_fn,
};
/* Initialize policy subsystem */
clib_error_t *
bgp_policy_init (vlib_main_t *vm)
{
  bgp_policy_main_t *bpm = &bgp_policy_main;

  clib_memset (bpm, 0, sizeof (*bpm));

  /* Initialize prefix list pools */
  bpm->prefix_list_pool = NULL;
  bpm->prefix_list_entry_pool = NULL;
  bpm->prefix_list_by_name = hash_create_string (0, sizeof (uword));

  /* Initialize route map pools */
  bpm->route_map_pool = NULL;
  bpm->filter_rule_pool = NULL;
  bpm->filter_set_pool = NULL;
  bpm->route_map_by_name = hash_create_string (0, sizeof (uword));
  bpm->as_set_by_name = hash_create_string (0, sizeof (uword));

  /* Initialize global filter lists */
  bpm->global_in_rules = NULL;
  bpm->global_out_rules = NULL;

  return 0;
}
