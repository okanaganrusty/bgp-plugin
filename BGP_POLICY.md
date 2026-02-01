# BGP Policy Management

This implementation provides comprehensive route map, prefix list, AS-path filter, and community list support for the BGP plugin, enabling fine-grained control over route advertisement and acceptance.

## Features Implemented

### 1. Prefix Lists
- **Purpose**: Match IP prefixes with optional length constraints
- **Commands**:
  ```
  bgp prefix-list name <name> [ipv6] [del] [seq <n>] [permit|deny] [<prefix>/<len>] [ge <n>] [le <n>]
  show bgp prefix-list [<name>]
  ```
- **Example**:
  ```
  bgp prefix-list name ALLOW_INTERNAL seq 10 permit 10.0.0.0/8
  bgp prefix-list name ALLOW_INTERNAL seq 20 permit 192.168.0.0/16 le 24
  ```

### 2. Route Maps
- **Purpose**: Apply policy decisions and modifications to routes
- **Commands**:
  ```
  bgp route-map name <name> [del] [seq <n>] [permit|deny]
  show bgp route-map [<name>]
  ```
- **Example**:
  ```
  bgp route-map name PEER_IN seq 10 permit
  bgp route-map name PEER_OUT seq 10 deny
  ```

**Note**: This BGP policy route-map command is separate from the EVPN-specific route-map used for route targets. The EVPN route-map functionality is implemented in the main BGP code for EVPN Type 3 announcements with VNI/BD mappings.

### 3. AS-Path Filters
- **Purpose**: Filter routes based on AS-path attributes
- **Commands**:
  ```
  bgp as-path-filter name <name>
  ```
- **Example**:
  ```
  bgp as-path-filter name BLOCK_TRANSIT
  ```

### 4. Community Lists
- **Purpose**: Match and manipulate BGP community attributes
- **Commands**:
  ```
  bgp community-list <name> [standard|extended]
  ```
- **Status**: CLI placeholder (implementation in progress)

### 5. Policy Summary
- **Command**:
  ```
  show bgp policy
  ```
- **Output**: Displays counts of all configured policies

## Architecture

### File Structure
- **bgp_policy.h**: Type definitions and function declarations
- **bgp_policy.c**: Initialization code
- **bgp_policy_impl.c**: Core implementation (prefix lists, route maps, filters)
- **bgp_policy_cli.c**: CLI commands and user interface

### Data Structures

#### Prefix List Entry
```c
typedef struct bgp_prefix_list_entry_ {
  u32 next, prev;             // Linked list
  u32 seq;                    // Sequence number
  bgp_addr_t prefix;          // IP prefix
  u8 prefixlen;               // Prefix length
  u8 min_len, max_len;        // Length constraints (ge/le)
  bgp_comp_op_t op;           // Comparison operator
  bgp_filter_action_t action; // PERMIT or DENY
} bgp_prefix_list_entry_t;
```

#### Route Map
```c
typedef struct bgp_route_map_ {
  u8 *name;                   // Route map name
  u32 head, tail;             // Rule linked list
} bgp_route_map_t;
```

### Key Functions

#### Prefix List Operations
- `bgp_prefix_list_create()` - Create new prefix list
- `bgp_prefix_list_add_entry()` - Add entry with sequence number
- `bgp_prefix_list_match()` - Test if prefix matches list
- `bgp_prefix_list_delete()` - Remove prefix list

#### Route Map Operations
- `bgp_route_map_create()` - Create new route map
- `bgp_route_map_add_rule()` - Add rule with sequence number
- `bgp_route_map_delete()` - Remove route map

#### Filter Evaluation
- `bgp_filter_evaluate()` - Evaluate filter rules against path
- `bgp_filter_match_prefix()` - Match prefix against filter
- `bgp_prefix_match()` - Internal prefix matching (IPv4/IPv6)

## Usage in BGP Session

### Applying Policies to Peers
Policies can be applied to BGP peers for inbound and outbound filtering:

```c
// In BGP packet processing (UPDATE messages):

// Inbound filtering
if (peer->in_route_map) {
  action = bgp_filter_evaluate(peer->in_route_map_rules,
                                peer_index, &prefix, prefixlen, &state);
  if (action == BGP_FILTER_ACTION_DENY)
    return; // Drop route
}

// Outbound filtering
if (peer->out_route_map) {
  action = bgp_filter_evaluate(peer->out_route_map_rules,
                                peer_index, &prefix, prefixlen, &state);
  if (action == BGP_FILTER_ACTION_DENY)
    return; // Don't advertise
}
```

### Prefix List Matching
```c
// Check if prefix matches a configured prefix list
u32 pl_index = bgp_prefix_list_find_by_name((u8*)"ALLOW_INTERNAL");
if (pl_index != ~0) {
  bgp_filter_action_t result = bgp_prefix_list_match(pl_index, &prefix, prefixlen);
  if (result == BGP_FILTER_ACTION_PERMIT) {
    // Prefix is allowed
  }
}
```

## Implementation Status

### ✅ Completed
- Prefix list creation and management
- Prefix list entry addition/deletion (sorted by sequence)
- Prefix matching for IPv4 and IPv6
- Length constraints (ge/le operators)
- Route map creation and management
- Route map rule addition/deletion
- AS-path filter stub
- CLI commands for prefix lists and route maps
- Show commands with detailed output

### 🔄 In Progress / TODO
- Route map match conditions (prefix-list, as-path, community)
- Route map set actions (local-pref, MED, AS-path prepend, etc.)
- AS-path regular expression matching
- Community list implementation
- Extended community support
- Large community support
- Integration with BGP UPDATE processing
- Peer-specific policy application

## Testing

### Example Configuration Session
```
vpp# bgp prefix-list name ALLOW_LOCAL seq 10 permit 10.0.0.0/8
vpp# bgp prefix-list name ALLOW_LOCAL seq 20 permit 192.168.0.0/16 le 24
vpp# show bgp prefix-list ALLOW_LOCAL
prefix-list ALLOW_LOCAL (2 entries)
  seq 10 permit 10.0.0.0/8
  seq 20 permit 192.168.0.0/16 le 24

vpp# bgp route-map name PEER_IN seq 10 permit
vpp# show bgp route-map PEER_IN
route-map PEER_IN
  seq 10 permit

vpp# show bgp policy
BGP Policy Configuration:
  Prefix Lists: 1
  Route Maps: 1
  Filter Rules: 1
  AS Sets: 0
```

## Future Enhancements

1. **Match Conditions**: Full implementation of all match types
2. **Set Actions**: Complete set action support (local-pref, MED, communities)
3. **AS-Path**: Regular expression matching for AS paths
4. **Communities**: Full standard, extended, and large community support
5. **Integration**: Hook into BGP packet processing for automatic policy application
6. **Performance**: Optimize prefix matching with trie or radix tree structures
7. **Statistics**: Track policy hits/misses for debugging

## References

Based on OpenBGPD's filter and policy framework:
- https://github.com/openbgpd-portable/openbgpd-openbsd/tree/master/src/usr.sbin/bgpd
- RFC 4271 (BGP-4)
- RFC 4760 (Multiprotocol Extensions for BGP-4)
