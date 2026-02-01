# BGP RIB (Routing Information Base) Implementation

## Overview

The BGP plugin now includes a comprehensive RIB implementation that maintains a table of all routes received from peers and locally configured routes, with support for importing routes from the VPP FIB.

## Features

### 1. Route Storage and Management

- **Hash-based lookup**: Fast O(1) prefix lookups using hash tables
- **Pool-based storage**: Efficient memory management for RIB entries
- **Multi-source support**: Routes can come from:
  - BGP peers (received routes)
  - Local configuration (static routes)
  - VPP FIB (imported routes)
  - Static configuration

### 2. Route Attributes

Each RIB entry stores:
- **Prefix information**: IPv4 prefix and length
- **Path attributes**: Next hop, local preference, MED, origin, AS path
- **Metadata**: Source, timestamp, peer session
- **Flags**: Valid, Best, Advertised, FIB-installed
- **FIB integration**: FIB entry index if installed

### 3. Best Path Selection

Implements BGP best path selection algorithm:
- Currently marks all valid routes as best (simple implementation)
- Ready for full RFC 4271 decision process:
  1. Highest local preference
  2. Shortest AS path
  3. Lowest origin (IGP < EGP < Incomplete)
  4. Lowest MED
  5. eBGP over iBGP
  6. Lowest IGP cost to next hop
  7. Lowest router ID

### 4. Route Advertisement

- **Automatic propagation**: Best routes are automatically advertised to peers
- **Loop prevention**: Routes are not advertised back to the peer they were learned from
- **UPDATE generation**: Generates proper BGP UPDATE messages from RIB entries

### 5. FIB Integration

#### Import from FIB
- **Periodic synchronization**: Configurable FIB -> RIB sync every 60 seconds
- **Table selection**: Can sync from specific FIB table ID
- **Selective import**: Only imports routes suitable for BGP announcement

#### Export to FIB
- **Automatic installation**: Best routes can be installed into VPP FIB
- **Route tracking**: Tracks FIB entry index for installed routes
- **Proper cleanup**: Removes routes from FIB when deleted from RIB

### 6. UPDATE Message Processing

#### Receiving UPDATEs
- **Full parsing**: Parses all standard BGP attributes:
  - ORIGIN
  - AS_PATH (with 2-byte and 4-byte AS support)
  - NEXT_HOP
  - LOCAL_PREF
  - MED
- **NLRI processing**: Handles multiple prefixes in one UPDATE
- **RIB insertion**: Automatically adds received routes to RIB
- **Propagation**: Advertises received routes to other peers

#### Sending UPDATEs
- **RIB-based**: Generates UPDATEs from RIB entries
- **Path attribute construction**: Properly formats all attributes
- **AS path prepending**: Adds local AS to AS path
- **Efficient encoding**: Minimal message size with proper NLRI encoding

## Data Structures

### bgp_rib_entry_t
```c
typedef struct
{
  /* Prefix information */
  ip4_address_t prefix;
  u8 prefix_len;

  /* Path attributes */
  ip4_address_t next_hop;
  u32 local_pref;
  u32 med;
  u8 origin;
  u32 *as_path;  /* Vector of AS numbers */

  /* Metadata */
  u32 peer_session_index;
  bgp_rib_source_t source;
  u8 flags;
  f64 timestamp;
  u32 fib_entry_index;

  /* Multi-path support */
  u32 rib_entry_index;
  u32 *ecmp_group;
} bgp_rib_entry_t;
```

### bgp_rib_table_t
```c
typedef struct
{
  uword *prefix_hash;        /* Hash table for fast lookup */
  bgp_rib_entry_t *entries;  /* Pool of RIB entries */
  u32 n_routes;              /* Total routes */
  u32 n_best_routes;         /* Best routes selected */
  u32 n_fib_installed;       /* Routes installed in FIB */
} bgp_rib_table_t;
```

## CLI Commands

### Show RIB
```bash
vpp# show bgp rib
```
Displays all routes in the RIB with:
- Prefix and prefix length
- Next hop
- Source (peer/local/fib/static)
- Local preference
- Flags (Valid/Best/Advertised/FIB-installed)

### Enable/Disable FIB Sync
```bash
vpp# bgp fib-sync enable [table <table-id>]
vpp# bgp fib-sync disable
```
Enables or disables periodic synchronization from VPP FIB table.

### Clear RIB
```bash
vpp# clear bgp rib
```
Removes all routes from the BGP RIB.

## API Functions

### Core RIB Functions

```c
/* Initialize RIB */
void bgp_rib_init (bgp_main_t *bm);

/* Cleanup RIB */
void bgp_rib_cleanup (bgp_main_t *bm);

/* Add route to RIB */
bgp_rib_entry_t *bgp_rib_add_entry (
  ip4_address_t *prefix, u8 prefix_len,
  ip4_address_t *next_hop, u32 local_pref,
  u8 origin, u32 *as_path, u32 peer_session_index,
  bgp_rib_source_t source);

/* Delete route from RIB */
int bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len);

/* Lookup route in RIB */
bgp_rib_entry_t *bgp_rib_lookup (ip4_address_t *prefix, u8 prefix_len);

/* Run best path selection */
void bgp_rib_best_path_selection (void);

/* Advertise route to all peers */
void bgp_rib_advertise_to_peers (bgp_rib_entry_t *entry);

/* Install route in FIB */
void bgp_rib_install_in_fib (bgp_rib_entry_t *entry);

/* Remove route from FIB */
void bgp_rib_remove_from_fib (bgp_rib_entry_t *entry);

/* Sync routes from FIB */
void bgp_rib_sync_from_fib (void);
```

### Packet Functions

```c
/* Parse UPDATE message */
int bgp_parse_update (bgp_session_t *session, u8 *data, u32 len);

/* Send UPDATE from RIB entry */
void bgp_send_rib_update_announce (bgp_session_t *session,
                                   bgp_rib_entry_t *entry);
```

## Usage Examples

### Example 1: Basic Route Reception
When a BGP UPDATE is received:
1. UPDATE is parsed and attributes extracted
2. Route is added to RIB with source=PEER
3. Best path selection runs
4. If best, route is advertised to other peers
5. Route can be installed in FIB if configured

### Example 2: Manual Route Addition
```bash
vpp# bgp announce 192.168.1.0/24 next-hop 10.0.0.1
```
1. Route is added to RIB with source=LOCAL
2. Best path selection marks it as best
3. Route is advertised to all established peers

### Example 3: FIB Synchronization
```bash
vpp# bgp fib-sync enable table 0
```
1. Every 60 seconds, FIB table 0 is scanned
2. New routes are imported into RIB with source=FIB
3. Imported routes are advertised to peers

## Integration Points

### With BGP Sessions
- Routes received in UPDATEs are automatically added to RIB
- Routes in RIB are sent to peers when sessions establish
- Session teardown can trigger route withdrawal

### With VPP FIB
- RIB can import routes from FIB for announcement
- RIB can install routes into FIB for forwarding
- Bidirectional synchronization support

### With BGP Process Node
- Periodic FIB sync every 60 seconds if enabled
- RIB statistics maintained and updated
- Route aging and cleanup (future)

## Statistics

The RIB maintains these statistics:
- `n_routes`: Total number of routes in RIB
- `n_best_routes`: Number of routes selected as best
- `n_fib_installed`: Number of routes installed in FIB

View with `show bgp rib` command.

## Future Enhancements

1. **Full RFC 4271 Decision Process**: Complete best path selection
2. **Route Filtering**: Policy-based import/export filters
3. **Communities**: Support for BGP communities
4. **Route Dampening**: Suppress flapping routes
5. **Multipath**: ECMP support for equal-cost paths
6. **Route Aggregation**: Summarization of routes
7. **FIB Walk**: Proper FIB table walking for import
8. **IPv6 Support**: Extend RIB to IPv6 unicast
9. **VRF Support**: Multiple RIB instances per VRF
10. **Persistence**: Save/restore RIB across restarts

## Files Modified

- `bgp.h`: Added RIB data structures and function prototypes
- `bgp.c`: Integrated RIB init/cleanup, added CLI commands
- `bgp_rib.c`: **NEW** - Core RIB implementation
- `bgp_packet.c`: Added UPDATE parsing and RIB-based sending
- `bgp_node.c`: Added periodic FIB sync
- `CMakeLists.txt`: Added bgp_rib.c to build

## Performance Considerations

- **Hash lookup**: O(1) average case for route lookups
- **Pool allocation**: Efficient memory management
- **Vector operations**: Fast AS path handling
- **Periodic sync**: 60-second interval prevents overhead
- **Lazy FIB install**: Only best routes installed

## Testing

To test the RIB implementation:

1. **Enable BGP**:
   ```bash
   vpp# bgp enable
   ```

2. **Configure a peer**:
   ```bash
   vpp# bgp peer add remote 10.0.0.2 remote-as 65002
   vpp# bgp peer connect 10.0.0.2
   ```

3. **View RIB**:
   ```bash
   vpp# show bgp rib
   ```

4. **Enable FIB sync**:
   ```bash
   vpp# bgp fib-sync enable
   ```

5. **Monitor routes**:
   - Watch `show bgp rib` as UPDATEs arrive
   - Check `show ip fib` for installed routes
   - Verify route advertisement to peers
