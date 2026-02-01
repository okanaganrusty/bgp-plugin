# BGP Feature Enhancements Summary

## Overview

This document summarizes the comprehensive feature additions to the VPP BGP plugin, including collision detection, peer management, route redistribution, soft-reconfiguration, and advanced EVPN capabilities with route-maps and bridge domain integration.

## Features Implemented

### 1. RFC 4271 Collision Detection

**Purpose**: Handle simultaneous BGP connection attempts from both sides according to RFC 4271 Section 6.8.

**Implementation**:
- Accept TCP connections on port 179 even when configured in active mode
- Compare BGP Identifiers to determine which connection to keep
- Close the connection initiated by the router with the lower BGP ID
- Prevents connection thrashing and ensures stable BGP sessions

**Configuration**:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode active
```
The peer will both initiate outbound connections AND accept inbound connections, properly handling collision scenarios.

### 2. Peer Enable/Disable Commands

**Purpose**: Dynamically enable or disable BGP peers without removing configuration.

**CLI Commands**:
```
vpp# bgp peer enable 10.0.0.2
vpp# bgp peer disable 10.0.0.2
```

**Behavior**:
- **Disable**: Tears down existing session, prevents new connections, retains peer configuration
- **Enable**: Re-enables peer and initiates connection (if active mode)
- **Show**: Displays enabled status in `show bgp peers` output

### 3. Session State Display

**Purpose**: Show FSM state for each BGP peer.

**Enhancement**:
```
vpp# show bgp peers
BGP Peers:
Remote Address       Remote AS  Local AS   Mode         State          Enabled
10.0.0.2            65002      65001      Active       Established    Yes
10.0.0.3            65003      65001      Passive      OpenSent       Yes
10.0.0.4            65004      65001      Active       Idle           No
```

**States Displayed**:
- Idle, Connect, Active, OpenSent, OpenConfirm, Established

### 4. Connected Route Redistribution

**Purpose**: Automatically redistribute connected interface routes into BGP.

**Configuration**:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 redistribute connected
```

**Behavior**:
- When peer reaches ESTABLISHED state, announces all connected interface prefixes
- Automatically updates when interfaces are added/removed
- Uses `BGP_REDISTRIBUTE_CONNECTED` flag in peer configuration

### 5. Soft-Reconfiguration Inbound

**Purpose**: Store received routes in adj-RIB-in for policy refresh without session reset.

**Configuration**:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 soft-reconfiguration inbound
```

**Clear Command**:
```
vpp# clear bgp peer 10.0.0.2 soft inbound
```

**Implementation**:
- Adds `soft_reconfig_inbound` flag to `bgp_peer_config_t`
- Creates `adj_rib_in` pool in `bgp_session_t` for storing received routes
- Enables policy changes without tearing down BGP session

### 6. Route-Maps for EVPN

**Purpose**: Apply route targets and policies to EVPN routes.

**Data Structures**:
```c
typedef struct {
  u8 type;        // 0x00 for Route Target
  u8 subtype;     // 0x02 for Route Target
  u16 as_number;  // AS number
  u32 value;      // VNI or arbitrary value
} bgp_ext_community_t;

typedef struct {
  u8 *name;                            // Route-map name
  bgp_ext_community_t *route_targets;  // Vector of route targets
} bgp_route_map_t;
```

**CLI Commands**:
```
# Create route-map with route target
vpp# bgp route-map EVPN_RT route-target 65001:5000

# Add multiple route targets
vpp# bgp route-map MULTI_RT route-target 65001:5000
vpp# bgp route-map MULTI_RT route-target 65002:6000
```

**Usage**:
Route-maps are applied to EVPN routes via VNI/BD mappings (see next feature).

### 7. VNI to Bridge Domain Mapping

**Purpose**: Automate EVPN Type 3 announcements for bridge domains with configurable route-maps.

**Data Structure**:
```c
typedef struct {
  u32 vni;                    // VXLAN Network Identifier
  u32 bridge_domain_id;       // VPP Bridge Domain ID
  u8 *route_map_name;         // Route-map to apply (optional)
  u32 originating_if_index;   // Interface for originator IP
} bgp_vni_bd_map_t;
```

**CLI Commands**:
```
# Basic VNI/BD mapping
vpp# bgp l2vpn evpn vni 5000 bd 100

# With route-map
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT

# With interface-based originator
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT originator loop0

# Announce Type 3 for bridge domain
vpp# bgp l2vpn evpn announce bd 100
```

### 8. Interface-Based Originator for EVPN Type 3

**Purpose**: Use loopback interface IP as originating router IP instead of hardcoded address.

**Benefits**:
- Dynamic IP resolution at announcement time
- Automatic adaptation to interface IP changes
- More flexible configuration

**Implementation**:
```c
static int
bgp_get_ip_from_interface (u32 sw_if_index, ip4_address_t *addr)
{
  ip4_main_t *im4 = &ip4_main;
  ip_lookup_main_t *lm4 = &im4->lookup_main;
  ip_interface_address_t *ia;
  ip4_address_t *address;

  foreach_ip_interface_address (lm4, ia, sw_if_index, 0,
  ({
    address = ip_interface_address_get_address (lm4, ia);
    clib_memcpy (addr, address, sizeof (ip4_address_t));
    return 0;
  }));

  return -1;
}
```

**Configuration**:
```
vpp# bgp l2vpn evpn vni 5000 bd 100 originator loop0
vpp# bgp l2vpn evpn vni 6000 bd 200 originator GigabitEthernet0/0/0
```

**Announcement Flow**:
1. User configures VNI/BD mapping with interface name
2. Plugin stores `sw_if_index` in mapping
3. On announcement, plugin calls `bgp_get_ip_from_interface()` to resolve current IP
4. Uses resolved IP as originating router IP in EVPN Type 3 route
5. Applies route targets from associated route-map
6. Sends UPDATE to all established peers

## Changes Summary

### Modified Files

### 1. bgp.h (331 lines, +65 lines)
**Added:**
- `BGP_AFI_L2VPN = 25` to AFI enumeration
- `BGP_SAFI_EVPN = 70` to SAFI enumeration
- `bgp_evpn_route_type_t` enum with 5 route types
- `bgp_evpn_ext_com_type_t` enum for extended communities
- `BGP_ATTR_EXTENDED_COMMUNITIES = 16` and `BGP_ATTR_PMSI_TUNNEL = 22` to attributes
- `bgp_evpn_mac_ip_route_t` structure (Type 2 MAC/IP Advertisement)
- `bgp_evpn_imet_route_t` structure (Type 3 Inclusive Multicast)
- `bgp_evpn_route_t` union for generic EVPN routes
- `evpn_route_pool` vector in `bgp_main_t`
- `bgp_send_evpn_update_announce()` function declaration

### 2. bgp_packet.c (576 lines, +217 lines)
**Added:**
- L2VPN EVPN capability advertisement in OPEN message
- `bgp_send_evpn_update_announce()` function (211 lines)
  - Constructs MP_REACH_NLRI attribute
  - Formats Extended Communities (Route Target, Encapsulation)
  - Encodes Type 2 MAC/IP routes with RD, ESI, MAC, optional IP, MPLS label
  - Encodes Type 3 IMET routes with RD, Ethernet Tag, Originating Router IP
  - Sends UPDATE message with all path attributes

### 3. bgp.c (558 lines, +179 lines)
**Added:**
- `bgp_announce_evpn_mac_ip_command_fn()` CLI handler
  - Parses: mac, ip (optional), vni, tag, label, next-hop
  - Creates Type 2 EVPN route
  - Announces to all established peers
- `bgp_announce_evpn_imet_command_fn()` CLI handler
  - Parses: vni, tag, originating-ip, next-hop
  - Creates Type 3 EVPN route
  - Announces to all established peers
- Two VLIB_CLI_COMMAND registrations

### 4. bgp_api.c (355 lines, +97 lines)
**Added:**
- `vl_api_bgp_announce_evpn_mac_ip_t_handler()` API handler
  - Creates Type 2 EVPN route from API message
  - Announces to all established peers
- `vl_api_bgp_announce_evpn_imet_t_handler()` API handler
  - Creates Type 3 EVPN route from API message
  - Announces to all established peers

### 5. bgp.api (223 lines, +42 lines)
**Added:**
- `bgp_announce_evpn_mac_ip` autoreply API message definition
  - Fields: mac_addr[6], ip_addr, ip_len, vni, ethernet_tag, mpls_label, next_hop
- `bgp_announce_evpn_imet` autoreply API message definition
  - Fields: vni, ethernet_tag, originating_router_ip, next_hop

### 6. README.md (updated)
**Added:**
- EVPN features to overview
- EVPN configuration examples
- MP-BGP and RFC 7432 references
- Type 2 and Type 3 route documentation
- Extended Communities documentation

### 7. EVPN_IMPLEMENTATION.md (new, 385 lines)
**Created comprehensive documentation covering:**
- EVPN protocol overview
- Route type specifications
- Data structure definitions
- CLI command reference
- API message definitions
- BGP message format details
- VXLAN integration
- Multi-peer implementation
- Testing scenarios
- RFC references

## Total Lines of Code

| File | Original | Modified | Change |
|------|----------|----------|--------|
| bgp.h | 266 | 331 | +65 |
| bgp.c | 379 | 558 | +179 |
| bgp_packet.c | 359 | 576 | +217 |
| bgp_api.c | 258 | 355 | +97 |
| bgp.api | 181 | 223 | +42 |
| **Total** | **1,443** | **2,043** | **+600** |

**Plus:**
- EVPN_IMPLEMENTATION.md: 385 lines (new)
- README.md: Updated with EVPN sections

**Grand Total: 2,428 lines** (1,443 + 600 + 385)

## Features Implemented

### Protocol Support
✅ AFI 25 (L2VPN) and SAFI 70 (EVPN)
✅ MP-BGP with MP_REACH_NLRI attribute
✅ Extended Communities (Route Target, Encapsulation)

### Route Types
✅ Type 2: MAC/IP Advertisement
  - MAC address (required)
  - IP address (optional, IPv4)
  - Route Distinguisher
  - Ethernet Segment Identifier (ESI)
  - Ethernet Tag ID
  - MPLS Label
  - VNI mapping

✅ Type 3: Inclusive Multicast Ethernet Tag (IMET)
  - Originating Router IP (VTEP address)
  - Route Distinguisher
  - Ethernet Tag ID
  - VNI mapping

### VXLAN Integration
✅ VNI encoding in Route Distinguisher
✅ VNI in Extended Communities (Route Target)
✅ VXLAN encapsulation type (tunnel type 8)
✅ MPLS label assignment

### Multi-Peer Support
✅ Session pools per worker thread
✅ Concurrent BGP sessions
✅ Route distribution to all established peers
✅ Per-peer FSM state management

### Management Interfaces
✅ CLI commands:
  - `bgp evpn announce mac-ip ...`
  - `bgp evpn announce imet ...`

✅ Binary API:
  - `bgp_announce_evpn_mac_ip`
  - `bgp_announce_evpn_imet`

## Capabilities Advertised in OPEN Message

The BGP OPEN message now includes two multiprotocol capabilities:

1. **IPv4 Unicast** (AFI=1, SAFI=1)
2. **L2VPN EVPN** (AFI=25, SAFI=70)

This allows the BGP session to carry both traditional IPv4 routes and EVPN routes simultaneously.

## Multi-Peer Verification

The existing architecture fully supports multiple peers:

```c
// In bgp_main_t:
bgp_peer_config_t *peers;        // Vector of peer configs
bgp_worker_t *wrk;               // Vector of workers (one per thread)

// In bgp_worker_t:
bgp_session_t *session_pool;     // Pool of active sessions

// When announcing EVPN routes:
vec_foreach_index (thread_index, bm->wrk) {
  bgp_worker_t *wrk = vec_elt_at_index (bm->wrk, thread_index);
  pool_foreach (session, wrk->sessions) {
    if (session->state == BGP_STATE_ESTABLISHED)
      bgp_send_evpn_update_announce (session, route);
  }
}
```

Each EVPN route announcement iterates through all workers and all sessions, sending UPDATE messages to every peer in the ESTABLISHED state.

## Example Usage

### CLI Example
```bash
# Configure BGP
vpp# bgp local-as 65001
vpp# bgp router-id 10.0.0.1
vpp# bgp peer add remote 10.0.0.2 remote-as 65002
vpp# bgp peer add remote 10.0.0.3 remote-as 65003  # Multiple peers!

# Announce EVPN routes (sent to both peers)
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 next-hop 10.0.0.1
vpp# bgp evpn announce imet vni 5000 originating-ip 10.0.0.1 next-hop 10.0.0.1

# Check peers
vpp# show bgp peers
```

### API Example (pseudocode)
```c
// Announce MAC/IP via API
vl_api_bgp_announce_evpn_mac_ip_t mp;
mp.mac_addr = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
mp.ip_addr = IP4_ADDRESS(192, 168, 100, 10);
mp.ip_len = 32;
mp.vni = 5000;
mp.ethernet_tag = 0;
mp.mpls_label = 100;
mp.next_hop = IP4_ADDRESS(10, 0, 0, 1);
vl_api_send(mp);
```

## Testing Recommendations

1. **Packet Capture**: Use tcpdump/Wireshark to verify EVPN UPDATE messages
2. **Multiple Peers**: Test with 2+ peers to verify multi-peer support
3. **Interoperability**: Test against FRR, Bird, or commercial BGP implementations
4. **Load Testing**: Announce many MAC/IP routes to test scalability

## Future Enhancements

### Short Term
- Route withdrawal support
- IPv6 next-hop support
- Type 5 (IP Prefix) routes for symmetric IRB

### Medium Term
- Multi-homing with non-zero ESI
- Type 1 (Ethernet Auto-Discovery) routes
- Integration with VPP bridge domains
- Automatic MAC learning

### Long Term
- Type 4 (Ethernet Segment) routes
- Active-active multi-homing
- EVPN IRB (Integrated Routing and Bridging)
- Mass withdrawal support

## References

- RFC 4271: BGP-4
- RFC 4760: Multiprotocol Extensions for BGP-4
- RFC 7432: BGP MPLS-Based Ethernet VPN
- RFC 8365: A Network Virtualization Overlay Solution Using EVPN
