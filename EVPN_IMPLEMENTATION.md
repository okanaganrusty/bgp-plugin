# BGP EVPN Implementation

## Overview

This document describes the L2VPN EVPN (Ethernet VPN) implementation added to the VPP BGP plugin, following RFC 7432.

## Features Added

### 1. Protocol Support

- **AFI 25 (L2VPN)**: Added to address family enumeration
- **SAFI 70 (EVPN)**: Added to subsequent address family enumeration
- **MP-BGP**: Multi-Protocol extensions using MP_REACH_NLRI attribute (RFC 4760)

### 2. EVPN Route Types

#### Type 2: MAC/IP Advertisement Route
- Announces MAC addresses learned in a VXLAN network
- Optional IP address binding for ARP suppression
- Includes:
  - Route Distinguisher (RD): 8 bytes (router-id:vni)
  - Ethernet Segment Identifier (ESI): 10 bytes (all zeros for single-homed)
  - Ethernet Tag ID: 4 bytes (VLAN/segment identifier)
  - MAC Address: 6 bytes
  - IP Address: 0, 4, or 16 bytes (optional)
  - MPLS Label: 3 bytes (used for VNI mapping)

#### Type 3: Inclusive Multicast Ethernet Tag (IMET)
- Announces VTEP participation for BUM (Broadcast, Unknown unicast, Multicast) traffic
- Enables construction of flood lists
- Includes:
  - Route Distinguisher (RD): 8 bytes
  - Ethernet Tag ID: 4 bytes
  - Originating Router IP: 4 bytes (VTEP IP address)

### 3. Extended Communities

#### Route Target (RT)
- Type: 0x00 (2-octet AS specific)
- Sub-Type: 0x02 (Route Target)
- Format: AS:VNI
- Purpose: Associate routes with VRFs/VNIs

#### Encapsulation Extended Community
- Type: 0x03 (Opaque)
- Sub-Type: 0x0c (Encapsulation)
- Tunnel Type: 8 (VXLAN)
- Purpose: Indicate encapsulation method

### 4. Route-Maps

Route-maps allow applying policies to EVPN routes:

```c
/* Route-Map Structure */
typedef struct {
  u8 *name;                         // Route-map name
  bgp_ext_community_t *route_targets;  // Vector of route targets
} bgp_route_map_t;

/* Extended Community Structure */
typedef struct {
  u8 type;        // 0x00 for Route Target
  u8 subtype;     // 0x02 for Route Target
  u16 as_number;  // AS number
  u32 value;      // VNI or arbitrary value
} bgp_ext_community_t;
```

**CLI Commands:**
```
# Create route-map with route target
vpp# bgp route-map EVPN_RT route-target 65001:5000

# Multiple route targets
vpp# bgp route-map MULTI_RT route-target 65001:5000
vpp# bgp route-map MULTI_RT route-target 65002:6000
```

### 5. VNI to Bridge Domain Mapping

Automate EVPN Type 3 route announcement for bridge domains:

```c
/* VNI/BD Mapping Structure */
typedef struct {
  u32 vni;                    // VXLAN Network Identifier
  u32 bridge_domain_id;       // VPP Bridge Domain ID
  u8 *route_map_name;         // Route-map to apply
  u32 originating_if_index;   // Interface for originator IP
} bgp_vni_bd_map_t;
```

**CLI Commands:**
```
# Map VNI to bridge domain with interface-based originator
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT originator loop0

# Announce EVPN Type 3 for bridge domain
vpp# bgp l2vpn evpn announce bd 100
```

**Interface-Based Originator:**
Instead of hardcoding an originator IP address, specify a loopback interface. The plugin will:
1. Resolve the interface's IPv4 address at announcement time
2. Use that address as the originating router IP in Type 3 routes
3. Automatically adapt if the interface IP changes

### 6. Data Structures

```c
/* EVPN Route Types */
typedef enum {
  BGP_EVPN_ETHERNET_AUTO_DISCOVERY = 1,
  BGP_EVPN_MAC_IP_ADVERTISEMENT = 2,
  BGP_EVPN_INCLUSIVE_MULTICAST = 3,
  BGP_EVPN_ETHERNET_SEGMENT = 4,
  BGP_EVPN_IP_PREFIX = 5,
} bgp_evpn_route_type_t;

/* Type 2: MAC/IP Advertisement */
typedef struct {
  u8 route_type;
  u32 rd_hi, rd_lo;          // Route Distinguisher
  u8 esi[10];                // Ethernet Segment Identifier
  u32 ethernet_tag;          // VLAN/Segment ID
  u8 mac_addr[6];            // MAC address
  u8 mac_len;                // MAC length (48 bits)
  u8 ip_len;                 // IP length (0, 32, or 128)
  ip46_address_t ip_addr;    // Optional IP address
  u32 mpls_label;            // MPLS Label
  u32 vni;                   // VXLAN Network Identifier
  ip4_address_t next_hop;    // BGP next hop
  u32 local_pref;
  u8 origin;
} bgp_evpn_mac_ip_route_t;

/* Type 3: Inclusive Multicast */
typedef struct {
  u8 route_type;
  u32 rd_hi, rd_lo;                      // Route Distinguisher
  u32 ethernet_tag;                      // VLAN/Segment ID
  u8 ip_len;                             // Always 32 for IPv4
  ip4_address_t originating_router_ip;   // VTEP IP address
  u32 vni;                               // VXLAN Network Identifier
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
} bgp_evpn_imet_route_t;
```

### 7. CLI Commands

#### Configure Route-Map
```
bgp route-map <name> route-target <as>:<value>
```

**Examples:**
```
# Single route target
vpp# bgp route-map EVPN_RT route-target 65001:5000

# Multiple route targets for the same route-map
vpp# bgp route-map MULTI_RT route-target 65001:5000
vpp# bgp route-map MULTI_RT route-target 65002:6000
```

#### Map VNI to Bridge Domain
```
bgp l2vpn evpn vni <vni> bd <bd-id> [route-map <name>] [originator <interface>]
```

**Examples:**
```
# Basic VNI/BD mapping
vpp# bgp l2vpn evpn vni 5000 bd 100

# With route-map
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT

# With interface-based originator
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT originator loop0
vpp# bgp l2vpn evpn vni 5000 bd 100 originator GigabitEthernet0/0/0
```

#### Announce EVPN Type 3 for Bridge Domain
```
bgp l2vpn evpn announce bd <bd-id>
```

**Example:**
```
vpp# bgp l2vpn evpn announce bd 100
```

This command:
1. Looks up the VNI/BD mapping for the specified bridge domain
2. Resolves the originating router IP from the configured interface
3. Applies route targets from the associated route-map
4. Creates and announces an EVPN Type 3 (IMET) route to all established peers

#### Announce MAC/IP Route
```
bgp evpn announce mac-ip mac <mac> [ip <ip>] vni <vni> [tag <tag>] [label <label>] next-hop <ip>
```

**Examples:**
```
# MAC with IP
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 next-hop 10.0.0.1

# MAC only (no IP)
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 vni 5000 next-hop 10.0.0.1

# With custom tag and label
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 tag 100 label 1000 next-hop 10.0.0.1
```

#### Announce IMET Route
```
bgp evpn announce imet vni <vni> [tag <tag>] originating-ip <ip> next-hop <ip>
```

**Examples:**
```
# Basic IMET
vpp# bgp evpn announce imet vni 5000 originating-ip 10.0.0.1 next-hop 10.0.0.1

# With Ethernet Tag
vpp# bgp evpn announce imet vni 5000 tag 100 originating-ip 10.0.0.1 next-hop 10.0.0.1
```

### 6. Binary API

#### bgp_announce_evpn_mac_ip
```c
autoreply define bgp_announce_evpn_mac_ip {
  u32 client_index;
  u32 context;
  u8 mac_addr[6];
  vl_api_ip4_address_t ip_addr;
  u8 ip_len;
  u32 vni;
  u32 ethernet_tag;
  u32 mpls_label;
  vl_api_ip4_address_t next_hop;
};
```

#### bgp_announce_evpn_imet
```c
autoreply define bgp_announce_evpn_imet {
  u32 client_index;
  u32 context;
  u32 vni;
  u32 ethernet_tag;
  vl_api_ip4_address_t originating_router_ip;
  vl_api_ip4_address_t next_hop;
};
```

## BGP Message Format

### OPEN Message Capabilities

The OPEN message now advertises two multiprotocol capabilities:

1. **IPv4 Unicast**
   - AFI: 1 (IPv4)
   - SAFI: 1 (Unicast)

2. **L2VPN EVPN**
   - AFI: 25 (L2VPN)
   - SAFI: 70 (EVPN)

### UPDATE Message for EVPN

EVPN routes are announced using the MP_REACH_NLRI path attribute:

```
Path Attributes:
  - ORIGIN (IGP)
  - AS_PATH
  - EXTENDED_COMMUNITIES
    * Route Target (AS:VNI)
    * Encapsulation (VXLAN)
  - MP_REACH_NLRI
    * AFI: 25 (L2VPN)
    * SAFI: 70 (EVPN)
    * Next Hop: VTEP IP address
    * NLRI: Route-specific data (Type 2 or Type 3)
```

## Implementation Files Modified

1. **bgp.h**: Added EVPN enums, route structures, and function declarations
2. **bgp_packet.c**:
   - Updated OPEN to advertise L2VPN EVPN capability
   - Added `bgp_send_evpn_update_announce()` function
3. **bgp.c**: Added CLI commands for EVPN route announcements
4. **bgp_api.c**: Added API handlers for EVPN announcements
5. **bgp.api**: Added EVPN API message definitions
6. **README.md**: Updated with EVPN documentation

## Multi-Peer Support

The BGP plugin fully supports multiple simultaneous peers:

- **Session Pools**: Each worker thread maintains a session pool
- **Peer Configuration**: Vector of `bgp_peer_config_t` structures
- **Concurrent Connections**: Multiple TCP connections on port 179
- **Route Distribution**: All EVPN routes are announced to all established peers

When an EVPN route is announced (via CLI or API):
1. Route is added to the global EVPN route pool
2. Plugin iterates through all worker threads
3. For each worker, iterates through all sessions
4. Sends UPDATE message to each peer in ESTABLISHED state

## VXLAN Integration

The EVPN implementation is designed for VXLAN overlay networks:

- **VNI Mapping**: VNI is included in Route Distinguisher and Extended Communities
- **MPLS Labels**: Used for VNI signaling (default label: 100)
- **Next-Hop**: Points to VTEP IP addresses
- **Encapsulation Type**: Extended Community indicates VXLAN (tunnel type 8)

## Limitations and Future Enhancements

### Current Limitations
- ESI is hardcoded to all zeros (single-homed only)
- Route withdrawal not yet implemented
- Only IPv4 next-hops supported
- Route Type 1, 4, and 5 not implemented

### Future Enhancements
- Multi-homing support with ESI
- IPv6 next-hop support
- Type 1 (Ethernet Auto-Discovery) routes
- Type 5 (IP Prefix) routes for symmetric IRB
- Route withdrawal via CLI/API
- Integration with VPP's bridge domains
- Automatic MAC learning and route generation

## Testing

### Basic EVPN Test Scenario

1. **Configure two VPP instances as BGP EVPN peers**

Instance 1:
```
vpp1# bgp local-as 65001
vpp1# bgp router-id 10.0.0.1
vpp1# bgp peer add remote 10.0.0.2 remote-as 65002
```

Instance 2:
```
vpp2# bgp local-as 65002
vpp2# bgp router-id 10.0.0.2
vpp2# bgp peer add remote 10.0.0.1 remote-as 65001
```

2. **Announce EVPN routes**

On Instance 1:
```
vpp1# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 next-hop 10.0.0.1
vpp1# bgp evpn announce imet vni 5000 originating-ip 10.0.0.1 next-hop 10.0.0.1
```

On Instance 2:
```
vpp2# bgp evpn announce mac-ip mac aa:bb:cc:dd:ee:ff ip 192.168.100.20 vni 5000 next-hop 10.0.0.2
vpp2# bgp evpn announce imet vni 5000 originating-ip 10.0.0.2 next-hop 10.0.0.2
```

3. **Verify with packet capture**
```bash
tcpdump -i any -n 'tcp port 179' -w bgp_evpn.pcap
```

## References

- RFC 4271: A Border Gateway Protocol 4 (BGP-4)
- RFC 4760: Multiprotocol Extensions for BGP-4 (MP-BGP)
- RFC 7432: BGP MPLS-Based Ethernet VPN (EVPN)
- RFC 7606: Revised Error Handling for BGP UPDATE Messages
- RFC 8365: A Network Virtualization Overlay Solution Using Ethernet VPN (EVPN)
