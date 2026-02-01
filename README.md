# VPP BGP Plugin

A session-based Border Gateway Protocol (BGP-4) implementation for VPP.

## Overview

This plugin implements BGP as a VPP session-based protocol, supporting IPv4 unicast and L2VPN EVPN route announcements. The implementation follows RFC 4271 (BGP-4), RFC 4760 (MP-BGP), and RFC 7432 (BGP MPLS-Based Ethernet VPN) using VPP's session layer for TCP connection management.

### Architecture

**Single-Threaded Design**: BGP runs exclusively on the main thread (thread 0) as an asynchronous background application. This design:
- Simplifies state management and eliminates the need for cross-thread synchronization
- Ensures all BGP sessions, timers, and packet processing occur on a single thread
- Leverages VPP's message queue infrastructure for asynchronous I/O operations
- Allows the main dataplane to continue processing packets on worker threads without interference

All session callbacks, connection handling, and FSM state transitions execute on thread 0, making the implementation straightforward and avoiding multi-threading complexity.

## Features

- **BGP-4 Protocol Support**: Full BGP Finite State Machine (FSM) implementation with RFC 4271 collision detection
- **Connection Modes**: Support for both active and passive peer connection modes
- **Session-Based Architecture**: Leverages VPP's session layer for TCP connections
- **Peer Management**: Enable/disable BGP peers dynamically without removing configuration
- **IPv4 Unicast**: Support for announcing IPv4 prefixes with unicast SAFI
- **Route Redistribution**: Redistribute connected routes into BGP automatically
- **Soft Reconfiguration**: Store adj-RIB-in for inbound soft-reconfig support
- **L2VPN EVPN**: Full EVPN support (AFI 25, SAFI 70) for Layer 2 VPN services
  - **Type 2 Routes**: MAC/IP Advertisement routes with optional IP addresses
  - **Type 3 Routes**: Inclusive Multicast Ethernet Tag (IMET) routes with interface-based originator
  - **VXLAN Integration**: Encapsulation support with VNI mapping
  - **Route-Maps**: Apply route targets and policies to EVPN routes
  - **VNI to Bridge Domain Mapping**: Automated EVPN Type 3 announcement per bridge domain
- **Multi-Protocol BGP**: MP_REACH_NLRI support for non-IPv4 address families
- **Loopback Announcements**: Configure and announce loopback addresses
- **Multi-Peer Support**: Connect to multiple BGP peers simultaneously
- **Extended Communities**: Route Target and Encapsulation extended communities
- **Configurable Timers**: Hold time and keepalive interval configuration

## Building

Build the plugin as part of VPP:

```bash
cd /workspaces/vpp
make build-release
```

Or for debug build:
```bash
make build
```

## Configuration

### Basic Setup

1. **Set Local AS Number**
```
vpp# bgp local-as 65001
```

2. **Set Router ID**
```
vpp# bgp router-id 10.0.0.1
```

3. **Add BGP Peer**
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002
```

By default, peers are configured in **active mode** where VPP initiates the connection. To configure a peer in **passive mode** (wait for peer to connect):
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode passive
```

4. **Connect to Peer** (if not auto-connecting)
```
vpp# bgp peer connect 10.0.0.2
```

5. **Enable/Disable Peers**
```
vpp# bgp peer enable 10.0.0.2
vpp# bgp peer disable 10.0.0.2
```

6. **Announce a Prefix (Loopback)**
```
vpp# bgp announce 192.168.1.0/24 next-hop 10.0.0.1
```

### Route Redistribution

#### Redistribute Connected Routes

Enable automatic redistribution of connected routes into BGP. Connected routes include all IP addresses configured on local interfaces (except down interfaces) plus all loopback interfaces:

```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 redistribute connected
```

**How It Works**:
1. When the peer reaches ESTABLISHED state, BGP scans all interfaces for IPv4 addresses
2. Loopback interfaces are always included, regardless of admin state
3. Regular interfaces must be admin-up to be redistributed
4. Each connected prefix is announced to the peer via BGP UPDATE messages
5. Redistributed routes are persisted in the internal prefix pool and announced to all peers
6. The next time a new peer connects, it will receive all previously redistributed routes

**Example**:
```
vpp# configure
vpp(config)# interface GigabitEthernet0/0/0
vpp(config-if)# ip address 10.0.1.1/24
vpp(config-if)# exit
vpp(config)# interface loop0
vpp(config-if)# ip address 172.16.0.1/32
vpp(config-if)# exit
vpp(config)# bgp local-as 65001 router-id 172.16.0.1
vpp(config)# bgp peer add remote 10.0.0.2 remote-as 65002 redistribute connected
vpp(config)# bgp enable
```

When this peer becomes established, BGP will announce:
- `10.0.1.1/24` (from GigabitEthernet0/0/0)
- `172.16.0.1/32` (from loop0)

To verify the announcements, use:
```
vpp# show bgp routes advertised to 10.0.0.2 ipv4-unicast
```

### Soft Reconfiguration

#### Enable Inbound Soft-Reconfig

Store received routes in adj-RIB-in for policy changes without session reset:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 soft-reconfiguration inbound
```

Clear and re-apply inbound policy:
```
vpp# clear bgp peer 10.0.0.2 soft inbound
```

### EVPN Configuration

**Note**: The BGP plugin has two separate route-map implementations:
1. **BGP Policy Route-Maps** (`bgp route-map name <name> ...`) - General BGP policy framework with match/set rules
2. **EVPN Route-Maps** - Simplified EVPN-specific route-maps for applying route targets to EVPN routes

This section covers EVPN-specific route-maps. For general BGP policy, see BGP_POLICY.md.

#### Configure EVPN Route-Maps

EVPN route-maps are configured via VNI/BD mapping and used automatically when announcing EVPN Type 3 routes. They're not configured directly but referenced in the VNI/BD mapping:

```
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map EVPN_RT originator loop0
```

The route-map name is stored in the VNI/BD mapping structure, and route targets are applied from the mapping's route-map when announcing routes.

#### Map VNI to Bridge Domain

Configure automatic EVPN Type 3 announcement for bridge domains:
```
vpp# bgp l2vpn evpn vni 5000 bd 100 originator loop0
```

Announce EVPN Type 3 for all configured bridge domains:
```
vpp# bgp l2vpn evpn announce bd 100
```

#### Announce EVPN MAC/IP Advertisement (Type 2)

Announce a MAC address with IP:
```
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 next-hop 10.0.0.1
```

Announce MAC-only (no IP):
```
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 vni 5000 next-hop 10.0.0.1
```

With Ethernet Tag and custom MPLS label:
```
vpp# bgp evpn announce mac-ip mac 00:11:22:33:44:55 ip 192.168.100.10 vni 5000 tag 100 label 1000 next-hop 10.0.0.1
```

#### Announce EVPN IMET Route (Type 3)

Basic IMET announcement for BUM traffic:
```
vpp# bgp evpn announce imet vni 5000 originating-ip 10.0.0.1 next-hop 10.0.0.1
```

With Ethernet Tag:
```
vpp# bgp evpn announce imet vni 5000 tag 100 originating-ip 10.0.0.1 next-hop 10.0.0.1
```

### Advanced Configuration

#### Connection Modes

BGP supports two connection modes:

**Active Mode** (default): VPP actively initiates TCP connections to the remote peer. If the connection fails, it will automatically retry based on the connect retry timer (default: 120 seconds).

```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode active
```

**Passive Mode**: VPP waits for the remote peer to initiate the TCP connection. This is useful when:
- The peer is behind NAT or a firewall
- You want to enforce that only the remote peer can initiate connections
- You're configuring route reflector clients that should connect to the route reflector

```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode passive
```

The connection mode is displayed in the peer status:
```
vpp# show bgp peers
BGP Peers:
Remote Address       Remote AS  Local AS   Mode         State
10.0.0.2            65002      65001      Active       Configured
10.0.0.3            65003      65001      Passive      Configured
```

#### Specify Local Address
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 local 10.0.0.1
```

#### Use Specific Interface
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 interface GigabitEthernet0/0/0
```

### Monitoring

#### View BGP Peers

View BGP peers with session state:
```
vpp# show bgp peers
```

Output includes:
- Remote Address
- Remote AS
- Local AS
- Mode (Active/Passive)
- State (Idle, Connect, Active, OpenSent, OpenConfirm, Established)
- Enabled status

Example output:
```
BGP Peers:
Remote Address       Remote AS  Local AS   Mode         State          Enabled
10.0.0.2            65002      65001      Active       Established    Yes
10.0.0.3            65003      65001      Passive      Idle           No
```

#### View Advertised Routes

Show routes being advertised to a specific peer:
```
vpp# show bgp routes advertised to 10.0.0.2
```

Show routes for a specific address family (default: both):
```
vpp# show bgp routes advertised to 10.0.0.2 ipv4-unicast
vpp# show bgp routes advertised to 10.0.0.2 l2vpn-evpn
```

**IPv4 Unicast Output**:
```
=== Routes Advertised to 10.0.0.2 ===

IPv4 Unicast:
  Prefix               Next Hop        LocalPref  Origin
  ------               --------        ---------  ------
  10.1.0.0/24          10.1.0.1        100        IGP
  10.2.0.0/24          10.2.0.1        100        IGP
  Total: 2 routes
```

**EVPN Output**:
```
L2VPN EVPN:
  Type  Route Details                                      Next Hop
  ----  ---------------------                              --------
  2     MAC 02:42:0a:01:00:01 IP 10.1.0.1 VNI 5000       10.0.0.1
  3     IMET Orig 10.0.0.1 VNI 5000                       10.0.0.1
  Total: 2 routes
```

#### View Received Routes

Show routes received from a specific peer (requires soft-reconfiguration):
```
vpp# show bgp routes received from 10.0.0.2
```

Show routes for a specific address family (default: both):
```
vpp# show bgp routes received from 10.0.0.2 ipv4-unicast
vpp# show bgp routes received from 10.0.0.2 l2vpn-evpn
```

**Prerequisites**: Soft-reconfiguration inbound must be enabled on the peer:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 soft-reconfiguration inbound
```

**Output Example**:
```
=== Routes Received from 10.0.0.2 ===

IPv4 Unicast:
  Prefix               Next Hop        LocalPref  Origin
  ------               --------        ---------  ------
  192.168.1.0/24       10.0.0.2        100        IGP
  192.168.2.0/24       10.0.0.2        100        IGP
  Total: 2 routes
```

**Note**: EVPN received route tracking is not yet implemented in this version.

#### Clear BGP Sessions

**Clear a Specific Session**

Close and reset a session to a specific peer (returns to Idle state):
```
vpp# clear bgp session 10.0.0.2
```

Output:
```
Clearing BGP session to 10.0.0.2
```

After clearing, the peer will transition to the Idle state. If connection mode is active, BGP will automatically attempt to reconnect based on the connect retry timer.

**Clear All Sessions**

Close all active BGP sessions simultaneously:
```
vpp# clear bgp sessions all
```

Output:
```
Clearing session to 10.0.0.2 (state: Established)
Clearing session to 10.0.0.3 (state: OpenConfirm)
Cleared 2 BGP session(s)
```

All sessions return to Idle state. BGP will reconnect to active-mode peers according to their timers.

**Use Cases**:
- **Troubleshooting**: Force reconnection to verify session establishment
- **Graceful reload**: Clear sessions before applying configuration changes
- **Testing**: Reset specific peer sessions without affecting others
- **Maintenance**: Disconnect from a peer that's sending corrupted data

## API Usage

The plugin provides a binary API for programmatic control. Enable via API:

```
vat# bgp_enable
```

## Architecture

### Core Components

- **bgp.c**: Plugin initialization, CLI commands (IPv4 and EVPN)
- **bgp_session.c**: Session management and FSM
- **bgp_packet.c**: BGP message processing (OPEN, UPDATE, KEEPALIVE, NOTIFICATION, MP-BGP)
- **bgp_api.c**: Binary API handlers
- **bgp.h**: Data structures for IPv4 unicast and EVPN routes

### BGP State Machine

1. **Idle**: Initial state
2. **Connect**: TCP connection initiating
3. **Active**: Connection retry
4. **OpenSent**: OPEN message sent (includes IPv4-unicast and L2VPN-EVPN capabilities)
5. **OpenConfirm**: OPEN received and validated
6. **Established**: Session active, exchanging routes

## Message Types

- **OPEN**: Session establishment with multiprotocol capabilities (IPv4-unicast, L2VPN-EVPN)
- **UPDATE**: Route announcements/withdrawals with path attributes
  - **Traditional NLRI**: IPv4 unicast routes
  - **MP_REACH_NLRI**: EVPN routes (Type 2 MAC/IP, Type 3 IMET)
  - **Path Attributes**: ORIGIN, AS_PATH, NEXT_HOP, Extended Communities
- **KEEPALIVE**: Session maintenance (Hold Time / 3)
- **NOTIFICATION**: Error reporting and session termination

## EVPN Implementation Details

### Route Types Supported

- **Type 2 (MAC/IP Advertisement)**: Announces MAC addresses with optional IP bindings
  - Includes Route Distinguisher, ESI, Ethernet Tag ID, MAC address, IP address (optional), MPLS label
  - Uses Extended Communities for Route Target and VXLAN encapsulation indication

- **Type 3 (Inclusive Multicast)**: Announces VTEP participation for BUM traffic
  - Includes Route Distinguisher, Ethernet Tag ID, Originating Router's IP
  - Enables flood list construction for multicast/broadcast

### Extended Communities

- **Route Target**: Associates routes with VRFs/VNIs (Type 0x00, Sub-type 0x02)
- **Encapsulation**: Indicates VXLAN encapsulation (Type 0x03, Sub-type 0x0c, Tunnel Type 8)

### VXLAN Integration

- VNI (VXLAN Network Identifier) is used in Route Distinguisher and Extended Communities
- MPLS labels are assigned for MAC/IP routes (default: 100)
- Next-hop IP addresses point to VTEP endpoints
