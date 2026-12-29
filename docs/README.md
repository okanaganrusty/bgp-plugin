# VPP BGP EVPN Plugin

A session-based Border Gateway Protocol (BGP-4) implementation for VPP.

## Overview

This plugin implements BGP as a VPP session-layer application, for IPv4
unicast and L2VPN EVPN. It follows RFC 4271 (BGP-4), RFC 4760 (MP-BGP),
RFC 7432 (EVPN, also over MPLS) and RFC 8365 (EVPN over VXLAN).

The EVPN routes it receives drive the dataplane directly: VXLAN or MPLS tunnels,
bridge-domain flood lists, static L2 FIB entries, and Type 5 IP routes. That
replaces an external agent programming these. The routes are stored per peer
and per path, so the dataplane follows the routes and the config rather than
individual UPDATE messages.

**To set it up, start with the [Configuration guide](#configuration-guide)**:
a base configuration, then examples of route targets and policies.

### Design

- **Threads.**
  - All BGP state (sessions, state machine, timers, RIBs, peer config) lives
    on the main thread.
  - VPP places each TCP connection on the worker that receives its packets
    (RSS / rx-placement). The transport callbacks there only forward events
    to the main thread. The main thread reads and writes the session fifos
    directly and never touches a worker's session pools.
  - Dataplane changes (FIB, L2 FIB, tunnels) are made under the worker
    barrier.
  - See [Threading and synchronization](#threading-and-synchronization),
    including how to put BGP's TCP connections on a chosen thread.
- **EVPN Adj-RIB-In.** Every received EVPN route is stored, keyed per RFC.
  Changes mark the affected keys (VNI+MAC, VNI+VTEP, VNI+prefix, ESI) dirty.
  The `bgp-evpn-l2` node recomputes each dirty key and applies only the
  difference.
- **Memory guard rails.** Limits on routes per bridge domain, total routes,
  tunnels, per-peer routes, and a free-memory floor, so that a peer or a
  route storm cannot exhaust the heap. Every drop is counted, exported as a
  metric and logged as an event.

## Features

**Sessions**
- State machine:
  - a timer in every waiting state (Connect, OpenSent, OpenConfirm,
    Established);
  - idle-hold reconnect backoff (30 s, doubling to 3600 s);
  - FSM errors (RFC 6608);
  - one session per peer; of two connections that open at once, one is kept
    (connection collision, RFC 4271 6.8).
- Active and passive peers, over IPv4 or IPv6.
- `clear bgp session` (Cease/Admin-Reset, reconnect after 5 s), enable,
  disable and delete.
- Capability negotiation:
  - multiprotocol (IPv4 unicast, IPv6 unicast, L2VPN EVPN);
  - Route Refresh and Enhanced Route Refresh (RFC 7313);
  - ADD-PATH for EVPN and IPv4 unicast (RFC 7911);
  - 4-octet AS numbers (RFC 6793), with AS4_PATH / AS4_AGGREGATOR for
    2-octet peers;
  - Graceful Restart, helper mode (RFC 4724), and Long-Lived Graceful
    Restart, helper (RFC 9494);
  - Extended Next Hop (RFC 8950) and Extended Messages (RFC 8654).
- BFD for fast failure detection (RFC 5882), per peer.
- GTSM (RFC 5082), per peer.
- TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925), per peer, on a VPP that has them
  ([TCP authentication](#tcp-authentication)).
- Shutdown communication (RFC 9003) on disable and clear.
- Error handling per RFC 7606 (treat-as-withdraw, attribute discard).
- End-of-RIB after the initial table; UPDATEs of the initial table carry
  every prefix that shares its attributes; MRAI per peer.
- Configuration from `startup.conf` (`bgp { … }`) or the CLI.

**IPv4 unicast**
- Prefix announcement; redistribution of connected and static routes.
- Soft reconfiguration inbound (stored Adj-RIB-In) or route refresh.
- Best path per RFC 4271, with fallback; ECMP (`maximum-paths`).
- Next-hop tracking: a path whose next hop has no route is not used.
- COMMUNITIES, EXTENDED_COMMUNITIES, LARGE_COMMUNITY, AGGREGATOR and unknown
  optional transitive attributes passed on; NO_EXPORT and NO_ADVERTISE honoured.
- Inbound and outbound filters per peer: prefix-lists, community-lists, and
  route-policies (match prefix-list, community-list, AS-path regex, RPKI
  state; set LOCAL_PREF, MED, AS-path prepend, communities, next hop).
- Fail closed: an eBGP peer without a filter exchanges no IPv4 routes
  (RFC 8212), and a filter that names an undefined list denies every route.
- Next hop per peer (`next-hop-self`) or per route (route-policy `set
  next-hop`).
- Route reflection (RFC 4456) and confederations (RFC 5065);
  remove-private-AS; per-peer local-as with dual-as and prepend-inbound.
- Aggregation with ATOMIC_AGGREGATE / AGGREGATOR, optionally summary-only.
- Route flap damping (RFC 2439).
- RPKI origin validation (RFC 6811) from RPKI-RTR caches (RFC 8210) and
  static ROAs.
- IPv4 routes with an IPv6 next hop (RFC 8950).

**IPv6 unicast**
- Announcement, best path and FIB install (one path per peer), next hop:
  global and link-local (RFC 2545).
- ECMP (`bgp ipv6-unicast maximum-paths`), route reflection (RFC 4456) and
  RPKI origin validation (RFC 6811), as for IPv4.
- The same filters as IPv4 unicast, set per address family, and fail closed
  like them (RFC 8212).

**L2VPN EVPN over VXLAN**
- Route types:
  - Type 2 MAC/IP, with MAC Mobility and sticky MACs;
  - Type 3 IMET, with the PMSI Tunnel attribute;
  - Type 1 Ethernet A-D and Type 4 Ethernet Segment (multihoming);
  - Type 5 IP prefix, symmetric IRB.
- Received routes program the dataplane:
  - VXLAN tunnels per (VNI, VTEP), joined to the VNI's bridge domain;
  - static L2 FIB entries;
  - the flood list;
  - Type 5 prefixes in the tenant VRF, with ECMP across VTEPs.
  - Type 2 host routes (label 2: the L3VNI) in the tenant VRF.
- Route selection per RFC 7432 section 15: sticky, then highest mobility
  sequence, then lowest VTEP. A withdraw never removes a MAC another route
  still provides.
- Migration from another agent: existing VXLAN tunnels are adopted, never
  deleted.
- Soft reconfiguration: changes to VNI maps, import policy (auto-RT) and the
  router-id are applied to the stored routes, with no session reset.
- ESI multihoming:
  - aliasing (per MAC) and mass withdraw for remote segments;
  - DF election (modulo, HRW, preference), a BUM filter with local bias, and MAC sync for
    local segments.
- Auto route targets (`AS:VNI`), route-maps, and the VXLAN encapsulation
  community.
- ARP/ND suppression per VNI: VPP answers ARP and Neighbor Solicitations for
  remote hosts from their Type 2 MAC/IP routes, instead of flooding them.

**L2VPN EVPN over MPLS**
- Chosen per VNI, next to VXLAN VNIs on the same sessions
  ([EVPN over MPLS](#evpn-over-mpls)): Type 2, Type 3 and Type 5 routes with
  labels, L2 forwarding, ingress replication, and routing between VRFs.

**Operations**
- `show bgp` has routes and paths learned per address family, and EVPN by
  route type.
- Counters for accepted, filtered and dropped routes, per peer and per VNI,
  in the CLI and the VPP stats segment.
- Rate-limited drop events in log class `bgp/limits`.
- `show bgp config`: the whole configuration as commands that can be run again.
- Show commands for the EVPN RIB, programmed dataplane state, ES / DF state,
  limits and startup configuration.
- BMP (RFC 7854) to monitoring stations.
- Search the RIBs by address family, prefix, address and peer, and EVPN routes
  by MAC, IP, prefix, VNI, route distinguisher and route target.
- Test suites: EVPN against GoBGP, all families against FRR, state machine, startup config, and a
  scale/churn smoke test with a scripted speaker.

## Building

The plugin targets VPP **26.10** (this repository's `v26.10*` branches) and
can be built on 27.02 (see the note under [VPP patches](#vpp-patches)). It is built into VPP like
any of VPP's own plugins: it goes in VPP's `src/plugins/bgp_evpn`, with the
patch set for the VPP release, `patches/<release>/`, applied to the VPP tree.

Into a VPP tree (it links the plugin, applies
the patch set for the tree's release and runs `make build`; see
[patches/README.md](../patches/README.md)):

```sh
scripts/build-in-vpp.sh ../vpp            # VPP v26.10 or v27.02
```

### VPP patches

This repository's [`patches/v26.10/`](../patches/v26.10/) and
[`patches/v27.02/`](../patches/v27.02/) hold the VPP patches this plugin
uses (see
[patches/README.md](../patches/README.md)). They are of three kinds: one gives the plugin the
VXLAN data plane, one lets bridge domains be deleted while BGP uses them, and
the others fix VPP bugs or export functions that only 27.02 hides. This is
what each one is for, and what you lose without it.

**On 26.10**

| Patch | What it is for | Without it |
|---|---|---|
| `vxlan_export_tunnel_api.patch` | Exports the vxlan plugin's tunnel API (`vnet_vxlan_add_del_tunnel`, `vxlan_main`). Plugins are built with hidden symbol visibility, so the plugin can't call it otherwise. | **No VXLAN data plane.** The plugin builds and loads, logs "EVPN dataplane disabled", and is a BGP speaker only for VXLAN VNIs: received EVPN routes are stored and shown, but no VXLAN tunnel, remote MAC (L2 FIB) or Type 5 prefix is programmed, so there is no layer 2 forwarding between sites ([speaker-only mode](#plugin-dependencies-and-speaker-only-mode)). EVPN over MPLS and IPv4/IPv6 unicast still work. |
| `bd_change_callback.patch` | Adds `bd_register_change_callback`: VPP tells the plugin when a bridge domain is created, or is about to be deleted. | New bridge domains are found by polling, within a second. **A bridge domain with EVPN tunnels can't be deleted**: VPP refuses to delete one that has members, and BGP's tunnels are members. Remove its VNI first (`bgp l2vpn evpn vni <vni> bd <bd> del`). See [Bridge domains that come and go](#bridge-domains-that-come-and-go). |
| `l2fib_age_minute_boundary.patch` | VPP bug fix: the MAC ager ages out MACs that are carrying traffic when its scan crosses a minute boundary. | Busy local MACs are deleted and re-learned about once a minute. BGP sees each one go and come back, so it **withdraws and announces them again to every peer**, and remote sites flood their traffic in between. Steady churn across the fabric on a busy node. |
| `adj_l2_rewrite_headroom.patch` | VPP bug fix: the L2 rewrite and midchain nodes write past the buffer headroom when a packet loops through tunnel encapsulation. With it, such a packet is dropped. | A forwarding loop through tunnels (for example a misconfiguration) **can crash VPP**: an assertion in a debug build, a fault later in a release build. More likely with many VXLAN and MPLS tunnels. |
| `adj_delegate_walk_reentry.patch` | VPP bug fix: a change of a BFD session could walk the FIB without end. | With EVPN over MPLS and BFD to the same neighbor, **VPP's main thread hangs** when the BFD session goes down or is deleted. |
| `bfd_admin_down_forwarding.patch` | VPP fix: BFD that is turned off (AdminDown, here or at the peer) no longer blocks the neighbor (RFC 5882 3.2). | `bgp peer bfd <ip> off` stops traffic to the peer for about 3 s. |
| `fib_node_list_walk_removal.patch` | VPP bug fix: a walk of a FIB list used a freed element when the change it reported removed the next one. | **A BGP peer can crash VPP** (debug builds abort; release builds go on with a wrong element) with two routes whose next hops are inside each other's prefixes, and the withdrawal of one. |
| `tcp_deleted_interface.patch` | VPP bug fix: a TCP connection kept the index of the interface it was accepted on, also after that was deleted. | Deleting a loopback that BGP sessions use can **crash VPP** (debug builds abort), or count drops on another interface. |
| `l2fib_learn_count_warning.patch` | Removes a VPP warning that is logged on almost every learned MAC when MAC events are on (the counts it warns about are corrected by the next scan). | Log noise only. |
| `l2fib_export_entry_api.patch` | Exports the L2 FIB entry API (`l2fib_main`, `l2fib_add_entry`, `l2fib_del_entry`). | Nothing on 26.10, where libvnet exports every symbol. |

**Minimum on 26.10:** `vxlan_export_tunnel_api.patch` for VXLAN EVPN. Keep
`l2fib_age_minute_boundary.patch` and `adj_l2_rewrite_headroom.patch` too:
they prevent fabric-wide churn and a VPP crash. With none of the patches the
plugin still builds and runs, with EVPN over MPLS and IPv4/IPv6 unicast only.

**On 27.02** the set has the patches above, and the ones below. From "vnet: use
hidden visibility with explicit exports" (9c6b61f4b) libvnet exports only
`__clib_export` symbols, so the export patches become required:

| Patch | What it is for | Without it |
|---|---|---|
| `bd_export_ip_mac_api.patch` | Exports the bridge domain ARP/ND table API (`bd_add_del_ip_mac`, `bd_set_flags`). The plugin looks both up at run time. | The plugin builds, but **`arp-suppress` is refused**: no [ARP/ND suppression](#arpnd-suppression). |
| `l2fib_export_entry_api.patch` | Exports the L2 FIB entry API. | **The build stops** at VPP's `check-vnet-exports` step. |
| `mpls_tunnel_export_api.patch` | Exports the L2 MPLS tunnel API (`vnet_mpls_tunnel_create`, `_path_add`, `_get_index`, `_del`, `mpls_tunnel_get`, `fib_path_ext_list_flush`, `bd_add_member`, `bd_remove_member`). | **The build stops**, as above. |
| `fib_export_query_api.patch` | Exports the FIB queries (`fib_entry_get_best_source`, `fib_entry_encode`, `fib_entry_is_resolved`, `fib_entry_get_path_list`, `fib_path_is_resolved`, `fib_path_get_preference`, `fib_table_get_less_specific`). | **The build stops**, as above. |
| `bfd_export_session_api.patch` | Exports the BFD session API (`bfd_udp_add_session`, `bfd_udp_del_session`, `bfd_main`), which is in the bfd plugin on 27.02. | The plugin builds, but **`bgp peer bfd` is refused**: no BFD for BGP sessions. |
| `bfd_export_session_change_api.patch` | Exports `bfd_udp_mod_session` and `bfd_udp_session_set_flags` too. | BFD works, but **new timers and `bfd off` close the BGP session** at the peer. |

`./run_tests.sh` applies the same patch set before it builds, so the
tests run what the image build compiles.

**TCP-MD5 and TCP-AO** come with the VPP release, not from a patch: they need
a VPP with TCP authentication (`tcp_ao.h`), which came to VPP master in December 2026 (865f16555). 26.10 doesn't have it: there
`bgp peer password` and `tcp-ao` are refused. Tested with VPP 180102a52 and the
`v27.02` patch set without `l2fib_learn_count_warning.patch`, which doesn't
apply to that commit. TCP-MD5 also needs VPP's OpenSSL crypto engine, so build
with `libssl-dev` installed.

**VPP's own `bgp` plugin.** VPP master has had a plugin named `bgp` since
6757edf9f (December 2026); it has no EVPN and no binary API. This plugin was
named `bgp` too and is now `bgp_evpn`, so both can be built into one VPP. They
share the `show bgp` commands, the `bgp-process` node and port 179, so only one
can run. **On a VPP that has its own, disable one of them in startup.conf**:

```
plugins { plugin bgp_plugin.so { disable } }         # run this plugin
plugins { plugin bgp_evpn_plugin.so { disable } }    # run VPP's own
```

With both enabled VPP stops at startup with "more than one node named
`bgp-process'". This plugin can't turn the other off by itself: VPP's plugin
`.overrides` loads the other one and unloads it again, and VPP (864b2c163)
then crashes on the configuration keys it left registered.

The rename changed the folder, `bgp_evpn_plugin.so` and
`bgp_evpn.api(.json)`. The CLI, `bgp { }` in startup.conf, the API's messages
and the `/bgp/` statistics are the same. Change `plugin bgp_plugin.so` in a
`plugins { }` section, and the path of the `.api.json`.

**Byte order across VPP releases.** Every request in `bgp_evpn.api` is
`autoendian`: handlers get it in host order and convert what they send. This
works on 26.10, where byte order is opt-in per message, and on 27.02, where
every message is converted. `bgp_api.c` supplies `vl_api_send_msg_end ()` on
26.10, which lacks it.

### Build by hand

In a VPP tree with the patch set applied:

```bash
cp -r plugins/bgp_evpn <vpp>/src/plugins/bgp_evpn
make -C <vpp> build-release      # or: make build (debug)
```

## Plugin dependencies and speaker-only mode

**Load order.** The plugin registers with `load_after = "vxlan_plugin.so"`,
so VPP loads and initializes it after the vxlan plugin. MPLS is part of
libvnet in this VPP tree, not a plugin, so it's always loaded first and
there is nothing to order against: VNIs with [EVPN over MPLS](#evpn-over-mpls)
work without `vxlan_plugin.so`.

**Without vxlan.** If `vxlan_plugin.so` isn't installed, or is disabled
(`plugins { plugin vxlan_plugin.so { disable } }`), VPP logs the missing
load constraint and still loads the BGP plugin. The plugin finds no VXLAN
tunnel API at init and runs as a **BGP speaker only** for VXLAN VNIs:

| Still works | Turned off |
|---|---|
| Sessions, both address families (IPv4 unicast, L2VPN EVPN) | VXLAN tunnels |
| Receiving, storing, importing EVPN routes (`show bgp l2vpn evpn rib`) | Remote MACs in the L2FIB |
| Originating EVPN routes (MAC/IP, IMET, ES, Type 5) and IPv4 routes | Type 5 FIB entries, router-MAC neighbors |
| IPv4 RIB and FIB | Flood lists |

The mode is reported by:
- `show bgp`: "EVPN dataplane: VXLAN disabled, BGP speaker only";
- `show bgp peer <ip>`: "L2VPN EVPN: … (control plane only)";
- the API: `bgp_get_features` (`evpn_dataplane`, `vxlan_loaded`);
- a notice at startup.

A VNI map configured in this mode is accepted, with a note that its routes
are stored but not programmed.

## Configuration guide

A leaf with EVPN over VXLAN and two eBGP peers, built up step by step: the
[base](#1-base-configuration), then its [route targets](#2-evpn-route-targets)
and its [policies](#3-policies-for-ipv4-and-ipv6-routes). Type the commands in
`vppctl`, or put them in a file that `unix { startup-config <file> }` runs. The
[same configuration in startup.conf](#4-the-same-in-startupconf) is at the end.
`test_bgp_readme.py` runs every example here.

Two kinds of policy, for different routes:

| Routes | Decided by | Commands |
|---|---|---|
| L2VPN EVPN | route targets, per VNI | `bgp l2vpn evpn auto-rt`, `bgp l2vpn evpn route-map` |
| IPv4 unicast, per routing table | route targets, per table | `bgp route-map`, `bgp ipv4-unicast table` |
| IPv4 and IPv6 unicast, per peer | prefix-lists, community-lists, route-policies | `bgp peer filter` |

A **route-map** here holds route targets only. Matching and changing routes is
done by a **route-policy**. Route-policies don't apply to EVPN routes.

### 1. Base configuration

The loopback is the router ID and the VXLAN tunnel source. The other leaves
must be able to reach it, so it is announced too.

```
create loopback interface
set interface state loop0 up
set interface ip address loop0 10.0.0.1/32
set interface state GigabitEthernet0/8/0 up
set interface ip address GigabitEthernet0/8/0 10.1.0.1/24
set interface ip address GigabitEthernet0/8/0 2001:db8:1::1/64
create bridge-domain 100 learn 1 forward 1 uu-flood 1 flood 1

bgp local-as 65001
bgp router-id 10.0.0.1
bgp l2vpn evpn vni 5000 bd 100 originator loop0
bgp l2vpn evpn announce bd 100
bgp announce 10.0.0.1/32 next-hop 10.1.0.1
```

Then the peers, each with its filters, and last `bgp enable`. An eBGP peer
without a filter exchanges no IPv4 or IPv6 routes (RFC 8212); EVPN routes don't
need one. This list lets everything through; step 3 replaces it.

```
bgp prefix-list ALL seq 10 permit 0.0.0.0/0 le 32
bgp peer add remote 10.1.0.2 remote-as 65002
bgp peer filter 10.1.0.2 in prefix-list ALL
bgp peer filter 10.1.0.2 out prefix-list ALL
bgp peer add remote 10.1.0.3 remote-as 65003
bgp peer filter 10.1.0.3 in prefix-list ALL
bgp peer filter 10.1.0.3 out prefix-list ALL
bgp enable
bgp peer connect 10.1.0.2
bgp peer connect 10.1.0.3
```

Check it:

```
show bgp
show bgp peers
show bgp l2vpn evpn dataplane
```

### 2. EVPN route targets

An EVPN route is imported if one of its route targets is in the import set of
its VNI. With VXLAN the route target decides only *whether* a route is
imported; *where* it goes is the VNI in the route, so both sides must use the
same VNI. (With MPLS the route target also selects the VNI.)

| You want | Use |
|---|---|
| All leaves in one AS (iBGP) | [the default](#default-the-local-as) |
| A different AS on each leaf (eBGP) | [`import any-as`](#ebgp-fabric-any-as) |
| One AS in the route targets of the whole fabric | [`auto-rt ... as`](#one-common-as) |
| Route targets given by somebody else | [a route-map](#your-own-route-targets) |
| Leaves that reach the hub but not each other | [two route-maps](#hub-and-spoke) |

`show bgp l2vpn evpn auto-rt` shows what each VNI imports and sends. Its rows
are shown below each example. Changes apply at once, also to routes already
received.

#### Default: the local AS

Nothing to configure. Each VNI imports and sends `<local-as>:<VNI>`. To go back
to it:

```
bgp l2vpn evpn auto-rt enable import
bgp l2vpn evpn auto-rt disable export
```

```text
VNI        BD       Imported   Exported   Import RTs           Export RTs
5000       100      4          1          65001:5000           65001:5000
```

#### eBGP fabric: any AS

Each leaf sends its own AS, and imports the VNI from any AS:

```
bgp l2vpn evpn auto-rt enable import any-as
```

```text
5000       100      4          1          *:5000               65001:5000
```

#### One common AS

The same on every leaf, whatever its own AS. Give `as` each time: an `auto-rt
enable` without it returns to the local AS.

```
bgp l2vpn evpn auto-rt enable import export as 65000
```

```text
5000       100      4          1          65000:5000           65000:5000
```

#### Your own route targets

A route-map replaces the automatic route targets if those are off in both
directions, and adds to them if they are on. `auto-rt` is for all VNIs, so with
it off every VNI needs a route-map to import anything.

```
bgp l2vpn evpn auto-rt disable import export
bgp l2vpn evpn route-map TENANT-A route-target 65000:100 both
bgp l2vpn evpn vni 5000 bd 100 route-map TENANT-A originator loop0
```

```text
5000       100      4          1          65000:100            65000:100
```

Import from a second site too, which uses other route targets:

```
bgp l2vpn evpn route-map TENANT-A route-target 65099:5000 import
```

```text
5000       100      4          1          65000:100 65099:5000 65000:100
```

A route target is `<AS>:<n>`, `<4-byte AS>:<0-65535>` or `<IPv4>:<0-65535>`;
`*:<n>` is any AS, for import only. Remove one by repeating it with `del`:

```
bgp l2vpn evpn route-map TENANT-A route-target 65099:5000 import del
```

#### Hub and spoke

In one VNI, spokes reach the hub and not each other: the hub sends `65000:1`,
the spokes send `65000:2`, and each side imports only the other's. On a spoke:

```
bgp l2vpn evpn auto-rt disable import export
bgp l2vpn evpn route-map SPOKE route-target 65000:1 import
bgp l2vpn evpn route-map SPOKE route-target 65000:2 export
bgp l2vpn evpn vni 5000 bd 100 route-map SPOKE originator loop0
```

```text
5000       100      4          1          65000:1              65000:2
```

On the hub, the same with the two route targets exchanged. To go back to the
automatic route targets:

```
bgp l2vpn evpn vni 5000 bd 100 route-map none
bgp l2vpn evpn auto-rt enable import any-as
```

#### A routing table per tenant (IPv4 unicast)

Route targets also select the routing table for IPv4 unicast routes. Table 12
gets the routes with `65000:12`, and its prefixes are sent with it:

```
bgp route-map RED route-target 65000:12 both
bgp ipv4-unicast table 12 route-map RED
bgp announce 10.12.0.0/16 table 12
show bgp ipv4-unicast table
```

The main table imports every route by default, those of the tenants included.
Give it a route-map too, or keep BGP's routes out of it with `bgp ipv4-unicast
table 0 install off`. More in
[IPv4 unicast routing tables](#ipv4-unicast-routing-tables).

#### A route isn't imported

```
show bgp l2vpn evpn paths vni 5000
show bgp l2vpn evpn auto-rt
show bgp l2vpn evpn route-map
```

`paths` shows each route's route targets and why it isn't imported. Compare
them with the Import RTs of the VNI.

### 3. Policies for IPv4 and IPv6 routes

A peer has, per address family and direction, up to one prefix-list, one
community-list and one route-policy. A route must pass all of them. In each:

- entries are read by sequence number, and the first that matches decides;
- **a route that no entry matches is denied**;
- a name that doesn't exist denies everything, so create the list first and
  attach it after, and detach it (`none`) before you delete it.

Changes apply at once, without a session reset.

#### Choose what to accept and announce

Accept no private prefixes and nothing longer than /24; announce only our own
two prefixes. `le` allows longer prefixes; without it only that exact prefix
matches.

```
bgp prefix-list FROM-PEERS seq 10 deny 10.0.0.0/8 le 32
bgp prefix-list FROM-PEERS seq 20 deny 172.16.0.0/12 le 32
bgp prefix-list FROM-PEERS seq 30 deny 192.168.0.0/16 le 32
bgp prefix-list FROM-PEERS seq 40 permit 0.0.0.0/0 le 24
bgp prefix-list OUR-PREFIXES seq 10 permit 10.0.0.1/32
bgp prefix-list OUR-PREFIXES seq 20 permit 203.0.113.0/24

bgp announce 203.0.113.0/24 next-hop 10.1.0.1
bgp peer filter 10.1.0.2 in prefix-list FROM-PEERS
bgp peer filter 10.1.0.2 out prefix-list OUR-PREFIXES
bgp peer filter 10.1.0.3 in prefix-list FROM-PEERS
bgp peer filter 10.1.0.3 out prefix-list OUR-PREFIXES
```

This list is for Internet peers. In a fabric, `FROM-PEERS` must permit the
other leaves' loopbacks, or their VXLAN tunnels have no route: add
`seq 5 permit 10.0.0.0/24 ge 32`.

```
bgp prefix-list FROM-PEERS seq 5 permit 10.0.0.0/24 ge 32
```

#### Prefer one peer, keep the other as backup

Outgoing traffic uses the higher local preference. Incoming traffic avoids the
longer AS path, so the backup peer gets our AS three more times.

```
bgp route-policy FROM-PRIMARY seq 10 permit set local-pref 200
bgp route-policy FROM-BACKUP seq 10 permit set local-pref 50
bgp route-policy TO-BACKUP seq 10 permit set as-path prepend 65001 3
bgp peer filter 10.1.0.2 in route-policy FROM-PRIMARY
bgp peer filter 10.1.0.3 in route-policy FROM-BACKUP
bgp peer filter 10.1.0.3 out route-policy TO-BACKUP
```

The prefix-lists attached before stay in force; they run first.

#### Mark routes with a community, and filter on it

Mark what comes from the two peers, and never announce it to the other one
(no transit), however the prefix-lists change:

```
bgp route-policy FROM-PRIMARY seq 10 permit set local-pref 200 set community add 65001:900
bgp route-policy FROM-BACKUP seq 10 permit set local-pref 50 set community add 65001:900
bgp community-list NO-TRANSIT seq 10 deny 65001:900
bgp community-list NO-TRANSIT seq 20 permit any
bgp peer filter 10.1.0.2 out community-list NO-TRANSIT
bgp peer filter 10.1.0.3 out community-list NO-TRANSIT
```

#### Several conditions, AS path and RPKI

All `match` conditions of an entry must hold. This drops routes that RPKI finds
invalid, drops those through AS 65666, prefers those that start in AS 65002,
and accepts the rest. `_` in the expression is the edge of an AS number.

```
bgp rpki cache 10.1.0.9 port 3323
bgp as-path-list BAD-AS seq 10 permit _65666_
bgp as-path-list ORIGIN-65002 seq 10 permit _65002$
bgp route-policy IN seq 10 deny match rpki invalid
bgp route-policy IN seq 20 deny match as-path-list BAD-AS
bgp route-policy IN seq 30 permit match as-path-list ORIGIN-65002 set local-pref 300
bgp route-policy IN seq 40 permit
bgp peer filter 10.1.0.2 in route-policy IN
```

A peer has one route-policy per direction, so `IN` replaces `FROM-PRIMARY`.

#### Next hop and MED

Send traffic for one prefix through another router, and tell the peer which of
our links to prefer (the lower MED):

```
bgp prefix-list VIA-FIREWALL seq 10 permit 203.0.113.0/24
bgp route-policy TO-PRIMARY seq 10 permit match prefix-list VIA-FIREWALL set next-hop 10.1.0.254 set med 10
bgp route-policy TO-PRIMARY seq 20 permit set med 50
bgp peer filter 10.1.0.2 out route-policy TO-PRIMARY
```

For an iBGP peer that can't reach our eBGP next hops, use `bgp peer
next-hop-self <ip>`, or `set next-hop self` in a route-policy for some routes only.
Both give the address of the peer's `update-source` when it has one:

```
bgp peer update-source 10.1.0.2 loop0
bgp route-policy TO-PRIMARY seq 20 permit set next-hop self
```

#### IPv6 routes

The same lists and route-policies, attached with `ipv6-unicast`. An IPv4 entry
never matches an IPv6 route, so an IPv6 route needs its own.

```
bgp prefix-list FROM-PEERS seq 110 permit ::/0 le 48
bgp prefix-list OUR-PREFIXES seq 110 permit 2001:db8:a::/48
bgp peer ipv6-unicast 10.1.0.2 on
bgp ipv6-unicast next-hop 2001:db8:1::1
bgp ipv6-unicast network 2001:db8:a::/48
bgp peer filter 10.1.0.2 ipv6-unicast in prefix-list FROM-PEERS
bgp peer filter 10.1.0.2 ipv6-unicast out prefix-list OUR-PREFIXES
```

#### Check a policy

```
show bgp policy
show bgp peer 10.1.0.2
show bgp rib 203.0.113.0/24
show bgp routes received from 10.1.0.2 ipv4-unicast
show bgp routes advertised to 10.1.0.2 ipv4-unicast
```

`show bgp peer` lists the attached filters and says "not defined" for a name
that doesn't exist.

### 4. The same in startup.conf

The base, a route-map and the main policies from above, in a `bgp { }` section.
Filters are in place before a session comes up. The interfaces are still made
by the `unix { startup-config }` file; BGP waits for them. All keywords are in
[Startup configuration](#startup-configuration).

```
bgp {
  local-as 65001
  router-id 10.0.0.1

  evpn {
    auto-rt { import any-as }
    route-map TENANT-A { route-target 65000:100 both  route-target 65099:5000 import }
    vni 5000 { bd 100 originator loop0 announce }
    vni 5001 { bd 101 originator loop0 route-map TENANT-A announce }
    route-map RED { route-target 65000:12 both }
  }
  ipv4-unicast { table 12 { route-map RED } }

  prefix-list FROM-PEERS {
    seq 5 permit 10.0.0.0/24 ge 32
    seq 10 deny 10.0.0.0/8 le 32
    seq 40 permit 0.0.0.0/0 le 24
  }
  prefix-list OUR-PREFIXES {
    seq 10 permit 10.0.0.1/32
    seq 20 permit 203.0.113.0/24
  }
  community-list NO-TRANSIT { seq 10 deny 65001:900  seq 20 permit any }
  route-policy FROM-PRIMARY { seq 10 permit set local-pref 200 set community add 65001:900 }
  route-policy FROM-BACKUP { seq 10 permit set local-pref 50 set community add 65001:900 }
  route-policy TO-BACKUP { seq 10 permit set as-path prepend 65001 3 }

  announce 10.0.0.1/32 next-hop 10.1.0.1
  announce 203.0.113.0/24 next-hop 10.1.0.1

  peer 10.1.0.2 {
    remote-as 65002
    in prefix-list FROM-PEERS
    in route-policy FROM-PRIMARY
    out prefix-list OUR-PREFIXES
    out community-list NO-TRANSIT
  }
  peer 10.1.0.3 {
    remote-as 65003
    in prefix-list FROM-PEERS
    in route-policy FROM-BACKUP
    out prefix-list OUR-PREFIXES
    out community-list NO-TRANSIT
    out route-policy TO-BACKUP
  }
  enable
}
```

`show bgp startup-config` shows which entries are applied, still waiting, or
failed. `show bgp config` shows the [configuration as it is
now](#show-the-configuration). Everything can also be set over the [binary API](#binary-api).

## Startup configuration

BGP can be configured in VPP's startup configuration. Every keyword maps to
the CLI command of the same name.

```
bgp {
  local-as 65000
  router-id 10.0.0.1
  enable

  limits {
    max-routes-per-bd 32768
    max-routes 262144
    max-tunnels 8192
    min-free-memory 64          # MB
    max-ipv4-routes 262144
    max-ipv6-routes 262144
  }

  evpn {
    import-policy route-target
    auto-rt { import any-as export }
    route-map DC2 { route-target 65099:100 import  route-target 10.0.0.1:7 export }
    vni 5000 { bd 100 originator loop0 route-map DC2 announce }  # our Type 3
    vni 5001 { bd 101 originator loop0 encap mpls label 1001 }  # EVPN over MPLS
    l3vni 9000 { bd 500 bvi loop1 announce 10.9.0.0/16 }        # Type 5
    es 00:11:22:33:44:55:66:77:88:99 { interface GigabitEthernet0/8/0 }
                                #   [df-algorithm hrw]
  }

  ebgp-requires-policy on       # the default (RFC 8212)
  prefix-list CUST { seq 10 permit 192.0.2.0/24 le 32 }
  community-list BLUE { seq 10 permit 65000:100 }
  as-path-list TRANSIT { seq 10 permit _65010_ }
  route-policy OUT {
    seq 10 permit match prefix-list CUST set med 50
    seq 20 deny
  }
  rpki {
    cache 10.0.0.9 port 3323    # [refresh <s>] [retry <s>] [expire <s>]
    roa 192.0.2.0/24 max-length 26 origin-as 65001
    reject-invalid on
  }
  bmp { station 10.0.0.8 port 11019 }        # [retry <s>]

  ipv4-unicast {
    table 12 { route-map DC2 install on }    # [advertise on|off]
    aggregate 10.0.0.0/8 summary-only
    dampening                   # [{ half-life .. reuse .. suppress .. max-suppress .. }]
  }
  ipv6-unicast { network 2001:db8::/32 next-hop auto }       # [install on|off]
  announce 192.0.2.0/24 next-hop 10.0.0.1    # [table <id>]

  peer 10.0.0.2 {                # or an IPv6 address
    remote-as 65001             # = local-as: iBGP, otherwise eBGP
    in prefix-list CUST         # in|out prefix-list|community-list|route-policy
    out route-policy OUT        # IPv4 unicast; the other family:
    # ipv6-unicast in prefix-list CUST6  ipv6-unicast out route-policy OUT
    # password s3cret
    # tcp-ao { send-id 1 recv-id 1 algorithm hmac-sha-1-96 secret s3cret }
    # local-as 65500 dual-as prepend-inbound  mrai 5
    mode active                 # or passive
    hold-time 90
    update-source loop0         # or an address: session source, next hop self
    add-path l2vpn-evpn receive
    max-routes 100000
    max-ipv4-routes 50000       # [ipv4-warning-only]
    max-ipv6-routes 50000       # [ipv6-warning-only]
    local-pref 100              # iBGP: sent; eBGP: given to its routes
    # next-hop-self  enforce-first-as off  allowas-in 1
    bfd                         # [bfd-interval <ms>] [bfd-multiplier <n>]
    # no-graceful-restart  gr-restart-time 120  gr-stale-time 360
    # route-reflector-client  add-path ipv4-unicast both  add-path ipv6-unicast both
    # default-originate  default-originate ipv6-unicast
    # redistribute connected  redistribute static
    # ipv6-unicast  extended-nexthop  ttl-security hops 1
    # remove-private-as [all]
  }
  peer-group LEAVES {           # as peer, but "disable"
    remote-as 65010
    in prefix-list CUST
    member 10.0.0.3
    listen-range 10.1.0.0/16 limit 100    # dynamic neighbors
  }

  memory-size 256               # MB, BGP heap
  ipv4-maximum-paths 4          # ECMP [relax]; IPv6: ipv6-unicast {
                                #   maximum-paths 4 [relax] }
  # cluster-id 10.0.0.1  confederation-identifier 100
  # confederation-peer 65003
  startup-retry-timeout 60
}
```

- **Startup checks:** the stanza is checked when VPP starts, and a mistake
  stops VPP with an error. That includes every entry of the lists and
  route-policies.
- **Filters first:** no session comes up before its filters are in place.
  `bgp enable` waits for the lists, route-policies, RPKI settings and
  `ebgp-requires-policy`; if one of them fails, BGP stays disabled. A peer's
  filters are set right after the peer is added.
- **Retries:** an entry that refers to an interface or bridge domain that
  doesn't exist yet (for example one created by a `unix { startup-config }`
  script) is retried every second until `startup-retry-timeout`, then logged
  as an error.
- **Status:** `show bgp startup-config` lists each resulting command and
  whether it was applied, is pending, or failed. It is what startup.conf asked
  for; [`show bgp config`](#show-the-configuration) is what BGP has now.

## Routes and paths per address family

`show bgp` starts with what BGP holds for each enabled address family:

```
Address Families
  Family                 Peers Up  Routes     Paths      Installed  Originated  Advertised
  IPv4 unicast           2/2       3          5          3          1           4
  L2VPN EVPN             2/2       4          5          3          1           1
    2 MAC/IP                       3          4          2          0           0
    3 Multicast                    1          1          1          1           1
  Routes: learned from peers, each counted once. Paths: one per peer and path ID.
  Installed: in the FIB (EVPN: MACs, flood tunnels and prefixes).
  Not enabled on any peer: IPv6 unicast
```

- **Peers up:** Established with the family negotiated / configured with it.
- **Routes:** different prefixes (EVPN: routes as RFC 7432 identifies them)
  learned from the peers. A prefix that two peers send is one route.
- **Paths:** the same, counted per peer and path ID: that prefix is two paths.
  BGP picks the best path of each route.
- **Installed:** what is in the FIB now. IPv4 and IPv6: prefixes. EVPN: MACs,
  flood tunnels and Type 5 prefixes, so the count is of entries, not routes.
  A route that is not installed has no usable path, or no routing table
  imports it (see `show bgp ipv4-unicast table`).
- **Originated:** routes of ours (`bgp announce`, networks, redistribution,
  our EVPN routes).
- **Advertised:** different routes that at least one peer has from us, after
  split horizon and the outbound filters: those we originate and, for IPv4 and
  IPv6, learned ones we pass on.

`bgp_family_dump` has the same numbers (`routes`, `paths`, `installed`,
`own`, `exported`), and two more: `best`, the routes with a best path, and
`imported`, those a routing table imports (EVPN: the paths with a route
target of one of our VNIs).

| Imported and exported routes of | Command | API |
|---|---|---|
| an address family, an EVPN route type | `show bgp` | `bgp_family_dump` |
| a peer | `show bgp peers`, `show bgp peer <addr>` | `bgp_peer_dump`, `bgp_peer_stats_dump` |
| a VNI | `show bgp l2vpn evpn auto-rt` | `bgp_evpn_vni_dump` |
| an IPv4 routing table | `show bgp ipv4-unicast table` | `bgp_ipv4_table_dump` |

The API has the same numbers: `bgp_family_dump`.

## Memory limits

Every received route is stored, and each programmed MAC, tunnel and FIB entry
uses memory. In VPP a failed allocation stops the process, so the plugin
refuses new routes well before a heap runs out:

- EVPN routes, tunnels and FIB entries use the **main heap**.
- The IPv4 and IPv6 RIBs, the Adj-RIB-In and the sessions use the **BGP heap**. It has a
  fixed size: `memory-size`, 256 MB by default.

| Limit | Default | When reached |
|---|---|---|
| `max-routes-per-bd` | 32768 | New routes for that VNI are dropped. |
| `max-routes` | 262144 | New EVPN routes are dropped. |
| `max-ipv4-routes`, `max-ipv6-routes` | 262144 each | New unicast paths of that family (all peers) are dropped. |
| `min-free-memory` | 64 MB | New EVPN, IPv4 and IPv6 routes and tunnels are refused while the main heap has less free, plus room for the EVPN RIB to grow. |
| BGP heap reserve | 1/16 of `memory-size`, plus room for its largest table to grow, in one piece | New IPv4 and IPv6 routes are refused. |
| `max-tunnels` | 8192 | The tunnel isn't created. Its MACs stay stored and are programmed when a tunnel frees up. |
| per peer `max-routes` | none | EVPN routes. The session is closed with Cease / Maximum Number of Prefixes Reached and reconnects with backoff. With `warning-only`, it only logs. |
| per peer `max-routes ... ipv4-unicast`, `... ipv6-unicast` | none | The same, for unicast paths of that family. |

```
vpp# bgp limits max-routes-per-bd 10000 min-free-memory 128 max-ipv4-routes 500000 max-ipv6-routes 200000
vpp# bgp peer max-routes 10.0.0.2 50000 [warning-only]
vpp# bgp peer max-routes 10.0.0.2 20000 [warning-only] ipv4-unicast
vpp# bgp memory-size 512        # only while BGP is disabled
vpp# show bgp limits
```

`bgp limits` and `show bgp limits` are aliases of `bgp l2vpn evpn limits` and
`show bgp l2vpn evpn limits`.

Set a limit to 0 for no limit. Lowering a limit never removes stored routes.
Replacing a stored route is always allowed.

Each heap's free space is sampled every 5 s, and again after every 4096
routes added or removed, so a burst cannot use up the reserve between two
samples. Each sample also checks that the tables about to grow would get the
free blocks they need: a table grows into a new, larger copy, and the free
space may be in pieces too small for it. With the default 256 MB BGP heap, a full table of 262144 IPv4 paths
fits well within the reserve.

Once there is room again (below 90% of the limit, or memory recovers), the
plugin sends ROUTE-REFRESH to the peers of that address family, at most every
30 s. The dropped routes then come back without a session reset.

**Sending.** When a peer reads more slowly than VPP sends, for example
during a full-table announce, the messages that don't fit in the TCP send
buffer are queued in order and sent as the buffer drains. `show bgp peer
<addr>` shows the queue (`Send queue`). A peer with more than 64 MB queued has
stopped reading: its session is reset, and it reconnects with backoff.

**Disabling a peer.** `bgp peer disable <addr>` closes the session with
Cease / Administrative Shutdown. Every path the peer sent goes at once: IPv4
and EVPN, from the RIB, the FIB and the dataplane. Best path is then run again
for each affected prefix. The peer stays down, with no reconnect, until
`bgp peer enable <addr>`.

### Drop metrics and alerts

Drops are counted per reason (`bd-limit`, `total-limit`, `peer-limit`,
`low-memory`), per peer and per VNI.

**Where the counts show up:**
- `show bgp peers` and `show bgp` have an `EVPN Acc/Filt/Drop` column:
  - accepted: stored;
  - filtered: stored but not imported;
  - dropped: refused by a limit (cumulative).
- `show bgp peer <addr>` adds received/withdrawn totals and a per-reason
  breakdown.
- `show bgp l2vpn evpn limits` shows totals and per-VNI counts.

**Stats segment gauges**, for any VPP stats exporter:

| Gauge | Meaning |
|---|---|
| `/bgp/evpn/routes-dropped` | Cumulative drops, all reasons. Alert on increase. |
| `/bgp/evpn/routes-dropped/<reason>` | Cumulative drops per reason. |
| `/bgp/evpn/routes`, `/bgp/evpn/tunnels`, `/bgp/evpn/macs` | Current counts. |
| `/bgp/evpn/tunnels-refused` | Cumulative refused tunnels. |
| `/bgp/memory/main-heap-free` | Sampled free main-heap bytes. |
| `/bgp/memory/bgp-heap-free` | Sampled free BGP-heap bytes. |
| `/bgp/ipv4/routes`, `/bgp/ipv4/routes-dropped` | IPv4 paths stored; cumulative IPv4 drops. |
| `/bgp/ipv6/routes`, `/bgp/ipv6/routes-dropped` | The same for IPv6. |
| `/bgp/peer/<addr>/evpn/{received,withdrawn,accepted,imported,filtered,dropped}` | Per peer. |
| `/bgp/evpn/vni/<vni>/{routes,dropped}` | Per VNI. |

For example `vpp_get_stats dump /bgp/evpn/routes-dropped`, or alert when
`increase(/bgp/evpn/routes-dropped[5m]) > 0`.

The global gauges update every second, the per-peer ones every 5 s.

> **Python collectors:** `vpp_papi`'s `VPPStats` caches gauge values. It
> copies them when it refreshes its directory, which it does only when an
> entry is added or removed, and returns that copy until then. A collector
> that reads `stats["/bgp/peer/…/evpn/dropped"]` in a loop can report a
> stale value indefinitely. Call `stats.refresh()` before each scrape. VPP's
> C stats client (`vpp_get_stats`, the metrics exporter) reads live values
> and isn't affected.

**Events:** the first drop of an episode is logged at error level in log
class `bgp/limits`, followed by at most one summary every 10 s while drops
continue. Send it to syslog with
`logging { default-syslog-log-level warn }`.

**Log levels** (class `bgp`): sessions, tunnels, capabilities and errors are
logged at `info` and above; each message, route and MAC at `debug` only
(`set logging class bgp level debug`).

## Configuration reference

For a worked example see the [Configuration guide](#configuration-guide).

### Startup configuration or CLI

Everything can go in the `bgp { … }` stanza (see
[Startup configuration](#startup-configuration)). An exec file run by
`unix { startup-config … }` still works too, and both can be combined. The
`bgp` stanza is applied after the exec file has had its chance to create
interfaces, and is retried while they are missing.

The commands below are the CLI forms of the same settings.

### Show the configuration

`show bgp config` shows the configuration as CLI commands. It is written from
what BGP has now, so it doesn't matter where a setting came from:
startup.conf, the CLI or the binary API.

```
vpp# show bgp config
bgp local-as 65000
bgp router-id 10.0.0.1

bgp prefix-list CUST seq 10 permit 192.0.2.0/24 le 32

bgp peer-group LEAVES remote-as 65010 hold-time 90
bgp peer-group LEAVES config mrai 5

bgp peer add remote 10.0.0.2 remote-as 65001
bgp peer filter 10.0.0.2 ipv4-unicast in prefix-list CUST

bgp peer-group LEAVES member 10.0.0.9
bgp peer mrai 10.0.0.9 0

bgp enable
bgp peer enable 10.0.0.2
bgp peer enable 10.0.0.9
```

- **Only what differs from the defaults** is shown. For a member of a peer
  group, that is what differs from its group.
- **Not shown,** as nobody configured it: dynamic neighbors, learned routes, and
  redistributed routes.
- **It can be run again,** on a VPP without BGP configuration that has the same
  interfaces and bridge domains. The commands are in an order that works, and
  sessions start last. To save it:
  `vppctl show bgp config > bgp.vpp`, then `vppctl exec /path/bgp.vpp`. In a
  file, write `\$` for a `$` (an AS-path regex may have one): `exec` takes `$`
  for a variable.
- **Secrets are never shown.** A TCP-MD5 password or TCP-AO secret is
  `<hidden>`, and the first line says so. Put the secret in before you run it,
  or the peer gets `<hidden>` as its password.
- **A line that starts with `#`** is a comment: something that can't be written
  as a command, such as an update-source whose interface was deleted, or
  `startup-retry-timeout`, which is in startup.conf only.
- **In the API:** `bgp_config_dump`, one command in each message.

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

**Only known peers.** VPP accepts a TCP connection on port 179 only from a
configured peer. The session layer closes any other connection before the
BGP thread sees it, and no session or memory is allocated for it. A
connection is refused when:

- the remote address is not a configured peer;
- the peer is not enabled: a new peer is disabled until `bgp peer enable` or
  `bgp peer connect`, also a passive one, and after `bgp peer disable`;
- the peer has a `local <addr>` and the connection is to another local
  address.

A peer that does connect must then send an OPEN with the configured
`remote-as` (otherwise NOTIFICATION Bad Peer AS). `show bgp` shows the count
of refused connections and the last address and reason. The log has one
summary line a minute at most (`Refused N inbound connection(s) from unknown
peers, the last from ...`), so a port scan does not fill the log.

**An eBGP peer needs filters.** Without an inbound filter no IPv4 unicast
route is accepted from it, and without an outbound one none is sent
(RFC 8212). To accept and send everything, say so:
```
vpp# bgp prefix-list ALL seq 10 permit 0.0.0.0/0 le 32
vpp# bgp peer filter 10.0.0.2 in prefix-list ALL
vpp# bgp peer filter 10.0.0.2 out prefix-list ALL
```
`bgp ebgp-requires-policy off` turns the requirement off for all peers. See
[Filters](#bgp-4-protocol-features).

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

```
vpp# bgp peer redistribute 10.0.0.2 connected
vpp# bgp peer redistribute 10.0.0.2 connected no
```

Both take effect at once, also while the session is up.

- **Which routes:** the subnets of the IPv4 addresses on interfaces that are
  admin-up, and on loopbacks whatever their state. Interfaces in the main
  table and in the tables of `bgp ipv4-unicast table` count, with that table's
  route targets and `advertise` setting; those in other tables don't.
- **Followed once a second:** addresses added and removed, interfaces set up
  and down.
- **Only the peers with this setting get them.**
- **Attributes:** origin IGP, next hop [our address](#session-source-address-update-source). Outbound
  filters and route-policies apply.
- **`bgp announce` of the same prefix wins** and goes to every peer. Deleting
  it brings the connected route back.

Example: with `10.0.1.1/24` on an interface that is up and `172.16.0.1/32` on
a loopback, the peer gets `10.0.1.0/24` and `172.16.0.1/32`. To check:

```
vpp# show bgp routes advertised to 10.0.0.2 ipv4-unicast
```

#### Redistribute Static Routes

```
vpp# ip route add 100.64.0.0/16 via 10.0.1.2
vpp# bgp peer redistribute 10.0.0.2 static
vpp# bgp peer redistribute 10.0.0.2 static no
```

Both take effect at once, also while the session is up.

- **Which routes:** IPv4 routes added to VPP by CLI or API, in the main table
  and in the tables of `bgp ipv4-unicast table`, with that table's route
  targets and `advertise` setting.
- **Followed once a second:** a route is announced while it is the active one
  for its prefix and it forwards packets. It's withdrawn when it's deleted,
  its next hop or interface goes, or an interface gets that subnet.
- **Drop routes** (`via drop`) are announced, so one can originate a summary.
- **The default route isn't.** Use `bgp announce 0.0.0.0/0`, or
  [default-originate](#default-originate) for some peers only.
- **Only the peers with this setting get them.** For a prefix that is also
  learned from a peer, the others keep the learned route.
- **Attributes:** origin Incomplete, next hop [our address](#session-source-address-update-source).
  Outbound filters and route-policies apply.
- **`bgp announce` of the same prefix wins** and goes to every peer. Deleting
  it brings the static route back.

#### Default-originate

```
vpp# bgp peer default-originate 10.0.0.2                    # 0.0.0.0/0
vpp# bgp peer default-originate 10.0.0.2 ipv6-unicast       # ::/0
vpp# bgp peer default-originate 10.0.0.2 ipv4-unicast off
```

- **What the peer gets:** a default route from us, origin IGP, with our next
  hop, whether or not the RIB has a default route. A learned default route
  is not sent to this peer while the setting is on; other peers still get
  it. Turned off, ours is withdrawn and the learned one, if any, is sent.
- **At once,** also while the session is up. Outbound filters and
  route-policies apply to it.
- **Where:** `default-originate` and `default-originate ipv6-unicast` in a
  startup `peer { }` block; `bgp_peer_set_default_originate` in the API;
  `show bgp peer` says "Default route originated".

### Peer Groups and Dynamic Neighbors

A peer group is a template for peers: the options of `bgp peer add` without
the address, and per-peer settings. A setting is a `bgp peer` command without
`bgp peer` and the address.

```
vpp# bgp peer-group LEAVES remote-as 65010 hold-time 90
vpp# bgp peer-group LEAVES config default-originate ipv4-unicast
vpp# bgp peer-group LEAVES config filter route-policy in LEAF-IN
vpp# bgp peer-group LEAVES config update-source loop0
vpp# bgp peer-group LEAVES member 10.0.0.2           # a static member
vpp# bgp listen range 10.1.0.0/16 peer-group LEAVES limit 100
vpp# show bgp peer-groups
```

- **Members are ordinary peers,** made with `bgp peer add remote <addr>
  <options>` and then each setting. If one fails, the member is not made. A
  static member starts at once while BGP is enabled.
- **A setting added to the group goes to every member at once.** If a member
  refuses it, the error names the member, no member is changed, and the group
  does not keep it. A new value replaces the old one:
  after `mrai 5`, `mrai 10` leaves only `mrai 10`. Settings with several parts
  (`filter`, `tcp-ao`, `max-routes`, `add-path` and so on) are all kept, and the
  last one that applies wins. `config` again with the same text does nothing,
  unless another setting has changed it since: then it applies again. `set
  update-source loop0` is the same as `update-source loop0`.
- **`unconfig <setting>`** takes it out of the group; the members keep it. A
  member can have its own settings; a later group setting of the same kind
  replaces them.
- **Checked at once:** options and settings that a peer would refuse are
  refused for the group, also while it has no members. What they name (an
  interface, for example) must exist by then.
- **The options can't change** while the group has members.
- **Dynamic neighbors:** a connection from an address that is not a peer, in
  a listen range, makes a passive member of the range's group. It gets the
  group's settings before the session starts. With more than
  one range, the most specific wins. At `limit` dynamic members, more
  connections are refused (`refused` in `show bgp peer-groups`). Without a
  range, a connection from an unknown address is still refused.
- **A dynamic neighbor is deleted when its session ends,** routes and all
  (also with graceful restart). Deleting its range leaves it until then.
- **A group can't be deleted** while it has members or a range uses it.
- **Where:** `show bgp peer` says "Peer group: LEAVES (dynamic neighbor)".
  In the API: `bgp_peer_group_add_del`, `bgp_peer_group_setting`,
  `bgp_peer_group_member_add_del`, `bgp_peer_group_dump`,
  `bgp_listen_range_add_del`, `bgp_listen_range_dump`, and `peer_group` and
  `dynamic` in `bgp_peer_config_details`. In
  `startup.conf`: a `peer-group <name> { }` block, with what a `peer { }` block
  has, and `member <addr>` and `listen-range <prefix> [limit <n>]`. `bgp enable`
  waits until it is applied, so no neighbor comes up without its settings.

### Soft Reconfiguration

#### Enable Inbound Soft-Reconfig

Store received IPv4 and IPv6 unicast routes in adj-RIB-in for policy changes
without session reset (EVPN routes are always stored):
```
vpp# bgp peer soft-reconfiguration 10.0.0.2 inbound
```

Clear and re-apply inbound policy:
```
vpp# clear bgp soft 10.0.0.2 inbound
```

Send a peer every route again, with the current filters and settings:
```
vpp# clear bgp soft 10.0.0.2 outbound
```

### EVPN Configuration

EVPN routes are selected by route target. Examples are in
[EVPN route targets](#2-evpn-route-targets). `bgp route-map` is the same
command as `bgp l2vpn evpn route-map`.

#### EVPN Import Policy and Route-Maps

**Import: a route needs a matching route target.** An EVPN route is imported
into its VNI only if it carries a route target from the VNI's import set:
- the auto RT `<auto-rt AS>:<VNI>` (the AS defaults to local-as), unless
  `bgp l2vpn evpn auto-rt disable import`;
- the import RTs of the VNI's route-map, if it has one.

**Import by VNI, any AS.** `bgp l2vpn evpn auto-rt enable import any-as`
matches `<any AS>:<VNI>`: any route whose route target names one of our
mapped VNIs is imported into that VNI's bridge domain. Use it in eBGP
fabrics, where each leaf derives route targets from its own AS.
- The RFC 8365 auto-derived form (VNI in the low 24 bits, type and
  domain-ID bits in the top byte) is recognised in both modes.
- A route target naming a different VNI stays filtered.
- `bgp l2vpn evpn auto-rt enable import` returns to exact-AS matching.
- For a single value, a route-map wildcard `route-target *:<n> import` does
  the same. Wildcards are import-only.

**4-byte AS.** A route target has no room for a 4-byte AS next to a VNI. Above
65535, the derived route target has the low 16 bits of the AS, as FRR's has: AS
4200000001 sends and imports `59905:<VNI>`. `4200000001:<VNI>` (VNI up to
65535) is imported too. `show bgp l2vpn evpn auto-rt` shows the value used.

**Checking what was imported:**
- `show bgp peers`: the EVPN Acc/Filt/Drop column.
- `show bgp peer <addr>`: accepted, imported and filtered counts.
- `show bgp l2vpn evpn rib`: an `imported` flag on each route.
- `show bgp l2vpn evpn auto-rt` and `show bgp l2vpn evpn route-map`: the
  active policy.

Phase 8 of the scale smoke test exercises all of this; see
[Testing](#testing).

Routes that don't match are stored and show as filtered: in `show bgp
peers`, and without the `imported` flag in `show bgp l2vpn evpn rib`. If
the policy changes later, they are imported without a refresh.

> **Changed behaviour:** before this release, with auto-RT import off,
> every route for a mapped VNI was imported. To keep that, run
> `bgp l2vpn evpn import-policy any`.

**Route-maps** add route targets in any format: `<2-byte AS>:<n>`,
`<4-byte AS>:<0-65535>` or `<IPv4>:<0-65535>`.

```
vpp# bgp l2vpn evpn route-map DC2 route-target 65099:100 import
vpp# bgp l2vpn evpn route-map DC2 route-target 65000:5000 both
vpp# bgp l2vpn evpn route-map DC2 route-target 10.0.0.1:7 export
vpp# bgp l2vpn evpn route-map DC2 route-target *:5000 import     # any AS
vpp# bgp l2vpn evpn auto-rt enable import any-as                  # <any AS>:<VNI>
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map DC2 originator loop0
vpp# show bgp l2vpn evpn route-map
vpp# bgp l2vpn evpn route-map DC2 route-target 65099:100 import del
vpp# bgp l2vpn evpn vni 5000 bd 100 route-map none        # detach: auto RT only
vpp# bgp l2vpn evpn route-map DC2 del                       # delete the route-map
vpp# bgp l2vpn evpn import-policy {route-target | any}
```

- **Directions:** import RTs widen the VNI's import set. Export RTs are added
  to our routes for the VNI, together with the auto RT when auto-RT export
  is on. With neither, the default `<local-as>:<VNI>` is used.
- **Order:** a VNI may name a route-map before it is defined.
- **Detaching and deleting:**
  - `route-map none` on the VNI command detaches the route-map, leaving only
    the auto RT. Routes are re-evaluated and ours re-sent at once.
  - Deleting a route-map that a VNI still names leaves the name in place,
    with no RTs. `show bgp l2vpn evpn route-map` flags it.
  - `none` cannot be used as a route-map name.
- **Changes apply at once:** stored routes are re-evaluated, and our routes
  are re-sent with the new route targets.

Prefix-lists, community-lists and route-policies don't apply to EVPN routes. See
[BGP policy status](#bgp-policy-status).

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

#### Automatic Route-Target Derivation

Instead of attaching route targets by hand (via EVPN route-maps), the plugin
can derive a route-target of the form `<AS>:<VNI>` for every VNI that has a
bridge-domain binding, and use it for import filtering and/or export tagging:

```
vpp# bgp l2vpn evpn auto-rt {enable | disable} [import] [export] [as <as>]
```

- **import**: only install a received EVPN route if it carries the derived RT
  of a joined VNI; the route is then programmed into the bridge domain bound to
  that VNI. Routes whose RT does not match are stored, not imported.
- **export** (off by default): add the derived RT to those of the VNI's
  route-map on our EVPN routes. A VNI whose route-map sets none (or that has no
  route-map) always sends `<local-as>:<VNI>`, also with export off.
- Naming neither direction applies to **both**.
- `as <as>` overrides the AS used in the template; when omitted (or `0`) the
  configured `local-as` is used.

The show command lists the route targets each VNI imports and sends, those of
its route-map included, and how many routes it imports and exports now:

```
vpp# show bgp l2vpn evpn auto-rt
EVPN Automatic Route Targets
  Import: enabled, any AS (<any>:<VNI>)
  Export: not added to a route-map's; without one, 65001:<VNI> (local-AS)
  Template: 65001:<VNI> (following local-AS)

  VNI        BD       Imported   Exported   Import RTs           Export RTs
  5000       100      12         3          *:5000               65001:5000
  6000       200      4          1          *:6000 65010:1       65010:2
```

#### ARP/ND suppression

```
vpp# bgp l2vpn evpn vni 5000 arp-suppress on
```

- **What it does:** the IPv4 and IPv6 addresses of each remote MAC's Type 2
  MAC/IP routes (from the VTEP the MAC is programmed to) go into the bridge
  domain's IP to MAC table, and ARP termination is turned on in the bridge
  domain. VPP then answers ARP requests and IPv6 Neighbor Solicitations for
  those addresses itself (RFC 7432 10), instead of flooding them to every
  VTEP. Requests for other addresses are still flooded.
- **Changes follow the routes:** a withdrawn MAC/IP route takes its address
  out, and a MAC that moves takes its addresses with it. `arp-suppress off`
  removes them all and turns ARP termination off again.
- **Where:** `arp-suppress on|off` on the `bgp l2vpn evpn vni` line, or
  alone for a VNI configured before; `arp-suppress` in a startup `vni { }`
  block; `bgp_evpn_vni_set_arp_suppress` in the API, and `arp_suppress` in
  `bgp_evpn_vni_details`. `show bgp l2vpn evpn dataplane` lists each MAC's
  addresses after `arp/nd`.
- **Needs** `bd_add_del_ip_mac` and `bd_set_flags` from VPP: on 27.02 the
  `bd_export_ip_mac_api.patch` ([VPP patches](#vpp-patches)). Without them
  the command is refused.
- Local hosts' addresses are not learned: only remote MACs are answered for.

#### Change or Remove a VNI Mapping

```
vpp# bgp l2vpn evpn vni 5000 bd 100 del
```

- **On change or removal:** the stored routes are re-evaluated. Routes
  received before a mapping existed are programmed when it is added. A
  removed or changed mapping takes its tunnels and MACs with it, and our
  routes for the old VNI are withdrawn.
- **One BD per VNI:** a VNI can map to only one bridge domain.

#### ADD-PATH (RFC 7911)

```
vpp# bgp peer add-path 10.0.0.2 l2vpn-evpn receive
vpp# clear bgp session 10.0.0.2          # applies on the next session
```

- **Receive:** each path ID is stored as its own route.
- **Send:** we send one path per NLRI, with path ID 1.
- **Status:** `show bgp peer` shows what was offered and negotiated.
- **IPv4 and IPv6 unicast:** `bgp peer add-path <ip> ipv4-unicast` or
  `ipv6-unicast`, see [BGP-4 protocol features](#bgp-4-protocol-features).

#### ESI Multihoming

Remote segments need no configuration. Aliasing and mass withdraw follow
the received Type 1 routes. For a local segment, where this PE is one of a
CE's PEs:

```
vpp# set interface l2 bridge GigabitEthernet0/8/0.100 100
vpp# bgp l2vpn evpn es 00:11:22:33:44:55:66:77:88:99 interface GigabitEthernet0/8/0.100 [single-active]
vpp# bgp l2vpn evpn es 00:11:22:33:44:55:66:77:88:99 df-algorithm highest-preference df-preference 40000
vpp# show bgp l2vpn evpn es
```

The second command is optional. `df-algorithm` is for the whole segment, not
one interface: `modulo` (the default), `hrw`, `highest-preference` or
`lowest-preference` (`df-preference`, 32767 by default). Give every PE of the
segment the same one, else they all use modulo.

This PE then:
- advertises Type 4 and Type 1 routes for the segment;
- elects the DF per VNI after a 3 s wait;
- drops BUM traffic from the overlay towards the CE when it is not the DF,
  and always drops it when it came from another PE on the same segment
  (local bias);
- programs MACs that other ES members advertise with our ESI on the local
  attachment.

Details are in [EVPN design](#evpn-design).

#### Type 5 IP Prefix Routes (symmetric IRB)

```
vpp# ip table add 10
vpp# create loopback interface                      # loop1: BVI
vpp# set interface ip table loop1 10
vpp# set interface l2 bridge loop1 500 bvi
vpp# set interface ip address loop1 192.168.99.1/24
vpp# bgp l2vpn evpn l3vni 9000 bd 500 bvi loop1
vpp# bgp evpn announce prefix 192.168.60.0/24 l3vni 9000
```

- **Receive:** an IPv4 or IPv6 prefix is installed in the BVI's VRF of its
  family (`set interface ip6 table` for IPv6), with one path per advertising
  VTEP (ECMP). Each VTEP's router MAC goes into the
  L2 FIB on its tunnel and into a static neighbor entry.
- **Send:** announced prefixes, IPv4 or IPv6, carry our BVI MAC as the router
  MAC.

#### EVPN over MPLS

```
vpp# mpls table add 0                                         # before the next line
vpp# set interface mpls GigabitEthernet0/8/0 enable          # every core interface
vpp# bgp l2vpn evpn vni 5000 bd 100 originator loop0 encap mpls label 1000
vpp# bgp l2vpn evpn announce bd 100
vpp# bgp l2vpn evpn l3vni 9000 bd 500 bvi loop1 encap mpls
vpp# ip route add 9.9.9.12/32 via 10.50.0.2 GigabitEthernet0/8/0 out-labels 300
vpp# show bgp l2vpn evpn dataplane
```

`encap` is per VNI: VXLAN (the default) and MPLS VNIs use the same sessions.

- **Label:** the one we advertise for the VNI and receive on, 16-1048575.
  Without `label`, the lowest free one from 100000 is taken. One label per VNI;
  remote PEs choose their own.
- **An LSP to each PE is needed.** The packets have the PE's label for the VNI;
  the route to the PE (the BGP next hop, in the main table) must itself have an
  out-label, which goes outside it. For a neighbour use `out-labels 3`
  (implicit-null: no outer label). VPP drops what it would have to send over a
  route with no label. Such tunnels and prefixes are marked `no LSP` in `show
  bgp l2vpn evpn dataplane`, and logged in class `bgp/mpls`.
- **Where LSPs come from:** static routes as above, the API, or another agent.
  The plugin doesn't learn them: BGP labeled unicast (SAFI 4), LDP, SR and
  VPNv4/VPNv6 (SAFI 128) aren't supported.
- **Which VNI a received route is for** comes from its route targets, not from
  its label: the first MPLS VNI whose import set has one of them.
  `import-policy any` doesn't widen this. The VNI number only names the EVPN
  instance (auto route target, RD).
- **The encapsulation must match.** A route with the VXLAN community isn't
  imported into an MPLS VNI, or the other way round: `show bgp l2vpn evpn
  paths` gives the reason. A route with no Encapsulation community is MPLS if
  an MPLS VNI imports it, otherwise VXLAN.
- **Forwarding:** an L2 MPLS tunnel per (VNI, PE, label), in split-horizon
  group 1. Only tunnels that a Type 3 route asks for are in the flood list, as
  a PE may use another label for flooded traffic.
- **L3VNI:** IP packets have the label directly in front, no Ethernet header.
  The BVI only names the VRF, and no router MAC is sent or needed.
- **Changing** `encap` or `label` applies at once: our routes are sent again,
  the stored ones are evaluated again. Traffic of the VNI stops until the other
  PEs have changed too.
- **No local Ethernet Segments** in an MPLS VNI: split horizon there needs ESI
  labels, which aren't implemented. The commands refuse it. Remote multihomed
  PEs work (aliasing, mass withdraw).

#### Migrating from the Dataplane Agent

- **Running alongside the agent:** BGP adopts any VXLAN tunnel that already
  exists with the same source, destination and VNI. It uses the tunnel but
  never deletes it.
- **Shared bridge domain:** BGP only takes a tunnel out of a bridge domain
  if BGP put it there. A tunnel bridged into a different domain is not used.
- **Overlapping MACs:** static MAC entries the agent installed for the same
  MACs are replaced by BGP's entries.
- **Check state:** `show bgp l2vpn evpn dataplane` marks adopted tunnels.

### IPv4 unicast routing tables

Received IPv4 unicast routes go into the routing tables that import one of
their route targets. The route targets are the Extended Communities of a plain
IPv4 unicast route (AFI 1 / SAFI 1); VPNv4 (SAFI 128) isn't supported.

```
vpp# bgp route-map RED route-target 65000:12 both
vpp# bgp ipv4-unicast table 12 route-map RED
vpp# bgp announce 10.1.0.0/16 table 12          # carries 65000:12
vpp# show bgp ipv4-unicast table
```

- **Route-map:** its import route targets select the received routes, its
  export route targets are attached to our prefixes of the table. These are
  the same route-maps as `bgp l2vpn evpn route-map`. One that isn't defined
  imports nothing.
- **Main table:** table 0, always present. By default it imports every route
  (tagged or not), installs and advertises. Give it a route-map to filter, or
  turn either off:

```
vpp# bgp ipv4-unicast table 0 route-map MAIN    # only these route targets
vpp# bgp ipv4-unicast table 0 install off       # not into the main table
vpp# bgp ipv4-unicast table 0 advertise off     # peers are not told
vpp# bgp ipv4-unicast table 0 del               # back to the defaults
```

- **`install on|off`** (default on): put the imported routes in the table.
- **`advertise on|off`** (default on): tell the peers our prefixes of the
  table, and other peers' routes imported into it. A route imported into
  several tables is advertised if any of them has it on. Learned routes keep
  the route targets they came with.
- **Best path** is selected per table, among the paths it imports.
- **Changes apply at once** to stored routes; no route refresh is needed.
- **Next hops** are resolved in the main table, where the peers are, whatever
  table the route goes to.
- **One path per peer and prefix:** IPv4 unicast has no route distinguisher.
  The same prefix
  from one peer for two tenants needs EVPN Type 5, and a prefix can be
  announced from one table only.
- **Connected prefixes** (`redistribute connected`) get the policy of their
  interface's table. Those of a table that isn't configured here aren't
  announced.
- **The table** is created if it doesn't exist. `table <id> del` removes our
  routes from it and withdraws the prefixes announced from it.

In `startup.conf`, route-maps are defined in `evpn { }`:

```
bgp {
  evpn { route-map RED { route-target 65000:12 both } }
  ipv4-unicast {
    table 0 { install off }
    table 12 { route-map RED }
  }
}
```

### BGP-4 protocol features

**4-octet AS numbers (RFC 6793).** Always offered. With a peer that has the
capability, AS numbers are 4 octets on the wire. To a 2-octet peer, AS
numbers above 65535 go as AS_TRANS (23456) with AS4_PATH and AS4_AGGREGATOR,
and from it the AS4 attributes are merged back (RFC 6793 4.2.3). `show bgp
peer` shows `4-octet-as` under the capabilities.

**Next-hop tracking.** Each IPv4 next hop is resolved in the FIB (main
table) every second. A path is not used (flag `U` in `show bgp rib`) when its
next hop does not resolve (VPP's built-in default, a drop, does not count; a
configured default route does), or resolves only through the route itself. When the next hop comes back, the path is
used again.

**Attributes.** COMMUNITIES, EXTENDED_COMMUNITIES (non-transitive ones only
to iBGP), LARGE_COMMUNITY, ATOMIC_AGGREGATE, AGGREGATOR and unknown optional
transitive attributes are passed on (the latter with the Partial bit); unknown
optional non-transitive attributes are dropped.
NO_ADVERTISE keeps a route here; NO_EXPORT keeps it inside the AS or
confederation, NO_EXPORT_SUBCONFED inside the member AS. Errors are
handled per RFC 7606: a malformed attribute withdraws the UPDATE's routes and
keeps the session (treat-as-withdraw), a duplicate attribute is discarded,
and an unrecognized well-known attribute resets the session (3/2). A known
attribute with the wrong Optional or Transitive flag is malformed: MED,
ORIGINATOR_ID, CLUSTER_LIST, the communities and PMSI withdraw the routes,
AGGREGATOR and the AS4 attributes are discarded, and MP_REACH/MP_UNREACH reset
the session (3/1). An attribute longer than what is left of the path attributes
withdraws the routes (RFC 7606 section 4); if it is MP_REACH or MP_UNREACH, or
the UPDATE has no routes to withdraw, it resets the session (3/1). A withdrawn
routes or total attribute length that does not fit the message resets the
session with 3/1, and NLRI that cannot be parsed (also withdrawn routes) with
3/10: there is no way to know which routes to withdraw. An internal peer whose BGP
Identifier is our router-id is refused in its OPEN (2/3, RFC 6286): two
routers with one router-id would also make the same route distinguishers.

**ECMP.** `bgp ipv4-unicast maximum-paths <n> [relax]` installs up to `n`
paths per prefix in the FIB with equal weight. A path joins the best one when
it ties up to the tie-breakers: same LOCAL_PREF, AS_PATH length and ORIGIN,
both eBGP or both iBGP, same neighbouring AS and MED (with `relax`, any AS),
and another next hop. The others are chosen by the tie-breakers (router-id,
peer address). They have flag `M` in `show bgp rib`. The peers still hear the
best path only.

**BFD (RFC 5882).** `bgp peer bfd <ip> on [interval <ms>] [multiplier <n>]`
(default 300 ms × 3) runs a BFD session to the peer while the BGP session is
Established: single-hop when the peer is on a connected network, else multihop
(RFC 5883, UDP port 4784), for example between loopbacks. The peer must choose
the same. When BFD goes from Up to Down, the BGP session is
closed at once (Cease, subcode 10 "BFD Down", RFC 9384), without waiting
for the hold timer, and reconnects with the usual backoff. VPP holds traffic
to a single-hop BFD neighbor until BFD is Up, so BFD starts only when the
peer is Established too (its first UPDATE or End-of-RIB, or 5 s); a peer
that does not bring BFD up within 10 s does not run it for that session.
Traffic to a multihop neighbor is not held, but routes via its address are.
VPP v26.10 has BFD in vnet and tells BGP about changes; from v27.02 BFD is a
plugin, and BGP checks it every 100 ms. `show bgp peer` shows the BFD state.
New timers and `off` leave the BGP session up: the peer is told that BFD is
turned off (AdminDown, for about 5 s) before our BFD session is deleted. When
the peer turns it off, we stop using BFD until the next BGP session, or until
`bgp peer bfd <ip> on` again.

**Graceful Restart, helper (RFC 4724).** On by default; `bgp peer
graceful-restart <ip> on|off [restart-time <s>] [stale-time <s>]`. VPP
advertises the capability with its restart time and no address family (it
sends End-of-RIB, but a VPP restart loses the FIB, so it does not ask peers
to keep its routes). When a peer that lists an address family restarts (the
session ends without a NOTIFICATION: TCP closed or reset, or the hold timer
expired), its routes of that family (IPv4 or IPv6 unicast, EVPN) are kept,
marked stale (`S`), and still used. They are removed when:

- the peer's restart time passes before it is back;
- it comes back without the family, or without the Forwarding State bit;
- End-of-RIB arrives: the routes it did not send again are removed;
- the stale-path time (default 360 s) passes after it is back;
- the session ends again first, or for any other reason (NOTIFICATION, admin
  disable, BFD, peer deleted).

**Filters.** Prefix-lists and community-lists, applied per peer, address
family (`ipv4-unicast`, the default, or `ipv6-unicast`) and direction:

```
bgp prefix-list CUST seq 10 permit 203.0.113.0/24 le 28
bgp prefix-list CUST seq 20 deny 0.0.0.0/0 le 32
bgp community-list NOEXP seq 10 deny 65000:666
bgp community-list NOEXP seq 20 permit any
bgp peer filter 10.0.0.2 in prefix-list CUST
bgp peer filter 10.0.0.3 out community-list NOEXP
bgp prefix-list CUST seq 30 permit 2001:db8::/32 le 48
bgp peer filter 10.0.0.2 ipv6-unicast in prefix-list CUST
show bgp lists
```

A list is read by sequence number; the first entry that matches decides,
and a route that no entry matches is denied. A prefix-list entry matches
prefixes inside its prefix: of the same length, or with `ge`/`le`, of a
length in that range. A community-list entry matches a route that has all
of its communities (`any`: every route). One list can
have entries of both families; an IPv4 entry never matches an IPv6 route, not
even `0.0.0.0/0`. A filter that names a list or
route-policy that does not exist denies every route (`show bgp peer` says
"not defined"). A route must pass both filters of its direction. A change to a filter or to a list it uses applies at once:
inbound from the Adj-RIB-In (soft reconfiguration, IPv4 and IPv6) or with
a ROUTE-REFRESH,
and outbound by sending the peer the announcements and withdrawals.
Outbound filters apply to our own prefixes, redistributed routes and
aggregates too. The Adj-RIB-In keeps denied routes.

**Choosing which routes to announce.** An outbound prefix-list that permits
only those; everything else is denied:

```
bgp prefix-list ANNOUNCE seq 10 permit 203.0.113.0/24
bgp prefix-list ANNOUNCE seq 20 permit 198.51.100.0/22 le 24
bgp peer filter 10.0.0.2 out prefix-list ANNOUNCE
show bgp routes advertised to 10.0.0.2 ipv4-unicast
```

Create the list before you attach it, and detach it before you delete it: a
filter whose list does not exist denies everything. The filters run on the
best path: when it is denied, the peer gets nothing, not a worse path.

**eBGP requires a policy (RFC 8212).** `bgp ebgp-requires-policy on|off`,
default on. For each of IPv4 and IPv6 unicast: an eBGP peer with no filter of
any kind inbound has no route accepted, and with none outbound is sent none,
our own prefixes included. iBGP peers and members of our confederation are exempt.
`show bgp peer` and a warning in the log when the session comes up say so; a
change applies to all peers at once, without a session reset. It does not
cover EVPN, which has its route targets.

**Route reflection (RFC 4456).** `bgp peer route-reflector-client <ip>
on|off` and `bgp cluster-id <a.b.c.d>|none` (default: the router-id). A
route from a client goes to every other iBGP peer; a route from a
non-client goes to the clients only. A reflected route gets ORIGINATOR_ID
(the originating peer's router-id, if absent) and our cluster id in front of
CLUSTER_LIST. A route with our router-id as ORIGINATOR_ID or our cluster id
in its CLUSTER_LIST is treated as withdrawn. Best path (RFC 4456 9): the
router-id compared is the ORIGINATOR_ID when present; on a tie, the shorter
CLUSTER_LIST wins.

**Route-policies.** Entries are read by sequence number; all the matches
of an entry must hold; the first entry that matches decides (`deny`, or
`permit` with its sets); a route that no entry matches is denied. Attach
one with `bgp peer filter <ip> in|out route-policy <name>`; it runs after
the prefix-list and community-list filters of that direction.

```
bgp as-path-list FROM_B seq 10 permit ^65002_
bgp route-policy IN seq 10 deny match rpki invalid
bgp route-policy IN seq 20 permit match as-path-list FROM_B set local-pref 300 set community add 65000:1
bgp route-policy IN seq 30 permit set med 77
bgp route-policy OUT seq 10 permit set as-path prepend 65000 2
bgp peer filter 10.0.0.2 in route-policy IN
bgp peer filter 10.0.0.3 out route-policy OUT
show bgp policy
```

**Next hop.** `set next-hop` in a route-policy, for the routes its entry
matches:

| `set next-hop` | Direction | Next hop |
|---|---|---|
| `<a.b.c.d>` | in, out | this address |
| `self` | out | our address: that of the peer's `update-source`, else the session's |
| `unchanged` | out | as we learned it, also to an eBGP peer |
| `peer-address` | in | the peer's address |

A keyword used in the other direction changes nothing. Outbound, the
route-policy goes before the peer's `next-hop-self`, and that before the
defaults in [iBGP and eBGP peers](#ibgp-and-ebgp-peers). A peer never gets its
own address as next hop from `set next-hop` or for our own routes (RFC 4271
5.1.3): it gets ours. Inbound, the new next hop is tracked as a received one
is: unreachable, or one of our own addresses, and the path is not used.

```
bgp prefix-list VIA_FW seq 10 permit 203.0.113.0/24
bgp route-policy OUT2 seq 10 permit match prefix-list VIA_FW set next-hop 10.0.0.254
bgp route-policy OUT2 seq 20 permit set next-hop self
bgp peer filter 10.0.0.4 out route-policy OUT2
```

An AS-path regex runs on the AS numbers as text, separated by spaces;
`_` matches a boundary (start, end or a space). Confederation segments are
not part of it. `set community none`
removes every community; `add` / `delete` change them.

**Long-Lived Graceful Restart, helper (RFC 9494).** VPP sends the LLGR
capability with no address family. When a peer that has LLGR for IPv4 or IPv6
unicast restarts and its Graceful Restart time ends (or it has no GR), its
routes stay for its long-lived stale time with the LLGR_STALE community:
they are used only when there is no other path (flag `L` in `show bgp
rib` and `show bgp ipv6`) and are sent only to peers that have LLGR. Routes
with NO_LLGR are removed. IPv4 and IPv6 each have their own time. EVPN routes go when the restart time ends.

**ADD-PATH for IPv4 and IPv6 unicast (RFC 7911).** `bgp peer add-path <ip>
ipv4-unicast|ipv6-unicast receive|send|both|disable`. Receive: every path of
a peer is kept by its path ID. Send: every usable path goes to the peer with
its own path ID, not only the best one. For IPv6 the path IDs are in
MP_REACH_NLRI and MP_UNREACH_NLRI; `show bgp ipv6` shows `id:<n>`.

**IPv6 unicast (RFC 4760, RFC 2545).** `bgp peer ipv6-unicast <ip> on`
negotiates the family, on an IPv4 or IPv6 session. Received IPv6 prefixes are
kept one path per peer, the best one is installed in the IPv6 main table (`bgp
ipv6-unicast install on|off`), through the global next hop, or the link-local
one through the interface towards the peer. `bgp ipv6-unicast network
<prefix>` announces a prefix; our next hop is `bgp ipv6-unicast next-hop
<ip6>` (the peer's `update-source`, when that has an IPv6 address, goes
before it), or (`auto`) the session's own IPv6 address, or else the first one of
the interface towards the peer. Filters and route-policies apply as for IPv4
(`bgp peer filter <ip> ipv6-unicast …`). Route reflection works as for IPv4
(ORIGINATOR_ID, CLUSTER_LIST, the same clients and cluster ID), and so does
RPKI validation. `bgp ipv6-unicast maximum-paths <1-64> [relax]` installs
equal paths with the best one, by the IPv4 rules (see ECMP); `show bgp ipv6`
marks them `M`. ADD-PATH and soft reconfiguration inbound work as for IPv4.

**IPv6 peers.** A peer's address can be IPv6; everything set per peer works
the same, with GTSM on the hop limit. Which routes a session carries doesn't
depend on its own address family. On an IPv6 session our next hop for IPv4
routes is the IPv4 address of the interface towards the peer; without one,
IPv4 routes of ours are not sent (a warning in the log). EVPN next hops are
the VTEPs as always. Link-local peer addresses are not supported.

**Extended Next Hop (RFC 8950).** `bgp peer extended-nexthop <ip> on`:
IPv4 routes can come with an IPv6 next hop (in MP_REACH_NLRI). They are
installed through that next hop; they are not next-hop tracked. To other
peers they go with our IPv4 address as next hop.

<a id="tcp-authentication"></a>
**TCP authentication.** `bgp peer password <ip> <secret>|none` protects the
session with TCP-MD5 (RFC 2385), `bgp peer tcp-ao <ip> send-id <n> recv-id <n>
[algorithm hmac-sha-1-96|aes-128-cmac-96] secret <secret>` with TCP-AO (RFC
5925). Add a second TCP-AO key, then delete the first (`… del`), to change
keys without a reset. Both need a VPP with TCP authentication (after 26.10:
commit 865f16555 of December 2026); on others the commands are refused, and
`bgp_get_features` says so (`tcp_auth`). MD5 also needs VPP's OpenSSL crypto
engine. In the settings of a peer group with a listen range they protect the
connections of its dynamic neighbors too. A peer you add yourself and a more
specific listen range do not get the keys of a range they are in. A secret is
never shown or logged by the plugin, but VPP's API trace,
when it is on, records `bgp_peer_tcp_key_add_del` as sent.

**Extended Messages (RFC 8654).** Always offered. When both ends have it,
messages other than OPEN and KEEPALIVE can be up to 65535 octets. A route
whose UPDATE is longer than the peer takes (a very long AS_PATH with many
route targets and communities) is not sent to that peer: it is withdrawn if the
peer had it, and a warning is logged.

**Shutdown communication (RFC 9003).** `bgp peer disable <ip> message
<text>` and `clear bgp session <ip> message <text>` put the text in the
Cease NOTIFICATION. A received one is logged and shown by `show bgp peer`.

**GTSM (RFC 5082).** `bgp peer ttl-security <ip> hops <n>` drops TCP
port-179 packets from the peer that arrive with a TTL below 256 − n (node
`bgp-gtsm` on the ip4-local arc of every interface, so it does not depend on
the route to the peer; IPv6: `bgp-gtsm6`, ip6-local; counter in `show
errors`). VPP's TCP sends with TTL 255.

**Confederations (RFC 5065).** `bgp confederation identifier <asn>` and
`bgp confederation peers <asn>...`; `bgp local-as` is the member AS. A peer
in another member AS of the confederation keeps LOCAL_PREF, MED and the next
hop, and gets our member AS in AS_CONFED_SEQUENCE. A peer outside gets the
identifier as our AS (also in the OPEN) and no confederation segments. The
segments do not count in the AS_PATH length; our member AS in them is a
loop; from a peer outside the confederation they are treat-as-withdraw.

**AS-path options.** `bgp peer remove-private-as <ip> on|all|off`: to that
eBGP peer, `on` removes the private AS numbers (64512–65534,
4200000000–4294967294) of a path made only of them, `all` removes them from
every path. `bgp peer local-as <ip> <asn> [dual-as] [prepend-inbound]`: the
AS used with the peer (from the next OPEN); `dual-as` puts our real AS after
it in paths sent; `prepend-inbound` puts it in front of received paths.

**Aggregation.** `bgp ipv4-unicast aggregate <prefix>/<len>
[summary-only]`: while a more specific prefix has a best path, we announce
the aggregate (ORIGIN IGP, our AS, our next hop, ATOMIC_AGGREGATE, AGGREGATOR
with our AS and router-id). With `summary-only` the more specific prefixes
are not sent to peers (they stay in the FIB). A learned route for the
aggregate's own prefix is sent only while the aggregate is not active; `bgp
announce` of that prefix is sent instead of both. `show bgp aggregates`.

**MRAI and batching.** `bgp peer mrai <ip> <s>` (default 0): a prefix is
advertised to the peer at most once per interval; changes within it are
held back and the latest state goes when it ends. Withdrawals are never held
back. Not applied with ADD-PATH send. The initial table (and a route refresh)
is packed: prefixes with the same attributes share an UPDATE.

**Route flap damping (RFC 2439).** `bgp ipv4-unicast dampening [half-life
<s>] [reuse <n>] [suppress <n>] [max-suppress <s>] | off` (defaults 900,
750, 2000, 3600). eBGP paths only: a withdrawal adds 1000 to the (peer,
prefix) penalty, an attribute change 500; the penalty halves every
half-life. Above `suppress` the path is not used (flag `d`) until the
penalty is below `reuse`. `show bgp dampening`, `clear bgp dampening`.

**RPKI origin validation (RFC 6811, RFC 8210).** `bgp rpki cache <ip>
[port <n>]` (default 323) connects to an RPKI-RTR cache, over IPv4 or IPv6: version 1, or 0
when the cache refuses 1; Serial Notify, refresh, retry and expire (also of a
cache that keeps its connection but does not answer) are
handled. After a Cache Reset the data we have is used until the new set is
complete, or until it expires. IPv4 and IPv6 Prefix PDUs are used.
`bgp rpki roa <prefix>/<len> max-length <n> origin-as <asn>` adds a static ROA, IPv4 or IPv6. Each IPv4
and IPv6 path gets a state: valid (flag `R`), invalid (`I`) or
not-found. With `bgp rpki reject-invalid on` invalid paths are not used.
Route-policies can `match rpki valid|invalid|not-found` (evaluated when the
route passes the policy). The states are recomputed whenever the VRP set
changes. `show bgp rpki [vrps]`, `show bgp rpki validate <prefix>/<len>
origin-as <asn>`.

**BMP (RFC 7854).** `bgp bmp station <ip> port <n>`, over IPv4 or IPv6. The station gets an
Initiation, a Peer Up for each Established peer (with both OPENs), then the
peers' routes: IPv4 and IPv6 unicast from the RIB as post-policy Route
Monitoring, EVPN from the Adj-RIB-In as pre-policy, with the path attributes
as received. An End-of-RIB per peer and negotiated AFI/SAFI follows each of
the three. At most about 1 MB of this is queued at a time, so the size of the
tables does not matter; updates received meanwhile are sent in between. Then
Peer Up / Peer Down (with the NOTIFICATION when there was one) as sessions
change, and every UPDATE received as pre-policy Route Monitoring. Deleting
the station sends a Termination. `show bgp bmp`. A Statistics Report
for each peer, after the tables and then every minute, has the number of routes
held from it, in all and by AFI/SAFI (Stat Types 7 and 9).
RPKI caches and BMP stations are TCP clients of a second session-layer
application, `bgp-aux` (`bgp_tcpc.c`).

**Not supported.**
- TCP MD5 (RFC 2385) and TCP-AO (RFC 5925) on VPP 26.10, whose TCP stack
  has neither. On a VPP that has them (master since 865f16555, for 27.02)
  they are supported: see [TCP authentication](#tcp-authentication).
- VPNv4 / VPNv6 (RFC 4364, RFC 4659), labeled unicast (RFC 8277),
  FlowSpec (RFC 8955).

### Advanced Configuration

#### Connection Modes

A peer is either **active** (the default) or **passive**:

- **Active**: VPP opens the TCP connection to the peer. A refused or failed
  connect is retried after `connect-retry` seconds (default 120), and an established session that fails reconnects with the
  idle-hold backoff (30 s, doubling up to 3600 s).
- **Passive**: VPP only waits for the peer to connect. Use it when the peer
  must initiate, for example a peer behind a firewall.

```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode active
vpp# bgp peer add remote 10.0.0.3 remote-as 65003 mode passive
vpp# bgp peer mode 10.0.0.3 active        # change it; applies from the next connection
```

Set it in the startup stanza with `mode active|passive`, or through the API
with `bgp_peer_add` (`mode`) and `bgp_peer_set_mode`. `show bgp peers`,
`show bgp peer <ip>` ("Session: eBGP (passive)") and `bgp_peer_config_dump`
show it.

#### Address families

Each peer has two address families, **IPv4 unicast** and **L2VPN EVPN**,
both on by default. They're the multiprotocol capabilities VPP offers in its
OPEN. A family is used only if both sides offer it (RFC 4760), and UPDATEs
for a family that wasn't negotiated are ignored. At least one family must
stay on.

```
vpp# bgp peer add remote 10.0.0.5 remote-as 65005 l2vpn-evpn off   # IPv4 only
vpp# bgp peer ipv4-unicast 10.0.0.2 off                            # EVPN only
vpp# clear bgp session 10.0.0.2                                    # renegotiate now
```

| Where | How |
|---|---|
| Startup stanza | `ipv4-unicast on\|off`, `l2vpn-evpn on\|off` |
| API | `bgp_peer_set_options` (`set_afi_ipv4_unicast`, `set_afi_l2vpn_evpn`, `set_afi_ipv6_unicast`) |
| `show bgp peer <ip>` | Configured and negotiated, e.g. "L2VPN EVPN: enabled, negotiated" |
| `bgp_peer_config_dump`, `bgp_peer_dump` | `afi_*` (configured), `cap_*` (negotiated) |

A change applies from the next OPEN.

#### iBGP and eBGP peers

A peer is **iBGP** when its remote AS equals the local AS (the per-peer
`local-as`, else the global one), and **eBGP** otherwise. `show bgp peer`
shows "internal link" or "external link", and `bgp_peer_dump` has
`is_ibgp`. The plugin follows RFC 4271 for each type:

| | eBGP | iBGP |
|---|---|---|
| AS_PATH we send | our AS, then the route's path | the route's path unchanged (empty for routes we originate) |
| LOCAL_PREF we send | not sent | the peer's `local-pref` (re-advertised routes keep theirs) |
| LOCAL_PREF we receive | ignored: the route gets the peer's `local-pref` | kept (100 when absent) |
| Leftmost AS check | on by default (`enforce-first-as`) | not applicable |
| AS loop (our AS in the path) | rejected unless `allowas-in` | rejected unless `allowas-in` |
| IPv4 next hop of re-advertised routes | our address | unchanged, unless `next-hop-self`; both: or as a route-policy sets it |
| IPv4 routes learned from the peer | sent to other peers | not sent to other iBGP peers (split horizon), except by route reflection |

Per-peer settings, on `bgp peer add` or changed later with `bgp peer <setting>
<ip> <value>`, or several at once with `bgp peer set <ip>`:

| Setting | Default | Meaning |
|---|---|---|
| `local-pref <n>` | 100 | Sent to an iBGP peer; given to routes from an eBGP peer |
| `next-hop-self [on\|off]` | off | IPv4 and IPv6 routes to this peer carry our address as next hop: that of `update-source`, else the session's (EVPN next hops are always the VTEP) |
| `enforce-first-as on\|off` | on | eBGP: a path must start with the peer's AS |
| `allowas-in <0-10>` | 0 | How many times our AS may appear in a received path |

```
vpp# bgp peer add remote 10.0.0.9 remote-as 65000 local-pref 200 next-hop-self
vpp# bgp peer allowas-in 10.0.0.2 1
vpp# bgp peer set 10.0.0.2 enforce-first-as off allowas-in 1       # both
```

A route that fails the AS loop or leftmost-AS check is **treated as
withdrawn** (RFC 7606), not a session reset: the routes in that UPDATE are
removed if they were accepted before, logged, and counted, of every address
family, in "AS_PATH rejected" (`show bgp peer`) and `as_path_rejected` (`bgp_peer_dump`).

**Path loops.** A received path is a loop, and is not used, when:

- the AS_PATH holds one of our ASes more times than `allowas-in` allows: the
  session's AS (a per-peer `local-as`), our global AS (a path from a
  `local-as` peer that went through us) or the confederation ID, in a
  sequence or a set (RFC 4271 9.1.2);
- the confederation segments hold our member AS (RFC 5065);
- ORIGINATOR_ID is our router-id or CLUSTER_LIST holds our cluster ID
  (RFC 4456, from iBGP peers);
- an EVPN route's next hop is our own VTEP (the VNI's originator address or
  the router-id): no tunnel is made to ourselves, and the route is counted in
  `show bgp limits` ("to our own VTEP").

An IPv4 or IPv6 path is never sent back to the peer it came from, and an
iBGP path goes to iBGP peers only by route reflection. Received EVPN routes
are not passed on to other peers: only our own are sent.
A changed inbound setting applies to UPDATEs received from then on; use
`clear bgp soft <ip> inbound` to have the peer re-send. A changed
`next-hop-self` or `local-pref` is sent to the peer at once: its routes are
sent again, without a session reset.

Route reflection, confederations, 4-octet AS numbers, GTSM and the AS-path
options are described in [BGP-4 protocol features](#bgp-4-protocol-features).
There is no `ebgp-multihop`: VPP's TCP sends with TTL 255, so an eBGP peer
does not have to be directly connected.

#### Session source address (update-source)

By default VPP sources the TCP session from the address of the interface
the route to the peer leaves by: the signaling interface. To source it from
a loopback (or any other interface), for example when peering between
loopbacks:

```
vpp# create loopback interface
vpp# set interface ip address loop0 10.255.0.1/32
vpp# set interface state loop0 up
vpp# bgp peer add remote 10.255.0.2 remote-as 65002 update-source loop0
vpp# bgp peer update-source 10.255.0.2 10.255.0.1   # or by address
vpp# bgp peer update-source 10.255.0.2 none         # back to the default
```

- **Source address:** the address, or the interface's first address of the
  peer's family. It's looked up at every connect, so the interface can get its
  address after the peer is configured. Until there is one (or while the
  address given is not on an interface of ours that is up), the connect is
  retried and a warning is logged. An address must be of the peer's family.
- **Next hop:** it is also our address wherever we announce ourselves as next
  hop: `next-hop-self`, `set next-hop self` in a route-policy, routes to eBGP
  peers, aggregates and redistributed routes. An interface gives its IPv4
  address to IPv4 routes and its IPv6 address to IPv6 routes, whatever the
  session runs over; without one, the session's address is used. EVPN routes
  keep the VTEP.
- **Changes:** a new `update-source`, or a new address on its interface, is
  the next hop within a second: the routes are sent again without a session
  reset. The session itself moves to it at the next connect
  (`clear bgp session <ip>`).
- **Egress:** packets still leave through the interface the FIB route to
  the peer resolves to. The peer needs a route back to the loopback address.
- **Precedence:** `local <ip>` (a fixed source address) takes precedence over
  `update-source`.
- **Where it shows:** "Source: update-source loop0 (10.255.0.1)" in
  `show bgp peer`, with "Next hop self: 10.255.0.1" below it. In the API:
  `update_source_sw_if_index` and `update_source_addr` in
  `bgp_peer_config_dump`; `source_addr`, `next_hop_self_ip4` and
  `next_hop_self_ip6` in `bgp_peer_dump`. Set it with `bgp_peer_set_options`
  (`set_update_source` with `update_source_addr`, or
  `update_source_sw_if_index`, where ~0 clears it).
- **Startup config:** `update-source loop0` in the peer stanza waits for
  loop0 to exist.
- **Interface deleted:** the session ends when the hold time does, and VPP
  does not connect from another address: "Source: update-source a deleted
  interface (no address)". A new interface is not taken for the old one, even
  with the same name: set `update-source` again. A VNI whose `originator`
  interface is deleted uses the router-id.

`interface <if>` on `bgp peer add` is different: it binds the connection to
that interface for the route lookup. It doesn't choose the source address.

#### Specify Local Address
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 local 10.0.0.1
```
The TCP session is sourced from 10.0.0.1, which must be an address of this
VPP.

### Monitoring

#### View BGP Peers

View BGP peers with session state:
```
vpp# show bgp peers
```

**Recv/Adv** is, per family and now, the peer's paths in the RIB (after the
inbound filters) / the routes the peer has from us (ours, aggregates and
learned ones, after split horizon and the outbound filters). **EVPN Imp/Adv** is
the peer's EVPN paths we import / our EVPN routes it has. In the last EVPN
column:
- **accepted:** routes stored;
- **filtered:** stored but not imported (no matching VNI or route target);
- **dropped:** refused by a limit, cumulative.

```
BGP Peers
  Remote Address   Remote AS   Local AS    Mode     State        Uptime         IPv4 Recv/Adv  IPv6 Recv/Adv  EVPN Imp/Adv   EVPN Acc/Filt/Drop  Hold/Keep
  10.0.0.2         65002       65001       Active   Established  1d5h24m30s     0/3            0/0            8180/40        8192/12/0           90/30
  2001:db8::3      65003       65001       Passive  Idle         -              0/0            0/0            0/0            0/0/1500            0/0
```

The address column is as wide as the longest peer address. Times are
shown as `1d5h24m30s` in every command, from the first unit that is not 0
(`5m0s`, `12s`); the API has them in seconds.

`show bgp peer <addr>` adds:
- address families, policy, protection (graceful restart, GTSM, TCP
  authentication, BFD);
- time in state, hold and reconnect timers, the last NOTIFICATION and the
  next backoff;
- advertised and negotiated capabilities, including ADD-PATH;
- route counters: EVPN received, withdrawn, accepted, imported, filtered and
  dropped per reason; IPv4 received, withdrawn and in RIB;
- the peer's max-routes.

#### View the RIB

```
vpp# show bgp rib                                # IPv4 and IPv6 unicast
vpp# show bgp rib ipv4-unicast                   # one family (or ipv6-unicast)
vpp# show bgp rib 10.1.0.0/16                    # this prefix and more specific ones
vpp# show bgp rib 2001:db8::5                    # the prefixes that cover an address
vpp# show bgp rib ipv6-unicast peer 10.0.0.2     # what one peer sent
vpp# show bgp rib 10.1.0.0/16 detail             # why each path is the best, or not
```

Two columns say how old a path is:
- **Age:** since the peer sent the path, or last changed it. Sending it again
  unchanged (a route refresh, for example) does not restart it.
- **Installed:** how long the path has been in the FIB, `-` when it is not. It
  restarts when the path leaves the FIB or gets another next hop.

```
  Prefix              Next Hop         Source     Local Pref  Flags   Peer             MED         Age            Installed      AS Path; Other
  10.1.0.0/16         10.0.0.2         peer       100         VBAF    10.0.0.2         0           1d5h24m30s     1d5h24m30s     65002; table:0
  10.1.0.0/16         10.0.0.3         peer       100         V       10.0.0.3         0           12m4s          -              65003 65010
```

#### MACs of the L2 FIB and MAC Mobility

Every second the L2 FIB of each bridge domain mapped to a VNI is read. The
MACs on local ports (not tunnels, not BVIs) are announced as Type 2 routes:
- **Learned or added** (`l2fib add <mac> <bd> <port>`): to every L2VPN EVPN
  peer.
- **Static** (`l2fib add <mac> <bd> <port> static`): only to the peers with
  `bgp peer redistribute <addr> static`, as for static IPv4 and IPv6 routes.
  Turning it on or off announces or withdraws them at once.

A MAC that leaves the L2 FIB is withdrawn. MAC Mobility (RFC 7432 15)
decides between our MAC and the remote paths for it:
- A MAC that is first seen here while a remote path has it (the host moved
  here) is sent with that path's sequence + 1, so the remote PEs move it to us.
- A remote path wins over ours when it is sticky, has a higher sequence (the
  host moved there), or has the same sequence from a lower VTEP. A learned
  MAC then moves to the tunnel and ours is withdrawn. A static MAC is
  withdrawn too, but its L2 FIB entry is the operator's and stays; it is
  announced again, above the remaining sequence, when no remote path wins.
- A remote sticky path is programmed static: local learning does not move it.
- The entries BGP programmed itself (a remote MAC on our attachment to its
  ES) are not announced again.

`show bgp l2vpn evpn paths mac <mac>` says which side wins and why.

Duplicate MACs (RFC 7432 15.1): each move raises the MAC's sequence. A MAC
whose sequence goes up more than 5 times in 180 seconds (two hosts with one
MAC, or a loop) is frozen. Our route for it is withdrawn and not sent, and
received routes for it no longer move it in the L2 FIB. It stays frozen until
it is released:

```
vpp# bgp l2vpn evpn dup-mac-detection max-moves 5 time 180   # the default; or disable
vpp# show bgp l2vpn evpn dup-mac                             # frozen and watched MACs
vpp# clear bgp l2vpn evpn dup-mac [vni <n>] [mac <mac>] [all]
```

In startup.conf: `bgp { dup-mac-detection { max-moves 5 time 180 } }`. API:
`bgp_evpn_set_dup_mac_detection`, `bgp_evpn_get_dup_mac_detection`,
`bgp_evpn_dup_mac_dump`, `bgp_evpn_dup_mac_clear`.

#### Why a path is the best, or not

`detail` adds a line under each path: the step of the decision process
(RFC 4271 9.1.2.2) where it differs from the path it is compared with, and
both values. The best path is compared with the one that would be best
without it; any other path with the best one, or, when it lost on MED, with
the path of the same neighbouring AS that has the lower MED.

```
vpp# show bgp rib 10.1.0.0/16 detail
  Prefix              Next Hop         Source     Local Pref  Flags   Peer             MED         Age            Installed      AS Path; Other
  10.1.0.0/16         10.0.0.2         peer       100         VBAF    10.0.0.2         0           3m12s          3m12s          65002; table:0
    best: lower router ID than the path from 10.0.0.3 (1.1.1.1 vs 1.1.1.2)
  10.1.0.0/16         10.0.0.3         peer       100         V       10.0.0.3         0           3m10s          -              65003
    not best: higher router ID than the path from 10.0.0.2 (1.1.1.2 vs 1.1.1.1)
  10.1.0.0/16         10.0.0.4         peer       100         VU      10.0.0.4         0           1m2s           -              65004
    not used: next hop 192.0.2.77 is not reachable
```

The steps, in order: our own route; not long-lived stale (RFC 9494);
higher local-pref; shorter AS path; better origin; lower MED (same
neighbouring AS only); eBGP before iBGP; lower router ID (or ORIGINATOR_ID);
shorter cluster list; lower peer address; lower path ID. IPv6 puts our own
route after local-pref and has no long-lived stale, cluster list or path ID
step. A path that is not compared says why: flap damping, RPKI invalid with
`reject-invalid` on, a next hop that is not reachable or resolves through
the prefix itself, or no routing table that imports it. A multipath says so
first.

EVPN, in `show bgp l2vpn evpn paths` (always) and `show bgp l2vpn evpn rib
detail`:
- **Not imported:** the reason (no route target in the VNI's import set, no
  bridge domain for the VNI, the other encapsulation, ...).
- **MAC/IP (Type 2):** the step of RFC 7432 15 where it differs: a static
  (sticky) MAC, a higher MAC Mobility sequence, a lower VTEP, then the peer
  and path ID. A MAC on a local port of ours, sent with a higher sequence,
  wins over every remote path. The best path also says when it is not
  programmed, when the MAC is on our attachment to its ES, or which other PE
  of the ES it is sent to (aliasing).
- **Multicast (Type 3):** the flood tunnel it gives, or why there is none.
- **IP prefix (Type 5):** whether it is in the VNI's FIB.
- **Ethernet A-D (Type 1), Ethernet segment (Type 4):** what it is used for.

The API has the same text in `reason`: `bgp_route_dump` (RIB view) and
`bgp_evpn_route_dump`.

For EVPN, `show bgp l2vpn evpn paths` and `show bgp l2vpn evpn dataplane` say
"installed for", for the MAC, the flood tunnel or the prefix. The API has `age`
and `installed_for`, in seconds.

The arguments can be combined. `show bgp ipv6` is the IPv6 part alone.

#### EVPN state

```
vpp# show bgp l2vpn evpn rib [<search>] [detail] # stored routes: imported / best / stale, and why
vpp# show bgp l2vpn evpn paths <search>          # every path of the routes, see below
vpp# show bgp l2vpn evpn dataplane [summary | vni <n> | bridge-domain <id>]     # programmed tunnels, MACs, prefixes
vpp# show bgp l2vpn evpn es                      # local ES: members, DF / non-DF
vpp# show bgp l2vpn evpn limits                  # limits, drops, per-VNI counts, free heap
vpp# show bgp l2vpn evpn auto-rt                 # route targets each VNI imports and sends
vpp# show bgp l2vpn evpn dup-mac                 # duplicate MACs (RFC 7432 15.1)
vpp# show bgp startup-config                     # bgp { } entries and their status
vpp# show bgp config                             # the configuration now, as commands
```

#### Search EVPN routes

```
show bgp l2vpn evpn paths vni 5000                        # everything in a VNI
show bgp l2vpn evpn paths bridge-domain 100               # the same, by its bridge domain
show bgp l2vpn evpn paths route-target 65000:5000         # *:5000 = under any AS
show bgp l2vpn evpn paths rd 10.0.0.1:5000
show bgp l2vpn evpn paths prefix 10.9.0.0/16              # or an IPv6 prefix
show bgp l2vpn evpn paths mac 02:00:00:15:00:01
```

| Search | Matches |
|---|---|
| `mac <mac>` | Type 2 routes of the MAC, with and without an IP |
| `ip <ip>` | Type 2 routes with that IP, IPv4 or IPv6 |
| `prefix <prefix>/<len>` | Type 5 prefixes inside it, itself included, and Type 2 IPs inside it |
| `multicast [<originator>]` | Type 3 routes |
| `type <1-5>` | One route type |
| `vni <n>` | Routes of the VNI |
| `bridge-domain <id>` (or `bd`) | Routes of the VNI the bridge domain is mapped to. Without a mapping: the VNI of the same number, unless it is another bridge domain's |
| `route-target <rt>` (or `rt`) | Routes that carry it; `*:<n>` under any AS |
| `rd <rd>` | `<AS>:<n>` or `<address>:<n>` |
| `peer <addr>` | Routes from the peer, without our own |

Several of them together narrow the search. `show bgp l2vpn evpn rib` takes the
same arguments and prints one line for each received route. `paths` has every
path from every peer, and our own routes with the route targets they are sent
with:

```
vpp# show bgp l2vpn evpn paths mac 02:00:00:15:00:01 vni 5000
MAC 02:00:00:15:00:01, VNI 5000, bridge domain 100: 3 path(s)
  Forwarding: vxlan_tunnel0 to VTEP 9.15.0.2, installed for 1d5h24m30s
  Peer 10.32.32.2: best: higher MAC Mobility sequence than the path from 10.32.32.2 (7 vs 1)
    RD 9.15.0.2:1, Ethernet tag 0, VTEP 9.15.0.2, IP 10.15.0.1, sequence 7
    Route targets: 65000:5000; received 1d5h24m30s ago
  Peer 10.32.32.2: not best: lower MAC Mobility sequence than the path from 10.32.32.2 (1 vs 7)
    RD 9.15.0.1:1, Ethernet tag 0, VTEP 9.15.0.1, sequence 1
    Route targets: 65000:5000; received 1d5h24m30s ago
  Peer 10.32.32.2: not imported: no route target is in the VNI's import set
    RD 9.15.0.1:3, Ethernet tag 0, VTEP 9.15.0.1, sequence 0
    Route targets: 65123:1; received 1d5h24m30s ago
1 route(s), 3 path(s)
```

- **Grouping:** Type 2 paths are grouped by VNI and MAC, because VPP has one
  L2 FIB entry per MAC, whatever the IP. Type 3 paths are grouped by VNI and
  originator, Type 5 by VNI and prefix, Types 1 and 4 by Ethernet segment.
- **Forwarding** is what VPP uses for the MAC now. The VTEP can differ from
  the best path's when the MAC is on a multihomed segment (aliasing); a local
  MAC shows its port.
- **Ours** marks our own routes: `configured`, or `learned on a local port`.
  `peer` leaves them out.
- **Type 3:** `floods to` names the tunnel in the VNI's flood list.

What VPP has programmed for a VNI (tunnels, MACs, prefixes, MPLS labels):
```
vpp# show bgp l2vpn evpn dataplane bridge-domain 100
```

The API has the same lookups. From Python, the routes and paths of bridge
domain 100, its tunnels and its MACs:
```python
vpp.api.bgp_evpn_route_dump(use_bd=True, bd_id=100)      # or vni=5000
vpp.api.bgp_evpn_route_dump(use_bd=True, bd_id=100, source=2)  # ours only
vpp.api.bgp_evpn_tunnel_dump(use_bd=True, bd_id=100)
vpp.api.bgp_evpn_mac_dump(use_bd=True, bd_id=100)
```

#### View Advertised Routes

Show the routes a specific peer has from us: our own prefixes, aggregates and
the learned routes passed on to it (with ADD-PATH, each path and its ID):
```
vpp# show bgp routes advertised to 10.0.0.2
```

One or more address families (default: all three):
```
vpp# show bgp routes advertised to 10.0.0.2 ipv4-unicast
IPv4 Unicast Routes advertised to 10.0.0.2
  Prefix              Next Hop         Local Pref  Origin
  10.1.0.0/24         10.1.0.1         100         IGP
  10.2.0.0/24         10.2.0.1         100         IGP
  Total: 2 route(s)

vpp# show bgp routes advertised to 10.0.0.2 ipv6-unicast l2vpn-evpn
```

`show bgp routes` lists our own routes, with the same arguments. `vni <n>` or
`bridge-domain <id>` shows only the EVPN routes of one VNI:
```
vpp# show bgp routes bridge-domain 100
```

#### View Received Routes

The IPv4 and IPv6 routes a peer sent, before the filters (`ipv6-unicast` for
IPv6). They are kept only with soft reconfiguration inbound:
```
vpp# bgp peer soft-reconfiguration 10.0.0.2 inbound
vpp# show bgp routes received from 10.0.0.2 ipv4-unicast
IPv4 Unicast Routes (before filters) received from 10.0.0.2
  Prefix              Next Hop         Local Pref  Origin
  192.168.1.0/24      10.0.0.2         100         IGP
  Total: 1 route(s)
```

IPv6 routes are shown after the filters, with `show bgp rib ipv6-unicast peer
<addr>`. EVPN routes are always kept; show them with
`show bgp l2vpn evpn rib peer <addr>`.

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

The session sends a Cease/Administrative Reset NOTIFICATION, goes to Idle
(the peer's routes are removed), and an active-mode peer reconnects after
5 seconds. This works in every state, including a session stuck in Connect,
OpenSent or OpenConfirm.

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

All sessions return to Idle state, and active-mode peers reconnect after
5 seconds.

#### Session Timers

Every state of the session state machine that waits on the peer has a timer,
so a session cannot stay stuck:

| State | Timer | On expiry |
|---|---|---|
| Connect | connect-retry (default 120s) | Abandon the TCP connect, retry |
| Active (passive peer, TCP up), OpenSent | 240s initial hold time | NOTIFICATION Hold Timer Expired, Idle |
| OpenConfirm, Established | Negotiated hold time (0 = none) | NOTIFICATION Hold Timer Expired, Idle |

After a fault, an active-mode peer reconnects after an idle-hold delay: 30s,
doubling on each further fault up to 3600s. This delay and connect-retry are
shortened by a random 0 to 25% (RFC 4271 section 10), so that two routers do
not stay in step. The idle-hold delay resets once the session has stayed Established for that long. `clear bgp session` and
`bgp peer enable` reset it too. A message that is not valid in the current
state (for example KEEPALIVE in OpenSent) gets an FSM Error NOTIFICATION
(RFC 6608 subcodes) and the session goes to Idle.

Timers are set per peer:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 hold-time 90 connect-retry 30
```

`show bgp peer <addr>` shows the time in the current state, when the hold
timer or reconnect fires, the last NOTIFICATION, and the next backoff.

**Use Cases**:
- **Troubleshooting**: Force reconnection to verify session establishment
- **Graceful reload**: Clear sessions before applying configuration changes
- **Testing**: Reset specific peer sessions without affecting others
- **Maintenance**: Disconnect from a peer that's sending corrupted data

## Binary API

Everything the CLI can set or show is in the VPP binary API (`bgp_evpn.api`,
version 1.0.0), so a control plane can drive the plugin without the CLI. A
test (api `test_13`) fails when a CLI command has no API message. Only
debugging details are left to the CLI: the text of `show bgp memory trace`, and
the RTR and BMP message counters.

Peer addresses are `vl_api_address_t` (IPv4 or IPv6). Use the
`bgp_evpn.api.json` of the plugin you run.

**Same behaviour as the CLI.** Each configuration message calls the same
plugin operation (`bgp_ctl_*`) as the matching CLI command and the
`bgp { }` startup stanza. The three can't behave differently.

**Errors.** A failed call returns `retval`:

| `retval` | Meaning |
|---|---|
| `VNET_API_ERROR_NO_SUCH_ENTRY` | Something wasn't found. |
| `VNET_API_ERROR_VALUE_EXIST` | It already exists. |
| `VNET_API_ERROR_INVALID_VALUE` | Anything else. |

The reason is logged and returned by `bgp_get_last_error`.

| Area | Messages |
|---|---|
| Global | `bgp_enable_disable`, `bgp_set_local_as`, `bgp_set_router_id`, `bgp_get_config` (every global setting), `bgp_get_last_error` |
| Peers | `bgp_peer_add` (every option, including timers, ADD-PATH, max-routes, soft-reconfig, enable), `bgp_peer_del`, `bgp_peer_enable_disable` and `bgp_peer_clear` (each with an optional shutdown message), `bgp_peer_set_mode`, `bgp_peer_set_soft_reconfig`, `bgp_peer_soft_in`, `bgp_peer_soft_out`, `bgp_peer_route_refresh` |
| Peer iBGP / eBGP, source, address families | `bgp_peer_set_options` (local-pref, next-hop-self, enforce-first-as, allowas-in, update-source, ipv4-unicast / l2vpn-evpn / ipv6-unicast; only the fields flagged `set_*` change) |
| Peer settings | `bgp_peer_set_redistribute` (connected, static), `bgp_peer_set_add_path` and `bgp_peer_set_max_routes` (per address family), `bgp_peer_set_filter` (prefix-list, community-list, route-policy; in or out), `bgp_peer_set_bfd`, `bgp_peer_set_graceful_restart`, `bgp_peer_set_ttl_security`, `bgp_peer_set_extended_nexthop`, `bgp_peer_set_route_reflector_client`, `bgp_peer_set_remove_private_as`, `bgp_peer_set_local_as`, `bgp_peer_set_mrai` |
| Peer settings, read back | `bgp_peer_config_dump`: every setting of a peer |
| Global settings | `bgp_set_limits` (routes, tunnels, free memory), `bgp_set_max_paths` (IPv4 or IPv6), `bgp_set_memory_size`, `bgp_set_cluster_id`, `bgp_set_confederation_id`, `bgp_confederation_peer_add_del`, `bgp_clear_rib` |
| eBGP policy | `bgp_set_ebgp_requires_policy` (RFC 8212) |
| What BGP holds | `bgp_family_dump`: per address family, peers, routes, paths, best, installed and ours; EVPN by route type |
| Features | `bgp_get_features`: EVPN dataplane present (vxlan loaded) or speaker only; TCP authentication |
| TCP authentication | `bgp_peer_tcp_key_add_del`, `bgp_peer_tcp_key_dump` (without the secrets) |
| Peer state | `bgp_peer_dump`: state, iBGP or eBGP, source and next-hop addresses, timers, last NOTIFICATION, negotiated capabilities, and EVPN received / withdrawn / accepted / imported / filtered / dropped-per-reason, plus IPv4 counts |
| Our prefixes | `bgp_prefix_add_del` (IPv4, with a next hop and routing table, or IPv6), `bgp_prefix_dump` (with their source) |
| IPv4 | `bgp_ipv4_table_add_del`, `bgp_ipv4_table_dump`, `bgp_ipv4_aggregate_add_del` / `_dump`, `bgp_ipv4_set_dampening`, `bgp_clear_dampening` |
| IPv6 | `bgp_ipv6_set_options` (next hop, install) |
| Policy | `bgp_prefix_list_entry_*`, `bgp_community_list_entry_*`, `bgp_as_path_list_entry_*`, `bgp_route_policy_entry_*` (each `add_del` and `dump`), `bgp_policy_del` (a whole list) |
| RPKI, BMP | `bgp_rpki_cache_add_del` / `_dump`, `bgp_rpki_roa_add_del` / `_dump`, `bgp_rpki_vrp_dump`, `bgp_rpki_validate` (each IPv4 and IPv6), `bgp_rpki_set_reject_invalid`, `bgp_bmp_station_add_del` / `_dump` |
| EVPN VNIs | `bgp_evpn_vni_add_del` (originator; route-map keep / set / clear; encapsulation keep / VXLAN / MPLS, label), `bgp_evpn_l3vni_add_del`, `bgp_evpn_vni_dump` (with encapsulation, label, route and drop counts) |
| EVPN policy | `bgp_evpn_route_map_rt_add_del` (AS2 / AS4 / IPv4 / wildcard RTs, import / export / both), `bgp_evpn_route_map_del`, `bgp_evpn_route_map_dump`, `bgp_evpn_set_import_policy`, `bgp_evpn_set_auto_rt`, `bgp_evpn_set_dup_mac_detection`, `bgp_evpn_get_dup_mac_detection`, `bgp_evpn_dup_mac_dump`, `bgp_evpn_dup_mac_clear` |
| Multihoming | `bgp_evpn_es_add_del`, `bgp_evpn_es_dump` (DF state and algorithm, members), `bgp_evpn_es_set_df` |
| Our EVPN routes | `bgp_evpn_mac_ip_add_del`, `bgp_evpn_imet_add_del`, `bgp_evpn_prefix_add_del` (IPv4 or IPv6), `bgp_evpn_announce_bd` |
| Routes | `bgp_route_dump`: IPv4 and IPv6 paths with their attributes and state, by prefix, covered address and peer; or what a peer has from us, or sent before the filters |
| EVPN routes | `bgp_evpn_route_dump`: paths by VNI, bridge domain, type, MAC, IP, prefix, RD, route target, peer; received, ours or both |
| EVPN state | `bgp_evpn_tunnel_dump`, `bgp_evpn_mac_dump`, `bgp_evpn_fib_prefix_dump` (what is programmed, by VNI or bridge domain), `bgp_evpn_dataplane_summary` (counts) |
| Diagnostics | `bgp_peer_stats_dump` (IPv6 and advertised counts, drops, BFD, timers, graceful restart, shutdown messages), `bgp_dampening_dump`, `bgp_get_memory`, `bgp_set_memory_trace`, `bgp_startup_config_dump`, `bgp_config_dump` (the configuration now, as CLI commands) |
| Events | `want_bgp_peer_state_change_events` → `bgp_peer_state_change_event`; `want_bgp_evpn_drop_events` → `bgp_evpn_drop_event` (first drop of an episode, then summaries at most every 10 s) |

Field naming follows VPP conventions:
- Set messages carry the full state (for example `bgp_evpn_set_auto_rt`,
  `bgp_set_limits`, `bgp_peer_set_redistribute`). In `bgp_set_limits`, a
  limit that is left out is 0: no limit.
- Communities are numbers: `<as> << 16 | <value>`.
- Add/delete messages take `is_add`.
- Dumps take a 0.0.0.0 or :: address to mean all.
- No field is named after a Python keyword, so `vpp_papi` callers can pass
  every field by name.

Example with `vpp_papi`:

```python
import os
from vpp_papi import VPPApiClient
vpp = VPPApiClient()
vpp.connect("bgp-provisioner")

vpp.api.bgp_set_local_as(local_as=65000)
vpp.api.bgp_set_router_id(router_id="10.0.0.1")
vpp.api.bgp_enable_disable(enable=True)
vpp.api.bgp_set_limits(max_routes_per_bd=32768, max_routes=262144,
                       max_tunnels=8192, min_free_memory_mb=64,
                       max_ipv4_routes=262144, max_ipv6_routes=262144)
vpp.api.bgp_evpn_set_auto_rt(import_rt=True, any_as=True, export_rt=True,
                             template_as=0)
vpp.api.bgp_evpn_route_map_rt_add_del(
    is_add=True, name="DC2", direction=1,  # import
    rt={"type": 0, "any_as": False, "global_admin": 65099, "local_admin": 100})
vpp.api.bgp_evpn_vni_add_del(is_add=True, vni=5000, bd_id=100,
                             originator_sw_if_index=loop0, route_map_op=1,
                             route_map="DC2")
vpp.api.bgp_peer_add(remote_addr="10.0.0.2", remote_as=65001, mode=0,
                     hold_time=90, add_path=1, max_routes=100000,
                     enable=True)

# IPv4: our connected and static routes to the peer, one prefix only from it
vpp.api.bgp_peer_set_redistribute(remote_addr="10.0.0.2", connected=True,
                                  static_routes=True)
vpp.api.bgp_prefix_list_entry_add_del(is_add=True, name="CUST", seq=10,
                                      permit=True, prefix="100.64.0.0/16",
                                      le=24)
vpp.api.bgp_peer_set_filter(remote_addr="10.0.0.2", inbound=True, type=0,
                            name="CUST")

vpp.api.want_bgp_evpn_drop_events(enable=True, pid=os.getpid())
for p in vpp.api.bgp_peer_dump(remote_addr="0.0.0.0"):
    print(p.remote_addr, p.state, p.evpn_accepted, p.evpn_filtered,
          sum(p.evpn_dropped))
```

`test_bgp_api.py` provisions all of this through the API and checks it
through the dumps and the CLI.

## CLI Reference

| Command | Purpose |
|---|---|
| `bgp enable` / `bgp disable` | Start / stop BGP. Disable removes everything BGP programmed. |
| `bgp local-as <asn>`, `bgp router-id <ip>` | Global identity. Peers without their own local-as use the global AS, also after it changes: their sessions then restart (Cease 6/6). |
| `bgp peer add remote <ip> remote-as <asn> [local-as <asn>] [local <ip>] [update-source <ip>\|<if>] [interface <if>] [mode active\|passive] [hold-time <s>] [connect-retry <s>] [local-pref <n>] [next-hop-self] [enforce-first-as on\|off] [allowas-in <0-10>]` | Add a peer. It doesn't need a route yet: a missing route is a warning, and the session connects once there is one. iBGP if remote-as = local AS. |
| `bgp peer set <ip> [local-pref <n>] [next-hop-self [on\|off]] [enforce-first-as on\|off] [allowas-in <0-10>] [update-source <ip>\|<if>\|none] [ipv4-unicast on\|off] [l2vpn-evpn on\|off]` | Change iBGP / eBGP settings, the session source and address families |
| `bgp peer local-pref\|next-hop-self\|enforce-first-as\|allowas-in\|update-source\|ipv4-unicast\|l2vpn-evpn <ip> <value>` | One of these settings, without `set` |
| `bgp peer connect\|enable\|disable\|delete <ip>` | Peer lifecycle |
| `bgp peer mode <ip> active\|passive` | Change the connection mode |
| `bgp peer add-path <ip> l2vpn-evpn receive\|send\|both\|disable` | ADD-PATH, applied on the next session |
| `bgp peer max-routes <ip> <n> [warning-only] [l2vpn-evpn\|ipv4-unicast\|ipv6-unicast]` | Per-peer route limit of a family (EVPN by default) |
| `bgp peer soft-reconfiguration <ip> inbound [no]` | Keep the IPv4 and IPv6 Adj-RIB-In |
| `bgp peer redistribute <ip> [connected] [static] [no]` | IPv4 redistribution, to this peer only |
| `bgp peer default-originate <ip> [ipv4-unicast\|ipv6-unicast] [off]` | Send the peer a default route of ours |
| `bgp peer-group <name> remote-as <asn> [<bgp peer add options>]` | Add a peer group, or change its options |
| `bgp peer-group <name> config\|unconfig <setting>` | A setting for the group and its members |
| `bgp peer-group <name> member <ip> [del]` | Add or delete a member |
| `bgp peer-group <name> del` | Delete a peer group |
| `bgp listen range <prefix> peer-group <name> [limit <n>] [del]` | Dynamic neighbors from a prefix |
| `show bgp peer-groups` | Peer groups, members and listen ranges |
| `clear bgp session <ip>`, `clear bgp sessions all` | Reset sessions (reconnect after 5 s) |
| `clear bgp soft <ip> inbound\|outbound` | Re-evaluate a peer's routes; send it ours again |
| `bgp send route-refresh <ip> [ipv4-unicast\|ipv6-unicast\|l2vpn-evpn]` | Ask a peer to re-send |
| `bgp announce <prefix>/<len> [next-hop <ip>] [table <id>] [del]` | Announce or withdraw an IPv4 prefix |
| `bgp ipv4-unicast table <id> [route-map <name\|none>] [install on\|off] [advertise on\|off] [del]` | Import, install and advertise policy of a routing table |
| `bgp ipv4-unicast maximum-paths <1-64> [relax]` | ECMP: paths per prefix in the FIB |
| `bgp peer bfd <ip> on\|off [interval <ms>] [multiplier <n>]` | BFD to the peer |
| `bgp peer graceful-restart <ip> [on\|off] [restart-time <s>] [stale-time <s>]` | Graceful Restart (helper) |
| `bgp prefix-list <name> seq <n> permit\|deny <prefix/len> [ge <n>] [le <n>]`, `bgp prefix-list <name> [seq <n>] del` | Prefix-list |
| `bgp community-list <name> seq <n> permit\|deny <asn:val>... \| any`, `… del` | Community-list |
| `bgp peer filter <ip> [ipv4-unicast\|ipv6-unicast] in\|out prefix-list\|community-list\|route-policy <name\|none>` | Peer filters |
| `bgp ebgp-requires-policy on\|off` | RFC 8212: no IPv4 or IPv6 unicast routes from or to an eBGP peer without a filter (default on) |
| `show bgp lists` | Prefix-lists and community-lists |
| `bgp route-map <name> [route-target <rt> [import\|export\|both]] [del]` | Same as `bgp l2vpn evpn route-map` |
| `show bgp ipv4-unicast table` | Routing tables, their policy and number of BGP routes |
| `bgp l2vpn evpn vni <vni> bd <bd> [originator <if>] [route-map <name> \| route-map none] [del]` | Map a VNI to a bridge domain; `route-map none` detaches its route-map |
| `bgp l2vpn evpn vni <vni> arp-suppress on\|off` | ARP/ND suppression from Type 2 MAC/IP routes |
| `bgp l2vpn evpn l3vni <vni> bd <bd> bvi <if> [del]` | L3VNI for Type 5 routes |
| `bgp l2vpn evpn es <esi> interface <if> [single-active] [del]` | Local Ethernet Segment |
| `bgp l2vpn evpn es <esi> df-algorithm modulo\|hrw\|highest-preference\|lowest-preference [df-preference <n>]` | Its DF election |
| `bgp l2vpn evpn auto-rt enable\|disable [import [any-as]] [export] [as <asn>]` | Auto route targets (import on by default; `any-as` matches `<any AS>:<VNI>`) |
| `bgp l2vpn evpn route-map <name> route-target <rt> [import\|export\|both] [del]` | EVPN route targets for VNIs that reference the route-map (`*:<n>` = any AS, import only) |
| `bgp l2vpn evpn route-map <name> del` | Delete a route-map |
| `bgp l2vpn evpn import-policy route-target\|any` | Require a matching import RT (default), or import everything |
| `bgp l2vpn evpn limits [max-routes-per-bd <n>] [max-routes <n>] [max-tunnels <n>] [min-free-memory <MB>] [max-ipv4-routes <n>] [max-ipv6-routes <n>]` | Memory guard rails |
| `bgp l2vpn evpn dup-mac-detection [max-moves <n>] [time <s>] [enable \| disable]` | Duplicate MAC detection (RFC 7432 15.1), 5 moves in 180 s by default |
| `clear bgp l2vpn evpn dup-mac [vni <n>] [mac <mac>] [all]` | Release frozen duplicate MACs |
| `show bgp l2vpn evpn dup-mac` | Frozen and watched MACs |
| `bgp l2vpn evpn announce bd <bd>` | Announce the BD's Type 3 route |
| `bgp evpn announce\|withdraw mac-ip …`, `… imet …`, `… prefix <ip/len> l3vni <vni>` | Announce / withdraw EVPN routes |
| `show bgp` | Address families: routes and paths learned; RIB; sessions |
| `show bgp peers`, `show bgp peer <ip>` | Sessions and counters |
| `bgp l2vpn evpn vni … \| l3vni … [encap vxlan \| encap mpls [label <n>]]` | EVPN over VXLAN (default) or MPLS |
| `show bgp rib [ipv4-unicast] [ipv6-unicast] [<prefix>/<len> \| <address>] [peer <ip>] [detail]` | Paths learned, best and not; `detail`: why |
| `show bgp routes [ipv4-unicast] [ipv6-unicast] [l2vpn-evpn] [vni <vni>] [bridge-domain <id>]`, `show bgp routes advertised to\|received from <ip> […]` | Our routes; what a peer has from us, or sent |
| `show bgp l2vpn evpn paths\|rib [type <1-5>] [mac <mac>] [ip <ip>] [prefix <prefix>/<len>] [multicast [<originator>]] [vni <vni>] [bridge-domain <id>] [rd <rd>] [route-target <rt>] [peer <ip>]` | Search EVPN routes; `rib ... detail` and `paths`: why each path is used or not |
| `show bgp l2vpn evpn dataplane [summary\|vni <n>\|bridge-domain <id>]\|es\|limits\|auto-rt\|route-map` | EVPN state |
| `show bgp config` | The configuration now, as commands |
| `show bgp startup-config`, `show bgp memory` | Startup entries, BGP heap |
| `bgp memory-trace on\|off`, `show bgp memory trace` | Debug: record the live allocations of the BGP heap by call stack (VPP traces one heap at a time; `memory-trace on main-heap` is the main heap's) |
| `bgp peer disable <ip> message <text>`, `clear bgp session <ip> message <text>` | Shutdown communication (RFC 9003) |
| `bgp peer add-path <ip> ipv4-unicast\|ipv6-unicast receive\|send\|both\|disable` | ADD-PATH for IPv4 or IPv6 unicast |
| `bgp peer route-reflector-client <ip> on\|off`, `bgp cluster-id <ip>\|none` | Route reflection |
| `bgp confederation identifier <asn>\|none`, `bgp confederation peers <asn>... [del]`, `show bgp confederation` | Confederation |
| `bgp peer remove-private-as <ip> off\|on\|all` | Remove private AS numbers towards an eBGP peer |
| `bgp peer local-as <ip> <asn>\|none [dual-as] [prepend-inbound]` | Per-peer local AS |
| `bgp peer ttl-security <ip> hops <1-254>\|off` | GTSM |
| `bgp peer password <ip> <secret>\|none`, `bgp peer tcp-ao <ip> send-id <n> recv-id <n> [algorithm <a>] secret <secret>`, `… del` | TCP-MD5, TCP-AO |
| `bgp peer mrai <ip> <s>` | Minimum route advertisement interval |
| `bgp as-path-list <name> seq <n> permit\|deny <regex>`, `… del` | AS-path list |
| `bgp route-policy <name> seq <n> permit\|deny [match …] [set …]`, `… del` | Route-policy |
| `bgp peer filter <ip> in\|out route-policy <name\|none>` | Attach a route-policy |
| `show bgp policy` | Lists and route-policies |
| `bgp ipv4-unicast aggregate <prefix>/<len> [summary-only] [del]`, `show bgp aggregates` | Aggregation |
| `bgp ipv4-unicast dampening … \| off`, `show bgp dampening`, `clear bgp dampening` | Route flap damping |
| `bgp peer ipv6-unicast <ip> on\|off`, `bgp peer extended-nexthop <ip> on\|off` | IPv6 unicast, RFC 8950 |
| `bgp ipv6-unicast network <prefix>/<len> [del]`, `… next-hop <ip6>\|auto`, `… install on\|off`, `… maximum-paths <1-64> [relax]`, `show bgp ipv6` | IPv6 unicast routes, ECMP |
| `bgp rpki cache <ip> [port <n>] [refresh <s>] [retry <s>] [expire <s>] [del]` | RPKI-RTR cache |
| `bgp rpki roa <prefix>/<len> [max-length <n>] origin-as <asn> [del]`, `bgp rpki reject-invalid on\|off` | Static ROA, invalid handling |
| `show bgp rpki [vrps]`, `show bgp rpki validate <prefix>/<len> origin-as <asn>` | RPKI state |
| `bgp bmp station <ip> port <n> [retry <s>] [del]`, `show bgp bmp` | BMP station |

## Testing

All suites run in VPP's test framework, from `./run_tests.sh` (run it
from the repository root). Run `./run_tests.sh --help` for every option.

### Running the tests

**On a Mac, or any machine with Docker** (no Linux host needed):

```
./run_tests.sh --docker                    # fast suites, VPP v26.10
./run_tests.sh --docker --suite all        # everything, ~15 min
./run_tests.sh --docker --test test_bgp_protocol.TestBGPProtocol.test_04_add_path_receive
./run_tests.sh --docker --no-build --test test_bgp_peer_types   # skip the build
./run_tests.sh --docker --workers 2 --suite fast                # VPP with 2 workers
./run_tests.sh --docker --vpp-ref stable/2610                   # another VPP ref
./run_tests.sh --docker --vpp-ref worktree                      # your VPP tree as it is
```

The defaults assume this repository and a VPP git tree side by side, the
tree in `../vpp` (`--vpp DIR`). The patch sets come from this repository's
`patches/`.

**Which VPP.** `--vpp-ref` (default `v26.10`) is a tag, branch or commit of
your VPP tree, checked out inside the container; your tree is not touched.
Each ref keeps its own build, so switching back is quick. The patch set is
the one for the ref's release: `v26.10`, `v26.10.1` and `stable/2610` use
`patches/v26.10/`; for a branch such as `master` the release `git describe`
names (`v27.02-rc0-…` uses `patches/v27.02/`). `--patch-set NAME` overrides
it.

The first run creates a container (`bgp-vpp-build`) and sets it up: about
5-10 min for the toolchain, GoBGP and a VPP build with only the plugins the
tests need. Later runs reuse it and only rebuild what changed (seconds when
nothing did). Logs are copied to `test-logs/`:
`<suite>.log`, `failed/` (VPP logs of each failed test class) and
`summary.txt`.

What happens in the container:
1. `tests/container/setup.sh` installs the toolchain from PyPI and the Go
   module proxy: pip, cmake, ninja, ply, and GoBGP. It adds stand-ins for
   iproute2 and tshark, since nothing is installed with apt.
2. `tests/container/build.sh` checks out the VPP ref in the container
   (only when it or the patch set changed), applies the patch set, builds VPP
   with the plugin
   (debug, plugins `bgp,vxlan,unittest,tap,memif`) and creates the test
   virtualenv. Your VPP tree is mounted read-only and never modified.
3. `tests/container/run.sh` runs each suite, prints a pass/fail summary,
   and exits non-zero if anything failed.

**About the image:** it must already be on your machine; it's started with
`--pull=never`, so no public registry is used. It needs bash, curl, gcc,
make, git, python3 and (for the GoBGP suites) go. The default is the
`golang:1.26.10-bookworm` image the baseline ran with, pinned by digest.
Set `BGP_TEST_IMAGE` to use another image that has those tools.
Use `--new-container` to start over, or `--container NAME` for a second
container.

**On a Linux build host** (root, VPP's build dependencies, iproute2,
gobgp/gobgpd on PATH for the fsm and interop suites):

```
sudo ./run_tests.sh                 # fast suites, VPP tree in ../vpp
sudo ./run_tests.sh --vpp ~/vpp --suite all
```

In this mode `run_tests.sh` builds the tree as it is checked out: it links
`plugins/bgp_evpn` into `<vpp>/src/plugins/bgp_evpn`, applies the patch set for the
tree's release to it when not yet applied (see [VPP patches](#vpp-patches)),
runs `make build`, then `make test EXTERN_TESTS=test/bgp TEST=…`.

**Anywhere:** `./run_tests.sh --suite check` runs the speaker codec
self-test, with no VPP needed. The GitHub workflow `check` runs it for each
pull request, with the format of the C and Python code (`.clang-format` is
VPP's), the shell scripts' syntax and the licence headers. It does not build
VPP: run the suites yourself.

In both modes, Python packages come from PyPI and Go modules from
proxy.golang.org, unless `PIP_INDEX_URL` or `GOPROXY` is set (for example
to a mirror).

### Suites

Everything test-related is in `tests/`: the test files, the shared harness
`bgp_test_lib.py` and the scripted speaker `bgp_evpn_speaker.py`.


Run times below were measured in Docker on an Apple Silicon Mac (x86-64
emulation); a native Linux host is faster.

| Suite | File | Tests | Needs | Run time |
|---|---|---|---|---|
| check | `bgp_evpn_speaker.py --self-test` | codec round trip | python3 | seconds |
| fast | `test_bgp_api.py` | 15 | nothing | ~10 s |
| fast | `test_bgp_startup_config.py` | 8 | nothing | ~10 s |
| fast | `test_bgp_config.py` | 5 | nothing | ~10 s |
| fast | `test_bgp_readme.py` | 2 | nothing | ~10 s |
| fast | `test_bgp_protocol.py` | 25 | python3 (scripted speaker) | ~1 min |
| fast | `test_bgp_peer_types.py` | 9 eBGP + 5 iBGP + 4 speaker-only (vxlan disabled) | python3 (scripted speaker) | ~40 s |
| fast | `test_bgp_dataplane.py` | 5 | python3, scapy (VPP test env) | ~20 s |
| fast | `test_bgp_mpls.py` | 12 | python3, scapy (VPP test env) | ~1 min |
| fast | `test_bgp_bridge_domain.py` | 9 | python3, scapy (VPP test env) | ~1 min |
| fast | `test_bgp_rfc8212.py` | 5 | python3 (scripted speakers) | ~1 min |
| fast | `test_bgp_summary.py` | 4 | python3 (scripted speakers) | ~30 s |
| fast | `test_bgp_fsm.py` | 10 × 2 (no workers, 2 workers) | gobgp/gobgpd | ~5 min (real backoff timers) |
| fast | `test_bgp_policy.py` | 19 | python3 (scripted speakers) | ~2 min |
| fast | `test_bgp_rfc.py` | 89 | python3 (scripted speakers) | ~3 min |
| fast | `test_bgp_ipv6.py` | 32 | python3 (scripted speakers) | ~4 min |
| fast | `test_bgp_auth.py` | 9 (1 without VPP TCP authentication) | a kernel with TCP-MD5 and TCP-AO, or the tests skip | ~1 min |
| fast | `test_bgp_state.py` | 3 | nothing | ~20 s |
| fast | `test_bgp_frr.py` | 11 | FRR in `/opt/frr`, a kernel with VXLAN, BFD in VPP | ~1 min |
| pair | `test_bgp_vpp_pair.py` | 18 × 3 (eBGP, iBGP, eBGP over IPv6) | memif plugin, scapy (VPP test env) | ~8 min (real hold and reconnect timers) |
| interop | `test_bgp_evpn.py` | 28 | gobgp/gobgpd | ~3 min |
| scale | `test_bgp_scale.py` | 8 phases | python3 | ~1 min at the default size, grows with `BGP_SCALE_*` |
| stress | `test_bgp_stress.py` | 11 | python3 | ~10 min at the default size, grows with `BGP_STRESS_*` |
| stress | `test_bgp_memcheck.py` | 2 | python3 | ~2 min |

What each file covers:

| Test | Needs | Covers |
|---|---|---|
| `test_bgp_api.py` | nothing | Binary API: every config message, dumps, events, errors; every CLI command has an API message |
| `test_bgp_startup_config.py` | nothing | `bgp { }` in the startup configuration: every keyword, order, waiting for lists, mistakes |
| `test_bgp_config.py` | nothing | `show bgp config`: every configuration command is in it, no secrets; what it says makes the same configuration on a second, fresh VPP |
| `test_bgp_readme.py` | nothing | Every example of this file's [Configuration guide](#configuration-guide) |
| `test_bgp_bridge_domain.py` | python3, scapy | Bridge domains deleted and created while BGP runs, with traffic: VXLAN, MPLS, L3VNI, Ethernet Segment; refused deletes, reused indices, tunnels changed by somebody else |
| `test_bgp_rfc8212.py` | python3 | eBGP without a filter, undefined lists and route-policies |
| `test_bgp_peer_types.py` | python3 | iBGP / eBGP behaviour, update-source, address families, peer settings over CLI and API, speaker-only mode (vxlan disabled) |
| `test_bgp_best_path.py` | python3 | IPv4 unicast with four peers announcing the same prefixes:<br>• every path kept, the best one installed<br>• fallback on withdraw and on session loss<br>• each step of the decision process<br>• what the other peers are told<br>• static and locally announced routes, route refresh, `clear bgp rib`<br>• ECMP (maximum-paths, relax) |
| `test_bgp_policy.py` | python3 | IPv4 unicast with five peers:<br>• best path and prefix-lists with random input, against models of RFC 4271 and of the list rules (`BGP_POLICY_SEED`)<br>• an outbound prefix-list on learned, own, redistributed and aggregate routes<br>• filters together, and with the best path<br>• next-hop-self on a live session; route-policy `set next-hop` in and out<br>• LOCAL_PREF 0, LLGR_STALE through a policy, `clear bgp soft outbound`<br>• confederation and AS_SET in best path; IPv6 MED |
| `test_bgp_ipv4_tables.py` | python3 | IPv4 unicast routing tables:<br>• import by route target, best path per table<br>• main table install / advertise on and off<br>• policy changes on stored routes<br>• announcing from a table, route targets passed on<br>• forwarding in a VRF, API |
| `test_bgp_protocol.py` | python3 | Wire level against a scripted speaker:<br>• capabilities, End-of-RIB<br>• what VPP sends<br>• MAC mobility<br>• ADD-PATH<br>• Enhanced Route Refresh<br>• malformed UPDATEs<br>• aliasing, single-active, DF, MAC sync<br>• Type 5 ECMP<br>• counters |
| `test_bgp_dataplane.py` | python3 | Real packets:<br>• VXLAN encap/decap<br>• ingress replication<br>• split horizon<br>• DF and local-bias filtering<br>• Type 5 routing |
| `test_bgp_mpls.py` | python3 | EVPN over MPLS, with real packets:<br>• labels and communities sent; import by route target; encapsulation mismatch<br>• VXLAN and MPLS switched live; configuration errors<br>• encap, an LSP's outer label, decap, flooding, split horizon<br>• Type 5 both ways, ECMP; aliasing; no LSP |
| `test_bgp_summary.py` | python3 | `show bgp` address families and `bgp_family_dump`: routes against paths, EVPN by type, peers up |
| `test_bgp_ipv6.py` | python3 | IPv6 peers and IPv6 unicast:<br>• sessions over IPv6, active and passive, TTL security, BMP<br>• RPKI caches and BMP stations with IPv6 addresses<br>• every filter in and out, per family<br>• `show` and searches per family<br>• `bgp disable` / `bgp enable` with IPv6 routes<br>• route limits, and a small BGP heap flooded |
| `test_bgp_auth.py` | python3, kernel TCP-MD5 / TCP-AO | TCP-MD5 and TCP-AO against the Linux kernel: active and passive, wrong and missing keys, change and removal, TCP-AO key rollover without a reset; secrets never shown |
| `test_bgp_state.py` | nothing | Every `show` command, dump and setting before BGP was ever enabled, and after `bgp disable`: an answer or an error, no crash |
| `test_bgp_frr.py` | FRR | Interop with FRR: IPv4 and IPv6 sessions and routes, policies on both sides, ROUTE-REFRESH, EVPN with traffic through a Linux VXLAN device, TCP-MD5, TTL security, BFD |
| `test_bgp_vpp_pair.py` | nothing | Two VPPs peering with each other, over eBGP, iBGP and eBGP over IPv6:<br>• IPv4 route updates, single and bulk<br>• VXLAN tunnels and bridge domains, VNIs added and removed live<br>• Type 2 / Type 3 injection, update, withdraw<br>• L2 traffic, flooding, VNI isolation, host moves<br>• Type 5 routing VRF to VRF<br>• the same traffic over MPLS, switched live<br>• session clear, both sides active, disable/enable, peer crash and restart<br>• BFD: a link failure closes the session in under a second |
| `test_bgp_fsm.py` | gobgp/gobgpd | Session state machine: clear, reset, hold timer, stuck states (with and without workers) |
| `test_bgp_evpn.py` | gobgp/gobgpd | Interop with GoBGP: EVPN both ways, import policy and route-maps, ADD-PATH, multihoming, Type 5, tunnels and MAC programming |
| `test_bgp_scale.py` | python3 | Scale smoke: many tunnels and MACs, path changes, memory limits, auto-RT / import policy |
| `test_bgp_stress.py` | python3 | Smoke and stress with four peers: IPv4 and EVPN limits (global, per peer, Cease 6/1, recovery by ROUTE-REFRESH), a flooded small BGP heap (refused, no crash, memory back), of several sizes and with soft reconfiguration, no heap growth over route and session churn, peer disable under load (every path gone at once, back on enable), bgp disable/enable, redistributed static routes. Sized by `BGP_STRESS_ROUTES`, `BGP_STRESS_FLOOD`, `BGP_STRESS_ROUNDS` |
| `test_bgp_memcheck.py` | python3 | Memory validation with five scripted peers. One round exercises every feature that allocates: route-policy and the lists, aggregation, damping, RPKI-RTR and static ROAs, BMP, MRAI, IPv6, local-as / remove-private-AS / confederation, shutdown communication, graceful restart, peer delete and add, redistributed static routes. After a warm-up round, VPP's allocation tracer (`memory-trace on main-heap`, then `bgp memory-trace on`) lists the live allocations by call stack after each round. A call stack through the plugin whose live allocations grow in every round fails the test. Rounds: `BGP_MEMCHECK_ROUNDS` (default 4). The test build applies `tests/container/vppinfra-stack-frames.patch`: without libunwind (the test image has none), VPP records no stacks |
| `test_bgp_rfc.py` | python3 | BGP-4 protocol features with five scripted peers:<br>• message header, OPEN and repeated-attribute errors; hold time negotiation<br>• received / advertised counts against what each peer really has<br>• only known peers: unconfigured address, disabled peer, wrong local address refused<br>• 4-octet AS: negotiation, AS4_PATH with a 2-octet peer, loop and first-AS checks<br>• next-hop tracking (unreachable, through itself)<br>• communities, NO_EXPORT / NO_ADVERTISE, unknown attributes, AGGREGATOR<br>• RFC 7606 treat-as-withdraw, unrecognized well-known 3/2<br>• Graceful Restart: stale routes kept, End-of-RIB, stale-path time, admin disable<br>• prefix-list in (ge/le, changed while in use), community-list out<br>• route reflection, ECMP, BFD<br>• route-policy in and out, LLGR, ADD-PATH IPv4, IPv6 unicast, RFC 8950<br>• IPv6 route reflection, ECMP and RPKI (static ROAs, RTR IPv6 Prefix PDUs, reject-invalid, policy)<br>• RFC 9003, RFC 8654, GTSM<br>• remove-private-AS, local-as dual-as / prepend-inbound, confederations<br>• aggregation, update batching, MRAI, flap damping<br>• RPKI (RTR cache stub with version fallback, static ROAs, reject-invalid, policy), BMP (station stub)<br>• IPv6 ADD-PATH, default-originate, peer groups and dynamic neighbors<br>• lists and route-policies deleted and created again (slot reuse) |

`bgp_evpn_speaker.py` is the scripted speaker the python3-only suites use. It
negotiates any capability set, sends every EVPN route type and raw bytes,
and decodes what VPP sends. `bgp_evpn_speaker.py --self-test` checks its
codec. `bgp_test_lib.py` holds the shared namespace, TAP and speaker
harness.

**How the two-VPP suite is built.** `bgp_pair_lib.py` starts a second VPP next
to the test's own and links the two with a memif. The only underlay
configuration is the /30 on that link: each VTEP loopback is announced in BGP
IPv4 unicast, so the VXLAN tunnels forward only if BGP also installed the route
to the other VTEP. The two VPPs map the same VNIs to different bridge-domain
IDs. Each test sends real packets into one VPP and captures them at the other,
and checks that no other port of either VPP sent anything. The traffic on
the memif is not visible on any host interface; each run saves it as
`test-logs/bgp-pair-<class>.pcap`. VPP-B's logs are saved as `vpp-b<N>-*.txt` with a failed class's logs.

**What the speaker-based suites depend on.** `test_bgp_protocol.py`,
`test_bgp_peer_types.py`, `test_bgp_dataplane.py` and `test_bgp_scale.py` use `bgp_evpn_speaker.py`, a
scripted BGP speaker. It sends exactly the routes, capabilities and malformed
input a test needs, and decodes what VPP sends back. Nothing in them depends
on a third-party BGP implementation.

**FRR.** `run_tests.sh --docker` copies FRR from the Docker image
`quay.io/frrouting/frr:10.0.4` to `/opt/frr` of the test container
(`container/frr.sh`). The image must be on the Docker host: get it once with
`docker pull quay.io/frrouting/frr:10.0.4`. Without it the FRR suite skips.

**Why GoBGP tests may skip.** `test_bgp_evpn.py` checks interop with a real
implementation. Its Type 1, 4 and 5 and ADD-PATH tests skip themselves if
the installed GoBGP CLI can't express the route. The protocol suite covers
the same behaviour deterministically.

### Long-running lab

`tests/lab/lab.sh` runs a lab that stays up, outside the test framework:
two VPPs peered over a memif (AS 65001 and 65002), a GoBGP peer of VPP-A
(AS 65010, 500 IPv4 routes and three EVPN MACs), an FRR peer of VPP-A (AS
65020, an IPv4 and an IPv6 session, with BFD), and a host behind each VPP in
VNI 5000. Each VPP has only its configured peers; `lab.sh probe` shows
that a connection from another address is refused.

The lab runs in its own container, `bgp-lab`, because a test run stops
every VPP and namespace in the test container. Build VPP once with
`run_tests.sh --docker`, then:

```
tests/lab/deploy.sh [root@HOST]          # (re)start the lab container
docker exec bgp-lab /lab/lab.sh status
docker exec -it bgp-lab /lab/lab.sh cli a     # or b
docker exec bgp-lab /lab/lab.sh ping          # host A -> host B over VXLAN
docker exec bgp-lab /lab/lab.sh ping mpls     # the second pair of hosts, over MPLS (VNI 5001)
docker exec bgp-lab /lab/lab.sh probe         # unknown peer: refused
docker exec bgp-lab /lab/lab.sh ping frr      # host A -> the FRR peer in VNI 5000
docker exec bgp-lab /lab/lab.sh gobgp global rib
docker exec -it bgp-lab /lab/lab.sh vtysh     # FRR
docker rm -f bgp-lab                          # remove it
```

The container restarts with Docker and starts the lab again. Files and logs
are in `/run/bgp-lab` in the container. Redeploy after a rebuild to load a
new plugin.

### Scale smoke test

`test_bgp_scale.py` drives `bgp_evpn_speaker.py`, a scripted EVPN speaker
that packs up to 100 NLRIs per UPDATE. It runs these phases in order on one
session:

1. Bulk install.
2. A mobility wave: every MAC moves to another PE, then the old routes are
   withdrawn late.
3. Rounds of implicit-replace churn.
4. Flood-list churn.
5. A session flap with full resync.
6. Teardown, checking that nothing is left behind.
7. Memory limits:
   - `max-routes-per-bd` refuses the excess, and the drops show in
     `show bgp peer` and the stats segment;
   - raising the limit brings the routes back through an automatic
     ROUTE-REFRESH;
   - a peer over its `max-routes` is closed with Cease 6/1.
8. Route-target import policy and auto-RT, with up to 1000 MACs per batch
   from a foreign AS. The three batches carry RTs `<AS>:<VNI>`, the RFC 8365
   form, and `<AS>:<another VNI>`. The test checks:

   | Policy | Imported |
   |---|---|
   | Default (exact AS) | nothing; all stored and counted as filtered |
   | `auto-rt enable import any-as` | the first two |
   | back to exact AS | nothing |
   | route-map wildcard `*:<VNI>` | the first only |
   | `import-policy any` | all three |
   | `import-policy route-target` | the first again |
   | route-map deleted | nothing |
   | `route-map none` on the VNI | nothing, and the dangling reference is gone |

   It also checks that the filtered count appears in `show bgp peer` and in
   `/bgp/peer/<addr>/evpn/filtered`.

Each phase waits for `show bgp l2vpn evpn dataplane summary` to settle on
the expected counts, spot checks real L2 FIB entries, and records its
convergence time in `bgp_scale_results.json` in the test's temp directory.

Size it with environment variables. The defaults give 512 tunnels and 8192
MACs:

```
BGP_SCALE_VNIS=4 BGP_SCALE_VTEPS=128 BGP_SCALE_MACS=2048 BGP_SCALE_ROUNDS=3
```

A lab-size run (4096 tunnels, 65536 MACs):

```
BGP_SCALE_VNIS=8 BGP_SCALE_VTEPS=512 BGP_SCALE_MACS=8192 make test TEST=test_bgp_scale
```

The speaker also works by hand, for example against a VPP in a lab
namespace. It takes JSON commands on stdin; see the docstring in
`bgp_evpn_speaker.py`. Each `macs`/`imet` command can set the route target
with `rt_as`/`rt_val`, which is how phase 8 builds its foreign-AS and RFC 8365
route targets.

Where GoBGP is available, `test_bgp_evpn.py` covers the same policy against
a third-party speaker. `test_06`, `test_07`, `test_13`, `test_25` and
`test_26` test auto-RT import and export, filtering, `import-policy`,
route-map import and export with every RT format, `any-as`, and wildcards.

### What covers what

| Feature | Tests |
|---|---|
| **Session state machine** | |
| Timers in every waiting state, hold expiry | fsm `test_01`, `test_06`, `test_10` |
| `clear bgp session` / `clear bgp sessions all`, 5 s reconnect | fsm `test_02`, `test_04`; api `test_02` |
| Configured timers restored on reconnect | fsm `test_03` |
| Peer reset, idle-hold backoff | fsm `test_05`, `test_06`, `test_11` |
| Disable/enable, delete/re-add | fsm `test_07`, `test_08`; api `test_02` |
| FSM errors (RFC 6608) | fsm `test_11` |
| Malformed UPDATE → 3/1, recovery | protocol `test_08` |
| **Peer types and session source** | |
| iBGP / eBGP detection, shown and dumped | peer_types eBGP `test_01`, iBGP `test_01` |
| AS_PATH and LOCAL_PREF sent (eBGP: our AS, no LOCAL_PREF; iBGP: empty path, local-pref) | peer_types eBGP `test_02`, iBGP `test_02` |
| Received LOCAL_PREF (eBGP: replaced by local-pref; iBGP: kept) | peer_types eBGP `test_04`, iBGP `test_03` |
| AS loop and allowas-in; leftmost AS and enforce-first-as; treat-as-withdraw | peer_types eBGP `test_05`, `test_06`, `test_07`; iBGP `test_04` |
| next-hop-self | peer_types eBGP `test_03`; on a live session: policy `test_08` |
| Route-policy `set next-hop`, in and out | policy `test_09`–`test_12` |
| update-source, interface or address (session source) | peer_types eBGP `test_01`, `test_10` |
| update-source as next hop self, also on a live session | policy `test_19`; IPv6 `test_24` |
| Settings via CLI, API and startup config; mode active / passive | peer_types eBGP `test_08`, iBGP `test_05`; startup_config `test_01` |
| Address families: offered, negotiated, other family ignored | peer_types eBGP `test_09` |
| No vxlan plugin: speaker only, routes stored not programmed, both families | peer_types SpeakerOnly `test_01`–`test_03` |
| Passive side of a live session; both sides active at once | vpp_pair `test_01`, `test_14` |
| Peer process killed and restarted | vpp_pair `test_16` |
| Main-thread processing with workers | fsm (`TestBGPSessionFSMWorkers`); `./run_tests.sh --workers 2` (any suite) |
| **Capabilities** | |
| MP, Route Refresh, Enhanced RR offered; End-of-RIB sent | protocol `test_01` |
| Address families gated by the peer's capabilities | protocol `test_09` |
| ADD-PATH receive / send | protocol `test_04`, `test_05`; evpn `test_16` |
| Enhanced Route Refresh from the peer (stale purge) | protocol `test_06` |
| Our refresh answer bracketed by BoRR/EoRR | protocol `test_07` |
| Route refresh / soft clear keep routes | evpn `test_17` |
| **What VPP sends** | |
| Type 2 label = VNI, RD, RTs, VXLAN encap; IPv4 | protocol `test_02` |
| Type 3 with PMSI (ingress replication, label = VNI) | protocol `test_02` |
| Type 1 / Type 4 for a local ES | protocol `test_12` |
| Type 5 announce / withdraw | evpn `test_18`; api `test_03` |
| Route-map export RTs in every format | evpn `test_25` |
| **EVPN receive and programming** | |
| VNI → BD, tunnels in the right BD with the right VNI | evpn `test_02`, `test_21`; scale `test_01` |
| Split horizon (SHG 1) between tunnels | evpn `test_21`; dataplane `test_03` |
| IMET flood list | evpn `test_03`; dataplane `test_03` |
| Withdraw of one route keeps the MAC from another | evpn `test_10`; scale `test_02` |
| MAC mobility (sequence, sticky, lowest VTEP) | protocol `test_03`; evpn `test_04b`; scale `test_02`, `test_03` |
| MAC moving onto a local port stays local | evpn `test_24` |
| Local MAC advertised (next hop = VTEP) and withdrawn | evpn `test_23` |
| Session down removes the peer's state | evpn `test_11`; scale `test_05` |
| VNI mapped after the route; BD created after the route | evpn `test_12`, `test_22` |
| Existing tunnel adopted, never deleted | evpn `test_14` |
| IMET withdraw with VNI > 65535 | evpn `test_15` |
| **Dataplane (real packets)** | |
| Encapsulation to a remote MAC's VTEP; after a move | dataplane `test_01` |
| Decapsulation to the local port | dataplane `test_02` |
| Ingress replication; no re-flood between VTEPs | dataplane `test_03` |
| DF filter and local bias on an ES attachment | dataplane `test_04` |
| Type 5 routing into VXLAN with the router MAC | dataplane `test_05` |
| **EVPN over MPLS** | |
| Label fields, Encapsulation community 10, no router MAC | mpls `test_01` |
| VNI from the route target; label change; encapsulation mismatch | mpls `test_02`, `test_03` |
| VXLAN ↔ MPLS while routes are stored | mpls `test_04`; pair `test_18` |
| Encapsulation, LSP label; decapsulation | mpls `test_06`, `test_07` |
| Flood list per label, split horizon | mpls `test_08` |
| Type 5 both ways, ECMP | mpls `test_09`; pair `test_18` |
| IPv6 Type 5 prefixes programmed, ECMP, API | protocol `test_13b` |
| Type 2 host routes in the L3VNI's VRF (RFC 9135) | protocol `test_13c` |
| ADD-PATH for IPv6 unicast, receive and send | rfc `test_58` |
| Soft reconfiguration inbound for IPv6 | ipv6 `test_24` |
| default-originate, IPv4 and IPv6 | rfc `test_59` |
| Peer groups and dynamic neighbors | rfc `test_60` |
| ARP/ND suppression from Type 2 MAC/IP routes | evpn `test_27` |
| PE without an LSP; BGP disabled and enabled | mpls `test_12`, `test_11` |
| **What `show bgp` counts** | summary `test_01`-`test_04` |
| **Import policy** | |
| Default: matching RT required; `import-policy any` | evpn `test_13`; scale `test_08` |
| auto-RT import / export | evpn `test_06`, `test_07`, `test_08` |
| `auto-rt import any-as`, RFC 8365 form, wildcards | evpn `test_26`; scale `test_08` |
| Route-maps: import / export, all RT types, `route-map none`, reserved name | evpn `test_25`; scale `test_08`; api `test_03` |
| Filtered counts in show / API / stats | protocol `test_14`; scale `test_08` |
| **Multihoming** | |
| Aliasing, mass withdraw | protocol `test_10`; evpn `test_19` |
| Single-active backup path | protocol `test_11` |
| DF election with a peer's Type 4; MAC sync onto the local port | protocol `test_12`; evpn `test_20`; api `test_04` |
| **Type 5** | |
| Install, ECMP over two VTEPs, withdraw | protocol `test_13`; evpn `test_18` |
| **Limits and drops** | |
| Per-BD limit, recovery by automatic ROUTE-REFRESH | scale `test_07` |
| Per-peer `max-routes` → Cease 6/1 | scale `test_07` |
| Drop counters (CLI, API, stats segment) and drop events | scale `test_07` |
| **Configuration surfaces** | |
| `show bgp config`: all settings, whatever they came from; replayed on a fresh VPP | config; startup_config `test_05` |
| `bgp { }` startup stanza, pending until interfaces exist | startup_config `test_01`, `test_02` |
| Startup: policies, RPKI, BMP, prefixes; `bgp enable` waits for them; mistakes | startup_config `test_03`, `test_gate`, `test_errors` |
| Bridge domains created and deleted while BGP runs | bridge_domain `test_01`–`test_09` |
| Binary API: every config message, dumps, errors, events | api `test_01` – `test_12`, `test_14` |
| Every CLI command has an API message | api `test_13` |
| Routes, paths and programmed state by VNI and bridge domain (CLI, API) | protocol `test_18`, `test_19`; dataplane `test_05`; mpls `test_09`, `test_12` |
| IPv4 and IPv6 routes by API: RIB, advertised, received | ipv6 `test_22` |
| **Sessions and messages (RFC 4271 and extensions)** | |
| Only known peers; one session per peer, connection collision | rfc `test_34`, `test_47`, `test_82`; vpp_pair `test_25` |
| Message header errors 1/1, 1/2, 1/3; OPEN errors 2/0, 2/1, 2/2, 2/6 | rfc `test_37`, `test_38` |
| Hold time negotiation, also 0 | rfc `test_39` |
| Treat-as-withdraw, repeated attributes, unrecognized well-known (RFC 7606) | rfc `test_08`, `test_09`, `test_40` |
| 4-octet AS, AS4_PATH, AS4_AGGREGATOR | rfc `test_01`–`test_03`, `test_45` |
| Graceful Restart helper: End-of-RIB, stale-path time, restart time, F bit, family missing; EVPN; IPv6 | rfc `test_10`, `test_11`, `test_41`, `test_42`, ipv6 `test_26` |
| Long-Lived Graceful Restart helper | rfc `test_18` |
| Shutdown communication; Extended Messages; GTSM | rfc `test_22`, `test_23`, `test_61`, `test_24` |
| BFD | vpp_pair `test_17` |
| IPv6 sessions: active, passive, unknown refused, addresses, GTSM, BMP | ipv6 `test_01`–`test_03`, `test_06`, `test_07`; two VPPs: vpp_pair (IPv6 class) |
| TCP-MD5, TCP-AO, key rollover | auth `test_01`–`test_05`; two VPPs: auth (pair classes) |
| Every command and dump while BGP is not enabled, or failed to start | state `test_01`–`test_03` |
| Interop with FRR: all families, policy, refresh, EVPN over VXLAN, GTSM, BFD, MD5 | frr `test_01`–`test_11` |
| **IPv4 and IPv6 unicast** | |
| IPv6 filters and route-policies; next hops on IPv6 sessions | ipv6 `test_10`–`test_16`; `test_04`, `test_05` |
| Show by address family, prefix, address, peer; layout | ipv6 `test_20`, `test_21` |
| Best path: every step, fallback, MED; ECMP | best_path `test_01`–`test_15`; random, against a model: policy `test_01`; MED order: policy `test_02`, `test_17` (IPv6); AS_SET, confederation: policy `test_18`, `test_16` |
| Duplicate MAC detection: freeze, frozen MACs not moved or sent, clear, settings by CLI, startup and API | best_path `test_19`; startup_config |
| L2 FIB MACs: static only with redistribute static; MAC Mobility for learned and static MACs, the lower VTEP on a tie | best_path `test_18`; evpn `test_23`, `test_24` |
| Why a path is the best or not (CLI `detail`, API `reason`) | IPv4: best_path `test_16`; EVPN MAC and multicast: best_path `test_17`; IPv6: ipv6 `test_25` |
| Next-hop tracking, also by a default route | rfc `test_04`, `test_05`, `test_46` |
| Communities, unknown attributes, AGGREGATOR, ATOMIC_AGGREGATE | rfc `test_06`, `test_07`, `test_45` |
| Prefix-lists, community-lists, route-policies | rfc `test_12`, `test_13`, `test_16`, `test_17`, `test_33`; policy `test_03`–`test_07` |
| eBGP requires a policy; undefined lists deny | rfc8212 `test_01`–`test_05` |
| Route reflection; iBGP split horizon | rfc `test_14`, `test_15` |
| Confederations; remove-private-as; local-as | rfc `test_26`, `test_25` |
| ADD-PATH IPv4 | rfc `test_19` |
| Aggregation; update packing; MRAI; flap damping | rfc `test_27`, `test_28`, `test_29`, `test_30` |
| IPv6 unicast, link-local next hop; IPv4 with an IPv6 next hop | rfc `test_20`, `test_44`, `test_21` |
| Routing tables by route target | ipv4_tables `test_01`–`test_14` |
| Settings by API on live sessions | rfc `test_52`; every message: api `test_01`–`test_12` |
| Redistribute connected; soft reconfiguration | rfc `test_48`, `test_36`; ipv4_tables `test_06` |
| Redistribute static; with ADD-PATH peers; 20,000 routes | rfc `test_50`, `test_51`; stress `test_10` |
| RPKI-RTR version 0 and 1, static ROAs, origin validation | rfc `test_31`, `test_43` |
| BMP | rfc `test_32`; the table dump: ipv6 `test_07`–`test_09`; statistics: ipv6 `test_27` |
| Received / advertised counts and lists match the peers' tables | rfc `test_35` |
| Type 3 route by hand (`bgp evpn announce imet`) | rfc `test_49` |
| Searching EVPN routes: MAC, IP, multicast; VNI, RD, route target, prefix, type | protocol `test_15`–`test_17`; `test_18` |
| IPv4 limits, heap exhaustion, disable under load, leaks | stress `test_01`–`test_11`; memcheck `test_01`, `test_02` |
| **Scale** | |
| Thousands of tunnels and MACs; churn; flap; teardown without leaks | scale `test_01` – `test_06` |

### Not covered yet

- **IPv6 VTEPs.** Their routes are stored but not programmed.

### Before changing the policy engine

Run `./run_tests.sh --docker --suite all` on a clean tree and keep the result as the
baseline. Policy changes touch import/export (`bgp_evpn_rt_import_match`,
`bgp_evpn_put_rts`) and the IPv4 RIB, so the import-policy rows above, and
the protocol and scale suites, are the ones to re-run on every change.

## Internals

### Source files

| File | Contents |
|---|---|
| `bgp.c` | Plugin init, enable/disable, most CLI commands |
| `bgp_config.c` | `bgp { }` startup stanza: parse, apply, retry |
| `bgp_running.c` | `show bgp config`: the configuration as CLI commands |
| `bgp_session.c` | Session state machine, timers, transport events from workers |
| `bgp_node.c` | `bgp-process`: keepalive, hold, connect and retry timers; ES and limits ticks |
| `bgp_packet.c` | Message encode/decode: OPEN capabilities, UPDATE (IPv4, EVPN types 1-5), ROUTE-REFRESH, NOTIFICATION |
| `bgp_rib.c` | IPv4 unicast RIB, best path and FIB install, ADD-PATH send |
| `bgp_rib6.c` | IPv6 unicast RIB and FIB install |
| `bgp_auth.c` | TCP-MD5 and TCP-AO keys |
| `bgp_show.c` | `show bgp`, peers, RIBs and routes; helpers and layout rules for every show command |
| `bgp_policy.c` | Prefix-, community- and AS-path lists, route-policies, peer filters |
| `bgp_rr.c` | Route reflection, confederations, remove-private-AS, local-as, MRAI CLI |
| `bgp_gr.c` | Graceful Restart and LLGR helper |
| `bgp_bfd.c` | BFD sessions to peers |
| `bgp_gtsm.c` | GTSM: `bgp-gtsm` node |
| `bgp_agg.c` | Aggregation |
| `bgp_peer_group.c` | Peer groups, dynamic neighbors |
| `bgp_redist.c` | Our own IPv4 prefixes; redistributed static routes |
| `bgp_damp.c` | Route flap damping |
| `bgp_tcpc.c` | TCP clients (`bgp-aux` application) for RPKI caches and BMP stations |
| `bgp_rpki.c` | RPKI-RTR client, VRP table, origin validation |
| `bgp_bmp.c` | BMP |
| `bgp_ipv4_table.c` | Routing tables of IPv4 unicast routes: import, install, advertise |
| `bgp_evpn_rib.c` | EVPN Adj-RIB-In, import policy, route selection, aliasing queries |
| `bgp_evpn_mpls.c` | EVPN over MPLS: labels, tunnels, receive entries, LSP check |
| `bgp_summary.c` | Counts per address family for `show bgp` and the API |
| `bgp_evpn_route.c` | Searching the EVPN routes: by MAC, IP, prefix, VNI, RD, route target, type or peer |
| `bgp_l2_mac.c` | EVPN dataplane programming (`bgp-evpn-l2` node), local MAC learning |
| `bgp_evpn_es.c` | Local Ethernet Segments, DF election, `bgp-evpn-es-filter` node |
| `bgp_evpn_limits.c` | Limits, route accounting, drop events, stats gauges |
| `bgp_api.c` | Binary API handlers (`bgp_evpn.api`): translate and call the `bgp_ctl_*` operations |
| `bgp_evpn.api` | Binary API definitions |
| `FEATURE.yaml` | VPP feature description |
| `tests/` | Test suites, the shared harness `bgp_test_lib.py`, the scripted speaker `bgp_evpn_speaker.py`, its RPKI-RTR cache and BMP station stubs `rtr_bmp_stub.py`, FRR in a namespace `bgp_frr.py` |
| `run_tests.sh` | Runs the suites, natively on Linux or in Docker (`--docker`) |
| `tests/container/` | Docker mode: toolchain setup, VPP build and suite runner |

### Session state machine

Idle → Connect → OpenSent → OpenConfirm → Established. A passive peer waits
in Active with the TCP connection up. Every state that waits on the peer has
a timer, so no session can stay stuck. See
[Session Timers](#session-timers) for the timers and the reconnect backoff.

**One session per peer.** When both sides connect at the same time, the
connection made by the side with the higher BGP identifier stays (RFC 4271
section 6.8):

| Our session when the peer connects | What happens |
|---|---|
| Idle, or Active without a transport | The connection is accepted. |
| Connect or OpenSent (our outbound connection) | The peer's connection is held until its OPEN is there. The peer's identifier is higher: ours is closed (Cease, subcode 7) and the peer's accepted. Ours is higher: the peer's is closed. In Connect, the peer's is accepted if ours is not up after 3 s. Without an OPEN it is closed after 10 s. |
| Active with a transport, OpenConfirm, Established | The new connection is rejected. Each of these states has a hold timer, so a stuck attempt is torn down and the peer's next connection is accepted. |

### Message types

- **OPEN**: capabilities:
  - multiprotocol: IPv4 unicast, L2VPN EVPN;
  - Route Refresh and Enhanced Route Refresh;
  - ADD-PATH (EVPN, when configured).

  The peer's capabilities are parsed, and routes are only sent for address
  families both sides negotiated.
- **UPDATE**:
  - IPv4 unicast NLRI;
  - MP_REACH/MP_UNREACH for EVPN types 1-5, with optional path IDs;
  - attributes: ORIGIN, AS_PATH (2-octet ASNs), NEXT_HOP, LOCAL_PREF
    (iBGP), Extended Communities, PMSI Tunnel. MED is used in the
    IPv4 best path selection and not sent on.

  A malformed UPDATE is answered with an UPDATE Message Error.
- **ROUTE-REFRESH**: normal, plus BoRR/EoRR (RFC 7313) for stale-route purge.
- **KEEPALIVE**: hold time / 3, in OpenConfirm and Established.
- **NOTIFICATION**:
  - hold timer expired;
  - FSM error (RFC 6608 subcodes);
  - Cease: admin reset, admin shutdown, peer deconfigured, maximum prefixes.

### Threading and synchronization

#### Where things run

| What | Thread |
|---|---|
| TCP connection for a BGP session (VPP transport) | The worker that receives its packets: chosen by NIC RSS and interface rx-placement, **not** by the plugin |
| VPP transport callbacks (`bgp_app_*_callback`) | The thread that owns the transport session |
| All BGP state: sessions, FSM, timers, RIB, peer config, EVPN route state | **Main thread** (`BGP_THREAD_INDEX`, 0) |
| CLI, binary API, `bgp-process`, `bgp-evpn-l2`, `bgp-l2-mac-scanner` | Main thread |

The plugin is a builtin application of the VPP session layer, so VPP calls the
transport callbacks on whichever worker owns each TCP connection. Those
callbacks never touch BGP state. Each one captures what it needs from the VPP
session on its own thread (handle, rx/tx fifo pointers, addresses) and posts
an event to the main thread with `session_send_rpc_evt_to_thread_force`. The
handlers (`bgp_accept_evt`, `bgp_connected_evt`, `bgp_rx_evt`,
`bgp_closed_evt` in `bgp_session.c`) run there in the session queue node.

Because the CLI, the API, the process nodes and the event handlers all run on
the main thread, and VPP runs them one at a time, BGP state needs no lock.

#### Rules for the BGP thread

The main thread never reads a worker's session pool (another thread may grow
it at any time). Instead it:

- **Reads and writes the fifos directly.** `svm_fifo_t` is single-producer /
  single-consumer and safe across threads. The fifo pointers are kept in
  `bgp_session_t` when the transport is attached.
- **Signals by handle.** TX with `session_program_tx_io_evt`, and dequeue
  notifications (so TCP reopens its receive window) with
  `session_program_transport_io_evt (handle, SESSION_IO_EVT_RX)`. Both only
  queue an event to the owning thread.
- **Closes by RPC.** `bgp_xport_close_handle` asks the owning thread to call
  `vnet_disconnect_session`. That is also the acknowledgement VPP waits for
  after a peer-initiated close.
- **Maps handles to sessions in `bm->session_by_handle`.** A handle is removed
  when the plugin closes the transport, so later events for it (rx, close)
  find nothing and are ignored. This replaces the old `session_t->opaque`
  back-reference, which needed a cross-thread write to invalidate.

Event ordering: events from one worker to the main thread are delivered in
order, so an accept is always handled before the rx events for that
connection. Data that arrives before the accept handler runs is read by the
handler itself once the session is attached.

#### Barrier

The worker barrier (`bgp_main_thread_lock`, which is
`vlib_worker_thread_barrier_sync` and nests) is only required around work
that changes state the workers read:

- FIB route add/remove (`bgp_rib_install_in_fib`, `bgp_rib_remove_from_fib`
  take it themselves, because they can be reached from UPDATE processing in
  an event handler, which does not hold it).
- VXLAN tunnel, bridge-domain and L2 FIB programming (`bgp-evpn-l2`).

The CLI and `bgp-process` still take it around larger operations. That is
harmless and kept for now.

#### Outbound connects

Outbound connects use `vnet_connect2`: VPP runs connects on its connect
thread (the first worker when there are workers) and the result comes back
through the connected callback, like any other transport event.

#### Placing the TCP connections

The plugin cannot choose the transport thread. To keep BGP's TCP processing
off the workers that carry dataplane traffic, steer it in VPP:

- Put the peering interface's rx queue on the main thread or a chosen
  worker: `set interface rx-placement <interface> queue <n> main` (or
  `worker <n>`). This moves all traffic on that queue, so it suits a
  dedicated peering/management interface.
- On NICs that support flow steering, direct TCP port 179 to one queue and
  place that queue: `test flow add ... proto tcp dst-port 179 redirect-to-queue
  <q>`, `test flow enable ...`, then `set interface rx-placement ... queue <q>
  ...`.

#### Limits and future work

- **One BGP thread, fixed at the main thread.** Running BGP processing on a
  chosen worker would also need the timers (`bgp-process`), the CLI and the
  API to hand off to that worker. Not done yet.
- **Session pool size.** All `bgp_session_t` now live in the main thread's
  pool, which has a fixed size (`BGP_MAX_PEERS`, 1024), and there is one per
  peer: a 1025th peer, configured or a dynamic neighbor, is refused.
- **One RPC per rx notification.** Each data arrival on the worker posts one
  event to the main thread. Fine for BGP message rates; batch per worker if a
  profile shows otherwise.

### EVPN design

#### Route types

| Type | Name | Received | Sent |
|---|---|---|---|
| 1 | Ethernet A-D (per-ES, per-EVI) | Aliasing, mass withdraw, single-active backup | For local Ethernet Segments |
| 2 | MAC/IP | Static L2 FIB entry on the tunnel to the selected VTEP | Learned MACs (with ESI on ES links), `bgp evpn announce mac-ip` |
| 3 | Inclusive Multicast (IMET) | Tunnel in the VNI's flood list | `bgp l2vpn evpn announce bd`, `bgp evpn announce imet` |
| 4 | Ethernet Segment | DF election for local segments | For local Ethernet Segments |
| 5 | IP Prefix | Route in the L3VNI's VRF via the BVI (ECMP) | `bgp evpn announce prefix` |

#### Extended communities

| Community | Use |
|---|---|
| Route Target (0x00/0x02) | `AS:VNI`, auto-derived or from a route-map |
| Encapsulation (0x03/0x0c) | Tunnel type 8, VXLAN, or 10, MPLS, by VNI. On every route we send. |
| MAC Mobility (0x06/0x00) | Sequence and sticky flag, used in route selection |
| ESI Label (0x06/0x01) | Single-active flag on per-ES A-D routes |
| ES-Import RT (0x06/0x02) | On Type 4 routes, from ESI bytes 1-6 |
| Router's MAC (0x06/0x03) | Type 5 inner destination MAC (VXLAN) |

#### VXLAN integration

- **VNI in labels:** the VNI is carried in the label fields (Type 2 Label1,
  Type 3 PMSI label, Type 5 label), as RFC 8365 specifies. A label that only
  matches a configured VNI when read MPLS-style (`>> 4`) is accepted too.
- **Tunnels:** one tunnel per (VNI, remote VTEP), named by VPP
  (`vxlan_tunnelN`), sourced from the VNI's originator interface address or
  the router-id. Tunnels are removed when no route needs them. Adopted
  tunnels are never removed.
- **Next hop:** the next hop of our routes is our VTEP address.

#### Receive path: replacing the dataplane agent

The plugin programs VXLAN tunnels, bridge-domain membership and L2 FIB entries
from the EVPN routes it receives. It keeps every received route, so this
state follows the routes and the config, not individual UPDATE messages.

#### EVPN Adj-RIB-In (`bgp_evpn_rib.c`)

Every received Type 2 and Type 3 route is stored, imported or not, keyed per
RFC 7432 section 7 and RFC 7911:

| Route | Key |
|---|---|
| Type 2 | peer, path ID, RD, Ethernet tag, MAC, IP |
| Type 3 | peer, path ID, RD, Ethernet tag, originating router IP |

- A re-advertisement of the same key replaces the route (implicit
  withdraw). A withdraw removes exactly that route.
- When a session goes down, all routes from that peer are removed.
- `show bgp l2vpn evpn rib [peer <addr>]` lists the table, with flags
  `imported`, `best` and `stale`.

How attributes are read:

| What | Source |
|---|---|
| VNI, Type 2 | Label1. RFC 8365 puts the 24-bit VNI there as is; a value that only matches a configured VNI after `>> 4` (MPLS-style) is read that way. |
| VNI, Type 3 | PMSI Tunnel label; else a non-zero Ethernet tag; else a route target whose value is a configured VNI; else the low 16 bits of a type 1 RD. |
| VTEP, Type 2 | MP_REACH next hop (IPv4 only; an IPv6 next hop is stored but not programmed). |
| VTEP, Type 3 | PMSI ingress-replication identifier; else the originating router IP. |
| MAC Mobility | Extended community 0x06/0x00: sequence number and sticky flag. |

**Our route distinguishers** are type 1, `<router-id>:<number>`. The number
is the VNI when it is at most 65535. It has 16 bits and a VNI 24, so above that
it is the VNI's low 16 bits, or the highest free number when another VNI here
has that one already (`show bgp l2vpn evpn paths` shows the RD). A VNI keeps
its number until VPP restarts. The per-ES routes of multihoming have number 0.

#### Selection and programming (`bgp_l2_mac.c`)

- **(VNI, MAC):** the best imported Type 2 route wins, following RFC 7432
  section 15. A sticky route wins first, then the highest MAC Mobility
  sequence, then the lowest VTEP address. The MAC gets a static L2 FIB entry
  on the tunnel to that VTEP. Withdrawing the route in use moves the MAC to
  the next best route. The MAC is only removed when no route provides it.
- **Tunnel (VNI, VTEP):** exists while an imported Type 3 route or a
  programmed MAC needs it. It is a member of the VNI's bridge domain, so it
  is in the flood set.
- **Adoption:** a tunnel with the same source, destination and VNI that
  already exists (for example created by the dataplane agent) is used as is.
  BGP never deletes it. If BGP added it to the bridge domain, BGP removes it
  from the bridge domain again. A tunnel already bridged into a different
  BD is not used.
- `show bgp l2vpn evpn dataplane` shows the programmed tunnels and MACs.

Every change only marks keys dirty. The `bgp-evpn-l2` node recomputes each
dirty key once per batch and applies the difference under the worker
barrier.

#### Tunnels in the bridge domain

- **Split horizon:** every tunnel BGP puts in a bridge domain joins
  split-horizon group 1. BUM received from one VTEP is never flooded to
  another, and nothing transits the overlay. This is what ingress
  replication requires (RFC 8365). If an adopted tunnel is already bridged
  in group 0, a warning is logged.
- **No data-plane learning on tunnels.** Remote MACs come from BGP only.
- **Tunnels changed by somebody else:** a tunnel that was deleted, or taken
  out of the bridge domain, is put back within a second.
- **Address change:** if a VNI's originator address changes, its tunnels are
  rebuilt.

#### Bridge domains that come and go

A bridge domain can be created and deleted while BGP runs, with the VNI
mapping left in place. No session is reset.

- **Deleted:** take the ports (and the BVI of an L3VNI) out of it, then
  delete it. Our tunnels don't have to be removed first: VPP tells BGP before
  it checks for members, and if only BGP's tunnels are left they are removed
  with their MACs, MPLS labels and Type 5 routes. If another port is still in
  the bridge domain, VPP refuses the delete as usual and nothing changes.
- **While it is gone:** our routes of the VNI (Types 1 per EVI, 2, 3 and 5)
  are withdrawn, so remote PEs stop sending to us. `show bgp l2vpn evpn
  paths` shows them as "not announced". Received routes stay stored.
- **Created:** the tunnels, MACs and labels are programmed and our routes
  announced at once. Configured routes don't have to be announced again;
  local MACs are announced when they are learned again.
- **L3VNI:** if the BVI is another interface now, BGP uses the new one, and
  the router MAC in our Type 5 routes follows it, within a second of the BVI
  joining the bridge domain.

The immediate reaction needs `bd_change_callback.patch`
([VPP patches](#vpp-patches)). Without it, changes are seen within a second,
but VPP refuses to delete a bridge domain with flooding tunnels
("Bridge domain has member interfaces") until `bgp l2vpn evpn vni <vni> bd
<bd> del`. Don't delete one that only has MPLS unicast tunnels without the
patch: they are not in VPP's member list, so it does not protect them.

#### Local MACs and MAC mobility

- **Advertising:** the L2 FIB is walked once a second for dynamically
  learned MACs on local ports (VXLAN tunnels and BVIs are skipped). Each
  one is advertised with:
  - next hop = the VNI's local VTEP, the same address our tunnels are
    sourced from;
  - the ESI of the port's Ethernet Segment, if any.

  A MAC that ages out, or moves back to a tunnel, is withdrawn.
- **Remote MACs are not static.** They are installed no-age, so VPP's
  learning can still move them to a local port when the host moves here.
  VPP never re-learns a static MAC.
- **Mobility sequence:** a MAC that moves here is advertised with the best
  remote MAC Mobility sequence + 1, and stays local while our sequence is
  higher. A remote route with a higher sequence wins it back; our route is
  then withdrawn on the next walk.

#### Configuration changes are applied to stored routes

Inbound soft reconfiguration is always on for EVPN. These changes re-evaluate
the stored routes, with no session reset and no refresh:

- `bgp l2vpn evpn vni <vni> bd <bd> [...]`: routes received before the
  mapping existed are programmed now. Changing a BD's VNI, or its
  originator, rebuilds its tunnels. One VNI maps to one BD.
- `bgp l2vpn evpn vni <vni> bd <bd> del`: removes the mapping and its
  programming, and withdraws our own routes for that VNI.
- `bgp l2vpn evpn auto-rt {enable|disable} import`,
  `bgp l2vpn evpn route-map …` and `bgp l2vpn evpn import-policy …`: import
  policy applies to the stored routes.
  - By default a route needs a route target in its VNI's import set: the
    auto RT `<AS>:<VNI>` (on by default) plus the import RTs of the VNI's
    route-map.
  - `auto-rt enable import any-as` matches `<any AS>:<VNI>`, including
    the RFC 8365 auto-derived form (VNI in the low 24 bits). Route-map
    wildcards `*:<n>` do the same for one value.
  - `import-policy any` turns the check off.
  - Route targets of type 0x00 (2-byte AS), 0x01 (IPv4) and 0x02 (4-byte AS)
    are encoded and decoded in each type's own layout.
- `bgp router-id <ip>`: VNIs without an originator interface rebuild their
  tunnels.
- `clear bgp soft <peer> inbound`: re-evaluates that peer's EVPN routes. For
  IPv4 and IPv6 it uses the stored Adj-RIB-In, or sends a ROUTE-REFRESH if
  soft-reconfiguration is off.

Outbound, an auto-RT export change re-sends our EVPN routes, and a VNI-map
change those of the VNI. Ethernet Segment routes are sent only when they
change.

#### ADD-PATH (RFC 7911)

```
vpp# bgp peer add-path <peer> l2vpn-evpn {receive|send|both|disable}
vpp# clear bgp session <peer>          # applies on the next session
```

- **Receive:** each path ID is stored as its own route.
- **Send:** we send one path per NLRI, with path ID 1.
- **Status:** `show bgp peer <peer>` shows what was offered and negotiated.
- **IPv4 and IPv6 unicast:** `bgp peer add-path <ip> ipv4-unicast` or
  `ipv6-unicast`, see [BGP-4 protocol features](#bgp-4-protocol-features).

#### Route refresh

- **Capabilities:** Route Refresh and Enhanced Route Refresh (RFC 7313) are
  advertised.
- **Enhanced refresh from the peer:** on BoRR its routes are marked stale;
  on EoRR any that were not re-sent are removed.
- **Refresh requests from the peer:** every route of that address family it
  has from us is sent again, bracketed by BoRR and EoRR when that was
  negotiated.
- **End-of-RIB:** sent after the initial table for each negotiated AFI/SAFI.

All of this is for IPv4 unicast, IPv6 unicast and L2VPN EVPN.

#### Outbound encoding

- **Gating by capability:** EVPN routes go only to peers that negotiated
  L2VPN EVPN, and IPv4 routes only to peers that negotiated IPv4 unicast.
  RFC 4760: a peer with no MP capability is IPv4 unicast only.
- **Extended communities:** every EVPN route carries the VXLAN Encapsulation
  extended community.
- **Type 3:** carries a PMSI Tunnel attribute (ingress replication, label =
  VNI, identifier = originating IP), as RFC 8365 requires.

#### ESI multihoming (RFC 7432 section 8, RFC 8365 section 8)

**Remote Ethernet Segments**, where a CE is multihomed to other PEs:

| Function | Behaviour |
|---|---|
| Aliasing | A MAC advertised with a non-zero ESI can be reached through any PE with both a per-ES A-D route (Type 1, tag MAX-ET) for the ESI and a per-EVI A-D route for the VNI. VPP's L2 FIB has one output per MAC, so MACs are spread across those PEs by a hash of the MAC. This is per-MAC load sharing, not per-flow. |
| Mass withdraw | Withdrawing a PE's per-ES A-D route removes that PE for every VNI at once, so its MACs move to the remaining PEs. |
| Single-active ES | ESI Label flag set: the advertising PE is used. If it loses the ES, the first remaining PE is used as the backup path. |

**Local Ethernet Segments**, where this PE is one of the CE's PEs:

```
vpp# bgp l2vpn evpn es 00:11:22:33:44:55:66:77:88:99 interface GigabitEthernet0/8/0.100 [single-active]
vpp# show bgp l2vpn evpn es
```

- **Attachment:** the interface must be in a bridge domain mapped to a VNI.
  Configure the same ESI on several interfaces (for example one per VLAN
  subinterface) to put the ES in several VNIs. Deleting the interface removes
  its attachment, and withdraws the routes with the last one: attach a new
  interface again.
- **Routes advertised:**
  - Type 4 ES route, with the ES-Import RT taken from ESI bytes 1-6;
  - one per-ES A-D route, carrying the RT of every VNI on the ES and the ESI
    Label community;
  - one per-EVI A-D route per VNI.
- **DF election** (RFC 7432 8.5 service carving, by VNI as in RFC 8365 8.2):
  the members are this PE plus the originators of imported Type 4 routes
  for the ESI, in ascending address order. The DF is `members[VNI mod N]`,
  elected after a 3 s wait from configuration. Other algorithms, sent in the DF
  Election extended community:
  - HRW (RFC 8584 3.2), with the VNI as the Ethernet Tag;
  - highest or lowest preference (RFC 9785). On a tie the PE with Don't
    Preempt, then the lowest address. We never set Don't Preempt ourselves: a
    PE that comes back takes its VNIs back.

  A member without the community, with another algorithm, or with the AC-DF
  capability makes it modulo for all (RFC 8584 2.2).
- **BUM filter:** the `bgp-evpn-es-filter` node runs on the interface-output
  arc of each attachment. It acts on broadcast, multicast and unknown
  unicast that arrived on a BGP tunnel:
  - a non-DF drops it;
  - local bias (RFC 8365 8.3.1): it is always dropped if it came from
    another PE on the same ES.

  Known unicast and locally received traffic always pass. Drops are counted
  as node errors (`show errors`).
- **MAC advertisement:** MACs learned on an attachment are advertised with
  its ESI.
- **MAC sync:** a MAC that another ES member advertises with our ESI is
  programmed on our local attachment, not on a tunnel.

#### Type 5 IP prefix routes (RFC 9136), symmetric IRB

Interface-less model: each route carries the Router's MAC extended community.

```
vpp# ip table add 10
vpp# set interface ip table loop1 10
vpp# set interface l2 bridge loop1 500 bvi
vpp# bgp l2vpn evpn l3vni 9000 bd 500 bvi loop1
vpp# bgp evpn announce prefix 192.168.60.0/24 l3vni 9000
```

- **Receive:** an imported IPv4 or IPv6 Type 5 route for an L3VNI gets, for
  each advertising VTEP:
  - a VXLAN tunnel in the L3VNI bridge domain;
  - a static L2 FIB entry for the VTEP's router MAC on that tunnel;
  - a static neighbor (VTEP IP → router MAC) on the BVI, with no host route;
  - a FIB path via the BVI in the BVI's VRF of the prefix's family. An IPv6
    prefix has the IPv4 VTEP as its next hop, and uses the same neighbor.

  Several VTEPs for one prefix give ECMP. Routes use their own FIB source,
  `bgp-evpn`.
- **Host routes (RFC 9135 symmetric IRB):** a received Type 2 MAC/IP route
  with a second label (the L3VNI), a router MAC and a route target of the
  L3VNI's import set is also a /32 or /128 route in that L3VNI's VRF, via
  the VTEP, the same way as a Type 5 prefix. Its MAC is still programmed in
  its own bridge domain. VXLAN only: over MPLS, Type 2 routes give no host
  routes.
- **Send:** `bgp evpn announce|withdraw prefix` sends a Type 5 route with
  our BVI MAC as the router MAC and our VTEP as the next hop, for an IPv4 or
  IPv6 prefix.
  With a gateway IP (`gw`) the route has no router MAC.
- **Gateway IP (RFC 9136 4.1):** a received route with a gateway IP and no
  router MAC is a route to the gateway in the VRF. The VRF needs a way to it: a
  BVI in the gateway's subnet, whose bridge domain has the gateway's MAC from a
  Type 2 route, or a host route. When the gateway's MAC moves to another PE,
  the prefix follows. Its label can be 0: the route target then gives the
  L3VNI. VXLAN only.
- **Not programmed:** routes with neither a router MAC nor a gateway IP. They
  are stored and visible in `show bgp l2vpn evpn rib`.

#### Not supported yet

- **MPLS:** local Ethernet Segments (ESI labels), labels per MAC or per
  (VNI, Ethernet Tag), and learning LSPs by BGP.
- **Per-flow aliasing:** VPP's L2 FIB has no ECMP, so aliasing is per MAC.
- **DF election:** AC-influenced DF (RFC 8584 4), and Don't Preempt for our
  own preference (RFC 9785 4.3).
- **ESI on the ES-Import RT:** ESI types are not validated. The RT always
  uses ESI bytes 1-6.
- **Type 5 overlay indexes:** an ESI as overlay index is not used, nor a
  gateway IP over MPLS.
- **IPv6 VTEPs.**
- **Encap FIB:** only the default encap FIB is used for tunnels.

### IPv4 unicast RIB

`bgp_rib.c` keeps the IPv4 unicast routes: received from peers, announced
locally (`bgp announce`) or redistributed (connected and static routes,
`bgp_redist.c`).

- **Storage:** every path of every peer, one per peer and prefix. A path holds
  next hop, LOCAL_PREF, MED, ORIGIN, AS_PATH, route targets, the session it came from and the
  flags valid / best / advertised / FIB-installed / stale. A prefix holds the
  list of its paths, the best one, and what is in the FIB.
- **A path is removed only when** its peer withdraws it (or announces it with
  an AS_PATH we reject), does not re-send it in an enhanced route refresh, or
  its session goes down. Other peers' paths are not affected. A new
  announcement from the same peer replaces that peer's path.
- **Best path:** selected again on every change to a path of the prefix
  (RFC 4271 9.1.2.2). In order: highest LOCAL_PREF, shortest AS_PATH, lowest
  ORIGIN, lowest MED (only between paths from the same neighbouring AS; a
  missing MED is 0), eBGP over iBGP, lowest IGP cost to the next hop, lowest
  router-id, lowest peer address.
  - The IGP cost is the `preference` of the route to the next hop in VPP's main
    table: 0 for a connected route, 0-255 for others. linux-cp sets it from
    the kernel route's metric (its low 8 bits). It is compared for IPv4 unicast
    only. ECMP needs equal costs.
  - Only usable paths take part: the next hop must have a route and not be
    one of our own addresses, and the path must not be suppressed by flap
    damping or rejected by RPKI.
  - An AS_SET counts as 1 in the AS_PATH length (its ASNs are used for loop
    detection, and not passed on); confederation segments count as 0.
  - A path from another member AS of the confederation is internal, like an
    iBGP one (RFC 5065).
- **Tables:** selection runs once per
  [routing table](#ipv4-unicast-routing-tables), among the paths it imports,
  and once for the peers, among the paths of every advertised table.
- **FIB:** the best path is installed, with up to `maximum-paths` equal
  paths next to it (ECMP). When another path becomes best it replaces the old
  one in a single FIB update; the route is removed only when no path is
  left. Routes use their own FIB source, `bgp`,
  with a lower priority than API and CLI routes: a static route for the same
  prefix wins, and BGP takes over again when it is deleted.
- **Advertisement:** the best path goes to every other established peer that
  negotiated IPv4 unicast, also to one that comes up later. It never goes
  back to the peer it came from, nor from one iBGP peer to another (split
  horizon), unless this is a route reflector. When the best path changes the peers get the
  new one, or a withdraw if they may not have it. A prefix announced with
  `bgp announce` is sent instead of a learned path. AS_PATH, LOCAL_PREF and
  next hop follow the [iBGP and eBGP rules](#ibgp-and-ebgp-peers).
- **Soft reconfiguration:** with `bgp peer soft-reconfiguration <ip>
  inbound`, received routes are also kept in a per-session Adj-RIB-In and
  can be re-applied with `clear bgp soft <ip> inbound`. Without it, that
  command sends a ROUTE-REFRESH.
- **Enhanced Route Refresh:** on BoRR from the peer its routes are marked
  stale; on EoRR the ones not re-sent are removed.
- **CLI:** `show bgp rib`, `show bgp routes`, `show bgp routes advertised to
  <ip>`, `show bgp routes received from <ip>`, `clear bgp rib` (drops every path; the peers are not
  asked to send them again: use `clear bgp soft <ip> inbound` for that).

### BGP policy status

IPv4 and IPv6 unicast routes pass, per peer, family and direction, a prefix-list, a
community-list and a route-policy (see
[BGP-4 protocol features](#bgp-4-protocol-features)). IPv4 routes are also filtered by
route target per routing table (see
[IPv4 unicast routing tables](#ipv4-unicast-routing-tables)). EVPN routes
have **route-target policy**: VNI import sets (auto-RT, route-maps with
import and export route targets, `import-policy`), described in
[EVPN Import Policy and Route-Maps](#evpn-import-policy-and-route-maps),
plus the [memory limits](#memory-limits) and the
[iBGP and eBGP checks](#ibgp-and-ebgp-peers) (AS loop, leftmost AS).
Route-policies do not apply to EVPN routes.

Where the policies run (`bgp_policy.c`):
- **Inbound:** `bgp_policy_in`, after the UPDATE is parsed and the AS_PATH
  checks pass, before `bgp_rib_add_entry` in `bgp_parse_update`. With soft
  reconfiguration a policy change is applied from the Adj-RIB-In.
- **EVPN import:** `bgp_evpn_rt_import_match`, applied to stored routes, so a
  policy change re-evaluates without a refresh.
- **Outbound:** `bgp_policy_out` in the IPv4 UPDATE encoders
  (`bgp_packet.c`); a change sends the differences.
- **IPv6:** `bgp_policy_in6` and `bgp_policy_out6`, called from `bgp_rib6.c`.

See [Before changing the policy engine](#before-changing-the-policy-engine).
