# VPP patches

The VPP patches this plugin uses, one set per VPP release: `v26.10/` and
`v27.02/`. They are the sets applied to VPP when it is built with this plugin,
so this repository builds on its own.

## Building VPP with the plugin

```sh
git clone https://github.com/FDio/vpp ../vpp && git -C ../vpp checkout v26.10
make -C ../vpp install-dep               # once
scripts/build-in-vpp.sh ../vpp           # link, patch, make build (debug)
scripts/build-in-vpp.sh ../vpp --release # make build-release
```

`scripts/build-in-vpp.sh`:

1. links this repository into `<vpp>/src/plugins/bgp_evpn`;
2. applies the patch set for the tree's release
   (`scripts/vpp-apply-patches.sh`): every `*.patch` in it, in name order. A
   patch already in the tree is skipped. One that does not apply stops it;
3. runs `make build` (or `build-release`).

**Which set.** The release of the tree's ref (`scripts/vpp-patch-set.sh`):
`v26.10`, `v26.10.1`, `v26.10-rc2` and `stable/2610` use `v26.10/`. For a
branch such as `master` or a commit, the release that `git describe` names:
`v27.02-rc0-1100-g07ea51cc1` uses `v27.02/`. `--patch-set NAME` overrides it.

**A VPP commit that already has a change.** `--skip PATCH`. For example, VPP
`180102a52` (TCP-AO) builds with the `v27.02` set and
`--skip l2fib_learn_count_warning.patch`, which does not apply to that commit.

`run_tests.sh` applies the same set before it builds the test VPP
(`--patch-set`, `--skip-patch`).

## The patches

What each one is for, and what the plugin loses without it: docs/README.md,
"VPP patches".

| Patch | v26.10 | v27.02 | Purpose |
| --- | --- | --- | --- |
| `vxlan_export_tunnel_api.patch` | ✓ | ✓ | Exports `vnet_vxlan_add_del_tunnel` and `vxlan_main` from the vxlan plugin. Without it the plugin cannot create VXLAN tunnels and runs as a BGP speaker only for VXLAN VNIs. |
| `bd_change_callback.patch` | ✓ | ✓ | Adds `bd_register_change_callback()`: VPP tells the plugin when a bridge domain is created or is about to be deleted, so its EVPN tunnels leave and rejoin it. Looked up at run time. |
| `l2fib_age_minute_boundary.patch` | ✓ | ✓ | VPP fix: an L2 FIB age scan that runs across a minute boundary no longer ages out (and re-learns) every busy MAC, which BGP would withdraw and announce again. |
| `adj_l2_rewrite_headroom.patch` | ✓ | ✓ | VPP fix: the L2 rewrite and midchain nodes drop a packet instead of writing past the buffer headroom when it loops through tunnel encapsulation (a crash otherwise). |
| `adj_delegate_walk_reentry.patch` | ✓ | ✓ | VPP fix: no endless FIB walk (the main thread hangs) when BFD changes the state of a neighbor that L2 MPLS tunnels use. |
| `bfd_admin_down_forwarding.patch` | ✓ | ✓ | VPP fix: turning BFD off (AdminDown) does not stop forwarding to the neighbor for some seconds. |
| `fib_node_list_walk_removal.patch` | ✓ | ✓ | VPP fix: withdrawing a route no longer uses a freed FIB list element when another route's next hop is inside it and the other way round (a crash otherwise, which a BGP peer can cause). |
| `tcp_deleted_interface.patch` | ✓ | ✓ | VPP fix: a TCP connection forgets its interface when that is deleted, for example a loopback that BGP runs on (a crash otherwise). |
| `l2fib_learn_count_warning.patch` | ✓ | ✓ | Removes a warning logged on almost every learned MAC when MAC events are on. |
| `l2fib_export_entry_api.patch` | ✓ | ✓ | Exports `l2fib_main`, `l2fib_add_entry` and `l2fib_del_entry`. A no-op on 26.10; on 27.02 the build fails without it. |
| `mpls_tunnel_export_api.patch` | | ✓ | Exports the L2 MPLS tunnel API, `fib_path_ext_list_flush`, `bd_add_member` and `bd_remove_member` for EVPN over MPLS. The build fails without it. |
| `fib_export_query_api.patch` | | ✓ | Exports the FIB queries for next-hop tracking and static route redistribution. The build fails without it. |
| `bfd_export_session_api.patch` | | ✓ | Exports the BFD session API from the bfd plugin. Without it `bgp peer bfd` is refused. |
| `bfd_export_session_change_api.patch` | | ✓ | Exports the functions that change a BFD session. Without it new BFD timers and `bgp peer bfd <ip> off` close the BGP session at the peer. |
| `bd_export_ip_mac_api.patch` | | ✓ | Exports `bd_add_del_ip_mac` and `bd_set_flags` for ARP/ND suppression. Without it `arp-suppress` is refused. |

The plugin also uses VPP's own `vxlan` and `bfd` plugins (build them too) and
no other plugin. On 27.02 libvnet exports only `__clib_export` symbols, which
is why the export patches are needed there.

TCP-MD5 and TCP-AO need a VPP with TCP authentication (`tcp_ao.h`, VPP master
from 865f16555), not a patch.
