# BGP EVPN plugin for VPP

A BGP-4 speaker that runs inside [VPP](https://fd.io), with IPv4 and IPv6
unicast and L2VPN EVPN. It programs what it learns straight into VPP: routes in
the FIB, VXLAN and MPLS tunnels, and MAC addresses in the L2 FIB. There is no
routing daemon next to VPP and nothing to keep in sync with one.

- **EVPN** route types 1 to 5 over VXLAN or MPLS, multihoming, symmetric IRB,
  ARP/ND suppression, duplicate MAC detection.
- **IPv4 and IPv6 unicast** with route-policies, prefix-, community- and AS-path
  lists, ECMP, ADD-PATH, aggregation, RPKI origin validation.
- **Sessions** over IPv4 or IPv6: peer groups and dynamic neighbors, route
  reflection, confederations, graceful restart, BFD, TCP-MD5 and TCP-AO, BMP.
- **Configured** from `startup.conf`, the CLI or the binary API. `show bgp
  config` shows the result as commands.

It works with FRR and GoBGP; the tests run against both. It is experimental:
the state in [FEATURE.yaml](FEATURE.yaml) says so, and the binary API may still
change.

## Build

For VPP 26.10 and 27.02. The plugin needs a few small VPP patches, which are in
[patches/](patches/README.md); the script puts them in your VPP tree, links the
plugin into it and builds:

```sh
git clone https://github.com/FDio/vpp ../vpp && git -C ../vpp checkout v26.10
make -C ../vpp install-dep               # once
scripts/build-in-vpp.sh ../vpp           # --release for a release build
```

## Try it

```
vpp# bgp local-as 65000
vpp# bgp router-id 10.0.0.1
vpp# bgp prefix-list ANY seq 10 permit 0.0.0.0/0 le 32
vpp# bgp enable
vpp# bgp peer add remote 10.0.0.2 remote-as 65001
vpp# bgp peer filter 10.0.0.2 in prefix-list ANY
vpp# bgp peer filter 10.0.0.2 out prefix-list ANY
vpp# bgp announce 192.0.2.0/24
vpp# bgp peer connect 10.0.0.2
vpp# show bgp
```

An eBGP peer without a filter gets and gives no routes (RFC 8212), hence the
prefix-list.

VPP master has a `bgp` plugin of its own. Only one of the two can run: disable
the other in `startup.conf`
([how](docs/README.md#vpp-patches)).

## Documentation

- [docs/README.md](docs/README.md): features, a configuration guide that ends
  with a complete EVPN leaf, and the reference for every command and API message.
- [patches/README.md](patches/README.md): the VPP patches and how to build.

## Test

```sh
./run_tests.sh --docker                  # builds VPP and runs the fast suites
```

The suites, and what each one covers, are in
[docs/README.md](docs/README.md#testing).

## Licence

Copyright (c) 2026 Russell McConnachie. Apache License 2.0, see
[LICENSE](LICENSE).
