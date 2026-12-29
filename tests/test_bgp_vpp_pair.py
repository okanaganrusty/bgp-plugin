#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Two VPP instances peering with each other (topology: bgp_pair_lib.py).

The other suites check VPP against a scripted speaker or GoBGP. Here both ends
are the plugin, so every test covers its encoder, its decoder and both
dataplanes at once, and packets go in at one VPP and out at the other.

The whole suite runs over eBGP and over iBGP:
  - session: active and passive side, both address families
  - IPv4 route updates: announce, change, withdraw, in bulk, both ways at once
  - VXLAN tunnels and bridge domains: right VNI, endpoints, BD and
    split-horizon group; VNIs added and removed while the session is up
  - EVPN Type 2 and Type 3 routes injected, updated and withdrawn
  - learned MACs: unicast, flooding and VNI isolation end to end; a host that
    moves between the VPPs
  - Type 5: tenant traffic routed from one VPP's VRF to the other's
  - EVPN over MPLS: the same traffic with labels, switched live
  - recovery: session clear, both sides active, BGP disabled and enabled, and
    a killed and restarted VPP
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_pair_lib import VppPair, L3VNI, VNI_1, VNI_2, VRF  # noqa: E402

BCAST = "ff:ff:ff:ff:ff:ff"
N_BULK = 200


def frame(src, dst, tag=0):
    return (
        Ether(src=src, dst=dst)
        / IP(src="10.5.0.1", dst="10.5.0.2")
        / UDP(sport=1000 + tag, dport=2000)
        / Raw(bytes([tag]) * 64)
    )


class PairTests(VppPair):
    """The tests; run by the eBGP and iBGP classes below."""

    converge_timeout = 60

    def setUp(self):
        super().setUp()
        # Once the pair failed to converge, do not wait a minute per test.
        cls = type(self)
        timeout, cls.converge_timeout = cls.converge_timeout, 5
        self.wait_converged(timeout)
        cls.converge_timeout = 60

    def both_ways(self):
        """(local, remote) for each direction."""
        return [(n, n.peer) for n in self.nodes]

    def learn(self, node, pg, mac):
        """A host frame into pg; returns once the peer has the MAC on the
        tunnel to node (Type 2 route for a learned MAC)."""
        vni = VNI_1 if pg is node.pg0 else VNI_2
        peer_pg = node.peer.pg0 if vni == VNI_1 else node.peer.pg1
        self.send(node, pg, [frame(mac, BCAST)], [(peer_pg, 1)])
        self.wait_for(
            lambda: node.peer.mac_vtep(node.peer.bds[vni], mac) == node.vtep,
            msg=f"{node.peer}: MAC {mac} learned by {node} " "not programmed",
        )

    def check_l2_traffic(self, tag):
        """Known unicast both ways between new hosts in VNI_1."""
        ha, hb = f"02:00:01:{tag:02x}:00:01", f"02:00:01:{tag:02x}:00:02"
        self.learn(self.a, self.a.pg0, ha)
        self.learn(self.b, self.b.pg0, hb)
        for n, src, dst in ((self.a, ha, hb), (self.b, hb, ha)):
            pkts = [frame(src, dst, i) for i in range(5)]
            (rx,) = self.send(n, n.pg0, pkts, [(n.peer.pg0, 5)])
            for sent, got in zip(pkts, rx):
                self.assertEqual(
                    bytes(got),
                    bytes(sent),
                    "frame changed on its way through the tunnel",
                )

    # ---- session -------------------------------------------------------------
    def test_01_session(self):
        """Established on the active and the passive side, with the expected
        link type and both address families negotiated."""
        link = "iBGP" if self.AS_A == self.AS_B else "eBGP"
        for n, peer in self.both_ways():
            out = n.cli(f"show bgp peer {peer.ip}")
            self.assertIn(f"Session: {link} ({n.mode})", out)
            p = n.vapi.bgp_peer_dump(remote_addr=peer.ip)[0]
            self.assertTrue(p.cap_ipv4_unicast)
            self.assertTrue(p.cap_l2vpn_evpn)

    # ---- IPv4 unicast ----------------------------------------------------------
    def test_02_ipv4_route_updates(self):
        """A prefix is installed in the peer's FIB, follows a changed next hop
        and goes away when withdrawn."""
        for n, peer in self.both_ways():
            pfx = f"172.20.{n.n}.0/24"
            self.addCleanup(n.cli_quiet, f"bgp announce {pfx} del")
            n.cli(f"bgp announce {pfx} next-hop {n.ip4}")
            self.wait_for(
                lambda: peer.fib().get(pfx) == {n.ip4},
                msg=f"{peer}: {pfx} not installed",
            )
            n.cli(f"bgp announce {pfx} next-hop {n.vtep}")
            self.wait_for(
                lambda: peer.fib().get(pfx) == {n.vtep},
                msg=f"{peer}: {pfx} did not follow the new next hop",
            )
            n.cli(f"bgp announce {pfx} del")
            self.wait_for(
                lambda: pfx not in peer.fib(), msg=f"{peer}: {pfx} not withdrawn"
            )

    def test_03_ipv4_bulk_both_ways(self):
        """Both VPPs announce many prefixes at the same time; every other one
        is withdrawn; the rest stay."""
        pfx = {
            n: [f"172.{20 + n.n}.{i}.0/24" for i in range(N_BULK)] for n in self.nodes
        }

        def cleanup():
            for n in self.nodes:
                for p in pfx[n]:
                    n.cli_quiet(f"bgp announce {p} del")

        self.addCleanup(cleanup)

        def got(n):
            """The peer's bulk prefixes in n's FIB, with the right next hop."""
            fib, want = n.fib(), set(pfx[n.peer])
            return {p for p, nh in fib.items() if p in want and nh == {n.peer.ip4}}

        for i in range(N_BULK):
            for n in self.nodes:
                n.cli(f"bgp announce {pfx[n][i]} next-hop {n.ip4}")
        for n in self.nodes:
            self.wait_for(
                lambda: got(n) == set(pfx[n.peer]), 30, f"{n}: bulk prefixes missing"
            )
        for i in range(0, N_BULK, 2):
            for n in self.nodes:
                n.cli(f"bgp announce {pfx[n][i]} del")
        for n in self.nodes:
            self.wait_for(
                lambda: got(n) == set(pfx[n.peer][1::2]),
                30,
                f"{n}: wrong prefixes left after the withdraws",
            )

    # ---- VXLAN tunnels and bridge domains ------------------------------------------
    def test_04_tunnels_and_bridge_domains(self):
        """One tunnel per VNI, from our VTEP to the peer's, a member of the
        bridge domain this side maps the VNI to, in split-horizon group 1."""
        for n, peer in self.both_ways():
            tun = {t.vni: t for t in n.vapi.vxlan_tunnel_dump(sw_if_index=0xFFFFFFFF)}
            self.assertEqual(set(tun) - {L3VNI}, {VNI_1, VNI_2})
            for vni, bd in n.bds.items():
                t = tun[vni]
                self.assertEqual(
                    (str(t.src_address), str(t.dst_address)), (n.vtep, peer.vtep)
                )
                members = n.bd_members(bd)
                self.assertEqual(members.get(t.sw_if_index), 1)
                others = set(n.tunnels()) - {t.sw_if_index}
                self.assertFalse(
                    others & set(members), f"{n}: tunnel of another VNI in BD {bd}"
                )
            routes = n.rib_routes(" type 3 ")
            self.assertEqual(len(routes), 2, routes)
            for r in routes:
                self.assertIn(f"vtep {peer.vtep} imported", r)

    def test_05_vni_added_and_removed(self):
        """A VNI mapped while the session is up gets its tunnel on both sides
        and carries traffic; unmapping it on one side removes both."""
        vni, bds = 70000, {self.a: 300, self.b: 310}  # VNI above 16 bits

        def cleanup():
            for n, bd in bds.items():
                n.cli_quiet(f"bgp l2vpn evpn vni {vni} bd {bd} del")
                n.cli(f"set interface l2 bridge {n.pg1.name} {n.bds[VNI_2]}")
                n.del_bd(bd)

        self.addCleanup(cleanup)

        # Mapped on A only: B stores A's route but has nothing to program.
        self.a.add_vni(vni, bds[self.a])
        self.wait_for(
            lambda: self.b.rib_routes(f" vni {vni} "),
            msg="VPP-B: no Type 3 route for the new VNI",
        )
        self.assertIsNone(self.b.find_tunnel(vni, self.a.vtep))
        self.assertIsNone(self.a.find_tunnel(vni, self.b.vtep))

        # Mapped on B too: the stored route is programmed.
        self.b.add_vni(vni, bds[self.b])
        for n in self.nodes:
            self.wait_for(
                lambda: n.find_tunnel(vni, n.peer.vtep) in n.bd_members(bds[n]),
                msg=f"{n}: no tunnel in the new BD",
            )
            n.cli(f"set interface l2 bridge {n.pg1.name} {bds[n]}")
        self.send(
            self.a, self.a.pg1, [frame("02:00:05:00:00:01", BCAST)], [(self.b.pg1, 1)]
        )

        # Unmapped on B: B withdraws, so both tunnels go.
        self.b.cli(f"bgp l2vpn evpn vni {vni} bd {bds[self.b]} del")
        for n in self.nodes:
            self.wait_for(
                lambda: n.find_tunnel(vni, n.peer.vtep) is None,
                msg=f"{n}: tunnel of the unmapped VNI still there",
            )
        self.wait_for(
            lambda: not self.a.rib_routes(f" vni {vni} "),
            msg="VPP-A still has B's routes for the unmapped VNI",
        )

    def test_06_imet_withdraw(self):
        """Withdrawing a Type 3 route takes the peer out of the flood list."""
        for n, peer in self.both_ways():
            self.addCleanup(n.cli, f"bgp l2vpn evpn announce bd {n.bds[VNI_2]}")
            n.cli(f"bgp evpn withdraw imet vni {VNI_2} originating-ip {n.vtep}")
            # A learned MAC may keep the tunnel itself; the flood entry goes.
            self.wait_for(
                lambda: not [
                    r for r in peer.rib_routes(" type 3 ") if f" vni {VNI_2} " in r
                ],
                msg=f"{peer}: Type 3 route not withdrawn",
            )
            self.assertIsNotNone(
                peer.find_tunnel(VNI_1, n.vtep), "the other VNI lost its tunnel"
            )

    # ---- EVPN Type 2 ---------------------------------------------------------------
    def test_07_type2_injection(self):
        """Injected MAC/IP routes are programmed on the tunnel to the VPP that
        announced them, in the bridge domain of their VNI only; a new IP
        replaces the route; a withdraw removes it."""
        for n, peer in self.both_ways():
            for vni, other in ((VNI_1, VNI_2), (VNI_2, VNI_1)):
                mac = f"02:00:07:0{n.n}:{vni >> 8:02x}:01"
                cmd = f"mac-ip mac {mac} ip 10.7.{n.n}.%d vni {vni}"
                self.addCleanup(n.cli_quiet, f"bgp evpn withdraw {cmd % 5}")
                n.cli(f"bgp evpn announce {cmd % 5} next-hop {n.vtep}")
                self.wait_for(
                    lambda: peer.mac_vtep(peer.bds[vni], mac) == n.vtep,
                    msg=f"{peer}: injected MAC not programmed",
                )
                self.assertEqual(
                    peer.l2fib(peer.bds[vni], mac).sw_if_index,
                    peer.find_tunnel(vni, n.vtep),
                )
                self.assertIsNone(
                    peer.l2fib(peer.bds[other], mac),
                    "MAC also in the other VNI's bridge domain",
                )

                n.cli(f"bgp evpn announce {cmd % 6} next-hop {n.vtep}")
                self.wait_for(
                    lambda: [f" ip 10.7.{n.n}.6 " in r for r in peer.rib_routes(mac)]
                    == [True],
                    msg=f"{peer}: want only the route with the new IP",
                )
                self.assertEqual(peer.mac_vtep(peer.bds[vni], mac), n.vtep)

                n.cli(f"bgp evpn withdraw {cmd % 6}")
                self.wait_for(
                    lambda: peer.l2fib(peer.bds[vni], mac) is None
                    and not peer.rib_routes(mac),
                    msg=f"{peer}: MAC not withdrawn",
                )

    def test_08_type2_bulk(self):
        """Many MAC routes injected on both VPPs at once, then withdrawn."""
        macs = {
            n: [f"02:00:08:0{n.n}:{i >> 8:02x}:{i & 255:02x}" for i in range(N_BULK)]
            for n in self.nodes
        }

        def withdraw():
            for n in self.nodes:
                for m in macs[n]:
                    n.cli_quiet(f"bgp evpn withdraw mac-ip mac {m} vni {VNI_1}")

        self.addCleanup(withdraw)

        def programmed(n):
            tun = n.find_tunnel(VNI_1, n.peer.vtep)
            want = set(macs[n.peer])
            return {
                str(e.mac)
                for e in n.vapi.l2_fib_table_dump(bd_id=n.bds[VNI_1])
                if e.sw_if_index == tun and str(e.mac) in want
            }

        for i in range(N_BULK):
            for n in self.nodes:
                n.cli(
                    f"bgp evpn announce mac-ip mac {macs[n][i]} vni {VNI_1} "
                    f"next-hop {n.vtep}"
                )
        for n in self.nodes:
            self.wait_for(
                lambda: programmed(n) == set(macs[n.peer]),
                30,
                f"{n}: bulk MACs missing",
            )
        withdraw()
        for n in self.nodes:
            self.wait_for(
                lambda: not programmed(n), 30, f"{n}: withdrawn MACs still programmed"
            )

    # ---- traffic -------------------------------------------------------------------
    def test_09_l2_traffic(self):
        """Hosts behind the two VPPs: each MAC is learned on one side and
        reachable from the other, frames cross unchanged."""
        self.check_l2_traffic(0x09)

    def test_10_flooding_and_vni_isolation(self):
        """Broadcast and unknown unicast come out once, on the peer's port in
        the same VNI, and nowhere else (send() checks all other ports)."""
        for n, peer in self.both_ways():
            for i, (pg, out) in enumerate(((n.pg0, peer.pg0), (n.pg1, peer.pg1))):
                src = f"02:00:10:0{n.n}:0{i}:01"
                self.send(n, pg, [frame(src, BCAST)], [(out, 1)])
                self.send(n, pg, [frame(src, "02:00:10:ff:ff:ff")], [(out, 1)])

    def test_11_host_moves(self):
        """A host that moves from A to B, and back: both VPPs follow it, with
        a higher MAC Mobility sequence each time."""
        host = "02:00:11:00:00:01"
        self.learn(self.a, self.a.pg0, host)

        def seq(n):
            m = [r.split(" seq ")[1].split()[0] for r in n.rib_routes(host)]
            return int(m[0]) if m else -1

        last = seq(self.b)
        for new in (self.b, self.a):
            old = new.peer
            self.learn(new, new.pg0, host)
            self.assertGreater(seq(old), last, "mobility sequence did not increase")
            last = seq(old)
            # The old side withdraws; the new side keeps the host on its port.
            self.wait_for(
                lambda: not new.rib_routes(host),
                msg=f"{old} still announces the host that left",
            )
            self.assertEqual(
                new.l2fib(new.bds[VNI_1], host).sw_if_index, new.pg0.sw_if_index
            )
            self.send(old, old.pg0, [frame("02:00:11:00:00:02", host)], [(new.pg0, 1)])

    # ---- Type 5 ----------------------------------------------------------------------
    def test_12_type5_routing(self):
        """Each VPP announces its tenant subnet as a Type 5 route; packets are
        routed VRF to VRF over the L3VNI; a withdraw removes the route."""
        cmd = {n: f"prefix {n.tenant_net}.0/24 l3vni {L3VNI}" for n in self.nodes}
        for n in self.nodes:
            self.addCleanup(n.cli_quiet, f"bgp evpn withdraw {cmd[n]}")
            n.cli(f"bgp evpn announce {cmd[n]}")
        for n in self.nodes:
            self.wait_for(
                lambda: n.fib(VRF).get(f"{n.peer.tenant_net}.0/24") == {n.peer.vtep},
                msg=f"{n}: Type 5 prefix not in VRF {VRF}",
            )
            self.assertNotIn(
                f"{n.peer.tenant_net}.0/24",
                n.fib(),
                "tenant prefix leaked into the default VRF",
            )
        for n, peer in self.both_ways():
            pkt = (
                Ether(src=n.pg2.remote_mac, dst=n.pg2.local_mac)
                / IP(src=f"{n.tenant_net}.10", dst=f"{peer.tenant_net}.10", ttl=64)
                / UDP(sport=1, dport=2)
                / Raw(b"\xcc" * 32)
            )
            (rx,) = self.send(n, n.pg2, [pkt] * 3, [(peer.pg2, 3)])
            for p in rx:
                self.assertEqual(p[Ether].dst, peer.pg2.remote_mac)
                self.assertEqual(
                    (p[IP].src, p[IP].dst),
                    (f"{n.tenant_net}.10", f"{peer.tenant_net}.10"),
                )
                self.assertEqual(p[IP].ttl, 62, "want one hop per VPP")
        for n, peer in self.both_ways():
            n.cli(f"bgp evpn withdraw {cmd[n]}")
            self.wait_for(
                lambda: f"{n.tenant_net}.0/24" not in peer.fib(VRF),
                msg=f"{peer}: Type 5 prefix not withdrawn",
            )

    def test_22_type5_ipv6(self):
        """The same for IPv6 tenant subnets, over the IPv4 VTEPs."""
        net = {n: f"2001:db8:112:{n.n}" for n in self.nodes}
        for n in self.nodes:
            n.cli(f"ip6 table add {VRF}")
            for ifc, a in (
                (n.pg2.name, f"{net[n]}::1/64"),
                ("loop1", f"2001:db8:92::{n.n}/64"),
            ):
                n.cli(f"set interface ip6 table {ifc} {VRF}")
                n.cli(f"set interface ip address {ifc} {a}")
                self.addCleanup(n.cli_quiet, f"set interface ip6 table {ifc} 0")
                self.addCleanup(n.cli_quiet, f"set interface ip address del {ifc} {a}")
            n.cli(f"set ip neighbor {n.pg2.name} {net[n]}::10 {n.pg2.remote_mac}")
            self.addCleanup(
                n.cli_quiet, "bgp evpn withdraw prefix " f"{net[n]}::/64 l3vni {L3VNI}"
            )
            n.cli(f"bgp evpn announce prefix {net[n]}::/64 l3vni {L3VNI}")
        fib = lambda n, p: n.cli(f"show ip6 fib table {VRF} {net[p]}::/64")
        for n in self.nodes:
            self.wait_for(
                lambda: n.peer.vtep in fib(n, n.peer),
                msg=f"{n}: IPv6 Type 5 prefix not in VRF {VRF}",
            )
        for n, peer in self.both_ways():
            pkt = (
                Ether(src=n.pg2.remote_mac, dst=n.pg2.local_mac)
                / IPv6(src=f"{net[n]}::10", dst=f"{net[peer]}::10", hlim=64)
                / UDP(sport=1, dport=2)
                / Raw(b"\xcc" * 32)
            )
            (rx,) = self.send(n, n.pg2, [pkt] * 3, [(peer.pg2, 3)])
            for p in rx:
                self.assertEqual(p[Ether].dst, peer.pg2.remote_mac)
                self.assertEqual(p[IPv6].hlim, 62, "want one hop per VPP")
        for n, peer in self.both_ways():
            n.cli(f"bgp evpn withdraw prefix {net[n]}::/64 l3vni {L3VNI}")
            self.wait_for(
                lambda: n.vtep not in fib(peer, n),
                msg=f"{peer}: IPv6 Type 5 prefix not withdrawn",
            )

    def test_23_type5_gateway(self):
        """A prefix behind a host (RFC 9136 4.1): announced with the host as its
        gateway, without a router MAC. The other VPP routes it to the host, over
        the host's own VNI; when the host moves, so does the traffic."""
        a, b = self.nodes
        host, gw, pfx = "02:00:02:23:00:01", "192.168.95.50", "10.123.0.0/24"
        b.cli("create loopback interface instance 5")
        self.addCleanup(b.cli_quiet, "delete loopback interface intfc loop5")
        for c in (
            f"set interface ip table loop5 {VRF}",
            f"set interface l2 bridge loop5 {b.bds[VNI_1]} bvi",
            "set interface ip address loop5 192.168.95.1/24",
            "set interface state loop5 up",
            f"set ip neighbor loop5 {gw} {host}",
        ):
            b.cli(c)
        self.learn(a, a.pg0, host)
        cmd = f"prefix {pfx} l3vni {L3VNI}"
        self.addCleanup(a.cli_quiet, f"bgp evpn withdraw {cmd}")
        a.cli(f"bgp evpn announce {cmd} gw {gw}")

        def fib():
            return b.cli(f"show ip fib table {VRF} {pfx}")

        self.wait_for(lambda: f"via {gw}" in fib(), msg="no path to the gateway")
        self.assertIn(f"gateway {gw}", b.cli("show bgp l2vpn evpn rib"))

        def routed(out):
            pkt = (
                Ether(src=b.pg2.remote_mac, dst=b.pg2.local_mac)
                / IP(src=f"{b.tenant_net}.10", dst="10.123.0.7", ttl=64)
                / UDP(sport=1, dport=2)
                / Raw(b"\xdd" * 32)
            )
            (rx,) = self.send(b, b.pg2, [pkt] * 3, [(out, 3)])
            for p in rx:
                self.assertEqual(
                    (p[Ether].dst, p[IP].dst, p[IP].ttl), (host, "10.123.0.7", 63)
                )

        routed(a.pg0)
        # The host is now behind b itself
        self.send(b, b.pg0, [frame(host, BCAST)], [(a.pg0, 1)])
        self.wait_for(
            lambda: b.l2fib(b.bds[VNI_1], host).sw_if_index == b.pg0.sw_if_index,
            msg="host did not move",
        )
        routed(b.pg0)
        a.cli(f"bgp evpn withdraw {cmd}")
        self.wait_for(lambda: f"via {gw}" not in fib(), msg="not withdrawn")

    # ---- EVPN over MPLS ------------------------------------------------------------
    def set_encap(self, encap):
        for k, n in enumerate(self.nodes):
            for i, (vni, bd) in enumerate(n.bds.items()):
                label = f" label {1000 * (k + 1) + i}" if encap == "mpls" else ""
                n.cli(f"bgp l2vpn evpn vni {vni} bd {bd} encap {encap}{label}")
            n.cli(f"bgp l2vpn evpn l3vni {L3VNI} bd 920 bvi loop1 encap {encap}")

    def mpls_core(self):
        """The VNIs over MPLS, and what it takes on the link"""
        self.set_encap("mpls")
        self.addCleanup(self.set_encap, "vxlan")
        for n in self.nodes:
            n.cli("set interface mpls memif1/0 enable")
            self.addCleanup(n.cli_quiet, "set interface mpls memif1/0 disable")
            # The LSP to a neighbour: no label under EVPN's
            lsp = f"{n.peer.vtep}/32 via {n.peer.ip4} memif1/0 out-labels 3"
            n.cli(f"ip route add {lsp}")
            self.addCleanup(n.cli_quiet, f"ip route del {lsp}")

    def test_18_evpn_over_mpls(self):
        """Both VPPs switch their VNIs to MPLS while the session is up, each
        with its own labels: learned MACs, unicast, flooding, VNI isolation and
        Type 5 routing work over labels; then back to VXLAN."""
        self.mpls_core()
        for k, (n, peer) in enumerate(self.both_ways()):
            for i, vni in enumerate(n.bds):
                want = f"mpls label {1000 * (2 - k) + i}"
                self.wait_for(
                    lambda: any(
                        ln.split()[:4] == ["vni", str(vni), "vtep", peer.vtep]
                        and "flood" in ln
                        and f" {want} installed" in ln
                        for ln in n.cli("show bgp l2vpn evpn dataplane").splitlines()
                    ),
                    msg=f"{n}: no MPLS flood tunnel for VNI {vni}",
                )
            self.assertFalse(n.tunnels(), "VXLAN tunnels left")

        def mpls_mac(n, vni, mac):
            return f"vni {vni} mac {mac} vtep {n.peer.vtep} mpls label" in n.cli(
                "show bgp l2vpn evpn dataplane"
            )

        hosts = {}
        for n, peer in self.both_ways():
            hosts[n] = f"02:00:02:18:00:0{n.n}"
            # Flooded to the same VNI only; learned there by BGP
            self.send(n, n.pg0, [frame(hosts[n], BCAST)], [(peer.pg0, 1)])
            self.send(n, n.pg1, [frame("02:00:02:18:01:01", BCAST)], [(peer.pg1, 1)])
            self.wait_for(
                lambda: mpls_mac(peer, VNI_1, hosts[n]),
                msg=f"{peer}: MAC not programmed over MPLS",
            )
        for n, peer in self.both_ways():
            pkts = [frame(hosts[n], hosts[peer], i) for i in range(5)]
            (rx,) = self.send(n, n.pg0, pkts, [(peer.pg0, 5)])
            for sent, got in zip(pkts, rx):
                self.assertEqual(bytes(got), bytes(sent))
        self.test_12_type5_routing()

        self.set_encap("vxlan")
        self.wait_converged(30)
        self.assertNotIn("mpls", self.a.cli("show bgp l2vpn evpn dataplane"))
        self.check_l2_traffic(0x18)

    # ---- recovery ----------------------------------------------------------------------
    def assert_purged(self, n, timeout=20):
        """n holds nothing from its peer."""
        self.wait_for(
            lambda: {k: n.summary()[k] for k in ("tunnels", "macs", "prefixes", "rib")}
            == dict(tunnels=0, macs=0, prefixes=0, rib=0),
            timeout,
            f"{n}: EVPN state of the lost peer not removed",
        )
        self.assertFalse(n.tunnels(), f"{n}: VXLAN tunnels left")
        self.wait_for(
            lambda: f"{n.peer.vtep}/32" not in n.fib(),
            msg=f"{n}: IPv4 route of the lost peer left",
        )

    def test_13_session_clear(self):
        """A cleared session removes the peer's state on both sides and then
        recovers by itself, whichever side clears it."""
        for n, _ in self.both_ways():
            n.cli(f"clear bgp session {n.peer.ip}")
            for x in self.nodes:
                self.assert_purged(x, 4)  # before the 5 s reconnect
            self.wait_converged(90)
        self.check_l2_traffic(0x13)

    def test_14_both_sides_active(self):
        """Both VPPs configured active (the default): their simultaneous
        connects must still settle on one stable session."""
        self.b.cli(f"bgp peer mode {self.a.ip} active")
        self.addCleanup(self.b.cli, f"bgp peer mode {self.a.ip} passive")
        for n in self.nodes:
            n.cli(f"clear bgp session {n.peer.ip}")
        self.wait_converged(120)
        # Stable for longer than the hold time.
        deadline = time.time() + self.HOLD + 5
        while time.time() < deadline:
            for n in self.nodes:
                self.assertEqual(n.session_state(), "Established", f"{n} flapped")
            time.sleep(0.5)
        self.check_l2_traffic(0x14)

    def test_15_bgp_disable_enable(self):
        """ "bgp disable" removes everything on both sides; after "bgp enable"
        the configuration still applies and both converge again."""
        self.b.cli("bgp disable")
        self.assertFalse(self.b.tunnels(), "VPP-B: VXLAN tunnels left")
        self.assertNotIn(f"{self.a.vtep}/32", self.b.fib())
        self.assert_purged(self.a, self.HOLD + 10)
        self.b.cli("bgp enable")
        self.wait_converged(90)
        self.check_l2_traffic(0x15)

    def test_16_peer_crash_and_restart(self):
        """B is killed: A drops its state when the hold time expires. A new B
        with the same configuration: both converge and forward again."""
        self.b.case.vpp.kill()
        self.b.case.vpp.wait()
        self.stop_b()
        self.assert_purged(self.a, self.HOLD + 10)
        self.assertNotEqual(self.a.session_state(), "Established")
        self.start_b()
        self.wait_converged(120)
        self.check_l2_traffic(0x16)

    def test_17_bfd(self):
        """BFD on both sides comes up with the session. When the link to B
        fails, A closes its BGP session within a second (BFD), long before
        the hold time; with the link back both converge and BFD is up
        again."""
        # Earlier tests leave A's reconnect backoff doubled (it resets only
        # after the session stays up that long): start from 0 so the BFD
        # close reconnects after the initial 30 s
        self.a.cli(f"clear bgp session {self.b.ip}")
        self.wait_converged(60)
        for n in self.nodes:
            n.cli(f"bgp peer bfd {n.peer.ip} on interval 100 multiplier 3")
            self.addCleanup(n.cli, f"bgp peer bfd {n.peer.ip} off")
        for n in self.nodes:
            self.wait_for(
                lambda: "BFD: up," in n.cli(f"show bgp peer {n.peer.ip}"),
                10,
                f"{n}: BFD not up",
            )
        start = time.time()
        self.b.cli("set interface state memif1/0 down")
        self.addCleanup(self.b.cli, "set interface state memif1/0 up")
        self.wait_for(
            lambda: self.a.session_state() != "Established",
            self.HOLD,
            "VPP-A: session not closed by BFD",
        )
        took = time.time() - start
        self.assertLess(took, 3, f"BFD took {took:.1f} s (hold {self.HOLD} s)")
        self.assertIn(
            "closed the session 1 time(s)", self.a.cli(f"show bgp peer {self.b.ip}")
        )
        self.assertEqual(
            self.vapi.bgp_peer_stats_dump(remote_addr=str(self.b.ip))[0].bfd_downs, 1
        )
        self.b.cli("set interface state memif1/0 up")
        self.wait_converged(120)
        self.wait_for(
            lambda: "BFD: up," in self.a.cli(f"show bgp peer {self.b.ip}"),
            10,
            "VPP-A: BFD not up again",
        )
        self.check_l2_traffic(0x17)

    def test_19_bfd_change(self):
        """New BFD timers, and BFD turned off on one side, keep the BGP session;
        the other side stops using BFD, and it comes back when turned on."""
        self.a.cli(f"clear bgp session {self.b.ip}")
        self.wait_converged(60)
        bfd = lambda n: n.cli(f"show bgp peer {n.peer.ip}")

        def turn_on():
            for n in self.nodes:
                n.cli(f"bgp peer bfd {n.peer.ip} on interval 100 multiplier 3")
            for n in self.nodes:
                self.wait_for(lambda: "BFD: up," in bfd(n), 12, f"{n}: BFD not up")

        def stays_up(secs, what):
            end = time.time() + secs
            while time.time() < end:
                for n in self.nodes:
                    self.assertEqual(n.session_state(), "Established", f"{n}: {what}")
                time.sleep(0.1)

        for n in self.nodes:
            self.addCleanup(n.cli, f"bgp peer bfd {n.peer.ip} off")
        turn_on()
        self.a.cli(f"bgp peer bfd {self.b.ip} on interval 200 multiplier 4")
        stays_up(3, "after new timers")
        self.assertIn("BFD: up,", bfd(self.a))
        self.a.cli(f"bgp peer bfd {self.b.ip} off")
        stays_up(3, "after BFD off")
        # The peer has been told (AdminDown): forwarding goes on
        # (bfd_admin_down_forwarding.patch)
        self.check_l2_traffic(0x19)
        stays_up(7, "after BFD off")
        self.assertIn("no answer from the peer", bfd(self.b))
        for n in self.nodes:
            self.assertNotIn(
                str(n.peer.ip),
                n.cli("show bfd sessions"),
                f"{n}: BFD session not deleted",
            )
        turn_on()
        self.check_l2_traffic(0x1A)

    def test_20_bfd_with_mpls(self):
        """BFD up, down and gone while MPLS tunnels use the neighbor: VPP was
        stuck in a FIB walk (adj_delegate_walk_reentry.patch)."""
        self.mpls_core()
        for n in self.nodes:
            self.wait_for(
                lambda: n.cli("show bgp l2vpn evpn dataplane").count(" installed") >= 2,
                msg=f"{n}: no MPLS tunnels",
            )
            n.cli(f"bgp peer bfd {n.peer.ip} on interval 100 multiplier 3")
            self.addCleanup(n.cli, f"bgp peer bfd {n.peer.ip} off")
        for n in self.nodes:
            self.wait_for(
                lambda: "BFD: up," in n.cli(f"show bgp peer {n.peer.ip}"),
                12,
                f"{n}: BFD not up",
            )
        self.a.cli(f"bgp peer bfd {self.b.ip} off")
        for n in self.nodes:
            self.wait_for(
                lambda: str(n.peer.ip) not in n.cli("show bfd sessions"),
                15,
                f"{n}: BFD session not deleted",
            )
            self.wait_for(
                lambda: "no LSP" not in n.cli("show bgp l2vpn evpn dataplane"),
                msg=f"{n}: MPLS tunnel down",
            )
        self.wait_established()

    def test_21_bfd_multihop(self):
        """A peer that is not on a connected network gets a multihop BFD session
        (RFC 5883): between loopbacks here. It closes the BGP session when
        the way to the peer is lost, but not when BFD is turned off."""
        lo = {n: f"7.7.7.{n.n}" for n in self.nodes}
        bgp = lambda n: n.cli(f"show bgp peer {lo[n.peer]}")
        up = lambda n: "BGP state = Established" in bgp(n)
        for n in self.nodes:
            ifc = n.cli("create loopback interface").strip()
            self.addCleanup(n.cli, f"delete loopback interface intfc {ifc}")
            n.cli(f"set interface ip address {ifc} {lo[n]}/32")
            n.cli(f"set interface state {ifc} up")
            way = f"{lo[n.peer]}/32 via {n.peer.ip4} memif1/0"
            n.cli(f"ip route add {way}")
            self.addCleanup(n.cli_quiet, f"ip route del {way}")
            n.cli(
                f"bgp peer add remote {lo[n.peer]} local {lo[n]} remote-as "
                f"{n.peer.asn} mode {n.mode} hold-time 60 connect-retry 3"
            )
            self.addCleanup(n.cli, f"bgp peer delete {lo[n.peer]}")
            n.cli(f"bgp peer enable {lo[n.peer]}")
            n.cli(f"bgp peer bfd {lo[n.peer]} on interval 100 multiplier 3")
        # A route via the peer's address: VPP uses it while BFD is not down
        self.a.cli(f"ip route add 10.61.0.0/24 via {lo[self.b]}")
        self.addCleanup(self.a.cli, f"ip route del 10.61.0.0/24 via {lo[self.b]}")
        drops = lambda: "dpo-drop" in self.a.cli("show ip fib table 0 10.61.0.0/24")

        self.a.cli(f"bgp peer connect {lo[self.b]}")
        for n in self.nodes:
            self.wait_for(lambda: "BFD: up," in bgp(n), 30, f"{n}: BFD not up")
            self.assertIn("multihop", bgp(n))
        self.assertFalse(drops())

        # Off here: the peer is told, nothing stops
        self.a.cli(f"bgp peer bfd {lo[self.b]} off")
        end = time.time() + 8
        while time.time() < end:
            self.assertTrue(up(self.a) and up(self.b), "BGP closed by BFD off")
            self.assertFalse(drops(), "BFD off stops forwarding")
            time.sleep(0.1)
        for n in self.nodes:
            self.assertNotIn(lo[n.peer], n.cli("show bfd sessions"), str(n))
        for n in self.nodes:
            n.cli(f"bgp peer bfd {lo[n.peer]} on")
        for n in self.nodes:
            self.wait_for(lambda: "BFD: up," in bgp(n), 12, f"{n}: BFD not up")

        # B loses its way to A
        way = f"{lo[self.a]}/32 via {self.a.ip4} memif1/0"
        start = time.time()
        self.b.cli(f"ip route del {way}")
        self.wait_for(lambda: not up(self.a), 10, "VPP-A: not closed by BFD")
        self.assertLess(time.time() - start, 3)
        self.assertIn("closed the session 1 time(s)", bgp(self.a))
        self.b.cli(f"ip route add {way}")
        self.wait_established()  # the other session is not concerned

    def test_24_source_loopback_deleted(self):
        """The loopback that is the update-source is deleted under a session:
        VPP goes on (tcp_deleted_interface.patch), also with no route left for
        the packets of the old connection. A new interface, which gets the
        same index, is not taken for it."""
        lo = {n: f"7.7.8.{n.n}" for n in self.nodes}
        bgp = lambda n: n.cli(f"show bgp peer {lo[n.peer]}")
        up = lambda n: "BGP state = Established" in bgp(n)
        way = {n: f"{lo[n.peer]}/32 via {n.peer.ip4} memif1/0" for n in self.nodes}

        def loopback(n, addr):
            ifc = n.cli("create loopback interface").strip()
            n.cli(f"set interface ip address {ifc} {addr}/32")
            n.cli(f"set interface state {ifc} up")
            index = [
                i.sw_if_index
                for i in n.vapi.sw_interface_dump()
                if i.interface_name == ifc
            ]
            return ifc, index[0]

        ifc = {}
        for n in self.nodes:
            ifc[n] = loopback(n, lo[n])
            n.cli(f"ip route add {way[n]}")
            self.addCleanup(n.cli_quiet, f"ip route del {way[n]}")
            n.cli(
                f"bgp peer add remote {lo[n.peer]} update-source {ifc[n][0]} "
                f"remote-as {n.peer.asn} mode {n.mode} hold-time 6 "
                "connect-retry 2"
            )
            self.addCleanup(n.cli_quiet, f"bgp peer delete {lo[n.peer]}")
            n.cli(f"bgp peer enable {lo[n.peer]}")
        self.a.cli(f"bgp peer connect {lo[self.b]}")
        for n in self.nodes:
            self.wait_for(lambda: up(n), 30, f"{n}: no session")

        for n in self.nodes:
            n.cli(f"delete loopback interface intfc {ifc[n][0]}")
            n.cli(f"ip route del {way[n]}")
        for n in self.nodes:
            self.wait_for(lambda: not up(n), 20, f"{n}: session still up")
        time.sleep(3)  # the once-a-second check, retransmissions
        self.wait_established()
        for n in self.nodes:
            self.assertIn("update-source a deleted interface (no address)", bgp(n))
            (o,) = [
                o
                for o in n.vapi.bgp_peer_config_dump()
                if str(o.remote_addr) == lo[n.peer]
            ]
            self.assertEqual(o.update_source_sw_if_index, 0xFFFFFFFE)

        # The index is used again, by an interface with another address
        for n in self.nodes:
            new, index = loopback(n, f"7.7.9.{n.n}")
            self.addCleanup(n.cli, f"delete loopback interface intfc {new}")
            self.assertEqual(index, ifc[n][1], "index not used again")
            n.cli(f"ip route add {way[n]}")
        time.sleep(3)
        for n in self.nodes:
            self.assertIn("update-source a deleted interface (no address)", bgp(n))
            self.assertFalse(up(n))
            # Its successor, once the configuration says so
            n.cli(f"set interface ip address {new} {lo[n]}/32")
            n.cli(f"set interface ip address del {new} 7.7.9.{n.n}/32")
            n.cli(f"bgp peer set {lo[n.peer]} update-source {new}")
        self.a.cli(f"bgp peer connect {lo[self.b]}")
        for n in self.nodes:
            self.wait_for(lambda: up(n), 40, f"{n}: no session from the new one")

    def test_25_both_connect(self):
        """Both sides active, and connecting at the same moment, again and
        again: one connection stays, and the session is up within seconds,
        not after the idle hold time."""
        import threading

        for n in self.nodes:
            self.addCleanup(self.wait_established)
            self.addCleanup(
                n.cli,
                f"bgp peer mode {n.peer.ip} {'active' if n is self.a else 'passive'}",
            )
            n.cli(f"bgp peer mode {n.peer.ip} active")
        for i in range(12):
            for n in self.nodes:
                n.cli(f"clear bgp session {n.peer.ip}")
            self.wait_for(
                lambda: all(n.session_state() == "Idle" for n in self.nodes),
                5,
                "not Idle",
            )
            go = threading.Barrier(2)

            def connect(n):
                go.wait()
                n.cli(f"bgp peer connect {n.peer.ip}")

            ts = [threading.Thread(target=connect, args=(n,)) for n in self.nodes]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            self.wait_established(12)
        self.logger.info(
            "collisions: %d"
            % sum(
                n.cli("show logging").count("Connection collision") for n in self.nodes
            )
        )


class TestBGPVppPairEbgp(PairTests, VppTestCase):
    """Two VPPs peering over eBGP"""

    AS_A, AS_B = 65001, 65002


class TestBGPVppPairIpv6(PairTests, VppTestCase):
    """eBGP over IPv6, with IPv4 routes and EVPN (VXLAN over IPv4)"""

    IPV6 = True


class TestBGPVppPairIbgp(PairTests, VppTestCase):
    """Two VPPs peering over iBGP"""

    AS_A, AS_B = 65000, 65000


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
