#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Bridge domains that are created and deleted while BGP runs.

The session and the remote PEs' routes stay up all the time. VPP refuses to
delete a bridge domain that has members, so BGP takes its tunnels out when
no other port is left (patch bd_change_callback.patch of the build repo).

  pg0  CE port, VNI 5000 (BD 100, VXLAN)     pg1  core
  pg2  tenant port in VRF 12 (L3VNI 9200, BD 920)
  pg3  CE port, VNI 6000 (BD 200, MPLS, our label 1600)
"""

import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.contrib.mpls import MPLS  # noqa: E402
from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.layers.vxlan import VXLAN  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import SpeakerTopology  # noqa: E402

VNI, BD = 5000, 100
M_VNI, M_BD, M_LABEL = 6000, 200, 1600
L3VNI, L3BD, VRF = 9200, 920, 12
PE_A, PE_B = "10.210.0.1", "10.210.0.2"
CE_MAC, REMOTE_MAC = "02:00:00:c0:00:01", "02:00:00:d0:00:01"
BCAST = "ff:ff:ff:ff:ff:ff"
ESI = "00:01:02:03:04:05:06:07:08:09"
SOON = 1.5  # s: "immediately", with room for a slow test machine


class TestBGPBridgeDomain(SpeakerTopology, VppTestCase):
    """Bridge domains created and deleted while BGP runs"""

    NS = "bgp_bd_ns"
    VPP_IP, SPK_IP = "10.36.36.1", "10.36.36.2"
    VPP_VTEP = "9.9.9.8"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.create_pg_interfaces(range(4))
            for i in cls.pg_interfaces:
                i.admin_up()
            cls.pg1.config_ip4()
            cls.pg1.resolve_arp()
            cls.speaker_setup(vni_bds=[(VNI, BD), (M_VNI, M_BD)])
            c = cls.vapi.cli
            c(f"bgp l2vpn evpn vni {M_VNI} bd {M_BD} encap mpls label {M_LABEL}")
            c(f"bgp l2vpn evpn announce bd {BD}")
            c(f"bgp l2vpn evpn announce bd {M_BD}")
            c(f"set interface mpls {cls.pg1.name} enable")
            for pe in (PE_A, PE_B):
                c(
                    f"ip route add {pe}/32 via {cls.pg1.remote_ip4} "
                    f"{cls.pg1.name} out-labels 3"
                )
            c(f"set interface l2 bridge {cls.pg0.name} {BD}")
            c(f"set interface l2 bridge {cls.pg3.name} {M_BD}")
            c(f"ip table add {VRF}")
            cls.pg2.set_table_ip4(VRF)
            cls.pg2.config_ip4()
            cls.pg2.resolve_arp()
            cls.bd(L3BD)
            cls.make_bvi()
            c(f"bgp l2vpn evpn l3vni {L3VNI} bd {L3BD} bvi {cls.bvi}")
            c(f"bgp evpn announce prefix 192.168.60.0/24 l3vni {L3VNI}")
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        # As it should be, also after a test that failed half way
        for pg, bd in ((self.pg0, BD), (self.pg3, M_BD), (None, L3BD)):
            if self.members(bd) is None:
                self.bd(bd)
            if pg:
                self.port(pg, bd)
        for r in (
            dict(type=3, vni=VNI, vtep=PE_A),
            dict(type=3, vni=VNI, vtep=PE_B),
            dict(type=2, vni=VNI, vtep=PE_A, mac=REMOTE_MAC),
            dict(type=3, vni=M_VNI, vtep=PE_A, label=700),
            dict(type=2, vni=M_VNI, vtep=PE_A, mac=REMOTE_MAC, label=701),
            dict(
                type=5,
                vni=L3VNI,
                vtep=PE_A,
                prefix="172.30.0.0/16",
                rmac="02:00:00:ee:00:01",
            ),
        ):
            self.route("add", **r)
        self.wait_all()

    # ---- helpers -----------------------------------------------------------
    @classmethod
    def bd(cls, bd_id, is_add=1):
        cls.vapi.bridge_domain_add_del_v2(
            bd_id=bd_id, is_add=is_add, flood=1, uu_flood=1, forward=1, learn=1
        )

    @classmethod
    def make_bvi(cls):
        c = cls.vapi.cli
        cls.bvi = c("create loopback interface").strip()
        c(f"set interface ip table {cls.bvi} {VRF}")
        c(f"set interface l2 bridge {cls.bvi} {L3BD} bvi")
        c(f"set interface ip address {cls.bvi} 192.168.92.1/24")
        c(f"set interface state {cls.bvi} up")

    def port(self, pg, bd_id):
        """pg into a bridge domain; None: out of it."""
        self.vapi.cli(
            f"set interface l2 bridge {pg.name} {bd_id}"
            if bd_id
            else f"set interface l3 {pg.name}"
        )

    def dp(self):
        """Without the times, which change by themselves."""
        return re.sub(
            r" installed for \S+", "", self.vapi.cli("show bgp l2vpn evpn dataplane")
        )

    def n_dp(self, vni):
        """Programmed (tunnels, flooding tunnels, MACs) of a VNI"""
        dp = self.dp()
        return (
            len(re.findall(rf"^  vni {vni} vtep", dp, re.M)),
            len(re.findall(rf"^  vni {vni} vtep .* flood", dp, re.M)),
            len(re.findall(rf"^  vni {vni} mac", dp, re.M)),
        )

    def members(self, bd_id):
        d = self.vapi.bridge_domain_dump(bd_id=bd_id)
        return d[0].n_sw_ifs if d else None

    def ours(self, rt, vni):
        """Our routes of a type and VNI (by route target) at the speaker"""
        return [
            r for r in self.rx_routes(type=rt) if f"{self.VPP_AS}:{vni}" in r["rts"]
        ]

    def wait_all(self, timeout=20):
        self.wait_for(
            lambda: self.n_dp(VNI) == (2, 2, 1)
            and self.n_dp(M_VNI) == (2, 1, 1)
            and f"l3vni {L3VNI} 172.30.0.0/16" in self.dp()
            and self.ours(3, VNI)
            and self.ours(3, M_VNI)
            and self.ours(5, L3VNI),
            timeout,
            "not all programmed",
        )

    def vxlan_tunnels(self):
        return [
            t
            for t in self.vapi.vxlan_tunnel_v2_dump(sw_if_index=0xFFFFFFFF)
            if t.vni == VNI
        ]

    def frame(self, src, dst):
        return (
            Ether(src=src, dst=dst)
            / IP(src="10.5.0.1", dst="10.5.0.2")
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xaa" * 64)
        )

    def core(self, *layers):
        p = Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
        for x in layers:
            p = p / x
        return p

    def check_vxlan(self):
        """Unicast, flooding and receiving in VNI 5000"""
        rx = self.send_and_expect(self.pg0, [self.frame(CE_MAC, REMOTE_MAC)], self.pg1)
        self.assertEqual((rx[0][IP].dst, rx[0][VXLAN].vni), (PE_A, VNI))
        rx = self.send_and_expect(
            self.pg0, [self.frame(CE_MAC, BCAST)], self.pg1, n_rx=2
        )
        self.assertEqual({p[IP].dst for p in rx}, {PE_A, PE_B})
        self.send_and_expect(
            self.pg1,
            [
                self.core(
                    IP(src=PE_A, dst=self.VPP_VTEP),
                    UDP(sport=3333, dport=4789),
                    VXLAN(vni=VNI, flags=8),
                    self.frame(REMOTE_MAC, CE_MAC),
                )
            ],
            self.pg0,
        )

    def check_mpls(self):
        rx = self.send_and_expect(self.pg3, [self.frame(CE_MAC, REMOTE_MAC)], self.pg1)
        self.assertEqual(rx[0][MPLS].label, 701)
        rx = self.send_and_expect(self.pg3, [self.frame(CE_MAC, BCAST)], self.pg1)
        self.assertEqual(rx[0][MPLS].label, 700)
        self.send_and_expect(
            self.pg1,
            [
                self.core(
                    MPLS(label=M_LABEL, s=1, ttl=64), self.frame(REMOTE_MAC, CE_MAC)
                )
            ],
            self.pg3,
        )

    def check_exported(self, gone=False):
        """Counts and list of what the peer has from us, as it sees it; a VNI
        whose bridge domain is gone exports nothing."""
        have = self.rx_routes(afi="evpn")
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=self.SPK_IP)
        self.assertEqual(x.evpn_advertised, len(have))
        n = len([r for r in have if f"{self.VPP_AS}:{VNI}" in r["rts"]])
        self.assertEqual(n == 0, gone)
        (v,) = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == VNI]
        self.assertEqual(v.exported, n)
        out = self.vapi.cli(f"show bgp routes advertised to {self.SPK_IP} vni {VNI}")
        self.assertIn(f"Total: {n} route(s)", out)

    # ---- tests -------------------------------------------------------------
    def test_01_vxlan(self):
        """Delete: at once possible although our tunnels are members, our
        routes are withdrawn, nothing stays programmed. Create: the tunnels
        are back at once, and traffic flows."""
        self.check_vxlan()
        self.wait_for(lambda: self.ours(2, VNI), msg="CE MAC not announced")
        self.assertEqual(len(self.vxlan_tunnels()), 2)
        self.port(self.pg0, None)
        self.bd(BD, 0)
        self.assertIsNone(self.members(BD))
        self.assertEqual(self.n_dp(VNI), (0, 0, 0))
        self.assertEqual(self.vxlan_tunnels(), [])
        self.wait_for(lambda: not self.ours(3, VNI), SOON, "Type 3 not withdrawn")
        self.wait_for(lambda: not self.ours(2, VNI), 5, "Type 2 not withdrawn")
        self.assertIn(
            "not announced, the bridge domain does not exist",
            self.vapi.cli(f"show bgp l2vpn evpn paths multicast vni {VNI}"),
        )
        self.assertEqual(self.n_dp(M_VNI), (2, 1, 1))  # others untouched
        self.check_exported(gone=True)

        self.bd(BD)
        self.wait_for(
            lambda: self.n_dp(VNI) == (2, 2, 1)
            and self.members(BD) == 2
            and self.ours(3, VNI),
            SOON,
            "tunnels did not rejoin at once",
        )
        self.check_exported()
        self.port(self.pg0, BD)
        self.check_vxlan()

    def test_02_mpls(self):
        """The same for a VNI over MPLS: tunnels, and the receive label."""
        self.check_mpls()
        self.port(self.pg3, None)
        self.bd(M_BD, 0)
        self.assertIsNone(self.members(M_BD))
        self.assertEqual(self.n_dp(M_VNI), (0, 0, 0))
        self.assertNotIn(f"label {M_LABEL} vni", self.dp())
        self.assertFalse(self.vapi.mpls_tunnel_dump())
        self.wait_for(lambda: not self.ours(3, M_VNI), SOON, "not withdrawn")
        self.bd(M_BD)
        self.wait_for(
            lambda: self.n_dp(M_VNI) == (2, 1, 1) and self.ours(3, M_VNI),
            SOON,
            "tunnels did not rejoin",
        )
        self.port(self.pg3, M_BD)
        self.check_mpls()

    def test_03_refused_delete(self):
        """A bridge domain with a CE port can't be deleted: nothing changes,
        and traffic goes on."""
        before = self.dp()
        with self.vapi.assert_negative_api_retval():
            self.bd(BD, 0)
        time.sleep(0.5)
        self.assertEqual(self.dp(), before)
        self.assertTrue(self.ours(3, VNI))
        self.check_vxlan()

    def test_04_recreated_at_once(self):
        """Deleted and created again with no pause, many times: BGP ends in
        the right state, the MAC learned before is not announced again, and
        no interface is left behind."""
        self.check_vxlan()
        self.wait_for(lambda: self.ours(2, VNI), msg="CE MAC not announced")
        self.port(self.pg0, None)
        for _ in range(20):
            self.bd(BD, 0)
            self.bd(BD)
        self.wait_all()
        time.sleep(2.5)  # two MAC scans
        self.assertFalse(self.ours(2, VNI), "a flushed MAC is announced")
        self.assertEqual(len(self.vxlan_tunnels()), 2)
        self.port(self.pg0, BD)
        self.check_vxlan()

    def test_05_index_reused(self):
        """Both bridge domains go, and come back in the other order: each VNI
        is in its own, though VPP's indices are swapped."""
        self.port(self.pg0, None)
        self.port(self.pg3, None)
        self.bd(BD, 0)
        self.bd(M_BD, 0)
        self.bd(M_BD)
        self.bd(BD)
        self.wait_all()
        self.port(self.pg0, BD)
        self.port(self.pg3, M_BD)
        self.check_vxlan()
        self.check_mpls()

    def routed(self):
        p = (
            Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
            / IP(src=self.pg2.remote_ip4, dst="172.30.1.1")
            / UDP(sport=1, dport=2)
            / Raw(b"\xcc" * 64)
        )
        rx = self.send_and_expect(self.pg2, [p], self.pg1)
        self.assertEqual((rx[0][IP].dst, rx[0][VXLAN].vni), (PE_A, L3VNI))
        self.assertEqual(rx[0][VXLAN].payload[Ether].dst, "02:00:00:ee:00:01")

    def test_06_l3vni(self):
        """The bridge domain of an L3VNI goes with its BVI, and comes back
        with a new one: the prefix follows it."""
        self.routed()
        self.vapi.cli(f"delete loopback interface intfc {self.bvi}")
        self.bd(L3BD, 0)
        self.assertIsNone(self.members(L3BD))
        self.wait_for(
            lambda: f"l3vni {L3VNI}" not in self.dp() and not self.ours(5, L3VNI),
            5,
            "L3VNI state not removed",
        )
        self.assertNotIn("172.30.0.0/16", self.fib(VRF))
        # Another interface gets the index the BVI had
        other = self.vapi.cli("create loopback interface instance 77").strip()
        self.addCleanup(self.vapi.cli, f"delete loopback interface intfc {other}")
        self.bd(L3BD)
        self.make_bvi()
        self.wait_for(
            lambda: "172.30.0.0/16" in self.fib(VRF) and self.ours(5, L3VNI),
            5,
            "L3VNI did not come back",
        )
        mac = [
            str(i.l2_address)
            for i in self.vapi.sw_interface_dump()
            if i.interface_name == self.bvi
        ][0]
        self.wait_for(
            lambda: self.ours(5, L3VNI)[0]["rmac"] == mac,
            5,
            "router MAC is not the new BVI's",
        )
        self.routed()

    def test_07_tunnel_taken_away(self):
        """Somebody else takes a tunnel out of the bridge domain, or deletes
        it: BGP puts it back."""
        t = self.vxlan_tunnels()[0]
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=t.sw_if_index, bd_id=BD, enable=0
        )
        self.wait_for(
            lambda: self.n_dp(VNI) == (2, 2, 1) and self.members(BD) == 3,
            5,
            "not bridged again",
        )
        t = self.vxlan_tunnels()[0]
        self.vapi.vxlan_add_del_tunnel_v3(
            is_add=0,
            src_address=t.src_address,
            dst_address=t.dst_address,
            vni=VNI,
            decap_next_index=1,
            instance=0xFFFFFFFF,
            encap_vrf_id=0,
        )
        self.wait_for(
            lambda: self.n_dp(VNI) == (2, 2, 1)
            and len(self.vxlan_tunnels()) == 2
            and self.members(BD) == 3,
            5,
            "tunnel not created again",
        )
        self.check_vxlan()

    def test_08_ethernet_segment(self):
        """A multihomed port follows its bridge domain."""
        c = f"bgp l2vpn evpn es {ESI} interface {self.pg0.name}"
        self.vapi.cli(c)
        self.addCleanup(self.vapi.cli, c + " del")

        def evi():  # per-EVI Type 1 route of the VNI
            return [r for r in self.ours(1, VNI) if r.get("tag", 0) == 0]

        self.wait_for(evi, msg="no per-EVI route")
        self.port(self.pg0, None)
        self.bd(BD, 0)
        self.wait_for(lambda: not evi(), 5, "per-EVI route not withdrawn")
        self.bd(BD)
        self.port(self.pg0, BD)
        self.wait_for(evi, 5, "per-EVI route not announced again")
        self.wait_for(lambda: self.n_dp(VNI) == (2, 2, 1), 5, "not programmed")

    def test_08b_originator_deleted(self):
        """The interface that gives a VNI its originator address is deleted:
        the router-id goes in its place, and the next interface, with the
        same index, is not taken for it."""
        vni, bd = 9808, 988
        cli = self.vapi.cli
        loop = lambda: cli("create loopback interface").strip()
        index = lambda n: [
            i.sw_if_index
            for i in self.vapi.sw_interface_dump()
            if i.interface_name == n
        ][0]
        origin = lambda: [
            v.originator_sw_if_index
            for v in self.vapi.bgp_evpn_vni_dump()
            if v.vni == vni
        ]
        self.bd(bd)
        self.addCleanup(self.bd, bd, 0)
        lo = loop()
        old = index(lo)
        cli(f"set interface ip address {lo} 10.98.8.1/32")
        cli(f"bgp l2vpn evpn vni {vni} bd {bd} originator {lo}")
        self.addCleanup(cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self.assertEqual(origin(), [old])
        cli(f"delete loopback interface intfc {lo}")
        self.assertEqual(origin(), [0xFFFFFFFF])
        cli(f"bgp l2vpn evpn announce bd {bd}")
        new = loop()
        self.addCleanup(cli, f"delete loopback interface intfc {new}")
        self.assertEqual(index(new), old)
        cli(f"set interface ip address {new} 10.98.8.2/32")
        cli(f"bgp l2vpn evpn announce bd {bd}")
        time.sleep(2.5)  # the once-a-second checks
        self.assertEqual(origin(), [0xFFFFFFFF])
        self.assertNotIn("10.98.8.", cli("show bgp l2vpn evpn"))

    def test_09_vni_before_bridge_domain(self):
        """A VNI and its routes configured before the bridge domain exists."""
        vni, bd = 5100, 510
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} originator loop0")
        self.vapi.cli(f"bgp l2vpn evpn announce bd {bd}")
        r = dict(type=3, vni=vni, vtep=PE_A)
        self.route("add", **r)
        time.sleep(1)
        self.assertEqual((self.n_dp(vni), self.ours(3, vni)), ((0, 0, 0), []))
        self.bd(bd)
        self.wait_for(
            lambda: self.n_dp(vni) == (1, 1, 0) and self.ours(3, vni),
            SOON,
            "not joined when created",
        )
        # Back to nothing, and no session was lost on the way
        self.bd(bd, 0)
        self.route("del", **r)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self.assertEqual(self.spk({"cmd": "stats"})["sessions"], 1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
