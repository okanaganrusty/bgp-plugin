#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""EVPN dataplane tests: what VPP forwards once BGP has programmed it.

Routes come from the scripted speaker over a TAP; traffic uses VPP
packet-generator interfaces:
  pg0  local CE port in BD 100 (VNI 5000)
  pg1  underlay towards the remote VTEPs 10.210.x.x
  pg2  tenant port in VRF 12 (Type 5 / L3VNI 9200)

Covered: VXLAN encapsulation to the right VTEP and VNI for a remote MAC,
decapsulation to the local port, ingress replication of BUM to every IMET
VTEP, split horizon between tunnels, MAC move re-pointing the encapsulation,
DF filtering and local bias on an Ethernet Segment attachment, and Type 5
routing (VXLAN to the VTEP with the inner destination = router MAC).
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.layers.vxlan import VXLAN  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import SpeakerTopology  # noqa: E402

VNI, BD = 5000, 100
L3VNI, L3BD, VRF = 9200, 920, 12
VTEP_A, VTEP_B = "10.210.0.1", "10.210.0.2"
CE_MAC = "02:00:00:c0:00:01"
REMOTE_MAC = "02:00:00:d0:00:01"
ESI_CLI = "00:01:02:03:04:05:06:07:08:09"
ESI_HEX = "00010203040506070809"


class TestBGPDataplane(SpeakerTopology, VppTestCase):
    """EVPN dataplane: VXLAN encap/decap, flooding, split horizon, DF, Type 5."""

    NS = "bgp_dp_ns"
    VPP_IP, SPK_IP = "10.33.33.1", "10.33.33.2"
    VPP_VTEP = "9.9.9.5"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.create_pg_interfaces(range(3))
            for i in cls.pg_interfaces:
                i.admin_up()
            # pg1: underlay
            cls.pg1.config_ip4()
            cls.pg1.resolve_arp()
            cls.speaker_setup(vni_bds=[(VNI, BD)])
            cls.vapi.cli(
                f"ip route add 10.210.0.0/16 via {cls.pg1.remote_ip4} "
                f"{cls.pg1.name}"
            )
            # pg0: CE port in the VNI's bridge domain
            cls.vapi.cli(f"set interface l2 bridge {cls.pg0.name} {BD}")
            # pg2 and the L3VNI BVI in VRF 12
            cls.vapi.cli(f"ip table add {VRF}")
            cls.pg2.set_table_ip4(VRF)
            cls.pg2.config_ip4()
            cls.pg2.resolve_arp()
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=L3BD, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
            cls.bvi = cls.vapi.create_loopback().sw_if_index
            cls.bvi_name = [
                i.interface_name
                for i in cls.vapi.sw_interface_dump()
                if i.sw_if_index == cls.bvi
            ][0]
            cls.vapi.cli(f"set interface ip table {cls.bvi_name} {VRF}")
            cls.vapi.cli(f"set interface l2 bridge {cls.bvi_name} {L3BD} bvi")
            cls.vapi.cli(f"set interface ip address {cls.bvi_name} 192.168.92.1/24")
            cls.vapi.cli(f"set interface state {cls.bvi_name} up")
            cls.vapi.bgp_evpn_l3vni_add_del(
                is_add=1, vni=L3VNI, bd_id=L3BD, bvi_sw_if_index=cls.bvi
            )
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    # ---- packet helpers --------------------------------------------------------
    def from_ce(self, dst, src=CE_MAC, n=1):
        return [
            Ether(src=src, dst=dst)
            / IP(src="10.5.0.1", dst="10.5.0.2")
            / UDP(sport=1000 + i, dport=2000)
            / Raw(b"\xaa" * 64)
            for i in range(n)
        ]

    def from_vtep(self, vtep, inner_dst, inner_src=REMOTE_MAC, vni=VNI):
        inner = (
            Ether(src=inner_src, dst=inner_dst)
            / IP(src="10.5.0.2", dst="10.5.0.1")
            / UDP(sport=2000, dport=1000)
            / Raw(b"\xbb" * 64)
        )
        return [
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=vtep, dst=self.VPP_VTEP)
            / UDP(sport=33333, dport=4789)
            / VXLAN(vni=vni, flags=0x08)
            / inner
        ]

    def check_vxlan(self, rx, vtep, vni, inner_dst):
        self.assertEqual(rx[IP].src, self.VPP_VTEP)
        self.assertEqual(rx[IP].dst, vtep)
        self.assertEqual(rx[UDP].dport, 4789)
        self.assertEqual(rx[VXLAN].vni, vni)
        self.assertEqual(rx[VXLAN].payload[Ether].dst.lower(), inner_dst.lower())

    def learn_ce(self):
        """Teach the BD where CE_MAC is (a frame from pg0, flooded)."""
        self.pg0.add_stream(self.from_ce("ff:ff:ff:ff:ff:ff"))
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        time.sleep(0.5)

    def imets(self, op, vteps):
        for v in vteps:
            self.route(op, type=3, vni=VNI, vtep=v)

    # ---- tests -----------------------------------------------------------------
    def test_01_encap_to_remote_mac(self):
        """Known unicast to a remote MAC is VXLAN-encapsulated to its VTEP
        with the VNI; after a move (higher sequence) to the new VTEP."""
        mr = dict(type=2, mac=REMOTE_MAC, vtep=VTEP_A, vni=VNI, rd=f"{VTEP_A}:{VNI}")
        self.route("add", **mr)
        self.addCleanup(self.route, "del", **mr)
        self.wait_for(
            lambda: self.mac_vtep(BD, REMOTE_MAC) == VTEP_A,
            msg="remote MAC not programmed",
        )
        rx = self.send_and_expect(self.pg0, self.from_ce(REMOTE_MAC, n=3), self.pg1)
        for p in rx:
            self.check_vxlan(p, VTEP_A, VNI, REMOTE_MAC)

        moved = dict(
            type=2, mac=REMOTE_MAC, vtep=VTEP_B, vni=VNI, rd=f"{VTEP_B}:{VNI}", seq=1
        )
        self.route("add", **moved)
        self.addCleanup(self.route, "del", **moved)
        self.wait_for(
            lambda: self.mac_vtep(BD, REMOTE_MAC) == VTEP_B, msg="MAC not moved"
        )
        rx = self.send_and_expect(self.pg0, self.from_ce(REMOTE_MAC), self.pg1)
        self.check_vxlan(rx[0], VTEP_B, VNI, REMOTE_MAC)

    def test_02_decap_to_local_port(self):
        """VXLAN from a remote VTEP to a known local MAC is decapsulated to
        the CE port."""
        self.imets("add", [VTEP_A])
        self.addCleanup(self.imets, "del", [VTEP_A])
        self.wait_for(lambda: self.find_tunnel(VNI, VTEP_A), msg="no tunnel")
        self.learn_ce()
        rx = self.send_and_expect(self.pg1, self.from_vtep(VTEP_A, CE_MAC), self.pg0)
        self.assertEqual(rx[0][Ether].dst.lower(), CE_MAC)
        self.assertEqual(rx[0][Ether].src.lower(), REMOTE_MAC)

    def test_03_ingress_replication_and_split_horizon(self):
        """BUM from the CE goes to every IMET VTEP; BUM from one VTEP goes to
        the CE but never to another VTEP."""
        self.imets("add", [VTEP_A, VTEP_B])
        self.addCleanup(self.imets, "del", [VTEP_A, VTEP_B])
        self.wait_for(
            lambda: self.find_tunnel(VNI, VTEP_A) and self.find_tunnel(VNI, VTEP_B),
            msg="flood tunnels missing",
        )

        rx = self.send_and_expect(
            self.pg0, self.from_ce("ff:ff:ff:ff:ff:ff"), self.pg1, n_rx=2
        )
        self.assertEqual(sorted(p[IP].dst for p in rx), [VTEP_A, VTEP_B])
        for p in rx:
            self.assertEqual(p[VXLAN].vni, VNI)

        # From A: delivered to the CE, not replicated to B.
        self.pg_enable_capture(self.pg_interfaces)
        self.pg1.add_stream(self.from_vtep(VTEP_A, "ff:ff:ff:ff:ff:ff"))
        self.pg_start()
        self.pg0.get_capture(1)
        self.pg1.assert_nothing_captured(remark="BUM re-flooded to another VTEP")

    def test_04_es_df_filter_and_local_bias(self):
        """On an ES attachment (pg0): a non-DF drops BUM from the overlay but
        passes known unicast; as DF it passes BUM, except from another PE on
        the same ES (local bias)."""
        self.imets("add", [VTEP_A, VTEP_B])
        self.addCleanup(self.imets, "del", [VTEP_A, VTEP_B])
        self.wait_for(
            lambda: self.find_tunnel(VNI, VTEP_A) and self.find_tunnel(VNI, VTEP_B),
            msg="flood tunnels missing",
        )
        self.vapi.cli(f"bgp l2vpn evpn es {ESI_CLI} interface {self.pg0.name}")
        self.addCleanup(
            self.vapi.cli, f"bgp l2vpn evpn es {ESI_CLI} interface {self.pg0.name} del"
        )

        def es():
            return [
                e
                for e in self.vapi.bgp_evpn_es_dump()
                if e.sw_if_index == self.pg0.sw_if_index
            ][0]

        # Non-DF: a peer PE 9.9.9.0 (lower than us) on the ES.
        low = dict(type=4, vtep="9.9.9.0", esi=ESI_HEX, rd="9.9.9.0:0")
        self.route("add", **low)
        self.addCleanup(self.route, "del", **low)
        self.wait_for(
            lambda: not es().df_wait and not es().is_df and len(es().members) == 2,
            msg="not non-DF",
        )
        self.learn_ce()
        self.send_and_assert_no_replies(
            self.pg1,
            self.from_vtep(VTEP_B, "ff:ff:ff:ff:ff:ff"),
            remark="non-DF forwarded BUM to the CE",
        )
        self.send_and_expect(self.pg1, self.from_vtep(VTEP_B, CE_MAC), self.pg0)

        # DF, with VTEP A as the other ES member (higher address than us).
        self.route("del", **low)
        peer_a = dict(type=4, vtep=VTEP_A, esi=ESI_HEX, rd=f"{VTEP_A}:0")
        self.route("add", **peer_a)
        self.addCleanup(self.route, "del", **peer_a)
        self.wait_for(
            lambda: es().is_df and VTEP_A in [str(m) for m in es().members],
            msg="not DF with A as ES peer",
        )
        self.send_and_expect(
            self.pg1, self.from_vtep(VTEP_B, "ff:ff:ff:ff:ff:ff"), self.pg0
        )
        self.send_and_assert_no_replies(
            self.pg1,
            self.from_vtep(VTEP_A, "ff:ff:ff:ff:ff:ff"),
            remark="local bias: BUM from an ES peer " "forwarded to the CE",
        )
        errs = self.vapi.cli("show errors")
        self.assertIn("BUM dropped: not DF for the ES", errs)
        self.assertIn("BUM dropped: local bias (ES peer)", errs)

    def test_05_type5_routing(self):
        """A tenant packet to a Type 5 prefix is routed into VXLAN (L3VNI) to
        the advertising VTEP, inner destination = its router MAC."""
        rmac = "02:00:00:aa:05:01"
        r5 = dict(
            type=5,
            vtep=VTEP_A,
            vni=L3VNI,
            prefix="172.30.0.0/16",
            rmac=rmac,
            rd=f"{VTEP_A}:{L3VNI}",
        )
        self.route("add", **r5)
        self.addCleanup(self.route, "del", **r5)
        self.wait_for(
            lambda: VTEP_A in self.vapi.cli(f"show ip fib table {VRF} 172.30.0.0/16"),
            msg="prefix not installed",
        )
        t, _, p = self.check_dataplane_api(L3VNI)
        self.assertEqual(p, {(L3VNI, "172.30.0.0/16", ((VTEP_A, 0),), False)})
        self.assertEqual(self.vapi.bgp_evpn_fib_prefix_dump()[0].table_id, VRF)
        pkt = (
            Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
            / IP(src=self.pg2.remote_ip4, dst="172.30.1.1", ttl=64)
            / UDP(sport=1, dport=2)
            / Raw(b"\xcc" * 32)
        )
        rx = self.send_and_expect(self.pg2, [pkt], self.pg1)
        try:
            self.check_vxlan(rx[0], VTEP_A, L3VNI, rmac)
        except AssertionError as e:
            self.fail(
                f"{e}\n--- show ip fib table {VRF} 172.30.0.0/16\n"
                + self.vapi.cli(f"show ip fib table {VRF} 172.30.0.0/16")
                + "\n"
                + self.diagnostics()
            )
        inner = rx[0][VXLAN].payload
        self.assertEqual(inner[IP].dst, "172.30.1.1")
        self.assertEqual(inner[IP].ttl, 63)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
