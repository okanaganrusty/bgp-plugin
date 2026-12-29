#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""EVPN over MPLS (RFC 7432), next to VXLAN on the same session.

Routes come from the scripted speaker over a TAP; traffic uses VPP
packet-generator interfaces:
  pg0  CE port in BD 100 (VNI 5000, MPLS, our label 1000)
  pg1  core towards the remote PEs 10.210.x.x, MPLS enabled
  pg2  tenant port in VRF 12 (L3VNI 9200, MPLS, our label 2000)
VNI 6000 (BD 200) uses VXLAN.

Covered: the labels and communities VPP sends; which VNI a received route
belongs to (by route target, not label) and why one isn't imported; label
changes; the encapsulation switched both ways; configuration errors; and
packets: encapsulation, an LSP's label under the EVPN label, decapsulation,
ingress replication and split horizon, separate unicast and flood labels,
Type 5 routing in both directions.
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.contrib.mpls import MPLS  # noqa: E402
from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from bgp_test_lib import SpeakerTopology  # noqa: E402

VNI, BD, LABEL = 5000, 100, 1000
VX_VNI, VX_BD = 6000, 200
L3VNI, L3BD, VRF, L3LABEL = 9200, 920, 12, 2000
PE_A, PE_B, PE_LSP = "10.210.0.1", "10.210.0.2", "10.210.0.3"
PE_IP = "10.210.0.4"  # an IP route only, no LSP
CE_MAC = "02:00:00:c0:00:01"
REMOTE_MAC = "02:00:00:d0:00:01"
BCAST = "ff:ff:ff:ff:ff:ff"
ESI_CLI = "00:01:02:03:04:05:06:07:08:09"


class TestBGPMpls(SpeakerTopology, VppTestCase):
    """EVPN over MPLS: routes, configuration and packets"""

    NS = "bgp_mpls_ns"
    VPP_IP, SPK_IP = "10.34.34.1", "10.34.34.2"
    VPP_VTEP = "9.9.9.6"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.create_pg_interfaces(range(3))
            for i in cls.pg_interfaces:
                i.admin_up()
            cls.pg1.config_ip4()
            cls.pg1.resolve_arp()
            # VNI 5000 starts as VXLAN with the session up, then changes
            cls.speaker_setup(vni_bds=[(VNI, BD), (VX_VNI, VX_BD)])
            cls.vapi.cli(f"bgp l2vpn evpn announce bd {BD}")
            cls.vapi.cli(f"bgp l2vpn evpn vni {VNI} bd {BD} encap mpls label {LABEL}")
            cls.vapi.cli(f"set interface mpls {cls.pg1.name} enable")
            core = cls.pg1.remote_ip4
            cls.vapi.cli(f"ip route add 10.210.0.0/16 via {core} {cls.pg1.name}")
            for pe in (PE_A, PE_B):  # neighbours: implicit-null
                cls.vapi.cli(
                    f"ip route add {pe}/32 via {core} {cls.pg1.name} " "out-labels 3"
                )
            cls.vapi.cli(
                f"ip route add {PE_LSP}/32 via {core} {cls.pg1.name} " "out-labels 300"
            )
            cls.vapi.cli(f"set interface l2 bridge {cls.pg0.name} {BD}")
            cls.vapi.cli(f"ip table add {VRF}")
            cls.pg2.set_table_ip4(VRF)
            cls.pg2.config_ip4()
            cls.pg2.resolve_arp()
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=L3BD, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
            cls.bvi = cls.vapi.cli("create loopback interface").strip()
            cls.vapi.cli(f"set interface ip table {cls.bvi} {VRF}")
            cls.vapi.cli(f"set interface l2 bridge {cls.bvi} {L3BD} bvi")
            cls.vapi.cli(f"set interface state {cls.bvi} up")
            cls.vapi.cli(
                f"bgp l2vpn evpn l3vni {L3VNI} bd {L3BD} bvi {cls.bvi} "
                f"encap mpls label {L3LABEL}"
            )
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    # ---- helpers ---------------------------------------------------------------
    def dp(self):
        return self.vapi.cli("show bgp l2vpn evpn dataplane")

    def mac_to(self, mac=REMOTE_MAC, vni=VNI):
        """(PE, label) VPP sends a MAC to, label 0: VXLAN. None: nowhere."""
        m = re.search(
            rf"vni {vni} mac {mac} vtep (\S+)(?: mpls label (\d+))?", self.dp()
        )
        return (m.group(1), int(m.group(2) or 0)) if m else None

    def floods(self, vni=VNI):
        """Labels (PE, label) in the flood list."""
        return sorted(
            (m.group(1), int(m.group(2)))
            for m in re.finditer(
                rf"vni {vni} vtep (\S+) .* flood.* mpls label (\d+)", self.dp()
            )
        )

    def add(self, **r):
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)

    def mac_route(self, pe=PE_A, label=500, mac=REMOTE_MAC, **kw):
        return dict(type=2, mac=mac, vtep=pe, vni=VNI, label=label, **kw)

    def imet(self, pe, label):
        return dict(type=3, vtep=pe, vni=VNI, label=label)

    def prefix(self, pe=PE_A, label=800, **kw):
        return dict(
            type=5, vtep=pe, vni=L3VNI, label=label, prefix="172.30.0.0/16", **kw
        )

    def bad(self, cmd, text):
        with self.assertRaises(CliFailedCommandError) as e:
            self.vapi.cli(cmd)
        self.assertIn(text, str(e.exception))

    def from_ce(self, dst, n=1):
        return [
            Ether(src=CE_MAC, dst=dst)
            / IP(src="10.5.0.1", dst="10.5.0.2")
            / UDP(sport=1000 + i, dport=2000)
            / Raw(b"\xaa" * 64)
            for i in range(n)
        ]

    def from_core(self, label, inner):
        return [
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / MPLS(label=label, s=1, ttl=64)
            / inner
        ]

    def eth_inner(self, dst):
        return (
            Ether(src=REMOTE_MAC, dst=dst)
            / IP(src="10.5.0.2", dst="10.5.0.1")
            / UDP(sport=2000, dport=1000)
            / Raw(b"\xbb" * 64)
        )

    def labels(self, p):
        """(label stack, bytes after it)"""
        out, b = [], bytes(p[MPLS])
        while True:
            w = int.from_bytes(b[:4], "big")
            out.append(w >> 12)
            b = b[4:]
            if w >> 8 & 1:
                return out, b

    # ---- what VPP sends --------------------------------------------------------
    def test_01_sent_routes(self):
        """Label in the high-order 20 bits, Encapsulation community MPLS, no
        router MAC on Type 5; VXLAN VNIs on the same session as before."""
        mac = "02:00:00:e0:00:01"
        for vni in (VNI, VX_VNI):
            self.vapi.cli(
                f"bgp evpn announce mac-ip mac {mac} vni {vni} "
                f"next-hop {self.VPP_VTEP}"
            )
            self.addCleanup(
                self.vapi.cli, f"bgp evpn withdraw mac-ip mac {mac} vni {vni}"
            )
        self.vapi.cli(f"bgp evpn announce prefix 192.168.60.0/24 l3vni {L3VNI}")
        self.addCleanup(
            self.vapi.cli, f"bgp evpn withdraw prefix 192.168.60.0/24 l3vni {L3VNI}"
        )

        def one(rt, **kw):
            r = [
                x
                for x in self.rx_routes(type=rt, **kw)
                if f"{self.VPP_AS}:{kw_vni}" in x["rts"]
            ]
            return r[0] if r else None

        kw_vni = VNI
        r = self.wait_for(lambda: one(2, mac=mac), msg="Type 2 not sent")
        self.assertEqual((r["label"], r["encap"]), (LABEL << 4 | 1, 10))
        r = self.wait_for(lambda: one(3), msg="Type 3 not sent")
        self.assertEqual((r["pmsi"]["label"], r["encap"]), (LABEL << 4, 10))
        self.assertEqual(r["pmsi"]["tunnel_type"], 6)
        kw_vni = VX_VNI
        r = self.wait_for(lambda: one(2, mac=mac), msg="VXLAN Type 2 not sent")
        self.assertEqual((r["label"], r["encap"]), (VX_VNI, 8))
        kw_vni = L3VNI
        r = self.wait_for(lambda: one(5), msg="Type 5 not sent")
        self.assertEqual(
            (r["label"], r["encap"], r["rmac"]), (L3LABEL << 4 | 1, 10, None)
        )

        # The label changed: sent again
        self.vapi.cli(f"bgp l2vpn evpn vni {VNI} bd {BD} label 1001")
        self.addCleanup(
            self.vapi.cli, f"bgp l2vpn evpn vni {VNI} bd {BD} label {LABEL}"
        )
        kw_vni = VNI
        self.wait_for(
            lambda: one(2, mac=mac)["label"] == 1001 << 4 | 1
            and one(3)["pmsi"]["label"] == 1001 << 4,
            msg="new label not sent",
        )
        self.wait_for(
            lambda: f"label 1001 vni {VNI}" in self.dp()
            and f"label {LABEL} vni" not in self.dp(),
            msg="not receiving on the new label only",
        )

    # ---- what VPP makes of received routes ---------------------------------------
    def test_02_vni_by_route_target(self):
        """The route target names the VNI, the label never does: not even a
        label equal to a VXLAN VNI. A changed label is followed."""
        r = self.mac_route(label=VX_VNI)
        self.add(**r)
        self.wait_for(lambda: self.mac_to() == (PE_A, VX_VNI), msg="not imported")
        self.assertIsNone(self.mac_to(vni=VX_VNI))
        e = [
            x
            for x in self.vapi.bgp_evpn_route_dump(source=1)
            if str(x.mac) == REMOTE_MAC
        ][0]
        self.assertEqual(
            (e.vni, e.mpls, e.mpls_label, e.imported), (VNI, True, VX_VNI, True)
        )
        self.add(**dict(r, label=501))
        self.wait_for(lambda: self.mac_to() == (PE_A, 501), msg="label not followed")
        self.settled(tunnels=1, macs=1)
        out = self.vapi.cli(f"show bgp l2vpn evpn paths mac {REMOTE_MAC}")
        self.assertIn("MPLS label 501", out)
        self.assertRegex(
            out, rf"Forwarding: mpls-tunnel\d+ to PE {PE_A}, " "MPLS label 501"
        )
        p = self.vapi.bgp_evpn_route_dump(mac=REMOTE_MAC, vni=VNI, peer="0.0.0.0")
        self.assertEqual(
            [(x.mpls, x.mpls_label, x.forwarding_label) for x in p], [(True, 501, 501)]
        )

    def test_03_encapsulation_must_match(self):
        """No Encapsulation community: imported by an MPLS VNI. Another
        encapsulation than the VNI's: stored, not imported, and why."""
        self.add(**self.mac_route(encap="none"))
        self.wait_for(
            lambda: self.mac_to() == (PE_A, 500),
            msg="route without encapsulation not imported",
        )
        m1, m2, m3 = (f"02:00:00:d1:00:0{i}" for i in (1, 2, 3))
        self.add(type=2, mac=m1, vtep=PE_A, vni=VNI)  # VXLAN
        self.add(type=2, mac=m2, vtep=PE_A, vni=VX_VNI, label=600)  # MPLS
        self.add(type=2, mac=m3, vtep=PE_A, vni=7777, label=600)  # no VNI here
        self.add(type=2, mac="02:00:00:d1:00:09", vtep=PE_A, vni=VX_VNI)
        self.wait_for(
            lambda: self.mac_to("02:00:00:d1:00:09", VX_VNI) == (PE_A, 0),
            msg="VXLAN VNI broken",
        )
        for mac, why in (
            (m1, "VXLAN encapsulation, the VNI uses MPLS here"),
            (m2, "MPLS encapsulation, the VNI uses VXLAN here"),
            (m3, "no route target is in an MPLS VNI's import set"),
        ):
            self.assertIn(why, self.vapi.cli(f"show bgp l2vpn evpn paths mac {mac}"))
        self.settled(macs=2)
        # A reserved label (explicit null) can't be a tunnel's
        self.add(**self.mac_route(label=0, mac="02:00:00:d1:00:0a"))
        self.settled(macs=2)

    def test_04_switch_encapsulation(self):
        """VXLAN and MPLS routes of one VNI: each is used while the VNI has
        that encapsulation. Nothing is left of the other."""
        self.add(**self.mac_route())
        self.add(**self.imet(PE_A, 400))
        vx = dict(type=2, mac=REMOTE_MAC, vtep=PE_B, vni=VNI, rd=f"{PE_B}:{VNI}")
        self.add(**vx)
        self.wait_for(lambda: self.mac_to() == (PE_A, 500), msg="MPLS not used")
        self.addCleanup(
            self.vapi.cli,
            f"bgp l2vpn evpn vni {VNI} bd {BD} " f"encap mpls label {LABEL}",
        )
        for _ in range(2):
            self.vapi.cli(f"bgp l2vpn evpn vni {VNI} bd {BD} encap vxlan")
            self.wait_for(lambda: self.mac_to() == (PE_B, 0), msg="VXLAN not used")
            self.settled(tunnels=1, macs=1)
            self.assertTrue(self.find_tunnel(VNI, PE_B))
            self.assertNotIn(f"vni {VNI} mpls", self.dp())
            self.assertNotIn(f"label {LABEL} vni", self.dp())
            self.vapi.cli(
                f"bgp l2vpn evpn vni {VNI} bd {BD} encap mpls " f"label {LABEL}"
            )
            self.wait_for(
                lambda: self.mac_to() == (PE_A, 500) and self.floods() == [(PE_A, 400)],
                msg="MPLS not back",
            )
            self.settled(tunnels=2, macs=1)
            self.assertIsNone(self.find_tunnel(VNI, PE_B))

    def test_05_configuration_errors(self):
        """Labels that can't be used; no local Ethernet Segment."""
        vni = f"bgp l2vpn evpn vni {VNI} bd {BD}"
        vx = f"bgp l2vpn evpn vni {VX_VNI} bd {VX_BD}"
        self.bad(f"{vni} label 15", "label must be 16-1048575")
        self.bad(f"{vx} label 1234", "a label needs encap mpls")
        self.bad(f"{vx} encap mpls label {LABEL}", f"label {LABEL} is in use")
        # Someone else's route in the MPLS table
        self.vapi.cli("mpls local-label add eos 1500 via drop")
        self.addCleanup(self.vapi.cli, "mpls local-label del eos 1500 via drop")
        self.bad(f"{vni} label 1500", "label 1500 is in use")
        self.assertIn(f"label {LABEL} vni {VNI}", self.dp())
        es = f"bgp l2vpn evpn es {ESI_CLI} interface {self.pg0.name}"
        self.bad(es, "no local Ethernet Segment")
        lo = self.vapi.cli("create loopback interface").strip()
        self.vapi.cli(f"set interface l2 bridge {lo} {VX_BD}")
        es = f"bgp l2vpn evpn es {ESI_CLI} interface {lo}"
        self.vapi.cli(es)
        self.addCleanup(self.vapi.cli, f"loopback delete-interface intfc {lo}")
        self.addCleanup(self.vapi.cli, f"{es} del")
        self.wait_for(
            lambda: [e for e in self.vapi.bgp_evpn_es_dump() if e.vni == VX_VNI],
            msg="ES not attached",
        )
        self.bad(f"{vx} encap mpls", "has a local Ethernet Segment")

    # ---- packets ---------------------------------------------------------------
    def test_06_encap(self):
        """Known unicast: the label the PE advertised, then the frame. With an
        LSP to the PE, its label is outside."""
        self.add(**self.mac_route())
        self.wait_for(lambda: self.mac_to() == (PE_A, 500), msg="not programmed")
        pkts = self.from_ce(REMOTE_MAC, 3)
        rx = self.send_and_expect(self.pg0, pkts, self.pg1)
        for sent, p in zip(pkts, rx):
            stack, inner = self.labels(p)
            self.assertEqual(stack, [500])
            self.assertEqual(inner, bytes(sent))
        self.add(**self.mac_route(PE_LSP, 502, rd=f"{PE_LSP}:1", seq=1))
        self.wait_for(lambda: self.mac_to() == (PE_LSP, 502), msg="not moved")
        rx = self.send_and_expect(self.pg0, self.from_ce(REMOTE_MAC), self.pg1)
        self.assertEqual(self.labels(rx[0])[0], [300, 502])
        # VPP's own tools see the tunnels, with their paths
        self.assertTrue(self.vapi.mpls_tunnel_dump(sw_if_index=0xFFFFFFFF))

    def test_07_decap(self):
        """Our label: to the local port. Another label: dropped. MACs are not
        learned from the core (BGP brings them)."""
        self.pg0.add_stream(self.from_ce(BCAST))
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.wait_for(lambda: self.l2fib(BD, CE_MAC), msg="CE MAC not learned")
        rx = self.send_and_expect(
            self.pg1, self.from_core(LABEL, self.eth_inner(CE_MAC)), self.pg0
        )
        self.assertEqual(bytes(rx[0]), bytes(self.eth_inner(CE_MAC)))
        self.assertIsNone(self.l2fib(BD, REMOTE_MAC))
        self.send_and_assert_no_replies(
            self.pg1, self.from_core(LABEL + 7, self.eth_inner(CE_MAC))
        )

    def test_08_flooding(self):
        """BUM goes to every Type 3 route's PE with that route's label, and
        not into the tunnels of Type 2 labels; BUM from the core is never sent
        back to it. A withdrawn Type 3 route ends it."""
        self.add(**self.mac_route(label=500))
        self.add(**self.imet(PE_A, 400))
        self.add(**self.imet(PE_B, 400))
        self.wait_for(
            lambda: self.floods() == [(PE_A, 400), (PE_B, 400)] and self.mac_to(),
            msg="flood list",
        )
        self.settled(tunnels=3)
        rx = self.send_and_expect(self.pg0, self.from_ce(BCAST), self.pg1, n_rx=2)
        self.assertEqual([self.labels(p)[0] for p in rx], [[400], [400]])

        self.pg_enable_capture(self.pg_interfaces)
        self.pg1.add_stream(self.from_core(LABEL, self.eth_inner(BCAST)))
        self.pg_start()
        self.pg0.get_capture(1)
        self.pg1.assert_nothing_captured(remark="BUM flooded back to the core")

        # One label for both: the Type 3 route joins and leaves the flood list
        # of a tunnel that a MAC keeps
        same = self.imet(PE_LSP, 500)
        self.add(**self.mac_route(PE_LSP, 500, "02:00:00:d8:00:01"))
        self.settled(tunnels=4)
        self.route("add", **same)
        self.wait_for(lambda: (PE_LSP, 500) in self.floods(), msg="not flooding")
        rx = self.send_and_expect(self.pg0, self.from_ce(BCAST), self.pg1, n_rx=3)
        self.assertEqual(
            sorted(self.labels(p)[0] for p in rx), [[300, 500], [400], [400]]
        )
        self.route("del", **same)
        self.wait_for(lambda: (PE_LSP, 500) not in self.floods(), msg="flooding")
        self.send_and_expect(self.pg0, self.from_ce(BCAST), self.pg1, n_rx=2)
        rx = self.send_and_expect(self.pg0, self.from_ce("02:00:00:d8:00:01"), self.pg1)
        self.assertEqual(self.labels(rx[0])[0], [300, 500])

    def test_09_type5_routing(self):
        """Both directions: IP right after the label, no Ethernet header, no
        router MAC needed; ECMP over two PEs; label change; withdraw."""
        self.add(**self.prefix())
        table = f"show ip fib table {VRF} 172.30.0.0/16"
        self.wait_for(lambda: PE_A in self.vapi.cli(table), msg="not installed")
        pkts = [
            Ether(src=self.pg2.remote_mac, dst=self.pg2.local_mac)
            / IP(src=self.pg2.remote_ip4, dst=f"172.30.1.{i}", ttl=64)
            / UDP(sport=i, dport=2)
            / Raw(b"\xcc" * 32)
            for i in range(1, 60)
        ]
        rx = self.send_and_expect(self.pg2, pkts[:1], self.pg1)
        stack, inner = self.labels(rx[0])
        self.assertEqual(stack, [800])
        self.assertEqual((IP(inner).dst, IP(inner).ttl), ("172.30.1.1", 63))

        self.add(**self.prefix(PE_B, 801))
        self.wait_for(lambda: PE_B in self.vapi.cli(table), msg="no ECMP")
        rx = self.send_and_expect(self.pg2, pkts, self.pg1)
        self.assertEqual({self.labels(p)[0][0] for p in rx}, {800, 801})

        self.add(**self.prefix(label=802))
        self.wait_for(
            lambda: "mpls label 802" in self.dp() and "mpls label 800" not in self.dp(),
            msg="label not followed",
        )
        self.assertEqual(
            self.check_dataplane_api(L3VNI, VNI)[2],
            {(L3VNI, "172.30.0.0/16", ((PE_A, 802), (PE_B, 801)), False)},
        )
        rx = self.send_and_expect(self.pg2, pkts, self.pg1)
        self.assertEqual({self.labels(p)[0][0] for p in rx}, {801, 802})

        # From the core: our L3VNI label, looked up in the VRF
        ip = (
            IP(src="172.30.1.1", dst=self.pg2.remote_ip4, ttl=64)
            / UDP(sport=3, dport=4)
            / Raw(b"\xdd" * 32)
        )
        rx = self.send_and_expect(self.pg1, self.from_core(L3LABEL, ip), self.pg2)
        self.assertEqual((rx[0][IP].dst, rx[0][IP].ttl), (self.pg2.remote_ip4, 63))

    def test_10_aliasing(self):
        """A multihomed MAC: traffic to another PE of its segment has the label
        that PE gave in its own Type 1 route."""
        esi = "00aabbccddeeff00110a"
        for pe, label in ((PE_A, 710), (PE_B, 720)):
            self.add(
                type=1,
                vtep=pe,
                vni=0,
                esi=esi,
                etag=0xFFFFFFFF,
                label=0,
                esi_label_flags=0,
                rts=[f"65000:{VNI}"],
                rd=f"{pe}:0",
            )
            self.add(type=1, vtep=pe, vni=VNI, esi=esi, label=label)
        macs = [f"02:00:00:da:00:{i:02x}" for i in range(16)]
        for m in macs:
            self.add(**self.mac_route(PE_A, 500, m, esi=esi))
        self.wait_for(
            lambda: {self.mac_to(m) for m in macs} == {(PE_A, 500), (PE_B, 720)},
            msg="not spread over the PEs",
        )

    def test_12_no_lsp(self):
        """The PE has an IP route but no LSP: nothing is sent, and VPP says
        so; with a label on the route it works, without BGP doing anything."""
        self.add(**self.mac_route(PE_IP, 500))
        self.add(**self.prefix(PE_IP, 800))
        self.wait_for(
            lambda: self.mac_to() == (PE_IP, 500) and self.dp().count("no LSP") == 2,
            msg="no LSP not shown",
        )
        t, m, p = self.check_dataplane_api(VNI)
        self.assertIn((VNI, REMOTE_MAC, PE_IP, 500), m)
        self.assertTrue(all(x[-1] for x in list(p) + [x for x in t if x[1] == PE_IP]))
        self.send_and_assert_no_replies(self.pg0, self.from_ce(REMOTE_MAC))
        self.wait_for(
            lambda: "no label-switched path to the PE" in self.vapi.cli("show logging"),
            msg="not logged",
        )
        route = (
            f"{PE_IP}/32 via {self.pg1.remote_ip4} {self.pg1.name} " "out-labels 301"
        )
        self.vapi.cli(f"ip route add {route}")
        self.addCleanup(self.vapi.cli, f"ip route del {route}")
        self.wait_for(lambda: "no LSP" not in self.dp(), msg="LSP not used")
        rx = self.send_and_expect(self.pg0, self.from_ce(REMOTE_MAC), self.pg1)
        self.assertEqual(self.labels(rx[0])[0], [301, 500])

    def test_11_disable_enable(self):
        """bgp disable removes labels and tunnels; enable brings our labels
        back before any route arrives."""
        self.add(**self.mac_route())
        self.add(**self.imet(PE_A, 400))
        self.settled(tunnels=2, macs=1)
        self.vapi.cli("bgp disable")
        self.assertNotIn("label", self.dp())
        self.assertFalse(self.vapi.mpls_tunnel_dump(sw_if_index=0xFFFFFFFF))
        self.vapi.cli("bgp enable")
        self.wait_for(
            lambda: f"label {LABEL} vni {VNI}" in self.dp()
            and f"label {L3LABEL} l3vni {L3VNI}" in self.dp(),
            msg="not receiving after enable",
        )
        self.vapi.cli(f"bgp peer connect {self.SPK_IP}")
        self.spk({"cmd": "wait_established", "timeout": 90}, 100)
        self.wait_for(lambda: self.mac_to() == (PE_A, 500), msg="route not back")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
