#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP protocol tests against the scripted speaker (no GoBGP needed).

Everything here is deterministic: the speaker sends exactly the routes,
capabilities and malformed input each test needs, and decodes what VPP sends
back, so VPP's side of the wire is checked too.

Covered:
  capabilities and End-of-RIB; what VPP sends for Type 2/3/5 and IPv4
  (labels, PMSI, encapsulation and mobility communities, route targets);
  MAC Mobility (sequence, sticky); ADD-PATH receive and send; Enhanced Route
  Refresh both ways; malformed UPDATEs; address families gated by
  capability; ESI aliasing, mass withdraw and single-active backup; Type 5
  with ECMP; DF election with a peer's Type 4; MAC sync onto a local ES;
  per-peer counters; looking up a MAC, MAC/IP or multicast route.
"""

import ipaddress
import os
import struct
import zlib
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from bgp_test_lib import SpeakerTopology  # noqa: E402

VNI_A, BD_A = 5000, 100
VNI_B, BD_B = 6000, 200
MAX_ET = 4294967295
ESI_REMOTE = "0011223344556677889a"
ESI_LOCAL = "00aabbccddeeff001122"
ESI_LOCAL_CLI = "00:aa:bb:cc:dd:ee:ff:00:11:22"


class TestBGPProtocol(SpeakerTopology, VppTestCase):
    """BGP protocol: wire format, capabilities, ADD-PATH, refresh, EVPN."""

    NS = "bgp_proto_ns"
    VPP_IP, SPK_IP = "10.32.32.1", "10.32.32.2"
    VPP_VTEP = "9.9.9.4"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.speaker_setup(vni_bds=[(VNI_A, BD_A), (VNI_B, BD_B)])
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def mac_route(self, mac, vtep, vni=VNI_A, **kw):
        return dict(type=2, mac=mac, vtep=vtep, vni=vni, **kw)

    # ---- session -------------------------------------------------------------
    def test_01_capabilities_and_end_of_rib(self):
        """VPP offers MP IPv4/EVPN, Route Refresh and Enhanced Route Refresh,
        and sends End-of-RIB for both families; the API shows the same."""
        r = self.received()
        caps = r["vpp_caps"]
        self.assertIn("evpn", caps["mp"])
        self.assertIn("ipv4", caps["mp"])
        self.assertTrue(caps["route_refresh"] and caps["enhanced_rr"])
        self.assertTrue(r["negotiated"]["enhanced_rr"])
        self.assertIn("ipv4", r["eor"])
        self.assertIn("evpn", r["eor"])
        p = self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]
        self.assertTrue(p.cap_l2vpn_evpn and p.cap_ipv4_unicast)
        self.assertTrue(p.cap_route_refresh and p.cap_enhanced_route_refresh)

    def test_02_vpp_routes_on_the_wire(self):
        """What VPP sends: Type 2 (label = VNI, VXLAN encap, RT), Type 3 (PMSI
        ingress replication, label = VNI), IPv4; withdrawals remove them."""
        mac = "02:00:00:02:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, ip="10.1.2.1", vni=VNI_A, next_hop=self.VPP_VTEP
        )
        r = self.wait_for(
            lambda: self.rx_routes(type=2, mac=mac), msg="Type 2 not received"
        )[0]
        self.assertEqual(r["label"], VNI_A)
        self.assertEqual(r["ip"], "10.1.2.1")
        self.assertEqual(r["encap"], 8)
        self.assertEqual(r["nexthop"], self.VPP_VTEP)
        self.assertIn(f"{self.VPP_AS}:{VNI_A}", r["rts"])
        self.assertEqual(r["rd"], f"{self.VPP_VTEP}:{VNI_A}")

        self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")
        r3 = self.wait_for(
            lambda: self.rx_routes(type=3, orig=self.VPP_VTEP),
            msg="Type 3 not received",
        )[0]
        self.assertEqual(
            r3["pmsi"], {"tunnel_type": 6, "label": VNI_A, "id": self.VPP_VTEP}
        )

        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.60.0.0/16", next_hop=self.VPP_IP
        )
        self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.60.0.0/16"),
            msg="IPv4 prefix not received",
        )

        self.vapi.bgp_evpn_mac_ip_add_del(is_add=0, mac=mac, vni=VNI_A)
        self.vapi.bgp_prefix_add_del(is_add=0, prefix="10.60.0.0/16")
        self.wait_for(
            lambda: not self.rx_routes(type=2, mac=mac),
            msg="Type 2 withdraw not received",
        )
        self.wait_for(
            lambda: not self.rx_routes(afi="ipv4", prefix="10.60.0.0/16"),
            msg="IPv4 withdraw not received",
        )

    # ---- MAC mobility ---------------------------------------------------------
    def test_03_mac_mobility_and_sticky(self):
        """Highest MAC Mobility sequence wins; a sticky route beats a higher
        sequence; equal sequences pick the lowest VTEP."""
        mac = "02:00:00:03:00:01"
        a, b, c = "9.3.0.1", "9.3.0.2", "9.3.0.3"
        routes = []

        def add(vtep, **kw):
            rr = self.mac_route(mac, vtep, rd=f"{vtep}:{VNI_A}", **kw)
            routes.append(rr)
            self.route("add", **rr)

        self.addCleanup(lambda: [self.route("del", **rr) for rr in routes])

        add(b)
        self.wait_for(lambda: self.mac_vtep(BD_A, mac) == b, msg="not on B")
        add(c, seq=1)
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == c, msg="higher sequence did not win"
        )
        add(a, seq=1)
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == a,
            msg="equal sequence: lowest VTEP did not win",
        )
        add(b, sticky=True)
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == b, msg="sticky route did not win"
        )

    def test_03b_mac_mobility_fallback_and_limits(self):
        """A lower sequence never moves a MAC; when the path in use is
        withdrawn the MAC goes to the next best one (not away), and is
        removed with the last one; the highest sequence (2^32-1) is accepted
        and wins."""
        mac = "02:00:00:03:0b:01"
        a, c, d = "9.3.1.1", "9.3.1.3", "9.3.1.4"
        rr = {v: self.mac_route(mac, v, rd=f"{v}:{VNI_A}") for v in (a, c, d)}
        self.addCleanup(lambda: [self.route("del", **x) for x in rr.values()])

        self.route("add", seq=5, **rr[c])
        self.wait_for(lambda: self.mac_vtep(BD_A, mac) == c, msg="not on C")
        self.route("add", seq=2, **rr[a])
        self.wait_for(lambda: self.rib().count(mac) == 2, msg="A not stored")
        self.assertEqual(self.mac_vtep(BD_A, mac), c, "a lower sequence moved the MAC")

        self.route("add", seq=0xFFFFFFFF, **rr[d])
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == d,
            msg="the highest sequence did not win",
        )

        self.route("del", **rr[d])
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == c,
            msg="did not fall back to the next best path (C)",
        )
        self.route("del", **rr[c])
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == a,
            msg="did not fall back to the last path (A)",
        )
        self.route("del", **rr[a])
        self.wait_for(
            lambda: self.l2fib(BD_A, mac) is None,
            msg="the MAC stayed after its last path went",
        )

    # ---- ADD-PATH ---------------------------------------------------------------
    def test_04_add_path_receive(self):
        """ADD-PATH receive: two paths for one NLRI are stored separately;
        withdrawing the one in use moves the MAC."""

        def restore():
            self.vapi.bgp_peer_set_add_path(
                remote_addr=self.SPK_IP, afi_safi=1, add_path=0
            )
            self.spk({"cmd": "config", "add_path": 0})
            self.reestablish()

        self.addCleanup(restore)
        self.vapi.bgp_peer_set_add_path(remote_addr=self.SPK_IP, afi_safi=1, add_path=1)
        self.spk({"cmd": "config", "add_path": 2})
        self.reestablish()
        self.assertTrue(self.received()["negotiated"]["add_path_tx"])
        p = self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]
        self.assertTrue(p.add_path_rx)

        mac, rd = "02:00:00:04:00:01", f"{self.SPK_IP}:{VNI_A}"
        self.route("add", **self.mac_route(mac, "9.4.0.2", rd=rd, path_id=2))
        self.route("add", **self.mac_route(mac, "9.4.0.1", rd=rd, path_id=1))
        self.wait_for(lambda: self.rib().count(mac) == 2, msg="paths not stored")
        self.wait_for(lambda: self.mac_vtep(BD_A, mac) == "9.4.0.1", msg="not on .1")
        self.route("del", **self.mac_route(mac, "9.4.0.1", rd=rd, path_id=1))
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == "9.4.0.2",
            msg="did not move to the remaining path",
        )
        self.route("del", **self.mac_route(mac, "9.4.0.2", rd=rd, path_id=2))

    def test_05_add_path_send(self):
        """ADD-PATH send: VPP's NLRIs carry path ID 1."""

        def restore():
            self.vapi.bgp_peer_set_add_path(
                remote_addr=self.SPK_IP, afi_safi=1, add_path=0
            )
            self.spk({"cmd": "config", "add_path": 0})
            self.reestablish()

        self.addCleanup(restore)
        self.vapi.bgp_peer_set_add_path(remote_addr=self.SPK_IP, afi_safi=1, add_path=2)
        self.spk({"cmd": "config", "add_path": 1})
        self.reestablish()
        self.assertTrue(self.received()["negotiated"]["add_path_rx"])
        mac = "02:00:00:05:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI_A, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI_A)
        r = self.wait_for(
            lambda: self.rx_routes(type=2, mac=mac), msg="route not received"
        )[0]
        self.assertEqual(r["path_id"], 1)

    # ---- route refresh -----------------------------------------------------------
    def test_06_enhanced_route_refresh_from_peer(self):
        """Peer BoRR, re-sends some routes, EoRR: the rest are purged."""
        macs = [f"02:00:00:06:00:0{i}" for i in range(3)]
        for m in macs:
            self.route("add", **self.mac_route(m, "9.6.0.1"))
        self.addCleanup(
            lambda: [self.route("del", **self.mac_route(m, "9.6.0.1")) for m in macs]
        )
        self.wait_for(
            lambda: all(self.l2fib(BD_A, m) for m in macs), msg="MACs not installed"
        )

        self.spk({"cmd": "refresh", "afi": "evpn", "subtype": 1})  # BoRR
        self.wait_for(lambda: self.rib().count(" stale") >= 3, msg="not marked stale")
        for m in macs[:2]:
            self.route("add", **self.mac_route(m, "9.6.0.1"))
        self.spk({"cmd": "refresh", "afi": "evpn", "subtype": 2})  # EoRR
        self.wait_for(
            lambda: self.l2fib(BD_A, macs[2]) is None,
            msg="stale route not purged at EoRR",
        )
        self.assertTrue(all(self.l2fib(BD_A, m) for m in macs[:2]))
        self.assertNotIn(" stale", self.rib())

    def test_07_route_refresh_answered_with_borr_eorr(self):
        """VPP answers a ROUTE-REFRESH with BoRR, its routes, EoRR."""
        self.received(clear=True)
        self.spk({"cmd": "refresh", "afi": "evpn", "subtype": 0})
        r = self.wait_for(
            lambda: (lambda x: x if ["evpn", 2] in x["refreshes"] else None)(
                self.received()
            ),
            msg="no EoRR from VPP",
        )
        self.assertIn(["evpn", 1], r["refreshes"])

    # ---- robustness ------------------------------------------------------------------
    def test_08_malformed_update(self):
        """A Type 2 NLRI that is too short: UPDATE Message Error (3/1), the
        session resets and recovers, routes come back."""
        mac = "02:00:00:08:00:01"
        self.route("add", **self.mac_route(mac, "9.8.0.1"))
        self.addCleanup(self.route, "del", **self.mac_route(mac, "9.8.0.1"))
        self.wait_for(lambda: self.l2fib(BD_A, mac), msg="MAC not installed")
        self.received(clear=True)

        # MP_REACH EVPN, next hop 9.8.0.2, one Type 2 NLRI of length 10.
        nlri = bytes([2, 10]) + bytes(10)
        mp = bytes([0, 25, 70, 4, 9, 8, 0, 2, 0]) + nlri
        attrs = bytes([0x40, 1, 1, 0]) + bytes([0x80, 14, len(mp)]) + mp
        body = bytes([0, 0]) + len(attrs).to_bytes(2, "big") + attrs
        msg = b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x02" + body
        self.spk({"cmd": "raw", "hex": msg.hex()})
        self.wait_for(
            lambda: [3, 1] in self.received()["notifications"],
            msg="no UPDATE Message Error",
        )
        self.wait_for(
            lambda: self.l2fib(BD_A, mac) is None,
            msg="peer's routes not removed after the reset",
        )
        self.vapi.cli(f"bgp peer enable {self.SPK_IP}")  # skip the backoff
        self.spk({"cmd": "wait_established", "timeout": 60}, 70)
        self.wait_for(lambda: self.l2fib(BD_A, mac), msg="routes not restored")

    def test_09_families_gated_by_capability(self):
        """A peer without the EVPN capability gets no EVPN routes."""

        def restore():
            self.spk({"cmd": "config", "mp": ["evpn", "ipv4"]})
            self.reestablish()

        self.addCleanup(restore)
        self.spk({"cmd": "config", "mp": ["ipv4"]})
        self.reestablish()
        mac = "02:00:00:09:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI_A, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI_A)
        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.61.0.0/16", next_hop=self.VPP_IP
        )
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix="10.61.0.0/16")
        self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.61.0.0/16"),
            msg="IPv4 not received",
        )
        self.assertFalse(
            self.rx_routes(afi="evpn"),
            "EVPN sent to a peer without the EVPN capability",
        )
        self.assertFalse(
            self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0].cap_l2vpn_evpn
        )

    # ---- multihoming -------------------------------------------------------------------
    def es_routes(self, vteps, esi=ESI_REMOTE, flags=None, vni=VNI_A):
        out = []
        for v in vteps:
            per_es = dict(
                type=1,
                vtep=v,
                esi=esi,
                etag=MAX_ET,
                vni=0,
                rd=f"{v}:1",
                rts=[f"{self.VPP_AS}:{vni}"],
            )
            if flags is not None:
                per_es["esi_label_flags"] = flags
            out.append(per_es)
            out.append(dict(type=1, vtep=v, esi=esi, etag=0, vni=vni, rd=f"{v}:{vni}"))
        return out

    def test_10_aliasing_and_mass_withdraw(self):
        """All-active remote ES: a MAC from one PE is reachable via either;
        withdrawing the chosen PE's per-ES route moves it."""
        pe = ["9.10.0.1", "9.10.0.2"]
        ad = self.es_routes(pe)
        mac = "02:00:00:10:00:01"
        mr = self.mac_route(mac, pe[0], esi=ESI_REMOTE)
        for r in ad + [mr]:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in ad + [mr]])
        chosen = self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) in pe and self.mac_vtep(BD_A, mac),
            msg="MAC not on an ES PE",
        )
        per_es = [r for r in ad if r["vtep"] == chosen and r["etag"] == MAX_ET][0]
        self.route("del", **per_es)
        other = pe[1] if chosen == pe[0] else pe[0]
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == other,
            msg="MAC not moved after per-ES withdraw",
        )

    def test_11_single_active_backup(self):
        """Single-active ES: the advertising PE is used; when it loses the ES
        the other PE takes over (backup path)."""
        pe = ["9.11.0.2", "9.11.0.1"]  # advertising PE is the higher address
        ad = self.es_routes(pe, esi="0011223344556677889b", flags=1)
        mac = "02:00:00:11:00:01"
        mr = self.mac_route(mac, pe[0], esi="0011223344556677889b")
        for r in ad + [mr]:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in ad + [mr]])
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == pe[0],
            msg="single-active MAC not on the advertising PE",
        )
        self.route(
            "del", **[r for r in ad if r["vtep"] == pe[0] and r["etag"] == MAX_ET][0]
        )
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == pe[1], msg="backup PE not used"
        )

    def test_12_df_election_and_mac_sync(self):
        """Local ES: DF alone; a lower-addressed peer's Type 4 takes DF for
        VNI 5000; a MAC advertised with our ESI lands on the local port."""
        port = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == port
        ][0]
        self.vapi.cli(f"set interface l2 bridge {name} {BD_A}")
        self.vapi.cli(f"set interface state {name} up")
        self.vapi.cli(f"bgp l2vpn evpn es {ESI_LOCAL_CLI} interface {name}")
        self.addCleanup(
            self.vapi.cli, f"bgp l2vpn evpn es {ESI_LOCAL_CLI} " f"interface {name} del"
        )

        def es():
            return [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][0]

        self.wait_for(lambda: es().is_df, msg="not DF alone")
        # Our Type 4 / Type 1 reached the peer.
        self.wait_for(
            lambda: self.rx_routes(type=4, esi=ESI_LOCAL), msg="Type 4 not received"
        )
        t1 = self.wait_for(
            lambda: self.rx_routes(type=1, esi=ESI_LOCAL, etag=MAX_ET),
            msg="per-ES A-D not received",
        )[0]
        self.assertEqual(t1["esi_label_flags"], 0)
        self.assertIn(f"{self.VPP_AS}:{VNI_A}", t1["rts"])

        t4 = dict(type=4, vtep="9.9.9.0", esi=ESI_LOCAL, rd="9.9.9.0:0")
        self.route("add", **t4)
        self.addCleanup(self.route, "del", **t4)
        self.wait_for(lambda: not es().is_df, msg="did not hand DF to the lower peer")
        self.assertIn("9.9.9.0", [str(m) for m in es().members])

        mac = "02:00:00:12:00:01"
        mr = self.mac_route(mac, "9.9.9.0", esi=ESI_LOCAL)
        self.route("add", **mr)
        self.addCleanup(self.route, "del", **mr)
        e = self.wait_for(lambda: self.l2fib(BD_A, mac), msg="synced MAC missing")
        self.assertEqual(e.sw_if_index, port, "MAC sync not on the local port")

        self.route("del", **t4)
        self.wait_for(lambda: es().is_df, msg="DF not regained")

    def test_12b_df_algorithms(self):
        """HRW (RFC 8584) and preference-based (RFC 9785) DF election; modulo
        when the members do not all advertise the same."""
        cli = self.vapi.cli
        port = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == port
        ][0]
        cli(f"set interface l2 bridge {name} {BD_A}")
        cli(f"set interface state {name} up")
        es = f"bgp l2vpn evpn es {ESI_LOCAL_CLI}"
        cli(f"{es} interface {name}")
        self.addCleanup(cli, f"{es} interface {name} del")

        def df():
            return [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][0]

        def expect(is_df, used, msg):
            self.wait_for(
                lambda: (df().is_df, df().df_algorithm_used) == (is_df, used),
                10,
                msg=f"{msg}: want DF {is_df}, algorithm {used}",
            )

        def peer(addr, *comms):
            r = dict(
                type=4,
                vtep=addr,
                esi=ESI_LOCAL,
                rd=f"{addr}:0",
                df=[list(c) for c in comms],
            )
            self.route("add", **r)
            return r

        def ours(alg, pref=None):
            cli(
                f"{es} df-algorithm {alg}"
                + (f" df-preference {pref}" if pref is not None else "")
            )

        expect(True, 0, "alone")
        us = str(
            [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][
                0
            ].members[0]
        )
        low, high = "0.9.9.9", "223.9.9.9"
        self.assertEqual(VNI_A % 2, 0)

        # Highest preference
        ours("highest-preference", 40000)
        self.wait_for(
            lambda: [
                r
                for r in self.rx_routes(type=4, esi=ESI_LOCAL)
                if r["df"] == [2, 0, 40000]
            ],
            msg="no DF Election community in our Type 4",
        )
        expect(True, 2, "alone, preference")
        r = peer(low)
        self.addCleanup(self.route, "del", **r)
        expect(False, 0, "the peer has no community: modulo")
        self.assertIn("(the members do not agree)", cli("show bgp l2vpn evpn es"))
        peer(low, (2, 0, 30000))
        expect(True, 2, "we have the higher preference")
        peer(low, (2, 0, 50000))
        expect(False, 2, "the peer has the higher one")
        peer(low, (2, 0, 40000))
        expect(False, 2, "equal: the lower address")
        peer(low, (2, 0, 30000), (2, 0, 30000))
        expect(False, 0, "the community twice is none")
        peer(low, (2, 0x4000, 30000))
        expect(False, 0, "the peer wants AC-DF")
        peer(low, (3, 0, 50000))
        expect(False, 0, "lowest and highest do not mix")
        ours("lowest-preference", 40000)
        expect(True, 3, "lowest preference")
        self.route("del", **r)

        # Don't Preempt comes before the address
        r = peer(high, (3, 0, 40000))
        self.addCleanup(self.route, "del", **r)
        expect(True, 3, "equal: our address is lower")
        peer(high, (3, 0x8000, 40000))
        expect(False, 3, "the peer has Don't Preempt")
        self.route("del", **r)

        # HRW
        def weight(addr):
            d = (
                zlib.crc32(struct.pack("!I", VNI_A) + bytes.fromhex(ESI_LOCAL))
                & 0x7FFFFFFF
            )
            x = 1103515245 * int(ipaddress.IPv4Address(addr)) + 12345
            return (1103515245 * ((x ^ d) & 0xFFFFFFFF) + 12345) % 2**31

        ours("hrw")
        expect(True, 1, "alone, HRW")
        seen = []
        # Four addresses that lose to ours, four that win
        cand = [f"{i}.9.{i}.7" for i in range(11, 220)]
        for addr in [a for a in cand if weight(us) > weight(a)][:4] + [
            a for a in cand if weight(us) < weight(a)
        ][:4]:
            want = weight(us) > weight(addr)
            seen.append(want)
            r = peer(addr, (1, 0, 0))
            self.addCleanup(self.route, "del", **r)
            self.wait_for(
                lambda: len(
                    [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][
                        0
                    ].members
                )
                == 2,
                msg="peer not a member",
            )
            expect(want, 1, f"HRW against {addr}")
            self.route("del", **r)
            self.wait_for(
                lambda: len(
                    [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][
                        0
                    ].members
                )
                == 1,
                msg="peer still a member",
            )
        self.assertEqual(seen, [True] * 4 + [False] * 4)
        ours("modulo")
        self.wait_for(
            lambda: [
                r for r in self.rx_routes(type=4, esi=ESI_LOCAL) if r["df"] is None
            ],
            msg="community not removed",
        )

    # ---- Type 5 ------------------------------------------------------------------------
    def test_13_type5_ecmp(self):
        """Two VTEPs advertise a prefix in the L3VNI: two FIB paths; one
        withdraws: one path; both: gone."""
        vni, bd, table = 9100, 910, 11
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        bvi = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == bvi
        ][0]
        self.vapi.cli(f"ip table add {table}")
        self.vapi.cli(f"set interface ip table {name} {table}")
        self.vapi.cli(f"set interface l2 bridge {name} {bd} bvi")
        self.vapi.cli(f"set interface ip address {name} 192.168.91.1/24")
        self.vapi.cli(f"set interface state {name} up")
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=vni, bd_id=bd, bvi_sw_if_index=bvi
        )
        self.addCleanup(
            self.vapi.bgp_evpn_l3vni_add_del,
            is_add=0,
            vni=vni,
            bd_id=bd,
            bvi_sw_if_index=bvi,
        )
        rs = [
            dict(
                type=5,
                vtep=v,
                vni=vni,
                prefix="172.20.0.0/16",
                rmac=f"02:00:00:aa:13:0{k}",
                rd=f"{v}:{vni}",
            )
            for k, v in enumerate(["9.13.0.1", "9.13.0.2"])
        ]
        for r in rs:
            self.route("add", **r)

        def fib():
            return self.vapi.cli(f"show ip fib table {table} 172.20.0.0/16")

        self.wait_for(
            lambda: "9.13.0.1" in fib() and "9.13.0.2" in fib(),
            msg="not ECMP over both VTEPs",
        )
        for k, r in enumerate(rs):
            self.assertIsNotNone(self.l2fib(bd, r["rmac"]), "router MAC missing")
        time.sleep(1.2)
        paths = self.lookup(route_type=5, vni=vni)
        self.assertEqual(len(paths), 2)
        for x in paths:
            self.assertGreaterEqual(x.installed_for, 1)
        out = self.show(f"prefix 172.20.0.0/16 vni {vni}")
        self.assertEqual(len(re.findall(r"ago, installed for \d+s", out)), 2, out)
        (x,) = self.vapi.bgp_evpn_fib_prefix_dump(vni=vni)
        self.assertGreaterEqual(x.installed_for, 1)
        self.route("del", **rs[0])
        self.wait_for(
            lambda: "9.13.0.1" not in fib() and "9.13.0.2" in fib(),
            msg="withdrawn path not removed",
        )
        self.route("del", **rs[1])
        self.wait_for(lambda: "9.13.0.2" not in fib(), msg="prefix not removed")

    def test_13e_type5_gateway(self):
        """RFC 9136 4.1: a Type 5 route with a gateway IP and no router MAC or
        label is routed to the gateway in the VRF, IPv4 and IPv6; one path for
        two PEs with the same gateway. With a router MAC it is via the VTEP."""
        vni, bd, table = 9170, 917, 17
        cli = self.vapi.cli
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        bvi = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == bvi
        ][0]
        for c in (
            f"ip table add {table}",
            f"ip6 table add {table}",
            f"set interface ip table {name} {table}",
            f"set interface ip6 table {name} {table}",
            f"set interface l2 bridge {name} {bd} bvi",
            f"set interface ip address {name} 192.168.94.1/24",
            f"set interface ip address {name} 2001:db8:94::1/64",
            f"set interface state {name} up",
            f"set ip neighbor {name} 192.168.94.50 02:00:00:00:94:50",
            f"set ip neighbor {name} 2001:db8:94::50 02:00:00:00:94:60",
        ):
            cli(c)
        # Before the L3VNI is configured: resolved when it is
        fams = (
            ("ip", "172.21.0.0/16", "192.168.94.50", "020000009450"),
            ("ip6", "2001:db8:a14::/48", "2001:db8:94::50", "020000009460"),
        )
        rs = {
            f: [
                dict(
                    type=5,
                    vtep=v,
                    vni=vni,
                    prefix=p,
                    gw=gw,
                    raw_label=0,
                    rd=f"{v}:{vni}",
                )
                for v in ("9.14.0.1", "9.14.0.2")
            ]
            for f, p, gw, _ in fams
        }
        for f in rs:
            for r in rs[f]:
                self.route("add", **r)
                self.addCleanup(self.route, "del", **r)
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=vni, bd_id=bd, bvi_sw_if_index=bvi
        )
        self.addCleanup(
            self.vapi.bgp_evpn_l3vni_add_del,
            is_add=0,
            vni=vni,
            bd_id=bd,
            bvi_sw_if_index=bvi,
        )
        for f, pfx, gw, mac in fams:

            def fib():
                return cli(f"show {f} fib table {table} {pfx}")

            self.wait_for(lambda: f"via {gw}" in fib(), msg=f"{pfx}: no path")
            self.assertEqual(fib().count("path:["), 1, fib())
            self.assertNotIn("9.14.0.", fib())
            # The host behind the gateway address gets the packets
            dst = pfx.split("/")[0]
            out = cli(f"show {f} fib table {table} {gw}/{128 if f == 'ip6' else 32}")
            self.assertIn(mac, out.replace(":", ""), dst)
            self.assertIn(f"gateway {gw}", cli("show bgp l2vpn evpn rib"))
            self.assertRegex(
                cli("show bgp l2vpn evpn dataplane"),
                rf"{pfx} fib \d+ via gateway {gw} installed",
            )
            self.route("del", **rs[f][0])
            time.sleep(1)
            self.assertIn(f"via {gw}", fib(), "the other PE still has it")
            # The same route, now with a router MAC
            self.route(
                "add",
                **dict(
                    rs[f][1],
                    gw="::" if f == "ip6" else "0.0.0.0",
                    raw_label=vni,
                    rmac="02:00:00:aa:14:01",
                ),
            )
            self.wait_for(
                lambda: "9.14.0.2" in fib() and f"via {gw}" not in fib(),
                msg=f"{pfx}: not via the VTEP",
            )
            self.route("add", **rs[f][1])
            self.wait_for(
                lambda: "9.14.0.2" not in fib() and f"via {gw}" in fib(),
                msg=f"{pfx}: not back to the gateway",
            )
            self.route("del", **rs[f][1])
            self.wait_for(lambda: f"via {gw}" not in fib(), msg="not removed")

    def test_13b_type5_ipv6(self):
        """RFC 9136: an IPv6 Type 5 prefix is programmed in the BVI's IPv6
        VRF, via the IPv4 VTEPs (ECMP), with the router MAC on the tunnel.
        A withdraw takes one path away, then the prefix."""
        vni, bd, table = 9130, 913, 13
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        bvi = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == bvi
        ][0]
        self.vapi.cli(f"ip table add {table}")
        self.vapi.cli(f"ip6 table add {table}")
        self.vapi.cli(f"set interface ip table {name} {table}")
        self.vapi.cli(f"set interface ip6 table {name} {table}")
        self.vapi.cli(f"set interface l2 bridge {name} {bd} bvi")
        self.vapi.cli(f"set interface ip address {name} 192.168.93.1/24")
        self.vapi.cli(f"set interface ip address {name} 2001:db8:93::1/64")
        self.vapi.cli(f"set interface state {name} up")
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=vni, bd_id=bd, bvi_sw_if_index=bvi
        )
        self.addCleanup(
            self.vapi.bgp_evpn_l3vni_add_del,
            is_add=0,
            vni=vni,
            bd_id=bd,
            bvi_sw_if_index=bvi,
        )
        pfx = "2001:db8:a13::/48"
        rs = [
            dict(
                type=5,
                vtep=v,
                vni=vni,
                prefix=pfx,
                rmac=f"02:00:00:aa:13:b{k}",
                rd=f"{v}:{vni}",
            )
            for k, v in enumerate(["9.13.2.1", "9.13.2.2"])
        ]
        for r in rs:
            self.route("add", **r)
        # gone even if the test fails: later tests count the routes
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])

        def fib():
            return self.vapi.cli(f"show ip6 fib table {table} {pfx}")

        self.wait_for(
            lambda: "9.13.2.1" in fib() and "9.13.2.2" in fib(),
            msg=lambda: "IPv6 prefix not ECMP over both VTEPs:\n"
            + fib()
            + self.show(f"prefix {pfx} vni {vni}"),
        )
        for r in rs:
            self.assertIsNotNone(self.l2fib(bd, r["rmac"]), "router MAC missing")
        out = self.show(f"prefix {pfx} vni {vni}")
        self.assertEqual(len(re.findall(r"installed for \d+s", out)), 2, out)
        self.assertIn(f"{pfx} fib", self.vapi.cli("show bgp l2vpn evpn dataplane"))
        (x,) = self.vapi.bgp_evpn_fib_prefix_dump(vni=vni)
        self.assertEqual(str(x.prefix), pfx)
        self.assertEqual(x.table_id, table)
        self.assertEqual(
            sorted(str(n.vtep) for n in x.next_hops), ["9.13.2.1", "9.13.2.2"]
        )
        # The IPv4 VRF is not touched
        self.assertNotIn("9.13.2.1", self.vapi.cli(f"show ip fib table {table}"))

        self.route("del", **rs[0])
        self.wait_for(
            lambda: "9.13.2.1" not in fib() and "9.13.2.2" in fib(),
            msg="withdrawn IPv6 path not removed",
        )
        self.route("del", **rs[1])
        self.wait_for(lambda: "9.13.2.2" not in fib(), msg="IPv6 prefix not removed")
        self.assertEqual(self.vapi.bgp_evpn_fib_prefix_dump(vni=vni), [])

        # Our own: 16-octet prefix and gateway in the NLRI, host bits cleared
        def told(p):
            return self.rx_routes(type=5, prefix=p)

        own, gw = "2001:db8:b13::/48", "2001:db8:93::7"
        self.vapi.cli(f"bgp evpn announce prefix 2001:db8:b13::5/48 l3vni {vni}")
        self.wait_for(lambda: told(own), msg="IPv6 Type 5 route not sent")
        (r,) = told(own)
        self.assertEqual((r["gw"], r["label"]), ("::", vni))
        self.assertTrue(r["rmac"])
        self.assertIn(own, self.vapi.cli(f"show bgp routes vni {vni}"))
        # Announced again with a gateway: replaced
        self.vapi.bgp_evpn_prefix_add_del(is_add=1, prefix=own, l3vni=vni, gw=gw)
        self.wait_for(
            lambda: [x["gw"] for x in told(own)] == [gw], msg="gateway not sent"
        )
        self.vapi.cli(f"bgp evpn announce prefix ::/0 l3vni {vni}")
        self.wait_for(lambda: told("::/0"), msg="IPv6 default route not sent")
        for bad in (
            f"{own} l3vni {vni} gw 10.0.0.1",
            f"10.1.0.0/16 l3vni {vni} gw {gw}",
            f"2001:db8::/129 l3vni {vni}",
        ):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(f"bgp evpn announce prefix {bad}")
        self.vapi.cli(f"bgp evpn withdraw prefix ::/0 l3vni {vni}")
        self.vapi.bgp_evpn_prefix_add_del(is_add=0, prefix=own, l3vni=vni)
        self.wait_for(
            lambda: not told(own) and not told("::/0"),
            msg="IPv6 Type 5 route not withdrawn",
        )

    def test_13c_type2_host_routes(self):
        """RFC 9135 symmetric IRB: a Type 2 MAC/IP route with the L3VNI as
        label 2, a router MAC and the L3VNI's route target is a /32 or /128
        host route in the L3VNI's VRF via the VTEP. Without the L3VNI's route
        target it is not; a withdraw removes it."""
        l3, bd, table = 9140, 914, 14
        vtep, rmac = "9.13.3.1", "02:00:00:aa:13:c1"
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        bvi = self.vapi.create_loopback().sw_if_index
        name = [
            i.interface_name
            for i in self.vapi.sw_interface_dump()
            if i.sw_if_index == bvi
        ][0]
        self.vapi.cli(f"ip table add {table}")
        self.vapi.cli(f"ip6 table add {table}")
        self.vapi.cli(f"set interface ip table {name} {table}")
        self.vapi.cli(f"set interface ip6 table {name} {table}")
        self.vapi.cli(f"set interface l2 bridge {name} {bd} bvi")
        self.vapi.cli(f"set interface ip address {name} 192.168.94.1/24")
        self.vapi.cli(f"set interface state {name} up")
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=l3, bd_id=bd, bvi_sw_if_index=bvi
        )
        self.addCleanup(
            self.vapi.bgp_evpn_l3vni_add_del,
            is_add=0,
            vni=l3,
            bd_id=bd,
            bvi_sw_if_index=bvi,
        )
        rts = [f"{self.VPP_AS}:{VNI_A}", f"{self.VPP_AS}:{l3}"]
        h4 = self.mac_route(
            "02:00:00:13:c0:01",
            vtep,
            ip="10.14.0.5",
            l3vni=l3,
            rmac=rmac,
            rts=rts,
            rd=f"{vtep}:1",
        )
        h6 = self.mac_route(
            "02:00:00:13:c0:01",
            vtep,
            ip="2001:db8:14::5",
            l3vni=l3,
            rmac=rmac,
            rts=rts,
            rd=f"{vtep}:1",
        )
        other = self.mac_route(
            "02:00:00:13:c0:02",
            vtep,
            ip="10.14.0.6",
            l3vni=l3,
            rmac=rmac,
            rts=rts[:1],
            rd=f"{vtep}:1",
        )
        rs = (h4, h6, other)
        for r in rs:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])

        def fib4():
            return self.vapi.cli(f"show ip fib table {table} 10.14.0.5/32")

        def fib6():
            return self.vapi.cli(f"show ip6 fib table {table} 2001:db8:14::5/128")

        self.wait_for(
            lambda: vtep in fib4() and vtep in fib6(),
            msg=lambda: "host routes not installed:\n"
            + fib4()
            + fib6()
            + self.vapi.cli("show bgp l2vpn evpn dataplane"),
        )
        self.assertIsNotNone(self.l2fib(bd, rmac), "router MAC not on the tunnel")
        # the MAC is still a layer 2 route of its own VNI
        self.wait_for(
            lambda: self.l2fib(BD_A, "02:00:00:13:c0:01"),
            msg="MAC not programmed in its bridge domain",
        )
        self.assertNotIn(
            vtep,
            self.vapi.cli(f"show ip fib table {table} 10.14.0.6/32"),
            "host route without the L3VNI's route target",
        )
        got = {str(x.prefix) for x in self.vapi.bgp_evpn_fib_prefix_dump(vni=l3)}
        self.assertEqual(got, {"10.14.0.5/32", "2001:db8:14::5/128"})

        self.route("del", **h4)
        self.wait_for(
            lambda: vtep not in fib4() and vtep in fib6(),
            msg="IPv4 host route not removed alone",
        )
        self.route("del", **h6)
        self.wait_for(lambda: vtep not in fib6(), msg="IPv6 host route not removed")

    def test_13a_path_times(self):
        """Age and time installed of a MAC: kept when the route is sent again,
        restarted by a change and by a move."""
        mac, a, b = "02:00:00:13:aa:01", "9.13.1.1", "9.13.1.2"
        mark = "02:00:00:13:aa:02"

        def add(**kw):
            r = self.mac_route(mac, kw.pop("vtep", a), rd="9.13.1.1:1", **kw)
            self.route("add", **r)
            self.addCleanup(self.route, "del", **r)

        def times():
            (x,) = self.lookup(mac=mac)
            m = [d for d in self.vapi.bgp_evpn_mac_dump(vni=VNI_A) if str(d.mac) == mac]
            self.assertEqual(x.installed_for, m[0].installed_for)
            return x.age, x.installed_for

        add()
        self.wait_for(lambda: self.mac_vtep(BD_A, mac) == a, msg="not installed")
        time.sleep(2.2)
        add()
        # handled after it, so it is too
        r = self.mac_route(mark, a)
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(lambda: self.l2fib(BD_A, mark), msg="marker")
        age, inst = times()
        self.assertGreaterEqual(min(age, inst), 2, "the same route again")
        self.assertRegex(self.rib(), rf"mac {mac} .* age (\d+m)?\d+s\n")
        add(seq=3)
        self.wait_for(lambda: times()[0] < 2, msg="the change was not seen")
        self.assertGreaterEqual(times()[1], 2, "the same tunnel")
        add(seq=4, vtep=b)
        self.wait_for(lambda: self.mac_vtep(BD_A, mac) == b, msg="not moved")
        self.assertLess(times()[1], 2, "moved to another tunnel")

    # ---- accounting -------------------------------------------------------------------
    def test_14_peer_counters(self):
        """received / withdrawn / accepted / imported / filtered counters."""
        p0 = self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]
        (v0,) = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == VNI_A]
        good = self.mac_route("02:00:00:14:00:01", "9.14.0.1")
        bad = self.mac_route("02:00:00:14:00:02", "9.14.0.1", rts=["65123:1"])
        self.route("add", **good)
        self.route("add", **bad)
        self.wait_for(
            lambda: self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0].evpn_accepted
            == p0.evpn_accepted + 2,
            msg="not accepted",
        )
        p = self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]
        self.assertEqual(p.evpn_received, p0.evpn_received + 2)
        self.assertEqual(p.evpn_filtered, p0.evpn_filtered + 1)
        self.assertEqual(p.evpn_imported, p0.evpn_imported + 1)
        # Imported and exported: by VNI and by peer, CLI, API and the wire
        (v,) = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == VNI_A]
        self.assertEqual((v.routes, v.imported), (v0.routes + 2, v0.imported + 1))
        mac = "02:00:00:14:00:03"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI_A, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI_A)
        self.wait_for(lambda: self.rx_routes(type=2, mac=mac), msg="not sent")
        have = self.rx_routes(afi="evpn")
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=self.SPK_IP)
        self.assertEqual(x.evpn_advertised, len(have))
        (v,) = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == VNI_A]
        self.assertEqual(
            v.exported, len([r for r in have if r["rd"].endswith(f":{VNI_A}")])
        )
        self.assertIn(
            f" {p.evpn_imported}/{len(have)} ", self.vapi.cli("show bgp peers")
        )
        self.assertIn(
            f"imported {p.evpn_imported}, filtered {p.evpn_filtered}, "
            f"advertised {len(have)},",
            self.vapi.cli(f"show bgp peer {self.SPK_IP}"),
        )
        self.route("del", **good)
        self.route("del", **bad)
        self.wait_for(
            lambda: self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0].evpn_withdrawn
            >= p0.evpn_withdrawn + 2,
            msg="withdraws not counted",
        )

    # ---- route lookup ------------------------------------------------------------
    def show(self, args):
        return self.vapi.cli(f"show bgp l2vpn evpn paths {args}".strip())

    def lookup(self, mac="00:00:00:00:00:00", ip="", **kw):
        ip = ipaddress.ip_address(ip).packed if ip else b""
        return self.vapi.bgp_evpn_route_dump(
            **{
                "mac": mac,
                "ip_len": 8 * len(ip),
                "ip": ip.ljust(16, b"\0"),
                "peer": "0.0.0.0",
                **kw,
            }
        )

    def test_15_show_mac_route(self):
        """The paths of one MAC: MAC only, MAC/IP (IPv4 and IPv6), two VNIs,
        best and not, why a path is not imported, ours, what VPP uses; by CLI
        and API, with each filter."""
        mac, other = "02:00:00:15:00:01", "02:00:00:15:00:02"
        a, b = "9.15.0.1", "9.15.0.2"
        esi = "00151515151515151515"
        rs = [
            self.mac_route(mac, a, rd=f"{a}:1", seq=1),
            self.mac_route(mac, b, rd=f"{b}:1", seq=7, ip="10.15.0.1"),
            self.mac_route(mac, b, rd=f"{b}:1", seq=7, ip="2001:db8::15"),
            self.mac_route(mac, a, vni=VNI_B, rd=f"{a}:2", sticky=True, esi=esi),
            self.mac_route(mac, a, rd=f"{a}:3", rts=["65123:1"]),
            self.mac_route(mac, a, vni=7777, rd=f"{a}:4"),
            self.mac_route(other, a, rd=f"{a}:1", ip="10.15.0.2"),
        ]
        for r in rs:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])
        self.wait_for(
            lambda: self.mac_vtep(BD_A, mac) == b
            and self.mac_vtep(BD_A, other) == a
            and self.l2fib(BD_B, mac),
            msg="not installed",
        )

        out = self.show(f"mac {mac}")
        self.logger.info(out)
        self.assertIn("3 route(s), 6 path(s)", out)
        self.assertNotIn(other, out)
        self.assertIn(
            f"MAC {mac}, VNI {VNI_A}, bridge domain {BD_A}: " "4 path(s)", out
        )
        self.assertRegex(
            out, rf"Forwarding: vxlan_tunnel\d+ to VTEP {b}, " r"installed for \d+s\n"
        )
        self.assertIn("not imported: no route target is in the VNI's", out)
        self.assertIn("not imported: the VNI has no bridge domain here", out)
        self.assertIn("ESI 00:15:15:15:15:15:15:15:15:15", out)
        self.assertIn("sequence 0 sticky", out)
        self.assertIn("IP 2001:db8::15", out)
        self.assertIn("Route targets: 65123:1; received", out)

        out = self.show(f"mac {mac} vni {VNI_A}")
        self.assertIn("1 route(s), 4 path(s)", out)
        self.assertEqual(out.count(": best"), 1)
        self.assertEqual(out.count(": not best: "), 2)
        self.assertLess(out.index(": best"), out.index("not best"))
        self.assertLess(out.rindex("not best"), out.index("not imported"))
        for args, n in (
            (f"mac {mac} ip 10.15.0.1", 1),
            (f"mac {mac} ip 2001:db8::15 vni {VNI_A}", 1),
            ("ip 10.15.0.2", 1),
            (f"mac {other}", 1),
            (f"mac {mac} ip 10.15.0.2", 0),
            (f"mac {mac} peer {self.SPK_IP}", 6),
            (f"mac {mac} peer 10.32.32.99", 0),
            ("mac 02:00:00:15:00:99", 0),
        ):
            self.assertIn(f" {n} path(s)", self.show(args).splitlines()[-1], args)
        # Mistakes are explained, not answered with the "show bgp" summary
        for bad, text in (
            ("", "what to search for is required"),
            ("prefix 10.0.0.0/33", "unknown input"),
            ("type 6", "unknown input"),
            ("rd *:5", "unknown input"),
            (f"mac {mac} multicast", "either mac or multicast"),
            ("mac x vni 5000", "unknown input"),
        ):
            out = self.show(bad)
            self.assertIn(text, out)
            self.assertNotIn("BGP Status", out)

        d = self.lookup(mac=mac, vni=VNI_A)
        self.assertEqual(len(d), 4)
        self.assertEqual([x.best for x in d], [1, 0, 0, 0])
        tun = self.find_tunnel(VNI_A, b)
        for x in d:
            self.assertEqual(
                (
                    str(x.mac),
                    x.vni,
                    x.bd_id,
                    x.own,
                    x.route_type,
                    str(x.peer),
                    x.sw_if_index,
                    str(x.forwarding_vtep),
                ),
                (mac, VNI_A, BD_A, 0, 2, self.SPK_IP, tun, b),
            )
            self.assertLess(x.age, 60)
        # Either of b's two: they tie, and lead to the same VTEP
        self.assertEqual((str(d[0].vtep), d[0].mobility_seq), (b, 7))
        self.assertEqual(
            [
                (r.global_admin, r.local_admin)
                for x in d
                if not x.imported
                for r in x.rts
            ],
            [(65123, 1)],
        )
        (x,) = self.lookup(mac=mac, ip="2001:db8::15")
        self.assertEqual(
            (x.ip_len, ipaddress.ip_address(x.ip)),
            (128, ipaddress.ip_address("2001:db8::15")),
        )
        (x,) = self.lookup(mac=mac, vni=7777)
        self.assertEqual(
            (x.imported, x.bd_id, x.sw_if_index), (0, 0xFFFFFFFF, 0xFFFFFFFF)
        )
        self.assertEqual(len(self.lookup(ip="10.15.0.2")), 1)

        # Ours next to the peer's
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, ip="10.15.0.9", vni=VNI_A, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI_A)
        out = self.show(f"mac {mac} ip 10.15.0.9")
        self.assertIn("Ours, configured", out)
        self.assertIn(f"RD {self.VPP_VTEP}:{VNI_A}", out)
        self.assertIn("1 route(s), 1 path(s)", out)
        (x,) = [x for x in self.lookup(mac=mac, vni=VNI_A) if x.own]
        self.assertEqual((str(x.vtep), x.learned, x.n_rts), (self.VPP_VTEP, 0, 1))
        self.assertEqual(
            (x.rts[0].global_admin, x.rts[0].local_admin), (self.VPP_AS, VNI_A)
        )
        self.assertIn(" 6 path(s)", self.show(f"mac {mac} peer {self.SPK_IP}"))

    def test_16_show_multicast_route(self):
        """The paths of multicast (Type 3) routes: all, by originator, VNI
        and peer; the flood tunnel; ours; not mixed with MAC/IP routes."""
        a, b = "9.16.0.1", "9.16.0.2"
        rs = [
            dict(type=3, vtep=a, vni=VNI_A, rd=f"{a}:1"),
            dict(type=3, vtep=a, vni=VNI_B, rd=f"{a}:2"),
            dict(type=3, vtep=b, vni=VNI_A, rd=f"{b}:1", rts=["65123:1"]),
            self.mac_route("02:00:00:16:00:01", a, ip=a),
        ]
        for r in rs:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])
        self.wait_for(
            lambda: self.find_tunnel(VNI_A, a) is not None
            and self.find_tunnel(VNI_B, a) is not None
            and len(self.lookup(route_type=3, ip=b)) == 1
            and self.l2fib(BD_A, "02:00:00:16:00:01"),
            msg="tunnels not made",
        )

        out = self.show(f"multicast {a}")
        self.assertIn("2 route(s), 2 path(s)", out)
        self.assertIn(
            f"Multicast, originator {a}, VNI {VNI_A}, bridge domain "
            f"{BD_A}: 1 path(s)",
            out,
        )
        self.assertEqual(len(re.findall(r"floods to vxlan_tunnel\d+", out)), 2)
        self.assertEqual(len(re.findall(r"ago, installed for \d+s", out)), 2)
        self.assertIn(
            " 1 path(s)", self.show(f"multicast {a} vni {VNI_B}").splitlines()[-1]
        )
        out = self.show(f"multicast {b}")
        self.assertIn("not imported: no route target", out)
        self.assertNotIn("floods to", out)
        # the MAC/IP route has that IP too, and only it
        self.assertIn("MAC 02:00:00:16:00:01", self.show(f"ip {a}"))
        self.assertIn(" 1 path(s)", self.show(f"ip {a}").splitlines()[-1])

        (x,) = self.lookup(route_type=3, ip=a, vni=VNI_A)
        self.assertEqual(
            (x.route_type, str(x.vtep), x.imported, x.bd_id, x.sw_if_index),
            (3, a, 1, BD_A, self.find_tunnel(VNI_A, a)),
        )
        self.assertEqual(len(self.lookup(ip=a)), 3, "both types")

        for _ in range(2):  # again: the same route, not another one
            self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")
        out = self.show(f"multicast {self.VPP_VTEP} vni {VNI_A}")
        self.assertIn("Ours, configured", out)
        (x,) = self.lookup(route_type=3, ip=self.VPP_VTEP, vni=VNI_A)
        self.assertTrue(x.own)
        self.assertIn(self.VPP_VTEP, self.show("multicast"))
        self.assertNotIn("Ours", self.show(f"multicast peer {self.SPK_IP}"))

    def test_17_show_learned_mac(self):
        """A MAC learned on a local port: ours, and forwarded to the port."""
        mac = "02:00:00:17:00:01"
        name = self.vapi.cli("create loopback interface").strip()
        self.addCleanup(self.vapi.cli, f"loopback delete-interface intfc {name}")
        self.vapi.cli(f"set interface l2 bridge {name} {BD_A}")
        self.vapi.cli(f"l2fib add {mac} {BD_A} {name}")
        out = self.wait_for(
            lambda: "Ours, learned" in self.show(f"mac {mac}")
            and self.show(f"mac {mac}"),
            msg="not learned",
        )
        self.assertIn(f"Forwarding: {name} (local)", out)
        (x,) = self.lookup(mac=mac)
        self.assertTrue(x.own and x.learned)
        self.vapi.cli(f"l2fib del {mac} {BD_A}")

    def test_18_search(self):
        """Every route type by VNI, RD, route target, prefix and type: paths,
        the RIB and the API find the same."""
        v, esi = "9.18.0.1", "00181818181818181818"
        rs = [
            self.mac_route(
                "02:00:00:18:00:01",
                v,
                rd="65018:1",
                ip="10.18.1.1",
                rts=["65018:1", "65018:9"],
            ),
            self.mac_route(
                "02:00:00:18:00:02",
                v,
                vni=VNI_B,
                rd=f"{v}:1",
                ip="2001:db8:18::1",
                rts=["65019:1"],
            ),
            dict(type=3, vtep=v, vni=VNI_A, rd=f"{v}:1", rts=["65018:1"]),
            dict(
                type=5,
                vtep=v,
                vni=6018,
                prefix="10.18.0.0/16",
                rd=f"{v}:5",
                rmac="02:00:00:18:aa:01",
                rts=["65018:5"],
            ),
            dict(
                type=5,
                vtep=v,
                vni=6018,
                prefix="10.18.128.0/17",
                rd=f"{v}:5",
                rmac="02:00:00:18:aa:01",
                rts=["65018:5"],
            ),
            dict(type=4, vtep=v, esi=esi, rd=f"{v}:0"),
            dict(
                type=1, vtep=v, esi=esi, etag=0, vni=VNI_A, rd=f"{v}:6", rts=["65018:1"]
            ),
        ]
        for r in rs:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])
        peer = f"peer {self.SPK_IP}"
        self.wait_for(
            lambda: f" {len(rs)} path(s)"
            in self.show(f"rd {v}:0 {peer}") + self.show(peer),
            msg="not all received",
        )

        as_rd = bytes([0, 0]) + (65018).to_bytes(2, "big") + bytes([0, 0, 0, 1])
        ip_rd = bytes([0, 1]) + ipaddress.ip_address(v).packed + bytes([0, 5])
        rt = lambda a, n, **kw: dict(  # noqa: E731
            use_rt=True,
            rt=dict(type=0, any_as=False, global_admin=a, local_admin=n) | kw,
        )
        for args, n, types, api in (
            ("route-target 65018:1", 3, {1, 2, 3}, rt(65018, 1)),
            ("rt 65018:9", 1, {2}, rt(65018, 9)),
            ("rt *:1", 4, {1, 2, 3}, rt(0, 1, any_as=True)),
            ("rt 65018:77", 0, set(), rt(65018, 77)),
            ("rd 65018:1", 1, {2}, dict(use_rd=True, rd=as_rd)),
            (f"rd {v}:5", 2, {5}, dict(use_rd=True, rd=ip_rd)),
            (f"vni {VNI_B}", 1, {2}, dict(vni=VNI_B)),
            ("vni 6018", 2, {5}, dict(vni=6018)),
            ("type 5", 2, {5}, dict(route_type=5)),
            ("type 4", 1, {4}, dict(route_type=4)),
            ("type 1", 1, {1}, dict(route_type=1)),
            (
                "prefix 10.18.0.0/16",
                3,
                {2, 5},
                dict(use_prefix=True, prefix="10.18.0.0/16"),
            ),
            (
                "prefix 10.18.128.0/17",
                1,
                {5},
                dict(use_prefix=True, prefix="10.18.128.0/17"),
            ),
            (
                "prefix 10.18.0.0/16 type 5",
                2,
                {5},
                dict(use_prefix=True, prefix="10.18.0.0/16", route_type=5),
            ),
            (
                "prefix 2001:db8:18::/48",
                1,
                {2},
                dict(use_prefix=True, prefix="2001:db8:18::/48"),
            ),
            (
                "prefix 0.0.0.0/0 vni 6018 rt 65018:5",
                2,
                {5},
                dict(use_prefix=True, prefix="0.0.0.0/0", vni=6018, **rt(65018, 5)),
            ),
        ):
            out = self.show(f"{args} {peer}")
            self.assertIn(f" {n} path(s)", out.splitlines()[-1], f"{args}\n{out}")
            rib = self.vapi.cli(f"show bgp l2vpn evpn rib {args} {peer}")
            self.assertIn(f" {n} route(s)", rib.splitlines()[-1], f"{args}\n{rib}")
            d = self.lookup(**{**api, "peer": self.SPK_IP})
            self.assertEqual((len(d), {x.route_type for x in d}), (n, types), args)

        out = self.show(f"prefix 10.18.0.0/16 type 5 {peer}")
        self.logger.info(out)
        self.assertIn("IP prefix 10.18.0.0/16, VNI 6018", out)
        self.assertIn("router MAC 02:00:00:18:aa:01", out)
        self.assertIn("not imported: the VNI is not an L3VNI here", out)
        self.assertRegex(out, r"Route targets: 65018:5; received (\d+m)?\d+s ago")
        x = self.lookup(use_prefix=True, prefix="10.18.128.0/17")[0]
        self.assertEqual((x.prefix_len, str(x.router_mac)), (17, "02:00:00:18:aa:01"))
        self.assertIn("Ethernet segment 00:18:18", self.show("type 4"))
        self.assertIn("Ethernet A-D per EVI, ESI 00:18:18", self.show("type 1"))

        # Ours, by the route target and RD they are sent with
        self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")
        for args in (f"rt {self.VPP_AS}:{VNI_A}", f"rd {self.VPP_VTEP}:{VNI_A}"):
            out = self.show(args)
            self.assertIn("Ours", out, args)
            self.assertIn(f"Route targets: {self.VPP_AS}:{VNI_A}", out)
            self.assertNotIn("Ours", self.show(f"{args} {peer}"))

    def test_19_bridge_domain(self):
        """Routes and paths by bridge domain: of its VNI, whatever its number;
        without a mapping, of the VNI with the same number. CLI and API."""
        v, macs = "9.19.0.1", [f"02:00:00:19:00:0{i}" for i in range(1, 5)]
        vnis = [VNI_A, VNI_B, 7019, BD_A]  # the last: a VNI numbered as BD_A
        rs = [
            self.mac_route(
                m, v, vni=n, rd=f"{v}:{i}", rts=[f"65019:{n}", f"{self.VPP_AS}:{n}"]
            )
            for i, (m, n) in enumerate(zip(macs, vnis), 1)
        ]
        rs += [
            dict(type=3, vtep=v, vni=VNI_A, rd=f"{v}:1", rts=[f"65019:{VNI_A}"]),
            dict(type=4, vtep=v, esi="00191919191919191919", rd=f"{v}:0"),
        ]
        for r in rs:
            self.route("add", **r)
        self.addCleanup(lambda: [self.route("del", **r) for r in rs])
        peer = f"peer {self.SPK_IP}"
        self.wait_for(
            lambda: f" {len(rs)} path(s)" in self.show(peer), msg="not all received"
        )

        for args, n, want, api in (
            (f"bridge-domain {BD_A}", 2, macs[0], dict(bd_id=BD_A)),
            (f"bd {BD_B}", 1, macs[1], dict(bd_id=BD_B)),
            (f"bd {BD_A} type 3", 1, v, dict(bd_id=BD_A, route_type=3)),
            (f"bd {BD_A} vni {VNI_A}", 2, macs[0], dict(bd_id=BD_A, vni=VNI_A)),
            (f"bd {BD_A} vni {VNI_B}", 0, "", dict(bd_id=BD_A, vni=VNI_B)),
            ("bd 7019", 1, macs[2], dict(bd_id=7019)),
            (f"bd {VNI_A}", 0, "", dict(bd_id=VNI_A)),
            ("bd 0", 0, "", dict(bd_id=0)),
            ("bd 7020", 0, "", dict(bd_id=7020)),
        ):
            out = self.show(f"{args} {peer}")
            self.assertIn(f" {n} path(s)", out.splitlines()[-1], f"{args}\n{out}")
            self.assertIn(want, out, args)
            rib = self.vapi.cli(f"show bgp l2vpn evpn rib {args} {peer}")
            self.assertIn(f" {n} route(s)", rib.splitlines()[-1], f"{args}\n{rib}")
            self.assertIn(want, rib, args)
            d = self.lookup(use_bd=True, peer=self.SPK_IP, **api)
            self.assertEqual(len(d), n, args)
        self.assertIn(
            "Bridge domain 7019 has no VNI configured: showing VNI 7019",
            self.show("bd 7019"),
        )
        self.assertIn(
            f"(VNI {VNI_A} is bridge domain {BD_A})", self.show(f"bd {VNI_A}")
        )
        self.assertIn("Bridge domain 0 has no VNI configured", self.show("bd 0"))
        self.assertNotIn("no VNI", self.show(f"bd {BD_A}"))

        # The programmed state of a bridge domain: tunnels and MACs
        self.wait_for(
            lambda: self.mac_vtep(BD_A, macs[0]) == v
            and self.mac_vtep(BD_B, macs[1]) == v,
            msg="not programmed",
        )
        self.settled()
        t, m, _ = self.check_dataplane_api(VNI_A, VNI_B)
        self.assertLessEqual({(VNI_A, macs[0], v, 0), (VNI_B, macs[1], v, 0)}, m)
        self.assertEqual({x[0] for x in t if x[1] == v}, {VNI_A, VNI_B})

        # Ours, and what the peer has from us
        for m, n in ((macs[0], VNI_A), (macs[1], VNI_B)):
            self.vapi.bgp_evpn_mac_ip_add_del(
                is_add=1, mac=m, vni=n, next_hop=self.VPP_VTEP
            )
            self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=m, vni=n)

        def whose(source):
            return {
                (d.own, str(d.mac))
                for d in self.lookup(
                    use_bd=True, bd_id=BD_A, route_type=2, source=source
                )
                if str(d.mac) in macs
            }  # other tests' are there too

        self.assertEqual((whose(1), whose(2)), ({(False, macs[0])}, {(True, macs[0])}))
        self.assertEqual(whose(0), whose(1) | whose(2))
        for cmd in ("show bgp routes", f"show bgp routes advertised to {self.SPK_IP}"):
            for args, yes, no in (
                (f"bd {BD_A}", macs[0], macs[1]),
                (f"l2vpn-evpn bridge-domain {BD_B}", macs[1], macs[0]),
                (f"vni {VNI_A}", macs[0], macs[1]),
            ):
                out = self.vapi.cli(f"{cmd} {args}")
                self.logger.info(out)
                self.assertIn(yes, out)
                self.assertNotIn(no, out)
                self.assertNotIn("Unicast", out)
            self.assertIn("Total: 0 route(s)", self.vapi.cli(f"{cmd} bd 7020"))
            self.assertIn(
                "l2vpn-evpn only", self.vapi.cli(f"{cmd} ipv4-unicast bd {BD_A}")
            )
        self.assertIn(
            f"rib peer {self.SPK_IP} bridge-domain {BD_A}",
            self.vapi.cli(f"show bgp routes received from {self.SPK_IP} bd {BD_A}"),
        )

    def test_20_show_auto_rt(self):
        """show ... auto-rt: the route targets a VNI imports and sends, with
        automatic export on and off and with a route-map; as on the wire."""
        evpn, mac, my = "bgp l2vpn evpn", "02:00:00:20:00:01", self.VPP_AS
        cfg = self.vapi.bgp_get_config()

        def restore():
            self.vapi.cli(f"{evpn} vni {VNI_A} bd {BD_A} route-map none")
            self.vapi.cli(f"{evpn} route-map rt20 del")
            self.vapi.cli(f"{evpn} import-policy route-target")
            self.vapi.bgp_evpn_set_auto_rt(
                import_rt=cfg.auto_rt_import,
                any_as=cfg.auto_rt_any_as,
                export_rt=cfg.auto_rt_export,
                template_as=cfg.auto_rt_as,
            )
            self.vapi.bgp_evpn_mac_ip_add_del(is_add=0, mac=mac, vni=VNI_A)

        self.addCleanup(restore)
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI_A, next_hop=self.VPP_VTEP
        )

        def check(cmds, imp, exp):
            for c in cmds:
                self.vapi.cli(f"{evpn} {c}")
            out = self.vapi.cli(f"show {evpn} auto-rt")
            self.logger.info(out)
            row = next(x for x in out.splitlines() if x.split()[:1] == [str(VNI_A)])
            row = row.split()
            self.assertEqual(
                row[:2] + row[4:], [str(VNI_A), str(BD_A)] + imp + exp, cmds
            )
            (v,) = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == VNI_A]
            self.assertEqual(row[2:4], [str(v.imported), str(v.exported)])
            self.wait_for(
                lambda: [sorted(r["rts"]) for r in self.rx_routes(type=2, mac=mac)]
                == [sorted(exp)],
                msg=f"{cmds}: the peer does not have {exp}",
            )
            return out

        mine, tmpl = f"{my}:{VNI_A}", f"65500:{VNI_A}"
        # Off, no route-map: the default is still sent (it used to show "-")
        out = check(["auto-rt disable export", "auto-rt enable import"], [mine], [mine])
        self.assertIn(
            f"Export: not added to a route-map's; without one, {my}:<VNI>", out
        )
        check(["auto-rt enable import any-as"], [f"*:{VNI_A}"], [mine])
        out = check(["auto-rt enable export as 65500"], [f"*:{VNI_A}"], [tmpl])
        self.assertIn("Export: enabled", out)
        # With a route-map: its targets, and the automatic one only if on
        rm = [
            "route-map rt20 route-target 65020:1 import",
            "route-map rt20 route-target 65020:2 export",
            # longer than the column: it used to be cut
            "route-map rt20 route-target 4200000020:65020 import",
            f"vni {VNI_A} bd {BD_A} route-map rt20",
        ]
        imp = ["65020:1", "4200000020:65020"]
        check(rm, [f"*:{VNI_A}"] + imp, ["65020:2", tmpl])
        check(["auto-rt disable export"], [f"*:{VNI_A}"] + imp, ["65020:2"])
        check(["auto-rt disable import"], imp, ["65020:2"])
        out = check(["import-policy any"], ["any"], ["65020:2"])
        self.assertIn("import-policy is any", out)
        check(
            ["import-policy route-target", f"vni {VNI_A} bd {BD_A} route-map none"],
            ["-"],
            [mine],
        )


class TestBGPProtocolAS4(SpeakerTopology, VppTestCase):
    """EVPN route targets of a 4-byte AS, iBGP"""

    NS = "bgp_as4_ns"
    VPP_IP, SPK_IP = "10.33.34.1", "10.33.34.2"
    VPP_VTEP = "9.9.9.34"
    VPP_AS = SPK_AS = 4200000001
    LOW = VPP_AS & 0xFFFF  # what FRR 10 derives from it too
    VNI_BIG, BD_BIG = 70000, 300

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.speaker_setup(vni_bds=[(VNI_A, BD_A), (cls.VNI_BIG, cls.BD_BIG)])
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def test_auto_rt(self):
        """Sent with the low 16 bits of the AS, and imported by a peer of the
        same AS without any-as; so is the AS itself in a 4-byte route target,
        and no other AS."""
        for bd in (BD_A, self.BD_BIG):
            self.vapi.cli(f"bgp l2vpn evpn announce bd {bd}")
        want = [[f"{self.LOW}:{v}"] for v in (VNI_A, self.VNI_BIG)]
        self.wait_for(
            lambda: sorted(r["rts"] for r in self.rx_routes(type=3)) == sorted(want),
            msg=f"route targets sent are not {want}",
        )
        vtep = "9.34.0.1"
        macs = {}
        for i, (vni, rt, ok) in enumerate(
            (
                (VNI_A, f"{self.LOW}:{VNI_A}", True),
                (self.VNI_BIG, f"{self.LOW}:{self.VNI_BIG}", True),
                (VNI_A, f"{self.VPP_AS}:{VNI_A}", True),
                (VNI_A, f"{self.LOW + 1}:{VNI_A}", False),
                (VNI_A, f"{self.VPP_AS + 1}:{VNI_A}", False),
                (VNI_A, f"{self.LOW}:{VNI_A + 1}", False),
            ),
            1,
        ):
            mac = f"02:00:00:34:00:{i:02x}"
            macs[mac] = (BD_A if vni == VNI_A else self.BD_BIG, rt, ok)
            self.route("add", type=2, mac=mac, vtep=vtep, vni=vni, rts=[rt])

        def peer():
            return self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]

        self.wait_for(lambda: peer().evpn_accepted == len(macs), msg="not received")
        self.assertEqual((peer().evpn_imported, peer().evpn_filtered), (3, 3))
        self.settled()
        for mac, (bd, rt, ok) in macs.items():
            self.assertEqual(self.mac_vtep(bd, mac), vtep if ok else None, rt)
        out = self.vapi.cli("show bgp l2vpn evpn auto-rt")
        self.logger.info(out)
        self.assertIn(f"{self.LOW} is the low 16 bits of AS {self.VPP_AS}", out)
        for vni, bd, n in ((VNI_A, BD_A, 2), (self.VNI_BIG, self.BD_BIG, 1)):
            row = [str(vni), str(bd), str(n), "1"] + [f"{self.LOW}:{vni}"] * 2
            self.assertIn(row, [x.split() for x in out.splitlines()])


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
