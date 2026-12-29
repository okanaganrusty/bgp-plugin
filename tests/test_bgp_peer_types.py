#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""iBGP / eBGP peers, connection mode and session source, against the
scripted speaker (no GoBGP needed).

A peer is iBGP when its remote AS is the local AS, eBGP otherwise.

Covered:
  eBGP: VPP prepends its AS and sends no LOCAL_PREF; a received route's
  LOCAL_PREF is replaced by the peer's local-pref; AS loop and wrong leftmost
  AS are treated as withdrawn (and counted); allowas-in and enforce-first-as
  off accept them; next-hop-self.
  iBGP: VPP sends an empty AS_PATH and LOCAL_PREF (the peer's local-pref);
  a received LOCAL_PREF is kept; no leftmost-AS check; AS loop still
  rejected.
  Session source: update-source <loopback> sources the TCP session from the
  loopback address, not the signaling interface; shown in "show bgp peer"
  and bgp_peer_config_dump.
  Settings through the CLI ("bgp peer set") and the binary API
  (bgp_peer_set_options / bgp_peer_config_dump), mode active / passive.
  Address families: l2vpn-evpn off is not offered in OPEN, not negotiated,
  and EVPN routes from the peer are ignored; on again restores it.
  Speaker only: with vxlan_plugin.so disabled, IPv4 unicast and L2VPN EVPN
  routes are still exchanged and stored, nothing is programmed, and
  bgp_get_features / show bgp say so.
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from bgp_test_lib import SpeakerTopology  # noqa: E402

VNI, BD = 5000, 100


class PeerTypeBase(SpeakerTopology):
    """Helpers shared by the eBGP and iBGP classes."""

    def mac_route(self, mac, vtep, **kw):
        return dict(type=2, mac=mac, vtep=vtep, vni=VNI, **kw)

    def peer_detail(self):
        return self.vapi.cli(f"show bgp peer {self.SPK_IP}")

    def options(self):
        return self.vapi.bgp_peer_config_dump(remote_addr=self.SPK_IP)[0]

    def peer_state(self):
        return self.vapi.bgp_peer_dump(remote_addr=self.SPK_IP)[0]

    def rib_lp(self, prefix):
        """LOCAL_PREF of an IPv4 route in the BGP RIB, or None."""
        for line in self.vapi.cli("show bgp rib").splitlines():
            f = line.split()
            if f and f[0] == prefix:
                return int(f[3])
        return None

    def in_evpn_rib(self, mac):
        return mac in self.rib()


class TestBGPEbgp(PeerTypeBase, VppTestCase):
    """eBGP peer sourced from a loopback (update-source)."""

    NS = "bgp_ebgp_ns"
    VPP_IP, SPK_IP = "10.36.36.1", "10.36.36.2"
    VPP_VTEP = "9.9.9.6"  # loop0: router-id, VTEP and the session source
    VPP_AS, SPK_AS = 65000, 65001

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            # The speaker reaches the loopback through tap0.
            cls.speaker_setup(
                vni_bds=[(VNI, BD)],
                peer_extra="update-source loop0",
                ns_routes=[(f"{cls.VPP_VTEP}/32", cls.VPP_IP)],
            )
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def test_01_update_source_loopback(self):
        """The session is sourced from loop0's address, not tap0's."""
        self.assertEqual(self.spk({"cmd": "stats"})["peer_addr"], self.VPP_VTEP)
        d = self.peer_detail()
        self.assertIn("external link", d)
        self.assertIn("Session: eBGP (active)", d)
        self.assertRegex(
            d, rf"Source: update-source loop0 \({re.escape(self.VPP_VTEP)}\)"
        )
        o = self.options()
        self.assertFalse(self.peer_state().is_ibgp)
        self.assertEqual(str(self.peer_state().source_addr), self.VPP_VTEP)
        self.assertNotEqual(o.update_source_sw_if_index, 0xFFFFFFFF)

    def test_02_outbound_as_path_no_local_pref(self):
        """eBGP: our AS is prepended, no LOCAL_PREF."""
        mac = "02:00:00:61:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI)
        r = self.wait_for(
            lambda: self.rx_routes(type=2, mac=mac), msg="Type 2 not received"
        )[0]
        self.assertEqual(r["as_path"], [self.VPP_AS])
        self.assertIsNone(r["local_pref"])

        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.61.0.0/16", next_hop="10.61.0.1"
        )
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix="10.61.0.0/16")
        r = self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.61.0.0/16"),
            msg="IPv4 prefix not received",
        )[0]
        self.assertEqual(r["as_path"], [self.VPP_AS])
        self.assertIsNone(r["local_pref"])
        self.assertEqual(r["nexthop"], "10.61.0.1")

    def test_03_next_hop_self(self):
        """next-hop-self: IPv4 routes carry the session's local address."""
        self.vapi.cli(f"bgp peer set {self.SPK_IP} next-hop-self")
        self.addCleanup(self.vapi.cli, f"bgp peer set {self.SPK_IP} next-hop-self off")
        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.62.0.0/16", next_hop="10.62.0.1"
        )
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix="10.62.0.0/16")
        r = self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.62.0.0/16"),
            msg="IPv4 prefix not received",
        )[0]
        self.assertEqual(r["nexthop"], self.VPP_VTEP)

    def test_04_received_local_pref_replaced(self):
        """eBGP: the peer's LOCAL_PREF is ignored; ours (local-pref) applies."""
        self.vapi.cli(f"bgp peer set {self.SPK_IP} local-pref 150")
        self.addCleanup(self.vapi.cli, f"bgp peer set {self.SPK_IP} local-pref 100")
        c = {
            "cmd": "ipv4",
            "op": "add",
            "prefix": "10.63.0.0/16",
            "nexthop": self.SPK_IP,
            "local_pref": 900,
        }
        self.spk(c)
        self.addCleanup(self.spk, dict(c, op="del"))
        self.wait_for(
            lambda: self.rib_lp("10.63.0.0/16") == 150,
            msg="eBGP route did not get local-pref 150",
        )

    def test_05_as_loop_and_allowas_in(self):
        """Our AS in the path: treated as withdrawn and counted; allowas-in 1
        accepts it."""
        mac = "02:00:00:65:00:01"
        before = self.peer_state().as_path_rejected
        r = self.mac_route(mac, "9.65.0.1", as_path=[self.SPK_AS, self.VPP_AS])
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(
            lambda: self.peer_state().as_path_rejected > before,
            msg="AS loop not counted",
        )
        self.assertFalse(self.in_evpn_rib(mac))
        self.assertRegex(self.peer_detail(), r"AS_PATH rejected .*: [1-9]")

        self.vapi.bgp_peer_set_options(
            remote_addr=self.SPK_IP, set_allowas_in=1, allowas_in=1
        )
        self.addCleanup(
            self.vapi.bgp_peer_set_options,
            remote_addr=self.SPK_IP,
            set_allowas_in=1,
            allowas_in=0,
        )
        self.assertEqual(self.options().allowas_in, 1)
        self.route("add", **r)  # re-sent: now accepted
        self.wait_for(lambda: self.in_evpn_rib(mac), msg="allowas-in 1 did not accept")
        self.wait_for(
            lambda: self.mac_vtep(BD, mac) == "9.65.0.1",
            msg="accepted route not programmed",
        )

    def test_06_enforce_first_as(self):
        """eBGP: a path that does not start with the peer's AS is rejected;
        enforce-first-as off accepts it."""
        mac = "02:00:00:66:00:01"
        before = self.peer_state().as_path_rejected
        r = self.mac_route(mac, "9.66.0.1", as_path=[65099])
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(
            lambda: self.peer_state().as_path_rejected > before,
            msg="wrong leftmost AS not counted",
        )
        self.assertFalse(self.in_evpn_rib(mac))

        self.vapi.cli(f"bgp peer set {self.SPK_IP} enforce-first-as off")
        self.addCleanup(
            self.vapi.cli, f"bgp peer set {self.SPK_IP} enforce-first-as on"
        )
        self.assertIn("enforce-first-as off", self.peer_detail())
        self.route("add", **r)
        self.wait_for(
            lambda: self.in_evpn_rib(mac), msg="enforce-first-as off did not accept"
        )

    def test_07_rejected_route_replaces_accepted_one(self):
        """Treat-as-withdraw: an invalid re-advertisement removes the route
        that was accepted before."""
        mac = "02:00:00:67:00:01"
        good = self.mac_route(mac, "9.67.0.1")
        self.route("add", **good)
        self.addCleanup(self.route, "del", **good)
        self.wait_for(
            lambda: self.mac_vtep(BD, mac) == "9.67.0.1", msg="route not installed"
        )
        self.route("add", **dict(good, as_path=[self.SPK_AS, self.VPP_AS]))
        self.wait_for(
            lambda: not self.in_evpn_rib(mac) and self.mac_vtep(BD, mac) is None,
            msg="looped re-advertisement did not remove the route",
        )

    def test_08_settings_validation_and_api(self):
        """Bad values are refused; the API dump shows every setting."""
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(f"bgp peer set {self.SPK_IP} allowas-in 11")
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(f"bgp peer set {self.SPK_IP}")
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("bgp peer set 10.99.99.99 local-pref 5")
        self.vapi.bgp_peer_set_options(
            remote_addr=self.SPK_IP,
            set_local_pref=1,
            local_pref=222,
            set_next_hop_self=1,
            next_hop_self=1,
        )
        self.addCleanup(
            self.vapi.bgp_peer_set_options,
            remote_addr=self.SPK_IP,
            set_local_pref=1,
            local_pref=100,
            set_next_hop_self=1,
            next_hop_self=0,
        )
        o = self.options()
        self.assertEqual(
            (o.local_pref, o.next_hop_self, o.enforce_first_as), (222, True, True)
        )
        self.assertEqual(int(o.mode), 0)  # active
        p = self.peer_state()
        self.assertEqual((p.remote_as, p.local_as), (self.SPK_AS, self.VPP_AS))
        # An interface index that does not exist is refused by the API.
        with self.vapi.assert_negative_api_retval():
            rv = self.vapi.bgp_peer_set_options(
                remote_addr=self.SPK_IP,
                set_update_source=1,
                update_source_sw_if_index=12345,
            )
        self.assertEqual(rv.retval, -2)  # VNET_API_ERROR_INVALID_SW_IF_INDEX

    def test_09_address_families(self):
        """l2vpn-evpn off: not offered, not negotiated, EVPN routes ignored;
        IPv4 unicast still works. On again: back to both."""
        self.vapi.bgp_peer_set_options(
            remote_addr=self.SPK_IP, set_afi_l2vpn_evpn=1, afi_l2vpn_evpn=0
        )
        try:
            self.reestablish()
            self.assertEqual(self.received()["vpp_caps"]["mp"], ["ipv4"])
            o = self.options()
            self.assertEqual((o.afi_ipv4_unicast, o.afi_l2vpn_evpn), (True, False))
            p = self.peer_state()
            self.assertEqual((p.cap_ipv4_unicast, p.cap_l2vpn_evpn), (True, False))
            self.assertIn("L2VPN EVPN: disabled", self.peer_detail())
            mac = "02:00:00:69:00:01"
            r = self.mac_route(mac, "9.69.0.1")
            self.route("add", **r)
            self.addCleanup(self.route, "del", **r)
            c = {
                "cmd": "ipv4",
                "op": "add",
                "prefix": "10.69.0.0/16",
                "nexthop": self.SPK_IP,
            }
            self.spk(c)
            self.addCleanup(self.spk, dict(c, op="del"))
            self.wait_for(
                lambda: self.rib_lp("10.69.0.0/16") is not None,
                msg="IPv4 route not accepted",
            )
            self.assertFalse(
                self.in_evpn_rib(mac),
                "EVPN route accepted " "although L2VPN EVPN was not negotiated",
            )
            # At least one family stays on.
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(f"bgp peer set {self.SPK_IP} ipv4-unicast off")
        finally:
            self.vapi.cli(f"bgp peer set {self.SPK_IP} l2vpn-evpn on")
            self.reestablish()
        self.assertEqual(sorted(self.received()["vpp_caps"]["mp"]), ["evpn", "ipv4"])
        self.assertTrue(self.peer_state().cap_l2vpn_evpn)

    def test_10_update_source_address(self):
        """update-source with an address: the session comes from it; one that
        is not ours is waited for; one of the other family is refused."""
        ip, src = self.SPK_IP, self.VPP_VTEP
        self.addCleanup(self.vapi.cli, f"bgp peer set {ip} update-source loop0")
        self.vapi.cli(f"bgp peer set {ip} update-source none")
        self.reestablish()
        self.assertEqual(self.spk({"cmd": "stats"})["peer_addr"], self.VPP_IP)
        self.vapi.cli(f"bgp peer set {ip} update-source {src}")
        self.reestablish()
        self.assertEqual(self.spk({"cmd": "stats"})["peer_addr"], src)
        self.assertRegex(
            self.peer_detail(),
            rf"Source: update-source {re.escape(src)}, now {re.escape(src)}\s",
        )
        o = self.options()
        self.assertEqual(
            (
                o.update_source_sw_if_index,
                str(o.update_source_addr),
                str(self.peer_state().source_addr),
                str(self.peer_state().next_hop_self_ip4),
            ),
            (0xFFFFFFFF, src, src, src),
        )
        for bad in ("2001:db8::1", "nosuchif0"):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(f"bgp peer set {ip} update-source {bad}")
        with self.vapi.assert_negative_api_retval():
            self.vapi.bgp_peer_set_options(
                remote_addr=ip, set_update_source=1, update_source_addr="2001:db8::1"
            )
        self.assertEqual(str(self.options().update_source_addr), src)
        # Not ours (yet), set by API
        late = "10.255.36.1"
        self.vapi.bgp_peer_set_options(
            remote_addr=ip, set_update_source=1, update_source_addr=late
        )
        self.assertIn(
            f"update-source {late} (not an address of ours)", self.peer_detail()
        )
        self.vapi.cli(f"clear bgp session {ip}")
        self.wait_for(
            lambda: f"update-source {late} is not an address of ours"
            in self.vapi.cli("show logging"),
            msg="no warning",
        )
        self.assertNotIn("Established", self.peer_detail())
        self.vapi.cli(f"bgp peer set {ip} update-source loop0")
        self.reestablish()
        self.assertEqual(self.spk({"cmd": "stats"})["peer_addr"], src)


class TestBGPIbgp(PeerTypeBase, VppTestCase):
    """iBGP peer (same AS), local-pref 250."""

    NS = "bgp_ibgp_ns"
    VPP_IP, SPK_IP = "10.37.37.1", "10.37.37.2"
    VPP_VTEP = "9.9.9.7"
    VPP_AS = SPK_AS = 65000

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.speaker_setup(vni_bds=[(VNI, BD)], peer_extra="local-pref 250")
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def test_01_peer_is_internal(self):
        """Same AS: shown and dumped as iBGP; source is the egress interface."""
        d = self.peer_detail()
        self.assertIn("internal link", d)
        self.assertIn("Session: iBGP (active)", d)
        self.assertIn("local-pref 250", d)
        self.assertIn("Source: the egress interface's address", d)
        o = self.options()
        self.assertTrue(self.peer_state().is_ibgp)
        self.assertEqual(o.local_pref, 250)
        self.assertEqual(self.spk({"cmd": "stats"})["peer_addr"], self.VPP_IP)

    def test_02_outbound_empty_path_and_local_pref(self):
        """iBGP: no AS prepended (our routes have an empty AS_PATH) and
        LOCAL_PREF is the peer's local-pref."""
        mac = "02:00:00:72:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI)
        r = self.wait_for(
            lambda: self.rx_routes(type=2, mac=mac), msg="Type 2 not received"
        )[0]
        self.assertEqual(r["as_path"], [])
        self.assertEqual(r["local_pref"], 250)

        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.72.0.0/16", next_hop="10.72.0.1"
        )
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix="10.72.0.0/16")
        r = self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.72.0.0/16"),
            msg="IPv4 prefix not received",
        )[0]
        self.assertEqual(r["as_path"], [])
        self.assertEqual(r["local_pref"], 250)

    def test_03_inbound_local_pref_kept_no_first_as_check(self):
        """iBGP: the received LOCAL_PREF is kept; an empty path (no leftmost
        AS) and a path of other ASes are fine."""
        c = {
            "cmd": "ipv4",
            "op": "add",
            "prefix": "10.73.0.0/16",
            "nexthop": self.SPK_IP,
            "local_pref": 333,
        }
        self.spk(c)
        self.addCleanup(self.spk, dict(c, op="del"))
        self.wait_for(
            lambda: self.rib_lp("10.73.0.0/16") == 333, msg="iBGP LOCAL_PREF not kept"
        )
        mac = "02:00:00:73:00:01"
        r = self.mac_route(mac, "9.73.0.1", as_path=[65099])
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(
            lambda: self.mac_vtep(BD, mac) == "9.73.0.1",
            msg="iBGP route with another leftmost AS not accepted",
        )

    def test_04_as_loop_rejected(self):
        """iBGP: our own AS in the path is still a loop."""
        mac = "02:00:00:74:00:01"
        before = self.peer_state().as_path_rejected
        r = self.mac_route(mac, "9.74.0.1", as_path=[65099, self.VPP_AS])
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(
            lambda: self.peer_state().as_path_rejected > before,
            msg="AS loop not counted",
        )
        self.assertFalse(self.in_evpn_rib(mac))

    def test_05_mode_passive_and_back(self):
        """bgp peer mode passive / active is shown and dumped."""
        self.vapi.bgp_peer_set_mode(remote_addr=self.SPK_IP, mode=1)
        try:
            self.assertIn("Session: iBGP (passive)", self.peer_detail())
            self.assertEqual(int(self.options().mode), 1)
        finally:
            self.vapi.bgp_peer_set_mode(remote_addr=self.SPK_IP, mode=0)
        self.assertEqual(int(self.options().mode), 0)


class TestBGPSpeakerOnly(PeerTypeBase, VppTestCase):
    """No vxlan plugin: BGP speaker only, nothing programmed."""

    NS = "bgp_spkonly_ns"
    VPP_IP, SPK_IP = "10.38.38.1", "10.38.38.2"
    VPP_VTEP = "9.9.9.8"
    VPP_AS, SPK_AS = 65000, 65001
    extra_vpp_plugin_config = ["plugin", "vxlan_plugin.so", "{", "disable", "}"]
    # vxlan is not loaded, so the VXLAN API messages are not either.
    DIAG_CLI = (
        "show bgp l2vpn evpn dataplane",
        "show bgp l2vpn evpn rib",
        "show l2fib verbose",
        "show bgp peers",
    )

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.speaker_setup(vni_bds=[(VNI, BD)])
        except Exception:
            cls.speaker_teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.speaker_teardown()
        super().tearDownClass()

    def test_01_features_and_status(self):
        """No VXLAN dataplane, reported by the API and the CLI; both
        address families still negotiated."""
        f = self.vapi.bgp_get_features()
        self.assertFalse(f.evpn_dataplane)
        self.assertFalse(f.vxlan_loaded)
        self.assertIn("VXLAN disabled, BGP speaker only", self.vapi.cli("show bgp"))
        self.assertIn("control plane only", self.peer_detail())
        self.assertEqual(sorted(self.received()["vpp_caps"]["mp"]), ["evpn", "ipv4"])
        # A VNI map of its own bridge domain (one VNI per BD).
        self.vapi.bridge_domain_add_del_v2(
            bd_id=BD + 1, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        out = self.vapi.cli(f"bgp l2vpn evpn vni {VNI + 1} bd {BD + 1}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {VNI + 1} bd {BD + 1} del")
        self.assertIn("no VXLAN dataplane", out)
        # MPLS needs no plugin
        out = self.vapi.cli(f"bgp l2vpn evpn vni {VNI + 1} bd {BD + 1} encap mpls")
        self.assertNotIn("no VXLAN dataplane", out)
        self.assertIn("MPLS label", out)

    def test_02_routes_stored_not_programmed(self):
        """EVPN routes are received, imported and kept; no tunnel or L2FIB
        entry is made."""
        mac = "02:00:00:81:00:01"
        for r in (
            self.mac_route(mac, "9.81.0.1"),
            dict(type=3, vni=VNI, vtep="9.81.0.1"),
        ):
            self.route("add", **r)
            self.addCleanup(self.route, "del", **r)
        self.wait_for(
            lambda: mac in self.rib() and "imported" in self.rib(),
            msg="EVPN route not stored",
        )
        self.settled(tunnels=0, macs=0)
        self.assertIsNone(self.l2fib(BD, mac))
        self.assertEqual(self.vapi.bgp_evpn_dataplane_summary().tunnels, 0)

    def test_04_mpls_programmed(self):
        """An MPLS VNI is programmed without vxlan_plugin.so."""
        bd = BD + 2
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.vapi.cli(f"bgp l2vpn evpn vni 5005 bd {bd} encap mpls label 5005")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni 5005 bd {bd} del")
        mac = "02:00:00:83:00:01"
        r = dict(type=2, mac=mac, vni=5005, label=700, vtep="9.83.0.1")
        self.route("add", **r)
        self.addCleanup(self.route, "del", **r)
        self.wait_for(lambda: self.l2fib(bd, mac), msg="MPLS MAC not programmed")
        self.settled(tunnels=1, macs=1)

    def test_03_speaker_sends_both_families(self):
        """VPP still originates EVPN and IPv4 routes."""
        mac = "02:00:00:82:00:01"
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1, mac=mac, vni=VNI, next_hop=self.VPP_VTEP
        )
        self.addCleanup(self.vapi.bgp_evpn_mac_ip_add_del, is_add=0, mac=mac, vni=VNI)
        self.wait_for(lambda: self.rx_routes(type=2, mac=mac), msg="Type 2 not sent")
        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.82.0.0/16", next_hop="10.82.0.1"
        )
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix="10.82.0.0/16")
        self.wait_for(
            lambda: self.rx_routes(afi="ipv4", prefix="10.82.0.0/16"),
            msg="IPv4 prefix not sent",
        )
        c = {
            "cmd": "ipv4",
            "op": "add",
            "prefix": "10.83.0.0/16",
            "nexthop": self.SPK_IP,
        }
        self.spk(c)
        self.addCleanup(self.spk, dict(c, op="del"))
        self.wait_for(
            lambda: self.rib_lp("10.83.0.0/16") is not None,
            msg="IPv4 route not accepted",
        )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
