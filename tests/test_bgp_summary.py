#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""The address family summary of "show bgp", and bgp_family_dump: routes and
paths learned per family, EVPN by route type. Two speakers (a, b) send the
same prefixes, so that routes and paths differ."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

V4, EVPN, V6 = 0, 1, 2
NAMES = {V4: "IPv4 unicast", V6: "IPv6 unicast", EVPN: "L2VPN EVPN"}
# The CLI's columns; the API also has best and imported
FIELDS = ("peers_up", "peers", "routes", "paths", "installed", "own", "exported")
TYPE_FIELDS = ("routes", "paths", "installed", "own", "exported")


class TestBGPSummary(MultiSpeakerTopology, VppTestCase):
    """show bgp: address families"""

    def api(self):
        return {int(f.family): f for f in self.vapi.bgp_family_dump()}

    def cli_rows(self):
        """{family name or EVPN route type: numbers} of the CLI table."""
        out = self.vapi.cli("show bgp")
        self.assertIn("Address Families", out)
        rows = {}
        for ln in out.splitlines():
            m = re.match(r"  (\S.*?)\s+(\d+)/(\d+)" + r"\s+(\d+)" * 5 + "$", ln)
            if m:
                rows[m.group(1)] = tuple(int(x) for x in m.groups()[1:])
            m = re.match(r"    (\d) [A-Z].*?" + r"\s+(\d+)" * 5 + "$", ln)
            if m:
                rows[int(m.group(1))] = tuple(int(x) for x in m.groups()[1:])
        return rows, out

    def check(self, family, **want):
        self.wait_for(
            lambda: all(getattr(self.api()[family], k) == v for k, v in want.items()),
            msg=f"{NAMES[family]}: want {want}, have " f"{self.api()[family]}",
        )
        f = self.api()[family]
        rows, _ = self.cli_rows()
        self.assertEqual(rows[NAMES[family]], tuple(getattr(f, k) for k in FIELDS))
        if family == EVPN:
            for i, t in enumerate(f.evpn):
                v = tuple(getattr(t, k) for k in TYPE_FIELDS)
                self.assertEqual(
                    rows.get(i + 1, (0,) * 5), v if t.paths or t.own else (0,) * 5
                )
        return f

    def heard(self, afi):
        """Different routes of ours that the speakers have"""
        return {
            (
                r["prefix"]
                if afi != "evpn"
                else (r["type"], r["rd"], r.get("mac"), r.get("orig"))
            )
            for s in self.s.values()
            for r in s.cmd("received")["routes"]
            if r["afi"] == afi
        }

    def check_exported(self, family, n):
        self.check(family, exported=n)
        afi = {V4: "ipv4", EVPN: "evpn"}[family]
        self.wait_for(
            lambda: len(self.heard(afi)) == n,
            msg=f"the peers have {self.heard(afi)}, not {n}",
        )

    def test_01_families(self):
        """Enabled families have a line, the others are named on one."""
        n = len(self.vapi.bgp_peer_dump())
        self.check(V4, enabled=True, peers=n, peers_up=n, routes=0, paths=0, own=0)
        self.check(EVPN, enabled=True, peers=n, peers_up=n, routes=0, paths=0)
        self.assertFalse(self.api()[V6].enabled)
        rows, out = self.cli_rows()
        self.assertNotIn(NAMES[V6], rows)
        self.assertIn("Not enabled on any peer: IPv6 unicast", out)
        ip = self.s["b"].ip
        self.vapi.cli(f"bgp peer ipv6-unicast {ip} on")
        self.addCleanup(self.vapi.cli, f"bgp peer ipv6-unicast {ip} off")
        self.check(V6, enabled=True, peers=1, peers_up=0)
        net = dict(prefix="2001:db8:70::/48")
        self.vapi.bgp_prefix_add_del(is_add=1, **net)
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, **net)
        self.check(V6, routes=0, paths=0, best=0, own=1)

    def test_02_ipv4(self):
        """Three prefixes from a, two of them from b: 3 routes, 5 paths."""
        a, b = self.s["a"], self.s["b"]
        for i in (1, 2, 3):
            a.add(f"100.70.{i}.0/24")
        for i in (1, 2):
            b.add(f"100.70.{i}.0/24")
        self.check(V4, routes=3, paths=5, best=3, imported=3, installed=3, own=0)
        self.check_exported(V4, 3)
        self.vapi.cli("bgp announce 100.71.0.0/24 next-hop 10.0.0.1")
        self.check(V4, routes=3, paths=5, best=3, imported=3, own=1)
        self.check_exported(V4, 4)
        # A table that installs nothing still imports
        self.vapi.cli("bgp ipv4-unicast table 0 install off")
        self.addCleanup(self.vapi.cli, "bgp ipv4-unicast table 0 install on")
        self.check(V4, best=3, imported=3, installed=0)
        self.vapi.cli("bgp ipv4-unicast table 0 install on")
        self.check(V4, imported=3, installed=3)
        # A route-map that imports nothing: kept, but not used or passed on
        self.vapi.cli("bgp ipv4-unicast table 0 route-map NOSUCH")
        self.addCleanup(self.vapi.cli, "bgp ipv4-unicast table 0 route-map none")
        self.check(V4, routes=3, paths=5, best=0, imported=0, installed=0)
        self.check_exported(V4, 1)
        self.vapi.cli("bgp ipv4-unicast table 0 route-map none")
        self.check_exported(V4, 4)
        self.vapi.cli("bgp announce 100.71.0.0/24 del")
        for i in (1, 2, 3):
            a.withdraw(f"100.70.{i}.0/24")
        self.check(V4, routes=2, paths=2, best=2, own=0)
        for i in (1, 2):
            b.withdraw(f"100.70.{i}.0/24")
        self.check(V4, routes=0, paths=0, best=0, installed=0)

    def test_03_evpn(self):
        """By route type: one NLRI from two peers is one route with two paths;
        a route no VNI imports counts, and isn't imported or installed."""
        a, b = self.s["a"], self.s["b"]
        self.vapi.bridge_domain_add_del_v2(
            bd_id=770, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.vapi.cli("bgp l2vpn evpn vni 7700 bd 770")
        self.addCleanup(self.vapi.cli, "bgp l2vpn evpn vni 7700 bd 770 del")
        self.vapi.cli("bgp l2vpn evpn announce bd 770")
        own = self.check(EVPN, own=1).evpn[2].own
        self.assertEqual(own, 1)
        self.check_exported(EVPN, 1)
        rts = ["65000:7700"]
        mac = dict(type=2, vtep="9.77.0.1", vni=7700, rts=rts)
        routes = [(s, dict(mac, mac="02:00:00:77:00:01")) for s in (a, b)] + [
            (a, dict(mac, mac="02:00:00:77:00:02")),
            (a, dict(mac, mac="02:00:00:77:00:03", rts=["65000:1"])),
            (a, dict(type=3, vtep="9.77.0.1", vni=7700, rts=rts)),
        ]
        for s, r in routes:
            s.cmd("route", op="add", **r)
        f = self.check(
            EVPN, routes=4, paths=5, best=4, imported=4, installed=3, own=1, exported=1
        )
        self.assertEqual(
            [(t.routes, t.paths, t.imported, t.installed) for t in f.evpn],
            [(0, 0, 0, 0), (3, 4, 3, 2), (1, 1, 1, 1), (0, 0, 0, 0), (0, 0, 0, 0)],
        )
        for s, r in routes:
            s.cmd("route", op="del", **r)
        self.check(EVPN, routes=0, paths=0, best=0, installed=0)

    def test_04_peer_down(self):
        """A disabled peer is no longer up, its paths are gone."""
        a, b = self.s["a"], self.s["b"]
        a.add("100.72.0.0/24")
        b.add("100.72.0.0/24")
        n = self.check(V4, routes=1, paths=2).peers
        self.vapi.cli(f"bgp peer disable {a.ip}")
        self.check(V4, peers=n, peers_up=n - 1, routes=1, paths=1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
