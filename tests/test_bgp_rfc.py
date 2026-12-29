#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP-4 protocol features beyond the base specification.

Four scripted peers (bgp_test_lib.MultiSpeakerTopology), VPP in AS 65000:
  a  4200000001  eBGP, 4-octet AS
  b  65002       eBGP
  c  65003       eBGP; turned into a 2-octet-only speaker by test_02
  d  65000       iBGP

  01-03  4-octet AS numbers (RFC 6793): the capability, 4-octet paths, and
         AS_TRANS / AS4_PATH with a 2-octet speaker
  04-05  next hop resolution (RFC 4271 9.1.2.1)
  06-09  path attributes: communities (RFC 1997, 8092) and NO_EXPORT /
         NO_ADVERTISE, unknown optional transitive attributes (Partial),
         AGGREGATOR, RFC 7606 error handling

Requirements: root (network namespaces) and python3.
"""

import ipaddress
import os
import re
import struct
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_ip_route import VppIpRoute, VppRoutePath  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology, Speaker  # noqa: E402

AS4 = 4200000001


class TestBGPRfc(MultiSpeakerTopology, VppTestCase):
    """BGP-4 protocol features: 4-octet AS, ..."""

    NS = "bgp_rfc_ns"
    PEERS = {
        "a": ("10.39.39.2", AS4, "1.1.1.2"),
        "b": ("10.39.39.3", 65002, "1.1.1.1"),
        "c": ("10.39.39.4", 65003, "1.1.1.3"),
        "d": ("10.39.39.5", 65000, "1.0.0.1"),
        "e": ("10.39.39.6", 65000, "1.0.0.2"),
    }

    def rib_path(self, prefix, peer):
        """AS path of peer's path for prefix in show bgp rib."""
        ip = self.PEERS[peer][0]
        for line in self.vapi.cli("show bgp rib").splitlines():
            f = line.split()
            if len(f) > 5 and f[0] == prefix and f[5] == ip:
                return line
        return None

    def heard(self, name, prefix):
        r = self.s[name].route(prefix)
        return r and r["as_path"]

    # ---- 4-octet AS -------------------------------------------------------
    def test_01_as4_negotiated(self):
        """The 4-octet AS capability is negotiated; a 4-octet AS peers."""
        out = self.vapi.cli(f"show bgp peer {self.s['a'].ip}")
        self.assertIn("4-octet-as yes", out)
        self.assertIn("Established", self.peer_row(self.s["a"].ip))

    def test_02_as4_paths(self):
        """4-octet ASNs are carried end to end, also through a 2-octet
        speaker (AS_TRANS in AS_PATH, the real path in AS4_PATH)."""
        c = self.s["c"]
        c.cmd("config", as4=False)
        self.addCleanup(self.reset_peer, "c", True)
        self.reset_peer("c", False)
        self.assertIn("4-octet-as no", self.vapi.cli(f"show bgp peer {c.ip}"))

        # From the 4-octet peer: VPP and every peer see 4200000001
        self.announce("100.70.1.0/24", names="a")
        self.wait_for(
            lambda: self.heard("b", "100.70.1.0/24") == [65000, AS4],
            20,
            "b: 4-octet path",
        )
        self.assertEqual(self.heard("c", "100.70.1.0/24"), [65000, AS4])
        self.assertIn(str(AS4), self.rib_path("100.70.1.0/24", "a"))

        # From the 2-octet speaker, a path through a 4-octet AS
        self.announce("100.70.2.0/24", names="c", as_path=[65003, 4200000009])
        self.wait_for(
            lambda: self.heard("b", "100.70.2.0/24") == [65000, 65003, 4200000009],
            20,
            "b: merged path",
        )
        self.assertIn("4200000009", self.rib_path("100.70.2.0/24", "c"))
        self.assertNotIn("23456", self.rib_path("100.70.2.0/24", "c"))

    def test_03_as4_loop(self):
        """A path holding our AS in AS4_PATH is a loop; the leftmost AS of a
        4-octet peer is checked against its 4-octet AS."""
        self.announce("100.70.3.0/24", names="a", as_path=[AS4, 65000])
        self.announce("100.70.4.0/24", names="a", as_path=[65099])
        self.announce("100.70.5.0/24", names="a", as_path=[AS4])
        self.wait_for(lambda: "a" in self.paths("100.70.5.0/24"), 20, "ok")
        self.assertNotIn("a", self.paths("100.70.3.0/24"))
        self.assertNotIn("a", self.paths("100.70.4.0/24"))

    # ---- next hops --------------------------------------------------------
    def test_04_unreachable_next_hop(self):
        """A path whose next hop does not resolve is not used; it is once a
        route to the next hop appears, and not again once it goes."""
        p = "100.71.0.0/24"
        self.announce(p, names="b", nexthop="192.0.2.99")  # best otherwise
        self.announce(p, names="a")
        self.expect(p, "a", "ab", "b's next hop unreachable")
        self.assertIn("U", self.paths(p)["b"])
        self.vapi.cli("ip route add 192.0.2.99/32 via 10.39.39.3")
        self.addCleanup(self.vapi.cli, "ip route del 192.0.2.99/32 via 10.39.39.3")
        self.uses(p, "b", "192.0.2.99", "b's next hop reachable")
        self.vapi.cli("ip route del 192.0.2.99/32 via 10.39.39.3")
        self.expect(p, "a", "ab", "b's next hop gone again")

    def test_05_next_hop_through_itself(self):
        """A next hop inside the prefix, resolved only by that prefix, is not
        used; a more specific route to it makes the path usable."""
        p = "100.72.0.0/16"
        self.announce(p, names="b", nexthop="100.72.0.1")
        self.wait_for(lambda: "b" in self.paths(p), 20, "path stored")
        self.assertIn("U", self.paths(p)["b"])
        self.assertEqual(self.active(p), set())
        self.vapi.cli("ip route add 100.72.0.1/32 via 10.39.39.3")
        self.addCleanup(self.vapi.cli, "ip route del 100.72.0.1/32 via 10.39.39.3")
        self.uses(p, "b", "100.72.0.1", "more specific route to the next hop")

    # ---- attributes -------------------------------------------------------
    def test_06_communities(self):
        """COMMUNITIES and LARGE_COMMUNITY are passed on; NO_EXPORT keeps a
        route inside the AS, NO_ADVERTISE keeps it here."""
        self.announce(
            "100.73.1.0/24", names="a", communities=["65001:100"], large=[f"{AS4}:1:2"]
        )
        self.wait_for(lambda: self.s["b"].route("100.73.1.0/24"), 20, "b")
        r = self.s["b"].route("100.73.1.0/24")
        self.assertEqual(r["communities"], ["65001:100"])
        self.assertEqual(r["large"], [f"{AS4}:1:2"])

        self.announce("100.73.2.0/24", names="a", communities=["no-export"])
        self.wait_for(lambda: self.s["d"].route("100.73.2.0/24"), 20, "iBGP d")
        self.assertIsNone(self.s["b"].route("100.73.2.0/24"))
        self.assertIsNone(self.s["c"].route("100.73.2.0/24"))

        self.announce("100.73.3.0/24", names="a", communities=["no-advertise"])
        self.wait_for(lambda: "100.73.3.0/24" in self.fib(), 20, "installed")
        for n in "bcd":
            self.assertIsNone(self.s[n].route("100.73.3.0/24"))

    def test_07_unknown_and_aggregator(self):
        """An unknown optional transitive attribute is passed on with Partial
        set; an optional non-transitive one is not; AGGREGATOR keeps its
        4-octet AS."""
        raw = (
            "c06304deadbeef"  # type 99, optional transitive
            "806202cafe"  # type 98, optional non-transitive
            "c00708" + AS4.to_bytes(4, "big").hex() + "0a000001"
        )
        self.announce("100.74.0.0/24", names="a", raw=raw)
        self.wait_for(lambda: self.s["b"].route("100.74.0.0/24"), 20, "b")
        r = self.s["b"].route("100.74.0.0/24")
        self.assertEqual(r["other"].get("99"), [0xE0, "deadbeef"])
        self.assertNotIn("98", r["other"])
        self.assertEqual(r["aggregator"], [AS4, "10.0.0.1"])

    def test_08_treat_as_withdraw(self):
        """RFC 7606: a malformed attribute withdraws the UPDATE's routes and
        keeps the session; an invalid NEXT_HOP too."""
        a = self.s["a"]
        bad = {
            "origin": {"origin": 5},
            "communities": {"raw": "c00803aabbcc"},
            "med": {"raw": "800403000001"},
            "nh zero": {"nexthop": "0.0.0.0"},
            "nh multicast": {"nexthop": "224.0.0.5"},
        }
        for i, (what, attrs) in enumerate(bad.items()):
            p = f"100.75.{i}.0/24"
            self.announce(p, names="a")
            self.wait_for(lambda: "a" in self.paths(p), 20, f"{what}: good")
            a.add(p, **attrs)  # replaces it
            self.wait_for(
                lambda: "a" not in self.paths(p), 20, f"{what}: not withdrawn"
            )
            self.assertIn("Established", self.peer_row(a.ip), what)

    def test_09_unrecognized_well_known(self):
        """An unrecognized well-known attribute is an UPDATE error (3/2): the
        session is reset."""
        b = self.s["b"]
        b.cmd("received", clear=True)
        self.addCleanup(self.reconnect, "b")
        b.add("100.76.0.0/24", raw="406301ff")
        self.wait_for(
            lambda: [3, 2] in b.cmd("received")["notifications"],
            20,
            "no UPDATE error 3/2",
        )

    # ---- graceful restart (RFC 4724) ----------------------------------------
    def gr_peer(self, name, **cfg):
        """name advertises the Graceful Restart capability (IPv4, forwarding
        kept) and sends End-of-RIB; back to normal after the test."""
        cfg = {"gr": {"time": 120, "afis": ["ipv4"], "fwd": True}, "eor": True, **cfg}
        self.reset_peer(name, True, **cfg)
        self.addCleanup(self.reset_peer, name, True, gr=None, eor=False)
        return self.s[name]

    def restart(self, sp, forget):
        """sp restarts: closes TCP without a NOTIFICATION, having lost the
        routes in forget. Its routes must be kept as stale; then VPP
        reconnects at once (no idle-hold wait)."""
        sp.cmd("forget", prefixes=forget)
        sp.cmd("close")
        self.wait_for(
            lambda: "Established" not in self.peer_row(sp.ip), 10, "session still up"
        )
        out = self.vapi.cli(f"show bgp peer {sp.ip}")
        self.assertIn("Keeping stale routes: ipv4-unicast", out)
        for p in forget:
            self.assertIn("S", self.paths(p).get("a", ""), f"{p} not stale")
            self.assertIn(p, self.fib(), f"{p} not kept in the FIB")
        self.vapi.cli(f"bgp peer connect {sp.ip}")
        sp.up()

    def test_10_graceful_restart(self):
        """A restarting peer's routes stay in the FIB as stale; End-of-RIB
        after it is back removes those it did not re-send."""
        a = self.gr_peer("a")
        self.assertIn("preserves: ipv4-unicast", self.vapi.cli(f"show bgp peer {a.ip}"))
        self.assertEqual(
            a.cmd("received")["vpp_caps"].get("gr", {}).get("time"),
            120,
            "VPP's capability: restart time 120, no AFI",
        )
        keep, gone = "100.77.1.0/24", "100.77.2.0/24"
        for p in (keep, gone):
            self.announce(p, names="a")
            self.wait_for(lambda: p in self.fib(), 20, f"{p} installed")

        self.restart(a, [gone])
        self.wait_for(
            lambda: gone not in self.fib() and "a" not in self.paths(gone),
            20,
            "End-of-RIB: route not re-sent still there",
        )
        fl = self.paths(keep).get("a", "")
        self.assertIn("F", fl)
        self.assertNotIn("S", fl, "re-sent route still stale")
        self.assertIn(keep, self.fib())
        out = self.vapi.cli(f"show bgp peer {a.ip}")
        self.assertIn("Peer restarts: 1", out)
        self.assertNotIn("Keeping stale routes", out)

    def test_11_graceful_restart_stale_time(self):
        """Without End-of-RIB, routes not re-sent go when the stale-path time
        ends; a NOTIFICATION or admin reset keeps nothing."""
        a = self.gr_peer("a", eor=False)
        self.vapi.cli(f"bgp peer graceful-restart {a.ip} stale-time 3")
        self.addCleanup(
            self.vapi.cli, f"bgp peer graceful-restart {a.ip} stale-time 360"
        )
        keep, gone = "100.78.1.0/24", "100.78.2.0/24"
        for p in (keep, gone):
            self.announce(p, names="a")
            self.wait_for(lambda: p in self.fib(), 20, f"{p} installed")
        self.restart(a, [gone])
        self.assertIn(gone, self.fib(), "stale route removed before its time")
        self.wait_for(lambda: gone not in self.fib(), 15, "stale-path time")
        self.assertIn(keep, self.fib())

        # A restart, then the peer disabled (Cease): nothing kept
        self.restart(a, [])
        self.vapi.cli(f"bgp peer disable {a.ip}")
        self.assertNotIn(keep, self.fib(), "disabled peer's route kept")
        self.vapi.cli(f"bgp peer enable {a.ip}")
        a.up()

    # ---- policy -------------------------------------------------------------
    def test_12_prefix_list_in(self):
        """An inbound prefix-list keeps out what it does not permit (ge/le
        apply); a change to the list applies at once (ROUTE-REFRESH)."""
        b = self.s["b"]
        cli = self.vapi.cli
        cli("bgp prefix-list PL seq 10 permit 100.80.0.0/16 le 24")
        self.addCleanup(cli, "bgp prefix-list PL del")
        cli(f"bgp peer filter {b.ip} in prefix-list PL")
        self.addCleanup(cli, f"bgp peer filter {b.ip} in prefix-list none")
        ok, other, longer = "100.80.1.0/24", "100.81.0.0/24", "100.80.1.128/25"
        for p in (ok, other, longer):
            self.announce(p, names="b")
        self.wait_for(lambda: "b" in self.paths(ok), 20, "permitted route")
        self.assertNotIn("b", self.paths(other), "not in the list")
        self.assertNotIn("b", self.paths(longer), "longer than le 24")
        self.assertIn("Filter in: prefix-list PL", cli(f"show bgp peer {b.ip}"))
        cli("bgp prefix-list PL seq 20 permit 100.81.0.0/24")
        self.wait_for(lambda: "b" in self.paths(other), 20, "list change not applied")
        cli("bgp prefix-list PL seq 10 deny 100.80.0.0/16 le 24")
        self.wait_for(lambda: "b" not in self.paths(ok), 20, "now denied, still there")

    def test_13_community_list_out(self):
        """An outbound community-list: the peer does not hear routes it
        denies; other peers do; removing the filter sends them."""
        c, d = self.s["c"], self.s["d"]
        cli = self.vapi.cli
        cli("bgp community-list CL seq 10 deny 65001:666")
        cli("bgp community-list CL seq 20 permit any")
        self.addCleanup(cli, "bgp community-list CL del")
        cli(f"bgp peer filter {c.ip} out community-list CL")
        self.addCleanup(cli, f"bgp peer filter {c.ip} out community-list none")
        tagged, plain = "100.82.1.0/24", "100.82.2.0/24"
        self.announce(tagged, names="a", communities=["65001:666"])
        self.announce(plain, names="a")
        self.wait_for(
            lambda: d.route(tagged) and d.route(plain), 20, "iBGP d hears both"
        )
        self.wait_for(lambda: c.route(plain), 20, "c hears the plain route")
        self.assertIsNone(c.route(tagged), "c heard a denied route")
        cli(f"bgp peer filter {c.ip} out community-list none")
        self.wait_for(lambda: c.route(tagged), 20, "filter removed: not sent")

    # ---- route reflection (RFC 4456) ---------------------------------------
    RID = "09090927"  # VPP's router-id 9.9.9.39, the default cluster ID

    def test_14_route_reflection(self):
        """iBGP routes are not passed between iBGP peers; with d a client
        they are reflected both ways with ORIGINATOR_ID and CLUSTER_LIST;
        eBGP peers get neither attribute."""
        cli = self.vapi.cli
        d, e, b = self.s["d"], self.s["e"], self.s["b"]
        p, q = "100.83.1.0/24", "100.83.2.0/24"
        self.announce(p, names="d")
        self.wait_for(lambda: b.route(p), 20, "eBGP b hears d's route")
        self.assertIsNone(e.route(p), "split horizon: e heard d's route")

        cli(f"bgp peer route-reflector-client {d.ip} on")
        self.addCleanup(cli, f"bgp peer route-reflector-client {d.ip} off")
        self.wait_for(lambda: e.route(p), 20, "client route not reflected")
        o = e.route(p)["other"]
        self.assertEqual(o.get("9"), [0x80, "01000001"], "ORIGINATOR_ID = d")
        self.assertEqual(o.get("10"), [0x80, self.RID], "CLUSTER_LIST")
        self.assertNotIn("9", b.route(p)["other"], "ORIGINATOR_ID to eBGP")
        self.assertNotIn("10", b.route(p)["other"], "CLUSTER_LIST to eBGP")

        self.announce(q, names="e")  # non-client -> client
        self.wait_for(lambda: d.route(q), 20, "not reflected to the client")
        self.assertEqual(d.route(q)["other"].get("9"), [0x80, "01000002"])

        cli(f"bgp peer route-reflector-client {d.ip} off")
        self.wait_for(lambda: not e.route(p), 20, "withdrawn when not a client")

    def test_15_reflection_loops_and_best_path(self):
        """Our router-id as ORIGINATOR_ID or our cluster ID in CLUSTER_LIST:
        ignored. ORIGINATOR_ID replaces the BGP identifier in best path,
        then the shorter CLUSTER_LIST wins."""
        d, e = self.s["d"], self.s["e"]
        p1, p2, p3 = "100.84.1.0/24", "100.84.2.0/24", "100.84.3.0/24"
        self.announce(p1, names="d", raw="800904" + self.RID)
        self.announce(p2, names="d", raw="800a04" + self.RID)
        self.announce(p3, names="d")
        self.wait_for(lambda: "d" in self.paths(p3), 20, "plain route")
        self.assertNotIn("d", self.paths(p1), "own ORIGINATOR_ID accepted")
        self.assertNotIn("d", self.paths(p2), "own cluster ID accepted")

        # d (router-id 1.0.0.1) and e (1.0.0.2): d wins on BGP identifier,
        # unless its ORIGINATOR_ID is higher than e's
        p = "100.84.4.0/24"
        self.announce(p, names="de")
        self.wait_for(lambda: "B" in self.paths(p).get("d", ""), 20, "d best")
        d.add(p, raw="80090409090909")  # originator 9.9.9.9
        self.wait_for(
            lambda: "B" in self.paths(p).get("e", ""),
            20,
            "ORIGINATOR_ID not used as the BGP identifier",
        )
        # Same originator: the shorter CLUSTER_LIST
        d.add(p, raw="8009040a0a0a0a" + "800a04" + "01010101")
        e.add(p, raw="8009040a0a0a0a" + "800a08" + "0101010102020202")
        self.wait_for(
            lambda: "B" in self.paths(p).get("d", ""),
            20,
            "shorter CLUSTER_LIST not preferred",
        )

    def test_18_long_lived_graceful_restart(self):
        """RFC 9494: when the restart time ends, a peer with the LLGR
        capability keeps its IPv4 routes as LLGR_STALE: least preferred, sent
        only to LLGR peers (with the community); NO_LLGR routes go. When it
        is back, End-of-RIB makes them normal again."""
        cli = self.vapi.cli
        a = self.gr_peer(
            "a",
            gr={"time": 2, "afis": ["ipv4"], "fwd": True},
            llgr={"time": 60, "afis": ["ipv4"]},
        )
        self.addCleanup(
            self.reset_peer, "a", True, gr=None, eor=False, llgr=None, refuse=False
        )
        e = self.s["e"]
        self.reset_peer("e", True, llgr={"time": 60, "afis": ["ipv4"]})
        self.addCleanup(self.reset_peer, "e", True, llgr=None)
        b, c = self.s["b"], self.s["c"]
        self.assertIn("Peer long-lived: stale time 60 s", cli(f"show bgp peer {a.ip}"))
        both, only_a, nollgr = ("100.87.1.0/24", "100.87.2.0/24", "100.87.3.0/24")
        self.announce(both, names="a")
        self.announce(both, names="c", as_path=[65003, 65003, 65003])
        self.announce(only_a, names="a")
        self.announce(nollgr, names="a", communities=["65535:7"])
        self.wait_for(
            lambda: "B" in self.paths(both).get("a", "")
            and b.route(only_a)
            and "a" in self.paths(nollgr),
            20,
            "routes from a",
        )

        a.cmd("config", refuse=True)  # a goes away and stays away
        a.cmd("close")
        # Not the "Peer long-lived" line, which is there before that
        self.wait_for(
            lambda: re.search(
                "Keeping stale routes:.* long-lived", cli(f"show bgp peer {a.ip}")
            ),
            15,
            "not long-lived after the restart time",
        )
        self.assertIn("L", self.paths(both).get("a", ""))
        self.assertIn(
            "B", self.paths(both).get("c", ""), "LLGR_STALE path still preferred"
        )
        self.assertEqual(self.fib().get(both), {self.PEERS["c"][0]})
        self.assertNotIn("a", self.paths(nollgr), "NO_LLGR route kept")
        self.assertIn(only_a, self.fib(), "only path removed from the FIB")
        self.wait_for(
            lambda: not b.route(only_a), 10, "non-LLGR peer still has the stale route"
        )
        self.wait_for(
            lambda: e.route(only_a)
            and "65535:6" in (e.route(only_a)["communities"] or []),
            10,
            "LLGR peer did not get LLGR_STALE",
        )

        a.cmd("config", refuse=False)
        cli(f"bgp peer connect {a.ip}")
        a.up()
        self.wait_for(
            lambda: "L" not in self.paths(only_a).get("a", "x")
            and "B" in self.paths(both).get("a", ""),
            20,
            "End-of-RIB: still long-lived stale",
        )
        self.wait_for(lambda: b.route(only_a), 20, "b does not hear it again")

    def test_19_add_path_ipv4(self):
        """RFC 7911 for IPv4 unicast: two paths from one peer (path IDs) are
        both kept; a peer with ADD-PATH receive gets every path, each with its
        own path ID, and a withdrawal by path ID; other peers the best only."""
        cli = self.vapi.cli
        b, c, d = self.s["b"], self.s["c"], self.s["d"]
        self.addCleanup(self.reset_peer, "b", True, add_path_ipv4=0)
        self.addCleanup(self.reset_peer, "c", True, add_path_ipv4=0)
        self.addCleanup(cli, f"bgp peer add-path {b.ip} ipv4-unicast disable")
        self.addCleanup(cli, f"bgp peer add-path {c.ip} ipv4-unicast disable")
        cli(f"bgp peer add-path {b.ip} ipv4-unicast receive")
        cli(f"bgp peer add-path {c.ip} ipv4-unicast send")
        self.reset_peer("b", True, add_path_ipv4=2)
        self.reset_peer("c", True, add_path_ipv4=1)
        self.assertIn("ADD-PATH ipv4-unicast: rx yes", cli(f"show bgp peer {b.ip}"))
        self.assertIn(
            "ADD-PATH ipv4-unicast: rx no, tx yes", cli(f"show bgp peer {c.ip}")
        )

        p = "100.88.1.0/24"
        for pid, nh, path in ((1, b.ip, [65002]), (2, c.ip, [65002, 65010])):
            self.addCleanup(b.cmd, "ipv4", op="del", prefix=p, path_id=pid)
            b.cmd("ipv4", op="add", prefix=p, nexthop=nh, as_path=path, path_id=pid)

        def vpp_ids():
            return {
                ln.split("id:")[1].split()[0]: ln.split()[4]
                for ln in cli("show bgp rib").splitlines()
                if ln.split()[:1] == [p] and "id:" in ln
            }

        def c_paths():
            return sorted(
                (r["path_id"], tuple(r["as_path"]))
                for r in c.cmd("received")["routes"]
                if r["afi"] == "ipv4" and r["prefix"] == p
            )

        self.wait_for(
            lambda: set(vpp_ids()) == {"1", "2"},
            20,
            "VPP does not keep both paths from b",
        )
        self.assertIn("B", vpp_ids()["1"])
        self.wait_for(
            lambda: len(c_paths()) == 2,
            20,
            f"c (ADD-PATH) should get both paths: {c_paths()}",
        )
        cp = c_paths()
        self.assertNotEqual(cp[0][0], cp[1][0], "same path ID twice")
        self.assertEqual(
            sorted(x[1] for x in cp), [(65000, 65002), (65000, 65002, 65010)]
        )
        self.wait_for(
            lambda: self.heard("d", p) == [65002],
            20,
            "d (no ADD-PATH) should get the best path",
        )
        self.assertEqual(
            len([r for r in d.cmd("received")["routes"] if r.get("prefix") == p]), 1
        )

        b.cmd("ipv4", op="del", prefix=p, path_id=1)
        self.wait_for(
            lambda: set(vpp_ids()) == {"2"}, 20, "path ID 1 not withdrawn alone"
        )
        self.wait_for(
            lambda: [x[1] for x in c_paths()] == [(65000, 65002, 65010)],
            20,
            f"c should have only path 2 now: {c_paths()}",
        )
        self.wait_for(
            lambda: self.heard("d", p) == [65002, 65010],
            20,
            "d should get the other path",
        )

    # ---- IPv6 unicast, RFC 8950 -------------------------------------------
    V6 = {
        "vpp": "fd00:39::1",
        "b": "fd00:39::3",
        "c": "fd00:39::4",
        "d": "fd00:39::5",
        "e": "fd00:39::6",
    }

    def v6_setup(self):
        self.vapi.cli(f"set interface ip address tap0 {self.V6['vpp']}/64")
        self.addCleanup(
            self.vapi.cli, "set interface ip address del tap0 " f"{self.V6['vpp']}/64"
        )
        for n in "bcde":
            # Already there from an earlier test: fine
            subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.NS,
                    "ip",
                    "addr",
                    "add",
                    f"{self.V6[n]}/64",
                    "dev",
                    "vpptap",
                ],
                check=False,
                capture_output=True,
            )

    def route6(self, name, prefix, afi="ipv6"):
        for r in self.s[name].cmd("received")["routes"]:
            if r["afi"] == afi and r["prefix"] == prefix:
                return r
        return None

    def test_20_ipv6_unicast(self):
        """RFC 4760 / 2545: IPv6 unicast over the IPv4 sessions. The best
        path goes into the IPv6 FIB and to the other peers: to eBGP with our
        IPv6 address as next hop, to iBGP unchanged. A withdrawal falls back
        to the other path; our own networks are announced."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        self.v6_setup()
        for n in "bcd":
            self.addCleanup(self.reset_peer, n, True, mp=["evpn", "ipv4"])
            self.addCleanup(cli, f"bgp peer ipv6-unicast {self.s[n].ip} off")
            cli(f"bgp peer ipv6-unicast {self.s[n].ip} on")
            self.reset_peer(n, True, mp=["evpn", "ipv4", "ipv6"])
        self.assertIn("IPv6 unicast: enabled, negotiated", cli(f"show bgp peer {b.ip}"))

        p = "2001:db8:1::/48"
        self.addCleanup(b.cmd, "ipv6", op="del", prefix=p)
        self.addCleanup(c.cmd, "ipv6", op="del", prefix=p)
        b.cmd("ipv6", op="add", prefix=p, nexthop=self.V6["b"], as_path=[65002])
        c.cmd("ipv6", op="add", prefix=p, nexthop=self.V6["c"], as_path=[65003, 65010])
        self.wait_for(
            lambda: "fd00:39::3" in cli(f"show ip6 fib {p}"),
            20,
            "IPv6 best path (b) not in the FIB",
        )
        out = cli("show bgp ipv6")
        self.assertIn("2 path(s)", out)
        self.wait_for(lambda: self.route6("c", p), 20, "c does not hear p")
        r = self.route6("c", p)
        self.assertEqual(r["nexthop"], self.V6["vpp"], "eBGP: our next hop")
        self.assertEqual(r["as_path"], [65000, 65002])
        self.wait_for(lambda: self.route6("d", p), 20, "d does not hear p")
        r = self.route6("d", p)
        self.assertEqual(r["nexthop"], self.V6["b"], "iBGP: unchanged")
        self.assertEqual(r["as_path"], [65002])

        b.cmd("ipv6", op="del", prefix=p)
        self.wait_for(
            lambda: "fd00:39::4" in cli(f"show ip6 fib {p}"),
            20,
            "no fallback to c's path",
        )
        self.wait_for(
            lambda: (self.route6("d", p) or {}).get("as_path") == [65003, 65010],
            20,
            "d not told of the new best",
        )
        self.wait_for(
            lambda: not self.route6("c", p), 20, "c still has the route (now its own)"
        )
        c.cmd("ipv6", op="del", prefix=p)
        self.wait_for(lambda: not self.route6("d", p), 20, "not withdrawn")
        self.assertNotIn("fd00:39::", cli(f"show ip6 fib {p}"))

        net = "2001:db8:99::/48"
        self.addCleanup(cli, f"bgp ipv6-unicast network {net} del")
        cli(f"bgp ipv6-unicast network {net}")
        self.wait_for(lambda: self.route6("b", net), 20, "network not sent")
        r = self.route6("b", net)
        self.assertEqual((r["nexthop"], r["as_path"]), (self.V6["vpp"], [65000]))

    def test_21_extended_nexthop(self):
        """RFC 8950: IPv4 routes with an IPv6 next hop are installed via that
        next hop, and passed on with our IPv4 address as next hop."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        self.v6_setup()
        self.addCleanup(self.reset_peer, "b", True, ext_nh=False)
        self.addCleanup(cli, f"bgp peer extended-nexthop {b.ip} off")
        cli(f"bgp peer extended-nexthop {b.ip} on")
        self.reset_peer("b", True, ext_nh=True)
        self.assertIn("Extended next hop (RFC 8950): yes", cli(f"show bgp peer {b.ip}"))

        p = "100.89.1.0/24"
        self.addCleanup(b.cmd, "ipv4_v6nh", op="del", prefix=p)
        b.cmd("ipv4_v6nh", op="add", prefix=p, nexthop=self.V6["b"], as_path=[65002])
        self.wait_for(
            lambda: "fd00:39::3" in cli("show bgp rib"),
            20,
            "IPv4 path with an IPv6 next hop not in the RIB",
        )
        self.wait_for(
            lambda: "fd00:39::3" in cli(f"show ip fib {p}"),
            20,
            "not installed via the IPv6 next hop",
        )
        self.wait_for(lambda: c.route(p) and d.route(p), 20, "not passed on")
        self.assertEqual(c.route(p)["nexthop"], self.VPP_IP)
        self.assertEqual(
            d.route(p)["nexthop"],
            self.VPP_IP,
            "iBGP: an IPv6 next hop cannot go in NEXT_HOP",
        )
        b.cmd("ipv4_v6nh", op="del", prefix=p)
        self.wait_for(
            lambda: not c.route(p) and not d.route(p),
            20,
            "MP_UNREACH withdrawal not passed on",
        )
        self.assertNotIn("fd00:39::3", cli(f"show ip fib {p}"))

    def test_22_shutdown_communication(self):
        """RFC 9003: disable and clear send Administrative Shutdown / Reset
        with a message; a message from the peer is shown."""
        cli = self.vapi.cli
        b = self.s["b"]
        self.addCleanup(
            lambda: (
                cli(f"bgp peer enable {b.ip}"),
                cli(f"bgp peer connect {b.ip}"),
                b.up(),
            )
        )
        cli(f'bgp peer disable {b.ip} message "maintenance window 42"')
        self.wait_for(
            lambda: b.cmd("received")["shutdown_msg"] == "maintenance window 42",
            10,
            "message not received",
        )
        self.assertIn([6, 2], b.cmd("received")["notifications"])
        self.assertIn(
            'Shutdown message sent: "maintenance window 42"',
            cli(f"show bgp peer {b.ip}"),
        )
        n = b.sessions()
        cli(f"bgp peer enable {b.ip}")
        cli(f"bgp peer connect {b.ip}")
        b.up(after=n)

        cli(f"clear bgp session {b.ip} message bye now")
        self.wait_for(
            lambda: b.cmd("received")["shutdown_msg"] == "bye now",
            10,
            "clear: message not received",
        )
        self.assertIn([6, 4], b.cmd("received")["notifications"])
        n = b.sessions()
        cli(f"bgp peer connect {b.ip}")
        b.up(after=n)

        b.cmd("notify", code=6, subcode=2, message="going down \x01 now")
        self.wait_for(
            lambda: 'Shutdown message received: "going down ? now"'
            in cli(f"show bgp peer {b.ip}"),
            10,
            "the peer's message not shown",
        )
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=b.ip)
        self.assertEqual(
            (x.shutdown_sent, x.shutdown_received), ("bye now", "going down ? now")
        )
        n = b.sessions()
        cli(f"bgp peer connect {b.ip}")
        b.up(after=n)

    def test_23_extended_message(self):
        """RFC 8654: with the capability, UPDATEs over 4096 octets are
        accepted; without it they are a Bad Message Length."""
        cli = self.vapi.cli
        b = self.s["b"]
        blk = dict(base="100.90.0.0", start=0, count=1500, nexthop=b.ip)
        last = "100.90.5.219/32"
        self.addCleanup(self.reset_peer, "b", True, ext_msg=False, per_update=0)
        self.addCleanup(
            b.cmd, "ipv4s", op="del", **{k: v for k, v in blk.items() if k != "nexthop"}
        )
        self.reset_peer("b", True, ext_msg=True, per_update=1500)
        self.assertTrue(b.cmd("received")["vpp_caps"].get("ext_msg"))
        self.assertIn("Extended message (RFC 8654): yes", cli(f"show bgp peer {b.ip}"))
        b.cmd("ipv4s", op="add", **blk)
        self.wait_for(
            lambda: "b" in self.paths(last), 30, "routes of a 7.5 kB UPDATE not stored"
        )
        b.cmd("ipv4s", op="del", base=blk["base"], start=0, count=1500)
        self.wait_for(
            lambda: "b" not in self.paths(last), 30, "a 7.5 kB withdrawal not applied"
        )

        self.reset_peer("b", True, ext_msg=False, per_update=1500)
        self.assertIn("Extended message (RFC 8654): no", cli(f"show bgp peer {b.ip}"))
        b.cmd("received", clear=True)
        b.cmd("ipv4s", op="add", **blk)
        self.wait_for(
            lambda: [1, 2] in b.cmd("received")["notifications"],
            15,
            "no Bad Message Length NOTIFICATION",
        )
        b.cmd("ipv4s", op="del", base=blk["base"], start=0, count=1500)

    def test_24_gtsm(self):
        """RFC 5082: with ttl-security, BGP segments from the peer below TTL
        255 are dropped (no session with a default TTL of 64); at TTL 255
        the session comes up."""
        cli = self.vapi.cli
        b = self.s["b"]
        self.addCleanup(self.reset_peer, "b", True, ttl=0)
        self.addCleanup(cli, f"bgp peer ttl-security {b.ip} off")
        cli(f"bgp peer ttl-security {b.ip} hops 1")
        self.assertIn(
            "TTL security (GTSM): 1 hop(s), minimum TTL 255",
            cli(f"show bgp peer {b.ip}"),
        )
        b.cmd("config", ttl=0)
        b.cmd("close")
        cli(f"bgp peer disable {b.ip}")
        cli(f"bgp peer enable {b.ip}")
        time.sleep(8)
        self.assertFalse(
            b.cmd("stats")["established"], "session up with TTL 64 segments"
        )
        self.assertTrue(
            [
                ln
                for ln in cli("show errors").splitlines()
                if "bgp-gtsm" in ln and "GTSM" in ln
            ],
            "no GTSM drops counted",
        )

        b.cmd("config", ttl=255)
        cli(f"bgp peer connect {b.ip}")
        b.up()
        self.assertIn("Established", cli(f"show bgp peer {b.ip}"))

    def test_25_remove_private_local_as(self):
        """remove-private-as (all / only an all-private path) to eBGP;
        local-as with dual-as (our real AS after it) and prepend-inbound."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        self.addCleanup(cli, f"bgp peer remove-private-as {c.ip} off")
        cli(f"bgp peer remove-private-as {c.ip} all")
        self.announce("100.91.1.0/24", names="b", as_path=[65002, 3356, 64999])
        self.told("100.91.1.0/24", {"c": [65000, 3356]})
        cli(f"bgp peer remove-private-as {c.ip} on")
        self.announce("100.91.2.0/24", names="b", as_path=[65002, 64999])
        self.announce("100.91.3.0/24", names="b", as_path=[65002, 3356])
        self.told("100.91.2.0/24", {"c": [65000]})
        self.told("100.91.3.0/24", {"c": [65000, 65002, 3356]})
        cli(f"bgp peer remove-private-as {c.ip} off")

        self.addCleanup(self.reset_peer, "c", True)
        self.addCleanup(cli, f"bgp peer local-as {c.ip} none")
        cli(f"bgp peer local-as {c.ip} 64700 dual-as prepend-inbound")
        self.reset_peer("c", True)
        self.assertIn("local AS 64700", cli(f"show bgp peer {c.ip}"))
        self.announce("100.91.4.0/24", names="b", as_path=[65002])
        self.told("100.91.4.0/24", {"c": [64700, 65000, 65002]})
        self.announce("100.91.5.0/24", names="c", as_path=[65003])
        self.told("100.91.5.0/24", {"d": [64700, 65003]})

    def test_26_confederation(self):
        """RFC 5065: a peer in another member AS is internal (LOCAL_PREF,
        MED, next hop kept) and gets AS_CONFED_SEQUENCE; peers outside see
        the confederation identifier and no confederation segments. The
        segments do not count in the path length; our member AS in them is
        a loop; from outside they are malformed."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        for n in "bcd":
            self.addCleanup(self.reset_peer, n, True)
        self.addCleanup(cli, "bgp confederation peers 65003 del")
        self.addCleanup(cli, "bgp confederation identifier none")
        cli("bgp confederation identifier 100")
        cli("bgp confederation peers 65003")
        for n in "bcd":
            self.reset_peer(n, True)
        self.assertIn(
            "identifier 100, member AS 65000, peers: 65003",
            cli("show bgp confederation"),
        )

        p = "100.92.1.0/24"
        self.announce(p, names="c", as_path=[[65003], 65010], local_pref=300, med=7)
        self.wait_for(lambda: self.rib_path(p, "c"), 20, "c's route")
        self.assertEqual(
            self.rib_path(p, "c").split()[3],
            "300",
            "LOCAL_PREF from a confederation peer is kept",
        )
        self.wait_for(lambda: d.route(p) and b.route(p), 20, "not passed on")
        r = d.route(p)
        self.assertEqual(
            (r["confed"], r["as_path"], r["local_pref"], r["nexthop"], r["med"]),
            ([65003], [65010], 300, c.ip, 7),
            "to iBGP",
        )
        r = b.route(p)
        self.assertEqual(
            (r["confed"], r["as_path"], r["nexthop"], r["med"]),
            ([], [100, 65010], self.VPP_IP, None),
            "to eBGP",
        )

        q = "100.92.2.0/24"
        self.announce(q, names="b", as_path=[65002])
        self.wait_for(lambda: c.route(q), 20, "c does not hear b's route")
        r = c.route(q)
        self.assertEqual(
            (r["confed"], r["as_path"], r["nexthop"]),
            ([65000], [65002], b.ip),
            "to a confederation peer",
        )
        self.assertIsNotNone(r["local_pref"])

        # NO_EXPORT: in the confederation; NO_EXPORT_SUBCONFED: in our AS
        ne, sub = "100.92.7.0/24", "100.92.8.0/24"
        self.announce(ne, names="d", as_path=[], communities=["no-export"])
        self.announce(sub, names="d", as_path=[], communities=["no-export-subconfed"])
        self.wait_for(lambda: c.route(ne), 20, "NO_EXPORT: not sent to c")
        self.wait_for(lambda: self.rib_path(sub, "d"), 20, "d's route")
        time.sleep(1)
        self.assertIsNone(c.route(sub), "NO_EXPORT_SUBCONFED sent to c")
        self.assertFalse(b.route(ne) or b.route(sub), "sent to eBGP")

        s = "100.92.3.0/24"
        self.announce(s, names="c", as_path=[[65003, 65004], 65010], local_pref=100)
        self.announce(s, names="b", as_path=[65002, 65020])
        self.wait_for(
            lambda: "B" in self.paths(s).get("c", ""),
            20,
            "confederation segments counted in the path length",
        )

        self.announce(
            "100.92.4.0/24", names="c", as_path=[[65003, 65000], 65011], local_pref=100
        )
        self.announce("100.92.5.0/24", names="b", as_path=[[65099], 65002])
        self.announce("100.92.6.0/24", names="b", as_path=[65002])
        self.wait_for(lambda: self.rib_path("100.92.6.0/24", "b"), 20, "b")
        self.assertIsNone(
            self.rib_path("100.92.4.0/24", "c"),
            "our member AS in AS_CONFED_SEQUENCE: a loop",
        )
        self.assertIsNone(
            self.rib_path("100.92.5.0/24", "b"),
            "confederation segments from outside accepted",
        )

    def test_27_aggregation(self):
        """An aggregate is announced while a more specific prefix has a best
        path, with ATOMIC_AGGREGATE and AGGREGATOR; summary-only withdraws
        the more specific prefixes from the peers."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        agg, sub = "100.93.0.0/16", "100.93.1.0/24"

        def drop():
            if agg in cli("show bgp aggregates"):
                cli(f"bgp ipv4-unicast aggregate {agg} del")

        self.addCleanup(drop)
        cli(f"bgp ipv4-unicast aggregate {agg}")
        time.sleep(2)
        self.assertIsNone(c.route(agg), "aggregate without contributors")
        self.announce(sub, names="b", as_path=[65002])
        self.wait_for(
            lambda: c.route(agg) and c.route(sub),
            20,
            "aggregate and more specific not both sent",
        )
        r = c.route(agg)
        self.assertEqual(
            (r["as_path"], r["atomic"], r["aggregator"], r["nexthop"]),
            ([65000], True, [65000, "9.9.9.39"], self.VPP_IP),
        )
        self.assertIn(
            "1 more specific prefix(es), advertised", cli("show bgp aggregates")
        )

        cli(f"bgp ipv4-unicast aggregate {agg} summary-only")
        self.wait_for(
            lambda: not c.route(sub) and not d.route(sub),
            20,
            "summary-only: more specific still sent",
        )
        self.assertTrue(c.route(agg) and d.route(agg))
        self.assertIn(sub, self.fib(), "suppressed but kept in the FIB")

        b.withdraw(sub)
        self.wait_for(
            lambda: not c.route(agg), 20, "aggregate kept without contributors"
        )
        self.announce(sub, names="b", as_path=[65002])
        self.wait_for(lambda: c.route(agg), 20, "aggregate not back")
        time.sleep(1)
        self.assertIsNone(c.route(sub), "summary-only: first path sent")
        cli(f"bgp ipv4-unicast aggregate {agg} del")
        self.wait_for(
            lambda: not c.route(agg) and c.route(sub),
            20,
            "deleting the aggregate does not restore the prefix",
        )

    def test_28_update_batching(self):
        """A peer that comes up gets the table with the prefixes that share
        their attributes packed into a few UPDATEs."""
        b, c = self.s["b"], self.s["c"]
        blk = dict(base="100.94.0.0", start=0, count=300)
        self.addCleanup(b.cmd, "ipv4s", op="del", **blk)
        b.cmd("ipv4s", op="add", nexthop=b.ip, **blk)
        self.wait_for(lambda: "b" in self.paths("100.94.1.43/32"), 30, "b's routes")

        def n_c():
            return sum(
                1
                for r in c.cmd("received")["routes"]
                if r["afi"] == "ipv4" and r["prefix"].startswith("100.94.")
            )

        self.wait_for(lambda: n_c() == 300, 30, "c has b's routes")
        u0 = c.cmd("received")["updates"]
        self.reset_peer("c", True)
        self.wait_for(lambda: n_c() == 300, 30, "c did not get the table")
        sent = c.cmd("received")["updates"] - u0
        self.assertLess(sent, 20, f"{sent} UPDATEs for 300 prefixes")

    def test_29_mrai(self):
        """MRAI: changes of a prefix within the interval are held back and
        the latest is sent when it ends; withdrawals are not held."""
        cli = self.vapi.cli
        b, c = self.s["b"], self.s["c"]
        self.addCleanup(cli, f"bgp peer mrai {c.ip} 0")
        cli(f"bgp peer mrai {c.ip} 4")
        self.assertIn("MRAI: 4 s", cli(f"show bgp peer {c.ip}"))
        p = "100.95.1.0/24"
        self.addCleanup(b.withdraw, p)
        b.add(p, as_path=[65002])
        self.told(p, {"c": [65000, 65002]})
        u0 = c.cmd("received")["updates"]
        for i in (1, 2, 3):
            b.add(p, as_path=[65002, i])
        time.sleep(1.5)
        self.assertEqual(
            self.heard("c", p), [65000, 65002], "a change within the interval was sent"
        )
        self.told(p, {"c": [65000, 65002, 3]})
        self.assertLessEqual(
            c.cmd("received")["updates"] - u0, 2, "every change was sent"
        )
        b.withdraw(p)
        self.wait_for(lambda: not c.route(p), 2, "withdrawal held back")

    def test_30_flap_damping(self):
        """RFC 2439: a prefix that flaps from an eBGP peer is suppressed
        (not used, not passed on) until its penalty decays below reuse;
        iBGP paths are not dampened."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        self.addCleanup(cli, "bgp ipv4-unicast dampening off")
        cli(
            "bgp ipv4-unicast dampening half-life 6 reuse 750 suppress 2000 "
            "max-suppress 60"
        )
        p = "100.96.1.0/24"
        self.addCleanup(b.withdraw, p)
        for _ in range(3):
            b.add(p, as_path=[65002])
            self.wait_for(lambda: "b" in self.paths(p), 10, "b's route")
            b.withdraw(p)
            self.wait_for(lambda: "b" not in self.paths(p), 10, "withdrawn")
        out = cli("show bgp dampening")
        self.assertRegex(
            out, rf"{p} from {b.ip}: penalty \d+, 3 flap\(s\), " r"suppressed"
        )
        (d1,) = [x for x in self.vapi.bgp_dampening_dump() if str(x.prefix) == p]
        self.assertEqual((str(d1.peer), d1.flaps, d1.suppressed), (b.ip, 3, True))
        self.assertTrue(750 < d1.penalty <= 3000 and 0 < d1.reuse_in <= 60, d1)
        b.add(p, as_path=[65002])
        self.wait_for(lambda: "b" in self.paths(p), 10, "b's route")
        self.assertIn("d", self.paths(p)["b"])
        self.assertNotIn("B", self.paths(p)["b"], "a dampened path is best")
        time.sleep(2)
        self.assertIsNone(c.route(p), "a dampened path was passed on")
        self.assertNotIn(p, self.fib())
        self.wait_for(lambda: c.route(p), 40, "not reused")
        self.assertIn("B", self.paths(p)["b"])
        self.assertNotIn("d", self.paths(p)["b"])

        # Attribute changes (+500 each) suppress a path that stays
        r = "100.96.3.0/24"
        self.addCleanup(b.withdraw, r)
        b.add(r, as_path=[65002])
        self.wait_for(lambda: "b" in self.paths(r), 10, "b's route")
        for i in range(1, 7):
            b.add(r, as_path=[65002] + [65100] * i)
            self.wait_for(
                lambda: self.rib_path(r, "b") and " 65100" * i in self.rib_path(r, "b"),
                10,
                "change not received",
            )
        self.wait_for(
            lambda: "d" in self.paths(r).get("b", ""),
            10,
            "attribute changes not dampened",
        )
        (x,) = self.vapi.bgp_route_dump(use_prefix=True, prefix=r, peer=b.ip)
        self.assertEqual((x.damped, x.usable, x.best), (True, False, False))
        self.wait_for(lambda: not c.route(r), 10, "suppressed path kept")

        q = "100.96.2.0/24"
        self.addCleanup(d.withdraw, q)
        for _ in range(3):
            d.add(q)
            self.wait_for(lambda: "d" in self.paths(q), 10, "d's route")
            d.withdraw(q)
            self.wait_for(lambda: "d" not in self.paths(q), 10, "withdrawn")
        self.assertNotIn(q, cli("show bgp dampening"), "iBGP dampened")
        cli("clear bgp dampening")
        self.assertIn("0 record(s)", cli("show bgp dampening"))
        self.assertEqual(self.vapi.bgp_dampening_dump(), [])

    def test_31_rpki(self):
        """RFC 6811 origin validation with VRPs from an RPKI-RTR cache (RFC
        8210; this one only speaks version 0, so the plugin falls back) and
        static ROAs; Serial Notify updates; reject-invalid; route-policy
        match rpki."""
        cli = self.vapi.cli
        b, c, d = (self.s[n] for n in "bcd")
        c.cmd(
            "rtr_start", port=3323, refuse_v1=True, vrps=[["100.97.0.0", 16, 24, 65002]]
        )
        self.addCleanup(cli, "bgp rpki reject-invalid off")
        self.addCleanup(
            lambda: (
                cli(f"bgp rpki cache {c.ip} del")
                if "cache" in cli("show bgp rpki")
                else None
            )
        )
        cli(f"bgp rpki cache {c.ip} port 3323")
        self.wait_for(
            lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "VRPs not loaded"
        )
        st = c.cmd("rtr_state")
        self.assertEqual(st["versions"], [0], "no fallback to RTR version 0")
        self.assertEqual(st["queries"][0], [2, 1], "first: Reset Query v1")
        self.assertIn(": up", cli("show bgp rpki"))

        valid, inv, longer, nf = (
            "100.97.1.0/24",
            "100.97.2.0/24",
            "100.97.3.0/25",
            "100.98.1.0/24",
        )
        self.announce(valid, names="b", as_path=[65002])
        self.announce(inv, names="b", as_path=[65002, 65010])
        self.announce(longer, names="b", as_path=[65002])
        self.announce(nf, names="b", as_path=[65002])
        self.wait_for(
            lambda: all("b" in self.paths(p) for p in (valid, inv, longer, nf)),
            20,
            "b's routes",
        )
        fl = {p: self.paths(p)["b"] for p in (valid, inv, longer, nf)}
        self.assertIn("R", fl[valid])
        self.assertIn("I", fl[inv])
        self.assertIn("I", fl[longer], "longer than max-length")
        self.assertFalse(set("RI") & set(fl[nf]))
        self.assertIn(
            "valid", cli("show bgp rpki validate 100.97.1.0/24 " "origin-as 65002")
        )
        v = self.vapi  # rpki: 1 not found, 2 valid, 3 invalid
        for pfx, asn, want in ((valid, 65002, 2), (inv, 65010, 3), (nf, 65002, 1)):
            self.assertEqual(
                v.bgp_rpki_validate(prefix=pfx, origin_as=asn).state, want, pfx
            )
            (x,) = v.bgp_route_dump(use_prefix=True, prefix=pfx, peer=b.ip)
            self.assertEqual(x.rpki, want, pfx)
        self.wait_for(lambda: c.route(inv), 20, "invalid passed on (off)")

        cli("bgp rpki reject-invalid on")
        self.wait_for(
            lambda: not c.route(inv) and not c.route(longer),
            20,
            "invalid paths still used",
        )
        self.assertNotIn(inv, self.fib())
        self.assertTrue(c.route(valid) and c.route(nf))

        # The cache adds a VRP for 65010: Serial Notify, Serial Query
        c.cmd(
            "rtr_set",
            vrps=[["100.97.0.0", 16, 24, 65002], ["100.97.2.0", 24, 24, 65010]],
        )
        self.wait_for(lambda: c.route(inv), 20, "not valid after notify")
        self.assertIn("R", self.paths(inv)["b"])
        self.assertIn([1, 0], c.cmd("rtr_state")["queries"], "no Serial Query")

        # A static ROA for another AS makes nf invalid
        self.addCleanup(
            lambda: (
                cli("bgp rpki roa 100.98.0.0/16 max-length " "24 origin-as 65099 del")
                if "(1 static)" in cli("show bgp rpki")
                else None
            )
        )
        cli("bgp rpki roa 100.98.0.0/16 max-length 24 origin-as 65099")
        self.wait_for(lambda: not c.route(nf), 20, "static ROA not applied")
        self.assertEqual(
            {
                (str(x.prefix), x.max_length, x.origin_as, str(x.cache))
                for x in v.bgp_rpki_vrp_dump()
            },
            {
                ("100.97.0.0/16", 24, 65002, c.ip),
                ("100.97.2.0/24", 24, 65010, c.ip),
                ("100.98.0.0/16", 24, 65099, "0.0.0.0"),
            },
        )
        cli("bgp rpki roa 100.98.0.0/16 max-length 24 origin-as 65099 del")
        self.wait_for(lambda: c.route(nf), 20, "static ROA not removed")

        # route-policy: invalid routes from b dropped on input
        cli("bgp rpki reject-invalid off")
        self.policy(
            "bgp route-policy RPK seq 10 deny match rpki invalid",
            "bgp route-policy RPK seq 20 permit",
            f"bgp peer filter {b.ip} in route-policy RPK",
            cleanup=(
                f"bgp peer filter {b.ip} in route-policy none",
                "bgp route-policy RPK del",
            ),
        )
        self.announce("100.97.4.0/24", names="b", as_path=[65002, 65011])
        self.announce("100.97.5.0/24", names="b", as_path=[65002])
        self.wait_for(lambda: "b" in self.paths("100.97.5.0/24"), 20, "b")
        self.assertNotIn(
            "b", self.paths("100.97.4.0/24"), "match rpki invalid did not deny"
        )
        self.assertIn("match rpki invalid", cli("show bgp policy"))

        # The cache goes away: its VRPs stay (until expire)
        cli(f"bgp rpki cache {c.ip} del")
        self.assertIn("RPKI: 0 VRPs", cli("show bgp rpki"))

    def test_32_bmp(self):
        """RFC 7854: Initiation, Peer Up with the OPENs and the table as
        post-policy Route Monitoring and End-of-RIB; then each UPDATE
        received as pre-policy Route Monitoring; Peer Down with the
        NOTIFICATION; Termination."""
        cli = self.vapi.cli
        b, c, e = (self.s[n] for n in "bce")
        e.cmd("bmp_start", port=1790)
        self.announce("100.99.1.0/24", names="b", as_path=[65002])
        self.wait_for(lambda: "b" in self.paths("100.99.1.0/24"), 20, "b")
        self.addCleanup(
            lambda: (
                cli(f"bgp bmp station {e.ip} del")
                if "station" in cli("show bgp bmp")
                else None
            )
        )
        cli(f"bgp bmp station {e.ip} port 1790 retry 2")

        def msgs(**want):
            return [
                m
                for m in e.cmd("bmp_received")["messages"]
                if all(m.get(k) == v for k, v in want.items())
            ]

        self.wait_for(
            lambda: msgs(type="rm", peer=b.ip, eor=True), 20, "no End-of-RIB for b"
        )
        init = msgs(type="init")[0]
        self.assertEqual(init["sysname"], "9.9.9.39")
        self.assertIn("AS 65000", init["sysdescr"])
        up = msgs(type="up", peer=b.ip)[0]
        self.assertEqual(
            (up["peer_as"], up["opens"], up["local"]), (65002, [1, 1], self.VPP_IP)
        )
        self.assertEqual(up["peer_id"], self.PEERS["b"][2], "the peer's BGP ID")
        rm = [
            m
            for m in msgs(type="rm", peer=b.ip, post_policy=True)
            if "100.99.1.0/24" in m["prefixes"]
        ]
        self.assertTrue(rm, "table dump without b's route")
        self.assertEqual(rm[0]["as_path"], [65002])
        self.assertTrue(msgs(type="up", peer=c.ip))

        e.cmd("bmp_clear")
        self.announce("100.99.2.0/24", names="b", as_path=[65002, 65020])
        self.wait_for(
            lambda: [
                m
                for m in msgs(type="rm", peer=b.ip)
                if "100.99.2.0/24" in m["prefixes"]
            ],
            20,
            "no route monitoring for an UPDATE",
        )
        rm = [
            m for m in msgs(type="rm", peer=b.ip) if "100.99.2.0/24" in m["prefixes"]
        ][0]
        self.assertFalse(rm["post_policy"])
        self.assertEqual(rm["as_path"], [65002, 65020])
        b.withdraw("100.99.2.0/24")
        self.wait_for(
            lambda: [
                m
                for m in msgs(type="rm", peer=b.ip)
                if "100.99.2.0/24" in m["withdrawn"]
            ],
            20,
            "no route monitoring for a withdrawal",
        )

        self.addCleanup(
            lambda: (
                cli(f"bgp peer enable {c.ip}"),
                cli(f"bgp peer connect {c.ip}"),
                c.up(),
            )
        )
        cli(f"bgp peer disable {c.ip}")
        self.wait_for(lambda: msgs(type="down", peer=c.ip), 20, "no Peer Down")
        dn = msgs(type="down", peer=c.ip)[0]
        self.assertEqual(
            (dn["reason"], dn.get("notification")),
            (1, [6, 2]),
            "Peer Down: our Administrative Shutdown",
        )
        cli(f"bgp peer enable {c.ip}")
        cli(f"bgp peer connect {c.ip}")
        c.up()
        self.wait_for(lambda: msgs(type="up", peer=c.ip), 20, "no Peer Up")
        self.assertRegex(
            cli("show bgp bmp"), r": up for .*\n\s+sent: [1-9]\d* route monitoring"
        )

        cli(f"bgp bmp station {e.ip} del")
        self.wait_for(lambda: msgs(type="closed"), 20, "station not closed")
        self.assertEqual(msgs(type="term")[0]["reason"], 0)

    def test_33_list_slots_reused(self):
        """Lists and route-policies deleted and created again: a new one
        must not take over the vectors of one deleted before (vec_del1
        leaves a stale copy past the end, vec_add2 does not zero)."""
        cli = self.vapi.cli
        kinds = (
            (
                "bgp prefix-list {} seq {} permit 100.33.0.0/16",
                "bgp prefix-list {} del",
            ),
            (
                "bgp community-list {} seq {} permit 65000:33",
                "bgp community-list {} del",
            ),
            ("bgp as-path-list {} seq {} permit 65033$", "bgp as-path-list {} del"),
            ("bgp route-policy {} seq {} permit set med 33", "bgp route-policy {} del"),
        )
        for add, delete in kinds:
            for _ in range(3):
                for name in ("X1", "X2"):
                    for seq in (10, 20, 30, 40):
                        cli(add.format(name, seq))
                for name in ("X1", "X2"):
                    cli(delete.format(name))
        self.assertNotIn("X1", cli("show bgp lists"))
        self.assertNotIn("X2", cli("show bgp policy"))

    def probe(self, src, dst):
        """TCP to dst:179 from src in the peers' namespace: "closed" when VPP
        closes it (refused), "open" when it is kept waiting for our OPEN."""
        code = (
            "import socket,sys\n"
            "s=socket.socket()\ns.settimeout(4)\n"
            f"s.bind(('{src}',0))\ns.connect(('{dst}',179))\n"
            "try:\n d=s.recv(100)\n print('closed' if not d else 'data')\n"
            "except socket.timeout:\n print('open')\n"
            "except OSError:\n print('closed')\n"
        )
        r = subprocess.run(
            ["ip", "netns", "exec", self.NS, "python3", "-c", code],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return r.stdout.strip() or r.stderr.strip()

    def refused(self):
        m = re.search(
            r"Refused connections: (\d+)(?: .*last from (\S+): " r"(.*)\))?",
            self.vapi.cli("show bgp"),
        )
        return int(m[1]), m[2], m[3]

    def test_34_only_known_peers(self):
        """Inbound connections only from known peers: an unconfigured
        address, a disabled peer, or a peer on another local address than
        its configured one is closed at once, counted and logged in a
        summary; the sessions of the other peers are not touched."""
        cli = self.vapi.cli
        ns = ["ip", "netns", "exec", self.NS, "ip", "addr"]
        stranger, lcl = "10.39.39.9", "10.39.39.11"
        subprocess.run(
            ns + ["add", f"{stranger}/24", "dev", "vpptap"],
            check=False,
            capture_output=True,
        )
        self.addCleanup(
            subprocess.run,
            ns + ["del", f"{stranger}/24", "dev", "vpptap"],
            capture_output=True,
        )
        n0 = self.refused()[0]

        self.assertEqual(
            self.probe(stranger, self.VPP_IP), "closed", "unconfigured address accepted"
        )
        self.assertEqual(self.refused(), (n0 + 1, stranger, "not a configured peer"))

        # A known peer bound to a local address: only there
        cli(f"set interface ip address tap0 {lcl}/24")
        self.addCleanup(cli, f"set interface ip address del tap0 {lcl}/24")
        cli(
            f"bgp peer add remote {stranger} remote-as 65009 local {lcl} "
            "mode passive"
        )
        self.addCleanup(cli, f"bgp peer delete {stranger}")
        cli(f"bgp peer enable {stranger}")
        self.assertEqual(
            self.probe(stranger, self.VPP_IP),
            "closed",
            "accepted on another local address",
        )
        self.assertEqual(
            self.refused()[1:], (stranger, "not to the peer's " "local address")
        )
        self.assertEqual(
            self.probe(stranger, lcl), "open", "known peer on its local address refused"
        )

        cli(f"bgp peer disable {stranger}")
        self.assertEqual(self.probe(stranger, lcl), "closed", "disabled peer accepted")
        self.assertEqual(self.refused(), (n0 + 3, stranger, "peer disabled"))

        # Logged once for the lot, not per connection
        self.wait_for(
            lambda: "inbound connection(s) from unknown peers" in cli("show logging"),
            70,
            "no summary log line",
        )
        self.assertNotIn(f"Rejecting connection from {stranger}", cli("show logging"))
        for n in self.s:
            self.assertIn(
                "Established", self.peer_row(self.s[n].ip), f"{n} lost its session"
            )

    # ---- counters and show commands -----------------------------------------
    def counts(self, name):
        """(received, advertised) of a peer in "show bgp peers"."""
        return tuple(
            map(
                int,
                re.search(r" (\d+)/(\d+) ", self.peer_row(self.s[name].ip)).groups(),
            )
        )

    def has_from_vpp(self, name):
        """{(prefix, path ID)}: the IPv4 routes the peer has from VPP."""
        return {
            (r["prefix"], r["path_id"] or 0)
            for r in self.s[name].cmd("received")["routes"]
            if r["afi"] == "ipv4"
        }

    def shown_advertised(self, name):
        """The same, from "show bgp routes advertised to"."""
        out = self.vapi.cli(
            "show bgp routes advertised to " f"{self.s[name].ip} ipv4-unicast"
        )
        return {
            (m[0], int(m[1] or 0))
            for m in re.findall(r"^  (\d\S+/\d+) .*?(?:id:(\d+))?$", out, re.M)
        }

    def check_advertised(self, what, names="abcde"):
        """Counter and list agree with what each peer really has."""
        for n in names:

            def same():
                have = self.has_from_vpp(n)
                return self.shown_advertised(n) == have and self.counts(n)[1] == len(
                    have
                )

            self.wait_for(
                same,
                20,
                f"{what}: {n} has {self.has_from_vpp(n)}, "
                f"shown {self.shown_advertised(n)}, "
                f"count {self.counts(n)}",
            )

    def test_35_route_counts(self):
        """Recv/Adv in show bgp peers and show bgp routes advertised to match
        the routes each peer really sent and has: learned routes and ours,
        split horizon, NO_ADVERTISE, filters, aggregates, ADD-PATH,
        withdrawals."""
        cli = self.vapi.cli
        b, c = self.s["b"], self.s["c"]
        base = {n: self.counts(n)[0] for n in self.s}
        mine = ["100.101.%d.0/24" % i for i in range(5)]
        for p in mine:
            self.announce(p, names="a")
        self.announce(mine[0], names="b")  # a and b: two paths
        self.announce("100.102.0.0/24", names="d")  # iBGP: not to e
        self.announce(
            "100.102.1.0/24", names="a", communities=["no-advertise"]
        )  # stays here
        self.wait_for(
            lambda: {n: self.counts(n)[0] - base[n] for n in self.s}
            == {"a": 6, "b": 1, "c": 0, "d": 1, "e": 0},
            20,
            f"received: {[self.counts(n) for n in self.s]}",
        )
        self.wait_for(
            lambda: {(p, 0) for p in mine} <= self.has_from_vpp("c"),
            20,
            "c hears a's routes",
        )
        self.check_advertised("learned routes")

        self.addCleanup(cli, "bgp announce 100.103.0.0/24 del")
        cli(f"bgp announce 100.103.0.0/24 next-hop {self.VPP_IP}")
        self.wait_for(
            lambda: ("100.103.0.0/24", 0) in self.has_from_vpp("e"), 20, "our own route"
        )
        self.check_advertised("our own route too")

        self.policy(
            "bgp prefix-list CNT seq 10 deny 100.101.0.0/23 le 32",
            "bgp prefix-list CNT seq 20 permit 0.0.0.0/0 le 32",
            f"bgp peer filter {c.ip} out prefix-list CNT",
            cleanup=(
                "bgp prefix-list CNT del",
                f"bgp peer filter {c.ip} out prefix-list none",
            ),
        )
        self.wait_for(
            lambda: (mine[1], 0) not in self.has_from_vpp("c"), 20, "filter not applied"
        )
        self.check_advertised("outbound filter on c")

        agg = "bgp ipv4-unicast aggregate 100.101.0.0/16"
        self.addCleanup(
            lambda: (
                cli(agg + " del")
                if "100.101.0.0/16" in cli("show bgp aggregates")
                else None
            )
        )
        cli(agg + " summary-only")
        self.wait_for(
            lambda: ("100.101.0.0/16", 0) in self.has_from_vpp("b")
            and (mine[2], 0) not in self.has_from_vpp("b"),
            20,
            "aggregate",
        )
        self.check_advertised("summary-only aggregate")
        cli(agg + " del")

        self.addCleanup(self.reset_peer, "c", True, add_path_ipv4=0)
        self.addCleanup(cli, f"bgp peer add-path {c.ip} ipv4-unicast disable")
        cli(f"bgp peer filter {c.ip} out prefix-list none")
        cli(f"bgp peer add-path {c.ip} ipv4-unicast send")
        self.reset_peer("c", True, add_path_ipv4=1)
        self.wait_for(
            lambda: len([1 for p, _ in self.has_from_vpp("c") if p == mine[0]]) == 2,
            20,
            "both paths",
        )
        self.check_advertised("ADD-PATH to c")

        for p in mine:
            self.s["a"].withdraw(p)
        b.withdraw(mine[0])
        self.wait_for(
            lambda: self.counts("a")[0] == base["a"] + 1,
            20,
            "received count after the withdrawals",
        )
        self.check_advertised("after the withdrawals")

    def test_36_routes_received_from(self):
        """show bgp routes received from: with soft-reconfiguration inbound,
        also the routes an inbound filter keeps out of the RIB."""
        cli = self.vapi.cli
        b = self.s["b"]
        cmd = f"show bgp routes received from {b.ip} ipv4-unicast"
        self.assertIn(
            f"bgp peer soft-reconfiguration {b.ip} inbound",
            cli(cmd),
            "how to enable it",
        )
        cli(f"bgp peer soft-reconfiguration {b.ip} inbound")
        self.addCleanup(cli, f"bgp peer soft-reconfiguration {b.ip} " "inbound no")
        self.policy(
            "bgp prefix-list RCV seq 10 permit 100.104.1.0/24",
            f"bgp peer filter {b.ip} in prefix-list RCV",
            cleanup=(
                "bgp prefix-list RCV del",
                f"bgp peer filter {b.ip} in prefix-list none",
            ),
        )
        ok, denied = "100.104.1.0/24", "100.104.2.0/24"
        self.announce(ok, names="b")
        self.announce(denied, names="b")
        self.wait_for(
            lambda: ok in cli(cmd) and denied in cli(cmd), 20, "not in the Adj-RIB-In"
        )
        self.wait_for(lambda: "b" in self.paths(ok), 20, "permitted route")
        self.assertNotIn("b", self.paths(denied))

    # ---- message and OPEN errors (RFC 4271 6.1, 6.2) ------------------------
    def test_37_header_errors(self):
        """Bad marker, length below 19 or above 4096, a KEEPALIVE that is not
        19 long, an UPDATE or OPEN too short to be one, unknown type:
        NOTIFICATION 1/1, 1/2 or 1/3, and the session is closed."""
        b, ff = self.s["b"], "ff" * 16
        for what, msg, want in (
            ("marker", "ff" * 15 + "00" + "001304", [1, 1]),
            ("length 18", ff + "001204", [1, 2]),
            ("length 4097", ff + "100102", [1, 2]),
            ("KEEPALIVE of 20", ff + "00140400", [1, 2]),
            ("UPDATE of 22", ff + "001602000000", [1, 2]),
            ("OPEN of 28", ff + "001c01" + "00" * 9, [1, 2]),
            ("type 9", ff + "001309", [1, 3]),
        ):
            b.cmd("received", clear=True)
            b.cmd("raw", hex=msg)
            self.wait_for(
                lambda: b.cmd("received")["notifications"] == [want],
                10,
                f"{what}: no NOTIFICATION {want}: "
                f"{b.cmd('received')['notifications']}",
            )
            self.assertNotIn("Established", self.peer_row(b.ip), what)
            self.reset_peer("b", True)

    def test_38_open_errors(self):
        """OPEN with another version, another AS, BGP Identifier 0, a hold
        time of 2 or broken optional parameters: NOTIFICATION 2/1, 2/2, 2/3,
        2/6, 2/0; no session
        until the OPEN is right."""
        cli = self.vapi.cli
        b = self.s["b"]
        self.addCleanup(self.reset_peer, "b", True, open_raw=None)
        for what, bad, want in (
            ("version 3", {"version": 3}, [2, 1]),
            ("AS 65099", {"as": 65099, "params": ""}, [2, 2]),
            ("identifier 0", {"id": "0.0.0.0"}, [2, 3]),
            ("hold time 2", {"hold": 2}, [2, 6]),
            ("parameters", {"params": "020601"}, [2, 0]),
        ):
            b.cmd("config", open_raw=bad)
            cli(f"bgp peer disable {b.ip}")
            b.cmd("received", clear=True)
            cli(f"bgp peer enable {b.ip}")
            cli(f"bgp peer connect {b.ip}")
            self.wait_for(
                lambda: want in b.cmd("received")["notifications"],
                15,
                f"{what}: no NOTIFICATION {want}: "
                f"{b.cmd('received')['notifications']}",
            )
            self.assertNotIn("Established", self.peer_row(b.ip), what)

    def test_39_hold_time_negotiation(self):
        """The lower hold time of the two OPENs is used, keepalives at a
        third of it; 0 from the peer turns both timers off; the configured
        value is offered again on the next session."""
        b = self.s["b"]
        self.addCleanup(self.reset_peer, "b", True, hold=90)
        for hold, shown in ((9, "9/3"), (0, "0/0"), (90, "90/30")):
            self.reset_peer("b", True, hold=hold)
            self.wait_for(
                lambda: self.peer_row(b.ip).split()[-1] == shown,
                10,
                f"peer offers {hold}: {self.peer_row(b.ip)}",
            )
        self.assertIn("Established", self.peer_row(b.ip))

    def test_40_repeated_attributes(self):
        """RFC 7606 3.g: of a repeated attribute the first counts; a
        repeated MP_REACH or MP_UNREACH is a Malformed Attribute List
        (3/1)."""
        b, d = self.s["b"], self.s["d"]
        p = "100.105.0.0/24"
        self.announce(p, names="b", med=10, raw="80040400000014")
        self.wait_for(lambda: d.route(p), 20, "route with MED twice")
        self.assertEqual(d.route(p)["med"], 10, "the first MED counts")
        self.assertIn("Established", self.peer_row(b.ip))

        b.cmd("received", clear=True)
        self.addCleanup(self.reset_peer, "b", True)
        mp = "800f03001946" * 2
        b.cmd(
            "raw",
            hex="ff" * 16
            + "%04x" % (23 + len(mp) // 2)
            + "02"
            + "0000"
            + "%04x" % (len(mp) // 2)
            + mp,
        )
        self.wait_for(
            lambda: [3, 1] in b.cmd("received")["notifications"],
            10,
            "MP_UNREACH twice: no NOTIFICATION 3/1",
        )

    # ---- graceful restart, the other ways it ends ---------------------------
    def test_41_graceful_restart_ends(self):
        """Stale routes go when the restart time ends before the peer is
        back, and when it is back without the Forwarding State bit or
        without the address family."""
        cli = self.vapi.cli
        p = "100.106.0.0/24"
        a = self.gr_peer("a", gr={"time": 4, "afis": ["ipv4"], "fwd": True}, eor=False)
        self.addCleanup(self.reset_peer, "a", True, gr=None, refuse=False)
        self.announce(p, names="a")
        self.wait_for(lambda: p in self.fib(), 20, "installed")
        a.cmd("config", refuse=True)
        a.cmd("close")
        self.wait_for(lambda: "S" in self.paths(p).get("a", ""), 5, "stale")
        self.assertIn(p, self.fib())
        self.wait_for(lambda: p not in self.fib(), 15, "restart time over")

        for what, gr in (
            ("no Forwarding State bit", {"fwd": False}),
            ("family not listed", {"afis": []}),
        ):
            good = {"time": 120, "afis": ["ipv4"], "fwd": True}
            self.reset_peer("a", True, gr=good, refuse=False)
            a.add(p)
            self.wait_for(lambda: p in self.fib(), 20, f"{what}: installed")
            a.cmd("config", gr={**good, **gr})
            self.restart(a, [p])  # checks that it is kept while down
            self.wait_for(lambda: p not in self.fib(), 10, f"{what}: stale route kept")
            self.assertNotIn("Keeping stale routes", cli(f"show bgp peer {a.ip}"), what)

    def test_42_graceful_restart_evpn(self):
        """Graceful restart of a peer's EVPN routes: stale while it is down;
        End-of-RIB removes the one it did not send again."""
        cli = self.vapi.cli
        a = self.gr_peer("a", gr={"time": 120, "afis": ["evpn"], "fwd": True})
        blk = dict(vni=4242, start=0, count=2, vteps=["9.42.0.1"])
        self.addCleanup(a.cmd, "macs", op="del", **blk)
        a.cmd("macs", op="add", **blk)

        def rib():
            return {
                m[0]: m[1]
                for m in re.findall(
                    r" mac (\S+) .*?( stale)? age \S+$",
                    cli(f"show bgp l2vpn evpn rib peer {a.ip}"),
                    re.M,
                )
            }

        self.wait_for(lambda: len(rib()) == 2, 20, "EVPN routes")
        keep, gone = sorted(rib())
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=a.ip)
        self.assertEqual(
            (x.peer_graceful_restart, x.peer_restart_time, x.stale_evpn),
            (True, 120, False),
        )
        a.cmd("forget", macs=dict(blk, start=1, count=1))
        a.cmd("close")
        self.wait_for(
            lambda: rib() == {keep: " stale", gone: " stale"},
            10,
            "routes not kept as stale",
        )
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=a.ip)
        self.assertEqual((x.stale_evpn, x.stale_ipv4), (True, False))
        self.assertTrue(0 < x.stale_remaining <= 120)
        cli(f"bgp peer connect {a.ip}")
        a.up()
        self.wait_for(
            lambda: rib() == {keep: ""},
            20,
            "after End-of-RIB only the route sent again stays",
        )

    # ---- the rest -----------------------------------------------------------
    def test_43_rpki_rtr_version_1(self):
        """RFC 8210 version 1 with a cache that speaks it: no fallback;
        Serial Notify and Query add and withdraw VRPs."""
        cli = self.vapi.cli
        b = self.s["b"]
        v1, v2 = (["100.107.0.0", 16, 24, 65002], ["100.108.0.0", 16, 24, 65002])
        b.cmd("rtr_start", port=3325, vrps=[v1])
        self.addCleanup(cli, f"bgp rpki cache {b.ip} del")
        cli(f"bgp rpki cache {b.ip} port 3325")
        self.wait_for(
            lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "VRPs not loaded"
        )
        self.assertEqual(b.cmd("rtr_state")["versions"], [1])
        b.cmd("rtr_set", vrps=[v2])
        self.wait_for(
            lambda: "100.108.0.0" in cli("show bgp rpki vrps")
            and "100.107.0.0" not in cli("show bgp rpki vrps"),
            20,
            "Serial Notify: VRPs not updated",
        )
        self.assertIn(
            [1, 1], b.cmd("rtr_state")["queries"], "no version 1 Serial Query"
        )

    def test_44_ipv6_link_local_next_hop(self):
        """RFC 2545: a next hop of global and link-local address is kept
        whole and used through the global one; a link-local one alone
        through the interface towards the peer."""
        cli = self.vapi.cli
        b = self.s["b"]
        self.v6_setup()
        self.addCleanup(self.reset_peer, "b", True, mp=["evpn", "ipv4"])
        self.addCleanup(cli, f"bgp peer ipv6-unicast {b.ip} off")
        cli(f"bgp peer ipv6-unicast {b.ip} on")
        self.reset_peer("b", True, mp=["evpn", "ipv4", "ipv6"])
        both, ll = "2001:db8:44::/48", "2001:db8:45::/48"
        for p, nh in ((both, f"{self.V6['b']},fe80::44"), (ll, "::,fe80::45")):
            self.addCleanup(b.cmd, "ipv6", op="del", prefix=p)
            b.cmd("ipv6", op="add", prefix=p, nexthop=nh, as_path=[65002])
        self.wait_for(
            lambda: self.V6["b"] in cli(f"show ip6 fib {both}"),
            20,
            "global next hop not used",
        )
        self.assertIn("ll fe80::44", cli("show bgp ipv6"))
        self.wait_for(
            lambda: re.search(r"fe80::45 tap0", cli(f"show ip6 fib {ll}")),
            20,
            "link-local next hop not used through tap0",
        )

    def test_45_aggregator_as4(self):
        """RFC 6793 and RFC 4271 5.1.6: AS4_AGGREGATOR from a 2-octet peer
        replaces AS_TRANS, and is sent to one; ATOMIC_AGGREGATE is passed
        on."""
        b, c = self.s["b"], self.s["c"]
        self.addCleanup(self.reset_peer, "c", True)
        self.reset_peer("c", False)
        as4 = AS4.to_bytes(4, "big").hex()
        p, q = "100.109.1.0/24", "100.109.2.0/24"
        self.announce(
            p, names="c", raw="400600" "c007065ba00a000001" "c01208" + as4 + "0a000001"
        )
        self.wait_for(lambda: b.route(p), 20, "b")
        self.assertEqual(b.route(p)["aggregator"], [AS4, "10.0.0.1"])
        self.assertTrue(b.route(p)["atomic"], "ATOMIC_AGGREGATE lost")
        self.announce(q, names="a", raw="c00708" + as4 + "0a000002")
        self.wait_for(lambda: c.route(q), 20, "c")
        self.assertEqual(
            c.route(q)["aggregator"],
            [AS4, "10.0.0.2"],
            "AS4_AGGREGATOR to a 2-octet peer",
        )

    def test_46_next_hop_by_default_route(self):
        """A next hop that only VPP's built-in default (drop) covers is
        unreachable; a configured default route makes it reachable, and
        removing that route unreachable again."""
        cli = self.vapi.cli
        p = "100.110.0.0/24"
        self.announce(p, names="b", nexthop="192.0.2.77")
        self.wait_for(
            lambda: "U" in self.paths(p).get("b", ""),
            20,
            "no route at all, but the next hop is used",
        )
        self.assertNotIn(p, self.fib())
        cli("ip route add 0.0.0.0/0 via 10.39.39.3")
        self.addCleanup(
            lambda: self.fib().get("0.0.0.0/0") == {"10.39.39.3"}
            and cli("ip route del 0.0.0.0/0 via 10.39.39.3")
        )
        self.uses(p, "b", "192.0.2.77", "reachable by the default route")
        cli("ip route del 0.0.0.0/0 via 10.39.39.3")
        self.wait_for(
            lambda: "U" in self.paths(p).get("b", "") and p not in self.fib(),
            20,
            "default route gone",
        )

    def test_47_second_connection(self):
        """One TCP connection per peer: another one from the address of an
        Established peer is closed, and the session stays."""
        b = self.s["b"]
        ups = self.vapi.cli("show logging").count(f"ESTABLISHED to {b.ip}")
        self.assertEqual(self.probe(b.ip, self.VPP_IP), "closed")
        self.assertIn("Established", self.peer_row(b.ip))
        self.assertEqual(
            self.vapi.cli("show logging").count(f"ESTABLISHED to {b.ip}"),
            ups,
            "the session was reset",
        )

    def test_48_redistribute_connected(self):
        """redistribute connected: only to the peers that asked, followed
        while the session is up: interfaces up and down, loopbacks always,
        addresses added and removed; tables; with static routes."""
        cli = self.vapi.cli
        b, c = self.s["b"], self.s["c"]
        lo, tap, sub = "172.31.48.1/32", "10.39.39.0/24", "172.31.49.0/24"

        def has(sp, *want, no=()):
            self.wait_for(
                lambda: all(sp.route(p) for p in want)
                and not any(sp.route(p) for p in no),
                15,
                f"{sp.ip}: want {want}, not {no}",
            )

        ifc = cli("create loopback interface").strip()  # stays down
        self.addCleanup(cli, f"loopback delete-interface intfc {ifc}")
        cli(f"set interface ip address {ifc} {lo}")
        cli("create sub-interfaces tap0 48")
        self.addCleanup(cli, "delete sub-interface tap0.48")
        cli("set interface ip address tap0.48 172.31.49.1/24")
        self.addCleanup(cli, "set interface ip address del tap0.48 " "172.31.49.1/24")
        self.assertIsNone(c.route(lo), "announced before")
        self.addCleanup(cli, f"bgp peer redistribute {c.ip} connected no")
        cli(f"bgp peer redistribute {c.ip} connected")  # session is up
        self.assertIn("Redistribute: connected", cli(f"show bgp peer {c.ip}"))
        has(c, lo, tap, no=(sub,))
        r = c.route(lo)
        self.assertEqual(
            (r["as_path"], r["nexthop"], r["origin"]), ([65000], self.VPP_IP, 0)
        )
        self.assertFalse(b.route(lo) or b.route(tap), "b did not ask")
        self.check_advertised("connected routes")

        # Followed: up, down, another address, gone
        cli("set interface state tap0.48 up")
        has(c, sub)
        cli("set interface state tap0.48 down")
        has(c, lo, no=(sub,))
        cli(f"set interface ip address {ifc} 172.31.50.1/24")
        has(c, "172.31.50.0/24")
        cli(f"set interface ip address del {ifc} 172.31.50.1/24")
        has(c, lo, no=("172.31.50.0/24",))

        # bgp announce takes it over, for all peers, and gives it back
        with self.assertRaises(CliFailedCommandError):
            cli(f"bgp announce {lo} del")
        cli(f"bgp announce {lo} next-hop {self.VPP_IP}")
        has(b, lo)
        cli(f"bgp announce {lo} del")
        has(b, no=(lo,))
        has(c, lo)

        # An interface in another table: only while BGP has that table
        cli("ip table add 148")
        self.addCleanup(cli, "ip table del 148")
        vrf = cli("create loopback interface").strip()
        self.addCleanup(cli, f"loopback delete-interface intfc {vrf}")
        cli(f"set interface ip table {vrf} 148")
        cli(f"set interface ip address {vrf} 172.31.51.1/24")
        cli(f"set interface ip address {ifc} 172.31.52.1/24")
        has(c, "172.31.52.0/24", no=("172.31.51.0/24",))
        self.policy(
            "bgp route-map T148 route-target 65000:148 both",
            cleanup=("bgp route-map T148 del",),
        )
        cli("bgp ipv4-unicast table 148 route-map T148")
        has(c, "172.31.51.0/24")
        cli("bgp ipv4-unicast table 148 del")
        has(c, no=("172.31.51.0/24",))
        cli(f"set interface ip address del {ifc} 172.31.52.1/24")

        # Static routes to b, connected to c: neither gets the other's
        st = "100.148.0.0/24"
        cli(f"ip route add {st} via drop")
        self.addCleanup(cli, f"ip route del {st} via drop")
        self.addCleanup(cli, f"bgp peer redistribute {b.ip} static no")
        cli(f"bgp peer redistribute {b.ip} static")
        has(b, st, no=(lo, tap))
        has(c, lo, tap, no=(st,))
        cli(f"bgp peer redistribute {c.ip} static")
        has(c, lo, st)
        cli(f"bgp peer redistribute {c.ip} static no")
        has(c, lo, tap, no=(st,))
        self.check_advertised("connected and static")

        # A new session gets them; then off, with the session up
        self.reset_peer("c", True)
        has(c, lo, tap, no=(st,))
        cli(f"bgp peer redistribute {c.ip} connected no")
        has(c, no=(lo, tap))
        has(b, st)
        self.check_advertised("off")

    def test_49_evpn_imet_by_hand(self):
        """bgp evpn announce / withdraw imet: a Type 3 route with the PMSI
        attribute, without a VNI map."""
        cli = self.vapi.cli
        b = self.s["b"]

        def imet():
            return [
                r
                for r in b.cmd("received")["routes"]
                if r["afi"] == "evpn" and r["type"] == 3 and r["orig"] == "9.9.9.49"
            ]

        rt = "vni 4949 originating-ip 9.9.9.49"
        cli(f"bgp evpn announce imet {rt} next-hop 9.9.9.49")
        self.addCleanup(lambda: imet() and cli(f"bgp evpn withdraw imet {rt}"))
        self.wait_for(imet, 20, "Type 3 route not received")
        self.assertEqual(imet()[0]["nexthop"], "9.9.9.49")
        self.assertTrue(imet()[0].get("pmsi"), "no PMSI Tunnel attribute")
        cli(f"bgp evpn withdraw imet {rt}")
        self.wait_for(lambda: not imet(), 20, "not withdrawn")

    def test_50_redistribute_static(self):
        """redistribute static: only to the peers that asked, followed while
        the session is up: routes added, removed, replaced, unusable and
        usable again, hidden by a connected subnet; CLI and API; drop routes
        but no default route; a learned route for the same prefix; tables."""
        cli = self.vapi.cli
        a, b, c, e = (self.s[n] for n in "abce")
        via = f"via {b.ip}"

        def has(sp, *want, no=()):
            self.wait_for(
                lambda: all(sp.route(p) for p in want)
                and not any(sp.route(p) for p in no),
                15,
                f"{sp.ip}: want {want}, not {no}",
            )

        def add(p, how=via):
            cli(f"ip route add {p} {how}")
            self.addCleanup(cli, f"ip route del {p}")

        net = "100.150.%d.0/24"
        add(net % 0)
        add(net % 1, "via drop")
        add(net % 2, "via 100.159.9.9")  # next hop not reachable
        self.addCleanup(cli, f"bgp peer redistribute {c.ip} static no")
        cli(f"bgp peer redistribute {c.ip} static")  # session is up
        has(c, net % 0, net % 1, no=(net % 2,))
        r = c.route(net % 0)
        self.assertEqual(
            (r["as_path"], r["nexthop"], r["origin"]), ([65000], self.VPP_IP, 2)
        )
        self.assertIn("Redistribute: static", cli(f"show bgp peer {c.ip}"))
        self.assertIsNone(b.route(net % 0), "b did not ask")
        self.check_advertised("static routes")

        # The default route: not announced, but a way to a next hop
        cli(f"ip route add 0.0.0.0/0 {via}")
        has(c, net % 2, no=("0.0.0.0/0",))
        cli("ip route del 0.0.0.0/0")
        has(c, no=(net % 2, "0.0.0.0/0"))

        # Added, replaced within the same second, next hop found and lost
        add(net % 3)
        has(c, net % 3)
        cli(f"ip route del {net % 3}")
        cli(f"ip route add {net % 4} {via}")
        self.addCleanup(cli, f"ip route del {net % 4}")
        has(c, net % 4, no=(net % 3,))
        add("100.159.9.0/24")
        has(c, net % 2, "100.159.9.0/24")
        cli("ip route del 100.159.9.0/24")
        has(c, no=(net % 2, "100.159.9.0/24"))

        # By API
        rt = VppIpRoute(
            self, "100.150.5.0", 24, [VppRoutePath(b.ip, 0xFFFFFFFF)], register=False
        )
        rt.add_vpp_config()
        has(c, net % 5)
        rt.remove_vpp_config()
        has(c, no=(net % 5,))

        # An interface with that subnet: connected now, not static
        ifc = cli("create loopback interface").strip()
        self.addCleanup(cli, f"loopback delete-interface intfc {ifc}")
        cli(f"set interface state {ifc} up")
        cli(f"set interface ip address {ifc} 100.150.4.1/24")
        has(c, no=(net % 4,))
        cli(f"set interface ip address del {ifc} 100.150.4.1/24")
        has(c, net % 4)

        # Also learned from a: c has ours, b and e keep a's
        self.announce(net % 0, names="a")
        self.wait_for(
            lambda: b.route(net % 0) and e.route(net % 0), 15, "b and e: a's route"
        )
        self.assertEqual(b.route(net % 0)["as_path"][-1], 4200000001)
        self.assertEqual(c.route(net % 0)["as_path"], [65000])
        self.check_advertised("static and learned")
        cli(f"ip route del {net % 0}")
        self.wait_for(
            lambda: (c.route(net % 0) or {"as_path": []})["as_path"][-1:]
            == [4200000001],
            15,
            "c: a's route",
        )
        self.check_advertised("learned only")
        cli(f"ip route add {net % 0} {via}")
        self.wait_for(
            lambda: c.route(net % 0)["as_path"] == [65000],
            15,
            "c: the static route again",
        )
        self.assertEqual(b.route(net % 0)["as_path"][-1], 4200000001)

        # bgp announce takes it over, for all peers, and gives it back
        with self.assertRaises(CliFailedCommandError):
            cli(f"bgp announce {net % 1} del")
        cli(f"bgp announce {net % 1} next-hop {self.VPP_IP}")
        has(b, net % 1)
        cli(f"bgp announce {net % 1} del")
        has(b, no=(net % 1,))
        has(c, net % 1)

        # A table: only while it is configured for BGP
        cli("ip table add 150")
        self.addCleanup(cli, "ip table del 150")
        cli("ip route add 100.151.0.0/24 table 150 via drop")
        self.addCleanup(cli, "ip route del 100.151.0.0/24 table 150 via drop")
        self.policy(
            "bgp route-map T150 route-target 65000:150 both",
            cleanup=("bgp route-map T150 del",),
        )
        cli("bgp ipv4-unicast table 150 route-map T150")
        has(c, "100.151.0.0/24")
        cli("bgp ipv4-unicast table 150 del")
        has(c, no=("100.151.0.0/24",))

        # A new session gets them; then off, with the session up
        self.reset_peer("c", True)
        has(c, net % 0, net % 1, net % 4)
        cli(f"bgp peer redistribute {c.ip} static no")
        has(c, net % 0, no=(net % 1, net % 4))
        self.assertEqual(c.route(net % 0)["as_path"][-1], 4200000001)
        self.check_advertised("off")
        self.assertNotIn("Incomplete", cli("show bgp routes ipv4-unicast"))

    def test_51_redistribute_static_add_path(self):
        """redistribute static with ADD-PATH peers: the one that asked has
        our route, the other one every learned path."""
        cli = self.vapi.cli
        b, c = self.s["b"], self.s["c"]
        p = "100.152.0.0/24"
        for n in "bc":
            ip = self.s[n].ip
            self.addCleanup(self.reset_peer, n, True, add_path_ipv4=0)
            self.addCleanup(cli, f"bgp peer add-path {ip} ipv4-unicast disable")
            cli(f"bgp peer add-path {ip} ipv4-unicast send")
            self.reset_peer(n, True, add_path_ipv4=1)
        self.announce(p, names="a")

        def ids(sp):
            return sorted(
                i for q, i in self.has_from_vpp("b" if sp is b else "c") if q == p
            )

        self.wait_for(
            lambda: len(ids(b)) == 1 and len(ids(c)) == 1, 15, "the learned path"
        )
        learned = ids(b)
        self.assertNotEqual(learned, [0])
        self.addCleanup(cli, f"bgp peer redistribute {c.ip} static no")
        cli(f"bgp peer redistribute {c.ip} static")
        cli(f"ip route add {p} via {b.ip}")
        self.addCleanup(lambda: p in cli("show ip fib") and cli(f"ip route del {p}"))
        self.wait_for(lambda: ids(c) == [0], 15, f"c: ours only {ids(c)}")
        self.assertEqual(ids(b), learned)
        self.check_advertised("static", "bc")
        cli(f"ip route del {p}")
        self.wait_for(lambda: ids(c) == learned, 15, "c: the learned path")
        self.check_advertised("learned", "bc")

    # ---- route-policy -------------------------------------------------------
    def policy(self, *cmds, cleanup=()):
        for c in cmds:
            self.vapi.cli(c)
        for c in cleanup:
            self.addCleanup(self.vapi.cli, c)

    def test_16_route_policy_in(self):
        """Inbound route-policy: entries in order, matches on AS path and
        prefix-list, sets LOCAL_PREF, MED and communities, or denies."""
        b, d = self.s["b"], self.s["d"]
        self.policy(
            "bgp as-path-list ONLY_B seq 10 permit ^65002$",
            "bgp prefix-list DROP seq 10 permit 100.85.9.0/24",
            "bgp route-policy RIN seq 10 permit match as-path-list ONLY_B "
            "set local-pref 300 set community add 65000:1",
            "bgp route-policy RIN seq 20 deny match prefix-list DROP",
            "bgp route-policy RIN seq 30 permit set med 77",
            f"bgp peer filter {b.ip} in route-policy RIN",
            cleanup=(
                f"bgp peer filter {b.ip} in route-policy none",
                "bgp route-policy RIN del",
                "bgp prefix-list DROP del",
                "bgp as-path-list ONLY_B del",
            ),
        )
        p1, p2, p3 = "100.85.1.0/24", "100.85.2.0/24", "100.85.9.0/24"
        self.announce(p1, names="b")
        self.announce(p2, names="b", as_path=[65002, 65010])
        self.announce(p3, names="b", as_path=[65002, 65010])
        self.wait_for(
            lambda: self.rib_path(p1, "b") and self.rib_path(p2, "b"),
            20,
            "routes from b",
        )
        self.assertEqual(self.rib_path(p1, "b").split()[3], "300", "set local-pref")
        self.assertEqual(self.rib_path(p2, "b").split()[6], "77", "set med")
        self.assertIsNone(self.rib_path(p3, "b"), "denied route stored")
        self.wait_for(lambda: d.route(p1), 20, "iBGP d hears p1")
        r = d.route(p1)
        self.assertEqual(r["local_pref"], 300)
        self.assertIn("65000:1", r["communities"] or [])
        self.assertIn("route-policy RIN", self.vapi.cli("show bgp policy"))

    def test_17_route_policy_out(self):
        """Outbound route-policy: prepend, MED to eBGP, community removal;
        deny by AS path; the rest unchanged."""
        a, b, c, d = (self.s[n] for n in "abcd")
        self.policy(
            "bgp prefix-list ONE seq 10 permit 100.86.1.0/24",
            f"bgp as-path-list FROM_A seq 10 permit _{AS4}_",
            "bgp route-policy ROUT seq 10 permit match prefix-list ONE "
            "set as-path prepend 65000 2 set med 50 set community none",
            "bgp route-policy ROUT seq 20 deny match as-path-list FROM_A",
            "bgp route-policy ROUT seq 30 permit",
            f"bgp peer filter {c.ip} out route-policy ROUT",
            cleanup=(
                f"bgp peer filter {c.ip} out route-policy none",
                "bgp route-policy ROUT del",
                "bgp prefix-list ONE del",
                "bgp as-path-list FROM_A del",
            ),
        )
        p1, p2, p3 = "100.86.1.0/24", "100.86.2.0/24", "100.86.3.0/24"
        self.announce(p1, names="a", communities=["65001:5"])
        self.announce(p2, names="a")
        self.announce(p3, names="b")
        self.wait_for(lambda: c.route(p1) and c.route(p3), 20, "c hears")
        r = c.route(p1)
        self.assertEqual(r["as_path"], [65000, 65000, 65000, AS4], "prepend")
        self.assertEqual(r["med"], 50, "set med")
        self.assertFalse(r["communities"], "set community none")
        self.assertEqual(c.route(p3)["as_path"], [65000, 65002])
        self.wait_for(lambda: d.route(p2), 20, "d hears p2")
        self.assertIsNone(c.route(p2), "denied by AS path, still sent")
        self.vapi.cli(f"bgp peer filter {c.ip} out route-policy none")
        self.wait_for(lambda: c.route(p2), 20, "policy removed: not sent")

    def test_52_settings_by_api(self):
        """The binary API on live sessions: redistribution, a route-policy
        with its lists, a filter, shutdown with a message."""
        v = self.vapi
        a, c = self.s["a"], self.s["c"]
        net = "100.152.%d.0/24"
        v.cli(f"ip route add {net % 0} via drop")
        self.addCleanup(v.cli, f"ip route del {net % 0} via drop")
        self.addCleanup(v.bgp_peer_set_redistribute, remote_addr=c.ip)
        v.bgp_peer_set_redistribute(remote_addr=c.ip, connected=1, static_routes=1)
        self.wait_for(
            lambda: c.route(net % 0) and c.route("10.39.39.0/24"),
            15,
            "redistributed by API",
        )
        v.bgp_peer_set_redistribute(remote_addr=c.ip, static_routes=1)
        self.wait_for(
            lambda: not c.route("10.39.39.0/24"), 15, "connected not withdrawn"
        )
        self.assertTrue(c.route(net % 0))

        for p in (1, 2):
            self.announce(net % p, names="a", communities=["65001:5"])
        self.wait_for(lambda: c.route(net % 1) and c.route(net % 2), 20, "c hears")
        v.bgp_prefix_list_entry_add_del(
            is_add=1, name="APIPL", seq=10, permit=1, prefix=net % 1
        )
        v.bgp_community_list_entry_add_del(
            is_add=1,
            name="APICL",
            seq=10,
            permit=1,
            n_communities=1,
            communities=[(65001 << 16) | 5],
        )
        v.bgp_route_policy_entry_add_del(
            is_add=1,
            entry=dict(
                name="APIRP",
                seq=10,
                permit=1,
                match_prefix_list="APIPL",
                match_community_list="APICL",
                set_med=1,
                med=77,
                prepend_as=65000,
                prepend_count=2,
                n_communities=2,
                communities=[
                    dict(community=(65000 << 16) | 9, remove=0),
                    dict(community=(65001 << 16) | 5, remove=1),
                ],
            ),
        )
        for t, n in ((0, "APIPL"), (1, "APICL"), (3, "APIRP")):
            self.addCleanup(v.bgp_policy_del, type=t, name=n)
        self.addCleanup(v.bgp_peer_set_filter, remote_addr=c.ip, type=3)
        v.bgp_peer_set_filter(remote_addr=c.ip, type=3, name="APIRP")
        self.wait_for(
            lambda: not c.route(net % 2) and (c.route(net % 1) or {}).get("med") == 77,
            20,
            "route-policy by API",
        )
        r = c.route(net % 1)
        self.assertEqual(r["as_path"], [65000] * 3 + [AS4])
        self.assertEqual(r["communities"], ["65000:9"])
        v.bgp_peer_set_filter(remote_addr=c.ip, type=3)
        self.wait_for(lambda: c.route(net % 2), 20, "filter removed")

        n = c.sessions()
        v.bgp_peer_clear(remote_addr=c.ip, message="reset by API")
        self.wait_for(
            lambda: v.bgp_peer_stats_dump(remote_addr=c.ip)[0].shutdown_sent
            == "reset by API",
            10,
            "message of a reset",
        )
        c.up(after=n)
        n = c.sessions()
        v.bgp_peer_enable_disable(remote_addr=c.ip, enable=0, message="by API")
        self.assertEqual(
            v.bgp_peer_stats_dump(remote_addr=c.ip)[0].shutdown_sent, "by API"
        )
        self.wait_for(
            lambda: "Established" not in self.peer_row(c.ip), 10, "c still up"
        )
        v.bgp_peer_enable_disable(remote_addr=c.ip, enable=1)
        c.up(after=n)

    # ---- helpers ----------------------------------------------------------
    def uses(self, prefix, name, nh, msg):
        """name's path is best and in the FIB, via next hop nh."""

        def ok():
            fl = self.paths(prefix).get(name, "")
            return (
                "B" in fl
                and "F" in fl
                and "U" not in fl
                and self.fib().get(prefix) == {nh}
            )

        self.wait_for(
            ok,
            20,
            f"{msg}: {prefix} via {name} ({nh}); RIB "
            f"{self.paths(prefix)}, FIB {self.fib().get(prefix)}",
        )

    def peer_row(self, ip):
        for line in self.vapi.cli("show bgp peers").splitlines():
            if line.split()[:1] == [ip]:
                return line
        return ""

    def reconnect(self, name):
        sp = self.s[name]
        sp.withdraw("100.76.0.0/24")
        self.vapi.cli(f"bgp peer disable {sp.ip}")
        n = sp.sessions()
        self.vapi.cli(f"bgp peer enable {sp.ip}")
        sp.up(after=n)

    def test_53_update_errors_and_identifier(self):
        """UPDATE lengths that do not fit: 3/1; NLRI that cannot be parsed
        (also withdrawn): 3/10 (RFC 7606 5.3); an optional attribute with
        wrong flags withdraws the routes (RFC 7606 3.c), MP_UNREACH with
        wrong flags is 3/1; an internal peer with our BGP Identifier: 2/3
        (RFC 6286)."""
        cli = self.vapi.cli
        a, b, d = self.s["a"], self.s["b"], self.s["d"]
        ff = "ff" * 16
        self.addCleanup(self.reset_peer, "b", True)
        for what, msg, want in (
            ("withdrawn length 5", ff + "00170200050000", [3, 1]),
            ("attribute length 5", ff + "00170200000005", [3, 1]),
            ("withdrawn /33", ff + "001902000221000000", [3, 10]),
            ("MP_UNREACH flags 0xc0", ff + "001d0200000006c00f03001946", [3, 1]),
        ):
            b.cmd("received", clear=True)
            b.cmd("raw", hex=msg)
            self.wait_for(
                lambda: want in b.cmd("received")["notifications"],
                10,
                f"{what}: no NOTIFICATION {want}: "
                f"{b.cmd('received')['notifications']}",
            )
            self.reset_peer("b", True)

        for i, (what, raw) in enumerate(
            (
                ("MED flags 0xc0", "c0040400000001"),
                ("communities flags 0x80", "800804fde80001"),
            )
        ):
            p = f"100.106.{i}.0/24"
            self.announce(p, names="a")
            self.wait_for(lambda: "a" in self.paths(p), 20, f"{what}: good")
            a.add(p, raw=raw)  # replaces it
            self.wait_for(
                lambda: "a" not in self.paths(p), 20, f"{what}: not withdrawn"
            )
            self.assertIn("Established", self.peer_row(a.ip), what)

        self.addCleanup(self.reset_peer, "d", True, open_raw=None)
        d.cmd("config", open_raw={"id": "9.9.9.39"})
        cli(f"bgp peer disable {d.ip}")
        d.cmd("received", clear=True)
        cli(f"bgp peer enable {d.ip}")
        cli(f"bgp peer connect {d.ip}")
        self.wait_for(
            lambda: [2, 3] in d.cmd("received")["notifications"],
            15,
            "iBGP peer with our identifier: no NOTIFICATION "
            f"2/3: {d.cmd('received')['notifications']}",
        )
        self.assertNotIn("Established", self.peer_row(d.ip))

    def test_54_path_loops(self):
        """AS_PATH loops: our AS in a set, and our global AS from a peer
        that has its own local-as (the path went through us) are loops;
        the same path is accepted again once allowas-in allows it."""
        cli = self.vapi.cli
        c = self.s["c"]
        self.announce("100.92.1.0/24", names="c", as_path=[65003, [65000]])
        self.announce("100.92.9.0/24", names="c", as_path=[65003])
        self.wait_for(lambda: "c" in self.paths("100.92.9.0/24"), 20, "ok")
        self.assertNotIn(
            "c", self.paths("100.92.1.0/24"), "our AS in an AS_SET is a loop"
        )

        self.addCleanup(self.reset_peer, "c", True)
        self.addCleanup(cli, f"bgp peer local-as {c.ip} none")
        cli(f"bgp peer local-as {c.ip} 64700")
        self.reset_peer("c", True)
        self.announce("100.92.2.0/24", names="c", as_path=[65003, 65000])
        self.announce("100.92.3.0/24", names="c", as_path=[65003, 64700])
        self.announce("100.92.8.0/24", names="c", as_path=[65003])
        self.wait_for(lambda: "c" in self.paths("100.92.8.0/24"), 20, "ok")
        self.assertNotIn(
            "c",
            self.paths("100.92.2.0/24"),
            "our global AS from a local-as peer is a loop",
        )
        self.assertNotIn(
            "c", self.paths("100.92.3.0/24"), "the peer's local-as is a loop"
        )

    # ---- IPv6 parity: route reflection, ECMP, RPKI ---------------------------
    def v6_peers(self, names):
        """IPv6 unicast negotiated with these peers, until the test ends"""
        cli = self.vapi.cli
        self.v6_setup()
        for n in names:
            self.addCleanup(self.reset_peer, n, True, mp=["evpn", "ipv4"])
            self.addCleanup(cli, f"bgp peer ipv6-unicast {self.s[n].ip} off")
            cli(f"bgp peer ipv6-unicast {self.s[n].ip} on")
            self.reset_peer(n, True, mp=["evpn", "ipv4", "ipv6"])

    def add6(self, n, prefix, **kw):
        self.addCleanup(self.s[n].cmd, "ipv6", op="del", prefix=prefix)
        kw.setdefault("nexthop", self.V6[n])
        kw.setdefault(
            "as_path", [] if self.PEERS[n][1] == 65000 else [self.PEERS[n][1]]
        )
        self.s[n].cmd("ipv6", op="add", prefix=prefix, **kw)

    def paths6(self, prefix):
        """{peer name: flags} of the prefix in "show bgp ipv6"."""
        names = {v[0]: k for k, v in self.PEERS.items()}
        out = {}
        for line in self.vapi.cli("show bgp ipv6").splitlines():
            f = line.split()
            if len(f) > 5 and f[0] == prefix and f[5] in names:
                out[names[f[5]]] = f[4]
        return out

    def fib6_nhs(self, prefix):
        """Next hops of the prefix in the IPv6 FIB, as peer names"""
        names = {v: k for k, v in self.V6.items()}
        for r in self.vapi.ip_route_dump(0, True):
            if str(r.route.prefix) == prefix:
                return {
                    names.get(str(x.nh.address.ip6), str(x.nh.address.ip6))
                    for x in r.route.paths[: r.route.n_paths]
                }
        return set()

    def test_55_ipv6_route_reflection(self):
        """RFC 4456 for IPv6 unicast, as for IPv4 (test_14, test_15): iBGP
        routes are reflected to and from clients with ORIGINATOR_ID and
        CLUSTER_LIST, never to eBGP; reflection loops are ignored;
        ORIGINATOR_ID stands in for the BGP identifier, then the shorter
        CLUSTER_LIST wins."""
        cli = self.vapi.cli
        b, d, e = self.s["b"], self.s["d"], self.s["e"]
        self.v6_peers("bde")
        p, q = "2001:db8:55:1::/64", "2001:db8:55:2::/64"
        self.add6("d", p)
        self.wait_for(lambda: self.route6("b", p), 20, "eBGP b hears d's route")
        self.assertIsNone(self.route6("e", p), "split horizon: e heard it")

        cli(f"bgp peer route-reflector-client {d.ip} on")
        self.addCleanup(cli, f"bgp peer route-reflector-client {d.ip} off")
        self.wait_for(lambda: self.route6("e", p), 20, "client route not reflected")
        r = self.route6("e", p)
        self.assertEqual(r["other"].get("9"), [0x80, "01000001"], "ORIGINATOR_ID = d")
        self.assertEqual(r["other"].get("10"), [0x80, self.RID], "CLUSTER_LIST")
        self.assertEqual(r["nexthop"], self.V6["d"], "reflected: next hop unchanged")
        self.assertNotIn("9", self.route6("b", p)["other"], "ORIGINATOR_ID to eBGP")
        self.assertNotIn("10", self.route6("b", p)["other"], "CLUSTER_LIST to eBGP")

        self.add6("e", q)  # non-client -> client
        self.wait_for(lambda: self.route6("d", q), 20, "not reflected to the client")
        self.assertEqual(self.route6("d", q)["other"].get("9"), [0x80, "01000002"])

        # Loops: our router-id as ORIGINATOR_ID, our cluster ID in the list
        l1, l2, ok = (
            "2001:db8:55:11::/64",
            "2001:db8:55:12::/64",
            "2001:db8:55:13::/64",
        )
        self.add6("d", l1, raw="800904" + self.RID)
        self.add6("d", l2, raw="800a04" + self.RID)
        self.add6("d", ok)
        self.wait_for(lambda: "d" in self.paths6(ok), 20, "plain route")
        self.assertNotIn("d", self.paths6(l1), "own ORIGINATOR_ID accepted")
        self.assertNotIn("d", self.paths6(l2), "own cluster ID accepted")

        # d (1.0.0.1) wins on BGP identifier, unless its ORIGINATOR_ID is
        # higher than e's; with the same ORIGINATOR_ID the shorter list wins
        x = "2001:db8:55:4::/64"
        self.add6("d", x)
        self.add6("e", x)
        self.wait_for(lambda: "B" in self.paths6(x).get("d", ""), 20, "d best")
        self.add6("d", x, raw="80090409090909")
        self.wait_for(
            lambda: "B" in self.paths6(x).get("e", ""),
            20,
            "ORIGINATOR_ID not used as the BGP identifier",
        )
        self.add6("d", x, raw="8009040a0a0a0a" + "800a04" + "01010101")
        self.add6("e", x, raw="8009040a0a0a0a" + "800a08" + "0101010102020202")
        self.wait_for(
            lambda: "B" in self.paths6(x).get("d", ""),
            20,
            "shorter CLUSTER_LIST not preferred",
        )
        self.assertIn("shorter cluster list", cli(f"show bgp ipv6 {x} detail"))

        cli(f"bgp peer route-reflector-client {d.ip} off")
        self.wait_for(
            lambda: not self.route6("e", p), 20, "withdrawn when not a client"
        )

    def test_56_ipv6_ecmp(self):
        """bgp ipv6-unicast maximum-paths: equal paths (same LOCAL_PREF, AS
        path length, origin, neighbouring AS and MED, both internal or both
        external) go in the FIB with the best; relax allows different
        neighbouring ASes. CLI, startup line, API and show output."""
        cli, v = self.vapi.cli, self.vapi
        self.v6_peers("bcde")
        self.addCleanup(cli, "bgp ipv6-unicast maximum-paths 1")
        p, q = "2001:db8:56:1::/64", "2001:db8:56:2::/64"
        self.add6("d", p)  # iBGP, neighbouring AS none
        self.add6("e", p)
        self.add6("b", q)  # eBGP 65002 / 65003
        self.add6("c", q)
        self.wait_for(
            lambda: len(self.paths6(p)) == 2 and len(self.paths6(q)) == 2,
            20,
            "the paths",
        )
        self.assertEqual(len(self.fib6_nhs(p)), 1, "ECMP while maximum-paths 1")

        cli("bgp ipv6-unicast maximum-paths 2")
        self.wait_for(
            lambda: self.fib6_nhs(p) == {"d", "e"},
            20,
            lambda: f"ECMP for p: {self.fib6_nhs(p)}",
        )
        self.assertEqual(sorted(self.paths6(p).values()), ["VBF", "VMF"])
        self.assertEqual(
            len(self.fib6_nhs(q)),
            1,
            "different neighbouring ASes combined without relax",
        )
        self.assertIn("maximum-paths 2)", cli("show bgp ipv6"))
        self.assertIn(
            "multipath, in the FIB with the best path", cli(f"show bgp ipv6 {p} detail")
        )
        mp = [
            x
            for x in v.bgp_route_dump(afi_safi=2, use_prefix=True, prefix=p)
            if x.multipath
        ]
        self.assertEqual(len(mp), 1, "API: one multipath")
        c = v.bgp_get_config()
        self.assertEqual((c.ipv6_max_paths, c.ipv6_multipath_relax), (2, False))

        v.bgp_set_max_paths(afi_safi=2, max_paths=2, relax=True)
        self.wait_for(
            lambda: self.fib6_nhs(q) == {"b", "c"},
            20,
            lambda: f"relax: {self.fib6_nhs(q)}",
        )
        self.assertTrue(v.bgp_get_config().ipv6_multipath_relax)

        # A path worse on AS path length is not combined
        self.add6("c", q, as_path=[65003, 65010])
        self.wait_for(
            lambda: self.fib6_nhs(q) == {"b"}, 20, "a longer AS path combined"
        )

        with self.assertRaisesRegex(CliFailedCommandError, "1 to 64"):
            cli("bgp ipv6-unicast maximum-paths 0")
        cli("bgp ipv6-unicast maximum-paths 1")
        self.wait_for(
            lambda: len(self.fib6_nhs(p)) == 1, 20, "ECMP stays after maximum-paths 1"
        )

    def test_57_ipv6_rpki(self):
        """RFC 6811 for IPv6: static IPv6 ROAs and IPv6 Prefix PDUs from an
        RPKI-RTR cache (RFC 8210 5.7); the R/I flags; reject-invalid;
        route-policy match rpki for IPv6; the IPv6 API messages."""
        cli, v = self.vapi.cli, self.vapi
        b, c, d = (self.s[n] for n in "bcd")
        self.v6_peers("bcd")
        self.addCleanup(cli, "bgp rpki reject-invalid off")
        roa = "bgp rpki roa 2001:db8:70::/48 max-length 56 origin-as 65002"
        self.addCleanup(
            lambda: (
                cli(roa + " del")
                if "2001:db8:70::" in cli("show bgp rpki vrps")
                else None
            )
        )
        cli(roa)
        d.cmd("rtr_start", port=3326, vrps=[["2001:db8:71::", 48, 56, 65003]])
        self.addCleanup(
            lambda: (
                cli(f"bgp rpki cache {d.ip} del")
                if "cache" in cli("show bgp rpki")
                else None
            )
        )
        cli(f"bgp rpki cache {d.ip} port 3326")
        self.wait_for(
            lambda: "2001:db8:71::/48-56 AS 65003" in cli("show bgp rpki vrps"),
            20,
            lambda: "IPv6 VRP from the cache:\n"
            + cli("show bgp rpki vrps")
            + "\n"
            + str(d.cmd("rtr_state")),
        )
        self.assertIn("1 IPv6 prefix PDUs", cli("show bgp rpki"))

        valid, valid2, inv, longer, nf = (
            "2001:db8:70:100::/56",
            "2001:db8:71:100::/56",
            "2001:db8:70:200::/56",
            "2001:db8:70:300::/64",
            "2001:db8:72:100::/56",
        )
        self.add6("b", valid)  # 65002: ROA
        self.add6("c", valid2)  # 65003: the cache's VRP
        self.add6("c", inv)  # 65003, ROA says 65002
        self.add6("b", longer)  # longer than max-length
        self.add6("b", nf)
        self.wait_for(
            lambda: all(self.paths6(x) for x in (valid, valid2, inv, longer, nf)),
            20,
            "routes",
        )
        fl = {
            x: "".join(self.paths6(x).values())
            for x in (valid, valid2, inv, longer, nf)
        }
        self.assertIn("R", fl[valid])
        self.assertIn("R", fl[valid2], "cache VRP not used")
        self.assertIn("I", fl[inv])
        self.assertIn("I", fl[longer], "longer than max-length")
        self.assertFalse(set("RI") & set(fl[nf]))
        self.assertIn(
            "valid",
            cli("show bgp rpki validate 2001:db8:70:100::/56 " "origin-as 65002"),
        )
        self.assertIn(
            "invalid",
            cli("show bgp rpki validate 2001:db8:70:100::/56 " "origin-as 65009"),
        )
        # rpki: 1 not found, 2 valid, 3 invalid
        for pfx, asn, want in ((valid, 65002, 2), (inv, 65003, 3), (nf, 65002, 1)):
            self.assertEqual(
                v.bgp_rpki_validate(prefix=pfx, origin_as=asn).state, want, pfx
            )
        (x,) = v.bgp_route_dump(afi_safi=2, use_prefix=True, prefix=inv)
        self.assertEqual(x.rpki, 3)
        self.assertEqual(
            {(str(r.prefix), r.max_length, r.origin_as) for r in v.bgp_rpki_roa_dump()},
            {("2001:db8:70::/48", 56, 65002)},
        )
        self.assertEqual(
            {(str(r.prefix), str(r.cache)) for r in v.bgp_rpki_vrp_dump()},
            {("2001:db8:70::/48", "0.0.0.0"), ("2001:db8:71::/48", d.ip)},
        )
        self.wait_for(lambda: self.route6("d", inv), 20, "invalid sent (reject off)")

        cli("bgp rpki reject-invalid on")
        self.wait_for(
            lambda: not self.route6("d", inv) and not self.route6("d", longer),
            20,
            "invalid paths still used",
        )
        self.assertFalse(self.fib6_nhs(inv), "invalid path in the FIB")
        self.assertIn(
            "RPKI invalid, and reject-invalid is on", cli(f"show bgp ipv6 {inv} detail")
        )
        self.assertTrue(self.route6("d", valid) and self.route6("d", nf))
        cli("bgp rpki reject-invalid off")
        self.wait_for(lambda: self.route6("d", inv), 20, "invalid not used again")

        # The ROA goes: inv and longer are not found
        v.bgp_rpki_roa_add_del(
            is_add=False, prefix="2001:db8:70::/48", max_length=56, origin_as=65002
        )
        self.wait_for(
            lambda: not set("RI") & set("".join(self.paths6(inv).values())),
            20,
            "not revalidated without the ROA",
        )
        v.bgp_rpki_roa_add_del(
            is_add=True, prefix="2001:db8:70::/48", max_length=56, origin_as=65002
        )
        self.wait_for(
            lambda: "I" in "".join(self.paths6(inv).values()), 20, "API ROA not applied"
        )

        # route-policy match rpki invalid, on IPv6 input from c
        self.policy(
            "bgp route-policy RPK6 seq 10 deny match rpki invalid",
            "bgp route-policy RPK6 seq 20 permit",
            f"bgp peer filter {c.ip} ipv6-unicast in route-policy RPK6",
            cleanup=(
                f"bgp peer filter {c.ip} ipv6-unicast in route-policy none",
                "bgp route-policy RPK6 del",
            ),
        )
        self.wait_for(
            lambda: "c" not in self.paths6(inv),
            20,
            "match rpki invalid did not deny the IPv6 route",
        )
        self.assertIn("c", self.paths6(valid2))

    def test_58_ipv6_add_path(self):
        """RFC 7911 for IPv6 unicast, as test_19 for IPv4: two paths from one
        peer (path IDs in MP_REACH/MP_UNREACH) are both kept; a peer with
        ADD-PATH receive gets every path with its own path ID, and loses one
        by path ID; a peer without ADD-PATH gets the best path only."""
        cli, v = self.vapi.cli, self.vapi
        b, c, d = (self.s[n] for n in "bcd")
        self.v6_peers("bcd")
        for n in "bc":
            self.addCleanup(
                cli, f"bgp peer add-path {self.s[n].ip} " "ipv6-unicast disable"
            )
        cli(f"bgp peer add-path {b.ip} ipv6-unicast receive")
        v.bgp_peer_set_add_path(remote_addr=c.ip, afi_safi=2, add_path=2)
        v6 = ["evpn", "ipv4", "ipv6"]
        self.reset_peer("b", True, mp=v6, add_path_ipv6=2)
        self.reset_peer("c", True, mp=v6, add_path_ipv6=1)
        self.addCleanup(self.reset_peer, "b", True, add_path_ipv6=0)
        self.addCleanup(self.reset_peer, "c", True, add_path_ipv6=0)
        self.assertIn("ADD-PATH ipv6-unicast: rx yes", cli(f"show bgp peer {b.ip}"))
        self.assertIn(
            "ADD-PATH ipv6-unicast: rx no, tx yes", cli(f"show bgp peer {c.ip}")
        )
        self.assertTrue(b.cmd("received")["negotiated"]["add_path6_tx"])
        self.assertTrue(c.cmd("received")["negotiated"]["add_path6_rx"])
        self.assertEqual(v.bgp_peer_config_dump(remote_addr=c.ip)[0].add_path_ipv6, 2)
        (st,) = [x for x in v.bgp_peer_stats_dump() if str(x.remote_addr) == c.ip]
        self.assertEqual((st.add_path_ipv6_rx, st.add_path_ipv6_tx), (False, True))

        p = "2001:db8:58::/48"
        for pid, path in ((1, [65002]), (2, [65002, 65010])):
            self.addCleanup(b.cmd, "ipv6", op="del", prefix=p, path_id=pid)
            b.cmd(
                "ipv6",
                op="add",
                prefix=p,
                nexthop=self.V6["b"],
                as_path=path,
                path_id=pid,
            )

        def ids():
            return {
                x.path_id
                for x in v.bgp_route_dump(afi_safi=2, use_prefix=True, prefix=p)
            }

        def c_paths():
            return sorted(
                (r["path_id"], tuple(r["as_path"]))
                for r in c.cmd("received")["routes"]
                if r["afi"] == "ipv6" and r["prefix"] == p
            )

        self.wait_for(
            lambda: set(ids()) == {1, 2},
            20,
            lambda: f"VPP does not keep both paths from b: {ids()}\n"
            + cli(f"show bgp ipv6 {p}"),
        )
        self.assertIn("id:2", cli(f"show bgp ipv6 {p}"))
        self.wait_for(
            lambda: len(c_paths()) == 2,
            20,
            lambda: f"c (ADD-PATH) should get both paths: {c_paths()}",
        )
        cp = c_paths()
        self.assertNotEqual(cp[0][0], cp[1][0], "same path ID twice")
        self.assertEqual(
            sorted(x[1] for x in cp), [(65000, 65002), (65000, 65002, 65010)]
        )
        # d is iBGP: no AS of ours prepended
        self.wait_for(
            lambda: (self.route6("d", p) or {}).get("as_path") == [65002],
            20,
            lambda: "d (no ADD-PATH): the best path: " f"{self.route6('d', p)}",
        )
        self.assertEqual(
            len([r for r in d.cmd("received")["routes"] if r.get("prefix") == p]), 1
        )

        b.cmd("ipv6", op="del", prefix=p, path_id=1)
        self.wait_for(
            lambda: set(ids()) == {2},
            20,
            lambda: f"path ID 1 not withdrawn alone: {ids()}",
        )
        self.wait_for(
            lambda: [x[1] for x in c_paths()] == [(65000, 65002, 65010)],
            20,
            lambda: f"c should have only path 2 now: {c_paths()}",
        )
        self.wait_for(
            lambda: (self.route6("d", p) or {}).get("as_path") == [65002, 65010],
            20,
            "d: the other path",
        )
        b.cmd("ipv6", op="del", prefix=p, path_id=2)
        self.wait_for(
            lambda: not c_paths() and not self.route6("d", p),
            20,
            "last path not withdrawn",
        )

    def test_59_default_originate(self):
        """default-originate: the peer gets 0.0.0.0/0 and ::/0 from us, not
        the learned default routes, which other peers still get; the learned
        one goes to it again when it is turned off, and a withdraw of the
        learned one does not take ours away."""
        cli, v = self.vapi.cli, self.vapi
        b, c, d = (self.s[n] for n in "bcd")
        self.v6_peers("bcd")
        for af in ("ipv4-unicast", "ipv6-unicast"):
            self.addCleanup(cli, f"bgp peer default-originate {c.ip} {af} off")
        self.addCleanup(b.cmd, "ipv4", op="del", prefix="0.0.0.0/0")
        b.cmd("ipv4", op="add", prefix="0.0.0.0/0", nexthop=b.ip, as_path=[65002])
        self.add6("b", "::/0")
        self.wait_for(
            lambda: self.heard("c", "0.0.0.0/0") == [65000, 65002]
            and (self.route6("c", "::/0") or {}).get("as_path") == [65000, 65002],
            20,
            "c: the learned default routes",
        )

        cli(f"bgp peer default-originate {c.ip}")
        v.bgp_peer_set_default_originate(remote_addr=c.ip, afi_safi=2, enable=1)
        self.wait_for(
            lambda: self.heard("c", "0.0.0.0/0") == [65000]
            and (self.route6("c", "::/0") or {}).get("as_path") == [65000],
            20,
            lambda: "c: ours: " f"{c.route('0.0.0.0/0')} {self.route6('c', '::/0')}",
        )
        self.assertIn(
            "Default route originated: ipv4-unicast, ipv6-unicast",
            cli(f"show bgp peer {c.ip}"),
        )
        cfg = v.bgp_peer_config_dump(remote_addr=c.ip)[0]
        self.assertEqual(
            (cfg.default_originate_ipv4, cfg.default_originate_ipv6), (True, True)
        )
        # d (iBGP, no default-originate): the learned ones
        self.wait_for(
            lambda: self.heard("d", "0.0.0.0/0") == [65002]
            and (self.route6("d", "::/0") or {}).get("as_path") == [65002],
            20,
            "d: the learned default routes",
        )

        # the learned one goes: ours stays
        b.cmd("ipv4", op="del", prefix="0.0.0.0/0")
        self.wait_for(lambda: not self.heard("d", "0.0.0.0/0"), 20, "d: not withdrawn")
        time.sleep(1)
        self.assertEqual(
            self.heard("c", "0.0.0.0/0"), [65000], "ours withdrawn with the learned one"
        )
        b.cmd("ipv4", op="add", prefix="0.0.0.0/0", nexthop=b.ip, as_path=[65002])
        self.wait_for(
            lambda: self.heard("d", "0.0.0.0/0") == [65002], 20, "d: learned again"
        )
        self.assertEqual(self.heard("c", "0.0.0.0/0"), [65000])

        # off: the learned ones go to c again
        cli(f"bgp peer default-originate {c.ip} ipv4-unicast off")
        v.bgp_peer_set_default_originate(remote_addr=c.ip, afi_safi=2, enable=0)
        self.wait_for(
            lambda: self.heard("c", "0.0.0.0/0") == [65000, 65002]
            and (self.route6("c", "::/0") or {}).get("as_path") == [65000, 65002],
            20,
            "c: the learned ones again",
        )

    def test_60_peer_groups_dynamic_neighbors(self):
        """Peer groups and dynamic neighbors: a connection from a listen range
        makes a passive member with the group's settings; a group setting goes
        to every member at once; a static member; the dynamic one is deleted,
        routes and all, when its session ends; a group in use is kept."""
        cli, v = self.vapi.cli, self.vapi
        ip, static = "10.39.39.7", "10.39.39.8"
        subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                self.NS,
                "ip",
                "addr",
                "add",
                f"{ip}/24",
                "dev",
                "vpptap",
            ],
            check=True,
        )
        f = Speaker(
            self.NS,
            ip,
            65020,
            "1.1.1.7",
            65000,
            os.path.join(self.tempdir, "speaker-f.log"),
        )
        self.addCleanup(f.stop)
        for c in (
            "bgp listen range 10.39.39.0/24 del",
            f"bgp peer-group LEAVES member {static} del",
            "bgp peer-group LEAVES del",
        ):
            self.addCleanup(self._cli_quiet, c)

        # Not a peer, no listen range: refused
        f.cmd("connect", peer=self.VPP_IP, within=3)
        time.sleep(2)
        self.assertNotIn(ip, cli("show bgp peers"))

        cli("bgp peer-group LEAVES remote-as 65020 hold-time 90")
        v.bgp_peer_group_setting(
            is_add=1, name="LEAVES", setting="default-originate ipv4-unicast"
        )
        # not every address by mistake
        self.assertIn(
            "prefix required", self._cli_err("bgp listen range peer-group LEAVES")
        )
        self.assertIn(
            "no such peer group", self._cli_err("bgp peer-group NOPE member 10.39.39.9")
        )
        v.bgp_listen_range_add_del(
            is_add=1, prefix="10.39.39.0/24", peer_group="LEAVES", limit=2
        )
        (r,) = v.bgp_listen_range_dump()
        self.assertEqual(
            (str(r.prefix), r.peer_group, r.limit), ("10.39.39.0/24", "LEAVES", 2)
        )

        n = f.sessions()
        self.assertTrue(f.cmd("connect", peer=self.VPP_IP)["connected"])
        f.up(after=n)
        out = cli(f"show bgp peer {ip}")
        self.assertIn("Peer group: LEAVES (dynamic neighbor)", out)
        cfg = v.bgp_peer_config_dump(remote_addr=ip)[0]
        self.assertEqual(
            (cfg.peer_group, cfg.dynamic, cfg.default_originate_ipv4),
            ("LEAVES", True, True),
        )
        # the group's setting: our default route
        self.wait_for(lambda: f.route("0.0.0.0/0"), 20, "f: no 0.0.0.0/0")
        f.add("10.60.0.0/24")
        self.wait_for(
            lambda: "10.60.0.0/24" in cli("show bgp rib"),
            20,
            "10.60.0.0/24 from f not learned",
        )

        # A group setting goes to the members at once; a static member
        cli("bgp peer-group LEAVES config mrai 5")
        self.assertEqual(v.bgp_peer_config_dump(remote_addr=ip)[0].mrai, 5)
        v.bgp_peer_group_member_add_del(is_add=1, name="LEAVES", remote_addr=static)
        cfg = v.bgp_peer_config_dump(remote_addr=static)[0]
        self.assertEqual(
            (cfg.peer_group, cfg.dynamic, cfg.mrai, cfg.default_originate_ipv4),
            ("LEAVES", False, 5, True),
        )
        self.assertIn("65020", cli(f"show bgp peer {static}"))
        (g,) = v.bgp_peer_group_dump()
        self.assertEqual(
            (g.name, g.n_members, g.n_dynamic, g.settings),
            ("LEAVES", 2, 1, "default-originate ipv4-unicast\nmrai 5"),
        )
        out = cli("show bgp peer-groups")
        self.assertIn(f"Member: {ip} (dynamic)", out)
        self.assertIn(f"Member: {static}", out)
        # in use: kept
        for c, err in (
            ("bgp peer-group LEAVES del", "has members"),
            ("bgp peer-group LEAVES remote-as 65021", "has members"),
        ):
            self.assertIn(err, self._cli_err(c))
        cli(f"bgp peer-group LEAVES member {static} del")
        self.assertNotIn(static, cli("show bgp peers"))

        # The session ends: the dynamic neighbor and its routes go
        f.cmd("close")
        self.wait_for(
            lambda: ip not in cli("show bgp peers")
            and "10.60.0.0/24" not in cli("show bgp rib"),
            20,
            lambda: "dynamic neighbor not removed: " + cli("show bgp peer-groups"),
        )
        self.assertIn("a listen range uses", self._cli_err("bgp peer-group LEAVES del"))
        v.bgp_listen_range_add_del(is_add=0, prefix="10.39.39.0/24")
        v.bgp_peer_group_add_del(is_add=0, name="LEAVES")
        self.assertEqual(
            list(v.bgp_peer_group_dump()) + list(v.bgp_listen_range_dump()), []
        )

    def test_61_update_too_long(self):
        """A route whose UPDATE is over 4096 octets goes to an Extended
        Message peer; from the others it is withdrawn (RFC 8654 4)."""
        a, b, c = (self.s[n] for n in "abc")
        for n in "ac":
            self.addCleanup(self.reset_peer, n, True, ext_msg=False)
            self.reset_peer(n, True, ext_msg=True)
        p = "100.101.1.0/24"
        self.announce(p, names="a")
        self.wait_for(lambda: b.route(p) and c.route(p), 20, "short route")
        path = [AS4] + [64000 + i for i in range(253)]
        self.announce(
            p,
            names="a",
            as_path=path,
            rts=[f"65001:{i}" for i in range(250)],
            raw="d06307d0" + "ab" * 2000,
        )
        self.wait_for(
            lambda: (c.route(p) or {}).get("as_path") == [65000] + path,
            20,
            "c: long route",
        )
        self.assertEqual(len(c.route(p)["rts"]), 250)
        self.wait_for(lambda: not b.route(p), 20, "b: not withdrawn")
        self.assertIn("Established", self.peer_row(b.ip))
        self.announce(p, names="a")
        self.wait_for(lambda: b.route(p), 20, "b: short route again")

        # An aggregate with a policy's communities (it had 1024 octets)
        cli, agg = self.vapi.cli, "100.101.0.0/16"
        comms = [f"65000:{i}" for i in range(1, 401)]
        cli(
            "bgp route-policy BIG seq 10 permit "
            + " ".join(f"set community add {x}" for x in comms)
        )
        self.addCleanup(cli, "bgp route-policy BIG del")
        cli(f"bgp peer filter {b.ip} out route-policy BIG")
        self.addCleanup(cli, f"bgp peer filter {b.ip} out route-policy none")
        cli(f"bgp ipv4-unicast aggregate {agg}")
        self.addCleanup(cli, f"bgp ipv4-unicast aggregate {agg} del")
        self.wait_for(
            lambda: len((b.route(agg) or {"communities": []})["communities"]) == 400,
            20,
            "aggregate",
        )

    def test_62_peer_limit(self):
        """1024 peers, with a session each; the next one is refused. The
        sessions with routes go on."""
        cli, extra = self.vapi.cli, []

        def drop():
            for ip in extra:
                cli(f"bgp peer delete {ip}")

        self.addCleanup(drop)
        for i in range(1024 - len(self.PEERS)):
            ip = f"10.66.{i // 200}.{i % 200 + 1}"
            cli(f"bgp peer add remote {ip} remote-as 65100 mode active")
            extra.append(ip)
            cli(f"bgp peer connect {ip}")
        self.assertIn(
            "at most 1024 peers",
            self._cli_err("bgp peer add remote 10.67.0.1 remote-as 65100"),
        )
        cli(f"bgp peer delete {extra.pop()}")
        cli("bgp peer add remote 10.67.0.1 remote-as 65100 mode active")
        extra.append("10.67.0.1")
        cli("bgp peer connect 10.67.0.1")
        self.assertEqual(len(self.vapi.bgp_peer_stats_dump()), 1024)
        self.announce("100.162.1.0/24", names="a")
        self.wait_for(
            lambda: self.s["b"].route("100.162.1.0/24"), 20, "no route with 1024 peers"
        )
        for n in self.PEERS:
            self.assertIn("Established", self.peer_row(self.s[n].ip))

    def test_63_rd_per_vni(self):
        """VNIs with the same low 16 bits have different route
        distinguishers; each route is withdrawn with its own."""
        cli, b = self.vapi.cli, self.s["b"]

        def rds():
            return {
                r["pmsi"]["label"]: r["rd"]
                for r in b.cmd("received")["routes"]
                if r["afi"] == "evpn" and r["type"] == 3 and r["orig"] == "9.9.9.63"
            }

        vnis = (163, 65536 + 163, 2 * 65536 + 163, 65536)
        rt = "imet vni {} originating-ip 9.9.9.63"
        for v in vnis:
            cli(f"bgp evpn announce {rt.format(v)} next-hop 9.9.9.63")
            self.addCleanup(self._cli_quiet, f"bgp evpn withdraw {rt.format(v)}")
        self.wait_for(lambda: len(rds()) == 4, 20, lambda: f"RDs: {rds()}")
        self.assertEqual(len(set(rds().values())), 4, rds())
        self.assertTrue(rds()[163].endswith(":163"), rds())
        self.assertFalse(rds()[65536].endswith(":0"), rds())
        cli(f"bgp evpn withdraw {rt.format(vnis[1])}")
        self.wait_for(
            lambda: set(rds()) == {163, 131235, 65536},
            20,
            lambda: f"after one withdraw: {rds()}",
        )

    def test_64_graceful_restart_notification(self):
        """RFC 4724 4: a session that ends with a NOTIFICATION, ours or the
        peer's, is not a restart: its routes go."""
        a, p = self.gr_peer("a", eor=False), "100.106.4.0/24"
        for what, msg in (
            ("ours", "ff" * 16 + "001302"),  # bad length
            ("the peer's", "ff" * 16 + "0015030600"),
        ):
            a.add(p)
            self.wait_for(lambda: p in self.fib(), 20, "installed")
            a.cmd("forget", prefixes=[p])
            n = a.sessions()
            a.cmd("raw", hex=msg)
            self.wait_for(
                lambda: p not in self.fib(), 10, f"{what}: route kept as stale"
            )
            self.assertNotIn(
                "Keeping stale routes", self.vapi.cli(f"show bgp peer {a.ip}"), what
            )
            self.vapi.cli(f"bgp peer connect {a.ip}")
            a.up(after=n)

    def test_65_aggregate_and_learned_route(self):
        """A learned route for the prefix of an aggregate: hidden while the
        aggregate is active, sent again when it no longer is or is deleted;
        our own announcement goes before both."""
        cli, c = self.vapi.cli, self.s["c"]
        agg, sub = "100.107.0.0/16", "100.107.1.0/24"
        self.addCleanup(self._cli_quiet, f"bgp ipv4-unicast aggregate {agg} del")

        def told(path, what):
            self.wait_for(
                lambda: self.heard("c", agg) == path,
                20,
                lambda: f"{what}: c has {self.heard('c', agg)}",
            )

        ours, learned, again = [65000], [65000, 65002], [65000, 65002, 65044]
        self.announce(agg, names="b", as_path=[65002])
        told(learned, "learned")
        cli(f"bgp ipv4-unicast aggregate {agg}")
        self.announce(sub, names="b", as_path=[65002])
        told(ours, "active")
        # the learned route changes: the aggregate stays
        self.announce(agg, names="b", as_path=[65002, 65044])
        self.wait_for(lambda: "65044" in cli("show bgp rib"), 20, "changed")
        time.sleep(1)
        told(ours, "learned route changed")
        self.s["b"].cmd("ipv4", op="del", prefix=sub)
        told(again, "no more specific prefix")
        self.announce(sub, names="b", as_path=[65002])
        told(ours, "active again")
        cli(f"bgp ipv4-unicast aggregate {agg} del")
        told(again, "aggregate deleted")

        cli(f"bgp ipv4-unicast aggregate {agg}")
        self.wait_for(lambda: (c.route(agg) or {}).get("aggregator"), 20, "agg")
        cli(f"bgp announce {agg}")
        self.addCleanup(self._cli_quiet, f"bgp announce {agg} del")
        self.wait_for(
            lambda: self.heard("c", agg) == ours and not c.route(agg).get("aggregator"),
            20,
            "our own",
        )
        self.s["b"].cmd("ipv4", op="del", prefix=sub)
        time.sleep(1)
        told(ours, "aggregate gone, our own stays")
        self.announce(sub, names="b", as_path=[65002])
        cli(f"bgp announce {agg} del")
        self.wait_for(
            lambda: (c.route(agg) or {}).get("aggregator"), 20, "the aggregate again"
        )

    def test_66_refresh_sends_everything(self):
        """A ROUTE-REFRESH is answered with every route the peer has from
        us, the default-originate one too."""
        cli, c = self.vapi.cli, self.s["c"]
        own, agg, sub = "100.108.0.0/24", "100.109.0.0/16", "100.109.1.0/24"
        for add, rm in (
            (f"bgp peer default-originate {c.ip} ipv4-unicast", " off"),
            (f"bgp announce {own} next-hop {self.VPP_IP}", " del"),
            (f"bgp ipv4-unicast aggregate {agg}", " del"),
        ):
            cli(add)
            self.addCleanup(cli, add + rm)
        self.announce(sub, names="b", as_path=[65002])
        want = {"0.0.0.0/0", own, agg, sub}

        def have():
            return {
                r["prefix"] for r in c.cmd("received")["routes"] if r["afi"] == "ipv4"
            }

        self.wait_for(lambda: want <= have(), 20, lambda: f"has {have()}")
        c.cmd("received", clear=True, clear_routes=True)
        c.cmd("refresh", afi="ipv4")
        self.wait_for(
            lambda: ["ipv4", 2] in c.cmd("received")["refreshes"], 20, "no EoRR"
        )
        self.assertLessEqual(want, have(), "after the refresh")

    def test_67_ipv6_refresh_and_end_of_rib(self):
        """IPv6 unicast: End-of-RIB after the initial table; a ROUTE-REFRESH
        is answered (RFC 2918); the peer's Enhanced Route Refresh removes what
        it does not send again (RFC 7313). IPv4 routes are not part of it."""
        cli, b, c = self.vapi.cli, self.s["b"], self.s["c"]
        self.v6_peers("bc")
        self.wait_for(
            lambda: "ipv6" in c.cmd("received")["eor"], 20, "no End-of-RIB for IPv6"
        )
        cli(f"bgp peer default-originate {c.ip} ipv6-unicast")
        self.addCleanup(cli, f"bgp peer default-originate {c.ip} ipv6-unicast off")
        p, q, v4 = "2001:db8:67:1::/64", "2001:db8:67:2::/64", "100.110.0.0/24"
        self.add6("b", p)
        self.add6("b", q)
        self.announce(v4, names="b", as_path=[65002])
        self.wait_for(
            lambda: self.route6("c", p)
            and self.route6("c", q)
            and self.route6("c", "::/0")
            and c.route(v4),
            20,
            "routes",
        )

        c.cmd("received", clear=True, clear_routes=True)
        c.cmd("refresh", afi="ipv6")
        self.wait_for(
            lambda: ["ipv6", 2] in c.cmd("received")["refreshes"], 20, "no EoRR"
        )
        self.assertIn(["ipv6", 1], c.cmd("received")["refreshes"])
        self.assertTrue(
            self.route6("c", p) and self.route6("c", q) and self.route6("c", "::/0"),
            "not everything sent again",
        )
        self.assertIsNone(c.route(v4), "an IPv4 route in an IPv6 refresh")

        b.cmd("refresh", afi="ipv6", subtype=1)  # BoRR
        self.add6("b", p)
        time.sleep(1)
        self.assertTrue(self.paths6(q), "removed before EoRR")
        b.cmd("refresh", afi="ipv6", subtype=2)  # EoRR
        self.wait_for(lambda: not self.paths6(q), 20, "stale route kept")
        self.assertTrue(self.paths6(p) and b.ip in self.rib_path(v4, "b"))

    def test_68_rpki_as_set(self):
        """RFC 6811 2: a path that ends in an AS_SET has no origin AS, so it
        is never valid: invalid when a ROA covers it."""
        cli, b = self.vapi.cli, self.s["b"]
        self.v6_peers("bd")
        for roa in (
            "100.111.0.0/16 max-length 24 origin-as 65002",
            "2001:db8:68::/48 max-length 64 origin-as 65002",
        ):
            cli(f"bgp rpki roa {roa}")
            self.addCleanup(cli, f"bgp rpki roa {roa} del")
        cli("bgp rpki reject-invalid on")
        self.addCleanup(cli, "bgp rpki reject-invalid off")
        good, bad = "100.111.1.0/24", "100.111.2.0/24"
        good6, bad6 = "2001:db8:68:1::/64", "2001:db8:68:2::/64"
        self.announce(good, names="b", as_path=[65002])
        self.announce(bad, names="b", as_path=[65002, [65010, 65011]])
        self.add6("b", good6)
        self.add6("b", bad6, as_path=[65002, [65010, 65011]])
        self.wait_for(lambda: self.paths(bad) and self.paths6(bad6), 20, "not received")
        self.wait_for(
            lambda: good in self.fib() and self.fib6_nhs(good6),
            20,
            "valid routes not installed",
        )
        self.assertNotIn(bad, self.fib())
        self.assertFalse(self.fib6_nhs(bad6))
        # also for a route-policy
        cli("bgp rpki reject-invalid off")
        cli("bgp route-policy RV seq 10 permit match rpki valid")
        self.addCleanup(cli, "bgp route-policy RV del")
        cli(f"bgp peer filter {b.ip} in route-policy RV")
        self.addCleanup(cli, f"bgp peer filter {b.ip} in route-policy none")
        self.wait_for(lambda: not self.paths(bad), 20, "match rpki valid")
        self.assertTrue(self.paths(good))

    def test_69_es_routes_only_when_changed(self):
        """Our Ethernet Segment routes are not sent again, nor withdrawn, when
        another VNI is mapped or removed; the per-ES A-D route is when the VNIs
        of the ES change (it has their route targets)."""
        cli, b = self.vapi.cli, self.s["b"]
        esi = "00:69:69:69:69:69:69:69:69:69"
        bds = {6901: 691, 6902: 692, 6903: 693}
        loops = [cli("create loopback interface").strip() for _ in range(2)]
        for bd in bds.values():
            cli(f"create bridge-domain {bd}")
            self.addCleanup(self._cli_quiet, f"create bridge-domain {bd} del")
        for i, (vni, bd) in zip(loops, bds.items()):
            self.addCleanup(self._cli_quiet, f"delete loopback interface intfc {i}")
            cli(f"set interface l2 bridge {i} {bd}")
            cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
            self.addCleanup(self._cli_quiet, f"bgp l2vpn evpn vni {vni} bd {bd} del")

        def es():
            return {
                (r["type"], r.get("etag")): r
                for r in b.cmd("received")["routes"]
                if r["afi"] == "evpn" and r["type"] in (1, 4)
            }

        def attach(i, off=""):
            cli(f"bgp l2vpn evpn es {esi} interface {i}{off}")

        attach(loops[0])
        self.addCleanup(
            self._cli_quiet, f"bgp l2vpn evpn es {esi} interface {loops[0]} del"
        )
        self.wait_for(lambda: len(es()) == 3, 20, lambda: f"ES routes: {es()}")

        b.cmd("received", clear=True)
        cli(f"bgp l2vpn evpn vni 6903 bd {bds[6903]}")
        cli(f"bgp l2vpn evpn vni 6903 bd {bds[6903]} del")
        time.sleep(1.5)
        self.assertEqual(
            b.cmd("received")["updates"], 0, "sent for a VNI without routes"
        )

        per_es = next(k for k in es() if k[0] == 1 and k[1])
        self.assertEqual(es()[per_es]["rts"], ["65000:6901"])
        attach(loops[1])
        self.addCleanup(
            self._cli_quiet, f"bgp l2vpn evpn es {esi} interface {loops[1]} del"
        )
        self.wait_for(
            lambda: sorted(es()[per_es]["rts"]) == ["65000:6901", "65000:6902"],
            20,
            "RT of the second VNI",
        )
        attach(loops[1], " del")
        self.wait_for(
            lambda: es()[per_es]["rts"] == ["65000:6901"],
            20,
            "RT of the second VNI kept",
        )
        attach(loops[0], " del")
        self.wait_for(lambda: not es(), 20, "ES routes not withdrawn")

    def test_70_gtsm_any_interface(self):
        """The GTSM check does not depend on the route to the peer: it is on
        every interface, also a new one, and off with the last peer."""
        cli = self.vapi.cli

        def loop():
            i = cli("create loopback interface").strip()
            self.addCleanup(self._cli_quiet, f"delete loopback interface intfc {i}")
            return i

        def on(i):
            return "bgp-gtsm" in cli(f"show interface {i} features")

        ip, old = "10.62.0.1", loop()
        cli(f"ip route add {ip}/32 via 10.39.39.3")
        self.addCleanup(cli, f"ip route del {ip}/32 via 10.39.39.3")
        cli(f"bgp peer add remote {ip} remote-as 65002 mode passive")
        self.addCleanup(self._cli_quiet, f"bgp peer del {ip}")
        cli(f"bgp peer ttl-security {ip} hops 2")
        new = loop()
        self.assertEqual((on(old), on(new)), (True, True))
        cli(f"delete loopback interface intfc {new}")
        cli(f"bgp peer ttl-security {ip} hops 3")
        self.assertTrue(on(old))
        cli(f"bgp peer del {ip}")
        self.assertEqual((on(old), on(loop())), (False, False))

    def test_71_soft_reconfig_gone_routes(self):
        """clear bgp soft inbound does not bring back a route that the peer did
        not send again in a route refresh, or in a new session."""
        cli, b = self.vapi.cli, self.s["b"]
        self.v6_peers("b")
        cli(f"bgp peer soft-reconfiguration {b.ip} inbound")
        self.addCleanup(cli, f"bgp peer soft-reconfiguration {b.ip} inbound no")

        def nets(i):
            return f"100.120.{i}.0/24", f"2001:db8:120:{i}::/64"

        def add(i):
            self.announce(nets(i)[0], names="b")
            self.add6("b", nets(i)[1])

        def have():
            return [
                i
                for i in (1, 2, 3)
                if self.paths(nets(i)[0]) and self.paths6(nets(i)[1])
            ]

        def none(i):
            return not self.paths(nets(i)[0]) and not self.paths6(nets(i)[1])

        for i in (1, 2, 3):
            add(i)
        self.wait_for(lambda: have() == [1, 2, 3], 20, "not learned")
        for fam in ("ipv4", "ipv6"):
            b.cmd("refresh", afi=fam, subtype=1)  # BoRR
        add(1)
        time.sleep(1)
        for fam in ("ipv4", "ipv6"):
            b.cmd("refresh", afi=fam, subtype=2)  # EoRR
        self.wait_for(lambda: none(2) and none(3), 20, "stale routes kept")
        cli(f"clear bgp soft {b.ip} inbound")
        time.sleep(1)
        self.assertEqual((have(), none(2), none(3)), ([1], True, True))

        # A new session, in which the peer sends 2 only
        for i in (1, 3):
            b.cmd("ipv4", op="del", prefix=nets(i)[0])
            b.cmd("ipv6", op="del", prefix=nets(i)[1])
        add(1)
        self.wait_for(lambda: have() == [1], 20, "1 not learned")
        b.cmd("close")
        b.cmd("ipv4", op="del", prefix=nets(1)[0])
        b.cmd("ipv6", op="del", prefix=nets(1)[1])
        n = b.sessions()
        cli(f"clear bgp session {b.ip}")
        b.up(after=n)
        add(2)
        self.wait_for(lambda: have() == [2], 20, "2 not learned")
        cli(f"clear bgp soft {b.ip} inbound")
        time.sleep(1)
        self.assertEqual((have(), none(1)), ([2], True))

    def test_72_dynamic_neighbor_settings(self):
        """The group's settings are in the first OPEN to a dynamic neighbor:
        its IPv6 family, ADD-PATH and local-as; each time it connects."""
        ip = "10.39.39.17"
        f = self.dynamic(
            ip,
            65020,
            "ipv6-unicast on",
            "local-as 65099",
            "add-path ipv4-unicast both",
            "default-originate ipv4-unicast",
            mp=["evpn", "ipv4", "ipv6"],
            add_path_ipv4=3,
        )
        for i in range(3):
            n = f.sessions()
            f.cmd("connect", peer=self.VPP_IP)
            f.up(after=n)
            self.wait_for(lambda: f.route("0.0.0.0/0"), 20, "no default route")
            (st,) = self.vapi.bgp_peer_stats_dump(remote_addr=ip)
            self.assertEqual(
                (
                    f.route("0.0.0.0/0")["as_path"],
                    st.cap_ipv6_unicast,
                    st.add_path_ipv4_tx,
                ),
                ([65099], True, True),
                f"connection {i + 1}",
            )
            f.cmd("close")
            self.wait_for(
                lambda: ip not in self.vapi.cli("show bgp peers"), 20, "not removed"
            )
        # A setting that fails later on (its loopback is gone): no neighbor,
        # and the connection is closed
        lo = self.vapi.cli("create loopback interface").strip()
        self.vapi.cli(f"bgp peer-group DYN config update-source {lo}")
        self.vapi.cli(f"loopback delete-interface intfc {lo}")
        f.cmd("connect", peer=self.VPP_IP)
        self.wait_for(
            lambda: "refused" in self.vapi.cli("show bgp peer-groups")
            and ip not in self.vapi.cli("show bgp peers"),
            20,
            "kept",
        )
        time.sleep(1)
        self.assertFalse(f.cmd("stats")["established"])

    def test_73_group_secrets(self):
        """The secrets among a peer group's settings are not shown or logged."""
        cli = self.vapi.cli
        cli("bgp peer-group SEC remote-as 65020")
        self.addCleanup(cli, "bgp peer-group SEC del")
        out = ""
        for c in (
            "config password Hush1",
            "config tcp-ao send-id 1 recv-id 2 secret Hush2 exclude-options",
            "unconfig password Hush3",
            "member 10.39.39.99",
        ):
            self.addCleanup(self._cli_quiet, "bgp peer-group SEC un" + c)
            try:
                cli(f"bgp peer-group SEC {c}")
            except CliFailedCommandError as e:
                out += str(e)
        self.addCleanup(self._cli_quiet, "bgp peer-group SEC member 10.39.39.99 del")
        out += (
            cli("show bgp peer-groups")
            + cli("show logging")
            + str(self.vapi.bgp_peer_group_dump())
        )
        self.assertIn("<hidden>", out)
        self.assertNotIn("Hush", out)

    def test_74_rtr_error_lengths(self):
        """An RTR Error Report whose lengths don't fit the PDU (or wrap in 32
        bits) is not read past its end."""
        cli, b = self.vapi.cli, self.s["b"]
        b.cmd("rtr_start", port=3326, vrps=[["100.107.0.0", 16, 24, 65002]])
        self.addCleanup(self._cli_quiet, f"bgp rpki cache {b.ip} del")

        def err(el, rest=b"", tail=b""):
            body = struct.pack("!I", el) + rest + tail
            return (struct.pack("!BBHI", 1, 10, 3, 8 + len(body)) + body).hex()

        text = struct.pack("!I", 4) + b"oops"
        for pdu, want in (
            (err(0, text), "RTR error 3: oops"),
            (err(8, b"x" * 8, text), "RTR error 3: oops"),
            (err(0xFFFFFFF4, bytes(4)), "RTR error 3"),
            (err(0xFFFFFFF0, bytes(4)), "RTR error 3"),
            (err(0, struct.pack("!I", 0xFFFFFFF8) + b"x" * 8), "RTR error 3"),
            (err(1, bytes(4)), "RTR error 3"),
            (err(0), "RTR error 3"),
        ):
            cli(f"bgp rpki cache {b.ip} port 3326")
            self.wait_for(
                lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "VRPs not loaded"
            )
            b.cmd("rtr_raw", data=pdu)
            self.wait_for(
                lambda: "RTR error 3" in cli("show bgp rpki"),
                10,
                f"error not taken: {pdu}",
            )
            out = cli("show bgp rpki")
            self.assertIn(want, out)
            if "oops" not in want:
                self.assertNotIn("RTR error 3:", out)
            cli(f"bgp rpki cache {b.ip} del")

    def test_75_next_hops_inside_each_other(self):
        """Routes whose next hops are inside each other's prefixes, withdrawn
        in every order: VPP goes on (fib_node_list_walk_removal.patch)."""
        import itertools

        routes = (
            ("172.20.0.0/16", "172.21.1.1"),
            ("172.21.0.0/16", "172.20.1.1"),
            ("172.16.0.0/12", "172.20.2.2"),
        )
        for first, order in itertools.product((0, 1), itertools.permutations(routes)):
            for p, nh in routes[::-1] if first else routes:
                self.announce(p, names="b", nexthop=nh)
            self.wait_for(
                lambda: all("b" in self.paths(p) for p, _ in routes),
                20,
                "paths not stored",
            )
            time.sleep(1.2)  # the next hops are looked up again every second
            for p, _ in order:
                self.s["b"].cmd("ipv4", op="del", prefix=p)
            self.wait_for(
                lambda: not any(self.paths(p) for p, _ in routes),
                20,
                "paths not withdrawn",
            )
        # The same in VPP's FIB, without BGP
        for v6 in (0, 1):
            a, b, na, nb = (
                ("2001:db8::/32", "2001::/16", "2001:db8:1:1::1", "2001:db8:2::2")
                if v6
                else ("10.1.0.0/16", "10.0.0.0/8", "10.1.1.129", "10.1.2.2")
            )
            for x in (
                f"add {a} via {na}",
                f"add {b} via {nb}",
                f"del {a} via {na}",
                f"del {b} via {nb}",
            ):
                self.vapi.cli("ip route " + x)

    def test_76_ipv6_next_hop_through_itself(self):
        """IPv6: a next hop inside the prefix, resolved only by that prefix or
        a less specific one, is not used nor sent on; a more specific route to
        it makes the path usable. A connected subnet stays usable."""
        cli, b = self.vapi.cli, self.s["b"]
        self.v6_setup()
        for n in "bc":
            self.addCleanup(self.reset_peer, n, True, mp=["evpn", "ipv4"])
            self.addCleanup(cli, f"bgp peer ipv6-unicast {self.s[n].ip} off")
            cli(f"bgp peer ipv6-unicast {self.s[n].ip} on")
            self.reset_peer(n, True, mp=["evpn", "ipv4", "ipv6"])
        p, wide, via = "2001:db8:76::/48", "2001:db8::/32", self.V6["b"]

        def send(op, prefix, nh):
            b.cmd("ipv6", op=op, prefix=prefix, nexthop=nh, as_path=[65002])

        for x in (p, wide, "fd00:39::/64"):
            self.addCleanup(b.cmd, "ipv6", op="del", prefix=x)

        def fib():
            return f"{p} fib" in cli(f"show ip6 fib {p}")

        send("add", p, "2001:db8:76::1")
        self.wait_for(lambda: "b" in self.paths6(p), 20, "path not stored")
        why = "next hop 2001:db8:76::1 resolves through this prefix"
        self.assertIn(why, cli(f"show bgp ipv6 {p} detail"))
        send("add", wide, via)  # less specific: does not help
        self.wait_for(lambda: self.route6("c", wide), 20, "wide not sent on")
        time.sleep(2.2)
        self.assertFalse(fib())
        self.assertIsNone(self.route6("c", p))

        host = f"ip route %s 2001:db8:76::1/128 via {via} tap0"
        cli(host % "add")
        self.addCleanup(self._cli_quiet, host % "del")
        self.wait_for(
            lambda: fib() and self.route6("c", p),
            10,
            "not used with a route to the next hop",
        )
        self.assertNotIn(why, cli(f"show bgp ipv6 {p} detail"))
        time.sleep(2.2)
        self.assertTrue(fib(), "did not stay")
        cli(host % "del")
        self.wait_for(
            lambda: not fib() and not self.route6("c", p),
            10,
            "still used without the route to the next hop",
        )

        send("add", "fd00:39::/64", via)  # tap0's subnet
        self.wait_for(
            lambda: self.route6("c", "fd00:39::/64"), 20, "connected subnet not used"
        )
        send("del", p, "2001:db8:76::1")
        self.wait_for(lambda: not self.paths6(p), 20, "not withdrawn")

    def test_77_es_interface_deleted(self):
        """The port of an Ethernet Segment is deleted: the attachment and its
        routes go. A new interface with the same index is not in the ES until
        it is attached, and then has the filter towards the CE."""
        cli, b = self.vapi.cli, self.s["b"]
        esi, vni, bd = "00:77:77:77:77:77:77:77:77:77", 7701, 771
        cli(f"create bridge-domain {bd}")
        self.addCleanup(self._cli_quiet, f"create bridge-domain {bd} del")
        cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self._cli_quiet, f"bgp l2vpn evpn vni {vni} bd {bd} del")

        def port():
            i = cli("create loopback interface").strip()
            self.addCleanup(self._cli_quiet, f"delete loopback interface intfc {i}")
            cli(f"set interface state {i} up")
            cli(f"set interface l2 bridge {i} {bd}")
            return (
                i,
                self.vapi.sw_interface_dump(name_filter=i, name_filter_valid=1)[
                    0
                ].sw_if_index,
            )

        def es_routes():
            return [
                r
                for r in b.cmd("received")["routes"]
                if r["afi"] == "evpn" and r["type"] in (1, 4)
            ]

        def filtered(i):
            return "bgp-evpn-es-filter" in cli(f"show interface features {i}")

        i, index = port()
        cli(f"bgp l2vpn evpn es {esi} interface {i}")
        self.wait_for(lambda: len(es_routes()) == 3, 20, "ES routes not sent")
        self.assertTrue(filtered(i))
        cli(f"delete loopback interface intfc {i}")
        self.assertIn("None configured", cli("show bgp l2vpn evpn es"))
        self.assertEqual(len(self.vapi.bgp_evpn_es_dump()), 0)
        self.wait_for(lambda: not es_routes(), 20, "ES routes not withdrawn")

        i, again = port()
        self.assertEqual(again, index, "the test needs the index to be reused")
        time.sleep(1.5)
        self.assertIn("None configured", cli("show bgp l2vpn evpn es"))
        self.assertFalse(filtered(i))
        cli(f"bgp l2vpn evpn es {esi} interface {i}")
        self.assertTrue(filtered(i))
        self.wait_for(lambda: len(es_routes()) == 3, 20, "ES routes not sent again")
        self.wait_for(lambda: " DF df " in cli("show bgp l2vpn evpn es"), 20, "not DF")
        cli(f"bgp l2vpn evpn es {esi} interface {i} del")
        self.wait_for(lambda: not es_routes(), 20, "ES routes not withdrawn")
        self.assertFalse(filtered(i))

    def test_78_rtr_cache_hangs(self):
        """An RPKI cache that keeps its connection but does not answer: a new
        connection, again and again; its data goes when it expires, and is
        back when the cache answers."""
        cli, b = self.vapi.cli, self.s["b"]
        b.cmd(
            "rtr_start",
            port=3327,
            vrps=[["100.107.0.0", 16, 24, 65002]],
            refresh=1,
            retry=1,
            refuse_v1=True,
        )
        self.addCleanup(cli, f"bgp rpki cache {b.ip} del")
        # Version 0 has no intervals: ours are used
        cli(f"bgp rpki cache {b.ip} port 3327 refresh 2 retry 1 expire 18")
        self.wait_for(
            lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "VRPs not loaded"
        )
        time.sleep(3)  # refreshed: no expiry while the cache answers
        b.cmd("rtr_hang", on=True)
        n = len(b.cmd("rtr_state")["queries"])
        self.wait_for(
            lambda: re.search(r"/ [1-9]\d* down", cli("show bgp rpki")),
            20,
            "the connection was kept",
        )
        self.assertIn("RPKI: 1 VRPs", cli("show bgp rpki"), "expired too soon")
        self.wait_for(
            lambda: "RPKI: 0 VRPs" in cli("show bgp rpki"),
            20,
            "the data did not expire",
        )
        self.assertGreaterEqual(
            len(b.cmd("rtr_state")["queries"]), n + 2, "not asked again"
        )
        b.cmd("rtr_hang", on=False)
        self.wait_for(
            lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 30, "not loaded again"
        )

    def test_79_long_as_paths(self):
        """An AS_PATH over 255 ASNs goes on complete, in segments of at most
        255 (RFC 4271 5.1.2): to eBGP with our AS in front, to iBGP as it is,
        to a 2-octet peer with an AS4_PATH; IPv4 and IPv6."""
        cli = self.vapi.cli
        self.v6_setup()
        for n in "bcd":
            self.addCleanup(self.reset_peer, n, True, mp=["evpn", "ipv4"])
            self.addCleanup(cli, f"bgp peer ipv6-unicast {self.s[n].ip} off")
            cli(f"bgp peer ipv6-unicast {self.s[n].ip} on")
            self.reset_peer(n, n != "c", mp=["evpn", "ipv4", "ipv6"])
        p, p6 = "100.179.0.0/16", "2001:db8:79::/48"
        self.addCleanup(self.s["b"].cmd, "ipv6", op="del", prefix=p6)
        for length in (253, 254, 255, 256, 509, 510, 511, 600):
            path = [65002] + [70000 + i for i in range(length - 1)]
            self.announce(p, names="b", as_path=path)
            self.s["b"].cmd(
                "ipv6", op="add", prefix=p6, nexthop=self.V6["b"], as_path=path
            )
            for n, want in (("a", [65000] + path), ("c", [65000] + path), ("d", path)):
                self.wait_for(
                    lambda: (self.s[n].route(p) or {}).get("as_path") == want,
                    20,
                    lambda: f"{n}: {length} ASNs",
                )
                if n != "a":
                    self.wait_for(
                        lambda: (self.route6(n, p6) or {}).get("as_path") == want,
                        20,
                        lambda: f"{n}: {length}, IPv6",
                    )

    def test_80_rtr_cache_reset(self):
        """A cache that answers Cache Reset, then No Data Available (it just
        started): the data we have is used until it expires, or until the
        cache has a full set again; deleting the cache removes it."""
        cli, b = self.vapi.cli, self.s["b"]
        n = lambda: int(re.search(r"RPKI: (\d+) VRPs", cli("show bgp rpki"))[1])
        b.cmd(
            "rtr_start",
            port=3328,
            vrps=[["100.107.0.0", 16, 24, 65002]],
            refuse_v1=True,
        )
        self.addCleanup(self._cli_quiet, f"bgp rpki cache {b.ip} del")
        roa = "bgp rpki roa 100.108.0.0/16 max-length 24 origin-as 65003"
        self.addCleanup(self._cli_quiet, roa + " del")

        def no_data():
            b.cmd("rtr_hang", on="no-data")
            k = len(b.cmd("rtr_state")["queries"])
            self.wait_for(
                lambda: [2, 0] in b.cmd("rtr_state")["queries"][k:],
                15,
                "no Reset Query after Cache Reset",
            )

        cache = f"bgp rpki cache {b.ip} port 3328 refresh 2 retry 1 expire 10"
        cli(cache)
        self.wait_for(lambda: n() == 1, 20, "VRPs not loaded")
        no_data()
        cli(roa)  # the table is made again: the cache's data stays in it
        self.assertEqual(n(), 2, "dropped before it expired")
        self.wait_for(lambda: n() == 1, 20, "the data did not expire")
        b.cmd("rtr_hang", on=False)
        self.wait_for(lambda: n() == 2, 20, "not loaded again")

        no_data()
        cli(f"bgp rpki cache {b.ip} del")
        self.assertEqual(n(), 1, "still there without the cache")

    def test_81_extended_communities(self):
        """All extended communities of an IPv4 or IPv6 route are passed on,
        not only route targets; the non-transitive ones only to iBGP. An
        empty attribute is malformed (RFC 7606 7.14)."""
        cli = self.vapi.cli
        self.v6_setup()
        for n in "bcd":
            self.addCleanup(self.reset_peer, n, True, mp=["evpn", "ipv4"])
            self.addCleanup(cli, f"bgp peer ipv6-unicast {self.s[n].ip} off")
            cli(f"bgp peer ipv6-unicast {self.s[n].ip} on")
            self.reset_peer(n, True, mp=["evpn", "ipv4", "ipv6"])
        rt, soo, color = "0002fdea00000064", "0003fdea00000007", "030b000000000005"
        bandwidth = "4004fdea4b000000"  # non-transitive
        ecs = [rt, bandwidth, soo, color]
        raw = "c010%02x" % (8 * len(ecs)) + "".join(ecs)
        p, p6, b = "100.181.0.0/16", "2001:db8:81::/48", self.s["b"]
        self.announce(p, names="b", raw=raw)
        self.addCleanup(b.cmd, "ipv6", op="del", prefix=p6)
        b.cmd("ipv6", op="add", prefix=p6, nexthop=self.V6["b"], raw=raw)
        for n, want in (("c", rt + soo + color), ("d", "".join(ecs))):
            for what, get in (
                ("IPv4", lambda: self.s[n].route(p)),
                ("IPv6", lambda: self.route6(n, p6)),
            ):
                self.wait_for(get, 20, f"{n}: no {what} route")
                self.assertEqual(get().get("ec_raw"), want, f"{n}: {what}")
        # Only non-transitive ones: no attribute to eBGP
        self.announce(p, names="b", raw="c01008" + bandwidth)
        self.wait_for(
            lambda: self.s["d"].route(p).get("ec_raw") == bandwidth, 20, "d: changed"
        )
        self.wait_for(lambda: self.s["c"].route(p)["ec_raw"] == "", 20, "c: changed")
        self.announce(p, names="b", raw="c01000")
        self.wait_for(lambda: "b" not in self.paths(p), 20, "empty: not withdrawn")
        self.assertIn("Established", self.peer_row(b.ip))

    def test_82_connection_collision(self):
        """RFC 4271 6.8: the peer connects while our connection is in
        OpenSent. The connection of the side with the higher BGP Identifier
        stays; the other one is closed, ours with Cease/7."""
        cli, b = self.vapi.cli, self.s["b"]
        self.addCleanup(self.reset_peer, "b", True, silent=False)
        for bgp_id, peers in (("250.0.0.1", True), ("0.0.0.1", False)):
            cli(f"bgp peer disable {b.ip}")
            b.cmd("config", silent=True)
            b.cmd("received", clear=True)
            cli(f"bgp peer enable {b.ip}")
            self.wait_for(lambda: "OpenSent" in self.peer_row(b.ip), 20, "not OpenSent")
            r = b.cmd("second", peer=self.VPP_IP, id=bgp_id)
            # the speaker's lock was held: its first connection is read now
            time.sleep(0.5)
            nots = b.cmd("received")["notifications"]
            if peers:
                self.assertEqual(r["types"][:1], [1], f"no OPEN from VPP: {r}")
                self.assertIn([6, 7], nots, "our connection was kept")
            else:
                self.assertEqual((r["types"], r["closed"]), ([], True))
                self.assertNotIn([6, 7], nots, "our connection was closed")
                self.assertIn("OpenSent", self.peer_row(b.ip))

    def test_83_server_port_changed(self):
        """Another port for a connected RPKI cache or BMP station: connected
        to that one at once; the cache's data stays until the new set."""
        cli, b, c = self.vapi.cli, self.s["b"], self.s["c"]
        b.cmd("rtr_start", port=3329, vrps=[["100.107.0.0", 16, 24, 65002]])
        self.addCleanup(self._cli_quiet, f"bgp rpki cache {b.ip} del")
        cli(f"bgp rpki cache {b.ip} port 3329")
        self.wait_for(lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "not loaded")
        cli(f"bgp rpki cache {b.ip} port 3330")  # nobody there yet
        self.assertIn("RPKI: 1 VRPs", cli("show bgp rpki"))
        vrps = [["100.107.0.0", 16, 24, 65002], ["100.108.0.0", 16, 24, 65002]]
        b.cmd("rtr_start", port=3330, vrps=vrps)
        self.wait_for(
            lambda: "RPKI: 2 VRPs" in cli("show bgp rpki"), 45, "not the new port"
        )
        c.cmd("bmp_start", port=1791)
        self.addCleanup(self._cli_quiet, f"bgp bmp station {c.ip} del")
        cli(f"bgp bmp station {c.ip} port 1791 retry 1")
        up = lambda p: re.search(rf"port {p}: up", cli("show bgp bmp"))
        self.wait_for(lambda: up(1791), 20, "station not up")
        c.cmd("bmp_start", port=1792)
        cli(f"bgp bmp station {c.ip} port 1792 retry 1")
        self.wait_for(lambda: up(1792), 10, "not the new port")

    def test_84_group_settings_checked(self):
        """Options and settings that no member would take are refused also
        when the group has no members; those for one address family are not.
        Nothing is left of the check."""
        cli = self.vapi.cli
        peers = lambda: [str(p.remote_addr) for p in self.vapi.bgp_peer_dump()]
        before = peers()
        self.assertIn(
            "bogus", self._cli_err("bgp peer-group CHK remote-as 65020 bogus")
        )
        self.assertNotIn("CHK", cli("show bgp peer-groups"))
        cli("bgp peer-group CHK remote-as 65020")
        self.addCleanup(cli, "bgp peer-group CHK del")
        for bad in (
            "no-such-thing 5",
            "filter in prefix-list X bogus",
            "mrai",
            "set update-source nosuch0",
            "update-source nosuch0",
            "local-pref",
            "allowas-in 1 bogus",
            "graceful-restart on restart-time 5000",
        ):
            out = self._cli_err(f"bgp peer-group CHK config {bad}")
            self.assertIn(bad.replace("set ", ""), out)
        for good in ("mrai 5", "ipv6-unicast on", "ttl-security hops 1"):
            cli(f"bgp peer-group CHK config {good}")
        out = cli("show bgp peer-groups")
        self.assertEqual(out.count("Setting:"), 3, out)
        self.assertEqual(peers(), before)
        cli("bgp peer-group CHK6 remote-as 65020 local 2001:db8::1")
        cli("bgp peer-group CHK6 del")

    def test_85_attribute_overrun(self):
        """RFC 7606 4: an attribute longer than what is left of the path
        attributes withdraws the UPDATE's routes and keeps the session; with
        no routes in the UPDATE it is reset (5.2)."""
        b = self.s["b"]
        self.addCleanup(self.reset_peer, "b", True)
        p = "100.185.0.0/16"
        good = "40010100" + "4002060201" + "%08x" % 65002 + "400304" + "0a272703"

        def update(attrs, nlri):
            body = "0000" + "%04x" % (len(attrs) // 2) + attrs + nlri
            return "ff" * 16 + "%04x" % (19 + len(body) // 2) + "02" + body

        b.cmd("received", clear=True)
        for what, bad in (
            ("value", "c0080800010002"),
            ("one octet", "c0"),
            ("no length", "c008"),
            ("extended length cut", "d00800"),
        ):
            b.cmd("raw", hex=update(good, "1064b9"))
            self.wait_for(lambda: "b" in self.paths(p), 20, f"{what}: good")
            b.cmd("raw", hex=update(good + bad, "1064b9"))
            self.wait_for(lambda: "b" not in self.paths(p), 20, f"{what}: kept")
            self.assertIn("Established", self.peer_row(b.ip), what)
        self.assertEqual(b.cmd("received")["notifications"], [])
        b.cmd("raw", hex=update(good + "c0080800010002", ""))
        self.wait_for(
            lambda: [3, 1] in b.cmd("received")["notifications"],
            10,
            "no routes: no 3/1",
        )

    def _cli_quiet(self, c):
        try:
            self.vapi.cli(c)
        except CliFailedCommandError:
            pass

    def test_86_peer_options_without_set(self):
        """Each option of "bgp peer set" as a command of its own, for a peer
        and for a group, where both forms are the same setting."""
        cli, ip = self.vapi.cli, "10.39.39.86"
        lo = cli("create loopback interface").strip()
        self.addCleanup(cli, f"loopback delete-interface intfc {lo}")
        idx = self.vapi.sw_interface_dump(name_filter=lo, name_filter_valid=1)
        idx = [i.sw_if_index for i in idx if i.interface_name == lo][0]
        cli("bgp peer-group OPT remote-as 65020 mode passive")
        self.addCleanup(cli, "bgp peer-group OPT del")
        cli(f"bgp peer-group OPT member {ip}")
        self.addCleanup(cli, f"bgp peer delete {ip}")
        steps = (  # option, value, field, its value, value to go back to
            ("local-pref", "250", "local_pref", 250, "100"),
            ("next-hop-self", "", "next_hop_self", True, "off"),
            ("next-hop-self", "on", "next_hop_self", True, "off"),
            ("enforce-first-as", "off", "enforce_first_as", False, "on"),
            ("allowas-in", "3", "allowas_in", 3, "0"),
            ("update-source", lo, "update_source_sw_if_index", idx, "none"),
            ("ipv4-unicast", "off", "afi_ipv4_unicast", False, "on"),
            ("l2vpn-evpn", "off", "afi_l2vpn_evpn", False, "on"),
        )

        def value(field):
            (d,) = [
                p for p in self.vapi.bgp_peer_config_dump() if str(p.remote_addr) == ip
            ]
            return getattr(d, field)

        settings = lambda: cli("show bgp peer-groups").count("Setting:")
        n = settings()
        for opt, val, field, want, back in steps:
            before = value(field)
            self.assertNotEqual(before, want, opt)
            cli(f"bgp peer {opt} {ip} {val}")
            self.assertEqual(value(field), want, opt)
            cli(f"bgp peer {opt} {ip} {back}")
            self.assertEqual(value(field), before, opt)
            one = f"{opt} {val}".strip()
            for add, again in ((one, f"set {one}"), (f"set {one}", one)):
                cli(f"bgp peer-group OPT config {add}")
                self.assertEqual(value(field), want, f"group: {add}")
                cli(f"bgp peer-group OPT config {again}")
                self.assertEqual(settings(), n + 1, again)
                cli(f"bgp peer-group OPT unconfig {again}")
                self.assertEqual(settings(), n, again)
                cli(f"bgp peer {opt} {ip} {back}")
        for bad in (
            f"local-pref {ip}",
            f"local-pref {ip} x",
            f"next-hop-self {ip} maybe",
            f"allowas-in {ip} 1 local-pref 5",
            "local-pref 5",
            "local-pref 10.39.39.87 5",
        ):
            self._cli_err(f"bgp peer {bad}")
        self.assertEqual((value("local_pref"), value("allowas_in")), (100, 0))

    def test_88_bmp_ipv6_next_hop(self):
        """The BMP table dump has an IPv4 route's IPv6 next hop (RFC 8950)."""
        cli = self.vapi.cli
        b, e = self.s["b"], self.s["e"]
        self.v6_setup()
        self.addCleanup(self.reset_peer, "b", True, ext_nh=False)
        self.addCleanup(cli, f"bgp peer extended-nexthop {b.ip} off")
        cli(f"bgp peer extended-nexthop {b.ip} on")
        self.reset_peer("b", True, ext_nh=True)
        v6, v4 = "100.188.1.0/24", "100.188.2.0/24"
        self.addCleanup(b.cmd, "ipv4_v6nh", op="del", prefix=v6)
        b.cmd("ipv4_v6nh", op="add", prefix=v6, nexthop=self.V6["b"], as_path=[65002])
        self.addCleanup(b.withdraw, v4)
        b.add(v4, as_path=[65002])
        self.wait_for(
            lambda: "b" in self.paths(v6) and "b" in self.paths(v4), 20, "no routes"
        )
        e.cmd("bmp_start", port=1795)
        self.addCleanup(self._cli_quiet, f"bgp bmp station {e.ip} del")
        cli(f"bgp bmp station {e.ip} port 1795 retry 2")

        def dump():
            return [
                m
                for m in e.cmd("bmp_received")["messages"]
                if m["type"] == "rm" and m["peer"] == b.ip and m["post_policy"]
            ]

        self.wait_for(
            lambda: any(v4 in m["prefixes"] for m in dump())
            and any(m.get("nlri") == "1864bc01" for m in dump()),
            20,
            lambda: f"not in the dump: {dump()}",
        )
        (m,) = [m for m in dump() if m.get("nlri") == "1864bc01"]
        self.assertEqual((m["afi"], m["safi"], m["as_path"]), (1, 1, [65002]))
        self.assertEqual(m["nexthop"], ipaddress.IPv6Address(self.V6["b"]).packed.hex())
        self.assertNotIn("3", m["attrs"], "NEXT_HOP next to MP_REACH_NLRI")
        (m,) = [m for m in dump() if v4 in m["prefixes"]]
        self.assertIn("3", m["attrs"])

    def test_89_group_setting_all_or_none(self):
        """A setting that one member refuses changes no member."""
        cli = self.vapi.cli
        ips = ["10.39.39.89", "2001:db8:89::9", "10.39.39.90"]
        cli("bgp peer-group ALL remote-as 65020 mode passive")
        self.addCleanup(cli, "bgp peer-group ALL del")
        for ip in ips:
            cli(f"bgp peer-group ALL member {ip}")
            self.addCleanup(cli, f"bgp peer delete {ip}")
        cli(f"bgp peer l2vpn-evpn {ips[2]} off")

        def state():
            return [
                p._replace(context=0)
                for p in self.vapi.bgp_peer_config_dump()
                if str(p.remote_addr) in ips
            ]

        before = state()
        groups = cli("show bgp peer-groups")
        config = cli("show bgp config")
        # Not of the IPv6 member's family; the last family of the third
        for bad, who in (
            (f"update-source {self.VPP_IP}", ips[1]),
            ("ipv4-unicast off", ips[2]),
        ):
            self.assertIn(who, self._cli_err(f"bgp peer-group ALL config {bad}"))
            self.assertEqual(state(), before, bad)
            self.assertEqual(cli("show bgp peer-groups"), groups)
            self.assertEqual(cli("show bgp config"), config)
        cli("bgp peer-group ALL config mrai 7")
        self.assertEqual(cli("show bgp config").count("mrai 7"), 1)

    def test_87_group_setting_replaced(self):
        """A new value of a group setting replaces the old one, and the old
        one entered again takes effect; new members get the last one."""
        cli = self.vapi.cli
        ips = ["10.39.39.87", "10.39.39.88"]
        cli("bgp peer-group REP remote-as 65020 mode passive")
        self.addCleanup(cli, "bgp peer-group REP del")

        def member(ip):
            cli(f"bgp peer-group REP member {ip}")
            self.addCleanup(cli, f"bgp peer delete {ip}")

        def value(ip, field):
            (d,) = [
                p for p in self.vapi.bgp_peer_config_dump() if str(p.remote_addr) == ip
            ]
            return getattr(d, field)

        def settings():
            (g,) = [g for g in self.vapi.bgp_peer_group_dump() if g.name == "REP"]
            return [s for s in g.settings.split("\n") if s]

        member(ips[0])
        for line, field, want in (
            ("mrai 5", "mrai", 5),
            ("mrai 7", "mrai", 7),
            ("mrai 5", "mrai", 5),
            ("  mrai   7 ", "mrai", 7),
            ("next-hop-self on", "next_hop_self", True),
            ("next-hop-self off", "next_hop_self", False),
            ("set next-hop-self on", "next_hop_self", True),
        ):
            cli(f"bgp peer-group REP config {line}")
            self.assertEqual(value(ips[0], field), want, line)
        self.assertEqual(settings(), ["mrai 7", "next-hop-self on"])
        # Several options in one line, and each of them alone
        both = "set local-pref 300 next-hop-self off"
        cli(f"bgp peer-group REP config {both}")
        self.assertEqual(value(ips[0], "next_hop_self"), False)
        cli("bgp peer-group REP config next-hop-self on")
        self.assertEqual(value(ips[0], "next_hop_self"), True)
        self.assertEqual(settings(), ["mrai 7", both, "next-hop-self on"])
        cli(f"bgp peer-group REP config {both}")
        self.assertEqual(value(ips[0], "next_hop_self"), False)
        self.assertEqual(settings(), ["mrai 7", "next-hop-self on", both])
        # Families are settings of their own: neither replaces the other
        cli("bgp peer-group REP config max-routes 10 ipv4-unicast")
        cli("bgp peer-group REP config max-routes 20 ipv6-unicast")
        self.assertEqual(len(settings()), 5)
        # The same again leaves a member's own value alone
        cli(f"bgp peer mrai {ips[0]} 9")
        cli("bgp peer-group REP config mrai 7")
        self.assertEqual(value(ips[0], "mrai"), 9)
        member(ips[1])
        self.assertEqual(value(ips[1], "mrai"), 7)
        self.assertEqual(value(ips[1], "next_hop_self"), False)
        self.assertEqual(value(ips[1], "local_pref"), 300)

    def _cli_err(self, c):
        try:
            self.vapi.cli(c)
        except CliFailedCommandError as e:
            return str(e)
        self.fail(f"'{c}' did not fail")

    def reset_peer(self, name, as4, **cfg):
        sp = self.s[name]
        sp.cmd("config", as4=as4, **cfg)
        sp.cmd("close")
        self.vapi.cli(f"bgp peer disable {sp.ip}")
        n = sp.sessions()
        self.vapi.cli(f"bgp peer enable {sp.ip}")
        sp.up(after=n)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
