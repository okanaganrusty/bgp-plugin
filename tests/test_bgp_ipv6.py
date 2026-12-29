#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""IPv6 peers and IPv6 unicast filters.

Four scripted speakers in a namespace, VPP in AS 65000:
  a, b  eBGP over IPv6     c  eBGP over IPv4     d  iBGP over IPv6
a, b and d also negotiate IPv4 unicast; c negotiates IPv6 unicast.

Requirements: root (network namespaces) and python3.
"""

import ipaddress
import os
import re
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import Speaker, VppState, ns_create, ns_delete  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402

NET = "2001:db8:39::"
VPP4, VPP6 = "10.39.39.1", NET + "1"
P6, Q6, OWN6 = "2001:db8:a::/48", "2001:db8:b::/48", "2001:db8:ffff::/48"
P4, OWN4 = "203.0.113.0/24", "192.0.2.0/24"
V4, V6, EVPN = 0, 2, 1  # bgp_afi_safi


class TestBGPIpv6(VppState, VppTestCase):
    """IPv6 peers and IPv6 filters"""

    NS = "bgp_ipv6_ns"
    DIAG_CLI = ("show bgp ipv6", "show bgp peers", "show ip6 fib", "show logging")
    PEERS = {
        "a": (NET + "2", 65001, "1.1.1.2"),
        "b": (NET + "3", 65002, "1.1.1.3"),
        "c": ("10.39.39.4", 65003, "1.1.1.4"),
        "d": (NET + "5", 65000, "1.1.1.5"),
    }
    ADDR6 = {"a": NET + "2", "b": NET + "3", "c": NET + "4", "d": NET + "5"}
    ADDR4 = {"a": "10.39.39.2", "b": "10.39.39.3", "c": "10.39.39.4", "d": "10.39.39.5"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.s, cls.ns_made = {}, False
        try:
            ns_create(cls, cls.NS)
            cls.ns_made = True
            cls.ns("ip", "link", "set", "lo", "up")
            cls.vapi.cli(
                f"create tap id 0 host-ns {cls.NS} host-if-name vpptap "
                f"host-ip4-addr {cls.ADDR4['a']}/24"
            )
            for n in cls.PEERS:
                if n != "a":
                    cls.ns("ip", "addr", "add", cls.ADDR4[n] + "/24", "dev", "vpptap")
                cls.ns(
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    cls.ADDR6[n] + "/64",
                    "dev",
                    "vpptap",
                    "nodad",
                )
            cls.ns("ip", "-6", "addr", "add", NET + "66/64", "dev", "vpptap", "nodad")
            cls.vapi.cli(f"set interface ip address tap0 {VPP4}/24")
            cls.vapi.cli(f"set interface ip address tap0 {VPP6}/64")
            cls.vapi.cli("set interface state tap0 up")
            cls.vapi.cli("set logging class bgp level debug")
            cls.vapi.cli("bgp local-as 65000")
            cls.vapi.cli("bgp router-id 9.9.9.39")
            for n, (ip, asn, rid) in cls.PEERS.items():
                cls.s[n] = Speaker(
                    cls.NS,
                    ip,
                    asn,
                    rid,
                    65000,
                    os.path.join(cls.tempdir, f"speaker-{n}.log"),
                )
                cls.s[n].cmd("config", mp=["evpn", "ipv4", "ipv6"])
                cls.vapi.cli(
                    f"bgp peer add remote {ip} remote-as {asn} "
                    "mode active hold-time 90"
                )
            cls.vapi.cli(f"bgp peer ipv6-unicast {cls.PEERS['c'][0]} on")
            cls.vapi.cli("bgp ebgp-requires-policy off")
            cls.vapi.cli("bgp enable")
            cls.vapi.cli(f"bgp ipv6-unicast network {OWN6}")
            cls.vapi.cli(f"bgp announce {OWN4} next-hop 0.0.0.0")
            for sp in cls.s.values():
                cls.vapi.cli(f"bgp peer connect {sp.ip}")
            for sp in cls.s.values():
                sp.up()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for sp in cls.s.values():
            sp.stop()
        try:
            cls.vapi.cli("bgp disable")
        except Exception:
            pass
        if cls.ns_made:
            ns_delete(cls, cls.NS)
        super().tearDownClass()

    @classmethod
    def ns(cls, *cmd, **kw):
        return subprocess.run(["ip", "netns", "exec", cls.NS, *cmd], check=True, **kw)

    # ---- helpers -----------------------------------------------------------
    def wait_for(self, pred, timeout=20, msg="condition not met"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pred():
                return
            time.sleep(0.3)
        self.fail((msg() if callable(msg) else msg) + "\n" + self.diagnostics())

    def cli(self, cmd):
        return self.vapi.cli(cmd)

    def refused(self, cmd, why):
        with self.assertRaisesRegex(CliFailedCommandError, why):
            self.cli(cmd)

    def fib6(self):
        return {
            str(r.route.prefix): {
                str(p.nh.address.ip6) for p in r.route.paths[: r.route.n_paths]
            }
            for r in self.vapi.ip_route_dump(0, True)
        }

    def add6(self, n, prefix, **kw):
        self.addCleanup(self.s[n].cmd, "ipv6", op="del", prefix=prefix)
        kw.setdefault("as_path", [self.PEERS[n][1]] if n != "d" else [])
        kw.setdefault("nexthop", self.ADDR6[n])
        self.s[n].cmd("ipv6", op="add", prefix=prefix, **kw)

    def got(self, n, prefix):
        fam = "ipv6" if ":" in prefix else "ipv4"
        for r in self.s[n].cmd("received")["routes"]:
            if r["afi"] == fam and r["prefix"] == prefix:
                return r
        return None

    def hears(self, n, prefix, **want):
        def ok():
            r = self.got(n, prefix)
            return r and all(r[k] == v for k, v in want.items())

        self.wait_for(
            ok, 15, lambda: f"{n} should hear {prefix} {want}: {self.got(n, prefix)}"
        )

    def silent(self, n, prefix):
        self.wait_for(
            lambda: not self.got(n, prefix), 15, f"{n} should not hear {prefix}"
        )

    def installed(self, prefix, nh):
        """nh None: not in the FIB"""
        self.wait_for(
            lambda: self.fib6().get(prefix) == ({nh} if nh else None),
            15,
            lambda: f"{prefix} should be via {nh}: {self.fib6().get(prefix)}",
        )

    def filter(self, n, way, kind, name, af="ipv6-unicast"):
        ip = self.s[n].ip
        self.cli(f"bgp peer filter {ip} {af} {way} {kind} {name}")
        self.addCleanup(self.cli, f"bgp peer filter {ip} {af} {way} {kind} none")

    def entry(self, kind, name, rest):
        self.cli(f"bgp {kind} {name} {rest}")

        def gone():
            try:
                self.cli(f"bgp {kind} {name} del")
            except CliFailedCommandError:
                pass  # by an earlier cleanup

        self.addCleanup(gone)

    def peer(self, n):
        return self.cli(f"show bgp peer {self.s[n].ip}")

    # ---- IPv6 peers ----------------------------------------------------------
    def test_01_sessions(self):
        """Active and passive; what show, the API and a closed session say."""
        a = self.s["a"]
        out = self.peer("a")
        self.assertIn(a.ip, out)
        self.assertIn("BGP state = Established", out)
        for cmd in ("show bgp", "show bgp peers"):
            self.assertIn(a.ip, self.cli(cmd))
        o = self.vapi.bgp_peer_config_dump(remote_addr=a.ip)
        self.assertEqual([str(x.remote_addr) for x in o], [a.ip])
        d = {str(p.remote_addr): p for p in self.vapi.bgp_peer_dump()}
        self.assertEqual(set(d), {v[0] for v in self.PEERS.values()})
        self.add6("a", P6)
        self.installed(P6, self.ADDR6["a"])
        n = a.sessions()
        self.cli(f"bgp peer mode {a.ip} passive")
        self.addCleanup(self.cli, f"bgp peer mode {a.ip} active")
        self.cli(f"clear bgp session {a.ip}")
        self.installed(P6, None)
        self.assertTrue(a.cmd("connect", peer=VPP6)["connected"])
        a.up(n)
        self.installed(P6, self.ADDR6["a"])
        # Active again with the session up: it reconnects after a reset
        self.cli(f"bgp peer mode {a.ip} active")
        n = a.sessions()
        self.cli(f"clear bgp session {a.ip}")
        a.up(n)
        self.installed(P6, self.ADDR6["a"])

    def test_02_unknown_refused(self):
        """Only configured peers, over IPv6 as well."""
        code = (
            "import socket,sys\ns=socket.socket(socket.AF_INET6)\n"
            f"s.settimeout(3)\ns.bind(('{NET}66',0))\n"
            f"try:\n s.connect(('{VPP6}',179)); d=s.recv(1)\n"
            " print('closed' if not d else 'data')\n"
            "except OSError as e: print('closed', e)\n"
        )
        r = self.ns(sys.executable, "-I", "-c", code, capture_output=True, text=True)
        self.assertIn("closed", r.stdout)
        self.assertNotIn("timed out", r.stdout)
        self.wait_for(
            lambda: NET + "66" in self.cli("show bgp"),
            msg="refused connection not shown",
        )

    def test_03_addresses(self):
        """What can't be a peer."""
        for addr, why in (
            ("fe80::1", "link-local"),
            ("ff02::1", "unicast"),
            ("::1", "unknown input"),
            ("::", "unknown input"),
            ("::ffff:10.0.0.1", "unknown input"),
        ):
            self.refused(f"bgp peer add remote {addr} remote-as 1", why)
        self.refused(
            f"bgp peer add remote {NET}77 remote-as 1 local 10.39.39.1",
            "address family",
        )
        for addr in ("::1", "::ffff:10.0.0.1"):
            with self.vapi.assert_negative_api_retval():
                self.vapi.bgp_peer_add(remote_addr=addr, remote_as=1)
        self.assertEqual(len(self.vapi.bgp_peer_dump()), 4)
        # local address: right family, honoured by the passive side too
        self.cli(f"bgp peer add remote {NET}77 remote-as 1 local {VPP6} mode passive")
        self.cli(f"bgp peer delete {NET}77")

    def test_04_next_hops(self):
        """Next hops on IPv6 sessions: ours is the session's address for IPv6
        routes, the interface's IPv4 address for IPv4 routes."""
        self.hears("a", OWN6, nexthop=VPP6, as_path=[65000])
        self.hears("c", OWN6, nexthop=VPP6)
        self.hears("a", OWN4, nexthop=VPP4)
        self.add6("a", P6, med=7)
        self.installed(P6, self.ADDR6["a"])
        self.hears("b", P6, nexthop=VPP6, as_path=[65000, 65001], med=None)
        self.hears("d", P6, nexthop=self.ADDR6["a"], as_path=[65001], med=7)
        self.addCleanup(self.s["a"].withdraw, P4)
        self.s["a"].add(P4, nexthop=self.ADDR4["a"])
        self.wait_for(
            lambda: self.fib().get(P4) == {self.ADDR4["a"]},
            msg="IPv4 route from an IPv6 peer not installed",
        )
        self.hears("b", P4, nexthop=VPP4)
        self.hears("d", P4, nexthop=self.ADDR4["a"])

    def test_05_no_ipv4_address(self):
        """Without an IPv4 address on the interface, IPv4 routes of ours can't
        go to an IPv6 peer: not sent, rather than with next hop 0."""
        d, n = self.s["d"], self.s["d"].sessions()
        c = self.s["c"].sessions()
        self.cli(f"set interface ip address del tap0 {VPP4}/24")
        try:
            self.cli(f"clear bgp session {d.ip}")
            d.up(n)
            self.hears("d", OWN6, nexthop=VPP6)
            self.assertIsNone(self.got("d", OWN4))
            self.assertIn("no IPv4 address for the next hop", self.cli("show logging"))
        finally:
            self.cli(f"set interface ip address tap0 {VPP4}/24")
            self.cli(f"clear bgp session {d.ip}")
            self.cli(f"clear bgp session {self.s['c'].ip}")
            d.up(n + 1)
            self.s["c"].up(c)
        self.hears("d", OWN4, nexthop=VPP4)

    def test_06_ttl_security(self):
        """GTSM on IPv6: the hop limit."""
        a = self.s["a"]
        self.addCleanup(a.cmd, "config", ttl=0)
        a.cmd("config", ttl=255)
        n = a.sessions()
        self.cli(f"bgp peer ttl-security {a.ip} hops 1")
        self.addCleanup(self.cli, f"bgp peer ttl-security {a.ip} off")
        self.cli(f"clear bgp session {a.ip}")
        a.up(n)
        a.cmd("config", ttl=64)
        self.cli(f"clear bgp session {a.ip}")
        time.sleep(7)
        self.assertNotIn("BGP state = Established", self.peer("a"))
        self.assertIn("GTSM", self.cli("show errors"))
        self.cli(f"bgp peer ttl-security {a.ip} off")
        n = a.sessions()
        self.cli(f"bgp peer connect {a.ip}")
        self.wait_for(
            lambda: "BGP state = Established" in self.peer("a"),
            40,
            "not up again without TTL security",
        )

    def test_07_bmp(self):
        """BMP: the V flag and the IPv6 addresses."""
        c = self.s["c"]
        c.cmd("bmp_start", port=1790)
        self.cli(f"bgp bmp station {c.ip} port 1790 retry 2")
        self.addCleanup(self.cli, f"bgp bmp station {c.ip} del")

        def ups():
            return {
                m["peer"]: m["local"]
                for m in c.cmd("bmp_received")["messages"]
                if m["type"] == "up"
            }

        self.wait_for(lambda: len(ups()) == 4, msg="BMP Peer Up missing")
        self.assertEqual(
            ups(), {v[0]: VPP6 if ":" in v[0] else VPP4 for v in self.PEERS.values()}
        )
        self.assertEqual(
            {
                m["peer"]: m["peer_id"]
                for m in c.cmd("bmp_received")["messages"]
                if m["type"] == "up"
            },
            {v[0]: v[2] for v in self.PEERS.values()},
            "BGP IDs",
        )

    def no_station(self, c):
        if c.ip in self.cli("show bgp bmp"):
            self.cli(f"bgp bmp station {c.ip} del")

    def bmp_station(self, c, port=1791):
        """(Re)connect c's BMP station; returns the route monitoring of the
        table dump, once it is complete for every peer and AFI/SAFI."""
        self.no_station(c)
        c.cmd("bmp_clear")
        self.cli(f"bgp bmp station {c.ip} port {port} retry 2")

        def dump():
            return [m for m in c.cmd("bmp_received")["messages"] if m["type"] == "rm"]

        def eors():
            return sorted(
                (m["peer"], m.get("afi", 1))
                for m in dump()
                if m["eor"] or m.get("mp_eor")
            )

        want = sorted((v[0], afi) for v in self.PEERS.values() for afi in (1, 2, 25))
        self.wait_for(
            lambda: len(eors()) >= len(want), 60, lambda: f"BMP table dump: {eors()}"
        )
        self.assertEqual(eors(), want, "one End-of-RIB per peer and AFI/SAFI")
        return dump()

    def test_08_bmp_dump(self):
        """The table dump of a station that connects later: IPv6 paths, and
        EVPN routes of every type exactly as the peer sent them, once each,
        without what was withdrawn or replaced; also with ADD-PATH, and
        larger than what is queued at once."""
        a, c = self.s["a"], self.s["c"]
        c.cmd("bmp_start", port=1791)
        self.addCleanup(self.no_station, c)
        esi = "00112233445566778899"
        routes = [
            dict(type=1, vni=5000, vtep="9.9.9.21", esi=esi),
            dict(
                type=2,
                vni=5000,
                vtep="9.9.9.21",
                mac="02:aa:00:00:00:01",
                ip="172.16.50.21",
                seq=3,
            ),
            dict(
                type=2,
                vni=5000,
                vtep="9.9.9.21",
                mac="02:aa:00:00:00:02",
                ip="2001:db8:50::2",
                l3vni=9000,
                rmac="02:bb:00:00:00:01",
            ),
            dict(type=3, vni=5000, vtep="9.9.9.21"),
            dict(type=4, vni=5000, vtep="9.9.9.21", esi=esi),
            dict(type=5, vni=9000, vtep="9.9.9.21", prefix="192.168.60.0/23"),
            dict(
                type=5,
                vni=9000,
                vtep="9.9.9.21",
                prefix="2001:db8:60::/48",
                as_path=[65001, 64512],
            ),
        ]
        gone = dict(type=2, vni=5000, vtep="9.9.9.21", mac="02:aa:00:00:00:03")
        for r in routes + [gone]:
            self.addCleanup(a.cmd, "route", op="del", **r)

        def evpn(msgs):
            return sorted(
                (m["nlri"], m["nexthop"], sorted(m["attrs"].items()))
                for m in msgs
                if m.get("afi") == 25
                and m["nlri"]
                and "nexthop" in m
                and m["peer"] == a.ip
            )

        def check():
            """Live updates, then the dump of a new connection: the same"""
            self.bmp_station(c)
            c.cmd("bmp_clear")
            for r in routes + [gone]:
                a.cmd("route", op="add", **r)

            def live():
                return evpn(c.cmd("bmp_received")["messages"])

            self.wait_for(
                lambda: len(live()) == len(routes) + 1,
                20,
                lambda: f"live updates: {live()}",
            )
            want = live()
            # Replaced: only the last one is in the table
            c.cmd("bmp_clear")
            routes[1]["seq"] += 1
            a.cmd("route", op="add", **routes[1])
            a.cmd("route", op="del", **gone)
            self.wait_for(
                lambda: any(
                    m.get("afi") == 25 and m["nlri"] and "nexthop" not in m
                    for m in c.cmd("bmp_received")["messages"]
                ),
                20,
                "withdrawal",
            )
            new = live()
            self.assertEqual(len(new), 1)
            want = [
                w for w in want if w[0] != new[0][0] and "02aa00000003" not in w[0]
            ] + new
            dump = self.bmp_station(c)
            self.assertEqual(evpn(dump), sorted(want))
            self.assertFalse(
                [m for m in dump if m.get("afi") == 25 and m["post_policy"]],
                "EVPN is pre-policy",
            )

        check()

        # IPv6, from the RIB: post-policy
        self.add6("a", "2001:db8:a7::/47", as_path=[65001, 64999], med=7)
        self.wait_for(
            lambda: "2001:db8:a6::/47" in self.cli("show bgp ipv6"), msg="IPv6 route"
        )
        m = [
            m
            for m in self.bmp_station(c)
            if m.get("afi") == 2 and m["nlri"] and m["peer"] == a.ip
        ]
        self.assertEqual(len(m), 1, m)
        self.assertEqual(
            (m[0]["nlri"], m[0]["as_path"], m[0]["attrs"]["4"], m[0]["post_policy"]),
            ("2f20010db800a6", [65001, 64999], "00000007", True),
        )
        self.assertEqual(
            m[0]["nexthop"][:32], ipaddress.IPv6Address(self.ADDR6["a"]).packed.hex()
        )

        # ADD-PATH: with the path IDs
        self.addCleanup(self.reopen, a, add_path=0)
        self.addCleanup(self.cli, f"bgp peer add-path {a.ip} l2vpn-evpn disable")
        self.cli(f"bgp peer add-path {a.ip} l2vpn-evpn receive")
        a.cmd("withdraw_all")  # else sent again, without path IDs
        self.wait_for(lambda: not self.evpn_count(), msg="EVPN routes left")
        self.reopen(a, add_path=2)
        for i, r in enumerate(routes + [gone]):
            r["path_id"] = 70 + i
        check()

    def test_27_bmp_statistics(self):
        """Statistics Reports: the routes held from each peer, in all and by
        AFI/SAFI; after the table dump, and again each minute."""
        a, c = self.s["a"], self.s["c"]
        c.cmd("bmp_start", port=1793)
        self.addCleanup(self.no_station, c)
        self.add6("a", P6)
        self.add6("a", Q6)
        self.addCleanup(a.withdraw, "203.0.113.0/24")
        a.add("203.0.113.0/24", nexthop=self.ADDR4["a"])
        self.installed(Q6, self.ADDR6["a"])
        self.wait_for(lambda: "203.0.113.0/24" in self.fib(), msg="IPv4 route")
        self.bmp_station(c, 1793)

        def stats(peer):
            return [
                m["stats"]
                for m in c.cmd("bmp_received")["messages"]
                if m["type"] == "stats" and m["peer"] == peer
            ]

        self.wait_for(
            lambda: all(stats(v[0]) for v in self.PEERS.values()),
            10,
            "no Statistics Report for some peer",
        )
        self.assertEqual(
            stats(a.ip), [[[7, 3], [9, 1, 1, 1], [9, 2, 1, 2], [9, 25, 70, 0]]]
        )
        self.assertEqual(stats(self.PEERS["b"][0])[0][0], [7, 0])
        a.cmd("ipv6", op="del", prefix=Q6)
        self.installed(Q6, None)
        self.wait_for(lambda: len(stats(a.ip)) == 2, 70, "no second report")
        self.assertEqual(stats(a.ip)[1][0], [7, 2])
        self.assertRegex(
            self.cli("show bgp bmp"), r"sent: \d+ route monitoring, 8 stat"
        )

    def reopen(self, sp, **config):
        n = sp.sessions()
        sp.cmd("config", **config)
        sp.cmd("close")

        def up():
            if sp.sessions() == n:  # do not wait for the idle hold time
                self.cli(f"bgp peer connect {sp.ip}")
            return sp.sessions() > n

        self.wait_for(up, 40, "session not up again")
        sp.up(n)

    def test_09_bmp_large_dump(self):
        """20000 EVPN routes: several times what the dump queues at once. All
        arrive, and changes made during the dump are not lost."""
        a, c = self.s["a"], self.s["c"]
        c.cmd("bmp_start", port=1792)
        self.addCleanup(self.no_station, c)
        self.cli("set logging class bgp level warn")
        self.addCleanup(self.cli, "set logging class bgp level debug")
        blk = dict(vni=5001, vteps=["9.9.9.21"], seq=0)
        self.addCleanup(a.cmd, "withdraw_all")
        a.cmd("macs", op="add", start=0, count=20000, **blk)
        self.wait_for(
            lambda: self.evpn_count() >= 20000,
            60,
            lambda: f"{self.evpn_count()} EVPN routes",
        )
        self.no_station(c)
        c.cmd("bmp_clear")
        self.cli(f"bgp bmp station {c.ip} port 1792 retry 2")
        self.wait_for(lambda: c.cmd("bmp_received")["messages"], 20, "BMP")
        a.cmd("macs", op="del", start=19000, count=1000, **blk)
        a.cmd("macs", op="add", start=30000, count=500, **blk)

        def table():
            """What a collector has after the messages so far"""
            t = set()
            for m in c.cmd("bmp_received")["messages"]:
                if m["type"] != "rm" or m.get("afi") != 25 or m["peer"] != a.ip:
                    continue
                b, macs = bytes.fromhex(m["nlri"]), set()
                while b:
                    macs.add(b[25:31].hex())  # type 2: MAC at 2 + 23
                    b = b[2 + b[1] :]
                t = t | macs if "nexthop" in m else t - macs
            return t

        want = {f"0289{i:08x}" for i in (*range(19000), *range(30000, 30500))}
        self.wait_for(
            lambda: table() == want,
            60,
            lambda: f"{len(table())} routes, not {len(want)}",
        )
        self.assertEqual(
            [
                m["type"]
                for m in c.cmd("bmp_received")["messages"]
                if m["type"] in ("init", "closed", "down")
            ],
            ["init"],
            "the station was reset",
        )

    def evpn_count(self):
        return self.vapi.bgp_evpn_dataplane_summary().rib_routes

    # ---- filters ---------------------------------------------------------------
    def test_10_prefix_list(self):
        """In and out, ge/le, changed with the session up; IPv4 not touched."""
        n = self.s["a"].sessions()
        self.entry("prefix-list", "L6", "seq 10 deny 2001:db8:a::/48")
        self.entry("prefix-list", "L6", "seq 20 permit 2001:db8::/32 ge 40 le 48")
        self.addCleanup(self.s["a"].withdraw, P4)
        self.s["a"].add(P4, nexthop=self.ADDR4["a"])
        for p in (P6, Q6, "2001:db8:c:1::/64", "2001:db8::/32", "2001:dead::/40"):
            self.add6("a", p)
            self.installed(p, self.ADDR6["a"])
        self.filter("a", "in", "prefix-list", "L6")
        for p in (P6, "2001:db8:c:1::/64", "2001:db8::/32", "2001:dead::/40"):
            self.installed(p, None)
        self.installed(Q6, self.ADDR6["a"])
        self.assertEqual(self.fib().get(P4), {self.ADDR4["a"]})
        # the list changes: applied at once
        self.cli("bgp prefix-list L6 seq 10 del")
        self.installed(P6, self.ADDR6["a"])
        # outbound
        self.hears("b", P6)
        self.filter("b", "out", "prefix-list", "L6")
        self.hears("b", P6)
        self.entry("prefix-list", "L6", "seq 5 deny 2001:db8:b::/48")
        self.silent("b", Q6)
        self.hears("b", OWN6)
        self.entry("prefix-list", "L6", "seq 6 deny 2001:db8:ffff::/48")
        self.silent("b", OWN6)
        self.hears("b", OWN4)
        self.assertEqual(self.s["a"].sessions(), n, "session reset")

    def test_11_families(self):
        """One list for both families; a 0.0.0.0/0 entry is not ::/0."""
        self.add6("a", P6)
        self.installed(P6, self.ADDR6["a"])
        self.entry("prefix-list", "ANY", "seq 10 permit 0.0.0.0/0 le 32")
        self.filter("a", "in", "prefix-list", "ANY")
        self.installed(P6, None)
        self.entry("prefix-list", "ANY", "seq 20 permit ::/0 le 128")
        self.installed(P6, self.ADDR6["a"])
        out = self.cli("show bgp lists")
        self.assertIn("seq 10 permit 0.0.0.0/0 le 32", out)
        self.assertIn("seq 20 permit ::/0 le 128", out)
        for bad in ("2001:db8::/129", "2001:db8::/48 le 40", "10.0.0.0/8 le 48"):
            self.refused(f"bgp prefix-list ANY seq 30 permit {bad}", "need len")

    def test_12_community_list(self):
        """Community-lists, in and out."""
        self.entry("community-list", "C6", "seq 10 permit 65001:1")
        self.filter("a", "in", "community-list", "C6")
        self.add6("a", P6, communities=["65001:1"])
        self.add6("a", Q6, communities=["65001:2"])
        self.installed(P6, self.ADDR6["a"])
        self.installed(Q6, None)
        self.filter("b", "out", "community-list", "C6")
        self.hears("b", P6, communities=["65001:1"])
        self.silent("b", OWN6)

    def test_13_route_policy_in(self):
        """Every "set" inbound, seen by the iBGP peer."""
        self.entry("prefix-list", "P", f"seq 10 permit {P6}")
        self.entry(
            "route-policy",
            "IN",
            "seq 10 permit match prefix-list P "
            "set local-pref 250 set med 33 set as-path prepend 64999 2 "
            f"set community add 65000:7 set next-hop {self.ADDR6['b']}",
        )
        self.filter("a", "in", "route-policy", "IN")
        self.add6("a", P6)
        self.add6("a", Q6)
        self.installed(P6, self.ADDR6["b"])
        self.installed(Q6, None)
        self.hears(
            "d",
            P6,
            local_pref=250,
            med=33,
            as_path=[64999, 64999, 65001],
            communities=["65000:7"],
            nexthop=self.ADDR6["b"],
        )
        # best path: local preference from the policy beats the shorter path
        self.add6("b", P6)
        self.hears("d", P6, local_pref=250)
        self.entry(
            "route-policy",
            "IN",
            "seq 10 permit match prefix-list P "
            "set local-pref 50 set next-hop peer-address",
        )
        self.hears("d", P6, as_path=[65002])
        self.installed(P6, self.ADDR6["b"])

    def test_14_route_policy_out(self):
        """Every "set" outbound and each next hop, for a learned route and one
        of ours; an IPv4 next hop does not change IPv6 routes."""
        self.add6("a", P6, communities=["65001:1"])
        self.hears("b", P6, nexthop=VPP6)

        def out(rest):
            self.entry("route-policy", "OUT", f"seq 10 permit {rest}")

        out(
            "set med 5 set as-path prepend 65000 set community none "
            "set community add 65000:9"
        )
        self.filter("b", "out", "route-policy", "OUT")
        self.hears(
            "b",
            P6,
            med=5,
            as_path=[65000, 65000, 65001],
            communities=["65000:9"],
            nexthop=VPP6,
        )
        self.hears("b", OWN6, med=5, as_path=[65000, 65000], communities=["65000:9"])
        out("set next-hop unchanged")
        self.hears("b", P6, nexthop=self.ADDR6["a"], communities=["65001:1"])
        self.hears("b", OWN6, nexthop=VPP6)
        out("set next-hop 2001:db8:39::99")
        self.hears("b", P6, nexthop=NET + "99")
        out(f"set next-hop {self.ADDR6['b']}")  # its own: never
        self.hears("b", P6, nexthop=VPP6)
        out("set next-hop 10.39.39.9")
        self.hears("b", P6, nexthop=VPP6)
        self.filter("d", "out", "route-policy", "OUT")
        out("set next-hop self set local-pref 70")
        self.hears("d", P6, nexthop=VPP6, local_pref=70)
        self.refused(
            "bgp route-policy OUT seq 20 permit set next-hop fe80::1", "unicast"
        )

    def test_24_next_hop_self_update_source(self):
        """update-source loopback: IPv4 routes get its IPv4 address and IPv6
        routes its IPv6 address, whatever the session runs over."""
        l4, l6 = "10.255.24.1", "2001:db8:24::1"
        loop = self.cli("create loopback interface").strip()
        self.addCleanup(self.cli, f"delete loopback interface intfc {loop}")
        self.cli(f"set interface state {loop} up")
        self.cli(f"set interface ip address {loop} {l4}/32")
        self.cli(f"set interface ip address {loop} {l6}/128")
        self.entry("route-policy", "US", "seq 10 permit set next-hop self")
        self.add6("a", P6)
        ns = {n: self.s[n].sessions() for n in "cd"}
        for n in "cd":  # over IPv4, over IPv6
            ip = self.s[n].ip
            self.filter(n, "out", "route-policy", "US")
            self.hears(n, P6, nexthop=VPP6)
            self.cli(f"bgp peer set {ip} update-source {loop}")
            self.addCleanup(self.cli, f"bgp peer set {ip} update-source none")
            for p in (P6, OWN6):
                self.hears(n, p, nexthop=l6)
            self.hears(n, OWN4, nexthop=l4)
            self.assertIn(f"Next hop self: {l4}, {l6}", self.peer(n))
            (o,) = self.vapi.bgp_peer_dump(remote_addr=ip)
            self.assertEqual(
                (str(o.next_hop_self_ip4), str(o.next_hop_self_ip6)), (l4, l6)
            )
        # By address: the family of the session only
        d, c = self.s["d"].ip, self.s["c"].ip
        self.cli(f"bgp peer set {d} update-source {l6}")
        self.hears("d", P6, nexthop=l6)
        self.hears("d", OWN4, nexthop=VPP4)
        self.refused(f"bgp peer set {d} update-source {l4}", "address family")
        self.refused(f"bgp peer set {c} update-source {l6}", "address family")
        # Goes before the global IPv6 next hop
        self.addCleanup(self.cli, "bgp ipv6-unicast next-hop auto")
        self.cli(f"bgp ipv6-unicast next-hop {NET}77")
        self.cli(f"clear bgp soft {d} outbound")
        self.hears("d", P6, nexthop=l6)
        self.cli(f"bgp peer set {d} update-source none")
        self.hears("d", P6, nexthop=NET + "77")
        for n in "cd":
            self.assertEqual(self.s[n].sessions(), ns[n], "session was reset")

    def test_25_why_best(self):
        """Why an IPv6 path is the best or not, by CLI and API."""
        a, b = self.ADDR6["a"], self.ADDR6["b"]
        self.add6("a", P6)
        self.add6("b", P6, as_path=[65002, 65100])
        want = {
            a: f"best: shorter AS path than the path from {b} (1 vs 2)",
            b: f"not best: longer AS path than the path from {a} (2 vs 1)",
        }

        def have():
            got = {
                str(r.peer): r.reason
                for r in self.vapi.bgp_route_dump(
                    afi_safi=V6, use_prefix=True, prefix=P6
                )
            }
            out = self.cli(f"show bgp ipv6 {P6} detail")
            return {ip: w for ip, w in got.items() if f"\n    {w}\n" in out}

        self.wait_for(lambda: have() == want, 15, lambda: f"want {want}, have {have()}")

    def test_15_fail_closed(self):
        """RFC 8212 and undefined lists, per address family."""
        self.add6("a", P6)
        self.add6("d", Q6)
        self.installed(P6, self.ADDR6["a"])
        self.hears("b", OWN6)
        self.addCleanup(self.cli, "bgp ebgp-requires-policy off")
        self.cli("bgp ebgp-requires-policy on")
        self.installed(P6, None)
        self.installed(Q6, self.ADDR6["d"])  # iBGP is exempt
        self.silent("b", OWN6)
        self.hears("d", OWN6)
        self.assertIn("no IPv6 unicast route is accepted", self.peer("a"))
        self.entry("prefix-list", "ALL", "seq 10 permit ::/0 le 128")
        self.filter("a", "in", "prefix-list", "ALL", "ipv4-unicast")
        time.sleep(1)
        self.installed(P6, None)  # an IPv4 filter does not open IPv6
        self.filter("a", "in", "prefix-list", "ALL")
        self.installed(P6, self.ADDR6["a"])
        self.assertNotIn("no IPv6 unicast route is accepted", self.peer("a"))
        self.filter("a", "in", "prefix-list", "NOSUCH")
        self.installed(P6, None)
        self.assertIn("NOSUCH (not defined", self.peer("a"))

    def test_16_api(self):
        """The same through the API, and back out of its dumps."""
        v = self.vapi
        v.bgp_prefix_list_entry_add_del(
            is_add=1, name="LA", seq=10, permit=1, prefix="2001:db8:a::/48", le=64
        )
        self.addCleanup(v.bgp_policy_del, type=0, name="LA")
        e = v.bgp_prefix_list_entry_dump()[0]
        self.assertEqual((str(e.prefix), e.ge, e.le), ("2001:db8:a::/48", 0, 64))
        v.bgp_route_policy_entry_add_del(
            is_add=1,
            entry=dict(
                name="RA",
                seq=10,
                permit=1,
                match_prefix_list="LA",
                next_hop_type=1,
                next_hop=self.ADDR6["b"],
                n_communities=0,
                communities=[],
            ),
        )
        self.addCleanup(v.bgp_policy_del, type=3, name="RA")
        self.assertEqual(
            str(v.bgp_route_policy_entry_dump()[0].entry.next_hop), self.ADDR6["b"]
        )
        ip = self.s["a"].ip
        v.bgp_peer_set_filter(remote_addr=ip, inbound=1, type=3, name="RA", afi_safi=V6)
        self.addCleanup(
            v.bgp_peer_set_filter,
            remote_addr=ip,
            inbound=1,
            type=3,
            name="",
            afi_safi=V6,
        )
        c = v.bgp_peer_config_dump(remote_addr=ip)[0]
        self.assertEqual((c.ipv6_route_policy_in, c.route_policy_in), ("RA", ""))
        self.add6("a", P6)
        self.add6("a", Q6)
        self.installed(P6, self.ADDR6["b"])
        self.installed(Q6, None)
        with v.assert_negative_api_retval():
            v.bgp_peer_set_filter(
                remote_addr=ip, inbound=1, type=3, name="RA", afi_safi=EVPN
            )
        with v.assert_negative_api_retval():  # not a kind of filter
            v.bgp_peer_set_filter(
                remote_addr=ip, inbound=1, type=2, name="RA", afi_safi=V6
            )
        v.bgp_peer_route_refresh(remote_addr=ip, afi_safi=V6)
        self.wait_for(
            lambda: ["ipv6", 0] in self.s["a"].cmd("received")["refreshes"],
            msg="no ROUTE-REFRESH for IPv6 unicast",
        )

    # ---- show commands ---------------------------------------------------------
    def rib(self, args=""):
        """Prefixes in "show bgp rib", by address family."""
        out, fam = {}, None
        for ln in self.cli(f"show bgp rib {args}".strip()).splitlines():
            m = re.match(r"BGP RIB \((IPv\d) unicast\)", ln)
            if m:
                fam = out.setdefault(m[1], set())
            m = re.match(r"  ([0-9a-f:.]+/\d+)  ", ln)
            if m:
                fam.add(m[1])
        return out

    def test_20_show_families(self):
        """IPv4, IPv6 or both; by prefix, address and peer."""
        more = "2001:db8:a:1::/64"
        self.s["a"].add(P4, nexthop=self.ADDR4["a"])
        self.addCleanup(self.s["a"].withdraw, P4)
        self.add6("a", P6)
        self.add6("b", P6)
        self.add6("b", more)
        self.wait_for(
            lambda: more in self.fib6() and P6 in self.fib6() and P4 in self.fib()
        )
        both = self.rib()
        self.assertEqual(set(both), {"IPv4", "IPv6"})
        self.assertIn(P4, both["IPv4"])
        self.assertLessEqual({P6, more, OWN6}, both["IPv6"])
        self.assertEqual(self.rib("ipv4-unicast ipv6-unicast"), both)
        self.assertEqual(self.rib("ipv4-unicast"), {"IPv4": both["IPv4"]})
        self.assertEqual(self.rib("ipv6-unicast"), {"IPv6": both["IPv6"]})
        a, b = self.s["a"].ip, self.s["b"].ip
        for args, want in (
            (P4, {"IPv4": {P4}}),
            ("203.0.113.7", {"IPv4": {P4}}),
            ("203.0.114.7", {"IPv4": set()}),
            (P6, {"IPv6": {P6, more}}),
            (more, {"IPv6": {more}}),
            ("2001:db8:a:1::5", {"IPv6": {P6, more}}),
            ("2001:db8:a:2::5", {"IPv6": {P6}}),
            (f"peer {a}", {"IPv4": {P4}, "IPv6": {P6}}),
            (f"{P6} peer {a}", {"IPv6": {P6}}),
            (f"ipv6-unicast peer {b}", {"IPv6": {P6, more}}),
        ):
            self.assertEqual(self.rib(args), want, args)
        self.assertIn("other address family", self.cli(f"show bgp rib ipv4 {P6}"))
        for bad in ("10.0.0.0/33", "2001:db8::/129", "x", "l2vpn-evpn"):
            self.assertIn("unknown input", self.cli(f"show bgp rib {bad}"), bad)
        self.assertIn("Matching: 2 path(s)", self.cli(f"show bgp ipv6 {P6} peer {b}"))

        titles = {
            "ipv4-unicast": "IPv4 Unicast",
            "ipv6-unicast": "IPv6 Unicast",
            "l2vpn-evpn": "L2VPN EVPN",
        }
        for cmd in (
            "show bgp routes",
            f"show bgp routes advertised to {b}",
            f"show bgp routes received from {b}",
        ):
            out = self.cli(cmd)
            for t in titles.values():
                self.assertIn(f"{t} Routes", out, cmd)
            for k, t in titles.items():
                one = self.cli(f"{cmd} {k}")
                self.assertEqual(
                    [x for x in titles.values() if f"{x} Routes" in one], [t], one
                )
            self.assertIn("unknown input", self.cli(f"{cmd} bogus"))
        # What the peer really has, with the next hop it was told
        out = self.cli(f"show bgp routes advertised to {b} ipv6-unicast")
        have = {
            r["prefix"]: r["nexthop"]
            for r in self.s["b"].cmd("received")["routes"]
            if r["afi"] == "ipv6"
        }
        self.assertEqual(dict(re.findall(r"^  (\S+/\d+) +(\S+)", out, re.M)), have)
        self.assertIn(OWN6, self.cli("show bgp routes ipv6-unicast"))

    def test_22_route_api(self):
        """bgp_route_dump and bgp_peer_stats_dump: what the CLI shows, for both
        families, every view and filter."""
        v, (a, b) = self.vapi, (self.s[n].ip for n in "ab")
        more = "2001:db8:a:1::/64"
        self.s["a"].add(P4, nexthop=self.ADDR4["a"], as_path=[65001, 65100], med=7)
        self.addCleanup(self.s["a"].withdraw, P4)
        self.add6("a", P6, as_path=[65001, 65100, 65101], med=9)
        self.add6("b", P6)
        self.add6("b", more)
        self.wait_for(
            lambda: more in self.fib6()
            and P6 in self.fib6()
            and P4 in self.fib()
            and self.got("b", P4)
            and self.got("a", more)
        )

        def dump(afi, **kw):
            return v.bgp_route_dump(afi_safi=afi, **kw)

        def peer(r):
            return None if r.local else str(r.peer)

        # Every path, by the filters of "show bgp rib"
        for afi, fam in ((V4, "IPv4"), (V6, "IPv6")):
            rib = dump(afi)
            self.assertEqual(
                {str(r.prefix) for r in rib}, self.rib(f"{fam.lower()}-unicast")[fam]
            )
            self.assertEqual(len(rib), 1 if afi == V4 else 4)
        for afi, args, kw in (
            (V6, P6, dict(use_prefix=True, prefix=P6)),
            (V6, more, dict(use_prefix=True, prefix=more)),
            (
                V6,
                "2001:db8:a:1::5",
                dict(use_prefix=True, covering=True, prefix="2001:db8:a:1::5/128"),
            ),
            (
                V6,
                "2001:db8:a:2::5",
                dict(use_prefix=True, covering=True, prefix="2001:db8:a:2::5/128"),
            ),
            (
                V4,
                "203.0.113.7",
                dict(use_prefix=True, covering=True, prefix="203.0.113.7/32"),
            ),
            (
                V4,
                "203.0.114.7",
                dict(use_prefix=True, covering=True, prefix="203.0.114.7/32"),
            ),
            (V6, f"ipv6-unicast peer {b}", dict(peer=b)),
            (V4, f"ipv4-unicast peer {a}", dict(peer=a)),
        ):
            self.assertEqual(
                {str(r.prefix) for r in dump(afi, **kw)},
                self.rib(args)["IPv4" if afi == V4 else "IPv6"],
                args,
            )
        # nothing, not everything
        self.assertEqual(dump(V4, use_prefix=True, prefix=P6), [])
        self.assertEqual(dump(EVPN), [])
        self.assertEqual(dump(V4, view=1) + dump(V4, view=2) + dump(V4, view=9), [])

        # One path in full
        (r,) = dump(V4, use_prefix=True, prefix=P4)
        self.assertEqual(
            (
                str(r.prefix),
                str(r.next_hop),
                peer(r),
                r.med,
                r.local_pref,
                list(r.as_path),
                r.origin,
            ),
            (P4, self.ADDR4["a"], a, 7, 100, [65001, 65100], 0),
        )
        self.assertTrue(r.best and r.usable and r.installed)
        self.assertFalse(r.stale or r.damped or r.multipath or r.llgr_stale)
        self.assertEqual((list(r.tables)[: r.n_tables], r.rpki), ([0], 1))
        self.assertLess(r.age, 60)
        # ours: in the RIB if IPv6
        self.assertEqual(dump(V4, use_prefix=True, prefix=OWN4), [])
        self.assertIn(OWN4, {str(x.prefix) for x in v.bgp_prefix_dump()})
        (own,) = dump(V6, use_prefix=True, prefix=OWN6)
        self.assertEqual((peer(own), own.n_as_path), (None, 0))
        p = {
            peer(r): r
            for r in dump(V6, use_prefix=True, prefix=P6)
            if str(r.prefix) == P6
        }
        self.assertEqual(set(p), {a, b})
        self.assertEqual(
            (list(p[a].as_path), p[a].med, str(p[a].next_hop)),
            ([65001, 65100, 65101], 9, self.ADDR6["a"]),
        )
        self.assertEqual(
            [(p[x].best, p[x].installed) for x in (a, b)],
            [(False, False), (True, True)],
            "the shorter path is best",
        )

        # What a peer has from us: what it says it has
        for afi, fam in ((V4, "ipv4"), (V6, "ipv6")):
            have = {
                (r["prefix"], r["nexthop"])
                for r in self.s["b"].cmd("received")["routes"]
                if r["afi"] == fam
            }
            adv = dump(afi, view=1, peer=b)
            self.assertEqual({(str(r.prefix), str(r.next_hop)) for r in adv}, have)
        one = dump(V6, view=1, peer=b, use_prefix=True, prefix=OWN6)
        self.assertEqual([str(r.prefix) for r in one], [OWN6])

        # What a peer sent, with the route its filter refuses
        self.assertEqual(dump(V4, view=2, peer=a), [], "not kept")
        self.cli("bgp prefix-list NONE seq 10 deny 0.0.0.0/0 le 32")
        self.cli(f"bgp peer soft-reconfiguration {a} inbound")
        self.cli(f"bgp peer filter {a} in prefix-list NONE")
        self.addCleanup(self.cli, "bgp prefix-list NONE del")
        self.addCleanup(self.cli, f"bgp peer soft-reconfiguration {a} inbound no")
        self.addCleanup(self.cli, f"bgp peer filter {a} in prefix-list none")
        self.s["a"].add(P4, nexthop=self.ADDR4["a"], as_path=[65001, 65100], med=8)
        self.wait_for(lambda: dump(V4, view=2, peer=a) and not dump(V4, peer=a))
        (r,) = dump(V4, view=2, peer=a)
        self.assertEqual(
            (str(r.prefix), r.med, list(r.as_path), peer(r)), (P4, 8, [65001, 65100], a)
        )
        self.assertIn(P4, self.cli(f"show bgp routes received from {a} ipv4-unicast"))

        # The counters of "show bgp peer"
        st = {str(x.remote_addr): x for x in v.bgp_peer_stats_dump()}
        self.assertEqual(set(st), {s.ip for s in self.s.values()})
        (x,) = v.bgp_peer_stats_dump(remote_addr=b)
        out = self.cli(f"show bgp peer {b}")
        rx, wd, n, adv = map(
            int,
            re.search(
                r"IPv6 unicast routes: received (\d+), withdrawn (\d+), in RIB (\d+), "
                r"advertised (\d+)",
                out,
            ).groups(),
        )
        self.assertEqual(
            (x.ipv6_received, x.ipv6_withdrawn, x.ipv6_routes, x.ipv6_advertised),
            (rx, wd, n, adv),
        )
        self.assertEqual((n, str(x.remote_id)), (2, self.PEERS["b"][2]))
        self.assertIn(f"advertised {x.ipv4_advertised},", out)
        self.assertTrue(x.cap_ipv6_unicast and x.cap_as4)
        self.assertEqual((x.bfd_state, x.bfd_downs, x.reconnect_in), (0, 0, 0))
        self.assertTrue(0 < x.hold_remaining <= 90)

    def test_23_times(self):
        """1d5h24m30s: how long a path is known and in the FIB, and a session
        up; by CLI and API."""
        a, b = (self.PEERS[x][0] for x in "ab")
        units = {"d": 86400, "h": 3600, "m": 60, "s": 1}

        def secs(t):
            self.assertRegex(t, r"^(\d+d)?(\d+h)?(\d+m)?\d+s$")
            return sum(int(n) * units[u] for n, u in re.findall(r"(\d+)([dhms])", t))

        def near(shown, api):
            self.assertLessEqual(abs(secs(shown) - api), 2, (shown, api))

        for v6, p, mark in ((False, P4, "203.0.114.0/24"), (True, P6, Q6)):
            fam = "ipv6-unicast" if v6 else "ipv4-unicast"

            def add(n, prefix=p, more=0, **kw):
                path = [self.PEERS[n][1]] + [65100 + i for i in range(more)]
                if v6:
                    self.add6(n, prefix, as_path=path, **kw)
                else:
                    self.s[n].add(prefix, nexthop=self.ADDR4[n], as_path=path, **kw)
                    self.addCleanup(self.s[n].withdraw, prefix)

            def path(n):
                """The path by API; the CLI must show the same times."""
                ip = self.PEERS[n][0]

                def dump():
                    return [
                        x
                        for x in self.vapi.bgp_route_dump(
                            afi_safi=V6 if v6 else V4,
                            use_prefix=True,
                            prefix=p,
                            peer=ip,
                        )
                    ]

                r = dump()
                for _ in range(5):
                    if not r:
                        return None
                    row = [
                        ln.split()
                        for ln in self.cli(f"show bgp rib {fam} peer {ip}").splitlines()
                        if ln.split()[:1] == [p]
                    ]
                    # An UPDATE handled in between: read both again
                    was, r = r, dump()
                    if row and r and r[0].installed == was[0].installed:
                        break
                (row,) = row
                near(row[7], r[0].age)
                if r[0].installed:
                    near(row[8], r[0].installed_for)
                else:
                    self.assertEqual((row[8], r[0].installed_for), ("-", 0))
                return r[0]

            add("b", more=2)
            self.wait_for(lambda: path("b") and path("b").installed)
            time.sleep(2.2)
            add("b", more=2)  # the same again; mark is handled after it
            add("b", prefix=mark)
            self.wait_for(lambda: mark in (self.fib6() if v6 else self.fib()))
            x = path("b")
            self.assertGreaterEqual(min(x.age, x.installed_for), 2, fam)
            add("b", more=2, med=5)  # a change, the next hop is the same
            self.wait_for(lambda: path("b").med == 5)
            x = path("b")
            self.assertLess(x.age, 2, fam)
            self.assertGreaterEqual(x.installed_for, 2, fam)
            add("a")  # better: takes its place in the FIB
            self.wait_for(lambda: path("a") and path("a").installed)
            self.assertFalse(path("b").installed)
            self.assertLess(path("a").installed_for, 2)
            time.sleep(1.2)
            if v6:
                self.s["a"].cmd("ipv6", op="del", prefix=p)
            else:
                self.s["a"].withdraw(p)
            self.wait_for(lambda: path("b").installed)
            self.assertLess(path("b").installed_for, path("b").age + 1, fam)

        for ip in (a, b):
            (row,) = [
                ln.split()
                for ln in self.cli("show bgp peers").splitlines()
                if ln.split()[:1] == [ip]
            ]
            (s,) = self.vapi.bgp_peer_dump(remote_addr=ip)
            near(row[row.index("Established") + 1], s.uptime)
            out = self.cli(f"show bgp peer {ip}")
            near(re.search(r"Uptime: (\S+)", out)[1], s.uptime)
            for what in (
                "In this state for: ",
                "Hold timer expires in: ",
                "Last read: ",
                "Last write: ",
            ):
                secs(re.search(what + r"(\S+)", out)[1])

    def test_24_soft_reconfiguration(self):
        """Soft reconfiguration inbound for IPv6: the received paths are kept
        before the filters (show and API); a new inbound filter, and its
        removal, are applied from them without ROUTE-REFRESH; a withdraw
        takes a path out of them."""
        v, a = self.vapi, self.s["a"]
        ip = a.ip
        self.cli(f"bgp peer soft-reconfiguration {ip} inbound")
        self.addCleanup(self.cli, f"bgp peer soft-reconfiguration {ip} inbound no")
        keep, drop = "2001:db8:24:1::/64", "2001:db8:24:2::/64"
        for p in (keep, drop):
            self.add6("a", p)
            self.installed(p, self.ADDR6["a"])
        self.wait_for(
            lambda: drop
            in self.cli(f"show bgp routes received from {ip} ipv6-unicast"),
            15,
            lambda: self.cli(f"show bgp routes received from {ip} ipv6-unicast"),
        )
        got = {str(x.prefix) for x in v.bgp_route_dump(afi_safi=2, view=2, peer=ip)}
        self.assertTrue({keep, drop} <= got, got)

        refreshes = len(a.cmd("received")["refreshes"])
        n = a.sessions()
        self.entry("prefix-list", "SR6", f"seq 10 deny {drop}")
        self.entry("prefix-list", "SR6", "seq 20 permit ::/0 le 128")
        self.filter("a", "in", "prefix-list", "SR6")
        self.installed(drop, None)
        self.installed(keep, self.ADDR6["a"])
        # still stored: the filters come after
        self.assertIn(
            drop, self.cli(f"show bgp routes received from {ip} ipv6-unicast")
        )
        self.assertIn(
            "IPv6 unicast: re-applied", self.cli(f"clear bgp soft {ip} inbound")
        )
        self.cli(f"bgp peer filter {ip} ipv6-unicast in prefix-list none")
        self.installed(drop, self.ADDR6["a"])
        self.assertEqual(
            len(a.cmd("received")["refreshes"]),
            refreshes,
            "ROUTE-REFRESH sent with soft reconfiguration on",
        )
        self.assertEqual(a.sessions(), n, "session reset")

        a.cmd("ipv6", op="del", prefix=drop)
        self.installed(drop, None)
        self.wait_for(
            lambda: drop
            not in self.cli(f"show bgp routes received from {ip} ipv6-unicast"),
            15,
            "withdrawn path still in the Adj-RIB-In",
        )

    def test_21_layout(self):
        """Blank lines between sections, tables aligned whatever the addresses,
        no empty answer."""
        self.add6("a", P6)
        self.s["a"].add(P4, nexthop=self.ADDR4["a"])
        self.addCleanup(self.s["a"].withdraw, P4)
        self.installed(P6, self.ADDR6["a"])
        out = self.cli("show bgp")
        self.logger.info(out)
        lines = out.splitlines()
        for title in (
            "BGP Peers: 4 configured, 4 established",
            "Address Families",
            "BGP RIB (IPv4 unicast)",
            "BGP RIB (IPv6 unicast)",
        ):
            i = lines.index(title)
            self.assertEqual(lines[i - 1].strip(), "", f"before '{title}'\n{out}")
            self.assertNotEqual(lines[i - 2].strip(), "", f"two blank lines\n{out}")
        self.assertNotIn("\n\n\n", out)
        for cmd, first, col in (
            ("show bgp peers", "Remote Address", "State"),
            ("show bgp rib ipv6-unicast", "Prefix", "Peer"),
            ("show bgp rib ipv4-unicast", "Prefix", "Peer"),
        ):
            out = self.cli(cmd)
            rows = out.splitlines()
            i = next(k for k, r in enumerate(rows) if r.startswith(f"  {first} "))
            at = rows[i].index(f" {col} ") + 1
            n = 0
            for r in rows[i + 1 :]:
                if not r.strip():
                    break
                n += 1
                self.assertEqual(r[at - 2 : at], "  ", f"{cmd}: column {col}\n{out}")
                self.assertNotEqual(r[at], " ", f"{cmd}: column {col}\n{out}")
            self.assertTrue(n, out)
        for cmd in (
            "bmp",
            "rpki",
            "dampening",
            "aggregates",
            "lists",
            "policy",
            "confederation",
            "limits",
            "startup-config",
            "ipv4-unicast table",
            "routes",
            "l2vpn evpn es",
            "l2vpn evpn rib",
            "l2vpn evpn auto-rt",
            "l2vpn evpn route-map",
            "l2vpn evpn dataplane",
            "l2vpn evpn limits",
        ):
            out = self.cli(f"show bgp {cmd}")
            self.logger.info(f"show bgp {cmd}\n{out}")
            self.assertTrue(out.strip(), f"show bgp {cmd} says nothing")
            self.assertNotIn("BGP Status", out, cmd)
            self.assertNotIn("\n\n\n", out, cmd)
            self.assertFalse(out.startswith("\n"), f"{cmd}: starts with a blank line")
        for ip in (self.s["a"].ip, self.s["c"].ip):
            self.logger.info(self.cli(f"show bgp peer {ip}"))

    def test_26_graceful_restart(self):
        """Graceful restart of a peer's IPv6 routes: used as stale while it is
        down; End-of-RIB removes the one it did not send again. Nothing is
        kept without the family, without the Forwarding State bit, or when
        the restart time ends."""
        a = self.s["a"]
        gr = {"time": 120, "afis": ["ipv6"], "fwd": True}
        off = dict(gr=None, eor=False, refuse=False)
        self.addCleanup(self.reopen, a, **off)
        self.reopen(a, gr=gr, eor=True)
        keep, gone = P6, Q6

        def flags(p):
            m = re.search(
                rf"^  {re.escape(p)} .*? peer +\d+ +(\S+) +{re.escape(a.ip)} ",
                self.cli("show bgp ipv6"),
                re.M,
            )
            return m.group(1) if m else ""

        def stats():
            (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=a.ip)
            return x

        def goes_down():
            a.cmd("close")
            self.wait_for(lambda: stats().stale_ipv6, 10, "not kept as stale")
            self.assertTrue(0 < stats().stale_remaining <= 120)
            for p in (keep, gone):
                self.assertIn("S", flags(p), f"{p} not stale")
                self.assertEqual(self.fib6().get(p), {self.ADDR6["a"]})

        def back():
            n = a.sessions()
            self.cli(f"bgp peer connect {a.ip}")
            self.wait_for(lambda: a.sessions() > n, 20, "session not back")
            a.up(n)

        for p in (keep, gone):
            self.add6("a", p)
            self.installed(p, self.ADDR6["a"])
        self.assertIn("preserves: ipv6-unicast", self.cli(f"show bgp peer {a.ip}"))
        a.cmd("forget", prefixes=[gone])
        goes_down()
        self.hears("c", keep)  # the others keep the routes
        self.hears("c", gone)
        back()
        self.installed(gone, None)
        self.silent("c", gone)
        self.assertEqual(self.fib6().get(keep), {self.ADDR6["a"]})
        self.assertNotIn("S", flags(keep))
        self.assertFalse(stats().stale_ipv6)
        self.assertEqual(stats().ipv6_routes, 1)

        for what, now in (
            ("no Forwarding State bit", {"fwd": False}),
            ("family not listed", {"afis": ["ipv4"]}),
        ):
            self.reopen(a, gr=gr, eor=False)
            self.add6("a", gone)
            self.installed(gone, self.ADDR6["a"])
            a.cmd("forget", prefixes=[gone])
            a.cmd("config", gr={**gr, **now})
            goes_down()
            back()
            self.installed(gone, None)
            self.assertFalse(stats().stale_ipv6, what)
            self.installed(keep, self.ADDR6["a"])

        # The peer does not come back in its restart time
        self.reopen(a, gr={**gr, "time": 3})
        self.add6("a", gone)
        self.installed(gone, self.ADDR6["a"])
        a.cmd("config", refuse=True)
        goes_down()
        self.installed(keep, None)
        self.installed(gone, None)
        self.assertEqual(stats().ipv6_routes, 0)

    def test_28_long_lived_graceful_restart(self):
        """RFC 9494 for IPv6: after the restart time the routes are LLGR_STALE:
        used only without another path, sent only to LLGR peers, with the
        community; NO_LLGR routes go. IPv4 and IPv6 have their own times."""
        a, c = self.s["a"], self.s["c"]
        off = dict(gr=None, eor=False, refuse=False, llgr=None)
        self.addCleanup(self.reopen, a, **off)
        self.addCleanup(self.reopen, c, llgr=None)
        self.reopen(c, llgr={"time": 60, "afis": ["ipv6"]})
        gr = {"time": 2, "afis": ["ipv6"], "fwd": True}
        both, only, nollgr = P6, Q6, "2001:db8:28::/48"
        own4 = "203.0.113.0/24"

        def flags(p, n="a"):
            m = re.search(
                rf"^  {re.escape(p)} .*? peer +\d+ +(\S+) +"
                rf"{re.escape(self.s[n].ip)} ",
                self.cli("show bgp ipv6"),
                re.M,
            )
            return m.group(1) if m else ""

        def start(ll):
            self.reopen(a, gr=gr, eor=True, llgr=ll, refuse=False)
            for p in (both, only):
                self.installed(p, self.ADDR6["a"])
            self.assertIn(
                f"Peer long-lived: stale time {ll['time']} s, "
                "preserves: ipv6-unicast",
                self.cli(f"show bgp peer {a.ip}"),
            )
            a.cmd("config", refuse=True)
            a.cmd("close")
            self.wait_for(lambda: "L" in flags(only), 15, "not long-lived")

        self.add6("a", both)
        self.add6("a", only)
        self.add6("a", nollgr, communities=["65535:7"])
        self.add6("b", both, as_path=[65002, 65002, 65002])
        self.addCleanup(a.withdraw, own4)
        a.add(own4, nexthop=self.ADDR4["a"])
        start({"time": 60, "afis": ["ipv6"]})
        self.assertNotIn(own4, self.fib(), "IPv4 is not in its LLGR capability")
        # The longer path of b now; the stale one where there is no other
        self.installed(both, self.ADDR6["b"])
        self.assertEqual(self.fib6().get(only), {self.ADDR6["a"]})
        self.installed(nollgr, None)
        self.assertRegex(self.cli("show bgp ipv6 detail"), "not best: long-lived stale")
        (r,) = [
            r
            for r in self.vapi.bgp_route_dump(afi_safi=2, use_prefix=True, prefix=only)
        ]
        self.assertTrue(r.llgr_stale)
        self.hears("c", only)
        self.wait_for(
            lambda: "65535:6" in self.got("c", only)["communities"],
            10,
            "no LLGR_STALE community",
        )
        self.silent("b", only)

        # Back: End-of-RIB, and the routes are normal ones
        n = a.sessions()
        a.cmd("config", refuse=False)
        self.cli(f"bgp peer connect {a.ip}")
        a.up(n)
        self.installed(both, self.ADDR6["a"])
        self.assertNotIn("L", flags(only))
        self.hears("b", only)
        self.installed(nollgr, self.ADDR6["a"])

        # It does not come back in the long-lived time
        start({"time": 4, "afis": ["ipv6"]})
        self.installed(only, None)
        self.silent("c", only)
        (x,) = self.vapi.bgp_peer_stats_dump(remote_addr=a.ip)
        self.assertFalse(x.stale_ipv6)
        self.assertEqual(x.ipv6_routes, 0)

    def test_30_disable_enable(self):
        """ "bgp disable" takes the learned routes out of the FIB and the RIB
        and keeps our networks, also one added while disabled; after "bgp
        enable" the peers have them all and their routes are back."""
        other = "2001:db8:fffe::/48"
        self.addCleanup(self.cli_any, f"bgp ipv6-unicast network {other} del")
        self.add6("a", P6)
        self.add6("b", Q6)
        for _ in range(2):
            self.installed(P6, self.ADDR6["a"])
            self.installed(Q6, self.ADDR6["b"])
            self.cli("bgp disable")
            for p in (P6, Q6):
                self.assertNotIn(p, self.fib6(), "left in the FIB")
            out = self.cli("show bgp ipv6")
            self.assertIn(OWN6, out)
            self.assertNotIn(P6, out)
            self.cli(f"bgp ipv6-unicast network {other}")
            n = {x: sp.sessions() for x, sp in self.s.items()}
            self.cli("bgp enable")
            for x, sp in self.s.items():
                self.cli(f"bgp peer connect {sp.ip}")
            for x, sp in self.s.items():
                sp.up(n[x])
            for x in "abcd":
                self.hears(x, OWN6)
                self.hears(x, other)

    def cli_any(self, cmd):
        try:
            return self.cli(cmd)
        except CliFailedCommandError as e:
            return str(e)

    # ---- limits: no peer can use up the memory ------------------------------
    def limits(self):
        t = self.cli("show bgp limits")
        n, drop = re.search(r"IPv6 unicast: (\d+) paths .*?(\d+) dropped", t).groups()
        return {
            "paths": int(n),
            "dropped": int(drop),
            "low": "LOW: refusing new IPv4 and IPv6" in t,
            "text": t,
        }

    def block(self, n, op, start, count):
        self.s[n].cmd(
            "ipv6s", op=op, start=start, count=count, nexthop=self.ADDR6[n], timeout=300
        )

    def paths(self, n, timeout=60):
        self.wait_for(
            lambda: self.limits()["paths"] == n,
            timeout,
            lambda: f"{n} IPv6 paths expected: {self.limits()}",
        )

    def test_31_limits(self):
        """max-ipv6-routes refuses the excess, and the routes come back when it
        is raised; over the peer's limit: Cease 6/1, or a warning."""
        a = self.s["a"]
        self.cli("set logging class bgp level warn")
        self.addCleanup(self.cli, "set logging class bgp level debug")
        self.addCleanup(a.cmd, "withdraw_all", timeout=60)
        own = self.limits()["paths"]  # our network
        self.addCleanup(self.cli, "bgp limits max-ipv6-routes 262144")
        self.cli(f"bgp limits max-ipv6-routes {own + 1000}")
        self.block("a", "add", 0, 1500)
        self.paths(own + 1000)
        self.wait_for(lambda: self.limits()["dropped"] == 500, 20, "drops counted")
        self.assertRegex(
            self.peer("a"),
            r"IPv6 unicast routes: received 1\d+.* "
            r"dropped 500\n\s+dropped total-limit: 500",
        )
        # a stored one is still replaced; IPv4 has its own limit
        self.s["b"].add(P4, nexthop=self.ADDR4["b"])
        self.addCleanup(self.s["b"].withdraw, P4)
        self.wait_for(lambda: P4 in self.fib(), msg="IPv4 route refused")
        self.cli("bgp limits max-ipv6-routes 0")
        self.paths(own + 1500, 90)  # ROUTE-REFRESH, every 30 s
        # the peer's
        n = a.sessions()
        a.cmd("received", clear=True)
        self.addCleanup(self.cli, f"bgp peer max-routes {a.ip} 0 ipv6-unicast")
        self.cli(f"bgp peer max-routes {a.ip} 2000 ipv6-unicast")
        self.assertIn("Max routes (IPv6): 2000", self.peer("a"))
        self.block("a", "add", 10000, 501)
        self.wait_for(
            lambda: [6, 1] in a.cmd("received")["notifications"],
            msg="no Cease/Maximum Number of Prefixes",
        )
        self.paths(own)
        self.cli(f"bgp peer max-routes {a.ip} 2000 warning-only ipv6-unicast")
        self.cli(f"clear bgp session {a.ip}")
        a.up(n)
        self.paths(own + 2001)
        a.cmd("withdraw_all", timeout=60)
        self.paths(own)

    def test_32_bgp_heap(self):
        """A 24 MB BGP heap flooded with IPv6 routes: refused, not a crash, and
        the memory comes back."""
        a = self.s["a"]
        self.cli("set logging class bgp level warn")
        self.addCleanup(self.cli, "set logging class bgp level debug")

        def restart(mb, limit):
            self.cli("bgp disable")
            self.cli(f"bgp memory-size {mb}")
            self.cli(f"bgp limits max-ipv6-routes {limit}")
            self.cli("bgp enable")
            n = {x: self.s[x].sessions() for x in self.s}
            for x, sp in self.s.items():
                self.cli(f"bgp peer connect {sp.ip}")
                sp.up(n[x])

        self.addCleanup(restart, 256, 262144)
        self.addCleanup(a.cmd, "withdraw_all", timeout=300)
        restart(24, 0)
        own = self.limits()["paths"]
        self.block("a", "add", 0, 150000)
        self.wait_for(lambda: self.limits()["low"], 300, "heap never low")
        self.wait_for(
            lambda: self.limits()["paths"] + self.limits()["dropped"] >= 150000,
            300,
            lambda: f"flood not processed: {self.limits()}",
        )
        lim = self.limits()
        self.logger.info(lim["text"])
        self.assertGreater(lim["paths"], 5000)
        self.assertGreater(lim["dropped"], 0)
        self.assertIn("IPv6", self.cli("show bgp"))
        a.cmd("withdraw_all", timeout=300)
        self.paths(own, 300)
        self.wait_for(lambda: not self.limits()["low"], 30, "still low")

    def test_33_rejected_count(self):
        """as_path_rejected counts the routes of every address family."""
        a = self.s["a"]

        def count():
            (p,) = [p for p in self.vapi.bgp_peer_dump() if str(p.remote_addr) == a.ip]
            return p.as_path_rejected

        for add, gone in (
            (
                lambda: self.add6("a", "2001:db8:33::/48", as_path=[65099]),
                lambda: a.cmd("ipv6", op="del", prefix="2001:db8:33::/48"),
            ),
            (
                lambda: a.add(
                    "203.0.113.0/24", nexthop=self.ADDR4["a"], as_path=[65099]
                ),
                lambda: a.withdraw("203.0.113.0/24"),
            ),
        ):
            before = count()
            self.addCleanup(gone)
            add()
            self.wait_for(lambda: count() > before, msg="not counted")
            self.assertEqual(count(), before + 1)
        self.assertNotIn("2001:db8:33::/48", self.cli("show bgp ipv6"))

    def test_34_ipv6_servers(self):
        """An RPKI cache and a BMP station with IPv6 addresses."""
        b = self.s["b"]
        self.assertIn(":", b.ip)
        b.cmd("rtr_start", port=3334, vrps=[["100.134.0.0", 16, 24, 65002]])
        b.cmd("bmp_start", port=1794)
        self.addCleanup(self.no_station, b)
        self.cli(f"bgp rpki cache {b.ip} port 3334")
        try:
            self.wait_for(
                lambda: "RPKI: 1 VRPs" in self.cli("show bgp rpki"), 20, "no VRPs"
            )
            self.assertIn(f"({b.ip})", self.cli("show bgp rpki vrps"))
            (c,) = self.vapi.bgp_rpki_cache_dump()
            self.assertEqual((str(c.address), c.connected), (b.ip, True))
            (r,) = self.vapi.bgp_rpki_vrp_dump()
            self.assertEqual(str(r.cache), b.ip)
            config = self.cli("show bgp config")
            self.assertIn(f"bgp rpki cache {b.ip} port 3334 refresh", config)
        finally:
            self.cli(f"bgp rpki cache {b.ip} del")
        self.assertIn("RPKI: 0 VRPs", self.cli("show bgp rpki"))

        self.bmp_station(b, 1794)
        (s,) = self.vapi.bgp_bmp_station_dump()
        self.assertEqual((str(s.address), s.connected), (b.ip, True))
        config = self.cli("show bgp config")
        self.assertIn(f"bgp bmp station {b.ip} port 1794 retry 2", config)
        self.vapi.bgp_bmp_station_add_del(is_add=0, address=b.ip)
        self.wait_for(
            lambda: any(m["type"] == "term" for m in b.cmd("bmp_received")["messages"]),
            10,
            "no Termination",
        )
        for bad in ("fe80::1", "ff02::1"):
            for what in (f"rpki cache {bad}", f"bmp station {bad} port 1"):
                with self.assertRaises(CliFailedCommandError):
                    self.cli(f"bgp {what}")

    def test_90_large_table_send_rate(self):
        """A table larger than the tx fifo goes out as fast as TCP takes it,
        not one fifo (64 KB) a second."""
        a, b = self.s["a"], self.s["b"]
        blk = dict(start=0x100000, count=10000)  # about 700 KB from VPP
        a.cmd("ipv6s", op="add", nexthop=self.ADDR6["a"], **blk)
        self.addCleanup(a.cmd, "ipv6s", op="del", **blk)

        def all_there():
            return (
                sum(r["afi"] == "ipv6" for r in b.cmd("received")["routes"])
                >= blk["count"]
            )

        self.wait_for(all_there, 60, "routes not passed on")
        n = b.sessions()
        self.cli(f"clear bgp session {b.ip}")
        b.up(n)
        t = time.time()
        self.wait_for(all_there, 60, "routes not sent to the new session")
        self.assertLess(time.time() - t, 6, "sent too slowly")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
