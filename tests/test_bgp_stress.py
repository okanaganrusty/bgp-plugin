#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Smoke and stress: limits, memory exhaustion, leaks, peer disable.

Four scripted peers (bgp_test_lib.MultiSpeakerTopology) push IPv4 unicast
host routes (100.64.0.0/10, /32) and EVPN MAC routes in bulk. The point is
that no peer behaviour can crash VPP or leak memory:

  01 smoke          every peer announces the same routes, every show command
                    runs, everything is withdrawn: nothing is left
  02 ipv4 limit     max-ipv4-routes refuses the excess (counted); raised, an
                    automatic ROUTE-REFRESH brings the dropped routes back
  03 peer limit     a peer over its max-routes ipv4-unicast is closed with
                    Cease 6/1, the others keep their routes; warning-only
                    accepts them
  04 evpn limits    max-routes and the peer's EVPN max-routes
  05 BGP heap       a small BGP heap (bgp memory-size) is flooded far past
                    what fits: routes are refused, VPP keeps running, and the
                    memory comes back when they are withdrawn
  06 route churn    rounds of announce / withdraw: the BGP heap and the main
                    heap do not grow from round to round
  07 session churn  sessions reset, peers disabled and enabled, a peer
                    deleted and added again, all with routes loaded: no
                    growth either
  08 peer disable   a peer disabled while it floods, then every peer: their
                    routes go from the RIB and the FIB, VPP keeps running
  09 bgp disable    bgp disable / enable with routes loaded, repeated

Scale (environment):
  BGP_STRESS_ROUTES   IPv4 routes per peer in the churn tests (default 20000)
  BGP_STRESS_FLOOD    IPv4 routes sent at the small BGP heap (default 300000)
  BGP_STRESS_ROUNDS   churn rounds (default 5)

Requirements: root (network namespaces) and python3.
"""

import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

N = int(os.environ.get("BGP_STRESS_ROUTES", "20000"))
FLOOD = int(os.environ.get("BGP_STRESS_FLOOD", "300000"))
ROUNDS = int(os.environ.get("BGP_STRESS_ROUNDS", "5"))
VNI, BD = 5000, 100
VTEPS = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
UNIT = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}

# Show commands that walk the state the tests build; each must work at any
# point (a crash or an error fails the test).
SHOWS = (
    "show bgp",
    "show bgp peers",
    "show bgp rib",
    "show bgp limits",
    "show bgp memory",
    "show bgp ipv4-unicast table",
    "show bgp l2vpn evpn rib",
    "show bgp l2vpn evpn dataplane",
    "show bgp routes",
    "show ip fib summary",
)


def size(txt):
    v, u = txt
    return int(float(v) * UNIT[u.lower()])


class TestBGPStress(MultiSpeakerTopology, VppTestCase):
    """Limits, memory exhaustion, leaks and peer disable under load"""

    DIAG_CLI = ("show bgp limits", "show bgp memory", "show bgp peers")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            # Routes are logged per prefix at debug level: far too many here.
            cls.vapi.cli("set logging class bgp level warn")
            cls.vapi.cli("create loopback interface")
            cls.vapi.cli("set interface ip address loop0 9.9.9.39/32")
            cls.vapi.cli("set interface state loop0 up")
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=BD, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
            cls.vapi.cli(f"bgp l2vpn evpn vni {VNI} bd {BD} originator loop0")
        except Exception:
            cls.tearDownClass()
            raise

    def setUp(self):
        super().setUp()
        for s in self.s.values():
            s.up()

    def tearDown(self):
        # Whatever a test left: no limits, every peer up, every route
        # withdrawn, so a failure does not spill into the next test.
        self.vapi.cli("bgp limits max-ipv4-routes 262144 max-routes 262144")
        for s in self.s.values():
            self.vapi.cli(f"bgp peer max-routes {s.ip} 0 ipv4-unicast")
            self.vapi.cli(f"bgp peer max-routes {s.ip} 0")
            s.cmd("withdraw_all", timeout=120)
        try:
            for n, s in self.s.items():
                if "Established" not in self.peer_row(s.ip):
                    try:
                        self.vapi.cli(f"bgp peer enable {s.ip}")
                    except Exception:
                        pass
                self.peer_up(n, timeout=60)
            self.wait_empty("tearDown")
        finally:
            super().tearDown()

    # ---- state ----------------------------------------------------------------
    def limits(self):
        t = self.vapi.cli("show bgp limits")
        return {
            "ipv4": int(re.search(r"IPv4 unicast: (\d+) paths stored", t)[1]),
            "ipv4_dropped": int(re.search(r"IPv4 unicast: .*?(\d+) dropped", t)[1]),
            "evpn": int(re.search(r"EVPN routes: (\d+) stored", t)[1]),
            "heap_low": "LOW: refusing new IPv4" in t,
            "text": t,
        }

    def memory(self):
        """(BGP heap used, main heap used) in bytes."""
        b = self.vapi.cli("show bgp memory")
        m = self.vapi.cli("show memory main-heap")
        return (
            size(re.search(r"Used\s*:\s*([\d.]+)([kmg]?)", b, re.I).groups()),
            size(re.search(r"used: ([\d.]+)([kmg]?)", m, re.I).groups()),
        )

    def rib_counts(self):
        """(paths, FIB entries) of the IPv4 RIB."""
        b = self.vapi.cli("show bgp memory")
        r = re.search(r"RIB routes\s*:\s*(\d+) \(best \d+, FIB-installed (\d+)\)", b)
        if not r:  # BGP disabled: no RIB
            return 0, 0
        return int(r[1]), int(r[2])

    def in_fib(self, addr):
        """A host route of the test is in the main table (not just covered
        by the default route)."""
        return f"{addr}/32" in self.vapi.cli(f"show ip fib {addr}/32")

    def shows(self):
        for c in SHOWS:
            self.vapi.cli(c)

    def wait_paths(self, n, timeout=120, msg=""):
        self.wait_for(
            lambda: self.limits()["ipv4"] == n,
            timeout,
            f"{msg}: expected {n} IPv4 paths, have {self.limits()['ipv4']}",
        )

    def wait_evpn(self, n, timeout=120, msg=""):
        self.wait_for(
            lambda: self.limits()["evpn"] == n,
            timeout,
            f"{msg}: expected {n} EVPN routes, have {self.limits()['evpn']}",
        )

    def wait_empty(self, msg=""):
        self.wait_paths(0, msg=msg)
        self.wait_evpn(0, msg=msg)
        self.wait_for(
            lambda: self.rib_counts() == (0, 0),
            30,
            f"{msg}: RIB/FIB not empty: {self.rib_counts()}",
        )

    def block(self, name, op, start, count, **kw):
        sp = self.s[name]
        sp.cmd(
            "ipv4s", op=op, start=start, count=count, nexthop=sp.ip, timeout=300, **kw
        )

    def macs(self, name, op, count, start=0):
        self.s[name].cmd(
            "macs", op=op, vni=VNI, start=start, count=count, vteps=VTEPS, timeout=300
        )

    def load(self, n=N, names="abcd", macs=0):
        for name in names:
            self.block(name, "add", 0, n)
            if macs:
                self.macs(name, "add", macs, start=names.index(name) * macs)

    def unload(self, n=N, names="abcd", macs=0):
        for name in names:
            self.block(name, "del", 0, n)
            if macs:
                self.macs(name, "del", macs, start=names.index(name) * macs)

    def ceased(self, sp, what):
        """VPP closed sp's session with Cease / Maximum Number of Prefixes.
        VPP logs it; the speaker may miss the NOTIFICATION itself when the
        close resets a connection it is still sending on."""
        return [6, 1] in sp.cmd("received")[
            "notifications"
        ] or f"peer {sp.ip} exceeded {what}" in self.vapi.cli("show logging")

    def send_queued(self):
        """Bytes queued for sending to all peers, and the peaks so far."""
        total = 0
        for s in self.s.values():
            m = re.search(
                r"Send queue: (\d+) bytes \(peak (\d+)\)",
                self.vapi.cli(f"show bgp peer {s.ip}"),
            )
            if m:
                total += int(m[1])
                self.logger.info(f"{s.ip}: send queue {m[1]}, peak {m[2]}")
        return total

    def peer_up(self, name, timeout=90):
        self.s[name].cmd("wait_established", timeout=timeout)

    # ---- tests ------------------------------------------------------------------
    def test_01_smoke(self):
        """Four peers, the same routes, every show command, all withdrawn."""
        self.load(2000, macs=500)
        self.wait_paths(4 * 2000, msg="loaded")
        self.wait_evpn(4 * 500, msg="loaded")
        self.assertEqual(self.rib_counts(), (8000, 2000))
        self.assertTrue(self.in_fib("100.64.0.7"))
        self.shows()
        self.unload(2000, macs=500)
        self.wait_empty("withdrawn")
        self.assertFalse(self.in_fib("100.64.0.7"))
        self.shows()

    def test_02_ipv4_total_limit(self):
        """max-ipv4-routes refuses the excess; raised, the routes come back."""
        self.vapi.cli("bgp limits max-ipv4-routes 5000")
        self.block("a", "add", 0, 8000)
        self.wait_paths(5000, msg="at the limit")
        self.wait_for(
            lambda: self.limits()["ipv4_dropped"] >= 3000, 30, "drops not counted"
        )
        self.block("b", "add", 0, 100)  # new paths: refused too
        time.sleep(2)
        self.assertEqual(self.limits()["ipv4"], 5000)
        self.assertRegex(
            self.vapi.cli(f"show bgp peer {self.s['a'].ip}"),
            r"dropped total-limit: \d+",
        )
        self.vapi.cli("bgp limits max-ipv4-routes 0")
        # bgp-process asks the peers to re-send (at most every 30 s)
        self.wait_paths(8100, timeout=90, msg="after ROUTE-REFRESH")
        self.block("a", "del", 0, 8000)
        self.block("b", "del", 0, 100)
        self.wait_empty("withdrawn")

    def test_03_peer_ipv4_limit(self):
        """Over its max-routes ipv4-unicast a peer is closed (Cease 6/1);
        warning-only accepts."""
        a, b = self.s["a"], self.s["b"]
        self.block("b", "add", 0, 1000)
        self.wait_paths(1000)
        a.cmd("received", clear=True)
        self.vapi.cli(f"bgp peer max-routes {a.ip} 2000 ipv4-unicast")
        self.block("a", "add", 10000, 3000)
        self.wait_for(
            lambda: self.ceased(a, "max-routes ipv4-unicast"),
            30,
            "no Cease/Maximum Number of Prefixes",
        )
        # a's routes go with its session; b's stay
        self.wait_for(
            lambda: self.limits()["ipv4"] == 1000,
            30,
            f"a's routes not removed: {self.limits()['ipv4']}",
        )
        self.vapi.cli(f"bgp peer max-routes {a.ip} 2000 warning-only ipv4-unicast")
        self.vapi.cli(f"bgp peer enable {a.ip}")  # reconnect now
        self.peer_up("a")
        self.wait_paths(4000, msg="warning-only")
        self.assertIn(
            "Max routes (IPv4): 2000 (warning-only)",
            self.vapi.cli(f"show bgp peer {a.ip}"),
        )
        self.block("a", "del", 10000, 3000)
        self.block("b", "del", 0, 1000)
        self.wait_empty("withdrawn")

    def test_04_evpn_limits(self):
        """EVPN: max-routes refuses the excess, the peer limit closes."""
        self.vapi.cli("bgp limits max-routes 1500")
        self.macs("a", "add", 2000)
        self.wait_evpn(1500, msg="at the limit")
        self.assertRegex(
            self.vapi.cli("show bgp limits"), r"dropped total-limit\s+[1-9]"
        )
        self.macs("a", "del", 2000)
        self.wait_evpn(0)
        self.vapi.cli("bgp limits max-routes 262144")
        c = self.s["c"]
        c.cmd("received", clear=True)
        self.vapi.cli(f"bgp peer max-routes {c.ip} 300")
        self.macs("c", "add", 500)
        self.wait_for(
            lambda: self.ceased(c, "max-routes 300"), 30, "no Cease for EVPN max-routes"
        )
        self.wait_evpn(0, msg="c's routes removed")
        self.vapi.cli(f"bgp peer max-routes {c.ip} 0")
        self.vapi.cli(f"bgp peer enable {c.ip}")
        self.peer_up("c")
        self.wait_evpn(500, msg="back")
        self.macs("c", "del", 500)
        self.wait_empty("withdrawn")

    def test_05_bgp_heap_exhaustion(self):
        """A 24 MB BGP heap flooded with far more routes than fit: they are
        refused, VPP keeps running, and the memory comes back."""
        with self.assertRaises(Exception):  # not while BGP is enabled
            self.vapi.cli("bgp memory-size 24")
        self.vapi.cli("bgp disable")
        try:
            self.vapi.cli("bgp memory-size 24")
            self.vapi.cli("bgp limits max-ipv4-routes 0")
            self.restart_bgp()
            used0, _ = self.memory()
            # Two peers, different routes: the RIB, not one path list, grows
            self.block("a", "add", 0, FLOOD // 2)
            self.block("b", "add", FLOOD // 2, FLOOD // 2)
            self.wait_for(
                lambda: self.limits()["heap_low"],
                300,
                "BGP heap never reached its reserve",
            )
            # Wait for the flood to be processed: drops keep coming
            prev = -1
            for _ in range(120):
                d = self.limits()["ipv4_dropped"]
                if d == prev:
                    break
                prev = d
                time.sleep(2)
            lim = self.limits()
            stored = lim["ipv4"]
            self.logger.info(
                f"24 MB BGP heap: {stored} IPv4 paths stored, "
                f"{lim['ipv4_dropped']} dropped\n{lim['text']}"
            )
            self.assertGreater(stored, 10000)
            self.assertLess(stored, FLOOD)
            self.assertGreater(lim["ipv4_dropped"], 0)
            self.shows()
            self.block("a", "del", 0, FLOOD // 2)
            self.block("b", "del", FLOOD // 2, FLOOD // 2)
            self.wait_paths(0, timeout=300, msg="flood withdrawn")
            self.wait_for(
                lambda: not self.limits()["heap_low"],
                30,
                "BGP heap still low after the withdraw",
            )
            used1, _ = self.memory()
            # Pools and hashes keep their size; the routes' own memory is back
            self.assertLess(used1, 24 << 20)
            self.logger.info(f"BGP heap used: {used0} empty, {used1} after")
        finally:
            self.vapi.cli("bgp disable")
            self.vapi.cli("bgp memory-size 256")
            self.vapi.cli("bgp limits max-ipv4-routes 262144")
            self.restart_bgp()

    def test_11_bgp_heap_sizes(self):
        """BGP heaps of several sizes flooded, without and with stored
        Adj-RIB-In: the pools need single free blocks to grow, and how the
        free space is split depends on the size."""
        a = self.s["a"]
        soft = f"bgp peer soft-reconfiguration {a.ip} inbound"
        try:
            for mb in (16, 18, 21, 24, 28, 34, 42):
                for on in (False, True):
                    what = f"{mb} MB, soft-reconfiguration {on}"
                    self.vapi.cli("bgp disable")
                    self.vapi.cli(f"bgp memory-size {mb}")
                    self.vapi.cli("bgp limits max-ipv4-routes 0")
                    self.vapi.cli(soft + ("" if on else " no"))
                    self.restart_bgp()
                    self.block("a", "add", 0, FLOOD // 3)
                    self.wait_for(
                        lambda: self.limits()["heap_low"],
                        60,
                        f"{what}: never reached its reserve",
                    )
                    stored = self.limits()["ipv4"]
                    self.logger.info(f"{what}: {stored} IPv4 paths stored")
                    self.assertGreater(stored, 4000, what)
                    self.block("a", "del", 0, FLOOD // 3)
                    self.wait_paths(0, msg=f"{what}: withdrawn")
        finally:
            self.vapi.cli("bgp disable")
            self.vapi.cli(f"{soft} no")
            self.vapi.cli("bgp memory-size 256")
            self.vapi.cli("bgp limits max-ipv4-routes 262144")
            self.restart_bgp()

    def restart_bgp(self):
        self.vapi.cli("bgp enable")
        for s in self.s.values():
            self.vapi.cli(f"bgp peer connect {s.ip}")
        for n in self.s:
            self.peer_up(n)

    def growth(self, rounds, work, what):
        """Run work() rounds times; the heaps must not grow after round 2."""
        seen = []
        for i in range(rounds):
            work(i)
            self.wait_empty(f"{what} round {i}")
            # What VPP still has to send to the peers is buffered in the main
            # heap: sample once it is sent.
            self.wait_for(
                lambda: self.send_queued() == 0,
                120,
                f"{what} round {i}: send queues not drained",
            )
            seen.append(self.memory())
            self.logger.info(
                f"{what} round {i}: BGP heap {seen[-1][0]}, " f"main heap {seen[-1][1]}"
            )
        bgp = seen[-1][0] - seen[1][0]
        main = seen[-1][1] - seen[1][1]
        self.assertLess(
            bgp,
            128 << 10,
            f"{what}: BGP heap grew {bgp} bytes " f"from round 2 to {rounds}: {seen}",
        )
        self.assertLess(
            main,
            2 << 20,
            f"{what}: main heap grew {main} bytes " f"from round 2 to {rounds}: {seen}",
        )

    def test_06_route_churn_no_leak(self):
        """Announce / withdraw rounds do not grow the heaps."""

        def work(i):
            self.load(N, macs=1000)
            self.wait_paths(4 * N, msg=f"round {i} loaded")
            self.wait_evpn(4 * 1000, msg=f"round {i} loaded")
            # Implicit replace: new next hop and route targets for a slice
            self.block("a", "add", 0, N // 4, rts=["65000:12"])
            # The slice is a block of its own in the speaker: withdrawn too, or
            # the ROUTE-REFRESH VPP sends some time after test_05 (it dropped
            # routes) brings it back.
            self.block("a", "del", 0, N // 4)
            self.unload(N, macs=1000)

        self.growth(max(ROUNDS, 3), work, "route churn")

    def test_07_session_churn_no_leak(self):
        """Session resets, peer disable/enable and peer delete/add with routes
        loaded do not grow the heaps."""

        def work(i):
            self.load(N // 4, macs=250)
            self.wait_paths(N, msg=f"round {i} loaded")
            a, b, c, d = (self.s[n] for n in "abcd")
            self.vapi.cli(f"clear bgp session {a.ip}")
            b.cmd("close")  # TCP reset
            self.vapi.cli(f"bgp peer disable {c.ip}")
            self.vapi.cli(f"bgp peer delete {d.ip}")
            # a (cleared) and b (reset) reconnect by themselves
            self.wait_for(
                lambda: self.limits()["ipv4"] <= N // 2,
                60,
                f"round {i}: c's and d's routes not removed",
            )
            asn = self.PEERS["d"][1]
            self.vapi.cli(
                f"bgp peer add remote {d.ip} remote-as {asn} "
                "mode active hold-time 90"
            )
            # b reset the connection: VPP retries with idle-hold backoff,
            # which grows round by round; enable resets it, as an operator
            # would.
            self.vapi.cli(f"bgp peer enable {c.ip}")
            self.vapi.cli(f"bgp peer connect {d.ip}")
            self.wait_for(
                lambda: "Established" not in self.peer_row(b.ip)
                or b.cmd("stats")["established"],
                10,
                "b",
            )
            if "Established" not in self.peer_row(b.ip):
                try:
                    self.vapi.cli(f"bgp peer enable {b.ip}")
                except Exception:
                    pass
            for n in "abcd":
                self.peer_up(n)
            self.wait_paths(N, msg=f"round {i} restored")
            self.unload(N // 4, macs=250)

        self.growth(max(ROUNDS, 3), work, "session churn")

    def peer_row(self, ip):
        """The peer's line in show bgp peers."""
        for line in self.vapi.cli("show bgp peers").splitlines():
            if line.split()[:1] == [ip]:
                return line
        return ""

    def peer_paths(self, ip):
        """IPv4 paths of a peer in the RIB, from show bgp peer."""
        t = self.vapi.cli(f"show bgp peer {ip}")
        return int(re.search(r"IPv4 unicast routes: .*?in RIB (\d+)", t)[1])

    def peer_evpn(self, ip):
        t = self.vapi.cli(f"show bgp peer {ip}")
        return int(re.search(r"accepted (\d+) \(now\)", t)[1])

    def test_08_disable_peers_under_load(self):
        """Disabling a peer tears its session down and every path it sent
        (IPv4 and EVPN, RIB and FIB) at once; they stay gone until the peer is
        enabled again, and other peers' paths take over."""
        a = self.s["a"]
        self.load(N, names="bcd")
        self.macs("b", "add", 300)
        self.block("a", "add", 0, N)  # shared with b, c, d
        self.block("a", "add", 50000, N)  # a only
        self.macs("a", "add", 300, start=1000)
        self.wait_paths(5 * N)
        self.wait_evpn(600)
        self.assertTrue(self.in_fib("100.64.200.80"))  # 100.64.0.0 + 51280

        # Disabled while it is still sending: nothing of a's is left, now
        self.block("a", "add", 100000, N)  # do not wait for it
        self.vapi.cli(f"bgp peer disable {a.ip}")
        self.assertEqual(self.peer_paths(a.ip), 0)
        self.assertEqual(self.peer_evpn(a.ip), 0)
        self.assertEqual(self.limits()["ipv4"], 3 * N)
        self.assertEqual(self.limits()["evpn"], 300)
        self.assertFalse(self.in_fib("100.64.200.80"))  # a-only: gone
        self.assertTrue(self.in_fib("100.64.0.7"))  # shared: another path
        self.assertNotIn("Established", self.peer_row(a.ip))
        # ... and stays down: no reconnect while disabled
        time.sleep(8)
        self.assertEqual(self.peer_paths(a.ip), 0)
        self.assertFalse(a.cmd("stats")["established"])

        # Every peer: the RIB, the FIB and the EVPN tables empty
        for s in self.s.values():
            self.vapi.cli(f"bgp peer disable {s.ip}")
        self.assertEqual(self.rib_counts(), (0, 0))
        self.assertEqual(self.limits()["evpn"], 0)
        self.assertFalse(self.in_fib("100.64.0.7"))
        self.shows()

        # Enabled: everything comes back
        for s in self.s.values():
            self.vapi.cli(f"bgp peer enable {s.ip}")
        for n in "abcd":
            self.peer_up(n)
        self.wait_paths(6 * N, msg="enabled")
        self.wait_evpn(600, msg="enabled")
        self.assertTrue(self.in_fib("100.64.200.80"))

    def test_09_bgp_disable_enable(self):
        """bgp disable / enable with routes loaded, repeated."""
        for i in range(3):
            self.load(N // 2, macs=200)
            self.wait_paths(2 * N, msg=f"round {i} loaded")
            self.vapi.cli("bgp disable")
            self.assertEqual(self.rib_counts(), (0, 0))
            self.assertFalse(self.in_fib("100.64.0.7"))
            self.restart_bgp()
            self.wait_paths(2 * N, msg=f"round {i} after enable")
            self.unload(N // 2, macs=200)
            self.wait_empty(f"round {i} withdrawn")

    def process_clocks(self, secs=5):
        """Average clocks of one pass of bgp-process."""
        self.vapi.cli("clear runtime")
        time.sleep(secs)
        row = re.search(r"^bgp-process\s.*$", self.vapi.cli("show runtime"), re.M)[0]
        return float(row.split()[-2])

    def test_10_static_routes(self):
        """redistribute static, N routes next to a full RIB: all sent to the
        peer that asked and to no other, all withdrawn with the routes, the
        check each second stays cheap, and the heaps do not grow."""
        cli = self.vapi.cli
        c, d = self.s["c"], self.s["d"]
        routes = f"count {N} 11.0.0.0/32 via {self.s['b'].ip}"
        self.addCleanup(cli, f"bgp peer redistribute {c.ip} static no")

        def n_static(sp):
            return sum(
                r["afi"] == "ipv4" and r["prefix"].startswith("11.")
                for r in sp.cmd("received", timeout=60)["routes"]
            )

        self.load(N, names="ab")
        self.wait_paths(2 * N, msg="loaded")
        hz = (
            float(
                re.search(
                    r"([\d.]+) GHz|base frequency ([\d.]+)",
                    cli("show cpu") + " 2.0 GHz",
                )[1]
                or 2.0
            )
            * 1e9
        )
        idle = self.process_clocks()
        cli(f"ip route add {routes}")
        cli(f"bgp peer redistribute {c.ip} static")
        self.wait_for(lambda: n_static(c) == N, 60, "routes not sent")
        self.assertEqual(n_static(d), 0)
        busy = self.process_clocks()
        ms = (busy - idle) / hz * 1e3
        self.logger.info(
            f"bgp-process: {idle:.0f} -> {busy:.0f} clocks, "
            f"{ms:.2f} ms for {N} static routes"
        )
        self.assertLess(ms, 50, "the static route check is too slow")
        cli(f"ip route del {routes}")
        self.wait_for(lambda: n_static(c) == 0, 60, "not withdrawn")
        self.unload(N, names="ab")
        self.wait_empty("unloaded")

        def work(i):
            cli(f"ip route add {routes}")
            self.wait_for(lambda: n_static(c) == N, 60, f"round {i}: sent")
            if i % 2:
                cli(f"bgp peer redistribute {c.ip} static no")
            cli(f"ip route del {routes}")
            self.wait_for(lambda: n_static(c) == 0, 60, f"round {i}: gone")
            cli(f"bgp peer redistribute {c.ip} static")

        self.growth(max(ROUNDS, 3), work, "static routes")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
