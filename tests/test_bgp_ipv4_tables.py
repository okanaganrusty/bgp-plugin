#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""IPv4 unicast routes into chosen routing tables by route target.

Same four peers as test_bgp_best_path.py (b, a, c, d in order of preference
when all else is equal). Two VRFs:

  table 12  route-map RED   import and export 65000:12
  table 13  route-map BLUE  import and export 65000:13

Covered: import by route target into one, several or no table; the main table
with and without a route-map, install on/off, advertise on/off; best path per
table; policy changes applied to stored routes; route targets passed on to
other peers; announcing from a table with its export route targets; removing
a table; forwarding in the VRF through a next hop in the main table; API.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scapy.layers.inet import IP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from vpp_papi_exceptions import UnexpectedApiReturnValueError  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

RED, BLUE = 12, 13
RT_RED, RT_BLUE = "65000:12", "65000:13"


class TestBGPIpv4Tables(MultiSpeakerTopology, VppTestCase):
    """IPv4 unicast import, install and advertise per routing table"""

    DIAG_CLI = (
        "show bgp ipv4-unicast table",
        "show bgp rib",
        "show bgp l2vpn evpn route-map",
        "show ip fib",
    )

    def setUp(self):
        super().setUp()
        for name, table, rt in (("RED", RED, RT_RED), ("BLUE", BLUE, RT_BLUE)):
            self.vapi.cli(f"bgp route-map {name} route-target {rt} both")
            self.vapi.cli(f"bgp ipv4-unicast table {table} route-map {name}")

    def tearDown(self):
        self.vapi.cli("bgp ipv4-unicast table 0 del")
        for name, table in (("RED", RED), ("BLUE", BLUE)):
            if f"\n  {table} " in self.vapi.cli("show bgp ipv4-unicast table"):
                self.vapi.cli(f"bgp ipv4-unicast table {table} del")
            self.vapi.cli(f"bgp route-map {name} del")
        super().tearDown()

    def table(self, table, args):
        self.vapi.cli(f"bgp ipv4-unicast table {table} {args}")

    def where(self, prefix, tables=(0, RED, BLUE)):
        """{table: peer name} where the prefix is installed."""
        names = {v[0]: k for k, v in self.PEERS.items()}
        out = {}
        for t in tables:
            nhs = self.fib(t).get(prefix)
            if nhs:
                out[t] = "+".join(sorted(names.get(n, n) for n in nhs))
        return out

    def installed(self, prefix, want, msg=""):
        self.wait_for(
            lambda: self.where(prefix) == want,
            20,
            f"{msg}: {prefix} should be in {want}, " f"is in {self.where(prefix)}",
        )

    def heard(self, peer, prefix, rts):
        """Wait until a peer hears the prefix with these RTs (None: not at
        all)."""

        def ok():
            r = self.s[peer].route(prefix)
            return (r and sorted(r["rts"])) == (rts if rts is None else sorted(rts))

        self.wait_for(
            ok,
            20,
            f"{peer} should hear {prefix} with {rts}, has "
            f"{self.s[peer].route(prefix)}",
        )

    # ---- import ---------------------------------------------------------------
    def test_01_import_by_route_target(self):
        """Route targets pick the tables; main takes every route by default."""
        for p, rts, want in (
            ("10.121.0.0/24", [RT_RED], {0: "b", RED: "b"}),
            ("10.121.1.0/24", [RT_BLUE], {0: "b", BLUE: "b"}),
            ("10.121.2.0/24", [RT_RED, RT_BLUE], {0: "b", RED: "b", BLUE: "b"}),
            ("10.121.3.0/24", ["65000:99"], {0: "b"}),
            ("10.121.4.0/24", [], {0: "b"}),
        ):
            self.announce(p, "b", rts=rts)
            self.installed(p, want, f"RTs {rts}")
            self.s["b"].withdraw(p)
            self.installed(p, {}, "withdrawn")

    def test_02_main_table_install_off(self):
        """install off keeps BGP routes out of main, not out of the VRFs."""
        p, q = "10.122.0.0/24", "10.122.1.0/24"
        self.announce(p, "b", rts=[RT_RED])
        self.announce(q, "b")
        self.installed(p, {0: "b", RED: "b"})
        self.installed(q, {0: "b"})
        self.table(0, "install off")
        self.installed(p, {RED: "b"}, "main off")
        self.installed(q, {}, "main off")
        self.heard("a", p, [RT_RED])  # still advertised
        self.table(0, "install on")
        self.installed(p, {0: "b", RED: "b"}, "main on")
        self.installed(q, {0: "b"}, "main on")

    def test_03_main_table_route_map(self):
        """The main table can filter by route target as well."""
        p, q = "10.123.0.0/24", "10.123.1.0/24"
        self.announce(p, "b", rts=[RT_RED])
        self.announce(q, "b", rts=["65000:1"])
        self.vapi.cli("bgp route-map MAIN route-target 65000:1 import")
        self.addCleanup(self.vapi.cli, "bgp route-map MAIN del")
        self.table(0, "route-map MAIN")
        self.installed(p, {RED: "b"})
        self.installed(q, {0: "b"})
        self.table(0, "route-map none")
        self.installed(p, {0: "b", RED: "b"})

    def test_04_best_path_per_table(self):
        """Each table selects among the paths it imports, and falls back."""
        p = "10.124.0.0/24"
        self.announce(p, "b", rts=[RT_BLUE])
        self.announce(p, "ac", rts=[RT_RED])
        self.installed(p, {0: "b", RED: "a", BLUE: "b"})
        self.s["a"].withdraw(p)
        self.installed(p, {0: "b", RED: "c", BLUE: "b"}, "a withdrew")
        self.s["b"].withdraw(p)
        self.installed(p, {0: "c", RED: "c"}, "b withdrew")
        # New route targets on the same path move it
        self.s["c"].add(p, rts=[RT_BLUE])
        self.installed(p, {0: "c", BLUE: "c"}, "c changed its RTs")

    def test_05_policy_change(self):
        """Changing the policy moves stored routes, without a refresh."""
        p = "10.125.0.0/24"
        self.announce(p, "b", rts=["65001:7"])
        self.installed(p, {0: "b"})
        for s in self.s.values():
            s.cmd("received", clear=True)
        self.vapi.cli("bgp route-map RED route-target 65001:7 import")
        self.installed(p, {0: "b", RED: "b"}, "RT added")
        self.vapi.cli("bgp route-map RED route-target 65001:7 import del")
        self.installed(p, {0: "b"}, "RT removed")
        self.vapi.cli("bgp route-map RED route-target *:7 import")
        self.installed(p, {0: "b", RED: "b"}, "wildcard RT")
        self.vapi.cli("bgp route-map RED del")
        self.installed(p, {0: "b"}, "undefined route-map imports nothing")
        self.assertEqual(self.s["b"].cmd("received")["refreshes"], [])

    def test_06_soft_reconfiguration(self):
        """Route targets survive a replay of the stored Adj-RIB-In."""
        p, ip = "10.126.0.0/24", self.s["b"].ip
        self.vapi.cli(f"bgp peer soft-reconfiguration {ip} inbound")
        self.addCleanup(self.vapi.cli, f"bgp peer soft-reconfiguration {ip} inbound no")
        self.announce(p, "b", rts=[RT_RED])
        self.installed(p, {0: "b", RED: "b"})
        self.vapi.cli("clear bgp rib")
        self.installed(p, {}, "cleared")
        self.vapi.cli(f"clear bgp soft {ip} inbound")
        self.installed(p, {0: "b", RED: "b"}, "replayed")

    # ---- advertise --------------------------------------------------------------
    def test_07_announce_from_table(self):
        """A prefix of a table carries the table's export route targets."""
        p, q = "10.127.0.0/24", "10.127.1.0/24"
        self.vapi.cli(f"bgp announce {p} table {RED}")
        self.addCleanup(self.vapi.cli, f"bgp announce {q} del")
        self.vapi.cli(f"bgp announce {q}")
        self.heard("a", p, [RT_RED])
        self.heard("d", p, [RT_RED])
        self.heard("a", q, [])
        self.vapi.cli("bgp route-map RED route-target 10.0.0.1:5 export")
        self.heard("a", p, [RT_RED, "10.0.0.1:5"])
        with self.assertRaises(CliFailedCommandError):  # one table per prefix
            self.vapi.cli(f"bgp announce {p} table {BLUE}")
        with self.assertRaises(CliFailedCommandError):  # no such table
            self.vapi.cli("bgp announce 10.127.2.0/24 table 99")
        # Removing the table withdraws what came from it
        self.table(RED, "del")
        self.heard("a", p, None)
        self.heard("a", q, [])

    def test_08_advertise_off(self):
        """advertise off: our prefixes and learned routes of the table are
        withdrawn; on: they come back."""
        ours, red, plain = "10.128.0.0/24", "10.128.1.0/24", "10.128.2.0/24"
        self.vapi.cli(f"bgp announce {ours}")
        self.addCleanup(self.vapi.cli, f"bgp announce {ours} del")
        self.announce(red, "b", rts=[RT_RED])
        self.announce(plain, "b")
        for p, rts in ((ours, []), (red, [RT_RED]), (plain, [])):
            self.heard("a", p, rts)
        self.table(0, "advertise off")
        self.heard("a", ours, None)
        self.heard("a", plain, None)
        self.heard("a", red, [RT_RED])  # table 12 is still advertised
        self.installed(plain, {0: "b"}, "still installed")
        self.table(RED, "advertise off")
        self.heard("a", red, None)
        self.installed(red, {0: "b", RED: "b"}, "still installed")
        self.table(0, "advertise on")
        for p, rts in ((ours, []), (red, [RT_RED]), (plain, [])):
            self.heard("a", p, rts)

    def test_09_advertise_best_of_advertised(self):
        """Peers hear the best path of the advertised tables only."""
        p = "10.129.0.0/24"
        self.announce(p, "b", rts=[RT_BLUE])
        self.announce(p, "a", rts=[RT_RED])
        self.heard("c", p, [RT_BLUE])
        self.table(0, "advertise off")
        self.table(BLUE, "advertise off")
        self.heard("c", p, [RT_RED])
        self.installed(p, {0: "b", RED: "a", BLUE: "b"})

    # ---- life cycle ---------------------------------------------------------------
    def test_10_table_removed(self):
        """Removing a table takes the BGP routes out of it, only there."""
        p = "10.130.0.0/24"
        self.announce(p, "b", rts=[RT_RED, RT_BLUE])
        self.installed(p, {0: "b", RED: "b", BLUE: "b"})
        self.table(RED, "del")
        self.installed(p, {0: "b", BLUE: "b"}, "table removed")
        self.table(RED, "route-map RED")
        self.installed(p, {0: "b", RED: "b", BLUE: "b"}, "table back")

    def test_11_session_loss(self):
        """Every table falls back when a peer goes down."""
        p = "10.131.0.0/24"
        self.announce(p, "ab", rts=[RT_RED])
        self.installed(p, {0: "b", RED: "b"})
        self.vapi.cli(f"bgp peer disable {self.s['b'].ip}")
        try:
            self.installed(p, {0: "a", RED: "a"}, "b down")
        finally:
            self.vapi.cli(f"bgp peer enable {self.s['b'].ip}")
        self.s["b"].up()
        self.installed(p, {0: "b", RED: "b"}, "b back")

    def test_12_disable_enable(self):
        """The table policy survives bgp disable / enable."""
        p = "10.132.0.0/24"
        self.announce(p, "b", rts=[RT_RED])
        self.installed(p, {0: "b", RED: "b"})
        self.vapi.cli("bgp disable")
        self.installed(p, {}, "disabled")
        self.vapi.cli("bgp enable")
        for s in self.s.values():
            self.vapi.cli(f"bgp peer enable {s.ip}")
        for s in self.s.values():
            s.up()
        self.installed(p, {0: "b", RED: "b"}, "enabled")

    def test_13_forwarding(self):
        """A packet in the VRF follows its BGP route; one to a prefix that is
        in main only is dropped."""
        red, plain = "10.133.0.0/24", "10.133.1.0/24"
        self.create_pg_interfaces(range(2))
        src, out = self.pg_interfaces
        src.set_table_ip4(RED)
        for i in (src, out):
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
        try:
            for p, rts in ((red, [RT_RED]), (plain, [])):
                self.announce(p, "b", rts=rts, nexthop=out.remote_ip4)
            self.wait_for(lambda: red in self.fib(RED) and plain in self.fib(0))
            self.assertNotIn(plain, self.fib(RED))

            def pkt(dst):
                return (
                    Ether(src=src.remote_mac, dst=src.local_mac)
                    / IP(src=src.remote_ip4, dst=dst)
                    / UDP(sport=1, dport=2)
                    / (b"x" * 64)
                )

            rx = self.send_and_expect(src, [pkt("10.133.0.9")] * 5, out)
            self.assertEqual(rx[0][Ether].dst, out.remote_mac)
            self.send_and_assert_no_replies(src, [pkt("10.133.1.9")] * 5)
        finally:
            for i in (src, out):
                i.unconfig_ip4()
                i.admin_down()
            src.set_table_ip4(0)

    def test_14_api(self):
        """bgp_ipv4_table_add_del / dump, bgp_prefix_add_del."""
        p, mine = "10.134.0.0/24", "10.134.1.0/24"
        self.announce(p, "b", rts=[RT_RED])
        self.installed(p, {0: "b", RED: "b"})
        self.vapi.bgp_ipv4_table_add_del(is_add=1, table_id=0, install=0, advertise=1)
        self.installed(p, {RED: "b"})
        d = {t.table_id: t for t in self.vapi.bgp_ipv4_table_dump()}
        self.assertEqual(set(d), {0, RED, BLUE})
        self.assertEqual(
            (d[0].route_map, d[0].install, d[0].advertise), ("", False, True)
        )
        self.assertEqual(
            (
                d[RED].route_map,
                d[RED].route_map_defined,
                d[RED].install,
                d[RED].n_routes,
            ),
            ("RED", True, True, 1),
        )
        # Table 0 imports it without installing it, BLUE does not import it
        self.assertEqual(
            [(d[t].imported, d[t].n_routes, d[t].exported) for t in (0, RED, BLUE)],
            [(1, 0, 0), (1, 1, 0), (0, 0, 0)],
        )
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=mine, table_id=BLUE)
        self.heard("a", mine, [RT_BLUE])
        d = {t.table_id: t for t in self.vapi.bgp_ipv4_table_dump()}
        self.assertEqual([d[t].exported for t in (0, RED, BLUE)], [0, 0, 1])
        rows = {
            int(r[0]): r[3:6]
            for r in map(
                str.split, self.vapi.cli("show bgp ipv4-unicast table").splitlines()[2:]
            )
        }
        self.assertEqual(
            rows,
            {
                t: [str(x.imported), str(x.n_routes), str(x.exported)]
                for t, x in d.items()
            },
        )
        self.vapi.bgp_prefix_add_del(is_add=0, prefix=mine)
        self.heard("a", mine, None)
        for bad in (
            dict(is_add=1, table_id=50),  # a VRF needs a route-map
            dict(is_add=0, table_id=50),
        ):  # not configured
            with self.assertRaises(UnexpectedApiReturnValueError):
                self.vapi.bgp_ipv4_table_add_del(**bad)
        with self.assertRaises(UnexpectedApiReturnValueError):
            self.vapi.bgp_prefix_add_del(is_add=1, prefix=mine, table_id=50)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
