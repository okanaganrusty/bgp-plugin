#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP configuration from the VPP startup configuration (bgp { ... }).

VPP is started with a bgp stanza (passed on its command line, exactly as it
would appear in startup.conf). The test checks that every entry is applied,
that limits and per-peer settings took effect, and that an entry referring to
an interface that does not exist yet stays pending and is applied once the
interface appears (as when interfaces are created by a startup script).

No external BGP speaker is needed: the peer is passive and never connects.
"""

import re
import subprocess
import tempfile
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_papi_exceptions import CliFailedCommandError

ESI = "00:11:22:33:44:55:66:77:88:99"


class TestBGPStartupConfig(VppTestCase):
    """BGP startup configuration"""

    extra_vpp_config = [
        "bgp",
        "{",
        "local-as",
        "65000",
        "router-id",
        "9.9.9.9",
        "startup-retry-timeout",
        "120",
        "limits",
        "{",
        "max-routes-per-bd",
        "500",
        "max-routes",
        "5000",
        "max-tunnels",
        "64",
        "min-free-memory",
        "32",
        "max-ipv6-routes",
        "7000",
        "}",
        "dup-mac-detection",
        "{",
        "max-moves",
        "7",
        "time",
        "90",
        "}",
        "evpn",
        "{",
        "auto-rt",
        "{",
        "import",
        "export",
        "}",
        "vni",
        "5000",
        "{",
        "bd",
        "100",
        "announce",
        "}",
        "vni",
        "5001",
        "{",
        "bd",
        "101",
        "encap",
        "mpls",
        "label",
        "1001",
        "}",
        # loop0 does not exist at startup: pending until the test makes it
        "es",
        ESI,
        "{",
        "interface",
        "loop0",
        "df-algorithm",
        "lowest-preference",
        "df-preference",
        "77",
        "}",
        # its BVI never comes
        "l3vni",
        "9000",
        "{",
        "bd",
        "102",
        "bvi",
        "loop77",
        "announce",
        "10.9.0.0/16",
        "announce",
        "2001:db8:9::/48",
        "announce",
        "::/0",
        "}",
        "}",
        "ipv4-unicast",
        "{",
        "table",
        "0",
        "{",
        "advertise",
        "off",
        "}",
        "table",
        "12",
        "{",
        "route-map",
        "CUST",
        "install",
        "off",
        "}",
        "aggregate",
        "10.0.0.0/8",
        "summary-only",
        "dampening",
        "{",
        "half-life",
        "600",
        "reuse",
        "700",
        "suppress",
        "1900",
        "max-suppress",
        "3000",
        "}",
        "}",
        "ipv6-unicast",
        "{",
        "network",
        "2001:db8::/32",
        "next-hop",
        "2001:db8::1",
        "install",
        "off",
        "}",
        "announce",
        "192.0.2.0/24",
        "next-hop",
        "10.40.40.1",
        "announce",
        "198.51.100.0/24",
        "ebgp-requires-policy",
        "on",
        "prefix-list",
        "CUST",
        "{",
        "seq",
        "10",
        "permit",
        "192.0.2.0/24",
        "le",
        "32",
        "seq",
        "20",
        "deny",
        "0.0.0.0/0",
        "le",
        "32",
        "}",
        "community-list",
        "BLUE",
        "{",
        "seq",
        "10",
        "permit",
        "65000:100",
        "no-export",
        "}",
        "as-path-list",
        "TRANSIT",
        "{",
        "seq",
        "10",
        "permit",
        "_65010_",
        "}",
        "route-policy",
        "OUT",
        "{",
        "seq",
        "10",
        "permit",
        "match",
        "prefix-list",
        "CUST",
        "set",
        "med",
        "50",
        "seq",
        "20",
        "deny",
        "}",
        "rpki",
        "{",
        "cache",
        "10.40.40.9",
        "port",
        "3323",
        "refresh",
        "600",
        "cache",
        "2001:db8:40::9",
        "roa",
        "2001:db8:41::/48",
        "origin-as",
        "65002",
        "roa",
        "192.0.2.0/24",
        "max-length",
        "26",
        "origin-as",
        "65001",
        "reject-invalid",
        "on",
        "}",
        "bmp",
        "{",
        "station",
        "10.40.40.8",
        "port",
        "11019",
        "retry",
        "20",
        "station",
        "2001:db8:40::8",
        "port",
        "11020",
        "}",
        "peer",
        "10.40.40.2",
        "{",
        "remote-as",
        "65001",
        "mode",
        "passive",
        "hold-time",
        "30",
        "add-path",
        "l2vpn-evpn",
        "receive",
        "max-routes",
        "1000",
        "warning-only",
        "max-ipv6-routes",
        "900",
        "ipv6-warning-only",
        "local-pref",
        "200",
        "update-source",
        "10.40.40.1",
        "enforce-first-as",
        "off",
        "allowas-in",
        "1",
        "add-path",
        "ipv4-unicast",
        "both",
        "route-reflector-client",
        "redistribute",
        "connected",
        "redistribute",
        "static",
        "ipv6-unicast",
        "extended-nexthop",
        "remove-private-as",
        "all",
        "}",
        "peer",
        "10.40.40.3",
        "{",
        "remote-as",
        "65002",
        "mode",
        "passive",
        "local-as",
        "65500",
        "dual-as",
        "prepend-inbound",
        "mrai",
        "5",
        "in",
        "prefix-list",
        "CUST",
        "in",
        "community-list",
        "BLUE",
        "out",
        "route-policy",
        "OUT",
        "}",
        "peer-group",
        "LEAVES",
        "{",
        "remote-as",
        "65010",
        "hold-time",
        "33",
        "local-pref",
        "150",
        "in",
        "prefix-list",
        "CUST",
        "ipv6-unicast",
        "in",
        "route-policy",
        "OUT",
        "default-originate",
        "max-ipv4-routes",
        "77",
        "ipv4-warning-only",
        "bfd",
        "bfd-interval",
        "200",
        "member",
        "10.40.40.5",
        "member",
        "2001:db8:40::5",
        "listen-range",
        "10.41.0.0/16",
        "limit",
        "9",
        "listen-range",
        "2001:db8:41::/48",
        "}",
        "cluster-id",
        "10.0.0.1",
        "confederation-identifier",
        "100",
        "confederation-peer",
        "65003",
        "enable",
        "}",
    ]

    def _status(self):
        return self.vapi.cli("show bgp startup-config")

    def _wait(self, pred, timeout, msg):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pred():
                return
            time.sleep(0.5)
        self.fail(msg + "\n" + self._status())

    def test_01_applied(self):
        """Everything not depending on a missing interface is applied."""
        self._wait(
            lambda: "bgp enable" in self._status()
            and re.search(r"applied\s+bgp enable", self._status()),
            30,
            "bgp enable not applied",
        )
        st = self._status()
        for line in (
            "bgp l2vpn evpn limits",
            "bgp local-as 65000",
            "bgp l2vpn evpn dup-mac-detection max-moves 7 time 90",
            "bgp router-id 9.9.9.9",
            "bgp l2vpn evpn auto-rt enable",
            "bgp l2vpn evpn vni 5000 bd 100",
            "bgp l2vpn evpn vni 5001 bd 101 encap mpls label 1001",
            "bgp ipv4-unicast table 0 advertise off",
            "bgp ipv4-unicast table 12 route-map CUST install off",
            "bgp peer add remote 10.40.40.2 remote-as 65001",
            "bgp peer add-path 10.40.40.2 l2vpn-evpn receive",
            "bgp peer max-routes 10.40.40.2 1000 warning-only",
            "bgp peer add-path 10.40.40.2 ipv4-unicast both",
            "bgp peer route-reflector-client 10.40.40.2 on",
            "bgp peer redistribute 10.40.40.2 connected static",
            "bgp peer ipv6-unicast 10.40.40.2 on",
            "bgp peer extended-nexthop 10.40.40.2 on",
            "bgp peer remove-private-as 10.40.40.2 all",
            "bgp cluster-id 10.0.0.1",
            "bgp confederation identifier 100",
            "bgp confederation peers 65003",
            "bgp peer connect 10.40.40.2",
        ):
            self.assertRegex(st, r"applied\s+" + re.escape(line))
        for p in ("10.9.0.0/16", "2001:db8:9::/48", "::/0"):
            self.assertIn(f"bgp evpn announce prefix {p} l3vni 9000", st)

        t = {x.table_id: x for x in self.vapi.bgp_ipv4_table_dump()}
        self.assertEqual(
            [
                (i, x.route_map, x.route_map_defined, x.install, x.advertise)
                for i, x in sorted(t.items())
            ],
            [(0, "", False, True, False), (12, "CUST", False, False, True)],
        )
        self.assertIn("Local AS: 65000", self.vapi.cli("show bgp"))
        d = self.vapi.bgp_evpn_get_dup_mac_detection()
        self.assertEqual((d.enable, d.max_moves, d.time), (True, 7, 90))
        lim = self.vapi.cli("show bgp l2vpn evpn limits")
        self.assertIn("max-routes-per-bd 500", lim)
        self.assertIn("max-tunnels 64", lim)
        self.assertRegex(lim, r"IPv6 unicast: 1 paths stored, limit 7000\b")
        peer = self.vapi.cli("show bgp peer 10.40.40.2")
        self.assertIn("Max routes (EVPN): 1000 (warning-only)", peer)
        self.assertIn("Max routes (IPv6): 900 (warning-only)", peer)
        self.assertIn("add-path l2vpn-evpn", peer)
        self.assertIn(
            "identifier 100, member AS 65000, peers: 65003",
            self.vapi.cli("show bgp confederation"),
        )
        self.assertIn(
            "Session: eBGP (passive), local-pref 200, next-hop-self off, "
            "enforce-first-as off, allowas-in 1",
            peer,
        )
        self.assertIn("Source: update-source 10.40.40.1", peer)

    def test_04_peer_group(self):
        """A peer-group { } block: the group with its settings, its members
        and listen ranges, all before "bgp enable"."""
        st = self._status()
        want = [
            "bgp peer-group LEAVES remote-as 65010 hold-time 33 local-pref 150",
            "bgp peer-group LEAVES config filter ipv4-unicast in prefix-list CUST",
            "bgp peer-group LEAVES config filter ipv6-unicast in route-policy OUT",
            "bgp peer-group LEAVES config ipv6-unicast on",
            "bgp peer-group LEAVES config default-originate ipv4-unicast",
            "bgp peer-group LEAVES config bfd on interval 200",
            "bgp peer-group LEAVES config max-routes 77 warning-only " "ipv4-unicast",
            "bgp peer-group LEAVES member 10.40.40.5",
            "bgp peer-group LEAVES member 2001:db8:40::5",
            "bgp listen range 10.41.0.0/16 peer-group LEAVES limit 9",
            "bgp listen range 2001:db8:41::/48 peer-group LEAVES",
            "bgp enable",
            "bgp peer connect 10.40.40.5",
        ]
        at = []
        for w in want:
            m = re.search(rf"^  applied\s+{re.escape(w)}$", st, re.M)
            self.assertTrue(m, f"{w}: not applied\n{st}")
            at.append(m.start())
        self.assertEqual(at, sorted(at), "wrong order")
        self.assertNotIn("255.255.255.255", st)
        p = self.vapi.cli("show bgp peer 10.40.40.5")
        for w in (
            "Peer group: LEAVES",
            "prefix-list CUST",
            "local-pref 150",
            "Max routes (IPv4): 77 (warning-only)",
            "200 ms x 3",
        ):
            self.assertIn(w, p)
        r = {
            str(x.prefix): (x.peer_group, x.limit)
            for x in self.vapi.bgp_listen_range_dump()
        }
        self.assertEqual(
            r, {"10.41.0.0/16": ("LEAVES", 9), "2001:db8:41::/48": ("LEAVES", 0)}
        )

    def test_03_policy(self):
        """Lists, route-policies, RPKI, BMP, aggregates, damping, our
        prefixes, and filters that are there before the session."""
        lines = [x.split(None, 1) for x in self._status().splitlines()]
        order = [x[1].strip() for x in lines if len(x) > 1]
        want = [
            "bgp ebgp-requires-policy on",
            "bgp prefix-list CUST seq 10 permit 192.0.2.0/24 le 32",
            "bgp prefix-list CUST seq 20 deny 0.0.0.0/0 le 32",
            "bgp community-list BLUE seq 10 permit 65000:100 no-export",
            "bgp as-path-list TRANSIT seq 10 permit _65010_",
            "bgp route-policy OUT seq 10 permit match prefix-list CUST set med 50",
            "bgp route-policy OUT seq 20 deny",
            "bgp rpki cache 10.40.40.9 port 3323 refresh 600",
            "bgp rpki cache 2001:db8:40::9",
            "bgp rpki roa 2001:db8:41::/48 max-length 48 origin-as 65002",
            "bgp rpki roa 192.0.2.0/24 max-length 26 origin-as 65001",
            "bgp rpki reject-invalid on",
            "bgp bmp station 10.40.40.8 port 11019 retry 20",
            "bgp bmp station 2001:db8:40::8 port 11020",
            "bgp ipv4-unicast aggregate 10.0.0.0/8 summary-only",
            "bgp ipv4-unicast dampening half-life 600 reuse 700 suppress 1900 "
            "max-suppress 3000",
            "bgp ipv6-unicast network 2001:db8::/32",
            "bgp ipv6-unicast next-hop 2001:db8::1",
            "bgp ipv6-unicast install off",
            "bgp announce 192.0.2.0/24 next-hop 10.40.40.1",
            "bgp announce 198.51.100.0/24",
            "bgp l2vpn evpn announce bd 100",
            "bgp peer filter 10.40.40.3 ipv4-unicast in prefix-list CUST",
            "bgp peer filter 10.40.40.3 ipv4-unicast in community-list BLUE",
            "bgp peer filter 10.40.40.3 ipv4-unicast out route-policy OUT",
            "bgp peer local-as 10.40.40.3 65500 dual-as prepend-inbound",
            "bgp peer mrai 10.40.40.3 5",
            "bgp enable",
            "bgp peer connect 10.40.40.3",
        ]
        at = [order.index(w) for w in want]
        self.assertEqual(at, sorted(at), "wrong order")
        for x in lines:
            if len(x) > 1 and x[1].strip() in want:
                self.assertEqual(x[0], "applied", x[1])
        # peer add, then its filters
        i = order.index("bgp peer filter 10.40.40.3 ipv4-unicast in prefix-list CUST")
        self.assertTrue(order[i - 1].startswith("bgp peer add remote 10.40.40.3"))
        p = self.vapi.cli("show bgp peer 10.40.40.3")
        self.assertIn("Filter in: prefix-list CUST, community-list BLUE", p)
        self.assertIn("Route-policy out: OUT", p)
        self.assertNotIn("not defined", p)
        self.assertNotIn("No inbound filter", p)
        self.assertIn("MRAI: 5 s", p)
        self.assertIn("No inbound filter", self.vapi.cli("show bgp peer 10.40.40.2"))
        c = self.vapi.bgp_get_config()
        self.assertEqual(
            (c.dampening, c.dampening_half_life, c.rpki_reject_invalid, c.ipv6_install),
            (True, 600, True, False),
        )

    def test_02_pending_until_interface_exists(self):
        """The ES entry waits for loop0, then applies."""
        self.assertRegex(self._status(), r"pending.*bgp l2vpn evpn es")
        self.vapi.create_loopback()  # loop0
        self._wait(
            lambda: re.search(r"applied\s+bgp l2vpn evpn es", self._status()),
            10,
            "ES entry not applied after loop0 appeared",
        )
        self.assertIn(ESI, self.vapi.cli("show bgp l2vpn evpn es"))
        self._wait(
            lambda: [
                (e.df_algorithm, e.df_preference) for e in self.vapi.bgp_evpn_es_dump()
            ]
            == [(3, 77)],
            10,
            "df-algorithm not applied after the ES",
        )

    def test_05_show_config(self):
        """show bgp config: what the startup configuration made and what the
        CLI and the API changed since, in one"""
        cli = self.vapi.cli
        out = lambda: cli("show bgp config").replace("\r", "").split("\n")
        for line in (
            "bgp limits max-routes-per-bd 500 max-routes 5000 max-tunnels 64 "
            "min-free-memory 32 max-ipv6-routes 7000",
            "bgp local-as 65000",
            "# in startup.conf only: startup-retry-timeout 120",
            "bgp rpki roa 2001:db8:41::/48 max-length 48 origin-as 65002",
            "bgp bmp station 2001:db8:40::8 port 11020 retry 30",
            "bgp prefix-list CUST seq 10 permit 192.0.2.0/24 le 32",
            "bgp ipv4-unicast table 0 advertise off",
            "bgp l2vpn evpn vni 5001 bd 101 encap mpls label 1001",
            f"bgp l2vpn evpn es {ESI} interface loop0",
            "bgp peer add remote 10.40.40.2 remote-as 65001 mode passive hold-time 30",
            "bgp peer mrai 10.40.40.3 5",
            "bgp enable",
            "bgp peer enable 10.40.40.2",
        ):
            self.assertIn(line, out())
        cli("bgp peer mrai 10.40.40.3 8")
        self.vapi.bgp_peer_set_local_as(remote_addr="10.40.40.2", local_as=65501)
        after = out()
        self.assertIn("bgp peer mrai 10.40.40.3 8", after)
        self.assertNotIn("bgp peer mrai 10.40.40.3 5", after)
        self.assertTrue(
            any("10.40.40.2 remote-as 65001 local-as 65501" in l for l in after)
        )
        cli("bgp peer mrai 10.40.40.3 5")
        self.vapi.bgp_peer_set_local_as(remote_addr="10.40.40.2", local_as=0)


class TestBGPStartupConfigGate(VppTestCase):
    """BGP is not enabled without its lists"""

    # The second RPKI cache line is refused by the CLI only (port 0), so the
    # configuration is accepted but that line stays pending.
    extra_vpp_config = [
        "bgp",
        "{",
        "local-as",
        "65000",
        "router-id",
        "9.9.9.9",
        "startup-retry-timeout",
        "4",
        "rpki",
        "{",
        "cache",
        "10.40.40.9",
        "port",
        "0",
        "}",
        "peer",
        "10.40.40.2",
        "{",
        "remote-as",
        "65001",
        "}",
        "enable",
        "}",
    ]

    def test_plugin_name(self):
        """This plugin runs, and VPP's own bgp plugin not next to it"""
        loaded = self.vapi.cli("show plugins").split()
        self.assertIn("bgp_evpn_plugin.so", loaded)
        self.assertNotIn("bgp_plugin.so", loaded)

    def test_gate(self):
        """A gated line fails: BGP stays disabled, also after the timeout."""
        deadline = time.time() + 30
        while time.time() < deadline:
            st = self.vapi.cli("show bgp startup-config")
            if "failed" in st:
                break
            self.assertRegex(st, r"pending.*bgp enable")
            time.sleep(0.5)
        self.assertRegex(
            st, r"failed +bgp enable\n" r" +waiting for the lists and route-policies"
        )
        self.assertRegex(st, r"applied\s+bgp peer add remote 10.40.40.2")
        self.assertNotIn("Established", self.vapi.cli("show bgp peers"))
        # Used to crash VPP
        with self.assertRaisesRegex(CliFailedCommandError, "BGP is not enabled"):
            self.vapi.cli("bgp peer connect 10.40.40.2")

    def test_errors(self):
        """Mistakes stop VPP (other processes than the one under test), and
        the wrong entry is reported."""
        from config import config

        for text, want in (
            (
                "prefix-list A { seq 10 permit 10.0.0.0/24 ge 8 }",
                "need len <= ge <= le <= 32",
            ),
            ("prefix-list A { seq 10 permit 10.0.0.0/8 del }", "del not allowed here"),
            ("prefix-list A { permit 10.0.0.0/8 }", "'seq' expected"),
            ("prefix-list A { }", "no entries"),
            ("as-path-list A { seq 10 permit ( }", "bad regular expression"),
            (
                "route-policy A { seq 10 permit set next-hop 127.0.0.1 }",
                "is not a global unicast address",
            ),
            ("community-list A { seq 10 permit nonsense }", "nonsense"),
            ("rpki { roa 10.0.0.0/24 origin-as 1 max-length 8 }", "rpki"),
            ("peer 10.0.0.1 { remote-as 1 in nonsense A }", "nonsense"),
            ("ipv6-unicast { network 10.0.0.0/8 }", "ipv6-unicast"),
            (
                "evpn { es 00:01:02:03:04:05:06:07:08:09 { interface loop0 "
                "df-preference 200 } }",
                "df-preference needs df-algorithm",
            ),
        ):
            with tempfile.TemporaryDirectory() as d:
                r = subprocess.run(
                    [
                        config.vpp,
                        "unix",
                        "{",
                        "nodaemon",
                        "runtime-dir",
                        d,
                        "cli-listen",
                        f"{d}/cli.sock",
                        "}",
                        "api-segment",
                        "{",
                        "prefix",
                        "bgp-conf-err",
                        "}",
                        "plugins",
                        "{",
                        "plugin",
                        "dpdk_plugin.so",
                        "{",
                        "disable",
                        "}",
                        "}",
                        "bgp",
                        "{",
                    ]
                    + text.split()
                    + ["}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=60,
                )  # VPP exits, with status 0
            self.assertIn(want, r.stdout, text)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
