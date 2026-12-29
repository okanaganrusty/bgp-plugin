#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Nothing crashes VPP while BGP is not enabled: never was, no longer is, or
failed to start. Every command and API dump runs in each of these states
(bgp_get_main_if_enabled() and the checks behind it in the plugin).

Requirements: python3, as for every VPP test. No network, no speaker.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402

P4, P6 = "192.0.2.2", "2001:db8::2"


class TestBGPState(VppTestCase):
    """Commands and API with BGP not enabled"""

    # Need the arguments below, or are tested on their own
    SHOW = [
        "",
        " peers",
        " rib",
        " ipv6",
        " lists",
        " policy",
        " memory",
        " memory trace",
        " limits",
        " bmp",
        " rpki",
        " rpki vrps",
        " rpki validate 10.0.0.0/8 origin-as 1",
        " dampening",
        " aggregates",
        " confederation",
        " startup-config",
        " ipv4-unicast table",
        " routes",
        " routes ipv4-unicast",
        " routes l2vpn-evpn",
        *[
            f" {c} {p}"
            for c in (
                "peer",
                "routes advertised to",
                "routes received from",
                "l2vpn evpn rib peer",
            )
            for p in ("192.0.2.2", "2001:db8::2")
        ],
        *[
            f" l2vpn evpn {c}"
            for c in (
                "rib",
                "dataplane",
                "dataplane summary",
                "limits",
                "es",
                "auto-rt",
                "route-map",
                "paths mac 02:00:00:00:00:01",
                "paths ip 10.0.0.1",
                "paths multicast",
            )
        ],
    ]
    TYPO = "unknown (command|input)"
    # (do, undo): as many settings as possible, each with the peers there
    CONFIG = [
        ("bgp local-as 65000", None),
        ("bgp router-id 9.9.9.9", None),
        (f"bgp peer add remote {P4} remote-as 65001", None),
        (f"bgp peer add remote {P6} remote-as 65002 mode passive", None),
        ("bgp prefix-list L seq 10 permit 10.0.0.0/8 le 24", None),
        ("bgp prefix-list L seq 20 permit 2001:db8::/32 le 64", None),
        ("bgp community-list C seq 10 permit 65000:1", None),
        ("bgp as-path-list A seq 10 permit ^65001", None),
        ("bgp route-policy R seq 10 permit match prefix-list L set med 5", None),
        (f"bgp peer filter {P4} in prefix-list L", None),
        (f"bgp peer filter {P6} ipv6-unicast out route-policy R", None),
        ("bgp announce 192.0.2.0/24 next-hop 9.9.9.9", None),
        ("bgp ipv6-unicast network 2001:db8:1::/48", None),
        ("bgp ipv4-unicast aggregate 192.0.0.0/8", None),
        ("bgp l2vpn evpn vni 100 bd 10", "bgp l2vpn evpn vni 100 bd 10 del"),
        ("bgp l2vpn evpn auto-rt enable import any-as", None),
        ("bgp l2vpn evpn announce bd 10", None),
        (
            "bgp evpn announce imet vni 100 originating-ip 9.9.9.9 next-hop 9.9.9.9",
            "bgp evpn withdraw imet vni 100 originating-ip 9.9.9.9",
        ),
        ("bgp ipv4-unicast table 5", "bgp ipv4-unicast table 5 del"),
        (
            "bgp rpki roa 10.0.0.0/8 origin-as 1",
            "bgp rpki roa 10.0.0.0/8 origin-as 1 del",
        ),
        ("bgp rpki cache 192.0.2.9", "bgp rpki cache 192.0.2.9 del"),
        ("bgp bmp station 192.0.2.9 port 1790", "bgp bmp station 192.0.2.9 del"),
        (f"bgp peer bfd {P6} on", f"bgp peer bfd {P6} off"),
        (f"bgp peer graceful-restart {P6} on", f"bgp peer graceful-restart {P6} off"),
        (f"bgp peer password {P6} secret", f"bgp peer password {P6} none"),
        (
            f"bgp peer add-path {P4} ipv4-unicast both",
            f"bgp peer add-path {P4} ipv4-unicast disable",
        ),
        ("bgp cluster-id 1.1.1.1", "bgp cluster-id none"),
        ("bgp confederation identifier 100", "bgp confederation identifier none"),
        ("bgp ipv4-unicast dampening", "bgp ipv4-unicast dampening off"),
        ("bgp ipv4-unicast maximum-paths 4", "bgp ipv4-unicast maximum-paths 1"),
        (f"bgp peer redistribute {P4} connected", None),
        (f"bgp peer soft-reconfiguration {P4} inbound", None),
        (f"bgp peer ttl-security {P4} hops 1", f"bgp peer ttl-security {P4} off"),
        ("bgp ebgp-requires-policy off", "bgp ebgp-requires-policy on"),
        (f"bgp peer connect {P4}", None),
        (f"bgp peer connect {P6}", None),
        (f"clear bgp session {P4}", None),
        ("clear bgp sessions all", None),
        (f"clear bgp soft {P4} inbound", None),
        (f"clear bgp soft {P6} outbound", None),
        ("clear bgp rib", None),
        ("clear bgp dampening", None),
        (f"bgp send route-refresh {P6} ipv6-unicast", None),
        (f"bgp peer disable {P4}", None),
        (f"bgp peer enable {P4}", None),
        ("bgp memory-trace on", "bgp memory-trace off"),
    ]
    UNDO = [
        "bgp ipv4-unicast aggregate 192.0.0.0/8 del",
        "bgp ipv6-unicast network 2001:db8:1::/48 del",
        "bgp announce 192.0.2.0/24 del",
        "bgp route-policy R del",
        "bgp prefix-list L del",
        "bgp community-list C del",
        "bgp as-path-list A del",
        f"bgp peer delete {P4}",
        f"bgp peer delete {P6}",
    ]

    def tearDown(self):
        self.cli_any("bgp disable")
        super().tearDown()

    def cli_any(self, cmd):
        """An error is fine; a VPP that is gone is not."""
        try:
            return self.vapi.cli(cmd)
        except Exception as e:
            if self.vpp.poll() is not None:
                self.fail(f"VPP died at '{cmd}'")
            return str(e)

    def alive(self, what):
        self.assertIsNone(self.vpp.poll(), f"VPP died: {what}")
        self.assertIn("vpp", self.vapi.cli("show version"), what)

    def read_all(self, state):
        for c in self.SHOW:
            self.assertNotRegex(self.cli_any("show bgp" + c), self.TYPO, c)
        n = 0
        for name in sorted(vars(self.vapi.papi)):
            if (
                name.startswith("bgp_")
                and name.endswith("_dump")
                or name.startswith("bgp_get_")
            ):
                getattr(self.vapi.papi, name)()
                n += 1
        self.assertGreater(n, 10)
        self.alive(f"show and dump, {state}")

    def configure_all(self, state):
        for do, undo in self.CONFIG:
            # a mistake in this table must not go unnoticed
            for c in (do, undo):
                if c:
                    self.assertNotRegex(self.cli_any(c), self.TYPO, c)
        self.alive(f"configuration, {state}")
        self.read_all(f"{state}, configured")
        # ours is what is left; the peers are there in every state
        peers = {str(p.remote_addr) for p in self.vapi.bgp_peer_dump()}
        self.assertEqual(peers, {P4, P6})
        for c in self.UNDO:
            self.cli_any(c)
        self.alive(f"configuration removed, {state}")
        self.assertEqual(self.vapi.bgp_peer_dump(), [])

    def test_01_never_enabled(self):
        """Before the first "bgp enable"."""
        self.assertFalse(self.vapi.bgp_get_config().enabled)
        self.read_all("never enabled")
        self.configure_all("never enabled")
        self.assertIn("not enabled", self.cli_any("bgp disable"))

    def test_02_disabled_again(self):
        """Enabled and disabled, several times, with configuration kept and
        work for the BGP thread still queued at "bgp disable"."""
        self.vapi.cli("bgp router-id 9.9.9.9")
        for i in range(3):
            self.vapi.cli("bgp enable")
            self.assertIn("already enabled", self.cli_any("bgp enable"))
            self.read_all("enabled")
            self.configure_all("enabled")
            for do, undo in self.CONFIG:
                self.cli_any(do)
            self.vapi.cli("bgp disable")
            self.assertFalse(self.vapi.bgp_get_config().enabled)
            self.sleep(1.2, "a tick of every BGP process")
            self.read_all("disabled")
            for c in self.UNDO:
                self.cli_any(c)
            self.configure_all("disabled")

    def test_03_enable_fails(self):
        """The BGP port is taken: "bgp enable" fails and leaves BGP disabled,
        not half enabled; it works once the port is free."""
        try:
            self.vapi.cli("test echo server uri tcp://0.0.0.0/179")
        except Exception as e:
            self.assertIn("unknown input", str(e))
            self.skipTest("needs hs_apps_plugin.so, which the test build leaves out")
        err = self.cli_any("bgp enable")
        self.assertIn("Failed to start listener", err)
        self.assertFalse(self.vapi.bgp_get_config().enabled)
        self.read_all("failed to start")
        self.configure_all("failed to start")
        self.vapi.cli("test echo server stop")
        self.vapi.cli("bgp enable")
        self.assertTrue(self.vapi.bgp_get_config().enabled)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
