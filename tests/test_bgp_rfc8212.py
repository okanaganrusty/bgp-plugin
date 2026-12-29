#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Filters fail closed: RFC 8212, and filters that name an undefined list.

Four peers (bgp_test_lib.MultiSpeakerTopology), VPP in AS 65000: a, b and c
are eBGP, d is iBGP. IPv4 unicast only.
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

OWN, PFX = "192.0.2.0/24", "203.0.113.0/24"


class TestBGPRfc8212(MultiSpeakerTopology, VppTestCase):
    """Filters fail closed (RFC 8212, undefined lists)"""

    NS = "bgp_rfc8212_ns"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vapi.cli(f"bgp announce {OWN} next-hop {cls.VPP_IP}")
        cls.vapi.cli("bgp prefix-list ALL seq 10 permit 0.0.0.0/0 le 32")

    def setUp(self):
        super().setUp()
        self.vapi.cli("bgp ebgp-requires-policy on")

    def filter(self, n, way, name, kind="prefix-list"):
        ip = self.PEERS[n][0]
        self.vapi.cli(f"bgp peer filter {ip} {way} {kind} {name}")
        self.addCleanup(self.vapi.cli, f"bgp peer filter {ip} {way} {kind} none")

    def peer(self, n):
        return self.vapi.cli(f"show bgp peer {self.PEERS[n][0]}")

    def hears(self, prefix, names):
        """Exactly these peers are told the prefix"""

        def ok():
            return {n for n in self.s if self.s[n].route(prefix)} == set(names)

        self.wait_for(ok, 15, f"{prefix} should be told to {names}")
        time.sleep(0.5)
        self.assertTrue(ok())

    def usable(self, prefix, names):
        self.wait_for(
            lambda: set(self.paths(prefix)) == set(names),
            15,
            f"{prefix} from {names} expected: {self.paths(prefix)}",
        )
        time.sleep(0.5)
        self.assertEqual(set(self.paths(prefix)), set(names))

    def test_01_default(self):
        """No filter on eBGP: nothing in or out; iBGP is exempt. A filter in
        one direction opens that one only. The default is on."""
        self.assertTrue(self.vapi.bgp_get_config().ebgp_requires_policy)
        self.announce(PFX)
        self.usable(PFX, "d")
        self.hears(OWN, "d")
        self.assertIn("No inbound filter on eBGP", self.peer("a"))
        self.assertIn("No outbound filter on eBGP", self.peer("a"))
        self.assertNotIn("filter on eBGP", self.peer("d"))
        self.filter("a", "in", "ALL")
        self.usable(PFX, "ad")
        self.hears(OWN, "d")
        self.filter("b", "out", "ALL")
        self.hears(OWN, "bd")
        self.usable(PFX, "ad")
        self.assertNotIn("No outbound", self.peer("b"))
        self.assertIn("No inbound", self.peer("b"))

    def test_02_live(self):
        """Turned off and on with the sessions up, by CLI and API."""
        self.announce(PFX)
        self.usable(PFX, "d")
        before = {n: s.sessions() for n, s in self.s.items()}
        self.vapi.bgp_set_ebgp_requires_policy(enable=False)
        self.assertFalse(self.vapi.bgp_get_config().ebgp_requires_policy)
        self.assertIn("requires a policy (RFC 8212): off", self.vapi.cli("show bgp"))
        self.usable(PFX, "abcd")
        self.hears(OWN, "abcd")
        self.vapi.cli("bgp ebgp-requires-policy on")
        self.usable(PFX, "d")
        self.hears(OWN, "d")
        self.assertEqual(before, {n: s.sessions() for n, s in self.s.items()})

    def test_03_undefined(self):
        """A list or route-policy that does not exist denies every route, with
        the requirement off too and on iBGP; once defined it works, and once
        deleted it denies again."""
        self.vapi.cli("bgp ebgp-requires-policy off")
        self.announce(PFX)
        self.usable(PFX, "abcd")
        self.filter("a", "in", "LATER")
        self.filter("d", "in", "LATER")
        self.filter("b", "in", "NOPE", "community-list")
        self.filter("c", "in", "NOPE", "route-policy")
        self.usable(PFX, "")
        self.filter("d", "out", "LATER")
        self.filter("a", "out", "NOPE", "route-policy")
        self.hears(OWN, "bc")
        self.assertIn("LATER (not defined: denies every route)", self.peer("d"))
        self.assertIn("NOPE (not defined: denies every route)", self.peer("c"))
        self.vapi.cli("bgp prefix-list LATER seq 5 permit 0.0.0.0/0 le 32")
        self.usable(PFX, "ad")
        self.hears(OWN, "bcd")
        self.assertNotIn("not defined", self.peer("d"))
        self.vapi.cli("bgp prefix-list LATER del")
        self.usable(PFX, "")
        self.hears(OWN, "bc")

    def test_05_none(self):
        """ "none" takes a filter away; a list made with the API is the one the
        CLI names."""
        self.vapi.cli("bgp ebgp-requires-policy off")
        self.announce(PFX, "b")
        self.filter("b", "in", "NOPE")
        self.usable(PFX, "")
        self.vapi.cli(f"bgp peer filter {self.PEERS['b'][0]} in prefix-list none")
        self.usable(PFX, "b")
        self.assertNotIn("Filter in", self.peer("b"))
        self.vapi.bgp_prefix_list_entry_add_del(
            is_add=1, name="BYAPI", seq=10, permit=True, prefix="0.0.0.0/0", le=32
        )
        self.filter("b", "in", "BYAPI")
        time.sleep(0.5)
        self.usable(PFX, "b")
        self.assertNotIn("not defined", self.peer("b"))

    def test_04_confederation(self):
        """A member AS of our confederation is not eBGP for this."""
        self.announce(PFX)
        self.usable(PFX, "d")
        self.addCleanup(self.vapi.cli, "bgp confederation identifier 0")
        self.addCleanup(self.vapi.cli, "bgp confederation peers 65002 del")
        self.vapi.cli("bgp confederation peers 65002")
        self.vapi.cli("bgp confederation identifier 100")
        self.assertNotIn("filter on eBGP", self.peer("b"))
        self.assertIn("No inbound filter", self.peer("a"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
