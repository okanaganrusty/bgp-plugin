#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""The README's "Configuration guide": every example runs, in order.

In that section a code block is either commands (no language), what "show bgp
l2vpn evpn auto-rt" has after them ("text"; the route counts are not compared),
or the bgp { } stanza for startup.conf. No BGP speaker is needed.
"""

import os
import re
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner

HERE = os.path.dirname(os.path.abspath(__file__))
# The runners copy the tests, and mount the repository in the container
README = next(
    (
        p
        for p in (
            os.path.join(d, "README.md")
            for d in (
                "/plugins-repo/plugins/bgp_evpn",
                "/bgp-plugin/docs",
                f"{HERE}/../../plugins/bgp_evpn",
                f"{HERE}/../docs",
            )
        )
        if os.path.exists(p)
    ),
    None,
)


def guide():
    """[(heading, language, text)] of the guide's code blocks. Read on import,
    where an error would stop every suite: without the guide, none."""
    if not README:
        return []
    with open(README) as f:
        text = f.read()
    text = re.search(r"^## Configuration guide\n(.*?)^## ", text, re.M | re.S)
    text = text[1] if text else ""
    out, head = [], ""
    for m in re.finditer(r"^#{3,4} ([^\n]+)$|^```(\w*)\n(.*?)^```$", text, re.M | re.S):
        if m[1]:
            head = m[1]
        else:
            out.append((head, m[2], m[3]))
    return out


STANZA = [t for _, _, t in guide() if t.startswith("bgp {")]


@unittest.skipUnless(README, "no README.md of the plugin")
class TestBGPReadmeCli(VppTestCase):
    """README configuration guide: commands"""

    def test_commands(self):
        self.create_pg_interfaces(range(1))
        rows = commands = 0
        for head, lang, text in guide():
            if text in STANZA:
                continue
            if lang == "text":
                have = [
                    x.split()
                    for x in self.vapi.cli("show bgp l2vpn evpn auto-rt").splitlines()
                ]
                for row in (x.split() for x in text.splitlines()):
                    if row[0] == "VNI":
                        self.assertIn(row, have, head)
                        continue
                    self.assertIn(
                        row[:2] + row[4:], [x[:2] + x[4:] for x in have], head
                    )
                    rows += 1
                continue
            # A command that fails raises
            for line in filter(None, text.splitlines()):
                out = self.vapi.cli(line.replace("GigabitEthernet0/8/0", "pg0"))
                self.logger.info(f"{head}: {line}\n{out}")
                self.assertNotIn("not defined", out, f"{head}: {line}")
                commands += 1
        self.assertGreater(commands, 60)
        self.assertEqual(rows, 6)
        for p in ("10.1.0.2", "10.1.0.3"):
            out = self.vapi.cli(f"show bgp peer {p}")
            self.assertNotIn("not defined", out)
            self.assertNotIn("No inbound filter", out)
            self.assertNotIn("No outbound filter", out)


@unittest.skipUnless(README, "no README.md of the plugin")
class TestBGPReadmeStartup(VppTestCase):
    """README configuration guide: startup.conf"""

    extra_vpp_config = " ".join(STANZA).split()

    def test_stanza(self):
        self.assertEqual(len(STANZA), 1)
        self.vapi.cli("create loopback interface")  # loop0: the VNIs wait for it
        self.vapi.cli("set interface ip address loop0 10.0.0.1/32")
        deadline = time.time() + 30
        while True:
            st = self.vapi.cli("show bgp startup-config")
            if not re.search(r"^\s*pending", st, re.M) or time.time() > deadline:
                break
            time.sleep(0.5)
        self.logger.info(st)
        self.assertNotRegex(st, r"(?m)^\s*(pending|failed)")
        self.assertRegex(st, r"applied\s+bgp enable")
        rows = [
            x.split() for x in self.vapi.cli("show bgp l2vpn evpn auto-rt").splitlines()
        ]
        self.assertIn(["5000", "100", "0", "0", "*:5000", "65001:5000"], rows)
        self.assertIn(
            ["5001", "101", "0", "0", "*:5001", "65000:100", "65099:5000", "65000:100"],
            rows,
        )
        p = self.vapi.cli("show bgp peer 10.1.0.3")
        self.assertIn("Route-policy out: TO-BACKUP", p)
        self.assertNotIn("not defined", p)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
