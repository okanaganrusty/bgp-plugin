#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) of the sessions.

  TestBGPAuth      against the Linux kernel: the scripted speakers set the
                   same keys on their sockets. Tests are skipped where the
                   kernel has no TCP-MD5 (CONFIG_TCP_MD5SIG) or no TCP-AO
                   (Linux 6.7 with CONFIG_TCP_AO): Docker Desktop has neither.
  TestBGPAuthPair  two VPPs with each other: any kernel

A VPP without TCP authentication (before 27.02) must refuse the settings:
that is all these tests check there.

Requirements: root (network namespaces) and python3.
"""

import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402
from bgp_pair_lib import VppPair  # noqa: E402
from bgp_evpn_speaker import set_ao, set_md5  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402

PFX = "203.0.113.0/24"
SHA1, CMAC = 0, 1  # bgp_tcp_key_alg
MD5 = 2


def kernel_has(setter, *args):
    with socket.socket() as s:
        try:
            setter(s, "192.0.2.1", *args)
        except OSError:
            return False
    return True


KERNEL_MD5 = kernel_has(set_md5, "x")
KERNEL_AO = kernel_has(set_ao, {"send_id": 1, "recv_id": 1, "secret": "x"})


def supported(cli):
    """Does this VPP have TCP authentication?"""
    try:
        cli("bgp peer password 192.0.2.99 x")
    except CliFailedCommandError as e:
        return "peer not found" in str(e)


class TestBGPAuth(MultiSpeakerTopology, VppTestCase):
    """TCP-MD5 and TCP-AO against the Linux kernel"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.auth = supported(cls.vapi.cli)

    def setUp(self):
        super().setUp()
        for sp in self.s.values():
            sp.up()

    def need(self, vpp=True, md5=False, ao=False):
        if vpp and not self.auth:
            self.skipTest("this VPP has no TCP authentication")
        if md5 and not KERNEL_MD5:
            self.skipTest("no TCP-MD5 in this kernel")
        if ao and not KERNEL_AO:
            self.skipTest("no TCP-AO in this kernel")

    def cli(self, cmd):
        return self.vapi.cli(cmd)

    def key(self, n, op, **kw):
        self.s[n].cmd("tcp_key", op=op, peer=self.VPP_IP, **kw)

    def state(self, n):
        return self.cli(f"show bgp peer {self.s[n].ip}")

    def is_up(self, n):
        return "BGP state = Established" in self.state(n)

    def stays_down(self, n, secs=8):
        """Not established, at any time, while VPP keeps trying."""
        self.cli(f"bgp peer connect {self.s[n].ip}")
        end = time.time() + secs
        while time.time() < end:
            self.assertFalse(self.is_up(n), "session up without the right key")
            time.sleep(0.3)

    def comes_up(self, n, after):
        self.cli(f"bgp peer connect {self.s[n].ip}")
        self.s[n].up(after)
        self.wait_for(lambda: self.is_up(n), msg=f"{n} not established")

    def routes_flow(self, n):
        self.announce(PFX, n)
        self.wait_for(lambda: self.active(PFX) == {n}, msg="route not installed")
        self.s[n].withdraw(PFX)
        self.wait_for(lambda: not self.active(PFX), msg="route still there")

    def drop_key(self, n, key):
        try:
            self.key(n, "ao_del", **key)
        except RuntimeError:
            pass  # already gone

    def no_keys(self, n):
        """Cleanup: neither side has a key, session up."""
        ip = self.s[n].ip
        for k in self.vapi.bgp_peer_tcp_key_dump():
            if str(k.remote_addr) == ip:
                self.vapi.bgp_peer_tcp_key_add_del(
                    is_add=False,
                    remote_addr=ip,
                    algorithm=k.algorithm,
                    send_id=k.send_id,
                    recv_id=k.recv_id,
                )
        self.cli(f"bgp peer mode {ip} active")
        if KERNEL_MD5:
            try:
                self.key(n, "md5")
            except RuntimeError:
                pass  # had none
        self.comes_up(n, 0)

    # ---- tests ---------------------------------------------------------------
    def test_01_settings(self):
        """Errors, "show" and dump; the secret is nowhere to be seen. A VPP
        without TCP authentication refuses keys and keeps the session."""
        ip = self.s["a"].ip
        n = self.s["a"].sessions()
        if not self.auth:
            for cmd in (
                f"password {ip} x",
                f"tcp-ao {ip} send-id 1 recv-id 1 secret x",
            ):
                with self.assertRaisesRegex(CliFailedCommandError, "needs 27.02"):
                    self.cli(f"bgp peer {cmd}")
            self.assertEqual(len(self.vapi.bgp_peer_tcp_key_dump()), 0)
            self.assertTrue(self.is_up("a"))
            self.assertEqual(self.s["a"].sessions(), n)
            return
        self.addCleanup(self.no_keys, "a")
        for cmd, why in (
            (f"password 10.9.9.9 x", "peer not found"),
            (f"password {ip} " + "x" * 81, "1 to 80 characters"),
            (f"tcp-ao {ip} send-id 1 secret x", "0 to 255"),
            (f"tcp-ao {ip} send-id 1 recv-id 1", "1 to 80 characters"),
            (f"tcp-ao {ip} send-id 1 recv-id 1 del", "key not found"),
        ):
            with self.assertRaisesRegex(CliFailedCommandError, why):
                self.cli(f"bgp peer {cmd}")
        self.assertTrue(self.is_up("a"), "a refused setting reset the session")
        self.cli(f"bgp peer password {ip} Hush1")
        self.assertIn("TCP authentication: MD5", self.state("a"))
        with self.assertRaisesRegex(CliFailedCommandError, "TCP-MD5 password"):
            self.cli(f"bgp peer tcp-ao {ip} send-id 1 recv-id 1 secret Hush2")
        self.cli(f"bgp peer password {ip} none")
        self.cli(f"bgp peer tcp-ao {ip} send-id 1 recv-id 2 secret Hush3")
        self.cli(
            f"bgp peer tcp-ao {ip} send-id 3 recv-id 4 algorithm "
            "aes-128-cmac-96 exclude-options secret Hush4"
        )
        for ids in ("send-id 1 recv-id 9", "send-id 9 recv-id 2"):
            with self.assertRaisesRegex(CliFailedCommandError, "another key"):
                self.cli(f"bgp peer tcp-ao {ip} {ids} secret x")
        with self.assertRaisesRegex(CliFailedCommandError, "TCP-AO keys"):
            self.cli(f"bgp peer password {ip} x")
        out = self.state("a")
        self.assertIn("TCP-AO (RFC 5925), 2 key(s)", out)
        self.assertIn("send-id 3 recv-id 4 aes-128-cmac-96 exclude-options", out)
        dump = [
            (
                str(k.remote_addr),
                int(k.algorithm),
                k.send_id,
                k.recv_id,
                k.exclude_options,
            )
            for k in self.vapi.bgp_peer_tcp_key_dump()
        ]
        self.assertEqual(dump, [(ip, SHA1, 1, 2, False), (ip, CMAC, 3, 4, True)])
        for cmd in ("show logging", "show bgp", "show bgp peers"):
            self.assertNotIn("Hush", self.cli(cmd) + out)

    def test_02_md5(self):
        """Up only when both ends have the same password; a change or removal
        resets the session; the other peers are not affected."""
        self.need(md5=True)
        self.addCleanup(self.no_keys, "b")
        others = {n: self.s[n].sessions() for n in "acd"}
        sp, ip = self.s["b"], self.s["b"].ip

        self.key("b", "md5", secret="s3cret")
        self.cli(f"clear bgp session {ip}")
        self.stays_down("b")  # VPP has none
        self.cli(f"bgp peer password {ip} wrong")
        self.stays_down("b")  # another one
        n = sp.sessions()
        self.cli(f"bgp peer password {ip} s3cret")
        self.comes_up("b", n)
        self.routes_flow("b")
        self.key("b", "md5", secret="n3w")
        self.vapi.bgp_peer_tcp_key_add_del(remote_addr=ip, algorithm=MD5, secret="n3w")
        self.comes_up("b", n + 1)
        self.routes_flow("b")
        self.cli(f"bgp peer password {ip} none")
        self.stays_down("b")  # the peer still has it
        self.assertEqual(
            {n: self.s[n].sessions() for n in "acd"},
            others,
            "other sessions were reset",
        )

    def test_03_md5_listener(self):
        """A peer that connects to VPP: refused without or with a wrong
        password; a peer without one, on the same listener, still gets in."""
        self.need(md5=True)
        for n in "bc":
            self.addCleanup(self.no_keys, n)
            self.cli(f"bgp peer mode {self.s[n].ip} passive")
        self.cli(f"bgp peer password {self.s['b'].ip} s3cret")
        for n in "bc":
            self.cli(f"clear bgp session {self.s[n].ip}")
        self.wait_for(lambda: not self.is_up("b") and not self.is_up("c"))
        for kw in ({}, {"md5": "wrong"}):
            r = self.s["b"].cmd("connect", peer=self.VPP_IP, within=3, **kw)
            self.assertFalse(r["connected"], kw)
        # A signed segment from a peer that should not sign (RFC 2385)
        r = self.s["c"].cmd("connect", peer=self.VPP_IP, within=3, md5="s3cret")
        self.assertFalse(r["connected"])
        for n, kw in (("b", {"md5": "s3cret"}), ("c", {})):
            r = self.s[n].cmd("connect", peer=self.VPP_IP, **kw)
            self.assertTrue(r["connected"], r)
            self.s[n].up()
            self.wait_for(lambda: self.is_up(n), msg=f"{n} not established")
            self.routes_flow(n)

    def test_04_ao(self):
        """Both algorithms, active and passive; nothing without the key."""
        self.need(ao=True)
        self.addCleanup(self.no_keys, "b")
        sp, ip = self.s["b"], self.s["b"].ip
        for alg, name in (
            ("hmac(sha1)", "hmac-sha-1-96"),
            ("cmac(aes128)", "aes-128-cmac-96"),
        ):
            key = dict(send_id=7, recv_id=5, alg=alg, secret="0123456789abcdef")
            self.key("b", "ao_add", **key)
            self.cli(f"clear bgp session {ip}")
            self.stays_down("b", 5)
            n = sp.sessions()
            self.cli(
                f"bgp peer tcp-ao {ip} send-id 5 recv-id 7 algorithm {name} "
                "secret 0123456789abcdef"
            )
            self.comes_up("b", n)
            self.routes_flow("b")
            self.cli(f"bgp peer mode {ip} passive")
            self.cli(f"clear bgp session {ip}")
            self.wait_for(lambda: not self.is_up("b"))
            bad = dict(key, secret="another")
            for ao in ([], [bad]):
                self.assertFalse(
                    sp.cmd("connect", peer=self.VPP_IP, within=3, ao=ao)["connected"]
                )
            self.assertTrue(sp.cmd("connect", peer=self.VPP_IP, ao=[key])["connected"])
            self.wait_for(lambda: self.is_up("b"))
            self.routes_flow("b")
            self.cli(f"bgp peer mode {ip} active")
            self.key("b", "ao_del", **key)
            self.cli(f"bgp peer tcp-ao {ip} send-id 5 recv-id 7 del")
            self.comes_up("b", sp.sessions())

    def test_05_ao_rollover(self):
        """A new TCP-AO key replaces the old one without a reset."""
        self.need(ao=True)
        self.addCleanup(self.no_keys, "b")
        sp, ip = self.s["b"], self.s["b"].ip
        old = dict(send_id=1, recv_id=1, secret="old-secret")
        new = dict(send_id=2, recv_id=2, secret="new-secret")
        for k in (old, new):
            self.addCleanup(self.drop_key, "b", k)  # before no_keys
        self.key("b", "ao_add", **old)
        n = sp.sessions()
        self.cli(f"bgp peer tcp-ao {ip} send-id 1 recv-id 1 secret old-secret")
        self.comes_up("b", n)
        n = sp.sessions()
        self.announce(PFX, "b")
        self.wait_for(lambda: self.active(PFX) == {"b"})
        # VPP first: it must go on with the old key until the peer has it
        self.cli(f"bgp peer tcp-ao {ip} send-id 2 recv-id 2 secret new-secret")
        self.routes_flow("b")
        self.key("b", "ao_add", live=True, rnext=True, **new)
        self.routes_flow("b")
        self.cli(f"bgp peer tcp-ao {ip} send-id 1 recv-id 1 del")
        self.key("b", "ao_del", live=True, **old)
        self.routes_flow("b")
        self.assertIn("1 key(s)", self.state("b"))
        self.assertTrue(self.is_up("b"))
        self.assertEqual(sp.sessions(), n, "the session was reset")

    def group_keys(self, good, bad, *settings):
        """Dynamic neighbors: refused without the group's key or with another
        one; peers without a key in the listen range still connect."""
        cli, dyn, c = self.cli, "10.39.39.17", self.s["c"]
        self.addCleanup(self.no_keys, "c")
        cli(f"bgp peer mode {c.ip} passive")
        f = self.dynamic(dyn, 65020, *settings)
        up = lambda: "BGP state = Established" in cli(f"show bgp peer {dyn}")
        gone = lambda: dyn not in cli("show bgp peers")
        for i in range(2):
            for kw in ({}, bad):
                r = f.cmd("connect", peer=self.VPP_IP, within=3, **kw)
                self.assertFalse(r["connected"], kw)
            self.assertTrue(gone())
            self.assertTrue(f.cmd("connect", peer=self.VPP_IP, **good)["connected"])
            self.wait_for(up, 20, "dynamic neighbor not up")
            self.assertIn("TCP authentication", cli(f"show bgp peer {dyn}"))
            # a peer of its own in the range: without a key, and not with it
            cli(f"clear bgp session {c.ip}")
            self.wait_for(lambda: not self.is_up("c"))
            self.assertFalse(
                c.cmd("connect", peer=self.VPP_IP, within=3, **good)["connected"],
                "took the group's key",
            )
            self.assertTrue(c.cmd("connect", peer=self.VPP_IP)["connected"])
            self.wait_for(lambda: self.is_up("c"), msg="c not up")
            self.assertTrue(up(), "the dynamic neighbor was reset")
            f.cmd("close")
            self.wait_for(gone, 20, "not removed")
        return f

    def test_06_md5_group(self):
        """The password of a peer group protects its listen range, also after
        a change of it."""
        self.need(md5=True)
        f = self.group_keys({"md5": "s3cret"}, {"md5": "wrong"}, "password s3cret")
        self.cli("bgp peer-group DYN config password n3w")
        for pw, ok in (("s3cret", False), ("n3w", True)):
            r = f.cmd("connect", peer=self.VPP_IP, within=3, md5=pw)
            self.assertEqual(r["connected"], ok, pw)
        f.cmd("close")
        # a more specific range of a group without a password
        self.cli("bgp peer-group OPEN remote-as 65020")
        self.addCleanup(self.cli, "bgp peer-group OPEN del")
        self.cli("bgp listen range 10.39.39.16/30 peer-group OPEN")
        try:
            for kw, ok in (({"md5": "n3w"}, False), ({}, True)):
                r = f.cmd("connect", peer=self.VPP_IP, within=3, **kw)
                self.assertEqual(r["connected"], ok, kw)
            # The neighbor is made after the connection: first there, then gone
            self.wait_for(lambda: f.ip in self.cli("show bgp peers"), 10)
            f.cmd("close")
            self.wait_for(lambda: f.ip not in self.cli("show bgp peers"), 20)
        finally:
            self.cli("bgp listen range 10.39.39.16/30 del")

    def test_07_ao_group(self):
        """The same with TCP-AO keys, two of them."""
        self.need(ao=True)
        key = dict(send_id=7, recv_id=5, alg="hmac(sha1)", secret="0123456789abcdef")
        self.group_keys(
            {"ao": [key]},
            {"ao": [dict(key, secret="another")]},
            "tcp-ao send-id 9 recv-id 9 secret other",
            "tcp-ao send-id 5 recv-id 7 secret 0123456789abcdef",
        )

    def test_08_group_secret_length(self):
        """A peer group's secret that is too long, or missing, is never given
        to the listener: without it no peer could connect."""
        self.need(md5=True)
        listeners = lambda: self.cli("show session verbose").count("LISTEN")
        want = listeners()
        self.assertGreater(want, 0)
        for setting in (
            "password " + "x" * 81,
            "password " + "x" * 250,
            "tcp-ao send-id 1 recv-id 1 secret " + "x" * 81,
            "tcp-ao send-id 1 recv-id 1",
        ):
            self.cli("bgp peer-group LONG remote-as 65020")
            try:
                try:
                    self.cli(f"bgp peer-group LONG config {setting}")
                except CliFailedCommandError as e:
                    self.assertIn("1 to 80 characters", str(e))
                self.cli("bgp listen range 10.39.40.0/24 peer-group LONG")
                self.assertEqual(listeners(), want, setting[:40])
            finally:
                self.cli("bgp listen range 10.39.40.0/24 del")
                self.cli("bgp peer-group LONG del")


class AuthPairTests(VppPair):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.auth = supported(cls.a.cli)

    def setUp(self):
        super().setUp()
        if not self.auth:
            self.skipTest("this VPP has no TCP authentication")

    def up(self):
        return all(n.session_state() == "Established" for n in self.nodes)

    def down_for(self, secs):
        end = time.time() + secs
        while time.time() < end:
            self.assertFalse(self.up(), "session up without the right key")
            time.sleep(0.3)

    def flaps(self):
        return self.a.cli("show logging").count("SESSION ESTABLISHED")

    def both(self, cmd_a, cmd_b=None):
        self.a.cli(cmd_a.format(ip=self.b.ip))
        self.b.cli((cmd_b or cmd_a).format(ip=self.a.ip))

    def wait_up(self):
        self.a.cli(f"bgp peer connect {self.b.ip}")
        self.wait_for(self.up, 40, "session not up")
        self.wait_for(
            lambda: self.b.vtep in self.a.cli("show bgp rib"), 20, "no routes"
        )

    def test_01_md5(self):
        """The session needs the password on both sides."""
        self.wait_up()
        self.a.cli(f"bgp peer password {self.b.ip} pa55")
        self.down_for(8)
        self.b.cli(f"bgp peer password {self.a.ip} pa55")
        self.wait_up()
        self.both("bgp peer password {ip} none")
        self.wait_up()

    def test_02_ao_rollover(self):
        """Both algorithms, and a key change without a reset."""
        self.both(
            "bgp peer tcp-ao {ip} send-id 1 recv-id 2 secret one",
            "bgp peer tcp-ao {ip} send-id 2 recv-id 1 secret one",
        )
        self.wait_up()
        n = self.flaps()
        self.a.cli(
            f"bgp peer tcp-ao {self.b.ip} send-id 3 recv-id 4 "
            "algorithm aes-128-cmac-96 secret two"
        )
        time.sleep(6)  # keepalives (hold time 15 s) with one side changed
        self.assertTrue(self.up())
        self.b.cli(
            f"bgp peer tcp-ao {self.a.ip} send-id 4 recv-id 3 "
            "algorithm aes-128-cmac-96 secret two"
        )
        time.sleep(6)
        self.both(
            "bgp peer tcp-ao {ip} send-id 1 recv-id 2 del",
            "bgp peer tcp-ao {ip} send-id 2 recv-id 1 del",
        )
        time.sleep(16)  # a full hold time
        self.assertTrue(self.up())
        self.assertEqual(self.flaps(), n, "the session was reset")
        self.both(
            "bgp peer tcp-ao {ip} send-id 3 recv-id 4 del",
            "bgp peer tcp-ao {ip} send-id 4 recv-id 3 del",
        )
        self.wait_up()

    def test_03_group_password(self):
        """A is a dynamic neighbor of B, whose peer group has a password."""
        a, b = self.a, self.b
        plen = 112 if self.IPV6 else 24
        net = str(a.ip).rsplit(":" if self.IPV6 else ".", 1)[0]
        pfx = f"{net}:0/{plen}" if self.IPV6 else f"{net}.0/{plen}"
        b.cli(f"bgp peer delete {a.ip}")
        b.cli(f"bgp peer-group G remote-as {self.AS_A}")
        b.cli("bgp peer-group G config password gr0up")
        b.cli(f"bgp listen range {pfx} peer-group G")
        # one without a password in the range
        near = f"{net}:9" if self.IPV6 else f"{net}.9"
        b.cli(f"bgp peer add remote {near} remote-as {self.AS_A} mode passive")
        try:
            a.cli(f"bgp peer password {b.ip} wrong")
            a.cli(f"bgp peer connect {b.ip}")
            self.down_for(8)
            a.cli(f"bgp peer password {b.ip} gr0up")
            a.cli(f"bgp peer connect {b.ip}")
            self.wait_for(self.up, 40, "session not up")
        finally:
            a.cli(f"bgp peer disable {b.ip}")
            a.cli(f"bgp peer password {b.ip} none")
            self.wait_for(lambda: f"{a.ip} " not in b.cli("show bgp peers"), 20)
            b.cli(f"bgp listen range {pfx} del")
            b.cli("bgp peer-group G del")
            b.cli(f"bgp peer delete {near}")
            b.cli(
                f"bgp peer add remote {a.ip} remote-as {self.AS_A} "
                f"mode passive hold-time {self.HOLD} connect-retry 3"
            )
            b.cli(f"bgp peer enable {a.ip}")
            a.cli(f"bgp peer enable {b.ip}")
        self.wait_up()


class TestBGPAuthPair(AuthPairTests, VppTestCase):
    """TCP-MD5 and TCP-AO between two VPPs"""


class TestBGPAuthPairIpv6(AuthPairTests, VppTestCase):
    """TCP-MD5 and TCP-AO between two VPPs, over IPv6"""

    IPV6 = True


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
