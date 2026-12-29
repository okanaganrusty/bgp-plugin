#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP session state machine tests: clear, reset, hold timer, stuck states.

These tests exercise the BGP plugin's session FSM over a real TCP connection,
with the same harness as test_bgp_evpn.py: a GoBGP speaker in a Linux network
namespace behind a TAP interface. A second address in the namespace runs a
small scripted "fake peer", for behaviour GoBGP will not produce (a peer that
accepts TCP and then never speaks, or one that breaks the OPEN exchange).

Topology::

      netns "bgp_fsm_ns"                          VPP
    +----------------------------+          +----------------------+
    | gobgpd    10.20.20.2 AS 65001|== TAP ==| tap0 10.20.20.1      |
    | fake peer 10.20.20.3 :179    |          | local-as 65000       |
    +----------------------------+          +----------------------+

The session state machine (docs: "Session Timers"):

  * Every state that waits on the peer has a timer: Connect (connect-retry),
    passive Active and OpenSent (240s initial hold), OpenConfirm and
    Established (negotiated hold time).
  * A fault sends the session to Idle and reconnects after an idle-hold
    backoff of 30s, doubling up to 3600s; it resets once a session has stayed
    Established that long.
  * "clear bgp session" sends Cease/Administrative Reset, resets the backoff
    and reconnects after 5s.

What is covered:

  * clear bgp session / clear bgp sessions all bring the session back.
  * A reconnect sends the configured hold time, not the one negotiated on the
    previous connection.
  * Reset from the peer side (gobgp neighbor reset).
  * Hold timer expiry (gobgpd frozen with SIGSTOP), and recovery.
  * bgp peer disable / enable, bgp peer delete / re-add.
  * A peer stuck in OpenSent has a running hold timer, and clear recovers it.
  * An unexpected message (KEEPALIVE in OpenSent) gets an FSM Error
    NOTIFICATION (5/1, RFC 6608) and arms the idle-hold backoff.

Requirements: ``gobgpd``/``gobgp`` on PATH, root (network namespaces), and
python3 in the namespace for the fake peer. Skipped otherwise.
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bgp_test_lib import ns_create, ns_delete  # noqa: E402

NS_NAME = "bgp_fsm_ns"
VPP_BGP_IP = "10.20.20.1"
GOBGP_IP = "10.20.20.2"
FAKE_IP = "10.20.20.3"
PREFIX_LEN = 24
VPP_ROUTER_ID = "9.9.9.2"

VPP_AS = 65000
GOBGP_AS = 65001
FAKE_AS = 65002

# VPP is configured with the default 180s hold time; GoBGP asks for 9s, so the
# negotiated hold time is 9s (keepalive 3s). That keeps hold-expiry tests fast
# and lets a test check that a reconnect goes back to advertising 180s.
VPP_HOLD = 180
# Short ConnectRetry for the GoBGP peer: a connect that GoBGP refuses (not
# listening yet, or in its own idle hold after a Cease) is retried in seconds
# instead of the 120s default, so tests do not race GoBGP's timers.
VPP_CONNECT_RETRY = 3
# After a clear, VPP reconnects in 5 s, but GoBGP sometimes still drops that
# first connection in OpenSent (its old session is still closing). VPP then
# rightly backs off one idle hold (30 s). Wait long enough for that retry.
CLEAR_RECONNECT_WAIT = 60
GOBGP_HOLD = 9

GOBGP_CONF = """
[global.config]
  as = {gobgp_as}
  router-id = "{gobgp_ip}"
  port = 179
  local-address-list = ["{gobgp_ip}"]

[[neighbors]]
  [neighbors.config]
    neighbor-address = "{vpp_ip}"
    peer-as = {vpp_as}
  [neighbors.transport.config]
    passive-mode = true
  [neighbors.timers.config]
    hold-time = {hold}
    keepalive-interval = {keepalive}
    idle-hold-time-after-reset = 1
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
"""

# Scripted peer for states GoBGP will not produce. Listens on <host>:179 and,
# per accepted connection, either holds it open and stays silent ("silent"),
# or reads our OPEN, answers with a KEEPALIVE instead of an OPEN, and records
# the NOTIFICATION it gets back ("keepalive-first"). One line per event is
# appended to <out>.
FAKE_PEER = r"""
import socket, struct, sys

host, mode, out = sys.argv[1], sys.argv[2], sys.argv[3]

def log(line):
    with open(out, "a") as f:
        f.write(line + "\n")

def recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            return None
        buf += d
    return buf

def read_msg(c):
    hdr = recv_exact(c, 19)
    if hdr is None:
        return None
    length = struct.unpack("!H", hdr[16:18])[0]
    body = recv_exact(c, length - 19) if length > 19 else b""
    if body is None:
        return None
    return hdr[18], body

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, 179))
srv.listen(8)
log("listening")
held = []
while True:
    c, _ = srv.accept()
    log("accept")
    if mode == "silent":
        held.append(c)
        continue
    c.settimeout(15)
    try:
        m = read_msg(c)
        log("rx %s" % (m[0] if m else "eof"))
        c.sendall(b"\xff" * 16 + struct.pack("!HB", 19, 4))
        while True:
            m = read_msg(c)
            if m is None:
                log("eof")
                break
            if m[0] == 3:
                log("notification %d %d" % (m[1][0], m[1][1]))
                break
    except socket.timeout:
        log("timeout")
    c.close()
"""


def _have_gobgp():
    return bool(shutil.which("gobgp") and shutil.which("gobgpd"))


@unittest.skipUnless(_have_gobgp(), "gobgp/gobgpd not found on PATH")
class TestBGPSessionFSM(VppTestCase):
    """BGP session FSM: clear, reset, hold timer and stuck-state recovery."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._ns_created = False
        cls._gobgpd = None
        cls._fake = None
        cls._tmpdir = None
        try:
            cls._setup_topology()
            cls._setup_vpp_bgp()
            cls._start_gobgp()
            cls._wait_state(GOBGP_IP, "Established", 60)
        except Exception:
            cls._teardown_topology()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._teardown_topology()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        # Each test starts from an Established GoBGP session with a fresh
        # reconnect backoff, so test order does not change the timing.
        # "bgp peer enable" resets the backoff and leaves a busy session alone.
        self.vapi.cli(f"bgp peer enable {GOBGP_IP}")
        self._wait_state(GOBGP_IP, "Established", 150)

    # ------------------------------------------------------------------ setup
    @classmethod
    def _setup_topology(cls):
        ns_create(cls, NS_NAME)
        cls._ns_created = True
        cls._ns("ip", "link", "set", "lo", "up")
        cls.vapi.cli(
            f"create tap id 0 host-ns {NS_NAME} host-if-name vpptap "
            f"host-ip4-addr {GOBGP_IP}/{PREFIX_LEN}"
        )
        cls.tap_sw_if_index = cls._sw_if_index_by_name("tap0")
        cls.vapi.cli(f"set interface ip address tap0 {VPP_BGP_IP}/{PREFIX_LEN}")
        cls.vapi.cli("set interface state tap0 up")
        # Second address in the namespace for the fake peer.
        cls._ns("ip", "addr", "add", f"{FAKE_IP}/{PREFIX_LEN}", "dev", "vpptap")

    @classmethod
    def _setup_vpp_bgp(cls):
        cls.vapi.cli("set logging class bgp level debug")
        cls.vapi.cli(f"bgp local-as {VPP_AS}")
        cls.vapi.cli(f"bgp router-id {VPP_ROUTER_ID}")
        cls.vapi.cli(
            f"bgp peer add remote {GOBGP_IP} remote-as {GOBGP_AS} mode active "
            f"hold-time {VPP_HOLD} connect-retry {VPP_CONNECT_RETRY}"
        )
        # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
        cls.vapi.cli("bgp ebgp-requires-policy off")
        cls.vapi.cli("bgp enable")
        cls.vapi.cli(f"bgp peer connect {GOBGP_IP}")

    @classmethod
    def _start_gobgp(cls):
        cls._tmpdir = getattr(cls, "tempdir", None) or tempfile.mkdtemp(
            prefix="gobgp_fsm_"
        )
        conf = os.path.join(cls._tmpdir, "gobgpd.toml")
        with open(conf, "w") as f:
            f.write(
                GOBGP_CONF.format(
                    gobgp_as=GOBGP_AS,
                    gobgp_ip=GOBGP_IP,
                    vpp_ip=VPP_BGP_IP,
                    vpp_as=VPP_AS,
                    hold=GOBGP_HOLD,
                    keepalive=GOBGP_HOLD // 3,
                )
            )
        cls._gobgpd_log = open(os.path.join(cls._tmpdir, "gobgpd.log"), "w")
        cls._gobgpd = subprocess.Popen(
            ["ip", "netns", "exec", NS_NAME, "gobgpd", "-t", "toml", "-f", conf],
            stdout=cls._gobgpd_log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            if (
                subprocess.run(
                    cls._gobgp_argv("global"),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).returncode
                == 0
            ):
                return
            if cls._gobgpd.poll() is not None:
                raise RuntimeError("gobgpd exited during startup")
            time.sleep(0.5)
        raise RuntimeError("gobgpd API did not come up")

    # -------------------------------------------------------------- teardown
    @classmethod
    def _teardown_topology(cls):
        cls._stop_fake_peer()
        if cls._gobgpd is not None:
            # Never leave gobgpd frozen if a hold-timer test failed midway.
            try:
                cls._gobgpd.send_signal(signal.SIGCONT)
            except Exception:
                pass
            cls._gobgpd.terminate()
            try:
                cls._gobgpd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls._gobgpd.kill()
            cls._gobgpd = None
        if getattr(cls, "_gobgpd_log", None):
            cls._gobgpd_log.close()
        try:
            cls.vapi.cli("bgp disable")
            cls.vapi.cli("delete tap sw_if_index %d" % cls.tap_sw_if_index)
        except Exception:
            pass
        if cls._ns_created:
            try:
                ns_delete(cls, NS_NAME)
            except Exception:
                pass
            cls._ns_created = False
        if cls._tmpdir and cls._tmpdir != getattr(cls, "tempdir", None):
            shutil.rmtree(cls._tmpdir, ignore_errors=True)
        cls._tmpdir = None

    # ------------------------------------------------------------- utilities
    @classmethod
    def _ns(cls, *argv):
        subprocess.run(["ip", "netns", "exec", NS_NAME] + list(argv), check=True)

    @classmethod
    def _sw_if_index_by_name(cls, name):
        for intf in cls.vapi.sw_interface_dump():
            if intf.interface_name == name:
                return intf.sw_if_index
        raise RuntimeError(f"interface {name} not found")

    @classmethod
    def _gobgp_argv(cls, *args):
        return ["ip", "netns", "exec", NS_NAME, "gobgp"] + list(args)

    def _gobgp(self, *args):
        proc = subprocess.run(self._gobgp_argv(*args), capture_output=True, text=True)
        self.assertEqual(
            proc.returncode, 0, f"gobgp {' '.join(args)} failed: {proc.stderr}"
        )
        return proc.stdout

    @classmethod
    def _peer_detail(cls, addr):
        return cls.vapi.cli(f"show bgp peer {addr}")

    @classmethod
    def _state(cls, addr):
        m = re.search(r"BGP state = (\w+)", cls._peer_detail(addr))
        return m.group(1) if m else None

    @classmethod
    def _wait_state(cls, addr, states, timeout):
        """Wait until the peer is in one of states; return the state."""
        if isinstance(states, str):
            states = (states,)
        deadline = time.time() + timeout
        state = None
        while time.time() < deadline:
            state = cls._state(addr)
            if state in states:
                return state
            time.sleep(0.5)
        raise AssertionError(
            f"peer {addr} not in {states} after {timeout}s (state {state}):\n"
            + cls._peer_detail(addr)
            + "\n--- bgp log (last 60)\n"
            + "\n".join(
                [l for l in cls.vapi.cli("show logging").splitlines() if "bgp" in l][
                    -60:
                ]
            )
        )

    def _wait_left_established(self, addr, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._state(addr) != "Established":
                return
            time.sleep(0.2)
        self.fail(f"peer {addr} still Established after {timeout}s")

    def _last_notification(self, addr):
        m = re.search(
            r"Last notification: code (\d+) subcode (\d+)", self._peer_detail(addr)
        )
        return (int(m.group(1)), int(m.group(2))) if m else None

    def _seconds(self, label, addr):
        m = re.search(label + r" in: (?:(\d+)m)?(\d+)s\b", self._peer_detail(addr))
        return int(m.group(1) or 0) * 60 + int(m.group(2)) if m else None

    def _last_open_hold_time(self, addr):
        """Hold time in the last OPEN VPP sent to addr (from show logging)."""
        hold = None
        for line in self.vapi.cli("show logging").splitlines():
            m = re.search(
                r"Sending OPEN to peer " + re.escape(addr) + r" .*hold-time: (\d+)",
                line,
            )
            if m:
                hold = int(m.group(1))
        return hold

    @classmethod
    def _start_fake_peer(cls, mode):
        cls._stop_fake_peer()
        script = os.path.join(cls._tmpdir, "fake_peer.py")
        with open(script, "w") as f:
            f.write(FAKE_PEER)
        cls._fake_out = os.path.join(cls._tmpdir, f"fake_peer_{mode}.log")
        open(cls._fake_out, "w").close()
        cls._fake = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                NS_NAME,
                sys.executable,
                "-I",
                script,
                FAKE_IP,
                mode,
                cls._fake_out,
            ]
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if "listening" in cls._fake_events():
                return
            time.sleep(0.2)
        raise RuntimeError("fake peer did not start")

    @classmethod
    def _stop_fake_peer(cls):
        if getattr(cls, "_fake", None) is not None:
            cls._fake.kill()
            cls._fake.wait()
            cls._fake = None

    @classmethod
    def _fake_events(cls):
        with open(cls._fake_out) as f:
            return [line.strip() for line in f]

    def _add_fake_peer(self):
        self.vapi.cli(
            f"bgp peer add remote {FAKE_IP} remote-as {FAKE_AS} " "mode active"
        )
        self.vapi.cli(f"bgp peer connect {FAKE_IP}")

    def _del_fake_peer(self):
        self.vapi.cli(f"bgp peer delete {FAKE_IP}")
        self._stop_fake_peer()

    # ------------------------------------------------------------------ tests
    def test_01_established_has_hold_timer(self):
        """Established session runs the negotiated hold timer."""
        hold = self._seconds("Hold timer expires", GOBGP_IP)
        self.assertIsNotNone(hold, self._peer_detail(GOBGP_IP))
        self.assertLessEqual(hold, GOBGP_HOLD)

    def test_02_clear_session_reconnects(self):
        """clear bgp session: Cease/Admin Reset, Idle, back to Established."""
        self.vapi.cli(f"clear bgp session {GOBGP_IP}")
        self._wait_left_established(GOBGP_IP, 2)
        self.assertEqual(self._last_notification(GOBGP_IP), (6, 4))
        # Reconnect after the 5s clear delay, not the 30s idle hold.
        retry = self._seconds("Reconnect", GOBGP_IP)
        self.assertIsNotNone(retry, self._peer_detail(GOBGP_IP))
        self.assertLessEqual(retry, 5)
        self._wait_state(GOBGP_IP, "Established", CLEAR_RECONNECT_WAIT)

    def test_03_reconnect_sends_configured_hold_time(self):
        """A reconnect advertises the configured hold time, not the
        negotiated one from the previous connection."""
        self.vapi.cli(f"clear bgp session {GOBGP_IP}")
        self._wait_state(GOBGP_IP, "Established", CLEAR_RECONNECT_WAIT)
        self.assertEqual(self._last_open_hold_time(GOBGP_IP), VPP_HOLD)

    def test_04_clear_all_sessions(self):
        """clear bgp sessions all brings every session back."""
        self.vapi.cli("clear bgp sessions all")
        self._wait_left_established(GOBGP_IP, 2)
        self._wait_state(GOBGP_IP, "Established", CLEAR_RECONNECT_WAIT)

    def test_05_reset_by_peer(self):
        """Peer-initiated reset: Idle, then reconnect with idle-hold backoff."""
        self._gobgp("neighbor", VPP_BGP_IP, "reset")
        self._wait_left_established(GOBGP_IP, 10)
        self.assertEqual(self._last_notification(GOBGP_IP)[0], 6)
        # First fault after a fresh backoff waits the initial 30s idle hold.
        self._wait_state(GOBGP_IP, "Established", 90)

    def test_06_hold_timer_expiry(self):
        """Peer goes silent: hold timer fires, NOTIFICATION 4/0, recovery."""
        self._gobgpd.send_signal(signal.SIGSTOP)
        try:
            self._wait_left_established(GOBGP_IP, GOBGP_HOLD + 5)
        finally:
            # Resume before the 30s reconnect, so the reconnect finds a live
            # gobgpd rather than a frozen one that accepts TCP but stays silent.
            self._gobgpd.send_signal(signal.SIGCONT)
        self.assertEqual(self._last_notification(GOBGP_IP), (4, 0))
        self.assertIn("Next idle-hold backoff: 60", self._peer_detail(GOBGP_IP))
        self._wait_state(GOBGP_IP, "Established", 120)

    def test_07_disable_enable(self):
        """bgp peer disable stops the session (no reconnect); enable restores."""
        self.vapi.cli(f"bgp peer disable {GOBGP_IP}")
        self._wait_left_established(GOBGP_IP, 2)
        # Longer than the 5s clear delay: a disabled peer must not reconnect.
        time.sleep(7)
        self.assertNotEqual(self._state(GOBGP_IP), "Established")
        self.vapi.cli(f"bgp peer enable {GOBGP_IP}")
        self._wait_state(GOBGP_IP, "Established", 30)

    def test_08_delete_and_readd(self):
        """bgp peer delete tears the session down; re-adding restores it."""
        self.vapi.cli("clear logging")  # keep the failure log short
        self.vapi.cli(f"bgp peer delete {GOBGP_IP}")
        self.assertNotIn(GOBGP_IP, self.vapi.cli("show bgp peers"))
        deadline = time.time() + 15
        while time.time() < deadline:
            nb = subprocess.run(
                self._gobgp_argv("neighbor", VPP_BGP_IP), capture_output=True, text=True
            ).stdout
            if "ESTABLISHED" not in nb.upper():
                break
            time.sleep(0.5)
        else:
            self.fail("GoBGP still Established after VPP deleted the peer")
        self.logger.info(
            self.vapi.cli(
                f"bgp peer add remote {GOBGP_IP} remote-as {GOBGP_AS} "
                f"mode active hold-time {VPP_HOLD} connect-retry {VPP_CONNECT_RETRY}"
            )
        )
        self.logger.info(self.vapi.cli(f"bgp peer connect {GOBGP_IP}"))
        # GoBGP may still be in its own idle hold after the Cease and drop the
        # first connection in OpenSent; VPP then waits one 30s idle hold.
        self._wait_state(GOBGP_IP, "Established", 60)

    def test_10_stuck_opensent_has_hold_timer_and_clear_recovers(self):
        """A peer that accepts TCP but never sends OPEN cannot pin OpenSent:
        the hold timer runs, and clear starts a fresh attempt."""
        self._start_fake_peer("silent")
        self._add_fake_peer()
        try:
            self._wait_state(FAKE_IP, "OpenSent", 15)
            hold = self._seconds("Hold timer expires", FAKE_IP)
            self.assertIsNotNone(hold, self._peer_detail(FAKE_IP))
            self.assertLessEqual(hold, 240)

            accepts = self._fake_events().count("accept")
            self.vapi.cli(f"clear bgp session {FAKE_IP}")
            self.assertEqual(self._state(FAKE_IP), "Idle")
            self._wait_state(FAKE_IP, "OpenSent", 20)
            self.assertGreater(self._fake_events().count("accept"), accepts)
            # The GoBGP session is unaffected.
            self.assertEqual(self._state(GOBGP_IP), "Established")
        finally:
            self._del_fake_peer()

    def test_11_unexpected_message_gets_fsm_error(self):
        """KEEPALIVE in OpenSent: NOTIFICATION FSM Error 5/1 (RFC 6608),
        session to Idle with idle-hold backoff."""
        self._start_fake_peer("keepalive-first")
        self._add_fake_peer()
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                if any(e.startswith("notification") for e in self._fake_events()):
                    break
                time.sleep(0.2)
            self.assertIn("notification 5 1", self._fake_events())
            self.assertEqual(self._last_notification(FAKE_IP), (5, 1))
            self.assertEqual(self._state(FAKE_IP), "Idle")
            retry = self._seconds("Reconnect", FAKE_IP)
            self.assertIsNotNone(retry, self._peer_detail(FAKE_IP))
            self.assertGreater(retry, 5)
            self.assertLessEqual(retry, 30)
        finally:
            self._del_fake_peer()


@unittest.skipUnless(_have_gobgp(), "gobgp/gobgpd not found on PATH")
class TestBGPSessionFSMWorkers(TestBGPSessionFSM):
    """Same FSM tests with 2 VPP workers.

    The TCP connections then live on a worker while all BGP state stays on the
    main thread, so this covers the cross-thread event hand-off in
    bgp_session.c (accept, connect, rx, close, and closes we start).
    """

    vpp_worker_count = 2


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
