#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""EVPN scale smoke test: many VXLAN tunnels, MACs and EVPN path changes.

A scripted BGP speaker (bgp_evpn_speaker.py) in a network namespace peers
with VPP over a TAP interface and pushes EVPN routes in bulk: one Type 3
(IMET) route per (VNI, VTEP) and Type 2 (MAC) routes spread over the VTEPs.
The phases below run in order on the same session, each checking the
programmed state (tunnels, MACs, flood set) through
"show bgp l2vpn evpn dataplane summary", spot checking real L2 FIB entries,
and recording how long VPP took to converge.

Phases:
  01 install       IMET for every (VNI, VTEP), then all MACs
  02 mobility      every MAC re-advertised by the next VTEP (new PE, new RD)
                   with MAC Mobility seq 1, then the old routes withdrawn
                   (late withdraw): MACs must move once and stay
  03 churn         rounds of implicit replace (same RD, new next hop) on a
                   slice of the MACs, alternating VTEPs
  04 flood churn   all IMETs withdrawn (tunnels stay: MACs use them), then
                   re-added
  05 session flap  clear bgp session: everything is removed, then restored
                   from the speaker's replay
  06 teardown      everything withdrawn: no tunnels, MACs or routes left
  07 limits        max-routes-per-bd refuses the excess (counted, in the
                   stats segment and show bgp peer); raising the limit brings
                   the dropped routes back via an automatic ROUTE-REFRESH; a
                   peer exceeding its max-routes is closed with Cease 6/1
  08 import        route-target import policy at scale: foreign-AS routes are
                   stored but filtered; auto-RT any-as imports <any AS>:<VNI>
                   and the RFC 8365 form, not RTs naming another VNI; exact
                   AS removes them again; a route-map wildcard *:<VNI>,
                   import-policy any / route-target, route-map deleted and
                   cleared with "route-map none"; the filtered count shows
                   in show bgp peer and the stats segment

Scale (environment variables):
  BGP_SCALE_VNIS    VNIs / bridge domains          (default 4)
  BGP_SCALE_VTEPS   remote VTEPs per VNI           (default 128)
  BGP_SCALE_MACS    MACs per VNI                   (default 2048)
  BGP_SCALE_ROUNDS  churn rounds in phase 03       (default 3)
Tunnels = VNIS x VTEPS (default 512), MACs = VNIS x MACS (default 8192).
For a large run, e.g.: BGP_SCALE_VNIS=8 BGP_SCALE_VTEPS=512 BGP_SCALE_MACS=8192

Results (phase timings and counts) are written to bgp_scale_results.json
in the test's temp directory and to the test log.

Requirements: root (network namespaces) and python3. No GoBGP needed.
"""

import json
import os
import re
import select
import subprocess
import sys
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_papi import MACAddress

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bgp_test_lib import ns_create, ns_delete  # noqa: E402

NS_NAME = "bgp_scale_ns"
VPP_BGP_IP = "10.30.30.1"
SPK_IP = "10.30.30.2"
PREFIX_LEN = 24
VPP_VTEP = "9.9.9.3"
VPP_AS, SPK_AS = 65000, 65001

N_VNIS = int(os.environ.get("BGP_SCALE_VNIS", 4))
N_VTEPS = int(os.environ.get("BGP_SCALE_VTEPS", 128))
N_MACS = int(os.environ.get("BGP_SCALE_MACS", 2048))
N_ROUNDS = int(os.environ.get("BGP_SCALE_ROUNDS", 3))

VNI_BASE, BD_BASE = 10000, 1000
VNIS = [VNI_BASE + i for i in range(N_VNIS)]
# Remote VTEPs 10.200.x.y; they never need to be reachable for programming.
VTEPS = [f"10.200.{j // 250}.{j % 250 + 1}" for j in range(N_VTEPS)]

SPEAKER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "bgp_evpn_speaker.py"
)


def converge_timeout(n):
    """Generous: creating a VXLAN tunnel interface is the slow part."""
    return 60 + n / 20.0


def mac_str(vni, i):
    b = bytes([0x02, vni & 0xFF]) + i.to_bytes(4, "big")
    return ":".join(f"{x:02x}" for x in b)


class TestBGPEvpnScale(VppTestCase):
    """EVPN scale: many VXLAN tunnels and EVPN path changes."""

    # Thousands of tunnel interfaces and L2 FIB entries.
    extra_vpp_heap_config = "2G"
    extra_vpp_statseg_config = "size 512m"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._ns_created = False
        cls._spk = None
        cls.results = {
            "scale": {
                "vnis": N_VNIS,
                "vteps_per_vni": N_VTEPS,
                "macs_per_vni": N_MACS,
                "tunnels": N_VNIS * N_VTEPS,
                "macs": N_VNIS * N_MACS,
            },
            "phases": {},
        }
        try:
            cls._setup_topology()
            cls._setup_vpp()
            cls._start_speaker()
            cls._cmd({"cmd": "wait_established", "timeout": 60}, 70)
        except Exception:
            cls._teardown()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            path = os.path.join(cls.tempdir, "bgp_scale_results.json")
            with open(path, "w") as f:
                json.dump(cls.results, f, indent=2)
            cls.logger.info("EVPN scale results: %s", json.dumps(cls.results))
        except Exception:
            pass
        cls._teardown()
        super().tearDownClass()

    # ------------------------------------------------------------------ setup
    @classmethod
    def _setup_topology(cls):
        ns_create(cls, NS_NAME)
        cls._ns_created = True
        subprocess.run(
            ["ip", "netns", "exec", NS_NAME, "ip", "link", "set", "lo", "up"],
            check=True,
        )
        cls.vapi.cli(
            f"create tap id 0 host-ns {NS_NAME} host-if-name vpptap "
            f"host-ip4-addr {SPK_IP}/{PREFIX_LEN}"
        )
        cls.vapi.cli(f"set interface ip address tap0 {VPP_BGP_IP}/{PREFIX_LEN}")
        cls.vapi.cli("set interface state tap0 up")

    @classmethod
    def _setup_vpp(cls):
        cls.vapi.cli("create loopback interface")
        cls.vapi.cli(f"set interface ip address loop0 {VPP_VTEP}/32")
        cls.vapi.cli("set interface state loop0 up")
        for i, vni in enumerate(VNIS):
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=BD_BASE + i, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
            cls.vapi.cli(
                f"bgp l2vpn evpn vni {vni} bd {BD_BASE + i} " "originator loop0"
            )
        cls.vapi.cli("set logging class bgp level warn")  # keep logs small
        cls.vapi.cli(f"bgp local-as {VPP_AS}")
        cls.vapi.cli(f"bgp router-id {VPP_VTEP}")
        # connect-retry 3: VPP connects before the speaker listens; retry a
        # refused first connect in seconds, not after the 120s default.
        cls.vapi.cli(
            f"bgp peer add remote {SPK_IP} remote-as {SPK_AS} "
            "mode active hold-time 90 connect-retry 3"
        )
        # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
        cls.vapi.cli("bgp ebgp-requires-policy off")
        cls.vapi.cli("bgp enable")
        cls.vapi.cli(f"bgp peer connect {SPK_IP}")

    @classmethod
    def _start_speaker(cls):
        cls._spk_err = open(os.path.join(cls.tempdir, "speaker.log"), "w")
        cls._spk = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                NS_NAME,
                sys.executable,
                "-I",
                SPEAKER,
                "--listen",
                SPK_IP,
                "--local-as",
                str(SPK_AS),
                "--router-id",
                SPK_IP,
                "--rt-as",
                str(VPP_AS),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=cls._spk_err,
            text=True,
            bufsize=1,
        )
        cls._read(20)  # {"ready": true}

    @classmethod
    def _teardown(cls):
        if cls._spk is not None:
            try:
                cls._spk.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                cls._spk.stdin.flush()
                cls._spk.wait(timeout=5)
            except Exception:
                cls._spk.kill()
            cls._spk = None
        try:
            cls.vapi.cli("bgp disable")
        except Exception:
            pass
        if cls._ns_created:
            try:
                ns_delete(cls, NS_NAME)
            except Exception:
                pass
            cls._ns_created = False

    # ------------------------------------------------------------- speaker IO
    @classmethod
    def _read(cls, timeout):
        r, _, _ = select.select([cls._spk.stdout], [], [], timeout)
        if not r:
            raise RuntimeError("speaker did not answer")
        line = cls._spk.stdout.readline()
        if not line:
            raise RuntimeError("speaker exited")
        return json.loads(line)

    @classmethod
    def _cmd(cls, c, timeout=120):
        cls._spk.stdin.write(json.dumps(c) + "\n")
        cls._spk.stdin.flush()
        r = cls._read(timeout)
        if not r.get("ok"):
            raise RuntimeError(f"speaker {c['cmd']}: {r}")
        return r

    def _macs(self, op, vni, **kw):
        c = {
            "cmd": "macs",
            "op": op,
            "vni": vni,
            "start": 0,
            "count": N_MACS,
            "vteps": VTEPS,
        }
        c.update(kw)
        return self._cmd(c)

    def _imets(self, op):
        for vni in VNIS:
            self._cmd({"cmd": "imet", "op": op, "vni": vni, "vteps": VTEPS})

    # ------------------------------------------------------------ observation
    def _summary(self):
        out = self.vapi.cli("show bgp l2vpn evpn dataplane summary")
        return {k: int(v) for k, v in re.findall(r"([a-z-]+) (\d+)", out)}

    def _converge(self, phase, want, n_work):
        """Wait until the summary matches want (dict of exact counts) with no
        pending work; record the time. Returns the final summary."""
        t0 = time.time()
        deadline = t0 + converge_timeout(n_work)
        s = {}
        while time.time() < deadline:
            s = self._summary()
            if s.get("pending") == 0 and all(s.get(k) == v for k, v in want.items()):
                # pending can be 0 between batches: confirm it holds
                time.sleep(0.5)
                s2 = self._summary()
                if s2 == s:
                    break
            time.sleep(0.25)
        else:
            self.fail(
                f"{phase}: not converged after {time.time() - t0:.1f}s: "
                f"want {want}, have {s}"
            )
        took = round(time.time() - t0, 2)
        self.results["phases"].setdefault(phase, []).append(
            {"seconds": took, "summary": s}
        )
        self.logger.info("EVPN scale %s converged in %.2fs: %s", phase, took, s)
        return s

    def _check_sample(self, shift, n=16, limit=None):
        """Spot check real L2 FIB entries: MAC i (i < limit) of each VNI
        points at the tunnel to vteps[(i + shift) % N]."""
        tun = {
            t.sw_if_index: (t.vni, str(t.dst_address))
            for t in self.vapi.vxlan_tunnel_dump(sw_if_index=0xFFFFFFFF)
        }
        for k, vni in enumerate(VNIS):
            # e.mac is already a MACAddress in current vpp_papi (older
            # versions returned bytes); str() works for both after this.
            fib = {
                str(
                    e.mac if isinstance(e.mac, MACAddress) else MACAddress(e.mac)
                ): e.sw_if_index
                for e in self.vapi.l2_fib_table_dump(bd_id=BD_BASE + k)
            }
            limit_i = limit or N_MACS
            for i in range(0, limit_i, max(1, limit_i // n)):
                mac = mac_str(vni, i)
                self.assertIn(mac, fib, f"MAC {mac} (VNI {vni}) not in L2 FIB")
                want = VTEPS[(i + shift) % N_VTEPS]
                self.assertEqual(
                    tun.get(fib[mac]), (vni, want), f"MAC {mac} on the wrong tunnel"
                )

    # ------------------------------------------------------------------ tests
    def test_01_install(self):
        """Bulk install: VNIS x VTEPS tunnels, VNIS x MACS MACs."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        self._imets("add")
        self._converge(
            "01-install-imet", {"tunnels": tunnels, "flood": tunnels}, tunnels
        )
        for vni in VNIS:
            self._macs("add", vni)
        self._converge("01-install-macs", {"tunnels": tunnels, "macs": macs}, macs)
        self._check_sample(shift=0)

    def test_02_mobility_wave(self):
        """Every MAC moves to the next VTEP (new RD, seq 1); the old routes are
        then withdrawn late. MACs move once and stay."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        for vni in VNIS:
            self._macs("add", vni, shift=1, seq=1)
        self._converge(
            "02-move",
            {"tunnels": tunnels, "macs": macs, "rib": tunnels + 2 * macs},
            macs,
        )
        self._check_sample(shift=1)

        for vni in VNIS:
            self._macs("del", vni, shift=0)  # late withdraw of old locations
        self._converge(
            "02-late-withdraw",
            {"tunnels": tunnels, "macs": macs, "rib": tunnels + macs},
            macs,
        )
        self._check_sample(shift=1)

    def test_03_churn(self):
        """Implicit replace churn: a quarter of each VNI's MACs get a second
        route with one fixed RD and MAC Mobility seq 2 (so it wins), whose
        next hop alternates between two VTEPs every round. Each round is an
        implicit replace of the same routes and a real move of those MACs.
        Withdrawing them returns the MACs to their phase 02 location."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        q = max(1, N_MACS // 4)
        for r in range(N_ROUNDS):
            shift = 2 if r % 2 == 0 else 3
            for vni in VNIS:
                self._macs("add", vni, count=q, shift=shift, seq=2, rd_from="fixed")
            self._converge(
                "03-churn",
                {"tunnels": tunnels, "macs": macs, "rib": tunnels + macs + N_VNIS * q},
                N_VNIS * q,
            )
            self._check_sample(shift=shift, limit=q)
        for vni in VNIS:
            self._macs("del", vni, count=q, rd_from="fixed")
        self._converge(
            "03-churn-cleanup",
            {"tunnels": tunnels, "macs": macs, "rib": tunnels + macs},
            N_VNIS * q,
        )
        self._check_sample(shift=1)

    def test_04_flood_churn(self):
        """All IMETs withdrawn: tunnels stay (MACs use them) but leave the
        flood set; re-added: back in the flood set."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        self._imets("del")
        self._converge(
            "04-imet-withdraw", {"tunnels": tunnels, "flood": 0, "macs": macs}, tunnels
        )
        self._imets("add")
        self._converge(
            "04-imet-readd",
            {"tunnels": tunnels, "flood": tunnels, "macs": macs},
            tunnels,
        )

    def test_05_session_flap(self):
        """Session flap at scale: everything from the peer is removed, then
        restored when the session comes back and the peer replays.

        Uses disable/enable rather than clear, so the session cannot come
        back (clear reconnects after 5s) before teardown is observed; the
        state machine's clear path is covered by test_bgp_fsm.py."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        self.vapi.cli(f"bgp peer disable {SPK_IP}")
        self._converge(
            "05-flap-down", {"tunnels": 0, "macs": 0, "rib": 0}, tunnels + macs
        )
        self.vapi.cli(f"bgp peer enable {SPK_IP}")
        self._cmd({"cmd": "wait_established", "timeout": 60}, 70)
        self._converge(
            "05-flap-restore",
            {"tunnels": tunnels, "macs": macs, "flood": tunnels},
            tunnels + macs,
        )
        self._check_sample(shift=1)

    def test_06_teardown(self):
        """Everything withdrawn: nothing left behind."""
        tunnels, macs = N_VNIS * N_VTEPS, N_VNIS * N_MACS
        for vni in VNIS:
            self._macs("del", vni, shift=1)
        self._imets("del")
        self._converge(
            "06-teardown",
            {"tunnels": 0, "macs": 0, "flood": 0, "rib": 0},
            tunnels + macs,
        )
        left = list(self.vapi.vxlan_tunnel_dump(sw_if_index=0xFFFFFFFF))
        self.assertEqual(left, [], f"{len(left)} VXLAN tunnels left behind")
        for k in range(N_VNIS):
            self.assertEqual(
                list(self.vapi.l2_fib_table_dump(bd_id=BD_BASE + k)),
                [],
                f"L2 FIB entries left in BD {BD_BASE + k}",
            )
        self.results["bgp_memory"] = self.vapi.cli("show bgp memory")

    def _stat(self, name):
        """A gauge from the stats segment (what a metrics exporter reads).

        vpp_papi's VPPStats caches gauge (scalar) values: it copies them when
        it refreshes its directory, which it does only when the directory
        epoch changes (an entry added or removed), and returns that copy
        until then. Refresh first, or a gauge the plugin updates while no
        entry is being added reads stale. VPP's C stats client and
        vpp_prometheus_export read the value on every scrape."""
        st = self.statistics
        if not st.connected:
            st.connect()
        st.refresh()
        v = st[name]
        return int(v if not isinstance(v, (list, tuple)) else sum(v))

    def test_07_limits(self):
        """Memory guard rails: per-BD limit, drop accounting, recovery, and
        the per-peer limit."""
        vni, limit, n = VNIS[0], 1000, 1500
        self.addCleanup(self.vapi.cli, "bgp l2vpn evpn limits max-routes-per-bd 32768")
        self.vapi.cli(f"bgp l2vpn evpn limits max-routes-per-bd {limit}")

        dropped0 = self._stat("/bgp/evpn/routes-dropped/bd-limit")
        # The control plane's alert path: drop events over the binary API.
        self.vapi.want_bgp_evpn_drop_events(enable=1, pid=os.getpid())
        self.addCleanup(self.vapi.want_bgp_evpn_drop_events, enable=0, pid=os.getpid())
        self._macs("add", vni, count=n)
        self._converge("07-bd-limit", {"macs": limit, "rib": limit}, n)
        ev = self.vapi.wait_for_event(15, "bgp_evpn_drop_event")
        self.assertEqual(ev.reason, 0, "drop event reason is not bd-limit")
        self.assertEqual(str(ev.peer), SPK_IP)
        self.assertEqual(ev.vni, vni)
        # The same through the API dumps the control plane would poll.
        peer = [p for p in self.vapi.bgp_peer_dump(remote_addr=SPK_IP)][0]
        self.assertEqual(peer.evpn_accepted, limit)
        self.assertEqual(peer.evpn_dropped[0], dropped0 + n - limit)
        self.assertEqual(self.vapi.bgp_evpn_dataplane_summary().macs, limit)

        # Counted: CLI, peer view and stats segment (gauges refresh each
        # second, the per-peer ones every 5 s).
        out = self.vapi.cli("show bgp l2vpn evpn limits")
        self.assertRegex(out, r"dropped bd-limit\s+%d" % (dropped0 + n - limit))
        self._wait_for(
            lambda: self._stat("/bgp/evpn/routes-dropped/bd-limit")
            == dropped0 + n - limit,
            10,
            "drops not in the stats segment",
        )
        try:
            self._wait_for(
                lambda: self._stat(f"/bgp/peer/{SPK_IP}/evpn/dropped") >= n - limit,
                15,
                "per-peer drops not in stats segment",
            )
        except AssertionError as e:
            names = self.statistics.ls(["/bgp/peer/"])
            vals = {}
            for nm in names:
                try:
                    vals[nm] = self._stat(nm)
                except Exception as x:
                    vals[nm] = repr(x)
            self.fail(f"{e}\nper-peer stats entries: {vals}")
        self.assertIn(f"accepted {limit}", self.vapi.cli(f"show bgp peer {SPK_IP}"))
        self.assertIn("dropped bd-limit", self.vapi.cli(f"show bgp peer {SPK_IP}"))

        # Room again: VPP asks the peer to re-send (within 30 s).
        self.vapi.cli("bgp l2vpn evpn limits max-routes-per-bd 32768")
        self._converge("07-recovered", {"macs": n, "rib": n}, n)
        self.assertGreater(self._cmd({"cmd": "stats"})["refreshes"], 0)

        # Per-peer limit: the next new route closes the session with
        # Cease / Maximum Number of Prefixes Reached.
        self.vapi.cli(f"bgp peer max-routes {SPK_IP} 100")
        self._macs("add", vni, start=n, count=10)
        self._wait_for(
            lambda: "Last notification: code 6 subcode 1"
            in self.vapi.cli(f"show bgp peer {SPK_IP}"),
            15,
            "max-routes did not close the session",
        )
        self._converge("07-peer-limit-down", {"macs": 0, "rib": 0}, n)

        # Restore: no peer limit, reconnect now, then remove everything.
        self.vapi.cli(f"bgp peer max-routes {SPK_IP} 0")
        self.vapi.cli(f"bgp peer enable {SPK_IP}")
        self._cmd({"cmd": "wait_established", "timeout": 60}, 70)
        self._converge("07-peer-limit-restored", {"macs": n + 10}, n)
        self._macs("del", vni, count=n + 10)
        self._converge("07-cleanup", {"macs": 0, "rib": 0, "tunnels": 0}, n)

    def test_08_import_policy(self):
        """Route-target import policy and auto-RT at scale."""
        vni, bd = VNIS[0], BD_BASE
        other = VNIS[1] if N_VNIS > 1 else VNI_BASE + 999
        n = min(N_MACS, 1000)
        foreign_as = 65123

        def reset():
            self.vapi.cli("bgp l2vpn evpn import-policy route-target")
            self.vapi.cli("bgp l2vpn evpn auto-rt enable import")

        self.addCleanup(reset)

        # Three batches for VNI <vni>, all from a foreign AS:
        #   A <foreign>:<vni>            names our VNI
        #   B <foreign>:<RFC 8365 vni>   names our VNI (type bits in top byte)
        #   C <foreign>:<other VNI>      names another VNI
        batches = {"A": (0, vni), "B": (n, 0x10000000 | vni), "C": (2 * n, other)}
        for start, rt_val in batches.values():
            self._macs(
                "add", vni, start=start, count=n, rt_as=foreign_as, rt_val=rt_val
            )
        self.addCleanup(
            lambda: [
                self._macs("del", vni, start=st, count=n) for st, _ in batches.values()
            ]
        )

        # Default (exact AS): stored, none imported, all filtered.
        self._converge("08-default-filtered", {"macs": 0, "rib": 3 * n}, 3 * n)
        peer = self.vapi.cli(f"show bgp peer {SPK_IP}")
        self.assertIn(f"accepted {3 * n} (now), imported 0, filtered {3 * n}", peer)
        self._wait_for(
            lambda: self._stat(f"/bgp/peer/{SPK_IP}/evpn/filtered") == 3 * n,
            15,
            "filtered count not in the stats segment",
        )

        # any-as: A and B (they name our VNI), not C.
        self.vapi.cli("bgp l2vpn evpn auto-rt enable import any-as")
        self._converge("08-any-as", {"macs": 2 * n, "rib": 3 * n}, 2 * n)
        self.assertIsNone(
            self._fib_mac(bd, mac_str(vni, 2 * n)), "RT naming another VNI was imported"
        )

        # Back to exact AS: all filtered again.
        self.vapi.cli("bgp l2vpn evpn auto-rt enable import")
        self._converge("08-exact-as", {"macs": 0}, 2 * n)

        # Route-map wildcard *:<vni>: imports A only (B's value differs).
        self.vapi.cli(f"bgp l2vpn evpn route-map SCALE route-target *:{vni} import")
        self.addCleanup(self.vapi.cli, "bgp l2vpn evpn route-map SCALE del")
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} route-map SCALE")
        self._converge("08-wildcard", {"macs": n}, n)
        self.assertIsNotNone(self._fib_mac(bd, mac_str(vni, 0)))

        # import-policy any: everything for the mapped VNI; then back.
        self.vapi.cli("bgp l2vpn evpn import-policy any")
        self._converge("08-policy-any", {"macs": 3 * n}, 3 * n)
        self.vapi.cli("bgp l2vpn evpn import-policy route-target")
        self._converge("08-policy-rt", {"macs": n}, 2 * n)

        # Route-map deleted: only the auto RT remains, which none match. The
        # VNI still names it until "route-map none" clears the reference.
        self.vapi.cli("bgp l2vpn evpn route-map SCALE del")
        self._converge("08-route-map-removed", {"macs": 0, "rib": 3 * n}, n)
        self.assertIn(
            f"VNI {vni} (BD {bd}) uses route-map SCALE",
            self.vapi.cli("show bgp l2vpn evpn route-map"),
        )
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} route-map none")
        self.assertNotIn(
            f"VNI {vni} (BD {bd}) uses route-map",
            self.vapi.cli("show bgp l2vpn evpn route-map"),
        )
        self._converge("08-route-map-none", {"macs": 0, "rib": 3 * n}, n)

    def _fib_mac(self, bd_id, mac):
        for e in self.vapi.l2_fib_table_dump(bd_id=bd_id):
            if (
                str(e.mac if isinstance(e.mac, MACAddress) else MACAddress(e.mac))
                == mac
            ):
                return e
        return None

    def _wait_for(self, pred, timeout, msg):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if pred():
                    return
            except Exception:
                pass
            time.sleep(0.5)
        self.fail(msg)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
