#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP EVPN (L2VPN) interop tests against an external GoBGP speaker.

These tests exercise the BGP plugin's L2VPN-EVPN data path end to end against a
real BGP speaker (GoBGP) running on the host, peered with VPP over a TAP
interface whose host side lives in a dedicated Linux network namespace. The
BGP session uses VPP's session-layer TCP stack on port 179 -- i.e. a genuine
TCP connection, not a packet-generator fake.

Topology::

      netns "bgp_evpn_ns"                         VPP
    +---------------------+                +-------------------------+
    |  gobgpd  10.10.10.2 |== TAP (veth) ==| tap0 10.10.10.1         |
    |  AS 65001           |   port 179     | local-as 65000          |
    +---------------------+                | loop0 9.9.9.1 (VTEP src)|
                                           |                         |
                                           | VNI 5000 -> BD 100      |
                                           | VNI 6000 -> BD 200      |
                                           +-------------------------+

What is covered:

  * Session establishment over a real TCP connection.
  * VPP -> peer announce of EVPN Type 2 (MAC/IP) and Type 3 (IMET) routes,
    verified in GoBGP's RIB, and VPP -> peer withdrawal of both
    (MP_UNREACH_NLRI), verified by their removal from GoBGP's RIB.
  * peer -> VPP inject of Type 2 routes on *different* VXLAN VNIs and the
    assertion that each MAC is programmed into the *correct* bridge domain
    (the one mapped to that VNI) on an auto-provisioned VXLAN tunnel to the
    advertising VTEP -- and crucially that VNIs do not cross bridge domains.
  * peer -> VPP inject of Type 3 (IMET) routes adding the remote VTEP tunnel
    to the bridge-domain flood set.
  * Route update (MAC moves to a new VTEP) and withdraw (MAC/IMET removed),
    verifying the L2 FIB / bridge domain are reprogrammed accordingly.
  * MAC mobility: a MAC flapping between VTEPs re-points the L2 FIB entry and
    tears down the prior VTEP's auto-provisioned tunnel once unreferenced.

Requirements: the ``gobgpd`` and ``gobgp`` binaries must be on PATH and the
test must be able to create network namespaces (root). The whole module is
skipped otherwise.
"""

import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_papi import MACAddress

import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bgp_test_lib import ns_create, ns_delete  # noqa: E402

# VNI <-> bridge-domain layout under test.
VNI_A = 5000
BD_A = 100
VNI_B = 6000
BD_B = 200

# Addressing.
NS_NAME = "bgp_evpn_ns"
VPP_BGP_IP = "10.10.10.1"
GOBGP_IP = "10.10.10.2"
PREFIX_LEN = 24
VPP_VTEP = "9.9.9.1"  # loop0 address; tunnel source for received routes

VPP_AS = 65000
GOBGP_AS = 65001

GOBGP_CONF = """
[global.config]
  as = {gobgp_as}
  router-id = "{gobgp_ip}"
  port = 179

[[neighbors]]
  [neighbors.config]
    neighbor-address = "{vpp_ip}"
    peer-as = {vpp_as}
  [neighbors.transport.config]
    passive-mode = true
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "l2vpn-evpn"
    # Offer ADD-PATH send for EVPN. Only used once VPP is configured to
    # receive (test_16); until then VPP does not offer receive, so nothing
    # is negotiated.
    [neighbors.afi-safis.add-paths.config]
      send-max = 8
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
"""


def _have_gobgp():
    return bool(shutil.which("gobgp") and shutil.which("gobgpd"))


@unittest.skipUnless(_have_gobgp(), "gobgp/gobgpd not found on PATH")
class TestBGPEvpnGoBGP(VppTestCase):
    """BGP EVPN data-path tests against an external GoBGP peer."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._ns_created = False
        cls._gobgpd = None
        cls._tmpdir = None
        try:
            cls._setup_topology()
            cls._setup_vpp_bgp()
            cls._start_gobgp()
            cls._wait_session_established()
        except Exception:
            cls._teardown_topology()
            super().tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._teardown_topology()
        super().tearDownClass()

    # ------------------------------------------------------------------ setup
    @classmethod
    def _setup_topology(cls):
        """Create the netns and a TAP whose host side lives in it."""
        ns_create(cls, NS_NAME)
        cls._ns_created = True
        # Bring up loopback in the namespace: gobgpd's gRPC API and the gobgp
        # CLI talk over 127.0.0.1, which is down by default in a fresh netns.
        subprocess.run(
            ["ip", "netns", "exec", NS_NAME, "ip", "link", "set", "lo", "up"],
            check=True,
        )

        # TAP with the host side in the namespace, pre-addressed. The VPP-side
        # interface is named "tap0" (id 0).
        cls.logger.info(
            cls.vapi.cli(
                f"create tap id 0 host-ns {NS_NAME} host-if-name vpptap "
                f"host-ip4-addr {GOBGP_IP}/{PREFIX_LEN}"
            )
        )
        cls.tap_sw_if_index = cls._sw_if_index_by_name("tap0")

        cls.vapi.cli(f"set interface ip address tap0 {VPP_BGP_IP}/{PREFIX_LEN}")
        cls.vapi.cli("set interface state tap0 up")

    @classmethod
    def _setup_vpp_bgp(cls):
        # Loopback used as the local VTEP source address for tunnels VPP builds
        # for received EVPN routes, and as the Type 3 originator.
        cls.vapi.cli("create loopback interface")
        cls.vapi.cli(f"set interface ip address loop0 {VPP_VTEP}/32")
        cls.vapi.cli("set interface state loop0 up")

        # Two bridge domains, each mapped to a distinct VNI.
        for bd_id in (BD_A, BD_B):
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=bd_id, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )

        # Capture the BGP plugin's INFO/DEBUG trace in `show logging`.
        cls.vapi.cli("set logging class bgp level debug")
        cls.vapi.cli(f"bgp local-as {VPP_AS}")
        cls.vapi.cli(f"bgp router-id {VPP_VTEP}")
        cls.vapi.cli(f"bgp l2vpn evpn vni {VNI_A} bd {BD_A} originator loop0")
        cls.vapi.cli(f"bgp l2vpn evpn vni {VNI_B} bd {BD_B} originator loop0")
        # VPP actively connects to the (passive) GoBGP speaker.
        cls.vapi.cli(
            # connect-retry 3: VPP connects before gobgpd listens; retry a
            # refused first connect in seconds, not after the 120s default.
            f"bgp peer add remote {GOBGP_IP} remote-as {GOBGP_AS} mode active "
            "connect-retry 3"
        )
        # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
        cls.vapi.cli("bgp ebgp-requires-policy off")
        cls.vapi.cli("bgp enable")
        cls.vapi.cli(f"bgp peer connect {GOBGP_IP}")

    @classmethod
    def _start_gobgp(cls):
        # Keep config/log under the test's temp dir so they are preserved with
        # the failed-test artifacts (cls.tempdir is set by VppTestCase).
        cls._tmpdir = getattr(cls, "tempdir", None) or tempfile.mkdtemp(
            prefix="gobgp_evpn_"
        )
        conf = os.path.join(cls._tmpdir, "gobgpd.toml")
        with open(conf, "w") as f:
            f.write(
                GOBGP_CONF.format(
                    gobgp_as=GOBGP_AS,
                    gobgp_ip=GOBGP_IP,
                    vpp_ip=VPP_BGP_IP,
                    vpp_as=VPP_AS,
                )
            )

        log = open(os.path.join(cls._tmpdir, "gobgpd.log"), "w")
        cls._gobgpd_log = log
        # gobgpd runs in the namespace; its gRPC API listens on the namespace's
        # loopback, so the gobgp CLI is also run inside the namespace.
        cls._gobgpd = subprocess.Popen(
            ["ip", "netns", "exec", NS_NAME, "gobgpd", "-t", "toml", "-f", conf],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        # Wait for the gRPC API to come up.
        deadline = time.time() + 20
        while time.time() < deadline:
            if cls._gobgp_try("global") == 0:
                return
            if cls._gobgpd.poll() is not None:
                raise RuntimeError(
                    "gobgpd exited during startup; log:\n" + cls._gobgpd_tail()
                )
            time.sleep(0.5)
        raise RuntimeError("gobgpd API did not come up; log:\n" + cls._gobgpd_tail())

    @classmethod
    def _gobgpd_tail(cls, n=40):
        try:
            with open(os.path.join(cls._tmpdir, "gobgpd.log")) as f:
                return "".join(f.readlines()[-n:])
        except Exception as e:
            return f"(could not read gobgpd log: {e})"

    # -------------------------------------------------------------- teardown
    @classmethod
    def _teardown_topology(cls):
        if cls._gobgpd is not None:
            cls._gobgpd.terminate()
            try:
                cls._gobgpd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls._gobgpd.kill()
            cls._gobgpd = None
        if getattr(cls, "_gobgpd_log", None):
            cls._gobgpd_log.close()
        # Best-effort VPP cleanup; ignore errors so teardown always completes.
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
        # Only remove a tmpdir we created ourselves; never the framework's
        # cls.tempdir (it is collected as a test artifact / cleaned by VPP fw).
        if cls._tmpdir and cls._tmpdir != getattr(cls, "tempdir", None):
            shutil.rmtree(cls._tmpdir, ignore_errors=True)
        cls._tmpdir = None

    # ------------------------------------------------------------- utilities
    @classmethod
    def _sw_if_index_by_name(cls, name):
        for intf in cls.vapi.sw_interface_dump():
            if intf.interface_name == name:
                return intf.sw_if_index
        raise RuntimeError(f"interface {name} not found")

    @classmethod
    def _gobgp_argv(cls, *args):
        return ["ip", "netns", "exec", NS_NAME, "gobgp"] + list(args)

    @classmethod
    def _gobgp_try(cls, *args):
        """Run a gobgp command, returning its exit code (no raise)."""
        return subprocess.run(
            cls._gobgp_argv(*args),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode

    def _gobgp(self, *args):
        """Run a gobgp command, asserting success and returning stdout."""
        proc = subprocess.run(
            self._gobgp_argv(*args),
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"gobgp {' '.join(args)} failed: {proc.stderr}",
        )
        return proc.stdout

    @classmethod
    def _wait_session_established(cls):
        deadline = time.time() + 30
        while time.time() < deadline:
            out = cls.vapi.cli("show bgp peers")
            if GOBGP_IP in out and "Established" in out:
                # Confirm from GoBGP's side too.
                nb = subprocess.run(
                    cls._gobgp_argv("neighbor", VPP_BGP_IP),
                    capture_output=True,
                    text=True,
                )
                if "ESTABLISHED" in nb.stdout.upper():
                    return
            time.sleep(1)
        raise RuntimeError(
            "BGP session to GoBGP did not establish:\n" + cls.vapi.cli("show bgp peers")
        )

    # -- EVPN route injection from GoBGP -------------------------------------
    def _gobgp_add_macadv(
        self, mac, ip, vni, vtep, rt=None, rd=None, path_id=None, esi=("0",)
    ):
        rt = rt or f"{VPP_AS}:{vni}"
        rd = rd or f"{GOBGP_IP}:{vni}"
        extra = ["identifier", str(path_id)] if path_id is not None else []
        self._gobgp(
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "macadv",
            mac,
            ip,
            "esi",
            *esi,
            "etag",
            "0",
            "label",
            str(vni),
            "rd",
            rd,
            "rt",
            rt,
            "nexthop",
            vtep,
            *extra,
        )

    def _gobgp_or_skip(self, *args):
        """Run a gobgp command; skip the test if this gobgp version cannot
        express the route (CLI syntax for EVPN types 1/4/5 varies)."""
        proc = subprocess.run(self._gobgp_argv(*args), capture_output=True, text=True)
        if proc.returncode != 0:
            self.skipTest(f"gobgp {' '.join(args)}: {proc.stderr.strip()}")
        return proc.stdout

    def _cli_quiet(self, cmd):
        """Run a CLI command for cleanup, ignoring errors (vapi.cli raises
        when a command fails, e.g. deleting something already gone)."""
        try:
            self.vapi.cli(cmd)
        except Exception:
            pass

    def _if_name(self, sw_if_index):
        for intf in self.vapi.sw_interface_dump():
            if intf.sw_if_index == sw_if_index:
                return intf.interface_name
        raise RuntimeError(f"no interface {sw_if_index}")

    def _new_loopback(self):
        sw_if_index = self.vapi.create_loopback().sw_if_index
        name = self._if_name(sw_if_index)
        self.addCleanup(self.vapi.delete_loopback, sw_if_index=sw_if_index)
        return name

    def _gobgp_del_macadv(self, mac, ip, vni, rd=None, path_id=None):
        rd = rd or f"{GOBGP_IP}:{vni}"
        extra = ["identifier", str(path_id)] if path_id is not None else []
        self._gobgp(
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "macadv",
            mac,
            ip,
            "esi",
            "0",
            "etag",
            "0",
            "label",
            str(vni),
            "rd",
            rd,
            *extra,
        )

    def _gobgp_add_multicast(self, vni, vtep, rt=None, rd=None):
        rt = rt or f"{VPP_AS}:{vni}"
        rd = rd or f"{GOBGP_IP}:{vni}"
        self._gobgp(
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "multicast",
            vtep,
            "etag",
            "0",
            "rd",
            rd,
            "rt",
            rt,
            "nexthop",
            vtep,
        )

    def _gobgp_del_multicast(self, vni, vtep, rd=None):
        rd = rd or f"{GOBGP_IP}:{vni}"
        self._gobgp(
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "multicast",
            vtep,
            "etag",
            "0",
            "rd",
            rd,
        )

    def _l2fib_vtep(self, bd_id, mac):
        """Destination VTEP of the tunnel a MAC is programmed on, or None."""
        e = self._find_l2fib(bd_id, mac)
        if e is None:
            return None
        tun = {t.sw_if_index: t for t in self._vxlan_tunnels()}.get(e.sw_if_index)
        return str(tun.dst_address) if tun else None

    def _add_bd(self, bd_id):
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd_id, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )

    def _evpn_rib(self):
        return re.sub(r"(?<=\S) +", " ", self.vapi.cli("show bgp l2vpn evpn rib"))

    def _wait_established(self, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if re.search(
                r"BGP state = Established", self.vapi.cli(f"show bgp peer {GOBGP_IP}")
            ):
                return
            time.sleep(0.5)
        self.fail(
            "session did not re-establish:\n"
            + self.vapi.cli(f"show bgp peer {GOBGP_IP}")
        )

    # -- auto route-target helpers -------------------------------------------
    def _auto_rt_reset(self):
        """Restore the default import/export policy: routes need a route
        target in their VNI's import set (auto RT <AS>:<VNI> on), and no
        auto-RT export.

        Registered as a cleanup by the policy tests so other tests are
        unaffected by run order.
        """
        self.vapi.cli("bgp l2vpn evpn import-policy route-target")
        self.vapi.cli("bgp l2vpn evpn auto-rt enable import")
        self.vapi.cli("bgp l2vpn evpn auto-rt disable export")

    def _gobgp_evpn_rib_lines_for(self, needle):
        """Return the lines of GoBGP's EVPN RIB whose NLRI contains `needle`.

        GoBGP prints one path per line with its attributes (including the
        extended-community / route-target list) inline, so a substring match
        on the same line is enough to inspect the RTs attached to a route.
        """
        out = self._gobgp("global", "rib", "-a", "evpn")
        needle = needle.lower()
        return [ln for ln in out.splitlines() if needle in ln.lower()]

    # -- VPP-side observation -------------------------------------------------
    def _l2fib_entries(self, bd_id):
        return list(self.vapi.l2_fib_table_dump(bd_id=bd_id))

    def _find_l2fib(self, bd_id, mac):
        # MACAddress.__eq__ normalises the other operand (packed bytes from the
        # dump, or a string), so compare against it directly.
        want = MACAddress(mac)
        for e in self._l2fib_entries(bd_id):
            if want == e.mac:
                return e
        return None

    def _vxlan_tunnels(self):
        return list(self.vapi.vxlan_tunnel_dump(sw_if_index=0xFFFFFFFF))

    def _find_tunnel(self, vni, dst):
        """Return the VXLAN tunnel for (vni, dst VTEP), or None."""
        for t in self._vxlan_tunnels():
            if t.vni == vni and str(t.dst_address) == dst:
                return t
        return None

    def _bd_member_sw_if_indexes(self, bd_id):
        members = set()
        for bd in self.vapi.bridge_domain_dump(bd_id=bd_id):
            for m in bd.sw_if_details:
                members.add(m.sw_if_index)
        return members

    def _wait_for(self, predicate, timeout=15, msg="condition not met"):
        """Poll a predicate; programming of received routes is asynchronous
        (deferred to the bgp-evpn-l2 main-thread process node)."""
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = predicate()
            if last:
                return last
            time.sleep(0.5)
        self.fail(msg)

    # ------------------------------------------------------------------ tests
    def test_01_session_established(self):
        """BGP session to the external GoBGP speaker reaches Established."""
        out = self.vapi.cli("show bgp peers")
        self.assertIn(GOBGP_IP, out)
        self.assertIn("Established", out)

    def test_05_vpp_announces_type2_type3(self):
        """VPP announces Type 2 and Type 3 routes; GoBGP receives them.

        Ordered last: it exercises the plugin's outbound EVPN encoder, and a
        malformed UPDATE could trip a NOTIFICATION/teardown from the peer. The
        receive-path tests above therefore run first against a pristine
        session.
        """
        mac = "02:00:00:00:0a:01"
        self.vapi.cli(
            f"bgp evpn announce mac-ip mac {mac} ip 10.1.0.5 vni {VNI_A} "
            f"next-hop {VPP_VTEP}"
        )
        self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")

        def received():
            rib = subprocess.run(
                self._gobgp_argv("global", "rib", "-a", "evpn"),
                capture_output=True,
                text=True,
            ).stdout.lower()
            return mac.lower() in rib and "multicast" in rib

        self._wait_for(received, msg="GoBGP did not receive VPP's EVPN routes")

    def test_02_inject_type2_distinct_vnis_to_correct_bd(self):
        """Type 2 routes on different VNIs land in the matching bridge domain.

        This is the core assertion: a MAC advertised with VNI 5000 must be
        installed in BD 100 (not BD 200) and vice-versa, on a VXLAN tunnel to
        the advertising VTEP.
        """
        mac_a = "02:00:00:00:50:00"
        mac_b = "02:00:00:00:60:00"
        vtep_a = "3.3.3.3"
        vtep_b = "4.4.4.4"

        self._gobgp_add_macadv(mac_a, "10.1.0.10", VNI_A, vtep_a)
        self._gobgp_add_macadv(mac_b, "10.2.0.10", VNI_B, vtep_b)

        # MAC A must be in BD_A only.
        ea = self._wait_for(
            lambda: self._find_l2fib(BD_A, mac_a),
            msg=f"MAC {mac_a} not installed in BD {BD_A}",
        )
        self.assertIsNone(
            self._find_l2fib(BD_B, mac_a),
            f"MAC {mac_a} (VNI {VNI_A}) leaked into BD {BD_B}",
        )

        # MAC B must be in BD_B only.
        eb = self._wait_for(
            lambda: self._find_l2fib(BD_B, mac_b),
            msg=f"MAC {mac_b} not installed in BD {BD_B}",
        )
        self.assertIsNone(
            self._find_l2fib(BD_A, mac_b),
            f"MAC {mac_b} (VNI {VNI_B}) leaked into BD {BD_A}",
        )

        # Each MAC must point at a VXLAN tunnel to its advertising VTEP.
        tun_by_swif = {t.sw_if_index: t for t in self._vxlan_tunnels()}
        self.assertIn(ea.sw_if_index, tun_by_swif, "MAC A not on a VXLAN tunnel")
        self.assertIn(eb.sw_if_index, tun_by_swif, "MAC B not on a VXLAN tunnel")

        ta = tun_by_swif[ea.sw_if_index]
        tb = tun_by_swif[eb.sw_if_index]
        self.assertEqual(ta.vni, VNI_A)
        self.assertEqual(str(ta.dst_address), vtep_a)
        self.assertEqual(tb.vni, VNI_B)
        self.assertEqual(str(tb.dst_address), vtep_b)

        # And those tunnels are members of the respective bridge domains.
        self.assertIn(ea.sw_if_index, self._bd_member_sw_if_indexes(BD_A))
        self.assertIn(eb.sw_if_index, self._bd_member_sw_if_indexes(BD_B))

        # Cleanup for idempotency across reruns.
        self._gobgp_del_macadv(mac_a, "10.1.0.10", VNI_A)
        self._gobgp_del_macadv(mac_b, "10.2.0.10", VNI_B)

    def test_03_inject_type3_imet_flood(self):
        """A received Type 3 (IMET) adds the remote VTEP tunnel to the BD."""
        vtep = "5.5.5.5"
        self._gobgp_add_multicast(VNI_A, vtep)

        def tunnel_in_bd():
            members = self._bd_member_sw_if_indexes(BD_A)
            for t in self._vxlan_tunnels():
                if (
                    t.vni == VNI_A
                    and str(t.dst_address) == vtep
                    and t.sw_if_index in members
                ):
                    return t
            return None

        self._wait_for(
            tunnel_in_bd, msg=f"IMET VTEP {vtep} tunnel not added to BD {BD_A}"
        )

        self._gobgp_del_multicast(VNI_A, vtep)

    def test_04_update_and_withdraw(self):
        """A MAC move (update) reprograms the L2 FIB; withdraw removes it."""
        mac = "02:00:00:00:99:99"
        vtep1 = "6.6.6.1"
        vtep2 = "6.6.6.2"

        # Initial advertisement -> tunnel to vtep1.
        self._gobgp_add_macadv(mac, "10.1.0.99", VNI_A, vtep1)
        e1 = self._wait_for(
            lambda: self._find_l2fib(BD_A, mac),
            msg="MAC not installed on initial advertisement",
        )
        tun1 = {t.sw_if_index: t for t in self._vxlan_tunnels()}[e1.sw_if_index]
        self.assertEqual(str(tun1.dst_address), vtep1)

        # Update: same MAC, new VTEP -> entry must move to a tunnel to vtep2.
        self._gobgp_add_macadv(mac, "10.1.0.99", VNI_A, vtep2)

        def moved():
            e = self._find_l2fib(BD_A, mac)
            if e is None:
                return None
            tun = {t.sw_if_index: t for t in self._vxlan_tunnels()}.get(e.sw_if_index)
            if tun and str(tun.dst_address) == vtep2:
                return e
            return None

        self._wait_for(moved, msg="MAC did not move to the updated VTEP")

        # Withdraw: entry must disappear from the bridge domain.
        self._gobgp_del_macadv(mac, "10.1.0.99", VNI_A)
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="MAC not removed from L2 FIB on withdraw",
        )

    def test_04b_mac_mobility(self):
        """MAC mobility: a host MAC flapping between VTEPs re-points the L2 FIB.

        EVPN MAC mobility (RFC 7432 sec. 7.7) is the case where the *same*
        MAC in the *same* bridge domain is re-advertised from a different
        VTEP because the host moved. The plugin handles a move as a
        re-advertisement of the (VNI, MAC) with a new BGP next-hop: it must

          1. re-point the static L2 FIB entry at a tunnel to the new VTEP,
          2. keep the entry in the same bridge domain (the host did not
             change VNI), and
          3. tear down the previous VTEP's auto-provisioned tunnel once it is
             no longer referenced by any MAC or IMET route.

        The MAC is flapped back to the original VTEP to prove mobility works
        in both directions, then withdrawn so the test is idempotent.
        """
        mac = "02:00:00:00:b0:bb"
        ip = "10.1.0.55"
        vtep1 = "8.8.8.1"
        vtep2 = "8.8.8.2"

        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)

        def assert_on_vtep(vtep, other):
            """The MAC is in BD_A on a tunnel to `vtep`, and the `other`
            VTEP's tunnel for this VNI has been garbage-collected."""

            def settled():
                e = self._find_l2fib(BD_A, mac)
                if e is None:
                    return None
                want = self._find_tunnel(VNI_A, vtep)
                if want is None or e.sw_if_index != want.sw_if_index:
                    return None
                # Old tunnel must be gone (no MAC/IMET references it).
                if self._find_tunnel(VNI_A, other) is not None:
                    return None
                return e

            e = self._wait_for(
                settled,
                msg=f"MAC {mac} did not settle on VTEP {vtep} "
                f"(with VTEP {other}'s tunnel removed)",
            )
            # Never leaks into the other bridge domain during the move.
            self.assertIsNone(
                self._find_l2fib(BD_B, mac),
                f"MAC {mac} leaked into BD {BD_B} during mobility",
            )
            # And the tunnel it points at is a member of the bridge domain.
            self.assertIn(e.sw_if_index, self._bd_member_sw_if_indexes(BD_A))
            return e

        # Initial location: VTEP1.
        self._gobgp_add_macadv(mac, ip, VNI_A, vtep1)
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac),
            msg="MAC not installed on initial advertisement",
        )

        # Move to VTEP2 -> entry re-points, VTEP1 tunnel torn down.
        self._gobgp_add_macadv(mac, ip, VNI_A, vtep2)
        assert_on_vtep(vtep2, vtep1)

        # Flap back to VTEP1 -> entry re-points again, VTEP2 tunnel torn down.
        self._gobgp_add_macadv(mac, ip, VNI_A, vtep1)
        assert_on_vtep(vtep1, vtep2)

        # Withdraw clears the entry and the last tunnel.
        self._gobgp_del_macadv(mac, ip, VNI_A)
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="MAC not removed after mobility withdraw",
        )
        self.assertIsNone(
            self._find_tunnel(VNI_A, vtep1),
            "VTEP tunnel not torn down after final withdraw",
        )

    # -- auto route-target: IMPORT side --------------------------------------
    def test_06_auto_rt_import_binds_route_to_vni_bd(self):
        """auto-RT import: routes are accepted by RT and land in the VNI's BD.

        With ``auto-rt import`` enabled the plugin only installs a received
        EVPN route if it carries the auto-derived route-target ``<AS>:<VNI>``
        of a VNI it is joined towards; the route is then programmed into the
        bridge domain bound to that VNI. This exercises exactly that binding:

          * a MAC tagged RT ``65000:5000`` (VNI A, joined) -> BD 100
          * a MAC tagged RT ``65000:6000`` (VNI B, joined) -> BD 200

        and proves each lands in *its* bridge domain and nowhere else.
        """
        self.addCleanup(self._auto_rt_reset)
        # Template AS follows local-AS (65000); enable import filtering only.
        self.vapi.cli("bgp l2vpn evpn auto-rt enable import")

        mac_a = "02:00:00:00:a0:01"
        mac_b = "02:00:00:00:b0:01"
        vtep_a = "7.7.7.1"
        vtep_b = "7.7.7.2"

        # Matching auto-RT for each joined VNI (default rt == VPP_AS:vni).
        self._gobgp_add_macadv(
            mac_a, "10.1.0.21", VNI_A, vtep_a, rt=f"{VPP_AS}:{VNI_A}"
        )
        self._gobgp_add_macadv(
            mac_b, "10.2.0.21", VNI_B, vtep_b, rt=f"{VPP_AS}:{VNI_B}"
        )
        self.addCleanup(self._gobgp_del_macadv, mac_b, "10.2.0.21", VNI_B)
        self.addCleanup(self._gobgp_del_macadv, mac_a, "10.1.0.21", VNI_A)

        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac_a),
            msg=f"RT-matched MAC {mac_a} not imported into BD {BD_A}",
        )
        self._wait_for(
            lambda: self._find_l2fib(BD_B, mac_b),
            msg=f"RT-matched MAC {mac_b} not imported into BD {BD_B}",
        )

        # No cross-contamination between the VNI-bound bridge domains.
        self.assertIsNone(
            self._find_l2fib(BD_B, mac_a), f"VNI-A MAC leaked into BD {BD_B}"
        )
        self.assertIsNone(
            self._find_l2fib(BD_A, mac_b), f"VNI-B MAC leaked into BD {BD_A}"
        )

    def test_07_auto_rt_import_filters_non_matching_rt(self):
        """auto-RT import: routes whose RT does not match are dropped.

        A MAC advertised on a joined VNI (so the label alone would select a
        bridge domain) but tagged with a route-target that does *not* match
        any joined VNI's auto-RT must NOT be installed in any bridge domain.

        A sentinel route with a matching RT is injected *after* the filtered
        one on the same session; once the sentinel appears we know the earlier
        UPDATE has been processed, so the filtered MAC's absence is conclusive
        rather than a timing artefact.
        """
        self.addCleanup(self._auto_rt_reset)
        self.vapi.cli("bgp l2vpn evpn auto-rt enable import")

        bad_mac = "02:00:00:00:de:ad"
        sentinel = "02:00:00:00:5e:01"
        vtep = "7.7.7.3"

        # Wrong AS in the RT (65001 != template 65000) -> must be filtered,
        # even though the label (VNI_A) maps to a real bridge domain.
        self._gobgp_add_macadv(
            bad_mac, "10.1.0.31", VNI_A, vtep, rt=f"{GOBGP_AS}:{VNI_A}"
        )
        self._gobgp_add_macadv(
            sentinel, "10.1.0.32", VNI_A, vtep, rt=f"{VPP_AS}:{VNI_A}"
        )
        self.addCleanup(self._gobgp_del_macadv, sentinel, "10.1.0.32", VNI_A)
        self.addCleanup(self._gobgp_del_macadv, bad_mac, "10.1.0.31", VNI_A)

        # Sentinel (matching RT) installs -> the earlier UPDATE was processed.
        self._wait_for(
            lambda: self._find_l2fib(BD_A, sentinel),
            msg="sentinel route with matching RT not imported",
        )

        self.assertIsNone(
            self._find_l2fib(BD_A, bad_mac),
            f"RT-mismatched MAC {bad_mac} was imported into BD "
            f"{BD_A} despite auto-RT import filtering",
        )
        self.assertIsNone(
            self._find_l2fib(BD_B, bad_mac),
            f"RT-mismatched MAC {bad_mac} leaked into BD {BD_B}",
        )

    # -- auto route-target: EXPORT side --------------------------------------
    def test_08_auto_rt_export_attaches_derived_rt(self):
        """auto-RT export: announced routes carry the derived ``<AS>:<VNI>`` RT.

        A distinct template AS (65500, != local-AS 65000) is used so the test
        actually proves the auto-export path ran: the default RT would be
        ``65000:<VNI>``, so seeing ``65500:5000`` on the announced route -- and
        *not* the default ``65000:5000`` -- confirms the derived RT was
        attached for the joined VNI's bridge-domain binding.
        """
        self.addCleanup(self._auto_rt_reset)
        tmpl_as = 65500
        self.vapi.cli(f"bgp l2vpn evpn auto-rt enable export as {tmpl_as}")

        mac = "02:00:00:00:ae:01"
        self.vapi.cli(
            f"bgp evpn announce mac-ip mac {mac} ip 10.1.0.41 vni {VNI_A} "
            f"next-hop {VPP_VTEP}"
        )
        self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")

        def announced_with_rt():
            lines = self._gobgp_evpn_rib_lines_for(mac)
            return lines if any(f"{tmpl_as}:{VNI_A}" in ln for ln in lines) else None

        lines = self._wait_for(
            announced_with_rt,
            msg=f"GoBGP did not receive {mac} with derived RT " f"{tmpl_as}:{VNI_A}",
        )
        # The derived RT replaced the default local-AS RT for this route.
        self.assertFalse(
            any(f"{VPP_AS}:{VNI_A}" in ln for ln in lines),
            f"announced route still carries default RT {VPP_AS}:{VNI_A} "
            f"instead of the derived {tmpl_as}:{VNI_A}",
        )

    # -- announce-direction withdrawal (VPP -> peer) -------------------------
    def test_09_vpp_withdraws_type2_type3(self):
        """VPP withdraws previously announced Type 2/Type 3 routes.

        The mirror of ``test_05``: VPP first announces a Type 2 (MAC/IP) and the
        bridge domain's Type 3 (IMET), and once GoBGP's RIB holds them VPP
        withdraws each via ``bgp evpn withdraw ...`` (MP_UNREACH_NLRI). The peer
        must drop both, proving the outbound withdraw encodes an NLRI key that
        matches the original advertisement.

        Ordered last for the same reason as ``test_05``: it drives the outbound
        EVPN encoder, so it runs after the receive-path tests on a session that
        has already been exercised.
        """
        mac = "02:00:00:00:0a:09"
        ip = "10.1.0.9"

        def rib():
            return self._gobgp("global", "rib", "-a", "evpn").lower()

        def mac_in_rib():
            return mac.lower() in rib()

        def imet_in_rib():
            # VPP's IMET for BD_A carries loop0 (VPP_VTEP) as originator; match
            # a multicast NLRI line mentioning it (the gobgp-injected IMET from
            # test_03 used a different originator and was withdrawn there).
            return any(
                VPP_VTEP in ln for ln in self._gobgp_evpn_rib_lines_for("multicast")
            )

        # Announce a Type 2 and the BD's Type 3, and confirm GoBGP has both.
        self.vapi.cli(
            f"bgp evpn announce mac-ip mac {mac} ip {ip} vni {VNI_A} "
            f"next-hop {VPP_VTEP}"
        )
        self.vapi.cli(f"bgp l2vpn evpn announce bd {BD_A}")
        self._wait_for(mac_in_rib, msg="GoBGP did not receive VPP's Type 2 announce")
        self._wait_for(
            imet_in_rib, msg="GoBGP did not receive VPP's Type 3 (IMET) announce"
        )

        # Withdraw the Type 2 -> GoBGP must drop just that MAC route.
        self.vapi.cli(f"bgp evpn withdraw mac-ip mac {mac} ip {ip} vni {VNI_A}")
        self._wait_for(
            lambda: not mac_in_rib(),
            msg="GoBGP still has the MAC/IP route after VPP withdrew it",
        )

        # Withdraw the Type 3 (IMET) -> GoBGP must drop the multicast route.
        self.vapi.cli(f"bgp evpn withdraw imet vni {VNI_A} originating-ip {VPP_VTEP}")
        self._wait_for(
            lambda: not imet_in_rib(),
            msg="GoBGP still has the IMET route after VPP withdrew it",
        )

    # -- EVPN Adj-RIB-In: route ownership ------------------------------------
    def test_10_withdraw_of_one_route_keeps_mac_from_another(self):
        """Two routes for the same MAC (different RDs): withdrawing the one
        in use moves the MAC to the other instead of removing it.

        Selection is RFC 7432 section 15: equal MAC Mobility sequence, so the
        lowest VTEP wins. This is the late-withdraw-after-move case: the
        old route's withdraw must not delete the MAC the other route still
        provides.
        """
        mac = "02:00:00:00:10:10"
        ip = "10.1.0.110"
        rd_a, vtep_a = f"{GOBGP_IP}:{VNI_A}", "9.1.1.1"
        rd_b, vtep_b = f"{GOBGP_AS}:{VNI_A}", "9.1.1.2"
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A, rd=rd_b)

        self._gobgp_add_macadv(mac, ip, VNI_A, vtep_b, rd=rd_b)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == vtep_b,
            msg="MAC not installed from the first route",
        )
        self._gobgp_add_macadv(mac, ip, VNI_A, vtep_a, rd=rd_a)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == vtep_a,
            msg="lower VTEP did not win the tie",
        )

        self._gobgp_del_macadv(mac, ip, VNI_A, rd=rd_a)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == vtep_b,
            msg="MAC not moved to the remaining route after " "withdraw",
        )
        self.assertIsNone(
            self._find_tunnel(VNI_A, vtep_a),
            "tunnel of the withdrawn route not removed",
        )

        self._gobgp_del_macadv(mac, ip, VNI_A, rd=rd_b)
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="MAC not removed after the last withdraw",
        )

    def test_11_session_down_removes_peer_state(self):
        """Session down removes the peer's MACs and tunnels; they come back
        when the peer re-advertises after reconnect."""
        mac = "02:00:00:00:11:11"
        ip = "10.1.0.111"
        vtep, flood_vtep = "9.2.2.1", "9.2.2.9"
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)
        self.addCleanup(self._gobgp_del_multicast, VNI_A, flood_vtep)

        self._gobgp_add_macadv(mac, ip, VNI_A, vtep)
        self._gobgp_add_multicast(VNI_A, flood_vtep)
        self._wait_for(lambda: self._find_l2fib(BD_A, mac), msg="MAC not installed")
        self._wait_for(
            lambda: self._find_tunnel(VNI_A, flood_vtep), msg="IMET tunnel not created"
        )

        self.vapi.cli(f"clear bgp session {GOBGP_IP}")
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="MAC not removed when the session went down",
        )
        self._wait_for(
            lambda: self._find_tunnel(VNI_A, flood_vtep) is None,
            msg="IMET tunnel not removed when the session went " "down",
        )

        self._wait_established()
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac),
            timeout=30,
            msg="MAC not restored after reconnect",
        )
        self._wait_for(
            lambda: self._find_tunnel(VNI_A, flood_vtep),
            timeout=30,
            msg="IMET tunnel not restored",
        )

    # -- soft reconfiguration (inbound, from the stored routes) --------------
    def test_12_vni_mapped_after_route_is_replayed(self):
        """A route for an unmapped VNI is stored; mapping the VNI later
        programs it, and removing the mapping removes it. No refresh."""
        vni, bd = 7000, 300
        mac = "02:00:00:00:12:12"
        ip = "10.3.0.12"
        self._add_bd(bd)
        self.addCleanup(self._gobgp_del_macadv, mac, ip, vni)

        self._gobgp_add_macadv(mac, ip, vni, "9.2.3.1")
        self._wait_for(
            lambda: mac in self._evpn_rib(), msg="route for an unmapped VNI not stored"
        )
        self.assertIsNone(self._find_l2fib(bd, mac))

        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self._wait_for(
            lambda: self._find_l2fib(bd, mac),
            msg="stored route not programmed when its VNI was " "mapped",
        )

        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self._wait_for(
            lambda: self._find_l2fib(bd, mac) is None,
            msg="MAC not removed when the VNI was unmapped",
        )
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")  # for cleanup

    def test_13_import_policy_change_reevaluates_stored_routes(self):
        """A route whose RT matches no import RT is stored but not imported
        (the default); import-policy any imports it, route-target removes it
        again, without a session reset or refresh."""
        self.addCleanup(self._auto_rt_reset)
        mac = "02:00:00:00:13:13"
        ip = "10.1.0.113"
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)

        # RT does not match the auto RT (wrong AS) and there is no route-map.
        self._gobgp_add_macadv(mac, ip, VNI_A, "9.2.4.1", rt=f"{GOBGP_AS}:{VNI_A}")
        self._wait_for(lambda: mac in self._evpn_rib(), msg="route not stored")
        time.sleep(1)
        self.assertIsNone(
            self._find_l2fib(BD_A, mac), "route without a matching RT was imported"
        )

        self.vapi.cli("bgp l2vpn evpn import-policy any")
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac),
            msg="route not imported with import-policy any",
        )

        self.vapi.cli("bgp l2vpn evpn import-policy route-target")
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="route not removed with import-policy route-target",
        )

    # -- migration from the dataplane agent ----------------------------------
    def test_14_existing_tunnel_is_adopted(self):
        """A VXLAN tunnel that already exists (as the dataplane agent
        would create it) is used, and not deleted on withdraw."""
        vtep = "9.3.3.3"
        mac = "02:00:00:00:14:14"
        ip = "10.1.0.114"
        self.vapi.cli(f"create vxlan tunnel src {VPP_VTEP} dst {vtep} " f"vni {VNI_A}")
        self.addCleanup(
            self.vapi.cli,
            f"create vxlan tunnel src {VPP_VTEP} dst {vtep} " f"vni {VNI_A} del",
        )
        pre = self._find_tunnel(VNI_A, vtep)
        self.assertIsNotNone(pre)

        self._gobgp_add_macadv(mac, ip, VNI_A, vtep)
        e = self._wait_for(
            lambda: self._find_l2fib(BD_A, mac),
            msg="MAC not installed on the existing tunnel",
        )
        self.assertEqual(e.sw_if_index, pre.sw_if_index)
        self.assertIn("adopted", self.vapi.cli("show bgp l2vpn evpn dataplane"))

        self._gobgp_del_macadv(mac, ip, VNI_A)
        self._wait_for(
            lambda: self._find_l2fib(BD_A, mac) is None,
            msg="MAC not removed on withdraw",
        )
        self.assertIsNotNone(
            self._find_tunnel(VNI_A, vtep), "adopted tunnel was deleted"
        )

    def test_15_imet_withdraw_with_large_vni(self):
        """Type 3 withdraw for a VNI above 65535 removes the tunnel (it
        is matched by route key, not by a VNI recovered from the RD)."""
        vni, bd = 70000, 400
        vtep = "9.3.4.1"
        rd = f"{GOBGP_AS}:{vni}"
        self._add_bd(bd)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")

        self._gobgp_add_multicast(vni, vtep, rd=rd)
        self._wait_for(
            lambda: self._find_tunnel(vni, vtep),
            msg="IMET tunnel for a large VNI not created",
        )
        self._gobgp_del_multicast(vni, vtep, rd=rd)
        self._wait_for(
            lambda: self._find_tunnel(vni, vtep) is None,
            msg="IMET tunnel for a large VNI not removed on " "withdraw",
        )

    # -- ADD-PATH --------------------------------------------------------------
    def test_16_add_path_receive(self):
        """ADD-PATH receive for EVPN: two paths for one NLRI are both
        stored; withdrawing the one in use moves the MAC to the other."""
        mac = "02:00:00:00:16:16"
        ip = "10.1.0.116"

        def restore():
            self.vapi.cli(f"bgp peer add-path {GOBGP_IP} l2vpn-evpn disable")
            self.vapi.cli(f"clear bgp session {GOBGP_IP}")
            self._wait_established()

        self.addCleanup(restore)

        self.vapi.cli(f"bgp peer add-path {GOBGP_IP} l2vpn-evpn receive")
        self.vapi.cli(f"clear bgp session {GOBGP_IP}")
        self._wait_established()
        self.assertIn(
            "ADD-PATH l2vpn-evpn: rx yes", self.vapi.cli(f"show bgp peer {GOBGP_IP}")
        )

        try:
            self._gobgp_add_macadv(mac, ip, VNI_A, "9.4.4.2", path_id=2)
        except AssertionError as e:
            self.skipTest(f"gobgp cannot inject ADD-PATH identifiers: {e}")
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A, path_id=2)
        self._gobgp_add_macadv(mac, ip, VNI_A, "9.4.4.1", path_id=1)

        def two_paths():
            rows = [ln for ln in self._evpn_rib().splitlines() if mac in ln]
            return rows if len(rows) == 2 else None

        rows = self._wait_for(two_paths, msg="both ADD-PATH paths not stored")
        self.assertTrue(any("path-id 1" in r for r in rows))
        self.assertTrue(any("path-id 2" in r for r in rows))
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == "9.4.4.1",
            msg="MAC not on the lower VTEP",
        )

        self._gobgp_del_macadv(mac, ip, VNI_A, path_id=1)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == "9.4.4.2",
            msg="MAC not moved to the remaining path",
        )

    # -- route refresh -----------------------------------------------------------
    def test_17_route_refresh_and_soft_clear_keep_routes(self):
        """ROUTE-REFRESH and clear bgp soft re-evaluate without dropping
        installed routes."""
        mac = "02:00:00:00:17:17"
        ip = "10.1.0.117"
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)
        self._gobgp_add_macadv(mac, ip, VNI_A, "9.5.5.1")
        e = self._wait_for(lambda: self._find_l2fib(BD_A, mac), msg="MAC not installed")

        out = self.vapi.cli(f"bgp send route-refresh {GOBGP_IP} l2vpn-evpn")
        self.assertIn("Sent ROUTE-REFRESH", out)
        out = self.vapi.cli(f"clear bgp soft {GOBGP_IP} inbound")
        self.assertIn("L2VPN EVPN: re-evaluating", out)

        time.sleep(3)
        e2 = self._find_l2fib(BD_A, mac)
        self.assertIsNotNone(e2, "MAC lost after refresh / soft clear")
        self.assertEqual(e2.sw_if_index, e.sw_if_index)

    # -- Type 5 (IP prefix), symmetric IRB ---------------------------------------
    def test_18_type5_prefix_route(self):
        """A received Type 5 prefix is installed in the L3VNI's VRF via the
        remote VTEP (router MAC on the tunnel, neighbor on the BVI);
        withdrawing removes it. A local prefix is announced as Type 5."""
        vni, bd, table = 9000, 500, 10
        vtep, rmac = "9.6.6.1", "02:00:00:aa:00:01"
        self.vapi.cli(f"ip table add {table}")
        self._add_bd(bd)
        bvi = self._new_loopback()
        self.vapi.cli(f"set interface ip table {bvi} {table}")
        self.vapi.cli(f"set interface l2 bridge {bvi} {bd} bvi")
        self.vapi.cli(f"set interface ip address {bvi} 192.168.99.1/24")
        self.vapi.cli(f"set interface state {bvi} up")
        self.vapi.cli(f"bgp l2vpn evpn l3vni {vni} bd {bd} bvi {bvi}")
        self.addCleanup(
            self.vapi.cli, f"bgp l2vpn evpn l3vni {vni} bd {bd} bvi {bvi} del"
        )

        args = [
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "prefix",
            "192.168.50.0/24",
            "etag",
            "0",
            "label",
            str(vni),
            "rd",
            f"{GOBGP_AS}:{vni}",
            "rt",
            f"{VPP_AS}:{vni}",
            "router-mac",
            rmac,
            "nexthop",
            vtep,
        ]
        self._gobgp_or_skip(*args)
        # same NLRI fields (up to and including the RD) with "del"
        self.addCleanup(
            self._gobgp_try, *[a if a != "add" else "del" for a in args[:13]]
        )

        def fib():
            return self.vapi.cli(f"show ip fib table {table} 192.168.50.0/24")

        self._wait_for(
            lambda: vtep in fib(), msg="Type 5 prefix not installed in the VRF"
        )
        self.assertIsNotNone(
            self._find_l2fib(bd, rmac), "router MAC not on the L3VNI tunnel"
        )
        self.assertIn("192.168.50.0/24", self.vapi.cli("show bgp l2vpn evpn dataplane"))

        self._gobgp(
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "prefix",
            "192.168.50.0/24",
            "etag",
            "0",
            "label",
            str(vni),
            "rd",
            f"{GOBGP_AS}:{vni}",
        )
        self._wait_for(
            lambda: vtep not in fib(), msg="Type 5 prefix not removed on withdraw"
        )
        self._wait_for(
            lambda: self._find_tunnel(vni, vtep) is None, msg="L3VNI tunnel not removed"
        )

        # Outbound
        self.vapi.cli(f"bgp evpn announce prefix 192.168.60.0/24 l3vni {vni}")
        self._wait_for(
            lambda: self._gobgp_evpn_rib_lines_for("192.168.60.0"),
            msg="GoBGP did not receive our Type 5 route",
        )
        self.vapi.cli(f"bgp evpn withdraw prefix 192.168.60.0/24 l3vni {vni}")
        self._wait_for(
            lambda: not self._gobgp_evpn_rib_lines_for("192.168.60.0"),
            msg="GoBGP still has our withdrawn Type 5 route",
        )

    # -- ESI multihoming: remote ES -------------------------------------------
    GOBGP_ESI = ("ARBITRARY", "11:22:33:44:55:66:77:88:99")

    def _gobgp_ad(self, op, vtep, etag, label, rd):
        args = [
            "global",
            "rib",
            op,
            "-a",
            "evpn",
            "a-d",
            "esi",
            *self.GOBGP_ESI,
            "etag",
            str(etag),
            "label",
            str(label),
            "rd",
            rd,
        ]
        if op == "add":
            args += ["rt", f"{VPP_AS}:{VNI_A}", "nexthop", vtep]
        return self._gobgp_or_skip(*args)

    def test_19_aliasing_and_mass_withdraw(self):
        """A MAC on a multihomed ES advertised by one PE is reachable via any
        PE with per-ES and per-EVI A-D routes (aliasing); withdrawing the
        chosen PE's per-ES route moves the MAC (mass withdraw)."""
        mac, ip = "02:00:00:00:19:19", "10.1.0.119"
        pe = ["9.7.7.1", "9.7.7.2"]
        max_et = 4294967295
        for v in pe:
            self._gobgp_ad("add", v, max_et, 0, f"{v}:1")
            self.addCleanup(
                self._gobgp_try,
                "global",
                "rib",
                "del",
                "-a",
                "evpn",
                "a-d",
                "esi",
                *self.GOBGP_ESI,
                "etag",
                str(max_et),
                "label",
                "0",
                "rd",
                f"{v}:1",
            )
            self._gobgp_ad("add", v, 0, VNI_A, f"{v}:{VNI_A}")
            self.addCleanup(
                self._gobgp_try,
                "global",
                "rib",
                "del",
                "-a",
                "evpn",
                "a-d",
                "esi",
                *self.GOBGP_ESI,
                "etag",
                "0",
                "label",
                str(VNI_A),
                "rd",
                f"{v}:{VNI_A}",
            )

        rd = f"{pe[0]}:{VNI_A}"
        self._gobgp_add_macadv(mac, ip, VNI_A, pe[0], rd=rd, esi=self.GOBGP_ESI)
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A, rd=rd)

        chosen = self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) in pe and self._l2fib_vtep(BD_A, mac),
            msg="multihomed MAC not installed on an ES member",
        )
        other = pe[1] if chosen == pe[0] else pe[0]

        # Mass withdraw: the chosen PE loses the ES.
        self._gobgp(
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "a-d",
            "esi",
            *self.GOBGP_ESI,
            "etag",
            str(max_et),
            "label",
            "0",
            "rd",
            f"{chosen}:1",
        )
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == other,
            msg="MAC not moved after per-ES A-D withdraw",
        )

    # -- ESI multihoming: local ES, DF election --------------------------------
    LOCAL_ESI = "00:aa:bb:cc:dd:ee:ff:00:11:22"
    LOCAL_ESI_GOBGP = ("ARBITRARY", "aa:bb:cc:dd:ee:ff:00:11:22")

    def test_20_local_es_df_election(self):
        """A local ES advertises Type 4 and A-D routes and is DF when alone;
        a peer with a lower address on the same ES takes DF for VNI 5000
        (5000 mod 2 = 0), and DF comes back when it leaves."""
        port = self._new_loopback()
        self.vapi.cli(f"set interface l2 bridge {port} {BD_A}")
        self.vapi.cli(f"set interface state {port} up")

        def our_routes():
            return len(self._gobgp_evpn_rib_lines_for(VPP_VTEP))

        before = our_routes()

        self.vapi.cli(f"bgp l2vpn evpn es {self.LOCAL_ESI} interface {port}")
        self.addCleanup(
            self.vapi.cli, f"bgp l2vpn evpn es {self.LOCAL_ESI} interface {port} " "del"
        )

        def es_state():
            return self.vapi.cli("show bgp l2vpn evpn es")

        self._wait_for(
            lambda: " DF " in es_state() or es_state().rstrip().endswith(" DF"),
            timeout=10,
            msg="lone ES member did not become DF",
        )
        # Type 4 + per-ES A-D + per-EVI A-D
        self._wait_for(
            lambda: our_routes() >= before + 3,
            msg="GoBGP did not receive our ES routes",
        )

        # A peer PE with a lower address joins the ES.
        peer_orig = "9.9.9.0"
        args = [
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "esi",
            *self.LOCAL_ESI_GOBGP,
            "address",
            peer_orig,
            "rd",
            f"{peer_orig}:0",
            "nexthop",
            peer_orig,
        ]
        self._gobgp_or_skip(*args)
        delargs = [
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "esi",
            *self.LOCAL_ESI_GOBGP,
            "address",
            peer_orig,
            "rd",
            f"{peer_orig}:0",
        ]
        self.addCleanup(self._gobgp_try, *delargs)
        self._wait_for(
            lambda: "non-DF" in es_state(),
            msg="did not hand DF to the lower-addressed member",
        )
        self.assertIn(peer_orig, es_state())

        self._gobgp(*delargs)
        self._wait_for(
            lambda: "non-DF" not in es_state(),
            msg="did not take DF back after the peer left",
        )

    # -- VNI -> bridge domain programming --------------------------------------
    def _bd_member_shg(self, bd_id):
        out = {}
        for bd in self.vapi.bridge_domain_dump(bd_id=bd_id):
            for m in bd.sw_if_details:
                out[m.sw_if_index] = m.shg
        return out

    def test_21_vni_bd_matrix_split_horizon(self):
        """Several VNIs (one above 65535), each mapped to its own bridge
        domain: every MAC and IMET lands in its VNI's BD on a tunnel with that
        VNI, nowhere else, and every tunnel is in split-horizon group 1 (BUM
        from one VTEP is never re-flooded to another)."""
        matrix = [(7201, 721), (7202, 722), (70203, 723)]
        vtep = "9.21.0.1"
        for vni, bd in matrix:
            self._add_bd(bd)
            self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} originator loop0")
            self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        for k, (vni, bd) in enumerate(matrix):
            mac = f"02:00:00:21:{k:02x}:01"
            rd = f"{GOBGP_AS}:{vni}"
            self._gobgp_add_macadv(mac, f"10.21.{k}.1", vni, vtep, rd=rd)
            self.addCleanup(self._gobgp_del_macadv, mac, f"10.21.{k}.1", vni, rd=rd)
            self._gobgp_add_multicast(vni, f"9.21.1.{k + 1}", rd=rd)
            self.addCleanup(self._gobgp_del_multicast, vni, f"9.21.1.{k + 1}", rd=rd)

        for k, (vni, bd) in enumerate(matrix):
            mac = f"02:00:00:21:{k:02x}:01"
            e = self._wait_for(
                lambda: self._find_l2fib(bd, mac),
                msg=f"MAC for VNI {vni} not in BD {bd}",
            )
            for _, other in matrix:
                if other != bd:
                    self.assertIsNone(
                        self._find_l2fib(other, mac),
                        f"VNI {vni} MAC leaked into BD {other}",
                    )
            tun = self._find_tunnel(vni, vtep)
            self.assertIsNotNone(tun, f"no tunnel for VNI {vni}")
            self.assertEqual(e.sw_if_index, tun.sw_if_index)
            flood = self._wait_for(
                lambda: self._find_tunnel(vni, f"9.21.1.{k + 1}"),
                msg=f"IMET tunnel for VNI {vni} missing",
            )
            shg = self._bd_member_shg(bd)
            for t in (tun, flood):
                self.assertIn(t.sw_if_index, shg, f"tunnel not in BD {bd}")
                self.assertEqual(
                    shg[t.sw_if_index],
                    1,
                    f"tunnel in BD {bd} not in split-horizon group 1",
                )

    def test_22_bd_created_after_route(self):
        """A route for a VNI whose bridge domain does not exist yet is
        programmed once the bridge domain is created (retried every 5 s)."""
        vni, bd = 7300, 730
        mac, ip = "02:00:00:00:22:22", "10.1.0.122"
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self._gobgp_add_macadv(mac, ip, vni, "9.22.0.1")
        self.addCleanup(self._gobgp_del_macadv, mac, ip, vni)
        self._wait_for(lambda: mac in self._evpn_rib(), msg="route not stored")
        time.sleep(2)
        self._add_bd(bd)
        self._wait_for(
            lambda: self._find_l2fib(bd, mac),
            timeout=20,
            msg="MAC not programmed after the BD was created",
        )

    def test_23_local_mac_advertised_and_withdrawn(self):
        """A MAC learned on a local port is advertised (next hop = the VNI's
        VTEP) and withdrawn when it leaves the L2 FIB."""
        port = self._new_loopback()
        self.vapi.cli(f"set interface l2 bridge {port} {BD_A}")
        self.vapi.cli(f"set interface state {port} up")
        mac = "02:00:00:00:23:23"
        # A dynamic entry, as data-plane learning would create it.
        self.vapi.cli(f"l2fib add {mac} {BD_A} {port}")
        self.addCleanup(self._cli_quiet, f"l2fib del {mac} {BD_A}")

        lines = self._wait_for(
            lambda: self._gobgp_evpn_rib_lines_for(mac),
            msg="learned MAC not advertised",
        )
        self.assertTrue(
            any(VPP_VTEP in ln for ln in lines),
            f"learned MAC advertised with the wrong next hop: {lines}",
        )

        self.vapi.cli(f"l2fib del {mac} {BD_A}")
        self._wait_for(
            lambda: not self._gobgp_evpn_rib_lines_for(mac),
            msg="MAC not withdrawn after it left the L2 FIB",
        )

    def test_24_mac_moves_to_local_port(self):
        """MAC mobility towards us: a remote MAC re-learned on a local port
        is advertised with a higher sequence and stays local (the remote
        route does not pull it back to the tunnel)."""
        port = self._new_loopback()
        self.vapi.cli(f"set interface l2 bridge {port} {BD_A}")
        self.vapi.cli(f"set interface state {port} up")
        port_idx = self._sw_if_index_by_name(port)
        mac, ip, vtep = "02:00:00:00:24:24", "10.1.0.124", "9.24.0.1"
        self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)

        self._gobgp_add_macadv(mac, ip, VNI_A, vtep)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == vtep, msg="remote MAC not installed"
        )

        # The host moves here: learning re-points the entry to the port.
        self.vapi.cli(f"l2fib add {mac} {BD_A} {port}")
        self.addCleanup(self._cli_quiet, f"l2fib del {mac} {BD_A}")
        self._wait_for(
            lambda: any(VPP_VTEP in ln for ln in self._gobgp_evpn_rib_lines_for(mac)),
            msg="moved MAC not advertised by VPP",
        )
        time.sleep(3)  # recompute must not pull it back to the tunnel
        e = self._find_l2fib(BD_A, mac)
        self.assertIsNotNone(e)
        self.assertEqual(
            e.sw_if_index, port_idx, "local MAC pulled back to the remote tunnel"
        )

    # -- EVPN route-maps: route targets ----------------------------------------
    def test_25_route_map_import_and_export(self):
        """A VNI's route-map adds import RTs (any format) to its import set
        and export RTs to our routes; auto-RT import can be turned off so
        only the route-map's RTs import."""
        self.addCleanup(self._auto_rt_reset)
        vni, bd = 7500, 750
        self._add_bd(bd)
        rm = "RM25"
        self.vapi.cli(f"bgp l2vpn evpn route-map {rm} route-target 65099:77 import")
        self.vapi.cli(f"bgp l2vpn evpn route-map {rm} route-target 65099:88 export")
        self.vapi.cli(f"bgp l2vpn evpn route-map {rm} route-target 4200000001:9 export")
        self.vapi.cli(f"bgp l2vpn evpn route-map {rm} route-target 10.9.9.9:7 export")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn route-map {rm} del")
        self.vapi.cli(
            f"bgp l2vpn evpn vni {vni} bd {bd} route-map {rm} originator loop0"
        )
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        out = self.vapi.cli("show bgp l2vpn evpn route-map")
        self.assertIn("65099:77", out)
        self.assertIn("10.9.9.9:7", out)

        via_rm, via_auto, none = (
            "02:00:00:00:25:01",
            "02:00:00:00:25:02",
            "02:00:00:00:25:03",
        )
        vtep = "9.25.0.1"
        for mac, rt in (
            (via_rm, "65099:77"),
            (via_auto, f"{VPP_AS}:{vni}"),
            (none, "65099:99"),
        ):
            self._gobgp_add_macadv(mac, "0.0.0.0", vni, vtep, rt=rt)
            self.addCleanup(self._gobgp_del_macadv, mac, "0.0.0.0", vni)

        self._wait_for(
            lambda: self._find_l2fib(bd, via_rm), msg="route-map import RT not imported"
        )
        self._wait_for(
            lambda: self._find_l2fib(bd, via_auto), msg="auto RT not imported"
        )
        time.sleep(1)
        self.assertIsNone(
            self._find_l2fib(bd, none), "route with no matching import RT was imported"
        )

        # Only the route-map's RTs.
        self.vapi.cli("bgp l2vpn evpn auto-rt disable import")
        self._wait_for(
            lambda: self._find_l2fib(bd, via_auto) is None,
            msg="auto-RT route not removed with auto-RT import off",
        )
        self.assertIsNotNone(self._find_l2fib(bd, via_rm))

        # Export: our route for the VNI carries the route-map's export RTs,
        # in each RT format.
        mac = "02:00:00:00:25:10"
        self.vapi.cli(
            f"bgp evpn announce mac-ip mac {mac} vni {vni} " f"next-hop {VPP_VTEP}"
        )
        lines = self._wait_for(
            lambda: self._gobgp_evpn_rib_lines_for(mac), msg="route not announced"
        )
        text = " ".join(lines)
        # GoBGP prints a 4-octet-AS RT in asdot form: 4200000001 is
        # 64086.59905 (64086 * 65536 + 59905).
        for rts in (("65099:88",), ("4200000001:9", "64086.59905:9"), ("10.9.9.9:7",)):
            self.assertTrue(
                any(rt in text for rt in rts), f"export RT {rts[0]} missing: {text}"
            )
        self.assertNotIn("65099:77", text, "import-only RT was exported")

        # "route-map none" detaches it: its import RT no longer applies (auto
        # RT import is off here), and our route is re-sent without its RTs.
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} route-map none")
        self.assertNotIn(
            f"VNI {vni} (BD {bd}) uses route-map",
            self.vapi.cli("show bgp l2vpn evpn route-map"),
        )
        self._wait_for(
            lambda: self._find_l2fib(bd, via_rm) is None,
            msg="route-map import RT still applied after route-map none",
        )
        self._wait_for(
            lambda: "65099:88" not in " ".join(self._gobgp_evpn_rib_lines_for(mac)),
            msg="export RT still sent after route-map none",
        )
        # "none" cannot name a route-map (vapi.cli raises on CLI errors).
        with self.assertRaises(Exception) as ctx:
            self.vapi.cli("bgp l2vpn evpn route-map none route-target 1:1")
        self.assertIn("reserved", str(ctx.exception))

    def test_26_auto_rt_any_as(self):
        """auto-RT import any-as: a route is imported when its RT names a
        mapped VNI under any AS (eBGP fabrics, each leaf with its own AS),
        including the RFC 8365 auto-derived form. An RT naming another VNI
        stays filtered; plain 'enable import' returns to the exact AS. A
        route-map wildcard *:<n> imports under any AS too."""
        self.addCleanup(self._auto_rt_reset)
        vtep = "9.26.0.1"
        foreign = ("02:00:00:00:26:01", f"65123:{VNI_A}")
        rfc8365 = ("02:00:00:00:26:02", f"65123:{0x10000000 | VNI_A}")
        other = ("02:00:00:00:26:03", f"65123:{VNI_B}")
        for mac, rt in (foreign, rfc8365, other):
            self._gobgp_add_macadv(mac, "0.0.0.0", VNI_A, vtep, rt=rt)
            self.addCleanup(self._gobgp_del_macadv, mac, "0.0.0.0", VNI_A)
        self._wait_for(
            lambda: all(m in self._evpn_rib() for m, _ in (foreign, rfc8365, other)),
            msg="routes not stored",
        )
        time.sleep(1)
        for mac, _ in (foreign, rfc8365, other):
            self.assertIsNone(
                self._find_l2fib(BD_A, mac), f"{mac} imported with exact-AS auto-RT"
            )

        self.vapi.cli("bgp l2vpn evpn auto-rt enable import any-as")
        self.assertIn("any AS", self.vapi.cli("show bgp l2vpn evpn auto-rt"))
        for mac, _ in (foreign, rfc8365):
            self._wait_for(
                lambda: self._find_l2fib(BD_A, mac),
                msg=f"{mac} not imported with any-as",
            )
        self.assertIsNone(
            self._find_l2fib(BD_A, other[0]), "RT naming another VNI was imported"
        )

        self.vapi.cli("bgp l2vpn evpn auto-rt enable import")
        self._wait_for(
            lambda: self._find_l2fib(BD_A, foreign[0]) is None,
            msg="foreign-AS route kept after returning to exact AS",
        )

        # Route-map wildcard: *:<n> under any AS; "both" means import only.
        vni, bd, rm = 7600, 760, "RM26"
        self._add_bd(bd)
        self.vapi.cli(f"bgp l2vpn evpn route-map {rm} route-target *:4242 both")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn route-map {rm} del")
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} route-map {rm}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        out = self.vapi.cli("show bgp l2vpn evpn route-map")
        # "route-map RM26: import *:4242  export" (nothing exported)
        self.assertRegex(
            out,
            r"(?m)route-map RM26: import \*:4242\s+export\s*$",
            "wildcard not import-only",
        )
        mac = "02:00:00:00:26:10"
        self._gobgp_add_macadv(mac, "0.0.0.0", vni, vtep, rt="65321:4242")
        self.addCleanup(self._gobgp_del_macadv, mac, "0.0.0.0", vni)
        self._wait_for(
            lambda: self._find_l2fib(bd, mac), msg="wildcard route-map RT not imported"
        )

    # ---- ARP/ND suppression ---------------------------------------------
    def _bd_ip_macs(self, bd_id):
        return {
            (str(e.entry.ip), str(e.entry.mac))
            for e in self.vapi.bd_ip_mac_dump(bd_id=bd_id)
        }

    def _bd_arp_term(self, bd_id):
        for b in self.vapi.bridge_domain_dump(bd_id=bd_id):
            return b.arp_term
        return None

    def test_27_arp_nd_suppression(self):
        """arp-suppress on: the IPv4 and IPv6 addresses of a remote MAC's
        Type 2 MAC/IP routes go into the bridge domain's ARP/ND table and
        ARP termination is on, so VPP answers instead of flooding. A
        withdrawn MAC/IP route takes its address out; off empties the table
        and turns ARP termination off. CLI, API and show output."""
        from vpp_papi_exceptions import CliFailedCommandError

        mac, ip4, ip6, vtep = (
            "02:00:00:00:27:01",
            "10.1.0.127",
            "2001:db8:27::1",
            "9.27.0.1",
        )
        for ip in (ip4, ip6):
            self._gobgp_add_macadv(mac, ip, VNI_A, vtep)
            self.addCleanup(self._gobgp_del_macadv, mac, ip, VNI_A)
        self._wait_for(
            lambda: self._l2fib_vtep(BD_A, mac) == vtep, msg="MAC not installed"
        )
        self.assertFalse(
            {ip4, ip6} & {i for i, _ in self._bd_ip_macs(BD_A)},
            "ARP/ND entries while arp-suppress is off",
        )
        try:
            self.vapi.cli(f"bgp l2vpn evpn vni {VNI_A} arp-suppress on")
        except CliFailedCommandError as e:
            if "does not export" in str(e):
                self.skipTest("this VPP does not export bd_add_del_ip_mac")
            raise
        self.addCleanup(self._cli_quiet, f"bgp l2vpn evpn vni {VNI_A} arp-suppress off")
        want = {(ip4, mac), (ip6, mac)}
        self._wait_for(
            lambda: want <= self._bd_ip_macs(BD_A),
            msg="the MAC's addresses not in the ARP/ND table",
        )
        self.assertTrue(self._bd_arp_term(BD_A), "ARP termination not on")
        out = self.vapi.cli(f"show bgp l2vpn evpn dataplane vni {VNI_A}")
        self.assertIn(
            f"arp/nd {ip4} {ip6}",
            out.replace(f"arp/nd {ip6} {ip4}", f"arp/nd {ip4} {ip6}"),
        )
        (vni,) = [v for v in self.vapi.bgp_evpn_vni_dump() if v.vni == VNI_A]
        self.assertTrue(vni.arp_suppress)

        self._gobgp_del_macadv(mac, ip6, VNI_A)
        self._wait_for(
            lambda: ip6 not in {i for i, _ in self._bd_ip_macs(BD_A)},
            msg="withdrawn MAC/IP route left its address",
        )
        self.assertIn((ip4, mac), self._bd_ip_macs(BD_A))

        self.vapi.bgp_evpn_vni_set_arp_suppress(vni=VNI_A, enable=False)
        self._wait_for(
            lambda: ip4 not in {i for i, _ in self._bd_ip_macs(BD_A)},
            msg="arp-suppress off left the address",
        )
        self.assertFalse(self._bd_arp_term(BD_A), "ARP termination still on")
        self.assertIsNotNone(self._find_l2fib(BD_A, mac), "the MAC went too")
        with self.assertRaisesRegex(CliFailedCommandError, "not configured"):
            self.vapi.cli("bgp l2vpn evpn vni 4242 arp-suppress on")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
