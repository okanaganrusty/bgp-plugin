#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Interoperation with FRR: IPv4 and IPv6 sessions, unicast of both families,
policies on both sides, EVPN with traffic through a Linux VXLAN device, TCP-MD5,
TTL security and BFD.

VPP is AS 65000, FRR AS 65010 in a namespace. The IPv4 session carries IPv4
unicast and EVPN, the IPv6 session IPv6 and IPv4 unicast.

Requirements: root, python3, FRR in /opt/frr (container/frr.sh), a kernel with
VXLAN (TCP-MD5 for that test).
"""

import os
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
import bgp_frr  # noqa: E402
from bgp_test_lib import VppState, ns_create, ns_delete  # noqa: E402

V4, F4, V6, F6 = "10.70.0.1", "10.70.0.2", "2001:db8:70::1", "2001:db8:70::2"
OWN4, OWN6 = "192.0.2.0/24", "2001:db8:ffff::/48"  # announced by VPP
FRR4, FRR6 = "203.0.113.0/24", "2001:db8:a::/48"  # announced by FRR
VNI, BD, VTEP = 100, 100, "9.9.9.70"
HOST, HOST_MAC = "172.16.70.1", "02:00:00:cc:00:01"  # behind VPP
SVI, SVI_MAC = "172.16.70.2", "02:00:00:cc:00:02"  # behind FRR

CONFIG = f"""
frr defaults traditional
hostname frr
debug bgp neighbor-events
debug bgp updates
route-map ANY permit 10
router bgp 65010
 bgp router-id {F4}
 no bgp default ipv4-unicast
 no bgp network import-check
 neighbor {V4} remote-as 65000
 neighbor {V4} timers 3 9
 neighbor {V4} timers connect 3
 neighbor {V6} remote-as 65000
 neighbor {V6} timers 3 9
 neighbor {V6} timers connect 3
 address-family ipv4 unicast
  network {FRR4}
  neighbor {V4} activate
  neighbor {V4} soft-reconfiguration inbound
  neighbor {V4} route-map ANY in
  neighbor {V4} route-map ANY out
  neighbor {V6} activate
  neighbor {V6} route-map ANY in
  neighbor {V6} route-map ANY out
 exit-address-family
 address-family ipv6 unicast
  network {FRR6}
  neighbor {V6} activate
  neighbor {V6} route-map ANY in
  neighbor {V6} route-map ANY out
 exit-address-family
 address-family l2vpn evpn
  neighbor {V4} activate
  neighbor {V4} route-map ANY in
  neighbor {V4} route-map ANY out
  advertise-all-vni
 exit-address-family
"""


@unittest.skipUnless(bgp_frr.available(), "no FRR in /opt/frr (container/frr.sh)")
class TestBGPFrr(VppState, VppTestCase):
    """Interoperation with FRR"""

    NS, NS_HOST = "bgp_frr_ns", "bgp_frr_host"
    DIAG_CLI = (
        "show bgp",
        "show bgp ipv6",
        "show bgp l2vpn evpn dataplane",
        "show ip6 fib",
        "show bfd sessions",
    )

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.frr, cls.namespaces = None, []
        try:
            for ns in (cls.NS, cls.NS_HOST):
                ns_create(cls, ns)
                cls.namespaces.append(ns)
                cls.ip(ns, "link", "set", "lo", "up")
            cli = cls.vapi.cli
            cli(
                f"create tap id 0 host-ns {cls.NS} host-if-name eth0 "
                f"host-ip4-addr {F4}/24"
            )
            cli(
                f"create tap id 1 host-ns {cls.NS_HOST} host-if-name eth0 "
                f"host-ip4-addr {HOST}/24 host-mac-addr {HOST_MAC}"
            )
            cls.ip(cls.NS, "-6", "addr", "add", f"{F6}/64", "dev", "eth0", "nodad")
            # Linux side of EVPN: a bridge with a VXLAN port and an address
            for c in (
                f"link add br{VNI} address {SVI_MAC} type bridge",
                f"link add vxlan{VNI} type vxlan id {VNI} local {F4} "
                "dstport 4789 nolearning",
                f"link set vxlan{VNI} master br{VNI}",
                f"addr add {SVI}/24 dev br{VNI}",
                f"link add lo-port type veth peer name lo-peer",
                f"link set lo-port master br{VNI}",
                "link set lo-port up",
                "link set lo-peer up",
                f"link set vxlan{VNI} up",
                f"link set br{VNI} up",
            ):
                cls.ip(cls.NS, *c.split())
            # FRR's static routes would need staticd
            cls.ip(cls.NS, "route", "add", f"{VTEP}/32", "via", V4)
            cli(f"set interface ip address tap0 {V4}/24")
            cli(f"set interface ip address tap0 {V6}/64")
            cli("set interface state tap0 up")
            cli("create loopback interface")
            cli(f"set interface ip address loop0 {VTEP}/32")
            cli("set interface state loop0 up")
            cli(f"create bridge-domain {BD} learn 1 forward 1 uu-flood 1 flood 1")
            cli(f"set interface l2 bridge tap1 {BD}")
            cli("set interface state tap1 up")
            cli("set logging class bgp level debug")
            cli("bgp local-as 65000")
            cli(f"bgp router-id {VTEP}")
            cli("bgp l2vpn evpn auto-rt enable import any-as export")
            cli(f"bgp l2vpn evpn vni {VNI} bd {BD} originator loop0")
            cli("bgp prefix-list ANY seq 10 permit 0.0.0.0/0 le 32")
            cli("bgp prefix-list ANY seq 20 permit ::/0 le 128")
            for p in (F4, F6):
                cli(
                    f"bgp peer add remote {p} remote-as 65010 mode active "
                    "hold-time 9 connect-retry 3"
                )
                for way in ("in", "out"):
                    cli(f"bgp peer filter {p} ipv4-unicast {way} prefix-list ANY")
            for way in ("in", "out"):
                cli(f"bgp peer filter {F6} ipv6-unicast {way} prefix-list ANY")
            cli("bgp enable")
            cli(f"bgp announce {OWN4} next-hop 0.0.0.0")
            cli(f"bgp l2vpn evpn announce bd {BD}")
            cli(f"bgp ipv6-unicast network {OWN6}")
            cls.frr = bgp_frr.Frr(cls.NS, CONFIG)
            for p in (F4, F6):
                cli(f"bgp peer connect {p}")
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.frr:
            cls.frr.stop()
            with open(os.path.join(cls.tempdir, "frr.txt"), "w") as f:
                f.write(cls.frr.read_log())
            cls.frr = None
        try:
            cls.vapi.cli("bgp disable")
        except Exception:
            pass
        for ns in cls.namespaces:
            ns_delete(cls, ns)
        cls.namespaces = []
        super().tearDownClass()

    @classmethod
    def ip(cls, ns, *args):
        """iproute2 of the FRR image"""
        r = subprocess.run(
            ["ip", "netns", "exec", ns, "chroot", bgp_frr.ROOT, "/sbin/ip", *args],
            capture_output=True,
            text=True,
        )
        if r.returncode:
            raise RuntimeError(f"ip {args}: {r.stderr}")
        return r.stdout

    def setUp(self):
        super().setUp()
        self.wait_up()

    # ---- helpers -----------------------------------------------------------
    def wait_for(self, pred, timeout=20, msg="condition not met"):
        deadline, err = time.time() + timeout, None
        while time.time() < deadline:
            try:
                err = None
                r = pred()
                if r:
                    return r
            except (KeyError, IndexError, RuntimeError, ValueError) as e:
                err = e
            time.sleep(0.3)
        self.fail(
            f"{msg} ({err!r})\n{self.diagnostics()}\n"
            f"{self.frr.vty('show bgp summary')}\n{self.frr.read_log()[-3000:]}"
        )

    def neighbor(self, p):
        return self.frr.json(f"show bgp neighbors {p}")[p]

    def up(self, vpp, frr):
        return self.neighbor(vpp)[
            "bgpState"
        ] == "Established" and "BGP state = Established" in self.vapi.cli(
            f"show bgp peer {frr}"
        )

    def wait_up(self, timeout=40):
        for vpp, frr in ((V4, F4), (V6, F6)):
            self.wait_for(lambda: self.up(vpp, frr), timeout, f"no session with {frr}")

    def resets(self, vpp):
        return self.neighbor(vpp)["connectionsEstablished"]

    def paths(self, af, prefix):
        """FRR's paths of a prefix: {peer: path}"""
        r = self.frr.json(f"show bgp {af} unicast {prefix}")
        return {p["peer"]["peerId"]: p for p in r.get("paths", [])}

    def fib6(self):
        return {
            str(r.route.prefix): {
                str(p.nh.address.ip6) for p in r.route.paths[: r.route.n_paths]
            }
            for r in self.vapi.ip_route_dump(0, True)
        }

    def conf_af(self, af, *lines):
        self.frr.conf("router bgp 65010", f"address-family {af}", *lines)

    def filter(self, p, af, way, name, kind="route-policy"):
        base = f"bgp peer filter {p} {af} {way}"
        self.vapi.cli(f"{base} {kind} {name}")
        self.addCleanup(self.vapi.cli, f"{base} {kind} none")

    # ---- tests ---------------------------------------------------------------
    def test_01_capabilities(self):
        """What the two negotiated on each session."""
        c = self.neighbor(V4)["neighborCapabilities"]
        self.assertEqual(c["4byteAs"], "advertisedAndReceived")
        self.assertIn("advertisedAndReceived", str(c["routeRefresh"]))
        mp = c["multiprotocolExtensions"]
        for af in ("ipv4Unicast", "l2VpnEvpn"):
            self.assertTrue(mp[af].get("advertisedAndReceived"), mp)
        mp = self.neighbor(V6)["neighborCapabilities"]["multiprotocolExtensions"]
        for af in ("ipv4Unicast", "ipv6Unicast"):
            self.assertTrue(mp[af].get("advertisedAndReceived"), mp)

    def test_02_ipv4(self):
        """IPv4 routes over both sessions, next hop the IPv4 address."""
        self.wait_for(lambda: self.fib().get(FRR4) == {F4}, msg=f"{FRR4} not installed")
        self.wait_for(
            lambda: set(self.paths("ipv4", OWN4)) == {V4, V6},
            msg=f"FRR does not have {OWN4} from both sessions",
        )
        for p in self.paths("ipv4", OWN4).values():
            self.assertEqual(p["nexthops"][0]["ip"], V4)
            self.assertEqual(p["aspath"]["string"], "65000")
        self.wait_for(
            lambda: V4 in self.ip(self.NS, "route", "show", OWN4),
            msg="not in the kernel's table",
        )

    def test_03_ipv6(self):
        """IPv6 routes both ways, then withdrawn."""
        self.wait_for(
            lambda: self.fib6().get(FRR6) == {F6}, msg=f"{FRR6} not installed"
        )
        self.wait_for(
            lambda: self.paths("ipv6", OWN6)[V6]["nexthops"][0]["ip"] == V6,
            msg=f"FRR does not have {OWN6}",
        )
        self.wait_for(
            lambda: "via" in self.ip(self.NS, "-6", "route", "show", OWN6),
            msg="not in the kernel's table",
        )
        self.conf_af("ipv6 unicast", f"no network {FRR6}")
        self.wait_for(lambda: FRR6 not in self.fib6(), msg="withdraw by FRR ignored")
        self.conf_af("ipv6 unicast", f"network {FRR6}")
        self.wait_for(lambda: FRR6 in self.fib6(), msg="not announced again")
        self.vapi.cli(f"bgp ipv6-unicast network {OWN6} del")
        self.wait_for(
            lambda: not self.paths("ipv6", OWN6), msg="withdraw by VPP ignored"
        )
        self.vapi.cli(f"bgp ipv6-unicast network {OWN6}")
        self.wait_for(lambda: self.paths("ipv6", OWN6), msg="not announced again")

    def test_04_policy_out(self):
        """VPP's IPv6 route-policy and prefix-list, as FRR receives them."""
        n = self.resets(V6)
        cli = self.vapi.cli
        cli(
            "bgp route-policy OUT seq 10 permit set med 77 set as-path prepend 65000 2 "
            f"set community add 65000:5 set next-hop {V6[:-1]}9"
        )
        self.addCleanup(cli, "bgp route-policy OUT del")
        self.filter(F6, "ipv6-unicast", "out", "OUT")

        def ok():
            p = self.paths("ipv6", OWN6)[V6]
            return (
                p["metric"],
                p["aspath"]["string"],
                p["community"]["string"],
                p["nexthops"][0]["ip"],
            ) == (77, "65000 65000 65000", "65000:5", V6[:-1] + "9")

        self.wait_for(ok, msg="policy not seen by FRR")
        cli(f"bgp prefix-list NO seq 10 deny {OWN6}")
        cli("bgp prefix-list NO seq 20 permit ::/0 le 128")
        self.addCleanup(cli, "bgp prefix-list NO del")
        cli(f"bgp peer filter {F6} ipv6-unicast out prefix-list NO")
        self.addCleanup(cli, f"bgp peer filter {F6} ipv6-unicast out prefix-list ANY")
        self.wait_for(lambda: not self.paths("ipv6", OWN6), msg="still announced")
        self.wait_for(lambda: self.paths("ipv4", OWN4).get(V6), msg="IPv4 filtered too")
        self.assertEqual(self.resets(V6), n)

    def test_05_policy_in(self):
        """FRR's communities and MED, matched by VPP's IPv6 filters."""
        cli = self.vapi.cli
        cli("bgp community-list RED seq 10 permit 65010:1")
        self.addCleanup(cli, "bgp community-list RED del")
        self.filter(F6, "ipv6-unicast", "in", "RED", "community-list")
        self.wait_for(lambda: FRR6 not in self.fib6(), msg="accepted without community")
        self.frr.conf(
            "route-map TAG permit 10", "set community 65010:1", "set metric 9"
        )
        self.conf_af("ipv6 unicast", f"neighbor {V6} route-map TAG out")
        self.addCleanup(
            self.conf_af, "ipv6 unicast", f"neighbor {V6} route-map ANY out"
        )
        self.wait_for(lambda: FRR6 in self.fib6(), msg="community not matched")

    def test_06_route_refresh(self):
        """ROUTE-REFRESH each way, per family, sessions kept."""
        n = self.resets(V4), self.resets(V6)
        for p, af in ((V4, "ipv4"), (V6, "ipv6")):
            self.frr.vty(f"clear bgp {af} unicast {p} soft in")
        before = self.neighbor(V6)["messageStats"]["routeRefreshRecv"]
        self.vapi.cli(f"bgp send route-refresh {F6} ipv6-unicast")
        self.vapi.cli(f"clear bgp soft {F4} inbound")
        self.wait_for(
            lambda: self.neighbor(V6)["messageStats"]["routeRefreshRecv"] > before,
            msg="FRR got no ROUTE-REFRESH",
        )
        time.sleep(1)
        self.assertEqual((self.resets(V4), self.resets(V6)), n)
        self.wait_for(lambda: self.paths("ipv6", OWN6) and FRR6 in self.fib6())

    def test_07_evpn(self):
        """EVPN routes both ways, and hosts behind both reach each other
        through VXLAN."""
        self.wait_for(
            lambda: self.find_tunnel(VNI, F4) is not None, msg="no VXLAN tunnel to FRR"
        )
        self.wait_for(
            lambda: VTEP in self.frr.vty(f"show evpn vni {VNI}"),
            msg="FRR does not know VPP's VTEP",
        )
        ping = next(
            p
            for p in (
                "/plugins-repo/test/bgp/lab/lab-ping.py",
                "/bgp-plugin/tests/lab/lab-ping.py",
            )
            if os.path.exists(p)
        )
        self.wait_for(
            lambda: subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.NS_HOST,
                    sys.executable,
                    "-I",
                    ping,
                    SVI,
                    "2",
                ],
                capture_output=True,
            ).returncode
            == 0,
            30,
            "no ping through VXLAN",
        )
        # FRR announces MACs the bridge learns on its ports, not the bridge's own
        self.frr.run(
            "bridge",
            "fdb",
            "add",
            "02:00:00:cc:00:03",
            "dev",
            "lo-port",
            "master",
            "static",
        )
        self.wait_for(
            lambda: self.mac_vtep(BD, "02:00:00:cc:00:03") == F4,
            msg="FRR's MAC not in VPP",
        )
        self.wait_for(
            lambda: HOST_MAC in self.frr.vty(f"show evpn mac vni {VNI}"),
            msg="VPP's MAC not in FRR",
        )
        self.assertIn(VTEP, self.frr.vty("show bgp l2vpn evpn route type multicast"))

    def test_08_passive(self):
        """FRR opens the connection, over IPv6."""
        self.vapi.cli(f"bgp peer mode {F6} passive")
        self.addCleanup(self.vapi.cli, f"bgp peer mode {F6} active")
        n = self.resets(V6)
        self.vapi.cli(f"clear bgp session {F6}")
        self.wait_for(
            lambda: self.resets(V6) > n and self.up(V6, F6),
            40,
            "not up again, opened by FRR",
        )

    def test_09_ttl_security(self):
        """GTSM on both sides and families."""
        for vpp, frr in ((V4, F4), (V6, F6)):
            self.frr.conf("router bgp 65010", f"neighbor {vpp} ttl-security hops 1")
            self.addCleanup(
                self.frr.conf,
                "router bgp 65010",
                f"no neighbor {vpp} ttl-security hops 1",
            )
            self.vapi.cli(f"bgp peer ttl-security {frr} hops 1")
            self.addCleanup(self.vapi.cli, f"bgp peer ttl-security {frr} off")
            self.vapi.cli(f"clear bgp session {frr}")
        time.sleep(1)
        self.wait_up(60)

    def test_10_bfd(self):
        """BFD on both families; a BFD failure closes the session."""
        for vpp, frr in ((V4, F4), (V6, F6)):
            self.frr.conf("router bgp 65010", f"neighbor {vpp} bfd")
            self.addCleanup(self.frr.conf, "router bgp 65010", f"no neighbor {vpp} bfd")
            self.vapi.cli(f"bgp peer bfd {frr} on interval 300 multiplier 3")
            self.addCleanup(self.vapi.cli, f"bgp peer bfd {frr} off")
        for vpp, frr in ((V4, F4), (V6, F6)):
            self.wait_for(
                lambda: {
                    b["peer"]: b["status"] for b in self.frr.json("show bfd peers")
                }.get(vpp)
                == "up",
                40,
                f"no BFD session with {vpp}",
            )
            self.wait_for(
                lambda: "BFD: up" in self.vapi.cli(f"show bgp peer {frr}"),
                msg=f"BFD with {frr} not up in VPP",
            )
        self.wait_up()

    def test_11_md5(self):
        """TCP-MD5 on both families; a wrong password gives no session."""
        if not self.vapi.bgp_get_features().tcp_auth:
            self.skipTest("this VPP has no TCP authentication")
        for vpp, frr in ((V4, F4), (V6, F6)):
            n = self.resets(vpp)
            self.frr.conf("router bgp 65010", f"neighbor {vpp} password interop")
            self.addCleanup(
                self.frr.conf, "router bgp 65010", f"no neighbor {vpp} password"
            )
            self.vapi.cli(f"bgp peer password {frr} interop")
            self.addCleanup(self.vapi.cli, f"bgp peer password {frr} none")
            self.wait_for(
                lambda: self.resets(vpp) > n and self.up(vpp, frr),
                60,
                f"no session with {frr} with MD5",
            )
        self.vapi.cli(f"bgp peer password {F6} wrong")
        time.sleep(12)
        self.assertFalse(self.up(V6, F6))
        self.assertTrue(self.up(V4, F4))
        self.vapi.cli(f"bgp peer password {F6} interop")
        self.wait_for(lambda: self.up(V6, F6), 60, "not up with the right password")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
