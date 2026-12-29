# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Harness for tests with two VPP instances that peer with each other.

VppPair is a mixin for VppTestCase classes. The test case's own VPP is node A.
Node B is a second VppTestCase class, created here and never collected as a
test: the framework's VPP lifecycle (start, API connection, packet generator,
logs, stop) is all classmethods, so B gets every framework facility through
B.case. B's files are under <test tempdir>/vpp-b<N>/, and its logs are copied
next to A's at teardown so they are kept with a failure.

          node A (memif master)                 node B (memif slave)
   pg0 - BD 100 -+                                     +- BD 110 - pg0
                 +- VXLAN VNI 5000 ------------------- +
   pg1 - BD 200 -+- VXLAN VNI 6000 ------------------- +- BD 210 - pg1
   pg2 - VRF 12 -+- VXLAN VNI 9200 (L3VNI, Type 5) --- +- VRF 12 - pg2
        loop0 9.9.9.11 (VTEP)                  loop0 9.9.9.12 (VTEP)
        memif 10.50.0.1/30  ------ BGP ------  memif 10.50.0.2/30

The bridge-domain IDs differ on purpose: only the VNI may tie the two sides
together. Nothing but the memif /30 is configured as underlay: each VTEP
loopback is announced in BGP IPv4 unicast, so the VXLAN tunnels work only if
BGP also installed the route to the other VTEP.
"""

import os
import re
import shutil
import time

from framework import VppTestCase
from bgp_test_lib import VppState
from vpp_papi_exceptions import UnexpectedApiReturnValueError

VRF = 12
L3VNI, L3BD = 9200, 920
VNI_1, VNI_2 = 5000, 6000


class BgpNode(VppState):
    """One VPP of the pair: its addresses, configuration and state."""

    DIAG_CLI = VppState.DIAG_CLI + ("show bgp rib", "show ip fib")

    def __init__(self, name, n, asn, remote_asn, mode, hold, ipv6=False):
        self.name, self.n = name, n
        self.asn, self.remote_asn = asn, remote_asn
        self.mode, self.hold = mode, hold
        self.case = None  # VppTestCase class that owns this VPP
        self.peer = None  # the other BgpNode
        self.ip4 = f"10.50.0.{n}"  # VXLAN runs over IPv4, also when...
        self.ip6 = f"2001:db8:50::{n}"
        self.ip = self.ip6 if ipv6 else self.ip4  # ...the session does not
        self.vtep = f"9.9.9.{10 + n}"
        self.bds = {VNI_1: 90 + 10 * n, VNI_2: 190 + 10 * n}
        self.tenant_net = f"10.112.{n}"  # /24 on pg2, in VRF 12
        # Explicit MACs: VPP numbers loopback MACs from the same base in
        # every instance, and the two BVI MACs are the router MACs.
        self.bvi_mac = f"02:00:00:0b:0{n}:01"
        self.tenant_gw_mac = None

    def __str__(self):
        return f"VPP-{self.name}"

    @property
    def vapi(self):
        return self.case.vapi

    def cli(self, cmd):
        return self.vapi.cli(cmd)

    def cli_quiet(self, cmd):
        """For cleanups: the object may already be gone."""
        try:
            return self.vapi.cli(cmd)
        except Exception:
            return None

    # ---- configuration -----------------------------------------------------
    def configure(self, memif_socket):
        """Interfaces, bridge domains, tenant VRF and BGP."""
        self.case.create_pg_interfaces(range(3))
        for i in self.case.pg_interfaces:
            i.admin_up()
        self.pg0, self.pg1, self.pg2 = self.case.pg_interfaces
        role = "master" if self.mode == "active" else "slave"
        self.cli(f"create memif socket id 1 filename {memif_socket}")
        self.cli(
            f"create interface memif id 0 socket-id 1 {role} "
            f"hw-addr 02:00:00:0a:0{self.n}:01"
        )
        self.cli(f"set interface ip address memif1/0 {self.ip4}/30")
        if self.ip != self.ip4:
            self.cli(f"set interface ip address memif1/0 {self.ip6}/64")
        self.cli("set interface state memif1/0 up")

        self.cli(f"create loopback interface mac 02:00:00:0c:0{self.n}:01")
        self.cli(f"set interface ip address loop0 {self.vtep}/32")
        self.cli("set interface state loop0 up")

        self.cli("set logging class bgp level debug")
        self.cli(f"bgp local-as {self.asn}")
        self.cli(f"bgp router-id {self.vtep}")
        if self.asn != self.remote_asn:
            # Each side derives RTs from its own AS: match by VNI only.
            self.cli("bgp l2vpn evpn auto-rt enable import any-as")

        for (vni, bd), pg in zip(self.bds.items(), (self.pg0, self.pg1)):
            self.add_vni(vni, bd)
            self.cli(f"set interface l2 bridge {pg.name} {bd}")

        # Tenant VRF, L3VNI and its BVI
        self.cli(f"ip table add {VRF}")
        self.cli(f"set interface ip table {self.pg2.name} {VRF}")
        self.cli(f"set interface ip address {self.pg2.name} {self.tenant_net}.1/24")
        self.cli(
            f"set ip neighbor {self.pg2.name} {self.tenant_net}.10 "
            f"{self.pg2.remote_mac}"
        )
        self.add_bd(L3BD)
        self.cli(f"create loopback interface mac {self.bvi_mac}")
        self.cli(f"set interface ip table loop1 {VRF}")
        self.cli(f"set interface l2 bridge loop1 {L3BD} bvi")
        self.cli(f"set interface ip address loop1 192.168.92.{self.n}/24")
        self.cli("set interface state loop1 up")
        self.cli(f"bgp l2vpn evpn l3vni {L3VNI} bd {L3BD} bvi loop1")

        # Routes every test relies on: our VTEP, flood lists.
        self.cli(f"bgp announce {self.vtep}/32 next-hop {self.ip4}")
        self.cli(
            f"bgp peer add remote {self.peer.ip} remote-as {self.remote_asn} "
            f"mode {self.mode} hold-time {self.hold} connect-retry 3"
        )
        # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
        self.cli("bgp ebgp-requires-policy off")
        self.cli("bgp enable")
        self.cli(f"bgp peer connect {self.peer.ip}")

    def add_bd(self, bd):
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )

    def del_bd(self, bd):
        self.vapi.bridge_domain_add_del_v2(bd_id=bd, is_add=0)

    def add_vni(self, vni, bd):
        """Bridge domain + VNI map + our Type 3 route."""
        self.add_bd(bd)
        self.cli(f"bgp l2vpn evpn vni {vni} bd {bd} originator loop0")
        self.cli(f"bgp l2vpn evpn announce bd {bd}")

    # ---- state ---------------------------------------------------------------
    def session_state(self):
        m = re.search(r"BGP state = (\w+)", self.cli(f"show bgp peer {self.peer.ip}"))
        return m.group(1) if m else None

    def bd_members(self, bd):
        """{sw_if_index: split-horizon group} of a bridge domain."""
        try:
            return {
                m.sw_if_index: m.shg
                for d in self.vapi.bridge_domain_dump(bd_id=bd)
                for m in d.sw_if_details
            }
        except UnexpectedApiReturnValueError:
            return {}

    def rib_routes(self, needle):
        """Lines of the EVPN Adj-RIB-In that contain needle."""
        return [ln for ln in self.rib().splitlines() if needle in ln]


class VppPair:
    """Mixin: two VPPs, peered over a memif. Set the class attributes in the
    test class. Node A connects, node B is passive."""

    AS_A, AS_B = 65001, 65002
    HOLD = 15
    IPV6 = False  # the session runs over IPv6

    # ---- CPUs: the framework reserves cores for one VPP; we need two ---------
    @classmethod
    def get_cores_required(cls):
        return 2 * super().get_cores_required()

    @classmethod
    def assign_cores(cls, cores):
        n = len(cores) // 2
        super().assign_cores(cores[:n])
        cls._b_cpus = [core[0] for core in cores[n:]]

    # ---- setup / teardown ------------------------------------------------------
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.b = None
        cls._b_starts = 0
        try:
            cls.a = BgpNode("A", 1, cls.AS_A, cls.AS_B, "active", cls.HOLD, cls.IPV6)
            cls.b = BgpNode("B", 2, cls.AS_B, cls.AS_A, "passive", cls.HOLD, cls.IPV6)
            cls.a.peer, cls.b.peer = cls.b, cls.a
            cls.nodes = (cls.a, cls.b)
            cls.a.case = cls
            cls.start_b()
            cls.a.configure(cls.memif_socket())
            # Everything on the link, for a look in wireshark (VPP writes to
            # /tmp; container/run.sh puts it with the logs).
            cls.a.cli(
                "pcap trace rx tx max 100000 intfc memif1/0 "
                f"file bgp-pair-{cls.__name__}.pcap"
            )
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.b is not None:
            cls.a.cli_quiet("pcap trace off")
            cls.stop_b()
        super().tearDownClass()

    @classmethod
    def memif_socket(cls):
        return os.path.join(cls.tempdir, "memif.sock")

    @classmethod
    def start_b(cls):
        """Start a fresh VPP for node B and configure it."""
        from asfframework import VppTestResult

        cls._b_starts += 1
        tmp = os.path.join(cls.tempdir, f"vpp-b{cls._b_starts}")

        def get_tempdir(c):
            os.mkdir(tmp)
            return tmp

        info = VppTestResult.current_test_case_info
        cls.b.case = type(
            f"{cls.__name__}_VppB{cls._b_starts}",
            (VppTestCase,),
            {
                "__doc__": "second VPP of a pair (not a test)",
                "get_tempdir": classmethod(get_tempdir),
                "get_vpp_worker_count": cls.get_vpp_worker_count,
                "extra_vpp_plugin_config": list(cls.extra_vpp_plugin_config),
                "cpus": list(cls._b_cpus),
            },
        )
        try:
            cls.b.case.setUpClass()
        finally:
            # The framework tracks one VPP per process: point it back at A.
            VppTestResult.current_test_case_info = info
            os.chdir(cls.tempdir)
        cls.b.configure(cls.memif_socket())

    @classmethod
    def stop_b(cls):
        """Stop node B (also after a crash) and keep its logs with A's."""
        case, cls.b.case = cls.b.case, None
        if case is None:
            return
        if hasattr(case, "vpp"):
            try:
                case.tearDownClass()
            except Exception as e:
                cls.logger.error("stopping VPP-B: %s", e)
        for f in ("log.txt", "vpp_stdout.txt", "vpp_stderr.txt"):
            src = os.path.join(case.tempdir, f)
            if os.path.exists(src):
                shutil.copy(src, os.path.join(cls.tempdir, f"vpp-b{cls._b_starts}-{f}"))

    # ---- waiting ---------------------------------------------------------------
    def wait_for(self, pred, timeout=20, msg="condition not met"):
        """Poll pred; an exception counts as not yet, unless it is a mistake
        in the test. Fails with the state of both VPPs."""
        deadline = time.time() + timeout
        err = None
        while time.time() < deadline:
            try:
                r = pred()
                err = None
                if r:
                    return r
            except (TypeError, AttributeError, NameError):
                raise
            except Exception as e:
                err = e
            time.sleep(0.2)
        state = "\n".join(
            f"===== {n}\n{n.diagnostics()}" for n in self.nodes if n.case is not None
        )
        self.fail(f"{msg}{f' (last error: {err!r})' if err else ''}\n{state}")

    def wait_established(self, timeout=60):
        self.wait_for(
            lambda: all(n.session_state() == "Established" for n in self.nodes),
            timeout,
            "session not Established on both sides",
        )

    def wait_converged(self, timeout=60):
        """Session up, underlay routes to both VTEPs, and one flood tunnel per
        VNI in the right bridge domain, on both sides."""
        self.wait_established(timeout)
        for n in self.nodes:
            self.wait_for(
                lambda: n.fib().get(f"{n.peer.vtep}/32") == {n.peer.ip4},
                msg=f"{n}: no route to the peer's VTEP",
            )
            for vni, bd in n.bds.items():
                self.wait_for(
                    lambda: n.find_tunnel(vni, n.peer.vtep) in n.bd_members(bd),
                    msg=f"{n}: no tunnel for VNI {vni} in BD {bd}",
                )

    # ---- traffic -----------------------------------------------------------------
    def send(self, node, pg, pkts, expect=()):
        """Send pkts into pg of node. expect: [(pg, count), ...], on either VPP.
        Every other pg interface of both VPPs must stay silent. Returns the
        captures in the order of expect."""
        for n in self.nodes:
            n.case.pg_enable_capture(n.case.pg_interfaces)
        pg.add_stream(pkts)
        node.case.pg_start()
        out = [p.get_capture(count, timeout=5) for p, count in expect]
        # The other VPP runs on its own: give a stray copy time to show up.
        time.sleep(0.3)
        wanted = [p for p, _ in expect]
        for n in self.nodes:
            for p in n.case.pg_interfaces:
                if p not in wanted:
                    p.assert_nothing_captured(remark=f"{n} {p.name}")
        return out
