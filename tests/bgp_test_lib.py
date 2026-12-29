# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Shared harness for the BGP plugin tests that use the scripted speaker.

SpeakerTopology is a mixin for VppTestCase classes. setUpClass creates a
network namespace, a TAP whose host side lives in it, and starts
bgp_evpn_speaker.py there; VPP peers with it actively. No external BGP
implementation is needed.

Test files import this module after putting their own directory on
sys.path (VPP's test runner loads test files by path).
"""

import json
import os
import re
import select
import subprocess
import sys
import time

from vpp_papi import MACAddress
import vpp_qemu_utils as _qemu_utils


# VPP's namespace helpers changed signature: newer trees take a history file
# first (create_namespace(history_file, ns=...)) and drop delete_namespace()
# for delete_all_namespaces(history_file). These work with both.
def _ns_history(cls):
    return os.path.join(cls.tempdir, "history_ns.txt")


def ns_create(cls, name):
    if hasattr(_qemu_utils, "delete_all_namespaces"):
        _qemu_utils.create_namespace(_ns_history(cls), ns=name)
    else:
        _qemu_utils.create_namespace(name)


def ns_delete(cls, name):
    if hasattr(_qemu_utils, "delete_namespace"):
        _qemu_utils.delete_namespace(name)
    else:
        _qemu_utils.delete_all_namespaces(_ns_history(cls))


SPEAKER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "bgp_evpn_speaker.py"
)


class VppState:
    """Read-only view of the BGP plugin and dataplane of one VPP. Needs only
    self.vapi, so it serves a test class and a second VPP alike."""

    DIAG_CLI = (
        "show bgp l2vpn evpn dataplane",
        "show bgp l2vpn evpn rib",
        "show vxlan tunnel",
        "show l2fib verbose",
        "show bgp peers",
        "show ip neighbors",
        "show adj",
    )

    def diagnostics(self):
        """Plugin and dataplane state, for a failure message."""
        out = []
        for c in self.DIAG_CLI:
            try:
                out.append(f"--- {c}\n{self.vapi.cli(c)}")
            except Exception as e:
                out.append(f"--- {c}: {e}")
        try:
            log = self.vapi.cli("show logging")
            out.append(
                "--- show logging (bgp, last 40)\n"
                + "\n".join([l for l in log.splitlines() if "bgp" in l][-40:])
            )
        except Exception:
            pass
        return "\n".join(out)

    def summary(self):
        out = self.vapi.cli("show bgp l2vpn evpn dataplane summary")
        return {k: int(v) for k, v in re.findall(r"([a-z-]+) (\d+)", out)}

    def tunnels(self):
        return {
            t.sw_if_index: (t.vni, str(t.dst_address))
            for t in self.vapi.vxlan_tunnel_dump(sw_if_index=0xFFFFFFFF)
        }

    def find_tunnel(self, vni, dst):
        for idx, (v, d) in self.tunnels().items():
            if v == vni and d == dst:
                return idx
        return None

    def l2fib(self, bd_id, mac):
        want = MACAddress(mac)
        for e in self.vapi.l2_fib_table_dump(bd_id=bd_id):
            if want == e.mac:
                return e
        return None

    def mac_vtep(self, bd_id, mac):
        e = self.l2fib(bd_id, mac)
        return self.tunnels().get(e.sw_if_index, (None, None))[1] if e else None

    def rib(self):
        """One space between words; the columns are padded."""
        return re.sub(r"(?<=\S) +", " ", self.vapi.cli("show bgp l2vpn evpn rib"))

    def fib(self, table=0):
        """{prefix: set of next hops} of an IPv4 table."""
        out = {}
        for r in self.vapi.ip_route_dump(table):
            out[str(r.route.prefix)] = {
                str(p.nh.address.ip4) for p in r.route.paths[: r.route.n_paths]
            }
        return out


class SpeakerTopology(VppState):
    """Mixin: namespace + TAP + scripted speaker. Set the class attributes
    below in the test class before setUpClass."""

    NS = "bgp_spk_ns"
    VPP_IP = "10.31.31.1"
    SPK_IP = "10.31.31.2"
    PLEN = 24
    VPP_AS, SPK_AS = 65000, 65001
    VPP_VTEP = "9.9.9.4"  # loop0, router-id, tunnel source
    HOLD = 90

    # ---- setup / teardown ------------------------------------------------
    @classmethod
    def speaker_setup(cls, vni_bds=(), peer_extra="", ns_routes=()):
        """Topology, BGP with VNI maps [(vni, bd), ...], speaker, session up.
        ns_routes: [(prefix, via)] added in the speaker's namespace (e.g. a
        route back to a loopback VPP sources the session from)."""
        cls._ns_created = False
        cls._spk = None
        ns_create(cls, cls.NS)
        cls._ns_created = True
        subprocess.run(
            ["ip", "netns", "exec", cls.NS, "ip", "link", "set", "lo", "up"], check=True
        )
        cls.vapi.cli(
            f"create tap id 0 host-ns {cls.NS} host-if-name vpptap "
            f"host-ip4-addr {cls.SPK_IP}/{cls.PLEN}"
        )
        cls.vapi.cli(f"set interface ip address tap0 {cls.VPP_IP}/{cls.PLEN}")
        cls.vapi.cli("set interface state tap0 up")
        for pfx, via in ns_routes:
            subprocess.run(
                ["ip", "netns", "exec", cls.NS, "ip", "route", "add", pfx, "via", via],
                check=True,
            )

        cls.vapi.cli("create loopback interface")
        cls.vapi.cli(f"set interface ip address loop0 {cls.VPP_VTEP}/32")
        cls.vapi.cli("set interface state loop0 up")
        for vni, bd in vni_bds:
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
            cls.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd} originator loop0")
        cls.vapi.cli("set logging class bgp level debug")
        cls.vapi.cli(f"bgp local-as {cls.VPP_AS}")
        cls.vapi.cli(f"bgp router-id {cls.VPP_VTEP}")
        cls.vapi.cli(
            f"bgp peer add remote {cls.SPK_IP} remote-as {cls.SPK_AS} "
            f"mode active hold-time {cls.HOLD} {peer_extra}"
        )
        # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
        cls.vapi.cli("bgp ebgp-requires-policy off")
        cls.vapi.cli("bgp enable")

        cls._spk_err = open(os.path.join(cls.tempdir, "speaker.log"), "w")
        cls._spk = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                cls.NS,
                sys.executable,
                "-I",
                SPEAKER,
                "--listen",
                cls.SPK_IP,
                "--local-as",
                str(cls.SPK_AS),
                "--router-id",
                cls.SPK_IP,
                "--rt-as",
                str(cls.VPP_AS),
                "--peer-as",
                str(cls.VPP_AS),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=cls._spk_err,
            text=True,
            bufsize=1,
        )
        cls._read(20)
        cls.vapi.cli(f"bgp peer connect {cls.SPK_IP}")
        cls.spk({"cmd": "wait_established", "timeout": 60}, 70)

    @classmethod
    def speaker_teardown(cls):
        if getattr(cls, "_spk", None) is not None:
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
        if getattr(cls, "_ns_created", False):
            try:
                ns_delete(cls, cls.NS)
            except Exception:
                pass
            cls._ns_created = False

    # ---- speaker IO -------------------------------------------------------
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
    def spk(cls, c, timeout=60):
        cls._spk.stdin.write(json.dumps(c) + "\n")
        cls._spk.stdin.flush()
        r = cls._read(timeout)
        if not r.get("ok"):
            raise RuntimeError(f"speaker {c['cmd']}: {r}")
        return r

    def route(self, op="add", **fields):
        return self.spk(dict(cmd="route", op=op, **fields))

    def received(self, clear=False):
        return self.spk({"cmd": "received", "clear": clear})

    def rx_routes(self, **match):
        """VPP's routes as the speaker decoded them, filtered by fields."""
        return [
            r
            for r in self.received()["routes"]
            if all(r.get(k) == v for k, v in match.items())
        ]

    def reestablish(self, timeout=90):
        """Clear the session (5 s reconnect) and wait for it."""
        self.vapi.cli(f"bgp peer enable {self.SPK_IP}")  # fresh backoff
        self.vapi.cli(f"clear bgp session {self.SPK_IP}")
        time.sleep(1)
        self.spk({"cmd": "wait_established", "timeout": timeout}, timeout + 10)

    # ---- VPP observation ---------------------------------------------------
    def wait_for(self, pred, timeout=20, msg="condition not met"):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                last = pred()
            except Exception:
                last = None
            if last:
                return last
            time.sleep(0.3)
        self.fail((msg() if callable(msg) else msg) + "\n" + self.diagnostics())

    def settled(self, **want):
        """Wait until the dataplane summary has these counts, no work pending."""

        def ok():
            s = self.summary()
            return s.get("pending") == 0 and all(s.get(k) == v for k, v in want.items())

        return self.wait_for(
            ok, 30, f"dataplane not settled at {want}: " f"{self.summary()}"
        )

    def check_dataplane_api(self, *vnis, **filt):
        """The API has the programmed tunnels, MACs and prefixes of "show bgp
        l2vpn evpn dataplane", all of them and of each VNI. Returns them."""
        names = {i.sw_if_index: i.interface_name for i in self.vapi.sw_interface_dump()}

        def cli(args):
            out = self.vapi.cli(f"show bgp l2vpn evpn dataplane {args}".strip())
            label = r"(?: mpls label (\d+))?"
            t = {
                (
                    int(v),
                    r,
                    s,
                    int(b),
                    i,
                    int(m),
                    int(p),
                    bool(f),
                    bool(a),
                    int(lb or 0),
                    bool(n),
                )
                for v, r, s, b, i, m, p, f, a, lb, n in re.findall(
                    r"^  vni (\d+) vtep (\S+) src (\S+) BD (\d+) (\S+) macs "
                    r"(\d+) l3 (\d+)( flood)?( adopted)?"
                    + label
                    + "( no LSP)? installed for [0-9dhms]+$",
                    out,
                    re.M,
                )
            }
            m = {
                (int(v), x, r, int(lb or 0))
                for v, x, r, lb in re.findall(
                    r"^  vni (\d+) mac (\S+) vtep ([\d.]+)"
                    + label
                    + " installed for [0-9dhms]+$",
                    out,
                    re.M,
                )
            }
            m |= {
                (int(v), x, "local ES", i)
                for v, x, i in re.findall(
                    r"^  vni (\d+) mac (\S+) local ES (\S+) installed for \S+$",
                    out,
                    re.M,
                )
            }
            p = {
                (
                    int(v),
                    x,
                    tuple(
                        sorted(
                            (r, int(lb or 0))
                            for r, lb in re.findall(r" ([\d.]+)" + label, nhs)
                        )
                    ),
                    bool(n),
                )
                for v, x, nhs, n in re.findall(
                    r"^  l3vni (\d+) (\S+) fib \d+ via(.*?)( no LSP)? installed "
                    r"for \S+$",
                    out,
                    re.M,
                )
            }
            heads = [
                int(x)
                for x in re.findall(
                    r"^(?:Tunnels|MACs|Prefixes) \((\d+)\):$", out, re.M
                )
            ]
            self.assertEqual(heads, [len(t), len(m), len(p)], out)
            return t, m, p

        def api(**kw):
            t = {
                (
                    x.vni,
                    str(x.vtep),
                    str(x.local_vtep),
                    x.bd_id,
                    names[x.sw_if_index],
                    x.macs,
                    x.prefix_paths,
                    x.flood,
                    x.adopted,
                    x.label,
                    x.no_lsp,
                )
                for x in self.vapi.bgp_evpn_tunnel_dump(**kw)
            }
            m = {
                (
                    (x.vni, str(x.mac), "local ES", names[x.sw_if_index])
                    if x.on_local_es
                    else (x.vni, str(x.mac), str(x.vtep), x.label)
                )
                for x in self.vapi.bgp_evpn_mac_dump(**kw)
            }
            p = {
                (
                    x.l3vni,
                    str(x.prefix),
                    tuple(sorted((str(n.vtep), n.label) for n in x.next_hops)),
                    x.no_lsp,
                )
                for x in self.vapi.bgp_evpn_fib_prefix_dump(**kw)
            }
            return t, m, p

        every = cli("")
        self.assertEqual(api(), every)
        for v in vnis:
            want = tuple({x for x in s if x[0] == v} for s in every)
            self.assertEqual(cli(f"vni {v}"), want)
            self.assertEqual(api(vni=v), want)
            for d in self.vapi.bgp_evpn_vni_dump():
                if d.vni == v:
                    self.assertEqual(cli(f"bridge-domain {d.bd_id}"), want)
                    self.assertEqual(api(use_bd=True, bd_id=d.bd_id), want)
        self.assertEqual(cli("vni 987654"), (set(), set(), set()))
        self.assertEqual(api(vni=987654), (set(), set(), set()))
        return every


class Speaker:
    """One bgp_evpn_speaker.py process."""

    def __init__(self, ns, ip, asn, router_id, peer_as, log):
        self.ip, self.asn, self.peer_as = ip, asn, peer_as
        self.log = open(log, "w")
        self.proc = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                ns,
                sys.executable,
                "-I",
                SPEAKER,
                "--listen",
                ip,
                "--local-as",
                str(asn),
                "--router-id",
                router_id,
                "--peer-as",
                str(peer_as),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log,
            text=True,
            bufsize=1,
        )
        self._read(20)

    def _read(self, timeout):
        if not select.select([self.proc.stdout], [], [], timeout)[0]:
            raise RuntimeError(f"speaker {self.ip} did not answer")
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"speaker {self.ip} exited")
        return json.loads(line)

    def cmd(self, name, timeout=70, **fields):
        self.proc.stdin.write(json.dumps(dict(cmd=name, **fields)) + "\n")
        self.proc.stdin.flush()
        r = self._read(timeout)
        if not r.get("ok"):
            raise RuntimeError(f"speaker {self.ip} {name}: {r}")
        return r

    def add(self, prefix, **attrs):
        # An AS path of length 1 from the iBGP peer too, to compare equal
        path = [64998] if self.asn == self.peer_as else [self.asn]
        self.cmd(
            "ipv4",
            op="add",
            prefix=prefix,
            **{"nexthop": self.ip, "as_path": path, **attrs},
        )

    def withdraw(self, prefix):
        self.cmd("ipv4", op="del", prefix=prefix)

    def sessions(self):
        """Connections accepted from VPP so far (for up)."""
        return self.cmd("stats")["sessions"]

    def up(self, after=0):
        """Wait for an established session; after a reset, for a later one
        than connection number after (else the old one may still count)."""
        self.cmd("wait_established", timeout=60, after=after)

    def route(self, prefix):
        """What VPP currently tells this peer about a prefix, or None."""
        for r in self.cmd("received")["routes"]:
            if r["afi"] == "ipv4" and r["prefix"] == prefix:
                return r
        return None

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.log.close()


class MultiSpeakerTopology(SpeakerTopology):
    """Mixin: four speakers in one namespace, all peering with VPP (AS 65000),
    for tests where several peers announce the same IPv4 prefixes."""

    NS = "bgp_multi_ns"
    VPP_IP, VPP_AS = "10.39.39.1", 65000
    DIAG_CLI = ("show bgp rib", "show bgp peers", "show ip fib")
    PEERS = {
        "a": ("10.39.39.2", 65001, "1.1.1.2"),
        "b": ("10.39.39.3", 65002, "1.1.1.1"),
        "c": ("10.39.39.4", 65001, "1.1.1.3"),
        "d": ("10.39.39.5", 65000, "1.0.0.1"),
    }

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.s = {}
        cls.dyn_ips = set()
        cls.ns_made = False
        try:
            ns_create(cls, cls.NS)
            cls.ns_made = True
            netns = ["ip", "netns", "exec", cls.NS, "ip"]
            subprocess.run(netns + ["link", "set", "lo", "up"], check=True)
            cls.vapi.cli(
                f"create tap id 0 host-ns {cls.NS} host-if-name vpptap "
                f"host-ip4-addr {cls.PEERS['a'][0]}/24"
            )
            for n in [n for n in cls.PEERS if n != "a"]:
                subprocess.run(
                    netns + ["addr", "add", f"{cls.PEERS[n][0]}/24", "dev", "vpptap"],
                    check=True,
                )
            cls.vapi.cli(f"set interface ip address tap0 {cls.VPP_IP}/24")
            cls.vapi.cli("set interface state tap0 up")
            cls.vapi.cli("set logging class bgp level debug")
            cls.vapi.cli(f"bgp local-as {cls.VPP_AS}")
            cls.vapi.cli("bgp router-id 9.9.9.39")
            for n, (ip, asn, rid) in cls.PEERS.items():
                cls.s[n] = Speaker(
                    cls.NS,
                    ip,
                    asn,
                    rid,
                    cls.VPP_AS,
                    os.path.join(cls.tempdir, f"speaker-{n}.log"),
                )
                cls.vapi.cli(
                    f"bgp peer add remote {ip} remote-as {asn} "
                    "mode active hold-time 90"
                )
            # no filters in these tests (RFC 8212: test_bgp_rfc8212.py)
            cls.vapi.cli("bgp ebgp-requires-policy off")
            cls.vapi.cli("bgp enable")
            for sp in cls.s.values():
                cls.vapi.cli(f"bgp peer connect {sp.ip}")
            for sp in cls.s.values():
                sp.up()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for sp in cls.s.values():
            sp.stop()
        try:
            cls.vapi.cli("bgp disable")
        except Exception:
            pass
        if cls.ns_made:
            ns_delete(cls, cls.NS)
        super().tearDownClass()

    # ---- helpers ----------------------------------------------------------
    def dynamic(self, ip, asn, *settings, **cfg):
        """A speaker that is a dynamic neighbor of group DYN when it connects"""
        cli = self.vapi.cli
        # the address stays: the tests may use it again
        if ip not in self.dyn_ips:
            subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.NS,
                    "ip",
                    "addr",
                    "add",
                    f"{ip}/24",
                    "dev",
                    "vpptap",
                ],
                check=True,
            )
            self.dyn_ips.add(ip)
        f = Speaker(
            self.NS,
            ip,
            asn,
            "1.1.9." + ip.split(".")[-1],
            65000,
            os.path.join(self.tempdir, f"speaker-{ip}.log"),
        )

        def clean():
            f.stop()
            self.wait_for(
                lambda: ip not in cli("show bgp peers"),
                20,
                "dynamic neighbor not removed",
            )
            cli("bgp listen range 10.39.39.0/24 del")
            cli("bgp peer-group DYN del")

        if cfg:
            f.cmd("config", **cfg)
        cli(f"bgp peer-group DYN remote-as {asn}")
        for s in settings:
            cli(f"bgp peer-group DYN config {s}")
        cli("bgp listen range 10.39.39.0/24 peer-group DYN")
        self.addCleanup(clean)
        return f

    def paths(self, prefix):
        """{peer name: flags} of the prefix in "show bgp rib"."""
        names = {v[0]: k for k, v in self.PEERS.items()}
        out = {}
        for line in self.vapi.cli("show bgp rib").splitlines():
            f = line.split()
            if len(f) > 5 and f[0] == prefix and f[5] in names:
                out[names[f[5]]] = f[4]
        return out

    def active(self, prefix):
        """Next hops in the FIB, as peer names (or addresses)."""
        names = {v[0]: k for k, v in self.PEERS.items()}
        return {names.get(nh, nh) for nh in self.fib().get(prefix, ())}

    def expect(self, prefix, best, paths, msg=""):
        """The RIB holds exactly these paths; best alone is in the FIB."""

        def ok():
            have = self.paths(prefix)
            marked = {n for n, fl in have.items() if "B" in fl and "F" in fl}
            want = {best} if best else set()
            return (
                set(have) == set(paths)
                and marked == want
                and self.active(prefix) == want
            )

        self.wait_for(
            ok,
            20,
            f"{msg}: {prefix} should use {best} of "
            f"{sorted(paths)}; RIB {self.paths(prefix)}, "
            f"FIB {self.active(prefix)}",
        )

    def announce(self, prefix, names="abcd", **attrs):
        for n in names:
            self.addCleanup(self.s[n].withdraw, prefix)
            self.s[n].add(prefix, **attrs)

    def told(self, prefix, via):
        """Wait until peer n hears the prefix with AS path via[n] (None: not
        at all)."""

        def ok():
            for n, want in via.items():
                r = self.s[n].route(prefix)
                if (r and r["as_path"]) != want:
                    return False
            return True

        self.wait_for(
            ok,
            20,
            f"{prefix}: peers should hear {via}, have "
            f"{ {n: self.s[n].route(prefix) for n in via} }",
        )
