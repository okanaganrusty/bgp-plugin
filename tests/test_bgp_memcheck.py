#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Memory validation: no feature of the plugin leaks.

Five scripted peers, as in test_bgp_rfc (a 4-octet eBGP, b and c eBGP, d and
e iBGP). One round exercises every feature that allocates and frees again:
route-policy and the lists, aggregation, damping, RPKI-RTR and static ROAs,
BMP, MRAI, IPv6 unicast, local-as / remove-private-AS / confederation,
shutdown communication, graceful restart, session reset and peer
delete / add. Each round ends with nothing configured or announced.

After a warm-up round, VPP's allocation tracer records every allocation
that is still live, by call stack, while more rounds run:

  01 main heap   "memory-trace on main-heap", then "show memory main-heap
                 verbose"
  02 BGP heap    "bgp memory-trace on", then "show bgp memory trace"

The live allocations are listed after every round. A call stack through
the plugin whose live allocations grow in every round is a leak: the test
fails and prints the stacks (live state of a fixed size, such as the current
sessions, stays the same). Heap usage must not grow from round to round
either.

  BGP_MEMCHECK_ROUNDS   traced rounds per heap (default 4, at least 3)

Requirements: root (network namespaces) and python3.
"""

import os
import re
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

ROUNDS = max(3, int(os.environ.get("BGP_MEMCHECK_ROUNDS", "4")))
UNIT = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
V6 = {"vpp": "fd00:39::1", "b": "fd00:39::3", "c": "fd00:39::4", "d": "fd00:39::5"}
# Live allocations that are bounded by design, not leaks: the log ring keeps
# the last N messages, wherever they came from.
BOUNDED = ("vlib_log",)


def size(txt):
    v, u = txt
    return int(float(v) * UNIT[u.lower()])


def traces(text):
    """[(bytes, count, [frames])] from a heap's trace listing."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+0x[0-9a-f]+\s*$", line)
        if m:
            out.append((int(m[1]), int(m[2]), []))
        elif out and re.match(r"\s*#\d+", line):
            out[-1][2].append(line.strip())
    return out


class TestBGPMemcheck(MultiSpeakerTopology, VppTestCase):
    """Memory validation: allocation traces over feature churn"""

    NS = "bgp_mem_ns"
    PEERS = {
        "a": ("10.39.39.2", 4200000001, "1.1.1.2"),
        "b": ("10.39.39.3", 65002, "1.1.1.1"),
        "c": ("10.39.39.4", 65003, "1.1.1.3"),
        "d": ("10.39.39.5", 65000, "1.0.0.1"),
        "e": ("10.39.39.6", 65000, "1.0.0.2"),
    }
    DIAG_CLI = ("show bgp memory", "show bgp peers", "show bgp rpki", "show bgp bmp")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cli = cls.vapi.cli
            # Every route is logged at debug level: keep the log ring quiet
            cli("set logging class bgp level warn")
            cli(f"set interface ip address tap0 {V6['vpp']}/64")
            for n in "bcd":
                subprocess.run(
                    [
                        "ip",
                        "netns",
                        "exec",
                        cls.NS,
                        "ip",
                        "addr",
                        "add",
                        f"{V6[n]}/64",
                        "dev",
                        "vpptap",
                    ],
                    check=False,
                    capture_output=True,
                )
                sp = cls.s[n]
                cli(f"bgp peer ipv6-unicast {sp.ip} on")
                sp.cmd(
                    "config",
                    as4=True,
                    mp=["evpn", "ipv4", "ipv6"],
                    gr={"time": 120, "afis": ["ipv4"], "fwd": True},
                    eor=True,
                )
                sp.cmd("close")
                cli(f"bgp peer disable {sp.ip}")
                cli(f"bgp peer enable {sp.ip}")
                sp.up()
            # The stubs run for the whole class; VPP connects and goes away
            # every round.
            cls.s["c"].cmd("rtr_start", port=3323, vrps=[["100.97.0.0", 16, 24, 65002]])
            cls.s["e"].cmd("bmp_start", port=1790)
        except Exception:
            cls.tearDownClass()
            raise

    def setUp(self):
        super().setUp()
        for s in self.s.values():
            s.up()

    def tearDown(self):
        # What a failed round left: no routes, nothing configured
        cli = self.vapi.cli
        for x in (
            "bgp ipv4-unicast aggregate 100.94.0.0/16 del",
            "bgp ipv4-unicast dampening off",
            f"bgp rpki cache {self.s['c'].ip} del",
            "bgp rpki roa 100.98.0.0/16 max-length 24 origin-as 65099 " "del",
            "bgp rpki reject-invalid off",
            f"bgp bmp station {self.s['e'].ip} del",
            f"bgp peer mrai {self.s['c'].ip} 0",
            f"bgp peer local-as {self.s['c'].ip} none",
            f"bgp peer remove-private-as {self.s['c'].ip} off",
            "bgp confederation peers 65010 del",
            "bgp confederation identifier none",
            f"bgp peer filter {self.s['b'].ip} in route-policy none",
            f"bgp peer filter {self.s['c'].ip} out route-policy none",
            f"bgp peer filter {self.s['c'].ip} in prefix-list none",
            f"bgp peer filter {self.s['d'].ip} out community-list none",
            "bgp route-policy RI del",
            "bgp route-policy RO del",
            "bgp as-path-list AL del",
            "bgp community-list CL del",
            "bgp prefix-list PL del",
        ):
            try:
                cli(x)
            except Exception:
                pass
        for n, sp in self.s.items():
            sp.cmd("withdraw_all", timeout=120)
            if "Established" not in self.peer_row(sp.ip):
                try:
                    self.bounce(sp, f"bgp peer disable {sp.ip}")
                except Exception:
                    pass
        try:
            self.wait_for(lambda: self.n_paths() == 0, 60, "routes left")
        finally:
            super().tearDown()

    # ---- state --------------------------------------------------------------
    def memory(self):
        """(BGP heap used, main heap used) in bytes."""
        b = self.vapi.cli("show bgp memory")
        m = self.vapi.cli("show memory main-heap")
        return (
            size(re.search(r"Used\s*:\s*([\d.]+)([kmg]?)", b, re.I).groups()),
            size(re.search(r"used: ([\d.]+)([kmg]?)", m, re.I).groups()),
        )

    def n_paths(self):
        t = self.vapi.cli("show bgp limits")
        return int(re.search(r"IPv4 unicast: (\d+) paths stored", t)[1])

    def peer_row(self, ip):
        for line in self.vapi.cli("show bgp peers").splitlines():
            if line.split()[:1] == [ip]:
                return line
        return ""

    def bounce(self, sp, *pre):
        """Run the CLI commands pre, then bring sp's session back."""
        for c in pre:
            self.vapi.cli(c)
        self.vapi.cli(f"bgp peer enable {sp.ip}")
        self.vapi.cli(f"bgp peer connect {sp.ip}")
        sp.up()

    # ---- one round of every feature ------------------------------------------
    def round(self, i):
        cli = self.vapi.cli
        a, b, c, d, e = (self.s[n] for n in "abcde")
        blk = dict(base="100.94.0.0", start=0, count=200)

        # Bulk routes, and an implicit replace of half of them
        b.cmd("ipv4s", op="add", nexthop=b.ip, as_path=[65002], **blk)
        a.cmd("ipv4s", op="add", nexthop=a.ip, **blk)
        self.wait_for(lambda: self.n_paths() == 400, 60, "bulk routes")
        b.cmd(
            "ipv4s",
            op="add",
            nexthop=b.ip,
            as_path=[65002, 65010],
            base="100.94.0.0",
            start=0,
            count=100,
        )

        # Lists and route-policies, attached in and out, then removed
        for x in (
            "bgp prefix-list PL seq 10 permit 100.94.0.0/16 le 32",
            "bgp community-list CL seq 10 permit 65002:1",
            "bgp as-path-list AL seq 10 permit 65002$",
            "bgp route-policy RI seq 10 permit match prefix-list PL "
            "set local-pref 200 set community add 65000:7",
            "bgp route-policy RI seq 20 deny match community-list CL",
            "bgp route-policy RI seq 30 permit set community add "
            "65000:8 set community delete 65002:9",
            "bgp route-policy RO seq 10 permit match as-path-list AL "
            "set as-path prepend 65000 2 set med 5 "
            "set next-hop self",
            f"bgp peer filter {b.ip} in route-policy RI",
            f"bgp peer filter {c.ip} out route-policy RO",
            f"bgp peer filter {c.ip} in prefix-list PL",
            f"bgp peer filter {d.ip} out community-list CL",
        ):
            cli(x)
        b.add("100.85.1.0/24", as_path=[65002], communities=["65002:1"])
        b.add("100.85.2.0/24", as_path=[65002])
        self.wait_for(lambda: c.route("100.85.2.0/24"), 20, "policy route")
        cli("show bgp policy")
        cli(f"clear bgp soft {c.ip} outbound")
        cli(f"show bgp routes advertised to {c.ip} ipv4-unicast")
        for x in ("on", "off"):
            cli(f"bgp peer set {d.ip} next-hop-self {x}")
        for x in (
            f"bgp peer filter {b.ip} in route-policy none",
            f"bgp peer filter {c.ip} out route-policy none",
            f"bgp peer filter {c.ip} in prefix-list none",
            f"bgp peer filter {d.ip} out community-list none",
            "bgp route-policy RI del",
            "bgp route-policy RO del",
            "bgp as-path-list AL del",
            "bgp community-list CL del",
            "bgp prefix-list PL del",
        ):
            cli(x)

        # Aggregation, summary-only
        cli("bgp ipv4-unicast aggregate 100.94.0.0/16 summary-only")
        self.wait_for(lambda: c.route("100.94.0.0/16"), 20, "aggregate")
        cli("show bgp aggregates")
        cli("bgp ipv4-unicast aggregate 100.94.0.0/16 del")

        # Damping: flaps and attribute changes from eBGP b
        cli(
            "bgp ipv4-unicast dampening half-life 6 reuse 750 suppress 2000 "
            "max-suppress 60"
        )
        for k in range(3):
            b.add("100.96.1.0/24", as_path=[65002])
            self.wait_for(lambda: "b" in self.paths("100.96.1.0/24"), 10, "b")
            b.withdraw("100.96.1.0/24")
            self.wait_for(
                lambda: "b" not in self.paths("100.96.1.0/24"), 10, "withdrawn"
            )
            b.add("100.96.2.0/24", as_path=[65002] + [65100] * (k + 1))
        cli("show bgp dampening")
        cli("clear bgp dampening")
        cli("bgp ipv4-unicast dampening off")

        # RPKI: cache (with a Serial Notify), static ROA, reject-invalid
        c.cmd("rtr_set", vrps=[["100.97.0.0", 16, 24, 65002]])
        cli(f"bgp rpki cache {c.ip} port 3323")
        self.wait_for(lambda: "RPKI: 1 VRPs" in cli("show bgp rpki"), 20, "VRPs")
        b.add("100.97.1.0/24", as_path=[65002])
        b.add("100.97.2.0/24", as_path=[65002, 65010])
        c.cmd(
            "rtr_set",
            vrps=[["100.97.0.0", 16, 24, 65002], ["100.97.2.0", 24, 24, 65010]],
        )
        self.wait_for(
            lambda: "RPKI: 2 VRPs" in cli("show bgp rpki"), 20, "Serial Notify"
        )
        cli("bgp rpki roa 100.98.0.0/16 max-length 24 origin-as 65099")
        cli("bgp rpki reject-invalid on")
        cli("show bgp rpki vrps")
        cli("bgp rpki reject-invalid off")
        cli("bgp rpki roa 100.98.0.0/16 max-length 24 origin-as 65099 del")
        cli(f"bgp rpki cache {c.ip} del")

        # BMP: table dump, route monitoring, peer down / up, termination
        e.cmd("bmp_clear")
        cli(f"bgp bmp station {e.ip} port 1790 retry 2")
        self.wait_for(
            lambda: any(m.get("eor") for m in e.cmd("bmp_received")["messages"]),
            20,
            "BMP table dump",
        )
        b.add("100.99.1.0/24", as_path=[65002])
        b.withdraw("100.99.1.0/24")
        cli(f"clear bgp session {c.ip}")
        c.up()
        cli(f"bgp bmp station {e.ip} del")

        # MRAI: changes within the interval are held back
        cli(f"bgp peer mrai {c.ip} 2")
        for k in range(3):
            b.add("100.95.1.0/24", as_path=[65002, k])
        time.sleep(2.5)
        b.withdraw("100.95.1.0/24")
        cli(f"bgp peer mrai {c.ip} 0")

        # IPv6 unicast
        for k in range(20):
            b.cmd(
                "ipv6",
                op="add",
                prefix=f"2001:db8:{k}::/48",
                nexthop=V6["b"],
                as_path=[65002],
            )
        self.wait_for(
            lambda: "20 prefix(es)" in cli("show bgp ipv6"), 20, "IPv6 routes"
        )
        for k in range(20):
            b.cmd("ipv6", op="del", prefix=f"2001:db8:{k}::/48")
        self.wait_for(
            lambda: "0 path(s)" in cli("show bgp ipv6"), 20, "IPv6 routes withdrawn"
        )

        # Output AS path options and confederation (take effect on a reset)
        self.bounce(
            c,
            f"bgp peer local-as {c.ip} 65100 dual-as " "prepend-inbound",
            f"bgp peer remove-private-as {c.ip} all",
            "bgp confederation identifier 65500",
            "bgp confederation peers 65010",
            f"bgp peer disable {c.ip}",
        )
        self.bounce(
            c,
            f"bgp peer local-as {c.ip} none",
            f"bgp peer remove-private-as {c.ip} off",
            "bgp confederation peers 65010 del",
            "bgp confederation identifier none",
            f"bgp peer disable {c.ip}",
        )

        # Shutdown communication, both ways
        self.bounce(b, f'bgp peer disable {b.ip} message "round {i}"')
        d.cmd("notify", code=6, subcode=2, message="bye")
        cli(f"bgp peer connect {d.ip}")
        d.up()

        # Graceful restart: b goes away without a NOTIFICATION, routes stale
        b.cmd("close")
        self.wait_for(
            lambda: "Established" not in self.peer_row(b.ip), 10, "b still up"
        )
        cli(f"bgp peer connect {b.ip}")
        b.up()

        # Peer deleted and added again with routes loaded
        asn = self.PEERS["a"][1]
        cli(f"bgp peer delete {a.ip}")
        cli(f"bgp peer add remote {a.ip} remote-as {asn} mode active " "hold-time 90")
        cli(f"bgp peer connect {a.ip}")
        a.up()

        # Static routes: added while the peer has them, and both ways off
        st = f"count 500 100.98.0.0/32 via {b.ip}"
        cli(f"bgp peer redistribute {b.ip} static")
        cli(f"ip route add {st}")
        self.wait_for(lambda: b.route("100.98.1.243/32"), 20, "static routes not sent")
        if i % 2:
            cli(f"bgp peer redistribute {b.ip} static no")
        cli(f"ip route del {st}")
        self.wait_for(
            lambda: not b.route("100.98.1.243/32"), 20, "static routes not withdrawn"
        )
        if not i % 2:
            cli(f"bgp peer redistribute {b.ip} static no")

        # Connected routes: an address added and removed while b has them
        ifc = cli("create loopback interface").strip()
        cli(f"bgp peer redistribute {b.ip} connected")
        for k in range(20):
            cli(f"set interface ip address {ifc} 100.99.{k}.1/24")
        self.wait_for(
            lambda: b.route("100.99.19.0/24"), 20, "connected routes not sent"
        )
        if i % 2:
            cli(f"bgp peer redistribute {b.ip} connected no")
        cli(f"loopback delete-interface intfc {ifc}")
        self.wait_for(
            lambda: not b.route("100.99.19.0/24"), 20, "connected routes not withdrawn"
        )
        cli(f"bgp peer redistribute {b.ip} connected no")

        # EVPN routes looked up, by CLI and API; announced twice
        cli("bgp l2vpn evpn vni 9400 bd 940")
        evpn = [
            dict(
                type=2,
                mac=f"02:00:00:94:00:{k:02x}",
                ip="10.94.0.1",
                vtep="9.94.0.1",
                vni=9400,
                rts=["65000:9400"],
            )
            for k in range(20)
        ] + [dict(type=3, vtep="9.94.0.1", vni=9400, rts=["65000:9400"])]
        for r in evpn:
            b.cmd("route", op="add", **r)
        for _ in range(2):
            cli("bgp l2vpn evpn announce bd 940")
        self.wait_for(
            lambda: " 20 path(s)" in cli("show bgp l2vpn evpn paths ip 10.94.0.1"),
            20,
            "EVPN routes not received",
        )
        cli("show bgp l2vpn evpn paths multicast")
        self.assertEqual(
            len(
                self.vapi.bgp_evpn_route_dump(
                    mac="00:00:00:00:00:00", vni=9400, peer="0.0.0.0"
                )
            ),
            22,
        )
        for r in evpn:
            b.cmd("route", op="del", **r)
        cli("bgp l2vpn evpn vni 9400 bd 940 del")
        self.wait_for(
            lambda: " 0 path(s)" in cli("show bgp l2vpn evpn paths ip 10.94.0.1"),
            20,
            "EVPN routes not withdrawn",
        )

        # EVPN over MPLS: labels, tunnels (path extensions), labelled Type 5
        # paths; routes that change VNI; the encapsulation switched under them
        for bd in (941, 942):
            self.vapi.bridge_domain_add_del_v2(
                bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
        cli("bgp l2vpn evpn vni 9401 bd 941 encap mpls")
        cli("ip table add 94")
        bvi = cli("create loopback interface").strip()
        cli(f"set interface ip table {bvi} 94")
        cli(f"set interface l2 bridge {bvi} 942 bvi")
        cli(f"bgp l2vpn evpn l3vni 9402 bd 942 bvi {bvi} encap mpls label 9402")
        mpls = (
            [
                dict(
                    type=2,
                    mac=f"02:00:00:95:00:{k:02x}",
                    vni=9401,
                    label=2000 + k % 4,
                    vtep="9.95.0.1",
                    rts=["65000:9401"],
                )
                for k in range(20)
            ]
            + [dict(type=3, vtep="9.95.0.1", vni=9401, label=3000, rts=["65000:9401"])]
            + [
                dict(
                    type=5,
                    vtep=f"9.95.0.{k}",
                    vni=9402,
                    label=4000 + k,
                    prefix="10.95.0.0/24",
                    rd=f"9.95.0.{k}:1",
                    rts=["65000:9402"],
                )
                for k in (1, 2)
            ]
        )
        for r in mpls:
            b.cmd("route", op="add", **r)

        def dp():
            return cli("show bgp l2vpn evpn dataplane")

        self.wait_for(
            lambda: dp().count("mac 02:00:00:95") == 20
            and "mpls label 3000" in dp()
            and "mpls label 4002" in dp(),
            20,
            "MPLS state not programmed",
        )
        for e in ("encap vxlan", "encap mpls label 9401"):
            cli(f"bgp l2vpn evpn vni 9401 bd 941 {e}")
            cli("show bgp l2vpn evpn rib")
        self.wait_for(
            lambda: dp().count("mac 02:00:00:95") == 20, 20, "MPLS state not back"
        )
        for r in mpls:
            b.cmd("route", op="del", **r)
        cli("bgp l2vpn evpn vni 9401 bd 941 del")
        cli(f"bgp l2vpn evpn l3vni 9402 bd 942 bvi {bvi} del")
        self.wait_for(
            lambda: "mpls" not in dp() and "MPLS" not in dp(), 20, "MPLS state left"
        )
        cli(f"loopback delete-interface intfc {bvi}")
        cli("ip table del 94")
        for bd in (941, 942):
            self.vapi.bridge_domain_add_del_v2(bd_id=bd, is_add=0)
        self.vapi.bgp_family_dump()

        # The same objects by API: names, communities, errors, dumps
        self.api_round(b.ip)

        # Everything withdrawn
        b.cmd("ipv4s", op="del", **blk)
        a.cmd("ipv4s", op="del", **blk)
        b.cmd("ipv4s", op="del", base="100.94.0.0", start=0, count=100)
        for p in (
            "100.85.1.0/24",
            "100.85.2.0/24",
            "100.96.1.0/24",
            "100.96.2.0/24",
            "100.97.1.0/24",
            "100.97.2.0/24",
        ):
            b.withdraw(p)
        self.wait_for(lambda: self.n_paths() == 0, 60, f"round {i}: routes left")
        for x in (
            "show bgp",
            "show bgp peers",
            "show bgp rib",
            "show bgp ipv6",
            "show bgp rpki",
            "show bgp bmp",
            "show bgp confederation",
        ):
            cli(x)

    def api_round(self, ip):
        v = self.vapi
        bad = v.assert_negative_api_retval
        v.bgp_prefix_list_entry_add_del(
            is_add=1, name="MPL", seq=1, permit=1, prefix="10.0.0.0/8"
        )
        for _ in range(2):  # the second one replaces the first
            v.bgp_community_list_entry_add_del(
                is_add=1,
                name="MCL",
                seq=1,
                permit=1,
                n_communities=2,
                communities=[1, 2],
            )
            v.bgp_as_path_list_entry_add_del(
                is_add=1, name="MAL", seq=1, permit=1, regex="^65001_"
            )
            v.bgp_route_policy_entry_add_del(
                is_add=1,
                entry=dict(
                    name="MRP",
                    seq=1,
                    permit=1,
                    match_prefix_list="MPL",
                    match_community_list="MCL",
                    match_as_path_list="MAL",
                    n_communities=2,
                    communities=[
                        dict(community=1, remove=0),
                        dict(community=2, remove=1),
                    ],
                ),
            )
        with bad():
            v.bgp_community_list_entry_add_del(
                is_add=0, name="NO", seq=1, n_communities=1, communities=[1]
            )
        with bad():
            v.bgp_route_policy_entry_add_del(
                is_add=0,
                entry=dict(
                    name="NO",
                    seq=1,
                    match_prefix_list="MPL",
                    n_communities=1,
                    communities=[dict(community=1, remove=0)],
                ),
            )
        with bad():
            v.bgp_as_path_list_entry_add_del(is_add=1, name="MAL", seq=2, regex="(")
        for t, n in ((0, "MPL"), (1, "MCL"), (3, "MRP")):
            for inbound in (0, 1):
                v.bgp_peer_set_filter(remote_addr=ip, inbound=inbound, type=t, name=n)
                v.bgp_peer_set_filter(remote_addr=ip, inbound=inbound, type=t)
        for d in (
            "prefix_list_entry",
            "community_list_entry",
            "as_path_list_entry",
            "route_policy_entry",
            "prefix",
            "ipv4_aggregate",
            "rpki_cache",
            "rpki_roa",
            "bmp_station",
        ):
            getattr(v, f"bgp_{d}_dump")()
        v.bgp_peer_config_dump(remote_addr="0.0.0.0")
        v.bgp_get_config()
        v.bgp_peer_dump()
        for t, n in ((0, "MPL"), (1, "MCL"), (2, "MAL"), (3, "MRP")):
            v.bgp_policy_del(type=t, name=n)

    # ---- the checks -----------------------------------------------------------
    def churn(self, on, show, off, heap):
        """A warm-up round, then ROUNDS traced rounds, the live allocations
        listed after each. Returns the call stacks through the plugin whose
        live allocations grew in every round: live state of a fixed size
        (sessions, stats entries, configured names) does not, a leak does."""
        self.round(0)
        used = [self.memory()]
        snaps = []
        self.vapi.cli(on)
        try:
            for i in range(1, ROUNDS + 1):
                self.round(i)
                time.sleep(1)
                used.append(self.memory())
                text = self.vapi.cli(show)
                snaps.append({tuple(t[2]): t for t in traces(text)})
                self.logger.info(
                    f"{heap} round {i}: BGP heap {used[-1][0]}, "
                    f"main heap {used[-1][1]}, "
                    f"{len(snaps[-1])} live call stacks"
                )
        finally:
            self.vapi.cli(off)
        self.n_live = len(snaps[-1])
        self.logger.info(f"{heap} trace listing (head):\n{text[:4000]}")
        leaks = []
        for k, t in snaps[-1].items():
            if not any("bgp" in f for f in k) or any(
                b in f for f in k for b in BOUNDED
            ):
                # Outside the plugin (or bounded): shown when it grows, to
                # account for the heap growth, never a failure
                counts = [s[k][1] if k in s else 0 for s in snaps]
                if all(b > a for a, b in zip(counts, counts[1:])):
                    self.logger.info(
                        f"  not the plugin, grows: {t[0]} B, "
                        f"live by round {counts}:\n    " + "\n    ".join(k[:12])
                    )
                continue
            counts = [s[k][1] if k in s else 0 for s in snaps]
            grew = all(b > a for a, b in zip(counts, counts[1:]))
            self.logger.info(
                f"  {t[0]} B, live by round {counts}"
                f"{' GROWS' if grew else ''}:\n    " + "\n    ".join(k[:8])
            )
            if grew:
                leaks.append((t[0], t[1], list(k), counts))
        return leaks, used

    def report(self, leaks, used, heap, idx, limit):
        msg = "\n".join(
            f"{t[0]} bytes in {t[1]} allocations (live by "
            f"round {t[3]}):\n    " + "\n    ".join(t[2][:10])
            for t in leaks
        )
        self.assertFalse(
            leaks,
            f"{heap}: allocations left by every round " f"({ROUNDS} rounds):\n{msg}",
        )
        grew = used[-1][idx] - used[1][idx]
        self.assertLess(
            grew,
            limit,
            f"{heap} grew {grew} bytes from round 1 " f"to {ROUNDS}: {used}",
        )

    def test_01_main_heap(self):
        """Feature churn leaves no allocations in the main heap."""
        leaks, used = self.churn(
            "memory-trace on main-heap",
            "show memory main-heap verbose",
            "memory-trace off main-heap",
            "main heap",
        )
        # VPP's own work always leaves something live: nothing at all means
        # the tracer got no stack frames, and the check above saw nothing
        self.assertTrue(
            self.n_live, "memory-trace recorded nothing (VPP " "without stack frames?)"
        )
        self.report(leaks, used, "main heap", 1, 2 << 20)

    def test_02_bgp_heap(self):
        """Feature churn leaves no allocations in the BGP heap."""
        leaks, used = self.churn(
            "bgp memory-trace on",
            "show bgp memory trace",
            "bgp memory-trace off",
            "BGP heap",
        )
        self.report(leaks, used, "BGP heap", 0, 64 << 10)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
