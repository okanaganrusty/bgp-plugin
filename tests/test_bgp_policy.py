#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Which IPv4 unicast routes are used, announced, and with which next hop.

Five scripted peers (bgp_test_lib.MultiSpeakerTopology), VPP in AS 65000:
a and c in AS 65001, b in AS 65002, d and e iBGP.

  01-02  best path against a model of RFC 4271 9.1.2.2, random attributes
  03-04  prefix-lists against a model, random entries, in and out
  05-07  an outbound prefix-list on every kind of route; filters and best
         path; all filters of a direction together
  08-12  next hops: next-hop-self on a live session, route-policy
         "set next-hop" out and in, invalid ones
  13-15  LOCAL_PREF 0, LLGR_STALE through a policy, clear bgp soft outbound
  16     confederation paths in best path, AS-path lists and prepending
  17     IPv6 best path: MED does not depend on the order of arrival
  18     an AS_SET counts as 1 in the AS path length

Requirements: root (network namespaces) and python3.
"""

import ipaddress
import itertools
import os
import random
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from vpp_papi_exceptions import CliFailedCommandError  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402

SEED = int(os.getenv("BGP_POLICY_SEED", "4271"))


class TestBGPPolicy(MultiSpeakerTopology, VppTestCase):
    """Best path, route filters and next hops, IPv4 unicast"""

    NS = "bgp_policy_ns"
    PEERS = {
        "a": ("10.39.39.2", 65001, "1.1.1.2"),
        "b": ("10.39.39.3", 65002, "1.1.1.1"),
        "c": ("10.39.39.4", 65001, "1.1.1.3"),
        "d": ("10.39.39.5", 65000, "1.0.0.1"),
        "e": ("10.39.39.6", 65000, "1.0.0.2"),
    }
    V6 = {"vpp": "fd00:39::1", "a": "fd00:39::2", "b": "fd00:39::3", "c": "fd00:39::4"}

    # ---- helpers ------------------------------------------------------------
    def ip(self, n):
        return self.PEERS[n][0]

    def cli(self, *cmds, undo=()):
        for c in undo:
            self.addCleanup(self.vapi.cli, c)
        for c in cmds:
            out = self.vapi.cli(c)
        return out

    def filter(self, n, way, kind, name):
        self.cli(
            f"bgp peer filter {self.ip(n)} {way} {kind} {name}",
            undo=[f"bgp peer filter {self.ip(n)} {way} {kind} none"],
        )

    def rib(self):
        """{prefix: {peer: flags}}"""
        names = {v[0]: k for k, v in self.PEERS.items()}
        out = {}
        for line in self.vapi.cli("show bgp rib").splitlines():
            f = line.split()
            if len(f) > 5 and f[5] in names:
                out.setdefault(f[0], {})[names[f[5]]] = f[4]
        return out

    def heard(self, n):
        """{prefix: route}: the IPv4 routes the peer has from VPP"""
        return {
            r["prefix"]: r
            for r in self.s[n].cmd("received")["routes"]
            if r["afi"] == "ipv4"
        }

    def hears(self, n, want, among, msg=""):
        """Of the prefixes in among, the peer has exactly those in want"""
        self.wait_for(
            lambda: set(self.heard(n)) & set(among) == set(want),
            20,
            f"{msg}: {n} should have {sorted(want)}, has "
            f"{sorted(set(self.heard(n)) & set(among))}",
        )

    def nh(self, n, prefix, want, msg=""):
        """The peer has the prefix with that next hop, and "show bgp routes
        advertised to" says so."""
        self.wait_for(
            lambda: self.heard(n)[prefix]["nexthop"] == want,
            20,
            f"{msg}: {n} should have {prefix} via {want}: "
            f"{self.heard(n).get(prefix)}",
        )
        out = self.vapi.cli(
            f"show bgp routes advertised to {self.ip(n)} " "ipv4-unicast"
        )
        line = [x for x in out.splitlines() if x.startswith(f"  {prefix} ")]
        self.assertEqual(len(line), 1, out)
        self.assertIn(f" {want} ", line[0] + " ", f"{msg}: shown")

    # ---- best path ------------------------------------------------------------
    def model_best(self, paths):
        """RFC 4271 9.1.2.2 by elimination. paths: {peer: attributes}"""
        left = dict(paths)

        def keep(key):
            best = min(key(n, a) for n, a in left.items())
            for n in [n for n, a in left.items() if key(n, a) != best]:
                del left[n]

        if not left:
            return None
        ibgp = {n: self.PEERS[n][1] == self.VPP_AS for n in left}
        keep(lambda n, a: -(a["local_pref"] if ibgp[n] else 100))
        keep(lambda n, a: len(a["as_path"]))
        keep(lambda n, a: a["origin"])
        low = {}  # MED: within one neighbouring AS
        for a in left.values():
            low[a["as_path"][0]] = min(a["med"], low.get(a["as_path"][0], a["med"]))
        for n in [n for n, a in left.items() if a["med"] > low[a["as_path"][0]]]:
            del left[n]
        keep(lambda n, a: ibgp[n])
        keep(lambda n, a: ipaddress.ip_address(self.PEERS[n][2]))
        keep(lambda n, a: ipaddress.ip_address(self.PEERS[n][0]))
        self.assertEqual(len(left), 1)
        return next(iter(left))

    def random_attrs(self, rnd, n):
        asn = self.PEERS[n][1]
        first = asn if asn != self.VPP_AS else rnd.choice((65001, 65002))
        return {
            "as_path": [first] + [65100] * rnd.randint(0, 1),
            "origin": rnd.choice((0, 0, 0, 2)),
            "med": rnd.choice((0, 10, 20)),
            "local_pref": rnd.choice((100, 100, 100, 50, 200, 0)),
        }

    def check_model(self, state, msg):
        want = {p: self.model_best(v) for p, v in state.items()}
        names = {self.ip(n): n for n in self.PEERS}

        def diff():
            rib, fib, bad = self.rib(), self.fib(), []
            heard = {n: self.heard(n) for n in self.PEERS}
            for p, best in want.items():
                have = rib.get(p, {})
                got = {n for n, fl in have.items() if "B" in fl}
                active = {names.get(x, x) for x in fib.get(p, ())}
                exp = {best} if best else set()
                if set(have) != set(state[p]) or got != exp or active != exp:
                    bad.append((p, f"want {best}", have, active, state[p]))
                    continue
                for n in self.PEERS:
                    # Not back to the peer, and not from iBGP to iBGP
                    tell = best and n != best and not (best in "de" and n in "de")
                    r = heard[n].get(p)
                    path = state[p][best]["as_path"] if tell else None
                    if tell and n not in "de":
                        path = [self.VPP_AS] + path
                    if (r and r["as_path"]) != path:
                        bad.append((p, f"{n} should hear {path}", r))
            return bad

        try:
            self.wait_for(lambda: not diff(), 30, msg)
        except AssertionError:
            self.fail(f"{msg} (seed {SEED}): {diff()[:5]}")

    def test_01_best_path_random(self):
        """40 prefixes with random attributes from up to five peers, changed
        and withdrawn at random: best path, FIB and what every peer is told
        agree with a model of the decision process after each round."""
        rnd = random.Random(SEED)
        prefixes = [f"100.160.{i}.0/24" for i in range(40)]
        state = {p: {} for p in prefixes}
        self.addCleanup(lambda: [self.s[n].cmd("withdraw_all") for n in self.PEERS])
        for rnd_no in range(5):
            work = [(p, n) for p in prefixes for n in self.PEERS]
            rnd.shuffle(work)
            for p, n in work:
                x = rnd.random()
                if rnd_no and x < 0.5:
                    continue
                if n in state[p] and x > 0.8:
                    self.s[n].withdraw(p)
                    del state[p][n]
                else:
                    state[p][n] = self.random_attrs(rnd, n)
                    self.s[n].add(p, **state[p][n])
            self.check_model(state, f"round {rnd_no}")

    def test_02_best_path_order(self):
        """The MED trap: three paths where comparing pair by pair gives a
        different winner for each order of arrival. Every order ends the
        same."""
        attrs = {"a": {"med": 20}, "b": {"med": 0}, "c": {"med": 10}}
        for i, order in enumerate(itertools.permutations("abc")):
            p = f"100.161.{i}.0/24"
            for n in order:
                self.announce(p, names=n, **attrs[n])
            self.expect(p, "b", "abc", f"order {order}")
        for i in range(6):  # without b: the lower MED, not router-id
            self.s["b"].withdraw(f"100.161.{i}.0/24")
        for i in range(6):
            self.expect(f"100.161.{i}.0/24", "c", "ac", "b gone")

    def test_18_as_set_length(self):
        """An AS_SET counts as 1 in the path length, whatever its size
        (RFC 4271 9.1.2.2)."""
        p, q = "100.181.1.0/24", "100.181.2.0/24"
        # b wins a tie on the router-id; its AS_SET makes its path longer
        self.announce(p, names="a", as_path=[65001, 65100])
        self.announce(p, names="b", as_path=[65002, 65100, [65101]])
        self.expect(p, "a", "ab", "AS_SET not counted")
        self.announce(q, names="a", as_path=[65001, 65100, 65101, 65102])
        self.announce(q, names="b", as_path=[65002, 65100, [65101, 65102, 65103]])
        self.expect(q, "b", "ab", "AS_SET counted by its members")

    # ---- prefix-lists -----------------------------------------------------------
    def random_list(self, rnd, prefixes):
        """[(seq, permit, network, ge, le)]"""
        out = []
        for seq in rnd.sample(range(1, 100), rnd.randint(1, 6)):
            net = ipaddress.ip_network(rnd.choice(prefixes))
            net = (
                net.supernet(new_prefix=rnd.choice((0, 8, 12, 16, 20, net.prefixlen)))
                if net.prefixlen > 20
                else net
            )
            ge = rnd.choice((0, 0, rnd.randint(max(1, net.prefixlen), 32)))
            le = rnd.choice((0, rnd.randint(max(1, net.prefixlen, ge), 32)))
            out.append((seq, rnd.random() < 0.7, net, ge, le))
        return out

    @staticmethod
    def model_permits(entries, prefix):
        net = ipaddress.ip_network(prefix)
        for _, permit, e, ge, le in sorted(entries, key=lambda x: x[0]):
            if not net.subnet_of(e):
                continue
            lo = ge or e.prefixlen
            hi = le or (32 if ge else e.prefixlen)
            if lo <= net.prefixlen <= hi:
                return permit
        return False  # no entry: denied

    @staticmethod
    def list_cmds(name, entries):
        return [
            f"bgp prefix-list {name} seq {s} "
            f"{'permit' if ok else 'deny'} {net}"
            + (f" ge {ge}" if ge else "")
            + (f" le {le}" if le else "")
            for s, ok, net, ge, le in entries
        ]

    def filter_prefixes(self, rnd, base):
        nets = set()
        while len(nets) < 30:
            x = ipaddress.ip_address(base) + rnd.getrandbits(17)
            nets.add(
                str(
                    ipaddress.ip_network(
                        (x, rnd.choice((18, 20, 22, 24, 24, 28, 32))), strict=False
                    )
                )
            )
        return sorted(nets)

    def test_03_prefix_list_out_random(self):
        """Random prefix-lists (ge, le, order, default deny), replaced while
        attached: the peer has exactly the routes a model permits; another
        peer has them all."""
        rnd = random.Random(SEED + 3)
        ps = self.filter_prefixes(rnd, "100.162.0.0")
        for p in ps:
            self.announce(p, names="a")
        self.hears("c", ps, ps, "unfiltered")
        self.addCleanup(self.vapi.cli, "bgp prefix-list RND del")
        for i in range(12):
            entries = self.random_list(rnd, ps)
            if i:
                self.cli("bgp prefix-list RND del")
            self.cli(*self.list_cmds("RND", entries))
            if not i:
                self.filter("b", "out", "prefix-list", "RND")
            self.hears(
                "b",
                [p for p in ps if self.model_permits(entries, p)],
                ps,
                f"seed {SEED}, list {i}: {entries}",
            )
        self.hears("c", ps, ps, "other peer")

    def test_04_prefix_list_in_random(self):
        """The same inbound: only permitted routes reach the RIB."""
        rnd = random.Random(SEED + 4)
        ps = self.filter_prefixes(rnd, "100.164.0.0")
        for p in ps:
            self.announce(p, names="b")
        self.addCleanup(self.vapi.cli, "bgp prefix-list RNI del")
        for i in range(8):
            entries = self.random_list(rnd, ps)
            self.cli(f"bgp peer filter {self.ip('b')} in prefix-list none")
            if i:
                self.cli("bgp prefix-list RNI del")
            self.cli(*self.list_cmds("RNI", entries))
            self.filter("b", "in", "prefix-list", "RNI")
            # d hears all that is accepted from b
            self.hears(
                "d",
                [p for p in ps if self.model_permits(entries, p)],
                ps,
                f"seed {SEED}, list {i}: {entries}",
            )

    # ---- what is announced ----------------------------------------------------
    def test_05_choose_what_to_announce(self):
        """An outbound prefix-list chooses among every kind of route: learned,
        our own, a redistributed static route and an aggregate. A changed
        list is applied at once to each of them."""
        kinds = {
            "learned": "100.166.{}.0/24",
            "own": "100.167.{}.0/24",
            "static": "100.168.{}.0/24",
        }
        agg = {1: "100.169.0.0/17", 2: "100.169.128.0/17"}
        part = {1: "100.169.1.0/24", 2: "100.169.129.0/24"}
        every = [v.format(i) for v in kinds.values() for i in (1, 2)] + list(
            agg.values()
        )
        for n in "bc":
            self.cli(
                f"bgp peer redistribute {self.ip(n)} static",
                undo=[f"bgp peer redistribute {self.ip(n)} static no"],
            )
        for i in (1, 2):
            self.announce(kinds["learned"].format(i), names="a")
            self.announce(part[i], names="a")
            own, st = kinds["own"].format(i), kinds["static"].format(i)
            self.vapi.bgp_prefix_add_del(is_add=1, prefix=own)
            self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix=own)
            self.cli(
                f"ip route add {st} via drop", undo=[f"ip route del {st} via drop"]
            )
            self.cli(
                f"bgp ipv4-unicast aggregate {agg[i]} summary-only",
                undo=[f"bgp ipv4-unicast aggregate {agg[i]} del"],
            )
        self.hears("b", every, every, "no filter")

        def chosen(i):
            return [v.format(i) for v in kinds.values()] + [agg[i]]

        self.cli(
            *[
                f"bgp prefix-list ANN seq {s} permit {p}"
                for s, p in enumerate(chosen(1), 1)
            ],
            undo=["bgp prefix-list ANN del"],
        )
        self.filter("b", "out", "prefix-list", "ANN")
        self.hears("b", chosen(1), every, "filter set")
        self.assertIn(
            "Filter out: prefix-list ANN", self.cli(f"show bgp peer {self.ip('b')}")
        )
        # One entry at a time: the second route of each kind for the first
        have = chosen(1)
        for s, (old, new) in enumerate(zip(chosen(1), chosen(2)), 1):
            self.cli(f"bgp prefix-list ANN seq {s} permit {new}")
            have = [p for p in have if p != old] + [new]
            self.hears("b", have, every, f"{old} replaced by {new}")
        self.hears("c", every, every, "c has no filter")

        # It holds for a new session and a route refresh
        n = self.s["b"].sessions()
        self.cli(f"clear bgp session {self.ip('b')}", f"bgp peer enable {self.ip('b')}")
        self.s["b"].up(after=n)
        self.hears("b", have, every, "new session")
        self.s["b"].cmd("refresh", afi="ipv4", subtype=0)
        self.hears("b", have, every, "route refresh")
        self.cli(f"bgp peer filter {self.ip('b')} out prefix-list none")
        self.hears("b", every, every, "filter removed")

    def test_06_filters_and_best_path(self):
        """A path denied inbound takes no part in the selection. One denied
        outbound stays the best: the peer gets nothing, not a worse path."""
        p = "100.170.1.0/24"
        self.announce(p, names="abd")
        self.expect(p, "b", "abd")
        self.cli(
            "bgp prefix-list NOP seq 10 deny 100.170.1.0/24",
            "bgp prefix-list NOP seq 20 permit 0.0.0.0/0 le 32",
            undo=["bgp prefix-list NOP del"],
        )
        self.filter("b", "in", "prefix-list", "NOP")
        self.expect(p, "a", "ad", "b's path denied")
        self.told(p, {"b": [65000, 65001], "c": [65000, 65001]})
        self.cli(f"bgp peer filter {self.ip('b')} in prefix-list none")
        self.expect(p, "b", "abd", "filter removed")

        self.cli(
            "bgp as-path-list NOB seq 10 deny _65002_",
            "bgp as-path-list NOB seq 20 permit .*",
            "bgp route-policy NOB seq 10 permit match as-path-list NOB",
            undo=["bgp route-policy NOB del", "bgp as-path-list NOB del"],
        )
        self.told(p, {"c": [65000, 65002]})
        self.filter("c", "out", "route-policy", "NOB")
        self.told(p, {"c": None, "d": [65002], "a": [65000, 65002]})
        self.s["b"].withdraw(p)
        self.told(p, {"c": [65000, 65001], "a": None})
        self.s["b"].add(p)
        self.told(p, {"c": None, "a": [65000, 65002]})

    def test_07_all_filters_must_permit(self):
        """A prefix-list, a community-list and a route-policy on one
        direction: a route must pass all three."""
        ps = {
            k: f"100.171.{i}.0/24"
            for i, k in enumerate(("all", "noplist", "noclist", "nopolicy"))
        }
        good, path = ["65001:1"], [65001, 65100]
        self.announce(ps["all"], names="a", communities=good, as_path=path)
        self.announce(ps["noplist"], names="a", communities=good, as_path=path)
        self.announce(ps["noclist"], names="a", as_path=path)
        self.announce(ps["nopolicy"], names="a", communities=good)
        self.cli(
            "bgp prefix-list P3 seq 5 deny 100.171.1.0/24",
            "bgp prefix-list P3 seq 10 permit 100.171.0.0/16 le 24",
            "bgp community-list C3 seq 10 permit 65001:1",
            "bgp as-path-list A3 seq 10 permit _65100$",
            "bgp route-policy R3 seq 10 permit match as-path-list A3",
            undo=[
                "bgp route-policy R3 del",
                "bgp as-path-list A3 del",
                "bgp community-list C3 del",
                "bgp prefix-list P3 del",
            ],
        )
        self.hears("b", ps.values(), ps.values(), "no filter")
        for way, n, who in (("out", "b", "b"), ("in", "a", "c")):
            for kind, name in (
                ("prefix-list", "P3"),
                ("community-list", "C3"),
                ("route-policy", "R3"),
            ):
                self.filter(n, way, kind, name)
            self.hears(who, [ps["all"]], ps.values(), f"all three {way}")
            for kind in ("prefix-list", "community-list", "route-policy"):
                self.cli(f"bgp peer filter {self.ip(n)} {way} {kind} none")
            self.hears(who, ps.values(), ps.values(), f"{way} removed")

    # ---- next hops ----------------------------------------------------------------
    def test_08_next_hop_self_live(self):
        """next-hop-self on and off on an established iBGP session: the
        routes are sent again with the new next hop, also our own with a
        configured one."""
        p, own = "100.172.1.0/24", "100.172.2.0/24"
        self.announce(p, names="b")
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=own, next_hop="10.39.39.77")
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix=own)
        n = self.s["d"].sessions()
        for on in (False, True, False):
            self.cli(
                f"bgp peer set {self.ip('d')} next-hop-self " f"{'on' if on else 'off'}"
            )
            msg = f"next-hop-self {on}"
            self.nh("d", p, self.VPP_IP if on else self.ip("b"), msg)
            self.nh("d", own, self.VPP_IP if on else "10.39.39.77", msg)
            self.nh("e", p, self.ip("b"), "the other iBGP peer")
        self.assertEqual(self.s["d"].sessions(), n, "session was reset")

    def test_09_set_next_hop_out(self):
        """Outbound "set next-hop" per prefix: an address, self and unchanged,
        to iBGP and eBGP; before next-hop-self; the rest as without it."""
        ps = {
            k: f"100.173.{i}.0/24"
            for i, k in enumerate(("addr", "self", "unch", "rest"))
        }
        for p in ps.values():
            self.announce(p, names="b")
        self.cli(
            *[f"bgp prefix-list N{k} seq 1 permit {p}" for k, p in ps.items()],
            "bgp route-policy NH seq 10 permit match prefix-list Naddr "
            "set next-hop 10.39.39.200",
            "bgp route-policy NH seq 20 permit match prefix-list Nself "
            "set next-hop self",
            "bgp route-policy NH seq 30 permit match prefix-list Nunch "
            "set next-hop unchanged",
            "bgp route-policy NH seq 40 permit",
            undo=["bgp route-policy NH del"]
            + [f"bgp prefix-list N{k} del" for k in ps],
        )
        b = self.ip("b")
        for n in "cd":
            self.filter(n, "out", "route-policy", "NH")
            for k, want in (
                ("addr", "10.39.39.200"),
                ("self", self.VPP_IP),
                ("unch", b),
                ("rest", b if n == "d" else self.VPP_IP),
            ):
                self.nh(n, ps[k], want, f"{k} to {n}")
        # With next-hop-self: the policy where it sets one, else our address
        d = self.ip("d")
        self.cli(
            f"bgp peer set {d} next-hop-self",
            undo=[f"bgp peer set {d} next-hop-self off"],
        )
        for k, want in (("rest", self.VPP_IP), ("addr", "10.39.39.200"), ("unch", b)):
            self.nh("d", ps[k], want, f"{k} with next-hop-self")
        out = self.cli("show bgp policy")
        for x in ("10.39.39.200", "self", "unchanged"):
            self.assertIn(f" set next-hop {x}", out)
        # Changed while in use
        self.cli(
            "bgp route-policy NH seq 10 permit match prefix-list Naddr "
            "set next-hop 10.39.39.201"
        )
        self.nh("c", ps["addr"], "10.39.39.201", "policy changed")

    def test_10_set_next_hop_own_routes(self):
        """ "set next-hop" on our own prefix, a static route and an aggregate.
        The peer's own address is never its next hop (RFC 4271 5.1.3)."""
        own, st, agg = "100.174.1.0/24", "100.174.2.0/24", "100.175.0.0/16"
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=own, next_hop="10.39.39.77")
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix=own)
        b = self.ip("b")
        self.cli(
            f"ip route add {st} via drop",
            f"bgp peer redistribute {b} static",
            f"bgp ipv4-unicast aggregate {agg}",
            undo=[
                f"ip route del {st} via drop",
                f"bgp peer redistribute {b} static no",
                f"bgp ipv4-unicast aggregate {agg} del",
            ],
        )
        self.announce("100.175.1.0/24", names="a")
        self.nh("b", own, "10.39.39.77", "configured")
        self.nh("b", agg, self.VPP_IP, "aggregate")
        self.cli(
            "bgp route-policy NO seq 10 permit set next-hop 10.39.39.200",
            undo=["bgp route-policy NO del"],
        )
        self.filter("b", "out", "route-policy", "NO")
        for p in (own, st, agg):
            self.nh("b", p, "10.39.39.200", "address")
        self.cli("bgp route-policy NO seq 10 permit set next-hop self")
        for p in (own, st, agg):
            self.nh("b", p, self.VPP_IP, "self")
        self.cli("bgp route-policy NO seq 10 permit set next-hop unchanged")
        self.nh("b", own, "10.39.39.77", "unchanged")
        self.cli(f"bgp route-policy NO seq 10 permit set next-hop {b}")
        for p in (own, st, agg, "100.175.1.0/24"):
            self.nh("b", p, self.VPP_IP, "the peer's address")

    def test_11_set_next_hop_in(self):
        """Inbound "set next-hop": the FIB uses it, with next hop tracking: an
        unreachable one, or one of our own addresses, is not used."""
        p = "100.176.1.0/24"
        b = self.s["b"]
        self.announce(p, names="a")
        self.announce(p, names="b", nexthop="10.39.39.99")
        self.expect_nh(p, "10.39.39.99", "as received")
        self.cli(
            "bgp route-policy NI seq 10 permit set next-hop 10.39.39.201",
            undo=["bgp route-policy NI del"],
        )
        self.filter("b", "in", "route-policy", "NI")
        self.expect_nh(p, "10.39.39.201", "address")
        self.cli("bgp route-policy NI seq 10 permit set next-hop peer-address")
        self.expect_nh(p, b.ip, "peer-address")
        for bad in ("192.0.2.1", self.VPP_IP):
            self.cli(f"bgp route-policy NI seq 10 permit set next-hop {bad}")
            self.expect_nh(p, self.ip("a"), f"{bad} is not usable")
        self.cli(f"bgp peer filter {b.ip} in route-policy none")
        self.expect_nh(p, "10.39.39.99", "policy removed")

    def expect_nh(self, prefix, want, msg):
        self.wait_for(
            lambda: self.fib().get(prefix) and set(self.fib()[prefix]) == {want},
            20,
            f"{msg}: {prefix} should go via {want}",
        )

    def test_19_next_hop_self_update_source(self):
        """Next hop self, by route-policy and by next-hop-self, is the address
        of update-source: an interface or an address, set on a live session; a
        new address on the interface is followed."""
        p, own = "100.179.1.0/24", "100.179.2.0/24"
        d, n = self.ip("d"), self.s["d"].sessions()
        one, two = "10.255.19.1", "10.255.19.2"
        self.announce(p, names="b")
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=own)
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix=own)
        loop = self.cli("create loopback interface").strip()
        self.cli(
            f"set interface state {loop} up",
            f"set interface ip address {loop} {one}/32",
            "bgp route-policy US seq 10 permit set next-hop self",
            undo=[f"delete loopback interface intfc {loop}", "bgp route-policy US del"],
        )
        self.filter("d", "out", "route-policy", "US")
        self.addCleanup(self.cli, f"bgp peer set {d} update-source none")

        def both(want, msg):
            for x in (p, own):
                self.nh("d", x, want, msg)
            self.assertIn(f"Next hop self: {want}", self.cli(f"show bgp peer {d}"))
            (o,) = self.vapi.bgp_peer_dump(remote_addr=d)
            self.assertEqual(str(o.next_hop_self_ip4), want)

        both(self.VPP_IP, "no update-source")
        self.cli(f"bgp peer set {d} update-source {loop}")
        both(one, "interface")
        self.nh("e", p, self.ip("b"), "the other iBGP peer")
        # The interface's address changes
        self.cli(f"set interface ip address del {loop} {one}/32")
        both(self.VPP_IP, "no address: the session's")
        self.cli(f"set interface ip address {loop} {two}/32")
        both(two, "new address")
        self.cli(f"set interface ip address {loop} {one}/32")
        self.cli(f"bgp peer set {d} update-source {one}")
        both(one, "address")
        # next-hop-self does the same
        self.cli(f"bgp peer filter {d} out route-policy none")
        self.nh("d", p, self.ip("b"), "no policy")
        self.cli(
            f"bgp peer set {d} next-hop-self",
            undo=[f"bgp peer set {d} next-hop-self off"],
        )
        both(one, "next-hop-self")
        self.cli(f"bgp peer set {d} update-source none")
        both(self.VPP_IP, "none")
        self.assertEqual(self.s["d"].sessions(), n, "session was reset")

    def test_12_bad_next_hop(self):
        """Addresses that cannot be a next hop are refused, CLI and API."""
        for bad in ("0.0.0.0", "127.0.0.1", "224.0.0.5", "255.255.255.255"):
            with self.assertRaises(CliFailedCommandError):
                self.cli("bgp route-policy BAD seq 1 permit set next-hop " f"{bad}")
            with self.vapi.assert_negative_api_retval():
                self.vapi.bgp_route_policy_entry_add_del(
                    is_add=1,
                    entry=dict(
                        name="BAD", seq=1, permit=1, next_hop_type=1, next_hop=bad
                    ),
                )
        self.assertNotIn("BAD", self.cli("show bgp policy"))

    # ---- attributes ----------------------------------------------------------------
    def test_13_local_pref_zero(self):
        """LOCAL_PREF 0 is a value, not "none": passed on as 0, and 0 from a
        route-policy; a changed local-pref of the peer is sent at once."""
        e, p, q = self.ip("e"), "100.177.1.0/24", "100.177.2.0/24"
        self.cli(
            f"bgp peer route-reflector-client {e} on",
            undo=[f"bgp peer route-reflector-client {e} off"],
        )
        self.announce(p, names="d", local_pref=0)
        self.wait_for(
            lambda: self.heard("e")[p]["local_pref"] == 0, 20, "0 not passed on"
        )
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=q)
        self.addCleanup(self.vapi.bgp_prefix_add_del, is_add=0, prefix=q)
        self.wait_for(lambda: self.heard("e")[q]["local_pref"] == 100, 20, "q")
        self.cli(
            f"bgp peer set {e} local-pref 250",
            undo=[f"bgp peer set {e} local-pref 100"],
        )
        self.wait_for(
            lambda: self.heard("e")[q]["local_pref"] == 250,
            20,
            "changed local-pref not sent",
        )
        self.cli(
            "bgp route-policy LP0 seq 10 permit set local-pref 0",
            undo=["bgp route-policy LP0 del"],
        )
        self.filter("e", "out", "route-policy", "LP0")
        self.wait_for(
            lambda: self.heard("e")[q]["local_pref"] == 0, 20, "set local-pref 0"
        )

    def test_14_llgr_stale_through_policy(self):
        """A route with LLGR_STALE stays least preferred (RFC 9494) when an
        inbound policy adds a community."""
        p = "100.178.1.0/24"
        self.cli(
            "bgp route-policy TAG seq 10 permit set community add " "65000:7",
            undo=["bgp route-policy TAG del"],
        )
        self.filter("b", "in", "route-policy", "TAG")
        self.announce(p, names="b", communities=["65535:6"])
        self.announce(p, names="a", as_path=[65001, 65100, 65101])
        self.expect(p, "a", "ab", "LLGR_STALE lost in the policy")

    def test_15_soft_outbound(self):
        """clear bgp soft outbound and its API message: every route is sent
        again, the session stays."""
        p = "100.179.1.0/24"
        self.announce(p, names="a")
        b = self.s["b"]
        self.hears("b", [p], [p])
        n = b.sessions()
        for again in (
            lambda: self.cli(f"clear bgp soft {b.ip} outbound"),
            lambda: self.vapi.bgp_peer_soft_out(remote_addr=b.ip),
        ):
            b.cmd("received", clear=True)
            again()
            self.hears("b", [p], [p], "not sent again")
        self.assertEqual(b.sessions(), n)
        with self.vapi.assert_negative_api_retval():
            self.vapi.bgp_peer_soft_out(remote_addr="10.39.39.250")

    # ---- confederation ---------------------------------------------------------------
    def reset(self, *names, **cfg):
        for n in names:
            sp = self.s[n]
            if cfg:
                sp.cmd("config", **cfg)
            self.cli(f"bgp peer disable {sp.ip}")
            before = sp.sessions()
            self.cli(f"bgp peer enable {sp.ip}")
            sp.up(after=before)

    def test_16_confederation(self):
        """RFC 5065 5.3: a path from another member AS is internal, so an
        external one wins before the router-id is compared. AS-path lists
        do not see the confederation segments, in or out, and a prepended AS
        goes behind them."""
        self.addCleanup(self.reset, "b", "a", "c", "d", "e")
        self.cli(
            "bgp confederation identifier 100",
            "bgp confederation peers 65002",
            undo=[
                "bgp confederation peers 65002 del",
                "bgp confederation identifier none",
            ],
        )
        self.reset("b", "a", "c", "d", "e")
        p, q = "100.180.1.0/24", "100.180.2.0/24"
        # b has the lower router-id, but is a confederation peer
        self.announce(p, names="b", as_path=[[65002], 65010], local_pref=100)
        self.announce(p, names="a")
        self.expect(p, "a", "ab", "external over confederation")

        self.cli(
            "bgp as-path-list FIRST seq 10 permit ^65010$",
            "bgp route-policy CONF seq 10 permit match as-path-list "
            "FIRST set as-path prepend 65010 2",
            undo=["bgp route-policy CONF del", "bgp as-path-list FIRST del"],
        )
        self.filter("b", "in", "route-policy", "CONF")
        self.announce(q, names="b", as_path=[[65002], 65010], local_pref=100)
        self.wait_for(lambda: q in self.heard("d"), 20, "in: not matched")
        r = self.heard("d")[q]
        self.assertEqual(
            (r["confed"], r["as_path"]), ([65002], [65010] * 3), "prepended inbound"
        )
        self.cli(f"bgp peer filter {self.ip('b')} in route-policy none")
        self.wait_for(
            lambda: self.heard("d")[q]["as_path"] == [65010], 20, "policy removed"
        )
        self.filter("d", "out", "route-policy", "CONF")
        self.wait_for(
            lambda: self.heard("d")[q]["as_path"] == [65010] * 3, 20, "out: not matched"
        )
        self.assertEqual(self.heard("d")[q]["confed"], [65002])
        # No longer permitted: withdrawn
        self.cli("bgp as-path-list FIRST seq 10 permit ^65011$")
        self.hears("d", [], [q], "denied")

    # ---- IPv6 ------------------------------------------------------------------------
    def test_17_ipv6_med_order(self):
        """IPv6 unicast: MED within one neighbouring AS only, the same result
        for every order of arrival."""
        self.cli(
            f"set interface ip address tap0 {self.V6['vpp']}/64",
            undo=[f"set interface ip address del tap0 " f"{self.V6['vpp']}/64"],
        )
        self.addCleanup(self.reset, "a", "b", "c", mp=["evpn", "ipv4"])
        for n in "abc":
            subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.NS,
                    "ip",
                    "addr",
                    "add",
                    f"{self.V6[n]}/64",
                    "dev",
                    "vpptap",
                ],
                check=False,
                capture_output=True,
            )
            self.cli(
                f"bgp peer ipv6-unicast {self.ip(n)} on",
                undo=[f"bgp peer ipv6-unicast {self.ip(n)} off"],
            )
        self.reset("a", "b", "c", mp=["evpn", "ipv4", "ipv6"])
        attrs = {"a": {"med": 20}, "b": {"med": 0}, "c": {"med": 10}}

        def uses(p, n):
            return self.V6[n] in self.vapi.cli(f"show ip6 fib {p}")

        orders = list(itertools.permutations("abc"))
        for i, order in enumerate(orders):
            p = f"2001:db8:{i + 1}::/48"
            for n in order:
                self.addCleanup(self.s[n].cmd, "ipv6", op="del", prefix=p)
                self.s[n].cmd(
                    "ipv6",
                    op="add",
                    prefix=p,
                    nexthop=self.V6[n],
                    as_path=[self.PEERS[n][1]],
                    **attrs[n],
                )
            self.wait_for(lambda: uses(p, "b"), 20, f"{order}: not b")
            self.s["b"].cmd("ipv6", op="del", prefix=p)
            self.wait_for(lambda: uses(p, "c"), 20, f"{order}: not c, the lower MED")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
