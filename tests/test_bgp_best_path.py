#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""IPv4 unicast best path with several peers announcing the same prefixes.

Four scripted speakers share one namespace and peer with VPP (AS 65000):

  a  10.39.39.2  AS 65001  router-id 1.1.1.2
  b  10.39.39.3  AS 65002  router-id 1.1.1.1
  c  10.39.39.4  AS 65001  router-id 1.1.1.3   (same AS as a: MED applies)
  d  10.39.39.5  AS 65000  router-id 1.0.0.1   (iBGP)

With equal attributes the order of preference is b, a, c (router-id), d (eBGP
before iBGP, although its router-id is the lowest). Each speaker announces
itself as the next hop, so the next hop in the FIB names the active path.

Covered: every path is kept and one is installed; withdraw or session loss of
the active path falls back to the next best; a losing path's withdraw changes
nothing; each step of the decision process; next hop change; what the other
peers are told; locally announced and static routes for the same prefix;
enhanced route refresh; clear bgp rib; why a path is the best, or not, by
CLI (detail) and API (reason), IPv4 and EVPN MAC routes.
"""

import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import VppTestCase  # noqa: E402
from asfframework import VppTestRunner  # noqa: E402
from bgp_test_lib import MultiSpeakerTopology  # noqa: E402


class TestBGPBestPath(MultiSpeakerTopology, VppTestCase):
    """IPv4 best path selection and fallback across four peers"""

    # ---- paths and fallback -------------------------------------------------
    def test_01_withdraw_falls_back(self):
        """All paths are kept; each withdraw activates the next best."""
        p = "10.101.0.0/16"
        self.announce(p)
        self.expect(p, "b", "abcd", "all announce")
        for gone, best, left in (
            ("b", "a", "acd"),
            ("a", "c", "cd"),
            ("c", "d", "d"),
            ("d", None, ""),
        ):
            self.s[gone].withdraw(p)
            self.expect(p, best, left, f"{gone} withdrew")

    def test_02_losing_path_withdraw(self):
        """Withdrawing a path that is not in use leaves the active one."""
        p = "10.102.0.0/16"
        self.announce(p)
        self.expect(p, "b", "abcd")
        for gone, left in (("a", "bcd"), ("d", "bc"), ("c", "b")):
            self.s[gone].withdraw(p)
            self.expect(p, "b", left, f"{gone} withdrew")

    def test_03_better_path_arrives(self):
        """A better path takes over, whatever the order of arrival."""
        p = "10.103.0.0/16"
        for n, best, have in (
            ("d", "d", "d"),
            ("c", "c", "cd"),
            ("a", "a", "acd"),
            ("b", "b", "abcd"),
        ):
            self.announce(p, n)
            self.expect(p, best, have, f"{n} announced")

    def test_04_session_loss_falls_back(self):
        """A peer going down removes only its paths, and its return restores
        them."""
        pfx = [f"10.104.{i}.0/24" for i in range(20)]
        for p in pfx:
            self.announce(p, "ab")
        for p in pfx:
            self.expect(p, "b", "ab")
        ip = self.s["b"].ip
        self.vapi.cli(f"bgp peer disable {ip}")
        try:
            for p in pfx:
                self.expect(p, "a", "a", "b down")
        finally:
            self.vapi.cli(f"bgp peer enable {ip}")
        self.s["b"].up()
        for p in pfx:
            self.expect(p, "b", "ab", "b back")

    def test_05_next_hop_change(self):
        """A new next hop for the active path replaces the old one."""
        p = "10.105.0.0/16"
        self.announce(p, "ab")
        self.expect(p, "b", "ab")
        self.s["b"].add(p, nexthop="10.39.39.77")
        self.wait_for(
            lambda: self.active(p) == {"10.39.39.77"}, msg=f"{p}: FIB {self.active(p)}"
        )
        self.s["b"].withdraw(p)
        self.expect(p, "a", "a")

    # ---- decision process ---------------------------------------------------
    def test_06_decision_steps(self):
        """Each step overrides all the later ones."""
        p = "10.106.0.0/16"
        self.announce(p)
        self.expect(p, "b", "abcd", "router-id")
        self.s["b"].add(p, origin=2)
        self.expect(p, "a", "abcd", "b has ORIGIN incomplete")
        self.s["a"].add(p, as_path=[65001, 64999])
        self.expect(p, "c", "abcd", "a has a longer AS path")
        self.s["c"].add(p, as_path=[65001, 64999, 64998])
        self.expect(p, "d", "abcd", "d: shortest with the best ORIGIN")
        self.s["d"].add(p, local_pref=50)
        self.expect(p, "b", "abcd", "d has a lower LOCAL_PREF")
        self.s["d"].add(p, local_pref=200, as_path=[64999] * 5, origin=2)
        self.expect(p, "d", "abcd", "d has the highest LOCAL_PREF")

    def test_07_med(self):
        """MED orders paths of one neighbouring AS only, in any order of
        arrival."""
        p = "10.107.0.0/16"
        self.announce(p, "a", med=50)
        self.announce(p, "c", med=10)
        self.expect(p, "c", "ac", "c has the lower MED")
        # b is in another AS: its MED is not compared, its router-id wins
        self.announce(p, "b", med=500)
        self.expect(p, "b", "abc", "b from another AS")
        self.s["b"].withdraw(p)
        self.expect(p, "c", "ac")
        self.s["c"].add(p, med=90)
        self.expect(p, "a", "ac", "now a has the lower MED")
        # A missing MED counts as 0
        self.s["c"].add(p)
        self.expect(p, "c", "ac", "c without MED")

    def reasons(self, p):
        """{peer name: reason} by API; "show bgp rib <p> detail" says the same
        under each path."""
        names = {sp.ip: n for n, sp in self.s.items()}
        got = {
            names[str(r.peer)]: r.reason
            for r in self.vapi.bgp_route_dump(afi_safi=0, use_prefix=True, prefix=p)
        }
        out = self.vapi.cli(f"show bgp rib {p} detail")
        for why in got.values():
            self.assertIn(f"\n    {why}\n", out + "\n")
        return got

    def why(self, p, want, msg):
        """want: {peer name: reason}; the paths not in it are not checked"""
        self.wait_for(
            lambda: all(self.reasons(p).get(n) == w for n, w in want.items()),
            20,
            lambda: f"{msg}: want {want}\nhave {self.reasons(p)}",
        )

    def del_bd(self, bd):
        """Delete a bridge domain once BGP has taken its tunnels out (the
        VNI's routes and mapping are gone by then: cleanups run in reverse)"""

        def gone():
            try:
                self.vapi.bridge_domain_add_del_v2(bd_id=bd, is_add=0)
                return True
            except Exception:
                return False

        self.wait_for(gone, 15, f"bridge domain {bd} not deleted")

    def test_16_why_best(self):
        """Why each path is the best one or not: the step of the decision
        where it differs from the path it is compared with."""
        p = "10.116.0.0/16"
        ip = {n: sp.ip for n, sp in self.s.items()}
        self.announce(p)
        self.expect(p, "b", "abcd")
        self.why(
            p,
            {
                "b": f"best: lower router ID than the path from {ip['a']} "
                "(1.1.1.1 vs 1.1.1.2)",
                "a": f"not best: higher router ID than the path from {ip['b']} "
                "(1.1.1.2 vs 1.1.1.1)",
                "d": f"not best: learned over iBGP; the path from {ip['b']}, "
                "learned over eBGP, goes first",
            },
            "router ID",
        )
        self.s["b"].add(p, origin=2)
        self.expect(p, "a", "abcd")
        self.why(
            p,
            {
                "a": f"best: lower router ID than the path from {ip['c']} "
                "(1.1.1.2 vs 1.1.1.3)",
                "b": f"not best: worse origin than the path from {ip['a']} "
                "(incomplete vs IGP)",
            },
            "origin",
        )
        self.s["a"].add(p, as_path=[65001, 64999])
        self.expect(p, "c", "abcd")
        self.why(
            p,
            {
                "c": f"best: learned over eBGP, preferred to the path from "
                f"{ip['d']}, learned over iBGP",
                "a": f"not best: longer AS path than the path from {ip['c']} "
                "(2 vs 1)",
            },
            "AS path",
        )
        self.s["a"].add(p, med=50)
        self.s["c"].add(p, med=10)
        self.why(
            p,
            {
                "a": f"not best: higher MED than the path from {ip['c']}, "
                "both from AS 65001 (50 vs 10)"
            },
            "MED",
        )
        self.s["d"].add(p, local_pref=200)
        self.expect(p, "d", "abcd")
        self.why(
            p,
            {
                "d": f"best: higher local-pref than the path from "
                f"{ip['c']} (200 vs 100)"
            },
            "local-pref",
        )
        self.s["c"].add(p, nexthop="192.0.2.77", med=10)
        self.why(
            p,
            {
                "c": "not used: next hop 192.0.2.77 is not reachable",
                "a": f"not best: lower local-pref than the path from "
                f"{ip['d']} (100 vs 200)",
            },
            "unreachable",
        )
        self.assertIn(
            "detail: why each path is", self.vapi.cli(f"show bgp rib {p} detail")
        )

    def test_17_why_best_evpn(self):
        """EVPN MAC routes: why a path is the best (RFC 7432 15), or not
        imported; in "show bgp l2vpn evpn paths" and the API."""
        a, b = self.s["a"], self.s["b"]
        mac = "02:00:00:71:00:01"
        self.vapi.bridge_domain_add_del_v2(
            bd_id=771, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.addCleanup(self.del_bd, 771)
        self.vapi.cli("bgp l2vpn evpn vni 7710 bd 771")
        self.addCleanup(self.vapi.cli, "bgp l2vpn evpn vni 7710 bd 771 del")
        r = dict(type=2, mac=mac, vni=7710, rts=["65000:7710"])
        sent = []

        def send(sp, **kw):
            sp.cmd("route", op="add", **dict(r, **kw))
            if sp not in sent:
                sent.append(sp)
                self.addCleanup(sp.cmd, "route", op="del", **r)

        def have(**search):
            """{peer: reason}, the same in the paths view, the RIB view
            (detail) and both dumps; None for a peer where they differ."""
            cli = " ".join(f"{k} {v}" for k, v in search.items())
            got = {
                str(x.peer): x.reason
                for x in self.vapi.bgp_evpn_route_dump(
                    source=1,
                    **{
                        "route_type" if k == "type" else k: v for k, v in search.items()
                    },
                )
            }
            paths = self.vapi.cli(f"show bgp l2vpn evpn paths {cli}")
            rib = self.vapi.cli(f"show bgp l2vpn evpn rib {cli} detail")
            api = {
                str(x.peer): x.reason
                for x in self.vapi.bgp_evpn_route_dump(source=1)
                if x.vni == 7710 and x.route_type == (2 if "mac" in search else 3)
            }
            return {
                ip: (
                    w
                    if (
                        f"Peer {ip}: {w}" in paths
                        and f"\n    {w}\n" in rib + "\n"
                        and api.get(ip) == w
                    )
                    else None
                )
                for ip, w in got.items()
            }

        def why(want, msg, **search):
            search = search or {"mac": mac}
            self.wait_for(
                lambda: all(
                    (have(**search).get(ip) or "").startswith(w)
                    for ip, w in want.items()
                ),
                20,
                lambda: f"{msg}: want {want}\n" f"have {have(**search)}",
            )

        send(a, vtep="9.71.0.1", seq=3)
        send(b, vtep="9.71.0.2", seq=5)
        why(
            {
                b.ip: f"best: higher MAC Mobility sequence than the path from "
                f"{a.ip} (5 vs 3)",
                a.ip: f"not best: lower MAC Mobility sequence than the path from "
                f"{b.ip} (3 vs 5)",
            },
            "sequence",
        )
        send(b, vtep="9.71.0.2", seq=3)
        why(
            {
                a.ip: f"best: lower VTEP than the path from {b.ip} "
                "(9.71.0.1 vs 9.71.0.2)",
                b.ip: f"not best: higher VTEP than the path from {a.ip} "
                "(9.71.0.2 vs 9.71.0.1)",
            },
            "VTEP",
        )
        send(a, vtep="9.71.0.1", seq=3, rts=["65000:1"])
        why(
            {
                a.ip: "not imported: no route target is in the VNI's import set",
                b.ip: "best: the only imported path",
            },
            "not imported",
        )
        # Type 3: what the flood list does with it
        im = dict(type=3, vtep="9.71.0.1", vni=7710, rts=["65000:7710"])
        a.cmd("route", op="add", **im)
        self.addCleanup(a.cmd, "route", op="del", **im)
        why(
            {a.ip: "imported: floods to VTEP 9.71.0.1 over "},
            "multicast",
            vni=7710,
            type=3,
        )

    def test_18_static_macs_and_mobility(self):
        """L2 FIB MACs in L2VPN EVPN: a static entry only to the peers with
        redistribute static; MAC Mobility (RFC 7432 15) for learned and
        static MACs: a remote path with a higher sequence takes the MAC, ours
        comes back with a higher one, a tie goes to the lower VTEP."""
        a, b = self.s["a"], self.s["b"]
        bd, vni = 781, 7810
        st, dyn, tie = ("02:00:00:78:00:01", "02:00:00:78:00:02", "02:00:00:78:00:03")
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.addCleanup(self.del_bd, bd)
        port = self.vapi.create_loopback().sw_if_index
        self.addCleanup(self.vapi.delete_loopback, sw_if_index=port)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=port, bd_id=bd, enable=1)
        self.addCleanup(
            self.vapi.sw_interface_set_l2_bridge,
            rx_sw_if_index=port,
            bd_id=bd,
            enable=0,
        )
        self.vapi.sw_interface_set_flags(sw_if_index=port, flags=1)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")

        def fib(mac, is_add=1, static=0):
            self.vapi.l2fib_add_del(
                mac=mac, bd_id=bd, sw_if_index=port, is_add=is_add, static_mac=static
            )

        def fib_port(mac):
            for e in self.vapi.l2_fib_table_dump(bd_id=bd):
                if str(e.mac) == mac:
                    return e.sw_if_index, bool(e.static_mac)
            return None

        def got(sp, mac):
            """Our route for the MAC at the speaker: (vtep, seq) or None"""
            for r in sp.cmd("received")["routes"]:
                if r.get("afi") == "evpn" and r.get("mac") == mac:
                    return r["nexthop"], r["mobility_seq"] or 0
            return None

        def wait(cond, msg, timeout=15):
            self.wait_for(
                cond,
                timeout,
                lambda: f"{msg}: a {got(a, st)} "
                f"b {[got(b, m) for m in (st, dyn, tie)]}",
            )

        def remote(sp, mac, vtep, seq, op="add"):
            r = dict(type=2, mac=mac, vtep=vtep, vni=vni, seq=seq, rts=[f"65000:{vni}"])
            sp.cmd("route", op=op, **r)
            if op == "add":
                self.addCleanup(sp.cmd, "route", op="del", **r)

        def cleanup_fib(mac):
            def f():
                try:
                    fib(mac, is_add=0)
                except Exception:
                    pass

            self.addCleanup(f)

        # A static entry: nobody has it until redistribute static
        fib(st, static=1)
        cleanup_fib(st)
        self.vapi.cli(f"bgp peer redistribute {a.ip} static")
        self.addCleanup(self.vapi.cli, f"bgp peer redistribute {a.ip} static no")
        wait(lambda: got(a, st), "static MAC not sent with redistribute static")
        vtep = got(a, st)[0]
        self.assertIsNone(got(b, st), "static MAC sent without redistribute")
        self.vapi.cli(f"bgp peer redistribute {a.ip} static no")
        wait(lambda: not got(a, st), "static MAC not withdrawn, redistribute off")
        self.vapi.cli(f"bgp peer redistribute {a.ip} static")
        wait(lambda: got(a, st), "static MAC not sent again")

        # The host is at b's VTEP now (a higher sequence): ours is withdrawn,
        # the operator's entry stays
        remote(b, st, "9.78.0.2", 1)
        wait(lambda: not got(a, st), "static MAC not withdrawn after a move")
        self.assertEqual(fib_port(st), (port, True), "static entry changed")
        why = {
            str(x.peer): x.reason
            for x in self.vapi.bgp_evpn_route_dump(mac=st, source=1)
        }.get(b.ip, "")
        self.assertIn("gave way", why)
        self.assertIn("static L2 FIB entry", why)
        # b withdraws it: ours again
        remote(b, st, "9.78.0.2", 1, op="del")
        wait(lambda: got(a, st), "static MAC not sent again after the withdraw")

        # A learned MAC: to every peer
        fib(dyn)
        cleanup_fib(dyn)
        wait(lambda: got(b, dyn) == (vtep, 0), "learned MAC not sent")
        # It moves to a remote VTEP: the L2 FIB follows, ours is withdrawn
        remote(a, dyn, "9.78.0.1", 4)
        wait(lambda: not got(b, dyn), "learned MAC not withdrawn after a move")
        wait(
            lambda: fib_port(dyn) and fib_port(dyn)[0] != port,
            "L2 FIB not moved to the tunnel",
        )
        # and back here: a higher sequence than the remote one, and it stays
        fib(dyn)
        wait(lambda: got(b, dyn) == (vtep, 5), "MAC moved back: not seq 5")
        self.wait_for(
            lambda: fib_port(dyn) == (port, False),
            5,
            "the remote path pulled the MAC back",
        )

        # A tie (same sequence): the lower VTEP wins; ours stays against a
        # higher one, and gives way to a lower one
        fib(tie)
        cleanup_fib(tie)
        wait(lambda: got(b, tie) == (vtep, 0), "tie MAC not sent")
        remote(a, tie, "250.78.0.1", 0)
        time.sleep(3)
        self.assertEqual(got(b, tie), (vtep, 0), "lost a tie to a higher VTEP")
        self.assertEqual(fib_port(tie), (port, False))
        remote(a, tie, "250.78.0.1", 0, op="del")
        remote(a, tie, "1.0.0.9", 0)
        wait(lambda: not got(b, tie), "kept a tie against a lower VTEP")

    def test_19_duplicate_mac(self):
        """Duplicate MAC detection (RFC 7432 15.1): a MAC whose sequence goes
        up more than max-moves times in the window is frozen: received
        routes no longer move it and ours is not sent, until it is cleared.
        CLI, startup-style settings and API."""
        a, b = self.s["a"], self.s["b"]
        bd, vni, mac = 791, 7910, "02:00:00:79:00:01"
        rts = [f"65000:{vni}"]
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.addCleanup(self.del_bd, bd)
        port = self.vapi.create_loopback().sw_if_index
        self.addCleanup(self.vapi.delete_loopback, sw_if_index=port)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=port, bd_id=bd, enable=1)
        self.addCleanup(
            self.vapi.sw_interface_set_l2_bridge,
            rx_sw_if_index=port,
            bd_id=bd,
            enable=0,
        )
        self.vapi.sw_interface_set_flags(sw_if_index=port, flags=1)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        self.vapi.cli("bgp l2vpn evpn dup-mac-detection max-moves 3 time 60")
        self.addCleanup(
            self.vapi.bgp_evpn_set_dup_mac_detection, enable=1, max_moves=5, time=180
        )
        c = self.vapi.bgp_evpn_get_dup_mac_detection()
        self.assertEqual((c.enable, c.max_moves, c.time), (True, 3, 60))

        sent = set()

        def send(sp, vtep, seq):
            sp.cmd(
                "route", op="add", type=2, mac=mac, vtep=vtep, vni=vni, seq=seq, rts=rts
            )
            if sp not in sent:
                sent.add(sp)
                self.addCleanup(
                    sp.cmd,
                    "route",
                    op="del",
                    type=2,
                    mac=mac,
                    vtep=vtep,
                    vni=vni,
                    rts=rts,
                )

        def ours(sp):
            for r in sp.cmd("received")["routes"]:
                if r.get("afi") == "evpn" and r.get("mac") == mac:
                    return r["nexthop"], r["mobility_seq"] or 0
            return None

        def dup():
            return {str(d.mac): d for d in self.vapi.bgp_evpn_dup_mac_dump()}

        # Four moves between two remote VTEPs: more than 3, frozen
        for seq, (sp, vtep) in enumerate(
            [(a, "9.79.0.1"), (b, "9.79.0.2")] * 2, start=1
        ):
            send(sp, vtep, seq)
            if seq <= 3:
                self.wait_for(
                    lambda: self.mac_vtep(bd, mac) == vtep,
                    15,
                    f"move {seq} to {vtep} not programmed",
                )
        self.wait_for(
            lambda: mac in dup() and dup()[mac].frozen,
            15,
            lambda: f"not frozen: {dup()}",
        )
        d = dup()[mac]
        self.assertEqual((d.vni, d.moves, d.seq), (vni, 4, 4))
        c = self.vapi.bgp_evpn_get_dup_mac_detection()
        self.assertEqual(c.frozen, 1)  # the MACs of the tests before: watched
        self.assertGreaterEqual(c.frozen_total, 1)
        out = self.vapi.cli("show bgp l2vpn evpn dup-mac")
        self.assertIn("more than 3 moves in 60s", out)
        self.assertRegex(out, rf"{vni} +{mac} +4 +4 +frozen for")

        # Frozen: a newer route does not move it, and the paths say why
        held = self.mac_vtep(bd, mac)
        send(a, "9.79.0.1", 5)
        self.wait_for(
            lambda: any(
                x.mobility_seq == 5
                for x in self.vapi.bgp_evpn_route_dump(source=1)
                if x.vni == vni
            ),
            15,
            "seq 5 not stored",
        )
        time.sleep(2)
        self.assertEqual(self.mac_vtep(bd, mac), held, "a frozen MAC moved")
        self.assertIn(
            "a duplicate MAC, frozen",
            self.vapi.cli(f"show bgp l2vpn evpn paths mac {mac}"),
        )
        # The host shows up here too: ours is not sent while frozen
        self.vapi.l2fib_add_del(mac=mac, bd_id=bd, sw_if_index=port, is_add=1)
        self.addCleanup(
            self.vapi.l2fib_add_del, mac=mac, bd_id=bd, sw_if_index=port, is_add=0
        )
        time.sleep(3)
        self.assertIsNone(ours(b), "a frozen MAC was sent")

        # Released: ours goes out above the remote sequence, and wins
        self.vapi.bgp_evpn_dup_mac_clear(vni=vni, mac=mac)
        self.wait_for(
            lambda: ours(b) and ours(b)[1] == 6,
            15,
            lambda: f"not sent after the clear: {ours(b)}",
        )
        self.assertFalse(dup().get(mac) and dup()[mac].frozen)
        self.assertEqual(self.l2fib(bd, mac).sw_if_index, port)
        self.assertIn(
            "0 duplicate MAC(s) released",
            self.vapi.cli("clear bgp l2vpn evpn dup-mac all"),
        )

        self.vapi.cli("bgp l2vpn evpn dup-mac-detection disable")
        self.assertFalse(self.vapi.bgp_evpn_get_dup_mac_detection().enable)
        self.assertIn(": off", self.vapi.cli("show bgp l2vpn evpn dup-mac"))

    # ---- what the peers are told ---------------------------------------------
    def test_08_peers_follow_best(self):
        """Other peers hear the best path only, follow a fallback, and get a
        withdraw when nothing is left for them."""
        p = "10.108.0.0/16"
        self.announce(p)
        self.expect(p, "b", "abcd")
        self.told(
            p, {"a": [65000, 65002], "b": None, "c": [65000, 65002], "d": [65002]}
        )
        self.s["b"].withdraw(p)
        self.told(
            p, {"a": None, "b": [65000, 65001], "c": [65000, 65001], "d": [65001]}
        )
        self.s["a"].withdraw(p)
        self.s["c"].withdraw(p)
        self.expect(p, "d", "d")
        hears = [65000, 64998]
        self.told(p, {"a": hears, "b": hears, "c": hears, "d": None})
        self.s["d"].withdraw(p)
        self.told(p, dict.fromkeys("abcd"))

    def test_09_late_peer_gets_learned_routes(self):
        """A peer that comes up later gets the paths learned before."""
        p = "10.109.0.0/16"
        ip = self.s["c"].ip
        self.vapi.cli(f"bgp peer disable {ip}")
        try:
            self.announce(p, "b")
            self.expect(p, "b", "b")
        finally:
            self.vapi.cli(f"bgp peer enable {ip}")
        self.s["c"].up()
        self.told(p, {"c": [65000, 65002]})

    def test_10_own_announcement(self):
        """Peers hear our own announcement before a learned path, and the
        learned path again after it is withdrawn."""
        p = "10.110.0.0/16"
        self.announce(p, "b")
        self.told(p, {"a": [65000, 65002], "b": None})
        self.vapi.bgp_prefix_add_del(is_add=1, prefix=p)
        self.told(p, {"a": [65000], "b": [65000]})
        self.s["b"].add(p, as_path=[65002, 64999])  # no effect on the peers
        self.expect(p, "b", "b")
        self.told(p, {"a": [65000], "b": [65000]})
        self.vapi.bgp_prefix_add_del(is_add=0, prefix=p)
        self.told(p, {"a": [65000, 65002, 64999], "b": None})

    # ---- FIB and operations ---------------------------------------------------
    def test_11_static_route_wins(self):
        """A static route for the prefix is used and survives BGP changes."""
        p = "10.111.0.0/16"
        self.announce(p, "ab")
        self.expect(p, "b", "ab")
        self.vapi.cli(f"ip route add {p} via 10.39.39.88 tap0")
        try:
            self.assertEqual(self.active(p), {"10.39.39.88"})
            self.s["b"].withdraw(p)
            self.wait_for(lambda: set(self.paths(p)) == {"a"}, msg="b not gone")
            self.assertEqual(self.active(p), {"10.39.39.88"})
        finally:
            self.vapi.cli(f"ip route del {p} via 10.39.39.88 tap0")
        self.expect(p, "a", "a", "static route gone")

    def test_12_enhanced_refresh(self):
        """Routes not re-sent between BoRR and EoRR fall back."""
        keep, drop = "10.112.0.0/24", "10.112.1.0/24"
        self.announce(keep, "ab")
        self.announce(drop, "ab")
        self.expect(keep, "b", "ab")
        self.expect(drop, "b", "ab")
        self.s["b"].cmd("refresh", afi="ipv4", subtype=1)
        self.wait_for(
            lambda: "S" in self.paths(drop).get("b", ""), msg="not marked stale"
        )
        self.expect(drop, "b", "ab", "stale paths stay in use")
        self.s["b"].add(keep)
        self.s["b"].cmd("refresh", afi="ipv4", subtype=2)
        self.expect(drop, "a", "a", "not re-sent")
        self.expect(keep, "b", "ab", "re-sent")

    def test_13_clear_rib(self):
        """clear bgp rib empties RIB and FIB; a refresh brings it back."""
        p = "10.113.0.0/16"
        self.announce(p, "ab")
        self.expect(p, "b", "ab")
        self.vapi.cli("clear bgp rib")
        self.expect(p, None, "", "cleared")
        self.told(p, {"c": None})
        for n in "ab":
            self.vapi.cli(f"clear bgp soft {self.s[n].ip} inbound")
        self.expect(p, "b", "ab", "refreshed")

    # ---- ECMP ------------------------------------------------------------------
    def multipath(self, n, relax=False):
        self.vapi.cli(
            f"bgp ipv4-unicast maximum-paths {n}" f"{' relax' if relax else ''}"
        )
        self.addCleanup(self.vapi.cli, "bgp ipv4-unicast maximum-paths 1")

    def expect_ecmp(self, prefix, best, used, msg=""):
        """best is the best path; the FIB has the next hops of used (best
        among them), the others of used are marked M."""

        def ok():
            have = self.paths(prefix)
            return (
                self.active(prefix) == set(used)
                and "B" in have.get(best, "")
                and all(
                    "M" in have.get(n, "") and "F" in have.get(n, "")
                    for n in used
                    if n != best
                )
                and not any(
                    "M" in fl or "F" in fl for n, fl in have.items() if n not in used
                )
            )

        self.wait_for(
            ok,
            20,
            f"{msg}: {prefix} should use {sorted(used)} "
            f"(best {best}); RIB {self.paths(prefix)}, "
            f"FIB {self.active(prefix)}",
        )

    def test_14_ecmp(self):
        """maximum-paths: equal paths from the best path's neighbouring AS go
        in the FIB together; a different MED, another AS or iBGP does not;
        the peers still hear the best path only."""
        p = "10.114.0.0/16"
        self.multipath(4)
        self.announce(p)
        # b (AS 65002) is best; a and c are in AS 65001: b alone
        self.expect_ecmp(p, "b", "b", "b's AS has one path")
        self.s["b"].withdraw(p)
        self.expect_ecmp(p, "a", "ac", "a and c, both AS 65001")
        self.assertEqual(
            self.s["d"].route(p)["nexthop"],
            self.PEERS["a"][0],
            "iBGP d hears the best path only",
        )
        self.s["c"].add(p, med=10)
        self.expect_ecmp(p, "a", "a", "c has a higher MED")
        self.s["c"].add(p)
        self.expect_ecmp(p, "a", "ac", "c equal again")
        self.s["a"].withdraw(p)
        self.expect_ecmp(p, "c", "c", "a withdrawn")
        self.vapi.cli("bgp ipv4-unicast maximum-paths 1")
        self.expect(p, "c", "cd", "maximum-paths 1")

    def test_15_ecmp_relax(self):
        """relax: equal eBGP paths of any AS; maximum-paths keeps the first
        by the tie-breakers (router-id: b, a, c)."""
        p = "10.115.0.0/16"
        self.multipath(4, relax=True)
        self.announce(p)
        self.expect_ecmp(p, "b", "abc", "three eBGP paths, not iBGP d")
        self.vapi.cli("bgp ipv4-unicast maximum-paths 2 relax")
        self.expect_ecmp(p, "b", "ab", "maximum-paths 2")
        self.s["a"].add(p, as_path=[65001, 65001])
        self.expect_ecmp(p, "b", "bc", "a's AS path is longer")
        for n in "abc":
            self.s[n].withdraw(p)
        self.expect(p, "d", "d", "iBGP alone")

    def test_22_igp_cost(self):
        """The IGP cost to the next hop (the FIB path preference): after eBGP
        over iBGP, before the router-id; follows the FIB; ECMP needs equal
        costs."""
        p, cli = "10.122.0.0/16", self.vapi.cli
        nh = {n: f"198.18.{i}.1" for i, n in enumerate("abcd")}
        cost = {}

        def route(n, c):
            net, via = nh[n][:-1] + "0/24", self.PEERS[n][0]
            if n in cost:
                cli(f"ip route del {net} via {via} preference {cost.pop(n)}")
            if c is not None:
                cli(f"ip route add {net} via {via} preference {c}")
                cost[n] = c

        def best(want, msg):
            def have():
                return {n for n, fl in self.paths(p).items() if "B" in fl}

            self.wait_for(
                lambda: have() == {want},
                20,
                lambda: f"{msg}: best {have()}, not {want}",
            )

        for n, c in zip("abcd", (10, 20, 10, 0)):
            self.addCleanup(route, n, None)
            route(n, c)
            self.announce(p, n, nexthop=nh[n])
        self.wait_for(lambda: len(self.paths(p)) == 4, msg="four paths")
        best("a", "a and c 10, b 20; d is iBGP")
        self.assertEqual(
            self.reasons(p)["b"],
            "not best: higher IGP cost to "
            f"the next hop than the path from {self.s['a'].ip} "
            "(20 vs 10)",
        )
        self.multipath(4, relax=True)
        self.wait_for(
            lambda: self.active(p) == {nh["a"], nh["c"]},
            20,
            lambda: f"ECMP a and c: {self.active(p)}",
        )
        route("a", 30)
        best("c", "a now 30")
        route("c", 40)
        best("b", "c now 40")
        self.assertEqual(self.active(p), {nh["b"]})
        for n in "ac":
            route(n, 20)
        self.wait_for(
            lambda: self.active(p) == {nh[n] for n in "abc"},
            20,
            lambda: f"ECMP of all three: {self.active(p)}",
        )
        best("b", "equal costs: the router-id")

    def test_20_own_route_returned(self):
        """With allowas-in (one AS for every leaf) a peer can send our own
        EVPN routes back: a route whose next hop is our VTEP (here the
        router-id) is stored, not imported, and never moves a MAC or makes a
        tunnel to ourselves."""
        a = self.s["a"]
        bd, vni, mac = 792, 7920, "02:00:00:79:20:01"
        rts = [f"65000:{vni}"]
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.addCleanup(self.del_bd, bd)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")
        a.cmd(
            "route", op="add", type=2, mac=mac, vtep="9.9.9.39", vni=vni, rts=rts, seq=7
        )
        self.addCleanup(
            a.cmd, "route", op="del", type=2, mac=mac, vtep="9.9.9.39", vni=vni, rts=rts
        )
        why = "not imported: our own route, returned by a peer"
        self.wait_for(
            lambda: why
            in self.vapi.cli(f"show bgp l2vpn evpn rib vni {vni} mac {mac} detail"),
            20,
            lambda: "no reason: "
            + self.vapi.cli(f"show bgp l2vpn evpn rib vni {vni} mac {mac} detail"),
        )
        self.assertNotIn("9.9.9.39", self.vapi.cli("show vxlan tunnel"))
        self.assertNotIn(mac, self.vapi.cli(f"show l2fib bd_id {bd}"))

    def test_21_sequence_limit(self):
        """MAC Mobility at the highest sequence (2^32-1): a host learned here
        after a remote path at that sequence is announced at the same one
        (never wrapped to 0, which would lose for good); the tie goes to the
        lower VTEP: ours against a higher one, theirs against a lower one."""
        a, b = self.s["a"], self.s["b"]
        bd, vni, mac = 793, 7930, "02:00:00:79:30:01"
        top = 0xFFFFFFFF
        rts = [f"65000:{vni}"]
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
        )
        self.addCleanup(self.del_bd, bd)
        port = self.vapi.create_loopback().sw_if_index
        self.addCleanup(self.vapi.delete_loopback, sw_if_index=port)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=port, bd_id=bd, enable=1)
        self.addCleanup(
            self.vapi.sw_interface_set_l2_bridge,
            rx_sw_if_index=port,
            bd_id=bd,
            enable=0,
        )
        self.vapi.sw_interface_set_flags(sw_if_index=port, flags=1)
        self.vapi.cli(f"bgp l2vpn evpn vni {vni} bd {bd}")
        self.addCleanup(self.vapi.cli, f"bgp l2vpn evpn vni {vni} bd {bd} del")

        def got(sp):
            for r in sp.cmd("received")["routes"]:
                if r.get("afi") == "evpn" and r.get("mac") == mac:
                    return r["nexthop"], r["mobility_seq"] or 0
            return None

        def fib_port():
            for e in self.vapi.l2_fib_table_dump(bd_id=bd):
                if str(e.mac) == mac:
                    return e.sw_if_index
            return None

        def remote(vtep, op="add"):
            r = dict(type=2, mac=mac, vtep=vtep, vni=vni, seq=top, rts=rts)
            a.cmd("route", op=op, **r)
            if op == "add":
                self.addCleanup(a.cmd, "route", op="del", **r)

        def drop_fib():
            try:
                self.vapi.l2fib_add_del(mac=mac, bd_id=bd, sw_if_index=port, is_add=0)
            except Exception:
                pass

        self.addCleanup(drop_fib)

        # A remote path at the top from a higher VTEP, then the host here
        remote("250.79.0.1")
        self.wait_for(
            lambda: fib_port() not in (None, port), 15, "remote MAC not programmed"
        )
        self.vapi.l2fib_add_del(mac=mac, bd_id=bd, sw_if_index=port, is_add=1)
        self.wait_for(
            lambda: got(b) and got(b)[1] == top,
            15,
            lambda: f"not announced at the top sequence: {got(b)}",
        )
        time.sleep(3)
        self.assertEqual(fib_port(), port, "lost the tie to a higher VTEP")
        self.assertEqual(got(b)[1], top, "the sequence wrapped")

        # The same sequence from a lower VTEP: theirs
        remote("250.79.0.1", op="del")
        remote("1.0.79.1")
        self.wait_for(
            lambda: not got(b),
            15,
            "kept the MAC against a lower VTEP at the same sequence",
        )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
