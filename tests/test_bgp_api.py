#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""BGP binary API: provisioning everything a control plane needs.

Every configuration call is checked through the API dumps and, where it
matters, against the CLI view, since both go through the same plugin
operations. No external BGP speaker is needed: peers are provisioned towards
an address on a local subnet, which is enough to see the session state
machine move (and the state change event fire).
"""

import os
import time
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner

ADD_PATH_RECEIVE = 1
MODE_ACTIVE, MODE_PASSIVE = 0, 1
RT_AS2, RT_IP4, RT_AS4 = 0, 1, 2
RT_IMPORT, RT_EXPORT, RT_BOTH = 1, 2, 3
RM_SET, RM_CLEAR = 1, 2  # vl_api_bgp_route_map_op_t (0: keep)
STATE_CONNECT = 1

PEER = "10.99.99.2"
ESI = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99])


def rt(gadmin, ladmin, type_=RT_AS2, any_as=False):
    return {
        "type": type_,
        "any_as": any_as,
        "global_admin": gadmin,
        "local_admin": ladmin,
    }


ENCAP_VXLAN, ENCAP_MPLS = 1, 2


class TestBGPApi(VppTestCase):
    """BGP binary API"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # A connected /24 so the peer address has a route.
        cls.loop = cls.vapi.create_loopback().sw_if_index
        cls.loop_name = cls._name(cls.loop)
        cls.vapi.cli(f"set interface ip address {cls.loop_name} 10.99.99.1/24")
        cls.vapi.cli(f"set interface state {cls.loop_name} up")
        for bd in (100, 500):
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=1
            )
        cls.vapi.bgp_set_local_as(local_as=65000)
        cls.vapi.bgp_set_router_id(router_id="10.99.99.1")
        cls.vapi.bgp_set_ebgp_requires_policy(enable=False)
        cls.vapi.bgp_enable_disable(enable=1)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.vapi.bgp_enable_disable(enable=0)
        except Exception:
            pass
        super().tearDownClass()

    @classmethod
    def _name(cls, sw_if_index):
        for i in cls.vapi.sw_interface_dump():
            if i.sw_if_index == sw_if_index:
                return i.interface_name
        raise RuntimeError("no such interface")

    def _last_error(self):
        return self.vapi.bgp_get_last_error().error

    def _expect_error(self, call, text, **kwargs):
        with self.vapi.assert_negative_api_retval():
            call(**kwargs)
        self.assertIn(text, self._last_error())

    def _peer(self):
        peers = self.vapi.bgp_peer_dump(remote_addr=PEER)
        return peers[0] if peers else None

    # ------------------------------------------------------------------ tests
    def test_01_global_config(self):
        """local-as, router-id, limits, auto-RT, import policy."""
        c = self.vapi.bgp_get_config()
        self.assertTrue(c.enabled)
        self.assertEqual(c.local_as, 65000)
        self.assertEqual(str(c.router_id), "10.99.99.1")
        self.assertTrue(c.auto_rt_import, "auto-RT import is the default")
        self.assertFalse(c.import_policy_any)

        self.vapi.bgp_set_limits(
            max_routes_per_bd=1000,
            max_routes=5000,
            max_tunnels=64,
            min_free_memory_mb=16,
            max_ipv4_routes=262144,
            max_ipv6_routes=262144,
        )
        self.vapi.bgp_evpn_set_auto_rt(
            import_rt=1, any_as=1, export_rt=1, template_as=65500
        )
        self.vapi.bgp_evpn_set_import_policy(any=1)
        c = self.vapi.bgp_get_config()
        self.assertEqual(
            (c.max_routes_per_bd, c.max_routes, c.max_tunnels, c.min_free_memory_mb),
            (1000, 5000, 64, 16),
        )
        self.assertTrue(c.auto_rt_any_as and c.auto_rt_export)
        self.assertEqual(c.auto_rt_as, 65500)
        self.assertTrue(c.import_policy_any)
        # Same state through the CLI.
        self.assertIn(
            "max-routes-per-bd 1000", self.vapi.cli("show bgp l2vpn evpn limits")
        )
        self.assertIn("any AS", self.vapi.cli("show bgp l2vpn evpn auto-rt"))

        # Back to defaults.
        self.vapi.bgp_set_limits(
            max_routes_per_bd=32768,
            max_routes=262144,
            max_tunnels=8192,
            min_free_memory_mb=64,
            max_ipv4_routes=262144,
            max_ipv6_routes=262144,
        )
        self.vapi.bgp_evpn_set_auto_rt(
            import_rt=1, any_as=0, export_rt=0, template_as=0
        )
        self.vapi.bgp_evpn_set_import_policy(any=0)

    def test_02_peer_lifecycle(self):
        """Peer add with every option, modify, enable/disable, delete; state
        change events; errors reported with their reason."""
        self.vapi.want_bgp_peer_state_change_events(enable=1, pid=os.getpid())
        self.addCleanup(
            self.vapi.want_bgp_peer_state_change_events, enable=0, pid=os.getpid()
        )

        self.vapi.bgp_peer_add(
            remote_addr=PEER,
            remote_as=65001,
            mode=MODE_ACTIVE,
            hold_time=30,
            connect_retry=10,
            add_path=ADD_PATH_RECEIVE,
            max_routes=500,
            max_routes_warning_only=1,
            soft_reconfig_inbound=1,
            enable=1,
        )
        ev = self.vapi.wait_for_event(10, "bgp_peer_state_change_event")
        self.assertEqual(str(ev.remote_addr), PEER)
        self.assertEqual(ev.state, STATE_CONNECT)

        p = self._peer()
        self.assertIsNotNone(p)
        self.assertEqual(
            (p.remote_as, p.local_as, p.is_ibgp, p.state),
            (65001, 65000, False, STATE_CONNECT),
        )
        c = self._cfg()
        self.assertEqual(
            (c.remote_as, c.local_as, c.hold_time, c.connect_retry),
            (65001, 0, 30, 10),
        )
        self.assertEqual(c.add_path_evpn, ADD_PATH_RECEIVE)
        self.assertEqual(c.max_evpn_routes, 500)
        self.assertTrue(c.max_evpn_warning_only and c.soft_reconfig_inbound)
        self.assertTrue(c.enabled)
        self.assertIn(
            "Max routes (EVPN): 500 (warning-only)",
            self.vapi.cli(f"show bgp peer {PEER}"),
        )

        self.vapi.bgp_peer_set_max_routes(
            remote_addr=PEER, afi_safi=1, max_routes=0, warning_only=0
        )
        self.vapi.bgp_peer_set_add_path(remote_addr=PEER, afi_safi=1, add_path=0)
        self.vapi.bgp_peer_set_soft_reconfig(remote_addr=PEER, enable=0)
        self.vapi.bgp_peer_enable_disable(remote_addr=PEER, enable=0)
        self.vapi.bgp_peer_set_mode(remote_addr=PEER, mode=MODE_PASSIVE)
        c = self._cfg()
        self.assertEqual(
            (
                c.max_evpn_routes,
                c.add_path_evpn,
                c.soft_reconfig_inbound,
                c.enabled,
                c.mode,
            ),
            (0, 0, 0, 0, MODE_PASSIVE),
        )

        self._expect_error(
            self.vapi.bgp_peer_add,
            "already exists",
            remote_addr=PEER,
            remote_as=65001,
        )
        self._expect_error(
            self.vapi.bgp_peer_add,
            "hold-time",
            remote_addr="10.99.99.3",
            remote_as=65001,
            hold_time=2,
        )

        self.vapi.bgp_peer_del(remote_addr=PEER)
        self.assertIsNone(self._peer())
        self._expect_error(self.vapi.bgp_peer_del, "not found", remote_addr=PEER)
        self._expect_error(
            self.vapi.bgp_peer_clear, "not found", remote_addr=PEER, all=0
        )

    def test_03_evpn_vni_and_route_maps(self):
        """VNI maps with originator and route-map (set, clear), route-map
        RTs of each type and the wildcard, L3VNI."""
        name = "RMAPI"
        self.vapi.bgp_evpn_route_map_rt_add_del(
            is_add=1, name=name, rt=rt(65099, 100), direction=RT_IMPORT
        )
        self.vapi.bgp_evpn_route_map_rt_add_del(
            is_add=1, name=name, rt=rt(0x0A000001, 7, RT_IP4), direction=RT_EXPORT
        )
        self.vapi.bgp_evpn_route_map_rt_add_del(
            is_add=1, name=name, rt=rt(4200000001, 9, RT_AS4), direction=RT_BOTH
        )
        self.vapi.bgp_evpn_route_map_rt_add_del(
            is_add=1, name=name, rt=rt(0, 5, any_as=True), direction=RT_IMPORT
        )
        self._expect_error(
            self.vapi.bgp_evpn_route_map_rt_add_del,
            "wildcard",
            is_add=1,
            name=name,
            rt=rt(0, 6, any_as=True),
            direction=RT_EXPORT,
        )
        self._expect_error(
            self.vapi.bgp_evpn_route_map_rt_add_del,
            "reserved",
            is_add=1,
            name="none",
            rt=rt(1, 1),
            direction=RT_BOTH,
        )

        rms = [r for r in self.vapi.bgp_evpn_route_map_dump() if r.name == name]
        self.assertEqual(len(rms), 1)
        dirs = sorted(
            (r.direction, r.rt.type, r.rt.any_as, r.rt.local_admin) for r in rms[0].rts
        )
        self.assertEqual(
            dirs,
            sorted(
                [
                    (RT_IMPORT, RT_AS2, False, 100),
                    (RT_IMPORT, RT_AS2, True, 5),
                    (RT_IMPORT, RT_AS4, False, 9),
                    (RT_EXPORT, RT_IP4, False, 7),
                    (RT_EXPORT, RT_AS4, False, 9),
                ]
            ),
        )
        self.assertIn("10.0.0.1:7", self.vapi.cli("show bgp l2vpn evpn route-map"))

        self.vapi.bgp_evpn_vni_add_del(
            is_add=1,
            vni=5000,
            bd_id=100,
            originator_sw_if_index=self.loop,
            route_map_op=RM_SET,
            route_map=name,
        )
        v = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == 5000][0]
        self.assertEqual(
            (v.bd_id, v.is_l3vni, v.originator_sw_if_index), (100, 0, self.loop)
        )
        self.assertEqual(v.route_map, name)
        self.assertTrue(v.route_map_defined)
        self.assertEqual(str(v.local_vtep), "10.99.99.1")

        self.vapi.bgp_evpn_vni_add_del(
            is_add=1, vni=5000, bd_id=100, route_map_op=RM_CLEAR
        )
        v = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == 5000][0]
        self.assertEqual(v.route_map, "")
        self.assertEqual(
            v.originator_sw_if_index,
            self.loop,
            "originator not kept when ~0 was passed",
        )
        self._expect_error(
            self.vapi.bgp_evpn_vni_add_del,
            "already mapped",
            is_add=1,
            vni=5000,
            bd_id=500,
        )

        self.vapi.bgp_evpn_route_map_del(name=name)
        self.assertFalse(
            [r for r in self.vapi.bgp_evpn_route_map_dump() if r.name == name]
        )

        # Encapsulation: VXLAN at first, MPLS with a label given or chosen
        def vni(n=5000):
            x = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == n][0]
            return int(x.encap), x.label

        self.assertEqual(vni(), (ENCAP_VXLAN, 0))
        self.vapi.bgp_evpn_vni_add_del(is_add=1, vni=5000, bd_id=100, encap=ENCAP_MPLS)
        self.assertEqual(vni(), (ENCAP_MPLS, 100000))
        self.vapi.bgp_evpn_vni_add_del(
            is_add=1, vni=5000, bd_id=100, encap=ENCAP_MPLS, label=777
        )
        self.assertEqual(vni(), (ENCAP_MPLS, 777))
        self.vapi.bgp_evpn_vni_add_del(is_add=1, vni=5000, bd_id=100)
        self.assertEqual(vni(), (ENCAP_MPLS, 777), "not kept")
        for label, err in ((15, "label must be"), (1 << 20, "label must be")):
            self._expect_error(
                self.vapi.bgp_evpn_vni_add_del,
                err,
                is_add=1,
                vni=5000,
                bd_id=100,
                label=label,
            )
        self.vapi.bgp_evpn_vni_add_del(is_add=1, vni=5000, bd_id=100, encap=ENCAP_VXLAN)
        self.assertEqual(vni(), (ENCAP_VXLAN, 0))
        self._expect_error(
            self.vapi.bgp_evpn_vni_add_del,
            "needs encap mpls",
            is_add=1,
            vni=5000,
            bd_id=100,
            label=777,
        )

        # L3VNI on a BVI
        bvi = self.vapi.create_loopback().sw_if_index
        bvi_name = self._name(bvi)
        self.vapi.cli("ip table add 10")
        self.vapi.cli(f"set interface ip table {bvi_name} 10")
        self.vapi.cli(f"set interface l2 bridge {bvi_name} 500 bvi")
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=9000, bd_id=500, bvi_sw_if_index=bvi
        )
        v = [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni == 9000][0]
        self.assertTrue(v.is_l3vni)
        self.assertEqual(v.bvi_sw_if_index, bvi)
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1,
            vni=9000,
            bd_id=500,
            bvi_sw_if_index=bvi,
            encap=ENCAP_MPLS,
            label=900,
        )
        self.assertEqual(vni(9000), (ENCAP_MPLS, 900))
        self._expect_error(
            self.vapi.bgp_evpn_vni_add_del,
            "label 900 is in use",
            is_add=1,
            vni=5000,
            bd_id=100,
            encap=ENCAP_MPLS,
            label=900,
        )
        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=1, vni=9000, bd_id=500, bvi_sw_if_index=bvi, encap=ENCAP_VXLAN
        )

        # Routes we originate
        self.vapi.bgp_evpn_mac_ip_add_del(
            is_add=1,
            mac="02:00:00:00:aa:01",
            ip="10.1.0.1",
            vni=5000,
            next_hop="10.99.99.1",
        )
        self.vapi.bgp_evpn_imet_add_del(
            is_add=1, vni=5000, originating_ip="10.99.99.1", next_hop="10.99.99.1"
        )
        self.vapi.bgp_evpn_prefix_add_del(
            is_add=1, prefix="192.168.60.0/24", l3vni=9000
        )
        self.vapi.bgp_evpn_prefix_add_del(
            is_add=1, prefix="192.168.60.0/24", l3vni=9000, gw="192.168.60.9"
        )
        self._expect_error(
            self.vapi.bgp_evpn_prefix_add_del,
            "family",
            is_add=1,
            prefix="2001:db8:60::/48",
            l3vni=9000,
            gw="192.168.60.9",
        )
        self.vapi.bgp_evpn_announce_bd(bd_id=100)
        self.vapi.bgp_evpn_mac_ip_add_del(is_add=0, mac="02:00:00:00:aa:01", vni=5000)
        self.vapi.bgp_evpn_imet_add_del(is_add=0, vni=5000, originating_ip="10.99.99.1")
        self.vapi.bgp_evpn_prefix_add_del(
            is_add=0, prefix="192.168.60.0/24", l3vni=9000
        )
        self._expect_error(
            self.vapi.bgp_evpn_mac_ip_add_del,
            "not announced",
            is_add=0,
            mac="02:00:00:00:aa:01",
            vni=5000,
        )
        self._expect_error(
            self.vapi.bgp_evpn_prefix_add_del,
            "not a configured L3VNI",
            is_add=1,
            prefix="192.168.61.0/24",
            l3vni=5000,
        )

        self.vapi.bgp_evpn_l3vni_add_del(
            is_add=0, vni=9000, bd_id=500, bvi_sw_if_index=bvi
        )
        self.vapi.bgp_evpn_vni_add_del(is_add=0, vni=5000, bd_id=100)
        self.assertFalse(
            [x for x in self.vapi.bgp_evpn_vni_dump() if x.vni in (5000, 9000)]
        )

    def test_04_ethernet_segment(self):
        """ES add, DF after the wait timer (alone on the segment), dump,
        delete."""
        self.vapi.bgp_evpn_vni_add_del(is_add=1, vni=5100, bd_id=100)
        self.addCleanup(self.vapi.bgp_evpn_vni_add_del, is_add=0, vni=5100, bd_id=100)
        port = self.vapi.create_loopback().sw_if_index
        self.vapi.cli(f"set interface l2 bridge {self._name(port)} 100")

        self.vapi.bgp_evpn_es_add_del(
            is_add=1, esi=ESI, sw_if_index=port, single_active=0
        )
        deadline = time.time() + 10
        es = None
        while time.time() < deadline:
            es = [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port]
            if es and es[0].is_df:
                break
            time.sleep(0.5)
        self.assertTrue(es and es[0].is_df, "lone ES member not DF")
        e = es[0]
        self.assertEqual(bytes(e.esi), ESI)
        self.assertEqual((e.bd_id, e.vni), (100, 5100))
        self.assertEqual([str(m) for m in e.members], ["10.99.99.1"])

        self.vapi.bgp_evpn_es_set_df(esi=ESI, algorithm=2, preference=100)
        d = [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port][0]
        self.assertEqual(
            (
                bytes(d.esi),
                d.df_algorithm,
                d.df_algorithm_used,
                d.df_preference,
                d.is_df,
            ),
            (ESI, 2, 2, 100, True),
        )
        self._expect_error(
            self.vapi.bgp_evpn_es_set_df,
            "no such ES",
            esi=bytes(9) + b"\x01",
            algorithm=1,
            preference=0,
        )

        self._expect_error(
            self.vapi.bgp_evpn_es_add_del,
            "ESI 0",
            is_add=1,
            esi=bytes(10),
            sw_if_index=port,
        )
        self.vapi.bgp_evpn_es_add_del(is_add=0, esi=ESI, sw_if_index=port)
        self.assertFalse(
            [e for e in self.vapi.bgp_evpn_es_dump() if e.sw_if_index == port]
        )

    def test_05_state_dumps(self):
        """Summary, RIB and startup-config dumps answer (empty here)."""
        s = self.vapi.bgp_evpn_dataplane_summary()
        self.assertEqual((s.tunnels, s.macs, s.rib_routes), (0, 0, 0))
        self.assertEqual(list(s.dropped), [0, 0, 0, 0])
        self.assertEqual(list(self.vapi.bgp_evpn_route_dump(source=1)), [])
        self.assertEqual(list(self.vapi.bgp_startup_config_dump()), [])

    def test_06_ipv4_prefix(self):
        """IPv4 announce / withdraw."""
        self.vapi.bgp_prefix_add_del(
            is_add=1, prefix="10.50.0.0/16", next_hop="10.99.99.1"
        )
        self.vapi.bgp_prefix_add_del(is_add=0, prefix="10.50.0.0/16")
        self._expect_error(
            self.vapi.bgp_prefix_add_del,
            "not announced",
            is_add=0,
            prefix="10.50.0.0/16",
        )

    # ---- every setting of the CLI -----------------------------------------
    def _add_peer(self):
        self.vapi.bgp_peer_add(
            remote_addr=PEER,
            remote_as=65001,
            mode=MODE_PASSIVE,
            hold_time=90,
            connect_retry=30,
            enable=0,
        )
        self.addCleanup(self.vapi.bgp_peer_del, remote_addr=PEER)

    def _cfg(self):
        (c,) = self.vapi.bgp_peer_config_dump(remote_addr=PEER)
        return c

    def test_07_peer_settings(self):
        """Every peer setting: defaults, set, dumped, seen by the CLI, back;
        out of range and unknown peer."""
        v = self.vapi
        self._add_peer()
        fields = (
            "redistribute_connected",
            "redistribute_static",
            "add_path_ipv4",
            "add_path_evpn",
            "max_ipv4_routes",
            "max_ipv4_warning_only",
            "max_ipv6_routes",
            "max_ipv6_warning_only",
            "bfd",
            "bfd_interval_ms",
            "bfd_multiplier",
            "graceful_restart",
            "restart_time",
            "stale_time",
            "ttl_security_hops",
            "afi_ipv6_unicast",
            "extended_nexthop",
            "route_reflector_client",
            "remove_private_as",
            "local_as",
            "dual_as",
            "prepend_inbound",
            "mrai",
            "prefix_list_in",
            "prefix_list_out",
            "community_list_in",
            "community_list_out",
            "route_policy_in",
            "route_policy_out",
            "add_path_ipv6",
            "default_originate_ipv4",
            "default_originate_ipv6",
            "max_evpn_routes",
            "max_evpn_warning_only",
            "afi_ipv4_unicast",
            "afi_l2vpn_evpn",
        )

        def state():
            c = self._cfg()
            return {f: getattr(c, f) for f in fields}

        first = state()
        self.assertEqual(
            [first[f] for f in fields],
            # local_as 0: the peer follows "bgp local-as"
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 300, 3, 1, 120, 360, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            + [""] * 6
            + [0, 0, 0, 0, 0, 1, 1],
        )

        # message, arguments, what the dump has then, arguments to go back
        steps = (
            (
                "redistribute",
                dict(connected=1, static_routes=0),
                dict(redistribute_connected=1),
                dict(connected=0),
            ),
            (
                "redistribute",
                dict(connected=0, static_routes=1),
                dict(redistribute_static=1),
                dict(static_routes=0),
            ),
            (
                "add_path",
                dict(afi_safi=0, add_path=3),
                dict(add_path_ipv4=3),
                dict(afi_safi=0, add_path=0),
            ),
            (
                "add_path",
                dict(afi_safi=1, add_path=1),
                dict(add_path_evpn=1),
                dict(afi_safi=1, add_path=0),
            ),
            (
                "add_path",
                dict(afi_safi=2, add_path=2),
                dict(add_path_ipv6=2),
                dict(afi_safi=2, add_path=0),
            ),
            (
                "default_originate",
                dict(afi_safi=0, enable=1),
                dict(default_originate_ipv4=1),
                dict(afi_safi=0, enable=0),
            ),
            (
                "default_originate",
                dict(afi_safi=2, enable=1),
                dict(default_originate_ipv6=1),
                dict(afi_safi=2, enable=0),
            ),
            (
                "max_routes",
                dict(afi_safi=0, max_routes=70000, warning_only=1),
                dict(max_ipv4_routes=70000, max_ipv4_warning_only=1),
                dict(afi_safi=0, max_routes=0, warning_only=0),
            ),
            (
                "max_routes",
                dict(afi_safi=1, max_routes=77, warning_only=1),
                dict(max_evpn_routes=77, max_evpn_warning_only=1),
                dict(afi_safi=1, max_routes=0, warning_only=0),
            ),
            (
                "max_routes",
                dict(afi_safi=2, max_routes=0x12345, warning_only=1),
                dict(max_ipv6_routes=0x12345, max_ipv6_warning_only=1),
                dict(afi_safi=2, max_routes=0, warning_only=0),
            ),
            (
                "bfd",
                dict(enable=1, interval_ms=250, multiplier=5),
                dict(bfd=1, bfd_interval_ms=250, bfd_multiplier=5),
                dict(enable=0, interval_ms=300, multiplier=3),
            ),
            (
                "graceful_restart",
                dict(enable=1, restart_time=0x123, stale_time=0x456),
                dict(restart_time=0x123, stale_time=0x456),
                dict(),
            ),
            (
                "graceful_restart",
                dict(enable=0),
                dict(graceful_restart=0),
                dict(enable=1),
            ),
            ("ttl_security", dict(hops=2), dict(ttl_security_hops=2), dict(hops=0)),
            (
                "options",
                dict(set_afi_ipv6_unicast=1, afi_ipv6_unicast=1),
                dict(afi_ipv6_unicast=1),
                dict(set_afi_ipv6_unicast=1, afi_ipv6_unicast=0),
            ),
            (
                "options",
                dict(set_afi_ipv4_unicast=1, afi_ipv4_unicast=0),
                dict(afi_ipv4_unicast=0),
                dict(set_afi_ipv4_unicast=1, afi_ipv4_unicast=1),
            ),
            (
                "extended_nexthop",
                dict(enable=1),
                dict(extended_nexthop=1),
                dict(enable=0),
            ),
            (
                "route_reflector_client",
                dict(enable=1),
                dict(route_reflector_client=1),
                dict(enable=0),
            ),
            (
                "remove_private_as",
                dict(mode=2),
                dict(remove_private_as=2),
                dict(mode=0),
            ),
            (
                "local_as",
                dict(local_as=4200000007, dual_as=1, prepend_inbound=1),
                dict(local_as=4200000007, dual_as=1, prepend_inbound=1),
                dict(local_as=0),
            ),
            ("mrai", dict(seconds=0x101), dict(mrai=0x101), dict(seconds=0)),
        ) + tuple(
            (
                "filter",
                dict(inbound=i, type=t, name="F1"),
                {f"{n}_{'in' if i else 'out'}": "F1"},
                dict(inbound=i, type=t, name=""),
            )
            for i in (0, 1)
            for t, n in ((0, "prefix_list"), (1, "community_list"), (3, "route_policy"))
        )
        for name, args, want, back in steps:
            with self.subTest(message=name, args=args):
                call = getattr(v, f"bgp_peer_set_{name}")
                call(remote_addr=PEER, **args)
                self.assertEqual(state(), {**first, **want})
                call(remote_addr=PEER, **back)
                self.assertEqual(state(), first)
                self._expect_error(
                    call, "peer not found", remote_addr="10.99.99.77", **args
                )
        # IPv6 can be the only address family, but not turned off then
        fam = {"set_afi_ipv4_unicast": 1, "set_afi_l2vpn_evpn": 1}
        v.bgp_peer_set_options(
            remote_addr=PEER, set_afi_ipv6_unicast=1, afi_ipv6_unicast=1, **fam
        )
        c = self._cfg()
        self.assertEqual(
            (c.afi_ipv4_unicast, c.afi_l2vpn_evpn, c.afi_ipv6_unicast), (0, 0, 1)
        )
        self._expect_error(
            v.bgp_peer_set_options,
            "at least one address family",
            remote_addr=PEER,
            set_afi_ipv6_unicast=1,
        )
        self.assertIn(
            "at least one address family",
            v.cli_return_response(f"bgp peer ipv6-unicast {PEER} off").reply,
        )
        self.assertTrue(self._cfg().afi_ipv6_unicast)
        v.bgp_peer_set_options(
            remote_addr=PEER,
            afi_ipv4_unicast=1,
            afi_l2vpn_evpn=1,
            set_afi_ipv6_unicast=1,
            **fam,
        )
        self.assertEqual(state(), first)

        # One of each through the CLI's eyes
        v.bgp_peer_set_redistribute(remote_addr=PEER, connected=1, static_routes=1)
        out = v.cli(f"show bgp peer {PEER}")
        self.assertIn("Redistribute: connected static", out)
        v.bgp_peer_set_redistribute(remote_addr=PEER)

        for name, args, text in (
            ("bfd", dict(enable=1, interval_ms=9), "interval"),
            ("bfd", dict(enable=1, multiplier=51), "multiplier"),
            ("graceful_restart", dict(enable=1, restart_time=4096), "restart-time"),
            ("graceful_restart", dict(enable=1, stale_time=0), "stale-time"),
            ("add_path", dict(afi_safi=9, add_path=1), "family"),
            ("default_originate", dict(afi_safi=1, enable=1), "family"),
            ("add_path", dict(afi_safi=0, add_path=4), "flags"),
            ("max_routes", dict(afi_safi=9, max_routes=1), "family"),
            ("ttl_security", dict(hops=255), "1 to 254"),
            ("mrai", dict(seconds=601), "600"),
            ("filter", dict(type=2, name="X"), "a filter is"),
        ):
            self._expect_error(
                getattr(v, f"bgp_peer_set_{name}"), text, remote_addr=PEER, **args
            )
        self.assertEqual(state(), first)

    def test_08_global_settings(self):
        """Limits, memory size, cluster-id, confederation, multipath, damping,
        IPv6 options, RPKI reject: set, read back, defaults."""
        v = self.vapi
        c = v.bgp_get_config()
        self.assertEqual(
            (
                c.ipv4_max_paths,
                c.dampening,
                c.ipv6_install,
                c.rpki_reject_invalid,
                c.confederation_id,
                list(c.confederation_peers),
                str(c.cluster_id),
                str(c.ipv6_next_hop),
            ),
            (1, 0, 1, 0, 0, [], "0.0.0.0", "::"),
        )

        lim = dict(
            max_routes_per_bd=c.max_routes_per_bd,
            max_routes=c.max_routes,
            max_tunnels=99,
            min_free_memory_mb=c.min_free_memory_mb,
        )
        tunnels = c.max_tunnels
        was = dict(max_ipv4_routes=c.max_ipv4_routes, max_ipv6_routes=c.max_ipv6_routes)
        self.assertEqual(set(was.values()), {262144})
        v.bgp_set_limits(max_ipv4_routes=12345, max_ipv6_routes=0x2345, **lim)
        c = v.bgp_get_config()
        self.assertEqual(
            (c.max_ipv4_routes, c.max_ipv6_routes, c.max_tunnels), (12345, 0x2345, 99)
        )
        v.bgp_set_limits(**was, **{**lim, "max_tunnels": tunnels})

        v.bgp_set_cluster_id(cluster_id="9.8.7.6")
        v.bgp_set_confederation_id(confederation_id=65500)
        for a in (65010, 4200000011, 65010):
            v.bgp_confederation_peer_add_del(is_add=1, member_as=a)
        v.bgp_set_max_paths(afi_safi=0, max_paths=8, relax=1)
        v.bgp_set_max_paths(afi_safi=2, max_paths=3)
        v.bgp_ipv4_set_dampening(enable=1, half_life=600, suppress=3000)
        v.bgp_ipv6_set_options(next_hop="2001:db8::9", install=0)
        v.bgp_rpki_set_reject_invalid(enable=1)
        c = v.bgp_get_config()
        self.assertEqual(
            (str(c.cluster_id), c.confederation_id, list(c.confederation_peers)),
            ("9.8.7.6", 65500, [65010, 4200000011]),
        )
        self.assertEqual((c.ipv4_max_paths, c.ipv4_multipath_relax), (8, 1))
        self.assertEqual((c.ipv6_max_paths, c.ipv6_multipath_relax), (3, 0))
        self.assertEqual(
            (
                c.dampening,
                c.dampening_half_life,
                c.dampening_reuse,
                c.dampening_suppress,
                c.dampening_max_suppress,
            ),
            (1, 600, 750, 3000, 3600),
        )
        self.assertEqual(
            (str(c.ipv6_next_hop), c.ipv6_install, c.rpki_reject_invalid),
            ("2001:db8::9", 0, 1),
        )
        self.assertIn("4200000011", v.cli("show bgp confederation"))

        self._expect_error(v.bgp_set_max_paths, "1 to", max_paths=65)
        self._expect_error(v.bgp_set_max_paths, "1 to", afi_safi=2, max_paths=65)
        self._expect_error(v.bgp_set_max_paths, "family", afi_safi=1, max_paths=2)
        self._expect_error(
            v.bgp_ipv4_set_dampening,
            "reuse < suppress",
            enable=1,
            reuse=3000,
            suppress=2000,
        )
        v.bgp_clear_dampening()
        v.bgp_clear_rib()

        v.bgp_set_cluster_id(cluster_id="0.0.0.0")
        v.bgp_set_confederation_id(confederation_id=0)
        for a in (65010, 4200000011):
            v.bgp_confederation_peer_add_del(is_add=0, member_as=a)
        v.bgp_set_max_paths(max_paths=1)
        v.bgp_set_max_paths(afi_safi=2, max_paths=1)
        v.bgp_ipv4_set_dampening(enable=0)
        v.bgp_ipv6_set_options(next_hop="::", install=1)
        v.bgp_rpki_set_reject_invalid(enable=0)
        c = v.bgp_get_config()
        self.assertEqual(
            (
                c.dampening,
                c.ipv6_install,
                c.n_confederation_peers,
                c.rpki_reject_invalid,
            ),
            (0, 1, 0, 0),
        )

    def test_09_prefixes_aggregates(self):
        """Our IPv4 prefixes with their source; aggregates; IPv6 networks."""
        v = self.vapi
        v.bgp_ipv4_aggregate_add_del(is_add=1, prefix="10.60.0.0/16", summary_only=1)
        (a,) = v.bgp_ipv4_aggregate_dump()
        self.assertEqual((str(a.prefix), a.summary_only), ("10.60.0.0/16", 1))
        v.bgp_ipv4_aggregate_add_del(is_add=0, prefix="10.60.0.0/16")
        self.assertEqual(list(v.bgp_ipv4_aggregate_dump()), [])
        self._expect_error(
            v.bgp_ipv4_aggregate_add_del,
            "no such aggregate",
            is_add=0,
            prefix="10.60.0.0/16",
        )

        v.bgp_prefix_add_del(is_add=1, prefix="2001:db8:7::/48")
        (n,) = v.bgp_prefix_dump()
        self.assertEqual(
            (str(n.prefix), str(n.next_hop), n.table_id, n.origin),
            ("2001:db8:7::/48", "::", 0, 0),
        )
        # What is for IPv4 only, and an address of the other family
        for prefix, args in (
            ("2001:db8:8::/48", dict(next_hop="2001:db8::1")),
            ("2001:db8:8::/48", dict(table_id=1)),
            ("10.63.0.0/16", dict(next_hop="2001:db8::1")),
        ):
            self._expect_error(
                v.bgp_prefix_add_del, "IPv4", is_add=1, prefix=prefix, **args
            )
        v.bgp_prefix_add_del(is_add=0, prefix="2001:db8:7::/48")
        self.assertEqual(list(v.bgp_prefix_dump()), [])
        self._expect_error(
            v.bgp_prefix_add_del,
            "no such network",
            is_add=0,
            prefix="2001:db8:7::/48",
        )

        self._add_peer()
        v.bgp_prefix_add_del(is_add=1, prefix="10.61.0.0/16", next_hop="10.99.99.1")
        self.addCleanup(v.cli, "ip route del 10.62.0.0/16 via drop")
        v.cli("ip route add 10.62.0.0/16 via drop")
        v.bgp_peer_set_redistribute(remote_addr=PEER, connected=1, static_routes=1)

        def pool():
            return {
                str(p.prefix): (p.origin, p.is_connected, p.is_static)
                for p in v.bgp_prefix_dump()
            }

        p = pool()
        self.assertEqual(p["10.99.99.0/24"], (0, 1, 0))
        self.assertEqual(p["10.62.0.0/16"], (2, 0, 1))
        self.assertEqual(p["10.61.0.0/16"][1:], (0, 0))
        self._expect_error(
            v.bgp_prefix_add_del, "redistributed", is_add=0, prefix="10.99.99.0/24"
        )
        v.bgp_peer_set_redistribute(remote_addr=PEER)
        self.assertEqual(set(pool()), {"10.61.0.0/16"})
        v.bgp_prefix_add_del(is_add=0, prefix="10.61.0.0/16")
        self.assertEqual(pool(), {})

    def test_10_policy(self):
        """Prefix, community and AS-path lists and route-policies: added,
        replaced, dumped in order, CLI view, deleted; errors."""
        v = self.vapi
        # prefix list
        add = v.bgp_prefix_list_entry_add_del
        add(is_add=1, name="PL", seq=20, permit=0, prefix="10.0.0.0/8")
        add(is_add=1, name="PL", seq=10, permit=1, prefix="10.70.0.0/16", ge=20, le=24)

        def pl():
            return [
                (e.name, e.seq, e.permit, str(e.prefix), e.ge, e.le)
                for e in v.bgp_prefix_list_entry_dump()
            ]

        self.assertEqual(
            pl(),
            [("PL", 10, 1, "10.70.0.0/16", 20, 24), ("PL", 20, 0, "10.0.0.0/8", 0, 0)],
        )
        add(is_add=1, name="PL", seq=20, permit=1, prefix="0.0.0.0/0", le=32)
        self.assertEqual(pl()[1], ("PL", 20, 1, "0.0.0.0/0", 0, 32))
        add(is_add=0, name="PL", seq=20)
        self.assertEqual(len(pl()), 1)
        self._expect_error(add, "seq 20 not found", is_add=0, name="PL", seq=20)
        self._expect_error(add, "not found", is_add=0, name="NONE", seq=1)
        self._expect_error(
            add, "ge <= le", is_add=1, name="PL", seq=30, prefix="10.0.0.0/24", ge=8
        )
        self._expect_error(
            add, "name required", is_add=1, name="", seq=1, prefix="10.0.0.0/8"
        )
        self._expect_error(add, "seq required", is_add=0, name="PL", seq=0xFFFFFFFF)
        self.assertEqual(len(pl()), 1, "seq ~0 must not delete the list")

        # community list
        add = v.bgp_community_list_entry_add_del
        comms = [(65001 << 16) | 5, (65001 << 16) | 6]
        add(is_add=1, name="CL", seq=10, permit=1, n_communities=2, communities=comms)
        add(is_add=1, name="CL", seq=20, permit=0, n_communities=0, communities=[])
        self.assertEqual(
            [
                (e.name, e.seq, e.permit, list(e.communities))
                for e in v.bgp_community_list_entry_dump()
            ],
            [("CL", 10, 1, comms), ("CL", 20, 0, [])],
        )
        self._expect_error(
            add,
            "not found",
            is_add=0,
            name="CL",
            seq=11,
            n_communities=0,
            communities=[],
        )

        # AS-path list
        add = v.bgp_as_path_list_entry_add_del
        add(is_add=1, name="AL", seq=10, permit=1, regex="^65001_")
        self.assertEqual(
            [
                (e.name, e.seq, e.permit, e.regex)
                for e in v.bgp_as_path_list_entry_dump()
            ],
            [("AL", 10, 1, "^65001_")],
        )
        self._expect_error(
            add,
            "bad regular expression",
            is_add=1,
            name="AL",
            seq=20,
            permit=1,
            regex="(",
        )
        self._expect_error(
            add,
            "regular expression required",
            is_add=1,
            name="AL",
            seq=20,
            permit=1,
            regex="",
        )

        # route-policy: every field
        e1 = dict(
            name="RP",
            seq=10,
            permit=1,
            match_prefix_list="PL",
            match_community_list="CL",
            match_as_path_list="AL",
            match_rpki=2,
            set_local_pref=1,
            local_pref=0x01020304,
            set_med=1,
            med=0x05060708,
            prepend_as=4200000001,
            prepend_count=3,
            remove_communities=1,
            next_hop_type=1,
            next_hop="10.1.2.3",
            n_communities=3,
            communities=[
                dict(community=comms[0], remove=0),
                dict(community=comms[1], remove=0),
                dict(community=7, remove=1),
            ],
        )
        e2 = dict(name="RP", seq=20, permit=0, n_communities=0, communities=[])
        add = v.bgp_route_policy_entry_add_del
        add(is_add=1, entry=e2)
        add(is_add=1, entry=e1)
        got = [d.entry for d in v.bgp_route_policy_entry_dump()]
        self.assertEqual([x.seq for x in got], [10, 20])
        for k, val in e1.items():
            if k == "next_hop":
                self.assertEqual(str(got[0].next_hop), val)
            elif k != "communities":
                self.assertEqual(getattr(got[0], k), val, k)
        self.assertEqual(
            [(x.community, x.remove) for x in got[0].communities],
            [(comms[0], 0), (comms[1], 0), (7, 1)],
        )
        self.assertEqual(
            (got[1].permit, got[1].match_prefix_list, got[1].n_communities), (0, "", 0)
        )
        out = v.cli("show bgp policy")
        for x in ("PL", "CL", "AL", "RP", "65001:5", "set next-hop 10.1.2.3"):
            self.assertIn(x, out)
        add(is_add=0, entry=e2)
        self.assertEqual(len(v.bgp_route_policy_entry_dump()), 1)
        self._expect_error(add, "seq 20 not found", is_add=0, entry=e2)
        self._expect_error(
            add,
            "AS 0 cannot be prepended",
            is_add=1,
            entry=dict(
                name="RP",
                seq=30,
                permit=1,
                prepend_as=0,
                prepend_count=2,
                n_communities=0,
                communities=[],
            ),
        )

        for t, n in ((3, "RP"), (2, "AL"), (1, "CL"), (0, "PL")):
            v.bgp_policy_del(type=t, name=n)
            self._expect_error(v.bgp_policy_del, "not found", type=t, name=n)
        for d in ("prefix_list", "community_list", "as_path_list", "route_policy"):
            self.assertEqual(list(getattr(v, f"bgp_{d}_entry_dump")()), [], d)

    def test_11_rpki_bmp(self):
        """RPKI caches and ROAs, BMP stations: defaults, change, delete."""
        v = self.vapi
        v.bgp_rpki_cache_add_del(is_add=1, address="10.99.99.3")
        (c,) = v.bgp_rpki_cache_dump()
        self.assertEqual(
            (
                str(c.address),
                c.port,
                c.refresh,
                c.retry,
                c.expire,
                c.connected,
                c.has_data,
                c.n_roas,
            ),
            ("10.99.99.3", 323, 3600, 600, 7200, 0, 0, 0),
        )
        v.bgp_rpki_cache_add_del(
            is_add=1, address="10.99.99.3", port=3323, refresh=60, retry=20, expire=700
        )
        (c,) = v.bgp_rpki_cache_dump()
        self.assertEqual((c.port, c.refresh, c.retry, c.expire), (3323, 60, 20, 700))

        v.bgp_rpki_roa_add_del(
            is_add=1, prefix="10.80.0.0/16", max_length=24, origin_as=4200000001
        )
        v.bgp_rpki_roa_add_del(is_add=1, prefix="10.81.0.0/16", origin_as=65001)
        self.assertEqual(
            [(str(r.prefix), r.max_length, r.origin_as) for r in v.bgp_rpki_roa_dump()],
            [("10.80.0.0/16", 24, 4200000001), ("10.81.0.0/16", 16, 65001)],
        )
        self._expect_error(
            v.bgp_rpki_roa_add_del,
            "max-length",
            is_add=1,
            prefix="10.80.0.0/16",
            max_length=8,
            origin_as=1,
        )
        v.bgp_rpki_roa_add_del(
            is_add=0, prefix="10.80.0.0/16", max_length=24, origin_as=4200000001
        )
        v.bgp_rpki_roa_add_del(is_add=0, prefix="10.81.0.0/16", origin_as=65001)
        self._expect_error(
            v.bgp_rpki_roa_add_del,
            "no such ROA",
            is_add=0,
            prefix="10.81.0.0/16",
            origin_as=65001,
        )

        v.bgp_bmp_station_add_del(is_add=1, address="10.99.99.4", port=5000)
        (b,) = v.bgp_bmp_station_dump()  # not the RPKI cache
        self.assertEqual(
            (str(b.address), b.port, b.retry, b.connected), ("10.99.99.4", 5000, 30, 0)
        )
        self._expect_error(
            v.bgp_bmp_station_add_del, "port required", is_add=1, address="10.99.99.5"
        )
        v.bgp_bmp_station_add_del(is_add=0, address="10.99.99.4")
        v.bgp_rpki_cache_add_del(is_add=0, address="10.99.99.3")
        self.assertEqual(
            list(v.bgp_bmp_station_dump()) + list(v.bgp_rpki_cache_dump()), []
        )
        self._expect_error(
            v.bgp_bmp_station_add_del, "no such station", is_add=0, address="10.99.99.4"
        )
        self._expect_error(
            v.bgp_rpki_cache_add_del, "no such cache", is_add=0, address="10.99.99.3"
        )

    def test_12_memory_size(self):
        """The heap size: refused while enabled, used at the next enable."""
        v = self.vapi
        self._expect_error(v.bgp_set_memory_size, "BGP is enabled", size_mb=128)
        was = v.bgp_get_config().memory_size
        v.bgp_enable_disable(enable=0)
        try:
            self._expect_error(v.bgp_set_memory_size, "at least", size_mb=1)
            v.bgp_set_memory_size(size_mb=128)
            self.assertEqual(v.bgp_get_config().memory_size, 128 << 20)
        finally:
            v.bgp_enable_disable(enable=1)
        self.assertTrue(v.bgp_get_config().enabled)
        self.assertNotEqual(was, 128 << 20)

    # Every BGP command of the CLI and the messages that do the same. A new
    # command without an entry fails test_13: give it an API message first.
    CLI_API = {
        "bgp enable": "bgp_enable_disable",
        "bgp disable": "bgp_enable_disable",
        "bgp local-as": "bgp_set_local_as",
        "bgp router-id": "bgp_set_router_id",
        "bgp peer add": "bgp_peer_add bgp_peer_set_options",
        "bgp peer set": "bgp_peer_set_options",
        "bgp peer local-pref": "bgp_peer_set_options",
        "bgp peer next-hop-self": "bgp_peer_set_options",
        "bgp peer enforce-first-as": "bgp_peer_set_options",
        "bgp peer allowas-in": "bgp_peer_set_options",
        "bgp peer update-source": "bgp_peer_set_options",
        "bgp peer ipv4-unicast": "bgp_peer_set_options",
        "bgp peer l2vpn-evpn": "bgp_peer_set_options",
        "bgp peer connect": "bgp_peer_enable_disable",
        "bgp peer delete": "bgp_peer_del",
        "bgp peer mode": "bgp_peer_set_mode",
        "bgp peer enable": "bgp_peer_enable_disable",
        "bgp peer disable": "bgp_peer_enable_disable",
        "bgp peer redistribute": "bgp_peer_set_redistribute",
        "bgp peer add-path": "bgp_peer_set_add_path",
        "bgp peer default-originate": "bgp_peer_set_default_originate",
        "bgp peer-group": "bgp_peer_group_add_del bgp_peer_group_setting "
        "bgp_peer_group_member_add_del",
        "bgp listen range": "bgp_listen_range_add_del",
        "bgp peer soft-reconfiguration": "bgp_peer_set_soft_reconfig",
        "bgp peer password": "bgp_peer_tcp_key_add_del",
        "bgp peer tcp-ao": "bgp_peer_tcp_key_add_del bgp_peer_tcp_key_dump",
        "bgp peer bfd": "bgp_peer_set_bfd",
        "bgp peer max-routes": "bgp_peer_set_max_routes",
        "bgp peer graceful-restart": "bgp_peer_set_graceful_restart",
        "bgp peer ttl-security": "bgp_peer_set_ttl_security",
        "bgp peer filter": "bgp_peer_set_filter",
        "bgp peer ipv6-unicast": "bgp_peer_set_options",
        "bgp peer extended-nexthop": "bgp_peer_set_extended_nexthop",
        "bgp peer route-reflector-client": "bgp_peer_set_route_reflector_client",
        "bgp peer remove-private-as": "bgp_peer_set_remove_private_as",
        "bgp peer local-as": "bgp_peer_set_local_as",
        "bgp peer mrai": "bgp_peer_set_mrai",
        "bgp send route-refresh": "bgp_peer_route_refresh",
        "clear bgp soft": "bgp_peer_soft_in bgp_peer_soft_out",
        "clear bgp session": "bgp_peer_clear",
        "clear bgp sessions all": "bgp_peer_clear",
        "clear bgp rib": "bgp_clear_rib",
        "clear bgp dampening": "bgp_clear_dampening",
        "clear bgp l2vpn evpn dup-mac": "bgp_evpn_dup_mac_clear",
        "bgp announce": "bgp_prefix_add_del",
        "bgp ipv4-unicast aggregate": "bgp_ipv4_aggregate_add_del",
        "bgp ipv4-unicast dampening": "bgp_ipv4_set_dampening",
        "bgp ipv4-unicast table": "bgp_ipv4_table_add_del",
        "bgp ipv4-unicast maximum-paths": "bgp_set_max_paths",
        "bgp ipv6-unicast": "bgp_prefix_add_del bgp_set_max_paths bgp_ipv6_set_options",
        "bgp route-map": "bgp_evpn_route_map_rt_add_del bgp_evpn_route_map_del",
        "bgp l2vpn evpn route-map": "bgp_evpn_route_map_rt_add_del bgp_evpn_route_map_del",
        "bgp l2vpn evpn import-policy": "bgp_evpn_set_import_policy",
        "bgp l2vpn evpn vni": "bgp_evpn_vni_add_del",
        "bgp l2vpn evpn l3vni": "bgp_evpn_l3vni_add_del",
        "bgp l2vpn evpn auto-rt": "bgp_evpn_set_auto_rt",
        "bgp l2vpn evpn announce": "bgp_evpn_announce_bd",
        "bgp l2vpn evpn es": "bgp_evpn_es_add_del bgp_evpn_es_set_df",
        "bgp l2vpn evpn limits": "bgp_set_limits",
        "bgp limits": "bgp_set_limits",
        "bgp l2vpn evpn dup-mac-detection": "bgp_evpn_set_dup_mac_detection",
        "bgp evpn announce prefix": "bgp_evpn_prefix_add_del",
        "bgp evpn withdraw prefix": "bgp_evpn_prefix_add_del",
        "bgp evpn announce mac-ip": "bgp_evpn_mac_ip_add_del",
        "bgp evpn withdraw mac-ip": "bgp_evpn_mac_ip_add_del",
        "bgp evpn announce imet": "bgp_evpn_imet_add_del",
        "bgp evpn withdraw imet": "bgp_evpn_imet_add_del",
        "bgp memory-size": "bgp_set_memory_size",
        "bgp memory-trace": "bgp_set_memory_trace",
        "bgp bmp station": "bgp_bmp_station_add_del",
        "bgp rpki cache": "bgp_rpki_cache_add_del",
        "bgp rpki roa": "bgp_rpki_roa_add_del",
        "bgp rpki reject-invalid": "bgp_rpki_set_reject_invalid",
        "bgp ebgp-requires-policy": "bgp_set_ebgp_requires_policy",
        "bgp prefix-list": "bgp_prefix_list_entry_add_del bgp_policy_del",
        "bgp community-list": "bgp_community_list_entry_add_del bgp_policy_del",
        "bgp as-path-list": "bgp_as_path_list_entry_add_del bgp_policy_del",
        "bgp route-policy": "bgp_route_policy_entry_add_del bgp_policy_del",
        "bgp cluster-id": "bgp_set_cluster_id",
        "bgp confederation": "bgp_set_confederation_id bgp_confederation_peer_add_del",
        "show bgp": "bgp_get_config bgp_family_dump " "bgp_peer_dump bgp_get_features",
        "show bgp peers": "bgp_peer_dump bgp_peer_stats_dump",
        "show bgp peer": "bgp_peer_dump bgp_peer_stats_dump " "bgp_peer_config_dump",
        "show bgp rib": "bgp_route_dump",
        "show bgp ipv6": "bgp_route_dump",
        "show bgp routes": "bgp_prefix_dump bgp_evpn_route_dump",
        "show bgp routes advertised to": "bgp_route_dump bgp_evpn_route_dump",
        "show bgp routes received from": "bgp_route_dump bgp_evpn_route_dump",
        "show bgp memory": "bgp_get_memory",
        "show bgp limits": "bgp_get_memory bgp_get_config "
        "bgp_evpn_vni_dump bgp_evpn_dataplane_summary",
        "show bgp l2vpn evpn limits": "bgp_get_memory bgp_evpn_vni_dump",
        "show bgp l2vpn evpn dup-mac": "bgp_evpn_get_dup_mac_detection bgp_evpn_dup_mac_dump",
        "show bgp l2vpn evpn rib": "bgp_evpn_route_dump",
        "show bgp l2vpn evpn paths": "bgp_evpn_route_dump",
        "show bgp l2vpn evpn dataplane": "bgp_evpn_tunnel_dump bgp_evpn_mac_dump bgp_evpn_fib_prefix_dump "
        "bgp_evpn_dataplane_summary",
        "show bgp l2vpn evpn es": "bgp_evpn_es_dump",
        "show bgp l2vpn evpn route-map": "bgp_evpn_route_map_dump",
        "show bgp l2vpn evpn auto-rt": "bgp_get_config",
        "show bgp ipv4-unicast table": "bgp_ipv4_table_dump",
        "show bgp aggregates": "bgp_ipv4_aggregate_dump",
        "show bgp dampening": "bgp_dampening_dump bgp_get_config",
        "show bgp rpki": "bgp_rpki_cache_dump bgp_rpki_roa_dump "
        "bgp_rpki_vrp_dump bgp_rpki_validate",
        "show bgp bmp": "bgp_bmp_station_dump",
        "show bgp peer-groups": "bgp_peer_group_dump bgp_listen_range_dump",
        "show bgp lists": "bgp_prefix_list_entry_dump "
        "bgp_community_list_entry_dump "
        "bgp_as_path_list_entry_dump",
        "show bgp policy": "bgp_route_policy_entry_dump",
        "show bgp confederation": "bgp_get_config",
        "show bgp startup-config": "bgp_startup_config_dump",
        "show bgp config": "bgp_config_dump",
    }

    def test_13_cli_has_api(self):
        """Every BGP command of the CLI has its API messages."""
        cli = {c.strip() for c in self.vapi.cli("show cli").splitlines()}
        cli = {
            c
            for c in cli
            if c.split()[:1] == ["bgp"]
            or c.split()[:2] in (["show", "bgp"], ["clear", "bgp"])
        }
        self.assertGreater(len(cli), 90)
        # a node of the command tree is listed too; it is not a command
        missing = {
            c
            for c in cli - set(self.CLI_API)
            if not any(x.startswith(c + " ") for x in cli)
        }
        self.assertEqual(missing, set(), "commands without an API message")
        self.assertEqual(set(self.CLI_API) - cli, set(), "commands that are gone")
        for c, names in self.CLI_API.items():
            for n in names.split():
                self.assertTrue(hasattr(self.vapi.papi, n), f"{c}: no {n}")

    def test_14_memory(self):
        """bgp_get_memory, and the allocation trace on and off."""
        m = self.vapi.bgp_get_memory()
        size = self.vapi.bgp_get_config().memory_size
        self.assertTrue(0 < m.heap_used < m.heap_size)
        self.assertLess(abs(m.heap_size - size), 1 << 20)
        self.assertTrue(m.heap_free and m.main_heap_free and m.heap_reserve)
        self.assertFalse(m.heap_low or m.main_heap_low)
        self.assertEqual(
            sum(m.ipv4_dropped) + sum(m.ipv6_dropped) + sum(m.evpn_dropped), 0
        )
        self.vapi.bgp_set_memory_trace(enable=True)
        self.addCleanup(self.vapi.bgp_set_memory_trace, enable=False)
        self._expect_error(
            self.vapi.bgp_rpki_validate,
            "prefix length",
            prefix={"address": "10.0.0.0", "len": 33},
            origin_as=1,
        )

    def test_15_interfaces_and_local_as(self):
        """An interface index that does not exist is refused (it would grow
        vectors indexed by it); a peer without its own local AS follows
        "bgp local-as"."""
        v, bad = self.vapi, 54321
        self._expect_error(
            v.bgp_peer_add,
            "no interface with sw_if_index",
            remote_addr="10.99.99.9",
            remote_as=65009,
            sw_if_index=bad,
            enable=0,
        )
        self._expect_error(
            v.bgp_evpn_es_add_del,
            "no interface with sw_if_index",
            is_add=1,
            esi=b"\x00\x11" + b"\x22" * 8,
            sw_if_index=bad,
        )
        self._expect_error(
            v.bgp_evpn_l3vni_add_del,
            "no interface with sw_if_index",
            is_add=1,
            vni=9001,
            bd_id=500,
            bvi_sw_if_index=bad,
        )
        self._expect_error(
            v.bgp_evpn_vni_add_del,
            "no interface with sw_if_index",
            is_add=1,
            vni=9002,
            bd_id=500,
            originator_sw_if_index=bad,
        )

        v.bgp_peer_add(remote_addr="10.99.99.9", remote_as=65009, enable=0)
        self.addCleanup(v.bgp_peer_del, remote_addr="10.99.99.9")
        self.addCleanup(v.bgp_set_local_as, local_as=65000)

        def las():
            return [p.local_as for p in v.bgp_peer_dump(remote_addr="10.99.99.9")]

        self.assertEqual(las(), [65000])
        v.bgp_set_local_as(local_as=65100)
        self.assertEqual(las(), [65100], "follows the global AS")
        self.assertIn("local AS 65100", v.cli("show bgp peer 10.99.99.9"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
