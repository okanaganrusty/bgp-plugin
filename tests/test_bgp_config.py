#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""show bgp config: the configuration as CLI commands, whatever it came from.

A VPP gets a configuration that uses every configuration command. What "show
bgp config" says is then run on a second, fresh VPP with the same interfaces,
which must end up with the same configuration.

Requirements: python3, as for every VPP test. No network, no speaker.
"""

import os
import unittest

from framework import VppTestCase
from asfframework import VppTestResult, VppTestRunner
from vpp_papi_exceptions import CliFailedCommandError

ESI = "00:11:22:33:44:55:66:77:88:99"
SECRETS = {"pw": "s3cret-md5", "ao": "s3cret-ao", "grp": "s3cret-grp"}

# As "show bgp config" writes them, in its order; an empty line starts a part
GLOBAL = f"""
bgp memory-size 64
bgp limits max-routes-per-bd 500 max-tunnels 64 min-free-memory 32 max-ipv6-routes 7000
bgp local-as 65000
bgp router-id 9.9.9.9
bgp cluster-id 10.0.0.1
bgp confederation identifier 100
bgp confederation peers 65003 65004
bgp ebgp-requires-policy off

bgp prefix-list PL seq 10 permit 192.0.2.0/24 ge 25 le 32
bgp prefix-list PL seq 20 deny 0.0.0.0/0
bgp prefix-list PL6 seq 5 permit ::/0 le 48
bgp community-list CL seq 10 permit 65000:100 65535:65281
bgp community-list CL seq 20 deny any
bgp as-path-list AL seq 10 permit ^65001_[0-9]+$
bgp route-policy RP seq 10 permit match prefix-list PL match community-list CL \
match as-path-list AL match rpki not-found set local-pref 0 set med 50 \
set as-path prepend 65000 3 set next-hop 10.50.0.9 set community add 65000:1 65000:2 \
set community delete 65000:3
bgp route-policy RP seq 20 permit set next-hop self set community none
bgp route-policy RP seq 30 deny match rpki invalid

bgp rpki cache 10.50.0.20 port 3323 refresh 600 retry 77 expire 7200
bgp rpki roa 192.0.2.0/24 max-length 26 origin-as 65001
bgp rpki roa 2001:db8::/32 max-length 48 origin-as 65002
bgp rpki reject-invalid on
bgp bmp station 10.50.0.21 port 11019 retry 20

bgp route-map RM route-target 65000:1 both
bgp route-map RM route-target *:7 import
bgp route-map RM route-target 10.0.0.1:9 export

bgp ipv4-unicast table 0 advertise off
bgp ipv4-unicast table 12 route-map RM install off
bgp ipv4-unicast maximum-paths 4 relax
bgp ipv4-unicast dampening half-life 600 reuse 700 suppress 1900 max-suppress 3000
bgp ipv4-unicast aggregate 10.0.0.0/8 summary-only
bgp announce 192.0.2.0/24 next-hop 10.50.0.1
bgp announce 198.51.100.0/24 table 12

bgp ipv6-unicast next-hop 2001:db8::1
bgp ipv6-unicast install off
bgp ipv6-unicast maximum-paths 3
bgp ipv6-unicast network 2001:db8:1::/48

bgp l2vpn evpn import-policy any
bgp l2vpn evpn auto-rt disable import
bgp l2vpn evpn auto-rt enable export as 65099
bgp l2vpn evpn dup-mac-detection max-moves 7 time 90
bgp l2vpn evpn dup-mac-detection disable
bgp l2vpn evpn vni 5000 bd 100 route-map RM originator loop0
bgp l2vpn evpn vni 5001 bd 101 encap mpls label 1001
bgp l2vpn evpn l3vni 9000 bd 500 bvi loop1
bgp l2vpn evpn es {ESI} interface loop2 single-active
bgp l2vpn evpn es {ESI} df-algorithm highest-preference df-preference 77
bgp l2vpn evpn announce bd 100
bgp evpn announce imet vni 5001 tag 3 originating-ip 10.50.0.1 next-hop 10.50.0.2
bgp evpn announce mac-ip mac 02:00:00:00:00:01 ip 10.1.1.1 vni 5000 tag 2 next-hop 10.50.0.1
bgp evpn announce prefix 10.9.0.0/16 l3vni 9000 gw 10.9.0.1
bgp evpn announce prefix ::/0 l3vni 9000
"""

GROUPS = """
bgp peer-group LEAVES remote-as 65010 hold-time 33 next-hop-self
bgp peer-group LEAVES config mrai 5
bgp peer-group LEAVES config filter in route-policy RP
bgp peer-group LEAVES config bfd on interval 200
bgp listen range 10.41.0.0/16 peer-group LEAVES limit 9
bgp listen range 2001:db8:41::/48 peer-group LEAVES
"""

PEERS = """
bgp peer add remote 10.50.0.2 remote-as 65001 local-as 65500 local 10.50.0.1 \
interface loop0 mode passive hold-time 30 connect-retry 11
bgp peer filter 10.50.0.2 ipv4-unicast in prefix-list PL
bgp peer filter 10.50.0.2 ipv4-unicast in community-list CL
bgp peer filter 10.50.0.2 ipv4-unicast out route-policy RP
bgp peer filter 10.50.0.2 ipv6-unicast in prefix-list PL6
bgp peer local-as 10.50.0.2 65500 dual-as prepend-inbound
bgp peer ipv6-unicast 10.50.0.2 on
bgp peer l2vpn-evpn 10.50.0.2 off
bgp peer local-pref 10.50.0.2 200
bgp peer next-hop-self 10.50.0.2 on
bgp peer enforce-first-as 10.50.0.2 off
bgp peer allowas-in 10.50.0.2 2
bgp peer update-source 10.50.0.2 loop0
bgp peer mrai 10.50.0.2 6
bgp peer add-path 10.50.0.2 l2vpn-evpn receive
bgp peer add-path 10.50.0.2 ipv4-unicast both
bgp peer add-path 10.50.0.2 ipv6-unicast send
bgp peer extended-nexthop 10.50.0.2 on
bgp peer default-originate 10.50.0.2 ipv4-unicast
bgp peer default-originate 10.50.0.2 ipv6-unicast
bgp peer ttl-security 10.50.0.2 hops 2
bgp peer soft-reconfiguration 10.50.0.2 inbound
bgp peer max-routes 10.50.0.2 1000 warning-only l2vpn-evpn
bgp peer max-routes 10.50.0.2 1001 ipv4-unicast
bgp peer max-routes 10.50.0.2 1002 ipv6-unicast
bgp peer redistribute 10.50.0.2 connected static
bgp peer route-reflector-client 10.50.0.2 on
bgp peer remove-private-as 10.50.0.2 all
bgp peer graceful-restart 10.50.0.2 off
bgp peer graceful-restart 10.50.0.2 restart-time 50
bgp peer graceful-restart 10.50.0.2 stale-time 60
bgp peer bfd 10.50.0.2 on interval 250 multiplier 4

bgp peer add remote 2001:db8:50::2 remote-as 65000
bgp peer ipv6-unicast 2001:db8:50::2 off
bgp peer update-source 2001:db8:50::2 2001:db8:50::1

bgp peer add remote 10.50.0.3 remote-as 65000
bgp peer ipv6-unicast 10.50.0.3 on
bgp peer ipv4-unicast 10.50.0.3 off
bgp peer l2vpn-evpn 10.50.0.3 off

bgp peer-group LEAVES member 10.50.0.5

bgp peer-group LEAVES member 2001:db8:50::5
bgp peer filter 2001:db8:50::5 ipv4-unicast in route-policy none
bgp peer mode 2001:db8:50::5 passive
bgp peer next-hop-self 2001:db8:50::5 off
bgp peer mrai 2001:db8:50::5 0
bgp peer bfd 2001:db8:50::5 off interval 200 multiplier 3
"""

START = """
bgp enable
bgp peer enable 10.50.0.2
bgp peer enable 2001:db8:50::5
"""


def parts(*texts):
    return [t.strip() for t in "\n".join(texts).strip().split("\n\n")]


class TestBGPConfig(VppTestCase):
    """show bgp config"""

    # Configuration commands that are not in the output under their own name:
    # another form of one that is, or not configuration
    OTHER = {
        "bgp disable",
        "bgp l2vpn evpn limits",  # bgp limits
        "bgp l2vpn evpn route-map",  # bgp route-map
        "bgp peer connect",  # bgp peer enable
        "bgp peer disable",
        "bgp peer delete",
        "bgp peer set",  # one command for each option
        "bgp evpn withdraw mac-ip",
        "bgp evpn withdraw imet",
        "bgp evpn withdraw prefix",
        "bgp send route-refresh",
        "bgp memory-trace",
    }
    KEYS = {"bgp peer password", "bgp peer tcp-ao"}

    # The framework reserves cores for one VPP; test_04 has two
    @classmethod
    def get_cores_required(cls):
        return 2 * super().get_cores_required()

    @classmethod
    def assign_cores(cls, cores):
        n = len(cores) // 2
        super().assign_cores(cores[:n])
        cls._fresh_cpus = [core[0] for core in cores[n:]]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.interfaces(cls)

    @staticmethod
    def interfaces(case):
        cli = case.vapi.cli
        for _ in range(3):
            cli("create loopback interface")
        for i in range(3):
            cli(f"set interface state loop{i} up")
        cli("set interface ip address loop0 10.50.0.1/24")
        cli("set interface ip address loop0 2001:db8:50::1/64")
        for bd in (100, 101, 500):
            cli(f"create bridge-domain {bd}")
        cli("ip table add 500")
        cli("set interface ip table loop1 500")
        cli("set interface ip address loop1 10.9.0.1/16")
        cli("set interface l2 bridge loop1 500 bvi")
        cli("set interface l2 bridge loop2 100")

    @classmethod
    def fresh(cls):
        """A second VPP with the same interfaces, stopped by stop_fresh"""
        tmp = os.path.join(cls.tempdir, "vpp-fresh")

        def get_tempdir(c):
            os.mkdir(tmp)
            return tmp

        info = VppTestResult.current_test_case_info
        case = type(
            f"{cls.__name__}_Fresh",
            (VppTestCase,),
            {
                "__doc__": "second VPP (not a test)",
                "get_tempdir": classmethod(get_tempdir),
                "cpus": list(cls._fresh_cpus),
                "get_vpp_worker_count": cls.get_vpp_worker_count,
            },
        )
        try:
            case.setUpClass()
        finally:
            # The framework tracks one VPP per process: point it back
            VppTestResult.current_test_case_info = info
            os.chdir(cls.tempdir)
        cls.interfaces(case)
        return case

    @classmethod
    def stop_fresh(cls, case):
        case.tearDownClass()
        os.chdir(cls.tempdir)

    def config(self, case=None):
        """Its parts. The API says the same, without the empty lines."""
        vapi = (case or self).vapi
        out = vapi.cli("show bgp config").replace("\r", "").strip("\n")
        text = [l for l in out.split("\n") if l.strip()]
        api = [d.command for d in vapi.bgp_config_dump()]
        self.assertEqual(text if api else [], api)
        ps = "\n".join(l.rstrip() for l in out.split("\n")).split("\n\n")
        return [p.strip() for p in ps if p.strip()]

    def run_file(self, case, lines):
        """As a file for exec: "$" starts a macro there. It stops at the first
        error."""
        path = os.path.join(case.tempdir, "bgp-config")
        with open(path, "w") as f:
            f.write("\n".join(l.replace("$", "\\$") for l in lines) + "\n")
        case.vapi.cli(f"exec {path}")

    def test_01_empty(self):
        """Nothing configured, or only what is as by default"""
        self.assertEqual(
            self.vapi.cli("show bgp config").strip(), "No BGP configuration"
        )
        self.assertEqual(list(self.vapi.bgp_config_dump()), [])
        self.vapi.cli("bgp prefix-list X seq 1 permit 10.0.0.0/8")
        self.vapi.cli("bgp ipv4-unicast maximum-paths 8")
        self.assertEqual(
            self.config(),
            [
                "bgp prefix-list X seq 1 permit 10.0.0.0/8",
                "bgp ipv4-unicast maximum-paths 8",
            ],
        )
        self.vapi.cli("bgp prefix-list X del")
        self.vapi.cli("bgp ipv4-unicast maximum-paths 1")
        self.assertEqual(self.config(), ["No BGP configuration"])

    def test_02_everything(self):
        """Every setting is shown as the command that makes it"""
        self.maxDiff = None
        want = parts(GLOBAL, GROUPS, PEERS, START)
        for line in "\n".join(want).split("\n"):
            self.vapi.cli(line)
        # Learned and redistributed routes are not configuration
        self.vapi.cli("ip route add 10.77.0.0/16 via drop")
        got = self.config()
        self.assertEqual(got, want)

        cmds = {c.strip() for c in self.vapi.cli("show cli").splitlines()}
        cmds = {c for c in cmds if c.split()[:1] == ["bgp"]}
        cmds = {c for c in cmds if not any(x.startswith(c + " ") for x in cmds)}
        text = "\n".join(got) + "\n"
        missing = {c for c in cmds - self.OTHER - self.KEYS if c not in text}
        self.assertEqual(missing, set(), "not in show bgp config")

    def test_03_secrets(self):
        """TCP keys are shown without the secret"""
        cli = self.vapi.cli
        try:
            cli(f"bgp peer password 10.50.0.3 {SECRETS['pw']}")
        except CliFailedCommandError as e:
            self.assertIn("no TCP-MD5", str(e))
            self.skipTest("this VPP has no TCP authentication")
        cli(
            f"bgp peer tcp-ao 2001:db8:50::2 send-id 1 recv-id 2 secret {SECRETS['ao']}"
        )
        cli(f"bgp peer-group LEAVES config   password \t {SECRETS['grp']}")
        cli("bgp peer password 2001:db8:50::5 none")
        cli("bgp peer-group AO remote-as 65011")
        cli(
            "bgp peer-group AO config tcp-ao send-id 3 recv-id 4 algorithm "
            f"aes-128-cmac-96 exclude-options secret\t{SECRETS['ao']}"
        )
        got = "\n".join(self.config())
        for s in SECRETS.values():
            self.assertNotIn(s, got)
            self.assertNotIn(s, cli("show bgp peer-groups"))
        self.assertTrue(got.startswith("# Secrets are not shown"), got)
        for l in (
            "bgp peer password 10.50.0.3 <hidden>",
            "bgp peer tcp-ao 2001:db8:50::2 send-id 1 recv-id 2 algorithm "
            "hmac-sha-1-96 secret <hidden>",
            "bgp peer-group LEAVES config password <hidden>",
            "bgp peer password 2001:db8:50::5 none",
            "bgp peer-group AO config tcp-ao send-id 3 recv-id 4 algorithm "
            "aes-128-cmac-96 exclude-options secret <hidden>",
        ):
            self.assertIn(l + "\n", got)
        # The other member has the group's
        self.assertNotIn("password 10.50.0.5", got)

    def test_04_replay(self):
        """What it says makes the same configuration on a fresh VPP"""
        self.maxDiff = None
        want = self.config()
        lines = "\n".join(want).split("\n")
        self.assertGreater(len(lines), 100)
        case = self.fresh()
        try:
            self.run_file(case, [l.replace("<hidden>", "s3cret") for l in lines])
            self.assertEqual(self.config(case), want)
        finally:
            self.stop_fresh(case)

    def test_05_changes(self):
        """It follows changes, and what is gone: comments, not commands"""
        cli = self.vapi.cli
        member = lambda: [p for p in self.config() if "member 10.50.0.5" in p]
        one = "bgp peer-group LEAVES member 10.50.0.5"
        self.assertEqual(member(), [one])
        cli("bgp peer mrai 10.50.0.5 9")
        self.assertEqual(member(), [f"{one}\nbgp peer mrai 10.50.0.5 9"])
        cli("bgp peer-group LEAVES config mrai 9")
        self.assertEqual(member(), [one])
        # The members keep a setting that leaves the group
        cli("bgp peer-group LEAVES unconfig mrai 9")
        self.assertEqual(member(), [f"{one}\nbgp peer mrai 10.50.0.5 9"])
        self.assertEqual(len(self.vapi.bgp_peer_dump()), 5, "no peer is left over")

        cli("loopback delete-interface intfc loop1")
        cli("loopback delete-interface intfc loop0")
        text = "\n".join(self.config())
        for l in (
            "# bgp l2vpn evpn l3vni 9000 bd 500: its BVI does not exist",
            "# no BVI: bgp evpn announce prefix ::/0 l3vni 9000",
            "# bgp peer update-source 10.50.0.2: its interface was deleted",
            "# bgp peer 10.50.0.2: its interface was deleted",
            "bgp l2vpn evpn vni 5000 bd 100 route-map RM",
        ):
            self.assertIn(l + "\n", text)

        cli("bgp disable")
        text = "\n".join(self.config())
        self.assertNotIn("bgp enable\n", text)
        self.assertIn("bgp peer enable 10.50.0.2", text)
        cli("bgp peer delete 10.50.0.2")
        self.assertNotRegex("\n".join(self.config()), r"bgp peer .*\b10\.50\.0\.2\b")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
