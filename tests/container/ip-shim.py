#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Minimal `ip` stand-in (pyroute2) for a container without iproute2.

Covers only what VPP's test helpers and the BGP tests run:
  ip netns add|del|delete|list [NAME]
  ip netns exec NAME CMD...
  ip link set DEV up|down
  ip [-6] addr add ADDR/LEN dev DEV [nodad]
  ip route add PFX via GW [dev DEV]
"""

import os, socket, sys
from pyroute2 import IPRoute, netns

a = (
    [x for x in sys.argv[1:] if x not in ("-4", "-6")]
    if sys.argv[1:2] in (["-4"], ["-6"])
    else sys.argv[1:]
)


def die(msg, rc=1):
    print(f"ip-shim: {msg}", file=sys.stderr)
    sys.exit(rc)


if a[:1] == ["netns"]:
    op = a[1] if len(a) > 1 else "list"
    if op == "add":
        if a[2] in netns.listnetns():
            die(f'Cannot create namespace file "/var/run/netns/{a[2]}": File exists')
        netns.create(a[2])
    elif op in ("del", "delete"):
        try:
            netns.remove(a[2])
        except FileNotFoundError:
            die(
                f'Cannot remove namespace file "/var/run/netns/{a[2]}": No such file or directory'
            )
    elif op == "list":
        for n in netns.listnetns():
            print(n)
    elif op == "exec":
        netns.setns(a[2])
        os.execvp(a[3], a[3:])
    else:
        die(f"unsupported: {' '.join(a)}", 2)
elif a[:2] == ["link", "set"]:
    with IPRoute() as ipr:
        idx = ipr.link_lookup(ifname=a[2]) or die(f'Cannot find device "{a[2]}"')
        ipr.link("set", index=idx[0], state="up" if "up" in a[3:] else "down")
elif a[:1] in (["addr"], ["address"]) and a[1] == "add":
    addr, plen = a[2].split("/")
    dev = a[a.index("dev") + 1]
    with IPRoute() as ipr:
        idx = ipr.link_lookup(ifname=dev) or die(f'Cannot find device "{dev}"')
        ipr.addr(
            "add",
            index=idx[0],
            address=addr,
            prefixlen=int(plen),
            family=socket.AF_INET6 if ":" in addr else socket.AF_INET,
            flags=0x02 if "nodad" in a else 0,
        )  # IFA_F_NODAD
elif a[:2] == ["route", "add"]:
    dst = a[2]
    dst, plen = (dst.split("/") + ["32"])[:2]
    kw = {"dst": dst, "dst_len": int(plen)}
    if "via" in a:
        kw["gateway"] = a[a.index("via") + 1]
    with IPRoute() as ipr:
        if "dev" in a:
            kw["oif"] = ipr.link_lookup(ifname=a[a.index("dev") + 1])[0]
        ipr.route("add", **kw)
else:
    die(f"unsupported: {' '.join(a)}", 2)
