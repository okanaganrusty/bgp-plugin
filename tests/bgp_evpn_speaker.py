#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""Scriptable EVPN BGP speaker for protocol, dataplane, scale and churn tests.

Listens on <listen>:<port> for the VPP BGP plugin (VPP connects actively),
completes the OPEN exchange, and on command announces / withdraws EVPN routes
of every type (1-5) and IPv4 prefixes, packing up to 100 NLRIs per UPDATE. It
keeps the routes it announced and replays them after a reconnect or a
ROUTE-REFRESH, as a real peer would. It also decodes and records everything
VPP sends (routes, End-of-RIB, NOTIFICATIONs, ROUTE-REFRESH, VPP's
capabilities), so tests can check VPP's side of the wire.

Control: one JSON object per line on stdin, one JSON reply per line on
stdout ({"ok": true, ...} or {"ok": false, "error": ...}).

Session
  {"cmd": "wait_established", "timeout": 60, "after": N}
      after (optional): only a connection later than the Nth counts
      ("sessions" in stats), not one that is about to go.
  {"cmd": "config", "mp": ["evpn", "ipv4"], "route_refresh": true,
   "enhanced_rr": true, "add_path": 0..3, "hold": 90, "as4": true}
      Capabilities offered from the next OPEN on (then "close" to apply).
      add_path: 1 receive, 2 send, 3 both (L2VPN EVPN); add_path_ipv4: the
      same for IPv4 unicast ("ipv4" routes then take "path_id").
  {"cmd": "close"}   drop the TCP connection (peer reset)
  {"cmd": "stats"}   routes held, UPDATEs sent, session state, peer_addr
                     (the source address VPP connected from)

Routes we send
  {"cmd": "route", "op": "add"|"del", "type": 1..5, ...fields}
      rd       "a.b.c.d:n" | "asn:n"              (default <vtep>:<vni>)
      path_id  ADD-PATH path ID (sent when negotiated)
      vni      label / VNI;  etag  Ethernet tag (default 0)
      label    MPLS: "encap" is then "mpls" by default, and the label field is
               the label << 4 (NLRI: | 1, bottom of stack); RD and RT still
               come from vni
      encap    "vxlan" (default) | "mpls" | "none": the Encapsulation
               community
      vtep     next hop (Type 4/3: also the originating IP unless "orig")
      esi      20 hex digits (default single-homed 0)
      type 1   per-ES when etag == 4294967295; "esi_label_flags" (1 =
               single-active) adds the ESI Label community
      type 2   "mac", "ip" (optional), "seq" (MAC Mobility), "sticky";
               "l3vni" (Label2) and "rmac": a host route (RFC 9135)
      type 3   "orig" originating IP; PMSI ingress replication added
      type 4   "orig"; ES-Import RT derived from the ESI
      type 5   "prefix" "a.b.c.d/len" or IPv6, "gw", "rmac" (Router's MAC)
      rts      ["asn:val" | "a.b.c.d:val", ...]  (default <--rt-as>:<vni>;
               [] for none)
      as_path  [asn, ...] AS_SEQUENCE (default [<--local-as>], or [] when
               --peer-as equals --local-as: iBGP)
      local_pref  LOCAL_PREF to send (default: none for eBGP, 100 for iBGP)
  {"cmd": "ipv4", "op": "add"|"del", "prefix": "a/b", "nexthop": ip,
   "as_path": [...], "local_pref": n, "med": n, "origin": 0|1|2,
   "rts": ["asn:val", ...]}
  {"cmd": "ipv4s", "op": "add"|"del", "base": "100.64.0.0", "start": S,
   "count": C, "nexthop": ip, "as_path": [...], "rts": [...]}      (bulk)
      Host routes base + i (i in [S, S + C)), as /32, up to 700 per UPDATE.
      A block is withdrawn by the same base, start and count.
  {"cmd": "withdraw_all"}
      Withdraw every IPv4 and EVPN route (test cleanup).
  {"cmd": "imet", "op": "add"|"del", "vni": V, "vteps": [...]}      (bulk)
  {"cmd": "macs", "op": "add"|"del", "vni": V, "start": S, "count": C,
   "vteps": [...], "shift": 0, "seq": 0, "rd_from": "vtep"|"fixed",
   "rt_as": A, "rt_val": V}                                           (bulk)
      MAC i is 02:<vni lo byte>:<i as 4 bytes>, VTEP vteps[(i+shift)%n],
      RD <vtep>:<vni> (or 65535:<vni> with rd_from fixed).
  {"cmd": "refresh", "afi": "evpn"|"ipv4", "subtype": 0|1|2}
      ROUTE-REFRESH to VPP: 0 normal, 1 BoRR, 2 EoRR (RFC 7313).
  {"cmd": "raw", "hex": "..."}   send these bytes as they are
  {"cmd": "eor"}   End-of-RIB for each AFI in "mp" (RFC 4724)
  {"cmd": "forget", "prefixes": ["a/b", ...], "macs": {...}, "imet": {...}}
      Drop routes from our table without withdrawing them, as a restarted
      speaker that no longer has them: the next replay leaves them out.
  config also takes "gr": null | {"time": s, "afis": ["ipv4", "evpn"],
  "fwd": true} (Graceful Restart capability) and "eor": true (End-of-RIB
  after each replay), "llgr": null | {"time": s, "afis": [...], "fwd": true}
  (Long-Lived Graceful Restart, RFC 9494), "refuse": true (close incoming
  connections: the speaker stays down), "open_raw": null | {"version", "as",
  "hold", "id", "params": hex} (an OPEN with these fields wrong).

What VPP sent
  {"cmd": "received", "clear": false}
      routes: current table of VPP's routes (decoded, with "as_path" and
      "local_pref" (None when absent)); eor: AFIs whose
      End-of-RIB arrived; notifications: [[code, subcode], ...];
      refreshes: [[afi, subtype], ...]; vpp_caps; negotiated; updates.
      clear: reset eor / notifications / refreshes / updates (not routes).

  {"cmd": "quit"}

Self-test (codec round trip, no VPP needed):
  python3 bgp_evpn_speaker.py --self-test

Example (by hand, in the namespace of the address):
  ip netns exec ns python3 bgp_evpn_speaker.py --listen 10.30.30.2 \\
      --local-as 65001 --router-id 10.30.30.2
"""

import argparse
import json
import socket
import struct
import sys
import threading
import time

MARKER = b"\xff" * 16
AFI_IPV4, SAFI_UNICAST = 1, 1
AFI_IPV6 = 2
AFI_L2VPN, SAFI_EVPN = 25, 70
MAX_NLRI_PER_UPDATE = 100
MAX_ET = 0xFFFFFFFF


def ip4(a):
    return socket.inet_aton(a)


def ip6(a):
    return socket.inet_pton(socket.AF_INET6, a)


def ip6s(b):
    return socket.inet_ntop(socket.AF_INET6, bytes(b))


def ip4s(b):
    return socket.inet_ntoa(bytes(b))


def mac_s(b):
    return ":".join(f"{x:02x}" for x in b)


def mac_b(s):
    return bytes(int(x, 16) for x in s.split(":"))


def bgp_msg(mtype, body):
    return MARKER + struct.pack("!HB", 19 + len(body), mtype) + body


def attr(flags, atype, value):
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, atype, len(value)) + value
    return struct.pack("!BBB", flags, atype, len(value)) + value


def label3(v):
    return struct.pack("!I", v)[1:]


def rd_bytes(rd):
    a, n = rd.rsplit(":", 1)
    n = int(n)
    if "." in a:
        return struct.pack("!H", 1) + ip4(a) + struct.pack("!H", n & 0xFFFF)
    a = int(a)
    if a > 0xFFFF:
        return struct.pack("!HIH", 2, a, n & 0xFFFF)
    return struct.pack("!HHI", 0, a, n)


def rd_str(b):
    t = struct.unpack("!H", b[:2])[0]
    if t == 0:
        return "%d:%d" % struct.unpack("!HI", b[2:8])
    if t == 1:
        return "%s:%d" % (ip4s(b[2:6]), struct.unpack("!H", b[6:8])[0])
    if t == 2:
        return "%d:%d" % struct.unpack("!IH", b[2:8])
    return b.hex()


def rt_bytes(rt):
    a, v = rt.rsplit(":", 1)
    v = int(v)
    if "." in a:
        return struct.pack("!BB", 0x01, 0x02) + ip4(a) + struct.pack("!H", v)
    a = int(a)
    if a > 0xFFFF:
        return struct.pack("!BBIH", 0x02, 0x02, a, v)
    return struct.pack("!BBHI", 0x00, 0x02, a, v)


WK_COMM = {
    "no-export": 0xFFFFFF01,
    "no-advertise": 0xFFFFFF02,
    "no-export-subconfed": 0xFFFFFF03,
}


def comm_int(s):
    if s in WK_COMM:
        return WK_COMM[s]
    a, b = s.split(":")
    return int(a) << 16 | int(b)


def comm_str(c):
    for k, v in WK_COMM.items():
        if v == c:
            return k
    return "%d:%d" % (c >> 16, c & 0xFFFF)


def mac_bytes(vni, i):
    return bytes([0x02, vni & 0xFF]) + struct.pack("!I", i)


def decode_ext_communities(v):
    out = {
        "rts": [],
        "encap": None,
        "mobility_seq": None,
        "sticky": False,
        "esi_label_flags": None,
        "rmac": None,
        "es_import": None,
        "df": None,
    }
    for i in range(0, len(v) - 7, 8):
        e = v[i : i + 8]
        t, st = e[0], e[1]
        if st == 0x02 and (t & 0x3F) == 0x00:
            out["rts"].append("%d:%d" % struct.unpack("!HI", e[2:8]))
        elif st == 0x02 and (t & 0x3F) == 0x01:
            out["rts"].append("%s:%d" % (ip4s(e[2:6]), struct.unpack("!H", e[6:8])[0]))
        elif st == 0x02 and (t & 0x3F) == 0x02:
            out["rts"].append("%d:%d" % struct.unpack("!IH", e[2:8]))
        elif t == 0x03 and st == 0x0C:
            out["encap"] = struct.unpack("!H", e[6:8])[0]
        elif t == 0x06 and st == 0x00:
            out["mobility_seq"] = struct.unpack("!I", e[4:8])[0]
            out["sticky"] = bool(e[2] & 1)
        elif t == 0x06 and st == 0x01:
            out["esi_label_flags"] = e[2]
        elif t == 0x06 and st == 0x02:
            out["es_import"] = mac_s(e[2:8])
        elif t == 0x06 and st == 0x03:
            out["rmac"] = mac_s(e[2:8])
        elif t == 0x06 and st == 0x06:
            alg, caps, _, pref = struct.unpack("!BHBH", e[2:8])
            out["df"] = [alg, caps, pref]
    return out


def nlri_key(rtype, b):
    """What identifies a route: without its labels (RFC 7432 7.1, 7.2; RFC
    9136 3.1), so a changed label replaces the route."""
    end = {1: 22, 2: 30 + b[29] // 8 if rtype == 2 else 0, 5: 23 + (len(b) - 26) // 2}
    return b[: end.get(rtype, len(b))].hex()


def decode_evpn_nlri(rtype, b):
    """Decode one EVPN NLRI body (after type/length) to a dict."""
    d = {"type": rtype, "rd": rd_str(b[:8])}
    if rtype == 1:
        d.update(
            esi=b[8:18].hex(),
            etag=struct.unpack("!I", b[18:22])[0],
            label=int.from_bytes(b[22:25], "big") if len(b) >= 25 else None,
        )
    elif rtype == 2:
        iplen = b[29]
        n = iplen // 8
        d.update(
            esi=b[8:18].hex(),
            etag=struct.unpack("!I", b[18:22])[0],
            mac=mac_s(b[23:29]),
            ip=ip4s(b[30:34]) if iplen == 32 else None,
            label=(
                int.from_bytes(b[30 + n : 33 + n], "big") if len(b) >= 33 + n else None
            ),
        )
    elif rtype == 3:
        d.update(etag=struct.unpack("!I", b[8:12])[0], orig=ip4s(b[13:17]))
    elif rtype == 4:
        d.update(esi=b[8:18].hex(), orig=ip4s(b[19:23]))
    elif rtype == 5:
        # RFC 9136 3.1: 34 octets for IPv4, 58 for IPv6
        n, ips = (16, ip6s) if len(b) > 40 else (4, ip4s)
        d.update(
            esi=b[8:18].hex(),
            etag=struct.unpack("!I", b[18:22])[0],
            prefix="%s/%d" % (ips(b[23 : 23 + n]), b[22]),
            gw=ips(b[23 + n : 23 + 2 * n]),
            label=int.from_bytes(b[23 + 2 * n : 26 + 2 * n], "big"),
        )
    return d


# Socket options of Linux: linux/tcp.h. TCP-AO needs 6.7 with CONFIG_TCP_AO.
TCP_MD5SIG, TCP_AO_ADD_KEY, TCP_AO_DEL_KEY = 14, 38, 39


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def set_ttl(s, addr, ttl):
    if family(addr) == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)


def sockaddr(addr):
    if family(addr) == socket.AF_INET6:
        return struct.pack("=HHI16sI100x", socket.AF_INET6, 0, 0, ip6(addr), 0)
    return struct.pack("=HH4s120x", socket.AF_INET, 0, socket.inet_aton(addr))


def set_md5(s, peer, secret):
    s.setsockopt(
        socket.IPPROTO_TCP,
        TCP_MD5SIG,
        sockaddr(peer) + struct.pack("=BBHi80s", 0, 0, len(secret), 0, secret.encode()),
    )


def set_ao(s, peer, k):
    s.setsockopt(
        socket.IPPROTO_TCP,
        TCP_AO_ADD_KEY,
        sockaddr(peer)
        + struct.pack(
            "=64siIHBBBBBB80s",
            k.get("alg", "hmac(sha1)").encode(),
            0,
            2 if k.get("rnext") else 0,
            0,
            128 if ":" in peer else 32,
            k["send_id"],
            k["recv_id"],
            12,
            0,
            len(k["secret"]),
            k["secret"].encode(),
        ),
    )


def del_ao(s, peer, k):
    s.setsockopt(
        socket.IPPROTO_TCP,
        TCP_AO_DEL_KEY,
        sockaddr(peer)
        + struct.pack(
            "=iIHBBBBBB",
            0,
            0,
            0,
            128 if ":" in peer else 32,
            k["send_id"],
            k["recv_id"],
            0,
            0,
            0,
        ),
    )


class Speaker:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()  # socket writes and state
        self.sock = None
        self.established = threading.Event()
        self.sessions = 0  # TCP connections accepted from VPP
        self.updates_sent = 0
        self.refreshes = 0
        self.cfg = {
            "mp": ["evpn", "ipv4"],
            "route_refresh": True,
            "enhanced_rr": True,
            "add_path": 0,
            "add_path_ipv4": 0,
            "add_path_ipv6": 0,
            "ext_nh": False,
            "ext_msg": False,
            "per_update": 0,
            "ttl": 0,
            "hold": args.hold,
            "as4": True,
            "gr": None,
            "eor": False,
            "llgr": None,
            "refuse": False,
            "open_raw": None,
            "silent": False,  # no OPEN from us
        }
        self.as4 = False  # 4-octet AS negotiated (both offered it)
        self.vpp_caps = {}
        self.tx_addpath = self.rx_addpath = False
        self.tx_addpath4 = self.rx_addpath4 = False
        self.tx_addpath6 = self.rx_addpath6 = False
        self.err = False
        # Our routes: (path_id, nlri) -> attribute tuple (see attrs_bytes)
        self.routes = {}
        self.ipv4_routes = {}
        self.mp_routes = {}  # (afi, prefix, path_id) -> (nexthop, attrs...)
        self.ipv4_blocks = {}  # (base, start, count) -> attribute bytes
        self.ipv6_blocks = {}  # (start, count) -> (attributes, next hop)
        # What VPP sent
        self.rx_routes = {}
        self.rx_eor, self.rx_notifications, self.rx_refreshes = [], [], []
        self.rx_shutdown_msg = None
        self.rx_updates = 0

    # -- session -----------------------------------------------------------
    def open_msg(self):
        caps = b""
        fams = {
            "evpn": (AFI_L2VPN, SAFI_EVPN),
            "ipv4": (AFI_IPV4, SAFI_UNICAST),
            "ipv6": (AFI_IPV6, SAFI_UNICAST),
        }
        for f in self.cfg["mp"]:
            afi, safi = fams[f]
            caps += struct.pack("!BBHBB", 1, 4, afi, 0, safi)
        if self.cfg["route_refresh"]:
            caps += struct.pack("!BB", 2, 0)
        if self.cfg["enhanced_rr"]:
            caps += struct.pack("!BB", 70, 0)
        ap = b""
        if self.cfg["add_path"]:
            ap += struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, self.cfg["add_path"])
        if self.cfg["add_path_ipv4"]:
            ap += struct.pack("!HBB", AFI_IPV4, SAFI_UNICAST, self.cfg["add_path_ipv4"])
        if self.cfg["add_path_ipv6"]:
            ap += struct.pack("!HBB", AFI_IPV6, SAFI_UNICAST, self.cfg["add_path_ipv6"])
        if ap:
            caps += struct.pack("!BB", 69, len(ap)) + ap
        if self.cfg["as4"]:
            caps += struct.pack("!BBI", 65, 4, self.args.local_as)
        if self.cfg["ext_msg"]:  # RFC 8654
            caps += struct.pack("!BB", 6, 0)
        if self.cfg["ext_nh"]:  # RFC 8950: IPv4 unicast, IPv6 next hop
            caps += struct.pack("!BBHHH", 5, 6, AFI_IPV4, SAFI_UNICAST, AFI_IPV6)
        gr = self.cfg["gr"]
        if gr is not None:
            v = struct.pack("!H", gr.get("time", 120) & 0xFFF)
            for f in gr.get("afis", []):
                afi, safi = fams[f]
                v += struct.pack("!HBB", afi, safi, 0x80 if gr.get("fwd", True) else 0)
            caps += struct.pack("!BB", 64, len(v)) + v
        ll = self.cfg["llgr"]
        if ll is not None:
            v = b""
            for f in ll.get("afis", []):
                afi, safi = fams[f]
                v += struct.pack("!HBB", afi, safi, 0x80 if ll.get("fwd", True) else 0)
                v += ll.get("time", 3600).to_bytes(3, "big")
            caps += struct.pack("!BB", 71, len(v)) + v
        params = struct.pack("!BB", 2, len(caps)) + caps
        # Wrong on purpose, for the OPEN error tests
        bad = self.cfg["open_raw"] or {}
        params = bytes.fromhex(bad["params"]) if "params" in bad else params
        my_as = self.args.local_as if self.args.local_as <= 0xFFFF else 23456
        if "as" in bad:  # with no 4-octet AS capability to contradict it
            my_as = bad["as"]
        body = (
            struct.pack(
                "!BHH4sB",
                bad.get("version", 4),
                my_as,
                bad.get("hold", self.cfg["hold"]),
                ip4(bad.get("id", self.args.router_id)),
                len(params),
            )
            + params
        )
        return bgp_msg(1, body)

    def parse_vpp_open(self, body):
        caps = {
            "mp": [],
            "route_refresh": False,
            "enhanced_rr": False,
            "add_path": 0,
            "add_path_ipv4": 0,
            "add_path_ipv6": 0,
        }
        off, end = 10, 10 + body[9]
        while off + 2 <= end:
            ptype, plen = body[off], body[off + 1]
            p = body[off + 2 : off + 2 + plen]
            off += 2 + plen
            if ptype != 2:
                continue
            c = 0
            while c + 2 <= len(p):
                code, clen = p[c], p[c + 1]
                v = p[c + 2 : c + 2 + clen]
                c += 2 + clen
                if code == 1 and clen >= 4:
                    afi, safi = struct.unpack("!H", v[:2])[0], v[3]
                    caps["mp"].append(
                        {(1, 1): "ipv4", (25, 70): "evpn", (2, 1): "ipv6"}.get(
                            (afi, safi), f"{afi}/{safi}"
                        )
                    )
                elif code == 2:
                    caps["route_refresh"] = True
                elif code == 70:
                    caps["enhanced_rr"] = True
                elif code == 64 and clen >= 2:
                    caps["gr"] = {
                        "time": struct.unpack("!H", v[:2])[0] & 0xFFF,
                        "afis": (clen - 2) // 4,
                    }
                elif code == 71:
                    caps["llgr"] = clen // 7
                elif code == 6:
                    caps["ext_msg"] = True
                elif code == 5:
                    caps["ext_nh"] = any(
                        struct.unpack("!HHH", v[i : i + 6])
                        == (AFI_IPV4, SAFI_UNICAST, AFI_IPV6)
                        for i in range(0, clen - 5, 6)
                    )
                elif code == 65 and clen >= 4:
                    caps["as4"] = struct.unpack("!I", v[:4])[0]
                elif code == 69:
                    for i in range(0, clen - 3, 4):
                        afi = struct.unpack("!H", v[i : i + 2])[0]
                        if afi == AFI_L2VPN:
                            caps["add_path"] = v[i + 3]
                        elif afi == AFI_IPV4 and v[i + 2] == SAFI_UNICAST:
                            caps["add_path_ipv4"] = v[i + 3]
                        elif afi == AFI_IPV6 and v[i + 2] == SAFI_UNICAST:
                            caps["add_path_ipv6"] = v[i + 3]
        self.vpp_caps = caps
        self.as4 = bool(self.cfg["as4"] and caps.get("as4"))
        ours = self.cfg["add_path"]
        self.rx_addpath = bool(ours & 1 and caps["add_path"] & 2)
        self.tx_addpath = bool(ours & 2 and caps["add_path"] & 1)
        ours = self.cfg["add_path_ipv4"]
        self.rx_addpath4 = bool(ours & 1 and caps["add_path_ipv4"] & 2)
        self.tx_addpath4 = bool(ours & 2 and caps["add_path_ipv4"] & 1)
        ours = self.cfg["add_path_ipv6"]
        self.rx_addpath6 = bool(ours & 1 and caps["add_path_ipv6"] & 2)
        self.tx_addpath6 = bool(ours & 2 and caps["add_path_ipv6"] & 1)
        self.err = self.cfg["enhanced_rr"] and caps["enhanced_rr"]

    def send(self, data):
        s = self.sock
        if s is None:
            return False
        try:
            s.sendall(data)
            return True
        except OSError:
            return False

    def reader(self, s):
        buf = b""
        got_open = False
        while True:
            try:
                d = s.recv(65536)
            except OSError:
                break
            if not d:
                break
            buf += d
            while len(buf) >= 19:
                ln = struct.unpack("!H", buf[16:18])[0]
                if len(buf) < ln:
                    break
                mtype, body, buf = buf[18], buf[19:ln], buf[ln:]
                with self.lock:
                    self.handle(mtype, body, got_open)
                if mtype == 1:
                    got_open = True
        with self.lock:
            if self.sock is s:
                self.sock = None
                self.established.clear()
        try:
            s.close()
        except OSError:
            pass

    def handle(self, mtype, body, got_open):
        """Lock held."""
        if mtype == 1 and not got_open:
            self.parse_vpp_open(body)
            if not self.cfg["silent"]:
                self.send(bgp_msg(4, b""))
        elif mtype == 4 and got_open and not self.established.is_set():
            self.established.set()
            self.replay()
        elif mtype == 2:
            self.rx_updates += 1
            try:
                self.decode_update(body)
            except Exception as e:  # record, keep going
                sys.stderr.write(f"undecodable UPDATE from VPP: {e!r}\n")
        elif mtype == 5 and self.established.is_set():
            afi, subtype = struct.unpack("!H", body[:2])[0], body[2]
            self.rx_refreshes.append(
                [{1: "ipv4", 2: "ipv6", 25: "evpn"}.get(afi, afi), subtype]
            )
            if subtype == 0:
                # Re-send everything, bracketed by BoRR/EoRR when negotiated
                self.refreshes += 1
                if self.err:
                    self.send(bgp_msg(5, struct.pack("!HBB", afi, 1, body[3])))
                self.replay()
                if self.err:
                    self.send(bgp_msg(5, struct.pack("!HBB", afi, 2, body[3])))
        elif mtype == 3:
            self.rx_notifications.append([body[0], body[1]])
            # RFC 9003 shutdown communication
            if body[0] == 6 and body[1] in (2, 4) and len(body) > 3:
                self.rx_shutdown_msg = body[3 : 3 + body[2]].decode("utf-8", "replace")
            sys.stderr.write("NOTIFICATION %u/%u from VPP\n" % (body[0], body[1]))

    def decode_update(self, b):
        wl = struct.unpack("!H", b[:2])[0]
        off = 2
        withdrawn = b[off : off + wl]
        off += wl
        al = struct.unpack("!H", b[off : off + 2])[0]
        off += 2
        attrs_b, nlri = b[off : off + al], b[off + al :]
        if wl == 0 and al == 0 and not nlri:
            self.rx_eor.append("ipv4")
            return
        a = {
            "nexthop": None,
            "ec": decode_ext_communities(b""),
            "pmsi": None,
            "as_path": None,
            "local_pref": None,
        }
        reach, unreach = [], []
        o = 0
        while o < len(attrs_b):
            fl, ty = attrs_b[o], attrs_b[o + 1]
            if fl & 0x10:
                ln = struct.unpack("!H", attrs_b[o + 2 : o + 4])[0]
                o += 4
            else:
                ln = attrs_b[o + 2]
                o += 3
            v = attrs_b[o : o + ln]
            o += ln
            if ty in (2, 17):
                w = 4 if self.as4 or ty == 17 else 2  # all segments
                path, confed, q = [], [], 0
                while q + 2 <= len(v):
                    n = v[q + 1]
                    seg = [
                        int.from_bytes(v[q + 2 + w * k : q + 2 + w * (k + 1)], "big")
                        for k in range(n)
                    ]
                    # AS_CONFED_SEQUENCE / SET (RFC 5065) kept apart
                    (confed if v[q] in (3, 4) else path).extend(seg)
                    q += 2 + w * n
                a["as_path" if ty == 2 else "as4_path"] = path
                if ty == 2:
                    a["confed"] = confed
            elif ty == 5:
                a["local_pref"] = struct.unpack("!I", v[:4])[0]
            elif ty == 1:
                a["origin"] = v[0]
            elif ty == 4:
                a["med"] = struct.unpack("!I", v[:4])[0]
            elif ty == 8:
                a["communities"] = [
                    comm_str(struct.unpack("!I", v[i : i + 4])[0])
                    for i in range(0, len(v), 4)
                ]
            elif ty == 32:
                a["large"] = [
                    "%d:%d:%d" % struct.unpack("!III", v[i : i + 12])
                    for i in range(0, len(v), 12)
                ]
            elif ty in (7, 18):
                w = 4 if (self.as4 or ty == 18) else 2
                asn = int.from_bytes(v[:w], "big")
                if ty == 7 and (a.get("aggregator") or [0])[0] != 23456:
                    a["aggregator"] = [asn, ip4s(v[w : w + 4])]
                elif ty == 18 or asn != 23456:
                    a["aggregator"] = [asn, ip4s(v[w : w + 4])]
            elif ty == 6:
                a["atomic"] = True
            elif ty not in (1, 2, 3, 6, 14, 15, 16, 17, 22):
                a.setdefault("other", {})[str(ty)] = [fl, v.hex()]
            elif ty == 3:
                a["nexthop"] = ip4s(v)
            elif ty == 16:
                a["ec"] = decode_ext_communities(v)
                a["ec_raw"] = v.hex()
            elif ty == 22:
                a["pmsi"] = {
                    "tunnel_type": v[1],
                    "label": int.from_bytes(v[2:5], "big"),
                    "id": ip4s(v[5:9]) if len(v) >= 9 else None,
                }
            elif ty in (14, 15):
                afi, safi = struct.unpack("!H", v[:2])[0], v[2]
                if safi == SAFI_UNICAST and afi in (AFI_IPV4, AFI_IPV6):
                    self.rx_mp_unicast(a, ty, afi, v)
                    continue
                if (afi, safi) != (AFI_L2VPN, SAFI_EVPN):
                    continue
                if ty == 14:
                    nhl = v[3]
                    a["nexthop"] = ip4s(v[4:8]) if nhl == 4 else v[4 : 4 + nhl].hex()
                    p = 4 + nhl + 1
                else:
                    p = 3
                    if p == len(v):
                        self.rx_eor.append("evpn")
                while p < len(v):
                    pid = 0
                    if self.rx_addpath:
                        pid = struct.unpack("!I", v[p : p + 4])[0]
                        p += 4
                    rt, rl = v[p], v[p + 1]
                    body = v[p + 2 : p + 2 + rl]
                    p += 2 + rl
                    (reach if ty == 14 else unreach).append((pid, rt, body))
        # A 2-octet session: AS4_PATH holds the real tail (RFC 6793 4.2.3)
        a4 = a.pop("as4_path", None)
        if a4 and a["as_path"] is not None and len(a4) <= len(a["as_path"]):
            a["as_path"] = a["as_path"][: len(a["as_path"]) - len(a4)] + a4
        # IPv6 unicast, and IPv4 in MP_REACH (next hop maybe IPv6, RFC 8950)
        for ty, afi, nh, pfxs in a.pop("mp", []):
            fam = "ipv6" if afi == AFI_IPV6 else "ipv4"
            for pid, pfx in pfxs:
                key = (fam, pid, 0, pfx)
                if ty == 15:
                    self.rx_routes.pop(key, None)
                    continue
                self.rx_routes[key] = {
                    "afi": fam,
                    "prefix": pfx,
                    "path_id": pid,
                    "nexthop": ip4s(nh) if len(nh) == 4 else ip6s(nh[:16]),
                    "nexthop_ll": ip6s(nh[16:32]) if len(nh) == 32 else None,
                    "as_path": a["as_path"],
                    "local_pref": a["local_pref"],
                    "med": a.get("med"),
                    "communities": a.get("communities", []),
                    "large": a.get("large", []),
                    "aggregator": a.get("aggregator"),
                    "other": a.get("other", {}),
                    "rts": a["ec"]["rts"],
                    "ec_raw": a.get("ec_raw", ""),
                }
        for pid, rt, body in unreach:
            self.rx_routes.pop(("evpn", pid, rt, nlri_key(rt, body)), None)
        for pid, rt, body in reach:
            d = decode_evpn_nlri(rt, body)
            d.update(
                afi="evpn",
                path_id=pid,
                nexthop=a["nexthop"],
                pmsi=a["pmsi"],
                as_path=a["as_path"],
                local_pref=a["local_pref"],
                **a["ec"],
            )
            self.rx_routes[("evpn", pid, rt, nlri_key(rt, body))] = d
        # IPv4 withdrawals and NLRI
        for blob, add in ((withdrawn, False), (nlri, True)):
            q = 0
            while q < len(blob):
                pid = 0
                if self.rx_addpath4:
                    pid = struct.unpack("!I", blob[q : q + 4])[0]
                    q += 4
                plen = blob[q]
                nb = (plen + 7) // 8
                pfx = ip4s(blob[q + 1 : q + 1 + nb] + bytes(4 - nb))
                q += 1 + nb
                key = ("ipv4", pid, 0, f"{pfx}/{plen}")
                if add:
                    self.rx_routes[key] = {
                        "afi": "ipv4",
                        "prefix": f"{pfx}/{plen}",
                        "path_id": pid,
                        "nexthop": a["nexthop"],
                        "as_path": a["as_path"],
                        "confed": a.get("confed", []),
                        "local_pref": a["local_pref"],
                        "med": a.get("med"),
                        "origin": a.get("origin"),
                        "communities": a.get("communities", []),
                        "large": a.get("large", []),
                        "aggregator": a.get("aggregator"),
                        "atomic": a.get("atomic", False),
                        "other": a.get("other", {}),
                        "rts": a["ec"]["rts"],
                        "ec_raw": a.get("ec_raw", ""),
                    }
                else:
                    self.rx_routes.pop(key, None)

    def accept_loop(self):
        srv = socket.socket(family(self.args.listen), socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.args.listen, self.args.port))
        srv.listen(4)
        self.srv = srv
        while True:
            s, peer = srv.accept()
            if self.cfg["refuse"]:  # down for a while (restart tests)
                s.close()
                continue
            with self.lock:
                self.start_session(s, peer[0])

    def start_session(self, s, peer):
        """A connected socket becomes the session. Lock held."""
        self.peer_addr = peer  # VPP's source address for the session
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.cfg["ttl"]:
            set_ttl(s, self.args.listen, self.cfg["ttl"])
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.established.clear()
        self.rx_routes.clear()  # a new session starts empty
        self.sock = s
        self.sessions += 1
        if not self.cfg["silent"]:
            self.send(self.open_msg())
        threading.Thread(target=self.reader, args=(s,), daemon=True).start()

    def cmd_tcp_key(self, c):
        """TCP-MD5 / TCP-AO of the Linux kernel, on the listener (copied to
        the connections it accepts) and, with "live", on the session too."""
        socks = [self.srv] + ([self.sock] if c.get("live") and self.sock else [])
        for s in socks:
            if c["op"] == "md5":  # no secret: none
                set_md5(s, c["peer"], c.get("secret", ""))
            elif c["op"] == "ao_add":
                # Linux takes "rnext" for a connection only, not a listener
                set_ao(s, c["peer"], dict(c, rnext=0) if s is self.srv else c)
            else:
                del_ao(s, c["peer"], c)
        return {}

    def cmd_connect(self, c):
        """Connect to VPP instead of waiting for it."""
        s = socket.socket(family(self.args.listen), socket.SOCK_STREAM)
        s.settimeout(c.get("within", 5))
        s.bind((self.args.listen, 0))
        if c.get("md5"):
            set_md5(s, c["peer"], c["md5"])
        for k in c.get("ao", []):
            set_ao(s, c["peer"], k)
        try:
            s.connect((c["peer"], 179))
        except OSError as e:
            s.close()
            return {"connected": False, "reason": str(e)}
        s.settimeout(None)
        self.start_session(s, c["peer"])
        return {"connected": True}

    def cmd_second(self, c):
        """A second connection, to VPP, with an OPEN whose BGP Identifier is
        "id": what VPP sends on it within "within" seconds."""
        s = socket.socket(family(self.args.listen), socket.SOCK_STREAM)
        s.settimeout(c.get("within", 3))
        s.bind((self.args.listen, 0))
        types, buf, closed = [], b"", False
        try:
            s.connect((c["peer"], 179))
            old, self.cfg["open_raw"] = self.cfg["open_raw"], {"id": c["id"]}
            s.sendall(self.open_msg())
            self.cfg["open_raw"] = old
            while True:
                d = s.recv(65536)
                if not d:
                    closed = True
                    break
                buf += d
                while len(buf) >= 19:
                    types.append(buf[18])
                    buf = buf[int.from_bytes(buf[16:18], "big") :]
        except socket.timeout:
            pass
        except OSError:
            closed = True
        s.close()
        return {"types": types, "closed": closed}

    def keepalive_loop(self):
        while True:
            time.sleep(max(1, self.cfg["hold"] // 3))
            with self.lock:
                if self.established.is_set():
                    self.send(bgp_msg(4, b""))

    # -- encoding ------------------------------------------------------------
    def ibgp(self):
        return getattr(self.args, "peer_as", None) == self.args.local_as

    def path_attrs(self, as_path=None, local_pref=None, med=None, origin=0):
        """ORIGIN, AS_PATH, (when given) MED and (iBGP, or when given)
        LOCAL_PREF."""
        if as_path is None:
            as_path = () if self.ibgp() else (self.args.local_as,)
        # A leading list: AS_CONFED_SEQUENCE (RFC 5065), e.g. [[65003], 1]
        confed = ()
        if as_path and isinstance(as_path[0], (list, tuple)):
            confed, as_path = tuple(as_path[0]), tuple(as_path[1:])
        # A trailing list: AS_SET, e.g. [1, [2, 3]]
        as_set = ()
        if as_path and isinstance(as_path[-1], (list, tuple)):
            as_path, as_set = tuple(as_path[:-1]), tuple(as_path[-1])

        def one(t, asns, w):
            return b"".join(  # at most 255 ASNs in a segment
                struct.pack("!BB", t, len(asns[i : i + 255]))
                + b"".join(
                    (x if w == 4 or x <= 0xFFFF else 23456).to_bytes(w, "big")
                    for x in asns[i : i + 255]
                )
                for i in range(0, len(asns), 255)
            )

        def seg(w):
            return one(3, confed, w) + one(2, as_path, w) + one(1, as_set, w)

        out = attr(0x40, 1, bytes([origin])) + attr(0x40, 2, seg(4 if self.as4 else 2))
        if not self.as4 and any(x > 0xFFFF for x in as_path):
            out += attr(0xC0, 17, seg(4))  # AS4_PATH (RFC 6793)
        if med is not None:
            out += attr(0x80, 4, struct.pack("!I", med))
        if local_pref is None and self.ibgp():
            local_pref = 100
        if local_pref is not None:
            out += attr(0x40, 5, struct.pack("!I", local_pref))
        return out

    def attrs_bytes(self, at):
        """at = (nexthop, rts, seq, sticky, esi_label_flags, rmac, es_import,
        pmsi[, as_path, local_pref[, encap[, df]]]) -> path attributes (without
        MP_REACH)."""
        nh, rts, seq, sticky, esi_label, rmac, es_import, pmsi = at[:8]
        as_path, local_pref = (at[8], at[9]) if len(at) > 8 else (None, None)
        ext = b"".join(rt_bytes(r) for r in rts)
        tunnel = {"vxlan": 8, "mpls": 10, "none": None}[
            at[10] if len(at) > 10 else "vxlan"
        ]
        if tunnel is not None:
            ext += bytes([0x03, 0x0C, 0, 0, 0, 0, 0, tunnel])
        if seq or sticky:
            ext += struct.pack("!BBBBI", 0x06, 0x00, 1 if sticky else 0, 0, seq)
        if esi_label is not None:
            ext += struct.pack("!BBB", 0x06, 0x01, esi_label) + bytes(5)
        if rmac:
            ext += bytes([0x06, 0x03]) + mac_b(rmac)
        if es_import:
            ext += bytes([0x06, 0x02]) + bytes.fromhex(es_import)
        for alg, caps, pref in at[11] if len(at) > 11 else ():
            ext += struct.pack("!BBBHBH", 0x06, 0x06, alg, caps, 0, pref)
        out = self.path_attrs(as_path, local_pref) + attr(0xC0, 16, ext)
        if pmsi:
            label, tid = pmsi
            out += attr(0xC0, 22, bytes([0, 6]) + label3(label) + ip4(tid))
        return out

    def nlri_wire(self, path_id, nlri):
        return (struct.pack("!I", path_id) if self.tx_addpath else b"") + nlri

    def send_reach(self, at, nlris):
        """nlris: list of (path_id, nlri bytes)."""
        nh = at[0]
        for i in range(0, len(nlris), MAX_NLRI_PER_UPDATE):
            chunk = b"".join(
                self.nlri_wire(p, n) for p, n in nlris[i : i + MAX_NLRI_PER_UPDATE]
            )
            mp = (
                struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4) + ip4(nh) + b"\x00" + chunk
            )
            attrs = self.attrs_bytes(at) + attr(0x80, 14, mp)
            if self.send(bgp_msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)):
                self.updates_sent += 1

    def send_unreach(self, nlris):
        for i in range(0, len(nlris), MAX_NLRI_PER_UPDATE):
            chunk = b"".join(
                self.nlri_wire(p, n) for p, n in nlris[i : i + MAX_NLRI_PER_UPDATE]
            )
            attrs = attr(0x80, 15, struct.pack("!HB", AFI_L2VPN, SAFI_EVPN) + chunk)
            if self.send(bgp_msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)):
                self.updates_sent += 1

    def announce(self, items):
        """items: list of ((path_id, nlri), at); grouped by attributes."""
        groups = {}
        for key, at in items:
            groups.setdefault(at, []).append(key)
        for at, keys in groups.items():
            self.send_reach(at, keys)

    def send_ipv4(
        self,
        prefix,
        nexthop,
        withdraw,
        as_path=None,
        local_pref=None,
        med=None,
        origin=0,
        rts=(),
        communities=(),
        large=(),
        raw="",
    ):
        prefix, _, pid = prefix.partition("#")  # "a/b#path_id"
        a, plen = prefix.split("/")
        plen = int(plen)
        nlri = bytes([plen]) + ip4(a)[: (plen + 7) // 8]
        if self.tx_addpath4:
            nlri = struct.pack("!I", int(pid or 0)) + nlri
        if withdraw:
            body = struct.pack("!H", len(nlri)) + nlri + struct.pack("!H", 0)
        else:
            attrs = self.path_attrs(as_path, local_pref, med, origin) + attr(
                0x40, 3, ip4(nexthop)
            )
            if rts:
                attrs += attr(0xC0, 16, b"".join(rt_bytes(r) for r in rts))
            if communities:
                attrs += attr(
                    0xC0,
                    8,
                    b"".join(struct.pack("!I", comm_int(x)) for x in communities),
                )
            if large:
                attrs += attr(
                    0xC0,
                    32,
                    b"".join(
                        struct.pack("!III", *map(int, x.split(":"))) for x in large
                    ),
                )
            attrs += bytes.fromhex(raw)  # anything else, pre-encoded
            body = struct.pack("!HH", 0, len(attrs)) + attrs + nlri
        self.send(bgp_msg(2, body))

    def replay(self):
        """Lock held. Re-send every route after (re)establishment."""
        self.announce(list(self.routes.items()))
        for pfx, (nh, *attrs) in self.ipv4_routes.items():
            self.send_ipv4(pfx, nh, False, *attrs)
        for (base, start, count), attrs in self.ipv4_blocks.items():
            self.send_ipv4_block(base, start, count, attrs)
        for (start, count), how in self.ipv6_blocks.items():
            self.send_ipv6_block(start, count, *how)
        for (afi, pfx, _), (nh, *args) in self.mp_routes.items():
            self.send_mp(afi, pfx, nh, False, *args)
        if self.cfg["eor"]:
            self.send_eor()

    def send_eor(self):
        """Lock held. End-of-RIB for each of our AFIs (RFC 4724 2)."""
        for f in self.cfg["mp"]:
            if f == "ipv4":
                self.send(bgp_msg(2, struct.pack("!HH", 0, 0)))
            else:
                a = struct.pack(
                    "!BBBHB",
                    0x80,
                    15,
                    3,
                    *(
                        (AFI_IPV6, SAFI_UNICAST)
                        if f == "ipv6"
                        else (AFI_L2VPN, SAFI_EVPN)
                    ),
                )
                self.send(bgp_msg(2, struct.pack("!HH", 0, len(a)) + a))

    IPV4_PER_UPDATE = 700

    def send_ipv4_block(self, base, start, count, attrs):
        """Lock held. Host routes base+start .. base+start+count-1; attrs
        None: withdraw."""
        b = struct.unpack("!I", ip4(base))[0]
        per = self.cfg["per_update"] or self.IPV4_PER_UPDATE
        for i in range(start, start + count, per):
            n = min(per, start + count - i)
            pid = b"\0\0\0\0" if self.tx_addpath4 else b""
            nlri = b"".join(
                pid + b"\x20" + struct.pack("!I", b + j) for j in range(i, i + n)
            )
            if attrs is None:
                body = struct.pack("!H", len(nlri)) + nlri + struct.pack("!H", 0)
            else:
                body = struct.pack("!HH", 0, len(attrs)) + attrs + nlri
            if not self.send(bgp_msg(2, body)):
                return
            self.updates_sent += 1

    def send_ipv6_block(self, start, count, attrs=None, nexthop=None):
        """Lock held. The /64s 2001:db8:<n>::, n (32 bits) from start; attrs
        None: withdraw."""
        per = self.cfg["per_update"] or 400
        for i in range(start, start + count, per):
            nlri = b"".join(
                b"\x40\x20\x01\x0d\xb8" + struct.pack("!I", j)
                for j in range(i, min(i + per, start + count))
            )
            fam = struct.pack("!HB", AFI_IPV6, SAFI_UNICAST)
            if attrs is None:
                a = attr(0x80, 15, fam + nlri)
            else:
                a = attrs + attr(0x80, 14, fam + b"\x10" + ip6(nexthop) + b"\0" + nlri)
            if not self.send(bgp_msg(2, struct.pack("!HH", 0, len(a)) + a)):
                return
            self.updates_sent += 1

    def cmd_withdraw_all(self):
        """Withdraw every IPv4 and EVPN route this speaker announces."""
        up = self.established.is_set()
        for key in list(self.ipv4_blocks):
            if up:
                self.send_ipv4_block(*key, None)
        self.ipv4_blocks.clear()
        for key in list(self.ipv6_blocks):
            if up:
                self.send_ipv6_block(*key)
        self.ipv6_blocks.clear()
        for pfx, (nh, *attrs) in list(self.ipv4_routes.items()):
            if up:
                self.send_ipv4(pfx, nh, True, *attrs)
        self.ipv4_routes.clear()
        keys = list(self.routes)
        self.routes.clear()
        if up and keys:
            self.send_unreach(keys)
        return {}

    def cmd_ipv4s(self, c):
        key = (c.get("base", "100.64.0.0"), c["start"], c["count"])
        if c["op"] == "add":
            path = c.get("as_path")
            attrs = self.path_attrs(tuple(path) if path is not None else None)
            attrs += attr(0x40, 3, ip4(c["nexthop"]))
            if c.get("rts"):
                attrs += attr(0xC0, 16, b"".join(rt_bytes(r) for r in c["rts"]))
            self.ipv4_blocks[key] = attrs
        else:
            attrs = None
            self.ipv4_blocks.pop(key, None)
        if self.established.is_set():
            self.send_ipv4_block(*key, attrs)
        return {"blocks": len(self.ipv4_blocks)}

    def cmd_ipv6s(self, c):
        key, how = (c["start"], c["count"]), ()
        if c["op"] == "add":
            how = (self.path_attrs(), c["nexthop"])
            self.ipv6_blocks[key] = how
        else:
            self.ipv6_blocks.pop(key, None)
        if self.established.is_set():
            self.send_ipv6_block(*key, *how)
        return {"blocks": len(self.ipv6_blocks)}

    # -- route building -----------------------------------------------------
    def default_rts(self, c, vni):
        if "rts" in c:
            return tuple(c["rts"])
        if "rt_as" in c or "rt_val" in c:
            return ("%d:%d" % (c.get("rt_as", self.args.rt_as), c.get("rt_val", vni)),)
        return ("%d:%d" % (self.args.rt_as, vni),)

    def build_route(self, c):
        """Generic route command -> ((path_id, nlri), attribute tuple)."""
        t = c["type"]
        vni = c.get("vni", 0)
        vtep = c.get("vtep", "0.0.0.0")
        orig = c.get("orig", vtep)
        rd = rd_bytes(c.get("rd", f"{vtep}:{vni}"))
        esi = bytes.fromhex(c.get("esi", "00" * 10))
        etag = struct.pack("!I", c.get("etag", 0))
        seq, sticky, esi_label, rmac, es_import, pmsi = 0, False, None, None, None, None
        rts = self.default_rts(c, vni)
        mpls = c.get("label")
        field = vni if mpls is None else mpls << 4 | 1
        field = c.get("raw_label", field)
        if t == 1:
            nlri = rd + esi + etag + label3(field)
            esi_label = c.get("esi_label_flags")
        elif t == 2:
            ip = c.get("ip")
            ipb = (ip6(ip) if ":" in ip else ip4(ip)) if ip else b""
            nlri = (
                rd
                + esi
                + etag
                + bytes([48])
                + mac_b(c["mac"])
                + bytes([8 * len(ipb)])
                + ipb
                + label3(field)
            )
            # Label2: the L3VNI (RFC 9135 symmetric IRB), with "rmac"
            if "l3vni" in c:
                nlri += label3(c["l3vni"])
            rmac = c.get("rmac")
            seq, sticky = c.get("seq", 0), c.get("sticky", False)
        elif t == 3:
            nlri = rd + etag + bytes([32]) + ip4(orig)
            pmsi = (
                (vni if mpls is None else mpls << 4, orig)
                if c.get("pmsi", True)
                else None
            )
        elif t == 4:
            nlri = rd + esi + bytes([32]) + ip4(orig)
            rts = tuple(c.get("rts", []))
            es_import = esi[1:7].hex()
        elif t == 5:
            a, plen = c["prefix"].split("/")
            v6 = ":" in a  # RFC 9136 3.1: 16-byte prefix and gateway
            nlri = (
                rd
                + esi
                + etag
                + bytes([int(plen)])
                + (
                    ip6(a) + ip6(c.get("gw", "::"))
                    if v6
                    else ip4(a) + ip4(c.get("gw", "0.0.0.0"))
                )
                + label3(field)
            )
            rmac = c.get("rmac")
        else:
            raise ValueError(f"route type {t}")
        body = bytes([t, len(nlri)]) + nlri
        path = c.get("as_path")
        return (c.get("path_id", 0), body), (
            vtep,
            rts,
            seq,
            sticky,
            esi_label,
            rmac,
            es_import,
            pmsi,
            tuple(path) if path is not None else None,
            c.get("local_pref"),
            c.get("encap", "vxlan" if mpls is None else "mpls"),
            # DF Election communities
            tuple(map(tuple, c.get("df", ()))),
        )

    # -- commands -----------------------------------------------------------
    def cmd_route(self, c):
        key, at = self.build_route(c)
        if c["op"] == "add":
            self.routes[key] = at
            if self.established.is_set():
                self.announce([(key, at)])
        else:
            self.routes.pop(key, None)
            if self.established.is_set():
                self.send_unreach([key])
        return {"routes": len(self.routes)}

    def cmd_imet(self, c, send=True):
        vni = c["vni"]
        items, wd = [], []
        for vtep in c["vteps"]:
            r = {"type": 3, "vni": vni, "vtep": vtep}
            for k in ("rt_as", "rt_val", "rts"):
                if k in c:
                    r[k] = c[k]
            key, at = self.build_route(r)
            if c["op"] == "add":
                self.routes[key] = at
                items.append((key, at))
            else:
                self.routes.pop(key, None)
                wd.append(key)
        if send and self.established.is_set():
            if items:
                self.announce(items)
            if wd:
                self.send_unreach(wd)
        return {}

    def cmd_macs(self, c, send=True):
        vni, vteps = c["vni"], c["vteps"]
        shift, seq = c.get("shift", 0), c.get("seq", 0)
        fixed = c.get("rd_from", "vtep") == "fixed"
        rts = self.default_rts(c, vni)
        items, wd = [], []
        for i in range(c["start"], c["start"] + c["count"]):
            vtep = vteps[(i + shift) % len(vteps)]
            # rd_from fixed: one RD for all of them, 65535:<vni>, never a
            # VTEP's own <vtep>:<vni> (that would be the same NLRI as the
            # VTEP's route for the MAC, an implicit replace of it).
            rd = rd_bytes(f"65535:{vni}" if fixed else f"{vtep}:{vni}")
            nlri = (
                rd
                + bytes(10)
                + bytes(4)
                + bytes([48])
                + mac_bytes(vni, i)
                + bytes([0])
                + label3(vni)
            )
            key = (0, bytes([2, len(nlri)]) + nlri)
            if c["op"] == "add":
                at = (vtep, rts, seq, False, None, None, None, None)
                self.routes[key] = at
                items.append((key, at))
            else:
                self.routes.pop(key, None)
                wd.append(key)
        if send and self.established.is_set():
            if items:
                self.announce(items)
            if wd:
                self.send_unreach(wd)
        return {"routes": len(self.routes)}

    def rx_mp_unicast(self, a, ty, afi, v):
        """MP_REACH (14) / MP_UNREACH (15) for IPv4 or IPv6 unicast: noted
        after the other attributes (stored in a["mp"])."""
        if ty == 14:
            nhl = v[3]
            nh = v[4 : 4 + nhl]
            p = 4 + nhl + 1
        else:
            nh, p = b"", 3
            if len(v) == 3:
                self.rx_eor.append("ipv4" if afi == AFI_IPV4 else "ipv6")
        pfxs = []
        width = 4 if afi == AFI_IPV4 else 16
        ap = self.rx_addpath6 if afi == AFI_IPV6 else False
        while p < len(v):
            pid = 0
            if ap:
                pid = struct.unpack("!I", v[p : p + 4])[0]
                p += 4
            plen = v[p]
            nb = (plen + 7) // 8
            raw = v[p + 1 : p + 1 + nb] + bytes(width - nb)
            pfxs.append((pid, f"{ip4s(raw) if width == 4 else ip6s(raw)}/{plen}"))
            p += 1 + nb
        a.setdefault("mp", []).append((ty, afi, nh, pfxs))

    def send_mp(
        self,
        afi,
        prefix,
        nexthop,
        withdraw,
        as_path=None,
        local_pref=None,
        med=None,
        communities=(),
        extra="",
        path_id=0,
    ):
        """Lock held. One prefix in MP_REACH / MP_UNREACH (IPv6 unicast, or
        IPv4 with an IPv6 next hop). extra: more attributes, pre-encoded.
        path_id: sent before the prefix with ADD-PATH send for IPv6."""
        a, plen = prefix.split("/")
        plen = int(plen)
        raw = (ip6(a) if afi == AFI_IPV6 else ip4(a))[: (plen + 7) // 8]
        nlri = bytes([plen]) + raw
        if afi == AFI_IPV6 and self.tx_addpath6:
            nlri = struct.pack("!I", path_id) + nlri
        if withdraw:
            mp = struct.pack("!HB", afi, SAFI_UNICAST) + nlri
            attrs = attr(0x80, 15, mp)
        else:
            nh = b"".join(ip6(x) for x in nexthop.split(","))
            mp = struct.pack("!HBB", afi, SAFI_UNICAST, len(nh)) + nh + b"\0" + nlri
            attrs = self.path_attrs(as_path, local_pref, med, 0)
            if communities:
                attrs += attr(
                    0xC0,
                    8,
                    b"".join(struct.pack("!I", comm_int(x)) for x in communities),
                )
            attrs += bytes.fromhex(extra)
            attrs += attr(0x80, 14, mp)
        self.send(bgp_msg(2, struct.pack("!HH", 0, len(attrs)) + attrs))

    def cmd_mp(self, c, afi):
        """{"cmd": "ipv6", "op", "prefix", "nexthop": "g[,ll]", ...} or
        {"cmd": "ipv4_v6nh", ...}: IPv4 with an IPv6 next hop (RFC 8950)."""
        path = c.get("as_path")
        path = tuple(path) if path is not None else None
        args = (
            path,
            c.get("local_pref"),
            c.get("med"),
            tuple(c.get("communities", ())),
            c.get("raw", ""),
            c.get("path_id", 0),
        )
        key = (afi, c["prefix"], c.get("path_id", 0))
        if c["op"] == "add":
            self.mp_routes[key] = (c["nexthop"], *args)
        else:
            self.mp_routes.pop(key, None)
        if self.established.is_set():
            self.send_mp(
                afi, c["prefix"], c.get("nexthop", ""), c["op"] != "add", *args
            )
        return {}

    def cmd_ipv4(self, c):
        path = c.get("as_path")
        path = (
            tuple(tuple(x) if isinstance(x, list) else x for x in path)
            if path is not None
            else None
        )
        attrs = (
            path,
            c.get("local_pref"),
            c.get("med"),
            c.get("origin", 0),
            tuple(c.get("rts", ())),
            tuple(c.get("communities", ())),
            tuple(c.get("large", ())),
            c.get("raw", ""),
        )
        key = c["prefix"] + ("#%d" % c["path_id"] if "path_id" in c else "")
        if c["op"] == "add":
            self.ipv4_routes[key] = (c["nexthop"], *attrs)
        else:
            self.ipv4_routes.pop(key, None)
        if self.established.is_set():
            self.send_ipv4(key, c.get("nexthop", "0.0.0.0"), c["op"] != "add", *attrs)
        return {}

    def cmd_received(self, c):
        r = {
            "routes": list(self.rx_routes.values()),
            "eor": list(self.rx_eor),
            "notifications": list(self.rx_notifications),
            "shutdown_msg": self.rx_shutdown_msg,
            "refreshes": list(self.rx_refreshes),
            "updates": self.rx_updates,
            "vpp_caps": self.vpp_caps,
            "negotiated": {
                "add_path_rx": self.rx_addpath,
                "add_path4_rx": self.rx_addpath4,
                "add_path4_tx": self.tx_addpath4,
                "add_path6_rx": self.rx_addpath6,
                "add_path6_tx": self.tx_addpath6,
                "add_path_tx": self.tx_addpath,
                "enhanced_rr": self.err,
            },
        }
        if c.get("clear"):
            self.rx_eor, self.rx_notifications, self.rx_refreshes = [], [], []
            self.rx_updates = 0
        if c.get("clear_routes"):  # to see what VPP sends again
            self.rx_routes.clear()
        return r

    def cmd_aux(self, cmd, c):
        """RPKI-RTR cache and BMP station stubs (rtr_bmp_stub.py, next to
        this file: loaded by path, the speaker runs with python -I)"""
        import importlib.util
        import os

        spec = importlib.util.spec_from_file_location(
            "rtr_bmp_stub",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "rtr_bmp_stub.py"),
        )
        rtr_bmp_stub = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rtr_bmp_stub)
        if cmd == "rtr_start":
            self.rtr = rtr_bmp_stub.RtrCache(self.args.listen, c)
            return {}
        if cmd == "bmp_start":
            self.bmp = rtr_bmp_stub.BmpStation(self.args.listen, c)
            return {}
        if cmd == "rtr_set":
            return self.rtr.set(c)
        if cmd == "rtr_hang":
            self.rtr.hang = c["on"]
            return {}
        if cmd == "rtr_raw":
            return self.rtr.raw(c)
        if cmd == "rtr_state":
            return self.rtr.state()
        if cmd == "bmp_received":
            return self.bmp.received()
        if cmd == "bmp_clear":
            return self.bmp.clear()
        return {"error": f"unknown command {cmd}"}

    def run(self):
        threading.Thread(target=self.accept_loop, daemon=True).start()
        threading.Thread(target=self.keepalive_loop, daemon=True).start()
        print(json.dumps({"ok": True, "ready": True}), flush=True)
        for line in sys.stdin:
            try:
                c = json.loads(line)
                cmd = c["cmd"]
                if cmd == "wait_established":
                    end = time.time() + c.get("timeout", 60)
                    ok = False
                    while not ok and time.time() < end:
                        with self.lock:
                            ok = self.established.is_set() and self.sessions > c.get(
                                "after", 0
                            )
                        if not ok:
                            time.sleep(0.01)
                    r = {} if ok else {"error": "not established"}
                elif cmd == "quit":
                    print(json.dumps({"ok": True}), flush=True)
                    return
                elif cmd.startswith(("rtr_", "bmp_")):
                    r = self.cmd_aux(cmd, c)
                else:
                    with self.lock:
                        if cmd == "route":
                            r = self.cmd_route(c)
                        elif cmd == "imet":
                            r = self.cmd_imet(c)
                        elif cmd == "macs":
                            r = self.cmd_macs(c)
                        elif cmd == "ipv4":
                            r = self.cmd_ipv4(c)
                        elif cmd == "ipv4s":
                            r = self.cmd_ipv4s(c)
                        elif cmd == "ipv6s":
                            r = self.cmd_ipv6s(c)
                        elif cmd == "ipv6":
                            r = self.cmd_mp(c, AFI_IPV6)
                        elif cmd == "ipv4_v6nh":
                            r = self.cmd_mp(c, AFI_IPV4)
                        elif cmd == "withdraw_all":
                            r = self.cmd_withdraw_all()
                        elif cmd == "config":
                            for k in (
                                "mp",
                                "route_refresh",
                                "enhanced_rr",
                                "add_path",
                                "add_path_ipv4",
                                "add_path_ipv6",
                                "hold",
                                "ext_nh",
                                "ext_msg",
                                "per_update",
                                "ttl",
                                "as4",
                                "gr",
                                "eor",
                                "llgr",
                                "refuse",
                                "open_raw",
                                "silent",
                            ):
                                if k in c:
                                    self.cfg[k] = c[k]
                            # GTSM tests: the SYN-ACK takes the listener's TTL
                            if "ttl" in c and getattr(self, "srv", None):
                                set_ttl(self.srv, self.args.listen, c["ttl"] or 64)
                            r = {}
                        elif cmd == "refresh":
                            afi = {
                                "evpn": AFI_L2VPN,
                                "ipv4": AFI_IPV4,
                                "ipv6": AFI_IPV6,
                            }[c.get("afi", "evpn")]
                            safi = SAFI_EVPN if afi == AFI_L2VPN else SAFI_UNICAST
                            self.send(
                                bgp_msg(
                                    5,
                                    struct.pack("!HBB", afi, c.get("subtype", 0), safi),
                                )
                            )
                            r = {}
                        elif cmd == "raw":
                            r = (
                                {}
                                if self.send(bytes.fromhex(c["hex"]))
                                else {"error": "not connected"}
                            )
                        elif cmd == "received":
                            r = self.cmd_received(c)
                        elif cmd == "tcp_key":
                            r = self.cmd_tcp_key(c)
                        elif cmd == "second":
                            r = self.cmd_second(c)
                        elif cmd == "connect":
                            r = self.cmd_connect(c)
                        elif cmd == "eor":
                            self.send_eor()
                            r = {}
                        elif cmd == "forget":
                            for pfx in c.get("prefixes", []):
                                self.ipv4_routes.pop(pfx, None)
                                for key in [k for k in self.mp_routes if k[1] == pfx]:
                                    del self.mp_routes[key]
                            # "macs" / "imet": the arguments of those
                            # commands; removed with nothing sent
                            if "macs" in c:
                                self.cmd_macs(dict(c["macs"], op="del"), False)
                            if "imet" in c:
                                self.cmd_imet(dict(c["imet"], op="del"), False)
                            r = {}
                        elif cmd == "notify":
                            # {"code", "subcode", "message"}: NOTIFICATION,
                            # then close (RFC 9003 when message is given)
                            body = bytes([c["code"], c["subcode"]])
                            if "message" in c:
                                m = c["message"].encode()
                                body += bytes([len(m)]) + m
                            self.send(bgp_msg(3, body))
                            if self.sock is not None:
                                self.sock.shutdown(socket.SHUT_RDWR)
                            r = {}
                        elif cmd == "close":
                            if self.sock is not None:
                                self.sock.shutdown(socket.SHUT_RDWR)
                            r = {}
                        elif cmd == "stats":
                            r = {
                                "peer_addr": getattr(self, "peer_addr", None),
                                "routes": len(self.routes),
                                "macs": sum(1 for (_, n) in self.routes if n[0] == 2),
                                "imets": sum(1 for (_, n) in self.routes if n[0] == 3),
                                "sessions": self.sessions,
                                "updates_sent": self.updates_sent,
                                "refreshes": self.refreshes,
                                "established": self.established.is_set(),
                            }
                        else:
                            r = {"error": f"unknown command {cmd}"}
                r["ok"] = "error" not in r
            except Exception as e:  # report, keep serving
                r = {"ok": False, "error": repr(e)}
            print(json.dumps(r), flush=True)


def self_test():
    """Encode every route type, decode it back, withdraw it; with and without
    ADD-PATH. Pure Python: runs anywhere (CI) without VPP."""
    import types as _t

    args = _t.SimpleNamespace(
        local_as=65001, router_id="10.0.0.2", rt_as=65000, hold=90, listen="x", port=0
    )

    def body(sp, key, at, unreach=False):
        chunk = sp.nlri_wire(*key)
        if unreach:
            attrs = attr(0x80, 15, struct.pack("!HB", 25, 70) + chunk)
        else:
            mp = struct.pack("!HBB", 25, 70, 4) + ip4(at[0]) + b"\x00" + chunk
            attrs = sp.attrs_bytes(at) + attr(0x80, 14, mp)
        return struct.pack("!HH", 0, len(attrs)) + attrs

    cases = [
        {
            "type": 1,
            "vni": 0,
            "vtep": "9.7.7.1",
            "esi": "0011223344556677889a",
            "etag": MAX_ET,
            "esi_label_flags": 1,
            "rts": ["65000:5000", "65000:6000"],
        },
        {"type": 1, "vni": 5000, "vtep": "9.7.7.1", "esi": "0011223344556677889a"},
        {
            "type": 2,
            "vni": 5000,
            "vtep": "9.1.1.1",
            "mac": "02:00:00:00:00:01",
            "ip": "10.1.0.1",
            "seq": 3,
            "sticky": True,
            "rts": ["65123:5000", "10.9.9.9:7", "4200000001:9"],
        },
        {
            "type": 2,
            "vni": 70000,
            "vtep": "9.1.1.2",
            "mac": "02:00:00:00:00:02",
            "rd": "65001:70000",
            "path_id": 7,
        },
        {"type": 3, "vni": 70000, "vtep": "9.3.3.3", "rd": "65001:70000"},
        {
            "type": 4,
            "vtep": "9.9.9.0",
            "esi": "00aabbccddeeff001122",
            "rd": "9.9.9.0:0",
        },
        {
            "type": 5,
            "vni": 9000,
            "vtep": "9.6.6.1",
            "prefix": "192.168.50.0/24",
            "rmac": "02:00:00:aa:00:01",
        },
    ]
    lengths = {1: 25, 2: 33, 3: 17, 4: 23, 5: 34}  # RFC 7432 / 9136 NLRI sizes
    for addpath in (False, True):
        tx, rx = Speaker(args), Speaker(args)
        tx.tx_addpath = rx.rx_addpath = addpath
        for c in cases:
            key, at = tx.build_route(c)
            want = lengths[c["type"]] + (4 if c.get("ip") else 0)
            assert key[1][1] == want, (c["type"], key[1][1], want)
            rx.decode_update(body(tx, key, at))
            got = [r for r in rx.rx_routes.values() if r["type"] == c["type"]][-1]
            assert got["nexthop"] == c["vtep"] and got["encap"] == 8
            assert got["path_id"] == (c.get("path_id", 0) if addpath else 0)
            if c["type"] == 2:
                assert got["mac"] == c["mac"] and got["label"] == c["vni"]
                assert got["sticky"] == c.get("sticky", False)
                assert (got["mobility_seq"] or 0) == c.get("seq", 0)
                if "rts" in c:
                    assert got["rts"] == c["rts"], got["rts"]
            elif c["type"] == 1 and c.get("etag") == MAX_ET:
                assert got["esi_label_flags"] == 1 and got["rts"] == c["rts"]
            elif c["type"] == 3:
                assert got["pmsi"] == {
                    "tunnel_type": 6,
                    "label": 70000,
                    "id": "9.3.3.3",
                }
            elif c["type"] == 4:
                assert got["es_import"] == "aa:bb:cc:dd:ee:ff" and got["rts"] == []
            elif c["type"] == 5:
                assert got["prefix"] == c["prefix"] and got["rmac"] == c["rmac"]
        for c in cases:
            key, at = tx.build_route(c)
            rx.decode_update(body(tx, key, at, unreach=True))
        assert not rx.rx_routes, rx.rx_routes
    # MPLS: the label in the high-order 20 bits, tunnel type 10 or none
    for c, want in (
        (dict(cases[2], label=1000), (1000 << 4 | 1, 10)),
        (dict(cases[2], label=1000, encap="none"), (1000 << 4 | 1, None)),
        (dict(cases[4], label=1000), (1000 << 4, 10)),
        (dict(cases[6], label=1000), (1000 << 4 | 1, 10)),
    ):
        tx, rx = Speaker(args), Speaker(args)
        key, at = tx.build_route(c)
        rx.decode_update(body(tx, key, at))
        got = list(rx.rx_routes.values())[0]
        label = got["pmsi"]["label"] if c["type"] == 3 else got["label"]
        assert (label, got["encap"]) == want, got
    for c in (cases[1], cases[2], cases[6]):  # a new label: the same route
        tx, rx = Speaker(args), Speaker(args)
        for label in (1000, 1001):
            rx.decode_update(body(tx, *tx.build_route(dict(c, label=label))))
        assert [r["label"] >> 4 for r in rx.rx_routes.values()] == [1001]
        rx.decode_update(body(tx, *tx.build_route(dict(c, label=7)), unreach=True))
        assert not rx.rx_routes
    # AS_PATH / LOCAL_PREF: eBGP default [local-as] and no LOCAL_PREF; iBGP
    # (peer-as == local-as) default empty path and LOCAL_PREF 100; explicit
    # values round-trip.
    import copy

    for peer_as, want_path, want_lp in ((65000, [65001], None), (65001, [], 100)):
        a2 = copy.copy(args)
        a2.peer_as = peer_as
        tx, rx = Speaker(a2), Speaker(a2)
        key, at = tx.build_route(cases[2])
        rx.decode_update(body(tx, key, at))
        got = list(rx.rx_routes.values())[0]
        assert (got["as_path"], got["local_pref"]) == (want_path, want_lp), got
    tx, rx = Speaker(args), Speaker(args)
    key, at = tx.build_route(
        dict(cases[2], as_path=[65001, 65000, 64512], local_pref=250)
    )
    rx.decode_update(body(tx, key, at))
    got = list(rx.rx_routes.values())[0]
    assert (got["as_path"], got["local_pref"]) == ([65001, 65000, 64512], 250), got
    rx = Speaker(args)
    rx.decode_update(struct.pack("!HH", 0, 0))
    rx.decode_update(
        struct.pack("!HH", 0, 6) + attr(0x80, 15, struct.pack("!HB", 25, 70))
    )
    assert rx.rx_eor == ["ipv4", "evpn"]
    print(
        "bgp_evpn_speaker self-test: OK (%d route types, with and without "
        "ADD-PATH, End-of-RIB)" % len(lengths)
    )


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    if "--self-test" in sys.argv:
        self_test()
        return
    p.add_argument("--listen", required=True)
    p.add_argument("--port", type=int, default=179)
    p.add_argument("--local-as", type=int, default=65001)
    p.add_argument("--router-id", required=True)
    p.add_argument(
        "--rt-as",
        type=int,
        default=65000,
        help="AS in the default route target <AS>:<VNI>",
    )
    p.add_argument("--hold", type=int, default=90)
    p.add_argument(
        "--peer-as",
        type=int,
        default=None,
        help="VPP's AS; equal to --local-as: iBGP (empty default "
        "AS_PATH, LOCAL_PREF 100)",
    )
    Speaker(p.parse_args()).run()


if __name__ == "__main__":
    main()
