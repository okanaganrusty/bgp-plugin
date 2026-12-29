# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""RPKI-RTR cache (RFC 8210 / 6810) and BMP station (RFC 7854) stubs for the
BGP plugin tests. Driven by bgp_evpn_speaker.py commands:

  rtr_start {port, vrps: [[prefix, len, maxlen, asn], ...], refuse_v1,
             (an IPv4 or IPv6 prefix)
             refresh, retry}
  rtr_set   {vrps, notify}     new VRP set: serial + 1, Serial Notify
  rtr_hang  {on}               read, but don't answer
  rtr_raw   {data: hex}        send these octets to the clients
  rtr_state                    {clients, queries, serial, versions}
  bmp_start {port}
  bmp_received                 decoded messages, oldest first
  bmp_clear
"""

import ipaddress
import socket
import struct
import threading


def _recv_exact(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise ConnectionError
        b += d
    return b


def _listener(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(8)
    return srv


class RtrCache:
    def __init__(self, host, c):
        self.lock = threading.Lock()
        self.sid = c.get("session_id", 4242)
        self.serial = 1
        self.vrps = {tuple(v) for v in c.get("vrps", [])}
        self.history = {}  # serial -> (announced, withdrawn) to the next
        self.refuse_v1 = c.get("refuse_v1", False)
        self.refresh = c.get("refresh", 3600)
        self.retry = c.get("retry", 600)
        self.hang = False  # True; "no-data": like a cache that just started
        self.clients = []  # (sock, version)
        self.queries = []  # (type, version)
        self.srv = _listener(host, c.get("port", 3323))
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while True:
            s, _ = self.srv.accept()
            threading.Thread(target=self.serve, args=(s,), daemon=True).start()

    @staticmethod
    def vrp_pdu(ver, v, announce):
        """IPv4 Prefix PDU, or IPv6 Prefix PDU for an IPv6 prefix"""
        p, ln, mx, asn = v
        if ":" in p:
            return struct.pack(
                "!BBHIBBBB16sI",
                ver,
                6,
                0,
                32,
                1 if announce else 0,
                ln,
                mx,
                0,
                ipaddress.IPv6Address(p).packed,
                asn,
            )
        return struct.pack(
            "!BBHIBBBB4sI",
            ver,
            4,
            0,
            20,
            1 if announce else 0,
            ln,
            mx,
            0,
            ipaddress.IPv4Address(p).packed,
            asn,
        )

    def eod(self, ver):
        if ver == 0:
            return struct.pack("!BBHII", 0, 7, self.sid, 12, self.serial)
        return struct.pack(
            "!BBHIIIII",
            ver,
            7,
            self.sid,
            24,
            self.serial,
            self.refresh,
            self.retry,
            7200,
        )

    def serve(self, s):
        ver = None
        try:
            while True:
                h = _recv_exact(s, 8)
                v, t, _, ln = struct.unpack("!BBHI", h)
                body = _recv_exact(s, ln - 8) if ln > 8 else b""
                with self.lock:
                    self.queries.append((t, v))
                    if self.hang == "no-data" and (v == 0 or not self.refuse_v1):
                        s.sendall(
                            struct.pack("!BBHI", v, 8, 0, 8)
                            if t == 1
                            else struct.pack("!BBHIII", v, 10, 2, 16, 0, 0)
                        )
                        continue
                    if self.hang is True:
                        continue
                    if v == 1 and self.refuse_v1:
                        txt = b"version 1 not supported"
                        s.sendall(
                            struct.pack("!BBHIII", 0, 10, 4, 16 + len(txt), 0, len(txt))
                            + txt
                        )
                        s.close()
                        return
                    if ver is None:
                        ver = v
                        self.clients.append((s, ver))
                    out = b""
                    if t == 2:  # Reset Query
                        out += struct.pack("!BBHI", ver, 3, self.sid, 8)
                        for x in sorted(self.vrps):
                            out += self.vrp_pdu(ver, x, True)
                        out += self.eod(ver)
                    elif t == 1:  # Serial Query
                        (ser,) = struct.unpack("!I", body[:4])
                        if ser != self.serial and ser not in self.history:
                            out += struct.pack("!BBHI", ver, 8, 0, 8)
                        else:
                            out += struct.pack("!BBHI", ver, 3, self.sid, 8)
                            while ser != self.serial:
                                ann, wd = self.history[ser]
                                for x in sorted(wd):
                                    out += self.vrp_pdu(ver, x, False)
                                for x in sorted(ann):
                                    out += self.vrp_pdu(ver, x, True)
                                ser += 1
                            out += self.eod(ver)
                    s.sendall(out)
        except (ConnectionError, OSError):
            pass
        finally:
            with self.lock:
                self.clients = [c for c in self.clients if c[0] is not s]

    def set(self, c):
        new = {tuple(v) for v in c.get("vrps", [])}
        with self.lock:
            self.history[self.serial] = (new - self.vrps, self.vrps - new)
            self.vrps = new
            self.serial += 1
            if c.get("notify", True):
                for s, ver in self.clients:
                    try:
                        s.sendall(
                            struct.pack("!BBHII", ver, 0, self.sid, 12, self.serial)
                        )
                    except OSError:
                        pass
        return {"serial": self.serial}

    def raw(self, c):
        with self.lock:
            for s, _ in self.clients:
                s.sendall(bytes.fromhex(c["data"]))
        return {}

    def state(self):
        with self.lock:
            return {
                "clients": len(self.clients),
                "serial": self.serial,
                "versions": [v for _, v in self.clients],
                "queries": list(self.queries),
            }


def _decode_update(b, two_octet):
    """{withdrawn, prefixes, as_path, eor} of a BGP UPDATE message; with
    MP_REACH_NLRI or MP_UNREACH_NLRI also afi, safi, nlri (hex) and, for the
    first, nexthop (hex). mp_eor: the End-of-RIB of that AFI/SAFI. attrs: the
    other path attributes, {type: value in hex}."""
    out = {"withdrawn": [], "prefixes": [], "as_path": None}
    body = b[19:]
    wl = struct.unpack("!H", body[:2])[0]

    def nlri(x):
        r, i = [], 0
        while i < len(x):
            ln = x[i]
            n = (ln + 7) // 8
            a = x[i + 1 : i + 1 + n] + bytes(4 - n)
            r.append(f"{ipaddress.IPv4Address(a)}/{ln}")
            i += 1 + n
        return r

    out["withdrawn"] = nlri(body[2 : 2 + wl])
    al = struct.unpack("!H", body[2 + wl : 4 + wl])[0]
    attrs = body[4 + wl : 4 + wl + al]
    out["prefixes"] = nlri(body[4 + wl + al :])
    i = 0
    w = 2 if two_octet else 4
    while i + 3 <= len(attrs):
        fl, ty = attrs[i], attrs[i + 1]
        if fl & 0x10:
            ln = struct.unpack("!H", attrs[i + 2 : i + 4])[0]
            v = attrs[i + 4 : i + 4 + ln]
            i += 4 + ln
        else:
            ln = attrs[i + 2]
            v = attrs[i + 3 : i + 3 + ln]
            i += 3 + ln
        if ty == 2:
            path, q = [], 0
            while q + 2 <= len(v):
                n = v[q + 1]
                if v[q] == 2:
                    path += [
                        int.from_bytes(v[q + 2 + w * k : q + 2 + w * (k + 1)], "big")
                        for k in range(n)
                    ]
                q += 2 + w * n
            out["as_path"] = path
        if ty in (14, 15):
            out["afi"], out["safi"] = struct.unpack("!HB", v[:3])
            n = 3
            if ty == 14:
                out["nexthop"] = v[4 : 4 + v[3]].hex()
                n = 5 + v[3]
            out["nlri"] = v[n:].hex()
            out["mp_eor"] = ty == 15 and len(v) == 3
        else:
            out.setdefault("attrs", {})[ty] = v.hex()
    out["eor"] = not (out["withdrawn"] or out["prefixes"] or attrs)
    return out


class BmpStation:
    TYPES = {0: "rm", 1: "stats", 2: "down", 3: "up", 4: "init", 5: "term"}

    def __init__(self, host, c):
        self.lock = threading.Lock()
        self.msgs = []
        self.connections = 0
        self.srv = _listener(host, c.get("port", 1790))
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while True:
            s, _ = self.srv.accept()
            with self.lock:
                self.connections += 1
            threading.Thread(target=self.serve, args=(s,), daemon=True).start()

    def serve(self, s):
        try:
            while True:
                h = _recv_exact(s, 6)
                ver, ln, ty = struct.unpack("!BIB", h)
                body = _recv_exact(s, ln - 6)
                m = {"type": self.TYPES.get(ty, ty), "version": ver}
                if ty in (0, 1, 2, 3):
                    flags = body[1]
                    m["peer"] = str(
                        ipaddress.IPv6Address(body[10:26])
                        if body[1] & 0x80
                        else ipaddress.IPv4Address(body[22:26])
                    )
                    m["peer_as"] = struct.unpack("!I", body[26:30])[0]
                    m["peer_id"] = str(ipaddress.IPv4Address(body[30:34]))
                    m["post_policy"] = bool(flags & 0x40)
                    m["two_octet"] = bool(flags & 0x20)
                    rest = body[42:]
                    if ty == 0:
                        m.update(_decode_update(rest, m["two_octet"]))
                    elif ty == 1:
                        # [[type, value] or [type, AFI, SAFI, value], ...]
                        m["stats"], i = [], 4
                        for _ in range(struct.unpack("!I", rest[:4])[0]):
                            t, n = struct.unpack("!HH", rest[i : i + 4])
                            v = rest[i + 4 : i + 4 + n]
                            m["stats"].append(
                                [t, *struct.unpack("!HBQ", v)]
                                if n == 11
                                else [t, int.from_bytes(v, "big")]
                            )
                            i += 4 + n
                        assert i == len(rest)
                    elif ty == 2:
                        m["reason"] = rest[0]
                        if rest[0] in (1, 3) and len(rest) >= 21:
                            m["notification"] = [rest[1 + 19], rest[1 + 20]]
                    elif ty == 3:
                        m["local"] = str(
                            ipaddress.IPv6Address(rest[:16])
                            if body[1] & 0x80
                            else ipaddress.IPv4Address(rest[12:16])
                        )
                        o1 = struct.unpack("!H", rest[20 + 16 : 20 + 18])[0]
                        m["opens"] = [rest[20 + 18], rest[20 + o1 + 18]]
                elif ty == 4:
                    i, tl = 0, {}
                    while i + 4 <= len(body):
                        t, n = struct.unpack("!HH", body[i : i + 4])
                        tl[t] = body[i + 4 : i + 4 + n].decode(errors="replace")
                        i += 4 + n
                    m["sysdescr"], m["sysname"] = tl.get(1), tl.get(2)
                elif ty == 5:
                    m["reason"] = (
                        struct.unpack("!H", body[4:6])[0] if len(body) >= 6 else None
                    )
                with self.lock:
                    self.msgs.append(m)
        except (ConnectionError, OSError):
            with self.lock:
                self.msgs.append({"type": "closed"})

    def received(self):
        with self.lock:
            return {"messages": list(self.msgs), "connections": self.connections}

    def clear(self):
        with self.lock:
            self.msgs = []
        return {}
