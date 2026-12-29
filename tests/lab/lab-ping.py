#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""ICMP echo to an address (the lab container has no ping). Exit 0 when at
least one of the echoes is answered."""

import os
import socket
import struct
import sys
import time


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def main():
    dst = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    ident = os.getpid() & 0xFFFF
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(1)
    ok = 0
    for seq in range(1, count + 1):
        payload = b"bgp-lab" * 4
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!BBHHH", 8, 0, checksum(hdr + payload), ident, seq) + payload
        t0 = time.time()
        s.sendto(pkt, (dst, 0))
        while True:
            try:
                data, _ = s.recvfrom(1500)
            except socket.timeout:
                print(f"seq {seq}: timeout")
                break
            ihl = (data[0] & 0x0F) * 4
            typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl : ihl + 8])
            if typ == 0 and rid == ident and rseq == seq:
                print(
                    f"seq {seq}: reply from {dst} in "
                    f"{(time.time() - t0) * 1000:.1f} ms"
                )
                ok += 1
                break
        time.sleep(0.5)
    print(f"{ok}/{count} replies")
    sys.exit(0 if ok else 1)


main()
