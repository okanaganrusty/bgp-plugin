#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# A long-running BGP lab in the test container: two VPPs, a GoBGP and an
# FRR peer.
#
#   lab.sh up        start it (stops a running lab first)
#   lab.sh serve     up, then wait; down on SIGTERM (container entrypoint)
#   lab.sh down      stop everything and remove the namespaces
#   lab.sh status    sessions, routes, tunnels, refused connections
#   lab.sh cli a|b [command]   VPP CLI (interactive without a command)
#   lab.sh ping [mpls|frr]   host A -> host B across VXLAN VNI 5000, or MPLS VNI
#                    5001; host A -> the FRR peer's address in VNI 5000
#   lab.sh probe     a TCP connection to VPP-A port 179 from an address that
#                    is not a peer: refused (only known peers)
#   lab.sh gobgp [args]        the gobgp CLI of the GoBGP peer
#   lab.sh vtysh [args]        the vtysh of the FRR peer
#
# Run it in its own container (lab/deploy.sh makes it): a test run kills
# every VPP, gobgpd and namespace of the test container.
#   lab/deploy.sh [user@host]
#   docker exec bgp-lab /lab/lab.sh status
#
#   lab-gobgp ns                VPP-A                          VPP-B
#   GoBGP AS 65010   ---- tap2 ---- AS 65001  ---- memif ---- AS 65002
#   10.60.0.2/24         10.60.0.1/24   10.50.0.1/30      10.50.0.2/30
#                        loop0 9.9.9.11 (VTEP)            loop0 9.9.9.12 (VTEP)
#   lab-a-h ns 172.16.50.11 - tap0 - BD 100 =VXLAN VNI 5000= BD 110 - tap0 - lab-b-h ns 172.16.50.12
#
#   lab-a-m ns 172.16.51.11 - tap1 - BD 101 = MPLS VNI 5001 = BD 111 - tap1 - lab-b-m ns 172.16.51.12
#                                     label 1001            label 2001
#
#   lab-frr ns, FRR AS 65020 ---- tap3 ---- VPP-A      (without FRR in /opt/frr,
#   10.70.0.2/24                  10.70.0.1/24          container/frr.sh: left out)
#   2001:db8:70::2/64             2001:db8:70::1/64
#   Two sessions: IPv4 (IPv4 unicast, EVPN) and IPv6 (IPv6 unicast), with BFD.
#   A Linux bridge and VXLAN device put 172.16.50.13 into VNI 5000.
#
# Each VPP has exactly its configured peers; a connection from any other
# address is refused (show bgp: "Refused connections"). Files and logs are in
# /run/bgp-lab. The lab container restarts with Docker (restart policy
# unless-stopped) and starts the lab again.
set -euo pipefail

L=/run/bgp-lab
HERE=$(cd "$(dirname "$0")" && pwd -P)
I=$(cat /build-current)/build-root/install-vpp_debug-native/vpp
export LD_LIBRARY_PATH=$I/lib/x86_64-linux-gnu
NS="lab-a-h lab-b-h lab-a-m lab-b-m lab-gobgp lab-frr"
FRR=/opt/frr   # a chroot: container/frr.sh
GOBGP_ROUTES=${LAB_GOBGP_ROUTES:-500}

vppctl () { "$I/bin/vppctl" -s "$L/$1/cli.sock" "${@:2}"; }

startup_conf () {   # $1 node, $2 main core
  cat > "$L/$1/startup.conf" <<EOF
unix {
  cli-listen $L/$1/cli.sock
  log $L/$1/vpp.log
  runtime-dir $L/$1
  full-coredump
  exec $L/$1/setup.cli
}
api-segment { prefix bgp-lab-$1 }
socksvr { socket-name $L/$1/api.sock }
statseg { socket-name $L/$1/stats.sock }
cpu { main-core $2 }
buffers { buffers-per-numa 16384 }
plugins {
  plugin dpdk_plugin.so { disable }
  plugin rdma_plugin.so { disable }
}
logging { default-log-level info default-syslog-log-level error }
EOF
}

common_cli () {   # $1 n (1|2), $2 AS
  cat <<EOF
create loopback interface mac 02:00:00:0c:0$1:01
set interface ip address loop0 9.9.9.1$1/32
set interface state loop0 up
set logging class bgp level info
bgp local-as $2
bgp router-id 9.9.9.1$1
bgp l2vpn evpn auto-rt enable import any-as
bgp prefix-list ALL seq 10 permit 0.0.0.0/0 le 32
bgp prefix-list ALL seq 20 permit ::/0 le 128
EOF
}

# FRR: a peer of VPP-A over IPv4 and over IPv6
frr_vpp_cli () {
  cat <<EOF
create tap id 3 host-ns lab-frr host-if-name eth0 host-ip4-addr 10.70.0.2/24
set interface ip address tap3 10.70.0.1/24
set interface ip address tap3 2001:db8:70::1/64
set interface state tap3 up
bgp ipv6-unicast network 2001:db8:ffff::/48
bgp peer add remote 10.70.0.2 remote-as 65020 mode active hold-time 30 connect-retry 3
bgp peer filter 10.70.0.2 in prefix-list ALL
bgp peer filter 10.70.0.2 out prefix-list ALL
bgp peer bfd 10.70.0.2 on interval 300 multiplier 3
bgp peer add remote 2001:db8:70::2 remote-as 65020 mode active hold-time 30 connect-retry 3
bgp peer filter 2001:db8:70::2 ipv6-unicast in prefix-list ALL
bgp peer filter 2001:db8:70::2 ipv6-unicast out prefix-list ALL
bgp peer bfd 2001:db8:70::2 on interval 300 multiplier 3
EOF
}

frr_up () {
  local in="ip netns exec lab-frr" d
  local ip="$in chroot $FRR /sbin/ip"   # the container's own ip is a stand-in
  # VPP's CLI answers before its setup.cli is through: wait for tap3
  for _ in $(seq 100); do $in grep -q eth0 /proc/net/route && break; sleep 0.2; done
  $ip -6 addr add 2001:db8:70::2/64 dev eth0 nodad
  $ip route add 9.9.9.11/32 via 10.70.0.1   # staticd is not started
  $ip link add br5000 address 02:00:00:cc:00:13 type bridge
  $ip link add vxlan5000 type vxlan id 5000 local 10.70.0.2 dstport 4789 nolearning
  $ip link set vxlan5000 master br5000
  $ip addr add 172.16.50.13/24 dev br5000
  $ip link set vxlan5000 up
  $ip link set br5000 up
  mkdir -p "$FRR/proc" "$FRR/sys" "$FRR/dev"
  mountpoint -q "$FRR/proc" || mount -t proc proc "$FRR/proc"
  mountpoint -q "$FRR/sys" || mount -t sysfs sysfs "$FRR/sys"
  mountpoint -q "$FRR/dev" || mount --bind /dev "$FRR/dev"
  $in chroot "$FRR" sh -c 'for d in etc run var/lib; do
    rm -rf /$d/frr/lab; mkdir -p /$d/frr/lab; chown -R frr:frr /$d/frr; done
    touch /etc/frr/lab/vtysh.conf'
  cat > "$FRR/etc/frr/lab/frr.conf" <<EOF
frr defaults traditional
hostname lab-frr
route-map ANY permit 10
router bgp 65020
 bgp router-id 10.70.0.2
 no bgp default ipv4-unicast
 no bgp network import-check
 neighbor 10.70.0.1 remote-as 65001
 neighbor 10.70.0.1 bfd
 neighbor 2001:db8:70::1 remote-as 65001
 neighbor 2001:db8:70::1 bfd
 address-family ipv4 unicast
  network 203.0.113.0/24
  neighbor 10.70.0.1 activate
  neighbor 10.70.0.1 route-map ANY in
  neighbor 10.70.0.1 route-map ANY out
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:a::/48
  network 2001:db8:b::/48
  neighbor 2001:db8:70::1 activate
  neighbor 2001:db8:70::1 route-map ANY in
  neighbor 2001:db8:70::1 route-map ANY out
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.70.0.1 activate
  neighbor 10.70.0.1 route-map ANY in
  neighbor 10.70.0.1 route-map ANY out
  advertise-all-vni
 exit-address-family
EOF
  for d in zebra bgpd bfdd; do
    $in setsid chroot "$FRR" "/usr/lib/frr/$d" -N lab --log stdout \
      -f /etc/frr/lab/frr.conf > "$L/$d.log" 2>&1 < /dev/null &
    echo $! > "$L/$d.pid"
    for _ in $(seq 50); do [ -S "$FRR/run/frr/lab/$d.vty" ] && break; sleep 0.2; done
    [ -S "$FRR/run/frr/lab/$d.vty" ] || { echo "FRR $d did not start: $L/$d.log" >&2; return 1; }
  done
}

down () {
  for n in a b; do
    if [ -f "$L/$n/pid" ]; then
      kill "$(cat "$L/$n/pid")" 2>/dev/null || true
    fi
  done
  for p in gobgpd bfdd bgpd zebra; do
    if [ -f "$L/$p.pid" ]; then
      kill "$(cat "$L/$p.pid")" 2>/dev/null || true
    fi
  done
  sleep 1
  for n in $NS; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$L"
  rm -f /dev/shm/bgp-lab-*
}

up () {
  down
  mkdir -p "$L/a" "$L/b"
  for n in $NS; do
    ip netns add "$n"
    ip netns exec "$n" ip link set lo up
  done

  # VPP-A: memif master, GoBGP on tap2, host A on tap0 in BD 100 (VNI 5000)
  startup_conf a 2
  { common_cli 1 65001; cat <<EOF
create memif socket id 1 filename $L/memif.sock
create interface memif id 0 socket-id 1 master hw-addr 02:00:00:0a:01:01
set interface ip address memif1/0 10.50.0.1/30
set interface state memif1/0 up
create tap id 2 host-ns lab-gobgp host-if-name eth0 host-ip4-addr 10.60.0.2/24
set interface ip address tap2 10.60.0.1/24
set interface state tap2 up
create bridge-domain 100 learn 1 forward 1 uu-flood 1 flood 1
create tap id 0 host-ns lab-a-h host-if-name eth0 host-ip4-addr 172.16.50.11/24 host-mac-addr 02:00:00:aa:00:11
set interface l2 bridge tap0 100
set interface state tap0 up
bgp l2vpn evpn vni 5000 bd 100 originator loop0
bgp l2vpn evpn announce bd 100
mpls table add 0
set interface mpls memif1/0 enable
ip route add 9.9.9.12/32 via 10.50.0.2 memif1/0 out-labels 3
create bridge-domain 101 learn 1 forward 1 uu-flood 1 flood 1
create tap id 1 host-ns lab-a-m host-if-name eth0 host-ip4-addr 172.16.51.11/24 host-mac-addr 02:00:00:aa:01:11
set interface l2 bridge tap1 101
set interface state tap1 up
bgp l2vpn evpn vni 5001 bd 101 originator loop0 encap mpls label 1001
bgp l2vpn evpn announce bd 101
bgp announce 9.9.9.11/32 next-hop 10.50.0.1
bgp peer add remote 10.50.0.2 remote-as 65002 mode active hold-time 30 connect-retry 3
bgp peer filter 10.50.0.2 in prefix-list ALL
bgp peer filter 10.50.0.2 out prefix-list ALL
bgp peer add remote 10.60.0.2 remote-as 65010 mode active hold-time 30 connect-retry 3
bgp peer filter 10.60.0.2 in prefix-list ALL
bgp peer filter 10.60.0.2 out prefix-list ALL
EOF
    [ ! -x $FRR/usr/lib/frr/bgpd ] || frr_vpp_cli
    cat <<EOF
bgp enable
bgp peer connect 10.50.0.2
bgp peer connect 10.60.0.2
EOF
    [ ! -x $FRR/usr/lib/frr/bgpd ] || printf 'bgp peer connect %s\n' 10.70.0.2 2001:db8:70::2
  } > "$L/a/setup.cli"

  # VPP-B: memif slave, host B on tap0 in BD 110 (VNI 5000)
  startup_conf b 3
  { common_cli 2 65002; cat <<EOF
create memif socket id 1 filename $L/memif.sock
create interface memif id 0 socket-id 1 slave hw-addr 02:00:00:0a:02:01
set interface ip address memif1/0 10.50.0.2/30
set interface state memif1/0 up
create bridge-domain 110 learn 1 forward 1 uu-flood 1 flood 1
create tap id 0 host-ns lab-b-h host-if-name eth0 host-ip4-addr 172.16.50.12/24 host-mac-addr 02:00:00:bb:00:12
set interface l2 bridge tap0 110
set interface state tap0 up
bgp l2vpn evpn vni 5000 bd 110 originator loop0
bgp l2vpn evpn announce bd 110
mpls table add 0
set interface mpls memif1/0 enable
ip route add 9.9.9.11/32 via 10.50.0.1 memif1/0 out-labels 3
create bridge-domain 111 learn 1 forward 1 uu-flood 1 flood 1
create tap id 1 host-ns lab-b-m host-if-name eth0 host-ip4-addr 172.16.51.12/24 host-mac-addr 02:00:00:bb:01:12
set interface l2 bridge tap1 111
set interface state tap1 up
bgp l2vpn evpn vni 5001 bd 111 originator loop0 encap mpls label 2001
bgp l2vpn evpn announce bd 111
bgp announce 9.9.9.12/32 next-hop 10.50.0.2
bgp peer add remote 10.50.0.1 remote-as 65001 mode passive hold-time 30
bgp peer filter 10.50.0.1 in prefix-list ALL
bgp peer filter 10.50.0.1 out prefix-list ALL
bgp enable
bgp peer enable 10.50.0.1
EOF
  } > "$L/b/setup.cli"

  for n in a b; do
    setsid "$I/bin/vpp" -c "$L/$n/startup.conf" > "$L/$n/stdout.log" 2>&1 < /dev/null &
    echo $! > "$L/$n/pid"
  done
  for n in a b; do
    for _ in $(seq 60); do
      vppctl "$n" show version > /dev/null 2>&1 && break
      sleep 1
    done
    vppctl "$n" show version > /dev/null || { echo "VPP-$n did not start: $L/$n" >&2; exit 1; }
  done

  if [ -x $FRR/usr/lib/frr/bgpd ]; then frr_up; fi

  # GoBGP: a peer of VPP-A only, with IPv4 routes and EVPN MACs in VNI 5000
  cat > "$L/gobgp.toml" <<EOF
[global.config]
  as = 65010
  router-id = "10.60.0.2"
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.60.0.1"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "l2vpn-evpn"
EOF
  ip netns exec lab-gobgp setsid gobgpd -f "$L/gobgp.toml" -t toml \
    > "$L/gobgpd.log" 2>&1 < /dev/null &
  echo $! > "$L/gobgpd.pid"

  for _ in $(seq 60); do
    vppctl a show bgp peers | grep -q "10.60.0.2 .*Established" &&
      vppctl a show bgp peers | grep -q "10.50.0.2 .*Established" && break
    sleep 1
  done
  for i in $(seq 0 $((GOBGP_ROUTES - 1))); do
    echo "global rib add 100.64.$((i / 256)).$((i % 256))/32 nexthop 10.60.0.2"
  done | sed 's/^/gobgp /' | ip netns exec lab-gobgp bash
  for m in 1 2 3; do
    ip netns exec lab-gobgp gobgp global rib -a evpn add macadv \
      02:aa:00:00:00:0$m 0.0.0.0 etag 0 label 5000 rd 10.60.0.2:5000 \
      rt 65010:5000 encap vxlan nexthop 10.60.0.2 > /dev/null
  done
  # Hosts learn each other (ARP) so MAC routes exist both ways
  "$0" ping > /dev/null 2>&1 || true
  "$0" ping mpls > /dev/null 2>&1 || true
  "$0" ping frr > /dev/null 2>&1 || true
  status
}

status () {
  for n in a b; do
    echo "===== VPP-$n"
    vppctl "$n" show bgp | sed -n '1,/^BGP RIB/p'
    vppctl "$n" show bgp peers
    vppctl "$n" show bgp memory | head -6
    vppctl "$n" show bgp l2vpn evpn dataplane | head -20
  done
  echo "===== GoBGP"
  ip netns exec lab-gobgp gobgp neighbor
  if [ -f "$L/bgpd.pid" ]; then
    echo "===== FRR"
    "$0" vtysh -c "show bgp summary"
  fi
}

case "${1:-}" in
  up) up ;;
  serve)
    trap 'down; exit 0' TERM INT
    up || { echo "lab did not come up; see /run/bgp-lab" >&2; }
    while sleep 3600 & wait $!; do :; done ;;
  down) down ;;
  status) status ;;
  cli) shift; n=${1:?usage: lab.sh cli a|b [command]}; shift; vppctl "$n" "$@" ;;
  ping)
    case "${2:-}" in
      mpls) ip netns exec lab-a-m python3 "$HERE/lab-ping.py" 172.16.51.12 ;;
      frr) ip netns exec lab-a-h python3 "$HERE/lab-ping.py" 172.16.50.13 ;;
      *) ip netns exec lab-a-h python3 "$HERE/lab-ping.py" 172.16.50.12 ;;
    esac ;;
  probe)
    ip netns exec lab-gobgp ip addr add 10.60.0.99/24 dev eth0 2>/dev/null || true
    ip netns exec lab-gobgp python3 - <<'EOF'
import socket
s = socket.socket(); s.settimeout(4); s.bind(("10.60.0.99", 0))
try:
    s.connect(("10.60.0.1", 179)); d = s.recv(100)
    print("refused: VPP closed the connection" if not d else "UNEXPECTED: data")
except socket.timeout:
    print("UNEXPECTED: connection kept open")
except OSError as e:
    print(f"refused: {e}")
EOF
    vppctl a show bgp | grep "Refused connections" ;;
  gobgp) shift; ip netns exec lab-gobgp gobgp "$@" ;;
  vtysh) shift; ip netns exec lab-frr chroot "$FRR" vtysh -N lab "$@" ;;
  *) sed -n '4,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
