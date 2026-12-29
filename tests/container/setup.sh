#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# One-time toolchain for building VPP and running the BGP tests inside a
# Debian/Ubuntu container. Run by "run_tests.sh --docker"; safe to re-run
# (each step is skipped when already done).
#
# Packages come from PyPI and the Go module proxy (PIP_INDEX_URL and GOPROXY
# point them at a mirror). Nothing is installed with apt, so the two system
# tools the VPP test framework calls but this image lacks are replaced:
#   ip      -> tests/container/ip-shim.py (pyroute2; netns, link, addr, route)
#   tshark  -> a no-op (only used to decode pcaps for logs)
#
# Needs in the image: bash, curl, gcc, make, git, python3 >= 3.9, go.
set -euo pipefail

PYPI=${PIP_INDEX_URL:-https://pypi.org/simple}
PYPI=${PYPI%/}
export PIP_INDEX_URL=$PYPI/ PIP_ROOT_USER_ACTION=ignore
export GOPROXY=${GOPROXY:-https://proxy.golang.org}
HERE=$(cd "$(dirname "$0")" && pwd)

. "$HERE/pip_any.sh"

# 1. pip. Debian's python3 has no ensurepip, so bootstrap from the newest
#    pip wheel the index serves (a mirror may answer a blocked one with HTML,
#    not a zip). Its links may be relative or absolute.
if ! python3 -m pip --version >/dev/null 2>&1; then
  echo "== bootstrapping pip from $PYPI"
  for h in $(curl -fsS "$PYPI/pip/" |
	     grep -o 'href="[^"]*pip-[0-9.]*-py3-none-any.whl[^"]*"' |
	     sed 's/href="//;s/#.*//;s/"$//' | sort -t- -k2 -V -r | head -8); do
    case $h in http*) u=$h ;; *) u=$PYPI/pip/$h ;; esac
    curl -fsSL -o /tmp/pip.whl "$u" || continue
    python3 -c 'import zipfile; zipfile.ZipFile("/tmp/pip.whl")' 2>/dev/null || continue
    w=/tmp/$(basename "$h")
    cp /tmp/pip.whl "$w"
    python3 /tmp/pip.whl/pip install -q --break-system-packages \
      --force-reinstall --no-index "$w" && break
  done
  python3 -m pip --version
fi

# 2. Build tools and test helpers in the system python. ply: vppapigen.
for p in cmake ninja ply virtualenv pyroute2; do
  python3 -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('$p') else 1)" \
    2>/dev/null || { echo "== installing $p"; pip_any python3 "$p"; }
done

# 3. Stand-ins for iproute2 and tshark.
if ! command -v ip >/dev/null 2>&1 || grep -q "ip-shim" "$(command -v ip)" 2>/dev/null; then
  install -m 755 "$HERE/ip-shim.py" /usr/local/bin/ip
fi
if ! command -v tshark >/dev/null 2>&1; then
  printf '#!/bin/sh\n# stub: no wireshark in this container (pcap decoding for logs only)\nexit 0\n' \
    > /usr/local/bin/tshark
  chmod +x /usr/local/bin/tshark
fi

# 4. GoBGP for the FSM and interop suites (they skip without it). Built from
#    the Go module proxy. A mirror may not proxy the Go checksum database,
#    so the GoBGP module itself is not checked against it (GOSUMDB=off); its
#    dependencies are checked against GoBGP's go.sum. A mirror may also
#    block GoBGP's pinned grpc (v1.56.3), so it is built in a wrapper module
#    with the newest grpc the proxy serves.
GOBGP_VERSION=${GOBGP_VERSION:-v3.37.0}
if ! command -v gobgpd >/dev/null 2>&1; then
  if command -v go >/dev/null 2>&1; then
    echo "== building GoBGP $GOBGP_VERSION from $GOPROXY"
    export GOSUMDB=off GOFLAGS=-mod=mod
    rm -rf /tmp/gobgp-wrap && mkdir /tmp/gobgp-wrap && cd /tmp/gobgp-wrap
    go mod init gobgpwrap >/dev/null 2>&1
    printf 'package main\nimport _ "github.com/osrg/gobgp/v3/pkg/server"\nfunc main(){}\n' > x.go
    mkdir -p /build/.stamps
    L=/build/.stamps/gobgp.log
    quiet $L go get "github.com/osrg/gobgp/v3@$GOBGP_VERSION"
    quiet $L.grpc go get google.golang.org/grpc@latest
    quiet $L.gobgpd go build -o /usr/local/bin/gobgpd github.com/osrg/gobgp/v3/cmd/gobgpd
    quiet $L.gobgp go build -o /usr/local/bin/gobgp github.com/osrg/gobgp/v3/cmd/gobgp
    cd / && echo "   $(gobgpd --version)"
  else
    echo "== no go in the image: GoBGP not built, test_bgp_fsm and test_bgp_evpn will skip"
  fi
fi

echo "== toolchain ready"
