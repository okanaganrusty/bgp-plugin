#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Start the long-running BGP lab (lab.sh) in its own container, bgp-lab,
# here or on another host over SSH:
#
#   tests/lab/deploy.sh               # this machine
#   tests/lab/deploy.sh root@HOST     # another host
#
# The host must have the test container bgp-vpp-build with VPP and the bgp
# plugin built (run_tests.sh --docker). Its
# current state becomes the image bgp-lab:latest; a running lab
# container is replaced. Redeploy after a rebuild to pick up a new plugin.
#
#   docker exec bgp-lab /lab/lab.sh status
#   docker exec -it bgp-lab /lab/lab.sh cli a
#   docker logs bgp-lab
set -euo pipefail
HOST=${1:-}
LAB=$(cd "$(dirname "$0")" && pwd -P)
DIR=${BGP_LAB_DIR:-bgp-lab}

r () { if [ -n "$HOST" ]; then ssh -o BatchMode=yes "$HOST" "$@"; else bash -c "$*"; fi; }

if [ -n "$HOST" ]; then
  r mkdir -p "$DIR"
  rsync -az --delete "$LAB"/ "$HOST:$DIR/lab/"
  RDIR=$(r 'cd '"$DIR"' && pwd')/lab
else
  RDIR=$LAB
fi

r "docker inspect bgp-vpp-build >/dev/null && \
   docker commit bgp-vpp-build bgp-lab:latest >/dev/null && \
   (docker rm -f bgp-lab >/dev/null 2>&1 || true) && \
   docker run -d --name bgp-lab --init --privileged \
     --restart unless-stopped --shm-size 1g \
     -v '$RDIR':/lab:ro --entrypoint /lab/lab.sh \
     bgp-lab:latest serve >/dev/null && echo started bgp-lab"
