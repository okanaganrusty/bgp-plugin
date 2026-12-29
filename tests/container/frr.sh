#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Put FRR into a test container, for test_bgp_frr.py and the lab. Run by
# "run_tests.sh --docker" where Docker runs; does nothing if FRR is there.
#
#   frr.sh CONTAINER
#
# The files of the official FRR image go to /opt/frr and run in a chroot: the
# image is Alpine, the container Debian. The image is not pulled here; get it
# once with "docker pull quay.io/frrouting/frr:10.0.4". Without it the FRR
# suite is skipped.
set -euo pipefail
C=${1:?container}
IMAGE=${BGP_FRR_IMAGE:-quay.io/frrouting/frr:10.0.4}

docker exec "$C" test -x /opt/frr/usr/lib/frr/bgpd && exit 0
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "== no image $IMAGE on this host: test_bgp_frr will skip"
  exit 0
fi
echo "== copying FRR from $IMAGE"
tmp=$(docker create "$IMAGE")
trap 'docker rm "$tmp" >/dev/null' EXIT
docker exec "$C" mkdir -p /opt/frr
docker export "$tmp" | docker exec -i "$C" tar -x -C /opt/frr --exclude='dev/*'
