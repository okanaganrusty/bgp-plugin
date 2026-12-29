#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Run the BGP plugin's test suites.
#
# QUICK START
#
#   On a Mac, or any machine with Docker:
#     ./run_tests.sh --docker                       # fast suites
#     ./run_tests.sh --docker --suite all           # everything (~15 min)
#
#   On a Linux build host (root, VPP build dependencies installed):
#     sudo ./run_tests.sh                           # fast suites
#     sudo ./run_tests.sh --suite all
#
#   Anywhere, no VPP needed:
#     ./run_tests.sh --suite check                  # speaker codec self-test
#
# The VPP tree is ../vpp unless you give --vpp DIR (or VPP_DIR=...).
#
# OPTIONS
#   --suite NAME     check | fast (default) | pair | interop | scale | stress | all
#                      check    speaker codec self-test (seconds)
#                      fast     api, startup_config, protocol, peer_types,
#                               dataplane, fsm (~7 min)
#                      interop  evpn: against GoBGP (~3 min)
#                      scale    scale smoke (~1 min at the default size;
#                               BGP_SCALE_* sizes it)
#                      all      check + fast + interop + scale
#   --test FILTER    run only these instead of a suite (comma-separated):
#                      test_bgp_protocol
#                      test_bgp_protocol.TestBGPProtocol
#                      test_bgp_protocol.TestBGPProtocol.test_04_add_path_receive
#   --workers N      run VPP with N worker threads (default: main thread only)
#   --vpp DIR        VPP source tree (default ../vpp)
#   --no-build       skip the build (after a first run)
#   --patch-set NAME which patches/<NAME>/ to apply (default: the VPP tree's
#                    release: v26.10 for v26.10*, stable/2610; git describe
#                    for a branch or commit)
#   --skip-patch P   do not apply patch P (repeatable)
#   -v               verbose test output
#
#   Docker mode only:
#   --docker         build and test inside a container
#   --container NAME container to use or create (default bgp-vpp-build)
#   --image IMAGE    base image for a new container (or BGP_TEST_IMAGE)
#   --new-container  remove the container and start from scratch
#
# RESULTS
#   A summary per suite, then "all passed" or the failed tests. Exit status is
#   0 only if everything passed. In Docker mode the logs are copied to
#   ./test-logs/: <suite>.log for each suite, failed/ with the VPP logs of
#   each failed test class, summary.txt.
#
# DOCKER MODE
#   The first run sets up a container: about 5-10 min (toolchain, GoBGP and a
#   VPP build with only the plugins the tests need). Later runs reuse it and
#   only rebuild what changed (seconds when nothing did):
#     1. creates the container (or reuses a running/stopped one), with your
#        VPP tree mounted at /vpp-src and this repository at /bgp-plugin, both
#        read-only;
#     2. tests/container/setup.sh: toolchain (pip, cmake, ninja, ply, GoBGP)
#        from PyPI and the Go module proxy, plus stand-ins for iproute2 and
#        tshark;
#     3. tests/container/build.sh: copies the VPP tree into the container
#        (when it changed), applies patches/<release>/, builds VPP with the plugin,
#        creates the test virtualenv;
#     4. tests/container/run.sh: runs the suites.
#   Your VPP tree is never modified in Docker mode.
#
#   The image must already be local: it is never pulled (--pull=never), so no
#   public registry is used. It needs bash, curl, gcc, make, git, python3 and,
#   for the GoBGP suites, go. The default is the golang:1.26.10-bookworm image
#   the baseline was run with, pinned by digest. Set BGP_TEST_IMAGE to use
#   another image that has those tools.
#
# NATIVE (LINUX) MODE
#   Links this directory into <vpp>/src/plugins/bgp_evpn, applies patches/<release>/ to
#   your VPP tree when it needs them, runs "make build" and
#   "make test EXTERN_TESTS=<this dir>/tests TEST=...". Needs root (network
#   namespaces, TAP), VPP's build dependencies, iproute2, and gobgp/gobgpd on
#   PATH for the fsm and interop suites (they skip without them).
#
# Python packages come from PyPI, and Go modules from proxy.golang.org, unless
# PIP_INDEX_URL or GOPROXY is set (for example to a mirror). docs/README.md, "Testing", says what each suite covers.
set -euo pipefail

PLUGIN_DIR=$(cd "$(dirname "$0")" && pwd -P)  # physical: ~/dev may be a symlink
VPP_DIR=${VPP_DIR:-$PLUGIN_DIR/../vpp}
SUITE=fast
BUILD=1
PATCH_SET=${PATCH_SET:-}
SKIP_PATCHES=${SKIP_PATCHES:-}
WORKERS=""
FILTER=""
VERBOSE=""
DOCKER=0
CONTAINER=bgp-vpp-build
IMAGE=${BGP_TEST_IMAGE:-golang:1.26.10-bookworm@sha256:5de7c99eb78ca5e515a4c340235d0955ec5964a5071c492c15503d7c267da473}
NEW_CONTAINER=0

usage () { sed -n '4,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --vpp) VPP_DIR=$2; shift 2 ;;
    --suite) SUITE=$2; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    --patch-set) PATCH_SET=$2; shift 2 ;;
    --skip-patch) SKIP_PATCHES="$SKIP_PATCHES $2"; shift 2 ;;
    --workers) WORKERS=$2; shift 2 ;;
    --test) FILTER=$2; shift 2 ;;
    -v) VERBOSE=1; shift ;;
    --docker) DOCKER=1; shift ;;
    --container) CONTAINER=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --new-container) NEW_CONTAINER=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1 (see ./run_tests.sh --help)" >&2; exit 2 ;;
  esac
done

FAST="test_bgp_api,test_bgp_startup_config,test_bgp_config,test_bgp_readme,test_bgp_protocol,test_bgp_peer_types,test_bgp_best_path,test_bgp_policy,test_bgp_ipv4_tables,test_bgp_dataplane,test_bgp_mpls,test_bgp_bridge_domain,test_bgp_rfc8212,test_bgp_summary,test_bgp_fsm,test_bgp_rfc,test_bgp_ipv6,test_bgp_auth,test_bgp_state,test_bgp_frr"
case "$SUITE" in
  check)   TESTS="" ;;
  fast)    TESTS=$FAST ;;
  pair)    TESTS="test_bgp_vpp_pair" ;;
  interop) TESTS="test_bgp_evpn" ;;
  scale)   TESTS="test_bgp_scale" ;;
  stress)  TESTS="test_bgp_stress,test_bgp_memcheck" ;;
  all)     TESTS="$FAST,test_bgp_vpp_pair,test_bgp_evpn,test_bgp_scale,test_bgp_stress,test_bgp_memcheck" ;;
  *) echo "unknown suite: $SUITE (check, fast, pair, interop, scale, stress, all)" >&2; exit 2 ;;
esac
[ -n "$FILTER" ] && TESTS=$FILTER

echo "== speaker codec self-test"
python3 "$PLUGIN_DIR/tests/bgp_evpn_speaker.py" --self-test
[ -z "$TESTS" ] && exit 0

VPP_DIR=$(cd "$VPP_DIR" 2>/dev/null && pwd -P) || { echo "no VPP tree at $VPP_DIR (use --vpp DIR)" >&2; exit 1; }
if [ ! -d "$VPP_DIR/src/vnet" ]; then
  echo "$VPP_DIR is not a VPP source tree (use --vpp DIR)" >&2
  exit 1
fi
export PIP_INDEX_URL=${PIP_INDEX_URL:-https://pypi.org/simple/}

# ---------------------------------------------------------------- Docker mode
if [ "$DOCKER" = 1 ]; then
  docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 1; }
  ENVS=(-e PIP_INDEX_URL="$PIP_INDEX_URL")
  for v in BGP_SCALE_VNIS BGP_SCALE_VTEPS BGP_SCALE_MACS BGP_SCALE_ROUNDS; do
    [ -n "${!v:-}" ] && ENVS+=(-e "$v=${!v}")
  done
  dx () { docker exec "${ENVS[@]}" "$CONTAINER" "$@"; }

  if [ "$NEW_CONTAINER" = 1 ]; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  fi
  if ! docker inspect "$CONTAINER" >/dev/null 2>&1; then
    echo "== creating container $CONTAINER from $IMAGE"
    docker run -d --name "$CONTAINER" --privileged --pull=never \
      -v "$VPP_DIR":/vpp-src:ro -v "$PLUGIN_DIR":/bgp-plugin:ro \
      "$IMAGE" sleep infinity >/dev/null || {
	echo "could not start $IMAGE: it must be a local image (it is never pulled)." >&2
	echo "Set BGP_TEST_IMAGE or --image to a local Debian/Ubuntu image with gcc," >&2
	echo "make, git, curl, python3 and go." >&2
	exit 1; }
  elif [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" != true ]; then
    docker start "$CONTAINER" >/dev/null
  fi
  # The container must see this repository and this VPP tree. Compare
  # physical paths, so a checkout reached through a symlink still matches.
  for want in "/bgp-plugin=$PLUGIN_DIR" "/vpp-src=$VPP_DIR"; do
    dst=${want%%=*} path=${want#*=}
    src=$(docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$dst\"}}{{.Source}}{{end}}{{end}}" "$CONTAINER")
    src_p=$(cd "$src" 2>/dev/null && pwd -P || echo "$src")
    if [ "$src_p" != "$path" ]; then
      echo "container $CONTAINER mounts $dst from ${src:-nothing}, not $path." >&2
      echo "Use --new-container to recreate it, or --container NAME for another one." >&2
      exit 1
    fi
  done

  dx bash /bgp-plugin/tests/container/setup.sh
  bash "$PLUGIN_DIR/tests/container/frr.sh" "$CONTAINER"
  if [ "$BUILD" = 1 ]; then
    docker exec -e PATCH_SET="$PATCH_SET" -e SKIP_PATCHES="$SKIP_PATCHES" "$CONTAINER" bash /bgp-plugin/tests/container/build.sh
  elif ! dx test -x /build/build-root/install-vpp_debug-native/vpp/bin/vpp; then
    echo "nothing built in $CONTAINER yet: run without --no-build first" >&2
    exit 1
  fi

  echo "== running in $CONTAINER: ${TESTS//,/ }"
  rc=0
  dx bash /bgp-plugin/tests/container/run.sh "$TESTS" "${WORKERS:-0}" "${VERBOSE:+2}" || rc=$?
  rm -rf "$PLUGIN_DIR/test-logs"
  docker cp "$CONTAINER":/build/test-logs "$PLUGIN_DIR/test-logs" >/dev/null 2>&1 &&
    echo "== logs: $PLUGIN_DIR/test-logs/"
  exit $rc
fi

# ---------------------------------------------------------------- Native mode
if [ "$(uname -s)" != "Linux" ]; then
  echo "Native mode needs Linux (network namespaces, TAP). Use --docker." >&2
  exit 1
fi
if [[ "$TESTS" == *test_bgp_evpn* || "$TESTS" == *test_bgp_fsm* ]] && ! command -v gobgpd >/dev/null; then
  echo "warning: gobgpd not on PATH: test_bgp_fsm and test_bgp_evpn will be skipped" >&2
fi

# Link the plugin into the tree (skip if it already lives there).
TARGET="$VPP_DIR/src/plugins/bgp_evpn"
# Before the rename to bgp_evpn the link was src/plugins/bgp
if [ -L "$VPP_DIR/src/plugins/bgp" ]; then rm "$VPP_DIR/src/plugins/bgp"; fi
if [ "$(cd "$PLUGIN_DIR" && pwd -P)" != "$(cd "$TARGET" 2>/dev/null && pwd -P || true)" ]; then
  if [ -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
    echo "$TARGET exists and is not a link to this plugin; move it first" >&2
    exit 1
  fi
  ln -sfn "$PLUGIN_DIR" "$TARGET"
  echo "== linked $TARGET -> $PLUGIN_DIR"
fi

# The patch set for the tree's release, patches/<release>/ (patches/README.md)
"$PLUGIN_DIR/scripts/vpp-apply-patches.sh" "$VPP_DIR" "$PATCH_SET" $SKIP_PATCHES

if [ "$BUILD" = 1 ]; then
  echo "== building VPP with the plugin (debug)"
  make -C "$VPP_DIR" build
fi

ARGS=(EXTERN_TESTS="$PLUGIN_DIR/tests" TEST="$TESTS")
[ -n "$WORKERS" ] && ARGS+=(VPP_WORKER_COUNT="$WORKERS")
[ -n "$VERBOSE" ] && ARGS+=(V=2)

echo "== running: ${TESTS//,/ }"
make -C "$VPP_DIR" test "${ARGS[@]}"
