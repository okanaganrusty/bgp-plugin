#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Build VPP with the BGP plugin inside the test container, and create the
# test virtualenv. Run by "run_tests.sh --docker" after setup.sh.
#
#   /vpp-src     your VPP tree (read-only mount)
#   /bgp-plugin  this repository (read-only mount)
#   /build       container-local copy of VPP, build and install trees, venv
#
# The VPP tree is copied only when it changed (commit or uncommitted diff),
# and the plugin is re-copied on every run; file times are kept, so ninja
# only rebuilds what you edited.
set -euo pipefail

SRC=/vpp-src PLUGIN=/bgp-plugin B=/build
BUILD_DIR=$B/b
INSTALL=$B/build-root/install-vpp_debug-native/vpp
VENV=$B/build-root/test/venv
PLUGINS=${VPP_PLUGINS:-bgp_evpn,vxlan,unittest,tap}  # unittest: needed by the test framework
export PIP_INDEX_URL=${PIP_INDEX_URL:-https://pypi.org/simple/}
export PIP_ROOT_USER_ACTION=ignore
git () { command git -c safe.directory='*' "$@"; }
. /bgp-plugin/tests/container/pip_any.sh
mkdir -p $B/.stamps

# 1. VPP source.
fp="$(git -C $SRC rev-parse HEAD 2>/dev/null || echo none) $( (git -C $SRC diff; git -C $SRC status --porcelain) 2>/dev/null | sha1sum | cut -c1-12)"
if [ ! -d $B/src/vnet ] || [ "$(cat $B/.stamps/vpp-src 2>/dev/null)" != "$fp" ]; then
  echo "== copying the VPP tree ($fp)"
  tar -C $SRC --exclude='./build-root/build-*' --exclude='./build-root/install-*' \
      --exclude='./build-root/*.deb' --exclude='./src/plugins/bgp_evpn' -cf - . | tar -C $B -xf -
  echo "$fp" > $B/.stamps/vpp-src
fi

# 2. The patch set for this VPP's release, patches/<release>/
#    (patches/README.md). PATCH_SET and SKIP_PATCHES: run_tests.sh's
#    --patch-set and --skip-patch.
bash $PLUGIN/scripts/vpp-apply-patches.sh $B "${PATCH_SET:-}" ${SKIP_PATCHES:-}
# For test_bgp_memcheck only, not in the patch set: stack frames for memory-trace
p=$PLUGIN/tests/container/vppinfra-stack-frames.patch
if ! git -C $B apply --reverse --check "$p" 2>/dev/null; then git -C $B apply "$p"; fi

# 3. The plugin (removed files must go too, so copy fresh).
# Its folder was src/plugins/bgp before: gone, unless it is VPP's own bgp plugin
git -C $B ls-files --error-unmatch src/plugins/bgp/CMakeLists.txt >/dev/null 2>&1 || rm -rf $B/src/plugins/bgp
rm -rf $B/src/plugins/bgp_evpn
mkdir -p $B/src/plugins/bgp_evpn
tar -C $PLUGIN --exclude=.git --exclude=./test-logs -cf - . | tar -C $B/src/plugins/bgp_evpn -xf -

# 4. Configure (once), build, install.
if [ ! -f $BUILD_DIR/build.ninja ] || [ "$(cat $B/.stamps/plugins 2>/dev/null)" != "$PLUGINS" ]; then
  echo "== configuring VPP (debug; plugins: $PLUGINS)"
  quiet $B/.stamps/cmake.log cmake -G Ninja -S $B/src -B $BUILD_DIR \
	-DCMAKE_BUILD_TYPE=debug -DVPP_PLUGINS="$PLUGINS"
  echo "$PLUGINS" > $B/.stamps/plugins
fi
echo "== building (log: $B/.stamps/build.log)"
if ! ninja -C $BUILD_DIR -j "$(nproc)" > $B/.stamps/build.log 2>&1; then
  grep -E "error|FAILED|not exported" -A3 $B/.stamps/build.log | head -40 >&2
  echo "build failed: full log in the container at $B/.stamps/build.log" >&2
  exit 1
fi
# Installed files from before the rename (VPP's own bgp plugin is installed again)
if [ -d $INSTALL ]; then
  find $INSTALL \( -name 'bgp.api*' -o -name bgp_plugin.so -o -name 'bgp_test_plugin*' \) -delete
fi
quiet $B/.stamps/install.log cmake --install $BUILD_DIR --prefix $INSTALL
mkdir -p $B/build-root/build-vpp_debug-native
ln -sfn $BUILD_DIR $B/build-root/build-vpp_debug-native/vpp

# 5. Test virtualenv (once): VPP's test requirements from the package index.
#    Docs and lint tools are skipped. A pinned or latest version that the
#    index refuses falls back to the newest one it serves.
if [ ! -x $VENV/bin/python ] || [ ! -f $B/.stamps/venv ]; then
  echo "== creating the test virtualenv"
  python3 -m virtualenv -q $VENV
  grep -vE '^\s*#|^\s*$' $B/test/requirements.txt | sed 's/#.*//' | while read -r spec; do
    name=$(echo "$spec" | sed -E 's/[ ;=<>!].*//')
    case "$name" in sphinx*|black|pyenchant|recommonmark|commonmark|pip-tools|build) continue ;; esac
    pip_any $VENV/bin/python "$spec" || true
  done
  quiet $B/.stamps/papi.log $VENV/bin/python -m pip install -q -e $B/src/vpp-api/python
  # VPP's scapy patches (those git can apply; ikev2 and ppp need GNU patch
  # and are not used by the BGP tests).
  sp=$(find $VENV/lib -maxdepth 2 -name site-packages | head -1)
  sv=$(grep -o 'scapy==[0-9.]*' $B/test/requirements.txt | cut -d= -f3)
  for f in $B/test/patches/scapy-$sv/*.patch; do
    [ -e "$f" ] && (cd "$sp" && git apply -p1 --unsafe-paths --directory=. "$f" 2>/dev/null) || true
  done
  touch $B/.stamps/venv
fi
echo "== build ready"
