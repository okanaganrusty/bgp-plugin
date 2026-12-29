#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Build VPP with this plugin, from this repository alone:
#
#   scripts/build-in-vpp.sh <vpp-tree> [options]
#
#   --patch-set NAME   v26.10 or v27.02 (default: the tree's release, from its
#                      tag, stable/ branch or "git describe")
#   --skip PATCH       do not apply this patch (repeatable), e.g. a change the
#                      VPP commit already has
#   --release          make build-release (default: make build, debug)
#   --no-build         link and patch only
#
# The plugin is linked into <vpp-tree>/src/plugins/bgp_evpn and the patch set
# (patches/<release>/, see patches/README.md) is applied to the tree: it
# changes your VPP tree. Install VPP's dependencies first (make install-dep).
set -euo pipefail
usage () { sed -n '4,/^set -e/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd -P)
vpp=${1:?usage: build-in-vpp.sh <vpp-tree> [--patch-set NAME] [--skip PATCH]... [--release] [--no-build]}
shift
set_="" skip=() target=build build=1
while [ $# -gt 0 ]; do
  case "$1" in
    --patch-set) set_=$2; shift 2 ;;
    --skip) skip+=("$2"); shift 2 ;;
    --release) target=build-release; shift ;;
    --no-build) build=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
vpp=$(cd "$vpp" && pwd -P)
[ -d "$vpp/src/vnet" ] || { echo "$vpp is not a VPP source tree" >&2; exit 1; }
[ -n "$set_" ] || set_=$("$root/scripts/vpp-patch-set.sh" "$vpp")

link=$vpp/src/plugins/bgp_evpn
if [ "$(cd "$link" 2>/dev/null && pwd -P || true)" != "$root" ]; then
  if [ -e "$link" ] && [ ! -L "$link" ]; then
    echo "$link exists and is not a link to this plugin: move it first" >&2
    exit 1
  fi
  ln -sfn "$root" "$link"
  echo "== linked $link -> $root"
fi
"$root/scripts/vpp-apply-patches.sh" "$vpp" "$set_" ${skip[@]+"${skip[@]}"}
if [ "$build" = 1 ]; then
  echo "== make $target in $vpp"
  make -C "$vpp" "$target"
fi
