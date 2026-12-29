#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Apply this repository's patch set for a VPP tree's release to that tree, in
# name order. A patch already in the tree is skipped; one that does not apply
# stops the script (nothing after it is applied).
#
#   scripts/vpp-apply-patches.sh <vpp-tree> [<set>] [<patch to skip>...]
#
# <set>: v26.10, v27.02 (default: from the tree, scripts/vpp-patch-set.sh).
set -euo pipefail
vpp=${1:?usage: vpp-apply-patches.sh <vpp-tree> [<set>] [<skip>...]}
root=$(cd "$(dirname "$0")/.." && pwd -P)
set_=${2:-}
[ -n "$set_" ] || set_=$("$root/scripts/vpp-patch-set.sh" "$vpp")
shift $(( $# >= 2 ? 2 : 1 ))
git () { command git -c safe.directory='*' "$@"; }

n=0 have=0
for p in "$root/patches/$set_"/*.patch; do
  [ -e "$p" ] || continue
  name=$(basename "$p")
  for s in "$@"; do [ "$s" = "$name" ] && { echo "== skipped $name"; continue 2; }; done
  if git -C "$vpp" apply --reverse --check "$p" 2>/dev/null; then
    have=$((have + 1))
  elif git -C "$vpp" apply "$p"; then
    n=$((n + 1))
  else
    echo "error: $name does not apply to $vpp (skip it with --skip $name if this VPP already has the change)" >&2
    exit 1
  fi
done
echo "== patch set $set_: $n applied, $have already in the tree"
