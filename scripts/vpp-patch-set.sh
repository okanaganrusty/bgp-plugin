#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Print the patch set (a patches/ subdirectory) for a VPP tree: the VPP release
# its ref belongs to: from the tag or the stable branch name, or from
# "git describe" for another branch or a commit.
#
#   scripts/vpp-patch-set.sh <vpp-tree> [<ref>]     (ref default: HEAD)
#
#   v26.10, v26.10.1, v26.10-rc2, stable/2610   -> v26.10
#   master, a commit (git describe v27.02-rc0-1100-g07ea51cc1) -> v27.02
set -euo pipefail
vpp=${1:?usage: vpp-patch-set.sh <vpp-tree> [<ref>]}
ref=${2:-HEAD}
root=$(cd "$(dirname "$0")/.." && pwd -P)

release_of () {
  if [[ "$1" =~ ^v([0-9]{2})\.([0-9]{2}) ]] || [[ "$1" =~ ^stable/([0-9]{2})([0-9]{2})$ ]]; then
    echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
  fi
}
set_=$(release_of "$ref")
[ -n "$set_" ] || set_=$(release_of "$(git -c safe.directory='*' -C "$vpp" describe --tags "$ref" 2>/dev/null || true)")
if [ -z "$set_" ]; then
  echo "error: cannot tell the VPP release of $vpp ($ref): give --patch-set, one of: $(cd "$root/patches" && ls -d v*/ | tr -d / | tr '\n' ' ')" >&2
  exit 1
fi
if [ ! -d "$root/patches/$set_" ]; then
  echo "error: no patches/$set_ for VPP $set_ (this plugin supports: $(cd "$root/patches" && ls -d v*/ | tr -d / | tr '\n' ' '))" >&2
  exit 1
fi
echo "$set_"
