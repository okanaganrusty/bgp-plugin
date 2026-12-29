# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Sourced by setup.sh and build.sh.
# pip_any PYTHON SPEC: install SPEC; if the index refuses it (a version a
# mirror blocks), try the newest versions it serves, newest first.
pip_any () {
  local py=$1 spec=$2 name v
  "$py" -m pip install -q --break-system-packages "$spec" 2>/dev/null && return 0
  name=$(echo "$spec" | sed -E 's/[ ;=<>!\[].*//')
  for v in $("$py" -m pip index versions "$name" 2>/dev/null |
	     sed -n 's/^Available versions: //p' | tr ',' ' ' | head -c 400); do
    if "$py" -m pip install -q --break-system-packages "$name==$v" 2>/dev/null; then
      echo "   $name: $spec is not available from the index, using $v"
      return 0
    fi
  done
  echo "   $name: no installable version on the index" >&2
  return 1
}

# quiet LOG CMD...: run CMD with its output in LOG; on failure show the end.
quiet () {
  local log=$1; shift
  "$@" > "$log" 2>&1 && return 0
  local rc=$?
  tail -30 "$log" >&2
  echo "failed: $* (full log in the container: $log)" >&2
  return $rc
}
