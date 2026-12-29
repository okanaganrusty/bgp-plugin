#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
# Run BGP test suites inside the test container (after build.sh). Run by
# "run_tests.sh --docker".
#
#   run.sh TESTS [WORKERS] [VERBOSE]
#     TESTS    comma-separated: test_bgp_api,test_bgp_fsm,... or one test,
#              e.g. test_bgp_protocol.TestBGPProtocol.test_04_add_path_receive
#     WORKERS  VPP worker threads (default 0: main thread only)
#     VERBOSE  framework verbosity 0-2 (default 1)
#
# Each item runs in its own framework invocation, so one suite's failure does
# not stop the next. Logs: /build/test-logs/<item>.log (run_tests.sh copies
# them to ./test-logs). Exit status: 0 only if every item passed.
set -uo pipefail

TESTS=${1:?tests}
WORKERS=${2:-0}
VERBOSE=${3:-1}
B=/build
LOGS=$B/test-logs
export LD_LIBRARY_PATH=$B/build-root/install-vpp_debug-native/vpp/lib/x86_64-linux-gnu
export PYTHONDONTWRITEBYTECODE=1

rm -rf $LOGS && mkdir -p $LOGS/failed

# Leftovers of an interrupted run (from a script file: a "pkill -f" pattern
# on a bash -c command line would match that shell too).
cleanup () {
  for p in $(pgrep -f 'test/run_tests' || true); do [ "$p" != "$$" ] && kill "$p" 2>/dev/null; done
  pkill -x vpp 2>/dev/null; pkill -x gobgpd 2>/dev/null; sleep 1
  for n in $(ip netns list 2>/dev/null | awk '{print $1}'); do ip netns del "$n" 2>/dev/null; done
}

failed=()
summary=()
IFS=',' read -ra items <<< "$TESTS"
for t in "${items[@]}"; do
  cleanup
  log=$LOGS/$t.log
  printf '== %-40s ' "$t"
  ( cd $B/test && timeout 3600 bash scripts/run.sh \
      --failed-dir=$LOGS/failed/ --verbose="$VERBOSE" --jobs=1 --filter="$t" \
      --retries=0 --venv-dir=$B/build-root/test/venv --vpp-ws-dir=$B \
      --vpp-tag=vpp_debug --rnd-seed=1 --vpp-worker-count="$WORKERS" --keep-pcaps \
      --test-src-dir $B/src/plugins/bgp_evpn/tests ) > "$log" 2>&1
  rc=$?
  # The framework links each failed class's temp dir; copy its logs instead
  # (not core files), so they survive being copied out of the container.
  for l in $LOGS/failed/*-FAILED; do
    [ -L "$l" ] || continue
    d=$(readlink -f "$l"); rm -f "$l"; mkdir -p "$l"
    find "$d" -maxdepth 1 -type f ! -name 'core*' -exec cp {} "$l"/ \; 2>/dev/null
  done
  counts=$(grep -aE "^\s+(Scheduled|Passed|Skipped) tests:|^\s+(Failures|Errors):" "$log" |
	   sed -E 's/^\s+//; s/ tests//' | tr '\n' ' ')
  if [ $rc -eq 0 ]; then
    echo "ok    $counts"
  else
    echo "FAIL  $counts"
    failed+=("$t")
    grep -aE "^(FAIL|ERROR):" "$log" | sort -u | sed 's/^/      /' | head -10
  fi
  summary+=("$t: $([ $rc -eq 0 ] && echo ok || echo FAIL) $counts")
done
cleanup

printf '%s\n' "${summary[@]}" > $LOGS/summary.txt
if [ ${#failed[@]} -eq 0 ]; then
  echo "== all passed"
  exit 0
fi
echo "== failed: ${failed[*]}  (logs: test-logs/<suite>.log; VPP logs of a failed"
echo "   class: test-logs/failed/)"
exit 1
