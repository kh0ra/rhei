#!/bin/bash
here="$(cd "$(dirname "$0")" && pwd)"
limit="${1:-600}"; flags="${2:-}"
if [ $# -ge 2 ]; then shift 2; else shift $#; fi
jobs="${JOBS:-8}"; threads="${THREADS:-1}"
work="${TMPDIR:-/tmp}/fluid-formal/run_${flags//[^A-Za-z0-9]/}"
/bin/mkdir -p "$work" && cp "$here/fluid.spthy" "$here/fluid.oracle" "$work/" && chmod +x "$work/fluid.oracle" || exit 1
cd "$work" || exit 1
if [ $# -gt 0 ]; then names="$*"; else names=$(tamarin-prover $flags fluid.spthy 2>/dev/null | /usr/bin/sed -n -E 's/^  ([A-Za-z0-9_]+) \((all-traces|exists-trace)\): analysis incomplete.*/\1/p'); fi
one() {
  l="$1"; s=$(date +%s)
  timeout "$limit" tamarin-prover +RTS -N"$threads" -RTS $flags --quiet --heuristic=o --oraclename=fluid.oracle --prove="$l" fluid.spthy > "$l.out" 2> "$l.err"
  e=$(date +%s)
  line=$(/usr/bin/grep -h -E "^ *$l \(" "$l.out" | tail -1)
  echo "$l | $((e-s)) s |${line:- no result within $limit s}"
}
export -f one; export limit flags threads
printf '%s\n' $names | xargs -P "$jobs" -I{} bash -c 'one {}'
