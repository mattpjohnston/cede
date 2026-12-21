#!/usr/bin/env bash
# Exercise the installed user manager and kernel, not a simulated cgroup tree.
set -euo pipefail
bin=$(realpath "${1:-target/debug/cede}")
state=$(mktemp -d)
trap 'rm -rf "$state"' EXIT
export XDG_STATE_HOME="$state"
unit="cede-test-$$"
scope=(systemd-run --user --scope --quiet --collect --slice="${CEDE_TEST_SLICE:-app.slice}"
       -p MemoryMax=128M -p MemorySwapMax=0 -p RuntimeMaxSec=30s)

run75() {
  local rc=0
  "${scope[@]}" --unit="$unit-$1" -- "$bin" run --need-mib "$2" -- \
    sh -c 'printf "child ran"; exit 75' >"$state/out" 2>"$state/err" || rc=$?
  if [[ $rc != 75 ]]; then
    head -10 "$state/err" >&2
    echo "expected exit 75, got $rc" >&2
    exit 1
  fi
  id=$(awk '/^cede: receipt / {print $3}' "$state/err")
  test -n "$id"
  "$bin" inspect "$id" --json >"$state/$1"
}

export CEDE_TEST_PRIVATE=cede-test-private-value
run75 child 1
test "$(<"$state/out")" = 'child ran'
jq -e '.schema == 2 and .outcome.kind == "exited" and .outcome.code == 75
  and .memory.ceiling_bytes <= 134217728' "$state/child" >/dev/null
jq -e --arg leaf "/$unit-child.scope" '
  .memory.limits[0] | (.path | endswith($leaf)) and .max_bytes == 134217728
  and .current_bytes >= 0' "$state/child" >/dev/null
first=$id
run75 refused 129
test ! -s "$state/out"
jq -e '.outcome.kind == "deferred" and .outcome.reason == "memory"
  and .memory.headroom_bytes < .requested_bytes' "$state/refused" >/dev/null
test "$id" != "$first"
"$bin" inspect "$first" | grep -F 'exited 75'
"$bin" inspect "$id" | grep -F 'did not start. The request exceeds the cgroup limit. Cede did not queue it.'
"$bin" inspect "$first" --json | cmp - "$state/child"
if grep -RqE 'child ran|cede-test-private-value' "$state/cede"; then exit 1; fi
for _ in {1..50}; do
  if [[ $(systemctl --user show "$unit-child.scope" -p LoadState --value) == not-found ]]; then break; fi
  sleep .1
done
test "$(systemctl --user show "$unit-child.scope" -p LoadState --value)" = not-found
"$bin" inspect "$first" --json | cmp - "$state/child"
echo 'PASS: foreground exit 75 and pre-launch deferral remain distinct after collection'

# Nested requests share the same slot even if the first child is not allocating.
rc=0
"${scope[@]}" --unit="$unit-nested" -- "$bin" run --need-mib 1 -- \
  "$bin" run --need-mib 1 -- true 2>"$state/nested" || rc=$?
test "$rc" = 75
nested=$(awk '/^cede: receipt / {id=$3} END {print id}' "$state/nested")
"$bin" inspect "$nested" --json | jq -e '.outcome.reason == "busy"' >/dev/null
"$bin" inspect "$nested" | grep -F 'Another request held the slot.'
echo 'PASS: simultaneous admission refused'

# When a bounded parent is provided, verify that a looser leaf never wins.
if [[ -n ${CEDE_TEST_SLICE:-} ]]; then
  parent=$(systemctl --user show "$CEDE_TEST_SLICE" -p MemoryMax --value)
  if [[ $parent =~ ^[0-9]+$ ]]; then
    rc=0
    systemd-run --user --quiet --collect --scope --slice="$CEDE_TEST_SLICE" \
      -p "MemoryMax=$((parent + 1048576))" -p RuntimeMaxSec=15s -- \
      "$bin" run --need-mib "$((parent / 1048576 + 1))" -- true 2>"$state/parent" || rc=$?
    test "$rc" = 75
    ancestor=$(awk '/^cede: receipt / {print $3}' "$state/parent")
    "$bin" inspect "$ancestor" --json | jq -e --argjson cap "$parent" \
      '.memory.ceiling_bytes <= $cap and .outcome.reason == "memory"' >/dev/null
    "$bin" inspect "$ancestor" --json | jq -e --arg slice "/$CEDE_TEST_SLICE" --argjson cap "$parent" \
      'any(.memory.limits[]; (.path | endswith($slice)) and .max_bytes == $cap)' >/dev/null
    "$bin" inspect "$ancestor" | grep -F "/$CEDE_TEST_SLICE:"
    echo 'PASS: ancestor ceiling wins over a looser leaf'
  fi
fi

"${scope[@]}" --unit="$unit-service" -- bash tests/service.sh "$bin"

# Interrupt only our own foreground supervisor, from its direct child.
rc=0
"${scope[@]}" --unit="$unit-crash" -- "$bin" run --need-mib 1 -- \
  sh -s -- "$bin" 2>"$state/crash" <<'CHILD' || rc=$?
test "$(readlink "/proc/$PPID/exe")" = "$1" && kill -KILL "$PPID"
CHILD
test "$rc" != 0
crashed=$(awk '/^cede: receipt / {print $3}' "$state/crash")
"$bin" inspect "$crashed" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
echo 'PASS: interrupted collection does not imply success'
