#!/usr/bin/env bash
# Run only inside a disposable bounded scope. No installed service is needed.
set -euo pipefail
bin=$(realpath "$1")
state=$(mktemp -d)
export XDG_STATE_HOME=$state
owner=''
client=''
cleanup() {
  touch "$state/release"
  if [[ -n $client ]]; then kill "$client" 2>/dev/null || true; fi
  if [[ -n $owner ]]; then kill "$owner" 2>/dev/null || true; fi
  wait || true
  rm -rf "$state"
}
trap cleanup EXIT
cd "$state"
wait_for() {
  for _ in {1..100}; do
    if "$@"; then return; fi
    sleep .04
  done
  printf 'Timed out waiting for %s\n' "$*" >&2
  head -10 owner.log err >&2
  exit 1
}
start() {
  : >owner.log
  (cd / && exec "$bin" serve) >owner.log 2>&1 &
  owner=$!
  wait_for grep -q 'ready' owner.log
}
run=("$bin" run --service --need-mib 1 --)
if "${run[@]}" touch unexpected 2>err; then exit 1; fi
test ! -e unexpected
start
if "$bin" serve 2>duplicate; then exit 1; fi
rc=0
"${run[@]}" ./missing-command 2>launch || rc=$?
test "$rc" = 1
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' launch)" --json |
  jq -e '.outcome.kind == "launch_failed"' >/dev/null
rm "cede/$(awk '/^cede: receipt / {print $3}' launch).json"
printf 'input\n' >input
"${run[@]}" sh -c '
  head -n 1
  printf "child error\n" >&2
  echo ran >>starts
  while ! test -f release; do sleep .04; done
  echo finished
  exit 42
' <input >out 2>err &
client=$!
wait_for test -s starts
wait_for grep -q '^cede: receipt ' err
id=$(awk '/^cede: receipt / {print $3}' err)
test -n "$id"
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
# Make the active record the oldest of 256. A new refusal must evict a
# completed record instead. Use public JSON, not 255 additional launches.
"$bin" inspect "$id" --json | jq -rc '
  range(1;256) as $i |
  .id = ("00000000-0000-4000-8000-" + ("000000000000" + ($i|tostring))[-12:]) |
  .outcome = {kind:"exited",code:0} | .id + " " + tojson' |
while read -r key record; do
  printf '%s\n' "$record" >"cede/$key.json"
done
rc=0
"${run[@]}" touch unexpected 2>busy || rc=$?
test "$rc" = 75
test ! -e unexpected
receipts=(cede/*.json)
test "${#receipts[@]}" = 256
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
echo 'PASS: pruning preserved the active receipt'
touch release
collected() {
  "$bin" inspect "$id" --json | jq -e '.outcome == {kind:"exited", code:42}' >/dev/null
}
wait_for collected
printf 'input\nfinished\n' | cmp - out
grep -Fx 'child error' err
kill "$owner"
wait "$owner" 2>/dev/null || true
owner=
start
collected
rc=0
"${run[@]}" sh -c 'exit 75' 2>err || rc=$?
test "$rc" = 75
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' err)" | grep -F 'exited 75'
printf 'ran\n' | cmp - starts
echo 'PASS: the service collected the exit after disconnect and did not replay the command'

# A new user scope can be a sibling of the service, not a descendant.
if systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
    -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=10s -- \
    "${run[@]}" touch unexpected 2>sibling; then exit 1; fi
grep -F 'must share a cgroup' sibling
test ! -e unexpected

# A service crash is different from losing the client. Keep the unknown
# receipt and refuse to start another service until the user checks it.
rm release
"${run[@]}" sh -c '
  echo once >>crash-starts
  while ! test -f release; do sleep .04; done
  touch finished
' 2>pending &
client=$!
wait_for test -s crash-starts
wait_for grep -q '^cede: receipt ' pending
id=$(awk '/^cede: receipt / {print $3}' pending)
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
owner=
if wait "$client"; then exit 1; fi
client=
touch release
wait_for test -e finished
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
if "$bin" serve 2>restart; then exit 1; fi
grep -F "Receipt $id has no final result" restart
printf 'once\n' | cmp - crash-starts
echo 'PASS: restart refused unresolved work without repeating it'
