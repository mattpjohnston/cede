#!/usr/bin/env bash
# The same key and command find the first job, and never start a second copy.
set -euo pipefail
trap 'printf "Job key check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedekey_$$.slice"
  state=$(mktemp -d)
  trap '
    systemctl --user stop "${slice%.slice}-cedejobs.slice" "$slice" 2>/dev/null || true
    systemctl --user revert "${slice%.slice}-cedejobs.slice" 2>/dev/null || true
    rm -rf "$state"
  ' EXIT
  systemd-run --user --scope --quiet --collect --slice="$slice" -p RuntimeMaxSec=180s -- \
    bash "$(realpath "$0")" "$bin" "$slice" "$state"
  exit
fi

state=$3
cd "$state"
export XDG_STATE_HOME="$state"
export CEDE_TEST_HOST_READINGS="$state/quiet.json"
printf '%s\n' '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}' >"$CEDE_TEST_HOST_READINGS"
owner=''
trap 'if [[ -n $owner ]]; then kill "$owner" 2>/dev/null || true; wait "$owner" 2>/dev/null || true; fi' EXIT
wait_for() {
  local deadline=$((SECONDS + 30))
  until "$@"; do
    if ((SECONDS >= deadline)); then
      echo "Timed out waiting for $*" >&2
      cat owner.log >&2
      return 1
    fi
    sleep .02
  done
}
id_in() { awk '/^cede: receipt / {print $3; exit}' "$1"; }
start_service() {
  : >owner.log
  "$bin" serve 2>owner.log &
  owner=$!
  wait_for grep -q '^cede: service ready' owner.log
}
# keyed KEY COMMAND... keeps the output, and sets rc.
keyed() {
  local key=$1
  shift
  rc=0
  "$bin" run --service --need-mib 1 --keep-output --key "$key" -- "$@" >out 2>err || rc=$?
}
runs() { wc -l <"$1"; }
start_service

# A finished job gives the same output and exit code again.
# shellcheck disable=SC2016 # The job expands these.
once=(sh -c 'echo run >>"$1"; echo "from job"; echo "to stderr" >&2; exit 42' sh)
keyed done-1 "${once[@]}" "$state/finished"
test "$rc" = 42
id=$(id_in err)
keyed done-1 "${once[@]}" "$state/finished"
test "$rc" = 42
printf '%s\n' 'from job' 'to stderr' | sort >want
sort out | cmp - want
grep -q "Key done-1 belongs to job $id. Cede did not start the command again." err
test "$(runs finished)" = 1
"$bin" inspect "$id" >seen
grep -qx 'The job key is done-1.' seen
if grep -q 'from job' "cede/$id.json"; then exit 1; fi
echo 'PASS: a used key gives the output and exit code of the first job'

# The first caller dies in the middle. The next one gets all of it.
slow=(sh -c 'echo run >>slow; echo first; touch started; until test -e go; do sleep .02; done; seq 100000; exit 7')
"$bin" run --service --need-mib 1 --keep-output --key slow -- "${slow[@]}" >out 2>first.err &
client=$!
wait_for test -e started
kill -KILL "$client"
wait "$client" 2>/dev/null || true
"$bin" run --service --need-mib 1 --keep-output --key slow -- "${slow[@]}" >again 2>again.err &
client=$!
wait_for grep -qs 'Waiting for job' again.err
test ! -s again
touch go
rc=0
wait "$client" || rc=$?
test "$rc" = 7
{ echo first; seq 100000; } | cmp - again
test "$(runs slow)" = 1
echo 'PASS: a new caller gets the whole output of a job whose caller died'

# Many callers at once start one copy.
clients=()
for n in $(seq 12); do
  "$bin" run --service --need-mib 1 --key crowd -- sh -c 'echo run >>crowd; sleep .3; exit 5' >/dev/null 2>"crowd.$n" &
  clients+=("$!")
done
for client in "${clients[@]}"; do
  rc=0
  wait "$client" || rc=$?
  test "$rc" = 5
done
test "$(runs crowd)" = 1
grep -q 'Cede kept no output from this job' crowd.*
echo 'PASS: 12 callers with one key start one job'

# Another command or directory is refused, and so is a job that waits for itself.
keyed done-1 "${once[@]}" "$state/other"
test "$rc" = 1
grep -q "Key done-1 belongs to job $id, which runs a different command or started in another directory. Use a new key. Nothing started." err
test ! -e other
mkdir elsewhere
cd elsewhere
keyed done-1 "${once[@]}" "$state/finished"
test "$rc" = 1
grep -q 'started in another directory' err
cd ..
test "$(runs finished)" = 1
# shellcheck disable=SC2016 # The job expands these.
self=(sh -c 'echo run >>self; test "$(wc -l <self)" -gt 1 || "$1" run --service --need-mib 1 --key self -- sh -c "$2" sh "$1" "$2"')
keyed self "${self[@]}" sh "$bin" "${self[2]}"
test "$rc" = 1
grep -q 'already runs inside job' out err
test "$(runs self)" = 1
echo 'PASS: a key refuses another command, another directory and its own job'

# A request that never started can be asked again.
keyed later ./not-yet
test "$rc" = 1
printf '#!/bin/sh\necho run >>later\n' >not-yet
chmod +x not-yet
keyed later ./not-yet
test "$rc" = 0
test "$(runs later)" = 1
rc=0
"$bin" run --service --need-mib 90000000 --key big -- sh -c 'echo run >>big' 2>/dev/null || rc=$?
test "$rc" = 75
"$bin" run --service --need-mib 1 --key big -- sh -c 'echo run >>big' 2>/dev/null
test "$(runs big)" = 1
echo 'PASS: a request that never started can use its key again'

# A killed command has a result. So has a job that outlives the service.
# shellcheck disable=SC2016 # The job expands these.
killed=(sh -c 'echo run >>killed; kill -9 $$')
keyed killed "${killed[@]}"
test "$rc" = 137
keyed killed "${killed[@]}"
test "$rc" = 137
test "$(runs killed)" = 1
over=(sh -c 'echo run >>over; until test -e go-over; do sleep .02; done; echo end; exit 9')
"$bin" run --service --need-mib 1 --keep-output --key over -- "${over[@]}" >out 2>over.err &
client=$!
wait_for test -e over
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
wait "$client" 2>/dev/null || true
grep -q 'Run the same command with the same key again' over.err
start_service
"$bin" run --service --need-mib 1 --keep-output --key over -- "${over[@]}" >again 2>again.err &
client=$!
wait_for grep -qs 'Waiting for job' again.err
touch go-over
rc=0
wait "$client" || rc=$?
test "$rc" = 9
printf 'end\n' | cmp - again
test "$(runs over)" = 1
echo 'PASS: a key still finds its job after a kill and a service crash'

# If the result is lost, Cede says so and starts nothing.
lost=(sh -c 'echo run >>lost; until test -e go-lost; do sleep .02; done')
"$bin" run --service --need-mib 1 --key lost -- "${lost[@]}" 2>lost.err &
client=$!
wait_for test -e lost
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
wait "$client" 2>/dev/null || true
id=$(id_in lost.err)
touch go-lost
wait_for test -s "cede/$id.exit"
rm "cede/$id.exit"
start_service
keyed lost "${lost[@]}"
test "$rc" = 1
grep -q 'To run the command again, use a new key.' err
test "$(runs lost)" = 1
echo 'PASS: a key whose result is lost starts nothing'

# Ctrl-C while waiting leaves the job alone.
"$bin" run --service --need-mib 1 --key left -- sh -c 'echo run >>left; until test -e go-left; do sleep .02; done' 2>/dev/null &
first=$!
wait_for test -e left
setsid env --default-signal=INT "$bin" run --service --need-mib 1 --key left -- sh -c 'echo run >>left; until test -e go-left; do sleep .02; done' 2>left.err &
client=$!
wait_for grep -qs 'Waiting for job' left.err
kill -INT "$client"
rc=0
wait "$client" || rc=$?
test "$rc" = 130
touch go-left
wait "$first"
test "$(runs left)" = 1
echo 'PASS: Ctrl-C ends only the waiting'

# A receipt that Cede cannot read might be the one with the key.
bad=11111111-1111-4111-8111-111111111111
echo '{' >"cede/$bad.json"
keyed new touch new
test "$rc" = 1
grep -q "$bad" err
grep -q 'Nothing started.' err
test ! -e new
keyed done-1 "${once[@]}" "$state/finished"
test "$rc" = 42
printf '{"schema":2}' >"cede/$bad.json"
keyed new touch new
test "$rc" = 0
test -e new
rm "cede/$bad.json"

# Bad requests stop before the service.
rc=0
"$bin" run --need-mib 1 --key k -- touch direct 2>err || rc=$?
test "$rc" = 2
grep -q 'A key requires --service. Nothing started.' err
for bad in '' 'two words' "$(printf 'a%.0s' $(seq 101))"; do
  rc=0
  "$bin" run --service --need-mib 1 --key "$bad" -- touch direct 2>err || rc=$?
  test "$rc" = 2
done
rc=0
"$bin" run --service --need-mib 1 --key k --stop-on-disconnect -- touch direct 2>err || rc=$?
test "$rc" = 2
test ! -e direct
echo 'PASS: unclear keys and unreadable receipts start nothing'
