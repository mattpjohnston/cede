#!/usr/bin/env bash
# The memory guard pauses a job marked with --vm after all other jobs, and never stops it.
set -euo pipefail
trap 'printf "VM job check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedevm_$$.slice"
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
export CEDE_TEST_HOST_READINGS="$state/host.json"
# stall PERCENT MIN_STOP_BYTES sets how much the guard thinks the PC stalls.
stall() {
  printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":%s,"guard_mem_low":true,"guard_min_stop_bytes":%s,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' "$1" "$2" >host.new
  mv host.new "$CEDE_TEST_HOST_READINGS"
}
owner=''
trap 'touch go; if [[ -n $owner ]]; then kill "$owner" 2>/dev/null || true; wait "$owner" 2>/dev/null || true; fi' EXIT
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
start_service() {
  : >owner.log
  "$bin" serve 2>owner.log &
  owner=$!
  wait_for grep -q '^cede: service ready' owner.log
}
id_in() { awk '/^cede: receipt / {print $3; exit}' "$1"; }
# job ID FILTER checks one running job in the status.
job() { "$bin" status --json | jq -e --arg id "$1" ".workloads[] | select(.id == \$id) | $2" >/dev/null; }
running() { job "$1" '.state == "running"'; }
paused() { job "$1" '.paused == true'; }
# wait_job NAME EXIT ARGS... starts a job that waits for the file "go".
wait_job() {
  local name=$1 code=$2
  shift 2
  "$bin" run --service --need-mib 1 "$@" -- sh -c "until test -e go; do sleep .02; done; exit $code" 2>"$name.err" &
  client=$!
  wait_for grep -qs '^cede: receipt ' "$name.err"
  id=$(id_in "$name.err")
  wait_for running "$id"
}
stall 0 1
start_service

# The mark shows while the job runs.
wait_job vm 9 --vm
vm=$id vm_client=$client
wait_job build 0
build=$id build_client=$client
job "$vm" '.vm == true'
job "$build" 'has("vm") | not'
says='This job is marked as a virtual machine. The memory guard pauses it last and never stops it.'
"$bin" status >seen
test "$(grep -cxF "$says" seen)" = 1
"$bin" inspect "$vm" >seen
grep -qxF "$says" seen
jq -e '.vm == true' "cede/$vm.json" >/dev/null
echo 'PASS: status and the receipt show which job is a virtual machine'

# The build is paused, then stopped. Only then is the virtual machine paused.
stall 25 1
wait_for paused "$build"
job "$vm" '.paused != true'
rc=0
wait "$build_client" || rc=$?
test "$rc" = 137
job "$vm" '.paused != true'
wait_for paused "$vm"
"$bin" status >seen
grep -qxF 'The memory guard paused this job because the PC is short of memory.' seen
echo 'PASS: the memory guard pauses a virtual machine only after it stopped the other jobs'

# The pause time grows while the job is still there, so a caller can extend its own timeouts.
"$bin" inspect "$vm" --json | jq -e '.view.state == "running" and .view.guard.pause_count == 1' >/dev/null
wait_for job "$vm" '.guard.pause_total_ms > 1000'
# The guard stops an ordinary job every 3 s, and leaves this one alone.
wait_for job "$vm" '.guard.pause_total_ms > 7000'
kill -0 "$vm_client"
stall 0 1
wait_for grep -qxF 'cede: Resumed.' vm.err
job "$vm" '.paused != true and .guard.pause_count == 1 and .guard.pause_total_ms > 7000'
touch go
rc=0
wait "$vm_client" || rc=$?
test "$rc" = 9
jq -e '.vm == true and .outcome.code == 9 and .guard.stopped == false and .guard.pause_count == 1' "cede/$vm.json" >/dev/null
"$bin" inspect "$vm" >seen
grep -qxF 'This job is marked as a virtual machine.' seen
echo 'PASS: the memory guard never stops a virtual machine, and shows its pause time live'

# The mark outlives the service. This time no job is large enough to stop.
rm go
wait_job kept 0 --vm
vm=$id vm_client=$client
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
wait "$vm_client" || true
stall 0 1000000000000
start_service
job "$vm" '.vm == true and .adopted == true'
wait_job small 0
small=$id small_client=$client
stall 25 1000000000000
wait_for paused "$small"
job "$vm" '.paused != true'
wait_for paused "$vm"
stall 0 1000000000000
wait_for job "$vm" '.paused != true'
wait_for grep -qxF 'cede: Resumed.' small.err
touch go
wait "$small_client"
ended() { jq -e '.outcome.kind == "exited"' "cede/$vm.json" >/dev/null; }
wait_for ended
jq -e '.vm == true and .outcome.code == 0' "cede/$vm.json" >/dev/null
echo 'PASS: a virtual machine keeps its mark after a service crash'

# The mark covers one job. What that job starts is ordinary, and a waiting job has the mark too.
"$bin" run --service --need-mib 1 --vm -- "$bin" run --service --need-mib 1 -- true 2>nested.err
mapfile -t ids < <(awk '/^cede: receipt / {print $3}' nested.err)
test "${#ids[@]}" = 2
jq -e '.vm == true' "cede/${ids[0]}.json" >/dev/null
jq -e 'has("vm") | not' "cede/${ids[1]}.json" >/dev/null
"$bin" pause >/dev/null
"$bin" run --service --need-mib 1 --vm --wait 30s -- true 2>waits.err &
client=$!
wait_for grep -qs '^cede: receipt ' waits.err
"$bin" inspect "$(id_in waits.err)" --json | jq -e '.view.state == "queued" and .view.vm == true and .vm == true' >/dev/null
"$bin" resume >/dev/null
wait "$client"
rc=0
"$bin" run --need-mib 1 --vm -- touch unexpected 2>err || rc=$?
test "$rc" = 2
grep -qxF 'cede: Marking a virtual machine requires --service. Nothing started.' err
test ! -e unexpected
echo 'PASS: only the marked job counts as a virtual machine'

# Alone, it is paused at once. The owner can still cancel it.
rm go
wait_job alone 0 --vm
stall 25 1
wait_for paused "$id"
"$bin" cancel "$id" >/dev/null
rc=0
wait "$client" || rc=$?
test "$rc" = 143
jq -e '.vm == true and .outcome.kind == "signaled" and .guard.stopped == false' "cede/$id.json" >/dev/null
stall 0 1
echo 'PASS: a paused virtual machine can still be cancelled'

# The guard takes the mark and a parent job together.
a=11111111-1111-4111-8111-111111111111
ended="/user.slice/user-$UID.slice/user@$UID.service/app.slice/cede-$a.scope"
printf 'add %s %s vm %s\nadd %s %s vm wrong\n' "$a" "$ended" "$a" "$a" "$ended" | "$bin" __guard >guard.out
test "$(grep -c '^error ' guard.out)" = 1
grep -qx 'error Invalid parent job ID.' guard.out
echo 'PASS: the guard accepts a virtual machine with a parent job'
