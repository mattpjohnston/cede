#!/usr/bin/env bash
set -euo pipefail
trap 'printf "Work group check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedework_$$.slice"
  state=$(mktemp -d)
  jobs_slice="${slice%.slice}-cedejobs.slice"
  trap '
    systemctl --user stop "$jobs_slice" "$slice" 2>/dev/null || true
    systemctl --user revert "$jobs_slice" 2>/dev/null || true
    rm -rf "$state"
  ' EXIT
  systemd-run --user --scope --quiet --collect --slice="$slice" -p RuntimeMaxSec=45s -- \
    bash "$(realpath "$0")" "$bin" "$slice" "$state"
  exit
fi

slice=$2 state=$3
export XDG_STATE_HOME="$state"
export CEDE_TEST_HOST_READINGS="$state/quiet.json"
printf '%s\n' '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}' >"$CEDE_TEST_HOST_READINGS"
owner=''
trap 'if [[ -n $owner ]]; then kill "$owner" 2>/dev/null || true; wait "$owner" 2>/dev/null || true; fi' EXIT
ready() {
  local deadline=$((SECONDS + 10))
  until grep -q '^cede: service ready' "$state/owner.log"; do
    if ((SECONDS >= deadline)) || ! kill -0 "$owner" 2>/dev/null; then
      cat "$state/owner.log" >&2
      echo 'The work group service did not start.' >&2
      return 1
    fi
    sleep .02
  done
}

"$bin" serve 2>"$state/owner.log" &
owner=$!
ready
parent=$(sed -n 's/^0:://p' /proc/self/cgroup)
parent=${parent%/*}
group="$parent/${slice%.slice}-cedejobs.slice"
read -r total swap < <(awk '/^MemTotal:/ {m=$2} /^SwapTotal:/ {s=$2} END {print m, s}' /proc/meminfo)
total=$((total * 1024))
page=$(getconf PAGESIZE)
hundredth=$((total / 100))
max=$(((total - hundredth * 15) / page * page))
fifth=$((swap * 1024 / 5))
swap=$((fifth * 4 / page * page))
test "$(<"/sys/fs/cgroup$group/memory.max")" = "$max"
test "$(<"/sys/fs/cgroup$group/memory.swap.max")" = "$swap"
"$bin" status --json >"$state/status.json"
jq -e --arg group "$group" --argjson max "$max" --argjson swap "$swap" '
  .service_state == "running" and .guard.running
  and .work_group == {cgroup:$group, memory_max_bytes:$max, memory_swap_max_bytes:$swap}
  and .host_memory.work_group == .work_group
  and (.service_cgroup | startswith($group) | not)
' "$state/status.json" >/dev/null
"$bin" doctor --json | jq -e --arg group "$group" '.work_group.cgroup == $group' >/dev/null
kill "$owner"
wait "$owner"
owner=''

# The service scope has its own limit. Its caller can still use the sibling work group.
: >"$state/owner.log"
systemd-run --user --scope --quiet --collect --slice="$slice" --unit="cede-work-owner-$$" \
  -p MemoryMax=64M -p RuntimeMaxSec=35s -- "$bin" serve --max-memory-mib 32 2>"$state/owner.log" &
owner=$!
ready
"$bin" status --json >"$state/before.json"
guard=$(pgrep -P "$owner" -f 'cede __guard$')
test "$(<"/sys/fs/cgroup$group/memory.max")" = 33554432
# With free swap, Linux would swap the job out instead of stopping it.
systemctl --user set-property --runtime "${group##*/}" MemorySwapMax=0
rc=0
"$bin" run --service --need-mib 4 -- sh -c 'sleep 5 & exec python3 -c "buf = bytearray(48 << 20)"' 2>"$state/oom.err" || rc=$?
if [[ $rc != 137 ]]; then cat "$state/oom.err" >&2; exit 1; fi
id=$(awk '/^cede: receipt / {print $3}' "$state/oom.err")
"$bin" inspect "$id" --json | jq -e --arg group "$group" '
  .outcome == {kind:"signaled", signal:9}
  and (.boundary.cgroup | startswith($group + "/"))
  and .termination == {cause:"shared_limit", limit_cgroup:$group, limit_bytes:33554432}
' >/dev/null
kill -0 "$owner"
test "$(pgrep -P "$owner" -f 'cede __guard$')" = "$guard"
"$bin" status --json | jq -e --slurpfile before "$state/before.json" '
  .service_state == "running" and .guard.running and .guard == $before[0].guard and .total_reserved_bytes == 0
' >/dev/null
"$bin" run --service --need-mib 4 -- true
echo 'PASS: the work group stopped a job at its memory limit while the service and guard carried on'

# Status and doctor say so when someone loosens or stops the group. The next job
# gets the limits back before it starts. Swap is still off, as the owner set it.
expect_repair() {
  local want=$1 swap_ok=$2
  "$bin" status --json | jq -e --arg want "$want" '
    .service_state == "running" and .stale == false
    and (.work_group.error | contains($want)) and .work_group.memory_max_bytes == null
  ' >/dev/null
  "$bin" status | grep -F "$want" >/dev/null
  "$bin" doctor --json | jq -e --arg want "$want" '.work_group.error | contains($want)' >/dev/null
  # shellcheck disable=SC2016 # The job shell expands this.
  "$bin" run --service --need-mib 4 -- sh -c 'cat "/sys/fs/cgroup$1/memory.max" "/sys/fs/cgroup$1/memory.swap.max"' _ "$group" >"$state/restored"
  test "$(head -n 1 "$state/restored")" = 33554432
  test "$(tail -n 1 "$state/restored")" = "$swap_ok"
  "$bin" status --json | jq -e '.work_group.memory_max_bytes == 33554432 and (.work_group | has("error") | not)' >/dev/null
}
systemctl --user set-property --runtime "${group##*/}" MemoryMax=infinity
expect_repair 'has no memory limit' 0
systemctl --user set-property --runtime "${group##*/}" MemorySwapMax=infinity
expect_repair 'has no memory limit or no swap limit' "$swap"
systemctl --user stop "${group##*/}"
expect_repair 'is stopped' "$swap"
echo 'PASS: status reported a stopped or loosened work group and the next job got its limits back'
