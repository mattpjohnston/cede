# shellcheck shell=bash
# Setup, cleanup and helpers for service.sh and service-guard.sh. Source it with the
# path of the cede binary as the first argument of the script.
set -euo pipefail
bin=$(realpath "$1")
state=$(mktemp -d)
export XDG_STATE_HOME=$state
quiet_host="$state/quiet-host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$quiet_host"
export CEDE_TEST_HOST_READINGS="$quiet_host"
owner=''
client=''
bystander=''
locker=''
r1=''
r2=''
r3=''
ext_pid=''
reader=''
notify_unit=''
notify_slice=''
four_pids=()
cleaning=0
cleaned=0
cleanup() {
  if [[ $cleaned != 0 ]]; then return 0; fi
  cleaned=1
  cleaning=1
  set +e
  rm -f "$state/launch-hold"
  touch "$state/disc-race-go" "$state/release" "$state/trap-release" "$state/race-release" "$state/four-release" "$state/mr-release" "$state/nc-release" "$state/fin-release" "$state/fin-lock-release" "$state/direct-busy-release" "$state/q-release-a" "$state/qc-release" "$state/qe-release" "$state/ext-release" "$state/fair-r1-release" "$state/qd-release" "$state/sib-release" "$state/cq-release" "$state/use-release" "$state/alone-release" "$state/adopt-after-release" "$state/adopt-before-release" "$state/adopt-nonascii-rel" "$state/adopt-mt-rel" "$state/adopt-reused-rel" "$state/adopt-reuse-normal-rel" "$state/adopt-reuse-tid-rel" "$state/adopt-cc-main-rel" "$state/adopt-cc-handler-rel" "$state/adopt-cc-work-rel" "$state/adopt-cancel-rel" "$state/adopt-oom-go" "$state/adopt-oom-down-go" "$state/nofile-release" "$state/guard-adexit-rel" "$state/td-repeat-release" "$state/spare-release" "$state/hold-p-release" "$state/hold-child-go" "$state/pause-p-release" "$state/pause-child-go" "$state/ns/run-release" "$state/guard-pr-release" "$state/guard-old-release" "$state/guard-new-release" "$state/guard-fs-old-release" "$state/guard-fs-new-release" "$state/guard-kill-rel-1" "$state/guard-kill-rel-2" "$state/guard-km-old-rel" "$state/guard-km-new-rel" "$state/guard-sk-rel-1" "$state/guard-sk-rel-2" "$state/guard-adopt-rel" "$state/guard-adsvc-rel" "$state/guard-addir-rel" "$state/guard-int-rel" "$state/guard-psi-rel" "$state/guard-term-rel" "$state/guard-to-rel" "$state/guard-above-rel" "$state/disc-q-hold-rel" "$state/disc-noflag-rel" "$state/disc-guard-rel" "$state/disc-nest-p-rel" "$state/disc-adopt-rel" "$state/store-hold-rel" "$state/store-final-rel" "$state/peak-adopt-rel" 2>/dev/null || true
  if [[ -n ${to_gpid:-} ]]; then
    kill -CONT "$to_gpid" 2>/dev/null || true
  fi
  if [[ -n ${reuse_mt_pid:-} ]]; then
    kill -KILL "$reuse_mt_pid" 2>/dev/null || true
  fi
  local rf rcg
  for rf in "$state"/cede/*.json; do
    if [[ -f $rf ]]; then
      rcg=$(jq -r '.boundary.cgroup // empty' "$rf" 2>/dev/null) || true
      if [[ -n $rcg && -w "/sys/fs/cgroup$rcg/cgroup.freeze" ]]; then
        printf '0' >"/sys/fs/cgroup$rcg/cgroup.freeze" 2>/dev/null || true
      fi
    fi
  done
  if [[ -s "$state/trap-pid" ]]; then
    kill -KILL "$(<"$state/trap-pid")" 2>/dev/null || true
  fi
  local pf
  for pf in "$state"/td-*.pid; do
    if [[ -s $pf ]]; then
      kill -KILL "$(<"$pf")" 2>/dev/null || true
    fi
  done
  local p
  for p in "$locker" "$bystander" "$client" "$owner" "$r1" "$r2" "$r3" "$ext_pid" "$reader"; do
    if [[ -n $p ]]; then
      kill "$p" 2>/dev/null || true
    fi
  done
  if ((${#four_pids[@]} > 0)); then
    for p in "${four_pids[@]}"; do
      kill "$p" 2>/dev/null || true
    done
  fi
  for p in "$locker" "$bystander" "$client" "$owner" "$r1" "$r2" "$r3" "$ext_pid" "$reader"; do
    if [[ -n $p ]]; then
      wait "$p" 2>/dev/null || true
    fi
  done
  if ((${#four_pids[@]} > 0)); then
    for p in "${four_pids[@]}"; do
      wait "$p" 2>/dev/null || true
    done
  fi
  if [[ -n $notify_unit ]]; then
    systemctl --user stop "$notify_unit" 2>/dev/null || true
    systemctl --user reset-failed "$notify_unit" 2>/dev/null || true
  fi
  if [[ -n $notify_slice ]]; then
    systemctl --user stop "${notify_slice%.slice}-cedejobs.slice" 2>/dev/null || true
    systemctl --user revert "${notify_slice%.slice}-cedejobs.slice" 2>/dev/null || true
    systemctl --user stop "$notify_slice" 2>/dev/null || true
    systemctl --user revert "$notify_slice" 2>/dev/null || true
  fi
  if [[ -n ${gone_slice:-} ]]; then
    systemctl --user stop "$gone_slice" 2>/dev/null || true
    systemctl --user revert "$gone_slice" 2>/dev/null || true
  fi
  rm -rf "$state"
}
trap cleanup EXIT
# Without this, a failed check ends the run with no sign of where it stopped.
set -o errtrace
report_failure() {
  local rc=$1 line=$2 command=$3
  # Some steps turn errexit off because they expect a failure.
  if [[ $- != *e* ]]; then return 0; fi
  trap - ERR
  echo "Service check failed with exit $rc at line $line: ${command:0:300}" >&2
  echo "Called from lines: ${BASH_LINENO[*]}" >&2
  "$bin" status --json 2>/dev/null | jq -c '{service_state, hold, workloads: [.workloads[] | {id, state, paused, guard}]}' >&2 || true
}
trap 'report_failure "$?" "$LINENO" "$BASH_COMMAND"' ERR
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 143; fi' TERM
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 130; fi' INT
cd "$state"
# This returns as soon as the state is reached. The limit only ends a hang, so
# leave room for a slow disk.
wait_for() {
  local client_log='' rc=0 deadline=$((SECONDS + 30))
  if [[ $1 == --client-log ]]; then
    client_log=$2
    shift 2
  fi
  local failure="Timed out waiting for $*"
  while ((SECONDS < deadline)); do
    if "$@"; then return; fi
    if [[ -n $client_log ]] && ! kill -0 "$client" 2>/dev/null; then
      wait "$client" || rc=$?
      if "$@"; then return; fi
      client=''
      failure="Client exited $rc while waiting for $*"
      break
    fi
    sleep .01
  done
  printf '%s\n' "$failure" >&2
  head -10 owner.log "${client_log:-err}" >&2
  exit 1
}
start() {
  : >owner.log
  (cd / && CEDE_OWNER_ONLY=owner exec "$bin" serve "$@") >owner.log 2>&1 &
  owner=$!
  wait_for grep -q 'ready' owner.log
}
expect_serve_refused() {
  local log=$1 want=${2:-} pid rc=0 deadline=$((SECONDS + 30))
  "$bin" serve 2>"$log" &
  pid=$!
  while ((SECONDS < deadline)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      test "$rc" != 0
      if [[ -n $want ]]; then
        test "$rc" = "$want"
      fi
      return 0
    fi
    if grep -q 'service ready' "$log" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      echo "FAIL: serve started instead of refusing ($log)" >&2
      exit 1
    fi
    sleep .01
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  echo "Timed out waiting for serve refusal ($log)" >&2
  exit 1
}
service_idle() {
  "$bin" status --json | jq -e '.workloads == [] and .total_reserved_bytes == 0' >/dev/null
}
assert_dead() {
  # A dead process stays visible until its new parent collects it.
  if [[ -r /proc/$1/stat && $(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null) == [^ZX]* ]]; then
    echo "FAIL: $2 ($1) survived" >&2
    exit 1
  fi
}
kill_owner() {
  kill -KILL "$owner"
  wait "$owner" 2>/dev/null || true
  owner=
}
adopted_released() {
  "$bin" status --json | jq -e --arg id "$1" '
    .total_reserved_bytes == 0
    and all(.workloads[]; .id != $id or .state == "unknown")
  ' >/dev/null
}
