#!/usr/bin/env bash
# Run only inside a disposable bounded slice. No installed service is needed.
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
  touch "$state/disc-race-go" "$state/release" "$state/trap-release" "$state/race-release" "$state/four-release" "$state/mr-release" "$state/nc-release" "$state/fin-release" "$state/fin-lock-release" "$state/direct-busy-release" "$state/q-release-a" "$state/qc-release" "$state/qe-release" "$state/ext-release" "$state/fair-r1-release" "$state/qd-release" "$state/sib-release" "$state/cq-release" "$state/use-release" "$state/alone-release" "$state/adopt-after-release" "$state/adopt-before-release" "$state/adopt-nonascii-rel" "$state/adopt-mt-rel" "$state/adopt-reused-rel" "$state/adopt-reuse-normal-rel" "$state/adopt-reuse-tid-rel" "$state/adopt-cc-main-rel" "$state/adopt-cc-handler-rel" "$state/adopt-cc-work-rel" "$state/guard-adexit-rel" "$state/td-repeat-release" "$state/spare-release" "$state/hold-p-release" "$state/hold-child-go" "$state/pause-p-release" "$state/pause-child-go" "$state/ns/run-release" "$state/guard-pr-release" "$state/guard-old-release" "$state/guard-new-release" "$state/guard-kill-rel-1" "$state/guard-kill-rel-2" "$state/guard-km-old-rel" "$state/guard-km-new-rel" "$state/guard-sk-rel-1" "$state/guard-sk-rel-2" "$state/guard-adopt-rel" "$state/guard-adsvc-rel" "$state/guard-addir-rel" "$state/guard-int-rel" "$state/guard-psi-rel" "$state/guard-term-rel" "$state/guard-to-rel" "$state/guard-above-rel" "$state/disc-q-hold-rel" "$state/disc-noflag-rel" "$state/disc-guard-rel" "$state/disc-nest-p-rel" "$state/disc-adopt-rel" "$state/store-hold-rel" "$state/store-final-rel" "$state/peak-adopt-rel" 2>/dev/null || true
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
run=("$bin" run --service --need-mib 1 --)
rc=0
"${run[@]}" touch unexpected 2>err || rc=$?
test "$rc" = 1
grep -F 'Cede service' err >/dev/null
grep -F 'Nothing started.' err >/dev/null
test ! -e unexpected

# Refuse to start the service while a direct launch holds the slot.
"$bin" run --need-mib 1 -- sh -c '
  touch direct-started
  while ! test -f release; do sleep .01; done
' 2>direct-err &
client=$!
wait_for test -e direct-started
expect_serve_refused active-direct 1
grep -F 'Another Cede command is active' active-direct
touch release
wait "$client"
client=
rm release
rm "cede/$(awk '/^cede: receipt / {print $3}' direct-err).json"
echo 'PASS: service startup refused an active direct launch'

start
expect_serve_refused duplicate 78
rc=0
"$bin" run --service --need-mib 80 -- ./missing-command 2>launch || rc=$?
test "$rc" = 1
launch_id=$(awk '/^cede: receipt / {print $3}' launch)
"$bin" inspect "$launch_id" --json |
  jq -e '.outcome.kind == "launch_failed" and .view.state == "launch_failed"' >/dev/null
"$bin" explain "$launch_id" --json |
  jq -e '.state == "launch_failed" and .stale == false and .sampled_at_unix_ms > 0' >/dev/null
rm "cede/$launch_id.json"
# Failed launch must release its 80 MiB reservation immediately.
"$bin" run --service --need-mib 80 -- true 2>after-launch-fail
rm "cede/$(awk '/^cede: receipt / {print $3}' after-launch-fail).json"
echo 'PASS: failed launch released its memory reservation'

# A failed first receipt save (before GO) must still tear down the scope and
# release its reservation and run slot so the next >50% request starts.
"$bin" run --service --need-mib 1 -- true 2>first-save-seed.err
seed_id=$(awk '/^cede: receipt / {print $3}' first-save-seed.err)
python3 - "cede/$seed_id.json" cede <<'PYEOF'
import json, pathlib, sys

seed_path = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
record = json.loads(seed_path.read_text(encoding="utf-8"))
seed_path.unlink()
record["outcome"] = {"kind": "uncollected"}
for i in range(1, 257):
    key = f"00000000-0000-4000-8000-{i:012d}"
    record["id"] = key
    (out_dir / f"{key}.json").write_text(
        json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8"
    )
PYEOF
rc=0
"$bin" run --service --need-mib 80 -- touch unexpected 2>first-save-fail.err || rc=$?
test "$rc" = 1
grep -F 'Cede could not save the receipt. The command did not start.' first-save-fail.err >/dev/null
grep -F 'move its receipt file out of the state directory' first-save-fail.err >/dev/null
test ! -e unexpected
sed -i 's/"uncollected"/"\\u001b[31m"/' cede/00000000-0000-4000-8000-000000000256.json
rc=0
"$bin" run --service --need-mib 80 -- touch unexpected 2>first-save-bad.err || rc=$?
test "$rc" = 1
grep -F '\u{1b}[31m' first-save-bad.err >/dev/null
rm cede/00000000-0000-4000-8000-*.json
"$bin" status --json | jq -e '.workloads == [] and .total_reserved_bytes == 0' >/dev/null
"$bin" run --service --need-mib 80 -- true 2>after-first-save-fail.err
rm "cede/$(awk '/^cede: receipt / {print $3}' after-first-save-fail.err).json"
echo 'PASS: failed first receipt save tore down scope and released reservation'

# Two simultaneous requests each needing >50% of the 128 MiB scope: only one may start.
rm -f race-starts
"$bin" run --service --need-mib 80 -- sh -c '
  echo ran >>race-starts
  while ! test -f race-release; do sleep .01; done
' 2>race1.err &
r1=$!
"$bin" run --service --need-mib 80 -- sh -c '
  echo ran >>race-starts
  while ! test -f race-release; do sleep .01; done
' 2>race2.err &
r2=$!
wait_for test -s race-starts
# Wait briefly for the loser to exit 75 before releasing the winner.
loser_done() { ! kill -0 "$r1" 2>/dev/null || ! kill -0 "$r2" 2>/dev/null; }
wait_for loser_done
touch race-release
rc1=0; wait "$r1" || rc1=$?
rc2=0; wait "$r2" || rc2=$?
r1=''; r2=''
test "$((rc1 + rc2))" = 75
printf 'ran\n' | cmp - race-starts
if test "$rc1" = 75; then loser_err=race1.err; else loser_err=race2.err; fi
loser_id=$(awk '/^cede: receipt / {print $3}' "$loser_err")
"$bin" inspect "$loser_id" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .memory.reserved_bytes == 83886080 and .view.state == "deferred"' >/dev/null
"$bin" explain "$loser_id" --json |
  jq -e '.state == "deferred" and .reserved_bytes == 83886080 and .headroom_bytes < .requested_bytes and .sampled_at_unix_ms > 0' >/dev/null
"$bin" explain "$loser_id" | grep -F 'Check-time limit on ' >/dev/null
rm "cede/$(awk '/^cede: receipt / {print $3}' race1.err).json"
rm "cede/$(awk '/^cede: receipt / {print $3}' race2.err).json"
rm -f race-release race-starts
echo 'PASS: atomic reservation admitted only one of two competing >50% requests'

# Signal/cancellation must release the reservation so the next >50% request runs.
rm -f cancel-pid
"$bin" run --service --need-mib 80 -- sh -c '
  echo "$$" >cancel-pid
  while ! test -f release; do sleep .01; done
' 2>cancel.err &
client=$!
wait_for test -s cancel-pid
wait_for grep -q '^cede: receipt ' cancel.err
cancel_id=$(awk '/^cede: receipt / {print $3}' cancel.err)
kill -TERM "$(cat cancel-pid)"
rc=0; wait "$client" || rc=$?
client=
test "$rc" = 143
"$bin" inspect "$cancel_id" --json | jq -e '.outcome == {kind:"signaled", signal:15} and .termination == null' >/dev/null
"$bin" run --service --need-mib 80 -- true 2>after-cancel.err
rm "cede/$cancel_id.json" "cede/$(awk '/^cede: receipt / {print $3}' after-cancel.err).json"
echo 'PASS: signalled workload released its memory reservation'

printf 'input\n' >input
cat >nested-parent.sh <<'SH'
#!/bin/sh
head -n 1
printf 'child error\n' >&2
echo ran >>starts
"$1" run --service --need-mib 60 -- \
  "$1" run --service --need-mib 50 -- echo nested-ok >nested.out 2>nested.err
while ! test -f release; do sleep .01; done
echo finished
exit 42
SH
"$bin" run --service --need-mib 80 -- sh nested-parent.sh "$bin" <input >out 2>err &
client=$!
wait_for test -s starts
wait_for grep -q '^cede: receipt ' err
wait_for test -s nested.out
printf 'nested-ok\n' | cmp - nested.out
nested_ids() {
  local count=0 nid
  while read -r nid; do
    "$bin" inspect "$nid" --json | jq -e '.outcome == {kind:"exited", code:0}' >/dev/null || return 1
    count=$((count + 1))
  done < <(awk '/^cede: receipt / {print $3}' nested.err)
  test "$count" = 2
}
wait_for nested_ids
while read -r nid; do
  rm "cede/$nid.json"
done < <(awk '/^cede: receipt / {print $3}' nested.err)
echo 'PASS: multi-level nested work counted ancestor reservations once'
id=$(awk '/^cede: receipt / {print $3}' err)
test -n "$id"
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
# Make the active record strictly the oldest of 256. While the idle child holds
# an 80 MiB reservation, a second 80 MiB refusal must evict a completed record.
python3 - "cede/$id.json" cede <<'PYEOF'
import json, os, pathlib, sys

active_path = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
active_mtime = active_path.stat().st_mtime
record = json.loads(active_path.read_text(encoding="utf-8"))
record["outcome"] = {"kind": "exited", "code": 0}
newer_mtime = active_mtime + 1.0
for i in range(1, 256):
    key = f"00000000-0000-4000-8000-{i:012d}"
    record["id"] = key
    target = out_dir / f"{key}.json"
    target.write_text(json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8")
    os.utime(target, (newer_mtime, newer_mtime))
PYEOF
rc=0
"$bin" run --service --need-mib 80 -- touch unexpected 2>busy || rc=$?
test "$rc" = 75
test ! -e unexpected
receipts=(cede/*.json)
test "${#receipts[@]}" = 256
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected"' >/dev/null
echo 'PASS: pruning preserved the active receipt and refused >50% while idle'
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
test "$(tail -n 1 err)" = 'cede: The command ran and exited 75 itself.'
printf 'ran\n' | cmp - starts
echo 'PASS: the service collected the exit after disconnect and did not replay the command'

# Callers in unbounded sibling scopes share this service and its memory budget.
caller_scope() {
  systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
    -p RuntimeMaxSec=20s "$@"
}
service_cg=$(sed -n 's/^0:://p' "/proc/$owner/cgroup")
for i in 1 2; do
  # shellcheck disable=SC2016 # The caller and command shells expand these.
  caller_scope -- sh -c 'sed -n "s/^0:://p" /proc/self/cgroup >"sib-caller.$1"; exec "$2" run --service --need-mib 40 -- sh -c "$3" _ "$1"' _ "$i" "$bin" '
    sed -n "s/^0:://p" /proc/self/cgroup >"sib-command.$1"
    touch "sib-ready.$1"
    while ! test -f sib-release; do sleep .01; done
  ' 2>"sib.$i.err" &
  if [[ $i == 1 ]]; then r1=$!; else r2=$!; fi
done
wait_for test -e sib-ready.1
wait_for test -e sib-ready.2
work_group_cg=$("$bin" status --json | jq -er '.work_group.cgroup')
if cmp -s sib-caller.1 sib-caller.2; then exit 1; fi
test "$(<sib-caller.1)" != "$service_cg"
test "$(<sib-command.1)" != "$service_cg"
test "$(<sib-command.2)" != "$service_cg"
test "$(<sib-command.1)" != "$(<sib-command.2)"
case $(<sib-command.1) in "$work_group_cg"/cede-*.scope) ;; *) exit 1 ;; esac
case $(<sib-command.2) in "$work_group_cg"/cede-*.scope) ;; *) exit 1 ;; esac
"$bin" status --json | jq -e '
  .total_reserved_bytes == 83886080 and (.workloads | length) == 2
' >/dev/null
rc=0
caller_scope -- "$bin" run --service --need-mib 60 -- touch unexpected 2>sib.3.err || rc=$?
test "$rc" = 75
test ! -e unexpected
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' sib.3.err)" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .memory.reserved_bytes == 83886080' >/dev/null
touch sib-release
wait "$r1"; r1=''
wait "$r2"; r2=''
echo 'PASS: two sibling cgroups shared one service and counted each reservation once'

# A running job's memory counts once. The first job reserves 50 MiB and uses
# most of it, so a second 50 MiB job fits below the 128 MiB limit.
cat >hold-memory.py <<'PY'
import pathlib, sys, time
block = bytearray(int(sys.argv[1]) << 20)
pathlib.Path(sys.argv[2]).touch()
while not pathlib.Path("use-release").exists():
    time.sleep(0.01)
PY
"$bin" run --service --need-mib 50 -- python3 hold-memory.py 42 use-ready 2>use.1.err &
r1=$!
wait_for test -e use-ready
"$bin" run --service --need-mib 50 -- true 2>use.2.err
use_id=$(awk '/^cede: receipt / {print $3}' use.2.err)
"$bin" inspect "$use_id" --json | jq -e '
  .outcome == {kind:"exited", code:0} and .memory.reserved_bytes == 52428800
  and .memory.reserved_used_bytes >= 44040192 and .memory.reserved_used_bytes <= 52428800
' >/dev/null
"$bin" inspect "$use_id" | grep -F 'Those workloads already used ' >/dev/null
"$bin" explain "$use_id" --json | jq -e '.reserved_used_bytes >= 44040192' >/dev/null
# A request that needs the memory in use still waits, and starts once it is free.
"$bin" run --service --need-mib 100 --wait 20s -- touch use-waited 2>use.3.err &
r2=$!
wait_for grep -q '^cede: queued ' use.3.err
sleep .7
test ! -e use-waited
touch use-release
wait "$r1"; r1=''
wait "$r2"; r2=''
test -e use-waited
rm -f use-ready use-release

# A job that uses more than it reserved adds no free memory for other work.
"$bin" run --service --need-mib 10 -- python3 hold-memory.py 50 use-ready 2>use.4.err &
r1=$!
wait_for test -e use-ready
rc=0
"$bin" run --service --need-mib 90 -- touch unexpected 2>use.5.err || rc=$?
test "$rc" = 75
test ! -e unexpected
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' use.5.err)" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .memory.reserved_bytes == 10485760 and .memory.reserved_used_bytes == 10485760
' >/dev/null
touch use-release
wait "$r1"; r1=''
rm -f use-ready use-release
echo 'PASS: running jobs held back only memory they had not used'

# The command gets the caller's exact environment, search path, directory and
# streams. The service's own environment does not leak in, and no caller value
# reaches a receipt, log or error.
secret="caller-secret-$$-$RANDOM"
mkdir caller-bin caller-dir
printf '#!/bin/sh\ncat\npwd\necho tool-error >&2\n' >caller-bin/cede-caller-tool
chmod +x caller-bin/cede-caller-tool
caller_env=(
  "XDG_STATE_HOME=$state" "PATH=$state/caller-bin:$PATH" "CEDE_CALLER_SECRET=$secret"
  TMPDIR=/tmp EMPTY= $'MULTI=line one\nline=two' $'RAW=\xff' "BIG=$(head -c 100000 /dev/zero | tr '\0' x)"
)
env -i "${caller_env[@]}" env -0 | sort -z >env-expected
caller_scope -- env -i "${caller_env[@]}" "$bin" run --service --need-mib 1 -- env -0 2>env-err | sort -z >env-actual
cmp env-expected env-actual
(cd caller-dir && caller_scope -- env -i "${caller_env[@]}" \
  "$bin" run --service --need-mib 1 -- cede-caller-tool) <input >tool-out 2>tool-err
printf 'input\n%s/caller-dir\n' "$state" | cmp - tool-out
grep -Fx 'tool-error' tool-err >/dev/null
rc=0
caller_scope -- env -i "${caller_env[@]}" "$bin" run --service --need-mib 1 -- ./missing-command 2>env-fail-err || rc=$?
test "$rc" = 1
if grep -rF "$secret" cede owner.log env-err tool-err env-fail-err; then exit 1; fi
echo 'PASS: the command used the caller environment, directory and streams without recording them'

# A caller with a tighter limit of its own must not escape it.
rc=0
caller_scope -p MemoryMax=64M -p MemorySwapMax=0 -- "${run[@]}" touch unexpected 2>sibling || rc=$?
test "$rc" = 1
grep -F 'without leaving the bounded cgroup' sibling
test ! -e unexpected

# Speak the protocol directly to submit a caller that exits, moves or lies.
caller_scope -p Delegate=yes -- python3 - "$state/cede/owner.sock" "$state" <<'PYEOF'
import array, os, pathlib, socket, struct, sys

sock_path, workdir = sys.argv[1], sys.argv[2]
CHANGED = "exited or changed cgroup"

def own_cgroup():
    return pathlib.Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1]

def own_start():
    return int(pathlib.Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])

def connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(5.0)
    s.connect(sock_path)
    return s

def sealed_env():
    import fcntl
    fd = os.memfd_create("env", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.write(fd, b"PATH=/usr/bin:/bin\0")
    # F_ADD_SEALS with F_SEAL_SHRINK, F_SEAL_GROW and F_SEAL_WRITE. Not every
    # Python build names these.
    fcntl.fcntl(fd, 1033, 0x2 | 0x4 | 0x8)
    return fd

def unsealed_env():
    fd = os.memfd_create("env", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.write(fd, b"PATH=/usr/bin:/bin\0")
    return fd

def submit(s, cgroup, start, fds, expected, version=9, flags=0):
    header = bytes([version, flags]) if version >= 9 else bytes([version])
    packet = header + struct.pack(">QQQQ", 1024 * 1024, 0, 0, start) + b"\0".join(
        [workdir.encode(), cgroup.encode(), b"touch", b"unexpected"]
    )
    s.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))])
    messages, code = [], None
    while code is None:
        data = s.recv(65536)
        if not data:
            break
        if len(data) == 1:
            code = data[0]
        else:
            messages.append(data.decode("utf-8", "replace"))
    s.close()
    text = "\n".join(messages)
    assert code == 1 and expected in text, (expected, code, text)
    assert not os.path.exists(os.path.join(workdir, "unexpected"))

null = os.open("/dev/null", os.O_RDWR)
streams = [null, null, null]
env = sealed_env()

# The process that connected exits before anyone sends the request, whether or
# not its parent has collected it.
for reaped in (True, False):
    here, there = socket.socketpair()
    child = os.fork()
    if child == 0:
        s = connect()
        socket.send_fds(there, [f"{own_start()} {own_cgroup()}".encode()], [s.fileno()])
        os._exit(0)
    claim, fds, _, _ = socket.recv_fds(here, 4096, 1)
    if reaped:
        os.waitpid(child, 0)
    else:
        os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
    start, cgroup = claim.decode().split(" ", 1)
    orphan = socket.socket(fileno=fds[0])
    orphan.settimeout(5.0)
    submit(orphan, cgroup, int(start), streams + [env], CHANGED)

# A start time that does not match means the process ID now names something else.
submit(connect(), own_cgroup(), own_start() + 1, streams + [env], CHANGED)

# The caller moves to another cgroup after it states where it is.
before = own_cgroup()
home = pathlib.Path("/sys/fs/cgroup" + before)
moved = home / "moved"
moved.mkdir()
try:
    (moved / "cgroup.procs").write_text(str(os.getpid()))
    submit(connect(), before, own_start(), streams + [env], CHANGED)
finally:
    (home / "cgroup.procs").write_text(str(os.getpid()))
    moved.rmdir()

# Without a sealed environment the command must not start with someone else's.
submit(connect(), own_cgroup(), own_start(), streams, "environment")
read_end, write_end = os.pipe()
submit(connect(), own_cgroup(), own_start(), streams + [read_end], "sealed")
submit(connect(), own_cgroup(), own_start(), streams + [unsealed_env()], "sealed")
# Older run protocol versions and unknown flags are refused clearly.
for old_version in (2, 4, 7, 8):
    submit(connect(), own_cgroup(), own_start(), streams, f"version {old_version}", version=old_version)
    submit(connect(), own_cgroup(), own_start(), streams, "run version 9", version=old_version)
submit(connect(), own_cgroup(), own_start(), streams + [env], "unsupported flags", version=9, flags=1 << 7)
PYEOF
test ! -e unexpected
echo 'PASS: refused callers that were bounded elsewhere, exited, moved or sent no environment'

# A queued request outlives its caller and the caller's cgroup. If that cgroup,
# or an ancestor that remains after it closes, gains a limit the command would
# escape, refuse before launch.
rm -f cq-ready cq-release cq-starts
"$bin" run --service --need-mib 80 -- sh -c '
  touch cq-ready
  while ! test -f cq-release; do sleep .01; done
' 2>cq-hold.err &
client=$!
wait_for test -e cq-ready
gone_unit="cede-caller-gone-$$.scope"
tight_unit="cede-caller-tight-$$.scope"
orphan_unit="cede-caller-orphan-$$.scope"
gone_base="${CEDE_TEST_SLICE:-app.slice}"
gone_slice="${gone_base%.slice}-cedegone_$$.slice"
caller_scope --unit="$gone_unit" -- "$bin" run --service --need-mib 80 --wait 10s -- sh -c 'echo gone >>cq-starts; exit 9' 2>cq-gone.err &
r1=$!
wait_for grep -q '^cede: queued ' cq-gone.err
caller_scope --unit="$tight_unit" -- "$bin" run --service --need-mib 80 --wait 10s -- touch unexpected 2>cq-tight.err &
r2=$!
wait_for grep -q '^cede: queued ' cq-tight.err
caller_scope --slice="$gone_slice" -- sleep 300 &
bystander=$!
caller_scope --slice="$gone_slice" --unit="$orphan_unit" -- "$bin" run --service --need-mib 80 --wait 10s -- touch unexpected 2>cq-orphan.err &
r3=$!
wait_for grep -q '^cede: queued ' cq-orphan.err
gone_cgs=()
for u in "$gone_unit" "$orphan_unit"; do
  gone_cgs+=("/sys/fs/cgroup$(systemctl --user show "$u" -p ControlGroup --value)")
  test -d "${gone_cgs[-1]}"
  systemctl --user kill --signal=KILL "$u"
done
wait "$r1" 2>/dev/null || true
r1=''
wait "$r3" 2>/dev/null || true
r3=''
cgroups_gone() { test ! -e "${gone_cgs[0]}" && test ! -e "${gone_cgs[1]}"; }
wait_for cgroups_gone
systemctl --user set-property --runtime "$gone_slice" MemoryMax=64M
systemctl --user set-property --runtime "$tight_unit" MemoryMax=64M
touch cq-release
wait "$client"
client=
rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 1
grep -F 'without leaving the bounded cgroup' cq-tight.err >/dev/null
test ! -e unexpected
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' cq-tight.err)" --json |
  jq -e '.outcome == {kind:"launch_failed"} and .wait.resolution == "admitted"' >/dev/null
orphan_done() {
  "$bin" inspect "$(awk '/^cede: receipt / {print $3}' cq-orphan.err)" --json |
    jq -e '.outcome == {kind:"launch_failed"} and .wait.resolution == "admitted"' >/dev/null
}
wait_for orphan_done
test ! -e unexpected
gone_done() {
  "$bin" inspect "$(awk '/^cede: receipt / {print $3}' cq-gone.err)" --json |
    jq -e '.outcome == {kind:"exited", code:9}' >/dev/null
}
wait_for gone_done
kill "$bystander"
wait "$bystander" 2>/dev/null || true
bystander=''
systemctl --user stop "$gone_slice"
systemctl --user revert "$gone_slice"
printf 'gone\n' | cmp - cq-starts
echo 'PASS: a queued request survived its caller and respected a limit added while waiting'

# Closing child stdout must deliver EOF while both client and child are alive.
rm release
mkfifo stream-pipe
cat stream-pipe >stream-out &
reader=$!
"${run[@]}" sh -c '
  echo early
  exec >/dev/null
  touch stream-closed
  while ! test -f release; do sleep .01; done
  exit 7
' >stream-pipe 2>stream-err &
client=$!
wait_for test -e stream-closed
reader_done() { ! kill -0 "$reader" 2>/dev/null; }
wait_for reader_done
wait "$reader"
reader=''
printf 'early\n' | cmp - stream-out
touch release
rc=0
wait "$client" || rc=$?
client=
test "$rc" = 7
stream_id=$(awk '/^cede: receipt / {print $3}' stream-err)
"$bin" inspect "$stream_id" --json | jq -e '.outcome == {kind:"exited", code:7}' >/dev/null
echo 'PASS: client and service dropped child stream descriptors after handoff'

# Reconnect from a sibling scope: inspect, explain, doctor, status, authorise
# and cancel a SIGTERM-trapping workload without touching a bystander process.
rm -f trap-ready trap-caught trap-release trap-ticks trap-pid
cat >trapper.sh <<'SH'
#!/bin/sh
trap 'touch trap-caught' TERM
echo "$$" >trap-pid
touch trap-ready
while test -d "$1" && ! test -f trap-release; do
  echo tick >>trap-ticks
  sleep .01
done
exit 0
SH
"$bin" run --service --need-mib 16 -- sh trapper.sh "$state" 2>trap.err &
client=$!
wait_for test -e trap-ready
wait_for grep -q '^cede: receipt ' trap.err
trap_id=$(awk '/^cede: receipt / {print $3}' trap.err)
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=

sleep 300 &
bystander=$!

systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
  -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$trap_id" "$bystander" <<'RECONNECT'
bin=$1 state=$2 trap_id=$3 bystander=$4
export XDG_STATE_HOME=$state
quiet_host="$state/quiet-host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$quiet_host"
export CEDE_TEST_HOST_READINGS="$quiet_host"

# 1. Doctor, status, inspect and explain from a reconnected sibling scope agree.
"$bin" doctor --json | jq -e '.service_state == "running" and .memory_controller_ok == true and .state_dir_ok == true' >/dev/null
"$bin" status --json >"$state/status.json"
"$bin" status >"$state/status.txt"
"$bin" inspect "$trap_id" --json >"$state/inspect.json"
"$bin" inspect "$trap_id" >"$state/inspect.txt"
"$bin" explain "$trap_id" --json >"$state/explain.json"
"$bin" explain "$trap_id" >"$state/explain.txt"

jq -e --arg id "$trap_id" '
  .stale == false
  and .service_state == "running"
  and .total_reserved_bytes == 16777216
  and (.workloads | length) == 1
  and .workloads[0].id == $id
  and .workloads[0].state == "running"
  and .workloads[0].stale == false
  and (.workloads[0].permissions | index("cancel") != null)
  and (.workloads[0].enforced_limits | length) >= 1
' "$state/status.json" >/dev/null

live_pid=$(jq -r '.workloads[0].pid' "$state/status.json")
live_start=$(jq -r '.workloads[0].start_time_ticks' "$state/status.json")
live_host=$(jq -r '.workloads[0].host' "$state/status.json")
live_actor=$(jq -r '.workloads[0].actor' "$state/status.json")

jq -e --arg id "$trap_id" --arg host "$live_host" --argjson actor "$live_actor" \
  --argjson pid "$live_pid" --argjson start "$live_start" '
  .id == $id and .host == $host and .view.actor == $actor
  and .view.stale == false and .view.state == "running"
  and .view.pid == $pid and .view.start_time_ticks == $start
  and (.view.permissions | index("cancel") != null)
' "$state/inspect.json" >/dev/null

jq -e --arg id "$trap_id" --arg host "$live_host" --argjson actor "$live_actor" '
  .id == $id and .host == $host and .actor == $actor
  and .stale == false and .state == "running"
  and .sampled_at_unix_ms > 0 and .headroom_bytes > 0
  and (.permissions | index("cancel") != null)
  and (.enforced_limits | length) >= 1
' "$state/explain.json" >/dev/null

"$bin" status --recent 5 --json | jq -e --arg id "$trap_id" '
  .service_state == "running"
  and (.workloads | length) == 1
  and .workloads[0].id == $id
  and (.recent | length) >= 1
  and (all(.recent[]; .id != $id))
' >/dev/null

grep -F "$trap_id" "$state/status.txt" >/dev/null
grep -F "The live process ID is $live_pid with start time $live_start ticks." "$state/status.txt" >/dev/null
grep -F "Enforced workload limit on " "$state/status.txt" >/dev/null
grep -F "$trap_id" "$state/inspect.txt" >/dev/null
grep -F "$trap_id" "$state/explain.txt" >/dev/null
grep -F "user ID $live_actor" "$state/explain.txt" >/dev/null
grep -F "Live enforced limit on " "$state/explain.txt" >/dev/null

# 2. Unauthorised cancel (wrong token, knowing only the receipt ID) is rejected.
python3 - "$state/cede/owner.sock" "$trap_id" >"$state/unauth.out" <<'PYEOF'
import json, socket, sys
sock_path, wid = sys.argv[1], sys.argv[2]
req = b"\x06" + json.dumps({
    "Cancel": {
        "token": "0" * 64,
        "id": wid,
        "expected_pid": None,
        "expected_start_ticks": None,
    }
}).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
    s.settimeout(5.0)
    s.connect(sock_path)
    s.send(req)
    reply = json.loads(s.recv(65536).decode())
    assert "Error" in reply and "not authorised" in reply["Error"], reply
    print(reply["Error"])
PYEOF

# 3. Stale target identity (wrong PID or reused-PID start_time_ticks) is rejected.
if "$bin" cancel "$trap_id" --expect-pid "$bystander" 2>"$state/wrong-pid.err"; then exit 1; fi
grep -F 'does not match' "$state/wrong-pid.err" >/dev/null
if "$bin" cancel "$trap_id" --expect-pid "$live_pid" --expect-start-ticks "$((live_start + 1))" 2>"$state/reused-pid.err"; then exit 1; fi
grep -F 'does not match' "$state/reused-pid.err" >/dev/null
# Wait for trapper.sh to complete two loop iterations after the rejected cancels
# so any unintended SIGTERM would have fired trap-caught before we proceed.
ticks_before=$(wc -l <"$state/trap-ticks")
for _ in {1..400}; do
  ticks_now=$(wc -l <"$state/trap-ticks")
  if test "$ticks_now" -ge "$((ticks_before + 2))"; then break; fi
  sleep .01
done
test "$(wc -l <"$state/trap-ticks")" -ge "$((ticks_before + 2))"
kill -0 "$bystander"
test ! -e "$state/trap-caught"

# 4. Authorised cancel reports cancel_pending until the host confirms exit.
"$bin" cancel "$trap_id" --expect-pid "$live_pid" --expect-start-ticks "$live_start" --json >"$state/cancel.json"
jq -e --arg id "$trap_id" --argjson pid "$live_pid" --argjson start "$live_start" '
  .id == $id and .stale == false and .state == "cancel_pending"
  and .pid == $pid and .start_time_ticks == $start
' "$state/cancel.json" >/dev/null
for _ in {1..400}; do test -e "$state/trap-caught" && break; sleep .01; done
test -e "$state/trap-caught"
"$bin" status --json | jq -e --arg id "$trap_id" '.workloads[0].id == $id and .workloads[0].state == "cancel_pending"' >/dev/null
"$bin" inspect "$trap_id" --json | jq -e '.view.state == "cancel_pending" and .view.stale == false' >/dev/null
"$bin" explain "$trap_id" | grep -F 'waiting for the host to confirm exit' >/dev/null
kill -0 "$bystander"
RECONNECT

touch trap-release
trap_done() {
  "$bin" inspect "$trap_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .view.state == "completed" and .termination == {cause:"owner_cancel"}' >/dev/null
}
wait_for trap_done
rm -f trap-pid
"$bin" explain "$trap_id" | grep -F 'Check-time limit on ' >/dev/null
# A stale cancel after completion must fail without touching the bystander.
if "$bin" cancel "$trap_id" 2>stale-cancel.err; then exit 1; fi
grep -F 'already finished' stale-cancel.err >/dev/null
kill -0 "$bystander"
kill "$bystander" 2>/dev/null || true
wait "$bystander" 2>/dev/null || true
bystander=''
# Confirm the disconnected handler finished releasing its reservation and slot
# before testing the running and waiting limits.
service_idle() {
  "$bin" status --json | jq -e '.workloads == [] and .total_reserved_bytes == 0' >/dev/null
}
wait_for service_idle
echo 'PASS: reconnected views matched, unauthorised and stale cancels failed and pending cancel cleared on exit'

# Hold the receipt directory lock across child exit so the handler pauses while
# finalising. Views must stay conservative and cancel must report finished.
rm -f fin-started fin-release fin-lock-held fin-lock-release
"$bin" run --service --need-mib 8 -- sh -c '
  touch fin-started
  while ! test -f fin-release; do sleep .01; done
' 2>fin.err &
client=$!
wait_for test -e fin-started
wait_for grep -q '^cede: receipt ' fin.err
fin_id=$(awk '/^cede: receipt / {print $3}' fin.err)
python3 - "$state/cede" "$state/fin-lock-held" "$state/fin-lock-release" <<'PYEOF' &
import fcntl, os, pathlib, sys, time

fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX)
    pathlib.Path(sys.argv[2]).write_text("locked\n", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
        time.sleep(0.01)
finally:
    os.close(fd)
PYEOF
locker=$!
wait_for test -e fin-lock-held
touch fin-release
fin_finalising() {
  "$bin" status --json | jq -e --arg id "$fin_id" '
    any(.workloads[]; .id == $id and .state == "unknown" and .stale == true and (.permissions | index("cancel") == null))
    and .total_reserved_bytes == 8388608
  ' >/dev/null
}
wait_for fin_finalising
"$bin" inspect "$fin_id" --json | jq -e '
  .outcome.kind == "uncollected" and .view.state == "unknown" and .view.stale == true
  and (.view.permissions | index("cancel") == null)
' >/dev/null
"$bin" explain "$fin_id" --json | jq -e '
  .state == "unknown" and .stale == true and (.permissions | index("cancel") == null)
' >/dev/null
if "$bin" explain "$fin_id" | grep -F 'The command is running'; then exit 1; fi
if "$bin" cancel "$fin_id" 2>fin-cancel.err; then exit 1; fi
grep -F 'already finished' fin-cancel.err >/dev/null
touch fin-lock-release
wait "$locker"
locker=''
wait "$client"
client=
"$bin" inspect "$fin_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .view.state == "completed" and .view.stale == false' >/dev/null
wait_for service_idle
echo 'PASS: finalising workload stays conservative until receipt save completes'

# Teardown helpers for cgroup cancel and leftover-child checks.
start_td() {
  local pidfile=$1 err=$2
  shift 2
  rm -f "$pidfile" "$err"
  "$bin" run --service "$@" 2>"$err" &
  client=$!
  wait_for --client-log "$err" test -s "$pidfile"
  wait_for --client-log "$err" grep -q '^cede: receipt ' "$err"
  td_id=$(awk '/^cede: receipt / {print $3}' "$err")
  td_pid=$(<"$pidfile")
}
wait_proc_gone() {
  local pid=$1
  proc_gone_check() {
    [[ ! -r /proc/$pid/stat || $(sed 's/.*) //' "/proc/$pid/stat" 2>/dev/null) == [ZX]* ]]
  }
  wait_for proc_gone_check
}
assert_dead() {
  # A dead process stays visible until its new parent collects it.
  if [[ -r /proc/$1/stat && $(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null) == [^ZX]* ]]; then
    echo "FAIL: $2 ($1) survived" >&2
    exit 1
  fi
}
assert_held_while_alive() {
  local pid=$1 err=$2 comp_rc=0
  sleep .3
  kill -0 "$pid"
  "$bin" status --json | jq -e '.total_reserved_bytes == 83886080' >/dev/null
  "$bin" run --service --need-mib 80 -- touch unexpected 2>"$err" || comp_rc=$?
  test "$comp_rc" = 75
  test ! -e unexpected
}

# A job's shutdown handler can still run commands after a cancel. Many children
# make the first round of signals slow enough to overlap the handler.
rm -f td-handler.done td-handler.broken
# shellcheck disable=SC2016 # The job shell expands these.
start_td td-handler.pid td-handler.err --need-mib 40 -- bash -c '
  # Run commands for 0.2 s by the clock, however slowly each one starts.
  finish() {
    local end=$((${EPOCHREALTIME/[.,]/} + 200000))
    while ((${EPOCHREALTIME/[.,]/} < end)); do sleep .01 || touch td-handler.broken; done
    touch td-handler.done
    exit 0
  }
  trap finish TERM
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do sleep 300 & done
  echo "$$" >td-handler.pid
  wait'
"$bin" cancel "$td_id" >/dev/null
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 0
test -e td-handler.done
test ! -e td-handler.broken
wait_for service_idle
echo 'PASS: cancel let a shutdown handler finish its own commands'

# Repeated cancel during grace reports cancel_pending, checks filters, and sends no second SIGTERM.
rm -f td-repeat.* td-repeat-*
# shellcheck disable=SC2016 # The job shell expands these.
start_td td-repeat.pid td-repeat.err --need-mib 40 -- sh -c '
  trap '\''echo term >>"$4"; trap - TERM; sh -c "set -e; touch \"\$1\"; while ! test -f \"\$2\"; do sleep .02; done; echo clean >\"\$3\"" _ "$1" "$2" "$3"; exit 0'\'' TERM
  echo "$$" >"$5"
  while :; do sleep 300 & wait "$!" || true; done
' _ "$state/td-repeat.cleaning" "$state/td-repeat-release" "$state/td-repeat.out" "$state/td-repeat.terms" "$state/td-repeat.pid"
td_repeat_pid=$("$bin" status --json | jq -r --arg id "$td_id" '.workloads[] | select(.id == $id) | .pid')
td_repeat_start=$("$bin" status --json | jq -r --arg id "$td_id" '.workloads[] | select(.id == $id) | .start_time_ticks')
assert_cancel_pending() {
  jq -e --arg id "$td_id" --argjson pid "$td_repeat_pid" --argjson start "$td_repeat_start" \
    '.id == $id and .stale == false and .state == "cancel_pending" and .pid == $pid and .start_time_ticks == $start and (.permissions | index("cancel") != null)' "$1" >/dev/null
}
"$bin" cancel "$td_id" --expect-pid "$td_repeat_pid" --expect-start-ticks "$td_repeat_start" --json >td-repeat-1.json
assert_cancel_pending td-repeat-1.json
jq -e '(.already_pending // false) == false' td-repeat-1.json >/dev/null
wait_for test -e td-repeat.cleaning
if "$bin" cancel "$td_id" --expect-pid 1 2>td-repeat-wrong-pid.err; then exit 1; fi
grep -F 'does not match' td-repeat-wrong-pid.err >/dev/null
if "$bin" cancel "$td_id" --expect-pid "$td_repeat_pid" --expect-start-ticks "$((td_repeat_start + 1))" 2>td-repeat-wrong-ticks.err; then exit 1; fi
grep -F 'does not match' td-repeat-wrong-ticks.err >/dev/null
"$bin" cancel "$td_id" --expect-pid "$td_repeat_pid" --expect-start-ticks "$td_repeat_start" --json >td-repeat-2.json
assert_cancel_pending td-repeat-2.json
jq -e '.already_pending == true' td-repeat-2.json >/dev/null
"$bin" cancel "$td_id" >td-repeat-2.txt
grep -F 'Cede was already stopping or cleaning up' td-repeat-2.txt >/dev/null
grep -F 'No signal was sent by this request.' td-repeat-2.txt >/dev/null
if grep -F 'sent SIGTERM' td-repeat-2.txt >/dev/null; then exit 1; fi
"$bin" cancel "$td_id" --json >td-repeat-3.json
assert_cancel_pending td-repeat-3.json
jq -e '.already_pending == true' td-repeat-3.json >/dev/null
touch td-repeat-release
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 0
printf 'clean\n' | cmp - td-repeat.out
printf 'term\n' | cmp - td-repeat.terms
wait_for service_idle
echo 'PASS: repeated cancel reported cancel_pending without interrupting cleanup'

# Cancel stops a job and its background child (with or without --limit-mib).
for mode in plain scoped; do
  extra=()
  if [[ $mode == scoped ]]; then extra=(--limit-mib 60); fi
  # shellcheck disable=SC2016 # The job shells expand these.
  start_td "td-child-$mode.pid" "td-child-$mode.err" --need-mib 40 "${extra[@]}" -- \
    sh -c 'sleep 300 & echo "$!" >"$1"; wait' _ "$state/td-child-$mode.pid"
  "$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
  rc=0; wait "$client" || rc=$?; client=''
  test "$rc" = 143
  assert_dead "$td_pid" "background child ($mode)"
  "$bin" inspect "$td_id" --json | jq -e '.outcome == {kind:"signaled", signal:15} and .termination == {cause:"owner_cancel"} and .view.stopped_by_cede == null and .view.cede_stop_reason == null' >/dev/null
  grep -F 'The owner requested cancellation before this job exited. Files may have changed.' "td-child-$mode.err" >/dev/null
  wait_for service_idle
done
echo 'PASS: cancel stopped the job and its background child'

# A child ignoring SIGTERM holds the reservation during grace until cgroup.kill.
rm -f td-ign-comp.err
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-ign.pid td-ign.err --need-mib 80 -- \
  sh -c 'sh -c '\''trap "" TERM; echo "$$" >"$1"; exec sleep 300'\'' _ "$1" & wait' _ "$state/td-ign.pid"
"$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
assert_held_while_alive "$td_pid" td-ign-comp.err
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 143
assert_dead "$td_pid" "SIGTERM-ignoring child"
"$bin" inspect "$td_id" --json | jq -e '.outcome == {kind:"signaled", signal:15}' >/dev/null
wait_for service_idle
echo 'PASS: SIGTERM-ignoring child held the reservation until cgroup.kill emptied the cgroup'

# A setsid double-forked child stays in the job's cgroup and is stopped by cancel.
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-setsid.pid td-setsid.err --need-mib 40 -- \
  sh -c 'setsid sh -c '\''sleep 300 </dev/null >/dev/null 2>&1 & echo "$!" >"$1"'\'' _ "$1" </dev/null >/dev/null 2>&1; exec sleep 300' _ "$state/td-setsid.pid"
"$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 143
assert_dead "$td_pid" "setsid child"
"$bin" inspect "$td_id" --json | jq -e '.outcome == {kind:"signaled", signal:15}' >/dev/null
wait_for service_idle
echo 'PASS: cancel stopped a setsid double-forked child'

# Natural exit with a leftover child holds the reservation until empty and keeps exit code.
rm -f td-left-comp.err
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-left.pid td-left.err --need-mib 80 -- \
  sh -c 'sh -c '\''trap "" TERM; echo "$$" >"$1"; exec sleep 300'\'' _ "$1" </dev/null >/dev/null 2>&1 & while ! test -s "$1"; do sleep .01; done; exit 7' _ "$state/td-left.pid"
td_left_draining() {
  "$bin" explain "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
}
wait_for td_left_draining
td_left_exp=$("$bin" explain "$td_id")
printf '%s\n' "$td_left_exp" | grep -F 'cleaning up what this job left running' >/dev/null
printf '%s\n' "$td_left_exp" | grep -F 'waiting for the host to confirm exit' >/dev/null
if printf '%s\n' "$td_left_exp" | grep -F 'Cancellation was requested' >/dev/null; then
  echo "unexpected cancellation claim during natural cleanup: $td_left_exp" >&2
  exit 1
fi
assert_held_while_alive "$td_pid" td-left-comp.err
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 7
assert_dead "$td_pid" "leftover child"
"$bin" inspect "$td_id" --json | jq -e '.outcome == {kind:"exited", code:7}' >/dev/null
wait_for service_idle
echo 'PASS: natural exit tore down leftover child, held reservation until empty, and kept exit code'

# Cancelling a job also stops child jobs it submitted in sibling scopes.
rm -f td-sub-child.err
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-sub-child.pid td-sub-parent.err --need-mib 40 -- \
  sh -c '"$1" run --service --need-mib 20 -- sh -c '\''echo "$$" >"$1"; exec sleep 300'\'' _ "$2" 2>"$3" & wait' _ "$bin" "$state/td-sub-child.pid" "$state/td-sub-child.err"
wait_for grep -q '^cede: receipt ' td-sub-child.err
td_sub_id=$(awk '/^cede: receipt / {print $3}' td-sub-child.err)
"$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 143
wait_for service_idle
assert_dead "$td_pid" "submitted sibling-scope child"
"$bin" inspect "$td_sub_id" --json | jq -e '.outcome == {kind:"signaled", signal:15}' >/dev/null
echo 'PASS: cancelling a job also stopped a child job it submitted in a sibling scope'

# A nested submission from a parent that is being cancelled must be refused,
# and cancelling a parent also cancels a queued child it submitted.
rm -f td-nest.pid td-nest.err td-nest-c.rc td-nest-c.err td-nest-escaped
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-nest.pid td-nest.err --need-mib 40 -- \
  sh -c 'trap '\''rc=0; "$1" run --service --need-mib 10 -- touch "$2" 2>"$3" || rc=$?; echo "$rc" >"$4"; exit 0'\'' TERM; echo "$$" >"$5"; while :; do sleep .05; done' \
  _ "$bin" "$state/td-nest-escaped" "$state/td-nest-c.err" "$state/td-nest-c.rc" "$state/td-nest.pid"
"$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
rc=0; wait "$client" || rc=$?; client=''
wait_for service_idle
test "$(<td-nest-c.rc)" = 1
grep -F 'parent workload is stopping' td-nest-c.err >/dev/null
test ! -e td-nest-escaped

rm -f td-qhold.ready td-qhold.rel td-qhold.err td-qp.pid td-qp.err td-qc.err td-qchild-escaped
# shellcheck disable=SC2016 # The job shells expand these.
"$bin" run --service --need-mib 60 -- \
  sh -c 'touch "$1"; while ! test -f "$2"; do sleep .01; done' _ "$state/td-qhold.ready" "$state/td-qhold.rel" 2>td-qhold.err &
r1=$!
wait_for test -e td-qhold.ready
# shellcheck disable=SC2016 # The job shells expand these.
start_td td-qp.pid td-qp.err --need-mib 20 -- \
  sh -c 'echo "$$" >"$1"; "$2" run --service --need-mib 70 --wait 10s -- touch "$3" 2>"$4" & wait' \
  _ "$state/td-qp.pid" "$bin" "$state/td-qchild-escaped" "$state/td-qc.err"
wait_for grep -q '^cede: queued ' td-qc.err
td_qc_id=$(awk '/^cede: receipt / {print $3}' td-qc.err)
"$bin" cancel "$td_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
rc=0; wait "$client" || rc=$?; client=''
test "$rc" = 143
"$bin" inspect "$td_qc_id" --json | jq -e '.outcome.kind == "cancelled"' >/dev/null
touch td-qhold.rel
wait "$r1"; r1=''
wait_for service_idle
test ! -e td-qchild-escaped
echo 'PASS: nested requests from a stopping parent were refused and queued children were cancelled'

# Default running bound (16), fixed waiting bound (64), nested child when full,
# control responsiveness, custom --max-running 2, and full-queue fairness.
# The test ends these waits itself, so their time limit must not come first on a busy PC.
queue_detached() {
  local prefix=$1 start_i=$2 end_i=$3 mib=$4 batch=() i j p
  for i in $(seq "$start_i" "$end_i"); do
    "$bin" run --service --need-mib "$mib" --wait 10m -- touch unexpected 2>"$prefix.$i.err" &
    batch+=("$!")
    if ((${#batch[@]} == 8 || i == end_i)); then
      for j in $(seq $((i - ${#batch[@]} + 1)) "$i"); do
        wait_for grep -q '^cede: queued ' "$prefix.$j.err"
      done
      for p in "${batch[@]}"; do
        kill -KILL "$p" 2>/dev/null || true
      done
      for p in "${batch[@]}"; do
        wait "$p" 2>/dev/null || true
      done
      batch=()
    fi
  done
}
cancel_err_range() {
  local prefix=$1 start_i=$2 end_i=$3 i
  for i in $(seq "$start_i" "$end_i"); do
    "$bin" cancel "$(awk '/^cede: receipt / {print $3}' "$prefix.$i.err")" >/dev/null
  done
}
rm -f four-release cap-nested-go cap-nested-done cap-w1-ran cap-ready.* cap-run.*.err cap-wait.*.err
four_pids=()
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 1 -- sh -c '
  touch "$1"
  while ! test -f "$2" && ! test -f "$3"; do sleep .01; done
  if test -f "$2"; then "$4" run --service --need-mib 1 -- touch "$5" 2>"$6"; fi
  while ! test -f "$3"; do sleep .01; done
' _ "$state/cap-ready.1" "$state/cap-nested-go" "$state/four-release" "$bin" "$state/cap-nested-done" "$state/cap-nested.err" 2>cap-run.1.err &
four_pids+=("$!")
for i in $(seq 2 16); do
  # shellcheck disable=SC2016 # The job shell expands these.
  "$bin" run --service --need-mib 1 -- sh -c 'touch "$1"; while ! test -f "$2"; do sleep .02; done' _ "$state/cap-ready.$i" "$state/four-release" 2>"cap-run.$i.err" &
  four_pids+=("$!")
done
for i in $(seq 1 16); do
  wait_for test -e "cap-ready.$i"
done
rc=0
"$bin" run --service --need-mib 1 -- touch unexpected 2>cap-nowait.err || rc=$?
test "$rc" = 75
test ! -e unexpected
cap_nowait_id=$(awk '/^cede: receipt / {print $3}' cap-nowait.err)
"$bin" inspect "$cap_nowait_id" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .wait == null' >/dev/null
"$bin" inspect "$cap_nowait_id" | grep -F 'Cede had no free place to run it.' >/dev/null
"$bin" run --service --need-mib 1 --wait 10m -- touch cap-w1-ran 2>cap-wait.1.err &
r1=$!
wait_for grep -q '^cede: queued ' cap-wait.1.err
cap_w1_id=$(awk '/^cede: receipt / {print $3}' cap-wait.1.err)
queue_detached cap-wait 2 64 1
"$bin" status --json | jq -e '.service_state == "running" and .running_jobs == 16 and .max_running == 16 and ([.workloads[] | select(.state == "running")] | length) == 16 and ([.workloads[] | select(.state == "queued")] | length) == 64 and all(.workloads[] | select(.state == "queued"); .queue.reason == "busy")' >/dev/null
"$bin" status | grep -F 'Running jobs use 16 of 16 running places.' >/dev/null
"$bin" inspect "$cap_w1_id" --json | jq -e '.outcome == {kind:"queued", reason:"busy"} and .view.queue.reason == "busy"' >/dev/null
"$bin" explain "$cap_w1_id" | grep -F 'waiting for a free place to run' >/dev/null
rc=0
"$bin" run --service --need-mib 1 --wait 10s -- touch unexpected 2>cap-65.err || rc=$?
test "$rc" = 1
grep -F '64 requests waiting' cap-65.err >/dev/null
grep -F 'Nothing started.' cap-65.err >/dev/null
test ! -e unexpected
touch cap-nested-go
wait_for test -e cap-nested-done
"$bin" cancel "$(awk '/^cede: receipt / {print $3}' cap-wait.2.err)" --json | jq -e '.state == "cancelled"' >/dev/null
cancel_err_range cap-wait 3 64
cap_run2_id=$(awk '/^cede: receipt / {print $3}' cap-run.2.err)
"$bin" cancel "$cap_run2_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
wait_for test -e cap-w1-ran
wait "$r1"
r1=''
"$bin" inspect "$cap_w1_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .wait.reason == "busy" and .wait.resolution == "admitted"' >/dev/null
touch four-release
for p in "${four_pids[@]}"; do
  wait "$p" || true
done
four_pids=()
"$bin" inspect "$cap_run2_id" --json | jq -e '.outcome.kind == "signaled"' >/dev/null
wait_for service_idle
echo 'PASS: 16 running and 64 waiting worked separately, nested child ran, and 65th waiter refused'

# Custom --max-running 2 and full-queue fairness with 64 waiting.
kill "$owner"
wait "$owner" 2>/dev/null || true
owner=''
start --max-running 2
rm -f mr-release mr-ready.* mr-w-ran fq-wait.*.err
for i in 1 2; do
  # shellcheck disable=SC2016 # The job shell expands these.
  "$bin" run --service --need-mib 1 -- sh -c 'touch "$1"; while ! test -f "$2"; do sleep .01; done' _ "$state/mr-ready.$i" "$state/mr-release" 2>"mr.$i.err" &
  four_pids+=("$!")
done
wait_for test -e mr-ready.1
wait_for test -e mr-ready.2
rc=0
"$bin" run --service --need-mib 1 -- touch unexpected 2>mr-nowait.err || rc=$?
test "$rc" = 75
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' mr-nowait.err)" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"}' >/dev/null
"$bin" run --service --need-mib 1 --wait 10s -- touch mr-w-ran 2>mr-wait.err &
r1=$!
wait_for grep -q '^cede: queued ' mr-wait.err
touch mr-release
for p in "${four_pids[@]}"; do
  wait "$p"
done
four_pids=()
wait "$r1"
r1=''
test -e mr-w-ran
wait_for service_idle
rm -f mr-release mr-ready.1
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 60 -- sh -c 'touch "$1"; while ! test -f "$2"; do sleep .01; done' _ "$state/mr-ready.1" "$state/mr-release" 2>fq-hold.err &
r1=$!
wait_for test -e mr-ready.1
queue_detached fq-wait 1 64 80
"$bin" run --service --need-mib 1 -- true 2>fq-s1.err
rc=0
"$bin" run --service --need-mib 1 -- touch unexpected 2>fq-s2.err || rc=$?
test "$rc" = 75
test ! -e unexpected
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' fq-s2.err)" --json | jq -e '.outcome == {kind:"deferred", reason:"queue"}' >/dev/null
cancel_err_range fq-wait 1 64
touch mr-release
wait "$r1"
r1=''
wait_for service_idle
kill "$owner"
wait "$owner" 2>/dev/null || true
owner=''
start --max-running 1
rm -f nc-parent-ready nc-step1 nc-step1-done nc-c1-done nc-c2-done nc-step2 nc-step2-b* nc-step2-done nc-step3 nc-step3-done nc-c33.rc nc-c33.err nc-c34.rc nc-c34.err nc-step4 nc-step4-done nc-c35.err nc-c35-done nc-release nc-wait.*.err nc-c.*.err nc-parent.err
cat >nc-parent.sh <<'SH'
#!/bin/sh
set -eu
bin=$1
state=$2
touch "$state/nc-parent-ready"
until test -f "$state/nc-step1" || test -f "$state/nc-release"; do sleep .01; done
if test -f "$state/nc-step1"; then
  "$bin" run --service --need-mib 8 --wait 5s -- touch "$state/nc-c1-done" 2>"$state/nc-c1.err"
  "$bin" run --service --need-mib 8 --wait 5s -- touch "$state/nc-c2-done" 2>"$state/nc-c2.err"
  touch "$state/nc-step1-done"
fi
until test -f "$state/nc-step2" || test -f "$state/nc-release"; do sleep .01; done
if test -f "$state/nc-step2"; then
  i=1
  while test "$i" -le 32; do
    start_i=$i
    pids=""
    j=0
    while test "$j" -lt 8 && test "$i" -le 32; do
      "$bin" run --service --need-mib 1 -- sleep 300 2>"$state/nc-c.$i.err" &
      pids="$pids $!"
      i=$((i + 1))
      j=$((j + 1))
    done
    k=$start_i
    while test "$k" -lt "$i"; do
      for _ in $(seq 1 400); do
        if grep -q '^cede: receipt ' "$state/nc-c.$k.err" 2>/dev/null; then break; fi
        sleep .01
      done
      k=$((k + 1))
    done
    for _ in $(seq 1 400); do
      cur=$("$bin" status --json | jq '[.workloads[] | select(.state == "running")] | length')
      if test "$cur" -ge "$i"; then break; fi
      sleep .01
    done
    for p in $pids; do
      kill -KILL "$p" 2>/dev/null || true
    done
    for p in $pids; do
      wait "$p" 2>/dev/null || true
    done
    touch "$state/nc-step2-b$((i - 1))"
  done
  touch "$state/nc-step2-done"
fi
until test -f "$state/nc-step3" || test -f "$state/nc-release"; do sleep .01; done
if test -f "$state/nc-step3"; then
  rc=0
  "$bin" run --service --need-mib 1 -- touch "$state/unexpected" 2>"$state/nc-c33.err" || rc=$?
  printf '%s\n' "$rc" >"$state/nc-c33.rc"
  rc=0
  "$bin" run --service --need-mib 1 --wait 5s -- touch "$state/unexpected" 2>"$state/nc-c34.err" || rc=$?
  printf '%s\n' "$rc" >"$state/nc-c34.rc"
  touch "$state/nc-step3-done"
fi
until test -f "$state/nc-step4" || test -f "$state/nc-release"; do sleep .01; done
if test -f "$state/nc-step4"; then
  "$bin" run --service --need-mib 1 --wait 10s -- touch "$state/nc-c35-done" 2>"$state/nc-c35.err"
  touch "$state/nc-step4-done"
fi
until test -f "$state/nc-release"; do sleep .01; done
SH
"$bin" run --service --need-mib 4 -- sh nc-parent.sh "$bin" "$state" 2>nc-parent.err &
r1=$!
wait_for test -e nc-parent-ready
wait_for grep -q '^cede: receipt ' nc-parent.err
nc_parent_id=$(awk '/^cede: receipt / {print $3}' nc-parent.err)
queue_detached nc-wait 1 1 1
touch nc-step1
wait_for test -e nc-step1-done
test -e nc-c1-done
test -e nc-c2-done
queue_detached nc-wait 2 64 1
touch nc-step2
for b in 8 16 24 32; do wait_for test -e "nc-step2-b$b"; done
wait_for test -e nc-step2-done
"$bin" status --json | jq -e '.service_state == "running" and ([.workloads[] | select(.state == "running")] | length) == 33 and ([.workloads[] | select(.state == "queued")] | length) == 64 and all(.workloads[] | select(.state == "queued"); .queue.reason == "busy")' >/dev/null
touch nc-step3
wait_for test -e nc-step3-done
test "$(<nc-c33.rc)" = 75
test ! -e unexpected
nc_c33_id=$(awk '/^cede: receipt / {print $3}' nc-c33.err)
"$bin" inspect "$nc_c33_id" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .wait == null' >/dev/null
"$bin" inspect "$nc_c33_id" | grep -F 'Cede had no free place to run it.' >/dev/null
test "$(<nc-c34.rc)" = 1
grep -F '64 requests waiting' nc-c34.err >/dev/null
grep -F 'Nothing started.' nc-c34.err >/dev/null
test ! -e unexpected
"$bin" cancel "$(awk '/^cede: receipt / {print $3}' nc-wait.64.err)" >/dev/null
: >nc-c35.err
touch nc-step4
wait_for grep -q '^cede: queued ' nc-c35.err
nc_c35_id=$(awk '/^cede: receipt / {print $3}' nc-c35.err)
"$bin" inspect "$nc_c35_id" --json | jq -e '.outcome == {kind:"queued", reason:"busy"} and .view.queue.reason == "busy"' >/dev/null
"$bin" cancel "$(awk '/^cede: receipt / {print $3}' nc-c.1.err)" >/dev/null
wait_for test -e nc-step4-done
test -e nc-c35-done
"$bin" inspect "$nc_c35_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .wait.reason == "busy" and .wait.resolution == "admitted"' >/dev/null
"$bin" status --json | jq -e --arg id "$(awk '/^cede: receipt / {print $3}' nc-wait.1.err)" 'any(.workloads[]; .id == $id and .state == "queued" and .queue.reason == "busy")' >/dev/null
cancel_err_range nc-wait 1 63
"$bin" cancel "$nc_parent_id" >/dev/null
rc=0
wait "$r1" || rc=$?
r1=''
wait_for service_idle
kill "$owner"
wait "$owner" 2>/dev/null || true
owner=''
start
echo 'PASS: serve --max-running 2, nested +32 cap with 64 waiting, and running-place non-deadlock passed'

# M2: Upfront refusal of requests that can never fit the cgroup limit even when
# idle must exit immediately without waiting for --wait, and must keep the
# memory refusal reason even while a direct launch holds foreground.lock.
rc=0
"$bin" run --service --need-mib 129 --wait 10s -- touch unexpected 2>impossible.err || rc=$?
test "$rc" = 75
test ! -e unexpected
if grep -Fq 'cede: queued ' impossible.err; then exit 1; fi
grep -F 'Cede did not queue' impossible.err >/dev/null
impossible_id=$(awk '/^cede: receipt / {print $3}' impossible.err)
"$bin" inspect "$impossible_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .wait == null and .view.state == "deferred"
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
wait_for service_idle

rm -f direct-busy-ready direct-busy-release
"$bin" run --need-mib 1 -- sh -c '
  touch direct-busy-ready
  while ! test -f direct-busy-release; do sleep .01; done
' 2>direct-busy.err &
r1=$!
wait_for test -e direct-busy-ready
rc=0
"$bin" run --service --need-mib 129 --wait 10s -- touch unexpected 2>impossible-busy.err || rc=$?
test "$rc" = 75
test ! -e unexpected
if grep -Fq 'cede: queued ' impossible-busy.err; then exit 1; fi
grep -F 'Cede did not queue' impossible-busy.err >/dev/null
impossible_busy_id=$(awk '/^cede: receipt / {print $3}' impossible-busy.err)
"$bin" inspect "$impossible_busy_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .wait == null and .view.state == "deferred"
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
if "$bin" explain "$impossible_busy_id" --json | jq -e 'any(.enforced_limits[]; .high_bytes != null and .high_bytes < 135266304)' >/dev/null; then
  "$bin" explain "$impossible_busy_id" | grep -F 'Lower --need-mib or raise memory.high' >/dev/null
else
  "$bin" explain "$impossible_busy_id" | grep -F 'Lower --need-mib or raise the memory limit' >/dev/null
fi
touch direct-busy-release
wait "$r1"
r1=''
echo 'PASS: impossible --wait request refused upfront with memory reason even when slot was busy'

# M2: Two >50% workloads with --wait: second queues, is inspectable and
# explainable from a reconnected sibling scope without double-counting, rejects
# unauthorised or PID-targeted cancels, and starts once as soon as capacity returns.
rm -f q-a-ready q-release-a q-starts qb.out
"$bin" run --service --need-mib 80 -- sh -c '
  touch q-a-ready
  while ! test -f q-release-a; do sleep .01; done
' 2>qa.err &
r1=$!
wait_for test -e q-a-ready
wait_for grep -q '^cede: receipt ' qa.err

# --wait 0 preserves immediate refusal while busy.
rc=0
"$bin" run --service --need-mib 80 --wait 0 -- touch unexpected 2>q-imm.err || rc=$?
test "$rc" = 75
test ! -e unexpected
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' q-imm.err)" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .wait == null' >/dev/null

"$bin" run --service --need-mib 80 --wait 10s -- sh -c '
  echo B-ran >>q-starts
  echo B-out
  exit 17
' >qb.out 2>qb.err &
r2=$!
wait_for grep -q '^cede: queued ' qb.err
qb_id=$(awk '/^cede: receipt / {print $3}' qb.err)
test -n "$qb_id"
test ! -e q-starts

systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
  -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$qb_id" <<'RECONNECT_QUEUE'
bin=$1 state=$2 qb_id=$3
export XDG_STATE_HOME=$state
quiet_host="$state/quiet-host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$quiet_host"
export CEDE_TEST_HOST_READINGS="$quiet_host"

# Status shows running + queued with only the running workload reserved (no double count).
"$bin" status --json >"$state/q-status.json"
jq -e --arg id "$qb_id" '
  .service_state == "running"
  and .stale == false
  and .total_reserved_bytes == 83886080
  and (.workloads | length) == 2
  and any(.workloads[];
    .id == $id
    and .state == "queued"
    and .stale == false
    and .queue.reason == "memory"
    and .queue.queue_position == 1
    and .queue.wait_ms == 10000
    and .queue.deadline_unix_ms == (.queue.queued_at_unix_ms + 10000)
    and (.permissions | index("cancel") != null)
    and (.enforced_limits | length) >= 1
  )
' "$state/q-status.json" >/dev/null

"$bin" inspect "$qb_id" --json | jq -e --arg id "$qb_id" '
  .id == $id
  and .outcome == {kind:"queued", reason:"memory"}
  and .view.state == "queued"
  and .view.stale == false
  and .view.queue.deadline_unix_ms > .view.queue.queued_at_unix_ms
  and (.view.permissions | index("cancel") != null)
' >/dev/null

"$bin" inspect "$qb_id" >"$state/q-inspect.txt"
grep -F 'This queued state is live in the service and not saved to disk yet.' "$state/q-inspect.txt" >/dev/null
if grep -F 'Cede saved this result at' "$state/q-inspect.txt"; then exit 1; fi

# Control version 6 inspect without a token omits cancel from permissions.
# Older control protocol versions 3 and 5 are rejected with a clear version
# mismatch error without cancelling queued work.
qa_id=$(awk '/^cede: receipt / {print $3}' "$state/qa.err")
python3 - "$state/cede/owner.sock" "$state/cede/owner.token" "$qa_id" "$qb_id" <<'PYEOF'
import json, pathlib, socket, sys

sock_path, token_path, run_id, queue_id = sys.argv[1:5]
token = pathlib.Path(token_path).read_text(encoding="utf-8").strip()

def send_control(version, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(5.0)
        s.connect(sock_path)
        s.send(bytes([version]) + json.dumps(payload).encode())
        return json.loads(s.recv(65536).decode())

insp_run = send_control(6, {"Inspect": {"id": run_id, "token": None}})
assert (
    "Inspect" in insp_run
    and insp_run["Inspect"]["id"] == run_id
    and insp_run["Inspect"]["state"] == "running"
), insp_run
assert "cancel" not in insp_run["Inspect"]["permissions"], insp_run

for old_version in (3, 5):
    for req in (
        {"Status": {"token": token}},
        {"Inspect": {"id": run_id, "token": None}},
        {"Cancel": {"token": token, "id": queue_id, "expected_pid": None, "expected_start_ticks": None}},
    ):
        reply = send_control(old_version, req)
        err = reply.get("Error", "")
        assert "version is unsupported" in err and f"version {old_version}" in err and "control version 6" in err, reply
PYEOF
# Confirm the rejected old-version cancel left qb_id untouched in the queue.
"$bin" status --json | jq -e --arg id "$qb_id" 'any(.workloads[]; .id == $id and .state == "queued")' >/dev/null

"$bin" explain "$qb_id" --json | jq -e --arg id "$qb_id" '
  .id == $id
  and .state == "queued"
  and .stale == false
  and .queue.reason == "memory"
  and .queue.queue_position == 1
  and .queue.deadline_unix_ms > .queue.queued_at_unix_ms
  and (.permissions | index("cancel") != null)
' >/dev/null
"$bin" explain "$qb_id" >"$state/q-explain.txt"
grep -F 'waiting for memory' "$state/q-explain.txt" >/dev/null
grep -F 'The wait deadline expires at ' "$state/q-explain.txt" >/dev/null
grep -F "cede cancel $qb_id" "$state/q-explain.txt" >/dev/null

# Unauthorised cancel of queued workload is rejected.
python3 - "$state/cede/owner.sock" "$qb_id" <<'PYEOF'
import json, socket, sys
sock_path, wid = sys.argv[1], sys.argv[2]
req = b"\x06" + json.dumps({
    "Cancel": {
        "token": "0" * 64,
        "id": wid,
        "expected_pid": None,
        "expected_start_ticks": None,
    }
}).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
    s.settimeout(5.0)
    s.connect(sock_path)
    s.send(req)
    reply = json.loads(s.recv(65536).decode())
    assert "Error" in reply and "not authorised" in reply["Error"], reply
PYEOF

# PID-targeted cancel on a queued workload with no PID is rejected.
if "$bin" cancel "$qb_id" --expect-pid 12345 2>"$state/q-pid-cancel.err"; then exit 1; fi
grep -F 'waiting in the queue and has no process ID yet' "$state/q-pid-cancel.err" >/dev/null
RECONNECT_QUEUE

touch q-release-a
wait "$r1"
r1=''
rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 17
printf 'B-ran\n' | cmp - q-starts
printf 'B-out\n' | cmp - qb.out
test "$(grep -c '^cede: receipt ' qb.err)" = 1
"$bin" inspect "$qb_id" --json | jq -e '
  .outcome == {kind:"exited", code:17}
  and .view.state == "completed"
  and .wait.resolution == "admitted"
  and .wait.reason == "memory"
' >/dev/null
wait_for service_idle
echo 'PASS: queued workload showed live wait details across terminals and started once when capacity returned'

# M2: Cancel while waiting removes the workload cleanly so freeing capacity
# afterward never starts it.
rm -f qc-ready qc-release qc-started
"$bin" run --service --need-mib 80 -- sh -c '
  touch qc-ready
  while ! test -f qc-release; do sleep .01; done
' 2>qca.err &
r1=$!
wait_for test -e qc-ready
"$bin" run --service --need-mib 80 --wait 10s -- sh -c 'touch qc-started' 2>qcb.err &
r2=$!
wait_for grep -q '^cede: queued ' qcb.err
qcb_id=$(awk '/^cede: receipt / {print $3}' qcb.err)

systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
  -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$qcb_id" <<'CANCEL_QUEUE'
bin=$1 state=$2 qcb_id=$3
export XDG_STATE_HOME=$state
quiet_host="$state/quiet-host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$quiet_host"
export CEDE_TEST_HOST_READINGS="$quiet_host"
"$bin" cancel "$qcb_id" --json | jq -e --arg id "$qcb_id" '
  .id == $id and .state == "cancelled" and .stale == false and .pid == null and .start_time_ticks == null
' >/dev/null
"$bin" inspect "$qcb_id" --json | jq -e '
  .outcome == {kind:"cancelled"} and .view.state == "cancelled" and .wait.resolution == "cancelled"
' >/dev/null
CANCEL_QUEUE

rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 1
touch qc-release
wait "$r1"
r1=''
wait_for service_idle
"$bin" run --service --need-mib 80 -- true 2>after-qcancel.err
test ! -e qc-started
"$bin" explain "$qcb_id" --json | jq -e '.state == "cancelled" and .stale == false and .wait.resolution == "cancelled"' >/dev/null
echo 'PASS: cancelling a queued workload prevented launch after capacity returned'

# M2: Expired wait deadline removes the workload cleanly so freeing capacity
# afterward never starts it.
rm -f qe-ready qe-release qe-started
"$bin" run --service --need-mib 80 -- sh -c '
  touch qe-ready
  while ! test -f qe-release; do sleep .01; done
' 2>qea.err &
r1=$!
wait_for test -e qe-ready
rc=0
"$bin" run --service --need-mib 80 --wait 300ms -- sh -c 'touch qe-started' 2>qeb.err || rc=$?
test "$rc" = 75
qeb_id=$(awk '/^cede: receipt / {print $3}' qeb.err)
"$bin" inspect "$qeb_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .view.state == "deferred"
  and .wait.resolution == "expired"
  and .wait.wait_ms == 300
' >/dev/null
"$bin" explain "$qeb_id" | grep -F 'wait deadline expired' >/dev/null
touch qe-release
wait "$r1"
r1=''
wait_for service_idle
"$bin" run --service --need-mib 80 -- true 2>after-qexpire.err
test ! -e qe-started
echo 'PASS: expired wait deadline prevented launch after capacity returned'

# M2: External non-Cede memory usage blocks a queued workload until external
# memory drops, then starts it once without asking the caller to resubmit.
rm -f ext-ready ext-release ext-starts
python3 - "$state/ext-ready" "$state/ext-release" <<'PYEOF' &
import os, pathlib, sys, time

ready_path, release_path = sys.argv[1], sys.argv[2]
buf = bytearray(72 * 1024 * 1024)
for off in range(0, len(buf), 4096):
    buf[off] = 1
pathlib.Path(ready_path).write_text("ready\n", encoding="utf-8")
deadline = time.monotonic() + 15.0
while not os.path.exists(release_path) and time.monotonic() < deadline:
    time.sleep(0.01)
PYEOF
ext_pid=$!
wait_for test -e ext-ready
"$bin" run --service --need-mib 80 --wait 10s -- sh -c 'echo ext-ran >>ext-starts' 2>extc.err &
r1=$!
wait_for grep -q '^cede: queued ' extc.err
extc_id=$(awk '/^cede: receipt / {print $3}' extc.err)
test ! -e ext-starts
"$bin" status --json | jq -e --arg id "$extc_id" '
  .total_reserved_bytes == 0
  and any(.workloads[];
    .id == $id and .state == "queued" and .queue.reason == "memory" and .queue.reserved_bytes == 0
  )
' >/dev/null
touch ext-release
wait "$ext_pid"
ext_pid=''
wait "$r1"
r1=''
printf 'ext-ran\n' | cmp - ext-starts
"$bin" inspect "$extc_id" --json | jq -e '
  .outcome == {kind:"exited", code:0} and .wait.resolution == "admitted" and .wait.reason == "memory"
' >/dev/null
wait_for service_idle
echo 'PASS: external memory drop woke and admitted the queued workload once'

# M2: Bounded-bypass fairness lets one smaller job progress while a large job
# waits, then prevents further smaller jobs from starving the large job.
# Derive request sizes from the live effective ceiling so custom CEDE_TEST_SLICE
# throttles (for example MemoryHigh=96M) preserve all overlap and exclusion rules.
fair_cap_mib=$("$bin" status --json | jq '
  ([.enforced_limits[] | (.max_bytes // empty), (.high_bytes // empty)] | min / 1048576) | floor
')
fair_l1=$((fair_cap_mib * 11 / 16))
fair_r1=$((fair_cap_mib * 3 / 8))
fair_s1=$((fair_cap_mib / 8))
fair_s3=$fair_r1
test "$fair_s1" -ge 4
test $((fair_r1 + fair_l1)) -gt "$fair_cap_mib"
test $((fair_l1 + fair_s3)) -gt "$fair_cap_mib"
rm -f fair-r1-ready fair-r1-release fair-order
"$bin" run --service --need-mib "$fair_r1" -- sh -c '
  touch fair-r1-ready
  while ! test -f fair-r1-release; do sleep .01; done
' 2>fair-r1.err &
r1=$!
wait_for test -e fair-r1-ready
"$bin" run --service --need-mib "$fair_l1" --wait 10s -- sh -c 'echo L1 >>fair-order' 2>fair-l1.err &
r2=$!
wait_for grep -q '^cede: queued ' fair-l1.err
fair_l1_id=$(awk '/^cede: receipt / {print $3}' fair-l1.err)

# First small job bypasses L1 and completes while R1 still runs.
"$bin" run --service --need-mib "$fair_s1" --wait 10s -- sh -c 'echo S1 >>fair-order' 2>fair-s1.err
printf 'S1\n' | cmp - fair-order

# After one bypass, an immediate small job is refused with reason "queue"
# (not "busy") so it cannot starve L1 and explains the observed cause accurately.
rc=0
"$bin" run --service --need-mib "$fair_s1" --wait 0 -- touch unexpected 2>fair-s2.err || rc=$?
test "$rc" = 75
test ! -e unexpected
fair_s2_id=$(awk '/^cede: receipt / {print $3}' fair-s2.err)
"$bin" inspect "$fair_s2_id" --json |
  jq -e '.outcome == {kind:"deferred", reason:"queue"}' >/dev/null
"$bin" explain "$fair_s2_id" | grep -F 'An earlier queued request has priority in the queue.' >/dev/null
if "$bin" explain "$fair_s2_id" | grep -F 'Cede had no free place to run it.'; then exit 1; fi

# S3 fits alongside R1 (fair_r1 + fair_s3 <= 3/4 of effective capacity) but
# waits behind L1 due to the bypass barrier, and cannot overlap with L1.
"$bin" run --service --need-mib "$fair_s3" --wait 10s -- sh -c 'echo S3 >>fair-order' 2>fair-s3.err &
r3=$!
wait_for grep -q '^cede: queued ' fair-s3.err
fair_s3_id=$(awk '/^cede: receipt / {print $3}' fair-s3.err)
"$bin" status --json | jq -e --arg l1 "$fair_l1_id" --arg s3 "$fair_s3_id" '
  any(.workloads[]; .id == $l1 and .state == "queued" and .queue.queue_position == 1 and .queue.reason == "memory")
  and any(.workloads[]; .id == $s3 and .state == "queued" and .queue.queue_position == 2 and .queue.reason == "queue")
' >/dev/null
"$bin" explain "$fair_s3_id" >"$state/fair-s3-explain.txt"
grep -F 'waiting for an earlier queued request. You requested ' "$state/fair-s3-explain.txt" >/dev/null
if grep -F 'because you requested' "$state/fair-s3-explain.txt"; then exit 1; fi
printf 'S1\n' | cmp - fair-order

touch fair-r1-release
wait "$r1"; r1=''
wait "$r2"; r2=''
wait "$r3"; r3=''
printf 'S1\nL1\nS3\n' | cmp - fair-order
wait_for service_idle
echo 'PASS: bounded-bypass fairness prevented head-of-line blocking and starvation'

# M2: Disconnecting the client while queued still runs and collects the exit.
rm -f qd-ready qd-release qd-starts
"$bin" run --service --need-mib 80 -- sh -c '
  touch qd-ready
  while ! test -f qd-release; do sleep .01; done
' 2>qda.err &
r1=$!
wait_for test -e qd-ready
"$bin" run --service --need-mib 80 --wait 10s -- sh -c 'echo D-ran >>qd-starts; exit 23' 2>qdb.err &
r2=$!
wait_for grep -q '^cede: queued ' qdb.err
qdb_id=$(awk '/^cede: receipt / {print $3}' qdb.err)
kill -KILL "$r2"
wait "$r2" 2>/dev/null || true
r2=''
touch qd-release
wait "$r1"
r1=''
qd_collected() {
  "$bin" inspect "$qdb_id" --json |
    jq -e '.outcome == {kind:"exited", code:23} and .wait.resolution == "admitted"' >/dev/null
}
wait_for qd_collected
printf 'D-ran\n' | cmp - qd-starts
wait_for service_idle
echo 'PASS: queued workload ran and collected exit after client disconnect'

# M2: Replacing a queued workload's working directory with a new directory at
# the same path before promotion must refuse launch rather than running inside
# the replacement directory, and must release the memory reservation.
rm -rf wt-dir wt-ready wt-release
mkdir wt-dir
"$bin" run --service --need-mib 80 -- sh -c '
  touch wt-ready
  while ! test -f wt-release; do sleep .01; done
' 2>wta.err &
r1=$!
wait_for test -e wt-ready
(cd wt-dir && "$bin" run --service --need-mib 80 --wait 10s -- sh -c 'touch ran-in-replacement') 2>wtb.err &
r2=$!
wait_for grep -q '^cede: queued ' wtb.err
wtb_id=$(awk '/^cede: receipt / {print $3}' wtb.err)
rm -rf wt-dir
mkdir wt-dir
touch wt-release
wait "$r1"
r1=''
rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 1
test ! -e wt-dir/ran-in-replacement
grep -F 'working directory changed while waiting to start' wtb.err >/dev/null
"$bin" inspect "$wtb_id" --json | jq -e '
  .outcome == {kind:"launch_failed"} and .wait.resolution == "admitted"
' >/dev/null
wait_for service_idle
"$bin" run --service --need-mib 80 -- true 2>after-wt.err
# A search-only (0111) working directory has no read permission, yet chdir
# succeeds; service launches must still work from it.
rm -rf exec-only-dir
mkdir -m 0700 exec-only-dir
chmod 0111 exec-only-dir
exec_only_pwd=$(cd exec-only-dir && "$bin" run --service --need-mib 4 -- pwd 2>"$state/exec-only.err")
chmod 0700 exec-only-dir
test "$exec_only_pwd" = "$state/exec-only-dir"
echo 'PASS: replaced working directory refused launch after queue promotion'

# M2: While cancellation or expiry of a queued workload is blocked on the
# receipt directory lock, status, inspect and explain must keep reporting a
# non-cancellable finalising snapshot instead of dropping the announced ID.
rm -f qfin-ready qfin-release qfin-lock-held qfin-lock-release
"$bin" run --service --need-mib 80 -- sh -c '
  touch qfin-ready
  while ! test -f qfin-release; do sleep .01; done
' 2>qfin-hold.err &
r1=$!
wait_for test -e qfin-ready

# Case 1: queued cancel blocked while saving receipt.
"$bin" run --service --need-mib 80 --wait 10s -- touch unexpected 2>qfin-can.err &
r2=$!
wait_for grep -q '^cede: queued ' qfin-can.err
qfin_can_id=$(awk '/^cede: receipt / {print $3}' qfin-can.err)
python3 - "$state/cede" "$state/qfin-lock-held" "$state/qfin-lock-release" <<'PYEOF' &
import fcntl, os, pathlib, sys, time

fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX)
    pathlib.Path(sys.argv[2]).write_text("locked\n", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
        time.sleep(0.01)
finally:
    os.close(fd)
PYEOF
locker=$!
wait_for test -e qfin-lock-held
"$bin" cancel "$qfin_can_id" --json >qfin-can-reply.json 2>qfin-can-cmd.err &
can_pid=$!
qfin_can_visible() {
  "$bin" status --json | jq -e --arg id "$qfin_can_id" '
    any(.workloads[]; .id == $id and .state == "cancelled" and .stale == true
      and (.permissions | index("cancel") == null))
  ' >/dev/null
}
wait_for qfin_can_visible
can_start=$EPOCHREALTIME
"$bin" inspect "$qfin_can_id" --json | jq -e '
  .outcome == {kind:"cancelled"} and .view.state == "cancelled" and .view.stale == true
  and (.view.permissions | index("cancel") == null)
' >/dev/null
"$bin" inspect "$qfin_can_id" | grep -F 'This finalising state is live in the service' >/dev/null
"$bin" inspect "$qfin_can_id" | grep -F 'Cede is still saving the final receipt to disk.' >/dev/null
if "$bin" inspect "$qfin_can_id" | grep -F 'could not refresh live cgroup limits'; then exit 1; fi
"$bin" explain "$qfin_can_id" --json | jq -e '
  .state == "cancelled" and .stale == true and (.permissions | index("cancel") == null)
' >/dev/null
if "$bin" cancel "$qfin_can_id" 2>qfin-can2.err; then exit 1; fi
grep -F 'already cancelled' qfin-can2.err >/dev/null
# A slow disk can hold up the save for longer than other requests may take.
while (((${EPOCHREALTIME/./} - ${can_start/./}) < 5500000)); do sleep .05; done
touch qfin-lock-release
wait "$locker"; locker=''
wait "$can_pid"
jq -e '.state == "cancelled"' qfin-can-reply.json >/dev/null
rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 1
"$bin" inspect "$qfin_can_id" --json | jq -e '.outcome == {kind:"cancelled"} and .view.stale == false' >/dev/null

# Case 2: queued expiry blocked while saving receipt. Acquire the directory
# lock before submitting so a slow runner cannot finish expiry before locking.
rm -f qfin-lock-held qfin-lock-release
python3 - "$state/cede" "$state/qfin-lock-held" "$state/qfin-lock-release" <<'PYEOF' &
import fcntl, os, pathlib, sys, time

fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX)
    pathlib.Path(sys.argv[2]).write_text("locked\n", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
        time.sleep(0.01)
finally:
    os.close(fd)
PYEOF
locker=$!
wait_for test -e qfin-lock-held
"$bin" run --service --need-mib 80 --wait 250ms -- touch unexpected 2>qfin-exp.err &
r2=$!
wait_for grep -q '^cede: queued ' qfin-exp.err
qfin_exp_id=$(awk '/^cede: receipt / {print $3}' qfin-exp.err)
qfin_exp_visible() {
  "$bin" status --json | jq -e --arg id "$qfin_exp_id" '
    any(.workloads[]; .id == $id and .state == "deferred" and .stale == true
      and (.permissions | index("cancel") == null))
  ' >/dev/null
}
wait_for qfin_exp_visible
"$bin" inspect "$qfin_exp_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .wait.resolution == "expired"
  and .view.state == "deferred"
  and .view.stale == true
  and (.view.permissions | index("cancel") == null)
' >/dev/null
"$bin" explain "$qfin_exp_id" --json | jq -e '
  .state == "deferred" and .stale == true and .wait.resolution == "expired"
  and (.permissions | index("cancel") == null)
' >/dev/null
if "$bin" cancel "$qfin_exp_id" 2>qfin-exp-can.err; then exit 1; fi
grep -F 'already expired' qfin-exp-can.err >/dev/null
touch qfin-lock-release
wait "$locker"; locker=''
rc=0; wait "$r2" || rc=$?
r2=''
test "$rc" = 75
"$bin" inspect "$qfin_exp_id" --json | jq -e '.outcome == {kind:"deferred", reason:"memory"} and .view.stale == false' >/dev/null

touch qfin-release
wait "$r1"; r1=''
wait_for service_idle
test ! -e unexpected
echo 'PASS: queued cancellation and expiry stay visible while saving their receipts'

# A corrupt receipt file must be reported by status and doctor rather than
# silently ignored.
corrupt_id='11111111-1111-4111-8111-111111111111'
printf '{not-json\n' >"cede/$corrupt_id.json"
"$bin" status --json | jq -e '.receipt_scan_ok == false and (.receipt_scan_error | length) > 0' >/dev/null
"$bin" status | grep -F 'Cede could not scan all saved receipts.' >/dev/null
"$bin" doctor --json | jq -e '.receipt_scan_ok == false and (.receipt_scan_error | length) > 0' >/dev/null
rm "cede/$corrupt_id.json"
echo 'PASS: corrupt receipt reported in status and doctor'

# Overload rejection must deliver the service refusal instead of Broken pipe.
python3 - "$state/cede/owner.sock" "$bin" "$owner" >overload-out <<'PYEOF'
import os, select, socket, subprocess, sys, time

sock_path, bin_path, owner_pid = sys.argv[1], sys.argv[2], sys.argv[3]
task_dir = f"/proc/{owner_pid}/task"
socks = []
try:
    deadline = time.monotonic() + 5.0
    # Wait for prior control handlers to exit so thread count reflects only the
    # accept thread, cede-owner, cede-sampler, cede-guard, and our sockets.
    while len(os.listdir(task_dir)) != 4:
        assert time.monotonic() < deadline, "timed out waiting for idle service threads"
        time.sleep(0.005)
    while True:
        while len(socks) < 128:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            s.connect(sock_path)
            socks.append(s)
        ready, _, _ = select.select(socks, [], [], 0.005)
        if ready:
            for s in ready:
                socks.remove(s)
                s.close()
        elif len(os.listdir(task_dir)) >= 132:
            break
        assert time.monotonic() < deadline, "timed out holding 128 handler slots"
    proc = subprocess.run(
        [bin_path, "run", "--service", "--need-mib", "1", "--", "touch", "unexpected"],
        capture_output=True,
        text=True,
    )
    print(proc.stderr, end="")
    assert proc.returncode == 1, f"expected exit 1, got {proc.returncode}"
finally:
    for s in socks:
        try:
            s.shutdown(socket.SHUT_WR)
            s.settimeout(5.0)
            while s.recv(65536):
                pass
        except OSError:
            pass
        s.close()
PYEOF
grep -F 'The service cannot accept another request. Nothing started.' overload-out
test ! -e unexpected
echo 'PASS: overload rejection preserved the service refusal message'

# Crash recovery: SIGKILL during an 80 MiB job, restart, adopt and count it,
# defer competing work, survive a second crash, cancel, release memory, and
# confirm the command ran once.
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
rm -f release crash-starts crash-caught td-crash.pid alone-starts alone-release alone-done
cat >crash-job.sh <<'SH'
#!/bin/sh
state_dir="$1"
trap 'touch "$state_dir/crash-caught"; wait' TERM
sh -c '
  trap "" TERM
  echo "$$" >"$1/td-crash.pid"
  exec sleep 300
' _ "$state_dir" &
echo once >>"$state_dir/crash-starts"
while ! test -f "$state_dir/release"; do
  sleep .01
done
SH
"$bin" run --service --need-mib 80 -- sh crash-job.sh "$state" 2>pending &
client=$!
wait_for test -s td-crash.pid
wait_for test -s crash-starts
wait_for grep -q '^cede: receipt ' pending
id=$(awk '/^cede: receipt / {print $3}' pending)
kill_owner
rc=0
wait "$client" || rc=$?
client=
test "$rc" = 1
grep -F 'unknown' pending >/dev/null
grep -F "cede inspect $id" pending >/dev/null
grep -F 'Do not retry automatically.' pending >/dev/null
if grep -Fi 'Nothing started' pending; then exit 1; fi
"$bin" inspect "$id" --json | jq -e '
  .outcome.kind == "uncollected"
  and .view.stale == true
  and .view.state == "unknown"
  and (.view.permissions | index("cancel") == null)
' >/dev/null
"$bin" status --json | jq -e --arg id "$id" '
  .stale == true
  and .service_state == "unreachable"
  and has("total_reserved_bytes")
  and .total_reserved_bytes == null
  and any(.workloads[]; .id == $id and .stale == true and .state == "unknown")
' >/dev/null
"$bin" explain "$id" --json | jq -e '
  .stale == true
  and .state == "unknown"
  and (.permissions | index("cancel") == null)
' >/dev/null
start
"$bin" status --json | jq -e --arg id "$id" '
  .service_state == "running"
  and .total_reserved_bytes == 83886080
  and any(
    .workloads[];
    .id == $id
    and .state == "running"
    and .adopted == true
    and .stale == false
    and .pid == null
    and (.permissions | index("cancel") != null)
  )
' >/dev/null
"$bin" inspect "$id" --json | jq -e '.view.adopted == true' >/dev/null
"$bin" explain "$id" --json | jq -e '.adopted == true' >/dev/null
"$bin" inspect "$id" | grep -F 'Something from this job is still running' >/dev/null
"$bin" inspect "$id" | grep -F 'will record its exit status if it can' >/dev/null
"$bin" explain "$id" | grep -F 'Something from this job is still running after a service restart' >/dev/null
rc=0
"$bin" run --service --need-mib 80 -- touch unexpected 2>adopt-comp.err || rc=$?
test "$rc" = 75
test ! -e unexpected
adopt_comp_id=$(awk '/^cede: receipt / {print $3}' adopt-comp.err)
"$bin" inspect "$adopt_comp_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .memory.reserved_bytes == 83886080
  and (.memory.reserved_used_bytes // 0) == 0
' >/dev/null
rc=0
"$bin" run --need-mib 1 -- touch unexpected 2>adopt-direct.err || rc=$?
test "$rc" = 75
test ! -e unexpected
adopt_direct_id=$(awk '/^cede: receipt / {print $3}' adopt-direct.err)
"$bin" inspect "$adopt_direct_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"busy"}
' >/dev/null
kill_owner
start
"$bin" status --json | jq -e --arg id "$id" '
  .total_reserved_bytes == 83886080
  and any(.workloads[]; .id == $id and .state == "running")
' >/dev/null
if "$bin" cancel "$id" --expect-pid 1 2>adopt-pid-cancel.err; then exit 1; fi
grep -F 'cannot verify its process ID or start time' adopt-pid-cancel.err >/dev/null
if "$bin" cancel "$id" --expect-start-ticks 1 2>/dev/null; then exit 1; fi
"$bin" cancel "$id" --json | jq -e --arg id "$id" '
  .id == $id
  and .state == "cancel_pending"
  and .adopted == true
  and (.already_pending // false) == false
  and .pid == null
  and .start_time_ticks == null
' >/dev/null
wait_for adopted_released "$id"
test -e crash-caught
assert_dead "$(<td-crash.pid)" "adopted child"
rm -f td-crash.pid
"$bin" inspect "$id" --json | jq -e '
  .outcome.kind == "uncollected"
  and .termination == null
  and .view.state == "unknown"
  and .view.confirmed_not_running == true
' >/dev/null
"$bin" explain "$id" --json | jq -e '.state == "unknown" and .confirmed_not_running == true' >/dev/null
"$bin" status --json | jq -e --arg id "$id" 'any(.workloads[]; .id == $id and .confirmed_not_running == true)' >/dev/null
exp_gone=$("$bin" explain "$id")
printf '%s\n' "$exp_gone" | grep -F 'no longer running' >/dev/null
if printf '%s\n' "$exp_gone" | grep -F 'cannot confirm whether' >/dev/null; then exit 1; fi
"$bin" run --need-mib 1 -- true
"$bin" run --service --need-mib 80 -- true 2>after-adopt.err
printf 'once\n' | cmp - crash-starts
echo 'PASS: restart adopted a surviving job across crashes, deferred competing work, cancelled it, and released memory'

# Natural exit of an adopted job releases memory and foreground.lock via the
# watcher thread, and a restart after a job finished alone holds nothing.
"$bin" run --service --need-mib 80 -- sh -c '
  echo alone >>alone-starts
  while ! test -f alone-release; do
    sleep .01
  done
  touch alone-done
' 2>alone.err &
client=$!
wait_for test -s alone-starts
wait_for grep -q '^cede: receipt ' alone.err
alone_id=$(awk '/^cede: receipt / {print $3}' alone.err)
kill_owner
rc=0
wait "$client" || rc=$?
client=
test "$rc" = 1
grep -F 'unknown' alone.err >/dev/null
grep -F "cede inspect $alone_id" alone.err >/dev/null
grep -F 'Do not retry automatically.' alone.err >/dev/null
if grep -Fi 'Nothing started' alone.err; then exit 1; fi
start
"$bin" status --json | jq -e --arg id "$alone_id" '
  .total_reserved_bytes == 83886080
  and any(.workloads[]; .id == $id and .state == "running")
' >/dev/null
touch alone-release
wait_for test -e alone-done
wait_for adopted_released "$alone_id"
"$bin" run --need-mib 1 -- true
kill_owner
start
"$bin" status --json | jq -e --arg id "$alone_id" '
  .service_state == "running"
  and .total_reserved_bytes == 0
  and all(.workloads[]; .id != $id)
' >/dev/null
"$bin" inspect "$alone_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .view.state == "completed"
' >/dev/null
"$bin" run --service --need-mib 80 -- true 2>after-alone.err
printf 'alone\n' | cmp - alone-starts
kill_owner
echo 'PASS: adopted watcher released finished scope and restart after job finished alone held nothing'

# The job's parent process records how the command ended, so a service that was
# killed loses no result. Killing the whole job at once does lose it.
start
exit_clients=()
exit_job() { # NAME SCRIPT [MIB]
  "$bin" run --service --need-mib "${3:-1}" -- sh -c "$2" _ "$state" 2>"exit-$1.err" &
  exit_clients+=("$!")
  wait_for grep -q '^cede: receipt ' "exit-$1.err"
  exit_id=$(awk '/^cede: receipt / {print $3}' "exit-$1.err")
}
outcome_of() { "$bin" inspect "$1" --json | jq -c .outcome; }
has_outcome() { test "$(outcome_of "$1")" = "$2"; }
# shellcheck disable=SC2016 # The job shells expand these.
{
  exit_job down 'while ! test -e "$1/exit-down-go"; do sleep .01; done; exit 42'
  down_id=$exit_id
  exit_job later 'while ! test -e "$1/exit-later-go"; do sleep .01; done; exit 7'
  later_id=$exit_id
  exit_job signal 'while ! test -e "$1/exit-later-go"; do sleep .01; done; kill -KILL $$'
  signal_id=$exit_id
  exit_job cancel 'trap "exit 3" TERM; touch "$1/exit-cancel-on"; while :; do sleep .01; done'
  cancel_id=$exit_id
  exit_job killed 'while :; do sleep 1; done'
  killed_id=$exit_id
}
wait_for test -e exit-cancel-on
kill_owner
# A Ctrl-C or a hangup for the service must not end the parent before the command.
for signal in INT HUP QUIT TERM; do kill -"$signal" "$(jq -r .process.pid "cede/$later_id.json")"; done
touch exit-down-go
wait_proc_gone "$(jq -r '.process.pid' "cede/$down_id.json")"
# No service runs, so reading changes no file.
has_outcome "$down_id" '{"kind":"exited","code":42}'
jq -e '.outcome.kind == "uncollected"' "cede/$down_id.json" >/dev/null
test "$(stat -c %a "cede/$down_id.exit")" = 600
"$bin" status --recent 5 --json | jq -e --arg id "$down_id" '
  all(.workloads[]; .id != $id) and any(.recent[]; .id == $id)' >/dev/null
echo 1 >"/sys/fs/cgroup$(jq -r .boundary.cgroup "cede/$killed_id.json")/cgroup.kill"
wait_proc_gone "$(jq -r '.process.pid' "cede/$killed_id.json")"
# A bad receipt stops the start before any recorded result is saved.
exit_bad="$state/cede/ffffffff-ffff-4fff-8fff-ffffffffffff.json"
printf '{not-json\n' >"$exit_bad"
expect_serve_refused exit-bad.err 1
rm "$exit_bad"
jq -e '.outcome.kind == "uncollected"' "cede/$down_id.json" >/dev/null
test -e "cede/$down_id.exit"
start
jq -e '.outcome == {kind:"exited", code:42}' "cede/$down_id.json" >/dev/null
has_outcome "$killed_id" '{"kind":"uncollected"}'
touch exit-later-go
wait_for has_outcome "$later_id" '{"kind":"exited","code":7}'
wait_for has_outcome "$signal_id" '{"kind":"signaled","signal":9}'
"$bin" cancel "$cancel_id" >/dev/null
wait_for has_outcome "$cancel_id" '{"kind":"exited","code":3}'
no_exit_files() { ! compgen -G 'cede/*.exit' >/dev/null; }
wait_for no_exit_files
wait "${exit_clients[@]}" || true
# Linux ends a command on SIGIO, which few programs know.
rc=0
"$bin" run --service --need-mib 1 -- sh -c 'kill -IO $$' 2>exit-io.err || rc=$?
test "$rc" = 157
has_outcome "$(awk '/^cede: receipt / {print $3}' exit-io.err)" '{"kind":"signaled","signal":29}'
kill_owner
echo 'PASS: a job that outlives its service keeps its exit code or signal'

# cede wait ends with the job's own exit code. Neither the end of the wait nor the
# end of the service touches the job.
start
exit_clients=()
wait_pids=()
# A background job of this script ignores Ctrl-C, so give the wait the usual action.
wait_job() { # NAME ID...
  local name=$1
  shift
  env --default-signal=INT "$bin" wait "$@" >"wait-$name.out" 2>"wait-$name.err" &
  wait_pid=$!
  four_pids+=("$wait_pid")
}
waited() { # PID CODE
  local rc=0
  wait "$1" || rc=$?
  test "$rc" = "$2"
}
is_waiting() { grep -q '^cede: Waiting for job ' "wait-$1.err"; }
# shellcheck disable=SC2016 # The job shells expand these.
{
  exit_job w42 'while ! test -e "$1/wait-go"; do sleep .01; done; exit 42'
  w42_id=$exit_id
  exit_job wsig 'while ! test -e "$1/wait-go"; do sleep .01; done; kill -KILL $$'
  wsig_id=$exit_id
  exit_job wrestart 'while ! test -e "$1/wait-restart-go"; do sleep .01; done; exit 7'
  wrestart_id=$exit_id
  exit_job wdown 'while ! test -e "$1/wait-down-go"; do sleep .01; done; exit 8'
  wdown_id=$exit_id
  exit_job wlost 'while :; do sleep 1; done'
  wlost_id=$exit_id
}
rc=0
"$bin" wait "$w42_id" --timeout 300ms >wait-time.out 2>wait-time.err || rc=$?
test "$rc" = 124
test ! -s wait-time.out
grep -F 'had not seen job' wait-time.err >/dev/null
rc=0
"$bin" wait "$w42_id" --timeout 0 --json >wait-time.json 2>wait-time.err || rc=$?
test "$rc" = 124
test ! -s wait-time.err
jq -e --arg id "$w42_id" '.ok == false and (.error | contains($id))' wait-time.json >/dev/null
wait_job ctrlc "$w42_id"
wait_for is_waiting ctrlc
kill -INT "$wait_pid"
waited "$wait_pid" 130
"$bin" inspect "$w42_id" --json | jq -e '.view.state == "running"' >/dev/null
wait_job w42 "${w42_id:0:8}"; w42_pid=$wait_pid
wait_job wsig "$wsig_id"; wsig_pid=$wait_pid
wait_for is_waiting w42
wait_for is_waiting wsig
touch wait-go
waited "$w42_pid" 42
waited "$wsig_pid" 137
test ! -s wait-w42.out
grep -F 'The command exited 42.' wait-w42.err >/dev/null
waited_again=0
"$bin" wait "$w42_id" --json >wait-again.json || waited_again=$?
test "$waited_again" = 42
"$bin" inspect "$w42_id" --json | cmp - wait-again.json

# A waiting job has no receipt. The wait follows it through the queue.
# shellcheck disable=SC2016 # The job shell expands this.
exit_job whold 'while ! test -e "$1/wait-hold-go"; do sleep .01; done' 80
for name in wqueue wcancel wstop; do
  "$bin" run --service --need-mib 80 --wait 60s -- sh -c 'exit 9' 2>"exit-$name.err" &
  exit_clients+=("$!")
  wait_for grep -q '^cede: queued ' "exit-$name.err"
  wait_job "$name" "$(awk '/^cede: receipt / {print $3}' "exit-$name.err")"
  wait_pids+=("$wait_pid")
  wait_for is_waiting "$name"
done
rc=0
"$bin" wait "$(awk '/^cede: receipt / {print $3}' exit-wqueue.err)" --timeout 0 --json >wait-queued.json || rc=$?
test "$rc" = 124
jq -e '.ok == false' wait-queued.json >/dev/null
"$bin" cancel "$(awk '/^cede: receipt / {print $3}' exit-wcancel.err)" >/dev/null
waited "${wait_pids[1]}" 1
grep -F 'did not start' wait-wcancel.err >/dev/null
touch wait-hold-go
waited "${wait_pids[0]}" 9
waited "${wait_pids[2]}" 9

# The service dies and another takes over. Later it stops for good.
wait_job wrestart "$wrestart_id"; wrestart_pid=$wait_pid
wait_job wdown "$wdown_id"; wdown_pid=$wait_pid
wait_job wlost "$wlost_id"; wlost_pid=$wait_pid
for name in wrestart wdown wlost; do wait_for is_waiting "$name"; done
kill_owner
start
touch wait-restart-go
waited "$wrestart_pid" 7
# shellcheck disable=SC2016 # The job shell expands this.
exit_job whold2 'while ! test -e "$1/wait-hold2-go"; do sleep .01; done' 80
"$bin" run --service --need-mib 80 --wait 60s -- touch wait-unexpected 2>exit-wabort.err &
exit_clients+=("$!")
wait_for grep -q '^cede: queued ' exit-wabort.err
wait_job wabort "$(awk '/^cede: receipt / {print $3}' exit-wabort.err)"; wabort_pid=$wait_pid
wait_for is_waiting wabort
kill -TERM "$owner"
wait "$owner"
owner=''
waited "$wabort_pid" 1
grep -F 'did not start' wait-wabort.err >/dev/null
test ! -e wait-unexpected
touch wait-down-go wait-hold2-go
waited "$wdown_pid" 8
jq -e '.outcome.kind == "uncollected"' "cede/$wdown_id.json" >/dev/null
rc=0
"$bin" wait "$wdown_id" 2>wait-down-again.err || rc=$?
test "$rc" = 8
# Nothing recorded how this one ended, so no code may stand in for it.
echo 1 >"/sys/fs/cgroup$(jq -r .boundary.cgroup "cede/$wlost_id.json")/cgroup.kill"
waited "$wlost_pid" 1
grep -F 'Its exit status was lost.' wait-wlost.err >/dev/null
rc=0
"$bin" wait "$wlost_id" --json >wait-lost.json || rc=$?
test "$rc" = 1
jq -e '.outcome.kind == "uncollected" and .view.confirmed_not_running == true' wait-lost.json >/dev/null
wait "${exit_clients[@]}" || true
# A cancel kills the whole job, so only the service knows how it ended. It then
# stops, and a slow disk holds up its last save.
start
# shellcheck disable=SC2016 # The job shell expands this.
exit_job wslow 'trap "" TERM; touch "$1/wait-slow-on"; while :; do sleep .01; done'
wslow_id=$exit_id
wait_for test -e wait-slow-on
wait_job wslow "$wslow_id"; wslow_pid=$wait_pid
wait_for is_waiting wslow
exec {receipts_lock}<"$state/cede"
flock "$receipts_lock"
"$bin" cancel "$wslow_id" >/dev/null
kill -TERM "$owner"
wslow_scope="/sys/fs/cgroup$(jq -r .boundary.cgroup "cede/$wslow_id.json")"
wslow_empty() { ! grep -q 'populated 1' "$wslow_scope/cgroup.events" 2>/dev/null; }
wait_for wslow_empty
test ! -e cede/owner.sock
rc=0
"$bin" wait "$wslow_id" --timeout 300ms --json >wait-slow.json || rc=$?
test "$rc" = 124
jq -e '.ok == false' wait-slow.json >/dev/null
kill -0 "$wslow_pid"
kill -0 "$owner"
exec {receipts_lock}<&-
waited "$wslow_pid" 137
wait "$owner"
owner=''
wait "${exit_clients[@]}" || true
echo 'PASS: cede wait returned the exit code through a timeout, Ctrl-C, the queue, and a service restart or stop'

# The command ends by itself, but a slow disk holds up its parent. The client goes
# away in between, and the teardown then kills the parent before it has recorded
# anything. The command's own exit counts.
touch exit-hold
CEDE_TEST_EXIT_HOLD="$state/exit-hold" start
"$bin" run --service --stop-on-disconnect --need-mib 1 -- sh -c 'exit 5' 2>exit-slow.err &
client=$!
wait_for grep -q '^cede: receipt ' exit-slow.err
slow_id=$(awk '/^cede: receipt / {print $3}' exit-slow.err)
slow_ended() { test "$(cat "/proc/$(jq -r .process.pid "cede/$slow_id.json")/comm")" = cede-exit-5; }
wait_for slow_ended
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
slow_saved() { jq -e '.outcome.kind != "uncollected"' "cede/$slow_id.json" >/dev/null; }
wait_for slow_saved
jq -e '.outcome == {kind:"exited", code:5} and (.stopped_on_disconnect // false) == false' "cede/$slow_id.json" >/dev/null
rm exit-hold
kill_owner
echo 'PASS: a command that ended by itself is not blamed on its client or the teardown'

# Leftover child processes of an adopted job must be torn down automatically once
# its first process is confirmed gone, while working jobs (non-ASCII names,
# multithreaded jobs after pthread_exit, reused PIDs, and cancel during cleanup)
# survive untouched and keep truthful uncollected receipts.
start
# 1. Main process exits after restart and before restart with SIGTERM-ignoring children.
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 80 -- sh -c '
  sh -c "trap \"\" TERM; echo \$\$ >\"$1/adopt-after.pid\"; exec sleep 300" _ "$1" &
  while ! test -f "$1/adopt-after-release"; do sleep .01; done
  exit 0
' _ "$state" 2>adopt-after.err &
client=$!
wait_for test -s adopt-after.pid
wait_for grep -q '^cede: receipt ' adopt-after.err
adopt_after_id=$(awk '/^cede: receipt / {print $3}' adopt-after.err)
kill_owner
wait "$client" 2>/dev/null || true
client=''
start
"$bin" status --json | jq -e --arg id "$adopt_after_id" '
  .total_reserved_bytes == 83886080
  and any(.workloads[]; .id == $id and .state == "running")
' >/dev/null
touch adopt-after-release
wait_for adopted_released "$adopt_after_id"
assert_dead "$(<adopt-after.pid)" "adopted leftover child after restart"
"$bin" inspect "$adopt_after_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .termination == null
  and (.stopped_on_disconnect // false) == false
' >/dev/null
"$bin" run --service --need-mib 80 -- true 2>after-adopt-after.err

# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 80 -- sh -c '
  sh -c "trap \"\" TERM; echo \$\$ >\"$1/adopt-before.pid\"; exec sleep 300" _ "$1" &
  while ! test -f "$1/adopt-before-release"; do sleep .01; done
  exit 0
' _ "$state" 2>adopt-before.err &
client=$!
wait_for --client-log adopt-before.err test -s adopt-before.pid
wait_for grep -q '^cede: receipt ' adopt-before.err
adopt_before_id=$(awk '/^cede: receipt / {print $3}' adopt-before.err)
kill_owner
wait "$client" 2>/dev/null || true
client=''
touch adopt-before-release
wait_proc_gone "$(jq -r '.process.pid' "cede/$adopt_before_id.json")"
start
wait_for adopted_released "$adopt_before_id"
assert_dead "$(<adopt-before.pid)" "adopted leftover child before restart"
"$bin" inspect "$adopt_before_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .termination == null
  and (.stopped_on_disconnect // false) == false
' >/dev/null
"$bin" run --service --need-mib 80 -- true 2>after-adopt-before.err

# 2. Non-ASCII truncated process name (invalid UTF-8 in /proc/<pid>/stat) survives restart.
"$bin" run --service --need-mib 8 -- python3 -c '
import ctypes, os, sys, time
ctypes.CDLL(None).prctl(15, "abcdefghijklmné".encode("utf-8"), 0, 0, 0)
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f"{os.getpid()}\n")
while not os.path.exists(sys.argv[2]):
    time.sleep(0.01)
with open(sys.argv[3], "w", encoding="utf-8") as f:
    f.write("survived\n")
' "$state/adopt-nonascii.pid" "$state/adopt-nonascii-rel" "$state/adopt-nonascii.done" 2>adopt-nonascii.err &
client=$!
wait_for test -s adopt-nonascii.pid
wait_for grep -q '^cede: receipt ' adopt-nonascii.err
na_id=$(awk '/^cede: receipt / {print $3}' adopt-nonascii.err)
na_pid=$(<adopt-nonascii.pid)
kill_owner
wait "$client" 2>/dev/null || true
client=''
start
sleep 0.25
kill -0 "$na_pid"
"$bin" status --json | jq -e --arg id "$na_id" '
  any(.workloads[]; .id == $id and .state == "running")
' >/dev/null
touch adopt-nonascii-rel
wait_for test -e adopt-nonascii.done
wait_for adopted_released "$na_id"

# 3. Multithreaded job whose main thread calls pthread_exit while a worker thread
# continues survives restart, then tears down its leftover child once the worker finishes.
# shellcheck disable=SC2016
"$bin" run --service --need-mib 8 -- python3 -c '
import ctypes, os, subprocess, sys, threading, time
child_pid_file, main_pid_file, rel_file, done_file = sys.argv[1:5]
subprocess.Popen(["sh", "-c", "trap \"\" TERM; echo $$ >\"$1\"; exec sleep 300", "_", child_pid_file])
ready = threading.Event()
def worker():
    with open(main_pid_file, "w", encoding="utf-8") as f:
        f.write(f"{os.getpid()}\n")
        f.flush()
    ready.set()
    while not os.path.exists(rel_file):
        time.sleep(0.01)
    with open(done_file, "w", encoding="utf-8") as f:
        f.write("worker-done\n")
threading.Thread(target=worker).start()
ready.wait()
libc = ctypes.CDLL(None)
libc.pthread_exit.argtypes = [ctypes.c_void_p]
libc.pthread_exit(None)
' "$state/adopt-mt-child.pid" "$state/adopt-mt.pid" "$state/adopt-mt-rel" "$state/adopt-mt.done" 2>adopt-mt.err &
client=$!
wait_for test -s adopt-mt.pid
wait_for test -s adopt-mt-child.pid
wait_for grep -q '^cede: receipt ' adopt-mt.err
mt_id=$(awk '/^cede: receipt / {print $3}' adopt-mt.err)
mt_pid=$(<adopt-mt.pid)
mt_child_pid=$(<adopt-mt-child.pid)
mt_main_zombied() {
  python3 -c 'import sys; raw = open(f"/proc/{sys.argv[1]}/stat", "rb").read(); st = raw[raw.rfind(b")")+2:].decode().split()[0]; sys.exit(0 if st == "Z" else 1)' "$mt_pid"
}
wait_for mt_main_zombied
kill_owner
wait "$client" 2>/dev/null || true
client=''
start
sleep 0.25
kill -0 "$mt_pid"
kill -0 "$mt_child_pid"
"$bin" status --json | jq -e --arg id "$mt_id" '
  any(.workloads[]; .id == $id and .state == "running")
' >/dev/null
touch adopt-mt-rel
wait_for test -e adopt-mt.done
wait_for adopted_released "$mt_id"
assert_dead "$mt_child_pid" "adopted multithreaded leftover child"

# 4. Reused PID (both an unrelated process and a non-leader worker thread TID
# where pidfd_open returns ENOENT even with matching start ticks): service starts,
# live unrelated processes survive, and the adopted leftover child is torn down.
sleep 300 &
bystander=$!
python3 -c '
import os, sys, threading, time
info_file, rel_file = sys.argv[1], sys.argv[2]
def worker():
    tid = threading.get_native_id()
    raw = open(f"/proc/{tid}/stat", "rb").read()
    ticks = raw[raw.rfind(b")")+2:].decode().split()[19]
    with open(info_file, "w", encoding="utf-8") as f:
        f.write(f"{tid} {ticks}\n")
    while not os.path.exists(rel_file):
        time.sleep(0.01)
t = threading.Thread(target=worker)
t.start()
t.join()
' "$state/adopt-reused-tid.info" "$state/adopt-reused-rel" &
reuse_mt_pid=$!
wait_for test -s adopt-reused-tid.info
read -r reuse_worker_tid reuse_worker_ticks <adopt-reused-tid.info

for reuse_case in normal tid; do
  # shellcheck disable=SC2016 # The job shell expands these.
  "$bin" run --service --need-mib 8 -- sh -c '
    sh -c "trap \"\" TERM; echo \$\$ >\"\$1\"; exec sleep 300" _ "$1" &
    while ! test -f "$2"; do sleep .01; done
    exit 0
  ' _ "$state/adopt-reuse-$reuse_case-child.pid" "$state/adopt-reuse-$reuse_case-rel" 2>"adopt-reuse-$reuse_case.err" &
  client=$!
  wait_for test -s "adopt-reuse-$reuse_case-child.pid"
  wait_for grep -q '^cede: receipt ' "adopt-reuse-$reuse_case.err"
  reuse_id=$(awk '/^cede: receipt / {print $3}' "adopt-reuse-$reuse_case.err")
  kill_owner
  wait "$client" 2>/dev/null || true
  client=''
  touch "adopt-reuse-$reuse_case-rel"
  wait_proc_gone "$(jq -r '.process.pid' "cede/$reuse_id.json")"
  if [[ $reuse_case == normal ]]; then
    jq --argjson pid "$bystander" '.process.pid = $pid' "cede/$reuse_id.json" >"cede/$reuse_id.tmp"
  else
    jq --argjson pid "$reuse_worker_tid" --argjson ticks "$reuse_worker_ticks" \
      '.process = {pid: $pid, start_time_ticks: $ticks}' "cede/$reuse_id.json" >"cede/$reuse_id.tmp"
  fi
  mv "cede/$reuse_id.tmp" "cede/$reuse_id.json"
  start
  wait_for adopted_released "$reuse_id"
  assert_dead "$(<"adopt-reuse-$reuse_case-child.pid")" "adopted reused-pid ($reuse_case) leftover child"
  kill -0 "$bystander"
  kill -0 "$reuse_mt_pid"
  rm -f "cede/$reuse_id.json" "adopt-reuse-$reuse_case-child.pid"
done
touch adopt-reused-rel
kill "$bystander" 2>/dev/null || true
wait "$bystander" 2>/dev/null || true
bystander=''
wait "$reuse_mt_pid" 2>/dev/null || true
reuse_mt_pid=''

# 5. Cancel during adopted cleanup sends no second SIGTERM round, refuses new
# work from the stopping scope, lets the working sibling survive, and leaves the
# uncollected receipt uncancelled.
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 8 -- sh -c '
  echo "$$" >"$1/adopt-cc-work.pid"
  while ! test -f "$1/adopt-cc-work-rel"; do sleep .01; done
  touch "$1/adopt-cc-work.done"
' _ "$state" 2>adopt-cc-work.err &
r1=$!
wait_for test -s adopt-cc-work.pid
wait_for grep -q '^cede: receipt ' adopt-cc-work.err
cc_work_id=$(awk '/^cede: receipt / {print $3}' adopt-cc-work.err)
cc_work_pid=$(<adopt-cc-work.pid)

cat >adopt-cc-child.sh <<'SH'
#!/bin/sh
bin=$1 state=$2
on_term() {
  echo term >>"$state/adopt-cc-terms"
  if "$bin" run --service --need-mib 4 -- touch "$state/adopt-cc-escape" 2>"$state/adopt-cc-escape.err"; then
    touch "$state/adopt-cc-escape-admitted"
  fi
  while ! test -f "$state/adopt-cc-handler-rel"; do sleep .01 || touch "$state/adopt-cc-broken"; done
  touch "$state/adopt-cc-cleanup-done"
  exit 0
}
trap on_term TERM
echo "$$" >"$state/adopt-cc-child.pid"
while :; do sleep 0.05; done
SH
chmod +x adopt-cc-child.sh
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 8 -- sh -c '
  "$1/adopt-cc-child.sh" "$2" "$1" &
  while ! test -f "$1/adopt-cc-main-rel"; do sleep .01; done
  exit 0
' _ "$state" "$bin" 2>adopt-cc.err &
client=$!
wait_for test -s adopt-cc-child.pid
wait_for grep -q '^cede: receipt ' adopt-cc.err
cc_id=$(awk '/^cede: receipt / {print $3}' adopt-cc.err)
kill_owner
wait "$client" 2>/dev/null || true
client=''
wait "$r1" 2>/dev/null || true
r1=''
rm -f adopt-cc-handler-rel
start
touch adopt-cc-main-rel
wait_for test -s adopt-cc-terms
"$bin" cancel "$cc_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
touch adopt-cc-handler-rel
cc_released() {
  "$bin" status --json | jq -e --arg id "$cc_id" '
    all(.workloads[]; .id != $id or .state == "unknown")
  ' >/dev/null
}
wait_for cc_released
test -e adopt-cc-cleanup-done
test ! -e adopt-cc-broken
test "$(wc -l <adopt-cc-terms)" = 1
test ! -e adopt-cc-escape
test ! -e adopt-cc-escape-admitted
kill -0 "$cc_work_pid"
"$bin" inspect "$cc_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .termination == null
  and (.stopped_on_disconnect // false) == false
' >/dev/null
touch adopt-cc-work-rel
wait_for test -e adopt-cc-work.done
wait_for adopted_released "$cc_work_id"

kill_owner
rm -f "cede/$adopt_after_id.json" "cede/$adopt_before_id.json" "cede/$na_id.json" "cede/$mt_id.json" "cede/$cc_id.json" "cede/$cc_work_id.json" \
  adopt-after.pid adopt-before.pid adopt-nonascii.pid adopt-mt.pid adopt-mt-child.pid adopt-cc-work.pid adopt-cc-child.pid
echo 'PASS: adopted watcher tore down leftover children through owner while preserving working jobs'

# Refuse startup untouched when Cede cannot verify a receipt: non-scope or bad JSON.
rm -f "cede/$id.json" "cede/$alone_id.json"
nonscope_id='33333333-3333-4333-8333-333333333333'
nonscope_file="$state/cede/$nonscope_id.json"
after_alone_id=$(awk '/^cede: receipt / {print $3}' after-alone.err)
python3 - "cede/$after_alone_id.json" "$nonscope_file" "$nonscope_id" <<'PYEOF'
import json
import pathlib
import sys

src, dst, new_id = sys.argv[1], sys.argv[2], sys.argv[3]
receipt = json.loads(pathlib.Path(src).read_text())
receipt["id"] = new_id
receipt["outcome"] = {"kind": "uncollected"}
parent = receipt["boundary"]["cgroup"].rsplit("/", 1)[0]
receipt["boundary"]["cgroup"] = f"{parent}/direct.scope"
pathlib.Path(dst).write_text(json.dumps(receipt) + "\n")
PYEOF
cp "$nonscope_file" nonscope.orig
expect_serve_refused nonscope.err 1
grep -F "$nonscope_file" nonscope.err >/dev/null
cmp nonscope.orig "$nonscope_file"
rm "$nonscope_file"
bad_file="$state/cede/44444444-4444-4444-8444-444444444444.json"
printf '{not-json\n' >"$bad_file"
expect_serve_refused bad-serve.err 1
grep -F "$bad_file" bad-serve.err >/dev/null
rm "$bad_file"
echo 'PASS: serve refused non-scope and invalid JSON receipts untouched'

# Serve must refuse to start when an unresolved old-schema receipt sits in the
# state directory, naming its schema and file without modifying or deleting it.
old_id='22222222-2222-4222-8222-222222222222'
old_file="$state/cede/$old_id.json"
printf '{"schema":1,"id":"%s","host":"old","uid":1000,"sampled_at_unix_ms":1,"recorded_at_unix_ms":2,"requested_bytes":1,"memory":{"available_bytes":10,"reserve_bytes":1,"ceiling_bytes":4,"cgroup_free_bytes":3,"headroom_bytes":3},"outcome":{"kind":"uncollected"}}\n' "$old_id" >"$old_file"
cp "$old_file" old-receipt.orig
expect_serve_refused old-serve.err 1
grep -F "schema 1" old-serve.err >/dev/null
grep -F "$old_file" old-serve.err >/dev/null
grep -F "still running" old-serve.err >/dev/null
cmp old-receipt.orig "$old_file"
rm "$old_file"
echo 'PASS: serve refused an unresolved old receipt without modifying or deleting it'

# Host pressure and disk holds: idle status, hysteresis, child hold, per-job working dir, and unreadable sensors.
host_json="$state/host-readings.json"
set_host() {
  # Without its own reading, a working directory gets a roomy one, never this PC's disk,
  # and the memory guard stays quiet so real host stalls do not alter hold tests.
  jq -c '{guard_stall_pct: 0, host_memory: {available_bytes: 50000000000, total_bytes: 100000000000}, working_dir_disk: {available_bytes: 50000000000, total_bytes: 100000000000}} + .' <<<"$1" >"$host_json.tmp"
  mv "$host_json.tmp" "$host_json"
}
set_host '{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
export CEDE_TEST_HOST_READINGS="$host_json"

# Keep real VMs out of the 20 MiB left above the idle reserve of 50 MiB.
# The next job needs the full reserve, so it waits until the first one ends.
export CEDE_TEST_HOST_MEMORY_ROOT="$state/spare-host"
mkdir -p "$CEDE_TEST_HOST_MEMORY_ROOT/proc"
printf 'MemTotal: 1024000 kB\nMemAvailable: 71680 kB\n' >"$CEDE_TEST_HOST_MEMORY_ROOT/proc/meminfo"
start
host_reserve() {
  "$bin" status --json | jq -e --argjson jobs "$1" --argjson pct "$2" '
    .running_jobs == $jobs
    and .host_memory.reserve_bytes == (.host_memory.total_bytes / 100 | floor) * $pct
  ' >/dev/null
}
host_reserve 0 5
"$bin" run --service --need-mib 16 -- sh -c "
  touch '$state/spare-ready'
  while ! test -f '$state/spare-release'; do sleep .01; done
" 2>spare-first.err &
r1=$!
wait_for test -e "$state/spare-ready"
host_reserve 1 15
"$bin" run --service --need-mib 4 --wait 20s -- touch "$state/spare-second-ran" 2>spare-second.err &
r2=$!
wait_for grep -q '^cede: queued ' spare-second.err
grep -F 'The binding limit is host memory' spare-second.err >/dev/null
spare_second_id=$(awk '/^cede: receipt / {print $3}' spare-second.err)
"$bin" explain "$spare_second_id" --json | jq -e '.state == "queued" and .headroom_bytes == 0' >/dev/null
test ! -e "$state/spare-second-ran"
touch "$state/spare-release"
wait "$r1"
r1=''
wait "$r2"
r2=''
test -e "$state/spare-second-ran"
for id in "$(awk '/^cede: receipt / {print $3}' spare-first.err)" "$spare_second_id"; do
  "$bin" inspect "$id" --json | jq -e '
    .outcome == {kind:"exited", code:0}
    and .memory.reserve_bytes == 52428800
    and .memory.headroom_bytes == 20971520
  ' >/dev/null
done
kill_owner
unset CEDE_TEST_HOST_MEMORY_ROOT
echo 'PASS: a job started in part of the host reserve only while nothing else ran'

start
set_host '{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"host_memory":{"available_bytes":4000000000,"total_bytes":100000000000}}'
rc=0
"$bin" run --service --need-mib 4 -- touch "$state/unexpected" 2>hold-lowmem.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' hold-lowmem.err)" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .memory.total_memory_bytes == 100000000000
  and .memory.available_bytes == 4000000000
  and .memory.binding_limit.kind == "host_memory"
' >/dev/null
set_host '{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" run --service --need-mib 4 -- true 2>hold-okmem.err
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' hold-okmem.err)" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .memory.total_memory_bytes == 100000000000
  and .memory.available_bytes == 50000000000
' >/dev/null
set_host '{"memory_pressure":25.0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" status >hold-idle.out
grep -F 'New work is held. Running jobs carry on.' hold-idle.out >/dev/null
grep -F '25.00%' hold-idle.out >/dev/null
grep -F 'above 20.00%' hold-idle.out >/dev/null
"$bin" status --json | jq -e '.holds | length == 1 and .[0].kind == "memory_pressure"' >/dev/null
set_host '{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" run --service --need-mib 12 -- sh -c "
  touch '$state/hold-p-ready'
  while ! test -f '$state/hold-child-go'; do sleep .01; done
  rc=0
  '$bin' run --service --need-mib 4 -- touch '$state/unexpected' 2>'$state/hold-child.err' || rc=\$?
  printf '%s\n' \"\$rc\" >'$state/hold-child.rc'
  while ! test -f '$state/hold-p-release'; do sleep .01; done
" 2>hold-p.err &
r1=$!
wait_for test -e "$state/hold-p-ready"
set_host '{"memory_pressure":25.0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
rc=0
"$bin" run --service --need-mib 4 -- touch "$state/unexpected" 2>hold-def.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
hold_def_id=$(awk '/^cede: receipt / {print $3}' hold-def.err)
"$bin" inspect "$hold_def_id" --json | jq -e '.schema == 3 and .outcome == {kind:"deferred", reason:"busy"} and .hold.kind == "memory_pressure"' >/dev/null
"$bin" explain "$hold_def_id" | grep -F '25.00%' >/dev/null
touch "$state/hold-child-go"
wait_for test -s "$state/hold-child.rc"
test "$(<"$state/hold-child.rc")" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$state/hold-child.err")" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .hold.kind == "memory_pressure"' >/dev/null
"$bin" run --service --need-mib 4 --wait 20s -- touch "$state/hold-w1-ran" 2>hold-w1.err &
r2=$!
"$bin" run --service --need-mib 4 --wait 20s -- touch "$state/hold-w2-ran" 2>hold-w2.err &
r3=$!
wait_for grep -q '^cede: queued ' hold-w1.err
wait_for grep -q '^cede: queued ' hold-w2.err
grep -F 'host memory pressure to fall' hold-w1.err >/dev/null
set_host '{"memory_pressure":15.0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" status --json | jq -e '.holds | length == 1 and .[0].avg10_percent == 15.0' >/dev/null
test ! -e "$state/hold-w1-ran"
test ! -e "$state/hold-w2-ran"
set_host '{"memory_pressure":5.0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
wait "$r2"
r2=''
wait "$r3"
r3=''
test -e "$state/hold-w1-ran"
test -e "$state/hold-w2-ran"
hold_w1_id=$(awk '/^cede: receipt / {print $3}' hold-w1.err)
"$bin" inspect "$hold_w1_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .wait.resolution == "admitted" and .hold.kind == "memory_pressure"' >/dev/null
"$bin" explain "$hold_w1_id" >hold-w1-exp.out
grep -F 'host memory pressure to fall' hold-w1-exp.out >/dev/null
if grep -F 'a free place to run' hold-w1-exp.out; then exit 1; fi
touch "$state/hold-p-release"
wait "$r1"
r1=''
mkdir -p "$state/low-work" "$state/ok-work"
set_host "{\"memory_pressure\":0,\"disk_pressure\":0,\"state_disk\":{\"available_bytes\":50000000000,\"total_bytes\":100000000000},\"working_dir_disks\":{\"$state/low-work\":{\"available_bytes\":1073741824,\"total_bytes\":107374182400},\"$state/ok-work\":{\"available_bytes\":50000000000,\"total_bytes\":107374182400}}}"
rc=0
(
  cd "$state/low-work"
  "$bin" run --service --need-mib 4 -- touch "$state/unexpected"
) 2>hold-wd.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' hold-wd.err)" --json | jq -e '.hold.kind == "disk_space" and .hold.target == "working_dir"' >/dev/null
(
  cd "$state/low-work"
  "$bin" run --service --need-mib 4 --wait 20s -- touch "$state/unexpected"
) 2>hold-wd-q.err &
r2=$!
wait_for grep -q '^cede: queued ' hold-wd-q.err
for _ in 1 2; do
  (
    cd "$state/ok-work"
    "$bin" run --service --need-mib 4 -- true
  ) 2>hold-wd-ok.err
done
"$bin" cancel "$(awk '/^cede: receipt / {print $3}' hold-wd-q.err)" >/dev/null
rc=0
wait "$r2" || rc=$?
r2=''
test "$rc" = 1
set_host '{"memory_pressure":{"error":"PSI disabled"},"disk_pressure":{"error":"PSI disabled"},"state_disk":{"error":"mount timed out"},"working_dir_disk":{"error":"mount timed out"}}'
"$bin" status >hold-unread.out
grep -F 'Host memory pressure could not be read.' hold-unread.out >/dev/null
grep -F 'mount timed out' hold-unread.out >/dev/null
if grep -F '0.00%' hold-unread.out; then exit 1; fi
"$bin" doctor >hold-doc.out
grep -F 'PSI disabled' hold-doc.out >/dev/null
"$bin" run --service --need-mib 4 -- true 2>hold-unread-run.err

# A limit that shrinks during a hold refuses the request, and the receipt still says it waited for the hold.
set_host '{"memory_pressure":0,"disk_pressure":65.0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" run --service --need-mib 80 --wait 20s -- touch "$state/unexpected" 2>hold-tight.err &
r2=$!
wait_for grep -q '^cede: queued ' hold-tight.err
own_unit=${work_group_cg##*/}
systemctl --user set-property --runtime "$own_unit" MemoryHigh=64M
rc=0
wait "$r2" || rc=$?
r2=''
systemctl --user set-property --runtime "$own_unit" MemoryHigh=infinity
test "$rc" = 75
test ! -e "$state/unexpected"
hold_tight_id=$(awk '/^cede: receipt / {print $3}' hold-tight.err)
"$bin" inspect "$hold_tight_id" --json | jq -e '.outcome == {kind:"deferred", reason:"memory"} and .wait.resolution == "deferred" and .hold.kind == "disk_pressure"' >/dev/null
"$bin" inspect "$hold_tight_id" >hold-tight.out
grep -F 'host disk pressure to fall' hold-tight.out >/dev/null
if grep -F 'a free place to run' hold-tight.out; then exit 1; fi
export CEDE_TEST_HOST_READINGS="$quiet_host"
kill_owner
echo 'PASS: service holds, hysteresis, child hold, working-dir floor, and unreadable sensors'

# Owner pause and resume: idempotency, stopped status/doctor, direct run, child hold,
# dual holds, crash survival, waiting resume, and unreadable pause file.
rm -f cede/owner.sock
"$bin" resume --json | jq -e '.paused == false and .changed == false' >/dev/null
"$bin" pause --json >pause-1.json
pause_ts=$(jq -r '.paused_at_unix_ms' pause-1.json)
jq -e '.paused == true and .changed == true and .paused_at_unix_ms > 0' pause-1.json >/dev/null
"$bin" pause --json | jq -e --argjson ts "$pause_ts" '.paused == true and .changed == false and .paused_at_unix_ms == $ts' >/dev/null
"$bin" status --json | jq -e --argjson ts "$pause_ts" '.service_state == "stopped" and .holds == [{kind:"paused", since_unix_ms:$ts}]' >/dev/null
"$bin" doctor --json | jq -e --argjson ts "$pause_ts" '.pause == {kind:"paused", since_unix_ms:$ts}' >/dev/null
rc=0
"$bin" run --need-mib 4 -- touch "$state/unexpected" 2>pause-direct.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
grep -F 'cede resume' pause-direct.err >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' pause-direct.err)" --json | jq -e --argjson ts "$pause_ts" '.schema == 3 and .outcome == {kind:"deferred", reason:"busy"} and .hold == {kind:"paused", since_unix_ms:$ts}' >/dev/null
"$bin" resume --json | jq -e '.paused == false and .changed == true' >/dev/null
"$bin" run --need-mib 4 -- true 2>pause-direct-ok.err

set_host '{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
export CEDE_TEST_HOST_READINGS="$host_json"
start
"$bin" run --service --need-mib 12 -- sh -c "touch '$state/pause-p-ready'; while ! test -f '$state/pause-child-go'; do sleep .01; done; rc=0; '$bin' run --service --need-mib 4 -- touch '$state/unexpected' 2>'$state/pause-child.err' || rc=\$?; printf '%s\n' \"\$rc\" >'$state/pause-child.rc'; while ! test -f '$state/pause-p-release'; do sleep .01; done" 2>pause-p.err &
r1=$!
wait_for test -e "$state/pause-p-ready"
pause_ts2=$("$bin" pause --json | jq -r '.paused_at_unix_ms')
touch "$state/pause-child-go"
wait_for test -s "$state/pause-child.rc"
test "$(<"$state/pause-child.rc")" = 75
test ! -e "$state/unexpected"
grep -F 'cede resume' "$state/pause-child.err" >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$state/pause-child.err")" --json | jq -e --argjson ts "$pause_ts2" '.outcome == {kind:"deferred", reason:"busy"} and .hold == {kind:"paused", since_unix_ms:$ts}' >/dev/null

set_host '{"memory_pressure":25.0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
"$bin" status --json | jq -e '(.holds | map(.kind)) == ["paused", "memory_pressure"]' >/dev/null
rc=0
"$bin" run --service --need-mib 4 -- touch "$state/unexpected" 2>pause-dual.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' pause-dual.err)" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .hold.kind == "paused"' >/dev/null
export CEDE_TEST_HOST_READINGS="$quiet_host"
touch "$state/pause-p-release"
wait "$r1"
r1=''

kill_owner
"$bin" status --json | jq -e --argjson ts "$pause_ts2" '.service_state == "unreachable" and .holds == [{kind:"paused", since_unix_ms:$ts}]' >/dev/null
start
"$bin" status --json | jq -e --argjson ts "$pause_ts2" '.service_state == "running" and .holds == [{kind:"paused", since_unix_ms:$ts}]' >/dev/null
"$bin" run --service --need-mib 4 --wait 20s -- touch "$state/pause-w1-ran" 2>pause-w1.err &
r2=$!
"$bin" run --service --need-mib 4 --wait 20s -- touch "$state/pause-w2-ran" 2>pause-w2.err &
r3=$!
wait_for grep -q '^cede: queued ' pause-w1.err
wait_for grep -q '^cede: queued ' pause-w2.err
grep -F 'cede resume' pause-w1.err >/dev/null
"$bin" explain "$(awk '/^cede: receipt / {print $3}' pause-w1.err)" --json | jq -e '.next_step | startswith("Run cede resume to allow new jobs.")' >/dev/null
test ! -e "$state/pause-w1-ran"
test ! -e "$state/pause-w2-ran"
"$bin" resume >/dev/null
wait "$r2"
r2=''
wait "$r3"
r3=''
test -e "$state/pause-w1-ran"
test -e "$state/pause-w2-ran"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' pause-w1.err)" --json | jq -e '.outcome == {kind:"exited", code:0} and .wait.resolution == "admitted" and .hold.kind == "paused"' >/dev/null

"$bin" pause >/dev/null
chmod 000 "$state/cede/paused.json"
"$bin" pause --json | jq -e '.paused == true and .changed == false and (.error | length > 0)' >/dev/null
"$bin" status --json | jq -e '.holds[0].kind == "paused" and (.holds[0].error | length > 0)' >/dev/null
"$bin" doctor | grep -F 'could not be read' >/dev/null
rc=0
"$bin" run --service --need-mib 4 -- touch "$state/unexpected" 2>pause-unread.err || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
grep -F 'could not be read' pause-unread.err >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' pause-unread.err)" --json | jq -e '.hold.kind == "paused" and (.hold.error | length > 0)' >/dev/null
"$bin" resume --json | jq -e '.paused == false and .changed == true and .service_state == "running"' >/dev/null
"$bin" run --service --need-mib 4 -- true 2>pause-after-unread.err
kill -KILL "$owner"; wait "$owner" 2>/dev/null || true; owner=''
for pcmd in pause resume; do
  "$bin" "$pcmd" --json | jq -e '.service_state == "unreachable"' >/dev/null
  "$bin" "$pcmd" | grep -F 'service is unreachable' >/dev/null
done
rm -f "$state/cede/owner.sock"
echo 'PASS: pause and resume worked across direct runs, children, dual holds, crash restart, and unreadable file'

# Permanent config refusals exit 78; NOTIFY_SOCKET sends READY=1 and STOPPING=1;
# SIGTERM exits 0 and SIGINT keeps default signal termination.
mkdir -p "$state/badmode/cede" "$state/nonsock/cede" "$state/lockdir/cede/owner.lock"
chmod 755 "$state/badmode/cede"
chmod 700 "$state/nonsock/cede" "$state/lockdir/cede"
: >"$state/nonsock/cede/owner.sock"
XDG_STATE_HOME="$state/badmode" expect_serve_refused badmode.err 78
XDG_STATE_HOME="$state/nonsock" expect_serve_refused nonsock.err 78
XDG_STATE_HOME="$state/lockdir" expect_serve_refused lockdir.err 78
grep -F 'owner.lock' lockdir.err >/dev/null

python3 - "$bin" "$state" "$quiet_host" <<'PYEOF'
import os, pathlib, signal, socket, subprocess, sys, time

cede_bin, root, host_file = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
st = root / "notify-direct"
st.mkdir()
sock_path = root / "sd-notify.sock"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
srv.bind(str(sock_path))
srv.settimeout(5.0)
env = {
    **os.environ,
    "XDG_STATE_HOME": str(st),
    "CEDE_TEST_HOST_READINGS": host_file,
    "NOTIFY_SOCKET": str(sock_path),
}
proc = subprocess.Popen([cede_bin, "serve"], cwd="/", env=env, stderr=subprocess.PIPE)
try:
    assert srv.recv(64) == b"READY=1"
    # Socket is already listening when READY=1 arrives.
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as c:
        c.settimeout(2.0)
        c.connect(str(st / "cede" / "owner.sock"))
    proc.send_signal(signal.SIGTERM)
    assert srv.recv(64) == b"STOPPING=1"
    assert proc.wait(timeout=5) == 0
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    srv.close()

# SIGINT keeps default termination (signal 2). Reset SIGINT to SIG_DFL first
# because non-interactive background shells in tests/linux.sh set SIG_IGN.
signal.signal(signal.SIGINT, signal.SIG_DFL)
proc2 = subprocess.Popen([cede_bin, "serve"], cwd="/", env=env, stderr=subprocess.PIPE, text=True)
try:
    for line in proc2.stderr:
        if "cede: service ready" in line:
            break
    proc2.send_signal(signal.SIGINT)
    assert proc2.wait(timeout=5) == -signal.SIGINT
finally:
    if proc2.poll() is None:
        proc2.kill()
        proc2.wait()
PYEOF
echo 'PASS: config refusals exited 78, NOTIFY_SOCKET sent READY=1 and STOPPING=1, SIGTERM exited 0, and SIGINT kept default termination'

# Real transient systemd user service with Type=notify, Restart=on-failure,
# and RestartPreventExitStatus=78 inside a disposable slice.
notify_base="${CEDE_TEST_SLICE:-app.slice}"
notify_slice="${notify_base%.slice}-cedenotify_$$.slice"
notify_unit="cede-notify-$$.service"
notify_state="$state/ns"
mkdir -p "$notify_state/cede"
chmod 700 "$notify_state/cede"
systemctl --user set-property --runtime "$notify_slice" MemoryMax=128M MemorySwapMax=0

start_notify_unit() {
  systemd-run --user --quiet \
    --unit="$notify_unit" \
    --slice="$notify_slice" \
    -p Type=notify \
    -p Restart=on-failure \
    -p RestartPreventExitStatus=78 \
    -p RuntimeMaxSec=60s \
    -p WorkingDirectory=/ \
    -E "XDG_STATE_HOME=$notify_state" \
    -E "CEDE_TEST_HOST_READINGS=$quiet_host" \
    -- "$bin" serve
}

# Refusal that a restart cannot fix exits 78 and systemd does not restart it.
: >"$notify_state/cede/owner.sock"
if start_notify_unit 2>notify-78.err; then exit 1; fi
test "$(systemctl --user show "$notify_unit" -p ExecMainStatus --value)" = 78
test "$(systemctl --user show "$notify_unit" -p NRestarts --value)" = 0
systemctl --user reset-failed "$notify_unit"
rm "$notify_state/cede/owner.sock"

start_notify_unit
test "$(systemctl --user show "$notify_unit" -p Type --value)" = notify
test "$(systemctl --user show "$notify_unit" -p ActiveState --value)" = active
XDG_STATE_HOME="$notify_state" "$bin" status --json |
  jq -e '.service_state == "running" and .total_reserved_bytes == 0' >/dev/null

# Start an 80 MiB running job and an 80 MiB waiting job, then stop via SIGTERM.
cat >"$notify_state/run.sh" <<'SH'
#!/bin/sh
echo "$$" >"$1/run.pid"
touch "$1/run-ready"
while ! test -f "$1/run-release"; do sleep .01; done
SH
caller_scope -- env "XDG_STATE_HOME=$notify_state" "CEDE_TEST_HOST_READINGS=$quiet_host" \
  "$bin" run --service --need-mib 80 -- sh "$notify_state/run.sh" "$notify_state" 2>notify-run.err &
r1=$!
wait_for test -e "$notify_state/run-ready"
wait_for grep -q '^cede: receipt ' notify-run.err
notify_run_id=$(awk '/^cede: receipt / {print $3}' notify-run.err)
notify_run_pid=$(<"$notify_state/run.pid")

caller_scope -- env "XDG_STATE_HOME=$notify_state" "CEDE_TEST_HOST_READINGS=$quiet_host" \
  "$bin" run --service --need-mib 80 --wait 30s -- touch "$notify_state/wait-unexpected" 2>notify-wait.err &
r2=$!
wait_for grep -q '^cede: queued ' notify-wait.err
notify_wait_id=$(awk '/^cede: receipt / {print $3}' notify-wait.err)

systemctl --user stop "$notify_unit"
rc=0; wait "$r1" || rc=$?; r1=''
test "$rc" = 1
grep -F 'unknown' notify-run.err >/dev/null
grep -F "cede inspect $notify_run_id" notify-run.err >/dev/null
grep -F 'Do not retry automatically.' notify-run.err >/dev/null
if grep -Fi 'Nothing started' notify-run.err; then exit 1; fi
kill -0 "$notify_run_pid"

rc=0; wait "$r2" || rc=$?; r2=''
test "$rc" = 1
grep -F 'The service is stopping. Nothing started.' notify-wait.err >/dev/null
test ! -e "$notify_state/wait-unexpected"
XDG_STATE_HOME="$notify_state" "$bin" inspect "$notify_wait_id" --json |
  jq -e '.outcome == {kind:"deferred", reason:"aborted"} and .wait.resolution == "aborted"' >/dev/null
XDG_STATE_HOME="$notify_state" "$bin" status --json | jq -e --arg id "$notify_run_id" '
  .service_state == "stopped" and any(.workloads[]; .id == $id and .state == "unknown")
' >/dev/null

# Restart the transient service and confirm the surviving job is adopted and counted.
start_notify_unit
XDG_STATE_HOME="$notify_state" "$bin" status --json | jq -e --arg id "$notify_run_id" '
  .service_state == "running"
  and .total_reserved_bytes == 83886080
  and any(.workloads[]; .id == $id and .state == "running" and .stale == false)
' >/dev/null
rc=0
caller_scope -- env "XDG_STATE_HOME=$notify_state" "CEDE_TEST_HOST_READINGS=$quiet_host" \
  "$bin" run --service --need-mib 80 -- touch "$notify_state/compete-unexpected" 2>notify-comp.err || rc=$?
test "$rc" = 75
test ! -e "$notify_state/compete-unexpected"
XDG_STATE_HOME="$notify_state" "$bin" inspect "$(awk '/^cede: receipt / {print $3}' notify-comp.err)" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .memory.reserved_bytes == 83886080' >/dev/null

touch "$notify_state/run-release"
notify_adopted_done() {
  XDG_STATE_HOME="$notify_state" "$bin" status --json | jq -e '.total_reserved_bytes == 0' >/dev/null
}
wait_for notify_adopted_done
caller_scope -- env "XDG_STATE_HOME=$notify_state" "CEDE_TEST_HOST_READINGS=$quiet_host" \
  "$bin" run --service --need-mib 80 -- true 2>notify-after.err
systemctl --user stop "$notify_unit"
notify_unit=''
systemctl --user stop "${notify_slice%.slice}-cedejobs.slice" 2>/dev/null || true
systemctl --user revert "${notify_slice%.slice}-cedejobs.slice" 2>/dev/null || true
systemctl --user stop "$notify_slice"
systemctl --user revert "$notify_slice"
notify_slice=''
echo 'PASS: transient Type=notify user service handled start, SIGTERM, waiting refusal, restart, and memory adoption'

# Emergency memory guard: status/doctor reporting, pause & resume with intact output,
# stop newest & keep oldest with receipt, cancel while paused, guard SIGKILL recovery,
# and service SIGKILL + adoption thaw recovery.
guard_pid_of() {
  python3 - "$1" <<'PYEOF'
import pathlib, sys
ppid = sys.argv[1]
for p in pathlib.Path("/proc").iterdir():
    if not p.name.isdigit():
        continue
    try:
        stat = (p / "stat").read_text(errors="replace")
        after = stat[stat.rfind(")") + 2:].split()
        if after[1] == ppid and b"__guard" in (p / "cmdline").read_bytes():
            print(p.name)
            sys.exit(0)
    except OSError:
        pass
sys.exit(1)
PYEOF
}

pgrp_of() {
  awk '{sub(/^.*\) /, ""); print $3}' "/proc/$1/stat"
}

assert_no_frozen_scopes() {
  local f cg freeze
  for f in "$state"/cede/*.json; do
    [[ -f $f ]] || continue
    cg=$(jq -r '.boundary.cgroup // empty' "$f" 2>/dev/null) || continue
    if [[ -n $cg && -r "/sys/fs/cgroup$cg/cgroup.freeze" ]]; then
      freeze=$(<"/sys/fs/cgroup$cg/cgroup.freeze")
      if [[ "$freeze" != "0" ]]; then
        echo "FAIL: scope $cg was left frozen (cgroup.freeze=$freeze)" >&2
        return 1
      fi
    fi
  done
}

cat >"$state/guard-tick.py" <<'PYEOF'
import pathlib, signal, sys, time
mb = int(sys.argv[1])
ticks_path = pathlib.Path(sys.argv[2])
rel_path = pathlib.Path(sys.argv[3])
done_path = pathlib.Path(sys.argv[4])
ignore_int = sys.argv[5] == "ignore_int"
label = sys.argv[6]
if ignore_int:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
buf = bytearray(mb * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
if label:
    print("before", flush=True)
n = 0
while not rel_path.exists():
    n += 1
    # Replace the file in one step. A pause after a truncate would leave it empty.
    next_path = ticks_path.with_suffix(".next")
    next_path.write_text(f"{n}\n")
    next_path.replace(ticks_path)
    time.sleep(0.02)
if label:
    print(label, flush=True)
done_path.touch()
PYEOF

wait_ticks_started() {
  local f="$1"
  ticks_started_check() {
    [[ -s "$f" ]] && [[ "$(<"$f")" -ge 3 ]]
  }
  wait_for ticks_started_check
}

assert_stopped_progress() {
  local f="$1" t1 t2
  sleep 0.08
  t1=$(<"$f")
  sleep 0.4
  t2=$(<"$f")
  test -n "$t1" && test "$t1" = "$t2"
}

assert_advancing() {
  local f="$1" id="$2" base cur inspection cg freeze=unavailable
  base=$(<"$f")
  ticks_advancing_check() {
    cur=$(<"$f")
    [[ -n "$cur" && "$cur" -gt "$base" ]]
  }
  if (wait_for ticks_advancing_check); then return; fi
  printf 'Job %s did not advance past tick %s in %s.\n' "$id" "$base" "$f" >&2
  if inspection=$(timeout 5 "$bin" inspect "$id" --json); then
    jq -c '{outcome, termination, view: (.view | {state, pid, paused})}' <<<"$inspection" >&2
    cg=$(jq -r '.boundary.cgroup // empty' <<<"$inspection")
    if [[ -n $cg ]]; then
      freeze=$(cat "/sys/fs/cgroup$cg/cgroup.freeze" 2>/dev/null) || freeze=unavailable
    fi
  fi
  printf 'cgroup.freeze=%s\n' "$freeze" >&2
  timeout 5 "$bin" status --json | jq -c '{service_state, guard}' >&2 || true
  exit 1
}

guard_host="$state/guard-host.json"
set_guard_host() {
  if [[ $# == 2 ]]; then
    jq -c --arg marker "$2" '.guard_stop_marker = $marker' <<<"$1" >"$guard_host.tmp"
  else
    printf '%s\n' "$1" >"$guard_host.tmp"
  fi
  mv "$guard_host.tmp" "$guard_host"
}
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
export CEDE_TEST_HOST_READINGS="$guard_host"

# Guard refuses any path that is not a Cede job scope, silently ignores an already-ended scope, and answers remove with removed.
printf 'add 11111111-1111-4111-8111-111111111111 /user.slice\nremove 11111111-1111-4111-8111-111111111111\n' | "$bin" __guard >guard-reject.out
grep -F 'ready locked=' guard-reject.out >/dev/null
grep -F 'error Rejected non-job cgroup path.' guard-reject.out >/dev/null
grep -F 'removed 11111111-1111-4111-8111-111111111111' guard-reject.out >/dev/null
ended_scope="/user.slice/user-$(id -u).slice/user@$(id -u).service/app.slice/cede-22222222-2222-4222-8222-222222222222.scope"
printf 'add 22222222-2222-4222-8222-222222222222 %s\nremove 22222222-2222-4222-8222-222222222222\n' "$ended_scope" | timeout 5 "$bin" __guard >guard-ended.out
grep -F 'ready locked=' guard-ended.out >/dev/null
if grep -F 'error ' guard-ended.out; then exit 1; fi
grep -F 'removed 22222222-2222-4222-8222-222222222222' guard-ended.out >/dev/null

# When memlock fails (ulimit -l 0), the guard still runs and status/doctor report unlocked.
: >owner.log
(cd / && ulimit -l 0 && exec "$bin" serve) >owner.log 2>&1 &
owner=$!
wait_for grep -q 'ready' owner.log
"$bin" status --json | jq -e '.guard.running == true and .guard.locked == false and .guard.detail == null and (.guard.lock_detail | contains("LimitMEMLOCK"))' >/dev/null
"$bin" doctor --json | jq -e '.guard.running == true and .guard.locked == false and .guard.detail == null and (.guard.lock_detail | contains("LimitMEMLOCK"))' >/dev/null
"$bin" status | grep -F 'memory is not locked' >/dev/null
"$bin" doctor | grep -F 'memory is not locked' | grep -F 'page faults' | grep -F 'LimitMEMLOCK' >/dev/null
kill_owner

# Unreadable PSI makes the guard say it cannot act in status and doctor.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":{"error":"PSI disabled"},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" status --json | jq -e '.guard.running == true and (.guard.detail | contains("cannot act"))' >/dev/null
"$bin" doctor --json | jq -e '.guard.running == true and (.guard.detail | contains("cannot act"))' >/dev/null
kill_owner

set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" status --json | jq -e '.guard.running == true and (.guard.locked | type == "boolean")' >/dev/null
"$bin" doctor --json | jq -e '.guard.running == true and (.guard.locked | type == "boolean")' >/dev/null

# 1. Pause and resume: prove the command stops making progress while paused, holds new work,
# carries on after resume with stdout intact, and records pause counts in the guard field.
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-pr.ticks" "$state/guard-pr-release" "$state/guard-pr-done" normal after >guard-pr.out 2>guard-pr.err &
r1=$!
wait_ticks_started "$state/guard-pr.ticks"
wait_for grep -q '^cede: receipt ' guard-pr.err
pr_id=$(awk '/^cede: receipt / {print $3}' guard-pr.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
pr_paused() {
  "$bin" status --json | jq -e --arg id "$pr_id" 'any(.workloads[]; .id == $id and .state == "running" and .paused == true) and any(.holds[]; .kind == "memory_guard")' >/dev/null
}
wait_for pr_paused
assert_stopped_progress "$state/guard-pr.ticks"
"$bin" inspect "$pr_id" --json | jq -e '.view.state == "running" and .view.paused == true' >/dev/null
"$bin" explain "$pr_id" --json | jq -e '.state == "running" and .paused == true' >/dev/null
"$bin" status >guard-status.txt
grep -F 'memory guard paused this job' guard-status.txt >/dev/null
grep -F 'memory guard paused running jobs' guard-status.txt >/dev/null
if grep -F 'Running jobs carry on.' guard-status.txt >/dev/null; then exit 1; fi
"$bin" inspect "$pr_id" | grep -F 'memory guard paused this job' >/dev/null
"$bin" explain "$pr_id" | grep -F 'memory guard paused it' >/dev/null
wait_for grep -Fxq 'cede: Paused this job because the PC is short of memory. It will carry on by itself.' guard-pr.err

# While paused, new non-waiting work is held (exit 75) and waiting work queues until resume.
rc=0
"$bin" run --service --need-mib 4 -- touch "$state/guard-unexpected" 2>guard-held.err || rc=$?
test "$rc" = 75
test ! -e "$state/guard-unexpected"
held_id=$(awk '/^cede: receipt / {print $3}' guard-held.err)
"$bin" inspect "$held_id" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .hold == {kind:"memory_guard"}' >/dev/null

"$bin" run --service --need-mib 4 --wait 15s -- touch "$state/guard-wait-ran" 2>guard-wait.err &
r2=$!
wait_for grep -q 'paused jobs to resume' guard-wait.err
test ! -e "$state/guard-wait-ran"

# Drop stall below 5%; job resumes after 3 s of calm, makes progress again, and queued job starts.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
pr_resumed() {
  grep -Fx 'cede: Resumed.' guard-pr.err >/dev/null
}
wait_for pr_resumed
assert_advancing "$state/guard-pr.ticks" "$pr_id"
wait "$r2"
r2=''
test -e "$state/guard-wait-ran"
touch "$state/guard-pr-release"
wait_for test -e "$state/guard-pr-done"
wait "$r1"
r1=''
printf 'before\nafter\n' | cmp - guard-pr.out
"$bin" inspect "$pr_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .termination == null and .guard.stopped == false and .guard.pause_count == 1 and .guard.pause_total_ms >= 2000' >/dev/null
assert_no_frozen_scopes
echo 'PASS: guard froze progress, held new starts, resumed with stdout intact, and wrote guard receipt'

# 2. Stop the newest and keep the oldest, and verify the stopped job's receipt and exit 137.
# Restart the service so the previous test's thaw does not trigger relapse backoff.
kill_owner
start
"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-old.ticks" "$state/guard-old-release" "$state/guard-old-done" normal oldest-ok >guard-old.out 2>guard-old.err &
r1=$!
wait_ticks_started "$state/guard-old.ticks"
wait_for grep -q '^cede: receipt ' guard-old.err
old_id=$(awk '/^cede: receipt / {print $3}' guard-old.err)

"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-new.ticks" "$state/guard-new-release" "$state/guard-new-done" normal newest-should-stop >guard-new.out 2>guard-new.err &
r2=$!
wait_ticks_started "$state/guard-new.ticks"
wait_for grep -q '^cede: receipt ' guard-new.err
new_id=$(awk '/^cede: receipt / {print $3}' guard-new.err)

# The first stop ends the synthetic stall, even if the client is slow to report its exit.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":2097152,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}' "$state/guard-new-stopped"
rc=0
wait "$r2" || rc=$?
r2=''
test "$rc" = 137
wait_for grep -Fxsq "$new_id" "$state/guard-new-stopped"
grep -Fx 'cede: The memory guard sent SIGKILL to this job because the PC was still short of memory after pausing it. Files may have changed. Check what changed, then run it again when the PC is less busy.' guard-new.err >/dev/null
"$bin" inspect "$new_id" --json | jq -e '.schema == 3 and .service == true and .outcome == {kind:"signaled", signal:9} and .termination == null and .guard.stopped == true and .guard.pause_count >= 1 and .guard.pause_total_ms >= 2000' >/dev/null
"$bin" explain "$new_id" --json | jq -e '.termination == null and .guard.stopped == true and .guard.pause_count >= 1' >/dev/null
"$bin" explain "$new_id" | grep -F 'short of memory after pausing it' >/dev/null

# Oldest survives, resumes once stall clears, and finishes cleanly.
old_resumed() {
  grep -Fx 'cede: Resumed.' guard-old.err >/dev/null
}
wait_for old_resumed
assert_advancing "$state/guard-old.ticks" "$old_id"
touch "$state/guard-old-release"
wait_for test -e "$state/guard-old-done"
wait "$r1"
r1=''
printf 'before\noldest-ok\n' | cmp - guard-old.out
"$bin" inspect "$old_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .guard.stopped == false and .guard.pause_count == 1 and .guard.pause_total_ms >= 2000' >/dev/null
assert_no_frozen_scopes
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
echo 'PASS: guard stopped newest job with exit 137 and guard receipt while keeping oldest alive'

# 3. Cancel of a paused job whose SIGTERM handler must finish (under active 25% stall).
cat >"$state/guard-cancel.sh" <<'SH'
#!/bin/sh
trap 'sleep 0.35; touch "$1/guard-cancel-caught"; exit 0' TERM
touch "$1/guard-cancel-ready"
while :; do sleep .05; done
SH
"$bin" run --service --need-mib 4 -- sh "$state/guard-cancel.sh" "$state" 2>guard-cancel.err &
r1=$!
wait_for test -e "$state/guard-cancel-ready"
wait_for grep -q '^cede: receipt ' guard-cancel.err
gc_id=$(awk '/^cede: receipt / {print $3}' guard-cancel.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":1,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
gc_paused() {
  "$bin" status --json | jq -e --arg id "$gc_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for gc_paused
"$bin" cancel "$gc_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
wait_for test -e "$state/guard-cancel-caught"
wait "$r1"
r1=''
"$bin" inspect "$gc_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .termination == {cause:"owner_cancel"} and .guard.stopped == false and .guard.pause_count == 1' >/dev/null
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_no_frozen_scopes
echo 'PASS: cancelling a paused job let its SIGTERM handler finish without refreezing or guard kill'

# 4. Guard killed with SIGKILL while jobs are paused: service thaws all jobs and restarts guard.
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-kill-1.ticks" "$state/guard-kill-rel-1" "$state/guard-kill-done-1" normal '' 2>guard-kill-1.err &
r1=$!
wait_ticks_started "$state/guard-kill-1.ticks"
wait_for grep -q '^cede: receipt ' guard-kill-1.err
gk1_id=$(awk '/^cede: receipt / {print $3}' guard-kill-1.err)

"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-kill-2.ticks" "$state/guard-kill-rel-2" "$state/guard-kill-done-2" normal '' 2>guard-kill-2.err &
r2=$!
wait_ticks_started "$state/guard-kill-2.ticks"
wait_for grep -q '^cede: receipt ' guard-kill-2.err
gk2_id=$(awk '/^cede: receipt / {print $3}' guard-kill-2.err)

set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
gk_paused() {
  "$bin" status --json | jq -e --arg a "$gk1_id" --arg b "$gk2_id" 'any(.workloads[]; .id == $a and .paused == true) and any(.workloads[]; .id == $b and .paused == true)' >/dev/null
}
wait_for gk_paused
assert_stopped_progress "$state/guard-kill-1.ticks"
assert_stopped_progress "$state/guard-kill-2.ticks"
old_guard_pid=$(guard_pid_of "$owner")
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
touch "$state/guard-kill-rel-1" "$state/guard-kill-rel-2"
kill -KILL "$old_guard_pid"
wait_for test -e "$state/guard-kill-done-1"
wait_for test -e "$state/guard-kill-done-2"
wait "$r1"
r1=''
wait "$r2"
r2=''
grep -Fx 'cede: Resumed.' guard-kill-1.err >/dev/null
grep -Fx 'cede: Resumed.' guard-kill-2.err >/dev/null
guard_restarted() {
  local new_pid
  new_pid=$(guard_pid_of "$owner" 2>/dev/null) || return 1
  test "$new_pid" != "$old_guard_pid"
  "$bin" status --json | jq -e '.guard.running == true' >/dev/null
}
wait_for guard_restarted
assert_no_frozen_scopes
echo 'PASS: killing the guard with SIGKILL thawed all paused jobs and restarted the guard'

# 5. Guard killed between cgroup.kill and the stopped message: service still thaws every scope.
kill_owner
start
"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-km-old.ticks" "$state/guard-km-old-rel" "$state/guard-km-old-done" normal km-old-ok >guard-km-old.out 2>guard-km-old.err &
r1=$!
wait_ticks_started "$state/guard-km-old.ticks"
wait_for grep -q '^cede: receipt ' guard-km-old.err
km_old_id=$(awk '/^cede: receipt / {print $3}' guard-km-old.err)

"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-km-new.ticks" "$state/guard-km-new-rel" "$state/guard-km-new-done" normal km-new-dead >guard-km-new.out 2>guard-km-new.err &
r2=$!
wait_ticks_started "$state/guard-km-new.ticks"
wait_for grep -q '^cede: receipt ' guard-km-new.err
km_new_id=$(awk '/^cede: receipt / {print $3}' guard-km-new.err)
km_gpid=$(guard_pid_of "$owner")

# The replacement guard reads the same fixture. The stop marker tells it pressure has ended.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":2097152,"guard_kill_self_after_kill":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}' "$state/guard-km-stopped"
rc=0
wait "$r2" || rc=$?
r2=''
test "$rc" = 137
wait_for grep -Fxsq "$km_new_id" "$state/guard-km-stopped"
"$bin" inspect "$km_new_id" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .guard == null' >/dev/null
km_restarted() {
  local new_pid
  new_pid=$(guard_pid_of "$owner" 2>/dev/null) || return 1
  test "$new_pid" != "$km_gpid"
}
wait_for km_restarted
assert_advancing "$state/guard-km-old.ticks" "$km_old_id"
touch "$state/guard-km-old-rel"
wait_for test -e "$state/guard-km-old-done"
wait "$r1"
r1=''
printf 'before\nkm-old-ok\n' | cmp - guard-km-old.out
assert_no_frozen_scopes
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
echo 'PASS: guard killed between cgroup.kill and stopped message left nothing frozen'

# 6. Readings lost during a pause: after 1 s guard thaws job, status/doctor say it cannot act,
# and recovery restores guarding when readings return.
kill_owner
start
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-psi.ticks" "$state/guard-psi-rel" "$state/guard-psi-done" normal '' 2>guard-psi.err &
r1=$!
wait_ticks_started "$state/guard-psi.ticks"
wait_for grep -q '^cede: receipt ' guard-psi.err
psi_id=$(awk '/^cede: receipt / {print $3}' guard-psi.err)

set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
psi_paused() {
  "$bin" status --json | jq -e --arg id "$psi_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for psi_paused
assert_stopped_progress "$state/guard-psi.ticks"

# Lose PSI readings while paused: must thaw after ~1 s and report guard cannot act.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":{"error":"PSI read failed"},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
psi_thawed() {
  "$bin" status --json | jq -e --arg id "$psi_id" 'any(.workloads[]; .id == $id and (.paused // false) == false) and (.guard.detail | contains("cannot act"))' >/dev/null
}
wait_for psi_thawed
"$bin" doctor --json | jq -e '.guard.running == true and (.guard.detail | contains("cannot act"))' >/dev/null
assert_advancing "$state/guard-psi.ticks" "$psi_id"

# Readings return: warning clears and guard pauses the job again on high stall.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
psi_recovered() {
  "$bin" status --json | jq -e '.guard.running == true and .guard.detail == null' >/dev/null
}
wait_for psi_recovered
"$bin" doctor --json | jq -e '.guard.running == true and .guard.detail == null' >/dev/null
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
wait_for psi_paused
assert_stopped_progress "$state/guard-psi.ticks"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
psi_resumed_twice() {
  test "$(grep -Fxc 'cede: Resumed.' guard-psi.err)" -ge 2
}
wait_for psi_resumed_twice
touch "$state/guard-psi-rel"
wait_for test -e "$state/guard-psi-done"
wait "$r1"
r1=''
"$bin" inspect "$psi_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .guard.pause_count == 2' >/dev/null
assert_no_frozen_scopes
echo 'PASS: losing PSI readings during a pause thawed jobs after 1 s, reported it, and recovered'

# 7. Service killed with SIGKILL while jobs are paused, plus adoption thaw, adopted pause-only,
# and direct cede run never guarded on adoption.
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-sk-1.ticks" "$state/guard-sk-rel-1" "$state/guard-sk-done-1" normal '' 2>guard-sk-1.err &
r1=$!
wait_ticks_started "$state/guard-sk-1.ticks"
wait_for grep -q '^cede: receipt ' guard-sk-1.err
sk1_id=$(awk '/^cede: receipt / {print $3}' guard-sk-1.err)

"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-sk-2.ticks" "$state/guard-sk-rel-2" "$state/guard-sk-done-2" normal '' 2>guard-sk-2.err &
r2=$!
wait_ticks_started "$state/guard-sk-2.ticks"
wait_for grep -q '^cede: receipt ' guard-sk-2.err
sk2_id=$(awk '/^cede: receipt / {print $3}' guard-sk-2.err)

set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sk_paused() {
  "$bin" status --json | jq -e --arg a "$sk1_id" --arg b "$sk2_id" 'any(.workloads[]; .id == $a and .paused == true) and any(.workloads[]; .id == $b and .paused == true)' >/dev/null
}
wait_for sk_paused
touch "$state/guard-sk-rel-1" "$state/guard-sk-rel-2"
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
owner=''
wait_for test -e "$state/guard-sk-done-1"
wait_for test -e "$state/guard-sk-done-2"
wait "$r1" 2>/dev/null || true
r1=''
wait "$r2" 2>/dev/null || true
r2=''
assert_no_frozen_scopes

# Also prove adoption thaws a scope left frozen when both guard and service die together,
# and that an adopted service job may be paused but never stopped.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-adopt.ticks" "$state/guard-adopt-rel" "$state/guard-adopt-done" normal '' 2>guard-adopt.err &
r1=$!
wait_ticks_started "$state/guard-adopt.ticks"
wait_for grep -q '^cede: receipt ' guard-adopt.err
ad_id=$(awk '/^cede: receipt / {print $3}' guard-adopt.err)
ad_cg=$("$bin" inspect "$ad_id" --json | jq -r '.boundary.cgroup')
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
ad_paused() {
  "$bin" status --json | jq -e --arg id "$ad_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
ad_gpid=$(guard_pid_of "$owner")
# On a busy PC the guard can resume the job for a moment, for example after a late
# reading. Stop both processes while the job is really frozen.
for _ in {1..50}; do
  wait_for ad_paused
  kill -STOP "$ad_gpid" "$owner"
  if test "$(<"/sys/fs/cgroup$ad_cg/cgroup.freeze")" = 1; then break; fi
  kill -CONT "$ad_gpid" "$owner"
done
kill -KILL "$ad_gpid"
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
owner=''
wait "$r1" 2>/dev/null || true
r1=''
test "$(<"/sys/fs/cgroup$ad_cg/cgroup.freeze")" = 1
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
assert_advancing "$state/guard-adopt.ticks" "$ad_id"
# Adopted service job (unknown parent) may pause under pressure but must never be stopped.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":1048576,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
wait_for ad_paused
assert_stopped_progress "$state/guard-adopt.ticks"
sleep 3.4
"$bin" status --json | jq -e --arg id "$ad_id" 'any(.workloads[]; .id == $id and .state == "running" and .paused == true)' >/dev/null
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_advancing "$state/guard-adopt.ticks" "$ad_id"
touch "$state/guard-adopt-rel"
wait_for test -e "$state/guard-adopt-done"
wait_for adopted_released "$ad_id"
assert_no_frozen_scopes

# Main exit while an adopted job is paused by the memory guard must clear the
# guard hold right away so new work is not blocked during the teardown grace period.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 8 -- sh -c '
  sh -c "trap \"\" TERM; echo \$\$ >\"$1/guard-adexit-child.pid\"; exec sleep 300" _ "$1" &
  echo "$$" >"$1/guard-adexit-main.pid"
  while ! test -f "$1/guard-adexit-rel"; do sleep .01; done
' _ "$state" 2>guard-adexit.err &
r1=$!
wait_for test -s guard-adexit-main.pid
wait_for test -s guard-adexit-child.pid
wait_for grep -q '^cede: receipt ' guard-adexit.err
adexit_id=$(awk '/^cede: receipt / {print $3}' guard-adexit.err)
# The parent of the command is paused with it, so the job counts as ended only
# when that parent is gone.
adexit_main=$(jq -r .process.pid "cede/$adexit_id.json")
adexit_child=$(<guard-adexit-child.pid)
kill_owner
wait "$r1" 2>/dev/null || true
r1=''
start
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":1048576,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
adexit_paused() {
  "$bin" status --json | jq -e --arg id "$adexit_id" '
    any((.holds // [])[]; .kind == "memory_guard")
    and any(.workloads[]; .id == $id and .paused == true)
  ' >/dev/null
}
wait_for adexit_paused
# Paused adopted job survives while its main process is alive.
sleep 0.3
kill -0 "$adexit_main"
# Keep guard stall pressure high while killing the main process so only the
# owner teardown path clears the guard hold during the 2 s grace period.
kill -KILL "$adexit_main"
adexit_hold_cleared() {
  "$bin" status --json | jq -e --arg id "$adexit_id" '
    (any((.holds // [])[]; .kind == "memory_guard") | not)
    and (any(.workloads[]; .id == $id and .paused == true) | not)
  ' >/dev/null
}
wait_for adexit_hold_cleared
"$bin" run --service --need-mib 4 -- true 2>guard-adexit-new.err
wait_for adopted_released "$adexit_id"
assert_dead "$adexit_child" "paused adopted leftover child"
"$bin" inspect "$adexit_id" --json | jq -e '
  .outcome == {kind:"uncollected"}
  and .termination == null
  and (.stopped_on_disconnect // false) == false
' >/dev/null
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_no_frozen_scopes
rm -f "cede/$adexit_id.json" guard-adexit-main.pid guard-adexit-child.pid

# A direct `cede run --limit-mib` adopted after crash must never be guarded.
kill_owner
"$bin" run --need-mib 4 --limit-mib 64 -- python3 "$state/guard-tick.py" 1 "$state/guard-addir.ticks" "$state/guard-addir-rel" "$state/guard-addir-done" normal '' 2>guard-addir.err &
r1=$!
wait_ticks_started "$state/guard-addir.ticks"
wait_for grep -q '^cede: receipt ' guard-addir.err
addir_id=$(awk '/^cede: receipt / {print $3}' guard-addir.err)
kill -KILL "$r1"
wait "$r1" 2>/dev/null || true
r1=''
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_min_stop_bytes":1,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" status --json | jq -e --arg id "$addir_id" 'any(.workloads[]; .id == $id and .state == "running")' >/dev/null
sleep 0.5
"$bin" status --json | jq -e --arg id "$addir_id" 'any(.workloads[]; .id == $id and (.paused // false) == false)' >/dev/null
assert_advancing "$state/guard-addir.ticks" "$addir_id"
touch "$state/guard-addir-rel"
wait_for test -e "$state/guard-addir-done"
wait_for adopted_released "$addir_id"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_no_frozen_scopes
echo 'PASS: service SIGKILL, adoption thaw, pause-only adopted service job, and unguarded direct run'

# 8. Ctrl-C (SIGINT) to the foreground process group while a job that ignores SIGINT is paused.
kill_owner
: >owner.log
python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.chdir("/"); os.setsid(); os.execv(sys.argv[1], sys.argv[1:])' "$bin" serve >owner.log 2>&1 &
owner=$!
wait_for grep -q 'ready' owner.log
fg_pgid=$(pgrp_of "$owner")
int_gpid=$(guard_pid_of "$owner")
int_gpgrp=$(pgrp_of "$int_gpid")
test "$int_gpgrp" = "$int_gpid"
test "$int_gpgrp" != "$fg_pgid"

"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-int.ticks" "$state/guard-int-rel" "$state/guard-int-done" ignore_int '' 2>guard-int.err &
r1=$!
wait_ticks_started "$state/guard-int.ticks"
wait_for grep -q '^cede: receipt ' guard-int.err
int_id=$(awk '/^cede: receipt / {print $3}' guard-int.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
int_paused() {
  "$bin" status --json | jq -e --arg id "$int_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for int_paused
assert_stopped_progress "$state/guard-int.ticks"
touch "$state/guard-int-rel"
kill -INT -- "-$fg_pgid"
wait "$owner" 2>/dev/null || true
owner=''
wait_for test -e "$state/guard-int-done"
wait "$r1" 2>/dev/null || true
r1=''
int_guard_gone() {
  ! kill -0 "$int_gpid" 2>/dev/null
}
wait_for int_guard_gone
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_no_frozen_scopes

# Clean SIGTERM service stop while a job is paused also thaws the job so it keeps running.
start
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-term.ticks" "$state/guard-term-rel" "$state/guard-term-done" normal '' 2>guard-term.err &
r1=$!
wait_ticks_started "$state/guard-term.ticks"
wait_for grep -q '^cede: receipt ' guard-term.err
gt_id=$(awk '/^cede: receipt / {print $3}' guard-term.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
gt_paused() {
  "$bin" status --json | jq -e --arg id "$gt_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for gt_paused
touch "$state/guard-term-rel"
kill -TERM "$owner"
wait "$owner"
owner=''
wait_for test -e "$state/guard-term-done"
wait "$r1" 2>/dev/null || true
r1=''
assert_no_frozen_scopes
echo 'PASS: Ctrl-C to foreground process group and SIGTERM service stop thawed paused jobs'

# 9. Hung guard (removed timeout > 1 s): service warns once on stderr with job ID, thaws scope,
# completes cancel, and leaves the unknown guard field out of the saved receipt.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-to.ticks" "$state/guard-to-rel" "$state/guard-to-done" normal '' 2>guard-to.err &
r1=$!
wait_ticks_started "$state/guard-to.ticks"
wait_for grep -q '^cede: receipt ' guard-to.err
to_id=$(awk '/^cede: receipt / {print $3}' guard-to.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
to_paused() {
  "$bin" status --json | jq -e --arg id "$to_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for to_paused
to_gpid=$(guard_pid_of "$owner")
kill -STOP "$to_gpid"
"$bin" cancel "$to_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
rc=0
wait "$r1" || rc=$?
r1=''
test "$rc" = 143
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
kill -CONT "$to_gpid" 2>/dev/null || true
to_gpid=''
test "$(grep -Fc "cede: The memory guard did not confirm removing job $to_id within 1 s." owner.log)" = 1
"$bin" inspect "$to_id" --json | jq -e '.outcome == {kind:"signaled", signal:15} and .termination == {cause:"owner_cancel"} and .guard == null' >/dev/null
kill_owner
assert_no_frozen_scopes
echo 'PASS: removed timeout warned once on stderr, thawed job, and omitted unknown guard receipt field'

# 9b. A full unread stderr pipe on cede serve must not block saving a job's receipt
# when guard removal times out and tries to print its stderr warning.
python3 - "$bin" "$guard_host" <<'PYEOF'
import fcntl, json, os, pathlib, signal, subprocess, sys, tempfile, time
cede_bin, host_path = sys.argv[1], sys.argv[2]
with tempfile.TemporaryDirectory() as tmp:
    env = {**os.environ, "XDG_STATE_HOME": tmp, "CEDE_TEST_HOST_READINGS": host_path}
    r, w = os.pipe()
    svc = subprocess.Popen([cede_bin, "serve"], cwd="/", env=env, stdout=subprocess.DEVNULL, stderr=w)
    gpid = None
    try:
        for _ in range(500):
            st = subprocess.run([cede_bin, "status", "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            if st.returncode == 0 and json.loads(st.stdout).get("service_state") == "running": break
            time.sleep(0.02)
        else: raise AssertionError("service did not become ready")
        flags = fcntl.fcntl(w, fcntl.F_GETFL)
        fcntl.fcntl(w, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            while True: os.write(w, b"x" * 4096)
        except BlockingIOError: pass
        fcntl.fcntl(w, fcntl.F_SETFL, flags); os.close(w); w = -1
        for p in pathlib.Path("/proc").iterdir():
            if p.name.isdigit():
                try:
                    s = (p / "stat").read_text(errors="replace")
                    if s[s.rfind(")") + 2:].split()[1] == str(svc.pid) and b"__guard" in (p / "cmdline").read_bytes():
                        gpid = int(p.name); break
                except OSError: pass
        assert gpid is not None
        os.kill(gpid, signal.SIGSTOP)
        run = subprocess.run([cede_bin, "run", "--service", "--need-mib", "1", "--", "true"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=6)
        assert run.returncode == 0, (run.returncode, run.stderr)
        rid = next(l.split()[2] for l in run.stderr.decode().splitlines() if l.startswith("cede: receipt "))
        insp = subprocess.run([cede_bin, "inspect", rid, "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        assert insp.returncode == 0 and json.loads(insp.stdout)["outcome"] == {"kind": "exited", "code": 0}
        fdinfo = dict(line.split(":\t", 1) for line in pathlib.Path(f"/proc/{svc.pid}/fdinfo/2").read_text().splitlines() if ":\t" in line)
        assert (int(fdinfo["flags"], 8) & os.O_NONBLOCK) == 0, fdinfo["flags"]
    finally:
        if gpid is not None:
            try: os.kill(gpid, signal.SIGCONT)
            except ProcessLookupError: pass
        if w >= 0: os.close(w)
        os.close(r); svc.terminate()
        try: svc.wait(timeout=5)
        except subprocess.TimeoutExpired: svc.kill(); svc.wait(timeout=5)
PYEOF
echo 'PASS: full unread stderr pipe did not hold up receipt on guard removal timeout'

# 10. Above the 15% host memory reserve, the guard uses the 5 s window at the
# same 20% threshold: a 1 s 25% burst averaged to 4% over 5 s does not pause, a
# sustained 25% over 5 s pauses but never stops a job, a 1 s dip to 0% while the
# 5 s window stays at 22% does not resume early, and once both drop below 5% the
# job resumes cleanly.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_stall_5s_pct":0,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
start
"$bin" run --service --need-mib 4 -- python3 "$state/guard-tick.py" 1 "$state/guard-above.ticks" "$state/guard-above-rel" "$state/guard-above-done" normal above-ok >guard-above.out 2>guard-above.err &
r1=$!
wait_ticks_started "$state/guard-above.ticks"
wait_for grep -q '^cede: receipt ' guard-above.err
above_id=$(awk '/^cede: receipt / {print $3}' guard-above.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_stall_5s_pct":4,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sleep 0.5
"$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and (.paused // false) == false)' >/dev/null
assert_advancing "$state/guard-above.ticks" "$above_id"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_stall_5s_pct":25,"guard_mem_low":false,"guard_min_stop_bytes":1,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
above_paused() {
  "$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for above_paused
assert_stopped_progress "$state/guard-above.ticks"
# The PC has memory left, so stopping a job would not help.
sleep 4
above_paused
# A 1 s dip to 0% while the 5 s window stays >= 20% must not resume after 3 s.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_stall_5s_pct":22,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sleep 3.3
"$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
assert_stopped_progress "$state/guard-above.ticks"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_stall_5s_pct":0,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
above_resumed() {
  grep -Fx 'cede: Resumed.' guard-above.err >/dev/null
}
wait_for above_resumed
assert_advancing "$state/guard-above.ticks" "$above_id"
touch "$state/guard-above-rel"
wait_for test -e "$state/guard-above-done"
wait "$r1"
r1=''
"$bin" inspect "$above_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .guard.stopped == false and .guard.pause_count == 1' >/dev/null
kill_owner
assert_no_frozen_scopes
export CEDE_TEST_HOST_READINGS="$quiet_host"
echo 'PASS: guard uses 5 s window at 20% above reserve, holds through 1 s dips and stops nothing'

# Service runs keep child SIGPIPE and exit code on a broken pipe; cancel exits
# quietly on broken pipe and reports non-pipe stdout write errors with exit 1.
start
set +e
"$bin" run --service --need-mib 1 -- yes 2>svc-pipe-sig.err | head -1 >svc-pipe-sig.out
svc_sig_rc=${PIPESTATUS[0]}
set -e
test "$svc_sig_rc" = 141
test "$(<svc-pipe-sig.out)" = y
svc_sig_id=$(awk '/^cede: receipt / {print $3}' svc-pipe-sig.err)
"$bin" inspect "$svc_sig_id" --json | jq -e '.outcome == {kind:"signaled", signal:13}' >/dev/null

rc=0
python3 - "$bin" <<'PYEOF' 2>svc-pipe-exit.err || rc=$?
import os, subprocess, sys
r, w = os.pipe()
os.close(r)
p = subprocess.run(
    [sys.argv[1], "run", "--service", "--need-mib", "1", "--", "sh", "-c", 'trap "" PIPE; printf "a\nb\n" 2>/dev/null; exit 42'],
    stdout=w,
)
os.close(w)
sys.exit(p.returncode)
PYEOF
test "$rc" = 42
svc_exit_id=$(awk '/^cede: receipt / {print $3}' svc-pipe-exit.err)
"$bin" inspect "$svc_exit_id" --json | jq -e '.outcome == {kind:"exited", code:42}' >/dev/null

for mode in pipe-text pipe-json full-text full-json; do
  rm -f "cancel-$mode.started" "cancel-$mode.err"
  "$bin" run --service --need-mib 1 -- sh -c "touch 'cancel-$mode.started'; sleep 300" 2>"cancel-$mode.err" &
  client=$!
  wait_for test -e "cancel-$mode.started"
  wait_for grep -q '^cede: receipt ' "cancel-$mode.err"
  cid=$(awk '/^cede: receipt / {print $3}' "cancel-$mode.err")
  cancel_args=("$bin" cancel "$cid")
  case $mode in
    *-json) cancel_args+=(--json) ;;
  esac
  case $mode in
    pipe-*)
      python3 - "${cancel_args[@]}" <<'PYEOF'
import os, subprocess, sys
r, w = os.pipe()
os.close(r)
p = subprocess.run(sys.argv[1:], stdout=w, stderr=subprocess.PIPE)
os.close(w)
assert p.returncode == 0, (p.returncode, p.stderr)
assert p.stderr == b"", p.stderr
PYEOF
      ;;
    full-*)
      rc=0
      "${cancel_args[@]}" >/dev/full 2>"cancel-$mode.cerr" || rc=$?
      test "$rc" = 1
      grep -Fq 'No space left on device' "cancel-$mode.cerr"
      if grep -Fq 'panicked' "cancel-$mode.cerr"; then exit 1; fi
      ;;
  esac
  wait "$client" 2>/dev/null || true
  client=''
done
kill_owner
assert_no_frozen_scopes
echo 'PASS: service run keeps child exit on broken pipe and cancel handles stdout errors'

# --stop-on-disconnect: client TERM, INT, and KILL stop the whole job (with grace
# period and kill for SIGTERM-ignoring work), remove queued requests without
# starting them, thaw and stop guard-paused jobs, work identically for nested
# jobs, never change default behavior without the flag, and keep adopted jobs
# running after a service restart.
start_client_with_int() {
  exec python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])' "$@"
}

wait_pid_gone() {
  local target_pid=$1
  pid_gone_check() { ! kill -0 "$target_pid" 2>/dev/null; }
  wait_for pid_gone_check
}

no_live_workloads() {
  "$bin" status --json | jq -e '
    .total_reserved_bytes == 0
    and ([.workloads[] | select(.state != "unknown")] | length) == 0
  ' >/dev/null
}

start

# 1. TERM, INT, and KILL of the client with --stop-on-disconnect stop the whole job.
for sig in TERM INT KILL; do
  rm -f "disc-$sig.pids" "disc-$sig.err"
  # shellcheck disable=SC2016
  start_client_with_int "$bin" run --service --stop-on-disconnect --need-mib 16 -- \
    sh -c 'sleep 300 & cpid=$!; printf "%s %s\n" "$$" "$cpid" >"$1"; wait' _ "$state/disc-$sig.pids" \
    2>"disc-$sig.err" &
  client=$!
  wait_for test -s "disc-$sig.pids"
  wait_for grep -q '^cede: receipt ' "disc-$sig.err"
  disc_id=$(awk '/^cede: receipt / {print $3}' "disc-$sig.err")
  read -r main_pid child_pid <"disc-$sig.pids"
  kill -0 "$main_pid"
  kill -0 "$child_pid"
  kill "-$sig" "$client"
  wait "$client" 2>/dev/null || true
  client=''
  wait_pid_gone "$main_pid"
  wait_pid_gone "$child_pid"
  disc_done() {
    "$bin" inspect "$disc_id" --json | jq -e '
      .outcome == {kind:"signaled", signal:15}
      and .termination == null
      and .stopped_on_disconnect == true
      and .view.state == "completed"
    ' >/dev/null
  }
  wait_for disc_done
  test "$sig" != INT || grep -F "Disconnected from job $disc_id." "disc-$sig.err" >/dev/null
  "$bin" inspect "$disc_id" | grep -F 'Cede told this job to stop because its client disconnected.' >/dev/null
  if "$bin" inspect "$disc_id" | grep -F 'owner cancelled' >/dev/null; then exit 1; fi
  "$bin" explain "$disc_id" --json | jq -e '.stopped_on_disconnect == true and .termination == null' >/dev/null
  "$bin" explain "$disc_id" | grep -F 'Cede told this job to stop because its client disconnected.' >/dev/null
  wait_for no_live_workloads
done
echo 'PASS: --stop-on-disconnect stopped the whole job on client TERM, INT, and KILL'

# 2. A SIGTERM-ignoring job receives grace then cgroup.kill (signal 9) on disconnect.
rm -f disc-ign.pids disc-ign.err
# shellcheck disable=SC2016
"$bin" run --service --stop-on-disconnect --need-mib 16 -- \
  sh -c 'trap "" TERM; sleep 300 & cpid=$!; printf "%s %s\n" "$$" "$cpid" >"$1"; while :; do sleep 1; done' \
  _ "$state/disc-ign.pids" 2>disc-ign.err &
client=$!
wait_for test -s disc-ign.pids
wait_for grep -q '^cede: receipt ' disc-ign.err
ign_id=$(awk '/^cede: receipt / {print $3}' disc-ign.err)
read -r ign_main ign_child <disc-ign.pids
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
ign_pending() {
  "$bin" explain "$ign_id" --json | jq -e '.state == "cancel_pending" and (.stopped_on_disconnect // false) == false' >/dev/null
}
wait_for ign_pending
"$bin" explain "$ign_id" | grep -F 'Cede is stopping the command or cleaning up what this job left running. Cede is waiting for the host to confirm exit.' >/dev/null
"$bin" cancel "$ign_id" --json | jq -e '.state == "cancel_pending" and .already_pending == true and (.stopped_on_disconnect // false) == false' >/dev/null
"$bin" cancel "$ign_id" | grep -F 'Cede was already stopping or cleaning up' >/dev/null
"$bin" cancel "$ign_id" | grep -F 'No signal was sent by this request.' >/dev/null
wait_pid_gone "$ign_main"
wait_pid_gone "$ign_child"
ign_done() {
  "$bin" inspect "$ign_id" --json | jq -e '
    .outcome == {kind:"signaled", signal:9}
    and .termination == null
    and .stopped_on_disconnect == true
    and .view.state == "completed"
  ' >/dev/null
}
wait_for ign_done
wait_for no_live_workloads
echo 'PASS: --stop-on-disconnect used grace and cgroup.kill for a SIGTERM-ignoring job'

# 3. Queued request with --stop-on-disconnect is removed on disconnect, never
# starts, and unblocks a later waiter behind its bypass barrier.
rm -f disc-q-hold-ready disc-q-hold-rel disc-q-unexpected disc-q-after-ran
# The script must expand inside the job, not here.
# shellcheck disable=SC2016
"$bin" run --service --need-mib 80 -- sh -c '
  touch "$1/disc-q-hold-ready"
  while ! test -f "$1/disc-q-hold-rel"; do sleep .01; done
' _ "$state" 2>disc-q-hold.err &
r1=$!
wait_for test -e disc-q-hold-ready

"$bin" run --service --stop-on-disconnect --need-mib 80 --wait 30s -- \
  touch "$state/disc-q-unexpected" 2>disc-q-wait.err &
client=$!
wait_for grep -q '^cede: queued ' disc-q-wait.err
dq_id=$(awk '/^cede: receipt / {print $3}' disc-q-wait.err)

# Burn dq_id's one bypass with a small job, then queue a second small waiter behind it.
"$bin" run --service --need-mib 16 -- true 2>disc-q-bypass.err
"$bin" run --service --need-mib 16 --wait 20s -- touch "$state/disc-q-after-ran" 2>disc-q-after.err &
r2=$!
wait_for grep -q '^cede: queued ' disc-q-after.err
test ! -e disc-q-after-ran

kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
wait_for test -e disc-q-after-ran
wait "$r2"
r2=''
dq_done() {
  "$bin" inspect "$dq_id" --json | jq -e '
    .outcome == {kind:"cancelled"}
    and .wait.resolution == "cancelled"
    and .termination == null
    and .stopped_on_disconnect == true
    and .view.state == "cancelled"
  ' >/dev/null
}
wait_for dq_done
"$bin" inspect "$dq_id" | grep -F 'Cede removed the queued request because its client disconnected.' >/dev/null
"$bin" explain "$dq_id" | grep -F 'Cede removed the queued request because its client disconnected.' >/dev/null

# Ctrl-C removes a waiting job even without the flag, and a short ID that also
# fits a saved receipt cancels nothing.
start_client_with_int "$bin" run --service --need-mib 80 --wait 30s -- touch "$state/disc-q-unexpected" 2>int-wait.err &
client=$!
wait_for grep -q '^cede: queued ' int-wait.err
int_id=$(awk '/^cede: receipt / {print $3}' int-wait.err)
"$bin" explain "${int_id:0:8}" | grep -F 'If Cede says that it never started, you can send it again with a smaller --need-mib' >/dev/null
int_twin="${int_id:0:8}-0000-4000-8000-000000000000"
cp "$state/cede/$dq_id.json" "$state/cede/$int_twin.json"
if "$bin" cancel "${int_id:0:8}" 2>int-cancel.err; then exit 1; fi
grep -F 'Nothing cancelled.' int-cancel.err >/dev/null
grep -F "$int_id" int-cancel.err | grep -F "$int_twin" >/dev/null
rm "$state/cede/$int_twin.json"
kill -INT "$client"
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 1
grep -Fx 'The command did not start. Cede cancelled the queued request before it started.' int-wait.err >/dev/null
if grep -F 'may still run' int-wait.err; then exit 1; fi
"$bin" inspect "$int_id" --json | jq -e '.outcome == {kind:"cancelled"} and .stopped_on_disconnect == null' >/dev/null
touch disc-q-hold-rel
wait "$r1"
r1=''
test ! -e disc-q-unexpected
wait_for no_live_workloads
echo 'PASS: queued --stop-on-disconnect request was removed on disconnect and never started'

# 4. Without --stop-on-disconnect, client TERM, INT, and KILL leave the job running.
for sig in TERM INT KILL; do
  rm -f "disc-noflag-$sig.pid" disc-noflag-rel "disc-noflag-$sig.err"
  # shellcheck disable=SC2016
  start_client_with_int "$bin" run --service --need-mib 8 -- \
    sh -c 'echo "$$" >"$1"; while ! test -f "$2"; do sleep .01; done; exit 42' \
    _ "$state/disc-noflag-$sig.pid" "$state/disc-noflag-rel" 2>"disc-noflag-$sig.err" &
  client=$!
  wait_for test -s "disc-noflag-$sig.pid"
  wait_for grep -q '^cede: receipt ' "disc-noflag-$sig.err"
  nf_id=$(awk '/^cede: receipt / {print $3}' "disc-noflag-$sig.err")
  nf_pid=$(<"disc-noflag-$sig.pid")
  kill "-$sig" "$client"
  rc=0
  wait "$client" 2>/dev/null || rc=$?
  client=''
  sleep 0.15
  kill -0 "$nf_pid"
  if test "$sig" = INT; then
    test "$rc" = 130
    grep -F "Disconnected from job $nf_id." "disc-noflag-$sig.err" >/dev/null
  fi
  "$bin" inspect "$nf_id" --json | jq -e '.view.state == "running"' >/dev/null
  touch disc-noflag-rel
  nf_done() {
    "$bin" inspect "$nf_id" --json | jq -e '
      .outcome == {kind:"exited", code:42}
      and .termination == null
      and (.stopped_on_disconnect // false) == false
    ' >/dev/null
  }
  wait_for nf_done
  wait_for no_live_workloads
done
echo 'PASS: without --stop-on-disconnect, jobs survived client TERM, INT, and KILL'

# 5. A job paused by the memory guard is thawed and stopped on client disconnect.
export CEDE_TEST_HOST_READINGS="$guard_host"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
kill_owner
start
rm -f disc-guard.ticks disc-guard-rel disc-guard-done disc-guard.err
"$bin" run --service --stop-on-disconnect --need-mib 4 -- \
  python3 "$state/guard-tick.py" 1 "$state/disc-guard.ticks" "$state/disc-guard-rel" "$state/disc-guard-done" normal '' \
  2>disc-guard.err &
client=$!
wait_ticks_started "$state/disc-guard.ticks"
wait_for grep -q '^cede: receipt ' disc-guard.err
dg_id=$(awk '/^cede: receipt / {print $3}' disc-guard.err)
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
dg_paused() {
  "$bin" status --json | jq -e --arg id "$dg_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for dg_paused
assert_stopped_progress "$state/disc-guard.ticks"
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
dg_done() {
  "$bin" inspect "$dg_id" --json | jq -e '
    .outcome == {kind:"signaled", signal:15}
    and .termination == null
    and .stopped_on_disconnect == true
    and .guard.stopped == false
    and .guard.pause_count >= 1
  ' >/dev/null
}
wait_for dg_done
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
wait_for no_live_workloads
assert_no_frozen_scopes
export CEDE_TEST_HOST_READINGS="$quiet_host"
echo 'PASS: --stop-on-disconnect thawed and stopped a guard-paused job with truthful receipt'

# 6. Nested jobs: child with --stop-on-disconnect stops while parent keeps running,
# and parent with --stop-on-disconnect stops its child too.
rm -f disc-nest-p-ready disc-nest-p-rel disc-nest-c.pid disc-nest-c.err disc-nest-p.err
cat >disc-nest-parent.sh <<'SH'
#!/usr/bin/env bash
bin=$1 state=$2
"$bin" run --service --stop-on-disconnect --need-mib 8 -- \
  sh -c 'echo "$$" >"$1"; sleep 300' _ "$state/disc-nest-c.pid" 2>"$state/disc-nest-c.err" &
cpid=$!
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
  if [ -s "$state/disc-nest-c.pid" ] && grep -q '^cede: receipt ' "$state/disc-nest-c.err" 2>/dev/null; then break; fi
  if ! kill -0 "$cpid" 2>/dev/null; then break; fi
  sleep 0.01
done
if ! [ -s "$state/disc-nest-c.pid" ] || ! grep -q '^cede: receipt ' "$state/disc-nest-c.err" 2>/dev/null; then
  exit 1
fi
kill -KILL "$cpid"
wait "$cpid" 2>/dev/null || true
touch "$state/disc-nest-p-ready"
while [ ! -f "$state/disc-nest-p-rel" ]; do sleep 0.01; done
exit 0
SH
"$bin" run --service --need-mib 16 -- bash "$state/disc-nest-parent.sh" "$bin" "$state" 2>disc-nest-p.err &
r1=$!
wait_for test -e disc-nest-p-ready
wait_for grep -q '^cede: receipt ' disc-nest-c.err
nc_disc_id=$(awk '/^cede: receipt / {print $3}' disc-nest-c.err)
nc_disc_pid=$(<disc-nest-c.pid)
wait_pid_gone "$nc_disc_pid"
nc_disc_done() {
  "$bin" inspect "$nc_disc_id" --json | jq -e '
    .outcome == {kind:"signaled", signal:15}
    and .termination == null
    and .stopped_on_disconnect == true
  ' >/dev/null
}
wait_for nc_disc_done
touch disc-nest-p-rel
wait "$r1"
r1=''
np_disc_id=$(awk '/^cede: receipt / {print $3}' disc-nest-p.err)
"$bin" inspect "$np_disc_id" --json | jq -e '.outcome == {kind:"exited", code:0} and (.stopped_on_disconnect // false) == false' >/dev/null
wait_for no_live_workloads

# Parent with --stop-on-disconnect stops a submitted child (without the flag) too.
rm -f disc-nest2-c.pid disc-nest2-c.err disc-nest2-p.err
cat >disc-nest2-parent.sh <<'SH'
#!/bin/sh
bin=$1 state=$2
"$bin" run --service --need-mib 8 -- \
  sh -c 'echo "$$" >"$1"; sleep 300' _ "$state/disc-nest2-c.pid" 2>"$state/disc-nest2-c.err"
SH
"$bin" run --service --stop-on-disconnect --need-mib 16 -- \
  sh "$state/disc-nest2-parent.sh" "$bin" "$state" 2>disc-nest2-p.err &
client=$!
wait_for test -s disc-nest2-c.pid
wait_for grep -q '^cede: receipt ' disc-nest2-p.err
wait_for grep -q '^cede: receipt ' disc-nest2-c.err
np2_id=$(awk '/^cede: receipt / {print $3}' disc-nest2-p.err)
nc2_id=$(awk '/^cede: receipt / {print $3}' disc-nest2-c.err)
nc2_pid=$(<disc-nest2-c.pid)
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
wait_pid_gone "$nc2_pid"
nest2_done() {
  "$bin" inspect "$np2_id" --json | jq -e '.termination == null and .stopped_on_disconnect == true' >/dev/null \
    && "$bin" inspect "$nc2_id" --json | jq -e '.termination == null and .stopped_on_disconnect == true' >/dev/null
}
wait_for nest2_done
wait_for no_live_workloads
echo 'PASS: nested --stop-on-disconnect jobs matched top-level behavior'

# 7. A job with --stop-on-disconnect that exits on its own is never marked cancelled.
rc=0
"$bin" run --service --stop-on-disconnect --need-mib 4 -- sh -c 'exit 7' 2>disc-self.err || rc=$?
test "$rc" = 7
self_id=$(awk '/^cede: receipt / {print $3}' disc-self.err)
"$bin" inspect "$self_id" --json | jq -e '
  .outcome == {kind:"exited", code:7}
  and .termination == null
  and (.stopped_on_disconnect // false) == false
' >/dev/null

# 8. Adopted job started with --stop-on-disconnect keeps running after service restart.
rm -f disc-adopt.pid disc-adopt-rel disc-adopt.err
# shellcheck disable=SC2016
"$bin" run --service --stop-on-disconnect --need-mib 8 -- \
  sh -c 'echo "$$" >"$1"; while ! test -f "$2"; do sleep .01; done' \
  _ "$state/disc-adopt.pid" "$state/disc-adopt-rel" 2>disc-adopt.err &
client=$!
wait_for test -s disc-adopt.pid
wait_for grep -q '^cede: receipt ' disc-adopt.err
da_id=$(awk '/^cede: receipt / {print $3}' disc-adopt.err)
da_pid=$(<disc-adopt.pid)
kill -KILL "$owner"
wait "$owner" 2>/dev/null || true
owner=''
wait "$client" 2>/dev/null || true
client=''
grep -F 'could not confirm that the job stopped on disconnect' disc-adopt.err >/dev/null
start
sleep 0.2
kill -0 "$da_pid"
"$bin" status --json | jq -e --arg id "$da_id" 'any(.workloads[]; .id == $id and .state == "running")' >/dev/null
touch disc-adopt-rel
wait_for adopted_released "$da_id"

# 9. Rapid client kills during scope startup must not leave empty active scopes behind.
python3 - "$bin" "$work_group_cg" <<'PYEOF'
import os, re, signal, subprocess, sys, time

cede_bin, slice_cg = sys.argv[1], sys.argv[2]
slice_dir = "/sys/fs/cgroup" + slice_cg
scope_re = re.compile(
    r"^cede-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.scope$"
)

def existing_scopes():
    try:
        names = os.listdir(slice_dir)
    except OSError:
        return set()
    return {os.path.join(slice_dir, n) for n in names if scope_re.match(n)}

baseline = existing_scopes()
for i in range(20):
    before = existing_scopes()
    proc = subprocess.Popen(
        [
            cede_bin,
            "run",
            "--service",
            "--stop-on-disconnect",
            "--need-mib",
            "1",
            "--",
            "sleep",
            "300",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    t0 = time.monotonic()
    if i % 2 == 0:
        while time.monotonic() - t0 < 0.25:
            if existing_scopes() - before:
                break
            time.sleep(0.0005)
    else:
        time.sleep(0.004 + (i % 10) * 0.003)
    try:
        os.kill(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()

deadline = time.monotonic() + 5.0
while time.monotonic() < deadline and (existing_scopes() - baseline):
    time.sleep(0.05)

def is_empty(scope):
    try:
        with open(os.path.join(scope, "cgroup.events")) as events:
            return "populated 0" in events.read()
    except OSError:
        return False

survivors = sorted(s for s in existing_scopes() - baseline if is_empty(s))
for scope in survivors:
    subprocess.run(["systemctl", "--user", "stop", os.path.basename(scope)], capture_output=True)
assert not survivors, f"stranded empty scopes left behind: {survivors}"
PYEOF
wait_for no_live_workloads

# 10. The parent ends by itself, and its client dies before Cede can answer it.
# The job that the parent started, without the flag, must still stop.
rm -f disc-race.pid disc-race-go
cat >disc-race-parent.sh <<'SH'
#!/bin/sh
bin=$1 state=$2
"$bin" run --service --need-mib 8 -- \
  sh -c 'echo "$$" >"$1"; sleep 300' _ "$state/disc-race.pid" 2>"$state/disc-race-c.err" &
while ! test -e "$state/disc-race-go"; do sleep .01; done
SH
"$bin" run --service --stop-on-disconnect --need-mib 16 -- \
  sh "$state/disc-race-parent.sh" "$bin" "$state" 2>disc-race-p.err &
client=$!
wait_for test -s disc-race.pid
wait_for grep -q '^cede: receipt ' disc-race-p.err
race_p_id=$(awk '/^cede: receipt / {print $3}' disc-race-p.err)
race_c_pid=$(<disc-race.pid)
# The parent's last receipt waits for this lock, so its client has no answer yet.
exec {receipts_lock}<"$state/cede"
flock "$receipts_lock"
touch disc-race-go
parent_ended() {
  "$bin" status --json | jq -e --arg id "$race_p_id" '
    all(.workloads[]; .id != $id or .state == "unknown")' >/dev/null
}
wait_for parent_ended
kill -0 "$race_c_pid"
kill -KILL "$client"
wait "$client" 2>/dev/null || true
client=''
exec {receipts_lock}<&-
wait_pid_gone "$race_c_pid"
wait_for no_live_workloads
"$bin" inspect "$race_p_id" --json | jq -e '
  .outcome == {kind:"exited", code:0} and (.stopped_on_disconnect // false) == false' >/dev/null
echo 'PASS: a job stopped with its parent when the client died as the parent ended'

# 11. The service stops while a cancelled job uses its grace time. The job ignores
# SIGTERM, so it must be killed and get its final receipt before the service ends.
rm -f stop-grace.pid
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --need-mib 8 -- \
  sh -c 'trap "" TERM; echo "$$" >"$1"; while :; do sleep .05; done' _ "$state/stop-grace.pid" 2>stop-grace.err &
client=$!
wait_for test -s stop-grace.pid
grace_id=$(awk '/^cede: receipt / {print $3}' stop-grace.err)
grace_pid=$(<stop-grace.pid)
"$bin" cancel "$grace_id" >/dev/null
kill -0 "$grace_pid"
kill -TERM "$owner"
wait "$owner"
owner=''
if kill -0 "$grace_pid" 2>/dev/null; then exit 1; fi
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 137
"$bin" inspect "$grace_id" --json | jq -e '
  .outcome == {kind:"signaled", signal:9} and .termination.cause == "owner_cancel"' >/dev/null
echo 'PASS: a stopping service finished a cancel that was under way'

# 12. The helper hangs before it starts the command, as it can on a dead network
# mount. Cancel, a lost client and a service stop must all still work.
launch_hold=$state/launch-hold
rm -f hung-ran
CEDE_TEST_LAUNCH_HOLD=$launch_hold start
is_starting() {
  "$bin" status --json | jq -e 'any(.workloads[]; .state == "starting")' >/dev/null
}
no_job_starting() { ! is_starting; }
for how in cancel client client-then-stop; do
  touch "$launch_hold"
  rm -f hung.err
  "$bin" run --service --stop-on-disconnect --need-mib 8 -- touch hung-ran 2>hung.err &
  client=$!
  wait_for grep -q '^cede: receipt ' hung.err
  wait_for is_starting
  hung_id=$(awk '/^cede: receipt / {print $3}' hung.err)
  if [[ $how == cancel ]]; then
    "$bin" cancel "$hung_id" >/dev/null
  else
    kill -KILL "$client"
  fi
  wait "$client" 2>/dev/null || true
  client=''
  if [[ $how == client-then-stop ]]; then
    # The service knows of the lost client at once, so it must not leave the job.
    wait_for no_job_starting
    kill -TERM "$owner"
    wait "$owner"
    owner=''
  else
    wait_for no_live_workloads
  fi
  "$bin" inspect "$hung_id" --json | jq -e --arg how "$how" '
    .outcome.kind == "signaled"
    and (if $how == "cancel" then .termination.cause == "owner_cancel"
         else .stopped_on_disconnect == true end)' >/dev/null
done
CEDE_TEST_LAUNCH_HOLD=$launch_hold start
"$bin" run --service --need-mib 8 -- touch hung-ran 2>hung.err &
client=$!
wait_for grep -q '^cede: receipt ' hung.err
wait_for is_starting
hung_id=$(awk '/^cede: receipt / {print $3}' hung.err)
test ! -e hung-ran
kill -TERM "$owner"
wait "$owner"
owner=''
wait "$client" 2>/dev/null || true
client=''
# The next service adopts it, and it runs once the mount answers again.
start
"$bin" status --json | jq -e --arg id "$hung_id" 'any(.workloads[]; .id == $id and .adopted == true)' >/dev/null
rm "$launch_hold"
wait_for test -e hung-ran
wait_for no_live_workloads
echo 'PASS: a job that hangs while it starts can be cancelled, disconnected and left to the next service'

kill_owner
assert_no_frozen_scopes
echo 'PASS: self-exit, rapid-kill scope cleanup, and adopted restart behavior verified for --stop-on-disconnect'

# cede serve and cede run --service must keep running and preserve exit codes
# when stderr is a broken pipe or closed fd 2 (2>&-).
python3 - "$bin" <<'PYEOF'
import json, os, pathlib, signal, subprocess, sys, tempfile, time

cede_bin = sys.argv[1]

def assert_no_frozen_receipt_scopes(receipt_home, expected_count):
    receipts = list((pathlib.Path(receipt_home) / "cede").glob("*.json"))
    assert len(receipts) == expected_count, receipts
    for receipt in receipts:
        cgroup = json.loads(receipt.read_text())["boundary"]["cgroup"]
        control = pathlib.Path(f"/sys/fs/cgroup{cgroup}/cgroup.freeze")
        try:
            value = control.read_text().strip()
        except FileNotFoundError:
            continue
        assert value == "0", f"scope {cgroup} was left frozen (cgroup.freeze={value})"

def wait_running(env):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        st = subprocess.run(
            [cede_bin, "status", "--json"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if st.returncode == 0:
            data = json.loads(st.stdout)
            if data.get("service_state") == "running" and not data.get("stale"):
                return data
        time.sleep(0.02)
    raise AssertionError("service did not become ready")

# 1. cede serve with a broken stderr pipe and an unreachable NOTIFY_SOCKET
# stays up, serves normal/broken-stderr/closed-fd-2 clients, and exits 0 on SIGTERM.
with tempfile.TemporaryDirectory() as tmp:
    env = os.environ.copy()
    env["XDG_STATE_HOME"] = tmp
    env["NOTIFY_SOCKET"] = os.path.join(tmp, "missing-notify.sock")
    r, w = os.pipe()
    os.close(r)
    svc = subprocess.Popen([cede_bin, "serve"], env=env, stdout=subprocess.DEVNULL, stderr=w)
    os.close(w)
    try:
        wait_running(env)
        assert svc.poll() is None

        # Normal client against service with broken stderr pipe.
        ok = subprocess.run(
            [cede_bin, "run", "--service", "--need-mib", "1", "--", "echo", "SVC_UP"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert ok.returncode == 0, (ok.returncode, ok.stderr)
        assert ok.stdout == b"SVC_UP\n", ok.stdout

        # Client with broken stderr pipe (running and deferred).
        cr, cw = os.pipe()
        os.close(cr)
        try:
            c_ok = subprocess.run(
                [cede_bin, "run", "--service", "--need-mib", "1", "--", "sh", "-c", "printf 'CLI_PIPE\\n'; exit 19"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=cw,
            )
            c_def = subprocess.run(
                [cede_bin, "run", "--service", "--need-mib", "17", "--limit-mib", "16", "--", "true"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=cw,
            )
        finally:
            os.close(cw)
        assert c_ok.returncode == 19, c_ok.returncode
        assert c_ok.stdout == b"CLI_PIPE\n", c_ok.stdout
        assert c_def.returncode == 75, c_def.returncode

        # Client with literally closed fd 2 (2>&-) must start and finish cleanly.
        c_fd2 = subprocess.run(
            ["sh", "-c", 'exec "$@" 2>&-', "_", cede_bin, "run", "--service", "--need-mib", "1", "--", "echo", "CLI_FD2"],
            env=env,
            stdout=subprocess.PIPE,
        )
        assert c_fd2.returncode == 0, c_fd2.returncode
        assert c_fd2.stdout == b"CLI_FD2\n", c_fd2.stdout

        assert svc.poll() is None
        svc.send_signal(signal.SIGTERM)
        assert svc.wait(timeout=5) == 0
        assert_no_frozen_receipt_scopes(tmp, 4)
    finally:
        if svc.poll() is None:
            svc.kill()
            svc.wait()

# 2. cede serve started with literally closed fd 2 (2>&-) stays up, keeps
# owner.lock clean, runs a job, and exits 0 on SIGTERM.
with tempfile.TemporaryDirectory() as tmp:
    env = os.environ.copy()
    env["XDG_STATE_HOME"] = tmp
    svc = subprocess.Popen(
        ["sh", "-c", 'exec "$@" 2>&-', "_", cede_bin, "serve"],
        env=env,
        stdout=subprocess.DEVNULL,
    )
    try:
        wait_running(env)
        assert svc.poll() is None
        ok = subprocess.run(
            [cede_bin, "run", "--service", "--need-mib", "1", "--", "echo", "SERVE_FD2"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert ok.returncode == 0, (ok.returncode, ok.stderr)
        assert ok.stdout == b"SERVE_FD2\n", ok.stdout
        owner_lock = pathlib.Path(tmp) / "cede" / "owner.lock"
        assert owner_lock.stat().st_size == 0, owner_lock.read_bytes()
        svc.send_signal(signal.SIGTERM)
        assert svc.wait(timeout=5) == 0
        assert_no_frozen_receipt_scopes(tmp, 1)
    finally:
        if svc.poll() is None:
            svc.kill()
            svc.wait()
PYEOF
echo 'PASS: cede serve and service clients handle broken stderr pipe and closed fd 2'

# Commands that fit the documented 64 KiB service request packet must start
# regardless of byte values (lowercase ASCII, non-UTF-8 high bytes, or many
# empty arguments), while 1 byte over 64 KiB is refused upfront before queueing.
start
python3 - "$bin" <<'PYEOF'
import hashlib, os, pathlib, subprocess, sys

cede_bin = sys.argv[1]
cwd = os.fsencode(os.getcwd())
cgroup_raw = pathlib.Path("/proc/self/cgroup").read_text()
cgroup = next(
    line[3:].encode() for line in cgroup_raw.splitlines() if line.startswith("0::/")
)
MAX_PACKET = 64 * 1024
# Fixed service run packet overhead: version(1) + flags(1) + 4*u64(32) +
# cwd + NUL + cgroup + NUL + program + NUL-separated args.
base_len = 34 + len(cwd) + 1 + len(cgroup)

def run_cmd(extra_flags, cmd_args):
    return subprocess.run(
        [cede_bin, "run", "--service", "--need-mib", "1", *extra_flags, "--", *cmd_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

# 1. Exact 64 KiB packet filled with 'x' (0x78) and non-UTF-8 high bytes,
# tested both without and with --limit-mib.
helper = "import hashlib, os, sys; print(hashlib.sha256(os.fsencode(sys.argv[1])).hexdigest())"
prefix = [b"python3", b"-c", helper.encode()]
prefix_len = sum(1 + len(part) for part in prefix)
payload_len = MAX_PACKET - base_len - prefix_len - 1
assert payload_len > 60_000, payload_len

for extra_flags in [[], ["--limit-mib", "32"]]:
    for label, pattern in [("ascii-x", b"x"), ("non-utf8", b"\xff\xfe\x80\x01")]:
        payload = (pattern * (payload_len // len(pattern) + 1))[:payload_len]
        expected_hash = hashlib.sha256(payload).hexdigest()
        res = run_cmd(extra_flags, [*prefix, payload])
        assert res.returncode == 0, (label, extra_flags, res.returncode, res.stderr)
        assert res.stdout.decode().strip() == expected_hash, (label, extra_flags, res.stdout)

# 2. Exact 64 KiB packet packed with empty arguments (worst case for per-arg overhead).
sh_prefix = [b"sh", b"-c", b"echo $#", b"_"]
sh_prefix_len = sum(1 + len(part) for part in sh_prefix)
empty_count = MAX_PACKET - base_len - sh_prefix_len
assert empty_count > 60_000, empty_count
res = run_cmd(["--limit-mib", "32"], [*sh_prefix, *(b"" for _ in range(empty_count))])
assert res.returncode == 0, (res.returncode, res.stderr)
assert res.stdout.decode().strip() == str(empty_count), res.stdout

# 3. 1 byte over 64 KiB is refused upfront before queueing with no receipt.
over = run_cmd(["--limit-mib", "32", "--wait", "10s"], [*prefix, b"x" * (payload_len + 1)])
assert over.returncode == 1, (over.returncode, over.stderr)
err_text = over.stderr.decode(errors="replace")
assert "exceeds 64 KiB" in err_text, err_text
assert "cede: receipt " not in err_text, err_text
PYEOF
wait_for no_live_workloads
kill_owner
assert_no_frozen_scopes
echo 'PASS: 64 KiB service requests start regardless of byte values or empty argument count'

# Store resilience: non-regular or damaged entries never block inspect, explain,
# cancel, service threads, recovery, or new jobs; non-canonical UUID filenames
# are ignored everywhere; and 2,500 old unresolved receipts keep status live
# with real jobs and a plain shortened-list notice.
rm -rf cede/*.json
# A FIFO named <uuid>.json must fail startup recovery immediately without hanging.
fifo_rec_id='22222222-2222-4222-8222-222222222200'
mkfifo "cede/$fifo_rec_id.json"
expect_serve_refused fifo-rec.err 1
grep -F "$fifo_rec_id.json" fifo-rec.err >/dev/null
test -p "cede/$fifo_rec_id.json"
rm "cede/$fifo_rec_id.json"

# A non-canonical UUID filename must also refuse startup recovery untouched.
upper_rec_file="cede/BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBB00.json"
printf '{}\n' >"$upper_rec_file"
expect_serve_refused upper-rec.err 1
grep -F "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBB00.json" upper-rec.err >/dev/null
test -f "$upper_rec_file"
rm "$upper_rec_file"

start
"$bin" run --service --need-mib 1 -- true 2>store-seed.err
store_seed_id=$(awk '/^cede: receipt / {print $3}' store-seed.err)
cp "cede/$store_seed_id.json" "$state/store-seed-template.json"

# Wait for idle handler threads and record baseline thread and fd counts.
wait_owner_threads() {
  local want=$1
  test "$(find "/proc/$owner/task" -mindepth 1 -maxdepth 1 | wc -l)" = "$want"
}
wait_for wait_owner_threads 4
base_fds=$(find "/proc/$owner/fd" -mindepth 1 -maxdepth 1 | wc -l)

fifo_id='22222222-2222-4222-8222-222222222201'
sym_fifo_id='22222222-2222-4222-8222-222222222202'
sym_valid_id='22222222-2222-4222-8222-222222222203'
dir_id='22222222-2222-4222-8222-222222222204'
corrupt_id='22222222-2222-4222-8222-222222222205'
mkfifo "cede/$fifo_id.json"
ln -s "$state/cede/$fifo_id.json" "cede/$sym_fifo_id.json"
python3 - "$state/store-seed-template.json" "$state/outside-sym-target.json" "$sym_valid_id" <<'PYEOF'
import json, pathlib, sys
rec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
rec["id"] = sys.argv[3]
pathlib.Path(sys.argv[2]).write_text(json.dumps(rec) + "\n", encoding="utf-8")
PYEOF
ln -s "$state/outside-sym-target.json" "cede/$sym_valid_id.json"
mkdir "cede/$dir_id.json"
printf '{not-json\n' >"cede/$corrupt_id.json"

for bad_id in "$fifo_id" "$sym_fifo_id" "$sym_valid_id" "$dir_id"; do
  for sub in inspect explain cancel; do
    rc=0
    timeout 3 "$bin" "$sub" "$bad_id" >store-bad.out 2>store-bad.err || rc=$?
    test "$rc" = 1
    test ! -s store-bad.out
    grep -F 'Expected a regular receipt file' store-bad.err >/dev/null
    grep -F "$bad_id.json" store-bad.err >/dev/null
  done
done
wait_for wait_owner_threads 4
test "$(find "/proc/$owner/fd" -mindepth 1 -maxdepth 1 | wc -l)" = "$base_fds"

# Live status and doctor report the bad entries without hiding valid receipts,
# and both service and direct runs still succeed.
"$bin" status --recent 10 --json | jq -e --arg ok "$store_seed_id" --arg d "$dir_id" --arg f "$fifo_id" --arg s "$sym_valid_id" --arg c "$corrupt_id" '
  .service_state == "running"
  and .receipt_scan_ok == false
  and (.receipt_scan_error | contains($d) and contains($f) and contains($s) and contains($c))
  and any(.recent[]; .id == $ok)
  and (all(.recent[]; .id != $s))
' >/dev/null
"$bin" run --service --need-mib 1 -- true 2>store-svc-ok.err
"$bin" run --need-mib 1 -- true 2>store-dir-ok.err
rm -rf "cede/$fifo_id.json" "cede/$sym_fifo_id.json" "cede/$sym_valid_id.json" "$state/outside-sym-target.json"

# At the 256-entry store limit with one folder and one damaged receipt, pruning
# removes an old completed receipt and starts the new job without touching the
# bad entries.
python3 - "$state/store-seed-template.json" cede <<'PYEOF'
import json, pathlib, sys
rec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
out_dir = pathlib.Path(sys.argv[2])
rec["outcome"] = {"kind": "exited", "code": 0}
for i in range(1, 255):
    key = f"77000000-0000-4000-8000-{i:012d}"
    rec["id"] = key
    (out_dir / f"{key}.json").write_text(json.dumps(rec, separators=(",", ":")) + "\n", encoding="utf-8")
PYEOF
"$bin" run --service --need-mib 1 -- true 2>store-prune-ok.err
test -d "cede/$dir_id.json"
test -f "cede/$corrupt_id.json"
rm -rf "cede/$dir_id.json" "cede/$corrupt_id.json" cede/77000000-0000-4000-8000-*.json

# Uppercase non-canonical UUID filename is ignored consistently in live status.
upper_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01'
python3 - "$state/store-seed-template.json" "cede/BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBB01.json" "$upper_id" <<'PYEOF'
import json, pathlib, sys
rec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
rec["id"] = sys.argv[3]
rec["outcome"] = {"kind": "uncollected"}
pathlib.Path(sys.argv[2]).write_text(json.dumps(rec) + "\n", encoding="utf-8")
PYEOF
"$bin" status --json | jq -e --arg u "$upper_id" '
  .service_state == "running"
  and .receipt_scan_ok == true
  and .receipt_scan_error == null
  and (all(.workloads[]; .id != $u))
' >/dev/null
rc=0
"$bin" inspect "$upper_id" 2>store-upper.err || rc=$?
test "$rc" = 1
rm -f "cede/BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBB01.json"

# One damaged receipt whose serde error echoes ~1 MiB of escaped backslashes
# must have its error capped so live status stays reachable.
giant_err_id='22222222-2222-4222-8222-222222222209'
python3 - "cede/$giant_err_id.json" <<'PYEOF'
import pathlib, sys
pathlib.Path(sys.argv[1]).write_text('{"uid":"' + '\\\\' * 524280 + '"}', encoding="utf-8")
PYEOF
"$bin" status --json | jq -e --arg g "$giant_err_id" '
  .service_state == "running"
  and .stale == false
  and .receipt_scan_ok == false
  and (.receipt_scan_error | contains($g))
  and (.receipt_scan_error | length) <= 300
' >/dev/null
rm -f "cede/$giant_err_id.json"

# Saving a final result must not replace a symlink, FIFO, or folder at that
# receipt path.
for kind in symlink fifo dir; do
  rm -f store-final-ready store-final-rel store-final.err "$state/outside-final-target"
  # shellcheck disable=SC2016
  "$bin" run --service --need-mib 4 -- sh -c '
    touch "$1/store-final-ready"
    while ! test -f "$1/store-final-rel"; do sleep .01; done
  ' _ "$state" 2>store-final.err &
  client=$!
  wait_for test -e store-final-ready
  wait_for grep -q '^cede: receipt ' store-final.err
  final_id=$(awk '/^cede: receipt / {print $3}' store-final.err)
  rm -f "cede/$final_id.json"
  case $kind in
    symlink) ln -s "$state/outside-final-target" "cede/$final_id.json" ;;
    fifo) mkfifo "cede/$final_id.json" ;;
    dir) mkdir "cede/$final_id.json" ;;
  esac
  touch store-final-rel
  rc=0
  wait "$client" || rc=$?
  client=''
  test "$rc" = 1
  grep -F 'The command ran. Cede could not save the result.' store-final.err >/dev/null
  grep -F 'Expected a regular receipt file' store-final.err >/dev/null
  case $kind in
    symlink)
      test -L "cede/$final_id.json"
      test ! -e "$state/outside-final-target"
      ;;
    fifo) test -p "cede/$final_id.json" ;;
    dir) test -d "cede/$final_id.json" ;;
  esac
  rm -rf "cede/$final_id.json"
done
"$bin" status --json | jq -e '.service_state == "running" and .total_reserved_bytes == 0' >/dev/null

# 2,500 old unresolved receipts must not make live status report unreachable;
# status reports running, real reserved memory, the live job, and omission count.
rm -f store-hold-ready store-hold-rel store-hold.err
# shellcheck disable=SC2016
"$bin" run --service --need-mib 4 -- sh -c '
  touch "$1/store-hold-ready"
  while ! test -f "$1/store-hold-rel"; do sleep .01; done
' _ "$state" 2>store-hold.err &
client=$!
wait_for test -e store-hold-ready
wait_for grep -q '^cede: receipt ' store-hold.err
hold_id=$(awk '/^cede: receipt / {print $3}' store-hold.err)
python3 - "$state/store-seed-template.json" cede <<'PYEOF'
import json, pathlib, sys
rec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
out_dir = pathlib.Path(sys.argv[2])
rec["outcome"] = {"kind": "uncollected"}
base_ts = 1_700_000_000_000
for i in range(1, 2501):
    key = f"88000000-0000-4000-8000-{i:012d}"
    rec["id"] = key
    rec["sampled_at_unix_ms"] = base_ts + i * 10
    rec["recorded_at_unix_ms"] = base_ts + i * 10 + 1
    (out_dir / f"{key}.json").write_text(json.dumps(rec, separators=(",", ":")) + "\n", encoding="utf-8")
PYEOF
"$bin" status --json | jq -e --arg id "$hold_id" '
  .service_state == "running"
  and .stale == false
  and .receipt_scan_ok == true
  and .total_reserved_bytes == 4194304
  and (.workloads | length) == 257
  and .omitted_unresolved_receipts == 2244
  and any(.workloads[]; .id == $id and .state == "running" and .pid != null)
' >/dev/null
"$bin" status >store-many.txt
grep -F 'The service is running' store-many.txt >/dev/null
grep -F 'Cede shortened the workload list and left out 2244 unresolved receipts.' store-many.txt >/dev/null
grep -F "$hold_id" store-many.txt >/dev/null
touch store-hold-rel
wait "$client"
client=''
rm -f cede/88000000-0000-4000-8000-*.json
kill_owner
echo 'PASS: bad receipt entries, non-canonical names, and 2,500 unresolved receipts handled safely'

# Jobs keep temporary files on disk when /tmp is held in memory, unless their
# caller set TMPDIR, even to nothing.
want='unset'
if [[ $(stat -f -c %T /tmp) == tmpfs && $(stat -f -c %T /var/tmp) != tmpfs && -w /var/tmp && -x /var/tmp ]]; then want=/var/tmp; fi
start
for chosen in -u\ TMPDIR TMPDIR=/tmp TMPDIR=; do
  case $chosen in TMPDIR=*) expected=${chosen#TMPDIR=} ;; *) expected=$want ;; esac
  # shellcheck disable=SC2086 # Options are split on purpose.
  got=$(env $chosen "$bin" run --service --need-mib 1 -- sh -c 'printenv TMPDIR || echo unset' 2>temp.err)
  test "$got" = "$expected"
done
kill_owner
echo 'PASS: service jobs keep temporary files on disk when /tmp is in memory'

# Service --wait queues a job that fits MemAvailable when a VM holds back memory,
# explains why, and promotes it once the VM stops. Nothing else runs, so Cede keeps
# 10 MiB free. The job has 110 MiB without the VM and 56 MiB with it.
vm_fake="$state/svc-vm-fake"
vm_scope="$vm_fake/sys/fs/cgroup/machine.slice/machine-qemu-1-win.scope"
mkdir -p "$vm_fake/proc/self" "$vm_fake/proc/7702" "$vm_scope/libvirt/emulator"
: >"$vm_fake/proc/self/mountinfo"
printf 'MemTotal: 204800 kB\nMemAvailable: 122880 kB\n' >"$vm_fake/proc/meminfo"
printf '{"budget_ms":60000}\n' >"$vm_fake/test.json"
printf 'anon %d\nshmem 0\n' "$((10 * 1024 * 1024))" >"$vm_scope/memory.stat"
printf '7702\n' >"$vm_scope/libvirt/emulator/cgroup.procs"
printf '%s\0' /usr/bin/qemu-system-x86_64 -m 64M >"$vm_fake/proc/7702/cmdline"
(cd / && exec env CEDE_TEST_HOST_MEMORY_ROOT="$vm_fake" "$bin" serve) >owner.log 2>&1 &
owner=$!
wait_for grep -q 'ready' owner.log
rm -f vm-wait.err vm-wait.ran
"$bin" run --service --need-mib 60 --wait 5s -- touch "$state/vm-wait.ran" 2>vm-wait.err &
client=$!
wait_for grep -q '^cede: queued ' vm-wait.err
grep -F 'A running virtual machine may still use 54 MiB' vm-wait.err >/dev/null
wait_for grep -qxF 'cede: The biggest holders of memory are virtual machine win (64 MiB configured). Run cede status to see the rest.' vm-wait.err
vm_qid=$(awk '/^cede: receipt / {print $3}' vm-wait.err)
"$bin" explain "$vm_qid" | grep -F 'A running virtual machine may still use 54 MiB' >/dev/null
test ! -e "$state/vm-wait.ran"
# Service caches VM size by name and inode so removing cmdline keeps holding 54 MiB.
rm -f "$vm_fake/proc/7702/cmdline"
rc=0
"$bin" run --service --need-mib 60 -- true 2>vm-cached.err || rc=$?
test "$rc" = 75
grep -F 'A running virtual machine may still use 54 MiB' vm-cached.err >/dev/null
rm -rf "$vm_scope"
wait "$client"
client=''
test -e "$state/vm-wait.ran"
wait_for service_idle
# New scope inode drops old cache; failed cmdline read is retried on next sample.
mkdir -p "$vm_scope/libvirt/emulator"
printf 'anon %d\nshmem 0\n' "$((10 * 1024 * 1024))" >"$vm_scope/memory.stat"
printf '7702\n' >"$vm_scope/libvirt/emulator/cgroup.procs"
"$bin" run --service --need-mib 16 -- true 2>vm-miss.err
grep -F 'Cede could not count virtual machine win.' vm-miss.err >/dev/null
printf '%s\0' /usr/bin/qemu-system-x86_64 -m 64M >"$vm_fake/proc/7702/cmdline"
rc=0
"$bin" run --service --need-mib 60 -- true 2>vm-retry.err || rc=$?
test "$rc" = 75
wait_for service_idle
kill_owner
echo 'PASS: service --wait queued behind a VM, cached its size by inode, retried failures, and started when it stopped'

# Service jobs raise oom_score_adj to 1000 in the job and its child without
# changing the service, guard, or caller, and log a write failure once.
# Checks may run inside a Cede job, which already has the highest score.
if test "$(</proc/self/oom_score_adj)" -ge 1000; then echo 500 >/proc/self/oom_score_adj; fi
orig_oom=$(</proc/self/oom_score_adj)
test "$orig_oom" -lt 1000
oom_probe='import pathlib, subprocess; print(pathlib.Path("/proc/self/oom_score_adj").read_text().strip(), subprocess.check_output(["cat", "/proc/self/oom_score_adj"], text=True).strip())'
(cd / && exec "$bin" serve) >owner.log 2>&1 &
owner=$!
wait_for grep -q 'ready' owner.log
gpid=$(guard_pid_of "$owner")
"$bin" run --service --need-mib 1 -- python3 -c "$oom_probe" >svc-oom.out 2>svc-oom.err
test "$(<svc-oom.out)" = '1000 1000'
"$bin" run --service --need-mib 1 --limit-mib 16 -- python3 -c "$oom_probe" >svc-oom-scoped.out 2>svc-oom-scoped.err
test "$(<svc-oom-scoped.out)" = '1000 1000'
test "$(<"/proc/$owner/oom_score_adj")" = "$orig_oom"
test "$(<"/proc/$gpid/oom_score_adj")" = "$orig_oom"
test "$(</proc/self/oom_score_adj)" = "$orig_oom"
if grep -Fq 'oom_score_adj' owner.log; then exit 1; fi
wait_for service_idle
kill_owner
(cd / && exec env CEDE_TEST_OOM_SCORE_ADJ_PATH="$state/missing/oom" "$bin" serve) >owner.log 2>&1 &
owner=$!
wait_for grep -q 'ready' owner.log
for k in 1 2; do
  "$bin" run --service --need-mib 1 -- echo "ok$k" >"svc-oom-fail$k.out" 2>"svc-oom-fail$k.err"
  test "$(<"svc-oom-fail$k.out")" = "ok$k"
done
if grep -F 'oom_score_adj' svc-oom-fail1.err svc-oom-fail2.err; then exit 1; fi
test "$(grep -Fc 'Could not raise oom_score_adj to 1000' owner.log)" = 1
wait_for service_idle
kill_owner
echo 'PASS: service jobs raise oom_score_adj to 1000 and log write failure once'

# Service jobs (including adopted jobs after a restart) record peak memory for their own scopes.
start
alloc_py='import mmap, os, sys, time
if len(sys.argv) > 3:
  open(sys.argv[2], "w").close()
  while not os.path.exists(sys.argv[3]): time.sleep(0.01)
mib = int(sys.argv[1]); m = mmap.mmap(-1, mib << 20); m[0::4096] = b"x" * (mib * 256); time.sleep(1.1); m.close()'
has_peak() { "$bin" inspect "$1" --json | jq -e 'has("peak")' >/dev/null; }
# systemd often removes a group before Cede's last reading. Each job holds its
# memory for longer than the time between two readings, so none may be missed.
for mib in 5 40; do
  "$bin" run --service --need-mib 16 -- python3 -S -c "$alloc_py" "$mib" 2>"svc-p$mib.err"
done
sp5_b=$("$bin" inspect "$(awk '/^cede: receipt / {print $3}' svc-p5.err)" --json | jq -er '.peak.memory_bytes')
sp40_id=$(awk '/^cede: receipt / {print $3}' svc-p40.err)
sp40_b=$("$bin" inspect "$sp40_id" --json | jq -er '.peak.memory_bytes')
test "$sp5_b" -ge 5242880 -a "$sp5_b" -le 26214400 -a "$sp40_b" -ge 41943040 -a "$sp40_b" -le 73400320 -a "$((sp40_b - sp5_b))" -ge 26214400
"$bin" inspect "$sp40_id" | grep -E 'Asked for 16 MiB \(16777216 bytes\), used (up to|at least) ' >/dev/null
for _ in {1..5}; do
  # The job uses its memory only after the next service has adopted it.
  rm -f peak-adopt-ready peak-adopt-rel peak-adopt.err
  "$bin" run --service --need-mib 16 -- python3 -S -c "$alloc_py" 40 "$state/peak-adopt-ready" "$state/peak-adopt-rel" 2>peak-adopt.err &
  client=$!
  wait_for test -e peak-adopt-ready
  wait_for grep -q '^cede: receipt ' peak-adopt.err
  pa_id=$(awk '/^cede: receipt / {print $3}' peak-adopt.err)
  kill_owner; wait "$client" 2>/dev/null || true; client=''; start
  # No receipt can be saved while this lock is held. The memory must not wait.
  exec {receipts_lock}<"$state/cede"
  flock "$receipts_lock"
  touch peak-adopt-rel
  wait_for adopted_released "$pa_id"
  if has_peak "$pa_id"; then exit 1; fi
  exec {receipts_lock}<&-
  for _ in {1..100}; do if has_peak "$pa_id"; then break 2; fi; sleep .02; done
done
pa_b=$("$bin" inspect "$pa_id" --json | jq -er 'select(.outcome == {kind:"exited", code:0}) | .peak.memory_bytes')
test "$pa_b" -ge 41943040 -a "$pa_b" -le 73400320
"$bin" inspect "$pa_id" | grep -F 'Asked for 16 MiB (16777216 bytes), used up to ' >/dev/null
kill_owner
echo 'PASS: service and adopted jobs record peak memory'
