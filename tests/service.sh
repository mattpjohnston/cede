#!/usr/bin/env bash
# Run only inside a disposable bounded scope. No installed service is needed.
set -euo pipefail
bin=$(realpath "$1")
state=$(mktemp -d)
export XDG_STATE_HOME=$state
owner=''
client=''
bystander=''
locker=''
r1=''
r2=''
reader=''
four_pids=()
cleaning=0
cleaned=0
cleanup() {
  if [[ $cleaned != 0 ]]; then return 0; fi
  cleaned=1
  cleaning=1
  set +e
  touch "$state/release" "$state/trap-release" "$state/race-release" "$state/four-release" "$state/fin-release" "$state/fin-lock-release" 2>/dev/null || true
  if [[ -s "$state/trap-pid" ]]; then
    kill -KILL "$(<"$state/trap-pid")" 2>/dev/null || true
  fi
  local p
  for p in "$locker" "$bystander" "$client" "$owner" "$r1" "$r2" "$reader"; do
    if [[ -n $p ]]; then
      kill "$p" 2>/dev/null || true
    fi
  done
  if ((${#four_pids[@]} > 0)); then
    for p in "${four_pids[@]}"; do
      kill "$p" 2>/dev/null || true
    done
  fi
  for p in "$locker" "$bystander" "$client" "$owner" "$r1" "$r2" "$reader"; do
    if [[ -n $p ]]; then
      wait "$p" 2>/dev/null || true
    fi
  done
  if ((${#four_pids[@]} > 0)); then
    for p in "${four_pids[@]}"; do
      wait "$p" 2>/dev/null || true
    done
  fi
  rm -rf "$state"
}
trap cleanup EXIT
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 143; fi' TERM
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 130; fi' INT
cd "$state"
wait_for() {
  for _ in {1..400}; do
    if "$@"; then return; fi
    sleep .01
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
expect_serve_refused() {
  local log=$1 rc=0
  timeout 2 "$bin" serve 2>"$log" || rc=$?
  test "$rc" != 0
  test "$rc" != 124
}
run=("$bin" run --service --need-mib 1 --)
if "${run[@]}" touch unexpected 2>err; then exit 1; fi
test ! -e unexpected

# Refuse to start the service while a direct launch holds the slot.
"$bin" run --need-mib 1 -- sh -c '
  touch direct-started
  while ! test -f release; do sleep .01; done
' 2>direct-err &
client=$!
wait_for test -e direct-started
expect_serve_refused active-direct
grep -F 'Another Cede command is active' active-direct
touch release
wait "$client"
client=
rm release
rm "cede/$(awk '/^cede: receipt / {print $3}' direct-err).json"
echo 'PASS: service startup refused an active direct launch'

start
expect_serve_refused duplicate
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
"$bin" inspect "$cancel_id" --json | jq -e '.outcome == {kind:"signaled", signal:15}' >/dev/null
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
printf 'ran\n' | cmp - starts
echo 'PASS: the service collected the exit after disconnect and did not replay the command'

# A new user scope can be a sibling of the service, not a descendant.
if systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
    -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=10s -- \
    "${run[@]}" touch unexpected 2>sibling; then exit 1; fi
grep -F 'must share a cgroup' sibling
test ! -e unexpected

# Verify that the service itself rejects a raw request from a sibling scope.
systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
    -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=10s -- \
    python3 - "$state/cede/owner.sock" "$state" >raw-sibling <<'PYEOF'
import array, socket, struct, sys

sock_path, workdir = sys.argv[1], sys.argv[2]
packet = (
    b"\x02"
    + struct.pack(">QQ", 1024 * 1024, 0)
    + workdir.encode()
    + b"\x00touch\x00unexpected"
)
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
    s.settimeout(5.0)
    s.connect(sock_path)
    try:
        s.sendmsg(
            [packet],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [0, 1, 2]))],
        )
    except (BrokenPipeError, ConnectionResetError):
        pass
    messages = []
    code = None
    while True:
        data = s.recv(65536)
        if not data:
            break
        if len(data) == 1:
            code = data[0]
            break
        messages.append(data.decode("utf-8", "replace"))
    print("\n".join(messages))
    assert code == 1, f"expected exit 1, got {code!r}"
PYEOF
grep -F 'must share a cgroup' raw-sibling
test ! -e unexpected
echo 'PASS: service rejected a raw sibling request'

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

sleep 30 &
bystander=$!

systemd-run --user --quiet --collect --scope --slice="${CEDE_TEST_SLICE:-app.slice}" \
  -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$trap_id" "$bystander" <<'RECONNECT'
bin=$1 state=$2 trap_id=$3 bystander=$4
export XDG_STATE_HOME=$state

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
req = b"\x03" + json.dumps({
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
  "$bin" inspect "$trap_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .view.state == "completed"' >/dev/null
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
# before testing the four-active-run limit.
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

# Four active run handlers must still leave control slots open for status and
# cancel while rejecting a fifth run request.
rm -f four-release four-ready.*
four_pids=()
for i in 1 2 3 4; do
  "$bin" run --service --need-mib 4 -- sh -c "touch four-ready.$i; while ! test -f four-release; do sleep .01; done" 2>"four.$i.err" &
  four_pids+=("$!")
done
for i in 1 2 3 4; do
  wait_for test -e "four-ready.$i"
done
rc=0
"$bin" run --service --need-mib 4 -- touch unexpected 2>fifth-run.err || rc=$?
test "$rc" = 1
grep -F 'cannot accept another run request' fifth-run.err >/dev/null
test ! -e unexpected
"$bin" status --json >four-status.json
jq -e '.service_state == "running" and (.workloads | length) == 4' four-status.json >/dev/null
cancel_four_id=$(jq -r '.workloads[0].id' four-status.json)
"$bin" cancel "$cancel_four_id" --json | jq -e '.state == "cancel_pending"' >/dev/null
touch four-release
for p in "${four_pids[@]}"; do
  wait "$p" || true
done
four_pids=()
"$bin" inspect "$cancel_four_id" --json | jq -e '.outcome.kind == "signaled"' >/dev/null
echo 'PASS: four active runs rejected a fifth run while keeping status and cancel available'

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
    # Wait for prior control handlers to exit so thread count reflects only our sockets.
    while len(os.listdir(task_dir)) != 1:
        assert time.monotonic() < deadline, "timed out waiting for idle service threads"
        time.sleep(0.005)
    while True:
        while len(socks) < 8:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            s.connect(sock_path)
            socks.append(s)
        ready, _, _ = select.select(socks, [], [], 0.005)
        if ready:
            for s in ready:
                socks.remove(s)
                s.close()
        elif len(os.listdir(task_dir)) >= 9:
            break
        assert time.monotonic() < deadline, "timed out holding eight handler slots"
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

# A service crash is different from losing the client. Keep the unknown
# receipt and refuse to start another service until the user checks it.
rm release
"${run[@]}" sh -c '
  echo once >>crash-starts
  while ! test -f release; do sleep .01; done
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
"$bin" inspect "$id" --json | jq -e '.outcome.kind == "uncollected" and .view.stale == true and .view.state == "unknown" and (.view.permissions | index("cancel") == null)' >/dev/null
"$bin" status --json | jq -e --arg id "$id" '.stale == true and .service_state == "unreachable" and has("total_reserved_bytes") and .total_reserved_bytes == null and any(.workloads[]; .id == $id and .stale == true and .state == "unknown")' >/dev/null
"$bin" explain "$id" --json | jq -e '.stale == true and .state == "unknown" and (.permissions | index("cancel") == null)' >/dev/null
expect_serve_refused restart
grep -F "Receipt $id has no final result" restart
printf 'once\n' | cmp - crash-starts
echo 'PASS: restart refused unresolved work without repeating it'
