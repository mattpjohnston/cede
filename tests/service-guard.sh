#!/usr/bin/env bash
# The memory guard, clients that go away, broken pipes and the receipt store. Run only
# inside a disposable bounded slice, like service.sh. The two run side by side.
# shellcheck disable=SC2119 # Only service.sh starts the service with options.
# shellcheck source=tests/service-lib.sh
source "$(dirname "$0")/service-lib.sh"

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
    # Use a tenth of a processor, so that the guard does not take this for an idle job.
    busy_until = time.process_time() + 0.002
    while time.process_time() < busy_until:
        pass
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

# The guard says that a job is paused once it has told the kernel. The kernel then needs
# a moment to stop every process of the job, and longer on a busy PC.
assert_stopped_progress() {
  local f="$1" id="$2" events t1 t2
  events="/sys/fs/cgroup$(jq -r .boundary.cgroup "cede/$id.json")/cgroup.events"
  wait_for grep -Fxq 'frozen 1' "$events"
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
assert_stopped_progress "$state/guard-pr.ticks" "$pr_id"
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

# A stall pauses the newest job first, and the oldest one goes on with its work for 5 s more.
# By then the stall is below 20% over 5 s. That neither pauses nor resumes anything, however
# long the checks take.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_jobs_stall_pct":25,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
only_newest_paused() {
  "$bin" status --json | jq -e --arg id "$new_id" '[.workloads[] | select(.paused) | .id] == [$id]' >/dev/null
}
wait_for only_newest_paused
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_stall_5s_pct":10,"guard_jobs_stall_pct":25,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
assert_stopped_progress "$state/guard-new.ticks" "$new_id"
assert_advancing "$state/guard-old.ticks" "$old_id"
only_newest_paused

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

# 2b. Full swap with low RAM: pausing every job makes PSI drop to 0%, but the
# guard must not clear the 3 s stop timer or resume paused jobs into the same
# shortage. It stops the newest eligible job so the oldest can survive and resume.
kill_owner
start
"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-fs-old.ticks" "$state/guard-fs-old-release" "$state/guard-fs-old-done" normal fs-oldest-ok >guard-fs-old.out 2>guard-fs-old.err &
r1=$!
wait_ticks_started "$state/guard-fs-old.ticks"
wait_for grep -q '^cede: receipt ' guard-fs-old.err
fs_old_id=$(awk '/^cede: receipt / {print $3}' guard-fs-old.err)

"$bin" run --service --need-mib 8 -- python3 "$state/guard-tick.py" 4 "$state/guard-fs-new.ticks" "$state/guard-fs-new-release" "$state/guard-fs-new-done" normal fs-newest-should-stop >guard-fs-new.out 2>guard-fs-new.err &
r2=$!
wait_ticks_started "$state/guard-fs-new.ticks"
wait_for grep -q '^cede: receipt ' guard-fs-new.err
fs_new_id=$(awk '/^cede: receipt / {print $3}' guard-fs-new.err)

# Pause both jobs under low memory and full swap (using a high min_stop_bytes first
# so neither is stopped before we drop PSI to 0%).
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_mem_low":true,"guard_swap_full":true,"guard_room_bytes":0,"guard_min_stop_bytes":1073741824,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
both_fs_paused() {
  "$bin" status --json | jq -e --arg a "$fs_old_id" --arg b "$fs_new_id" '
    any(.workloads[]; .id == $a and .paused == true)
    and any(.workloads[]; .id == $b and .paused == true)
  ' >/dev/null
}
wait_for both_fs_paused
assert_stopped_progress "$state/guard-fs-old.ticks" "$fs_old_id"
assert_stopped_progress "$state/guard-fs-new.ticks" "$fs_new_id"

# Drop PSI to 0% while RAM stays low and swap stays at the floor. The guard
# must keep the stop timer running and stop the newest job instead of resuming.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_mem_low":true,"guard_swap_full":true,"guard_room_bytes":0,"guard_min_stop_bytes":2097152,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}' "$state/guard-fs-stopped"
rc=0
wait "$r2" || rc=$?
r2=''
test "$rc" = 137
wait_for grep -Fxsq "$fs_new_id" "$state/guard-fs-stopped"
"$bin" inspect "$fs_new_id" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == null and .guard.stopped == true and .guard.pause_count >= 1' >/dev/null

# The stop marker ends the synthetic shortage; the oldest job resumes and finishes.
fs_old_resumed() {
  grep -Fx 'cede: Resumed.' guard-fs-old.err >/dev/null
}
wait_for fs_old_resumed
assert_advancing "$state/guard-fs-old.ticks" "$fs_old_id"
touch "$state/guard-fs-old-release"
wait_for test -e "$state/guard-fs-old-done"
wait "$r1"
r1=''
printf 'before\nfs-oldest-ok\n' | cmp - guard-fs-old.out
"$bin" inspect "$fs_old_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .guard.stopped == false and .guard.pause_count == 1' >/dev/null
assert_no_frozen_scopes
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
echo 'PASS: full swap with low memory stopped newest job on calm PSI instead of resuming'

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
assert_stopped_progress "$state/guard-kill-1.ticks" "$gk1_id"
assert_stopped_progress "$state/guard-kill-2.ticks" "$gk2_id"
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
assert_stopped_progress "$state/guard-psi.ticks" "$psi_id"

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
assert_stopped_progress "$state/guard-psi.ticks" "$psi_id"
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
assert_stopped_progress "$state/guard-adopt.ticks" "$ad_id"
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
assert_stopped_progress "$state/guard-int.ticks" "$int_id"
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
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_stall_5s_pct":4,"guard_jobs_stall_pct":25,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sleep 0.5
"$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and (.paused // false) == false)' >/dev/null
assert_advancing "$state/guard-above.ticks" "$above_id"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":25,"guard_stall_5s_pct":25,"guard_jobs_stall_pct":25,"guard_mem_low":false,"guard_min_stop_bytes":1,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
above_paused() {
  "$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
}
wait_for above_paused
assert_stopped_progress "$state/guard-above.ticks" "$above_id"
# The PC has memory left, so stopping a job would not help.
sleep 4
above_paused
# A 1 s dip to 0% while the 5 s window stays >= 20% must not resume after 3 s.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_stall_5s_pct":22,"guard_jobs_stall_pct":22,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sleep 3.3
"$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and .paused == true)' >/dev/null
assert_stopped_progress "$state/guard-above.ticks" "$above_id"
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"guard_stall_5s_pct":0,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
above_resumed() {
  grep -Fx 'cede: Resumed.' guard-above.err >/dev/null
}
wait_for above_resumed
assert_advancing "$state/guard-above.ticks" "$above_id"
# Another program stalls and the jobs do not, as when a web service reaches its own memory
# limit. With memory to spare, pausing the jobs would only cost time. The stall of the jobs
# is a real reading here.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":77,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
sleep 1.5
"$bin" status --json | jq -e --arg id "$above_id" 'any(.workloads[]; .id == $id and (.paused // false) == false)' >/dev/null
assert_advancing "$state/guard-above.ticks" "$above_id"
# When memory is short, the same stall is a reason to pause.
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":77,"guard_mem_low":true,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
wait_for above_paused
set_guard_host '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":77,"guard_mem_low":false,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}'
above_resumed_twice() {
  test "$(grep -cFx 'cede: Resumed.' guard-above.err)" = 2
}
wait_for above_resumed_twice
assert_advancing "$state/guard-above.ticks" "$above_id"
touch "$state/guard-above-rel"
wait_for test -e "$state/guard-above-done"
wait "$r1"
r1=''
"$bin" inspect "$above_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .guard.stopped == false and .guard.pause_count == 2' >/dev/null
kill_owner
assert_no_frozen_scopes
export CEDE_TEST_HOST_READINGS="$quiet_host"
echo 'PASS: guard uses 5 s window at 20% above reserve, holds through 1 s dips, stops nothing and ignores other programs'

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
  rc=0
  wait "$client" 2>/dev/null || rc=$?
  client=''
  if [[ $sig != KILL ]]; then
    # The client ends from its own signal, but only after the whole job has ended.
    test "$rc" = "$((128 + $(kill -l "$sig")))"
    if kill -0 "$main_pid" 2>/dev/null || kill -0 "$child_pid" 2>/dev/null; then exit 1; fi
    if grep -F 'may still run' "disc-$sig.err"; then exit 1; fi
  fi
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
  "$bin" inspect "$disc_id" | grep -F 'Cede told this job to stop because its client disconnected.' >/dev/null
  if "$bin" inspect "$disc_id" | grep -F 'owner cancelled' >/dev/null; then exit 1; fi
  "$bin" explain "$disc_id" --json | jq -e '.stopped_on_disconnect == true and .termination == null' >/dev/null
  "$bin" explain "$disc_id" | grep -F 'Cede told this job to stop because its client disconnected.' >/dev/null
  wait_for no_live_workloads
done
echo 'PASS: --stop-on-disconnect stopped the whole job on client TERM, INT, and KILL'

# The command gets time to clean up. Its last output and its exit code still arrive.
# shellcheck disable=SC2016 # The job shell expands these.
cleans_up='trap "sleep .3; echo cleaned up; exit 5" TERM; echo ready; while :; do sleep .02; done'
for sig in TERM INT; do
  # However slow this PC is, the second signal comes within the time for one request.
  CEDE_TEST_ONE_REQUEST_MS=600000 \
    start_client_with_int "$bin" run --service --stop-on-disconnect --need-mib 4 -- \
    sh -c "$cleans_up" >"clean-$sig.out" 2>"clean-$sig.err" &
  client=$!
  wait_for grep -q ready "clean-$sig.out"
  # `timeout` sends its signal to its child and then to its whole group.
  kill "-$sig" "$client"
  sleep .05
  kill "-$sig" "$client"
  rc=0
  wait "$client" || rc=$?
  client=''
  test "$rc" = 5
  test "$(cat "clean-$sig.out")" = "$(printf 'ready\ncleaned up')"
  clean_id=$(awk '/^cede: receipt / {print $3}' "clean-$sig.err")
  "$bin" inspect "$clean_id" --json | jq -e '
    .outcome == {kind:"exited", code:5} and .stopped_on_disconnect == true' >/dev/null
done
# A busy PC gets more time to start the command.
for seconds in 1 4 16; do
  rc=0
  timeout "$seconds" "$bin" run --service --stop-on-disconnect --need-mib 4 -- \
    sh -c "$cleans_up" >clean.out 2>&1 || rc=$?
  test "$rc" = 124
  if grep -Fxq ready clean.out; then break; fi
done
grep -Fx 'cleaned up' clean.out >/dev/null
no_live_workloads

# The memory limit kills the command while it cleans up. That is not the client's signal.
start_client_with_int "$bin" run --service --stop-on-disconnect --need-mib 4 --limit-mib 24 -- \
  python3 -c 'import signal, time
signal.signal(signal.SIGTERM, lambda *_: b"x" * (64 << 20))
print("ready", flush=True)
while True: time.sleep(.02)' >clean.out 2>clean.err &
client=$!
wait_for grep -q ready clean.out
kill -INT "$client"
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 137
grep -F 'memory limit of 24 MiB' clean.err >/dev/null

# The signal comes before the service has read the request, so nothing may start. The
# client lets go of its output once the request is out.
kill -STOP "$owner"
"$bin" run --service --stop-on-disconnect --need-mib 4 -- touch disc-early >early.out 2>early.err &
client=$!
has_sent() { [[ $(readlink "/proc/$client/fd/1") == /dev/null ]]; }
wait_for has_sent
kill -TERM "$client"
sleep .1
kill -CONT "$owner"
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 1
test "$(cat early.err)" = 'cede: The client disconnected before launch. Nothing started.'

# The client of a parent goes away while the first receipt of a child waits for this lock.
rm -f early-ready early-go
# shellcheck disable=SC2016 # The job shell expands these.
"$bin" run --service --stop-on-disconnect --need-mib 8 -- sh -c '
  trap "" TERM
  touch early-ready
  while ! test -e early-go; do sleep .01; done
  "$1" run --service --need-mib 4 -- touch disc-early 2>early.err
' _ "$bin" 2>early-parent.err &
client=$!
wait_for test -e early-ready
exec {receipts_lock}<"$state/cede"
flock "$receipts_lock"
touch early-go
is_starting() {
  "$bin" status --json | jq -e 'any(.workloads[]; .state == "starting")' >/dev/null
}
wait_for is_starting
kill -TERM "$client"
is_stopping() {
  "$bin" status --json | jq -e 'any(.workloads[]; .state == "cancel_pending")' >/dev/null
}
wait_for is_stopping
exec {receipts_lock}<&-
wait "$client" || true
client=''
test "$(cat early.err)" = 'cede: The client disconnected before launch. Nothing started.'
test ! -e disc-early
wait_for no_live_workloads
echo 'PASS: a client that was told to stop showed how its job ended'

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

kill -TERM "$client"
rc=0
wait "$client" || rc=$?
client=''
test "$rc" = 1
grep -F 'The command did not start.' disc-q-wait.err >/dev/null
if grep -F 'may still run' disc-q-wait.err; then exit 1; fi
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
    grep -F "Disconnected from job $nf_id, which may still run." "disc-noflag-$sig.err" >/dev/null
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
assert_stopped_progress "$state/disc-guard.ticks" "$dg_id"
kill -TERM "$client"
rc=0
wait "$client" 2>/dev/null || rc=$?
client=''
test "$rc" = 143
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
work_group_cg=$("$bin" status --json | jq -er '.work_group.cgroup')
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
wait_for wait_owner_threads 5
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
wait_for wait_owner_threads 5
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
