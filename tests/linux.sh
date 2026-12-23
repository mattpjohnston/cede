#!/usr/bin/env bash
# Exercise the installed user manager and kernel, not a simulated cgroup tree.
set -euo pipefail
bin=$(realpath "${1:-target/debug/cede}")
state=$(mktemp -d)
base_slice="${CEDE_TEST_SLICE:-app.slice}"
parent_slice="${base_slice%.slice}-cedetest_$$.slice"
unit="cede-test-$$"
service_pid=''
cleaning=0
cleaned=0
cleanup() {
  if [[ $cleaned != 0 ]]; then return 0; fi
  cleaned=1
  cleaning=1
  set +e
  if [[ -n $service_pid ]]; then
    kill "$service_pid" 2>/dev/null || true
    wait "$service_pid" 2>/dev/null || true
  fi
  systemctl --user kill --signal=SIGKILL "$unit-service.scope" 2>/dev/null || true
  systemctl --user stop "$unit-service.scope" 2>/dev/null || true
  systemctl --user stop "$parent_slice" 2>/dev/null || true
  systemctl --user revert "$parent_slice" 2>/dev/null || true
  rm -rf "$state"
}
trap cleanup EXIT
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 143; fi' TERM
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 130; fi' INT
export XDG_STATE_HOME="$state"
scope=(systemd-run --user --scope --quiet --collect --slice="$base_slice"
       -p MemoryMax=128M -p MemorySwapMax=0 -p RuntimeMaxSec=30s)

# Run the isolated service suite alongside direct/scope checks when using the
# default slice; stay sequential under a caller-supplied tight CEDE_TEST_SLICE.
if [[ -z ${CEDE_TEST_SLICE:-} ]]; then
  "${scope[@]}" --unit="$unit-service" -- bash tests/service.sh "$bin" >"$state/service.log" 2>&1 &
  service_pid=$!
fi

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
jq -e '.schema == 3 and .outcome.kind == "exited" and .outcome.code == 75
  and .memory.ceiling_bytes <= 134217728
  and .boundary.kind == "inherited_cgroup"
  and (.boundary.covers | index("ordinary_children") != null)
  and (.boundary.leaves_outside | index("sibling_scopes") != null)' "$state/child" >/dev/null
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
for _ in {1..500}; do
  if [[ $(systemctl --user show "$unit-child.scope" -p LoadState --value) == not-found ]]; then break; fi
  sleep .01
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

# Create a temporary bounded parent slice so tighter-parent checks always run.
systemctl --user set-property --runtime "$parent_slice" MemoryMax=64M MemorySwapMax=0

# Start a command with --limit-mib without asking the caller to create a scope
# with a memory limit, while staying inside the temporary 64 MiB parent slice.
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-parent-shell" -p RuntimeMaxSec=30s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$parent_slice" <<'SCRIPT'
bin=$1 state=$2 parent_slice=$3
export XDG_STATE_HOME=$state

# A 128 MiB requested limit must still obey the 64 MiB parent slice.
rc=0
"$bin" run --need-mib 65 --limit-mib 128 -- touch "$state/unexpected" 2>"$state/tight-refused" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
ref_id=$(awk '/^cede: receipt / {print $3}' "$state/tight-refused")
"$bin" inspect "$ref_id" --json | jq -e --arg slice "/$parent_slice" '
  .schema == 3
  and .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .boundary.requested_limit_bytes == 134217728
  and .memory.ceiling_bytes <= 67108864
  and .memory.limits[0].path == .boundary.cgroup
  and .memory.limits[0].max_bytes == 134217728
  and any(.memory.limits[]; (.path | endswith($slice)) and .max_bytes == 67108864)
' >/dev/null

# An admitted command runs in the verified new scope, preserves literal args
# and keeps ordinary children inside the same scope.
"$bin" run --need-mib 1 --limit-mib 32 -- \
  sh -c 'printf "%s|%s\n" "$1" "$2"; sh -c "sed -n s/^0:://p /proc/self/cgroup; echo \$\$" & wait; echo "$$"' _ '$$' '$HOME' \
  >"$state/scoped.out" 2>"$state/scoped.err"
scoped_id=$(awk '/^cede: receipt / {print $3}' "$state/scoped.err")
literal=$(sed -n '1p' "$state/scoped.out")
child_cg=$(sed -n '2p' "$state/scoped.out")
child_pid=$(sed -n '3p' "$state/scoped.out")
parent_pid=$(sed -n '4p' "$state/scoped.out")
test "$literal" = '$$|$HOME'
test -n "$child_pid"
test "$child_pid" != "$parent_pid"
"$bin" inspect "$scoped_id" --json | jq -e --arg cg "$child_cg" --arg slice "/$parent_slice" '
  .schema == 3
  and .outcome == {kind:"exited", code:0}
  and .boundary.kind == "created_scope"
  and .boundary.cgroup == $cg
  and .boundary.requested_limit_bytes == 33554432
  and .memory.ceiling_bytes <= 33554432
  and (.boundary.covers | index("command") != null and index("ordinary_children") != null)
  and (.boundary.leaves_outside | index("caller_cgroup") != null and index("sibling_scopes") != null)
  and any(.memory.limits[]; (.path | endswith($slice)) and .max_bytes == 67108864)
' >/dev/null
"$bin" inspect "$scoped_id" | grep -F 'The scope limit covers the command and its ordinary child processes in this scope.' >/dev/null
"$bin" inspect "$scoped_id" | grep -F 'The scope limit leaves outside the caller, sibling scopes, other cgroups and external services.' >/dev/null
"$bin" inspect "$scoped_id" | grep -F 'Shared ancestor limits above this scope also constrain sibling scopes under those ancestors.' >/dev/null

# A sibling scope under the same parent slice sits outside the created scope.
sibling_cg=$(systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="cede-sibling-$$" -p MemoryMax=16M -p MemorySwapMax=0 -p RuntimeMaxSec=10s -- \
  sed -n 's/^0:://p' /proc/self/cgroup)
test "$sibling_cg" != "$child_cg"

# Service mode inside a bounded slice can also create verified child scopes.
svc_state="$state/svc"
mkdir -p "$svc_state"
export XDG_STATE_HOME=$svc_state
(cd / && exec "$bin" serve) >"$svc_state/owner.log" 2>&1 &
svc_pid=$!
cleanup_svc() {
  kill "$svc_pid" 2>/dev/null || true
  wait "$svc_pid" 2>/dev/null || true
}
trap cleanup_svc EXIT
for _ in {1..400}; do grep -q ready "$svc_state/owner.log" && break; sleep .01; done
"$bin" run --service --need-mib 1 --limit-mib 32 -- \
  sed -n 's/^0:://p' /proc/self/cgroup >"$svc_state/out" 2>"$svc_state/err"
svc_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/err")
svc_cg=$(cat "$svc_state/out")
"$bin" inspect "$svc_id" --json | jq -e --arg cg "$svc_cg" '
  .schema == 3
  and .outcome == {kind:"exited", code:0}
  and .boundary.kind == "created_scope"
  and .boundary.cgroup == $cg
  and .memory.ceiling_bytes <= 33554432
' >/dev/null

# Partial scoped launch failures must release their reservations so a later
# 40 MiB request out of the 64 MiB parent slice succeeds.
rc=0
"$bin" run --service --need-mib 40 --limit-mib 48 -- ./missing-command 2>"$svc_state/partial1.err" || rc=$?
test "$rc" = 1
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/partial1.err")" --json |
  jq -e '.outcome.kind == "launch_failed" and .boundary.kind == "created_scope"' >/dev/null
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 -- true 2>"$svc_state/partial2.err" || rc=$?
test "$rc" = 75
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/partial2.err")" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .boundary.kind == "created_scope"' >/dev/null
"$bin" run --service --need-mib 40 --limit-mib 48 -- true 2>"$svc_state/after-partial.err"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/after-partial.err")" --json |
  jq -e '.outcome == {kind:"exited", code:0}' >/dev/null

# An active 20 MiB reservation must not reduce a concurrent new scope's
# private 28 MiB limit when the shared 64 MiB parent slice has room for both.
cat >"$svc_state/holder.sh" <<'SH'
#!/bin/sh
touch "$1/holder-ready"
while ! test -f "$1/holder-release"; do sleep .01; done
SH
"$bin" run --service --need-mib 20 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/holder.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
"$bin" run --service --need-mib 20 --limit-mib 28 -- true 2>"$svc_state/private-ok.err"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/private-ok.err")" --json |
  jq -e '.outcome == {kind:"exited", code:0} and .memory.reserved_bytes == 20971520' >/dev/null
touch "$svc_state/holder-release"
wait "$holder_pid"

# M2 scoped wait: impossible --limit-mib requests refuse immediately without
# waiting (with consistent exit 75 and memory receipt even when a direct launch
# holds foreground.lock), while a feasible competing scoped request waits and
# starts once, and a queued scoped request that defers at scope verification
# saves a valid receipt and exits 75.
rc=0
timeout 2 "$bin" run --service --need-mib 65 --limit-mib 128 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp1.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
rc=0
timeout 2 "$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp2.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"

# An impossible scoped request (--need-mib 40 --limit-mib 32) submitted while a
# 40 MiB reservation also exhausts parent headroom must preserve the requested
# scope limit so explain advises lowering --need-mib or raising the limit.
rm -f "$svc_state/holder-ready" "$svc_state/holder-release"
"$bin" run --service --need-mib 40 --limit-mib 48 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/imp-holder.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
rc=0
timeout 2 "$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp-reserved.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
scoped_imp_res_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp-reserved.err")
"$bin" inspect "$scoped_imp_res_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .boundary.requested_limit_bytes == 33554432
  and .wait == null
' >/dev/null
"$bin" explain "$scoped_imp_res_id" --json | jq -e '
  .next_step | contains("Lower --need-mib or raise the memory limit")
' >/dev/null
touch "$svc_state/holder-release"
wait "$holder_pid"

# Same impossible --need-mib 40 --limit-mib 32 while direct launch holds slot:
# with --wait 10s it refuses immediately for memory (even with a 40,000-byte arg
# that would exceed the 128 KiB JSON scope packet if command args were encoded);
# with --wait 0 it matches the policy and records busy.
rm -f "$svc_state/direct-ready" "$svc_state/direct-release"
"$bin" run --need-mib 1 -- sh -c "touch '$svc_state/direct-ready'; while ! test -f '$svc_state/direct-release'; do sleep .01; done" 2>"$svc_state/direct-hold.err" &
direct_pid=$!
for _ in {1..400}; do test -e "$svc_state/direct-ready" && break; sleep .01; done
big_arg=$(python3 -c 'print("x" * 40000)')
rc=0
timeout 2 "$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- echo "$big_arg" 2>"$svc_state/scoped-imp-busy.err" || rc=$?
test "$rc" = 75
scoped_imp_busy_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp-busy.err")
"$bin" inspect "$scoped_imp_busy_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .boundary.kind == "created_scope" and .wait == null
' >/dev/null
# A feasible scoped request whose encoded handshake exceeds 128 KiB is rejected
# upfront before queueing.
rc=0
timeout 2 "$bin" run --service --need-mib 1 --limit-mib 32 --wait 10s -- echo "$big_arg" 2>"$svc_state/scoped-oversize.err" || rc=$?
test "$rc" = 1
grep -F 'exceeds 128 KiB' "$svc_state/scoped-oversize.err" >/dev/null
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 -- true 2>"$svc_state/scoped-nowait-busy.err" || rc=$?
test "$rc" = 75
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-nowait-busy.err")" --json |
  jq -e '.outcome == {kind:"deferred", reason:"busy"} and .wait == null' >/dev/null
touch "$svc_state/direct-release"
wait "$direct_pid"

rm -f "$svc_state/holder-ready" "$svc_state/holder-release" "$svc_state/scoped-q-starts"
"$bin" run --service --need-mib 40 --limit-mib 48 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/scoped-h.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
"$bin" run --service --need-mib 40 --limit-mib 48 --wait 10s -- sh -c "echo scoped-q >>'$svc_state/scoped-q-starts'" 2>"$svc_state/scoped-q.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/scoped-q.err" && break; sleep .01; done
test ! -e "$svc_state/scoped-q-starts"
touch "$svc_state/holder-release"
wait "$holder_pid"
wait "$q_pid"
printf 'scoped-q\n' | cmp - "$svc_state/scoped-q-starts"
scoped_q_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-q.err")
"$bin" inspect "$scoped_q_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .boundary.kind == "created_scope"
  and .wait.resolution == "admitted"
' >/dev/null

# Queued scoped request promoted from queue, then deferred during scope
# verification (32 MiB requested in a 32 MiB scope where the helper uses memory)
# must release its reservation before saving the deferred receipt, stay visible
# as a non-cancellable finalising deferred snapshot while the receipt directory
# lock is held, then save a valid receipt and exit 75.
rm -f "$svc_state/qdef-fg-held" "$svc_state/qdef-lock-now" "$svc_state/qdef-lock-held" "$svc_state/qdef-lock-release"
# Hold an exclusive foreground.lock so scoped-qdef queues deterministically,
# then acquire the receipt directory lock BEFORE releasing foreground.lock so
# scoped-qdef is guaranteed to block on save() without any timing race.
python3 - "$svc_state/cede" "$svc_state/qdef-fg-held" "$svc_state/qdef-lock-now" "$svc_state/qdef-lock-held" "$svc_state/qdef-lock-release" <<'PYEOF' &
import fcntl, os, pathlib, sys, time

state_dir, fg_held, lock_now, dir_held, release_path = sys.argv[1:6]
deadline = time.monotonic() + 15.0
fg_fd = os.open(os.path.join(state_dir, "foreground.lock"), os.O_CREAT | os.O_RDWR, 0o600)
dir_fd = None
try:
    fcntl.flock(fg_fd, fcntl.LOCK_EX)
    pathlib.Path(fg_held).write_text("fg-locked\n", encoding="utf-8")
    while not os.path.exists(lock_now) and time.monotonic() < deadline:
        time.sleep(0.005)
    dir_fd = os.open(state_dir, os.O_RDONLY)
    fcntl.flock(dir_fd, fcntl.LOCK_EX)
    pathlib.Path(dir_held).write_text("dir-locked\n", encoding="utf-8")
    os.close(fg_fd)
    fg_fd = None
    while not os.path.exists(release_path) and time.monotonic() < deadline:
        time.sleep(0.01)
finally:
    if fg_fd is not None:
        os.close(fg_fd)
    if dir_fd is not None:
        os.close(dir_fd)
PYEOF
qdef_locker=$!
for _ in {1..400}; do test -e "$svc_state/qdef-fg-held" && break; sleep .01; done
"$bin" run --service --need-mib 32 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-qdef.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/scoped-qdef.err" && break; sleep .01; done
scoped_qdef_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-qdef.err")
touch "$svc_state/qdef-lock-now"
for _ in {1..400}; do test -e "$svc_state/qdef-lock-held" && break; sleep .01; done
# While saving the deferred receipt is blocked, the reservation must already be
# released (total_reserved_bytes == 0) and inspect/explain must see the
# finalising deferred state rather than starting/admitted.
qdef_saw_finalising=0
for _ in {1..400}; do
  if "$bin" status --json | jq -e --arg id "$scoped_qdef_id" '
    .total_reserved_bytes == 0
    and any(.workloads[]; .id == $id and .state == "deferred" and .stale == true
      and .wait.resolution == "deferred" and (.permissions | index("cancel") == null))
  ' >/dev/null; then
    qdef_saw_finalising=1
    break
  fi
  sleep .01
done
test "$qdef_saw_finalising" = 1
"$bin" inspect "$scoped_qdef_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .wait.resolution == "deferred"
  and .view.state == "deferred"
  and .view.stale == true
  and (.view.permissions | index("cancel") == null)
' >/dev/null
"$bin" explain "$scoped_qdef_id" --json | jq -e '
  .state == "deferred" and .stale == true and .wait.resolution == "deferred"
  and (.permissions | index("cancel") == null)
' >/dev/null
touch "$svc_state/qdef-lock-release"
wait "$qdef_locker"
rc=0; wait "$q_pid" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$scoped_qdef_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .wait.resolution == "deferred"
  and .view.stale == false
  and .wait.ended_at_unix_ms <= .sampled_at_unix_ms
' >/dev/null

# Replacing a queued scoped workload's working directory before promotion must
# refuse launch rather than running inside the replacement directory, and must
# release the memory reservation.
rm -rf "$svc_state/wt-dir" "$svc_state/holder-ready" "$svc_state/holder-release"
mkdir "$svc_state/wt-dir"
"$bin" run --service --need-mib 40 --limit-mib 48 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/scoped-wth.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
(cd "$svc_state/wt-dir" && "$bin" run --service --need-mib 40 --limit-mib 48 --wait 10s -- sh -c 'touch ran-in-replacement') 2>"$svc_state/scoped-wtq.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/scoped-wtq.err" && break; sleep .01; done
rm -rf "$svc_state/wt-dir"
mkdir "$svc_state/wt-dir"
touch "$svc_state/holder-release"
wait "$holder_pid"
rc=0; wait "$q_pid" || rc=$?
test "$rc" = 1
test ! -e "$svc_state/wt-dir/ran-in-replacement"
grep -F 'working directory changed while waiting to start' "$svc_state/scoped-wtq.err" >/dev/null
scoped_wtq_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-wtq.err")
"$bin" inspect "$scoped_wtq_id" --json | jq -e '
  .outcome == {kind:"launch_failed"} and .wait.resolution == "admitted"
' >/dev/null
"$bin" run --service --need-mib 40 --limit-mib 48 -- true 2>"$svc_state/scoped-after-wt.err"
# Scoped service launch must also succeed from a search-only (0111) directory.
rm -rf "$svc_state/exec-only"
mkdir -m 0700 "$svc_state/exec-only"
chmod 0111 "$svc_state/exec-only"
scoped_exec_pwd=$(cd "$svc_state/exec-only" && "$bin" run --service --need-mib 4 --limit-mib 32 -- pwd 2>"$svc_state/scoped-exec-only.err")
chmod 0700 "$svc_state/exec-only"
test "$scoped_exec_pwd" = "$svc_state/exec-only"
SCRIPT
echo 'PASS: verified scope obeyed tighter parent slice, covered ordinary children and excluded siblings'

# Creating a new scope from inside a bounded caller scope would make it a
# sibling and drop the caller limit. Cede must refuse before launching or queueing.
if "${scope[@]}" --unit="$unit-caller-scope" -- \
    "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/sibling-escape"; then
  exit 1
fi
grep -F 'without leaving the bounded cgroup' "$state/sibling-escape" >/dev/null
test ! -e "$state/unexpected"
"${scope[@]}" --unit="$unit-caller-scope-svc" -- bash -euo pipefail -s -- "$bin" "$state" <<'ESCAPESVC'
bin=$1 state=$2
esc_state="$state/esc-svc"
mkdir -p "$esc_state"
export XDG_STATE_HOME=$esc_state
(cd / && exec "$bin" serve) >"$esc_state/owner.log" 2>&1 &
esc_pid=$!
cleanup_esc() {
  kill "$esc_pid" 2>/dev/null || true
  wait "$esc_pid" 2>/dev/null || true
}
trap cleanup_esc EXIT
for _ in {1..400}; do grep -q ready "$esc_state/owner.log" && break; sleep .01; done
rc=0
timeout 2 "$bin" run --service --need-mib 1 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$esc_state/escape.err" || rc=$?
test "$rc" = 1
grep -F 'without leaving the bounded cgroup' "$esc_state/escape.err" >/dev/null
test ! -e "$state/unexpected"
ESCAPESVC
echo 'PASS: refused to escape a bounded caller scope into a sibling scope'

# Missing controllers: move into a real cgroup v2 child with no controllers and
# verify both inherited and --limit-mib launches refuse before running.
systemd-run --user --quiet --collect --scope --slice="$base_slice" \
  --unit="$unit-nocontroller" -p Delegate=yes -p RuntimeMaxSec=15s -- \
  python3 - "$bin" "$state" <<'PYEOF'
import os, pathlib, subprocess, sys

bin_path, state_dir = sys.argv[1], sys.argv[2]
cg = pathlib.Path("/sys/fs/cgroup" + pathlib.Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1])
sub = cg / "no-controllers"
sub.mkdir()
try:
    (sub / "cgroup.procs").write_text(str(os.getpid()))
    assert not (sub / "memory.max").exists(), "expected missing memory controller"
    env = dict(os.environ, XDG_STATE_HOME=state_dir)
    for args in [
        [bin_path, "run", "--need-mib", "1", "--", "touch", f"{state_dir}/unexpected"],
        [bin_path, "run", "--need-mib", "1", "--limit-mib", "32", "--", "touch", f"{state_dir}/unexpected"],
    ]:
        proc = subprocess.run(args, env=env, capture_output=True, text=True)
        assert proc.returncode != 0, f"expected refusal for {args}"
        assert "cannot verify memory controller" in proc.stderr, proc.stderr
        assert not os.path.exists(f"{state_dir}/unexpected")
finally:
    (cg / "cgroup.procs").write_text(str(os.getpid()))
    sub.rmdir()
PYEOF
echo 'PASS: refused launch when memory controller is missing'

# Broken scope launchers test that Cede rejects a missing scope, a looser
# MemoryMax than requested and a nonzero MemorySwapMax.
real_systemd_run=$(command -v systemd-run)
mkdir -p "$state/fake-noop" "$state/fake-loose" "$state/fake-swap"
cat >"$state/fake-noop/systemd-run" <<'SH'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  if [[ $1 == -- ]]; then shift; exec "$@"; fi
  shift
done
exit 1
SH
cat >"$state/fake-loose/systemd-run" <<SH
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
  if [[ \$arg == MemoryMax=* ]]; then args+=(MemoryMax=67108864); else args+=("\$arg"); fi
done
exec "$real_systemd_run" "\${args[@]}"
SH
cat >"$state/fake-swap/systemd-run" <<SH
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
  if [[ \$arg == MemorySwapMax=0 ]]; then args+=(MemorySwapMax=4194304); else args+=("\$arg"); fi
done
exec "$real_systemd_run" "\${args[@]}"
SH
chmod +x "$state/fake-noop/systemd-run" "$state/fake-loose/systemd-run" "$state/fake-swap/systemd-run"

if systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
    --unit="$unit-fake-noop" -p RuntimeMaxSec=20s -- \
    env PATH="$state/fake-noop:$PATH" XDG_STATE_HOME="$state" \
    "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/fake-noop.err"; then
  exit 1
fi
grep -F 'did not enter the requested scope' "$state/fake-noop.err" >/dev/null
test ! -e "$state/unexpected"

if systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
    --unit="$unit-fake-loose" -p RuntimeMaxSec=20s -- \
    env PATH="$state/fake-loose:$PATH" XDG_STATE_HOME="$state" \
    "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/fake-loose.err"; then
  exit 1
fi
grep -F 'could not verify the requested memory limit' "$state/fake-loose.err" >/dev/null
test ! -e "$state/unexpected"
echo 'PASS: refused launch when target scope path or memory limit verification failed'

parent_cg=$(systemctl --user show "$parent_slice" -p ControlGroup --value)
if [[ -n $parent_cg && -e "/sys/fs/cgroup$parent_cg/memory.swap.max" ]]; then
  if systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
      --unit="$unit-fake-swap" -p RuntimeMaxSec=20s -- \
      env PATH="$state/fake-swap:$PATH" XDG_STATE_HOME="$state" \
      "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/fake-swap.err"; then
    exit 1
  fi
  grep -F 'could not verify a zero swap limit' "$state/fake-swap.err" >/dev/null
  test ! -e "$state/unexpected"
  echo 'PASS: refused launch when swap limit verification failed'
else
  echo 'SKIP: swap controller not exposed in target slice'
fi

# A long XDG_STATE_HOME (>90 bytes) containing a literal $HOME segment must
# still succeed without sun_path overflow or systemd variable expansion.
long_state="$state/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/\$HOME/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
mkdir -p "$long_state"
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-long-state" -p RuntimeMaxSec=20s -- \
  env XDG_STATE_HOME="$long_state" "$bin" run --need-mib 1 --limit-mib 32 -- true 2>"$state/long-state.err"
long_id=$(awk '/^cede: receipt / {print $3}' "$state/long-state.err")
XDG_STATE_HOME="$long_state" "$bin" inspect "$long_id" --json | jq -e '.outcome == {kind:"exited", code:0}' >/dev/null

# An immediately failing systemd-run must fail quickly instead of waiting 10s.
mkdir -p "$state/fake-fail"
cat >"$state/fake-fail/systemd-run" <<SH
#!/usr/bin/env bash
touch "$state/fake-fail-ran"
exit 1
SH
chmod +x "$state/fake-fail/systemd-run"
rc=0
timeout 3 systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-fake-fail" -p RuntimeMaxSec=20s -- \
  env PATH="$state/fake-fail:$PATH" XDG_STATE_HOME="$state" \
  "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/fake-fail.err" || rc=$?
test "$rc" != 0
test "$rc" != 124
test -e "$state/fake-fail-ran"
grep -F 'could not create a verified Linux memory scope' "$state/fake-fail.err" >/dev/null
test ! -e "$state/unexpected"

# If a queued scoped request fails during scope preparation after promotion,
# Cede must still persist a launch_failed receipt for its announced ID.
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-fake-fail-svc" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" <<'FAILSVC'
bin=$1 state=$2
fsvc="$state/fail-svc"
mkdir -p "$fsvc"
export XDG_STATE_HOME=$fsvc
(cd / && PATH="$state/fake-fail:$PATH" exec "$bin" serve) >"$fsvc/owner.log" 2>&1 &
fpid=$!
cleanup_fsvc() {
  kill "$fpid" 2>/dev/null || true
  wait "$fpid" 2>/dev/null || true
}
trap cleanup_fsvc EXIT
for _ in {1..400}; do grep -q ready "$fsvc/owner.log" && break; sleep .01; done
"$bin" run --service --need-mib 40 -- sh -c "touch '$fsvc/h-ready'; while ! test -f '$fsvc/h-release'; do sleep .01; done" 2>"$fsvc/h.err" &
hpid=$!
for _ in {1..400}; do test -e "$fsvc/h-ready" && break; sleep .01; done
"$bin" run --service --need-mib 40 --limit-mib 48 --wait 10s -- true 2>"$fsvc/q.err" &
qpid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$fsvc/q.err" && break; sleep .01; done
qid=$(awk '/^cede: receipt / {print $3}' "$fsvc/q.err")
touch "$fsvc/h-release"
wait "$hpid"
rc=0; wait "$qpid" || rc=$?
test "$rc" = 1
"$bin" inspect "$qid" --json | jq -e '
  .outcome.kind == "launch_failed" and .view.state == "launch_failed" and .wait.resolution == "admitted"
' >/dev/null
FAILSVC
echo 'PASS: long state paths and fast launcher failures handled cleanly'

if [[ -n $service_pid ]]; then
  svc_rc=0
  wait "$service_pid" || svc_rc=$?
  service_pid=''
  cat "$state/service.log"
  if [[ $svc_rc != 0 ]]; then
    exit "$svc_rc"
  fi
else
  "${scope[@]}" --unit="$unit-service" -- bash tests/service.sh "$bin"
fi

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
