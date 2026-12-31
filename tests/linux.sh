#!/usr/bin/env bash
# Exercise the installed user manager and kernel, not a simulated cgroup tree.
set -euo pipefail
bin=$(realpath "${1:-target/debug/cede}")
state=$(mktemp -d)
base_slice="${CEDE_TEST_SLICE:-app.slice}"
parent_slice="${base_slice%.slice}-cedetest_$$.slice"
service_slice="${base_slice%.slice}-cedesvc_$$.slice"
guard_slice="${base_slice%.slice}-cedeguard_$$.slice"
high_slice="${base_slice%.slice}-cedehigh_$$.slice"
high_svc_slice="${base_slice%.slice}-cedehighsvc_$$.slice"
high_only_slice="${base_slice%.slice}-cedehighonly_$$.slice"
high_only_child_slice="${high_only_slice%.slice}-max.slice"
term_slice="${base_slice%.slice}-cedeterm_$$.slice"
unit="cede-test-$$"
service_pid=''
guard_pid=''
cleaning=0
cleaned=0
cleanup() {
  if [[ $cleaned != 0 ]]; then return 0; fi
  cleaned=1
  cleaning=1
  set +e
  local pid part slice jobs_slice
  # Tell both to stop before waiting for either, so they clean up at the same time.
  for pid in $service_pid $guard_pid; do kill "$pid" 2>/dev/null || true; done
  for pid in $service_pid $guard_pid; do wait "$pid" 2>/dev/null || true; done
  for part in service guard; do
    systemctl --user kill --signal=SIGKILL "$unit-$part.scope" 2>/dev/null || true
    systemctl --user stop "$unit-$part.scope" 2>/dev/null || true
  done
  for slice in "$parent_slice" "$service_slice" "$guard_slice" "$high_slice" "$high_svc_slice" "$high_only_child_slice" "$term_slice"; do
    jobs_slice="${slice%.slice}-cedejobs.slice"
    systemctl --user stop "$jobs_slice" 2>/dev/null || true
    systemctl --user revert "$jobs_slice" 2>/dev/null || true
  done
  systemctl --user stop "$parent_slice" 2>/dev/null || true
  systemctl --user revert "$parent_slice" 2>/dev/null || true
  systemctl --user stop "$service_slice" 2>/dev/null || true
  systemctl --user revert "$service_slice" 2>/dev/null || true
  systemctl --user stop "$guard_slice" 2>/dev/null || true
  systemctl --user revert "$guard_slice" 2>/dev/null || true
  systemctl --user stop "$high_slice" 2>/dev/null || true
  systemctl --user revert "$high_slice" 2>/dev/null || true
  systemctl --user stop "$high_svc_slice" 2>/dev/null || true
  systemctl --user revert "$high_svc_slice" 2>/dev/null || true
  systemctl --user stop "$high_only_child_slice" 2>/dev/null || true
  systemctl --user revert "$high_only_child_slice" 2>/dev/null || true
  systemctl --user stop "$high_only_slice" 2>/dev/null || true
  systemctl --user revert "$high_only_slice" 2>/dev/null || true
  systemctl --user stop "$term_slice" 2>/dev/null || true
  systemctl --user revert "$term_slice" 2>/dev/null || true
  rm -rf "$state" "${disk:-$state}"
}
trap cleanup EXIT
# Without this, a failed check ends the run with no sign of where it stopped.
set -o errtrace
trap 'if [[ $- == *e* ]]; then printf "Linux check failed at line %s: %.300s\n" "$LINENO" "$BASH_COMMAND" >&2; fi' ERR
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 143; fi' TERM
trap 'if [[ $cleaning == 0 ]]; then cleaning=1; exit 130; fi' INT
export XDG_STATE_HOME="$state"
quiet_host="$state/quiet-host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$quiet_host"
export CEDE_TEST_HOST_READINGS="$quiet_host"
scope=(systemd-run --user --scope --quiet --collect --slice="$base_slice"
       -p MemoryMax=128M -p MemorySwapMax=0 -p RuntimeMaxSec=30s)
systemctl --user set-property --runtime "$service_slice" MemoryMax=128M MemorySwapMax=0
systemctl --user set-property --runtime "$guard_slice" MemoryMax=128M MemorySwapMax=0
service_checks=(systemd-run --user --scope --quiet --collect -p RuntimeMaxSec=300s
       --slice="$service_slice" --unit="$unit-service" -- bash tests/service.sh "$bin")
guard_checks=(systemd-run --user --scope --quiet --collect -p RuntimeMaxSec=300s
       --slice="$guard_slice" --unit="$unit-guard" -- bash tests/service-guard.sh "$bin")

# Run the isolated service suites alongside direct/scope checks when using the
# default slice; stay sequential under a caller-supplied tight CEDE_TEST_SLICE.
if [[ -z ${CEDE_TEST_SLICE:-} ]]; then
  "${service_checks[@]}" >"$state/service.log" 2>&1 &
  service_pid=$!
  "${guard_checks[@]}" >"$state/guard.log" 2>&1 &
  guard_pid=$!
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

# Clean file cache does not block a request, because Linux can drop it. Cache
# that a running program has mapped does, and so does a memory-backed file.
disk=$(mktemp -d "$(dirname "$bin")/cede-cache-test.XXXXXX")
cat >"$state/cache.sh" <<'SH'
set -eu
bin=$1 disk=$2 kind=$3
# Linux charges cache to the group that first reads or writes the file.
write_blob() { rm -f "$disk/blob"; head -c 80M /dev/zero >"$disk/blob"; sync "$disk/blob"; }
case $kind in
  clean) cat "$disk/blob" >/dev/null ;;
  mapped)
    write_blob
    python3 -c '
import mmap, pathlib, sys, time
disk = pathlib.Path(sys.argv[1])
with open(disk / "blob", "rb") as f:
    view = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
    for at in range(0, len(view), 4096):
        view[at]
    (disk / "mapped").touch()
    while not (disk / "release").exists():
        time.sleep(0.01)
' "$disk" &
    while ! test -e "$disk/mapped"; do sleep .01; done ;;
  shared) head -c 80M /dev/zero >"/dev/shm/cede-cache-test-$PPID"
    trap 'rm -f "/dev/shm/cede-cache-test-$PPID"' EXIT ;;
esac
rc=0
"$bin" run --need-mib 60 -- true || rc=$?
touch "$disk/release"
wait
exit "$rc"
SH
for kind in clean mapped shared; do
  want=75
  rm -f "$disk/mapped" "$disk/release"
  if [[ $kind == clean ]]; then
    want=0
    # The job reads the file once, just before the check. Linux has little time to drop
    # the cache then, and does not see it as cache in regular use.
    head -c 80M /dev/zero >"$disk/blob"
    sync "$disk/blob"
    dd if="$disk/blob" iflag=nocache count=0 status=none
  fi
  rc=0
  "${scope[@]}" --unit="$unit-cache-$kind" -- sh "$state/cache.sh" "$bin" "$disk" "$kind" 2>"$state/err" || rc=$?
  if [[ $rc != "$want" ]]; then
    head -10 "$state/err" >&2
    echo "The $kind cache case exited $rc, expected $want." >&2
    exit 1
  fi
  cache_id=$(awk '/^cede: receipt / {print $3}' "$state/err")
  "$bin" inspect "$cache_id" --json | jq -e --arg kind "$kind" '
    .memory.limits[0] | .current_bytes >= 75497472
    and if $kind == "clean" then .reclaimable_bytes >= 73400320 else .reclaimable_bytes < 10485760 end
  ' >/dev/null
  if [[ $kind == clean ]]; then
    "$bin" inspect "$cache_id" | grep -F ' of file cache that Linux can reclaim' >/dev/null
    "$bin" explain "$cache_id" | grep -F ' of file cache that Linux can reclaim' >/dev/null
  fi
done
rm -rf "$disk"
echo 'PASS: only clean, unmapped file cache counted as reclaimable'
run75 refused 129
test ! -s "$state/out"
jq -e '.outcome.kind == "deferred" and .outcome.reason == "memory"
  and .memory.headroom_bytes < .requested_bytes' "$state/refused" >/dev/null
test "$id" != "$first"
"$bin" inspect "$first" | grep -F 'exited 75'
if jq -e '.memory.static_limit.kind == "memory_high"' "$state/refused" >/dev/null; then
  "$bin" inspect "$id" | grep -F 'did not start. The request exceeds the cgroup memory.high throttle. Cede did not queue it.'
else
  "$bin" inspect "$id" | grep -F 'did not start. The request exceeds the cgroup memory.max limit. Cede did not queue it.'
fi
"$bin" inspect "$first" --json | cmp - "$state/child"
if grep -RqE 'child ran|cede-test-private-value' "$state/cede"; then exit 1; fi
for _ in {1..500}; do
  if [[ $(systemctl --user show "$unit-child.scope" -p LoadState --value) == not-found ]]; then break; fi
  sleep .01
done
test "$(systemctl --user show "$unit-child.scope" -p LoadState --value)" = not-found
"$bin" inspect "$first" --json | cmp - "$state/child"
"$bin" status --recent 10 --json | jq -e --arg child "$first" --arg refused "$id" '
  any(.recent[]; .id == $child and .state == "completed" and .outcome == {kind:"exited", code:75})
  and any(.recent[]; .id == $refused and .state == "deferred" and .outcome == {kind:"deferred", reason:"memory"})
' >/dev/null
echo 'PASS: foreground exit 75 and pre-launch deferral remain distinct after collection'

# Nested requests share the same slot even if the first child is not allocating.
rc=0
"${scope[@]}" --unit="$unit-nested" -- "$bin" run --need-mib 1 -- \
  "$bin" run --need-mib 1 -- true 2>"$state/nested" || rc=$?
test "$rc" = 75
nested=$(awk '/^cede: receipt / {id=$3} END {print id}' "$state/nested")
"$bin" inspect "$nested" --json | jq -e '.outcome.reason == "busy"' >/dev/null
"$bin" inspect "$nested" | grep -F 'Cede had no free place to run it.'
echo 'PASS: simultaneous admission refused'

# Issue #23: Count memory.high (the memory throttle) alongside memory.max
# across the leaf cgroup and every visible ancestor.
rc=0
systemd-run --user --scope --quiet --collect --slice="$base_slice" \
  --unit="$unit-high-refuse" -p MemoryHigh=64M -p MemoryMax=128M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  "$bin" run --need-mib 80 -- touch "$state/unexpected" 2>"$state/high-refuse.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
high_ref_id=$(awk '/^cede: receipt / {print $3}' "$state/high-refuse.err")
"$bin" inspect "$high_ref_id" --json | jq -e '
  .schema == 3
  and .outcome == {kind:"deferred", reason:"memory"}
  and .memory.ceiling_bytes <= 67108864
  and .memory.binding_limit.kind == "memory_high"
  and .memory.binding_limit.limit_bytes == 67108864
  and .memory.limits[0].max_bytes == 134217728
  and .memory.limits[0].high_bytes == 67108864
' >/dev/null
"$bin" inspect "$high_ref_id" | grep -F 'The request exceeds the cgroup memory.high throttle.' >/dev/null
"$bin" inspect "$high_ref_id" | grep -F 'The binding limit was memory.high on ' >/dev/null
"$bin" explain "$high_ref_id" --json | jq -e '
  .binding_limit.kind == "memory_high"
  and .static_limit.kind == "memory_high"
  and (.next_step | contains("raise memory.high"))
' >/dev/null
"$bin" explain "$high_ref_id" | grep -F 'The check-time binding limit was memory.high on ' >/dev/null

# A request that fits below memory.high is admitted and records memory_high as binding.
systemd-run --user --scope --quiet --collect --slice="$base_slice" \
  --unit="$unit-high-admit" -p MemoryHigh=64M -p MemoryMax=128M -p MemorySwapMax=0 -p RuntimeMaxSec=20s -- \
  "$bin" run --need-mib 1 -- true 2>"$state/high-admit.err"
high_admit_id=$(awk '/^cede: receipt / {print $3}' "$state/high-admit.err")
"$bin" inspect "$high_admit_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .memory.binding_limit.kind == "memory_high"
  and .memory.limits[0].high_bytes == 67108864
' >/dev/null

# A scope with only memory.high and no memory.max refuses --limit-mib sibling
# escape, refuses inherited launch when no ancestor has memory.max, or retains
# the finite ancestor memory.max alongside the leaf throttle when one exists.
if systemd-run --user --scope --quiet --collect --slice="$base_slice" \
    --unit="$unit-high-escape" -p MemoryHigh=64M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- \
    "$bin" run --need-mib 1 --limit-mib 128 -- touch "$state/unexpected" 2>"$state/high-escape.err"; then
  exit 1
fi
grep -F 'without leaving the bounded cgroup' "$state/high-escape.err" >/dev/null
test ! -e "$state/unexpected"
base_has_hard_limit=0
base_cg=$(systemctl --user show "$base_slice" -p ControlGroup --value)
if [[ -n $base_cg ]]; then
  walk_dir="/sys/fs/cgroup$base_cg"
  while [[ $walk_dir != /sys/fs/cgroup && $walk_dir != / ]]; do
    if [[ -r "$walk_dir/memory.max" && $(<"$walk_dir/memory.max") != max ]]; then
      base_has_hard_limit=1
      break
    fi
    walk_dir=$(dirname "$walk_dir")
  done
  if [[ $base_has_hard_limit == 0 && -r /sys/fs/cgroup/memory.max && $(</sys/fs/cgroup/memory.max) != max ]]; then
    base_has_hard_limit=1
  fi
fi
if [[ $base_has_hard_limit == 0 ]]; then
  if systemd-run --user --scope --quiet --collect --slice="$base_slice" \
      --unit="$unit-high-only" -p MemoryHigh=64M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- \
      "$bin" run --need-mib 1 -- touch "$state/unexpected" 2>"$state/high-only.err"; then
    exit 1
  fi
  grep -F 'memory.high without a finite memory.max hard limit' "$state/high-only.err" >/dev/null
  if grep -F -- '--limit-mib' "$state/high-only.err"; then exit 1; fi
  test ! -e "$state/unexpected"

else
  systemd-run --user --scope --quiet --collect --slice="$base_slice" \
    --unit="$unit-high-only" -p MemoryHigh=64M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- \
    "$bin" run --need-mib 1 -- true 2>"$state/high-only.err"
  ho_leaf_id=$(awk '/^cede: receipt / {print $3}' "$state/high-only.err")
  "$bin" inspect "$ho_leaf_id" --json | jq -e '
    .outcome == {kind:"exited", code:0}
    and .memory.limits[0].high_bytes == 67108864
    and .memory.limits[0].max_bytes == null
    and any(.memory.limits[1:][]; .max_bytes != null)
  ' >/dev/null
fi

# Ancestor slice with MemoryHigh tighter than both ancestor MemoryMax and child --limit-mib.
systemctl --user set-property --runtime "$high_slice" MemoryHigh=48M MemoryMax=128M MemorySwapMax=0
systemd-run --user --quiet --collect --scope --slice="$high_slice" \
  --unit="$unit-high-parent" -p RuntimeMaxSec=25s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$high_slice" <<'HIGHSCRIPT'
bin=$1 state=$2 high_slice=$3
export XDG_STATE_HOME=$state

rc=0
"$bin" run --need-mib 60 --limit-mib 96 -- touch "$state/unexpected" 2>"$state/high-anc-ref.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
anc_ref_id=$(awk '/^cede: receipt / {print $3}' "$state/high-anc-ref.err")
"$bin" inspect "$anc_ref_id" --json | jq -e --arg slice "/$high_slice" '
  .schema == 3
  and .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .memory.ceiling_bytes <= 50331648
  and .memory.binding_limit.kind == "memory_high"
  and (.memory.binding_limit.path | endswith($slice))
  and .memory.binding_limit.limit_bytes == 50331648
  and any(.memory.limits[]; (.path | endswith($slice)) and .max_bytes == 134217728 and .high_bytes == 50331648)
' >/dev/null

"$bin" run --need-mib 1 --limit-mib 96 -- true 2>"$state/high-anc-ok.err"
anc_ok_id=$(awk '/^cede: receipt / {print $3}' "$state/high-anc-ok.err")
"$bin" inspect "$anc_ok_id" --json | jq -e --arg slice "/$high_slice" '
  .outcome == {kind:"exited", code:0}
  and .memory.binding_limit.kind == "memory_high"
  and (.memory.binding_limit.path | endswith($slice))
' >/dev/null

# Queued and expired scoped request (--need-mib 28 --limit-mib 32) under the
# 48 MiB parent memory.high reports static_limit 32 MiB (the requested scope
# ceiling) separately from binding_limit 48 MiB (the parent throttle) both
# while queued and after expiry.
qsvc="$state/high-qscope-svc"
mkdir -p "$qsvc"
qhold_pid=''
qwait_pid=''
(cd / && XDG_STATE_HOME="$qsvc" exec "$bin" serve) >"$qsvc/owner.log" 2>&1 &
qsvc_pid=$!
cleanup_qsvc() {
  touch "$qsvc/hold-release" 2>/dev/null || true
  if [[ -n $qwait_pid ]]; then kill "$qwait_pid" 2>/dev/null || true; wait "$qwait_pid" 2>/dev/null || true; fi
  if [[ -n $qhold_pid ]]; then kill "$qhold_pid" 2>/dev/null || true; wait "$qhold_pid" 2>/dev/null || true; fi
  kill "$qsvc_pid" 2>/dev/null || true
  wait "$qsvc_pid" 2>/dev/null || true
}
trap cleanup_qsvc EXIT
for _ in {1..400}; do grep -q ready "$qsvc/owner.log" && break; sleep .01; done
XDG_STATE_HOME="$qsvc" "$bin" run --service --need-mib 28 -- sh -c "touch '$qsvc/hold-ready'; while ! test -f '$qsvc/hold-release'; do sleep .01; done" 2>"$qsvc/hold.err" &
qhold_pid=$!
for _ in {1..400}; do test -e "$qsvc/hold-ready" && break; sleep .01; done
XDG_STATE_HOME="$qsvc" "$bin" run --service --need-mib 28 --limit-mib 32 --wait 1500ms -- touch "$state/unexpected" 2>"$qsvc/wait.err" &
qwait_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$qsvc/wait.err" && break; sleep .01; done
qw_id=$(awk '/^cede: receipt / {print $3}' "$qsvc/wait.err")
XDG_STATE_HOME="$qsvc" "$bin" inspect "$qw_id" --json | jq -e --arg slice "/$high_slice" '
  .outcome == {kind:"queued", reason:"memory"}
  and .boundary.requested_limit_bytes == 33554432
  and .memory.binding_limit.kind == "memory_high"
  and (.memory.binding_limit.path | endswith($slice))
  and .memory.static_limit.kind == "memory_max"
  and .memory.static_limit.limit_bytes == 33554432
' >/dev/null
rc=0; wait "$qwait_pid" || rc=$?; qwait_pid=''
test "$rc" = 75
test ! -e "$state/unexpected"
XDG_STATE_HOME="$qsvc" "$bin" inspect "$qw_id" --json | jq -e --arg slice "/$high_slice" '
  .outcome == {kind:"deferred", reason:"memory"}
  and .wait.resolution == "expired"
  and .boundary.requested_limit_bytes == 33554432
  and .memory.binding_limit.kind == "memory_high"
  and (.memory.binding_limit.path | endswith($slice))
  and .memory.static_limit.kind == "memory_max"
  and .memory.static_limit.limit_bytes == 33554432
' >/dev/null
XDG_STATE_HOME="$qsvc" "$bin" explain "$qw_id" --json | jq -e '
  .binding_limit.kind == "memory_high"
  and .static_limit.kind == "memory_max"
  and .static_limit.limit_bytes == 33554432
' >/dev/null
touch "$qsvc/hold-release"
wait "$qhold_pid"; qhold_pid=''
HIGHSCRIPT

# Ancestor slice with ONLY MemoryHigh=48M (no MemoryMax on the slice) still
# constrains a child scope created with --limit-mib 96, and a service inside a
# MemoryMax=128M child slice under that slice exposes the high-only ancestor on
# v6 control replies while rejecting older v5 control requests.
systemctl --user set-property --runtime "$high_only_slice" MemoryHigh=48M MemorySwapMax=0
systemctl --user set-property --runtime "$high_only_child_slice" MemoryMax=128M MemorySwapMax=0
systemd-run --user --quiet --collect --scope --slice="$high_only_child_slice" \
  --unit="$unit-high-only-parent" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$high_only_slice" "$high_only_child_slice" <<'HIGHONLY'
bin=$1 state=$2 high_only_slice=$3 scope_unit=$4
export XDG_STATE_HOME=$state

# Start a service in the MemoryMax=128M scope under the MemoryHigh=48M-only slice.
hosvc="$state/ho-svc"
mkdir -p "$hosvc"
(cd / && XDG_STATE_HOME="$hosvc" exec "$bin" serve) >"$hosvc/owner.log" 2>&1 &
hopid=$!
cleanup_hosvc() {
  kill "$hopid" 2>/dev/null || true
  wait "$hopid" 2>/dev/null || true
}
trap cleanup_hosvc EXIT
for _ in {1..400}; do grep -q ready "$hosvc/owner.log" && break; sleep .01; done

# v6 client sees both the leaf MemoryMax and the high-only ancestor slice.
XDG_STATE_HOME="$hosvc" "$bin" status --json | jq -e --arg slice "/$high_only_slice" '
  .service_state == "running"
  and .binding_limit.kind == "memory_high"
  and (.binding_limit.path | endswith($slice))
  and any(.enforced_limits[]; (.path | endswith($slice)) and .high_bytes == 50331648 and .max_bytes == null)
' >/dev/null

# Older v5 control clients are rejected with a clear version mismatch error.
python3 - "$hosvc/cede/owner.sock" "$hosvc/cede/owner.token" <<'PYEOF'
import json, pathlib, socket, sys

sock_path, token_path = sys.argv[1], sys.argv[2]
token = pathlib.Path(token_path).read_text(encoding="utf-8").strip()
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
    s.settimeout(5.0)
    s.connect(sock_path)
    s.send(b"\x05" + json.dumps({"Status": {"token": token}}).encode())
    reply = json.loads(s.recv(65536).decode())
err = reply.get("Error", "")
assert "version is unsupported" in err and "version 5" in err and "control version 6" in err, reply
PYEOF

# The work group remains bounded when its parent has only a memory.high throttle.
systemctl --user set-property --runtime "$scope_unit" MemoryMax=infinity
XDG_STATE_HOME="$hosvc" "$bin" status --json | jq -e '
  .service_state == "running" and .binding_limit.kind == "memory_high"
' >/dev/null
XDG_STATE_HOME="$hosvc" "$bin" run --service --need-mib 1 -- true

HIGHONLY

systemd-run --user --quiet --collect --scope --slice="$high_only_slice" \
  --unit="$unit-high-only-scope" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$high_only_slice" <<'HIGHONLY_SCOPE'
bin=$1 state=$2 high_only_slice=$3
export XDG_STATE_HOME=$state

rc=0
"$bin" run --need-mib 60 --limit-mib 96 -- touch "$state/unexpected" 2>"$state/high-only-anc.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
ho_id=$(awk '/^cede: receipt / {print $3}' "$state/high-only-anc.err")
"$bin" inspect "$ho_id" --json | jq -e --arg slice "/$high_only_slice" '
  .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .memory.binding_limit.kind == "memory_high"
  and (.memory.binding_limit.path | endswith($slice))
  and any(.memory.limits[]; (.path | endswith($slice)) and .high_bytes == 50331648 and (.max_bytes == null))
' >/dev/null
HIGHONLY_SCOPE

# Service mode with MemoryHigh=64M and MemoryMax=128M: verify status, doctor,
# upfront refusal above memory.high, immediate refusal when usage crosses the
# remaining memory.high budget while memory.max has room, and --wait queueing
# until external memory drops below memory.high.
systemctl --user set-property --runtime "$high_svc_slice" MemoryHigh=64M MemoryMax=128M MemorySwapMax=0
systemd-run --user --quiet --collect --scope --slice="$high_svc_slice" \
  --unit="$unit-high-svc" -p RuntimeMaxSec=60s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$high_svc_slice" <<'HIGHSVC'
bin=$1 state=$2 scope_unit=$3
hsvc="$state/high-svc"
mkdir -p "$hsvc"
export XDG_STATE_HOME=$hsvc
ext_pid=''
q_pid=''
t_r1=''
t_l1=''
t_s2=''
(cd / && exec "$bin" serve) >"$hsvc/owner.log" 2>&1 &
hpid=$!
cleanup_hsvc() {
  touch "$hsvc/ext-release" "$hsvc/tight-r1-release" 2>/dev/null || true
  for p in "$t_s2" "$t_l1" "$t_r1" "$q_pid" "$ext_pid"; do
    if [[ -n $p ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  done
  kill "$hpid" 2>/dev/null || true
  wait "$hpid" 2>/dev/null || true
}
trap cleanup_hsvc EXIT
for _ in {1..400}; do grep -q ready "$hsvc/owner.log" && break; sleep .01; done

"$bin" status --json | jq -e --arg slice "/$scope_unit" '
  .service_state == "running"
  and .binding_limit.kind == "memory_high"
  and any(.enforced_limits[]; (.path | endswith($slice)) and .max_bytes == 134217728 and .high_bytes == 67108864)
' >/dev/null
"$bin" status | grep -F 'The binding limit for service jobs is memory.high on ' >/dev/null
"$bin" doctor --json | jq -e '.enforced_limits[0].high_bytes == 67108864' >/dev/null

# Exceeding memory.high (80 MiB > 64 MiB) refuses upfront even with --wait.
rc=0
"$bin" run --service --need-mib 80 --wait 10s -- touch "$state/unexpected" 2>"$hsvc/imp.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
if grep -Fq 'cede: queued ' "$hsvc/imp.err"; then exit 1; fi
grep -F 'Cede did not queue' "$hsvc/imp.err" >/dev/null
imp_id=$(awk '/^cede: receipt / {print $3}' "$hsvc/imp.err")
"$bin" inspect "$imp_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .wait == null
  and .memory.binding_limit.kind == "memory_high"
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null

# Touch 36 MiB in the same scope: ~92 MiB remains below memory.max (128 MiB),
# but only ~28 MiB remains below memory.high (64 MiB). A 40 MiB request must
# refuse immediately without --wait, and queue then run once with --wait.
python3 - "$hsvc/ext-ready" "$hsvc/ext-release" <<'PYEOF' &
import os, pathlib, sys, time

ready_path, release_path = sys.argv[1], sys.argv[2]
buf = bytearray(36 * 1024 * 1024)
for off in range(0, len(buf), 4096):
    buf[off] = 1
pathlib.Path(ready_path).write_text("ready\n", encoding="utf-8")
deadline = time.monotonic() + 20.0
while not os.path.exists(release_path) and time.monotonic() < deadline:
    time.sleep(0.01)
PYEOF
ext_pid=$!
for _ in {1..400}; do test -e "$hsvc/ext-ready" && break; sleep .01; done

rc=0
"$bin" run --service --need-mib 40 --wait 0 -- touch "$state/unexpected" 2>"$hsvc/nowait.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
nw_id=$(awk '/^cede: receipt / {print $3}' "$hsvc/nowait.err")
"$bin" inspect "$nw_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .memory.binding_limit.kind == "memory_high"
  and .memory.headroom_bytes < 41943040
' >/dev/null
"$bin" inspect "$nw_id" | grep -F 'The memory.high throttle on ' >/dev/null
"$bin" explain "$nw_id" --json | jq -e '
  .binding_limit.kind == "memory_high"
  and (.summary | contains("below the memory.high throttle"))
' >/dev/null

"$bin" run --service --need-mib 40 --wait 10s -- sh -c "echo high-ran >>'$hsvc/starts'" 2>"$hsvc/wait.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$hsvc/wait.err" && break; sleep .01; done
grep -F 'The binding limit is memory.high on ' "$hsvc/wait.err" >/dev/null
q_id=$(awk '/^cede: receipt / {print $3}' "$hsvc/wait.err")
test ! -e "$hsvc/starts"
"$bin" status --json | jq -e --arg id "$q_id" '
  any(.workloads[]; .id == $id and .state == "queued" and .queue.binding_limit.kind == "memory_high")
' >/dev/null
"$bin" inspect "$q_id" --json | jq -e '
  .outcome == {kind:"queued", reason:"memory"}
  and .memory.binding_limit.kind == "memory_high"
  and .view.queue.binding_limit.kind == "memory_high"
' >/dev/null
"$bin" explain "$q_id" --json | jq -e '
  .state == "queued" and .binding_limit.kind == "memory_high"
  and (.summary | contains("below the memory.high throttle"))
' >/dev/null

touch "$hsvc/ext-release"
wait "$ext_pid"; ext_pid=''
wait "$q_pid"; q_pid=''
printf 'high-ran\n' | cmp - "$hsvc/starts"
"$bin" inspect "$q_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .wait.resolution == "admitted"
  and .memory.binding_limit.kind == "memory_high"
' >/dev/null

# Lowering memory.high while a large request waits must defer that newly
# impossible waiter immediately and unblock smaller waiters behind its bypass
# barrier rather than stalling the queue until the deadline.
"$bin" run --service --need-mib 24 -- sh -c "
  touch '$hsvc/tight-r1-ready'
  while ! test -f '$hsvc/tight-r1-release'; do sleep .01; done
" 2>"$hsvc/tight-r1.err" &
t_r1=$!
for _ in {1..400}; do test -e "$hsvc/tight-r1-ready" && break; sleep .01; done

"$bin" run --service --need-mib 44 --wait 30s -- touch "$hsvc/tight-l1-ran" 2>"$hsvc/tight-l1.err" &
t_l1=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$hsvc/tight-l1.err" && break; sleep .01; done
t_l1_id=$(awk '/^cede: receipt / {print $3}' "$hsvc/tight-l1.err")

"$bin" run --service --need-mib 8 --wait 10s -- true 2>"$hsvc/tight-s1.err"

"$bin" run --service --need-mib 16 --wait 10s -- sh -c "echo s2-ran >>'$hsvc/tight-s2-starts'" 2>"$hsvc/tight-s2.err" &
t_s2=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$hsvc/tight-s2.err" && break; sleep .01; done
t_s2_id=$(awk '/^cede: receipt / {print $3}' "$hsvc/tight-s2.err")

"$bin" status --json | jq -e --arg l1 "$t_l1_id" --arg s2 "$t_s2_id" '
  any(.workloads[]; .id == $l1 and .state == "queued" and .queue.queue_position == 1 and .queue.reason == "memory")
  and any(.workloads[]; .id == $s2 and .state == "queued" and .queue.queue_position == 2 and .queue.reason == "queue")
' >/dev/null

systemctl --user set-property --runtime "$scope_unit" MemoryHigh=36M
touch "$hsvc/tight-r1-release"
wait "$t_r1"; t_r1=''
t_l1_rc=0
wait "$t_l1" || t_l1_rc=$?
t_l1=''
test "$t_l1_rc" = 75
test ! -e "$hsvc/tight-l1-ran"
wait "$t_s2"; t_s2=''
printf 's2-ran\n' | cmp - "$hsvc/tight-s2-starts"
"$bin" inspect "$t_l1_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .wait.resolution == "deferred"
  and .memory.static_limit.kind == "memory_high"
  and .memory.static_limit.limit_bytes == 37748736
' >/dev/null
"$bin" explain "$t_l1_id" >"$hsvc/tight-l1-explain.txt"
grep -F 'Lower --need-mib or raise memory.high' "$hsvc/tight-l1-explain.txt" >/dev/null
if grep -F 'Wait for memory or reservations to free up' "$hsvc/tight-l1-explain.txt"; then exit 1; fi
HIGHSVC
echo 'PASS: memory.high throttle enforced across leaf, ancestors, views and wait queue'

# Create a temporary bounded parent slice so tighter-parent checks always run.
systemctl --user set-property --runtime "$parent_slice" MemoryMax=64M MemorySwapMax=0

# Start a command with --limit-mib without asking the caller to create a scope
# with a memory limit, while staying inside the temporary 64 MiB parent slice.
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-parent-shell" -p RuntimeMaxSec=30s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$parent_slice" "$base_slice" <<'SCRIPT'
bin=$1 state=$2 parent_slice=$3 base_slice=$4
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
  sh -c 'cg=$(sed -n "s/^0:://p" /proc/self/cgroup); printf "%s %s\n" "$cg" "$(cat "/sys/fs/cgroup$cg/memory.max")"' >"$svc_state/out" 2>"$svc_state/err"
svc_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/err")
read -r svc_cg svc_max <"$svc_state/out"
test "$svc_max" = 33554432
"$bin" inspect "$svc_id" --json | jq -e --arg cg "$svc_cg" '
  .schema == 3
  and .outcome == {kind:"exited", code:0}
  and .boundary.kind == "created_scope"
  and .boundary.cgroup == $cg
  and .boundary.requested_limit_bytes == 33554432
  and .memory.static_limit.limit_bytes <= 33554432
  and all(.memory.limits[]; .path != $cg)
' >/dev/null

# A caller outside the pool gets a new scope inside it, with the caller's exact
# environment, here with its own TMPDIR. A caller with its own limit is refused,
# not moved out of it.
outside=(systemd-run --user --quiet --collect --scope --slice="$base_slice" -p RuntimeMaxSec=10s)
caller_env=("XDG_STATE_HOME=$svc_state" "PATH=$PATH" "CALLER_ONLY=$$" $'MULTI=a\nb=c' EMPTY= TMPDIR=/tmp)
env -i "${caller_env[@]}" env -0 | sort -z >"$svc_state/env-expected"
"${outside[@]}" -- env -i "${caller_env[@]}" "$bin" run --service --need-mib 1 --limit-mib 32 -- \
  env -0 2>"$svc_state/outside-env.err" | sort -z >"$svc_state/env-actual"
cmp "$svc_state/env-expected" "$svc_state/env-actual"
"${outside[@]}" -- "$bin" run --service --need-mib 1 --limit-mib 32 -- \
  sed -n 's/^0:://p' /proc/self/cgroup >"$svc_state/outside.out" 2>"$svc_state/outside.err"
outside_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/outside.err")
grep -E "/$parent_slice/${parent_slice%.slice}-cedejobs.slice/cede-$outside_id\.scope\$" "$svc_state/outside.out" >/dev/null
rc=0
"${outside[@]}" -p MemoryMax=48M -p MemorySwapMax=0 -- \
  "$bin" run --service --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$svc_state/outside-bounded.err" || rc=$?
test "$rc" = 1
grep -F 'without leaving the bounded cgroup' "$svc_state/outside-bounded.err" >/dev/null
# Refused before it could queue or leave a receipt.
if grep '^cede: receipt ' "$svc_state/outside-bounded.err"; then exit 1; fi
test ! -e "$state/unexpected"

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

# A job in its own scope also counts once against the shared 64 MiB slice.
rm -f "$svc_state/holder-ready" "$svc_state/holder-release"
"$bin" run --service --need-mib 24 --limit-mib 40 -- python3 -c '
import pathlib, sys, time
block = bytearray(18 << 20)
state = pathlib.Path(sys.argv[1])
(state / "holder-ready").touch()
while not (state / "holder-release").exists():
    time.sleep(0.01)
' "$svc_state" 2>"$svc_state/scoped-use.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
# The old arithmetic left at most 64 - 18 - 24 = 22 MiB less overhead, so ask
# for enough to need the credit with room for library pages.
"$bin" run --service --need-mib 20 --limit-mib 28 -- true 2>"$svc_state/scoped-fits.err"
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-fits.err")" --json | jq -e '
  .outcome == {kind:"exited", code:0} and .memory.reserved_bytes == 25165824
  and .memory.reserved_used_bytes >= 18874368 and .memory.reserved_used_bytes <= 25165824
' >/dev/null
touch "$svc_state/holder-release"
wait "$holder_pid"

# M2 scoped wait: impossible --limit-mib requests refuse immediately without
# waiting (with consistent exit 75 and memory receipt even when a direct launch
# holds foreground.lock), while a feasible competing scoped request waits and
# starts once, and a queued scoped request that defers at scope verification
# saves a valid receipt and exits 75.
rc=0
"$bin" run --service --need-mib 65 --limit-mib 128 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp1.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
if grep -Fq 'cede: queued ' "$svc_state/scoped-imp1.err"; then exit 1; fi
grep -F 'Cede did not queue' "$svc_state/scoped-imp1.err" >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp1.err")" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .wait == null
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp2.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
if grep -Fq 'cede: queued ' "$svc_state/scoped-imp2.err"; then exit 1; fi
grep -F 'Cede did not queue' "$svc_state/scoped-imp2.err" >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp2.err")" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .wait == null
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null

# An impossible scoped request (--need-mib 40 --limit-mib 32) submitted while a
# 40 MiB reservation also exhausts parent headroom must preserve the requested
# scope limit so explain advises lowering --need-mib or raising the limit.
rm -f "$svc_state/holder-ready" "$svc_state/holder-release"
"$bin" run --service --need-mib 40 --limit-mib 48 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/imp-holder.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-imp-reserved.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
if grep -Fq 'cede: queued ' "$svc_state/scoped-imp-reserved.err"; then exit 1; fi
grep -F 'Cede did not queue' "$svc_state/scoped-imp-reserved.err" >/dev/null
scoped_imp_res_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp-reserved.err")
"$bin" inspect "$scoped_imp_res_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .boundary.kind == "created_scope"
  and .boundary.requested_limit_bytes == 33554432
  and .wait == null
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
"$bin" explain "$scoped_imp_res_id" --json | jq -e '
  .next_step | contains("Lower --need-mib or raise the memory limit")
' >/dev/null
touch "$svc_state/holder-release"
wait "$holder_pid"

# Same impossible --need-mib 40 --limit-mib 32 while direct launch holds slot:
# with --wait 10s it refuses immediately for memory; with --wait 0 it matches
# the policy and records busy. A feasible 40,000-byte request fits the 64 KiB
# service packet and queues cleanly, while a request over 64 KiB is rejected
# upfront before queueing.
rm -f "$svc_state/direct-ready" "$svc_state/direct-release"
"$bin" run --need-mib 1 -- sh -c "touch '$svc_state/direct-ready'; while ! test -f '$svc_state/direct-release'; do sleep .01; done" 2>"$svc_state/direct-hold.err" &
direct_pid=$!
for _ in {1..400}; do test -e "$svc_state/direct-ready" && break; sleep .01; done
big_arg=$(python3 -c 'print("x" * 40000, end="")')
over_64k=$(python3 -c 'print("x" * 66000, end="")')
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 --wait 10s -- echo "$big_arg" 2>"$svc_state/scoped-imp-busy.err" || rc=$?
test "$rc" = 75
if grep -Fq 'cede: queued ' "$svc_state/scoped-imp-busy.err"; then exit 1; fi
grep -F 'Cede did not queue' "$svc_state/scoped-imp-busy.err" >/dev/null
scoped_imp_busy_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-imp-busy.err")
"$bin" inspect "$scoped_imp_busy_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"} and .boundary.kind == "created_scope" and .wait == null
' >/dev/null
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
rc=0
"$bin" run --service --need-mib 1 --limit-mib 32 --wait 10s -- echo "$over_64k" 2>"$svc_state/scoped-oversize.err" || rc=$?
test "$rc" = 1
if grep -Fq 'cede: queued ' "$svc_state/scoped-oversize.err"; then exit 1; fi
grep -F 'exceeds 64 KiB' "$svc_state/scoped-oversize.err" >/dev/null
if grep '^cede: receipt ' "$svc_state/scoped-oversize.err"; then exit 1; fi
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
rc=0
"$bin" run --service --need-mib 40 --limit-mib 32 -- true 2>"$svc_state/scoped-nowait-busy.err" || rc=$?
test "$rc" = 75
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-nowait-busy.err")" --json |
  jq -e '.outcome == {kind:"deferred", reason:"busy"} and .wait == null' >/dev/null
"$bin" run --service --need-mib 1 --limit-mib 32 --wait 10s -- printf '%s' "$big_arg" >"$svc_state/big-q.out" 2>"$svc_state/big-q.err" &
big_q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/big-q.err" && break; sleep .01; done
touch "$svc_state/direct-release"
wait "$direct_pid"
wait "$big_q_pid"
test "$(wc -c <"$svc_state/big-q.out")" = 40000

# Direct scoped runs also accept long arguments up to the 128 KiB scope packet
# and reject larger ones upfront before creating a scope.
direct_63k=$(python3 -c 'print("x" * 63000, end="")')
"$bin" run --need-mib 1 --limit-mib 32 -- printf '%s' "$direct_63k" >"$svc_state/direct-63k.out" 2>"$svc_state/direct-63k.err"
test "$(wc -c <"$svc_state/direct-63k.out")" = 63000
direct_70k=$(python3 -c 'print("x" * 70000, end="")')
rc=0
"$bin" run --need-mib 1 --limit-mib 32 -- printf '%s%s' "$direct_70k" "$direct_70k" 2>"$svc_state/direct-oversize.err" || rc=$?
test "$rc" = 1
grep -F 'exceeds 128 KiB' "$svc_state/direct-oversize.err" >/dev/null
if grep '^cede: receipt ' "$svc_state/direct-oversize.err"; then exit 1; fi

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

# A scoped request equal to its own fixed limit (--need-mib 32 --limit-mib 32)
# must still start once admitted even though the scope helper uses memory inside
# the new scope before exec.
rm -f "$svc_state/scoped-eq"
"$bin" run --service --need-mib 32 --limit-mib 32 --wait 10s -- sh -c "echo scoped-eq >'$svc_state/scoped-eq'" 2>"$svc_state/scoped-eq.err"
printf 'scoped-eq\n' | cmp - "$svc_state/scoped-eq"
scoped_eq_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-eq.err")
"$bin" inspect "$scoped_eq_id" --json | jq -e '
  .outcome == {kind:"exited", code:0}
  and .boundary.kind == "created_scope"
  and .boundary.requested_limit_bytes == 33554432
' >/dev/null

# Queued scoped request deferred when the slice limit tightens below its request
# must release any reservation before saving the deferred receipt, stay visible
# as a non-cancellable finalising deferred snapshot while the receipt directory
# lock is held, then save a valid receipt and exit 75.
rm -f "$svc_state/qdef-fg-held" "$svc_state/qdef-lock-now" "$svc_state/qdef-lock-held" "$svc_state/qdef-lock-release"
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
"$bin" run --service --need-mib 32 --limit-mib 48 --wait 10s -- touch "$state/unexpected" 2>"$svc_state/scoped-qdef.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/scoped-qdef.err" && break; sleep .01; done
scoped_qdef_id=$(awk '/^cede: receipt / {print $3}' "$svc_state/scoped-qdef.err")
touch "$svc_state/qdef-lock-now"
for _ in {1..400}; do test -e "$svc_state/qdef-lock-held" && break; sleep .01; done
systemctl --user set-property --runtime "$parent_slice" MemoryHigh=24M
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
systemctl --user set-property --runtime "$parent_slice" MemoryHigh=infinity
rc=0; wait "$q_pid" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
"$bin" inspect "$scoped_qdef_id" --json | jq -e '
  .outcome == {kind:"deferred", reason:"memory"}
  and .wait.resolution == "deferred"
  and .view.stale == false
  and .wait.ended_at_unix_ms >= .wait.queued_at_unix_ms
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

# A caller outside the pool that gains a limit while its scoped request waits
# must refuse before launch and release the reservation.
rm -f "$svc_state/holder-ready" "$svc_state/holder-release"
gain_unit="cede-test-gain-$$.scope"
"$bin" run --service --need-mib 40 --limit-mib 48 -- sh "$svc_state/holder.sh" "$svc_state" 2>"$svc_state/gain-h.err" &
holder_pid=$!
for _ in {1..400}; do test -e "$svc_state/holder-ready" && break; sleep .01; done
"${outside[@]}" --unit="$gain_unit" -- "$bin" run --service --need-mib 40 --limit-mib 48 --wait 10s -- \
  touch "$state/unexpected" 2>"$svc_state/gain-q.err" &
q_pid=$!
for _ in {1..400}; do grep -q '^cede: queued ' "$svc_state/gain-q.err" && break; sleep .01; done
systemctl --user set-property --runtime "$gain_unit" MemoryMax=56M
touch "$svc_state/holder-release"
wait "$holder_pid"
rc=0; wait "$q_pid" || rc=$?
test "$rc" = 1
test ! -e "$state/unexpected"
grep -F 'without leaving the bounded cgroup' "$svc_state/gain-q.err" >/dev/null
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$svc_state/gain-q.err")" --json | jq -e '
  .outcome == {kind:"launch_failed"} and .wait.resolution == "admitted"
' >/dev/null
"$bin" run --service --need-mib 40 --limit-mib 48 -- true 2>"$svc_state/after-gain.err"

# Scoped service launch must also succeed from a search-only (0111) directory.
rm -rf "$svc_state/exec-only"
mkdir -m 0700 "$svc_state/exec-only"
chmod 0111 "$svc_state/exec-only"
scoped_exec_pwd=$(cd "$svc_state/exec-only" && "$bin" run --service --need-mib 4 --limit-mib 32 -- pwd 2>"$svc_state/scoped-exec-only.err")
chmod 0700 "$svc_state/exec-only"
test "$scoped_exec_pwd" = "$svc_state/exec-only"
SCRIPT
echo 'PASS: verified scope obeyed tighter parent slice, covered ordinary children and excluded siblings'

bash "$(dirname "$0")/work-group.sh" "$bin"
bash "$(dirname "$0")/keep-output.sh" "$bin"
bash "$(dirname "$0")/job-key.sh" "$bin"
bash "$(dirname "$0")/vm-jobs.sh" "$bin"
bash "$(dirname "$0")/parking.sh" "$bin"
bash "$(dirname "$0")/links.sh" "$bin"

# A limit that changes on the parent after admission must refuse launch before exec.
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-svc-own-limit" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$base_slice" "$parent_slice" <<'OWNLIMIT'
bin=$1 state=$2 base_slice=$3 pool_slice=$4
own_state="$state/svc-own-limit"
mkdir -p "$own_state"
export XDG_STATE_HOME=$own_state
(cd / && exec "$bin" serve) >"$own_state/owner.log" 2>&1 &
svc_pid=$!
locker_pid=''
cleanup_own() {
  systemctl --user set-property --runtime "$pool_slice" MemoryHigh=infinity 2>/dev/null || true
  if [[ -n $locker_pid ]]; then
    kill "$locker_pid" 2>/dev/null || true
    wait "$locker_pid" 2>/dev/null || true
  fi
  kill "$svc_pid" 2>/dev/null || true
  wait "$svc_pid" 2>/dev/null || true
}
trap cleanup_own EXIT
for _ in {1..400}; do grep -q ready "$own_state/owner.log" && break; sleep .01; done

python3 - "$own_state/cede" "$own_state/lock-held" "$own_state/lock-release" <<'PYEOF' &
import fcntl, os, pathlib, sys, time

state_dir, held_path, release_path = sys.argv[1:4]
deadline = time.monotonic() + 15.0
fd = os.open(state_dir, os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX)
    pathlib.Path(held_path).write_text("locked\n", encoding="utf-8")
    while not os.path.exists(release_path) and time.monotonic() < deadline:
        time.sleep(0.01)
finally:
    os.close(fd)
PYEOF
locker_pid=$!
for _ in {1..400}; do test -e "$own_state/lock-held" && break; sleep .01; done

systemd-run --user --quiet --collect --scope --slice="$base_slice" -p RuntimeMaxSec=15s -- \
  "$bin" run --service --need-mib 32 --limit-mib 128 -- touch "$own_state/unexpected" 2>"$own_state/job.err" &
job_pid=$!
saw_starting=0
for _ in {1..400}; do
  if "$bin" status --json | jq -e 'any(.workloads[]; .state == "starting")' >/dev/null; then
    saw_starting=1
    break
  fi
  sleep .01
done
test "$saw_starting" = 1

systemctl --user set-property --runtime "$pool_slice" MemoryHigh=24M
touch "$own_state/lock-release"
wait "$locker_pid"
locker_pid=''
rc=0; wait "$job_pid" || rc=$?
test "$rc" = 1
test ! -e "$own_state/unexpected"
job_id=$(awk '/^cede: receipt / {print $3}' "$own_state/job.err")
"$bin" inspect "$job_id" --json | jq -e '.outcome == {kind:"launch_failed"}' >/dev/null
"$bin" status --json | jq -e '.total_reserved_bytes == 0' >/dev/null
OWNLIMIT
echo 'PASS: limit added to the parent slice after admission refused launch'

# Creating a new scope from inside a bounded caller scope would make it a
# sibling and drop the caller limit. Cede must refuse before launching or queueing.
if "${scope[@]}" --unit="$unit-caller-scope" -- \
    "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/sibling-escape"; then
  exit 1
fi
grep -F 'without leaving the bounded cgroup' "$state/sibling-escape" >/dev/null
test ! -e "$state/unexpected"
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-caller-scope-svc" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" "$base_slice" "$unit" <<'ESCAPESVC'
bin=$1 state=$2 base_slice=$3 unit=$4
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
systemd-run --user --scope --quiet --collect --slice="$base_slice" \
  --unit="$unit-caller-scope-client" -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- \
  "$bin" run --service --need-mib 1 --limit-mib 32 --wait 10s -- touch "$state/unexpected" 2>"$esc_state/escape.err" || rc=$?
test "$rc" = 1
if grep -Fq 'cede: queued ' "$esc_state/escape.err"; then exit 1; fi
grep -F 'without leaving the bounded cgroup' "$esc_state/escape.err" >/dev/null
test ! -e "$state/unexpected"
"$bin" status --json | jq -e '.stale == false and all(.workloads[]; .state != "queued")' >/dev/null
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
fake_fail_start=$SECONDS
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-fake-fail" -p RuntimeMaxSec=20s -- \
  env PATH="$state/fake-fail:$PATH" XDG_STATE_HOME="$state" \
  "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/fake-fail.err" || rc=$?
test "$rc" != 0
test -e "$state/fake-fail-ran"
grep -F 'Cede could not create a verified Linux memory scope. Nothing started.' "$state/fake-fail.err" >/dev/null
if grep -F 'in time.' "$state/fake-fail.err"; then exit 1; fi
# Cede waits 10 s for a helper, so a whole wait takes at least 9 on this clock.
((SECONDS - fake_fail_start < 9))
test ! -e "$state/unexpected"

# If a service job cannot create its scope, Cede refuses to start it.
# If a queued scoped request fails during scope preparation after promotion,
# Cede must still persist a launch_failed receipt for its announced ID.
mkdir -p "$state/fake-fail-limit"
cat >"$state/fake-fail-limit/systemd-run" <<SH
#!/usr/bin/env bash
if [[ -e "$state/fail-svc/fail-all" ]]; then exit 1; fi
for arg in "\$@"; do
  if [[ \$arg == MemoryMax=* ]]; then exit 1; fi
done
exec "$real_systemd_run" "\$@"
SH
chmod +x "$state/fake-fail-limit/systemd-run"
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-fake-fail-svc" -p RuntimeMaxSec=20s -- \
  bash -euo pipefail -s -- "$bin" "$state" <<'FAILSVC'
bin=$1 state=$2
fsvc="$state/fail-svc"
mkdir -p "$fsvc"
export XDG_STATE_HOME=$fsvc
(cd / && PATH="$state/fake-fail-limit:$PATH" exec "$bin" serve) >"$fsvc/owner.log" 2>&1 &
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
touch "$fsvc/fail-all"
rc=0
"$bin" run --service --need-mib 1 -- touch "$state/unexpected" 2>"$fsvc/plain.err" || rc=$?
test "$rc" = 1
test ! -e "$state/unexpected"
grep -F 'could not create a verified Linux memory scope' "$fsvc/plain.err" >/dev/null
FAILSVC
echo 'PASS: long state paths and fast launcher failures handled cleanly'

# A full receipt store of 256 finished schema 2 receipts must refuse launch
# with an unsupported schema message naming a file, not claim unresolved attempts.
full_old="$state/full-old-schema2"
mkdir -p "$full_old"
mkdir -m 0700 "$full_old/cede"
python3 - "$full_old/cede" <<'PYEOF'
import json, pathlib, sys

out_dir = pathlib.Path(sys.argv[1])
for i in range(1, 257):
    key = f"00000000-0000-4000-8000-{i:012d}"
    record = {
        "schema": 2,
        "id": key,
        "host": "old-host",
        "uid": 1000,
        "sampled_at_unix_ms": 1,
        "recorded_at_unix_ms": 2,
        "requested_bytes": 1,
        "memory": {
            "available_bytes": 10,
            "reserve_bytes": 1,
            "ceiling_bytes": 4,
            "cgroup_free_bytes": 3,
            "headroom_bytes": 3,
            "limits": [{"path": "/pool/job.scope", "max_bytes": 4, "current_bytes": 1}],
        },
        "outcome": {"kind": "exited", "code": 0},
    }
    (out_dir / f"{key}.json").write_text(json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8")
PYEOF
rc=0
"${scope[@]}" --unit="$unit-full-old" -- env XDG_STATE_HOME="$full_old" \
  "$bin" run --need-mib 1 -- touch "$state/unexpected" 2>"$state/full-old.err" || rc=$?
test "$rc" = 1
test ! -e "$state/unexpected"
grep -F 'schema 2' "$state/full-old.err" >/dev/null
grep -F "$full_old/cede/00000000-0000-4000-8000-" "$state/full-old.err" >/dev/null
if grep -F 'Unresolved attempts fill the receipt store' "$state/full-old.err"; then exit 1; fi
full_old_files=("$full_old/cede"/*.json)
test "${#full_old_files[@]}" = 256
echo 'PASS: full store of finished schema 2 receipts named schema and file without deleting them'

if [[ -n $service_pid ]]; then
  service_rc=0 guard_rc=0
  wait "$service_pid" || service_rc=$?
  service_pid=''
  wait "$guard_pid" || guard_rc=$?
  guard_pid=''
  cat "$state/service.log" "$state/guard.log"
  if [[ $service_rc != 0 || $guard_rc != 0 ]]; then
    echo "tests/service.sh exited $service_rc and tests/service-guard.sh exited $guard_rc. Code 143 means that one was stopped, for example at its 300 s time limit." >&2
    exit 1
  fi
else
  "${service_checks[@]}"
  "${guard_checks[@]}"
fi

# Issue #26: Record host-proven kill causes in small (<=64 MiB, no swap) scopes.
systemctl --user set-property --runtime "$term_slice" MemoryMax=64M MemorySwapMax=0
systemd-run --user --quiet --collect --scope --slice="$term_slice" \
  --unit="$unit-term" -p RuntimeMaxSec=60s -p OOMPolicy=continue -- \
  bash -euo pipefail -s -- "$bin" "$state" "$term_slice" <<'TERMSCRIPT'
bin=$1
state=$2
term_slice=$3
tdir="$state/term"
report_failure() {
  local line=$1 newest file
  echo "Kill cause check failed at script line $line." >&2
  newest=$(ls -t "$tdir"/cede/*.json "$tdir"/svc/cede/*.json 2>/dev/null | head -n 4 || true)
  for file in $newest; do jq -c '{id, outcome, termination, boundary}' "$file" >&2; done
  tail -n 4 "$tdir"/svc/*.err "$tdir"/svc/owner.log >&2 2>/dev/null || true
}
set -o errtrace
trap 'report_failure "$LINENO"' ERR
mkdir -p "$tdir" "$tdir/no-journal" "$tdir/spy-journal"
export XDG_STATE_HOME="$tdir"
oom_py='import pathlib; pathlib.Path("/proc/self/oom_score_adj").write_text("1000"); b = bytearray(14 << 20); b[::4096] = b"1" * (len(b) // 4096)'
rid() { awk '/^cede: receipt / {print $3}' "$1"; }
wait_path() { for _ in {1..2000}; do if test "$1" "$2"; then return 0; fi; sleep .01; done; return 1; }

# 1. Direct scoped job limit (16 MiB): stdout stays clean, stderr prints one notice.
rc=0
"$bin" run --need-mib 1 --limit-mib 16 -- python3 -c "print('clean-out', flush=True); $oom_py" >"$tdir/job.out" 2>"$tdir/job.err" || rc=$?
test "$rc" = 137
printf 'clean-out\n' | cmp - "$tdir/job.out"
job_id=$(rid "$tdir/job.err")
"$bin" inspect "$job_id" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == {cause:"job_limit", limit_cgroup:.boundary.cgroup, limit_bytes:16777216}' >/dev/null
grep -F 'Files may have changed.' "$tdir/job.err" >/dev/null
grep -F -- '--limit-mib' "$tdir/job.err" >/dev/null
"$bin" explain "$job_id" | grep -F -- '--limit-mib' >/dev/null

# 2. Killed child with main exiting 0 keeps exit 0 and records job_limit.
"$bin" run --need-mib 1 --limit-mib 16 -- sh -c "trap '' TERM; printf 'main-ok\n'; python3 -c '$oom_py' || true; exit 0" >"$tdir/sub.out" 2>"$tdir/sub.err"
printf 'main-ok\n' | cmp - "$tdir/sub.out"
sub_id=$(rid "$tdir/sub.err")
"$bin" inspect "$sub_id" --json | jq -e '.outcome == {kind:"exited", code:0} and .termination == {cause:"job_limit", limit_cgroup:.boundary.cgroup, limit_bytes:16777216}' >/dev/null
"$bin" explain "$sub_id" | grep -F 'The command exited 0. The kernel killed a process in this job' >/dev/null

# 3. Plain kill -9 and non-scoped direct runs get no label; user.oomd_kill sets systemd_oomd.
rc=0
"$bin" run --need-mib 1 --limit-mib 16 -- sh -c 'kill -9 $$' 2>"$tdir/k9.err" || rc=$?
test "$rc" = 137
"$bin" inspect "$(rid "$tdir/k9.err")" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == null' >/dev/null
rc=0
systemd-run --user --quiet --collect --scope --slice="$term_slice" -p OOMPolicy=continue -p MemoryMax=16M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- "$bin" run --need-mib 1 -- python3 -c "$oom_py" 2>"$tdir/noscope.err" || rc=$?
test "$rc" = 137
"$bin" inspect "$(rid "$tdir/noscope.err")" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == null' >/dev/null
rc=0
"$bin" run --need-mib 1 --limit-mib 16 -- python3 -c 'import os, pathlib; cg = pathlib.Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1]; os.setxattr("/sys/fs/cgroup" + cg, "user.oomd_kill", b"1"); os.kill(os.getpid(), 9)' 2>"$tdir/oomd.err" || rc=$?
test "$rc" = 137
oomd_id=$(rid "$tdir/oomd.err")
"$bin" inspect "$oomd_id" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == {cause:"systemd_oomd"}' >/dev/null
"$bin" explain "$oomd_id" | grep -F 'wait or run less at once' >/dev/null
if "$bin" explain "$oomd_id" | grep -F -- '--limit-mib'; then exit 1; fi

# 4. Vanished files: skip journal on ordinary exit, read active user journal file while waiting, fall back to --user for archived records or --file errors, recover unique job_limit, keep memory with sibling OOM, or record nothing when journal fails.
printf '#!/bin/sh\nexit 1\n' >"$tdir/no-journal/journalctl"
printf '#!/bin/sh\ntouch "%s/journal-hit"\nexit 0\n' "$tdir" >"$tdir/spy-journal/journalctl"
# Answer synthetic OOM JSON for delay, archive-only, and fallback tests so they
# prove Cede's retry and fallback rules without stacking real journal latency on
# top of fake delays. vanish-ok, vanish-sibling, and the shared-limit gone case
# still run the real journalctl binary.
mkdir -p "$tdir/late-journal" "$tdir/slow-journal" "$tdir/archive-journal" "$tdir/fallback-journal"
cat >"$tdir/late-journal/journalctl" <<EOF
#!/bin/sh
for arg in "\$@"; do
  case "\$arg" in
    --file|--user) printf '%s\n' "\$arg" >>"$tdir/late-modes"; break ;;
  esac
done
n=0
test -r "$tdir/late-calls" && read -r n <"$tdir/late-calls" || true
n=\$((n + 1))
printf '%s\n' "\$n" >"$tdir/late-calls"
if test "\$n" -le 8; then exit 0; fi
printf '%s\n' "\$@" >"$tdir/late-args"
for arg in "\$@"; do
  case "\$arg" in
    USER_UNIT=*) printf '{"USER_UNIT":"%s","MESSAGE_ID":"fe6faa94e7774663a0da52717891d8ef"}\n' "\${arg#USER_UNIT=}"; exit 0 ;;
  esac
done
EOF
cat >"$tdir/slow-journal/journalctl" <<EOF
#!/bin/sh
now=\$(date +%s%3N)
test -e "$tdir/slow-start" || printf '%s\n' "\$now" >"$tdir/slow-start"
read -r start <"$tdir/slow-start"
if test \$((now - start)) -lt 3000; then exit 0; fi
for arg in "\$@"; do
  case "\$arg" in
    USER_UNIT=*) printf '{"USER_UNIT":"%s","MESSAGE_ID":"fe6faa94e7774663a0da52717891d8ef"}\n' "\${arg#USER_UNIT=}"; exit 0 ;;
  esac
done
EOF
cat >"$tdir/archive-journal/journalctl" <<EOF
#!/bin/sh
for arg in "\$@"; do
  if test "\$arg" = "--file"; then
    printf 'file\n' >>"$tdir/archive-calls"
    exit 0
  fi
done
printf 'user\n' >>"$tdir/archive-calls"
sleep 0.8
for arg in "\$@"; do
  case "\$arg" in
    USER_UNIT=*) printf '{"USER_UNIT":"%s","MESSAGE_ID":"fe6faa94e7774663a0da52717891d8ef"}\n' "\${arg#USER_UNIT=}"; exit 0 ;;
  esac
done
EOF
cat >"$tdir/fallback-journal/journalctl" <<EOF
#!/bin/sh
for arg in "\$@"; do
  if test "\$arg" = "--file"; then
    touch "$tdir/fallback-hit"
    exit 1
  fi
done
for arg in "\$@"; do
  case "\$arg" in
    USER_UNIT=*) printf '{"USER_UNIT":"%s","MESSAGE_ID":"fe6faa94e7774663a0da52717891d8ef"}\n' "\${arg#USER_UNIT=}"; exit 0 ;;
  esac
done
EOF
chmod +x "$tdir"/{no,spy,late,slow,archive,fallback}-journal/journalctl
active_journal=''
if [[ -r /etc/machine-id ]]; then
  mid=$(tr -d ' \t\r\n' </etc/machine-id)
  uid=$(id -u)
  for jbase in /run/log/journal /var/log/journal; do
    if [[ -n $mid && -f "$jbase/$mid/user-$uid.journal" && -r "$jbase/$mid/user-$uid.journal" ]]; then
      active_journal="$jbase/$mid/user-$uid.journal"
      break
    fi
  done
fi
vanish_case() {
  local name=$1 path_prefix=$2 body=$3 sib=$4 want=$5 expect_rc=$6
  rm -f "$tdir/$name.cg" "$tdir/$name.go" "$tdir/journal-hit"
  PATH="${path_prefix}$PATH" "$bin" run --need-mib 1 --limit-mib 16 -- python3 -c "import pathlib, time; pathlib.Path('$tdir/$name.cg').write_text(pathlib.Path('/proc/self/cgroup').read_text().strip().split('0::', 1)[1]); [time.sleep(0.005) for _ in iter(lambda: not pathlib.Path('$tdir/$name.go').exists(), False)]; $body" 2>"$tdir/$name.err" &
  local cpid=$!
  wait_path -s "$tdir/$name.cg"
  local cg
  cg=$(<"$tdir/$name.cg")
  kill -STOP "$cpid"
  touch "$tdir/$name.go"
  for _ in {1..400}; do if test ! -e "/sys/fs/cgroup$cg"; then break; fi; sleep .01; done
  test ! -e "/sys/fs/cgroup$cg"
  if [[ $sib == sibling ]]; then
    systemd-run --user --quiet --collect --scope --slice="$term_slice" -p MemoryMax=16M -p MemorySwapMax=0 -p RuntimeMaxSec=15s -- python3 -c "$oom_py" || true
  fi
  kill -CONT "$cpid"
  local vrc=0
  wait "$cpid" || vrc=$?
  test "$vrc" = "$expect_rc"
  local vid
  vid=$(rid "$tdir/$name.err")
  if [[ $want == job_limit ]]; then
    "$bin" inspect "$vid" --json | jq -e --argjson rc "$expect_rc" '.outcome == (if $rc == 0 then {kind:"exited", code:0} else {kind:"signaled", signal:9} end) and .termination == {cause:"job_limit", limit_cgroup:.boundary.cgroup, limit_bytes:16777216}' >/dev/null
  elif [[ $want == memory ]]; then
    "$bin" inspect "$vid" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == {cause:"memory"}' >/dev/null
  else
    "$bin" inspect "$vid" --json | jq -e '.termination == null' >/dev/null
  fi
}
vanish_case vanish-ordinary "$tdir/spy-journal:" "pass" none none 0
test ! -e "$tdir/journal-hit"
vanish_case vanish-ok "" "$oom_py" none job_limit 137
rm -f "$tdir/late-calls" "$tdir/late-args" "$tdir/late-modes"
vanish_case vanish-late "$tdir/late-journal:" "$oom_py" none job_limit 137
if [[ -n $active_journal ]]; then
  grep -Fx -- '--file' "$tdir/late-args" >/dev/null
  grep -Fx -- "$active_journal" "$tdir/late-args" >/dev/null
  if grep -Fx -- '--user' "$tdir/late-modes" >/dev/null; then exit 1; fi
fi
vanish_case vanish-slow "$tdir/slow-journal:" "$oom_py" none job_limit 137
# The same, when a child is killed and the job itself exits 0. Only the first three answers are empty.
child_oom='import os, signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); pid = os.fork(); pid or (open("/proc/self/oom_score_adj", "w").write("1000"), bytearray(b"1") * (14 << 20)); pid and os.waitpid(pid, 0)'
printf '5\n' >"$tdir/late-calls"
vanish_case vanish-late-child "$tdir/late-journal:" "$child_oom" none job_limit 0
rm -f "$tdir/archive-calls"
vanish_case vanish-archive "$tdir/archive-journal:" "$oom_py" none job_limit 137
if [[ -n $active_journal ]]; then
  grep -Fx -- 'file' "$tdir/archive-calls" >/dev/null
  test "$(grep -Fx -c -- 'user' "$tdir/archive-calls")" = 1
fi
rm -f "$tdir/fallback-hit"
vanish_case vanish-fallback "$tdir/fallback-journal:" "$oom_py" none job_limit 137
if [[ -n $active_journal ]]; then
  test -e "$tdir/fallback-hit"
fi
vanish_case vanish-sibling "" "$oom_py" sibling memory 137
vanish_case vanish-nojournal "$tdir/no-journal:" "$oom_py" none none 137

# 5. Shared 64 MiB slice limit labels victim shared_limit and leaves innocent siblings unlabelled.
# The service, its clients and three jobs share it, so leave room for everything but the victim.
# The kernel can kill a second process before the first one's memory comes back.
# These idle processes are its next choice, so it does not take an innocent job.
# Cede starts every job at 1000, so the innocent jobs lower their own score.
decoys=()
for _ in 1 2 3 4 5 6; do sh -c 'echo 1000 >/proc/self/oom_score_adj; exec sleep 60' & decoys+=($!); done
tsvc="$tdir/svc"
mkdir -p "$tsvc"
export XDG_STATE_HOME="$tsvc"
sib_pid=''
k9sib_pid=''
(cd / && exec "$bin" serve) >"$tsvc/owner.log" 2>&1 &
tsvc_pid=$!
cleanup_tsvc() {
  touch "$tsvc/sib-rel" 2>/dev/null || true
  for p in "$sib_pid" "$k9sib_pid" "$tsvc_pid" "${decoys[@]}"; do
    if [[ -n $p ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  done
}
trap cleanup_tsvc EXIT
for _ in {1..400}; do if grep -q ready "$tsvc/owner.log"; then break; fi; sleep .01; done
"$bin" run --service --need-mib 4 -- sh -c 'echo 500 >/proc/self/oom_score_adj; touch "$1"; while ! test -e "$2"; do sleep .01; done' _ "$tsvc/sib-ready" "$tsvc/sib-rel" 2>"$tsvc/sib.err" &
sib_pid=$!
wait_path -e "$tsvc/sib-ready"
"$bin" run --service --need-mib 1 -- sh -c "echo 500 >/proc/self/oom_score_adj; echo \$\$ >'$tsvc/k9sib.pid'; sleep 20" 2>"$tsvc/k9sib.err" &
k9sib_pid=$!
wait_path -s "$tsvc/k9sib.pid"
rc=0
# The background sleep keeps the scope there while Cede reads its counters.
# Mark the victim before Python starts. If memory runs out while it loads, the
# kernel must still pick it and not the innocent job.
fill_py='b = bytearray(64 << 20); b[::4096] = b"1" * (len(b) // 4096)'
"$bin" run --service --need-mib 4 -- sh -c 'sleep 5 & echo 1000 >/proc/self/oom_score_adj; exec python3 -c "$1"' _ "$fill_py" 2>"$tsvc/vic.err" || rc=$?
test "$rc" = 137
vic_id=$(rid "$tsvc/vic.err")
check_shared() {
  "$bin" inspect "$1" --json | jq -e --arg sl "/$term_slice" '.outcome == {kind:"signaled", signal:9} and .termination.cause == "shared_limit" and (.termination.limit_cgroup | endswith($sl)) and .termination.limit_bytes == 67108864' >/dev/null
}
check_shared "$vic_id"
"$bin" explain "$vic_id" | grep -F 'wait or run less at once' >/dev/null
if "$bin" explain "$vic_id" | grep -F -- '--limit-mib'; then exit 1; fi
# The same when systemd removes the scope before Cede can read its counters.
"$bin" run --service --need-mib 4 -- sh -c 'echo 1000 >/proc/self/oom_score_adj; cat /proc/self/cgroup >"$2"; while ! test -e "$3"; do sleep .01; done; exec python3 -c "$1"' _ "$fill_py" "$tsvc/gone.cg" "$tsvc/gone.go" 2>"$tsvc/gone.err" &
gone_pid=$!
wait_path -s "$tsvc/gone.cg"
gone_cg=$(sed -n 's/^0:://p' "$tsvc/gone.cg")
kill -STOP "$tsvc_pid"
touch "$tsvc/gone.go"
for _ in {1..400}; do if test ! -e "/sys/fs/cgroup$gone_cg"; then break; fi; sleep .01; done
kill -CONT "$tsvc_pid"
test ! -e "/sys/fs/cgroup$gone_cg"
rc=0
wait "$gone_pid" || rc=$?
test "$rc" = 137
check_shared "$(rid "$tsvc/gone.err")"
kill -9 "$(<"$tsvc/k9sib.pid")"
rc=0
wait "$k9sib_pid" || rc=$?
k9sib_pid=''
test "$rc" = 137
"$bin" inspect "$(rid "$tsvc/k9sib.err")" --json | jq -e '.outcome == {kind:"signaled", signal:9} and .termination == null' >/dev/null
touch "$tsvc/sib-rel"
wait "$sib_pid"
sib_pid=''
"$bin" inspect "$(rid "$tsvc/sib.err")" --json | jq -e '.outcome == {kind:"exited", code:0} and .termination == null' >/dev/null
TERMSCRIPT
echo 'PASS: termination causes proven across job limit, shared limit, subprocess exit 0, oomd xattr, vanished files, and innocent siblings'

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

# Direct runs without the service apply the same hold check once.
direct_host="$state/direct-host.json"
printf '{"memory_pressure":0,"disk_pressure":65.0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$direct_host"
rc=0
"${scope[@]}" --unit="$unit-direct-hold" -- env CEDE_TEST_HOST_READINGS="$direct_host" "$bin" run --need-mib 1 -- touch "$state/unexpected" 2>"$state/direct-hold.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
direct_hold_id=$(awk '/^cede: receipt / {print $3}' "$state/direct-hold.err")
"$bin" inspect "$direct_hold_id" --json | jq -e '.schema == 3 and .outcome == {kind:"deferred", reason:"busy"} and .hold.kind == "disk_pressure"' >/dev/null
printf '{"memory_pressure":0,"disk_pressure":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":1073741824,"total_bytes":107374182400},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >"$direct_host"
rc=0
systemd-run --user --quiet --collect --scope --slice="$parent_slice" --unit="$unit-direct-disk" -p RuntimeMaxSec=20s -- env CEDE_TEST_HOST_READINGS="$direct_host" "$bin" run --need-mib 1 --limit-mib 32 -- touch "$state/unexpected" 2>"$state/direct-disk.err" || rc=$?
test "$rc" = 75
test ! -e "$state/unexpected"
direct_disk_id=$(awk '/^cede: receipt / {print $3}' "$state/direct-disk.err")
"$bin" inspect "$direct_disk_id" --json | jq -e '.outcome == {kind:"deferred", reason:"busy"} and .hold.kind == "disk_space" and .hold.target == "state_dir"' >/dev/null
printf '{"memory_pressure":{"error":"no psi"},"disk_pressure":{"error":"no psi"},"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"error":"no reading"},"working_dir_disk":{"error":"no reading"}}\n' >"$direct_host"
"${scope[@]}" --unit="$unit-direct-unread" -- env CEDE_TEST_HOST_READINGS="$direct_host" "$bin" run --need-mib 1 -- true 2>"$state/direct-unread.err"
echo 'PASS: direct runs enforce holds once and carry on when pressure cannot be read'

# Direct cede run keeps child signal handling and exit code on a broken pipe.
"${scope[@]}" --unit="$unit-direct-pipe" -- bash -euo pipefail -s -- "$bin" "$state" <<'PIPESCRIPT'
bin=$1 state=$2
export XDG_STATE_HOME=$state

set +e
"$bin" run --need-mib 1 -- yes 2>"$state/pipe-sig.err" | head -1 >"$state/pipe-sig.out"
sig_rc=${PIPESTATUS[0]}
set -e
test "$sig_rc" = 141
test "$(<"$state/pipe-sig.out")" = y
sig_id=$(awk '/^cede: receipt / {print $3}' "$state/pipe-sig.err")
"$bin" inspect "$sig_id" --json | jq -e '.outcome == {kind:"signaled", signal:13}' >/dev/null

rc=0
python3 - "$bin" <<'PYEOF' 2>"$state/pipe-exit.err" || rc=$?
import os, subprocess, sys
r, w = os.pipe()
os.close(r)
p = subprocess.run(
    [sys.argv[1], "run", "--need-mib", "1", "--", "sh", "-c", 'trap "" PIPE; printf "a\nb\n" 2>/dev/null; exit 42'],
    stdout=w,
)
os.close(w)
sys.exit(p.returncode)
PYEOF
test "$rc" = 42
exit_id=$(awk '/^cede: receipt / {print $3}' "$state/pipe-exit.err")
"$bin" inspect "$exit_id" --json | jq -e '.outcome == {kind:"exited", code:42}' >/dev/null
PIPESCRIPT
echo 'PASS: direct cede run keeps child SIGPIPE handling and exit code on broken pipe'

# Direct cede run with a closed stderr pipe or closed fd 2 (2>&-) must never
# panic, stop a command from starting, change its exit code, or corrupt lock files.
closed_err_state="$state/closed-stderr"
mkdir -p "$closed_err_state"
systemd-run --user --quiet --collect --scope --slice="$parent_slice" \
  --unit="$unit-direct-closed-stderr" -p RuntimeMaxSec=20s -- \
  python3 - "$bin" "$closed_err_state" <<'PYEOF'
import json, os, pathlib, subprocess, sys

cede_bin, state_root = sys.argv[1], sys.argv[2]
env = os.environ.copy()
env["XDG_STATE_HOME"] = state_root

def run_closed_pipe(args):
    r, w = os.pipe()
    os.close(r)
    try:
        return subprocess.run([cede_bin, *args], env=env, stdout=subprocess.PIPE, stderr=w)
    finally:
        os.close(w)

# 1. Direct inherited run with broken stderr pipe runs and keeps child exit 42.
p = run_closed_pipe(["run", "--need-mib", "1", "--", "sh", "-c", "printf 'INHERITED_OK\\n'; exit 42"])
assert p.returncode == 42, p.returncode
assert p.stdout == b"INHERITED_OK\n", p.stdout

# 2. Direct scoped run with broken stderr pipe runs and keeps exit 0.
p = run_closed_pipe(["run", "--need-mib", "1", "--limit-mib", "16", "--", "echo", "SCOPED_OK"])
assert p.returncode == 0, p.returncode
assert p.stdout == b"SCOPED_OK\n", p.stdout

# 3. Direct deferred scoped run with broken stderr pipe exits 75 and never starts command.
marker = pathlib.Path(state_root) / "should-not-exist"
p = run_closed_pipe(["run", "--need-mib", "17", "--limit-mib", "16", "--", "touch", str(marker)])
assert p.returncode == 75, p.returncode
assert not marker.exists()

# 4. Literally closed fd 2 (2>&-) runs both inherited and scoped commands without
# corrupting foreground.lock.
p = subprocess.run(
    ["sh", "-c", 'exec "$@" 2>&-', "_", cede_bin, "run", "--need-mib", "1", "--", "sh", "-c", "printf 'FD2_INH\\n'; exit 7"],
    env=env,
    stdout=subprocess.PIPE,
)
assert p.returncode == 7, p.returncode
assert p.stdout == b"FD2_INH\n", p.stdout

p = subprocess.run(
    ["sh", "-c", 'exec "$@" 2>&-', "_", cede_bin, "run", "--need-mib", "1", "--limit-mib", "16", "--", "echo", "FD2_SCOPED"],
    env=env,
    stdout=subprocess.PIPE,
)
assert p.returncode == 0, p.returncode
assert p.stdout == b"FD2_SCOPED\n", p.stdout

lock_file = pathlib.Path(state_root) / "cede" / "foreground.lock"
assert lock_file.stat().st_size == 0, lock_file.read_bytes()

# No uncollected receipts were left behind.
status = subprocess.run(
    [cede_bin, "status", "--recent", "10", "--json"],
    env=env,
    stdout=subprocess.PIPE,
    check=True,
)
report = json.loads(status.stdout)
assert report["workloads"] == [], report["workloads"]
outcomes = [item["outcome"] for item in report["recent"]]
assert {"kind": "exited", "code": 42} in outcomes, outcomes
assert {"kind": "exited", "code": 0} in outcomes, outcomes
assert {"kind": "deferred", "reason": "memory"} in outcomes, outcomes
assert {"kind": "exited", "code": 7} in outcomes, outcomes
PYEOF
echo 'PASS: direct cede run handles broken stderr pipe and closed fd 2 without panicking'

# Huge --limit-mib rounded to max by systemd gives a clear refusal instead of "Pass --limit-mib".
rc=0
"$bin" run --need-mib 1 --limit-mib 17592186044415 -- true 2>"$state/huge-limit.err" || rc=$?
test "$rc" = 1
grep -F 'systemd did not apply a finite memory limit for --limit-mib 17592186044415' "$state/huge-limit.err" >/dev/null
grep -F 'Nothing started.' "$state/huge-limit.err" >/dev/null
if grep -F 'Pass --limit-mib' "$state/huge-limit.err" >/dev/null; then exit 1; fi
echo 'PASS: huge --limit-mib refuses cleanly without telling caller to pass --limit-mib'

# Direct cede run counts libvirt VMs under /machine.slice and warns on unreadable ones.
vm_fake="$state/vm-fake"
vm_state="$state/vm-state"
mkdir -p "$vm_fake/proc/self" "$vm_fake/proc/7701" "$vm_fake/sys/fs/cgroup/machine.slice/machine-qemu-1-box.scope/libvirt/emulator" "$vm_state"
printf 'MemTotal: 204800 kB\nMemAvailable: 122880 kB\n' >"$vm_fake/proc/meminfo"
printf '{"budget_ms":60000,"statvfs":{"/tmp":{"used_bytes":20971520,"total_bytes":104857600}}}\n' >"$vm_fake/test.json"
printf '63 45 0:52 / /tmp rw - tmpfs tmpfs rw\n' >"$vm_fake/proc/self/mountinfo"
# The first name holds a character that turns text around in a terminal.
for group in "agent"$'\xe2\x80\xae'".service 40 30" "tiny.service 1 0"; do
  read -r name ram swap <<<"$group"
  mkdir -p "$vm_fake/sys/fs/cgroup/user.slice/$name"
  printf 'anon %d\nshmem 0\n' "$((ram * 1024 * 1024))" >"$vm_fake/sys/fs/cgroup/user.slice/$name/memory.stat"
  printf '%d\n' "$((swap * 1024 * 1024))" >"$vm_fake/sys/fs/cgroup/user.slice/$name/memory.swap.current"
done
printf 'anon %d\nshmem 0\n' "$((10 * 1024 * 1024))" >"$vm_fake/sys/fs/cgroup/machine.slice/machine-qemu-1-box.scope/memory.stat"
printf '7701\n' >"$vm_fake/sys/fs/cgroup/machine.slice/machine-qemu-1-box.scope/libvirt/emulator/cgroup.procs"
printf '%s\0' /usr/bin/qemu-system-x86_64 -m size=64M -object secret,data=VM_SECRET >"$vm_fake/proc/7701/cmdline"
"${scope[@]}" --unit="$unit-direct-vm" -- \
  env XDG_STATE_HOME="$vm_state" CEDE_TEST_HOST_MEMORY_ROOT="$vm_fake" \
  bash -euo pipefail -s -- "$bin" "$vm_fake" "$vm_state" <<'VMSCRIPT'
bin=$1 fake=$2 st=$3
# Fits MemAvailable - reserve (90 MiB) and 128 MiB scope, but VM holds 54 MiB leaving 36 MiB.
rc=0
"$bin" run --need-mib 50 -- touch "$st/must-not-run" 2>"$st/refuse.err" || rc=$?
test "$rc" = 75
test ! -e "$st/must-not-run"
grep -F 'A running virtual machine may still use 54 MiB' "$st/refuse.err" >/dev/null
if grep -F 'VM_SECRET' "$st/refuse.err" >/dev/null; then exit 1; fi
# The refusal names what holds the memory, biggest first, and leaves out small groups.
test "$(grep -F 'cede: The biggest holders of memory are ' "$st/refuse.err")" = \
  'cede: The biggest holders of memory are virtual machine box (64 MiB configured), service agent\u{202e}.service (40 MiB in RAM) and files in /tmp (20 MiB in RAM or swap). Run cede status to see the rest.'
# A machine whose size is unknown counts with the memory it uses.
cp "$fake/proc/7701/cmdline" "$fake/cmdline"
printf '%s\0' /usr/bin/qemu-system-x86_64 -name box >"$fake/proc/7701/cmdline"
"$bin" run --need-mib 100 -- true 2>"$st/unknown.err" || true
grep -F 'virtual machine box (10 MiB in RAM)' "$st/unknown.err" >/dev/null
mv "$fake/cmdline" "$fake/proc/7701/cmdline"
# Without the list of mounts, the biggest holder could be missing. Say nothing.
mv "$fake/proc/self/mountinfo" "$fake/mountinfo"
"$bin" run --need-mib 50 -- true 2>"$st/mounts.err" || true
grep -F 'The command did not start.' "$st/mounts.err" >/dev/null
if grep -F 'biggest holders' "$st/mounts.err" >/dev/null; then exit 1; fi
mv "$fake/mountinfo" "$fake/proc/self/mountinfo"
# A request that can never fit is not about what is running now.
rc=0
"$bin" run --need-mib 500 -- true 2>"$st/never.err" || rc=$?
test "$rc" = 75
if grep -F 'biggest holders' "$st/never.err" >/dev/null; then exit 1; fi
rid=$(awk '/^cede: receipt / {print $3}' "$st/refuse.err")
"$bin" inspect "$rid" --json | jq -e '.memory.available_bytes == 125829120 and .memory.vms == {count:1, held_bytes:56623104}' >/dev/null
"$bin" explain "$rid" | grep -F 'A running virtual machine may still use 54 MiB' >/dev/null
# Once the VM has used all of its size, the same 50 MiB job runs.
printf 'anon %d\nshmem 0\n' "$((64 * 1024 * 1024))" >"$fake/sys/fs/cgroup/machine.slice/machine-qemu-1-box.scope/memory.stat"
"$bin" run --need-mib 50 -- true 2>"$st/full.err"
# Unreadable VM size warns without refusing work.
printf '%s\0' /usr/bin/qemu-system-x86_64 -name box >"$fake/proc/7701/cmdline"
"$bin" run --need-mib 16 -- true 2>"$st/bad.err"
grep -F 'Cede could not count virtual machine box.' "$st/bad.err" >/dev/null
VMSCRIPT
echo 'PASS: direct cede run refuses when a VM holds back memory and warns on unreadable VMs'

# Jobs keep temporary files on disk when /tmp is held in memory, unless their
# caller set TMPDIR, even to nothing.
want='unset'
if [[ $(stat -f -c %T /tmp) == tmpfs && $(stat -f -c %T /var/tmp) != tmpfs && -w /var/tmp && -x /var/tmp ]]; then want=/var/tmp; fi
for limit in "" "--limit-mib 16"; do
  for chosen in -u\ TMPDIR TMPDIR=/tmp TMPDIR=; do
    case $chosen in TMPDIR=*) expected=${chosen#TMPDIR=} ;; *) expected=$want ;; esac
    # shellcheck disable=SC2086 # Options are split on purpose.
    got=$(systemd-run --user --quiet --collect --scope --slice="$parent_slice" -p RuntimeMaxSec=20s -- \
      env $chosen XDG_STATE_HOME="$state/temp-state" "$bin" run --need-mib 1 $limit -- \
      sh -c 'printenv TMPDIR || echo unset' 2>"$state/temp.err")
    test "$got" = "$expected"
  done
done
echo 'PASS: direct jobs keep temporary files on disk when /tmp is in memory'

# Direct runs raise oom_score_adj to 1000 in the job and its child without
# leaving the caller or client changed, warn once on failure, and keep ENOEXEC.
oom_state="$state/oom-state"
mkdir -p "$oom_state"
oom_probe='import os, pathlib, subprocess, time; r = lambda p: pathlib.Path(p).read_text().strip(); s, c = r("/proc/self/oom_score_adj"), subprocess.check_output(["cat", "/proc/self/oom_score_adj"], text=True).strip(); p = r(f"/proc/{os.getppid()}/oom_score_adj"); d = time.monotonic() + 2
while p == "1000" and time.monotonic() < d: time.sleep(0.01); p = r(f"/proc/{os.getppid()}/oom_score_adj")
print(s, c, p)'
# Checks may run inside a Cede job, which already has the highest score.
if test "$(</proc/self/oom_score_adj)" -ge 1000; then echo 500 >/proc/self/oom_score_adj; fi
orig_oom=$(</proc/self/oom_score_adj)
test "$orig_oom" -lt 1000
"${scope[@]}" --unit="$unit-direct-oom" -- env XDG_STATE_HOME="$oom_state" "$bin" run --need-mib 1 -- python3 -c "$oom_probe" >"$oom_state/inh.out" 2>"$oom_state/inh.err"
test "$(<"$oom_state/inh.out")" = "1000 1000 $orig_oom"
test "$(</proc/self/oom_score_adj)" = "$orig_oom"
if grep -Fq 'oom_score_adj' "$oom_state/inh.err"; then exit 1; fi
systemd-run --user --quiet --collect --scope --slice="$parent_slice" --unit="$unit-direct-oom-scoped" -p RuntimeMaxSec=20s -- env XDG_STATE_HOME="$oom_state" "$bin" run --need-mib 1 --limit-mib 16 -- python3 -c "$oom_probe" >"$oom_state/scoped.out" 2>"$oom_state/scoped.err"
test "$(<"$oom_state/scoped.out")" = "1000 1000 $orig_oom"
test "$(</proc/self/oom_score_adj)" = "$orig_oom"
if grep -Fq 'oom_score_adj' "$oom_state/scoped.err"; then exit 1; fi
"${scope[@]}" --unit="$unit-direct-oom-fail" -- env XDG_STATE_HOME="$oom_state" CEDE_TEST_OOM_SCORE_ADJ_PATH="$oom_state/missing/oom" "$bin" run --need-mib 1 -- echo ok >"$oom_state/inh-fail.out" 2>"$oom_state/inh-fail.err"
test "$(<"$oom_state/inh-fail.out")" = ok
test "$(grep -Fc 'Could not raise oom_score_adj to 1000' "$oom_state/inh-fail.err")" = 1
systemd-run --user --quiet --collect --scope --slice="$parent_slice" --unit="$unit-direct-oom-scoped-fail" -p RuntimeMaxSec=20s -- env XDG_STATE_HOME="$oom_state" CEDE_TEST_OOM_SCORE_ADJ_PATH="$oom_state/missing/oom" "$bin" run --need-mib 1 --limit-mib 16 -- echo ok >"$oom_state/scoped-fail.out" 2>"$oom_state/scoped-fail.err"
test "$(<"$oom_state/scoped-fail.out")" = ok
test "$(grep -Fc 'Could not raise oom_score_adj to 1000' "$oom_state/scoped-fail.err")" = 1
printf 'exit 42\n' >"$oom_state/noshebang"
chmod +x "$oom_state/noshebang"
rc=0
"${scope[@]}" --unit="$unit-direct-noshebang" -- env XDG_STATE_HOME="$oom_state" "$bin" run --need-mib 1 -- "$oom_state/noshebang" 2>"$oom_state/noshebang.err" || rc=$?
test "$rc" = 1
XDG_STATE_HOME="$oom_state" "$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$oom_state/noshebang.err")" --json | jq -e '.outcome == {kind:"launch_failed"}' >/dev/null
echo 'PASS: direct cede run raises oom_score_adj to 1000, restores client, warns once on failure, and keeps ENOEXEC'

# Direct scoped runs record peak memory in bytes and plain text; inherited runs omit it.
peak_state="$state/peak-state"
mkdir -p "$peak_state"
alloc_py='import mmap, sys, time; mib = int(sys.argv[1]); m = mmap.mmap(-1, mib << 20); m[0::4096] = b"x" * (mib * 256); time.sleep(1.1); m.close()'
for mib in 5 40; do
  XDG_STATE_HOME="$peak_state" "$bin" run --need-mib 16 --limit-mib 128 -- python3 -S -c "$alloc_py" "$mib" 2>"$peak_state/p$mib.err"
done
"${scope[@]}" --unit="$unit-direct-peak-inh" -- env XDG_STATE_HOME="$peak_state" "$bin" run --need-mib 16 -- python3 -S -c "$alloc_py" 5 2>"$peak_state/pinh.err"
p5_id=$(awk '/^cede: receipt / {print $3}' "$peak_state/p5.err")
p40_id=$(awk '/^cede: receipt / {print $3}' "$peak_state/p40.err")
pinh_id=$(awk '/^cede: receipt / {print $3}' "$peak_state/pinh.err")
p5_bytes=$(XDG_STATE_HOME="$peak_state" "$bin" inspect "$p5_id" --json | jq -er '.peak.memory_bytes')
p40_bytes=$(XDG_STATE_HOME="$peak_state" "$bin" inspect "$p40_id" --json | jq -er '.peak.memory_bytes')
test "$p5_bytes" -ge 5242880 -a "$p5_bytes" -le 26214400
test "$p40_bytes" -ge 41943040 -a "$p40_bytes" -le 73400320
test "$((p40_bytes - p5_bytes))" -ge 26214400
XDG_STATE_HOME="$peak_state" "$bin" inspect "$p40_id" | grep -E 'Asked for 16 MiB \(16777216 bytes\), used (up to|at least) ' >/dev/null
XDG_STATE_HOME="$peak_state" "$bin" inspect "$pinh_id" --json | jq -e 'has("peak") | not' >/dev/null
if XDG_STATE_HOME="$peak_state" "$bin" inspect "$pinh_id" | grep -F 'used up to '; then exit 1; fi
echo 'PASS: direct scoped runs record 5 MiB and 40 MiB peak memory and inherited runs omit it'

# File cache counts in the peak, but not in what the job holds itself. A file in
# memory would be neither, so keep this one on disk. The job reads it last, because
# Linux may drop the cache when the PC is short of memory.
cached_py='import mmap, sys, time
m = mmap.mmap(-1, 40 << 20); m[0::4096] = b"x" * 10240
with open(sys.argv[1], "rb", buffering=0) as f:
    while f.read(1 << 20): pass
time.sleep(1.1)'
cache_file=$(mktemp "$(dirname "$bin")/cede-cache.XXXXXX")
# shellcheck disable=SC2016 # The job shell expands this.
XDG_STATE_HOME="$peak_state" "$bin" run --need-mib 16 --limit-mib 256 -- sh -c 'dd if=/dev/zero of="$1" bs=1M count=64 conv=fsync 2>/dev/null; exec python3 -S -c "$2" "$1"' sh "$cache_file" "$cached_py" 2>"$peak_state/cache.err"
rm "$cache_file"
cache_id=$(awk '/^cede: receipt / {print $3}' "$peak_state/cache.err")
XDG_STATE_HOME="$peak_state" "$bin" inspect "$cache_id" --json | jq -e '.peak | .memory_bytes >= 104857600 and .own_bytes >= 41943040 and .own_bytes <= 73400320' >/dev/null
XDG_STATE_HOME="$peak_state" "$bin" inspect "$cache_id" | grep -F 'Without file cache, it held at least ' >/dev/null
echo 'PASS: a receipt tells what a job held itself from its file cache'
