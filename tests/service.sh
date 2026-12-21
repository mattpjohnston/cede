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
  while ! test -f release; do sleep .04; done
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
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' launch)" --json |
  jq -e '.outcome.kind == "launch_failed"' >/dev/null
rm "cede/$(awk '/^cede: receipt / {print $3}' launch).json"
# Failed launch must release its 80 MiB reservation immediately.
"$bin" run --service --need-mib 80 -- true 2>after-launch-fail
rm "cede/$(awk '/^cede: receipt / {print $3}' after-launch-fail).json"
echo 'PASS: failed launch released its memory reservation'

# Two simultaneous requests each needing >50% of the 128 MiB scope: only one may start.
rm -f race-starts
"$bin" run --service --need-mib 80 -- sh -c '
  echo ran >>race-starts
  while ! test -f race-release; do sleep .04; done
' 2>race1.err &
r1=$!
"$bin" run --service --need-mib 80 -- sh -c '
  echo ran >>race-starts
  while ! test -f race-release; do sleep .04; done
' 2>race2.err &
r2=$!
wait_for test -s race-starts
# Wait briefly for the loser to exit 75 before releasing the winner.
loser_done() { ! kill -0 "$r1" 2>/dev/null || ! kill -0 "$r2" 2>/dev/null; }
wait_for loser_done
touch race-release
rc1=0; wait "$r1" || rc1=$?
rc2=0; wait "$r2" || rc2=$?
test "$((rc1 + rc2))" = 75
printf 'ran\n' | cmp - race-starts
if test "$rc1" = 75; then loser_err=race1.err; else loser_err=race2.err; fi
"$bin" inspect "$(awk '/^cede: receipt / {print $3}' "$loser_err")" --json |
  jq -e '.outcome == {kind:"deferred", reason:"memory"} and .memory.reserved_bytes == 83886080' >/dev/null
rm "cede/$(awk '/^cede: receipt / {print $3}' race1.err).json"
rm "cede/$(awk '/^cede: receipt / {print $3}' race2.err).json"
rm -f race-release race-starts
echo 'PASS: atomic reservation admitted only one of two competing >50% requests'

# Signal/cancellation must release the reservation so the next >50% request runs.
rm -f cancel-pid
"$bin" run --service --need-mib 80 -- sh -c '
  echo "$$" >cancel-pid
  while ! test -f release; do sleep .04; done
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
while ! test -f release; do sleep .04; done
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
# Make the active record the oldest of 256. While the idle child holds an
# 80 MiB reservation, a second 80 MiB refusal must evict a completed record.
"$bin" inspect "$id" --json | jq -rc '
  range(1;256) as $i |
  .id = ("00000000-0000-4000-8000-" + ("000000000000" + ($i|tostring))[-12:]) |
  .outcome = {kind:"exited",code:0} | .id + " " + tojson' |
while read -r key record; do
  printf '%s\n' "$record" >"cede/$key.json"
done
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
  while ! test -f release; do sleep .04; done
  exit 7
' >stream-pipe 2>stream-err &
client=$!
wait_for test -e stream-closed
reader_done() { ! kill -0 "$reader" 2>/dev/null; }
wait_for reader_done
wait "$reader"
printf 'early\n' | cmp - stream-out
touch release
rc=0
wait "$client" || rc=$?
client=
test "$rc" = 7
stream_id=$(awk '/^cede: receipt / {print $3}' stream-err)
"$bin" inspect "$stream_id" --json | jq -e '.outcome == {kind:"exited", code:7}' >/dev/null
echo 'PASS: client and service dropped child stream descriptors after handoff'

# Overload rejection must deliver the service refusal instead of Broken pipe.
python3 - "$state/cede/owner.sock" "$bin" >overload-out <<'PYEOF'
import select, socket, subprocess, sys, time

sock_path, bin_path = sys.argv[1], sys.argv[2]
socks = []
try:
    deadline = time.monotonic() + 5.0
    while True:
        while len(socks) < 4:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            s.connect(sock_path)
            socks.append(s)
        ready, _, _ = select.select(socks, [], [], 0.15)
        if not ready:
            break
        for s in ready:
            socks.remove(s)
            s.close()
        assert time.monotonic() < deadline, "timed out holding four handler slots"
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
expect_serve_refused restart
grep -F "Receipt $id has no final result" restart
printf 'once\n' | cmp - crash-starts
echo 'PASS: restart refused unresolved work without repeating it'
