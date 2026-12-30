#!/usr/bin/env bash
# What a job started with --keep-output prints reaches the caller and a private file.
set -euo pipefail
trap 'printf "Kept output check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedekeep_$$.slice"
  state=$(mktemp -d)
  trap '
    systemctl --user stop "${slice%.slice}-cedejobs.slice" "$slice" 2>/dev/null || true
    systemctl --user revert "${slice%.slice}-cedejobs.slice" 2>/dev/null || true
    rm -rf "$state"
  ' EXIT
  systemd-run --user --scope --quiet --collect --slice="$slice" -p RuntimeMaxSec=120s -- \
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
id_in() { awk '/^cede: receipt / {print $3}' "$1"; }
keep=("$bin" run --service --need-mib 1 --keep-output --)
"$bin" serve 2>owner.log &
owner=$!
wait_for grep -q '^cede: service ready' owner.log

# Both streams reach the caller unchanged, and the exit code stays.
rc=0
"${keep[@]}" sh -c 'printf "to out\0\377"; printf "secret-word\n" >&2; exit 42' >out 2>err || rc=$?
test "$rc" = 42
printf 'to out\0\377' | cmp - out
grep -qx 'secret-word' err
id=$(id_in err)
"$bin" output "$id" >saved 2>notes
test ! -s notes
test "$(wc -c <saved)" = 20
grep -qa 'secret-word' saved
grep -qa 'to out' saved
test "$(stat -c %a "cede/$id.out")" = 400
if grep -q 'secret-word' "cede/$id.json"; then exit 1; fi

# With 2>&1 the order stays.
"${keep[@]}" sh -c 'for i in 1 2 3 4 5 6 7 8 9; do echo "o$i"; echo "e$i" >&2; done' >both 2>&1
"$bin" output "$(id_in both)" >saved
grep -v '^cede: ' both | cmp - saved
for i in {1..9}; do printf 'o%s\ne%s\n' "$i" "$i"; done | cmp - saved
echo 'PASS: a kept output is private, complete and in order'

# The caller and its pipe go away in the middle. The job carries on.
mkfifo pipe
rm err
"${keep[@]}" sh -c 'echo first; touch started; until test -e go; do sleep .02; done; seq 200000; exit 7' >pipe 2>err &
client=$!
head -1 pipe >/dev/null
wait_for test -e started
wait_for grep -qs '^cede: receipt ' err
id=$(id_in err)
"$bin" output "$id" >saved 2>notes
printf 'first\n' | cmp - saved
grep -q 'has not seen the job end' notes
kill -KILL "$client"
wait "$client" 2>/dev/null || true
touch go
rc=0
"$bin" wait "$id" 2>/dev/null || rc=$?
test "$rc" = 7
"$bin" output "$id" >saved 2>notes
test ! -s notes
{ echo first; seq 200000; } | cmp - saved
echo 'PASS: a job outlives its caller and keeps all its output'

# Only the end of a long output stays, and the caller still gets all of it.
"${keep[@]}" seq 3000000 >out 2>err
seq 3000000 | cmp - out
id=$(id_in err)
"$bin" output "$id" >saved 2>notes
kept=$(stat -c %s saved)
test "$kept" -gt 7340031 -a "$kept" -le 8388608
tail -c "$kept" out | cmp - saved
grep -q "The first $(($(stat -c %s out) - kept)) bytes are gone" notes
test "$(($(stat -c '%b * %B' "cede/$id.out")))" -le 8454144
echo 'PASS: a long output keeps its end and a bounded file'

# Something the command left behind holds the pipe, silent or not.
for left in 'sleep 60' yes; do
  SECONDS=0
  "${keep[@]}" sh -c "$left & echo mine" 2>err >out
  grep -qx mine out
  "$bin" output "$(id_in err)" >saved
  grep -qx mine saved
  test "$SECONDS" -lt 20
done

# Nobody reads the caller's pipe. The command has ended, and neither a cancel nor a
# kill of the whole job can change how.
mkfifo stuck
exec {hold}<>stuck
dd if=/dev/zero of=stuck bs=4096 count=1000 oflag=nonblock 2>/dev/null || true
complete() { [[ $(stat -c %a "cede/$1.out" 2>/dev/null) == 400 ]]; }
scope_of() { echo "/sys/fs/cgroup$("$bin" inspect "$1" --json | jq -r .boundary.cgroup)"; }
for how in cancel kill; do
  rm err
  "${keep[@]}" sh -c 'echo last words; exit 9' >stuck 2>err &
  client=$!
  wait_for grep -qs '^cede: receipt ' err
  id=$(id_in err)
  wait_for complete "$id"
  wait_for test -s "cede/$id.exit"
  if [[ $how == cancel ]]; then
    "$bin" cancel "$id" >/dev/null
  else
    echo 1 >"$(scope_of "$id")/cgroup.kill"
  fi
  rc=0
  wait "$client" || rc=$?
  test "$rc" = 9
  test "$("$bin" output "$id" 2>&1)" = 'last words'
done

# The client dies while another process still holds its pipe and never reads.
rm err
"${keep[@]}" sh -c 'touch held; until test -e go2; do sleep .02; done; seq 100000; exit 5' >stuck 2>err &
client=$!
wait_for test -e held
wait_for grep -qs '^cede: receipt ' err
id=$(id_in err)
kill -KILL "$client"
wait "$client" 2>/dev/null || true
touch go2
rc=0
"$bin" wait "$id" --timeout 30s 2>/dev/null || rc=$?
exec {hold}>&-
test "$rc" = 5
"$bin" output "$id" >saved 2>notes
test ! -s notes
seq 100000 | cmp - saved

# A reader that is only waiting is not stuck.
rm err
"${keep[@]}" sh -c 'touch quiet; until test -e go3; do sleep .02; done; echo first; sleep 1.5; echo last' >out 2>err &
client=$!
wait_for test -e quiet
wait_for grep -qs '^cede: receipt ' err
id=$(id_in err)
kill -KILL "$client"
wait "$client" 2>/dev/null || true
touch go3
"$bin" wait "$id" --timeout 30s 2>/dev/null
printf 'first\nlast\n' | cmp - out

# Killing the whole job at once can lose the end, and Cede says so.
rm err
"${keep[@]}" sh -c 'echo before; touch doomed; sleep 60' >/dev/null 2>err &
client=$!
wait_for test -e doomed
wait_for grep -qs '^cede: receipt ' err
id=$(id_in err)
saved_line() { "$bin" output "$id" 2>/dev/null | grep -x before >/dev/null; }
wait_for saved_line
echo 1 >"$(scope_of "$id")/cgroup.kill"
wait "$client" || true
"$bin" output "$id" >saved 2>notes
grep -qx before saved
grep -q 'end of the output may be missing' notes
echo 'PASS: leftover processes and a stuck caller do not lose the result'

# Without the flag nothing is saved, and a command that never started leaves nothing.
"$bin" run --service --need-mib 1 -- echo plain >/dev/null 2>err
id=$(id_in err)
test ! -e "cede/$id.out"
rc=0
"$bin" output "$id" 2>notes || rc=$?
test "$rc" = 1
grep -q 'started with --keep-output' notes
rc=0
"${keep[@]}" ./missing-command 2>err || rc=$?
test "$rc" = 1
test ! -e "cede/$(id_in err).out"
rc=0
"$bin" run --need-mib 1 --keep-output -- touch unexpected 2>err || rc=$?
test "$rc" = 2
test ! -e unexpected

# The output goes when Cede removes the old receipt.
"${keep[@]}" echo old >/dev/null 2>err
old=$(id_in err)
test -s "cede/$old.out"
python3 - "cede/$old.json" <<'PYEOF'
import json, os, pathlib, sys
path = pathlib.Path(sys.argv[1])
record = json.loads(path.read_text())
for i in range(256):
    record["id"] = f"77000000-0000-4000-8000-{i:012d}"
    (path.parent / f"{record['id']}.json").write_text(json.dumps(record) + "\n")
os.utime(path, (1, 1))
PYEOF
"$bin" run --service --need-mib 1 -- true 2>/dev/null
test ! -e "cede/$old.json"
test ! -e "cede/$old.out"
echo 'PASS: output is kept only on request and goes with its receipt'
