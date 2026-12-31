#!/usr/bin/env bash
# While the PC is short of memory, the memory of a paused job moves to swap. After that, the
# job goes on as before.
set -euo pipefail
trap 'printf "Parking check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  # Cede leaves a fifth of swap free. The job here needs about 100 MiB more.
  if ! awk '/^SwapTotal:/ {total=$2} /^SwapFree:/ {free=$2} END {exit !(free > total / 5 + 200000)}' /proc/meminfo; then
    echo 'SKIP: too little swap is free here to move the memory of a paused job'
    exit
  fi
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedepark_$$.slice"
  state=$(mktemp -d)
  trap '
    systemctl --user stop "${slice%.slice}-cedejobs.slice" "$slice" 2>/dev/null || true
    systemctl --user revert "${slice%.slice}-cedejobs.slice" "$slice" 2>/dev/null || true
    rm -rf "$state"
  ' EXIT
  systemctl --user set-property --runtime "$slice" MemoryMax=400M MemorySwapMax=200M
  systemd-run --user --scope --quiet --collect --slice="$slice" -p RuntimeMaxSec=120s -- \
    bash "$(realpath "$0")" "$bin" "$slice" "$state"
  exit
fi

state=$3
cd "$state"
# This asks for nothing, so it only shows whether the kernel knows the option.
if ! echo '0 swappiness=200' >"/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.reclaim"; then
  echo 'SKIP: this kernel cannot move the memory of one job to swap'
  exit
fi
export XDG_STATE_HOME="$state"
export CEDE_TEST_HOST_READINGS="$state/host.json"
# host STALL AVAILABLE sets how much the PC stalls and how many percent of memory are available.
host() {
  printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":%s,"guard_mem_low":true,"guard_min_stop_bytes":1000000000000,"host_memory":{"available_bytes":%s000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' "$1" "$2" >host.new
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

host 0 50
"$bin" serve 2>owner.log &
owner=$!
wait_for grep -q '^cede: service ready' owner.log

"$bin" run --service --need-mib 120 -- python3 -c '
import hashlib, os, time
data = bytes(range(256)) * 4096 * 100
digest = hashlib.sha256(data).digest()
print("ready", flush=True)
while not os.path.exists("go"):
    time.sleep(0.02)
more = b"x" * (60 << 20)
time.sleep(2.5) # Cede reads the use once a second, or a little later on a busy PC.
del more
print(hashlib.sha256(data).digest() == digest)
time.sleep(2.5)
' >out 2>err &
client=$!
wait_for grep -qx ready out
wait_for grep -q '^cede: receipt ' err
id=$(awk '/^cede: receipt / {print $3; exit}' err)
group="/sys/fs/cgroup$(jq -r .boundary.cgroup "cede/$id.json")"
test "$(<"$group/memory.current")" -gt 100000000

paused() { "$bin" status --json | jq -e '.workloads[0].paused == true' >/dev/null; }
in_swap() { (($(<"$group/memory.swap.current") > 90000000 && $(<"$group/memory.current") < 50000000)); }
# With enough memory left, a paused job keeps its memory.
host 25 50
wait_for paused
sleep .5
test "$(<"$group/memory.swap.current")" -lt 10000000
host 25 10
wait_for in_swap

host 0 50
wait_for grep -Fxq 'cede: Resumed.' err
touch go
wait "$client"
test "$(tail -n 1 out)" = True
echo 'PASS: the memory of a paused job moved to swap only while memory was short, and the job went on'

# It held 100 MiB in swap and 60 MiB in RAM. Then it read the 100 MiB back, but Linux kept
# them in swap as well.
jq -e '.peak.own_bytes | . >= 167772160 and . < 199229440' "cede/$id.json" >/dev/null
echo 'PASS: a receipt counts the memory of a job in RAM and in swap, each part once'
