#!/usr/bin/env bash
# A link to cede with the name of another program makes jobs of the heavy uses of that program.
set -Eeuo pipefail
trap 'printf "Link check failed at %s. %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  base=${CEDE_TEST_SLICE:-app.slice}
  slice="${base%.slice}-cedelink_$$.slice"
  state=$(mktemp -d)
  trap '
    systemctl --user stop "${slice%.slice}-cedejobs.slice" "$slice" 2>/dev/null || true
    systemctl --user revert "${slice%.slice}-cedejobs.slice" 2>/dev/null || true
    rm -rf "$state"
  ' EXIT
  systemd-run --user --scope --quiet --collect --slice="$slice" -p RuntimeMaxSec=60s -- \
    bash "$(realpath "$0")" "$bin" "$slice" "$state"
  exit
fi

slice=$2
state=$3
cd "$state"
export XDG_STATE_HOME="$state"
export CEDE_TEST_HOST_READINGS="$state/host.json"
printf '{"memory_pressure":0,"disk_pressure":0,"guard_stall_pct":0,"host_memory":{"available_bytes":50000000000,"total_bytes":100000000000},"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}\n' >host.json
owner=''
trap 'if [[ -n $owner ]]; then kill "$owner" 2>/dev/null || true; wait "$owner" 2>/dev/null || true; fi' EXIT

# The real programs say how they were started, copy stdin and exit 7.
mkdir links real
cat >real/cargo <<'EOF'
#!/bin/sh
where=caller
grep -q '/cede-[0-9a-f-]*\.scope' /proc/self/cgroup && where=job
printf '%s in %s:' "${0##*/}" "$where"
printf ' <%s>' "$@"
echo
cat
exit 7
EOF
chmod +x real/cargo
cp real/cargo real/render
for name in cargo missing python3 render; do ln -s "$bin" "links/$name"; done
export PATH="$state/links:$state/real:$PATH"
jobs() { "$bin" status --recent 50 --json | jq '.recent | length'; }
# use WHERE LINE COMMAND... runs a command and checks where the real program ran, and what it got.
use() {
  local where=$1 name=$2 args=$3 rc=0
  shift 3
  "$@" >out 2>err <<<'from stdin' || rc=$?
  test "$rc" = 7
  printf '%s in %s:%s\nfrom stdin\n' "$name" "$where" "$args" | diff - out
  test ! -s err
}

# Without a service, a light use works. A heavy one says what to do.
use caller cargo ' <fmt> <--check>' cargo fmt --check
# Python finds its virtual environment by its own path, so it must get the real one.
ln -s "$(command -v bash)" real/python3
# shellcheck disable=SC2016 # The program behind the link expands this.
test "$(python3 -c 'echo "$0"')" = "$state/real/python3"
rc=0
cargo test >out 2>err || rc=$?
test "$rc" = 1
test ! -s out
grep -F 'Nothing started.' err >/dev/null
grep -F "$state/real/cargo" err >/dev/null
echo 'PASS: a link without a service ran light uses, and named the real program for a heavy one'

"$bin" serve 2>owner.log &
owner=$!
deadline=$((SECONDS + 30))
until grep -q '^cede: service ready' owner.log; do
  ((SECONDS < deadline))
  sleep .02
done

use job cargo ' <test> <--lib> <a b>' cargo test --lib 'a b'
test "$(jobs)" = 1
"$bin" status --recent 50 --json | jq -e '.recent[0] | .label == "cargo-test" and .outcome.code == 7' >/dev/null
use job render ' <anything>' render anything
"$bin" status --recent 50 --json | jq -e '[.recent[].label] | sort == ["cargo-test", "render"]' >/dev/null
echo 'PASS: heavy uses and unknown programs became jobs with a label, and kept arguments, streams and exit code'

use caller cargo ' <fmt>' cargo fmt
use caller cargo ' <test> <--watch>' cargo test --watch
test "$(jobs)" = 2
echo 'PASS: light uses ran without a job'

# A job already counts what it starts, so there is no second job inside it.
rc=0
"$bin" run --service --need-mib 1 -- cargo test >out 2>/dev/null <<<'from stdin' || rc=$?
test "$rc" = 7
grep -qx 'cargo in job: <test>' out
test "$(jobs)" = 3
echo 'PASS: a link inside a job made no second job'

# A job would leave the caller's own sandbox or memory limit, so the program stays there.
use caller cargo ' <test>' setpriv --no-new-privs cargo test
use caller cargo ' <test>' systemd-run --user --scope --quiet --collect --slice="$slice" \
  -p RuntimeMaxSec=20s -p MemoryMax=64M -p MemorySwapMax=0 -- cargo test
test "$(jobs)" = 3
echo 'PASS: a link kept a program inside the limits of its caller'

# A second folder of links, or a hard link, must not send one link to another forever.
mkdir more
ln -s "$bin" more/cargo
ln "$bin" more/render 2>/dev/null || ln -s "$bin" more/render
PATH="$state/more:$PATH" use job cargo ' <build>' cargo build
PATH="$state/more:$PATH" use job render ' <again>' render again
rc=0
missing one 2>err || rc=$?
test "$rc" = 127
grep -F 'missing' err >/dev/null
echo 'PASS: a link found the real program behind other links, and said so when there was none'
