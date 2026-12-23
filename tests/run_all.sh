#!/bin/sh
# Runs every test, each on/off test in its own process so the slow ones overlap.
cd "$(dirname "$0")" || exit 2
out=$(mktemp -d); pids=""; slot=0
start() { name=$1; shift; slot=$((slot + 1)); { TEST_SLOT=$slot "$@" >"$out/$name" 2>&1; echo $? >"$out/$name.code"; } & pids="$pids $!"; }
start probe python3 test_probe.py
start config python3 test_config.py
start old_nginx python3 test_old_nginx.py
each() {  # file, class, prefix: one process per test
  for t in $(sed -n 's/^    def \(test_[a-z0-9_]*\).*/\1/p' "$1"); do start "$3.$t" python3 "$1" "$2.$t"; done
}
each test_apply.py Cycle simulated
each test_real_nginx.py RealNginx nginx
wait $pids
bad=0
for f in "$out"/*.code; do
  n=${f%.code}; r=$(tail -1 "$n")
  if [ "$(cat "$f")" = 0 ]; then echo "ok    $(basename "$n")  $(grep '^Ran' "$n")  $r"; else bad=1; echo "FAIL  $(basename "$n")"; cat "$n"; fi
done
rm -r "$out"; exit $bad
