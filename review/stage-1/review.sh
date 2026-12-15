#!/usr/bin/env bash
# Review one delivery: clean clone at <commit>, build stage-1/, start it with no network
# besides the published port, run the probes (incl. hard kill), then the simulator seeds.
#
#   review.sh <commit> [probes|measure|all]
#
# Output goes to /home/geekendzone/band-work/checks/exposure-inspector-review-<short>/.
set -euo pipefail
commit=$1 what=${2:-all}
repo=/home/geekendzone/band-work/exposure
venv=/home/geekendzone/repos/starfield-buildathon-2026/.venv/bin/python
here=$(cd "$(dirname "$0")" && pwd)
short=${commit:0:12}
out=/home/geekendzone/band-work/checks/exposure-inspector-review-$short
port=18092
name=exposure-insp-$short
image=exposure-insp-img-$short
mkdir -p "$out"
work=$(mktemp -d)
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

git clone -q "$repo" "$work/src"
git -C "$work/src" checkout -q "$commit"
docker build -q -t "$image" "$work/src/stage-1" > "$out/build.log" 2>&1

start() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" -p "127.0.0.1:$port:$port" -e PORT="$port" "$image" >/dev/null
  for _ in $(seq 1 120); do
    curl -sf "http://127.0.0.1:$port/health" >/dev/null && return 0
    sleep 0.5
  done
  echo "not healthy within 60 s" >&2; docker logs "$name" | tail -20 >&2; return 1
}

if [[ $what == probes || $what == all ]]; then
  start
  "$venv" "$here/probes.py" "http://127.0.0.1:$port" --container "$name" --skip "${SKIP:-}" > "$out/probes.log" 2>&1 || true
  tail -n 30 "$out/probes.log"
fi
if [[ $what == measure || $what == all ]]; then
  start
  "$venv" "$here/measure.py" "http://127.0.0.1:$port" --baseline "$here/baseline-losses.json" \
    --out "$out/measure.json" 2>&1 | grep -v RuntimeWarning | tee "$out/measure.log"
fi
docker rmi -f "$image" >/dev/null 2>&1 || true
