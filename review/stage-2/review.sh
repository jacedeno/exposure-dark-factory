#!/usr/bin/env bash
# Review one stage-2 delivery: clean clone at <commit>, build stage-2/, start it, run the probes
# (incl. hard kill and the stage-1 import from the frozen stage-1 service built from the same clean
# clone), the dashboard browser check, then the simulator seeds against the inspector baseline.
#
#   review.sh <commit> [probes|dash|measure|all]
#
# Output goes to /home/geekendzone/band-work/checks/exposure-inspector-s2-review-<short>/.
set -euo pipefail
commit=$1 what=${2:-all}
repo=/home/geekendzone/band-work/exposure
venv=/home/geekendzone/repos/starfield-buildathon-2026/.venv/bin/python
here=$(cd "$(dirname "$0")" && pwd)
short=${commit:0:12}
out=/home/geekendzone/band-work/checks/exposure-inspector-s2-review-$short
port=18092 s1port=18093
name=exposure-insp-$short image=exposure-insp-img-$short
s1name=exposure-insp-s1 s1image=exposure-insp-s1-img
frozen_s1=9c7d37c6890c016336d9724c5f85c0853ef2aa8f
mkdir -p "$out"
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" "$s1name" >/dev/null 2>&1 || true
  docker rmi -f "$image" "$s1image" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

git clone -q "$repo" "$work/src"
git -C "$work/src" checkout -q "$commit"
docker build -q -t "$image" "$work/src/stage-2" > "$out/build.log" 2>&1

wait_healthy() {
  for _ in $(seq 1 120); do
    curl -sf "http://127.0.0.1:$1/health" >/dev/null && return 0
    sleep 0.5
  done
  echo "not healthy within 60 s on $1" >&2; return 1
}
start() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --cpus 2 --memory 3g -p "127.0.0.1:$port:$port" -e PORT="$port" "$image" >/dev/null
  wait_healthy "$port" || { docker logs "$name" | tail -20 >&2; return 1; }
}

if [[ $what == probes || $what == all ]]; then
  git clone -q "$repo" "$work/s1"
  git -C "$work/s1" checkout -q "$frozen_s1"
  docker build -q -t "$s1image" "$work/s1/stage-1" > "$out/build-s1.log" 2>&1
  docker rm -f "$s1name" >/dev/null 2>&1 || true
  docker run -d --name "$s1name" -p "127.0.0.1:$s1port:$s1port" -e PORT="$s1port" "$s1image" >/dev/null
  wait_healthy "$s1port"
  start
  "$venv" "$here/probes.py" "http://127.0.0.1:$port" --container "$name" --s1-url "http://127.0.0.1:$s1port" \
    --skip "${SKIP:-}" > "$out/probes.log" 2>&1 || true
  tail -n 40 "$out/probes.log"
  docker rm -f "$s1name" >/dev/null 2>&1 || true
fi
if [[ $what == dash || $what == all ]]; then
  start
  "$venv" "$here/dash.py" "http://127.0.0.1:$port" --out "$out/dash" > "$out/dash.log" 2>&1 || true
  tail -n 25 "$out/dash.log"
fi
if [[ $what == measure || $what == all ]]; then
  start
  (cd /home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test &&
   "$venv" "$here/measure.py" "http://127.0.0.1:$port" --baseline "$here/baseline-losses.json" \
     --out "$out/measure.json" 2>&1 | grep --line-buffered -v RuntimeWarning | tee "$out/measure.log")
fi
