#!/usr/bin/env bash
# Review one stage-4 delivery: clean clone at <commit>, build stage-4/, start it, run the probes
# (hard kill, imports from frozen stage-1 9c7d37c6, stage-2 dc78c437 and stage-3 50c1d101,
# all built from clean clones), the dashboard check, the unit tests in the image, then
# the 24 objective quarters against the inspector baseline.
#
#   review.sh <commit> [probes|dash|tests|objective|all]
#
# Output: /home/geekendzone/band-work/checks/exposure-inspector-s4-review-<short>/.
set -euo pipefail
commit=$1 what=${2:-all}
repo=/home/geekendzone/band-work/exposure
venv=/home/geekendzone/repos/starfield-buildathon-2026/.venv/bin/python
here=$(cd "$(dirname "$0")" && pwd)
short=${commit:0:12}
out=/home/geekendzone/band-work/checks/exposure-inspector-s4-review-$short
port=18092 s1port=18093 s2port=18094 s3port=18096
name=exposure-insp-$short image=exposure-insp-img-$short
s1name=exposure-insp-s1 s1image=exposure-insp-s1-img s2name=exposure-insp-s2 s2image=exposure-insp-s2-img s3name=exposure-insp-s3 s3image=exposure-insp-s3-img
frozen_s1=9c7d37c6890c016336d9724c5f85c0853ef2aa8f frozen_s2=dc78c437cb97633d29477d9bdbffd661ce9a99f4 frozen_s3=50c1d1012dc7645b87fd044ec393d0580fbce407
mkdir -p "$out"
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" "$s1name" "$s2name" "$s3name" >/dev/null 2>&1 || true
  docker rmi -f "$image" "$s1image" "$s2image" "$s3image" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

git clone -q "$repo" "$work/src"
git -C "$work/src" checkout -q "$commit"
docker build -q -t "$image" "$work/src/stage-4" > "$out/build.log" 2>&1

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
frozen() {  # frozen <commit> <folder> <name> <image> <port>
  git clone -q "$repo" "$work/$3"
  git -C "$work/$3" checkout -q "$1"
  docker build -q -t "$4" "$work/$3/$2" > "$out/build-$3.log" 2>&1
  docker rm -f "$3" >/dev/null 2>&1 || true
  docker run -d --name "$3" -p "127.0.0.1:$5:$5" -e PORT="$5" "$4" >/dev/null
  wait_healthy "$5"
}

if [[ $what == tests || $what == all ]]; then
  # the image's Python on the clean clone's folder (tests are not copied into the image)
  docker run --rm --network none -v "$work/src/stage-4:/w:ro" -w /w -e PYTHONDONTWRITEBYTECODE=1 \
    --entrypoint python "$image" -m unittest discover -s tests -t . > "$out/unittest.log" 2>&1 || true
  tail -n 5 "$out/unittest.log"
fi
if [[ $what == probes || $what == all ]]; then
  frozen "$frozen_s1" stage-1 "$s1name" "$s1image" "$s1port"
  frozen "$frozen_s2" stage-2 "$s2name" "$s2image" "$s2port"
  frozen "$frozen_s3" stage-3 "$s3name" "$s3image" "$s3port"
  start
  "$venv" "$here/probes.py" "http://127.0.0.1:$port" --container "$name" \
    --s1-url "http://127.0.0.1:$s1port" --s2-url "http://127.0.0.1:$s2port" \
    --s3-url "http://127.0.0.1:$s3port" \
    --skip "${SKIP:-}" > "$out/probes.log" 2>&1 || true
  tail -n 40 "$out/probes.log"
  docker rm -f "$s1name" "$s2name" "$s3name" >/dev/null 2>&1 || true
fi
if [[ $what == dash || $what == all ]]; then
  start
  "$venv" "$here/../stage-2/dash.py" "http://127.0.0.1:$port" --out "$out/dash" > "$out/dash.log" 2>&1 || true
  tail -n 25 "$out/dash.log"
fi
if [[ $what == objective || $what == all ]]; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  "$here/objective.sh" "$image" "$out/objective" "$here/baseline-losses.json" 18091 | tee "$out/objective.log"
fi
