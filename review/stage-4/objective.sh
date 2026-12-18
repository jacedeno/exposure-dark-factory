#!/usr/bin/env bash
# Play the 24 quarters of stage-4 brief §5 against one image: a fresh container per profile.
#
#   objective.sh <image> <out-dir> [baseline-losses.json] [port]
#
# SEEDS=4242,5151,6060 plays other seeds (default sizes; 606 always at largest(P)).
#
# Prints one JSON row per quarter and a summary (per-profile and overall mean loss/score).
set -euo pipefail
image=$1 out=$2 base=${3:-} port=${4:-18091}
venv=/home/geekendzone/repos/starfield-buildathon-2026/.venv/bin/python
here=$(cd "$(dirname "$0")" && pwd)
name=exposure-insp-obj-$port
mkdir -p "$out"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
for profile in standard shared staggered interrupted; do
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --cpus 2 --memory 3g -p "127.0.0.1:$port:$port" -e PORT="$port" "$image" >/dev/null
  for _ in $(seq 1 120); do curl -sf "http://127.0.0.1:$port/health" >/dev/null && break; sleep 0.5; done
  "$venv" "$here/measure.py" "http://127.0.0.1:$port" --profile "$profile" \
    ${base:+--baseline "$base"} ${SEEDS:+--seeds "$SEEDS"} --out "$out/$profile.json" 2>&1 | grep --line-buffered -v RuntimeWarning || true
  docker rm -f "$name" >/dev/null 2>&1 || true
done
"$venv" - "$out" <<'PY'
import json, sys
out = sys.argv[1]
rows = [r for p in ("standard", "shared", "staggered", "interrupted") for r in json.load(open(f"{out}/{p}.json"))]
summary = {"quarters": len(rows), "broken": [f"{r['profile']}/{r['seed']}" for r in rows if r["loss"] is None],
           "slowest": max(r["slowest"] for r in rows), "seconds": round(sum(r.get("seconds", 0) for r in rows), 1)}
for p in ("standard", "shared", "staggered", "interrupted", None):
    sel = [r for r in rows if p is None or r["profile"] == p]
    if all(r["loss"] is not None for r in sel):
        summary[f"mean_loss_{p or 'all'}"] = round(sum(r["loss"] for r in sel) / len(sel), 1)
    if all("score" in r for r in sel):
        summary[f"mean_score_{p or 'all'}"] = round(sum(r["score"] for r in sel) / len(sel), 1)
json.dump({"summary": summary, "rows": rows}, open(f"{out}/objective.json", "w"), indent=1)
print(json.dumps(summary))
PY
