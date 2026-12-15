"""Objective measurement (brief §5): play fixed seeds against a running service.

    python measure.py URL [--seeds 101,202,...] [--baseline baseline.json] [--out result.json]

Run with the buildathon venv's python from challenges/exposure/test (so `world_1` and `held`
import). Seed 606 uses `largest()` sizes. Prints loss, slowest request and, with a baseline
file ({"<seed>": loss}), the quarter score per seed and the mean.
"""
import argparse
import json
import sys
import time
import traceback

sys.path.insert(0, "/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test")
import held  # noqa: E402
import world_1 as w

SEEDS = [101, 202, 303, 404, 505, 606]


def play(url, seed):
    q = w.make_quarter(seed, **w.largest()) if seed == 606 else w.make_quarter(seed)
    service = w.Http(url)
    started = time.monotonic()
    try:
        p = w.World(q, service, 1)
        r = p.play()
        w.audit(p)
        return {"seed": seed, "loss": r.loss, "slowest": round(service.slowest, 3),
                "calls": service.calls, "seconds": round(time.monotonic() - started, 1)}
    except Exception as e:  # noqa: BLE001 - a broken quarter is a result
        traceback.print_exc()
        return {"seed": seed, "loss": None, "broke": f"{type(e).__name__}: {e}"[:400],
                "slowest": round(service.slowest, 3)}
    finally:
        service.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--seeds", default=",".join(map(str, SEEDS)))
    ap.add_argument("--baseline")
    ap.add_argument("--out")
    a = ap.parse_args()
    base = json.load(open(a.baseline)) if a.baseline else {}
    rows = []
    for seed in map(int, a.seeds.split(",")):
        row = play(a.url, seed)
        b = base.get(str(seed))
        if b is not None:
            row["baseline"] = b
            row["score"] = 0.0 if row["loss"] is None else held.quarter_score(row["loss"], b)
        print(json.dumps(row), flush=True)
        rows.append(row)
    scored = [r["score"] for r in rows if "score" in r]
    summary = {"rows": rows}
    if scored:
        summary["mean_score"] = round(sum(scored) / len(scored), 1)
    losses = [r["loss"] for r in rows if r["loss"] is not None]
    if len(losses) == len(rows):
        summary["mean_loss"] = round(sum(losses) / len(losses), 1)
    summary["slowest"] = max(r["slowest"] for r in rows)
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}), flush=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(summary, f, indent=1)
    sys.exit(0 if all(r["loss"] is not None for r in rows) else 1)


if __name__ == "__main__":
    main()
