"""Objective measurement (stage-4 brief §5): play the fixed quarters of one profile against a
running service.

    python measure.py URL --profile P [--seeds 101,...] [--baseline baseline-losses.json] [--out f.json]

Run with the buildathon venv's python. For each seed: `world_4.make_quarter(seed, profile=P)`,
seed 606 with `**world_4.largest(P)`; `World(q, Http(url), 4)`, `play()`, `audit()`. Prints loss,
slowest request, seconds and, with a baseline file ({"<profile>/<seed>": loss}), the quarter score.
"""
import argparse
import json
import sys
import time
import traceback

sys.path.insert(0, "/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test")
import held  # noqa: E402
import world_4 as w  # noqa: E402

SEEDS = [101, 202, 303, 404, 505, 606]


def play(url, seed, profile):
    q = w.make_quarter(seed, profile=profile, **(w.largest(profile) if seed == 606 else {}))
    service = w.Http(url)
    started = time.monotonic()
    try:
        p = w.World(q, service, 3)
        r = p.play()
        w.audit(p)
        return {"profile": profile, "seed": seed, "loss": r.loss,
                "slowest": round(service.slowest, 3), "calls": service.calls,
                "seconds": round(time.monotonic() - started, 1)}
    except Exception as e:  # noqa: BLE001 - a broken quarter is a result
        traceback.print_exc()
        return {"profile": profile, "seed": seed, "loss": None,
                "broke": f"{type(e).__name__}: {e}"[:600], "slowest": round(service.slowest, 3),
                "seconds": round(time.monotonic() - started, 1)}
    finally:
        service.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--profile", required=True, choices=w.PROFILES)
    ap.add_argument("--seeds", default=",".join(map(str, SEEDS)))
    ap.add_argument("--baseline")
    ap.add_argument("--out")
    a = ap.parse_args()
    base = json.load(open(a.baseline)) if a.baseline else {}
    rows = []
    for seed in map(int, a.seeds.split(",")):
        row = play(a.url, seed, a.profile)
        b = base.get(f"{a.profile}/{seed}")
        if b is not None:
            row["baseline"] = b
            row["score"] = 0.0 if row["loss"] is None else held.quarter_score(row["loss"], b)
        print(json.dumps(row), flush=True)
        rows.append(row)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(rows, f, indent=1)
    sys.exit(0 if all(r["loss"] is not None for r in rows) else 1)


if __name__ == "__main__":
    main()
