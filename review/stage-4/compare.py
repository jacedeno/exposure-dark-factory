"""Quarter-for-quarter comparison of an objective delivery with the last accepted one and baseline-4
(brief §9 / ledger O-07, O-08). Prints Markdown tables and the O-07 verdict lines.

    python3 compare.py <new rows.json> <accepted rows.json> <new extra.json> <accepted extra.json>
"""
import json
import sys

PROFILES = ("standard", "shared", "staggered", "interrupted")


def rows(path):
    return {(r["profile"], r["seed"]): r for r in json.load(open(path))["rows"]}


def table(new, old, title):
    seeds = sorted({s for _, s in new})
    print(f"\n{title}\n")
    print("| Profile | " + " | ".join(str(s) for s in seeds) + " | Mean loss | vs accepted |")
    print("|---|" + "---|" * (len(seeds) + 2))
    means = {}
    for p in PROFILES:
        cells = []
        for s in seeds:
            n, o = new[(p, s)], old[(p, s)]
            cells.append(f"{n['loss']:,} ({100 * (n['loss'] - o['loss']) / o['loss']:+.1f} %)")
        m = sum(new[(p, s)]["loss"] for s in seeds) / len(seeds)
        mo = sum(old[(p, s)]["loss"] for s in seeds) / len(seeds)
        means[p] = (m, mo)
        print(f"| {p} | " + " | ".join(cells) + f" | {m:,.1f} | {100 * (m - mo) / mo:+.2f} % |")
    allm = sum(r["loss"] for r in new.values()) / len(new)
    allo = sum(r["loss"] for r in old.values()) / len(old)
    print(f"| all | " + " | " * (len(seeds) - 1) + f" | {allm:,.1f} | {100 * (allm - allo) / allo:+.2f} % |")
    return means, allm, allo


def main():
    new, old, nex, oex = (rows(p) for p in sys.argv[1:5])
    means, allm, allo = table(new, old, "24 fixed quarters: loss (change against the accepted delivery)")
    worse_base = [k for k, r in new.items() if r["loss"] > r["baseline"]]
    worse_acc = [k for k, r in new.items() if r["loss"] > old[k]["loss"]]
    print(f"\nO-07 no quarter worse than baseline-4: {'met' if not worse_base else 'NOT MET ' + str(worse_base)}")
    print(f"O-07 overall mean {allm:,.1f} < accepted {allo:,.1f}: {'met' if allm < allo else 'NOT MET'}")
    for p, (m, mo) in means.items():
        print(f"O-07 {p} mean {m:,.1f} <= 1.02 x {mo:,.1f} = {1.02 * mo:,.1f}: {'met' if m <= 1.02 * mo else 'NOT MET'}")
    print(f"quarters worse than the accepted delivery: {worse_acc or 'none'}")
    slow = max(r["slowest"] for r in new.values())
    print(f"slowest request over the 24: {slow} s; 606 quarters: "
          + ", ".join(f"{p} {new[(p, 606)]['slowest']}" for p in PROFILES))
    _, em, eo = table(nex, oex, "12 untuned quarters (report only): loss (change against the accepted delivery)")
    print(f"\nuntuned slowest {max(r['slowest'] for r in nex.values())} s; quarters worse than accepted: "
          f"{[k for k, r in nex.items() if r['loss'] > oex[k]['loss']] or 'none'}; "
          f"worse than baseline-4: {[k for k, r in nex.items() if r['loss'] > r['baseline']] or 'none'}")


if __name__ == "__main__":
    main()
