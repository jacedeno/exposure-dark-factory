# Verdict: stage 3 delivery 2 (WO-8, planner objective) — ACCEPT

Delivery: `50c1d1012dc7645b87fd044ec393d0580fbce407` (one commit on top of the accepted
`c91a37224d49985b50b3a675b768b79344d44aaa`), against WO-8 / D-74 at
`50321e2e5b88615d108a053e8e28e722c1e8b1dd`. Reviewed on 2026-12-17 from clean clones of the delivered
commit only (`review.sh 50c1d101… all`, then the untuned seeds, extra rule histories and the provided
check, one after another).

## Hard constraints (D-74)

1. **Rules 3, 4, slots, freezes and yanks; rule 4 stays exact.**
   - My probes, `d2-probes.log`: **1547/1547** passed. This includes:
     - T-EXAMPLE, T-RULE3 and T-RULE4 (hand-built sets, shared slots, frozen deployments, yanked releases);
     - T-ASOF's three random histories, where every plan is checked against my brute-force rule-4 model;
     - the stage-2 Q-RULES, Q-RULESG and Q-GROUP checks and the stage-1 P-RULES checks.
   - Eight more random 28-day histories (seeds 61..68, 12 deployments, 1..8 slots), `d2-extra-rules.log`: **16/16**.
   - On all 27 simulator plays, the simulator's own exact `closing` and `conflict` checks passed on every plan.
   - Reading: the exact rule-4 fill (`_fill`, `bundles.py`) is unchanged. The new greedy loop takes at least one bundle each round or drops the group, so it always ends.
2. **Every other answer unchanged.**
   - The engineer's only change is `stage-3/app/planner.py`. The engineer's commit touches nothing else: `bundles.py`, the tests, records, `via`, `as_of`, persistence, import/export and the dashboard are all untouched.
   - The full probe set passes as for delivery 1, including T-S2IMPORT, T-S1IMPORT, T-DUR3, T-XFER3 and T-ASOFLOAD.
   - Dashboard check, `d2-dash.log`: **152/152**.
3. **Deterministic, replayed from the log.**
   - Same state gives the same plan: T-XFER3, Q-GROUP and Q-RULESG via export/import.
   - Plans replay after a hard kill: T-DUR3, Q-DUR, P-DUR.
   - The planner reads no clock or random source. Groups are built in site order and members sorted by gain with a stable sort.
4. **Latency, simulator, provided check and tests.**
   - Slowest request on the 18 quarters is **0.332 s** (standard 606). The 606 quarters: standard 0.332, shared 0.279, staggered 0.197.
   - No WorldError, and `audit` passed on all 18 quarters and on the 9 untuned plays.
   - Provided check, isolated, at `50c1d101…`: stages 1-3 pass (8/8, 12/12, 6/6), **claimed stage 3** (`d2-harness-report.json`).
   - Unit tests: **80 OK** in the image's Python (`d2-unittest.log`).
   - Clean room: built and answered `/health` with no network.
5. **Objective** (`d2-objective.json`):
   - Every quarter is better than baseline-3 **and** better than delivery 1, by 2.2 % to 16.7 %.
   - Profile means are all lower than delivery 1's, with no profile worse.
   - The overall mean loss is 11.31 % lower than delivery 1's.

| Profile | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss (vs D1) | Mean score |
|---|---|---|---|---|---|---|---|---|
| standard | 73,367,181 | 75,713,994 | 65,641,260 | 108,664,113 | 42,879,628 | 351,342,817 | 119,601,498.8 (−11.31 %) | 66.3 |
| shared | 71,820,231 | 68,441,629 | 65,132,045 | 107,210,223 | 48,826,546 | 382,877,643 | 124,051,386.2 (−10.41 %) | 77.4 |
| staggered | 74,851,889 | 70,690,198 | 63,294,445 | 102,715,644 | 41,901,953 | 364,487,126 | 119,656,875.8 (−12.23 %) | 77.7 |

Overall mean loss **121,103,253.6** (delivery 1: 136,551,774.4), mean score **73.8** (delivery 1: 70.7). The losses match the engineer's report quarter for quarter.

**Untuned seeds** (4242, 5151, 6060, default sizes; never tuned on; `d2-extra-seeds.log`). Every one is better than delivery 1 and than baseline-3.

| Profile | 4242 | 5151 | 6060 | Mean (vs D1) | Mean score |
|---|---|---|---|---|---|
| standard | 55,770,394 | 80,039,293 | 34,550,448 | 56,786,711.7 (−9.43 %) | 65.0 |
| shared | 86,083,312 | 72,887,065 | 35,019,543 | 64,663,306.7 (−8.31 %) | 75.3 |
| staggered | 55,629,201 | 74,729,149 | 33,748,577 | 54,702,309.0 (−8.33 %) | 77.7 |

All 9: mean loss 58,717,442.4 (delivery 1: 64,298,285.3, −8.68 %), mean score 72.7 (delivery 1: 70.0). The gain carries over to quarters nobody tuned on, so the change is not fitted to the 18 quarters.

## Reading

- One commit by `engineer <engineer@seats.invalid>`, only in `stage-3/`, with no attribution trailers. The tree is clean.
- The planner docstring states the new policy and records its measured effects:
  - grouping shared bundles by their starting upgrade across sites;
  - taking the best worth-per-slot prefix of a group;
  - `STARTS = 2` kinds of closing version per package;
  - `LATER` 12;
  - `LOOK` and `IMPROVE` unchanged.
- The code uses only service state. It contains no seeds, profile names or sample identifiers.
- The tuning used the 18 quarters and the engineer's own seeds 11, 22, 33 and 44, as WO-8 allows.

## Findings

None.

## Verdict

**ACCEPT** `50c1d1012dc7645b87fd044ec393d0580fbce407`. Last accepted measurement: overall mean loss
121,103,253.6, mean score 73.8; profile means standard 119,601,498.8, shared 124,051,386.2, staggered
119,656,875.8; slowest 0.332 s. Per D-73/D-74, `stage-3/` freezes at this commit.
