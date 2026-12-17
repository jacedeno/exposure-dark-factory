# Stage 3 outcome

**Accepted:** `stage-3/` at commit `50c1d1012dc7645b87fd044ec393d0580fbce407` (delivery 2, WO-8),
verdict `review/stage-3/verdict-50c1d101.md` (ACCEPT, committed at
`3857968b6f59cd1101199b1dd51fc6f9b20d4ac1`). Frozen in `plan/frozen` (D-73, D-74).

## Deliveries

| # | Commit | Work orders | Verdict | Notes |
|---|---|---|---|---|
| 1 | `c91a37224d49985b50b3a675b768b79344d44aaa` | WO-1..WO-7 (copy, requires, via, as_of history, rule 3/4 with requirements and exact set search, stage-2 import, documents) | ACCEPT (`4aeebade3acadee88c34ea9df859ca93896fafe8`) | no findings; mean score 70.7 |
| 2 | `50c1d1012dc7645b87fd044ec393d0580fbce407` | WO-8 (planner: shared bundles grouped by their first upgrade, best worth-per-slot part of a group, two start versions per package, waiting horizon 12) | ACCEPT (`3857968b6f59cd1101199b1dd51fc6f9b20d4ac1`) | no findings; mean score 73.8; only `stage-3/app/planner.py` changed |

Rejections: none. No rulings were requested during the increment; every open point was decided up
front in the brief (D-50..D-73) and D-74 opened the objective round.

## Evidence at the accepted commit (inspector, clean clone)

- Provided check, isolated mode: `claimed stage: 3` (stages 1-3 pass: 8/8, 12/12, 6/6).
- Clean-room build, healthy with no network at run time; the RUN.md command works as written.
- Unit tests 80 OK in the image's Python, including brute-force comparisons of the rule-3 checker and
  the exact rule-4 set search.
- Inspector probes 1547/1547: requires validation and record, via (chains, diamonds, cycles, two
  ecosystems, unrun required packages, rescans), the spec's libz/api/worker example (plain and wren,
  1-5 slots), rules 3 and 4 against the inspector's own brute-force model, as_of validation and order,
  as_of on hand-built and random histories, hard kill, stage-3 round trip, frozen stage-2 and stage-1
  imports (byte-identical replays, as_of floor), 50 as_of reads in flight at full volume, stage-1/2
  regression sets. Eight extra random rule histories 16/16. Dashboard 152/152.
- Plans deterministic: export then import gives the same plan; plans replay after a hard kill.
- Simulator: 27 plays (18 fixed quarters + 9 untuned), no WorldError, audit (including the
  simulator's exact conflict and closing checks on every plan) passed; slowest request 0.332 s.

## Objective (brief §5)

Baseline: the inspector's own build of the stage-3 starting policy (`review/stage-3/baseline/`, D-72).
Score = `held.quarter_score(loss, baseline_loss)`.

| Profile | Baseline-3 mean loss | Delivery 1 mean loss (score) | Accepted mean loss (score) |
|---|---|---|---|
| standard | 360,247,475.0 | 134,860,026.5 (62.7) | 119,601,498.8 (66.3) |
| shared | 546,744,027.2 | 138,472,043.0 (74.7) | 124,051,386.2 (77.4) |
| staggered | 535,632,873.2 | 136,323,253.8 (74.7) | 119,656,875.8 (77.7) |
| all 18 | 480,874,791.8 | 136,551,774.4 (70.7) | 121,103,253.6 (73.8) |

Every one of the 18 quarters is better than baseline-3 and better than delivery 1 (by 2.2 % to
16.7 %). Untuned seeds 4242, 5151, 6060 under each profile (nobody tuned on them): baseline-3 mean
219,239,650.0, delivery 1 64,298,285.3 (70.0), accepted 58,717,442.4 (72.7, -8.68 %), each of the 9
better than delivery 1. Target (mean score at least 50, no quarter worse than baseline, slowest under
0.5 s, no profile more than 2 % worse): met. Per-quarter numbers: `review/stage-3/objective.md`,
`verdict-c91a3722.md`, `verdict-50c1d101.md`.

## Decisions that mattered

- D-50..D-52: `requires` validated like advisory ranges in the release's ecosystem; the release record
  always carries it.
- D-54/D-55: requirement edges exist whether or not they hold; `via` from the latest scan, cycles with
  no top-level ancestor give `[]`.
- D-57..D-62: `as_of` digits only, 0..highest day, checked after limit/after/ecosystem; end of day =
  every accepted request with that day or earlier; after a stage-1/2 import the floor is the document's
  highest day.
- D-64..D-67: rule 3 checks requirements of and on upgraded packages after the deployment's upgrades
  together; rule 4 decided by an exact (complete) search for a closing set within the free slots,
  shared non-plain slots counted free.
- D-71: the stage-1 import continues to be accepted.
- D-72: our reading of the starting policy (full walks, re-walk after an addition, fewest-upgrades set
  fallback) defines the measured baseline.

## Known gaps

- None found by the inspector.
- Readings the spec leaves open may differ from the graders': D-50 (`requires: null` is 422), D-57
  (as_of digits only), D-62/D-71 (floor also after a stage-1 import), D-72 (baseline reading, so the
  graders' start loss, hence scores, may differ from ours). A body with `requires: []` and one without
  `requires` are different bodies for idempotency (raw body compared, as for `ecosystem`).
- The engineer ran tuning quarters in-process several at a time (not container check runs); every
  accepted measurement came from sequential runs in fresh containers.
