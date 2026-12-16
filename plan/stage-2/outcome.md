# Stage 2 outcome

**Accepted:** `stage-2/` at commit `dc78c437cb97633d29477d9bdbffd661ce9a99f4` (delivery 2, WO-7),
verdict `review/stage-2/verdict-dc78c437.md` (ACCEPT, committed at
`af9375d2ca18e2420ce99d8e5f92900db8204073`). Frozen in `plan/frozen` (D-49).

## Deliveries

| # | Commit | Work orders | Verdict | Notes |
|---|---|---|---|---|
| 1 | `308b8dc60e6164f906d4389bf6b99a2e448bd467` | WO-1..WO-6 (copy, ecosystems and versions, yanks and freezes, slots, stage-1 import, dashboard) | ACCEPT (`7cd38274407314b63d80b32ac643115825029e89`) | no findings; mean score 54.7 |
| 2 | `dc78c437cb97633d29477d9bdbffd661ce9a99f4` | WO-7 (planner values a shared slot as a group; waiting cost to the next chance) | ACCEPT (`af9375d2ca18e2420ce99d8e5f92900db8204073`) | no findings; mean score 62.5 |

Rejections: none. Rulings made during the increment: D-47 (a malformed freeze `deployment_id` is
422; an unknown well-formed one is 404 at the state step), D-48 (the ecosystem select re-reads like
open), and WO-7 scope (test changes that follow the new plan order are within scope).

## Evidence at the accepted commit (inspector, clean clone)

- Provided check, isolated mode: `claimed stage: 2` (stage 1: 8 passed, stage 2: 12 passed).
- Clean-room build, healthy after about 1 s, no network at run time; the RUN.md command works as written.
- Inspector probes 1183/1183 pass: every ecosystem's version table and sameness, records keep the
  written text, yanks, freezes, slots in rules 3 and 4 (hand-built groups and randomised quarters
  checked against the inspector's own model), hard kill and restart, export round trip, stage-1
  export imported with all 11 replays byte-identical, stage-1 regression set.
- Dashboard in Chromium at desktop and phone sizes: 152/152.
- Plans are deterministic: export then import gives the same plan, and plans replay after a hard kill.
- Scope: since delivery 1 only `stage-2/app/planner.py` and `stage-2/tests/test_slots.py` changed.

## Objective (brief §5)

Baseline: the inspector's own build of the stage-2 starting policy (`review/stage-2/baseline/`).
Score = `quarter_score(loss, baseline_loss)`; no `WorldError` and the audit passed on every quarter.

| Seed | Baseline-2 loss | Delivery 1 loss (score) | Accepted loss (score) |
|---|---|---|---|
| 101 | 53,325,461 | 27,207,079 (49.0) | 22,434,623 (57.9) |
| 202 | 37,814,165 | 18,494,844 (51.1) | 15,611,459 (58.7) |
| 303 | 53,085,544 | 19,241,291 (63.8) | 16,285,977 (69.3) |
| 404 | 64,691,534 | 23,035,235 (64.4) | 19,618,983 (69.7) |
| 505 | 64,231,227 | 36,283,746 (43.5) | 28,076,604 (56.3) |
| 606 (largest) | 198,845,823 | 86,928,066 (56.3) | 73,271,270 (63.2) |
| mean | 78,665,625.7 | 35,198,376.8 (54.7) | 29,216,486.0 (62.5) |

Target (mean score at least 40, no seed worse than baseline, slowest under 0.5 s): met. Slowest
request 0.038 s. Seeds nobody tuned on (inspector): 4242 → 50.0, 5151 → 62.3, 6060 → 63.7, each
better than delivery 1 on the same seed; engineer's 7001, 8002, 9003 also better than delivery 1.

## Decisions that mattered

- D-24/D-31: every record carries `ecosystem` (even `plain`) and keeps the version text it was given.
- D-30: "same version" by order everywhere (duplicate release under another spelling is 409, scans
  and yanks look up by sameness, `introduced` strictly older than `fixed`).
- D-34/D-47: freeze `from`/`until` and malformed ids are body validation (422); an unknown deployment
  is a state refusal (404) recorded under the key.
- D-38: rule 4 counts slots; at full slots, free joins to an existing slot are allowed, not required.
- D-40: the stage-1 document is our frozen stage-1 export, verified with its own signature; stored
  responses replay exactly as stage 1 sent them.
- D-43/D-44: the dashboard renders client-side from `/summary` and `/exposures?limit=50`; nothing of
  the fleet exists in the page before a successful open or alongside an error.
- D-49: one objective round after correctness, freeze at its commit.

## Known gaps

- None found by the inspector. Readings the spec leaves open (D-23 `null` ecosystem is 422, D-27 empty
  `ecosystem=` is 422, D-47, D-48) may differ from the graders' reading.
- Seats twice started a check run while the other's was in progress (stopped and re-run; no accepted
  measurement came from an overlapping run).
- No further objective round was opened; the planner's horizon constant (`LATER=7`) was tuned on the
  six seeds and confirmed on six untuned seeds.
