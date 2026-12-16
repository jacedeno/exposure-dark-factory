# Verdict: stage 2 delivery 2 (WO-7, planner objective) — ACCEPT

Delivery: `dc78c437cb97633d29477d9bdbffd661ce9a99f4` (commits `5b8d0a23689236365fa27a23655eb7ff35317658`,
`dc78c437…` on top of the accepted `308b8dc60e6164f906d4389bf6b99a2e448bd467`). WO-7 and D-49 at
`0c0203893e72afe36ba58e4a79c89d96009dc6c5`. Ledger rows R-46..R-51 plus every earlier row (re-run).
Reviewed from clean clones of the delivered commit only, on 2026-12-15.

## Hard constraints

1. **Rules 3/4 in slots, freezes, yanks** (R-46): probes `d2-probes.log` **1183/1183 passed**, incl.
   Q-GROUP 27 (hand-built slot groups: one version under several spellings, a member past an older
   closer, yanked target under any spelling, unwindowed and frozen members, a freeze from tomorrow, a
   window moved off the day; slots 0..10; rule 4 with free joins), Q-RULESG 12 (3 group-heavy
   randomised quarters, 30 deployments, 1..4 slots), Q-RULES, Q-SLOT, all against my own model; and
   the simulator's own rule checks on 9 quarters (below).
2. **Every other answer unchanged** (R-47): `git diff 308b8dc6 dc78c437 -- stage-2` touches only
   `stage-2/app/planner.py` and `stage-2/tests/test_slots.py` (an expected order and new group/join
   tests). The full stage-2 probe set, the stage-1 regression set, the stage-1 import (byte-identical
   replays) and the dashboard check (`d2-dash.log`, **152/152**) all pass as for delivery 1.
3. **Deterministic, replays from the log** (R-48): same state via export/import gives the same plan
   (Q-GROUP, Q-RULESG on days 9 and 20 of 3 seeds, P-RULES); plans replay after a hard kill (Q-DUR,
   P-DUR). The planner reads no clock and no random source; ties break by package, version, id.
4. **Latency, simulator, harness, tests** (R-49): slowest request 0.038 s (606, largest); no
   WorldError, audit passed on all 9 quarters; provided check isolated on a clean clone
   `claimed stage: 2` (stage 1 8 passed, stage 2 12 passed; `d2-harness-report.json`); unit tests OK;
   clean room built and answered `/health` with no network after 1 s.
5. **Objective** (R-50), `d2-measure.log`, against `exposure-baseline-2`:

   | Seed | Loss | Score | Delivery 1 |
   |---|---|---|---|
   | 101 | 22,434,623 | 57.9 | 27,207,079 |
   | 202 | 15,611,459 | 58.7 | 18,494,844 |
   | 303 | 16,285,977 | 69.3 | 19,241,291 |
   | 404 | 19,618,983 | 69.7 | 23,035,235 |
   | 505 | 28,076,604 | 56.3 | 36,283,746 |
   | 606 | 73,271,270 | 63.2 | 86,928,066 |
   | mean | 29,216,486.0 | **62.5** | 35,198,376.8 (54.7) |

   Mean loss 17.0 % lower than delivery 1; every seed better than delivery 1 and than baseline-2.
   Losses equal the engineer's report. Untuned inspector seeds (`d2-extra-seeds.log`): 4242
   28,058,383 (50.0), 5151 22,326,410 (62.3), 6060 17,521,431 (63.7), each lower than delivery 1 on
   the same seed. The engineer's untuned seeds 7001/8002/9003 also improved (their report).

## Reading (R-51, guidelines)

Two commits by `engineer <engineer@seats.invalid>`, only in `stage-2/`, no attribution trailers, tree
clean. The planner's docstring states the policy (groups valued by summed positive gain, lazy greedy,
free joins once slots are full, rule-4 fill, horizon = days to the next chance + `LATER`), its tuning
record and its constants; it uses only service state. No seed numbers, sample ids or simulator
internals in the code. `LATER` and the horizon were tuned on the six fixed seeds (as WO-7 allows) and
hold on six untuned seeds.

## Findings

None.

## Verdict

**ACCEPT** `dc78c437cb97633d29477d9bdbffd661ce9a99f4`. Last accepted measurement: mean loss
29,216,486.0, mean score 62.5. Per D-49, `stage-2/` freezes at this commit.
