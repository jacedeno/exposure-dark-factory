# Stage 1 outcome

**Accepted:** `stage-1/` at commit `9c7d37c6890c016336d9724c5f85c0853ef2aa8f` (delivery 2, WO-6),
verdict `review/stage-1/verdict-9c7d37c6.md` (ACCEPT, committed at
`8260bbb325fcd2615c9dd43e3c11647d1d069655`). Frozen in `plan/frozen`.

## Deliveries

| # | Commit | Work orders | Verdict | Notes |
|---|---|---|---|---|
| 1 | `3a428302eea22f9ad4f44d843295059fbda272b8` | WO-1..WO-5 (service, §14 planner) | ACCEPT (`8bb6ae3d47a80e23d275c3e36f74e3c32548a512`) | no findings; losses equal the inspector's independent §14 baseline on all six seeds |
| 2 | `9c7d37c6890c016336d9724c5f85c0853ef2aa8f` | WO-6 (planner objective) | ACCEPT (`8260bbb325fcd2615c9dd43e3c11647d1d069655`) | no findings |

Rejections: none.

## Evidence at the accepted commit (inspector, clean clone)

- Clean-room build, no network at run time, healthy after about 1 s.
- Provided check, isolated mode: stage 1 pass (8 passed), `claimed stage: 1`.
- Inspector probes: 414/414 pass (the §14-exact plan probes were retired with WO-6; they passed
  396/396 on delivery 1). Rules 3 and 4 held on every plan (hand-built worlds and 84 plans of
  three random quarters against the inspector's own model); plans identical after
  export/import; plans replay after a hard kill; non-plan answers unchanged.
- Hard kill then start: healthy after under 1.2 s, every answer and replayed key identical.
- 50 requests in flight: all answered, slowest under 0.1 s.

## Objective (brief §5)

Baseline: the inspector's own §14 build. Score = `quarter_score(loss, baseline_loss)`.

| Seed | Baseline loss | Accepted loss | Score |
|---|---|---|---|
| 101 | 60,511,049 | 33,471,276 | 44.7 |
| 202 | 87,380,700 | 40,108,455 | 54.1 |
| 303 | 62,589,056 | 27,923,151 | 55.4 |
| 404 | 49,949,738 | 28,276,544 | 43.4 |
| 505 | 91,988,228 | 45,852,303 | 50.2 |
| 606 (largest) | 300,932,012 | 115,628,230 | 61.6 |
| mean | 108,891,797.2 | 48,543,326.5 | 51.6 |

Target was a mean of 30 with no seed worse than baseline: met. Slowest request 0.033 s (limit
1 s, brief target 0.5 s). Seeds nobody tuned on: inspector 4242 → 41.8, 5151 → 43.7,
6060 → 61.5; engineer 707 → 67.6, 808 → 55.9, 909 → 40.6, 1234 → 55.0.

Planner (`stage-1/app/planner.py`): candidates are (deployment, package) pairs on windowed
deployments with an open exposure on that package; each takes the released newer version with the
highest 7-day weight gain (weight closed minus weight opened, with current exploit flags and the
×5 past fix-by), ties to the newer version; slots filled by gain. Measured and rejected by the
engineer: next-window scaling (worse), likelihood-based expected exploits (no change), longer
horizons (worse).

## Decisions that mattered

- D-2/D-3: body-referenced entities are state (checked after stale_time); only responses decided
  at or after the key step are recorded for replay.
- D-6: an exposure keeps its identity (opened_day, fix_by) while rule 2 holds continuously, even
  across version changes.
- D-13: append-only, fsync'd request log replayed at start; plans logged with their upgrades so
  replay never re-runs the planner.
- D-14: export signed with HMAC-SHA256; anything else is 422 on import.
- D-21/D-22: freeze after the objective work; deliveries only from a clean tree.

## Known gaps

- None found by the inspector. Choices the spec leaves open (D-1 tokens body, D-19 query-id
  order, D-20 405 for wrong methods, D-5 strict integers) may differ from the graders' reading.
- One further objective round was not opened: the target was exceeded and the engineer's tuning
  showed diminishing returns.
