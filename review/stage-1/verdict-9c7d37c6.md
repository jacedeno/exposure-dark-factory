# Verdict: stage 1, delivery 2 (WO-6, planner objective) — ACCEPT

Delivered commit: `9c7d37c6890c016336d9724c5f85c0853ef2aa8f` (planner in
`859354484b06088723f614ddc9d5505823c9a033`, RUN.md line in `9c7d37c6…`). Last accepted delivery:
`3a428302eea22f9ad4f44d843295059fbda272b8`. Reviewed against the spec, rulings D-1..D-22 and WO-6
(brief at `dbd488f108ad10f0513418425153313e17aec4bf`), ledger rows R-01..R-54. Every check ran on a
clean clone at the delivered commit, one check run at a time.

## Evidence

| Check | Command | Result |
|---|---|---|
| Scope (R-51) | `git diff --stat 3a428302… 9c7d37c6… -- stage-1` | only `app/planner.py`, `tests/test_service.py`, one line of `RUN.md` |
| Clean tree at delivery (D-22, R-54) | `git status --short stage-1` in the shared repo | empty |
| Clean-room build and boot, no network | `factory-cleanroom … stage-1 --rev 9c7d37c6…` | PASS, healthy after 1 s |
| Provided check, isolated mode | `harness run … --repo /tmp/insp-d2 (clean clone at 9c7d37c6…) --mode isolated --out …/checks/exposure-inspector-3` | stage 1 pass (8 passed), `claimed stage: 1`, revision 9c7d37c6…; `d2-harness-report.json` |
| Unit tests | `cd stage-1 && python3 -m unittest` | 17 pass |
| Probes, §14-exact set skipped (WO-6 is not §14) | `SKIP=P-PLAN14 review/stage-1/review.sh 9c7d37c6… probes` | 414/414 pass; `d2-probes.log` |
| Simulator, six fixed seeds | `review/stage-1/review.sh 9c7d37c6… measure` | all quarters played, `audit` passed, no WorldError; `d2-measure.log` |

The new policy-agnostic plan probes (P-PLAN, P-RULES) were first validated against the accepted
delivery 1: 419/419 pass there.

### Hard constraints of WO-6

- Rules 3 and 4 (R-49): P-PLAN (five hand-built worlds, slots 1..10, windowed/not windowed: no
  violation, slots filled while closers remain); P-RULES (three randomised 28-day quarters,
  84 plans with slots 0..40 checked against the probe's own model: no violation); simulator rule
  checks on every day of six quarters. Code: every (deployment, package) in window with a closing
  version is a candidate, so a plan is short only when nothing further closes an exposure.
- Determinism and replay (R-50): P-RULES export → plan → import → plan again gives the identical
  plan (6 cases); P-DUR plan of day 10 and its key replay identically after `docker kill`. The
  planner reads only state; ties are broken by (gain, deployment_id, package, version).
- Every other answer unchanged (R-51): all non-plan probes pass as for delivery 1; simulator
  `audit` passes on six quarters; diff confined to the planner.
- Uses only what the service was told (R-53): `planner.py` reads releases, advisories, exposures,
  windows and criticality from state; no seeds, sample ids or simulator imports.
- Slowest request 0.033 s over all six seeds (606: 0.032 s), under 0.5 s.

### Objective (R-52)

| Seed | Delivery 2 loss | Baseline / last accepted loss | Score |
|---|---|---|---|
| 101 | 33,471,276 | 60,511,049 | 44.7 |
| 202 | 40,108,455 | 87,380,700 | 54.1 |
| 303 | 27,923,151 | 62,589,056 | 55.4 |
| 404 | 28,276,544 | 49,949,738 | 43.4 |
| 505 | 45,852,303 | 91,988,228 | 50.2 |
| 606 (largest) | 115,628,230 | 300,932,012 | 61.6 |
| mean | 48,543,326.5 | 108,891,797.2 | **51.6** |

No seed worse than baseline; mean loss lower than the last accepted (108,891,797.2); mean score
51.6 against the target of 30. The engineer's reported losses are reproduced exactly.

### Generalisation (inspector's own seeds, not tuned on by anyone; informational)

| Seed (`make_quarter` defaults) | Delivery 2 loss | Inspector baseline loss | Score |
|---|---|---|---|
| 4242 | 47,611,470 | 81,839,257 | 41.8 |
| 5151 | 29,201,549 | 51,909,283 | 43.7 |
| 6060 | 27,351,441 | 71,079,701 | 61.5 |

The improvement holds on quarters outside the tuning set (mean 49.0), so the planner is not
shaped around the fixed seeds.

## Findings

None.

## Notes (not findings)

1. The provided-check report records `provenance: working-tree`; the working tree was my clean
   clone at `9c7d37c6…`, and `revision` in the report is that commit.
