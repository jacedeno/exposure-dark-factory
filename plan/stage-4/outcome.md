# Stage 4 outcome

**Accepted:** `stage-4/` at commit `e43a8739276978faffcd21dd3aecbce2cd5de2d3` (delivery 3, WO-11),
verdict `review/stage-4/verdict-e43a8739.md` (ACCEPT, committed at
`a30326c652dce83b5480adfb1e73af7d91be84c9`). Frozen in `plan/frozen` (D-98, D-101).

## Deliveries

| # | Commit | Work orders | Verdict | Notes |
|---|---|---|---|---|
| 1 | `d859c74fdd890ac6e15f1a63135a1bde9f6e8c13` | WO-1..WO-9 (copy, timeline and late scans, amendments/withdrawals, `since`, `known`, acceptances, planner port, imports, documents) | REJECT (`4a85ce0fba59ebeb97c4fc1c2fd4e4748b1baee8`) | one finding: latency under 50 in flight (D-96) |
| 2 | `ddcc47d88ba6e22265344480e8ccd6de15b33fd5` | + WO-10 (past reads cheap under load) | ACCEPT on correctness (`6118cc8e809b52cd21ada92fe81de3a08f477bbf`) | no findings; mean score 67.9; losses identical to delivery 1 |
| 3 | `e43a8739276978faffcd21dd3aecbce2cd5de2d3` | WO-11 (planner reads whether planned upgrades were carried out) | ACCEPT (`a30326c652dce83b5480adfb1e73af7d91be84c9`) | no findings; mean score 70.6; only `stage-4/app/planner.py` and `tests/test_evidence.py` changed |

### Rejection

Delivery 1: after world_4 606 `interrupted` at `largest()`, the inspector's U-LOAD burst (401 requests, 50
in flight: as_of/known reads, deployment as_of, late scans, amendments, a plan) had 333 requests over
0.5 s, slowest 1.005 s (`GET /summary?as_of=98&known=119`), beyond even the spec's 1 s limit. Cold
as_of/known computations queued under concurrency. WO-10 (brief §8, D-100) made every cold read cheap:
each closed day kept as known now and patched by late scans/flags, `known` reads recompute only the
deployments touched by late scans after the cutoff, day lists spliced in place. Delivery 2: 0/401 and
0/601 (random cold pairs) over 0.5 s; answers under load byte-identical to the same reads one at a time.

## Evidence at the accepted commit (inspector, clean clone)

- Provided check, isolated mode: `claimed stage: 4` (stages 1-4 pass).
- Clean-room build, healthy with no network at run time; the RUN.md command works as written.
- Unit tests 111 OK in the image's Python, including a brute-force timeline model compared against the
  service on random histories (late scans, amendments, withdrawals, `since` flags, acceptances, as_of every
  day, known reads, restart, export/import) and a spliced-day vs rebuilt-day test.
- Inspector probes 1931/1931: amendments/withdrawals (validation, order, 409 withdrawn, record, effect,
  `fix_by` moving with severity), `since`, late scans (14-day bound, superseded scans, same-day order,
  opened_day moving, instances splitting/merging), `known` prefix semantics, acceptances (404/409,
  `accepted_until`, overdue, risk, rule 4 leaving accepted exposures), U-HIST/U-HISTI (1050 current/as_of/
  known reads between writes of random histories against the inspector's model), hard kill, stage-4 round
  trip, frozen stage-3 export imported per D-99, stage-1/2 imports, stage-1..3 regression sets.
  Dashboard 152/152.
- Latency (D-96, D-100), fresh container `--cpus 2 --memory 3g`: U-LOAD 0/401 over 0.5 s (slowest
  0.335 s), random cold pairs 0/601 (slowest 0.259 s), loadmix every mix ≤ 0.265 s; quarters slowest 0.277 s.
- Simulator: 36 plays (24 fixed + 12 untuned), no WorldError, audit passed; engineer's and inspector's
  losses equal 36 of 36.

## Objective (brief §5)

Baseline: the inspector's own build of the stage-4 starting policy (`review/stage-4/baseline/`, D-95).
Score = `held.quarter_score(loss, baseline_loss)`.

| Profile | Baseline-4 mean loss | Delivery 2 mean loss (score) | Accepted mean loss (score) |
|---|---|---|---|
| standard | 388,456,454.2 | 149,032,027.8 (60.1) | 134,326,850.2 (63.6) |
| shared | 572,547,847.5 | 159,834,906.3 (71.7) | 146,941,615.0 (74.0) |
| staggered | 555,430,162.2 | 156,971,430.5 (71.5) | 142,270,978.8 (74.0) |
| interrupted | 604,886,456.0 | 190,424,997.5 (68.2) | 171,291,424.2 (71.0) |
| all 24 | 530,330,230.0 | 164,065,840.5 (67.9) | 148,707,717.0 (70.6) |

Every one of the 24 quarters is better than baseline-4 and better than delivery 2 (by 3.8 % to 12.7 %).
Untuned seeds 4242, 5151, 6060 under each profile (nobody tuned on them): baseline-4 mean 264,350,238.7,
delivery 2 85,900,258.3 (67.3), accepted 75,834,488.8 (71.1, -11.72 %), each of the 12 better than
delivery 2. Target (mean score at least 50, no quarter worse than baseline, slowest under 0.5 s, no
profile more than 2 % worse, overall lower): met. Per-quarter numbers: `review/stage-4/objective.md`.

## Decisions that mattered

- D-81..D-83: one timeline ordered by (day, acceptance order); exposures are maximal runs of moments;
  `fix_by` uses the severity at the end of the day read (moves with severity amendments).
- D-84/D-85: late scans down to highest−14 and the import floor; they never raise the highest day; the
  scan answer is the deployment as it stands now.
- D-88: `known` = the as_of read over the prefix of requests accepted before the first one dated after
  `known`.
- D-89/D-99: after a stage-1/2/3 import, scans and `known` below the document's highest day are refused;
  reads after a stage-3 import give stage 3's values in the stage-4 format, stored responses replay
  byte-for-byte.
- D-90..D-92: acceptances are per (deployment, advisory) pair and cover any instance on their days;
  `accepted_until` is the last key; accepted exposures still count in `open_exposures`/`exploited_open`.
- D-96/D-100: 0.5 s for every request kind with 50 in flight; this rejected delivery 1.
- D-93/WO-11: the planner discounts upgrades already planned but not yet seen done and teams whose latest
  plan went entirely undone.

## Known gaps

- None found by the inspector.
- Readings the spec leaves open may differ from the graders': D-77 and D-91 (key positions of
  `amended_day`/`withdrawn_day`/`accepted_until`), D-79 (409 order for flags), D-84 (`unknown_release` of a
  late scan judged against all releases so far), D-85 (late scan answers with the current record), D-89
  (scan/known floors also after stage-1/2 imports), D-95 (baseline reading, so the graders' start loss,
  hence scores, may differ from ours).
- Process: a stage-3 inspector process (`/tmp/insp-server-timed.py`, port 18095) was left running after
  stage 3; found during this increment and stopped by its seat. The inspector's U-LOAD probe first placed
  its plan mid-burst so some writes were refused as stale; fixed before delivery 2 was judged.
- The engineer tuned WO-11 in-process (not container check runs); every accepted measurement came from
  fresh containers.
