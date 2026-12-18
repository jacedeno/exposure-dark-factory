# Verdict: stage 4 delivery 3 (WO-11 planner objective), `e43a8739276978faffcd21dd3aecbce2cd5de2d3`

**ACCEPT.** Every WO-11 ledger row (O-01..O-09) has evidence in `ledger.md`. The comparison is quarter
for quarter against delivery 2 (`ddcc47d88ba6e22265344480e8ccd6de15b33fd5`, the last accepted delivery)
and baseline-4.

## What was delivered

The delivery is one commit on top of `ddcc47d8`, authored `engineer <engineer@seats.invalid>`, with no
attribution lines. It changes `stage-4/app/planner.py` and adds `stage-4/tests/test_evidence.py`, and
nothing else in `stage-4/`.

- `planner.Evidence` reads the service's own plans of the last 14 days and the deployments' latest scans.
  - An upgrade no later scan shows done is *pending*: its gain is ×0.15.
  - A team with none of the upgrades in its latest plan of the last 3 days done (at least 2) is
    *blocked*: its gains are ×0.1.
- Only the greedy order changes. Rule 3 with requirements, the exact rule-4 pass (accepted exposures
  left out), slots, freezes and yanks are untouched. Plans are stored with their upgrades in the log
  and replayed as stored.
- No seed, profile or simulator knowledge in `planner.py`/`bundles.py`. The tuning notes in the
  docstring name only the 24 quarters and the engineer's own seeds 11..77.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Clean build and start | PASS, `/health` with no network after 1 s | `d3-cleanroom.log` |
| Provided check, isolated mode | stages 1–4 pass, **claimed stage 4** | `d3-harness-report.json` |
| Unit tests (image's Python) | 111 OK (adds `test_evidence`) | `d3-unittest.log` |
| Inspector probes | **1931/1931** (U-HIST, U-HISTI, U-XFER4, U-DUR4, U-S3IMPORT, U-S12IMPORT, U-RULE4ACC, U-LOAD, stage 1–3 regression) | `d3-probes.log` |
| U-LOAD, fresh container | 11/11; burst 1: 0 of 401 over 0.5 s, slowest 0.335 s (plan 0.326 s); random cold pairs: 0 of 601, slowest 0.259 s; 60 reads under load = one at a time | `d3-uload.log` |
| loadmix, fresh container | every mix ≤ 0.265 s | `d3-loadmix.log` |
| Dashboard | 152/152 | `d3-dash.log` |
| 24 quarters | all played, audit passing, no WorldError; slowest 0.277 s (606: standard 0.277, shared 0.237, staggered 0.147, interrupted 0.240) | `d3-objective.log`, `d3-objective.json` |
| 12 untuned quarters | all played, audit passing; slowest 0.162 s | `d3-extra-seeds.log`, `d3-extra-objective.json` |

## Objective (brief §9 hard constraints, O-07)

| | Delivery 2 | Delivery 3 | Change | Limit |
|---|---|---|---|---|
| all 24 (mean loss) | 164,065,840.5 | **148,707,717.0** | −9.36 % | < delivery 2: met |
| standard | 149,032,027.8 | 134,326,850.2 | −9.87 % | ≤ +2 %: met |
| shared | 159,834,906.3 | 146,941,615.0 | −8.07 % | ≤ +2 %: met |
| staggered | 156,971,430.5 | 142,270,978.8 | −9.37 % | ≤ +2 %: met |
| interrupted | 190,424,997.5 | 171,291,424.2 | −10.05 % | ≤ +2 %: met |
| untuned 12 (report) | 85,900,258.3 | 75,834,488.8 | −11.72 % | — |

Every one of the 24 quarters is better than delivery 2 (by 3.8 % to 12.7 %) and than baseline-4. Every
untuned quarter is better than delivery 2. Mean score 70.6 (untuned 71.1). The per-quarter tables are in
`objective.md`. The engineer's reported losses equal mine quarter for quarter, 36 of 36.
