# Verdict: stage 1, delivery 1 — ACCEPT

Delivered commit: `3a428302eea22f9ad4f44d843295059fbda272b8` (service in `675db5e60ba149f77dcba10713e674477c5121ee`,
chunked bodies in `3a428302…`). Reviewed against `plan/stage-1/spec-stage-1.md`, the brief and
rulings D-1..D-20 (brief at `28dc1bff11964226f510eb060cc812f7b6605456`), ledger `review/stage-1/ledger.md`.
Every check below ran on a clean clone at that exact commit, one check run at a time.

## Evidence

| Check | Command | Result |
|---|---|---|
| Clean-room build and boot, no network | `factory/bin/factory-cleanroom <repo> stage-1 --rev 3a428302… --port 8080 --health /health` | PASS, healthy after 1 s |
| RUN.md's one command, verbatim, fresh clone | `docker build -t exposure-stage-1 stage-1 && docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1` | `/health` → `{"status":"ok"}` |
| Provided check, isolated mode | `python -m harness run --track exposure --repo /tmp/insp-d1 (clean clone at 3a428302…) --stage 1 --mode isolated --out …/checks/exposure-inspector-2` | stage 1 pass (8 passed), `claimed stage: 1`; report `d1-harness-report.json` |
| Inspector probes (incl. `docker kill` + `docker start`) | `review/stage-1/review.sh 3a428302… probes` | 396/396 pass; log `d1-probes.log` |
| Simulator, six fixed seeds | `review/stage-1/review.sh 3a428302… measure` | all quarters played, `audit` passed, no WorldError; log `d1-measure.log` |
| Unit tests | `cd stage-1 && python3 -m unittest` | 16 pass |
| Code reading | all of `stage-1/app/*.py`, Dockerfile, RUN.md | see below |

### Objective (brief §4.5, §5)

| Seed | Delivery loss | Baseline loss (inspector's §14 build) | Score |
|---|---|---|---|
| 101 | 60,511,049 | 60,511,049 | 0.0 |
| 202 | 87,380,700 | 87,380,700 | 0.0 |
| 303 | 62,589,056 | 62,589,056 | 0.0 |
| 404 | 49,949,738 | 49,949,738 | 0.0 |
| 505 | 91,988,228 | 91,988,228 | 0.0 |
| 606 (largest) | 300,932,012 | 300,932,012 | 0.0 |

Every loss equals the baseline exactly: the planner implements §14 as required for the
correctness delivery. Slowest request over all six quarters 0.043 s (606: 0.037 s), under the
0.5 s target. Recorded in `objective.md`; this is now the last accepted measurement.

### Ledger, row by row

- R-01, R-02: clean-room PASS; RUN.md command works verbatim; image/container names start `exposure-`.
- R-03 health, R-04 envelope, R-05 422 cases, R-06 path 404, R-07 check order: P-HEALTH, P-BODY,
  P-VER, P-RANGE, P-NAMES, P-AUTH, P-ORDER all pass (every refusal checked for exact envelope).
- R-08 reset: P-RESET (17 invalid bodies → 422 changing nothing; clears all state).
- R-09..R-11 callers: P-AUTH (every caller × every endpoint; 403 before path ids; other team 404).
- R-12 tokens: P-TOK (D-1 shapes, token not echoed, token_taken for current/retired/reset tokens,
  retired token 401, keys kept across rotation).
- R-13 days: P-DAY, P-ORDER (stale changes nothing; refusals do not raise the day; no upper bound).
- R-14..R-16 versions, ranges, names: P-VER (numeric 1.10.0 > 1.9.0), P-RANGE, P-NAMES, P-PAGE.
- R-17..R-21 releases, advisories, exploited, scans, records: P-RELADV, P-SCAN; SIM audit.
- R-22 changes: P-SCAN, P-EXP (risk uses new criticality, fix_by unchanged), P-PLAN (window change on plan day).
- R-23 rule 1: P-PLAN (record and exposures unchanged after a plan).
- R-24..R-26 exposures, fix_by bands, flags: P-EXP (boundaries 100/90/89/70/69/40/39/0; reopen is new; D-6 version move).
- R-27 paging: P-PAGE; R-47 (D-19) and R-48 (D-20): P-ROUTE.
- R-28 summary: P-EXP hand-computed risk 26,535 and after change; SIM audit on six quarters.
- R-29..R-32 plans, rules 3/4, §14: P-PLAN hand-computed plans (exploited ×10, overdue ×5,
  string tie-breaks A10 < A2 < A9, oldest closer, one per pair, slots cut); SIM rule checks every
  day; losses equal the baseline.
- R-33..R-35 idempotency: P-IDEM, P-ORDER, P-TOK (refusal replay, stale replay, before-stale
  replay, reuse on body/path, 401/403/404/422 not recorded, caller scope, parsed-JSON equality).
- R-36 durability: P-DUR, healthy 0.4 s after `docker kill`; all reads, five key replays, highest
  day, retired/new tokens and the day-10 plan identical after restart.
- R-37 export/import: P-XFER (round trip into a reset service; tampered integer, foreign and
  malformed documents → 422 changing nothing).
- R-38 concurrency: P-CONC, 150 requests with 50 in flight, slowest 0.093 s, consistent state.
- R-39..R-42: SIM 606 at full volume slowest 0.037 s; all quarters pass audit; objective recorded.
- R-43 docs: RUN.md describes stage 1 and its layout matches the code.
- R-44 sample shaping: no sample ids, package names, seeds or slot counts in `stage-1/app`
  (grep for `d0NN`, `lib0`, `ADV-`, `seed`, `world_`, `held`, `606`, `101`: none).
- R-45 identity: both commits by `engineer <engineer@seats.invalid>`, only `stage-1/`, no
  attribution trailers, nothing frozen.
- R-46 secrets: none (the export HMAC key is a constant required by D-14, not a credential).

## Findings

None.

## Notes (not findings)

1. The shared working tree currently holds uncommitted edits to `stage-1/app/planner.py` and
   `stage-1/tests/test_service.py` (WO-6 preparation). A harness run pointed at the shared
   repository builds the working tree, not a commit (`provenance: working-tree`); my first
   harness run (`checks/exposure-inspector-1`) was discarded for that reason and repeated on a
   clean clone. Every future delivery is reviewed only from a clean clone of the posted commit.
2. A malformed chunked transfer encoding is answered `400 bad_request` before any body is parsed;
   the spec does not name that transport-level case.
