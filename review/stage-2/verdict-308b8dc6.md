# Verdict: stage 2 delivery 1 — ACCEPT

Delivery: `308b8dc60e6164f906d4389bf6b99a2e448bd467` (WO-1..WO-6, correctness delivery), brief at
`a1806d43695d899585f09e6dbc34d8188bc232ed` with rulings D-47/D-48 at
`a4a9500425d2e88b50b3a2cc5539861d7870bc27`. Ledger: `ledger.md` (R-01..R-45 and the carried stage-1
rows). Reviewed from clean clones of the delivered commit only, on 2026-12-15.

## Evidence

1. **Provided check, isolated mode, stage 2** on a clean clone at the commit:
   `claimed stage: 2 on the shipped checks`; stage 1 8 passed, stage 2 12 passed (stage 3 fails, out of
   scope). Report `d1-harness-report.json` (run dir `checks/exposure-inspector-s2-1`). (R-36)
2. **Clean room**: `factory-cleanroom … stage-2 --rev 308b8dc6` built and answered `/health` with
   `--network=none` after 1 s. RUN.md's command run verbatim in a fresh clone: `{"status":"ok"}`;
   container and image removed. (R-01, S1-02)
3. **Inspector probes** (`probes.py`, `d1-probes.log`): **1144/1144 checks passed**, including
   - Q-VER 436 checks: valid/invalid tables for all four ecosystems, 64/65-character limit (versions and
     range bounds), ordered chains and same-version pairs written from the spec's rules, random pairs,
     bounds in the advisory's ecosystem; order seen through exposures and through the plan. (R-09..R-17)
   - Q-ECO, Q-PAGE2, Q-SAME: ecosystem field (null, "", "Plain", numbers… → 422), records with
     `ecosystem` before `package`, package identity per ecosystem, deployment package order,
     `?ecosystem=` filter before paging and its 404/422 order, same-version releases 409, text kept as
     released/published/scanned, re-spelled scan keeps `opened_day`/`fix_by`. (R-04..R-08, R-18, R-19)
   - Q-SLOT, Q-RULES: rules 3/4 counted in slots on hand-built fleets (slots 0..20) and on 3 randomised
     28-day quarters with all four ecosystems, re-spellings, yanks, freezes and window changes, every
     plan checked against the probe's own model, exposures equal to the model every day. (R-20..R-22, R-38)
   - Q-YANK, Q-FREEZE: callers, body, key, check order, 409s, replay of refusals, effects on later plans
     only, D-47 malformed ids 422 at the body step. (R-23..R-26, R-44)
   - Q-DUR (hard `docker kill` + start) and Q-XFER (export → import → export identical; tampered → 422):
     yanks and freezes durable and in force, keys replay. (R-27)
   - Q-S1IMPORT: the frozen stage-1 service (9c7d37c6) built from the same clean clone, a stage-1
     quarter exported and imported: tampered and unsigned documents 422 changing nothing; **all 11
     stage-1 keys replay byte-identical**, also after a further stage-2 export/import; deployments,
     exposures, advisories, summary, highest day, rotated tokens and plans carried over as plain; new
     answers in the stage-2 format. (R-28)
   - Stage-1 regression set (every stage-1 probe except P-PLAN14) through a client that checks every
     record carries `"ecosystem": "plain"` before `"package"`: all pass, incl. P-CONC (50 in flight,
     slowest 0.084 s), P-DUR, P-ROUTE (D-19/D-20). (S1 rows)
4. **Dashboard** in headless Chromium (`dash.py`, `d1-dash.log`): **152/152** at 1440×900 and 390×844:
   controls and the five options, nothing of the fleet before open, unknown token and team token →
   error with no fleet, ops → five summary values and the first 50 rows equal to the API in order with
   exact texts, each ecosystem filter (summary re-read, D-48), refresh after a fleet change keeps token
   and filter, empty list, error after success, no horizontal overflow, every request same-origin;
   served 200 `text/html; charset=utf-8` without a token. I looked at the screenshots myself (desktop
   table, phone cards, error state): readable at both sizes. Samples in `d1-dash/`. (R-29..R-35, R-45)
5. **Objective** (`d1-measure.log`, fresh container, `world_2`): every seed played to the end, no
   WorldError, audit passed; slowest request 0.046 s on 606 (largest). Scores against
   `exposure-baseline-2`: 101 49.0, 202 51.1, 303 63.8, 404 64.4, 505 43.5, 606 56.3; **mean 54.7**,
   mean loss 35,198,376.8; no seed worse than the baseline. Losses equal the engineer's report. (R-37,
   R-39; `objective.md`)
6. **Reading**: 7 commits a1806d43..308b8dc6, all `engineer <engineer@seats.invalid>`, only in `stage-2/`,
   no attribution trailers; `stage-1/`, `plan/`, `factory/` unchanged; WO-1 is its own commit and
   differs from `stage-1/` at 9c7d37c6 only in RUN.md and one test's stage name; no `__pycache__`;
   `stage-2/` clean in the shared tree; documents describe stage 2 (the remaining "stage 1" mentions
   are the stage-1 import); no seeds, sample ids or simulator internals in `app/`; no credential (the
   export HMAC keys are format markers, as in stage 1); unit tests 53 OK. (R-02, R-03, R-40..R-43)

## Findings

None.

## Verdict

**ACCEPT** `308b8dc60e6164f906d4389bf6b99a2e448bd467`. Last accepted measurement for WO-7+: mean loss
35,198,376.8, mean score 54.7.
