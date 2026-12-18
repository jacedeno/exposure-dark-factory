# Verdict: stage 4 delivery 2 (correctness, WO-10), `ddcc47d88ba6e22265344480e8ccd6de15b33fd5`

**ACCEPT.** Every ledger row has evidence (`ledger.md`, column "D2"); the finding of
`verdict-d859c74f.md` (D-96, U-34) is fixed.

Reviewed from a clean clone at the full hash. The delivery is one commit on top of the rejected delivery 1
and the director's brief §8. It is authored `engineer <engineer@seats.invalid>`, touches only `stage-4/`,
and carries no attribution lines. Frozen folders are untouched.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Clean build and start | PASS | `factory-cleanroom … --rev ddcc47d8…`: built, `/health` with no network after 1 s (`d2-cleanroom.log`) |
| Provided check, isolated mode | stages 1–4 pass (8/8, 12/12, 6/6, 6/6), **claimed stage 4** | `d2-harness-report.json` |
| Unit tests (image's Python) | 109 OK, incl. the brute-force timeline model and the new `test_reading` | `d2-unittest.log` |
| Inspector probes | 1930/1931 on the full run; the one failure was a race in my probe, fixed and re-run 11/11 (below) | `d2-probes.log`, `d2-uload.log` |
| U-HISTI (new for WO-10) | 2 random histories, 1050 current/as_of/known reads between the writes, each equal to the brute-force model at that point; final reads equal | `d2-probes.log` |
| D-96 / U-34, U-LOAD burst 1 | 0 of 401 over 0.5 s, slowest 0.329 s (late scan). Medians: amend 0.156, deployments 0.153, exposures 0.152, late 0.163, summary 0.156; plan 0.323. 50 late scans 200, 22 amendments 200, plan 201 | `d2-uload.log` (fresh container) |
| D-96 / U-34, random cold pairs | 0 of 601 over 0.5 s, slowest 0.272 s (known summary); every as_of/known pair used once over the whole quarter. Medians: known-exp 0.155, known-sum 0.155, asof-exp 0.164, dep 0.154, late 0.165, amend 0.163; plan 0.219 | `d2-uload.log` |
| Reads under load vs one at a time | 60 known reads byte-identical | `d2-uload.log` |
| loadmix (fresh container) | every mix ≤ 0.240 s max; fresh pairs: known exposures 0.233, known summary 0.145, all kinds 0.181 | `d2-loadmix.log` |
| Dashboard | 152/152 at 390×844 and desktop | `d2-dash.log` |
| Objective, 24 quarters | all played, audit passing, slowest 0.311 s; **every loss equal to delivery 1's** | `d2-objective.log`, `d2-objective.json` |
| Untuned, 12 quarters | all played, audit passing, slowest 0.162 s; every loss equal to delivery 1's | `d2-extra-seeds.log`, `d2-extra-objective.json` |
| Stage 1–3 regression, imports, durability, export | all PASS (U-S3IMPORT incl. D-99, U-S12IMPORT, U-DUR4, U-XFER4, T-/Q-/P- sets) | `d2-probes.log` |
| Engineer's report | U-LOAD and loadmix figures consistent with mine; reported 101/606 losses equal mine | delivery message |

Read: the planner changes are exact speed-ups (skipping starts dearer than the budget, a limit on
distinct kinds, per-plan weight caches). That is borne out by 36 of 36 identical losses. Kept days are
patched by late scans from their date on, late flags drop the kept summary parts of the deployments
exposed, and same-day writes mark today's rows stale. U-HISTI and U-HIST exercise these paths against
the model. RUN.md's layout names `timeline.py` and `reading.py`. No document describes an earlier
increment; no shaping around samples or seeds; no secrets.

## Objective (brief §5)

Mean loss **164,065,840.5**, mean score **67.9** (standard 60.1, shared 71.7, staggered 71.5,
interrupted 68.2), against baseline-4 at 530,330,230.0. Untuned: 85,900,258.3, score 67.3. This is now
the last accepted measurement (`objective.md`).

## Probe changes made during this review (inspector's own code, not findings)

- U-LOAD: plans and writes are dated so that any acceptance order is valid. Burst 1 uses a plan on
  high+1, amendments on high+1 and late scans on high+1−14. The random burst uses one plan on high+2,
  amendments on high+2 and late scans on high+2−14. In the full run the random burst's two plans
  (high+2, high+3) raced: the high+3 plan was accepted first, and the high+2 plan was correctly refused
  `stale_time`.
- U-HISTI added (reads interleaved with writes).
