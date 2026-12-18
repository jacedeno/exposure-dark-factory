# Verdict: stage 4 delivery 1 (correctness), `d859c74fdd890ac6e15f1a63135a1bde9f6e8c13`

**REJECT** — one finding (D-96 latency with 50 requests in flight). Everything else in the ledger is met;
the evidence is below and in the logs named here.

Reviewed from a clean clone at the full hash (stage-4/ identical to the repository's later HEAD). Inspector
artefacts: `review/stage-4/` (`ledger.md`, `probes.py`, `review.sh`, `loadmix.py`, `objective.md`).

## Findings

1. **D-96 / ledger U-34: requests exceed 0.5 s at full volume with 50 in flight.** D-96: "Every request
   within 0.5 s at full volume (300 deployments, 600 advisories, 180 days, 50 in flight), including a late
   scan 14 days back, `known` and `as_of` reads, amendments and plans."
   - Probe U-LOAD (`d1-probes.log`). It plays `world_4` 606 `interrupted` at `largest()`, then fires 401
     requests with 50 in flight: `as_of` and `known` reads of exposures and summary, deployments `as_of`,
     late scans dated highest − 14, amendments and one plan. Result: **333 of 401 took over 0.5 s, the
     slowest 1.005 s** (`GET /summary?as_of=98&known=119`).
     - Medians by kind: exposures 0.803 s, summary 0.817 s, deployments 0.719 s, late scans 0.736 s,
       amendments 0.600 s; the plan took 0.938 s.
     - Same container, same client, 400 `GET /health` with 50 in flight: slowest 0.103 s. The client is not
       the bottleneck.
     - First run of the same probe (same commit, fresh container): 336 of 401 over 0.5 s, slowest 0.967 s.
   - Diagnostic by kind (`loadmix.py`, log `d1-loadmix.log`): fresh container `--cpus 2 --memory 3g`, the
     same 606 quarter played, then 300 requests per mix with 50 in flight:

     | Mix | Median | p95 | Max |
     |---|---|---|---|
     | `known` summary, first read of each (as_of, known) | 1.448 | 1.668 | **1.733** |
     | `known` exposures (limit 500), first reads | 0.621 | 0.763 | **0.857** |
     | `as_of` exposures (limit 500), first reads | 0.553 | 0.852 | **0.891** |
     | `as_of` exposures + deployments + known summary (stage-3-like mix) | 0.451 | 0.606 | **0.648** |
     | deployments `as_of` only | 0.022 | 0.055 | 0.089 |
     | reads + late scans (after the reads above are cached) | 0.173 | 0.201 | 0.212 |
     | reads + amendments | 0.138 | 0.187 | 0.216 |
     | `as_of` exposures again (cached) | 0.171 | 0.202 | 0.227 |
     | `known` reads one at a time | 0.004 | 0.050 | 0.063 |

   - What the numbers show: a single read is cheap (one at a time, `known` median 0.004 s), but under
     concurrency the reads queue. 300 first `known` summary reads took 8.8 s of wall time with 50 in
     flight, about 29 ms each, run one after another. Fifty of those queued together wait more than a
     second.
   - For comparison, the stage-3 probe T-ASOFLOAD (`world_3` 606, 400 `as_of` reads only, 50 in flight)
     passes on this delivery at 0.362 s. The violation is in the stage-4 reads (`known` and the first
     `as_of` read of a day) and in whatever queues behind them.
   - What must change: cold `as_of`/`known` exposures and summary reads at full volume must answer within
     0.5 s with 50 in flight. Writes and plans queued behind them must too.

## Ledger evidence (rows of `ledger.md`)

| Rows | Result | Evidence |
|---|---|---|
| U-01 build/start from clean | met | `factory-cleanroom … --rev d859c74f…`: built, `/health` answered with no network |
| U-02 WO-1 copy, documents | met | `838975b` tree identical to `stage-3/` at `50c1d101` (`git diff` empty, no `__pycache__`); RUN.md, image/container `exposure-stage-4`, module docs describe stage 4; remaining "stage 3" mentions cite spec sections or a dated measurement note |
| U-03 frozen folders, identities, trailers | met | `git diff bb85f20 d859c74f -- stage-1 stage-2 stage-3 plan`: only the director's D-99 brief edit; engineer commits touch only `stage-4/`, identity `engineer <engineer@seats.invalid>`, no attribution lines |
| U-04..U-10 amendments, withdrawals, since, record | met | U-AMENDV, U-WITHV, U-SINCE, U-ADVREC checks all PASS (`d1-probes.log`) |
| U-11..U-13 effect by moment, fix_by, weights | met | U-AMENDFX; U-HIST: 3 random histories (seeds 61–63, 398 `as_of`/`known` reads, 90 plans), against the probe's brute-force model |
| U-14, U-15 late flags | met | U-SINCE, U-KNOWN, U-HIST |
| U-16..U-20 moments, instances, late scans, records | met | U-LATE (move, split, merge, appear, vanish, same-day order, 14-day bound, key before stale, unknown_release), U-HIST (53 late and 3 stale scans across seeds 61–63) |
| U-21 answered plans never change | met | U-RULE4ACC, U-HIST plan-key replays |
| U-22, U-23 `known` | met | U-KNOWNV, U-KNOWN, U-HIST; SIM audit `knew` on 36 quarters |
| U-24..U-27 acceptances, rule 4 | met | U-ACCV, U-ACCFX, U-RULE4ACC; U-HIST rules 3/4 with acceptances on 90 plans; SIM `closing`/`owed` |
| U-28 failed upgrades | met | SIM interrupted profile, audit passing on 9 plays |
| U-29..U-31 imports, floors | met | U-S3IMPORT (frozen stage-3 built from a clean clone: 24 stored answers byte-identical; reads as_of 0..9 equal in the stage-4 format; summary/deployments byte-identical per D-99; scan and `known` floors; floors travel in the stage-4 export; reset clears them; tampered or unsigned 422 changing nothing); U-S12IMPORT; T-S2IMPORT, T-S1IMPORT, Q-S1IMPORT |
| U-32, U-35 round trip, determinism | met | U-XFER4 (export round-trips exactly, every read and key equal, same plan after export/import, 4 tamperings 422) |
| U-33 durability | met | U-DUR4 (docker kill/start: 94 `as_of`/`known` reads, records, 32 keys, export identical) |
| U-34 latency 50 in flight | **not met** | finding 1 |
| U-36 provided check | met | isolated mode on the commit: stages 1–4 pass (8/8, 12/12, 6/6, 6/6), **claimed stage 4** (`d1-harness-report.json`) |
| U-37, U-38 simulator, rules on every plan | met | 24 quarters + 12 untuned: no WorldError (the world's plan checks: slots, windows, released versions, rules), `audit` passing, slowest 0.353 s; rules 3/4 with acceptances, freezes and yanks by the inspector's own model on the 90 U-HIST plans and U-RULE4ACC |
| U-39 objective | recorded | below (correctness delivery: no target beyond every rule kept) |
| U-40 unit tests | met | 108 OK in the image's Python (`d1-unittest.log`), incl. `test_timeline` brute-force model |
| U-41 RUN.md layout, docs | met | read |
| U-42 not shaped around samples | met | `git grep` of `stage-4/app`: no seeds, profiles, simulator or sample names; planner tuning note is historical |
| U-43, U-44 clean tree, secrets | met | clean clone; export-signing constants as in earlier accepted stages, no credentials |
| U-45 engineer's report | met | reported losses on 101/606 × 4 profiles equal the inspector's measurement exactly |
| U-46 dashboard | met | `dash.py` 152/152 at 390×844 and desktop (`d1-dash.log`) |
| U-47 objective-phase confinement | n/a | applies from the first objective delivery |
| Stage 1–3 regression | met | T-/Q-/P- sets through the strip-and-check clients: all PASS (one replaced expectation: stale scan within 14 days → `unknown_release`) |

Probe totals: 1915/1916 (`d1-probes.log`; the one failure is finding 1).

## Objective (brief §5; details in `objective.md`)

Every quarter is better than baseline-4. Overall mean loss **164,065,840.5**, mean score **67.9**. Per
profile (mean loss, score):

| Profile | Mean loss | Score |
|---|---|---|
| standard | 149,032,027.8 | 60.1 |
| shared | 159,834,906.3 | 71.7 |
| staggered | 156,971,430.5 | 71.5 |
| interrupted | 190,424,997.5 | 68.2 |

Untuned 12: mean loss 85,900,258.3, score 67.3.
