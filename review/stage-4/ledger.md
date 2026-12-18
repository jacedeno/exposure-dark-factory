# Stage 4 requirement ledger

Sources: `plan/stage-4/spec-stage-4.md` (spec4), `plan/stage-3/spec-stage-3.md` (spec3),
`plan/stage-2/spec-stage-2.md` (spec2), `plan/stage-1/spec-stage-1.md` (§1-§14) and
`plan/stage-4/brief.md` at `bb85f206d47d1be76a49431d1bcbd0ab533138c4` (decisions D-75..D-98, acceptance
evidence §4, objective §5); D-1..D-74 still apply unless changed (D-22 with `stage-4/`). One row per
requirement. "How checked" names the probe in `review/stage-4/probes.py` (U-… new; T-…, Q-…, P-…
carried from stages 3, 2 and 1), the simulator (`objective.sh` / `measure.py` on `world_4`, SIM), the
provided check (HARNESS, isolated mode), the clean-room build (CLEAN), the dashboard check (DASH,
`review/stage-2/dash.py` against the stage-4 service) or reading the delivery (READ). Evidence is
recorded per delivery in its verdict; this file holds the plan and the latest evidence pointer.

The probes' expectations come from the probe's own brute-force timeline model (U-HIST: every moment
recomputed from scratch, every pair, no incremental state), not from the inspector's baseline-4 and
never from the engineer's code.

## Stage 4 requirements

| # | Requirement (source) | How checked | Evidence |
|---|---|---|---|
| U-01 | `stage-4/` is a complete, independently buildable service: `Dockerfile` + `RUN.md` whose one command builds and starts it from a clean checkout; names `exposure-stage-4` (WO-1) | CLEAN (`factory-cleanroom --rev <commit>`, no network at run time); RUN.md command in a fresh clone |  D1 `d859c74f`: met — factory-cleanroom built, `/health` answered with no network |
| U-02 | WO-1 copy of `stage-3/` at `50c1d101` (no `__pycache__`) is its own commit before behaviour changes; no document in `stage-4/` describes stage 3 (RUN.md, docstrings, comments, image/container names, dashboard title) (WO-1, WO-9) | READ (`git show --stat` of the copy commit, `diff -r` against `stage-3/` at the copy commit, `grep -rni "stage.3\|stage-3\|stage 3" stage-4`) |  D1: met — `838975b` identical to stage-3@50c1d101, no `__pycache__`; docs describe stage 4 |
| U-03 | `stage-1/`..`stage-3/` and every folder in `plan/frozen` untouched; engineer commits only in `stage-4/` with the engineer identity; no attribution trailers; no amend/rebase (guidelines) | READ (`git diff bb85f206.. -- stage-1 stage-2 stage-3 plan review`, `git log --format='%an %ae %s'`) |  D1: met — only `stage-4/` by engineer identity; frozen folders untouched; no trailers |
| U-04 | `POST /advisories/{id}/amendments`: feed only (ops, scanner, team 403; no/unknown token 401); unknown advisory 404 (spec4, D-75) | U-AMENDV |  D1: met — U-AMENDV |
| U-05 | Amendment body exactly `day` + at least one of `ranges`, `severity`; neither, `null` for either, unknown field, wrong type → 422; `ranges` 1..10 validated as §7/D-30/D-51 in the **advisory's** ecosystem (a version valid only elsewhere 422, introduced ≥ fixed 422); `severity` integer 0..100 (bool/float/101/-1 → 422) (spec4, D-75) | U-AMENDV |  D1: met — U-AMENDV |
| U-06 | Amendment check order: token, permission, path id 404, body 422, key 422, stale_time 409, `409 withdrawn` (D-75); Idempotency-Key as §12 (replay identical bytes, reuse with another body 409, refusals recorded) | U-AMENDV (combined faults, replays) |  D1: met — U-AMENDV |
| U-07 | Amendment answer `200 {"advisory": <record after>}`: `ranges` texts as given (D-31), `severity` new, `likelihood` unchanged, `amended_day` = the amendment's day; a later amendment replaces it (spec4, D-75, D-77) | U-AMENDV, U-ADVREC |  D1: met — U-AMENDV |
| U-08 | `POST /advisories/{id}/withdrawal`: feed only; body exactly `{"day"}` (extra field, missing/non-integer day 422); same check order; already withdrawn `409 withdrawn`; answer `200 {"advisory"}` with `withdrawn_day`; Idempotency-Key as §12 (spec4, D-76) | U-WITHV |  D1: met — U-WITHV |
| U-09 | Amending, withdrawing or flagging a withdrawn advisory → `409 withdrawn`; flag state order `withdrawn`, `already_exploited`, `before_publication` (spec4, D-79) | U-WITHV, U-SINCE |  D1: met — U-WITHV, U-SINCE |
| U-10 | Advisory record keys in order `advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day, amended_day, withdrawn_day`; both new keys `null` until set; withdrawn advisory keeps its last `ranges`/`severity`; `GET /advisories/{id}` answers for withdrawn advisories (spec4, D-77) | U-ADVREC (exact key list, every answer: create, amend, withdraw, flag, GET) |  D1: met — U-AMENDV, U-WITHV |
| U-11 | Amendment effect by moment: version leaving the new ranges closes at the amendment; deployments newly inside open with `opened_day` = amendment's day; still-holding exposure continues (same `opened_day`); an advisory covers nothing before publication and from its withdrawal on; a withdrawal closes every exposure to it for good (spec4 Exposures over time, D-78, D-81, D-82) | U-AMENDFX (hand-built), U-HIST (random histories vs the probe's brute-force model, every day) |  D1: met — U-AMENDFX, U-HIST |
| U-12 | `fix_by` = `opened_day` + §9 days for the advisory's severity at the end of the day read (highest accepted day, or `as_of`; the known prefix's with `known`); `overdue` = day read > `fix_by` and not accepted; severity amendment moves `fix_by` and `overdue` for reads on and after its day, not before (spec4 rule 5, D-83) | U-AMENDFX, U-HIST |  D1: met — U-AMENDFX, U-HIST |
| U-13 | Weights (§11) on day d: criticality on d × severity at end of d × 10 if `exploited_day` ≤ d × 5 if d > `fix_by` (severity of d); 0 when accepted on d; summary `risk`/`overdue` from them (D-83, D-91) | U-AMENDFX, U-ACCFX, U-HIST (summary every day), SIM (audit summary) |  D1: met — U-ACCFX, U-HIST |
| U-14 | Exploit flag `since`: optional; integer 0 ≤ since ≤ `day` else 422 (null, string, bool, negative, > day) at the body step; since < `published_day` → `409 before_publication` at the state step; `exploited_day` = since, else `day` (spec4 Exploits found late, D-80) | U-SINCE |  D1: met — U-SINCE |
| U-15 | A late flag counts from `exploited_day` on: `exploited` true and ×10 on as_of reads from `since`, including days before the flag was accepted; under `known` only when the flag is inside the known prefix (D-80) | U-SINCE, U-KNOWN, U-HIST |  D1: met — U-SINCE, U-KNOWN, U-HIST |
| U-16 | Moments: requests ordered by `day`, then acceptance order; a deployment runs at a moment what its last scan up to the moment reported (nothing before its first scan); only scans inserted into the past (spec4, D-81) | U-LATE, U-HIST |  D1: met — U-LATE, U-HIST |
| U-17 | Exposure instances: each maximal run of moments where rule 2 holds is one exposure; `opened_day` its first moment's day; open now = holds at the latest moment; `as_of` shows those holding at the end of the day with `version`/`via` from what ran then; a late scan moves `opened_day`, splits, merges, creates or removes instances; reads show each day as known now (spec4, D-82) | U-LATE (hand-built: move, split, merge, appear, vanish), U-HIST |  D1: met — U-LATE, U-HIST |
| U-18 | Late scan `day` ≥ highest accepted day − 14 accepted; lower → `409 stale_time` (same step); a late scan never raises the highest day; every other state-changing request keeps "day ≥ highest"; repeated keys recognised before stale_time; `unknown_release` judged against every release accepted so far (spec4 Late scans, D-84) | U-LATE |  D1: met — U-LATE (14/15 days), U-HIST |
| U-19 | A scan with a lower day than another scan of the deployment changes what it runs only until that later scan; scan answer = the deployment record as it stands after (a superseded late scan answers with the later scan's packages and `last_scan_day`) (spec4, D-85) | U-LATE |  D1: met — U-LATE |
| U-20 | Deployment record: `packages` = last scan in moment order (same day: last accepted); `last_scan_day` = highest scan day; with `as_of`: last scan with day ≤ as_of in moment order and its day; `known` ignored on `GET /deployments/{id}` (spec4, D-86, D-8) | U-LATE, U-KNOWN, U-HIST (deployments as_of every 3rd day) |  D1: met — U-LATE, U-HIST |
| U-21 | Plans use what the service knows when answering; a later late scan, amendment or acceptance never changes an answered plan (key replay identical) (D-87) | U-RULE4ACC, U-HIST (replay of every plan key at the end) |  D1: met — U-RULE4ACC replay, U-HIST plan keys |
| U-22 | `known` on `GET /exposures` and `GET /summary` only: decimal digits only; `as_of` ≤ known ≤ highest accepted day (and ≥ known floor); otherwise, or `known` without `as_of`, `422 validation_failed`, checked after `as_of` (404/403 first) (spec4 Reading what was known, D-88) | U-KNOWNV |  D1: met — U-KNOWNV |
| U-23 | `known` read = the `as_of` read over P only, P = requests accepted before the first accepted request with day > known: versions, via, instances, `opened_day`, severity, `fix_by`, `exploited`, `accepted_until`, `overdue`, criticality, summary counts and risk; visibility/paging as without; known = highest answers as without (spec4, D-88) | U-KNOWN (hand-built: late scan inside/outside the prefix, prefix by acceptance not by day), U-HIST (every 3rd day × several known), SIM (audit `knew`) |  D1: met — U-KNOWN, U-HIST (398 reads), audit on 36 quarters |
| U-24 | `POST /acceptances`: team (own deployments) and ops; feed/scanner 403; body exactly `deployment_id`, `advisory_id` (id pattern strings), `until`, `day` (integers), `until` < `day` 422; Idempotency-Key §12; order token, permission, body, key, stale_time, deployment (unknown or another team's to a team 404), `409 not_exposed` (no exposure to the advisory open now; unknown or withdrawn advisory included); refusals recorded under the key; answer `201 {"acceptance": {deployment_id, advisory_id, from, until}}`; overlap allowed (spec4 Accepted risk, D-90) | U-ACCV |  D1: met — U-ACCV |
| U-25 | Accepted on day r when an acceptance of the pair has from ≤ r ≤ until, whichever instance exists then (incl. one opening after the acceptance); `accepted_until` = highest covering until else `null`, last key of every exposure record; accepted: `overdue` false, weight 0; summary `risk`/`overdue` exclude it, `open_exposures`/`exploited_open` count it (spec4, D-91) | U-ACCFX, U-HIST, SIM |  D1: met — U-ACCFX |
| U-26 | Exposure record keys exactly `deployment_id, advisory_id, ecosystem, package, version, via, opened_day, fix_by, exploited, overdue, accepted_until` with and without `as_of`/`known` (D-91) | U-ACCFX, U-HIST (exact key lists) |  D1: met — U-ACCFX, U-AMENDFX |
| U-27 | Rule 4 counts only exposures open now and not accepted on the plan's day; rule 3 unchanged; upgrades closing accepted exposures allowed (spec4, D-92) | U-RULE4ACC, U-HIST (probe's exact rule-4 search on every plan), SIM (`owed`) |  D1: met — U-RULE4ACC, U-HIST (90 plans) |
| U-28 | Failed upgrades: nothing in the records changes without a scan; the deployment keeps running what it ran; the planner copes (no API) (spec4, D-93) | SIM interrupted profile (audit), U-HIST (upgrades not carried) |  D1: met — interrupted profile, 9 plays, audit passing |
| U-29 | Stage-3 import: the export of the frozen `stage-3/` (50c1d101) built from a clean clone accepted (204): advisories `amended_day`/`withdrawn_day` null, no acceptances, `exploited_day` as stored, history kept, stored responses replay byte-identical as stage 3 sent them; reads after the import answer stage 3's values in the stage-4 format (exposures gain `accepted_until: null`, advisories `amended_day`/`withdrawn_day: null`; summary and deployment reads byte-identical); new answers in stage-4 format; tampered document 422 changing nothing (spec4 Upgrades, D-94, D-99) | U-S3IMPORT |  D1: met — U-S3IMPORT (24 keys byte-identical, D-99 reads) |
| U-30 | Floors after a stage-1/2/3 import with highest day H: scan with day < H `409 stale_time`; `known` < H 422; `as_of` < H 422 after stage-1/2; after stage-3 the document's own as_of floor and every stage-3 `as_of` answer identical; reset clears every floor (spec4, D-89) | U-S3IMPORT, U-S12IMPORT |  D1: met — U-S3IMPORT, U-S12IMPORT |
| U-31 | Stage-1 (9c7d37c6) and stage-2 (dc78c437) exports still accepted (D-94, D-70, D-71) | U-S12IMPORT (and T-S1IMPORT/T-S2IMPORT/Q-S1IMPORT regression) |  D1: met — U-S12IMPORT, T-S2IMPORT, T-S1IMPORT |
| U-32 | Stage-4 export carries the whole log with acceptance order and floors; round trip exact (every as_of/known read, records, key replays, next plan identical) (D-89, D-94, D-97) | U-XFER4 |  D1: met — U-XFER4 |
| U-33 | Durability: hard kill then start, every earlier answer true, every `as_of`/`known` read the same, keys replay (D-96, brief §4.3) | U-DUR4 (container killed with `docker kill`) |  D1: met — U-DUR4 |
| U-34 | Every request within 0.5 s at full volume (300 deployments, 600 advisories, 180 days) with 50 in flight, incl. a late scan 14 days back, `known`/`as_of` reads, amendments, plans (D-96) | U-LOAD, SIM 606 per profile slowest |  D1: **NOT MET** — U-LOAD 333/401 over 0.5 s, slowest 1.005 s; loadmix cold `known` summary max 1.733 s (verdict-d859c74f finding 1) |
| U-35 | Plans deterministic: same state and request → same plan, after export/import and after replay of the log (D-97) | U-XFER4, U-DUR4 |  D1: met — U-XFER4 same plan after export/import |
| U-36 | Provided check passes in isolated mode, `claimed stage: 4` (brief §4.1) | HARNESS |  D1: met — isolated, stages 1–4 pass, claimed stage 4 |
| U-37 | Simulator `world_4`: all 24 quarters (4 profiles × 101..505 + 606 largest) play to the end, no WorldError, `audit` passes (incl. `known` reads), slowest < 0.5 s (brief §4.5) | SIM `objective.sh` |  D1: met — 24 + 12 quarters played, audit passing, slowest 0.353 s |
| U-38 | Rules 3 and 4 (sets, slots, acceptances), freezes and yanks on every plan of the measured quarters by the inspector's own model (brief §4.6) | SIM (`conflict`/`closing`/`owed`), U-HIST |  D1: met — world plan checks on 36 quarters; own model on U-HIST/U-RULE4ACC plans |
| U-39 | Objective: losses for all 24 quarters vs `exposure-baseline-4` in `objective.md`, 12 untuned quarters reported; correctness delivery keeps every rule; objective deliveries: overall mean score ≥ 50, no quarter worse than baseline-4, slowest < 0.5 s, overall mean loss below the last accepted, no profile mean worse by > 2 % (brief §5) | SIM `objective.sh` |  D1: recorded — mean loss 164,065,840.5 (score 67.9) vs baseline-4 530,330,230.0; untuned 85,900,258.3 |
| U-40 | Unit tests: amendments, withdrawals, since, late scans, known, acceptances, imports, and a brute-force timeline model compared against the incremental one on random histories with late scans, amendments, withdrawals, late flags and acceptances; whole suite passes in the image's Python (WO-9) | READ + run the suite in the built image |  D1: met — 108 OK |
| U-41 | RUN.md layout table and module docs describe stage 4 (WO-9) | READ |  D1: met — read |
| U-42 | Planner and code use only what the service was told; not shaped around sample checks, seeds, profiles or sample data (mandate, brief §6) | READ (grep) |  D1: met — read, grep |
| U-43 | Clean tree at delivery; reviewed from a clean clone at the full hash (D-22) | READ |  D1: met — clean clone |
| U-44 | No secret or credential in the repository (mandate) | READ (grep) |  D1: met — read |
| U-45 | Engineer's delivery report: seeds 101 and 606 (largest) under all four profiles played, no WorldError, audit passing, slowest request reported (WO-9) | READ (delivery message) compared with SIM |  D1: met — reported losses equal the inspector's |
| U-46 | Dashboard contract unchanged (stage-2 R-29..R-35, R-45), title not naming stage 3; state column follows the record (D-91, brief §4.7) | DASH |  D1: met — dash 152/152 |
| U-47 | After the correctness delivery: objective work confined to the planner and what it reads; folder frozen at the last accepted commit; rejected objective delivery reverted with a new commit (D-98) | READ (`git diff <last accepted>..<delivery> --stat`), full probe set re-run |  D1: n/a (objective phase) |

## Stage 3, 2 and 1 rows carried forward (regression)

Every row of `review/stage-3/ledger.md` (T-04..T-31, T-42) and through it every row of
`review/stage-2/ledger.md` and the stage-1 rows applies to `stage-4/`, adapted to the stage-4 fields:
advisory records gain `amended_day` and `withdrawn_day` (must be `null`: those probes never amend or
withdraw), exposure records gain `accepted_until` (must be `null` and the last key: those probes never
accept). They are re-checked by the stage-3 probe set (`review/stage-3/probes.py`, T-…, which itself
carries Q-… and P-…) run through `review/stage-4/probes.py --regression` with clients that check and
then remove the new fields, and otherwise compare exactly. Where stage 4 changes a rule, the carried
probe's expectation is replaced, never relaxed silently; each replaced check is listed below.

Superseded by stage-4 rows: T-01 (now U-01), T-02 (U-02), T-03 (U-03), T-27 and T-20 (U-32, U-33,
U-35 add the stage-4 history), T-28 (U-34), T-32 (U-36), T-33 (U-37), T-34 (U-38), T-35 (U-39),
T-36 (U-40 for stage-4 tests; the stage-3 tests must still pass), T-37 (U-41), T-38 (U-42),
T-39..T-41 (U-43..U-45), T-43 (U-47). D-11 "fix-by never moves" now holds for criticality changes
only (U-12). §3 stale_time for scans now allows 14 days back (U-18).

| Group | Rows | Re-checked by |
|---|---|---|
| Requirements, via, rules 3/4 with sets, as_of | T-04..T-26 | T-REQV, T-REQREC, T-REQIDEM, T-VIA, T-EXAMPLE, T-RULE3, T-RULE4, T-ASOFV, T-ASOFH, T-ASOF |
| Imports of stage 1 and 2 | T-29..T-31 | T-S2IMPORT, T-S1IMPORT (plus U-S12IMPORT for the stage-4 floors) |
| Stage-2 rows | R-04..R-51 as carried by stage 3 | Q-* through the stage-3 set |
| Stage-1 rows | S1-* as carried by stage 2 | P-* through the stage-2 set |
| Dashboard | R-29..R-35, R-45 | DASH |

Replaced expectations in the carried probes (stage-4 rule wins): listed with the first run of the
regression set against a delivery.
