# Stage 4 brief: revisions, late scans, reading what was known, accepted risk

Repository: `/home/geekendzone/band-work/exposure` (shared). Increment folder: `stage-4/`.
Specification (read-only): `/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/spec/stage-4.md`,
copied verbatim in `plan/stage-4/spec-stage-4.md`. It builds on stage 1 (`plan/stage-1/spec-stage-1.md`),
stage 2 (`plan/stage-2/spec-stage-2.md`) and stage 3 (`plan/stage-3/spec-stage-3.md`), whose requirements
continue to apply except where stage 4 changes them. These four files are the only sources of
requirements. Never read the check sources (`test/stage_*`) to learn expected values. `world_4.py` and
`held.py` are the measuring tools of this increment; use them to play quarters, never as a source of
requirements.

Decisions D-1..D-22 (`plan/stage-1/brief.md`), D-23..D-49 (`plan/stage-2/brief.md`) and D-50..D-74
(`plan/stage-3/brief.md`) continue to apply unless a decision below changes them (D-22 applies with
`stage-4/` in place of `stage-1/`). New decisions are D-75 onwards.

## 1. The requirements in my words

Everything of stages 1-3, plus:

1. **Amendments.** `POST /advisories/{id}/amendments` (feed, Idempotency-Key) with `day` and at least
   one of `ranges`, `severity` (each as §7). From then on the advisory has the new values. `200
   {"advisory": {...}}`.
2. **Withdrawals.** `POST /advisories/{id}/withdrawal` (feed, Idempotency-Key) with `day` only. From then
   on the advisory exposes nothing. `200 {"advisory": {...}}`. Amending, withdrawing or flagging a
   withdrawn advisory is `409 withdrawn`.
3. **Advisory record.** Shows current `ranges` and `severity`, and always `amended_day` (day of the last
   amendment or `null`) and `withdrawn_day` (or `null`).
4. **Late exploit flags.** `POST /advisories/{id}/exploited` may carry `since`, an integer 0..`day`
   (else 422); `since` < `published_day` is `409 before_publication`. `exploited_day` = `since`, else the
   flag's `day`.
5. **Exposures by moment.** Requests are ordered by `day`, then by acceptance order. A deployment runs,
   at a moment, what its last scan up to that moment reported. An advisory has, at a moment, the values
   of its last amendment up to then (or those it was published with), and covers nothing before its
   publication or after its withdrawal. An exposure runs from the moment rule 2 starts to hold to the
   moment it stops; `opened_day` is the day of its first moment.
6. **Rule 5 replaced.** `fix_by` = `opened_day` + the §9 days for the advisory's `severity` **on the day
   read** (highest accepted day, or `as_of`). Open exposure = one that holds now. Reading the past shows
   each day as known now, including what late scans say about it.
7. **Late scans.** A scan's `day` may be up to 14 lower than the highest accepted day; lower is
   `409 stale_time`. Other requests keep §3. A lower-day scan changes what runs only until the next
   later scan of that deployment. `last_scan_day` = highest `day` among the deployment's scans.
8. **Reading what was known.** `GET /exposures` and `GET /summary` accept `known` with `as_of`: a day from
   `as_of` to the highest accepted day; otherwise, or without `as_of`, 422, checked after `as_of`. The
   answer shows day `as_of` computed only from the requests accepted before the first accepted request
   with a `day` greater than `known`.
9. **Accepted risk.** `POST /acceptances` (team for own deployments, ops; Idempotency-Key) with
   `deployment_id`, `advisory_id`, `until` (≥ `day`), `day` → `201 {"acceptance": {"deployment_id",
   "advisory_id", "from", "until"}}`. Unknown deployment, or another team's to a team, `404`; no open
   exposure of the deployment to the advisory (including an unknown advisory) `409 not_exposed`. An
   exposure is accepted on a day covered by an acceptance of its deployment and advisory (`from` ≤ day ≤
   `until`). Every exposure record carries `accepted_until` (highest `until` covering the day read, or
   `null`). On a day it is accepted, an exposure is not `overdue`, its weight (§11) is 0, and rule 4 does
   not count it on the plan's day.
10. **Failed upgrades.** A team may fail to carry out a planned upgrade; the deployment keeps what it ran
    and the scanner reports only real changes. No API; the planner must cope.
11. **Stage-3 import.** `POST /_test/import` accepts the stage-3 service's export: never amended or
    withdrawn, no acceptances, the quarter continues, earlier responses replay exactly. Afterwards a scan
    dated before the document's highest day is `409 stale_time` and `known` below it is `422`.
12. **Starting policy (stage 4)** (baseline only): the stage-3 policy, with every open exposure accepted on
    the plan's day left off the list.
13. **Objective.** Loss (§11, accepted exposures weigh 0) over quarters played by `world_4.py` under every
    profile of `PROFILES` (`standard`, `shared`, `staggered`, `interrupted`); score
    `held.quarter_score(loss, start_loss)` against the stage-4 starting policy. A quarter scores zero on
    any rule break, any answer after 1 s, or any record that differs from what the service was told.

## 2. Work orders

Engineer (`stage-4/`):

- **WO-1 Copy.** `stage-4/` starts as a copy of `stage-3/` at the frozen commit
  (`50c1d1012dc7645b87fd044ec393d0580fbce407`, no `__pycache__`). Update every document in the copy
  (RUN.md, docstrings and comments that name the stage, image/container names `exposure-stage-4`, the
  dashboard title if it names a stage) so none describes stage 3. Commit the copy as its own commit
  before changing behaviour.
- **WO-2 The timeline.** Every accepted state-changing request gets a moment (day, acceptance sequence);
  state at any moment and exposures are derived in moment order (D-81..D-83). Late scans (D-84..D-87):
  inserted at their moment, rewriting what runs only until the deployment's next later scan, exposure
  instances recomputed (opened_day may move, instances may split, merge, appear or vanish). Durable,
  in export/import.
- **WO-3 Amendments and withdrawals.** Endpoints, validation and check order, record fields, effect by
  moment, `fix_by` by the severity on the day read (D-75..D-79, D-83).
- **WO-4 Late exploit flags.** `since` (D-80).
- **WO-5 `known`.** Reads of exposures and summary as known at the end of day `known` (D-88, D-89).
- **WO-6 Acceptances.** Endpoint, `accepted_until`, overdue, weights, summary, rule 4 (D-90..D-92).
- **WO-7 Planner port.** The stage-3 planner keeps rules 3 and 4 with the stage-4 changes: exposures open
  now (after late scans and amendments), accepted ones not counted by rule 4, weights with current
  severity, `fix_by` and acceptances; exact rule-4 search unchanged (D-66). Correctness only; the
  objective is opened after the correctness delivery is accepted.
- **WO-8 Imports.** Accept the frozen stage-3 export (D-94); stage-1 and stage-2 imports continue; floors
  (D-89); stage-4 export/import round-trips exactly.
- **WO-9 Documents, tests, latency.** RUN.md layout table, module docs, unit tests for all of the above
  (including a brute-force timeline model compared against the incremental one on random histories with
  late scans, amendments, withdrawals, late flags and acceptances); whole suite passes in the image's
  Python. Every request within 0.5 s at full volume with 50 in flight (D-96).
- Deliver WO-1..WO-9 together as the correctness delivery (one full commit hash, clean tree, D-22).
  Before delivering, play at least seeds 101 and 606 (largest) under all four profiles with no
  `WorldError` and `audit` passing, and report the slowest request.
- **WO-11+ Objective.** Opened after the correctness delivery is accepted (§5, §6, D-98). (Numbered
  WO-10+ in the first version of this brief; WO-10 went to the latency finding, §8.)

Inspector (`review/stage-4/`):

- **IO-1** Requirement ledger for stage 4 (rows for every stage-4 requirement and decision; stage-1..3
  rows carried forward as regression rows).
- **IO-2** Probes, against your own model (not the engineer's code): amendments and withdrawals
  (validation, check order, 409 withdrawn, record fields, exposures opening/closing at the amendment,
  `fix_by`/`overdue` moving with severity, as_of before and after), `since` (validation,
  before_publication, weights and as_of), late scans (14-day bound, stale_time, superseded by a later
  scan, same-day ordering, opened_day moving, instances splitting/merging, `last_scan_day`, deployment
  `as_of`), `known` (validation and order, prefix semantics with late scans, flags, amendments and
  acceptances accepted after `known`), acceptances (validation, check order, 404/409, `accepted_until`,
  overdue, summary risk, rule 4 leaving accepted exposures open), hard kill, stage-4 round trip, frozen
  stage-3 export imported (replays byte-identical, floors), stage-1/2 imports still accepted, dashboard
  regression, stage-1..3 regression probes adapted to the new fields.
- **IO-3** Stage-4 baseline service built from the spec's "A starting policy" text and D-95 (not from the
  engineer's code), under `review/stage-4/baseline/`, image `exposure-baseline-4`; measurement script for
  §5 on `world_4`; baseline losses for all 24 quarters and the 12 untuned ones in
  `review/stage-4/objective.md` before the first delivery.
- **IO-4** Verdict per delivery (`review/stage-4/verdict-<short-hash>.md`), provided check in isolated
  mode on the delivered commit, objective runs for every delivery.

## 3. Decisions

### Amendments and withdrawals

- **D-75 Amendment request.** Feed only (other known tokens 403). Body exactly `day` plus at least one of
  `ranges` and `severity`; neither, `null` for either, an unknown field, or a wrong type is 422.
  `ranges`: 1 to 10 ranges validated exactly as §7 / D-30 / D-51 in the **advisory's** ecosystem;
  `severity` an integer 0..100 (D-5). Idempotency-Key as §12. Check order: token, permission, path id
  (unknown advisory 404), body, key, stale_time, state (`409 withdrawn`). Answer `200 {"advisory": <record
  after the amendment>}`; range texts kept as given (D-31). `likelihood` never changes.
- **D-76 Withdrawal request.** Feed only. Body exactly `{"day"}`. Same check order; already withdrawn is
  `409 withdrawn`. Answer `200 {"advisory": <record>}` with `withdrawn_day`.
- **D-77 Advisory record.** Keys in order: `advisory_id, ecosystem, package, ranges, severity, likelihood,
  published_day, exploited_day, amended_day, withdrawn_day`. `ranges` and `severity` are the current ones
  (a withdrawn advisory keeps showing its last values). `GET /advisories/{id}` answers for withdrawn
  advisories. Reason: the spec names the two new fields after the stage-1 ones; position is ours.
- **D-78 Effect.** An amendment takes effect at its moment: exposures whose version leaves the new
  ranges close then; deployments newly inside open an exposure then (`opened_day` = the amendment's day);
  an exposure still holding continues unchanged (same instance, same `opened_day`). A severity amendment
  changes weights from its day and `fix_by` (D-83). A withdrawal closes every exposure to the advisory at
  its moment; none reopens.
- **D-79 State check order.** Amendment, withdrawal: `withdrawn`. Exploit flag: `withdrawn`, then
  `already_exploited`, then `before_publication`. Reason: the advisory's own state before the value of
  the request.

### Late exploit flags

- **D-80 `since`.** Optional; when present an integer (D-5) with 0 ≤ `since` ≤ `day`, else 422 (body
  step; `null` is 422). `since` < `published_day` is `409 before_publication` (state step).
  `exploited_day` = `since` if given, else `day`. On a day read `r`, `exploited` = `exploited_day` ≤ `r`;
  weights get ×10 from `exploited_day` on, including days before the flag was accepted (as_of reads,
  known reads only when the flag is inside the known prefix).

### Exposures over time

- **D-81 Moments.** Every accepted (200/201) state-changing request has a moment = (`day`, acceptance
  sequence). Moment order is by `day`, then acceptance order. Only scans can be accepted with a `day`
  below the highest accepted day (D-84), so only scans are inserted into the past. At a moment, a
  deployment runs what the last scan in moment order up to it reported (nothing before its first scan);
  an advisory has its published values replaced by each amendment in moment order, covers nothing before
  its publication moment and nothing from its withdrawal moment on. Criticality and windows follow
  changes by moment as before (changes are never late).
- **D-82 Exposure instances.** For each (deployment, advisory), each maximal run of moments in which
  rule 2 holds is one exposure; `opened_day` is the day of its first moment. An exposure is open now when
  it holds at the latest moment; an `as_of` read shows the exposures holding at the end of day `as_of`
  (after the last moment with that day), with `version` and `via` from what the deployment ran then. A late
  scan may move an `opened_day`, split, merge, create or remove instances on and after its day; reads
  show this ("as known now"). `via` and requirements unchanged (D-54..D-56), from what runs at the moment
  read.
- **D-83 fix_by, overdue, weight.** For a read of day `r` (highest accepted day, or `as_of`): `fix_by` =
  `opened_day` + §9 days for the advisory's severity at the end of day `r` (the known prefix's, with
  `known`). `overdue` = `r` > `fix_by` and not accepted on `r` (D-91). Weight on day `d` = criticality on
  `d` × severity at the end of `d` × 10 if `exploited_day` ≤ `d` × 5 if `d` > `fix_by` (severity of `d`),
  and 0 when accepted on `d`. D-11's "fix-by never moves" now holds for criticality changes only; a
  severity amendment moves it (spec rule 5 replaced).

### Late scans

- **D-84 Scan day.** A scan is accepted when `day` ≥ highest accepted day − 14 and ≥ the import floor of
  D-89; lower is `409 stale_time` (same step as before). A late scan never raises the highest accepted
  day. Every other state-changing request keeps "`day` ≥ highest accepted day". Repeated keys are still
  recognised before stale_time. `unknown_release` is judged against every release accepted so far,
  whatever its day.
- **D-85 Scan answer.** `{"deployment": ...}` is the deployment record as it stands after the scan is
  accepted, i.e. what `GET /deployments/{id}` without `as_of` answers then: a late scan superseded by a
  later scan answers with the later scan's packages and `last_scan_day`. Reason: one record, one meaning.
- **D-86 Deployment record.** `packages` = the last scan in moment order (highest day; among the same
  day, the last accepted, D-12 kept); `last_scan_day` = highest day among its scans. With `as_of`: the
  last scan with day ≤ `as_of` in moment order and its day (D-61). `known` is not a parameter of
  `GET /deployments/{id}` and is ignored there like any unknown query parameter (D-8).
- **D-87 Plans already given.** A plan uses what the service knows when it answers (D-15). A later late
  scan, amendment or acceptance never changes an answered plan; rules 3 and 4 are judged on what was known
  when the plan was answered.

### Reading what was known

- **D-88 `known`.** On `GET /exposures` and `GET /summary` only. Decimal digits only (as D-57); with
  `as_of` ≤ `known` ≤ highest accepted day and `known` ≥ the known floor (D-89); otherwise, or `known`
  without `as_of`, `422 validation_failed`, checked after `as_of` (order: … `ecosystem`, `as_of`, `known`;
  summary: `as_of`, `known`). The answer is the `as_of` read computed over P only, where P = the accepted
  state-changing requests accepted before the first accepted request with `day` > `known` (all of them if
  none). Everything in the answer comes from P: versions, via, instances and `opened_day`, severity and
  `fix_by`, `exploited`, `accepted_until`, `overdue`, criticality, summary counts and risk. Visibility,
  `deployment_id`, `ecosystem`, `limit`, `after`, `has_more` as without `known`. `known` = highest
  accepted day answers the same as without `known`.
- **D-89 Floors after imports.** After importing a stage-1, stage-2 or stage-3 document whose highest
  accepted day is H: a scan with `day` < H is `409 stale_time`; `known` < H is 422. `as_of` < H is 422
  after a stage-1/2 import (D-62); after a stage-3 import `as_of` keeps the floor carried in that
  document (0 unless it itself came from a stage-1/2 import), and every `as_of` the stage-3 service
  answered is answered identically. A stage-4 export carries the full log with acceptance order and the
  floors, and round-trips exactly. A reset sets every floor to 0. Reason: the spec states the scan and
  `known` floors for stage-3 documents; the earlier documents carry even less history.

### Accepted risk

- **D-90 Acceptance request.** Team and ops (feed, scanner 403). Body exactly `deployment_id`,
  `advisory_id` (strings matching the id pattern, else 422 as D-47), `until`, `day` (integers, D-5);
  `until` < `day` is 422. Idempotency-Key as §12. Order: token, permission, body, key, stale_time (the
  normal §3 rule), then the deployment (unknown, or another team's to a team: `404 not_found`), then
  `409 not_exposed` when the deployment has no exposure to that advisory open now (unknown or withdrawn
  advisory included). Refusals are recorded under the key (D-3). Answer `201 {"acceptance":
  {"deployment_id", "advisory_id", "from": <day>, "until"}}`. Acceptances may overlap.
- **D-91 Effect.** An acceptance covers its (deployment, advisory) pair on every day `r` with `from` ≤ `r`
  ≤ `until`, for whichever exposure instance of that pair exists on `r` (including one that opens after
  the acceptance). `accepted_until` = highest `until` among acceptances covering `r` (in the known prefix,
  with `known`), else `null`; it is the last key of every exposure record (`…, exploited, overdue,
  accepted_until`). Accepted on `r`: `overdue` false, weight 0 (summary `risk` and `overdue` exclude it;
  `open_exposures` and `exploited_open` still count it). The dashboard is unchanged (state column follows
  the record).
- **D-92 Rule 4.** Rule 4 counts only exposures open now and not accepted on the plan's day: a plan may
  leave slots free while an accepted exposure could be closed. Rule 3 is unchanged; upgrades that close
  accepted exposures are allowed.

### Failed upgrades

- **D-93 No API.** The service learns only from scans. A planned upgrade followed by no scan may have
  failed, or its scan may arrive late (D-84). Nothing in the records changes; the planner may use this.

### Imports

- **D-94 Stage-3 document.** What `GET /_test/export` of our frozen `stage-3/` service (commit
  `50c1d1012dc7645b87fd044ec393d0580fbce407`) returns, verified with its own marker and signature exactly
  as stage 3 does; anything else 422 and changes nothing. On import: `amended_day`/`withdrawn_day` null, no
  acceptances, every `exploited_day` as stored, history kept (all imported moments precede every later
  request), stored responses replay byte-for-byte as stage 3 sent them; new answers in the stage-4
  format; floors D-89. Stage-1 and stage-2 documents stay accepted (D-70, D-71). The stage-4 export has
  its own marker and signs everything stage 4 adds.

### Starting policy (for the baseline only)

- **D-95 Reading of the policy.** D-72, where the list (a) and the fallback (d) take only exposures open
  now and not accepted on the plan's day, weights per D-83 on the plan's day. Everything else as D-72.
  This is our reading for measurement only; the graders' baseline may differ.

### Cross-cutting

- **D-96 Durability and latency.** Everything new is durable (survives a hard kill) and in the export.
  Every request within 0.5 s at full volume (300 deployments, 600 advisories, 180 days, 50 in flight),
  including a late scan 14 days back, `known` and `as_of` reads, amendments and plans.
- **D-97 Determinism.** D-68 continues: a plan is the same for a given state and request, after export
  then import and after replay of the log.
- **D-98 Freeze after objective work.** As D-73: after the correctness delivery is accepted, `stage-4/`
  stays open for objective work orders confined to the planner and what it reads; it freezes at the last
  accepted commit; a rejected objective delivery is reverted with a new commit, never by rewriting
  history.

### Rulings during the increment

- **D-99 Reads after a stage-3 import (engineer's question on bb85f206).** "Answered identically" in
  D-89 means the same values, not the same bytes: stored responses of state-changing requests replay
  byte-for-byte (§12, D-94); reads after the import (`as_of`/`known` exposures and summary, deployments,
  advisories) answer the values stage 3 answered, in the stage-4 format: exposure records gain
  `accepted_until: null`, advisory records `amended_day: null` and `withdrawn_day: null`; summary and
  deployment records have no new keys and so are byte-identical. Reason: the spec requires completed
  responses to repeat exactly; reads are new requests answered by the stage-4 service, and records
  always carry the stage-4 fields.

## 4. Acceptance evidence for the correctness delivery

1. Provided check, isolated mode, stage 4, shows `claimed stage: 4` (inspector, on the delivered commit,
   clean tree).
2. Every ledger row has evidence from the inspector's own probes; stage-1..3 regression probes pass.
3. Hard kill then start: every earlier answer still true, every `as_of`/`known` read answers the same, keys
   replay.
4. Frozen stage-3 export imported: the quarter continues; replays identical bytes; floors hold. Stage-1
   and stage-2 imports still work. Stage-4 round trip exact.
5. Simulator `world_4`: all 24 quarters of §5 play to the end with no `WorldError`, `audit` passes,
   slowest request under 0.5 s.
6. Rules 3 and 4 (sets, slots, acceptances), freezes and yanks hold on every plan of the measured quarters
   (inspector's own model, with its own exact search).
7. Dashboard contract still verified.

Check command (one run at a time on the machine; announce start and end in the room):

    cd /home/geekendzone/repos/starfield-buildathon-2026 && .venv/bin/python -m harness run --track exposure --repo /home/geekendzone/band-work/exposure --stage 4 --mode isolated --out /home/geekendzone/band-work/checks/exposure-<seat>-s4-<n>

`<n>` is new each time; the output directory is never inside the repository.

## 5. Objective measurement

- **Quarters (fixed for every measurement, 24 in all):** for each profile P of `world_4.PROFILES`
  (`standard`, `shared`, `staggered`, `interrupted`): seeds 101, 202, 303, 404, 505 with
  `w.make_quarter(seed, profile=P)` (default sizes), and seed 606 with
  `w.make_quarter(606, profile=P, **w.largest(P))` (full volume, latency).
- **Untuned quarters:** seeds 4242, 5151, 6060 under each of the four profiles (default sizes); nobody
  tunes on them; reported for every objective delivery.
- **Run:** fresh container per service and per profile set, `--cpus 2 --memory 3g`, then (`w = world_4`):

      cd /home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test && ../../../.venv/bin/python -c "import held, world_4 as w; q=w.make_quarter(SEED, profile=P); p=w.World(q, w.Http(URL), 4); r=p.play(); w.audit(p); print(r.loss, p.service.slowest)"

- **Baseline:** the inspector's own build of the stage-4 starting policy (`exposure-baseline-4`,
  `review/stage-4/baseline/`, D-95), outside the increment folder.
- **Score:** `held.quarter_score(loss, baseline_loss)` per quarter; each quarter, each profile's mean and
  the overall mean reported. Measured cost: seconds per quarter and slowest request.
- **Target:** correctness delivery: any planner that keeps every rule, no `WorldError`, audit passes,
  slowest under 0.5 s. Objective deliveries: overall mean score of at least 50 over the 24 quarters, no
  quarter worse than baseline-4, slowest under 0.5 s; each must lower the overall mean loss of the last
  accepted delivery and not worsen any profile's mean by more than 2 %.

## 6. Planner direction (not requirements)

- The stage-3 planner (bundles grouped across deployments, worth per slot, exact rule-4 search) is the
  starting point.
- Accepted exposures weigh 0 until `until`: closing them is worth nothing now and something after.
- Failed upgrades: a deployment planned for an upgrade with no scan since may still run the old version;
  the exposure stays open, so the planner simply sees it again. The interrupted profile makes whole teams
  fail for several days: wasting shared slots on them costs; there is no way to know in advance, but
  repeated failure of one deployment is evidence the service has been told.
- Severity amendments move `fix_by`; weights must use the current severity and `fix_by`.
- Use only what the service has been told; tune on the 24 quarters plus seeds of your own, never on
  provided check data or the untuned seeds.

## 7. Machine rules

- Containers, networks, images prefixed `exposure-`. Engineer: ports 18080-18089, names
  `exposure-eng-*`; inspector: ports 18090-18099, names `exposure-insp-*`, `exposure-baseline-4`.
  Remove them when done; nothing left running at the final report.
- One check run (harness or simulator measurement) at a time; announce start and end in the room.

## 8. Delivery 1 rejected: WO-10 latency under concurrent past reads

Delivery 1 (`d859c74fdd890ac6e15f1a63135a1bde9f6e8c13`) was rejected by the inspector (verdict
`review/stage-4/verdict-d859c74f.md`, committed at `4a85ce0fba59ebeb97c4fc1c2fd4e4748b1baee8`) on one
finding; every other ledger row is met (provided check claimed stage 4, probes 1915/1916, dashboard
152/152, 108 unit tests, 24 quarters with audit, mean score 67.9).

- **Finding 1 (D-96, ledger U-34, probe U-LOAD).** After world_4 606 `interrupted` at `largest()`, 401
  requests with 50 in flight (as_of/known reads of exposures and summary, deployments as_of, late scans
  14 days back, amendments, a plan): 333 over 0.5 s, slowest 1.005 s (`GET /summary?as_of=98&known=119`),
  which also breaks the spec's 1 s limit. Cold as_of/known computations queue under concurrency (first
  known summaries median 1.448 s, max 1.733 s; first as_of exposures max 0.891 s); cached repeats and one
  at a time are fast.

- **WO-10 Latency of past reads under load (engineer).** Every request answers within 0.5 s at full
  volume with 50 in flight, for any mix of cold `as_of`/`known` reads of exposures and summary, deployment
  `as_of` reads, late scans, amendments and plans, including the inspector's U-LOAD and loadmix
  workloads (`review/stage-4/probes.py`, `review/stage-4/loadmix.py`) and workloads with different
  `as_of`/`known` pairs than those. Make each cold read cheap rather than relying on repeats of the same
  pair: the method is the engineer's (for example: state per closed day kept when the day closes, i.e.
  when the first request with a later day is accepted, so that a `known` read is a lookup plus the late
  scans/flags of that window; incremental per-day aggregates for summaries; concurrent identical reads
  computed once). No answer may change: the brute-force timeline tests, every probe and every as_of/known
  value stay the same; durable and in the export as before. Report slowest and median per kind for
  U-LOAD and loadmix on a fresh container (`--cpus 2 --memory 3g`), plus the 101/606 × 4-profile quarters.
  Deliver as correctness delivery 2 with a full hash.
- **D-100 Latency target stays 0.5 s.** The spec's limit is 1 s per request; our margin of 0.5 s (D-63,
  D-96) holds for every request kind, because the judging machine may be slower than ours and a single
  late answer zeroes a quarter.

## 9. Correctness accepted; WO-11 planner objective

- **D-101 Correctness accepted, one objective round.** Delivery 2
  (`ddcc47d88ba6e22265344480e8ccd6de15b33fd5`) was accepted on correctness (verdict
  `review/stage-4/verdict-ddcc47d8.md`, committed at `6118cc8e809b52cd21ada92fe81de3a08f477bbf`): provided
  check claimed stage 4, every ledger row evidenced, D-96 met (U-LOAD 0/401, random cold pairs 0/601 over
  0.5 s). `stage-4/` is not frozen yet (D-98). One objective round, WO-11, is opened. The folder freezes at
  the WO-11 commit if it is accepted, else at `ddcc47d8` (the tree restored by the engineer with a new
  commit that reverts WO-11, never by rewriting history).

Last accepted measurement (24 quarters of §5): overall mean loss 164,065,840.5, mean score 67.9; profile
mean losses standard 149,032,027.8 (60.1), shared 159,834,906.3 (71.7), staggered 156,971,430.5 (71.5),
interrupted 190,424,997.5 (68.2); slowest 0.311 s. Untuned 12: mean loss 85,900,258.3 (67.3). Baseline-4
mean 530,330,230.0. Per quarter: `review/stage-4/objective.md`.

**WO-11 Goal:** a lower overall mean loss than delivery 2 on the 24 quarters, every rule kept.

**Hard constraints** (any breach is a rejection, whatever the loss):
- rules 3 (with requirements, D-64) and 4 (with sets, D-65..D-67, accepted exposures not counted, D-92),
  slots (D-37/D-38), freezes (D-35), yanks (D-33); the rule-4 decision stays exact (D-66);
- every other answer unchanged: the change is confined to the planner (`stage-4/app/planner.py`,
  `stage-4/app/bundles.py`) and what they need to read, plus their unit tests; no change to records, `via`,
  `as_of`, `known`, exposures, summary, acceptances, idempotency, persistence, import/export, dashboard;
- plans deterministic for a given state and replayed from the log (D-97);
- D-96/D-100: slowest request under 0.5 s on every 606 quarter and on U-LOAD (its plans included); no
  `WorldError`, audit passes on all 24, provided check still `claimed stage: 4`, unit tests pass;
- no quarter worse than baseline-4; overall mean loss lower than delivery 2; no profile mean more than 2 %
  worse than delivery 2's.

**Direction** (the engineer chooses and measures; not requirements): the standard profile scores lowest
(60.1) and interrupted has the highest losses. Failed upgrades: a planned upgrade with no scan since is
either failed or reported late; re-planning it costs a slot again, deferring it risks the exposure; the
interrupted profile makes half the teams fail for about four days at a time, so evidence that a
deployment's (or a team's) recent planned upgrades did not happen is information the service has been
told. Accepted exposures weigh 0 until `until` and full weight after: value closing them by the days
after `until`. Severity amendments move `fix_by`. Revisit the waiting horizon and the stage-3 tuning
(`LATER`, bundles) on world_4. Use only what the service has been told; tune on the 24 fixed quarters
plus seeds of your own, never on the untuned seeds 4242/5151/6060 or provided check data. Report losses
on the 24 quarters and the 12 untuned.
