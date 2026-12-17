# Stage 3 brief: requirements between packages, top-level packages, reading the past

Repository: `/home/geekendzone/band-work/exposure` (shared). Increment folder: `stage-3/`.
Specification (read-only): `/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/spec/stage-3.md`,
copied verbatim in `plan/stage-3/spec-stage-3.md`. It builds on stage 1 (`plan/stage-1/spec-stage-1.md`)
and stage 2 (`plan/stage-2/spec-stage-2.md`), whose requirements continue to apply except where stage 3
changes them. These three files are the only sources of requirements. Do not open later stages'
specifications or simulators (`world_4.py`, `spec/stage-4.md`, ...), and never read the check sources
(`test/stage_*`) to learn expected values. `world_3.py` and `held.py` are the measuring tools of this
increment; use them to play quarters, never as a source of requirements.

Decisions D-1..D-22 (`plan/stage-1/brief.md`) and D-23..D-49 (`plan/stage-2/brief.md`) continue to
apply to stage 3 unless a decision below changes them (D-22 applies with `stage-3/` in place of
`stage-1/`). New decisions are D-50 onwards.

## 1. The requirements in my words

Everything of stages 1 and 2, plus:

1. **Requirements on releases.** `POST /releases` takes optional `requires`: a list of at most 10
   requirements `{"package": <name>, "range": <range>}`, each naming another package of the release's
   own ecosystem with a range of its versions in that ecosystem's order. No requirement names the
   release's own package; no package is named twice. The named package need not be released yet. The
   release record always carries `requires` (`[]` when none).
2. **Requires / holds.** On a deployment, package P requires Q when the release of the version P runs
   lists Q. The requirement holds when the deployment runs Q at a version inside the range.
3. **Top-level and `via`.** A package the deployment runs is top-level when no other package it runs
   requires it. Every exposure record gains `via`: the names of the top-level packages from which the
   exposure's package is reachable along requirement edges between packages the deployment runs
   (the package itself when it is top-level), in package (string) order, no repeats, `[]` when none.
4. **Plans (rule 3, third sentence).** After all of one deployment's upgrades in the plan are carried
   out together, every requirement of each upgraded package holds, and every requirement on each
   upgraded package (by any package the deployment then runs) holds.
5. **Plans (rule 4 replaced).** A plan takes fewer than `slots` slots only when no *set* of upgrades
   of one deployment, which rule 3 allows to be added to the plan together, would close an open
   exposure. A deployment's upgrades on one day happen at the same time.
6. **Reading the past.** `GET /exposures`, `GET /summary` and `GET /deployments/{id}` take `as_of`, a
   day from 0 to the highest accepted day (else `422`, checked after `limit` and `after`). The answer
   is the fleet at the end of that day: after every accepted request with `day <= as_of`, nothing later.
7. **Stage-2 import.** `POST /_test/import` also accepts a document exported by the stage-2 service:
   releases require nothing, packages keep their ecosystem, the quarter continues, earlier responses
   replay exactly. After such an import `as_of` below the document's highest day is `422`.
8. **Starting policy (stage 3)** (baseline of the objective, not a requirement on our planner): the
   stage-2 policy, where an upgrade is added only when rule 3 allows it, at the oldest version that
   closes and that rule 3 allows; exposures with no such version are passed over; a walk that adds
   anything is followed by another walk; a walk that adds nothing falls back to the first exposure
   on the list that a set of its deployment's upgrades would close, adds such a set with the fewest
   upgrades, and walks again; stop when there is none.
9. **Objective.** Loss (§11) over quarters played by `world_3.py` under every profile of `PROFILES`
   (`standard`, `shared`, `staggered`); score `held.quarter_score(loss, start_loss)` against the stage-3
   starting policy. A quarter scores zero on any rule break, any answer after 1 s, or any record that
   differs from what the service was told.

## 2. Work orders

Engineer (`stage-3/`):

- **WO-1 Copy.** `stage-3/` starts as a copy of `stage-2/` at the frozen commit
  (`dc78c437cb97633d29477d9bdbffd661ce9a99f4`, no `__pycache__`). Update every document in the copy
  (RUN.md, docstrings and comments that name the stage, image/container names `exposure-stage-3`, the
  dashboard title if it names a stage) so none describes stage 2. Commit the copy as its own commit
  before changing behaviour.
- **WO-2 Requirements on releases.** `requires` validation and record (D-50..D-53), durable, in the
  idempotency body comparison, in export/import.
- **WO-3 `via`.** Requirement graph per deployment from its latest scan; `via` on every exposure record
  (D-54..D-56). Unit tests with chains, diamonds, cycles, packages in two ecosystems, a required package
  the deployment does not run.
- **WO-4 History and `as_of`.** Keep enough history to answer `as_of` for exposures, summary and
  deployments (D-57..D-63), durable across a hard kill and carried through export/import; latency
  under 0.5 s at full volume for any `as_of`.
- **WO-5 Rule 3 and rule 4 with requirements; the planner.** A rule-3 checker for one deployment's
  upgrades taken together, and an exact search for "a set of upgrades of one deployment that rule 3
  allows to be added to the plan together and that closes an open exposure" (D-64..D-69). Port the
  stage-2 planner so it keeps the new rules 3 and 4. Prove the search exact with unit tests that
  compare it against brute force on small random deployments (including shared slots and upgrades
  already in the plan). The objective is opened as WO-8 after correctness.
- **WO-6 Stage-2 import.** Accept the export document of the frozen `stage-2/` service (D-70); keep
  the stage-1 import working (D-71).
- **WO-7 Documents and tests.** RUN.md layout table, planner docstring, unit tests for all of the
  above; the whole suite passes in the image's Python.
- Deliver WO-1..WO-7 together as the correctness delivery (one full commit hash, clean tree, D-22).
  Before delivering, play at least seeds 101 and 606 (largest) under all three profiles with no
  `WorldError` and `audit` passing, and report the slowest request.
- **WO-8+ Objective.** Opened after the correctness delivery is accepted (§6, §8).

Inspector (`review/stage-3/`):

- **IO-1** Requirement ledger for stage 3 (rows for every stage-3 requirement and decision; stage-1 and
  stage-2 rows carried forward as regression rows).
- **IO-2** Probes: `requires` validation (count, self, duplicate, bad range, wrong ecosystem text,
  unknown fields, `null`), the record, `via` on hand-built graphs (chains, diamonds, cycles, two
  ecosystems, unrun required package, version change that changes the graph), rule 3 (both
  sentences) and rule 4 (sets) on hand-built deployments including the spec's libz/api/worker example
  with plain and with wren packages, `as_of` validation and order, exposures/summary/deployments
  `as_of` against your own model on randomised histories (including changes, exploited flags, scans
  that close and reopen, same-day sequences, after a hard kill, after export/import), stage-2 export
  (frozen `stage-2/` built from a clean clone) imported into stage 3 with replays byte-identical and
  the `as_of` floor, stage-1 import still accepted, dashboard regression, stage-1/2 regression probes
  adapted to `via` and `requires`.
- **IO-3** Stage-3 baseline service built from the spec's "A starting policy" text and D-72 (not from
  the engineer's code) under `review/stage-3/baseline/`, image `exposure-baseline-3`; measurement
  script for §5 on `world_3`; baseline losses for all 18 quarters in `review/stage-3/objective.md`
  before the first delivery.
- **IO-4** Verdict per delivery (`review/stage-3/verdict-<short-hash>.md`), provided check in isolated
  mode on the delivered commit, objective runs for every delivery.

## 3. Decisions

### Requirements on releases

- **D-50 The field.** `requires` is optional on `POST /releases`. When present it must be a JSON list
  of 0 to 10 objects; `null`, a non-list, more than 10 entries is `422 validation_failed`. Each entry
  has exactly the fields `package` and `range` (no `ecosystem`, no other field; a missing one is 422).
  `package` matches the name pattern of §3 and differs from the release's own `package` (same name is
  422 even though the ecosystem is the same by definition). The same `package` twice in one list is
  422. Reason: the spec bounds the list, names its two fields and forbids self and repeats; §4 makes
  unnamed fields and wrong types 422.
- **D-51 The range.** Validated exactly as one advisory range in the release's ecosystem (same code
  path): an object with exactly `introduced` and `fixed`, each a version text of that ecosystem or
  `null`, at most 64 characters, `introduced` strictly older than `fixed` when both are versions (D-30).
  Both `null` is allowed (any version). Reason: "Ranges are as in §3, in the ecosystem's order".
- **D-52 The record.** `{"release": {"ecosystem", "package", "version", "day", "requires"}}`, keys in
  that order; `requires` is the list in the order given, each `{"package", "range": {"introduced",
  "fixed"}}` with the version texts as given (D-31). `[]` when the request had none or `[]`. Requiring
  a package that has no release is accepted. Duplicate release (same version by order) stays
  `409 already_released` whatever its `requires`. The yank answer is unchanged (it is not a release
  record). Reason: "The release record always shows `requires`".
- **D-53 Lookups.** A deployment running version v of P uses the release of P that is the same version
  as v (D-30) for its requirements. A requirement's package is in the release's ecosystem; it never
  refers to a package of another ecosystem.

### Requires, holds, top-level, via

- **D-54 Edges.** On a deployment, an edge P → Q exists when the deployment runs both P and Q (same
  ecosystem) and the release of the version it runs of P lists Q. The edge exists whether or not the
  requirement holds. A listed package the deployment does not run gives no edge (and that requirement
  does not hold). Reason: "requires" is defined by the listing alone; "holds" is a separate notion.
- **D-55 via.** Top-level = a package the deployment runs with no incoming edge. `via` of an exposure
  on package X = the names of top-level packages T with a path T → ... → X (length 0 when T = X), sorted
  by string order, without repeats. A package on a cycle with no top-level ancestor has `via: []`.
  Computed from the deployment's latest scan (or the scan as of `as_of`), never from plans.
- **D-56 Field position.** Exposure records: `deployment_id, advisory_id, ecosystem, package, version,
  via, opened_day, fix_by, exploited, overdue` (as the spec's example). `via` changes with every scan
  that changes the graph; it never changes the exposure's identity, `opened_day` or `fix_by` (D-6).
  The dashboard is unchanged (it need not show `via`).

### Reading the past

- **D-57 Parsing.** `as_of` is accepted as decimal digits only (ASCII, no sign, no spaces, same text
  rule as `limit`), with a value from 0 to the highest accepted day; an empty value, any other text, a
  value above the highest accepted day, or (D-62) below the import floor is `422 validation_failed`.
- **D-58 Check order.** `GET /exposures`: token, permission, `deployment_id` 404 (D-19), then `limit`,
  `after`, `ecosystem`, then `as_of`. `GET /deployments/{id}`: token, permission, path id 404, then
  `as_of`. `GET /summary`: token, permission, `as_of`. Reason: "checked after `limit` and `after`".
- **D-59 What "end of the day" includes.** Exactly the accepted (200/201) state-changing requests
  with `day <= as_of`, in the order they were accepted: scans, releases, advisories, exploited flags,
  changes, yanks, freezes, tokens, plans. Several on the same day: the state after the last of them.
  `as_of` equal to the highest accepted day answers the current state.
- **D-60 Exposures as of D.** Exactly the exposures open at the end of day D, each with the
  `opened_day` and `fix_by` of that exposure instance (D-6), the `version` and `via` from the
  deployment's latest scan up to D, `exploited` = advisory's `exploited_day <= D`, `overdue` = `D >
  fix_by`. An exposure that opened and closed within D, or opens later, is not shown; one that closed
  after D is shown. `deployment_id`, `ecosystem`, `limit`, `after`, `has_more` and the caller's
  visibility apply as without `as_of`. The deployment's current team decides visibility.
- **D-61 Summary and deployment as of D.** Summary: `day = D`, counts and `risk` from the exposures
  of D-60 with weights on day D (§11) and the criticality in effect on D. Deployment: `criticality`
  and `windows` in effect at the end of D, `packages` (and their text) of its latest scan with day
  `<= D`, `last_scan_day` that scan's day or `null`.
- **D-62 Import floor.** After importing a stage-1 or stage-2 document, every `as_of` below that
  document's highest accepted day is `422` (until the next reset or a stage-3 import). A stage-3
  document carries its full history and its floor, so a stage-3 export/import round-trip answers
  every `as_of` the exporting service answered, identically. After a reset the floor is 0.
- **D-63 Durability and latency.** History is part of the durable state (survives a hard kill and is
  in the stage-3 export). Any `as_of` read answers within 0.5 s at full volume (300 deployments, 600
  advisories, 180 days) with 50 requests in flight.

### Plans

- **D-64 Rule 3 for one deployment.** Let U be all of deployment d's upgrades in the plan (existing
  plus any being added) and S' the packages d runs after U is carried out (scan versions replaced by
  upgrade versions). Rule 3 holds for d when, besides the stage-2 conditions (window, not frozen,
  a package d runs, released, not yanked, strictly newer, at most one upgrade per package, slots), for
  every upgraded package P: every requirement listed by P's new release holds in S' (the required
  package is run, at a version inside the range), and for every package R in S' whose release (its
  new one if R is upgraded) lists P, P's new version is inside that range. Requirements between two
  non-upgraded packages are not checked (they may already be broken). An upgrade whose release requires
  a package d does not run is never allowed.
- **D-65 Rule 4 with sets.** While the plan takes fewer than `slots` slots, there must be no deployment
  d and no non-empty set S of new upgrades of d (packages d runs that have no upgrade of d in the plan)
  such that the plan plus S satisfies rule 3 (D-64, slots counted as D-37, so S may use free joins to
  existing non-plain slots) and some upgrade in S moves a package with an open exposure on d to a version
  outside that advisory's ranges. "Open exposure" = open in the service at the time of the request,
  not already closed by an upgrade in the plan.
- **D-66 Exactness, not heuristics.** The planner must decide rule 4 exactly: the search for a closing
  set must be complete (no node budget that can give up and claim "none"). Bounded size makes this
  feasible: at most 30 packages per deployment, at most 10 requirements per release. A sound and
  complete approach: start from one upgrade that closes the exposure, repeatedly pick a requirement
  that the current set breaks, branch over every allowed version of its not-yet-upgraded side that makes
  it hold, track the minimum slot cost. The engineer may choose another method if it is exact.
- **D-67 Slot cost of a set.** For rule 4 the cost of S is the number of new slots plan + S takes
  beyond the plan (plain upgrades one each; a non-plain upgrade to a (ecosystem, package, same version)
  already in the plan or already in S is free). S fits when plan slots + cost <= `slots`.
- **D-68 Deterministic plans.** For a given state and request the plan is the same (export then import,
  replay after hard kill), upgrades in the order chosen, versions named as released.
- **D-69 Latency.** A plan answers within 0.5 s at full volume under every profile, including the
  rule-4 search on every windowed, unfrozen deployment.

### Imports

- **D-70 Stage-2 document.** "A document exported by the stage-2 service" is what `GET /_test/export`
  of our frozen `stage-2/` service (commit `dc78c437cb97633d29477d9bdbffd661ce9a99f4`) returns, verified
  with its own marker and signature exactly as stage 2 verifies it; any other document is `422` and
  changes nothing. On import: every release `requires: []`, every package keeps its ecosystem, yanks,
  freezes, tokens, keys, exposures (with `opened_day`/`fix_by`), plans and the highest day carry over;
  stored responses replay byte-for-byte as stage 2 sent them (release answers without `requires`);
  new requests answer in the stage-3 format; floor as D-62. A stage-3 export has its own marker and
  signs everything stage 3 adds (requires, history, floor), and round-trips exactly (§13).
- **D-71 Stage-1 document.** Stage 2's requirement to accept the frozen stage-1 export continues to
  apply (stage-1 and stage-2 requirements continue); it now also gets `requires: []` on every release
  and the D-62 floor. Reason: stage 3 only adds; nothing withdraws the stage-2 import.

### Starting policy (for the baseline only)

- **D-72 Reading of the policy.** The baseline implements, per plan: (a) list each open exposure on a
  windowed, unfrozen deployment that some released, non-yanked version newer than the one it runs
  would close; rank by weight on the plan's day (highest first), then `deployment_id`, then
  `advisory_id`. (b) A walk goes through the whole list in order; for each exposure whose (deployment,
  package) has no upgrade yet, add one upgrade to the oldest version that closes it and that rule 3
  (D-64, slots included) allows added alone to the current plan; pass over it when there is none. (c)
  If the walk added at least one upgrade, walk again from the top. (d) If a walk added nothing, take
  the first exposure on the list (whose package has no upgrade on that deployment) for which a set of
  upgrades of its deployment that rule 3 allows added together would close it; add the set with the
  fewest upgrades (ties: the oldest version for the exposure's package, then for the other packages
  in package order the oldest versions) and go to (b). (e) Stop when (d) finds none. Upgrades name the
  release as released. This is our reading for measurement only; the graders' baseline may differ.

## 4. Acceptance evidence for the correctness delivery

1. Provided check, isolated mode, stage 3, shows `claimed stage: 3` (inspector, on the delivered
   commit, clean tree).
2. Every ledger row has evidence from the inspector's own probes; stage-1 and stage-2 regression
   probes pass (adapted to `requires` and `via`).
3. Hard kill then start: every earlier answer still true, every `as_of` read answers the same, keys
   replay.
4. Stage-2 export (frozen `stage-2/`) imported into stage 3: the quarter continues; replays identical
   bytes; the `as_of` floor holds. Stage-1 import still works.
5. Simulator `world_3`: all 18 quarters of §5 play to the end with no `WorldError`, `audit` passes,
   slowest request under 0.5 s.
6. Rules 3 and 4 (with sets and slots), freezes and yanks hold on every plan of the measured quarters
   (inspector's own model, with its own exact search).
7. Dashboard contract still verified.

Check command (one run at a time on the machine; announce start and end in the room):

    cd /home/geekendzone/repos/starfield-buildathon-2026 && .venv/bin/python -m harness run --track exposure --repo /home/geekendzone/band-work/exposure --stage 3 --mode isolated --out /home/geekendzone/band-work/checks/exposure-<seat>-s3-<n>

`<n>` is new each time; the output directory is never inside the repository.

## 5. Objective measurement

- **Quarters (fixed for every measurement, 18 in all):** for each profile P in `standard`, `shared`,
  `staggered`: seeds 101, 202, 303, 404, 505 with `w.make_quarter(seed, profile=P)` (default sizes),
  and seed 606 with `w.make_quarter(606, profile=P, **w.largest(P))` (full volume, latency).
- **Run:** fresh container per service and per profile set, then (`w = world_3`, stage 3):

      cd /home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test && ../../../.venv/bin/python -c "import held, world_3 as w; q=w.make_quarter(SEED, profile=P); p=w.World(q, w.Http(URL), 3); r=p.play(); w.audit(p); print(r.loss, p.service.slowest)"

- **Baseline:** the inspector's own build of the stage-3 starting policy (`exposure-baseline-3`,
  `review/stage-3/baseline/`, D-72), outside the increment folder.
- **Score:** `held.quarter_score(loss, baseline_loss)` per quarter; each quarter, each profile's mean
  and the overall mean reported. Measured cost: seconds per quarter and slowest request.
- **Target:** correctness delivery: any planner that keeps every rule, no `WorldError`, audit passes,
  slowest under 0.5 s. WO-8+: overall mean score of at least 50 over the 18 quarters, no quarter worse
  than baseline, slowest under 0.5 s. Each later delivery must not worsen the overall mean loss of the
  last accepted one, nor any profile's mean by more than 2 %.

## 6. Planner direction (not requirements)

- Requirements turn single upgrades into bundles: an exposure on a library may only close when its
  clients move too. Value a bundle (set) by the weight it removes over its slot cost.
- Non-plain bundles share slots across deployments: the same (package, version) set on many windowed
  deployments costs the same slots as on one. Value a bundle as a group across deployments.
- Never take a set that rule 3 refuses; prefer sets that leave requirements holding so later plans stay
  open.
- Use only what the service has been told; tune on the 18 quarters plus seeds of your own, never on
  provided check data.

## 7. Machine rules

- Containers, networks, images prefixed `exposure-`. Engineer: ports 18080-18089, names
  `exposure-eng-*`; inspector: ports 18090-18099, names `exposure-insp-*`, `exposure-baseline-3`.
  Remove them when done; nothing left running at the final report.
- One check run (harness or simulator measurement) at a time; announce start and end in the room.

## 8. Freeze rule

- **D-73 Freeze after objective work.** When the correctness delivery is accepted, `stage-3/` is not
  frozen yet: WO-8 improves the planner inside it (confined to the planner and what it reads). The
  folder freezes at the last accepted commit; a rejected objective delivery is reverted by the
  engineer with a new commit, never by rewriting history.

## 9. WO-8: planner objective (opened after delivery 1 was accepted)

- **D-74 Correctness accepted, one objective round.** Delivery 1
  (`c91a37224d49985b50b3a675b768b79344d44aaa`) was accepted on correctness (verdict
  `review/stage-3/verdict-c91a3722.md`, committed at `4aeebade3acadee88c34ea9df859ca93896fafe8`, no
  findings). `stage-3/` is not frozen yet (D-73). One objective round, WO-8, is opened. The folder
  freezes at the WO-8 commit if it is accepted, else at `c91a3722` (the tree restored by the engineer
  with a new commit that reverts WO-8, never by rewriting history).

Last accepted measurement (delivery 1, 18 quarters of §5): overall mean loss 136,551,774.4, mean score
70.7; profile means standard 134,860,026.5 (62.7), shared 138,472,043.0 (74.7), staggered
136,323,253.8 (74.7); slowest 0.320 s. Baseline-3 means: standard 360,247,475.0, shared 546,744,027.2,
staggered 535,632,873.2. Per quarter: `review/stage-3/objective.md`, `d1-objective.json`.

**Goal:** a lower overall mean loss than delivery 1 on the 18 quarters, every rule kept. The standard
profile scores lowest and is the first place to look.

**Hard constraints** (any breach is a rejection, whatever the loss):
- rules 3 (with requirements, D-64) and 4 (with sets, D-65..D-67), slots (D-37/D-38), freezes (D-35),
  yanks (D-33); the rule-4 decision stays exact (D-66): a plan with free slots is returned only after a
  complete search found no closing set;
- every other answer unchanged: the change is confined to the planner (`stage-3/app/planner.py`,
  `stage-3/app/bundles.py`) and what they need to read, plus their unit tests; no change to records,
  `via`, `as_of`, exposures, summary, idempotency, persistence, import/export, dashboard;
- plans deterministic for a given state and replayed from the log (D-68);
- slowest request under 0.5 s on every 606 quarter (largest) under 2 CPU / 3 GiB, no `WorldError`, audit
  passes on all 18, provided check still `claimed stage: 3`, unit tests (including the brute-force
  ones) pass;
- no quarter worse than baseline-3; overall mean loss lower than delivery 1; no profile mean more than
  2 % worse than delivery 1's.

**Direction** (the engineer chooses and measures; not requirements): value a set by the weight it removes
over its slot cost, and a non-plain set as a group across every windowed, unfrozen deployment that can
take the same (package, version) upgrades; revisit the waiting horizon (`LATER=7`, tuned on world_2) and
the greedy's 300-step cap; prefer sets that leave requirements holding so later days stay open. Use only
what the service has been told; tune on the 18 quarters plus seeds of your own, never on provided check
data. Report losses on the 18 quarters plus at least three seeds per profile nobody tuned on.

Inspector meanwhile: baseline-3 and delivery-1 losses on untuned seeds 4242, 5151, 6060 under all three
profiles (default sizes), so the WO-8 delivery can be compared on quarters nobody tuned on.
