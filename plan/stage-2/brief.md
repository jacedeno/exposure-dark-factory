# Stage 2 brief: ecosystems, yanks, freezes, stage-1 import, dashboard

Repository: `/home/geekendzone/band-work/exposure` (shared). Increment folder: `stage-2/`.
Specification (read-only): `/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/spec/stage-2.md`,
copied verbatim in `plan/stage-2/spec-stage-2.md`; it builds on stage 1 (`plan/stage-1/spec-stage-1.md`),
whose requirements continue to apply except where stage 2 changes them. These two files are the only
sources of requirements. Do not open later stages' specifications or simulators (`world_3.py`,
`world_4.py`, `spec/stage-3.md`, ...), and never read the check sources (`test/stage_*`) to learn
expected values. Stage 1 decisions D-1..D-22 (`plan/stage-1/brief.md`) continue to apply to
stage 2 unless a decision below changes them (D-21/D-22 apply with `stage-2/` in place of `stage-1/`).

## 1. The requirements in my words

Everything of stage 1, plus:

1. **Ecosystems.** Every package is (ecosystem, name), ecosystem one of `plain`, `wren`, `heron`,
   `crane`; `ecosystem` is optional on a release, an advisory, each scan `packages` entry and a yank,
   default `plain`, any other value `422`. Every record that names a package carries `ecosystem`
   beside it: release, advisory, deployment `packages` entries, exposures, plan upgrades, yanks.
   Deployment `packages` sorted by ecosystem then package name (string order). `GET /exposures`
   takes optional `ecosystem` (any other value `422`).
2. **Versions per ecosystem** (syntax and order as the spec writes them for plain, wren, heron,
   crane); longer than 64 characters `422`; range bounds in the advisory's ecosystem. "Same
   version" = neither older than the other; every comparison and every "released version" rule uses
   it. Records keep the text the request gave (release as released, ranges as published, deployment
   packages and exposure version as the latest scan wrote them, upgrade as the plan wrote it).
3. **Slots.** In a plan, upgrades of one wren/heron/crane package to the same version share one slot,
   whatever the number of deployments; each plain upgrade takes its own slot. Rules 3 and 4 count
   slots.
4. **Yanks.** `POST /yanks` (feed, Idempotency-Key) → `200 {"yank": {...}}` naming the release as
   released; unreleased `409 unknown_release`, already yanked `409 already_yanked`. Plans never upgrade
   to a yanked release from then on; scans may still report it.
5. **Freezes.** `POST /freezes` (team for own deployments, ops; Idempotency-Key) → `201 {"freeze": {...}}`;
   `from >= day`, `until >= from`; unknown or other team's deployment `404`. A frozen deployment
   gets no upgrade in a plan for a day within any of its freezes.
6. **Stage-1 import.** `POST /_test/import` also accepts a document exported by our stage-1 service
   (`stage-1/` at the frozen commit); every package becomes `plain`; the quarter continues; responses
   completed before the export replay exactly as they were.
7. **Dashboard.** `GET /dashboard`, no token, self-contained page (nothing loaded from another host)
   with the `data-testid` contract of the spec.
8. **Starting policy (stage 2).** §14 with ecosystems, slot counting, frozen deployments and yanked
   releases excluded; the version is the oldest closer that keeps the plan within `slots` slots;
   exposures no such version closes are passed over and the walk continues to the end of the list.
   This is the baseline of the objective, not a requirement on our planner.
9. **Objective.** Loss (§11) over simulated quarters with `world_2.py`; score
   `quarter_score(loss, start_loss)` against the stage-2 starting policy. A quarter scores zero on any
   rule break, any answer after 1 s, or any record differing from what the service was told.

## 2. Work orders

Engineer (`stage-2/`):

- **WO-1 Copy.** `stage-2/` starts as a copy of `stage-1/` at the frozen commit
  (`9c7d37c6890c016336d9724c5f85c0853ef2aa8f`, no `__pycache__`). Update every document in the copy
  (RUN.md, docstrings that name the stage, image/container names `exposure-stage-2`) so none
  describes stage 1. Commit the copy as its own commit before changing behaviour.
- **WO-2 Ecosystems and versions.** Ecosystem field on every input and record (D-23..D-27), version
  parsing and ordering per ecosystem (D-28..D-31), "same version" everywhere (release uniqueness,
  scan release lookup, ranges, exposures, plan rules), `ecosystem` filter on `GET /exposures`.
  Unit tests for each ecosystem's syntax and order, including the spec's examples.
- **WO-3 Yanks and freezes.** `POST /yanks`, `POST /freezes` (D-32..D-36), durable, idempotent,
  in export/import.
- **WO-4 Slots and the planner.** Slot counting (D-37..D-39) in rules 3 and 4; planner excludes
  frozen deployments and yanked releases. Port the stage-1 planner (gain-based) to slots: it must
  keep rules 3 and 4 as counted in slots. The objective is opened as WO-7 after correctness.
- **WO-5 Stage-1 import.** Accept the export document of the frozen `stage-1/` service (D-40).
- **WO-6 Dashboard.** `GET /dashboard` per D-41..D-46.
- Deliver WO-1..WO-6 together as the correctness delivery (one full commit hash, clean tree, D-22).
- **WO-7+ Objective.** Opened after the correctness delivery is accepted (§6 below).

Inspector (`review/stage-2/`):

- **IO-1** Requirement ledger for stage 2 (new rows for every stage-2 requirement and decision; carry
  the stage-1 rows forward as regression rows).
- **IO-2** Probes: each ecosystem's syntax (valid/invalid, 64-char limit, leading zeros), order and
  "same version" (spec examples and your own tables built from the spec text), records keeping the
  written text, deployment package order, exposures `ecosystem` filter, yanks, freezes (check order,
  404s, 422s), slot counting in rules 3 and 4, stage-1 export → stage-2 import (using the frozen
  `stage-1/` service built from a clean clone) with replays byte-identical, dashboard contract
  (a real browser if one is available on the machine, else parsing the served page and driving its
  script's requests), plus the stage-1 regression probes.
- **IO-3** Stage-2 baseline service built from the spec's "A starting policy" text (not from the
  engineer's code) under `review/stage-2/baseline/`, image `exposure-baseline-2`; measurement script
  for §5 on `world_2`; baseline losses in `review/stage-2/objective.md` before the first delivery.
- **IO-4** Verdict per delivery (`review/stage-2/verdict-<short-hash>.md`), provided check in isolated
  mode on the delivered commit, objective runs for every delivery.

## 3. Decisions

### Ecosystems and records

- **D-23 The ecosystem field.** Optional on `POST /releases`, `POST /advisories`, each entry of a
  scan's `packages`, `POST /yanks`. When present it must be a JSON string equal to one of the four
  names; anything else (including `null`, `""`, `"Plain"`) is `422 validation_failed`. Absent means
  `plain`. Reason: the spec names the four values and says any other value is 422; `null` is a wrong
  type.
- **D-24 Records always carry ecosystem.** Every record that names a package carries `"ecosystem"`
  even when it is `plain` and the request omitted it: release, advisory, deployment `packages`
  entries, exposure, plan upgrade, yank. Key placed before `"package"` as in the spec's examples.
  No other field is added to any stage-1 record. Reason: "Every record that names a package carries
  its ecosystem beside it."
- **D-25 Package identity.** (ecosystem, name) everywhere: releases, advisories, scans (a scan listing
  the same (ecosystem, name) twice is `422`, the same name in two ecosystems is fine), exposures,
  plans ("at most one upgrade per deployment and package" is per (ecosystem, name)).
- **D-26 Order.** Deployment `packages`: ecosystem string, then package name string. Exposure lists
  keep (deployment_id, advisory_id) order. Plan upgrades in the order the planner chose them.
- **D-27 `GET /exposures?ecosystem=`.** Optional; one of the four names, else `422` (an empty value
  `ecosystem=` is also `422`). Validated together with `limit` and `after`, after the
  `deployment_id` 404 check (D-19). Filters the open exposures before paging; `after` and `limit`
  apply to the filtered list.

### Versions

- **D-28 Syntax.** Exactly the spec's grammars, full-string match, no surrounding whitespace.
  Length over 64 characters is `422` in every ecosystem. A "number" (plain, wren MAJOR/MINOR/PATCH and
  numeric pre-release identifiers, heron epoch/release/suffix numbers, crane epoch) is `0` or a
  non-zero digit followed by at most 8 digits. Crane digit runs inside upstream/revision allow
  leading zeros, at most 9 digits per run. Crane: upstream starts with a digit and uses
  `[0-9A-Za-z.+~]`; an optional single `-revision` with the same charset (non-empty); epoch then `:`.
  Wren build identifiers allow leading zeros. A version field must be a JSON string, else `422`.
- **D-29 Order.** Exactly the spec's rules. Wren: build metadata ignored; heron: release padded with
  zeros, suffix `.dev < a < b < rc < none < .post`, then suffix number; crane: epoch, upstream,
  revision (missing revision = `0`), alternating non-digit/digit runs, `~ < end < letters (code
  point) < . < +`, digit runs as numbers (empty = 0). Plain as §3.
- **D-30 Same version.** Two texts are the same version when neither is older. Consequences:
  releasing a same version under another text is `409 already_released`; a scan's or yank's version
  is looked up by sameness among the releases; a range's `introduced` must be strictly older than its
  `fixed` (same version is `422`); "newer than the one it runs" is strictly newer in the order.
- **D-31 Text kept.** Release text as released; advisory ranges as published; deployment `packages`
  and exposure `version` as the latest scan wrote them (a later scan that writes the same version
  differently changes the text but not the exposure's identity, `opened_day` or `fix_by`, D-6);
  plan upgrades and yank answers name the release text as released.

### Yanks and freezes

- **D-32 Yank request.** Body exactly `package`, `version`, `day`, optional `ecosystem`; other fields
  `422`. Feed only (others `403`). Idempotency-Key required (§12 rules). Check order: token,
  permission, body, key, stale_time, then state: no release with the same version of that package in
  that ecosystem `409 unknown_release`, already yanked `409 already_yanked`. Success `200
  {"yank": {"ecosystem", "package", "version" (as released), "day"}}`. A yank raises the highest day
  like any accepted request.
- **D-33 Yank effect.** Every plan asked after the yank is accepted excludes the yanked release from
  targets (plans are made on a day ≥ the yank's day anyway). Plans already made are unchanged.
  Scans may report the yanked release; exposures on it are computed as before. There is no read
  endpoint for releases or yanks; no stage-1 record changes.
- **D-34 Freeze request.** Body exactly `deployment_id` (string), `from`, `until`, `day` (integers);
  other fields `422`. `from < day` or `until < from` is `422` (body validation, before the key and
  stale_time). Team and ops may call; feed and scanner `403`. The `deployment_id` is a body reference,
  so (D-2) unknown or another team's (to a team) is `404 not_found` at the state step, after the key
  and stale_time; it is recorded under the key like other state refusals (D-3). Success `201
  {"freeze": {"deployment_id", "from", "until", "day"}}`.
- **D-35 Freeze effect.** A deployment is frozen on day `d` if any accepted freeze has `from ≤ d ≤
  until`. A plan for day `d` has no upgrade of a deployment frozen on `d`. Overlapping freezes are
  allowed. The deployment record does not change. Plans already made are unchanged.
- **D-36 Keys.** Yanks and freezes join §12's list: missing/invalid `Idempotency-Key` is `422`, keys
  per caller, durable, replayed after restart and after import; both are in the export.

### Plans and slots

- **D-37 Slot count.** The slots a plan takes = number of plain upgrades + number of distinct
  (ecosystem, package, same version) among non-plain upgrades. A plan's slot count is at most
  `slots`; at most one upgrade per (deployment, ecosystem, package).
- **D-38 Rule 4 in slots.** If the plan takes fewer than `slots` slots, then no further upgrade
  allowed by rule 3 (windowed, not frozen on the day, a package the deployment runs, to a released
  non-yanked strictly newer version, no upgrade yet for that (deployment, package)) would close an
  open exposure. When the plan takes exactly `slots` slots, rule 4 is satisfied even if a further
  upgrade could join an existing slot for free; joining free upgrades is allowed and encouraged
  where it lowers loss.
- **D-39 Closing.** An upgrade closes an exposure when the advisory's ranges do not contain the
  upgrade's version in the advisory's ecosystem order. Only exposures of the same (ecosystem,
  package) are concerned.

### Stage-1 import

- **D-40 Which document.** "A document exported by the stage-1 service" is what `GET /_test/export`
  of our frozen `stage-1/` service (commit `9c7d37c6890c016336d9724c5f85c0853ef2aa8f`) returns. Its
  signature (stage-1 key and format marker) is verified exactly as stage 1 does; any other
  document (tampered, unsigned) is `422` and changes nothing. On import every package, release,
  advisory, scan entry and plan upgrade is `plain`; highest day, tokens, keys, exposures (with their
  `opened_day`/`fix_by`) and plans carry over. Stored responses replay byte-for-byte as stage 1 sent
  them (without `ecosystem`). New requests after the import answer in the stage-2 format. A stage-2
  export keeps its own format marker and signs everything stage 2 adds (yanks, freezes); a stage-2
  document must round-trip exactly as in stage 1 (§13).

### Dashboard

- **D-41 Serving.** `GET /dashboard` returns `200`, `Content-Type: text/html; charset=utf-8`, one
  self-contained HTML document with inline CSS and inline JavaScript; no external URL anywhere (no
  CDN, fonts, images from other hosts). No token needed. Rendering is client-side by calling the
  service's own API with `Authorization: Bearer <token>` on relative URLs.
- **D-42 Controls.** `dashboard-token` (`<input>`), `dashboard-open` and `dashboard-refresh`
  (`<button>`), and `exposures-ecosystem` (`<select>` with exactly five `<option>`s whose values are
  `""`, `plain`, `wren`, `heron`, `crane` in that order) are always visible. Changing the select
  re-reads the exposures with the token in the input and shows the matching rows (if the fleet is
  not shown yet, it reads as `dashboard-open` would).
- **D-43 Open/refresh.** Both read with the token currently in `dashboard-token` (the page never clears
  the input) and the current select value: first `GET /summary`, then
  `GET /exposures?limit=50[&ecosystem=<value>]`. If any read is not `200` (401 unknown token, 403 a
  known non-ops token, or any other failure), the page shows `dashboard-error` with a readable
  message and removes or hides every `summary-*` and `exposure-*` element and the rows of
  `exposures`. On success it hides `dashboard-error`. Ignore responses of superseded reads (the
  latest click wins).
- **D-44 Fleet elements.** Before a successful open no `summary-*` or `exposure-*` element is
  visible (simplest: not in the DOM). After it: the five `summary-*` elements, each text a plain
  decimal integer (no separators). `exposures` is a container whose element children are exactly the
  rows (e.g. `<tbody data-testid="exposures">` with one `<tr>` per exposure; headers outside it),
  the first 50 exposures of `GET /exposures` in the chosen ecosystem in that order, each row
  `data-testid="exposure-{deployment_id}/{advisory_id}"` with children `...-package` (text
  `"<ecosystem> <package>"`), `...-version` (the exposure's `version` text), `...-due` (`fix_by`
  decimal), `...-state` (`exploited` if exploited, else `overdue` if overdue, else `open`). An empty
  list shows the container with no row children.
- **D-45 Text.** Element text is exactly the value, no extra whitespace or labels inside the
  testid element (labels go in sibling elements). Insert values with `textContent`, never
  `innerHTML` (ids and versions are data).
- **D-46 Latency.** The page is static (built once) and served within the 1 s limit; it adds no load
  to other endpoints.

### Rulings during the increment

- **D-47 Malformed freeze `deployment_id`.** A `deployment_id` in a freeze body that is not a string
  matching the id pattern of §3 is `422 validation_failed` at the body step (as `team_id` in
  `POST /tokens`); a well-formed id that is unknown, or another team's to a team, is `404` at the
  state step (D-34). Reason: §4 makes a value out of range a validation failure; a malformed id
  cannot name any deployment. (Engineer's question (a) on delivery 308b8dc6.)
- **D-48 Changing the ecosystem select.** It re-reads both `/summary` and `/exposures` exactly as
  `dashboard-open` does, with the token in the input. Reason: one read path keeps summary and rows
  from the same moment and makes a non-ops token show the error on any read. (Question (b).)

## 4. Acceptance evidence for the correctness delivery

1. Provided check, isolated mode, stage 2, shows `claimed stage: 2` (inspector, on the delivered
   commit, clean tree).
2. Every ledger row has evidence from the inspector's own probes; stage-1 regression probes pass
   (adapted to the `ecosystem` field in records).
3. Hard kill then start: every earlier answer (including yanks, freezes) still true, keys replay.
4. Stage-1 export (frozen `stage-1/` service) imported into stage 2: the quarter continues; replays
   identical bytes.
5. Simulator `world_2`: every fixed seed plays to the end with no `WorldError`, `audit` passes,
   slowest request under 0.5 s on the full-volume seed.
6. Rules 3 and 4 (slots), freezes and yanks hold on every plan of the measured quarters (inspector's
   own model).
7. Dashboard contract verified.

Check command (one run at a time on the machine; announce start and end in the room):

    cd /home/geekendzone/repos/starfield-buildathon-2026 && .venv/bin/python -m harness run --track exposure --repo /home/geekendzone/band-work/exposure --stage 2 --mode isolated --out /home/geekendzone/band-work/checks/exposure-<seat>-s2-<n>

`<n>` is new each time; the output directory is never inside the repository.

## 5. Objective measurement

- **Seeds (fixed for every measurement):** 101, 202, 303, 404, 505 with `w.make_quarter(seed)`
  default sizes; plus 606 with `w.make_quarter(606, **w.largest())` (full volume, latency).
- **Run:** fresh container per service and per seed set, then (`w = world_2`, stage 2):

      cd /home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test && ../../../.venv/bin/python -c "import held, world_2 as w; q=w.make_quarter(SEED); p=w.World(q, w.Http(URL), 2); r=p.play(); w.audit(p); print(r.loss, p.service.slowest)"

- **Baseline:** the inspector's own build of the stage-2 "A starting policy" (`exposure-baseline-2`),
  under `review/stage-2/baseline/`, outside the increment folder.
- **Score:** `held.quarter_score(loss, baseline_loss)` per seed; each seed and the mean reported.
- **Target:** correctness delivery: any planner that keeps every rule (it need not equal the
  baseline; the stage-1 gain planner ported to slots is expected to beat it). WO-7+: mean score of at
  least 40 over the six seeds, no seed worse than baseline, slowest request under 0.5 s, no
  `WorldError`, audit passes. Each later delivery must not worsen the mean loss of the last accepted
  one.

## 6. Planner direction for WO-7+ (not requirements)

- Slot sharing is the new lever: one slot upgrades a wren/heron/crane package to one version on
  every windowed, unfrozen deployment that runs it. Value a slot as a group (ecosystem, package,
  target version) and sum the weight it removes over all deployments it can serve; plain upgrades
  stay per deployment.
- Once slots are full, add every free upgrade that joins an existing slot and lowers weight (never
  opens more than it closes).
- Choose the group's version to close the most weight across its deployments (never a yanked one);
  among equals prefer the newest.
- Use only what the service has been told; tune on the six seeds plus others of your own, never on
  provided check data.

## 7. Machine rules

- Containers, networks, images prefixed `exposure-`. Engineer: ports 18080-18089, names
  `exposure-eng-*`; inspector: ports 18090-18099, names `exposure-insp-*`, `exposure-baseline-2`.
  Remove them when done; nothing left running at the final report.
- One check run (harness or simulator measurement) at a time; announce start and end in the room.

## 8. WO-7: planner objective (opened after delivery 1 was accepted)

- **D-49 Freeze after objective work.** Delivery 1 (`308b8dc60e6164f906d4389bf6b99a2e448bd467`) was
  accepted on correctness (verdict `7cd38274407314b63d80b32ac643115825029e89`, no findings, mean
  score 54.7). `stage-2/` is not frozen yet: WO-7 improves the planner inside it. One objective round
  is opened. The folder freezes at the WO-7 commit if it is accepted, else at `308b8dc6` (the tree is
  then restored by the engineer with a new commit that reverts WO-7, never by rewriting history).

Last accepted measurement (delivery 1): 101=27,207,079; 202=18,494,844; 303=19,241,291;
404=23,035,235; 505=36,283,746; 606=86,928,066; mean loss 35,198,376.8, mean score 54.7.
Baseline-2: 101=53,325,461; 202=37,814,165; 303=53,085,544; 404=64,691,534; 505=64,231,227;
606=198,845,823.

**Goal:** a lower mean loss than delivery 1 on the six fixed seeds, every rule kept.

**Hard constraints** (any breach is a rejection, whatever the loss):
- rules 3 and 4 counted in slots (D-37, D-38), freezes (D-35), yanks (D-33): only windowed, unfrozen
  deployments, only packages they run, only released, non-yanked, strictly newer versions, at most
  one upgrade per (deployment, ecosystem, package), at most `slots` slots, and while the plan takes
  fewer than `slots` slots no further allowed upgrade closes an open exposure;
- every other answer unchanged: the change is confined to the planner (`stage-2/app/planner.py`) and
  what it needs to read; no change to records, exposures, summary, idempotency, persistence,
  import/export, dashboard;
- the plan is deterministic for a given state and replays from the log;
- slowest request under 0.5 s on seed 606 at full volume, no `WorldError`, audit passes, provided
  check still `claimed stage: 2`, unit tests pass;
- no seed worse than baseline-2; mean loss lower than delivery 1.

**Direction** (the engineer chooses and measures; not requirements): value a non-plain slot as a
group (ecosystem, package, target version) and sum the weight it removes across every windowed,
unfrozen deployment that runs the package; choose the group's version that removes the most weight
(newest among equals); fill free joins to existing slots; compare a group's gain with plain
upgrades' gains per slot. Use only what the service has been told; tune on the six seeds plus seeds of
your own, never on provided check data. Report losses on the six seeds plus at least three seeds
nobody tuned on.
