# Stage 1 brief: Exposure service

Repository: `/home/geekendzone/band-work/exposure` (shared). Increment folder: `stage-1/`.
The specification is copied verbatim, read-only, in `plan/stage-1/spec-stage-1.md`. It is the
only source of requirements. Do not open later stages' specifications or simulators, and do not
read the check sources (`challenges/exposure/test/stage_*`) to learn expected values.

## 1. The requirements in my words

An HTTP service (any language, in `stage-1/` with a `Dockerfile` and a `RUN.md`) that:

- holds teams, deployments and tokens set by `POST /_test/reset`; authenticates four kinds of
  caller (feed, scanner, team, ops) by bearer token, with `POST /tokens` replacing a caller's token;
- records releases and advisories from the feed, exploit flags, scans from the scanner (a scan
  replaces everything a deployment runs) and ops' criticality/windows changes;
- derives exposures (deployment runs the advisory's package at a version inside a range), with
  `opened_day`, `fix_by` by severity band, `exploited`, `overdue`; lists them paged;
- answers `GET /summary` (counts and risk = sum of weights) and `GET /deployments/{id}`,
  `GET /advisories/{id}`;
- makes one plan per day (`POST /plans`) that obeys rules 3 and 4 of §1, chosen to minimise the
  quarter's loss (§11);
- takes `day` from every state-changing request, refuses stale days (`409 stale_time`);
- honours `Idempotency-Key` on every POST of §12, durably, across restarts;
- survives a hard kill: every response sent stays true after restart;
- exports and imports its whole state (`/_test/export`, `/_test/import`);
- runs on 2 vCPU / 3 GiB, no outbound network at run time, healthy within 60 s, answers every
  request within 1 s (10 s for reset/import) with up to 50 requests in flight, at the full data
  volume of §2 (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories,
  30 packages per deployment, 180 days).

## 2. Work orders

Engineer (`stage-1/`):

- **WO-1 Skeleton and delivery.** Dockerfile (dependencies fetched at build only), `RUN.md` with one
  command that builds and starts from a clean checkout (image and container names start with
  `exposure-`), service reads `PORT`, `GET /health`, error envelope, request check order (§4),
  reset with full validation, auth and the caller table (§5), `POST /tokens`.
- **WO-2 Domain.** Versions, ranges, names, ids (§3); releases (§6); advisories and exploited
  (§7); scans, changes, deployment record (§8); exposures and their list with paging (§9);
  summary and weights (§11); stale_time.
- **WO-3 Retries and durability.** Idempotency (§12) with caller scope, replay of refusals,
  key reuse; durable state written before each response is sent, so a `kill -9` loses nothing that
  was answered; restart replays it within the 60 s budget.
- **WO-4 State transfer.** `/_test/export` and `/_test/import` (§13), see D-14.
- **WO-5 Plans, starting policy.** `POST /plans` implementing §14's starting policy exactly, in its
  own module (the planner), honouring rules 3 and 4. Deliver WO-1..WO-5 together as the
  correctness delivery.
- **WO-6+ Objective.** After the correctness delivery is accepted: planner improvements, each its
  own commit and delivery, each with measured loss on the fixed seeds (§5 below). Opened by the
  director after acceptance; ideas in §6.

Inspector (`review/stage-1/`):

- **IO-1** Requirement ledger from this brief and the spec, one row per requirement, with the probe
  that checks it.
- **IO-2** Probes for every requirement, especially the ones the sample checks do not cover: check
  order, every error code, idempotency edge cases, paging, hard-kill restart, export/import
  round-trip and tampered import, 50 concurrent requests, latency at full volume.
- **IO-3** Baseline service built by the inspector from §14's text (not from the engineer's
  code) under `review/stage-1/baseline/`, image `exposure-baseline`, and the measurement script
  for §5 below. Record baseline losses in `review/stage-1/objective.md` before the first delivery.
- **IO-4** Verdict per delivery (`review/stage-1/verdict-<short-hash>.md`), provided check run in
  isolated mode, objective runs for every delivery from WO-5 on.

## 3. Decisions

- **D-1 Tokens body.** `POST /tokens` body is `{"token": str, "day": int}` plus exactly one of
  `"role"` (value `"feed"` or `"scanner"`) or `"team_id"`. Both, neither, another role value
  (including `"ops"`) or any other field: `422`. Answer `200 {"token": {"role": "feed", "day": d}}`
  or `{"token": {"team_id": "t1", "day": d}}`; never the token. The token must be a non-empty
  string. Reason: the spec's sentence names the feed, the scanner or a team as the callers ops
  re-keys, and its example answer echoes the caller and the day.
- **D-2 What is "path" vs "state".** Ids in the URL path are checked at the path step (404).
  Things a body references (the team of `POST /tokens`, the release of a scan) are "state the
  request needs" and are checked after `stale_time`: unknown team `404 not_found`, unreleased
  version `409 unknown_release`, taken token `409 token_taken`, duplicate release/advisory,
  already exploited, already planned. Reason: §4 lists path ids before the body and the state last.
- **D-3 Which responses a key records.** The key step comes after token, permission, path ids
  and body (§4). Responses decided before it (401, 403, 404 path, 422) do not record the key.
  Every response decided at or after it (stale_time, the state refusals, 200/201) is recorded
  under (caller, key) with its path and body and replayed byte-for-byte (status and JSON body)
  on a repeat. Missing or invalid header (empty or over 200 characters) is `422`.
- **D-4 "Same body".** Bodies compare as parsed JSON values (object key order and whitespace do not
  matter; `1` and `1.0` differ). Same key, different body or path: `409 idempotency_key_reuse`
  (itself not recorded). Keys scoped per caller (feed, scanner, ops, each team), kept across new
  tokens; a retry with the caller's retired token is `401` (token step first).
- **D-5 Integers.** An integer field must be a JSON integer: booleans, floats (`3.0`), strings
  are `422`. Ranges as in the spec; `day` has no upper bound.
- **D-6 Exposure identity.** An exposure is (deployment, advisory) while rule 2 holds
  continuously. A scan that moves the deployment to another version still inside a range keeps
  the same exposure (same `opened_day` and `fix_by`) and its `version` shows the new running
  version. If rule 2 stops holding, the exposure closes; if it holds again later, a new one opens
  with the new day. Opening through publication uses the advisory's `day`; through a scan, the
  scan's `day`.
- **D-7 Overdue/exploited.** `overdue` = highest accepted day > `fix_by` (global highest day).
  `exploited` = advisory has an `exploited_day`. Weight uses the criticality in effect and
  `exploited_day <= d`, `d > fix_by`. Summary is computed at the highest accepted day.
- **D-8 Exposure list query.** `limit` must be an integer text 1..500 (else 422). `after` must be
  exactly two strings that each match the id pattern joined by one `/` (else 422); the ids need not
  exist. `deployment_id` unknown (or another team's, to a team) is 404. Unknown query parameters
  are ignored. `has_more` is true exactly when more rows follow the page.
- **D-9 Caller matrix.** Feed: POST releases, advisories, exploited. Scanner: POST scans. Team:
  GET own deployments and exposures (another team's deployment 404). Ops: POST plans, changes,
  tokens; GET deployments, exposures, advisories, summary. Anything else from a known token is
  `403`, decided before path ids, except a team asking for another team's deployment (404).
- **D-10 Reset.** Validated fully before anything changes: field set exact, ids match the id
  pattern, all ids unique per kind, all tokens (teams + three roles) unique non-empty strings,
  criticality 1..5, windows non-empty distinct 0..6, every deployment's team listed. Empty lists
  are allowed. Reset also clears idempotency records, plans, scans, releases, advisories and the
  highest day (0).
- **D-11 Day arithmetic.** A state-changing request with `day` equal to the highest accepted day
  is accepted; lower is `409 stale_time`. A change's new values apply from its day on (the record
  and all later plans and weights use them); fix-by days of open exposures never move.
- **D-12 Scans.** Scan of the same deployment twice on the same day: the later one wins. A scan
  that repeats what already runs is still a scan (updates `last_scan_day`). Versions in a scan must
  be valid versions (else 422) and released (else 409 unknown_release).
- **D-13 Durability.** A state-changing response (and its idempotency record) is on disk with
  fsync before the response is sent. State lives in a directory inside the container (e.g.
  `/data`), which survives a container restart. No dependence on graceful shutdown.
- **D-14 Export/import.** The export is a JSON document with a format marker and an HMAC-SHA256
  over its canonical content, keyed with a constant built into the service. Import validates the
  marker, the signature and the structure before replacing anything; anything else is `422` and
  changes nothing. Import restores everything, including idempotency records and the highest day,
  and is durable like any other change.
- **D-15 Plans.** A plan uses what the service has been told at the time of the request: the
  latest scans, the releases published, the windows and criticality in effect on the plan's day.
  Upgrades are listed in the order the planner chose them. A plan for a day with a plan already is
  `409 already_planned` (after stale_time). `slots: 0` gives an empty plan. Rule 4 is checked
  against "further" upgrades only: a (deployment, package) already in the plan does not count.
- **D-16 Ties and ordering.** Wherever names or ids give an order, plain string comparison by code
  point. `packages` in a deployment record in package-name order.
- **D-17 Concurrency.** State changes are serialised (one at a time); reads may run concurrently
  but must see a consistent state. With 50 in flight, every answer within 1 s.
- **D-18 Health.** `GET /health` answers `200` (body `{"status": "ok"}`) only once state has been
  loaded.
- **D-19 Exposure query order.** On `GET /exposures` the `deployment_id` query parameter names a
  resource, so it is checked like a path id: unknown (or not matching the id pattern, or another
  team's, to a team) is `404` before `limit`/`after` are validated (`422`). Reason: §4 checks ids
  before the request's other input; a query id plays the role of a path id here.
- **D-20 Unknown routes.** An unknown path is `404 not_found`; a known path with a method it does
  not take is `405 method_not_allowed` (error envelope). Reason: the spec names neither; both are
  standard and no rule depends on them.
- **D-21 Freeze after objective work.** Delivery 1 (3a428302eea22f9ad4f44d843295059fbda272b8) was
  accepted on correctness (verdict 8bb6ae3d47a80e23d275c3e36f74e3c32548a512). `stage-1/` is not
  frozen yet: WO-6 improves the planner inside it. The folder freezes when the last objective
  delivery is accepted, or stays at the last accepted commit if a later one is rejected.
- **D-22 Clean tree at delivery.** The harness builds the repository working tree, not a commit.
  At every delivery the engineer leaves no uncommitted changes in `stage-1/` of the shared
  repository (work in progress lives in a separate clone or worktree outside the repository).
  The inspector reviews from clean clones of the delivered commit only.

## 4. Acceptance evidence for the correctness delivery

1. Provided check, isolated mode, shows `claimed stage: 1` (inspector runs it on the delivered
   commit, clean checkout, via the check command below).
2. Every ledger row has evidence from the inspector's own probes.
3. Hard kill (`docker kill`) then `docker start`: every earlier answer still true, idempotent
   repeats still replayed.
4. Simulator: all five fixed seeds play to the end with no `WorldError` and `audit` passes, and
   the full-volume quarter (seed 606, `largest()` sizes) plays with the slowest request under
   0.5 s.
5. Loss on the five seeds equal (within simulator determinism) to the inspector's baseline: the
   correctness delivery implements §14 exactly.

Check command (one run at a time on the machine; announce start and end in the room):

    cd /home/geekendzone/repos/starfield-buildathon-2026 && .venv/bin/python -m harness run --track exposure --repo /home/geekendzone/band-work/exposure --stage 1 --mode isolated --out /home/geekendzone/band-work/checks/exposure-<seat>-<n>

`<n>` is new each time; the output directory never lives inside the repository.

## 5. Objective measurement

- **Seeds (fixed for every measurement):** 101, 202, 303, 404, 505 with `make_quarter(seed)`
  default sizes; plus 606 with `make_quarter(606, **w.largest())` for latency and loss at full
  volume.
- **Run:** fresh container per service, then

      cd /home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test && ../../../.venv/bin/python -c "import held, world_1 as w; q=w.make_quarter(SEED); p=w.World(q, w.Http(URL), 1); r=p.play(); w.audit(p); print(r.loss, p.service.slowest)"

- **Baseline:** the inspector's own build of §14's starting policy (`exposure-baseline`).
- **Score:** `held.quarter_score(loss, baseline_loss)` per seed; report each and the mean.
- **Target:** mean score of at least 30 over the six seeds, no seed worse than baseline, slowest
  request under 0.5 s, every quarter without `WorldError`. Each WO-6+ delivery must not worsen
  the mean loss of the last accepted delivery.

## 6. Planner ideas for WO-6+ (not requirements)

The planner must keep rules 3 and 4 (if any upgrade that would close an open exposure remains,
fill every slot). Within that, it chooses which upgrades and to which version:

- choose per (deployment, package) the target version that removes the most weight (closes all
  advisories on that package it can, opens none), not the oldest closer of one advisory;
- rank (deployment, package) candidates by the weight they remove, including expected future
  weight: the next day this deployment has a window (one-window-a-week deployments first),
  approaching `fix_by` (×5), exploit likelihood (×10 expected), criticality;
- spare slots (no closer left) may move deployments to the newest release to stay out of
  future ranges.

## 7. Machine rules

- Containers, networks, images: prefix `exposure-`. Engineer uses ports 18080-18089 and names
  `exposure-eng-*`; inspector uses 18090-18099 and `exposure-insp-*` / `exposure-baseline`.
  Remove them when done.
- One check run (harness or simulator measurement) at a time; announce start and end.

## 8. WO-6: planner objective (opened after delivery 1 was accepted)

Goal: a lower quarter loss than the starting policy on the fixed seeds of §5, with every rule kept.
Last accepted measurement = the baseline losses (101=60511049, 202=87380700, 303=62589056,
404=49949738, 505=91988228, 606=300932012; score 0.0).

Hard constraints (any breach is a rejection, whatever the loss):
- rules 3 and 4 of §1: only windowed deployments, only packages they run, only released newer
  versions, at most one upgrade per (deployment, package), at most `slots`; if any further allowed
  upgrade would close an open exposure, the plan uses every slot;
- every other answer of the service unchanged (the change is confined to `stage-1/app/planner.py`
  and what it needs to read; no change to records, exposures, summary, idempotency, persistence);
- the plan is deterministic for a given state and survives replay (it is logged, D-13);
- slowest request under 0.5 s on seed 606 at full volume, every quarter without `WorldError`,
  audit passes, provided check still green.

Scoring of a delivery: losses on the six seeds; per-seed `quarter_score(loss, baseline_loss)`;
no seed may be worse than baseline; the mean loss must be lower than the last accepted delivery.

Direction (the engineer chooses and measures; these are not requirements):
1. Value one slot as an upgrade of a (deployment, package), not of an advisory: the target
   version is the released newer version that leaves the least weight on that package
   (closes every advisory it can and opens none); among equals, prefer the newest, which lies
   outside more future ranges.
2. Rank (deployment, package) candidates by the weight they remove, weighted by what waiting
   costs: a deployment whose next window is days away loses more by waiting than one with
   every day in its windows; an exposure close to or past `fix_by` grows ×5; an unexploited
   advisory with high likelihood may grow ×10; criticality changes apply from their day.
3. Spare slots (no closer left) may move windowed deployments to the newest release of
   packages that carry advisories, to stay out of future ranges.
Use only what the service has been told (no seeds, no simulator internals at run time), and
tune on the six fixed seeds plus others of your own; never on the provided check data.
