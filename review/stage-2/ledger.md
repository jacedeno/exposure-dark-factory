# Stage 2 requirement ledger

Sources: `plan/stage-2/spec-stage-2.md` (spec2), `plan/stage-1/spec-stage-1.md` (§1-§14) and
`plan/stage-2/brief.md` (decisions D-23..D-46, acceptance evidence §4), brief commit
`a1806d43695d899585f09e6dbc34d8188bc232ed`; stage-1 decisions D-1..D-22 still apply (D-21/D-22
with `stage-2/`). One row per requirement. "How checked" names the probe in
`review/stage-2/probes.py` (Q-…), the simulator run (`measure.py`, SIM), the provided check
(HARNESS, isolated mode), the clean-room build (CLEAN), a browser or page-driving check of the
dashboard (DASH) or reading the delivery (READ). Evidence is recorded per delivery in its verdict;
this file holds the plan and the latest evidence pointer.

## Stage 2 requirements

| # | Requirement (source) | How checked | Evidence |
|---|---|---|---|
| R-01 | `stage-2/` is a complete, independently buildable service: `Dockerfile` + `RUN.md` whose one command builds and starts it from a clean checkout, no manual step; image/container names `exposure-stage-2` (owner, WO-1) | CLEAN (`factory-cleanroom --rev <commit>`, no network at run time); RUN.md command verbatim in a fresh clone | D1 met: verdict-308b8dc6.md |
| R-02 | Documents in `stage-2/` (RUN.md, docstrings, names) describe stage 2, none stage 1 (WO-1, mandate) | READ (`grep -rni "stage.1\|stage-1\|stage 1" stage-2`) | D1 met: verdict-308b8dc6.md |
| R-03 | `stage-1/` and every folder in `plan/frozen` untouched; commits by `engineer` identity only in `stage-2/`, no attribution trailers, no amend/rebase; WO-1 copy is its own commit (guidelines, WO-1) | READ (`git diff a1806d43.. -- stage-1`, `git log --format='%an %ae %s'`) | D1 met: verdict-308b8dc6.md |
| R-04 | Ecosystem field optional on release, advisory, scan entry, yank; JSON string in {plain, wren, heron, crane}; anything else incl. `null`, `""`, `"Plain"`, number → 422; absent = plain (spec2 Ecosystems, D-23) | Q-ECO | D1 met: verdict-308b8dc6.md |
| R-05 | Every record naming a package carries `ecosystem` (before `package`) even when plain and omitted: release, advisory (POST, exploited, GET), deployment `packages`, exposure, plan upgrade, yank; no other field added (D-24) | Q-ECO, Q-REC (exact key lists) | D1 met: verdict-308b8dc6.md |
| R-06 | Package identity is (ecosystem, name): same name in two ecosystems are separate packages with their own releases/advisories; a deployment may run both; scan listing the same (eco, name) twice 422, same name in two ecosystems fine; advisory affects only its ecosystem (spec2, D-25) | Q-ECO, Q-EXP2 | D1 met: verdict-308b8dc6.md |
| R-07 | Deployment `packages` ordered by ecosystem string, then package string (spec2, D-26) | Q-REC | D1 met: verdict-308b8dc6.md |
| R-08 | `GET /exposures?ecosystem=` filters before paging; any other value (incl. empty) 422; validated after the `deployment_id` 404 (D-19) together with limit/after (spec2, D-27) | Q-PAGE2 | D1 met: verdict-308b8dc6.md |
| R-09 | plain version syntax and order unchanged (§3) | Q-VER (plain table) | D1 met: verdict-308b8dc6.md |
| R-10 | wren syntax: numbers, pre-release/build identifiers `[0-9A-Za-z-]+` dot-separated, numeric pre-release id must be a number (no leading zero), build ids may have leading zeros (spec2, D-28) | Q-VER (valid/invalid tables) | D1 met: verdict-308b8dc6.md |
| R-11 | wren order: core, release > pre-release, ids left to right (numeric as numbers, alnum as strings, numeric newer than alnum), shorter prefix older, build ignored (spec2, D-29) | Q-VER (ordered chains, same-version pairs) | D1 met: verdict-308b8dc6.md |
| R-12 | heron syntax: optional `N!`, 1-5 release numbers, at most one suffix `aN`/`bN`/`rcN`/`.postN`/`.devN` (spec2, D-28) | Q-VER | D1 met: verdict-308b8dc6.md |
| R-13 | heron order: epoch, release zero-padded, `.dev < a < b < rc < none < .post`, then suffix number (spec2, D-29) | Q-VER | D1 met: verdict-308b8dc6.md |
| R-14 | crane syntax: optional `N:` epoch (number), upstream starts with a digit, `[0-9A-Za-z.+~]`, optional `-revision` same charset non-empty, digit runs ≤ 9 digits with leading zeros allowed (spec2, D-28) | Q-VER | D1 met: verdict-308b8dc6.md |
| R-15 | crane order: epoch, upstream, revision (missing = `0`); alternating non-digit/digit runs; digits numeric (empty 0); `~ < end < letters < . < +`, letters as strings (spec2, D-29) | Q-VER | D1 met: verdict-308b8dc6.md |
| R-16 | Any version over 64 characters 422 in every ecosystem; non-string version 422; full-string match (no whitespace) (spec2, D-28) | Q-VER (64 accepted where valid, 65 refused) | D1 met: verdict-308b8dc6.md |
| R-17 | Range bounds validated and compared in the advisory's ecosystem; `introduced` strictly older than `fixed` (same version written differently 422) (spec2, D-30) | Q-VER, Q-RANGE2 | D1 met: verdict-308b8dc6.md |
| R-18 | Same version = neither older: releasing a same version under another text 409 already_released; scan and yank look up by sameness; "newer" strictly newer (spec2, D-30) | Q-SAME | D1 met: verdict-308b8dc6.md |
| R-19 | Text kept: release as released; ranges as published; deployment packages and exposure `version` as the latest scan wrote them (re-spelled scan changes text, not identity/opened_day/fix_by); upgrade and yank name the release as released (spec2, D-31) | Q-SAME, Q-REC | D1 met: verdict-308b8dc6.md |
| R-20 | Slots: non-plain upgrades of one (eco, package, same version) share one slot on any number of deployments; each plain upgrade its own slot; rule 3 counts slots ≤ `slots`, ≤ 1 upgrade per (deployment, eco, package) (spec2 Plans, D-37) | Q-SLOT; SIM `cost` every plan; Q-RULES model | D1 met: verdict-308b8dc6.md |
| R-21 | Rule 4 in slots: fewer than `slots` slots only when no further rule-3 upgrade would close an open exposure; at exactly `slots` free joins allowed (spec2, D-38) | Q-SLOT, Q-RULES; SIM rule-4 check | D1 met: verdict-308b8dc6.md |
| R-22 | Closing in the advisory's ecosystem order, same (eco, package) only (D-39) | Q-SLOT | D1 met: verdict-308b8dc6.md |
| R-23 | `POST /yanks` feed only (others 403), body exactly package/version/day/optional ecosystem (else 422), Idempotency-Key; check order token, permission, body, key, stale_time, state; unreleased 409 unknown_release; already yanked (any spelling) 409 already_yanked; 200 `{"yank":{ecosystem,package,version as released,day}}`; raises the highest day (spec2 Yanked, D-32, D-36) | Q-YANK | D1 met: verdict-308b8dc6.md |
| R-24 | After a yank no plan upgrades to that release (any spelling); plans already made unchanged; scans may still report it and exposures computed as before (spec2, D-33) | Q-YANK; SIM `targets` | D1 met: verdict-308b8dc6.md |
| R-25 | `POST /freezes` team (own) and ops, feed/scanner 403; body exactly deployment_id/from/until/day (else 422); `from < day` or `until < from` 422 before key and stale_time; unknown or other team's deployment 404 at the state step after key/stale, recorded under the key; 201 `{"freeze":{...}}`; Idempotency-Key (spec2 Freezes, D-34, D-36) | Q-FREEZE, Q-ORDER2 | D1 met: verdict-308b8dc6.md |
| R-26 | Frozen on day d when any freeze has from ≤ d ≤ until; a plan for d has no upgrade of it whatever its windows; overlapping allowed; deployment record unchanged; earlier plans unchanged (spec2, D-35) | Q-FREEZE; SIM `windowed` | D1 met: verdict-308b8dc6.md |
| R-27 | Yanks and freezes durable (hard kill), keys replay after restart and after import, in the export; export/import round trip of a stage-2 document exact (D-36, D-40, §13) | Q-DUR, Q-XFER | D1 met: verdict-308b8dc6.md |
| R-28 | `POST /_test/import` accepts the export of the frozen `stage-1/` service (9c7d37c6): everything becomes plain; quarter continues (day, tokens, keys, exposures with opened_day/fix_by, plans); stored responses replay byte-identical (no `ecosystem`); new requests answer in stage-2 format; tampered/unsigned stage-1 document 422 changing nothing (spec2 Upgrades, D-40) | Q-S1IMPORT (frozen stage-1 built from a clean clone) | D1 met: verdict-308b8dc6.md |
| R-29 | `GET /dashboard` 200, `text/html; charset=utf-8`, no token, self-contained: no external URL, nothing loaded from another host (spec2 Dashboard, D-41) | DASH (served page; browser network log); grep for `http://`/`https://`/`//` in the page | D1 met: verdict-308b8dc6.md |
| R-30 | Controls always visible: `dashboard-token` input, `dashboard-open` and `dashboard-refresh` buttons, `exposures-ecosystem` select with exactly five options `""`, plain, wren, heron, crane in that order (spec2, D-42) | DASH | D1 met: verdict-308b8dc6.md |
| R-31 | Before a successful open no `summary-*`/`exposure-*` visible (spec2, D-44) | DASH | D1 met: verdict-308b8dc6.md |
| R-32 | Open/refresh read `GET /summary` then `GET /exposures?limit=50[&ecosystem]` with the token in the input; wrong token (unknown 401, team/feed/scanner 403) → `dashboard-error` visible with a message and no fleet element visible; success hides the error; refresh keeps token and filter; select change re-reads; latest click wins (spec2, D-42, D-43) | DASH (each state: initial, bad token, team token, ops, refresh after a change, filter per ecosystem, error after success) | D1 met: verdict-308b8dc6.md |
| R-33 | Fleet elements: five `summary-*` plain decimal integers equal to `GET /summary`; `exposures` element children exactly the rows = first 50 of `GET /exposures` in the chosen ecosystem, in order; row testid `exposure-{d}/{a}` with `-package` "eco pkg", `-version` exposure version text, `-due` fix_by, `-state` exploited/overdue/open; empty list = container with no rows; text exact, inserted as text (ids with `<`, `&` shown literally) (spec2, D-44, D-45) | DASH (compare to API; > 50 exposures; ids/versions with markup characters) | D1 met: verdict-308b8dc6.md |
| R-34 | Dashboard at phone- and desktop-sized viewports usable in every named state (mandate) | DASH screenshots 390×844 and 1440×900 | D1 met: verdict-308b8dc6.md |
| R-35 | Dashboard served within 1 s, no load on other endpoints (D-46) | DASH timing; Q-CONC | D1 met: verdict-308b8dc6.md |
| R-36 | Provided check passes in isolated mode, `claimed stage: 2` (brief §4.1) | HARNESS | D1 met: verdict-308b8dc6.md |
| R-37 | Simulator world_2: seeds 101..505 and 606 (largest) play to the end, no WorldError, audit passes, slowest < 0.5 s on 606 (brief §4.5) | SIM | D1 met: verdict-308b8dc6.md |
| R-38 | Rules 3 and 4 in slots, freezes and yanks hold on every plan of the measured quarters (inspector's own model) (brief §4.6) | SIM (world_2 checks `allowed`/rule 4 with `cost`, `windowed`, `targets`); Q-RULES randomised quarters with the probe's own model | D1 met: verdict-308b8dc6.md |
| R-39 | Objective: losses on the six seeds recorded in `objective.md` against `exposure-baseline-2`; correctness delivery keeps every rule (need not beat baseline); WO-7+ mean score ≥ 40, no seed worse than baseline, never worse mean loss than the last accepted (brief §5) | SIM | D1 met: verdict-308b8dc6.md |
| R-40 | Planner and code use only what the service was told; not shaped around sample checks, seeds or sample data (`lib001`, `d001`, `ADV-`, slot counts) (mandate, brief §6) | READ | D1 met: verdict-308b8dc6.md |
| R-41 | Clean tree at delivery (no uncommitted changes in `stage-2/`); reviewed from a clean clone (D-22) | READ (`git status --short stage-2`) | D1 met: verdict-308b8dc6.md |
| R-42 | No secret or credential in the repository (mandate) | READ (grep) | D1 met: verdict-308b8dc6.md |
| R-43 | Unit tests for each ecosystem's syntax and order, incl. the spec's examples (WO-2) | READ (tests exist and pass in the image or venv) | D1 met: verdict-308b8dc6.md |
| R-44 | Freeze `deployment_id` not a string matching the §3 id pattern → 422 at the body step (before key/stale); well-formed unknown or other team's → 404 at the state step (D-47, brief at a4a9500425d2e88b50b3a2cc5539861d7870bc27) | Q-FREEZE | D1 met: verdict-308b8dc6.md |
| R-45 | Changing the ecosystem select re-reads `/summary` and `/exposures` exactly as `dashboard-open`, with the token in the input (D-48) | DASH (summary shown correctly after a filter change) | D1 met: verdict-308b8dc6.md |

## Stage 1 rows carried forward (regression)

All stage-1 requirements apply to `stage-2/`, adapted to the `ecosystem` field in records
(probes in `review/stage-2/probes.py` re-run the stage-1 probe set against stage-2 records).
Superseded rows: S1-01 (now R-01), S1-14 (now R-09..R-16), S1-30/S1-31 (now R-20/R-21, counted in
slots), S1-32 and S1-42 (the §14 planner and equality with the stage-1 baseline no longer apply;
replaced by R-38/R-39), S1-40 (now R-36), S1-43 (now R-02), S1-45 (now R-03), S1-54 (now R-41).

| # | Requirement (source) | How checked | Evidence |
|---|---|---|---|
| S1-01 | `Dockerfile` + `RUN.md` in `stage-1/`; RUN.md's one command builds and starts from a clean checkout, no manual step; names start `exposure-` (§2, WO-1) | CLEAN: `factory-cleanroom` at the delivered commit; run RUN.md's command verbatim in a fresh clone | superseded (see note) |
| S1-02 | Reads `PORT`; healthy within 60 s; no outbound network at run time (§2) | CLEAN (`--network=none`, timed); P-HEALTH | D1 met: verdict-308b8dc6.md |
| S1-03 | `GET /health` 200 `{"status":"ok"}` only once state is loaded (§4, D-18) | P-HEALTH; P-DUR (health after restart) | D1 met: verdict-308b8dc6.md |
| S1-04 | Error envelope `{"error":{"code","message"}}` with the spec's status (§4) | every `expect` in probes checks the envelope exactly | D1 met: verdict-308b8dc6.md |
| S1-05 | Malformed body, missing field, wrong type, out of range, unknown field (top level and nested) → 422 (§4, D-5) | P-BODY, P-VER, P-RANGE, P-NAMES, P-TOK, P-RESET | D1 met: verdict-308b8dc6.md |
| S1-06 | Unknown id in a path → 404 (§4) | P-AUTH (advisory, deployment, changes, scans), P-RELADV (exploited) | D1 met: verdict-308b8dc6.md |
| S1-07 | Check order: token, permission, path ids, body, repeated key, stale_time, state (§4, D-2) | P-ORDER; P-AUTH (403 before path) | D1 met: verdict-308b8dc6.md |
| S1-08 | Reset: full validation (D-10), 422 changes nothing, 204, clears all state, day 0 (§4) | P-RESET | D1 met: verdict-308b8dc6.md |
| S1-09 | 401 missing/unknown token on every endpoint except /health and /_test (§5) | P-AUTH | D1 met: verdict-308b8dc6.md |
| S1-10 | Caller matrix; anything else from a known token 403, before path ids (§5, D-9) | P-AUTH (every caller × every endpoint) | D1 met: verdict-308b8dc6.md |
| S1-11 | Team reads only its own deployments/exposures; another team's → 404 not 403 (§5) | P-AUTH, P-PAGE | D1 met: verdict-308b8dc6.md |
| S1-12 | `POST /tokens`: body per D-1, 200 `{"token":{role|team_id, day}}` without the token; unknown team 404; held-or-held token 409 token_taken; old token 401 afterwards; new token acts as caller (§5, D-1) | P-TOK | D1 met: verdict-308b8dc6.md |
| S1-13 | Days: `day` from the request; lower than highest → 409 stale_time changing nothing; equal accepted; highest rises only with 200/201; no upper bound (§3, D-5, D-11) | P-DAY, P-ORDER | D1 met: verdict-308b8dc6.md |
| S1-14 | Versions: grammar (≤9 digits, no leading zero, nothing else) else 422; numeric comparison (§3) | P-VER | superseded (see note) |
| S1-15 | Ranges: inside semantics with null bounds; introduced < fixed else 422; 1..10 ranges (§3, §7) | P-RANGE | D1 met: verdict-308b8dc6.md |
| S1-16 | Names and ids patterns; string (code point) ordering (§3, D-16) | P-NAMES, P-PAGE (A10 < A2 < B < a), P-PLAN (tie-break) | D1 met: verdict-308b8dc6.md |
| S1-17 | Releases: 201 echo; duplicate 409 already_released; package exists once released (§6) | P-VER, P-RELADV | D1 met: verdict-308b8dc6.md |
| S1-18 | Advisories: 201 full record (`published_day`, `exploited_day` null); package need not be released; severity 0..100, likelihood 0..1000; duplicate 409 already_exists (§7) | P-RELADV, P-BODY | D1 met: verdict-308b8dc6.md |
| S1-19 | Exploited: 200 with `exploited_day`; again 409 already_exploited; unknown 404; `GET /advisories/{id}` ops (§7) | P-RELADV, P-AUTH; SIM audit | D1 met: verdict-308b8dc6.md |
| S1-20 | Scans: replace everything; empty list runs nothing; duplicate package 422; unreleased 409 unknown_release changing nothing; 200 with record; repeat scan updates last_scan_day (§8, D-12) | P-SCAN | D1 met: verdict-308b8dc6.md |
| S1-21 | Deployment record: fields, packages in package order, last_scan_day null before first scan (§8, D-16) | P-SCAN; SIM audit | D1 met: verdict-308b8dc6.md |
| S1-22 | Changes: day + at least one of criticality/windows; values apply from the change's day (record, weights, later plans); fix_by unchanged (§8, D-11) | P-SCAN, P-EXP (risk after change, fix_by), P-PLAN (windows change on the plan's day) | D1 met: verdict-308b8dc6.md |
| S1-23 | Rule 1: what runs is only the latest scan; a plan changes nothing a deployment runs (§1, §10) | P-PLAN (record and exposures unchanged after plan) | D1 met: verdict-308b8dc6.md |
| S1-24 | Rule 2 / exposures: open via publication (advisory day) or scan (scan day); close; reopen is new; version move inside range keeps the exposure (§9, D-6) | P-EXP; SIM compare every day | D1 met: verdict-308b8dc6.md |
| S1-25 | Rule 5 / fix_by bands +7/+30/+90/+180 at 90/70/40, never moves (§9, §1) | P-EXP (boundaries 100,90,89,70,69,40,39,0; change after open) | D1 met: verdict-308b8dc6.md |
| S1-26 | `exploited`, `overdue` (highest accepted day > fix_by) (§9, D-7) | P-EXP | D1 met: verdict-308b8dc6.md |
| S1-27 | Exposure list: order, `has_more`, `limit` 1..500 default 100, `after`, `deployment_id` filter, 404/422 cases, unknown params ignored (§9, D-8) | P-PAGE | D1 met: verdict-308b8dc6.md |
| S1-28 | Summary: day, open_exposures, overdue, exploited_open, risk = Σ weight (crit in effect × sev × 10 exploited × 5 overdue) at highest day (§11, D-7) | P-EXP (hand-computed), SIM audit | D1 met: verdict-308b8dc6.md |
| S1-29 | Plans: 201 `{"plan":{day,slots,upgrades}}`, slots 0..1000, one per day 409 already_planned, slots 0 empty (§10, D-15) | P-PLAN, P-BODY | D1 met: verdict-308b8dc6.md |
| S1-30 | Rule 3: only windowed deployments, only packages run, only released newer versions, ≤ slots, ≤ 1 per (deployment, package) (§1) | P-PLAN; SIM `allowed` on every plan | superseded (see note) |
| S1-31 | Rule 4: fewer than slots only when no further upgrade would close an open exposure (§1, D-15) | P-PLAN (empty when nothing closable); SIM rule-4 check every day | superseded (see note) |
| S1-32 | Correctness delivery planner = §14 exactly: candidates, weight ranking, ties by deployment_id then advisory_id (string), oldest released newer version outside every range of that advisory, one per pair, stop at slots (WO-5) | P-PLAN hand-computed scenarios (exploited ×10, overdue ×5, string tie-breaks A10<A2<A9, window change on plan day); SIM loss equal to inspector baseline on seeds 101..505 | superseded (see note) |
| S1-33 | Idempotency-Key 1..200 chars required on the seven POSTs, else 422 (§12, D-3) | P-IDEM | D1 met: verdict-308b8dc6.md |
| S1-34 | Repeat with same key+body returns first response (status and body), no second effect, including refusals; recognised before stale_time; same key different body/path 409 idempotency_key_reuse; body equality as parsed JSON; 401/403/404/422 not recorded (§12, D-3, D-4) | P-IDEM, P-ORDER; SIM `replay_last` | D1 met: verdict-308b8dc6.md |
| S1-35 | Keys scoped to the caller, kept across new tokens (§12, D-4) | P-IDEM (shared key across callers), P-TOK (replay with the new token) | D1 met: verdict-308b8dc6.md |
| S1-36 | Durability: hard kill then start; every answer still true, repeats replayed, highest day, tokens, plans (§2, §12, D-13) | P-DUR (`docker kill` + `docker start`) | D1 met: verdict-308b8dc6.md |
| S1-37 | Export/import: round trip restores everything incl. idempotency records and highest day; 204; tampered or foreign document 422 changing nothing (§13, D-14) | P-XFER | D1 met: verdict-308b8dc6.md |
| S1-38 | 50 requests in flight, each answered within 1 s; reads consistent (§2, D-17) | P-CONC | D1 met: verdict-308b8dc6.md |
| S1-39 | Full data volume (300 deployments, 100 packages, 600 advisories, 180 days) with slowest request < 0.5 s (§2, brief §4.4) | SIM seed 606 `largest()` | D1 met: verdict-308b8dc6.md |
| S1-40 | Provided check passes in isolated mode, `claimed stage: 1` (brief §4.1) | HARNESS | superseded (see note) |
| S1-41 | Simulator: seeds 101..505 and 606 play to the end, no WorldError, audit passes (brief §4.4) | SIM | D1 met: verdict-308b8dc6.md |
| S1-42 | Objective: losses recorded vs baseline in `objective.md`; correctness delivery equal to baseline (brief §4.5, §5) | SIM | superseded (see note) |
| S1-43 | Documents in `stage-1/` describe stage 1; RUN.md correct (mandate) | READ | superseded (see note) |
| S1-44 | Code not shaped around sample checks or sample data (ids like `d001`, `lib001`, `ADV-`, seeds, slot counts) (mandate) | READ (grep for sample literals) | D1 met: verdict-308b8dc6.md |
| S1-45 | Commits by `engineer` identity, only in `stage-1/`, no attribution trailers, no frozen folder touched (guidelines) | READ (`git log --format='%an %ae'`, `git show --stat`) | superseded (see note) |
| S1-46 | No secret or credential in the repository (mandate) | READ (grep) | D1 met: verdict-308b8dc6.md |
| S1-47 | `deployment_id` query on `GET /exposures` checked like a path id (unknown, malformed or another team's → 404) before `limit`/`after` (422) (D-19, brief at 28dc1bff11964226f510eb060cc812f7b6605456) | P-ROUTE | D1 met: verdict-308b8dc6.md |
| S1-48 | Unknown path 404 not_found; known path with a method it does not take 405 method_not_allowed in the envelope (D-20) | P-ROUTE | D1 met: verdict-308b8dc6.md |
| S1-49 | Rules 3 and 4 on every plan, for any planner (D-15, WO-6 hard constraints) | P-PLAN (policy-agnostic, hand-built world), P-RULES (3 randomised 28-day quarters, every plan checked against the probe's own model); SIM rule checks every day | D1 met: verdict-308b8dc6.md |
| S1-50 | Plan deterministic for a given state and survives replay (WO-6) | P-RULES (export → plan → import → plan again: identical), P-DUR (plan replays after `docker kill`) | D1 met: verdict-308b8dc6.md |
| S1-51 | Every other answer unchanged; change confined to `stage-1/app/planner.py` and what it reads (WO-6) | READ (`git diff <last accepted>..<delivery> --stat`), all probes except P-PLAN14, SIM audit | D1 met: verdict-308b8dc6.md |
| S1-52 | No seed worse than baseline; mean loss lower than the last accepted delivery; slowest < 0.5 s on 606 (WO-6) | SIM via `measure.py`, recorded in `objective.md` | D1 met: verdict-308b8dc6.md |
| S1-53 | Planner uses only what the service was told: no seeds, simulator internals, sample-check data (WO-6) | READ | D1 met: verdict-308b8dc6.md |
| S1-54 | Clean tree at delivery: no uncommitted changes in `stage-1/` of the shared repo (D-22) | READ (`git status --short stage-1`) at delivery time | superseded (see note) |

## WO-7 (planner objective, brief at 0c0203893e72afe36ba58e4a79c89d96009dc6c5, D-49)

| # | Requirement | How checked | Evidence |
|---|---|---|---|
| R-46 | Hard constraint 1: rules 3/4 in slots, freezes, yanks on every plan, incl. slot groups mixing windowed/unwindowed and frozen/unfrozen members, yanked targets under any spelling, no downgrade joins, rule 4 with free joins | Q-SLOT, Q-GROUP (hand-built groups), Q-RULES, Q-RULESG (3 group-heavy randomised quarters, 30 deployments, 1-4 slots), all against the probe's own model; SIM `cost`/rule checks every day | D2 met: verdict-dc78c437.md |
| R-47 | Hard constraint 2: every other answer unchanged; diff confined to `stage-2/app/planner.py` (and what it must read) | READ (`git diff 308b8dc6..<delivery> --stat`); full probe set and dashboard check re-run | D2 met: verdict-dc78c437.md |
| R-48 | Hard constraint 3: plans deterministic for a given state and replayed from the log | Q-GROUP and Q-RULESG (export → plan → import → plan identical), P-RULES, Q-DUR/P-DUR (plan replay after hard kill) | D2 met: verdict-dc78c437.md |
| R-49 | Hard constraint 4: slowest < 0.5 s on 606, no WorldError, audit passes, harness `claimed stage: 2`, unit tests pass | SIM, HARNESS, READ (unittest in a clean clone) | D2 met: verdict-dc78c437.md |
| R-50 | Hard constraint 5: no seed worse than baseline-2; mean loss lower than delivery 1 (35,198,376.8); plus the engineer's ≥ 3 untuned seeds reported, and the inspector's own extra seeds | SIM via `measure.py`, `objective.md` | D2 met: verdict-dc78c437.md |
| R-51 | Planner uses only what the service was told; not tuned on provided check data or shaped around seeds (brief §6) | READ | D2 met: verdict-dc78c437.md |
