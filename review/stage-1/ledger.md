# Stage 1 requirement ledger

Source: `plan/stage-1/spec-stage-1.md` (spec) and `plan/stage-1/brief.md` (decisions D-1..D-18),
brief commit `f4a4fec8a42af5acf467f1c8d15d9cc6651e5b10`. One row per requirement. "How checked"
names the probe in `review/stage-1/probes.py` (P-…), the simulator run (`measure.py`, SIM), the
provided check (HARNESS, isolated mode), the clean-room build (CLEAN) or reading the delivery
(READ). Evidence is filled in per delivery in its verdict; this file records the plan and the
latest evidence pointer.

| # | Requirement (source) | How checked | Evidence |
|---|---|---|---|
| R-01 | `Dockerfile` + `RUN.md` in `stage-1/`; RUN.md's one command builds and starts from a clean checkout, no manual step; names start `exposure-` (§2, WO-1) | CLEAN: `factory-cleanroom` at the delivered commit; run RUN.md's command verbatim in a fresh clone | D1 met: verdict-3a428302.md |
| R-02 | Reads `PORT`; healthy within 60 s; no outbound network at run time (§2) | CLEAN (`--network=none`, timed); P-HEALTH | D1 met: verdict-3a428302.md |
| R-03 | `GET /health` 200 `{"status":"ok"}` only once state is loaded (§4, D-18) | P-HEALTH; P-DUR (health after restart) | D1 met: verdict-3a428302.md |
| R-04 | Error envelope `{"error":{"code","message"}}` with the spec's status (§4) | every `expect` in probes checks the envelope exactly | D1 met: verdict-3a428302.md |
| R-05 | Malformed body, missing field, wrong type, out of range, unknown field (top level and nested) → 422 (§4, D-5) | P-BODY, P-VER, P-RANGE, P-NAMES, P-TOK, P-RESET | D1 met: verdict-3a428302.md |
| R-06 | Unknown id in a path → 404 (§4) | P-AUTH (advisory, deployment, changes, scans), P-RELADV (exploited) | D1 met: verdict-3a428302.md |
| R-07 | Check order: token, permission, path ids, body, repeated key, stale_time, state (§4, D-2) | P-ORDER; P-AUTH (403 before path) | D1 met: verdict-3a428302.md |
| R-08 | Reset: full validation (D-10), 422 changes nothing, 204, clears all state, day 0 (§4) | P-RESET | D1 met: verdict-3a428302.md |
| R-09 | 401 missing/unknown token on every endpoint except /health and /_test (§5) | P-AUTH | D1 met: verdict-3a428302.md |
| R-10 | Caller matrix; anything else from a known token 403, before path ids (§5, D-9) | P-AUTH (every caller × every endpoint) | D1 met: verdict-3a428302.md |
| R-11 | Team reads only its own deployments/exposures; another team's → 404 not 403 (§5) | P-AUTH, P-PAGE | D1 met: verdict-3a428302.md |
| R-12 | `POST /tokens`: body per D-1, 200 `{"token":{role|team_id, day}}` without the token; unknown team 404; held-or-held token 409 token_taken; old token 401 afterwards; new token acts as caller (§5, D-1) | P-TOK | D1 met: verdict-3a428302.md |
| R-13 | Days: `day` from the request; lower than highest → 409 stale_time changing nothing; equal accepted; highest rises only with 200/201; no upper bound (§3, D-5, D-11) | P-DAY, P-ORDER | D1 met: verdict-3a428302.md |
| R-14 | Versions: grammar (≤9 digits, no leading zero, nothing else) else 422; numeric comparison (§3) | P-VER | D1 met: verdict-3a428302.md |
| R-15 | Ranges: inside semantics with null bounds; introduced < fixed else 422; 1..10 ranges (§3, §7) | P-RANGE | D1 met: verdict-3a428302.md |
| R-16 | Names and ids patterns; string (code point) ordering (§3, D-16) | P-NAMES, P-PAGE (A10 < A2 < B < a), P-PLAN (tie-break) | D1 met: verdict-3a428302.md |
| R-17 | Releases: 201 echo; duplicate 409 already_released; package exists once released (§6) | P-VER, P-RELADV | D1 met: verdict-3a428302.md |
| R-18 | Advisories: 201 full record (`published_day`, `exploited_day` null); package need not be released; severity 0..100, likelihood 0..1000; duplicate 409 already_exists (§7) | P-RELADV, P-BODY | D1 met: verdict-3a428302.md |
| R-19 | Exploited: 200 with `exploited_day`; again 409 already_exploited; unknown 404; `GET /advisories/{id}` ops (§7) | P-RELADV, P-AUTH; SIM audit | D1 met: verdict-3a428302.md |
| R-20 | Scans: replace everything; empty list runs nothing; duplicate package 422; unreleased 409 unknown_release changing nothing; 200 with record; repeat scan updates last_scan_day (§8, D-12) | P-SCAN | D1 met: verdict-3a428302.md |
| R-21 | Deployment record: fields, packages in package order, last_scan_day null before first scan (§8, D-16) | P-SCAN; SIM audit | D1 met: verdict-3a428302.md |
| R-22 | Changes: day + at least one of criticality/windows; values apply from the change's day (record, weights, later plans); fix_by unchanged (§8, D-11) | P-SCAN, P-EXP (risk after change, fix_by), P-PLAN (windows change on the plan's day) | D1 met: verdict-3a428302.md |
| R-23 | Rule 1: what runs is only the latest scan; a plan changes nothing a deployment runs (§1, §10) | P-PLAN (record and exposures unchanged after plan) | D1 met: verdict-3a428302.md |
| R-24 | Rule 2 / exposures: open via publication (advisory day) or scan (scan day); close; reopen is new; version move inside range keeps the exposure (§9, D-6) | P-EXP; SIM compare every day | D1 met: verdict-3a428302.md |
| R-25 | Rule 5 / fix_by bands +7/+30/+90/+180 at 90/70/40, never moves (§9, §1) | P-EXP (boundaries 100,90,89,70,69,40,39,0; change after open) | D1 met: verdict-3a428302.md |
| R-26 | `exploited`, `overdue` (highest accepted day > fix_by) (§9, D-7) | P-EXP | D1 met: verdict-3a428302.md |
| R-27 | Exposure list: order, `has_more`, `limit` 1..500 default 100, `after`, `deployment_id` filter, 404/422 cases, unknown params ignored (§9, D-8) | P-PAGE | D1 met: verdict-3a428302.md |
| R-28 | Summary: day, open_exposures, overdue, exploited_open, risk = Σ weight (crit in effect × sev × 10 exploited × 5 overdue) at highest day (§11, D-7) | P-EXP (hand-computed), SIM audit | D1 met: verdict-3a428302.md |
| R-29 | Plans: 201 `{"plan":{day,slots,upgrades}}`, slots 0..1000, one per day 409 already_planned, slots 0 empty (§10, D-15) | P-PLAN, P-BODY | D1 met: verdict-3a428302.md |
| R-30 | Rule 3: only windowed deployments, only packages run, only released newer versions, ≤ slots, ≤ 1 per (deployment, package) (§1) | P-PLAN; SIM `allowed` on every plan | D1 met: verdict-3a428302.md |
| R-31 | Rule 4: fewer than slots only when no further upgrade would close an open exposure (§1, D-15) | P-PLAN (empty when nothing closable); SIM rule-4 check every day | D1 met: verdict-3a428302.md |
| R-32 | Correctness delivery planner = §14 exactly: candidates, weight ranking, ties by deployment_id then advisory_id (string), oldest released newer version outside every range of that advisory, one per pair, stop at slots (WO-5) | P-PLAN hand-computed scenarios (exploited ×10, overdue ×5, string tie-breaks A10<A2<A9, window change on plan day); SIM loss equal to inspector baseline on seeds 101..505 | D1 met: verdict-3a428302.md |
| R-33 | Idempotency-Key 1..200 chars required on the seven POSTs, else 422 (§12, D-3) | P-IDEM | D1 met: verdict-3a428302.md |
| R-34 | Repeat with same key+body returns first response (status and body), no second effect, including refusals; recognised before stale_time; same key different body/path 409 idempotency_key_reuse; body equality as parsed JSON; 401/403/404/422 not recorded (§12, D-3, D-4) | P-IDEM, P-ORDER; SIM `replay_last` | D1 met: verdict-3a428302.md |
| R-35 | Keys scoped to the caller, kept across new tokens (§12, D-4) | P-IDEM (shared key across callers), P-TOK (replay with the new token) | D1 met: verdict-3a428302.md |
| R-36 | Durability: hard kill then start; every answer still true, repeats replayed, highest day, tokens, plans (§2, §12, D-13) | P-DUR (`docker kill` + `docker start`) | D1 met: verdict-3a428302.md |
| R-37 | Export/import: round trip restores everything incl. idempotency records and highest day; 204; tampered or foreign document 422 changing nothing (§13, D-14) | P-XFER | D1 met: verdict-3a428302.md |
| R-38 | 50 requests in flight, each answered within 1 s; reads consistent (§2, D-17) | P-CONC | D1 met: verdict-3a428302.md |
| R-39 | Full data volume (300 deployments, 100 packages, 600 advisories, 180 days) with slowest request < 0.5 s (§2, brief §4.4) | SIM seed 606 `largest()` | D1 met: verdict-3a428302.md |
| R-40 | Provided check passes in isolated mode, `claimed stage: 1` (brief §4.1) | HARNESS | D1 met: verdict-3a428302.md |
| R-41 | Simulator: seeds 101..505 and 606 play to the end, no WorldError, audit passes (brief §4.4) | SIM | D1 met: verdict-3a428302.md |
| R-42 | Objective: losses recorded vs baseline in `objective.md`; correctness delivery equal to baseline (brief §4.5, §5) | SIM | D1 met: verdict-3a428302.md |
| R-43 | Documents in `stage-1/` describe stage 1; RUN.md correct (mandate) | READ | D1 met: verdict-3a428302.md |
| R-44 | Code not shaped around sample checks or sample data (ids like `d001`, `lib001`, `ADV-`, seeds, slot counts) (mandate) | READ (grep for sample literals) | D1 met: verdict-3a428302.md |
| R-45 | Commits by `engineer` identity, only in `stage-1/`, no attribution trailers, no frozen folder touched (guidelines) | READ (`git log --format='%an %ae'`, `git show --stat`) | D1 met: verdict-3a428302.md |
| R-46 | No secret or credential in the repository (mandate) | READ (grep) | D1 met: verdict-3a428302.md |
| R-47 | `deployment_id` query on `GET /exposures` checked like a path id (unknown, malformed or another team's → 404) before `limit`/`after` (422) (D-19, brief at 28dc1bff11964226f510eb060cc812f7b6605456) | P-ROUTE | D1 met: verdict-3a428302.md |
| R-48 | Unknown path 404 not_found; known path with a method it does not take 405 method_not_allowed in the envelope (D-20) | P-ROUTE | D1 met: verdict-3a428302.md |

## WO-6+ (planner objective, brief at dbd488f108ad10f0513418425153313e17aec4bf)

| # | Requirement | How checked | Evidence |
|---|---|---|---|
| R-49 | Rules 3 and 4 on every plan, for any planner (D-15, WO-6 hard constraints) | P-PLAN (policy-agnostic, hand-built world), P-RULES (3 randomised 28-day quarters, every plan checked against the probe's own model); SIM rule checks every day | D2 met: verdict-9c7d37c6.md |
| R-50 | Plan deterministic for a given state and survives replay (WO-6) | P-RULES (export → plan → import → plan again: identical), P-DUR (plan replays after `docker kill`) | D2 met: verdict-9c7d37c6.md |
| R-51 | Every other answer unchanged; change confined to `stage-1/app/planner.py` and what it reads (WO-6) | READ (`git diff <last accepted>..<delivery> --stat`), all probes except P-PLAN14, SIM audit | D2 met: verdict-9c7d37c6.md |
| R-52 | No seed worse than baseline; mean loss lower than the last accepted delivery; slowest < 0.5 s on 606 (WO-6) | SIM via `measure.py`, recorded in `objective.md` | D2 met: verdict-9c7d37c6.md |
| R-53 | Planner uses only what the service was told: no seeds, simulator internals, sample-check data (WO-6) | READ | D2 met: verdict-9c7d37c6.md |
| R-54 | Clean tree at delivery: no uncommitted changes in `stage-1/` of the shared repo (D-22) | READ (`git status --short stage-1`) at delivery time | D2 met: verdict-9c7d37c6.md |
