# Stage 3 requirement ledger

Sources: `plan/stage-3/spec-stage-3.md` (spec3), `plan/stage-2/spec-stage-2.md` (spec2),
`plan/stage-1/spec-stage-1.md` (§1-§14) and `plan/stage-3/brief.md` at
`8424364ed8b590562fd2b79fb50a3bf6e51208a2` (decisions D-50..D-73, acceptance evidence §4, objective §5);
D-1..D-49 still apply (D-22 with `stage-3/`). One row per requirement. "How checked" names the probe
in `review/stage-3/probes.py` (T-… new, Q-…/P-… carried from stage 2 and stage 1), the simulator
(`objective.sh` / `measure.py` on `world_3`, SIM), the provided check (HARNESS, isolated mode), the
clean-room build (CLEAN), the dashboard check (DASH, `review/stage-2/dash.py` against the stage-3
service) or reading the delivery (READ). Evidence is recorded per delivery in its verdict; this
file holds the plan and the latest evidence pointer.

## Stage 3 requirements

| # | Requirement (source) | How checked | Evidence |
|---|---|---|---|
| T-01 | `stage-3/` is a complete, independently buildable service: `Dockerfile` + `RUN.md` whose one command builds and starts it from a clean checkout; names `exposure-stage-3` (WO-1) | CLEAN (`factory-cleanroom --rev <commit>`, no network at run time); RUN.md command in a fresh clone | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-02 | WO-1 copy of `stage-2/` at `dc78c437` (no `__pycache__`) is its own commit before behaviour changes; no document in `stage-3/` describes stage 2 (RUN.md, docstrings, comments, image/container names, dashboard title) (WO-1, WO-7) | READ (`git show --stat` of the copy commit, `diff -r` against `stage-2/` at the copy commit, `grep -rni "stage.2\|stage-2\|stage 2" stage-3`) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-03 | `stage-1/`, `stage-2/` and every folder in `plan/frozen` untouched; engineer commits only in `stage-3/` with the engineer identity; no attribution trailers; no amend/rebase (guidelines) | READ (`git diff 8424364.. -- stage-1 stage-2 plan`, `git log --format='%an %ae %s'`) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-04 | `requires` optional on `POST /releases`; when present a JSON list of 0..10 objects; `null`, non-list, 11 entries → 422 (spec3 Requirements, D-50) | T-REQV | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-05 | Each entry exactly `package` + `range` (missing, extra field incl. `ecosystem`, non-object → 422); `package` matches the §3 name pattern; equal to the release's own package → 422; same package twice → 422 (D-50) | T-REQV | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-06 | Requirement range validated as one advisory range in the release's ecosystem: exactly `introduced`/`fixed`, version text of that ecosystem or `null`, ≤ 64 chars, `introduced` strictly older than `fixed` (same version spelled twice 422); both `null` allowed; a version valid only in another ecosystem 422 (D-51) | T-REQV (per ecosystem, incl. wren pre-release, heron `.post`, crane `~`) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-07 | Validation of `requires` is at the body step (422 before key and stale_time); body comparison for the idempotency key includes `requires` (same key, different requires → 409 idempotency_key_reuse) (§4, §12, WO-2) | T-REQV, T-REQIDEM | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-08 | Release record `{"release":{ecosystem,package,version,day,requires}}` keys in that order; `requires` as given, in order, each `{package, range:{introduced, fixed}}` with texts as given; `[]` when absent or `[]` (spec3, D-52) | T-REQREC (exact bytes/key order) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-09 | Required package need not be released (201); duplicate release same version by order stays 409 already_released whatever its `requires`; yank answer unchanged (D-52) | T-REQREC | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-10 | A deployment running version v of P uses the release of P that is the same version as v (re-spelled scan) for its requirements; requirements never cross ecosystems (same name in another ecosystem is a different package) (D-53) | T-VIA (re-spelled versions, two ecosystems) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-11 | Edges P→Q when the deployment runs P and Q and P's release lists Q, whether or not the requirement holds; listed but not run gives no edge (D-54) | T-VIA | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-12 | Top-level = run package with no incoming edge; `via` = names of top-level packages reaching the exposure's package (itself when top-level), sorted by string, no repeats; cycle without top-level ancestor → `[]` (spec3 Top-level, D-55) | T-VIA (chain, diamond, cycle, cycle fed by a top, two tops, self-top, two ecosystems with the same names, unrun required package) and T-ASOF (via on every exposure of 3 random 24-day histories against the probe's model) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-13 | `via` follows the latest scan (a scan that changes versions changes the graph and `via`, not identity/opened_day/fix_by); never from plans (D-55, D-56) | T-VIA (rescan; plan made, via unchanged) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-14 | Exposure record keys exactly `deployment_id, advisory_id, ecosystem, package, version, via, opened_day, fix_by, exploited, overdue` in that order, in `GET /exposures` (with and without `as_of`) (D-56) | T-VIA, T-ASOF (exact key lists) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-15 | Rule 3, third sentence: after one deployment's upgrades are carried out together, every requirement of an upgraded package holds and every requirement on an upgraded package (by any package then run) holds; requirements between two non-upgraded packages are not checked; an upgrade whose release requires an unrun package never allowed (spec3 Plans, D-64) | T-RULE3 (hand-built), T-ASOF (3 random histories with requirements, every plan against the probe's brute-force model); SIM `conflict` every plan | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-16 | Rule 4 with sets: fewer than `slots` slots only when no non-empty set of new upgrades of one deployment, which rule 3 allows to be added together (slots per D-37/D-67, free joins), would move a package with an open exposure (not already closed in the plan) outside the advisory's ranges (spec3 rule 4, D-65, D-67) | T-RULE4 (hand-built sets of 1, 2, 3, chains), T-ASOF (probe's own exact set search); SIM `closing` every plan | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-17 | Spec example: libz/api/worker at 1.0.0, advisory below 1.1.0, api 2.0.0 requires ≥1.1.0, worker 2.0.0 requires [1.1.0, 2.0.0), libz 1.1.0 and 2.0.0 released: with 3 slots a plan closes it with all three moved and libz at 1.1.0 (never 2.0.0) or uses all 3 slots; with 2 slots (plain) no set fits and the exposure may stay open; same with wren packages (one shared slot per (package, version)) (spec3 example) | T-EXAMPLE (plain and wren; slots 1, 2, 3; one and several deployments) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-18 | Rule-4 search exact (no budget that gives up), plans within 0.5 s at full volume under every profile (D-66, D-69) | T-ASOF (exact model never finds a set the plan missed), SIM 606 per profile slowest < 0.5 s; READ (search code, brute-force test) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-19 | A deployment's upgrades on one day carried out together (requirements checked on the combined set); at most one upgrade per (deployment, package); stage-2 rule 3 (window, freeze, released, not yanked, newer, slots) still holds (spec3, D-64) | T-RULE3, T-ASOF | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-20 | Plans deterministic: same state and request → same plan (export/import, replay after hard kill) (D-68) | T-ASOF (export → plan → import → plan identical), T-DUR3 | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-21 | `as_of` on `GET /exposures`, `GET /summary`, `GET /deployments/{id}`: ASCII decimal digits only, 0..highest accepted day; empty, sign, space, other text, above highest → 422 validation_failed (spec3, D-57) | T-ASOFV | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-22 | Check order: exposures token, permission, `deployment_id` 404, `limit`, `after`, `ecosystem`, then `as_of`; deployment token, permission, path 404, `as_of`; summary token, permission, `as_of` (spec3 "after limit and after", D-58) | T-ASOFV (combined bad params) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-23 | End of day D = after every accepted request with day ≤ D in acceptance order, nothing later; same-day sequences give the state after the last; `as_of` = highest day answers the current state (spec3, D-59) | T-ASOF (random histories vs the probe's model, every day) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-24 | Exposures as of D: open at end of D, with that instance's opened_day/fix_by, version and via of the latest scan ≤ D, exploited = exploited_day ≤ D, overdue = D > fix_by; opened-and-closed within D not shown; closed after D shown; reopened instances distinct; limit/after/has_more/deployment_id/ecosystem/team visibility as without `as_of` (spec3, D-60) | T-ASOF, T-ASOFH (hand-built: close and reopen, exploited later, version change, criticality change) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-25 | Summary as of D: `day` = D, counts and risk from those exposures with weights on D (criticality in effect on D, exploited ≤ D, overdue D > fix_by) (spec3, D-61) | T-ASOF, T-ASOFH | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-26 | Deployment as of D: criticality and windows in effect at end of D, packages (texts) of its latest scan ≤ D, `last_scan_day` that scan's day or null (spec3, D-61) | T-ASOF, T-ASOFH | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-27 | History durable: hard kill then start, every `as_of` read identical; in the stage-3 export; stage-3 export/import round trip answers every `as_of` identically (D-62, D-63) | T-DUR3, T-XFER3 | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-28 | `as_of` reads answer within 0.5 s at full volume with 50 requests in flight (D-63) | T-ASOFLOAD (largest quarter state, 50 concurrent `as_of` reads), SIM 606 audit reads | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-29 | Stage-2 import: the export of the frozen `stage-2/` (dc78c437) built from a clean clone accepted (204); releases `requires: []`; ecosystems kept; yanks, freezes, tokens, keys, exposures (opened_day/fix_by), plans and highest day carry over; stored responses replay byte-identical as stage 2 sent them; new requests answer in stage-3 format; tampered stage-2 document 422 changing nothing (spec3 Upgrades, D-70) | T-S2IMPORT | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-30 | After a stage-1 or stage-2 import, `as_of` below the document's highest day → 422, at or above answered; floor cleared by reset; stage-3 document carries the floor (spec3, D-62) | T-S2IMPORT, T-S1IMPORT | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-31 | Stage-1 import (frozen `stage-1/` 9c7d37c6) still accepted: everything plain, `requires: []`, replays byte-identical, floor (D-71) | T-S1IMPORT | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-32 | Provided check passes in isolated mode, `claimed stage: 3` (brief §4.1) | HARNESS | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-33 | Simulator `world_3`: all 18 quarters (3 profiles × 101..505 + 606 largest) play to the end, no WorldError, `audit` passes, slowest < 0.5 s (brief §4.5) | SIM `objective.sh` | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-34 | Rules 3 and 4 (sets, slots), freezes and yanks on every plan of the measured quarters by the inspector's own model with its own exact search (brief §4.6) | SIM (world_3 `conflict`/`closing`), T-ASOF | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-35 | Objective: losses for all 18 quarters vs `exposure-baseline-3` in `objective.md`; correctness delivery keeps every rule; WO-8+ overall mean score ≥ 50, no quarter worse than baseline, slowest < 0.5 s; later deliveries not worse overall mean loss than last accepted, no profile mean worse by > 2 % (brief §5) | SIM `objective.sh` | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-36 | Unit tests: `requires`, `via` (chains, diamonds, cycles, two ecosystems, unrun required), as_of, rule-3 checker, exact rule-4 search compared with brute force on small random deployments (incl. shared slots and upgrades already in the plan); whole suite passes in the image's Python (WO-3, WO-5, WO-7) | READ + run the suite in the built image | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-37 | RUN.md layout table and planner docstring describe stage 3 (WO-7) | READ | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-38 | Planner and code use only what the service was told; not shaped around sample checks, seeds, profiles or sample data (`lib-`, `ADV-`, `libz`, bundle versions) (mandate, brief §6) | READ (grep) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-39 | Clean tree at delivery; reviewed from a clean clone at the full hash (D-22) | READ | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-40 | No secret or credential in the repository (mandate) | READ (grep) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-41 | Engineer's delivery report: seeds 101 and 606 (largest) under all three profiles played, no WorldError, audit passing, slowest request reported (WO-7 delivery) | READ (delivery message) compared with SIM | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-42 | Dashboard contract unchanged (stage-2 R-29..R-35, R-45), title not naming stage 2; need not show `via` (D-56, brief §4.7) | DASH (`review/stage-2/dash.py` against the stage-3 build) | D1, D2 met: verdict-c91a3722.md, verdict-50c1d101.md |
| T-43 | After WO-8 (objective work): change confined to the planner and what it reads; folder frozen at the last accepted commit; rejected objective delivery reverted with a new commit (D-73) | READ (`git diff <last accepted>..<delivery> --stat`), full probe set re-run | D2 met: verdict-50c1d101.md (planner.py only; full probe set re-run) |

## Stage 2 and stage 1 rows carried forward (regression)

Every row of `review/stage-2/ledger.md` (R-04..R-51 and the stage-1 rows S1-02..S1-53 not superseded
there) applies to `stage-3/`, adapted to `requires` on release records and `via` on exposure records.
They are re-checked by the stage-2 probe set (`review/stage-2/probes.py`, Q-…/P-…) run against the
stage-3 build through `review/stage-3/probes.py --regression`, which normalises the two new fields
(expected release records gain `requires: []`, expected exposure records gain `via`) and otherwise
compares exactly. Superseded by stage-3 rows: R-01 (now T-01), R-02 (T-02), R-03 (T-03), R-21 and
S1-31 (rule 4 with sets, T-16), R-36 (T-32), R-37 (T-33), R-38 (T-34), R-39 and R-50 (T-35),
R-41 (T-39), R-43 (T-36 for stage-3 tests; the stage-2 version tests must still pass).

| Group | Rows | Re-checked by |
|---|---|---|
| Ecosystems, versions, sameness, text kept | R-04..R-19 | Q-ECO, Q-REC, Q-VER, Q-RANGE2, Q-SAME |
| Slots, closing, yanks, freezes | R-20, R-22..R-26, R-44, R-46 | Q-SLOT, Q-YANK, Q-FREEZE, Q-ORDER2, Q-GROUP, Q-RULESG (rule-4 expectation by the stage-3 model where sets matter) |
| Durability, export/import, stage-1 import | R-27, R-28, R-48 | Q-DUR, Q-XFER, Q-S1IMPORT; T-S1IMPORT |
| Dashboard | R-29..R-35, R-45 | DASH |
| Planner hygiene | R-40, R-47, R-49, R-51 | READ, SIM |
| Stage-1 rows | S1-02..S1-13, S1-15..S1-29, S1-33..S1-39, S1-41, S1-44, S1-46..S1-53 | P-* probes in the stage-2 probe set |

Regression evidence: D2 met, all rows (`d2-probes.log`, 1547/1547; `d2-dash.log`, 152/152): verdict-50c1d101.md. D1 met, all rows (`d1-probes.log`, 1547/1547; `d1-dash.log`, 152/152): verdict-c91a3722.md.
