# Verdict: stage 3 delivery 1 (correctness, WO-1..WO-7) — ACCEPT

Delivery: `c91a37224d49985b50b3a675b768b79344d44aaa` (commits `e07d4ce` copy, `96d45a3` renames,
`3ae3a18` WO-2, `f5bb46c` WO-3, `6c32463` WO-4, `ca436a6` WO-5, `220bc47` WO-6, `6bc2e53` WO-5 speed,
`c91a372` WO-7), against brief `8424364ed8b590562fd2b79fb50a3bf6e51208a2` and ledger
`review/stage-3/ledger.md`. Reviewed on 2026-12-17 from clean clones of the delivered commit only
(`review/stage-3/review.sh c91a37224d49985b50b3a675b768b79344d44aaa all`).

## Evidence (brief §4)

1. **Provided check, isolated mode** (T-32): stages 1, 2 and 3 pass (8/8, 12/12, 6/6),
   `claimed stage: 3`, `highest contiguous stage: 3` (`d1-harness-report.json`).
2. **Clean room** (T-01): `factory-cleanroom … stage-3 --rev c91a3722…` built the image and answered
   `/health` with no network after 1 s. RUN.md names `exposure-stage-3`; its layout table lists
   `graph.py`, `bundles.py`, `as_of` and the stage-2 import.
3. **Probes** (`d1-probes.log`): **1547/1547 passed**. These cover:
   - **Releases:**
     - T-REQV 49: `requires` validation per ecosystem, at the body step before the key and stale_time.
     - T-REQREC 10: the record, key order, texts as given, duplicates, yank answer, replay after export/import.
     - T-REQIDEM 8.
   - **`via`** (T-VIA 19): chain, diamond with two tops, cycles with and without a top, unrun required package, an edge where the requirement does not hold, re-spelled versions, two ecosystems with the same names, a rescan that changes the graph, unchanged by plans.
   - **Plans:**
     - T-EXAMPLE 23: the spec example in plain and wren on 1, 2, 3 and 5 slots. Two wren deployments on 4 slots take both bundles in 3 shared slots. Two plain deployments on 4 slots take exactly one bundle.
     - T-RULE3 22: on-requirement, broken requirement between non-upgraded packages, unrun requirement, chain of three, of-requirement, oldest closer refused, already-broken requirement).
     - T-RULE4 8: shared heron sets, an unwindowed deployment, a frozen one, a yanked version.
     - Every plan was also checked against my own brute-force rule-4 model.
   - **Reading the past:**
     - T-ASOFV 91: validation including non-ASCII digits, and the check order.
     - T-ASOFH 38: a hand-built history: close and reopen on the same day, exploited later, re-spelled version, criticality and windows change, overdue boundary.
     - T-ASOF 15: three random 24-day histories with requirements, 10 deployments and 3 ecosystems. Every plan was checked against the brute-force model. Every day was read back with `as_of` (exposures with `via`, summary, deployments, ecosystem filter, team visibility, paging with limits 1, 7 and 500) and compared with my model.
   - **Durability and transfer:**
     - T-DUR3 5: hard kill, then every `as_of` read is identical, sampled keys including every plan replay, and the export is unchanged.
     - T-XFER3 11: the stage-3 round trip is exact, the same state gives the same plan, and tampered documents get 422.
   - **Imports:**
     - T-S2IMPORT 48: the frozen `stage-2/` at dc78c437 built from a clean clone. Tampered and unsigned documents get 422 and change nothing. Replays are byte-identical. Exposures, deployments and the summary carry over with `via` equal to the package's own name. The `as_of` floor holds at 7 (below it gets 422), and the floor travels in the stage-3 export. A reset clears it.
     - T-S1IMPORT 10: the frozen stage-1 at 9c7d37c6. Replays are byte-identical, and the floor holds.
   - **Load** (T-ASOFLOAD 7): on the 606 largest standard quarter, 400 `as_of` reads with 50 in flight all answered 200, slowest 0.146 s. Five past days equal the world's exposure rows (6,257 to 7,005 rows each).
   - **Regression:** the whole stage-2 set (Q-…) and stage-1 set (P-…) through the client that checks and strips `requires` and `via`. This includes Q-DUR and P-DUR hard kills, Q-S1IMPORT, Q-GROUP and Q-RULESG.
4. **Extra rule seeds** (`d1-extra-rules.log`): eight more random 28-day histories (seeds 61..68, 12 deployments, slots 1..8). Rules 3 and 4 held on every plan (brute force) and the past reads equal my model: **16/16**.
5. **Unit tests** (T-36): 80 tests OK in the image's Python on the clean clone (`d1-unittest.log`, 274 s), including the brute-force comparisons of the set search.
6. **Dashboard** (T-42): `review/stage-2/dash.py` **152/152** (`d1-dash.log`). I looked at the screenshots at 390×844 and 1440×900 myself for every state: unchanged from stage 2, with no stage in the title.
7. **Simulator, 18 quarters** (T-33, T-34): every quarter played to the end with no WorldError. `audit` passed on all of them, including the simulator's rule-3 `conflict` and exact rule-4 `closing` check on every plan and the reads of the past. Slowest request: **0.320 s**.

## Objective (T-35, `d1-objective.json`)

| Profile | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | Mean score |
|---|---|---|---|---|---|---|---|---|
| standard | 81,251,945 (62.4) | 84,482,956 (63.7) | 72,406,541 (53.1) | 120,698,969 (64.4) | 43,932,896 (70.8) | 406,386,852 (62.0) | 134,860,026.5 | 62.7 |
| shared | 80,313,431 (73.9) | 78,034,613 (76.7) | 73,716,922 (69.5) | 126,624,666 (71.7) | 49,917,425 (81.3) | 422,225,201 (74.9) | 138,472,043.0 | 74.7 |
| staggered | 82,740,297 (72.6) | 82,838,623 (75.7) | 69,138,592 (71.6) | 123,299,680 (71.5) | 45,386,045 (82.1) | 414,536,286 (74.8) | 136,323,253.8 | 74.7 |

Overall mean loss **136,551,774.4**, mean score **70.7**. Every quarter is better than baseline-3. The six quarters the engineer reported (101 and 606 under each profile) match my measurement exactly.

## Reading

- The WO-1 copy (`e07d4ce`) is byte-identical to `stage-2/` at dc78c437. The renames come in their own commit before any behaviour change.
- All nine commits are by `engineer <engineer@seats.invalid>`, only in `stage-3/`, with no attribution trailers. `git diff 8424364 c91a3722 -- ':!stage-3' ':!review'` is empty: no frozen folder or `plan/` file was touched. The tree is clean.
- Mentions of stage 2 in the documents cite the spec's stage-2 sections or describe the stage-2 import. None describes `stage-3/` as stage 2.
- The planner docstring states the policy and its step limits. I read `app/bundles.py` against D-64..D-67:
  - Rule 3 checks requirements of each upgrade and requirements on it. An unrun requirement is dead.
  - Repairs are exactly the versions that make the broken requirement hold.
  - The "kinds" reduction keys on where a version falls among all requirement-range ends for the package, the release's own requires and the slot cost. These are all the search can tell apart.
  - Existence is exact; the step limits only choose among sets.
  - The rule-4 fill pass skips a site only when its plan upgrades and its relevant taken slots are unchanged.
- No seed, profile or sample-data literals appear in the code. The export signing keys are constants, as in stages 1 and 2. They are not credentials.

## Findings

None.

## Verdict

**ACCEPT** `c91a37224d49985b50b3a675b768b79344d44aaa` as the stage-3 correctness delivery. Last accepted measurement: overall mean loss 136,551,774.4, mean score 70.7 (standard 134,860,026.5, shared 138,472,043.0, staggered 136,323,253.8). Per D-73, `stage-3/` stays open for WO-8.
