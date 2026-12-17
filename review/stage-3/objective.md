# Stage 3 objective (brief §5)

Score per quarter: `held.quarter_score(loss, baseline_loss)`. 18 quarters: for each profile of
`world_3.PROFILES` (`standard`, `shared`, `staggered`), seeds 101..505 with
`world_3.make_quarter(seed, profile=P)` and 606 with `make_quarter(606, profile=P, **largest(P))`;
`World(q, Http(url), 3)`, `play()`, `audit()`. Measured with `review/stage-3/objective.sh` (a fresh
container per profile, `--cpus 2 --memory 3g`) and `measure.py`.

## Baseline: inspector's own build of the stage-3 "A starting policy" (`review/stage-3/baseline/`, image `exposure-baseline-3`)

Built from the specification text and brief D-72 only (never from the engineer's code), extending the
inspector's stage-2 baseline: `requires` on releases (D-50..D-53), `via` (D-54..D-56), `as_of` reads
kept as end-of-day snapshots (D-57..D-61), rule 3 with requirements (D-64) and the D-72 policy: rank
open exposures on windowed, unfrozen deployments with a closer by weight on the plan's day, then
deployment, then advisory; walk the list adding the oldest closer that rule 3 allows alone; walk again
while a walk adds anything; otherwise take the first exposure for which a set of its deployment's new
upgrades that rule 3 allows together closes it, add the set with the fewest upgrades (ties: oldest
version of the exposure's package, then of the other packages in package order), and walk again; stop
when no exposure has such a set. The set search is exact: a broken requirement is mended only by
moving its required package into range or its holder to another newer version, every branch that can
still be no larger than the best found is explored.

Every quarter played to the end with no WorldError and `audit` passing (the simulator's own rule-3
`conflict` and exact rule-4 `closing` checks on every plan, plus the reads of the past).

Two runs on 2026-12-16, logs `baseline-run1.log` and `baseline-run2.log`. Run 2 is after a speed-up of
the baseline that does not change a decision (parsed versions cached, release order cached, one
candidate's set searched once per pass; every plan of 606/shared compared in-process before and after:
identical). Both runs give the same loss on all 18 quarters.

| Profile | Seed | Baseline loss | Slowest run 2 (s) | Slowest run 1 (s) |
|---|---|---|---|---|
| standard | 101 | 216,365,506 | 0.151 | 0.325 |
| standard | 202 | 232,641,654 | 0.165 | 0.348 |
| standard | 303 | 154,480,194 | 0.160 | 0.339 |
| standard | 404 | 339,296,121 | 0.160 | 0.338 |
| standard | 505 | 150,446,142 | 0.127 | 0.245 |
| standard | 606 | 1,068,255,233 | 0.298 | 0.656 |
| shared | 101 | 308,292,132 | 0.209 | 0.381 |
| shared | 202 | 335,630,669 | 0.177 | 0.283 |
| shared | 303 | 241,775,661 | 0.161 | 0.399 |
| shared | 404 | 447,286,986 | 0.202 | 0.410 |
| shared | 505 | 267,315,166 | 0.175 | 0.387 |
| shared | 606 | 1,680,163,549 | 0.406 | 0.920 |
| staggered | 101 | 301,519,750 | 0.188 | 0.287 |
| staggered | 202 | 340,784,827 | 0.138 | 0.278 |
| staggered | 303 | 243,403,183 | 0.138 | 0.308 |
| staggered | 404 | 431,916,405 | 0.170 | 0.343 |
| staggered | 505 | 253,859,861 | 0.095 | 0.224 |
| staggered | 606 | 1,642,313,213 | 0.394 | 0.740 |
| standard | mean | 360,247,475.0 | | |
| shared | mean | 546,744,027.2 | | |
| staggered | mean | 535,632,873.2 | | |
| all | mean | 480,874,791.8 | | |

Machine-readable: `baseline-losses.json` (`"<profile>/<seed>": loss`). The baseline journals and fsyncs
every request; its latency is not a reference.

## Untuned seeds (D-74): 4242, 5151, 6060 under each profile, default sizes

Never used for tuning by anyone. Measured 2026-12-17 with `SEEDS=4242,5151,6060 objective.sh` (fresh container per
profile): baseline-3 log `baseline-extra-seeds.log` (machine-readable `baseline-extra-losses.json`), delivery 1
(c91a37224d49985b50b3a675b768b79344d44aaa, built from a clean archive) log `d1-extra-seeds.log`. Every quarter
played to the end, no WorldError, audit passed on all 18 plays; slowest delivery 1 0.169 s.

| Profile | Seed | Baseline-3 loss | Delivery 1 loss (score) |
|---|---|---|---|
| standard | 4242 | 208,755,680 | 64,467,448 (69.1) |
| standard | 5151 | 172,258,487 | 83,867,928 (51.3) |
| standard | 6060 | 109,104,515 | 39,769,057 (63.5) |
| shared | 4242 | 292,866,246 | 94,161,912 (67.8) |
| shared | 5151 | 288,049,979 | 78,183,006 (72.9) |
| shared | 6060 | 181,539,720 | 39,224,010 (78.4) |
| staggered | 4242 | 269,647,904 | 61,084,949 (77.3) |
| staggered | 5151 | 275,644,221 | 81,544,603 (70.4) |
| staggered | 6060 | 175,290,098 | 36,381,655 (79.2) |
| standard | mean | 163,372,894.0 | 62,701,477.7 (61.3) |
| shared | mean | 254,151,981.7 | 70,522,976.0 (73.0) |
| staggered | mean | 240,194,074.3 | 59,670,402.3 (75.6) |
| all | mean | 219,239,650.0 | 64,298,285.3 (70.0) |

## Deliveries

| Delivery (commit) | standard mean loss (score) | shared mean loss (score) | staggered mean loss (score) | Overall mean loss | Overall mean score | Slowest (s) | Verdict |
|---|---|---|---|---|---|---|---|
| Delivery 1, correctness (c91a37224d49985b50b3a675b768b79344d44aaa) | 134,860,026.5 (62.7) | 138,472,043.0 (74.7) | 136,323,253.8 (74.7) | 136,551,774.4 | 70.7 | 0.320 | ACCEPT |
| Delivery 2, WO-8 (50c1d1012dc7645b87fd044ec393d0580fbce407) | 119,601,498.8 (66.3) | 124,051,386.2 (77.4) | 119,656,875.8 (77.7) | 121,103,253.6 | 73.8 | 0.332 | ACCEPT |

Per quarter (loss, score): `d1-objective.json` and the table in `verdict-c91a3722.md`. Every quarter played to the end,
no WorldError, audit passed; every quarter better than baseline-3; the six quarters the engineer reported equal mine.


Delivery 2: every quarter better than delivery 1 (−2.2 % to −16.7 %) and than baseline-3; overall mean loss −11.31 %;
losses equal the engineer's report. Untuned seeds (`d2-extra-seeds.log`): mean 58,717,442.4 (delivery 1 64,298,285.3,
−8.68 %), mean score 72.7; standard 56,786,711.7, shared 64,663,306.7, staggered 54,702,309.0; each seed better than
delivery 1. Per quarter: `d2-objective.json`, `verdict-50c1d101.md`.

**Last accepted measurement: delivery 2 (50c1d1012dc7645b87fd044ec393d0580fbce407), overall mean loss 121,103,253.6,
mean score 73.8; profile means standard 119,601,498.8, shared 124,051,386.2, staggered 119,656,875.8.**

Superseded: **Last accepted measurement: delivery 1 (c91a37224d49985b50b3a675b768b79344d44aaa), overall mean loss 136,551,774.4,
mean score 70.7; profile means standard 134,860,026.5, shared 138,472,043.0, staggered 136,323,253.8.**
