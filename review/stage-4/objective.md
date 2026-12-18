# Stage 4 objective (brief §5)

Score per quarter: `held.quarter_score(loss, baseline_loss)`. 24 quarters: for each profile of
`world_4.PROFILES` (`standard`, `shared`, `staggered`, `interrupted`), seeds 101..505 with
`world_4.make_quarter(seed, profile=P)` and 606 with `make_quarter(606, profile=P, **largest(P))`;
`World(q, Http(url), 4)`, `play()`, `audit()`. Measured with `review/stage-4/objective.sh` (a fresh
container per profile, `--cpus 2 --memory 3g`) and `measure.py`.

## Baseline: inspector's own build of the stage-4 "A starting policy" (`review/stage-4/baseline/`, image `exposure-baseline-4`)

Built from the specification text and brief D-95 only (never from the engineer's code), extending the
inspector's stage-3 baseline: amendments, withdrawals, `since`, exposures as runs of moments with late
scans, `known` reads as the as_of read over the known prefix, acceptances; the D-72 policy with the
list (a) and the fallback (d) taking only exposures open now and not accepted on the plan's day,
weights per D-83 on the plan's day (current severity and its fix-by, x10 from `exploited_day`, 0 while
accepted).

Run 1 (2026-12-17, baseline `df560a4`, log `baseline-run1.log`): 23 quarters played, shared/606 broke
on the baseline's own latency (a plan over 1 s on 2 CPUs). Speed-up `40f1f6e` changes no decision
(each deployment's moment walk kept and moved on by later moments, rebuilt after a late scan; set
searches memoised within a plan; probes 306/306 and in-process losses on standard/101, shared/202 and
two small quarters identical before and after). Run 2 (2026-12-18, `40f1f6e`, log `baseline-run2.log`):
all 24 quarters played, no WorldError, `audit` passing (simulator's rule-3 `conflict`, exact rule-4
`closing` with acceptances, reads of the past and the `known` reads); every quarter run 1 finished has
the same loss in run 2. Run 2's losses are the baseline.

| Profile | Seed | Baseline loss (run 2) | Slowest run 2 (s) | Run 1 loss |
|---|---|---|---|---|
| standard | 101 | 220,210,916 | 0.310 | 220,210,916 |
| standard | 202 | 238,451,058 | 0.301 | 238,451,058 |
| standard | 303 | 157,646,535 | 0.274 | 157,646,535 |
| standard | 404 | 388,108,696 | 0.347 | 388,108,696 |
| standard | 505 | 165,842,605 | 0.244 | 165,842,605 |
| standard | 606 | 1,160,478,915 | 0.826 | 1,160,478,915 |
| shared | 101 | 308,743,487 | 0.292 | 308,743,487 |
| shared | 202 | 345,994,718 | 0.283 | 345,994,718 |
| shared | 303 | 244,070,684 | 0.257 | 244,070,684 |
| shared | 404 | 481,832,035 | 0.306 | 481,832,035 |
| shared | 505 | 286,609,390 | 0.287 | 286,609,390 |
| shared | 606 | 1,768,036,771 | 0.787 | broke (a plan over 1 s) |
| staggered | 101 | 302,494,536 | 0.328 | 302,494,536 |
| staggered | 202 | 348,323,270 | 0.326 | 348,323,270 |
| staggered | 303 | 241,921,492 | 0.308 | 241,921,492 |
| staggered | 404 | 476,461,354 | 0.348 | 476,461,354 |
| staggered | 505 | 263,056,341 | 0.247 | 263,056,341 |
| staggered | 606 | 1,700,323,980 | 0.809 | 1,700,323,980 |
| interrupted | 101 | 330,483,372 | 0.324 | 330,483,372 |
| interrupted | 202 | 359,444,667 | 0.332 | 359,444,667 |
| interrupted | 303 | 259,211,336 | 0.287 | 259,211,336 |
| interrupted | 404 | 496,268,136 | 0.344 | 496,268,136 |
| interrupted | 505 | 297,399,087 | 0.287 | 297,399,087 |
| interrupted | 606 | 1,886,512,138 | 0.818 | 1,886,512,138 |
| standard | mean | 388,456,454.2 | | |
| shared | mean | 572,547,847.5 | | |
| staggered | mean | 555,430,162.2 | | |
| interrupted | mean | 604,886,456.0 | | |
| all | mean | 530,330,230.0 | | |

Machine-readable: `baseline-losses.json` (`"<profile>/<seed>": loss`), full rows `baseline-objective.json`.
The baseline journals and fsyncs every request; its latency is not a reference.

## Untuned seeds (D-74 as carried): 4242, 5151, 6060 under each profile, default sizes

Never used for tuning by anyone. Measured 2026-12-17 with `SEEDS=4242,5151,6060 objective.sh` on baseline
`df560a4` (decisions identical to `40f1f6e`), log `baseline-extra-seeds.log`, machine-readable
`baseline-extra-losses.json`. All 12 played, no WorldError, audit passing.

| Profile | Seed | Baseline-4 loss |
|---|---|---|
| standard | 4242 | 236,621,279 |
| standard | 5151 | 217,376,250 |
| standard | 6060 | 123,341,385 |
| shared | 4242 | 332,305,768 |
| shared | 5151 | 328,955,521 |
| shared | 6060 | 192,015,342 |
| staggered | 4242 | 299,877,827 |
| staggered | 5151 | 330,800,253 |
| staggered | 6060 | 195,612,844 |
| interrupted | 4242 | 358,199,111 |
| interrupted | 5151 | 349,526,099 |
| interrupted | 6060 | 207,571,185 |
| standard | mean | 192,446,304.7 |
| shared | mean | 284,425,543.7 |
| staggered | mean | 275,430,308.0 |
| interrupted | mean | 305,098,798.3 |
| all | mean | 264,350,238.7 |

## Deliveries

(results per delivery are added below with their verdicts)

### Delivery 1 (`d859c74fdd890ac6e15f1a63135a1bde9f6e8c13`, correctness) — 2026-12-18

`objective.sh` on an image built from a clean clone of the commit (log `d1-objective.log`, rows
`d1-objective.json`; untuned `d1-extra-seeds.log`, `d1-extra-objective.json`). All 24 + 12 quarters played,
no WorldError, `audit` passing; slowest request 0.353 s (standard 606) on the fixed quarters, 0.200 s on
the untuned. Every quarter better than baseline-4. Loss (score) per quarter:

| Profile | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | Mean score |
|---|---|---|---|---|---|---|---|---|
| standard | 89,953,091 (59.2) | 102,247,313 (57.1) | 75,246,071 (52.3) | 141,072,195 (63.7) | 57,807,521 (65.1) | 427,865,976 (63.1) | 149,032,027.8 | 60.1 |
| shared | 91,586,695 (70.3) | 96,116,868 (72.2) | 78,414,867 (67.9) | 151,703,368 (68.5) | 62,305,078 (78.3) | 478,882,562 (72.9) | 159,834,906.3 | 71.7 |
| staggered | 92,462,685 (69.4) | 101,362,578 (70.9) | 75,441,211 (68.8) | 144,253,807 (69.7) | 58,853,422 (77.6) | 469,454,880 (72.4) | 156,971,430.5 | 71.5 |
| interrupted | 109,189,788 (67.0) | 114,853,900 (68.0) | 91,864,291 (64.6) | 174,811,475 (64.8) | 72,172,790 (75.7) | 579,657,741 (69.3) | 190,424,997.5 | 68.2 |
| all |  |  |  |  |  |  | 164,065,840.5 | 67.9 |

Untuned seeds 4242, 5151, 6060:

| Profile | 4242 | 5151 | 6060 | Mean loss | Mean score |
|---|---|---|---|---|---|
| standard | 84,461,395 (64.3) | 92,949,940 (57.2) | 48,768,585 (60.5) | 75,393,306.7 | 60.7 |
| shared | 119,988,396 (63.9) | 94,903,058 (71.2) | 49,974,638 (74.0) | 88,288,697.3 | 69.7 |
| staggered | 84,159,635 (71.9) | 92,140,947 (72.1) | 50,602,702 (74.1) | 75,634,428.0 | 72.7 |
| interrupted | 138,502,177 (61.3) | 110,451,339 (68.4) | 63,900,288 (69.2) | 104,284,601.3 | 66.3 |
| all |  |  |  | 85,900,258.3 | 67.3 |

### Delivery 2 (`ddcc47d88ba6e22265344480e8ccd6de15b33fd5`, correctness, WO-10) — 2026-12-18 — **accepted**

All 24 quarters and the 12 untuned quarters played on fresh containers (`--cpus 2 --memory 3g`): no
WorldError, `audit` passing, slowest request 0.311 s (fixed) and 0.162 s (untuned). **Every loss equals
delivery 1's quarter for quarter** (36 of 36 compared: `d2-objective.json`, `d2-extra-objective.json`
against `d1-objective.json`, `d1-extra-objective.json`), so the tables of delivery 1 above hold unchanged:

| | Mean loss | Mean score |
|---|---|---|
| 24 quarters | 164,065,840.5 | 67.9 (standard 60.1, shared 71.7, staggered 71.5, interrupted 68.2) |
| 12 untuned | 85,900,258.3 | 67.3 |
| baseline-4, 24 quarters | 530,330,230.0 | — |

This is the **last accepted measurement** for brief §5 (objective deliveries are compared with it).

### Delivery 3 (`e43a8739276978faffcd21dd3aecbce2cd5de2d3`, WO-11 planner objective) — 2026-12-18 — **accepted**

Fresh container per quarter (`--cpus 2 --memory 3g`), image from a clean clone of the commit. All 24 + 12 quarters played, no WorldError, `audit` passing; slowest request 0.277 s (fixed), 0.162 s (untuned). Logs `d3-objective.log`, `d3-objective.json`, `d3-extra-seeds.log`, `d3-extra-objective.json`; tables from `compare.py` against delivery 2:
24 fixed quarters: loss (change against the accepted delivery)

| Profile | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | vs accepted |
|---|---|---|---|---|---|---|---|---|
| standard | 84,744,558 (-5.8 %) | 90,005,656 (-12.0 %) | 70,609,271 (-6.2 %) | 131,051,487 (-7.1 %) | 51,325,225 (-11.2 %) | 378,224,904 (-11.6 %) | 134,326,850.2 | -9.87 % |
| shared | 85,675,419 (-6.5 %) | 85,896,163 (-10.6 %) | 74,357,486 (-5.2 %) | 135,309,471 (-10.8 %) | 57,963,108 (-7.0 %) | 442,448,043 (-7.6 %) | 146,941,615.0 | -8.07 % |
| staggered | 87,506,262 (-5.4 %) | 88,850,790 (-12.3 %) | 70,341,386 (-6.8 %) | 130,928,820 (-9.2 %) | 53,977,348 (-8.3 %) | 422,021,267 (-10.1 %) | 142,270,978.8 | -9.37 % |
| interrupted | 102,893,399 (-5.8 %) | 104,145,334 (-9.3 %) | 84,863,066 (-7.6 %) | 152,534,343 (-12.7 %) | 69,394,852 (-3.8 %) | 513,917,551 (-11.3 %) | 171,291,424.2 | -10.05 % |
| all |  |  |  |  |  |  | 148,707,717.0 | -9.36 % |

O-07 no quarter worse than baseline-4: met
O-07 overall mean 148,707,717.0 < accepted 164,065,840.5: met
O-07 standard mean 134,326,850.2 <= 1.02 x 149,032,027.8 = 152,012,668.4: met
O-07 shared mean 146,941,615.0 <= 1.02 x 159,834,906.3 = 163,031,604.5: met
O-07 staggered mean 142,270,978.8 <= 1.02 x 156,971,430.5 = 160,110,859.1: met
O-07 interrupted mean 171,291,424.2 <= 1.02 x 190,424,997.5 = 194,233,497.5: met
quarters worse than the accepted delivery: none
slowest request over the 24: 0.277 s; 606 quarters: standard 0.277, shared 0.237, staggered 0.147, interrupted 0.24

12 untuned quarters (report only): loss (change against the accepted delivery)

| Profile | 4242 | 5151 | 6060 | Mean loss | vs accepted |
|---|---|---|---|---|---|
| standard | 73,319,904 (-13.2 %) | 87,752,048 (-5.6 %) | 42,596,338 (-12.7 %) | 67,889,430.0 | -9.95 % |
| shared | 107,946,971 (-10.0 %) | 81,808,017 (-13.8 %) | 43,698,901 (-12.6 %) | 77,817,963.0 | -11.86 % |
| staggered | 74,567,575 (-11.4 %) | 82,362,687 (-10.6 %) | 43,846,783 (-13.4 %) | 66,925,681.7 | -11.51 % |
| interrupted | 122,143,353 (-11.8 %) | 94,310,768 (-14.6 %) | 55,660,521 (-12.9 %) | 90,704,880.7 | -13.02 % |
| all |  |  |  | 75,834,488.8 | -11.72 % |

untuned slowest 0.162 s; quarters worse than accepted: none; worse than baseline-4: none

Mean score 70.6 (standard 63.6, shared 74.0, staggered 74.0, interrupted 71.0); untuned 71.1. This is now the **last accepted measurement**.
