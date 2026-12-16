# Stage 1 objective (brief §5)

Score per seed: `held.quarter_score(loss, baseline_loss)`. Seeds 101..505 use `make_quarter(seed)`,
606 uses `make_quarter(606, **largest())`. Measured with `review/stage-1/measure.py`.

## Baseline: inspector's own build of spec §14 (`review/stage-1/baseline/`, image `exposure-baseline`)

Built from the spec text only (commit 729a42df6084c0a8fbd4882b305c942e85b2fa23). Run on
2026-12-15, full log `baseline-run1.log`; seed 101 played twice with the same loss (deterministic).
Every quarter played to the end, `audit` passed.

| Seed | Baseline loss | Slowest (s) |
|---|---|---|
| 101 | 60,511,049 | 0.080 |
| 202 | 87,380,700 | 0.103 |
| 303 | 62,589,056 | 0.082 |
| 404 | 49,949,738 | 0.073 |
| 505 | 91,988,228 | 0.080 |
| 606 | 300,932,012 | 0.083 |
| mean | 108,891,797.2 | |

Machine-readable: `baseline-losses.json`.

## Deliveries

| Delivery (commit) | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | Mean score | Slowest (s) | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| Delivery 1 (3a428302eea22f9ad4f44d843295059fbda272b8) | 60,511,049 | 87,380,700 | 62,589,056 | 49,949,738 | 91,988,228 | 300,932,012 | 108,891,797.2 | 0.0 (all seeds = baseline) | 0.043 | ACCEPT |
| Delivery 2 (9c7d37c6890c016336d9724c5f85c0853ef2aa8f) | 33,471,276 (44.7) | 40,108,455 (54.1) | 27,923,151 (55.4) | 28,276,544 (43.4) | 45,852,303 (50.2) | 115,628,230 (61.6) | 48,543,326.5 | 51.6 | 0.033 | ACCEPT |

Delivery 2 on the inspector's own seeds (not tuned on; baseline is the inspector's §14 build):
4242: 47,611,470 vs 81,839,257 (41.8); 5151: 29,201,549 vs 51,909,283 (43.7); 6060: 27,351,441 vs 71,079,701 (61.5). Log `d2-extra-seeds.log`.

**Last accepted measurement: delivery 2 (9c7d37c6890c016336d9724c5f85c0853ef2aa8f), mean loss 48,543,326.5, mean score 51.6.**
