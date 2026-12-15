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
