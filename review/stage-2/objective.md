# Stage 2 objective (brief §5)

Score per seed: `held.quarter_score(loss, baseline_loss)`. Seeds 101..505 use `world_2.make_quarter(seed)`,
606 uses `make_quarter(606, **largest())`; `World(q, Http(url), 2)`, then `audit`. Measured with
`review/stage-2/measure.py`, a fresh container per run.

## Baseline: inspector's own build of the stage-2 "A starting policy" (`review/stage-2/baseline/`, image `exposure-baseline-2`)

Built from the specification text only (stage-2 "A starting policy" over §14: ecosystems, per-ecosystem
order, slots, frozen deployments and yanked releases excluded, oldest closer that keeps the plan within
`slots` slots, walk to the end of the list). Version order cross-checked against the spec's examples and
against `world_2.order` on 4 x 14,400 random pairs: 0 differences. Run on 2026-12-15, full log
`baseline-run1.log`. Every quarter played to the end, no WorldError, `audit` passed.

| Seed | Baseline loss | Slowest (s) |
|---|---|---|
| 101 | 53,325,461 | 0.124 |
| 202 | 37,814,165 | 0.084 |
| 303 | 53,085,544 | 0.098 |
| 404 | 64,691,534 | 0.143 |
| 505 | 64,231,227 | 0.152 |
| 606 | 198,845,823 | 0.152 |
| mean | 78,665,625.7 | |

Machine-readable: `baseline-losses.json`.

Inspector's own extra seeds (never given to anyone for tuning; `make_quarter(seed)` default sizes),
log `baseline-extra-seeds.log`, machine-readable `baseline-extra-losses.json`; audit passed on each:
4242: 56,168,971; 5151: 59,257,434; 6060: 48,318,236. (The baseline journals and fsyncs every request; its latency
is not a reference.)

## Deliveries

| Delivery (commit) | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | Mean score | Slowest (s) | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| Delivery 1 (308b8dc60e6164f906d4389bf6b99a2e448bd467) | 27,207,079 (49.0) | 18,494,844 (51.1) | 19,241,291 (63.8) | 23,035,235 (64.4) | 36,283,746 (43.5) | 86,928,066 (56.3) | 35,198,376.8 | 54.7 | 0.046 | ACCEPT |

Every quarter played to the end, no WorldError, `audit` passed (log `d1-measure.log`). The losses equal
the engineer's reported losses seed for seed. No seed is worse than the baseline.

Delivery 1 on the inspector's extra seeds (measured by the engineer, same seeds): 4242 34,311,952; 5151 26,179,357; 6060 21,978,176.

| Delivery (commit) | 101 | 202 | 303 | 404 | 505 | 606 | Mean loss | Mean score | Slowest (s) | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| Delivery 2, WO-7 (dc78c437cb97633d29477d9bdbffd661ce9a99f4) | 22,434,623 (57.9) | 15,611,459 (58.7) | 16,285,977 (69.3) | 19,618,983 (69.7) | 28,076,604 (56.3) | 73,271,270 (63.2) | 29,216,486.0 | 62.5 | 0.038 | ACCEPT |

Every quarter played to the end, no WorldError, audit passed (`d2-measure.log`); losses equal the engineer's
report seed for seed. Mean loss 17.0 % below delivery 1; every seed better than delivery 1 and than baseline-2.
Inspector's extra seeds (untuned, `d2-extra-seeds.log`): 4242 28,058,383 (50.0); 5151 22,326,410 (62.3);
6060 17,521,431 (63.7); mean score 58.7; each better than delivery 1 on the same seed.

**Last accepted measurement: delivery 2 (dc78c437cb97633d29477d9bdbffd661ce9a99f4), mean loss 29,216,486.0, mean score 62.5.**
