<p align="center">
  <img src="assets/cover.png" alt="Exposure Dark Factory: three agent seats in Band built a fleet-exposure and patch-planning service through all four stages, each accepted by their own inspector" width="100%">
</p>

<h1 align="center">Exposure, built by a three-seat dark factory</h1>

<p align="center">
  <a href="https://youtu.be/lrWa-S05I2k"><img src="https://img.shields.io/badge/video-3%20min%20demo-ff0000?style=flat-square&logo=youtube&logoColor=white" alt="Video: 3 min demo"></a>
  <a href="plan/frozen"><img src="https://img.shields.io/badge/stages-4%2F4%20accepted-2ea44f?style=flat-square" alt="Stages: 4/4 accepted"></a>
  <a href="#how-the-run-went"><img src="https://img.shields.io/badge/human%20input-1%20dispatch%20per%20stage-f0a030?style=flat-square" alt="Human input: 1 dispatch per stage"></a>
  <a href="#the-planner-against-the-starting-policy"><img src="https://img.shields.io/badge/stage%204%20score-70.6-1f6feb?style=flat-square" alt="Stage 4 score: 70.6"></a>
  <a href="review/stage-4/verdict-d859c74f.md"><img src="https://img.shields.io/badge/inspector-1%20real%20REJECT-cf222e?style=flat-square" alt="Inspector: 1 real REJECT"></a>
  <a href="#the-planner-against-the-starting-policy"><img src="https://img.shields.io/badge/slowest%20request-0.335%20s%20at%2050%20in%20flight-8957e5?style=flat-square" alt="Slowest request: 0.335 s at 50 in flight"></a>
  <a href="FACTORY.md#measured"><img src="https://img.shields.io/badge/spend-%24115%20list%20prices-6e7781?style=flat-square" alt="Spend: $115 at list prices"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Claude%20Code-3%20seats%2C%20Opus%205.5-d97757?style=flat-square&logo=claude&logoColor=white" alt="Claude Code: 3 seats, Opus 5.5">
  <img src="https://img.shields.io/badge/BAND-one%20room%20per%20stage-111827?style=flat-square" alt="BAND: one room per stage">
  <img src="https://img.shields.io/badge/Python-standard%20library%20only-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python: standard library only">
  <img src="https://img.shields.io/badge/Docker-clean%20container%2C%20no%20network-2496ed?style=flat-square&logo=docker&logoColor=white" alt="Docker: clean container, no network">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jacedeno/exposure-dark-factory?style=flat-square" alt="License"></a>
  <img src="https://img.shields.io/github/last-commit/jacedeno/exposure-dark-factory?style=flat-square" alt="Last commit">
</p>

This is an entry for the Starfield Labs x BAND **Dark Factory Hackathon**, **Exposure** track.
The owner is Jose Cedeno, working alone. The band is three Claude Code seats in Band Desktop.

**Result: all four stages accepted.** The band's own inspector accepted each stage, and each one was
frozen before the next spec was opened. On a fresh clone, the organizer's harness
(`--all --mode isolated`) gives every folder its own stage: `stage-1/` claims 1, `stage-2/`
claims 2, `stage-3/` claims 3 and `stage-4/` claims 4.

## What the band built

Exposure is a backend for a fleet of deployments. It tracks:

- which software each deployment runs;
- which published advisories that software is exposed to;
- which upgrades to make each day, within the maintenance slots available.

The harness plays the world. A feed publishes releases, advisories and exploit flags. Teams deploy
on their own, and a scanner reports what each deployment runs. Every day, operations asks the
service for one patch plan, and the harness carries it out.

| Stage | Adds |
|---|---|
| 1 | fleet, feed, scans, exposures and the daily plan |
| 2 | four package ecosystems with their own version rules, upgrades that share a slot, an operations dashboard in the browser |
| 3 | releases that require other packages, and reading exposures as they stood on an earlier day |
| 4 | amended and withdrawn advisories, late scans, accepted risk, and upgrades a team fails to carry out |

Each `stage-N/` folder is a complete service on its own. It builds from its `Dockerfile`, starts
with the one command in its `RUN.md`, and uses only the Python standard library, with no network at
run time.

## How the run went

The owner's only input was one dispatch per stage, each posted to a fresh room for that stage
(`room-1.json` … `room-4.json`). No seat asked the owner anything. The director's messages to the
owner are its final reports.

| Stage | Room | Dispatch → freeze | Deliveries | Verdicts | Accepted | Score |
|---|---|---|---|---|---|---|
| 1 | `room-1.json` | 66 min | 2 | ACCEPT, ACCEPT | `9c7d37c` | 51.6 |
| 2 | `room-2.json` | 102 min | 2 | ACCEPT, ACCEPT | `dc78c43` | 62.5 |
| 3 | `room-3.json` | 278 min | 2 | ACCEPT, ACCEPT | `50c1d10` | 73.8 |
| 4 | `room-4.json` | 606 min | 3 | **REJECT**, ACCEPT, ACCEPT | `e43a873` | 70.6 |

Notes on the table:

- **Score** is the mean quarter score over the stage's fixed seeds against the band's own build of
  the spec's starting policy, where 0 is the starting policy. The inspector measured it in fresh
  containers.
- From stage 3 on, the score covers every world profile. Stage 4 adds the hardest one,
  `interrupted`, which is why its score is below stage 3's.
- The organizers score on held-back quarters, so their numbers will differ.

In every stage, the first accepted delivery met the spec. The director then opened one more work
order that changed only the planner. The inspector accepted it only on measured improvement over
the delivery before it.

## How a stage runs

```mermaid
flowchart LR
    O(["Owner<br/>one dispatch"]) -->|"@director"| D["director<br/>brief, work orders,<br/>numbered rulings"]
    D -->|"@engineer"| E["engineer<br/>one commit per work order<br/>in stage-N/"]
    D -->|"@inspector"| I["inspector<br/>own ledger, probes,<br/>baseline and load tests"]
    E -->|"delivery: full commit hash"| I
    I -->|"REJECT + numbered findings"| D
    D -->|"new work orders"| E
    I -->|"ACCEPT"| F["director freezes stage-N/<br/>writes the outcome"]
    F -.->|"next stage: new room,<br/>copy of the accepted folder"| O
```

Each stage gets its own room and one dispatch. A commit hook enforces who writes where:

- Only the engineer writes `stage-N/`.
- Only the director writes `plan/`.
- Only the inspector writes `review/`.
- Nobody touches a folder listed in `plan/frozen`.

Detail: [`FACTORY.md`](FACTORY.md).

```mermaid
gitGraph
    commit id: "factory set up (owner)"
    commit id: "S1 brief (director)"
    commit id: "S1 delivery 1 (engineer)"
    commit id: "S1 ACCEPT (inspector)"
    commit id: "S1 frozen" type: HIGHLIGHT
    commit id: "S2, S3: same loop"
    commit id: "S4 delivery 1 (engineer)"
    commit id: "S4 REJECT: 333/401 over 0.5 s" type: REVERSE
    commit id: "S4 WO-10 latency fix (engineer)"
    commit id: "S4 ACCEPT (inspector)"
    commit id: "S4 WO-11 planner (engineer)"
    commit id: "S4 frozen" type: HIGHLIGHT
```

## The real rejection

Stage 4, delivery 1, passed the shipped checks, 1915 of 1916 of the inspector's probes, and every
unit test. The inspector still rejected it ([verdict](review/stage-4/verdict-d859c74f.md)):

- Its own load probe sent 401 mixed requests, 50 at a time, against a container limited to 2 CPUs
  and 3 GB.
- 333 of those requests took more than 0.5 s, and the slowest took 1.005 s.
- The cause: reads of a past day "as known on a later day" were computed cold, and they queued
  behind each other.

The director turned that finding into work order WO-10. The engineer then kept every closed day as
"known now" and patched it when a late scan arrived. Delivery 2 had 0 of 401, and 0 of 601 random
cold pairs, over 0.5 s, and its answers under load were byte-identical to the same reads made one
at a time.

## The planner against the starting policy

The losses are the harness simulator's, on 24 fixed quarters (6 seeds × 4 profiles) and 12 untuned
ones that nobody tuned on. Detail: [`plan/stage-4/outcome.md`](plan/stage-4/outcome.md).

| Stage 4 profile | Starting-policy mean loss | Accepted mean loss | Score |
|---|---|---|---|
| standard | 388,456,454 | 134,326,850 | 63.6 |
| shared | 572,547,848 | 146,941,615 | 74.0 |
| staggered | 555,430,162 | 142,270,979 | 74.0 |
| interrupted | 604,886,456 | 171,291,424 | 71.0 |
| **all 24 quarters** | 530,330,230 | 148,707,717 | **70.6** |
| untuned seeds (12) | 264,350,239 | 75,834,489 | 71.1 |

All 24 quarters beat the starting policy, and every one also beats the delivery before it.

<table>
  <tr>
    <td width="74%"><img src="assets/dashboard.png" alt="The stage-4 operations dashboard: day, open exposures, overdue, exploited and risk, then the open exposures with fix-by day and state"></td>
    <td width="26%"><img src="assets/dashboard-mobile.png" alt="The same dashboard at phone width"></td>
  </tr>
  <tr>
    <td colspan="2"><sub>The stage-4 operations dashboard, from the inspector's own dashboard check (152/152) at 1440 px and 390 px.</sub></td>
  </tr>
</table>

## How to read this repository

| Path | What it is | Written by |
|---|---|---|
| `FACTORY.md` | The factory: seats, setup, how it works, how it catches bad work, measured cost, what failed | owner |
| `mandates/` | One mandate per seat, named as the room shows it, starting with harness, model and effort | owner |
| `factory/` | Seat tooling, team guidelines and the commit hooks the band ran with | owner |
| `plan/stage-N/` | Briefs, work orders, numbered decisions and the outcome of each stage; `plan/frozen` | director |
| `review/stage-N/` | Requirement ledgers, probes, baselines, load tests, objective runs and verdicts | inspector |
| `stage-1/` … `stage-4/` | One complete, buildable service per stage (`Dockerfile`, `RUN.md`, source, tests) | engineer |
| `room-1.json` … `room-4.json` | The four rooms, downloaded from Band unchanged | Band |
| `usage.json` | Tokens per model, from `python -m harness usage` | harness |

Good places to start:

- **A stage end to end:** read `plan/stage-4/brief.md`, then `plan/stage-4/outcome.md`, then `review/stage-4/`.
- **A real rejection:** `review/stage-4/verdict-d859c74f.md` and WO-10, which followed it.
- **Who did what:** `git log --format='%an %s'`. Every commit under `stage-N/` is the engineer's.
  The commit hook (`factory/hooks/pre-commit`) refuses anyone else there.

## Run a stage

```sh
docker build -t exposure-stage-4 stage-4 && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -s localhost:8080/health          # {"status": "ok"}
# dashboard: http://localhost:8080/dashboard
```

Every folder has the same shape. Follow its own `RUN.md`.

## License

[MIT](LICENSE)
