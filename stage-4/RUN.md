# Exposure — stage 4

From the repository root, this one command builds the image and starts the service on port 8080:

```sh
docker build -t exposure-stage-4 stage-4 && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

The service is ready when `curl -s localhost:8080/health` answers `{"status": "ok"}`. The
operations dashboard is at <http://localhost:8080/dashboard> (paste the ops token, then Open).

- `PORT` (default 8080) is the port the service listens on inside the container.
- State lives in `/data` inside the container (`DATA_DIR`). It survives `docker restart`,
  `docker kill` followed by `docker start`, and any stop that gives the process no warning:
  every state-changing answer is written to disk and fsync'd before it is sent.
- No outbound network is used at run time; the image needs only the Python standard library.

Stop and remove it with `docker rm -f exposure-stage-4`.

## Layout

| Path | What |
|---|---|
| `app/server.py` | HTTP/1.1 transport (threaded), reads `PORT` and `DATA_DIR` |
| `app/service.py` | routing, check order (spec §4), callers (§5), retries (§12), yanks, freezes, amendments, withdrawals, exploit flags with `since`, acceptances, late scans (14 days), `as_of` and `known` reads, export/import (§13) including stage-1, stage-2 and stage-3 exports |
| `app/requests.py` | body validation, including a release's `requires`, an amendment's ranges in its advisory's ecosystem, and acceptances |
| `app/state.py` | state and the operations that change it: deployments' scans and settings, advisories' revisions, withdrawals and flags, exposures as runs of moments (worked out again for a deployment when a late scan arrives), acceptances, and every day kept as known now |
| `app/timeline.py` | the timeline of moments (day, order accepted): scans, settings, advisory revisions, exposures, and how the runs of rule 2 are worked out from them |
| `app/reading.py` | reading a day (D-96): each day's exposures and summary parts kept per deployment, and the views that read a day as known now or as known at the end of a later day (only the deployments late scans after that day touched are worked out again, once per set of scans) |
| `app/graph.py` | requirements between the packages a deployment runs: top-level packages and `via` |
| `app/bundles.py` | rule 3 with requirements for one deployment's upgrades together, and the exact search for a set of upgrades rule 3 allows (rule 4) |
| `app/planner.py` | the planner (§10, §11): the decision logic behind the quarter's loss; its docstring states the policy |
| `app/dashboard.html`, `app/dashboard.py` | the operations dashboard page, self-contained, served at `GET /dashboard` |
| `app/store.py` | the append-only log that makes state durable |
| `app/versions.py` | the four ecosystems: each one's version text and order |
| `app/rules.py` | ranges, names, fix-by days, weights |
| `tests/` | unit tests: `cd stage-4 && python3 -m unittest` (`test_timeline` compares the service with a brute-force model on random histories; `stage*_export.json` are documents the frozen earlier services exported) |
