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
| `app/service.py` | routing, check order (spec §4), callers (§5), retries (§12), yanks and freezes, `as_of` reads, export/import (§13) including stage-1 and stage-2 exports |
| `app/requests.py` | body validation, including a release's `requires` |
| `app/state.py` | state, operations, exposures, summary, and the history `as_of` reads (deployment views, exposure instances, what was open at the end of each day) |
| `app/graph.py` | requirements between the packages a deployment runs: top-level packages and `via` |
| `app/bundles.py` | rule 3 with requirements for one deployment's upgrades together, and the exact search for a set of upgrades rule 3 allows (rule 4) |
| `app/planner.py` | the planner (§10, §11): the decision logic behind the quarter's loss; its docstring states the policy |
| `app/dashboard.html`, `app/dashboard.py` | the operations dashboard page, self-contained, served at `GET /dashboard` |
| `app/store.py` | the append-only log that makes state durable |
| `app/versions.py` | the four ecosystems: each one's version text and order |
| `app/rules.py` | ranges, names, fix-by days, weights |
| `tests/` | unit tests: `cd stage-4 && python3 -m unittest` |
