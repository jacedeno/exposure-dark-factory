# Factory

A three-seat software factory for Band Desktop. The owner writes one dispatch; a director plans
and rules, an engineer builds, a inspector checks independently, and the band works through the
job increment by increment without the owner until the director's final report.

Nothing in the mandates, the team guidelines or the tooling names a particular problem. Everything
specific to a job goes into the dispatch.

## Seats

| Seat | Harness, model, provider | Owns | Never does |
|---|---|---|---|
| `director` | Claude Code, `claude-opus-5-5` (effort high), Claude subscription (clean config dir) | `plan/`: briefs with numbered work orders and decisions, rulings, freezes (`plan/frozen`), outcomes, final report | write product code, review it, ask the owner anything |
| `engineer` | Claude Code, `claude-opus-5-5` (effort high), Claude subscription (clean config dir) | increment folders: code, build, run instructions, unit tests; deliveries naming a commit | edit frozen folders, the plan or the review |
| `inspector` | Claude Code, `claude-opus-5-5` (effort high), Claude subscription (clean config dir) | `review/`: requirement ledger, own probes, verdicts | write product code, accept without evidence |

The mandates (`mandates/<seat>.md`) start with the exact harness, model and provider (and effort,
when a model takes one); `factory-seats` reads those lines to configure each seat, so the header is
what the seat really runs. `Provider: OpenRouter` runs Claude Code against OpenRouter's
Anthropic-compatible endpoint through `factory/bin/claude-openrouter`, which reads the key from
`~/.secrets/openrouter-lab.env` on the seats' machine (never from the repository).

## Stand it up

Requirements: Band Desktop 0.4.18+ signed in (`band whoami`), its daemon running, Claude Code
installed, an OpenRouter key (or a Claude Code sign-in for Anthropic seats), Git, Docker,
Python 3.12+.

```sh
# 1. A fresh result repository with the factory in it. <regex> matches the increment folders.
bin/factory-new /abs/path/result --increments '^stage-[0-9]+/' \
    --owner-name "Your Name" --owner-email you@users.noreply.github.com

# 2. Seats, team and room in Band Desktop (state goes to ~/band-work/state/<run>.env).
/abs/path/result/factory/bin/factory-seats create /abs/path/result <run>

# 3. Write the dispatch (the whole job: paths, requirements or where to read them, checks,
#    environment facts) and post it. It is the only owner message of the run.
/abs/path/result/factory/bin/factory-dispatch <run> dispatch.md

# 4. After the final report: download the room (Band console, Download full session) as
#    room.json, then measure and take the band down.
/abs/path/result/factory/bin/factory-report <run>
/abs/path/result/factory/bin/factory-seats remove <run> --room-downloaded
```

`factory-lint <mandates-dir> [--vocabulary file.json] [--words file]` checks that every mandate
has its header and names nothing from a given problem's vocabulary; `factory-new` and
`factory-seats` run it first and refuse on a finding.

## How it works

1. **Dispatch.** The owner posts one message to `@director`: the job, the repository path, the
   increments and where their requirements are, how to check them, and facts about the environment.
2. **Brief.** For each increment the director restates the requirements, splits them into
   numbered work orders, rules on every ambiguity as a numbered decision, defines the evidence it
   will accept, and commits all of it before work starts.
3. **Handoff.** The director sends the complete task to both seats by `@handle`, in numbered
   parts when long. A pointer to an earlier message is not a handoff.
4. **Build and prepare in parallel.** The engineer copies the last accepted increment forward
   (and updates every document in the copy), then builds one work order per commit. Meanwhile the
   inspector writes its requirement ledger and its own probes from the specification.
5. **Delivery.** The engineer builds from a clean checkout, runs the provided checks once, and
   posts the commit hash with what it covers.
6. **Review.** The inspector checks out exactly that commit, builds it clean, runs the provided checks
   in grading mode, its own probes and the ledger row by row, and commits a numbered `ACCEPT` or
   `REJECT` verdict with evidence.
7. **Loop or freeze.** Findings go back as work orders; an acceptance is frozen in `plan/frozen` and
   written up as the increment's outcome. The next increment's requirements are opened only then.
8. **Final report** to the owner: per increment the accepted commit, verdict, checks, deliveries and
   rejections, cost, known gaps.

## How it catches bad work

- **Independent review against the specification, not the samples.** The inspector writes probes for
  what the provided checks never exercise and rejects code shaped around sample checks or data.
- **Clean-build rule.** Both the engineer (before delivery) and the inspector (before verdict)
  build from a clean checkout following the run instructions.
- **Commit hook** (`factory/hooks/pre-commit`, installed by `factory-new`): a seat can commit only
  to the paths it owns, nobody can change a frozen folder, and the owner cannot commit inside an
  increment folder.
- **Stale documents are a rejection.** A copied-forward folder must not describe the previous
  increment anywhere.
- **Cost workload.** When the job has a measurable cost, the brief fixes a workload and the
  inspector measures cost per correct result on it every increment; an unexplained regression is a
  rejection.
- **Recovery.** Each mandate says how to rebuild state from the repository and the room after an
  interruption, so a seat that restarts continues the open work order instead of starting over.

## Design choices and what they cost

- **Three seats, one each of plan, build, check.** The smallest band where nobody reviews their own
  work and planning is not interrupted by building. Cost: the engineer is the bottleneck; the
  director keeps the inspector busy preparing while code is written.
- **Band-native setup.** Seats, team and room are created with `band agent create`, `band team` and
  `band chat`, with the mandate live-linked as each seat's instructions. No custom launcher to
  maintain; another team needs only Band Desktop and this folder.
- **Everything in Git.** Briefs, decisions, ledgers, probes and verdicts are committed by the seat
  that owns them, so the history shows who did what and every code commit traces to a work order.
- **One check run at a time.** Parallel container checks overload a workstation and time out.

## Measured

To be filled from `factory-report` after the submitted run: delivery time per increment and in
total, model spend per seat, commits per seat, deliveries and rejections per increment.

## What we tried that failed

To be filled: what the rehearsals of this factory showed and what was changed because of it.
