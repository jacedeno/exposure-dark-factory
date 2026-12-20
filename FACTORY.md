# Factory

A three-seat software factory for Band Desktop. The owner writes one dispatch; a director plans
and rules, an engineer builds, an inspector checks independently, and the band works through the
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

The run judged here is `exposure`: four stages, one room each, seats on Claude Opus 5.5 (effort
high) through one Claude subscription, on one workstation (Fedora, Docker, Band Desktop 0.4.18).

| Stage | Dispatch → freeze | Deliveries | Rejections | Commits (director / engineer / inspector) | Mean score | Slowest request |
|---|---|---|---|---|---|---|
| 1 | 66 min | 2 | 0 | 4 / 4 / 5 | 51.6 | 0.033 s |
| 2 | 102 min | 2 | 0 | 4 / 9 / 5 | 62.5 | 0.038 s |
| 3 | 278 min | 2 | 0 | 3 / 10 / 4 | 73.8 | 0.332 s |
| 4 | 606 min | 3 | 1 | 5 / 6 / 12 | 70.6 | 0.335 s, 50 in flight |
| **Total** | **1,052 min** | **9** | **1** | **16 / 29 / 26** | | |

- **Time in the room files:** a seat's first and last text messages span 63, 99, 274 and 602
  minutes (1,038 in all). Each room was created and its seats seated hours before its dispatch,
  so the first event under a seat's name is its automatic "joined the conversation" notice, not
  work: counted from those notices the spans are 218, 158, 639 and 1,542 minutes. Every room
  holds exactly one human message, the dispatch, and the seats' first tool call follows it within
  five seconds.
- **Score:** the inspector's measurement of the planner against its own build of the spec's
  starting policy, on the brief's fixed quarters, in fresh containers limited to 2 CPUs and 3 GB.
  Stages 3 and 4 cover every world profile of their stage (three, then four).
- **Spend:** from `usage.json` (12 sessions: 3 seats × 4 rooms), Opus 5.5 used:

  | Tokens | Count |
  |---|---|
  | uncached input | 3,768 |
  | cache writes | 5.33M |
  | cache reads | 293.7M |
  | output | 1.50M |

  At list prices, with 5-minute cache writes, that is about **$115**: $59 cache reads, $30 output,
  $27 cache writes. The seats ran on a flat-rate subscription, so this is the equivalent API price,
  not a bill.
- **Where the time went:** it grows with the work, not with stalls.
  - Each review builds a clean clone and starts the frozen services of earlier stages for the
    import checks.
  - It then plays every objective quarter twice, once for the engineer's numbers and once for the
    inspector's.
  - In stage 4 that is 36 quarters over four profiles, plus two load bursts.
  - Stage 4's one rejection added about two and a half hours.
- **Organizer harness, fresh clone, isolated mode:** `stage-1/` to `stage-4/` each claim their
  own stage.

## What we tried that failed

- **Small open-weight seats.** The first plan was three Qwen3.8-27B seats through OpenRouter. On a
  toy staged task they passed all four stages for $3.69, but the toy was small. When the event
  dropped its small-model category, Exposure's size and its planning objective made Opus 5.5 the
  choice. The factory still supports both: the mandate's `Provider:` line picks the runtime.
- **A typed handle that notified nobody.** In the toy rehearsal a verdict typed `@lead` in its text
  but mentioned only `@maker`, and the stage stalled for 40 minutes. The team guidelines now say
  that every addressed seat goes in the mention list and is checked after posting, and that
  deliveries and verdicts mention both other seats. No judged stage stalled.
- **Band's daemon leaked `PYTHONHOME`/`PYTHONPATH`** into the seats, and the system Python failed
  to start. The seat wrappers unset both.
- **Parallel container checks** on one workstation timed out. The guidelines allow one check run
  at a time.
- **Plan latency in practice.** In the stage-1 practice run, the inspector rejected two of six
  deliveries on plan latency. In the judged run, every brief states the latency budget
  as a numbered decision before any code is written (stage 4: D-96).
- **In the judged run:**
  - Stage 4's first delivery queued cold reads of past days under 50 concurrent requests, and the
    inspector rejected it (333 of 401 requests over 0.5 s). The fix kept each closed day as known
    now and patched only what late scans touch.
  - A stage-3 inspector process was left running and was found and stopped in stage 4.
  - The inspector's first load probe placed its plan mid-burst, so some writes were refused as
    stale. It was fixed before delivery 2 was judged.
