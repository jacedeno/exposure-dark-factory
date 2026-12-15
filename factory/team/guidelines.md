# Team guidelines

Shared by every seat of the band. Each seat's own mandate says what it owns; this file says how the
three work together.

## The room

- Address every message to the seat it is for, by `@handle`: `@director`, `@engineer`,
  `@inspector`. A message with no handle is a note to yourself.
- A handle typed in the text notifies nobody. Put every seat the message is for in the message's
  mention list, and after posting check that the room shows each of them as mentioned; if one is
  missing, post again to that seat. A seat that is not mentioned never wakes up. Verdicts and
  deliveries always mention both other seats.
- Handoffs carry the complete task text. Long ones are split into numbered parts (`1/4`, `2/4`, …).
- Every delivery, verdict and ruling names the commit it refers to by its full hash.
- The owner is not part of the band. After the dispatch, nobody writes to the owner except the
  director's final report.

## The repository

All seats work in the one result repository whose absolute path the dispatch gives. Nobody creates
another repository or works in a copy only it can see.

| Path | Owner |
|---|---|
| increment folders | engineer |
| `plan/` (briefs, decisions, outcomes, `plan/frozen`, the final report) | director |
| `review/` (ledgers, probes, verdicts) | inspector |
| everything else (`factory/`, `mandates/`, top-level documents) | the owner, before the dispatch |

Commit only inside the paths you own, with your seat identity:

```sh
git -c user.name=<seat> -c user.email=<seat>@seats.invalid commit -m "<what and why>"
```

The repository's commit hook (`factory/hooks/pre-commit`) refuses a commit that touches a path its
author does not own or a folder listed in `plan/frozen`. Never bypass it (`--no-verify`). If it
refuses you, you are in the wrong path; ask the owner of that path.

Commit messages carry no attribution lines: no `Co-Authored-By` trailer, no "Generated with" line,
no robot emoji. `factory/hooks/commit-msg` refuses them; remove the line and commit again.

Never amend, rebase, squash or force-push. History is evidence.

## The machine

- One check run at a time on the machine. Before starting one, say so in the room; when it ends,
  say so again. If another run is going, prepare something else meanwhile.
- Clean up what you start: containers, networks and temporary folders you created for a check.
- Credentials come from the environment and never enter the repository, a commit message or the room.
