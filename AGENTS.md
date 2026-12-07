# AGENTS.md

A landing queue for concurrently pushed branches, with test-certificate
evidence and project plug-ins. See [README.md](./README.md).

## Repository class and branches

- A **product** repository: mainline `dev`, default branch `stable`. Feature
  work lands on `agents` by a fast-forward push and reaches `dev` through a
  promotion pull request. No CI runs on `agents`; run the gates locally
  before pushing.
- It is **public**. Commit messages, file content and links must never name
  or cite private repositories, plans, milestones, internal issue ids or
  local paths.
- It is written from scratch. Never copy code, tests or text from another
  landing-queue implementation, whatever its licence.
- It depends only on the
  [test-certificates standard](https://github.com/metacraft-labs/test-certificates-spec).
  Anything specific to one project (its check command, its generated files,
  its notifier) is a plug-in setting in that project's `.landing-queue.toml`,
  never a code path here.

## Commands

```sh
just test   # every test, against real git repositories
just lint   # byte-compiles src and tests
```

## Code

- Python 3.11 or later, standard library only, and git 2.44 or later
  (`git merge-tree --write-tree`, `git --attr-source`, `GIT_NO_LAZY_FETCH`).
- Every change comes with tests that fail before it and pass after it.
  Tests run against real git repositories (a bare origin and real clones).
  A test that uses a fake must say why in its header.
