# test-certificates-landing-queue

A landing queue for git repositories whose landing branch takes many
concurrent pushes, such as a branch that a fleet of coding agents lands on.

> **Status:** under construction. Nothing here is usable yet.

## The problem

When many contributors push to one branch, and each push must first pass a
long check suite, a push loses whenever someone else lands while its checks
run. Each loser merges the new tip and runs the whole suite again. Under load,
a change can lose many races in a row with every attempt green.

## What the queue does

Contributors register a branch and push it. The queue:

1. collects the registered branches that have new commits;
2. merges a batch of them onto the landing branch, one merge commit per
   branch;
3. runs the project's checks once, on the merged result;
4. pushes the result with a compare-and-swap, so it lands only if the
   landing branch has not moved;
5. reports each landing, and bounces a branch that conflicts or fails, with
   the reason, to its owner. A bounce is written as a record in the shared
   record store, with the conflict hunks or the failing diagnostics, so its
   owner can read it from any machine; a one-line notice, sent through the
   project's own command, points to it.

The queue is an optimisation, not a gate. Direct pushes to the landing
branch stay allowed; a hook warns a direct pusher while a queue run is in
progress, and the queue re-runs its batch if the branch moves under it.

## Test certificates as evidence

A [test certificate](https://github.com/metacraft-labs/test-certificates-spec)
is a signed record that a named set of checks passed on an exact content of
the repository. A contributor who has merged the current landing tip and run
the checks locally can push a certificate with the branch. When the
certificate covers exactly the tree the queue would land, the queue lands it
without running those checks again.

The queue checks each certificate's signature itself, against keys it holds
in its own store: a contributor's key is enrolled when the branch is
registered. Because those keys belong to the contributors, the queue audits
a sample of these landings later by running the checks itself, when it has
nothing else to do. A key whose landing fails its audit is revoked, and
lands nothing more this way. A landing the audit cannot judge, because the
host keeps failing, is parked with its keys held, until the operator
releases it with `landing-queue fast-release`. Until a later batch passes
on top of such a landing, the queue does not assume the landing branch is
green: when a check fails there, it checks the landing branch alone first,
and bounces no one for a failure that was already there.

A plug-in may also open a docs lane. A candidate that changes only the
documentation paths the plug-in names, and carries a certificate scoped to
the documentation its checks read, lands at once on a landing tip the queue
itself pushed, without waiting for a batch.

This repository depends on the test-certificate standard and on nothing else.

## Project plug-ins

Each repository describes its own rules in a `.landing-queue.toml` file on
its landing branch: the command that runs its checks, files that are
generated from the rest of the tree and are regenerated rather than merged,
which changes count as documentation-only, and how to notify people. The
queue reads that file from the landing branch, never from a candidate branch.

The check command runs candidate code, so it gets no git configuration of
the queue's user: neither the system configuration nor the user's global
one (which could carry a credential helper, conditional includes, URL
rewrites or hooks) reaches it, only an empty global configuration of its
own. A check that needs a git setting takes it from the repository's own
configuration or sets it in the environment of the command it runs.

The queue alerts its operator when a candidate has waited too long with no
landing at all. A candidate that arrives just after a landing waits for the
gate already running, and a batch that fails costs at least two gates before
anything lands, so the default wait is two gates' time limits plus half an
hour, and at least an hour. `gate.stall_alert` sets it, and must be longer
than `gate.timeout`.

A plug-in can also name candidate checks: commands that judge each candidate
before it is merged, for a rule of the project's own (a database migration
that must be newer than the newest one on the landing branch, say). A check
exits 0 to pass a candidate and 10 to refuse it; the check's name is the
reason the candidate is bounced with, and its output goes into the bounce
record. Any other exit status is the queue's own error, and nobody is
bounced for it. A check runs from the landing branch, in a repository the
queue keeps for the purpose, and outside the wrapper the plug-in sets for
the gate, because it only reads the candidate through git. A change to a
script that a check runs therefore deserves the same review as a change to
the plug-in file itself.

## The pre-push hook

A project lists this repository's `landing-pre-push-check` hook first among
its pre-push hooks (with prek or pre-commit), or runs
`landing-queue pre-push-check` as git's own `pre-push` hook. It warns a
direct push to the landing branch while a queue run is in progress (or
refuses it, if the project says so), points direct pushers at the queue
once the project has switched to it, and refuses a rebased or force-pushed
registered branch, whose owner must merge instead. It reads the record
store from the clone `LANDING_STORE` names, and looks nowhere else, so
nothing a pushed branch carries can hide the store from it. It needs no
install, and
on a Python older than 3.11 it never refuses a push of anything but a
registered branch.

## A GitHub App per organisation

The queue pushes as a GitHub App, so its merges have an identity of their
own. This project publishes the App's manifest; each organisation creates
its own App from it and keeps its own private key. No central service holds
anyone's key.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
