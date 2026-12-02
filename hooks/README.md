# Guardrail hooks (mandatory)

Committed git hooks that refuse to **publish** private data and run the tests before a push.

## Activate (once per clone)

```sh
git config core.hooksPath hooks
```

That is the only setup. Hooks are not auto-enabled on clone (git security), so this line is
required — it is also listed in each repo's local `AGENTS.local.md`.

## What it blocks

- **pre-commit** — refuses to commit if the staged change contains the owner's car VIN, the
  work username/email, or an absolute home-directory path; also refuses the work git identity.
- **pre-push** — scans tracked text and author/committer addresses in the outgoing commits,
  including intermediate commits. For each distinct pushed tip, it runs that commit's
  `hooks/run-tests.sh` from a clean Git archive. A failing test blocks the push.

The hook uses the old and new object IDs from each push update. For new refs and unavailable
remote bases, it scans all locally reachable commits. Branches and tags pointing to the same
commit share a test run. Deletions skip content checks and tests.

The content scan always excludes this `hooks/` directory, so the literal patterns in
`_guardrail.sh` never match themselves. Tune the patterns in `_guardrail.sh` (`GUARD_RE`).

## Bypass

`git commit --no-verify` / `git push --no-verify` skip hooks. Don't — that is the whole point.
