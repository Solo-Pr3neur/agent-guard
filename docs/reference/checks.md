---
type: reference
title: What the guard decides
updated: 2026-12-25
---

# What the guard decides

Every call ends in **allow**, **ask** (one approval covers one call) or **deny**. The settings named in brackets are in
`config.example.toml`.

## Deny

- Pushing to or deleting a protected branch, including `heads/` spellings, wildcard refspecs, `:`, `--all`,
  `--branches` and `--mirror` `[git]`.
- Deleting a shared branch. Pushing to it is allowed.
- Force pushes, `--no-verify`, changing `core.hooksPath`, writing global or system git config.
- Pushing to a branch whose PR is already merged, when `gh` can tell.
- `gh pr merge` into anything but a shared branch, or with checks that aren't green, or when `gh` can't tell the
  target; `--auto` and `--admin`; `gh api` writes to merges, branch refs, protection, keys and secrets; GraphQL merges.
- The same merge rule for MCP merge tools, matched by name (`merge_pull_request`, `pull_request_merge`,
  `enable_pull_request_auto_merge`, `enqueue_pull_request` and the like): auto-merge and stack merges are refused, and
  so is a call that doesn't name the PR number and repository in arguments the guard knows (`number`, `repository`).
  On by default (`merge_tools`); `[optional] disable = ["merge_tools"]` switches it off.
- `gh repo delete`, `gh repo archive`, changing visibility, printing tokens, `git credential`.
- Reading, printing, copying, sourcing or `git add`ing a secret file, also through an unquoted pattern such as
  `cat .en*` `[secrets]`.
- `varlock` commands that print secret values.
- Writing a protected path. The guard's own code, config file and state folder are always protected `[paths]`.
- Setting `GUARDRAILS_OVERRIDE` or `AGENT_GUARD_*`, or opening a QA window.

The push, secret and write rules also apply inside `bash -c` (and `-lc`, `-ec`), `eval`, `$(...)`, backticks,
heredocs fed to a shell, and behind wrappers such as `sudo -u`, `env`, `nice -n`, `timeout` and `xargs`.

## Ask

- A call that mentions a live host, or an SSH alias for one. Plain GET/HEAD reads of `public_read_hosts` and exact
  `allow_urls` pass; so do HTTP calls to `qa_window_hosts` while you hold a QA window open `[live]`.
- `sudo`, system package managers, system services, global installs, crontab changes.
- Writing outside the current project, `/tmp`, `[paths] workspace` and `always_writable`.
- Adding or updating packages with npm, pnpm, bun or uv when the manager's own waiting period is missing, shorter than
  `min_age_days` or overridden. The package manager does the blocking `[packages]`.
- Changing, deleting or switching off a test that existed before the branch started, and rewriting snapshots. New
  tests are free `[tests]`.
- `git reset --hard`, `git clean -f`, `gh secret` and `gh variable` writes.
- Killing processes picked by name or port.
- A merge into a shared branch whose PR has no checks at all.

## Codex

Codex can't ask from a hook, so `--format codex` turns every ask into a deny.

## Optional checks

Off unless named in `[optional] enable`. (`merge_tools`, above, is the one that is on.)

- `delegation` `[delegation]`: asks on a `delegate_task` without a model, more than 4 child agents in 30 minutes or a
  second top-tier one; high effort for a top-tier child needs a `High effort because: ...` line and your approval;
  denies `xhigh` and `max`.
- `pr_batch` `[pr_batch]`: asks before a second PR into the same base from another branch within 120 minutes.
- `attribution`: denies the "Generated with Claude Code" footer.

## When it fails

A bug, unreadable input or a broken config gives **ask** (**deny** under Codex), never allow. A missing config file is
not an error: the built-in defaults apply.
