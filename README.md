# agent-guard

A check that runs before every tool call a coding agent makes. It lets the call through, asks you first, or refuses
it. One Python file does the work, with no dependencies, for Claude Code, Copilot CLI, Codex and OpenCode.

It catches mistakes. It is not a sandbox: an agent that wants to get around it can (see
[What it can't stop](#what-it-cant-stop)).

## What it stops

| Refused | Asks you first |
|---|---|
| Pushing to `main`, `master` or `production`; force and mirror pushes; `--no-verify`; changing `core.hooksPath` | Calls that mention a live server you listed |
| Pushing to a branch whose PR is already merged | `sudo`, system packages, services, global installs |
| Merging a PR (`gh pr merge` or a merge tool) unless it goes into a shared branch (`staging` by default) with green checks; `--auto`, `--admin` | Writing outside the current project |
| Reading, printing or copying secret files (`.env`, keys, tokens) | Adding packages when the package manager has no 14-day waiting period set |
| Writing the agent's own settings, the guard, or your credentials | Changing, deleting or skipping a test that already existed |
| Printing credentials (`gh auth token`, `git credential`) | `git reset --hard`, `git clean -f` |
| Deleting repositories, changing their visibility | Killing processes by name or port |

The full rules are in [docs/reference/checks.md](docs/reference/checks.md).

Merge tools from MCP servers (GitHub, Linear, T3 and others) follow the same merge rule as `gh pr merge`. That check
is called `merge_tools` and is on by default. Without such a tool it does nothing. A tool whose call doesn't name the
PR by number and repository, as GitHub's doesn't, is always refused: the agent then uses `gh pr merge`. Switch the
check off with `disable = ["merge_tools"]` under `[optional]`.

Optional checks, off until you name them in `[optional] enable`:

| Name | What it does |
|---|---|
| `delegation` | Asks about many child agents, a second top-tier one, or high reasoning effort |
| `pr_batch` | Asks before a second PR into the same base from another branch within two hours |
| `attribution` | Refuses the "Generated with Claude Code" footer in commits, PRs and issues |

## What it can't stop

It reads the call as text before it runs. These get through:

- Another program doing the reading or pushing: `find . -name .env -exec cat {} +`, `python3 -c "open('.env')"`,
  `docker run -v .:/x alpine cat /x/.env`, `script -c '...'`.
- Names built while the command runs: `F=.env; cat $F`, `git push origin $BRANCH`, `cat .{env,}`,
  `echo .env | xargs cat`, git aliases.
- A search that walks into a secret file (`grep -r KEY .`), a script written by one call and run by the next, and
  `$(...)` inside a heredoc that isn't fed to a shell.
- `command -p` in front of a command.
- A merge tool whose name doesn't say "pull request", such as a GitLab "merge request" tool.
- Anything done outside the agent. Every agent runs as your user.

The git hook only sees pushes from your machine. Merges and pushes made on the server's website don't run it, so use
branch protection where you can.

## Install

Needs Python 3.11 or newer and git. The PR checks also need `gh`, logged in.

Put the guard somewhere agents don't work, so it can protect its own files:

```sh
git clone https://github.com/Solo-Pr3neur/agent-guard.git ~/.local/share/agent-guard
mkdir -p ~/.config/agent-guard
cp ~/.local/share/agent-guard/config.example.toml ~/.config/agent-guard/config.toml
```

Edit the config: put your own hosts under `[live]` or delete the made-up ones, and set `workspace` if agents should
write outside the current project. Then check it answers:

```sh
python3 -I ~/.local/share/agent-guard/agent_guard/agent_guard.py --check 'git push origin main'
# deny: pushing to protected branch 'main'; push a feature branch and open a PR
```

Then add the guard to your agent. The paths in `adapters/` expect the location above.

### Claude Code

Add the `PreToolUse` entry from [adapters/claude/settings.json](adapters/claude/settings.json) to
`~/.claude/settings.json`. If you already have `PreToolUse` hooks, add it to that list. Start a new session.

### Copilot CLI

```sh
mkdir -p ~/.copilot/hooks
cp ~/.local/share/agent-guard/adapters/copilot/agent-guard.json ~/.copilot/hooks/
```

### Codex

Add the entry from [adapters/codex/hooks.json](adapters/codex/hooks.json) to `~/.codex/hooks.json`, and the lines from
[adapters/codex/config.toml](adapters/codex/config.toml) to `~/.codex/config.toml`. Codex can't ask from a hook, so
every "ask" above is a refusal there.

### OpenCode

```sh
mkdir -p ~/.config/opencode/plugins
cp -r ~/.local/share/agent-guard/adapters/opencode/agent-guard ~/.config/opencode/plugins/
opencode service restart
```

[adapters/opencode/permissions.json](adapters/opencode/permissions.json) is an optional backstop for when the plugin
doesn't load; merge it into `~/.config/opencode/opencode.json`. In auto mode (`--auto`) OpenCode approves the guard's
questions itself, so only refusals hold.

### Git hook (recommended with any agent)

A `pre-push` hook that protects the same branches for every push from this machine. It replaces a global
`core.hooksPath` if you already have one, and still runs each repository's own hooks.

```sh
mkdir -p ~/.config/git-guardrails/hooks
cp ~/.local/share/agent-guard/git/hooks/dispatch ~/.config/git-guardrails/
for h in applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit prepare-commit-msg commit-msg \
         post-commit pre-rebase post-checkout post-merge pre-push post-rewrite pre-auto-gc push-to-checkout \
         sendemail-validate; do
  ln -sf ../dispatch ~/.config/git-guardrails/hooks/$h
done
git config --global core.hooksPath ~/.config/git-guardrails/hooks
```

To change the branch names: `git config --global guardrails.protected "main release"` and `guardrails.shared`.
If you really mean a blocked push: `GUARDRAILS_OVERRIDE="why" git push ...`, then type the branch name when asked.
Overrides are logged.

### QA window

While you test against staging, let HTTP calls to `qa_window_hosts` pass for a while without one question each. Only
you can open it, from a terminal.

```sh
ln -s ~/.local/share/agent-guard/agent_guard/agent-qa-window ~/.local/bin/
agent-qa-window 60     # open for 60 minutes (at most 240)
agent-qa-window close
```

## Status

Early. It grew out of the author's own setup, where these checks run day to day with Claude Code. The code as published
here has had **one live session, in Claude Code on Linux**
([how to repeat it](docs/runbooks/try-in-claude-code.md)); the other agents have not run it.

| Agent | Tested here |
|---|---|
| Claude Code | The test suite, and the one live session below |
| Copilot CLI | Output format only |
| Codex | Input shapes and output format only |
| OpenCode | The plugin, against a stand-in for OpenCode (needs Node 22.18 or newer) |

In the live session Claude Code called the guard, which refused `cat demo.pem`, `cat *.pem`, a push to `main` (plain
and inside `bash -lc`) and an edit of its own config, and asked about a `killall` and a change to an existing test. That
is what the guard's own log shows; the on-screen results and the Claude Code version weren't recorded. Merge tools, the
git hook, the QA window and the optional checks were not part of it.

Tests run on Linux with Python 3.12 and 3.14. macOS and Windows are untested.

Decisions are logged to `~/.local/state/agent-guard/decisions.log`. If the guard itself fails, or its config can't be
read, it asks rather than allows.

## Develop

```sh
python3 -I -m unittest discover -s tests
uvx ruff check .
```

`HOME` must not be under `/tmp`, which the guard treats as scratch space.

## Licence

[MIT](LICENSE).
