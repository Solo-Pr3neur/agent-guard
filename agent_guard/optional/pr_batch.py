"""Optional check: ask before a second PR into the same base from another branch within a short time.

Enable with [optional] enable = ["pr_batch"]; settings in [pr_batch].
"""
from __future__ import annotations

import json
import re
import time


def record_pr(core, window: int, key: str, base: str, head: str) -> list[list]:
    """Log this PR create; return earlier creates in the same repo and base, from other branches, inside the window."""
    state = core.state_dir()
    state.mkdir(parents=True, exist_ok=True)
    path = state / "pr-creates.json"
    now = time.time()
    with open(path, "a+") as f:
        try:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        f.seek(0)
        try:
            rows = [r for r in json.loads(f.read() or "[]") if isinstance(r, list) and len(r) == 4]
        except (ValueError, TypeError):
            rows = []
        rows = [r for r in rows if now - float(r[0]) < window]
        f.seek(0)
        f.truncate()
        f.write(json.dumps(rows + [[now, key, base, head]]))
    return [r for r in rows if r[1] == key and r[2] == base and r[3] != head]


def pr_create(core, base: str | None, head: str | None, repo: str | None, cwd, ctx, d):
    """Asks (never blocks) when this repo already got a PR into the
    same base from another branch within pr_batch.window_minutes. Promote PRs (head = a shared branch) don't count.
    Logged before the call runs: a declined or failed create still counts once."""
    window = int(ctx.cfg.get("pr_batch", {}).get("window_minutes", 120)) * 60
    head = head or ctx.current_branch(cwd)
    if not head or head == "HEAD" or head in ctx.shared_branches or window <= 0:
        return
    key = repo or ctx._git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=cwd) or str(cwd)
    base = base or "(default)"
    try:
        earlier = record_pr(core, window, key, base, head)
    except OSError:
        return  # read-only state dir (sandbox): skip the check, never fail the call
    if earlier:
        last = max(earlier, key=lambda r: r[0])
        mins = max(1, int((time.time() - float(last[0])) // 60))
        d.add(core.ASK, f"BATCH PRs: a PR from '{last[3]}' into '{base}' was opened in this repo {mins} min ago. "
                   f"Add this work to that branch, or confirm it needs its own PR (a separate risk class such as "
                   f"money, auth, personal data or a migration, or its own review)")


def tool_call(core, tool: str, name: str, tool_input: dict, ctx, d):
    if name.startswith("mcp") and re.search(r"pull_?request_?create|create_?pull_?request", name):
        def pick(*ks):
            return next((str(tool_input[k]) for k in ks if tool_input.get(k)), None)
        pr_create(core, pick("base", "baseBranch", "base_branch", "baseRefName"),
                  pick("head", "headBranch", "head_branch", "headRefName", "branch"),
                  pick("repo", "repository"), ctx.cwd, ctx, d)
