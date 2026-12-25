"""Apply the merge rule to MCP merge tools (T3, Linear, GitHub and others). On by default.

Switch off with [optional] disable = ["merge_tools"]; then only `gh pr merge` and `gh api` are checked.
Tools are matched by name, so without such a tool this does nothing.
"""
from __future__ import annotations

import re

# Not "merged", "mergeable" or "merge_status": those only read.
MERGE_TOOL = re.compile(r"(pull_?request_?(auto_?)?merge(?!d|able|_?status)|merge_?pull_?request|enqueue_?pull_?request)")


def check_merge_tool(core, name: str, tool_input: dict, ctx, d):
    """The same rule as `gh pr merge`, for MCP merge tools."""
    if "auto" in name.replace("automation", "") or tool_input.get("auto") or tool_input.get("stack"):
        d.add(core.DENY, "MERGE: agents never use auto-merge or merge a stack; the human does")
        return
    number, repo = tool_input.get("number"), tool_input.get("repository") or tool_input.get("repo")
    known = {"number", "repository", "repo", "expectedHeadSha", "method", "auto", "stack", "environmentId"}
    # A PR named another way (an internal ID), or on another machine without number and repository, can't be looked up.
    if set(tool_input) - known or (tool_input.get("environmentId") and not (number and repo)):
        d.add(core.DENY, "MERGE: can't tell which branch this PR merges into, so the human merges it. "
                    "Use a merge call that names the PR number and repository, or gh pr merge")
        return
    core.check_merge(str(number) if number else None, str(repo) if repo else None, ctx.cwd, ctx, d)


def tool_call(core, tool: str, name: str, tool_input: dict, ctx, d):
    # By name alone: agents prefix MCP tools differently (mcp__server__tool, server-tool).
    if MERGE_TOOL.search(name):
        check_merge_tool(core, name, tool_input, ctx, d)
