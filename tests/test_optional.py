"""The optional checks, switched on. Run: python3 -I -m unittest discover -s tests"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import CFG_OPTIONAL, HOME, GuardCase, g


class OptionalTest(GuardCase):
    cfg = CFG_OPTIONAL

    def merge_tool(self, name="mcp__t3-code__pull_request_merge", **tool_input):
        return self.decide("", tool=name, tool_input={"expectedHeadSha": "abc", **tool_input})

    # --- critic models
    def critic(self, model, effort=None, task="Review the plan"):
        options = {"reasoning_effort": effort} if effort else {}
        return self.decide("", tool="mcp__t3-code__delegate_task",
                           tool_input={"task": task, "target": {"model": model, "options": options}})

    def test_kimi_needs_low_effort_set(self):
        self.assertEqual(self.critic("kimi-k3.1-pro"), "deny")  # unset means high for this model
        self.assertEqual(self.critic("kimi-k3.1-pro", "high"), "deny")
        self.assertEqual(self.critic("kimi-k3.1-pro", "low"), "allow")

    def test_critics_count_as_top_tier(self):
        self.assertEqual(self.critic("gpt-6.3-astra", "medium"), "allow")
        self.assertEqual(self.critic("gemini-4-neon", "medium"), "ask")

    def test_pr_batch(self):
        # First PR into staging passes; the same branch again (a retry) passes too.
        self.assertDecision("allow", "gh pr create --base staging --title a --body b", branch="fix/a")
        self.assertDecision("allow", "gh pr create --base staging --title a --body b", branch="fix/a")
        # A second branch into the same base within the window asks.
        self.assertDecision("ask", "gh pr create --base staging --title c --body d", branch="fix/c")
        self.assertDecision("ask", "gh pr create -B staging -H fix/e --title e --body f", branch="fix/c")
        # Another base is a separate batch; a promote PR (head staging) never counts.
        self.assertDecision("allow", "gh pr create --base main --title g --body h", branch="fix/g")
        self.assertDecision("allow", "gh pr create --base main --head staging --title p --body q", branch="fix/g")
        # T3's pull_request_create MCP tool is checked the same way.
        self.assertDecision("ask", None, branch="fix/m", tool="mcp__t3-code__pull_request_create",
                            tool_input={"base": "staging", "title": "m"})

    def test_pr_batch_window(self):
        self.assertDecision("allow", "gh pr create --base staging --title a --body b", branch="fix/a")
        with mock.patch.object(g.time, "time", return_value=g.time.time() + 3 * 3600):
            self.assertDecision("allow", "gh pr create --base staging --title c --body d", branch="fix/c")

    def test_pr_footer_denied(self):
        footer = "\n\n\U0001f916 Generated with [Claude Code](https://claude.com/claude-code)"
        self.assertDecision("deny", f"gh pr create --base staging --title t --body 'Fix{footer}'")
        self.assertDecision("deny", f"gh pr create --base main --body-file - <<'EOF'\nFix{footer}\nEOF")
        self.assertDecision("deny", f"git commit -m 'Fix{footer}'")
        self.assertDecision("deny", "x", tool="mcp__t3-code__pull_request_create",
                            tool_input={"title": "t", "body": "Fix" + footer})
        with tempfile.NamedTemporaryFile("w", suffix=".md", dir=HOME / ".cache", delete=False) as f:
            f.write("Fix" + footer)
        try:
            self.assertDecision("deny", f"gh pr edit 3 --body-file {f.name}")
            self.assertDecision("deny", f"gh pr create -F {f.name}")
        finally:
            os.unlink(f.name)
        # Allowed: the Co-Authored-By trailer, bodies without the footer, and text that only talks about it.
        self.assertDecision("allow", "git commit -m 'Fix\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'")
        self.assertDecision("allow", "gh pr create --base staging --title t --body 'Fix'")
        self.assertDecision("allow", "grep -rn 'Generated with [Claude Code]' docs/")
        self.assertDecision("allow", "x", tool="mcp__t3-code__pull_request_create", tool_input={"body": "Fix"})

    def test_spawns(self):
        state = tempfile.TemporaryDirectory()
        old = os.environ.get("XDG_STATE_HOME")
        os.environ["XDG_STATE_HOME"] = state.name
        try:
            agent = lambda **kw: self.decide("", tool="Agent", tool_input={"prompt": "do x", "description": "x", **kw})
            delegate = lambda target: self.decide("", tool="mcp__t3-code__delegate_task",
                                                  tool_input={"task": "do x", "target": target})
            self.assertEqual(agent(model="opus"), "allow")      # top-tier child 1
            self.assertEqual(agent(subagent_type="fork"), "allow")  # forks count, no ask by themselves
            self.assertEqual(agent(model="claude-opus-5-5"), "ask")  # 2nd top-tier child in 30 min: no silent fan-out
            self.assertEqual(agent(model="sonnet"), "allow")    # child 4 overall
            self.assertEqual(delegate({"model": "claude-haiku-5-5"}), "ask")  # 5th child overall
            (Path(state.name) / "agent-guard" / "spawns.json").write_text("[]")
            self.assertEqual(delegate({}), "ask")  # no model: would inherit the parent's
            self.assertEqual(delegate({"model": "claude-sonnet-5-5"}), "allow")
            self.assertEqual(agent(model="haiku"), "allow")
            self.assertEqual(self.decide("ls", tool="Read", tool_input={"file_path": str(self.repo.path)}), "allow")
        finally:
            if old is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old
            state.cleanup()

    def test_effort(self):
        state = tempfile.TemporaryDirectory()
        old = os.environ.get("XDG_STATE_HOME")
        os.environ["XDG_STATE_HOME"] = state.name
        try:
            reset = lambda: (Path(state.name) / "agent-guard").mkdir(exist_ok=True) or \
                (Path(state.name) / "agent-guard" / "spawns.json").write_text("[]")
            why = "High effort because: it reviews the encryption code, where a missed bug leaks client data."

            def delegate(model, effort, task="do x", key="effort"):
                reset()
                return self.decide("", tool="mcp__t3-code__delegate_task", tool_input={
                    "title": "t", "task": task, "target": {"model": model, "options": {key: effort}}})
            self.assertEqual(delegate("claude-opus-5-5", "medium"), "allow")
            self.assertEqual(delegate("claude-opus-5-5", "high"), "deny")            # no reason in the brief
            self.assertEqual(delegate("gpt-6.2-astra", "high", key="reasoning_effort"), "deny")
            self.assertEqual(delegate("gemini-4-neon", "high", task="x\nHigh effort because: yes"), "deny")  # too thin
            self.assertEqual(delegate("gemini-4-carbon", "high", task="Review x.\n" + why), "ask")
            self.assertEqual(delegate("claude-fable-5-2", "High", task="**" + why), "ask")
            self.assertEqual(delegate("claude-sonnet-5-5", "high"), "allow")         # Sonnet, Sol, Haiku may
            self.assertEqual(delegate("gpt-6.1-sol", "high"), "allow")
            self.assertEqual(delegate("claude-sonnet-5-5", "xhigh"), "deny")         # nothing above high
            self.assertEqual(delegate("claude-haiku-5-5", "max", key="reasoningEffort"), "deny")
            self.assertEqual(delegate("claude-opus-5-5", "extra high", task=why), "deny")
            reset()
            agent = lambda **kw: self.decide("", tool="Agent", tool_input={"prompt": "do x", "description": "x", **kw})
            self.assertEqual(agent(model="opus", effort="high"), "deny")
            reset()
            self.assertEqual(agent(model="opus", effort="high", prompt="do x\n" + why), "ask")
            reset()
            self.assertEqual(agent(effort="high"), "allow")                          # no model: Sonnet by settings
            reset()
            self.assertEqual(agent(model="sonnet", effort="max"), "deny")
        finally:
            if old is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old
            state.cleanup()

    def test_merge_tool_into_staging_allowed(self):
        self.fake_gh(self.pr("staging", self.GREEN, {"context": "lint", "state": "SUCCESS"}))
        self.assertEqual(self.merge_tool(number=5, repository="o/r", method="merge"), "allow")
        self.assertEqual(self.merge_tool(), "allow")  # the branch's own PR

    def test_merge_tool_into_main_or_unknown_target_denied(self):
        self.fake_gh(self.pr("main", self.GREEN))
        self.assertEqual(self.merge_tool(number=5, repository="o/r"), "deny")
        self.fake_gh(self.pr("staging", self.GREEN), code=1)  # gh can't tell
        self.assertEqual(self.merge_tool(number=5), "deny")

    def test_merge_tool_waits_for_checks(self):
        for check in ({"name": "e2e", "status": "IN_PROGRESS", "conclusion": ""},
                      {"name": "e2e", "status": "COMPLETED", "conclusion": "FAILURE"},
                      {"context": "ci", "state": "PENDING"}):
            self.fake_gh(self.pr("staging", self.GREEN, check))
            self.assertEqual(self.merge_tool(number=5), "deny")

    def test_merge_tool_auto_stack_and_untraceable_denied(self):
        self.fake_gh(self.pr("staging", self.GREEN))
        self.assertEqual(self.merge_tool(number=5, auto=True), "deny")
        self.assertEqual(self.merge_tool(number=5, stack=True), "deny")
        self.assertEqual(self.merge_tool(number=5, environmentId="other"), "deny")
        self.assertEqual(self.merge_tool(number=5, repository="o/r", environmentId="other"), "allow")
        linear = {"pullRequest": {"id": "00000000-0000-0000-0000-000000000000"}}
        for tool in ("mcp__linear-acme__MergePullRequest", "mcp__linear-acme__EnablePullRequestAutoMerge"):
            self.assertEqual(self.decide("", tool=tool, tool_input=linear), "deny")
        # look-alikes that merge nothing
        self.assertEqual(self.decide("", tool="mcp__linear-acme__MergeIssueLabels", tool_input={}), "allow")
        self.assertEqual(self.decide("", tool="mcp__t3-code__pull_request_read", tool_input={"number": 5}), "allow")


if __name__ == "__main__":
    unittest.main()
