"""Tests for adapters/opencode/agent-guard: a fake OpenCode calls its hooks, the real guard answers.
Run with the others: python3 -I -m unittest discover -s tests (needs Node 22.18+, else skipped)."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PLUGIN = REPO / "adapters" / "opencode" / "agent-guard" / "index.ts"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "config.toml"
HARNESS = """
const plugin = (await import(process.argv[1])).default
const hooks = {}
const on = (group) => ({ hook: async (name, fn) => { hooks[group + "." + name] = fn } })
await plugin.setup({ location: { directory: process.argv[2] }, tool: on("tool"), permission: on("permission") })
const out = []
for (const step of JSON.parse(process.argv[3])) {
  const event = step.event
  try { await hooks[step.hook](event); out.push({ effect: event.effect ?? null, message: event.message ?? null }) }
  catch (e) { out.push({ error: e.message }) }
}
console.log(JSON.stringify(out))
"""


def node_ok() -> bool:
    if not shutil.which("node"):
        return False
    v = re.match(r"v(\d+)\.(\d+)", subprocess.run(["node", "--version"], capture_output=True, text=True).stdout)
    return bool(v) and (int(v[1]), int(v[2])) >= (22, 18)


@unittest.skipUnless(node_ok(), "needs Node 22.18+ (runs TypeScript directly)")
class OpenCodePluginTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        shutil.copytree(REPO / "agent_guard", self.home / ".local" / "share" / "agent-guard" / "agent_guard",
                        ignore=shutil.ignore_patterns("__pycache__"))
        config = self.home / ".config" / "agent-guard" / "config.toml"
        config.parent.mkdir(parents=True)
        # The merge and delegation tests need those optional checks.
        config.write_text(FIXTURE.read_text() + '\n[optional]\nenable = ["merge_tools", "delegation"]\n')
        self.work = self.home / "Dev" / "work"
        self.work.mkdir(parents=True)

    def play(self, *steps):
        env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        env.update(HOME=str(self.home), XDG_STATE_HOME=str(self.home / "state"))
        run = subprocess.run(["node", "--no-warnings", "--input-type=module", "-e", HARNESS, str(PLUGIN), str(self.work),
                              json.dumps(steps)], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    @staticmethod
    def before(tool, call="c1", codemode=False, message="m1", **tool_input):
        return {"hook": "tool.execute.before", "event": {"tool": tool, "input": tool_input, "id": call,
                                                         "codemode": codemode, "messageID": message}}

    @staticmethod
    def check(call="c1", message="m1", effect="allow"):
        return {"hook": "permission.evaluate",
                "event": {"effect": effect, "source": {"type": "tool", "id": call, "messageID": message}}}

    @staticmethod
    def after(call="c1"):
        return {"hook": "tool.execute.after", "event": {"id": call}}

    def test_allow_and_deny(self):
        ok, check, bad = self.play(self.before("shell", command="echo ok"), self.check(),
                                   self.before("shell", "c2", command="git commit --no-verify -m x"))
        self.assertEqual((ok.get("error"), check["effect"]), (None, "allow"))
        self.assertIn("--no-verify", bad["error"])

    def test_file_tools_are_checked(self):
        for step in (self.before("read", path=".env"), self.before("write", path="~/.config/agent-guard/x.md", content="x"),
                     self.before("edit", path=".env", oldString="a", newString="b")):
            self.assertIn("agent-guard", self.play(step)[0].get("error", ""))

    def test_mcp_merge_denied(self):
        out = self.play(self.before("t3-code_pull_request_merge", codemode=True, number=5, auto=True))
        self.assertIn("MERGE", out[0]["error"])

    def test_ask_becomes_one_approval(self):
        out = self.play(self.before("shell", command="pkill -f some-server"), self.check(), self.check(),
                        self.after(), self.check("c2"))
        self.assertEqual([x["effect"] for x in out[1:3]], ["ask", "allow"])  # one question per call
        self.assertIn("agent-guard", out[1]["message"])
        self.assertEqual(out[4]["effect"], "allow")

    def test_ask_inside_code_mode(self):
        """MCP tools run inside `execute`; the permission check then names the outer call."""
        out = self.play(self.before("t3-code_delegate_task", "inner", codemode=True, task="x"), self.check("outer"),
                        self.check("other", message="m2"), self.after("inner"), self.check("outer"))
        self.assertEqual([x["effect"] for x in (out[1], out[2], out[4])], ["ask", "allow", "allow"])

    def test_missing_or_broken_guard_refuses(self):
        guard = self.home / ".local" / "share" / "agent-guard" / "agent_guard" / "agent_guard.py"
        guard.write_text("print('not json')")
        self.assertIn("refused", self.play(self.before("shell", command="echo ok"))[0]["error"])
        guard.unlink()
        self.assertIn("refused", self.play(self.before("shell", command="echo ok"))[0]["error"])


if __name__ == "__main__":
    unittest.main()
