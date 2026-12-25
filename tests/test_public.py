"""What a fresh install does: built-in defaults, optional checks off, and the Codex output format."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import CFG, GUARD, HOME, ROOT, GuardCase, g

DEFAULTS = g.load_config(Path("/nonexistent/config.toml"))


class DefaultsTest(GuardCase):
    cfg = DEFAULTS

    def test_secrets_and_own_files_are_guarded_without_a_config(self):
        self.assertDecision("deny", "cat .env")
        self.assertDecision("deny", "cat ~/.ssh/id_ed25519")
        for path in (".claude/settings.json", ".codex/hooks.json", ".config/agent-guard/config.toml",
                     ".local/share/agent-guard/agent_guard/agent_guard.py", ".local/state/agent-guard/qa-window.json"):
            self.assertDecision("deny", "x", tool="Write", tool_input={"file_path": str(HOME / path), "content": "x"})
        self.assertDecision("deny", "git push origin main")

    def test_no_workspace_and_no_live_hosts_by_default(self):
        self.assertDecision("ask", "x", tool="Write", tool_input={"file_path": str(HOME / "Dev/other/a.txt")})
        self.assertDecision("allow", "curl -s https://api.example.com/v1/x")

    def test_optional_checks_are_off(self):
        spawn = {"prompt": "do x", "description": "x", "model": "opus", "effort": "max"}
        for _ in range(6):
            self.assertDecision("allow", "spawn", tool="Agent", tool_input=spawn)
        self.assertDecision("allow", "gh pr create --base staging --title a --body b", branch="fix/a")
        self.assertDecision("allow", "gh pr create --base staging --title c --body d", branch="fix/c")
        self.assertDecision("allow", "git commit -m 'Generated with Claude Code'")
        self.assertDecision("deny", "x", tool="mcp__github__merge_pull_request", tool_input={"pullNumber": 1})  # on by default
        self.assertDecision("deny", "gh pr merge 5 --auto")  # gh itself stays checked

    def test_guard_protects_the_copy_it_runs_from(self):
        for path in (GUARD, ROOT / "agent_guard" / "optional" / "delegation.py"):
            self.assertDecision("deny", "x", tool="Write", tool_input={"file_path": str(path), "content": "x"})

    def test_a_file_replaces_only_the_keys_it_names(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write('[secrets]\nname_globs = ["*.vault"]\n')
        self.addCleanup(os.unlink, f.name)
        cfg = g.load_config(Path(f.name))
        self.assertEqual(cfg["secrets"]["name_globs"], ["*.vault"])
        self.assertEqual(cfg["secrets"]["home_paths"], g.DEFAULTS["secrets"]["home_paths"])
        self.assertEqual(cfg["paths"]["protected"], g.DEFAULTS["paths"]["protected"])

    def test_example_config_loads(self):
        cfg = g.load_config(ROOT / "config.example.toml")
        g.Ctx(cfg, str(self.repo.path), str(self.repo.path))
        self.assertEqual(cfg["optional"]["enable"], [])
        for section, values in g.DEFAULTS.items():
            if section != "live":  # the example shows made-up hosts
                self.assertEqual(cfg[section], {**values, **cfg[section]})
        for key in ("protected", "always_writable"):
            self.assertEqual(cfg["paths"][key], g.DEFAULTS["paths"][key])
        self.assertEqual(cfg["secrets"], g.DEFAULTS["secrets"])


class OutputTest(GuardCase):
    def run_guard(self, fmt, payload, config=None):
        env = {**os.environ, "AGENT_GUARD_CONFIG": str(config)} if config else None
        out = subprocess.run([sys.executable, "-I", str(GUARD), "--format", fmt], input=payload, env=env,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout) if out.stdout else None

    def call(self, command):
        return json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(self.repo.path)})

    def test_codex_refuses_what_others_ask(self):
        ask = self.call("pkill node")
        self.assertEqual(self.run_guard("claude", ask)["hookSpecificOutput"]["permissionDecision"], "ask")
        answer = self.run_guard("codex", ask)["hookSpecificOutput"]
        self.assertEqual(answer["permissionDecision"], "deny")
        self.assertIn("can't ask", answer["permissionDecisionReason"])
        self.assertIsNone(self.run_guard("codex", self.call("ls")))

    def test_broken_config_never_allows(self):
        for text in ("not = [toml", '[optional]\nenable = ["no_such_check"]\n'):
            with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
                f.write(text)
            self.addCleanup(os.unlink, f.name)
            answer = self.run_guard("claude", self.call("ls"), config=f.name)["hookSpecificOutput"]
            self.assertEqual(answer["permissionDecision"], "ask", text)
            answer = self.run_guard("codex", self.call("ls"), config=f.name)["hookSpecificOutput"]
            self.assertEqual(answer["permissionDecision"], "deny", text)

    def test_adapter_files_point_at_the_same_install_path(self):
        for path, fmt in (("claude/settings.json", "claude"), ("codex/hooks.json", "codex"),
                          ("copilot/agent-guard.json", "copilot")):
            text = (ROOT / "adapters" / path).read_text()
            json.loads(text)
            self.assertIn(".local/share/agent-guard/agent_guard/agent_guard.py", text)
            self.assertIn(f"--format {fmt}", text)
        json.loads((ROOT / "adapters" / "opencode" / "permissions.json").read_text())
        self.assertIn(".local/share/agent-guard/agent_guard/agent_guard.py",
                      (ROOT / "adapters" / "opencode" / "agent-guard" / "index.ts").read_text())


class StateTest(unittest.TestCase):
    def test_optional_checks_keep_state_in_the_guard_folder(self):
        with tempfile.TemporaryDirectory() as state, mock.patch.dict(os.environ, {"XDG_STATE_HOME": state}):
            cfg = {**CFG, "optional": {"enable": ["delegation"]}}
            g.evaluate("Agent", {"prompt": "x", "model": "sonnet"}, g.Ctx(cfg, str(ROOT), str(ROOT)))
            self.assertTrue((Path(state) / "agent-guard" / "spawns.json").is_file())


if __name__ == "__main__":
    unittest.main()
