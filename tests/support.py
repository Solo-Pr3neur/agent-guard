"""Shared setup for the tests. HOME must not be under /tmp, which the guard treats as scratch space."""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "agent_guard" / "agent_guard.py"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "config.toml"

spec = importlib.util.spec_from_file_location("agent_guard", GUARD)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

HOME = g.HOME
(HOME / ".cache").mkdir(parents=True, exist_ok=True)
CFG = g.load_config(FIXTURE)  # no extra checks; merge_tools is on, as in a fresh install
CFG_OPTIONAL = {**CFG, "optional": {"enable": list(g.OPTIONAL_CHECKS)}}


class Repo:
    """A throwaway git repo with a 'main' and a 'feat' branch."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(dir=HOME / ".cache")
        self.path = Path(self.tmp.name)
        run = lambda *a: subprocess.run(["git", "-C", str(self.path), *a], check=True, capture_output=True)
        run("init", "-q", "-b", "main")
        run("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init")

    def checkout(self, branch):
        subprocess.run(["git", "-C", str(self.path), "checkout", "-q", "-B", branch], check=True)


class GuardCase(unittest.TestCase):
    cfg = CFG

    @classmethod
    def setUpClass(cls):
        cls.repo = Repo()

    @classmethod
    def tearDownClass(cls):
        cls.repo.tmp.cleanup()

    def setUp(self):
        # Each test gets its own guard state (spawn and PR-create logs), so tests never see each other's calls,
        # and never touches the real ~/.local/state. Subprocesses read the same test config.
        self._state = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"XDG_STATE_HOME": self._state.name, "AGENT_GUARD_CONFIG": str(FIXTURE)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._state.cleanup)

    def decide(self, command, branch="feat", cwd=None, tool="Bash", tool_input=None):
        self.repo.checkout(branch)
        ctx = g.Ctx(self.cfg, str(cwd or self.repo.path), str(cwd or self.repo.path))
        return g.evaluate(tool, tool_input if tool_input is not None else {"command": command}, ctx).level

    def assertDecision(self, expected, command, **kw):
        self.assertEqual(self.decide(command, **kw), expected, command)

    def fake_gh(self, rows, code=0):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gh = Path(tmp.name) / "gh"
        gh.write_text(f"#!/bin/sh\ncat <<'EOF'\n{json.dumps(rows)}\nEOF\nexit {code}\n")
        gh.chmod(0o755)
        p = mock.patch.dict(os.environ, {"PATH": f"{tmp.name}:{os.environ['PATH']}"})
        p.start()
        self.addCleanup(p.stop)

    def pr(self, base="staging", *checks):
        return {"number": 5, "baseRefName": base, "statusCheckRollup": list(checks)}

    GREEN = {"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}
