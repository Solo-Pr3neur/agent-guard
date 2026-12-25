"""git/hooks/dispatch against a throwaway repo and a local bare remote. No network, no global git config."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from support import ROOT

DISPATCH = ROOT / "git" / "hooks" / "dispatch"


class GitHookTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        hooks = base / "hooks"
        hooks.mkdir()
        (hooks / "pre-push").symlink_to(DISPATCH)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GUARDRAILS_", "XDG_"))}
        self.env.update(HOME=str(base), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        self.work = base / "work"
        self.git("init", "-q", "--bare", str(base / "remote.git"), cwd=base)
        self.git("init", "-q", "-b", "feat", str(self.work), cwd=base)
        self.git("remote", "add", "origin", str(base / "remote.git"))
        self.git("commit", "-q", "--allow-empty", "-m", "init")
        # Seed the branches before the hook is switched on.
        self.git("push", "-q", "origin", "feat:main", "feat:staging")
        self.git("config", "core.hooksPath", str(hooks))

    def git(self, *args, cwd=None, check=True):
        # A new session has no controlling terminal, so the override prompt can never wait for input.
        out = subprocess.run(["git", "-C", str(cwd or self.work), *args], env=self.env, capture_output=True,
                             text=True, start_new_session=True, timeout=30)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def assertBlocked(self, what, *args):
        out = self.git("push", "origin", *args, check=False)
        self.assertNotEqual(out.returncode, 0, args)
        self.assertIn(f"blocked ({what}", out.stderr)

    def test_feature_and_shared_pushes_pass(self):
        self.git("commit", "-q", "--allow-empty", "-m", "more")
        self.git("push", "-q", "origin", "feat")
        self.git("push", "-q", "origin", "feat:staging")

    def test_protected_branches_blocked(self):
        self.git("commit", "-q", "--allow-empty", "-m", "more")
        self.assertBlocked("push to main", "feat:main")
        self.assertBlocked("delete main", ":main")

    def test_shared_branch_never_deleted_or_rewritten(self):
        self.assertBlocked("delete staging", ":staging")
        self.git("commit", "-q", "--allow-empty", "--amend", "-m", "rewritten")
        self.assertBlocked("rewrite staging", "+feat:staging")

    def test_branch_names_come_from_git_config(self):
        self.git("config", "guardrails.protected", "release")
        self.git("push", "-q", "origin", "feat:main")
        self.assertBlocked("push to release", "feat:release")

    def test_override_without_a_terminal_stays_blocked(self):
        self.env["GUARDRAILS_OVERRIDE"] = "test"
        self.git("commit", "-q", "--allow-empty", "-m", "more")
        self.assertBlocked("push to main", "feat:main")

    def test_the_repos_own_hook_still_runs(self):
        own = self.work / ".git" / "hooks" / "pre-push"
        own.parent.mkdir(exist_ok=True)
        own.write_text('#!/bin/sh\ncat > "$(git rev-parse --git-dir)/seen"\n')
        own.chmod(0o755)
        self.git("commit", "-q", "--allow-empty", "-m", "more")
        self.git("push", "-q", "origin", "feat")
        self.assertIn("refs/heads/feat", (self.work / ".git" / "seen").read_text())


if __name__ == "__main__":
    unittest.main()
