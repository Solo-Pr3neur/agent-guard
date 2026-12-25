"""Ways around the push and secret checks that are now closed.

Every command here is only a string handed to the guard; nothing runs it."""
import tempfile
import unittest
from pathlib import Path

from support import HOME, GuardCase


class ManyShapesOfPushTest(GuardCase):
    def assertEach(self, expected, *commands, **kw):
        for c in commands:
            with self.subTest(command=c):
                self.assertDecision(expected, c, **kw)

    def test_shell_with_combined_flags(self):
        self.assertEach("deny", 'bash -lc "git push origin main"', "sh -ec 'git push origin main'",
                        'zsh -ic "git push origin main"', 'bash --login -c "git push origin main"',
                        'bash -c -- "git push origin main"')
        self.assertEach("allow", 'bash -lc "git push origin feat"', "bash --norc script.sh")

    def test_wrapper_options_with_values(self):
        self.assertEach("deny", "nice -n 5 git push origin main", "nice -5 git push origin main",
                        "ionice -c 3 git push origin main", "env -u HOME git push origin main",
                        "stdbuf -o L git push origin main", "timeout -s KILL 10 git push origin main",
                        "sudo -u bob git push origin main", "sudo -nu bob git push origin main",
                        "sudo --user=bob git push origin main", "echo x | xargs -n 1 git push origin main",
                        "env - git push origin main", "nice -- git push origin main")
        self.assertEach("allow", "nice -n 5 git push origin feat", "timeout 10 git status", "nice -n5 npm test")

    def test_refspecs_that_push_many_branches(self):
        self.assertEach("deny", "git push origin 'refs/heads/*'", "git push origin 'refs/heads/*:refs/heads/*'",
                        "git push origin :", "git push --branches origin", "git push origin HEAD:heads/main")
        self.assertEach("allow", "git push origin 'refs/tags/*'", "git push origin feat:heads/feat")


class SecretsBehindTheShellTest(GuardCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory(dir=HOME / ".cache")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for name in (".env", "server.pem", "notes.txt", "app.py"):
            (self.dir / name).write_text("x\n")

    def assertEach(self, expected, *commands):
        for c in commands:
            with self.subTest(command=c):
                self.assertDecision(expected, c, cwd=self.dir)

    def test_substitution_inside_quotes(self):
        self.assertEach("deny", 'echo "$(cat .env)"', 'echo "`cat .env`"', "echo `cat .env`",
                        'git commit -m "x $(cat .env)"', 'echo "a $(echo "b $(cat .env)")"',
                        'echo "$(git push origin main)"')
        self.assertEach("allow", "echo '$(cat .env)'", "git commit -m 'docs: never `cat .env`'",
                        'git commit -m "$(cat <<\'EOF\'\nnever run cat .env\nEOF\n)"', 'echo "$(cat notes.txt)"',
                        "# don't\necho ok")

    def test_patterns_the_shell_expands(self):
        self.assertEach("deny", "cat .en*", "cat .e?v", "cat .[e]nv", "cat ./*.pem", "head .env*", "cat < .en*",
                        'cat ".en"*', "git add .en*", "bash -c 'cat .en*'", "cd . && base64 *.pem")
        # Quoted patterns stay literal, and `*` doesn't match dot files.
        self.assertEach("allow", "cat '.en*'", "grep '.*' notes.txt", 'grep -E ".*x" app.py', "cat *.txt",
                        "cat *.py notes.*", "ls .en*", "find . -name '*.pem'")


if __name__ == "__main__":
    unittest.main()
