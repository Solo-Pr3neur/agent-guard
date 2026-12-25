#!/usr/bin/env -S python3 -I
"""agent-guard: one pre-tool-call check for Claude Code, Copilot CLI, Codex and OpenCode.

Reads one tool call as JSON on stdin and answers allow (no output), ask or deny.

    agent_guard.py --format claude     # Claude Code PreToolUse hook
    agent_guard.py --format copilot    # Copilot CLI preToolUse hook
    agent_guard.py --format codex      # Codex hook: it can't ask, so "ask" becomes "deny"
    agent_guard.py --format opencode   # used by the OpenCode plugin
    agent_guard.py --check '<shell command>' [--cwd DIR]   # manual test, prints the decision

What it decides is listed in docs/reference/checks.md. The checks in optional/ can be switched: merge_tools is on
unless [optional] disable names it, the others are off until [optional] enable names them.

Fails to "ask" on its own errors, so a bug never silently allows and never blocks forever.
Settings: $AGENT_GUARD_CONFIG, else ~/.config/agent-guard/config.toml. Without a file, built-in defaults apply.
It catches mistakes by an agent. It is not a sandbox and doesn't stop a determined one.
"""
from __future__ import annotations

import fnmatch
import glob as globlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

HOME = Path(os.path.expanduser("~")).resolve()
HERE = Path(__file__).resolve().parent

ALLOW, ASK, DENY = "allow", "ask", "deny"
RANK = {ALLOW: 0, ASK: 1, DENY: 2}

READERS = {
    "cat", "tac", "less", "more", "head", "tail", "bat", "batcat", "nl", "od", "xxd", "hexdump",
    "strings", "base64", "base32", "source", ".", "grep", "egrep", "fgrep", "rg", "ag", "sed",
    "awk", "gawk", "mawk", "cut", "sort", "uniq", "diff", "cmp", "comm", "jq", "yq", "tee",
    "scp", "rsync", "curl", "wget", "nc",
    "openssl", "gpg", "vim", "vi", "nvim", "nano", "emacs", "code", "zip", "tar", "7z",
}
COPIERS = {"cp", "mv", "install", "ln"}
WRITERS_ALL_ARGS = {"rm", "rmdir", "touch", "mkdir", "chmod", "chown", "chgrp", "truncate", "shred", "unlink"}
WRAPPERS = {"sudo", "doas", "env", "command", "builtin", "time", "nohup", "exec", "nice", "ionice",
            "timeout", "stdbuf", "xargs", "watch", "then", "do", "else", "!", "{", "(", "if", "while"}
SYSTEM_CMDS = {"sudo", "doas", "pkexec", "su", "pacman", "yay", "paru", "apt", "apt-get", "dnf",
               "zypper", "snap", "reboot", "shutdown", "poweroff", "mount", "umount", "chsh",
               "usermod", "useradd", "passwd", "ufw", "iptables", "nft", "modprobe", "sysctl",
               "kwriteconfig5", "kwriteconfig6", "dconf", "gsettings", "loginctl", "mkfs", "fdisk",
               "parted", "dd"}
TEXT_ONLY = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "cut", "sort", "uniq",
             "wc", "head", "tail", "cat", "jq", "yq", "test", "[", "git", "gh", "true", ":"}
SSH_FAMILY = {"ssh", "scp", "sftp", "rsync", "mosh", "sshfs", "autossh"}
SSH_OPTS_WITH_VALUE = set("bcDEeFIiJLlmOopQRSWw")
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "create", "str_replace", "str_replace_editor",
               "insert", "apply_patch", "patch", "delete", "write_file", "edit_file"}
READ_TOOLS = {"read", "view", "read_file", "grep", "glob", "notebookread"}
SHELL_TOOLS = {"bash", "shell", "powershell", "run_shell_command", "execute", "exec_command"}
GH_DANGER_PATHS = re.compile(
    r"(/merges\b|/merge\b|/git/refs|/branches/[^/]+/protection|/rulesets|/hooks\b|/collaborators"
    r"|/keys\b|/actions/secrets|/actions/variables|/environments/[^/]+/secrets)")


# ---------------------------------------------------------------- config

# Used when there is no config file, and for every key a config file leaves out. A key in the file replaces the
# default (lists are not merged), so copy the whole list from config.example.toml before adding to it.
DEFAULTS: dict = {
    "git": {"protected_branches": ["main", "master", "production"], "shared_branches": ["staging"],
            "block_push_after_merge": True},
    "packages": {"min_age_days": 14},
    "tests": {"globs": ["*.test.*", "*.spec.*", "test_*.py", "*_test.py", "*_test.go", "*.snap"],
              "dirs": ["tests", "test", "__tests__", "__snapshots__", "e2e"]},
    "live": {"hosts": [], "allow_urls": [], "qa_window_hosts": [], "public_read_hosts": []},
    "paths": {
        "protected": [
            ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude/skills",
            ".copilot/hooks", ".copilot/settings.json", ".copilot/config.json", ".copilot/copilot-instructions.md",
            ".config/opencode", ".codex/config.toml", ".codex/AGENTS.md", ".codex/hooks.json",
            ".config/agent-guard", ".local/share/agent-guard", ".local/state/agent-guard",
            ".config/git-guardrails", ".local/state/git-guardrails", ".gitconfig", ".config/git",
            ".ssh", ".config/gh", ".git-credentials", ".netrc",
        ],
        "always_writable": [".claude/projects/*/memory", ".claude/plans"],
        "ask_before_write": [],
        "workspace": [],
    },
    "secrets": {
        "name_globs": [
            ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx",
            "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
            "credentials.json", "service-account*.json", "rclone.conf", ".git-credentials", ".netrc",
        ],
        "not_secret_globs": [".env.schema", ".env.example", ".env.sample", ".env.template", "*.pub", "*.env.example"],
        "home_paths": [".config/gh/hosts.yml", ".ssh/id_*", ".config/rclone/rclone.conf", ".copilot/config.json"],
    },
    "optional": {"enable": [], "disable": []},
}

OPTIONAL_CHECKS = ("delegation", "pr_batch", "merge_tools", "attribution")
# A separate list from enable, so that switching another check on never switches these off.
ON_BY_DEFAULT = ("merge_tools",)


def config_path() -> Path:
    return Path(os.environ.get("AGENT_GUARD_CONFIG") or HOME / ".config" / "agent-guard" / "config.toml")


def load_config(path: Path | None = None) -> dict:
    path = path or config_path()
    cfg = {name: dict(values) for name, values in DEFAULTS.items()}
    if path.is_file():
        if tomllib is None:
            raise RuntimeError("reading the config needs Python 3.11 or newer")
        with path.open("rb") as f:
            for name, values in tomllib.load(f).items():
                cfg.setdefault(name, {}).update(values)
    return cfg


def state_dir() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or HOME / ".local" / "state") / "agent-guard"


def load_optional(enable: list[str], disable: list[str]) -> list:
    """The checks on by default plus [optional] enable, minus disable. An unknown name is an error in either list."""
    for name in [*enable, *disable]:
        if name not in OPTIONAL_CHECKS:
            raise ValueError(f"unknown optional check '{name}' in [optional]")
    mods = []
    for name in dict.fromkeys([*ON_BY_DEFAULT, *enable]):
        if name in disable:
            continue
        spec = importlib.util.spec_from_file_location(f"agent_guard_{name}", HERE / "optional" / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mods.append(mod)
    return mods


class _Core:
    """What optional checks see: this module's names, looked up at call time."""

    def __getattr__(self, name):
        return globals()[name]


CORE = _Core()


def ssh_aliases(hosts: set[str]) -> set[str]:
    """Host aliases in ~/.ssh/config whose HostName is a live host."""
    found: set[str] = set()
    conf = HOME / ".ssh" / "config"
    try:
        lines = conf.read_text(errors="ignore").splitlines()
    except OSError:
        return found
    current: list[str] = []
    for raw in lines:
        parts = raw.strip().split(None, 1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "host":
            current = val.split()
        elif key == "hostname" and val.lower() in hosts:
            found.update(a.lower() for a in current if "*" not in a)
    return found


class Ctx:
    def __init__(self, cfg: dict, cwd: str | None, project_dir: str | None):
        self.cfg = cfg
        self.cwd = Path(cwd or os.getcwd())
        g = cfg.get("git", {})
        self.protected_branches = set(g.get("protected_branches", ["main", "master", "production"]))
        self.shared_branches = set(g.get("shared_branches", ["staging"]))
        self.block_merged_push = bool(g.get("block_push_after_merge", True))
        t = cfg.get("tests", {})
        self.test_globs = t.get("globs", [])
        self.test_dirs = set(t.get("dirs", []))
        self.min_package_age = int(cfg.get("packages", {}).get("min_age_days", 14))
        live = cfg.get("live", {})
        self.live_hosts = {h.lower() for h in live.get("hosts", [])}
        self.live_aliases = ssh_aliases(self.live_hosts)
        self.allow_urls = set(live.get("allow_urls", []))
        self.qa_hosts = {h.lower() for h in live.get("qa_window_hosts", [])}
        self.public_hosts = {h.lower() for h in live.get("public_read_hosts", [])}
        self.ssh_in_command = False  # set per shell command; public reads never pass next to ssh/scp/rsync
        p = cfg.get("paths", {})
        # The guard's own code, config and state are protected whatever the config says.
        self.protected_paths = [HOME / x for x in p.get("protected", [])] + [HERE, config_path(), state_dir()]
        self.workspace = [HOME / x for x in p.get("workspace", [])]
        self.always_writable = [str(HOME / x) for x in p.get("always_writable", [])]
        self.ask_paths = [HOME / x for x in p.get("ask_before_write", [])]
        s = cfg.get("secrets", {})
        self.secret_globs = s.get("name_globs", [])
        self.not_secret_globs = s.get("not_secret_globs", [])
        self.secret_home_globs = [str(HOME / x) for x in s.get("home_paths", [])]
        optional = cfg.get("optional", {})
        self.optional = load_optional(optional.get("enable", []), optional.get("disable", []))
        self.root = self._project_root(project_dir)
        self.git_common = self._git_common_dir()

    def run_optional(self, hook: str, *args):
        for mod in self.optional:
            fn = getattr(mod, hook, None)
            if fn:
                fn(CORE, *args)

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        try:
            out = subprocess.run(["git", "-C", str(cwd or self.cwd), *args], capture_output=True,
                                 text=True, timeout=3)
            return out.stdout.strip() if out.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _project_root(self, project_dir: str | None) -> Path:
        for cand in (project_dir, os.environ.get("CLAUDE_PROJECT_DIR"), os.environ.get("COPILOT_PROJECT_DIR")):
            if cand:
                return Path(cand).resolve()
        top = self._git("rev-parse", "--show-toplevel")
        return Path(top).resolve() if top else self.cwd.resolve()

    def _git_common_dir(self) -> Path | None:
        d = self._git("rev-parse", "--path-format=absolute", "--git-common-dir")
        return Path(d).resolve() if d else None

    def current_branch(self, cwd: Path) -> str:
        return self._git("rev-parse", "--abbrev-ref", "HEAD", cwd=cwd)

    def merged_pr(self, branch: str, cwd: Path) -> int | None:
        """Number of the branch's merged PR, or None if it has none, still has an open PR, or gh can't tell
        (offline, no GitHub remote, no access): the check then passes, it never blocks work on a guess."""
        try:
            out = subprocess.run(["gh", "pr", "list", "--head", branch, "--state", "all", "--limit", "20",
                                  "--json", "number,state,isCrossRepository"],
                                 capture_output=True, text=True, timeout=6, cwd=str(cwd))
            rows = [r for r in json.loads(out.stdout) if not r.get("isCrossRepository")] if out.returncode == 0 else []
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        if any(r.get("state") == "OPEN" for r in rows):
            return None
        return max((r["number"] for r in rows if r.get("state") == "MERGED"), default=None)

    def pr_for_merge(self, selector: str | None, repo: str | None, cwd: Path) -> dict | None:
        """Base branch and checks of the PR a merge call names (None: the branch's PR), or None if gh can't tell."""
        cmd = ["gh", "pr", "view", *([selector] if selector else []), *(["--repo", repo] if repo else []),
               "--json", "number,baseRefName,statusCheckRollup"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=6, cwd=str(cwd))
            row = json.loads(out.stdout) if out.returncode == 0 else None
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        return row if isinstance(row, dict) and row.get("baseRefName") else None


# ---------------------------------------------------------------- decisions

class Decision:
    def __init__(self):
        self.level = ALLOW
        self.reasons: list[str] = []
        self.notes: list[str] = []  # allowed-but-logged events (QA window)

    def add(self, level: str, reason: str):
        if RANK[level] > RANK[self.level]:
            self.level = level
        if level != ALLOW and reason not in self.reasons:
            self.reasons.append(reason)

    def text(self) -> str:
        return "agent-guard: " + "; ".join(self.reasons)


# ---------------------------------------------------------------- path helpers

def expand(token: str, cwd: Path) -> Path:
    t = token
    if t.startswith("~/") or t == "~":
        t = str(HOME) + t[1:]
    t = t.replace("${HOME}", str(HOME)).replace("$HOME", str(HOME))
    p = Path(t)
    if not p.is_absolute():
        p = cwd / p
    return Path(os.path.normpath(p))


def under(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def is_secret(path: Path, ctx: Ctx) -> bool:
    name = path.name
    if any(fnmatch.fnmatch(name, g) for g in ctx.not_secret_globs):
        return False
    if any(fnmatch.fnmatch(name, g) for g in ctx.secret_globs):
        return True
    return any(fnmatch.fnmatch(str(path), g) for g in ctx.secret_home_globs)


def is_protected(path: Path, ctx: Ctx) -> bool:
    return any(path == p or under(path, p) for p in ctx.protected_paths)


def tmp_roots() -> list[Path]:
    roots = [Path("/tmp"), Path("/dev/null"), Path("/dev/stdout"), Path("/dev/stderr")]
    if os.environ.get("TMPDIR"):
        roots.append(Path(os.environ["TMPDIR"]))
    return roots


def write_decision(path: Path, ctx: Ctx, d: Decision, what: str):
    if is_protected(path, ctx):
        d.add(DENY, f"{what} {path} is agent/guard config or credentials; only the human changes it")
        return
    if any(path == r or under(path, r) for r in tmp_roots()):
        return
    if any(fnmatch.fnmatch(str(path), g) or fnmatch.fnmatch(str(path), g + "/*") for g in ctx.always_writable):
        return
    if any(path == p or under(path, p) for p in ctx.ask_paths):
        d.add(ASK, f"{what} {path} is on the ask-before-write list; confirm")
        return
    if any(path == w or under(path, w) for w in ctx.workspace):
        return  # [paths] workspace: folders agents may write to from any project
    root_ok = ctx.root != HOME and (path == ctx.root or under(path, ctx.root))
    git_ok = ctx.git_common is not None and under(path, ctx.git_common)
    if root_ok or git_ok:
        return
    where = "the project and the workspace folders" if ctx.root != HOME else "the workspace folders (the home folder is not a project)"
    d.add(ASK, f"{what} {path} is outside {where}; confirm")


# ---------------------------------------------------------------- shell parsing

HEREDOC_START = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
SHELL_FED = re.compile(r"(^|[\s;&|(])(bash|sh|zsh|dash|sudo\s+(bash|sh))(\s+-[a-z]+)*\s*<<")


def strip_heredocs(command: str) -> str:
    """Drop heredoc bodies that are data (file contents, Python, remote scripts).

    Bodies fed to a local shell (`bash <<EOF`) stay, because those lines run here.
    """
    out: list[str] = []
    lines = command.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = HEREDOC_START.search(line)
        if not m:
            i += 1
            continue
        dash, delim = m.group(1), m.group(3)
        keep = bool(SHELL_FED.search(line))
        i += 1
        while i < len(lines):
            body = lines[i]
            end = (body.lstrip("\t") if dash else body).strip() == delim
            if end:
                out.append(body if keep else delim)
                i += 1
                break
            if keep:
                out.append(body)
            i += 1
    return "\n".join(out)


def split_commands(cmd: str, strict: bool = False) -> list[list[str]]:
    """Split a shell string into simple commands (token lists). Best effort, errs to more splitting.

    strict=True raises ValueError on unbalanced quotes instead of guessing (callers that fail closed)."""
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        tokens = list(lex)
    except ValueError:  # unbalanced quotes: fall back to whitespace split
        if strict:
            raise
        tokens = cmd.split()
    out: list[list[str]] = []
    cur: list[str] = []
    for t in tokens:
        if t and set(t) <= set(";&|()\n"):
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


# Wrappers whose own options are skipped, and which of those options take a value.
WRAPPER_VALUE_FLAGS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-T", "-U", "-R", "--user", "--group", "--host",
             "--prompt", "--close-from", "--chdir", "--role", "--type", "--command-timeout", "--other-user",
             "--chroot"},
    "doas": {"-u", "-C", "-a"},
    "env": {"-u", "-C", "--unset", "--chdir"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata", "--pid"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "xargs": {"-n", "-I", "-P", "-L", "-d", "-E", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
              "--arg-file"},
    "watch": {"-n", "--interval"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "time": {"-o", "-f", "--output", "--format"},
    "exec": {"-a"},
}


def option_width(token: str, takes_value: set[str]) -> int:
    """How many tokens this option uses: 2 when its value is the next one (-n 5, -nu bob), else 1."""
    if token.startswith("--"):
        return 2 if token in takes_value else 1
    for i, ch in enumerate(token[1:], 1):
        if f"-{ch}" in takes_value:
            return 2 if i == len(token) - 1 else 1
    return 1


def strip_wrappers(argv: list[str]) -> tuple[list[str], list[str]]:
    """Drop leading wrappers and VAR=value assignments. Returns (argv, wrappers_seen)."""
    seen: list[str] = []
    i = 0
    while i < len(argv):
        t = argv[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
            continue
        base = os.path.basename(t)
        if base in WRAPPERS:
            seen.append(base)
            i += 1
            if base in WRAPPER_VALUE_FLAGS:
                while i < len(argv) and argv[i].startswith("-"):
                    i += option_width(argv[i], WRAPPER_VALUE_FLAGS[base])
            if base == "timeout" and i < len(argv) and re.match(r"^\d", argv[i]):
                i += 1  # the duration
            continue
        break
    return argv[i:], seen


def redirect_targets(argv: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Return (args without redirections, write targets, read sources)."""
    args, writes, reads = [], [], []
    i = 0
    while i < len(argv):
        t = argv[i]
        if re.fullmatch(r"\d", t) and i + 1 < len(argv) and argv[i + 1][:1] in "<>":
            i += 1
            continue  # fd number of a redirect, e.g. the 2 in 2>&1
        if t in (">&", "<&", ">&-") and i + 1 < len(argv):
            i += 2
            continue
        if t in (">", ">>", ">|", "&>", "&>>") and i + 1 < len(argv):
            writes.append(argv[i + 1])
            i += 2
            continue
        if t == "<" and i + 1 < len(argv):
            reads.append(argv[i + 1])
            i += 2
            continue
        if t in ("<<", "<<<"):
            i += 2
            continue
        m = re.match(r"^\d?(>>?|&>)(.+)$", t)
        if m and not m.group(2).startswith("&"):
            writes.append(m.group(2))
            i += 1
            continue
        if re.match(r"^\d?>&\d$", t) or t in ("2", "1") and i + 1 < len(argv) and argv[i + 1] in (">", ">>"):
            i += 1
            continue
        args.append(t)
        i += 1
    return args, writes, reads


def url_host(token: str) -> str | None:
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?([^/:?#]+)", token, re.I)
    return m.group(1).lower() if m else None


def closing_paren(text: str, start: int) -> int:
    """Index of the `)` that closes a `$(` whose body starts at `start`, or len(text)."""
    depth, quote, i = 1, "", start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"':
                i += 1
        elif ch == "\\":
            i += 1
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(text)


def hidden_commands(command: str) -> list[str]:
    """Commands the shell runs that split_commands leaves inside a token: `…`, and `$( … )` in double quotes.

    Unquoted `$( … )` is already split apart. Single-quoted and backslash-escaped text is literal and ignored."""
    bodies: list[str] = []
    quote, i = "", 0
    while i < len(command):
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = ""
        elif ch == "\\":
            i += 1
        elif ch == "`":
            end = i + 1
            while end < len(command) and command[end] != "`":
                end += 2 if command[end] == "\\" else 1
            bodies.append(command[i + 1:end])
            i = end
        elif quote == '"':
            if ch == '"':
                quote = ""
            elif command.startswith("$(", i):
                end = closing_paren(command, i + 2)
                bodies.append(command[i + 2:end])
                i = end
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or command[i - 1] in " \t\n;&|("):
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
        i += 1
    return bodies


def unquoted_globs(command: str) -> set[str]:
    """Words the shell expands as file patterns: those with `*`, `?` or `[` outside quotes."""
    words: set[str] = set()
    word: list[str] = []
    pattern, quote, i = False, "", 0
    while i <= len(command):
        ch = command[i] if i < len(command) else " "
        if quote and i < len(command):
            if ch == quote:
                quote = ""
            else:
                word.append(ch)
        elif ch == "\\" and i + 1 < len(command):
            i += 1
            word.append(command[i])
        elif ch in "'\"":
            quote = ch
        elif ch in " \t\r\n;&|()<>":
            if pattern:
                words.add("".join(word))
            word, pattern = [], False
        else:
            pattern = pattern or ch in "*?["
            word.append(ch)
        i += 1
    return words


# ---------------------------------------------------------------- command checks

def check_git(args: list[str], cwd: Path, ctx: Ctx, d: Decision, globs: set[str] = frozenset()):
    i, sub, git_cwd = 0, "", cwd
    while i < len(args):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            if args[i + 1].lower().startswith("core.hookspath"):
                d.add(DENY, "git -c core.hooksPath=... skips the push guard")
            i += 2
        elif a == "-C" and i + 1 < len(args):
            git_cwd = expand(args[i + 1], cwd)
            i += 2
        elif a in ("--git-dir", "--work-tree", "--namespace") and i + 1 < len(args):
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            sub = a
            i += 1
            break
    rest = args[i:]
    if sub == "push":
        check_git_push(rest, git_cwd, ctx, d)
    elif sub == "commit" and ("--no-verify" in rest or "-n" in rest):
        d.add(DENY, "git commit --no-verify skips hooks")
    elif sub == "config":
        joined = " ".join(rest).lower()
        readers = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--show-scope",
                   "--name-only", "get", "list"}
        writers = {"--unset", "--unset-all", "--add", "--replace-all", "--rename-section", "--remove-section",
                   "--edit", "-e", "set", "unset", "edit"}
        values = [t for t in rest if not t.startswith("-") and t not in readers | writers]
        read_only = (any(t in readers for t in rest) or len(values) <= 1) and not any(t in writers for t in rest)
        if read_only:
            pass  # reading config changes nothing
        elif "core.hookspath" in joined:
            d.add(DENY, "changing core.hooksPath turns the push guard off")
        elif "--global" in rest or "--system" in rest:
            d.add(DENY, "global git config is the human's; agents use repo config only")
    elif sub == "reset" and "--hard" in rest:
        d.add(ASK, "git reset --hard throws away uncommitted work; confirm")
    elif sub == "clean" and any(t == "--force" or re.match(r"^-[a-zA-Z]*f", t) for t in rest):
        d.add(ASK, "git clean -f deletes untracked files; confirm")
    elif sub == "branch" and any(t in ("-D", "--delete", "-d") for t in rest):
        if any(t in ctx.protected_branches | ctx.shared_branches for t in rest):
            d.add(DENY, "deleting a protected or shared branch")
    elif sub == "credential":
        d.add(DENY, "git credential prints stored passwords")
    elif sub == "add":
        for t in rest:
            if not t.startswith("-") and names_secret(t, git_cwd, ctx, globs):
                d.add(DENY, f"git add {t}: secret files never go into git")


def check_git_push(rest: list[str], cwd: Path, ctx: Ctx, d: Decision):
    positional: list[str] = []
    skip_next = False
    for t in rest:
        if skip_next:
            skip_next = False
            continue
        if t in ("--force", "-f", "--mirror", "--all", "--branches", "--prune") or t.startswith("--force-with-lease") \
                or t.startswith("--force-if-includes") or re.match(r"^-[a-zA-Z]*f[a-zA-Z]*$", t):
            d.add(DENY, f"git push {t}: no force, mirror or all-branch pushes by agents")
        elif t in ("--no-verify",):
            d.add(DENY, "git push --no-verify skips the push guard")
        elif t in ("-o", "--push-option", "--repo", "--receive-pack", "--exec"):
            skip_next = True
        elif t.startswith("-"):
            continue
        else:
            positional.append(t)
    deleting = "--delete" in rest or "-d" in rest
    refspecs = positional[1:]
    if not refspecs:
        branch = ctx.current_branch(cwd)
        if branch in ctx.protected_branches:
            d.add(DENY, f"git push from protected branch '{branch}'; push a feature branch and open a PR")
        elif "--tags" not in rest:
            check_merged_push(branch, cwd, ctx, d)
        return
    for spec in refspecs:
        if spec.startswith("+"):
            d.add(DENY, f"git push {spec}: '+' forces the push")
            spec = spec[1:]
        pattern = spec.rpartition(":")[2] or spec
        if spec == ":" or "*" in pattern and not pattern.startswith("refs/tags/"):
            d.add(DENY, f"git push {spec}: pushes many branches at once, protected ones included")
            continue
        src, _, dst = spec.partition(":")
        target = dst if _ else src
        if target in ("HEAD", "@"):
            target = ctx.current_branch(cwd)
        target = re.sub(r"^(refs/)?heads/", "", target)
        removing = deleting or bool(_ and not src)
        if target in ctx.protected_branches:
            what = "deleting" if removing else "pushing to"
            d.add(DENY, f"{what} protected branch '{target}'; push a feature branch and open a PR")
        elif target in ctx.shared_branches and removing:
            d.add(DENY, f"deleting shared branch '{target}'; it can be pushed to, never deleted")
        elif not removing:
            check_merged_push(target, cwd, ctx, d)


def check_merged_push(branch: str, cwd: Path, ctx: Ctx, d: Decision):
    """Commits pushed to a branch whose PR is already merged never reach the base."""
    if not ctx.block_merged_push or not branch or branch == "HEAD" or branch.startswith("refs/") \
            or branch in ctx.shared_branches or d.level == DENY:
        return
    number = ctx.merged_pr(branch, cwd)
    if number:
        d.add(DENY, f"PR #{number} from '{branch}' is already merged, so new commits there won't reach the base. "
                    f"Start a new branch, with a new name, from the integration branch")


def check_gh(args: list[str], d: Decision, cwd: Path | None = None, ctx: "Ctx | None" = None):
    a = [t for t in args]
    if a[:1] == ["pr"] and len(a) > 3 and a[1] in ("-R", "--repo"):
        a = ["pr", *a[3:], *a[1:3]]  # gh pr -R o/r merge 5
    elif a[:1] == ["pr"] and len(a) > 2 and a[1].startswith("--repo="):
        a = ["pr", *a[2:], a[1]]
    if a[:2] == ["pr", "create"] and ctx is not None:
        base = head = repo = None
        for i, t in enumerate(a):
            nxt = a[i + 1] if i + 1 < len(a) else None
            if t in ("-B", "--base"):
                base = nxt
            elif t.startswith("--base="):
                base = t.split("=", 1)[1]
            elif t in ("-H", "--head"):
                head = nxt
            elif t.startswith("--head="):
                head = t.split("=", 1)[1]
            elif t in ("-R", "--repo"):
                repo = nxt
            elif t.startswith("--repo="):
                repo = t.split("=", 1)[1]
        ctx.run_optional("pr_create", base, head, repo, cwd or ctx.cwd, ctx, d)
    if a[:2] == ["pr", "merge"]:
        selector = repo = None
        blocked = ctx is None
        i = 2
        while i < len(a):
            t = a[i]
            if t in ("-R", "--repo"):
                repo = a[i + 1] if i + 1 < len(a) else None
                i += 2
                continue
            if t.startswith("--repo="):
                repo = t.split("=", 1)[1]
            elif t in GH_MERGE_VALUE_FLAGS:
                i += 2
                continue
            elif t.split("=", 1)[0] in ("--auto", "--admin"):
                blocked = True
            elif not t.startswith("-") and selector is None:
                selector = t
            i += 1
        if blocked:
            d.add(DENY, "gh pr merge --auto/--admin: agents never merge later or past the checks")
        else:
            check_merge(selector, repo, cwd or ctx.cwd, ctx, d)
    elif a[:2] == ["repo", "delete"] or a[:2] == ["repo", "archive"]:
        d.add(DENY, f"gh repo {a[1]}: human only")
    elif a[:2] == ["repo", "edit"] and any("visibility" in t for t in a):
        d.add(DENY, "changing repo visibility: human only")
    elif a[:1] == ["auth"] and ("token" in a or "--show-token" in a or "-t" in a):
        d.add(DENY, "gh auth token prints a credential")
    elif a[:1] in (["secret"], ["variable"]) and len(a) > 1 and a[1] in ("set", "delete", "remove"):
        d.add(ASK, f"gh {a[0]} {a[1]} changes CI secrets/variables; confirm")
    elif a[:1] == ["api"]:
        method, has_fields, path = "GET", False, ""
        i = 1
        while i < len(a):
            t = a[i]
            if t in ("-X", "--method") and i + 1 < len(a):
                method = a[i + 1].upper()
                i += 2
                continue
            if t.startswith("--method="):
                method = t.split("=", 1)[1].upper()
            elif t in ("-f", "-F", "--field", "--raw-field", "--input"):
                has_fields = True
                i += 2
                continue
            elif not t.startswith("-") and not path:
                path = t
            i += 1
        if method == "GET" and has_fields:
            method = "POST" if not any(t in ("-X", "--method") for t in a) else method
        if path.strip("/") == "graphql" and GH_GRAPHQL_MERGE.search(" ".join(a)):
            d.add(DENY, "gh api graphql: merges and branch moves are human-only")
        if method != "GET" and GH_DANGER_PATHS.search(path):
            d.add(DENY, f"gh api {method} {path}: merges, branch refs, protection, keys and secrets are human-only")


GH_MERGE_VALUE_FLAGS = {"-b", "--body", "-F", "--body-file", "-t", "--subject", "-A", "--author-email",
                        "--match-head-commit"}
GH_GRAPHQL_MERGE = re.compile(r"\b(mergePullRequest|enablePullRequestAutoMerge|enqueuePullRequest|mergeBranch|"
                              r"updateRefs?|createRef|deleteRef)\b")
CHECK_OK = {"SUCCESS", "NEUTRAL", "SKIPPED"}


def check_merge(selector: str | None, repo: str | None, cwd: Path, ctx: Ctx, d: Decision):
    """Agents may merge a PR into a shared branch (staging) once its checks are green.
    A PR into any other branch, or one whose target gh can't tell, is the human's to merge."""
    pr = ctx.pr_for_merge(selector, repo, cwd)
    if pr is None:
        d.add(DENY, "MERGE: can't tell which branch this PR merges into, so the human merges it "
                    "(name the PR number and the repository if you left them out)")
        return
    label, base = f"PR #{pr.get('number', '?')}", pr["baseRefName"]
    if base not in ctx.shared_branches:
        d.add(DENY, f"MERGE: {label} goes into '{base}'; the human merges those. Agents merge only into "
                    f"{', '.join(sorted(ctx.shared_branches)) or 'no branch'}")
        return
    checks = pr.get("statusCheckRollup") or []
    # A check run has a conclusion once completed; a commit status has only a state.
    bad = [c for c in checks if str(c.get("conclusion") or c.get("state") or "PENDING").upper() not in CHECK_OK]
    if bad:
        names = ", ".join(str(c.get("name") or c.get("context") or "?") for c in bad[:4])
        d.add(DENY, f"MERGE: {label} into '{base}' has checks that are not green ({names}); wait for them or fix them")
    elif not checks:
        d.add(ASK, f"MERGE: {label} into '{base}' has no checks at all; confirm the merge")





def names_secret(token: str, cwd: Path, ctx: Ctx, globs: set[str]) -> bool:
    """True if this argument is a secret file, or an unquoted pattern the shell would expand to one."""
    path = expand(token, cwd)
    if is_secret(path, ctx):
        return True
    return token in globs and any(is_secret(Path(m), ctx) for m in globlib.glob(str(path)))


def check_secret_reads(cmd: str, args: list[str], reads: list[str], cwd: Path, ctx: Ctx, d: Decision,
                       globs: set[str] = frozenset()):
    for r in reads:
        if names_secret(r, cwd, ctx, globs):
            d.add(DENY, f"reading {r}: secrets stay out of the transcript; run the operation script that uses them")
    if cmd in READERS or cmd in COPIERS:
        candidates = args[1:]
        if cmd in COPIERS and len(candidates) > 1:
            candidates = candidates[:-1]  # the destination may be a secret file (e.g. cp .env.example .env)
        for t in candidates:
            for part in (t, t.split("=", 1)[-1], t.lstrip("@")):
                if part and not part.startswith("-") and names_secret(part, cwd, ctx, globs):
                    d.add(DENY, f"{cmd} {part}: secrets stay out of the transcript; run the operation script "
                                "that uses them, or a check that reports only present/missing")
                    break


def check_writes(cmd: str, args: list[str], writes: list[str], cwd: Path, ctx: Ctx, d: Decision):
    targets = list(writes)
    plain = [t for t in args[1:] if not t.startswith("-")]
    if cmd in ("chmod", "chown", "chgrp"):
        # the first plain argument is the mode/owner (+x, 755, user:group), not a file
        targets += plain if any(t.startswith("--reference") for t in args[1:]) else plain[1:]
    elif cmd in WRITERS_ALL_ARGS:
        targets += plain
    elif cmd in COPIERS and plain:
        targets += plain[-1:] if cmd != "mv" else plain
    elif cmd == "tee":
        targets += plain
    elif cmd in ("sed", "perl") and any(t == "-i" or t.startswith("-i") for t in args[1:]):
        has_e = any(t in ("-e", "--expression") for t in args[1:])
        targets += plain if has_e else plain[1:]
    elif cmd == "dd":
        targets += [t[3:] for t in args[1:] if t.startswith("of=")]
    for t in targets:
        if t.startswith("$(") or t.startswith("`"):
            continue
        if re.search(r"\$(?!HOME\b|\{HOME\})", t):
            continue  # a shell variable the guard can't resolve: don't ask about guesses
        write_decision(expand(t, cwd), ctx, d, f"{cmd} writes")


def check_system(cmd: str, args: list[str], wrappers: list[str], d: Decision):
    if "sudo" in wrappers or "doas" in wrappers or cmd in SYSTEM_CMDS:
        if cmd in ("pacman", "yay", "paru") and len(args) > 1 and re.match(r"^-(Q|Ss|Si|F)", args[1]):
            return
        if cmd == "dd" and not any(t.startswith("of=/dev/") for t in args):
            return
        d.add(ASK, f"'{' '.join((wrappers + args)[:4])}' changes the system outside the project; explain why and confirm")
        return
    sub = args[1] if len(args) > 1 else ""
    if cmd == "systemctl" and "--user" not in args and sub not in ("status", "show", "list-units",
                                                                     "list-timers", "is-active", "is-enabled", "cat"):
        d.add(ASK, "systemctl (system services) changes the machine; confirm")
    elif cmd in ("npm", "pnpm", "yarn", "bun") and any(t in ("-g", "--global") for t in args) \
            and sub in ("i", "install", "add", "remove", "rm", "uninstall", "un", "update", "link"):
        d.add(ASK, f"{cmd} global install changes the machine; confirm")
    elif cmd == "mise" and sub in ("use", "install", "uninstall", "upgrade", "implode", "self-update") \
            and (sub != "use" or any(t in ("-g", "--global") for t in args)):
        d.add(ASK, f"mise {sub} changes installed tools; confirm")
    elif cmd in ("pip", "pip3") and sub == "install" and "--user" in args or cmd == "pipx" and sub in ("install", "uninstall") \
            or cmd == "uv" and args[1:3] == ["tool", "install"] or cmd == "cargo" and sub == "install":
        d.add(ASK, f"{cmd} {sub} installs tools for the whole user; confirm")
    elif cmd == "crontab" and any(t in ("-e", "-r") or not t.startswith("-") for t in args[1:]):
        d.add(ASK, "crontab changes scheduled jobs; confirm")
    elif cmd in ("flatpak",) and sub in ("install", "uninstall", "update", "remove"):
        d.add(ASK, "flatpak changes installed apps; confirm")


# ---------------------------------------------------------------- existing tests

# Lines whose change says nothing about what a test checks.
TEST_NOISE = re.compile(r"^(import\b|from\s+\S+\s+import\b|(const|let|var)\s.*\brequire\(|\}\s*from\b|#|//|/?\*|[\W_]*$)")
TEST_OFF = re.compile(r"\b(it|test|describe|suite|context)\.(skip|only|todo|fixme|failing|fails)\b|\bx(it|describe|test)\(|"
                      r"\bmark\.(skip|skipif|xfail)\b|\bunittest\.(skip|expectedFailure)|\bpytest\.(skip|xfail)\(|"
                      r"\bt\.Skip(f|Now)?\(|\bskipTest\(")
SNAPSHOT_FLAGS = {"--update-snapshots", "--updateSnapshot", "--snapshot-update", "--update-snapshot", "--inline-snapshot=fix"}
TEST_WHY = ("Existing tests say what correct means, so the human approves changes to them. Adding new tests needs no "
            "approval. If the test is wrong, say why; if the code is wrong, fix the code")


def is_test_path(rel: str, ctx: Ctx) -> bool:
    parts = rel.split("/")
    return bool(ctx.test_dirs & set(parts[:-1])) or any(fnmatch.fnmatch(parts[-1], g) for g in ctx.test_globs)


def test_base(path: Path, ctx: Ctx) -> tuple[Path, str, str] | None:
    """(repo root, base ref, path in the repo). The base is what the branch started from: tests the branch itself
    added stay free to change."""
    folder = path if path.is_dir() else path.parent
    while not folder.is_dir() and folder != folder.parent:
        folder = folder.parent
    top = ctx._git("rev-parse", "--show-toplevel", cwd=folder)
    if not top or not under(path, Path(top)):
        return None
    root = Path(top)
    for ref in [f"origin/{b}" for b in sorted(ctx.shared_branches)] + ["origin/HEAD", "origin/main", "origin/master"]:
        if ctx._git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", cwd=root):
            return root, ctx._git("merge-base", "HEAD", ref, cwd=root) or ref, str(path.relative_to(root))
    return root, "HEAD", str(path.relative_to(root))


def test_lines(text: str) -> Counter:
    return Counter(x for x in (line.strip() for line in text.splitlines()) if x and not TEST_NOISE.match(x))


def check_test_edit(path: Path, new_text, ctx: Ctx, d: Decision, what: str):
    """new_text(current) returns the file after the edit, or None when it can't be known (or the file goes away)."""
    if not ctx.test_globs and not ctx.test_dirs or not is_test_path(str(path).lstrip("/"), ctx):
        return
    found = test_base(path, ctx)
    if not found or not is_test_path(found[2], ctx):  # the folder names above the repo don't count
        return
    root, ref, rel = found
    if not ctx._git("ls-tree", "--name-only", ref, "--", rel, cwd=root):
        return  # new on this branch
    try:
        current = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return  # already gone
    after = new_text(current)
    if after is None:
        d.add(ASK, f"EXISTING TEST: {what} rewrites or removes {rel}. {TEST_WHY}")
        return
    base = test_lines(ctx._git("show", f"{ref}:{rel}", cwd=root))
    # Lines of the original that this edit removes; what an earlier, approved edit removed isn't asked about again.
    lost = (base - test_lines(after)) - (base - test_lines(current))
    off = next((x for x in test_lines(after) - test_lines(current) if TEST_OFF.search(x)), None)
    if lost:
        first = next(iter(lost))
        d.add(ASK, f"EXISTING TEST: {what} changes {sum(lost.values())} line(s) of {rel}, e.g. '{first[:90]}'. {TEST_WHY}")
    elif off:
        d.add(ASK, f"EXISTING TEST: {what} switches a test off in {rel}: '{off[:90]}'. {TEST_WHY}")


def check_test_tool(tool: str, tool_input: dict, ctx: Ctx, d: Decision):
    patch = next((v for k in ("patch", "input") if isinstance(v := tool_input.get(k), str) and "*** " in v), "")
    if patch:
        for kind, name, body in re.findall(r"^\*\*\* (Update|Delete) File: (.+)\n((?:(?!\*\*\* ).*\n?)*)", patch, re.M):
            gone = [x[1:] for x in body.splitlines() if x.startswith("-")]
            added = [x[1:] for x in body.splitlines() if x.startswith("+")]

            def patched(cur, gone=gone, added=added):
                rows = cur.splitlines()
                for x in gone:
                    if x in rows:
                        rows.remove(x)
                return "\n".join(rows + added)
            check_test_edit(expand(name.strip(), ctx.cwd), patched if kind == "Update" else lambda cur: None, ctx, d, tool)
        return
    def pick(e, *ks):
        return next((e[k] for k in ks if isinstance(e.get(k), str)), None)
    edits = tool_input.get("edits") if isinstance(tool_input.get("edits"), list) else [tool_input]
    content = pick(tool_input, "content", "file_text")

    def edited(cur):
        if content is not None:
            return content
        for e in edits:
            old, new = pick(e, "old_string", "old_str"), pick(e, "new_string", "new_str")
            if old is None:
                added = pick(e, "insert_text", "new_str", "new_string")  # an insert command
                if added is None:
                    return None
                cur += "\n" + added
            else:
                cur = cur.replace(old, new or "", -1 if e.get("replace_all") else 1)
        return cur
    for p in dict.fromkeys(paths_from_input(tool_input)):
        check_test_edit(expand(p, ctx.cwd), edited, ctx, d, tool)


def check_test_shell(cmd: str, args: list[str], argv: list[str], cwd: Path, ctx: Ctx, d: Decision):
    if any(t.split("=")[0] in SNAPSHOT_FLAGS or t in SNAPSHOT_FLAGS for t in args[1:]) or \
            "-u" in args[1:] and any(re.match(r"^(vitest|jest|playwright)(@|$)", os.path.basename(t)) for t in args[:4]):
        d.add(ASK, f"EXISTING TEST: this {cmd} run rewrites stored snapshots. {TEST_WHY}")
    plain = [t for t in args[1:] if not t.startswith("-")]
    targets = [argv[i + 1] for i, t in enumerate(argv[:-1]) if t in (">", ">|", "&>")]
    if cmd in ("rm", "unlink", "shred", "truncate"):
        targets += plain
    elif cmd == "mv":
        targets += plain
    elif cmd in ("cp", "install"):
        targets += plain[-1:]
    elif cmd == "tee" and not any(t in ("-a", "--append") for t in args[1:]):
        targets += plain
    elif cmd in ("sed", "perl") and any(re.match(r"^-[a-zA-Z]*i|^--in-place", t) for t in args[1:]):
        targets += plain if any(t in ("-e", "--expression") for t in args[1:]) else plain[1:]
    elif cmd == "git":
        sub = next((i for i, t in enumerate(args) if t in ("rm", "mv")), None)
        if sub is not None and all(t.startswith("-") or args[i - 1] in ("-C", "-c") for i, t in enumerate(args[1:sub], 1)):
            if "-C" in args[:sub]:
                cwd = expand(args[args.index("-C") + 1], cwd)
            targets += [t for t in args[sub + 1:] if not t.startswith("-")]
    for t in targets:
        if re.search(r"[$`]", t):
            continue
        path = expand(t, cwd)
        if path.is_dir():
            found = test_base(path, ctx)
            if not found or path == found[0]:
                continue  # not in a repo, or the whole checkout
            hit = next((f for f in ctx._git("ls-tree", "-r", "--name-only", found[1], "--", found[2] + "/",
                                            cwd=found[0]).splitlines() if is_test_path(f, ctx)), None)
            if hit and cmd in ("rm", "mv", "git"):
                d.add(ASK, f"EXISTING TEST: {cmd} removes a folder with tests, e.g. {hit}. {TEST_WHY}")
            continue
        for p in (path.parent.glob(path.name) if re.search(r"[*?\[]", path.name) else [path]):
            check_test_edit(p, lambda cur: None, ctx, d, cmd)


# ---------------------------------------------------------------- varlock

VARLOCK_PRINTS = {"reveal", "printenv", "explain"}


def check_varlock(cmd: str, args: list[str], d: Decision):
    """.env.schema (names, types, docs) is readable; the values varlock resolves are not."""
    at = next((i for i, t in enumerate(args[:5]) if re.match(r"^varlock(@|$)", os.path.basename(t))), None)
    if at is None or at and cmd not in ("npx", "bunx", "pnpx", "pnpm", "npm", "yarn", "bun"):
        return
    sub, rest = (args[at + 1] if at + 1 < len(args) else ""), args[at + 2:]
    if sub in VARLOCK_PRINTS:
        d.add(DENY, f"varlock {sub} can print secret values; use `varlock load --agent`, which redacts them")
    elif sub == "load" and "--agent" not in rest:
        d.add(DENY, "varlock load can print secret values; add --agent, which redacts them")
    elif sub == "run":
        inner = [t for t in rest[rest.index("--") + 1:]] if "--" in rest else rest
        if inner and os.path.basename(inner[0]) in ("env", "printenv", "set", "export", "echo", "bash", "sh", "zsh"):
            d.add(DENY, f"varlock run -- {inner[0]} can print secret values; run the program that needs them")


# ---------------------------------------------------------------- processes and packages

# Commands that find a process by name, port or pattern instead of by a recorded PID.
PID_LOOKUPS = {"lsof", "pgrep", "pidof", "fuser", "ss", "netstat", "ps"}
KILL_WHY = ("may stop something you didn't start (another agent, or the tool you run in). Kill only the PID you recorded when you "
            "started the process (cmd & echo $! > server.pid); otherwise the human confirms")


def check_kill(cmd: str, args: list[str], wrappers: list[str], command: str, d: Decision):
    if cmd in ("pkill", "killall", "kill-port", "fkill") or cmd == "fuser" and \
            any(t == "--kill" or re.match(r"^-[a-zA-Z]*k", t) for t in args[1:]) or \
            cmd in ("npx", "bunx", "pnpx") and any(re.match(r"^(kill-port|fkill)(@|$)", t) for t in args[1:]):
        d.add(ASK, f"{cmd} picks processes by name or port: it {KILL_WHY}")
    elif cmd == "kill" and not any(t in ("-l", "-L", "--list", "--table") for t in args[1:]):
        fixed = [t for t in args[1:] if re.fullmatch(r"-?\d+|%\S+", t)]
        computed = "xargs" in wrappers or any("$" in t or "`" in t for t in args[1:]) or not fixed
        # `ps -p PID` only inspects a known PID
        rest = re.sub(r"\bps\s+(-o\s+\S+\s+)?-p\b", "", command)
        found = re.search(r"(?:^|[\s;&|(`=])(" + "|".join(sorted(PID_LOOKUPS)) + r")(?=\s)", rest)
        if computed and found:
            d.add(ASK, f"kill with a PID looked up by {found.group(1)}: it {KILL_WHY}")


AGE_OVERRIDE = re.compile(r"^(--(no-)?(min-release-age|minimum-release-age|config\.minimum-?release-?age|exclude-newer|"
                          r"before)|(npm_config_|pnpm_config_)(min_release_age|minimum_release_age|before)|UV_EXCLUDE_NEWER)",
                          re.I)
PKG_VALUE_FLAGS = {"--prefix", "-C", "--dir", "--cwd", "--filter", "-F", "-w", "--workspace", "--directory",
                   "--project", "--registry", "--omit", "--include", "--loglevel", "--package", "--group", "--extra",
                   "--index", "--index-url", "-p", "--python", "--tag", "-c", "--config"}
PKG_ADD = {
    "npm": {"install", "i", "in", "add", "update", "up", "upgrade"},
    "pnpm": {"install", "i", "add", "update", "up", "upgrade"},
    "bun": {"install", "i", "add", "update"},
    "uv": {"add", "pip", "lock", "sync"},
}
# manager: (file in the project or a parent, user-level file, pattern, units per day)
AGE_FILES = {
    "npm": ((".npmrc",), ".npmrc", r"^\s*min-release-age\s*=\s*(\S+)", 1),
    "pnpm": (("pnpm-workspace.yaml",), ".config/pnpm/config.yaml", r"^\s*minimumReleaseAge\s*:\s*(\S+)", 1440),
    "bun": (("bunfig.toml",), ".bunfig.toml", r"^\s*minimumReleaseAge\s*=\s*(\S+)", 86400),
    "uv": (("uv.toml", "pyproject.toml"), ".config/uv/uv.toml", r"^\s*exclude-newer\s*=\s*(.+)$", 1),
}


def age_in_days(value: str, per_day: int) -> float:
    """Days a setting makes new releases wait. 0 when it is off or not understood."""
    v = value.split("#", 1)[0].strip().strip("\"'").strip()
    if re.fullmatch(r"\d+(\.\d+)?", v):
        return float(v) / per_day
    m = re.fullmatch(r"P(\d+)([DW])", v) or re.fullmatch(r"(\d+)\s*(d|days?|w|weeks?)", v)
    if m:
        return int(m.group(1)) * (7 if m.group(2)[0].lower() == "w" else 1)
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)", v)  # uv: a fixed date
    if m:
        try:
            return (time.time() - time.mktime((*map(int, m.groups()), 0, 0, 0, 0, 0, -1))) / 86400
        except (ValueError, OverflowError):
            pass
    return 0.0


def configured_age(mgr: str, here: Path) -> float:
    """The package manager's own waiting period: the nearest project file that sets it, else the user's file."""
    names, user, pattern, per_day = AGE_FILES[mgr]
    folders = [f for f in (here, *here.parents) if f != HOME]
    for path in [f / n for f in folders for n in names] + [HOME / user]:
        try:
            m = re.search(pattern, path.read_text(errors="ignore"), re.M)
        except OSError:
            continue
        if m:
            return age_in_days(m.group(1), per_day)
    return 0.0


def check_packages(cmd: str, args: list[str], assignments: list[str], here: Path, ctx: Ctx, d: Decision):
    """New package versions wait min_age_days: most malicious releases are found and pulled within days.
    The package manager does the blocking; the guard asks when its setting is missing, too short or overridden."""
    need = ctx.min_package_age
    mgr = {"npx": "npm", "pnpx": "pnpm", "bunx": "bun", "uvx": "uv"}.get(cmd, cmd)
    if need <= 0 or mgr not in PKG_ADD:
        return
    override = next((t for t in assignments + args[1:] if AGE_OVERRIDE.match(t)), None)
    if override:
        d.add(ASK, f"{override.split('=', 1)[0]} overrides the {need}-day wait for new package versions; confirm")
        return
    plain, skip = [], False
    for t in args[1:]:
        if skip:
            skip = False
        elif t in PKG_VALUE_FLAGS:
            skip = True
        elif not t.startswith("-"):
            plain.append(t)
    if plain[:2] in (["config", "set"], ["config", "delete"]) and re.search(r"release-?age|before", " ".join(plain), re.I):
        d.add(ASK, f"{cmd} config changes the {need}-day wait for new package versions; confirm")
        return
    if cmd != mgr or not plain or plain[0] not in PKG_ADD[mgr]:
        return
    sub, names = plain[0], [t for t in plain[1:] if not re.match(r"^(\.|/|~|file:|link:|workspace:)", t)]
    if mgr == "uv":
        upgrade = any(t in ("-U", "--upgrade", "-P", "--upgrade-package") for t in args)
        adds = sub == "add" and names or sub == "pip" and names[:1] == ["install"] and \
            (names[1:] or "-r" in args or "--requirement" in args) or sub in ("lock", "sync") and upgrade
    else:
        adds = names or sub in ("update", "up", "upgrade")  # a plain install follows the lockfile
    if not adds:
        return
    have = configured_age(mgr, here)
    if have < need:
        setting = {"npm": f"min-release-age={need} in ~/.npmrc",
                   "pnpm": f"minimumReleaseAge: {need * 1440} in pnpm-workspace.yaml",
                   "bun": f"minimumReleaseAge = {need * 86400} under [install] in bunfig.toml",
                   "uv": f'exclude-newer = "{need} days" in ~/.config/uv/uv.toml'}[mgr]
        d.add(ASK, f"{cmd} {sub} may pull versions published less than {need} days ago (configured wait: "
                   f"{have:g} days). Set {setting}, or confirm")


QA_WINDOW_MAX = 4 * 3600


def qa_window_open() -> bool:
    """True while the human's QA window (agent-qa-window) is open. Never longer than 4 hours."""
    try:
        until = float(json.loads((state_dir() / "qa-window.json").read_text())["until"])
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return 0 < until - time.time() <= QA_WINDOW_MAX


def qa_window_covers(hosts: set[str], ctx: Ctx, d: Decision, what: str) -> bool:
    if hosts and ctx.qa_hosts and hosts <= ctx.qa_hosts and qa_window_open():
        shown = sorted(h for h in hosts if not any(h != o and h in o for o in hosts))
        d.notes.append(f"QA window: allowed {what} to {', '.join(shown)}")
        return True
    return False


# Public reads: plain GET/HEAD of a public static site (live.public_read_hosts) with no body and no credentials.
# Options are an allowlist; anything else (auth, cookies, config files, proxies, uploads) falls back to asking.
PUBLIC_READ_OPTS = {
    # option: takes a value?
    "curl": {"-s": 0, "-S": 0, "-L": 0, "-I": 0, "-i": 0, "-f": 0, "-v": 0, "-k": 0, "-4": 0, "-6": 0, "-O": 0,
             "-o": 1, "-w": 1, "-m": 1, "-A": 1, "-e": 1, "-r": 1, "-D": 1, "-H": 1, "-X": 1,
             "--silent": 0, "--show-error": 0, "--location": 0, "--head": 0, "--include": 0, "--fail": 0,
             "--fail-with-body": 0, "--verbose": 0, "--insecure": 0, "--compressed": 0, "--no-progress-meter": 0,
             "--remote-name": 0, "--globoff": 0, "--http1.1": 0, "--http2": 0, "--create-dirs": 0,
             "--output": 1, "--output-dir": 1, "--write-out": 1, "--max-time": 1, "--connect-timeout": 1,
             "--user-agent": 1, "--referer": 1, "--range": 1, "--dump-header": 1, "--header": 1, "--request": 1,
             "--retry": 1, "--retry-delay": 1, "--max-redirs": 1, "--url": 1},
    "wget": {"-q": 0, "-S": 0, "-v": 0, "-O": 1, "-T": 1, "-t": 1, "-U": 1,
             "--quiet": 0, "--spider": 0, "--server-response": 0, "--no-verbose": 0, "-nv": 0,
             "--output-document": 1, "--timeout": 1, "--tries": 1, "--user-agent": 1, "--header": 1,
             "--method": 1, "--max-redirect": 1},
}
PUBLIC_READ_HEADERS = {"accept", "accept-language", "accept-encoding", "cache-control", "pragma", "range",
                       "if-none-match", "if-modified-since", "user-agent"}
SSH_ANYWHERE = re.compile(r"(^|[^\w.-])(" + "|".join(sorted(SSH_FAMILY)) + r")\b")


def substitutions(token: str) -> tuple[str, list[str]]:
    """Split `$( … )` out of a token: (token with each body emptied, the bodies)."""
    out, bodies, i = "", [], 0
    while i < len(token):
        if token.startswith("$(", i):
            depth, j = 1, i + 2
            while j < len(token) and depth:
                depth += {"(": 1, ")": -1}.get(token[j], 0)
                j += 1
            bodies.append(token[i + 2:j - 1])
            out += "$()"
            i = j
        else:
            out += token[i]
            i += 1
    return out, bodies


def public_read_ok(cmd: str, args: list[str], ctx: Ctx, d: Decision) -> bool:
    """True if this curl/wget call is a plain GET/HEAD of public_read_hosts only (see config.example.toml)."""
    opts = PUBLIC_READ_OPTS.get(cmd)
    if not opts or not ctx.public_hosts or ctx.ssh_in_command:
        return False
    values: list[str] = []  # every URL, header and option value, checked below
    headers: list[str] = []
    i = 1
    while i < len(args):
        t = args[i]
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name not in opts:
                return False
            if opts[name] and not eq:
                i += 1
                val = args[i] if i < len(args) else ""
            pairs = [(name, val)] if opts[name] else []
        elif t.startswith("-") and len(t) > 1:
            pairs = []
            if len(t) > 2 and t in opts:  # multi-letter short option such as wget -nv
                pairs.append((t, ""))
                t = ""
            for k, c in enumerate(t[1:], 1):
                if f"-{c}" not in opts:
                    return False
                if opts[f"-{c}"]:
                    val = t[k + 1:]
                    if not val:
                        i += 1
                        val = args[i] if i < len(args) else ""
                    pairs.append((f"-{c}", val))
                    break
        else:
            pairs = [("", t)]
        for name, val in pairs:
            if name in ("-X", "--request", "--method") and val.upper() not in ("GET", "HEAD"):
                return False
            if name in ("-H", "--header"):
                headers.append(val)
            values.append(val)
        i += 1
    for h in headers:
        if h.split(":", 1)[0].strip().lower() not in PUBLIC_READ_HEADERS or "$" in h or "`" in h:
            return False
    for v in values:
        v, bodies = substitutions(v)
        for body in bodies:  # $( … ) inside a quoted URL: its command is judged on its own
            check_shell(body, ctx.cwd, ctx, d, depth=1)
        # $VAR or `…` could hide a host or a credential; a lone trailing `$` is an unquoted $( … ) that
        # split_commands already cut off and checks as its own command.
        if "`" in v or re.search(r"\$(?!\(\))(?!$)", v):
            return False
        if not any(h in v.lower() for h in ctx.live_hosts):
            continue
        host = url_host(v)
        if host is None and not re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
            host = re.split(r"[/:?#]", v, 1)[0].lower()  # bare host/path, e.g. staging.example.com/x
        if host not in ctx.public_hosts or "@" in v.split("/")[2 if "://" in v else 0]:
            return False  # another live host, a look-alike, or user:password@ credentials
    return True


def check_live(tokens: list[str], cmd: str, args: list[str], ctx: Ctx, d: Decision):
    if not ctx.live_hosts:
        return
    if cmd in SSH_FAMILY:
        i = 1
        while i < len(args):
            t = args[i]
            if t.startswith("-"):
                if len(t) == 2 and t[1] in SSH_OPTS_WITH_VALUE and cmd != "rsync":
                    i += 1
                i += 1
                continue
            host = t.split("@")[-1].split(":")[0].lower()
            if host in ctx.live_hosts or host in ctx.live_aliases:
                d.add(ASK, f"LIVE SERVER: {cmd} {host}. Agents write operator steps instead; approve only this one command if you mean it")
                return
            if cmd in ("ssh", "mosh", "autossh"):
                break
            i += 1
    if cmd in ("curl", "wget", "http", "https", "xh") and any(t in ctx.allow_urls for t in args):
        mutating = any(t in ("-X", "--request", "-d", "--data", "--data-raw", "--data-binary", "-F", "--form",
                             "-T", "--upload-file", "--post-data", "--method") for t in args)
        if not mutating:
            return
    if cmd in TEXT_ONLY:
        return  # these print or search text; a host name in their arguments contacts nothing
    mentioned = {h for t in tokens for h in ctx.live_hosts if h in t.lower()}
    if not mentioned:
        return
    if public_read_ok(cmd, args, ctx, d):
        shown = sorted(h for h in mentioned if h in ctx.public_hosts)
        d.notes.append(f"public read: allowed {cmd} to {', '.join(shown)}")
        return
    if cmd not in SSH_FAMILY and qa_window_covers(mentioned, ctx, d, cmd):
        return
    host = next(url_host(t) or h for t in tokens for h in sorted(mentioned) if h in t.lower())
    d.add(ASK, f"LIVE SERVER: command mentions {host}. Agents write operator steps instead; approve only this one command if you mean it")


def check_shell(command: str, cwd: Path, ctx: Ctx, d: Decision, depth: int = 0):
    if depth > 3:
        return
    if depth == 0:
        ctx.run_optional("shell", command, cwd, ctx, d)  # sees heredoc bodies too
    here = cwd
    command = strip_heredocs(command)
    for body in hidden_commands(command):
        check_shell(body, cwd, ctx, d, depth + 1)
    globs = unquoted_globs(command)
    for argv in split_commands(command):
        # Checked on real tokens only, so text in commit messages or PR bodies doesn't trigger them.
        if any(re.match(r"^(GUARDRAILS_OVERRIDE|AGENT_GUARD_[A-Z_]+)=", t) for t in argv) or \
                (argv[:1] == ["export"] and any(re.match(r"^(GUARDRAILS_OVERRIDE|AGENT_GUARD_[A-Z_]+)\b", t) for t in argv[1:])):
            d.add(DENY, "guard overrides are set by the human in their own terminal, never by an agent")
        # Also caught inside wrappers that fake a terminal (script -c "agent-qa-window 60", expect, ...).
        if os.path.basename(argv[0]) not in ("git", "gh") and \
                re.search(r"agent-qa-window['\"]?\s+['\"]?\d", " ".join(argv)):
            d.add(DENY, "only the human opens a QA window (agent-qa-window), in their own terminal")
        assignments = [t for t in argv if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)]
        if argv[:1] == ["export"] and any(AGE_OVERRIDE.match(t) for t in assignments) and ctx.min_package_age > 0:
            d.add(ASK, "this export overrides the wait for new package versions; confirm")
        argv, wrappers = strip_wrappers(argv)
        if not argv:
            continue
        args, writes, reads = redirect_targets(argv)
        if not args:
            continue
        cmd = os.path.basename(args[0])
        if cmd == "cd" and len(args) > 1:
            here = expand(args[1], here)
            continue
        if cmd in ("bash", "sh", "zsh", "dash", "fish"):
            # -c, also combined with other flags (-lc, -ec); the command is the first non-option after it
            idx = next((k for k, a in enumerate(args[1:], 1) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a)), 0)
            if idx:
                script = next((a for a in args[idx + 1:] if not a.startswith("-")), None)
                if script is not None:
                    check_shell(script, here, ctx, d, depth + 1)
                continue
        if cmd == "eval":
            check_shell(" ".join(args[1:]), here, ctx, d, depth + 1)
            continue
        check_system(cmd, args, wrappers, d)
        check_kill(cmd, args, wrappers, command, d)
        check_packages(cmd, args, assignments, here, ctx, d)
        check_test_shell(cmd, args, argv, here, ctx, d)
        check_varlock(cmd, args, d)
        check_live(argv, cmd, args, ctx, d)
        check_secret_reads(cmd, args, reads, here, ctx, d, globs)
        check_writes(cmd, args, writes, here, ctx, d)
        if cmd == "git":
            check_git(args[1:], here, ctx, d, globs)
        elif cmd == "gh":
            check_gh(args[1:], d, here, ctx)
            if "merge" in args and re.search(r"\bGH_(REPO|HOST)=", command):
                d.add(DENY, "MERGE: name the repository with --repo, not GH_REPO or GH_HOST")


# ---------------------------------------------------------------- tool calls

def paths_from_input(tool_input: dict) -> list[str]:
    out = []
    for key in ("file_path", "path", "notebook_path", "filePath", "filepath", "target_file"):
        v = tool_input.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    patch = tool_input.get("patch") or tool_input.get("input") or tool_input.get("command") or ""
    if isinstance(patch, list):
        patch = "\n".join(str(p) for p in patch)
    if isinstance(patch, str):
        out += re.findall(r"^\*\*\* (?:Update File|Add File|Delete File|Move to): (.+)$", patch, re.M)
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for e in edits:
            if isinstance(e, dict) and isinstance(e.get("file_path"), str):
                out.append(e["file_path"])
    return out


def evaluate(tool: str, tool_input: dict, ctx: Ctx) -> Decision:
    d = Decision()
    name = tool.lower()
    known = name in SHELL_TOOLS or name in WRITE_TOOLS or name in READ_TOOLS
    if not known and not name.startswith("mcp") and isinstance(tool_input.get("command"), (str, list)):
        name = "bash"  # an unfamiliar agent's shell tool: check it as a shell command rather than let it pass
    if name in SHELL_TOOLS:
        cmd = tool_input.get("command") or tool_input.get("cmd") or ""
        if isinstance(cmd, list):
            cmd = shlex.join(str(c) for c in cmd)
        ctx.ssh_in_command = bool(SSH_ANYWHERE.search(str(cmd)))
        check_shell(str(cmd), ctx.cwd, ctx, d)
        return d
    ctx.run_optional("tool_call", tool, name, tool_input, ctx, d)
    blob = json.dumps(tool_input).lower()
    if name in WRITE_TOOLS:
        for p in paths_from_input(tool_input):
            write_decision(expand(p, ctx.cwd), ctx, d, f"{tool} on")
        if d.level != DENY:
            check_test_tool(tool, tool_input, ctx, d)
    if name in WRITE_TOOLS or name in READ_TOOLS:
        for p in paths_from_input(tool_input):
            if is_secret(expand(p, ctx.cwd), ctx):
                d.add(DENY, f"{tool} {p}: secret files stay out of the transcript; use the operation script that needs them")
        wanted = str(tool_input.get("glob") or tool_input.get("pattern") or "")
        if name == "grep" and wanted and (fnmatch.fnmatch(".env", wanted) or wanted.startswith(".env")):
            d.add(DENY, "searching inside secret files")
    # Reading or writing a local file that merely contains a host name contacts nothing.
    mentioned = set() if name in WRITE_TOOLS or name in READ_TOOLS else {h for h in ctx.live_hosts if h in blob}
    url = str(tool_input.get("url", ""))
    fetch = name in ("webfetch", "fetch", "web_fetch")
    if mentioned and fetch and mentioned <= ctx.public_hosts and url_host(url) in ctx.public_hosts \
            and "@" not in url.split("/")[2] and str(tool_input.get("method", "GET")).upper() in ("GET", "HEAD"):
        d.notes.append(f"public read: allowed {tool} to {url_host(url)}")
    elif mentioned and not qa_window_covers(mentioned, ctx, d, tool):
        if not (url in ctx.allow_urls and fetch):
            d.add(ASK, f"LIVE SERVER: {tool} call mentions a live server. Approve only this one call if you mean it")
    return d


# ---------------------------------------------------------------- output

def log(decision: Decision, fmt: str, tool: str, cwd: str):
    if decision.level == ALLOW and not decision.notes:
        return
    try:
        state = state_dir()
        state.mkdir(parents=True, exist_ok=True)
        with (state / "decisions.log").open("a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "agent": fmt, "tool": tool,
                                "cwd": cwd, "decision": decision.level, "why": decision.reasons + decision.notes}) + "\n")
    except OSError:
        pass  # inside a sandbox the state dir may be read-only; never fail the call for logging


def emit(decision: Decision, fmt: str):
    if decision.level == ALLOW:
        return
    reason = decision.text()
    level = decision.level
    if fmt == "codex" and level == ASK:  # Codex can't ask from a hook, so asking would let the call through
        level = DENY
        reason += " (this agent can't ask for approval, so it is refused; run it in your own terminal if you mean it)"
    if fmt in ("claude", "codex"):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": level,
                                                 "permissionDecisionReason": reason}}))
    elif fmt == "copilot":
        print(json.dumps({"permissionDecision": level, "permissionDecisionReason": reason}))
    else:
        print(json.dumps({"decision": level, "reason": reason}))


def main(argv: list[str]) -> int:
    fmt = "claude"
    check_cmd, check_cwd = None, None
    i = 0
    while i < len(argv):
        if argv[i] == "--format" and i + 1 < len(argv):
            fmt = argv[i + 1]
            i += 2
        elif argv[i] == "--check" and i + 1 < len(argv):
            check_cmd = argv[i + 1]
            i += 2
        elif argv[i] == "--cwd" and i + 1 < len(argv):
            check_cwd = argv[i + 1]
            i += 2
        else:
            i += 1
    if check_cmd is not None:
        ctx = Ctx(load_config(), check_cwd, None)
        d = evaluate("Bash", {"command": check_cmd}, ctx)
        print(d.level + (": " + "; ".join(d.reasons) if d.reasons else ""))
        return 0
    tool, cwd = "?", ""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        tool = payload.get("tool_name") or payload.get("toolName") or payload.get("tool") or ""
        tool_input = payload.get("tool_input") or payload.get("toolArgs") or payload.get("input") or {}
        if isinstance(tool_input, str):
            try:
                tool_input = json.loads(tool_input)
            except json.JSONDecodeError:
                tool_input = {"command": tool_input}
        cwd = payload.get("cwd") or os.getcwd()
        ctx = Ctx(load_config(), cwd, payload.get("project_dir"))
        decision = evaluate(str(tool), tool_input if isinstance(tool_input, dict) else {}, ctx)
    except Exception as exc:  # fail to ask, never to allow
        decision = Decision()
        decision.add(ASK, f"guard error ({type(exc).__name__}: {exc}); confirm this call by hand")
    log(decision, fmt, str(tool), str(cwd))
    emit(decision, fmt)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
