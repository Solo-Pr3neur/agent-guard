"""Optional check: keep the "Generated with Claude Code" footer out of commits, PR bodies and issues.

Enable with [optional] enable = ["attribution"].
"""
from __future__ import annotations

import json
import re

FOOTER = re.compile(r"generated with \\?\[?claude code", re.I)
PUBLISH = re.compile(r"\b(gh\s+(pr|issue)\s+(create|edit|comment|review)|gh\s+api\b|git\s+(commit|tag)\b)")
BODY_FILE_FLAGS = {"--body-file", "-F", "--file"}


def shell(core, command: str, cwd, ctx, d):
    """No "Generated with Claude Code" footer in PR/issue bodies or commits.

    Looks at the whole command (heredoc bodies included) and at body files named by --body-file / -F / --file."""
    if not PUBLISH.search(command):
        return
    texts = [command]
    for argv in core.split_commands(core.strip_heredocs(command)):
        for i, t in enumerate(argv):
            path = None
            if t in BODY_FILE_FLAGS and i + 1 < len(argv):
                path = argv[i + 1]
            elif t.startswith(("--body-file=", "--file=")):
                path = t.split("=", 1)[1]
            if not path or path == "-" or "=" in path:  # gh api -F key=value is a field, not a file
                continue
            try:
                f = core.expand(path, cwd)
                if f.is_file() and f.stat().st_size < 1_000_000:
                    texts.append(f.read_text(errors="replace"))
            except OSError:
                pass
    if any(FOOTER.search(x) for x in texts):
        d.add(core.DENY, 'no "Generated with Claude Code" footer in PR bodies, issues or commits: remove that line')


def tool_call(core, tool: str, name: str, tool_input: dict, ctx, d):
    if name.startswith("mcp") and re.search(r"pull_?request|issue|comment", name) and FOOTER.search(json.dumps(tool_input)):
        d.add(core.DENY, 'no "Generated with Claude Code" footer in PR bodies, issues or comments: remove that line')
