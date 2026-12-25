"""Optional check: limits on child agents (Claude Agent/Task calls and T3 delegate_task).

Enable with [optional] enable = ["delegation"]; settings in [delegation].
"""
from __future__ import annotations

import json
import re
import time

DEFAULT_TOP_TIER = r"opus|fable|mythos|astra|neon|carbon|kimi"


class Rules:
    def __init__(self, cfg: dict):
        self.top_tier = re.compile(cfg.get("top_tier_pattern", DEFAULT_TOP_TIER), re.I)
        self.max_spawns = int(cfg.get("max_spawns", 4))
        self.max_top = int(cfg.get("max_top_tier", 1))
        self.window = int(cfg.get("window_minutes", 30)) * 60
        self.effort_ask = re.compile(cfg.get("effort_ask_pattern", DEFAULT_TOP_TIER), re.I)
        self.effort_high_default = re.compile(cfg.get("effort_high_default_pattern", r"kimi-k3") or r"(?!)", re.I)
        self.effort_deny = {norm_effort(x) for x in cfg.get("effort_deny", ["xhigh", "max"])}


def spawn_model(name: str, tool_input: dict) -> tuple[bool, str | None, bool]:
    """(is a spawn, the child's model or None, is a fork) for Claude Agent/Task calls and T3 delegate_task."""
    if name in ("agent", "task") and isinstance(tool_input.get("prompt"), str):
        model = tool_input.get("model")
        return True, model if isinstance(model, str) and model else None, tool_input.get("subagent_type") == "fork"
    if name.endswith("delegate_task"):
        target = tool_input.get("target") if isinstance(tool_input.get("target"), dict) else {}
        model = target.get("model")
        return True, model if isinstance(model, str) and model else None, False
    return False, None, False


EFFORT_KEYS = ("effort", "reasoning_effort", "reasoningeffort", "modelreasoningeffort", "reasoning", "thinking")
EFFORT_REASON = re.compile(r"^[\s>*_-]*high effort because[*_]*\s*:?[*_]*\s*(.+)$", re.I | re.M)


def norm_effort(value: str) -> str:
    return re.sub(r"[\s_-]", "", str(value).lower())


def spawn_effort(name: str, tool_input: dict) -> str | None:
    """The reasoning effort a child is asked to run at, normalised ('high', 'xhigh', 'max', ...), or None."""
    if name in ("agent", "task"):
        opts = tool_input
    else:
        target = tool_input.get("target") if isinstance(tool_input.get("target"), dict) else {}
        opts = target.get("options") if isinstance(target.get("options"), dict) else {}
    for k, v in opts.items():
        if k.lower() in EFFORT_KEYS and isinstance(v, str) and v:
            return norm_effort(v)
    return None


def check_effort(core, name: str, tool_input: dict, model: str | None, fork: bool, rules, d) -> bool:
    """Nothing runs above high. Top-tier children default to medium
    (some models: low): high asks the user, showing the reason the agent wrote into the brief. Returns False when denied."""
    effort = spawn_effort(name, tool_input)
    # Some models have no medium and run at high when nothing is set: there, silence means high, and low is the default.
    no_medium = bool(model and rules.effort_high_default.search(model))
    usual = "low" if no_medium else "medium"
    if not effort and no_medium and not fork:
        d.add(core.DENY, f"EFFORT: '{model}' runs at high unless told otherwise; set reasoning_effort to low")
        return False
    if not effort or fork:
        return True
    if effort in rules.effort_deny or effort in ("extrahigh", "maximum"):
        d.add(core.DENY, f"EFFORT: '{effort}' is not allowed for any child agent; use high at most")
        return False
    if effort != "high" or not (model and rules.effort_ask.search(model)):
        return True
    brief = str(tool_input.get("task") or tool_input.get("prompt") or tool_input.get("brief") or "")
    m = EFFORT_REASON.search(brief)
    reason = m.group(1).strip() if m else ""
    if len(reason) < 20:
        d.add(core.DENY, f"EFFORT: '{model}' children run at {usual}. To ask for high, add one line to the brief: "
                    "'High effort because: <in plain words, what would go wrong at " + usual + ">'; tell the user the "
                    "same reason, then call again so the user can approve it. Or rerun at " + usual)
        return False
    title = str(tool_input.get("title") or tool_input.get("description") or "")[:80]
    d.add(core.ASK, f"HIGH EFFORT: '{model}' child '{title}' wants high reasoning effort (default is {usual}). "
               f"Reason given: {reason[:400]}  Approve if that is worth it; deny and the agent reruns at {usual}")
    return True


def record_spawn(core, rules, top: bool) -> tuple[int, int]:
    """Log this spawn. All sessions share one log, because hourly limits are per account.
    Returns (earlier spawns, earlier top-tier spawns) inside the window."""
    state = core.state_dir()
    state.mkdir(parents=True, exist_ok=True)
    path = state / "spawns.json"
    now = time.time()
    with open(path, "a+") as f:
        try:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        f.seek(0)
        try:
            rows = [r if isinstance(r, list) else [float(r), False] for r in json.loads(f.read() or "[]")]
        except (ValueError, TypeError):
            rows = []
        earlier = [r for r in rows if now - float(r[0]) < rules.window]
        f.seek(0)
        f.truncate()
        f.write(json.dumps(earlier + [[now, top]]))
    return len(earlier), sum(1 for r in earlier if r[1])


def check_spawn(core, name: str, tool_input: dict, rules, d) -> bool:
    """Children get a model chosen for the task (Opus, Sonnet or Haiku); the guard only stops pile-ups."""
    is_spawn, model, fork = spawn_model(name, tool_input)
    if not is_spawn:
        return False
    if model is None and name.endswith("delegate_task"):
        d.add(core.ASK, "SPAWN: delegate_task without target.model inherits the parent's model; "
                   "pick the model for the task (Opus, Sonnet or Haiku)")
    if not check_effort(core, name, tool_input, model, fork, rules, d):
        return True  # denied: it never runs, so it doesn't count against the spawn budget
    top = bool(model and rules.top_tier.search(model))
    try:
        earlier, earlier_top = record_spawn(core, rules, top)
    except OSError:
        return True  # read-only state dir (sandbox): skip the count, never fail the call
    mins = rules.window // 60
    if earlier >= rules.max_spawns:
        d.add(core.ASK, f"SPAWN: child agent {earlier + 1} in the last {mins} min across all sessions "
                   f"(budget {rules.max_spawns}); hourly limits are shared. Confirm or wait")
    if top and earlier_top >= rules.max_top:
        d.add(core.ASK, f"SPAWN: top-tier child {earlier_top + 1} ('{model}') in the last {mins} min "
                   f"(budget {rules.max_top}); use Sonnet/Haiku if the task allows, or confirm")
    return True


def tool_call(core, tool: str, name: str, tool_input: dict, ctx, d):
    check_spawn(core, name, tool_input, Rules(ctx.cfg.get("delegation", {})), d)
