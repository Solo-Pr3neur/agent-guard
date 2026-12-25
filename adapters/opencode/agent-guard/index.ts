// agent-guard for OpenCode (v2 plugin API): runs the same agent-guard.py as Claude, Copilot and Codex before every
// tool call. Copy this folder to ~/.config/opencode/plugins/agent-guard/. The guard is expected in
// ~/.local/share/agent-guard; set AGENT_GUARD_PATH in OpenCode's environment if it lives elsewhere.
//   deny → the call fails with the guard's reason
//   ask  → OpenCode's own approval prompt, with the guard's reason
// If the guard can't run, the call is refused: never allowed on a guess.
import { spawn } from "node:child_process"
import { homedir } from "node:os"
import { join, resolve } from "node:path"

const GUARD = process.env.AGENT_GUARD_PATH ?? join(homedir(), ".local/share/agent-guard/agent_guard/agent_guard.py")
// OpenCode's own tools. Anything else is an MCP tool named <server>_<tool>, which the guard knows as mcp__….
const BUILTIN = new Set(["shell", "read", "edit", "write", "patch", "glob", "grep", "webfetch", "websearch", "subagent",
  "skill", "question", "todowrite", "generate_image", "execute", "opencode_list_mcp_resources",
  "opencode_read_mcp_resource"])
const KEYS = { oldString: "old_string", newString: "new_string", replaceAll: "replace_all", filePath: "file_path",
  patchText: "patch" }

const refused = (why) => ({ decision: "deny", reason: `agent-guard ${why}, so this call is refused; tell the user` })

function guard(tool, input, cwd) {
  const mapped = {}
  for (const [k, v] of Object.entries(input ?? {})) mapped[KEYS[k] ?? k] = v
  const payload = { tool_name: BUILTIN.has(tool) ? tool : `mcp__${tool}`, tool_input: mapped, cwd }
  return new Promise((done) => {
    const run = spawn("python3", ["-I", GUARD, "--format", "opencode"], { stdio: ["pipe", "pipe", "ignore"], timeout: 15_000 })
    let out = ""
    run.stdout.on("data", (chunk) => (out += chunk))
    run.stdin.on("error", () => {})
    run.on("error", () => done(refused("could not run")))
    run.on("close", (code) => {
      if (code !== 0) return done(refused("could not run"))
      if (!out.trim()) return done({ decision: "allow", reason: "" })
      try {
        done(JSON.parse(out))
      } catch {
        done(refused("gave no readable answer"))
      }
    })
    run.stdin.end(JSON.stringify(payload))
  })
}

export default {
  id: "agent-guard",
  async setup(ctx) {
    // Calls the guard wants approved, by call id, until they finish. The permission check that follows names the call,
    // except inside Code Mode (the `execute` tool, where MCP tools run): there it names the outer call, so those are
    // matched by message, and every check in that message asks while one is open.
    const asks = new Map()
    await ctx.tool.hook("execute.before", async (event) => {
      const base = ctx.location.directory
      const dir = event.input?.workdir ?? event.input?.cwd
      const { decision, reason } = await guard(event.tool, event.input, dir ? resolve(base, dir) : base)
      if (decision === "allow") return
      if (decision !== "ask") throw new Error(reason)
      asks.set(event.id, { reason, nested: event.codemode, message: event.messageID, shown: false })
    })
    await ctx.permission.hook("evaluate", (event) => {
      if (event.effect === "deny" || !event.source) return
      const direct = asks.get(event.source.id)
      const open = direct ? (direct.shown ? [] : [direct])
        : [...asks.values()].filter((a) => a.nested && a.message === event.source.messageID)
      if (!open.length) return
      if (direct) direct.shown = true
      event.effect = "ask"
      event.message = open.map((a) => a.reason).join("; ")
    })
    await ctx.tool.hook("execute.after", (event) => {
      asks.delete(event.id)
    })
  },
}
