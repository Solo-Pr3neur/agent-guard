# agent-guard: a pre-tool-call check for coding agents. Docs map: [docs/README.md](docs/README.md)

## Rules

- `agent_guard/agent_guard.py` uses the standard library only and runs with `python3 -I`.
- Checks that can be switched live in `agent_guard/optional/`. A new one stays off by default; only those in
  `ON_BY_DEFAULT` are on.
- Tests, examples and comments use made-up names, `example.com` hosts and documentation IP ranges.
- A change to what is allowed, asked or refused gets a test, and a line in `docs/reference/checks.md`.
- Don't claim an agent is supported beyond what the README's status table says was tested.

## Verify

```sh
python3 -I -m unittest discover -s tests
uvx ruff check .
python3 -I <ci-templates checkout>/scripts/docs-check.py .
```

## Gotchas

- Tests need a `HOME` that is not under `/tmp`.
- A copy of the guard that is running protects its own folder, so develop in a different checkout.
