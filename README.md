# watchtower-eval

Deterministic Python CLI and GitHub Action for scanning AI-agent and MCP repositories in CI. Outputs native SARIF 2.1.0 for GitHub Code Scanning.

## What it checks
- **Prompt injection & MCP tool poisoning (`WT-PI`):** Flags indirect prompt injection patterns and poisoned tool definitions.
- **OWASP MCP security & manifest drift (`MCP01–03`, `MCP05–08`):** Audits MCP configs and tracks SHA-256 schema pins to catch unpinned or modified manifests.
- **License blockers (`WT-LIC`):** Flags GPL/AGPL dependencies.
- **Test reward hacking (`WT-AST`):** Detects pytest shortcuts or bypassed assertions introduced by coding agents.

## Try the demo
Run it on a seeded sample repo without touching your own code:

```bash
pip install "watchtower-eval[web]"
watchtower-eval demo
```

This creates a temporary sample repo, scans it into SQLite, and starts a local web dashboard (`/`, `/scans/1`, `/trial`). Add `--no-serve` to run it headless in the terminal.

## Quick start (CLI)
```bash
pip install watchtower-eval

# Scan a repo (exits 1 if any HIGH severity findings are reported)
watchtower-eval scan .

# Scan only files changed against git HEAD
watchtower-eval scan . --changed-only

# Export SARIF 2.1.0 for GitHub Code Scanning
watchtower-eval scan . --format sarif --output watchtower.sarif

# Run OWASP MCP rules + SHA-256 manifest pinning audit
watchtower-eval mcp-audit . --format sarif --output watchtower-mcp.sarif

# Refresh SHA-256 schema pins after reviewing manifest changes
watchtower-eval mcp-audit . --update-pins
```

To view results in the local dashboard on your own repo:
```bash
pip install "watchtower-eval[web]"
watchtower-eval scan . --save-db
watchtower-eval dashboard
```

## GitHub Action
```yaml
name: Watchtower Eval
on: [push, pull_request]

permissions:
  contents: read
  actions: read
  security-events: write

jobs:
  watchtower:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: B-Nischal/watchtower-eval@v0.2.3
        with:
          path: "."
          changed-only: "false"
          run-mcp-audit: "true"
          upload-sarif: "true"
```

## Privacy & Security
Runs locally or inside your CI runner with no telemetry or external code uploads. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License
MIT
