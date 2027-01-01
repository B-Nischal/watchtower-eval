# watchtower-eval

Lightweight, deterministic Python CI scanner for AI-agent and MCP repositories. Catches indirect prompt injection & MCP tool poisoning (`WT-PI`), selected OWASP MCP security rules (`MCP01`, `MCP02`, `MCP03`, `MCP05`, `MCP06`, `MCP07`, `MCP08`) plus SHA-256 schema rug-pull / unpinned manifest drift, GPL/AGPL license blockers (`WT-LIC`), and AI coding-agent pytest reward hacking (`WT-AST`) in milliseconds—with native **SARIF 2.1.0** output for GitHub Code Scanning.

## Quick Start (CLI)

```bash
pip install watchtower-eval

# Scan a repository (exits 1 if any HIGH severity findings exist)
watchtower-eval scan .

# Scan only files changed vs git HEAD (fast PR gate)
watchtower-eval scan . --changed-only

# Export SARIF 2.1.0 for GitHub Code Scanning
watchtower-eval scan . --format sarif --output watchtower.sarif

# Run selected OWASP MCP rules (MCP01-03/05-08) + SHA-256 MCP manifest pinning audit
watchtower-eval mcp-audit . --format sarif --output watchtower-mcp.sarif

# Explicitly refresh SHA-256 MCP schema pins after reviewed manifest changes
watchtower-eval mcp-audit . --update-pins
```

Optional local dashboard extras:

```bash
pip install "watchtower-eval[web]"
watchtower-eval scan . --save-db
watchtower-eval dashboard
```

## GitHub Action (v0.2.2)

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
      - uses: B-Nischal/watchtower-eval@v0.2.2
        with:
          path: "."
          changed-only: "false"
          run-mcp-audit: "true"
          upload-sarif: "true"
```

## Security & Privacy
`watchtower-eval` runs 100% locally or inside your CI runner with zero telemetry and zero source-code upload. See `SECURITY.md` for vulnerability reporting and secure defaults.

## License
MIT
