# watchtower-eval

Lightweight, deterministic Python CI scanner for AI-agent and MCP repositories. Catches indirect prompt injection & MCP tool poisoning (`WT-PI`), selected OWASP MCP security rules (`MCP01`, `MCP02`, `MCP03`, `MCP05`, `MCP06`, `MCP07`, `MCP08`) plus SHA-256 schema rug-pull / unpinned manifest drift, GPL/AGPL license blockers (`WT-LIC`), and AI coding-agent pytest reward hacking (`WT-AST`) in milliseconds—with native **SARIF 2.1.0** output for GitHub Code Scanning.

> **Try it in your browser (zero install, 100% client-side):** [https://b-nischal.github.io/watchtower-eval/](https://b-nischal.github.io/watchtower-eval/)

## 60-Second Interactive Demo

Try `watchtower-eval` end-to-end on a seeded sample repository (prompt injection, MCP tool poisoning, reward-hacking tests, and copyleft license check) without touching your own code:

```bash
pip install "watchtower-eval[web]"
watchtower-eval demo
```

This creates an isolated sample repo, scans it into SQLite, and launches the local dashboard (`/`), scan detail view (`/scans/1`), and Team Pilot page (`/trial`). Pass `--no-serve` for a headless CLI preview.

## Quick Start (CLI)

```bash
pip install watchtower-eval

# Scan a repository (exits 1 if any HIGH severity findings exist)
watchtower-eval scan .

# Week-1 non-blocking audit mode (writes findings & Job Summary, exits 0)
watchtower-eval scan . --fail-on none

# Strict gate (fails on HIGH or MEDIUM findings)
watchtower-eval scan . --fail-on medium

# Scan only files changed vs git HEAD (fast PR gate)
watchtower-eval scan . --changed-only

# Export SARIF 2.1.0 for GitHub Code Scanning
watchtower-eval scan . --format sarif --output watchtower.sarif

# Run selected OWASP MCP rules (MCP01-03/05-08) + SHA-256 MCP manifest pinning audit
watchtower-eval mcp-audit . --format sarif --output watchtower-mcp.sarif

# Explicitly refresh SHA-256 MCP schema pins after reviewed manifest changes
watchtower-eval mcp-audit . --update-pins
```

Optional local dashboard on your own repo:

```bash
pip install "watchtower-eval[web]"
watchtower-eval scan . --save-db
watchtower-eval dashboard
```

## GitHub Action (v0.2.5)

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
      - uses: B-Nischal/watchtower-eval@v0.2.5
        with:
          path: "."
          changed-only: "false"
          run-mcp-audit: "true"
          upload-sarif: "true"
          fail-on: "high" # use "none" for week-1 non-blocking audit mode, or "medium" for strict gating
```

## Verified CI & Dogfood Evidence

| Repository | Visibility | Ref / Commit | Workflow Run | Result |
| :--- | :--- | :--- | :--- | :--- |
| `B-Nischal/watchtower-eval` | Public | `v0.2.4` (`e2d0166`) | `#53264157894` (SARIF CI) | PASS (39s) |
| `B-Nischal/sms-smishing-leakage-audit` | Public | `753644e` (`@v0.2.4`) | `#53264844494` | PASS (21s) |
| `B-Nischal/AgentForge` | Private / internal dogfood | `@v0.2.4` | `#53264836084` | PASS (12s) |
| `B-Nischal/circlAI` | Private / internal dogfood | `3f57cbb` (`@v0.2.4`) | `#53264840483` | PASS (22s) |

## Security & Privacy
`watchtower-eval` runs 100% locally or inside your CI runner with zero telemetry and zero source-code upload. See `SECURITY.md` for vulnerability reporting and secure defaults.

## License
MIT
