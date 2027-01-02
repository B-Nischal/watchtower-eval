# Changelog

All notable changes to `watchtower-eval` are documented in this file.

## [0.2.5] - 2027-01-02

### Added
- **Configurable Severity Gate (`--fail-on {high,medium,none}`):** Added `--fail-on` to both `watchtower-eval scan` and `watchtower-eval mcp-audit` plus `fail-on` input in `action.yml` (default `"high"`), enabling non-blocking week-1 onboarding (`fail-on: "none"`, labeled `AUDIT (non-blocking)` in GitHub Job Summaries) and strict gating (`fail-on: "medium"`).
- **JS/TS Test Reward-Hacking Rules (`WT-JS-001`, `WT-JS-002`, `WT-JS-003`):** Added deterministic detection for trivial constant assertions, skipped tests/suites, and emptied test bodies in `*.test.*`, `*.spec.*`, and `__tests__/` JS/TS files, with `// watchtower: ignore[...]` inline suppression support.
- **Public End-to-End CI & Verification Table:** Added `.github/workflows/ci.yml` verifying `--fail-on {high,medium,none}`, JS/TS anti-hack rules, and `mcp-audit` gates on every push/PR, plus a public CI & dogfood verification table in `README.md`.

### Fixed
- **MCP Audit GitHub Job Summary:** Fixed `format_mcp_github_step_summary()` to flatten `static_findings`, `rug_pull_drift`, and `memory_findings` so MCP audit Job Summaries accurately report all findings and counts.

## [0.2.4] - 2027-01-02

### Added
- **1-Click `/trial` Pilot Funnel:** `/trial` now renders a pre-filled **Open Pre-Filled Team Pilot Request on GitHub** button (carrying aggregate scan counts only, zero source code) plus an optional local form (`POST /trial` + `GET /api/trials`) backed by SQLite `trial_requests` while still honoring `WATCHTOWER_TRIAL_URL` overrides.
- **Structured GitHub Issue Form:** Added `.github/ISSUE_TEMPLATE/team-pilot.yml` for 30-second Team Pilot requests.
- **GitHub Actions Job Summary (`--github-summary`):** `watchtower-eval scan` now appends a scannable Markdown findings table and quickstart footer to `$GITHUB_STEP_SUMMARY` (enabled by default via `write-summary: "true"` in `action.yml`), giving private and public repo users immediate CI visibility even without GitHub Advanced Security.

## [0.2.3] - 2027-01-01

### Added
- `watchtower-eval demo` 1-command interactive walkthrough (`--host`, `--port`, `--dir`, `--db-path`, `--no-serve`): seeds an isolated sample repository with realistic prompt-injection, MCP tool-poisoning, test reward-hacking, and AGPL license findings, saves the scan to SQLite, and launches the local dashboard and `/trial` onboarding page.
- Adversarial evaluation test suite covering secret redaction, symlink/malformed-playbook resilience, SARIF URI/Markdown escaping, 100% attack-corpus recall, and zero false positives on clean/scoped-ignore repositories.

### Security & Hardening
- Redacted matched credential patterns (`[REDACTED]`) in `auditor.py` `MCP01:2025` findings before writing JSON, Markdown, or SARIF excerpts so live tokens are never echoed into CI logs or reports.
- Added symlink escape protection, a 250 KB per-file size cap, POSIX `.as_posix()` pin paths, and malformed ACE playbook JSON error handling in `auditor.py`.
- Added official SARIF 2.1.0 `$schema` URI, POSIX artifact URI normalization, and Markdown table pipe/newline escaping in `sarif.py`.

## [0.2.2] - 2027-01-01

### Added
- `watchtower-eval dashboard` CLI subcommand (`--host`, `--port`, `--db-path`, `--check-routes`) and local `/trial` onboarding page with env-configurable `WATCHTOWER_TRIAL_URL`.
- Published `SECURITY.md` documenting supported versions, privacy-preserving local-by-default architecture, secure defaults, and private vulnerability reporting.
- Bounded `?limit=&offset=` pagination on `/api/scans` and `load_scan_history()`, plus SQLite WAL mode, foreign keys, and `idx_findings_scan_id` index.

### Security
- Eliminated GitHub Actions shell script injection in `action.yml` by passing all workflow inputs and step outputs through `env:` blocks.
- Blocked symlink traversal/escape outside the scan root in `scan_directory()`.
- Added HTTP security headers middleware (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), proper HTTP `404` responses on unknown `/scans/{scan_id}`, and a `stderr` warning when binding the local dashboard to a non-loopback host.

## [0.2.1] - 2027-01-01

### Fixed
- Upgraded GitHub Action SARIF upload steps from `github/codeql-action/upload-sarif@v3` to `@v4` in a clean tagged release.
- Shortened GitHub Action `description` to stay under GitHub Marketplace's 125-character cap.
- Added `main` CI workflow with live public SARIF upload to verify GitHub Code Scanning ingestion.

## [0.2.0] - 2026-12-29

### Added
- `watchtower-eval mcp-audit` CLI subcommand covering selected OWASP MCP security rules (`MCP01`, `MCP02`, `MCP03`, `MCP05`, `MCP06`, `MCP07`, `MCP08`), SHA-256 MCP manifest pinning, and ACE playbook integrity verification.
- Native **OASIS SARIF 2.1.0** export for `mcp-audit` (`--format sarif --output <file>`).
- `MCP03:2025-UNPINNED` (`HIGH`) detection for newly injected unpinned MCP manifests alongside `MCP03:2025-RUGPULL` mutation detection.
- Upgraded `action.yml` with `run-mcp-audit: "true"` and dual SARIF uploads (`watchtower-eval` + `watchtower-eval-mcp-audit`) to GitHub Code Scanning.
- Class-level `@pytest.mark.skip` / `@unittest.skip` detection (`WT-AST-002`) with empty-stub masking and `unittest.skipUnless` platform/version guard precision.

### Fixed
- Declared required `pydantic>=2.0` dependency and optional `[web]` extras (`starlette>=0.36`, `uvicorn>=0.27`) in `pyproject.toml`.
- Migrated `pyproject.toml` license metadata to PEP 639 (`license = "MIT"`) for zero-warning wheel builds.

## [0.1.0] - 2026-12-21

### Added
- Initial `watchtower-eval scan` CLI, SARIF 2.1.0 exporter, SQLite scan history, Starlette dashboard, `.watchtowerignore`, inline `# watchtower: ignore` suppressions, and `--changed-only` PR gating.
