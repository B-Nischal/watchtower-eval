# Changelog

All notable changes to `watchtower-eval` are documented in this file.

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
