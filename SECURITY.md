# Security Policy

## Supported Versions

Security fixes are maintained for the active `0.2.x` release line:

| Version | Supported |
| ------- | --------- |
| `0.2.x` | Yes       |
| `< 0.2` | No        |

## Privacy-Preserving Architecture

`watchtower-eval` is designed to run **100% locally** on developer machines and inside your own CI/CD runners:

- **Zero telemetry:** No usage analytics, crash reports, or scan metadata leave your machine.
- **Zero source-code upload:** All prompt-injection, license, AST anti-reward-hacking, and MCP manifest audits run deterministically in-process.
- **Optional SARIF upload:** GitHub Code Scanning SARIF upload only occurs when explicitly enabled via `upload-sarif: "true"` in your own GitHub Actions workflow.

## Secure Defaults

- **Loopback-only dashboard:** `watchtower-eval dashboard` binds to `127.0.0.1:8765` by default and emits a `stderr` warning if bound to a non-loopback interface.
- **HTTP security headers:** The local dashboard enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- **Symlink escape protection:** Directory scans skip symlinks and verify resolved paths stay within the scan root.
- **Safe CI input handling:** Composite GitHub Action steps pass workflow inputs via environment variables rather than raw shell interpolation.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on the `B-Nischal/watchtower-eval` repository (**Security -> Advisories -> Report a vulnerability**). Include:

1. Affected `watchtower-eval` version and Python version.
2. Minimal reproduction steps or fixture file.
3. Expected vs. actual behavior and potential impact.

You can expect an initial acknowledgment within 3 business days and coordinated disclosure once a fix is verified.
