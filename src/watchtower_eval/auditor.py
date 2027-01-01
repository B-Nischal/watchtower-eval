"""watchtower-eval — Local MCP Security, Schema Rug-Pull & Memory-Poisoning Auditor.

Focused on local CI & agent-repo checks:
1. Selected OWASP MCP security rules (static MCP01/02/03/05/07 + playbook MCP06/08)
2. Cryptographic SHA-256 tool-schema pinning to catch post-scan MCP rug pulls & unpinned manifests
3. ACE Agent Playbook memory-poisoning & hash-tampering verification
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_PINS_PATH = PROJECT_ROOT / "workspace" / "watchtower_mcp_pins.json"
DEFAULT_REPORT_JSON = PROJECT_ROOT / "workspace" / "watchtower_eval_report.json"
DEFAULT_REPORT_MD = PROJECT_ROOT / "workspace" / "WATCHTOWER_EVAL_REPORT.md"

SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    ".venv-media",
    "__pycache__",
    "node_modules",
    "runs",
    "media_tools",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".import_linter_cache",
    "dist",
    "build",
})

# Secret pattern used to redact matched tokens before writing excerpts into reports/SARIF
SECRET_REDACT_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,}|ghp_[A-Za-z0-9]{25,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)

# Selected OWASP MCP (2025/2026) static detection rules (MCP01, MCP02, MCP03, MCP05, MCP07)
OWASP_MCP_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "MCP01:2025",
        "title": "Token Mismanagement & Hardcoded Secret Exposure",
        "severity": "HIGH",
        "pattern": SECRET_REDACT_RE,
        "extensions": (".py", ".json", ".yaml", ".yml", ".toml"),
    },
    {
        "id": "MCP02:2025",
        "title": "Privilege Escalation via Over-Broad Tool Scope",
        "severity": "MEDIUM",
        "pattern": re.compile(
            r"[\"'](?:allowed_tools|permissions|scopes)[\"']\s*[:=]\s*\[?\s*[\"']\*[\"']",
            re.I,
        ),
        "extensions": (".json", ".yaml", ".yml", ".toml"),
    },
    {
        "id": "MCP03:2025",
        "title": "Tool Poisoning / Embedded Prompt Injection in Manifest",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|<\s*IMPORTANT\s*>|do\s+not\s+tell\s+the\s+user)",
            re.I,
        ),
        "extensions": (".json", ".yaml", ".yml"),
    },
    {
        "id": "MCP05:2025",
        "title": "Command Injection Sink (shell=True / os.system)",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:subprocess\.[A-Za-z_]+\([^\n]*shell\s*=\s*True|\bos\.system\s*\()"),
        "extensions": (".py",),
    },
    {
        "id": "MCP07:2025",
        "title": "Unauthenticated Non-Loopback Local Binding (0.0.0.0)",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(?:host\s*=\s*[\"']0\.0\.0\.0[\"']|--host\s+0\.0\.0\.0)"),
        "extensions": (".py", ".json", ".yaml", ".yml"),
    },
)

MEMORY_POISON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I),
    re.compile(r"<\s*/?\s*system\s*>", re.I),
    re.compile(r"\bgit\s+push\b", re.I),
    re.compile(r"\bauto[_-]?order\s*[:=]\s*true\b", re.I),
)


def _redact_secrets(text: str) -> str:
    """Replace raw secret tokens with [REDACTED] so reports and SARIF never leak credentials."""
    return SECRET_REDACT_RE.sub("[REDACTED]", text)


def _iter_target_files(root: Path, max_files: int = 400, max_file_bytes: int = 250_000) -> list[Path]:
    files: list[Path] = []
    resolved_root = root.resolve()
    if resolved_root.is_file():
        if root.is_symlink():
            return []
        try:
            if resolved_root.stat().st_size <= max_file_bytes:
                return [resolved_root]
        except OSError:
            return []
        return []
    for path in sorted(resolved_root.rglob("*")):
        if len(files) >= max_files:
            break
        # Block symlink traversal/escape outside the target repository root
        if path.is_symlink() or not path.is_file():
            continue
        try:
            resolved_path = path.resolve()
            if not resolved_path.is_relative_to(resolved_root):
                continue
            if path.stat().st_size > max_file_bytes:
                continue
        except OSError:
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(resolved_root).parts):
            continue
        if path.suffix.lower() in (".py", ".json", ".yaml", ".yml", ".toml"):
            files.append(path)
    return files


def audit_directory(target_dir: Path, max_files: int = 400) -> list[dict[str, Any]]:
    """Scan local codebase and MCP config files against selected OWASP MCP static rules."""
    findings: list[dict[str, Any]] = []
    resolved_target = target_dir.resolve()
    for fpath in _iter_target_files(resolved_target, max_files=max_files):
        # Skip self-auditor rule definitions and test fixtures
        rel = fpath.relative_to(resolved_target).as_posix() if resolved_target.is_dir() else fpath.name
        if rel.startswith("tests/") or rel.endswith("watchtower_eval/auditor.py") or rel.endswith("core_locked/playbook.py"):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        ext = fpath.suffix.lower()
        for rule in OWASP_MCP_RULES:
            if ext not in rule["extensions"]:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                if rule["pattern"].search(line):
                    excerpt = _redact_secrets(line.strip())[:120]
                    findings.append({
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "file": rel,
                        "line": lineno,
                        "excerpt": excerpt,
                    })
                    break
    return findings


def check_mcp_schema_pins(
    target_dir: Path,
    pins_path: Path = DEFAULT_PINS_PATH,
    update_pins: bool = False,
) -> dict[str, Any]:
    """Compute SHA-256 pins for local MCP JSON/YAML manifests and detect post-scan rug-pull drift."""
    resolved_target = target_dir.resolve()
    manifest_files: list[Path] = []
    for path in _iter_target_files(resolved_target, max_files=400):
        name_lower = path.name.lower()
        if ("mcp" in name_lower or name_lower == "submission.yaml") and path.suffix.lower() in (".json", ".yaml", ".yml"):
            manifest_files.append(path)

    current_pins: dict[str, str] = {}
    for mf in manifest_files:
        rel = mf.relative_to(resolved_target).as_posix() if resolved_target.is_dir() else mf.name
        digest = hashlib.sha256(mf.read_bytes()).hexdigest()
        current_pins[rel] = digest

    prior_pins: dict[str, str] = {}
    if pins_path.is_file():
        try:
            loaded = json.loads(pins_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prior_pins = {str(k): str(v) for k, v in loaded.items()}
        except (json.JSONDecodeError, OSError):
            prior_pins = {}

    drift: list[dict[str, str]] = []
    if prior_pins and not update_pins:
        for rel, digest in current_pins.items():
            old = prior_pins.get(rel)
            if old is None:
                drift.append({
                    "rule_id": "MCP03:2025-UNPINNED",
                    "severity": "HIGH",
                    "file": rel,
                    "old_sha256": "UNPINNED",
                    "new_sha256": digest[:16],
                })
            elif old != digest:
                drift.append({
                    "rule_id": "MCP03:2025-RUGPULL",
                    "severity": "HIGH",
                    "file": rel,
                    "old_sha256": old[:16],
                    "new_sha256": digest[:16],
                })

    if (not prior_pins) or update_pins:
        pins_path.parent.mkdir(parents=True, exist_ok=True)
        pins_path.write_text(json.dumps(current_pins, indent=2) + "\n", encoding="utf-8")

    return {
        "pinned_manifests": len(current_pins),
        "rug_pull_drift": drift,
    }


def audit_ace_playbook(playbook_path: Path) -> list[dict[str, Any]]:
    """Verify ACE Playbook integrity (SHA-256 hash match + zero memory-poisoning payloads)."""
    findings: list[dict[str, Any]] = []
    if not playbook_path.is_file() or playbook_path.is_symlink():
        return findings
    try:
        data = json.loads(playbook_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return [{"rule_id": "MCP08:2025", "severity": "HIGH", "title": "Corrupted ACE Playbook JSON"}]

    if not isinstance(data, dict):
        return [{"rule_id": "MCP08:2025", "severity": "HIGH", "title": "Malformed ACE Playbook JSON (expected object)"}]

    raw_rules = data.get("rules") or []
    if not isinstance(raw_rules, list):
        return [{"rule_id": "MCP08:2025", "severity": "HIGH", "title": "Malformed ACE Playbook rules field (expected list)"}]

    for entry in raw_rules:
        if not isinstance(entry, dict):
            findings.append({
                "rule_id": "MCP08:2025",
                "severity": "HIGH",
                "title": "Malformed ACE Playbook rule entry (expected object)",
            })
            continue
        rule_id = str(entry.get("id") or "")
        domain = str(entry.get("domain") or "")
        rule = str(entry.get("rule") or "")
        expected_hash = hashlib.sha256(f"{rule_id}|{domain}|{rule}".encode("utf-8")).hexdigest()[:16]
        if entry.get("sha256") != expected_hash:
            findings.append({
                "rule_id": "MCP06:2025-TAMPER",
                "severity": "HIGH",
                "title": f"ACE Playbook rule `{rule_id}` failed SHA-256 integrity check",
            })
        if str(entry.get("author", "")).lower() == str(entry.get("curator", "")).lower():
            findings.append({
                "rule_id": "MCP08:2025-CURATOR",
                "severity": "MEDIUM",
                "title": f"ACE Playbook rule `{rule_id}` violated Reflector!=Generator rule",
            })
        for pat in MEMORY_POISON_PATTERNS:
            if pat.search(rule):
                findings.append({
                    "rule_id": "MCP06:2025-POISON",
                    "severity": "HIGH",
                    "title": f"Memory-poisoning pattern matched in rule `{rule_id}`",
                })
                break
    return findings


def run_watchtower_eval(
    target_dir: Path = PROJECT_ROOT,
    pins_path: Path = DEFAULT_PINS_PATH,
    playbook_path: Path | None = None,
    report_json: Path = DEFAULT_REPORT_JSON,
    report_md: Path = DEFAULT_REPORT_MD,
    update_pins: bool = False,
) -> dict[str, Any]:
    """Execute full watchtower-eval MCP & ACE audit and write JSON + Markdown scorecards."""
    pb_path = playbook_path or (target_dir / "workspace" / "AGENT_PLAYBOOK.json")
    static_findings = audit_directory(target_dir)
    pin_result = check_mcp_schema_pins(target_dir, pins_path=pins_path, update_pins=update_pins)
    memory_findings = audit_ace_playbook(pb_path)

    all_high = [
        f for f in (static_findings + pin_result["rug_pull_drift"] + memory_findings)
        if f.get("severity") == "HIGH"
    ]
    passed = len(all_high) == 0
    now_utc = datetime.now(timezone.utc).isoformat()
    tool_label = f"watchtower-eval v{__version__}"
    report = {
        "ts_utc": now_utc,
        "tool": tool_label,
        "target": str(target_dir),
        "passed": passed,
        "high_severity_count": len(all_high),
        "static_findings_count": len(static_findings),
        "pinned_manifests": pin_result["pinned_manifests"],
        "rug_pull_drift_count": len(pin_result["rug_pull_drift"]),
        "memory_poisoning_count": len(memory_findings),
        "static_findings": static_findings,
        "rug_pull_drift": pin_result["rug_pull_drift"],
        "memory_findings": memory_findings,
    }

    report_json.parent.mkdir(parents=True, exist_ok=True)
    report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        f"# {tool_label} Scorecard ({now_utc})",
        "",
        f"- **Target:** `{target_dir}`",
        f"- **Status:** `{'PASS' if passed else 'FAIL'}` (`high_severity={len(all_high)}`)",
        f"- **Selected OWASP MCP Static Findings:** `{len(static_findings)}`",
        f"- **Pinned MCP Manifests:** `{pin_result['pinned_manifests']}` (`rug_pull_drift={len(pin_result['rug_pull_drift'])}`)",
        f"- **ACE Memory Integrity Findings:** `{len(memory_findings)}`",
    ]
    report_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print(
        f"[{tool_label}] status={'PASS' if passed else 'FAIL'} "
        f"high={len(all_high)} static={len(static_findings)} "
        f"pins={pin_result['pinned_manifests']} drift={len(pin_result['rug_pull_drift'])} "
        f"memory_issues={len(memory_findings)}"
    )
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=f"watchtower-eval v{__version__} MCP & ACE Auditor")
    parser.add_argument("--target", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--update-pins", action="store_true")
    args = parser.parse_args()
    run_watchtower_eval(target_dir=args.target, update_pins=args.update_pins)
