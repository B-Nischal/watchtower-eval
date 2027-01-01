# Import json to format SARIF 2.1.0 and standard JSON reports cleanly
import json
# Import Any for clear return type annotations
from typing import Any
# Import package version so SARIF metadata always matches the release version
from . import __version__
# Import ScanReport from the sibling scanner module
from .scanner import ScanReport

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

# Map watchtower-eval severities to SARIF 2.1.0 result levels
SEVERITY_TO_SARIF_LEVEL = {
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _normalize_sarif_uri(raw_uri: str) -> str:
    """Normalize artifact paths to forward-slash relative POSIX URIs for SARIF 2.1.0."""
    cleaned = str(raw_uri or "unknown").replace("\\", "/").lstrip("./")
    return cleaned or "unknown"


def _escape_md_cell(text: str) -> str:
    """Escape pipe characters and newlines so untrusted findings cannot break Markdown tables."""
    return str(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def build_sarif_dict(report: ScanReport, tool_version: str = __version__) -> dict[str, Any]:
    """Convert a ScanReport into a valid OASIS SARIF 2.1.0 dictionary for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id.replace("-", "_"),
                "shortDescription": {"text": finding.message},
                "properties": {"category": finding.category, "severity": finding.severity},
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.message} Excerpt: {finding.excerpt}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _normalize_sarif_uri(finding.file_path)},
                            "region": {"startLine": max(1, int(finding.line_number))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "watchtower-eval",
                        "version": tool_version,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def mcp_audit_to_sarif_dict(audit_report: dict[str, Any], tool_version: str = __version__) -> dict[str, Any]:
    """Convert a watchtower-eval mcp-audit report into OASIS SARIF 2.1.0 for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _add_item(rule_id: str, severity: str, message: str, uri: str, line: int = 1, category: str = "mcp") -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace(":", "_").replace("-", "_"),
                "shortDescription": {"text": message},
                "properties": {"category": category, "severity": severity},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(severity, "warning"),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _normalize_sarif_uri(uri)},
                            "region": {"startLine": max(1, int(line))},
                        }
                    }
                ],
            }
        )

    for finding in audit_report.get("static_findings") or []:
        excerpt = str(finding.get("excerpt") or "").strip()
        msg = f"{finding.get('title', 'OWASP MCP finding')} Excerpt: {excerpt}".strip()
        _add_item(
            rule_id=str(finding.get("rule_id") or "MCP-STATIC"),
            severity=str(finding.get("severity") or "MEDIUM"),
            message=msg,
            uri=str(finding.get("file") or "unknown"),
            line=int(finding.get("line") or 1),
            category="owasp_mcp",
        )

    for drift in audit_report.get("rug_pull_drift") or []:
        msg = (
            f"MCP schema rug-pull drift detected: SHA-256 changed from "
            f"{drift.get('old_sha256', '?')} to {drift.get('new_sha256', '?')}."
        )
        _add_item(
            rule_id=str(drift.get("rule_id") or "MCP03:2025-RUGPULL"),
            severity=str(drift.get("severity") or "HIGH"),
            message=msg,
            uri=str(drift.get("file") or "mcp_manifest.json"),
            line=1,
            category="mcp_schema_pin",
        )

    for mem in audit_report.get("memory_findings") or []:
        _add_item(
            rule_id=str(mem.get("rule_id") or "MCP06:2025"),
            severity=str(mem.get("severity") or "HIGH"),
            message=str(mem.get("title") or "Agent playbook integrity issue"),
            uri="workspace/AGENT_PLAYBOOK.json",
            line=1,
            category="agent_memory",
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "watchtower-eval-mcp-audit",
                        "version": tool_version,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def mcp_audit_to_sarif_json(audit_report: dict[str, Any]) -> str:
    """Serialize a watchtower-eval mcp-audit report as formatted SARIF 2.1.0 JSON."""
    return json.dumps(mcp_audit_to_sarif_dict(audit_report), indent=2)


def to_sarif_json(report: ScanReport) -> str:
    """Serialize a ScanReport as formatted SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report), indent=2)


def to_json_report(report: ScanReport) -> str:
    """Serialize a ScanReport as clean formatted JSON."""
    return report.model_dump_json(indent=2)


def to_markdown_report(report: ScanReport) -> str:
    """Render a human-readable Markdown / terminal text summary of scan findings."""
    lines = [
        f"# watchtower-eval Report — `{report.target_path}`",
        "",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Files Scanned:** {report.files_scanned}",
        f"- **Findings:** {len(report.findings)} (HIGH: {report.high_count}, MEDIUM: {report.medium_count}, LOW: {report.low_count})",
        "",
    ]
    if not report.findings:
        lines.append("No findings detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | File:Line | Message |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for item in report.findings[:100]:
        loc = _escape_md_cell(f"{item.file_path}:{item.line_number}")
        msg = _escape_md_cell(item.message)
        lines.append(f"| **{item.severity}** | `{item.rule_id}` | `{loc}` | {msg} |")
    return "\n".join(lines)
