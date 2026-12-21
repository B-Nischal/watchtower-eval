# Import json to format SARIF 2.1.0 and standard JSON reports cleanly
import json
# Import Any for clear return type annotations
from typing import Any
# Import ScanReport from the sibling scanner module
from .scanner import ScanReport

# Map watchtower-eval severities to SARIF 2.1.0 result levels
SEVERITY_TO_SARIF_LEVEL = {
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def build_sarif_dict(report: ScanReport, tool_version: str = "0.1.0") -> dict[str, Any]:
    """Convert a ScanReport into a valid OASIS SARIF 2.1.0 dictionary for GitHub Code Scanning."""
    # Deduplicate rule metadata for the SARIF driver.rules catalog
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
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": max(1, int(finding.line_number))},
                        }
                    }
                ],
            }
        )

    return {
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
        lines.append(
            f"| **{item.severity}** | `{item.rule_id}` | `{item.file_path}:{item.line_number}` | {item.message} |"
        )
    return "\n".join(lines)
