# Import argparse to provide a clean CI/CD-ready CLI interface
import argparse
# Import json to support --json output for mcp-audit
import json
# Import Path to support optional --output, --db-path, and git root resolution
from pathlib import Path
# Import subprocess to query git for modified and untracked files under --changed-only
import subprocess
# Import sys to return exit code 1 when HIGH severity findings exist
import sys
# Import OWASP MCP + rug-pull + ACE memory auditor
from .auditor import run_watchtower_eval
# Import export formatters and scanner functions
from .sarif import mcp_audit_to_sarif_json, to_json_report, to_markdown_report, to_sarif_json
from .scanner import DEFAULT_DB_PATH, save_scan_to_db, scan_directory


def get_git_changed_files(target_path: Path) -> set[str]:
    """Return relative POSIX file paths modified vs HEAD or untracked inside target_path."""
    root = target_path.resolve()
    search_dir = root.parent if root.is_file() else root

    top_proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(search_dir),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if top_proc.returncode != 0:
        raise RuntimeError(f"--changed-only requires a git repository: {top_proc.stderr.strip()}")
    git_root = Path(top_proc.stdout.strip()).resolve()

    changed_repo_rel: set[str] = set()
    diff_proc = subprocess.run(
        ["git", "diff", "--name-only", "HEAD"],
        cwd=str(git_root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if diff_proc.returncode == 0:
        for line in diff_proc.stdout.splitlines():
            if line.strip():
                changed_repo_rel.add(line.strip())
    else:
        status_proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(git_root),
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in status_proc.stdout.splitlines():
            if len(line) > 3:
                changed_repo_rel.add(line[3:].strip())

    untracked_proc = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=str(git_root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if untracked_proc.returncode == 0:
        for line in untracked_proc.stdout.splitlines():
            if line.strip():
                changed_repo_rel.add(line.strip())

    target_rel_files: set[str] = set()
    for rel_item in changed_repo_rel:
        abs_item = (git_root / rel_item).resolve()
        try:
            target_rel_files.add(abs_item.relative_to(search_dir).as_posix())
        except ValueError:
            continue
    return target_rel_files


def build_parser() -> argparse.ArgumentParser:
    """Create the watchtower-eval CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="watchtower-eval",
        description="Deterministic AI-agent security, MCP audit, license, and anti-reward-hacking scanner.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand 1: scan <path> --format text|json|sarif --save-db --changed-only
    scan_parser = subparsers.add_parser("scan", help="Scan a target directory or file.")
    scan_parser.add_argument("path", help="Path to the repository or file to scan.")
    scan_parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan_parser.add_argument(
        "--save-db",
        action="store_true",
        help="Persist scan results and findings to SQLite for the local SaaS dashboard.",
    )
    scan_parser.add_argument(
        "--db-path",
        default=str(DEFAULT_DB_PATH),
        help="SQLite database file path (default: workspace/watchtower_saas.db).",
    )
    scan_parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the formatted report (e.g. results.sarif).",
    )
    scan_parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only files modified vs git HEAD plus untracked files (ideal for PR CI gating).",
    )

    # Subcommand 2: mcp-audit <path> [--format text|json|sarif] [--output ...] [--update-pins]
    audit_parser = subparsers.add_parser(
        "mcp-audit",
        help="Audit selected OWASP MCP rules (MCP01-03/05-08), SHA-256 schema rug-pull pins, and playbook integrity.",
    )
    audit_parser.add_argument("path", nargs="?", default=".", help="Path to the repository to audit (default: .).")
    audit_parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    audit_parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write formatted JSON or SARIF output (e.g. watchtower-mcp.sarif).",
    )
    audit_parser.add_argument("--pins-path", default=None, help="Path to SHA-256 MCP manifest pin file.")
    audit_parser.add_argument("--report-json", default=None, help="Path to write JSON audit report.")
    audit_parser.add_argument("--report-md", default=None, help="Path to write Markdown audit scorecard.")
    audit_parser.add_argument("--update-pins", action="store_true", help="Refresh SHA-256 pins for current manifests.")
    audit_parser.add_argument("--json", action="store_true", dest="as_json", help="Alias for --format json.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the watchtower-eval CLI and return 1 if HIGH severity findings exist."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        include_files: set[str] | None = None
        if args.changed_only:
            include_files = get_git_changed_files(Path(args.path))

        report = scan_directory(args.path, include_files=include_files)
        if args.save_db:
            save_scan_to_db(report, db_path=Path(args.db_path))

        if args.format == "sarif":
            rendered = to_sarif_json(report)
        elif args.format == "json":
            rendered = to_json_report(report)
        else:
            rendered = to_markdown_report(report)

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)

        return 1 if report.high_count > 0 else 0

    if args.command == "mcp-audit":
        target = Path(args.path).resolve()
        kwargs: dict[str, object] = {
            "target_dir": target,
            "update_pins": bool(args.update_pins),
        }
        if args.pins_path:
            kwargs["pins_path"] = Path(args.pins_path)
        if args.report_json:
            kwargs["report_json"] = Path(args.report_json)
        if args.report_md:
            kwargs["report_md"] = Path(args.report_md)
        result = run_watchtower_eval(**kwargs)  # type: ignore[arg-type]

        effective_format = "json" if args.as_json else args.format
        if effective_format == "sarif":
            rendered = mcp_audit_to_sarif_json(result)
        elif effective_format == "json":
            rendered = json.dumps(result, indent=2)
        else:
            rendered = ""

        if args.output and rendered:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        elif rendered:
            print(rendered)

        return 0 if result.get("passed") else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
