# Import argparse to provide a clean CI/CD-ready CLI interface
import argparse
# Import Path to support optional --output, --db-path, and git root resolution
from pathlib import Path
# Import subprocess to query git for modified and untracked files under --changed-only
import subprocess
# Import sys to return exit code 1 when HIGH severity findings exist
import sys
# Import export formatters and scanner functions
from .sarif import to_json_report, to_markdown_report, to_sarif_json
from .scanner import DEFAULT_DB_PATH, save_scan_to_db, scan_directory


def get_git_changed_files(target_path: Path) -> set[str]:
    """Return relative POSIX file paths modified vs HEAD or untracked inside target_path."""
    root = target_path.resolve()
    search_dir = root.parent if root.is_file() else root

    # Discover the enclosing git repository root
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

    # Collect modified tracked files against HEAD (falls back cleanly if repo has no commits yet)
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
        # Fallback for repositories with no HEAD commit yet: inspect staged/unstaged porcelain status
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

    # Collect untracked, non-gitignored files as well so new files are always scanned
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

    # Convert repo-relative paths into paths relative to search_dir
    target_rel_files: set[str] = set()
    for rel_item in changed_repo_rel:
        abs_item = (git_root / rel_item).resolve()
        try:
            target_rel_files.add(abs_item.relative_to(search_dir).as_posix())
        except ValueError:
            # Skip changed files outside the requested scan subdirectory
            continue
    return target_rel_files


def build_parser() -> argparse.ArgumentParser:
    """Create the watchtower-eval CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="watchtower-eval",
        description="Deterministic AI-agent security, license, and anti-reward-hacking scanner.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: scan <path> --format text|json|sarif --save-db --changed-only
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
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the watchtower-eval CLI and return 1 if HIGH severity findings exist."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        # Optionally restrict scan to modified + untracked git files
        include_files: set[str] | None = None
        if args.changed_only:
            include_files = get_git_changed_files(Path(args.path))

        # Run all 3 deterministic scan engines against the target path
        report = scan_directory(args.path, include_files=include_files)
        if args.save_db:
            save_scan_to_db(report, db_path=Path(args.db_path))

        # Format output in the requested report standard
        if args.format == "sarif":
            rendered = to_sarif_json(report)
        elif args.format == "json":
            rendered = to_json_report(report)
        else:
            rendered = to_markdown_report(report)

        # Write to file if --output was provided; otherwise print to stdout
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)

        # CI/CD gate: exit non-zero whenever one or more HIGH severity findings exist
        return 1 if report.high_count > 0 else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
