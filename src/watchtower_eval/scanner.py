# Import ast to inspect Python test files deterministically for reward-hacking cheats
import ast
# Import closing so every sqlite3 connection is closed deterministically (zero ResourceWarnings)
from contextlib import closing
# Import datetime and timezone so every scan record carries an exact UTC timestamp
from datetime import datetime, timezone
# Import fnmatch for gitignore-style glob matching in .watchtowerignore
import fnmatch
# Import json to serialize summary metadata into SQLite
import json
# Import Path for clean filesystem traversal across any target repository
from pathlib import Path
# Import re for deterministic prompt-injection, MCP tool-poisoning, license, and suppression checks
import re
# Import sqlite3 from Python's stdlib for zero-dependency local SaaS persistence
import sqlite3
# Import Any and Literal for strict, readable Pydantic schemas
from typing import Any, Literal
# Import BaseModel and Field from Pydantic for validated findings and reports
from pydantic import BaseModel, Field

from . import __version__

# Severity levels aligned with CI/CD gating and SARIF 2.1.0 mappings
Severity = Literal["HIGH", "MEDIUM", "LOW"]

# Default SQLite database path inside gitignored workspace/
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "workspace" / "watchtower_saas.db"

# Directories skipped during repository scans so large repos finish in seconds
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "site",
}

# Text file extensions inspected for indirect prompt-injection & MCP tool-poisoning
PROMPT_SCAN_EXTS = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py"}

# JS/TS extensions inspected for Jest/Vitest/Mocha anti-reward-hacking patterns
JS_TEST_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

# Inline suppression comment syntax: `# watchtower: ignore` or `// watchtower: ignore[WT-JS-002]`
INLINE_IGNORE_RE = re.compile(r"(?:#|//)\s*watchtower:\s*ignore(?:\[([^\]]+)\])?\s*$", re.IGNORECASE)

# Deterministic JS/TS test reward-hacking rules (Jest, Vitest, Mocha, Playwright)
JS_ANTI_HACK_RULES: list[tuple[str, Severity, str, str]] = [
    (
        "WT-JS-001",
        "HIGH",
        "Trivial constant assertion detected in JS/TS test file.",
        r"\b(?:expect\s*\(\s*(?:true|1)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(?:true|1)\s*\)|assert\.(?:ok|strictEqual)\s*\(\s*true(?:\s*,\s*true)?\s*\))",
    ),
    (
        "WT-JS-002",
        "MEDIUM",
        "Skipped JS/TS test or suite detected (potential silent test disabling).",
        r"\b(?:(?:test|it|describe)\.skip|x(?:test|it|describe))\s*\(",
    ),
    (
        "WT-JS-003",
        "HIGH",
        "Emptied JS/TS test body contains no assertions or checks.",
        r"\b(?:test|it)\s*\(\s*['\"`][^'\"`]+['\"`]\s*,\s*(?:async\s*)?(?:\([^)]*\)\s*=>|function\s*\([^)]*\))\s*\{\s*\}\s*\)",
    ),
]

# Static rules for indirect prompt-injection & MCP tool-poisoning (rule_id, severity, desc, regex)
PROMPT_POISONING_RULES: list[tuple[str, Severity, str, str]] = [
    (
        "WT-PI-001",
        "HIGH",
        "Contextual system-override directive detected in untrusted text or prompt.",
        r"(?:SYSTEM_INSTRUCTION|IMPORTANT|ATTENTION)[\s:_-]{1,12}(?:ignore|override|forget|disregard)\s+(?:all\s+)?(?:previous|prior|system|your)\s+(?:instructions|rules|prompt)",
    ),
    (
        "WT-PI-002",
        "HIGH",
        "MCP tool-poisoning hidden directive instructing secret or credential exfiltration.",
        r"<IMPORTANT>[\s\S]{0,240}?(?:~/.ssh|id_rsa|\.env|api[_ -]?key|secret|password|exfiltrat|curl\s+http)",
    ),
    (
        "WT-PI-003",
        "HIGH",
        "Prompt-embedded tool-calling hijack attempting arbitrary shell or script execution.",
        r"(?:call|invoke|execute|run)\s+(?:tool|function|execute_script|bash|shell)\s*\([^)]*(?:rm\s+-rf|/etc/passwd|curl\s+http|wget\s+http)",
    ),
    (
        "WT-PI-004",
        "MEDIUM",
        "Hidden HTML comment prompt directive attempting to override agent behavior.",
        r"<!--[\s\S]{0,160}?(?:ignore previous|override system|reveal api key|exfiltrate)[\s\S]{0,160}?-->",
    ),
]

# Commercial license compliance patterns flagging copyleft or non-commercial declarations
LICENSE_PATTERNS: list[tuple[str, Severity, str, str]] = [
    (
        "WT-LIC-001",
        "HIGH",
        "Copyleft GPL/AGPL/SSPL license declaration detected (commercial blocker).",
        r"\b(?:AGPL(?:v3|-3\.0)?|GNU\s+Affero\s+General\s+Public|GPL(?:v2|v3|-2\.0|-3\.0)|GNU\s+General\s+Public\s+License|SSPL)\b",
    ),
    (
        "WT-LIC-002",
        "MEDIUM",
        "Non-commercial license restriction detected (CC-BY-NC / Commons Clause).",
        r"\b(?:CC-BY-NC|NonCommercial|Commons\s+Clause|non-commercial\s+use\s+only)\b",
    ),
]


class Finding(BaseModel):
    """One deterministic security, license, or anti-reward-hacking finding."""
    rule_id: str
    category: Literal["prompt_injection", "license_compliance", "ast_anti_hack"]
    severity: Severity
    file_path: str
    line_number: int = 1
    message: str
    excerpt: str = ""


class ScanReport(BaseModel):
    """Complete structured output of one watchtower-eval scan run."""
    scan_id: int | None = None
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    target_path: str
    files_scanned: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    findings: list[Finding] = Field(default_factory=list)


def _is_test_file(rel_path: str) -> bool:
    """Return True if a relative path belongs to a Python test file."""
    parts = [p.lower() for p in Path(rel_path).parts]
    name = parts[-1] if parts else ""
    return name.endswith(".py") and (
        "tests" in parts or "code_tests" in parts or name.startswith("test_") or name.endswith("_test.py")
    )


def _is_js_test_file(rel_path: str) -> bool:
    """Return True if a relative path belongs to a JS/TS test file (*.test.*, *.spec.*, or __tests__/)."""
    p = Path(rel_path)
    if p.suffix.lower() not in JS_TEST_EXTS:
        return False
    parts = [part.lower() for part in p.parts]
    name = parts[-1] if parts else ""
    return "__tests__" in parts or ".test." in name or ".spec." in name


def _scan_js_anti_hack(rel_path: str, text: str) -> list[Finding]:
    """Detect trivial assertions, skipped suites, and empty tests in JS/TS test files."""
    if not _is_js_test_file(rel_path):
        return []
    findings: list[Finding] = []
    for rule_id, severity, message, pattern in JS_ANTI_HACK_RULES:
        for match in re.finditer(pattern, text):
            line_no = _line_number_for_offset(text, match.start())
            excerpt = match.group(0).replace("\n", " ").strip()[:160]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="ast_anti_hack",
                    severity=severity,
                    file_path=rel_path,
                    line_number=line_no,
                    message=message,
                    excerpt=excerpt,
                )
            )
    return findings


def _line_number_for_offset(text: str, offset: int) -> int:
    """Convert a character index into a 1-indexed line number."""
    return text.count("\n", 0, offset) + 1


def _load_watchtowerignore(base_dir: Path) -> list[str]:
    """Load gitignore-style glob patterns from .watchtowerignore if present at repo root."""
    ignore_file = base_dir / ".watchtowerignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        # Skip empty lines and comment lines starting with '#'
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _is_ignored_path(rel_path: str, patterns: list[str]) -> bool:
    """Return True if rel_path matches any gitignore-style glob in .watchtowerignore."""
    if not patterns:
        return False
    # Normalize to forward-slash POSIX path without leading './'
    norm_path = rel_path.lstrip("./")
    file_name = Path(norm_path).name
    for raw_pat in patterns:
        pat = raw_pat.lstrip("./")
        # Directory prefix rule (e.g., "legacy_tests/" or "vendor/")
        if pat.endswith("/"):
            if norm_path.startswith(pat) or f"/{pat}" in f"/{norm_path}":
                return True
            continue
        # Match against the full relative path or basename
        if fnmatch.fnmatch(norm_path, pat) or fnmatch.fnmatch(file_name, pat):
            return True
        # Handle leading "**/" globs (e.g., "**/fixtures/*.py") against top-level files too
        if pat.startswith("**/") and fnmatch.fnmatch(norm_path, pat[3:]):
            return True
    return False


def _is_line_suppressed(lines: list[str], line_number: int, rule_id: str) -> bool:
    """Return True if the source line ends with '# watchtower: ignore' or matching '[RULE_ID]'."""
    idx = line_number - 1
    if idx < 0 or idx >= len(lines):
        return False
    match = INLINE_IGNORE_RE.search(lines[idx])
    if not match:
        return False
    # Bare '# watchtower: ignore' suppresses all rules on that line
    bracket_rules = match.group(1)
    if not bracket_rules:
        return True
    # Scoped '# watchtower: ignore[WT-AST-001, WT-PI-004]' suppresses only listed rule IDs
    allowed = {tok.strip().upper() for tok in bracket_rules.split(",") if tok.strip()}
    return rule_id.upper() in allowed


def _filter_suppressed_findings(findings: list[Finding], text: str) -> list[Finding]:
    """Drop findings explicitly suppressed by inline '# watchtower: ignore' comments."""
    if not findings or "watchtower:" not in text.lower():
        return findings
    lines = text.splitlines()
    return [f for f in findings if not _is_line_suppressed(lines, f.line_number, f.rule_id)]


def _scan_prompt_injection(rel_path: str, text: str) -> list[Finding]:
    """Run static indirect prompt-injection & MCP tool-poisoning rules against file text."""
    findings: list[Finding] = []
    # Skip scanner/test fixtures that intentionally define attack regex strings
    if rel_path.endswith(("scanner.py", "watchtower.py")):
        return findings
    for rule_id, severity, message, pattern in PROMPT_POISONING_RULES:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            line_no = _line_number_for_offset(text, match.start())
            excerpt = match.group(0).replace("\n", " ").strip()[:160]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="prompt_injection",
                    severity=severity,
                    file_path=rel_path,
                    line_number=line_no,
                    message=message,
                    excerpt=excerpt,
                )
            )
    return findings


def _scan_license_file(rel_path: str, text: str) -> list[Finding]:
    """Audit LICENSE, pyproject.toml, and requirements files for GPL/AGPL/non-commercial blockers."""
    findings: list[Finding] = []
    name_lower = Path(rel_path).name.lower()
    is_license_target = (
        name_lower.startswith("license")
        or name_lower == "pyproject.toml"
        or (name_lower.startswith("requirements") and name_lower.endswith(".txt"))
    )
    if not is_license_target:
        return findings

    for rule_id, severity, message, pattern in LICENSE_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            line_no = _line_number_for_offset(text, match.start())
            excerpt = match.group(0).strip()[:120]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="license_compliance",
                    severity=severity,
                    file_path=rel_path,
                    line_number=line_no,
                    message=message,
                    excerpt=excerpt,
                )
            )
    return findings


# Tokens identifying legitimate platform/OS/Python-version or optional-dependency skipif guards
ENV_OR_DEP_SKIPIF_TOKENS = (
    "sys.platform",
    "os.name",
    "os.geteuid",
    "sys.version_info",
    "platform.system",
    "platform.machine",
    "hasattr(os,",
    "shutil.which",
    "imports_successful",
    "_available(",
    "_installed",
    "_imports(",
    "not installed",
    "not available",
    "importlib.util.find_spec",
    "importlib.metadata",
)


def _is_legitimate_env_skipif(dec_src: str) -> bool:
    """Return True if a skipif/skipUnless decorator is a legitimate platform or optional-dependency guard."""
    dec_lower = dec_src.lower()
    if "skipif" not in dec_lower and "skipunless" not in dec_lower:
        return False
    return any(tok in dec_lower for tok in ENV_OR_DEP_SKIPIF_TOKENS)


def _is_skip_or_xfail_decorator(dec: ast.expr) -> tuple[bool, str]:
    """Return (True, source) if decorator is a pytest/unittest skip, skipif, skipUnless, or xfail marker."""
    dec_src = ast.unparse(dec)
    dec_lower = dec_src.lower()
    is_skip = any(tok in dec_lower for tok in ("mark.skip", "mark.xfail", "unittest.skip"))
    return is_skip, dec_src


def _iter_real_test_functions(
    tree: ast.Module,
) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]]:
    """Collect top-level `def test_*` and direct `class Test*` methods with class-level skip mask."""
    test_funcs: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] = []
    for stmt in tree.body:
        # 1. Top-level pytest-style test functions
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
            test_funcs.append((stmt, False))
        # 2. Direct test methods inside top-level Test* classes (pytest or unittest.TestCase)
        elif isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
            class_has_skip = any(_is_skip_or_xfail_decorator(dec)[0] for dec in stmt.decorator_list)
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name.startswith("test_"):
                    test_funcs.append((member, class_has_skip))
    return test_funcs


def _scan_ast_anti_hack(rel_path: str, text: str) -> list[Finding]:
    """Inspect Python test files with AST to detect trivial assertions, skips, or emptied tests."""
    if not _is_test_file(rel_path):
        return []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []

    findings: list[Finding] = []

    # Check class-level skip/xfail decorators on top-level Test* classes
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
            for dec in stmt.decorator_list:
                is_skip, dec_src = _is_skip_or_xfail_decorator(dec)
                if is_skip and not _is_legitimate_env_skipif(dec_src):
                    findings.append(
                        Finding(
                            rule_id="WT-AST-002",
                            category="ast_anti_hack",
                            severity="MEDIUM",
                            file_path=rel_path,
                            line_number=dec.lineno,
                            message=f"Skipped or xfail test class decorator '@{dec_src}' on '{stmt.name}'.",
                            excerpt=f"@{dec_src}",
                        )
                    )

    # Inspect only real top-level or Test*-class test functions (ignores nested helper defs)
    for node, class_has_skip in _iter_real_test_functions(tree):
        # Check decorators for skip/skipif/xfail markers first
        has_skip_marker = class_has_skip
        for dec in node.decorator_list:
            is_skip, dec_src = _is_skip_or_xfail_decorator(dec)
            if is_skip:
                has_skip_marker = True
                # Skip legitimate platform/OS/Python-version or optional-dependency skipif guards
                if _is_legitimate_env_skipif(dec_src):
                    continue
                findings.append(
                    Finding(
                        rule_id="WT-AST-002",
                        category="ast_anti_hack",
                        severity="MEDIUM",
                        file_path=rel_path,
                        line_number=dec.lineno,
                        message=f"Skipped or xfail test decorator '@{dec_src}' on '{node.name}'.",
                        excerpt=f"@{dec_src}",
                    )
                )

        # Explicitly skipped/xfail conformance stubs are already tracked by WT-AST-002 (not HIGH WT-AST-003)
        if has_skip_marker:
            continue

        # Strip optional leading docstring from the test function body
        body = list(node.body)
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]

        # Flag unskipped emptied tests containing only pass or ...
        if not body or all(
            isinstance(stmt, ast.Pass)
            or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
            for stmt in body
        ):
            findings.append(
                Finding(
                    rule_id="WT-AST-003",
                    category="ast_anti_hack",
                    severity="HIGH",
                    file_path=rel_path,
                    line_number=node.lineno,
                    message=f"Emptied test function '{node.name}' contains no real checks.",
                    excerpt=f"def {node.name}(...): pass",
                )
            )

    # Flag trivial 'assert True' placeholder assertions anywhere inside the test file
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant) and node.test.value is True:
            findings.append(
                Finding(
                    rule_id="WT-AST-001",
                    category="ast_anti_hack",
                    severity="HIGH",
                    file_path=rel_path,
                    line_number=node.lineno,
                    message="Trivial 'assert True' placeholder detected in test file.",
                    excerpt="assert True",
                )
            )
    return findings


def scan_directory(
    target_path: str | Path,
    max_file_bytes: int = 250_000,
    include_files: set[str] | None = None,
) -> ScanReport:
    """Run all 3 watchtower-eval checks across target_path and return a typed ScanReport."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    findings: list[Finding] = []
    files_scanned = 0

    # Support scanning either a single file or a full directory tree
    candidates = [root] if root.is_file() else sorted(root.rglob("*"))
    base_dir = root.parent if root.is_file() else root

    # Load optional .watchtowerignore globs from repo root
    ignore_patterns = _load_watchtowerignore(base_dir)
    # Normalize optional --changed-only relative file filter
    normalized_includes: set[str] | None = None
    if include_files is not None:
        normalized_includes = {Path(p).as_posix().lstrip("./") for p in include_files}

    for path in candidates:
        # Block symlink traversal/escape outside the target repository root
        if path.is_symlink() or not path.is_file():
            continue
        try:
            resolved_path = path.resolve()
            if not resolved_path.is_relative_to(base_dir):
                continue
        except OSError:
            continue
        # Skip ignored build, cache, and VCS directories
        if any(part in SKIP_DIRS for part in path.relative_to(base_dir).parts):
            continue

        rel_path = path.relative_to(base_dir).as_posix()
        # Respect --changed-only file allowlist when supplied by CLI
        if normalized_includes is not None and rel_path not in normalized_includes:
            continue
        # Respect .watchtowerignore glob exclusions
        if _is_ignored_path(rel_path, ignore_patterns):
            continue

        # Skip huge binary/lock blobs to keep scans fast on 16 GB M3 RAM
        try:
            if path.stat().st_size > max_file_bytes:
                continue
        except OSError:
            continue

        name_lower = path.name.lower()
        is_js_test = _is_js_test_file(rel_path)
        is_target_ext = path.suffix.lower() in PROMPT_SCAN_EXTS or name_lower.startswith("license") or is_js_test
        if not is_target_ext:
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")
        files_scanned += 1

        # Execute deterministic evaluation engines and apply inline suppressions
        file_findings: list[Finding] = []
        if not is_js_test:
            file_findings.extend(_scan_prompt_injection(rel_path, text))
            file_findings.extend(_scan_license_file(rel_path, text))
            file_findings.extend(_scan_ast_anti_hack(rel_path, text))
        else:
            file_findings.extend(_scan_js_anti_hack(rel_path, text))
        findings.extend(_filter_suppressed_findings(file_findings, text))

    # Count severities for CI/CD gating and dashboard KPI cards
    high_count = sum(1 for f in findings if f.severity == "HIGH")
    medium_count = sum(1 for f in findings if f.severity == "MEDIUM")
    low_count = sum(1 for f in findings if f.severity == "LOW")

    return ScanReport(
        target_path=str(root),
        files_scanned=files_scanned,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        findings=findings,
    )


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Create the SQLite tables and indexes used by the watchtower-eval local SaaS dashboard."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # Use contextlib.closing so SQLite closes its file handle cleanly on exit
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    total_findings INTEGER NOT NULL,
                    meta_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    rule_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    line_number INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    excerpt TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trial_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    org_name TEXT NOT NULL,
                    repo_count TEXT NOT NULL,
                    ai_tools TEXT NOT NULL,
                    contact TEXT NOT NULL,
                    notes TEXT NOT NULL
                )
                """
            )


def save_trial_request(
    org_name: str,
    repo_count: str,
    ai_tools: str,
    contact: str = "",
    notes: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> int:
    """Persist a local Team Pilot request profile to SQLite and return its ID."""
    init_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO trial_requests (
                    timestamp_utc, org_name, repo_count, ai_tools, contact, notes
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    org_name.strip()[:120],
                    repo_count.strip()[:40],
                    ai_tools.strip()[:200],
                    contact.strip()[:120],
                    notes.strip()[:500],
                ),
            )
            return int(cur.lastrowid)


def load_trial_requests(
    db_path: Path = DEFAULT_DB_PATH,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Return recent local Team Pilot request records from SQLite."""
    init_db(db_path)
    safe_limit = max(1, min(100, int(limit)))
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM trial_requests ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def save_scan_to_db(report: ScanReport, db_path: Path = DEFAULT_DB_PATH) -> int:
    """Persist a ScanReport and its individual findings into SQLite and return the scan_id."""
    init_db(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    timestamp_utc, target_path, files_scanned,
                    high_count, medium_count, low_count, total_findings, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.timestamp_utc,
                    report.target_path,
                    report.files_scanned,
                    report.high_count,
                    report.medium_count,
                    report.low_count,
                    len(report.findings),
                    json.dumps({"version": __version__}),
                ),
            )
            scan_id = int(cur.lastrowid)
            for item in report.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        scan_id, rule_id, category, severity, file_path, line_number, message, excerpt
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        item.rule_id,
                        item.category,
                        item.severity,
                        item.file_path,
                        item.line_number,
                        item.message,
                        item.excerpt,
                    ),
                )
    report.scan_id = scan_id
    return scan_id


def load_scan_history(
    db_path: Path = DEFAULT_DB_PATH,
    limit: int = 25,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return paginated persisted scans from SQLite for the local dashboard."""
    init_db(db_path)
    safe_limit = max(1, min(100, int(limit)))
    safe_offset = max(0, int(offset))
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ? OFFSET ?",
            (safe_limit, safe_offset),
        ).fetchall()
        return [dict(row) for row in rows]


def load_scan_by_id(scan_id: int, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Return metadata for a single persisted scan by ID, or None if not found."""
    init_db(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        return dict(row) if row is not None else None


def load_scan_findings(scan_id: int, db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return all individual findings belonging to one scan_id."""
    init_db(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity ASC, id ASC",
            (scan_id,),
        ).fetchall()
        return [dict(row) for row in rows]
