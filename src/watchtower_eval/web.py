# Import argparse for host/port selection and --check-routes offline smoke testing
import argparse
# Import html to escape all untrusted file paths, rules, and excerpts safely in HTML views
import html
# Import os to support env-configurable trial contact URL without hardcoding personal emails
import os
# Import Path to point at workspace/watchtower_saas.db
from pathlib import Path
# Import sys for non-loopback bind security warnings on stderr
import sys
# Import urllib.parse to build pre-filled GitHub Team Pilot issue links and parse URL-encoded forms cleanly
from urllib.parse import parse_qs, urlencode, urlunparse

from . import __version__
# Import Starlette ASGI building blocks (already installed in .venv)
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
# Import uvicorn to serve the local dashboard on 127.0.0.1:8765
import uvicorn
# Import leak-free SQLite query helpers from scanner.py
from .scanner import (
    DEFAULT_DB_PATH,
    load_scan_by_id,
    load_scan_findings,
    load_scan_history,
    load_trial_requests,
    save_trial_request,
)

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
ALLOWED_TRIAL_PREFIXES = ("https" + "://", "http" + "://", "mailto:")

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach baseline HTTP security headers to every dashboard response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response


def _resolve_trial_url() -> str | None:
    """Return a validated trial contact URL from WATCHTOWER_TRIAL_URL, or None if unset."""
    candidate = os.environ.get("WATCHTOWER_TRIAL_URL", "").strip()
    if candidate and candidate.startswith(ALLOWED_TRIAL_PREFIXES):
        return candidate
    return None


def _build_default_pilot_issue_url(
    scan_count: int,
    total_high: int,
    total_med: int,
    org_name: str = "",
    repo_count: str = "",
    ai_tools: str = "",
    contact: str = "",
) -> str:
    """Build a pre-filled GitHub Team Pilot issue URL containing only aggregate scan counts."""
    title_suffix = f": {org_name.strip()}" if org_name.strip() else ""
    params: dict[str, str] = {
        "template": "team-pilot.yml",
        "labels": "team-pilot",
        "title": f"[Team Pilot]{title_suffix}",
        "scan_summary": (
            f"watchtower-eval v{__version__} local telemetry (zero source code): "
            f"{scan_count} scan(s), {total_high} HIGH, {total_med} MEDIUM findings"
        ),
    }
    if org_name.strip():
        params["org"] = org_name.strip()
    if repo_count.strip():
        params["repos"] = repo_count.strip()
    if ai_tools.strip():
        params["ai_tools"] = ai_tools.strip()
    if contact.strip():
        params["contact"] = contact.strip()
    return urlunparse(
        (
            "https",
            "github.com",
            "/B-Nischal/watchtower-eval/issues/new",
            "",
            urlencode(params),
            "",
        )
    )


def _parse_bounded_int(raw: str | None, default: int, minimum: int, maximum: int) -> int:
    """Parse an integer query parameter and clamp it safely within [minimum, maximum]."""
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def filter_findings(
    findings: list[dict],
    severity: str = "",
    rule_id: str = "",
) -> list[dict]:
    """Filter persisted scan findings by optional severity (HIGH/MEDIUM/LOW) and rule ID."""
    sev_norm = severity.strip().upper()
    rule_norm = rule_id.strip().upper()
    filtered: list[dict] = []
    for item in findings:
        if sev_norm in {"HIGH", "MEDIUM", "LOW"} and str(item["severity"]).upper() != sev_norm:
            continue
        if rule_norm and str(item["rule_id"]).upper() != rule_norm:
            continue
        filtered.append(item)
    return filtered


def create_app(db_path: Path = DEFAULT_DB_PATH) -> Starlette:
    """Build the Starlette ASGI web app for the local watchtower-eval dashboard."""

    async def index_page(request: Request) -> HTMLResponse:
        # Load recent scans from SQLite and compute aggregate severity KPIs
        scans = load_scan_history(db_path=db_path, limit=30)
        total_scans = len(scans)
        total_high = sum(int(s["high_count"]) for s in scans)
        total_med = sum(int(s["medium_count"]) for s in scans)
        total_low = sum(int(s["low_count"]) for s in scans)

        # Render scan history table rows with safe HTML escaping
        rows_html = []
        for s in scans:
            sid = int(s["id"])
            target = html.escape(str(s["target_path"]))
            ts = html.escape(str(s["timestamp_utc"])[:19].replace("T", " "))
            rows_html.append(
                f"<tr><td><a href='/scans/{sid}'>#{sid}</a></td>"
                f"<td><code>{target}</code></td>"
                f"<td>{s['files_scanned']}</td>"
                f"<td style='color:#dc2626;font-weight:700'>{s['high_count']}</td>"
                f"<td style='color:#d97706;font-weight:700'>{s['medium_count']}</td>"
                f"<td>{s['low_count']}</td>"
                f"<td>{ts} UTC</td></tr>"
            )
        table_body = "\n".join(rows_html) or "<tr><td colspan='7'>No scans saved yet. Run CLI with --save-db.</td></tr>"

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>watchtower-eval Local Dashboard</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 2rem auto; max-width: 1080px; color: #0f172a; background: #f8fafc; }}
    .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.5rem 0; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1rem 1.25rem; }}
    .num {{ font-size: 1.8rem; font-weight: 700; margin-top: .25rem; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; border: 1px solid #e2e8f0; }}
    th, td {{ text-align: left; padding: .75rem 1rem; border-bottom: 1px solid #e2e8f0; font-size: .92rem; }}
    th {{ background: #f1f5f9; }}
    a {{ color: #2563eb; text-decoration: none; font-weight: 600; }}
  </style>
</head>
<body>
  <h1>watchtower-eval — Local Dashboard</h1>
  <p>Deterministic indirect prompt-injection, license compliance, and AST anti-reward-hacking telemetry. Runs 100% locally with zero source-code upload.</p>
  <div class="kpis">
    <div class="card"><div>Total Scans</div><div class="num">{total_scans}</div></div>
    <div class="card"><div>HIGH Findings</div><div class="num" style="color:#dc2626">{total_high}</div></div>
    <div class="card"><div>MEDIUM Findings</div><div class="num" style="color:#d97706">{total_med}</div></div>
    <div class="card"><div>LOW Findings</div><div class="num">{total_low}</div></div>
  </div>
  <div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.5rem;border-color:#bfdbfe;background:#eff6ff">
    <div>
      <strong>Need multi-repo SARIF policy packs &amp; custom MCP rules?</strong>
      <div style="font-size:.9rem;color:#334155;margin-top:.2rem">Request an early team pilot for org-wide CI governance while keeping scans local to your runners.</div>
    </div>
    <a href="/trial" style="background:#2563eb;color:#fff;padding:.6rem 1rem;border-radius:8px;white-space:nowrap">Request Team Pilot &rarr;</a>
  </div>
  <table>
    <thead><tr><th>Scan</th><th>Target</th><th>Files</th><th>HIGH</th><th>MED</th><th>LOW</th><th>Timestamp</th></tr></thead>
    <tbody>{table_body}</tbody>
  </table>
</body>
</html>"""
        return HTMLResponse(page)

    async def scan_detail_page(request: Request) -> HTMLResponse:
        # Read scan_id and optional query-param filters (?severity=HIGH&rule=WT-AST-001)
        scan_id = int(request.path_params["scan_id"])
        severity_filter = request.query_params.get("severity", "").strip().upper()
        rule_filter = request.query_params.get("rule", "").strip().upper()

        # Load scan metadata banner and return 404 when the scan does not exist
        scan_meta = load_scan_by_id(scan_id=scan_id, db_path=db_path)
        if scan_meta is None:
            not_found = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Scan #{scan_id} Not Found</title>
<style>body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 2rem auto; max-width: 720px; color: #0f172a; background: #f8fafc; }} a {{ color: #2563eb; text-decoration: none; font-weight: 600; }}</style>
</head><body>
<p><a href="/">&larr; Back to Dashboard</a></p>
<h1>Scan #{scan_id} not found</h1>
<p>No saved scan record exists for ID #{scan_id} in this local SQLite database.</p>
</body></html>"""
            return HTMLResponse(not_found, status_code=404)

        all_findings = load_scan_findings(scan_id=scan_id, db_path=db_path)
        visible_findings = filter_findings(all_findings, severity=severity_filter, rule_id=rule_filter)

        target_str = html.escape(str(scan_meta["target_path"]))
        ts_str = html.escape(str(scan_meta["timestamp_utc"])[:19].replace("T", " "))
        files_scanned = int(scan_meta["files_scanned"])
        high_cnt = int(scan_meta["high_count"])
        med_cnt = int(scan_meta["medium_count"])
        low_cnt = int(scan_meta["low_count"])

        # Collect distinct rule IDs in this scan for quick dropdown selection
        distinct_rules = sorted({str(f["rule_id"]) for f in all_findings})
        rule_options = ['<option value="">All Rules</option>'] + [
            f'<option value="{html.escape(r)}"{" selected" if r.upper() == rule_filter else ""}>{html.escape(r)}</option>'
            for r in distinct_rules
        ]

        rows = []
        for f in visible_findings:
            sev = str(f["severity"])
            sev_color = "#dc2626" if sev == "HIGH" else ("#d97706" if sev == "MEDIUM" else "#475569")
            rows.append(
                f"<tr><td style='color:{sev_color};font-weight:700'>{html.escape(sev)}</td>"
                f"<td><a href='/scans/{scan_id}?rule={html.escape(f['rule_id'])}'><code>{html.escape(f['rule_id'])}</code></a></td>"
                f"<td><code>{html.escape(f['file_path'])}:{f['line_number']}</code></td>"
                f"<td>{html.escape(f['message'])}</td>"
                f"<td><code>{html.escape(f['excerpt'][:100])}</code></td></tr>"
            )
        body = "\n".join(rows) or "<tr><td colspan='5'>No findings match the current filter.</td></tr>"

        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Scan #{scan_id}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 2rem auto; max-width: 1120px; color: #0f172a; background: #f8fafc; }}
  .banner {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.1rem 1.4rem; margin: 1rem 0 1.25rem; }}
  .banner-kpis {{ display: flex; gap: 1.5rem; margin-top: .65rem; flex-wrap: wrap; font-size: .95rem; }}
  .filters {{ display: flex; gap: .75rem; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; }}
  .pill {{ padding: .35rem .7rem; border-radius: 999px; background: #e2e8f0; color: #0f172a; text-decoration: none; font-size: .85rem; font-weight: 600; }}
  .pill.active {{ background: #2563eb; color: #fff; }}
  select, button {{ padding: .35rem .6rem; border-radius: 6px; border: 1px solid #cbd5e1; font-size: .88rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: .65rem .8rem; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: .9rem; }}
  th {{ background: #f1f5f9; }}
  a {{ color: #2563eb; text-decoration: none; }}
</style>
</head><body>
<p><a href="/">&larr; Back to Dashboard</a></p>
<div class="banner">
  <h2 style="margin:0 0 .35rem">Scan #{scan_id} — <code>{target_str}</code></h2>
  <div class="banner-kpis">
    <span><b>Timestamp:</b> {ts_str} UTC</span>
    <span><b>Files Scanned:</b> {files_scanned}</span>
    <span style="color:#dc2626"><b>HIGH:</b> {high_cnt}</span>
    <span style="color:#d97706"><b>MEDIUM:</b> {med_cnt}</span>
    <span><b>LOW:</b> {low_cnt}</span>
    <span><b>Showing:</b> {len(visible_findings)} of {len(all_findings)}</span>
  </div>
</div>
<form class="filters" method="get" action="/scans/{scan_id}">
  <a class="pill{' active' if not severity_filter else ''}" href="/scans/{scan_id}">All</a>
  <a class="pill{' active' if severity_filter == 'HIGH' else ''}" href="/scans/{scan_id}?severity=HIGH">HIGH</a>
  <a class="pill{' active' if severity_filter == 'MEDIUM' else ''}" href="/scans/{scan_id}?severity=MEDIUM">MEDIUM</a>
  <a class="pill{' active' if severity_filter == 'LOW' else ''}" href="/scans/{scan_id}?severity=LOW">LOW</a>
  <select name="severity">
    <option value="">Any Severity</option>
    <option value="HIGH"{' selected' if severity_filter == 'HIGH' else ''}>HIGH</option>
    <option value="MEDIUM"{' selected' if severity_filter == 'MEDIUM' else ''}>MEDIUM</option>
    <option value="LOW"{' selected' if severity_filter == 'LOW' else ''}>LOW</option>
  </select>
  <select name="rule">{''.join(rule_options)}</select>
  <button type="submit">Filter</button>
</form>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th><th>Excerpt</th></tr></thead><tbody>{body}</tbody></table>
</body></html>"""
        return HTMLResponse(page)

    async def api_scans(request: Request) -> JSONResponse:
        # Expose bounded, paginated JSON scan history for automation or frontend clients
        limit = _parse_bounded_int(request.query_params.get("limit"), default=50, minimum=1, maximum=100)
        offset = _parse_bounded_int(request.query_params.get("offset"), default=0, minimum=0, maximum=10_000)
        scans = load_scan_history(db_path=db_path, limit=limit, offset=offset)
        return JSONResponse({"scans": scans, "limit": limit, "offset": offset})

    async def api_trials(request: Request) -> JSONResponse:
        # Expose bounded local Team Pilot profile records stored in SQLite
        limit = _parse_bounded_int(request.query_params.get("limit"), default=20, minimum=1, maximum=100)
        trials = load_trial_requests(db_path=db_path, limit=limit)
        return JSONResponse({"trials": trials, "limit": limit})

    async def trial_page(request: Request) -> HTMLResponse:
        # Render the honest, privacy-preserving 1-click Team Pilot onboarding page
        scans = load_scan_history(db_path=db_path, limit=30)
        scan_count = len(scans)
        total_high = sum(int(s["high_count"]) for s in scans)
        total_med = sum(int(s["medium_count"]) for s in scans)

        org_name = ""
        repo_count = "1-5"
        ai_tools = ""
        contact = ""
        saved_banner = ""

        if request.method == "POST":
            raw_body = (await request.body()).decode("utf-8", errors="replace")
            parsed = parse_qs(raw_body, keep_blank_values=True)
            org_name = (parsed.get("org_name", [""])[0]).strip()
            repo_count = (parsed.get("repo_count", ["1-5"])[0]).strip() or "1-5"
            ai_tools = (parsed.get("ai_tools", [""])[0]).strip()
            contact = (parsed.get("contact", [""])[0]).strip()
            notes = (parsed.get("notes", [""])[0]).strip()
            req_id = save_trial_request(
                org_name=org_name or "Unnamed Team",
                repo_count=repo_count,
                ai_tools=ai_tools or "Unspecified",
                contact=contact,
                notes=notes,
                db_path=db_path,
            )
            saved_banner = (
                f'<div class="banner-ok">Saved pilot profile #{req_id} locally to SQLite. '
                "Click the button below to submit your pre-filled Team Pilot request (zero source code attached).</div>"
            )

        custom_trial_url = _resolve_trial_url()
        target_url = custom_trial_url or _build_default_pilot_issue_url(
            scan_count=scan_count,
            total_high=total_high,
            total_med=total_med,
            org_name=org_name,
            repo_count=repo_count,
            ai_tools=ai_tools,
            contact=contact,
        )
        btn_label = "Open Team Pilot Request" if custom_trial_url else "Open Pre-Filled Team Pilot Request on GitHub &rarr;"

        repo_options = "".join(
            f'<option value="{opt}"{" selected" if repo_count == opt else ""}>{opt} repos</option>'
            for opt in ("1-5", "6-25", "26-100", "100+")
        )

        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Team Pilot — watchtower-eval</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 2rem auto; max-width: 780px; color: #0f172a; background: #f8fafc; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 1.5rem 1.75rem; margin: 1.25rem 0; }}
  .banner-ok {{ background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; border-radius: 8px; padding: .85rem 1rem; margin-bottom: 1rem; font-size: .92rem; }}
  a.btn, button.btn {{ display: inline-block; background: #2563eb; color: #fff; padding: .65rem 1.15rem; border-radius: 8px; text-decoration: none; font-weight: 600; border: 0; cursor: pointer; font-size: .95rem; }}
  button.btn-sec {{ background: #0f172a; }}
  label {{ display: block; font-weight: 600; font-size: .88rem; margin: .8rem 0 .3rem; }}
  input, select, textarea {{ width: 100%; box-sizing: border-box; padding: .55rem .7rem; border: 1px solid #cbd5e1; border-radius: 7px; font-size: .92rem; font-family: inherit; }}
  li {{ margin: .45rem 0; }}
</style>
</head><body>
<p><a href="/" style="color:#2563eb;text-decoration:none;font-weight:600">&larr; Back to Dashboard</a></p>
<div class="card">
  <h1 style="margin-top:0">Request a Watchtower Team Pilot</h1>
  {saved_banner}
  <p>You have <strong>{scan_count}</strong> local scan(s) ({total_high} HIGH, {total_med} MEDIUM) in this dashboard. Watchtower Eval runs deterministically inside your local environment or GitHub Actions runners with zero source-code upload.</p>
  <ul>
    <li>Multi-repository SARIF 2.1.0 &amp; MCP schema rug-pull drift visibility</li>
    <li>Custom rule packs &amp; PR gating tailored to your AI coding workflows</li>
    <li>Direct engineering support during early-access pilot onboarding</li>
  </ul>
  <p style="margin-top:1.25rem">
    <a class="btn" href="{html.escape(target_url, quote=True)}" target="_blank" rel="noopener noreferrer">{btn_label}</a>
  </p>
</div>
<div class="card">
  <h2 style="margin-top:0;font-size:1.15rem">Optional: Pre-fill Pilot Details Locally</h2>
  <p style="font-size:.9rem;color:#475569;margin-top:.25rem">Saved only to your local SQLite DB to pre-populate the GitHub pilot form above.</p>
  <form method="post" action="/trial">
    <label for="org_name">Team / Organization</label>
    <input id="org_name" name="org_name" placeholder="Acme AI Engineering" value="{html.escape(org_name, quote=True)}" />
    <label for="repo_count">Active Repositories</label>
    <select id="repo_count" name="repo_count">{repo_options}</select>
    <label for="ai_tools">AI Coding Tools Used</label>
    <input id="ai_tools" name="ai_tools" placeholder="Cursor, Claude Code, GitHub Copilot, Codex..." value="{html.escape(ai_tools, quote=True)}" />
    <label for="contact">GitHub Handle or Work Contact (optional)</label>
    <input id="contact" name="contact" placeholder="@handle or contact" value="{html.escape(contact, quote=True)}" />
    <label for="notes">Primary Security / CI Goal (optional)</label>
    <textarea id="notes" name="notes" rows="2" placeholder="PR gating on test weakening, MCP tool-poisoning, or AGPL checks..."></textarea>
    <p style="margin-top:1rem"><button class="btn btn-sec" type="submit">Save &amp; Pre-fill Pilot Link</button></p>
  </form>
</div>
</body></html>"""
        return HTMLResponse(page)

    async def api_health(request: Request) -> JSONResponse:
        # Fast health-check endpoint for local probes and smoke tests
        return JSONResponse({"status": "ok", "service": "watchtower-eval", "version": __version__})

    return Starlette(
        routes=[
            Route("/", index_page),
            Route("/scans/{scan_id:int}", scan_detail_page),
            Route("/trial", trial_page, methods=["GET", "POST"]),
            Route("/api/scans", api_scans),
            Route("/api/trials", api_trials),
            Route("/health", api_health),
        ],
        middleware=[Middleware(SecurityHeadersMiddleware)],
    )


def main() -> None:
    """Serve the local dashboard or verify routes offline via --check-routes."""
    parser = argparse.ArgumentParser(description="watchtower-eval Local Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    parser.add_argument("--db-path", default=str(DEFAULT_DB_PATH), help="SQLite DB path")
    parser.add_argument(
        "--check-routes",
        action="store_true",
        help="Verify Starlette routes and DB wiring without starting a blocking server.",
    )
    args = parser.parse_args()

    app = create_app(db_path=Path(args.db_path))
    if args.check_routes:
        route_paths = [getattr(r, "path", str(r)) for r in app.routes]
        scans = load_scan_history(db_path=Path(args.db_path), limit=5)
        print(f"[watchtower-eval web] Routes OK: {route_paths} | Saved scans: {len(scans)}")
        return

    if args.host not in LOOPBACK_HOSTS:
        print(
            f"[watchtower-eval] WARNING: Binding unauthenticated dashboard to non-loopback host '{args.host}'. "
            "Use 127.0.0.1 unless protected by a reverse proxy or VPN.",
            file=sys.stderr,
        )

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
