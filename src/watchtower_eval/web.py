# Import argparse for host/port selection and --check-routes offline smoke testing
import argparse
# Import html to escape all untrusted file paths, rules, and excerpts safely in HTML views
import html
# Import Path to point at workspace/watchtower_saas.db
from pathlib import Path

from . import __version__
# Import Starlette ASGI building blocks (already installed in .venv)
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route
# Import uvicorn to serve the local SaaS dashboard on 127.0.0.1:8765
import uvicorn
# Import leak-free SQLite query helpers from scanner.py
from .scanner import (
    DEFAULT_DB_PATH,
    load_scan_by_id,
    load_scan_findings,
    load_scan_history,
)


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
    """Build the Starlette ASGI web app for the local watchtower-eval SaaS dashboard."""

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
  <title>watchtower-eval SaaS Dashboard</title>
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
  <h1>watchtower-eval — Local SaaS Dashboard</h1>
  <p>Deterministic indirect prompt-injection, license compliance, and AST anti-reward-hacking telemetry.</p>
  <div class="kpis">
    <div class="card"><div>Total Scans</div><div class="num">{total_scans}</div></div>
    <div class="card"><div>HIGH Findings</div><div class="num" style="color:#dc2626">{total_high}</div></div>
    <div class="card"><div>MEDIUM Findings</div><div class="num" style="color:#d97706">{total_med}</div></div>
    <div class="card"><div>LOW Findings</div><div class="num">{total_low}</div></div>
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

        # Load scan metadata banner and full findings from SQLite
        scan_meta = load_scan_by_id(scan_id=scan_id, db_path=db_path)
        all_findings = load_scan_findings(scan_id=scan_id, db_path=db_path)
        visible_findings = filter_findings(all_findings, severity=severity_filter, rule_id=rule_filter)

        # Build the summary banner with target info, KPIs, and active filters
        if scan_meta:
            target_str = html.escape(str(scan_meta["target_path"]))
            ts_str = html.escape(str(scan_meta["timestamp_utc"])[:19].replace("T", " "))
            files_scanned = int(scan_meta["files_scanned"])
            high_cnt = int(scan_meta["high_count"])
            med_cnt = int(scan_meta["medium_count"])
            low_cnt = int(scan_meta["low_count"])
        else:
            target_str = "Unknown target"
            ts_str = "N/A"
            files_scanned = 0
            high_cnt = sum(1 for f in all_findings if f["severity"] == "HIGH")
            med_cnt = sum(1 for f in all_findings if f["severity"] == "MEDIUM")
            low_cnt = sum(1 for f in all_findings if f["severity"] == "LOW")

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
        # Expose JSON scan history for automation or frontend clients
        return JSONResponse({"scans": load_scan_history(db_path=db_path, limit=50)})

    async def api_health(request: Request) -> JSONResponse:
        # Fast health-check endpoint for local probes and smoke tests
        return JSONResponse({"status": "ok", "service": "watchtower-eval", "version": __version__})

    return Starlette(
        routes=[
            Route("/", index_page),
            Route("/scans/{scan_id:int}", scan_detail_page),
            Route("/api/scans", api_scans),
            Route("/health", api_health),
        ]
    )


def main() -> None:
    """Serve the local SaaS dashboard or verify routes offline via --check-routes."""
    parser = argparse.ArgumentParser(description="watchtower-eval Local SaaS Dashboard")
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

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
