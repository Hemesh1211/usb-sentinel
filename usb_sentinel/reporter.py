"""Forensic report generation in HTML, JSON, CSV, and Markdown formats."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List

from . import __app_name__, __version__
from .database import SentinelDB
from .models import REPORT_FORMATS, AlertRecord, EventLogRecord, TimelineEntry, USBDevice
from .parser import utc_now_iso
from .timeline import build_timeline

_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


def _esc(value: Any) -> str:
    """Escape text safely for HTML text and attribute contexts."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) on untrusted cell values."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + text
    if text[0] == "-" and not _NUMERIC_RE.match(text):
        return "'" + text
    return text


def _build_report_context(db: SentinelDB, timeline_limit: int = 300) -> Dict[str, Any]:
    stats = db.get_stats()
    devices = db.list_devices()
    alerts = db.list_alerts(limit=300)
    event_logs = db.list_event_logs(limit=400)
    timeline = build_timeline(db, limit=timeline_limit, ascending=False)
    scans = db.list_scans(limit=10)
    return {
        "generated_at": utc_now_iso(),
        "tool": __app_name__,
        "version": __version__,
        "database_path": str(db.db_path),
        "stats": stats,
        "latest_scan": stats.get("latest_scan"),
        "scans": scans,
        "devices": devices,
        "alerts": alerts,
        "event_logs": event_logs,
        "timeline": timeline,
    }


def render_json_report(db: SentinelDB, timeline_limit: int = 500) -> str:
    """Render a complete machine-readable JSON forensic report."""
    ctx = _build_report_context(db, timeline_limit=timeline_limit)
    payload = {
        "generated_at": ctx["generated_at"],
        "tool": ctx["tool"],
        "version": ctx["version"],
        "database_path": ctx["database_path"],
        "stats": ctx["stats"],
        "scans": ctx["scans"],
        "devices": [asdict(d) for d in ctx["devices"]],
        "alerts": [asdict(a) for a in ctx["alerts"]],
        "event_logs": [asdict(e) for e in ctx["event_logs"]],
        "timeline": [asdict(t) for t in ctx["timeline"]],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_csv_report(db: SentinelDB, mode: str = "devices") -> str:
    """Render a CSV report for either devices or timeline entries."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")

    if mode == "timeline":
        writer.writerow(
            [
                "Timestamp (UTC)",
                "Source",
                "Event Type",
                "Severity",
                "Device Name",
                "Device Fingerprint",
                "Category",
                "Trust Status",
                "Title",
                "Details",
            ]
        )
        for item in build_timeline(db, limit=1000, ascending=True):
            writer.writerow(
                [
                    _csv_safe(item.timestamp),
                    _csv_safe(item.source),
                    _csv_safe(item.event_type),
                    _csv_safe(item.severity),
                    _csv_safe(item.device_name),
                    _csv_safe(item.device_fingerprint),
                    _csv_safe(item.category),
                    _csv_safe(item.trust_status),
                    _csv_safe(item.title),
                    _csv_safe(item.details),
                ]
            )
    else:
        writer.writerow(
            [
                "Fingerprint",
                "Friendly Name",
                "Category",
                "Subcategory",
                "Vendor",
                "VID",
                "PID",
                "Serial Number",
                "Windows Generated Serial",
                "Connected",
                "Status",
                "Mount Points",
                "Trust Status",
                "Risk Score",
                "Risk Level",
                "Risk Reasons",
                "First Seen (UTC)",
                "Last Connected (UTC)",
                "Last Disconnected (UTC)",
                "Seen Count",
                "Sources",
                "Instance ID",
                "Notes",
            ]
        )
        for dev in db.list_devices():
            writer.writerow(
                [
                    _csv_safe(dev.fingerprint),
                    _csv_safe(dev.friendly_name),
                    _csv_safe(dev.category),
                    _csv_safe(dev.subcategory),
                    _csv_safe(dev.vendor_name),
                    _csv_safe(dev.vid),
                    _csv_safe(dev.pid),
                    _csv_safe(dev.serial_number),
                    "yes" if dev.serial_is_windows_generated else "no",
                    "yes" if dev.is_connected else "no",
                    _csv_safe(dev.status),
                    _csv_safe("; ".join(dev.mount_points)),
                    _csv_safe(dev.trust_status),
                    dev.risk_score,
                    _csv_safe(dev.risk_level),
                    _csv_safe("; ".join(dev.risk_reasons)),
                    _csv_safe(dev.first_seen),
                    _csv_safe(dev.last_connected),
                    _csv_safe(dev.last_disconnected),
                    dev.seen_count,
                    _csv_safe("; ".join(dev.sources)),
                    _csv_safe(dev.instance_id),
                    _csv_safe(dev.notes),
                ]
            )
    return buf.getvalue()


def render_markdown_report(db: SentinelDB, timeline_limit: int = 100) -> str:
    """Render a clean Markdown forensic investigation report."""
    ctx = _build_report_context(db, timeline_limit=timeline_limit)
    stats = ctx["stats"]
    scan = ctx["latest_scan"] or {}
    lines: List[str] = [
        f"# {__app_name__} — USB Activity Investigation Report",
        "",
        f"- **Generated (UTC):** `{ctx['generated_at']}`",
        f"- **Tool Version:** `{__version__}`",
        f"- **Host:** `{scan.get('computer_name', 'N/A')}`",
        f"- **User:** `{scan.get('username', 'N/A')}`",
        f"- **OS:** {scan.get('os_version', 'N/A')} ({scan.get('os_build', '')})",
        f"- **Collection Mode:** `{scan.get('source_mode', 'N/A')}` (Admin: `{scan.get('is_admin', False)}`)",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total Devices Observed | {stats['total_devices']} |",
        f"| Currently Connected | {stats['connected_devices']} |",
        f"| Unknown Devices | {stats['by_trust'].get('unknown', 0)} |",
        f"| Trusted Devices | {stats['by_trust'].get('trusted', 0)} |",
        f"| Flagged Devices | {stats['by_trust'].get('flagged', 0)} |",
        f"| Open Alerts | {stats['open_alerts']} |",
        f"| Windows Event Logs Correlated | {stats['total_event_logs']} |",
        "",
        "## Device Inventory",
        "",
        "| Device | Category | VID:PID | Serial | Trust | Risk | Connected | Last Connected (UTC) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for dev in ctx["devices"]:
        vp = f"{dev.vid}:{dev.pid}" if dev.vid and dev.pid else "N/A"
        serial = dev.serial_number or "—"
        if dev.serial_is_windows_generated and dev.serial_number:
            serial += " *(WinGen)*"
        safe_name = dev.friendly_name.replace("|", "\\|")
        lines.append(
            f"| {safe_name} | {dev.category} | `{vp}` | `{serial}` | `{dev.trust_status}` | "
            f"**{dev.risk_score}** ({dev.risk_level}) | {'Yes' if dev.is_connected else 'No'} | "
            f"`{dev.last_connected or '—'}` |"
        )

    lines.extend(["", "## Security Alerts", ""])
    if not ctx["alerts"]:
        lines.append("_No alerts recorded._")
    else:
        lines.append("| ID | Severity | Status | Type | Title | Created (UTC) |")
        lines.append("| ---: | --- | --- | --- | --- | --- |")
        for a in ctx["alerts"]:
            safe_title = a.title.replace("|", "\\|")
            lines.append(
                f"| {a.alert_id} | **{a.severity.upper()}** | `{a.status}` | `{a.alert_type}` | {safe_title} | `{a.created_at}` |"
            )

    lines.extend(["", "## Windows Event Log Analysis", ""])
    if not ctx["event_logs"]:
        lines.append("_No event log records collected._")
    else:
        lines.append("| Timestamp (UTC) | Log | Event ID | Action | Summary |")
        lines.append("| --- | --- | ---: | --- | --- |")
        for evt in ctx["event_logs"][:60]:
            summary = (evt.parsed_summary or evt.message[:100]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{evt.timestamp or '—'}` | {evt.log_name} | `{evt.event_id}` | {evt.action} | {summary} |"
            )

    lines.extend(["", "## Investigation Timeline", ""])
    if not ctx["timeline"]:
        lines.append("_No timeline entries._")
    else:
        lines.append("| Timestamp (UTC) | Source | Severity | Event | Details |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in ctx["timeline"][:timeline_limit]:
            title = item.title.replace("|", "\\|")
            details = item.details.replace("|", "\\|").replace("\n", " ")[:180]
            lines.append(
                f"| `{item.timestamp or '—'}` | `{item.source}` | `{item.severity}` | {title} | {details} |"
            )

    warnings = scan.get("warnings") or []
    if warnings:
        lines.extend(["", "## Collection Warnings", ""])
        for w in warnings:
            lines.append(f"- {w}")

    lines.extend(
        [
            "",
            "---",
            "*Forensic note: USB VID/PID descriptors are self-reported by devices and can be spoofed by malicious hardware. "
            "Correlate findings with Windows Event Logs, registry timestamps, and physical inventory checks.*",
            "",
        ]
    )
    return "\n".join(lines)


def _badge(text: str, css_class: str) -> str:
    return f'<span class="badge {_esc(css_class)}">{_esc(text)}</span>'


def render_html_report(db: SentinelDB, timeline_limit: int = 200) -> str:
    """Render a self-contained, offline-ready, XSS-safe HTML forensic report."""
    ctx = _build_report_context(db, timeline_limit=timeline_limit)
    stats = ctx["stats"]
    scan = ctx["latest_scan"] or {}
    devices: List[USBDevice] = ctx["devices"]
    alerts: List[AlertRecord] = ctx["alerts"]
    event_logs: List[EventLogRecord] = ctx["event_logs"]
    timeline: List[TimelineEntry] = ctx["timeline"]

    # Build category bar rows
    total_dev = max(stats["total_devices"], 1)
    cat_rows_html = []
    for cat, count in stats["by_category"].items():
        pct = round((count / total_dev) * 100)
        cat_rows_html.append(
            f'<div class="bar-row">'
            f'<span class="bar-label">{_esc(cat)}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'<span class="bar-count">{count}</span>'
            f'</div>'
        )
    cat_chart_html = "\n".join(cat_rows_html) if cat_rows_html else '<p class="muted">No devices recorded.</p>'

    # Warnings banner
    warnings_html = ""
    warnings = scan.get("warnings") or []
    if warnings:
        items = "".join(f"<li>{_esc(w)}</li>" for w in warnings)
        warnings_html = f'<section class="banner-warn"><strong>Collection Notes</strong><ul>{items}</ul></section>'

    # Devices table
    device_rows = []
    for d in devices:
        vp = f"{d.vid}:{d.pid}" if d.vid and d.pid else "N/A"
        serial_html = f"<code>{_esc(d.serial_number)}</code>" if d.serial_number else '<span class="muted">—</span>'
        if d.serial_is_windows_generated and d.serial_number:
            serial_html += ' <span class="pill-note" title="Second character is &amp;: Windows-generated ID, not a unique hardware serial">WinGen</span>'
        mounts = ", ".join(d.mount_points) if d.mount_points else "—"
        reasons_html = "".join(f"<li>{_esc(r)}</li>" for r in d.risk_reasons) if d.risk_reasons else "<li>No risk indicators</li>"
        conn_badge = _badge("Connected", "status-ok") if d.is_connected else _badge("Offline", "status-off")
        device_rows.append(
            f"""
            <tr data-trust="{_esc(d.trust_status)}" data-risk="{_esc(d.risk_level)}" data-category="{_esc(d.category)}">
              <td>
                <div class="dev-name">{_esc(d.friendly_name)}</div>
                <div class="dev-sub">{_esc(d.vendor_name or d.manufacturer or "Unknown Vendor")} · <code>{_esc(d.fingerprint)}</code></div>
              </td>
              <td><div>{_esc(d.category)}</div><div class="dev-sub">{_esc(d.subcategory)}</div></td>
              <td><code>{_esc(vp)}</code></td>
              <td>{serial_html}</td>
              <td>{conn_badge}<div class="dev-sub">Mount: {_esc(mounts)}</div></td>
              <td>{_badge(d.trust_status.upper(), f"trust-{d.trust_status}")}</td>
              <td>
                {_badge(f"{d.risk_score} {d.risk_level.upper()}", f"risk-{d.risk_level}")}
                <details class="reasons"><summary>Why?</summary><ul>{reasons_html}</ul></details>
              </td>
              <td class="mono-sm">
                <div><strong>First:</strong> {_esc(d.first_seen or "—")}</div>
                <div><strong>Last:</strong> {_esc(d.last_connected or "—")}</div>
                <div><strong>Removed:</strong> {_esc(d.last_disconnected or "—")}</div>
              </td>
            </tr>"""
        )

    # Alerts table
    alert_rows = []
    for a in alerts:
        alert_rows.append(
            f"""
            <tr>
              <td class="mono-sm">#{a.alert_id}</td>
              <td>{_badge(a.severity.upper(), f"risk-{a.severity}")}</td>
              <td>{_badge(a.status.upper(), f"alert-{a.status}")}</td>
              <td><code>{_esc(a.alert_type)}</code></td>
              <td><strong>{_esc(a.title)}</strong><div class="dev-sub">{_esc(a.message)}</div></td>
              <td class="mono-sm">{_esc(a.created_at)}</td>
            </tr>"""
        )
    alerts_html = (
        "\n".join(alert_rows)
        if alert_rows
        else '<tr><td colspan="6" class="muted center">No security alerts recorded.</td></tr>'
    )

    # Event Logs table
    event_rows = []
    for evt in event_logs:
        event_rows.append(
            f"""
            <tr>
              <td class="mono-sm">{_esc(evt.timestamp or "—")}</td>
              <td><div class="dev-name">{_esc(evt.category)}</div><div class="dev-sub">{_esc(evt.log_name)}</div></td>
              <td><code>{_esc(evt.event_id)}</code></td>
              <td>{_badge(evt.severity.upper(), f"risk-{evt.severity}")}</td>
              <td><strong>{_esc(evt.action)}</strong><div class="dev-sub">{_esc(evt.parsed_summary or evt.message[:220])}</div></td>
              <td class="mono-sm">{_esc(evt.device_fingerprint or evt.instance_id or "—")}</td>
            </tr>"""
        )
    events_html = (
        "\n".join(event_rows)
        if event_rows
        else '<tr><td colspan="6" class="muted center">No Windows Event Log entries collected.</td></tr>'
    )

    # Timeline items
    timeline_items = []
    for item in timeline:
        timeline_items.append(
            f"""
            <div class="tl-item tl-{_esc(item.source)}">
              <div class="tl-dot"></div>
              <div class="tl-content">
                <div class="tl-head">
                  <span class="mono-sm">{_esc(item.timestamp or "—")}</span>
                  {_badge(item.source.replace("_", " ").upper(), f"src-{item.source}")}
                  {_badge(item.severity.upper(), f"risk-{item.severity}")}
                </div>
                <div class="tl-title">{_esc(item.title)}</div>
                <div class="tl-details">{_esc(item.details)}</div>
              </div>
            </div>"""
        )
    timeline_html = (
        "\n".join(timeline_items)
        if timeline_items
        else '<p class="muted">No timeline events recorded.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(__app_name__)} — Forensic Report ({_esc(scan.get("computer_name", "Host"))})</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-2: #243247;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --high: #f97316;
      --crit: #ef4444;
      --info: #64748b;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1320px; margin: 0 auto; padding: 28px 24px 64px; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
      gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
    }}
    .brand h1 {{ margin: 0; font-size: 1.75rem; letter-spacing: -0.02em; color: #f8fafc; }}
    .brand p {{ margin: 4px 0 0; color: var(--muted); font-size: 0.95rem; }}
    .meta-box {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
      padding: 12px 16px; font-size: 0.85rem; min-width: 290px;
    }}
    .meta-box div {{ display: flex; justify-content: space-between; gap: 18px; margin: 2px 0; }}
    .meta-box span.label {{ color: var(--muted); }}
    .kpi-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 14px; margin-bottom: 24px;
    }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi .kpi-label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }}
    .kpi .kpi-val {{ font-size: 1.9rem; font-weight: 700; margin-top: 6px; color: #f8fafc; }}
    .kpi.accent .kpi-val {{ color: var(--accent); }}
    .kpi.warn .kpi-val {{ color: var(--warn); }}
    .kpi.crit .kpi-val {{ color: var(--crit); }}
    .kpi.ok .kpi-val {{ color: var(--ok); }}
    .panel {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      padding: 20px; margin-bottom: 24px; overflow: hidden;
    }}
    .panel-head {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; margin-bottom: 14px;
    }}
    .panel h2 {{ margin: 0; font-size: 1.15rem; color: #f8fafc; }}
    .banner-warn {{
      background: rgba(245, 158, 11, 0.12); border: 1px solid rgba(245, 158, 11, 0.4);
      border-radius: 10px; padding: 12px 16px; margin-bottom: 22px; font-size: 0.88rem;
    }}
    .banner-warn ul {{ margin: 6px 0 0 18px; padding: 0; }}
    .bar-row {{ display: grid; grid-template-columns: 160px 1fr 40px; align-items: center; gap: 12px; margin: 8px 0; font-size: 0.88rem; }}
    .bar-track {{ background: #0b1220; border-radius: 999px; height: 10px; overflow: hidden; }}
    .bar-fill {{ background: linear-gradient(90deg, #0ea5e9, #38bdf8); height: 100%; border-radius: 999px; }}
    .bar-count {{ text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    input[type="search"], select {{
      background: #0b1220; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 6px 10px; font-size: 0.85rem;
    }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
    th {{
      text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border);
      color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em;
      background: rgba(15, 23, 42, 0.45);
    }}
    td {{ padding: 10px 10px; border-bottom: 1px solid rgba(51, 65, 85, 0.65); vertical-align: top; }}
    tr:hover td {{ background: rgba(56, 189, 248, 0.04); }}
    .dev-name {{ font-weight: 600; color: #f8fafc; }}
    .dev-sub {{ color: var(--muted); font-size: 0.78rem; margin-top: 2px; word-break: break-word; }}
    code {{ background: rgba(15, 23, 42, 0.7); padding: 1px 5px; border-radius: 4px; font-size: 0.8rem; color: #bae6fd; }}
    .mono-sm {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.77rem; white-space: nowrap; }}
    .muted {{ color: var(--muted); }}
    .center {{ text-align: center; padding: 18px; }}
    .badge {{
      display: inline-block; padding: 2px 8px; border-radius: 999px;
      font-size: 0.71rem; font-weight: 700; letter-spacing: 0.03em; white-space: nowrap;
    }}
    .status-ok {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
    .status-off {{ background: rgba(100, 116, 139, 0.2); color: #cbd5e1; border: 1px solid rgba(100, 116, 139, 0.35); }}
    .trust-trusted {{ background: rgba(34, 197, 94, 0.16); color: #86efac; }}
    .trust-known {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; }}
    .trust-unknown {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; }}
    .trust-flagged {{ background: rgba(239, 68, 68, 0.22); color: #fca5a5; }}
    .risk-info {{ background: rgba(100, 116, 139, 0.2); color: #cbd5e1; }}
    .risk-low {{ background: rgba(34, 197, 94, 0.15); color: #86efac; }}
    .risk-medium {{ background: rgba(245, 158, 11, 0.2); color: #fcd34d; }}
    .risk-high {{ background: rgba(249, 115, 22, 0.22); color: #fdba74; }}
    .risk-critical {{ background: rgba(239, 68, 68, 0.25); color: #fca5a5; }}
    .alert-open {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
    .alert-acknowledged {{ background: rgba(245, 158, 11, 0.2); color: #fcd34d; }}
    .alert-resolved {{ background: rgba(34, 197, 94, 0.16); color: #86efac; }}
    .src-connection {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; }}
    .src-event_log {{ background: rgba(168, 85, 247, 0.18); color: #d8b4fe; }}
    .src-alert {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
    .pill-note {{
      display: inline-block; font-size: 0.68rem; padding: 1px 5px; border-radius: 4px;
      background: rgba(245, 158, 11, 0.2); color: #fcd34d; margin-left: 4px;
    }}
    details.reasons {{ margin-top: 4px; font-size: 0.76rem; color: var(--muted); }}
    details.reasons summary {{ cursor: pointer; color: #7dd3fc; }}
    details.reasons ul {{ margin: 4px 0 0 14px; padding: 0; }}
    .timeline {{ position: relative; padding-left: 22px; }}
    .timeline::before {{
      content: ""; position: absolute; left: 7px; top: 4px; bottom: 4px; width: 2px; background: var(--border);
    }}
    .tl-item {{ position: relative; padding: 0 0 16px 14px; }}
    .tl-dot {{
      position: absolute; left: -19px; top: 5px; width: 10px; height: 10px;
      border-radius: 50%; background: var(--accent); border: 2px solid var(--surface);
    }}
    .tl-alert .tl-dot {{ background: var(--crit); }}
    .tl-event_log .tl-dot {{ background: #c084fc; }}
    .tl-head {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 3px; }}
    .tl-title {{ font-weight: 600; color: #f8fafc; font-size: 0.9rem; }}
    .tl-details {{ color: var(--muted); font-size: 0.82rem; word-break: break-word; }}
    footer {{
      margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--border);
      color: var(--muted); font-size: 0.8rem;
    }}
    @media print {{
      body {{ background: #ffffff; color: #0f172a; }}
      .panel, .kpi, .meta-box {{ background: #fff; border-color: #cbd5e1; color: #0f172a; }}
      .dev-name, .panel h2, .brand h1, .kpi .kpi-val, .tl-title {{ color: #0f172a; }}
      .controls {{ display: none; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>{_esc(__app_name__)}</h1>
        <p>Windows USB Activity Investigation &amp; Digital Forensics Report</p>
      </div>
      <div class="meta-box">
        <div><span class="label">Host</span><strong>{_esc(scan.get("computer_name", "N/A"))}</strong></div>
        <div><span class="label">User</span><span>{_esc(scan.get("username", "N/A"))}</span></div>
        <div><span class="label">OS</span><span>{_esc(scan.get("os_version", "N/A"))}</span></div>
        <div><span class="label">Mode</span><span>{_esc(scan.get("source_mode", "N/A"))} (Admin: {_esc(scan.get("is_admin", False))})</span></div>
        <div><span class="label">Generated (UTC)</span><span class="mono-sm">{_esc(ctx["generated_at"])}</span></div>
      </div>
    </header>

    {warnings_html}

    <section class="kpi-grid">
      <div class="kpi accent"><div class="kpi-label">Total Devices</div><div class="kpi-val">{stats["total_devices"]}</div></div>
      <div class="kpi ok"><div class="kpi-label">Connected Now</div><div class="kpi-val">{stats["connected_devices"]}</div></div>
      <div class="kpi warn"><div class="kpi-label">Unknown Devices</div><div class="kpi-val">{stats["by_trust"].get("unknown", 0)}</div></div>
      <div class="kpi crit"><div class="kpi-label">Open Alerts</div><div class="kpi-val">{stats["open_alerts"]}</div></div>
      <div class="kpi"><div class="kpi-label">Event Logs</div><div class="kpi-val">{stats["total_event_logs"]}</div></div>
      <div class="kpi"><div class="kpi-label">Trusted Baseline</div><div class="kpi-val">{stats["by_trust"].get("trusted", 0)}</div></div>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Device Classification Breakdown</h2></div>
      {cat_chart_html}
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>USB Device Inventory &amp; Identifiers</h2>
        <div class="controls">
          <input type="search" id="deviceSearch" placeholder="Search name, VID, serial..." aria-label="Search devices">
          <select id="trustFilter" aria-label="Filter by trust status">
            <option value="">All trust states</option>
            <option value="unknown">Unknown</option>
            <option value="flagged">Flagged</option>
            <option value="known">Known</option>
            <option value="trusted">Trusted</option>
          </select>
          <select id="riskFilter" aria-label="Filter by risk level">
            <option value="">All risk levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>
      <div class="table-wrap">
        <table id="deviceTable">
          <thead>
            <tr>
              <th>Device</th>
              <th>Classification</th>
              <th>VID:PID</th>
              <th>Serial</th>
              <th>Presence</th>
              <th>Trust</th>
              <th>Risk Assessment</th>
              <th>Timestamps (UTC)</th>
            </tr>
          </thead>
          <tbody>
            {"".join(device_rows) if device_rows else '<tr><td colspan="8" class="muted center">No devices recorded.</td></tr>'}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Security &amp; Unknown Device Alerts</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>ID</th><th>Severity</th><th>Status</th><th>Type</th><th>Summary</th><th>Created (UTC)</th></tr>
          </thead>
          <tbody>{alerts_html}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Investigation Timeline</h2></div>
      <div class="timeline">{timeline_html}</div>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Windows Event Log Analysis</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Timestamp (UTC)</th><th>Channel</th><th>Event ID</th><th>Severity</th><th>Interpretation</th><th>Correlated Device</th></tr>
          </thead>
          <tbody>{events_html}</tbody>
        </table>
      </div>
    </section>

    <footer>
      <strong>Forensic Note:</strong> USB Vendor IDs (VID), Product IDs (PID), and serial descriptors are self-reported by hardware
      and can be spoofed by malicious devices. Treat classification and risk scores as investigative leads and corroborate with
      physical verification, Windows Event Logs, and endpoint telemetry. Generated by {_esc(__app_name__)} v{_esc(__version__)}.
    </footer>
  </div>
  <script>
    (function () {{
      var search = document.getElementById("deviceSearch");
      var trust = document.getElementById("trustFilter");
      var risk = document.getElementById("riskFilter");
      var rows = Array.prototype.slice.call(document.querySelectorAll("#deviceTable tbody tr[data-trust]"));
      function applyFilters() {{
        var q = (search.value || "").toLowerCase();
        var t = trust.value;
        var r = risk.value;
        rows.forEach(function (row) {{
          var text = row.textContent.toLowerCase();
          var ok = (!q || text.indexOf(q) !== -1)
            && (!t || row.getAttribute("data-trust") === t)
            && (!r || row.getAttribute("data-risk") === r);
          row.style.display = ok ? "" : "none";
        }});
      }}
      if (search) search.addEventListener("input", applyFilters);
      if (trust) trust.addEventListener("change", applyFilters);
      if (risk) risk.addEventListener("change", applyFilters);
    }})();
  </script>
</body>
</html>
"""


def write_report(
    db: SentinelDB,
    output_path: str | Path,
    fmt: str = "html",
    csv_mode: str = "devices",
    timeline_limit: int = 300,
) -> Path:
    """Generate and write a report to disk in the requested format."""
    norm_fmt = fmt.lower().strip()
    if norm_fmt not in REPORT_FORMATS:
        raise ValueError(f"Unsupported report format {fmt!r}. Choose from {REPORT_FORMATS}.")

    if norm_fmt == "html":
        content = render_html_report(db, timeline_limit=timeline_limit)
    elif norm_fmt == "json":
        content = render_json_report(db, timeline_limit=timeline_limit)
    elif norm_fmt == "csv":
        content = render_csv_report(db, mode=csv_mode)
    else:
        content = render_markdown_report(db, timeline_limit=timeline_limit)

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target
