"""Command-line interface for USB Sentinel — Windows USB Activity Investigator."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, List, Optional, Sequence

from . import __app_name__, __version__
from .collector import (
    CollectionError,
    collect_live_windows,
    import_snapshot_file,
    load_demo_snapshot,
)
from .database import SentinelDB
from .detector import analyze_and_alert
from .models import REPORT_FORMATS, TRUST_STATUSES, ParsedSnapshot
from .reporter import write_report
from .sample_data import build_sample_payload, demo_baseline_trust_notes
from .timeline import build_timeline

DEFAULT_DB_PATH = "data/usb_sentinel.db"


def _supports_color() -> bool:
    import os

    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _color(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _sev_badge(level: str) -> str:
    lv = (level or "info").lower()
    mapping = {
        "critical": "1;31",
        "high": "31",
        "medium": "33",
        "low": "32",
        "info": "36",
    }
    return _color(lv.upper(), mapping.get(lv, "0"))


def _trust_badge(status: str) -> str:
    st = (status or "unknown").lower()
    mapping = {
        "trusted": "32",
        "known": "36",
        "unknown": "33",
        "flagged": "1;31",
    }
    return _color(st.upper(), mapping.get(st, "0"))


def _truncate(text: Any, width: int) -> str:
    s = "" if text is None else str(text)
    if len(s) <= width:
        return s
    return s[: max(width - 1, 1)] + "…"


def _print_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    if not rows:
        print("  (no records found)")
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            # Strip ANSI codes for width calculation
            plain = _strip_ansi(cell)
            if len(plain) > widths[idx]:
                widths[idx] = len(plain)

    def _fmt_row(cells: Sequence[str]) -> str:
        parts = []
        for idx, cell in enumerate(cells):
            pad = widths[idx] - len(_strip_ansi(cell))
            parts.append(cell + (" " * max(pad, 0)))
        return "  " + " | ".join(parts)

    sep = "  " + "-+-".join("-" * w for w in widths)
    print(_fmt_row(headers))
    print(sep)
    for row in rows:
        print(_fmt_row(row))


def _strip_ansi(text: str) -> str:
    import re

    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def ingest_snapshot(
    db: SentinelDB,
    snapshot: ParsedSnapshot,
    notify: bool = False,
    pre_trust_notes: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    """Persist a parsed snapshot into SQLite, evaluate risk, and raise alerts."""
    scan_id = db.start_scan(snapshot.metadata)

    new_fingerprints: set[str] = set()
    persisted_devices = []
    for dev in snapshot.devices:
        merged, is_new = db.upsert_device(dev)
        if is_new:
            new_fingerprints.add(merged.fingerprint)
        persisted_devices.append(merged)

    if pre_trust_notes:
        for key, status in pre_trust_notes.items():
            for match in db.find_devices_matching(key):
                db.set_trust_status(match.fingerprint, status, notes="Pre-classified in demo baseline")
        # Reload updated trust statuses before scoring
        persisted_devices = [db.get_device(d.fingerprint) or d for d in persisted_devices]

    conn_added = 0
    for evt in snapshot.connection_events:
        if db.add_connection_event(evt, scan_id=scan_id):
            conn_added += 1

    evt_added = 0
    for log_evt in snapshot.event_logs:
        if db.add_event_log(log_evt):
            evt_added += 1

    alerts_raised = analyze_and_alert(
        db=db,
        devices=persisted_devices,
        new_fingerprints=new_fingerprints,
        notify=notify,
    )

    db.finish_scan(
        scan_id=scan_id,
        devices_seen=len(persisted_devices),
        new_devices=len(new_fingerprints),
        event_logs_added=evt_added,
        alerts_raised=len(alerts_raised),
    )

    return {
        "scan_id": scan_id,
        "devices_seen": len(persisted_devices),
        "new_devices": len(new_fingerprints),
        "connection_events_added": conn_added,
        "event_logs_added": evt_added,
        "alerts_raised": alerts_raised,
        "warnings": snapshot.warnings,
    }


def _resolve_single_device(db: SentinelDB, identifier: str) -> Optional[Any]:
    matches = db.find_devices_matching(identifier)
    if not matches:
        print(f"Error: No device matching '{identifier}' found.", file=sys.stderr)
        return None
    if len(matches) > 1:
        print(f"Ambiguous identifier '{identifier}' matched {len(matches)} devices:", file=sys.stderr)
        for m in matches[:10]:
            print(f"  - {m.fingerprint} ({m.friendly_name})", file=sys.stderr)
        return None
    return matches[0]


def _print_ingestion_summary(result: dict[str, Any], label: str) -> None:
    print(f"\n[{label}] Scan #{result['scan_id']} complete:")
    print(f"  Devices observed : {result['devices_seen']} ({result['new_devices']} new)")
    print(f"  Connection logs  : {result['connection_events_added']} added")
    print(f"  Event log entries: {result['event_logs_added']} added")
    print(f"  Alerts raised    : {len(result['alerts_raised'])}")
    for warning in result["warnings"]:
        print(f"  [!] Warning: {warning}")
    if result["alerts_raised"]:
        print("\n  New Alerts:")
        for a in result["alerts_raised"]:
            notified_tag = " [toast sent]" if a.notified else ""
            print(f"    - [{_sev_badge(a.severity)}] #{a.alert_id}: {a.title}{notified_tag}")
    print()


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        snapshot = collect_live_windows(
            max_events_per_log=args.max_events,
            lookback_days=args.lookback_days,
            include_security_log=args.include_security_log,
        )
    except CollectionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    with SentinelDB(args.db) as db:
        result = ingest_snapshot(db, snapshot, notify=args.notify)
    _print_ingestion_summary(result, "LIVE SCAN")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    try:
        snapshot = import_snapshot_file(args.file)
    except CollectionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    with SentinelDB(args.db) as db:
        result = ingest_snapshot(db, snapshot, notify=args.notify)
    _print_ingestion_summary(result, f"IMPORT {Path(args.file).name}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    snapshot = load_demo_snapshot()
    with SentinelDB(args.db) as db:
        if args.reset:
            db.reset_all_data()
        result = ingest_snapshot(
            db,
            snapshot,
            notify=False,
            pre_trust_notes=None if args.no_baseline else demo_baseline_trust_notes(),
        )
    _print_ingestion_summary(result, "DEMO")
    print(f"  Database: {args.db}")
    print("  Try next:")
    print(f"    python -m usb_sentinel --db {args.db} devices")
    print(f"    python -m usb_sentinel --db {args.db} alerts")
    print(f"    python -m usb_sentinel --db {args.db} timeline")
    print(f"    python -m usb_sentinel --db {args.db} report --format html --output reports/demo_report.html")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    interval = max(5, int(args.interval))
    iterations = args.iterations
    print(f"Starting USB Sentinel monitor (interval={interval}s, db={args.db}, notify={args.notify})...")
    print("Press Ctrl+C to stop.\n")
    count = 0
    try:
        while iterations is None or count < iterations:
            count += 1
            try:
                snapshot = collect_live_windows(
                    max_events_per_log=args.max_events,
                    lookback_days=args.lookback_days,
                    include_security_log=args.include_security_log,
                )
                with SentinelDB(args.db) as db:
                    result = ingest_snapshot(db, snapshot, notify=args.notify)
                print(
                    f"[poll #{count}] {result['devices_seen']} devices "
                    f"({result['new_devices']} new), {len(result['alerts_raised'])} new alerts"
                )
                for alert in result["alerts_raised"]:
                    print(f"  ALERT [{_sev_badge(alert.severity)}]: {alert.title}")
            except CollectionError as exc:
                print(f"[poll #{count}] Error: {exc}", file=sys.stderr)
                return 1
            if iterations is None or count < iterations:
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\nMonitor stopped by user.")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        devices = db.list_devices(
            category=args.category,
            trust_status=args.trust,
            connected_only=args.connected,
            min_risk=args.min_risk,
        )
    if args.json:
        from dataclasses import asdict

        print(json.dumps([asdict(d) for d in devices], indent=2))
        return 0

    rows = []
    for d in devices:
        vp = f"{d.vid}:{d.pid}" if d.vid and d.pid else "-"
        serial = d.serial_number or "-"
        if d.serial_is_windows_generated and d.serial_number:
            serial += " (WG)"
        mounts = ",".join(d.mount_points) if d.mount_points else "-"
        rows.append(
            [
                _truncate(d.friendly_name, 28),
                _truncate(d.category, 16),
                vp,
                _truncate(serial, 20),
                mounts,
                "YES" if d.is_connected else "NO",
                _trust_badge(d.trust_status),
                f"{d.risk_score:>3} {_sev_badge(d.risk_level)}",
                _truncate(d.last_connected or d.first_seen or "-", 20),
            ]
        )
    print(f"\nObserved USB Devices ({len(devices)}):")
    _print_table(
        ["Device", "Category", "VID:PID", "Serial", "Mount", "Live", "Trust", "Risk", "Last Connected (UTC)"],
        rows,
    )
    print()
    return 0


def cmd_device(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        dev = _resolve_single_device(db, args.identifier)
        if not dev:
            return 1
        conn_events = db.list_connection_events(device_fingerprint=dev.fingerprint, limit=25)
        event_logs = db.list_event_logs(device_fingerprint=dev.fingerprint, limit=25)
        alerts = db.list_alerts(device_fingerprint=dev.fingerprint, limit=25)

    print(f"\n=== {dev.friendly_name} ===")
    print(f"  Fingerprint   : {dev.fingerprint}")
    print(f"  Instance ID   : {dev.instance_id}")
    print(f"  VID:PID / Rev : {dev.vid or '-'}:{dev.pid or '-'} (Rev: {dev.revision or '-'})")
    serial_note = " [Windows-generated, NOT unique HW serial]" if dev.serial_is_windows_generated else ""
    print(f"  Serial Number : {dev.serial_number or '-'}{serial_note}")
    print(f"  Vendor / Mfg  : {dev.vendor_name or '-'} / {dev.manufacturer or '-'}")
    print(f"  Classification: {dev.category} / {dev.subcategory}")
    print(f"  Service/Class : {dev.service or '-'} / {dev.device_class or '-'} ({dev.class_guid or '-'})")
    print(f"  Container ID  : {dev.container_id or '-'}")
    print(f"  Location      : {dev.location_info or '-'}")
    print(f"  Mount Points  : {', '.join(dev.mount_points) if dev.mount_points else '-'}")
    print(f"  Composite     : {'Yes' if dev.is_composite else 'No'}")
    print(f"  Presence      : {'Connected' if dev.is_connected else 'Disconnected'} (status: {dev.status})")
    print(f"  Trust / Risk  : {_trust_badge(dev.trust_status)} | {dev.risk_score}/100 ({_sev_badge(dev.risk_level)})")
    if dev.risk_reasons:
        print("  Risk Reasons  :")
        for reason in dev.risk_reasons:
            print(f"    - {reason}")
    print(f"  First Seen    : {dev.first_seen or '-'}")
    print(f"  Last Connected: {dev.last_connected or '-'}")
    print(f"  Last Removed  : {dev.last_disconnected or '-'}")
    print(f"  Seen Count    : {dev.seen_count}")
    print(f"  Sources       : {', '.join(dev.sources)}")
    if dev.notes:
        print(f"  Notes         : {dev.notes}")

    print(f"\n  Connection History ({len(conn_events)}):")
    for c in conn_events[:10]:
        print(f"    - {c['timestamp']} | {c['event_type']} | {c['details']}")

    print(f"\n  Correlated Event Logs ({len(event_logs)}):")
    for e in event_logs[:10]:
        print(f"    - {e.timestamp} | {e.log_name} [ID {e.event_id}] {e.action}: {e.parsed_summary}")

    print(f"\n  Alerts ({len(alerts)}):")
    for a in alerts[:10]:
        print(f"    - #{a.alert_id} [{_sev_badge(a.severity)}] ({a.status}) {a.title}")
    print()
    return 0


def _cmd_set_trust(args: argparse.Namespace, new_status: str) -> int:
    with SentinelDB(args.db) as db:
        dev = _resolve_single_device(db, args.identifier)
        if not dev:
            return 1
        db.set_trust_status(dev.fingerprint, new_status, notes=args.note)
        updated = db.get_device(dev.fingerprint)
        assert updated is not None
        analyze_and_alert(db, [updated], new_fingerprints=set(), notify=False)
        final_dev = db.get_device(dev.fingerprint) or updated
    print(
        f"Updated '{final_dev.friendly_name}' ({final_dev.fingerprint}) -> "
        f"trust={_trust_badge(final_dev.trust_status)}, "
        f"risk={final_dev.risk_score} ({_sev_badge(final_dev.risk_level)})"
    )
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        events = db.list_event_logs(
            device_fingerprint=args.device,
            event_id=args.event_id,
            log_name=args.log,
            since=args.since,
            limit=args.limit,
        )
    rows = [
        [
            _truncate(e.timestamp or "-", 20),
            _truncate(e.category, 19),
            str(e.event_id),
            _sev_badge(e.severity),
            _truncate(e.action, 28),
            _truncate(e.parsed_summary or e.message, 42),
        ]
        for e in events
    ]
    print(f"\nWindows Event Log Entries ({len(events)}):")
    _print_table(["Timestamp (UTC)", "Category", "ID", "Severity", "Action", "Summary"], rows)
    print()
    return 0


def cmd_alerts(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        if args.ack is not None:
            ok = db.update_alert_status(args.ack, "acknowledged")
            if not ok:
                print(f"Error: Alert #{args.ack} not found.", file=sys.stderr)
                return 1
            print(f"Alert #{args.ack} marked acknowledged.")
            return 0
        if args.resolve is not None:
            ok = db.update_alert_status(args.resolve, "resolved")
            if not ok:
                print(f"Error: Alert #{args.resolve} not found.", file=sys.stderr)
                return 1
            print(f"Alert #{args.resolve} marked resolved.")
            return 0
        alerts = db.list_alerts(status=args.status, limit=args.limit)

    rows = [
        [
            f"#{a.alert_id}",
            _sev_badge(a.severity),
            a.status.upper(),
            a.alert_type,
            _truncate(a.title, 44),
            _truncate(a.created_at, 20),
        ]
        for a in alerts
    ]
    print(f"\nUSB Sentinel Alerts ({len(alerts)}):")
    _print_table(["ID", "Severity", "Status", "Type", "Title", "Created (UTC)"], rows)
    print()
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        entries = build_timeline(
            db,
            device_fingerprint=args.device,
            since=args.since,
            until=args.until,
            sources=[args.source] if args.source else None,
            min_severity=args.min_severity,
            limit=args.limit,
            ascending=not args.desc,
        )
    rows = [
        [
            _truncate(e.timestamp or "-", 20),
            e.source,
            _sev_badge(e.severity),
            _truncate(e.title, 42),
            _truncate(e.details, 46),
        ]
        for e in entries
    ]
    print(f"\nInvestigation Timeline ({len(entries)} entries):")
    _print_table(["Timestamp (UTC)", "Source", "Severity", "Event", "Details"], rows)
    print()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        output_path = write_report(
            db,
            output_path=args.output,
            fmt=args.format,
            csv_mode=args.csv_mode,
            timeline_limit=args.timeline_limit,
        )
    print(f"Report written ({args.format.upper()}): {output_path}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    with SentinelDB(args.db) as db:
        stats = db.get_stats()
    if args.json:
        print(json.dumps(stats, indent=2))
        return 0
    latest = stats.get("latest_scan") or {}
    print(f"\n{__app_name__} v{__version__} — Investigation Summary")
    print(f"  Database          : {args.db}")
    print(f"  Host              : {latest.get('computer_name', 'N/A')} ({latest.get('os_version', 'N/A')})")
    print(f"  Total Scans       : {stats['total_scans']}")
    print(f"  Devices Observed  : {stats['total_devices']} ({stats['connected_devices']} connected now)")
    print(f"  Trust Breakdown   : {json.dumps(stats['by_trust'])}")
    print(f"  Risk Breakdown    : {json.dumps(stats['by_risk'])}")
    print(f"  Categories        : {json.dumps(stats['by_category'])}")
    print(f"  Connection Events : {stats['total_connection_events']}")
    print(f"  Event Log Records : {stats['total_event_logs']}")
    print(f"  Alerts (open/all) : {stats['open_alerts']} / {stats['total_alerts']}")
    print()
    return 0


def cmd_export_sample(args: argparse.Namespace) -> int:
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_sample_payload(), indent=2), encoding="utf-8")
    print(f"Sample collector JSON written to: {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="usb-sentinel",
        description=f"{__app_name__} — Windows USB Activity Investigator (Endpoint Security & DFIR)",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument(
        "--db",
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite investigation database (default: {DEFAULT_DB_PATH})",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Run live Windows artifact & Event Log collection via PowerShell")
    p_scan.add_argument("--max-events", type=int, default=500, help="Max events per log channel")
    p_scan.add_argument("--lookback-days", type=int, default=90, help="Event log lookback days")
    p_scan.add_argument("--include-security-log", action="store_true", help="Query Security log ID 6416 (Admin)")
    p_scan.add_argument("--notify", action="store_true", help="Send Windows toast alerts for unknown/flagged devices")
    p_scan.set_defaults(func=cmd_scan)

    p_import = sub.add_parser("import", help="Import an exported JSON collector snapshot")
    p_import.add_argument("file", help="Path to collector JSON file")
    p_import.add_argument("--notify", action="store_true", help="Send Windows toast alerts")
    p_import.set_defaults(func=cmd_import)

    p_demo = sub.add_parser("demo", help="Load realistic sample Windows USB forensic data")
    p_demo.add_argument("--reset", action="store_true", help="Reset database before loading demo data")
    p_demo.add_argument("--no-baseline", action="store_true", help="Leave all demo devices unreviewed (unknown)")
    p_demo.set_defaults(func=cmd_demo)

    p_mon = sub.add_parser("monitor", help="Continuously monitor USB connections on Windows")
    p_mon.add_argument("--interval", type=int, default=15, help="Polling interval in seconds (min 5)")
    p_mon.add_argument("--iterations", type=int, default=None, help="Optional finite number of polls")
    p_mon.add_argument("--max-events", type=int, default=200, help="Max events per log channel per poll")
    p_mon.add_argument("--lookback-days", type=int, default=7, help="Event log lookback days")
    p_mon.add_argument("--include-security-log", action="store_true", help="Query Security log ID 6416 (Admin)")
    p_mon.add_argument("--notify", action="store_true", help="Send Windows toast alerts")
    p_mon.set_defaults(func=cmd_monitor)

    p_devs = sub.add_parser("devices", help="List observed USB devices and identifiers")
    p_devs.add_argument("--category", help="Filter by device category")
    p_devs.add_argument("--trust", choices=TRUST_STATUSES, help="Filter by trust status")
    p_devs.add_argument("--connected", action="store_true", help="Show currently connected devices only")
    p_devs.add_argument("--min-risk", type=int, help="Minimum risk score (0-100)")
    p_devs.add_argument("--json", action="store_true", help="Output JSON")
    p_devs.set_defaults(func=cmd_devices)

    p_dev = sub.add_parser("device", help="Inspect one USB device in detail")
    p_dev.add_argument("identifier", help="Fingerprint, prefix, serial number, or instance ID substring")
    p_dev.set_defaults(func=cmd_device)

    for action, status, desc in (
        ("trust", "trusted", "Mark a device as trusted baseline"),
        ("known", "known", "Mark a device as previously known (reviewed)"),
        ("flag", "flagged", "Flag a device as suspicious/unauthorized"),
        ("untrust", "unknown", "Reset a device back to unknown"),
    ):
        p_t = sub.add_parser(action, help=desc)
        p_t.add_argument("identifier", help="Fingerprint, prefix, serial, or instance ID substring")
        p_t.add_argument("--note", default=None, help="Optional analyst note")
        handler: Callable[[argparse.Namespace], int] = lambda a, s=status: _cmd_set_trust(a, s)
        p_t.set_defaults(func=handler)

    p_evt = sub.add_parser("events", help="Inspect correlated Windows Event Log entries")
    p_evt.add_argument("--device", help="Filter by exact device fingerprint")
    p_evt.add_argument("--event-id", type=int, help="Filter by Windows Event ID")
    p_evt.add_argument("--log", help="Filter by log channel substring")
    p_evt.add_argument("--since", help="ISO timestamp lower bound")
    p_evt.add_argument("--limit", type=int, default=100, help="Maximum rows")
    p_evt.set_defaults(func=cmd_events)

    p_al = sub.add_parser("alerts", help="List or manage unknown/suspicious device alerts")
    p_al.add_argument("--status", choices=("open", "acknowledged", "resolved"), help="Filter by status")
    p_al.add_argument("--limit", type=int, default=100, help="Maximum rows")
    p_al.add_argument("--ack", type=int, help="Acknowledge alert by ID")
    p_al.add_argument("--resolve", type=int, help="Resolve alert by ID")
    p_al.set_defaults(func=cmd_alerts)

    p_tl = sub.add_parser("timeline", help="Display unified chronological investigation timeline")
    p_tl.add_argument("--device", help="Filter by exact device fingerprint")
    p_tl.add_argument("--source", choices=("connection", "event_log", "alert"), help="Filter by source")
    p_tl.add_argument("--min-severity", choices=("info", "low", "medium", "high", "critical"), help="Minimum severity")
    p_tl.add_argument("--since", help="ISO timestamp lower bound")
    p_tl.add_argument("--until", help="ISO timestamp upper bound")
    p_tl.add_argument("--limit", type=int, default=100, help="Maximum rows")
    p_tl.add_argument("--desc", action="store_true", help="Sort newest first")
    p_tl.set_defaults(func=cmd_timeline)

    p_rep = sub.add_parser("report", help="Generate forensic report (html, json, csv, md)")
    p_rep.add_argument("--format", "-f", choices=REPORT_FORMATS, default="html", help="Output format")
    p_rep.add_argument("--output", "-o", default="reports/usb_report.html", help="Output file path")
    p_rep.add_argument("--csv-mode", choices=("devices", "timeline"), default="devices", help="CSV export mode")
    p_rep.add_argument("--timeline-limit", type=int, default=300, help="Max timeline entries in report")
    p_rep.set_defaults(func=cmd_report)

    p_stats = sub.add_parser("stats", help="Show investigation summary statistics")
    p_stats.add_argument("--json", action="store_true", help="Output JSON")
    p_stats.set_defaults(func=cmd_stats)

    p_exp = sub.add_parser("export-sample", help="Export built-in sample collector JSON to a file")
    p_exp.add_argument("--output", "-o", default="samples/sample_collection.json", help="Destination path")
    p_exp.set_defaults(func=cmd_export_sample)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
