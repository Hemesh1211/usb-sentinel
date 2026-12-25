"""Tests for HTML, JSON, CSV, and Markdown report generation and security escaping."""

from __future__ import annotations

import json

from usb_sentinel.cli import ingest_snapshot
from usb_sentinel.collector import load_demo_snapshot
from usb_sentinel.database import SentinelDB
from usb_sentinel.models import USBDevice
from usb_sentinel.reporter import (
    _csv_safe,
    render_csv_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
    write_report,
)


def test_csv_formula_neutralization():
    assert _csv_safe("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0"
    assert _csv_safe("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert _csv_safe("@IMPORTXML()") == "'@IMPORTXML()"
    assert _csv_safe("-1+1") == "'-1+1"
    assert _csv_safe("-42") == "-42"
    assert _csv_safe("SanDisk Ultra") == "SanDisk Ultra"


def test_html_report_escapes_xss(tmp_path):
    with SentinelDB(tmp_path / "xss.db") as db:
        evil = USBDevice(
            fingerprint="USB:DEAD:BEEF:XSS",
            instance_id=r"USB\VID_DEAD&PID_BEEF\XSS",
            friendly_name="<script>alert('xss')</script>",
            notes="=HYPERLINK('http://evil.example','click')",
            category="Mass Storage",
        )
        db.upsert_device(evil)
        html_out = render_html_report(db)
        assert "<script>alert('xss')</script>" not in html_out
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out

        csv_out = render_csv_report(db, mode="devices")
        assert "'=HYPERLINK" in csv_out


def test_all_report_formats_generate_valid_outputs(tmp_path):
    with SentinelDB(tmp_path / "rep.db") as db:
        ingest_snapshot(db, load_demo_snapshot())
        json_text = render_json_report(db)
        parsed = json.loads(json_text)
        assert parsed["stats"]["total_devices"] >= 8
        assert len(parsed["event_logs"]) >= 10

        md_text = render_markdown_report(db)
        assert "# USB Sentinel" in md_text
        assert "## Device Inventory" in md_text

        html_path = write_report(db, tmp_path / "out.html", fmt="html")
        assert html_path.exists()
        assert "USB Sentinel" in html_path.read_text(encoding="utf-8")

        csv_path = write_report(db, tmp_path / "tl.csv", fmt="csv", csv_mode="timeline")
        assert csv_path.exists()
        assert "Timestamp (UTC)" in csv_path.read_text(encoding="utf-8")
