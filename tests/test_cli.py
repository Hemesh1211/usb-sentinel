"""End-to-end CLI tests including BOM-safe JSON import and mocked live Windows scan."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from usb_sentinel import cli
from usb_sentinel.collector import collect_live_windows
from usb_sentinel.sample_data import build_sample_payload


def test_cli_full_demo_workflow(tmp_path, capsys):
    db_path = str(tmp_path / "sentinel.db")
    html_out = str(tmp_path / "report.html")
    json_out = str(tmp_path / "report.json")
    csv_out = str(tmp_path / "report.csv")
    md_out = str(tmp_path / "report.md")

    assert cli.main(["--db", db_path, "demo", "--reset"]) == 0
    assert cli.main(["--db", db_path, "devices"]) == 0
    assert cli.main(["--db", db_path, "device", "4C530001231029118274"]) == 0
    assert cli.main(["--db", db_path, "events", "--event-id", "1006"]) == 0
    assert cli.main(["--db", db_path, "alerts", "--status", "open"]) == 0
    assert cli.main(["--db", db_path, "timeline", "--min-severity", "low"]) == 0
    assert cli.main(["--db", db_path, "trust", "4C530001231029118274", "--note", "Approved"]) == 0
    assert cli.main(["--db", db_path, "flag", "TEENSY_HID_009", "--note", "Investigate"]) == 0
    assert cli.main(["--db", db_path, "stats", "--json"]) == 0
    stats_out = capsys.readouterr().out
    assert "total_devices" in stats_out

    assert cli.main(["--db", db_path, "report", "-f", "html", "-o", html_out]) == 0
    assert cli.main(["--db", db_path, "report", "-f", "json", "-o", json_out]) == 0
    assert cli.main(["--db", db_path, "report", "-f", "csv", "-o", csv_out]) == 0
    assert cli.main(["--db", db_path, "report", "-f", "md", "-o", md_out]) == 0

    for p in (html_out, json_out, csv_out, md_out):
        assert Path(p).exists() and Path(p).stat().st_size > 100


def test_cli_import_utf8_bom_snapshot(tmp_path):
    snap_path = tmp_path / "ps51_bom.json"
    # Simulate Windows PowerShell 5.1 UTF-8 with BOM output
    snap_path.write_bytes(b"\xef\xbb\xbf" + json.dumps(build_sample_payload()).encode("utf-8"))
    db_path = str(tmp_path / "import.db")
    assert cli.main(["--db", db_path, "import", str(snap_path)]) == 0


def test_collect_live_windows_mocked(tmp_path):
    payload = build_sample_payload()

    def fake_run(cmd, capture_output, text, timeout, check):
        out_idx = cmd.index("-OutputPath") + 1
        Path(cmd[out_idx]).write_text(json.dumps(payload), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with (
        patch("usb_sentinel.collector.platform.system", return_value="Windows"),
        patch("usb_sentinel.collector._find_powershell", return_value="powershell.exe"),
        patch("usb_sentinel.collector.subprocess.run", side_effect=fake_run),
    ):
        snap = collect_live_windows(include_security_log=True)
        assert snap.metadata.source_mode == "live"
        assert len(snap.devices) >= 8
