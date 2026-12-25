"""Collectors for live Windows artifacts (via PowerShell), JSON imports, and demo data."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from .models import ParsedSnapshot
from .parser import parse_snapshot
from .sample_data import build_sample_payload


class CollectionError(RuntimeError):
    """Raised when live collection or payload loading fails."""


def _find_powershell() -> Optional[str]:
    for candidate in ("pwsh", "powershell", "powershell.exe"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def collect_live_windows(
    max_events_per_log: int = 500,
    lookback_days: int = 90,
    include_security_log: bool = False,
    script_path: Optional[Path] = None,
    timeout: int = 120,
) -> ParsedSnapshot:
    """Run scripts/collect_usb.ps1 on Windows and parse its JSON output."""
    if platform.system().lower() != "windows":
        raise CollectionError(
            "Live collection requires Windows with PowerShell. "
            "On Linux/macOS (or for offline analysis), use `import <snapshot.json>` or `demo`."
        )

    ps = _find_powershell()
    if not ps:
        raise CollectionError("Neither `powershell` nor `pwsh` was found on PATH.")

    collector_script = script_path or (Path(__file__).resolve().parent.parent / "scripts" / "collect_usb.ps1")
    if not collector_script.exists():
        raise CollectionError(f"Collector script not found: {collector_script}")

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out_path = Path(tmp.name)

    try:
        cmd = [
            ps,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(collector_script),
            "-OutputPath",
            str(out_path),
            "-MaxEventsPerLog",
            str(max_events_per_log),
            "-LookbackDays",
            str(lookback_days),
        ]
        if include_security_log:
            cmd.append("-IncludeSecurityLog")

        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if completed.returncode != 0:
            err_detail = (completed.stderr or completed.stdout or "Unknown PowerShell error").strip()
            raise CollectionError(f"PowerShell collector failed (exit {completed.returncode}): {err_detail}")

        if not out_path.exists() or out_path.stat().st_size == 0:
            raise CollectionError("PowerShell collector produced an empty snapshot file.")

        payload = load_json_file(out_path)
        return parse_snapshot(payload, source_mode="live")
    except subprocess.TimeoutExpired as exc:
        raise CollectionError(f"PowerShell collector timed out after {timeout}s.") from exc
    finally:
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            pass


def load_json_file(path: str | Path) -> Dict[str, Any]:
    """Load a collector JSON file, tolerating UTF-8 BOM from Windows PowerShell 5.1."""
    file_path = Path(path)
    if not file_path.exists():
        raise CollectionError(f"Snapshot file not found: {file_path}")
    try:
        raw_text = file_path.read_text(encoding="utf-8-sig")
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise CollectionError(f"Invalid JSON in {file_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CollectionError(f"Expected JSON object in {file_path}, got {type(data).__name__}.")
    return data


def import_snapshot_file(path: str | Path) -> ParsedSnapshot:
    """Import an exported collector JSON snapshot for offline forensic investigation."""
    payload = load_json_file(path)
    return parse_snapshot(payload, source_mode="import")


def load_demo_snapshot() -> ParsedSnapshot:
    """Load the built-in realistic forensic investigation demo dataset."""
    payload = build_sample_payload()
    return parse_snapshot(payload, source_mode="demo")
