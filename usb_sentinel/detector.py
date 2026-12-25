"""Risk scoring, unknown device detection, alert generation, and Windows toast notifications."""

from __future__ import annotations

import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from .classifier import _has_usb_class, is_programmable_hid_vid
from .database import SentinelDB
from .models import AlertRecord, EventLogRecord, USBDevice
from .parser import utc_now_iso

NotifierFn = Callable[[str, str], bool]


def _score_to_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _is_off_hours_utc(timestamp: Optional[str]) -> bool:
    """Flag activity between 22:00 and 05:59 UTC as an informational forensic indicator."""
    if not timestamp:
        return False
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).astimezone(timezone.utc)
        return dt.hour >= 22 or dt.hour < 6
    except ValueError:
        return False


def evaluate_device_risk(
    device: USBDevice,
    correlated_events: Optional[List[EventLogRecord]] = None,
) -> Tuple[int, str, List[str]]:
    """Compute an explainable risk score (0-100), risk level, and reason list."""
    score = 0
    reasons: List[str] = []
    events = correlated_events or []

    # Built-in system Root Hubs are expected infrastructure unless explicitly flagged
    if device.category == "Bus / Hub" and device.subcategory == "Root Hub" and device.trust_status != "flagged":
        return 0, "low", ["Built-in USB Root Hub controller"]

    # Analyst explicit flag takes highest priority
    if device.trust_status == "flagged":
        score += 55
        reasons.append("Explicitly flagged by analyst")

    # Trust baseline evaluation
    if device.trust_status == "unknown":
        score += 25
        reasons.append("Device not in trusted/known baseline")
    elif device.trust_status == "trusted":
        # Still inspect security anomalies even on trusted devices (e.g., spoofed VID/PID)
        pass

    # Category-specific exposure
    if device.category == "Mass Storage":
        if device.trust_status != "trusted":
            score += 25
            reasons.append("Removable mass storage device (data exfiltration / malware vector)")
        if not device.serial_number or device.serial_is_windows_generated:
            score += 10
            reasons.append("Missing hardware serial number (Windows-generated instance ID)")

    # Programmable microcontroller / BadUSB-capable HID hardware
    if is_programmable_hid_vid(device.vid) and device.category in ("HID", "Composite", "Serial / Comm", "Unknown"):
        score += 30
        reasons.append(
            f"VID {device.vid} matches programmable USB/microcontroller hardware (verify physically)"
        )

    # Composite HID + Storage suspicion
    compat_text = " ".join(device.compatible_ids).upper()
    if device.is_composite and _has_usb_class(compat_text, "03") and _has_usb_class(compat_text, "08"):
        score += 25
        reasons.append("Composite device exposes both HID and Mass Storage interfaces")

    # Unidentified vendor on non-hub unknown device
    if not device.vendor_name and device.category not in ("Bus / Hub",):
        score += 10
        reasons.append("Unrecognized USB Vendor ID (not in local vendor registry)")

    # Windows Event Log error / security audit indicators
    has_driver_failure = any(e.event_id in (401, 411, 2005) for e in events)
    has_unsafe_removal = any(e.event_id in (51, 140) for e in events)
    has_security_audit = any(e.event_id == 6416 for e in events)

    if has_driver_failure:
        score += 15
        reasons.append("Windows Event Log records driver or device start failure")
    if has_unsafe_removal:
        score += 10
        reasons.append("Possible unsafe removal / delayed write error logged")
    if has_security_audit and device.trust_status == "unknown":
        score += 10
        reasons.append("External device flagged in Security Audit Log (Event ID 6416)")

    # Informational off-hours indicator for unknown/flagged storage or programmable HID
    if device.trust_status in ("unknown", "flagged") and (
        device.category == "Mass Storage" or is_programmable_hid_vid(device.vid)
    ):
        if _is_off_hours_utc(device.last_connected):
            score += 10
            reasons.append("Observed connecting during off-hours window (22:00-05:59 UTC)")

    # Trusted devices without severe anomalies stay Low unless flagged or programmable HID
    if device.trust_status == "trusted" and not reasons:
        reasons.append("Trusted baseline device")

    score = max(0, min(100, score))
    return score, _score_to_level(score), reasons


def _find_powershell() -> Optional[str]:
    for candidate in ("pwsh", "powershell", "powershell.exe"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def send_windows_toast(title: str, message: str) -> bool:
    """Invoke scripts/notify_toast.ps1 on Windows. Returns False gracefully elsewhere."""
    if platform.system().lower() != "windows":
        return False
    ps = _find_powershell()
    if not ps:
        return False
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "notify_toast.ps1"
    if not script_path.exists():
        return False
    try:
        completed = subprocess.run(
            [
                ps,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-Title",
                title,
                "-Message",
                message,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def analyze_and_alert(
    db: SentinelDB,
    devices: List[USBDevice],
    new_fingerprints: set[str],
    notify: bool = False,
    notifier: Optional[NotifierFn] = None,
) -> List[AlertRecord]:
    """Score all supplied devices and create deduplicated forensic/security alerts."""
    created_alerts: List[AlertRecord] = []
    notify_fn = notifier or send_windows_toast
    now = utc_now_iso()

    for dev in devices:
        dev_events = db.list_event_logs(device_fingerprint=dev.fingerprint, limit=200)
        score, level, reasons = evaluate_device_risk(dev, dev_events)
        dev.risk_score = score
        dev.risk_level = level
        dev.risk_reasons = reasons
        db.update_device_risk(dev.fingerprint, score, level, reasons)

        # Skip alerting on built-in root hubs unless explicitly flagged
        if dev.category == "Bus / Hub" and dev.subcategory == "Root Hub" and dev.trust_status != "flagged":
            continue

        candidates: List[Tuple[str, str, str, str]] = []
        vid_pid = f"{dev.vid}:{dev.pid}" if dev.vid and dev.pid else "N/A"
        serial_display = dev.serial_number or "none"

        # 1. Flagged device
        if dev.trust_status == "flagged":
            candidates.append(
                (
                    "flagged_device",
                    "critical" if dev.category == "Mass Storage" or is_programmable_hid_vid(dev.vid) else "high",
                    f"Flagged USB device observed: {dev.friendly_name}",
                    f"Flagged device {dev.friendly_name} (VID:PID {vid_pid}, Serial: {serial_display}) "
                    f"was observed. Status: {dev.status}.",
                )
            )
        # 2. Unknown device (brand-new or not yet reviewed)
        elif dev.trust_status == "unknown":
            severity = "high" if (dev.category == "Mass Storage" or is_programmable_hid_vid(dev.vid)) else "medium"
            if score >= 75:
                severity = "critical"
            prefix = "New unknown" if dev.fingerprint in new_fingerprints else "Unreviewed unknown"
            candidates.append(
                (
                    "unknown_device",
                    severity,
                    f"{prefix} USB device: {dev.friendly_name}",
                    f"{prefix} {dev.category} device '{dev.friendly_name}' (VID:PID {vid_pid}, "
                    f"Serial: {serial_display}, Risk: {score}/100 {level.upper()}). "
                    f"Reasons: {'; '.join(reasons[:3])}.",
                )
            )

        # 3. Programmable HID / composite anomaly (even if marked known)
        if is_programmable_hid_vid(dev.vid) and dev.category in ("HID", "Composite", "Serial / Comm"):
            if dev.trust_status != "trusted":
                candidates.append(
                    (
                        "programmable_hid",
                        "high",
                        f"Programmable USB/HID hardware detected: {dev.friendly_name}",
                        f"Device '{dev.friendly_name}' uses VID {dev.vid}, which is commonly associated with "
                        "programmable microcontrollers or USB gadget/keystroke-injection devices.",
                    )
                )

        # 4. Composite HID + Mass Storage
        compat_text = " ".join(dev.compatible_ids).upper()
        if (
            dev.trust_status != "trusted"
            and dev.is_composite
            and _has_usb_class(compat_text, "03")
            and _has_usb_class(compat_text, "08")
        ):
            candidates.append(
                (
                    "suspicious_composite",
                    "high",
                    f"Composite HID+Storage device: {dev.friendly_name}",
                    f"Device '{dev.friendly_name}' exposes both Human Interface (HID) and Mass Storage classes.",
                )
            )

        # 5. Driver installation / start failure
        fail_events = [e for e in dev_events if e.event_id in (401, 411, 2005)]
        if fail_events:
            latest = fail_events[0]
            candidates.append(
                (
                    "driver_error",
                    "medium",
                    f"USB driver/start failure: {dev.friendly_name}",
                    f"Windows Event ID {latest.event_id} logged failure for '{dev.friendly_name}': "
                    f"{latest.parsed_summary or latest.action}",
                )
            )

        for alert_type, severity, title, message in candidates:
            if db.has_open_alert(dev.fingerprint, alert_type):
                continue
            alert = AlertRecord(
                alert_type=alert_type,
                severity=severity,
                title=title,
                message=message,
                device_fingerprint=dev.fingerprint,
                status="open",
                notified=False,
                created_at=now,
                updated_at=now,
                metadata={"risk_score": score, "risk_level": level, "vid_pid": vid_pid},
            )
            alert_id = db.add_alert(alert)
            alert.alert_id = alert_id
            if notify and severity in ("medium", "high", "critical"):
                sent = bool(notify_fn(title, message))
                if sent:
                    db.mark_alert_notified(alert_id)
                    alert.notified = True
            created_alerts.append(alert)

    return created_alerts
