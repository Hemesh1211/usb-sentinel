"""Windows Event Log normalization, forensic interpretation, and device correlation."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from .models import EventLogRecord, USBDevice

# Mapping of (EventID) -> (category, action, severity)
EVENT_ID_CATALOG: Dict[int, Tuple[str, str, str]] = {
    # DriverFrameworks-UserMode/Operational
    2003: ("DriverFrameworks", "UMDF Host Created (Arrival)", "info"),
    2004: ("DriverFrameworks", "UMDF Driver Loaded", "info"),
    2005: ("DriverFrameworks", "UMDF Driver Load Failed", "medium"),
    2006: ("DriverFrameworks", "UMDF Host Terminated", "info"),
    2010: ("DriverFrameworks", "UMDF Device Driver Started", "info"),
    2100: ("DriverFrameworks", "Device Arrival (PnP Transition)", "low"),
    2101: ("DriverFrameworks", "Device Configured / Ready", "info"),
    2102: ("DriverFrameworks", "Device Removal Initiated", "info"),
    2105: ("DriverFrameworks", "Device Surprise Removal / Power Transition", "low"),
    2106: ("DriverFrameworks", "Device PnP Power State Change", "info"),
    10000: ("DriverFrameworks", "Driver Package Install Requested", "info"),
    10001: ("DriverFrameworks", "Driver Package Installed", "low"),
    10002: ("DriverFrameworks", "Driver Package Update", "info"),
    # Kernel-PnP/Configuration
    400: ("Kernel-PnP", "Device Configured", "info"),
    401: ("Kernel-PnP", "Device Configuration Failed", "medium"),
    410: ("Kernel-PnP", "Device Started", "low"),
    411: ("Kernel-PnP", "Device Start Problem", "medium"),
    420: ("Kernel-PnP", "Device Deleted / Removed", "info"),
    430: ("Kernel-PnP", "Device Requires Further Installation", "low"),
    440: ("Kernel-PnP", "Device Migrated", "info"),
    441: ("Kernel-PnP", "Device Migration Partial / Ambiguous", "medium"),
    442: ("Kernel-PnP", "Device Settings Not Migrated", "medium"),
    # Kernel-PnP/Device Management
    1000: ("Kernel-PnP", "Device Interface Added", "info"),
    1001: ("Kernel-PnP", "Device Interface Removed", "info"),
    1002: ("Kernel-PnP", "Device Query Remove", "info"),
    1010: ("Kernel-PnP", "Device Removed", "info"),
    1011: ("Kernel-PnP", "Device Surprise Removed", "low"),
    # Partition/Diagnostic
    1006: ("Partition/Diagnostic", "Disk Connected (Metadata Logged)", "low"),
    # System (UserPnp)
    20001: ("UserPnp", "Driver Installation Completed", "low"),
    20003: ("UserPnp", "Driver Service Added", "info"),
    # System (Disk / NTFS)
    11: ("Disk I/O", "Controller / Media Error", "medium"),
    51: ("Disk I/O", "Paging I/O Error (Possible Unsafe Removal)", "medium"),
    98: ("NTFS Volume", "Volume Mounted / Health Status", "info"),
    140: ("NTFS Volume", "Delayed Write Failed (Unsafe Removal)", "medium"),
    153: ("Disk I/O", "Disk I/O Operation Retried", "low"),
    # Security (Audit PNP Activity)
    6416: ("Security Audit", "External Device Recognized by System", "low"),
}

_VID_PID_RE = re.compile(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", re.IGNORECASE)
_INSTANCE_HINT_RE = re.compile(
    r"((?:USB|USBSTOR|HID|SWD\\WPDBUSENUM)\\[A-Z0-9_&#&.\-]+\\[A-Z0-9_&#&.\-]+)",
    re.IGNORECASE,
)


def _extract_iso_timestamp(value: Any) -> str:
    # Avoid circular imports cleanly
    from .parser import normalize_timestamp

    return normalize_timestamp(value) or ""


def _build_event_uid(
    log_name: str,
    provider: str,
    event_id: int,
    record_id: Optional[int],
    timestamp: str,
    computer_name: str,
    instance_id: str,
) -> str:
    if record_id is not None and record_id > 0:
        raw = f"{computer_name}|{log_name}|{record_id}|{event_id}"
    else:
        raw = f"{computer_name}|{log_name}|{provider}|{event_id}|{timestamp}|{instance_id}"
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:20]


def _format_capacity(raw_bytes: Any) -> Optional[str]:
    try:
        size = int(str(raw_bytes).strip())
        if size <= 0:
            return None
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024.0:
                return f"{size:.1f} {unit}" if unit != "B" else f"{size} B"
            size /= 1024.0  # type: ignore[assignment]
        return f"{size:.1f} PB"
    except (ValueError, TypeError):
        return None


def _summarize_event_data(event_id: int, data: Dict[str, Any], message: str) -> str:
    parts: List[str] = []
    if event_id == 1006:
        vendor = str(data.get("Manufacturer") or data.get("VendorId") or "").strip()
        model = str(data.get("Model") or data.get("ProductId") or "").strip()
        serial = str(data.get("SerialNumber") or "").strip()
        cap = _format_capacity(data.get("Capacity"))
        if vendor or model:
            parts.append(f"Disk: {' '.join(x for x in (vendor, model) if x)}")
        if serial:
            parts.append(f"Serial: {serial}")
        if cap:
            parts.append(f"Capacity: {cap}")
    elif event_id == 6416:
        desc = str(data.get("DeviceDescription") or "").strip()
        cls = str(data.get("ClassName") or "").strip()
        subj = str(data.get("SubjectUserName") or "").strip()
        if desc:
            parts.append(f"Device: {desc}")
        if cls:
            parts.append(f"Class: {cls}")
        if subj:
            parts.append(f"User: {subj}")
    elif event_id in (20001, 20003):
        drv = str(data.get("DriverName") or data.get("ServiceName") or "").strip()
        status = str(data.get("AddServiceStatus") or data.get("ErrorCode") or "").strip()
        if drv:
            parts.append(f"Driver/Service: {drv}")
        if status and status != "0":
            parts.append(f"Status: {status}")
    else:
        for key in ("DriverName", "DeviceName", "DeviceDescription", "Problem", "Status"):
            val = str(data.get(key) or "").strip()
            if val:
                parts.append(f"{key}: {val}")

    if parts:
        return " | ".join(parts)
    first_line = (message or "").strip().splitlines()[0] if (message or "").strip() else ""
    return first_line[:220]


def normalize_event_log(raw: Dict[str, Any], default_computer: str = "UNKNOWN-HOST") -> Optional[EventLogRecord]:
    """Normalize a raw event log dictionary from PowerShell or JSON import."""
    try:
        event_id = int(raw.get("event_id", 0))
    except (ValueError, TypeError):
        return None
    if event_id <= 0:
        return None

    log_name = str(raw.get("log_name") or "Unknown").strip()
    provider = str(raw.get("provider") or "Unknown").strip()
    computer_name = str(raw.get("computer_name") or default_computer).strip()
    timestamp = _extract_iso_timestamp(raw.get("timestamp"))
    message = str(raw.get("message") or "").strip()
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}

    record_id_raw = raw.get("record_id")
    try:
        record_id = int(record_id_raw) if record_id_raw is not None and str(record_id_raw).strip() != "" else None
    except (ValueError, TypeError):
        record_id = None

    instance_id = str(raw.get("instance_id") or "").strip()
    if not instance_id:
        for key in ("DeviceInstanceId", "DeviceId", "InstanceId", "deviceId", "instanceId"):
            val = str(data.get(key) or "").strip()
            if val:
                instance_id = val
                break
    if not instance_id and message:
        m = _INSTANCE_HINT_RE.search(message)
        if m:
            instance_id = m.group(1)

    category, action, base_severity = EVENT_ID_CATALOG.get(
        event_id,
        ("Other USB Event", f"Windows Event {event_id}", "info"),
    )

    level = str(raw.get("level") or "Information").strip()
    level_lower = level.lower()
    severity = base_severity
    if level_lower in ("critical", "error") and severity in ("info", "low"):
        severity = "medium"
    elif level_lower == "warning" and severity == "info":
        severity = "low"

    # Special case: Partition/Diagnostic 1006 with non-USB bus (e.g. NVMe/SATA) — keep only USB/unknown
    if event_id == 1006:
        bus_type = str(data.get("BusType") or "").strip()
        # Windows STORAGE_BUS_TYPE: 7 = USB
        if bus_type and bus_type not in ("7", "USB", "usb"):
            hay = f"{instance_id} {message} {data.get('Manufacturer', '')} {data.get('Model', '')}".upper()
            if "USB" not in hay:
                return None

    uid = _build_event_uid(log_name, provider, event_id, record_id, timestamp, computer_name, instance_id)
    summary = _summarize_event_data(event_id, data, message)

    return EventLogRecord(
        event_uid=uid,
        log_name=log_name,
        provider=provider,
        event_id=event_id,
        record_id=record_id,
        level=level,
        timestamp=timestamp,
        computer_name=computer_name,
        category=category,
        action=action,
        severity=severity,
        message=message,
        instance_id=instance_id or None,
        parsed_summary=summary,
        data=data,
    )


def correlate_event_logs(events: List[EventLogRecord], devices: List[USBDevice]) -> int:
    """Link normalized Event Log records to observed USBDevice fingerprints.

    Returns the number of correlated event records.
    """
    if not events or not devices:
        return 0

    by_instance: Dict[str, str] = {}
    by_serial: Dict[str, str] = {}
    by_vid_pid: Dict[Tuple[str, str], List[str]] = {}

    for dev in devices:
        if dev.instance_id:
            by_instance[dev.instance_id.upper()] = dev.fingerprint
        for alt_id in dev.raw_metadata.get("alt_instance_ids") or []:
            if alt_id:
                by_instance[str(alt_id).upper()] = dev.fingerprint
        if dev.serial_number and not dev.serial_is_windows_generated and len(dev.serial_number) >= 4:
            by_serial[dev.serial_number.upper()] = dev.fingerprint
        if dev.vid and dev.pid:
            by_vid_pid.setdefault((dev.vid.upper(), dev.pid.upper()), []).append(dev.fingerprint)

    matched_count = 0
    for evt in events:
        if evt.device_fingerprint:
            matched_count += 1
            continue

        # 1. Exact or prefix match on InstanceId
        if evt.instance_id:
            inst_upper = evt.instance_id.upper()
            if inst_upper in by_instance:
                evt.device_fingerprint = by_instance[inst_upper]
                matched_count += 1
                continue
            for known_inst, fp in by_instance.items():
                if known_inst in inst_upper or inst_upper in known_inst:
                    evt.device_fingerprint = fp
                    matched_count += 1
                    break
            if evt.device_fingerprint:
                continue

        # 2. Match hardware serial number (from EventData SerialNumber or message)
        serial_candidate = str(evt.data.get("SerialNumber") or "").strip().upper()
        if serial_candidate and serial_candidate in by_serial:
            evt.device_fingerprint = by_serial[serial_candidate]
            matched_count += 1
            continue

        haystack = f"{evt.instance_id or ''} {evt.message}".upper()
        for serial_val, fp in by_serial.items():
            if serial_val in haystack:
                evt.device_fingerprint = fp
                matched_count += 1
                break
        if evt.device_fingerprint:
            continue

        # 3. Match unique VID:PID pair
        vp_match = _VID_PID_RE.search(haystack)
        if vp_match:
            key = (vp_match.group(1).upper(), vp_match.group(2).upper())
            candidates = by_vid_pid.get(key, [])
            if len(candidates) == 1:
                evt.device_fingerprint = candidates[0]
                matched_count += 1

    return matched_count
