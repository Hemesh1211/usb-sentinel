"""USB identifier parsing, timestamp normalization, and collector payload parsing."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .classifier import classify_device, lookup_vendor
from .models import ConnectionEvent, EventLogRecord, HostMetadata, ParsedSnapshot, USBDevice

_VID_RE = re.compile(r"VID_([0-9A-F]{4})", re.IGNORECASE)
_PID_RE = re.compile(r"PID_([0-9A-F]{4})", re.IGNORECASE)
_REV_RE = re.compile(r"REV_([0-9A-F]{4})", re.IGNORECASE)
_MI_RE = re.compile(r"MI_([0-9A-F]{2})", re.IGNORECASE)
_GUID_RE = re.compile(r"\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}", re.IGNORECASE)
_USBSTOR_ID_RE = re.compile(
    r"USBSTOR\\(?P<devtype>[^\\]+)&VEN_(?P<ven>[^&\\]*)&PROD_(?P<prod>[^&\\]*)(?:&REV_(?P<rev>[^\\]*))?\\(?P<serial>[^\\]+)",
    re.IGNORECASE,
)
_USBSTOR_KEY_RE = re.compile(
    r"(?P<devtype>[^&]+)&VEN_(?P<ven>[^&]*)&PROD_(?P<prod>[^&]*)(?:&REV_(?P<rev>.*))?",
    re.IGNORECASE,
)
_MOUNT_USBSTOR_RE = re.compile(r"USBSTOR#([^#]+)#([^#]+)#", re.IGNORECASE)
_INF_PREFIX_RE = re.compile(r"^@[^;]+;")


def clean_inf_string(value: Optional[str]) -> str:
    """Strip Windows INF localization prefixes like '@usbstor.inf,%generic%;USB Mass Storage'."""
    if not value:
        return ""
    text = str(value).strip()
    if text.startswith("@") and ";" in text:
        text = _INF_PREFIX_RE.sub("", text).strip()
    return text


def normalize_timestamp(value: Any) -> Optional[str]:
    """Parse common Windows/ISO timestamps into ISO 8601 UTC string (seconds precision)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    text = str(value).strip()
    if not text:
        return None

    # Handle .NET / PowerShell 7-digit fractional seconds and Z suffix
    candidate = text.replace("Z", "+00:00")
    match_frac = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", candidate)
    if match_frac:
        base, frac, tz_part = match_frac.groups()
        frac_padded = (frac[:6]).ljust(6, "0")
        candidate = f"{base}.{frac_padded}{tz_part}"

    # Handle Microsoft /Date(1700000000000)/ JSON format
    ms_match = re.match(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$", text)
    if ms_match:
        epoch_ms = int(ms_match.group(1))
        dt = datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue

    return None


def utc_now_iso() -> str:
    """Return current UTC time in ISO 8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_windows_generated_serial(serial: Optional[str]) -> bool:
    """Return True if the serial looks like a Windows-synthesized instance ID.

    Per Windows USB forensic conventions, when a USB device omits a hardware
    serial descriptor, Windows generates an ID whose second character is '&'
    (for example: '7&1a2b3c4d&0&0000' or '6&2b8f91aa&0').
    """
    if not serial:
        return False
    cleaned = serial.strip()
    return len(cleaned) >= 2 and cleaned[1] == "&"


def parse_instance_id(instance_id: str) -> Dict[str, Optional[str]]:
    """Extract VID, PID, REV, MI, USBSTOR metadata, and serial from a Windows InstanceId."""
    raw = (instance_id or "").strip()
    result: Dict[str, Optional[str]] = {
        "vid": None,
        "pid": None,
        "revision": None,
        "interface": None,
        "serial_number": None,
        "vendor_hint": None,
        "product_hint": None,
    }
    if not raw:
        return result

    vid_match = _VID_RE.search(raw)
    pid_match = _PID_RE.search(raw)
    rev_match = _REV_RE.search(raw)
    mi_match = _MI_RE.search(raw)

    if vid_match:
        result["vid"] = vid_match.group(1).upper()
    if pid_match:
        result["pid"] = pid_match.group(1).upper()
    if rev_match:
        result["revision"] = rev_match.group(1).upper()
    if mi_match:
        result["interface"] = mi_match.group(1).upper()

    usbstor_match = _USBSTOR_ID_RE.search(raw)
    if usbstor_match:
        result["vendor_hint"] = usbstor_match.group("ven").replace("_", " ").strip() or None
        result["product_hint"] = usbstor_match.group("prod").replace("_", " ").strip() or None
        if usbstor_match.group("rev"):
            result["revision"] = usbstor_match.group("rev").strip() or result["revision"]
        serial = usbstor_match.group("serial").strip()
        # Strip trailing '&0' LUN suffix commonly appended to USBSTOR serial keys
        if "&" in serial and not is_windows_generated_serial(serial):
            serial = serial.split("&", 1)[0]
        result["serial_number"] = serial or None
        return result

    # Standard USB\VID_xxxx&PID_yyyy\<serial_or_instance>
    parts = raw.split("\\")
    if len(parts) >= 3 and parts[0].upper() in ("USB", "HID", "USBSTOR"):
        candidate_serial = parts[2].strip()
        if candidate_serial and candidate_serial.upper() != "ROOT_HUB30":
            result["serial_number"] = candidate_serial

    return result


def parse_usbstor_device_key(device_key: str) -> Dict[str, Optional[str]]:
    """Parse a USBSTOR device subkey like 'Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00'."""
    match = _USBSTOR_KEY_RE.match((device_key or "").strip())
    if not match:
        return {"device_type": None, "vendor_hint": None, "product_hint": None, "revision": None}
    return {
        "device_type": match.group("devtype").strip() or None,
        "vendor_hint": match.group("ven").replace("_", " ").strip() or None,
        "product_hint": match.group("prod").replace("_", " ").strip() or None,
        "revision": (match.group("rev") or "").strip() or None,
    }


def extract_guid(value: Optional[str]) -> Optional[str]:
    """Extract a normalized uppercase GUID including braces if present."""
    if not value:
        return None
    match = _GUID_RE.search(str(value))
    return match.group(0).upper() if match else None


def normalize_mount_point(mount_point: str) -> str:
    """Convert '\\DosDevices\\E:' into 'E:' or preserve volume GUIDs."""
    text = (mount_point or "").strip()
    if text.lower().startswith("\\dosdevices\\"):
        return text[len("\\dosdevices\\"):].upper()
    return text


def build_fingerprint(
    instance_id: str,
    vid: Optional[str] = None,
    pid: Optional[str] = None,
    serial_number: Optional[str] = None,
    serial_is_generated: bool = False,
    container_id: Optional[str] = None,
    friendly_name: Optional[str] = None,
) -> str:
    """Compute a stable, deterministic device fingerprint for tracking & baseline matching."""
    if vid and pid and serial_number and not serial_is_generated:
        return f"USB:{vid.upper()}:{pid.upper()}:{serial_number.upper()}"

    if instance_id.upper().startswith("USBSTOR\\") and serial_number and not serial_is_generated:
        return f"USBSTOR:{serial_number.upper()}"

    if container_id and vid and pid:
        return f"USB:{vid.upper()}:{pid.upper()}:{container_id.upper()}"

    if instance_id:
        norm = re.sub(r"\s+", "", instance_id.upper())
        digest = hashlib.sha1(norm.encode("utf-8", errors="ignore")).hexdigest()[:12].upper()
        if vid and pid:
            return f"USB:{vid.upper()}:{pid.upper()}:INST-{digest}"
        return f"DEV:{digest}"

    fallback = f"{vid or '0000'}:{pid or '0000'}:{friendly_name or 'UNKNOWN'}"
    digest = hashlib.sha1(fallback.encode("utf-8", errors="ignore")).hexdigest()[:12].upper()
    return f"DEV:{digest}"


def _as_list(val: Any) -> List[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if x is not None and str(x).strip()]
    if isinstance(val, str):
        return [val.strip()] if val.strip() else []
    return [str(val).strip()]


def _merge_unique(existing: List[str], additions: List[str]) -> List[str]:
    seen = {x.lower() for x in existing}
    merged = list(existing)
    for item in additions:
        cleaned = item.strip()
        if cleaned and cleaned.lower() not in seen:
            merged.append(cleaned)
            seen.add(cleaned.lower())
    return merged


def _min_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if a and b:
        return a if a <= b else b
    return a or b


def _max_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if a and b:
        return a if a >= b else b
    return a or b


def _normalize_entry_to_device(
    entry: Dict[str, Any],
    source_label: str,
    collected_at: str,
) -> Optional[USBDevice]:
    instance_id = str(entry.get("instance_id") or "").strip()
    if not instance_id:
        return None

    # Skip root hubs noise only if explicitly empty VID/PID? Keep root hubs for completeness but classify cleanly.
    parsed = parse_instance_id(instance_id)

    hw_ids = _as_list(entry.get("hardware_ids"))
    compat_ids = _as_list(entry.get("compatible_ids"))

    # Fall back to HardwareIDs for VID/PID/REV if InstanceId lacked them (e.g., USBSTOR parent/HID)
    vid = parsed["vid"]
    pid = parsed["pid"]
    revision = parsed["revision"]
    interface = parsed["interface"]

    for hw in hw_ids:
        if not vid:
            m = _VID_RE.search(hw)
            if m:
                vid = m.group(1).upper()
        if not pid:
            m = _PID_RE.search(hw)
            if m:
                pid = m.group(1).upper()
        if not revision:
            m = _REV_RE.search(hw)
            if m:
                revision = m.group(1).upper()
        if not interface:
            m = _MI_RE.search(hw)
            if m:
                interface = m.group(1).upper()

    serial_raw = parsed["serial_number"]
    if not serial_raw and entry.get("serial_key"):
        sk = str(entry["serial_key"]).strip()
        if sk and not is_windows_generated_serial(sk):
            serial_raw = sk.split("&", 1)[0]
        elif sk:
            serial_raw = sk

    if source_label == "usbstor_registry" and entry.get("device_key"):
        key_meta = parse_usbstor_device_key(str(entry["device_key"]))
        parsed["vendor_hint"] = parsed["vendor_hint"] or key_meta["vendor_hint"]
        parsed["product_hint"] = parsed["product_hint"] or key_meta["product_hint"]
        revision = revision or key_meta["revision"]

    serial_generated = is_windows_generated_serial(serial_raw)
    container_id = extract_guid(entry.get("container_id"))

    friendly_name = (
        clean_inf_string(entry.get("friendly_name"))
        or clean_inf_string(entry.get("bus_description"))
        or clean_inf_string(entry.get("description"))
        or clean_inf_string(entry.get("device_desc"))
        or ""
    )
    if not friendly_name:
        if parsed["vendor_hint"] or parsed["product_hint"]:
            friendly_name = " ".join(x for x in (parsed["vendor_hint"], parsed["product_hint"]) if x)
        elif vid and pid:
            friendly_name = f"USB Device ({vid}:{pid})"
        else:
            friendly_name = instance_id

    manufacturer = (
        clean_inf_string(entry.get("manufacturer"))
        or parsed["vendor_hint"]
        or None
    )
    vendor_name = lookup_vendor(vid) or parsed["vendor_hint"] or manufacturer

    first_install = normalize_timestamp(entry.get("first_install"))
    install_date = normalize_timestamp(entry.get("install_date"))
    last_arrival = normalize_timestamp(entry.get("last_arrival"))
    last_removal = normalize_timestamp(entry.get("last_removal"))

    first_seen = _min_iso(first_install, install_date)
    first_seen = _min_iso(first_seen, last_arrival) or collected_at

    is_present = bool(entry.get("present", False))
    status = str(entry.get("status") or ("OK" if is_present else "Disconnected")).strip()

    is_composite = (
        interface is not None
        or any("USB\\COMPOSITE" in c.upper() for c in compat_ids)
        or "composite" in friendly_name.lower()
        or str(entry.get("service") or "").lower() == "usbccgp"
    )

    fingerprint = build_fingerprint(
        instance_id=instance_id,
        vid=vid,
        pid=pid,
        serial_number=serial_raw,
        serial_is_generated=serial_generated,
        container_id=container_id,
        friendly_name=friendly_name,
    )

    device = USBDevice(
        fingerprint=fingerprint,
        instance_id=instance_id,
        vid=vid,
        pid=pid,
        revision=revision,
        interface=interface,
        serial_number=serial_raw,
        serial_is_windows_generated=serial_generated,
        vendor_name=vendor_name,
        friendly_name=friendly_name,
        description=clean_inf_string(entry.get("description") or entry.get("device_desc")) or None,
        bus_description=clean_inf_string(entry.get("bus_description")) or None,
        manufacturer=manufacturer,
        device_class=str(entry.get("device_class") or "").strip() or None,
        class_guid=extract_guid(entry.get("class_guid")),
        service=str(entry.get("service") or "").strip() or None,
        driver=str(entry.get("driver") or "").strip() or None,
        container_id=container_id,
        parent_id=str(entry.get("parent_id") or "").strip() or None,
        location_info=str(entry.get("location_info") or "").strip() or None,
        hardware_ids=hw_ids,
        compatible_ids=compat_ids,
        status=status,
        is_connected=is_present,
        is_composite=is_composite,
        sources=[source_label],
        first_seen=first_seen,
        last_connected=last_arrival or (collected_at if is_present else None),
        last_disconnected=last_removal,
        last_observed=collected_at,
        raw_metadata={
            k: v
            for k, v in (
                ("problem", entry.get("problem")),
                ("registry_key", entry.get("registry_key")),
                ("symbolic_name", entry.get("symbolic_name")),
                ("device_key", entry.get("device_key")),
            )
            if v not in (None, "")
        },
    )

    category, subcategory = classify_device(device)
    device.category = category
    device.subcategory = subcategory
    return device


def _merge_devices(base: USBDevice, incoming: USBDevice) -> USBDevice:
    """Merge duplicate observations of the same physical device from multiple artifacts."""
    if base.friendly_name.startswith("USB Device (") and not incoming.friendly_name.startswith("USB Device ("):
        base.friendly_name = incoming.friendly_name
    elif len(incoming.friendly_name) > len(base.friendly_name) and "USB Composite Device" in base.friendly_name:
        base.friendly_name = incoming.friendly_name
    elif base.category == "Mass Storage" and incoming.sources == ["usbstor_registry"] and incoming.friendly_name:
        base.friendly_name = incoming.friendly_name

    # Keep more specific instance ID (prefer USB\ over HID\ if both share same VID:PID:serial)
    alt_ids = list(base.raw_metadata.get("alt_instance_ids") or [])
    for candidate_id in [base.instance_id, incoming.instance_id, *(incoming.raw_metadata.get("alt_instance_ids") or [])]:
        if candidate_id and candidate_id not in alt_ids:
            alt_ids.append(candidate_id)
    if base.instance_id.upper().startswith("HID\\") and incoming.instance_id.upper().startswith("USB\\"):
        base.instance_id = incoming.instance_id
    base.raw_metadata["alt_instance_ids"] = [i for i in alt_ids if i != base.instance_id]

    base.vid = base.vid or incoming.vid
    base.pid = base.pid or incoming.pid
    base.revision = base.revision or incoming.revision
    base.interface = base.interface or incoming.interface

    if not base.serial_number or (base.serial_is_windows_generated and incoming.serial_number and not incoming.serial_is_windows_generated):
        base.serial_number = incoming.serial_number
        base.serial_is_windows_generated = incoming.serial_is_windows_generated

    base.vendor_name = base.vendor_name or incoming.vendor_name
    base.description = base.description or incoming.description
    base.bus_description = base.bus_description or incoming.bus_description
    base.manufacturer = base.manufacturer or incoming.manufacturer
    base.device_class = base.device_class or incoming.device_class
    base.class_guid = base.class_guid or incoming.class_guid
    base.service = base.service or incoming.service
    base.driver = base.driver or incoming.driver
    base.container_id = base.container_id or incoming.container_id
    base.parent_id = base.parent_id or incoming.parent_id
    base.location_info = base.location_info or incoming.location_info

    base.hardware_ids = _merge_unique(base.hardware_ids, incoming.hardware_ids)
    base.compatible_ids = _merge_unique(base.compatible_ids, incoming.compatible_ids)
    base.mount_points = _merge_unique(base.mount_points, incoming.mount_points)
    base.sources = _merge_unique(base.sources, incoming.sources)

    base.is_connected = base.is_connected or incoming.is_connected
    base.is_composite = base.is_composite or incoming.is_composite
    if incoming.is_connected and incoming.status:
        base.status = incoming.status
    elif base.status in ("Unknown", "Disconnected") and incoming.status not in ("Unknown", ""):
        base.status = incoming.status

    base.first_seen = _min_iso(base.first_seen, incoming.first_seen)
    base.last_connected = _max_iso(base.last_connected, incoming.last_connected)
    base.last_disconnected = _max_iso(base.last_disconnected, incoming.last_disconnected)
    base.last_observed = _max_iso(base.last_observed, incoming.last_observed)

    for k, v in incoming.raw_metadata.items():
        base.raw_metadata.setdefault(k, v)

    category, subcategory = classify_device(base)
    if base.category in ("Unknown", "Composite", "Bus / Hub") and category not in ("Unknown",):
        base.category = category
        base.subcategory = subcategory
    elif category == "Mass Storage":
        base.category = category
        base.subcategory = subcategory
    return base


def _correlate_mounted_devices(devices: Dict[str, USBDevice], mounted_entries: List[Dict[str, Any]]) -> None:
    """Attach drive letters / volume mount points from MountedDevices to matching USB devices."""
    for entry in mounted_entries:
        mount_raw = str(entry.get("mount_point") or "")
        target = str(entry.get("target") or "")
        if not mount_raw or not target:
            continue
        mount = normalize_mount_point(mount_raw)
        if not mount:
            continue
        # Prioritize drive letters (e.g., E:) over raw volume GUIDs, but keep both if unique
        target_upper = target.upper()
        usbstor_match = _MOUNT_USBSTOR_RE.search(target_upper)
        serial_hint = None
        if usbstor_match:
            serial_hint = usbstor_match.group(2).split("&", 1)[0]

        for dev in devices.values():
            matched = False
            if serial_hint and dev.serial_number and not dev.serial_is_windows_generated:
                if dev.serial_number.upper() == serial_hint:
                    matched = True
            if not matched:
                all_ids = [dev.instance_id, *(dev.raw_metadata.get("alt_instance_ids") or [])]
                for inst in all_ids:
                    if inst and inst.upper().startswith("USBSTOR\\"):
                        inst_norm = inst.upper().replace("\\", "#")
                        if inst_norm in target_upper:
                            matched = True
                            break
            if not matched and dev.container_id and dev.container_id.upper() in target_upper:
                matched = True
            if matched:
                # Format drive letter neatly and avoid duplicates
                dev.mount_points = _merge_unique(dev.mount_points, [mount])


def parse_snapshot(payload: Dict[str, Any], source_mode: str = "import") -> ParsedSnapshot:
    """Parse a full JSON collector payload into normalized models."""
    from .eventlog import correlate_event_logs, normalize_event_log

    if not isinstance(payload, dict):
        raise ValueError("Collector payload must be a JSON object.")

    raw_meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    collected_at = normalize_timestamp(raw_meta.get("collected_at")) or utc_now_iso()
    warnings = _as_list(payload.get("warnings"))

    metadata = HostMetadata(
        computer_name=str(raw_meta.get("computer_name") or "UNKNOWN-HOST"),
        username=str(raw_meta.get("username") or "unknown"),
        os_version=str(raw_meta.get("os_version") or "Unknown Windows Version"),
        os_build=str(raw_meta.get("os_build") or ""),
        powershell_version=str(raw_meta.get("powershell_version") or ""),
        is_admin=bool(raw_meta.get("is_admin", False)),
        collected_at=collected_at,
        collector=str(raw_meta.get("collector") or "unknown"),
        schema_version=str(raw_meta.get("schema_version") or "1.0"),
        lookback_days=int(raw_meta.get("lookback_days") or 90),
        source_mode=source_mode,
        warnings=warnings,
    )

    devices_by_fp: Dict[str, USBDevice] = {}

    # Also support direct container_id/instance_id merging across USB and USBSTOR keys
    def _ingest_list(items: Any, source_label: str) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            dev = _normalize_entry_to_device(item, source_label, collected_at)
            if dev is None:
                continue
            if dev.fingerprint in devices_by_fp:
                _merge_devices(devices_by_fp[dev.fingerprint], dev)
            else:
                devices_by_fp[dev.fingerprint] = dev

    _ingest_list(payload.get("pnp_devices"), "pnp")
    _ingest_list(payload.get("usbstor_registry"), "usbstor_registry")
    _ingest_list(payload.get("usb_registry"), "usb_registry")

    # Secondary pass: correlate USBSTOR entries sharing ContainerID with a USB\VID_xxxx&PID_yyyy parent
    by_container: Dict[str, List[str]] = {}
    for fp, dev in devices_by_fp.items():
        if dev.container_id:
            by_container.setdefault(dev.container_id, []).append(fp)

    for container_id, fps in by_container.items():
        if len(fps) <= 1:
            continue
        # Prefer non-USBSTOR, non-HID parent with VID:PID as canonical entry
        fps_sorted = sorted(
            fps,
            key=lambda f: (
                0 if devices_by_fp[f].vid and devices_by_fp[f].pid else 1,
                0 if devices_by_fp[f].instance_id.upper().startswith("USB\\") else 1,
                0 if not devices_by_fp[f].serial_is_windows_generated else 1,
                len(devices_by_fp[f].sources) * -1,
            ),
        )
        primary_fp = fps_sorted[0]
        primary = devices_by_fp[primary_fp]
        for other_fp in fps_sorted[1:]:
            other = devices_by_fp[other_fp]
            # Only merge if same container represents USB parent + USBSTOR/HID child
            if primary.instance_id.upper().startswith("USB\\") and (
                other.instance_id.upper().startswith("USBSTOR\\")
                or other.instance_id.upper().startswith("HID\\")
                or other.instance_id.upper().startswith("SWD\\")
            ):
                _merge_devices(primary, other)
                del devices_by_fp[other_fp]

    mounted_raw = payload.get("mounted_devices")
    if isinstance(mounted_raw, list):
        _correlate_mounted_devices(devices_by_fp, [m for m in mounted_raw if isinstance(m, dict)])

    # Normalize event logs
    raw_events = payload.get("event_logs")
    event_logs: List[EventLogRecord] = []
    if isinstance(raw_events, list):
        for raw_evt in raw_events:
            if not isinstance(raw_evt, dict):
                continue
            normalized = normalize_event_log(raw_evt, metadata.computer_name)
            if normalized is not None:
                event_logs.append(normalized)

    device_list = list(devices_by_fp.values())
    correlate_event_logs(event_logs, device_list)

    # Update device timestamps from correlated event logs where richer timestamps exist
    by_fp = {d.fingerprint: d for d in device_list}
    for evt in event_logs:
        if not evt.device_fingerprint or not evt.timestamp:
            continue
        dev = by_fp.get(evt.device_fingerprint)
        if not dev:
            continue
        dev.first_seen = _min_iso(dev.first_seen, evt.timestamp)
        if evt.event_id in (2003, 2004, 2005, 2010, 2100, 2101, 2105, 2106, 400, 410, 430, 1000, 1006, 6416, 20001, 20003):
            dev.last_connected = _max_iso(dev.last_connected, evt.timestamp)
        elif evt.event_id in (2102, 420, 1001, 1010, 1011):
            dev.last_disconnected = _max_iso(dev.last_disconnected, evt.timestamp)

    # Build connection events from timestamps discovered in PnP/Registry
    connection_events: List[ConnectionEvent] = []
    for dev in device_list:
        mount_str = ", ".join(m for m in dev.mount_points if ":" in m) or (dev.mount_points[0] if dev.mount_points else None)
        if dev.first_seen:
            connection_events.append(
                ConnectionEvent(
                    device_fingerprint=dev.fingerprint,
                    event_type="first_seen",
                    timestamp=dev.first_seen,
                    source="pnp_registry",
                    details=f"First recorded installation/observation for {dev.friendly_name}",
                    mount_point=mount_str,
                )
            )
        if dev.last_connected and dev.last_connected != dev.first_seen:
            connection_events.append(
                ConnectionEvent(
                    device_fingerprint=dev.fingerprint,
                    event_type="connected",
                    timestamp=dev.last_connected,
                    source="pnp_registry",
                    details=f"Last arrival/connection for {dev.friendly_name} (status: {dev.status})",
                    mount_point=mount_str,
                )
            )
        if dev.last_disconnected:
            connection_events.append(
                ConnectionEvent(
                    device_fingerprint=dev.fingerprint,
                    event_type="disconnected",
                    timestamp=dev.last_disconnected,
                    source="pnp_registry",
                    details=f"Last removal/disconnection for {dev.friendly_name}",
                    mount_point=mount_str,
                )
            )

    return ParsedSnapshot(
        metadata=metadata,
        devices=sorted(device_list, key=lambda d: (d.last_connected or d.first_seen or "", d.friendly_name), reverse=True),
        connection_events=connection_events,
        event_logs=sorted(event_logs, key=lambda e: e.timestamp or "", reverse=True),
        warnings=warnings,
    )
