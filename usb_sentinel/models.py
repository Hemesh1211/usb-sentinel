"""Data models and domain constants for USB Sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

TRUST_STATUSES = ("unknown", "known", "trusted", "flagged")
RISK_LEVELS = ("low", "medium", "high", "critical")
ALERT_SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_STATUSES = ("open", "acknowledged", "resolved")
REPORT_FORMATS = ("html", "json", "csv", "md")


@dataclass
class HostMetadata:
    """Metadata describing the host and collection run."""

    computer_name: str = "UNKNOWN-HOST"
    username: str = "unknown"
    os_version: str = "Unknown Windows Version"
    os_build: str = ""
    powershell_version: str = ""
    is_admin: bool = False
    collected_at: str = ""
    collector: str = "unknown"
    schema_version: str = "1.0"
    lookback_days: int = 90
    source_mode: str = "live"  # live | import | demo
    warnings: List[str] = field(default_factory=list)


@dataclass
class USBDevice:
    """Normalized representation of an observed USB device."""

    fingerprint: str
    instance_id: str
    vid: Optional[str] = None
    pid: Optional[str] = None
    revision: Optional[str] = None
    interface: Optional[str] = None
    serial_number: Optional[str] = None
    serial_is_windows_generated: bool = False
    vendor_name: Optional[str] = None
    friendly_name: str = "Unknown USB Device"
    description: Optional[str] = None
    bus_description: Optional[str] = None
    manufacturer: Optional[str] = None
    device_class: Optional[str] = None
    class_guid: Optional[str] = None
    category: str = "Unknown"
    subcategory: str = "Unclassified"
    service: Optional[str] = None
    driver: Optional[str] = None
    container_id: Optional[str] = None
    parent_id: Optional[str] = None
    location_info: Optional[str] = None
    mount_points: List[str] = field(default_factory=list)
    hardware_ids: List[str] = field(default_factory=list)
    compatible_ids: List[str] = field(default_factory=list)
    status: str = "Unknown"
    is_connected: bool = False
    is_composite: bool = False
    sources: List[str] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_connected: Optional[str] = None
    last_disconnected: Optional[str] = None
    last_observed: Optional[str] = None
    seen_count: int = 1
    trust_status: str = "unknown"
    risk_score: int = 0
    risk_level: str = "low"
    risk_reasons: List[str] = field(default_factory=list)
    notes: str = ""
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConnectionEvent:
    """Individual USB connection, disconnection, or observation record."""

    device_fingerprint: str
    event_type: str  # connected | disconnected | first_seen | observed | installed | removed
    timestamp: str
    source: str
    details: str = ""
    mount_point: Optional[str] = None
    scan_id: Optional[int] = None


@dataclass
class EventLogRecord:
    """Normalized Windows Event Log entry correlated to USB forensics."""

    event_uid: str
    log_name: str
    provider: str
    event_id: int
    record_id: Optional[int] = None
    level: str = "Information"
    timestamp: str = ""
    computer_name: str = ""
    category: str = "General USB"
    action: str = "Event Recorded"
    severity: str = "info"
    message: str = ""
    instance_id: Optional[str] = None
    device_fingerprint: Optional[str] = None
    parsed_summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertRecord:
    """Security or forensic alert raised for a USB device."""

    alert_type: str
    severity: str
    title: str
    message: str
    device_fingerprint: Optional[str] = None
    status: str = "open"
    notified: bool = False
    created_at: str = ""
    updated_at: str = ""
    alert_id: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TimelineEntry:
    """Unified chronological entry for the investigation timeline."""

    timestamp: str
    source: str  # connection | event_log | alert | registry | scan
    event_type: str
    severity: str
    title: str
    details: str
    device_fingerprint: Optional[str] = None
    device_name: Optional[str] = None
    category: Optional[str] = None
    trust_status: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedSnapshot:
    """Result of parsing a collector JSON payload or demo dataset."""

    metadata: HostMetadata
    devices: List[USBDevice] = field(default_factory=list)
    connection_events: List[ConnectionEvent] = field(default_factory=list)
    event_logs: List[EventLogRecord] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
