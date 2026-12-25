"""SQLite database layer for USB Sentinel."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    ALERT_STATUSES,
    TRUST_STATUSES,
    AlertRecord,
    ConnectionEvent,
    EventLogRecord,
    HostMetadata,
    USBDevice,
)
from .parser import utc_now_iso

SCHEMA_VERSION = 1

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS schema_info (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    computer_name TEXT NOT NULL,
    username TEXT NOT NULL,
    os_version TEXT,
    os_build TEXT,
    powershell_version TEXT,
    is_admin INTEGER NOT NULL DEFAULT 0,
    source_mode TEXT NOT NULL,
    collector TEXT,
    collected_at TEXT NOT NULL,
    devices_seen INTEGER NOT NULL DEFAULT 0,
    new_devices INTEGER NOT NULL DEFAULT 0,
    event_logs_added INTEGER NOT NULL DEFAULT 0,
    alerts_raised INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS devices (
    fingerprint TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    vid TEXT,
    pid TEXT,
    revision TEXT,
    interface TEXT,
    serial_number TEXT,
    serial_is_windows_generated INTEGER NOT NULL DEFAULT 0,
    vendor_name TEXT,
    friendly_name TEXT NOT NULL,
    description TEXT,
    bus_description TEXT,
    manufacturer TEXT,
    device_class TEXT,
    class_guid TEXT,
    category TEXT NOT NULL DEFAULT 'Unknown',
    subcategory TEXT NOT NULL DEFAULT 'Unclassified',
    service TEXT,
    driver TEXT,
    container_id TEXT,
    parent_id TEXT,
    location_info TEXT,
    mount_points_json TEXT NOT NULL DEFAULT '[]',
    hardware_ids_json TEXT NOT NULL DEFAULT '[]',
    compatible_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'Unknown',
    is_connected INTEGER NOT NULL DEFAULT 0,
    is_composite INTEGER NOT NULL DEFAULT 0,
    sources_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT,
    last_connected TEXT,
    last_disconnected TEXT,
    last_observed TEXT,
    seen_count INTEGER NOT NULL DEFAULT 1,
    trust_status TEXT NOT NULL DEFAULT 'unknown' CHECK (trust_status IN ('unknown', 'known', 'trusted', 'flagged')),
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'low' CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    risk_reasons_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    raw_metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS connection_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_fingerprint TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    mount_point TEXT,
    scan_id INTEGER,
    UNIQUE(device_fingerprint, event_type, timestamp, source),
    FOREIGN KEY (device_fingerprint) REFERENCES devices(fingerprint) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS event_logs (
    event_uid TEXT PRIMARY KEY,
    log_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    record_id INTEGER,
    level TEXT NOT NULL DEFAULT 'Information',
    timestamp TEXT,
    computer_name TEXT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL DEFAULT '',
    instance_id TEXT,
    device_fingerprint TEXT,
    parsed_summary TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (device_fingerprint) REFERENCES devices(fingerprint) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    device_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    notified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (device_fingerprint) REFERENCES devices(fingerprint) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_devices_trust ON devices(trust_status);
CREATE INDEX IF NOT EXISTS idx_devices_category ON devices(category);
CREATE INDEX IF NOT EXISTS idx_devices_risk ON devices(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_conn_ts ON connection_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_conn_dev ON connection_events(device_fingerprint);
CREATE INDEX IF NOT EXISTS idx_evt_ts ON event_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_evt_dev ON event_logs(device_fingerprint);
CREATE INDEX IF NOT EXISTS idx_evt_id ON event_logs(event_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_dev ON alerts(device_fingerprint);
"""


def _json_loads_list(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return [str(x) for x in data] if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _json_loads_dict(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def _merge_list(existing: List[str], incoming: List[str]) -> List[str]:
    seen = {x.lower() for x in existing}
    out = list(existing)
    for item in incoming:
        if item and item.lower() not in seen:
            out.append(item)
            seen.add(item.lower())
    return out


def _min_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if a and b:
        return a if a <= b else b
    return a or b


def _max_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if a and b:
        return a if a >= b else b
    return a or b


class SentinelDB:
    """SQLite persistence layer for USB Sentinel investigations."""

    def __init__(self, db_path: str | Path = "data/usb_sentinel.db") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.initialize()

    def initialize(self) -> None:
        """Create tables and indexes if they do not exist."""
        self.conn.executescript(SCHEMA_SQL)
        self.conn.execute(
            "INSERT OR REPLACE INTO schema_info (key, value) VALUES (?, ?)",
            ("version", str(SCHEMA_VERSION)),
        )
        self.conn.commit()

    def close(self) -> None:
        """Close the SQLite connection."""
        self.conn.close()

    def __enter__(self) -> "SentinelDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def reset_all_data(self) -> None:
        """Delete all investigation records while keeping schema intact."""
        with self.conn:
            self.conn.execute("DELETE FROM alerts")
            self.conn.execute("DELETE FROM connection_events")
            self.conn.execute("DELETE FROM event_logs")
            self.conn.execute("DELETE FROM devices")
            self.conn.execute("DELETE FROM scans")

    def start_scan(self, metadata: HostMetadata) -> int:
        """Insert a new scan metadata record and return its ID."""
        cur = self.conn.execute(
            """
            INSERT INTO scans (
                computer_name, username, os_version, os_build, powershell_version,
                is_admin, source_mode, collector, collected_at, warnings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                metadata.computer_name,
                metadata.username,
                metadata.os_version,
                metadata.os_build,
                metadata.powershell_version,
                1 if metadata.is_admin else 0,
                metadata.source_mode,
                metadata.collector,
                metadata.collected_at or utc_now_iso(),
                json.dumps(metadata.warnings),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        devices_seen: int,
        new_devices: int,
        event_logs_added: int,
        alerts_raised: int,
    ) -> None:
        """Update summary counters on a completed scan record."""
        self.conn.execute(
            """
            UPDATE scans
            SET devices_seen = ?, new_devices = ?, event_logs_added = ?, alerts_raised = ?
            WHERE id = ?
            """,
            (devices_seen, new_devices, event_logs_added, alerts_raised, scan_id),
        )
        self.conn.commit()

    def get_latest_scan(self) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return None
        d = dict(row)
        d["is_admin"] = bool(d["is_admin"])
        d["warnings"] = _json_loads_list(d.pop("warnings_json", "[]"))
        return d

    def list_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            d["is_admin"] = bool(d["is_admin"])
            d["warnings"] = _json_loads_list(d.pop("warnings_json", "[]"))
            results.append(d)
        return results

    def _row_to_device(self, row: sqlite3.Row) -> USBDevice:
        return USBDevice(
            fingerprint=row["fingerprint"],
            instance_id=row["instance_id"],
            vid=row["vid"],
            pid=row["pid"],
            revision=row["revision"],
            interface=row["interface"],
            serial_number=row["serial_number"],
            serial_is_windows_generated=bool(row["serial_is_windows_generated"]),
            vendor_name=row["vendor_name"],
            friendly_name=row["friendly_name"],
            description=row["description"],
            bus_description=row["bus_description"],
            manufacturer=row["manufacturer"],
            device_class=row["device_class"],
            class_guid=row["class_guid"],
            category=row["category"],
            subcategory=row["subcategory"],
            service=row["service"],
            driver=row["driver"],
            container_id=row["container_id"],
            parent_id=row["parent_id"],
            location_info=row["location_info"],
            mount_points=_json_loads_list(row["mount_points_json"]),
            hardware_ids=_json_loads_list(row["hardware_ids_json"]),
            compatible_ids=_json_loads_list(row["compatible_ids_json"]),
            status=row["status"],
            is_connected=bool(row["is_connected"]),
            is_composite=bool(row["is_composite"]),
            sources=_json_loads_list(row["sources_json"]),
            first_seen=row["first_seen"],
            last_connected=row["last_connected"],
            last_disconnected=row["last_disconnected"],
            last_observed=row["last_observed"],
            seen_count=int(row["seen_count"]),
            trust_status=row["trust_status"],
            risk_score=int(row["risk_score"]),
            risk_level=row["risk_level"],
            risk_reasons=_json_loads_list(row["risk_reasons_json"]),
            notes=row["notes"] or "",
            raw_metadata=_json_loads_dict(row["raw_metadata_json"]),
        )

    def get_device(self, fingerprint: str) -> Optional[USBDevice]:
        row = self.conn.execute("SELECT * FROM devices WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return self._row_to_device(row) if row else None

    def find_devices_matching(self, identifier: str) -> List[USBDevice]:
        """Find device(s) by exact fingerprint, prefix, serial, or VID:PID."""
        ident = identifier.strip()
        if not ident:
            return []
        exact = self.get_device(ident)
        if exact:
            return [exact]
        like_pat = f"%{ident}%"
        rows = self.conn.execute(
            """
            SELECT * FROM devices
            WHERE UPPER(fingerprint) LIKE UPPER(?)
               OR UPPER(COALESCE(serial_number, '')) = UPPER(?)
               OR UPPER(instance_id) LIKE UPPER(?)
            ORDER BY last_connected DESC
            """,
            (like_pat, ident, like_pat),
        ).fetchall()
        return [self._row_to_device(r) for r in rows]

    def upsert_device(self, device: USBDevice) -> Tuple[USBDevice, bool]:
        """Insert or update a USB device while preserving analyst trust_status and notes.

        Returns (merged_device, is_new).
        """
        existing = self.get_device(device.fingerprint)
        if existing is None:
            self.conn.execute(
                """
                INSERT INTO devices (
                    fingerprint, instance_id, vid, pid, revision, interface,
                    serial_number, serial_is_windows_generated, vendor_name,
                    friendly_name, description, bus_description, manufacturer,
                    device_class, class_guid, category, subcategory, service, driver,
                    container_id, parent_id, location_info, mount_points_json,
                    hardware_ids_json, compatible_ids_json, status, is_connected,
                    is_composite, sources_json, first_seen, last_connected,
                    last_disconnected, last_observed, seen_count, trust_status,
                    risk_score, risk_level, risk_reasons_json, notes, raw_metadata_json
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?
                )
                """,
                (
                    device.fingerprint,
                    device.instance_id,
                    device.vid,
                    device.pid,
                    device.revision,
                    device.interface,
                    device.serial_number,
                    1 if device.serial_is_windows_generated else 0,
                    device.vendor_name,
                    device.friendly_name,
                    device.description,
                    device.bus_description,
                    device.manufacturer,
                    device.device_class,
                    device.class_guid,
                    device.category,
                    device.subcategory,
                    device.service,
                    device.driver,
                    device.container_id,
                    device.parent_id,
                    device.location_info,
                    json.dumps(device.mount_points),
                    json.dumps(device.hardware_ids),
                    json.dumps(device.compatible_ids),
                    device.status,
                    1 if device.is_connected else 0,
                    1 if device.is_composite else 0,
                    json.dumps(device.sources),
                    device.first_seen,
                    device.last_connected,
                    device.last_disconnected,
                    device.last_observed,
                    1,
                    device.trust_status if device.trust_status in TRUST_STATUSES else "unknown",
                    device.risk_score,
                    device.risk_level,
                    json.dumps(device.risk_reasons),
                    device.notes,
                    json.dumps(device.raw_metadata),
                ),
            )
            self.conn.commit()
            return device, True

        # Preserve analyst trust_status and notes on rescan
        merged = USBDevice(
            fingerprint=existing.fingerprint,
            instance_id=device.instance_id or existing.instance_id,
            vid=device.vid or existing.vid,
            pid=device.pid or existing.pid,
            revision=device.revision or existing.revision,
            interface=device.interface or existing.interface,
            serial_number=device.serial_number or existing.serial_number,
            serial_is_windows_generated=(
                device.serial_is_windows_generated if device.serial_number else existing.serial_is_windows_generated
            ),
            vendor_name=device.vendor_name or existing.vendor_name,
            friendly_name=(
                device.friendly_name
                if device.friendly_name and not device.friendly_name.startswith("USB Device (")
                else existing.friendly_name
            ),
            description=device.description or existing.description,
            bus_description=device.bus_description or existing.bus_description,
            manufacturer=device.manufacturer or existing.manufacturer,
            device_class=device.device_class or existing.device_class,
            class_guid=device.class_guid or existing.class_guid,
            category=device.category if device.category != "Unknown" else existing.category,
            subcategory=device.subcategory if device.category != "Unknown" else existing.subcategory,
            service=device.service or existing.service,
            driver=device.driver or existing.driver,
            container_id=device.container_id or existing.container_id,
            parent_id=device.parent_id or existing.parent_id,
            location_info=device.location_info or existing.location_info,
            mount_points=_merge_list(existing.mount_points, device.mount_points),
            hardware_ids=_merge_list(existing.hardware_ids, device.hardware_ids),
            compatible_ids=_merge_list(existing.compatible_ids, device.compatible_ids),
            status=device.status or existing.status,
            is_connected=device.is_connected,
            is_composite=existing.is_composite or device.is_composite,
            sources=_merge_list(existing.sources, device.sources),
            first_seen=_min_iso(existing.first_seen, device.first_seen),
            last_connected=_max_iso(existing.last_connected, device.last_connected),
            last_disconnected=_max_iso(existing.last_disconnected, device.last_disconnected),
            last_observed=_max_iso(existing.last_observed, device.last_observed),
            seen_count=existing.seen_count + 1,
            trust_status=existing.trust_status,
            risk_score=existing.risk_score,
            risk_level=existing.risk_level,
            risk_reasons=existing.risk_reasons,
            notes=existing.notes,
            raw_metadata={**existing.raw_metadata, **device.raw_metadata},
        )
        self._save_device_state(merged)
        return merged, False

    def _save_device_state(self, device: USBDevice) -> None:
        self.conn.execute(
            """
            UPDATE devices SET
                instance_id = ?, vid = ?, pid = ?, revision = ?, interface = ?,
                serial_number = ?, serial_is_windows_generated = ?, vendor_name = ?,
                friendly_name = ?, description = ?, bus_description = ?, manufacturer = ?,
                device_class = ?, class_guid = ?, category = ?, subcategory = ?,
                service = ?, driver = ?, container_id = ?, parent_id = ?, location_info = ?,
                mount_points_json = ?, hardware_ids_json = ?, compatible_ids_json = ?,
                status = ?, is_connected = ?, is_composite = ?, sources_json = ?,
                first_seen = ?, last_connected = ?, last_disconnected = ?, last_observed = ?,
                seen_count = ?, trust_status = ?, risk_score = ?, risk_level = ?,
                risk_reasons_json = ?, notes = ?, raw_metadata_json = ?
            WHERE fingerprint = ?
            """,
            (
                device.instance_id,
                device.vid,
                device.pid,
                device.revision,
                device.interface,
                device.serial_number,
                1 if device.serial_is_windows_generated else 0,
                device.vendor_name,
                device.friendly_name,
                device.description,
                device.bus_description,
                device.manufacturer,
                device.device_class,
                device.class_guid,
                device.category,
                device.subcategory,
                device.service,
                device.driver,
                device.container_id,
                device.parent_id,
                device.location_info,
                json.dumps(device.mount_points),
                json.dumps(device.hardware_ids),
                json.dumps(device.compatible_ids),
                device.status,
                1 if device.is_connected else 0,
                1 if device.is_composite else 0,
                json.dumps(device.sources),
                device.first_seen,
                device.last_connected,
                device.last_disconnected,
                device.last_observed,
                device.seen_count,
                device.trust_status,
                device.risk_score,
                device.risk_level,
                json.dumps(device.risk_reasons),
                device.notes,
                json.dumps(device.raw_metadata),
                device.fingerprint,
            ),
        )
        self.conn.commit()

    def update_device_risk(
        self,
        fingerprint: str,
        risk_score: int,
        risk_level: str,
        risk_reasons: List[str],
    ) -> None:
        self.conn.execute(
            """
            UPDATE devices
            SET risk_score = ?, risk_level = ?, risk_reasons_json = ?
            WHERE fingerprint = ?
            """,
            (risk_score, risk_level, json.dumps(risk_reasons), fingerprint),
        )
        self.conn.commit()

    def set_trust_status(
        self,
        fingerprint: str,
        trust_status: str,
        notes: Optional[str] = None,
    ) -> bool:
        """Update trust status ('unknown', 'known', 'trusted', 'flagged') for a device."""
        if trust_status not in TRUST_STATUSES:
            raise ValueError(f"Invalid trust status: {trust_status!r}. Choose from {TRUST_STATUSES}.")
        existing = self.get_device(fingerprint)
        if not existing:
            return False
        new_notes = notes if notes is not None else existing.notes
        self.conn.execute(
            "UPDATE devices SET trust_status = ?, notes = ? WHERE fingerprint = ?",
            (trust_status, new_notes, fingerprint),
        )
        # If trusted or marked known, resolve open unknown_device alerts cleanly
        if trust_status in ("trusted", "known"):
            self.conn.execute(
                """
                UPDATE alerts
                SET status = 'resolved', updated_at = ?
                WHERE device_fingerprint = ? AND alert_type = 'unknown_device' AND status = 'open'
                """,
                (utc_now_iso(), fingerprint),
            )
        self.conn.commit()
        return True

    def list_devices(
        self,
        category: Optional[str] = None,
        trust_status: Optional[str] = None,
        connected_only: bool = False,
        min_risk: Optional[int] = None,
    ) -> List[USBDevice]:
        clauses: List[str] = []
        params: List[Any] = []
        if category:
            clauses.append("LOWER(category) = LOWER(?)")
            params.append(category)
        if trust_status:
            clauses.append("LOWER(trust_status) = LOWER(?)")
            params.append(trust_status)
        if connected_only:
            clauses.append("is_connected = 1")
        if min_risk is not None:
            clauses.append("risk_score >= ?")
            params.append(min_risk)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM devices {where} ORDER BY risk_score DESC, COALESCE(last_connected, first_seen, '') DESC",
            tuple(params),
        ).fetchall()
        return [self._row_to_device(r) for r in rows]

    def add_connection_event(self, event: ConnectionEvent, scan_id: Optional[int] = None) -> bool:
        """Insert a connection event if not already recorded. Returns True if newly inserted."""
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO connection_events (
                device_fingerprint, event_type, timestamp, source, details, mount_point, scan_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.device_fingerprint,
                event.event_type,
                event.timestamp,
                event.source,
                event.details,
                event.mount_point,
                scan_id if scan_id is not None else event.scan_id,
            ),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_connection_events(
        self,
        device_fingerprint: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if device_fingerprint:
            clauses.append("c.device_fingerprint = ?")
            params.append(device_fingerprint)
        if since:
            clauses.append("c.timestamp >= ?")
            params.append(since)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.conn.execute(
            f"""
            SELECT c.*, d.friendly_name AS device_name, d.category, d.trust_status
            FROM connection_events c
            LEFT JOIN devices d ON d.fingerprint = c.device_fingerprint
            {where}
            ORDER BY c.timestamp DESC
            LIMIT ?
            """,
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]

    def add_event_log(self, event: EventLogRecord) -> bool:
        """Insert a Windows Event Log record if not already stored. Returns True if newly inserted."""
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO event_logs (
                event_uid, log_name, provider, event_id, record_id, level,
                timestamp, computer_name, category, action, severity, message,
                instance_id, device_fingerprint, parsed_summary, data_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_uid,
                event.log_name,
                event.provider,
                event.event_id,
                event.record_id,
                event.level,
                event.timestamp,
                event.computer_name,
                event.category,
                event.action,
                event.severity,
                event.message,
                event.instance_id,
                event.device_fingerprint,
                event.parsed_summary,
                json.dumps(event.data),
            ),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_event_logs(
        self,
        device_fingerprint: Optional[str] = None,
        event_id: Optional[int] = None,
        log_name: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 500,
    ) -> List[EventLogRecord]:
        clauses: List[str] = []
        params: List[Any] = []
        if device_fingerprint:
            clauses.append("device_fingerprint = ?")
            params.append(device_fingerprint)
        if event_id is not None:
            clauses.append("event_id = ?")
            params.append(event_id)
        if log_name:
            clauses.append("LOWER(log_name) LIKE LOWER(?)")
            params.append(f"%{log_name}%")
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM event_logs {where} ORDER BY COALESCE(timestamp, '') DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        results: List[EventLogRecord] = []
        for r in rows:
            results.append(
                EventLogRecord(
                    event_uid=r["event_uid"],
                    log_name=r["log_name"],
                    provider=r["provider"],
                    event_id=int(r["event_id"]),
                    record_id=r["record_id"],
                    level=r["level"],
                    timestamp=r["timestamp"] or "",
                    computer_name=r["computer_name"] or "",
                    category=r["category"],
                    action=r["action"],
                    severity=r["severity"],
                    message=r["message"],
                    instance_id=r["instance_id"],
                    device_fingerprint=r["device_fingerprint"],
                    parsed_summary=r["parsed_summary"],
                    data=_json_loads_dict(r["data_json"]),
                )
            )
        return results

    def has_open_alert(self, device_fingerprint: Optional[str], alert_type: str) -> bool:
        """Check whether an open alert of the same type already exists for the device."""
        row = self.conn.execute(
            """
            SELECT 1 FROM alerts
            WHERE COALESCE(device_fingerprint, '') = COALESCE(?, '')
              AND alert_type = ?
              AND status = 'open'
            LIMIT 1
            """,
            (device_fingerprint, alert_type),
        ).fetchone()
        return row is not None

    def add_alert(self, alert: AlertRecord) -> int:
        now = utc_now_iso()
        cur = self.conn.execute(
            """
            INSERT INTO alerts (
                alert_type, severity, title, message, device_fingerprint,
                status, notified, created_at, updated_at, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.alert_type,
                alert.severity,
                alert.title,
                alert.message,
                alert.device_fingerprint,
                alert.status if alert.status in ALERT_STATUSES else "open",
                1 if alert.notified else 0,
                alert.created_at or now,
                alert.updated_at or now,
                json.dumps(alert.metadata),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def mark_alert_notified(self, alert_id: int) -> None:
        self.conn.execute(
            "UPDATE alerts SET notified = 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), alert_id),
        )
        self.conn.commit()

    def update_alert_status(self, alert_id: int, status: str) -> bool:
        if status not in ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status!r}. Choose from {ALERT_STATUSES}.")
        cur = self.conn.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
            (status, utc_now_iso(), alert_id),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_alerts(
        self,
        status: Optional[str] = None,
        device_fingerprint: Optional[str] = None,
        limit: int = 200,
    ) -> List[AlertRecord]:
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("LOWER(status) = LOWER(?)")
            params.append(status)
        if device_fingerprint:
            clauses.append("device_fingerprint = ?")
            params.append(device_fingerprint)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY created_at DESC, id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        results: List[AlertRecord] = []
        for r in rows:
            results.append(
                AlertRecord(
                    alert_id=int(r["id"]),
                    alert_type=r["alert_type"],
                    severity=r["severity"],
                    title=r["title"],
                    message=r["message"],
                    device_fingerprint=r["device_fingerprint"],
                    status=r["status"],
                    notified=bool(r["notified"]),
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                    metadata=_json_loads_dict(r["metadata_json"]),
                )
            )
        return results

    def get_stats(self) -> Dict[str, Any]:
        """Return aggregate counts for CLI summaries and forensic reports."""
        total_devices = self.conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        connected_devices = self.conn.execute("SELECT COUNT(*) FROM devices WHERE is_connected = 1").fetchone()[0]
        by_trust = {
            row["trust_status"]: int(row["cnt"])
            for row in self.conn.execute(
                "SELECT trust_status, COUNT(*) AS cnt FROM devices GROUP BY trust_status"
            ).fetchall()
        }
        by_category = {
            row["category"]: int(row["cnt"])
            for row in self.conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM devices GROUP BY category ORDER BY cnt DESC"
            ).fetchall()
        }
        by_risk = {
            row["risk_level"]: int(row["cnt"])
            for row in self.conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM devices GROUP BY risk_level"
            ).fetchall()
        }
        total_events = self.conn.execute("SELECT COUNT(*) FROM event_logs").fetchone()[0]
        total_connections = self.conn.execute("SELECT COUNT(*) FROM connection_events").fetchone()[0]
        open_alerts = self.conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open'").fetchone()[0]
        total_alerts = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        total_scans = self.conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        latest_scan = self.get_latest_scan()
        return {
            "total_devices": int(total_devices),
            "connected_devices": int(connected_devices),
            "by_trust": by_trust,
            "by_category": by_category,
            "by_risk": by_risk,
            "total_event_logs": int(total_events),
            "total_connection_events": int(total_connections),
            "open_alerts": int(open_alerts),
            "total_alerts": int(total_alerts),
            "total_scans": int(total_scans),
            "latest_scan": latest_scan,
        }
