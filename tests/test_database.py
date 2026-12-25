"""Tests for SQLite persistence, baseline preservation, and deduplication."""

from __future__ import annotations

from usb_sentinel.database import SentinelDB
from usb_sentinel.models import ConnectionEvent, HostMetadata, USBDevice


def test_db_preserves_trust_and_notes_across_rescans(tmp_path):
    db_file = tmp_path / "test.db"
    with SentinelDB(db_file) as db:
        dev = USBDevice(
            fingerprint="USB:0781:5581:SER1",
            instance_id=r"USB\VID_0781&PID_5581\SER1",
            vid="0781",
            pid="5581",
            serial_number="SER1",
            friendly_name="SanDisk Ultra",
            category="Mass Storage",
            first_seen="2026-12-20T10:00:00Z",
            last_connected="2026-12-20T10:00:00Z",
            is_connected=True,
        )
        _, is_new = db.upsert_device(dev)
        assert is_new is True
        assert db.set_trust_status(dev.fingerprint, "trusted", notes="IT-issued encrypted drive") is True

        # Rescan sees same device disconnected later
        dev2 = USBDevice(
            fingerprint="USB:0781:5581:SER1",
            instance_id=r"USB\VID_0781&PID_5581\SER1",
            vid="0781",
            pid="5581",
            serial_number="SER1",
            friendly_name="SanDisk Ultra",
            category="Mass Storage",
            first_seen="2026-12-20T10:00:00Z",
            last_connected="2026-12-21T11:00:00Z",
            is_connected=False,
        )
        merged, is_new2 = db.upsert_device(dev2)
        assert is_new2 is False
        assert merged.trust_status == "trusted"
        assert merged.notes == "IT-issued encrypted drive"
        assert merged.seen_count == 2
        assert merged.is_connected is False
        assert merged.last_connected == "2026-12-21T11:00:00Z"


def test_db_connection_event_dedup_and_stats(tmp_path):
    with SentinelDB(tmp_path / "test.db") as db:
        scan_id = db.start_scan(HostMetadata(computer_name="HOST1", source_mode="demo", collected_at="2026-12-24T00:00:00Z"))
        db.upsert_device(USBDevice(fingerprint="DEV:1", instance_id="USB\\X\\1", friendly_name="Test Dev"))
        ev = ConnectionEvent(
            device_fingerprint="DEV:1",
            event_type="connected",
            timestamp="2026-12-24T01:00:00Z",
            source="pnp_registry",
            details="Connected",
        )
        assert db.add_connection_event(ev, scan_id=scan_id) is True
        assert db.add_connection_event(ev, scan_id=scan_id) is False
        stats = db.get_stats()
        assert stats["total_devices"] == 1
        assert stats["total_connection_events"] == 1
        assert stats["total_scans"] == 1


def test_sql_injection_safety_in_search(tmp_path):
    with SentinelDB(tmp_path / "test.db") as db:
        db.upsert_device(USBDevice(fingerprint="DEV:SAFE", instance_id="USB\\X\\1", friendly_name="Safe Dev"))
        results = db.find_devices_matching("' OR '1'='1")
        assert results == []
        assert db.get_device("DEV:SAFE") is not None
