"""Tests for risk scoring, unknown device alerting, deduplication, and toast hook."""

from __future__ import annotations

from usb_sentinel.database import SentinelDB
from usb_sentinel.detector import analyze_and_alert, evaluate_device_risk
from usb_sentinel.models import USBDevice


def test_risk_scoring_profiles():
    trusted = USBDevice(
        fingerprint="USB:413C:2113:K1",
        instance_id=r"USB\VID_413C&PID_2113\K1",
        vid="413C",
        pid="2113",
        vendor_name="Dell Inc.",
        category="HID",
        trust_status="trusted",
    )
    score, level, _ = evaluate_device_risk(trusted)
    assert score == 0 and level == "low"

    bad_hid = USBDevice(
        fingerprint="USB:16C0:0486:T1",
        instance_id=r"USB\VID_16C0&PID_0486\T1",
        vid="16C0",
        pid="0486",
        vendor_name="Van Ooijen / PJRC (Teensy)",
        category="HID",
        is_composite=True,
        compatible_ids=["USB\\Class_03", "USB\\Class_08"],
        trust_status="unknown",
        last_connected="2026-12-24T02:00:00Z",
    )
    score2, level2, reasons2 = evaluate_device_risk(bad_hid)
    assert score2 >= 75 and level2 == "critical"
    assert any("programmable" in r.lower() for r in reasons2)
    assert any("composite" in r.lower() for r in reasons2)


def test_alert_deduplication_and_trust_resolution(tmp_path):
    notified_calls = []

    def fake_notifier(title: str, message: str) -> bool:
        notified_calls.append((title, message))
        return True

    with SentinelDB(tmp_path / "alerts.db") as db:
        dev = USBDevice(
            fingerprint="USB:0781:5581:NEW1",
            instance_id=r"USB\VID_0781&PID_5581\NEW1",
            vid="0781",
            pid="5581",
            serial_number="NEW1",
            vendor_name="SanDisk Corp.",
            friendly_name="Unknown Flash Drive",
            category="Mass Storage",
            trust_status="unknown",
        )
        db.upsert_device(dev)
        alerts1 = analyze_and_alert(db, [dev], {dev.fingerprint}, notify=True, notifier=fake_notifier)
        assert len(alerts1) == 1
        assert alerts1[0].notified is True
        assert len(notified_calls) == 1

        # Second scan without trust change must NOT duplicate open alert
        alerts2 = analyze_and_alert(db, [dev], set(), notify=True, notifier=fake_notifier)
        assert alerts2 == []
        assert len(notified_calls) == 1

        # Trusting device resolves open unknown_device alert automatically
        db.set_trust_status(dev.fingerprint, "trusted")
        assert db.list_alerts(status="open") == []
        assert len(db.list_alerts(status="resolved")) == 1
