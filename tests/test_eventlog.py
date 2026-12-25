"""Tests for Windows Event Log parsing, filtering, and device correlation."""

from __future__ import annotations

from usb_sentinel.eventlog import correlate_event_logs, normalize_event_log
from usb_sentinel.models import USBDevice


def test_partition_diagnostic_1006_filters_non_usb_and_parses_usb():
    nvme = normalize_event_log(
        {
            "log_name": "Microsoft-Windows-Partition/Diagnostic",
            "provider": "Microsoft-Windows-Partition",
            "event_id": 1006,
            "timestamp": "2026-12-24T01:00:00Z",
            "data": {"BusType": "17", "Manufacturer": "Samsung", "Model": "PM9A1"},
        }
    )
    assert nvme is None

    usb_disk = normalize_event_log(
        {
            "log_name": "Microsoft-Windows-Partition/Diagnostic",
            "provider": "Microsoft-Windows-Partition",
            "event_id": 1006,
            "record_id": 42,
            "timestamp": "2026-12-24T01:00:00Z",
            "data": {
                "BusType": "7",
                "Manufacturer": "SanDisk",
                "Model": "Ultra",
                "SerialNumber": "4C53000123",
                "Capacity": "32212254720",
            },
        }
    )
    assert usb_disk is not None
    assert "SanDisk Ultra" in usb_disk.parsed_summary
    assert "30.0 GB" in usb_disk.parsed_summary


def test_correlate_event_logs_with_alt_instance_ids():
    dev = USBDevice(
        fingerprint="USB:0951:1666:{C1}",
        instance_id=r"USB\VID_0951&PID_1666\7&1F8A3C21&0",
        vid="0951",
        pid="1666",
        serial_number="7&1F8A3C21&0",
        serial_is_windows_generated=True,
        raw_metadata={"alt_instance_ids": [r"USBSTOR\Disk&Ven_Kingston&Prod_DT\7&1F8A3C21&0"]},
    )
    evt = normalize_event_log(
        {
            "log_name": "Microsoft-Windows-Partition/Diagnostic",
            "provider": "Microsoft-Windows-Partition",
            "event_id": 1006,
            "timestamp": "2026-12-24T02:14:05Z",
            "instance_id": r"USBSTOR\Disk&Ven_Kingston&Prod_DT\7&1F8A3C21&0",
            "data": {"BusType": "7", "Model": "DT"},
        }
    )
    assert evt is not None
    matched = correlate_event_logs([evt], [dev])
    assert matched == 1
    assert evt.device_fingerprint == dev.fingerprint
