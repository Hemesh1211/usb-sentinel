"""Tests for USB identifier parsing, timestamps, and collector payload merging."""

from __future__ import annotations

from usb_sentinel.parser import (
    build_fingerprint,
    clean_inf_string,
    is_windows_generated_serial,
    normalize_mount_point,
    normalize_timestamp,
    parse_instance_id,
    parse_snapshot,
    parse_usbstor_device_key,
)
from usb_sentinel.sample_data import build_sample_payload


def test_clean_inf_string():
    assert clean_inf_string("@disk.inf,%disk_devdesc%;Disk drive") == "Disk drive"
    assert clean_inf_string("Plain Name") == "Plain Name"
    assert clean_inf_string("") == ""
    assert clean_inf_string(None) == ""


def test_normalize_timestamp_formats():
    assert normalize_timestamp("2026-12-24T09:30:00Z") == "2026-12-24T09:30:00Z"
    assert normalize_timestamp("2026-12-24T09:30:00.1234567+02:00") == "2026-12-24T07:30:00Z"
    assert normalize_timestamp("/Date(1700000000000)/") == "2023-11-14T22:13:20Z"
    assert normalize_timestamp("2026-12-24 08:15:30") == "2026-12-24T08:15:30Z"
    assert normalize_timestamp("") is None
    assert normalize_timestamp("not-a-date") is None


def test_windows_generated_serial_detection():
    assert is_windows_generated_serial("7&1F8A3C21&0") is True
    assert is_windows_generated_serial("5&2C9F812&0&2") is True
    assert is_windows_generated_serial("4C530001231029118274") is False
    assert is_windows_generated_serial("RFCW2049XKZ") is False
    assert is_windows_generated_serial("") is False
    assert is_windows_generated_serial(None) is False


def test_parse_instance_id_variants():
    usb = parse_instance_id(r"USB\VID_0781&PID_5581&REV_0100\4C530001231029118274")
    assert usb["vid"] == "0781"
    assert usb["pid"] == "5581"
    assert usb["revision"] == "0100"
    assert usb["serial_number"] == "4C530001231029118274"

    usbstor = parse_instance_id(r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001231029118274&0")
    assert usbstor["vendor_hint"] == "SanDisk"
    assert usbstor["product_hint"] == "Ultra"
    assert usbstor["revision"] == "1.00"
    assert usbstor["serial_number"] == "4C530001231029118274"

    usbstor_wg = parse_instance_id(r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP\7&1F8A3C21&0")
    assert usbstor_wg["serial_number"] == "7&1F8A3C21&0"
    assert is_windows_generated_serial(usbstor_wg["serial_number"]) is True

    mi = parse_instance_id(r"USB\VID_046D&PID_C52B&MI_01\6&2A1B3C4D&0&0001")
    assert mi["interface"] == "01"


def test_parse_usbstor_device_key():
    parsed = parse_usbstor_device_key("Disk&Ven_Western_Digital&Prod_Elements_25A2&Rev_1019")
    assert parsed["device_type"] == "Disk"
    assert parsed["vendor_hint"] == "Western Digital"
    assert parsed["product_hint"] == "Elements 25A2"
    assert parsed["revision"] == "1019"


def test_build_fingerprint_stability():
    fp1 = build_fingerprint(r"USB\VID_0781&PID_5581\ABC123", "0781", "5581", "ABC123", False)
    fp2 = build_fingerprint(r"USB\VID_0781&PID_5581\ABC123", "0781", "5581", "abc123", False)
    assert fp1 == fp2 == "USB:0781:5581:ABC123"

    wg_fp = build_fingerprint(
        r"USB\VID_0951&PID_1666\7&1F8A3C21&0",
        "0951",
        "1666",
        "7&1F8A3C21&0",
        True,
        container_id="{AAA}",
    )
    assert wg_fp == "USB:0951:1666:{AAA}"


def test_normalize_mount_point():
    assert normalize_mount_point(r"\DosDevices\e:") == "E:"
    assert normalize_mount_point(r"\??\Volume{1234}") == r"\??\Volume{1234}"


def test_parse_snapshot_merges_usbstor_and_mounted_devices():
    payload = build_sample_payload()
    snap = parse_snapshot(payload, source_mode="demo")

    sandisk = [d for d in snap.devices if d.vid == "0781" and d.pid == "5581"]
    assert len(sandisk) == 1
    sd = sandisk[0]
    assert "pnp" in sd.sources
    assert "usbstor_registry" in sd.sources
    assert "usb_registry" in sd.sources
    assert "E:" in sd.mount_points
    assert sd.category == "Mass Storage"
    assert sd.serial_is_windows_generated is False

    kingston = [d for d in snap.devices if d.vid == "0951" and d.pid == "1666"]
    assert len(kingston) == 1
    kd = kingston[0]
    assert "F:" in kd.mount_points
    assert kd.serial_is_windows_generated is True
    assert any("USBSTOR" in x for x in kd.raw_metadata.get("alt_instance_ids", []))
    # Ensure Kingston Partition/Diagnostic 1006 & NTFS 140 correlated via alt_instance_ids
    kd_events = [e for e in snap.event_logs if e.device_fingerprint == kd.fingerprint]
    kd_ids = {e.event_id for e in kd_events}
    assert {6416, 1006, 140, 1011}.issubset(kd_ids)
