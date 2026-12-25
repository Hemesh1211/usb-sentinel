"""Tests for USB device classification and vendor lookup."""

from __future__ import annotations

from usb_sentinel.classifier import classify_device, is_programmable_hid_vid, lookup_vendor
from usb_sentinel.models import USBDevice


def test_lookup_vendor_and_programmable_hid():
    assert lookup_vendor("0781") == "SanDisk Corp."
    assert lookup_vendor("046d") == "Logitech Inc."
    assert lookup_vendor("DEAD") is None
    assert is_programmable_hid_vid("16C0") is True
    assert is_programmable_hid_vid("2341") is True
    assert is_programmable_hid_vid("046D") is False


def test_classify_devices_across_categories():
    cases = [
        (
            USBDevice(fingerprint="1", instance_id=r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra\123&0"),
            "Mass Storage",
        ),
        (
            USBDevice(fingerprint="2", instance_id=r"USB\VID_1050&PID_0407\Y1", vid="1050", friendly_name="YubiKey"),
            "Security Token",
        ),
        (
            USBDevice(fingerprint="3", instance_id=r"USB\VID_04E8&PID_6860\S1", device_class="WPD", friendly_name="Galaxy S24"),
            "Mobile / WPD",
        ),
        (
            USBDevice(fingerprint="4", instance_id=r"USB\VID_413C&PID_2113\K1", device_class="Keyboard", friendly_name="Dell Keyboard"),
            "HID",
        ),
        (
            USBDevice(fingerprint="5", instance_id=r"USB\VID_046D&PID_085E\C1", device_class="Camera", friendly_name="BRIO Webcam"),
            "Imaging / Camera",
        ),
        (
            USBDevice(fingerprint="6", instance_id=r"USB\VID_0BDA&PID_8153\N1", device_class="Net", friendly_name="Realtek Gigabit LAN"),
            "Network",
        ),
        (
            USBDevice(fingerprint="7", instance_id=r"USB\VID_0D8C&PID_0014\A1", device_class="MEDIA", friendly_name="USB Headset"),
            "Audio / Media",
        ),
        (
            USBDevice(fingerprint="8", instance_id=r"USB\ROOT_HUB30\4&1&0", service="USBHUB3", friendly_name="USB Root Hub"),
            "Bus / Hub",
        ),
        (
            USBDevice(fingerprint="9", instance_id=r"USB\VID_1234&PID_5678\Z1", friendly_name="Mystery Box"),
            "Unknown",
        ),
    ]
    for dev, expected in cases:
        cat, _ = classify_device(dev)
        assert cat == expected, f"Expected {expected} for {dev.friendly_name}, got {cat}"


def test_subclass_code_does_not_false_match_class_code():
    webcam = USBDevice(
        fingerprint="CAM:1",
        instance_id=r"USB\VID_046D&PID_085E\CAM1",
        device_class="Camera",
        service="usbvideo",
        friendly_name="Logitech BRIO 4K Webcam",
        compatible_ids=["USB\\Class_0E&SubClass_03&Prot_00"],
    )
    assert classify_device(webcam) == ("Imaging / Camera", "Webcam / UVC")

    composite = USBDevice(
        fingerprint="COMP:1",
        instance_id=r"USB\VID_16C0&PID_0486\T1",
        device_class="HIDClass",
        service="usbccgp",
        friendly_name="Generic HID Composite Device",
        compatible_ids=[
            "USB\\COMPOSITE",
            "USB\\Class_03&SubClass_01&Prot_01",
            "USB\\Class_08&SubClass_06&Prot_50",
        ],
    )
    assert classify_device(composite) == ("Composite", "Composite HID + Storage")
