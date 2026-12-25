"""USB device classification and vendor ID lookup.

Note: USB Vendor IDs (VID) and Product IDs (PID) are self-reported by the device
and can be spoofed by malicious hardware (e.g., BadUSB / keystroke injectors).
Classification results are forensic indicators, not cryptographic proof of identity.
"""

from __future__ import annotations

import re
from typing import Dict, Optional, Set, Tuple

from .models import USBDevice

# Curated subset of well-known USB Vendor IDs (uppercase 4-hex-digit strings)
KNOWN_VENDORS: Dict[str, str] = {
    "03F0": "HP Inc.",
    "0403": "FTDI (USB Serial)",
    "0424": "Microchip / SMSC",
    "045E": "Microsoft Corp.",
    "046D": "Logitech Inc.",
    "047D": "Kensington",
    "0483": "STMicroelectronics",
    "04B8": "Seiko Epson",
    "04CA": "Lite-On Technology",
    "04D8": "Microchip Technology",
    "04E8": "Samsung Electronics",
    "04F2": "Chicony Electronics",
    "050D": "Belkin",
    "0525": "Netchip / Linux USB Gadget",
    "054C": "Sony Corp.",
    "056A": "Wacom",
    "058F": "Alcor Micro",
    "05AC": "Apple Inc.",
    "05DC": "Lexar Media",
    "05E3": "Genesys Logic",
    "064E": "Suyin Corp.",
    "067B": "Prolific Technology",
    "0781": "SanDisk Corp.",
    "07B4": "Olympus",
    "090C": "Silicon Motion",
    "0930": "Toshiba",
    "0951": "Kingston Technology",
    "0B05": "ASUSTek Computer",
    "0B95": "ASIX Electronics",
    "0BC2": "Seagate Technology",
    "0BDA": "Realtek Semiconductor",
    "0C45": "Microdia / Sonix",
    "0CF3": "Qualcomm Atheros",
    "0D8C": "C-Media Electronics",
    "0E8D": "MediaTek",
    "0F0D": "HORI",
    "1004": "LG Electronics",
    "1050": "Yubico",
    "1058": "Western Digital",
    "10C4": "Silicon Labs",
    "125F": "ADATA Technology",
    "13FE": "Phison Electronics",
    "152D": "JMicron Technology",
    "1532": "Razer USA",
    "154B": "PNY Technologies",
    "16C0": "Van Ooijen / PJRC (Teensy)",
    "16D0": "MCS / Digispark",
    "174C": "ASMedia Technology",
    "17EF": "Lenovo",
    "18A5": "Verbatim",
    "18D1": "Google LLC",
    "19D2": "ZTE Corp.",
    "1A40": "Terminus Technology",
    "1A86": "QinHeng Electronics (CH340)",
    "1B1C": "Corsair",
    "1D6B": "Linux Foundation",
    "1F75": "Innostor Technology",
    "2109": "VIA Labs",
    "214B": "Huasheng Electronics",
    "22B8": "Motorola PCS",
    "2341": "Arduino SA",
    "239A": "Adafruit Industries",
    "25A7": "Areson Technology",
    "2717": "Xiaomi Inc.",
    "28DE": "Valve Corp.",
    "291A": "Anker Innovations",
    "2E8A": "Raspberry Pi Foundation",
    "303A": "Espressif Systems",
    "413C": "Dell Inc.",
    "8087": "Intel Corp.",
    "8564": "Transcend Information",
    "9025": "Arduino / Generic ATmega",
    "F055": "MicroPython / Generic",
}

# VIDs associated with programmable microcontrollers or USB gadget/HID prototyping hardware
PROGRAMMABLE_HID_VIDS: Set[str] = {
    "0525",  # Linux USB Gadget (often used on Raspberry Pi Zero / Bash Bunny)
    "16C0",  # PJRC Teensy
    "16D0",  # Digispark / ATTiny85
    "2341",  # Arduino SA
    "239A",  # Adafruit
    "2E8A",  # Raspberry Pi Pico / RP2040
    "303A",  # Espressif ESP32-S2/S3 native USB
    "9025",  # Arduino compatible
    "F055",  # MicroPython
}

# Windows Device Setup Class GUIDs
CLASS_GUID_MAP: Dict[str, Tuple[str, str]] = {
    "{36FC9E60-C465-11CF-8056-444553540000}": ("Bus / Hub", "USB Controller / Hub"),
    "{4D36E967-E325-11CE-BFC1-08002BE10318}": ("Mass Storage", "Disk Drive"),
    "{745A17A0-74D3-11D0-B6FE-00A0C90F57DA}": ("HID", "Human Interface Device"),
    "{4D36E96B-E325-11CE-BFC1-08002BE10318}": ("HID", "Keyboard"),
    "{4D36E96F-E325-11CE-BFC1-08002BE10318}": ("HID", "Mouse / Pointing"),
    "{EEC5AD98-8080-425F-922A-DABF3DE3F69A}": ("Mobile / WPD", "Portable Device (MTP/PTP)"),
    "{6BDD1FC6-810F-11D0-BEC7-08002BE2092F}": ("Imaging / Camera", "Scanner / Camera"),
    "{CA3E7AB9-B4C3-4AE6-8251-579EF933890F}": ("Imaging / Camera", "Webcam / UVC Camera"),
    "{4D36E96C-E325-11CE-BFC1-08002BE10318}": ("Audio / Media", "USB Audio / Media"),
    "{C166523C-FE0C-4A94-A586-F1A80CFBBF3E}": ("Audio / Media", "Audio Endpoint"),
    "{4D36E972-E325-11CE-BFC1-08002BE10318}": ("Network", "USB Ethernet / Wi-Fi"),
    "{4D36E978-E325-11CE-BFC1-08002BE10318}": ("Serial / Comm", "USB COM Port"),
    "{4D36E979-E325-11CE-BFC1-08002BE10318}": ("Printer", "USB Printer"),
    "{E0CBF06C-CD8B-4647-BB8A-263B43F0F974}": ("Bluetooth", "Bluetooth Radio"),
    "{50DD5230-BA8A-11D1-BF5D-0000F805F530}": ("Security Token", "Smart Card Reader"),
    "{88BAE032-5A81-49F0-BC3D-A4FF138216D6}": ("USB Device", "WinUSB / Vendor Device"),
    "{53D29EF7-377C-4D14-864B-EB3A85769359}": ("Biometric", "Fingerprint / Biometric"),
}


def lookup_vendor(vid: Optional[str]) -> Optional[str]:
    """Return a known vendor name for a 4-hex-digit USB Vendor ID."""
    if not vid:
        return None
    return KNOWN_VENDORS.get(vid.strip().upper())


def is_programmable_hid_vid(vid: Optional[str]) -> bool:
    """Return True if VID belongs to known programmable microcontroller/gadget hardware."""
    if not vid:
        return False
    return vid.strip().upper() in PROGRAMMABLE_HID_VIDS


def _has_usb_class(compat_ids: str, code: str) -> bool:
    """Match USB Class_XX in CompatibleIDs without false-matching SubClass_XX."""
    return bool(re.search(rf"(?<!SUB)CLASS_{re.escape(code)}(?![0-9A-F])", compat_ids, re.IGNORECASE))


def classify_device(device: USBDevice) -> Tuple[str, str]:
    """Classify a USB device into (category, subcategory) using layered forensic signals."""
    instance_upper = (device.instance_id or "").upper()
    dev_class = (device.device_class or "").strip().lower()
    service = (device.service or "").strip().lower()
    guid = (device.class_guid or "").strip().upper()
    text = " ".join(
        filter(
            None,
            [
                device.friendly_name,
                device.description,
                device.bus_description,
                device.manufacturer,
            ],
        )
    ).lower()
    compat_upper = " ".join(device.compatible_ids).upper()
    hw_upper = " ".join(device.hardware_ids).upper()

    # 0. Composite device exposing BOTH HID (03) and Mass Storage (08) — high-value forensic class
    if _has_usb_class(compat_upper, "03") and _has_usb_class(compat_upper, "08"):
        return ("Composite", "Composite HID + Storage")

    # 1. Strongest forensic indicator: USBSTOR / Mass Storage
    if (
        instance_upper.startswith("USBSTOR\\")
        or service in ("usbstor", "uaspstor", "disk")
        or _has_usb_class(compat_upper, "08")
        or dev_class in ("diskdrive", "volume")
        or "mass storage" in text
        or "flash drive" in text
        or "thumb drive" in text
        or "external hdd" in text
        or "portable ssd" in text
    ):
        if "cdrom" in instance_upper or "cdrom" in text or "dvd" in text:
            return ("Mass Storage", "Optical Drive")
        if "card reader" in text or "sdhc" in text or "microsd" in text or "sdxc" in text:
            return ("Mass Storage", "Card Reader")
        if "ssd" in text:
            return ("Mass Storage", "External SSD")
        if "hdd" in text or "elements" in text or "backup plus" in text or "passport" in text:
            return ("Mass Storage", "External HDD")
        return ("Mass Storage", "Flash / Removable Drive")

    # 2. Security Keys / Smart Cards
    if (
        device.vid == "1050"
        or dev_class == "smartcardreader"
        or "fido" in text
        or "yubikey" in text
        or "security key" in text
        or "smart card" in text
        or _has_usb_class(compat_upper, "0B")
    ):
        return ("Security Token", "FIDO / Smart Card")

    # 3. Mobile / WPD / MTP / ADB
    if (
        instance_upper.startswith("SWD\\WPDBUSENUM\\")
        or dev_class == "wpd"
        or service in ("wpdusb", "winusb") and any(k in text for k in ("iphone", "pixel", "galaxy", "android", "mtp", "phone", "ipad"))
        or any(k in text for k in ("iphone", "ipad", "android", "pixel ", "galaxy ", "mtp ", "portable device"))
        or (_has_usb_class(compat_upper, "06") and "SUBCLASS_01" in compat_upper)
    ):
        if "iphone" in text or "ipad" in text or device.vid == "05AC":
            return ("Mobile / WPD", "iOS / Apple Device")
        return ("Mobile / WPD", "Android / MTP Device")

    # 4. HID (Keyboards, Mice, Programmable HID)
    if (
        instance_upper.startswith("HID\\")
        or dev_class in ("hidclass", "keyboard", "mouse")
        or service in ("hidusb", "kbdhid", "mouhid")
        or _has_usb_class(compat_upper, "03")
        or "keyboard" in text
        or "mouse" in text
        or ("receiver" in text and "logitech" in text)
        or "trackpad" in text
        or "gamepad" in text
        or ("controller" in text and "host" not in text)
    ):
        if "keyboard" in text or dev_class == "keyboard" or service == "kbdhid" or "SUBCLASS_01&PROT_01" in compat_upper:
            return ("HID", "Keyboard")
        if "mouse" in text or "trackpad" in text or dev_class == "mouse" or service == "mouhid" or "SUBCLASS_01&PROT_02" in compat_upper:
            return ("HID", "Mouse / Pointing")
        if "gamepad" in text or "xbox" in text or "dualshock" in text or "controller" in text:
            return ("HID", "Game Controller")
        return ("HID", "Human Interface Device")

    # 5. Cameras / Imaging
    if (
        dev_class in ("camera", "image")
        or service in ("usbvideo", "sti")
        or _has_usb_class(compat_upper, "0E")
        or "webcam" in text
        or "camera" in text
        or "scanner" in text
    ):
        if "scanner" in text:
            return ("Imaging / Camera", "Scanner")
        return ("Imaging / Camera", "Webcam / UVC")

    # 6. Audio / Media
    if (
        dev_class in ("media", "audioendpoint")
        or service in ("usbaudio", "usbaudio2")
        or _has_usb_class(compat_upper, "01")
        or any(k in text for k in ("headset", "microphone", "speaker", "audio", "dac", "soundbar"))
    ):
        if "microphone" in text or " mic " in f" {text} ":
            return ("Audio / Media", "Microphone")
        if "headset" in text or "headphone" in text or "earbuds" in text:
            return ("Audio / Media", "Headset / Headphones")
        return ("Audio / Media", "USB Audio")

    # 7. Network adapters
    if (
        dev_class == "net"
        or (_has_usb_class(compat_upper, "02") and "SUBCLASS_06" in compat_upper)
        or (_has_usb_class(compat_upper, "E0") and "SUBCLASS_01&PROT_03" in compat_upper)
        or any(k in text for k in ("ethernet", "lan adapter", "gigabit", "wi-fi", "wifi", "wireless adapter", "rndis", "network adapter"))
    ):
        if "rndis" in text:
            return ("Network", "USB Tethering / RNDIS")
        if "wi-fi" in text or "wifi" in text or "wireless" in text:
            return ("Network", "USB Wi-Fi Adapter")
        return ("Network", "USB Ethernet Adapter")

    # 8. Bluetooth
    if dev_class == "bluetooth" or (_has_usb_class(compat_upper, "E0") and "SUBCLASS_01&PROT_01" in compat_upper) or "bluetooth" in text:
        return ("Bluetooth", "Bluetooth Radio")

    # 9. Printers
    if dev_class == "printer" or _has_usb_class(compat_upper, "07") or "printer" in text or "laserjet" in text or "deskjet" in text:
        return ("Printer", "USB Printer")

    # 10. USB Serial / Microcontroller COM ports
    if (
        dev_class == "ports"
        or service in ("usbser", "ftser2k", "silabser", "ch341ser_a64")
        or (_has_usb_class(compat_upper, "02") and "SUBCLASS_02" in compat_upper)
        or any(k in text for k in ("serial", "uart", "ch340", "ft232", "cp210", "arduino", "pico", "esp32", "teensy"))
    ):
        return ("Serial / Comm", "USB Serial / Dev Board")

    # 11. USB Hubs / Root Hubs
    if (
        "ROOT_HUB" in instance_upper
        or "ROOT_HUB" in hw_upper
        or service in ("usbhub", "usbhub3")
        or _has_usb_class(compat_upper, "09")
        or "hub" in text
    ):
        if "root" in text or "ROOT_HUB" in instance_upper:
            return ("Bus / Hub", "Root Hub")
        return ("Bus / Hub", "External USB Hub")

    # 12. Composite device container
    if service == "usbccgp" or "USB\\COMPOSITE" in compat_upper or "composite device" in text:
        return ("Composite", "USB Composite Device")

    # 13. Class GUID fallback
    if guid in CLASS_GUID_MAP:
        return CLASS_GUID_MAP[guid]

    return ("Unknown", "Unclassified")
