<div align="center">

![USB Sentinel — Windows USB Activity Investigator](docs/banner.svg)

<br/>

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white)](#-live-windows-investigation)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#-quick-start)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](#-architecture)
[![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](#-project-structure)
[![Dependencies](https://img.shields.io/badge/Runtime%20Deps-Zero%20%7C%20Stdlib-22C55E?style=for-the-badge)](#-quick-start)
[![Tests](https://img.shields.io/badge/Tests-25%20Passing-16A34A?style=for-the-badge&logo=pytest&logoColor=white)](#-running-tests)
[![License](https://img.shields.io/badge/License-MIT-8B5CF6?style=for-the-badge)](#-license)

**Endpoint Security & Digital Forensics (DFIR) toolkit that investigates USB device activity on your own Windows computer — zero third-party runtime packages required.**

[✨ Features](#-key-features) • [📸 Screenshots](#-original-app-screenshots) • [🏗️ Architecture](#️-architecture) • [🚀 Quick Start](#-quick-start) • [📋 Event Logs](#-windows-event-log-coverage) • [🛡️ Security](#️-forensic-accuracy--security-hardening)

</div>

---

## ✨ Key Features

| | Feature | What It Does |
| :---: | :--- | :--- |
| 🔌 | **USB Connection History** | Tracks every observed device across scans in SQLite (`WAL` mode, foreign keys) with first-seen, last-connected, last-removed, and repeat-observation counts. |
| 🧬 | **Forensic Device Identifiers** | Extracts `VID`, `PID`, `REV`, `MI`, `ContainerID`, `InstanceId`, port location, `MountedDevices` drive letters (`E:`, `F:`), and hardware serials — automatically flagging **Windows-generated serials** (`WinGen`, 2nd char `&`). |
| ⏱️ | **UTC Connection Timestamps** | Normalizes PnP properties (`DEVPKEY_Device_FirstInstallDate`, `LastArrivalDate`, `LastRemovalDate`) and Windows Event Log timestamps into ISO 8601 UTC. |
| 🏷️ | **Smart Device Classification** | Classifies USB devices into 12+ categories (`Mass Storage`, `HID`, `Composite HID + Storage`, `Security Token`, `Mobile / WPD`, `Imaging / Camera`, `Network`, `Audio`, `Bluetooth`, `Printer`, `Serial`, `Bus / Hub`) using exact class-code matching and VID lookup. |
| ✅ | **Baseline & Trust Tracking** | Preserves analyst trust decisions (`trusted`, `known`, `unknown`, `flagged`) and investigation notes across rescans; automatically resolves open `unknown_device` alerts when a device is trusted. |
| 🚨 | **Unknown Device Alerts & Risk Score** | Explainable **0–100** risk engine detecting unknown devices, mass storage exposure, programmable HID/microcontroller VIDs (e.g., Teensy `16C0`), composite HID+Storage interfaces, driver failures, Security `6416` events, and off-hours arrivals — with optional **Windows Toast Notifications**. |
| 📜 | **Windows Event Log Analysis** | Collects, filters, parses, and correlates `DriverFrameworks-UserMode`, `Kernel-PnP`, `Partition/Diagnostic 1006`, `System` (`UserPnp`, `Disk`, `NTFS`), and optional Admin `Security 6416`. |
| 🧭 | **Unified Investigation Timeline** | Merges PnP/registry connection history, Windows Event Logs, and raised alerts into one filterable chronological timeline. |
| 📊 | **Multi-Format Forensic Reports** | Exports self-contained offline **HTML** (interactive search/filter, print-ready), **JSON**, **CSV** (formula-injection safe), and **Markdown** reports. |

---

## 📸 Original App Screenshots

> All screenshots below are **real captures** rendered directly from USB Sentinel's built-in Windows 11 Pro demo dataset (`python3 -m usb_sentinel demo --reset`) — showing both the self-contained **HTML forensic report** and live **ANSI-colored CLI output**.

### 🖥️ Forensic HTML Report — Executive Overview & KPIs
![USB Sentinel HTML Forensic Report — Executive Dashboard Overview](docs/screenshots/dashboard_overview.png)

### 🔍 Device Inventory, Identifiers & Explainable Risk Breakdown
Shows live presence, `MountedDevices` drive letters (`E:`, `F:`), `WinGen` synthetic serial tags, trust badges, and expandable **`Why?`** risk explanations.
![USB Sentinel Device Inventory and Risk Assessment Table](docs/screenshots/device_inventory.png)

### 🚨 Security & Unknown Device Alerts
Deduplicated alerts across `CRITICAL`, `HIGH`, and `MEDIUM` severities — catching an unknown composite programmable HID (`16C0:0486`) and an off-hours Kingston flash drive (`0951:1666`).
![USB Sentinel Security and Unknown Device Alerts Panel](docs/screenshots/alerts_panel.png)

### 🧭 Unified Investigation Timeline
![USB Sentinel Unified Chronological Investigation Timeline](docs/screenshots/timeline.png)

<details>
<summary><strong>📜 Expand: Windows Event Log Analysis Panel Screenshot</strong></summary>

<br/>

![USB Sentinel Windows Event Log Analysis Table](docs/screenshots/event_logs.png)

</details>

### ⌨️ Command-Line Interface (Colorized Terminal Output)
![USB Sentinel CLI Device Inventory and Open Alerts](docs/screenshots/cli_overview.png)

<details>
<summary><strong>🔬 Expand: CLI Single-Device Forensic Deep Dive Screenshot</strong></summary>

<br/>

![USB Sentinel CLI Forensic Deep Dive for Kingston DataTraveler 3.0](docs/screenshots/cli_device_detail.png)

</details>

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph WIN["🪟 Windows Artifacts"]
        A["PnP &amp; DEVPKEY<br/>Timestamps"]
        B["USBSTOR / Enum\\USB<br/>&amp; MountedDevices"]
        C["Windows Event Logs<br/>(PnP, Partition, NTFS, 6416)"]
    end

    subgraph PS["⚡ PowerShell 5.1 / 7+"]
        D["collect_usb.ps1<br/>(UTF-8 JSON)"]
        T["notify_toast.ps1<br/>(Toast / Balloon)"]
    end

    subgraph PY["🐍 Python Core (Stdlib Only)"]
        P["parser.py<br/>VID/PID/Serial &amp; Merge"]
        CL["classifier.py<br/>12+ Categories"]
        EV["eventlog.py<br/>Catalog &amp; Correlation"]
        DE["detector.py<br/>Risk Score &amp; Alerts"]
        DB[("SQLite (WAL)<br/>devices · events · alerts")]
    end

    subgraph OUT["📤 Outputs"]
        H["HTML · JSON · CSV · MD<br/>Forensic Reports"]
        CLI["Colorized CLI<br/>&amp; Timeline"]
    end

    A & B & C --> D
    D --> P
    P --> CL & EV
    CL & EV --> DB
    DB --> DE
    DE -. "Unknown / Flagged" .-> T
    DB --> H & CLI
```

---

## 🚀 Quick Start

### 🎬 Demo Mode (Any OS — Great for Interviews)

```bash
# 1. Load realistic Windows 11 Pro forensic dataset
python3 -m usb_sentinel demo --reset

# 2. Explore devices, forensic details, alerts, event logs & unified timeline
python3 -m usb_sentinel devices
python3 -m usb_sentinel device "7&1F8A3C21"
python3 -m usb_sentinel alerts --status open
python3 -m usb_sentinel events --event-id 1006
python3 -m usb_sentinel timeline --min-severity low

# 3. Manage trusted baseline & analyst notes
python3 -m usb_sentinel trust 4C530001231029118274 --note "IT-issued encrypted drive"
python3 -m usb_sentinel flag TEENSY_HID_009 --note "Verify physically"

# 4. Generate reports in any format
python3 -m usb_sentinel report --format html --output reports/demo_report.html
python3 -m usb_sentinel report --format json --output reports/demo_report.json
python3 -m usb_sentinel report --format csv  --output reports/demo_devices.csv
python3 -m usb_sentinel report --format md   --output reports/demo_report.md
```

### 🪟 Live Windows Investigation

```powershell
# Standard user scan (gracefully skips Admin-only logs like Security 6416)
python -m usb_sentinel scan --notify

# Full Administrator scan (includes Security Event ID 6416)
python -m usb_sentinel scan --include-security-log --notify

# Continuous background monitoring with Windows Toast alerts
python -m usb_sentinel monitor --interval 15 --notify

# Or use the PowerShell convenience wrapper
.\scripts\run_sentinel.ps1 scan -IncludeSecurityLog
.\scripts\run_sentinel.ps1 report -Format html -Output .\reports\usb_report.html
```

> **💡 Tip:** On some Windows systems, `DriverFrameworks-UserMode/Operational` is disabled by default. Enable it in an elevated PowerShell prompt:
> ```powershell
> wevtutil sl Microsoft-Windows-DriverFrameworks-UserMode/Operational /e:true
> ```

### 📦 Offline Collection & Analysis

```powershell
# Export snapshot from target Windows host:
.\scripts\collect_usb.ps1 -OutputPath .\usb_snapshot.json -IncludeSecurityLog
```

```bash
# Analyze on any workstation (Windows, Linux, or macOS):
python3 -m usb_sentinel import usb_snapshot.json
python3 -m usb_sentinel report -f html -o reports/investigation.html
```

---

## 📋 Windows Event Log Coverage

| Log Channel | Event IDs | Forensic Value |
| :--- | :--- | :--- |
| `DriverFrameworks-UserMode/Operational` | `2003–2010`, `2100–2106`, `10000–10002` | UMDF arrivals, removals, driver loads, surprise disconnects |
| `Kernel-PnP/Configuration` | `400`, `401`, `410`, `411`, `420`, `430`, `440–442` | Device configured, started, deleted, start/migration failures |
| `Kernel-PnP/Device Management` | `1000–1002`, `1010`, `1011` | Device interface lifecycle & surprise removal |
| `Partition/Diagnostic` | `1006` | USB disk manufacturer, model, serial number & capacity (filtered by USB `BusType=7`) |
| `System` (`UserPnp`, `Disk`, `NTFS`) | `20001`, `20003`, `11`, `51`, `98`, `140`, `153` | Driver install completion, unsafe removal / delayed write failures |
| `Security` *(optional, Admin)* | `6416` | External device recognized by Windows audit policy |

---

## 🎨 Risk Scoring Breakdown

| Signal | Points | Severity Scale |
| :--- | :---: | :--- |
| Explicitly flagged by analyst | `+55` | 🟢 **0–24** · `LOW` |
| Programmable USB / microcontroller VID (e.g., `16C0`, `2341`, `2E8A`) | `+30` | 🟡 **25–49** · `MEDIUM` |
| Unknown / unreviewed device | `+25` | 🟠 **50–74** · `HIGH` |
| Removable Mass Storage (non-trusted) | `+25` | 🔴 **75–100** · `CRITICAL` |
| Composite HID + Mass Storage interfaces | `+25` | |
| Driver or start failure (`401`, `411`, `2005`) | `+15` | |
| Missing/Windows-generated serial on Mass Storage | `+10` | |
| Unrecognized Vendor ID / unsafe removal / `6416` / off-hours (`22:00–05:59 UTC`) | `+10` each | |

---

## 📁 Project Structure

```text
usb-sentinel/
├── docs/
│   ├── banner.svg                 # Custom vector README header banner
│   └── screenshots/               # Original app HTML report & CLI captures
├── scripts/
│   ├── collect_usb.ps1            # Native Windows PowerShell 5.1 / 7+ artifact collector
│   ├── notify_toast.ps1           # Windows Toast notification helper (+ balloon fallback)
│   └── run_sentinel.ps1           # Convenience Windows launcher
├── usb_sentinel/
│   ├── models.py                  # Domain dataclasses & constants
│   ├── parser.py                  # VID/PID/Serial parsing, UTC timestamps & merging
│   ├── classifier.py              # USB class-code matching, VID lookup & categories
│   ├── eventlog.py                # Event ID catalog, XML parsing & correlation
│   ├── database.py                # SQLite persistence (WAL, FK, trust preservation)
│   ├── detector.py                # Risk scoring, deduplicated alerts & toast hook
│   ├── collector.py               # Live PowerShell runner, BOM-safe importer & demo loader
│   ├── timeline.py                # Unified chronological timeline builder
│   ├── reporter.py                # HTML, JSON, CSV & Markdown report generators
│   ├── sample_data.py             # Built-in Windows 11 Pro demo dataset
│   └── cli.py                     # Full argparse CLI with ANSI colors
├── samples/
│   └── sample_collection.json     # Ready-to-import sample collector JSON
└── tests/                         # 25 unit & end-to-end pytest checks
```

---

## 🛡️ Forensic Accuracy & Security Hardening

- **Self-reported descriptors:** USB `VID`/`PID`/serial fields can be spoofed by malicious hardware (e.g., BadUSB). Treat classifications and risk scores as investigative leads and corroborate with physical inspection and event logs.
- **Windows-generated serials:** When hardware lacks a unique serial descriptor, Windows synthesizes an ID whose second character is `&` (e.g., `7&1F8A3C21&0`). USB Sentinel flags these explicitly and correlates child `USBSTOR\` records via `ContainerID` / `alt_instance_ids` instead of synthetic serials.
- **Defensive engineering:**
  - Parameterized SQLite queries (`?`) throughout — immune to SQL injection.
  - Self-contained HTML reports escape every dynamic field via `html.escape(..., quote=True)` with zero external CDN dependencies.
  - CSV exports neutralize formula injection (`=`, `+`, `@`, `\t`, `\r`, non-numeric `-`).
  - PowerShell subprocess calls use explicit argument arrays (no `shell=True`, no `Invoke-Expression`, no `Add-Type` P/Invoke in the collector).
  - Double BOM safety (`utf-8-sig` on import, UTF-8 without BOM on PowerShell write).
- **Authorized use only:** Designed exclusively for investigating your own computer or systems where you hold explicit authorization.

---

## 🧪 Running Tests

```bash
python3 -m pytest -v
```

---

## 📄 License

Released under the [MIT License](pyproject.toml).
