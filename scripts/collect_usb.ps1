<#
.SYNOPSIS
    Collects Windows USB device forensic artifacts, registry entries, mounted devices,
    and USB-related Windows Event Logs into a structured JSON document.

.DESCRIPTION
    Designed for Windows PowerShell 5.1 and PowerShell 7+.
    Works in standard user context (with graceful degradation) and collects additional
    artifacts (such as Security Event ID 6416) when executed as Administrator.

.PARAMETER OutputPath
    Optional file path for UTF-8 (no BOM) JSON output. When omitted, JSON is written to stdout.

.PARAMETER MaxEventsPerLog
    Maximum number of events to read per Windows Event Log channel. Default: 500.

.PARAMETER LookbackDays
    How many days back to search Windows Event Logs. Default: 90.

.PARAMETER IncludeSecurityLog
    Attempt to query the Security event log for Event ID 6416 (requires Administrator privileges).

.EXAMPLE
    .\collect_usb.ps1 -OutputPath .\usb_snapshot.json -IncludeSecurityLog
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "",

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 50000)]
    [int]$MaxEventsPerLog = 500,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$LookbackDays = 90,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeSecurityLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Warnings = New-Object System.Collections.Generic.List[string]

function Add-WarningMessage {
    param([string]$Message)
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        $Warnings.Add($Message)
    }
}

function ConvertTo-IsoUtc {
    param([object]$Value)
    if ($null -eq $Value) {
        return $null
    }
    try {
        if ($Value -is [DateTimeOffset]) {
            return $Value.ToUniversalTime().ToString("o")
        }
        if ($Value -is [DateTime]) {
            if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
                return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Local).ToUniversalTime().ToString("o")
            }
            return $Value.ToUniversalTime().ToString("o")
        }
        $str = [string]$Value
        if ([string]::IsNullOrWhiteSpace($str)) {
            return $null
        }
        $parsed = [DateTimeOffset]::Parse($str, [System.Globalization.CultureInfo]::InvariantCulture)
        return $parsed.ToUniversalTime().ToString("o")
    } catch {
        return $null
    }
}

function ConvertTo-StringArray {
    param([object]$Value)
    $result = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Value) {
        return @()
    }
    if ($Value -is [string]) {
        if (-not [string]::IsNullOrWhiteSpace($Value)) {
            $result.Add($Value)
        }
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) {
            if ($null -ne $item) {
                $s = [string]$item
                if (-not [string]::IsNullOrWhiteSpace($s)) {
                    $result.Add($s)
                }
            }
        }
    } else {
        $s = [string]$Value
        if (-not [string]::IsNullOrWhiteSpace($s)) {
            $result.Add($s)
        }
    }
    return @($result.ToArray())
}

function Get-SafeRegistryValue {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $item -and ($item.PSObject.Properties.Name -contains $Name)) {
            return $item.$Name
        }
    } catch {
        return $null
    }
    return $null
}

function Test-IsAdministrator {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-PnpPropertyMap {
    param([string]$InstanceId)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($InstanceId)) {
        return $map
    }
    $targetKeys = @(
        "DEVPKEY_Device_FirstInstallDate",
        "DEVPKEY_Device_LastArrivalDate",
        "DEVPKEY_Device_LastRemovalDate",
        "DEVPKEY_Device_InstallDate",
        "DEVPKEY_Device_BusReportedDeviceDesc",
        "DEVPKEY_Device_Parent",
        "DEVPKEY_Device_LocationInfo",
        "DEVPKEY_Device_ContainerId",
        "DEVPKEY_Device_Service",
        "DEVPKEY_Device_Class",
        "DEVPKEY_Device_ClassGuid",
        "DEVPKEY_Device_Manufacturer"
    )
    try {
        $props = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $targetKeys -ErrorAction SilentlyContinue
        foreach ($prop in $props) {
            if ($null -eq $prop -or $null -eq $prop.Data) {
                continue
            }
            $keyName = [string]$prop.KeyName
            $val = $prop.Data
            if ($keyName -like "*Date") {
                $map[$keyName] = ConvertTo-IsoUtc $val
            } else {
                $map[$keyName] = [string]$val
            }
        }
    } catch {
        # Some virtual or removed devices do not expose all DEVPKEY properties.
    }
    return $map
}

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$EventRecord)
    $data = @{}
    try {
        $xmlText = $EventRecord.ToXml()
        if ([string]::IsNullOrWhiteSpace($xmlText)) {
            return $data
        }
        [xml]$xmlDoc = $xmlText
        if ($null -eq $xmlDoc.Event) {
            return $data
        }
        # Standard EventData section
        if ($null -ne $xmlDoc.Event.EventData -and $null -ne $xmlDoc.Event.EventData.Data) {
            $index = 0
            foreach ($node in @($xmlDoc.Event.EventData.Data)) {
                $name = $null
                if ($node -is [System.Xml.XmlElement]) {
                    $name = $node.GetAttribute("Name")
                    $text = $node.InnerText
                } else {
                    $text = [string]$node
                }
                if ([string]::IsNullOrWhiteSpace($name)) {
                    $name = "param_$index"
                }
                if ($null -ne $text -and $text -ne "") {
                    $data[$name] = $text
                }
                $index++
            }
        }
        # UserData section (used by DriverFrameworks-UserMode / Kernel-PnP)
        if ($null -ne $xmlDoc.Event.UserData) {
            foreach ($child in @($xmlDoc.Event.UserData.ChildNodes)) {
                if ($child -is [System.Xml.XmlElement]) {
                    foreach ($sub in @($child.ChildNodes)) {
                        if ($sub -is [System.Xml.XmlElement]) {
                            $subName = $sub.LocalName
                            if (-not [string]::IsNullOrWhiteSpace($subName) -and -not [string]::IsNullOrWhiteSpace($sub.InnerText)) {
                                if (-not $data.ContainsKey($subName)) {
                                    $data[$subName] = $sub.InnerText
                                }
                            }
                            foreach ($attr in @($sub.Attributes)) {
                                $attrKey = "{0}_{1}" -f $subName, $attr.LocalName
                                if (-not [string]::IsNullOrWhiteSpace($attr.Value) -and -not $data.ContainsKey($attrKey)) {
                                    $data[$attrKey] = $attr.Value
                                }
                            }
                        }
                    }
                    foreach ($attr in @($child.Attributes)) {
                        if (-not [string]::IsNullOrWhiteSpace($attr.Value) -and -not $data.ContainsKey($attr.LocalName)) {
                            $data[$attr.LocalName] = $attr.Value
                        }
                    }
                }
            }
        }
    } catch {
        # Leave event data empty if XML parsing fails for an individual event.
    }
    return $data
}

function Get-UsbEventLogs {
    param(
        [datetime]$StartTime,
        [int]$MaxEvents,
        [switch]$QuerySecurity
    )
    $collected = New-Object System.Collections.Generic.List[object]

    $queries = @(
        @{
            Label = "DriverFrameworks-UserMode/Operational"
            Filter = @{
                LogName   = "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
                Id        = @(2003, 2004, 2005, 2006, 2010, 2100, 2101, 2102, 2105, 2106, 10000, 10001, 10002)
                StartTime = $StartTime
            }
            UsbFilterOnly = $false
        },
        @{
            Label = "Kernel-PnP/Configuration"
            Filter = @{
                LogName   = "Microsoft-Windows-Kernel-PnP/Configuration"
                Id        = @(400, 401, 410, 411, 420, 430, 440, 441, 442)
                StartTime = $StartTime
            }
            UsbFilterOnly = $true
        },
        @{
            Label = "Kernel-PnP/Device Management"
            Filter = @{
                LogName   = "Microsoft-Windows-Kernel-PnP/Device Management"
                Id        = @(1000, 1001, 1002, 1010, 1011)
                StartTime = $StartTime
            }
            UsbFilterOnly = $true
        },
        @{
            Label = "Partition/Diagnostic"
            Filter = @{
                LogName   = "Microsoft-Windows-Partition/Diagnostic"
                Id        = @(1006)
                StartTime = $StartTime
            }
            UsbFilterOnly = $false
        },
        @{
            Label = "System (UserPnp)"
            Filter = @{
                LogName      = "System"
                ProviderName = @("Microsoft-Windows-UserPnp")
                Id           = @(20001, 20003)
                StartTime    = $StartTime
            }
            UsbFilterOnly = $true
        },
        @{
            Label = "System (Disk/NTFS)"
            Filter = @{
                LogName      = "System"
                ProviderName = @("Disk", "Microsoft-Windows-Ntfs")
                Id           = @(11, 51, 98, 140, 153)
                StartTime    = $StartTime
            }
            UsbFilterOnly = $false
        }
    )

    if ($QuerySecurity) {
        $queries += @{
            Label = "Security (External Device 6416)"
            Filter = @{
                LogName   = "Security"
                Id        = @(6416)
                StartTime = $StartTime
            }
            UsbFilterOnly = $true
        }
    }

    foreach ($q in $queries) {
        $label = $q.Label
        try {
            $events = @(Get-WinEvent -FilterHashtable $q.Filter -MaxEvents $MaxEvents -ErrorAction Stop)
            foreach ($evt in $events) {
                $message = ""
                try {
                    $message = [string]$evt.Message
                } catch {
                    $message = ""
                }
                $dataMap = Get-EventDataMap -EventRecord $evt
                $instanceHint = ""
                foreach ($k in @("DeviceInstanceId", "DeviceId", "InstanceId", "deviceId", "instanceId", "TargetInstanceId")) {
                    if ($dataMap.ContainsKey($k) -and -not [string]::IsNullOrWhiteSpace($dataMap[$k])) {
                        $instanceHint = [string]$dataMap[$k]
                        break
                    }
                }
                if ($q.UsbFilterOnly) {
                    $haystack = ("{0} {1}" -f $instanceHint, $message)
                    if ($haystack -notmatch "(?i)(USB|USBSTOR|VID_[0-9A-F]{4}|WPDBUSENUM)") {
                        continue
                    }
                }
                $collected.Add([PSCustomObject]@{
                    log_name      = [string]$evt.LogName
                    provider      = [string]$evt.ProviderName
                    event_id      = [int]$evt.Id
                    record_id     = [int64]$evt.RecordId
                    level         = [string]$evt.LevelDisplayName
                    timestamp     = ConvertTo-IsoUtc $evt.TimeCreated
                    message       = $message
                    instance_id   = $instanceHint
                    data          = $dataMap
                    task          = [string]$evt.TaskDisplayName
                    computer_name = [string]$evt.MachineName
                })
            }
        } catch [Exception] {
            $errMsg = $_.Exception.Message
            if ($errMsg -match "(?i)No events were found") {
                continue
            }
            if ($errMsg -match "(?i)disabled|could not be found|not exist") {
                Add-WarningMessage ("Event log skipped ({0}): log disabled or unavailable." -f $label)
            } elseif ($errMsg -match "(?i)unauthorized|access is denied|privilege") {
                Add-WarningMessage ("Event log skipped ({0}): insufficient permissions (run as Administrator)." -f $label)
            } else {
                Add-WarningMessage ("Event log error ({0}): {1}" -f $label, $errMsg)
            }
        }
    }

    return @($collected.ToArray())
}

# 1. Host metadata
$osInfo = $null
try {
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
} catch {
    $osInfo = $null
}

$isAdmin = Test-IsAdministrator
$meta = [PSCustomObject]@{
    schema_version     = "1.0"
    collector          = "collect_usb.ps1"
    collected_at       = [DateTimeOffset]::UtcNow.ToString("o")
    computer_name      = $env:COMPUTERNAME
    username           = $env:USERNAME
    is_admin           = $isAdmin
    powershell_version = $PSVersionTable.PSVersion.ToString()
    os_version         = if ($null -ne $osInfo) { [string]$osInfo.Caption } else { [System.Environment]::OSVersion.VersionString }
    os_build           = if ($null -ne $osInfo) { [string]$osInfo.BuildNumber } else { "" }
    lookback_days      = $LookbackDays
    max_events_per_log = $MaxEventsPerLog
}

if (-not $isAdmin) {
    Add-WarningMessage "Running without Administrator privileges; Security log (Event ID 6416) and some device properties may be restricted."
}

# 2. PnP Devices (connected and disconnected)
$pnpDevices = New-Object System.Collections.Generic.List[object]
$pnpCommand = Get-Command -Name Get-PnpDevice -ErrorAction SilentlyContinue
if ($null -ne $pnpCommand) {
    try {
        $rawPnp = @(Get-PnpDevice -PresentOnly:$false -ErrorAction Stop | Where-Object {
            $_.InstanceId -match "^(?i)(USB\\|USBSTOR\\|HID\\VID_|SWD\\WPDBUSENUM\\)"
        })
        foreach ($dev in $rawPnp) {
            $propMap = Get-PnpPropertyMap -InstanceId $dev.InstanceId
            $problemVal = $null
            if ($dev.PSObject.Properties.Name -contains "Problem") {
                $problemVal = [string]$dev.Problem
            }
            $hwIds = @()
            $compatIds = @()
            if ($dev.PSObject.Properties.Name -contains "HardwareID") {
                $hwIds = ConvertTo-StringArray $dev.HardwareID
            }
            if ($dev.PSObject.Properties.Name -contains "CompatibleID") {
                $compatIds = ConvertTo-StringArray $dev.CompatibleID
            }
            $presentVal = $false
            if ($dev.PSObject.Properties.Name -contains "Present") {
                $presentVal = [bool]$dev.Present
            } else {
                $presentVal = ($dev.Status -eq "OK")
            }
            $pnpDevices.Add([PSCustomObject]@{
                instance_id       = [string]$dev.InstanceId
                friendly_name     = [string]$dev.FriendlyName
                description       = [string]$dev.Description
                device_class      = [string]$dev.Class
                class_guid        = [string]$dev.ClassGuid
                manufacturer      = [string]$dev.Manufacturer
                service           = [string]$dev.Service
                status            = [string]$dev.Status
                problem           = $problemVal
                present           = $presentVal
                hardware_ids      = $hwIds
                compatible_ids    = $compatIds
                first_install     = $propMap["DEVPKEY_Device_FirstInstallDate"]
                install_date      = $propMap["DEVPKEY_Device_InstallDate"]
                last_arrival      = $propMap["DEVPKEY_Device_LastArrivalDate"]
                last_removal      = $propMap["DEVPKEY_Device_LastRemovalDate"]
                bus_description   = $propMap["DEVPKEY_Device_BusReportedDeviceDesc"]
                parent_id         = $propMap["DEVPKEY_Device_Parent"]
                location_info     = $propMap["DEVPKEY_Device_LocationInfo"]
                container_id      = $propMap["DEVPKEY_Device_ContainerId"]
            })
        }
    } catch {
        Add-WarningMessage ("Get-PnpDevice failed: {0}" -f $_.Exception.Message)
    }
} else {
    Add-WarningMessage "Get-PnpDevice cmdlet unavailable; falling back to Win32_PnPEntity (present devices only)."
    try {
        $cimDevs = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop | Where-Object {
            $_.DeviceID -match "^(?i)(USB\\|USBSTOR\\|HID\\VID_|SWD\\WPDBUSENUM\\)"
        })
        foreach ($dev in $cimDevs) {
            $pnpDevices.Add([PSCustomObject]@{
                instance_id    = [string]$dev.DeviceID
                friendly_name  = [string]$dev.Name
                description    = [string]$dev.Description
                device_class   = [string]$dev.PNPClass
                class_guid     = [string]$dev.ClassGuid
                manufacturer   = [string]$dev.Manufacturer
                service        = [string]$dev.Service
                status         = [string]$dev.Status
                problem        = [string]$dev.ConfigManagerErrorCode
                present        = $true
                hardware_ids   = ConvertTo-StringArray $dev.HardwareID
                compatible_ids = ConvertTo-StringArray $dev.CompatibleID
                first_install  = $null
                install_date   = $null
                last_arrival   = $null
                last_removal   = $null
                bus_description = $null
                parent_id      = $null
                location_info  = $null
                container_id   = $null
            })
        }
    } catch {
        Add-WarningMessage ("Win32_PnPEntity fallback failed: {0}" -f $_.Exception.Message)
    }
}

# 3. USBSTOR registry entries
$usbstorEntries = New-Object System.Collections.Generic.List[object]
$usbstorRoot = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
if (Test-Path -LiteralPath $usbstorRoot) {
    try {
        $deviceClasses = @(Get-ChildItem -LiteralPath $usbstorRoot -ErrorAction SilentlyContinue)
        foreach ($devClass in $deviceClasses) {
            $serialKeys = @(Get-ChildItem -LiteralPath $devClass.PSPath -ErrorAction SilentlyContinue)
            foreach ($serialKey in $serialKeys) {
                $path = $serialKey.PSPath
                $usbstorEntries.Add([PSCustomObject]@{
                    registry_key   = $serialKey.Name
                    device_key     = $devClass.PSChildName
                    serial_key     = $serialKey.PSChildName
                    instance_id    = ("USBSTOR\{0}\{1}" -f $devClass.PSChildName, $serialKey.PSChildName)
                    friendly_name  = [string](Get-SafeRegistryValue -Path $path -Name "FriendlyName")
                    device_desc    = [string](Get-SafeRegistryValue -Path $path -Name "DeviceDesc")
                    manufacturer   = [string](Get-SafeRegistryValue -Path $path -Name "Mfg")
                    device_class   = [string](Get-SafeRegistryValue -Path $path -Name "Class")
                    class_guid     = [string](Get-SafeRegistryValue -Path $path -Name "ClassGUID")
                    service        = [string](Get-SafeRegistryValue -Path $path -Name "Service")
                    container_id   = [string](Get-SafeRegistryValue -Path $path -Name "ContainerID")
                    hardware_ids   = ConvertTo-StringArray (Get-SafeRegistryValue -Path $path -Name "HardwareID")
                    compatible_ids = ConvertTo-StringArray (Get-SafeRegistryValue -Path $path -Name "CompatibleIDs")
                    driver         = [string](Get-SafeRegistryValue -Path $path -Name "Driver")
                })
            }
        }
    } catch {
        Add-WarningMessage ("USBSTOR registry enumeration failed: {0}" -f $_.Exception.Message)
    }
}

# 4. USB registry entries
$usbRegEntries = New-Object System.Collections.Generic.List[object]
$usbRoot = "HKLM:\SYSTEM\CurrentControlSet\Enum\USB"
if (Test-Path -LiteralPath $usbRoot) {
    try {
        $hwKeys = @(Get-ChildItem -LiteralPath $usbRoot -ErrorAction SilentlyContinue)
        foreach ($hwKey in $hwKeys) {
            $instKeys = @(Get-ChildItem -LiteralPath $hwKey.PSPath -ErrorAction SilentlyContinue)
            foreach ($instKey in $instKeys) {
                $path = $instKey.PSPath
                $devParamsPath = Join-Path -Path $path -ChildPath "Device Parameters"
                $symbolicName = $null
                if (Test-Path -LiteralPath $devParamsPath) {
                    $symbolicName = [string](Get-SafeRegistryValue -Path $devParamsPath -Name "SymbolicName")
                }
                $usbRegEntries.Add([PSCustomObject]@{
                    registry_key   = $instKey.Name
                    device_key     = $hwKey.PSChildName
                    serial_key     = $instKey.PSChildName
                    instance_id    = ("USB\{0}\{1}" -f $hwKey.PSChildName, $instKey.PSChildName)
                    friendly_name  = [string](Get-SafeRegistryValue -Path $path -Name "FriendlyName")
                    device_desc    = [string](Get-SafeRegistryValue -Path $path -Name "DeviceDesc")
                    manufacturer   = [string](Get-SafeRegistryValue -Path $path -Name "Mfg")
                    device_class   = [string](Get-SafeRegistryValue -Path $path -Name "Class")
                    class_guid     = [string](Get-SafeRegistryValue -Path $path -Name "ClassGUID")
                    service        = [string](Get-SafeRegistryValue -Path $path -Name "Service")
                    container_id   = [string](Get-SafeRegistryValue -Path $path -Name "ContainerID")
                    location_info  = [string](Get-SafeRegistryValue -Path $path -Name "LocationInformation")
                    symbolic_name  = $symbolicName
                    hardware_ids   = ConvertTo-StringArray (Get-SafeRegistryValue -Path $path -Name "HardwareID")
                    compatible_ids = ConvertTo-StringArray (Get-SafeRegistryValue -Path $path -Name "CompatibleIDs")
                })
            }
        }
    } catch {
        Add-WarningMessage ("USB registry enumeration failed: {0}" -f $_.Exception.Message)
    }
}

# 5. MountedDevices correlation
$mountedDevices = New-Object System.Collections.Generic.List[object]
$mountedPath = "HKLM:\SYSTEM\MountedDevices"
if (Test-Path -LiteralPath $mountedPath) {
    try {
        $mountedObj = Get-ItemProperty -LiteralPath $mountedPath -ErrorAction Stop
        foreach ($prop in $mountedObj.PSObject.Properties) {
            if ($prop.Name -like "PS*") {
                continue
            }
            if ($prop.Value -is [byte[]]) {
                $decoded = [System.Text.Encoding]::Unicode.GetString($prop.Value).Trim([char]0)
                if ($decoded -match "(?i)(USBSTOR|WPDBUSENUM|#USB#)") {
                    $mountedDevices.Add([PSCustomObject]@{
                        mount_point = [string]$prop.Name
                        target      = $decoded
                    })
                }
            }
        }
    } catch {
        Add-WarningMessage ("MountedDevices enumeration failed: {0}" -f $_.Exception.Message)
    }
}

# 6. Windows Event Logs
$startTime = [DateTime]::Now.AddDays(-$LookbackDays)
$eventLogs = Get-UsbEventLogs -StartTime $startTime -MaxEvents $MaxEventsPerLog -QuerySecurity:$IncludeSecurityLog

# 7. Assemble final JSON payload
$payload = [PSCustomObject]@{
    metadata         = $meta
    pnp_devices      = @($pnpDevices.ToArray())
    usbstor_registry = @($usbstorEntries.ToArray())
    usb_registry     = @($usbRegEntries.ToArray())
    mounted_devices  = @($mountedDevices.ToArray())
    event_logs       = @($eventLogs)
    warnings         = @($Warnings.ToArray())
}

$json = $payload | ConvertTo-Json -Depth 6

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $resolvedDir = Split-Path -Path $resolvedOutput -Parent
    if (-not [string]::IsNullOrWhiteSpace($resolvedDir) -and -not (Test-Path -LiteralPath $resolvedDir)) {
        New-Item -ItemType Directory -Path $resolvedDir -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($resolvedOutput, $json, $utf8NoBom)
} else {
    Write-Output $json
}
