<#
.SYNOPSIS
    Displays a Windows desktop notification for unknown or flagged USB device alerts.

.DESCRIPTION
    Attempts a modern Windows Toast notification via WinRT APIs and falls back to
    a classic Windows Forms NotifyIcon balloon tip if WinRT toast APIs are unavailable.

.PARAMETER Title
    Notification heading.

.PARAMETER Message
    Notification body text.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Title,

    [Parameter(Mandatory = $true)]
    [string]$Message
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Escape XML characters safely for toast template
function ConvertTo-XmlSafeText {
    param([string]$Text)
    if ($null -eq $Text) {
        return ""
    }
    return [System.Security.SecurityElement]::Escape($Text)
}

$safeTitle = ConvertTo-XmlSafeText $Title
$safeMessage = ConvertTo-XmlSafeText $Message

# Attempt WinRT Toast Notification (Windows 10/11)
try {
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]

    $template = @"
<toast duration="long">
  <visual>
    <binding template="ToastGeneric">
      <text>$safeTitle</text>
      <text>$safeMessage</text>
    </binding>
  </visual>
  <audio src="ms-winsoundevent:Notification.Default" />
</toast>
"@
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml($template)
    $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
    $appId = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
    exit 0
} catch {
    # Fall through to Windows Forms balloon notification
}

try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    $icon.Icon = [System.Drawing.SystemIcons]::Warning
    $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
    $icon.BalloonTipTitle = $Title
    $icon.BalloonTipText = $Message
    $icon.Visible = $true
    $icon.ShowBalloonTip(7000)
    Start-Sleep -Seconds 2
    $icon.Dispose()
    exit 0
} catch {
    Write-Warning ("Desktop notification unavailable: {0}" -f $_.Exception.Message)
    exit 1
}
