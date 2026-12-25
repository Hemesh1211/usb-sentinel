<#
.SYNOPSIS
    Convenience launcher for USB Sentinel on Windows.

.PARAMETER Action
    Action to execute: scan, demo, monitor, report, devices, alerts, timeline, status.

.PARAMETER Database
    Path to the SQLite database file. Default: .\data\usb_sentinel.db

.PARAMETER Output
    Optional report output path (used with -Action report).

.PARAMETER Format
    Report format when using -Action report: html, json, csv, md. Default: html.

.PARAMETER IncludeSecurityLog
    Include Security Event ID 6416 during live scans (requires Administrator).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("scan", "demo", "monitor", "report", "devices", "alerts", "timeline", "status")]
    [string]$Action = "scan",

    [string]$Database = ".\data\usb_sentinel.db",
    [string]$Output = ".\reports\usb_report.html",
    [ValidateSet("html", "json", "csv", "md")]
    [string]$Format = "html",
    [switch]$IncludeSecurityLog
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
Push-Location -LiteralPath $RepoRoot

try {
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $pythonCmd) {
        $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
    }
    if ($null -eq $pythonCmd) {
        throw "Python 3.9+ is required but was not found on PATH."
    }

    $argsList = @("-m", "usb_sentinel", "--db", $Database)

    switch ($Action) {
        "scan" {
            $argsList += @("scan", "--notify")
            if ($IncludeSecurityLog) {
                $argsList += "--include-security-log"
            }
        }
        "demo" {
            $argsList += @("demo", "--reset")
        }
        "monitor" {
            $argsList += @("monitor", "--interval", "15", "--notify")
            if ($IncludeSecurityLog) {
                $argsList += "--include-security-log"
            }
        }
        "report" {
            $argsList += @("report", "--format", $Format, "--output", $Output)
        }
        "devices" {
            $argsList += @("devices")
        }
        "alerts" {
            $argsList += @("alerts")
        }
        "timeline" {
            $argsList += @("timeline")
        }
        "status" {
            $argsList += @("stats")
        }
    }

    & $pythonCmd.Source @argsList
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
