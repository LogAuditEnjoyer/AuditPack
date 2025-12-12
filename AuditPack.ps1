<# 
.SYNOPSIS
  Creates a Windows helpdesk "Audit Pack" (logs + system snapshot) with a SHA-256 manifest for integrity verification.

.DESCRIPTION
  Exports key Windows Event Logs for a given time window and collects common troubleshooting artifacts
  (network config, services, updates, storage, etc.). Generates manifest.json with SHA-256 hashes for all files.
  Optionally zips the pack for easy ticket attachment.

.NOTES
  - Exporting Security log typically requires running PowerShell as Administrator.
  - Some commands/logs may be restricted by policy and will be skipped gracefully.
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$false)]
  [string]$OutputPath = (Get-Location).Path,

  [Parameter(Mandatory=$false)]
  [ValidateRange(1,365)]
  [int]$Days = 1,

  [Parameter(Mandatory=$false)]
  [switch]$IncludeSecurity,

  [Parameter(Mandatory=$false)]
  [switch]$IncludeWindowsUpdate,

  [Parameter(Mandatory=$false)]
  [switch]$IncludePowerShellOperational,

  [Parameter(Mandatory=$false)]
  [switch]$IncludeNetstat,

  [Parameter(Mandatory=$false)]
  [switch]$IncludeDrivers,

  [Parameter(Mandatory=$false)]
  [ValidateRange(100,200000)]
  [int]$MaxEventsPerLog = 5000,

  [Parameter(Mandatory=$false)]
  [switch]$NoZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Info([string]$msg)  { Write-Host "[INFO ] $msg" -ForegroundColor Cyan }
function Write-Warn([string]$msg)  { Write-Host "[WARN ] $msg" -ForegroundColor Yellow }

function Ensure-Dir([string]$p) {
  if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p | Out-Null }
}

function Safe-Run([string]$title, [scriptblock]$sb, [string]$outFile) {
  try {
    Write-Info $title
    & $sb | Out-File -FilePath $outFile -Encoding UTF8 -Width 4096
  } catch {
    Write-Warn "$title failed: $($_.Exception.Message)"
    "FAILED: $title`r`n$($_.Exception.Message)" | Out-File -FilePath $outFile -Encoding UTF8
  }
}

function Export-EventLogWevtutil([string]$logName, [string]$destEvtx, [int]$days) {
  $ms = [int64]$days * 86400000
  $q = "*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
  try {
    & wevtutil epl $logName $destEvtx /ow:true /q:$q | Out-Null
    return $true
  } catch {
    Write-Warn "Export failed for '$logName': $($_.Exception.Message)"
    return $false
  }
}

function Summarize-EventLog([string]$logName, [datetime]$startTime, [int]$maxEvents) {
  $summary = [ordered]@{
    LogName     = $logName
    StartTime   = $startTime.ToString("o")
    EndTime     = (Get-Date).ToString("o")
    Total       = 0
    Levels      = @{}
    TopEventIds = @()
  }

  try {
    $events = Get-WinEvent -FilterHashtable @{ LogName=$logName; StartTime=$startTime } -ErrorAction Stop |
              Select-Object -First $maxEvents

    $summary.Total = @($events).Count

    $levels = $events | Group-Object -Property LevelDisplayName | Sort-Object Count -Descending
    foreach ($g in $levels) {
      $name = if ([string]::IsNullOrWhiteSpace($g.Name)) { "Unknown" } else { $g.Name }
      $summary.Levels[$name] = $g.Count
    }

    $topIds = $events | Group-Object -Property Id | Sort-Object Count -Descending | Select-Object -First 10
    $summary.TopEventIds = $topIds | ForEach-Object { [ordered]@{ Id = $_.Name; Count = $_.Count } }
  } catch {
    $summary.Error = $_.Exception.Message
  }

  return $summary
}

# ---- Create pack folder ----
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$hostname = $env:COMPUTERNAME
$packName = "AuditPack_${hostname}_$ts"
$packRoot = Join-Path $OutputPath $packName

Ensure-Dir $packRoot
Ensure-Dir (Join-Path $packRoot "logs")
Ensure-Dir (Join-Path $packRoot "system")
Ensure-Dir (Join-Path $packRoot "network")
Ensure-Dir (Join-Path $packRoot "inventory")

Write-Info "Creating audit pack at: $packRoot"
$startTime = (Get-Date).AddDays(-1 * $Days)

# ---- Collect system snapshot ----
Safe-Run "Collecting basic OS/build info" {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  $bios = Get-CimInstance Win32_BIOS
  [PSCustomObject]@{
    Hostname        = $env:COMPUTERNAME
    Username        = "$env:USERDOMAIN\$env:USERNAME"
    Manufacturer    = $cs.Manufacturer
    Model           = $cs.Model
    OS              = $os.Caption
    Version         = $os.Version
    BuildNumber     = $os.BuildNumber
    InstallDate     = $os.InstallDate
    LastBootUpTime  = $os.LastBootUpTime
    UptimeDays      = [Math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2)
    BIOSVersion     = ($bios.SMBIOSBIOSVersion -join ",")
    BIOSReleaseDate = $bios.ReleaseDate
  } | Format-List
} (Join-Path $packRoot "system\os_and_device.txt")

Safe-Run "Collecting storage summary" {
  Get-Volume | Select-Object DriveLetter,FileSystemLabel,FileSystem,SizeRemaining,Size,HealthStatus | Format-Table -AutoSize
  ""
  Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free,Root | Format-Table -AutoSize
} (Join-Path $packRoot "system\storage.txt")

Safe-Run "Collecting running services (top 200)" {
  Get-Service | Sort-Object Status,Name | Select-Object -First 200 | Format-Table -AutoSize
} (Join-Path $packRoot "system\services_top200.txt")

Safe-Run "Collecting installed hotfixes / updates" {
  Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 200 | Format-Table -AutoSize
} (Join-Path $packRoot "system\hotfixes_top200.txt")

Safe-Run "Collecting installed software (may take a moment)" {
  $paths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
  )
  $apps = foreach ($p in $paths) {
    Get-ItemProperty $p -ErrorAction SilentlyContinue |
      Where-Object { $_.DisplayName } |
      Select-Object DisplayName, DisplayVersion, Publisher, InstallDate
  }
  $apps | Sort-Object DisplayName | Select-Object -First 500 | Format-Table -AutoSize
} (Join-Path $packRoot "inventory\installed_apps_top500.txt")

# ---- Network snapshot ----
Safe-Run "Collecting IP configuration (ipconfig /all)" {
  ipconfig /all
} (Join-Path $packRoot "network\ipconfig_all.txt")

Safe-Run "Collecting network adapter status" {
  Get-NetAdapter | Sort-Object Status,Name | Format-Table -AutoSize
} (Join-Path $packRoot "network\net_adapters.txt")

Safe-Run "Collecting DNS server addresses" {
  Get-DnsClientServerAddress | Format-Table -AutoSize
} (Join-Path $packRoot "network\dns_servers.txt")

Safe-Run "Collecting route table" {
  route print
} (Join-Path $packRoot "network\route_print.txt")

if ($IncludeNetstat) {
  Safe-Run "Collecting netstat (netstat -ano)" {
    netstat -ano
  } (Join-Path $packRoot "network\netstat_ano.txt")
}

if ($IncludeDrivers) {
  Safe-Run "Collecting drivers (driverquery /v)" {
    driverquery /v
  } (Join-Path $packRoot "system\driverquery_v.txt")
}

# ---- Export Event Logs ----
$exportedLogs = @()

$baseLogs = @("System","Application")
foreach ($ln in $baseLogs) {
  $dest = Join-Path $packRoot "logs\$ln.evtx"
  if (Export-EventLogWevtutil $ln $dest $Days) { $exportedLogs += $ln }
}

if ($IncludeSecurity) {
  $dest = Join-Path $packRoot "logs\Security.evtx"
  if (Export-EventLogWevtutil "Security" $dest $Days) { $exportedLogs += "Security" }
}

if ($IncludeWindowsUpdate) {
  $wu = "Microsoft-Windows-WindowsUpdateClient/Operational"
  $dest = Join-Path $packRoot "logs\WindowsUpdateClient_Operational.evtx"
  if (Export-EventLogWevtutil $wu $dest $Days) { $exportedLogs += $wu }
}

if ($IncludePowerShellOperational) {
  $psop = "Microsoft-Windows-PowerShell/Operational"
  $dest = Join-Path $packRoot "logs\PowerShell_Operational.evtx"
  if (Export-EventLogWevtutil $psop $dest $Days) { $exportedLogs += $psop }
}

# ---- Build human-readable report ----
Write-Info "Generating report.md"
$reportPath = Join-Path $packRoot "report.md"
$report = New-Object System.Collections.Generic.List[string]

$report.Add("# Windows Audit Pack Report")
$report.Add("")
$report.Add("- **Host:** $hostname")
$report.Add("- **User:** $env:USERDOMAIN\$env:USERNAME")
$report.Add("- **Created:** $(Get-Date -Format o)")
$report.Add("- **Time Window:** last $Days day(s) (from $($startTime.ToString("o")))")
$report.Add("- **Exported Logs:** $([string]::Join(', ', $exportedLogs))")
$report.Add("")

$report.Add("## Quick Triage Summary")
$report.Add("")
foreach ($ln in $exportedLogs) {
  $sum = Summarize-EventLog $ln $startTime $MaxEventsPerLog
  $report.Add("### $($sum.LogName)")
  if ($sum.Contains("Error")) {
    $report.Add("")
    $report.Add("> Could not summarize this log: $($sum.Error)")
    $report.Add("")
    continue
  }
  $report.Add("")
  $report.Add("- Total events scanned: **$($sum.Total)** (max $MaxEventsPerLog)")
  if ($sum.Levels.Count -gt 0) {
    $levelsLine = ($sum.Levels.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key): $($_.Value)" }) -join " | "
    $report.Add("- Levels: $levelsLine")
  }
  if ($sum.TopEventIds.Count -gt 0) {
    $idsLine = ($sum.TopEventIds | ForEach-Object { "ID $($_.Id): $($_.Count)" }) -join " | "
    $report.Add("- Top Event IDs: $idsLine")
  }
  $report.Add("")
}

$report.Add("## Notes")
$report.Add("")
$report.Add("- If Security.evtx is missing, re-run PowerShell as Administrator with -IncludeSecurity.")
$report.Add("- Audit packs may contain usernames, hostnames, and network details - review/redact before external sharing.")
$report.Add("")

$report | Out-File -FilePath $reportPath -Encoding UTF8

# ---- Generate manifest.json (SHA-256) ----
Write-Info "Generating manifest.json (SHA-256 for all files)"
$manifestPath = Join-Path $packRoot "manifest.json"

$files = Get-ChildItem -LiteralPath $packRoot -File -Recurse | Where-Object { $_.FullName -ne $manifestPath }

$entries = foreach ($f in $files) {
  $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName
  [ordered]@{
    path            = ($f.FullName.Substring($packRoot.Length + 1)).Replace("\","/")
    sizeBytes       = $f.Length
    sha256          = $hash.Hash.ToLowerInvariant()
    lastWriteTimeUtc = $f.LastWriteTimeUtc.ToString("o")
  }
}

$manifest = [ordered]@{
  tool        = "Windows-AuditPack"
  version     = "1.0.0"
  createdUtc  = (Get-Date).ToUniversalTime().ToString("o")
  hostname    = $hostname
  username    = "$env:USERDOMAIN\$env:USERNAME"
  days        = $Days
  startTimeUtc = $startTime.ToUniversalTime().ToString("o")
  exportedLogs = $exportedLogs
  files       = $entries
}

($manifest | ConvertTo-Json -Depth 6) | Out-File -FilePath $manifestPath -Encoding UTF8

# ---- Zip pack ----
if (-not $NoZip) {
  $zipPath = Join-Path $OutputPath ($packName + ".zip")
  Write-Info "Creating ZIP: $zipPath"
  try {
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Compress-Archive -Path (Join-Path $packRoot "*") -DestinationPath $zipPath -Force
    Write-Info "Done."
    Write-Host ("  Folder: {0}" -f $packRoot)
    Write-Host ("  ZIP:    {0}" -f $zipPath)
  } catch {
    Write-Warn "ZIP creation failed: $($_.Exception.Message)"
    Write-Host ("Audit pack folder is still available at: {0}" -f $packRoot)
  }
} else {
  Write-Info ("Done. Audit pack folder created: {0}" -f $packRoot)
}

Write-Host ""
Write-Host "Next step: verify integrity with:"
Write-Host ('  .\Verify-AuditPack.ps1 -Path "{0}"' -f $packRoot)
Write-Host ""
