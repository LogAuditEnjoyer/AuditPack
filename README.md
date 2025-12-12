# Windows AuditPack — “Show me the logs.”

AuditPack is a Windows helpdesk-focused PowerShell tool that collects Event Logs + system/network context into a single **AuditPack** folder and creates a **SHA-256 `manifest.json`** so you can verify the integrity of the evidence later.

---

## What it does (high level)
1. Creates a timestamped folder: `AuditPack_<HOSTNAME>_<YYYYMMDD-HHMMSS>`
2. Exports key Windows Event Logs (`.evtx`) for the last **N** days
3. Collects common troubleshooting artifacts (OS/build, storage, services, updates, IP config, etc.)
4. Generates:
   - `report.md` (quick triage summary)
   - `manifest.json` (SHA-256 hashes of all collected files)
5. Optionally creates a `.zip` for ticket attachments

---

## Files
- `AuditPack.ps1` — generates an Audit Pack
- `Verify-AuditPack.ps1` — verifies an Audit Pack using `manifest.json`

---

## Requirements
- Windows 10/11 (or Windows Server)
- PowerShell 5.1+ (built-in on Windows)
- Permissions:
  - Exporting **Security** logs typically requires **Run as Administrator**

---

## Setup (one-time)
### 1) Put scripts in a folder
Example:
```
C:\Tools\AuditPack\
  AuditPack.ps1
  Verify-AuditPack.ps1
  README.md
```

### 2) Open PowerShell
- Start Menu → **PowerShell**
- If you plan to use `-IncludeSecurity`, open as **Administrator**

### 3) Allow running local scripts (if needed)
If you get an execution policy error:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

If the files are “blocked” by Windows:
```powershell
Unblock-File .\AuditPack.ps1
Unblock-File .\Verify-AuditPack.ps1
```

---

## Running AuditPack (generate evidence)
### Basic run (System + Application logs, last 1 day)
```powershell
cd C:\Tools\AuditPack
.\AuditPack.ps1 -OutputPath C:\Temp\Audit -Days 1
```

### More complete run (recommended)
> Run PowerShell as Administrator if using `-IncludeSecurity`

```powershell
cd C:\Tools\AuditPack
.\AuditPack.ps1 -OutputPath C:\Temp\Audit -Days 2 -IncludeNetstat -IncludeWindowsUpdate -IncludeSecurity
```

### Options (switches)
- `-Days <N>`: how far back to collect (1–365)
- `-IncludeSecurity`: export `Security.evtx` (Admin typically required)
- `-IncludeWindowsUpdate`: export WindowsUpdateClient Operational log
- `-IncludePowerShellOperational`: export PowerShell Operational log (if enabled)
- `-IncludeNetstat`: collect `netstat -ano`
- `-IncludeDrivers`: collect `driverquery /v`
- `-NoZip`: do NOT create the zip file

---

## Verify integrity (next step after generation)
### Verify a specific folder
Replace the path with your actual generated folder name:
```powershell
cd C:\Tools\AuditPack
.\Verify-AuditPack.ps1 -Path "C:\Temp\Audit\AuditPack_HOSTNAME_YYYYMMDD-HHMMSS"
```

### Verify the newest pack automatically (recommended)
```powershell
cd C:\Tools\AuditPack
$latest = Get-ChildItem C:\Temp\Audit -Directory -Filter "AuditPack_*" |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 1
.\Verify-AuditPack.ps1 -Path $latest.FullName
```

### Verify the newest ZIP automatically
```powershell
cd C:\Tools\AuditPack
$zip = Get-ChildItem C:\Temp\Audit -File -Filter "AuditPack_*.zip" |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 1
.\Verify-AuditPack.ps1 -Path $zip.FullName
```

Expected result:
- `SUCCESS: All files verified.`

---

## Reviewing the logs (helpdesk workflow)
### 1) Open the report
In the audit pack folder:
- `report.md` — quick summary (event counts, top Event IDs, levels)

### 2) Open the Event Logs (.evtx)
Use Event Viewer:
1. Start Menu → **Event Viewer**
2. Action → **Open Saved Log...**
3. Open:
   - `logs\System.evtx`
   - `logs\Application.evtx`
   - (optional) `logs\Security.evtx`

### 3) Filter to find signal fast
In Event Viewer:
- Filter Current Log → check **Critical** and **Error**
- Sort by **Date and Time**
- Look for repeated errors, first occurrence, and what changed recently

---

## Output structure
Example:
```
AuditPack_<HOST>_<TIMESTAMP>\
  report.md
  manifest.json
  logs\
    System.evtx
    Application.evtx
    Security.evtx (optional)
  system\
    os_and_device.txt
    storage.txt
    services_top200.txt
    hotfixes_top200.txt
  network\
    ipconfig_all.txt
    net_adapters.txt
    dns_servers.txt
    route_print.txt
    netstat_ano.txt (optional)
  inventory\
    installed_apps_top500.txt
```

---

## Privacy note
Audit packs can include hostnames, usernames, installed software, and network info.
Review/redact before sharing externally.

---

## Troubleshooting
### “Illegal characters in path”
Don’t type placeholders like `AuditPack_<HOSTNAME>_<TIMESTAMP>` literally.  
Use the real folder name, or use the “verify newest pack” command above.

### Security.evtx missing
Re-run PowerShell as **Administrator** with:
```powershell
.\AuditPack.ps1 -OutputPath C:\Temp\Audit -Days 1 -IncludeSecurity
```
