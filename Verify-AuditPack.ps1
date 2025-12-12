<#
.SYNOPSIS
  Verifies an Audit Pack using manifest.json SHA-256 hashes.

.DESCRIPTION
  Provide a path to:
    - an audit pack folder (containing manifest.json), OR
    - a .zip created by AuditPack.ps1, OR
    - the manifest.json file itself.

  The verifier checks each file listed in manifest.json for existence and SHA-256 match.

.EXITCODES
  0 = all files verified
  1 = verification failures
  2 = invalid input / manifest missing
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [string]$Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Info([string]$msg)  { Write-Host "[INFO ] $msg" -ForegroundColor Cyan }
function Write-Err ([string]$msg)  { Write-Host "[ERROR] $msg" -ForegroundColor Red }

function Resolve-PackRoot([string]$inputPath) {
  $p = Resolve-Path -LiteralPath $inputPath -ErrorAction Stop
  $full = $p.Path

  if (Test-Path -LiteralPath $full -PathType Leaf) {
    if ($full.ToLowerInvariant().EndsWith(".json")) {
      return Split-Path -Parent $full
    }
    if ($full.ToLowerInvariant().EndsWith(".zip")) {
      $tmp = Join-Path $env:TEMP ("AuditPackVerify_" + (Get-Date -Format "yyyyMMdd-HHmmss"))
      New-Item -ItemType Directory -Path $tmp | Out-Null
      Write-Info "Expanding ZIP to: $tmp"
      Expand-Archive -LiteralPath $full -DestinationPath $tmp -Force
      return $tmp
    }
    throw "Unsupported file type. Provide a folder, a .zip, or manifest.json."
  }

  if (Test-Path -LiteralPath $full -PathType Container) {
    return $full
  }

  throw "Path not found: $inputPath"
}

$packRoot = Resolve-PackRoot $Path
$manifestPath = Join-Path $packRoot "manifest.json"

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
  Write-Err "manifest.json not found in: $packRoot"
  exit 2
}

Write-Info "Loading manifest: $manifestPath"
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

if (-not $manifest.files) {
  Write-Err "Manifest has no file list."
  exit 2
}

$failures = New-Object System.Collections.Generic.List[string]
$checked = 0

Write-Info "Verifying $($manifest.files.Count) file(s) listed in manifest..."
foreach ($entry in $manifest.files) {
  $rel = $entry.path -replace "/", "\"
  $filePath = Join-Path $packRoot $rel

  if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
    $failures.Add("MISSING: $($entry.path)")
    continue
  }

  try {
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $filePath
    $checked++

    $expected = ($entry.sha256).ToLowerInvariant()
    $actual = ($hash.Hash).ToLowerInvariant()

    if ($expected -ne $actual) {
      $failures.Add("HASH MISMATCH: $($entry.path)")
    }
  } catch {
    $failures.Add("ERROR: $($entry.path) $($_.Exception.Message)")
  }
}

Write-Host ""
Write-Info "Checked: $checked"
if ($failures.Count -eq 0) {
  Write-Info "SUCCESS: All files verified."
  exit 0
}

Write-Err "FAIL: $($failures.Count) issue(s) found."
Write-Host ""
$failures | ForEach-Object { Write-Host $_ }
exit 1
