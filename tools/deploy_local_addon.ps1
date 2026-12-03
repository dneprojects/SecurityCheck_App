<#
.SYNOPSIS
  Copies the app (formerly add-on) to the "addons" share of a Home Assistant host (local app).

.DESCRIPTION
  Writes only into the given target folder. Home Assistant then builds the image on the device:
  Settings > Apps > store > menu > Check for updates; the app then shows up among the local apps.

.EXAMPLE
  tools\deploy_local_addon.ps1 -Target \\homeassistant.local\addons\security_check
#>
param(
    [Parameter(Mandatory = $true)][string]$Target
)

$ErrorActionPreference = 'Stop'
$root = Join-Path (Split-Path -Parent $PSScriptRoot) 'security_check'
$parent = Split-Path -Parent $Target
if (-not (Test-Path $parent)) { throw "Share not reachable: $parent" }

$files = 'config.yaml', 'Dockerfile', 'run.sh', 'requirements.txt', 'DOCS.md', 'CHANGELOG.md', 'logo.png', 'icon.png'
$folders = 'security_check', 'translations'

New-Item -ItemType Directory -Force -Path $Target | Out-Null
foreach ($name in $files) {
    Copy-Item -Path (Join-Path $root $name) -Destination $Target -Force
}
foreach ($name in $folders) {
    # Mirror instead of delete-then-copy: deletes on an SMB share finish late and break the copy.
    robocopy (Join-Path $root $name) (Join-Path $Target $name) /MIR /XD __pycache__ /R:3 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copy failed for $name (robocopy exit code $LASTEXITCODE)" }
    # leftovers of earlier copies; /XD keeps robocopy from purging them
    Get-ChildItem -Path (Join-Path $Target $name) -Recurse -Directory -Filter '__pycache__' |
        Remove-Item -Recurse -Force -Confirm:$false
}
$global:LASTEXITCODE = 0

# run.sh must keep Unix line endings
$run = Join-Path $Target 'run.sh'
$text = [IO.File]::ReadAllText($run) -replace "`r`n", "`n"
[IO.File]::WriteAllText($run, $text, (New-Object Text.UTF8Encoding($false)))

Write-Host "Copied to $Target"
