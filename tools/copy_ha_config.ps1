<#
Copies the files the security check reads from a Home Assistant config share
to a local folder (the MS Store Python cannot read UNC paths).
Read-only on the source. The copy contains .storage/auth (token data):
keep it out of repositories and delete it after testing.

Usage: .\tools\copy_ha_config.ps1 -Source \\homeassistant.local\config -Target $env:TEMP\ha_config_copy
#>
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Target
)

$storageFiles = @(
    "auth", "auth_module.totp", "auth_module.notify", "http", "cloud", "backup",
    "core.config", "core.config_entries", "core.device_registry", "core.entity_registry",
    "homeassistant.exposed_entities", "hassio.auto_update", "onboarding",
    "core.analytics", "repairs.issue_registry"
)
# Never copied: secrets.yaml, auth_provider.homeassistant, key and certificate files.
$excludeDirs = @(".storage", ".cloud", ".cache", "custom_components", "www", "deps", "tts",
    "image", "themes", "zigpy_ota", "blueprints", "esphome", "backups", "media")

New-Item -ItemType Directory -Force (Join-Path $Target ".storage") | Out-Null
foreach ($f in $storageFiles) {
    $src = Join-Path $Source ".storage\$f"
    if (Test-Path $src) { Copy-Item $src (Join-Path $Target ".storage\$f") -Force }
}

# YAML files incl. include directories, without secrets.yaml
Get-ChildItem $Source -Recurse -File -Filter *.yaml -ErrorAction SilentlyContinue | Where-Object {
    $rel = $_.FullName.Substring($Source.TrimEnd('\').Length + 1)
    $top = $rel.Split('\')[0]
    ($_.Name -ne "secrets.yaml") -and ($excludeDirs -notcontains $top) -and ($_.Length -lt 2MB)
} | ForEach-Object {
    $rel = $_.FullName.Substring($Source.TrimEnd('\').Length + 1)
    $dst = Join-Path $Target $rel
    New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
    Copy-Item $_.FullName $dst -Force
}

# Core version marker
$ver = Join-Path $Source ".HA_VERSION"
if (Test-Path $ver) { Copy-Item $ver (Join-Path $Target ".HA_VERSION") -Force }

# Only the fact that secrets.yaml and the cloud login exist, never their content
if (Test-Path (Join-Path $Source "secrets.yaml")) { Set-Content (Join-Path $Target "secrets.yaml") "# placeholder, content not copied" }
if (Test-Path (Join-Path $Source ".cloud\production_auth.json")) {
    New-Item -ItemType Directory -Force (Join-Path $Target ".cloud") | Out-Null
    Set-Content (Join-Path $Target ".cloud\production_auth.json") "{}"
}

# Custom component manifests
$cc = Join-Path $Source "custom_components"
if (Test-Path $cc) {
    foreach ($d in Get-ChildItem $cc -Directory) {
        $m = Join-Path $d.FullName "manifest.json"
        if (Test-Path $m) {
            $dstDir = Join-Path $Target "custom_components\$($d.Name)"
            New-Item -ItemType Directory -Force $dstDir | Out-Null
            Copy-Item $m (Join-Path $dstDir "manifest.json") -Force
        }
    }
}
Write-Output "Copied to $Target"
