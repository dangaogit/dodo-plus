#Requires -Version 7.0
<#
Build on Windows with the MSVC targets installed. For x64, install NASM
or set AWS_LC_SYS_PREBUILT_NASM=1 as in CI. DodoPlusService
(Dodo Plus Tunnel Service) runs dodo-client.exe --service. For elevated
development use --console. Both expose \\.\pipe\dodo-plus-client.
The installer owns --install-service / --uninstall-service and secures
%ProgramData%\DodoPlus\ before the first start.
Both executables ship by default. Use -SkipUi for a service-only package.
-IncludeUi is retained for callers of the previous build script.
#>
[CmdletBinding()]
param(
    [ValidateSet('x86_64', 'aarch64', 'both')]
    [string]$Arch = 'x86_64',
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'release',
    [switch]$IncludeUi,
    [switch]$SkipUi,
    [switch]$Installer,
    [switch]$SkipWintunDownload,
    [string]$WintunZip,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string]$SignCertThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($SkipUi -and $IncludeUi) {
    throw 'Conflicting options: -SkipUi and -IncludeUi cannot be used together.'
}

$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'target'
$dist = Join-Path $target 'windows-dist'
$wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$wintunHash = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$platforms = @{
    x86_64  = 'amd64'
    aarch64 = 'arm64'
}
$architectures = if ($Arch -eq 'both') { 'x86_64', 'aarch64' } else { $Arch.ToLowerInvariant() }

function Open-WintunArchive {
    $path = $WintunZip
    if (!$path) {
        $cache = Join-Path $target 'windows-cache'
        $path = Join-Path $cache 'wintun-0.14.1.zip'
        if (!(Test-Path -LiteralPath $path -PathType Leaf) -and !$SkipWintunDownload) {
            New-Item -ItemType Directory -Force -Path $cache | Out-Null
            $partial = "$path.$PID.partial"
            try {
                Invoke-WebRequest -Uri $wintunUrl -OutFile $partial
                if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ne $wintunHash) {
                    throw 'Wintun download failed SHA-256 verification'
                }
                Move-Item -LiteralPath $partial -Destination $path -Force
            } finally {
                if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial }
            }
        }
    }

    # Hash and extract the same bytes, including for offline and CI cache hits.
    $stream = [IO.MemoryStream]::new([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $path).Path))
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $wintunHash) {
        throw "Wintun SHA-256 mismatch. Remove or replace $path"
    }
    $stream.Position = 0
    return [IO.Compression.ZipArchive]::new($stream)
}

function Copy-Wintun([string]$Platform, [string]$Stage) {
    $dll = Join-Path $Stage 'wintun.dll'
    $entry = $archive.GetEntry("wintun/bin/$Platform/wintun.dll")
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dll)
    $license = $archive.GetEntry('wintun/LICENSE.txt')
    [IO.Compression.ZipFileExtensions]::ExtractToFile($license, (Join-Path $Stage 'Wintun-LICENSE.txt'))

    $signature = Get-AuthenticodeSignature -LiteralPath $dll
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Subject -notmatch 'CN=(WireGuard LLC|Microsoft Windows Hardware Compatibility Publisher)(,|$)') {
        throw "Untrusted $Platform Wintun signature: $($signature.StatusMessage)"
    }
    Write-Host "$Platform Wintun verified: $($signature.SignerCertificate.Subject)"
}

function Build-Installer([string]$Architecture) {
    $compiler = Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue
    $iscc = if ($compiler) { $compiler.Source } else {
        Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6/ISCC.exe'
    }
    $metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Unable to read Cargo package version' }
    $version = ($metadata.packages | Where-Object name -eq 'dodo-client').version
    $output = Join-Path $dist "DodoPlus-$Architecture-Setup.exe"
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output }
    & $iscc "/DArch=$Architecture" "/DAppVersion=$version" (Join-Path $root 'deploy/windows/dodo-plus.iss')
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $output).Length -eq 0) {
        throw "Inno Setup failed for $Architecture"
    }
    Write-Host "Built $output"
}

$dbName = 'GeoLite2-Country.mmdb'
$geoDb = if ($env:DODO_GEOIP_DB) {
    (Resolve-Path -LiteralPath $env:DODO_GEOIP_DB).Path
} else {
    Join-Path $root "android/app/src/main/assets/$dbName"
}
if (!(Test-Path -LiteralPath $geoDb -PathType Leaf)) {
    if ($env:DODO_GEOIP_DB) { throw "Invalid DODO_GEOIP_DB: $geoDb" }
    Write-Warning "No $dbName found. Set DODO_GEOIP_DB to bundle it."
    $geoDb = $null
}

$archive = Open-WintunArchive
Push-Location -LiteralPath $root
try {
    foreach ($architecture in $architectures) {
        $triple = "$architecture-pc-windows-msvc"
        $options = @('--locked', '--target', $triple, '--target-dir', $target)
        if ($Profile -eq 'release') { $options += '--release' }
        cargo build @options -p dodo-client --bin dodo-client
        if ($LASTEXITCODE -ne 0) { throw "dodo-client build failed for $triple" }
        $executables = @('dodo-client.exe')
        if (!$SkipUi) {
            cargo build @options -p dodo-ui --bin dodo-plus
            if ($LASTEXITCODE -ne 0) { throw "dodo-plus build failed for $triple" }
            $executables += 'dodo-plus.exe'
        }

        $bin = Join-Path $target "$triple/$Profile"
        $stage = Join-Path $dist $architecture
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $stage
        if ($geoDb) { Copy-Item -LiteralPath $geoDb -Destination (Join-Path $stage $dbName) }
        Copy-Wintun $platforms[$architecture] $stage

        # Only sign staged first-party executables. Never re-sign wintun.dll.
        foreach ($name in $executables) {
            $file = Join-Path $stage $name
            Copy-Item -LiteralPath (Join-Path $bin $name) -Destination $file
            if ($SignCertThumbprint) {
                & signtool.exe sign /sha1 $SignCertThumbprint /fd SHA256 $file
                if ($LASTEXITCODE -ne 0) { throw "Signing failed for $file" }
            }
        }
        Write-Host "Staged $stage"
        if ($Installer) { Build-Installer $architecture }
    }
} finally {
    Pop-Location
    $archive.Dispose()
}
