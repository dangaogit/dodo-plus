#Requires -Version 7.0
<#
Build Dodo Plus on Windows with the MSVC targets installed and package native
Windows installers using upstream oxiview's official Rust bundler
(oxiview-bundler / oxiview-windows-installer / oxiview-installer-core).

For x64, install NASM or set AWS_LC_SYS_PREBUILT_NASM=1 as in CI.
DodoPlusService (Dodo Plus Tunnel Service) runs dodo-client.exe --service.
For elevated development use --console. Both expose \\.\pipe\dodo-plus-client.
Both executables ship by default; use -SkipUi for a service-only staging build.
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
    [string]$InstallerSigningKey = $env:DODO_INSTALLER_SIGNING_KEY,
    [uint64]$InstallerRevision = $(if ($env:DODO_INSTALLER_REVISION) { [uint64]$env:DODO_INSTALLER_REVISION } else { 1 }),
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
if ($SkipUi -and $Installer) {
    throw 'Conflicting options: -Installer packages the oxiview desktop application and cannot be combined with -SkipUi.'
}
if ($Installer -and $Arch -eq 'aarch64') {
    throw 'oxiview-bundler 0.0.1-alpha.5 currently packages Windows x86_64 installers only.'
}
if ($InstallerRevision -lt 1) {
    throw '-InstallerRevision must be >= 1.'
}

$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'target'
$dist = Join-Path $target 'windows-dist'
$installerManifest = Join-Path $root 'deploy/windows/installer/Cargo.toml'
$oxiviewTemplate = Join-Path $root 'deploy/windows/oxiview.toml'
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

function Sign-FirstPartyBinary([string]$FilePath) {
    if ($SignCertThumbprint) {
        & signtool.exe sign /sha1 $SignCertThumbprint /fd SHA256 $FilePath
        if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed for $FilePath" }
    }
}

function Write-StagedOxiviewConfig([string]$Stage, [string]$Version, [bool]$HasGeoDb) {
    $raw = [IO.File]::ReadAllText($oxiviewTemplate)
    $raw = [regex]::Replace($raw, '(?m)^version\s*=\s*"[^"]+"', "version = `"$Version`"")
    $raw = [regex]::Replace($raw, '(?m)^revision\s*=\s*\d+', "revision = $InstallerRevision")
    if (!$HasGeoDb) {
        $raw = [regex]::Replace($raw, '(?m)^\s*"GeoLite2-Country\.mmdb",?\r?\n', '')
    }
    $cfgPath = Join-Path $Stage 'oxiview.toml'
    [IO.File]::WriteAllText($cfgPath, $raw, [Text.UTF8Encoding]::new($false))
    return $cfgPath
}

function Build-OxiviewInstaller([string]$Architecture, [string]$Stage, [bool]$HasGeoDb) {
    if ($Architecture -ne 'x86_64') {
        Write-Host "Skipping oxiview installer bundle for $Architecture (staged binaries ready in $Stage)."
        return
    }
    $metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Unable to read Cargo package version' }
    $version = ($metadata.packages | Where-Object name -eq 'dodo-client').version

    cargo build --locked --release --manifest-path $installerManifest -p dodo-bundler --bin dodo-bundler
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build dodo-bundler' }
    $bundlerExe = Join-Path $root 'deploy/windows/installer/target/release/dodo-bundler.exe'
    if (!(Test-Path -LiteralPath $bundlerExe)) {
        $bundlerExe = Join-Path $root 'deploy/windows/installer/target/release/dodo-bundler'
    }

    $ephemeralKeyDir = $null
    try {
        if ($InstallerSigningKey) {
            $seedPath = (Resolve-Path -LiteralPath $InstallerSigningKey).Path
            $publicPin = (& $bundlerExe pubkey $seedPath).Trim()
            if ($LASTEXITCODE -ne 0 -or $publicPin.Length -ne 64) {
                throw 'Failed to derive Ed25519 public key pin from -InstallerSigningKey'
            }
        } else {
            # Keep ephemeral signing seeds outside the repository, staging, and output trees.
            $tempBase = [IO.Path]::GetTempPath()
            $ephemeralKeyDir = Join-Path $tempBase ("dodo-oxiview-key-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $ephemeralKeyDir -Force | Out-Null
            $seedPath = Join-Path $ephemeralKeyDir 'release.seed'
            $publicPin = (& $bundlerExe keygen --output $seedPath).Trim()
            if ($LASTEXITCODE -ne 0 -or $publicPin.Length -ne 64) {
                throw 'Failed to generate ephemeral Ed25519 installer signing seed'
            }
        }

        $triple = 'x86_64-pc-windows-msvc'
        $prevRustflags = $env:RUSTFLAGS
        $prevEncoded = $env:CARGO_ENCODED_RUSTFLAGS
        $prevPin = $env:OXIVIEW_INSTALLER_PUBLIC_KEY
        try {
            Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
            $env:RUSTFLAGS = '-Ctarget-feature=+crt-static'
            $env:OXIVIEW_INSTALLER_PUBLIC_KEY = $publicPin
            cargo build --locked --manifest-path $installerManifest --profile installer --target $triple -p dodo-setup -p dodo-maintenance
            if ($LASTEXITCODE -ne 0) { throw 'Failed to build oxiview setup/maintenance templates' }
        } finally {
            if ($null -eq $prevRustflags) { Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue } else { $env:RUSTFLAGS = $prevRustflags }
            if ($null -ne $prevEncoded) { $env:CARGO_ENCODED_RUSTFLAGS = $prevEncoded }
            if ($null -eq $prevPin) { Remove-Item Env:OXIVIEW_INSTALLER_PUBLIC_KEY -ErrorAction SilentlyContinue } else { $env:OXIVIEW_INSTALLER_PUBLIC_KEY = $prevPin }
        }

        $tplDir = Join-Path $root "deploy/windows/installer/target/$triple/installer"
        $stubExe = Join-Path $tplDir 'dodo-setup.exe'
        $maintStage = Join-Path $dist 'dodo-maintenance-signed.exe'
        Copy-Item -LiteralPath (Join-Path $tplDir 'dodo-maintenance.exe') -Destination $maintStage -Force
        # Maintenance is signed before bundling; Setup stub must remain unsigned until payload append.
        Sign-FirstPartyBinary $maintStage

        $cfgPath = Write-StagedOxiviewConfig -Stage $Stage -Version $version -HasGeoDb $HasGeoDb
        $bundleOut = Join-Path $dist 'oxiview-x86_64'
        if (Test-Path -LiteralPath $bundleOut) {
            Remove-Item -LiteralPath $bundleOut -Recurse -Force
        }

        try {
            & $bundlerExe bundle `
                --config $cfgPath `
                --binary (Join-Path $Stage 'dodo-plus.exe') `
                --stub $stubExe `
                --maintenance $maintStage `
                --signing-key $seedPath `
                --format setup,zip `
                --output $bundleOut
            if ($LASTEXITCODE -ne 0) { throw 'oxiview-bundler bundle failed' }
        } finally {
            Remove-Item -LiteralPath $cfgPath, $maintStage -Force -ErrorAction SilentlyContinue
        }

        $stem = "dodo-plus-$version-x64"
        $rawSetup = Join-Path $bundleOut "$stem-Setup.exe"
        $rawZip = Join-Path $bundleOut "$stem-Portable.zip"
        & $bundlerExe inspect $rawSetup --public-key $publicPin | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'oxiview-bundler inspect verification failed' }

        $finalSetup = Join-Path $dist 'DodoPlus-x86_64-Setup.exe'
        $finalZip = Join-Path $dist 'DodoPlus-x86_64-Portable.zip'
        Copy-Item -LiteralPath $rawSetup -Destination $finalSetup -Force
        Copy-Item -LiteralPath $rawZip -Destination $finalZip -Force
        Copy-Item -LiteralPath (Join-Path $bundleOut "$stem.manifest.json") -Destination (Join-Path $dist 'DodoPlus-x86_64.manifest.json') -Force
        Copy-Item -LiteralPath (Join-Path $bundleOut "$stem.manifest.sig") -Destination (Join-Path $dist 'DodoPlus-x86_64.manifest.sig') -Force
        [IO.File]::WriteAllText((Join-Path $dist 'DodoPlus-x86_64.public-key'), "$publicPin`n", [Text.UTF8Encoding]::new($false))

        # Sign the assembled Setup.exe last and re-verify its embedded oxiview envelope.
        Sign-FirstPartyBinary $finalSetup
        & $bundlerExe inspect $finalSetup --public-key $publicPin | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'oxiview-bundler inspect failed after Setup signing' }

        $setupHash = (Get-FileHash -LiteralPath $finalSetup -Algorithm SHA256).Hash.ToLowerInvariant()
        $zipHash = (Get-FileHash -LiteralPath $finalZip -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText(
            (Join-Path $dist 'DodoPlus-x86_64.sha256'),
            "$setupHash  DodoPlus-x86_64-Setup.exe`n$zipHash  DodoPlus-x86_64-Portable.zip`n",
            [Text.UTF8Encoding]::new($false)
        )
        Write-Host "Built $finalSetup (public-key=$publicPin)"
        Write-Host "Built $finalZip"
    } finally {
        if ($ephemeralKeyDir -and (Test-Path -LiteralPath $ephemeralKeyDir)) {
            Remove-Item -LiteralPath $ephemeralKeyDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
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
            Sign-FirstPartyBinary $file
        }
        Write-Host "Staged $stage"
        if ($Installer) {
            Build-OxiviewInstaller -Architecture $architecture -Stage $stage -HasGeoDb ([bool]$geoDb)
        }
    }
} finally {
    Pop-Location
    $archive.Dispose()
}
