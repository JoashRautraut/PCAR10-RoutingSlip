param(
  [string]$IdentityName = "PCAregionX.PCARegionXRoutingSlip",
  [string]$Publisher = "CN=C9F9C51F-E6BA-4544-B7FA-373CEFE909D2",
  [string]$PublisherDisplayName = "PCA region X",
  [string]$DisplayName = "PCA Region X Routing Slip",
  [string]$Version = "1.0.0.0",
  [string]$OutputPath = "..\..\dist-out\PCA-RegionX-RoutingSlip-MicrosoftStore.msix"
)

$ErrorActionPreference = 'Stop'

$desktopDir = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $desktopDir 'src-tauri\target\release'
$exePath = Join-Path $releaseDir 'pcar10-routing-slip.exe'
$assetsDir = Join-Path $desktopDir 'msix-assets'
$stagingDir = Join-Path $desktopDir 'msix-staging'

if (-not (Test-Path $exePath)) {
  throw "Compiled executable not found at '$exePath'. Run 'npx tauri build' first."
}

if ($Version -notmatch '^\d+\.\d+\.\d+\.\d+$') {
  throw "MSIX Version '$Version' must be in 4-part Major.Minor.Build.Revision format (e.g. 1.0.0.0)."
}

if (Test-Path $stagingDir) {
  Remove-Item -Path $stagingDir -Recurse -Force
}

$imagesOutDir = Join-Path $stagingDir 'Images'
New-Item -ItemType Directory -Path $imagesOutDir -Force | Out-Null

Copy-Item -Path $exePath -Destination $stagingDir -Force
Get-ChildItem -Path $releaseDir -Filter '*.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
  Copy-Item -Path $_.FullName -Destination $stagingDir -Force
}

$requiredAssets = @(
  'StoreLogo.png',
  'Square44x44Logo.png',
  'Square150x150Logo.png',
  'Wide310x150Logo.png',
  'SplashScreen.png'
)
foreach ($asset in $requiredAssets) {
  $srcAsset = Join-Path $assetsDir $asset
  if (-not (Test-Path $srcAsset)) {
    throw "Required MSIX visual asset missing: $srcAsset"
  }
  Copy-Item -Path $srcAsset -Destination $imagesOutDir -Force
}

function Escape-Xml {
  param([string]$Value)
  return [System.Security.SecurityElement]::Escape($Value)
}

$xmlIdentityName = Escape-Xml $IdentityName
$xmlPublisher = Escape-Xml $Publisher
$xmlPublisherDisplay = Escape-Xml $PublisherDisplayName
$xmlDisplayName = Escape-Xml $DisplayName
$xmlVersion = Escape-Xml $Version

$manifestXml = @"
<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  IgnorableNamespaces="uap rescap">

  <Identity
    Name="$xmlIdentityName"
    Publisher="$xmlPublisher"
    Version="$xmlVersion"
    ProcessorArchitecture="x64" />

  <Properties>
    <DisplayName>$xmlDisplayName</DisplayName>
    <PublisherDisplayName>$xmlPublisherDisplay</PublisherDisplayName>
    <Logo>Images\StoreLogo.png</Logo>
  </Properties>

  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0" />
  </Dependencies>

  <Resources>
    <Resource Language="en-us" />
  </Resources>

  <Applications>
    <Application
      Id="App"
      Executable="pcar10-routing-slip.exe"
      EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements
        DisplayName="$xmlDisplayName"
        Description="Philippine Coconut Authority Region X Digital Routing Slip &amp; Document Monitoring System"
        BackgroundColor="#ffffff"
        Square150x150Logo="Images\Square150x150Logo.png"
        Square44x44Logo="Images\Square44x44Logo.png">
        <uap:DefaultTile Wide310x150Logo="Images\Wide310x150Logo.png" />
        <uap:SplashScreen Image="Images\SplashScreen.png" BackgroundColor="#ffffff" />
      </uap:VisualElements>
    </Application>
  </Applications>

  <Capabilities>
    <Capability Name="internetClient" />
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
</Package>
"@

$manifestPath = Join-Path $stagingDir 'AppxManifest.xml'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $manifestXml, $utf8NoBom)

if ([System.IO.Path]::IsPathRooted($OutputPath)) {
  $fullOutPath = $OutputPath
} else {
  $fullOutPath = [System.IO.Path]::GetFullPath((Join-Path $desktopDir $OutputPath))
}
$outParent = Split-Path -Parent $fullOutPath
if (-not (Test-Path $outParent)) {
  New-Item -ItemType Directory -Path $outParent -Force | Out-Null
}

$kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$makeAppx = $null
if (Test-Path $kitsRoot) {
  $candidate = Get-ChildItem -Path $kitsRoot -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\makeappx.exe' } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1
  if ($candidate) {
    $makeAppx = $candidate
  }
}

if (-not $makeAppx) {
  $cmd = Get-Command 'makeappx.exe' -ErrorAction SilentlyContinue
  if ($cmd) {
    $makeAppx = $cmd.Source
  }
}

if (-not $makeAppx) {
  throw 'makeappx.exe not found in Windows 10 SDK or PATH.'
}

Write-Host "Using makeappx: $makeAppx"
& $makeAppx pack /o /d $stagingDir /p $fullOutPath /v
if ($LASTEXITCODE -ne 0) {
  throw "makeappx pack failed with exit code $LASTEXITCODE"
}

Write-Host "MSIX package built successfully: $fullOutPath"
