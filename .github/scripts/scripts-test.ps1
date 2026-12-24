# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Prüft die Entscheidungen von runtime-outdated.ps1 und vulnerable-packages.ps1 an Beispieldaten (Job „portable“).
.EXAMPLE
    pwsh -NoProfile -File .github/scripts/scripts-test.ps1
#>
$ErrorActionPreference = 'Stop'
$failures = 0
$dir = Join-Path ([IO.Path]::GetTempPath()) "vitrine-scripts-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $dir | Out-Null

function Save-Json([string] $name, $value) {
    $file = Join-Path $dir $name
    [IO.File]::WriteAllText($file, ($value | ConvertTo-Json -Depth 20))
    $file
}
function Expect([string] $what, [string] $expected, [scriptblock] $action) {
    $actual = try { "$(& $action 6>$null)" } catch { "Abbruch: $($_.Exception.Message)" }
    if ($actual -like $expected) { Write-Host "  ok    $what" }
    else { $script:failures++; Write-Host "::error::${what}: $actual (erwartet $expected)" }
}
function Sbom([string] $runtime, [string] $cbor = '10.0.16') {
    Save-Json "sbom-$runtime-$cbor.json" @{ components = @(
            @{ name = 'Microsoft.Identity.Client'; version = '4.84.1' }
            @{ name = 'System.Formats.Cbor'; version = $cbor }
            @{ name = 'System.DirectoryServices.Protocols'; version = '10.0.9' }
            @{ name = 'Microsoft.NETCore.App.Runtime.win-x64'; version = $runtime }) }
}
function Report([string] $project, [string] $severity, [string] $kind = 'topLevelPackages') {
    $package = @{ id = 'System.Formats.Cbor'; resolvedVersion = '10.0.15'; vulnerabilities = @(@{ severity = $severity; advisoryurl = 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc' }) }
    Save-Json 'report.json' @{ version = 1; projects = @(
            @{ path = '/r/src/Vitrine/Vitrine.csproj' }
            @{ path = "/r/$project/Test.csproj"; frameworks = @(@{ framework = 'net10.0'; $kind = @($package) }) }) }
}

try {
    $outdated = Join-Path $PSScriptRoot 'runtime-outdated.ps1'
    $releases = Save-Json 'releases.json' @{ 'latest-runtime' = '10.0.16' }
    Expect 'Laufzeit 10.0.15 gegen 10.0.16: veraltet' 'true' { & $outdated -Sbom (Sbom '10.0.15') -Releases $releases }
    Expect 'Laufzeit 10.0.9 gegen 10.0.16: veraltet (Zahlen, nicht Text)' 'true' { & $outdated -Sbom (Sbom '10.0.9') -Releases $releases }
    Expect 'Laufzeit gleich: aktuell' 'false' { & $outdated -Sbom (Sbom '10.0.16') -Releases $releases }
    Expect 'Laufzeit neuer als die Abfrage: aktuell' 'false' { & $outdated -Sbom (Sbom '10.0.17') -Releases $releases }
    Expect 'Laufzeit älter als die System.*-Pakete' 'true' { & $outdated -Sbom (Sbom '10.0.10') }
    Expect 'Laufzeit wie die System.*-Pakete' 'false' { & $outdated -Sbom (Sbom '10.0.16') }
    Expect 'Stückliste ohne Laufzeit' 'Abbruch: *erwartet genau eine*' { & $outdated -Sbom (Save-Json 'leer.json' @{ components = @() }) -Releases $releases }
    Expect 'Abfrage ohne Version' 'Abbruch: *' { & $outdated -Sbom (Sbom '10.0.16') -Releases (Save-Json 'r.json' @{ x = 1 }) }

    $audit = Join-Path $PSScriptRoot 'vulnerable-packages.ps1'
    Expect 'High in src/: Abbruch' 'Abbruch: 1 ausgelieferte*' { & $audit -Report (Report 'src/Vitrine.Core' 'High') }
    Expect 'Critical, indirekt, in src/: Abbruch' 'Abbruch: 1 ausgelieferte*' { & $audit -Report (Report 'src/Vitrine.Core' 'Critical' 'transitivePackages') }
    Expect 'Moderate in src/: nur Warnung' '' { & $audit -Report (Report 'src/Vitrine.Core' 'Moderate') }
    Expect 'High nur in Tests: nur Warnung' '' { & $audit -Report (Report 'tests/Vitrine.Tests' 'High') }
    Expect 'High in src/, hingenommen: nur Warnung' '' { & $audit -Report (Report 'src/Vitrine.Core' 'High') -Accept 'GHSA-aaaa-bbbb-cccc' }
    Expect 'Leere Abfrage: Abbruch' 'Abbruch: *keine Projekte*' { & $audit -Report (Save-Json 'leer.json' @{ version = 1; projects = @() }) }
} finally { Remove-Item $dir -Recurse -Force }

if ($failures -gt 0) { throw "$failures Prüfungen fehlgeschlagen" }
Write-Host 'Skripte der CI: Entscheidungen in Ordnung'
