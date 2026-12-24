# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Bricht ab, wenn ein ausgeliefertes Projekt ein Paket mit einer bekannten Lücke der Stufe High oder Critical benutzt.

.DESCRIPTION
    Eingabe: JSON von `dotnet list package --vulnerable --include-transitive --format json`. NuGet warnt beim Restore nur
    (NU1903), das hielt im Dezember 2026 keinen Lauf mit System.Formats.Cbor 10.0.15 auf. Ausgeliefert ist, was unter
    src/ liegt. Tests und Beispiele sowie niedrigere Stufen ergeben eine Warnung.

.PARAMETER Accept
    Kennungen (GHSA-…), die geprüft und hingenommen sind – etwa wenn es noch keine behobene Version gibt oder die Lizenz sie
    ausschließt (MSAL, siehe CLAUDE.md). Nur mit Begründung im Workflow eintragen.

.EXAMPLE
    ./.github/scripts/vulnerable-packages.ps1 -Report vulnerable.json
#>
param(
    [Parameter(Mandatory)] [string] $Report,
    [string[]] $Accept = @()
)
$ErrorActionPreference = 'Stop'

$json = Get-Content $Report -Raw | ConvertFrom-Json -Depth 100
$projects = @($json.projects)
$shipped = @($projects | Where-Object { $_.path -match '[\\/]src[\\/][^\\/]+[\\/][^\\/]+$' })
if ($shipped.Count -eq 0) { throw "$Report nennt keine Projekte unter src/ – Abfrage gescheitert?" }
foreach ($p in @($json.problems | Where-Object { $_ })) { Write-Host "::warning::$($p.text)" }

$found = foreach ($project in $projects) {
    foreach ($framework in @($project.frameworks | Where-Object { $_ })) {
        foreach ($package in @($framework.topLevelPackages) + @($framework.transitivePackages) | Where-Object { $_ }) {
            foreach ($v in @($package.vulnerabilities | Where-Object { $_ })) {
                $id = ($v.advisoryurl -split '/')[-1]
                [pscustomobject]@{
                    Text  = "$([IO.Path]::GetFileNameWithoutExtension($project.path)): $($package.id) $($package.resolvedVersion), $($v.severity), $($v.advisoryurl)"
                    Fatal = $project -in $shipped -and $v.severity -in 'High', 'Critical' -and $id -notin $Accept
                }
            }
        }
    }
}
$found = @($found | Sort-Object Text -Unique)
foreach ($f in $found) { Write-Host "::$(if ($f.Fatal) { 'error' } else { 'warning' })::$($f.Text)" }
$fatal = @($found | Where-Object Fatal)
if ($fatal.Count -gt 0) { throw "$($fatal.Count) ausgelieferte Pakete mit bekannter Lücke (High/Critical) – Version anheben." }
Write-Host "Pakete mit bekannten Lücken: $($found.Count), davon in ausgelieferten Projekten ab Stufe High: 0"
