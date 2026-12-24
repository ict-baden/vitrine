# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Sagt, ob die .NET-Laufzeit in einer Stückliste veraltet ist: letzte Zeile der Ausgabe „true“ oder „false“.

.DESCRIPTION
    MSI und Vitrine.exe bringen die .NET-Laufzeit mit; ihre Version steht in der Stückliste (sbom-shipped.ps1). Vergleich mit
      - -Releases: der neuesten Laufzeit laut Microsoft (releases.json des Kanals). Damit baut der Nachtlauf nach einem
        .NET-Patchday auch dann neu, wenn sich in main nichts geändert hat (Job „gate“).
      - ohne -Releases: den System.*-Paketen derselben Stückliste. Sie erscheinen zusammen mit der Laufzeit; ist die Laufzeit
        älter, hat ein veraltetes SDK gebaut, und die Pakete enthielten Lücken, die die Bibliotheken schon schließen.
    Fehlt eine Angabe, bricht das Skript ab, statt „false“ zu sagen.

.EXAMPLE
    ./.github/scripts/runtime-outdated.ps1 -Sbom Vitrine-sbom.cdx.json -Releases releases.json
#>
param(
    [Parameter(Mandatory)] [string] $Sbom,
    [string] $Releases
)
$ErrorActionPreference = 'Stop'

$components = @((Get-Content $Sbom -Raw | ConvertFrom-Json -Depth 100).components)
$runtime = @($components | Where-Object name -like 'Microsoft.NETCore.App.Runtime.*')
if ($runtime.Count -ne 1) { throw "$Sbom nennt $($runtime.Count) .NET-Laufzeiten, erwartet genau eine." }
$built = [version]$runtime[0].version

if ($Releases) {
    $wanted = [version](Get-Content $Releases -Raw | ConvertFrom-Json -Depth 100).'latest-runtime'
    $source = 'neueste Laufzeit laut Microsoft'
} else {
    $wanted = $components | Where-Object name -like 'System.*' | ForEach-Object { [version]$_.version } |
        Where-Object Major -eq $built.Major | Sort-Object | Select-Object -Last 1
    $source = 'System.*-Pakete der Stückliste'
}
if (-not $wanted) { throw "Keine Vergleichsversion gefunden ($source)." }

Write-Host ".NET-Laufzeit in der Stückliste: $built, ${source}: $wanted"
($built -lt $wanted).ToString().ToLowerInvariant()
