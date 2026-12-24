# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Installiert Vitrine auf dem Windows-Runner mit deploy\install.ps1 aus dem ZIP und deinstalliert es wieder
    (Prüfung vom 2026-12-23: Das Skript brach bei jeder Installation ab, und kein Lauf hatte es je gestartet).

.DESCRIPTION
    Für GitHub Actions auf einem windows-latest-Runner (Administrator, wird danach verworfen), nach msi-test.ps1. Braucht
    die .NET 10 Desktop Runtime, weil das ZIP keine mitbringt. Das Skript läuft wie bei Intune in Windows PowerShell 5.1:
    1. Installation aus dem entpackten ZIP ohne Parameter: Dienst läuft, Dateien und Rechte stimmen, Vitrine meldet sich
       beim Dienst.
    2. Noch einmal darüber (Update) mit -Config und ausdrücklichem -Source.
    3. -Uninstall: Dienst, Programmordner und Autostart weg, Konfiguration und Protokolle bleiben.
    Sperrt nie.

.EXAMPLE
    ./.github/scripts/install-test.ps1 -Zip dist/Vitrine-win-x64-framework.zip -ExpectedFileVersion 1.0.1.42
#>
param(
    [Parameter(Mandatory)] [string] $Zip,
    # Dateiversion der Exe im ZIP; leer = nur prüfen, dass die Exe da ist
    [string] $ExpectedFileVersion
)
$ErrorActionPreference = 'Stop'

$service     = 'ICT-Baden.Vitrine'
$installDir  = Join-Path $env:ProgramFiles 'Vitrine'
$exe         = Join-Path $installDir 'Vitrine.exe'
$dataDir     = Join-Path $env:ProgramData 'ICT-Baden\Vitrine'
$logs        = Join-Path $dataDir 'Logs'
$runKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$eventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ICT-Baden Vitrine'
$failures    = [System.Collections.Generic.List[string]]::new()

function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "::error::$what"; $failures.Add($what) }
}

$folder = Join-Path ([IO.Path]::GetTempPath()) "vitrine-zip-$([guid]::NewGuid().ToString('N'))"
Expand-Archive -Path $Zip -DestinationPath $folder
$script = Join-Path $folder 'deploy\install.ps1'

function Invoke-Install([string[]] $arguments) {
    Write-Host "$(Get-Date -Format HH:mm:ss) install.ps1 $($arguments -join ' ')"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "install.ps1 $($arguments -join ' '): Exitcode $LASTEXITCODE" }
}

function Count-Connected {
    @(Get-ChildItem $logs -Filter 'audit-*.jsonl' -ErrorAction SilentlyContinue |
        Select-String -SimpleMatch '"Event":"AgentConnected"' -ErrorAction SilentlyContinue).Count
}

function Check-Installation([string] $label, [int] $connectedBefore) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$service'"
    Check ($svc.State -eq 'Running') "${label}: Dienst läuft ($($svc.State))"
    Check ($svc.StartMode -eq 'Auto' -and $svc.StartName -eq 'LocalSystem') "${label}: Dienst automatisch als LocalSystem ($($svc.StartMode), $($svc.StartName))"
    Check ($svc.PathName -eq "`"$exe`" --service") "${label}: Befehlszeile des Dienstes ($($svc.PathName))"
    foreach ($f in 'Vitrine.exe', 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'policy\Vitrine.admx', 'policy\de-DE\Vitrine.adml', 'Plugins') {
        Check (Test-Path (Join-Path $installDir $f)) "${label}: $f"
    }
    Check (-not (Test-Path (Join-Path $installDir 'deploy'))) "${label}: Ordner deploy nicht mitkopiert"
    if ($ExpectedFileVersion) {
        $actual = (Get-Item $exe -ErrorAction SilentlyContinue).VersionInfo.FileVersion
        Check ($actual -eq $ExpectedFileVersion) "${label}: Dateiversion $actual (erwartet $ExpectedFileVersion)"
    }
    Check (Test-Path $eventSource) "${label}: Ereignisquelle registriert"
    Check ($null -eq (Get-ItemProperty $runKey -Name Vitrine -ErrorAction SilentlyContinue)) "${label}: kein Autostart neben dem Dienst"
    $usersWrite = @((Get-Acl $logs).Access | Where-Object {
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' -and
            ($_.FileSystemRights -band ([Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete')) })
    Check ($usersWrite.Count -eq 0) "${label}: Benutzer dürfen den Protokollordner nur lesen"
    # Ist auf dem Runner ein Benutzer angemeldet (Explorer läuft), startet der Dienst Vitrine dort – mit der .NET-Laufzeit
    # des Rechners
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue | Where-Object SessionId -gt 0)) {
        Write-Host "::warning::Keine angemeldete Sitzung auf dem Runner – ${label}: Start der App nicht geprüft"
        return
    }
    $deadline = (Get-Date).AddSeconds(90)
    while ((Count-Connected) -le $connectedBefore -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    Check ((Count-Connected) -gt $connectedBefore) "${label}: Vitrine meldet sich beim Dienst (AgentConnected)"
}

Check (-not (Get-Service $service -ErrorAction SilentlyContinue)) 'Vorher: kein Dienst installiert'

# ---------- 1. Installation ohne Parameter ----------
$before = Count-Connected
Invoke-Install @()
Check-Installation 'Installation' $before

# ---------- 2. Noch einmal darüber, mit Konfiguration ----------
$config = Join-Path $folder 'config.json'
Set-Content $config '{ "Appearance": { "Message": "install-test" } }' -Encoding utf8NoBOM
$before = Count-Connected
Invoke-Install @('-Source', $folder, '-Config', $config)
Check-Installation 'Update' $before
Check ((Get-Content (Join-Path $dataDir 'config.json') -Raw) -match 'install-test') 'Update: Konfiguration übernommen'

# ---------- 3. Deinstallation ----------
Invoke-Install @('-Uninstall')
Check (-not (Get-Service $service -ErrorAction SilentlyContinue)) 'Deinstallation: Dienst entfernt'
Check (-not (Test-Path $installDir)) 'Deinstallation: Programmordner entfernt'
Check (-not (Get-Process Vitrine -ErrorAction SilentlyContinue)) 'Deinstallation: kein Vitrine-Prozess mehr'
Check (Test-Path (Join-Path $dataDir 'config.json')) 'Deinstallation: Konfiguration bleibt'

if ($failures.Count -gt 0) {
    Get-ChildItem $logs -Filter 'audit-*.jsonl' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Tail 25 }
    throw "$($failures.Count) Prüfungen fehlgeschlagen: $($failures -join '; ')"
}
Write-Host 'install.ps1: Installation, Update und Deinstallation in Ordnung'
