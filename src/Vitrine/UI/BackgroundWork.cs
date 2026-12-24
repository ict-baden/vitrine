// SPDX-License-Identifier: MIT
using System.Diagnostics;

namespace Vitrine.UI;

/// <summary>
/// Arbeit der Einstellungen, die dauern kann, neben dem UI-Thread. Auf ihm hielte sie Tastenkürzel, Leerlaufsperre und
/// Zeitplan an, und nach einer Minute ohne Lebenszeichen beendet der Dienst Vitrine (Prüfung vom 2026-12-23).
/// </summary>
internal static class BackgroundWork
{
    /// <param name="work">Läuft auf einem Thread des Pools, in der Sprache des Aufrufers.</param>
    /// <param name="busy">Bedienelemente sperren (true) und wieder freigeben (false, auch nach Fehlern); auf dem Thread des Aufrufers.</param>
    public static async Task<T> RunAsync<T>(Func<T> work, Action<bool> busy)
    {
        busy(true);
        try { return await Task.Run(work); }
        finally { busy(false); }
    }
}

/// <summary>Einstellungen mit Adminrechten speichern: Vitrine startet sich dafür selbst mit <c>--apply-config</c> (UAC).</summary>
internal static class ElevatedSave
{
    /// <summary>
    /// Übergibt die Konfiguration in einer Temp-Datei. Die Prüfsumme bindet den Prozess mit Adminrechten an genau diesen Inhalt
    /// (Austausch der Datei nach der UAC-Bestätigung). Die Datei ist danach wieder weg, auch nach Abbruch und Fehlern.
    /// </summary>
    /// <param name="apply">Datei und Prüfsumme übernehmen und warten (<see cref="Apply"/>, in Tests eine Attrappe).</param>
    /// <returns>Exitcode; null = Prozess nicht gestartet.</returns>
    public static Task<int?> RunAsync(byte[] config, Func<string, string, int?> apply, Action<bool> busy) => BackgroundWork.RunAsync(() =>
    {
        var file = Path.Combine(Path.GetTempPath(), $"vitrine-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllBytes(file, config);
            return apply(file, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(config)));
        }
        finally { try { File.Delete(file); } catch { } }
    }, busy);

    /// <summary>
    /// Schon der Start wartet, bis die UAC-Abfrage beantwortet ist, danach das Ende des Prozesses. Abgelehnt:
    /// <see cref="System.ComponentModel.Win32Exception"/>.
    /// </summary>
    public static int? Apply(string file, string sha256)
    {
        using var p = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, $"--apply-config \"{file}\" --sha256 {sha256}")
        { UseShellExecute = true, Verb = "runas" });
        p?.WaitForExit();
        return p?.ExitCode;
    }
}
