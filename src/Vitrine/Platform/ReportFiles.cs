// SPDX-License-Identifier: MIT
namespace Vitrine.Platform;

/// <summary>Dateien der beiden Berichte: HTML mit gleichnamiger CSV daneben, oder nur CSV.</summary>
public static class ReportFiles
{
    /// <summary>Endet <paramref name="file"/> auf .csv, gibt es kein HTML.</summary>
    public static bool CsvOnly(string file) => string.Equals(Path.GetExtension(file), ".csv", StringComparison.OrdinalIgnoreCase);

    /// <summary>Die CSV-Datei des Berichts.</summary>
    public static string Csv(string file) => CsvOnly(file) ? file : Path.ChangeExtension(file, ".csv");

    /// <summary>
    /// Vorhandene CSV-Datei, die der Bericht nebenbei ersetzen würde; null = keine. Der Speichern-Dialog von Windows fragt nur nach der
    /// Datei, die man in ihm auswählt.
    /// </summary>
    public static string? ReplacedCsv(string file) => !CsvOnly(file) && File.Exists(Csv(file)) ? Csv(file) : null;
}
