// SPDX-License-Identifier: MIT
using System.Globalization;
using Vitrine.Core.About;
using Vitrine.Core.Audit;
using Vitrine.Core.Governance;
using Vitrine.Core.Localization;
using Vitrine.UI;

namespace Vitrine.Platform;

/// <summary>Protokollbericht schreiben (--audit-report, Einstellungen › Protokoll).</summary>
public static class AuditReports
{
    /// <summary>
    /// Endet <paramref name="file"/> auf .csv, nur CSV; sonst HTML in die Datei und CSV daneben (gleicher Name, .csv). Wirft
    /// <see cref="IOException"/> oder <see cref="ArgumentException"/> mit einer Meldung in der Sprache der Oberfläche.
    /// </summary>
    /// <param name="folder">Ordner mit den Protokolldateien; geprüft wird die Kette des ganzen Ordners.</param>
    /// <param name="keysFile">Schlüsseldatei zum Prüfen wie bei --verify-log; null = Schlüssel dieses Rechners bzw. daneben.</param>
    public static (AuditReport Report, IReadOnlyList<string> Files) Write(string file, string folder, ReportPeriod period, AuditReportEvents events,
        string generatedBy, string? keysFile = null)
    {
        if (!period.IsValid) throw new ArgumentException(CoreText.F("AuditReport_BadPeriod", period.From.ToString("d", CultureInfo.CurrentCulture), period.To.ToString("d", CultureInfo.CurrentCulture)));
        var full = Path.GetFullPath(file);
        // Nie aus Versehen über das Protokoll selbst
        if (AuditFormat.FileMonth(full) is not null) throw new ArgumentException(full);
        var chain = AuditTools.Verify(folder, keysFile);
        var report = AuditReport.Build(folder, period, events, chain, Environment.MachineName, generatedBy, DateTimeOffset.UtcNow, AppInfo.Version, Loc.Event);
        if (report.Files == 0) throw new FileNotFoundException($"{folder}: {Loc.T("Audit_NoLog")}");

        bool csvOnly = string.Equals(Path.GetExtension(full), ".csv", StringComparison.OrdinalIgnoreCase);
        var csv = csvOnly ? full : Path.ChangeExtension(full, ".csv");
        File.WriteAllText(csv, report.ToCsv(), new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true)); // mit BOM, damit Excel UTF-8 erkennt
        if (csvOnly) return (report, [csv]);
        File.WriteAllText(full, report.ToHtml(Path.GetFileName(csv)), new System.Text.UTF8Encoding(false));
        return (report, [full, csv]);
    }

    /// <summary>Vorschlag für den Dateinamen: vitrine-audit-RECHNER-von-bis.html.</summary>
    public static string FileName(string machine, ReportPeriod period) =>
        string.Create(CultureInfo.InvariantCulture, $"vitrine-audit-{machine}-{period.From:yyyy-MM-dd}-{period.To:yyyy-MM-dd}.html");

    /// <summary>Ergebnis für die Meldung: geschriebene Dateien, Kette, unlesbare Zeilen.</summary>
    /// <param name="files">So, wie sie genannt werden sollen (mit Pfad oder nur der Name).</param>
    public static string Message(AuditReport report, IEnumerable<string> files, string separator)
    {
        var lines = new List<string> { Loc.F("Report_LogWritten", string.Join(separator, files)), Loc.F("Report_LogEntries", report.Entries.Count), report.Chain.Message };
        if (report.Unreadable.Count > 0) lines.Add(report.UnreadableText());
        return string.Join(Environment.NewLine, lines);
    }
}
