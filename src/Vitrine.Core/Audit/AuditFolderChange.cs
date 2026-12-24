// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Vitrine.Core.Audit;

/// <summary>
/// Wechsel des Protokollordners (<c>Audit.Directory</c>, VIT-0323): Die Kette und die Nummern laufen im neuen Ordner weiter.
/// Damit jede Datei für sich prüfbar bleibt, schreibt der Dienst zwei signierte Einträge
/// <see cref="AuditEventType.AuditDirectoryChanged"/>:
/// <list type="bullet">
/// <item>als letzte Zeile im alten Ordner den Abschluss mit <see cref="To"/> – nicht möglich, wenn der alte Ordner nicht
/// erreichbar oder nicht mehr geschützt ist;</item>
/// <item>als erste im neuen den Anfang mit <see cref="From"/>, <see cref="Seq"/> und <see cref="Hash"/> (wo die Kette dort
/// steht). War der Dienst schon einmal in diesem Ordner, nennt <see cref="After"/> den Hash der letzten Zeile, die er hier
/// hinterlassen hat: Nur direkt dahinter dürfen Nummer und Kette springen.</item>
/// </list>
/// Wo die Dateien in verlassenen Ordnern enden, hält der Dienst neben den Ankern fest (<see cref="AuditLeavePoint"/>).
/// </summary>
public static class AuditFolderChange
{
    public const string To = "to";
    public const string From = "from";
    public const string Seq = "seq";
    public const string Hash = "hash";
    public const string After = "after";
    /// <summary>„false“ am Anfang im neuen Ordner: im alten steht kein Abschluss.</summary>
    public const string Closed = "closed";

    /// <summary>Abschluss im alten Ordner: Ziel, sonst null.</summary>
    public static string? Target(AuditEntry? e) =>
        e?.Event == AuditEventType.AuditDirectoryChanged ? e.Data?.GetValueOrDefault(To) : null;

    /// <summary>Anfang im neuen Ordner: Herkunft, sonst null.</summary>
    public static string? Source(AuditEntry? e) =>
        e?.Event == AuditEventType.AuditDirectoryChanged ? e.Data?.GetValueOrDefault(From) : null;

    internal static AuditRecord Closing(string to) => Record($"Audit log continues in {to}", new() { [To] = to });

    internal static AuditRecord Opening(string from, long seq, string hash, string? after, string? notClosed)
    {
        var data = new Dictionary<string, string> { [From] = from, [Seq] = seq.ToString(CultureInfo.InvariantCulture), [Hash] = hash };
        if (after is not null) data[After] = after;
        if (notClosed is not null) data[Closed] = "false";
        return Record($"Audit log continued from {from}, sequence {data[Seq]}" + (notClosed is null ? "" : $"; no closing entry there: {notClosed}"), data);
    }

    /// <summary>Die Dateien sind mit umgezogen: Die Kette läuft in ihnen ohne Sprung weiter.</summary>
    internal static AuditRecord Moved(string from, string to) => Record($"Audit log moved from {from} to {to}, continued in the same files", null);

    private static AuditRecord Record(string detail, Dictionary<string, string>? data) =>
        new(AuditEventType.AuditDirectoryChanged, "SYSTEM", AuditAssurance.Service) { Detail = detail, Data = data };

    /// <summary>Schreibweise des Ordners für den Vergleich und die Ablage.</summary>
    public static string Normalize(string folder) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));

    public static bool Same(string? a, string? b)
    {
        if (a is null || b is null) return false;
        try { return string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException) { return false; }
    }

    /// <summary>Kurze, gleichbleibende Kennung eines Ordners (für Namen in der Registry).</summary>
    public static string Id(string folder) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Normalize(folder).ToUpperInvariant())))[..16].ToLowerInvariant();
}
