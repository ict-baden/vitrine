// SPDX-License-Identifier: MIT
using System.Globalization;

namespace Vitrine.Core.Audit;

/// <summary>
/// Anker und Ordner als benannte Zeichenketten, wie sie unter HKLM\…\Audit stehen – ohne die Registry selbst, damit sich die
/// Schreibweise testen lässt:
/// <list type="bullet">
/// <item>„Anchor.yyyy-MM“ = „Nummer|Hash“ (unverändert seit 0.1.0; ältere Versionen lesen nur das);</item>
/// <item>„Folder.yyyy-MM“ = Ordner, in dem die Zeile des Ankers steht (seit 1.0.1);</item>
/// <item>„Left.yyyy-MM.&lt;Kennung des Ordners&gt;“ = „Nummer|Hash|Ordner“ (<see cref="AuditLeavePoint"/>, seit 1.0.1).</item>
/// </list>
/// </summary>
public abstract class ValueAnchorStore : IAuditAnchorStore
{
    private const string AnchorPrefix = "Anchor.";
    private const string FolderPrefix = "Folder.";
    private const string LeftPrefix = "Left.";

    /// <summary>Alle Zeichenketten der Ablage; leer, wenn sie fehlt oder nicht lesbar ist.</summary>
    protected abstract IReadOnlyList<KeyValuePair<string, string>> Read();

    protected abstract void Write(string name, string value);

    protected abstract void Delete(string name);

    public AuditAnchor? Get(string month) => All().FirstOrDefault(a => a.Month == month);

    public void Set(AuditAnchor anchor) => Write(AnchorPrefix + anchor.Month, $"{Text(anchor.Seq)}|{anchor.Hash}");

    public IReadOnlyList<AuditAnchor> All() => Values(AnchorPrefix)
        .Select(v => v.Value.Split('|') is [var seq, var hash] && Number(seq) is { } n ? new AuditAnchor(v.Name, n, hash) : null)
        .OfType<AuditAnchor>().OrderBy(a => a.Month, StringComparer.Ordinal).ToList();

    public string? Folder(string month) => Values(FolderPrefix).Where(v => v.Name == month).Select(v => v.Value).FirstOrDefault();

    public void SetFolder(string month, string folder) => Write(FolderPrefix + month, folder);

    public IReadOnlyList<AuditLeavePoint> LeavePoints() => Values(LeftPrefix)
        .Select(v => v.Name.Split('.') is [var month, _] && v.Value.Split('|', 3) is [var seq, var hash, var folder] && Number(seq) is { } n
            ? new AuditLeavePoint(month, n, hash, folder) : null)
        .OfType<AuditLeavePoint>().OrderBy(p => p.Seq).ToList();

    public void SetLeavePoint(AuditLeavePoint point) => Write(LeftName(point.Month, point.Folder), $"{Text(point.Seq)}|{point.Hash}|{point.Folder}");

    public void RemoveLeavePoint(string month, string folder) => Delete(LeftName(month, folder));

    private static string LeftName(string month, string folder) => $"{LeftPrefix}{month}.{AuditFolderChange.Id(folder)}";

    private static string Text(long n) => n.ToString(CultureInfo.InvariantCulture);

    private static long? Number(string s) => long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary>Werte mit diesem Präfix, Namen ohne das Präfix.</summary>
    private IEnumerable<(string Name, string Value)> Values(string prefix) =>
        Read().Where(v => v.Key.StartsWith(prefix, StringComparison.Ordinal)).Select(v => (v.Key[prefix.Length..], v.Value));
}
