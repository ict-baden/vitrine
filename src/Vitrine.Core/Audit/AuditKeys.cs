// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vitrine.Core.Audit;

/// <summary>
/// Öffentlicher Schlüssel des Dienstes für das Protokoll im Format 3 (ECDSA P-256). Die ID sind die ersten 16 Hex-Zeichen
/// des SHA-256 über den SubjectPublicKeyInfo-Bytes; der Fingerabdruck (alle 64 Zeichen) gehört in die Validierungsunterlagen.
/// </summary>
public sealed record AuditPublicKey(string Id, byte[] SubjectPublicKeyInfo, DateTimeOffset? Created = null)
{
    public string Fingerprint => FingerprintOf(SubjectPublicKeyInfo);

    public static string FingerprintOf(byte[] spki) => Convert.ToHexString(SHA256.HashData(spki)).ToLowerInvariant();

    public static string IdOf(byte[] spki) => FingerprintOf(spki)[..16];

    public static AuditPublicKey From(byte[] spki, DateTimeOffset? created = null) => new(IdOf(spki), spki, created);

    /// <summary>Prüft eine Signatur im Format IEEE P1363 (r||s, 64 Bytes) über <paramref name="data"/>.</summary>
    public bool Verify(byte[] data, byte[] signature)
    {
        try
        {
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo, out _);
            if (ec.KeySize != 256) return false;
            return ec.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException) { return false; }
    }
}

/// <summary>Signiert Zeilen des Protokolls. Der private Schlüssel bleibt beim Dienst (CNG-Maschinenschlüssel, nur SYSTEM).</summary>
public interface IAuditSigner
{
    AuditPublicKey PublicKey { get; }

    /// <summary>ECDSA P-256 mit SHA-256, Ergebnis im Format IEEE P1363 (64 Bytes).</summary>
    byte[] Sign(byte[] data);
}

/// <summary>Schlüssel des Dienstes: aktueller Signierschlüssel, frühere öffentliche Schlüssel, Rotation.</summary>
public interface IAuditKeyStore
{
    /// <summary>Aktueller Schlüssel; wird beim ersten Aufruf angelegt.</summary>
    IAuditSigner Current();

    /// <summary>Neuen Schlüssel anlegen und zum aktuellen machen (der alte bleibt zum Signieren des Wechsels erreichbar).</summary>
    IAuditSigner CreateNext();

    /// <summary>Alle bekannten öffentlichen Schlüssel, ältester zuerst.</summary>
    IReadOnlyList<AuditPublicKey> PublicKeys();
}

/// <summary>
/// Datei mit den öffentlichen Schlüsseln (<c>audit-keys.json</c> neben den Protokollen, Ausgabe von
/// <c>--export-audit-key</c>). Enthält nur öffentliche Daten; Prüfer vergleichen den Fingerabdruck mit dem in den
/// Validierungsunterlagen festgehaltenen. Optional mit den Ankern (letzte Nummer und Hash je Monat) zum Zeitpunkt des Exports.
/// </summary>
public static class AuditKeyFile
{
    public const int Version = 1;

    public static string Serialize(string machine, IEnumerable<AuditPublicKey> keys, IEnumerable<AuditAnchor>? anchors = null) =>
        Serialize(machine, keys, anchors is null ? null : new MemoryAnchorStore(anchors));

    public static string Serialize(string machine, IEnumerable<AuditPublicKey> keys, IAuditAnchorStore? anchors)
    {
        var o = new JsonObject
        {
            ["version"] = Version,
            ["machine"] = machine,
            ["algorithm"] = "ECDSA P-256 SHA-256 (IEEE P1363)",
            ["keys"] = new JsonArray(keys.Select(k => (JsonNode)new JsonObject
            {
                ["id"] = k.Id,
                ["fingerprint"] = k.Fingerprint,
                ["created"] = k.Created?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                ["publicKey"] = Convert.ToBase64String(k.SubjectPublicKeyInfo),
            }).ToArray()),
        };
        if (anchors is not null)
        {
            o["anchors"] = new JsonArray(anchors.All().Select(a =>
            {
                var n = new JsonObject { ["month"] = a.Month, ["seq"] = a.Seq, ["hash"] = a.Hash };
                if (anchors.Folder(a.Month) is { } folder) n["folder"] = folder;
                return (JsonNode)n;
            }).ToArray());
            // Nur nach einem Wechsel von Audit.Directory: Enden der Dateien in verlassenen Ordnern
            if (anchors.LeavePoints() is { Count: > 0 } left)
                o["left"] = new JsonArray(left.Select(p => (JsonNode)new JsonObject { ["month"] = p.Month, ["seq"] = p.Seq, ["hash"] = p.Hash, ["folder"] = p.Folder }).ToArray());
        }
        return o.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>Liest Schlüssel (und Anker) aus der Datei. Ungültige Einträge werden übergangen; null, wenn nicht lesbar.</summary>
    public static (string? Machine, List<AuditPublicKey> Keys, IReadOnlyList<AuditAnchor> Anchors, IAuditAnchorStore AnchorStore)? Parse(string json)
    {
        try
        {
            if (JsonNode.Parse(json, documentOptions: new() { AllowDuplicateProperties = false }) is not JsonObject o) return null;
            var keys = new List<AuditPublicKey>();
            foreach (var k in o["keys"] as JsonArray ?? [])
            {
                if (k?["publicKey"]?.GetValue<string>() is not { } b64) continue;
                byte[] spki;
                try { spki = Convert.FromBase64String(b64); } catch (FormatException) { continue; }
                DateTimeOffset? created = DateTimeOffset.TryParse(k["created"]?.GetValue<string>(), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var c) ? c : null;
                keys.Add(AuditPublicKey.From(spki, created));
            }
            var anchors = new MemoryAnchorStore();
            foreach (var a in o["anchors"] as JsonArray ?? [])
                if (a?["month"]?.GetValue<string>() is { } m && a["hash"]?.GetValue<string>() is { } h && a["seq"] is { } s)
                {
                    anchors.Set(new AuditAnchor(m, s.GetValue<long>(), h));
                    if (a["folder"]?.GetValue<string>() is { } folder) anchors.SetFolder(m, folder);
                }
            foreach (var p in o["left"] as JsonArray ?? [])
                if (p?["month"]?.GetValue<string>() is { } m && p["hash"]?.GetValue<string>() is { } h && p["seq"] is { } s && p["folder"]?.GetValue<string>() is { } folder)
                    anchors.SetLeavePoint(new AuditLeavePoint(m, s.GetValue<long>(), h, folder));
            return (o["machine"]?.GetValue<string>(), keys, anchors.All(), anchors);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException) { return null; }
    }
}

/// <summary>Letzter vom Dienst geschriebener Eintrag eines Monats (Nummer und Hash), außerhalb der Datei gespeichert.</summary>
public sealed record AuditAnchor(string Month, long Seq, string Hash);

/// <summary>
/// Letzter Eintrag eines Monats in einem Ordner, den der Dienst in diesem Monat verlassen hat (<c>Audit.Directory</c>
/// geändert). Der <see cref="AuditAnchor"/> des Monats zählt im neuen Ordner weiter; ohne diese Angabe sähe die Datei im
/// alten abgeschnitten aus.
/// </summary>
public sealed record AuditLeavePoint(string Month, long Seq, string Hash, string Folder);

/// <summary>
/// Anker außerhalb der Protokolldateien (Registry HKLM, nur SYSTEM darf schreiben). Damit erkennt die Prüfung ein
/// abgeschnittenes Ende, eine gelöschte oder ausgetauschte Datei.
/// </summary>
public interface IAuditAnchorStore
{
    AuditAnchor? Get(string month);

    void Set(AuditAnchor anchor);

    /// <summary>Alle Anker, nach Monat sortiert.</summary>
    IReadOnlyList<AuditAnchor> All();

    /// <summary>Ordner, in dem die Zeile des Ankers steht; null = unbekannt (vor 1.0.1 geschrieben).</summary>
    string? Folder(string month);

    void SetFolder(string month, string folder);

    IReadOnlyList<AuditLeavePoint> LeavePoints();

    /// <summary>Ein Eintrag je Monat und Ordner; der neue ersetzt den alten.</summary>
    void SetLeavePoint(AuditLeavePoint point);

    void RemoveLeavePoint(string month, string folder);
}

/// <summary>Anker im Speicher (Tests, Prüfung mit exportierten Ankern).</summary>
public sealed class MemoryAnchorStore : IAuditAnchorStore
{
    private readonly Dictionary<string, AuditAnchor> _anchors = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _folders = new(StringComparer.Ordinal);
    private readonly List<AuditLeavePoint> _left = [];

    public MemoryAnchorStore(IEnumerable<AuditAnchor>? anchors = null)
    {
        foreach (var a in anchors ?? []) _anchors[a.Month] = a;
    }

    /// <summary>Stand einer anderen Ablage zu diesem Zeitpunkt.</summary>
    public MemoryAnchorStore(IAuditAnchorStore source) : this(source.All())
    {
        foreach (var month in _anchors.Keys)
            if (source.Folder(month) is { } folder) _folders[month] = folder;
        _left.AddRange(source.LeavePoints());
    }

    public AuditAnchor? Get(string month) { lock (_anchors) return _anchors.GetValueOrDefault(month); }

    public void Set(AuditAnchor anchor) { lock (_anchors) _anchors[anchor.Month] = anchor; }

    public IReadOnlyList<AuditAnchor> All() { lock (_anchors) return _anchors.Values.OrderBy(a => a.Month, StringComparer.Ordinal).ToList(); }

    public string? Folder(string month) { lock (_anchors) return _folders.GetValueOrDefault(month); }

    public void SetFolder(string month, string folder) { lock (_anchors) _folders[month] = folder; }

    public IReadOnlyList<AuditLeavePoint> LeavePoints() { lock (_anchors) return _left.ToList(); }

    public void SetLeavePoint(AuditLeavePoint point)
    {
        lock (_anchors)
        {
            RemoveLeavePoint(point.Month, point.Folder);
            _left.Add(point);
        }
    }

    public void RemoveLeavePoint(string month, string folder)
    {
        lock (_anchors) _left.RemoveAll(p => p.Month == month && AuditFolderChange.Same(p.Folder, folder));
    }
}
