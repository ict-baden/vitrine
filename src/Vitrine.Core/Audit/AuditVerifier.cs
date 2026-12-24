// SPDX-License-Identifier: MIT
using System.Text;
using Vitrine.Core.Localization;

namespace Vitrine.Core.Audit;

/// <summary>Womit geprüft wird: vertrauenswürdige öffentliche Schlüssel und – auf dem Rechner selbst – die Anker des Dienstes.</summary>
public sealed class AuditVerifyOptions
{
    /// <summary>Öffentliche Schlüssel, denen der Prüfer vertraut (aus audit-keys.json oder --keys). Weitere kommen nur über einen Schlüsselwechsel dazu, den ein vertrauter Schlüssel signiert hat.</summary>
    public IReadOnlyList<AuditPublicKey> TrustedKeys { get; init; } = [];

    /// <summary>Anker (letzte Nummer und Hash je Monat). null = keine Prüfung des Endes.</summary>
    public IAuditAnchorStore? Anchors { get; init; }

    /// <summary>Rechner, zu dem die Anker gehören; sie gelten nur für Dateien, deren Einträge von diesem Rechner stammen.</summary>
    public string? AnchorMachine { get; init; }

    /// <summary>
    /// Schlüssel aus der Schlüsseldatei neben der geprüften Datei – nur die mit demselben Präfix (audit-keys.json zu
    /// audit-*.jsonl, RECHNER-audit-keys.json zur Netzkopie RECHNER-audit-*.jsonl), nie die anderer Rechner im selben Ordner.
    /// </summary>
    public bool KeysNextToFile { get; init; }

    /// <summary>
    /// Bevorzugte Schlüssel für Dateien eines bestimmten Rechners (auf dem Rechner selbst: die aus der Registry); gelten,
    /// wenn die erste signierte Zeile von <see cref="PreferredKeysMachine"/> stammt.
    /// </summary>
    public IReadOnlyList<AuditPublicKey> PreferredKeys { get; init; } = [];

    public string? PreferredKeysMachine { get; init; }

    /// <summary>
    /// Standard für eine Datei oder einen Ordner: Schlüssel aus der passenden Schlüsseldatei daneben
    /// (<see cref="KeysNextToFile"/>), keine Anker.
    /// </summary>
    public static AuditVerifyOptions ForPath(string fileOrDir, IAuditAnchorStore? anchors = null, string? anchorMachine = null) =>
        new() { KeysNextToFile = true, Anchors = anchors, AnchorMachine = anchorMachine };

    /// <summary>Schlüssel aus der Schlüsseldatei mit demselben Präfix wie <paramref name="logFile"/>.</summary>
    public static List<AuditPublicKey> KeysFileFor(string logFile)
    {
        var name = Path.GetFileName(logFile);
        var i = name.LastIndexOf("audit-", StringComparison.Ordinal);
        var prefix = i > 0 ? name[..i] : "";
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(logFile)) ?? ".", prefix + KeysFileSuffix);
        try
        {
            if (!File.Exists(path)) return [];
            // Der Dienst muss die Datei jederzeit neu schreiben können
            using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            if (AuditKeyFile.Parse(reader.ReadToEnd()) is { } parsed) return parsed.Keys;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return [];
    }

    /// <summary>
    /// Dieselben Angaben mit dem jetzigen Stand der Anker. Vor dem Lesen der Dateien festhalten: Ein Eintrag, den der Dienst
    /// während der Prüfung schreibt, stünde sonst im Anker, aber nicht in den gelesenen Zeilen (VIT-0304 ohne Grund).
    /// </summary>
    internal AuditVerifyOptions WithFrozenAnchors() => Anchors is null ? this : new()
    {
        TrustedKeys = TrustedKeys, Anchors = new MemoryAnchorStore(Anchors), AnchorMachine = AnchorMachine, KeysNextToFile = KeysNextToFile,
        PreferredKeys = PreferredKeys, PreferredKeysMachine = PreferredKeysMachine,
    };

    /// <summary>Endung der Schlüsseldatei (audit-keys.json, RECHNER-audit-keys.json).</summary>
    public const string KeysFileSuffix = "audit-keys.json";
}

/// <summary>Ergebnis der Prüfung einer Datei oder eines Ordners.</summary>
public sealed record AuditVerifyResult(bool Ok, string Message, string? Code = null)
{
    public long Entries { get; init; }
    public long SignedEntries { get; init; }
    public long UnsignedEntries => Entries - SignedEntries;
    public long LastSeq { get; init; }
    public string? LastHash { get; init; }
    public IReadOnlyList<string> Fingerprints { get; init; } = [];

    /// <summary>Das Protokoll geht in einem anderen Ordner weiter (<see cref="AuditFolderChange"/>), null = nein.</summary>
    public string? ContinuedIn { get; init; }
}

/// <summary>
/// Prüft Protokolldateien der Formate 1 bis 3 (<c>--verify-log</c>, Einstellungen). Format 3 (Dienst, #15):
/// <list type="bullet">
/// <item>Signatur jeder Zeile mit einem vertrauten Schlüssel; ein neuer Schlüssel gilt nur nach einem vom alten signierten
/// <see cref="AuditEventType.AuditKeyRotated"/> (VIT-0301, VIT-0302, VIT-0310);</item>
/// <item>lückenlose laufende Nummer über Dateien hinweg und Kette Prev → Hash (VIT-0303, VIT-0021): erkennt gelöschte,
/// eingefügte und vertauschte Zeilen;</item>
/// <item>Zeit jeder Zeile im Monat der Datei (VIT-0307): erkennt eine Datei aus einem anderen Monat;</item>
/// <item>nach der ersten signierten Zeile keine unsignierte mehr (VIT-0308): erkennt angehängte Zeilen im alten Format;</item>
/// <item>erste Zeile setzt die Datei des Vormonats fort (VIT-0309), mit den Ankern des Dienstes: Ende nicht abgeschnitten
/// (VIT-0304), Anker passt (VIT-0305), keine Monatsdatei fehlt (VIT-0306).</item>
/// <item>nach einem Wechsel des Ordners (<see cref="AuditFolderChange"/>): Nummer und Kette springen nur an einem signierten
/// Anfangseintrag und nur, wenn er den Hash der Zeile davor nennt; das Ende einer verlassenen Datei prüft statt des Ankers
/// die Stelle, die der Dienst beim Verlassen festgehalten hat.</item>
/// </list>
/// Formate 1 und 2 werden wie bisher geprüft (Hash-Kette ohne Schlüssel) und als nicht signiert gemeldet.
/// </summary>
public static class AuditVerifier
{
    public static AuditVerifyResult VerifyFile(string file, AuditVerifyOptions o) => VerifyFile(file, o.WithFrozenAnchors(), checkMissingMonths: true);

    /// <summary>Alle Monatsdateien eines Ordners (aufsteigend) und fehlende Monate laut Anker.</summary>
    public static AuditVerifyResult VerifyFolder(string dir, AuditVerifyOptions o)
    {
        o = o.WithFrozenAnchors();
        List<string> files;
        try { files = Directory.EnumerateFiles(dir, "*audit-*.jsonl").Where(f => AuditFormat.FileMonth(f) is not null).Order(StringComparer.Ordinal).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return Fail(ErrorCodes.LogFileUnreadable, ex.Message);
        }
        if (MissingMonth(dir, o, files) is { } missing) return missing;
        long entries = 0, signed = 0;
        var fingerprints = new List<string>();
        AuditVerifyResult? last = null;
        foreach (var f in files)
        {
            var r = VerifyFile(f, o, checkMissingMonths: false);
            if (!r.Ok) return r with { Message = $"{Path.GetFileName(f)}: {r.Message}" };
            entries += r.Entries;
            signed += r.SignedEntries;
            fingerprints.AddRange(r.Fingerprints);
            last = r;
        }
        if (last is null) return Fail(ErrorCodes.LogFileUnreadable, dir);
        return Success(entries, signed, fingerprints.Distinct().ToList(), last.LastSeq, last.LastHash, last.ContinuedIn);
    }

    private static AuditVerifyResult VerifyFile(string file, AuditVerifyOptions o, bool checkMissingMonths)
    {
        var month = AuditFormat.FileMonth(file);
        var folder = Path.GetDirectoryName(Path.GetFullPath(file)) ?? ".";
        var trusted = new Dictionary<string, AuditPublicKey>(StringComparer.Ordinal);
        // Reihenfolge der Schlüssel, ältester zuerst
        var keyOrder = new List<string>();
        bool keysChosen = false;
        // Schlüssel, der gerade signiert: Ein anderer gilt erst nach einem von ihm signierten AuditKeyRotated
        string? currentKey = null;
        var used = new List<string>();

        string? prev = null;
        long n = 0, signed = 0, prevSeq = 0;
        bool inSigned = false;
        string? machine = null;
        bool foreignMachine = false;
        var seen = new Dictionary<long, string>();
        AuditEntry? lastEntry = null;
        try
        {
            foreach (var raw in AuditLog.ReadSnapshot(file))
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                n++;
                var line = raw.TrimEnd('\r');
                var e = AuditLog.Parse(line);
                if (e is null) return Fail(ErrorCodes.LogLineUnreadable, n);

                if (e.V != AuditFormat.Signed)
                {
                    // Unsigniert nach signiert: angehängt, nicht vom Dienst
                    if (inSigned) return Fail(ErrorCodes.LogUnsignedAfterSigned, n, e.Seq);
                    if (e.Prev != prev) return Fail(ErrorCodes.LogChainBroken, n, e.Seq);
                    if (CheckUnsigned(line, e) is { } code) return Fail(code, n, e.Seq);
                    prev = e.Hash;
                    prevSeq = e.Seq;
                    continue;
                }

                // ---- Format 3 ----
                if (!string.Equals(AuditFormat.Serialize(e), line, StringComparison.Ordinal)) return Fail(ErrorCodes.LogEntryModified, n, e.Seq);
                if (AuditFormat.SplitSigned(line) is not { } parts || e.Key is null) return Fail(ErrorCodes.LogEntryModified, n, e.Seq);
                var bytes = Encoding.UTF8.GetBytes(parts.Body);
                if (AuditFormat.HashOf(parts.Body) != e.Hash) return Fail(ErrorCodes.LogEntryModified, n, e.Seq);
                if (!keysChosen)
                {
                    keysChosen = true;
                    IReadOnlyList<AuditPublicKey> keys =
                        o.PreferredKeys.Count > 0 && string.Equals(e.Machine, o.PreferredKeysMachine, StringComparison.OrdinalIgnoreCase) ? o.PreferredKeys
                        : o.KeysNextToFile ? KeysFor(file, o)
                        : o.TrustedKeys;
                    foreach (var k in keys)
                        if (trusted.TryAdd(k.Id, k)) keyOrder.Add(k.Id);
                    // Setzt die Datei den Vormonat fort, gilt dessen letzter Schlüssel weiter
                    currentKey = PreviousSibling(file) is { } prior && AuditLog.LastLine(prior) is { } priorLine &&
                                 AuditLog.Parse(priorLine) is { V: AuditFormat.Signed } priorTail
                        ? priorTail.Event == AuditEventType.AuditKeyRotated ? priorTail.Data?.GetValueOrDefault("key") : priorTail.Key
                        : null;
                    if (currentKey is not null && !trusted.ContainsKey(currentKey)) currentKey = null;
                }
                if (trusted.Count == 0) return Fail(ErrorCodes.LogNoPublicKey, Path.GetFileName(file));
                if (!trusted.TryGetValue(e.Key, out var key)) return Fail(ErrorCodes.LogUnknownKey, n, e.Seq, e.Key);
                if (!key.Verify(bytes, parts.Sig)) return Fail(ErrorCodes.LogSignatureInvalid, n, e.Seq);
                // Anfang nach einem Ordnerwechsel: In der Zwischenzeit können Einträge und Schlüssel dazugekommen sein
                bool opens = AuditFolderChange.Source(e) is not null;
                var after = opens ? e.Data!.GetValueOrDefault(AuditFolderChange.After) : null;
                // Jeder vertraute Schlüssel darf nicht jede Zeile signieren: nur der aktuelle (z. B. kein alter, ausgemusterter)
                if (currentKey is not null && e.Key != currentKey && !(opens && keyOrder.IndexOf(e.Key) > keyOrder.IndexOf(currentKey)))
                    return Fail(ErrorCodes.LogKeyNotCurrent, n, e.Seq, e.Key, currentKey);
                currentKey = e.Key;
                if (!used.Contains(key.Fingerprint)) used.Add(key.Fingerprint);

                if (month is not null && AuditFormat.MonthOf(e.Time) != month)
                    return Fail(ErrorCodes.LogWrongMonth, n, e.Seq, AuditFormat.MonthOf(e.Time));

                if (!inSigned && n == 1)
                {
                    // Erste Zeile der Datei: setzt sie den Vormonat fort?
                    if (e.Prev is not null && PreviousSibling(file) is { } before)
                    {
                        var tail = AuditLog.LastLine(before) is { } t ? AuditLog.Parse(t) : null;
                        bool continues = tail is not null && tail.Hash == e.Prev && tail.Seq == e.Seq - 1;
                        // Aus einem anderen Ordner: Der Vorgänger steht dort; hier war „after“ die letzte Zeile (fehlt nur, wenn
                        // der Dienst vorher nie in diesem Ordner war)
                        if (!continues && !(opens && (after is null || tail?.Hash == after)))
                            return Fail(ErrorCodes.LogPreviousFileMismatch, AuditFormat.FileMonth(before));
                    }
                    // Auf dem Rechner selbst: Ohne früheren Monat beginnt die erste signierte Datei ohne Vorgänger – sonst
                    // fehlt ihr Anfang
                    else if (e.Prev is not null && month is not null && o.Anchors is not null && !opens &&
                             string.Equals(e.Machine, o.AnchorMachine, StringComparison.OrdinalIgnoreCase) &&
                             !ExpectedIn(folder, o.Anchors).Any(a => string.CompareOrdinal(a.Month, month) < 0))
                        return Fail(ErrorCodes.LogPreviousFileMismatch, AuditFormat.PreviousMonth(month));
                }
                else if (e.Prev != prev)
                {
                    // Zurück in diesem Ordner: Der Sprung gilt nur direkt hinter der Zeile, die der Dienst hier zuletzt schrieb
                    if (after is null || after != prev) return Fail(ErrorCodes.LogChainBroken, n, e.Seq);
                    if (inSigned && e.Seq <= prevSeq) return Fail(ErrorCodes.LogSequenceGap, n, e.Seq, prevSeq);
                }
                else if (inSigned ? e.Seq != prevSeq + 1 : e.Seq <= prevSeq) return Fail(ErrorCodes.LogSequenceGap, n, e.Seq, prevSeq);

                // Schlüsselwechsel: Der neue Schlüssel gilt, weil ein vertrauter ihn hier signiert hat
                if (e.Event == AuditEventType.AuditKeyRotated && e.Data?.GetValueOrDefault("publicKey") is { } pk)
                {
                    try
                    {
                        var next = AuditPublicKey.From(Convert.FromBase64String(pk));
                        if (next.Id == e.Data.GetValueOrDefault("key"))
                        {
                            if (trusted.TryAdd(next.Id, next)) keyOrder.Add(next.Id);
                            currentKey = next.Id;
                        }
                    }
                    catch (FormatException) { }
                }

                machine ??= e.Machine;
                if (!string.Equals(machine, e.Machine, StringComparison.OrdinalIgnoreCase)) foreignMachine = true;
                seen[e.Seq] = e.Hash!;
                inSigned = true;
                signed++;
                prev = e.Hash;
                prevSeq = e.Seq;
                lastEntry = e;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Fail(ErrorCodes.LogFileUnreadable, ex.Message);
        }

        // Anker des Dienstes: nur auf dem Rechner, der die Einträge geschrieben hat
        bool anchorsApply = o.Anchors is not null && month is not null && !foreignMachine &&
                            (machine is null || string.Equals(machine, o.AnchorMachine, StringComparison.OrdinalIgnoreCase));
        AuditVerifyResult? CheckEnd(long seq, string hash) =>
            prevSeq < seq || !inSigned ? Fail(ErrorCodes.LogTruncated, inSigned ? prevSeq : 0, seq, month)
            : !seen.TryGetValue(seq, out var h) || h != hash ? Fail(ErrorCodes.LogAnchorMismatch, seq)
            : null;
        var continuedIn = AuditFolderChange.Target(lastEntry);
        if (anchorsApply)
        {
            var ends = EndsFor(month!, folder, o.Anchors!);
            var problems = ends.Select(e => CheckEnd(e.Seq, e.Hash)).ToList();
            if (problems.Count > 0 && problems.All(p => p is not null)) return problems[0]!;
            // Verlassen, ohne dass der Abschluss möglich war
            if (problems.Count > 0 && ends[problems.IndexOf(null)].Left) continuedIn ??= o.Anchors!.Folder(month!);
        }
        if (checkMissingMonths && anchorsApply && MissingMonth(folder, o, null, Prefix(file)) is { } missing) return missing;

        return Success(n, signed, used, prevSeq, prev, continuedIn);
    }

    /// <summary>
    /// Wo die Datei des Monats in diesem Ordner enden muss: am Anker, wenn das Ende des Monats hier steht, sonst an der Stelle,
    /// an der der Dienst den Ordner verlassen hat. Für einen Ordner, in den er nie schrieb (Kopie, Archiv, Netzkopie), kommt
    /// jedes dieser Enden in Frage.
    /// </summary>
    private static List<(long Seq, string Hash, bool Left)> EndsFor(string month, string folder, IAuditAnchorStore anchors)
    {
        var ends = new List<(long, string, bool)>();
        if (anchors.Get(month) is { } anchor) ends.Add((anchor.Seq, anchor.Hash, false));
        var left = anchors.LeavePoints().Where(p => p.Month == month).ToList();
        if (left.Count == 0 || AuditFolderChange.Same(anchors.Folder(month), folder)) return ends;
        if (!Folders(anchors).Any(f => AuditFolderChange.Same(f, folder))) ends.AddRange(left.Select(p => (p.Seq, p.Hash, true)));
        else if (left.Find(p => AuditFolderChange.Same(p.Folder, folder)) is { } here) return [(here.Seq, here.Hash, true)];
        return ends;
    }

    /// <summary>Ordner, in die der Dienst geschrieben hat; der jetzige zuerst.</summary>
    private static List<string> Folders(IAuditAnchorStore anchors) =>
        anchors.All().OrderByDescending(a => a.Seq).Select(a => anchors.Folder(a.Month)).OfType<string>()
            .Concat(anchors.LeavePoints().Select(p => p.Folder)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Monate, deren Datei in diesem Ordner liegen muss. Ohne Angabe des Ordners (Anker vor 1.0.1) jeder.</summary>
    private static IEnumerable<AuditAnchor> ExpectedIn(string folder, IAuditAnchorStore anchors)
    {
        var left = anchors.LeavePoints();
        return anchors.All().Where(a => anchors.Folder(a.Month) is not { } f || AuditFolderChange.Same(f, folder) ||
                                        left.Any(p => p.Month == a.Month && AuditFolderChange.Same(p.Folder, folder)));
    }

    private static IReadOnlyList<AuditPublicKey> KeysFor(string file, AuditVerifyOptions o)
    {
        var keys = AuditVerifyOptions.KeysFileFor(file);
        return keys.Count > 0 ? keys : o.TrustedKeys;
    }

    /// <summary>Format 1 und 2: genau Vitrines Schreibweise und passender Hash. null = in Ordnung, sonst der Fehlercode.</summary>
    private static string? CheckUnsigned(string line, AuditEntry e)
    {
        if (!string.Equals(AuditFormat.Serialize(e), line, StringComparison.Ordinal)) return ErrorCodes.LogEntryModified;
        // Felder des Formats 3 gehören nicht in eine unsignierte Zeile
        if (e.Key is not null || e.Sig is not null || e.Assurance is not null || e.Session is not null || e.ClientTime is not null)
            return ErrorCodes.LogEntryModified;
        if (e.V is null) return AuditLog.ComputeHash(e) == e.Hash ? null : ErrorCodes.LogEntryModified;
        if (e.V != AuditFormat.Local) return ErrorCodes.LogEntryModified; // unbekanntes Format
        return BodyWithoutHash(line) is { } body && AuditFormat.HashOf(body) == e.Hash ? null : ErrorCodes.LogEntryModified;
    }

    private const string HashFieldStart = ",\"Hash\":\"";

    /// <summary>Format 2: die Zeile ohne ihr abschließendes Hash-Feld; null, wenn sie nicht so endet.</summary>
    internal static string? BodyWithoutHash(string line)
    {
        const int hexLength = 64;
        int start = line.Length - (HashFieldStart.Length + hexLength + 2);
        if (start < 1 || !line.EndsWith("\"}", StringComparison.Ordinal) ||
            string.CompareOrdinal(line, start, HashFieldStart, 0, HashFieldStart.Length) != 0)
            return null;
        return line[..start] + "}";
    }

    /// <summary>Teil des Dateinamens vor „audit-“ (leer, bei der Netzkopie „RECHNER-“).</summary>
    private static string Prefix(string file)
    {
        var name = Path.GetFileName(file);
        var i = name.LastIndexOf("audit-", StringComparison.Ordinal);
        return i > 0 ? name[..i] : "";
    }

    /// <summary>Neueste Datei desselben Ordners und Präfixes aus einem früheren Monat.</summary>
    private static string? PreviousSibling(string file)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(file));
        var month = AuditFormat.FileMonth(file);
        if (dir is null || month is null) return null;
        var prefix = Prefix(file);
        try
        {
            return Directory.EnumerateFiles(dir, prefix + "audit-*.jsonl")
                .Where(f => Prefix(f) == prefix && AuditFormat.FileMonth(f) is { } m && string.CompareOrdinal(m, month) < 0)
                .OrderDescending(StringComparer.Ordinal).FirstOrDefault();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Monat mit Anker, aber ohne Datei im Ordner: VIT-0306. Eine Kopie muss vollständig sein wie einer der Ordner, in die der
    /// Dienst schrieb.
    /// </summary>
    private static AuditVerifyResult? MissingMonth(string dir, AuditVerifyOptions o, List<string>? files, string prefix = "")
    {
        if (o.Anchors is null) return null;
        try
        {
            var present = (files ?? Directory.EnumerateFiles(dir, prefix + "audit-*.jsonl").ToList())
                .Select(AuditFormat.FileMonth).OfType<string>().ToHashSet(StringComparer.Ordinal);
            var folders = Folders(o.Anchors);
            if (folders.Count == 0 || folders.Any(f => AuditFolderChange.Same(f, dir))) folders = [dir];
            var missing = folders.Select(f => ExpectedIn(f, o.Anchors).FirstOrDefault(a => !present.Contains(a.Month))).ToList();
            if (missing.TrueForAll(a => a is not null)) return Fail(ErrorCodes.LogFileMissing, missing[0]!.Month, missing[0]!.Seq);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return null;
    }

    private static AuditVerifyResult Fail(string code, params object?[] args) => new(false, CoreText.Error(code, args), code);

    private static AuditVerifyResult Success(long n, long signed, IReadOnlyList<string> fingerprints, long lastSeq, string? lastHash, string? continuedIn)
    {
        var msg = CoreText.F("Audit_ChainComplete", n);
        if (signed > 0) msg += " · " + CoreText.F("Audit_Signed", signed, string.Join(", ", fingerprints.Select(f => f[..16])));
        if (n - signed > 0) msg += " · " + CoreText.F("Audit_Unsigned", n - signed);
        if (continuedIn is not null) msg += " · " + CoreText.F("Audit_ContinuedIn", continuedIn);
        return new(true, msg) { Entries = n, SignedEntries = signed, Fingerprints = fingerprints, LastSeq = lastSeq, LastHash = lastHash, ContinuedIn = continuedIn };
    }
}
