// SPDX-License-Identifier: MIT
using System.Text;
using Vitrine.Core.About;
using Vitrine.Core.Config;
using Vitrine.Core.Localization;

namespace Vitrine.Core.Audit;

/// <summary>Ein Eintrag, wie ihn der Dienst schreibt: Ereignis und Inhalt; Zeit, Nummer, Kette und Signatur kommen dazu.</summary>
public sealed record AuditRecord(AuditEventType Event, string SessionUser, string Assurance)
{
    public int? Session { get; init; }
    public string? Actor { get; init; }
    public string? Method { get; init; }
    public string? Detail { get; init; }
    public Dictionary<string, string>? Data { get; init; }
    public DateTimeOffset? ClientTime { get; init; }
}

/// <summary>
/// Protokoll im Format 3, geschrieben vom Dienst „ICT-Baden Vitrine“ (SYSTEM, #15): Jede Zeile ist mit dem Schlüssel des
/// Dienstes signiert (ECDSA P-256), die laufende Nummer zählt über alle Monatsdateien weiter, und die erste Zeile eines
/// Monats setzt die Kette des Vormonats fort. Nach jeder Zeile hält der Dienst Nummer und Hash als Anker außerhalb der
/// Datei fest (<see cref="IAuditAnchorStore"/>, Registry). Benutzer dürfen den Ordner nur lesen.
///
/// Passt das Dateiende nicht zum Anker (Ende abgeschnitten, Datei ersetzt oder gelöscht – das kann nur ein Administrator),
/// schreibt der Dienst einen Fehler-Eintrag (VIT-0316) und setzt die Kette am Anker fort: Der Bruch bleibt beim Prüfen
/// sichtbar. Steht am Dateiende eine Zeile im Format 1/2 (Übergang von einer älteren Version), setzt er die Kette dort fort
/// und schreibt zuerst <see cref="AuditEventType.AuditFormatSwitched"/>. Wechselt der Ordner, läuft die Kette im neuen weiter
/// (<see cref="AuditFolderChange"/>).
/// </summary>
public sealed class SignedAuditLog
{
    private readonly object _gate = new();
    private readonly Func<AuditSettings> _settings;
    private readonly IAuditKeyStore _keys;
    private readonly IAuditAnchorStore _anchors;
    private readonly IAuditSink? _sink;
    private readonly Func<DateTimeOffset> _clock;
    private readonly string _machine;
    private string? _keysWrittenFor;
    private readonly object _netKeysGate = new();
    private string? _netKeysWrittenFor;
    private bool _netKeysPending;
    private DateTimeOffset? _netKeysFailed;

    /// <summary>Nach einem Fehler frühestens so viel später die Schlüsseldatei der Netzkopie erneut schreiben.</summary>
    internal static readonly TimeSpan NetKeysRetry = TimeSpan.FromMinutes(5);

    /// <summary>Warteschlange der Netzkopie (andere nur in Tests).</summary>
    internal AuditLog.NetworkCopyQueue NetworkCopies { get; init; } = AuditLog.NetworkCopies;

    public SignedAuditLog(Func<AuditSettings> settings, IAuditKeyStore keys, IAuditAnchorStore anchors, IAuditSink? sink = null,
        Func<DateTimeOffset>? clock = null, string? machine = null)
    {
        _settings = settings;
        _keys = keys;
        _anchors = anchors;
        _sink = sink;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _machine = machine ?? Environment.MachineName;
    }

    public string LogDirectory =>
        string.IsNullOrWhiteSpace(_settings().Directory) ? AppPaths.MachineLogDir : Environment.ExpandEnvironmentVariables(_settings().Directory!);

    public bool Enabled => _settings().Enabled;

    /// <summary>
    /// Ordner oder Datei ist eine Verknüpfung (Junction, symbolischer Link): nicht dorthin schreiben. Der Dienst schreibt als
    /// SYSTEM – ein umgelenkter Pfad wäre ein Weg, beliebige Dateien zu überschreiben.
    /// </summary>
    internal static void RefuseReparsePoint(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"{path} is a reparse point (junction or link) – not written");
    }

    /// <summary>
    /// Darf der Dienst noch in den bisherigen Ordner schreiben, wenn er ihn verlässt? Nein, wenn ihn inzwischen Benutzer ändern
    /// können – dann bleibt der Abschlusseintrag dort weg.
    /// </summary>
    public Func<string, bool> MayCloseFolder { get; init; } = _ => true;

    /// <summary>Letzter Fehler beim Schreiben (für das Ereignisprotokoll des Dienstes), null = keiner.</summary>
    public string? LastError { get; private set; }

    /// <summary>Schreibt einen Eintrag. null, wenn das Protokoll aus ist oder das Schreiben scheitert (<see cref="LastError"/>).</summary>
    public AuditEntry? Write(AuditRecord record)
    {
        lock (_gate)
        {
            if (!_settings().Enabled) return null;
            try
            {
                var signer = _keys.Current();
                var now = _clock().ToUniversalTime();
                var (file, prevHash, seq, pending) = Prepare(now, signer);
                AuditEntry? last = null;
                foreach (var r in pending.Append(record))
                    (last, prevHash, seq) = Append(file, r, now, prevHash, seq, signer);
                LastError = null;
                return last;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or
                                           System.Security.Cryptography.CryptographicException or InvalidOperationException)
            {
                LastError = ex.Message;
                return null;
            }
        }
    }

    /// <summary>
    /// Schlüsselwechsel: neuer Schlüssel, und ein Eintrag <see cref="AuditEventType.AuditKeyRotated"/> mit dessen
    /// öffentlichem Schlüssel, signiert noch mit dem alten. Danach signiert der neue. null bei einem Fehler.
    /// </summary>
    public AuditEntry? RotateKey(string sessionUser, string? actor = null)
    {
        lock (_gate)
        {
            try
            {
                var old = _keys.Current();
                var now = _clock().ToUniversalTime();
                var (file, prevHash, seq, pending) = Prepare(now, old);
                foreach (var r in pending) (_, prevHash, seq) = Append(file, r, now, prevHash, seq, old);
                var next = _keys.CreateNext();
                var record = new AuditRecord(AuditEventType.AuditKeyRotated, sessionUser, AuditAssurance.Service)
                {
                    Actor = actor,
                    Detail = $"Key {old.PublicKey.Id} -> {next.PublicKey.Id}",
                    Data = KeyData(next.PublicKey),
                };
                var (entry, _, _) = Append(file, record, now, prevHash, seq, old);
                _keysWrittenFor = null;
                WriteKeyFile(next, Path.GetDirectoryName(file)!);
                return entry;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or
                                           System.Security.Cryptography.CryptographicException or InvalidOperationException)
            {
                LastError = ex.Message;
                return null;
            }
        }
    }

    private static Dictionary<string, string> KeyData(AuditPublicKey k) => new()
    {
        ["key"] = k.Id,
        ["fingerprint"] = k.Fingerprint,
        ["publicKey"] = Convert.ToBase64String(k.SubjectPublicKeyInfo),
    };

    /// <summary>Datei des Monats, Fortsetzung der Kette und Einträge, die vor dem eigentlichen stehen müssen (Formatwechsel, Bruch).</summary>
    private (string File, string? PrevHash, long Seq, List<AuditRecord> Pending) Prepare(DateTimeOffset now, IAuditSigner signer)
    {
        var dir = LogDirectory;
        Directory.CreateDirectory(dir);
        RefuseReparsePoint(dir);
        var file = Path.Combine(dir, AuditFormat.FileName(AuditFormat.MonthOf(now)));
        RefuseReparsePoint(file);
        WriteKeyFile(signer, dir);
        return ChangeFolder(dir, file, now, signer) ?? Continue(file, now, signer);
    }

    /// <summary>
    /// Schreibt der Dienst ab jetzt in einen anderen Ordner als zuletzt? null = nein. Sonst im alten Ordner abschließen, die
    /// Stelle merken und im neuen anfangen – in dieser Reihenfolge, damit ein Abbruch dazwischen beim nächsten Eintrag ohne
    /// Schaden weitergeht.
    /// </summary>
    private (string File, string? PrevHash, long Seq, List<AuditRecord> Pending)? ChangeFolder(string dir, string file, DateTimeOffset now, IAuditSigner signer)
    {
        var all = _anchors.All();
        if (all.Count == 0) return null;
        var end = all.MaxBy(a => a.Seq)!;
        if (_anchors.Folder(end.Month) is not { } old)
        {
            // Anker einer älteren Version: Zu ihnen gehört der Ordner, in dem ihre Dateien liegen
            foreach (var a in all)
                if (_anchors.Folder(a.Month) is null && File.Exists(Path.Combine(dir, AuditFormat.FileName(a.Month))))
                    _anchors.SetFolder(a.Month, AuditFolderChange.Normalize(dir));
            return null;
        }
        if (AuditFolderChange.Same(old, dir)) return null;

        // Der Anfang steht hier schon, aber Anker oder Ordner sind nicht mehr dazu gekommen (Absturz)
        if (Tail(file) is { Own: true, Entry: { } first } && AuditFolderChange.Same(AuditFolderChange.Source(first), old) &&
            (first.Prev == end.Hash || first.Hash == end.Hash))
        {
            _anchors.RemoveLeavePoint(AuditFormat.MonthOf(now), dir);
            return (file, first.Hash, first.Seq, []);
        }
        if (AdoptMovedFiles(old, dir, all, end))
        {
            var (_, hash, seq, pending) = Continue(file, now, signer);
            pending.Add(AuditFolderChange.Moved(old, AuditFolderChange.Normalize(dir)));
            return (file, hash, seq, pending);
        }
        var (last, notClosed) = CloseFolder(old, dir, now, signer);
        return (file, last.Hash, last.Seq, OpenFolder(dir, file, old, last, notClosed));
    }

    /// <summary>
    /// Hat der Administrator die Dateien mit umgezogen, steht das Ende der Kette schon im neuen Ordner: dort ohne Sprung
    /// weiter. Alle Monate, deren Datei hier genau so endet, gehören jetzt zu diesem Ordner.
    /// </summary>
    private bool AdoptMovedFiles(string old, string dir, IReadOnlyList<AuditAnchor> all, AuditAnchor end)
    {
        bool EndsHere(string month, string hash) =>
            Tail(Path.Combine(dir, AuditFormat.FileName(month))) is { Own: true, Entry: { } e } && e.Hash == hash;
        if (!EndsHere(end.Month, end.Hash)) return false;
        foreach (var a in all)
            if (AuditFolderChange.Same(_anchors.Folder(a.Month), old) && EndsHere(a.Month, a.Hash))
                _anchors.SetFolder(a.Month, AuditFolderChange.Normalize(dir));
        foreach (var p in _anchors.LeavePoints())
            if (AuditFolderChange.Same(p.Folder, old) && EndsHere(p.Month, p.Hash))
            {
                _anchors.SetLeavePoint(p with { Folder = AuditFolderChange.Normalize(dir) });
                _anchors.RemoveLeavePoint(p.Month, p.Folder);
            }
        try
        {
            // Nur kopiert: Die Datei im alten Ordner endet hier, wie ohne Abschluss verlassen
            if (Tail(Path.Combine(old, AuditFormat.FileName(end.Month)))?.Entry?.Hash == end.Hash)
                _anchors.SetLeavePoint(new AuditLeavePoint(end.Month, end.Seq, end.Hash, old));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return true;
    }

    /// <summary>
    /// Abschluss im alten Ordner, wenn er noch zu erreichen und geschützt ist, und die Stelle merken, an der er endet.
    /// Ergebnis: Ende der Kette und der Grund, falls es keinen Abschluss gibt.
    /// </summary>
    private (AuditAnchor End, string? NotClosed) CloseFolder(string old, string dir, DateTimeOffset now, IAuditSigner signer)
    {
        string? notClosed = null;
        try
        {
            if (!Directory.Exists(old)) notClosed = "folder not reachable";
            else if (!MayCloseFolder(old)) notClosed = "users can change the folder";
            else
            {
                RefuseReparsePoint(old);
                var file = Path.Combine(old, AuditFormat.FileName(AuditFormat.MonthOf(now)));
                RefuseReparsePoint(file);
                var (_, hash, seq, pending) = Continue(file, now, signer);
                // Schon abgeschlossen, aber im neuen Ordner ging es noch nicht weiter (Absturz, Schreibfehler)
                bool closed = pending.Count == 0 && Tail(file)?.Entry is { } tail && tail.Hash == hash &&
                              AuditFolderChange.Same(AuditFolderChange.Target(tail), dir);
                if (closed) _anchors.Set(new AuditAnchor(AuditFormat.MonthOf(now), seq, hash!));
                else
                    foreach (var r in pending.Append(AuditFolderChange.Closing(AuditFolderChange.Normalize(dir))))
                        (_, hash, seq) = Append(file, r, now, hash, seq, signer);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            notClosed = ex.Message;
        }
        var end = _anchors.All().MaxBy(a => a.Seq)!;
        _anchors.SetLeavePoint(new AuditLeavePoint(end.Month, end.Seq, end.Hash, old));
        return (end, notClosed);
    }

    /// <summary>Einträge am Anfang im neuen Ordner. Steht dort nicht mehr, was der Dienst hinterlassen hat, zuerst VIT-0316.</summary>
    private List<AuditRecord> OpenFolder(string dir, string file, string old, AuditAnchor end, string? notClosed)
    {
        var month = AuditFormat.FileMonth(file)!;
        // Letzte Zeile, die der Dienst hier geschrieben hat, falls er schon einmal in diesem Ordner war
        var known = _anchors.LeavePoints().Where(p => AuditFolderChange.Same(p.Folder, dir)).Select(p => new AuditAnchor(p.Month, p.Seq, p.Hash))
            .Concat(_anchors.All().Where(a => AuditFolderChange.Same(_anchors.Folder(a.Month), dir))).MaxBy(a => a.Seq);
        var knownHere = known?.Month == month ? known : null;
        var tail = Tail(file);
        var pending = new List<AuditRecord>();
        string? after = null;
        if (knownHere is not null)
        {
            if (tail is { Own: true, Entry: { } e } && e.Seq == knownHere.Seq && e.Hash == knownHere.Hash) after = e.Hash;
            else pending.Add(Problem($"{Path.GetFileName(file)} ends with {Describe(tail)}, the service left it at sequence {knownHere.Seq}"));
        }
        else if (tail is null) after = known?.Hash; // neue Datei, davor evtl. frühere Monate
        else if (tail.Entry is { } e && e.V != AuditFormat.Signed) after = e.Hash; // Zeilen ohne Dienst (Format 1/2)
        else pending.Add(Problem($"{Path.GetFileName(file)} ends with {Describe(tail)}, not written by the service in this folder"));
        pending.Add(AuditFolderChange.Opening(old, end.Seq, end.Hash, after, notClosed));
        return pending;
    }

    /// <param name="Entry">null = nicht lesbar.</param>
    /// <param name="Own">Vom Dienst signiert.</param>
    private sealed record TailLine(AuditEntry? Entry, bool Own);

    /// <summary>Letzte Zeile der Datei; null, wenn es keine gibt.</summary>
    private TailLine? Tail(string file) =>
        File.Exists(file) && AuditLog.LastLine(file) is { } line ? new TailLine(AuditLog.Parse(line), IsOwnLine(line)) : null;

    private static string Describe(TailLine? tail) => tail switch
    {
        null => "no entries",
        { Entry: { } e } => $"sequence {e.Seq}, format {e.V ?? 1}",
        _ => "an unreadable line",
    };

    private static AuditRecord Problem(string detail) => new(AuditEventType.Error, "SYSTEM", AuditAssurance.Service)
    {
        Detail = $"{ErrorCodes.ServiceAnchorMismatch} {detail}",
        Data = new() { ["code"] = ErrorCodes.ServiceAnchorMismatch },
    };

    /// <summary>Fortsetzung im selben Ordner.</summary>
    private (string File, string? PrevHash, long Seq, List<AuditRecord> Pending) Continue(string file, DateTimeOffset now, IAuditSigner signer)
    {
        var month = AuditFormat.MonthOf(now);
        var pending = new List<AuditRecord>();
        var anchor = _anchors.Get(month);
        var all = _anchors.All();
        var last = Tail(file);
        var tail = last?.Entry;

        if (anchor is not null)
        {
            // Hier hat der Dienst schon geschrieben: Das Dateiende muss der Anker sein oder eine gültige, neuere eigene Zeile
            // (Absturz zwischen Schreiben und Anker)
            if (tail is not null && tail.V == AuditFormat.Signed && last!.Own &&
                (tail.Seq > anchor.Seq || (tail.Seq == anchor.Seq && tail.Hash == anchor.Hash)))
                return (file, tail.Hash, tail.Seq, pending);
            pending.Add(Problem($"{Path.GetFileName(file)} ends with {Describe(last)}, the service wrote up to sequence {anchor.Seq} – continuing from there"));
            return (file, anchor.Hash, anchor.Seq, pending);
        }

        var before = all.Where(a => string.CompareOrdinal(a.Month, month) < 0).OrderBy(a => a.Month, StringComparer.Ordinal).LastOrDefault();
        long maxSeq = all.Count == 0 ? 0 : all.Max(a => a.Seq);
        if (tail is not null && tail.V == AuditFormat.Signed)
        {
            // Signierte Zeile ohne Anker (Anker verloren, z. B. Registry zurückgesetzt): fortsetzen, wenn sie echt ist
            if (last!.Own) return (file, tail.Hash, tail.Seq, pending);
            pending.Add(Problem($"{Path.GetFileName(file)} ends with a signed line that does not verify"));
            return (file, before?.Hash, Math.Max(maxSeq, tail.Seq), pending);
        }
        if (tail is not null)
        {
            // Übergang: Datei endet mit Format 1/2 (ältere Version oder App ohne Dienst) – Kette dort fortsetzen
            pending.Add(new AuditRecord(AuditEventType.AuditFormatSwitched, "SYSTEM", AuditAssurance.Service)
            {
                Detail = $"Format {tail.V ?? 1} -> {AuditFormat.Signed}: entries are now written and signed by the service, key {signer.PublicKey.Id}",
                Data = KeyData(signer.PublicKey),
            });
            return (file, tail.Hash, Math.Max(maxSeq, tail.Seq), pending);
        }
        if (last is not null)
        {
            // Unlesbare letzte Zeile ohne Anker: neue Kette in der Datei, der Bruch bleibt beim Prüfen sichtbar
            pending.Add(Problem($"{Path.GetFileName(file)} ends with an unreadable line"));
        }
        if (all.Count == 0)
        {
            // Allererste signierte Zeile auf diesem Rechner
            pending.Add(new AuditRecord(AuditEventType.AuditFormatSwitched, "SYSTEM", AuditAssurance.Service)
            {
                Detail = $"Format {AuditFormat.Signed}: entries are written and signed by the service, key {signer.PublicKey.Id}",
                Data = KeyData(signer.PublicKey),
            });
            return (file, null, 0, pending);
        }
        // Neuer Monat: Kette und Nummer des letzten Monats fortsetzen
        return (file, before?.Hash, maxSeq, pending);
    }

    /// <summary>Ist die Zeile vom Dienst (Signatur mit einem seiner Schlüssel)?</summary>
    private bool IsOwnLine(string line)
    {
        if (AuditLog.Parse(line) is not { Key: { } keyId } e || AuditFormat.SplitSigned(line) is not { } parts) return false;
        if (!string.Equals(AuditFormat.Serialize(e), line, StringComparison.Ordinal) || AuditFormat.HashOf(parts.Body) != e.Hash) return false;
        var key = _keys.PublicKeys().FirstOrDefault(k => k.Id == keyId);
        return key is not null && key.Verify(Encoding.UTF8.GetBytes(parts.Body), parts.Sig);
    }

    private (AuditEntry Entry, string Hash, long Seq) Append(string file, AuditRecord r, DateTimeOffset now, string? prevHash, long seq,
        IAuditSigner signer)
    {
        var draft = new AuditEntry
        {
            V = AuditFormat.Signed,
            Seq = seq + 1,
            Time = now,
            ClientTime = r.ClientTime,
            Machine = _machine,
            Session = r.Session,
            SessionUser = r.SessionUser,
            Event = r.Event,
            Actor = r.Actor,
            Method = r.Method,
            Detail = r.Detail,
            Data = r.Data is { Count: > 0 } ? r.Data : null,
            Assurance = r.Assurance,
            Prev = prevHash,
            Key = signer.PublicKey.Id,
        };
        var (line, entry) = AuditFormat.SignLine(draft, signer);
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                // Nur der Dienst schreibt; ohne Schreibfreigabe, damit eine noch laufende ältere App nicht dazwischen schreibt
                RefuseReparsePoint(file);
                using var fs = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read);
                fs.Write(Encoding.UTF8.GetBytes(AuditLog.OnOwnLine(file, line + "\n")));
                fs.Flush(true);
                break;
            }
            catch (IOException) when (attempt < 40) { Thread.Sleep(25); }
        }
        // Erst nach dem Schreiben: Ein Absturz dazwischen lässt den Anker eine Zeile zurück (das erkennt Prepare)
        var month = AuditFormat.MonthOf(now);
        _anchors.Set(new AuditAnchor(month, entry.Seq, entry.Hash!));
        var folder = AuditFolderChange.Normalize(Path.GetDirectoryName(file)!);
        if (!AuditFolderChange.Same(_anchors.Folder(month), folder)) _anchors.SetFolder(month, folder);
        // Wieder hier: Das Ende dieser Datei hält ab jetzt der Anker fest
        if (AuditFolderChange.Source(entry) is not null) _anchors.RemoveLeavePoint(month, folder);

        var settings = _settings();
        if (!string.IsNullOrWhiteSpace(settings.NetworkDirectory))
        {
            var dir = Environment.ExpandEnvironmentVariables(settings.NetworkDirectory);
            NetworkCopies.Enqueue(Path.Combine(dir, $"{_machine}-{Path.GetFileName(file)}"), line + "\n");
        }
        if (settings.EventLog)
        {
            try { _sink?.Write(entry); }
            catch { /* Ereignisprotokoll ist ein Zusatz */ }
        }
        return (entry, entry.Hash!, entry.Seq);
    }

    /// <summary>
    /// Öffentliche Schlüssel als audit-keys.json neben die Protokolle (und als RECHNER-audit-keys.json in die Netzkopie),
    /// damit ein Prüfer ohne das Geheimnis prüfen kann. Einmal je Schlüssel und Ordner.
    /// </summary>
    private void WriteKeyFile(IAuditSigner current, string dir)
    {
        CopyKeyFile(current);
        var marker = $"{dir}|{current.PublicKey.Id}";
        if (_keysWrittenFor == marker) return;
        var json = AuditKeyFile.Serialize(_machine, _keys.PublicKeys());
        Directory.CreateDirectory(dir);
        RefuseReparsePoint(dir);
        var keysFile = Path.Combine(dir, AuditVerifyOptions.KeysFileSuffix);
        RefuseReparsePoint(keysFile);
        File.WriteAllText(keysFile, json);
        _keysWrittenFor = marker;
    }

    /// <summary>
    /// Schlüsseldatei der Netzkopie über deren Warteschlange, nie hier: Ist die Freigabe nicht erreichbar, hielte sie sonst den
    /// ersten Eintrag und damit den Start des Dienstes auf. Scheitert es, versucht es ein späterer Eintrag erneut.
    /// </summary>
    private void CopyKeyFile(IAuditSigner current)
    {
        if (string.IsNullOrWhiteSpace(_settings().NetworkDirectory)) return;
        var net = Environment.ExpandEnvironmentVariables(_settings().NetworkDirectory!);
        var marker = $"{net}|{current.PublicKey.Id}";
        lock (_netKeysGate)
        {
            if (_netKeysWrittenFor == marker || _netKeysPending) return;
            if (_netKeysFailed is { } failed && (_clock() - failed).Duration() < NetKeysRetry) return;
            _netKeysPending = true;
        }
        NetworkCopies.Replace(Path.Combine(net, $"{_machine}-{AuditVerifyOptions.KeysFileSuffix}"), AuditKeyFile.Serialize(_machine, _keys.PublicKeys()), ok =>
        {
            lock (_netKeysGate)
            {
                _netKeysPending = false;
                _netKeysFailed = ok ? null : _clock();
                if (ok) _netKeysWrittenFor = marker;
            }
        });
    }
}
