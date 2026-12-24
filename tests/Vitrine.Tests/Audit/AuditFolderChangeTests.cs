// SPDX-License-Identifier: MIT
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Audit;

/// <summary>
/// Wechsel des Protokollordners im laufenden Monat (Audit.Directory geändert, VIT-0323): Vorher meldete die Prüfung danach für
/// immer ein abgeschnittenes Ende im alten und einen fehlenden Vormonat im neuen Ordner. Jetzt sind alle Dateien prüfbar –
/// und was vorher als Manipulation auffiel, fällt weiter auf.
/// </summary>
public sealed class AuditFolderChangeTests : IDisposable
{
    private const string Machine = "LAB-PC-07";
    private readonly TempDir _dir = new();
    private readonly MemoryKeyStore _keys = new();
    private MemoryAnchorStore _anchors = new();
    private DateTimeOffset _now = new(2026, 10, 19, 8, 0, 0, TimeSpan.Zero);
    private string _current;
    private bool _mayClose = true;
    private readonly SignedAuditLog _log;
    private readonly UiCulture _culture = new("en");

    public AuditFolderChangeTests()
    {
        _current = A;
        _log = Log();
    }

    public void Dispose()
    {
        _culture.Dispose();
        _dir.Dispose();
    }

    private string A => _dir.File("a");
    private string B => _dir.File("b");

    private SignedAuditLog Log(string? share = null) =>
        new(() => new AuditSettings { Directory = _current, NetworkDirectory = share, EventLog = false }, _keys, _anchors, null, () => _now, Machine)
        {
            MayCloseFolder = _ => _mayClose,
        };

    private static string October(string folder) => Path.Combine(folder, "audit-2026-10.jsonl");
    private static string November(string folder) => Path.Combine(folder, "audit-2026-11.jsonl");

    private AuditEntry W(int count = 1)
    {
        AuditEntry? e = null;
        for (int i = 0; i < count; i++) e = _log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client) { Session = 2 });
        Assert.True(e is not null, _log.LastError);
        return e!;
    }

    private void Go(string folder, int entries = 2)
    {
        _current = folder;
        W(entries);
    }

    private static List<AuditEntry> Read(string file) => File.ReadAllLines(file).Select(l => AuditLog.Parse(l)!).ToList();

    private AuditVerifyResult Verify(string path, IAuditAnchorStore? anchors = null, bool withAnchors = true)
    {
        var o = AuditVerifyOptions.ForPath(path, withAnchors ? anchors ?? _anchors : null, Machine);
        return Directory.Exists(path) ? AuditVerifier.VerifyFolder(path, o) : AuditVerifier.VerifyFile(path, o);
    }

    /// <summary>Ordner und jede Datei darin, mit und ohne Anker.</summary>
    private void AllOk(params string[] folders)
    {
        foreach (var folder in folders)
            foreach (var path in Directory.GetFiles(folder, "audit-*.jsonl").Append(folder))
                foreach (var anchors in new[] { true, false })
                {
                    var r = Verify(path, withAnchors: anchors);
                    Assert.True(r.Ok, $"{path}, Anker {anchors}: {r.Message}");
                }
    }

    private void Fails(string path, string code, bool withAnchors = true)
    {
        var r = Verify(path, withAnchors: withAnchors);
        Assert.False(r.Ok, path);
        Assert.Contains(code, r.Message);
    }

    // ---------------- Wechsel, wie sie vorkommen ----------------

    [Fact]
    public void Wechsel_schliesst_den_alten_Ordner_ab_und_setzt_im_neuen_fort()
    {
        W(3);
        Go(B);
        var a = Read(October(A));
        var b = Read(October(B));
        Assert.Equal(AuditEventType.AuditDirectoryChanged, a[^1].Event);
        Assert.Equal(AuditFolderChange.Normalize(B), a[^1].Data!["to"]);
        Assert.Equal(AuditEventType.AuditDirectoryChanged, b[0].Event);
        Assert.Equal(AuditFolderChange.Normalize(A), b[0].Data!["from"]);
        Assert.Equal(a[^1].Seq.ToString(System.Globalization.CultureInfo.InvariantCulture), b[0].Data!["seq"]);
        Assert.Equal(a[^1].Hash, b[0].Data!["hash"]);
        Assert.Equal(a[^1].Hash, b[0].Prev);
        // Eine Kette über beide Ordner, Nummern ohne Lücke, kein VIT-0316
        Assert.Equal(Enumerable.Range(1, a.Count + b.Count).Select(i => (long)i), a.Concat(b).Select(e => e.Seq));
        Assert.DoesNotContain(a.Concat(b), e => e.Event == AuditEventType.Error);
        AllOk(A, B);
        var r = Verify(A);
        Assert.Equal(AuditFolderChange.Normalize(B), r.ContinuedIn);
        Assert.Contains($"continues in {AuditFolderChange.Normalize(B)}", r.Message);
        Assert.Null(Verify(B).ContinuedIn);
    }

    [Fact]
    public void Hin_und_zurueck_und_wieder_hin_im_selben_Monat()
    {
        W(3);
        Go(B);
        AllOk(A, B);
        Go(A);
        var back = Read(October(A)).Last(e => AuditFolderChange.Source(e) is not null);
        Assert.NotNull(back.Data!["after"]);
        AllOk(A, B);
        Go(B);
        AllOk(A, B);
        Go(A);
        AllOk(A, B);
        Assert.DoesNotContain(Read(October(A)).Concat(Read(October(B))), e => e.Event == AuditEventType.Error);
    }

    [Fact]
    public void Wechsel_ueber_die_Monatsgrenze()
    {
        W(3);
        _now = new DateTimeOffset(2026, 11, 1, 0, 1, 0, TimeSpan.Zero);
        Go(B);
        Assert.Single(Read(November(A))); // nur der Abschluss
        AllOk(A, B);
        _now = new DateTimeOffset(2026, 12, 1, 0, 1, 0, TimeSpan.Zero);
        W();
        _now = new DateTimeOffset(2027, 1, 1, 0, 1, 0, TimeSpan.Zero);
        Go(A);
        AllOk(A, B);
        // Der Dezember fehlt in a zu Recht, der Januar gehört hierher
        Assert.False(File.Exists(Path.Combine(A, "audit-2026-12.jsonl")));
        File.Delete(Path.Combine(A, "audit-2027-01.jsonl"));
        Fails(A, "VIT-0306");
    }

    [Fact]
    public void Umgezogene_Dateien_laufen_ohne_Sprung_weiter()
    {
        W(3);
        Directory.Move(A, B);
        Go(B);
        var b = Read(October(B));
        Assert.Equal(Enumerable.Range(1, b.Count).Select(i => (long)i), b.Select(e => e.Seq));
        Assert.Contains(b, e => e.Event == AuditEventType.AuditDirectoryChanged);
        Assert.False(Directory.Exists(A));
        AllOk(B);
    }

    [Fact]
    public void Nur_kopierte_Dateien_im_alten_Ordner_bleiben_pruefbar()
    {
        W(3);
        Directory.CreateDirectory(B);
        foreach (var f in Directory.GetFiles(A)) File.Copy(f, Path.Combine(B, Path.GetFileName(f)));
        Go(B);
        AllOk(A, B);
        Assert.Equal(AuditFolderChange.Normalize(B), Verify(October(A)).ContinuedIn);
        Go(A);
        AllOk(A, B);
        Assert.DoesNotContain(Read(October(A)).Concat(Read(October(B))), e => e.Event == AuditEventType.Error);
    }

    [Fact]
    public void Nicht_erreichbarer_Ordner_bekommt_keinen_Abschluss_und_die_Rueckkehr_gelingt()
    {
        // Freigabe beim Start des Dienstes nicht da: Standardordner, kurz danach wieder zurück
        W(3);
        var away = _dir.File("weg");
        Directory.Move(A, away);
        Go(B);
        var first = Read(October(B))[0];
        Assert.Equal("false", first.Data!["closed"]);
        Assert.Contains("not reachable", first.Detail);
        AllOk(B);
        Directory.Move(away, A);
        // Auf dem Rechner bekannt, wo der alte Ordner endet – auch ohne Abschluss
        var left = Verify(October(A));
        Assert.True(left.Ok, left.Message);
        Assert.Equal(AuditFolderChange.Normalize(B), left.ContinuedIn);
        Go(A);
        AllOk(A, B);
    }

    [Fact]
    public void In_einen_nicht_mehr_geschuetzten_Ordner_schreibt_der_Dienst_nicht()
    {
        W(3);
        var before = File.ReadAllText(October(A));
        _mayClose = false;
        Go(B);
        Assert.Equal(before, File.ReadAllText(October(A)));
        Assert.Contains("users can change the folder", Read(October(B))[0].Detail);
        AllOk(A, B);
    }

    [Fact]
    public void Schluesselwechsel_im_anderen_Ordner()
    {
        W(2);
        var old = _keys.Current();
        Go(B);
        Assert.NotNull(_log.RotateKey("SYSTEM"));
        Go(A);
        AllOk(A, B);
        // Andersherum gilt der Sprung nicht: ein ausgemusterter Schlüssel nach dem neuen
        Go(B);
        Go(A);
        var lines = File.ReadAllLines(October(A)).ToList();
        int i = lines.FindLastIndex(l => AuditFolderChange.Source(AuditLog.Parse(l)) is not null);
        var (forged, _) = AuditFormat.SignLine(AuditLog.Parse(lines[i])! with { Key = old.PublicKey.Id, Hash = null, Sig = null }, old);
        File.WriteAllLines(October(A), lines.Take(i).Append(forged));
        Fails(October(A), "VIT-0324", withAnchors: false);
    }

    [Fact]
    public void Netzkopie_bleibt_eine_Kette_ohne_Sprung()
    {
        var share = _dir.File("share");
        var log = Log(share);
        void Write() => Assert.NotNull(log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client)));
        foreach (var folder in new[] { A, B, A })
        {
            _current = folder;
            Write();
            Write();
        }
        Assert.True(AuditLog.FlushNetworkCopies(TimeSpan.FromSeconds(20)));
        var copy = Path.Combine(share, $"{Machine}-audit-2026-10.jsonl");
        var entries = Read(copy);
        Assert.Equal(Enumerable.Range(1, entries.Count).Select(i => (long)i), entries.Select(e => e.Seq));
        Assert.True(Verify(copy).Ok, Verify(copy).Message);
        Assert.True(Verify(copy, withAnchors: false).Ok);
    }

    [Fact]
    public void Ordner_mit_Zeilen_ohne_Dienst()
    {
        // Standardordner, in den Vitrine früher selbst schrieb (Format 2)
        var app = new AuditLog(new AuditSettings { Directory = B, EventLog = false }, @"LAB\operator", null, () => _now);
        for (int i = 0; i < 9; i++) app.Write(AuditEventType.Locked);
        W(2);
        Go(B);
        AllOk(A, B);
        Assert.Equal(9, Verify(October(B)).UnsignedEntries);
    }

    [Fact]
    public void Anker_einer_aelteren_Version_kennen_den_Ordner_nicht()
    {
        _now = new DateTimeOffset(2026, 9, 10, 8, 0, 0, TimeSpan.Zero);
        W(2);
        _now = new DateTimeOffset(2026, 10, 19, 8, 0, 0, TimeSpan.Zero);
        W(2);
        // Stand nach dem Update: Anker ohne Ordner
        _anchors = new MemoryAnchorStore(_anchors.All());
        var log = Log();
        AuditEntry? Write() => log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client));
        Assert.NotNull(Write());
        Assert.Equal(AuditFolderChange.Normalize(A), _anchors.Folder("2026-09"));
        _current = B;
        Assert.NotNull(Write());
        AllOk(A, B);
    }

    [Fact]
    public void Exportierte_Anker_und_Kopien_in_einem_Archiv()
    {
        W(3);
        Go(B);
        _now = new DateTimeOffset(2026, 11, 2, 8, 0, 0, TimeSpan.Zero);
        W(2);
        var parsed = AuditKeyFile.Parse(AuditKeyFile.Serialize(Machine, _keys.PublicKeys(), _anchors))!.Value;
        Assert.Equal(_anchors.All(), parsed.Anchors);
        Assert.Equal(_anchors.LeavePoints(), parsed.AnchorStore.LeavePoints());
        Assert.Equal(_anchors.Folder("2026-10"), parsed.AnchorStore.Folder("2026-10"));
        foreach (var (folder, archive) in new[] { (A, _dir.File("archiv-a")), (B, _dir.File("archiv-b")) })
        {
            Directory.CreateDirectory(archive);
            foreach (var f in Directory.GetFiles(folder)) File.Copy(f, Path.Combine(archive, Path.GetFileName(f)));
            var r = Verify(archive, parsed.AnchorStore);
            Assert.True(r.Ok, r.Message);
        }
        // Im Archiv fehlt ein Monat: weder a noch b vollständig
        File.Delete(October(_dir.File("archiv-b")));
        Assert.Contains("VIT-0306", Verify(_dir.File("archiv-b"), parsed.AnchorStore).Message);
    }

    /// <summary>Ablage wie in der Registry, nur im Speicher.</summary>
    private sealed class Values : ValueAnchorStore
    {
        public readonly SortedDictionary<string, string> Stored = new(StringComparer.OrdinalIgnoreCase);
        protected override IReadOnlyList<KeyValuePair<string, string>> Read() => Stored.ToList();
        protected override void Write(string name, string value) => Stored[name] = value;
        protected override void Delete(string name) => Stored.Remove(name);
    }

    [Fact]
    public void Ablage_als_Zeichenketten_wie_in_der_Registry()
    {
        var store = new Values { Stored = { ["Service"] = "1", ["CurrentKey"] = "x", ["Anchor.2026-08"] = "kaputt", ["Left.2026-08"] = "1|x" } };
        var log = new SignedAuditLog(() => new AuditSettings { Directory = _current, EventLog = false }, _keys, store, null, () => _now, Machine);
        foreach (var folder in new[] { A, B, A, B })
        {
            _current = folder;
            Assert.NotNull(log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client)));
        }
        foreach (var folder in new[] { A, B })
        {
            var r = Verify(folder, store);
            Assert.True(r.Ok, r.Message);
        }
        // Ein Anker im Format, das auch ältere Versionen lesen, der Ordner in eigenen Werten
        var anchor = store.All().Single();
        Assert.Equal($"{anchor.Seq}|{anchor.Hash}", store.Stored["Anchor.2026-10"]);
        Assert.Equal(AuditFolderChange.Normalize(B), store.Stored["Folder.2026-10"]);
        var left = Assert.Single(store.LeavePoints());
        Assert.Equal(AuditFolderChange.Normalize(A), left.Folder);
        Assert.Equal($"{left.Seq}|{left.Hash}|{left.Folder}", store.Stored[$"Left.2026-10.{AuditFolderChange.Id(A + Path.DirectorySeparatorChar)}"]);
    }

    // ---------------- Abbruch zwischen den Schritten ----------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void Abbruch_an_jeder_Stelle_wird_ohne_falschen_Alarm_fortgesetzt(int writes)
    {
        // Nach der n-ten Änderung an den Ankern bricht der Dienst ab und startet neu
        W(3);
        var store = new FailingStore(_anchors) { Allowed = writes };
        var log = new SignedAuditLog(() => new AuditSettings { Directory = _current, EventLog = false }, _keys, store, null, () => _now, Machine);
        _current = B;
        var first = log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client));
        Assert.True(first is null == store.Failed);
        W(2);
        AllOk(A, B);
        Go(A);
        AllOk(A, B);
        Assert.DoesNotContain(Read(October(A)).Concat(Read(October(B))), e => e.Event == AuditEventType.Error);
    }

    private sealed class FailingStore(IAuditAnchorStore inner) : IAuditAnchorStore
    {
        public int Allowed;
        public bool Failed { get; private set; }

        private void Change(Action change)
        {
            if (Allowed-- <= 0)
            {
                Failed = true;
                throw new InvalidOperationException("crash");
            }
            change();
        }

        public AuditAnchor? Get(string month) => inner.Get(month);
        public IReadOnlyList<AuditAnchor> All() => inner.All();
        public string? Folder(string month) => inner.Folder(month);
        public IReadOnlyList<AuditLeavePoint> LeavePoints() => inner.LeavePoints();
        public void Set(AuditAnchor anchor) => Change(() => inner.Set(anchor));
        public void SetFolder(string month, string folder) => Change(() => inner.SetFolder(month, folder));
        public void SetLeavePoint(AuditLeavePoint point) => Change(() => inner.SetLeavePoint(point));
        public void RemoveLeavePoint(string month, string folder) => Change(() => inner.RemoveLeavePoint(month, folder));
    }

    // ---------------- Gegenproben: Was vorher auffiel, fällt weiter auf ----------------

    [Fact]
    public void Entfernte_Zeilen_vor_dem_Abschluss_werden_erkannt()
    {
        W(4);
        Go(B);
        var lines = File.ReadAllLines(October(A));
        File.WriteAllLines(October(A), lines.Take(2).Append(lines[^1]));
        Fails(October(A), "VIT-0021", withAnchors: false);
        // Mit dem Abschluss abgeschnitten: die Stelle, an der der Dienst ging, kennt er
        File.WriteAllLines(October(A), lines.Take(3));
        Fails(October(A), "VIT-0304");
    }

    [Fact]
    public void Entfernter_Aufenthalt_im_Ordner_wird_erkannt()
    {
        // a, b, a, b, a: Alles zwischen dem ersten Abschluss und der letzten Rückkehr entfernt – beides echte, signierte Zeilen
        W(2);
        Go(B);
        Go(A);
        Go(B);
        Go(A);
        var lines = File.ReadAllLines(October(A)).ToList();
        var closings = lines.FindIndex(l => AuditFolderChange.Target(AuditLog.Parse(l)) is not null);
        var lastOpening = lines.FindLastIndex(l => AuditFolderChange.Source(AuditLog.Parse(l)) is not null);
        File.WriteAllLines(October(A), lines.Take(closings + 1).Concat(lines.Skip(lastOpening)));
        Fails(October(A), "VIT-0021", withAnchors: false);
    }

    [Fact]
    public void Nach_der_Rueckkehr_abgeschnitten_gilt_nicht_als_verlassen()
    {
        W(2);
        Go(B);
        Go(A);
        var lines = File.ReadAllLines(October(A)).ToList();
        // Bis zum Abschluss gekürzt, als wäre der Dienst noch in b
        File.WriteAllLines(October(A), lines.Take(lines.FindIndex(l => AuditFolderChange.Target(AuditLog.Parse(l)) is not null) + 1));
        Fails(October(A), "VIT-0304");
        Fails(A, "VIT-0304");
    }

    [Fact]
    public void Gefaelschter_Wechsel_wird_erkannt()
    {
        W(2);
        Go(B);
        Go(A);
        var lines = File.ReadAllLines(October(A)).ToList();
        int i = lines.FindIndex(l => AuditFolderChange.Source(AuditLog.Parse(l)) is not null);
        var opening = AuditLog.Parse(lines[i])!;
        // Mit fremdem Schlüssel
        var foreign = MemoryKeyStore.Foreign();
        var (forged, _) = AuditFormat.SignLine(opening with { Key = foreign.PublicKey.Id, Hash = null, Sig = null }, foreign);
        File.WriteAllLines(October(A), lines.Take(i).Append(forged));
        Fails(October(A), "VIT-0302", withAnchors: false);
        // Ohne Signatur des Dienstes (Format 2, Hash kann jeder rechnen)
        var plain = opening with { V = 2, Key = null, Sig = null, Hash = null, Assurance = null, Session = null };
        var body = AuditFormat.Serialize(plain);
        File.WriteAllLines(October(A), lines.Take(i).Append(body[..^1] + $",\"Hash\":\"{AuditFormat.HashOf(body)}\"}}"));
        Fails(October(A), "VIT-0308", withAnchors: false);
        // Echter Eintrag an einer anderen Stelle: „after“ passt nicht zur Zeile davor
        File.WriteAllLines(October(A), lines.Take(i - 1).Append(lines[i]));
        Fails(October(A), "VIT-0021", withAnchors: false);
    }

    [Fact]
    public void Veraenderter_Ordner_faellt_bei_der_Rueckkehr_auf()
    {
        W(3);
        Go(B);
        // Während der Dienst in b schreibt, kürzt jemand die verlassene Datei
        File.WriteAllLines(October(A), File.ReadAllLines(October(A))[..^2]);
        Go(A);
        Assert.Contains(Read(October(A)), e => e.Detail?.StartsWith("VIT-0316", StringComparison.Ordinal) == true);
        Fails(October(A), "VIT-0021", withAnchors: false);
    }

    [Fact]
    public void Geloeschte_Datei_im_verlassenen_Ordner_faellt_bei_der_Rueckkehr_auf()
    {
        W(3);
        Go(B);
        File.Delete(October(A));
        Fails(A, "VIT-0306");
        Go(A);
        Assert.StartsWith("VIT-0316", Read(October(A))[0].Detail);
        Fails(October(A), "VIT-0309");
    }

    [Fact]
    public void Datei_des_alten_Ordners_im_neuen_wird_erkannt()
    {
        W(3);
        Go(B);
        File.Copy(October(A), October(B), overwrite: true);
        Fails(October(B), "VIT-0304");
        File.Delete(October(B));
        Fails(B, "VIT-0306");
    }

    [Fact]
    public void Abgeschnittener_Vormonat_im_selben_Ordner_wird_nach_der_Rueckkehr_erkannt()
    {
        W(3);
        Go(B);
        _now = new DateTimeOffset(2026, 11, 2, 8, 0, 0, TimeSpan.Zero);
        Go(A);
        AllOk(A, B);
        File.WriteAllLines(October(A), File.ReadAllLines(October(A))[..^1]);
        Fails(November(A), "VIT-0309", withAnchors: false);
        Fails(October(A), "VIT-0304");
    }
}
