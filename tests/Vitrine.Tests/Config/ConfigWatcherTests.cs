// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;
using Vitrine.Core.Governance;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Config;

/// <summary>Geänderte Richtlinien und Gerätekonfiguration ohne Neustart: wann eine laufende Vitrine neu lädt und wann nicht.</summary>
public sealed class ConfigWatcherTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly ConfigFiles _files;
    private readonly FakePolicy _policy = new();
    private readonly ConfigStore _store;
    private readonly ConfigWatcher _watcher;

    public ConfigWatcherTests()
    {
        _files = new ConfigFiles(_dir.File("config.json"), _dir.File("old.json"), _dir.File("user.json"), _dir.File("old-user.json"));
        _store = new ConfigStore(_files, [_policy]) { ReadRetryDelay = TimeSpan.FromMilliseconds(1) };
        _watcher = new ConfigWatcher(_store.Fingerprint, () => _store.LoadedFingerprint, () => { });
    }

    public void Dispose()
    {
        _watcher.Dispose();
        _dir.Dispose();
    }

    private sealed class FakePolicy : IPolicySource
    {
        public Dictionary<string, List<(string Name, object Value)>> Sections { get; } = [];
        public Exception? Fails { get; set; }
        public string Name => "HKLM";

        public void Set(string section, params (string, object)[] values) => Sections[section] = [.. values];

        public IReadOnlyDictionary<string, object>? ReadSection(string section)
        {
            if (Fails is not null) throw Fails;
            // Dictionary liefert in der Reihenfolge des Einfügens, wie die Registry in der des Schreibens
            return Sections.TryGetValue(section, out var v) ? v.ToDictionary(x => x.Name, x => x.Value, StringComparer.OrdinalIgnoreCase) : null;
        }
    }

    /// <summary>Wie die App: abfragen und, wenn die Änderung feststeht, laden.</summary>
    private (ConfigWatchResult Result, IReadOnlyList<ConfigChange> Changes) Tick()
    {
        var r = _watcher.Tick();
        return (r, r == ConfigWatchResult.Changed ? _store.Reload() : []);
    }

    [Fact]
    public void Gleiche_Werte_in_anderer_Reihenfolge_sind_derselbe_Stand()
    {
        _policy.Set("Lock", ("IdleMinutes", 5), ("Hotkey", "Ctrl+Alt+K"));
        _store.Load();
        _policy.Set("Lock", ("hotkey", "Ctrl+Alt+K"), ("IdleMinutes", 5));
        Assert.Equal(_store.LoadedFingerprint, _store.Fingerprint());
        Assert.Equal(ConfigWatchResult.Unchanged, _watcher.Tick());
    }

    [Fact]
    public void Geaenderter_neuer_und_geloeschter_Wert_sind_ein_anderer_Stand()
    {
        var seen = new List<ConfigFingerprint>();
        void Look() => seen.Add(_store.Fingerprint());
        _policy.Set("Unlock", ("AllowedGroups", new[] { "LAB\\A", "LAB\\B" }));
        Look();
        _policy.Set("Unlock", ("AllowedGroups", new[] { "LAB\\A", "LAB\\C" }));
        Look();
        _policy.Set("Unlock", ("AllowedGroups", new[] { "LAB\\ALAB\\C" })); // andere Aufteilung derselben Zeichen
        Look();
        _policy.Set("Unlock", ("AllowedGroups", "LAB\\ALAB\\C")); // anderer Typ
        Look();
        _policy.Set("Unlock", ("AllowedGroups", "LAB\\ALAB\\C"), ("Allowed", 4));
        Look();
        _policy.Set("Unlock", ("AllowedGroups", "LAB\\ALAB\\C"), ("Allowed", "4"));
        Look();
        _policy.Sections.Clear();
        Look();
        File.WriteAllText(_files.Machine, "{}");
        Look();
        File.WriteAllText(_files.Machine, """{ "Lock": { "IdleMinutes": 5 } }""");
        Look();
        Assert.Equal(seen.Count, seen.Distinct().Count());
        // Alter Ort und neuer Ort sind nicht dasselbe, auch bei gleichem Inhalt (Hinweis in den Einstellungen)
        File.Move(_files.Machine, _files.LegacyMachine);
        Assert.NotEqual(seen[^1], _store.Fingerprint());
    }

    [Fact]
    public void Geaenderte_Richtlinie_gilt_nach_der_zweiten_gleichen_Abfrage_und_nur_einmal()
    {
        _policy.Set("Unlock", ("Allowed", 4), ("AllowedGroups", "LAB\\Falsch"));
        _store.Load();
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);

        _policy.Set("Unlock", ("Allowed", 4), ("AllowedGroups", "LAB\\Richtig"));
        Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
        Assert.Equal(["LAB\\Falsch"], _store.Current.Unlock.AllowedGroups);
        var (result, changes) = Tick();
        Assert.Equal(ConfigWatchResult.Changed, result);
        Assert.Equal(["LAB\\Richtig"], _store.Current.Unlock.AllowedGroups);
        var c = Assert.Single(changes);
        Assert.Equal(("Unlock.AllowedGroups", "[\"LAB\\\\Falsch\"]", "[\"LAB\\\\Richtig\"]"), (c.Path, c.Old, c.New));
        Assert.Equal("Configuration reloaded: 1 change(s)", ConfigDiff.ReloadSummary(changes));

        for (int i = 0; i < 3; i++) Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
        // Spätestens nach einer Abfrage und einer Bestätigung
        Assert.True(ConfigWatcher.Interval + ConfigWatcher.SettleTime <= TimeSpan.FromSeconds(70));
    }

    [Fact]
    public void Halb_geschriebene_Richtlinie_loest_kein_Laden_aus()
    {
        _policy.Set("Unlock", ("Allowed", 4), ("AllowedGroups", "LAB\\QA"));
        _store.Load();
        // gpupdate löscht alles und schreibt es wieder: Dazwischen dürfte sonst jeder Sitzungsbenutzer entsperren
        _policy.Sections.Clear();
        Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
        _policy.Set("Unlock", ("Allowed", 4));
        Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
        _policy.Set("Unlock", ("Allowed", 4), ("AllowedGroups", "LAB\\QA"));
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
        // Auch danach zählt der halbe Stand nicht als schon einmal gesehen
        _policy.Set("Unlock", ("Allowed", 4));
        Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
    }

    [Fact]
    public void Laufend_geaenderte_Quelle_haelt_eine_Richtlinie_nicht_auf()
    {
        File.WriteAllText(_files.Machine, """{ "Security": { "AllowUserConfig": true } }""");
        _store.Load();
        _policy.Set("Unlock", ("AllowedDomains", "LAB"));
        int n = 0;
        do File.WriteAllText(_files.User, $$"""{ "Lock": { "IdleMinutes": {{++n}} } }""");
        while (Tick().Result == ConfigWatchResult.Settling);
        Assert.Equal(ConfigWatcher.MaxSettling, n);
        Assert.Equal(["LAB"], _store.Current.Unlock.AllowedDomains);
    }

    [Fact]
    public void Lesefehler_loest_kein_Laden_aus()
    {
        File.WriteAllText(_files.Machine, """{ "Lock": { "IdleMinutes": 7 } }""");
        _policy.Set("Unlock", ("AllowedDomains", "LAB"));
        _store.Load();
        using (new FileStream(_files.Machine, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            _policy.Fails = new IOException("Schlüssel zum Löschen markiert");
            for (int i = 0; i < 3; i++) Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
            Assert.Equal(new ConfigFingerprint(null, null, ""), _store.Fingerprint());
        }
        _policy.Fails = null;
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
        Assert.Equal(7, _store.Current.Lock.IdleMinutes);
    }

    /// <summary>Jeder Benutzer darf config.json lesen und kann sie damit offen halten.</summary>
    [Fact]
    public void Offen_gehaltene_Geraetedatei_haelt_eine_neue_Richtlinie_nicht_auf()
    {
        File.WriteAllText(_files.Machine, """{ "Lock": { "IdleMinutes": 7 } }""");
        _store.Load();
        using (new FileStream(_files.Machine, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            _policy.Set("Unlock", ("AllowedDomains", "LAB"));
            Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
            Assert.Equal(["Unlock.AllowedDomains"], Tick().Changes.Select(c => c.Path));
            Assert.Equal(7, _store.Current.Lock.IdleMinutes);
            Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
        }
        // Wieder lesbar: einmal laden, ohne dass sich etwas geändert hätte
        Assert.Equal(ConfigWatchResult.Settling, Tick().Result);
        Assert.Equal((ConfigWatchResult.Changed, 0), (Tick() is var t ? t.Result : default, t.Changes.Count));
        Assert.Empty(_store.LoadErrors);
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
    }

    [Fact]
    public void Kaputte_Geraetedatei_aendert_keine_Regel_und_wird_nicht_jede_Minute_neu_geladen()
    {
        File.WriteAllText(_files.Machine, """{ "Unlock": { "Allowed": "Users", "AllowedUsers": ["LAB\\lead"] } }""");
        _store.Load();
        File.WriteAllText(_files.Machine, "{ \"Unlock\": ");
        Tick();
        var (result, changes) = Tick();
        Assert.Equal((ConfigWatchResult.Changed, 0), (result, changes.Count));
        Assert.Contains("VIT-0001", Assert.Single(_store.LoadErrors), StringComparison.Ordinal);
        Assert.Equal(["LAB\\lead"], _store.Current.Unlock.AllowedUsers);
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
    }

    [Fact]
    public void Andere_Schreibweise_derselben_Datei_ist_keine_Aenderung()
    {
        File.WriteAllText(_files.Machine, """{ "Lock": { "IdleMinutes": 7 } }""");
        _store.Load();
        File.WriteAllText(_files.Machine, """{ "lock": { "idleMinutes": 7, }, /* Kommentar */ }""");
        Tick();
        var (result, changes) = Tick();
        Assert.Equal((ConfigWatchResult.Changed, 0), (result, changes.Count));
    }

    [Fact]
    public void Eigenes_Speichern_laedt_nicht_ein_zweites_Mal()
    {
        _store.Load();
        _store.Save(new VitrineConfig { Lock = { IdleMinutes = 5 } });
        Assert.Equal(ConfigWatchResult.Unchanged, _watcher.Tick());
    }

    [Fact]
    public void Benutzerdatei_zaehlt_nur_wenn_sie_erlaubt_ist()
    {
        _store.Load();
        File.WriteAllText(_files.User, """{ "Lock": { "IdleMinutes": 3 } }""");
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
        _policy.Set("Security", ("AllowUserConfig", 1));
        Tick();
        Assert.Equal(["Lock.IdleMinutes", "Security.AllowUserConfig"], Tick().Changes.Select(c => c.Path));
        File.WriteAllText(_files.User, """{ "Lock": { "IdleMinutes": 4 } }""");
        Tick();
        Assert.Equal(["Lock.IdleMinutes"], Tick().Changes.Select(c => c.Path));
        Assert.Equal(ConfigWatchResult.Unchanged, Tick().Result);
    }

    /// <summary>Mit Zeitgeber: liest nie auf dem aufrufenden Thread, meldet weiter, bis geladen ist, und übersteht Fehler.</summary>
    [Fact]
    public async Task Zeitgeber_fragt_im_Hintergrund_bis_geladen_ist()
    {
        var loaded = new ConfigFingerprint("a", "a", "");
        var now = loaded;
        int reads = 0, calls = 0;
        bool background = true;
        var done = new TaskCompletionSource();
        using var watcher = new ConfigWatcher(
            () =>
            {
                Interlocked.Increment(ref reads);
                background &= Thread.CurrentThread.IsThreadPoolThread;
                return Volatile.Read(ref now);
            },
            () => loaded,
            () =>
            {
                if (Interlocked.Increment(ref calls) == 1) throw new InvalidOperationException("noch nicht möglich");
                done.TrySetResult();
            }) { PollInterval = TimeSpan.FromMilliseconds(5), PollSettleTime = TimeSpan.FromMilliseconds(5) };
        watcher.Start();
        while (Volatile.Read(ref reads) < 3) await Task.Delay(5);
        Assert.Equal(0, Volatile.Read(ref calls));
        Volatile.Write(ref now, new ConfigFingerprint("b", "a", ""));
        await done.Task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(background);
    }

    [Fact]
    public void Ungespeicherte_Aenderungen_bleiben_auf_dem_neuen_Stand()
    {
        var saved = new VitrineConfig { Lock = { IdleMinutes = 5 }, Unlock = { AllowedGroups = ["LAB\\A"] } };
        var edit = new VitrineConfig { Lock = { IdleMinutes = 5 }, Unlock = { AllowedGroups = ["LAB\\A", "LAB\\B"] }, Appearance = { DimPercent = 40, Message = "Neu" } };
        // Inzwischen in einer anderen Sitzung gespeichert
        var current = new VitrineConfig
        {
            Lock = { IdleMinutes = 9 }, Unlock = { AllowedGroups = ["LAB\\C"], PinHash = "x" }, Appearance = { DimPercent = 20, LogoPath = "logo.png" },
        };
        var result = ConfigDiff.Rebase(saved, edit, current);
        Assert.Equal(["LAB\\A", "LAB\\B"], result.Unlock.AllowedGroups);
        Assert.Equal((40, "Neu"), (result.Appearance.DimPercent, result.Appearance.Message));
        Assert.Equal((9, "x", "logo.png"), (result.Lock.IdleMinutes, result.Unlock.PinHash, result.Appearance.LogoPath));
        Assert.Empty(ConfigDiff.Compute(current, ConfigDiff.Rebase(saved, saved, current)));
        // Ein gelöschter Wert ist auch eine Änderung
        saved.Appearance.Message = current.Appearance.Message = "Alt";
        edit.Appearance.Message = null;
        Assert.Null(ConfigDiff.Rebase(saved, edit, current).Appearance.Message);
    }
}
