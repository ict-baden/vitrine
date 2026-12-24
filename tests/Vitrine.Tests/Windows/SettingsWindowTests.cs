// SPDX-License-Identifier: MIT
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Vitrine.Abstractions;
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Core.Governance;
using Vitrine.Services.Auth;
using Vitrine.Services.Lock;
using Vitrine.Tests.TestSupport;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>
/// Einstellungen schließen und Sprache wechseln, ohne ungespeicherte Änderungen zu verlieren. Echtes Fenster, aber nicht gezeigt,
/// mit Konfiguration und Protokoll in einem Temp-Ordner (wie die Bildschirmfotos): keine Hooks, keine Sperre.
/// </summary>
[Collection(WpfCollection.Name)]
public sealed class SettingsWindowTests
{
    private sealed class Setup : IDisposable, IPolicySource
    {
        private readonly TempDir _dir = new();
        private readonly LockController _lock;
        private readonly TriggerService _triggers;
        private readonly SessionInfo _session = SessionInfo.Demo("Lab operator");
        private readonly AuditLog _audit;
        private readonly AuthRegistry _auth;

        public ConfigStore Store { get; }

        public Setup()
        {
            WpfHost.UseAppResources();
            Store = new ConfigStore(new ConfigFiles(_dir.File("config.json"), _dir.File("none.json"), _dir.File("user.json"), _dir.File("none-user.json")), [this]);
            var cfg = new VitrineConfig();
            cfg.Audit.Directory = _dir.File("logs");
            cfg.Audit.EventLog = false;
            cfg.Lock.Schedule = [new ScheduleEntry { Time = "18:00", Days = [DayOfWeek.Monday, DayOfWeek.Tuesday] }];
            Store.Save(cfg);
            _audit = new AuditLog(Store.Current.Audit, _session.UserName);
            _auth = new AuthRegistry(_session, Store);
            _lock = new LockController(Store, _session, _auth, _audit, Dispatcher.CurrentDispatcher);
            _triggers = new TriggerService(_lock, Store, active: false);
        }

        /// <summary>Die Frage nach Änderungen beantwortet <paramref name="answer"/>; ohne Angabe bliebe das Fenster offen, es darf also keine kommen.</summary>
        public SettingsWindow Open(UnsavedChoice answer = UnsavedChoice.Cancel, SettingsAccess access = SettingsAccess.Full, SettingsDraft? draft = null)
        {
            var w = new SettingsWindow(Store, _session, _lock, _auth, _audit, _triggers, () => { }, () => { }, access, null, draft);
            w.AskUnsaved = () => answer;
            w.Closed += (_, _) => Closed++;
            return w;
        }

        public int Closed { get; private set; }

        public LockController Lock => _lock;
        public TriggerService Triggers => _triggers;
        public SessionInfo Session => _session;

        // Richtlinien (Attrappe): Pfad wie „Lock.IdleMinutes“ → Wert
        public Dictionary<string, object> Policy { get; } = [];
        public string Name => "HKLM";
        public IReadOnlyDictionary<string, object> ReadSection(string section) =>
            Policy.Where(p => p.Key.StartsWith(section + ".", StringComparison.Ordinal)).ToDictionary(p => p.Key[(section.Length + 1)..], p => p.Value);

        /// <summary>Gerätekonfiguration, die jemand anderes schreibt (andere Sitzung, Softwareverteilung).</summary>
        public void WriteDevice(Action<VitrineConfig> change)
        {
            var cfg = ConfigStore.Validate(File.ReadAllText(Store.MachineFile));
            change(cfg);
            File.WriteAllText(Store.MachineFile, System.Text.Json.JsonSerializer.Serialize(cfg, ConfigStore.Json));
        }

        /// <summary>Wie die App nach einer Meldung des ConfigWatcher.</summary>
        public async Task ReloadAsync(SettingsWindow? w = null)
        {
            _lock.ReloadConfig();
            await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
            w?.ConfigReloaded();
        }

        public List<AuditEntry> Log() => _audit.CurrentFile() is { } file ? File.ReadLines(file).Select(l => AuditLog.Parse(l)!).ToList() : [];

        /// <summary>
        /// Den LockController nicht freigeben: Er räumt dabei Win+L und die Strg+Alt+Entf-Werte des angemeldeten Benutzers auf – auch
        /// die einer Vitrine, die auf diesem Rechner gerade läuft.
        /// </summary>
        public void Dispose()
        {
            _triggers.Dispose();
            _dir.Dispose();
        }
    }

    private static VitrineConfig Edit(SettingsWindow w) => (VitrineConfig)w.DataContext;

    /// <summary>Wie das Kreuz in der Titelleiste, mit allem, was das Fenster danach noch erledigt.</summary>
    private static async Task CloseAsync(SettingsWindow w)
    {
        w.Close();
        await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
    }

    [Fact]
    public Task Ohne_Aenderung_schliesst_das_Fenster_ohne_Frage() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        await CloseAsync(setup.Open());
        Assert.Equal(1, setup.Closed);
    });

    [Fact]
    public Task Abbrechen_laesst_Fenster_und_Aenderung_stehen() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Cancel);
        Edit(w).Lock.IdleMinutes = 17;
        await CloseAsync(w);
        Assert.Equal(0, setup.Closed);
        Assert.Equal(17, Edit(w).Lock.IdleMinutes);
        w.CloseNow(); // ohne Frage, z. B. weil jemand anderes entsperrt hat
        Assert.Equal(1, setup.Closed);
        Assert.Equal(0, setup.Store.Editable.Lock.IdleMinutes);
    });

    [Fact]
    public Task Verwerfen_schliesst_ohne_zu_speichern() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Discard);
        Edit(w).Lock.IdleMinutes = 17;
        await CloseAsync(w);
        Assert.Equal(1, setup.Closed);
        Assert.Equal(0, setup.Store.Editable.Lock.IdleMinutes);
    });

    [Fact]
    public Task Speichern_schreibt_und_schliesst_erst_danach() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Save);
        Edit(w).Lock.IdleMinutes = 17;
        Assert.True(await w.TryCloseAsync());
        Assert.Equal(1, setup.Closed);
        Assert.Equal(17, setup.Store.Editable.Lock.IdleMinutes);
    });

    [Fact]
    public Task Laesst_sich_nicht_speichern_bleibt_das_Fenster_offen() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Save);
        w.ScheduleBox.Text = "18:00@Mo-Fx"; // unbekannter Tag
        Assert.False(await w.TryCloseAsync());
        Assert.Equal(0, setup.Closed);
        Assert.Equal("18:00@Mo-Fx", w.ScheduleBox.Text);
        w.CloseNow();
    });

    [Fact]
    public Task Text_im_Feld_mit_dem_Fokus_zaehlt_als_Aenderung() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Save);
        var box = Boxes(w).Single(b => BindingOperations.GetBinding(b, TextBox.TextProperty)?.Path.Path == "Appearance.Message");
        await Dispatcher.Yield(DispatcherPriority.ApplicationIdle); // Bindungen
        FocusManager.SetFocusedElement(w, box);
        box.Text = "Messung läuft";
        await CloseAsync(w);
        Assert.Equal(1, setup.Closed);
        Assert.Equal("Messung läuft", setup.Store.Editable.Appearance.Message);
    });

    [Fact]
    public Task Pruefer_werden_nicht_gefragt() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(access: SettingsAccess.AuditOnly);
        Edit(w).Lock.IdleMinutes = 17;
        await CloseAsync(w);
        Assert.Equal(1, setup.Closed);
    });

    [Fact]
    public Task Sprachwechsel_nimmt_Aenderungen_und_Seite_mit() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        SettingsWindow old;
        using (new UiCulture("fr"))
        {
            old = setup.Open();
            Assert.Equal("18:00@lun,mar", old.ScheduleBox.Text);
            old.ShowPage("security");
            Edit(old).Lock.IdleMinutes = 17;
            old.ScheduleBox.Text = "07:30@mer";
        }
        using var _ = new UiCulture("en");
        var draft = old.TakeDraft();
        old.CloseNow();

        var w = setup.Open(UnsavedChoice.Save, draft: draft);
        Assert.Equal(17, Edit(w).Lock.IdleMinutes);
        Assert.Equal("07:30@Wed", w.ScheduleBox.Text);
        Assert.True(w.NavSecurity.IsChecked);
        // Immer noch ungespeichert: Schließen fragt, und „Speichern“ schreibt beides
        await CloseAsync(w);
        Assert.Equal(2, setup.Closed);
        Assert.Equal(17, setup.Store.Editable.Lock.IdleMinutes);
        Assert.Equal("07:30", setup.Store.Editable.Lock.Schedule.Single().Time);
    });

    [Fact]
    public Task Sprachwechsel_ohne_Aenderung_macht_keine_daraus() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        SettingsWindow old;
        using (new UiCulture("de")) old = setup.Open();
        using var _ = new UiCulture("fr");
        var draft = old.TakeDraft();
        // Auch das alte Fenster ist unverändert, obwohl „18:00@Mo,Di“ jetzt „lun,mar“ hieße
        await CloseAsync(old);
        Assert.Equal(1, setup.Closed);
        await CloseAsync(setup.Open(draft: draft));
        Assert.Equal(2, setup.Closed);
    });

    [Fact]
    public Task Unlesbarer_Zeitplan_bleibt_beim_Sprachwechsel_als_Text_stehen() => WpfHost.RunAsync(() =>
    {
        using var setup = new Setup();
        var old = setup.Open();
        old.ScheduleBox.Text = "18:00@Mo-Fx";
        var draft = old.TakeDraft();
        old.CloseNow();
        var w = setup.Open(draft: draft);
        Assert.Equal("18:00@Mo-Fx", w.ScheduleBox.Text);
        w.CloseNow();
        return Task.CompletedTask;
    });

    /// <summary>
    /// Entsperrt jemand anderes, während die Frage offen ist, muss mit dem Fenster auch sie zugehen – und der Aufruf enden. Hierfür
    /// sind Fenster und Dialog kurz da, außerhalb des Bildschirms.
    /// </summary>
    [Fact]
    public async Task Fenster_und_offene_Frage_schliessen_zusammen()
    {
        var test = WpfHost.RunAsync(async () =>
        {
            using var setup = new Setup();
            var w = setup.Open();
            w.AskUnsaved = () => UnsavedDialog.Ask(w);
            w.ShowActivated = w.ShowInTaskbar = false;
            w.WindowStartupLocation = WindowStartupLocation.Manual;
            w.Left = w.Top = -32000;
            w.Show();
            Edit(w).Lock.IdleMinutes = 17;
            var poll = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            poll.Tick += (_, _) =>
            {
                if (w.OwnedWindows.Count == 0) return;
                poll.Stop();
                w.CloseNow();
            };
            poll.Start();
            Assert.False(await w.TryCloseAsync());
            Assert.Equal(1, setup.Closed);
            Assert.Equal(0, setup.Store.Editable.Lock.IdleMinutes);
        });
        Assert.Same(test, await Task.WhenAny(test, Task.Delay(TimeSpan.FromSeconds(60))));
        await test;
    }

    [Fact]
    public Task Neue_Richtlinie_laesst_ungespeicherte_Aenderungen_stehen() => WpfHost.RunAsync(async () =>
    {
        using var _ = new UiCulture("en");
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Discard);
        var edit = Edit(w);
        edit.Lock.IdleMinutes = 17;
        w.ScheduleBox.Text = "18:00@Mo-Fx"; // noch nicht fertig getippt
        setup.Policy["Security.ExitRequiresAdmin"] = 0;
        await setup.ReloadAsync(w);

        Assert.False(setup.Store.Current.Security.ExitRequiresAdmin);
        Assert.Same(edit, Edit(w)); // Felder nicht angefasst
        Assert.Equal(17, edit.Lock.IdleMinutes);
        Assert.Equal("18:00@Mo-Fx", w.ScheduleBox.Text);
        Assert.True(Card(w, "Security.ExitRequiresAdmin").IsManaged);
        Assert.False(Card(w, "Lock.IdleMinutes").IsManaged);
        Assert.StartsWith("Policies or device configuration changed.", w.FooterText.Text, StringComparison.Ordinal);
        Assert.True(w.MustAsk);
        // Richtlinie wieder weg
        setup.Policy.Clear();
        await setup.ReloadAsync(w);
        Assert.False(Card(w, "Security.ExitRequiresAdmin").IsManaged);
        w.CloseNow();
    });

    [Fact]
    public Task Fremde_Aenderung_kommt_dazu_und_wird_beim_Speichern_nicht_zurueckgenommen() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Save);
        Edit(w).Lock.IdleMinutes = 17;
        w.ScheduleBox.Text = "07:30";
        setup.WriteDevice(c => { c.Unlock.AllowedGroups = ["LAB\\QA"]; c.Lock.IdleMinutes = 3; });
        await setup.ReloadAsync(w);
        Assert.Equal(["LAB\\QA"], Edit(w).Unlock.AllowedGroups);
        Assert.Equal(17, Edit(w).Lock.IdleMinutes); // beide geändert: die eigene steht noch da
        Assert.Equal("07:30", w.ScheduleBox.Text);

        // Noch eine, die beim Speichern noch niemand bemerkt hat
        setup.WriteDevice(c => c.Appearance.Message = "Messung läuft");
        Assert.True(await w.TryCloseAsync());
        var saved = setup.Store.Editable;
        Assert.Equal((17, "07:30", "Messung läuft"), (saved.Lock.IdleMinutes, saved.Lock.Schedule.Single().Time, saved.Appearance.Message));
        Assert.Equal(["LAB\\QA"], saved.Unlock.AllowedGroups);

        // Protokoll: zwei Übernahmen ohne Person, danach nur die eigenen Änderungen mit Person
        var log = setup.Log().Where(e => e.Event == AuditEventType.ConfigChanged).ToList();
        Assert.Equal(["Configuration reloaded: 2 change(s)", "Configuration reloaded: 1 change(s)", "Settings saved: 2 change(s)"], log.Select(e => e.Detail));
        Assert.Equal([true, true, false], log.Select(e => e.Actor is null));
        Assert.Equal("3 -> 17", log[2].Data!["Lock.IdleMinutes"]);
        Assert.Equal("(not set) -> Messung läuft", log[1].Data!["Appearance.Message"]);
    });

    [Fact]
    public Task Ohne_eigene_Aenderung_zeigen_die_Einstellungen_den_neuen_Stand() => WpfHost.RunAsync(async () =>
    {
        using var _ = new UiCulture("en");
        using var setup = new Setup();
        var w = setup.Open(); // Abbrechen: Eine Frage ließe das Fenster offen
        setup.WriteDevice(c => c.Lock.IdleMinutes = 3);
        await setup.ReloadAsync(w);
        Assert.Equal(3, Edit(w).Lock.IdleMinutes);
        Assert.Equal("Changed policies or device configuration applied", w.FooterText.Text);
        await CloseAsync(w);
        Assert.Equal(1, setup.Closed);
    });

    [Fact]
    public Task Jede_Aenderung_steht_genau_einmal_im_Protokoll() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var before = setup.Log().Count;
        await setup.ReloadAsync();
        Assert.Equal(before, setup.Log().Count);

        setup.Policy["Unlock.PinHash"] = "pbkdf2-sha256$600000$c2FsdA==$aGFzaA==";
        await setup.ReloadAsync();
        await setup.ReloadAsync();
        var e = Assert.Single(setup.Log().Skip(before));
        Assert.Equal((AuditEventType.ConfigChanged, null, "Configuration reloaded: 1 change(s)"), (e.Event, e.Actor, e.Detail));
        Assert.Equal("(not set) -> (hidden)", e.Data!["Unlock.PinHash"]);

        // Auch das Aus- und Einschalten des Protokolls selbst
        setup.Policy["Audit.Enabled"] = 0;
        await setup.ReloadAsync();
        setup.Policy["Lock.IdleMinutes"] = 5;
        await setup.ReloadAsync();
        setup.Policy["Audit.Enabled"] = 1;
        await setup.ReloadAsync();
        Assert.Equal(["true -> false", "false -> true"], setup.Log().Skip(before + 1).Select(x => x.Data!["Audit.Enabled"]));
    });

    private static AuthOutcome Person(string user, bool administrator) =>
        new() { Success = true, UserName = user, UserId = "S-1-5-21-1-2-3-1001", IsAdministrator = administrator, Details = new Dictionary<string, string> { ["method"] = "windows" } };

    [Fact]
    public Task Entsperrt_jemand_ohne_die_Rolle_schliessen_sich_die_Einstellungen_ohne_Frage() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open();
        bool asked = false;
        w.AskUnsaved = () => { asked = true; return UnsavedChoice.Cancel; };
        Edit(w).Lock.IdleMinutes = 17;
        setup.Lock.ReportPerson(setup.Session.AsOutcome()); // dieselbe Person wie beim Öffnen
        Assert.Equal(0, setup.Closed);

        setup.Lock.ReportPerson(Person("LAB\\visitor", administrator: false));
        await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
        Assert.Equal((1, false), (setup.Closed, asked));
        Assert.Equal(0, setup.Store.Editable.Lock.IdleMinutes);
    });

    [Fact]
    public Task Entsperrt_jemand_mit_der_Rolle_steht_er_ab_dann_im_Protokoll() => WpfHost.RunAsync(async () =>
    {
        using var setup = new Setup();
        var w = setup.Open(UnsavedChoice.Save);
        Edit(w).Lock.IdleMinutes = 17;
        setup.Lock.ReportPerson(Person("LAB\\supervisor", administrator: true));
        Assert.Equal(0, setup.Closed);
        Assert.Equal(17, Edit(w).Lock.IdleMinutes);
        Assert.True(await w.TryCloseAsync());
        var saved = setup.Log().Single(e => e.Event == AuditEventType.ConfigChanged);
        Assert.Equal(("LAB\\supervisor", "windows", "0 -> 17"), (saved.Actor, saved.Method, saved.Data!["Lock.IdleMinutes"]));
    });

    /// <summary>
    /// Prüfung vom 2026-12-24: Windows fragt nur vor dem Ersetzen der gewählten HTML-Datei. Die CSV daneben, vielleicht schon vom Prüfer
    /// bearbeitet, war ohne Frage weg.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Berichte_ersetzen_eine_vorhandene_CSV_nur_nach_Rueckfrage(bool logReport) => WpfHost.RunAsync(() =>
    {
        using var setup = new Setup();
        using var dir = new TempDir();
        File.WriteAllText(dir.File("r.csv"), "bearbeitet");
        var w = setup.Open();
        var (suggested, asked) = (new List<string>(), new List<string>());
        w.AskLogReport = () => (new(new(2026, 11, 1), new(2026, 11, 30)), AuditReportEvents.All);
        w.AskReportFile = s => { suggested.Add(s); return suggested.Count == 1 ? dir.File("r.html") : null; };
        w.AskReplaceCsv = csv => { asked.Add(csv); return false; };
        (logReport ? w.LogReportButton : w.ReportButton).RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

        Assert.Equal(["r.csv"], asked);
        Assert.StartsWith(logReport ? "vitrine-audit-LAB-PC-07-2026-11-01-2026-11-30.html" : "vitrine-authorizations-LAB-PC-07-", suggested[0], StringComparison.Ordinal);
        Assert.Equal([dir.File("r.html")], suggested.Skip(1)); // „Nein“: zurück zur Auswahl, dann abgebrochen
        Assert.Equal("bearbeitet", File.ReadAllText(dir.File("r.csv")));
        Assert.Single(Directory.GetFiles(dir.Path));
        w.CloseNow();
        return Task.CompletedTask;
    });

    [Fact]
    public Task Frage_vor_dem_Ersetzen_der_CSV_nur_wenn_Windows_sie_nicht_schon_stellt() => WpfHost.RunAsync(() =>
    {
        using var setup = new Setup();
        using var dir = new TempDir();
        var w = setup.Open();
        var (chosen, asked) = ("", 0);
        w.AskReportFile = _ => chosen;
        w.AskReplaceCsv = _ => { asked++; return true; };
        string? Choose(string file) { chosen = dir.File(file); return Path.GetFileName(w.ChooseReportFile("Vorschlag.html")); }

        File.WriteAllText(dir.File("r.html"), "");
        Assert.Equal("r.html", Choose("r.html"));
        File.WriteAllText(dir.File("r.csv"), "");
        Assert.Equal("r.CSV", Choose("r.CSV")); // selbst gewählt: Windows hat gefragt
        Assert.Equal(0, asked);
        Assert.Equal("r.html", Choose("r.html"));
        Assert.Equal(1, asked);
        w.CloseNow();
        return Task.CompletedTask;
    });

    [Fact]
    public Task Unlesbares_Tastenkuerzel_steht_in_der_Uebersicht() => WpfHost.RunAsync("en", async () =>
    {
        const string problem = "Shortcut: “Ctrl-Alt-L” cannot be read and is ignored. (VIT-0015)";
        using var setup = new Setup();
        var w = setup.Open();
        Assert.Null(setup.Triggers.HotkeyError);
        Assert.DoesNotContain(problem, Texts(w.Notices));

        setup.Policy["Lock.Hotkey"] = "Ctrl-Alt-L";
        await setup.ReloadAsync(w);
        Assert.Equal(problem, setup.Triggers.HotkeyError);
        Assert.Contains(problem, Texts(w.Notices));
        using (var atStart = new TriggerService(setup.Lock, setup.Store, active: false)) Assert.Equal(problem, atStart.HotkeyError);

        setup.Policy.Clear();
        await setup.ReloadAsync(w);
        Assert.Null(setup.Triggers.HotkeyError);
        w.CloseNow();
    });

    /// <summary>Der Hinweis auf geänderte Richtlinien ist die längste feste Meldung; sie verschwand unter den Schaltflächen.</summary>
    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    [InlineData("es")]
    [InlineData("fr")]
    [InlineData("zh-Hans")]
    public Task Meldung_der_Fussleiste_ist_ganz_zu_lesen(string language) => WpfHost.RunAsync(language, async () =>
    {
        using var setup = new Setup();
        var w = setup.Open();
        w.ShowActivated = w.ShowInTaskbar = false;
        w.WindowStartupLocation = WindowStartupLocation.Manual;
        w.Left = w.Top = -32000;
        (w.Width, w.Height) = (w.MinWidth, w.MinHeight);
        w.Show();
        Edit(w).Lock.IdleMinutes = 17;
        setup.Policy["Security.ExitRequiresAdmin"] = 0;
        await setup.ReloadAsync(w);
        await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
        Assert.Equal(Loc.T("Footer_ConfigReloadedUnsaved"), w.FooterText.Text);
        // Alle 600 ms schreibt auch der Zeitgeber des Fensters die Meldung neu; auf einem langsamen Rechner war er schon hier dran
        w.FooterText.Text = "";
        for (int i = 0; i < 200 && w.FooterText.Text.Length == 0; i++) await Task.Delay(50);
        await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
        Assert.Equal(Loc.T("Footer_ConfigReloadedUnsaved"), w.FooterText.Text);
        var text = w.FooterText.TransformToAncestor(w).TransformBounds(new Rect(w.FooterText.RenderSize));
        var button = w.DiscardButton.TransformToAncestor(w).TransformBounds(new Rect(w.DiscardButton.RenderSize));
        Assert.True(text.Right <= button.Left, $"{text} {button}");
        Assert.InRange(text.Bottom, 1, w.ActualHeight);
        w.CloseNow();
    });

    [Fact]
    public Task Pruefer_stellt_auf_keiner_sichtbaren_Seite_etwas_ein() => WpfHost.RunAsync(() =>
    {
        // Prüfung vom 2026-12-24: Die Seite „Sicherheitsschlüssel“ blieb für Prüfer sichtbar (Liste, VIT-0427), ihre Felder aber
        // bedienbar; gespeichert wurde nichts davon
        using var setup = new Setup();
        var w = setup.Open(access: SettingsAccess.AuditOnly);
        w.ShowActivated = w.ShowInTaskbar = false;
        w.WindowStartupLocation = WindowStartupLocation.Manual;
        w.Left = w.Top = -32000;
        w.Show(); // erst beim Laden gilt der Zugriff
        var visible = new (RadioButton Nav, StackPanel Page)[]
        {
            (w.NavHome, w.PageHome), (w.NavLock, w.PageLock), (w.NavUnlock, w.PageUnlock), (w.NavLook, w.PageLook), (w.NavSecurity, w.PageSecurity),
            (w.NavRoles, w.PageRoles), (w.NavKeys, w.PageKeys), (w.NavEntra, w.PageEntra), (w.NavAudit, w.PageAudit),
            (w.NavIntegration, w.PageIntegration), (w.NavInfo, w.PageInfo),
        }.Where(p => p.Nav.Visibility == Visibility.Visible).ToList();
        Assert.Equal([w.NavKeys, w.NavAudit, w.NavInfo], visible.Select(p => p.Nav));
        var open = visible.SelectMany(p => Cards(p.Page)).Where(c => c.PolicyPath is not null && c.IsEnabled).Select(c => c.PolicyPath).ToList();
        Assert.True(open.Count == 0, string.Join(", ", open));
        w.CloseNow();
        return Task.CompletedTask;
    });

    [Fact]
    public void Seiten_der_Doku_sind_die_des_Fensters() =>
        Assert.Equal(SettingsWindow.Pages, Infrastructure.RepositoryTests.SettingsPagesInDocs());

    private static SettingCard Card(DependencyObject root, string path) => Cards(root).Single(c => c.PolicyPath == path);

    private static IEnumerable<SettingCard> Cards(DependencyObject root) => LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()
        .SelectMany(c => (c is SettingCard card ? new[] { card } : []).Concat(Cards(c)));

    private static IEnumerable<string> Texts(DependencyObject root) => LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()
        .SelectMany(c => c is TextBlock text ? [text.Text] : Texts(c));

    private static IEnumerable<TextBox> Boxes(DependencyObject root) => LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()
        .SelectMany(c => c is TextBox box ? [box] : Boxes(c));
}
