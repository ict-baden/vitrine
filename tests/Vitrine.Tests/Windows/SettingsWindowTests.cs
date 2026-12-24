// SPDX-License-Identifier: MIT
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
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
    private sealed class Setup : IDisposable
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
            Store = new ConfigStore(new ConfigFiles(_dir.File("config.json"), _dir.File("none.json"), _dir.File("user.json"), _dir.File("none-user.json")), []);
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

    private static IEnumerable<TextBox> Boxes(DependencyObject root) => LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()
        .SelectMany(c => c is TextBox box ? [box] : Boxes(c));
}
