// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Vitrine.Abstractions;
using Vitrine.Core.Audit;
using Vitrine.Core.Auth;
using Vitrine.Services.Auth;
using Vitrine.Core.Config;
using Vitrine.Core.Governance;
using Vitrine.Core.About;
using Vitrine.Core.Localization;
using Vitrine.Core.Lock;
using Vitrine.Core.Fido;
using System.Globalization;
using Vitrine.Services.Lock;
using Vitrine.UI.Theme;

namespace Vitrine.UI;

/// <summary>Was die Person in den Einstellungen darf (Rollen, Roles.*).</summary>
public enum SettingsAccess
{
    /// <summary>Alles ansehen und ändern (Einstellungs-Administrator).</summary>
    Full,
    /// <summary>Nur Protokoll und Berechtigungsbericht, nichts ändern (Prüfer).</summary>
    AuditOnly,
}

/// <summary>Antwort auf die Frage nach ungespeicherten Änderungen.</summary>
internal enum UnsavedChoice { Cancel, Save, Discard }

/// <summary>Stand offener Einstellungen, den ein neues Fenster nach einem Sprachwechsel übernimmt (<see cref="SettingsWindow.TakeDraft"/>).</summary>
/// <param name="SavedJson">Gespeicherter Stand, gegen den Änderungen zählen.</param>
/// <param name="UnreadableSchedule">Text im Feld „Zeitplan“, wenn er sich nicht lesen lässt; sonst null (steht in <paramref name="Edit"/>).</param>
/// <param name="Operator">Wer die Einstellungen geöffnet oder übernommen hat.</param>
public sealed record SettingsDraft(VitrineConfig Edit, string SavedJson, string? UnreadableSchedule, string Page, SettingsAccess Access, AuthOutcome? Operator);

public partial class SettingsWindow : Window, IThemedWindow
{
    private static readonly string[] Accents = { "", "#5B8CFF", "#8B5CF6", "#0EA5E9", "#14B8A6", "#22C55E", "#F59E0B", "#EF4444", "#EC4899" };

    private readonly ConfigStore _store;
    private readonly SessionInfo _session;
    private readonly LockController _lock;
    private readonly AuthRegistry _auth;
    private readonly AuditLog _audit;
    private readonly TriggerService _triggers;
    private readonly DispatcherTimer _dirtyTimer;
    private readonly Action _openAbout;
    private readonly Action _afterReload;
    private VitrineConfig _edit = new();
    private string _savedJson = "";
    private readonly SettingsAccess _access;
    private AuthOutcome? _operator;
    private readonly CancellationTokenSource _closed = new();
    private readonly FidoAdministration _fido;
    // Sprache dieses Fensters. Nach einem Wechsel gilt für neue Texte schon die andere, hier steht der Zeitplan noch in dieser
    private readonly CultureInfo _culture = CultureInfo.CurrentCulture;
    private readonly string _language = CultureInfo.CurrentUICulture.Name;
    private bool _closeNow;
    private bool _asking;

    /// <summary>
    /// Pfade für die Anzeige. Der Screenshot-Modus setzt hier die Standardorte statt seiner Temp-Ordner ein, damit auf den
    /// Bildern keine Pfade des Build-Rechners stehen.
    /// </summary>
    internal static Func<string, string> DisplayPath { get; set; } = p => p;

    public SettingsWindow(ConfigStore store, SessionInfo session, LockController lockController, AuthRegistry auth,
        AuditLog audit, TriggerService triggers, Action openAbout, Action afterReload,
        SettingsAccess access = SettingsAccess.Full, AuthOutcome? operatorWho = null, SettingsDraft? draft = null)
    {
        InitializeComponent();
        _access = access;
        // Wer die Einstellungen geöffnet hat (Bestätigung oder Benutzer der Sitzung) – steht als Person im Protokoll
        _operator = operatorWho;
        _store = store;
        _session = session;
        _lock = lockController;
        _auth = auth;
        _audit = audit;
        _triggers = triggers;
        _openAbout = openAbout;
        _afterReload = afterReload;
        _fido = new FidoAdministration(lockController);

        NavInitials.Text = session.Initials;
        NavUser.Text = session.DisplayName;
        NavMachine.Text = $"{session.MachineName} · {session.UserName}";
        VersionText.Text = Loc.F("Info_Version", AppInfo.Version);
        InfoConfigPath.Description = DisplayPath(_store.MachineFile);
        PipeNameText.Text = $@"\\.\pipe\{AppPaths.PipeName(session.SessionId)}";
        // Beispiel mit Bereich („Mo-Fr“); einzelne Tage mit Komma gehen ebenso
        ScheduleCard.Description = Loc.F("Lock_Schedule_Desc",
            $"{Schedule.DayName(DayOfWeek.Monday, CultureInfo.CurrentCulture)}-{Schedule.DayName(DayOfWeek.Friday, CultureInfo.CurrentCulture)}");

        TriggerCombo.ItemsSource = new[]
        {
            new Choice(UnlockTrigger.AnyInput, Loc.T("Unlock_TriggerAny")),
            new Choice(UnlockTrigger.KeyOnly, Loc.T("Unlock_TriggerKey")),
            new Choice(UnlockTrigger.HotkeyOnly, Loc.T("Unlock_TriggerHotkey")),
        };
        KeysStoreCombo.ItemsSource = new[]
        {
            new Choice(FidoStoreKind.Local, Loc.T("Keys_StoreLocalOption")),
            new Choice(FidoStoreKind.ActiveDirectory, Loc.T("Keys_StoreDirectoryOption")),
        };
        LockModeCombo.ItemsSource = new[]
        {
            new Choice(LockMode.Overlay, Loc.T("Lock_ModeOverlay")),
            new Choice(LockMode.Desktop, Loc.T("Lock_ModeDesktop")),
        };
        FailureCombo.ItemsSource = new[]
        {
            new Choice(FailureAction.None, Loc.T("Sec_ActionNone")),
            new Choice(FailureAction.LockWorkstation, Loc.T("Sec_ActionLock")),
            new Choice(FailureAction.LogOff, Loc.T("Sec_ActionLogOff")),
            new Choice(FailureAction.Shutdown, Loc.T("Sec_ActionShutdown")),
        };
        LanguageCombo.ItemsSource = new[] { new Choice("", Loc.T("Look_LanguageSystem")) }
            .Concat(UiLanguage.Supported.Select(c => new Choice(c, UiLanguage.ChoiceName(c, Loc.T("Language_MachineTranslated")))))
            .ToArray();

        BuildAccentSwatches();
        LoadFromStore();
        if (draft is not null) Restore(draft);
        AskUnsaved = () => UnsavedDialog.Ask(this);
        AskLogReport = () => AuditReportDialog.Ask(this);
        AskReportFile = suggestion =>
        {
            var dlg = new SaveFileDialog
            {
                Filter = Loc.T("Audit_ReportFilter"),
                InitialDirectory = System.IO.Path.GetDirectoryName(suggestion),
                FileName = System.IO.Path.GetFileName(suggestion),
            };
            return dlg.ShowDialog(this) == true ? dlg.FileName : null;
        };
        AskReplaceCsv = csv => MessageBox.Show(this, Loc.F("Report_ReplaceCsv", csv), AppInfo.Name, MessageBoxButton.YesNo, MessageBoxImage.Warning,
            MessageBoxResult.No) == MessageBoxResult.Yes;

        _dirtyTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _dirtyTimer.Tick += (_, _) => UpdateFooter();
        _dirtyTimer.Start();

        SourceInitialized += (_, _) => ThemeManager.ApplyWindowChrome(this);
        Loaded += (_, _) => { MarkManaged(); RefreshLog(); ApplyAccess(); };
        Closing += OnClosing;
        Closed += (_, _) => _dirtyTimer.Stop();
        _lock.StatusChanged += OnLockStatus;
        Closed += (_, _) => _lock.StatusChanged -= OnLockStatus;
        _lock.ResponsibilityChanged += OnResponsibility;
        Closed += (_, _) => _lock.ResponsibilityChanged -= OnResponsibility;
        _lock.PersonUnlocked += OnPersonUnlocked;
        Closed += (_, _) => _lock.PersonUnlocked -= OnPersonUnlocked;
        Closed += (_, _) => _closed.Cancel();
    }

    /// <summary>
    /// Nach dem Entsperren durch eine andere Person bleiben die Einstellungen nur offen, wenn sie sie auch öffnen dürfte
    /// (<see cref="SettingsHandover"/>); ab dann steht sie als Person im Protokoll. Sonst zu, ungespeicherte Änderungen verfallen.
    /// </summary>
    private void OnPersonUnlocked(AuthOutcome who)
    {
        switch (SettingsHandover.After(_operator ?? _session.AsOutcome(), who, _access == SettingsAccess.AuditOnly,
                    _lock.Roles.IsConfigAdmin(who), _lock.Roles.IsAuditor(who), _store.Current.Security.SettingsAdminOnly))
        {
            case SettingsHandoverResult.TakeOver: _operator = who; break;
            case SettingsHandoverResult.Close: CloseNow(); break;
        }
    }

    /// <summary>Seiten für ShowPage und die Screenshots.</summary>
    public static readonly string[] Pages = ["home", "lock", "unlock", "look", "security", "roles", "keys", "entra", "audit", "integration", "info"];

    public void ShowPage(string name) => Nav(name).IsChecked = true;

    private RadioButton Nav(string page) => page switch
    {
        "lock" => NavLock,
        "unlock" => NavUnlock,
        "look" => NavLook,
        "security" => NavSecurity,
        "roles" => NavRoles,
        "keys" => NavKeys,
        "entra" => NavEntra,
        "audit" => NavAudit,
        "integration" => NavIntegration,
        "info" => NavInfo,
        _ => NavHome,
    };

    // ================= Schließen und Sprachwechsel =================

    /// <summary>Was mit ungespeicherten Änderungen geschehen soll (Dialog; in Tests eine Attrappe).</summary>
    internal Func<UnsavedChoice> AskUnsaved { get; set; }

    /// <summary>Speichern mit Adminrechten läuft, oder die Frage nach ungespeicherten Änderungen steht offen.</summary>
    internal bool Busy => _saving || _asking;

    /// <summary>Speichern mit Adminrechten läuft.</summary>
    internal bool Saving => _saving;

    /// <summary>Die App hat inzwischen eine andere Sprache als dieses Fenster.</summary>
    internal bool LanguageOutdated => _language != CultureInfo.CurrentUICulture.Name;

    private bool HasChanges => Serialize(_edit) != _savedJson || ScheduleBox.Text.Trim() != ScheduleText(_edit.Lock.Schedule).Trim();

    /// <summary>Gingen beim Schließen jetzt Änderungen verloren?</summary>
    internal bool MustAsk
    {
        get
        {
            CommitFocusedField();
            return SettingsClosing.MustAsk(HasChanges, _access == SettingsAccess.AuditOnly, _closeNow, _saving);
        }
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!MustAsk) return;
        e.Cancel = true;
        // Nicht im Ereignis selbst: Speichern wartet eventuell auf die UAC-Abfrage
        Dispatcher.BeginInvoke(async () => await TryCloseAsync());
    }

    /// <summary>Ohne Rückfrage schließen, ungespeicherte Änderungen verfallen.</summary>
    internal void CloseNow()
    {
        _closeNow = true;
        // Offene Dialoge zuerst: Nimmt Windows sie mit ihrem Besitzer weg, kehrt ShowDialog nie zurück, und alle anderen Fenster
        // von Vitrine bleiben gesperrt
        foreach (var dialog in OwnedWindows.Cast<Window>().ToList()) dialog.Close();
        Close();
    }

    /// <summary>Schließen, bei ungespeicherten Änderungen erst fragen. false = abgebrochen oder nicht gespeichert, das Fenster bleibt.</summary>
    internal async Task<bool> TryCloseAsync()
    {
        if (_closed.IsCancellationRequested) return true;
        if (_asking) return false;
        if (MustAsk)
        {
            _asking = true;
            try
            {
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
                switch (AskUnsaved())
                {
                    case UnsavedChoice.Save:
                        if (!await SaveAsync()) return false;
                        break;
                    case UnsavedChoice.Discard:
                        DiscardChanges();
                        break;
                    default:
                        return false;
                }
            }
            finally { _asking = false; }
        }
        // Inzwischen kann jemand anderes entsperrt haben, dann ist es schon zu
        if (!_closed.IsCancellationRequested) CloseNow();
        return true;
    }

    /// <summary>Die meisten Textfelder übernehmen ihren Text erst, wenn sie den Fokus verlieren – beim Schließen verlieren sie ihn nicht.</summary>
    private void CommitFocusedField()
    {
        if (FocusManager.GetFocusedElement(this) is TextBox box && box.GetBindingExpression(TextBox.TextProperty) is { IsDirty: true } text) text.UpdateSource();
    }

    /// <summary>Stand dieses Fensters für ein neues in einer anderen Sprache.</summary>
    internal SettingsDraft TakeDraft()
    {
        CommitFocusedField();
        var edit = Clone(_edit);
        string? unreadable = null;
        if (ScheduleBox.Text.Trim() != ScheduleText(edit.Lock.Schedule).Trim())
        {
            // Tage in der bisherigen Sprache („Mo-Fr“); was sich nicht lesen lässt, bleibt als Text stehen
            var (entries, bad) = ReadSchedule();
            if (bad.Count == 0) edit.Lock.Schedule = entries;
            else unreadable = ScheduleBox.Text;
        }
        return new(edit, _savedJson, unreadable, Pages.FirstOrDefault(p => Nav(p).IsChecked == true) ?? "home", _access, _operator);
    }

    private void Restore(SettingsDraft draft)
    {
        Show(draft.Edit);
        _savedJson = draft.SavedJson;
        if (draft.UnreadableSchedule is { } text) ScheduleBox.Text = text;
        ShowPage(draft.Page);
    }

    // ================= Laden / Speichern =================

    private void LoadFromStore()
    {
        Show(Clone(_store.Editable));
        _savedJson = Serialize(_edit);
        _changedOutside = false;
        RefreshOverview();
    }

    /// <summary>Konfiguration hat sich außerhalb geändert, während hier ungespeicherte Änderungen stehen (Fußleiste).</summary>
    private bool _changedOutside;

    /// <summary>
    /// Die Konfiguration wurde neu geladen, weil sie sich außerhalb dieses Fensters geändert hat. Ungespeicherte Änderungen bleiben,
    /// auch gerade getippter Text; alles andere zeigt den neuen Stand – sonst nähme das nächste Speichern die fremde Änderung zurück.
    /// </summary>
    internal void ConfigReloaded()
    {
        if (_closed.IsCancellationRequested) return;
        var saved = Serialize(_store.Editable);
        // Meist sind es nur Richtlinien: Dann die Felder gar nicht anfassen
        if (saved != _savedJson)
        {
            var draft = TakeDraft();
            var before = JsonSerializer.Deserialize<VitrineConfig>(_savedJson, ConfigStore.Json)!;
            Restore(draft with { Edit = ConfigDiff.Rebase(before, draft.Edit, _store.Editable), SavedJson = saved });
        }
        MarkManaged();
        RefreshOverview();
        if (_access == SettingsAccess.AuditOnly) return;
        _changedOutside = HasChanges;
        if (_changedOutside) ShowFooter("\uE7C3", UnsavedText);
        else ShowFooter("\uE72C", Loc.T("Footer_ConfigReloaded"));
    }

    private string UnsavedText => _changedOutside ? Loc.T("Footer_ConfigReloadedUnsaved") : Loc.T("Footer_Unsaved");

    private void Show(VitrineConfig edit)
    {
        _edit = edit;
        DataContext = _edit;
        HotkeyBox.Text = Hotkey.Display(_edit.Lock.Hotkey);
        ScheduleBox.Text = ScheduleText(_edit.Lock.Schedule);
        AutostartToggle.IsChecked = Autostart.IsEnabled;
        // Unter dem Dienst startet er Vitrine in jeder Sitzung; ein zweiter Start pro Benutzer würde nur stören
        if (Services.Supervisor.ServiceLink.Connected)
        {
            AutostartToggle.IsEnabled = false;
            AutostartCard.Description = Loc.T("Lock_Autostart_Service");
        }
        RedirectBox.Text = RedirectUri(_edit.Entra.ClientId);
        // Build ohne Windows-Kontobroker (-p:WamBroker=false, docs/entra-id.md): Schalter ohne Wirkung
        if (!EntraIdProvider.BrokerIncluded)
        {
            BrokerToggle.IsEnabled = false;
            BrokerCard.Description = Loc.T("Entra_Broker_NotIncluded");
        }
        UpdateBrokerWarning();
        HighlightAccent();
    }

    /// <summary>
    /// Prüfer: Protokoll, Liste der Sicherheitsschlüssel (die zeigt der Dienst nur bestimmten Rollen, VIT-0427) und Info, nichts
    /// änderbar (Schalter gesperrt, Speichern ausgeblendet).
    /// </summary>
    private void ApplyAccess()
    {
        if (_access != SettingsAccess.AuditOnly) return;
        foreach (var nav in new[] { NavHome, NavLock, NavUnlock, NavLook, NavSecurity, NavRoles, NavEntra, NavIntegration })
            nav.Visibility = Visibility.Collapsed;
        foreach (var card in FindChildren<SettingCard>(PageAudit).Concat(FindChildren<SettingCard>(PageKeys))) card.IsEnabled = false;
        SaveButton.Visibility = DiscardButton.Visibility = Visibility.Collapsed;
        _dirtyTimer.Stop();
        ShowPage("audit");
        ShowFooter("\uE72E", Loc.T("Settings_AuditOnly"));
    }

    private void OnResponsibility() => Dispatcher.BeginInvoke(RefreshOverview);

    /// <summary>Person für den Protokolleintrag: wer die Einstellungen geöffnet hat, sonst der Benutzer der Sitzung.</summary>
    private string OperatorName => _operator?.UserName ?? _session.UserName;

    private async void Save_Click(object sender, RoutedEventArgs e) => await SaveAsync();

    /// <returns>false = nicht gespeichert (abgebrochen, ungültig, Fehler); der Grund steht dann in der Fußleiste.</returns>
    private async Task<bool> SaveAsync()
    {
        if (_access != SettingsAccess.Full || _saving) return false;
        if (!ApplyUiOnlyFields()) return false;
        // Seit dem letzten Laden von außen geändert: zuerst übernehmen, siehe ConfigReloaded
        if (_store.Fingerprint().DiffersFrom(_store.LoadedFingerprint))
        {
            _lock.ReloadConfig();
            ConfigReloaded();
        }
        // Regeln, nach denen niemand mehr entsperren kann (VIT-0018): nicht ohne Rückfrage
        var effective = _store.WithPolicies(_edit);
        if (LockScreenMethods.Warnings(effective.Unlock, EntraIdProvider.OnLockScreen(effective.Entra)).Find(w => w.Code == ErrorCodes.NobodyMayUnlock) is { } nobody &&
            MessageBox.Show(this, $"{nobody.Message}\n\n{Loc.T("Settings_SaveAnyway")}", AppInfo.Name, MessageBoxButton.YesNo, MessageBoxImage.Warning,
                MessageBoxResult.No) != MessageBoxResult.Yes) return false;
        // Unterschied zum gespeicherten Stand (Geheimnisse maskiert) und ggf. Begründung – beides kommt ins Protokoll
        IReadOnlyList<ConfigChange> Changes() => ConfigDiff.Compute(System.Text.Json.Nodes.JsonNode.Parse(_savedJson)!.AsObject(),
            JsonSerializer.SerializeToNode(_edit, ConfigStore.Json)!.AsObject());
        var changes = Changes();
        string? reason = null;
        if (_store.Current.Security.ReasonRequiredForConfigChanges || _edit.Security.ReasonRequiredForConfigChanges)
        {
            reason = ReasonDialog.Ask(this, Reasons.EffectiveMinLength(_store.Current.Security.ReasonMinLength), changes);
            if (reason is null) return false;
            changes = Changes(); // während der Frage kann neu geladen worden sein
        }
        // Wer jetzt speichert; bis zur UAC-Bestätigung kann gesperrt und von jemand anderem entsperrt werden
        var by = _operator;
        try
        {
            _store.Save(_edit);
            AfterSave(changes, reason, by);
            return true;
        }
        // Kein Schreibrecht (Normalfall: Benutzer dürfen %ProgramData%\ICT-Baden\Vitrine nicht beschreiben) – oder Besitzer/Rechte
        // lassen sich ohne Adminrechte nicht setzen (Ordner, die ein Benutzer angelegt hatte): unten mit Adminrechten übernehmen
        catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException
                                       or System.Security.Principal.IdentityNotMappedException)
        {
        }
        catch (Exception ex)
        {
            ShowFooter("\uE7BA", Loc.Error(ErrorCodes.SaveFailed, ex.Message), warn: true);
            return false;
        }

        try
        {
            var exit = await ElevatedSave.RunAsync(System.Text.Encoding.UTF8.GetBytes(Serialize(_edit)), ElevatedSave.Apply, SetSaving);
            _lock.ReloadConfig(saved: changes);
            // Der Prozess mit Adminrechten meldet Fehler selbst (Meldungsfenster); hier nicht „Gespeichert“ anzeigen
            if (exit == 0)
            {
                AfterSave(changes, reason, by);
                return true;
            }
            ShowFooter("\uE7BA", Loc.Error(ErrorCodes.SaveFailed, $"exit {exit}"), warn: true);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            ShowFooter("\uE7BA", Loc.Error(ErrorCodes.SaveNeedsAdmin), warn: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            ShowFooter("\uE7BA", Loc.Error(ErrorCodes.SaveFailed, ex.Message), warn: true);
        }
        return false;
    }

    private bool _saving;

    /// <summary>
    /// Speichern mit Adminrechten läuft: Felder, Speichern und Verwerfen sind so lange gesperrt, sonst stünde danach etwas
    /// anderes im Fenster als in der Datei.
    /// </summary>
    private void SetSaving(bool on)
    {
        _saving = on;
        Scroller.IsEnabled = DiscardButton.IsEnabled = SaveButton.IsEnabled = !on;
        if (on) ShowFooter("\uE7EF", Loc.T("Footer_WaitingForAdmin"));
    }

    /// <param name="by">Wer gespeichert hat (null = Benutzer der Sitzung). Der Eintrag entsteht auch, wenn das Fenster inzwischen zu ist.</param>
    private void AfterSave(IReadOnlyList<ConfigChange> changes, string? reason, AuthOutcome? by)
    {
        _lock.Log(AuditEventType.ConfigChanged, by?.UserName ?? _session.UserName, by?.Details.GetValueOrDefault("method"), ConfigDiff.Summary(changes),
            ConfigDiff.ToAuditData(changes, reason));
        ThemeManager.SetAccent(_store.Current.Appearance.Accent);
        if (!_closed.IsCancellationRequested)
        {
            LoadFromStore();
            MarkManaged();
            ShowFooter("\uE73E", Loc.T("Footer_Saved"));
        }
        _afterReload();
    }

    private void Discard_Click(object sender, RoutedEventArgs e) => DiscardChanges();

    private void DiscardChanges()
    {
        LoadFromStore();
        // Ein angeklicktes Farbfeld gilt sofort in der ganzen App
        ThemeManager.SetAccent(_store.Current.Appearance.Accent);
    }

    /// <returns>false, wenn eine Zeile des Zeitplans nicht lesbar ist – dann wird nicht gespeichert (vorher fiel sie still weg).</returns>
    private bool ApplyUiOnlyFields()
    {
        var (entries, bad) = ReadSchedule();
        if (bad.Count > 0)
        {
            ShowFooter("\uE7BA", CoreText.Error(ErrorCodes.ConfigEntryInvalid, Loc.T("Lock_Schedule"), string.Join("; ", bad)), warn: true);
            NavLock.IsChecked = true;
            return false;
        }
        _edit.Lock.Schedule = entries;
        return true;
    }

    /// <summary>Zeitplan im Textfeld: Einträge und die Zeilen, die sich nicht lesen lassen.</summary>
    private (List<ScheduleEntry> entries, List<string> bad) ReadSchedule()
    {
        var lines = ScheduleBox.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var parsed = lines.Select(l => (line: l, entry: Schedule.Parse(l, _culture))).ToList();
        return (parsed.Select(p => p.entry).OfType<ScheduleEntry>().ToList(), parsed.Where(p => p.entry is null).Select(p => p.line).ToList());
    }

    private void UpdateFooter()
    {
        if (!IsLoaded || _saving) return;
        var dirty = HasChanges;
        if (dirty) ShowFooter("\uE7C3", UnsavedText);
        else if (FooterText.Text == UnsavedText) ShowFooter("\uE73E", Loc.T("Footer_AllSaved"));
        SaveButton.IsEnabled = dirty;
    }

    private void ShowFooter(string glyph, string text, bool warn = false)
    {
        FooterIcon.Text = glyph;
        FooterText.Text = text;
        FooterIcon.SetResourceReference(TextBlock.ForegroundProperty, warn ? "SystemFillColorCriticalBrush" : "TextFillColorSecondaryBrush");
    }

    private static VitrineConfig Clone(VitrineConfig c) =>
        JsonSerializer.Deserialize<VitrineConfig>(JsonSerializer.Serialize(c, ConfigStore.Json), ConfigStore.Json)!;

    private static string Serialize(VitrineConfig c) => JsonSerializer.Serialize(c, ConfigStore.Json);

    private string ScheduleText(IEnumerable<ScheduleEntry> entries) =>
        string.Join(Environment.NewLine, entries.Select(e => Schedule.Format(e, _culture)));

    /// <summary>Per Richtlinie festgelegte Werte sperren und kennzeichnen.</summary>
    private void MarkManaged()
    {
        foreach (var card in FindChildren<SettingCard>(this))
            card.IsManaged = card.PolicyPath is { } p && _store.IsManaged(p);
    }

    private static IEnumerable<T> FindChildren<T>(DependencyObject root) where T : DependencyObject
    {
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            if (child is T t) yield return t;
            foreach (var x in FindChildren<T>(child)) yield return x;
        }
    }

    // ================= Navigation =================

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized || sender is not RadioButton rb) return;
        var pages = new (RadioButton nav, StackPanel page)[]
        {
            (NavHome, PageHome), (NavLock, PageLock), (NavUnlock, PageUnlock), (NavLook, PageLook),
            (NavSecurity, PageSecurity), (NavRoles, PageRoles), (NavKeys, PageKeys), (NavEntra, PageEntra), (NavAudit, PageAudit), (NavIntegration, PageIntegration),
            (NavInfo, PageInfo),
        };
        foreach (var (nav, page) in pages)
            page.Visibility = nav == rb ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = rb.Content?.ToString();
        Scroller.ScrollToTop();
        if (rb == NavHome) RefreshOverview();
        if (rb == NavAudit) RefreshLog();
        if (rb == NavKeys) _ = RefreshKeysAsync();
    }

    // ================= Übersicht =================

    private void OnLockStatus(LockStatus s) => Dispatcher.BeginInvoke(RefreshOverview);

    private void RefreshOverview()
    {
        bool locked = _lock.Status == LockStatus.Locked;
        HomeStatus.Text = locked ? Loc.T("Status_Locked") : Loc.T("Home_StatusReady");
        HomeDot.SetResourceReference(Shape.FillProperty, locked ? "SystemFillColorCautionBrush" : "SystemFillColorSuccessBrush");
        HomeHint.Text = _lock.LastUnlockedBy is { } who && !locked
            ? Loc.F("Home_LastUnlocked", who)
            : Loc.T("Home_Hint");
        var responsible = (Application.Current as App)?.ResponsibleText();
        HomeResponsible.Text = responsible ?? "";
        HomeResponsible.Visibility = responsible is null ? Visibility.Collapsed : Visibility.Visible;

        var cfg = _store.Current;
        FactHotkey.Text = Hotkey.Display(cfg.Lock.Hotkey);
        FactIdle.Text = cfg.Lock.IdleMinutes > 0 ? Loc.F("Home_AfterMinutes", cfg.Lock.IdleMinutes) : Loc.T("Common_Off");
        FactMethods.Text = string.Join(", ", cfg.Unlock.Methods.Select(m => m switch
        {
            "entra" => "Microsoft",
            "windows" => Loc.T("Method_WindowsShort"),
            "hello" => "Windows Hello",
            "windowslogon" => Loc.T("Method_WindowsLogon"),
            "fido" => Loc.T("Method_Fido"),
            _ => _auth.Get(m)?.DisplayName ?? m,
        }));

        Notices.Children.Clear();
        if (string.IsNullOrWhiteSpace(cfg.Entra.ClientId) && cfg.Unlock.Methods.Contains("entra"))
            AddNotice("\uE77B", Loc.T("Notice_EntraTitle"), Loc.T("Notice_EntraText"), () => NavEntra.IsChecked = true);
        if (_triggers.HotkeyError is { } hk)
            AddNotice("\uE765", Loc.T("Notice_HotkeyTitle"), hk, () => NavLock.IsChecked = true);
        if (_store.ManagedPaths.Count > 0)
            AddNotice("\uE7EF", Loc.T("Notice_ManagedTitle"), Loc.F("Notice_ManagedText", _store.ManagedPaths.Count), null);
        if (_store.UsesLegacyPolicy)
            AddNotice("\uE7EF", Loc.T("Notice_LegacyPolicyTitle"), Loc.T("Notice_LegacyPolicyText"), null);
        if (_store.UsesLegacyMachineFile)
            AddNotice("\uE8B7", Loc.T("Notice_LegacyConfigTitle"), Loc.F("Notice_LegacyConfigText", AppPaths.LegacyMachineConfigFile, _store.MachineFile), null);
        foreach (var err in _store.LoadErrors) AddNotice("\uE7BA", Loc.T("Notice_ConfigErrorTitle"), err, null);
        // Nur Microsoft, aber am Sperrbildschirm nicht möglich; Regeln ohne passende Windows-Anmeldung oder ohne jemanden, der
        // entsperren darf (VIT-0016, VIT-0017, VIT-0018)
        foreach (var w in Core.Auth.LockScreenMethods.Warnings(cfg.Unlock, EntraIdProvider.OnLockScreen(cfg.Entra)))
            AddNotice("\uE7BA", Loc.T("Notice_ConfigErrorTitle"), w.Message, () => NavUnlock.IsChecked = true);
        // Microsoft: WebView2-Laufzeit fehlt (VIT-0190), Broker eingeschaltet (VIT-0191)
        // Sicherheitsschlüssel: Windows-Sicherheitsdialog bekäme während der Sperre keine Eingaben (VIT-0423)
        foreach (var w in Core.Fido.FidoWarnings.For(cfg))
            AddNotice("\uE88E", Loc.T("Notice_ConfigErrorTitle"), w.Message, () => NavSecurity.IsChecked = true);
        // Bei der letzten Sperre waren Task-Manager, Abmelden … im Strg+Alt+Entf-Bildschirm nicht ausgeblendet (VIT-0164)
        if (cfg.Security.RestrictCtrlAltDel && _lock.MissingRestrictions is { Count: > 0 } missing)
            AddNotice("\uE7BA", Loc.T("Notice_RestrictionsTitle"), CoreText.Error(ErrorCodes.RestrictionsNotSet, string.Join(", ", missing)), () => NavSecurity.IsChecked = true);
        foreach (var w in EntraIdProvider.Warnings(cfg.Entra))
            AddNotice("\uE77B", Loc.T("Notice_ConfigErrorTitle"), w.Message, () => NavEntra.IsChecked = true);
        // Niemand darf die Einstellungen ändern (VIT-0430)
        foreach (var code in RoleCheck.Warnings(cfg))
            AddNotice("\uE7EF", Loc.T("Notice_ConfigErrorTitle"), CoreText.Error(code), () => NavRoles.IsChecked = true);
        foreach (var err in _auth.PluginErrors) AddNotice("\uE74C", Loc.T("Notice_PluginTitle"), err, () => NavIntegration.IsChecked = true);
        if (cfg.Unlock.Methods.Contains("pin"))
            AddNotice("\uE8AC", Loc.T("Notice_PinTitle"), Loc.T("Notice_PinText"), () => NavUnlock.IsChecked = true);
        NoticeHeader.Visibility = Notices.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        var plugins = _auth.All.Where(p => p.Id is not ("entra" or "windows" or "hello" or "windowslogon" or "fido" or "pin")).ToList();
        PluginText.Text = plugins.Count == 0
            ? Loc.F("Int_NoPlugins", DisplayPath(System.IO.Path.Combine(AppContext.BaseDirectory, "Plugins")))
            : string.Join(Environment.NewLine, plugins.Select(p => $"• {p.DisplayName}  (ID: {p.Id})"));
    }

    private void AddNotice(string glyph, string title, string text, Action? onClick)
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var icon = new TextBlock { Text = glyph, Style = (Style)FindResource("Icon"), Margin = new Thickness(0, 0, 16, 0) };
        icon.SetResourceReference(TextBlock.ForegroundProperty, "AccentFillColorDefaultBrush");
        var stack = new StackPanel();
        stack.Children.Add(new TextBlock { Text = title, Style = (Style)FindResource("BodyStrong") });
        stack.Children.Add(new TextBlock { Text = text, Style = (Style)FindResource("Caption") });
        Grid.SetColumn(stack, 1);
        grid.Children.Add(icon);
        grid.Children.Add(stack);
        if (onClick is not null)
        {
            var b = new Button { Content = Loc.T("Common_Open"), Margin = new Thickness(16, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            b.Click += (_, _) => onClick();
            Grid.SetColumn(b, 2);
            grid.Children.Add(b);
        }
        Notices.Children.Add(new Border { Style = (Style)FindResource("Card"), Child = grid });
    }

    private void LockNow_Click(object sender, RoutedEventArgs e) => _lock.Lock(LockTriggers.Settings);

    /// <summary>
    /// Nur für Screenshots: Protokollordner und Ereignisprotokoll wie bei einer Standardinstallation zeigen (der Lauf schreibt in einen
    /// Temp-Ordner und nichts ins Ereignisprotokoll).
    /// </summary>
    internal void ShowDefaultAuditSettings()
    {
        _edit.Audit.Directory = null;
        _edit.Audit.EventLog = true;
        _savedJson = Serialize(_edit);
        DataContext = null;
        DataContext = _edit;
    }

    /// <summary>
    /// Nur für Screenshots: Protokoll und Sicherheitsschlüssel wie mit dem Dienst, der Standardinstallation. Im Lauf gibt es keinen, die
    /// Seiten zeigten sonst „Nicht Part-11-fähig“ und VIT-0402.
    /// </summary>
    internal void ShowServiceForScreenshot(string fingerprint, FidoAdminStatus status, IEnumerable<FidoKeyInfo> keys)
    {
        ShowSignedByService(fingerprint);
        KeysResult.Visibility = Visibility.Collapsed;
        ShowKeysStatus(status);
        ShowKeys(keys);
    }

    // ================= Sperren =================

    private void HotkeyBox_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        e.Handled = true;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (key is Key.Delete or Key.Back) { _edit.Lock.Hotkey = ""; HotkeyBox.Text = "–"; return; }
        if (key is Key.LeftCtrl or Key.RightCtrl or Key.LeftAlt or Key.RightAlt or Key.LeftShift or Key.RightShift
            or Key.LWin or Key.RWin or Key.Tab or Key.Escape) return;
        var mods = Keyboard.Modifiers;
        if (Keyboard.IsKeyDown(Key.LWin) || Keyboard.IsKeyDown(Key.RWin)) mods |= ModifierKeys.Windows;
        if (mods == ModifierKeys.None || mods == ModifierKeys.Shift) { HotkeyBox.Text = Loc.T("Lock_HotkeyNeedsModifier"); return; }
        _edit.Lock.Hotkey = Hotkey.Format(mods, key);
        HotkeyBox.Text = Hotkey.Display(_edit.Lock.Hotkey);
    }

    private void Autostart_Click(object sender, RoutedEventArgs e) => Autostart.Set(AutostartToggle.IsChecked == true);

    // ================= Entsperren =================

    private void SetPin_Click(object sender, RoutedEventArgs e)
    {
        var pin = PinDialog.Ask(this);
        if (pin is null) return;
        _edit.Unlock.PinHash = pin.Length == 0 ? null : PinProvider.Hash(pin);
        if (pin.Length > 0) _edit.Unlock.MethodPin = true;
        DataContext = null;
        DataContext = _edit;
    }

    // ================= Sicherheitsschlüssel =================

    /// <summary>Zeile der Schlüsselliste.</summary>
    private sealed record KeyRow(FidoKeyInfo Key, string Title, string Text, double Opacity, string RevokeText, Visibility RevokeVisibility);

    private void RefreshKeys_Click(object sender, RoutedEventArgs e) => _ = RefreshKeysAsync();

    /// <summary>Stand und Liste vom Dienst (er allein liest und schreibt die Ablage).</summary>
    private async Task RefreshKeysAsync()
    {
        ShowKeysStatus(await _fido.StatusAsync());
        var (keys, error) = await _fido.ListAsync();
        if (error is not null) ShowKeysResult(error, warn: true);
        ShowKeys(keys ?? []);
    }

    private void ShowKeysStatus(FidoAdminStatus? status)
    {
        var lines = new List<string>();
        if (status is not { } s)
        {
            lines.Add(CoreText.Error(ErrorCodes.FidoServiceRequired));
            KeysRegisterButton.IsEnabled = false;
        }
        else
        {
            KeysRegisterButton.IsEnabled = Services.Auth.WebAuthnApi.Available && s.StoreError is null;
            lines.Add(Loc.F("Keys_Status", s.Active, s.RpId));
            lines.Add(s.IsDirectory
                ? Loc.F("Keys_StoreDirectory", s.Location ?? "?", s.LastSync?.ToLocalTime().ToString("g", CultureInfo.CurrentCulture) ?? Loc.T("Keys_NeverUsed"))
                : Loc.T("Keys_StoreLocal"));
            if (s.SyncError is { } syncError) lines.Add(syncError);
            if (s.StoreError is { } err) lines.Add(err);
            if (s.OtherRpId > 0) lines.Add(CoreText.Error(ErrorCodes.FidoRpIdChanged, s.OtherRpId, s.RpId));
        }
        if (!Services.Auth.WebAuthnApi.Available) lines.Add(CoreText.Error(ErrorCodes.FidoUnavailable));
        if (!_store.Current.Unlock.Methods.Contains("fido")) lines.Add(Loc.T("Keys_MethodOff"));
        KeysStatusText.Text = string.Join(Environment.NewLine, lines);
    }

    private void ShowKeys(IEnumerable<FidoKeyInfo> keys)
    {
        var culture = CultureInfo.CurrentCulture;
        KeysList.ItemsSource = keys.OrderBy(k => k.IsActive ? 0 : 1).ThenBy(k => k.Person, StringComparer.CurrentCultureIgnoreCase).Select(k => new KeyRow(k,
            $"{k.Label} · {k.Person}",
            k.IsActive
                ? Loc.F("Keys_RowActive", k.RegisteredAt?.ToLocalTime().ToString("g", culture) ?? "?", k.RegisteredBy,
                    k.LastUsedAt?.ToLocalTime().ToString("g", culture) ?? Loc.T("Keys_NeverUsed"), k.Aaguid)
                : Loc.F("Keys_RowRevoked", k.RevokedAt?.ToLocalTime().ToString("g", culture) ?? "?", k.RevokedBy ?? "?", k.RevokeReason ?? ""),
            k.IsActive ? 1.0 : 0.55, Loc.T("Keys_Revoke"), k.IsActive ? Visibility.Visible : Visibility.Collapsed)).ToList();
    }

    private void ShowKeysResult(string text, bool warn)
    {
        KeysResultText.Text = text;
        KeysResult.SetResourceReference(Border.BackgroundProperty, warn ? "SystemFillColorCriticalBackgroundBrush" : "SystemFillColorSuccessBackgroundBrush");
        KeysResult.Visibility = Visibility.Visible;
    }

    private async void RegisterKey_Click(object sender, RoutedEventArgs e)
    {
        if (FidoDialogs.AskRegistration(this) is not { } input) return;
        KeysRegisterButton.IsEnabled = false;
        try
        {
            var error = await _fido.RegisterAsync(new WindowInteropHelper(this).Handle, input.Account, input.Label, input.Reason,
                user => FidoDialogs.AskDirectoryLogin(this, user));
            ShowKeysResult(error ?? Loc.F("Keys_Registered_Ok", input.Label, input.Account), warn: error is not null);
        }
        finally { await RefreshKeysAsync(); }
    }

    private async void RevokeKey_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not FidoKeyInfo key) return;
        if (FidoDialogs.AskRevocation(this, key) is not { } reason) return;
        var error = await _fido.RevokeAsync(key, reason, user => FidoDialogs.AskDirectoryLogin(this, user));
        ShowKeysResult(error ?? Loc.F("Keys_Revoked_Ok", key.Label, key.Person), warn: error is not null);
        await RefreshKeysAsync();
    }

    // ================= Darstellung =================

    private void BuildAccentSwatches()
    {
        foreach (var hex in Accents)
        {
            bool system = hex.Length == 0;
            var b = new Button
            {
                Width = 28, Height = 28, Padding = new Thickness(0), Margin = new Thickness(3, 0, 3, 0), Tag = hex,
                BorderThickness = new Thickness(2), BorderBrush = Brushes.Transparent,
                ToolTip = system ? Loc.T("Look_AccentWindows") : hex,
            };
            if (system)
                b.Background = new SolidColorBrush(ThemeManager.AccentColorOfWindows);
            else
                b.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
            b.Template = SwatchTemplate();
            b.Click += (_, _) =>
            {
                _edit.Appearance.Accent = hex;
                HighlightAccent();
                ThemeManager.SetAccent(hex);
            };
            AccentSwatches.Children.Add(b);
        }
    }

    private static ControlTemplate SwatchTemplate()
    {
        var t = new ControlTemplate(typeof(Button));
        var outer = new FrameworkElementFactory(typeof(Border));
        outer.SetValue(Border.CornerRadiusProperty, new CornerRadius(14));
        outer.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        outer.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        outer.SetValue(Border.PaddingProperty, new Thickness(2));
        var inner = new FrameworkElementFactory(typeof(Border));
        inner.SetValue(Border.CornerRadiusProperty, new CornerRadius(10));
        inner.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        outer.AppendChild(inner);
        t.VisualTree = outer;
        return t;
    }

    private void HighlightAccent()
    {
        foreach (var b in AccentSwatches.Children.OfType<Button>())
        {
            if (string.Equals(b.Tag as string, _edit.Appearance.Accent ?? "", StringComparison.OrdinalIgnoreCase))
                b.SetResourceReference(Control.BorderBrushProperty, "TextFillColorPrimaryBrush");
            else
                b.BorderBrush = Brushes.Transparent;
        }
    }

    private void Dim_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        // Vorschau sofort aktualisieren (die Bindung an die POCO-Konfiguration meldet keine Änderungen)
        if (PreviewDim is not null) PreviewDim.Opacity = e.NewValue / 100;
    }

    /// <summary>Bereiche auf dem Bildschirm aufziehen (UI/MaskEditor). Die Einstellungen treten solange zurück.</summary>
    private async void DrawMasks_Click(object sender, RoutedEventArgs e)
    {
        MasksBox.GetBindingExpression(TextBox.TextProperty)?.UpdateSource(); // getippte Zeilen zuerst übernehmen
        var state = WindowState;
        WindowState = WindowState.Minimized;
        try
        {
            if (await MaskEditor.EditAsync(_edit.Appearance.Masks, _closed.Token) is { } masks)
            {
                _edit.Appearance.Masks = masks;
                DataContext = null;
                DataContext = _edit;
            }
        }
        finally
        {
            if (!_closed.IsCancellationRequested)
            {
                WindowState = state;
                Activate();
            }
        }
    }

    private void ClearMasks_Click(object sender, RoutedEventArgs e)
    {
        _edit.Appearance.Masks = [];
        DataContext = null;
        DataContext = _edit;
    }

    private void BrowseLogo_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = Loc.T("Look_LogoFilter") };
        if (dlg.ShowDialog(this) == true)
        {
            _edit.Appearance.LogoPath = dlg.FileName;
            DataContext = null;
            DataContext = _edit;
        }
    }

    // ================= Entra =================

    private string RedirectUri(string? clientId) =>
        EntraIdProvider.UsesBroker(_edit.Entra)
            ? EntraIdProvider.RedirectUri(_edit.Entra, string.IsNullOrWhiteSpace(clientId) ? Loc.T("Entra_RedirectPlaceholder") : clientId)
            : EntraIdProvider.RedirectUri(_edit.Entra, clientId);

    private void Broker_Click(object sender, RoutedEventArgs e)
    {
        RedirectBox.Text = RedirectUri(_edit.Entra.ClientId);
        UpdateBrokerWarning();
    }

    /// <summary>Warnung unter dem Schalter, solange der Broker eingeschaltet ist (in diesem Build vorhanden).</summary>
    private void UpdateBrokerWarning()
    {
        bool on = EntraIdProvider.UsesBroker(_edit.Entra);
        BrokerWarning.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        BrokerWarningText.Text = on ? Core.Localization.CoreText.Error(Core.Localization.ErrorCodes.EntraBrokerRemembersAccounts) : "";
    }

    private void ClientId_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (RedirectBox is not null && sender is TextBox tb) RedirectBox.Text = RedirectUri(tb.Text);
    }

    private void CopyRedirect_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(RedirectBox.Text); ShowFooter("\uE8C8", Loc.T("Footer_RedirectCopied")); } catch { }
    }

    private async void TestEntra_Click(object sender, RoutedEventArgs e)
    {
        EntraResult.Visibility = Visibility.Visible;
        EntraResultText.Text = Loc.T("Entra_TestRunning");
        var provider = new EntraIdProvider(_session, () => _edit.Entra);
        var r = await provider.AuthenticateAsync(new AuthRequest
        {
            OwnerWindow = new WindowInteropHelper(this).Handle,
            Reason = Loc.T("Entra_TestButton"),
            SessionUser = _session.UserName,
            SessionUpn = _session.Upn,
        }, CancellationToken.None);

        if (!r.Success) { EntraResultText.Text = $"✗ {ErrorCodes.WithCode(r.Error ?? "", r.ErrorCode)}"; return; }
        // Wie beim Entsperren: lokale Gruppen und Administratoren über die Entra-SIDs (S-1-12-1-…)
        r = EntraLocalGroups.Expand(r, _edit.Unlock.AllowedGroups, WindowsAccounts.ToSid, new LocalGroupDirectory());
        var policy = UnlockPolicy.Evaluate(r, _edit.Unlock, resolveSid: WindowsAccounts.ToSid);
        string YesNo(bool b) => b ? Loc.T("Common_Yes") : Loc.T("Common_No");
        var rows = new (string label, string value)[]
        {
            (Loc.T("Entra_TestSignedIn"), $"{r.DisplayName} <{r.UserName}>"),
            (Loc.T("Entra_TestObjectId"), r.UserId ?? "–"),
            (Loc.T("Entra_TestTenant"), r.TenantId ?? "–"),
            (Loc.T("Entra_TestSessionUser"), YesNo(r.IsSessionUser)),
            (Loc.T("Entra_TestAdmin"), r.IsAdministrator ? Loc.T("Entra_TestAdminYes") : Loc.T("Common_No")),
            (Loc.T("Entra_TestGroups"), r.Groups.Count == 0 ? Loc.T("Entra_TestNoGroups") : string.Join(", ", r.Groups.Take(8))),
            (Loc.T("Entra_TestMayUnlock"), policy.Allowed ? Loc.T("Common_Yes") : $"{Loc.T("Common_No")} – {policy.Reason}"),
        };
        EntraResultText.Text = "✓ " + string.Join("\n  ", rows.Select(x => $"{x.label}: {x.value}"));
    }

    // ================= Protokoll =================

    private sealed record LogRow(string Glyph, Brush Brush, string Title, string Text, string Time);

    private void RefreshLog_Click(object sender, RoutedEventArgs e) => RefreshLog();

    /// <summary>Wer das Protokoll schreibt (#15): Dienst mit Schlüssel, Dienst gerade nicht erreichbar, oder die App selbst.</summary>
    private void ShowAuditMode()
    {
        string glyph, title, text, brush;
        if (_audit.Forwarding && _lock.AuditLink is { } link)
        {
            if (link.Problem is { } problem)
            {
                // Zustellproblem (VIT-0330): wartende Einträge und Grund statt „verbunden“
                (glyph, title, text, brush) = ("", Loc.T("Audit_ModeOfflineTitle"), problem.UserText(), "SystemFillColorCautionBackgroundBrush");
            }
            else if (link.Connected)
            {
                ShowSignedByService(Platform.AuditState.PublicKeys().LastOrDefault()?.Fingerprint ?? "–");
                return;
            }
            else
                (glyph, title, text, brush) = ("", Loc.T("Audit_ModeOfflineTitle"), Loc.F("Audit_ModeOfflineText", link.Pending),
                    "SystemFillColorCautionBackgroundBrush");
        }
        else
            (glyph, title, text, brush) = ("", Loc.T("Audit_ModeLocalTitle"), Loc.T("Audit_ModeLocalText"), "SystemFillColorCriticalBackgroundBrush");
        ShowAuditMode(glyph, title, text, brush);
    }

    private void ShowSignedByService(string fingerprint) => ShowAuditMode("", Loc.T("Audit_ModeServiceTitle"),
        Loc.F("Audit_ModeServiceText", fingerprint), "SystemFillColorSuccessBackgroundBrush");

    private void ShowAuditMode(string glyph, string title, string text, string brush)
    {
        AuditModeGlyph.Text = glyph;
        AuditModeTitle.Text = title;
        AuditModeText.Text = text;
        AuditModeBox.SetResourceReference(Border.BackgroundProperty, brush);
    }

    private void RefreshLog()
    {
        ShowAuditMode();
        var file = CurrentLogFile();
        var rows = new List<LogRow>();
        if (file is not null)
        {
            try
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs);
                var lines = new List<string>();
                while (sr.ReadLine() is { } l) if (l.Length > 0) lines.Add(l);
                foreach (var line in lines.TakeLast(80).Reverse())
                {
                    if (AuditLog.Parse(line) is not { } e) continue;
                    rows.Add(ToRow(e));
                }
            }
            catch { }
        }
        LogList.ItemsSource = rows;
    }

    private LogRow ToRow(AuditEntry e)
    {
        Brush B(string key) => (Brush)FindResource(key);
        var (glyph, brush) = e.Event switch
        {
            AuditEventType.Locked => ("\uE72E", B("AccentFillColorDefaultBrush")),
            AuditEventType.Unlocked => ("\uE785", B("SystemFillColorSuccessBrush")),
            AuditEventType.UnlockFailed => ("\uE7BA", B("SystemFillColorCriticalBrush")),
            AuditEventType.UnlockDenied => ("\uE8F8", B("SystemFillColorCriticalBrush")),
            AuditEventType.SignatureGranted => ("\uEE56", B("SystemFillColorSuccessBrush")),
            AuditEventType.SignatureFailed => ("\uEE56", B("SystemFillColorCriticalBrush")),
            AuditEventType.FailureActionTriggered => ("\uE7E8", B("SystemFillColorCautionBrush")),
            AuditEventType.ConfigChanged => ("\uE713", B("TextFillColorSecondaryBrush")),
            AuditEventType.PromptShown => ("\uE8BD", B("TextFillColorTertiaryBrush")),
            AuditEventType.AppStarted => ("\uE768", B("TextFillColorTertiaryBrush")),
            AuditEventType.AppStopped => ("\uE71A", B("TextFillColorTertiaryBrush")),
            _ => ("\uE946", B("TextFillColorTertiaryBrush")),
        };
        var title = Loc.Event(e.Event);
        // Bekannte englische Details übersetzt zeigen (im Protokoll bleiben sie sprachunabhängig)
        var detail = AuditDetails.TryLockedFor(e.Detail, out var duration) ? Loc.F("Audit_LockedFor", duration) : e.Detail;
        var text = string.Join(" · ", new[] { e.Actor, e.Method, detail }.Where(s => !string.IsNullOrEmpty(s)));
        return new LogRow(glyph, brush, title, text, e.Time.ToLocalTime().ToString("g", CultureInfo.CurrentCulture));
    }

    private string? CurrentLogFile() => _audit.CurrentFile();

    private async void VerifyLog_Click(object sender, RoutedEventArgs e)
    {
        var file = CurrentLogFile();
        VerifyResult.Visibility = Visibility.Visible;
        VerifyText.Text = file is null ? Loc.T("Audit_NoLog") : Loc.T("Audit_Verifying");
        VerifyResult.SetResourceReference(Border.BackgroundProperty, "CardBackgroundFillColorDefaultBrush");
        if (file is null) return;
        // Mit den Ankern des Dienstes und den Schlüsseln dieses Rechners (#15). Gemessen: 3000 Zeilen in 7 s
        var result = await BackgroundWork.RunAsync(() => Platform.AuditTools.Verify(file), busy => VerifyButton.IsEnabled = !busy);
        if (_closed.IsCancellationRequested) return;
        var (ok, msg) = (result.Ok, result.Message);
        VerifyText.Text = $"{(ok ? "✓" : "✗")} {System.IO.Path.GetFileName(file)}: {msg}";
        VerifyResult.SetResourceReference(Border.BackgroundProperty, ok ? "SystemFillColorAttentionBackgroundBrush" : "SystemFillColorCriticalBackgroundBrush");
    }

    /// <summary>Zeitraum und Ereignisse des Protokollberichts (Dialog; in Tests eine Attrappe).</summary>
    internal Func<(ReportPeriod Period, AuditReportEvents Events)?> AskLogReport { get; set; }

    /// <summary>Datei für einen Bericht, mit Vorschlag; null = abgebrochen (Dialog; in Tests eine Attrappe).</summary>
    internal Func<string, string?> AskReportFile { get; set; }

    /// <summary>Darf der Bericht die CSV-Datei dieses Namens ersetzen? (Dialog; in Tests eine Attrappe)</summary>
    internal Func<string, bool> AskReplaceCsv { get; set; }

    /// <summary>
    /// Datei für einen Bericht wählen; null = abgebrochen. Vor dem Ersetzen der gewählten Datei fragt Windows. Liegt neben der
    /// HTML-Datei schon eine CSV gleichen Namens, fragt Vitrine; bei „Nein“ geht es wie bei Windows zurück zur Auswahl.
    /// </summary>
    internal string? ChooseReportFile(string suggestion)
    {
        while (AskReportFile(suggestion) is { } file)
        {
            if (Platform.ReportFiles.ReplacedCsv(file) is not { } csv || AskReplaceCsv(System.IO.Path.GetFileName(csv))) return file;
            // Während der Frage kann jemand anderes entsperrt haben, dann ist das Fenster schon zu
            if (_closed.IsCancellationRequested) return null;
            suggestion = file;
        }
        return null;
    }

    /// <summary>Berechtigungsbericht (HTML und CSV daneben) für Prüfer und Einstellungs-Administratoren.</summary>
    private async void Report_Click(object sender, RoutedEventArgs e)
    {
        if (ChooseReportFile($"vitrine-authorizations-{_session.MachineName}-{DateTime.Now:yyyy-MM-dd}.html") is not { } target) return;
        VerifyResult.Visibility = Visibility.Visible;
        // Ablage der Sicherheitsschlüssel mit letztem Abgleich (vom Dienst, falls erreichbar)
        var fido = await _fido.StatusAsync();
        Core.Fido.FidoStoreInfo? fidoStore = fido is null ? null
            : new(Enum.TryParse<FidoStoreKind>(fido.Store, out var kind) ? kind : FidoStoreKind.Local, fido.LastSync, fido.SyncError, fido.Location);
        try
        {
            var written = Platform.AuthorizationReports.Write(target, _store, OperatorName, fidoStore);
            VerifyText.Text = "✓ " + Loc.F("Report_Written", string.Join(", ", written.Select(System.IO.Path.GetFileName)));
            VerifyResult.SetResourceReference(Border.BackgroundProperty, "SystemFillColorAttentionBackgroundBrush");
            try { Process.Start(new ProcessStartInfo(written[0]) { UseShellExecute = true }); } catch { }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            VerifyText.Text = "✗ " + Loc.Error(ErrorCodes.ReportFailed, ex.Message);
            VerifyResult.SetResourceReference(Border.BackgroundProperty, "SystemFillColorCriticalBackgroundBrush");
        }
    }

    /// <summary>Protokollbericht für einen Zeitraum (HTML und CSV daneben) für Prüfer und Einstellungs-Administratoren.</summary>
    private async void LogReport_Click(object sender, RoutedEventArgs e)
    {
        if (AskLogReport() is not { } choice) return;
        if (ChooseReportFile(Platform.AuditReports.FileName(_session.MachineName, choice.Period)) is not { } target) return;
        VerifyResult.Visibility = Visibility.Visible;
        VerifyText.Text = Loc.T("Audit_LogReportRunning");
        VerifyResult.SetResourceReference(Border.BackgroundProperty, "CardBackgroundFillColorDefaultBrush");
        var (folder, by) = (CurrentLogFolder(), OperatorName);
        bool ok;
        string? open = null;
        try
        {
            // Neben dem UI-Thread: Prüfen und Lesen dauern bei großen Protokollen (BackgroundWork)
            var (report, files) = await BackgroundWork.RunAsync(() => Platform.AuditReports.Write(target, folder, choice.Period, choice.Events, by),
                busy => LogReportButton.IsEnabled = !busy);
            ok = report.Chain.Ok && report.Unreadable.Count == 0;
            VerifyText.Text = (ok ? "✓ " : "✗ ") + Platform.AuditReports.Message(report, files.Select(f => System.IO.Path.GetFileName(f)!), ", ");
            open = files[0];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ok = false;
            VerifyText.Text = "✗ " + Loc.Error(ErrorCodes.AuditReportFailed, ex.Message);
        }
        VerifyResult.SetResourceReference(Border.BackgroundProperty, ok ? "SystemFillColorAttentionBackgroundBrush" : "SystemFillColorCriticalBackgroundBrush");
        // Ist das Fenster inzwischen zu oder gesperrt, nichts mehr öffnen
        if (open is null || _closed.IsCancellationRequested || _lock.Status == LockStatus.Locked) return;
        try { Process.Start(new ProcessStartInfo(open) { UseShellExecute = true }); } catch { }
    }

    private string CurrentLogFolder() => CurrentLogFile() is { } file ? System.IO.Path.GetDirectoryName(file)! : _audit.LogDirectory;

    private void OpenLogFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = CurrentLogFolder();
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true }); } catch { }
    }

    // ================= Info =================

    private void OpenAbout_Click(object sender, RoutedEventArgs e) => _openAbout();

    private void OpenConfig_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var file = File.Exists(_store.MachineFile) ? _store.MachineFile
                     : File.Exists(AppPaths.LegacyMachineConfigFile) ? AppPaths.LegacyMachineConfigFile : null;
            if (file is null) { ShowFooter("\uE946", Loc.T("Footer_NotSavedYet")); return; }
            Process.Start(new ProcessStartInfo(System.IO.Path.Combine(Environment.SystemDirectory, "notepad.exe"), $"\"{file}\"") { UseShellExecute = false });
        }
        catch { }
    }

    private void ReloadPolicy_Click(object sender, RoutedEventArgs e)
    {
        _lock.ReloadConfig();
        ConfigReloaded();
        if (!_changedOutside) ShowFooter("\uE72C", Loc.F("Footer_Reloaded", _store.ManagedPaths.Count));
        _afterReload();
    }
}

/// <summary>Eingaben zum Registrieren und Widerrufen von Sicherheitsschlüsseln.</summary>
internal static class FidoDialogs
{
    public sealed record Registration(string Account, string Label, string Reason);

    public static Registration? AskRegistration(Window owner)
    {
        var account = new TextBox();
        var label = new TextBox();
        var reason = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 60 };
        Registration? result = null;
        Show(owner, Loc.T("Keys_RegisterTitle"), Loc.T("Keys_Register"),
            [(Loc.T("Keys_Account"), account), (Loc.T("Keys_Label"), label), (Loc.F("Keys_Reason", FidoProtocol.MinReasonLength), reason)],
            Loc.T("Keys_RegisterHint"),
            () =>
            {
                if (account.Text.Trim().Length == 0) return CoreText.Error(ErrorCodes.FidoAccountNotFound);
                if (label.Text.Trim().Length == 0 || label.Text.Trim().Length > FidoProtocol.MaxLabelLength || !FidoProtocol.ReasonValid(reason.Text))
                    return CoreText.Error(ErrorCodes.FidoReasonTooShort, FidoProtocol.MinReasonLength);
                result = new Registration(account.Text.Trim(), label.Text.Trim(), reason.Text.Trim());
                return null;
            });
        return result;
    }

    public static string? AskRevocation(Window owner, FidoKeyInfo key)
    {
        var reason = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 60 };
        string? result = null;
        Show(owner, Loc.T("Keys_RevokeTitle"), Loc.T("Keys_Revoke"), [(Loc.F("Keys_Reason", FidoProtocol.MinReasonLength), reason)],
            Loc.F("Keys_RevokeHint", key.Label, key.Person),
            () =>
            {
                if (!FidoProtocol.ReasonValid(reason.Text)) return CoreText.Error(ErrorCodes.FidoReasonTooShort, FidoProtocol.MinReasonLength);
                result = reason.Text.Trim();
                return null;
            });
        return result;
    }

    /// <summary>
    /// Ablage im AD: Konto (vorbelegt mit der registrierenden Person) und Windows-Kennwort für das Schreiben. Nur für diesen
    /// Vorgang an den Dienst, nie gespeichert. null = abgebrochen.
    /// </summary>
    public static FidoDirectoryLogin? AskDirectoryLogin(Window owner, string user)
    {
        var account = new TextBox { Text = user };
        var password = new PasswordBox();
        FidoDirectoryLogin? result = null;
        Show(owner, Loc.T("Keys_DirectoryLoginTitle"), Loc.T("Keys_DirectoryLoginOk"),
            [(Loc.T("Keys_DirectoryUser"), account), (Loc.T("Keys_DirectoryPassword"), password)],
            Loc.T("Keys_DirectoryLoginHint"),
            () =>
            {
                if (account.Text.Trim().Length == 0 || password.Password.Length == 0) return CoreText.Error(ErrorCodes.FidoDirectoryCredentialRequired);
                result = new FidoDirectoryLogin(account.Text.Trim(), password.Password);
                return null;
            }, focus: user.Length > 0 ? 1 : 0);
        return result;
    }

    private static void Show(Window owner, string title, string okText, (string Label, Control Box)[] fields, string hint, Func<string?> ok, int focus = 0) =>
        FieldDialog.Create(owner, title, okText, fields, hint, ok, focus).ShowDialog();
}

/// <summary>Zeitraum und Ereignisse für den Protokollbericht.</summary>
internal static class AuditReportDialog
{
    public static (ReportPeriod Period, AuditReportEvents Events)? Ask(Window owner)
    {
        var (window, result) = Create(owner, DateOnly.FromDateTime(DateTime.Now));
        window.ShowDialog();
        return result();
    }

    /// <returns>Dialog und seine Antwort: null, solange niemand bestätigt hat.</returns>
    public static (Window Window, Func<(ReportPeriod Period, AuditReportEvents Events)?> Result) Create(Window owner, DateOnly today)
    {
        var culture = CultureInfo.CurrentCulture;
        var period = ReportPeriod.Of(null, null, today);
        var from = new TextBox { Text = period.From.ToString("d", culture) };
        var to = new TextBox { Text = period.To.ToString("d", culture) };
        var events = new ComboBox
        {
            SelectedValuePath = "Value", DisplayMemberPath = "Label", HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = Enum.GetValues<AuditReportEvents>().Select(e => new Choice(e, AuditReport.Name(e))).ToArray(),
            SelectedValue = AuditReportEvents.All,
        };
        (ReportPeriod, AuditReportEvents)? result = null;
        var window = FieldDialog.Create(owner, Loc.T("LogReport_Title"), Loc.T("LogReport_Create"),
            [(Loc.T("LogReport_From"), from), (Loc.T("LogReport_To"), to), (Loc.T("LogReport_Events"), events)], Loc.T("LogReport_Hint"),
            () =>
            {
                if (ReadDate(from.Text, culture) is not { } first) return Loc.F("LogReport_BadDate", from.Text, today.ToString("d", culture));
                if (ReadDate(to.Text, culture) is not { } last) return Loc.F("LogReport_BadDate", to.Text, today.ToString("d", culture));
                var chosen = new ReportPeriod(first, last);
                if (!chosen.IsValid) return CoreText.F("AuditReport_BadPeriod", first.ToString("d", culture), last.ToString("d", culture));
                result = (chosen, (AuditReportEvents)events.SelectedValue);
                return null;
            });
        return (window, () => result);
    }

    /// <summary>Tag, wie ihn die Sprache schreibt, oder JJJJ-MM-TT.</summary>
    private static DateOnly? ReadDate(string text, CultureInfo culture) =>
        DateOnly.TryParseExact(text.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ||
        DateOnly.TryParse(text, culture, DateTimeStyles.AllowWhiteSpaces, out d) ? d : null;
}

/// <summary>Einfacher Dialog wie beim Entsperr-Kennwort: Felder, Hinweis, OK prüft (Fehlertext oder null = fertig).</summary>
internal static class FieldDialog
{
    public static Window Create(Window owner, string title, string okText, (string Label, Control Box)[] fields, string hint, Func<string?> ok, int focus = 0)
    {
        var w = new Window
        {
            Owner = owner, Title = title, Width = 480, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
            FontFamily = (FontFamily)owner.FindResource("UiFont"),
        };
        w.SetResourceReference(Window.BackgroundProperty, "ApplicationBackgroundBrush");
        var stack = new StackPanel { Margin = new Thickness(24) };
        var hintText = new TextBlock { Text = hint, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(2, 0, 0, 12), Style = (Style)owner.FindResource("Caption") };
        stack.Children.Add(hintText);
        foreach (var (label, box) in fields)
        {
            stack.Children.Add(new TextBlock { Text = label, Style = (Style)owner.FindResource("Caption"), Margin = new Thickness(2, 8, 0, 6) });
            System.Windows.Automation.AutomationProperties.SetName(box, label);
            stack.Children.Add(box);
        }
        var err = new TextBlock { Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap };
        err.SetResourceReference(TextBlock.ForegroundProperty, "SystemFillColorCriticalBrush");
        stack.Children.Add(err);
        var okButton = new Button { Content = okText, Style = (Style)owner.FindResource("AccentButton"), MinWidth = 110, IsDefault = true };
        var cancel = new Button { Content = Loc.T("Common_Cancel"), MinWidth = 100, Margin = new Thickness(0, 0, 8, 0), IsCancel = true };
        okButton.Click += (_, _) =>
        {
            if (ok() is { } problem) { err.Text = problem; err.Visibility = Visibility.Visible; return; }
            w.Close();
        };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
        buttons.Children.Add(cancel);
        buttons.Children.Add(okButton);
        stack.Children.Add(buttons);
        w.Content = stack;
        w.SourceInitialized += (_, _) => ThemeManager.ApplyWindowChrome(w, mica: false);
        w.Loaded += (_, _) => fields[focus].Box.Focus();
        return w;
    }
}

/// <summary>Kleiner Dialog zum Festlegen des Entsperr-Kennworts.</summary>
internal static class PinDialog
{
    public static string? Ask(Window owner)
    {
        var w = new Window
        {
            Owner = owner, Title = Loc.T("Pin_Title"), Width = 440, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
            FontFamily = (FontFamily)owner.FindResource("UiFont"),
        };
        w.SetResourceReference(Window.BackgroundProperty, "ApplicationBackgroundBrush");
        var p1 = new PasswordBox();
        var p2 = new PasswordBox { Margin = new Thickness(0, 6, 0, 0) };
        var err = new TextBlock { Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap };
        err.SetResourceReference(TextBlock.ForegroundProperty, "SystemFillColorCriticalBrush");
        var ok = new Button { Content = Loc.T("Pin_Apply"), Style = (Style)owner.FindResource("AccentButton"), MinWidth = 110, IsDefault = true };
        var clear = new Button { Content = Loc.T("Pin_Remove"), MinWidth = 100, Margin = new Thickness(0, 0, 8, 0) };
        var cancel = new Button { Content = Loc.T("Common_Cancel"), MinWidth = 100, Margin = new Thickness(0, 0, 8, 0), IsCancel = true };

        string? result = null;
        ok.Click += (_, _) =>
        {
            if (p1.Password.Length < PinProvider.MinLength) { err.Text = CoreText.Error(ErrorCodes.PinTooShort, PinProvider.MinLength); err.Visibility = Visibility.Visible; return; }
            if (p1.Password != p2.Password) { err.Text = CoreText.Error(ErrorCodes.PinMismatch); err.Visibility = Visibility.Visible; return; }
            result = p1.Password; w.Close();
        };
        clear.Click += (_, _) => { result = ""; w.Close(); };

        var label = new TextBlock { Text = Loc.T("Pin_Label"), Style = (Style)owner.FindResource("Caption"), Margin = new Thickness(2, 0, 0, 6) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
        buttons.Children.Add(clear); buttons.Children.Add(cancel); buttons.Children.Add(ok);
        var stack = new StackPanel { Margin = new Thickness(24) };
        stack.Children.Add(label); stack.Children.Add(p1); stack.Children.Add(p2); stack.Children.Add(err); stack.Children.Add(buttons);
        w.Content = stack;
        w.SourceInitialized += (_, _) => ThemeManager.ApplyWindowChrome(w, mica: false);
        w.Loaded += (_, _) => p1.Focus();
        w.ShowDialog();
        return result;
    }
}

/// <summary>Schließen mit ungespeicherten Änderungen: speichern, verwerfen oder abbrechen.</summary>
internal static class UnsavedDialog
{
    public static UnsavedChoice Ask(Window owner)
    {
        var w = new Window
        {
            Owner = owner, Title = Loc.T("Footer_Unsaved"), Width = 460, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
            FontFamily = (FontFamily)owner.FindResource("UiFont"),
        };
        w.SetResourceReference(Window.BackgroundProperty, "ApplicationBackgroundBrush");
        var result = UnsavedChoice.Cancel;
        Button Choice(string text, UnsavedChoice choice)
        {
            var b = new Button { Content = text, MinWidth = 110, Margin = new Thickness(8, 0, 0, 0) };
            b.Click += (_, _) => { result = choice; w.Close(); };
            return b;
        }
        var save = Choice(Loc.T("Footer_Save"), UnsavedChoice.Save);
        save.Style = (Style)owner.FindResource("AccentButton");
        save.IsDefault = true;
        var cancel = Choice(Loc.T("Common_Cancel"), UnsavedChoice.Cancel);
        cancel.IsCancel = true;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
        buttons.Children.Add(cancel); buttons.Children.Add(Choice(Loc.T("Footer_Discard"), UnsavedChoice.Discard)); buttons.Children.Add(save);
        var stack = new StackPanel { Margin = new Thickness(24) };
        stack.Children.Add(new TextBlock { Text = Loc.T("Settings_UnsavedText"), Style = (Style)owner.FindResource("Body"), TextWrapping = TextWrapping.Wrap });
        stack.Children.Add(buttons);
        w.Content = stack;
        w.SourceInitialized += (_, _) => ThemeManager.ApplyWindowChrome(w, mica: false);
        w.Loaded += (_, _) => save.Focus();
        w.ShowDialog();
        return result;
    }
}

/// <summary>Begründung für eine Änderung der Einstellungen (Security.ReasonRequiredForConfigChanges), mit Liste der Änderungen.</summary>
internal static class ReasonDialog
{
    public static string? Ask(Window owner, int minLength, IReadOnlyList<ConfigChange> changes)
    {
        var w = new Window
        {
            Owner = owner, Title = Loc.T("Reason_Title"), Width = 520, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
            FontFamily = (FontFamily)owner.FindResource("UiFont"),
        };
        w.SetResourceReference(Window.BackgroundProperty, "ApplicationBackgroundBrush");
        var intro = new TextBlock { Text = Loc.F("Reason_Intro", changes.Count), Style = (Style)owner.FindResource("Caption"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(2, 0, 0, 6) };
        var list = new TextBox
        {
            Text = string.Join(Environment.NewLine, changes.Select(c => $"{c.Path}: {c.Old ?? ConfigDiff.NotSet} → {c.New ?? ConfigDiff.NotSet}")),
            IsReadOnly = true, TextWrapping = TextWrapping.NoWrap, MaxHeight = 160, MinHeight = 60,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        };
        var label = new TextBlock { Text = Loc.F("Prompt_ReasonLabel", minLength), Style = (Style)owner.FindResource("Caption"), Margin = new Thickness(2, 12, 0, 6) };
        var box = new TextBox { MaxLength = Reasons.MaxLength, MinHeight = 54, TextWrapping = TextWrapping.Wrap, VerticalContentAlignment = VerticalAlignment.Top };
        System.Windows.Automation.AutomationProperties.SetLabeledBy(box, label);
        var err = new TextBlock { Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap };
        err.SetResourceReference(TextBlock.ForegroundProperty, "SystemFillColorCriticalBrush");
        var ok = new Button { Content = Loc.T("Reason_Save"), Style = (Style)owner.FindResource("AccentButton"), MinWidth = 110, IsDefault = true };
        var cancel = new Button { Content = Loc.T("Common_Cancel"), MinWidth = 100, Margin = new Thickness(0, 0, 8, 0), IsCancel = true };

        string? result = null;
        ok.Click += (_, _) =>
        {
            if (!Reasons.IsSufficient(box.Text, minLength)) { err.Text = CoreText.Error(ErrorCodes.ReasonTooShort, minLength); err.Visibility = Visibility.Visible; return; }
            result = Reasons.Normalize(box.Text);
            w.Close();
        };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
        buttons.Children.Add(cancel); buttons.Children.Add(ok);
        var stack = new StackPanel { Margin = new Thickness(24) };
        stack.Children.Add(intro); stack.Children.Add(list); stack.Children.Add(label); stack.Children.Add(box); stack.Children.Add(err); stack.Children.Add(buttons);
        w.Content = stack;
        w.SourceInitialized += (_, _) => ThemeManager.ApplyWindowChrome(w, mica: false);
        w.Loaded += (_, _) => box.Focus();
        w.ShowDialog();
        return result;
    }
}

/// <summary>Autostart pro Benutzer über HKCU\...\Run.</summary>
internal static class Autostart
{
    private const string Key = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static bool IsEnabled
    {
        get
        {
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(Key);
                return k?.GetValue("Vitrine") is string;
            }
            catch { return false; }
        }
    }

    public static void Set(bool on)
    {
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey(Key, true);
            // --autostart: Läuft Vitrine schon (z. B. vom Dienst gestartet), beendet sich die zweite Instanz still
            if (on && Environment.ProcessPath is { } p) k.SetValue("Vitrine", $"\"{p}\" --autostart");
            else k.DeleteValue("Vitrine", false);
        }
        catch { }
    }
}
