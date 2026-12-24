// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Core.Governance;
using Vitrine.Platform;
using Vitrine.Tests.TestSupport;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>Protokollbericht: Dateien, Dialog und Namen der Ereignisse (Inhalt: AuditReportTests).</summary>
[Collection(WpfCollection.Name)]
public sealed class AuditReportsTests : IDisposable
{
    private static readonly ReportPeriod October = new(new(2026, 10, 1), new(2026, 10, 31));
    private readonly TempDir _dir = new();
    private readonly UiCulture _culture = new("en");
    private string Logs => _dir.File("logs");

    public void Dispose()
    {
        _culture.Dispose();
        _dir.Dispose();
    }

    private void WriteLog()
    {
        var log = new AuditLog(new AuditSettings { Directory = Logs, EventLog = false }, "LAB\\operator", clock: () => new DateTimeOffset(2026, 10, 5, 10, 0, 0, TimeSpan.Zero));
        log.Write(AuditEventType.Unlocked, "LAB\\jösé", "windows");
    }

    [Fact]
    public void Html_mit_Csv_daneben_oder_nur_Csv()
    {
        WriteLog();
        var (report, files) = AuditReports.Write(_dir.File("r.html"), Logs, October, AuditReportEvents.All, "LAB\\qa");
        Assert.Equal([_dir.File("r.html"), _dir.File("r.csv")], files);
        Assert.Contains("<td>Unlocked<br>", File.ReadAllText(files[0]));
        Assert.Equal([0xEF, 0xBB, 0xBF], File.ReadAllBytes(files[1])[..3]); // Excel erkennt UTF-8 am BOM
        Assert.Contains("LAB\\jösé", File.ReadAllText(files[1]));
        Assert.StartsWith($"Audit log report written: r.html, r.csv{Environment.NewLine}Entries in the report: 1{Environment.NewLine}Entries: 1",
            AuditReports.Message(report, files.Select(f => Path.GetFileName(f)!), ", "), StringComparison.Ordinal);
        Assert.Equal([_dir.File("only.CSV")], AuditReports.Write(_dir.File("only.CSV"), Logs, October, AuditReportEvents.All, "x").Files);
        Assert.False(File.Exists(_dir.File("only.html")));
        Assert.Equal("vitrine-audit-LAB-PC-07-2026-10-01-2026-10-31.html", AuditReports.FileName("LAB-PC-07", October));
    }

    [Fact]
    public void Ohne_Protokoll_mit_falschem_Zeitraum_oder_ueber_ein_Protokoll_entsteht_nichts()
    {
        Directory.CreateDirectory(Logs);
        var file = _dir.File("r.html");
        Assert.Contains("No audit log yet", Assert.Throws<FileNotFoundException>(() => AuditReports.Write(file, Logs, October, AuditReportEvents.All, "x")).Message);
        Assert.ThrowsAny<IOException>(() => AuditReports.Write(file, _dir.File("missing"), October, AuditReportEvents.All, "x"));
        WriteLog();
        Assert.Contains("10/31/2026 is after the end date 10/1/2026", Assert.Throws<ArgumentException>(() =>
            AuditReports.Write(file, Logs, new(October.To, October.From), AuditReportEvents.All, "x")).Message);
        var log = Path.Combine(Logs, "audit-2026-10.jsonl");
        var before = File.ReadAllText(log);
        Assert.Throws<ArgumentException>(() => AuditReports.Write(log, Logs, October, AuditReportEvents.All, "x"));
        Assert.Equal(before, File.ReadAllText(log));
        Assert.False(File.Exists(file));
        Assert.Single(Directory.GetFiles(Logs));
    }

    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    [InlineData("es")]
    [InlineData("fr")]
    [InlineData("zh-Hans")]
    public void Jedes_Ereignis_hat_einen_Namen(string language)
    {
        using var _ = new UiCulture(language);
        var names = Enum.GetValues<AuditEventType>().Select(t => (Type: t, Name: Loc.Event(t))).ToList();
        // „Error“ heißt auf Englisch und Spanisch genauso, „Locked“ und „Unlocked“ auf Englisch
        Assert.DoesNotContain(names, n => n.Name == n.Type.ToString() && n.Type is not (AuditEventType.Error or AuditEventType.Locked or AuditEventType.Unlocked));
        Assert.Equal(names.Count, names.Select(n => n.Name).Distinct().Count());
    }

    [Fact]
    public Task Dialog_schlaegt_den_Vormonat_vor_und_prueft_die_Eingabe() => WpfHost.RunAsync(() =>
    {
        using var _ = new UiCulture("de-DE");
        WpfHost.UseAppResources();
        var owner = new Window { ShowInTaskbar = false, ShowActivated = false, Left = -32000, Top = -32000, Width = 10, Height = 10, WindowStartupLocation = WindowStartupLocation.Manual };
        owner.Show();
        var (dialog, result) = AuditReportDialog.Create(owner, new DateOnly(2026, 12, 15));
        bool closed = false;
        dialog.Closed += (_, _) => closed = true;
        var panel = (StackPanel)dialog.Content;
        var boxes = panel.Children.OfType<TextBox>().ToList();
        var events = panel.Children.OfType<ComboBox>().Single();
        var error = panel.Children.OfType<TextBlock>().Last();
        var ok = panel.Children.OfType<StackPanel>().Single().Children.OfType<Button>().Single(b => b.IsDefault);
        void Click() => ok.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

        Assert.Equal(["01.11.2026", "30.11.2026"], boxes.Select(b => b.Text));
        Assert.Equal(5, events.Items.Count);
        boxes[0].Text = "31.11.2026";
        Click();
        Assert.Equal("„31.11.2026“ ist kein Datum. Beispiel: 15.12.2026", error.Text);
        boxes[0].Text = "1.12.2026";
        Click();
        Assert.Contains("liegt nach dem Ende", error.Text, StringComparison.Ordinal);
        Assert.Null(result());
        Assert.False(closed);
        boxes[0].Text = " 2026-10-01 ";
        events.SelectedValue = AuditReportEvents.Signatures;
        Click();
        Assert.True(closed);
        Assert.Equal((new ReportPeriod(new(2026, 10, 1), new(2026, 11, 30)), AuditReportEvents.Signatures), result());
        owner.Close();
        return Task.CompletedTask;
    });
}
