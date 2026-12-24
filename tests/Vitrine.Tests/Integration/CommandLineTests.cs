// SPDX-License-Identifier: MIT
using System.Text.RegularExpressions;
using Vitrine.Core.Governance;
using Vitrine.Core.Integration;
using Vitrine.Core.Localization;
using Vitrine.Core.Service;
using Vitrine.Tests.Infrastructure;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Integration;

/// <summary>Befehlszeile: alles Dokumentierte gilt weiter, Vertipptes und Unvollständiges ist ein Fehler.</summary>
public sealed partial class CommandLineTests
{
    [Theory]
    [InlineData]
    [InlineData("")]
    [InlineData("--help")]
    [InlineData("--lock")]
    [InlineData(" --LOCK ")]
    [InlineData("--settings")]
    [InlineData("--verify-log", @"C:\Logs\audit-2026-12.jsonl")]
    [InlineData("--verify-log", @"C:\Logs", "--quiet")]
    [InlineData("--quiet", "--keys", "keys.json", "--verify-log", @"\\server\share\audit.jsonl")]
    [InlineData("--verify-log", "/mnt/logs")] // Pfad, kein Bildschirmschoner
    [InlineData("--export-audit-key")]
    [InlineData("--export-audit-key", "keys.json")]
    [InlineData("--rotate-audit-key")]
    [InlineData("--register-eventlog")]
    [InlineData("--authorization-report", "report.html", "--quiet")]
    [InlineData("--authorization-report")] // meldet selbst VIT-0435, Exitcode 1
    [InlineData("--authorization-report", "--quiet")]
    [InlineData("--audit-report", "report.html")]
    [InlineData("--audit-report", "report.csv", "--from", "2026-10-01", "--to", "2026-12-31", "--events", "Access", "--log", @"\\server\audit$", "--keys", "keys.json", "--quiet")]
    [InlineData("--screenshots", "shots", "--theme", "dark")]
    [InlineData("--screenshots", "shots", "--mica")]
    [InlineData("--apply-config", @"C:\Temp\vitrine.json", "--sha256", "ABCD")]
    [InlineData("--apply-config", @"C:\Temp\vitrine.json")] // meldet selbst VIT-0014, Exitcode 1
    [InlineData("--watchdog", "1234")]
    [InlineData("--service")]
    [InlineData("--agent")]
    [InlineData("--agent", "--lock")]
    [InlineData("--autostart")]
    [InlineData("/s")]
    [InlineData("/S")]
    [InlineData("/c")]
    [InlineData("/c:1234")]
    [InlineData("/p", "1234")]
    [InlineData("/P:1234")]
    public void Jeder_dokumentierte_Aufruf_ist_gueltig(params string[] args) => Assert.Empty(CommandLine.Parse(args).Errors);

    [Theory]
    [InlineData("--look", "--look")]
    [InlineData("--verify-logs", "--verify-logs", "log.jsonl", "--quiet")] // vertippt: endete mit 0 wie „intakt“
    [InlineData("--verify-log", "--verify-log")]
    [InlineData("--verify-log", "--verify-log", "")]
    [InlineData("--verify-log", "--verify-log", "--quiet")]
    [InlineData("--keys", "--verify-log", "log.jsonl", "--keys")]
    [InlineData("--keys", "--keys", "keys.json", "--quiet")] // --verify-log vergessen
    [InlineData("--audit-report", "--audit-report", "--quiet")]
    [InlineData("--from 2026-13-01", "--audit-report", "r.html", "--from", "2026-13-01")]
    [InlineData("--to 31.12.2026", "--audit-report", "r.html", "--to", "31.12.2026")]
    [InlineData("--from", "--audit-report", "r.html", "--from")]
    [InlineData("--events login", "--audit-report", "r.html", "--events", "login")]
    [InlineData("--events 1", "--audit-report", "r.html", "--events", "1")]
    [InlineData("--events access,changes", "--audit-report", "r.html", "--events", "access,changes")]
    [InlineData("--from", "--from", "2026-10-01")]
    [InlineData("--log", "--verify-log", "audit.jsonl", "--log", "logs")]
    [InlineData("--screenshots", "--screenshots", "--theme", "dark")]
    [InlineData("--theme", "--screenshots", "shots", "--theme")]
    [InlineData("--apply-config", "--apply-config")]
    [InlineData("--watchdog", "--watchdog")]
    [InlineData("--watchdog abc", "--watchdog", "abc")]
    [InlineData(@"Files\Logs\audit.jsonl", "--verify-log", @"C:\Program", @"Files\Logs\audit.jsonl")] // Anführungszeichen vergessen
    [InlineData("-lock", "-lock")]
    [InlineData("/settings", "/settings")] // sperrte, weil es mit /s beginnt
    [InlineData("/x", "/x")]
    [InlineData("1234", "1234")]
    public void Unbekannt_oder_unvollstaendig_ist_ein_Fehler(string expected, params string[] args)
    {
        var cli = CommandLine.Parse(args);
        Assert.Contains(expected, cli.Errors);
        Assert.False(cli.WantsLock);
    }

    [Fact]
    public void Werte_kommen_mit_dem_ersten_Schalter()
    {
        var cli = CommandLine.Parse(["--Verify-Log", " a.jsonl ", "--verify-log", "b.jsonl", "--QUIET"]);
        Assert.Equal("a.jsonl", cli.Value("--verify-log"));
        Assert.True(cli.Has("--quiet"));
        Assert.Null(cli.Value("--keys"));
        Assert.False(cli.Has("--lock"));
        // Vorher galt „--quiet“ als Dateiname
        Assert.Null(CommandLine.Parse(["--export-audit-key", "--quiet"]).Value("--export-audit-key"));
    }

    [Fact]
    public void Werte_des_Protokollberichts()
    {
        var cli = CommandLine.Parse(["--audit-report", "r.html", "--from", "2026-10-01", "--EVENTS", "Signatures"]);
        Assert.Equal((new DateOnly(2026, 10, 1), null, AuditReportEvents.Signatures), (cli.Date("--from"), cli.Date("--to"), cli.Events));
        Assert.Equal(AuditReportEvents.All, CommandLine.Parse(["--audit-report", "r.html"]).Events);
        // Die Kurzhilfe nennt alle Werte
        Assert.Contains($"--events {string.Join('|', Enum.GetNames<AuditReportEvents>()).ToLowerInvariant()}]",
            LocalizationTests.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Resources/UiStrings.resx"))["Cli_Help"], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData('s', "/s")]
    [InlineData('s', "/S")]
    [InlineData('p', "/p", "1234")]
    [InlineData('c', "/c:1234")]
    [InlineData('c')]
    public void Bildschirmschoner(char mode, params string[] args)
    {
        var cli = CommandLine.Parse(args);
        Assert.Equal(args.Length == 0 ? null : mode, cli.Screensaver);
        Assert.Equal(args.Length > 0 && mode == 's', cli.WantsLock);
    }

    /// <summary>Ein Fehler daneben darf eine Sperre nicht verhindern (geplante Aufgabe, Verknüpfung); gemeldet wird er trotzdem.</summary>
    [Theory]
    [InlineData("--lock", "--now")]
    [InlineData("--agent", "--lock", "--foo")]
    [InlineData("/s", "--foo")]
    public void Gesperrt_wird_auch_mit_falschen_weiteren_Argumenten(params string[] args)
    {
        var cli = CommandLine.Parse(args);
        Assert.True(cli.WantsLock);
        Assert.Single(cli.Errors);
    }

    /// <summary>Dienst und Wächter erkennt <see cref="HelperMode"/> vorher; ein Wächter ohne Prozessnummer kommt hier als Fehler an.</summary>
    [Theory]
    [InlineData("--watchdog")]
    [InlineData("--watchdog", "abc")]
    [InlineData("--watchdog", "--settings")]
    public void Waechter_ohne_Prozessnummer_startet_nichts(params string[] args)
    {
        Assert.Equal(HelperKind.None, HelperMode.Detect(args).Kind);
        Assert.NotEmpty(CommandLine.Parse(args).Errors);
    }

    [Fact]
    public void Kurzhilfe_und_Doku_nennen_dieselben_Schalter()
    {
        var all = CommandLine.Switches.Select(s => s.Name).ToHashSet();
        var shown = CommandLine.Switches.Where(s => !s.Internal).Select(s => s.Name).Order(StringComparer.Ordinal).ToList();
        foreach (var code in UiLanguage.Supported)
        {
            var file = code == UiLanguage.Fallback ? "UiStrings.resx" : $"UiStrings.{code}.resx";
            var help = LocalizationTests.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Resources", file))["Cli_Help"];
            Assert.Equal(shown, Names(help));
        }
        var doc = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/command-line.md"));
        var overview = doc[doc.IndexOf("```text", StringComparison.Ordinal)..];
        overview = overview[..overview.IndexOf("\n```", StringComparison.Ordinal)];
        Assert.Subset(all, Names(overview).ToHashSet());
        Assert.Empty(all.Except(Names(doc)));
    }

    private static List<string> Names(string text) => SwitchName().Matches(text).Select(m => m.Value).Distinct().Order(StringComparer.Ordinal).ToList();

    [GeneratedRegex(@"(?<![\w-])--[a-z][a-z0-9-]*")]
    private static partial Regex SwitchName();
}
