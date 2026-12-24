// SPDX-License-Identifier: MIT
using System.Globalization;
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Core.Governance;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Governance;

/// <summary>Protokollbericht aus erzeugten Protokollen in einem Temp-Ordner.</summary>
public sealed class AuditReportTests : IDisposable
{
    private static readonly TimeZoneInfo Berlin = TimeZoneInfo.FindSystemTimeZoneById("Europe/Berlin");
    private static readonly ReportPeriod October = new(new(2026, 10, 1), new(2026, 10, 31));
    private readonly TempDir _dir = new();
    private readonly UiCulture _culture = new("en");
    private DateTimeOffset _now;
    private readonly AuditLog _log;

    public AuditReportTests() => _log = new AuditLog(new AuditSettings { Directory = _dir.Path, EventLog = false }, "LAB\\operator", clock: () => _now);

    public void Dispose()
    {
        _culture.Dispose();
        _dir.Dispose();
    }

    private void Write(string utc, AuditEventType type = AuditEventType.Locked, string? actor = null, string? detail = null, Dictionary<string, string>? data = null)
    {
        _now = DateTimeOffset.Parse(utc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        Assert.NotNull(_log.Write(type, actor, detail: detail, data: data).Hash);
    }

    private AuditReport Build(ReportPeriod? period = null, AuditReportEvents events = AuditReportEvents.All, string? folder = null)
    {
        folder ??= _dir.Path;
        return AuditReport.Build(folder, period ?? October, events, AuditVerifier.VerifyFolder(folder, AuditVerifyOptions.ForPath(folder)), "LAB-PC-07", "LAB\\qa-lead",
            new DateTimeOffset(2026, 11, 2, 9, 15, 0, TimeSpan.Zero), "1.0.1", t => $"<{t}>", Berlin);
    }

    private static string[] Lines(string csv) => csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

    [Fact]
    public void Zeitraum_gilt_in_Ortszeit_auch_am_Monatswechsel()
    {
        Write("2026-08-15T10:00:00Z", detail: "August");
        Write("2026-09-30T21:59:59Z", detail: "30.9. 23:59");
        Write("2026-09-30T22:00:00Z", detail: "1.10. 0:00"); // steht in der Datei vom September
        Write("2026-10-15T10:00:00Z", detail: "Oktober");
        Write("2026-10-31T22:59:59Z", detail: "31.10. 23:59");
        Write("2026-10-31T23:00:00Z", detail: "1.11. 0:00"); // steht in der Datei vom Oktober
        Write("2026-11-01T08:00:00Z", detail: "November");
        var report = Build();
        Assert.Equal(["1.10. 0:00", "Oktober", "31.10. 23:59"], report.Entries.Select(e => e.Detail));
        Assert.True(report.Chain.Ok);
        Assert.Equal((7, 4), ((int)report.Chain.Entries, report.Files)); // geprüft wird der ganze Ordner
        Assert.Equal(["August"], Build(new(new(2026, 8, 1), new(2026, 8, 31))).Entries.Select(e => e.Detail));
        Assert.Equal(7, Build(new(new(2026, 8, 15), new(2026, 11, 1))).Entries.Count);
        Assert.Single(Build(new(new(2026, 11, 1), new(2026, 11, 1)), AuditReportEvents.All).Entries, e => e.Detail == "November");
    }

    [Fact]
    public void Doppelte_Stunde_der_Zeitumstellung_ist_zu_unterscheiden()
    {
        Write("2026-10-25T00:30:00Z");
        Write("2026-10-25T01:30:00Z");
        var lines = Lines(Build().ToCsv());
        Assert.Contains(",2026-10-25 02:30:00 +02:00,2026-10-25 00:30:00,", lines[1]);
        Assert.Contains(",2026-10-25 02:30:00 +01:00,2026-10-25 01:30:00,", lines[2]);
        Assert.Contains("2026-10-25 02:30:00 +01:00", Build().ToHtml("x.csv"));
    }

    [Theory]
    [InlineData(AuditReportEvents.Access, "Locked Unlocked UnlockFailed UnlockDenied UnlockBypass ResponsibilityChanged FidoKeyRejected FidoCloneSuspected")]
    [InlineData(AuditReportEvents.Signatures, "SignatureGranted SignatureFailed")]
    [InlineData(AuditReportEvents.Changes, "ConfigChanged FidoKeyRegistered FidoKeyRevoked AuditKeyRotated AuditFormatSwitched AuditDirectoryChanged")]
    [InlineData(AuditReportEvents.Problems, "Error FailureActionTriggered AgentLost AgentStartFailed SessionDisconnected DesktopSwitchDetected WindowsLockDetected SessionEndRefused AuditLocalMode FidoCloneSuspected")]
    public void Jede_Auswahl_enthaelt_genau_ihre_Ereignisse(AuditReportEvents events, string expected)
    {
        foreach (var type in Enum.GetValues<AuditEventType>()) Write("2026-10-05T10:00:00Z", type);
        Assert.Equal(expected.Split(' ').Order(), Build(events: events).Entries.Select(e => e.Event.ToString()).Order());
        Assert.Equal(Enum.GetValues<AuditEventType>(), Build().Entries.Select(e => e.Event));
    }

    /// <summary>Kommt ein Ereignis dazu, muss jemand entscheiden, in welche Auswahl es gehört.</summary>
    [Fact]
    public void Nur_Start_Ende_und_geoeffnete_Dialoge_stehen_in_keiner_Auswahl()
    {
        var groups = Enum.GetValues<AuditReportEvents>().Where(g => g != AuditReportEvents.All).ToList();
        var nowhere = Enum.GetValues<AuditEventType>().Where(t => !groups.Exists(g => AuditReport.Matches(g, new AuditEntry { Event = t })));
        Assert.Equal([AuditEventType.AppStarted, AuditEventType.AppStopped, AuditEventType.PromptShown, AuditEventType.PromptClosed, AuditEventType.ServiceStarted,
            AuditEventType.ServiceStopped, AuditEventType.AgentStopped, AuditEventType.AgentConnected], nowhere);
    }

    /// <summary>Der Dienst trägt eine Ablehnung selbst ein, die App schreibt dann keinen Fehlversuch dazu.</summary>
    [Theory]
    [InlineData("unlock", AuditReportEvents.Access)]
    [InlineData("admin", AuditReportEvents.Access)]
    [InlineData("signature", AuditReportEvents.Signatures)]
    [InlineData("registrar", AuditReportEvents.Changes)]
    [InlineData("registration", AuditReportEvents.Changes)]
    public void Abgelehnter_Sicherheitsschluessel_steht_bei_seinem_Zweck(string purpose, AuditReportEvents expected)
    {
        var e = new AuditEntry { Event = AuditEventType.FidoKeyRejected, Data = new() { ["purpose"] = purpose } };
        Assert.Equal([AuditReportEvents.All, expected], Enum.GetValues<AuditReportEvents>().Where(g => AuditReport.Matches(g, e)));
    }

    [Fact]
    public void Unlesbare_Zeilen_im_Zeitraum_sind_genannt()
    {
        Write("2026-09-10T10:00:00Z");
        File.AppendAllText(_dir.File("audit-2026-09.jsonl"), "{ kaputt im September\n");
        Write("2026-09-12T10:00:00Z");
        File.AppendAllText(_dir.File("audit-2026-09.jsonl"), "{ kaputt am Ende des Septembers\n");
        Write("2026-10-05T10:00:00Z");
        File.AppendAllText(_dir.File("audit-2026-10.jsonl"), "{ kaputt\n\nauch kaputt\n");
        Write("2026-10-06T10:00:00Z");
        var report = Build();
        Assert.Equal(2, report.Entries.Count);
        Assert.Equal(["audit-2026-10.jsonl:2", "audit-2026-10.jsonl:4"], report.Unreadable);
        Assert.False(report.Chain.Ok);
        var html = report.ToHtml("x.csv");
        Assert.Contains("missing from this report: 2 (audit-2026-10.jsonl:2, audit-2026-10.jsonl:4)", html);
        Assert.Contains("VIT-0020", html);
        Assert.Equal(["audit-2026-09.jsonl:2", "audit-2026-09.jsonl:4"], Build(new(new(2026, 9, 1), new(2026, 9, 30))).Unreadable);
        // Eine Datei, in der gar nichts lesbar ist, gehört zu ihrem Monat
        File.WriteAllText(_dir.File("audit-2026-12.jsonl"), "x\n");
        Assert.Single(Build(new(new(2026, 12, 1), new(2026, 12, 31))).Unreadable);
        Assert.Empty(Build(new(new(2026, 11, 1), new(2026, 11, 30))).Unreadable);
    }

    [Fact]
    public void Veraenderte_Kette_steht_oben_im_Bericht()
    {
        Write("2026-10-05T10:00:00Z", AuditEventType.Unlocked, "LAB\\operator");
        Write("2026-10-06T10:00:00Z");
        Assert.Contains("<p class=\"ok\">✓ Entries: 2 · chain complete", System.Net.WebUtility.HtmlDecode(Build().ToHtml("x.csv")));
        var file = _dir.File("audit-2026-10.jsonl");
        File.WriteAllText(file, File.ReadAllText(file).Replace("\"Actor\":\"LAB\\\\operator\"", "\"Actor\":\"LAB\\\\somebody\"", StringComparison.Ordinal));
        var report = Build();
        Assert.False(report.Chain.Ok);
        Assert.Contains("VIT-0022", report.ToHtml("x.csv"));
        Assert.Contains("<p class=\"bad\">✗ ", report.ToHtml("x.csv"));
        Assert.Equal(2, report.Entries.Count); // was da steht, steht im Bericht
    }

    [Fact]
    public void Inhalt_des_Protokolls_kann_weder_Seite_noch_Tabelle_veraendern()
    {
        Write("2026-10-05T10:00:00Z", AuditEventType.UnlockFailed, "<script>alert(1)</script>", "=1+1", new() { ["reason"] = "+cmd|' /C calc'!A0", ["code"] = "a,\"b\"\r\nc" });
        Write("2026-10-05T11:00:00Z", AuditEventType.UnlockFailed, "@SUM(A1)", "-2");
        var html = Build().ToHtml("x.csv");
        Assert.DoesNotContain("<script", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.DoesNotContain("http", html); // nichts von außen
        var csv = Build().ToCsv();
        Assert.Contains(",'=1+1,'+cmd|' /C calc'!A0,", csv);
        Assert.Contains(",'@SUM(A1),,'-2,", csv);
        Assert.Contains("\"code=a,\"\"b\"\"\r\nc\"\r\n", csv);
    }

    [Fact]
    public void Bericht_nennt_Rahmen_Summen_und_geaenderte_Werte()
    {
        Write("2026-10-05T10:00:00Z");
        Write("2026-10-05T10:05:00Z", AuditEventType.Unlocked, "LAB\\lead");
        Write("2026-10-05T11:00:00Z");
        Write("2026-10-05T12:00:00Z", AuditEventType.ConfigChanged, "LAB\\admin", "Settings saved: 1 change(s)",
            new() { ["changes"] = "1", ["reason"] = "Change request 12", ["Lock.IdleMinutes"] = "0 -> 10" });
        var html = Build().ToHtml("x.csv");
        Assert.Contains($"Vitrine audit log report – {Environment.MachineName}", html);
        Assert.Contains("10/1/2026 – 10/31/2026, time zone", html);
        Assert.Contains("LAB\\qa-lead", html);
        Assert.Contains("2026-11-02 09:15:00 UTC", html);
        Assert.Contains("<td>&lt;Locked&gt;</td><td><code>Locked</code></td><td>2</td>", html);
        Assert.Contains("Lock.IdleMinutes: 0 -&gt; 10", html);
        Assert.Contains("<td>Change request 12</td>", html);
        Assert.Contains("Reviewed by", html);
        Assert.Contains("Changes (settings, security keys, log key)", Build(events: AuditReportEvents.Changes).ToHtml("x.csv"));
        var none = Build(new(new(2026, 1, 1), new(2026, 1, 31)));
        Assert.Contains("No matching entries in this period.", none.ToHtml("x.csv"));
        Assert.Equal(["LAB-PC-07"], none.Machines);
        Assert.Single(Lines(none.ToCsv()));
    }

    [Fact]
    public void Bericht_in_der_Sprache_der_Oberflaeche()
    {
        Write("2026-10-05T10:00:00Z");
        using var _ = new UiCulture("de");
        var html = Build().ToHtml("x.csv");
        Assert.Contains("<html lang=\"de\">", html);
        Assert.Contains("Vitrine-Protokollbericht", html);
        Assert.Contains("01.10.2026 – 31.10.2026, Zeitzone", html);
        Assert.StartsWith("Rechner,Nr.,Ortszeit,UTC,", Build().ToCsv(), StringComparison.Ordinal);
    }

    [Fact]
    public void Netzkopie_mehrerer_Rechner_bleibt_je_Rechner_zusammen()
    {
        string Entry(string machine, long seq, string utc) => AuditFormat.Serialize(new AuditEntry
        {
            Seq = seq, Machine = machine, SessionUser = "x", Event = AuditEventType.Locked, Time = DateTimeOffset.Parse(utc, CultureInfo.InvariantCulture),
        }) + "\n";
        File.WriteAllText(_dir.File("LAB-PC-02-audit-2026-10.jsonl"), Entry("LAB-PC-02", 1, "2026-10-05T10:00:00Z") + Entry("LAB-PC-02", 2, "2026-10-20T10:00:00Z"));
        File.WriteAllText(_dir.File("LAB-PC-01-audit-2026-10.jsonl"), Entry("LAB-PC-01", 1, "2026-10-06T10:00:00Z"));
        File.WriteAllText(_dir.File("LAB-PC-01-audit-2026-09.jsonl"), Entry("LAB-PC-01", 7, "2026-09-30T23:00:00Z"));
        File.WriteAllText(_dir.File("notes.jsonl"), "x");
        var report = Build();
        Assert.Equal(["LAB-PC-01 7", "LAB-PC-01 1", "LAB-PC-02 1", "LAB-PC-02 2"], report.Entries.Select(e => $"{e.Machine} {e.Seq}"));
        Assert.Contains("Vitrine audit log report – LAB-PC-01, LAB-PC-02", report.ToHtml("x.csv"));
        Assert.Contains("<br><span class=\"sub\">LAB-PC-02</span>", report.ToHtml("x.csv"));
    }

    [Fact]
    public void Sehr_viele_Eintraege_stehen_nur_in_der_CSV()
    {
        Write("2026-10-05T10:00:00Z");
        var one = Build();
        AuditReport With(int count) => new()
        {
            Folder = one.Folder, Period = one.Period, Events = one.Events, Chain = one.Chain, Machines = one.Machines, Unreadable = [], Files = 1, GeneratedBy = "x",
            GeneratedAt = one.GeneratedAt, Version = "1", EventName = one.EventName, Entries = Enumerable.Repeat(one.Entries[0], count).ToList(), Zone = Berlin,
        };
        Assert.Contains("class=\"entries\"", With(AuditReport.MaxHtmlRows).ToHtml("x.csv"));
        var many = With(AuditReport.MaxHtmlRows + 1);
        var html = many.ToHtml("bericht & co.csv");
        Assert.DoesNotContain("class=\"entries\"", html);
        Assert.Contains("20,001 entries are too many for this page. All of them are in the file bericht &amp; co.csv.", html);
        Assert.Equal(AuditReport.MaxHtmlRows + 2, Lines(many.ToCsv()).Length);
    }

    [Fact]
    public void Lesen_geht_waehrend_der_Dienst_die_Datei_zum_Schreiben_offen_hat()
    {
        Write("2026-10-05T10:00:00Z");
        using (AuditLog.OpenAppendOnly(_dir.File("audit-2026-10.jsonl"))) Assert.Single(Build().Entries);
        // Sonst fehlte still ein Monat
        using (new FileStream(_dir.File("audit-2026-10.jsonl"), FileMode.Open, FileAccess.ReadWrite, FileShare.None)) Assert.ThrowsAny<IOException>(() => Build());
    }

    [Theory]
    [InlineData(null, null, "2026-11-01", "2026-11-30")] // Vormonat
    [InlineData("2026-10-01", "2026-12-31", "2026-10-01", "2026-12-31")]
    [InlineData("2026-12-03", null, "2026-12-03", "2026-12-24")]
    [InlineData(null, "2026-10-15", "2026-10-01", "2026-10-15")]
    public void Zeitraum_ohne_Angaben(string? from, string? to, string first, string last)
    {
        static DateOnly? Day(string? s) => s is null ? null : DateOnly.ParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture);
        Assert.Equal(new ReportPeriod(Day(first)!.Value, Day(last)!.Value), ReportPeriod.Of(Day(from), Day(to), new DateOnly(2026, 12, 24)));
        Assert.Equal(new ReportPeriod(new(2026, 12, 1), new(2026, 12, 31)), ReportPeriod.Of(null, null, new DateOnly(2027, 1, 1)));
        Assert.False(new ReportPeriod(new(2026, 2, 1), new(2026, 1, 31)).IsValid);
    }
}
