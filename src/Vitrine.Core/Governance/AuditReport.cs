// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Text;
using Vitrine.Core.Audit;
using Vitrine.Core.Localization;

namespace Vitrine.Core.Governance;

/// <summary>Auswahl der Ereignisse im Protokollbericht. Die Namen sind klein geschrieben die Werte von <c>--events</c>.</summary>
public enum AuditReportEvents
{
    All,
    /// <summary>Sperren, Entsperren, Fehlversuche und wer danach verantwortlich war.</summary>
    Access,
    Signatures,
    /// <summary>Einstellungen, Sicherheitsschlüssel, Schlüssel und Ordner des Protokolls.</summary>
    Changes,
    /// <summary>Fehler, Maßnahmen nach Fehlversuchen, Umgehungen und Ausfälle.</summary>
    Problems,
}

/// <summary>Zeitraum in Ortszeit, beide Tage eingeschlossen.</summary>
public readonly record struct ReportPeriod(DateOnly From, DateOnly To)
{
    public bool IsValid => From <= To;

    /// <summary>
    /// Ohne Angaben der Vormonat, denn den laufenden kann noch niemand abschließend durchsehen. Nur „von“: bis heute. Nur „bis“: ab
    /// dem Ersten desselben Monats.
    /// </summary>
    public static ReportPeriod Of(DateOnly? from, DateOnly? to, DateOnly today)
    {
        static DateOnly First(DateOnly d) => new(d.Year, d.Month, 1);
        return (from, to) switch
        {
            ({ } f, { } t) => new(f, t),
            ({ } f, null) => new(f, today),
            (null, { } t) => new(First(t), t),
            _ => new(First(today).AddMonths(-1), First(today).AddDays(-1)),
        };
    }
}

/// <summary>
/// Protokollbericht für die regelmäßige Durchsicht: die Einträge eines Zeitraums mit dem Ergebnis der Kettenprüfung, als HTML
/// (Lesen, Drucken, Unterschreiben) und CSV (Auswerten). Liest nur. Texte in der Sprache der Oberfläche; Kennungen und Details
/// bleiben, wie sie im Protokoll stehen.
/// </summary>
public sealed class AuditReport
{
    /// <summary>So viele Einträge stehen höchstens in der HTML-Seite; darüber nur die Übersicht, alle in der CSV-Datei.</summary>
    public const int MaxHtmlRows = 20_000;

    public required string Folder { get; init; }
    public required ReportPeriod Period { get; init; }
    public required AuditReportEvents Events { get; init; }
    public required AuditVerifyResult Chain { get; init; }

    /// <summary>Rechner, von denen die Einträge stammen (in einer Netzkopie können es mehrere sein).</summary>
    public required IReadOnlyList<string> Machines { get; init; }

    /// <summary>In der Reihenfolge des Protokolls, je Rechner.</summary>
    public required IReadOnlyList<AuditEntry> Entries { get; init; }

    /// <summary>Unlesbare Zeilen im Zeitraum als „Datei:Zeile“ – was dort stand, fehlt im Bericht.</summary>
    public required IReadOnlyList<string> Unreadable { get; init; }

    /// <summary>Protokolldateien im Ordner, auch außerhalb des Zeitraums.</summary>
    public required int Files { get; init; }

    public required string GeneratedBy { get; init; }
    public required DateTimeOffset GeneratedAt { get; init; }
    public required string Version { get; init; }

    /// <summary>Name eines Ereignisses in der Sprache der Oberfläche (die Texte gehören der App).</summary>
    public required Func<AuditEventType, string> EventName { get; init; }

    /// <summary>Zeitzone der Ortszeiten; andere nur in Tests.</summary>
    public TimeZoneInfo Zone { get; init; } = TimeZoneInfo.Local;

    /// <summary>
    /// Liest die Monatsdateien des Zeitraums (auch Netzkopien, <c>RECHNER-audit-…</c>), ohne den Dienst beim Schreiben zu stören.
    /// Wirft, wenn sich eine Datei nicht lesen lässt: Ein Bericht, dem still ein Monat fehlt, wäre schlimmer als keiner.
    /// </summary>
    /// <param name="chain">Ergebnis von <see cref="AuditVerifier.VerifyFolder"/> für <paramref name="folder"/>.</param>
    /// <param name="machine">Dieser Rechner; steht im Kopf, wenn es im Zeitraum keinen Eintrag gibt.</param>
    public static AuditReport Build(string folder, ReportPeriod period, AuditReportEvents events, AuditVerifyResult chain, string machine,
        string generatedBy, DateTimeOffset at, string version, Func<AuditEventType, string> eventName, TimeZoneInfo? zone = null)
    {
        zone ??= TimeZoneInfo.Local;
        var files = Directory.EnumerateFiles(folder, "*audit-*.jsonl").Where(f => AuditFormat.FileMonth(f) is not null)
            .Order(StringComparer.OrdinalIgnoreCase).ToList(); // je Rechner (Netzkopie: RECHNER-audit-…), darin nach Monat
        // Dateien gehen nach UTC-Monat, der Zeitraum nach Ortszeit: am Rand gehört die Datei daneben dazu
        var first = Month(period.From.AddDays(-1));
        var last = Month(period.To.AddDays(1));
        var entries = new List<AuditEntry>();
        var unreadable = new List<string>();
        var machines = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            var month = AuditFormat.FileMonth(file)!;
            if (string.CompareOrdinal(month, first) < 0 || string.CompareOrdinal(month, last) > 0) continue;
            long n = 0;
            var pending = new List<string>();
            // Eine unlesbare Zeile hat keine Zeit: Sie zählt, wenn der Eintrag davor oder danach im Zeitraum liegt
            bool? before = null;
            foreach (var line in AuditLog.ReadSnapshot(file))
            {
                n++;
                if (string.IsNullOrWhiteSpace(line)) continue;
                if (AuditLog.Parse(line) is not { } e) { pending.Add($"{Path.GetFileName(file)}:{n}"); continue; }
                var day = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(e.Time, zone).DateTime);
                bool inside = day >= period.From && day <= period.To;
                if (inside || before == true) unreadable.AddRange(pending);
                pending.Clear();
                before = inside;
                if (!inside) continue;
                machines.Add(e.Machine);
                if (Matches(events, e)) entries.Add(e);
            }
            if (before ?? (string.CompareOrdinal(month, Month(period.From)) >= 0 && string.CompareOrdinal(month, Month(period.To)) <= 0))
                unreadable.AddRange(pending);
        }
        return new AuditReport
        {
            Folder = folder, Period = period, Events = events, Chain = chain, Machines = machines.Count > 0 ? [.. machines] : [machine],
            Entries = entries, Unreadable = unreadable, Files = files.Count, GeneratedBy = generatedBy, GeneratedAt = at, Version = version,
            EventName = eventName, Zone = zone,
        };
    }

    private static string Month(DateOnly d) => d.ToString("yyyy-MM", CultureInfo.InvariantCulture);

    /// <summary>
    /// Gehört ein Eintrag zur Auswahl? Einträge können in mehreren stehen. Ablehnungen eines Sicherheitsschlüssels stehen dort, wo
    /// der Schlüssel gebraucht wurde – für sie gibt es keinen zusätzlichen Fehlversuch im Protokoll.
    /// </summary>
    public static bool Matches(AuditReportEvents events, AuditEntry e)
    {
        bool key = e.Event is AuditEventType.FidoKeyRejected or AuditEventType.FidoCloneSuspected;
        var purpose = key ? e.Data?.GetValueOrDefault("purpose") ?? "" : "";
        return events switch
        {
            AuditReportEvents.Access => e.Event is AuditEventType.Locked or AuditEventType.Unlocked or AuditEventType.UnlockFailed or AuditEventType.UnlockDenied
                or AuditEventType.UnlockBypass or AuditEventType.ResponsibilityChanged || key && purpose is not ("signature" or "registration" or "registrar"),
            AuditReportEvents.Signatures => e.Event is AuditEventType.SignatureGranted or AuditEventType.SignatureFailed || key && purpose == "signature",
            AuditReportEvents.Changes => e.Event is AuditEventType.ConfigChanged or AuditEventType.FidoKeyRegistered or AuditEventType.FidoKeyRevoked
                or AuditEventType.AuditKeyRotated or AuditEventType.AuditFormatSwitched or AuditEventType.AuditDirectoryChanged
                || key && purpose is "registration" or "registrar",
            AuditReportEvents.Problems => e.Event is AuditEventType.Error or AuditEventType.FailureActionTriggered or AuditEventType.AgentLost
                or AuditEventType.AgentStartFailed or AuditEventType.SessionDisconnected or AuditEventType.DesktopSwitchDetected
                or AuditEventType.WindowsLockDetected or AuditEventType.SessionEndRefused or AuditEventType.AuditLocalMode or AuditEventType.FidoCloneSuspected,
            _ => true,
        };
    }

    /// <summary>Name der Auswahl in der Sprache der Oberfläche.</summary>
    public static string Name(AuditReportEvents events) => events switch
    {
        AuditReportEvents.Access => CoreText.T("AuditReport_Events_Access"),
        AuditReportEvents.Signatures => CoreText.T("AuditReport_Events_Signatures"),
        AuditReportEvents.Changes => CoreText.T("AuditReport_Events_Changes"),
        AuditReportEvents.Problems => CoreText.T("AuditReport_Events_Problems"),
        _ => CoreText.T("AuditReport_Events_All"),
    };

    /// <summary>Ortszeit mit Abstand zu UTC: In der Nacht der Zeitumstellung gibt es eine Stunde zweimal.</summary>
    private string Local(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, Zone).ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);

    private static string? Reason(AuditEntry e) => e.Data?.GetValueOrDefault("reason");

    private static IEnumerable<KeyValuePair<string, string>> OtherData(AuditEntry e) => (e.Data ?? []).Where(d => d.Key != "reason");

    private const string Css = "body{max-width:none}.ok{color:#0b6a0b}.bad{color:#a4262c;font-weight:600}.sub{color:#555;font-size:9pt}" +
        ".entries{font-size:9pt}.entries td{overflow-wrap:anywhere}.entries td.n,.entries td.t{white-space:nowrap;overflow-wrap:normal}.count{width:auto}.sign{max-width:60em}" +
        "@page{size:A4 landscape;margin:12mm}thead{display:table-header-group}tr,.sign{break-inside:avoid}h2{break-after:avoid}";

    /// <param name="csvName">Name der CSV-Datei daneben.</param>
    public string ToHtml(string csvName)
    {
        static string H(string? s) => ReportHtml.H(s);
        var sb = new StringBuilder();
        void Head(params string[] titles)
        {
            sb.Append("<thead><tr>");
            foreach (var t in titles) sb.Append("<th>").Append(H(t)).Append("</th>");
            sb.Append("</tr></thead>\n<tbody>\n");
        }
        static string Two(string? main, string? sub) => string.IsNullOrEmpty(sub) ? H(main)
            : string.IsNullOrEmpty(main) ? $"<span class=\"sub\">{H(sub)}</span>" : $"{H(main)}<br><span class=\"sub\">{H(sub)}</span>";

        var c = CultureInfo.CurrentCulture;
        ReportHtml.Begin(sb, CoreText.F("AuditReport_Title", string.Join(", ", Machines)), Css);
        ReportHtml.Meta(sb, (CoreText.T("Report_Machine"), string.Join(", ", Machines)),
            (CoreText.T("AuditReport_Period"), CoreText.F("AuditReport_PeriodValue", Period.From.ToString("d", c), Period.To.ToString("d", c), Zone.DisplayName)),
            (CoreText.T("AuditReport_Events"), Name(Events)), (CoreText.T("AuditReport_Folder"), Folder),
            (CoreText.T("Report_GeneratedAt"), ReportHtml.Time(GeneratedAt)), (CoreText.T("Report_GeneratedBy"), GeneratedBy), (CoreText.T("Report_Version"), Version));
        sb.Append("<p>").Append(H(CoreText.T("AuditReport_Intro"))).Append("</p>\n");

        sb.Append("<h2>").Append(H(CoreText.T("AuditReport_Chain"))).Append("</h2>\n<p class=\"").Append(Chain.Ok ? "ok" : "bad").Append("\">")
          .Append(Chain.Ok ? "✓ " : "✗ ").Append(H(Chain.Message)).Append("</p>\n<p>").Append(H(CoreText.T("AuditReport_ChainScope"))).Append("</p>\n");
        foreach (var f in Chain.Fingerprints)
            sb.Append("<p>").Append(H(CoreText.T("AuditReport_Fingerprint"))).Append(": <code>").Append(H(f)).Append("</code></p>\n");
        if (Unreadable.Count > 0) sb.Append("<p class=\"bad\">").Append(H(UnreadableText())).Append("</p>\n");

        sb.Append("<h2>").Append(H(CoreText.T("AuditReport_Summary"))).Append("</h2>\n<table class=\"count\">\n");
        Head(CoreText.T("AuditReport_ColEvent"), CoreText.T("AuditReport_ColEventId"), CoreText.T("AuditReport_ColCount"));
        foreach (var g in Entries.GroupBy(e => e.Event).OrderByDescending(g => g.Count()).ThenBy(g => g.Key))
            sb.Append("<tr><td>").Append(H(EventName(g.Key))).Append("</td><td><code>").Append(g.Key).Append("</code></td><td>")
              .Append(H(g.Count().ToString("N0", c))).Append("</td></tr>\n");
        sb.Append("<tr><th>").Append(H(CoreText.T("AuditReport_Total"))).Append("</th><th></th><th>").Append(H(Entries.Count.ToString("N0", c)))
          .Append("</th></tr>\n</tbody>\n</table>\n");

        sb.Append("<h2>").Append(H(CoreText.T("AuditReport_Entries"))).Append("</h2>\n");
        if (Entries.Count == 0) sb.Append("<p>").Append(H(CoreText.T("AuditReport_NoEntries"))).Append("</p>\n");
        else if (Entries.Count > MaxHtmlRows)
            sb.Append("<p>").Append(H(CoreText.F("AuditReport_TooMany", Entries.Count.ToString("N0", c), csvName))).Append("</p>\n");
        else
        {
            bool several = Machines.Count > 1;
            sb.Append("<table class=\"entries\">\n");
            Head(CoreText.T("AuditReport_ColSeq"), $"{CoreText.T("AuditReport_ColTimeLocal")} / {CoreText.T("AuditReport_ColTimeUtc")}",
                CoreText.T("AuditReport_ColEvent"), $"{CoreText.T("AuditReport_ColActor")} / {CoreText.T("AuditReport_ColMethod")}",
                CoreText.T("AuditReport_ColDetail"), CoreText.T("AuditReport_ColReason"), CoreText.T("AuditReport_ColAssurance"),
                CoreText.T("AuditReport_ColSessionUser") + (several ? $" / {CoreText.T("Report_Machine")}" : ""));
            foreach (var e in Entries)
            {
                sb.Append("<tr><td class=\"n\">").Append(e.Seq).Append("</td><td class=\"t\">").Append(Two(Local(e.Time), $"{ReportHtml.Utc(e.Time)} UTC"));
                if (e.ClientTime is { } reported)
                    sb.Append("<br><span class=\"sub\">").Append(H($"{CoreText.T("AuditReport_ColClientTime")}: {ReportHtml.Utc(reported)}")).Append("</span>");
                sb.Append("</td><td>").Append(Two(EventName(e.Event), e.Event.ToString())).Append("</td><td>").Append(Two(e.Actor, e.Method)).Append("</td><td>").Append(H(e.Detail));
                // Geänderte Werte: Ohne sie sagt der Eintrag nur, wie viele es waren
                if (e.Event == AuditEventType.ConfigChanged)
                    foreach (var (k, v) in OtherData(e))
                        if (k != "changes") sb.Append("<br><span class=\"sub\">").Append(H($"{k}: {v}")).Append("</span>");
                sb.Append("</td><td>").Append(H(Reason(e))).Append("</td><td>").Append(H(e.Assurance)).Append("</td><td>")
                  .Append(Two(e.SessionUser, several ? e.Machine : null)).Append("</td></tr>\n");
            }
            sb.Append("</tbody>\n</table>\n");
        }
        ReportHtml.End(sb, CoreText.T("AuditReport_ApprovalText"));
        return sb.ToString();
    }

    /// <summary>Unlesbare Zeilen mit den ersten Fundstellen; leer = keine.</summary>
    public string UnreadableText() => Unreadable.Count == 0 ? ""
        : CoreText.F("AuditReport_Unreadable", Unreadable.Count, string.Join(", ", Unreadable.Take(10)) + (Unreadable.Count > 10 ? " …" : ""));

    /// <summary>Alle Einträge des Zeitraums, eine Zeile je Eintrag, mit allen Angaben des Protokolls außer Kette und Signatur.</summary>
    public string ToCsv()
    {
        var sb = new StringBuilder();
        ReportHtml.Line(sb, CoreText.T("Report_Machine"), CoreText.T("AuditReport_ColSeq"), CoreText.T("AuditReport_ColTimeLocal"), CoreText.T("AuditReport_ColTimeUtc"),
            CoreText.T("AuditReport_ColClientTime"), CoreText.T("AuditReport_ColEvent"), CoreText.T("AuditReport_ColEventId"), CoreText.T("AuditReport_ColActor"),
            CoreText.T("AuditReport_ColMethod"), CoreText.T("AuditReport_ColDetail"), CoreText.T("AuditReport_ColReason"), CoreText.T("AuditReport_ColAssurance"),
            CoreText.T("AuditReport_ColSession"), CoreText.T("AuditReport_ColSessionUser"), CoreText.T("AuditReport_ColData"));
        foreach (var e in Entries)
            ReportHtml.Line(sb, e.Machine, e.Seq.ToString(CultureInfo.InvariantCulture), Local(e.Time), ReportHtml.Utc(e.Time),
                e.ClientTime is { } reported ? ReportHtml.Utc(reported) : "", EventName(e.Event), e.Event.ToString(), e.Actor, e.Method, e.Detail, Reason(e),
                e.Assurance, e.Session?.ToString(CultureInfo.InvariantCulture), e.SessionUser, string.Join("; ", OtherData(e).Select(d => $"{d.Key}={d.Value}")));
        return sb.ToString();
    }
}
