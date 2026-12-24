// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Net;
using System.Text;
using Vitrine.Core.Localization;

namespace Vitrine.Core.Governance;

/// <summary>
/// Gemeinsame Teile der Berichte (Berechtigungen, Protokoll): eine HTML-Seite ohne Skripte und ohne Verweise nach außen, zum
/// Lesen, Drucken und Unterschreiben, und CSV. Alles aus Konfiguration und Protokoll geht durch <see cref="H"/> bzw.
/// <see cref="Cell"/>.
/// </summary>
internal static class ReportHtml
{
    public static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    /// <param name="css">Zusätzliche Regeln dieses Berichts.</param>
    public static void Begin(StringBuilder sb, string title, string css = "")
    {
        var lang = CultureInfo.CurrentUICulture.Name;
        sb.Append("<!DOCTYPE html>\n<html lang=\"").Append(H(lang.Length == 0 ? "en" : lang)).Append("\">\n<head>\n<meta charset=\"utf-8\">\n<title>")
          .Append(H(title)).Append("</title>\n<style>\n")
          .Append("body{font-family:'Segoe UI',Arial,sans-serif;font-size:10.5pt;color:#1b1b1b;margin:2em;max-width:60em}")
          .Append("h1{font-size:16pt;margin-bottom:.2em}h2{font-size:12.5pt;margin-top:1.6em;border-bottom:1px solid #999}")
          .Append("table{border-collapse:collapse;width:100%}th,td{border:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top}")
          .Append("th{background:#eee}td.src{white-space:nowrap;color:#555}ul{margin:.2em 0 0 1.2em;padding:0}code{font-size:9.5pt}")
          .Append(".meta td{border:none;padding:1px 12px 1px 0}.sign td{height:3em;vertical-align:bottom}")
          .Append(css)
          .Append("@media print{body{margin:0}}\n</style>\n</head>\n<body>\n<h1>").Append(H(title)).Append("</h1>\n");
    }

    /// <summary>Angaben unter der Überschrift: Bezeichnung und Wert.</summary>
    public static void Meta(StringBuilder sb, params (string Label, string Value)[] rows)
    {
        sb.Append("<table class=\"meta\">\n");
        foreach (var (label, value) in rows) sb.Append("<tr><td>").Append(H(label)).Append("</td><td>").Append(H(value)).Append("</td></tr>\n");
        sb.Append("</table>\n");
    }

    /// <summary>Unterschriften (Erstellt, Geprüft, Freigegeben) und das Ende der Seite.</summary>
    public static void End(StringBuilder sb, string approvalText)
    {
        sb.Append("<h2>").Append(H(CoreText.T("Report_Approval"))).Append("</h2>\n<p>").Append(H(approvalText))
          .Append("</p>\n<table class=\"sign\">\n<tr><th>").Append(H(CoreText.T("Report_Role"))).Append("</th><th>")
          .Append(H(CoreText.T("Report_SignName"))).Append("</th><th>").Append(H(CoreText.T("Report_SignDate"))).Append("</th><th>")
          .Append(H(CoreText.T("Report_Signature"))).Append("</th></tr>\n");
        foreach (var role in new[] { CoreText.T("Report_SignPreparedBy"), CoreText.T("Report_SignReviewedBy"), CoreText.T("Report_SignApprovedBy") })
            sb.Append("<tr><td>").Append(H(role)).Append("</td><td></td><td></td><td></td></tr>\n");
        sb.Append("</table>\n</body>\n</html>\n");
    }

    /// <summary>Zeitpunkt der Erstellung: lokal und UTC.</summary>
    public static string Time(DateTimeOffset at) => at.ToLocalTime().ToString("f", CultureInfo.CurrentCulture) + " (" + Utc(at) + " UTC)";

    public static string Utc(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    /// <summary>Zeile nach RFC 4180 (Komma, Anführungszeichen, CRLF).</summary>
    public static void Line(StringBuilder sb, params string?[] cells)
    {
        for (int i = 0; i < cells.Length; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(Cell(cells[i] ?? ""));
        }
        sb.Append("\r\n");
    }

    /// <summary>Zelle nach RFC 4180; führende =, +, -, @ entschärft (keine Formeln beim Öffnen in Tabellenprogrammen).</summary>
    public static string Cell(string s)
    {
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r') s = "'" + s;
        return s.IndexOfAny([',', '"', '\r', '\n', ';']) >= 0 ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : s;
    }
}
