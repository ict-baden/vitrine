// SPDX-License-Identifier: MIT
using Vitrine.Core.Integration;

namespace Vitrine.Core.Audit;

/// <summary>
/// Längste Felder eines Eintrags der Sitzungs-App im Protokoll des Dienstes, an einer Stelle für beide Seiten: Die App
/// kürzt vor dem Senden (sonst wäre die Anfrage zu lang für die Pipe, und der Eintrag käme nie an), der Dienst beim
/// Eintragen (er verlässt sich nicht auf die App).
/// </summary>
public static class AuditLimits
{
    /// <summary>Actor, Method und jeder Wert in Data.</summary>
    public const int Field = PipeProtocol.MaxFieldLength;

    public const int Detail = 4000;

    public const int DataEntries = 32;

    public const int DataKey = 64;

    /// <summary>Kennzeichen in Data, wenn die App Werte weiter kürzen musste, als <see cref="Field"/> erlaubt.</summary>
    public const string Truncated = "truncated";

    /// <summary>Text ohne Steuerzeichen, gekürzt; leer = null.</summary>
    public static string? Text(string? s, int max)
    {
        var c = PipeProtocol.Clean(s);
        if (string.IsNullOrEmpty(c)) return null;
        if (c.Length <= max) return c;
        // Kein halbes Zeichen (Ersatzzeichenpaar) am Ende
        return char.IsHighSurrogate(c[max - 1]) ? c[..(max - 1)] : c[..max];
    }

    /// <summary>Data: höchstens <see cref="DataEntries"/> Einträge, Schlüssel und Werte bereinigt und gekürzt; leer = null.</summary>
    public static Dictionary<string, string>? Data(IEnumerable<KeyValuePair<string, string?>> data, int maxValue = Field)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        if (maxValue < Field) d[Truncated] = "true";
        foreach (var (k, v) in data)
        {
            if (d.Count >= DataEntries) break;
            if (Text(k, DataKey) is { } key && Text(v, maxValue) is { } value) d[key] = value;
        }
        return d.Count == 0 ? null : d;
    }

    /// <summary>Eintrag, wie ihn der Dienst übernimmt.</summary>
    public static AuditEntry Apply(AuditEntry e, int maxValue = Field) => e with
    {
        Actor = Text(e.Actor, Field), Method = Text(e.Method, Field), Detail = Text(e.Detail, Detail),
        Data = e.Data is null ? null : Data(e.Data.Select(p => KeyValuePair.Create(p.Key, (string?)p.Value)), maxValue),
    };
}
