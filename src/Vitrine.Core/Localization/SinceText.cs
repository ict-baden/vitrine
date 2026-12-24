// SPDX-License-Identifier: MIT
using System.Globalization;

namespace Vitrine.Core.Localization;

/// <summary>
/// Zeitpunkt in „Gesperrt seit …“ und „Verantwortlich: … seit …“: am selben Tag nur die Uhrzeit, sonst mit Datum. Nach einer
/// Nacht oder einem Wochenende sagte „seit 16:42“ sonst nicht, von welchem Tag die Rede ist.
/// </summary>
public static class SinceText
{
    /// <summary>In Ortszeit, in der Schreibweise von <paramref name="culture"/>.</summary>
    public static string Format(DateTimeOffset since, DateTimeOffset now, CultureInfo culture) =>
        since.LocalDateTime.ToString(SameDay(since, now) ? "t" : "g", culture);

    /// <summary>
    /// Muss ein Text, der seit <paramref name="shown"/> am Bildschirm steht, neu gesetzt werden? Nur einmal: beim ersten
    /// Tageswechsel nach <paramref name="since"/> kommt das Datum dazu, danach bleibt der Text gleich.
    /// </summary>
    public static bool Outdated(DateTimeOffset since, DateTimeOffset shown, DateTimeOffset now) => SameDay(since, shown) != SameDay(since, now);

    private static bool SameDay(DateTimeOffset a, DateTimeOffset b) => a.LocalDateTime.Date == b.LocalDateTime.Date;
}
