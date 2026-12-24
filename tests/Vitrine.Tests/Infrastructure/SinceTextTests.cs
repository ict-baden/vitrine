// SPDX-License-Identifier: MIT
using System.Globalization;
using Vitrine.Core.Localization;

namespace Vitrine.Tests.Infrastructure;

/// <summary>„Gesperrt seit …“ über Nacht und übers Wochenende (Prüfung vom 2026-12-23: immer nur die Uhrzeit).</summary>
public sealed class SinceTextTests
{
    // Montag, 21.12.2026, Ortszeit des Testrechners
    private static readonly DateTimeOffset Monday = Local(21, 16, 42);

    private static DateTimeOffset Local(int day, int hour, int minute) => new(new DateTime(2026, 12, day, hour, minute, 0, DateTimeKind.Local));

    /// <summary>Uhrzeit und Datum trennt ICU je nach Fassung mit einem schmalen geschützten Leerzeichen („4:42 PM“).</summary>
    private static string Format(DateTimeOffset now, string language) =>
        SinceText.Format(Monday, now, CultureInfo.GetCultureInfo(language)).Replace('\u202F', ' ').Replace('\u00A0', ' ');

    [Theory]
    [InlineData("de", "16:42")]
    [InlineData("en", "4:42 PM")]
    [InlineData("es", "16:42")]
    [InlineData("fr", "16:42")]
    [InlineData("zh-Hans", "16:42")]
    public void Am_selben_Tag_nur_die_Uhrzeit(string language, string expected)
    {
        Assert.Equal(expected, Format(Monday, language));
        Assert.Equal(expected, Format(Local(21, 23, 59), language));
    }

    [Theory]
    [InlineData("de", "21.12.2026 16:42")]
    [InlineData("en", "12/21/2026 4:42 PM")]
    [InlineData("es", "21/12/2026 16:42")]
    [InlineData("fr", "21/12/2026 16:42")]
    [InlineData("zh-Hans", "2026/12/21 16:42")]
    public void An_einem_anderen_Tag_mit_Datum(string language, string expected)
    {
        Assert.Equal(expected, Format(Local(22, 0, 0), language)); // gestern, noch keine acht Stunden her
        Assert.Equal(expected, Format(Local(24, 16, 42), language)); // vor drei Tagen zur selben Uhrzeit
    }

    [Fact]
    public void Text_auf_dem_Schirm_aendert_sich_nur_beim_ersten_Tageswechsel()
    {
        Assert.False(SinceText.Outdated(Monday, Monday, Local(21, 23, 59)));
        Assert.True(SinceText.Outdated(Monday, Monday, Local(22, 0, 0)));
        Assert.False(SinceText.Outdated(Monday, Local(22, 0, 0), Local(22, 0, 1)));
        Assert.False(SinceText.Outdated(Monday, Local(22, 0, 0), Local(23, 0, 0)));
    }
}
