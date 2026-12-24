// SPDX-License-Identifier: MIT
using Vitrine.Abstractions;
using Vitrine.Core.Lock;

namespace Vitrine.Tests.Lock;

/// <summary>Hinweise unter dem Kennwortfeld des Entsperr-Dialogs (Prüfung vom 2026-12-23: Man sah weder Feststelltaste noch Belegung).</summary>
public sealed class KeyboardHintTests
{
    private static readonly string[] Two = ["Deutsch", "US"];

    [Theory]
    [InlineData(AuthInputKind.UsernamePassword)]
    [InlineData(AuthInputKind.Secret)]
    public void Mit_Kennwortfeld_Feststelltaste_und_Belegung(AuthInputKind input)
    {
        Assert.Equal(new KeyboardHint(true, "US"), KeyboardHint.For(new(true, "US", Two), input));
        Assert.Equal(new KeyboardHint(false, "Deutsch"), KeyboardHint.For(new(false, "Deutsch", Two), input));
    }

    [Fact]
    public void Ohne_Kennwortfeld_nichts() => Assert.Equal(KeyboardHint.None, KeyboardHint.For(new(true, "US", Two), AuthInputKind.External));

    [Fact]
    public void Belegung_nur_wenn_es_eine_andere_gibt()
    {
        Assert.Null(KeyboardHint.For(new(false, "Deutsch", ["Deutsch"]), AuthInputKind.Secret).Layout);
        // Deutsch und Englisch, beide mit deutscher Tastatur: Getippt wird dasselbe
        Assert.Null(KeyboardHint.For(new(false, "Deutsch", ["Deutsch", "Deutsch"]), AuthInputKind.Secret).Layout);
        Assert.Null(KeyboardHint.For(new(false, null, Two), AuthInputKind.Secret).Layout);
        Assert.Equal(KeyboardHint.None, KeyboardHint.For(KeyboardStatus.Unknown, AuthInputKind.Secret));
    }
}
