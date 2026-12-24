// SPDX-License-Identifier: MIT
using System.Windows.Input;
using Vitrine.Services.Interop;
using Vitrine.Services.Lock;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Windows;

/// <summary>Tastenkürzel lesen, schreiben und in der Sprache der Oberfläche anzeigen (nur unter Windows: WPF-Tasten).</summary>
public sealed class HotkeyTests
{
    [Theory]
    [InlineData("Ctrl+Alt+L", Native.MOD_CONTROL | Native.MOD_ALT, 0x4C)]
    [InlineData("Strg + Umschalt + 1", Native.MOD_CONTROL | Native.MOD_SHIFT, 0x31)]
    [InlineData("Win+F12", Native.MOD_WIN, 0x7B)]
    [InlineData("Strg+Umschalt+Entf", Native.MOD_CONTROL | Native.MOD_SHIFT, 0x2E)]
    [InlineData("Ctrl+Shift+Del", Native.MOD_CONTROL | Native.MOD_SHIFT, 0x2E)]
    [InlineData("Strg+Alt+Einfg", Native.MOD_CONTROL | Native.MOD_ALT, 0x2D)]
    [InlineData("Ctrl+Alt+Ins", Native.MOD_CONTROL | Native.MOD_ALT, 0x2D)]
    [InlineData("Ctrl+Alt+Pos1", Native.MOD_CONTROL | Native.MOD_ALT, 0x24)]
    [InlineData("Strg+Alt+Ende", Native.MOD_CONTROL | Native.MOD_ALT, 0x23)]
    [InlineData("Strg+Alt+Bild auf", Native.MOD_CONTROL | Native.MOD_ALT, 0x21)]
    [InlineData("Strg+Alt+BildAb", Native.MOD_CONTROL | Native.MOD_ALT, 0x22)]
    [InlineData("Ctrl+Alt+PgUp", Native.MOD_CONTROL | Native.MOD_ALT, 0x21)]
    [InlineData("Ctrl+Alt+PgDn", Native.MOD_CONTROL | Native.MOD_ALT, 0x22)]
    [InlineData("Win+Leertaste", Native.MOD_WIN, 0x20)]
    public void Liest_englische_und_deutsche_Namen(string text, uint mods, uint vk)
    {
        var hk = Hotkey.Parse(text);
        Assert.Equal(mods, hk.Modifiers);
        Assert.Equal(vk, hk.VirtualKey);
    }

    [Fact]
    public void Leer_oder_unbekannt_ist_kein_Kuerzel()
    {
        Assert.True(Hotkey.Parse("").IsEmpty);
        Assert.True(Hotkey.Parse("Ctrl+Alt+Gibtsnicht").IsEmpty);
    }

    [Theory]
    [InlineData("AltGr+L")] // war das bloße L: jedes getippte L hätte gesperrt
    [InlineData("Ctrl+Foo+L")]
    [InlineData("Ctrl+Alt+44")] // Zahl der Aufzählung, nicht Taste
    [InlineData("Ctrl+Alt+A,B")]
    public void Unbekannter_Teil_macht_das_ganze_Kuerzel_ungueltig(string text) => Assert.True(Hotkey.Parse(text).IsEmpty);

    [Theory]
    [InlineData("Ctrl-Alt-L")]
    [InlineData("Ctrl+Alt+Lx")]
    [InlineData("AltGr+L")]
    [InlineData("Ctrl+Alt")]
    public void Unlesbares_Kuerzel_wird_gemeldet(string text)
    {
        using (new UiCulture("de")) Assert.Equal($"Tastenkürzel: „{text}“ ist nicht lesbar und wird übergangen. (VIT-0015)", Hotkey.Problem(text));
        using (new UiCulture("en")) Assert.Equal($"Shortcut: “{text}” cannot be read and is ignored. (VIT-0015)", Hotkey.Problem(text));
    }

    [Theory]
    [InlineData("Ctrl+Alt+Del")]
    [InlineData("Strg+Alt+Entf")]
    public void Strg_Alt_Entf_wird_abgelehnt(string text)
    {
        using var _ = new UiCulture("en");
        var problem = Hotkey.Problem(text);
        Assert.StartsWith("Windows keeps Ctrl + Alt + ", problem, StringComparison.Ordinal);
        Assert.EndsWith("(VIT-0015)", problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("Ctrl+Alt+L")]
    [InlineData("F12")]
    public void Leeres_oder_brauchbares_Kuerzel_ist_kein_Fehler(string? text) => Assert.Null(Hotkey.Problem(text));

    /// <summary>Was die Einstellungen beim Drücken aufzeichnen, muss sich wieder lesen lassen.</summary>
    [Fact]
    public void Jede_aufgezeichnete_Taste_wird_wieder_gelesen()
    {
        foreach (var key in Enum.GetValues<Key>().Where(k => KeyInterop.VirtualKeyFromKey(k) != 0))
        {
            var hk = Hotkey.Parse(Hotkey.Format(ModifierKeys.Control | ModifierKeys.Shift, key));
            Assert.True(hk.VirtualKey == (uint)KeyInterop.VirtualKeyFromKey(key), $"{key}: {Hotkey.Format(ModifierKeys.Control, key)}");
        }
    }

    [Theory]
    [InlineData("Ctrl+Alt+L", true)]
    [InlineData("F12", true)]
    [InlineData("Ctrl+Shift+Delete", true)]
    [InlineData("", false)]
    [InlineData("Ctrl-Alt-L", false)]
    [InlineData("Ctrl+Alt", false)]
    [InlineData("Ctrl+LeftAlt", false)] // Alt zählt beim Drücken zu den Modifikatoren
    [InlineData("Ctrl+Alt+Delete", false)] // gibt Windows nie weiter
    public void Kuerzel_das_waehrend_der_Sperre_ankommen_kann(string text, bool usable) => Assert.Equal(usable, Hotkey.Parse(text).Usable);

    [Fact]
    public void Speichert_englisch_zeigt_in_der_Sprache()
    {
        var text = Hotkey.Format(ModifierKeys.Control | ModifierKeys.Alt, Key.D7);
        Assert.Equal("Ctrl+Alt+7", text);
        using (new UiCulture("de")) Assert.Equal("Strg + Alt + 7", Hotkey.Display(text));
        using (new UiCulture("en")) Assert.Equal("Ctrl + Alt + 7", Hotkey.Display(text));
        Assert.Equal("–", Hotkey.Display(null));
    }
}
