// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;
using Vitrine.Core.Lock;
using Vitrine.Tests.TestSupport;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>Infobereich: Der Hinweis zum Sperren stimmt mit den Einstellungen überein (Prüfung vom 2026-12-23).</summary>
public sealed class TrayTextsTests
{
    private static VitrineConfig Config(string? hotkey = "Ctrl+Alt+L", LockVisual visual = LockVisual.Transparent, LockMode mode = LockMode.Overlay, int idle = 0)
    {
        var cfg = new VitrineConfig();
        cfg.Lock.Hotkey = hotkey!;
        cfg.Lock.Mode = mode;
        cfg.Lock.IdleMinutes = idle;
        cfg.Appearance.Visual = visual;
        return cfg;
    }

    [Theory]
    [InlineData(LockVisual.Transparent, LockMode.Overlay, "Strg + Alt + L sperrt den Bildschirm durchsichtig.", "Jetzt durchsichtig sperren")]
    [InlineData(LockVisual.Blank, LockMode.Overlay, "Strg + Alt + L sperrt den Bildschirm verdeckt.", "Jetzt sperren")]
    [InlineData(LockVisual.Windows, LockMode.Overlay, "Strg + Alt + L sperrt den Bildschirm.", "Jetzt sperren")]
    [InlineData(LockVisual.Transparent, LockMode.Desktop, "Strg + Alt + L sperrt den Bildschirm.", "Jetzt sperren")]
    public void Durchsichtig_steht_nur_da_wenn_es_stimmt(LockVisual visual, LockMode mode, string hint, string button)
    {
        using var _ = new UiCulture("de");
        Assert.Equal(hint, TrayTexts.Hint(Config(visual: visual, mode: mode)));
        Assert.Equal(button, TrayTexts.LockNow(Config(visual: visual, mode: mode)));
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Ohne_Tastenkuerzel_steht_das_da(string? hotkey)
    {
        using var _ = new UiCulture("de");
        Assert.Equal("Kein Tastenkürzel eingestellt.", TrayTexts.Shortcut(Config(hotkey)));
        Assert.Equal("Kein Tastenkürzel eingestellt. Automatisch nach 10 min.", TrayTexts.Hint(Config(hotkey, idle: 10)));
    }
}
