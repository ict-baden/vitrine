// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;
using Vitrine.Core.Lock;
using Vitrine.Services.Lock;

namespace Vitrine.UI;

/// <summary>
/// Texte im Infobereich dazu, wie gesperrt wird – nach den Einstellungen: „durchsichtig“ nur, wenn der Bildschirm wirklich
/// sichtbar bleibt, und ohne Tastenkürzel kein „– sperrt den Bildschirm“.
/// </summary>
internal static class TrayTexts
{
    /// <summary>Was das Tastenkürzel tut.</summary>
    public static string Shortcut(VitrineConfig cfg)
    {
        if (string.IsNullOrWhiteSpace(cfg.Lock.Hotkey)) return Loc.T("Tray_NoHotkey");
        var keys = Hotkey.Display(cfg.Lock.Hotkey);
        if (Transparent(cfg)) return Loc.F("Tray_HotkeyHint", keys);
        return cfg.Appearance.Visual == LockVisual.Blank ? Loc.F("Tray_HotkeyHintCovered", keys) : Loc.F("Tray_HotkeyHintPlain", keys);
    }

    /// <summary>Statuskarte im Flyout: Tastenkürzel und Sperre bei Leerlauf.</summary>
    public static string Hint(VitrineConfig cfg) =>
        Shortcut(cfg) + (cfg.Lock.IdleMinutes > 0 ? " " + Loc.F("Tray_IdleHint", cfg.Lock.IdleMinutes) : "");

    /// <summary>Hauptknopf im Flyout.</summary>
    public static string LockNow(VitrineConfig cfg) => Transparent(cfg) ? Loc.T("Tray_LockNow") : Loc.T("Tray_MenuLock");

    /// <summary>Auf dem eigenen Desktop laufen die Programme unsichtbar weiter, zu sehen ist höchstens eine Vorschau.</summary>
    private static bool Transparent(VitrineConfig cfg) => cfg.Appearance.Visual == LockVisual.Transparent && cfg.Lock.Mode == LockMode.Overlay;
}
