// SPDX-License-Identifier: MIT
using System.Windows.Input;
using Vitrine.Core.Localization;
using Vitrine.Services.Interop;

namespace Vitrine.Services.Lock;

/// <summary>Tastenkürzel wie "Ctrl+Alt+L" bzw. "Strg+Alt+L" ↔ (Modifikatoren, virtueller Tastencode).</summary>
public readonly record struct Hotkey(uint Modifiers, uint VirtualKey)
{
    public bool IsEmpty => VirtualKey == 0;

    /// <summary>
    /// Kommt das Kürzel während der Sperre an? Nicht ohne Taste, nicht mit Strg, Alt … als Taste (zählen dann zu den
    /// Modifikatoren) und nicht Strg+Alt+Entf – das behält Windows für sich.
    /// </summary>
    public bool Usable => !IsEmpty && VirtualKey is not (0x10 or 0x11 or 0x12 or 0x5B or 0x5C or (>= 0xA0 and <= 0xA5))
        && !Reserved;

    /// <summary>Strg+Alt+Entf bekommt nur Windows.</summary>
    private bool Reserved => VirtualKey == 0x2E && (Modifiers & (Native.MOD_CONTROL | Native.MOD_ALT)) == (Native.MOD_CONTROL | Native.MOD_ALT);

    /// <summary>
    /// Warum sich der Text nicht als Tastenkürzel benutzen lässt (VIT-0015), in der Sprache der Oberfläche; null = brauchbar oder
    /// leer. Vorher blieb „Ctrl-Alt-L“ ohne Wirkung, und der Infobereich zeigte es trotzdem als aktiv an.
    /// </summary>
    public static string? Problem(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var hk = Parse(text);
        if (hk.Usable) return null;
        return hk.Reserved
            ? ErrorCodes.WithCode(UI.Loc.F("Hotkey_Reserved", Display(text)), ErrorCodes.ConfigEntryInvalid)
            : CoreText.Error(ErrorCodes.ConfigEntryInvalid, UI.Loc.T("Home_Hotkey"), text.Trim());
    }

    /// <summary>
    /// Leer auch dann, wenn nur ein Teil unbekannt ist: „AltGr+L“ wäre sonst das bloße L, und jedes getippte L sperrte.
    /// </summary>
    public static Hotkey Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return default;
        uint mods = 0, vk = 0;
        foreach (var raw in text.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            switch (raw.ToLowerInvariant())
            {
                case "ctrl" or "strg" or "control": mods |= Native.MOD_CONTROL; break;
                case "alt": mods |= Native.MOD_ALT; break;
                case "shift" or "umschalt" or "umsch" or "maj" or "mayús": mods |= Native.MOD_SHIFT; break;
                case "win" or "windows": mods |= Native.MOD_WIN; break;
                default:
                    var name = KeyName(raw);
                    // TryParse nimmt auch Zahlen („44“) und Listen („A,B“) an
                    if (!char.IsAsciiLetter(name[0]) || name.Contains(',') || !Enum.TryParse<Key>(name, true, out var key)) return default;
                    vk = (uint)KeyInterop.VirtualKeyFromKey(key);
                    break;
            }
        }
        return new Hotkey(mods, vk);
    }

    /// <summary>Name der Taste in WPF. Dazu die Beschriftung deutscher Tastaturen und übliche Kurzformen.</summary>
    private static string KeyName(string raw) => raw.Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant() switch
    {
        [>= '0' and <= '9'] digit => "D" + digit,
        "entf" or "del" => nameof(Key.Delete),
        "einfg" or "ins" => nameof(Key.Insert),
        "pos1" => nameof(Key.Home),
        "ende" => nameof(Key.End),
        "bildauf" or "bild↑" or "pgup" => nameof(Key.PageUp),
        "bildab" or "bild↓" or "pgdn" or "pgdown" => nameof(Key.PageDown),
        "leertaste" => nameof(Key.Space),
        "eingabe" => nameof(Key.Enter),
        "druck" => nameof(Key.PrintScreen),
        _ => raw,
    };

    public static string Format(ModifierKeys mods, Key key)
    {
        var parts = new List<string>();
        if (mods.HasFlag(ModifierKeys.Control)) parts.Add("Ctrl");
        if (mods.HasFlag(ModifierKeys.Alt)) parts.Add("Alt");
        if (mods.HasFlag(ModifierKeys.Shift)) parts.Add("Shift");
        if (mods.HasFlag(ModifierKeys.Windows)) parts.Add("Win");
        var k = key.ToString();
        if (k.Length == 2 && k[0] == 'D' && char.IsDigit(k[1])) k = k[1..];
        parts.Add(k);
        return string.Join("+", parts);
    }

    /// <summary>Für die Anzeige in der Sprache der Oberfläche: "Ctrl+Alt+L" → „Strg + Alt + L“.</summary>
    public static string Display(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "–";
        var parts = text.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => p.ToLowerInvariant() switch
            {
                "ctrl" or "strg" or "control" => UI.Loc.T("Key_Ctrl"),
                "shift" or "umschalt" or "umsch" or "maj" or "mayús" => UI.Loc.T("Key_Shift"),
                "alt" => UI.Loc.T("Key_Alt"),
                "win" or "windows" => UI.Loc.T("Key_Win"),
                _ => p,
            });
        return string.Join(" + ", parts);
    }
}
