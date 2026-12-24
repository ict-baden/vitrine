// SPDX-License-Identifier: MIT
using Vitrine.Abstractions;

namespace Vitrine.Core.Lock;

/// <summary>Zustand der Tastatur, wie ihn Windows gerade meldet.</summary>
/// <param name="CapsLock">Feststelltaste ist an.</param>
/// <param name="Layout">Name der aktiven Belegung („Deutsch“, „US“); null = unbekannt.</param>
/// <param name="Installed">Namen aller eingerichteten Belegungen, auch der aktiven.</param>
public sealed record KeyboardStatus(bool CapsLock, string? Layout, IReadOnlyCollection<string> Installed)
{
    public static readonly KeyboardStatus Unknown = new(false, null, []);
}

/// <summary>
/// Was der Entsperr-Dialog unter dem Kennwort anzeigt. Man sieht die Eingabe nicht, und mit falscher Belegung oder
/// Feststelltaste zählt jeder Versuch als Fehlversuch. Nur Anzeige – umgestellt wird mit den Tasten von Windows (Alt+Umschalt;
/// Win+Leertaste ist gesperrt).
/// </summary>
/// <param name="CapsLock">„Feststelltaste ist an“ zeigen.</param>
/// <param name="Layout">Belegung nennen; null = nicht zeigen.</param>
public sealed record KeyboardHint(bool CapsLock, string? Layout)
{
    public static readonly KeyboardHint None = new(false, null);

    /// <param name="input">Eingabe des gewählten Verfahrens; ohne Kennwortfeld gibt es nichts zu zeigen.</param>
    public static KeyboardHint For(KeyboardStatus status, AuthInputKind input)
    {
        if (input == AuthInputKind.External) return None;
        // Nur eine Belegung (oder dieselbe für mehrere Sprachen): Es kann keine falsche sein
        bool choice = status.Installed.Distinct(StringComparer.Ordinal).Count() > 1;
        return new(status.CapsLock, choice && !string.IsNullOrWhiteSpace(status.Layout) ? status.Layout : null);
    }
}
