// SPDX-License-Identifier: MIT
namespace Vitrine.Core.Governance;

/// <summary>Einstellungen schließen: Vorher verfielen ungespeicherte Änderungen ohne ein Wort (Prüfung vom 2026-12-23).</summary>
public static class SettingsClosing
{
    /// <param name="changed">Es gibt ungespeicherte Änderungen.</param>
    /// <param name="auditOnly">Fenster nur mit Protokoll (Prüfer); darin lässt sich nichts ändern.</param>
    /// <param name="forced">
    /// Das Fenster muss zu: Eine Person ohne die Rolle hat entsperrt (<see cref="SettingsHandover"/>), oder ein neues Fenster
    /// übernimmt den Stand (Sprachwechsel).
    /// </param>
    /// <param name="saving">Die Änderungen werden schon mit Adminrechten gespeichert.</param>
    /// <returns>true = erst fragen, ob gespeichert werden soll.</returns>
    public static bool MustAsk(bool changed, bool auditOnly, bool forced, bool saving) => changed && !auditOnly && !forced && !saving;
}
