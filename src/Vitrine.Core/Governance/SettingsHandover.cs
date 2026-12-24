// SPDX-License-Identifier: MIT
using Vitrine.Abstractions;
using Vitrine.Core.Auth;

namespace Vitrine.Core.Governance;

/// <summary>Was nach dem Entsperren mit offenen Einstellungen geschieht.</summary>
public enum SettingsHandoverResult
{
    /// <summary>Dieselbe Person: nichts ändert sich.</summary>
    Keep,
    /// <summary>Andere Person, die sie so auch öffnen dürfte: Das Fenster bleibt, ab jetzt steht sie im Protokoll.</summary>
    TakeOver,
    /// <summary>Andere Person ohne diese Rolle: schließen, ungespeicherte Änderungen verfallen.</summary>
    Close,
}

/// <summary>
/// Offene Einstellungen über eine Sperre hinweg. Sie behielten die Rechte und den Namen der Person, die sie geöffnet hatte,
/// auch wenn danach jemand anderes entsperrte (Prüfung vom 2026-12-23): Der konnte ändern, und im Protokoll stand die erste.
/// </summary>
public static class SettingsHandover
{
    /// <param name="opener">Wer die Einstellungen geöffnet hat.</param>
    /// <param name="unlocker">Wer entsperrt hat.</param>
    /// <param name="auditOnly">Fenster nur mit Protokoll (Prüfer), sonst mit allen Seiten.</param>
    /// <param name="isConfigAdmin">Rolle „Einstellungen“ der entsperrenden Person.</param>
    /// <param name="isAuditor">Rolle „Prüfer“ der entsperrenden Person.</param>
    /// <param name="settingsAdminOnly"><c>Security.SettingsAdminOnly</c>; aus = jeder darf die Einstellungen öffnen.</param>
    public static SettingsHandoverResult After(AuthOutcome opener, AuthOutcome unlocker, bool auditOnly, bool isConfigAdmin, bool isAuditor,
        bool settingsAdminOnly)
    {
        if (SamePerson(opener, unlocker)) return SettingsHandoverResult.Keep;
        return !settingsAdminOnly || (auditOnly ? isAuditor : isConfigAdmin) ? SettingsHandoverResult.TakeOver : SettingsHandoverResult.Close;
    }

    /// <summary>
    /// Sind beide Anmeldungen sicher dieselbe Person? Gleiche SID (auch über die Objekt-ID von Microsoft Entra), oder beide
    /// der Benutzer der Sitzung – ein Konto aus einer Domäne hat bei Microsoft eine andere Kennung. Das gemeinsame
    /// Entsperr-Kennwort ist nie eine Person.
    /// </summary>
    public static bool SamePerson(AuthOutcome a, AuthOutcome b)
    {
        if (!a.Success || !b.Success || UnlockPolicy.IsShared(a) || UnlockPolicy.IsShared(b)) return false;
        return (a.IsSessionUser && b.IsSessionUser) ||
               string.Equals(ResponsibilityTracker.KeyOf(a), ResponsibilityTracker.KeyOf(b), StringComparison.OrdinalIgnoreCase);
    }
}
