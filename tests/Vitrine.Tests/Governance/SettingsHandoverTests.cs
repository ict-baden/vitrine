// SPDX-License-Identifier: MIT
using Vitrine.Abstractions;
using Vitrine.Core.Auth;
using Vitrine.Core.Config;
using Vitrine.Core.Governance;

namespace Vitrine.Tests.Governance;

/// <summary>Offene Einstellungen, nachdem jemand entsperrt hat (Prüfung vom 2026-12-23).</summary>
public sealed class SettingsHandoverTests
{
    private const string EntraId = "6a1f3c2e-0d4b-4e8a-9b7c-1d2e3f4a5b6c";

    private static AuthOutcome Who(string user, string? id, bool admin = false, bool session = false) => new()
    {
        Success = true, UserName = user, UserId = id, IsAdministrator = admin, IsSessionUser = session,
    };

    private static readonly AuthOutcome Admin = Who("LAB\\admin", "S-1-5-21-1-1-1-500", admin: true);
    private static readonly AuthOutcome Operator = Who("LAB\\operator", "S-1-5-21-1-1-1-1001");
    private static readonly AuthOutcome Shared = new()
    {
        Success = true, UserName = "Entsperr-Kennwort", Details = new Dictionary<string, string> { [UnlockPolicy.SharedSecretDetail] = "true" },
    };

    /// <summary>Entscheidung mit den Rollen, wie sie die App ermittelt.</summary>
    private static SettingsHandoverResult After(AuthOutcome opener, AuthOutcome unlocker, bool auditOnly = false, bool settingsAdminOnly = true)
    {
        var cfg = new VitrineConfig { Roles = { Auditors = ["LAB\\Auditors"] }, Security = { SettingsAdminOnly = settingsAdminOnly } };
        var roles = new RoleCheck(() => cfg);
        return SettingsHandover.After(opener, unlocker, auditOnly, roles.IsConfigAdmin(unlocker), roles.IsAuditor(unlocker), cfg.Security.SettingsAdminOnly);
    }

    [Fact]
    public void Andere_Person_ohne_Rolle_bekommt_die_Einstellungen_nicht()
    {
        Assert.Equal(SettingsHandoverResult.Close, After(Admin, Operator));
        Assert.Equal(SettingsHandoverResult.Close, After(Admin, Shared));
        Assert.Equal(SettingsHandoverResult.Close, After(Admin, Shared, auditOnly: true));
    }

    [Fact]
    public void Andere_Person_mit_Rolle_uebernimmt()
    {
        var second = Who("LAB\\admin2", "S-1-5-21-1-1-1-501", admin: true);
        Assert.Equal(SettingsHandoverResult.TakeOver, After(Admin, second));
        Assert.Equal(SettingsHandoverResult.TakeOver, After(Admin, second, auditOnly: true));
    }

    [Fact]
    public void Pruefer_uebernimmt_nur_das_Fenster_mit_dem_Protokoll()
    {
        var auditor = new AuthOutcome { Success = true, UserName = "LAB\\auditor", UserId = "S-1-5-21-1-1-1-1002", Groups = ["LAB\\Auditors"] };
        Assert.Equal(SettingsHandoverResult.TakeOver, After(Admin, auditor, auditOnly: true));
        Assert.Equal(SettingsHandoverResult.Close, After(Admin, auditor));
    }

    [Fact]
    public void Gleiche_Person_behaelt_das_Fenster_mit_jedem_Verfahren()
    {
        // Rolle inzwischen weg: Wer die Einstellungen offen hat, behält sie wie ohne Sperre
        Assert.Equal(SettingsHandoverResult.Keep, After(Admin, Who("lab\\ADMIN", "s-1-5-21-1-1-1-500")));
        // Entra-Konto: Microsoft meldet die Objekt-ID, Windows die daraus gebildete SID
        Assert.Equal(SettingsHandoverResult.Keep, After(Who("jdoe@contoso.com", EntraId), Who("AzureAD\\jdoe", EntraClaims.SidFromObjectId(EntraId))));
        // Domänenkonto der Sitzung, entsperrt mit Microsoft: andere Kennung, aber beide der Benutzer der Sitzung
        Assert.Equal(SettingsHandoverResult.Keep, After(Who("LAB\\jdoe", "S-1-5-21-1-1-1-1003", session: true), Who("jdoe@contoso.com", EntraId, session: true)));
    }

    [Fact]
    public void Ohne_Einschraenkung_auf_Administratoren_wechselt_nur_der_Name()
    {
        Assert.Equal(SettingsHandoverResult.TakeOver, After(Admin, Operator, settingsAdminOnly: false));
        Assert.Equal(SettingsHandoverResult.TakeOver, After(Admin, Shared, settingsAdminOnly: false));
        Assert.Equal(SettingsHandoverResult.Keep, After(Admin, Admin, settingsAdminOnly: false));
    }

    [Fact]
    public void Gemeinsames_Kennwort_ist_nie_dieselbe_Person()
    {
        Assert.False(SettingsHandover.SamePerson(Shared, Shared));
        Assert.False(SettingsHandover.SamePerson(Admin, AuthOutcome.Fail("x", "VIT-0100")));
        Assert.False(SettingsHandover.SamePerson(Admin, Operator));
    }
}
