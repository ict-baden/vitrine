// SPDX-License-Identifier: MIT
using Vitrine.Core.Lock;

namespace Vitrine.Core.Service;

/// <summary>Einschränkungen von Windows, die der Dienst für eine Sitzung setzt.</summary>
[Flags]
public enum SessionRestrictions
{
    None = 0,
    /// <summary>Task-Manager, Kennwort ändern, Abmelden und Ein/Aus im Strg+Alt+Entf-Bildschirm ausgeblendet (<see cref="SasRestrictions"/>).</summary>
    CtrlAltDel = 1,
    /// <summary>Win+L und „Sperren“ abgeschaltet (<see cref="LockWorkstationPolicy.Value"/>).</summary>
    WinL = 2,
}

/// <summary>
/// Vorherige Werte je Benutzer. Im Dienst die Registry unter HKLM (<see cref="About.AppPaths.RestrictionsKey"/>, schreiben nur
/// SYSTEM und Administratoren, übersteht einen Neustart), in Tests eine Attrappe.
/// </summary>
public interface IRestrictionBackup
{
    /// <summary>SIDs der Benutzer mit gesicherten Werten.</summary>
    IReadOnlyCollection<string> Users();

    /// <summary>Vorheriger Wert (<see cref="LockWorkstationPolicy.NotSet"/> = gab es nicht); null = nichts gesichert.</summary>
    int? Get(string sid, string value);

    void Set(string sid, string value, int previous);

    void Delete(string sid, string value);
}

/// <summary>
/// Setzt die Einschränkungen im Hive des Sitzungsbenutzers (HKU\&lt;SID&gt;). Das macht der Dienst, weil es die App nicht kann:
/// <c>HKCU\…\CurrentVersion\Policies</c> gehört SYSTEM, Benutzer dürfen dort nur lesen, und Vitrine läuft ohne Adminrechte –
/// bei Standardbenutzern griffen die Einschränkungen deshalb nie (Prüfung vom 2026-12-23).
/// <para>Geschrieben werden nur die fünf bekannten DWORD-Werte. Einen Wert, der schon 1 ist oder den eine Computerrichtlinie
/// (HKLM) setzt, fasst der Dienst nicht an; er gehört jemand anderem. Zurückgesetzt wird nur mit Sicherung und nur, solange
/// noch 1 steht. Arbeiten mehrere Sitzungen mit demselben Konto, gilt, was irgendeine davon braucht.</para>
/// <para>Ist das Profil gerade nicht geladen, bleibt die Sicherung für <see cref="CleanUp"/>: bei der nächsten Anmeldung, jede
/// Minute und beim Start des Dienstes. Nicht threadsicher; der Dienst ruft unter seiner Sperre auf.</para>
/// </summary>
/// <param name="hive">Hive eines Benutzers; null = Profil nicht geladen.</param>
public sealed class ServiceRestrictions(Func<string, IUserPolicyStore?> hive, IMachinePolicyReader machine, IRestrictionBackup backup)
{
    private static readonly (string Key, string Value, SessionRestrictions Part)[] Values =
    [
        .. SasRestrictions.Values.Select(v => (v.key, v.value, SessionRestrictions.CtrlAltDel)),
        (LockWorkstationPolicy.Key, LockWorkstationPolicy.Value, SessionRestrictions.WinL),
    ];

    private readonly Dictionary<int, (string Sid, SessionRestrictions Wanted)> _sessions = [];

    /// <summary>Was in dieser Sitzung gelten soll; ein weiterer Aufruf ersetzt den vorigen.</summary>
    /// <returns>Namen der Werte, die sich nicht setzen ließen.</returns>
    public IReadOnlyList<string> Apply(int session, string sid, SessionRestrictions wanted)
    {
        _sessions[session] = (sid, wanted);
        return Update(sid);
    }

    /// <summary>In dieser Sitzung gilt nichts mehr (entsperrt, App weg, abgemeldet).</summary>
    public void Revert(int session)
    {
        if (_sessions.Remove(session, out var s)) Update(s.Sid);
    }

    /// <summary>
    /// Übrig gebliebene Werte zurücksetzen: Benutzer mit Sicherung, für die keine Sitzung etwas verlangt – nach einem Absturz des
    /// Dienstes, einem harten Ausschalten oder wenn das Profil beim Zurücksetzen nicht geladen war.
    /// </summary>
    /// <returns>SIDs, bei denen jetzt nichts mehr übrig ist.</returns>
    public IReadOnlyList<string> CleanUp()
    {
        var done = new List<string>();
        foreach (var sid in backup.Users().Where(u => !_sessions.Values.Any(s => Same(s.Sid, u))).ToList())
        {
            Update(sid);
            if (!Values.Any(v => backup.Get(sid, v.Value) is not null)) done.Add(sid);
        }
        return done;
    }

    /// <summary>Alles zurücksetzen (Dienst endet, Windows fährt herunter).</summary>
    public void RevertAll()
    {
        _sessions.Clear();
        CleanUp();
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private List<string> Update(string sid)
    {
        var wanted = _sessions.Values.Where(s => Same(s.Sid, sid)).Aggregate(SessionRestrictions.None, (all, s) => all | s.Wanted);
        var failed = new List<string>();
        var user = hive(sid);
        foreach (var (key, value, part) in Values)
        {
            bool on = (wanted & part) != 0;
            if (user is null)
            {
                if (on) failed.Add(value);
                continue;
            }
            if (on && machine.Get(key, value) is null)
            {
                if (!Set(user, sid, key, value)) failed.Add(value);
            }
            else Reset(user, sid, key, value);
        }
        return failed;
    }

    private bool Set(IUserPolicyStore user, string sid, string key, string value)
    {
        try
        {
            if (backup.Get(sid, value) is null)
            {
                var current = user.Get(key, value);
                if (current == 1) return true; // schon gesetzt, nicht von uns
                // Erst sichern, dann setzen: Ohne Sicherung fände den Wert niemand wieder
                backup.Set(sid, value, current ?? LockWorkstationPolicy.NotSet);
                if (backup.Get(sid, value) is null) return false;
            }
            user.Set(key, value, 1);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Reset(user, sid, key, value);
            return false;
        }
    }

    private void Reset(IUserPolicyStore user, string sid, string key, string value)
    {
        try
        {
            if (backup.Get(sid, value) is not { } previous) return;
            // Inzwischen geändert (z. B. Gruppenrichtlinie während der Sperre): bleibt, wie es ist
            if (user.Get(key, value) == 1)
            {
                if (previous == LockWorkstationPolicy.NotSet) user.Delete(key, value);
                else user.Set(key, value, previous);
            }
            backup.Delete(sid, value);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { /* Sicherung bleibt: CleanUp versucht es wieder */ }
    }
}
