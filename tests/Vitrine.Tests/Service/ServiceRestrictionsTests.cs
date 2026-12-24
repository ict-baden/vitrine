// SPDX-License-Identifier: MIT
using Vitrine.Core.Lock;
using Vitrine.Core.Service;

namespace Vitrine.Tests.Service;

/// <summary>
/// Strg+Alt+Entf und Win+L über den Dienst (Prüfung vom 2026-12-23: Bei Standardbenutzern griffen die Einschränkungen nie).
/// Nur Attrappen, keine Registry.
/// </summary>
public sealed class ServiceRestrictionsTests
{
    private const string System = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string Explorer = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string Alice = "S-1-5-21-1-1-1-1001", Bob = "S-1-5-21-1-1-1-1002";
    private const SessionRestrictions All = SessionRestrictions.CtrlAltDel | SessionRestrictions.WinL;

    private readonly Dictionary<string, FakeHive> _hives = new(StringComparer.OrdinalIgnoreCase) { [Alice] = new(), [Bob] = new() };
    private readonly FakeMachine _machine = new();
    private readonly FakeBackup _backup = new();
    private readonly ServiceRestrictions _r;

    public ServiceRestrictionsTests() => _r = Service();

    /// <summary>Neuer Dienst mit derselben Registry.</summary>
    private ServiceRestrictions Service() => new(sid => _hives.GetValueOrDefault(sid), _machine, _backup);

    private Dictionary<(string Key, string Value), int> Values(string sid) => _hives[sid].Values;

    [Fact]
    public void Gesperrt_sind_alle_fuenf_Werte_gesetzt_und_danach_wieder_weg()
    {
        Assert.Empty(_r.Apply(2, Alice, All));
        Assert.Equal(new Dictionary<(string, string), int>
        {
            [(System, "DisableTaskMgr")] = 1, [(System, "DisableChangePassword")] = 1, [(System, "DisableLockWorkstation")] = 1,
            [(Explorer, "NoLogoff")] = 1, [(Explorer, "NoClose")] = 1,
        }, Values(Alice));
        Assert.Empty(Values(Bob));

        _r.Revert(2);
        Assert.Empty(Values(Alice));
        Assert.Empty(_backup.Users());
    }

    [Fact]
    public void Fremde_Werte_bleiben_wie_sie_waren()
    {
        Values(Alice)[(Explorer, "NoClose")] = 1;         // Gruppenrichtlinie des Benutzers
        Values(Alice)[(System, "DisableTaskMgr")] = 0;    // vorher bewusst „aus“
        _machine.Values[(System, "DisableChangePassword")] = 0; // Computerrichtlinie: ausdrücklich erlaubt
        Assert.Empty(_r.Apply(2, Alice, All));
        Assert.Equal(1, Values(Alice)[(System, "DisableTaskMgr")]);
        Assert.False(Values(Alice).ContainsKey((System, "DisableChangePassword")));

        _r.Revert(2);
        Assert.Equal(new Dictionary<(string, string), int> { [(Explorer, "NoClose")] = 1, [(System, "DisableTaskMgr")] = 0 }, Values(Alice));
        Assert.DoesNotContain(_hives[Alice].Writes, w => w.Value is "NoClose" or "DisableChangePassword");
    }

    [Fact]
    public void Zweimal_anwenden_ueberschreibt_die_Sicherung_nicht()
    {
        Values(Alice)[(System, "DisableTaskMgr")] = 0;
        _r.Apply(2, Alice, All);
        _r.Apply(2, Alice, All);
        // Dienst abgestürzt, die App meldet sich beim neuen und ist noch gesperrt
        var next = Service();
        next.Apply(2, Alice, All);
        next.Revert(2);
        Assert.Equal(new Dictionary<(string, string), int> { [(System, "DisableTaskMgr")] = 0 }, Values(Alice));

        // Auch nicht, wenn der Wert dazwischen anders stand: Zurück geht es auf den Stand vor der Sperre
        _r.Apply(3, Bob, All);
        Values(Bob)[(Explorer, "NoClose")] = 0;
        _r.Apply(3, Bob, All);
        _r.Revert(3);
        Assert.Empty(Values(Bob));
    }

    [Fact]
    public void Entsperrt_mit_ReplaceWinL_bleibt_nur_Win_L_abgeschaltet()
    {
        _r.Apply(2, Alice, All);
        _r.Apply(2, Alice, SessionRestrictions.WinL);
        Assert.Equal([(System, "DisableLockWorkstation")], Values(Alice).Keys);
        _r.Revert(2);
        Assert.Empty(Values(Alice));
    }

    [Fact]
    public void Neuer_Dienst_raeumt_Reste_auf_aber_keine_laufende_Sperre()
    {
        _r.Apply(2, Alice, All);
        _r.Apply(3, Bob, All);
        var next = Service(); // nach Absturz oder hartem Ausschalten
        next.Apply(3, Bob, All);
        Assert.Equal([Alice], next.CleanUp());
        Assert.Empty(Values(Alice));
        Assert.Equal(5, Values(Bob).Count);
        Assert.Empty(next.CleanUp());
    }

    [Fact]
    public void Nicht_geladenes_Profil_wird_bei_der_naechsten_Anmeldung_aufgeraeumt()
    {
        _r.Apply(2, Alice, All);
        var hive = _hives[Alice];
        _hives.Remove(Alice); // abgemeldet, bevor der Dienst zurücksetzen konnte
        _r.Revert(2);
        Assert.Empty(_r.CleanUp());
        Assert.Equal([Alice], _backup.Users());

        _hives[Alice] = hive;
        Assert.Equal([Alice], _r.CleanUp());
        Assert.Empty(hive.Values);
        Assert.Empty(_backup.Users());
    }

    [Fact]
    public void Dienst_endet_oder_Windows_faehrt_herunter()
    {
        _r.Apply(2, Alice, All);
        _r.Apply(3, Bob, SessionRestrictions.WinL);
        _r.RevertAll();
        Assert.Empty(Values(Alice));
        Assert.Empty(Values(Bob));
        Assert.Empty(_backup.Users());
    }

    [Fact]
    public void Zwei_Sitzungen_desselben_Kontos()
    {
        _r.Apply(2, Alice, All);
        _r.Apply(3, Alice.ToLowerInvariant(), All);
        _r.Revert(2);
        Assert.Equal(5, Values(Alice).Count); // Sitzung 3 ist noch gesperrt
        _r.Revert(3);
        Assert.Empty(Values(Alice));
    }

    [Fact]
    public void Inzwischen_geaenderter_Wert_bleibt()
    {
        _r.Apply(2, Alice, All);
        Values(Alice)[(System, "DisableTaskMgr")] = 0; // Gruppenrichtlinie während der Sperre
        _r.Revert(2);
        Assert.Equal(new Dictionary<(string, string), int> { [(System, "DisableTaskMgr")] = 0 }, Values(Alice));
        Assert.Empty(_backup.Users());
    }

    [Fact]
    public void Nicht_gesetzte_Werte_werden_genannt()
    {
        _hives[Alice].Refuse = "NoLogoff";
        Assert.Equal(["NoLogoff"], _r.Apply(2, Alice, All));
        Assert.Null(_backup.Get(Alice, "NoLogoff"));

        // Ohne Sicherung wird nichts gesetzt: Den Wert nähme niemand zurück
        _backup.Refuse = true;
        Assert.Equal(5, _r.Apply(3, Bob, All).Count);
        Assert.Empty(Values(Bob));

        Assert.Equal(5, _r.Apply(4, "S-1-5-21-9", All).Count); // Profil nicht geladen
    }

    [Fact]
    public void Scheitert_das_Zuruecksetzen_bleibt_die_Sicherung_fuer_den_naechsten_Versuch()
    {
        _r.Apply(2, Alice, All);
        _hives[Alice].Refuse = "DisableTaskMgr";
        _r.Revert(2);
        Assert.Equal([(System, "DisableTaskMgr")], Values(Alice).Keys);
        _hives[Alice].Refuse = null;
        Assert.Equal([Alice], _r.CleanUp());
        Assert.Empty(Values(Alice));
    }

    private sealed class FakeHive : IUserPolicyStore
    {
        public Dictionary<(string Key, string Value), int> Values { get; } = [];
        public List<(string Key, string Value)> Writes { get; } = [];
        public string? Refuse { get; set; }

        public int? Get(string key, string value) => Values.TryGetValue((key, value), out var v) ? v : null;

        public void Set(string key, string value, int data)
        {
            Write(key, value);
            Values[(key, value)] = data;
        }

        public void Delete(string key, string value)
        {
            Write(key, value);
            Values.Remove((key, value));
        }

        private void Write(string key, string value)
        {
            if (value == Refuse) throw new UnauthorizedAccessException();
            Writes.Add((key, value));
        }
    }

    private sealed class FakeMachine : IMachinePolicyReader
    {
        public Dictionary<(string Key, string Value), int> Values { get; } = [];

        public int? Get(string key, string value) => Values.TryGetValue((key, value), out var v) ? v : null;
    }

    private sealed class FakeBackup : IRestrictionBackup
    {
        private readonly Dictionary<string, Dictionary<string, int>> _users = new(StringComparer.OrdinalIgnoreCase);
        public bool Refuse { get; set; }

        public IReadOnlyCollection<string> Users() => [.. _users.Keys];

        public int? Get(string sid, string value) => _users.TryGetValue(sid, out var u) && u.TryGetValue(value, out var v) ? v : null;

        public void Set(string sid, string value, int previous)
        {
            if (Refuse) throw new UnauthorizedAccessException();
            if (!_users.TryGetValue(sid, out var u)) _users[sid] = u = [];
            u[value] = previous;
        }

        public void Delete(string sid, string value)
        {
            if (_users.TryGetValue(sid, out var u) && u.Remove(value) && u.Count == 0) _users.Remove(sid);
        }
    }
}
