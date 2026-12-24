// SPDX-License-Identifier: MIT
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Core.Service;
using Vitrine.Tests.Audit;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Service;

/// <summary>
/// Protokollordner des Dienstes (VIT-0323): Vorher prüfte er einen abgelehnten Ordner erst nach einem Neustart wieder, und ein
/// Ordner, dessen Rechte jemand später lockerte, galt weiter.
/// </summary>
public sealed class AuditDirectoryGuardTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly Dictionary<string, AuditFolderState> _states = new();
    private readonly AuditDirectoryGuard _guard;

    public AuditDirectoryGuardTests()
    {
        _states[Default] = AuditFolderState.Protected;
        _guard = new AuditDirectoryGuard(Default, dir => _states[dir]);
    }

    public void Dispose() => _dir.Dispose();

    private string Default => _dir.File("default");
    private string Custom => _dir.File("custom");

    /// <summary>Prüfung im Minutentakt: Nur die erste nach einer Änderung meldet etwas.</summary>
    private string? CheckSeveralTimes(string dir)
    {
        var first = _guard.Check(dir);
        for (int i = 0; i < 3; i++) Assert.Null(_guard.Check(dir));
        return first;
    }

    [Fact]
    public void Abgelehnt_repariert_und_wieder_gelockert_je_genau_ein_Eintrag()
    {
        _states[Custom] = AuditFolderState.Unprotected;
        var refused = CheckSeveralTimes(Custom);
        Assert.StartsWith("VIT-0323 ", refused);
        Assert.Contains("can be changed by users", refused);
        Assert.Equal(Default, _guard.Folder);

        _states[Custom] = AuditFolderState.Protected;
        Assert.StartsWith("VIT-0323 resolved: ", CheckSeveralTimes(Custom));
        Assert.Equal(Custom, _guard.Folder);

        _states[Custom] = AuditFolderState.Unprotected;
        Assert.StartsWith("VIT-0323 Audit.Directory", CheckSeveralTimes(Custom));
        Assert.Equal(Default, _guard.Folder);
    }

    [Fact]
    public void Kurz_nicht_erreichbarer_Ordner_ist_kein_Grund_zu_wechseln()
    {
        _states[Custom] = AuditFolderState.Protected;
        Assert.Null(CheckSeveralTimes(Custom));
        _states[Custom] = AuditFolderState.Unavailable;
        Assert.Null(CheckSeveralTimes(Custom));
        Assert.Equal(Custom, _guard.Folder);
    }

    [Fact]
    public void Beim_Start_nicht_erreichbar_und_spaeter_da()
    {
        _states[Custom] = AuditFolderState.Unavailable;
        Assert.Contains("is not reachable", CheckSeveralTimes(Custom));
        Assert.Equal(Default, _guard.Folder);
        _states[Custom] = AuditFolderState.Protected;
        Assert.StartsWith("VIT-0323 resolved: ", CheckSeveralTimes(Custom));
        Assert.Equal(Custom, _guard.Folder);
    }

    [Fact]
    public void Anderer_Ordner_wird_fuer_sich_beurteilt()
    {
        Assert.Null(CheckSeveralTimes(Default));
        _states[Custom] = AuditFolderState.Unprotected;
        Assert.NotNull(CheckSeveralTimes(Custom));
        var other = _dir.File("other");
        _states[other] = AuditFolderState.Unprotected;
        Assert.Contains(other, CheckSeveralTimes(other));
        // Einstellung entfernt: Es bleibt beim Standardordner, nichts zu melden
        Assert.Null(CheckSeveralTimes(Default));
        Assert.Equal(Default, _guard.Folder);
    }

    [Fact]
    public void Eintraege_wechseln_mit_dem_Ordner_und_bleiben_pruefbar()
    {
        var anchors = new MemoryAnchorStore();
        var now = new DateTimeOffset(2026, 10, 19, 8, 0, 0, TimeSpan.Zero);
        var log = new SignedAuditLog(() => new AuditSettings { Directory = _guard.Folder, EventLog = false }, new MemoryKeyStore(), anchors, null, () => now, "LAB-PC-07")
        {
            MayCloseFolder = dir => _states.Single(p => AuditFolderChange.Same(p.Key, dir)).Value == AuditFolderState.Protected,
        };
        // Wie im Dienst: erst die Entscheidung, dann der Eintrag dazu – er steht schon im neuen Ordner
        void Minute(AuditFolderState state)
        {
            _states[Custom] = state;
            if (_guard.Check(Custom) is { } message)
                Assert.NotNull(log.Write(new AuditRecord(AuditEventType.Error, "SYSTEM", AuditAssurance.Service) { Detail = message }));
            Assert.NotNull(log.Write(new AuditRecord(AuditEventType.Locked, @"LAB\operator", AuditAssurance.Client)));
        }
        foreach (var state in new[] { AuditFolderState.Unprotected, AuditFolderState.Protected, AuditFolderState.Protected, AuditFolderState.Unprotected, AuditFolderState.Protected })
            Minute(state);
        using var _ = new UiCulture("en");
        foreach (var folder in new[] { Default, Custom })
        {
            var r = AuditVerifier.VerifyFolder(folder, AuditVerifyOptions.ForPath(folder, anchors, "LAB-PC-07"));
            Assert.True(r.Ok, r.Message);
        }
        var all = new[] { Default, Custom }.SelectMany(d => File.ReadAllLines(Path.Combine(d, "audit-2026-10.jsonl"))).ToList();
        Assert.Equal(4, all.Count(l => l.Contains("VIT-0323", StringComparison.Ordinal)));
        Assert.DoesNotContain(all, l => l.Contains("VIT-0316", StringComparison.Ordinal));
    }
}
