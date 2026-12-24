// SPDX-License-Identifier: MIT
using Vitrine.Core.Lock;

namespace Vitrine.Tests.Lock;

/// <summary>
/// Nur ein Dialog gleichzeitig, und keiner erscheint nach dem Sperren (Prüfung vom 2026-12-23: Zwei gleichzeitige Anfragen
/// öffneten in 19 von 20 Durchgängen zwei Dialoge). Ablauf wie im LockController: vorbereiten, warten, Dialog zählen.
/// </summary>
public sealed class PromptTurnTests
{
    private readonly PromptTurn _turn = new();
    private bool _locked;
    private int _shown;

    /// <summary>Höchstens zehn Sekunden: Ein Dialog zu viel wartete sonst ewig auf sein Schließen.</summary>
    private static Task<string?> Within(Task<string?> request) => request.WaitAsync(TimeSpan.FromSeconds(10));

    /// <summary>Eine Anfrage; <paramref name="ready"/> beendet die Vorbereitung, <paramref name="closed"/> schließt den Dialog.</summary>
    private Task<string?> Ask(bool unlock, TaskCompletionSource<string> ready, TaskCompletionSource<string?> closed) =>
        _turn.ShowAsync<string, string>(unlock, () => _locked == unlock, () => ready.Task, async prepared =>
        {
            _shown++;
            return await closed.Task ?? prepared;
        });

    private static TaskCompletionSource<string> Ready(string? done = null)
    {
        var t = new TaskCompletionSource<string>();
        if (done is not null) t.SetResult(done);
        return t;
    }

    [Fact]
    public async Task Zweite_Anfrage_waehrend_der_Vorbereitung_wird_abgewiesen()
    {
        var ready = Ready();
        var closed = new TaskCompletionSource<string?>();
        var first = Ask(false, ready, closed);
        Assert.True(_turn.Busy);
        Assert.Null(await Within(Ask(false, Ready("zweite"), closed)));

        ready.SetResult("erste");
        Assert.Null(await Within(Ask(false, Ready("dritte"), closed))); // Dialog offen
        Assert.Equal(1, _shown);
        closed.SetResult(null);
        Assert.Equal("erste", await Within(first));
        Assert.False(_turn.Busy);
    }

    [Fact]
    public async Task Sperre_waehrend_der_Vorbereitung_verhindert_den_Dialog()
    {
        var ready = Ready();
        var request = Ask(false, ready, new());
        _locked = true;
        _turn.Locking();
        ready.SetResult("");
        Assert.Null(await Within(request));
        Assert.Equal(0, _shown);
    }

    [Fact]
    public async Task Sperren_und_Entsperren_waehrend_der_Vorbereitung_verhindert_den_Dialog_auch()
    {
        var ready = Ready();
        var request = Ask(false, ready, new());
        _locked = true;
        _turn.Locking();
        _locked = false;
        ready.SetResult("");
        Assert.Null(await Within(request));
        Assert.Equal(0, _shown);
    }

    [Fact]
    public async Task Entsperren_geht_immer_auch_neben_einer_haengenden_Anfrage()
    {
        var hanging = Ready();
        var request = Ask(false, hanging, new());
        _locked = true; // absichtlich ohne Locking(): Der Vorrang gilt für sich
        var closed = new TaskCompletionSource<string?>();
        var unlock = Ask(true, Ready("entsperrt"), closed);
        Assert.Equal(1, _shown);

        // Die verdrängte Anfrage endet später, ohne den Platz des Entsperr-Dialogs freizugeben
        hanging.SetResult("");
        Assert.Null(await Within(request));
        Assert.True(_turn.Busy);
        Assert.Null(await Within(Ask(true, Ready(""), closed))); // zweite Taste: kein zweiter Entsperr-Dialog
        Assert.Equal(1, _shown);
        closed.SetResult(null);
        Assert.Equal("entsperrt", await Within(unlock));
        Assert.False(_turn.Busy);
    }

    [Fact]
    public async Task Sperrzustand_gilt_schon_vor_der_Vorbereitung()
    {
        _locked = true;
        bool prepared = false;
        Assert.Null(await _turn.ShowAsync<string, string>(false, () => !_locked, () => { prepared = true; return Task.FromResult(""); },
            _ => Task.FromResult<string?>("")));
        Assert.False(prepared);
    }

    [Fact]
    public async Task Platz_ist_nach_Fehlern_wieder_frei()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => _turn.ShowAsync<string, string>(false, () => true,
            () => throw new InvalidOperationException(), _ => Task.FromResult<string?>("")));
        await Assert.ThrowsAsync<InvalidOperationException>(() => _turn.ShowAsync<string, string>(false, () => true,
            () => Task.FromResult(""), _ => throw new InvalidOperationException()));
        Assert.False(_turn.Busy);
        var closed = new TaskCompletionSource<string?>();
        closed.SetResult(null);
        Assert.Equal("ok", await Ask(false, Ready("ok"), closed));
    }
}
