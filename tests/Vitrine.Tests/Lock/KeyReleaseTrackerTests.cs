// SPDX-License-Identifier: MIT
using Vitrine.Core.Lock;

namespace Vitrine.Tests.Lock;

/// <summary>Welches Loslassen die Eingabesperre durchlässt (Prüfung vom 2026-12-23: Strg und Alt blieben nach dem Sperren gedrückt).</summary>
public sealed class KeyReleaseTrackerTests
{
    private const uint Ctrl = 0xA2, Alt = 0xA4, L = 0x4C, Win = 0x5B, Enter = 0x0D, A = 0x41;
    private readonly KeyReleaseTracker _keys = new();

    [Fact]
    public void Tasten_des_Kuerzels_gehen_beim_Loslassen_genau_einmal_durch()
    {
        _keys.Begin([Ctrl, Alt, L]);
        foreach (var vk in new[] { L, Alt, Ctrl })
        {
            Assert.True(_keys.Up(vk));
            Assert.False(_keys.Up(vk));
        }
    }

    [Fact]
    public void Waehrend_der_Sperre_gedrueckt_bleibt_auch_das_Loslassen_gesperrt()
    {
        _keys.Begin([]);
        _keys.Down(A, passed: false);
        Assert.False(_keys.Up(A));
    }

    [Fact]
    public void Im_Dialog_gedrueckt_und_nach_dem_Schliessen_losgelassen_geht_durch()
    {
        _keys.Begin([]);
        _keys.Down(Enter, passed: true);
        _keys.Down(Enter, passed: false); // Wiederholung, der Dialog ist schon zu
        Assert.True(_keys.Up(Enter));
        Assert.False(_keys.Up(Enter));
    }

    [Fact]
    public void Erneut_gedrueckte_Taste_des_Kuerzels_ist_eine_neue_Taste()
    {
        _keys.Begin([Ctrl]);
        Assert.True(_keys.Up(Ctrl));
        _keys.Down(Ctrl, passed: false);
        Assert.False(_keys.Up(Ctrl));
    }

    [Fact]
    public void Neue_Sperre_vergisst_alte_Tasten_und_ein_erneuerter_Hook_behaelt_sie()
    {
        _keys.Begin([Win]);
        _keys.Add([A]); // Windows hatte den Hook entfernt, A kam daran vorbei
        Assert.True(_keys.Up(A));
        Assert.True(_keys.Up(Win));

        _keys.Begin([Win]);
        _keys.Begin([]);
        Assert.False(_keys.Up(Win));
    }

    [Fact]
    public void Codes_ausserhalb_des_Bereichs_schaden_nicht()
    {
        _keys.Begin([0, 255, 256, uint.MaxValue]);
        Assert.True(_keys.Up(255));
        Assert.False(_keys.Up(256));
        Assert.False(_keys.Up(uint.MaxValue));
    }
}
