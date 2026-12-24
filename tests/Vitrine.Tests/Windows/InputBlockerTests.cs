// SPDX-License-Identifier: MIT
using Vitrine.Services.Interop;
using Vitrine.Services.Lock;

namespace Vitrine.Tests.Windows;

/// <summary>
/// Entscheidung der Eingabesperre je Taste. Ohne Hooks: <see cref="InputBlocker.Mode"/> bleibt „aus“, der Test ruft nur die
/// Entscheidung auf, die sonst der Hook trifft.
/// </summary>
public sealed class InputBlockerTests
{
    private const uint Ctrl = 0xA2, Alt = 0xA4, L = 0x4C, Win = 0x5B, A = 0x41, Esc = 0x1B;

    [Fact]
    public void Nach_dem_Sperren_mit_dem_Kuerzel_kommt_das_Loslassen_bei_Windows_an()
    {
        using var blocker = new InputBlocker();
        blocker.SetHotkey(Native.MOD_CONTROL | Native.MOD_ALT, L);
        // So steht es, wenn WM_HOTKEY die Sperre auslöst: alle drei Tasten sind noch gedrückt
        blocker.Keys.Begin([Ctrl, Alt, L]);
        Assert.False(blocker.PassKey(L, down: true, BlockMode.Locked)); // Wiederholung der gehaltenen Taste
        foreach (var vk in new[] { L, Alt, Ctrl }) Assert.True(blocker.PassKey(vk, down: false, BlockMode.Locked), $"0x{vk:X}");
    }

    [Fact]
    public void Gesperrt_geht_sonst_keine_Taste_durch()
    {
        using var blocker = new InputBlocker();
        blocker.Keys.Begin([]);
        foreach (var vk in new[] { A, Ctrl, Win, Esc })
        {
            Assert.False(blocker.PassKey(vk, down: true, BlockMode.Locked));
            Assert.False(blocker.PassKey(vk, down: false, BlockMode.Locked));
        }
    }

    [Fact]
    public void Windows_Taste_von_Win_L_bleibt_nicht_haengen()
    {
        using var blocker = new InputBlocker();
        blocker.Keys.Begin([Win, L]); // Lock.ReplaceWinL
        Assert.True(blocker.PassKey(L, down: false, BlockMode.Locked));
        Assert.True(blocker.PassKey(Win, down: false, BlockMode.Locked));
        Assert.False(blocker.PassKey(Win, down: true, BlockMode.Locked));
        Assert.False(blocker.PassKey(Win, down: false, BlockMode.Locked));
    }

    [Fact]
    public void Vor_der_Sperre_gedrueckt_solange_der_Hook_noch_sitzt_zaehlt_mit()
    {
        using var blocker = new InputBlocker();
        blocker.Keys.Begin([]);
        Assert.True(blocker.PassKey(A, down: true, BlockMode.Off));
        Assert.True(blocker.PassKey(A, down: false, BlockMode.Locked));
    }
}
