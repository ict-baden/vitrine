// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;
using Vitrine.Core.Lock;

namespace Vitrine.Tests.Lock;

/// <summary>Wann die Abdeckungen einer laufenden Sperre nach einer geänderten Konfiguration neu entstehen.</summary>
public sealed class LockScreenLookTests
{
    private static bool Rebuilds(Action<VitrineConfig> change)
    {
        var cfg = new VitrineConfig();
        change(cfg);
        return LockScreenLook.Of(new VitrineConfig()) != LockScreenLook.Of(cfg);
    }

    [Fact]
    public void Nur_was_am_Sperrbildschirm_zu_sehen_ist()
    {
        Assert.False(Rebuilds(_ => { }));
        Assert.True(Rebuilds(c => c.Appearance.Masks = [MaskRegion.Parse("1:0,0,30,100")!]));
        Assert.True(Rebuilds(c => c.Appearance.Visual = LockVisual.Blank));
        Assert.True(Rebuilds(c => c.Appearance.Message = "Messung läuft"));
        Assert.True(Rebuilds(c => c.Appearance.Language = "fr"));
        Assert.True(Rebuilds(c => c.Unlock.Trigger = UnlockTrigger.HotkeyOnly));
        Assert.True(Rebuilds(c => c.Lock.Hotkey = "Ctrl+Alt+K"));
        // Wer entsperren darf, liest der Dialog selbst
        Assert.False(Rebuilds(c => { c.Unlock.AllowedGroups = ["LAB\\QA"]; c.Lock.IdleMinutes = 5; c.Audit.Enabled = false; }));
    }
}
