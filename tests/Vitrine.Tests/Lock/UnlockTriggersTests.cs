// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;
using Vitrine.Core.Lock;

namespace Vitrine.Tests.Lock;

public sealed class UnlockTriggersTests
{
    [Fact]
    public void Nur_Tastenkuerzel_ohne_brauchbares_Kuerzel_oeffnet_mit_Taste_oder_Klick()
    {
        Assert.Equal(UnlockTrigger.AnyInput, UnlockTriggers.Effective(UnlockTrigger.HotkeyOnly, hotkeyUsable: false));
        Assert.Equal(UnlockTrigger.HotkeyOnly, UnlockTriggers.Effective(UnlockTrigger.HotkeyOnly, hotkeyUsable: true));
    }

    [Theory]
    [InlineData(UnlockTrigger.AnyInput)]
    [InlineData(UnlockTrigger.KeyOnly)]
    public void Andere_Einstellungen_haengen_nicht_am_Kuerzel(UnlockTrigger configured)
    {
        Assert.Equal(configured, UnlockTriggers.Effective(configured, hotkeyUsable: false));
        Assert.Equal(configured, UnlockTriggers.Effective(configured, hotkeyUsable: true));
    }
}
