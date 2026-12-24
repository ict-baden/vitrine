// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Runtime.InteropServices;
using Vitrine.Services.Interop;
using Vitrine.Services.Lock;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Windows;

/// <summary>Thread des Sperr-Desktops, hier am Desktop des Tests: kein eigener Desktop, kein Umschalten, kein Fenster.</summary>
[Collection(WpfCollection.Name)]
public sealed class LockDesktopHostTests
{
    [DllImport("user32.dll")]
    private static extern nint GetThreadDesktop(uint thread);

    /// <summary>
    /// Der Thread bleibt über Sperren hinweg; eine neue Sprache (Auswahl, Richtlinie) muss trotzdem bei ihm ankommen. Aufgerufen
    /// vom UI-Thread wie in der App: Im ersten STA-Thread eines Prozesses legt COM ein Fenster an, und SetThreadDesktop scheitert.
    /// </summary>
    [Fact]
    public void Naechste_Sperre_nutzt_die_neue_Sprache() => WpfHost.Run(() =>
    {
        using var host = new LockDesktopHost();
        var desktop = GetThreadDesktop(Native.GetCurrentThreadId());
        string Language() => host.Dispatcher!.Invoke(() => $"{CultureInfo.CurrentUICulture.Name} {CultureInfo.CurrentCulture.Name}");
        using (new UiCulture("fr"))
        {
            Assert.True(host.Start(desktop));
            Assert.Equal("fr fr", Language());
        }
        using (new UiCulture("de")) Assert.True(host.Start(desktop));
        Assert.Equal("de de", Language());
    });
}
