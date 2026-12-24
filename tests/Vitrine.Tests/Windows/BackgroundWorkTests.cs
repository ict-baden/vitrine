// SPDX-License-Identifier: MIT
using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Windows.Threading;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>
/// „Kette prüfen“ und Speichern mit Adminrechten halten den UI-Thread nicht an (Prüfung vom 2026-12-23: Tastenkürzel und
/// Leerlaufsperre standen still, nach 60 s beendete der Dienst Vitrine). Kein UAC, kein Prozess – langsame Attrappen.
/// </summary>
[Collection(WpfCollection.Name)]
public sealed class BackgroundWorkTests
{
    private static readonly byte[] Config = "{ }"u8.ToArray();

    /// <summary>Lebenszeichen der Oberfläche wie in <c>ServiceLink.Initialize</c>, nur schneller: Ticks, während <paramref name="work"/> läuft.</summary>
    private static async Task<int> TicksDuring(Func<Task> work)
    {
        int ticks = 0;
        var alive = new DispatcherTimer(TimeSpan.FromMilliseconds(20), DispatcherPriority.Normal, (_, _) => ticks++, Dispatcher.CurrentDispatcher);
        alive.Start();
        try { await work(); }
        finally { alive.Stop(); }
        return ticks;
    }

    [Fact]
    public Task Lange_Pruefung_haelt_die_Oberflaeche_nicht_an() => WpfHost.RunAsync(async () =>
    {
        var ui = Environment.CurrentManagedThreadId;
        var busy = new List<bool>();
        // Die Meldung der Prüfung entsteht im Hintergrund, aber in der Sprache der Oberfläche
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("fr");
        string? language = null;
        var ticks = await TicksDuring(async () => language = await BackgroundWork.RunAsync(() =>
        {
            Thread.Sleep(500);
            return CultureInfo.CurrentUICulture.Name;
        }, on =>
        {
            Assert.Equal(ui, Environment.CurrentManagedThreadId);
            busy.Add(on);
        }));
        Assert.True(ticks >= 3, $"{ticks} Ticks");
        Assert.Equal([true, false], busy);
        Assert.Equal("fr", language);
        Assert.Equal(ui, Environment.CurrentManagedThreadId);
    });

    [Fact]
    public Task Speichern_mit_Adminrechten_haelt_die_Oberflaeche_nicht_an_und_loescht_die_Datei() => WpfHost.RunAsync(async () =>
    {
        string? file = null;
        int? exit = null;
        var ticks = await TicksDuring(async () => exit = await ElevatedSave.RunAsync(Config, (path, sha) =>
        {
            // Hier wartet sonst die UAC-Abfrage
            Thread.Sleep(500);
            file = path;
            Assert.Equal(Config, File.ReadAllBytes(path));
            Assert.Equal(Convert.ToHexString(SHA256.HashData(Config)), sha);
            return 0;
        }, _ => { }));
        Assert.True(ticks >= 3, $"{ticks} Ticks");
        Assert.Equal(0, exit);
        Assert.False(File.Exists(file));
    });

    [Fact]
    public Task Abgelehnte_UAC_Abfrage_gibt_die_Felder_frei_und_loescht_die_Datei() => WpfHost.RunAsync(async () =>
    {
        string? file = null;
        var busy = new List<bool>();
        await Assert.ThrowsAsync<Win32Exception>(() => ElevatedSave.RunAsync(Config, (path, _) =>
        {
            file = path;
            throw new Win32Exception(1223); // ERROR_CANCELLED
        }, busy.Add));
        Assert.Equal([true, false], busy);
        Assert.False(File.Exists(file));
    });
}
