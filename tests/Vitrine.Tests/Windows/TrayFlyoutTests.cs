// SPDX-License-Identifier: MIT
using System.Windows;
using System.Windows.Controls;
using Vitrine.Core.Config;
using Vitrine.Core.Localization;
using Vitrine.Tests.TestSupport;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>Flyout im Infobereich: nur das Layout, das Fenster wird nicht gezeigt.</summary>
[Collection(WpfCollection.Name)]
public sealed class TrayFlyoutTests
{
    [Fact]
    public void Hauptknopf_fuellt_die_Zeile_und_die_Kacheln_sind_in_jeder_Sprache_gleich_gross() => WpfHost.Run(() =>
    {
        WpfHost.UseAppResources();
        foreach (var language in UiLanguage.Supported)
        {
            using var _ = new UiCulture(language);
            var flyout = new TrayFlyout("Lab operator · LAB-PC-07", "Ready", "", TrayTexts.LockNow(new VitrineConfig()), ok: true);
            var content = (FrameworkElement)flyout.Content;
            content.Measure(new Size(flyout.Width, double.PositiveInfinity));
            content.Arrange(new Rect(0, 0, flyout.Width, content.DesiredSize.Height));

            var tiles = flyout.Tiles.Children.Cast<Button>().ToList();
            Assert.Equal(3, tiles.Count);
            Assert.All(tiles, t => Assert.Equal(tiles[0].RenderSize, t.RenderSize));
            var row = tiles[^1].TranslatePoint(new Point(tiles[^1].ActualWidth, 0), content).X - tiles[0].TranslatePoint(new Point(0, 0), content).X;
            Assert.True(row > 290, $"{language}: {row}");
            Assert.Equal(row, flyout.LockButton.ActualWidth, 1.0);
        }
    });
}
