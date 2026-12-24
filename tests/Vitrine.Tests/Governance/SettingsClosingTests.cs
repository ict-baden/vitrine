// SPDX-License-Identifier: MIT
using Vitrine.Core.Governance;

namespace Vitrine.Tests.Governance;

public sealed class SettingsClosingTests
{
    [Theory]
    [InlineData(true, false, false, false, true)]
    [InlineData(false, false, false, false, false)] // nichts geändert
    [InlineData(true, true, false, false, false)] // Prüfer können nichts ändern
    [InlineData(true, false, true, false, false)] // andere Person hat entsperrt, Sprachwechsel
    [InlineData(true, false, false, true, false)] // wird gerade gespeichert
    public void Gefragt_wird_nur_bei_Aenderungen_die_sonst_verloren_gingen(bool changed, bool auditOnly, bool forced, bool saving, bool ask) =>
        Assert.Equal(ask, SettingsClosing.MustAsk(changed, auditOnly, forced, saving));
}
