// SPDX-License-Identifier: MIT
using System.Windows;
using System.Windows.Automation;
using Vitrine.Abstractions;
using Vitrine.Core.Lock;
using Vitrine.Tests.TestSupport;
using Vitrine.UI;

namespace Vitrine.Tests.Windows;

/// <summary>Entsperr-Dialog mit Attrappen; das Fenster wird nicht gezeigt, es liest und sperrt keine Eingaben.</summary>
[Collection(WpfCollection.Name)]
public sealed class UnlockWindowTests
{
    private sealed class Method(string id, AuthInputKind input) : IAuthProvider
    {
        public string Id => id;
        public string DisplayName => id;
        public string Glyph => "";
        public AuthInputKind Input => input;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AuthOutcome> AuthenticateAsync(AuthRequest request, CancellationToken ct) => throw new NotSupportedException();
    }

    private static UnlockWindow Dialog(AuthInputKind input, Func<KeyboardStatus> keyboard) => new(new PromptRequest
    {
        Heading = "Lab operator",
        Reason = "Unlock",
        Methods = [new Method("test", input)],
        Verify = (_, _, _) => Task.FromResult<(AuthOutcome?, string?, TimeSpan)>((null, null, TimeSpan.Zero)),
        Keyboard = keyboard,
    });

    [Fact]
    public void Hinweis_folgt_Feststelltaste_und_Belegung() => WpfHost.Run(() =>
    {
        WpfHost.UseAppResources();
        using var _ = new UiCulture("de");
        var status = new KeyboardStatus(false, "Deutsch", ["Deutsch"]);
        var w = Dialog(AuthInputKind.UsernamePassword, () => status);
        Assert.Equal(Visibility.Collapsed, w.KeyboardRow.Visibility);

        status = new KeyboardStatus(true, "Deutsch", ["Deutsch"]);
        w.UpdateKeyboardHint();
        Assert.Equal(Visibility.Visible, w.KeyboardRow.Visibility);
        Assert.Equal(Visibility.Visible, w.CapsLockHint.Visibility);
        Assert.Equal(Visibility.Collapsed, w.LayoutHint.Visibility);
        Assert.Equal("Feststelltaste ist an", AutomationProperties.GetHelpText(w.SecretBox));

        status = new KeyboardStatus(false, "US", ["Deutsch", "US"]);
        w.UpdateKeyboardHint();
        Assert.Equal(Visibility.Collapsed, w.CapsLockHint.Visibility);
        Assert.Equal("Tastatur: US", w.LayoutHint.Text);
        Assert.Equal("Tastatur: US", AutomationProperties.GetHelpText(w.SecretBox));
    });

    [Fact]
    public void Ohne_Kennwortfeld_kein_Hinweis() => WpfHost.Run(() =>
    {
        WpfHost.UseAppResources();
        Assert.Equal(Visibility.Collapsed, Dialog(AuthInputKind.External, () => new KeyboardStatus(true, "US", ["Deutsch", "US"])).KeyboardRow.Visibility);
    });

    /// <summary>Echte Abfrage auf diesem Rechner: Welche Belegung aktiv ist, ist offen, aber sie muss eine der eingerichteten sein.</summary>
    [Fact]
    public void Windows_nennt_die_Belegungen() => WpfHost.Run(() =>
    {
        var status = new Vitrine.Services.Interop.KeyboardReader().Read();
        Assert.False(string.IsNullOrWhiteSpace(status.Layout));
        // Ohne angemeldeten Benutzer (Dienst, CI) nennt Windows die aktive Belegung, aber keine Liste
        if (status.Installed.Count > 0) Assert.Contains(status.Layout, status.Installed);
    });
}
