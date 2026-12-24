// SPDX-License-Identifier: MIT
using System.Diagnostics;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Windows;

/// <summary>
/// Exitcodes der echten Vitrine.exe. Nur mit --verify-log und --quiet: Das endet auch dann ohne Fenster und ohne Sperre, wenn die
/// Prüfung der Befehlszeile einmal nicht greift.
/// </summary>
public sealed class CommandLineExitTests
{
    [Theory]
    [InlineData(2)]
    [InlineData(3, "--quite")]
    [InlineData(3, "--keys")]
    [InlineData(3, "--from", "2026-13-01")]
    public async Task Falscher_Aufruf_endet_mit_3_und_nicht_wie_eine_Pruefung(int expected, params string[] more)
    {
        using var dir = new TempDir();
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "Vitrine.exe"),
            ["--verify-log", dir.File("missing.jsonl"), "--quiet", .. more]) { UseShellExecute = false })!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try { await p.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException) { p.Kill(); throw; }
        Assert.Equal(expected, p.ExitCode);
    }
}
