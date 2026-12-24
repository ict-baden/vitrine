// SPDX-License-Identifier: MIT
namespace Vitrine.Core.Lock;

/// <summary>
/// Merkt sich, welche Tasten Windows gerade für gedrückt hält: beim Setzen der Eingabesperre schon gedrückte (Strg, Alt und L
/// des Tastenkürzels) und alle, deren Drücken die Sperre an ein erlaubtes Fenster durchgelassen hat. Ihr Loslassen muss
/// durch, sonst bleiben sie für Windows gedrückt: Nach dem Sperren mit Strg+Alt+L ließ sich das Kennwort dann nicht normal
/// tippen (Prüfung vom 2026-12-23). Das Loslassen aller anderen Tasten bleibt gesperrt, ein Drücken lässt diese Klasse nie
/// durch. Nur vom Hook-Thread benutzt, deshalb ohne Sperre.
/// </summary>
public sealed class KeyReleaseTracker
{
    private readonly bool[] _down = new bool[256];

    /// <summary>Neue Sperre: genau diese virtuellen Tastencodes sind gedrückt.</summary>
    public void Begin(IEnumerable<uint> pressed)
    {
        Array.Clear(_down);
        Add(pressed);
    }

    /// <summary>
    /// Weitere gedrückte Tasten, etwa solange Windows den Hook entfernt hatte. Bekannte bleiben: Ein überzähliges Loslassen
    /// schadet nicht, ein fehlendes schon.
    /// </summary>
    public void Add(IEnumerable<uint> pressed)
    {
        foreach (var vk in pressed) Down(vk, passed: true);
    }

    /// <summary>Taste gedrückt (auch Wiederholung); <paramref name="passed"/>: Die Sperre hat das Ereignis durchgelassen.</summary>
    public void Down(uint vk, bool passed)
    {
        if (passed && vk < _down.Length) _down[vk] = true;
    }

    /// <summary>Taste losgelassen. true = durchlassen, weil Windows sie für gedrückt hält (einmal je Drücken).</summary>
    public bool Up(uint vk)
    {
        if (vk >= _down.Length || !_down[vk]) return false;
        _down[vk] = false;
        return true;
    }
}
