// SPDX-License-Identifier: MIT
using Vitrine.Core.Config;

namespace Vitrine.Core.Lock;

/// <summary>Was den Entsperr-Dialog öffnet (<see cref="UnlockSettings.Trigger"/>).</summary>
public static class UnlockTriggers
{
    /// <summary>
    /// „Nur mit Tastenkürzel“ ohne brauchbares Kürzel (leer, nicht lesbar, Strg+Alt+Entf) sperrte alle aus: Kein Tastendruck
    /// und kein Klick öffnete den Dialog, auch nicht für Administratoren (Prüfung vom 2026-12-23). Dann gilt „Taste oder Klick“.
    /// </summary>
    /// <param name="hotkeyUsable">Lässt sich <see cref="LockSettings.Hotkey"/> während der Sperre drücken?</param>
    public static UnlockTrigger Effective(UnlockTrigger configured, bool hotkeyUsable) =>
        configured == UnlockTrigger.HotkeyOnly && !hotkeyUsable ? UnlockTrigger.AnyInput : configured;
}
