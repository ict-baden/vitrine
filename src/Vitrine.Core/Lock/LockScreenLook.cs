// SPDX-License-Identifier: MIT
using System.Text.Json;
using Vitrine.Core.Config;

namespace Vitrine.Core.Lock;

/// <summary>Was die Abdeckungen einer Sperre zeigen – Grundlage der Frage, ob sie nach einer Änderung neu aufgebaut werden müssen.</summary>
public static class LockScreenLook
{
    /// <summary>
    /// Vergleichstext: die ganze Darstellung (mit Sprache) und, wie sich der Dialog öffnen lässt, denn das steht im Hinweis. Beim
    /// eigenen Sperr-Desktop kommt die Vorschau dazu.
    /// </summary>
    public static string Of(VitrineConfig cfg) => JsonSerializer.Serialize(
        new object?[] { cfg.Appearance, cfg.Unlock.Trigger, cfg.Lock.Hotkey, cfg.Lock.DesktopShowPreview, cfg.Lock.DesktopPreviewSeconds }, ConfigStore.Json);
}
