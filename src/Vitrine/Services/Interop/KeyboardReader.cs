// SPDX-License-Identifier: MIT
using System.Windows.Input;
using Vitrine.Core.Lock;
using Forms = System.Windows.Forms;

namespace Vitrine.Services.Interop;

/// <summary>
/// Feststelltaste und Tastaturbelegung des aufrufenden UI-Threads (der Dialog kann auf dem des Sperr-Desktops laufen). Die Namen
/// der Belegungen stehen in der Registry; gelesen werden sie nur nach einem Wechsel.
/// </summary>
internal sealed class KeyboardReader
{
    private nint _handle;
    private string? _layout;
    private IReadOnlyCollection<string> _installed = [];

    /// <summary>Wirft nie: Der Hinweis ist ein Zusatz und darf das Entsperren nicht stören.</summary>
    public KeyboardStatus Read()
    {
        try
        {
            var active = Forms.InputLanguage.CurrentInputLanguage;
            if (active.Handle != _handle)
            {
                _handle = active.Handle;
                _layout = active.LayoutName;
                _installed = Forms.InputLanguage.InstalledInputLanguages.Cast<Forms.InputLanguage>().Select(l => l.LayoutName).ToList();
            }
            return new KeyboardStatus(Keyboard.IsKeyToggled(Key.CapsLock), _layout, _installed);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return KeyboardStatus.Unknown; }
    }
}
