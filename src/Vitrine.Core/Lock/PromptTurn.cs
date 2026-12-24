// SPDX-License-Identifier: MIT
namespace Vitrine.Core.Lock;

/// <summary>
/// Höchstens ein Dialog gleichzeitig (Entsperren, Signatur, Bestätigung). Zwischen Anfrage und Dialog fragt Vitrine ab, welche
/// Anmeldeverfahren verfügbar sind, und das dauert. In dieser Zeit kam eine zweite Anfrage durch, und es gab zwei Dialoge;
/// wurde inzwischen gesperrt, erschien der Dialog über der Sperre (Prüfung vom 2026-12-23). Der Platz ist deshalb schon
/// während der Vorbereitung vergeben, und vor dem Anzeigen wird noch einmal geprüft.
/// Der Entsperr-Dialog hat Vorrang: Er verdrängt jede andere Anfrage, sonst könnte eine hängende das Entsperren aufhalten.
/// Nur vom UI-Thread benutzt.
/// </summary>
public sealed class PromptTurn
{
    private sealed class Holder(bool unlock)
    {
        public bool Unlock { get; } = unlock;
    }

    private Holder? _current;

    /// <summary>Ein Dialog ist offen oder in Vorbereitung.</summary>
    public bool Busy => _current is not null;

    /// <param name="unlock">Entsperr-Dialog; wartet nur auf einen anderen Entsperr-Dialog.</param>
    /// <param name="allowed">Darf der Dialog gerade erscheinen (Sperrzustand)? Vor und nach der Vorbereitung gefragt.</param>
    /// <param name="prepare">Vorbereitung, z. B. verfügbare Anmeldeverfahren.</param>
    /// <param name="show">Dialog zeigen und auf das Ergebnis warten.</param>
    /// <returns>Ergebnis des Dialogs; null, wenn er nicht gezeigt wurde (Platz vergeben, verdrängt, inzwischen gesperrt).</returns>
    public async Task<TResult?> ShowAsync<TPrepared, TResult>(bool unlock, Func<bool> allowed, Func<Task<TPrepared>> prepare,
        Func<TPrepared, Task<TResult?>> show) where TResult : class
    {
        if (!allowed() || (_current is { } other && (!unlock || other.Unlock))) return null;
        var mine = _current = new Holder(unlock);
        try
        {
            var prepared = await prepare();
            return ReferenceEquals(_current, mine) && allowed() ? await show(prepared) : null;
        }
        finally
        {
            if (ReferenceEquals(_current, mine)) _current = null;
        }
    }

    /// <summary>
    /// Vitrine sperrt: Signatur- und Bestätigungsanfragen, die noch vorbereitet werden, gelten nicht mehr – auch dann nicht,
    /// wenn bis zum Ende der Vorbereitung schon wieder entsperrt ist.
    /// </summary>
    public void Locking()
    {
        if (_current is { Unlock: false }) _current = null;
    }
}
