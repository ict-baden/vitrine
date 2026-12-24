// SPDX-License-Identifier: MIT
namespace Vitrine.Core.Lock;

/// <summary>
/// Höchstens ein Dialog gleichzeitig (Entsperren, Signatur, Bestätigung). Zwischen Anfrage und Dialog fragt Vitrine ab, welche
/// Anmeldeverfahren verfügbar sind, und das dauert. In dieser Zeit kam eine zweite Anfrage durch, und es gab zwei Dialoge;
/// wurde inzwischen gesperrt, erschien der Dialog über der Sperre (Prüfung vom 2026-12-23). Der Platz ist deshalb schon
/// während der Vorbereitung vergeben, und vor dem Anzeigen wird noch einmal geprüft.
/// Der Entsperr-Dialog hat Vorrang und verdrängt jede andere Anfrage. Und eine Vorbereitung, die hängt (Windows Hello antwortet
/// nicht), hält den Platz höchstens <see cref="PrepareLimit"/>: Danach nimmt ihn die nächste Taste, sonst ließe sich nicht mehr
/// entsperren. Nur vom UI-Thread benutzt.
/// </summary>
/// <param name="time">Uhr für <see cref="PrepareLimit"/> (in Tests eine Attrappe).</param>
public sealed class PromptTurn(TimeProvider? time = null)
{
    /// <summary>So lange hält eine Anfrage den Platz, bevor ihr Dialog offen ist.</summary>
    public static readonly TimeSpan PrepareLimit = TimeSpan.FromSeconds(5);

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    private sealed class Holder(bool unlock, long since)
    {
        public bool Unlock { get; } = unlock;
        public long Since { get; } = since;
        public bool Shown { get; set; }
    }

    private Holder? _current;

    /// <summary>Ein Dialog ist offen oder in Vorbereitung.</summary>
    public bool Busy => _current is not null;

    /// <summary>Darf eine neue Anfrage den Platz haben?</summary>
    private bool Free(bool unlock) => _current is not { } other || (unlock && !other.Unlock)
        || (!other.Shown && _time.GetElapsedTime(other.Since) > PrepareLimit);

    /// <param name="unlock">Entsperr-Dialog; wartet nur auf einen anderen Entsperr-Dialog.</param>
    /// <param name="allowed">Darf der Dialog gerade erscheinen (Sperrzustand)? Vor und nach der Vorbereitung gefragt.</param>
    /// <param name="prepare">Vorbereitung, z. B. verfügbare Anmeldeverfahren.</param>
    /// <param name="show">Dialog zeigen und auf das Ergebnis warten.</param>
    /// <returns>Ergebnis des Dialogs; null, wenn er nicht gezeigt wurde (Platz vergeben, verdrängt, inzwischen gesperrt).</returns>
    public async Task<TResult?> ShowAsync<TPrepared, TResult>(bool unlock, Func<bool> allowed, Func<Task<TPrepared>> prepare,
        Func<TPrepared, Task<TResult?>> show) where TResult : class
    {
        if (!allowed() || !Free(unlock)) return null;
        var mine = _current = new Holder(unlock, _time.GetTimestamp());
        try
        {
            var prepared = await prepare();
            // Beim Entsperren gewinnt, wer zuerst fertig ist: Ist die Abfrage nur langsam, verdrängte sonst jede weitere Taste
            // den Dialog, der gerade erscheinen könnte
            bool first = ReferenceEquals(_current, mine) || (unlock && _current is { Unlock: true, Shown: false });
            if (!first || !allowed()) return null;
            _current = mine;
            mine.Shown = true;
            return await show(prepared);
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
