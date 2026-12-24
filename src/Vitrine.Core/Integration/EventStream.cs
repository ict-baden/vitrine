// SPDX-License-Identifier: MIT
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Vitrine.Core.Audit;

namespace Vitrine.Core.Integration;

/// <summary>
/// Ereignisse an die Abonnenten der Schnittstelle (<c>subscribe</c>, docs/interface.md). Jeder hat eine eigene begrenzte
/// Warteschlange und eine eigene Schreibaufgabe: Ein Abonnent, der nicht liest, hält nur sich selbst auf. Vorher schrieb
/// Vitrine direkt in seine Pipe und wartete, bis er las – auf dem Thread der Oberfläche, also mitten im Sperren oder
/// Entsperren.
/// </summary>
public sealed class EventStream
{
    /// <summary>So viele Ereignisse warten auf einen Abonnenten; danach beendet Vitrine seine Verbindung.</summary>
    public const int MaxWaiting = 256;

    private readonly List<Subscriber> _subscribers = [];

    /// <summary>
    /// Bedient einen Abonnenten, bis er die Verbindung trennt, zu weit zurückliegt oder <paramref name="ct"/> endet. Danach
    /// schließt der Aufrufer <paramref name="stream"/>; bis dahin schreibt nichts anderes hinein.
    /// </summary>
    /// <param name="confirmation">Antwort auf „subscribe“, immer die erste Zeile.</param>
    public async Task ServeAsync(Stream stream, string confirmation, CancellationToken ct)
    {
        var subscriber = new Subscriber(stream);
        subscriber.Send(confirmation);
        lock (_subscribers) _subscribers.Add(subscriber);
        try { await subscriber.RunAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
        finally { Remove(subscriber); }
    }

    /// <summary>Ereignis an alle Abonnenten, ohne auf einen von ihnen zu warten (jeder Thread).</summary>
    public void Broadcast(AuditEntry e)
    {
        Subscriber[] subscribers;
        lock (_subscribers) subscribers = _subscribers.ToArray();
        if (subscribers.Length == 0) return;
        var json = JsonSerializer.Serialize(new
        {
            @event = e.Event.ToString(),
            time = e.Time,
            actor = e.Actor,
            method = e.Method,
            detail = e.Detail,
            seq = e.Seq,
            hash = e.Hash,
        });
        foreach (var s in subscribers)
            if (!s.Send(json)) Remove(s);
    }

    /// <summary>Beim Beenden: kurz warten, bis die Abonnenten gelesen haben, was schon unterwegs ist.</summary>
    public void Flush(TimeSpan timeout)
    {
        Subscriber[] subscribers;
        lock (_subscribers) subscribers = _subscribers.ToArray();
        var until = DateTime.UtcNow + timeout;
        while (subscribers.Any(s => s.Waiting > 0) && DateTime.UtcNow < until) Thread.Sleep(10);
    }

    private void Remove(Subscriber s)
    {
        lock (_subscribers) _subscribers.Remove(s);
    }

    private sealed class Subscriber(Stream stream)
    {
        private readonly Channel<string> _lines = Channel.CreateBounded<string>(new BoundedChannelOptions(MaxWaiting) { SingleReader = true });
        private readonly CancellationTokenSource _tooSlow = new();
        private int _waiting;

        /// <summary>Zeilen, die er noch nicht bekommen hat.</summary>
        public int Waiting => Volatile.Read(ref _waiting);

        /// <summary>false = Warteschlange voll; die Verbindung wird beendet.</summary>
        public bool Send(string line)
        {
            Interlocked.Increment(ref _waiting);
            if (_lines.Writer.TryWrite(line)) return true;
            // Er liest nicht: Das laufende Schreiben käme nie zurück. Im Hintergrund abbrechen, nie auf dem Thread des Aufrufers
            Volatile.Write(ref _waiting, 0);
            _ = _tooSlow.CancelAsync();
            return false;
        }

        public async Task RunAsync(CancellationToken ct)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, _tooSlow.Token);
            await foreach (var line in _lines.Reader.ReadAllAsync(stop.Token).ConfigureAwait(false))
            {
                await stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\n"), stop.Token).ConfigureAwait(false);
                Interlocked.Decrement(ref _waiting);
            }
        }
    }
}
