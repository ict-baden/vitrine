// SPDX-License-Identifier: MIT
using System.Text;
using System.Text.Json.Nodes;
using Vitrine.Core.Audit;
using Vitrine.Core.Integration;

namespace Vitrine.Tests.Integration;

/// <summary>Ereignisstrom der Schnittstelle: Ein Abonnent, der nicht liest, darf weder Vitrine noch andere Abonnenten aufhalten.</summary>
public sealed class EventStreamTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    /// <summary>Wie eine Pipe ohne Puffer: Schreiben endet erst, wenn die Gegenseite liest (<see cref="Open"/>).</summary>
    private sealed class GatedStream(bool open) : MemoryStream
    {
        private readonly TaskCompletionSource _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Open() => _gate.TrySetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            if (!open) await _gate.Task.WaitAsync(ct);
            lock (this) Write(buffer.Span);
        }

        public List<string> Lines()
        {
            lock (this) return Encoding.UTF8.GetString(ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
        }
    }

    private static AuditEntry Entry(int seq) => new() { Event = AuditEventType.Locked, Seq = seq, Detail = "Trigger: test", Hash = $"h{seq}" };

    [Fact]
    public async Task Abonnent_ohne_zu_lesen_haelt_niemanden_auf_und_wird_getrennt()
    {
        var events = new EventStream();
        var stuck = new GatedStream(open: false);
        var reading = new GatedStream(open: true);
        using var stop = new CancellationTokenSource();
        var stuckServed = events.ServeAsync(stuck, "ok", stop.Token);
        var readingServed = events.ServeAsync(reading, "ok", stop.Token);

        // Der Aufrufer ist die Oberfläche: Sie wartet nie. Der lesende Abonnent kommt mit, solange sie ihm Zeit lässt
        await Task.Run(async () =>
        {
            for (int i = 1; i <= EventStream.MaxWaiting + 50; i++)
            {
                events.Broadcast(Entry(i));
                if (i % 100 == 0) await WaitUntil(() => reading.Lines().Count > i);
            }
        }).WaitAsync(Timeout);

        await stuckServed.WaitAsync(Timeout);
        Assert.False(readingServed.IsCompleted);
        await WaitUntil(() => reading.Lines().Count > EventStream.MaxWaiting + 50);
        var lines = reading.Lines();
        Assert.Equal("ok", lines[0]);
        Assert.Equal(Enumerable.Range(1, EventStream.MaxWaiting + 50), lines.Skip(1).Select(l => JsonNode.Parse(l)!["seq"]!.GetValue<int>()));
        await stop.CancelAsync();
        await readingServed.WaitAsync(Timeout);
    }

    [Fact]
    public async Task Langsamer_Abonnent_bekommt_alles_nach_sobald_er_liest()
    {
        var events = new EventStream();
        var slow = new GatedStream(open: false);
        using var stop = new CancellationTokenSource();
        var served = events.ServeAsync(slow, "ok", stop.Token);
        for (int i = 1; i <= 100; i++) events.Broadcast(Entry(i));
        // Zwischendurch beendet Vitrine nichts, nur weil er sich Zeit lässt
        events.Flush(TimeSpan.FromMilliseconds(50));
        Assert.False(served.IsCompleted);
        Assert.Empty(slow.Lines());
        slow.Open();
        events.Flush(Timeout);
        Assert.Equal(101, slow.Lines().Count);
        await stop.CancelAsync();
        await served.WaitAsync(Timeout);
        // Nach dem Ende bekommt er nichts mehr
        events.Broadcast(Entry(101));
        Assert.Equal(101, slow.Lines().Count);
    }

    [Fact]
    public async Task Getrennter_Abonnent_wird_vergessen()
    {
        var events = new EventStream();
        var gone = new GatedStream(open: true);
        await gone.DisposeAsync(); // Schreiben wirft ObjectDisposedException wie eine geschlossene Pipe
        await events.ServeAsync(gone, "ok", CancellationToken.None).WaitAsync(Timeout);
        events.Broadcast(Entry(1));
        events.Flush(TimeSpan.FromSeconds(1));
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        var until = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < until, "Zeit abgelaufen");
            await Task.Delay(5);
        }
    }
}
