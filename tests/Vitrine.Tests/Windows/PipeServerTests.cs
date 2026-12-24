// SPDX-License-Identifier: MIT
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Windows.Threading;
using Vitrine.Core.About;
using Vitrine.Core.Audit;
using Vitrine.Core.Config;
using Vitrine.Services.Integration;
using Vitrine.Services.Lock;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Windows;

/// <summary>
/// Schnittstelle mit echter Named Pipe (eigener Name, nicht der dieser Sitzung). Vom LockController nur das Ereignis
/// <see cref="LockController.Audited"/> – er wird nicht aufgebaut, nichts wird gesperrt.
/// </summary>
public sealed class PipeServerTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly LockController _lock = (LockController)RuntimeHelpers.GetUninitializedObject(typeof(LockController));
    private readonly int _session = Random.Shared.Next(1_000_000, int.MaxValue);
    private readonly PipeServer _server;

    public PipeServerTests()
    {
        var store = new ConfigStore(new ConfigFiles(_dir.File("m"), _dir.File("lm"), _dir.File("u"), _dir.File("lu")), []);
        _server = new PipeServer(_lock, store, Dispatcher.CurrentDispatcher, _session, () => { });
        Assert.False(_server.NameTaken);
    }

    public void Dispose()
    {
        _server.Dispose();
        _dir.Dispose();
    }

    /// <summary>Eintrag, wie ihn der LockController meldet.</summary>
    private void Raise(int seq) =>
        ((Action<AuditEntry>?)typeof(LockController).GetField(nameof(LockController.Audited), BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(_lock))
        ?.Invoke(new AuditEntry { Event = AuditEventType.Locked, Seq = seq, Detail = "Trigger: test" });

    private async Task<(NamedPipeClientStream Pipe, StreamReader Reader)> Subscribe()
    {
        var pipe = new NamedPipeClientStream(".", AppPaths.PipeName(_session), PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(10_000);
        await pipe.WriteAsync(Encoding.UTF8.GetBytes("{\"cmd\":\"subscribe\"}\n"));
        var reader = new StreamReader(pipe, Encoding.UTF8);
        Assert.Equal("""{"ok":true,"subscribed":true}""", await ReadLine(reader));
        return (pipe, reader);
    }

    private static Task<string?> ReadLine(StreamReader r) => r.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20));

    [Fact]
    public async Task Abonnent_der_nicht_liest_haelt_Vitrine_nicht_an()
    {
        const int count = 300;
        var stuck = await Subscribe();
        var reading = await Subscribe();
        int read = 0;
        var received = Task.Run(async () =>
        {
            var seqs = new List<int>();
            while (seqs.Count < count && await ReadLine(reading.Reader) is { } line)
            {
                seqs.Add(JsonNode.Parse(line)!["seq"]!.GetValue<int>());
                Volatile.Write(ref read, seqs.Count);
            }
            return seqs;
        });

        // Vorher hing schon das erste Ereignis, bis der Client las – auf dem Thread, der gerade sperrt oder entsperrt
        var raised = Task.Run(async () =>
        {
            for (int i = 1; i <= count; i++)
            {
                Raise(i);
                // Dem lesenden Abonnenten Zeit lassen (die Rechner der CI sind langsam)
                if (i % 100 == 0) while (Volatile.Read(ref read) < i) await Task.Delay(5);
            }
        });
        await raised.WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(Enumerable.Range(1, count), await received.WaitAsync(TimeSpan.FromSeconds(20)));
        // Getrennt: Nach dem, was noch in der Pipe steht, endet der Datenstrom
        int left = 0;
        while (await ReadLine(stuck.Reader) is not null) left++;
        Assert.True(left < count, $"{left} Zeilen");
        // Neu verbinden geht
        var again = await Subscribe();
        Raise(count + 1);
        Assert.Contains($"\"seq\":{count + 1}", await ReadLine(again.Reader));
        foreach (var c in new[] { stuck, reading, again }) await c.Pipe.DisposeAsync();
    }
}
