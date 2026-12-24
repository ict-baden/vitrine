// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Vitrine.Core.Config;

/// <summary>
/// Stand der Quellen, aus denen die Konfiguration kommt, je Teil als SHA-256: Richtlinien, Gerätedatei, Benutzerdatei. Ein Teil,
/// der sich gerade nicht lesen lässt, ist null und zählt als unverändert – getrennt, weil jeder Benutzer eine Datei offen halten
/// kann, die er lesen darf: Damit soll er keine neue Richtlinie aufhalten.
/// </summary>
public sealed record ConfigFingerprint(string? Policies, string? Machine, string? User)
{
    /// <summary>Hat sich seit <paramref name="loaded"/> etwas geändert, das sich lesen lässt?</summary>
    public bool DiffersFrom(ConfigFingerprint loaded) =>
        Differs(Policies, loaded.Policies) || Differs(Machine, loaded.Machine) || Differs(User, loaded.User);

    private static bool Differs(string? now, string? loaded) => now is not null && now != loaded;

    /// <summary>Alle Werte der genannten Abschnitte, unabhängig von der Reihenfolge, in der die Registry sie liefert.</summary>
    internal static string OfPolicies(IEnumerable<IPolicySource> sources, IReadOnlyList<string> sections)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var source in sources)
        {
            Add(hash, source.Name);
            foreach (var section in sections)
            {
                if (source.ReadSection(section) is not { Count: > 0 } values) continue;
                Add(hash, section);
                foreach (var (name, value) in values.OrderBy(v => v.Key, StringComparer.OrdinalIgnoreCase))
                {
                    Add(hash, name.ToUpperInvariant());
                    Add(hash, value.GetType().Name);
                    var items = value is string[] list ? list : [Convert.ToString(value, CultureInfo.InvariantCulture) ?? ""];
                    Add(hash, items.Length.ToString(CultureInfo.InvariantCulture));
                    foreach (var item in items) Add(hash, item);
                }
            }
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    /// <param name="text">Inhalt, null = es gibt die Datei nicht.</param>
    internal static string OfFile(string file, string? text)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Add(hash, text is null ? "" : file);
        Add(hash, text ?? "");
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    /// <summary>Mit der Länge davor: „ab“ + „c“ ist etwas anderes als „a“ + „bc“.</summary>
    private static void Add(IncrementalHash hash, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        hash.AppendData(BitConverter.GetBytes(bytes.Length));
        hash.AppendData(bytes);
    }
}

public enum ConfigWatchResult
{
    Unchanged,
    /// <summary>Geändert, aber noch nicht zweimal gleich gelesen.</summary>
    Settling,
    /// <summary>Jetzt neu laden.</summary>
    Changed,
}

/// <summary>
/// Bemerkt geänderte Richtlinien und eine geänderte Gerätekonfiguration, ohne dass Vitrine neu startet – auch während der Sperre:
/// Wer sich mit einer Richtlinie ausgesperrt hat, braucht genau dann die berichtigte. Gelesen wird auf einem Thread des Pools,
/// nie auf dem UI-Thread; geladen wird erst, wenn zwei Abfragen nacheinander dasselbe sehen, denn Windows schreibt Richtlinien
/// Wert für Wert.
/// </summary>
/// <param name="now">Stand der Quellen jetzt (<see cref="ConfigStore.Fingerprint"/>).</param>
/// <param name="loaded">Stand beim letzten Laden (<see cref="ConfigStore.LoadedFingerprint"/>).</param>
/// <param name="changed">Neu laden (auf dem Thread des Zeitgebers aufgerufen). Geschieht es nicht, kommt der Aufruf wieder.</param>
public sealed class ConfigWatcher(Func<ConfigFingerprint> now, Func<ConfigFingerprint> loaded, Action changed) : IDisposable
{
    /// <summary>Abstand der Abfragen; so oft liest auch der Dienst seine Konfiguration.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>Abstand, solange eine Änderung noch nicht feststeht.</summary>
    public static readonly TimeSpan SettleTime = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Nach so vielen verschiedenen Ständen wird trotzdem geladen: Mit einer erlaubten Benutzerdatei, die sich laufend ändert,
    /// hielte ein Benutzer sonst jede Richtlinie auf.
    /// </summary>
    public const int MaxSettling = 12;

    /// <summary>Kürzer nur in Tests.</summary>
    internal TimeSpan PollInterval { get; init; } = Interval;
    internal TimeSpan PollSettleTime { get; init; } = SettleTime;

    private ConfigFingerprint? _last;
    private int _settling;
    private Timer? _timer;
    private volatile bool _disposed;

    public void Start()
    {
        // Erst anlegen, dann stellen: Der Zeitgeber stellt sich selbst neu, immer erst nach der Abfrage
        _timer = new Timer(_ => Poll());
        Next(PollInterval);
    }

    private void Poll()
    {
        var result = ConfigWatchResult.Unchanged;
        try
        {
            result = Tick();
            if (result == ConfigWatchResult.Changed && !_disposed) changed();
        }
        catch { /* auf diesem Thread beendete eine Ausnahme Vitrine, auch mitten in der Sperre */ }
        // Auch nach „geändert“ bald nachsehen: Vielleicht konnte noch nicht geladen werden
        Next(result == ConfigWatchResult.Unchanged ? PollInterval : PollSettleTime);
    }

    private void Next(TimeSpan due)
    {
        try { if (!_disposed) _timer?.Change(due, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Eine Abfrage.</summary>
    public ConfigWatchResult Tick()
    {
        var seen = now();
        if (!seen.DiffersFrom(loaded()))
        {
            (_last, _settling) = (null, 0);
            return ConfigWatchResult.Unchanged;
        }
        if (seen != _last && ++_settling < MaxSettling)
        {
            _last = seen;
            return ConfigWatchResult.Settling;
        }
        (_last, _settling) = (null, 0);
        return ConfigWatchResult.Changed;
    }

    public void Dispose()
    {
        _disposed = true;
        _timer?.Dispose();
    }
}
