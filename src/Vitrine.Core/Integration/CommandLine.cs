// SPDX-License-Identifier: MIT
using System.Globalization;
using System.Text.RegularExpressions;
using Vitrine.Core.Governance;

namespace Vitrine.Core.Integration;

/// <summary>Was nach einem Schalter stehen darf.</summary>
public enum SwitchValue
{
    None,
    Required,
    Optional,
    /// <summary>Pflicht, eine Prozessnummer.</summary>
    Number,
    /// <summary>Pflicht, ein Tag als JJJJ-MM-TT.</summary>
    Date,
    /// <summary>Pflicht, eine Auswahl des Protokollberichts (<see cref="Governance.AuditReportEvents"/>).</summary>
    AuditEvents,
}

/// <param name="Name">Mit den beiden Strichen, klein geschrieben.</param>
/// <param name="Value">Wert nach dem Schalter.</param>
/// <param name="Internal">Ruft Vitrine nur selbst auf (steht nicht in der Kurzhilfe).</param>
/// <param name="Needs">Ergänzt nur diese Schalter und ist ohne einen davon ein Fehler.</param>
public sealed record CommandLineSwitch(string Name, SwitchValue Value = SwitchValue.None, bool Internal = false, params string[] Needs);

/// <summary>
/// Befehlszeile von Vitrine.exe (docs/command-line.md). Unbekannte Schalter und fehlende Werte sind ein Fehler: Vorher fielen
/// sie weg, und Vitrine startete normal – ein vertipptes „--verify-logs … --quiet“ meldete der Überwachung mit Exitcode 0 ein
/// intaktes Protokoll (Prüfung vom 2026-12-23). Schalter ohne Rücksicht auf Groß-/Kleinschreibung und Leerzeichen am Rand.
/// </summary>
public sealed partial class CommandLine
{
    /// <summary>Exitcode eines Aufrufs, den Vitrine nicht versteht (0 bis 2 haben je Schalter eine eigene Bedeutung).</summary>
    public const int InvalidExitCode = 3;

    public static IReadOnlyList<CommandLineSwitch> Switches { get; } =
    [
        new("--help"),
        new("--lock"),
        new("--settings"),
        new("--verify-log", SwitchValue.Required),
        new("--keys", SwitchValue.Required, Needs: ["--verify-log", "--audit-report"]),
        new("--quiet"),
        new("--export-audit-key", SwitchValue.Optional),
        new("--rotate-audit-key"),
        new("--register-eventlog"),
        // Fehlt die Datei, meldet der Bericht das selbst (VIT-0435, Exitcode 1) – das gab es schon vor dieser Prüfung
        new("--authorization-report", SwitchValue.Optional),
        new("--audit-report", SwitchValue.Required),
        new("--from", SwitchValue.Date, Needs: "--audit-report"),
        new("--to", SwitchValue.Date, Needs: "--audit-report"),
        new("--events", SwitchValue.AuditEvents, Needs: "--audit-report"),
        new("--log", SwitchValue.Required, Needs: "--audit-report"),
        new("--screenshots", SwitchValue.Required),
        new("--theme", SwitchValue.Required, Needs: "--screenshots"),
        new("--mica", Internal: true, Needs: "--screenshots"),
        new("--apply-config", SwitchValue.Required, Internal: true),
        new("--sha256", SwitchValue.Required, Internal: true, Needs: "--apply-config"),
        new("--watchdog", SwitchValue.Number, Internal: true),
        new("--service", Internal: true),
        new("--agent", Internal: true),
        new("--autostart", Internal: true),
    ];

    private readonly Dictionary<string, string?> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _errors = [];

    private CommandLine() { }

    /// <summary>Argumente, die Vitrine nicht kennt, und Schalter, denen etwas fehlt; leer = Aufruf in Ordnung.</summary>
    public IReadOnlyList<string> Errors => _errors;

    /// <summary>Bildschirmschoner: 's' starten, 'c' konfigurieren, 'p' Vorschau; null = kein solcher Aufruf.</summary>
    public char? Screensaver { get; private set; }

    /// <summary>
    /// Der Aufruf soll sperren (--lock oder Bildschirmschoner). Dann sperrt Vitrine auch, wenn weitere Argumente falsch sind:
    /// Eine Sperre, die ausbleibt, wäre der größere Schaden.
    /// </summary>
    public bool WantsLock => Has("--lock") || Screensaver == 's';

    public bool Has(string name) => _values.ContainsKey(name);

    /// <summary>Wert nach dem Schalter; null = Schalter oder Wert fehlt. Mehrfach genannt gilt der erste.</summary>
    public string? Value(string name) => _values.GetValueOrDefault(name);

    /// <summary>Tag nach einem Schalter (<see cref="SwitchValue.Date"/>); null = Schalter oder Wert fehlt.</summary>
    public DateOnly? Date(string name) => Value(name) is { } text && TryDate(text, out var day) ? day : null;

    /// <summary>Auswahl der Ereignisse für <c>--audit-report</c>; ohne <c>--events</c> alle.</summary>
    public AuditReportEvents Events => Value("--events") is { } text && TryEvents(text, out var events) ? events : AuditReportEvents.All;

    private static bool TryDate(string text, out DateOnly day) =>
        DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out day);

    // Nur die Namen: Enum.TryParse nähme auch Zahlen und Listen
    private static bool TryEvents(string text, out AuditReportEvents events) =>
        Enum.TryParse(text, ignoreCase: true, out events) && Enum.GetNames<AuditReportEvents>().Contains(text, StringComparer.OrdinalIgnoreCase);

    private static bool Valid(SwitchValue kind, string value) => kind switch
    {
        SwitchValue.Number => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out _),
        SwitchValue.Date => TryDate(value, out _),
        SwitchValue.AuditEvents => TryEvents(value, out _),
        _ => true,
    };

    public static CommandLine Parse(IReadOnlyList<string> rawArgs)
    {
        var args = rawArgs.Select(a => a.Trim()).ToArray();
        var result = new CommandLine();
        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg.Length == 0) continue;
            if (ScreensaverSwitch().Match(arg) is { Success: true } saver)
            {
                result.Screensaver ??= char.ToLowerInvariant(saver.Groups[1].Value[0]);
                // „/p 1234“: Fenster der Vorschau
                if (i + 1 < args.Length && args[i + 1].Length > 0 && args[i + 1].All(char.IsAsciiDigit)) i++;
                continue;
            }
            if (Switches.FirstOrDefault(s => s.Name.Equals(arg, StringComparison.OrdinalIgnoreCase)) is not { } known)
            {
                result._errors.Add(arg);
                continue;
            }
            string? value = null;
            if (known.Value != SwitchValue.None)
            {
                // Ein Wert, der mit „--“ beginnt, ist der nächste Schalter
                if (i + 1 < args.Length && args[i + 1].Length > 0 && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) value = args[++i];
                if (value is null)
                {
                    if (known.Value != SwitchValue.Optional) result._errors.Add(known.Name);
                }
                else if (!Valid(known.Value, value)) result._errors.Add($"{known.Name} {value}");
            }
            result._values.TryAdd(known.Name, value);
        }
        foreach (var s in Switches)
            if (s.Needs.Length > 0 && result.Has(s.Name) && !s.Needs.Any(result.Has)) result._errors.Add(s.Name);
        return result;
    }

    /// <summary>Wie Windows Bildschirmschoner aufruft: /s, /c, /p, auch groß geschrieben und mit Fenster dahinter („/c:1234“).</summary>
    [GeneratedRegex(@"^/([scp])(?::?\d+)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScreensaverSwitch();
}
