// SPDX-License-Identifier: MIT
using Vitrine.Core.Audit;
using Vitrine.Core.Localization;

namespace Vitrine.Core.Service;

public enum AuditFolderState
{
    /// <summary>Nur Administratoren und SYSTEM können den Ordner ändern (oder es ist der Standardordner).</summary>
    Protected,
    /// <summary>Benutzer könnten ihn ändern, oder das lässt sich nicht feststellen.</summary>
    Unprotected,
    /// <summary>Gibt es (gerade) nicht, z. B. Laufwerk oder Freigabe nicht erreichbar.</summary>
    Unavailable,
}

/// <summary>
/// In welchen Ordner schreibt der Dienst das Protokoll? <c>Audit.Directory</c> nur, solange Benutzer den Ordner nicht ändern
/// können: Der Dienst schreibt als SYSTEM, eine Verknüpfung lenkte ihn sonst auf andere Dateien um. Sonst der Standardordner
/// (VIT-0323). Der Dienst fragt beim Start und jede Minute – sind die Rechte repariert, geht es im eigenen Ordner weiter, und
/// umgekehrt; ein Eintrag nur, wenn sich das Ergebnis ändert. Bis dahin gilt die letzte Entscheidung (<see cref="Folder"/>),
/// auch wenn sich die Einstellung inzwischen geändert hat.
/// </summary>
public sealed class AuditDirectoryGuard(string defaultFolder, Func<string, AuditFolderState> state)
{
    /// <summary>null = Standardordner.</summary>
    private volatile string? _folder;
    private string? _checked;
    private bool _refused;

    /// <summary>Ordner, in den der Dienst schreibt.</summary>
    public string Folder => _folder ?? defaultFolder;

    /// <param name="directory">Eingestellter Ordner.</param>
    /// <returns>Text für einen Fehler-Eintrag, wenn sich das Ergebnis geändert hat, sonst null.</returns>
    public string? Check(string directory)
    {
        bool same = AuditFolderChange.Same(directory, _checked);
        var found = state(directory);
        bool refused = found switch
        {
            AuditFolderState.Protected => false,
            AuditFolderState.Unprotected => true,
            // Kurz nicht erreichbar ist kein Grund zu wechseln: Einträge warten in der App, bis der Ordner wieder da ist. Nur ein
            // Ordner, der noch nie in Ordnung war, wird nicht benutzt.
            _ => !same || _refused,
        };
        string? report = null;
        if (refused && !(same && _refused))
            report = $"{ErrorCodes.AuditDirectoryNotProtected} Audit.Directory {directory} {(found == AuditFolderState.Unavailable ? "is not reachable" : "can be changed by users")} – using {defaultFolder}";
        else if (!refused && same && _refused)
            report = $"{ErrorCodes.AuditDirectoryNotProtected} resolved: users cannot change Audit.Directory {directory} – using it";
        (_checked, _refused) = (directory, refused);
        _folder = refused ? null : directory;
        return report;
    }
}
