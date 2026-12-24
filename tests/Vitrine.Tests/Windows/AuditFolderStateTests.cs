// SPDX-License-Identifier: MIT
using Vitrine.Core.About;
using Vitrine.Core.Service;
using Vitrine.Platform;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Windows;

/// <summary>Beurteilung eines Protokollordners mit den echten Windows-Rechten – nur lesend.</summary>
public sealed class AuditFolderStateTests
{
    [Fact]
    public void Ordner_des_Benutzers_fehlender_Ordner_und_Standardordner()
    {
        using var dir = new TempDir();
        Assert.Equal(AuditFolderState.Unprotected, AuditState.FolderState(dir.Path));
        Assert.Equal(AuditFolderState.Unavailable, AuditState.FolderState(dir.File("fehlt")));
        Assert.Equal(AuditFolderState.Unprotected, AuditState.FolderState("\0"));
        Assert.Equal(AuditFolderState.Protected, AuditState.FolderState(AppPaths.MachineLogDir + "\\"));
    }
}
