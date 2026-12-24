// SPDX-License-Identifier: MIT
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Vitrine.Core.About;
using Vitrine.Core.Auth;
using Vitrine.Core.Lock;
using Vitrine.Tests.TestSupport;

namespace Vitrine.Tests.Infrastructure;

/// <summary>Pflichten aus den Richtlinien, die sich am Repo prüfen lassen (03, 06, 12).</summary>
public sealed class RepositoryTests
{
    [Fact]
    public void Jede_Quelldatei_beginnt_mit_SPDX()
    {
        var files = RepoPaths.Files("src", "*.cs").Concat(RepoPaths.Files("tests", "*.cs")).Concat(RepoPaths.Files("samples", "*.cs"));
        var missing = files.Where(f => !File.ReadLines(f).First().StartsWith("// SPDX-License-Identifier: MIT", StringComparison.Ordinal)).ToList();
        Assert.True(missing.Count == 0, string.Join("\n", missing));
    }

    [Theory]
    [InlineData("en-US", "", "unsaved data is lost", "Lock workstation")]
    [InlineData("de-DE", ".de", "ungespeicherte Daten gehen verloren", "Windows sperren")]
    public void Massnahme_nach_Fehlversuchen_warnt_vor_Datenverlust(string policy, string language, string warning, string advice)
    {
        // Abmelden und Herunterfahren sind erzwungen; jeder an der Tastatur kann sie auslösen
        var help = XDocument.Load(Path.Combine(RepoPaths.Root, $"policy/{policy}/Vitrine.adml")).Descendants()
            .Single(e => e.Name.LocalName == "string" && (string?)e.Attribute("id") == "Security_FailureAction_Help").Value;
        Assert.Contains(warning, help);
        Assert.Contains(advice, help);
        var card = LocalizationTests.Load(Path.Combine(RepoPaths.Root, $"src/Vitrine/Resources/UiStrings{language}.resx"))["Sec_Action_Desc"];
        Assert.Contains(warning, card);
        Assert.Contains("{ui:T Sec_Action_Desc}", File.ReadAllText(Path.Combine(RepoPaths.Root, "src/Vitrine/UI/SettingsWindow.xaml")));
    }

    [Theory]
    [InlineData("en-US", "With the Vitrine service (default), give users read access only", "Without the service, users need the right to create and append files")]
    [InlineData("de-DE", "Mit dem Vitrine-Dienst (Standard) geben Sie Benutzern dort nur Leserechte", "Ohne den Dienst brauchen Benutzer dort das Recht, Dateien anzulegen und anzuhängen")]
    public void Richtlinie_zum_Protokollordner_nennt_die_Rechte_mit_und_ohne_Dienst(string policy, string with, string without)
    {
        // Prüfung vom 2026-12-24: Der Text empfahl das Recht zum Anhängen für alle. Mit Dienst fallen fremde Zeilen erst bei der
        // Prüfung des Protokolls auf, denn einen Ordner mit diesem Recht lehnt der Dienst nicht ab
        var help = XDocument.Load(Path.Combine(RepoPaths.Root, $"policy/{policy}/Vitrine.adml")).Descendants()
            .Single(e => e.Name.LocalName == "string" && (string?)e.Attribute("id") == "Audit_Directory_Help").Value;
        Assert.Contains(with, help);
        Assert.Contains(without, help);
    }

    [Fact]
    public void Vitrine_laedt_keine_Startup_Hooks()
    {
        // Prüfung vom 2026-12-23: DOTNET_STARTUP_HOOKS lud eine beliebige DLL in die echte Vitrine.exe
        var project = XDocument.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Vitrine.csproj"));
        Assert.Equal("false", project.Descendants("StartupHookSupport").Single().Value);
    }

    [Fact]
    public void Firmierung_steht_an_einer_Stelle_und_LICENSE_stimmt_ueberein()
    {
        var props = XDocument.Load(Path.Combine(RepoPaths.Root, "Directory.Build.props"));
        var company = props.Descendants("Company").Single().Value;
        Assert.Equal("ICT Baden GmbH", company);
        Assert.Equal(company, AppInfo.Publisher);
        var license = File.ReadAllText(Path.Combine(RepoPaths.Root, "LICENSE"));
        Assert.StartsWith("MIT License", license);
        Assert.Contains($"Copyright (c) 2026 {company}\n", license.Replace("\r\n", "\n"));
        // MSI und App lesen die Firmierung aus Directory.Build.props
        Assert.Contains("Manufacturer=\"$(Manufacturer)\"", File.ReadAllText(Path.Combine(RepoPaths.Root, "installer/Package.wxs")));
        Assert.Contains("Manufacturer=$(Company)", File.ReadAllText(Path.Combine(RepoPaths.Root, "installer/Vitrine.Installer.wixproj")));
        Assert.DoesNotContain("<Company>", File.ReadAllText(Path.Combine(RepoPaths.Root, "src/Vitrine/Vitrine.csproj")));
    }

    [Theory]
    [InlineData("ICT Baden GmbH", true)]
    [InlineData("ICT-Baden", true)] // Versionsinfo der Builds bis 0.5.1
    [InlineData("ICT Baden", false)]
    [InlineData("Contoso", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Herausgeber_erkennt_auch_Builds_mit_der_frueheren_Angabe(string? company, bool expected) =>
        Assert.Equal(expected, AppInfo.IsOwnPublisher(company));

    [Fact]
    public void Bilder_aus_README_und_Doku_gibt_es()
    {
        // Prüfung vom 2026-10-20: usage.md zeigte auf Screenshots, die nie eingecheckt waren
        var missing = new List<string>();
        var pages = new[] { Path.Combine(RepoPaths.Root, "README.md") }.Concat(RepoPaths.Files("docs", "*.md"));
        foreach (var page in pages)
            foreach (Match m in Regex.Matches(File.ReadAllText(page), @"(?:\]\(|src=""|srcset="")(?<p>[^)""\s]*assets/[^)""\s]+\.(?:png|svg|jpg|gif))"))
            {
                var file = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(page)!, m.Groups["p"].Value));
                if (!File.Exists(file)) missing.Add($"{Path.GetRelativePath(RepoPaths.Root, page)}: {m.Groups["p"].Value}");
            }
        Assert.True(missing.Count == 0, string.Join("\n", missing));
    }

    [Fact]
    public void Datenschutzseite_nennt_Registry_und_Netzwerk_wie_der_Code()
    {
        // Prüfung vom 2026-12-23: „It opens no network connection“ stimmte nicht mehr (Signaturschlüssel von Microsoft, LDAP,
        // Netzkopie), NoClose und der Schlüssel mit den Ankern des Protokolls fehlten ganz
        var page = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/data-and-privacy.md")).Replace("\r\n", "\n");
        string Section(string title) => Regex.Match(page, $@"(?<=\n## {title}\n).*?(?=\n## )", RegexOptions.Singleline).Value;
        var registry = Section("Registry");
        var delete = Section("Deleting everything");
        foreach (var value in SasRestrictions.Values.Select(v => v.value).Append(LockWorkstationPolicy.Value).Append(LockWorkstationPolicy.MarkerValue))
            Assert.Contains($"`{value}`", registry);
        foreach (var key in new[] { AppPaths.ServiceStateKey, AppPaths.RestrictionsKey, AppPaths.AuditStateKey, AppPaths.FidoCountersKey })
            Assert.Contains($@"HKLM\{key}", registry);
        Assert.Contains($@"HKCU\{AppPaths.UserStateKey}", registry);
        // Bleibt nach der Deinstallation und muss deshalb unter „Löschen“ stehen
        foreach (var text in new[] { $@"HKLM\{AppPaths.ProductKey}", $@"HKCU\Software\{AppPaths.Vendor}\{AppInfo.Name}", AppPaths.AuditKeyName, "CN=Vitrine,CN=Program Data", "`Restrictions`" })
            Assert.Contains(text, delete);
        var service = Section("The service");
        var network = Section("Network connections");
        Assert.DoesNotContain("no network connection", service);
        foreach (var text in new[] { EntraIdToken.KeysUri("t", "c").Host, "LDAP", "SMB" })
        {
            Assert.Contains(text, service);
            Assert.Contains(text, network);
        }
    }

    [Fact]
    public void Doku_nennt_keine_Nummern_aus_dem_frueheren_Repo()
    {
        // „PR #7“ oder „since #15“ meinten das Repo vor der Veröffentlichung; hier sind es Dependabot-PRs oder gar nichts
        var pages = new[] { Path.Combine(RepoPaths.Root, "README.md") }.Concat(RepoPaths.Files("docs", "*.md"));
        var hits = pages.SelectMany(f => Regex.Matches(File.ReadAllText(f), @"(?<![\w/`(&])#\d+\b|\(#\d+\)").Select(m => $"{Path.GetFileName(f)}: {m.Value}")).ToList();
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }

    [Fact]
    public void Jede_Einstellungsseite_hat_Bilder_in_der_Doku()
    {
        // Prüfung vom 2026-12-23: Für „Rollen“ und „Sicherheitsschlüssel“ (seit 0.5.0) gab es keine Bilder, und README, usage.md
        // und command-line.md nannten neun bzw. zehn Seiten statt elf. Dass die Liste stimmt, prüft SettingsWindowTests.
        var usage = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/usage.md"));
        var pages = SettingsPagesInDocs();
        Assert.Contains("keys", pages);
        foreach (var page in pages)
            foreach (var theme in new[] { "light", "dark" })
                Assert.True(File.Exists(Path.Combine(RepoPaths.Root, $"docs/assets/screenshots/settings-{page}-{theme}.png")), $"settings-{page}-{theme}.png fehlt");
        // „Info“ zeigt usage.md mit dem Info-Fenster
        foreach (var page in pages.Where(p => p != "info")) Assert.Contains($"settings-{page}-light.png", usage);
        foreach (var file in new[] { "README.md", "docs/usage.md", "docs/command-line.md" })
            Assert.DoesNotMatch(@"\b(?:\d+|eight|nine|ten|eleven|twelve) (?:settings )?pages\b", File.ReadAllText(Path.Combine(RepoPaths.Root, file)));
    }

    [Fact]
    public void Doku_zur_Anmeldung_nennt_die_Seiten_fuer_Pruefer()
    {
        // Welche es sind, prüft SettingsWindowTests am Fenster; sign-in.md nannte nur das Protokoll
        var names = LocalizationTests.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Resources/UiStrings.resx"));
        var line = File.ReadLines(Path.Combine(RepoPaths.Root, "docs/sign-in.md")).Single(l => l.StartsWith("| Open settings |", StringComparison.Ordinal));
        Assert.Equal([names["Nav_Audit"], names["Nav_Keys"], names["Nav_Info"]], Regex.Matches(line, @"\*(?<n>[^*]+)\*").Select(m => m.Groups["n"].Value));
    }

    /// <summary>Seiten der Einstellungen, wie docs/command-line.md sie bei --screenshots aufzählt.</summary>
    internal static List<string> SettingsPagesInDocs()
    {
        var list = Regex.Match(File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/command-line.md")), @"pages of the settings window \((?<p>[^)]+)\)");
        Assert.True(list.Success, "docs/command-line.md: Liste der Seiten fehlt");
        return Regex.Matches(list.Groups["p"].Value, "`(?<n>[a-z]+)`").Select(m => m.Groups["n"].Value).ToList();
    }

    [Fact]
    public void Banner_und_Alternativtext_sagen_dasselbe()
    {
        var banner = File.ReadAllText(Path.Combine(RepoPaths.Root, "tools/banner/banner.html"));
        var text = Regex.Match(banner, @"<div class=""sub"">(?<t>[^<]+)</div>").Groups["t"].Value;
        Assert.Contains("programs stay visible", text);
        var alt = Regex.Match(File.ReadAllText(Path.Combine(RepoPaths.Root, "README.md")), @"banner\.png"" alt=""(?<t>[^""]+)""").Groups["t"].Value;
        Assert.EndsWith(text, alt, StringComparison.Ordinal);
    }

    [Fact]
    public void Vorlagen_fuer_Issues_nutzen_vorhandene_Labels()
    {
        // „fehler“ und „wunsch“ gab es im Repo nie, GitHub ließ sie ohne Meldung weg
        string[] known = ["bug", "enhancement", "documentation", "question", "accessibility", "gxp", "performance"];
        var templates = RepoPaths.Files(".github/ISSUE_TEMPLATE", "*.yml").Select(File.ReadAllText).ToList();
        var labels = templates.SelectMany(t => Regex.Matches(t, @"^labels: \[(?<l>[^\]]*)\]", RegexOptions.Multiline))
            .SelectMany(m => m.Groups["l"].Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)).ToList();
        Assert.Equal(2, labels.Count);
        Assert.All(labels, l => Assert.Contains(l, known));
    }

    [Fact]
    public void Release_ohne_Herkunftsnachweis_scheitert()
    {
        // installation.md nennt „gh attestation verify“; v0.5.1 hat keinen Nachweis, und der Lauf blieb trotzdem grün
        var workflow = File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/workflows/build.yml")).Replace("\r\n", "\n");
        var step = Regex.Match(workflow, @"- name: Herkunftsnachweis\n.*?(?=\n\n)", RegexOptions.Singleline).Value;
        Assert.Contains("actions/attest-build-provenance@", step);
        Assert.Contains("continue-on-error: ${{ github.ref_type != 'tag' }}", step);
        Assert.Contains("gh attestation verify", File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/installation.md")));
    }

    [Fact]
    public void Keine_Verweise_mehr_auf_das_alte_Repo()
    {
        var hits = new List<string>();
        foreach (var file in RepoPaths.Files(".", "*").Where(f => Path.GetExtension(f) is ".md" or ".cs" or ".xaml" or ".wxs" or ".yml" or ".ps1" or ".json" or ".admx" or ".adml" or ".html" or ".txt")
                     .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}.git{Path.DirectorySeparatorChar}") && !f.EndsWith("RepositoryTests.cs", StringComparison.Ordinal)))
            if (File.ReadAllText(file).Contains("gear1900/vitrine", StringComparison.OrdinalIgnoreCase)) hits.Add(file);
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }

    private static Version ProductVersion() =>
        Version.Parse(XDocument.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Vitrine.csproj")).Descendants("Version").Single().Value);

    [Fact]
    public void Version_1_0_0_wird_uebersprungen()
    {
        // Die veröffentlichten MSIs bis 0.5.1 halten 1.0.0 für einen alten internen Build und ersetzten es ohne Meldung durch
        // sich selbst; erst ab 1.0.1 melden sie „neuere Version installiert“ (installer/Package.wxs, NEWERVITRINE)
        Assert.NotEqual(new Version(1, 0, 0), ProductVersion());
    }

    [Fact]
    public void Fehlender_Geraetetest_steht_ueberall_mit_derselben_Version()
    {
        // Die Versionsnummer allein sagt nichts über den Teststand: Solange limitations.md ihn als offen nennt, muss er auch
        // dort stehen, wo man zuerst hinschaut – mit derselben Version, damit beim Anheben keine Stelle zurückbleibt
        string Read(string file) => File.ReadAllText(Path.Combine(RepoPaths.Root, file));
        var status = Regex.Match(Read("docs/limitations.md"), @"Version (?<v>\d+\.\d+\.\d+) is \*\*not tested on real devices\*\*");
        if (!status.Success) return;
        var version = status.Groups["v"].Value;
        Assert.True(Version.Parse(version) <= ProductVersion(), $"docs/limitations.md nennt {version}");
        foreach (var (file, text) in new[]
                 {
                     ("README.md", $"**Not yet tested on real devices ({version}).**"),
                     ("docs/installation.md", $"**Not code-signed yet, not yet tested on real devices.** Vitrine {version} "),
                     ("docs/gxp.md", $"Version {version} has not yet been tested on real devices"),
                     ("docs/entra-id.md", $"version {version} has not been tested end to end with real tenants"),
                 })
            Assert.True(Read(file).Contains(text, StringComparison.Ordinal), $"{file}: „{text}“ fehlt");
    }

    [Fact]
    public void Pruef_MSI_mit_hoeherer_Dateiversion_liegt_ueber_der_eigenen_Version()
    {
        // msi-test.ps1 prüft mit ihr, dass ein Update auch eine neuere Exe ersetzt. Mit 1.0.0.0 wäre sie ab 1.0.1 die ältere,
        // der Test bliebe grün und prüfte nichts mehr.
        var workflow = File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/workflows/build.yml"));
        var higher = Regex.Match(workflow, @"-p:FileVersion=(?<v>\d+\.\d+\.\d+\.\d+) [^\n]*-o out/self-contained-highver").Groups["v"].Value;
        Assert.True(Version.Parse(higher).Major > ProductVersion().Major, $"FileVersion {higher} der Prüf-MSI, eigene Version {ProductVersion()}");
        Assert.Contains($"$higherVersion = '{higher}'", File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/scripts/msi-test.ps1")));
    }

    [Fact]
    public void Jede_ausgelieferte_Abhaengigkeit_steht_in_den_Hinweisen()
    {
        var notices = File.ReadAllText(Path.Combine(RepoPaths.Root, "THIRD-PARTY-NOTICES.txt")).Replace("\r\n", "\n");
        // Einträge „1. …“, darunter „a) …“; die Lizenztexte beginnen mit Abschnitt A. Die Version muss beim Paket selbst stehen:
        // Bis 2026-12 genügte ein Treffer irgendwo, ein Eintrag mit veralteter Version fiel so nicht auf.
        var entries = Regex.Split(notices[..notices.IndexOf("\nA. MIT License", StringComparison.Ordinal)], @"\n(?=\d+\. |   [a-z]\) )");
        var doc = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/development.md"));
        foreach (var (id, version) in ShippedPackages())
        {
            var entry = Assert.Single(entries, e => e.Contains($"\"{id}\"", StringComparison.Ordinal));
            Assert.True(Regex.IsMatch(entry, $@"(?<![\d.]){Regex.Escape(version)}(?![\d.]*\d)"), $"THIRD-PARTY-NOTICES.txt: {id} ohne Version {version}\n{entry}");
            foreach (Match tag in Regex.Matches(entry, @"\(tag v?(?<v>[\d.]+)\)"))
                Assert.True(version == tag.Groups["v"].Value, $"THIRD-PARTY-NOTICES.txt: {id} {version}, Quelle nennt {tag.Value}");
            Assert.True(doc.Contains($"`{id}` {version}", StringComparison.Ordinal), $"docs/development.md: `{id}` {version} fehlt");
        }
        // Mitgelieferte Teile mit eigener Lizenz (Ausnahmen nach richtlinien/02 und 06)
        Assert.Contains("Microsoft.Windows.SDK.NET.dll", notices);
        Assert.Contains("MICROSOFT SOFTWARE LICENSE TERMS", notices);
        Assert.Contains("Microsoft Reciprocal License", notices);
    }

    [Fact]
    public void System_Pakete_bleiben_bei_der_Reihe_der_Laufzeit()
    {
        // Dependabot fasste alle NuGet-Updates zusammen und schlug System.* 11 für net10.0 vor: Der PR blieb rot und mit ihm
        // das Sicherheitsupdate liegen. Jetzt eigene Gruppe, Hauptversionen ausgenommen.
        var framework = XDocument.Load(Path.Combine(RepoPaths.Root, "src/Vitrine.Core/Vitrine.Core.csproj")).Descendants("TargetFramework").Single().Value;
        var major = Regex.Match(framework, @"^net(\d+)\.").Groups[1].Value;
        var system = ShippedPackages().Where(p => p.Id.StartsWith("System.", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(system);
        Assert.All(system, p => Assert.StartsWith(major + ".", p.Version));
        var dependabot = File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/dependabot.yml")).Replace("\r\n", "\n");
        Assert.Contains("- dependency-name: \"System.*\"\n        update-types: [\"version-update:semver-major\"]", dependabot);
        Assert.DoesNotMatch(@"nuget:\s*\n\s*patterns: \[""\*""\]", dependabot);
    }

    /// <summary>Pakete der ausgelieferten Projekte mit ihrer Version ([4.84.1] = genau diese Version).</summary>
    private static IEnumerable<(string Id, string Version)> ShippedPackages() =>
        RepoPaths.Files("src", "*.csproj").SelectMany(f => XDocument.Load(f).Descendants("PackageReference"))
            .Select(p => (p.Attribute("Include")!.Value, p.Attribute("Version")!.Value.Trim('[', ']')));

    [Fact]
    public void WebView2_Lader_mit_geprueften_Lizenz_und_Pruefsummen()
    {
        // Anmeldefenster (seit 2026-10): WebView2Loader.dll wird weitergegeben. Version, Lizenztext (LICENSE.txt des Pakets)
        // und Prüfsumme stehen in check-broker-licence.ps1; die CI scheitert, wenn eins davon abweicht.
        var csproj = XDocument.Load(Path.Combine(RepoPaths.Root, "src/Vitrine/Vitrine.csproj"));
        var version = csproj.Descendants("PackageReference").Single(p => p.Attribute("Include")!.Value == "Microsoft.Web.WebView2").Attribute("Version")!.Value;
        var script = File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/scripts/check-broker-licence.ps1"));
        Assert.Contains($"$WebView2Version = '{version}'", script);
        var hash = Regex.Match(script, @"\$LoaderHash = '(?<h>[0-9a-f]{64})'").Groups["h"].Value;
        Assert.Equal(64, hash.Length);
        Assert.Contains("LoaderHash", File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/scripts/msi-test.ps1")));
        var notices = File.ReadAllText(Path.Combine(RepoPaths.Root, "THIRD-PARTY-NOTICES.txt"));
        Assert.Contains($"Microsoft Edge WebView2 SDK {version}", notices);
        Assert.Contains($"(win-x64 SHA-256 {hash}", notices);
        // Überall sonst, wo die Version steht, dieselbe – sonst bleibt beim Anheben eine Stelle zurück
        var entra = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/entra-id.md"));
        Assert.Contains(hash, entra);
        var pages = RepoPaths.Files("docs", "*.md").Append(Path.Combine(RepoPaths.Root, "CLAUDE.md")).Append(Path.Combine(RepoPaths.Root, "THIRD-PARTY-NOTICES.txt"));
        foreach (var file in pages)
            foreach (Match m in Regex.Matches(File.ReadAllText(file), @"\b1\.0\.\d{4}\.\d+\b"))
                Assert.True(m.Value == version, $"{Path.GetRelativePath(RepoPaths.Root, file)}: WebView2 {m.Value} statt {version}");
        Assert.Contains("D. Microsoft Edge WebView2 SDK licence", notices);
    }

    [Fact]
    public void Windows_Kontobroker_nur_in_der_letzten_MIT_Version()
    {
        // msalruntime.dll (Microsoft.Identity.Client.NativeInterop) steht bis 0.20.4 unter MIT, ab 0.20.6 unter
        // Lizenzbedingungen, die die Weitergabe verbieten (Abschnitt 3 e). Microsoft.Identity.Client.Broker ab 4.84.2 zieht
        // 0.20.6 nach. Deshalb: alles genau festgelegt, Broker im Standard-Build, -p:WamBroker=false baut ohne.
        var text = File.ReadAllText(Path.Combine(RepoPaths.Root, "src/Vitrine/Vitrine.csproj"));
        var csproj = XDocument.Parse(text);
        string Version(string id) => csproj.Descendants("PackageReference").Single(p => p.Attribute("Include")!.Value == id).Attribute("Version")!.Value;
        Assert.Equal("[4.84.1]", Version("Microsoft.Identity.Client"));
        Assert.Equal("[4.84.1]", Version("Microsoft.Identity.Client.Broker"));
        Assert.Equal("[0.20.4]", Version("Microsoft.Identity.Client.NativeInterop"));
        foreach (var id in new[] { "Microsoft.Identity.Client.Broker", "Microsoft.Identity.Client.NativeInterop" })
        {
            var p = csproj.Descendants("PackageReference").Single(p => p.Attribute("Include")!.Value == id);
            Assert.Contains("'$(WamBroker)' == 'true'", (string?)p.Parent!.Attribute("Condition") ?? "");
        }
        Assert.Contains("<WamBroker Condition=\"'$(WamBroker)' == ''\">true</WamBroker>", text);

        var notices = File.ReadAllText(Path.Combine(RepoPaths.Root, "THIRD-PARTY-NOTICES.txt"));
        Assert.Contains("\"Microsoft.Identity.Client.NativeInterop\" 0.20.4", notices);
        Assert.Contains("msalruntime.dll", notices);
        // Die CI prüft Version, Lizenz und Prüfsumme in den fertigen Paketen, Dependabot schlägt keine neueren Stände vor
        Assert.Contains("check-broker-licence.ps1", File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/workflows/build.yml")));
        Assert.Contains("$NativeInteropVersion = '0.20.4'", File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/scripts/check-broker-licence.ps1")));
        var dependabot = File.ReadAllText(Path.Combine(RepoPaths.Root, ".github/dependabot.yml"));
        Assert.Contains("dependency-name: \"Microsoft.Identity.Client.NativeInterop\"", dependabot);
        Assert.Contains("versions: [\">= 0.20.5\"]", dependabot);
    }

    [Fact]
    public void Skripte_ueberschreiben_keinen_Parameter_in_anderer_Schreibweise()
    {
        // PowerShell unterscheidet bei Variablen keine Groß- und Kleinschreibung: In deploy/install.ps1 überschrieb
        // „$source = 'ICT-Baden Vitrine'“ den Parameter $Source, jede Installation brach mit „Vitrine.exe not found“ ab
        var hits = new List<string>();
        var scripts = new[] { "deploy", ".github/scripts", "samples" }.SelectMany(dir => RepoPaths.Files(dir, "*.ps1")).ToList();
        Assert.Contains(scripts, f => Path.GetFileName(f) == "install.ps1");
        foreach (var file in scripts)
        {
            var code = Regex.Replace(File.ReadAllText(file), @"<#.*?#>|#[^\r\n]*", "", RegexOptions.Singleline);
            var start = Regex.Match(code, @"^param\s*\(", RegexOptions.Multiline);
            if (!start.Success) continue;
            int end = start.Index + start.Length, depth = 1;
            for (; depth > 0; end++) depth += code[end] switch { '(' => 1, ')' => -1, _ => 0 };
            var parameters = Regex.Matches(code[start.Index..end], @"\]\s*\$(?<n>\w+)").Select(m => m.Groups["n"].Value).ToList();
            Assert.NotEmpty(parameters);
            foreach (Match m in Regex.Matches(code[end..], @"(?:\$(?:script:)?(?<n>\w+)\s*[-+*/]?=)|(?:foreach\s*\(\s*\$(?<n>\w+)\s+in\b)"))
                if (parameters.Find(p => p.Equals(m.Groups["n"].Value, StringComparison.OrdinalIgnoreCase)) is { } name && name != m.Groups["n"].Value)
                    hits.Add($"{Path.GetRelativePath(RepoPaths.Root, file)}: ${m.Groups["n"].Value} überschreibt den Parameter ${name}");
        }
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }

    [Fact]
    public void Actions_sind_auf_einen_Commit_festgelegt()
    {
        // Einen Tag (@v7) kann der Herausgeber oder ein Angreifer verschieben; der Bau-Job signiert, der Release-Job veröffentlicht
        var uses = RepoPaths.Files(".github/workflows", "*.yml").SelectMany(File.ReadLines)
            .Select(line => Regex.Match(line, @"^\s*(?:- )?uses:\s*(?<ref>\S+)(?<rest>.*)$")).Where(m => m.Success).ToList();
        Assert.NotEmpty(uses);
        var loose = uses.Where(m => !m.Groups["ref"].Value.StartsWith("./", StringComparison.Ordinal) &&
            // Dahinter der Tag als Kommentar, den Dependabot mit anhebt
            !(Regex.IsMatch(m.Groups["ref"].Value, "^[^@]+@[0-9a-f]{40}$") && Regex.IsMatch(m.Groups["rest"].Value, @"^ # v\d+\.\d+\.\d+\s*$")))
            .Select(m => m.Value.Trim()).ToList();
        Assert.True(loose.Count == 0, string.Join("\n", loose));
    }

    [Fact]
    public void Doku_nennt_Zahl_und_Revision_der_Richtlinien_wie_die_ADMX()
    {
        // Prüfung vom 2026-10-20: Doku sagte 46 Richtlinien und Revision 2.0, die ADMX hatte 52 und 2.1
        var admx = XDocument.Load(Path.Combine(RepoPaths.Root, "policy/Vitrine.admx"));
        XNamespace ns = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions";
        var count = admx.Descendants(ns + "policy").Count();
        var revision = admx.Root!.Attribute("revision")!.Value;
        var install = File.ReadAllText(Path.Combine(RepoPaths.Root, "docs/installation.md"));
        Assert.Contains($"{count} policies", File.ReadAllText(Path.Combine(RepoPaths.Root, "README.md")));
        Assert.Contains($"{count} policies", install);
        Assert.DoesNotMatch(@"revision (?!" + Regex.Escape(revision) + @"\b)\d+\.\d+", install);
        foreach (var lang in new[] { "en-US", "de-DE" })
            Assert.Equal(revision, XDocument.Load(Path.Combine(RepoPaths.Root, $"policy/{lang}/Vitrine.adml")).Root!.Attribute("revision")!.Value);
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("de-DE")]
    public void Jede_Richtlinie_hat_einen_Erklaertext(string lang)
    {
        // Prüfung vom 2026-10-20: 45 englische (33 deutsche) Erklärtexte wiederholten nur den Titel
        var adml = XDocument.Load(Path.Combine(RepoPaths.Root, $"policy/{lang}/Vitrine.adml"));
        var strings = adml.Descendants().Where(e => e.Name.LocalName == "string")
            .ToDictionary(e => (string)e.Attribute("id")!, e => e.Value.Trim());
        var missing = strings.Where(p => p.Key.EndsWith("_Help", StringComparison.Ordinal) &&
                                         (p.Value.Length == 0 || p.Value == strings.GetValueOrDefault(p.Key[..^5])))
            .Select(p => p.Key).ToList();
        Assert.True(missing.Count == 0, string.Join(", ", missing));
    }

    [Fact]
    public void XML_Dateien_sind_wohlgeformt()
    {
        // Ein „--“ in einem XML-Kommentar der Package.wxs fiel erst beim MSI-Build in der CI auf (WIX0104)
        var files = new[] { "*.wxs", "*.wixproj", "*.csproj", "*.props", "*.admx", "*.adml", "*.resx", "*.xaml" }
            .SelectMany(pattern => new[] { "installer", "policy", "src", "tests", "samples" }.SelectMany(dir => RepoPaths.Files(dir, pattern)))
            .Append(Path.Combine(RepoPaths.Root, "Directory.Build.props"));
        var broken = new List<string>();
        foreach (var file in files)
            try { XDocument.Load(file); }
            catch (System.Xml.XmlException ex) { broken.Add($"{file}: {ex.Message}"); }
        Assert.True(broken.Count == 0, string.Join("\n", broken));
    }

    [Fact]
    public void Keine_Personennamen_aus_dem_alten_Stand()
    {
        var hits = new List<string>();
        foreach (var file in RepoPaths.Files("src", "*.*").Concat(RepoPaths.Files("docs", "*.md")).Where(f => !f.EndsWith(".png", StringComparison.Ordinal) && !f.EndsWith(".ico", StringComparison.Ordinal) && !f.EndsWith(".gif", StringComparison.Ordinal)))
            if (Regex.IsMatch(File.ReadAllText(file), "Max Mustermann|m\\.muster|mmuster")) hits.Add(file);
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }

    [Theory]
    [InlineData("0.1.0-ci.12+abcdef0123456789", "0.1.0-ci.12", "abcdef0")]
    [InlineData("0.1.0", "0.1.0", null)]
    [InlineData("", "unknown", null)]
    [InlineData("1.0.0+", "1.0.0", null)]
    public void Version_und_Commit_aus_der_Assembly(string informational, string version, string? commit)
    {
        Assert.Equal(version, AppInfo.ParseVersion(informational));
        Assert.Equal(commit, AppInfo.ParseCommit(informational));
    }

    [Fact]
    public void Lizenztexte_sind_eingebettet()
    {
        Assert.StartsWith("MIT License", LicenseTexts.License());
        Assert.StartsWith("THIRD-PARTY NOTICES", LicenseTexts.ThirdPartyNotices());
        Assert.Equal("ICT-Baden", AppPaths.Vendor);
    }

    [Fact]
    public void Impressum_Datenschutz_und_Produktseite_auf_der_Webseite()
    {
        Assert.Equal("https://ict-baden.de/impressum/", AppInfo.ImpressumUrl);
        Assert.Equal("https://ict-baden.de/datenschutz/vitrine/", AppInfo.PrivacyUrl);
        Assert.Equal("https://ict-baden.de/produkte/vitrine/", AppInfo.WebsiteUrl);
        foreach (var file in new[] { "README.md", "SUPPORT.md" })
            Assert.Contains(AppInfo.ImpressumUrl, File.ReadAllText(Path.Combine(RepoPaths.Root, file)));
    }

    [Fact]
    public void Beispieladressen_nur_mit_example_com_oder_contoso_com()
    {
        // Prüfung vom 2026-10-21: name@firma.de, company.com usw. sind echte Domänen
        string[] forbidden = ["firma.de", "company.com", "empresa.com", "entreprise.com", "beispiel.de", "example.de"];
        var files = RepoPaths.Files("src", "*.*").Concat(RepoPaths.Files("docs", "*.md")).Concat(RepoPaths.Files("policy", "*.*"))
            .Concat(RepoPaths.Files("samples", "*.*")).Append(Path.Combine(RepoPaths.Root, "README.md"))
            .Where(f => Path.GetExtension(f) is ".cs" or ".resx" or ".md" or ".xaml" or ".adml" or ".ps1" or ".json");
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (var domain in forbidden)
                Assert.False(text.Contains("@" + domain, StringComparison.OrdinalIgnoreCase) || text.Contains("." + domain, StringComparison.OrdinalIgnoreCase),
                    $"{Path.GetRelativePath(RepoPaths.Root, file)}: {domain}");
        }
    }
}
