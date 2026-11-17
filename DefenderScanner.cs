using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Microsoft.Win32;

namespace DefenderApi;

public enum ScanStatus { Clean, Infected, Error }

public sealed record ScanResult(
    ScanStatus Status,
    string? Threat,
    int ExitCode,
    long DurationMs,
    string? Detail);

/// <summary>
/// Scanne un fichier avec le moteur Defender local via MpCmdRun.exe (custom scan).
/// Aucune mise à jour de signatures n'est déclenchée : on utilise celles déjà installées.
/// </summary>
public sealed partial class DefenderScanner
{
    // HRESULT renvoyé par MpCmdRun -ReturnHR quand une menace est trouvée.
    private const int HrThreatFound = unchecked((int)0x80501003);

    // HRESULT d'erreur de MpCmdRun -ReturnHR. Les noms symboliques (famille 0x8050xxxx, moteur antimalware) viennent de
    // https://www.hresult.info/FACILITY_WINDOWS_DEFENDER ; Microsoft ne publie pas de table officielle pour -ReturnHR.
    // Les libellés de 0x80070002 et 0x80508023 sont confirmés par test local, les autres sont déduits du nom.
    private static readonly Dictionary<int, string> KnownHr = new()
    {
        [unchecked((int)0x80070002)] = "fichier introuvable (supprimé avant ou pendant le scan ?)",
        [unchecked((int)0x80508023)] = "cible introuvable ou chemin invalide [ERR_MP_THREAT_NOT_FOUND]",
        [unchecked((int)0x80508019)] = "élément introuvable [ERR_MP_NOT_FOUND]",
        [unchecked((int)0x80508018)] = "scan interrompu [ERR_MP_SCAN_ABORTED]",
        [unchecked((int)0x80501104)] = "scan annulé [MP_ERROR_CODE_CANCELLED]",
        [unchecked((int)0x80501102)] = "moteur en cours d'arrêt [MP_ERROR_CODE_ALREADY_SHUTDOWN]",
        [unchecked((int)0x80501002)] = "moteur antimalware absent [ERROR_MP_NOENGINE]",
        [unchecked((int)0x8050800C)] = "données d'entrée invalides [ERR_MP_BAD_INPUT_DATA]",
        [unchecked((int)0x80508007)] = "mémoire insuffisante [ERR_MP_NO_MEMORY]",
        [unchecked((int)0x80508002)] = "base de signatures invalide [ERR_MP_BAD_DATABASE]",
        [unchecked((int)0x80508020)] = "configuration invalide [ERR_MP_BAD_CONFIGURATION]",
        [unchecked((int)0x80508031)] = "plateforme Defender obsolète [ERROR_MP_PLATFORM_OUTDATED]",
    };

    private static string DescribeHr(int hr) =>
        KnownHr.TryGetValue(hr, out var label) ? $"HRESULT 0x{hr:X8} ({label})" : $"HRESULT 0x{hr:X8}";

    private readonly ScannerOptions _opts;
    private readonly ILogger<DefenderScanner> _log;
    private readonly SemaphoreSlim _gate;

    public DefenderScanner(IOptions<ScannerOptions> opts, ILogger<DefenderScanner> log)
    {
        _opts = opts.Value;
        _log = log;
        _gate = new SemaphoreSlim(Math.Max(1, _opts.MaxConcurrentScans));
    }

    /// <summary>Chemin de MpCmdRun.exe (plateforme la plus récente, sinon Program Files).</summary>
    public static string? FindMpCmdRun()
    {
        var platformRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft", "Windows Defender", "Platform");

        if (Directory.Exists(platformRoot))
        {
            var latest = Directory.EnumerateDirectories(platformRoot)
                .Select(d => (Dir: d, Ver: Version.TryParse(Path.GetFileName(d).Split('-')[0], out var v) ? v : null))
                .Where(x => x.Ver is not null && File.Exists(Path.Combine(x.Dir, "MpCmdRun.exe")))
                .OrderByDescending(x => x.Ver)
                .FirstOrDefault();
            if (latest.Dir is not null) return Path.Combine(latest.Dir, "MpCmdRun.exe");
        }

        var fallback = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Windows Defender", "MpCmdRun.exe");
        return File.Exists(fallback) ? fallback : null;
    }

    /// <summary>Versions de signatures/moteur lues dans le registre (lecture seule).</summary>
    public static Dictionary<string, string?> GetDefenderInfo()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Signature Updates");
        string? Get(string name) => key?.GetValue(name)?.ToString();
        return new()
        {
            ["antivirusSignatureVersion"] = Get("AVSignatureVersion"),
            ["engineVersion"] = Get("EngineVersion"),
            ["signaturesLastUpdated"] = key?.GetValue("AVSignatureApplied") is byte[] { Length: 8 } b
                ? DateTime.FromFileTimeUtc(BitConverter.ToInt64(b)).ToString("o")
                : null,
        };
    }

    public async Task<ScanResult> ScanFileAsync(string path, CancellationToken ct)
    {
        var mpCmdRun = FindMpCmdRun();
        if (mpCmdRun is null)
            return new(ScanStatus.Error, null, -1, 0, "MpCmdRun.exe introuvable (Defender installé ?)");

        await _gate.WaitAsync(ct);
        var sw = Stopwatch.StartNew();
        try
        {
            var psi = new ProcessStartInfo(mpCmdRun)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            // ScanType 3 = custom scan d'un fichier. Pas de -SignatureUpdate => aucune mise à jour.
            // -DisableRemediation : exclusions ignorées, archives scannées, aucune action sur le fichier.
            // -ReturnHR : code de sortie = HRESULT réel (sinon 2 mélange « menace » et « erreur »).
            // -CpuThrottling : respecte le plafond CPU de la politique Defender (ScanAvgCPULoadFactor).
            var args = new List<string> { "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation", "-ReturnHR" };
            if (_opts.CpuThrottling) args.Add("-CpuThrottling");
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi)!;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(_opts.ScanTimeoutSeconds));

            var stdout = proc.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = proc.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await proc.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* déjà terminé */ }
                if (ct.IsCancellationRequested) throw;
                return new(ScanStatus.Error, null, -1, sw.ElapsedMilliseconds, "Timeout du scan");
            }

            var output = await stdout + await stderr;
            _log.LogDebug("MpCmdRun exit={Exit}\n{Output}", proc.ExitCode, output);

            // Avec -ReturnHR : 0 = rien trouvé, 0x80501003 = menace(s) détectée(s) (valeur observée, non documentée
            // officiellement), autre = erreur (HRESULT). Filet de sécurité : un autre code accompagné d'une ligne
            // « Threat : » dans la sortie est traité comme une menace. Un code inconnu n'est jamais « clean ».
            return proc.ExitCode switch
            {
                0 => new(ScanStatus.Clean, null, 0, sw.ElapsedMilliseconds, null),
                HrThreatFound => new(ScanStatus.Infected, ParseThreat(output), HrThreatFound, sw.ElapsedMilliseconds, null),
                var c when ParseThreat(output) is { } threat =>
                    new(ScanStatus.Infected, threat, c, sw.ElapsedMilliseconds, DescribeHr(c)),
                var c => new(ScanStatus.Error, null, c, sw.ElapsedMilliseconds, $"{DescribeHr(c)} : {output.Trim()}"),
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string? ParseThreat(string output)
    {
        var m = ThreatRegex().Match(output);
        return m.Success ? m.Groups[1].Value.Trim() : null;
    }

    // Ligne type : "Threat                  : Virus:DOS/EICAR_Test_File"
    [GeneratedRegex(@"^\s*Threat\s*:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex ThreatRegex();
}
