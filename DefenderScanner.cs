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
            foreach (var a in new[] { "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation" })
                psi.ArgumentList.Add(a);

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

            // 0 = rien trouvé, 2 = menace(s) détectée(s), autre = erreur.
            return proc.ExitCode switch
            {
                0 => new(ScanStatus.Clean, null, 0, sw.ElapsedMilliseconds, null),
                2 => new(ScanStatus.Infected, ParseThreat(output), 2, sw.ElapsedMilliseconds, null),
                var c => new(ScanStatus.Error, null, c, sw.ElapsedMilliseconds, output.Trim()),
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
