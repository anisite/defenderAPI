using Microsoft.Extensions.Options;

namespace DefenderApi;

public sealed record SelfTestResult(bool Ok, DateTimeOffset At, long DurationMs, string? Threat, string Detail);

/// <summary>
/// Vérifie périodiquement que Defender détecte bien le fichier de test EICAR (au démarrage, puis toutes
/// les SelfTestIntervalHours). Un verdict « clean » n'a de valeur que si la détection fonctionne vraiment
/// (exclusions, mode passif, service arrêté...). Le résultat est exposé par /health.
/// </summary>
public sealed class SelfTestService : BackgroundService
{
    // Chaîne EICAR standard (68 octets), découpée pour ne pas déclencher Defender sur le code source/binaire.
    private static readonly string Eicar = string.Concat(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*");

    // ERROR_VIRUS_INFECTED : l'écriture/ouverture a été bloquée par la protection temps réel.
    private const int ErrorVirusInfected = unchecked((int)0x800700E1);

    private readonly ScannerOptions _opts;
    private readonly DefenderScanner _scanner;
    private readonly ILogger<SelfTestService> _log;
    private volatile SelfTestResult? _last;

    public SelfTestService(IOptions<ScannerOptions> opts, DefenderScanner scanner, ILogger<SelfTestService> log)
    {
        _opts = opts.Value;
        _scanner = scanner;
        _log = log;
    }

    /// <summary>Dernier résultat, ou null si le test n'a pas encore tourné.</summary>
    public SelfTestResult? Last => _last;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (_opts.SelfTestIntervalHours <= 0) return;

        await Task.Delay(TimeSpan.FromSeconds(5), ct); // laisser le service finir de démarrer
        using var timer = new PeriodicTimer(TimeSpan.FromHours(_opts.SelfTestIntervalHours));
        do
        {
            try { await RunAsync(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                _log.LogError(ex, "Auto-test EICAR : exception inattendue");
                _last = new(false, DateTimeOffset.UtcNow, 0, null, "Exception : " + ex.Message);
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    private async Task RunAsync(CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var path = Path.Combine(_opts.ResolveScanDirectory(), "selftest-" + Guid.NewGuid().ToString("N") + ".com");
        SelfTestResult result;

        try
        {
            try
            {
                await File.WriteAllTextAsync(path, Eicar, ct);
            }
            catch (IOException ex) when (ex.HResult == ErrorVirusInfected)
            {
                result = new(true, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, null, "Écriture bloquée par la protection temps réel.");
                Publish(result);
                return;
            }

            if (!File.Exists(path))
            {
                result = new(true, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, null, "Fichier supprimé par la protection temps réel.");
            }
            else
            {
                var r = await _scanner.ScanFileAsync(path, ct);
                result = r.Status switch
                {
                    ScanStatus.Infected => new(true, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, r.Threat, "Détecté par le scan à la demande."),
                    ScanStatus.Clean => new(false, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, null,
                        "EICAR NON détecté : Defender désactivé, en mode passif ou signatures absentes ?"),
                    _ when !File.Exists(path) => new(true, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, null, "Fichier supprimé pendant le scan."),
                    _ => new(false, DateTimeOffset.UtcNow, sw.ElapsedMilliseconds, null, "Erreur de scan : " + r.Detail),
                };
            }
        }
        finally
        {
            try { File.Delete(path); } catch { /* déjà supprimé */ }
        }

        Publish(result);
    }

    private void Publish(SelfTestResult r)
    {
        _last = r;
        if (r.Ok) _log.LogInformation("Auto-test EICAR OK ({Detail}) {Threat}", r.Detail, r.Threat);
        else _log.LogError("Auto-test EICAR ÉCHEC : {Detail}", r.Detail);
    }
}
