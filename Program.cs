using System.Security.Cryptography;
using System.Text;
using DefenderApi;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseWindowsService(o => o.ServiceName = "DefenderApi");

builder.Services.Configure<ScannerOptions>(builder.Configuration.GetSection("Scanner"));
builder.Services.AddSingleton<DefenderScanner>();
builder.Services.AddSingleton<SelfTestService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<SelfTestService>());

var opts = builder.Configuration.GetSection("Scanner").Get<ScannerOptions>() ?? new();
if (string.IsNullOrWhiteSpace(opts.ApiKey))
    throw new InvalidOperationException(
        "Scanner:ApiKey est vide. Définissez la variable d'environnement Scanner__ApiKey ou appsettings.json.");

var maxBytes = opts.MaxFileSizeMb * 1024L * 1024L;
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = maxBytes + 1024 * 1024);
builder.Services.Configure<FormOptions>(f => f.MultipartBodyLengthLimit = maxBytes);

var app = builder.Build();

var scanDir = opts.ResolveScanDirectory();
Directory.CreateDirectory(scanDir);

// --- Authentification par clé d'API (en-tête X-Api-Key), sauf /health ---
var keyBytes = Encoding.UTF8.GetBytes(opts.ApiKey);
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/health")) { await next(); return; }

    var provided = Encoding.UTF8.GetBytes(ctx.Request.Headers["X-Api-Key"].ToString());
    if (provided.Length != keyBytes.Length || !CryptographicOperations.FixedTimeEquals(provided, keyBytes))
    {
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    await next();
});

app.MapGet("/health", (SelfTestService selfTest) =>
{
    var mp = DefenderScanner.FindMpCmdRun();
    var st = selfTest.Last;
    var degraded = st is { Ok: false };
    return Results.Json(new
    {
        status = mp is null ? "unavailable" : degraded ? "degraded" : "ok",
        mpCmdRun = mp,
        defender = DefenderScanner.GetDefenderInfo(),
        selfTest = st is null
            ? (object)new { status = "pending" }
            : new { status = st.Ok ? "ok" : "failed", at = st.At, durationMs = st.DurationMs, threat = st.Threat, detail = st.Detail },
    }, statusCode: mp is null || degraded ? 503 : 200);
});

// POST /scan  (multipart/form-data, champ "file")
app.MapPost("/scan", async (IFormFile file, DefenderScanner scanner, ILogger<Program> log, CancellationToken ct) =>
{
    if (file.Length == 0) return Results.BadRequest(new { error = "Fichier vide." });

    // Le nom d'origine n'est jamais utilisé comme chemin : GUID + extension filtrée.
    var ext = Path.GetExtension(file.FileName);
    if (ext.Length > 16 || ext.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '.')) ext = "";
    var path = Path.Combine(scanDir, Guid.NewGuid().ToString("N") + ext);

    try
    {
        await using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 81920, useAsync: true))
            await file.CopyToAsync(fs, ct);

        // La protection temps réel a pu supprimer/mettre en quarantaine le fichier dès l'écriture.
        if (!File.Exists(path))
        {
            return Results.Ok(new
            {
                file = file.FileName,
                status = "infected",
                threat = (string?)null,
                detail = "Fichier supprimé par la protection temps réel.",
            });
        }

        var r = await scanner.ScanFileAsync(path, ct);

        // Même cas : supprimé pendant le scan par la protection temps réel.
        var status = r.Status == ScanStatus.Error && !File.Exists(path) ? ScanStatus.Infected : r.Status;

        log.LogInformation("Scan {File} ({Size} o) => {Status} {Threat} en {Ms} ms",
            file.FileName, file.Length, status, r.Threat, r.DurationMs);

        var body = new
        {
            file = file.FileName,
            size = file.Length,
            status = status.ToString().ToLowerInvariant(),
            threat = r.Threat,
            exitCode = r.ExitCode,
            durationMs = r.DurationMs,
            detail = r.Detail,
            defender = DefenderScanner.GetDefenderInfo(),
        };
        return status == ScanStatus.Error
            ? Results.Json(body, statusCode: StatusCodes.Status502BadGateway)
            : Results.Ok(body);
    }
    finally
    {
        try { File.Delete(path); } catch { /* peut déjà avoir été supprimé */ }
    }
}).DisableAntiforgery();

app.Run();
