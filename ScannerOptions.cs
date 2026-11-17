namespace DefenderApi;

public sealed class ScannerOptions
{
    public string ApiKey { get; set; } = "";
    public int MaxFileSizeMb { get; set; } = 200;
    public int MaxConcurrentScans { get; set; } = 2;
    public int ScanTimeoutSeconds { get; set; } = 120;

    /// <summary>Dossier temporaire des fichiers uploadés. Vide = %TEMP%\defenderapi.</summary>
    public string ScanDirectory { get; set; } = "";

    /// <summary>Intervalle de l'auto-test EICAR en heures (0 = désactivé).</summary>
    public int SelfTestIntervalHours { get; set; } = 24;

    public string ResolveScanDirectory() => string.IsNullOrWhiteSpace(ScanDirectory)
        ? Path.Combine(Path.GetTempPath(), "defenderapi")
        : ScanDirectory;
}
