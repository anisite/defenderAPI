# DefenderApi

API web (ASP.NET Core, .NET 10) qui scanne un fichier uploadé avec **Microsoft Defender local** (`MpCmdRun.exe`),
avec les signatures déjà installées : aucune mise à jour n'est déclenchée par l'API.

## Endpoints

| Méthode | Route     | Auth        | Description |
|---------|-----------|-------------|-------------|
| GET     | `/health` | non         | Présence de MpCmdRun + versions moteur/signatures |
| POST    | `/scan`   | `X-Api-Key` | `multipart/form-data`, champ `file` |

Réponse `/scan` : `status` = `clean` \| `infected` \| `error` (HTTP 502 pour `error`), `threat`, `durationMs`, version des signatures.

```powershell
curl.exe -H "X-Api-Key: MA_CLE" -F "file=@C:\chemin\fichier.exe" http://serveur:5080/scan
```

## Config (`appsettings.json`, section `Scanner`)

Surchargeable par variables d'environnement (`Scanner__ApiKey`, …). `ApiKey` est **obligatoire** (sinon l'API refuse de démarrer).
Autres : `MaxFileSizeMb`, `MaxConcurrentScans`, `ScanTimeoutSeconds`, `ScanDirectory`, et `Urls` pour le port.

## Déploiement sur Windows Server 2025

Prérequis : Defender actif (inclus par défaut), runtime **ASP.NET Core 10** (ou publier en self-contained).

```powershell
dotnet publish -c Release -o C:\DefenderApi
New-NetFirewallRule -DisplayName DefenderApi -Direction Inbound -Protocol TCP -LocalPort 5080 -Action Allow

# Service Windows (compte LocalSystem par défaut)
sc.exe create DefenderApi binPath= "C:\DefenderApi\DefenderApi.exe" start= auto
sc.exe config DefenderApi obj= LocalSystem
# Clé d'API pour le service :
reg add HKLM\SYSTEM\CurrentControlSet\Services\DefenderApi /v Environment /t REG_MULTI_SZ /d "Scanner__ApiKey=UNE_CLE_LONGUE_ET_ALEATOIRE" /f
sc.exe start DefenderApi
```

## Points d'attention

- Options passées à `MpCmdRun` : `-DisableRemediation` (exclusions Defender **ignorées**, archives scannées, aucune action sur le fichier),
  `-ReturnHR` (code de sortie = HRESULT : `0` sain, `0x80501003` menace, autre = erreur, sans confusion menace/erreur)
  et `-CpuThrottling` (respecte le plafond CPU de la politique, `ScanAvgCPULoadFactor`, 50 % par défaut ; `Scanner:CpuThrottling=false` pour l'enlever).
- Exclure `ScanDirectory` de Defender n'empêche donc pas le scan à la demande, mais désactive la protection temps réel sur ce dossier : à éviter.
- La protection temps réel peut supprimer le fichier dès son écriture : l'API répond alors `infected` avec `detail` explicatif.
- Defender se met à jour tout seul selon la politique du serveur (Windows Update / WSUS / GPO). Pour figer les signatures,
  il faut le configurer côté système (GPO « Signature Updates »), pas dans cette API.
- Mettre l'API derrière HTTPS (reverse proxy IIS/YARP ou certificat Kestrel) si elle sort du réseau interne.
- **Auto-test EICAR** : au démarrage puis toutes les `SelfTestIntervalHours` (24 par défaut, 0 = désactivé), l'API écrit le
  fichier de test EICAR dans `ScanDirectory` et vérifie que Defender le détecte. `/health` expose le résultat (`selfTest`) et
  répond **503 `degraded`** si EICAR n'est pas détecté. Cela génère une alerte de détection bénigne dans Defender/SIEM
  à chaque exécution : prévenir l'équipe sécurité ou filtrer le nom `selftest-*.com`.
- Le timeout (`ScanTimeoutSeconds`) tue le processus MpCmdRun et renvoie `error`.
