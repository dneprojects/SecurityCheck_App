# Habitron Security Check

App für Home Assistant. Sie prüft eine Anlage nach einem festen Regelwerk und erzeugt einen lokalen Bericht mit Ampel, Befunden, Maßnahmen und der Liste der nicht geprüften Punkte.

- 51 Prüfungen: Konten und Anmeldung, Fernzugriff, Konfiguration, Apps, Backups, Ports am Home-Assistant-Host, Heimnetz und Router.
- In der Werkseinstellung verlässt nichts das Haus. Keine Telemetrie, Zugangsdaten stehen nicht im Bericht.
- Heimnetz und Router werden nur mit Zustimmung geprüft.
- Die Prüfung liest nur. Geändert wird erst nach Bestätigung je Befund.

## Installation

[![Repository in Home Assistant eintragen](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fdneprojects%2FSecurityCheck_App)

Der Knopf trägt dieses Repository in Home Assistant ein. Von Hand geht es mit dieser Adresse als Repository im App-Store von Home Assistant:

```
https://github.com/dneprojects/SecurityCheck_App
```

Danach die App **Habitron Security Check** installieren, starten und in der Seitenleiste **Security Check** öffnen.

Home Assistant baut die App bei der Installation auf dem Gerät, das dauert einige Minuten. Unterstützt wird derzeit aarch64 (64-Bit-ARM, zum Beispiel Raspberry Pi 4 und 5).

Bedienung: [DOCS.md](security_check/DOCS.md). Änderungen: [CHANGELOG.md](security_check/CHANGELOG.md).

## Aufbau des Repositorys

| Pfad | Inhalt |
|---|---|
| `repository.yaml` | Angaben für den App-Store von Home Assistant |
| `security_check/` | die App: `config.yaml`, `Dockerfile` und das Python-Paket |
| `tests/` | Tests mit erfundener Anlage und nachgebildeten Diensten |
| `tools/` | Hilfsskripte für Regelwerk und lokale Installation |
| `release/` | das signierte Regelwerk |

## Lauf am PC ohne die App (Windows)

Prüft nur die Konfigurationsdateien aus einer lokalen Kopie.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
$env:PYTHONPATH = "security_check"
.\tools\copy_ha_config.ps1 -Source \\homeassistant.local\config -Target $env:TEMP\ha_config_copy
.venv\Scripts\python -m security_check --config $env:TEMP\ha_config_copy --out $env:TEMP\security-check.html
```

Die Kopie enthält `.storage/auth` mit Anmeldetoken. Nach dem Test löschen und nie ins Repository legen.

Optionen: `--json`, `--anonymize`, `--answer remote_access=yes|no` (weitere Fragen: `third_parties`, `indoor_cameras`, `shared_network`, `audience=owner|installer`).

Die Oberfläche der App läuft am PC im Entwicklungsmodus, ebenfalls nur mit den Konfigurationsdateien:

```powershell
.venv\Scripts\python -m security_check.web --dev --config $env:TEMP\ha_config_copy --data $env:TEMP\sc_data
```

Danach `http://127.0.0.1:8098` öffnen.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

Die Tests nutzen eine erfundene Anlage und nachgebildete Dienste auf 127.0.0.1 (Home Assistant, Supervisor, Geräte, Router). Es gibt keine Zugriffe ins echte Netz.

## Regelwerk pflegen und veröffentlichen

Die Tabellen liegen in `security_check/security_check/rules_data`. Jeder Eintrag nennt seine Quelle. Die App nimmt ein Update nur an, wenn es mit dem Schlüssel signiert ist, dessen öffentlicher Teil in `security_check/security_check/keys/rules_pub.pem` liegt.

Einmalig das Schlüsselpaar erzeugen. Der private Schlüssel gehört auf einen Datenträger außerhalb des Repositorys und in eine Sicherung:

```powershell
.venv\Scripts\python tools\new_signing_key.py --private-key D:\keys\security_check_rules.pem
```

Für jeden neuen Stand: Tabellen ändern, `version` in `rules.json` erhöhen (Format `JJJJ.MM.N`), Tests laufen lassen, dann das Archiv bauen und signieren:

```powershell
.venv\Scripts\python tools\build_bundle.py --private-key D:\keys\security_check_rules.pem
```

Das Archiv `release/rules-bundle.tar.gz` mit den Tabellen einchecken und einen Tag `rules-JJJJ.MM.N` pushen. Der Workflow `rules-release.yml` prüft Tests, Signatur und Übereinstimmung mit dem Repository und hängt das Archiv an ein Release. Der private Schlüssel kommt nie zu GitHub.

Die App lädt `releases/latest/download/rules-bundle.tar.gz`, wenn die Option `rules_update` eingeschaltet ist.

## Image bauen

```powershell
docker build --platform linux/arm64 -t security-check:dev security_check
```

## Als lokale App installieren (zum Testen)

Das Skript kopiert die App auf die Freigabe `addons` der Samba-App. Home Assistant baut das Image dann auf dem Gerät.

```powershell
.\tools\deploy_local_addon.ps1 -Target \\homeassistant.local\addons\security_check
```

Danach in Home Assistant: Einstellungen, Apps, den Store öffnen, Menü oben rechts, „Nach Updates suchen". Die App erscheint danach bei den lokalen Apps, das kann einen Moment dauern. Installieren, starten, in der Seitenleiste **Security Check** öffnen.

Gebaut wird zunächst nur für aarch64.

## Lizenz

Alle Rechte vorbehalten, siehe [LICENSE](LICENSE).
