# Changelog

## 0.8.12

- Wächter: Ports eines neu gemeldeten Geräts werden ohne eigene Meldung gelernt.

## 0.8.11

- Wächter: Meldungen zu Geräten nennen den Gerätenamen statt Adresse und Hersteller-Kennung, wenn Router oder Heimnetz ihn kennen.
- Habitron UI 0.54.0.

## 0.8.10

- Übersicht: Zwei Kacheln nebeneinander, „Security Score“ und „Live Score“; am Telefon untereinander.
- Live Score: Bewertung aus den offenen Meldungen des Wächters der letzten 7 Tage, mit „Wächter öffnen“.
- „Prüfung starten“ lässt auch den Wächter laufen.
- Menü: Keine Anzahl mehr am Punkt „Wächter“.

## 0.8.9

- Kopf: Leitungen im Banner bleiben in jeder Fensterbreite; am Telefon mit Haus und Wellen, Leitungen blass hinter dem Namen.

## 0.8.8

- Einstellungen: Neue Karte „Als unproblematisch markiert“ listet alle Markierungen; ohne Haken zählt der Eintrag wieder.
- Einstellungen: Alle Karten klappbar, eine ist offen.
- Habitron UI 0.53.1.
- Kopf: Neues Banner mit Leitungen, Wellen, Haus und Schild; das Motiv bleibt in jeder Fensterbreite gleich groß.
- Übersicht: Karte „Zu diesem Ergebnis“ heißt „Anmerkungen“; „Bericht öffnen“ steht rechts unten in der Karte „Security Score“.

## 0.8.7

- Wächter: Neue Seite „Wächter“ und Karte in den Einstellungen. Meldet neue Konten, Administratoren, langlebige Token, Apps, offene Ports, Geräte und Portfreigaben, ab einer wählbaren Stufe als Benachrichtigung in Home Assistant.

## 0.8.6

- Bericht in der App: Die Tabellen Konten, Geräte, Apps und Geräte im Heimnetz lassen sich über die Kopfzeile sortieren.

## 0.8.5

- Tabellen: Die Kopfzeile in normaler Schriftstärke und etwas größer.
- Felder: Flacher, so hoch wie die Knöpfe.
- Knöpfe: Eine Zeile aus zwei oder mehr Knöpfen steht mittig, ihre Knöpfe sind gleich breit. Unter Feldern bleibt sie links.
- Karten: Die Überschrift ist etwas größer.

## 0.8.4

- Knöpfe: Hellgrau mit dünnem Rahmen, flacher, der Hauptknopf dunkelgrau. „Löschen“ sieht aus wie jeder Knopf.
- Knöpfe: Den Tastaturfokus zeigt ein Balken am unteren Rand.
- Überschriften: Karten und Dialoge in dunklerem Rot.

## 0.8.3

- Dokumentation neu: kurz, Schritt für Schritt, mit Bildern, Pfad, Suche, Inhalt, Glossar, Drucken und eigenem Tab. Die Hilfe springt zur passenden Stelle, auch für Archiv, Änderungen, Regelwerk und jede Karte der Einstellungen.
- Tabellen: Die Kopfzeile ist dunkel mit weißer Schrift.
- Archiv: Ein Doppelklick auf eine Zeile oder die Eingabetaste öffnet den Bericht. Die Pfeiltasten wechseln die Zeile.

## 0.8.2

- Blättern: Die Seite gibt am Rand nach und blättert erst nach längerem Zug, ein kurzer Zug federt zurück. Rückwärts landet man am Ende der vorigen Seite, die neue Seite gleitet herein.

## 0.8.1

- Bericht: Die Zählsätze und „Am wichtigsten“ der Zusammenfassung stehen getrennt unter den Karten Extern und Intern. Backups und Allgemeines haben eine eigene Zeile darunter.
- Übersicht: „Einstellungen ändern“ ist ein Knopf.
- Einstellungen und „Als unproblematisch markieren“: „Speichern“ ist erst nach einer Änderung bedienbar.
- Blättern: Am Ende einer Seite führt Weiterscrollen zur nächsten Seite des Menüs, am Anfang zur vorigen. Am Telefon per Wisch, an der Tastatur mit den Pfeiltasten.

## 0.8.0

- Einheitliche Oberfläche Habitron UI: Kopf, Menü, Karten, Tabellen, Formulare und Knöpfe auf allen Seiten und im Bericht.
- Hilfe: „?“ in der Kopfleiste und F1 zeigen die Dokumentation neben der Seite.
- Zählsätze stehen bei genau einem Treffer in der Einzahl, zum Beispiel „1 Befund“.

## 0.7.2

- Gesamtwert: Extern-Wert in Prozent mal 100 minus den halben Abzug aus Intern und Backups. Ist Extern nicht vollständig geprüft, zählen drei Viertel des Abzugs.
- Ampel des Gesamtwerts: Bei grünem, vollständig geprüftem Extern wirkt ein interner Befund eine Stufe milder.
- Übersicht als Ergebnisseite „Security Score“: Schild in Ampelfarbe mit Punktzahl, Schilde für Extern und Intern, Chips in Stufenfarben, Knöpfe „Bericht öffnen“ und „Prüfung starten“, Umfang und Hinweise in einer Klappkarte.
- Bericht: Zusammenfassung mit Schilden und Chips in Stufenfarben.
- Berichtseite: Knöpfe „Drucken“, „HTML“, „JSON“. Die Karte „Router mit Zugangsdaten abfragen“ steht unter dem Bericht und nur, wenn die Abfrage fehlt oder fehlgeschlagen ist.
- Regelwerk 2026.12.12.

## 0.7.1

- „Installateur-Konto noch aktiv“ lässt sich per Knopf beheben: Konto nur im Heimnetz oder abgeschaltet, mit Rücknahme.
- Regelwerk 2026.12.11.

## 0.7.0

- Neue Prüfung „Installateur-Konto“: Hinweis, solange das Konto aktiv ist und sich von außerhalb des Heimnetzes anmelden darf.
- Neue Prüfung „Konto des Herstellers“: Befund ohne zweiten Faktor und ohne Beschränkung auf das Heimnetz, mit eigener Anleitung.
- „Zu viele Administratoren“ zählt das Konto des Herstellers nicht mit.
- „Zweiter Faktor je Konto“ führt das Konto des Herstellers nicht mehr auf.
- Regelwerk 2026.12.10.

## 0.6.11

- Anleitung „Entwickler-SSH abschalten“ beschreibt das Abschalten über den Zugang selbst. Der USB-Stick bleibt als Weg ohne Schlüssel.

## 0.6.10

- Anleitung „Entwickler-SSH abschalten“ nennt den Weg ohne Neustart mit „ha os import“.

## 0.6.9

- „Alle Geräte in einem Netz“ zählt mit Gästen im selben WLAN als mittel, sonst als niedrig.

## 0.6.8

- Geräte in Befunden aus dem Heimnetz lassen sich in der Anleitung als unproblematisch anhaken. Angehakte Einträge zählen nicht und stehen im Bericht unter „Zählt nicht“.
- In diesen Anleitungen hat jedes Gerät eine eigene Zeile mit dem Knopf „Öffnen“.
- Neue Anleitung für offene Dienste an Geräten im Heimnetz.

## 0.6.7

- Befund-Karten haben den Knopf „Beheben“ oder „Anleitung“. Die Liste über dem Bericht entfällt.
- „Zurück“ auf der Seite eines Befunds führt zu dessen Karte.
- 30 neue Anleitungen, unter anderem für Portfreigaben und Firmware der Fritz!Box, Entwickler-SSH, MQTT, YAML-Einträge, Updates und Backups.
- Anleitungen haben Knöpfe zur passenden Seite in Home Assistant, zum Router und zur Weboberfläche des betroffenen Geräts.

## 0.6.6

- Heimnetz: Port 9999 gilt nur noch als eBUS und Port 7777 nur noch als Habitron, wenn das Gerät sich so zeigt oder Home Assistant es so führt.
- Jede IP-Adresse im Bericht wird mit Home Assistant abgeglichen. Der Befund nennt die Geräteart.
- Unterhaltungsgeräte wie Fernseher und Lautsprecher zählen höchstens als niedrig.
- Installation über das Repository `https://github.com/dneprojects/SecurityCheck_App`.

## 0.6.5

- Befunde und Tabellen nennen neben der IP-Adresse den Namen des Geräts aus dem Router.
- Die Chips mit der Zahl der Befunde springen zum ersten Befund ihrer Stufe.

## 0.6.4

- Router-Abfrage: Antworten des Routers werden vollständig gelesen. Behebt „Antwort lässt sich nicht lesen“.
- Einstellungen: „Speichern und testen“ prüft den Router-Zugang und zeigt das Ergebnis in der Karte.
- Fehler der Router-Abfrage nennen den Schritt und den HTTP-Status.
- Begriffe „extern“ und „intern“ statt „außen“ und „innen“.

## 0.6.3

- Eigenes Icon in der App-Liste von Home Assistant.

## 0.6.2

- Einstellungen: Zugangsdaten des Routers eintragen, ändern und löschen; sie werden verschlüsselt im privaten Ordner der App gespeichert.
- Mit gespeicherten Zugangsdaten liest jede Prüfung die Portfreigaben über TR-064 mit, wenn die Router-Abfrage angehakt ist.
- Bericht: Die Karte zur Router-Abfrage braucht keine Eingabe mehr und zeigt eine fehlgeschlagene Abfrage mit ihrem Grund in der Karte.
- Jeder Fehler der Router-Abfrage nennt jetzt seinen Grund; der Platzhalter in der Meldung ist behoben.
- Berichte werden nur noch als JSON gespeichert; Ansicht und HTML-Download entstehen bei jedem Aufruf neu, auch ältere Berichte erscheinen im aktuellen Aussehen.

## 0.6.1

- Bericht: engere Abstände der Karten und Unterkarten, kein zusätzlicher Einzug mehr.

## 0.6.0

- Zwei Teilwerte neben dem Gesamtwert: „Von außen“ und „Von innen“, je mit eigener Ampel und eigenen Punkten nach demselben Schema.
- Eine Teil-Ampel ist nur grün, wenn alle ihre Punkte geprüft wurden; sonst ist sie grau und nennt, wie viele fehlen.
- Jeder Befund trägt das Etikett „außen“ oder „innen“; Konten und Anmeldung zählen innen, Backups nur im Gesamtwert.
- Übersicht: die zwei Teilwerte der letzten Prüfung.
- Bericht: Abschnitte sind Karten ohne roten Strich, Pfeile und Unterkarten eingerückt, mehr Abstand.
- Bericht: immer nur ein Abschnitt und darin nur eine Karte aufgeklappt; „Alle aufklappen“ entfällt, beim Drucken ist alles offen.
- Regelwerk 2026.12.9: Zuordnung jeder Prüfung zu außen, innen oder nur Gesamtwert.

## 0.5.2

- Befunde: Titel nennen nur noch das Thema, Anzahl und Namen stehen in der Karte darunter.

## 0.5.1

- Bericht: Abschnitte klappen an ihrer Überschrift auf und zu, jeder Befund und jeder Hinweis an seiner Titelzeile; dazu "Alle aufklappen" je Abschnitt.
- Kopfleiste: Schild und Schloss im Bild kleiner.

## 0.5.0

- Neue Oberfläche: Logozeile, rote Kopfleiste mit Bild, Menü an der Seite.
- Menü: Übersicht, Bericht, Archiv, Änderungen, Einstellungen, Regelwerk.
- Einstellungen: Angaben zur Anlage und Umfang werden gespeichert und gelten für jede weitere Prüfung.
- Archiv: gespeicherte Berichte auf einer eigenen Seite.
- Regelwerk: Stand, Herkunft und Inhalt auf einer eigenen Seite, dazu die Suche nach einem neuen Stand auf Knopfdruck.
- Handy: Menü zum Aufklappen, Formulare und Listen untereinander, der Bericht ohne eigene Bildlaufleiste.
- Eigenes Icon in der Seitenleiste von Home Assistant (Schild mit Haken).
- LAN-04: Untergeräte wie Volumes und Laufwerke übernehmen die Firmware ihres Geräts; ein veralteter Eintrag führte bei Synology zu einem falschen Befund.
- 276 Tests.

## 0.4.0

- Beheben: einzelne Befunde aus dem Bericht heraus ändern, jeweils mit Vorschau, Folgen und Bestätigung.
- Automatisch: Anmeldesperre (ACC-03), Verschlüsselung der Backup-Ziele (BAK-01), Administratorrechte entziehen (ACC-02), SSH-Passwort abschalten (ADD-01), Samba-Passwort und erlaubte Adressen (ADD-03).
- Anleitung mit erneuter Prüfung: zweiter Faktor (ACC-01), ungenutzte Token (ACC-05), Zugangsdaten in YAML (CFG-01).
- Seite „Änderungen“ mit Protokoll und Rücknahme; der Bericht zeigt „behoben am“.
- Neue Prüfungen zu Konten: langlebige Token (ACC-05), inaktive Konten (ACC-06), Einrichtung ohne Besitzer (ACC-07).
- Neue Prüfungen zum Fernzugriff: externe Adresse (CLD-02), KI-Dienste (CLD-04), Nutzungsdaten (CLD-05), Kopplung mit anderer Instanz (CLD-06).
- Neue Prüfungen zur Konfiguration: secrets.yaml (CFG-02), Proxy (CFG-04), CORS und Frame-Schutz (CFG-05), offene Reparaturen (CFG-08).
- Neue Prüfungen zu Backup und Umfang: Backup-Ziele (BAK-02), Inhalt der Backups (BAK-04), Umfang der Anlage (GEN-01).
- CFG-03: Der Eintrag zur ungesicherten Wiederanmeldung in ZHA ist nur noch ein Hinweis, er entspricht der Vorgabe; ein Befund bleibt der Netzwerkschlüssel im Klartext.
- Ampel: Grün ab 90 Punkten, Gelb ab 75 oder bei einem Befund „hoch“, Rot unter 75 oder bei einem Befund „kritisch“.
- Neues Recht `homeassistant_api` für Änderungen über Home Assistant; der Konfigurationsordner bleibt nur lesbar.
- Regelwerk 2026.12.8 (275 Tests).

## 0.3.2

- Bericht: „Hoch“ in hellerem Orange, „Mittel“ in kräftigem Gelb, beide mit dunkler Schrift.
- Router-Abfrage: bleibt der Benutzername leer, fragt die App die Fritz!Box nach dem zuletzt angemeldeten Benutzer.
- Router-Abfrage: klarere Meldung bei abgelehnter Anmeldung (220 Tests).

## 0.3.1

- Punktzahl mit Kontingent je Stufe: kritisch 50, hoch 30, mittel 15, niedrig 5; jeder Befund kostet ein Fünftel davon (10, 6, 3, 1). Die Deckelung je Prüfung aus 0.3.0 entfällt.
- LAN-04: Kanäle und Phasen eines Geräts übernehmen dessen Firmware-Stand und erscheinen nicht mehr als „möglich“.
- CFG-06: eine Vorabversion, die neuer ist als die letzte Veröffentlichung, gilt nicht als veraltet.
- Regelwerk 2026.12.6 (218 Tests).

## 0.3.0

- Tabellen im Regelwerk: 16 Geräte-Lücken, 18 Meldungen zu Home Assistant, Firmware-Stände für 37 FRITZ!-Modelle, 36 Hersteller, 7 Hinweise auf Werkspasswörter.
- LAN-04: Geräte aus Home Assistant gegen die Lücken-Tabelle; ohne bekannten Firmware-Stand als „möglich“, höchstens „mittel“.
- LAN-05: Hinweis auf Gerätetypen mit bekanntem Werkspasswort, ohne Anmeldeversuch.
- RTR-03: Router-Firmware gegen den letzten Stand des Herstellers.
- GEN-02: Integrationen mit Hersteller-Cloud und belegte Vorfälle bei genutzten Herstellern.
- CFG-06: eigene Integrationen mit offenen Updates, als kritisch gemeldet oder länger als 12 Monate ohne Update; Daten aus dem Store, ohne Internet.
- CFG-07: ESPHome-Geräte ohne Verschlüsselung und Integrationen mit abgeschalteter Zertifikatsprüfung.
- ADD-06: bekannte Lücken in der installierten Version von Core und Supervisor.
- Option `rules_update`: signiertes Regelwerk von GitHub, höchstens einmal am Tag; Signatur, Prüfsummen, Mindestversion und Inhalt werden geprüft.
- Option `online_checks`: neueste Version eigener Integrationen ohne Store bei GitHub abfragen; gesendet wird nur der Name des Repositorys.
- Werkzeuge `tools/new_signing_key.py` und `tools/build_bundle.py`; Workflows für Tests und für die Veröffentlichung des Regelwerks.
- Punktzahl: eine Prüfung zieht höchstens ihren schwersten Befund plus die Hälfte davon ab.
- Regelwerk 2026.12.5; neue Abhängigkeit `cryptography` (216 Tests).

## 0.2.2

- HTTP-Abruf liest die ganze Seite statt nur des ersten Datenpakets; Anmeldeseiten wurden sonst als offen gemeldet.
- Seiten, die sich erst im Browser aufbauen, gelten als „Anmeldung nicht erkennbar“ (Hinweis) statt als offen.
- ADD-05: ein Befund je App, weitere Ursachen in Klammern.
- ADD-03: Werkseinstellung der Samba-App mit Passwort ist „mittel“.
- NET-01: übliche Ports von Music Assistant, Smart Hub und Systemdiensten zugeordnet; wechselnde Ports als Hinweis.
- LAN-02: eine Zeile je Gerät; LAN-03: Modbus eine Stufe tiefer als eBUS.
- Seitentitel ohne Vorlagen-Platzhalter; Regelwerk 2026.12.3 (165 Tests).

## 0.2.1

- Produktname „Habitron Security Check“, Eintrag in der Seitenleiste „Security Check“.
- Kopierskript spiegelt die Ordner mit robocopy, weil Löschen auf der Freigabe verzögert endet.
- Texte für Kunden sagen „App“ statt „Add-on“ (Bericht, Oberfläche, DOCS.md, README).

## 0.2.0

- Add-on-Paket: `config.yaml`, `Dockerfile`, `run.sh`, `DOCS.md`, Übersetzungen der Optionen; Bau für aarch64.
- Weboberfläche über Ingress: Fragebogen, Zustimmung je Prüfung, Fortschritt, Berichtsansicht, Download als HTML und JSON.
- Supervisor-Sammler: Versionen, Add-ons mit Rechten, Netzlaufwerke, Netzwerk; von Add-on-Optionen nur Kennzahlen.
- Prüfungen ADD-01 bis ADD-10: SSH, Samba, Entwickler-SSH, Add-on-Rechte, Updates, offene Add-on-Ports, MQTT, Netzlaufwerke, Supervisor-Zustand.
- Port-Test am HA-Host über alle TCP-Ports mit Zuordnung zu Add-ons (NET-01, NET-02).
- Heimnetz-Scan nur mit Zustimmung und nur im eigenen Subnetz (LAN-01 bis LAN-03, NET-04); an Steuer-Ports wird nichts gesendet.
- Router-Abfrage über UPnP (RTR-01) und als eigener Schritt über TR-064 mit Zugangsdaten (RTR-02); NET-03 nutzt die Portfreigaben.
- Bericht: Inventar für System, Add-ons, Host-Ports, Heimnetz und Portfreigaben; gleiche Maßnahmen erscheinen nur einmal.
- Regelwerk 2026.12.2 mit Portlisten und neuen Schwellen; Fakten- und Berichtsschema erweitert.
- Hilfsskript `tools/deploy_local_addon.ps1` für die Installation als lokales Add-on.
- Tests mit nachgebildetem Supervisor, Testdiensten und Router (162 Tests).

## 0.1.0

- Python-Paket `security_check`: Sammler für `.storage` und YAML, ohne Übernahme von Zugangsdaten.
- Zehn Kernprüfungen: ACC-01 bis ACC-04, CLD-01, CLD-03, CFG-01, CFG-03, BAK-01, BAK-03.
- Prüfkatalog mit 49 Prüfungen; nicht umgesetzte erscheinen im Bericht als „nicht geprüft“ mit Grund.
- Bewertung mit Ampel und Punkten, Fragebogen-Antworten über `--answer`.
- HTML-Bericht (eigenständige Datei, Druck-Stylesheet, Habitron-Logo) und JSON-Export.
- Schwärzung als letzter Filter für Bericht, JSON und Log.
- JSON-Schemas für Fakten und Bericht, Textbausteine zweisprachig angelegt (Deutsch befüllt).
- Hilfsskript `tools/copy_ha_config.ps1` für die lokale Testkopie.
- Tests mit synthetischer Instanz (108 Tests).
