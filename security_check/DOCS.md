# Habitron Security Check

Prüft eine Home-Assistant-Anlage auf typische Sicherheitslücken und erstellt einen Bericht mit Ampel, Befunden und Maßnahmen. Die Prüfung liest nur. Geändert wird erst, wenn ein Befund über „Beheben“ einzeln bestätigt wurde. Am Router und an Geräten ändert die App nichts.

## Bedienung

1. App starten und in der Seitenleiste **Security Check** öffnen.
2. Unter **Einstellungen** die vier Fragen zur Anlage beantworten und den Umfang wählen. „unbekannt" ist erlaubt und wird vorsichtig bewertet. Die Angaben bleiben gespeichert.
3. In der **Übersicht** auf **Prüfung starten** drücken. Dort steht vorher, was geprüft wird.
4. Den Bericht ansehen, drucken oder als HTML und JSON herunterladen.
5. Bei Bedarf in der Karte eines Befunds auf **Beheben** oder **Anleitung** drücken.

Das Menü an der Seite:

| Eintrag | Inhalt |
|---|---|
| Übersicht | Ergebnis der letzten Prüfung, Start einer neuen |
| Bericht | der neueste Bericht |
| Archiv | die letzten zehn Berichte, öffnen oder löschen |
| Änderungen | was die App an der Anlage geändert hat, mit Rücknahme |
| Einstellungen | Angaben zur Anlage, Umfang, Stand der Optionen |
| Regelwerk | Stand und Herkunft der Regeln |
| Dokumentation | diese Beschreibung |

Auf dem Handy klappt das Menü über die drei Striche in der Kopfleiste auf.

Blättern ohne Menü: Wer am Ende einer Seite weiterscrollt, kommt zur nächsten Seite des Menüs, am Anfang zur vorigen. Die Seite gibt dabei erst etwas nach, ein kurzer Zug federt zurück. Am Handy am Rand weiterziehen, an der Tastatur die Pfeiltasten.

**?** in der Kopfleiste oder die Taste F1 zeigt diese Beschreibung neben der Seite, an der Stelle, die zur Seite oder Karte passt. Ein weiterer Druck auf **?** oder ein Klick neben die Hilfe schließt sie wieder.

## Umfang

Immer geprüft:

- Konfigurationsdateien: Konten, zweiter Faktor, Anmeldesperre, Zugriffstoken, Klartext-Zugangsdaten, Proxy-Einstellungen, Backups und ihre Ziele, Cloud, externe Adresse, KI-Dienste, offene Reparaturen.
- Konten von Hersteller und Installateur (`habitron_admin`, `habitron_installer`): ob sie sich von außerhalb des Heimnetzes anmelden dürfen. Das Konto des Herstellers zählt nicht zu den Administratoren.
- Supervisor: Versionen und Updates, Apps und ihre Rechte, Samba, SSH, Netzlaufwerke.
- Ports am HA-Host: alle TCP-Ports, gesehen aus dem Heimnetz.
- Geräte und Integrationen gegen die Tabellen des Regelwerks: bekannte Lücken, Router-Firmware, Hersteller-Clouds, eigene Integrationen mit offenen Updates.

Nur mit Häkchen in den Einstellungen. Das Häkchen gilt für jede weitere Prüfung, bis es entfernt wird:

- **Heimnetz prüfen.** Sucht Geräte im eigenen Subnetz und baut zu einer festen Portliste Verbindungen auf. Von Weboberflächen wird die Startseite abgerufen. Es gibt keine Anmeldeversuche. An Steuer-Ports wie Modbus oder eBUS werden keine Daten gesendet. Netze mit mehr als 1022 Adressen werden nicht durchsucht.
- **Router nach Portfreigaben fragen.** Fragt den Router über UPnP, ohne Anmeldung und nur lesend. Ist UPnP am Router aus, bleibt der Punkt „nicht geprüft".

Mit Zugangsdaten des Routers:

- **Router-Zugang.** Unter Einstellungen lassen sich Benutzername und Kennwort der Fritz!Box hinterlegen. Damit liest die App die vollständige Liste der Portfreigaben und die Namen der Geräte über TR-064. Der Bericht nennt den Namen neben der IP-Adresse; mit „Namen im Bericht kürzen“ erscheinen nur die ersten drei Zeichen. Verlangt die Fritz!Box bei der Anmeldung nur ein Kennwort, bleibt der Benutzername leer. An der Fritz!Box muss „Zugriff für Anwendungen zulassen" eingeschaltet sein.
- Ist „Router nach Portfreigaben fragen" angehakt, läuft diese Abfrage bei jeder Prüfung mit. Für einen vorhandenen Bericht lässt sie sich über die Karte **Router mit Zugangsdaten abfragen** nachholen. Schlägt sie fehl, steht der Grund in dieser Karte.
- **Speichern und testen** in den Einstellungen fragt den Router sofort ab und zeigt, ob der Zugriff klappt. Bei einem Fehler stehen Grund, Schritt und HTTP-Status in der Karte.
- Die Zugangsdaten werden verschlüsselt im privaten Ordner der App gespeichert, den keine Freigabe zeigt, und nur an den Router gesendet. Der Schlüssel liegt auf demselben Gerät und wird nicht in Backups aufgenommen. Ein Backup enthält deshalb kein lesbares Kennwort; nach dem Einspielen eines Backups müssen die Zugangsdaten neu eingetragen werden. Wer vollen Zugriff auf das Gerät hat, kann sie entschlüsseln. **Zugangsdaten löschen** entfernt beide Dateien.

Bitte den Heimnetz-Scan nur im eigenen Netz ausführen.

Jede IP-Adresse im Bericht gleicht die App mit Home Assistant ab. Führt Home Assistant das Gerät, nennt der Befund die Art: Haustechnik, Kamera oder Unterhaltungsgerät. Befunde an Unterhaltungsgeräten wie Fernsehern und Lautsprechern zählen höchstens als niedrig. Port 9999 gilt nur als eBUS und Port 7777 nur als Habitron, wenn das Gerät eBUS-Daten sendet oder Home Assistant es so führt.

## Punktzahl

Die Ampel: Grün bei 90 bis 100 Punkten, Gelb bei 75 bis 89 Punkten oder einem Befund „hoch“, Rot unter 75 Punkten oder bei einem Befund „kritisch“. Sie färbt das Schild, in dem die Punktzahl steht.

Der Abzug: Jede Stufe kann höchstens ihr Kontingent kosten: kritisch 50, hoch 30, mittel 15, niedrig 5. Jeder Befund kostet ein Fünftel davon, also 10, 6, 3 oder 1 Punkt. Nach fünf Befunden ist eine Stufe ausgeschöpft. Hinweise kosten nichts. Die Zahl hängt nur von den Befunden ab und ist deshalb zwischen Anlagen vergleichbar, wenn der Umfang der Prüfung gleich war.

Der Bericht zeigt zwei Teilwerte mit eigener Ampel. Jeder ist 100 minus sein Abzug:

- **Extern**: was durch den Router oder über Dienste im Internet erreichbar ist. Dazu zählen Fernzugriff, externe Adresse, Portfreigaben, Router-Firmware, Proxy- und Browser-Schutz, Sprachassistenten, KI-Dienste und Hersteller-Clouds.
- **Intern**: was ein Gerät oder eine App im Heimnetz ausnutzen kann. Dazu zählen Konten und Anmeldung, Apps, Integrationen, Zugangsdaten in YAML, offene Ports und Geräte im Heimnetz.

Jeder Befund trägt das Etikett „extern“ oder „intern“. Grün ist eine Kachel nur, wenn alle ihre Punkte geprüft wurden. Fehlt ein Teil, zum Beispiel die Router-Abfrage, ist die Ampel grau und die Kachel nennt, wie viele Punkte fehlen. Gelb und Rot gelten immer.

## Bericht

Der Bericht besteht aus Abschnitten. Ein Klick auf die Überschrift klappt einen Abschnitt auf oder zu. Zuerst ist die Zusammenfassung offen.

| Abschnitt | Inhalt |
|---|---|
| Zusammenfassung | Gesamtwert und Zahl der Befunde je Schweregrad, darunter je Seite (Extern, Intern) Teilwert, Zahlen und die wichtigsten Befunde |
| Befunde | je Befund eine Karte mit Beleg, Risiko und Maßnahme |
| Hinweise | Auffälligkeiten ohne Abzug |
| Maßnahmen | alle Maßnahmen zum Abhaken: sofort, diese Woche, dieses Quartal |
| Ohne Befund | geprüfte Punkte, die in Ordnung sind |
| Nicht geprüft | Punkte, die nicht bewertet wurden, mit Grund |
| Inventar | Konten, Integrationen, Geräte, System, Apps, Ports, Heimnetz, Portfreigaben und die Angaben zur Anlage |
| Methodik und Grenzen | Stand von Programm und Regelwerk, Umfang, wie geprüft wurde und was die Prüfungen nicht erkennen |

- Ein farbiges Feld mit Zahl in der Zusammenfassung öffnet den ersten Befund dieser Stufe.
- Die Haken bei den Maßnahmen merkt sich der Browser. An der Anlage ändern sie nichts.
- Beim Drucken sind alle Abschnitte aufgeklappt.
- Der HTML-Download ist derselbe Bericht als eine Datei, ohne die Knöpfe zum Beheben.

### Schweregrade

Jeder Befund trägt eine von fünf Stufen. Die Farbe ist in Übersicht, Bericht, Download und Druck dieselbe.

| Stufe | Farbe | Abzug je Befund | Ampel |
|---|---|---|---|
| Kritisch | Dunkelrot | 10 | Rot |
| Hoch | Orange | 6 | mindestens Gelb |
| Mittel | Gelb | 3 | nach Punktzahl |
| Niedrig | Blau | 1 | nach Punktzahl |
| Hinweis | Grau | 0 | ohne Wirkung |

Wie aus den Abzügen die Punktzahl wird, steht unter Punktzahl.

### Gesamtwert

Der Gesamtwert verbindet beide Teilwerte: Extern-Wert in Prozent mal 100 minus den halben Abzug aus Intern, Backups, Diagnosedaten und Umfang der Anlage. Beispiel: Extern 98, Intern 61 ergibt 98 % von 80,5, also 79.

- Ist Extern nicht vollständig geprüft, zählen drei Viertel dieses Abzugs statt der Hälfte.
- Ist Extern grün und vollständig geprüft, wirkt ein interner Befund auf die Ampel des Gesamtwerts eine Stufe milder: „kritisch“ macht Gelb, „hoch“ allein ändert sie nicht.
- Backups, Diagnosedaten und der Umfang der Anlage zählen nur im Gesamtwert.

## Beheben

Befunde, die sich in der App ändern oder mit einer Anleitung abarbeiten lassen, haben in ihrer Karte den Knopf **Beheben** oder **Anleitung**. Jeder Befund hat eine eigene Seite mit Vorher und Nachher und den Folgen. Geändert wird erst nach dem Haken und **Jetzt ändern**. Einen Knopf für alles gibt es nicht.

Die App ändert selbst:

| Befund | Änderung | Rücknahme |
|---|---|---|
| Keine Anmeldesperre | Fehlversuche bis zur Sperre, Standard 5 | Home Assistant nimmt die Änderung zurück, wenn sie nicht bestätigt wird |
| Backup-Ziel unverschlüsselt | Verschlüsselung für alle Ziele | ja |
| Zu viele Administratoren | ausgewählte Konten werden Benutzer | ja |
| Installateur-Konto noch aktiv | Konto nur im Heimnetz oder abgeschaltet, nach Auswahl | ja |
| SSH mit Passwort | Passwort aus, Zugang nur mit Schlüssel | nein, das alte Passwort wird nicht aufbewahrt |
| Samba ohne Passwort oder für ganze Netze offen | Passwort und erlaubte Adressen | Adressliste ja, Passwort nein |

Dazu im Einzelnen:

- **Anmeldesperre.** Home Assistant startet sofort neu. Danach die App öffnen und die Änderung innerhalb von fünf Minuten bestätigen. Ohne Bestätigung nimmt Home Assistant sie zurück und startet noch einmal neu.
- **Backups.** Geht nur, wenn in Home Assistant schon ein Verschlüsselungsschlüssel festgelegt ist. Gilt für neue Backups.
- **Administratoren.** Der Besitzer und das Konto, das die Seite gerade nutzt, stehen nicht zur Auswahl.
- **Installateur-Konto.** Nutzt das Konto die Seite gerade selbst, ändert die App es nicht.
- **SSH.** Geht nur, wenn in der SSH-App ein Schlüssel hinterlegt ist. Die SSH-App startet neu.
- **Samba.** Das Passwort wird eingegeben, nicht erzeugt. Die App speichert es nicht. Erlaubt sind bis zu 8 Adressen oder Netze aus dem Heimnetz, keines größer als 256 Adressen. Die Samba-App startet neu.

Für die meisten übrigen Befunde gibt es eine Anleitung mit den Schritten und Knöpfen, die zur passenden Stelle führen:

- zur Seite in Home Assistant, zum Beispiel Benutzer, Updates, Apps, Backups oder Reparaturen,
- zur Oberfläche des Routers,
- zur Weboberfläche des betroffenen Geräts.

Die Knöpfe zu Router und Geräten fehlen, wenn die Namen im Bericht gekürzt sind. Die Menüs des Routers sind für die Fritz!Box beschrieben. Betrifft ein Befund nur Dateien oder Einstellungen von Home Assistant, sieht **Erneut prüfen** sofort nach, ob er weg ist. Sonst zeigt es die nächste Prüfung.

Befunde aus dem Heimnetz listen einzelne Geräte auf: Weboberflächen ohne Anmeldung, offene Dienste und Geräte mit bekanntem Werkspasswort. In der Anleitung hat jedes Gerät eine Zeile mit einem Haken. Damit lässt sich ein Eintrag als unproblematisch markieren, zum Beispiel eine Website, die jeder sehen darf.

- Angehakte Einträge zählen nicht mehr für Punktzahl und Ampel. Der Bericht wird nach **Speichern** sofort neu bewertet.
- Der Bericht führt sie unter „Zählt nicht“ weiter auf. Sind alle Einträge eines Befunds angehakt, steht er nur noch bei den Hinweisen.
- Ohne Haken zählt ein Eintrag wieder.
- Ein Haken gilt für die Adresse und die Ports, an denen er gesetzt wurde, und bleibt für weitere Prüfungen bestehen. Antwortet das Gerät auf einem weiteren Port oder unter einer anderen Adresse, zählt es wieder.
- Berichte aus Versionen vor 0.6.8 bieten die Haken nach einer neuen Prüfung.

Die Seite **Änderungen** zeigt, was die App geändert hat, und bietet die Rücknahme an. Passwörter und Schlüssel stehen dort nie. Im Bericht tragen erledigte Befunde den Vermerk „behoben am“. Die Punktzahl ändert sich erst mit einer neuen Prüfung.

Die App schreibt nie in Dateien von Home Assistant. Sie nutzt die Schnittstellen von Home Assistant und Supervisor, so wie die Oberfläche selbst.

## Datenschutz

- In der Werkseinstellung verlässt nichts das Gerät. Es gibt keine Telemetrie.
- Die beiden Online-Optionen sind aus. Was sie senden, steht unter Einstellungen.
- Kennwörter, Token und Schlüssel werden nicht in den Bericht übernommen. Festgehalten wird nur, ob ein Kennwort gesetzt ist.
- Die App speichert ein einziges Kennwort: das des Routers, und nur, wenn es unter Einstellungen eingetragen wurde. Es liegt verschlüsselt vor und steht nie in Berichten oder im Protokoll.
- Die Haken für unproblematische Geräte liegen im Datenordner der App in `accepted.json`.
- Berichte liegen als JSON im Datenordner der App unter `reports`. Die Ansicht und der HTML-Download werden daraus bei jedem Aufruf neu aufgebaut. Sie beschreiben den Aufbau der Anlage und sollten nicht öffentlich geteilt werden.

## Rechte der App

| Recht | Wofür |
|---|---|
| Supervisor-Rolle `manager` | Einstellungen anderer Apps lesen (Samba, SSH); beim Beheben die Optionen der Samba- und der SSH-App ändern und diese Apps neu starten |
| Zugriff auf Home Assistant (`homeassistant_api`) | Nur beim Beheben: Anmeldesperre, Backup-Verschlüsselung, Rechte und Anmeldung von Konten ändern |
| Host-Netz | Ports am Host und im Heimnetz so prüfen, wie andere Geräte sie sehen |
| Konfigurationsordner, nur lesend | Konten, Backups und YAML-Dateien auswerten |

Die Oberfläche ist nur über Home Assistant erreichbar. Der Server lauscht auf der internen Adresse des Supervisors und nimmt nur von dort Verbindungen an.

## Grenzen

- Ein Punkt ohne Befund ist kein Beweis für Sicherheit. Der Bericht nennt je Prüfung, was sie nicht erkennt.
- Weboberflächen, die erst nach einem Klick eine Anmeldung verlangen, können als „ohne Anmeldung" erscheinen.
- UDP-Dienste und IPv6-Freigaben werden nicht erfasst.
- Die Tabelle der Geräte-Lücken ist ein Ausschnitt. Ein Gerät ohne Treffer kann trotzdem Lücken haben. Geräte, deren Firmware-Stand Home Assistant nicht kennt, erscheinen als „möglich“.
- In der Companion-App funktioniert das Herunterladen nicht zuverlässig. Dafür den Browser nutzen.
- `secrets.yaml` wird nie geöffnet. Ob dort ein einzelner Eintrag fehlt, erkennt die App deshalb nicht.
- Beheben ändert nur die genannte Einstellung. Zugangsdaten, die schon in Backups oder Kopien standen, bleiben dort lesbar und gehören beim Anbieter erneuert.

## Einstellungen

| Option | Bedeutung |
|---|---|
| `report_language` | Sprache des Berichts. Englische Texte folgen in einer späteren Version. |
| `rules_update` | Lädt höchstens einmal am Tag ein neues Regelwerk von GitHub. Standard: aus. |
| `online_checks` | Fragt bei GitHub die neueste Version eigener Integrationen ab, die kein Store verwaltet. Standard: aus. |

### Regelwerk aktualisieren

Das Regelwerk enthält Schwellen, Portlisten und die Tabellen für Geräte-Lücken, Router-Firmware, Hersteller und Werkspasswörter. Die App bringt einen Stand mit. Mit `rules_update` holt sie beim Start und vor einer Prüfung einen neueren Stand.

- Gesendet wird nur der Abruf der Datei. Daten der Anlage gehen nicht mit.
- Das Regelwerk ist signiert. Die App prüft Signatur, Prüfsummen und Inhalt und nimmt nur neuere Stände an. Schlägt eine Prüfung fehl, bleibt der bisherige Stand.
- Ein Update ändert nur Daten, nie Programmcode. Neue Prüfungen kommen mit einer neuen Version der App.
- Die Seite **Regelwerk** und der Bericht zeigen, welcher Stand verwendet wurde. Dort lässt sich auch sofort nach einem neuen Stand suchen.

### Online-Abfragen

Eigene Integrationen aus einem Store prüft die App ohne Internet, der Store kennt die neueste Version. Für Integrationen ohne Store fragt `online_checks` die Seite des Projekts bei GitHub. Gesendet wird nur der Name des Repositorys, höchstens 30 Abfragen je Prüfung.
