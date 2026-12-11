# Habitron Security Check

Der Security Check prüft eine Home-Assistant-Anlage auf typische Sicherheitslücken. Das Ergebnis ist ein Bericht mit Punktzahl, Ampel, Befunden und Maßnahmen.

- Die Prüfung liest nur.
- Geändert wird erst, wenn ein Befund über **Beheben** einzeln bestätigt wurde.
- Am Router und an Geräten ändert die App nichts.
- In der Werkseinstellung verlässt nichts das Gerät.

### Erste Schritte

1. In der Seitenleiste von Home Assistant **Security Check** öffnen. → Die Übersicht erscheint.
2. Unter [Einstellungen](#einstellungen) die Fragen zur Anlage beantworten und den Umfang wählen, dann **Speichern**. → Die Angaben gelten für jede weitere Prüfung.
3. In der [Übersicht](#uebersicht) **Prüfung starten** drücken. → Nach einigen Minuten steht der Bericht da.
4. Befunde im [Bericht](#bericht) ansehen und, wo angeboten, **Beheben** oder **Anleitung** drücken.

## Bedienung

Links steht das Menü. Am Telefon klappt es über ☰ in der Kopfleiste auf.

| Eintrag | Inhalt |
|---|---|
| Übersicht | Ergebnis der letzten Prüfung, neue Prüfung starten |
| Bericht | der neueste Bericht |
| Archiv | die letzten zehn Berichte |
| Änderungen | was die App an der Anlage geändert hat, mit Rücknahme |
| Wächter | Meldungen, wenn an der Anlage etwas neu ist |
| Einstellungen | Angaben zur Anlage, Umfang, Wächter, Router-Zugang |
| Regelwerk | Stand und Herkunft der Regeln |
| Dokumentation | dieses Handbuch |

### Hilfe

**?** oben rechts (am PC auch <kbd>F1</kbd>) öffnet dieses Handbuch neben der Seite, an der Stelle, die zur Seite oder Karte passt. Noch einmal **?**, <kbd>Esc</kbd> oder ein Klick neben die Hilfe schließt sie. Oben in der Hilfe stehen Pfad, Suche und Inhalt; ein Knopf druckt das Handbuch, ein anderer öffnet es in einem eigenen Tab.

### Blättern ohne Menü

Wer am Ende einer Seite weiterscrollt, kommt zur nächsten Seite des Menüs, am Anfang zur vorigen. Die Seite gibt erst etwas nach, ein kurzer Zug federt zurück.

### Nicht gespeichert

Wer Einstellungen ändert und die Seite verlässt, ohne zu speichern, wird gefragt, ob die Änderungen verworfen werden sollen. **Zurück** bleibt auf der Seite. Ohne Änderung fragt die App nicht.

### Tastatur

Am PC:

- <kbd>Tab</kbd>: zum nächsten Feld, Knopf oder in eine Liste
- <kbd>↑</kbd> <kbd>↓</kbd> <kbd>Pos1</kbd> <kbd>Ende</kbd>: in einer Liste die Zeile wählen
- <kbd>Enter</kbd>: Zeile öffnen, Abschnitt auf- oder zuklappen, Knopf drücken
- <kbd>↑</kbd> <kbd>↓</kbd> am Anfang oder Ende einer Seite: zur vorigen oder nächsten Seite
- <kbd>Esc</kbd>: Dialog oder Hilfe schließen
- <kbd>F1</kbd>: Hilfe zur Seite oder Karte

### Am Telefon

Die App läuft auch am Telefon und in der Home-Assistant-App. Karten stehen untereinander, die Hilfe deckt die Seite ganz ab. Zum Herunterladen von Berichten besser den Browser nehmen.

<!-- bild-telefon: uebersicht-telefon | Übersicht am Telefon -->
<!-- bild-telefon: bericht-telefon | Bericht am Telefon -->

## Übersicht

In der App: Menü › Übersicht

Zwei Kacheln nebeneinander, in schmalen Fenstern untereinander:

- **Security Score**: das Ergebnis der letzten Prüfung. Punktzahl im Schild, daneben ein kurzer Text und darunter die Teilwerte Extern und Intern. Unten die Zahl der Befunde je Schweregrad.
- **Live Score**: wie es seit der letzten Prüfung aussieht, aus den Meldungen des Wächters, siehe [Live Score](#live-score).

<!-- bild: uebersicht | Übersicht mit Security Score und Live Score -->

- Ein farbiges Feld mit Zahl im Security Score öffnet im Bericht den ersten Befund dieser Stufe.
- **Bericht öffnen** rechts unten in der Karte Security Score zeigt den ganzen Bericht.
- **Anmerkungen** klappt auf und zeigt, was geprüft wurde.

### Prüfung starten

1. **Prüfung starten** drücken. → Ein Balken zeigt, wie weit die Prüfung ist.
2. Warten, bis die Prüfung fertig ist. → Der neue Bericht öffnet sich, die Übersicht zeigt sein Ergebnis.

Was geprüft wird, steht unter [Umfang](#umfang).

Ist der [Wächter](#waechter) eingeschaltet, läuft er bei der Prüfung mit. Er nimmt, was die Prüfung gelesen hat, aber nur so weit, wie [seine Einstellungen](#waechter-einschalten) es erlauben. Neue Meldungen erscheinen dann sofort im Wächter und im Live Score.

## Punktzahl

Die Punktzahl reicht von 0 bis 100. Je mehr und je schwerere Befunde, desto weniger Punkte. Hinweise kosten nichts. Bei gleichem Umfang lassen sich Anlagen damit vergleichen.

Die Ampel färbt das Schild:

- **Grün**: 90 Punkte und mehr.
- **Gelb**: 75 bis 89 Punkte oder ein Befund „hoch“.
- **Rot**: unter 75 Punkte oder ein Befund „kritisch“.
- **Grau**: nicht alles geprüft, etwa ohne Router-Abfrage. Die Kachel nennt, wie viele Punkte fehlen. Gelb und Rot gelten trotzdem.

### Extern und Intern

Der Bericht zeigt zwei Teilwerte mit eigener Ampel. Jeder Befund trägt das Etikett „extern“ oder „intern“.

- **Extern**: was durch den Router oder über das Internet erreichbar ist, etwa Fernzugriff, Portfreigaben, Router-Firmware, Sprachassistenten, KI-Dienste und Hersteller-Clouds.
- **Intern**: was ein Gerät oder eine App im Heimnetz ausnutzen kann, etwa Konten und Anmeldung, Apps, Integrationen, Zugangsdaten in Dateien, offene Ports und Geräte im Heimnetz.

### Gesamtwert

Der Gesamtwert fasst beide Teilwerte zusammen. Extern wiegt schwerer, denn was aus dem Internet erreichbar ist, kann jeder angreifen. Backups, Diagnosedaten und die Größe der Anlage zählen nur im Gesamtwert. Ist Extern grün und vollständig geprüft, wirkt ein interner Befund auf die Ampel des Gesamtwerts eine Stufe milder.

### Schweregrade

Jeder Befund trägt eine von fünf Stufen, überall in derselben Farbe.

| Stufe | Farbe | Bedeutung |
|---|---|---|
| Kritisch | Dunkelrot | sofort handeln; die Ampel ist rot |
| Hoch | Orange | bald beheben; die Ampel ist höchstens gelb |
| Mittel | Gelb | beheben, wenn Zeit ist |
| Niedrig | Blau | kleines Risiko |
| Hinweis | Grau | Auffälligkeit ohne Abzug |

## Live Score

In der App: Menü › Übersicht, Kachel rechts

Der Live Score zeigt, wie es zwischen zwei Prüfungen steht. Er zählt die offenen Meldungen des [Wächters](#waechter) aus den letzten 7 Tagen.

- Er beginnt bei 100 Punkten. Jede offene Meldung zieht ab wie ein Befund: kritisch 10, hoch 6, mittel 3, Hinweise nichts. Je Stufe zieht er höchstens so viel ab, wie das [Regelwerk](#regelwerk) erlaubt.
- Als bekannt markierte Meldungen zählen sofort nicht mehr, Meldungen älter als 7 Tage auch nicht.

Die Ampel färbt das Schild:

- **Grün**: 90 Punkte und mehr, keine kritische und keine hohe Meldung.
- **Gelb**: eine hohe Meldung offen oder 75 bis 89 Punkte.
- **Rot**: eine kritische Meldung offen oder unter 75 Punkte.
- **Grau** mit Strich: Der Wächter ist aus, oder er war noch nicht im Einsatz. Der erste Lauf lernt nur den Stand.

Der Text neben dem Schild nennt den Grund, etwa „Kritische Meldungen offen“ oder „Keine neuen Meldungen“. Darunter steht, wann der Wächter zuletzt gelaufen ist. Die farbigen Felder und **Wächter öffnen** führen zum Wächter.

## Bericht

In der App: Menü › Bericht

<!-- bild: bericht | Bericht mit aufgeklappter Zusammenfassung -->

Der Bericht besteht aus Abschnitten. Ein Klick auf die Überschrift klappt einen Abschnitt auf oder zu; zuerst ist die Zusammenfassung offen.

| Abschnitt | Inhalt |
|---|---|
| Zusammenfassung | Gesamtwert, Zahl der Befunde, je Seite Teilwert und die wichtigsten Befunde |
| Befunde | je Befund eine Karte mit Beleg, Risiko und Maßnahme |
| Hinweise | Auffälligkeiten ohne Abzug |
| Maßnahmen | alles zum Abhaken: sofort, diese Woche, dieses Quartal |
| Ohne Befund | geprüfte Punkte, die in Ordnung sind |
| Nicht geprüft | Punkte, die nicht bewertet wurden, mit Grund |
| Inventar | Konten, Integrationen, Geräte, Apps, Ports, Heimnetz, Portfreigaben |
| Methodik und Grenzen | Stand von Programm und Regelwerk, Umfang, was die Prüfungen nicht erkennen |

Im Inventar lassen sich die Tabellen Konten, Geräte, Apps und Geräte im Heimnetz sortieren: Ein Klick auf eine Spaltenüberschrift (oder Enter) sortiert, ein zweiter dreht die Reihenfolge um. Das geht nur in der App, nicht in der heruntergeladenen HTML-Datei.

### Ein Befund

<!-- bild: befund | Karte eines Befunds -->

- **Beleg**: was die App gefunden hat.
- **Betrifft**: welche Konten, Geräte oder Apps.
- **Risiko**: was passieren kann.
- **Maßnahme**: was zu tun ist.
- **Beheben** oder **Anleitung** führt zur Seite des Befunds, siehe [Beheben](#beheben).

Die Haken bei den Maßnahmen merkt sich der Browser. An der Anlage ändern sie nichts.

### Drucken und Herunterladen

Unten stehen **Drucken**, **HTML** und **JSON**. Beim Drucken sind alle Abschnitte aufgeklappt. Die HTML-Datei ist derselbe Bericht als eine Datei, ohne die Knöpfe zum Beheben.

Ein Bericht beschreibt den Aufbau der Anlage. Er gehört nicht in öffentliche Foren.

## Archiv

In der App: Menü › Archiv

Die letzten zehn Berichte, der neueste oben. Der Punkt vor dem Datum zeigt die Ampel.

<!-- bild: archiv | Archiv mit einem Bericht -->

- Doppelklick auf eine Zeile oder **Öffnen** zeigt den Bericht.
- Am PC: mit <kbd>Tab</kbd> in die Liste, mit <kbd>↑</kbd> <kbd>↓</kbd> die Zeile wählen, <kbd>Enter</kbd> öffnet.
- **Löschen** entfernt einen Bericht nach einer Rückfrage.

## Beheben

Befunde, die sich in der App ändern oder mit einer Anleitung abarbeiten lassen, haben in ihrer Karte **Beheben** oder **Anleitung**. Einen Knopf für alles gibt es nicht.

### Selbst ändern

<!-- bild: beheben | Seite eines Befunds mit Vorher, Nachher und Folgen -->

1. Im Bericht beim Befund **Beheben** drücken. → Die Seite zeigt, was vorher und nachher eingestellt ist, und die Folgen.
2. Auswählen, was geändert werden soll, und den Haken bei „Ich habe die Änderung und ihre Folgen gelesen“ setzen.
3. **Jetzt ändern** drücken. → Die App ändert die Einstellung und prüft gleich nach.

Die App ändert selbst:

| Befund | Änderung | Rücknahme |
|---|---|---|
| Keine Anmeldesperre | Sperre nach einigen Fehlversuchen | Home Assistant nimmt sie zurück, wenn sie nicht bestätigt wird |
| Backup-Ziel unverschlüsselt | Verschlüsselung für alle Ziele | ja |
| Zu viele Administratoren | ausgewählte Konten werden Benutzer | ja |
| Installateur-Konto noch aktiv | Konto nur im Heimnetz oder abgeschaltet | ja |
| SSH mit Passwort | Zugang nur mit Schlüssel | nein |
| Samba ohne Passwort oder für ganze Netze offen | Passwort und erlaubte Adressen | Adressen ja, Passwort nein |

Gut zu wissen:

- **Anmeldesperre**: Home Assistant startet neu. Danach die App öffnen und die Änderung innerhalb von fünf Minuten bestätigen.
- **Backups**: geht nur, wenn in Home Assistant ein Schlüssel für Backups festgelegt ist. Gilt für neue Backups.
- **Administratoren**: Der Besitzer und das eigene Konto stehen nicht zur Auswahl.
- **SSH**: geht nur, wenn in der SSH-App ein Schlüssel hinterlegt ist. Die SSH-App startet neu.
- **Samba**: Das Passwort wird eingegeben und nicht gespeichert. Die Samba-App startet neu.

### Anleitung

<!-- bild: anleitung | Anleitung zu einem Befund -->

Für die meisten übrigen Befunde gibt es eine Anleitung mit Schritten und Knöpfen zur passenden Stelle: zur Seite in Home Assistant, zur Oberfläche des Routers oder zum betroffenen Gerät. Die Menüs des Routers sind für die Fritz!Box beschrieben.

**Erneut prüfen** sieht sofort nach, ob der Befund weg ist, wenn er nur Home Assistant betrifft. Sonst zeigt es die nächste Prüfung.

### Geräte als unproblematisch markieren

Befunde aus dem Heimnetz listen einzelne Geräte auf, etwa Weboberflächen ohne Anmeldung. In der Anleitung hat jedes Gerät einen Haken.

1. Den Haken bei einem Gerät setzen, das so offen sein darf, zum Beispiel eine Website für alle, und **Speichern** drücken. → Der Bericht wird neu bewertet; das Gerät zählt nicht mehr für Punktzahl und Ampel.
2. Den Haken wieder entfernen und speichern. → Das Gerät zählt wieder.

Ein Haken gilt für Adresse und Ports, an denen er gesetzt wurde. Antwortet das Gerät woanders, zählt es wieder.

Alle Markierungen stehen unter Einstellungen in der Karte [Als unproblematisch markiert](#als-unproblematisch-markiert), auch solche, die die Prüfung gerade nicht findet.

### Änderungen

In der App: Menü › Änderungen

<!-- bild: aenderungen | Änderungen mit Rücknahme -->

Was die App an der Anlage geändert hat, mit Vorher und Nachher. **Rückgängig** nimmt eine Änderung nach einer Rückfrage zurück. Passwörter und Schlüssel stehen dort nie. Im Bericht tragen erledigte Befunde den Vermerk „behoben am“; die Punktzahl ändert sich erst mit einer neuen Prüfung.

## Wächter

In der App: Menü › Wächter

<!-- bild: waechter | Wächter mit offenen Meldungen -->

Der Wächter meldet, was an der Anlage neu ist, auch zwischen zwei Prüfungen. Er ist zuerst aus; eingeschaltet wird er unter [Wächter einschalten](#waechter-einschalten). Der erste Lauf lernt nur den Stand und meldet nichts.

| Wann | Was der Wächter vergleicht |
|---|---|
| alle 15 Minuten | Konten, langlebige Token, Apps, Geräteliste |
| einmal je Nacht, zwischen 2 und 5 Uhr | offene Ports am Home-Assistant-Gerät |
| nachts, mit Zustimmung | Geräte im Heimnetz und ihre Dienste; Portfreigaben am Router, mit Router-Zugang auch dessen Geräteliste |

Gemeldet wird zum Beispiel ein neues Konto, ein neuer Administrator, ein entfernter zweiter Faktor, ein neues Token, eine neue App oder eine App mit mehr Rechten, ein abgeschalteter Schutzmodus, ein neues Gerät, ein neuer offener Port oder eine neue Portfreigabe. Ein neues Gerät meldet er erst, wenn es beim nächsten Lauf noch da ist. Die Ports eines neuen Geräts merkt er sich ohne eigene Meldung; erst ein Port, der später dazukommt, wird gemeldet.

### Meldungen

Die Tabelle zeigt je Meldung einen Farbpunkt für die [Stufe](#schweregrade), die Zeit und den Text. Ein Klick auf eine Meldung öffnet ihre Karte unter **Details**. Kennen Router oder Heimnetz den Namen eines Geräts, nennt die Meldung ihn, etwa „Neues Gerät im Heimnetz: tv-wohnzimmer“. Sonst stehen dort Adresse und Hersteller-Kennung; die Karte zeigt alle drei.

1. Meldung prüfen. War die Änderung gewollt, bei **Bekannt** einen Haken setzen.
2. **Speichern** drücken. → Die Meldung wandert nach „Als bekannt markiert“.

**Alle bekannt** erledigt alle offenen Meldungen auf einmal. Was der Wächter einmal gesehen hat, meldet er nicht wieder. Meldungen bleiben 90 Tage, höchstens 500.

### Benachrichtigung

Ab einer wählbaren Stufe, zuerst „Hoch“, schickt der Wächter eine Benachrichtigung in Home Assistant, mehrere Meldungen zusammengefasst. Für eigene Automationen löst jede Meldung außerdem das Ereignis `habitron_security_check_alert` aus, mit `kind`, `level`, `text` und `time`.

Wie viel die offenen Meldungen wiegen, zeigt der [Live Score](#live-score) in der Übersicht. Der Wächter ändert nichts an der Anlage und nichts am Gesamtwert. Es verlässt nichts das Haus. Anmeldungen an Home Assistant und die Protokolle von SSH-App und Fritz!Box wertet er noch nicht aus.

## Einstellungen

In der App: Menü › Einstellungen

<!-- bild: einstellungen | Einstellungen -->

Alles hier gilt für jede weitere Prüfung, bis es geändert wird. **Speichern** unten sichert die Angaben und den Umfang.

Die Einstellungen stehen in sechs Karten. Beim Öffnen der Seite sind alle zu. Ein Klick auf die Überschrift klappt eine Karte auf, die zuvor offene klappt zu. In der Überschrift steht der Stand, etwa 4/4 beantwortete Fragen, ob der Wächter an ist oder ob Zugangsdaten gespeichert sind.

### Angaben zur Anlage

Fünf Fragen, etwa ob andere Haushalte betroffen sind, ob es Kameras in Wohnräumen gibt und ob Zugriff von unterwegs gebraucht wird. „unbekannt“ ist erlaubt und wird vorsichtig bewertet. Die Antworten bestimmen, wie schwer ein Befund wiegt.

### Umfang

Immer geprüft werden die Konfiguration von Home Assistant, Konten und Anmeldung, Apps und ihre Rechte, Updates, Backups, Fernzugriff, die Ports am Home-Assistant-Gerät und die Geräte und Integrationen gegen das Regelwerk.

Mit Haken zusätzlich:

- **Heimnetz prüfen**: sucht Geräte im eigenen Netz und prüft, welche Dienste sie anbieten. Keine Anmeldeversuche. Nur im eigenen Netz ausführen.
- **Router nach Portfreigaben fragen**: fragt den Router über UPnP, ohne Anmeldung, nur lesend. Ist UPnP am Router aus, bleibt der Punkt „nicht geprüft“.
- **Namen im Bericht kürzen**: Konten, Geräte und Apps erscheinen nur als Kürzel. Für Berichte, die weitergegeben werden.

Kennt Home Assistant ein Gerät, nennt der Befund seine Art: Haustechnik, Kamera oder Unterhaltungsgerät. Befunde an Fernsehern und Lautsprechern zählen höchstens als niedrig.

### Wächter einschalten

<!-- bild: waechter-einstellen | Karte Wächter in den Einstellungen -->

- **Wächter einschalten**: alle 15 Minuten Konten, Token, Apps und Geräteliste, einmal je Nacht die offenen Ports am Home-Assistant-Gerät.
- **Heimnetz einbeziehen**: Einmal je Nacht sucht der Wächter Geräte im eigenen Netz und ihre Dienste, wie bei der Prüfung. Der Haken ist eine dauerhafte Zustimmung, bis er entfernt wird.
- **Router einbeziehen**: Einmal je Nacht liest der Wächter die Portfreigaben, mit Router-Zugang auch die Geräteliste. Auch das ist eine dauerhafte Zustimmung.
- **Benachrichtigung in Home Assistant ab Stufe**: ab welcher Stufe Home Assistant benachrichtigt wird.

Was der Wächter meldet, steht unter [Wächter](#waechter).

### Router-Zugang

Mit Benutzername und Kennwort der Fritz!Box liest die App alle Portfreigaben und die Namen der Geräte.

1. An der Fritz!Box „Zugriff für Anwendungen zulassen“ einschalten.
2. Benutzername und Kennwort eintragen. Verlangt die Fritz!Box nur ein Kennwort, bleibt der Benutzername leer.
3. **Speichern und testen** drücken. → Die Karte zeigt, ob der Zugriff klappt, sonst den Grund.

Die Zugangsdaten liegen verschlüsselt auf dem Gerät und gehen nur an den Router. In Backups sind sie nicht lesbar; nach dem Einspielen eines Backups neu eintragen. **Zugangsdaten löschen** entfernt sie.

Für einen vorhandenen Bericht holt die Karte **Router mit Zugangsdaten abfragen** im Bericht die Abfrage nach.

### Als unproblematisch markiert

<!-- bild: markiert | Karte Als unproblematisch markiert in den Einstellungen -->

Die Karte listet alle Geräte, die in einer Anleitung als unproblematisch markiert wurden, siehe [Geräte als unproblematisch markieren](#geraete-als-unproblematisch-markieren). Jede Zeile nennt Gerät, Befund und Datum, auch wenn die Prüfung das Gerät gerade nicht findet. Die Überschrift zeigt die Anzahl.

1. Den Haken bei einem Eintrag entfernen und **Speichern** drücken. → Der Eintrag zählt wieder. Der neueste Bericht wird sofort neu bewertet.

### Optionen der App

Diese Optionen stehen in der Konfiguration der App in Home Assistant; die Seite zeigt ihren Stand.

| Option | Bedeutung |
|---|---|
| `report_language` | Sprache des Berichts |
| `rules_update` | neues Regelwerk holen, siehe [Regelwerk aktualisieren](#regelwerk-aktualisieren). Standard: aus |
| `online_checks` | neueste Version eigener Integrationen abfragen, siehe [Online-Abfragen](#online-abfragen). Standard: aus |

### Online-Abfragen

Integrationen aus einem Store prüft die App ohne Internet. Für Integrationen ohne Store fragt `online_checks` die Projektseite bei GitHub. Gesendet wird nur der Name des Projekts.

## Regelwerk

In der App: Menü › Regelwerk

<!-- bild: regelwerk | Regelwerk mit Stand und Herkunft -->

Das Regelwerk enthält Schwellen, Portlisten und Tabellen bekannter Lücken von Geräten und Routern, Hersteller-Clouds und Werkspasswörter. Die Seite zeigt, welcher Stand verwendet wird und woher er kommt.

### Regelwerk aktualisieren

Die App bringt einen Stand mit. Mit `rules_update` holt sie beim Start und vor einer Prüfung einen neueren, höchstens einmal am Tag. Auf der Seite Regelwerk lässt sich auch sofort suchen.

- Gesendet wird nur der Abruf der Datei, keine Daten der Anlage.
- Das Regelwerk ist signiert. Die App nimmt nur echte und neuere Stände an, sonst bleibt der bisherige.
- Ein Update ändert nur Daten, nie das Programm.

## Datenschutz

- Ohne die beiden Online-Optionen verlässt nichts das Gerät. Es gibt keine Telemetrie.
- Kennwörter, Token und Schlüssel kommen nicht in den Bericht; vermerkt wird nur, ob eines gesetzt ist.
- Die App speichert ein einziges Kennwort: das des Routers, wenn es eingetragen wurde, verschlüsselt.
- Berichte und Haken liegen im Datenordner der App.

## Rechte der App

| Recht | Wofür |
|---|---|
| Supervisor-Rolle `manager` | Einstellungen der Samba- und SSH-App lesen; beim Beheben ändern und die App neu starten |
| Zugriff auf Home Assistant | nur beim Beheben: Anmeldesperre, Backup-Verschlüsselung, Konten |
| Host-Netz | Ports so prüfen, wie andere Geräte im Heimnetz sie sehen |
| Konfigurationsordner, nur lesend | Konten, Backups und Dateien auswerten |

Die Oberfläche ist nur über Home Assistant erreichbar. Die App schreibt nie in Dateien von Home Assistant.

## Grenzen

- Ein Punkt ohne Befund ist kein Beweis für Sicherheit. Der Bericht nennt je Prüfung, was sie nicht erkennt.
- Weboberflächen, die erst nach einem Klick eine Anmeldung verlangen, können als „ohne Anmeldung“ erscheinen.
- UDP-Dienste und IPv6-Freigaben werden nicht erfasst.
- Die Tabelle der Geräte-Lücken ist ein Ausschnitt. Ein Gerät ohne Treffer kann trotzdem Lücken haben.
- `secrets.yaml` wird nie geöffnet.
- Beheben ändert nur die genannte Einstellung. Zugangsdaten, die schon in Backups oder Kopien standen, beim Anbieter erneuern.

## Glossar

- **2FA** (zweiten Faktor, zweiter Faktor): Anmeldung mit Passwort und zusätzlich einem Code aus einer App.
- **Befund** (Befunde, Befunds): Eine gefundene Schwachstelle mit Schweregrad.
- **Fernzugriff**: Zugang zu Home Assistant von unterwegs, über das Internet.
- **Heimnetz**: Das eigene Netz hinter dem Router.
- **Hinweis** (Hinweise): Auffälligkeit ohne Abzug.
- **Portfreigabe** (Portfreigaben): Einstellung am Router, die einen Dienst im Haus aus dem Internet erreichbar macht.
- **Regelwerk**: Schwellen und Tabellen, nach denen die App bewertet.
- **Samba**: App für Netzlaufwerke, über die Dateien von Home Assistant im Netz sichtbar sind.
- **SSH**: Zugang zur Kommandozeile des Geräts.
- **UPnP**: Verfahren, mit dem Geräte den Router nach Portfreigaben fragen oder sie anlegen.
