# Zuhause

> **Privates Projekt, nur für den eigenen Haushalt.** Es ist kein Angebot an andere und nicht zur Nutzung durch Dritte bestimmt. Die Warnregeln im Bereich Gesundheit sind nicht ärztlich geprüft. Bitte verlass dich nicht darauf. Bei Beschwerden wende dich an eine Arztpraxis, im Notfall an die 112.

Anpassbare Haushalts-App, mit Kindern und Haustieren. Sie läuft im Browser und lässt sich auf iPhone und Android wie eine App auf den Home-Bildschirm legen, ganz ohne App Store.

**Umfang:** beliebig viele Erwachsene (jede Person mit eigenem Anteil am Kostenschlüssel), Kinder und Tiere mit Betreuungs-Warnung, zuschaltbare Module.

**Funktionen:** verschlüsselter Haushalts-Chat mit @-Erwähnungen von Personen, Tieren und Einträgen, Belegerkennung für Kassenbons und Rechnungen direkt auf dem Handy (Geschäft, Betrag, Datum, MwSt, automatische Zuordnung, die aus euren Korrekturen lernt), Ausgaben teilen mit Ausgleich, Einkaufsliste, Budget-Töpfe (auch zum Ansparen), Daueraufträge, Verträge mit Kündigungsfristen und automatischer Buchung, Monatsauswertung, gemeinsamer Kalender mit Warnung, wenn der Hund allein wäre, Arbeitskalender-Import (optional), Pflichten mit Fairness-Anzeige, Kredite und Abzahlungen, Konten, Fahrzeuge (TÜV, Inspektion, Kosten), Geschäfte und Firmen getrennt vom Privaten, gemeinsame Anschaffungen, Ziele und Rücklagen, Essensplan, Dokumente mit Ablaufdatum, Hunde-Steckbrief und Hundetagebuch, Fotos und Kommentare überall sowie Export in den Handy-Kalender.

## Datenschutz

- Die App liegt hier (GitHub Pages). **Eure Daten liegen getrennt davon in einem privaten Repo** (z. B. `zuhause-daten`).
- Alles wird **auf dem Handy verschlüsselt**, bevor es hochgeladen wird: AES-256-GCM mit einem Schlüssel aus eurem Haushalts-Passwort (Argon2id, 64 MB, 3 Durchläufe). Fotos und PDFs werden ebenfalls verschlüsselt.
- GitHub sieht nur unlesbare Dateien. Wer das Passwort nicht kennt, kann nichts lesen. Das gilt auch für euch: **Passwort vergessen = Daten weg.**
- Die App nutzt keine Tracker und keine fremden Schriften. Ohne weiteres Zutun spricht sie nur mit `api.github.com`. Welche Adressen überhaupt möglich sind, legt die Content-Security-Policy fest.
- **Dienste von außen** sind aus, bis sie auf dem jeweiligen Gerät eingeschaltet werden (Haushalt → Dienste von außen). Der Dienst sieht dann die IP-Adresse und die Web-Adresse der App.
  - *Wetter und Warnungen:* `api.brightsky.dev` (Daten: Deutscher Wetterdienst). Übertragen wird ein auf 0,1 Grad gerundeter Ort (etwa 10 km). Kein Alarm im Hintergrund, dafür gibt es NINA.
  - *Produktnamen beim Barcode-Scan:* Open Food Facts und Schwesterseiten (Daten: ODbL). Übertragen wird nur die Barcode-Nummer. Einmal erkannte oder selbst benannte Produkte merkt sich der Haushalt verschlüsselt und fragt nicht erneut. Das Kamerabild bleibt auf dem Gerät (zxing-wasm in `vendor/`).
- **Privater Bereich:** Jede Person kann eigene Kredite, Konten und ihre Vorsorge mit einem zusätzlichen, eigenen Passwort verschlüsseln. Die anderen können diese Daten nicht lesen, auch nicht mit dem Haushalts-Passwort.
- **Auf dem Gerät:** Die App ist mit Face ID bzw. Fingerabdruck (Passkey) oder einer PIN gesperrt und sperrt sich nach 10 Minuten im Hintergrund. Nach 10 falschen PINs wird das Gerät zurückgesetzt.
- Dateinamen im Repo sind verschleiert, jede Datei ist kryptografisch an ihren Zweck gebunden. Das Haushalts-Passwort lässt sich jederzeit ändern, dabei wird alles neu verschlüsselt.
- **Belegerkennung:** läuft komplett auf dem Gerät (Tesseract mit deutschem Sprachmodell, liegt in `vendor/ocr`). Kein Bild geht an einen Erkennungsdienst.
- Nicht hineinschreiben: Passwörter, PINs, IBAN, Kartennummern. 
- **Exporte** (Sicherung, Mitnahme-Paket) sind verschlüsselt (Argon2id + AES-256-GCM) mit einem eigenen Export-Passwort, das nur beim Speichern angezeigt wird.
- **Weitere Schutzmaßnahmen:** Die App lässt sich nicht in fremde Seiten einbetten (Schutz vor Clickjacking), verschleiert ihren Inhalt in der App-Übersicht des Handys, sendet keinen Referrer, und Fotos werden vor dem Hochladen neu gespeichert (Standort- und Kamera-Daten fallen weg). Alle Texte werden vor der Anzeige maskiert; die Content-Security-Policy verbietet zusätzlich jedes eingeschleuste Skript.

## Sicherheit: Was die Veröffentlichung hier bedeutet

**Für alle, die die App nutzen:**
- Dieses Repo enthält nur Programmcode – **keine Daten, keine Schlüssel, keine Zugänge**. Wer den Code liest, erfährt nichts über Haushalte, die ihn nutzen, und bekommt keinen Weg zu deren Daten: Ohne den Zugangsschlüssel zum jeweiligen privaten Daten-Repo und ohne das Haushalts-Passwort ist nichts zu holen. Die Verschlüsselung ist offen dokumentiert und beruht nicht darauf, dass der Code geheim bleibt.
- Der Herausgeber dieses Repos **erhält keinerlei Daten**: keine Konten, keine Nutzungsstatistik, keine Kopie. Die App spricht ausschließlich mit eurem eigenen Daten-Repo bei GitHub.
- **Am sichersten: eine eigene Kopie.** Forkt dieses Repo in euer eigenes GitHub-Konto und schaltet dort GitHub Pages ein. Dann läuft nur Code, den ihr kontrolliert, und spätere Änderungen hier erreichen euch erst, wenn ihr sie übernehmt. Wer die Version hier direkt nutzt, vertraut darauf, dass der Herausgeber und sein GitHub-Konto sicher sind.
- Euer GitHub-Konto ist der Schlüssel zu allem: Passkey oder Zwei-Faktor-Anmeldung einschalten, Zugangsschlüssel nur für das Daten-Repo und mit Ablaufdatum erstellen.
- **Eigene Webseiten trennen:** Alle GitHub-Pages-Seiten eines Kontos teilen sich eine Adresse (`name.github.io`). Veröffentlicht im selben Konto keine weiteren Pages-Seiten mit fremdem Code – oder hostet die App in einer eigenen GitHub-Organisation bzw. einem eigenen Konto.
- Arbeitskalender: Ein veröffentlichter Outlook-Kalender-Link ist für jeden lesbar, der ihn kennt. Nur mit Erlaubnis eurer IT nutzen und den Link nur als Secret im privaten Daten-Repo ablegen.

**Grenzen, ehrlich gesagt:** Wer euer entsperrtes Handy in der Hand hat, sieht, was die App zeigt. Eine 6-stellige PIN ist schwächer als Face ID/Fingerabdruck. Ohne Gerätesperre („nicht empfohlen“) liegt der Schlüssel offen auf dem Gerät. GitHub sieht, wann und wie viele verschlüsselte Dateien sich ändern, aber nicht, was drinsteht.

## Einrichtung (einmalig, ca. 10 Minuten)

### 1. Daten-Repo anlegen (erste Person)
GitHub → **New repository** → Name `zuhause-daten` → **Private** → „Add a README file“ anhaken → Create.

### 2. Zugangsschlüssel erstellen (erste Person)
GitHub → Profilbild → **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**

- Name: `Zuhause App`, Ablauf: 1 Jahr
- Repository access: **Only select repositories** → nur `zuhause-daten`
- Permissions → Repository permissions → **Contents: Read and write** (sonst nichts)
- Generieren und kopieren (beginnt mit `github_pat_`)

Den Schlüssel benutzen alle im Haushalt. Gebt ihn persönlich weiter oder über einen Passwort-Manager, **nicht per Messenger oder Mail.** Er erlaubt nur den Zugriff auf dieses eine Repo, und auch dort sind nur verschlüsselte Daten.

### 3. App öffnen und verbinden
**Weitere Handys per QR-Code:** Mehr → Haushalt & Einstellungen → „Handy verbinden“. Der erste Code öffnet nur die Web-Adresse der App. Der zweite wird in der installierten App gescannt und überträgt Repo, Zugangsschlüssel, Haushaltsschlüssel und Person. Danach muss das neue Handy nur noch seine eigene Sperre festlegen.

- Der zweite Code erscheint erst nach Face ID, PIN oder Haushalts-Passwort, wird nur auf dem Bildschirm gezeigt, nirgends gespeichert und nach zwei Minuten ausgeblendet. Die App nimmt ihn höchstens zehn Minuten lang an. **Wer ihn abfotografiert, hat trotzdem den Schlüssel.** Im Zweifel Zugangsschlüssel und Haushalts-Passwort ändern.
- Private Bereiche werden nicht übertragen.

Beim ersten Öffnen führt ein **Einrichtungs-Guide** durch alles. Er unterscheidet „Neuen Haushalt gründen“, „Einem Haushalt beitreten“ (Einladungslink) und „App neu installiert / neues Handy“.

- Link zur App öffnen (siehe unten), Daten-Repo (z. B. `deinname/zuhause-daten`) und Zugangsschlüssel eintragen und ein **Haushalts-Passwort** wählen (mindestens 14 Zeichen, oder „Sicheres Passwort vorschlagen“).
- Beim ersten Mal das Passwort wiederholen, damit wird der Haushalt angelegt. Danach Gerätesperre wählen und eintragen, wer im Haushalt wohnt (Erwachsene, Kinder, Tiere).
- Jede weitere Person öffnet denselben Link und gibt Repo, Schlüssel und dasselbe Passwort ein. Danach tippt sie auf „Wer bist du?“.

### 4. Auf den Home-Bildschirm
- **iPhone:** In Safari öffnen → Teilen-Symbol → „Zum Home-Bildschirm“.
- **Android:** In Chrome öffnen → Menü ⋮ → „App installieren“ bzw. „Zum Startbildschirm hinzufügen“.

Beim ersten Öffnen fragt die App nach dem Gerät (iPhone, Android oder Computer) und zeigt danach nur passende Anleitungen. Die Auswahl gilt nur für dieses Gerät und lässt sich unter Mehr → Meine App einrichten ändern. Gesundheitswerte kommen auf dem iPhone automatisch, auf Android trägt man sie von Hand ein.

App-Updates kommen automatisch: Was in diesem Repo landet, haben beide beim nächsten Öffnen.

## Euer Geld-Modell

- **Schlüssel:** Unter Mehr → Haushalt bekommt jede erwachsene Person einen Anteil (z. B. 50/50, 60/40 oder in der WG zu dritt). Danach werden gemeinsame Kosten aufgeteilt. Bei mehreren Personen schlägt die App die wenigsten nötigen Überweisungen vor.
- **Verträge**, die von einem Konto abgehen, aber beide betreffen (Miete, Strom, Hundeversicherung …), markiert ihr mit „automatisch in die Abrechnung buchen“. Die App bucht sie dann bei jeder Abbuchung, und der Kontostand zwischen euch gleicht aus, wer mehr Verträge trägt.
- **Ausgaben:** Wer zahlt, trägt ein. Aufgeteilt wird nach Schlüssel, für eine Person allein oder nach eigenem Prozentsatz.
- **Ausgleich:** Die App zeigt, wer wem wie viel schuldet. Ihr überweist und tragt den Ausgleich ein.
- **Rücklagen und Ziele:** Sparziele mit Beiträgen pro Person, die App zeigt, wer nach Schlüssel nachlegen müsste. Die optionale „gemeinsame Kasse“ ist für Geld, das ihr tatsächlich gemeinsam zurücklegt.
- **Virtuelle Kasse (für Haushalte ohne gemeinsames Konto):** Unter Geld → Kasse legt jede Person einen Monatsbeitrag fest (oder einen Gesamtbetrag, der nach Schlüssel aufgeteilt wird). Es fließt kein Geld. Gemeinsame Ausgaben gehen von der Kasse ab, egal wer sie bezahlt hat. Die App zeigt den Kassenstand, wer im Plus oder Minus ist und welcher Ausgleich nötig ist. Beiträge lassen sich ab einem Monat ändern, die Kasse lässt sich beenden, ohne dass sich alte Abrechnungen ändern.
- **Dein Abgleich:** Für jede Person zeigt die App, wie viel für Gemeinsames auf dem eigenen Konto liegen sollte: Kassengeld, das noch bei dir liegt, offene Überweisungen und gemeinsame Verträge, die diesen Monat noch von deinem Konto abgehen. Mit eingetragenem Kontostand (gern im privaten Bereich) zeigt sie auch, was davon frei ist.
- **Töpfe:** Monatsbudget für Essen, Freizeit usw. Bei „Rest mitnehmen“ spart der Topf an, z. B. für Urlaub.

## Smarte Einkaufsliste

Abgehakte Sachen merkt sich die App (verschlüsselt, wie alles). Daraus schlägt sie vor: was ihr regelmäßig kauft und wieder fällig ist, was ihr lange nicht mehr gekauft habt, was wahrscheinlich abgelaufen oder alle ist (Milch, Brot, Obst …) und was ihr um diese Zeit letztes Jahr gekauft habt. Gescannte Bons zählen mit. Ein Tipp setzt den Vorschlag auf die Liste, × blendet ihn 10 Tage aus.

## Sprache

Das Mikrofon oben (und in jedem Formular) nutzt die Spracherkennung des Handys bzw. Browsers – keine KI, kein eigener Server; die Befehle erkennt die App selbst. Beispiele: „12,50 Euro Supermarkt“, „Milch und Eier auf die Einkaufsliste“, „Gassi“, „Termin morgen 15 Uhr Zahnarzt“, „Nachricht: bin gleich da“, „Ich bin weg“. In einem Formular wird ins zuletzt angetippte Feld diktiert. Auf dem iPhone verarbeitet Apples Diktierfunktion die Sprache (je nach Gerät auf dem Gerät oder bei Apple). Ohne Unterstützung im Browser geht immer das Mikrofon der Tastatur.

## Kompass (nur für dich)

Mehr → Kompass. Braucht den privaten Bereich, rechnet nur auf dem Gerät und nur für die angemeldete Person. Eigene Angaben liegen verschlüsselt im privaten Bereich.

- **Überblick:** übrig pro Monat, tiefster Kontostand in 90 Tagen, Reichweite der Reserve, feste Kosten, Vermögen minus Schulden. Kein Gesamtscore, jede Zahl ist nachrechenbar. Dazu höchstens drei nächste Schritte aus festen Regeln.
- **Vorschau:** täglicher Kontoverlauf für 30 Tage, 90 Tage, 12 Monate aus Verträgen, Raten, Daueraufträgen, erkanntem Gehalt, geplanten größeren Beträgen und dem mittleren Monat (Median aus bis zu sechs vollen Monaten).
- **Was wäre wenn:** Einkommen fällt weg oder sinkt, Preise steigen, große Ausgabe, höhere Zinsen, neue feste Kosten.
- **Weniger arbeiten:** verbindet Geld, gewonnene Stunden und die gesetzliche Rente. Entgeltpunkte nach vorläufigem Durchschnittsentgelt und Beitragsbemessungsgrenze 2027, Rentenwert seit 1.7.2026 (Konstante `GRV`, einmal im Jahr anpassen). Eine Wirkung auf die Gesundheit wird nicht vorausberechnet.
- **Wie es dir geht:** freiwillige Monatsfrage (fünf Fragen, 1 bis 5, kein Gesamtwert), nur im privaten Bereich und nie Teil der KI-Freigabe. Die Startseite fragt höchstens an drei Tagen im Monat und hört nach zwei Monaten ohne Antwort auf. Jede Entscheidung merkt sich die Ausgangslage (Geld, Arbeitsstunden, Schlaf, Bewegung, freie Abende, Zufriedenheit) und zeigt später den Vergleich, ohne eine Ursache zu nennen.
- **Rechner:** gemeinsame Kosten nach drei Modellen teilen (Einkommen werden nicht gespeichert), Sondertilgung gegen Reserve, Anschaffung.
- **Abos:** erkennt gleichmäßige Zahlungen ohne Vertrag und Preiserhöhungen. **Entscheidungen:** festhalten, erwartete Wirkung messen, zum Termin prüfen.
- **Auffälliges:** letzte 28 Tage gegen die sechs Abschnitte davor (Median und mittlere Abweichung). Preisvergleich aus gescannten Bons.
- **Einkommen:** Regelmäßige Eingänge zählen mit Termin, schwankende als mittlerer Monat. Bleibt ein regelmäßiger Eingang aus, rechnet die App nicht mehr damit und sagt es. Gleicht ein Haushalt länger als 100 Tage nichts aus, zählt in der Vorschau, was wirklich vom eigenen Konto abgeht.
- **Grenzen:** Schätzung, keine Beratung. Keine Bankanbindung, keine Zufallssimulation. Verträge ohne ersten Termin werden auf den Monatsanfang verteilt.

## Meine Steuer (nur für dich)
Unter **Mehr → Meine Steuer** bereitet die App die private Einkommensteuererklärung vor. Alles liegt verschlüsselt im privaten Bereich.
- **Vorschläge:** Sie sucht in den eigenen Ausgaben nach Absetzbarem und zählt nur den eigenen Anteil. Ein „Nein“ merkt sie sich je Händler.
- **Schätzung:** Erstattung oder Nachzahlung mit Rechenweg, für 2025 und 2026 (`steuer.js`). Für spätere Jahre rechnet sie mit den letzten bekannten Werten und sagt das dazu.
- **Übersicht:** nach den Formularen von Mein ELSTER sortiert, mit Aufgaben und Fristen, zum Drucken oder als Mappe mit Belegen. Die Mappe ist nicht verschlüsselt.
- **Firmenanteil:** Im Firmenraum unter „Zahlen“ lässt sich der eigene Gewinnanteil übernehmen, nur auf demselben Gerät und erst nach Bestätigung.
- **Grenzen:** Kein Versand ans Finanzamt, kein Ersatz für Steuerberatung. Kapitalerträge, Vermietung, Ausland, Kinderfreibetrag und Riester sind in der Schätzung nicht enthalten.

## Wohnen (Energie und Wartung)

Mehr → Wohnen.

- **Energie:** Zähler für Strom, Gas, Fernwärme, Heizstrom und Wasser. Aus den Ständen entstehen Jahresverbrauch, Kosten, passender Abschlag und voraussichtliche Nachzahlung. Heizung wird nach Gradtagzahlen (VDI 2067) gewichtet, mit Warmwasser zu 20 % gleichmäßig, Strom nach dem Jahresgang des Standardlastprofils H0. Zählerwechsel und unplausible Stände werden erkannt. Echtes Wetter und Preisänderungen im Jahr kennt die App nicht. Kein CO₂-Wert.
- **Wartung:** Vorlagen für Wohnung und Haus, die zu normalen Pflichten werden.

## Wer macht was

Planen → Pflichten → „Genauer ansehen“. Letzte vier Wochen: erledigte Pflichten, geschätzte Dauer und wer daran denkt. Keine Punkte, keine Rangliste.

## Vorsorge (Alter, Notgroschen, Krankheit)

Unter Mehr → Vorsorge legt jede Person ihren **privaten** Vorsorge-Check an: Nettoeinkommen, Geburtsjahr, gesetzliche Rente laut Renteninformation, Betriebsrente, Riester/Rürup, Depot, Notgroschen und Versicherungen (Krankenversicherung, Berufsunfähigkeit, Haftpflicht, Risikoleben, Pflege). Die App prüft mit Faustregeln (alle Annahmen änderbar):

- **Notgroschen:** 3–6 Monatsausgaben griffbereit?
- **Ausgaben & Einkommen:** Passt der Lebensstil zum Netto? Die Ausgaben schätzt die App aus euren gemeinsamen Ausgaben, nicht gebuchten Verträgen und privaten Krediten – oder du trägst sie selbst ein.
- **Kredite:** Ratenlast im Verhältnis zum Einkommen.
- **Altersvorsorge:** erwartete Renten (abzüglich Steuer/KV) plus angespartes Vermögen (4-%-Entnahme) gegen dein Ziel, z. B. 80 % vom Netto – mit der Sparrate, die die Lücke schließen würde.
- **Vorsorge-Quote:** 10–15 % vom Netto.
- **Krankheit & Risiken:** Grundschutz vorhanden?
- **Aktualität:** veraltete Stände; alle 6 Monate erinnert die Startseite an den Check (nur dich).

Alles liegt im privaten Bereich. Mit dem Haushalt teilen lässt sich **nur die Ampel**, ohne Beträge; daraus macht die App Gesprächsanlässe. Keine Finanz- oder Versicherungsberatung – für Entscheidungen: Verbraucherzentrale, Rentenberatung der Deutschen Rentenversicherung, Schuldnerberatung.

## Arbeitskalender (optional, Microsoft 365)

Termine außerhalb eures Wohnorts (oder als „Abwesend“ markiert) aus euren Outlook-Kalendern werden automatisch als „nicht zuhause“ übernommen, und die Betreuungs-Warnung berücksichtigt sie.

> ⚠️ **Vorher mit der IT bzw. dem Arbeitgeber klären**, ob ihr euren Kalender veröffentlichen dürft. In vielen Firmen ist das verboten oder abgeschaltet.

1. Outlook im Web → Einstellungen → Kalender → **Freigegebene Kalender → Kalender veröffentlichen** → Kalender wählen, „Kann alle Details anzeigen“ (der Ort wird gebraucht) → Veröffentlichen → den **ICS-Link** kopieren.
2. Im Repo `zuhause-daten` die Dateien aus dem Ordner `datenrepo/github/` dieses Repos unter `.github/` ablegen (`.github/workflows/arbeitskalender.yml` und `.github/scripts/away.mjs`).
3. `zuhause-daten` → Settings → Secrets and variables → Actions:
   - **Secrets:** `ICS_1` … `ICS_6`, je ein Kalender-Link pro Person
   - In der App unter Mehr → Haushalt bei jeder Person die passende **Kalender-Nr.** wählen
   - **Variables:** `ARBEITSKALENDER` = `an`, `WOHNORT` = eure Stadt (Termine dort zählen nicht als „weg“)
4. Actions → „Arbeitskalender“ → Run workflow. Danach läuft der Job alle 30 Minuten (5–21 Uhr UTC).

Der Job sieht die Termine beim Abholen kurz im Klartext auf einem GitHub-Server. Er speichert nur Zeit und Ort, verschlüsselt mit dem öffentlichen Schlüssel der App (RSA-OAEP + AES-GCM). Lesen kann das nur die App.

## Offline & Hintergrund

- **Ohne Internet funktioniert alles.** Die App selbst, eure Daten und die Belegerkennung liegen (verschlüsselt) auf dem Handy. Neue Einträge, Fotos und Bons werden lokal verschlüsselt zwischengespeichert und automatisch übertragen, sobald wieder Netz da ist. Oben steht dann „… wartet auf Übertragung“.
- **Im Hintergrund aktualisieren:** Unter Android (Chrome, als App installiert) holt die App ab und zu selbst neue Daten, wie oft entscheidet das System. Das geht nur ohne Gerätesperre, denn mit Sperre liegt der Schlüssel absichtlich nirgends offen. Auf dem iPhone erlaubt Apple Web-Apps keine Hintergrund-Aktualisierung. Dort gleicht die App sofort beim Öffnen ab.

## Abgleich zwischen den Geräten

- Jedes Gerät arbeitet mit einer eigenen verschlüsselten Kopie, auch ohne Internet, und gleicht später ab.
- **Gleichzeitige Änderungen** werden gegen die letzte gemeinsame Fassung zusammengeführt, Feld für Feld. Nur wenn zwei dasselbe Feld ändern, gewinnt die spätere Änderung. Zusammengehörige Felder (etwa Betrag und Anteile) werden nie gemischt.
- Ein Gerät, das Monate aus war, bringt Gelöschtes nicht zurück.
- **Zugangsschlüssel erneuern:** neuen Schlüssel bei GitHub anlegen und auf einem Gerät eintragen, solange der alte noch gilt. Er geht verschlüsselt an die anderen Geräte. Ist er schon abgelaufen, reicht eine neue Einladung; Daten auf dem Gerät bleiben erhalten.

## Karte für Windsurf-Orte

Unter Hobbys → Orte → „Karte und Wind“ schiebt man den Startplatz unter das Kreuz und tippt am Ring an, aus welcher Richtung der Wind gut ist und wann nicht gestartet wird. Sobald eine Richtung als gut markiert ist, schlägt die App nur noch diese vor. Karten: basemap.de (© BKG, CC BY 4.0) in Deutschland, sonst OpenStreetMap. Sie werden erst nach dem Einschalten geladen und nicht für offline gespeichert. Der Anbieter sieht IP-Adresse und Kartenausschnitt.

## Rettung: Passwort, Schlüssel oder Handy weg

- **Zugangsschlüssel** (`github_pat_…`) verloren: kein Datenverlust, bei GitHub einen neuen erstellen.
- **Raum-Passwort** vergessen: Auf einem noch verbundenen Gerät ein neues festlegen, das alte wird dafür nicht gebraucht.
- **Notfallblatt:** Mehr → Haushalt & Einstellungen → Rettung. Ein Blatt mit zufälligem Code (130 Bit) und QR-Code. Unter `r/` liegt der Raumschlüssel, verschlüsselt mit diesem Code. Man braucht Blatt und Zugriff auf das Daten-Repo. Zugangsschlüssel und Passwort stehen nicht darauf. Auf Wunsch rettet es auch den eigenen Bereich.
- Als gesichert gilt es erst, wenn die letzten vier Zeichen vom Blatt eingegeben wurden. Zweimal im Jahr fragt die App nach.
- Ein neues Raum-Passwort macht alle Blätter ungültig. Einzelne Blätter lassen sich ebenfalls ungültig machen. Wer vorher eine Kopie des Daten-Repos gezogen hat, kann den damaligen Stand mit einem alten Blatt weiter lesen.
- Sind Passwort, Blatt und alle verbundenen Geräte weg, sind die Daten verloren.

## Verschiedene Haushalte

Allein, zu zweit, alleinerziehend, mit mehreren Kindern oder als WG: Beim Einrichten wählt man aus, wer hier wohnt. Wohnt nur eine erwachsene Person im Haushalt, fallen Ausgleich, gemeinsame Kasse und Aufteilung weg. Zieht jemand ein, sind sie wieder da. Offene Beträge mit ausgezogenen Personen bleiben sichtbar.

**Wohnt woanders, wird unterstützt:** etwa erwachsene Kinder oder Großeltern. Unter Mehr → Haushalt anlegen, dann bei Ausgaben und Daueraufträgen unter „Für wen?“ auswählen. Geld → Analyse zeigt die Summe je Person für Monat und Jahr. Diese Personen bekommen keinen Zugang.

## @ in Listen
In Checklisten und auf der Einkaufsliste lassen sich mit **@** Menschen, Tiere, deren Futter, Fahrzeuge, Anschaffungen und freie Gegenstände erwähnen. Erwähnte Personen bekommen eine verschlüsselte Meldung, bei Aufgaben ist die Person gleich eingetragen. Private Listen melden nichts. Antippen einer Erwähnung zeigt alles Offene dazu, Antippen eines Eintrags ändert ihn.

## Listen zur Uhrzeit oder am Ort
Liste öffnen → **⏰ Uhrzeit oder Ort**.
- **Uhrzeit:** Der stündliche Job schickt den Push in der Stunde davor. Auf die Minute meldet sich das Handy selbst, am iPhone über Scriptable, sonst über einen Kalendereintrag.
- **Ort:** Eine Web-App bekommt im Hintergrund keinen Standort. Auf dem iPhone löst deshalb eine Kurzbefehle-Automation (Ankunft, Verlassen, CarPlay oder Bluetooth) das Scriptable-Skript aus. Es legt nur einen Code in `push/go/` ab, der Job verschickt dann die verschlüsselten Meldungen aus `push/ort/`. Der Standort wird nirgends gespeichert oder übertragen.
- **Offene App:** Auf Wunsch sieht die App nach, ob du an einem eurer Orte bist, solange sie sichtbar auf dem Bildschirm ist (alle paar Minuten). Das bleibt auf dem Gerät. Auf Android ist das der einzige Weg am Ort; Pushs, die ein iPhone im Haushalt auslöst, kommen dort trotzdem an.
- **Ort wählen:** Stadt oder Stadtteil suchen, dann die Karte schieben, bis das Kreuz auf dem Ort liegt. Die Suche (Open-Meteo) sieht nur das Suchwort, der Kartenanbieter nur den Ausschnitt, und die Karte lädt erst nach Zustimmung.

## Hilfe in der App

- In den ersten zehn Nutzungen steht auf jeder Seite ein **„i“**. Danach: Mehr → Hilfe und Fragen, dort lässt es sich auch dauerhaft einschalten. In der einfachen Ansicht bleibt es immer.
- Die Antworten stecken in der App, passen zur Seite und funktionieren ohne Internet. Es wird keine KI und kein Dienst gefragt.
- **Fragen und Tipps** gehen an eine Person im Raum (einstellbar) und liegen verschlüsselt im Daten-Repo. Alle im Raum können sie lesen. Alternativ lässt sich eine Frage über WhatsApp, Signal oder Mail teilen.

## Eigenes Notizprogramm (freiwillig)

Wer Obsidian nutzt, kann Eigenes dorthin übergeben: Entscheidungen, Vorhaben, Checklisten, Rezepte, freie Gedanken und aus dem eigenen Haushalt auch Monatsübersichten, Verträge, Finanzen und Gesundheitsakte. Aus Familien- und Firmenräumen werden nur Beschlüsse und Notizen vorgeschlagen, ohne Namen und Belege. Die Funktion ist überall ausgeblendet und wird je Gerät verbunden: in der Hilfe „Notizprogramm“ eintippen. Die Übergabe geht über einen `obsidian://`-Link an die App auf demselben Gerät, ohne Netzzugriff und ohne Schlüssel. Jede Notiz wird vorher angezeigt. Zugangsschlüssel werden gesperrt, bei Kontonummern, Namen aus dem Raum und eigenen Warnwörtern wird nachgefragt. In Familien- und Firmenräumen sind Kontonummern gesperrt und auch Beträge lösen eine Nachfrage aus. In Obsidian gilt der Schutz dieser App nicht mehr.

Wer in Obsidian die Erweiterung „Mein Dashboard“ nutzt, kann in den Einstellungen dazu einen Knopf „Dashboard öffnen“ einschalten. Er ist nur ein Link auf dasselbe Gerät, Inhalte kommen von dort nicht zurück.

**Automatisch übertragen** (Computer, Chrome oder Edge): Auf Wunsch schreibt die App Eigenes aus dem eigenen Haushalt als Notizen in einen selbst gewählten Ordner, solange sie dort offen und entsperrt ist. Ohne Netz, ohne gespeichertes Passwort. Einträge mit Namen, Kontonummern oder Warnwörtern warten auf ein Ja. Geld, Verträge, Gesundheit und Einträge aus dem privaten Bereich nur, wenn man sie einschaltet. Die App löscht dort nichts, überschreibt nichts, was in Obsidian geändert wurde, und legt Weggeräumtes nicht neu an. Im Dateikopf steht `upload: nein`. Die Notizen sind dort nicht verschlüsselt.

## Orte in Organic Maps

Auf der Seite mit „Unsere Orte“ lassen sich alle Orte als KML-Datei an Organic Maps übergeben. Dort bleiben sie als Liste gespeichert und stehen auch ohne Netz auf der Karte. Übergeben werden Name, Adresse, Lage, Treffpunkt und Uhrzeit, keine Telefonnummern. Das geht nur auf Knopfdruck, je Gerät einmal, und die App erinnert, wenn sich Orte geändert haben. In Organic Maps gilt der Schutz dieser App nicht mehr.

## Kontoauszüge

- Umsätze werden einzeln mit dem verglichen, was schon da ist: erst dieselbe Zeile, dann gleicher Betrag bis drei Tage daneben. Ein Eintrag kann nur einen Umsatz erklären, zwei gleiche Käufe am selben Tag bleiben also zwei.
- **Neu anfangen** (Mehr → Import-Verlauf & Doppelte): löscht die eigenen hochgeladenen Umsätze gesammelt, auf Wunsch auch gelernte Zuordnungen. Eine mit dem privaten Schlüssel verschlüsselte Sicherung bleibt 30 Tage auf diesem Gerät.

## Töpfe und Herkunft

Geld → Töpfe → Topf antippen zeigt alle Zahlungen des Monats. Jede Zahlung trägt ihre Herkunft (Splitwise, Kontoauszug, Apple Pay, Bon, automatisch, von Hand), lässt sich danach filtern und direkt in einen anderen Topf legen. „Ohne Topf“ hat dieselbe Ansicht.

## Chat

- Reaktionen, Antworten mit Bezug, Anheften (bis zu drei), Suche, Fotos, Sprachnachrichten (bis drei Minuten) und Abstimmungen. Alles liegt verschlüsselt im Daten-Repo, auch die Aufnahmen.
- **Aus Nachrichten werden Einträge:** Erkennt die App einen Einkauf, Termin, eine Aufgabe oder Auslage, schlägt sie es unter der Nachricht vor. Eingetragen wird erst nach dem Antippen. Die Erkennung läuft als feste Regeln auf dem Gerät, ohne KI und ohne Dienst. Der Eintrag zeigt im Chat immer den aktuellen Stand.
- **Wichtig:** Nur bei diesen Nachrichten sehen alle, wer „Verstanden“ getippt hat. Sonst gibt es bewusst keine Lesebestätigung.
- Der Chat „Alle“ gehört allen im Raum.
- **Eigene Unterhaltungen** (Familienraum und selbst angelegte Räume): Oben im Chat auf „＋ Eigene“, Personen auswählen. Jede Unterhaltung hat einen eigenen zufälligen Schlüssel und eine eigene Datei. Jedes Gerät erzeugt ein Schlüsselpaar (ECDH P-256, nicht auslesbar), der Unterhaltungsschlüssel wird für jedes beteiligte Gerät einzeln verpackt. Die anderen im Raum können Texte, Fotos und Sprachnachrichten daraus nicht öffnen.
- **Weitere Geräte** einer Person bekommen erst Zugang, wenn ein schon berechtigtes Gerät sie nach Vergleich der Prüfzahl freigibt. Das allererste Gerät einer Person gilt ohne Prüfung. Hat niemand mehr ein berechtigtes Gerät, ist der Verlauf verloren.
- **Grenzen:** Im Daten-Repo ist erkennbar, dass es eine Unterhaltung gibt, wer beteiligt ist und wann geschrieben wurde. Wer später dazukommt, kann alles Bisherige lesen. Wer geht, kennt den alten Schlüssel; für Vertrauliches danach eine neue Unterhaltung beginnen.
- Gelöschte Nachrichten verschwinden aus der App, ältere verschlüsselte Fassungen bleiben im Verlauf des Daten-Repos.

## Räume

Jeder Raum hat ein eigenes privates Daten-Repo, ein eigenes Passwort und eigene Mitglieder. Unter **Räume → Neuer Raum** stehen Vorlagen bereit (Zuhause, Familie, Firma, WG, Verein, Reise und weitere) oder man stellt sich die Werkzeuge selbst zusammen.

- **Wechseln:** oben auf den Raumnamen tippen. Die App öffnet die Stelle, an der man zuletzt war.
- **Entsperren:** Ein Raum, der seit dem Öffnen der App schon entsperrt wurde, fragt beim Wechsel nicht noch einmal. Dafür liegt ein zufälliger Sitzungsschlüssel im Kurzzeitspeicher des Tabs. Neuladen, Schließen oder längere Zeit im Hintergrund beenden das. Auf Wunsch öffnet einmal Entsperren alle eigenen Räume. Räume ohne Gerätesperre nehmen daran nicht teil.

## Firmenraum (freiwillig)

Für Firmen mit mehreren Beteiligten. Alle im Raum sehen alles und haben die gleichen Rechte. Der Rechenkern steht in `firma.js`.

- **Einlesen:** viele Dateien auf einmal, auch als ZIP: PDF, Fotos, E-Rechnungen (UBL, CII, ZUGFeRD), Kontoauszüge (CSV, CAMT, MT940, PDF), Bescheide. Alles wird auf dem Gerät gelesen und danach verschlüsselt gespeichert, jeweils bis zu 15 Dateien in einem Paket.
- **Nicht raten:** Ein Betrag gilt nur als sicher, wenn Netto, Steuer und Brutto zusammenpassen und bei Fotos zwei Lesungen übereinstimmen. Ein PDF-Auszug wird nur übernommen, wenn Anfangsstand plus Umsätze den Endstand ergibt. Alles andere wird gefragt.
- **Zahlen:** EÜR nach Zufluss, Kennzahlen für die Umsatzsteuer-Voranmeldung, Abschreibungen, Einlagen und Entnahmen je Person, Journal mit Konten nach SKR03 oder SKR04, Gewinn- und Verlustrechnung und Bilanz als Entwurf.
- **Änderungen zum Stichtag:** Name, Rechtsform, Kleinunternehmer, Ist oder Soll, Voranmeldung, EÜR oder Bilanz, Steuernummer und Anteile gelten ab einem gewählten Tag, frühere Jahre bleiben unverändert. Beim Wechsel zwischen Ist und Soll entscheidet der Tag der Leistung, damit nichts doppelt oder gar nicht versteuert wird (§ 20 Satz 3 UStG). Rund um den Jahreswechsel fragt die Startseite einmal nach.
- **Übergang EÜR und Bilanz:** Vorräte, offene Rechnungen, Umsatzsteuer, Abgrenzung, Rückstellungen und Zahlungen rund um den Jahreswechsel werden einmal ausgeglichen (R 4.6 EStR), ein Übergangsgewinn lässt sich auf zwei oder drei Jahre verteilen.
- **Vorsteuer-Berichtigung (§ 15a UStG):** beim Wechsel zwischen Kleinunternehmer und Regelbesteuerung monatsgenau über fünf Jahre (Gebäude zehn), mit den Grenzen aus § 44 UStDV. Die voraussichtliche Summe steht schon vor dem Speichern da. Einzelstücke im Lager trägt man selbst ein. Andere Nutzungsänderungen, etwa private Nutzung, rechnet die App nicht.
- **Abschreibung:** sofort, Sammelposten, gleichmäßig, fallend (§ 7 Abs. 2 EStG), Elektrofahrzeuge (§ 7 Abs. 2a EStG), Sonderabschreibung im ersten Jahr (§ 7g Abs. 5 EStG) und Abgang. Mit Vorschlag aus der AfA-Tabelle, Vorschau aller Jahre und Rechner für geplante Käufe. Je nach Branche (Code der Wirtschaftszweige, bis zu zwei) kommen die Werte aus den Branchentabellen Gartenbau, Landwirtschaft und Gastgewerbe.
- **Geplante Käufe (§ 7g Abs. 1 bis 4 EStG):** bis zur Hälfte vorab abziehen, beim Kauf verrechnen, nach drei Jahren wird der Rest im Abzugsjahr gestrichen und gemeldet.
- **Steuer schuldet der Empfänger:** Rechnungen nach § 13b UStG und Warenkäufe aus der EU mit Kennzahlen 46, 47, 84, 85, 89, 93, 61 und 67, auch bei Kleinunternehmern (dann ohne Vorsteuer).
- **Gewerbesteuer (Schätzung):** aus dem steuerlichen Gewinn mit Hinzurechnungen, Verlustvortrag, Freibetrag, 3,5 % und dem eingetragenen Hebesatz (mindestens 200 %, ab 2027 280 %), dazu die höchstmögliche Anrechnung auf die Einkommensteuer. Sondervergütungen an Beteiligte trägt man selbst nach. Vorauszahlungen stehen bei den Fristen.
- **Kredite:** Raten werden beim Einlesen in Tilgung und Zinsen geteilt, monatsgenau aus Restschuld und Zinssatz.
- **Privat entnommen:** Waren und private Nutzung als Einnahme mit Umsatzsteuer.
- **Voranmeldung:** monatlich, je Quartal oder nur Jahreserklärung, bei der Einrichtung gewählt und je Kalenderjahr änderbar, mit Hinweis nach der Vorjahressteuer.
- **Fristen:** Voranmeldung (auch mit Dauerfristverlängerung), Jahreserklärungen, Inventur, geplante Käufe. Verschoben auf den nächsten Werktag nach den bundesweiten Feiertagen, regionale sind nicht berücksichtigt.
- **Abgleich:** berechnete Umsatzsteuer gegen die Zahlungen ans Finanzamt.
- **DATEV-Datei:** Buchungsstapel (EXTF 700, Version 13) mit Bruttobuchungen und Steuerschlüsseln. Gegen das eigene Journal gerechnet, aber nicht mit DATEV selbst geprüft.
- **Planung:** Liquidität für zwölf Monate mit Szenarien, Unternehmensplan mit Soll-Ist-Vergleich und Gewinnschwelle.
- **Festschreiben:** sperrt ein Geschäftsjahr und bildet einen Prüfwert (SHA-256) über alle Einträge. Danach gibt es nur Gegenbuchungen. Änderungen an der App vorbei werden nicht verhindert, aber erkannt.
- **Übergabe aus dem Haushalt:** nur ausgewählte Einträge, nur auf demselben Gerät, erst nach Bestätigung im Firmenraum sichtbar.
- **Grenzen:** keine geprüfte Buchhaltungssoftware, keine Übertragung an ELSTER, keine E-Bilanz, kein Kassenbuch, kein Ersatz für Steuerberatung.

## Doppelte Sicherung

Unter **Mehr → Doppelte Sicherung** in jedem Raum. Kopiert werden immer nur die schon verschlüsselten Dateien.

- **Zweitspeicher:** ein zweites privates Repo, am besten im Konto einer anderen Person. Die App gleicht einmal am Tag ab und löscht dort nie etwas. Fällt der Hauptspeicher aus, verbindet man sich mit dem Zweitspeicher und dem bisherigen Raum-Passwort.
- **Sicherungsdatei:** ZIP zum Selbstaufbewahren, vollständig oder nur Neues, mit Lesbarkeitsprüfung und Wiederherstellung in ein leeres Repo.

## Familienraum (freiwillig)

**Einkaufs- und Checklisten** hat auch der Familienraum: unter Planen, auf der Startseite und im Plus-Menü. Eine Hauptliste für alle, dazu eigene Listen, etwa für ein Fest oder zum Mitbringen.

Mehr → Familienraum. Ein eigener Raum für alle, die nicht im selben Haushalt leben: Geschwister, Eltern, Kinder, Wahlfamilie. Er hat ein **eigenes privates Daten-Repo, ein eigenes Passwort und eigene Mitglieder.** Nichts wandert von selbst zwischen Haushalt und Familienraum. Mehrere Räume sind möglich, zum Beispiel einer nur unter Geschwistern.

- **Einrichten:** Eine Person legt ein zweites privates Repo an (z. B. `familie-daten`) und einen Zugangsschlüssel nur dafür. Alle anderen treten per QR-Code bei und brauchen kein GitHub-Konto. Wer die App noch nicht hat, bekommt den Familienraum direkt als ersten Raum und kann später unter Mehr → Eigener Haushalt einen eigenen Haushalt dazunehmen (eigenes GitHub-Konto, eigenes Passwort, eigene Datenbank auf dem Gerät).
- **Einladen aus der Ferne:** Familie → „Handy verbinden“ → Person → „ist weit weg“. Die App erzeugt einen Link, in dem der Zugang mit einem zwölfstelligen Zufallscode verschlüsselt ist (Argon2id, AES-256-GCM). Der Link geht per Messenger, **der Code nur am Telefon.** Der Zugang steht hinter dem `#` der Adresse, das kein Server zu sehen bekommt. Die App nimmt die Einladung drei Tage lang an. Diese Frist prüft nur die App: Wer Link und Code besitzt, hat den Schlüssel.
- **Einfache Ansicht:** große Schrift, nur das Wichtigste, Personen direkt anrufen. Wird beim Beitreten angeboten und gilt nur auf dem jeweiligen Gerät.
- **Anlässe statt Familienbild:** Beim Gründen wählt ihr, was euch beschäftigt. Danach richten sich die Bereiche: Entscheiden, Unterstützen, Zwei Zuhause, Haus und Besitz, Geben und Leihen, Gemeinsame Kosten, Familienbuch.
- **Entscheiden:** vier Regeln (alle einverstanden, Mehrheit nach Personen, nach Familienzweigen, nach Anteilen), Auswahl und Terminsuche. Antworten der anderen erscheinen erst nach der eigenen. Für Menschen ohne App kann jemand eintragen, der Name steht dabei. Das Ergebnis gilt erst, wenn es jemand festhält. Protokoll als PDF.
- **Unterstützen:** feste Aufgaben, wöchentlich wechselnd oder offen. Ist jemand laut Kalender weg, wird die Aufgabe frei.
- **Zwei Zuhause:** vier Wechselmuster. Ein Tausch gilt erst nach Zusage der anderen Seite.
- **Haus und Besitz:** Anteile, Vorhaben, daraus berechnete Rücklage, Belegung. **Geben und Leihen:** Darlehen, Einlagen, Schenkungen, Zeit, von beiden Seiten bestätigt.
- **Grenzen:** Alle im Raum können alles lesen (außer eigenen Unterhaltungen anderer) und technisch auch ändern. Wer ausscheidet, behält, was schon auf dem Handy liegt; Zugangsschlüssel und Passwort danach erneuern. Benachrichtigungen schaltet man in jedem Raum einzeln ein. Was man aus anderen Apps teilt, geht in den Hauptraum, wählbar unter Räume. Der Notfallmodus bleibt in dem Raum, in dem er eingerichtet wurde. Eine KI-Freigabe gibt es im Familienraum nicht. Vereinbarungen ersetzen keine vorgeschriebene Form (Notar, Satzung, Testament).

## Notfall-Dokumente

Dokumente mit „📌 Notfall-Dokument“ erscheinen in der Notfall-Ansicht (Plus-Knopf → 🆘 oder Mehr → Notfall), zusammen mit euren Notfall-Infos. **Alle Dokumente und Tierdokumente werden automatisch verschlüsselt auf jedem Handy gespeichert** und sind auch ohne Internet da.

## Auszug & Trennung

Mehr → Haushalt → „Jemand zieht aus / Trennung“ führt Schritt für Schritt durch:

1. **Offene Beträge** ausgleichen. Sie bleiben stehen, bis sie bezahlt sind.
2. **Laufendes neu verteilen:** Verträge, Kredite, Daueraufträge, Konten, Fahrzeuge und Pflichten übernimmt jemand anderes, sie enden, oder die Person nimmt sie mit.
3. **Rücklagen und gemeinsame Dinge:** Anteile nach Beiträgen zur Orientierung.
4. **Tiere:** Wer behält sie?
5. **Abschluss:** Die Person zählt ab dann nicht mehr bei neuen Kosten. Alte Einträge bleiben unverändert, denn jede Ausgabe merkt sich ihren Schlüssel. Optional entsteht ein **Mitnahme-Paket** (Verträge, Dokumente mit Dateien, Tiere), das die Person in ihrem neuen Haushalt importiert.
6. **Zugang beenden:** neuen GitHub-Zugangsschlüssel erstellen, den alten löschen und das Haushalts-Passwort ändern. Was schon auf dem Handy der Person liegt, kann niemand aus der Ferne löschen.

Auch das Gegenteil geht: Neue Personen fügt ihr unter Haushalt hinzu und ladet sie über „Die anderen einladen“ ein.

## Daten importieren (Mehr → Daten importieren)

Alles wird nur auf dem Handy gelesen. Die Datei selbst wird nicht gespeichert, nur die Einträge, die ihr übernehmt.

- **Kontoauszug:** Im Online-Banking die Umsätze als **CSV** exportieren (bei der Sparkasse z. B. „CSV-CAMT“) oder als **CAMT-XML**. Die App schlägt vor, was gemeinsam ist (Supermarkt, Drogerie, Tierbedarf, erkannte Verträge), erkennt schon erfasste Ausgaben und lernt pro Empfänger mit. Private Umsätze nicht anhaken, dann werden sie auch nicht gespeichert. PDF-Auszüge gehen nicht, die meisten Banken bieten aber CSV an.
- **Splitwise:** In der Gruppe → Einstellungen → „Export as spreadsheet“. In der App zuordnen, wer wer ist. Übernommen werden alle Ausgaben mit exakt gleichem Saldo, oder wahlweise nur der offene Saldo.
- **Goodbudget:** Im Browser bei den Transaktionen „Export CSV“. Umschläge werden zu Töpfen.
- **TimeTree:** Es gibt keinen offiziellen Export. Möglich sind das Community-Tool [timetree-exporter](https://github.com/eoleedi/TimeTree-Exporter), das am Computer eine .ics-Datei erzeugt (dafür meldet ihr euch dort mit den TimeTree-Zugangsdaten an), oder ihr übertragt die paar kommenden Termine von Hand. Die .ics-Datei lässt sich danach importieren.

Doppelt importieren ist ausgeschlossen, die App erkennt bereits übernommene Einträge.

## Geschäfte & Selbstständigkeit

Unter Mehr → Haushalt das Modul „Geschäfte“ einschalten und beliebig viele Geschäfte anlegen (Laden, Praxis, Verein, Vermietung …). Ein Geschäft kann gemeinsam oder 🔒 privat sein – private Geschäfte und ihre Umsätze sieht nur, wer sie angelegt hat.

- Beim Kontoauszug erkennt die App Umsätze am Namen des Geschäfts oder an eigenen Stichwörtern. Sonst bei einer Zeile „🏢 Geschäft“ tippen.
- Geschäftsumsätze laufen nicht in die Haushaltsabrechnung, nicht in die Töpfe und nicht in „Mein Bereich“.
- **Anteilige Kosten:** Bei einer Zahlung (Topf → Zahlung → „🏢 Anteil Geschäft“) oder im Geschäft unter „Anteilige Kosten“ einen Prozentsatz festlegen, z. B. 50 % vom Handy oder 100 % der eigenen Hälfte vom Internet. Regeln gelten über den Namen, wahlweise nur für einen bestimmten Betrag oder ab einem Datum, und wirken auch rückwirkend. Der Ausgleich im Haushalt ändert sich dadurch nicht. Zuordnungen zu einem privaten Geschäft liegen im privaten Bereich.
- **Kredite & Rückzahlungen einer Firma:** Pro Monat festlegen, wer die Rate zahlt (du privat, jemand anderes oder die Firma). Raten von deinem Konto erkennt die App im Kontoauszug an Name und Betrag. In „Mein Bereich“ zählen sie als „Für deine Firmen gezahlt“, bei der Firma steht, was du insgesamt vorgestreckt hast.
- **Zinsen und Tilgung** werden getrennt: berechnet aus Restschuld und Zinssatz oder pro Jahr laut Bescheinigung der Bank eingetragen. Nur Zinsen zählen zum Ergebnis.
- **EÜR & Export:** Jahresübersicht als PDF oder CSV, dazu alle Buchungen. Arbeitshilfe für die Steuerberatung, keine fertige Anlage EÜR und keine Bilanz.
- Pro Geschäft: Ergebnis im Monat und im Jahr, Kategorien, offene Auslagen und ein CSV-Export (z. B. für die Steuerberatung).

Beim Import werden Unterkonten (Pockets, Spaces, Tagesgeld) und Umbuchungen aufs eigene Konto als „interne Umbuchung“ erkannt und nicht als Ausgabe gezählt. Die Kategorie-Spalte der Bank hilft beim Einsortieren in die Töpfe.

## Listen

Unter Planen → Listen: **Checklisten** (z. B. „Vor dem Urlaub“) mit Datum, wer was macht und Erinnerung am Vorabend und am Morgen. Nach dem Abhaken lässt sich eine Liste für nächstes Mal aufheben. **Einkaufslisten für später** (z. B. „Nach dem Urlaub“) stehen im Einkauf-Tab neben der normalen Liste – mit einem Tag, ab dem eingekauft wird, und einem Knopf, der alles in die Einkaufsliste übernimmt. Mehrere Einträge auf einmal: einen pro Zeile einfügen.

## Ziele

Planen → Ziele. Nach dem Anlegen schlägt die App passende Schritte vor (nach Stichworten, ohne Internet) und verteilt sie bis zum Zieldatum. Der Fortschritt ergibt sich aus den abgehakten Meilensteinen, bei Sparzielen aus dem Betrag. Termine lassen sich mit Ziel und Schritt verknüpfen, freie Zeiten schlägt die App aus eurem Kalender vor. Fällige Schritte erscheinen unter „Fristen“, in der Kalenderdatei und in der Morgen-Erinnerung.

## Gesundheit

Mehr → Gesundheit. Zwei getrennte Bereiche:

- **Ich:** Schlaf, Erholung, Bewegung und Vorsorge-Termine. Liegt nur im privaten Bereich (eigener Schlüssel). Ausgewertet wird auf dem Gerät, immer im Vergleich mit dem eigenen Normalwert der letzten 28 Tage (ab 7 Tagen). Erholung = HRV 45 %, Ruhepuls 30 %, Schlaf 25 %. Keine Diagnose, bewusst ohne Gewicht und Kalorien.
- **Zusammen:** gemeinsame Aktivitäten mit Wochenziel, ohne Rangliste. Aus den privaten Werten wird nur geteilt, was man einzeln antippt (Art, Tag, Dauer).

**Nachfrage nach Bewegung:** Der Kurzbefehl überträgt nur Tageswerte, einzelne Trainings kommen nur mit dem Health-Export. Liegen Schritte oder Trainingsminuten deutlich über dem eigenen Mittel, fragt die App (nur diese Person) auf der Startseite und unter „Zusammen“, was es war. Kommt dasselbe Training später per Export, wird es nicht noch einmal vorgeschlagen.

**Krank:** Infekte lassen sich mit Beginn, Ende, Temperatur und Beschwerden je Tag eintragen. Kranke Tage und die Zeit kurz davor und danach zählen nicht zu den Normalwerten. Die App vergleicht die Werte davor und währenddessen, zeigt, ab wann sie wieder normal sind, setzt Bewegungsziele aus und lässt das Training pausieren, danach folgt ein leichter Wiedereinstieg. Die Pausen sind vorsichtig gewählt und ersetzen keinen ärztlichen Rat.

**Automatisch von der Watch (iPhone):** Ein Kurzbefehl liest Health, die App [Scriptable](https://scriptable.app) verschlüsselt den Text auf dem iPhone und legt ihn als eine Datei `w/….bin` ins Daten-Repo (`watch.scriptable.js`, enthält TweetNaCl). Verschlüsselt wird mit dem öffentlichen Schlüssel der Person (X25519, XSalsa20-Poly1305, pro Paket ein neues Schlüsselpaar), der geheime Schlüssel liegt nur im privaten Bereich. Das Skript enthält keine Zugangsdaten: „Verbinden“ übergibt Repo-Name und Zugangsschlüssel an Scriptable, dort liegen sie im iOS-Schlüsselbund. Scriptable selbst bekommt die Werte zu sehen. Wird der Zugangsschlüssel erneuert, einmal neu verbinden.

**Bargeld und Barkasse:** Abheben, Einzahlen und Zählen verschieben nur Geld und zählen nicht als Ausgabe. Mein Bargeld ist immer privat. Jede Firma hat eine eigene Barkasse. Sie ist eine Übersicht und ersetzt kein vorgeschriebenes Kassenbuch.

**Akte (nur im privaten Bereich):** Medikamente, Laborwerte, Befunde sowie EKG-Ergebnisse und Hinweise der Uhr, alles von Hand eingetragen. Anhänge werden mit dem privaten Schlüssel verschlüsselt. Laborwerte vergleicht die App nur mit dem Bereich, den man aus dem eigenen Bericht einträgt. Verläufe gibt es über 4 Wochen (Tageswerte) sowie 3 und 12 Monate (Wochenschnitte), jeweils mit der Angabe „gemessen“ oder „geschätzt“. Der Bericht für die Praxis und die CSV-Datei sind außerhalb der App nicht verschlüsselt.

**Ans Einnehmen erinnern (freiwillig, nur im privaten Bereich):** Je Medikament Uhrzeiten und Wochentage, ein Schalter für alles. Genau zur Uhrzeit meldet sich nur das Gerät selbst: am iPhone über Scriptable (`&med=`, Mitteilungen liegen lokal), sonst über eine Kalenderdatei mit Alarm. Namen stehen nur auf Wunsch in der Mitteilung. Der stündliche Benachrichtigungs-Job schickt höchstens einen neutralen Hinweis und ist nur Reserve. Fällige Einnahmen stehen auf der Startseite und lassen sich abhaken.

**Gemeinsame Veränderungen:** Unter „Was auffällt“ vergleicht die App Ruhepuls, HRV, Atemfrequenz, Schlaf und Schritte: Median der letzten 7 Tage gegen die 28 Tage davor, Streuung über MAD, Meldung erst ab einer Mindeständerung. Die Grenzen sind ein eigener Vorschlag und nicht klinisch geprüft. Eine Ursache nennt die App nicht.

**Mein Training (freiwillig, nur im privaten Bereich):** Die App schlägt nur Einheiten vor, die man selbst einträgt, bei gewählter Erkrankung nur mit Vorgaben aus Praxis oder Reha. Vor jedem Vorschlag fragt sie nach Beschwerden. Beschwerden, Warnzeichen der Begleitung und abgelaufene Vorgaben sperren den Vorschlag, gute Uhrenwerte heben das nie auf. Sie berechnet keine Pulszonen und steigert nie von selbst. Einheiten mit Dauer, Borg-Wert (6 bis 20) und Beschwerden stehen im Bericht für die Praxis.

**Geräte:** Beim Einrichten oder später unter Gesundheit → Meine Geräte wählt man Uhr, Waage, Blutdruckmessgerät usw. Die Liste liegt nur auf diesem Gerät.

**Begleitung bei Erkrankungen (freiwillig, nur im privaten Bereich):** Asthma, Bluthochdruck, COPD, Diabetes, Herzschwäche, Vorhofflimmern. Die Warnregeln stammen aus Leitlinien- und Patientenmaterial, die Quellen stehen in der App. Es gibt keine Vorauswahl. Trends der Uhr heißen nur „Beobachten“. Die Funktion ist kein Medizinprodukt, stellt keine Diagnose und ersetzt keine ärztliche Überwachung. Zusätzliche Marken für den Kurzbefehl: `#gewicht`, `#systolisch`, `#diastolisch`, `#atmung`, `#sauerstoff`, `#vo2`.

Eine Web-App darf nicht direkt auf Apple Health oder Health Connect zugreifen. Werte kommen über den Export der Health-App (ZIP, wird nur auf dem Gerät gelesen, letzte 400 Tage), über einen Kurzbefehl in die Zwischenablage oder von Hand. Zeilenformat: `ruhepuls;2026-01-31;58`, `hrv;…`, `schritte;…`, `training;…`, `schlaf;Start;Ende;Phase`.

## Gemeinsam aktiv

Gesundheit → Zusammen. Jede Person wählt, was sie gerne macht (für den Haushalt sichtbar). Die App schlägt für die nächsten Tage etwas vor: Vorlieben, freie Zeit laut Kalender, Jahreszeit, Tageslicht und Wetter. Gerechnet wird auf dem Gerät. Ist das Wetter eingeschaltet, fragt sie bei `api.brightsky.dev` eine Vorhersage über mehrere Tage für denselben gerundeten Ort ab. Vorschläge werden normale Termine, die anderen können zusagen. Bei gewählter Erkrankung lässt die App Anstrengendes weg, nur auf dem eigenen Gerät und ohne Hinweis für andere.

## Für den Ernstfall geregelt

Mehr → Für den Ernstfall geregelt. Checkliste für jede Person, den Haushalt und jede Firma: Status, wer, Telefon, Ablageort, Notiz, Dokument. Jeder Punkt ist für den Haushalt sichtbar oder privat. „Ernstfall-Blatt drucken“ enthält auch die eigenen privaten Punkte, für einen verschlossenen Umschlag. Nach einem Jahr erinnert die App ans Prüfen. Keine Passwörter eintragen, nur wo sie liegen.

## Meine App einrichten

Mehr → Meine App einrichten. Jede Person wählt Bereiche und Karten der Startseite für sich, auf allen eigenen Geräten. Die Module unter „Haushalt & Einstellungen“ sind nur die Vorgabe. Dienste von außen gelten je Gerät.

## Hobbys

Mehr → Hobbys. Windsurfen, Kiten, SUP, Snowboard/Ski, Wandern/Rad mit eigenen Orten, Jahreszeit und Grenzwerten. Die App sucht in den nächsten sieben Tagen passende Zeiten und gleicht sie mit dem Kalender ab. Geprüft wird beim Öffnen der App.

- Vorhersage: [Open-Meteo](https://open-meteo.com/) (CC BY 4.0, freier Zugang nur nicht-kommerziell). Der Dienst bekommt die gewählten Orte, auf etwa 1 km gerundet.
- Skigebiete: [LiftRadar](https://liftradar.eu/) (CC BY 4.0), aus Meldungen der Gebiete. Es wird immer die ganze Liste geladen, höchstens alle zwei Stunden. Entfernungen rechnet das Handy selbst aus.
- Beide sind aus, bis man sie auf dem Gerät einschaltet.

## Haustiere

- **Tagebuch:** Gassi, Futter usw. mit einem Tipp. × löscht einen Eintrag (mit „Rückgängig“), Antippen ändert Uhrzeit und Notiz. Kurz hintereinander doppelt eingetragen fragt die App nach.
- **Heimtierausweis:** im Steckbrief mit Fotos der Seiten (beschriften, ordnen, ersetzen, löschen), Ausweisnummer und Ablauf der Tollwutimpfung.
- **Futter & Mittel:** Futter, Nahrungsergänzung, Beruhigung, Medikamente mit Fotos, Menge und Anlass. „Gegeben“ schreibt ins Tagebuch und zeigt, wer zuletzt wann etwas gegeben hat. Beruhigung und Medikamente erscheinen auch in den Notfall-Infos. Mengen trägt nur ihr ein, die App schlägt keine Dosierung vor.
- **Fotos zuordnen:** Fotos aus dem Steckbrief einem Futter, Mittel oder den Dokumenten zuweisen.

## Wochenüberblick

Mehr → Eure Woche. Ausgaben, Erledigtes, nächste Termine und Fristen, private Zahlen nur bei offenem privatem Bereich. Alles wird auf dem Gerät berechnet. Auf der Startseite erscheint er nur sonntags ab Mittag und montags. Die Meldung am Sonntagabend lässt sich abschalten.

## KI-Freigabe (freiwillig)

Mehr → KI-Freigabe. Anfangs ist nichts freigegeben. Jede Person wählt Bereiche, Zeitraum und „nur Summen“ oder „Einzelposten“ und sieht den genauen Text, bevor er das Gerät verlässt.

- Weitergabe von Hand: kopieren, teilen oder als Markdown-Datei. Das passt zu jeder KI, auch zu einer lokalen.
- Direkt fragen: mit eigenem API-Schlüssel an `api.anthropic.com`. Der Schlüssel liegt verschlüsselt im privaten Bereich. Gesendet wird nur beim Tippen auf „An Anthropic senden“. Dafür ist diese Adresse in der Content-Security-Policy erlaubt.
- Namen werden standardmäßig durch Platzhalter ersetzt, erkannte IBANs, E-Mail-Adressen, Nummern, Links und Straßen entfernt. Das ist eine Hilfe, keine Garantie. Notizen, Fotos, Akte, Chat und Firmen sind nie dabei.
- Jede erwachsene Person kann die gemeinsamen Daten für alle sperren. Ein Protokoll auf dem Gerät zeigt, was wann hinausging.

## Apple Pay (iPhone, freiwillig)

Geld → Ich → Apple Pay. Eine Kurzbefehle-Automation („Transaktion“) übergibt Betrag, Händler und Karte an dasselbe Scriptable-Skript wie bei der Watch. Es verschlüsselt jede Zahlung einzeln mit dem öffentlichen Schlüssel der Person und legt sie unter `w/<Kennung>/` ab. Ohne Netz wartet sie verschlüsselt im iOS-Schlüsselbund. Die App öffnet das Paket im privaten Bereich und löscht es danach aus dem aktuellen Stand des Daten-Repos (verschlüsselt bleibt es im Git-Verlauf). Gebucht wird erst nach Bestätigung als gemeinsam oder privat. GitHub sieht, wann ein Paket ankommt.

## Android

- App-Symbol lange drücken: Ausgabe, Einkaufsliste, Termin, Chat.
- „Teilen → Zuhause“ in anderen Apps: Fotos, PDFs und Text. Der Inhalt liegt bis zum Abholen nur auf dem Gerät und wird dann dort gelöscht.
- Startseite, alle Geräte: „Neu von den anderen“ zeigt, was gemeinsam dazugekommen ist.

## Benachrichtigungen

Mehr → Haushalt & Einstellungen → Benachrichtigungen → „Auf diesem Gerät einschalten“ (iPhone: erst zum Home-Bildschirm hinzufügen, ab iOS 16.4).

- Die App legt Meldungen verschlüsselt in `push/` im privaten Daten-Repo ab. Der Job `.github/workflows/push.yml` (Vorlage in `datenrepo/github/`, ohne Punkt, weil GitHub Pages Punkt-Ordner nicht ausliefert) reicht sie stündlich bzw. sofort an eure Geräte weiter – Ende-zu-Ende verschlüsselt (Web Push). Den Inhalt kann nur die App auf euren Geräten lesen.
- Die App versucht, den Job selbst ins Daten-Repo zu legen. Dafür braucht der Zugangsschlüssel zusätzlich **Workflows: Read and write**. Sonst die zwei Dateien (`push.yml`, `push.mjs`) von Hand ablegen.
- Jeder Raum hat eine eigene Anmeldung: der erste über `sw.js`, jeder weitere über `push-sw.js` mit eigenem Bereich `r/<Raum>/`.
- Meldungen aus eigenen Unterhaltungen sind mit deren Schlüssel verschlüsselt. Kennt ein Gerät ihn noch nicht, steht dort nur „Neue Nachricht“.
- Private Erinnerungen kommen ohne Inhalt („Private Erinnerung“).
- Jede Person wählt selbst: Chat, Aufgaben, Listen, Morgenübersicht.

## Notfallmodus

`notfall.html` ist eine eigenständige Seite: Sie läuft ohne Internet und ohne Anmeldung und hat keinen Zugriff auf Haushaltsdaten. Inhalt: Notrufe, Anleitungen, eigene Absprachen, Notfallgruppe, Funk, Licht und Ton.

- **Notfallgruppe:** unabhängig vom Haushalt, etwa mit Nachbarn. Aufnahme per QR-Code; der Code enthält den Gruppenschlüssel und gehört nur in vertraute Hände.
- **Funk und Nachrichten:** direkt von Handy zu Handy im selben WLAN oder Hotspot (WebRTC, kein Server). Verbundene Geräte vermitteln neue und reichen Nachrichten weiter. Ganz ohne WLAN lassen sich Nachrichten per QR-Code weitergeben. Bluetooth-Mesh ist mit einer Web-App nicht möglich.
- **Unsere Orte:** Treffpunkt und Familie mit Entfernung, Richtung und geschätzter Gehzeit, berechnet auf dem Gerät. Die App fragt keinen Kartendienst ab. Eine Karte ist nicht enthalten; ein Knopf öffnet den Ort in der Karten-App, dort vorher eine Offline-Karte laden.
- **Weitergabe:** mit Internet per QR-Code, ohne Internet als einzelne HTML-Datei. iPhones zeigen in dieser Datei nur Notrufe und Anleitungen.
- **Datenschutz:** Absprachen, Telefonnummern, Gruppe und Nachrichten liegen im Notfallmodus unverschlüsselt auf dem Gerät, damit sie ohne PIN erreichbar sind. Angaben aus dem Haushalt kommen nur nach ausdrücklichem Einschalten dorthin.

## Krisen-Check

Mehr → Notfall: Vorrat, Bezahlen, Absprachen, Papier und Digitales zum Abhaken; Punkte gelten nach 6 Monaten wieder als offen. Dazu ein druckbarer Notfallzettel (ohne Beträge und Passwörter) und der Vorrat als Einkaufsliste. Grundlage: BBK-Ratgeber, Verbraucherzentrale/BSI und die Checkliste des Canadian Centre for Cyber Security.

## Sicherung

Mehr → Haushalt → „Sicherung herunterladen“ speichert alle gemeinsamen Einträge als verschlüsselte Datei. Das Export-Passwort wird dabei einmal angezeigt – gut aufheben. Öffnen lässt sie sich über „Daten importieren“. Zusätzlich bleibt jede Änderung als Version im Daten-Repo erhalten (Git-Historie, verschlüsselt).

## Tests

Jede Änderung wird automatisch geprüft (Actions → Tests), mit erfundenen Daten und einem nachgestellten GitHub:

- **Rechenkern** (`kern.js`): Abgleich zwischen Geräten, Kontoauszüge, Belege, Energie. Diese Datei enthält nur Rechnungen, keine Oberfläche. `firma.js` ist das Gegenstück für den Firmenraum.
- **Ganze App im Browser:** Haushalt gründen, zweites Handy, offline erfassen, gleichzeitig ändern, falsche PIN, alle Seiten öffnen, Start ohne Netz.
- **Dateien:** alles offline verfügbar, Sicherheitsregel unverändert, keine Zugangsschlüssel im Code.

Von Hand: `cd tests && npm install && npx playwright install chromium && npm test`. Änderungen am besten als Pull Request, dann sind die Tests grün, bevor etwas auf die Handys kommt.

Kommt eine neue Version, während die App offen ist, erscheint ein Hinweis „Neu laden“. Von selbst lädt sie nicht neu.

## Android-App
Unter `android/` liegt eine kleine Hülle, die immer die gerade veröffentlichte Web-App im Vollbild zeigt (Trusted Web Activity). Neue Fassungen der Web-App kommen deshalb ohne neue Installation an. Zusätzlich erkennt sie Orte im Hintergrund.
- **Orte:** Die Web-App übergibt Orte und Zugang auf Knopfdruck an genau diese App, gespeichert wird erst nach Bestätigung dort. Das Handy prüft selbst, ob man ankommt oder losgeht. Übertragen wird nur ein Code nach `push/go/`, nie der Standort.
- **Bau und Unterschrift:** `.github/workflows/android.yml` prüft hier nur, ob die App baut, ohne Schlüssel und ohne Schreibrechte. Unterschrieben wird in einem privaten Repo. Der Schlüssel war nie öffentlich, sein Fingerabdruck steht in `android/fingerabdruck.txt`.
- **Auf dem Handy:** Orte und Zugang liegen verschlüsselt, der Schlüssel dafür im Schlüsselspeicher des Handys.
- **Browser:** Beim ersten Start wählt man, welcher Browser Zuhause anzeigt, später über langes Drücken auf das Symbol. Vollbild gibt es, wenn der Browser Trusted Web Activities kann (z. B. Chrome, Samsung Internet, Brave, Edge). Firefox zeigt eine Adresszeile. Die Tests laufen in Chromium und Firefox.
- **Neue Hülle:** `android/version.txt` hochzählen und danach `APKV` in `app.js`.
- **Vollbild:** `/.well-known/assetlinks.json` auf derselben Domain muss den Fingerabdruck aus `android/fingerabdruck.txt` nennen.
