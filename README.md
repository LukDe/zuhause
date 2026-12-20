# Zuhause

Anpassbare Haushalts-App für Paare, Familien und WGs, mit Kindern und Haustieren. Sie läuft im Browser und lässt sich auf iPhone und Android wie eine App auf den Home-Bildschirm legen, ganz ohne App Store.

**Für jeden Haushalt:** beliebig viele Erwachsene (jede Person mit eigenem Anteil am Kostenschlüssel), Kinder und Tiere mit Betreuungs-Warnung, zuschaltbare Module.

**Funktionen:** verschlüsselter Haushalts-Chat mit @-Erwähnungen von Personen, Tieren und Einträgen, Belegerkennung für Kassenbons und Rechnungen direkt auf dem Handy (Geschäft, Betrag, Datum, MwSt, automatische Zuordnung, die aus euren Korrekturen lernt), Ausgaben teilen mit Ausgleich, Einkaufsliste, Budget-Töpfe (auch zum Ansparen), Daueraufträge, Verträge mit Kündigungsfristen und automatischer Buchung, Monatsauswertung, gemeinsamer Kalender mit Warnung, wenn der Hund allein wäre, Arbeitskalender-Import (optional), Pflichten mit Fairness-Anzeige, Kredite und Abzahlungen, Konten, Fahrzeuge (TÜV, Inspektion, Kosten), Geschäfte und Firmen getrennt vom Privaten, gemeinsame Anschaffungen, Ziele und Rücklagen, Essensplan, Dokumente mit Ablaufdatum, Hunde-Steckbrief und Hundetagebuch, Fotos und Kommentare überall sowie Export in den Handy-Kalender.

## Datenschutz

- Die App liegt hier (GitHub Pages). **Eure Daten liegen getrennt davon in einem privaten Repo** (z. B. `zuhause-daten`).
- Alles wird **auf dem Handy verschlüsselt**, bevor es hochgeladen wird: AES-256-GCM mit einem Schlüssel aus eurem Haushalts-Passwort (Argon2id, 64 MB, 3 Durchläufe). Fotos und PDFs werden ebenfalls verschlüsselt.
- GitHub sieht nur unlesbare Dateien. Wer das Passwort nicht kennt, kann nichts lesen. Das gilt auch für euch: **Passwort vergessen = Daten weg.**
- Die App nutzt keine Tracker und keine fremden Server oder Schriften. Sie spricht nur mit `api.github.com`, festgelegt per Content-Security-Policy.
- **Privater Bereich:** Jede Person kann eigene Kredite und Konten mit einem zusätzlichen, eigenen Passwort verschlüsseln. Die anderen können diese Daten nicht lesen, auch nicht mit dem Haushalts-Passwort.
- **Auf dem Gerät:** Die App ist mit Face ID bzw. Fingerabdruck (Passkey) oder einer PIN gesperrt und sperrt sich nach 10 Minuten im Hintergrund. Nach 10 falschen PINs wird das Gerät zurückgesetzt.
- Dateinamen im Repo sind verschleiert, jede Datei ist kryptografisch an ihren Zweck gebunden. Das Haushalts-Passwort lässt sich jederzeit ändern, dabei wird alles neu verschlüsselt.
- **Belegerkennung:** läuft komplett auf dem Gerät (Tesseract mit deutschem Sprachmodell, liegt in `vendor/ocr`). Kein Bild geht an einen Erkennungsdienst.
- Nicht hineinschreiben: Passwörter, PINs, IBAN, Kartennummern. 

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
Beim ersten Öffnen führt ein **Einrichtungs-Guide** durch alles. Er unterscheidet „Neuen Haushalt gründen“, „Einem Haushalt beitreten“ (Einladungslink) und „App neu installiert / neues Handy“.

- Link zur App öffnen (siehe unten), Daten-Repo `LukDe/zuhause-daten` und Zugangsschlüssel eintragen und ein **Haushalts-Passwort** wählen (mindestens 14 Zeichen, oder „Sicheres Passwort vorschlagen“).
- Beim ersten Mal das Passwort wiederholen, damit wird der Haushalt angelegt. Danach Gerätesperre wählen und eintragen, wer im Haushalt wohnt (Erwachsene, Kinder, Tiere).
- Jede weitere Person öffnet denselben Link und gibt Repo, Schlüssel und dasselbe Passwort ein. Danach tippt sie auf „Wer bist du?“.

### 4. Auf den Home-Bildschirm
- **iPhone:** In Safari öffnen → Teilen-Symbol → „Zum Home-Bildschirm“.
- **Android:** In Chrome öffnen → Menü ⋮ → „App installieren“ bzw. „Zum Startbildschirm hinzufügen“.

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

## Arbeitskalender (optional, Microsoft 365)

Termine außerhalb eures Wohnorts (oder als „Abwesend“ markiert) aus euren Outlook-Kalendern werden automatisch als „nicht zuhause“ übernommen, und die Betreuungs-Warnung berücksichtigt sie.

> ⚠️ **Vorher mit der IT bzw. dem Arbeitgeber klären**, ob ihr euren Kalender veröffentlichen dürft. In vielen Firmen ist das verboten oder abgeschaltet.

1. Outlook im Web → Einstellungen → Kalender → **Freigegebene Kalender → Kalender veröffentlichen** → Kalender wählen, „Kann alle Details anzeigen“ (der Ort wird gebraucht) → Veröffentlichen → den **ICS-Link** kopieren.
2. Im Repo `zuhause-daten` die Dateien aus dem Ordner `datenrepo/` dieses Repos ablegen (`.github/workflows/arbeitskalender.yml` und `.github/scripts/away.mjs`).
3. `zuhause-daten` → Settings → Secrets and variables → Actions:
   - **Secrets:** `ICS_1` … `ICS_6`, je ein Kalender-Link pro Person
   - In der App unter Mehr → Haushalt bei jeder Person die passende **Kalender-Nr.** wählen
   - **Variables:** `ARBEITSKALENDER` = `an`, `WOHNORT` = eure Stadt (Termine dort zählen nicht als „weg“)
4. Actions → „Arbeitskalender“ → Run workflow. Danach läuft der Job alle 30 Minuten (5–21 Uhr UTC).

Der Job sieht die Termine beim Abholen kurz im Klartext auf einem GitHub-Server. Er speichert nur Zeit und Ort, verschlüsselt mit dem öffentlichen Schlüssel der App (RSA-OAEP + AES-GCM). Lesen kann das nur die App.

## Offline & Hintergrund

- **Ohne Internet funktioniert alles.** Die App selbst, eure Daten und die Belegerkennung liegen (verschlüsselt) auf dem Handy. Neue Einträge, Fotos und Bons werden lokal verschlüsselt zwischengespeichert und automatisch übertragen, sobald wieder Netz da ist. Oben steht dann „… wartet auf Übertragung“.
- **Im Hintergrund aktualisieren:** Unter Android (Chrome, als App installiert) holt die App ab und zu selbst neue Daten, wie oft entscheidet das System. Das geht nur ohne Gerätesperre, denn mit Sperre liegt der Schlüssel absichtlich nirgends offen. Auf dem iPhone erlaubt Apple Web-Apps keine Hintergrund-Aktualisierung. Dort gleicht die App sofort beim Öffnen ab.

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

## Sicherung

Mehr → Haushalt → „Sicherung herunterladen“ speichert alle Einträge als lesbare JSON-Datei. Zusätzlich bleibt jede Änderung als Version im Daten-Repo erhalten (Git-Historie, verschlüsselt).
