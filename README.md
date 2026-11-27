# Pfadi-Mat – Materiallager

Web-App für das Material des Stammes (Kohten, Jurten, Zubehör, Werkzeug).
Läuft im Browser auf Handy, iPad und Laptop. Ansehen kann jede*r mit dem Link,
bearbeiten jede*r mit dem Link **und dem Passwort `pfadi`**.

**Link:** https://levitgh.github.io/pfadimat/

## Was die App kann
- Übersicht über alle Elemente (K1 = Kohte 1, J1 = Jurte 1 …) mit Ampel pro Plane
- Pro Plane: Zustand **heil / kaputt / ??** und Kommentar, was kaputt ist (wie in der Excel:
  Bahnentyp, Eigenschaft, Festgestellt, Aufenthaltsort, Bemerkung)
- Zubehör pro Kohte (Kästchen, Drache, T-Eisen, Tampen, Flöcke, Seil) mit da / fehlt / ??
- Kaputt-Liste zum Flicken, Suche, Export als CSV (öffnet in Excel)
- Gescannte Prüflisten mit den handschriftlichen Notizen (Ordner `scans/`)
- Verlauf: wer hat wann was geändert

## Wo die Daten liegen
- Die Daten stehen in `data.json` im Branch **`daten`**. Jede Änderung in der App ist dort ein
  Commit, alte Stände lassen sich also jederzeit über GitHub zurückholen.
- `data.json` im Branch `main` ist nur die Startkopie (wird als Notlösung angezeigt, wenn GitHub nicht erreichbar ist).

## Einmalige Einrichtung (nur Repo-Besitzer)
1. **GitHub Pages anschalten:** Repo → Settings → Pages → „Deploy from a branch“ → Branch `main`, Ordner `/ (root)` → Save.
2. **Token für das Speichern anlegen:** github.com → Settings → Developer settings →
   Personal access tokens → *Fine-grained tokens* → *Generate new token*
   - Repository access: *Only select repositories* → `pfadimat`
   - Permissions → Repository permissions → **Contents: Read and write** (sonst nichts)
   - Laufzeit möglichst lang wählen
3. App öffnen mit `https://levitgh.github.io/pfadimat/#/setup`, Token einfügen, Passwort `pfadi` lassen → Speichern.
   Der Token wird mit dem Passwort verschlüsselt als `config.json` im Branch `daten` abgelegt.

Läuft der Token ab, einfach Schritt 2 und 3 wiederholen. Passwort ändern geht genauso über `#/setup`.

> Hinweis: Wer das Passwort kennt, kann über die App auch an den Token kommen. Der Token darf deshalb
> nur dieses eine Repo und nur „Contents“ dürfen – genau so, wie oben beschrieben.

## Datenquelle
Import aus „Materialbuch Stamm“ (Excel) plus handschriftliche Notizen aus der Prüfung 11/2026 (Scans).
Unsichere Lesungen der Handschrift sind in der App in der Bemerkung markiert.
