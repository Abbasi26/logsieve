# Timeline-Limit: bestehende Option vervollständigen

## Ziel und Nutzerszenario

Bei langen Vorfällen soll die Fehlerzeitlinie wahlweise kurz oder vollständig
lesbar sein: `logsieve diagnose ./logs --timeline-limit 0 --format all --output ./out`.
Standard bleibt 200; positive Werte begrenzen die angezeigten Fehlerereignisse,
0 bedeutet unbegrenzt. Negative Werte sind Eingabefehler mit Exitcode 2.
Markdown, HTML und JSON zeigen dieselben Ereignisse in derselben Reihenfolge.

## Bestandsprüfung und gewählte Lücke

- `ROADMAP.md`, Good-first-issue 5, beschreibt den erstmaligen Einbau der Option
  noch als offene Aufgabe; diese Formulierung ist gegenüber dem Codebestand veraltet.
- `src/logsieve/cli.py::_parser` definiert `--timeline-limit` bereits mit
  `type=int`, Default 200; `_diagnose` reicht den Wert an `pipeline.execute` weiter.
- `pipeline.execute` übergibt ihn bei sämtlichen Renderdurchläufen an alle
  drei Formate. `report.render_markdown`, `render_html` und `render_json`
  begrenzen bereits die Ereignisse mit Schweregrad `error` oder `critical`.
- Markdown und HTML nennen bei Kürzung bereits angezeigte und gesamte Anzahl;
  JSON enthält bereits `timeline_truncated`. Diese Darstellung bleibt bestehen.
- Lücke: Alle drei Renderer behandeln `timeline_limit <= 0` als unbegrenzt;
  weder Kommandozeile noch Pipeline lehnen negative Werte ab.
- Unter `tests/` fehlen gezielte Prüfungen für Limit und Kürzung vollständig;
  README und CHANGELOG erläutern die vorhandene Option noch nicht.
- Statt die Option erneut einzubauen, wird ausschließlich die verbliebene Lücke
  geschlossen: negative Werte ablehnen und das vorhandene Verhalten absichern.
  Der veraltete Roadmap-Text ist kein Beleg für eine fehlende Option.

## Abgrenzung und Entscheidungen

- Nur die Reportzeitlinie wird begrenzt, nicht Einlesen, Zeitfenster, Befunde,
  Ursachenrangfolge oder Gesamtzähler. Bestehende Sortierung bleibt erhalten.
- Gültigkeitsprüfung zentral am Anfang von `pipeline.execute`, vor dem Lesen
  und allen Schreibvorgängen: bei `< 0` ein `LogsieveError` mit `code=2` und
  Meldung `--timeline-limit must be >= 0`. `cli.main` behandelt ihn bereits.
- Nichtganzzahlige Argumente bleiben Sache der vorhandenen Argumentprüfung.
- Direkte Renderer-Aufrufe sind nicht Gegenstand einer neuen öffentlichen
  Schnittstellenzusage; kein zusätzlicher Umbau ihrer Auswahlalgorithmen.
- Kein neues JSON-Feld, keine Schemaänderung, keine neue Warnungsduplizierung.
- Keine Änderungen an Parsern, Abhängigkeiten, Versionen oder Abläufen unter
  `.github/workflows/`; keine neuen PowerShell-Skripte oder Änderungen daran.

## Betroffene Dateien und Funktionen der späteren Umsetzung

- `src/logsieve/pipeline.py::execute`: frühe Negativprüfung ergänzen.
- `tests/test_timeline_limit.py` neu: gezielte Pipeline- und Kommandozeilentests;
  vorhandene Muster aus `tests/test_diagnose.py` und `tests/test_v02_features.py` nutzen.
- `src/logsieve/cli.py::_parser`, `_diagnose`, `main` und
  `src/logsieve/report.py::render_markdown`, `render_html`, `render_json`:
  bestehendes Verhalten prüfen, voraussichtlich keine Änderung erforderlich.
- `README.md`, Liste „Useful flags“: Nutzen, Standard, 0 und obigen Beispielaufruf
  knapp ergänzen; klarstellen, dass nur die Fehlerzeitlinie begrenzt wird.
- `CHANGELOG.md`, vorhandener Abschnitt `Next`: Ablehnung negativer Werte und
  einheitlich dokumentiertes Limit erwähnen.
- `docs/designs/DECISIONS.md`: zentrale Validierung, unveränderte Auswahl und
  bestehende Kürzungskennzeichnung kurz mit Verweis auf diese Spec festhalten.

## Schritte und konkrete Testfälle

1. Vor Umsetzung den Bestand erneut prüfen; keine vorhandene Funktion verdoppeln.
2. Zuerst offline und deterministisch Tests schreiben. Neue Dateiinhalte nur
   in einem temporären Testverzeichnis; bei pytest einem `--basetemp` in einem temporären Testverzeichnis verwenden.
   Feste UTC-Zeitstempel, eindeutige Nachrichten `entry-0001` usw., keine echten
   Namen oder Hosts; Fehler und kritische Ereignisse mit Info/Warnung mischen.
3. Über `main` mit `--format all` alle drei Reportdateien erzeugen; nur deren
   Timelineabschnitte vergleichen, nicht Nachrichten in Befundbeispielen mitzählen.
   Aus Markdown-Tabellenzeilen, HTML-Tabellenzeilen und dem JSON-Feld `timeline`
   werden die Nachrichten jeweils in Ausgabereihenfolge extrahiert und gegen
   dieselbe erwartete, chronologisch sortierte Liste geprüft.
   Folgende Fälle parametrisieren (N zählt nur Fehler und kritische Ereignisse):
   - N=201, Option weggelassen: erste 200, Kürzungshinweis 200 von 201.
   - N=201, explizit 200: identische Auswahl wie beim Default.
   - N=201, Limit 2: exakt erste zwei, Kürzungshinweis 2 von 201.
   - N=201, Limit 0: alle 201, kein Kürzungshinweis.
   - N=2, Limit 2 oder 3: beide, kein Kürzungshinweis.
   - Nur Info/Warnung: leere Timeline, kein Kürzungshinweis.
   JSON jeweils auf Nachrichtenreihenfolge und `timeline_truncated` prüfen;
   Gesamtzähler müssen trotz Kürzung unverändert bleiben.
4. Fehlerfall zuerst rot nachweisen: `main` mit `--timeline-limit -1`, gültiger
   Eingabe, Ausgabe- und Vaultpfad liefert 2, leeres stdout und hilfreiches stderr;
   weder Report noch Vault noch Schlüsseldatei entstehen.
   Direkter Aufruf `execute(..., timeline_limit=-1)` wirft `LogsieveError(code=2)`;
   durch ersetztes `collect_events` sicherstellen, dass nichts eingelesen wird.
   `--timeline-limit abc` bleibt Exitcode 2 ohne Ausgabedateien.
5. Frühe Negativprüfung ergänzen, Tests grün machen; keine Renderer-Neufassung.
6. README, CHANGELOG und Entscheidungsnotiz nachziehen. Gezielte Tests und gesamte
   Suite mit lokalem Basistemp ausführen; außerdem `logsieve patterns --check`,
   `ruff check .` und `pre-commit run --all-files` prüfen, ohne Netzabhängigkeit
   in den Tests. Fehlende lokale Voraussetzungen als Prüfgrenze ausweisen.

## Akzeptanzkriterien

- Default 200, positive Grenze und 0 liefern formatübergreifend dieselbe Auswahl.
- Ein Kürzungshinweis erscheint genau dann, wenn Fehlerereignisse ausgelassen
  werden; JSON nutzt dafür unverändert `timeline_truncated`.
- Negative Werte scheitern vor Einlesen und Schreiben mit Exitcode 2.
- Neue Tests decken Grenze, unbegrenzt, Fehlerfall und unveränderte Zähler ab.
- Dokumentation beschreibt Nutzen und Beispiel; Entscheidungen sind festgehalten.
- Kleiner, thematisch geschlossener Diff mit weniger als 300 Codezeilen;
  keine personenbezogenen Daten, Secrets oder zusätzlichen Binärdateien.

## Risiken

- Bisher akzeptierte negative Werte werden bewusst ungültig: CHANGELOG nennt dies.
- Unbegrenzt kann große Reports erzeugen; 200 bleibt deshalb Standard.
- Ganze Reports enthalten Nachrichten mehrfach; Tests isolieren die Timeline.
- Die Roadmap ist teilweise veraltet; maßgeblich bleibt der geprüfte Codebestand.

## Entscheidungen

- Die bestehende Option wird nicht neu implementiert; der Scope bleibt auf
  Negativvalidierung, Tests und Dokumentation begrenzt.
- `pipeline.execute` validiert negative Werte zentral vor Einlesen, Vault- und
  Report-Schreibvorgängen und meldet einen Eingabefehler mit Exitcode 2.
- `0` bleibt unbegrenzt, positive Werte begrenzen nur Fehler und kritische
  Ereignisse; Sortierung, Zähler und Auswahlalgorithmus bleiben unverändert.
- Ein gemeinsames Testorakel extrahiert die Timeline-Nachrichten aus Markdown,
  HTML und JSON und prüft in allen Formaten dieselbe chronologische Reihenfolge.
- Die vorhandenen Kürzungshinweise und `timeline_truncated` bleiben unverändert;
  es gibt keine Schemaänderung.
