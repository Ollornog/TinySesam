# Mitwirken

<a href="../CONTRIBUTING.md">English</a> · <b>Deutsch</b>
<br /><br />

Danke, dass du dir die Zeit nimmst. TinySesam ist eine Authentifizierungs-Bibliothek — eine kleine
Fläche, der andere Projekte ihre Eingangstür anvertrauen. Eine Änderung, die diese Fläche klein und
durchschaubar hält, ist meistens die bessere.

## Grundregeln

1. **Tests gehören zur Änderung, nicht zur Nachbereitung.** Wer Verhalten ändert, ändert im selben
   Commit einen Test. Doku und `CHANGELOG.md` wandern mit.
2. **Die Suite ist wiederholbar.** Der nächtliche Wiederholungslauf (`nightly-repeat`: die CI-Suite zweimal auf
   `main`) prüft das; vor dem Push genügt der schnelle Pre-push-Hook, `PREPUSH_VOLL=1 git push` fährt den vollen Lauf.
   Ein Test, der beim zweiten Lauf rot wird, ist kaputt, nicht der Code. Der Rückstands-Check
   erzwingt das.
3. **Sicherheitsänderungen sind nicht kosmetisch.** Alles, was Sitzungen, Guards, Faktor-Ketten,
   Token-Handhabung oder den Login-Weg berührt, bekommt einen Test, der ohne den Fix fehlschlüge.
   „Funktioniert offensichtlich" ist kein Review.
4. **Keine persönlichen Namen im Repository.** Keine internen Hostnamen, keine Dienst-Subdomains,
   keine Kundennamen — nicht in Code, Doku, Tests oder Commit-Nachrichten. Identität ist erlaubt
   (Autor, Kontaktadresse, Repo-URL), Infrastruktur nicht. `tests/test_repo.py` erzwingt das.
5. **Alles Optionale bleibt optional.** Ein Feature (ein neuer Faktor, ein Provider) darf keine harte
   Abhängigkeit des Kerns werden. Das Frontend ist austauschbar; halte es so.
6. **Das Datenbankschema beginnt bei einer Grundlinie** (Schema 26, der Stand von 0.30.0). Eine Schemaänderung bringt
   genau einen Migrationsschritt vom Stand davor und einen Test, der eine Datenbank dieses Stands öffnet — keine Kette
   von älteren Versionen, keine Fixtures alter Dateien (`AGENTS.md`, Pitfalls).
7. **Ein Parser oder Endpunkt, der fremde Eingaben liest, bekommt ein Fuzz-Ziel** (`tests/test_fuzz_*.py`, Gerüst
   `tests/_fuzz.py`, Hypothesis aus dem Extra `test`): eine Eigenschaft, die für jede Eingabe gelten muss, eine
   Selbstprobe mit gepflanztem Fehler, die der kurze Lauf fangen muss, Saat in `tests/fuzz_corpus/`. Die normale Suite
   fährt jedes Ziel Sekunden lang mit festen Eingaben; der Job `fuzz` in `nightly.yml` gibt ihm zwei Minuten mit
   frischen Seeds (lokal `TINYSESAM_FUZZ_SECONDS=120 python tests/run_all.py test_fuzz_http.py`;
   `TINYSESAM_FUZZ_TARGETS=<name>` für ein Ziel). Ein Fund wird eine Regression in `tests/test_fuzz_findings.py` mit
   ihrer Mutation, oder eine Saat.

## Ablauf

Auf einem Feature-Branch arbeiten. Dort läuft keine CI — `ci-local` (bzw. `./scripts/check.sh`) ist
dein Sicherheitsnetz. Einen Pull Request öffnen; die CI läuft auf dem PR und auf `main`, und `main`
merged nur, wenn sie grün ist.

Ein Sprint der Maintainer sammelt seine Pull Requests in einem Zweig `sprint/<name>`: Ein Pull Request dorthin fährt
nur die schnellen Prüfungen (der Job `classify` jedes Workflows antwortet für die Sprint-Spur des geteilten Kits, die
schweren Jobs überspringen; ebenso bei einem Pull Request, der nur Text ändert, den kein Programm liest). Die volle
Suite läuft einmal, im abschließenden Pull Request nach `main`. Ein Sprint-Pull-Request, der einen Gate-Client, die
Spezifikation `spec/` oder den Workflow eines Clients ändert, fährt die Jobs dieses Clients trotzdem
(`scripts/_client_scope.sh`; die Vektor- und HTTP-Suiten des Python-Clients laufen in den schnellen Prüfungen,
`.githooks/pre-push.zusatz`); ein Sprint-Pull-Request, der die Bibliothek, ein Beispiel oder eine Browser-Suite
ändert, fährt den Browser-Job (eigener Klassifizierer `classify-browser`, Bereich `browser`); einer, der `deploy/`,
das Dockerfile eines Abbilds oder eine Docker-Suite ändert, fährt `gate-caddy` (Klassifizierer `classify-docker`, Bereich
`docker`); und ein Sprint-Pull-Request, der mehr als Text ändert, fährt `minimal` (Klassifizierer `classify-code`,
Bereich `code`, T-246): die Suiten ohne Extras, die Typprüfung `tests/test_types.py` (mypy) und die Fuzz-Suiten im
Kurzlauf, in drei Teilläufen (`tests/run_all.py --shard K/3`, T-247) unter der einen Pflichtprüfung `minimal`.
`tests/test_ci_aggregate.py` hält jeden Workflow daran.

```bash
git switch -c meine-aenderung
python -m venv .venv && . .venv/bin/activate
pip install -e ".[all,test]"           # [test]: Hypothesis für die Fuzz-Suiten
git config core.hooksPath .githooks    # einmal pro Klon; fährt die Suite vor jedem Push
# ... bearbeiten, dann:
./scripts/check.sh
```

`scripts/check.sh` fährt auch `ruff check` mit den Regeln aus `pyproject.toml`, in der Version, die der CI-Job `lint`
installiert (`.github/lint/requirements.txt`, mit Hashes gepinnt; in einer eigenen Umgebung unter
`$XDG_CACHE_HOME/tinysesam-ruff/`). Der Code ist mit ruff formatiert (T-231, `ruff format .` in dieser Version), und das
Skript führt wie der CI-Job `lint` auch `ruff format --check` aus; `.git-blame-ignore-revs` lässt `git blame` am
Format-Commit vorbeilaufen (`git config blame.ignoreRevsFile .git-blame-ignore-revs`). Ein Block, der sein Zeilenbild
behalten muss, steht zwischen `# fmt: off` und `# fmt: on` (die Felder von `TinySesamConfig`). Mehr in
[T-231](../backlog/T-231-the-ruff-format-pass-into-main.md).
Der pre-push-Hook prüft die geänderten Python-Dateien ebenfalls in dieser Version: Die Stufe des Kits nimmt ein
`ruff` aus dem PATH, und ohne eines installiert der Zusatz des Repositorys (`.githooks/pre-push.zusatz`) das gepinnte
ruff einmal in denselben Cache und führt `ruff check` und `ruff format --check` aus — eine unformatierte Datei hält den
Push schon lokal an (T-248).

## Einen Commit vor dem Release testen

Ein Commit zwischen zwei Releases trägt die Version des letzten Releases. `pip install "tinysesam @ git+…@<sha>"` über
einem installierten Release meldet „already satisfied“ und installiert nichts — der Dienst läuft mit dem alten Code
weiter (oder nach einem Neustart dazwischen mit einem halb ersetzten). Die Neuinstallation erzwingen — mit den
Abhängigkeiten; das ist auch sicher, wenn der Commit ein Extra oder eine Abhängigkeit hinzufügt oder ändert oder wenn
man die Extras wechselt (etwa auf `[all]`):

```bash
pip install --force-reinstall "tinysesam[all] @ git+https://github.com/Ollornog/TinySesam.git@<sha>"
```

Schneller, wenn sich weder Extras noch Abhängigkeiten ändern: `--no-deps` anhängen — nur das Paket wird ersetzt. Bei
einem geänderten Extra fehlen damit Pakete.

Danach den Dienst neu starten; `pip freeze | grep -i tinysesam` nennt den installierten Commit.

## Ein Release schneiden

Ein Release schneidet die Release-Automatik (`release.yml`, Job `automatik`), nicht die Hand — kein `git tag`, keine
Prüfung der Artefakte von Hand. `python3 scripts/_release.py --how patch|minor|major` gibt den Weg mit der nächsten
Version aus:

1. **Zuerst die Zusammenfassung.** Bei einem Minor- oder Major-Release sagt der erste Absatz unter `## [Unreleased]` in
   `CHANGELOG.md`, ob etwas bricht und wer das Release braucht; er entsteht im Abschluss-PR des Sprints, damit der
   Release-PR keine Änderung braucht. Ein Patch-Release trägt dort nur die Kategorien `Fixed`, `Security` und
   `Dependencies`, ohne Zusammenfassung: Über allem anderen verweigert die Automatik einen Patch.
2. **Das Go** gibt der Maintainer: `gh workflow run release.yml -f automatik=vorbereiten -f stufe=<stufe>`, bei Minor
   und Major mit der Zielversion als Freigabe (`-f version=X.Y.Z`; abgelehnt, wenn sie nicht die nächste Version ist
   oder ein Bot auslöst). Patch-Releases nach einem Dependabot-Merge, der ein Abbild ändert, stößt der Auto-Merge an.
3. **Der Release-PR** `release/v<version>` kommt von der App der Automatik; `scripts/_release.py <version>` hat die
   Version überall gesetzt und den CHANGELOG geschlossen. Niemand ändert ihn. Er mergt selbst, sobald die
   Pflicht-Checks grün sind und er nur die Release-Dateien ändert; sonst sagt der Auto-Merge in einem Kommentar warum,
   und der Maintainer mergt ihn.
4. **Den Tag** setzt `taggen`: nach dem Auto-Merge von selbst, nach einem Merge von Hand mit
   `gh workflow run release.yml -f automatik=taggen`. Es prüft die Versionsdateien und `scripts/_release.py --check`
   und setzt dann `v<version>`; `release.yml` setzt den Tag des Go-Moduls `clients/go/v<version>` auf denselben Commit,
   zuletzt.
5. **Die Prüfung** ist der Job `release-verify` des Tag-Laufs (Release-Dateien und Prüfsummen, Attestierungen,
   Plattformen und Digests der Abbilder, PyPI, der Go-Proxy). Ein roter `release-verify` ist der Befund; niemand
   wiederholt ihn von Hand.

## Modulkarte

Der Kern ist in Bausteine geteilt, einen je Funktion (T-112); eine abgeschaltete Funktion lädt nichts von ihrem Code.

- `tinysesam/manager.py`: die Klasse `TinySesam` — Konstruktor, Klassenattribute; der Index ihrer Bausteine
  `_PART_METHODS` liegt in `_parts_manager.py` (als `PART_METHODS`, T-237). Ihre
  Methoden liegen in `tinysesam/_manager_<teil>.py` (Konten, API-Keys, Faktoren, Anmeldung, Konto, Forward-Auth, LDAP,
  SAML, QR, …) und laden beim ersten Gebrauch; `_manager_startup.py` hält das Ende des Konstruktors (Clients der
  Anmeldeverfahren, Startprüfungen des Bestands), damit `manager.py` unter seiner Grenze Luft behält.
- `tinysesam/store.py`: der SQLite-Kern; die übrigen Abfragen in `tinysesam/_store_<teil>.py`, das Schema in
  `_store_schema.py`, genauso geladen; der Index der Teile in `_parts_store.py`.
- `tinysesam/templates.py`: das Register der eingebauten Seiten und ihre gemeinsamen Helfer; die Kontoseite in
  `_account_page.py` (ihre Abschnitte, ihr CSS und Skript dienen auch den Aktionsseiten), geladen beim ersten Zeichnen.
- `tinysesam/router.py`: die Routen der eingebauten Seiten; die Routen einer Funktion in `_routes_<funktion>.py`
  (Forward-Auth, SAML, vertraute Browser, …), nur bei eingeschalteter Funktion registriert.
- `tinysesam/gate_client.py`: der Gate-Client (Identifizieren, Wächter, Middleware); die Sichten auf TinySesams Daten
  (Kopfleiste, Konto, Verwaltung, Aktionsseiten, Spezifikation §8) in `_gate_views.py` und die Registrierung der
  Berechtigungen (§3.4) in `_gate_permissions.py`; die Grundbausteine, die alle drei teilen (die Fehler, das strikte
  JSON, der begrenzte Abruf), in `_gate_base.py`. Die Abhängigkeiten laufen in eine Richtung — die Basis importiert
  nichts von den anderen, die zwei Module nur die Basis —, und `gate_client` re-exportiert jeden Namen mit seinem Typ
  (`tests/test_gate_client.py`).
- `tinysesam/_features.py`: das Funktionsregister — je Funktion ihr Schalter in der Konfiguration, ihre Bausteine und
  Routen. Eine neue Funktion trägt sich hier ein; ihre Routen fügt der Router nur bei eingeschaltetem Schalter hinzu
  (wie `_routes_forward.py` für Forward-Auth), und schwere optionale Bibliotheken werden in ihren Funktionen importiert.
- `tinysesam/config_check.py`: jeder Widerspruch einer Konfiguration; Regeln je Funktion in `_config_check_<teil>.py`,
  gemeinsame Helfer in `_config_check_base.py`.
- Grenzen: kein Modul in `tinysesam/` erreicht 2.000 Zeilen, `manager.py` und `store.py` bleiben unter 1.500 (auf dem
  formatierten Zeilenbild gezählt; T-237 hat die Module geteilt, die der Format-Durchlauf von T-231 darüber geschoben
  hatte);
  `tests/test_store_parts.py` prüft sie, die Indizes und dass abgeschaltete Funktionen nichts laden.

## Stil

Schreib wie der Code drumherum: gleiche Benennung, gleiche Kommentardichte. Ein Kommentar nennt eine
Bedingung, die der Code nicht zeigen kann — nicht, was die nächste Zeile tut. Projektsprache ist
Englisch: Bezeichner (Funktionen, Klassen, Parameter, Variablen, Konstanten, Dateinamen), Namen von
Datenbanktabellen und -spalten, Kommentare, Docstrings, Dokumentation, Commit-Nachrichten und Pull
Requests sind englisch. Deutsch gibt es nur als Übersetzung der Oberfläche (`lang="de"`, `i18n/`).
`tests/test_english_code.py` erzwingt das: ein deutsches Wort in einem Bezeichner, Dateinamen, SQL oder
Kommentar macht die Suite rot.

## Einen Fehler melden

Führe `python -m tinysesam diagnose` aus (Gateway-Abbild: `python -m tinysesam.gateway diagnose`) und öffne den Link,
den der Befehl ausgibt: Er füllt das Fehlerformular mit einem geschwärzten Bericht — keine Netzwerkanfrage, nichts
wird gesendet, bevor du abschickst. Siehe README, [„Einen Fehler melden“](README.de.md#einen-fehler-melden).

## Eine Schwachstelle melden

Für Sicherheitsprobleme **kein** öffentliches Issue öffnen. Nutze GitHubs privates
Schwachstellen-Reporting (den Knopf *Report a vulnerability* unter *Security*) oder schreib an
tinysesam-github@ollornog.de. Siehe [`SECURITY.de.md`](SECURITY.de.md).

<br /><br />
<p align="right"><img src="../docs/wizard.png" alt="TinySesam" width="60" height="60"></p>
