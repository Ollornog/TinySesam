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
ändert, fährt den Browser-Job (eigener Klassifizierer `classify-browser`, Bereich `browser`).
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

## Modulkarte

Der Kern ist in Bausteine geteilt, einen je Funktion (T-112); eine abgeschaltete Funktion lädt nichts von ihrem Code.

- `tinysesam/manager.py`: die Klasse `TinySesam` — Konstruktor, Klassenattribute, der Index `_PART_METHODS`. Ihre
  Methoden liegen in `tinysesam/_manager_<teil>.py` (Konten, API-Keys, Faktoren, Anmeldung, Konto, Forward-Auth, LDAP,
  SAML, QR, …) und laden beim ersten Gebrauch; `_manager_startup.py` hält das Ende des Konstruktors (Clients der
  Anmeldeverfahren, Startprüfungen des Bestands), damit `manager.py` unter seiner Grenze Luft behält.
- `tinysesam/store.py`: der SQLite-Kern; die übrigen Abfragen in `tinysesam/_store_<teil>.py`, das Schema in
  `_store_schema.py`, genauso geladen.
- `tinysesam/_features.py`: das Funktionsregister — je Funktion ihr Schalter in der Konfiguration, ihre Bausteine und
  Routen. Eine neue Funktion trägt sich hier ein; ihre Routen fügt der Router nur bei eingeschaltetem Schalter hinzu
  (wie `_routes_forward.py` für Forward-Auth), und schwere optionale Bibliotheken werden in ihren Funktionen importiert.
- `tinysesam/config_check.py`: jeder Widerspruch einer Konfiguration; Regeln je Funktion in `_config_check_<teil>.py`,
  gemeinsame Helfer in `_config_check_base.py`.
- Grenzen: kein Modul in `tinysesam/` erreicht 2.500 Zeilen, `manager.py` und `store.py` bleiben unter 2.000 (auf dem
  formatierten Zeilenbild gezählt, T-231; vor dem Format-Durchlauf waren es 2.000 und 1.500);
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
