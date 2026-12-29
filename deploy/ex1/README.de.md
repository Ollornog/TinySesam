# Beispiel Ex1: eine Go-Anwendung hinter dem TinySesam-Server

> Deutsche Übersetzung von [`README.md`](README.md); maßgeblich ist die englische Fassung.

Eine Go-Anwendung (`clients/go/examples/ex1`) hinter dem TinySesam-Server mit **lokalen Konten**: TinySesam meldet die
Personen an, sein Admin-Panel und seine Kontoseite verwalten sie, und die Anwendung legt ihre eigenen Mitglieder über
die **Konto-API** an — ohne eine Zeile Python in der Anwendung. Den Server richtet eine Datei ein, `tinysesam.toml`
(`TINYSESAM_CONFIG`, T-97).

| Dienst | Was |
|---|---|
| `tinysesam` | der Server, gebaut aus diesem Checkout (die Konfigurationsdatei kommt mit dem Release nach 0.31.0) |
| `caddy` | der Proxy mit Forward-Auth, gebaut aus `deploy/forward-auth/caddy-gate`, mit `deploy/quickstart/Caddyfile` |
| `app` | das Go-Programm: die Identität aus den `Remote-*`-Headern (Header-Modus), die Konto-API mit einem Dienstschlüssel |

## Starten

1. `tinysesam.toml` anpassen: die beiden Hostnamen (`base_url`, `trusted_redirect_hosts`, `[forward_apps."…"]`).
   Dieselben Namen in `.env` neben die Compose-Datei schreiben: `TS_AUTH_HOST=auth.example.com`,
   `TS_APP_HOST=app.example.com` (`TS_TLS=internal` ist hier die Vorgabe: Caddys eigene CA, für einen Test; `acme` für
   echte Namen).
2. `docker compose up --build -d`, dann den ersten Administrator mit dem Einmal-Token übernehmen, das der Server
   geschrieben hat: `docker compose exec tinysesam python -c "print(open('/data/ex1.db.claim').read())"` und `https://<auth host>/auth/claim-admin`
   öffnen.
3. Im Panel: das Dienstkonto `svc-ex1` anlegen (ein Dienstkonto), ihm einen API-Schlüssel der Art **automation**
   ausstellen und dem eigenen Konto die Rolle `ex1-staff` geben. Den Schlüssel als `TS_API_KEY=tsk_…` in `.env`
   eintragen und `docker compose up -d app` ausführen.
4. `https://<app host>/` öffnen: TinySesam bittet um die Anmeldung, die Anwendung begrüßt dich mit Namen. `/members`
   listet die Personen, die die Anwendung angelegt hat, und lädt eine neue ein — die Antwort enthält den einmaligen
   Anmeldelink zum Weitergeben.

## Mit einem Identitätsanbieter (optional)

`tinysesam.toml` trägt einen Block für einen OpenID-Connect-Anbieter, ausgeschaltet (T-162): Mit ihm melden sich die
Personen deines Anbieters neben den lokalen Konten auf derselben Anmeldeseite an (gemischte Konten), und die Gruppe
`staff` des Anbieters wird bei jeder Anmeldung zur Rolle `ex1-staff` — und geht bei der nächsten, wenn der Anbieter die
Gruppe entzieht.

1. Beim Anbieter: ein vertraulicher Client (Code-Flow) mit der Redirect-URI `https://<auth host>/auth/oidc/callback`,
   der den Claim `groups` sendet (für einen Scope `groups`), und eine Gruppe `staff` (oder den Schlüssel von
   `oidc_group_role_map` auf den Namen ändern, den dein Anbieter verwendet).
2. In `tinysesam.toml`: das `#` vor jeder `oidc_`-Zeile entfernen und `oidc_issuer` und `oidc_client_id` auf die Werte
   deines Anbieters setzen. Das Geheimnis steht nie in der Datei (`oidc_client_secret = "env:EX1_OIDC_CLIENT_SECRET"`).
3. In `docker-compose.yml`: das `#` vor `EX1_OIDC_CLIENT_SECRET` entfernen (Dienst `tinysesam`) und das Geheimnis in
   `.env` eintragen: `EX1_OIDC_CLIENT_SECRET=…`. Ohne es startet der Server nicht.
4. `docker compose up -d tinysesam`: Die Anmeldeseite bietet die Schaltfläche des Anbieters neben dem Passwort an. Die
   Anwendung sieht die Personen des Anbieters wie lokale: Die Rolle `ex1-staff` öffnet *Staff*, und die
   Berechtigungen, die ein Administrator ihr zuweist, gelten auch für sie.

## Was es zeigt

- **Anmeldung, Panel, Kontoseite** sind TinySesams eigene Seiten; die Anwendung hat keinen Anmeldecode.
- **Die Identität** kommt aus den `Remote-*`-Headern, angenommen nur aus dem Compose-Netz (`TS_TRUSTED_PROXY`) und
  geprüft vom Go-Gate-Client (Spezifikation Abschnitt 2.1).
- **Die Konto-API** (`spec/provisioning-api.md`): `GET /auth/api/users`, `POST /auth/api/users` mit
  `TinySesam-On-Behalf-Of` — der Person, die auf „Invite“ geklickt hat. Die Anwendung kann nur Personen mit der Rolle
  ihrer Erlaubnisliste anlegen (`ex1-member`) und fasst nie ein Konto an, das sie nicht angelegt hat.
- **Hülle oben** (T-103, Oberfläche „Hülle oben“): Jede Seite des Go-Programms lädt TinySesams Hüllen-Komponente vom
  eigenen Host (`<script src="/.tinysesam/shell.js" nonce=…>`, der Proxy reicht `/.tinysesam/*` an TinySesam weiter)
  und setzt `<ts-shell layout="top" current="/…">` an den Anfang von `<body>`. Die Leiste trägt den Rahmen der
  Anwendung aus `[forward_apps."…"]` (‹ Ex1 zurück zur Startseite, *Members* für Inhaber von `ex1.members.read`,
  *Staff* für die Rolle `ex1-staff`); das Element nennt sein Layout selbst (dasselbe wie `apps.ex1.layout`, T-144: ohne
  das Attribut kommt das Layout mit den Daten, und ein seitliches Layout verschiebt die Seite einmal); das Kontomenü
  führt zu TinySesams Kontoseite im Rahmen von Ex1. Die Seiten tragen eine strikte CSP mit frischer Nonce (Bilder auch
  von TinySesams Ursprung, für ein als Pfad angegebenes `brand_icon`, B-21) und färben sich nur mit TinySesams
  `--ts-*`-Tokens.

`tests/test_example_ex1.py` baut den Server aus dieser `tinysesam.toml` und macht die Aufrufe des Go-Programms; der
Workflow client-go baut und prüft das Programm. `tests/test_shell_browser.py` (Teil B) fährt den ganzen Stapel — diese
Konfiguration, das Go-Programm und einen Forward-Auth-Proxy, der tut, was die Caddy-Vorlage tut — in Chrome bei 375 und
1280 px, hell und dunkel. Seine Zelle B5 schaltet den Anbieter-Block ein (ein echter Anbieter auf einem Loopback-Port,
`tests/_test_idp.py`); `tests/test_server_config.py` baut den Server aus dem eingeschalteten Block.
