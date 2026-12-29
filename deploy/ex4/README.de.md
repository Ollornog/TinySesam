# Beispiel Ex4: eine Single-Page-Anwendung hinter dem TinySesam-Server, Oberfläche „headless“

> Deutsche Übersetzung von [`README.md`](README.md); maßgeblich ist die englische Fassung.

Eine Node-Anwendung (`clients/js/examples/ex4`) hinter dem TinySesam-Server, die **alles selbst zeichnet** — ihre
Navigation, ihre Dokumente und ihre eigene Einstellungsseite. Die Einstellungsseite ist eine Single-Page-App im Browser
(`examples/ex4/app.js`): Sie liest den Zustand des Kontos aus `/.tinysesam/account.json` auf dem eigenen Host der
Anwendung und **schreibt nichts**. Jede Änderung — Passwort, Authenticator-App, API-Schlüssel, verbundene Programme,
eine Sitzung beenden — ist ein Link auf eine von TinySesams **Aktionsseiten** (`/auth/act/<name>`, T-105), die im
Rahmen der Anwendung steht und mit dem Ergebnis zurückführt. Kein Passwort, kein Code und kein Schlüssel geht je durch
die Anwendung. Den Server richtet eine Datei ein, `tinysesam.toml` (`TINYSESAM_CONFIG`, T-97).

| Dienst | Was |
|---|---|
| `tinysesam` | der Server, gebaut aus diesem Checkout |
| `caddy` | der Proxy mit Forward-Auth, gebaut aus `deploy/forward-auth/caddy-gate`, mit `deploy/quickstart/Caddyfile` |
| `app` | das Node-Programm: die Identität aus den `Remote-*`-Headern (Header-Modus), die Einstellungsseite als Modul-Skript mit dem Build des Gate-Clients |

## Starten

1. `tinysesam.toml` anpassen: die Hostnamen (`base_url`, `trusted_redirect_hosts`, `[forward_apps."…"]`,
   `apps.docs.hosts`, `oauth_resources`). In `.env` neben die Compose-Datei schreiben: `TS_AUTH_HOST=auth.example.com`,
   `TS_APP_HOST=app.example.com` (`TS_TLS=internal` ist hier die Vorgabe: Caddys eigene CA, für einen Test; `acme` für
   echte Namen).
2. `docker compose up --build -d`, dann den ersten Administrator mit dem Einmal-Token übernehmen, das der Server
   geschrieben hat: `docker compose exec tinysesam python -c "print(open('/data/ex4.db.claim').read())"` und `https://<auth host>/auth/claim-admin`
   öffnen.
3. Im Panel: Konten mit der Rolle `docs-reader` anlegen und dieser Rolle `docs.read` geben (*Accounts → Permissions*);
   eine Teamleitung, die diese Konten in der Anwendung verwaltet, bekommt die Rolle `docs-admin`.
4. `https://<app host>/settings` öffnen: TinySesam bittet um die Anmeldung, dann zeigt die Anwendung deine
   Einstellungen. Jedes *Change*, *Manage* oder *End* öffnet TinySesams Aktionsseite im Rahmen der Anwendung; *Back to
   Documents* (oder *Done — back to Documents*) führt zu den Einstellungen zurück, die sagen, was geschehen ist, und den
   Zustand neu lesen.

## Mit einem Identitätsanbieter (optional)

`tinysesam.toml` trägt einen Block für einen OpenID-Connect-Anbieter, ausgeschaltet (T-162): Mit ihm melden sich die
Personen deines Anbieters neben den lokalen Konten auf derselben Anmeldeseite an (gemischte Konten), und die Gruppe
`docs` des Anbieters wird bei jeder Anmeldung zur Rolle `docs-reader` — und geht bei der nächsten, wenn der Anbieter
die Gruppe entzieht.

1. Beim Anbieter: ein vertraulicher Client (Code-Flow) mit der Redirect-URI `https://<auth host>/auth/oidc/callback`,
   der den Claim `groups` sendet (für einen Scope `groups`), und eine Gruppe `docs` (oder den Schlüssel von
   `oidc_group_role_map` auf den Namen ändern, den dein Anbieter verwendet).
2. In `tinysesam.toml`: das `#` vor jeder `oidc_`-Zeile entfernen und `oidc_issuer` und `oidc_client_id` auf die Werte
   deines Anbieters setzen. Das Geheimnis steht nie in der Datei (`oidc_client_secret = "env:EX4_OIDC_CLIENT_SECRET"`).
3. In `docker-compose.yml`: das `#` vor `EX4_OIDC_CLIENT_SECRET` entfernen (Dienst `tinysesam`) und das Geheimnis in
   `.env` eintragen: `EX4_OIDC_CLIENT_SECRET=…`. Ohne es startet der Server nicht.
4. `docker compose up -d tinysesam`: Die Anmeldeseite bietet die Schaltfläche des Anbieters neben dem Passwort an.
   Sobald `docs-reader` `docs.read` hält (*Starten*, Schritt 3), bekommen die Personen des Anbieters die Anwendung nach
   denselben Regeln wie lokale Leser.

## Was es zeigt

- **Headless** (T-105): Die Anwendung zeigt nie von sich aus eine Seite von TinySesam und hält kein Geheimnis. Sie
  liest `account.json` im Browser — gleicher Ursprung über den Proxy, nie serverseitig mit dem Cookie der Person — und
  baut jeden Link aus dessen Mitglied `actions` (und `sessions.items[].end`), mit `return` (ihre Einstellungsseite)
  und `state` (ein Wert, den sie ausgegeben hat und prüft, wenn die Person zurückkommt).
- **Der Gate-Client im Browser, ohne Bundler** (T-168): Die Seite liest `account.json`, die Verwaltungsdaten und den
  Weg zurück nur über die eigenen Funktionen des JS-Clients — `parseAccount`, `parseAdminAccounts`,
  `parseActionReturn` —, als Modul-Skripte aus dem Build des Clients importiert (`npm run build`, `dist/`), den das
  Programm unter `/assets/gate/` auf seinem eigenen Host ausliefert; das Abbild baut ihn in einer ersten Stufe. Die
  Seite normalisiert selbst nichts: Jedes Mitglied ist da, jede href geprüft oder `null`.
- **Der Weg zurück**: `ts_action`, `ts_result` (`done`, `cancelled`, `unavailable`) und `state` in der Query. Die Seite
  zeigt eine Meldung nur für einen `state`, den sie ausgegeben hat, und liest `account.json` neu — das Ergebnis ist ein
  Hinweis, kein Beweis.
- **Eine Sitzung beenden**: Jede andere Sitzung des Kontos hat einen Link *End* auf die Aktionsseite `session_end` mit
  dem Handle dieser Sitzung; die Seite fragt nach einer Bestätigung (und, wenn die letzte zu alt ist, zuerst nach einer
  frischen Anmeldebestätigung).
- **Jede eigene Aktion** (T-149): Benutzername, Adresse (angeboten, sobald ein Mailer eingerichtet ist, `smtp_host`),
  Passwort, PIN, Authenticator-App mit Wiederherstellungscodes, Passkeys, API-Schlüssel, App-Passwörter für diesen Host,
  Dienste (Kopplungscode), Sitzungen und verbundene Programme — jede auf ihrer Aktionsseite und zurück.
  `tests/test_headless_browser.py` fährt jede davon.
- **Vertrauenswürdige Browser** (T-212, `mfa_remember_days = 30`): Wer auf der TOTP-Seite „diesem Browser vertrauen“
  ankreuzt, sieht die vertrauenswürdigen Browser auf der Einstellungsseite (aus `sign_in.trusted_browsers` von
  `account.json`: Bezeichnung, bis wann, „dieser Browser“) und widerruft einen auf der Aktionsseite `trusted_browsers`
  und zurück.
- **Verwaltung** (T-147, T-106): Eine Person, die Konten im Bereich der Anwendung verwaltet — ein Administrator oder
  ein Inhaber der Delegiertenrolle `docs-admin` (`[admin_delegates.docs-admin]`: die Konten mit `docs-reader`, Bereich
  `docs`) —, sieht einen Abschnitt *Administration*. `account.json` nennt TinySesams Verwaltungsdaten genau diesen
  Personen (`admin.accounts`); die Seite liest `/.tinysesam/admin/accounts.json` im Browser, wie `account.json`, Seite
  für Seite (`links.next`), und zeichnet jedes Konto mit den Links, die TinySesam dafür anbietet: sperren, entsperren, Rollen, die
  Authenticator-App zurücksetzen, einen Schlüssel widerrufen, ein Programm trennen, eine Sitzung beenden, einen
  Anmeldelink (ein Delegierter bekommt sperren, entsperren, Rollen und den Anmeldelink). Die Anwendung führt keine Liste
  von Konten und liefert keine eigenen Daten. TinySesam nennt das Konto, fragt nach dem Passwort des Administrators
  (oder einem Code, einem Passkey, einer frischen Anmeldung beim Anbieter — T-156) für genau diese eine Aktion und
  entscheidet, wer handeln darf; der Anmeldelink wird nur auf seiner Seite gezeigt. Gib einem Administrator nichts
  weiter, einem Delegierten die Rolle `docs-admin`.
- **Eigene Ereignisse und Schlüssel** (T-106): Die Einstellungsseite listet die letzten Ereignisse des Kontos („war
  ich das?“) und seine API-Schlüssel nach Namen, aus `account.json`.
- Die Seiten tragen eine strikte CSP mit frischer Nonce (`connect-src 'self'`, `form-action 'none'`: Die Anwendung
  sendet überhaupt kein Formular) und färben sich nur mit TinySesams `--ts-*`-Tokens (`/.tinysesam/shell.css`).

`tests/test_headless_browser.py` fährt den ganzen Stapel — diese Konfiguration, das Node-Programm und einen
Forward-Auth-Proxy, der tut, was die Caddy-Vorlage tut — in Chrome bei 375 und 1280 px, hell und dunkel. Seine Zelle X9
schaltet den Anbieter-Block ein (ein echter Anbieter auf einem Loopback-Port, `tests/_test_idp.py`);
`tests/test_server_config.py` baut den Server aus dem eingeschalteten Block.
