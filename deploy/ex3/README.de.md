# Beispiel Ex3: eine Node-Anwendung hinter dem TinySesam-Server, Oberfläche „hybrid“

> Deutsche Übersetzung von [`README.md`](README.md); maßgeblich ist die englische Fassung.

Eine Node-Anwendung (`clients/js/examples/ex3`) hinter dem TinySesam-Server mit **gemischten Konten**: die Personen
eines OIDC-Identitätsanbieters (ihre `team-*`-Gruppen werden zu Rollen, T-102) und lokale Konten von TinySesam, auf
derselben Anmeldeseite. Die Anwendung zeichnet ihre **eigene Navigation** — *Documents*, *About* und einen Link
*Account* — und überlässt alles am Konto **TinySesams Bereich** (`/auth/area?app=docs`, T-104), gerahmt mit Name,
Symbol und Links der Anwendung, mit einem Weg zurück. Keine Zeile Python in der Anwendung. Den Server richtet eine
Datei ein, `tinysesam.toml` (`TINYSESAM_CONFIG`, T-97).

| Dienst | Was |
|---|---|
| `tinysesam` | der Server, gebaut aus diesem Checkout |
| `caddy` | der Proxy mit Forward-Auth, gebaut aus `deploy/forward-auth/caddy-gate`, mit `deploy/quickstart/Caddyfile` |
| `app` | das Node-Programm: die Identität und `Remote-Permissions` aus den `Remote-*`-Headern (Header-Modus) |

## Starten

1. `tinysesam.toml` anpassen: die Hostnamen (`base_url`, `trusted_redirect_hosts`, `[forward_apps."…"]`,
   `apps.docs.hosts`) und den Anbieter (`oidc_issuer`, `oidc_client_id`; der Anbieter erlaubt die Redirect-URI
   `https://<auth host>/auth/oidc/callback` und sendet den Claim `groups`). In `.env` neben die Compose-Datei
   schreiben: `TS_AUTH_HOST=auth.example.com`, `TS_APP_HOST=app.example.com`, `EX3_OIDC_CLIENT_SECRET=…`
   (`TS_TLS=internal` ist hier die Vorgabe: Caddys eigene CA, für einen Test; `acme` für echte Namen).
2. `docker compose up --build -d`, dann den ersten Administrator mit dem Einmal-Token übernehmen, das der Server
   geschrieben hat: `docker compose exec tinysesam python -c "print(open('/data/ex3.db.claim').read())"` und `https://<auth host>/auth/claim-admin`
   öffnen.
3. Im Panel (*Accounts → Permissions*): `docs.read` der Rolle `team-docs` geben (sie erscheint, sobald sich eine
   Person dieser Gruppe angemeldet hat) und der lokalen Rolle `docs-local`; lokale Konten mit `docs-local` nach
   Belieben anlegen.
4. `https://<app host>/` öffnen: TinySesam bittet um die Anmeldung (*Sign in to Documents* mit dem Symbol der
   Anwendung), die Anwendung listet die Dokumente für einen Inhaber von `docs.read`. *Account* öffnet den Bereich.

## Was es zeigt

- **Hybrid** (T-104): die eigene Navigation der Anwendung, ein Link *Account* zu
  `https://<auth host>/auth/area?app=docs`. Der Bereich zeigt die Kacheln des eigenen Kontos — Konto, Sicherheit,
  Sitzungen, für einen Administrator das Panel — im Rahmen von `[forward_apps."app.example.com"]` mit dem Symbol aus
  `apps.docs.icon` (ADR-19) und „Back to Documents“. Jede Kachel öffnet TinySesams Kontoseite im selben Rahmen. Der
  Bereich liegt auf TinySesams Ursprung, nie auf dem der Anwendung.
- **Gemischte Konten und Rollenabgleich mit dem Anbieter** (T-102): Eine Gruppe, die der Anbieter sendet, wird bei der
  Anmeldung zur Rolle und geht bei der nächsten Anmeldung oder bei der erneuten Prüfung der Sitzung beim Anbieter
  (`oidc_session_refresh_minutes`); ein lokales Konto hält die lokale Rolle `docs-local`. Beide lesen über dieselbe
  Berechtigung `docs.read`.
- **Die Identität** kommt aus den `Remote-*`-Headern, angenommen nur aus dem Compose-Netz (`TS_TRUSTED_PROXY`) und
  geprüft vom JS-Gate-Client (Spezifikation Abschnitt 2.1); die Dokumente brauchen `docs.read` in
  `Remote-Permissions`.
- Die Seiten tragen eine strikte CSP mit frischer Nonce und färben sich nur mit TinySesams `--ts-*`-Tokens
  (`/.tinysesam/shell.css`).

`tests/test_example_ex3.py` baut den Server aus dieser `tinysesam.toml` und spielt den Rollenabgleich mit einem
nachgebildeten Anbieter durch; `tests/test_hybrid_browser.py` fährt den ganzen Stapel — diese Konfiguration, das
Node-Programm und einen Forward-Auth-Proxy, der tut, was die Caddy-Vorlage tut — in Chrome bei 375 und 1280 px, hell und
dunkel.
