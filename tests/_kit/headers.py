"""Shared checks for HTTP responses: security headers and cookie flags.

This file is copied here by `repokit sync` — do not edit by hand.

**No network, no dependencies, no process start.** stdlib only — like `hygiene.py`.
That is the seam: this module knows only the RULES and is handed the finished response.
Obtaining the response (starting the app, sending a request) is the business of the
repo, which starts the app anyway. That keeps the kit pure and still
testable — the same pattern as `pruefe_private_infrastruktur(root, dateien)`, where the
repo supplies the `git ls-files` list.

**Every check returns a list of violations, it does not raise** — as everywhere
in the kit, so that `assert not pruefe_...()` and `r.check(name, not pruefe_...())` both work.

Delimitation, important when wiring: What the APP is responsible for (cookie flags, CSP if
it builds it itself) belongs in the repo suite. What the REVERSE PROXY sets (HSTS, TLS)
an app suite cannot see at all — a smoke test against the deployed
instance checks that. `pruefe_hsts` is ready here anyway: the same assert, another level.

NOTE: The finding texts (German, e.g. `<header>: fehlt`) are literal: endpoint-check stores them in its baseline
and compares them exactly, so they are not translated here.
"""
from __future__ import annotations

import re


# Stage 3 (M-1): case count per check. Loaded individually by path there is no package and thus
# no counting — then everything stays as before.
try:
    from .hygiene import mit_fallzahl, zaehle_fall
except ImportError:  # pragma: no cover — only when loading without a package
    def mit_fallzahl(name, fn):
        return fn

    def zaehle_fall(n=1):
        return None

# Referrer values that do not give a full URL to foreign hosts.
SICHERE_REFERRER = ("no-referrer", "same-origin", "strict-origin",
                    "strict-origin-when-cross-origin", "no-referrer-when-downgrade")

# What an app can and should set itself. HSTS is deliberately NOT in it (proxy business).
# Tuple = one of the values suffices; True = must be present, content does not matter.
STANDARD_POLICY: dict = {
    "x-content-type-options": "nosniff",
    "x-frame-options": ("deny", "sameorigin"),
    "referrer-policy": SICHERE_REFERRER,
    "content-security-policy": True,
}

# A header whose value contains a version number reveals the attack surface.
_VERSION = re.compile(r"\d+\.\d+")


# ---------------------------------------------------------------------------
# Reading in

def rohe_set_cookie(response) -> list[str]:
    """All `Set-Cookie` lines of a response, whichever client built it.

    httpx calls it `get_list`, starlette `getlist`. Both occur: one is the
    response of a TestClient, the other a directly built `Response`. Deliberately does not
    duplicate httpx — only attributes are asked for here, nothing is imported.
    """
    h = response.headers
    if hasattr(h, "get_list"):
        return list(h.get_list("set-cookie"))
    if hasattr(h, "getlist"):
        return list(h.getlist("set-cookie"))
    # Last resort: a single header as a string. Several cookies would already be
    # merged here and no longer safely separable -> better to claim nothing.
    einer = h.get("set-cookie")
    return [einer] if einer else []


def parse_set_cookie(zeilen: list[str]) -> dict:
    """`Set-Cookie` lines → {name: {"_wert": …, "httponly": True, "samesite": "lax", …}}.

    Attribute names lower-cased. Flags without a value (HttpOnly, Secure) become `True`,
    so that `attrs.get("httponly") is True` and `"httponly" not in attrs` are both clearly readable.
    The cookie value is under `_wert` (not a real attribute, hence the underscore).

    Deliberately the RAW header and not the client's cookie jar: a jar discards attributes
    and does not even store Secure cookies over http://. One would then check what the
    client kept — not what the app sent.
    """
    out: dict = {}
    for zeile in zeilen:
        teile = [t.strip() for t in str(zeile).split(";")]
        if not teile or "=" not in teile[0]:
            continue
        name, _, wert = teile[0].partition("=")
        attrs: dict = {"_wert": wert}
        for t in teile[1:]:
            if not t:
                continue
            k, _, v = t.partition("=")
            attrs[k.strip().lower()] = v.strip() if v else True
        out[name.strip()] = attrs
    return out


def _normalisiere(headers) -> dict:
    """Header mapping → {lower-cased name: value}. Handles dict and header objects."""
    roh = dict(headers.items()) if hasattr(headers, "items") else dict(headers)
    return {str(k).lower(): v for k, v in roh.items()}


# ---------------------------------------------------------------------------
# Cookies

def pruefe_cookie_flags(gesetzt: dict, erwartung: dict) -> list[str]:
    """Check the flags of every SET cookie against its expectation.

    `gesetzt`     — output of `parse_set_cookie()`.
    `erwartung`   — {cookie_name: {"httponly": True, "secure": True, "samesite": "lax"}}
        True  → flag MUST be present
        False → flag must NOT be present
        str   → attribute must have this value (compared case-insensitively)

    Why an own expectation per cookie instead of one rule for all: A double-submit
    CSRF cookie MUST be readable by JavaScript, so it must precisely not be HttpOnly.
    A blanket "all cookies HttpOnly" would nag at exactly the right cookie —
    and whoever then softens the test loses it for the cookies that matter.

    A set cookie WITHOUT an entry in `erwartung` is a violation: Whoever introduces a new
    cookie should have to explain its flags. Whether a cookie has to be set at all
    is checked by the caller — that depends on the response, not on the policy.
    """
    verstoesse: list[str] = []
    zaehle_fall(len(gesetzt))
    for name, attrs in sorted(gesetzt.items()):
        if name not in erwartung:
            verstoesse.append(f"{name}: gesetzt, aber ohne Erwartung — Flags deklarieren")
            continue
        for flag, soll in sorted(erwartung[name].items()):
            ist = attrs.get(flag)
            if soll is True and ist is not True:
                verstoesse.append(f"{name}: {flag} fehlt")
            elif soll is False and flag in attrs:
                verstoesse.append(f"{name}: {flag} gesetzt, darf hier nicht sein")
            elif isinstance(soll, str) and str(ist or "").lower() != soll.lower():
                verstoesse.append(f"{name}: {flag}={ist!r}, erwartet {soll!r}")
    return verstoesse


# ---------------------------------------------------------------------------
# Header

def pruefe_security_header(headers, policy: dict | None = None) -> list[str]:
    """Check response headers against a policy. Without `policy`, `STANDARD_POLICY` applies.

    Policy values: `True` = must be there · `str` = exactly this value (case-insensitive) ·
    tuple/list = one of them suffices.
    """
    regeln = STANDARD_POLICY if policy is None else policy
    h = _normalisiere(headers)
    verstoesse: list[str] = []
    zaehle_fall(len(h))
    for name, soll in sorted(regeln.items()):
        ist = h.get(name.lower())
        if ist is None:
            verstoesse.append(f"{name}: fehlt")
            continue
        wert = str(ist).strip().lower()
        if soll is True:
            continue
        if isinstance(soll, str):
            if wert != soll.lower():
                verstoesse.append(f"{name}: {ist!r}, erwartet {soll!r}")
        elif not any(wert == str(s).lower() for s in soll):
            verstoesse.append(f"{name}: {ist!r}, erwartet einen von {list(soll)!r}")
    return verstoesse


def pruefe_csp(csp: str) -> list[str]:
    """Check a Content-Security-Policy for the holes that make it ineffective.

    No complete bypass check (Google's csp-evaluator would be that, npm-only and
    thus out of place here) — but the four mistakes that turn a CSP into a dummy.
    """
    verstoesse: list[str] = []
    if not csp or not csp.strip():
        return ["CSP: leer"]
    zaehle_fall()
    text = csp.lower()
    direktiven = {}
    for teil in text.split(";"):
        teil = teil.strip()
        if not teil:
            continue
        name, *werte = teil.split()
        direktiven[name] = werte

    skript = direktiven.get("script-src", direktiven.get("default-src", []))
    if "'unsafe-inline'" in skript:
        verstoesse.append("CSP: script-src erlaubt 'unsafe-inline' — hebt den XSS-Schutz auf")
    if "'unsafe-eval'" in skript:
        verstoesse.append("CSP: script-src erlaubt 'unsafe-eval'")
    if "*" in skript:
        verstoesse.append("CSP: script-src erlaubt jede Quelle (*)")
    if "default-src" not in direktiven and "script-src" not in direktiven:
        verstoesse.append("CSP: weder default-src noch script-src — greift für Skripte nicht")
    return verstoesse


def pruefe_hsts(wert: str | None, min_alter: int = 15768000) -> list[str]:
    """Check Strict-Transport-Security. Belongs on the proxy/deploy level, not in an app suite.

    `min_alter` = 6 months in seconds — the threshold from which an HSTS header is usually
    considered complete; a too-short max-age leaves exactly the window open that HSTS
    is meant to close.
    """
    if not wert:
        return ["HSTS: fehlt"]
    zaehle_fall()
    m = re.search(r"max-age\s*=\s*(\d+)", str(wert).lower())
    if not m:
        return [f"HSTS: kein max-age in {wert!r}"]
    alter = int(m.group(1))
    if alter < min_alter:
        return [f"HSTS: max-age={alter} < {min_alter} (zu kurz)"]
    return []


def pruefe_kein_versions_leak(headers) -> list[str]:
    """Headers that give away a version number (`Server`, `X-Powered-By`).

    A version in the header saves an attacker the fingerprinting: He no longer has to
    guess which CVE list to try.
    """
    h = _normalisiere(headers)
    verstoesse = []
    zaehle_fall(len(h))
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        wert = h.get(name)
        if wert and _VERSION.search(str(wert)):
            verstoesse.append(f"{name}: {wert!r} verrät eine Version")
    return verstoesse


# Every check of this module counts its cases (M-1, stage 3) — evaluation: hygiene.pruefe_etwas_gesehen.
pruefe_cookie_flags = mit_fallzahl("headers.pruefe_cookie_flags", pruefe_cookie_flags)
pruefe_security_header = mit_fallzahl("headers.pruefe_security_header", pruefe_security_header)
pruefe_csp = mit_fallzahl("headers.pruefe_csp", pruefe_csp)
pruefe_hsts = mit_fallzahl("headers.pruefe_hsts", pruefe_hsts)
pruefe_kein_versions_leak = mit_fallzahl("headers.pruefe_kein_versions_leak", pruefe_kein_versions_leak)
