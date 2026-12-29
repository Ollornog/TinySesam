"""Sliding session lifetime (T-268): with `session_ttl_sliding` every visit renews the lifetime.

`session_ttl_hours` (with "stay signed in") and `session_ttl_transient_hours` then count from the last request with
the session, not from the sign-in; `session_max_days` is the optional hard cap from the sign-in. Time is moved by
backdating the session row, like the inactivity tests of `test_t13_decisions.py`.

  L1  default: the lifetime is fixed, a visit does not extend it
  L2  sliding: a visit pushes the expiry to a full lifetime from now; 30 days without one sign out (row deleted)
  L3  sliding without "stay signed in": the transient lifetime slides
  L4  the hard cap from the sign-in holds, also against visits
  L5  a half session (factor missing) and a superseded token in its grace period never slide
  L6  at most one write a minute
  L7  Max-Age of the persistent cookie: the lifetime / 400 days / the rest up to the cap
  L8  a visit through an application behind the gate slides; the connection cookie follows the cookie rule
  L9  configuration check: bounds and the two warnings
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import config_check  # noqa: E402
from tinysesam.store import now as store_now  # noqa: E402
from _kit.report import Report  # noqa: E402

r = Report("T-268 sliding session lifetime")
PW = "Sliding-Probe-Password-47"
DAY = 86400


def _app(**cfg):
    base = dict(
        db_path=str(Path(tempfile.mkdtemp()) / "t.db"),
        cookie_secure=False,
        csrf_enabled=False,
        base_url="http://testserver",
        passkey_enabled=False,
    )
    base.update(cfg)
    auth = TinySesam(TinySesamConfig(**base))
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/inside")
    def _inside(user=Depends(auth.require())):
        return {"ok": True}

    return auth, app


def sign_in(app, name, remember=True):
    c = TestClient(app)
    data = {"username": name, "password": PW}
    if remember:
        data["remember"] = "1"
    res = c.post("/auth/login", data=data, follow_redirects=False)
    assert res.status_code in (302, 303), (res.status_code, res.text[:200])
    return c, res


def row(auth, name):
    return auth.store._one(
        "SELECT s.* FROM session s JOIN users u ON u.id = s.user_id WHERE u.username=? AND s.successor IS NULL",
        (name,),
    )


def age(auth, name, sec):
    """Let `sec` seconds pass for the session: its sign-in, its last visit and its expiry move into the past."""
    auth.store._exec(
        "UPDATE session SET created_at = created_at - ?, last_seen = last_seen - ?, expires_at = expires_at - ? "
        "WHERE user_id = (SELECT id FROM users WHERE username=?)",
        (sec, sec, sec, name),
    )


def inside(c):
    return c.get("/inside", follow_redirects=False).status_code == 200


def max_age(res):
    for v in res.headers.get_list("set-cookie"):
        if v.startswith("tinysesam_session="):
            for part in v.split(";"):
                if part.strip().lower().startswith("max-age="):
                    return int(part.strip().split("=", 1)[1])
            return None
    raise AssertionError(f"no session cookie in {res.headers.get_list('set-cookie')}")


# ── L1: default — fixed lifetime ────────────────────────────────────────────────────────────────
auth, app = _app(session_ttl_hours=24 * 30)
auth.create_user("fixed", password=PW)
c, res = sign_in(app, "fixed")
expiry = row(auth, "fixed")["expires_at"]
age(auth, "fixed", 10 * DAY)
r.check("L1 default: signed in after 10 days", inside(c))
r.check(
    "L1 … the visit does not extend the fixed lifetime",
    row(auth, "fixed")["expires_at"] == expiry - 10 * DAY,
    str(row(auth, "fixed")["expires_at"] - (expiry - 10 * DAY)),
)
r.check("L7 default: the persistent cookie carries the lifetime", max_age(res) == 30 * DAY, str(max_age(res)))

# ── L2: sliding with "stay signed in" ───────────────────────────────────────────────────────────
auth, app = _app(session_ttl_hours=24 * 30, session_ttl_sliding=True)
auth.create_user("ann", password=PW)
auth.create_user("ben", password=PW)
c, res = sign_in(app, "ann")
r.check(
    "L7 sliding without a cap: the cookie lives 400 days (the browser's limit)",
    max_age(res) == 400 * DAY,
    str(max_age(res)),
)
age(auth, "ann", 29 * DAY + 23 * 3600)  # an hour before the end of the first 30 days
r.check("L2 sliding: still in an hour before the end", inside(c))
s = row(auth, "ann")
r.check(
    "L2 … the visit renews the expiry to 30 days from now",
    abs(s["expires_at"] - (store_now() + 30 * DAY)) <= 2,
    str(s["expires_at"] - store_now()),
)
age(auth, "ann", 29 * DAY + 23 * 3600)
r.check("L2 … and again: 59 days after the sign-in, never 30 in one stretch without a visit", inside(c))
age(auth, "ann", 30 * DAY + 60)
r.check("L2 30 days without a visit sign out", not inside(c))
r.check("L2 … the row is deleted, not only refused", row(auth, "ann") is None)

# ── L3: sliding without "stay signed in" ────────────────────────────────────────────────────────
auth3, app3 = _app(session_ttl_transient_hours=12, session_idle_minutes=0, session_ttl_sliding=True)
auth3.create_user("brief", password=PW)
c3, res3 = sign_in(app3, "brief", remember=False)
r.check("L3 without “stay signed in” a session cookie (no Max-Age)", max_age(res3) is None, str(max_age(res3)))
age(auth3, "brief", 11 * 3600)
r.check("L3 after 11 h still in", inside(c3))
age(auth3, "brief", 11 * 3600)
r.check("L3 … 22 h after the sign-in still in: the transient lifetime slides", inside(c3))
age(auth3, "brief", 12 * 3600 + 60)
r.check("L3 12 h without a visit sign out", not inside(c3))

# ── L4: the hard cap ────────────────────────────────────────────────────────────────────────────
auth4, app4 = _app(session_ttl_hours=24 * 30, session_ttl_sliding=True, session_max_days=45)
auth4.create_user("capped", password=PW)
c4, res4 = sign_in(app4, "capped")
r.check("L7 with a cap: the cookie lives up to the cap", abs(max_age(res4) - 45 * DAY) <= 2, str(max_age(res4)))
age(auth4, "capped", 25 * DAY)
r.check("L4 after 25 days in", inside(c4))
s = row(auth4, "capped")
r.check(
    "L4 … the expiry slides only up to the cap (45 days from the sign-in, not 30 from now)",
    s["expires_at"] == s["created_at"] + 45 * DAY,
    str(s["expires_at"] - s["created_at"]),
)
age(auth4, "capped", 19 * DAY)
r.check("L4 44 days after the sign-in, 19 after the visit: in", inside(c4))
age(auth4, "capped", DAY + 60)
r.check("L4 past the cap: out, though the last visit was a day ago", not inside(c4))
r.check(
    "L4 the cap also bounds the first lifetime (cap below session_ttl_hours)",
    _app(session_ttl_hours=24 * 60, session_ttl_sliding=True, session_max_days=45)[0]._ttl(True) == 45 * DAY,
)

# ── L5: half sessions and superseded tokens ─────────────────────────────────────────────────────
auth5, app5 = _app(
    session_ttl_hours=24 * 30, session_ttl_sliding=True, session_idle_minutes=0, login_chain=["password", "totp"]
)
auth5.create_user("half", password=PW)
token = auth5.store.create_session(
    auth5.store._one("SELECT id FROM users WHERE username='half'")["id"], 30 * DAY, False, "password", remember=True
)
age(auth5, "half", 10 * DAY)
before = auth5.store._one("SELECT expires_at FROM session")["expires_at"]
auth5.store.get_session(token)
r.check(
    "L5 a half session (factor missing) does not slide",
    auth5.store._one("SELECT expires_at FROM session")["expires_at"] == before,
)

auth6, app6 = _app(session_ttl_hours=24 * 30, session_ttl_sliding=True, session_rotation_grace_sec=30)
auth6.create_user("rot", password=PW)
c6, _ = sign_in(app6, "rot")
old = c6.cookies.get("tinysesam_session")
handle = auth6.store.session_hash(old)
age(auth6, "rot", 2 * DAY)
auth6.store.rotate_session(handle, mercy_sec=30)
grace = auth6.store._one("SELECT expires_at, last_seen FROM session WHERE token_hash=?", (handle,))
auth6.store._exec("UPDATE session SET last_seen = last_seen - 120 WHERE token_hash=?", (handle,))
r.check("L5 the superseded token still works in its grace period", auth6.store.get_session(old) is not None)
r.check(
    "L5 … but does not slide past it",
    auth6.store._one("SELECT expires_at FROM session WHERE token_hash=?", (handle,))["expires_at"]
    == grace["expires_at"],
)

# ── L6: at most one write a minute ──────────────────────────────────────────────────────────────
auth7, app7 = _app(session_ttl_hours=24 * 30, session_ttl_sliding=True)
auth7.create_user("calm", password=PW)
c7, _ = sign_in(app7, "calm")
age(auth7, "calm", DAY)
inside(c7)
first = row(auth7, "calm")["expires_at"]
auth7.store._exec("UPDATE session SET expires_at = expires_at - 30")  # would be raised again by a second write
inside(c7)
r.check("L6 a second request in the same minute writes nothing", row(auth7, "calm")["expires_at"] == first - 30)

# ── L8: a visit through the gate (connection of an application host, T-26) ──────────────────────
GW, APP = "https://auth.example.com", "https://app.example.com"


def gate_auth(**cfg):
    a = TinySesam(
        TinySesamConfig(
            csrf_enabled=False,
            db_path=os.path.join(tempfile.mkdtemp(), "g.db"),
            passkey_enabled=False,
            oidc_enabled=False,
            forward_auth_enabled=True,
            base_url=GW,
            trusted_redirect_hosts=["app.example.com"],
            gate_token_enabled=True,
            gate_link_enabled=True,
            forward_apps={"app.example.com": {"name": "App", "login": "page"}},
            session_ttl_hours=24 * 30,
            **cfg,
        )
    )
    fa = FastAPI()
    fa.include_router(a.router())
    a.create_user("gina", password=PW)
    return a, fa


def couple(fa):
    gw, app = TestClient(fa, base_url=GW), TestClient(fa, base_url=APP)

    def place(res):
        return res.headers.get("location") or ""

    s = app.get("/.tinysesam/start?rd=/page", follow_redirects=False)
    a = gw.get(urlsplit(place(s)).path + "?" + urlsplit(place(s)).query, follow_redirects=False)
    nxt = parse_qs(urlsplit(place(a)).query)["next"][0]
    gw.post(
        "/auth/login",
        data={"username": "gina", "password": PW, "remember": "1", "next": nxt},
        follow_redirects=False,
    )
    a = gw.get(nxt, follow_redirects=False)
    code = parse_qs(urlsplit(place(a)).query)["code"][0]
    cb = app.get(f"/.tinysesam/callback?code={code}", follow_redirects=False)
    link = [v for v in cb.headers.get_list("set-cookie") if v.startswith("__Host-tinysesam_link=")]
    assert link, cb.headers.get_list("set-cookie")
    seconds = int(link[0].split("Max-Age=")[1].split(";")[0])
    return app, seconds


def check(app):
    return app.get(
        "/auth/forward",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "app.example.com", "X-Forwarded-Uri": "/page"},
    ).status_code


ga, gfa = gate_auth(session_ttl_sliding=True)
gapp, seconds = couple(gfa)
r.check("L8 the connection cookie of a sliding session lives 400 days", seconds == 400 * DAY, str(seconds))
r.check("L8 the application host passes the gate", check(gapp) == 200)
age(ga, "gina", 29 * DAY)
r.check("L8 29 days later the gate still lets in", check(gapp) == 200)
s = ga.store._one("SELECT expires_at FROM session")
r.check(
    "L8 … and that visit renewed the session at the gateway",
    abs(s["expires_at"] - (store_now() + 30 * DAY)) <= 2,
    str(s["expires_at"] - store_now()),
)
age(ga, "gina", 30 * DAY + 60)
r.check("L8 30 days without any visit: the gate refuses", check(gapp) != 200)
gf, gffa = gate_auth()
_, seconds = couple(gffa)
r.check(
    "L8 fixed lifetime: the connection cookie lives the rest of the session", abs(seconds - 30 * DAY) <= 2, str(seconds)
)

# ── L9: configuration check ─────────────────────────────────────────────────────────────────────
db = str(Path(tempfile.mkdtemp()) / "c.db")
try:
    TinySesam(TinySesamConfig(db_path=db, session_ttl_sliding=True, session_max_days=401))
    refused = False
except ConfigError:
    refused = True
r.check("L9 session_max_days above 400 is refused", refused)
warns = config_check.check_config(TinySesamConfig(db_path=db, session_max_days=90))[1]
r.check(
    "L9 a cap without sliding warns (no effect)", any("session_max_days=90 without" in w for w in warns), str(warns)
)
warns = config_check.check_config(
    TinySesamConfig(db_path=db, session_ttl_sliding=True, session_ttl_hours=24 * 30, session_max_days=30)
)[1]
r.check("L9 a cap not longer than the lifetime warns", any("cannot slide" in w for w in warns), str(warns))
warns = config_check.check_config(
    TinySesamConfig(db_path=db, session_ttl_sliding=True, session_ttl_hours=24 * 30, session_max_days=180)
)[1]
r.check("L9 a sensible combination stays quiet", not any("session_max_days" in w for w in warns), str(warns))

# (Mutation probes: the write of `expires_at` in `get_session_by_handle` removed → L2 "renews", L3, L8 red; the cap
#  removed → L4 red; the `mfa_ok`/`successor` condition removed → L5 red; `_cookie_max_age` returning the lifetime
#  → L7/L8 400 days red; `_ttl` without the cap → L4 "first lifetime" red. All five measured on 2026-12-29.)

sys.exit(r.done())
