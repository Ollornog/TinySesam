"""T-121: fuzzing of the text checks — redirect targets and the escaping of the built-in pages.

12. `next_targets` — `security.safe_next`, `TinySesam.safe_next` and `link_next_ok` (the `next` of the account API's
    sign-in link) with any text: whatever they keep, a browser (WHATWG URL: tab and newline removed, `\\` read as `/`)
    resolves to TinySesam's own host or a trusted one; `link_next_ok` passes a value only unchanged under the same rule.
    `approval_return_url_ok` with any text: what it allows is absolute https (http only to loopback), without user
    part, query or fragment.
13. `templates` — the built-in pages rendered with any text in every field the page shows: no element and no attribute
    comes out of a value (the markers of `_fuzz.NASTY` inside quotes, `</script>`, comments).

Harness and run modes: `tests/_fuzz.py`.
"""

import html.parser
import os
import re
import sys
import tempfile
from urllib.parse import urljoin, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("hypothesis", extra="test")

import _fuzz  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig, config_check, security  # noqa: E402
from tinysesam._config_check_apps import approval_return_url_ok  # noqa: E402

BASE = "https://auth.example.com"
PAGE = BASE + "/auth/login"
HOSTS = ["auth.example.com", "app.example.com"]

auth = TinySesam(
    TinySesamConfig(
        lang="en",
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        base_url=BASE,
        trusted_redirect_hosts=["app.example.com"],
        forward_auth_enabled=True,
        forward_apps={"app.example.com": {"name": "Doc Hub"}},
    )
)


# ---------- 12. redirect targets ----------


def browser_host(target: str) -> str:
    """The host a browser navigates to for `location.href = target` on a TinySesam page (WHATWG URL: leading and
    trailing C0 controls and spaces stripped, every tab and newline removed, `\\` = `/` in http(s))."""
    cleaned = re.sub(r"[\t\n\r]", "", target.strip("".join(map(chr, range(0x21))))).replace("\\", "/")
    try:
        return (urlsplit(urljoin(PAGE, cleaned)).hostname or "").lower().rstrip(".")
    except ValueError:
        return "<unparsable>"


# The oracle must see the difference, or the target proves nothing.
assert browser_host("/account") == "auth.example.com" and browser_host("/\t/evil.example") == "evil.example"
assert browser_host("https://evil.example\\@app.example.com/") == "evil.example"

NEXT_SEEDS = _fuzz.corpus("next_targets")
NEXT_INPUTS = st.one_of(
    _fuzz.mutated(NEXT_SEEDS, max_edits=3),
    _fuzz.text(40),
    st.builds(
        "".join,
        st.lists(
            st.sampled_from(
                [
                    "/",
                    "\\",
                    ".",
                    "@",
                    ":",
                    "evil.example",
                    "app.example.com",
                    "https:",
                    "\t",
                    "%2f",
                    "?",
                    "#",
                    "//",
                    " ",
                ]
            ),
            max_size=8,
        ),
    ),
)
FALLBACK = "/fallback"


def kept_ok(value: str, kept: str, what: str) -> None:
    if kept == FALLBACK:
        return
    assert browser_host(kept) in HOSTS, f"{what}({value!r}) kept {kept!r} — a browser goes to {browser_host(kept)!r}"
    assert "\\" not in kept and not any(ord(z) < 0x20 or ord(z) == 0x7F for z in kept), (what, value, kept)


def check_next(value: str, safe=security.safe_next) -> None:
    kept_ok(value, safe(value, FALLBACK, HOSTS), "security.safe_next")
    own = auth.safe_next(value)
    if own != auth.cfg.login_redirect:
        kept_ok(value, own, "TinySesam.safe_next")
    if config_check.link_next_ok(auth.cfg, value):
        kept_ok(value, value, "link_next_ok")
    if approval_return_url_ok(value):
        p = urlsplit(value)
        assert p.scheme == "https" or (p.scheme == "http" and p.hostname in ("127.0.0.1", "::1", "localhost")), value
        assert p.hostname and "@" not in p.netloc and not p.query and not p.fragment, value
        assert browser_host(value) == (p.hostname or "").lower().rstrip("."), (value, browser_host(value))


# ---------- 13. escaping of the built-in pages ----------


class Elements(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.names = set()

    def handle_starttag(self, tag, attrs):
        self.names.add(tag)
        self.names.update(a for a, _ in attrs)

    handle_startendtag = handle_starttag


def injected(page: str) -> set:
    p = Elements()
    p.feed(page)
    p.close()
    return {n for n in p.names if n.startswith("zq")}


#: No lone surrogates in page values: no request brings one any more (query and form decode with replacement, JSON
#: bodies refuse it since T-121 — `security.json_body`, fuzzed by the HTTP suite); a page could not even encode it.
T = (_fuzz.text(50) | _fuzz.marked()).map(lambda s: "".join(z for z in s if not 0xD800 <= ord(z) <= 0xDFFF))
#: page → its text fields (each gets a generated value), plus fixed values the page needs.
PAGES = {
    "error": (("message",), {"code": 404}),
    "login": (("next", "error", "warn"), {}),
    "totp": (("next", "error"), {}),
    "register": (("next", "invite", "email", "error"), {}),
    "magic_request": (("next", "error"), {}),
    "forgot": (("error",), {}),
    "reset": (("token", "error"), {}),
    "gate_logout": (("app_name", "next"), {"scope": ""}),
    "gate_logged_out": (("app_name", "again_url"), {}),
    "gateway_home": (("user_name",), {}),
    "resource_unlock": (("name", "label", "next", "error"), {"kind": "password"}),
    "reauth": (("next", "error", "username"), {"methods": []}),
    "pin": (("next", "error", "username"), {}),
    "oauth_return": (("url", "client_name"), {}),
    "oauth_consent": (
        ("txn", "client_name", "client_id", "redirect_host", "resource", "resource_name"),
        {"scope": ["mcp"], "offline": True, "access_minutes": 60, "idle_days": 30, "max_days": 90},
    ),
    "qr_login": (("code", "secret", "approve_url", "next", "error", "match"), {"qr": None, "expires_at": 1767225600}),
}
TEMPLATE_INPUTS = st.sampled_from(sorted(PAGES)).flatmap(
    lambda page: st.tuples(st.just(page), st.fixed_dictionaries({f: T for f in PAGES[page][0]}), T)
)


def check_template(drawn, render=None) -> None:
    page, values, username = drawn
    ctx = {**PAGES[page][1], **values}
    if page == "oauth_consent":
        ctx["user"] = {"username": username}
        ctx["scope"] = ["mcp", username]
    out = (render or auth.render_page)(page, **ctx)
    text = out.body.decode("utf-8") if hasattr(out, "body") else str(out)
    bad = injected(text)
    assert not bad, f"page {page}: elements or attributes from a value: {sorted(bad)} — {ctx!r}"


def _careless(page, **ctx):
    """The planted error of the self-probe: one field written into the page without escaping."""
    out = auth.render_page(page, **ctx)
    return out.body.decode("utf-8") + "<p>" + str(next(iter(ctx.values()), "")) + "</p>"


def _lenient_safe_next(next_, default="/", allowed_hosts=None):
    """`safe_next` without the backslash rule (the planted error: the state before attack round B, F4)."""
    n = str(next_ or "").strip()
    if n.startswith("/") and not n.startswith("//"):
        return n
    return security.safe_next(next_, default, allowed_hosts)


if __name__ == "__main__":
    _fuzz.run("next_targets", NEXT_INPUTS, check_next, NEXT_SEEDS, examples=400)
    _fuzz.run("templates", TEMPLATE_INPUTS, check_template, _fuzz.corpus("templates"), examples=200)
    if not _fuzz.budget():
        _fuzz.must_fail("next_targets", NEXT_INPUTS, lambda v: check_next(v, safe=_lenient_safe_next), examples=400)
        _fuzz.must_fail("templates", TEMPLATE_INPUTS, lambda d: check_template(d, render=_careless), examples=200)
    print("fuzz text: all targets green")
