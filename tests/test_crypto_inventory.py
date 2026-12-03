"""Crypto inventory guard (T-124): every cryptographic call has a row in docs/crypto.md.

`docs/crypto.md` lists every place that uses a key, a signature, a MAC, a hash or a cipher, grouped into entries
(algorithm, key size, where the key lives, how it rotates, quantum risk). This suite keeps that list honest:

  (a) every cryptographic call in the shipped package `tinysesam/` and in the gate clients (`clients/*`, sources only)
      has a row in the appendix "Call sites" of docs/crypto.md — a new one is red until someone writes it down and
      names its entry;
  (b) every row still exists (a stale row is red too), and every row names an entry of the inventory table;
  (c) self-probes: a planted call in a copy of a real module, a JavaScript `crypto.subtle` call, a renamed import,
      and a call in each client language turn the scan red; an excluded call does not;
  (d) the shipped proxy templates do not switch the hybrid post-quantum TLS group off (a `curves`/`ssl_ecdh_curve`/
      `curvePreferences` list without X25519MLKEM768), and the pinned Caddy and Go are versions that offer it.

What counts as a cryptographic call (Python, by AST, per file and enclosing function):
  * any call into `hashlib`, `hmac`, `ssl`, `cryptography`, `joserfc`, `webauthn`, `argon2`, `pyotp`, `onelogin`
    (python3-saml), `nacl`, `jwt`, `authlib` — whatever local name or `from … import` brought it in, also a module
    object re-imported from a sibling module (`from .store import hashlib`);
  * `.sign(`, `.verify(`, `.encrypt(`, `.decrypt(`, `.derive(` on any object — a key object handed in from elsewhere
    (`private.sign(…)`, `aesgcm.encrypt(…)`) is found where it is used, not only where its class was imported;
  * `crypto.subtle.<method>` inside the package's JavaScript (also JavaScript kept in a Python string).
Not counted, on purpose — they carry no algorithm that could be weak or need migrating, and there are 60-odd of them:
  * randomness from the operating system's CSPRNG (`secrets.token_*`, `secrets.choice`, `secrets.randbelow`,
    `secrets.randbits`, `secrets.SystemRandom`, `crypto.getRandomValues`);
  * constant-time comparison (`hmac.compare_digest`, `secrets.compare_digest`, `pyotp.utils.strings_equal`,
    Go `crypto/subtle`, PHP `hash_equals`, Node `timingSafeEqual`);
  * pure encodings and data classes of a crypto library (`webauthn.helpers.*`, `webauthn.options_to_json`).
A new random token is therefore not red; a new hash, HMAC, signature, cipher, KDF, TLS context or JOSE/WebAuthn/SAML
call is. Tests, scripts and tools are not shipped and not scanned (fuzz harnesses sign with throwaway keys).

    python tests/test_crypto_inventory.py            # the suite
    python tests/test_crypto_inventory.py --missing  # print the rows that are missing, ready to paste
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from _kit.report import Report  # noqa: E402

DOC = ROOT / "docs" / "crypto.md"

#: Python modules whose calls are cryptographic (the first component of the dotted name).
CRYPTO_MODULES = frozenset(
    {
        "hashlib",
        "hmac",
        "secrets",
        "ssl",
        "cryptography",
        "joserfc",
        "webauthn",
        "argon2",
        "pyotp",
        "onelogin",
        "nacl",
        "jwt",
        "authlib",
    }
)
#: Module objects that a sibling module may hand on (`from .store import hashlib`): known by their bare name too.
BARE_MODULES = ("hashlib", "hmac", "secrets", "ssl", "pyotp")
#: Methods that are cryptographic on whatever object they are called.
CRYPTO_METHODS = frozenset({"sign", "verify", "encrypt", "decrypt", "derive"})
#: Not counted (see the module docstring): randomness, constant-time comparison, encodings.
EXCLUDED = (
    "secrets.token_bytes",
    "secrets.token_hex",
    "secrets.token_urlsafe",
    "secrets.choice",
    "secrets.randbelow",
    "secrets.randbits",
    "secrets.SystemRandom",
    "secrets.compare_digest",
    "hmac.compare_digest",
    "pyotp.utils.strings_equal",
    "webauthn.helpers.",
    "webauthn.options_to_json",
)
#: Shortened in the rows (the prefix carries no information).
_SHORT = (("cryptography.hazmat.primitives.", "hazmat."), ("cryptography.hazmat.", "hazmat."))


def _short(name: str) -> str:
    for long, short in _SHORT:
        if name.startswith(long):
            return short + name[len(long) :]
    return name


def _excluded(name: str) -> bool:
    return any(name == e or (e.endswith(".") and name.startswith(e)) for e in EXCLUDED)


def _aliases(tree: ast.AST) -> dict:
    """Local name → dotted origin, for every import of a crypto module anywhere in the file (also inside functions)."""
    out = {name: name for name in BARE_MODULES}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0] in CRYPTO_MODULES:
                    out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0 and n.module.split(".")[0] in CRYPTO_MODULES:
            for a in n.names:
                out[a.asname or a.name] = n.module + "." + a.name
    return out


def _dotted(func: ast.AST) -> tuple:
    """(root name or None, [attributes]) of a call target like `a.b.c`."""
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    return (func.id if isinstance(func, ast.Name) else None), list(reversed(parts))


def python_sites(source: str, rel: str) -> set:
    """{(file, function, call)} of one Python source."""
    tree = ast.parse(source)
    alias, found = _aliases(tree), set()

    def visit(node, stack):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                visit(child, stack + [getattr(child, "name", "<lambda>")])
                continue
            if isinstance(child, ast.Call):
                root, attrs = _dotted(child.func)
                where = ".".join(stack) or "<module>"
                if root in alias:
                    name = ".".join([alias[root], *attrs])
                    if not _excluded(name):
                        found.add((rel, where, _short(name)))
                elif (
                    root == "getattr"
                    and child.args
                    and isinstance(child.args[0], ast.Name)
                    and child.args[0].id in alias
                ):
                    found.add((rel, where, alias[child.args[0].id] + ".<getattr>"))
                elif attrs and attrs[-1] in CRYPTO_METHODS:
                    found.add((rel, where, "." + attrs[-1]))
            visit(child, stack)

    visit(tree, [])
    for m in re.finditer(r"crypto\.subtle\.(\w+)", source):
        found.add((rel, "<js>", "crypto.subtle." + m.group(1)))
    return found


_JS_SUBTLE = re.compile(r"crypto\.subtle\.(\w+)")
_JS_NODE = re.compile(r"""import\s*\{([^}]*)\}\s*from\s*['"](?:node:)?crypto['"]""")
_JS_NODE_FREE = frozenset({"randomBytes", "randomUUID", "randomInt", "getRandomValues", "timingSafeEqual"})
_GO_IMPORT = re.compile(r'"((?:crypto|golang\.org/x/crypto)/[\w/.-]+)"')
_GO_FREE = frozenset({"crypto/rand", "crypto/subtle"})
_RUST_USE = re.compile(
    r"\buse\s+(ed25519_dalek|x25519_dalek|curve25519_dalek|sha1|sha2|sha3|hmac|ring|p256|p384|"
    r"ecdsa|rsa|aes_gcm|aes|chacha20poly1305|blake2|blake3|argon2|pbkdf2|hkdf|rustls|ml_dsa|"
    r"ml_kem|signature)\b"
)
_PHP_CALL = re.compile(
    r"(?<![\w$>:])\\?(sodium_\w+|openssl_\w+|hash_hmac|hash_pbkdf2|hash|password_hash|"
    r"password_verify|crypt)\s*\("
)


def client_sites(text: str, rel: str) -> set:
    """{(file, "—", call)} of one client source file (Go, Rust, TypeScript/JavaScript, PHP)."""
    found = set()
    if rel.endswith(".go"):
        found |= {(rel, "—", m) for m in _GO_IMPORT.findall(text) if m not in _GO_FREE}
    elif rel.endswith(".rs"):
        found |= {(rel, "—", "use " + m) for m in _RUST_USE.findall(text)}
    elif rel.endswith((".ts", ".js", ".mjs")):
        found |= {(rel, "—", "crypto.subtle." + m) for m in _JS_SUBTLE.findall(text) if m != "getRandomValues"}
        for group in _JS_NODE.findall(text):
            found |= {
                (rel, "—", "node:crypto." + n.strip())
                for n in group.split(",")
                if n.strip() and n.strip() not in _JS_NODE_FREE
            }
    elif rel.endswith(".php"):
        found |= {(rel, "—", m + "()") for m in _PHP_CALL.findall(text)}
    return found


def _client_files():
    """The clients' shipped sources: no tests, no examples, no vendored or built files."""
    base = ROOT / "clients"
    picks = (
        list((base / "go").glob("*.go"))
        + list((base / "rust" / "src").rglob("*.rs"))
        + list((base / "js" / "src").rglob("*.ts"))
        + list((base / "php" / "src").rglob("*.php"))
    )
    return sorted(p for p in picks if not p.name.endswith("_test.go"))


def scan() -> set:
    found = set()
    for p in sorted((ROOT / "tinysesam").rglob("*.py")):
        found |= python_sites(p.read_text(encoding="utf-8"), p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT / "tinysesam").rglob("*.js")):
        rel = p.relative_to(ROOT).as_posix()
        found |= {(rel, "<js>", "crypto.subtle." + m) for m in _JS_SUBTLE.findall(p.read_text(encoding="utf-8"))}
    for p in _client_files():
        found |= client_sites(p.read_text(encoding="utf-8"), p.relative_to(ROOT).as_posix())
    return found


_ROW = re.compile(r"^\| (\S+) \| `([^`]+)` \| (`[^`]+`|—) \| `([^`]+)` \|$")


def doc_rows(text: str) -> tuple:
    """({(file, function, call): entry}, set of entry ids of the inventory tables) from docs/crypto.md."""
    m = re.search(r"<!-- crypto-sites:start -->\n(.*?)<!-- crypto-sites:end -->", text, re.S)
    assert m, "docs/crypto.md: the markers <!-- crypto-sites:start/end --> are missing"
    rows, dupes = {}, []
    for line in m.group(1).splitlines():
        row = _ROW.match(line)
        if not row or row.group(1) == "Entry":
            continue
        key = (row.group(2), row.group(3).strip("`"), row.group(4))
        if key in rows:
            dupes.append(key)
        rows[key] = row.group(1)
    assert not dupes, f"docs/crypto.md: rows listed twice: {dupes}"
    entries = set(re.findall(r"^\|\s*\*\*([A-Z][A-Za-z0-9-]*)\*\*\s*\|", text, re.M))
    return rows, entries


def row(site, entry="?") -> str:
    return f"| {entry} | `{site[0]}` | " + (f"`{site[1]}`" if site[1] != "—" else "—") + f" | `{site[2]}` |"


if __name__ == "__main__" and "--missing" in sys.argv[1:]:
    _rows, _ = doc_rows(DOC.read_text(encoding="utf-8"))
    for site in sorted(scan() - set(_rows)):
        print(row(site))
    sys.exit(0)

r = Report("Crypto inventory (T-124)")
text = DOC.read_text(encoding="utf-8")
rows, entries = doc_rows(text)
found = scan()

# ---------------------------------------------------------------- (a) + (b) the code and the list agree
missing, stale = sorted(found - set(rows)), sorted(set(rows) - found)
r.check(
    f"every cryptographic call is in docs/crypto.md ({len(found)} call sites)",
    not missing,
    "new, not in the inventory — add the row and its entry (`--missing` prints them):\n    "
    + "\n    ".join(row(s) for s in missing),
)
r.check(
    "no row of docs/crypto.md names a call that no longer exists",
    not stale,
    "stale rows:\n    " + "\n    ".join(row(s, rows[s]) for s in stale),
)
unknown = sorted({e for e in rows.values() if e not in entries})
r.check(
    f"every row names an entry of the inventory ({len(entries)} entries)", not unknown, f"unknown entries: {unknown}"
)
unused = sorted(e for e in entries if e not in set(rows.values()) and not e.startswith(("K", "X")))
r.check(
    "every entry with calls has at least one row (key entries K… and transport X… may have none)",
    not unused,
    f"entries without a call site: {unused}",
)
r.check(
    "the scan reaches the package and all four clients",
    all(
        any(s[0].startswith(p) for s in found)
        for p in ("tinysesam/", "clients/go/", "clients/rust/", "clients/js/", "clients/php/")
    ),
)

# ---------------------------------------------------------------- (c) self-probes
vault_src = (ROOT / "tinysesam" / "vault.py").read_text(encoding="utf-8")
base = python_sites(vault_src, "tinysesam/vault.py")
planted = python_sites(vault_src + "\n\ndef _probe(k):\n    return hashlib.md5(k).hexdigest()\n", "tinysesam/vault.py")
r.check(
    "self-probe: a planted hashlib.md5 in a real module is a new site",
    planted - base == {("tinysesam/vault.py", "_probe", "hashlib.md5")},
    str(planted - base),
)
r.check(
    "self-probe: a planted call goes red against the real list", bool(planted - set(rows)) and not (base - set(rows))
)
r.check(
    "self-probe: a renamed import is resolved (import hashlib as h; h.sha1)",
    ("x.py", "f", "hashlib.sha1") in python_sites("import hashlib as h\ndef f():\n    h.sha1(b'')\n", "x.py"),
)
r.check(
    "self-probe: a from-import is resolved (from cryptography…aead import AESGCM)",
    ("x.py", "f", "hazmat.ciphers.aead.AESGCM")
    in python_sites(
        "def f(k):\n    from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n    return AESGCM(k)\n", "x.py"
    ),
)
r.check(
    "self-probe: a module handed on by a sibling (from .store import hashlib) is still hashlib",
    ("x.py", "C.m", "hashlib.sha256")
    in python_sites("from .store import hashlib\nclass C:\n    def m(self):\n        hashlib.sha256(b'')\n", "x.py"),
)
r.check(
    "self-probe: getattr on a crypto module is a site",
    ("x.py", "f", "hashlib.<getattr>") in python_sites("import hashlib\ndef f(n):\n    getattr(hashlib, n)\n", "x.py"),
)
r.check(
    "self-probe: .sign on a key object from elsewhere is a site",
    ("x.py", "f", ".sign") in python_sites("def f(key, m):\n    return key.sign(m)\n", "x.py"),
)
r.check(
    "self-probe: JavaScript in a Python string is scanned",
    ("x.py", "<js>", "crypto.subtle.deriveKey") in python_sites('JS = "crypto.subtle.deriveKey(a, b)"\n', "x.py"),
)
r.check(
    "counter-probe: randomness and constant-time comparison are not sites",
    not python_sites(
        "import secrets, hmac\ndef f(a, b):\n    secrets.token_urlsafe(32)\n"
        "    secrets.token_bytes(16)\n    return hmac.compare_digest(a, b)\n",
        "x.py",
    ),
)
r.check(
    "counter-probe: a non-crypto call is not a site",
    not python_sites("import json\ndef f(x):\n    return json.dumps(x)\n", "x.py"),
)
r.check(
    "self-probe: Go — a new crypto/hmac import is a site, crypto/rand is not",
    client_sites('import (\n\t"crypto/hmac"\n\t"crypto/rand"\n)\n', "clients/go/x.go")
    == {("clients/go/x.go", "—", "crypto/hmac")},
)
r.check(
    "self-probe: Rust — a new `use hmac` is a site",
    client_sites("use hmac::Hmac;\nuse serde::Deserialize;\n", "clients/rust/src/x.rs")
    == {("clients/rust/src/x.rs", "—", "use hmac")},
)
r.check(
    "self-probe: TypeScript — crypto.subtle.encrypt and node:crypto createHash are sites, randomBytes is not",
    client_sites(
        "import { createHash, randomBytes } from 'node:crypto';\nawait crypto.subtle.encrypt(a, k, d);\n",
        "clients/js/src/x.ts",
    )
    == {("clients/js/src/x.ts", "—", "crypto.subtle.encrypt"), ("clients/js/src/x.ts", "—", "node:crypto.createHash")},
)
r.check(
    "self-probe: PHP — hash_hmac and openssl_verify are sites, hash_equals and function_exists('sodium_…') are not",
    client_sites(
        "<?php\n$a = \\hash_hmac('sha256', $m, $k);\nopenssl_verify($d, $s, $k);\n"
        "hash_equals($a, $b);\n\\function_exists('sodium_crypto_sign_verify_detached');\n"
        "$this->hash($x);\n",
        "clients/php/src/X.php",
    )
    == {("clients/php/src/X.php", "—", "hash_hmac()"), ("clients/php/src/X.php", "—", "openssl_verify()")},
)
_probe_doc = text.replace(row(sorted(rows)[0], rows[sorted(rows)[0]]), "", 1)
r.check("self-probe: a row deleted from the document is missing again", sorted(rows)[0] not in doc_rows(_probe_doc)[0])

# ---------------------------------------------------------------- (d) transport: the templates keep the hybrid group
# Caddy ≥ 2.10 offers X25519MLKEM768 by default (`defaultCurves` = x25519mlkem768, x25519, secp256r1); a `curves` list
# in a `tls` block REPLACES it, so a list without x25519mlkem768 switches post-quantum key exchange off (measured in
# docs/crypto.md). Same for nginx (`ssl_ecdh_curve`, `ssl_conf_command Groups`) and Traefik (`curvePreferences`).
TEMPLATES = sorted(
    p
    for p in (ROOT / "deploy").rglob("*")
    if p.is_file() and (p.name.startswith("Caddyfile") or p.suffix in (".conf", ".yml", ".yaml", ".toml"))
)


def tls_group_findings(rel: str, text: str) -> list:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        m = re.search(
            r"^\s*(curves|ssl_ecdh_curve|ssl_conf_command\s+(?:Groups|Curves)|curvePreferences|"
            r"curve_preferences)\b[:=]?(.*)$",
            code,
            re.I,
        )
        if m and "x25519mlkem768" not in m.group(2).lower():
            out.append(f"{rel}:{n}: {line.strip()}")
    return out


_tls = [f for p in TEMPLATES for f in tls_group_findings(p.relative_to(ROOT).as_posix(), p.read_text(encoding="utf-8"))]
r.check(
    f"no shipped template overrides the TLS groups without X25519MLKEM768 ({len(TEMPLATES)} files)",
    not _tls,
    "\n    ".join(_tls),
)
r.check(
    "self-probe: `curves x25519 secp256r1` in a Caddyfile is a finding",
    bool(tls_group_findings("Caddyfile", "x {\n\ttls {\n\t\tcurves x25519 secp256r1\n\t}\n}\n")),
)
r.check(
    "self-probe: nginx `ssl_ecdh_curve X25519:prime256v1;` and Traefik `curvePreferences:` are findings",
    bool(tls_group_findings("n.conf", "    ssl_ecdh_curve X25519:prime256v1;\n"))
    and bool(tls_group_findings("t.yml", "      curvePreferences:\n        - X25519\n")),
)
r.check(
    "counter-probe: a list that keeps x25519mlkem768 is fine",
    not tls_group_findings("Caddyfile", "\tcurves x25519mlkem768 x25519 secp256r1\n"),
)


def _versions(pattern: str) -> list:
    out = []
    for p in sorted((ROOT / "deploy").rglob("*")):
        if p.is_file() and (p.name in ("Dockerfile", "docker-compose.yml") or p.name.startswith("docker-compose")):
            out += [
                (p.relative_to(ROOT).as_posix(), tuple(int(x) for x in v))
                for v in re.findall(pattern, p.read_text(encoding="utf-8"))
            ]
    return out


_caddy = _versions(r"\bcaddy:(\d+)\.(\d+)\.\d+")
_go = _versions(r"\bgolang:(\d+)\.(\d+)")
r.check(
    f"every pinned Caddy is ≥ 2.10 (x25519mlkem768 on by default): {sorted({v for _, v in _caddy})}",
    bool(_caddy) and all(v >= (2, 10) for _, v in _caddy),
    str(_caddy),
)
r.check(
    f"every Go that builds Caddy is ≥ 1.24 (X25519MLKEM768 in crypto/tls): {sorted({v for _, v in _go})}",
    bool(_go) and all(v >= (1, 24) for _, v in _go),
    str(_go),
)

sys.exit(r.done())
