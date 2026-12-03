"""T-121: fuzzing of the token and header parsers — gate token (server and client), confirmation token, Remote-* headers.

Four targets, each a property that must hold for every input (harness and run modes: `tests/_fuzz.py`):

1. `gate_token_server` — `tinysesam.gate.check`, the proxy-side check: never raises; a token it accepts carries
   exactly the claims a holder of a configured key signed, with issuer, audience and time window right.
2. `gate_token_client` — `GateClient.verify` (token mode, spec/gate-client.md §4): only `GateError` subclasses; an
   accepted token is byte for byte one TinySesam signed, and its header and claims meet every rule of the spec.
3. `approval_token` — `approval_token.verify` (spec/approval-token.md): the same for confirmations, plus the action:
   type, fields with their JSON types, subject and digest of exactly this entry.
4. `gate_headers_client` — `GateClient.identify` (header mode, §3): only `GateError`; an identity has a user, no
   control character in any field, an `id` of ASCII digits.

The corpus is the language-neutral vectors in spec/vectors (every valid token and every attack), mutated byte by byte,
plus structure-aware inputs: the header and claims of a valid token changed member by member and signed again — with a
configured key (the rules must hold) or with a foreign one (must never pass).
"""

import base64
import contextlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("hypothesis", extra="test")

import _fuzz  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from tinysesam import approval_token as apt  # noqa: E402
from tinysesam import gate  # noqa: E402
from tinysesam import gate_client as gc  # noqa: E402


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def private_key(d: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(unb64u(d))


def as_json(value) -> str:
    """A member set as JSON text; a `str` is already JSON text (raw: repeated members, lone surrogate escapes)."""
    return (
        value
        if isinstance(value, str)
        else json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    )


def sign(private, head, claims) -> str:
    signing = (
        b64u(as_json(head).encode("utf-8", "surrogatepass"))
        + "."
        + b64u(as_json(claims).encode("utf-8", "surrogatepass"))
    )
    return signing + "." + b64u(private.sign(signing.encode("ascii")))


def has_control(text: str) -> bool:
    return any(c < " " or c == "\x7f" for c in text)


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2**53 - 1


TOKEN = _fuzz.vectors("token")
KEYS = _fuzz.vectors("keys")["keys"]
GATE_PRIVATE = {name: private_key(KEYS[name]["d"]) for name in ("A", "B", "X")}
GATE_KID = {name: KEYS[name]["public_jwk"]["kid"] for name in ("A", "B", "X")}
GATE_PUBLIC = {name: unb64u(KEYS[name]["public_jwk"]["x"]) for name in ("A", "B", "X")}
D = TOKEN["defaults"]
VALID = [v for v in TOKEN["vectors"] if v["expected"]["ok"]]
BASE = next(v for v in VALID if v["id"] == "valid-session")
BASE_HEAD = json.loads(unb64u(BASE["input"]["jws"].split(".")[0]))
BASE_CLAIMS = BASE["expected"]["claims"]
SIGNED_BY = {v["input"]["jws"]: v for v in VALID}


# ---------- inputs ----------


def _resigned_gate():
    """(signer, leeway, header, claims): the valid header and claims changed member by member, signed again."""
    head = _fuzz.tweak_object(BASE_HEAD, keys=("crit", "jwk", "jku", "x5u", "b64", "cty", "zip"), max_changes=2)
    claims = _fuzz.tweak_object(BASE_CLAIMS, keys=("ts_tenant",), max_changes=3)
    # Raw JSON a dict cannot hold: repeated members, a lone surrogate, a constant, a number too big for a double.
    head_of = '{"iss":"https://auth.example.com","aud":"app.example.com",'
    raw_claims = st.sampled_from(
        [
            head_of + '"sub":"1","sub":"2","iat":1767225600,"nbf":1767225600,"exp":1767225900,"ts_kind":"user"}',
            head_of
            + '"sub":"\\ud800","iat":1767225600,"nbf":1767225600,"exp":1767225900,"ts_kind":"user",'
            + '"ts_user":"\\udfff"}',
            head_of + '"sub":"1","iat":NaN,"nbf":1767225600,"exp":1767225900,"ts_kind":"user"}',
            head_of + '"sub":"1","iat":1767225600,"nbf":1767225600,"exp":1e400,"ts_kind":"user"}',
        ]
    )
    return st.tuples(
        st.sampled_from(("A", "A", "A", "B", "X")), st.sampled_from((0, 0, 30, 60)), head, claims | raw_claims
    )


GATE_INPUTS = st.one_of(
    # Exactly one claim changed, the rest valid and signed by the active key: each check on its own.
    st.tuples(
        st.just("resigned"),
        st.tuples(
            st.just("A"), st.just(0), st.just(BASE_HEAD), _fuzz.tweak_object(BASE_CLAIMS, min_changes=1, max_changes=1)
        ),
    ),
    st.tuples(
        st.just("mutated"), st.sampled_from(range(len(TOKEN["vectors"]))), st.lists(_fuzz._EDIT, min_size=1, max_size=3)
    ),
    st.tuples(st.just("resigned"), _resigned_gate()),
    st.tuples(st.just("text"), _fuzz.text(60)),
)


def gate_case(drawn):
    """(token, issuer, audience, now, leeway, signer or None, original token or None)."""
    kind = drawn[0]
    if kind == "mutated":
        v = TOKEN["vectors"][drawn[1]]
        i = v["input"]
        return (_fuzz._mutate(i["jws"], drawn[2]), i["issuer"], i["audience"], i["now"], i["leeway"], None, i["jws"])
    if kind == "resigned":
        signer, leeway, head, claims = drawn[1]
        return (sign(GATE_PRIVATE[signer], head, claims), D["issuer"], D["audience"], D["now"], leeway, signer, None)
    return (drawn[1], D["issuer"], D["audience"], D["now"], 0, None, None)


# ---------- 1. the proxy-side check ----------


def check_gate_server(drawn, check=gate.check):
    token, issuer, audience, now, _leeway, signer, original = gate_case(drawn)
    for name in ("A", "B"):
        claims = check(GATE_PUBLIC[name], token, aud=audience, iss=issuer, now=now)
        if claims is None:
            continue
        assert isinstance(claims, dict), f"gate.check returned {type(claims).__name__}"
        if signer is not None:
            assert signer == name, f"gate.check accepted a token of key {signer} with key {name}: {token!r}"
        else:
            # Not signed here: it must come from a vector (signed by the generator — the attacks too; the proxy-side
            # check is deliberately laxer than the client about header and claim forms, test_gate_vectors.py item 4),
            # and whatever it accepts must carry exactly that vector's claims: a mutation never forges a claim.
            assert original is not None, f"gate.check accepted an input nobody signed: {token!r}"
            assert claims == json.loads(unb64u(original.split(".")[1])), f"claims changed by a mutation: {token!r}"
        assert claims.get("iss") == issuer, claims
        aud = claims.get("aud")
        assert aud == audience or (isinstance(aud, list) and audience in aud), claims
        assert int(claims["nbf"]) <= now < int(claims["exp"]), claims


# ---------- 2. the gate client, token mode ----------


def strict_part(segment: str):
    return json.loads(unb64u(segment).decode("utf-8"))


def gate_rules(token: str, claims: dict, identity, issuer: str, audience: str, now: int, leeway: int) -> None:
    """Everything spec/gate-client.md §4 demands of an accepted token, stated once more on its own."""
    head_seg, payload_seg, sig_seg = token.split(".")
    for seg in (head_seg, payload_seg, sig_seg):
        assert b64u(unb64u(seg)) == seg, f"non-canonical base64url accepted: {token!r}"
    head = strict_part(head_seg)
    assert set(head) <= {"alg", "typ", "kid"} and head.get("alg") == "EdDSA", head
    assert isinstance(head.get("typ"), str) and head["typ"].lower() == gate.TOKEN_TYPE, head
    assert claims == strict_part(payload_seg), "the claims are not the signed payload"
    assert claims["iss"] == issuer, claims
    aud = claims["aud"]
    assert aud == audience or (isinstance(aud, list) and audience in aud and all(isinstance(a, str) for a in aud))
    for name in ("iat", "nbf", "exp"):
        assert is_int(claims[name]), (name, claims)
    assert claims["iat"] <= claims["nbf"] < claims["exp"] <= claims["nbf"] + 3600, claims
    assert claims["nbf"] <= now + leeway and claims["exp"] + leeway > now, claims
    assert isinstance(claims["sub"], str) and claims["sub"] and not has_control(claims["sub"]), claims
    for name in ("ts_user", "ts_name", "ts_email", "ts_groups", "ts_id", "ts_auth", "ts_kind", "ts_perms"):
        if name in claims:
            assert isinstance(claims[name], str) and not has_control(claims[name]), (name, claims)
    assert claims.get("ts_id", claims["sub"]) == claims["sub"], claims
    assert claims.get("ts_kind") in ("user", "service"), claims
    assert not (claims["ts_kind"] == "service" and claims.get("ts_auth") == "session"), claims
    assert identity.user == claims.get("ts_user", "") and identity.id == claims["sub"], identity
    assert identity.account_kind == claims["ts_kind"], identity


def check_gate_client(drawn):
    token, issuer, audience, now, leeway, signer, original = gate_case(drawn)
    keys = [base64.b64encode(GATE_PUBLIC[n]).decode("ascii") for n in ("A", "B")]
    client = gc.GateClient(mode="token", issuer=issuer, audience=audience, gate_keys=keys, leeway=leeway)
    try:
        identity, claims = client.verify(token, now=now)
    except gc.GateError as e:
        assert e.kind in (
            "malformed",
            "header",
            "kid",
            "signature",
            "claims",
            "issuer",
            "audience",
            "lifetime",
            "not_yet_valid",
            "expired",
            "key_unavailable",
        ), e.kind
        return
    if signer is None:
        assert token in SIGNED_BY, f"the client accepted an input nobody signed: {token!r} (from {original!r})"
    else:
        assert signer in ("A", "B"), f"the client accepted a token of the foreign key {signer}: {token!r}"
    gate_rules(token, claims, identity, issuer, audience, now, leeway)


# ---------- 3. the confirmation token ----------

APPROVAL = _fuzz.vectors("approval")
APV_PRIVATE = {name: private_key(k["d"]) for name, k in APPROVAL["keys"].items()}
APV_BASE = next(v for v in APPROVAL["vectors"] if v["id"] == "valid-basic")
APV_HEAD = json.loads(unb64u(APV_BASE["input"]["jws"].split(".")[0]))
APV_CLAIMS = APV_BASE["expected"]["claims"]
APV_SIGNED = {v["input"]["jws"]: v for v in APPROVAL["vectors"] if v["expected"]["ok"]}


def _approval_claims():
    entry = _fuzz.tweak_object(APV_CLAIMS["authorization_details"][0], max_changes=2)
    claims = _fuzz.tweak_object(APV_CLAIMS, keys=("nonce",), max_changes=3)

    def with_entry(pair, digest_of_entry):
        c, e = pair
        c = dict(c)
        if "authorization_details" in c and c["authorization_details"] == APV_CLAIMS["authorization_details"]:
            c["authorization_details"] = [e]
            if digest_of_entry:
                # The digest of the changed entry — otherwise every changed entry ends at the digest check.
                # An entry the canonical form cannot hold (a float, a lone surrogate) keeps the old digest.
                with contextlib.suppress(TypeError, ValueError):
                    c["ts_payload_sha256"] = apt.payload_digest(e)
        return c

    return st.builds(with_entry, st.tuples(claims, entry), st.booleans())


APPROVAL_INPUTS = st.one_of(
    st.tuples(
        st.just("mutated"),
        st.sampled_from(range(len(APPROVAL["vectors"]))),
        st.lists(_fuzz._EDIT, min_size=1, max_size=3),
    ),
    st.tuples(
        st.just("resigned"),
        st.sampled_from(("P", "P", "P", "Q", "A", "X")),
        _fuzz.tweak_object(APV_HEAD, keys=("crit", "jwk"), max_changes=1),
        _approval_claims(),
    ),
    # Exactly one claim changed, the rest valid and signed by the active key: each check on its own.
    st.tuples(
        st.just("resigned"),
        st.just("P"),
        st.just(APV_HEAD),
        _fuzz.tweak_object(APV_CLAIMS, keys=("nonce",), min_changes=1, max_changes=1),
    ),
    # Only the digest replaced by other text, signed by the active key: the binding of the confirmation to exactly this
    # entry, on its own. T-237: without this branch the self-probe (no digest check) was caught only by chance —
    # Hypothesis draws strings from the constants of the loaded package modules, so moving a module flipped it.
    st.tuples(
        st.just("resigned"),
        st.just("P"),
        st.just(APV_HEAD),
        _fuzz.text(60)
        .filter(lambda d: d != APV_CLAIMS["ts_payload_sha256"])
        .map(lambda d: {**APV_CLAIMS, "ts_payload_sha256": d}),
    ),
    st.tuples(st.just("text"), _fuzz.text(60)),
)


def approval_rules(token: str, claims: dict, i: dict) -> None:
    """spec/approval-token.md §5 for an accepted confirmation, stated once more on its own."""
    head = strict_part(token.split(".")[0])
    assert set(head) <= {"alg", "typ", "kid"} and head.get("alg") == "EdDSA", head
    assert head.get("typ", "").lower() == apt.TOKEN_TYPE, head
    assert claims == strict_part(token.split(".")[1]), "the claims are not the signed payload"
    assert claims["iss"] == i["issuer"] and claims["aud"] == i["app_id"], claims
    assert claims["sub"] == i["expect"]["sub"], claims
    details = claims["authorization_details"]
    assert isinstance(details, list) and len(details) == 1 and isinstance(details[0], dict), claims
    entry = details[0]
    assert entry.get("type") == i["expect"]["type"], entry
    fields = {k: v for k, v in entry.items() if k != "type"}
    want = i["expect"]["fields"]
    assert set(fields) == set(want) and all(
        type(fields[k]) is type(want[k]) and fields[k] == want[k] for k in fields
    ), entry
    assert claims["ts_payload_sha256"] == apt.payload_digest(entry), claims
    for name in ("iat", "nbf", "exp", "auth_time"):
        assert is_int(claims[name]), (name, claims)
    assert claims["auth_time"] <= claims["iat"] <= claims["nbf"] < claims["exp"] <= claims["nbf"] + apt.MAX_LIFETIME
    now, leeway = i["now"], i["leeway"]
    assert claims["nbf"] <= now + leeway and claims["exp"] + leeway > now, claims
    if i["expect"].get("nonce") is not None:
        assert claims.get("nonce") == i["expect"]["nonce"], claims


def check_approval(drawn, verify=apt.verify):
    if drawn[0] == "mutated":
        v = APPROVAL["vectors"][drawn[1]]
        token, signer = _fuzz._mutate(v["input"]["jws"], drawn[2]), None
    elif drawn[0] == "resigned":
        v, signer = APV_BASE, drawn[1]
        token = sign(APV_PRIVATE[signer], drawn[2], drawn[3])
    else:
        v, token, signer = APV_BASE, drawn[1], None
    i = v["input"]
    seen = set(i.get("seen") or ())
    try:
        claims = verify(
            token,
            keys=i["jwks"],
            issuer=i["issuer"],
            app_id=i["app_id"],
            expect_type=i["expect"]["type"],
            expect_fields=i["expect"]["fields"],
            expect_sub=i["expect"]["sub"],
            expect_nonce=i["expect"].get("nonce"),
            jti_store=lambda jti, until: jti not in seen,
            now=i["now"],
            leeway=i["leeway"],
        )
    except gc.GateError as e:
        # HeaderError for the header (alg, typ, members), TokenError for the rest — never anything else.
        assert isinstance(e, (gc.TokenError, gc.HeaderError)), type(e).__name__
        return
    if signer is None:
        assert token in APV_SIGNED, f"verify accepted an input nobody signed: {token!r}"
    else:
        assert signer in ("P", "Q"), f"verify accepted a confirmation of key {signer}: {token!r}"
    approval_rules(token, claims, i)


# ---------- 4. the gate client, header mode ----------

HEADERS = _fuzz.vectors("headers")
NAMES = (
    "Remote-User",
    "Remote-Name",
    "Remote-Email",
    "Remote-Groups",
    "Remote-Id",
    "Remote-Auth",
    "Remote-Kind",
    "Remote-Permissions",
)
_VALUE = _fuzz.text(30) | st.binary(max_size=12) | st.sampled_from(["anna", "1", "session", "user", "service", "a,b"])
_NAME = (
    st.sampled_from(NAMES)
    | st.sampled_from(NAMES).map(str.upper)
    | st.sampled_from([n.encode("latin-1") for n in NAMES])
    | st.sampled_from(["Remote-Tenant", "X-Remote-User", "Remote_User"])
)
_VALID_HEADERS = [v["input"]["headers"] for v in HEADERS["vectors"] if "headers" in v["input"] and v["expected"]["ok"]]


def _replaced(base: dict, changes) -> list:
    """A valid header set with some fields set to other values (the same field once, in any spelling)."""
    out = {k.lower(): (k, v) for k, v in base.items()}
    for name, value in changes:
        out[name.lower()] = (name, value)
    return list(out.values())


HEADER_INPUTS = st.one_of(
    st.lists(st.tuples(_NAME, _VALUE), max_size=10),
    st.builds(
        _replaced,
        st.sampled_from(_VALID_HEADERS),
        st.lists(
            st.tuples(st.sampled_from(NAMES) | st.sampled_from(NAMES).map(str.lower), _VALUE), min_size=1, max_size=3
        ),
    ),
    st.builds(
        lambda base, extra: list(base.items()) + extra,
        st.sampled_from([v["input"]["headers"] for v in HEADERS["vectors"] if "headers" in v["input"]]),
        st.lists(st.tuples(_NAME, _VALUE), max_size=3),
    ),
)


def check_headers(pairs):
    client = gc.GateClient(mode="header")
    try:
        identity = client.identify(pairs)
    except gc.GateError as e:
        assert e.kind in ("unauthenticated", "header"), e.kind
        return
    assert identity.user, identity
    for field in ("user", "name", "email", "id", "auth"):
        assert not has_control(getattr(identity, field)), (field, identity)
    assert identity.id == "" or (identity.id.isascii() and identity.id.isdigit()), identity
    assert all(g and not has_control(g) and g == g.strip(" ") for g in identity.groups), identity
    assert identity.account_kind in ("user", "service"), identity


# ---------- self-probes: each target catches a planted parser error ----------


def _lenient_check(public, token, *, aud, iss, now):
    """gate.check without the signature: what a parser bug that skips step 7 would do."""
    try:
        claims = json.loads(unb64u(str(token).split(".")[1]))
    except (ValueError, IndexError):
        return None
    return (
        claims
        if isinstance(claims, dict)
        and claims.get("iss") == iss
        and claims.get("aud") == aud
        and isinstance(claims.get("nbf"), int)
        and isinstance(claims.get("exp"), int)
        and claims["nbf"] <= now < claims["exp"]
        else None
    )


def _lenient_verify(token, **kw):
    saved = apt._check_digest
    apt._check_digest = lambda claims, entry: None
    try:
        return apt.verify(token, **kw)
    finally:
        apt._check_digest = saved


#: Every vector unchanged — the spec's verdicts are the first regression corpus of each target.
GATE_SEEDS = [("mutated", n, [("insert", 0, "")]) for n in range(len(TOKEN["vectors"]))]
APPROVAL_SEEDS = [("mutated", n, [("insert", 0, "")]) for n in range(len(APPROVAL["vectors"]))]
HEADER_SEEDS = [list(v["input"]["headers"].items()) for v in HEADERS["vectors"] if "headers" in v["input"]]
#: The token targets are cheap (well under a millisecond an input): a larger short run.
EXAMPLES = 300

if __name__ == "__main__":
    _fuzz.run("gate_token_server", GATE_INPUTS, check_gate_server, GATE_SEEDS, EXAMPLES)
    _fuzz.run("gate_token_client", GATE_INPUTS, check_gate_client, GATE_SEEDS, EXAMPLES)
    _fuzz.run("approval_token", APPROVAL_INPUTS, check_approval, APPROVAL_SEEDS, EXAMPLES)
    _fuzz.run("gate_headers_client", HEADER_INPUTS, check_headers, HEADER_SEEDS, EXAMPLES)
    if not _fuzz.budget():
        # Seeds left out on purpose: the planted error must be found by the generated inputs, not by a vector.
        _fuzz.must_fail(
            "gate_token_server", GATE_INPUTS, lambda d: check_gate_server(d, check=_lenient_check), examples=EXAMPLES
        )
        # The client without its `alg` check (the planted error).
        _fuzz.must_fail(
            "gate_token_client",
            GATE_INPUTS,
            _fuzz.planted(gc, "_check_alg", lambda head: None, check_gate_client),
            examples=EXAMPLES,
        )
        _fuzz.must_fail(
            "approval_token", APPROVAL_INPUTS, lambda d: check_approval(d, verify=_lenient_verify), examples=EXAMPLES
        )
        _fuzz.must_fail(
            "gate_headers_client",
            HEADER_INPUTS,
            _fuzz.planted(gc, "_check_header_controls", lambda text: text, check_headers),
            examples=EXAMPLES,
        )
    print("fuzz tokens: all targets green")
