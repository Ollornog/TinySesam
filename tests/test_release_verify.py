"""The checks after publishing (scripts/_release_verify.py, T-228) against a stand-in registry, PyPI, Go proxy and `gh`.

release.yml runs the script as its last job on the tag; a tag is never cut to test it. So the whole script runs here,
through its real HTTP and subprocess paths: a local server answers as ghcr.io, pypi.org and proxy.golang.org did for
v0.34.0 (token, multi-platform index with its digest, tags over two pages, the JSON of the version, the `.info` with
its origin), a stand-in `gh` answers `release view`, `release download` and `attestation verify` from a state file.
The real release v0.34.0 was checked live when this was built (T-228).

Then one thing at a time is broken — a draft, a missing file, a changed byte, a foreign name in SHA256SUMS, a missing
or foreign-signed attestation, a wrong digest, a missing platform, `latest` on the second page of tags, PyPI with other
bytes or yanked, the Go proxy from another commit or not at all — and every one must turn the run red, with its
reason. A lagging proxy that answers on the second attempt stays green.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import pathlib
import re
import shutil
import sys
import tempfile
import threading
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import _release_verify as rv  # noqa: E402

TAG, VERSION = "v0.34.0", "0.34.0"
COMMIT = "0e17e12d4c3c06b968786c02802565d70d712999"
WHEEL, SDIST = f"tinysesam-{VERSION}-py3-none-any.whl", f"tinysesam-{VERSION}.tar.gz"
SBOM, SUMS = "tinysesam-sbom.spdx.json", "SHA256SUMS"
DIGESTS = {
    "tinysesam": "sha256:ab20b3e4a294fee987343391bd7cae97c9c4d19324fdc9dcd0d85f268b52cfe1",
    "tinysesam-caddy-gate": "sha256:e62bff56cd381d3aaab7e1995346d16b296b6596da6fe061f0650703a209f462",
}
PROVENANCE = "provenance"

work = pathlib.Path(tempfile.mkdtemp(prefix="ts-release-verify-"))


def ok(name):
    print(f"  ✓ {name}")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- the published state of v0.34.0, as data
FILES = {
    WHEEL: b"wheel bytes of 0.34.0\n",
    SDIST: b"sdist bytes of 0.34.0\n",
    SBOM: json.dumps({"spdxVersion": "SPDX-2.3", "name": "tinysesam"}).encode(),
}
FILES[SUMS] = f"{sha(FILES[WHEEL])}  ./{WHEEL}\n{sha(FILES[SDIST])}  ./{SDIST}\n".encode()


def index(*platforms):
    return {
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "platform": {"os": p.split("/")[0], "architecture": p.split("/")[1]},
            }
            for p in platforms
        ],
    }


BASE = {
    "release": {"tagName": TAG, "isDraft": False, "isPrerelease": False, "assets": [{"name": n} for n in FILES]},
    "files": {n: data.decode() for n, data in FILES.items()},
    # (subject digest, signer workflow, source ref, predicate) of every attestation that verifies
    "attested": [
        [sha(FILES[n]), rv.SIGNER_DIST, f"refs/tags/{TAG}", p]
        for n in (WHEEL, SDIST)
        for p in (PROVENANCE, rv.SBOM_PREDICATE)
    ]
    + [
        [d.removeprefix("sha256:"), rv.SIGNER_IMAGE, f"refs/tags/{TAG}", p]
        for d in DIGESTS.values()
        for p in (PROVENANCE, rv.SBOM_PREDICATE)
    ],
    "manifests": {image: {"digest": d, "index": index("linux/amd64", "linux/arm64")} for image, d in DIGESTS.items()},
    "tags": {image: [["v0.33.0", f"sha256-{'a' * 64}"], ["v0.34.0"]] for image in DIGESTS},  # two pages each
    "pypi": {
        "info": {"version": VERSION},
        "urls": [{"filename": n, "digests": {"sha256": sha(FILES[n])}, "yanked": False} for n in (WHEEL, SDIST)],
    },
    "go": {
        "Version": TAG,
        "Origin": {
            "VCS": "git",
            "URL": "https://github.com/Ollornog/TinySesam",
            "Subdir": "clients/go",
            "Hash": COMMIT,
            "Ref": f"refs/tags/clients/go/{TAG}",
        },
    },
    "go_misses": 0,  # the proxy answers 404 this many times before it knows the version (it can lag)
}
STATE: dict = {}
KNOWN_IMAGES = {name: name for name in DIGESTS}
STATE_FILE = work / "state.json"


def publish(state: dict) -> None:
    STATE.clear()
    STATE.update(copy.deepcopy(state))
    STATE_FILE.write_text(json.dumps(STATE), encoding="utf-8")


# ---------------------------------------------------------------- the stand-in server: registry, PyPI, Go proxy
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    def answer(self, status: int, body: object, headers: dict | None = None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 — the http.server interface
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/token":
            return self.answer(200, {"token": "probe-token"})
        m = re.match(r"^/v2/ollornog/([a-z-]+)/(manifests|tags)/(.+)$", url.path)
        if m:
            if self.headers.get("Authorization") != "Bearer probe-token":
                return self.answer(401, {"errors": [{"code": "UNAUTHORIZED"}]})
            image = KNOWN_IMAGES.get(m.group(1))  # a fixed name, never the request's text (it goes into a header)
            kind, rest = m.group(2), m.group(3)
            if image is None:
                return self.answer(404, {"errors": [{"code": "NAME_UNKNOWN"}]})
            if kind == "manifests":
                entry = STATE["manifests"].get(image)
                accept = self.headers.get("Accept", "")
                if not entry or rest != TAG or "image.index" not in accept:
                    return self.answer(404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]})
                return self.answer(200, entry["index"], {"Docker-Content-Digest": entry["digest"]})
            pages = STATE["tags"].get(image, [[]])
            if "last" in query:
                return self.answer(200, {"name": f"ollornog/{image}", "tags": pages[1]})
            link = f'</v2/ollornog/{image}/tags/list?last={pages[0][-1]}&n=1000>; rel="next"'
            return self.answer(200, {"name": f"ollornog/{image}", "tags": pages[0]}, {"Link": link})
        if url.path == f"/pypi/tinysesam/{VERSION}/json":
            return self.answer(200, STATE["pypi"]) if STATE["pypi"] else self.answer(404, {"message": "Not Found"})
        if url.path == f"/github.com/!ollornog/!tiny!sesam/clients/go/@v/{TAG}.info":
            if STATE["go_misses"] > 0:
                STATE["go_misses"] -= 1
                return self.answer(404, {"error": "not found"})
            return self.answer(200, STATE["go"]) if STATE["go"] else self.answer(404, {"error": "not found"})
        return self.answer(404, {"error": f"unknown path {url.path}"})


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
HERE = f"http://127.0.0.1:{server.server_address[1]}"

# ---------------------------------------------------------------- the stand-in gh
FAKE_GH = work / "gh"
FAKE_GH.write_text(
    f"""#!{sys.executable}
import hashlib, json, os, sys
state = json.load(open({str(STATE_FILE)!r}, encoding="utf-8"))
a = sys.argv[1:]
def opt(name, default=None):
    return a[a.index(name) + 1] if name in a else default
assert opt("--repo") == "Ollornog/TinySesam", a
if a[:2] == ["release", "view"]:
    if a[2] != {TAG!r} or not state["release"]:
        sys.exit("release not found")
    print(json.dumps(state["release"]))
elif a[:2] == ["release", "download"]:
    for name, text in state["files"].items():
        with open(os.path.join(opt("--dir"), name), "w", encoding="utf-8") as fh:
            fh.write(text)
elif a[:2] == ["attestation", "verify"]:
    subject = a[2]
    if subject.startswith("oci://"):
        digest = subject.rsplit("@sha256:", 1)[1]
    else:
        digest = hashlib.sha256(open(subject, "rb").read()).hexdigest()
    wanted = [digest, opt("--signer-workflow"), opt("--source-ref"), opt("--predicate-type", "provenance")]
    if wanted not in state["attested"]:
        sys.exit("Error: no attestation matches " + json.dumps(wanted))
else:
    sys.exit("unknown call " + " ".join(a))
""",
    encoding="utf-8",
)
FAKE_GH.chmod(0o755)
SRC = rv.Live(registry=HERE, pypi=HERE, proxy=HERE, gh=str(FAKE_GH))


def run(state: dict, digests=None, tag=TAG, commit=COMMIT, attempts=1) -> tuple[list[str], str]:
    publish(state)
    folder = tempfile.mkdtemp(dir=work)
    out = io.StringIO()
    with redirect_stdout(out):
        failed = rv.verify(SRC, tag, commit, DIGESTS if digests is None else digests, folder, attempts, 0)
    shutil.rmtree(folder)
    return failed, out.getvalue()


def red(state: dict, contains: str, what: str, **kw) -> None:
    failed, out = run(state, **kw)
    assert failed, f"self-probe: {what} stayed green:\n{out}"
    assert any(contains in f for f in failed), f"{what}: red, but not for {contains!r}: {failed}"


def changed(**changes) -> dict:
    state = copy.deepcopy(BASE)
    for path, value in changes.items():
        target = state
        keys = path.split("__")
        for k in keys[:-1]:
            target = target[k] if not isinstance(target, list) else target[int(k)]
        target[keys[-1]] = value
    return state


# ---------------------------------------------------------------- the published release is green
failed, out = run(BASE)
assert not failed, f"the intact release turned red: {failed}\n{out}"
assert out.count("✓") == 22, out
publish(BASE)
cli = io.StringIO()
with redirect_stdout(cli):
    rc = rv.main(
        [
            "--tag",
            TAG,
            "--commit",
            COMMIT,
            "--registry",
            HERE,
            "--pypi",
            HERE,
            "--proxy",
            HERE,
            "--gh",
            str(FAKE_GH),
            "--attempts",
            "1",
            "--pause",
            "0",
            *[f"--digest={image}={d}" for image, d in DIGESTS.items()],
        ]
    )
assert rc == 0 and "everything published as it should be" in cli.getvalue(), cli.getvalue()
ok("the intact release: 22 checks green, through the command line too (exit 0)")

lagging = changed(go_misses=1)
failed, out = run(lagging, attempts=2)
assert not failed and "attempt 1/2" in out, (failed, out)
ok("a Go proxy that knows the version only on the second attempt stays green")

# ---------------------------------------------------------------- one thing broken at a time: red, for its reason
red(changed(release__isDraft=True), "draft True", "a draft release")
red(changed(release__isPrerelease=True), "pre-release True", "a pre-release")
red(changed(release__assets=[{"name": n} for n in (WHEEL, SDIST, SUMS)]), f"missing {SBOM}", "the SBOM not attached")
gone = changed()
del gone["files"][SBOM]
red(gone, "no SPDX document", "the SBOM not downloadable")
red(
    changed(files__SHA256SUMS=BASE["files"][SUMS].replace(sha(FILES[WHEEL]), "0" * 64)),
    f"does not match: {WHEEL}",
    "a falsified checksum",
)
tampered = changed()
tampered["files"][SDIST] += "x"
red(tampered, f"does not match: {SDIST}", "a changed byte in the sdist")
red(tampered, f"{SDIST}: provenance attestation does not verify", "a changed sdist (its attestation)")
red(
    changed(files__SHA256SUMS=BASE["files"][SUMS] + f"{'1' * 64}  ./extra.bin\n"),
    "SHA256SUMS names",
    "a foreign name in SHA256SUMS",
)
no_sbom = changed()
no_sbom["attested"] = [a for a in BASE["attested"] if not (a[0] == sha(FILES[SDIST]) and a[3] == rv.SBOM_PREDICATE)]
red(no_sbom, f"{SDIST}: SBOM attestation does not verify", "the sdist's SBOM not attested")
foreign = changed()
foreign["attested"] = [
    [a[0], "Someone/Else/.github/workflows/x.yml", a[2], a[3]]
    if a[0] == DIGESTS["tinysesam-caddy-gate"].removeprefix("sha256:")
    else a
    for a in BASE["attested"]
]
red(
    foreign,
    "tinysesam-caddy-gate: provenance attestation does not verify",
    "a Caddy image signed by a foreign workflow",
)
wrong_ref = changed()
wrong_ref["attested"] = [
    [a[0], a[1], "refs/heads/main", a[3]] if a[0] == sha(FILES[WHEEL]) else a for a in BASE["attested"]
]
red(wrong_ref, f"{WHEEL}: provenance attestation does not verify", "a wheel attested for a branch, not the tag")
red(
    BASE,
    "the build pushed sha256:" + "0" * 64,
    "a wrong digest",
    digests={**DIGESTS, "tinysesam": "sha256:" + "0" * 64},
)
red(changed(manifests__tinysesam__index=index("linux/amd64")), "platforms ['linux/amd64']", "an image without arm64")
single = changed(manifests__tinysesam__index={"mediaType": "application/vnd.oci.image.manifest.v1+json"})
red(single, "tinysesam:v0.34.0: application/vnd.oci.image.manifest.v1+json", "a single-platform manifest")
latest = changed()
latest["tags"]["tinysesam-caddy-gate"][1].append("latest")
red(latest, "include `latest`", "`latest` on the second page of tags")
untagged = changed()
untagged["tags"]["tinysesam"][1] = []
red(untagged, "without v0.34.0", "the image tag missing from the tag list")
red(changed(manifests__tinysesam={}), "not readable from the registry", "an image the registry does not know")
other = changed()
other["pypi"]["urls"][0]["digests"]["sha256"] = "2" * 64
red(other, "differ from SHA256SUMS", "PyPI serving other bytes")
yanked = changed()
yanked["pypi"]["urls"][1]["yanked"] = True
red(yanked, "is yanked", "a yanked PyPI release")
red(changed(pypi=None), "PyPI tinysesam 0.34.0", "a version missing on PyPI")
red(changed(go__Origin__Hash="3" * 40), "not served from", "the Go module from another commit", attempts=2)
red(changed(go=None), "not served from", "a Go module the proxy does not know")
red(changed(go_misses=5), "not served from", "a Go proxy that never catches up", attempts=2)
red(BASE, "not a release tag", "a pre-release tag", tag="v0.35.0-rc.1")
red(BASE, "not a full SHA", "a short commit", commit="0e17e12")
red(BASE, "--digest expects", "a malformed --digest", digests={"tinysesam": "ab20b3e4"})
red(BASE, "--digest expects", "a digest for an unknown image", digests={"other": DIGESTS["tinysesam"]})
publish(changed(release__isDraft=True))
cli = io.StringIO()
with redirect_stdout(cli):
    rc = rv.main(
        [
            "--tag",
            TAG,
            "--commit",
            COMMIT,
            "--registry",
            HERE,
            "--pypi",
            HERE,
            "--proxy",
            HERE,
            "--gh",
            str(FAKE_GH),
            "--attempts",
            "1",
            "--pause",
            "0",
        ]
    )
assert rc == 1 and "::error::" in cli.getvalue(), cli.getvalue()
ok(
    "broken one at a time — draft, pre-release, missing or unreadable SBOM, falsified checksum, changed byte, foreign "
    "name in SHA256SUMS, missing or foreign-signed or branch-ref attestation, wrong digest, no arm64, no index, `latest` "
    "on page two, tag missing, unknown image, other bytes or yanked or missing on PyPI, Go module from another commit or "
    "missing or late beyond the attempts, bad arguments — each turns the run red for its reason (exit 1)"
)

server.shutdown()
server.server_close()
shutil.rmtree(work, ignore_errors=True)
print("test_release_verify: all green")
