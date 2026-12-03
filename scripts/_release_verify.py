#!/usr/bin/env python3
"""release_verify — check what a release published, from the outside (T-228). stdlib-only, plus `gh` on the PATH.

    python3 scripts/_release_verify.py --tag vX.Y.Z --commit SHA \\
        --digest tinysesam=sha256:… --digest tinysesam-caddy-gate=sha256:…

Up to 0.34.0 the maintainer checked every release by hand after the tag run. release.yml now runs this as its last job
(`release-verify`), and it is red when one check fails:

- the GitHub release: no draft, no pre-release; wheel, sdist, SBOM and SHA256SUMS attached; SHA256SUMS names exactly
  wheel and sdist and both match what was downloaded (the `sha256sum -c` every user runs);
- the attestations: wheel and sdist (provenance and SBOM, signed by build-provenance.yml), both images (provenance and
  SBOM, signed by release.yml), each for the tag's ref — `gh attestation verify`, exit 0;
- both images on the registry: the tag resolves to an index with linux/amd64 and linux/arm64, its digest is the one the
  build pushed (`--digest`), and there is no `latest` tag;
- PyPI serves the version, not yanked, with wheel and sdist of the same checksums as the release;
- the Go module proxy knows `clients/go` at the tag, from the tag's commit (it can lag: several attempts).

Without `--digest` an image's digest is only read, not compared (for a check by hand). The addresses of the registry,
PyPI, the proxy and the `gh` command can be pointed elsewhere: `tests/test_release_verify.py` runs this script
against a local server and a stand-in `gh` with the answers of the real v0.34.0, and breaks one at a time.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import _go_module_tag  # noqa: E402 — sibling script, stdlib-only

REPO = "Ollornog/TinySesam"
PACKAGE = "tinysesam"
IMAGES = ("tinysesam", "tinysesam-caddy-gate")
PLATFORMS = ("linux/amd64", "linux/arm64")
SIGNER_DIST = f"{REPO}/.github/workflows/build-provenance.yml"
SIGNER_IMAGE = f"{REPO}/.github/workflows/release.yml"
SBOM_PREDICATE = "https://spdx.dev/Document/v2.3"
REGISTRY = "https://ghcr.io"
PYPI = "https://pypi.org"
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
RELEASE_TAG = re.compile(r"^v(\d+\.\d+\.\d+)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class Live:
    """Where the published things are asked for. Every address and the `gh` command can be replaced (the test)."""

    def __init__(
        self,
        registry: str = REGISTRY,
        pypi: str = PYPI,
        proxy: str = _go_module_tag.PROXY,
        gh: str = "gh",
        repo: str = REPO,
    ):
        self.registry, self.pypi, self.proxy, self.gh, self.repo = registry, pypi, proxy, gh, repo
        self.owner = repo.split("/")[0].lower()

    # ---- GitHub, through gh
    def _gh(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([self.gh, *args], capture_output=True, text=True, timeout=300)

    def release(self, tag: str) -> dict:
        done = self._gh("release", "view", tag, "--repo", self.repo, "--json", "tagName,isDraft,isPrerelease,assets")
        if done.returncode != 0:
            raise LookupError(f"gh release view {tag}: {done.stderr.strip()[-300:]}")
        return json.loads(done.stdout)

    def download(self, tag: str, folder: str) -> None:
        done = self._gh("release", "download", tag, "--repo", self.repo, "--dir", folder, "--clobber")
        if done.returncode != 0:
            raise LookupError(f"gh release download {tag}: {done.stderr.strip()[-300:]}")

    def attest(self, subject: str, signer: str, tag: str, predicate: str | None = None) -> tuple[bool, str]:
        args = [
            "attestation",
            "verify",
            subject,
            "--repo",
            self.repo,
            "--signer-workflow",
            signer,
            "--source-ref",
            f"refs/tags/{tag}",
        ]
        if predicate:
            args += ["--predicate-type", predicate]
        done = self._gh(*args)
        return done.returncode == 0, (done.stderr or done.stdout).strip()[-300:]

    # ---- HTTP
    def _get(self, url: str, headers: dict | None = None) -> tuple[bytes, dict]:
        request = urllib.request.Request(url, headers={"User-Agent": "tinysesam-release-verify", **(headers or {})})
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 — fixed or test addresses
            return response.read(), {k.lower(): v for k, v in response.headers.items()}

    def _token(self, image: str) -> str:
        body, _ = self._get(f"{self.registry}/token?scope=repository:{self.owner}/{image}:pull")
        return json.loads(body)["token"]

    def manifest(self, image: str, ref: str) -> tuple[str, dict]:
        """(digest, document) of `ref` — the index for a multi-platform tag."""
        body, headers = self._get(
            f"{self.registry}/v2/{self.owner}/{image}/manifests/{ref}",
            {"Authorization": f"Bearer {self._token(image)}", "Accept": ", ".join(INDEX_TYPES)},
        )
        return headers.get("docker-content-digest", ""), json.loads(body)

    def tags(self, image: str) -> list[str]:
        """Every tag of the image, following the registry's pages (`Link: <…>; rel="next"`)."""
        token, found = self._token(image), []
        url = f"{self.registry}/v2/{self.owner}/{image}/tags/list?n=1000"
        for _ in range(100):
            body, headers = self._get(url, {"Authorization": f"Bearer {token}"})
            found += json.loads(body).get("tags") or []
            nxt = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("link", ""))
            if not nxt:
                return found
            url = self.registry + nxt.group(1) if nxt.group(1).startswith("/") else nxt.group(1)
        raise LookupError(f"{image}: more than 100 pages of tags")

    def pypi_release(self, version: str) -> dict:
        body, _ = self._get(f"{self.pypi}/pypi/{PACKAGE}/{version}/json")
        return json.loads(body)

    def go_info(self, tag: str) -> dict:
        path = _go_module_tag.proxy_escape(_go_module_tag.MODULE_PATH)
        body, _ = self._get(f"{self.proxy}/{path}/@v/{tag}.info")
        return json.loads(body)


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_sums(text: str) -> dict[str, str]:
    """SHA256SUMS → {file name: hex}. The names carry `./` (written as `sha256sum ./*`)."""
    sums = {}
    for line in text.splitlines():
        if line.strip():
            hexdigest, name = line.split(None, 1)
            sums[name.strip().lstrip("*").removeprefix("./")] = hexdigest.lower()
    return sums


class Checks:
    def __init__(self):
        self.failed: list[str] = []

    def ok(self, text: str) -> None:
        print(f"  ✓ {text}")

    def fail(self, text: str) -> None:
        print(f"  ✗ {text}")
        self.failed.append(text)

    def expect(self, condition: bool, good: str, bad: str) -> bool:
        if condition:
            self.ok(good)
        else:
            self.fail(bad)
        return condition


def check_release(src: Live, c: Checks, tag: str, version: str, folder: str) -> dict[str, str]:
    """The GitHub release and its files. Returns the checksums of wheel and sdist (for PyPI), empty when unusable."""
    wheel, sdist = f"{PACKAGE}-{version}-py3-none-any.whl", f"{PACKAGE}-{version}.tar.gz"
    try:
        rel = src.release(tag)
    except (LookupError, ValueError) as e:
        c.fail(f"release {tag}: {e}")
        return {}
    c.expect(
        rel.get("tagName") == tag and rel.get("isDraft") is False and rel.get("isPrerelease") is False,
        f"release {tag}: published, no draft, no pre-release",
        f"release {tag}: tag {rel.get('tagName')!r}, draft {rel.get('isDraft')}, pre-release {rel.get('isPrerelease')}",
    )
    names = {a.get("name") for a in rel.get("assets") or []}
    wanted = [wheel, sdist, f"{PACKAGE}-sbom.spdx.json", "SHA256SUMS"]
    missing = [n for n in wanted if n not in names]
    c.expect(
        not missing,
        f"release {tag}: wheel, sdist, SBOM and SHA256SUMS attached",
        f"release {tag}: missing {', '.join(missing)}",
    )
    try:
        src.download(tag, folder)
    except LookupError as e:
        c.fail(str(e))
        return {}
    sums_file = os.path.join(folder, "SHA256SUMS")
    if not os.path.exists(sums_file):
        c.fail(f"release {tag}: SHA256SUMS not downloaded")
        return {}
    sums = read_sums(pathlib.Path(sums_file).read_text(encoding="utf-8"))
    c.expect(
        sorted(sums) == sorted([wheel, sdist]),
        "SHA256SUMS names exactly wheel and sdist",
        f"SHA256SUMS names {sorted(sums)}, expected {sorted([wheel, sdist])}",
    )
    bad = [n for n in sums if not os.path.exists(os.path.join(folder, n)) or sha256(os.path.join(folder, n)) != sums[n]]
    c.expect(
        not bad,
        "SHA256SUMS matches the downloaded wheel and sdist (sha256sum -c)",
        f"SHA256SUMS does not match: {', '.join(bad)}",
    )
    sbom = os.path.join(folder, f"{PACKAGE}-sbom.spdx.json")
    try:
        spdx = json.loads(pathlib.Path(sbom).read_text(encoding="utf-8")).get("spdxVersion", "")
    except (OSError, ValueError):
        spdx = ""
    c.expect(spdx.startswith("SPDX-"), f"the SBOM is an SPDX document ({spdx})", "the SBOM is no SPDX document")
    return {n: h for n, h in sums.items() if n not in bad}


def check_dist_attestations(src: Live, c: Checks, tag: str, version: str, folder: str) -> None:
    for name in (f"{PACKAGE}-{version}-py3-none-any.whl", f"{PACKAGE}-{version}.tar.gz"):
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            c.fail(f"{name}: not downloaded, no attestation to check")
            continue
        for what, predicate in (("provenance", None), ("SBOM", SBOM_PREDICATE)):
            good, out = src.attest(path, SIGNER_DIST, tag, predicate)
            c.expect(
                good,
                f"{name}: {what} attested by build-provenance.yml for {tag}",
                f"{name}: {what} attestation does not verify: {out}",
            )


def check_images(src: Live, c: Checks, tag: str, digests: dict[str, str]) -> None:
    for image in IMAGES:
        ref = f"ghcr.io/{src.owner}/{image}"
        try:
            digest, index = src.manifest(image, tag)
            tags = src.tags(image)
        except (urllib.error.URLError, OSError, ValueError, KeyError, LookupError) as e:
            c.fail(f"{ref}:{tag}: not readable from the registry: {e}")
            continue
        platforms = {
            f"{m.get('platform', {}).get('os')}/{m.get('platform', {}).get('architecture')}"
            for m in index.get("manifests") or []
        }
        c.expect(
            index.get("mediaType") in INDEX_TYPES and set(PLATFORMS) <= platforms,
            f"{ref}:{tag}: one index for {', '.join(PLATFORMS)}",
            f"{ref}:{tag}: {index.get('mediaType')} with platforms {sorted(platforms)}, expected {list(PLATFORMS)}",
        )
        expected = digests.get(image)
        if expected:
            c.expect(
                digest == expected,
                f"{ref}:{tag}: digest {digest} is the one the build pushed",
                f"{ref}:{tag}: digest {digest or '(none)'}, the build pushed {expected}",
            )
        else:
            c.expect(
                bool(DIGEST.match(digest)),
                f"{ref}:{tag}: digest {digest} (not compared: no --digest)",
                f"{ref}:{tag}: no digest from the registry",
            )
        c.expect(
            "latest" not in tags and tag in tags,
            f"{ref}: tag {tag} present, no `latest`",
            f"{ref}: tags {'include `latest`' if 'latest' in tags else f'without {tag}'}",
        )
        if not DIGEST.match(expected or digest):
            continue
        for what, predicate in (("provenance", None), ("SBOM", SBOM_PREDICATE)):
            good, out = src.attest(f"oci://{ref}@{expected or digest}", SIGNER_IMAGE, tag, predicate)
            c.expect(
                good,
                f"{ref}: {what} attested by release.yml for {tag}",
                f"{ref}: {what} attestation does not verify: {out}",
            )


def retried(fn, attempts: int, pause: float):
    """fn() until it returns without raising; the last error is raised again."""
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except (urllib.error.URLError, OSError, ValueError, KeyError, AssertionError) as e:
            if attempt == attempts:
                raise
            print(f"    attempt {attempt}/{attempts}: {e} — again in {pause:.0f} s")
            time.sleep(pause)
    return None


def check_pypi(src: Live, c: Checks, version: str, sums: dict[str, str], attempts: int, pause: float) -> None:
    def ask():
        data = src.pypi_release(version)
        files = {u["filename"]: u["digests"]["sha256"] for u in data.get("urls") or []}
        if data.get("info", {}).get("version") != version or not files:
            raise AssertionError(f"PyPI answers version {data.get('info', {}).get('version')!r} with {sorted(files)}")
        return data, files

    try:
        data, files = retried(ask, attempts, pause)
    except (urllib.error.URLError, OSError, ValueError, KeyError, AssertionError) as e:
        c.fail(f"PyPI {PACKAGE} {version}: {e}")
        return
    yanked = any(u.get("yanked") for u in data.get("urls") or [])
    c.expect(not yanked, f"PyPI serves {PACKAGE} {version}, not yanked", f"PyPI: {PACKAGE} {version} is yanked")
    c.expect(
        bool(sums) and files == sums,
        "PyPI's wheel and sdist have the checksums of the release",
        f"PyPI files {files} differ from SHA256SUMS {sums}",
    )


def check_go(src: Live, c: Checks, tag: str, commit: str, attempts: int, pause: float) -> None:
    module = f"{_go_module_tag.MODULE_PATH}@{tag}"

    def ask():
        info = src.go_info(tag)
        origin = info.get("Origin") or {}
        if info.get("Version") != tag or origin.get("Hash") != commit:
            raise AssertionError(f"the proxy answers {info.get('Version')!r} from {origin.get('Hash')!r}")
        return info

    try:
        retried(ask, attempts, pause)
    except (urllib.error.URLError, OSError, ValueError, KeyError, AssertionError) as e:
        c.fail(f"Go module proxy: {module} not served from {commit}: {e}")
        return
    c.ok(f"Go module proxy serves {module} from {commit}")


def verify(
    src: Live, tag: str, commit: str, digests: dict[str, str], folder: str, attempts: int = 10, pause: float = 30.0
) -> list[str]:
    """Every check; returns what failed (empty = the release is as it should be)."""
    m = RELEASE_TAG.match(tag)
    if not m:
        return [f"{tag} is not a release tag vX.Y.Z"]
    if not SHA.match(commit):
        return [f"commit {commit!r} is not a full SHA"]
    bad = [f"{name}={d}" for name, d in digests.items() if name not in IMAGES or not DIGEST.match(d)]
    if bad:
        return [f"--digest expects <image>=sha256:<64 hex> for {', '.join(IMAGES)}: {', '.join(bad)}"]
    version = m.group(1)
    c = Checks()
    sums = check_release(src, c, tag, version, folder)
    check_dist_attestations(src, c, tag, version, folder)
    check_images(src, c, tag, digests)
    check_pypi(src, c, version, sums, attempts, pause)
    check_go(src, c, tag, commit, attempts, pause)
    return c.failed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check what a release published (T-228).")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True, help="the commit the tag points to")
    parser.add_argument(
        "--digest",
        action="append",
        default=[],
        metavar="IMAGE=sha256:…",
        help=f"the digest the build pushed, per image ({', '.join(IMAGES)})",
    )
    parser.add_argument("--attempts", type=int, default=10, help="attempts for PyPI and the Go proxy (they can lag)")
    parser.add_argument("--pause", type=float, default=30.0, help="seconds between those attempts")
    parser.add_argument("--registry", default=REGISTRY)
    parser.add_argument("--pypi", default=PYPI)
    parser.add_argument("--proxy", default=_go_module_tag.PROXY)
    parser.add_argument("--gh", default="gh", help="the gh command")
    args = parser.parse_args(argv)
    digests = dict(d.split("=", 1) if "=" in d else (d, "") for d in args.digest)
    src = Live(args.registry, args.pypi, args.proxy, args.gh)
    with tempfile.TemporaryDirectory(prefix="ts-release-verify-") as folder:
        failed = verify(src, args.tag, args.commit, digests, folder, args.attempts, args.pause)
    if failed:
        for f in failed:
            print(f"::error::{f}")
        print(f"release {args.tag}: {len(failed)} check(s) failed")
        return 1
    print(f"release {args.tag}: everything published as it should be")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
