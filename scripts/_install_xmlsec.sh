#!/usr/bin/env bash
# Installs the system packages for SAML (libxmlsec1-dev, pkg-config) on a CI runner — T-258.
#
#   scripts/_install_xmlsec.sh
#
# Called by the step "System package for SAML (xmlsec)" in .github/workflows/ci.yml, nightly.yml and release.yml.
# The inline `apt-get update && apt-get install` it replaces failed twice in a way its `Acquire::Retries` did not cover:
#   1. a runner whose sources list held only a third-party package source and no Ubuntu archives — `update` ended with
#      a bare exit 100 that named no cause. A retry does not help there, so this script checks the sources first and,
#      when no Ubuntu archive is configured, says exactly that (`::error::`) and stops without calling apt-get;
#   2. a transient fetch error from an Ubuntu archive — `update` and `install` are now retried TOGETHER, at most
#      ATTEMPTS times with a pause, and the last failure is reported with its count.
#
# An entry counts as an Ubuntu archive when it is enabled (`deb`, not commented out, deb822 `Enabled:` not `no`) and
# names one of the components only the Ubuntu archives (and their mirrors) carry: restricted, universe, multiverse.
# The URI does not decide: a vendor source, a PPA or a container engine's repository also sits under a path ending in
# `ubuntu` and serves `noble main` or `noble stable`, and a runner with only those is exactly case 1.
#
# Environment (for the tests in tests/test_install_xmlsec.py, which run this against stand-ins for apt-get and sudo):
#   APT_SOURCES_DIR   directory holding sources.list and sources.list.d/   (default /etc/apt)
#   ATTEMPTS          tries of update + install                            (default 3)
#   RETRY_PAUSE_S     seconds between two tries                            (default 15)
set -euo pipefail

SOURCES_DIR="${APT_SOURCES_DIR:-/etc/apt}"
ATTEMPTS="${ATTEMPTS:-3}"
RETRY_PAUSE_S="${RETRY_PAUSE_S:-15}"
PACKAGES=(libxmlsec1-dev pkg-config)
APT_OPTS=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30)

SUDO=(sudo)
if [ "$(id -u)" = "0" ]; then
    SUDO=()
fi

# Prints every enabled Ubuntu archive entry of the one-line format (`*.list`) and of deb822 (`*.sources`), one per line.
ubuntu_archives() {
    local files=() f
    [ -f "$SOURCES_DIR/sources.list" ] && files+=("$SOURCES_DIR/sources.list")
    for f in "$SOURCES_DIR"/sources.list.d/*.list; do
        [ -f "$f" ] && files+=("$f")
    done
    if [ "${#files[@]}" -gt 0 ]; then
        awk '
            { sub(/#.*/, "") }
            $1 != "deb" { next }
            {
                line = $0
                sub(/^[ \t]*deb[ \t]+/, "", line)
                if (line ~ /^\[/) sub(/^\[[^]]*\][ \t]*/, "", line)
                n = split(line, f, /[ \t]+/)
                hit = 0
                for (i = 3; i <= n; i++) if (f[i] == "restricted" || f[i] == "universe" || f[i] == "multiverse") hit = 1
                if (hit) print FILENAME ": " $0
            }
        ' "${files[@]}"
    fi
    files=()
    for f in "$SOURCES_DIR"/sources.list.d/*.sources; do
        [ -f "$f" ] && files+=("$f")
    done
    if [ "${#files[@]}" -gt 0 ]; then
        awk '
            function flush() {
                if (types ~ /(^|[ \t])deb([ \t]|$)/ && tolower(enabled) != "no") {
                    hit = 0
                    n = split(comps, c, /[ \t]+/)
                    for (i = 1; i <= n; i++) if (c[i] == "restricted" || c[i] == "universe" || c[i] == "multiverse") hit = 1
                    if (hit) print file ": URIs: " uris " Components: " comps
                }
                types = ""; enabled = ""; uris = ""; comps = ""
            }
            FNR == 1 && NR != 1 { flush() }
            { file = FILENAME; sub(/#.*/, "") }
            /^[ \t]*$/ { flush(); next }
            /^[Tt]ypes:/ { sub(/^[^:]*:[ \t]*/, ""); types = $0 }
            /^[Ee]nabled:/ { sub(/^[^:]*:[ \t]*/, ""); enabled = $0 }
            /^URIs:/ { sub(/^[^:]*:[ \t]*/, ""); uris = $0 }
            /^Components:/ { sub(/^[^:]*:[ \t]*/, ""); comps = $0 }
            END { flush() }
        ' "${files[@]}"
    fi
}

found="$(ubuntu_archives)"
if [ -z "$found" ]; then
    echo "::error title=No Ubuntu archives::The apt sources under $SOURCES_DIR (sources.list, sources.list.d/*.list," \
        "sources.list.d/*.sources) contain no Ubuntu archive — the runner image is broken, apt-get update would end" \
        "with exit 100 and a retry cannot fix it. Not calling apt-get." >&2
    exit 1
fi
echo "▸ Ubuntu archives in the apt sources:"
while IFS= read -r entry; do
    echo "    $entry"
done <<< "$found"

attempt=1
while :; do
    echo "▸ apt-get update + install ${PACKAGES[*]} (attempt $attempt of $ATTEMPTS)"
    if "${SUDO[@]}" apt-get "${APT_OPTS[@]}" update && "${SUDO[@]}" apt-get "${APT_OPTS[@]}" install -y "${PACKAGES[@]}"; then
        echo "✓ ${PACKAGES[*]} installed"
        exit 0
    fi
    if [ "$attempt" -ge "$ATTEMPTS" ]; then
        echo "::error title=apt-get failed::apt-get update + install of ${PACKAGES[*]} failed $ATTEMPTS times in a row" \
            "— see the apt-get output above for the failing fetch." >&2
        exit 1
    fi
    echo "::warning::apt-get update + install failed (attempt $attempt of $ATTEMPTS), retrying in ${RETRY_PAUSE_S}s"
    sleep "$RETRY_PAUSE_S"
    attempt=$((attempt + 1))
done
