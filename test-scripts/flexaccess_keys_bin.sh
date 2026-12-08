# Sourced helper: locate the flexaccess-keys CLI used for the ML-DSA-87
# authentication keys (client and server), setting KEYS_BIN.
#
# Resolution order: $FLEXACCESS_KEYS_BIN as given, then a flexaccess-keys on
# PATH only if it is the pinned version (a stale install is skipped), then a
# download of the pinned release into the work directory passed as $1. The
# pin matches the
# flexaccess-keys crate tunnel-rs builds against (through flexaccess-iroh), so
# its key files and authorized-keys entries are the ones the server reads and
# its SHA384 fingerprints are the ones the server logs.

FLEXACCESS_KEYS_VERSION="v0.0.6"

resolve_flexaccess_keys_bin() {
    local work="$1"
    if [[ -n "${FLEXACCESS_KEYS_BIN:-}" ]]; then
        KEYS_BIN="$FLEXACCESS_KEYS_BIN"
    elif command -v flexaccess-keys >/dev/null 2>&1 &&
        [[ "$(flexaccess-keys --version 2>/dev/null)" == "flexaccess-keys ${FLEXACCESS_KEYS_VERSION#v}" ]]; then
        KEYS_BIN="$(command -v flexaccess-keys)"
    else
        local suffix sha256 actual
        case "$(uname -s)-$(uname -m)" in
            Linux-x86_64)
                suffix="linux-amd64"
                sha256="aeb12e74bd202322298c53e472fddb4e1a1829fd89675ada0ed0c275f706e07b"
                ;;
            Linux-aarch64 | Linux-arm64)
                suffix="linux-arm64"
                sha256="20cfb1d8ff2ed6a9c539665f68bead6322441f78f36745e18732d55277325233"
                ;;
            Darwin-arm64)
                suffix="macos-arm64"
                sha256="30a6ca5bb9fe392ae390d999106f54f8bdac8a29aa5d6aee0c5a142b28743d09"
                ;;
            *)
                echo "ERROR: no flexaccess-keys release binary for $(uname -s)/$(uname -m); set FLEXACCESS_KEYS_BIN" >&2
                return 1
                ;;
        esac
        KEYS_BIN="$work/flexaccess-keys"
        curl -fsSL -o "$KEYS_BIN" \
            "https://github.com/flexaccessdev/flexaccess-keys/releases/download/$FLEXACCESS_KEYS_VERSION/flexaccess-keys-$suffix"
        if command -v sha256sum >/dev/null 2>&1; then
            actual="$(sha256sum "$KEYS_BIN" | awk '{print $1}')"
        else
            actual="$(shasum -a 256 "$KEYS_BIN" | awk '{print $1}')"
        fi
        if [[ "$actual" != "$sha256" ]]; then
            echo "ERROR: checksum mismatch for flexaccess-keys-$suffix: expected $sha256, got $actual" >&2
            rm -f "$KEYS_BIN"
            return 1
        fi
        chmod +x "$KEYS_BIN"
    fi
    if ! "$KEYS_BIN" --version >/dev/null; then
        echo "ERROR: flexaccess-keys binary at $KEYS_BIN is not runnable" >&2
        return 1
    fi
}
