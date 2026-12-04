# Sourced helper: locate the flexaccess-keys CLI used for the ML-DSA-87
# authentication keys (client and server), setting KEYS_BIN.
#
# Resolution order: $FLEXACCESS_KEYS_BIN as given, then a flexaccess-keys on
# PATH only if it is the pinned version (a stale install is skipped), then a
# download of the pinned release into the work directory passed as $1. The
# pin matches the
# flexaccess-keys crate tunnel-rs builds against (through flexaccess-iroh), so
# its SHA384 fingerprints are the ones the server logs.

FLEXACCESS_KEYS_VERSION="v0.0.5"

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
                sha256="1e990d49f2b31b888635620b799750c764c70bcadda4ad1296695793dd43e237"
                ;;
            Linux-aarch64 | Linux-arm64)
                suffix="linux-arm64"
                sha256="f798a58027744be2623de7347c177f8e099b1445aac8e52d3af535a47c34f9a3"
                ;;
            Darwin-arm64)
                suffix="macos-arm64"
                sha256="d1db42b1f0613bf66da4dc257c8a6296df3d08234d1bfefd030a368d65454e45"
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
