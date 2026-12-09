# Sourced helper: locate the flexaccess-keys CLI used for the ML-DSA-87
# authentication keys (client and server), setting KEYS_BIN.
#
# Resolution order: $FLEXACCESS_KEYS_BIN as given, then a flexaccess-keys on
# PATH only if it is the pinned version (a stale install is skipped), then a
# download of the pinned release into the work directory passed as $1. The
# pin matches the
# flexaccess-keys crate tunnel-rs builds against (through flexaccess-iroh), so
# its key files and public key IDs are the ones the server reads and
# its SHA384 fingerprints are the ones the server logs.

FLEXACCESS_KEYS_VERSION="v0.2.2"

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
                sha256="3551a3b1bee76f82bf2b158e82d208042b913f3059e0d220a1f99b024957fa19"
                ;;
            Linux-aarch64 | Linux-arm64)
                suffix="linux-arm64"
                sha256="5faa48de7dc138c44fe70d864d25e8ecdf1c1736d2ed68ee22174938f79e94ab"
                ;;
            Darwin-arm64)
                suffix="macos-arm64"
                sha256="13ea280b37d7bc05f69ab06a098ca306ea38f99fa3c5eaf6d4dfb8c2cdb156ca"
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
