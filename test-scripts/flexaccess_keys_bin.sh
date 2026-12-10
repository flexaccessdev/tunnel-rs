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

FLEXACCESS_KEYS_VERSION="v0.3.1"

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
                sha256="69fd6dba2836c5f7e9f4729f59c5b2fc845179042bf6f4619c88cb8577603353"
                ;;
            Linux-aarch64 | Linux-arm64)
                suffix="linux-arm64"
                sha256="600ccb8c070705223647559474c5d2b2fd5b36d9c99a7a37a21a177972bb698c"
                ;;
            Darwin-arm64)
                suffix="macos-arm64"
                sha256="f001cb8363db3bd0974c28883aa24ac10924d745fa0444d4d90cb4c760656660"
                ;;
            *)
                echo "ERROR: no flexaccess-keys release binary for $(uname -s)/$(uname -m); set FLEXACCESS_KEYS_BIN" >&2
                return 1
                ;;
        esac
        KEYS_BIN="$work/flexaccess-keys"
        local archive="$KEYS_BIN.gz"
        curl -fsSL -o "$archive" \
            "https://github.com/flexaccessdev/flexaccess-keys/releases/download/$FLEXACCESS_KEYS_VERSION/flexaccess-keys-$suffix.gz"
        if command -v sha256sum >/dev/null 2>&1; then
            actual="$(sha256sum "$archive" | awk '{print $1}')"
        else
            actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
        fi
        if [[ "$actual" != "$sha256" ]]; then
            echo "ERROR: checksum mismatch for flexaccess-keys-$suffix.gz: expected $sha256, got $actual" >&2
            rm -f "$archive"
            return 1
        fi
        gunzip -c "$archive" >"$KEYS_BIN"
        rm -f "$archive"
        chmod +x "$KEYS_BIN"
    fi
    if ! "$KEYS_BIN" --version >/dev/null; then
        echo "ERROR: flexaccess-keys binary at $KEYS_BIN is not runnable" >&2
        return 1
    fi
}
