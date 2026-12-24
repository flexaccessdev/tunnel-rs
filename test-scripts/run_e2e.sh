#!/usr/bin/env bash
#
# End-to-end test for tunnel-rs.
#
# Brings up, entirely on localhost:
#   * a Python TCP echo server and a Python UDP echo server (the "backend")
#   * a tunnel-rs server        (config fed as JSON on stdin, --config-stdin)
#   * a tunnel-rs TCP client    (config fed as JSON on stdin, --config-stdin)
#   * a tunnel-rs UDP client    (config fed as JSON on stdin, --config-stdin)
#
# Keys are passed both ways across those configs: the TCP client points at a
# private-key file while the server and the UDP client carry their keys inline,
# which stdin configs allow and TOML files do not. Every client pins the
# server's auth key by the fingerprint the server logs at startup.
#
# then runs a Python echo client against each tunnel client's local port and
# verifies the payload makes the full round trip: client -> tunnel -> backend
# -> tunnel -> client.
#
# The Python backends/clients run via `uv run` (PEP 723 inline metadata, no
# third-party deps). The tunnel processes are the compiled Rust binary.
#
# Usage:
#   ./run_e2e.sh
#
# Environment overrides:
#   TUNNEL_RS_BIN   path to the tunnel-rs binary (default: cargo-built debug binary)
#   FLEXACCESS_KEYS_BIN
#                   path to the flexaccess-keys binary (v0.3.0 or later) used
#                   for the ML-DSA-87 authentication keys (default: PATH if it
#                   is the pinned version, else a download of the pinned
#                   release)
#   RELAY_URL       custom relay URLs for both sides, whitespace-separated
#                   (one alone runs in reduced-redundancy mode, no failover).
#                   Custom relays disable internet discovery automatically
#                   (the binary handles it), so custom-relay runs need no
#                   public iroh infrastructure. When unset, the default public
#                   relay + discovery server are used (requires internet
#                   access).
#   KEEP_LOGS       set to 1 to keep the temp working directory after the run.
#   READY_TIMEOUT   seconds to wait for each process to become ready (default: 60).
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
READY_TIMEOUT="${READY_TIMEOUT:-60}"

# ---------------------------------------------------------------------------
# CLI arguments
# ---------------------------------------------------------------------------
declare -a RELAY_URLS=()
RELAY_ONLY=0
RELAY_QAD=""
RELAY_QAD_SET=0

usage() {
    cat <<'USAGE'
Usage: run_e2e.sh [OPTIONS]

Run the tunnel-rs TCP/UDP end-to-end test on localhost.

With no options it runs the default test: the public iroh relay plus the
default iroh discovery server (requires internet access), no relay override.

Options:
  --relay-url URL   Custom relay URL for both sides (repeatable; one alone
                    runs in reduced-redundancy mode, with no failover).
                    Custom relays disable internet discovery automatically.
                    May also be given as --relay-url=URL.
  --relay-only      Force all traffic through the relays, disabling direct P2P.
                    Works on the default relays and on custom ones.
  --relay-quic-addr-discovery BOOL
                    Whether the custom relays serve QUIC address discovery
                    (true or false; unset keeps the default, true). The server
                    and TCP client get it in their config, the UDP client as
                    the CLI flag. Set false for relays that do not serve it,
                    such as local dev relays. Requires --relay-url.
  -h, --help        Show this help and exit.

Environment overrides: TUNNEL_RS_BIN, READY_TIMEOUT, KEEP_LOGS, RELAY_URL
(RELAY_URL is a fallback used only when no --relay-url flag is given).
USAGE
}

# Each occurrence of the flag needs true or false: an empty value is an error,
# as in tunnel-rs itself, and a later valid one does not mask it.
check_relay_qad() {
    if [[ "$1" != "true" && "$1" != "false" ]]; then
        echo "ERROR: --relay-quic-addr-discovery takes true or false (got: '$1')" >&2
        exit 2
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --relay-url)
            shift
            [[ $# -gt 0 ]] || { echo "ERROR: --relay-url requires a value" >&2; exit 2; }
            RELAY_URLS+=("$1")
            ;;
        --relay-url=*)
            RELAY_URLS+=("${1#*=}")
            ;;
        --relay-only)
            RELAY_ONLY=1
            ;;
        --relay-quic-addr-discovery)
            shift
            [[ $# -gt 0 ]] || { echo "ERROR: --relay-quic-addr-discovery requires a value" >&2; exit 2; }
            check_relay_qad "$1"
            RELAY_QAD="$1"
            RELAY_QAD_SET=1
            ;;
        --relay-quic-addr-discovery=*)
            check_relay_qad "${1#*=}"
            RELAY_QAD="${1#*=}"
            RELAY_QAD_SET=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# Honor the RELAY_URL env var only when no --relay-url flag is given.
if [[ ${#RELAY_URLS[@]} -eq 0 && -n "${RELAY_URL:-}" ]]; then
    read -r -a RELAY_URLS <<<"$RELAY_URL"
fi

if [[ "$RELAY_QAD_SET" == "1" && ${#RELAY_URLS[@]} -eq 0 ]]; then
    echo "ERROR: --relay-quic-addr-discovery requires --relay-url" >&2
    exit 2
fi

# The runner reads the tunnel processes' logs, so a caller's RUST_LOG keeps
# only its level directives: a "/regex" message filter would hide the lines
# waited for (and absorb anything appended after it), and nothing is left of a
# regex-only filter, so the binary's default applies. flexaccess-iroh's relay
# module is appended at trace so the QUIC address discovery check sees its
# line; nothing there logs below info, so this adds no noise.
RUST_LOG_DIRECTIVES="${RUST_LOG:-}"
RUST_LOG_DIRECTIVES="${RUST_LOG_DIRECTIVES%%/*}"
if [[ -n "$RUST_LOG_DIRECTIVES" ]]; then
    export RUST_LOG="$RUST_LOG_DIRECTIVES,flexaccess_iroh::relay=trace"
else
    unset RUST_LOG
fi

# ---------------------------------------------------------------------------
# Locate / build the binary
# ---------------------------------------------------------------------------
if [[ -n "${TUNNEL_RS_BIN:-}" ]]; then
    BIN="$TUNNEL_RS_BIN"
else
    BIN="$REPO_DIR/target/debug/tunnel-rs"
    if [[ ! -x "$BIN" ]]; then
        echo "==> Building tunnel-rs (debug)..."
        (cd "$REPO_DIR" && cargo build -q)
    fi
fi
if [[ ! -x "$BIN" ]]; then
    echo "ERROR: tunnel-rs binary not found at $BIN" >&2
    exit 1
fi

WORK="$(mktemp -d)"
declare -a PIDS=()

log() { printf '==> %s\n' "$*"; }

cleanup() {
    local status=$?
    for pid in "${PIDS[@]:-}"; do
        [[ -n "$pid" ]] || continue
        # Each process is a session leader (setsid), so kill the whole group.
        kill -TERM -- "-$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    if [[ "${KEEP_LOGS:-0}" == "1" ]]; then
        echo "==> Logs kept in $WORK"
    else
        rm -rf "$WORK"
    fi
    exit "$status"
}
trap cleanup EXIT INT TERM

# Start a background process in its own session (so cleanup can kill the whole
# group). Args: <logfile> <command...>. Records the PID in PIDS.
start_bg() {
    local logfile="$1"; shift
    setsid "$@" >"$logfile" 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    echo "$pid"
}

# Start tunnel-rs with an in-memory JSON config fed through a pipe. Secrets are
# never written to the temporary working directory.
start_tunnel() {
    local role="$1" config="$2" logfile="$3"
    shift 3
    printf '%s\n' "$config" |
        setsid "$BIN" "$role" --config-stdin "${RELAY_ONLY_ARGS[@]}" "$@" >"$logfile" 2>&1 &
    PIDS+=("$!")
}

# Wait until $1 (a log file) contains the regex $2, or time out after $3 secs.
wait_for_log() {
    local logfile="$1" pattern="$2" timeout="$3"
    local max_attempts=$(( timeout * 2 )) attempt=0
    while (( attempt < max_attempts )); do
        if [[ -f "$logfile" ]] && grep -Eq "$pattern" "$logfile"; then
            return 0
        fi
        sleep 0.5
        attempt=$(( attempt + 1 ))
    done
    echo "ERROR: timed out after ${timeout}s waiting for /$pattern/ in $logfile" >&2
    echo "----- $logfile -----" >&2
    cat "$logfile" >&2 || true
    return 1
}

# Wait until a log contains a regex at least $3 times, or time out after $4 secs.
wait_for_log_count() {
    local logfile="$1" pattern="$2" expected="$3" timeout="$4"
    local max_attempts=$(( timeout * 2 )) attempt=0 count=0
    while (( attempt < max_attempts )); do
        if [[ -f "$logfile" ]]; then
            count="$(grep -Ec "$pattern" "$logfile" || true)"
            if (( count >= expected )); then
                return 0
            fi
        fi
        sleep 0.5
        attempt=$(( attempt + 1 ))
    done
    echo "ERROR: timed out after ${timeout}s waiting for $expected matches of /$pattern/ in $logfile (got $count)" >&2
    echo "----- $logfile -----" >&2
    cat "$logfile" >&2 || true
    return 1
}

# Wait until n0's lookup server has the endpoint's record with its home relay,
# or time out after $2 secs. Asks for the signed record over HTTPS instead of
# resolving the DNS name the client will look up: a query made too early would
# leave its NXDOMAIN in the local resolver's cache.
wait_for_published_relay() {
    python3 - "$1" "$2" <<'PY'
import base64, sys, time, urllib.request
endpoint_id, timeout = sys.argv[1], int(sys.argv[2])
z32 = base64.b32encode(bytes.fromhex(endpoint_id)).decode().rstrip("=").translate(
    str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "ybndrfg8ejkmcpqxot1uwisza345h769")
)
url = f"https://dns.iroh.link/pkarr/{z32}"
deadline = time.monotonic() + timeout
while (left := deadline - time.monotonic()) > 0:
    try:
        with urllib.request.urlopen(url, timeout=min(5, left)) as response:
            if b"relay=" in response.read():
                sys.exit(0)
            last = "the record has no relay"
    except OSError as error:
        last = error
    time.sleep(0.5)
sys.exit(f"ERROR: timed out after {timeout}s waiting for {url} ({last})")
PY
}

# ---------------------------------------------------------------------------
# Allocate free localhost ports (kept bound until the picker exits to minimise
# collisions between the four).
# ---------------------------------------------------------------------------
read -r TCP_BACKEND UDP_BACKEND TCP_TARGET UDP_TARGET < <(python3 - <<'PY'
import socket
# One socket per port, matching the protocol each port will actually serve, so
# the ephemeral port is guaranteed free in the right (TCP vs UDP) namespace.
# Order: TCP_BACKEND, UDP_BACKEND, TCP_TARGET, UDP_TARGET.
kinds = [socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_STREAM, socket.SOCK_DGRAM]
socks = []
for kind in kinds:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    socks.append(s)
print(" ".join(str(s.getsockname()[1]) for s in socks))
PY
)
log "Ports: tcp_backend=$TCP_BACKEND udp_backend=$UDP_BACKEND tcp_target=$TCP_TARGET udp_target=$UDP_TARGET"

# ---------------------------------------------------------------------------
# Server identity + authentication keys
# ---------------------------------------------------------------------------
read -r ENDPOINT_ID SECRET < <(
    "$BIN" generate-server-key --json |
        python3 -c 'import json, sys; value = json.load(sys.stdin); print(value["public_key"], value["private_key"])'
)
# Authentication keys, the server's and the clients', come from the
# flexaccess-keys CLI. Its own behavior (headers, file modes, JSON shapes,
# quiet stderr) is covered by the flexaccess-keys repository; here it only
# supplies the keys.
source "$SCRIPT_DIR/flexaccess_keys_bin.sh"
resolve_flexaccess_keys_bin "$WORK"
"$KEYS_BIN" generate-server-key > "$WORK/server_auth.key"
"$KEYS_BIN" generate-client-key > "$WORK/client.key"
"$KEYS_BIN" generate-client-key > "$WORK/unauthorized.key"

# A public key ID names a key by its SHA-384 and ends in a 4-byte checksum:
# mldsa87-id: and 70 unpadded base64url characters, the last of which encodes
# four unused zero bits. Followed, as here, by a comment naming the client, it
# is an authorized-clients entry.
AUTHORIZED_CLIENT_ENTRY="$("$KEYS_BIN" show-client-key --private-key-file "$WORK/client.key") e2e client"
if [[ ! "$AUTHORIZED_CLIENT_ENTRY" =~ ^mldsa87-id:[A-Za-z0-9_-]{69}[AQgw]\ e2e\ client$ ]]; then
    echo "ERROR: generated public key ID has an unexpected format" >&2
    echo "       (is FLEXACCESS_KEYS_BIN=$KEYS_BIN older than v0.3.0?)" >&2
    exit 1
fi
log "Authentication keys generated with $("$KEYS_BIN" --version)"
EXPECTED_SERVER_FINGERPRINT="$("$KEYS_BIN" show-server-key --private-key-file "$WORK/server_auth.key")"

# Server keys use the same layout: headers above the key, stdout by default.
"$BIN" generate-server-key > "$WORK/server_stdout.key" 2> "$WORK/server_stdout.id"
SERVER_STDOUT_ID="$(sed 's/^EndpointId: //' "$WORK/server_stdout.id")"
if [[ "$(sed -n '1p' "$WORK/server_stdout.key")" \
    != "# tunnel-rs server secret key (iroh endpoint identity)" ]]; then
    echo "ERROR: server key file does not name its key type on the first line" >&2
    exit 1
fi
if [[ "$(sed -n '3p' "$WORK/server_stdout.key")" != "# EndpointId: $SERVER_STDOUT_ID" ]]; then
    echo "ERROR: server key file header does not match the reported EndpointId" >&2
    exit 1
fi
# Loading must skip the header comments, both from a file and inline.
if [[ "$("$BIN" show-server-id --secret-file "$WORK/server_stdout.key")" != "$SERVER_STDOUT_ID" ]]; then
    echo "ERROR: server key file with headers does not load back to its EndpointId" >&2
    exit 1
fi
if [[ "$("$BIN" show-server-id --secret-file "$WORK/server_stdout.key" --json)" \
    != "{\"public_key\":\"$SERVER_STDOUT_ID\"}" ]]; then
    echo "ERROR: show-server-id --json has an unexpected shape" >&2
    exit 1
fi
"$BIN" generate-server-key --output "$WORK/server_file.key" > /dev/null
if [[ "$(stat -c '%a' "$WORK/server_file.key")" != "600" ]]; then
    echo "ERROR: generated server key permissions are not 0600" >&2
    exit 1
fi
log "Server key EndpointId header, stdout default, and 0600 permissions: PASS"
log "EndpointId: $ENDPOINT_ID"

# The QUIC address discovery setting is for custom relays only: with the
# default relays it is a config error (exit 2), caught before any network use.
set +e
"$BIN" client --relay-quic-addr-discovery false --server-node-id "$ENDPOINT_ID" \
    --source tcp://127.0.0.1:1 --target 127.0.0.1:1 \
    --private-key-file "$WORK/client.key" >"$WORK/qad_default_relays.log" 2>&1
QAD_DEFAULT_STATUS=$?
set -e
if [[ "$QAD_DEFAULT_STATUS" -ne 2 ]] ||
    ! grep -q "requires custom relay_urls" "$WORK/qad_default_relays.log"; then
    echo "ERROR: --relay-quic-addr-discovery without --relay-url exited $QAD_DEFAULT_STATUS instead of config status 2" >&2
    cat "$WORK/qad_default_relays.log" >&2 || true
    exit 1
fi
log "QUIC address discovery setting rejected without custom relays: PASS"

# Optional custom-relay configuration and matching --relay-only CLI args
# (relay_only is CLI-only, not config).
RELAY_CONFIG="{}"
declare -a RELAY_ONLY_ARGS=()
if [[ ${#RELAY_URLS[@]} -gt 0 ]]; then
    RELAY_CONFIG="$(
        printf '%s\0' "${RELAY_URLS[@]}" |
            python3 -c 'import json, sys; urls = [value.decode() for value in sys.stdin.buffer.read().split(b"\0") if value]; print(json.dumps({"relay_urls": urls}))'
    )"
    log "Using custom relays (internet discovery auto-disabled): ${RELAY_URLS[*]}"
    log "Relay QUIC address discovery: ${RELAY_QAD:-default (true)}"
else
    log "Using default relay + iroh discovery server (needs internet)"
fi
if [[ "$RELAY_ONLY" == "1" ]]; then
    RELAY_ONLY_ARGS+=(--relay-only)
    log "Relay-only mode: direct P2P disabled, all traffic via relay"
fi

# ---------------------------------------------------------------------------
# Start Python echo backends (via uv) and wait for them to bind
# ---------------------------------------------------------------------------
log "Starting Python echo backends via uv..."
start_bg "$WORK/echo_tcp.log" uv run "$SCRIPT_DIR/echo_server.py" \
    --proto tcp --host 127.0.0.1 --port "$TCP_BACKEND" >/dev/null
start_bg "$WORK/echo_udp.log" uv run "$SCRIPT_DIR/echo_server.py" \
    --proto udp --host 127.0.0.1 --port "$UDP_BACKEND" >/dev/null
wait_for_log "$WORK/echo_tcp.log" "READY tcp" 30
wait_for_log "$WORK/echo_udp.log" "READY udp" 30

# ---------------------------------------------------------------------------
# tunnel-rs server (in-memory JSON config piped to stdin)
# ---------------------------------------------------------------------------
SERVER_CONFIG="$(
    printf '%s\n%s\n' "$SECRET" "$RELAY_CONFIG" |
        python3 -c '
import json, sys
secret = sys.stdin.readline().rstrip("\n")
with open(sys.argv[3]) as key_file:
    auth_key = key_file.read()
iroh = {
    "secret": secret,
    "auth_key": auth_key,
    "authorized_clients": [sys.argv[1]],
    "allowed_sources": {"tcp": ["127.0.0.0/8"], "udp": ["127.0.0.0/8"]},
}
iroh.update(json.loads(sys.stdin.readline()))
if sys.argv[2]:
    iroh["relay_quic_addr_discovery"] = sys.argv[2] == "true"
print(json.dumps({"role": "server", "iroh": iroh}))
' "$AUTHORIZED_CLIENT_ENTRY" "$RELAY_QAD" "$WORK/server_auth.key"
)"

log "Starting tunnel-rs server..."
start_tunnel server "$SERVER_CONFIG" "$WORK/server.log"
unset SERVER_CONFIG
wait_for_log "$WORK/server.log" "Waiting for clients to connect" "$READY_TIMEOUT"
if [[ "$RELAY_ONLY" == "1" && ${#RELAY_URLS[@]} -eq 0 ]]; then
    # Clients have no mDNS and no relay hints here, only the server's published
    # record, and the server is ready before that is up.
    log "Waiting for the server's record on dns.iroh.link..."
    wait_for_published_relay "$ENDPOINT_ID" "$READY_TIMEOUT"
fi

# Clients pin the fingerprint the server logs for its auth key: SHA384: and
# 64 base64url characters, the same one flexaccess-keys prints for the key file.
SERVER_FINGERPRINT="$(sed -nE 's/.*Server auth key fingerprint: (SHA384:[A-Za-z0-9_-]{64})$/\1/p' \
    "$WORK/server.log" | head -n 1)"
if [[ -z "$SERVER_FINGERPRINT" ]]; then
    echo "ERROR: server did not log its auth key fingerprint" >&2
    cat "$WORK/server.log" >&2 || true
    exit 1
fi
if [[ "$SERVER_FINGERPRINT" != "$EXPECTED_SERVER_FINGERPRINT" ]]; then
    echo "ERROR: server logged $SERVER_FINGERPRINT, flexaccess-keys prints $EXPECTED_SERVER_FINGERPRINT" >&2
    exit 1
fi
log "Server auth key fingerprint: $SERVER_FINGERPRINT"

# ---------------------------------------------------------------------------
# tunnel-rs clients (one per protocol; in-memory JSON configs piped to stdin)
# ---------------------------------------------------------------------------
build_client_config() {
    local protocol="$1" backend_port="$2" target_port="$3"
    local private_key_file="${4:-$WORK/client.key}"
    # "inline" embeds the key file's contents as 'private_key' instead of
    # pointing at it; any other value keeps the file-based form.
    local key_mode="${5:-file}"
    # "config" puts the QUIC address discovery setting in the config; any
    # other value leaves it to the command line.
    local qad_mode="${6:-config}" qad=""
    [[ "$qad_mode" == "config" ]] && qad="$RELAY_QAD"
    local fingerprint="${7:-$SERVER_FINGERPRINT}"
    printf '%s\n%s\n' "$ENDPOINT_ID" "$RELAY_CONFIG" |
        python3 -c '
import json, sys
protocol, backend_port, target_port = sys.argv[1:4]
endpoint_id = sys.stdin.readline().rstrip("\n")
iroh = {
    "server_node_id": endpoint_id,
    "server_fingerprint": sys.argv[7],
    "request_source": f"{protocol}://127.0.0.1:{backend_port}",
    "target": f"127.0.0.1:{target_port}",
}
if sys.argv[5] == "inline":
    with open(sys.argv[4]) as key_file:
        iroh["private_key"] = key_file.read()
else:
    iroh["private_key_file"] = sys.argv[4]
iroh.update(json.loads(sys.stdin.readline()))
if sys.argv[6]:
    iroh["relay_quic_addr_discovery"] = sys.argv[6] == "true"
print(json.dumps({"role": "client", "iroh": iroh}))
' "$protocol" "$backend_port" "$target_port" "$private_key_file" "$key_mode" "$qad" \
        "$fingerprint"
}

UNAUTHORIZED_CONFIG="$(build_client_config tcp "$TCP_BACKEND" "$TCP_TARGET" "$WORK/unauthorized.key")"
log "Verifying that an unlisted ML-DSA-87 key is rejected..."
start_tunnel client "$UNAUTHORIZED_CONFIG" "$WORK/client_unauthorized.log"
UNAUTHORIZED_PID="${PIDS[${#PIDS[@]} - 1]}"
unset UNAUTHORIZED_CONFIG
set +e
wait "$UNAUTHORIZED_PID"
UNAUTHORIZED_STATUS=$?
set -e
if [[ "$UNAUTHORIZED_STATUS" -ne 3 ]]; then
    echo "ERROR: unauthorized client exited with $UNAUTHORIZED_STATUS instead of auth status 3" >&2
    cat "$WORK/client_unauthorized.log" >&2 || true
    exit 1
fi
if ! grep -q "Authentication rejected: Invalid authentication proof" \
        "$WORK/client_unauthorized.log"; then
    echo "ERROR: unauthorized client did not receive the explicit rejection response" >&2
    cat "$WORK/client_unauthorized.log" >&2 || true
    exit 1
fi
if ! grep -q "Invalid public-key authentication proof" "$WORK/server.log"; then
    echo "ERROR: server did not log the rejected public-key proof" >&2
    cat "$WORK/server.log" >&2 || true
    exit 1
fi
if grep -q "Listening on TCP" "$WORK/client_unauthorized.log"; then
    echo "ERROR: client with an unlisted authentication key opened a listener" >&2
    exit 1
fi
log "Unlisted authentication key rejection: PASS"

# A client pinning another fingerprint must refuse the genuine server with the
# authentication status and never open its listener. The pin is well-formed
# (48 zero bytes), so this is the proof check failing, not a config error.
# That the client sends the server nothing first is the shared transcript's
# property, tested in flexaccess-iroh's e2e (server-pin).
WRONG_PIN="SHA384:$(printf 'A%.0s' {1..64})"
WRONG_PIN_CONFIG="$(build_client_config tcp "$TCP_BACKEND" "$TCP_TARGET" "$WORK/client.key" file config "$WRONG_PIN")"
log "Verifying that a client pinning another server key refuses the server..."
start_tunnel client "$WRONG_PIN_CONFIG" "$WORK/client_wrong_pin.log"
WRONG_PIN_PID="${PIDS[${#PIDS[@]} - 1]}"
unset WRONG_PIN_CONFIG
set +e
wait "$WRONG_PIN_PID"
WRONG_PIN_STATUS=$?
set -e
if [[ "$WRONG_PIN_STATUS" -ne 3 ]]; then
    echo "ERROR: wrong-pin client exited with $WRONG_PIN_STATUS instead of auth status 3" >&2
    cat "$WORK/client_wrong_pin.log" >&2 || true
    exit 1
fi
if ! grep -q "Server did not prove the key with fingerprint $WRONG_PIN" \
        "$WORK/client_wrong_pin.log"; then
    echo "ERROR: wrong-pin client did not report the failed server proof" >&2
    cat "$WORK/client_wrong_pin.log" >&2 || true
    exit 1
fi
if grep -q "Listening on TCP" "$WORK/client_wrong_pin.log"; then
    echo "ERROR: client pinning another server key opened a listener" >&2
    exit 1
fi
log "Wrong server pin refused: PASS"

CLIENT_TCP_CONFIG="$(build_client_config tcp "$TCP_BACKEND" "$TCP_TARGET")"
# The UDP client takes the same key inline, exercising the stdin-only form,
# and the QUIC address discovery setting as the CLI flag rather than config.
CLIENT_UDP_CONFIG="$(build_client_config udp "$UDP_BACKEND" "$UDP_TARGET" "$WORK/client.key" inline cli)"
declare -a UDP_CLIENT_ARGS=()
[[ -n "$RELAY_QAD" ]] && UDP_CLIENT_ARGS+=(--relay-quic-addr-discovery "$RELAY_QAD")

log "Starting tunnel-rs TCP client..."
start_tunnel client "$CLIENT_TCP_CONFIG" "$WORK/client_tcp.log"
log "Starting tunnel-rs UDP client..."
start_tunnel client "$CLIENT_UDP_CONFIG" "$WORK/client_udp.log" "${UDP_CLIENT_ARGS[@]}"
unset CLIENT_TCP_CONFIG CLIENT_UDP_CONFIG RELAY_CONFIG SECRET

wait_for_log "$WORK/client_tcp.log" "Listening on TCP" "$READY_TIMEOUT"
wait_for_log "$WORK/client_udp.log" "Listening on UDP" "$READY_TIMEOUT"
wait_for_log_count "$WORK/server.log" \
    "Client [0-9a-f]+ authenticated successfully as e2e client" 2 "$READY_TIMEOUT"

# Each endpoint logs QUIC address discovery as off exactly when it was set
# false, whether from config (server, TCP client) or the CLI (UDP client).
if [[ ${#RELAY_URLS[@]} -gt 0 ]]; then
    QAD_OFF_LINE="QUIC address discovery is off for the custom relays"
    for endpoint_log in server client_tcp client_udp; do
        if [[ "$RELAY_QAD" == "false" ]]; then
            grep -q "$QAD_OFF_LINE" "$WORK/$endpoint_log.log" || {
                echo "ERROR: $endpoint_log did not turn QUIC address discovery off" >&2
                cat "$WORK/$endpoint_log.log" >&2 || true
                exit 1
            }
        elif grep -q "$QAD_OFF_LINE" "$WORK/$endpoint_log.log"; then
            echo "ERROR: $endpoint_log turned QUIC address discovery off unasked" >&2
            exit 1
        fi
    done
    log "Relay QUIC address discovery ${RELAY_QAD:-default} on every endpoint: PASS"
fi

# ---------------------------------------------------------------------------
# Run the echo test clients through the tunnel
# ---------------------------------------------------------------------------
RESULT=0

log "Testing TCP round trip through tunnel (127.0.0.1:$TCP_TARGET)..."
if uv run "$SCRIPT_DIR/echo_client.py" --proto tcp --host 127.0.0.1 \
        --port "$TCP_TARGET" --message "hello-tcp-$(date +%s)"; then
    log "TCP round trip: PASS"
else
    log "TCP round trip: FAIL"
    RESULT=1
fi

log "Testing UDP round trip through tunnel (127.0.0.1:$UDP_TARGET)..."
if uv run "$SCRIPT_DIR/echo_client.py" --proto udp --host 127.0.0.1 \
        --port "$UDP_TARGET" --message "hello-udp-$(date +%s)"; then
    log "UDP round trip: PASS"
else
    log "UDP round trip: FAIL"
    RESULT=1
fi

echo
if [[ "$RESULT" -eq 0 ]]; then
    log "E2E RESULT: ALL PASS ✅"
else
    log "E2E RESULT: FAILURES ❌ (re-run with KEEP_LOGS=1 to inspect $WORK)"
fi
exit "$RESULT"
