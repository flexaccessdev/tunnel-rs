# tunnel-rs

**Cross-platform Secure Peer-to-Peer TCP/UDP port forwarding with NAT traversal.**

Tunnel-rs enables you to forward TCP and UDP traffic between machines without requiring public IP addresses, open ports, or VPN infrastructure. It establishes direct encrypted connections between peers using modern P2P networking techniques.

> [!IMPORTANT]
> **Project Goal:** This tool provides a convenient way to connect to different networks for **development or homelab purposes** without the hassle and security risk of opening a port. It is **not** meant for production setups or designed to be performant at scale.

> [!WARNING]
> **No Backward Compatibility (Pre-1.0):** During initial development before version 1.0, no backward compatibility or migration path is provided between minor versions (e.g., 0.1.x to 0.2.x). Expect to regenerate server keys and rebuild client/server configurations when upgrading in between minor versions.

**Features:**
- **No account or registration required** — Just download and run
- **No publicly accessible IPs or port forwarding required** — Automatic NAT hole punching
- **Full TCP and UDP support** — Seamlessly tunnel any TCP or UDP traffic
- **Cross-platform** — Works on Linux, macOS, and Windows
- **No root required** — Runs as unprivileged user
- **End-to-end encryption** via QUIC/TLS 1.3
- **Post-quantum resistant** — ML-KEM-1024 key exchange and mutual ML-DSA-87 key authentication on every connection, direct or relayed ([what post-quantum covers](https://flexaccess.dev/post-quantum))
- **NAT traversal** with automatic NAT hole punching and relay fallback

**Use Cases:**
- **SSH access** to machines behind NAT/firewalls
- **UDP Tunneling** — A key advantage over AWS SSM and `kubectl port-forward` which typically lack UDP support. Ideal for:
  - WireGuard/OpenVPN over P2P
  - Game servers (Valheim, Minecraft Bedrock, etc.)
  - VoIP applications and WebRTC
  - Accessing UDP services in Kubernetes (bypassing the [7+ year old limitation in `kubectl`](https://github.com/kubernetes/kubernetes/issues/47862) without complex sidecar workarounds)
- **Simpler Alternative to SSM For Staging Environment Access Purposes** — Great for ad-hoc access without configuring AWS agents or IAM users. **Note:** Not intended for production; it is not battle-tested for enterprise use and lacks integration with cloud security policies (IAM, auditing).
- **Remote Desktop** access (RDP/VNC over TCP) without port forwarding
- **Secure Service Exposure** (HTTP servers, databases, etc.) without public infrastructure
- **Development and Testing** of TCP/UDP services across network boundaries
- **Homelab Networking** — Connecting distributed homelab nodes or accessing local services remotely without complex VPN setups or public IP requirements
- **Cross-platform Tunneling** for both TCP and UDP workflows (including Windows endpoints)

## How It Works

tunnel-rs uses iroh for establishing tunnels, providing NAT traversal with relay fallback, automatic discovery, and mutual authentication. Every connection between tunnel-rs peers uses the post-quantum ML-KEM-1024 key exchange, and both sides prove ML-DSA-87 keys bound to that connection: the server proves the key its clients pinned by fingerprint, and each client proves a key listed among the server's authorized clients. Clients keep ephemeral iroh identities, so transport identity and application access control remain independent.

```
+-----------------+        +-----------------+        +-----------------+        +-----------------+
| SSH Client      |  TCP   | client          |  iroh  | server          |  TCP   | SSH Server      |
|                 |<------>| (local:2222)    |<======>|                 |<------>| (client req)    |
|                 |        |                 |  QUIC  |                 |        |                 |
+-----------------+        +-----------------+        +-----------------+        +-----------------+
     Client Side                                            Server Side
```

1. **Transport:** Client and server find each other and connect over iroh — see
   [relays and address lookup](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md)
   for discovery, relays, and NAT traversal
2. **QUIC handshake:** Connection uses the fixed ALPN `mf/4` shared by all peers, over TLS 1.3 with the ML-KEM-1024 key exchange
3. **Server proves its key:** Client opens the dedicated auth stream; the server sends its ML-DSA-87 public key and a signature over this connection's TLS session. The client checks the key against its pinned `server_fingerprint` and the signature against the session, and closes the connection if either fails — before it sends its own key or any data
4. **Client proves its key:** Client sends its public key and its own signature over the session; the server checks the key against its authorized clients and verifies the signature (10s timeout)
   - *If authentication fails, the connection is closed and steps 5–7 do not occur*
5. **Source request phase:** Client opens source stream with `SourceRequest`
6. Server validates source against allowed networks and responds
7. If accepted, traffic forwarding begins

> See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed diagrams and technical deep-dives.

## Installation

You only need the binary in your PATH; no runtime dependencies or package managers are required.

**Linux & macOS:**
```bash
curl -sSL https://flexaccessdev.github.io/tunnel-rs/install.sh | bash
```

**Windows:**
```powershell
irm https://flexaccessdev.github.io/tunnel-rs/install.ps1 | iex
```

This installs `tunnel-rs`.

<details>
<summary>Advanced installation options</summary>

Install with custom release tag:
```bash
# Linux/macOS
curl -sSL https://flexaccessdev.github.io/tunnel-rs/install.sh | bash -s <RELEASE_TAG>
```

```powershell
# Windows
& ([scriptblock]::Create((irm https://flexaccessdev.github.io/tunnel-rs/install.ps1))) <RELEASE_TAG>
```

By default the installer pulls the latest **stable** release. Use `--prerelease` for the newest prerelease, or pass an explicit tag to pin to a specific build:

```bash
# Linux/macOS - latest prerelease
curl -sSL https://flexaccessdev.github.io/tunnel-rs/install.sh | bash -s -- --prerelease

# Linux/macOS - pin to specific tag
curl -sSL https://flexaccessdev.github.io/tunnel-rs/install.sh | bash -s 20251210172710
```

```powershell
# Windows - latest prerelease
& ([scriptblock]::Create((irm https://flexaccessdev.github.io/tunnel-rs/install.ps1))) -PreRelease

# Windows - pin to specific tag
& ([scriptblock]::Create((irm https://flexaccessdev.github.io/tunnel-rs/install.ps1))) 20251210172710
```

> **Note:** Prerelease artifacts may not include Windows binaries. If unavailable, use a stable release tag or build from source.

</details>

### From Source

```bash
cargo install --path .
```

### Supported Platforms

tunnel-rs works on Linux, macOS, and Windows.

Official prebuilt release artifacts currently include:
- **Linux** (x86_64, ARM64)
- **macOS** (Apple Silicon)
- **Windows** (x86_64, stable releases)

Intel macOS is supported when building from source.

### Docker & Kubernetes

Container images are available at `ghcr.io/flexaccessdev/tunnel-rs`.

Access services running in Docker or Kubernetes remotely — without opening ports, configuring ingress, or requiring `kubectl`. See [container-deploy/](container-deploy/) for Docker Compose and Kubernetes configurations.

---

# Quick Start

End to end in three steps. [Setup](#setup) below explains what each key is for
and where it lives.

## 1. Generate the keys (one-time)

Client key first: the server will not accept a connection until it already holds
that client's public key ID. The server has an authentication key of its own,
whose fingerprint every client pins.

Authentication keys, the client's and the server's, are managed by the standalone
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys) CLI;
install it with its one-line installer:

```bash
# Linux/macOS (Windows: irm https://flexaccessdev.github.io/flexaccess-keys/install.ps1 | iex)
curl -sSL https://flexaccessdev.github.io/flexaccess-keys/install.sh | bash
```

Prebuilt binaries and `cargo install` alternatives are in its
[releases page](https://github.com/flexaccessdev/flexaccess-keys/releases) and
[README](https://github.com/flexaccessdev/flexaccess-keys#installation).

```bash
# 1. On the client machine - generate the private key and print its
#    public key ID (mldsa87-id:...). Send only client.id to the server
#    admin.
flexaccess-keys generate-client-key --output client.key &&
  flexaccess-keys show-client-key --private-key-file client.key > client.id

# 2. On the server machine - authorize that client by adding its public key
#    ID to the authorized-clients file. A comment naming the client (such as
#    "alice laptop") may follow it on the same line.
cat client.id >> authorized_clients

# 3. On the server machine - generate the persistent identity to dial
tunnel-rs generate-server-key --output ./server.key
# Output: EndpointId: 2xnbkpbc7izsilvewd7c62w7wnwziacmpfwvhcrya5nt76dqkpga

# 4. On the server machine - generate the server's auth key and print the
#    fingerprint clients pin
flexaccess-keys generate-server-key --output ./server_auth.key
flexaccess-keys show-server-key --private-key-file ./server_auth.key
# Output: SHA384:<64 base64url characters>
```

## 2. TCP Tunnel (e.g., SSH)

**Server** (on server — waits for client connections):
```bash
tunnel-rs server \
  --secret-file ./server.key \
  --auth-key-file ./server_auth.key \
  --allowed-tcp 127.0.0.0/8 \
  --authorized-clients-file ./authorized_clients
```

Output:
```
EndpointId: 2xnbkpbc7izsilvewd7c62w7wnwziacmpfwvhcrya5nt76dqkpga
Server auth key fingerprint: SHA384:<64 base64url characters>
Authorized clients: 1
Waiting for clients to connect...
```

**Client** (on client — requests source from server):
```bash
tunnel-rs client \
  --server-node-id <SERVER_ENDPOINT_ID> \
  --server-fingerprint <SERVER_FINGERPRINT> \
  --source tcp://127.0.0.1:22 \
  --target 127.0.0.1:2222 \
  --private-key-file ./client.key
```

Then connect: `ssh -p 2222 user@127.0.0.1`

## 3. UDP Tunnel (e.g., WireGuard/Game/DNS)

**Server**:
```bash
tunnel-rs server \
  --secret-file ./server.key \
  --auth-key-file ./server_auth.key \
  --allowed-udp 127.0.0.0/8 \
  --authorized-clients-file ./authorized_clients
```

**Client**:
```bash
tunnel-rs client \
  --server-node-id <SERVER_ENDPOINT_ID> \
  --server-fingerprint <SERVER_FINGERPRINT> \
  --source udp://127.0.0.1:51820 \
  --target 0.0.0.0:51820 \
  --private-key-file ./client.key
```

---

# Setup

The reference behind [Quick Start](#quick-start). Three unrelated keys are
involved: the **client authentication key**, which proves who is connecting; the
**server authentication key**, which proves to each client that it reached the
server it pinned; and the **server identity key**, which gives the server a
stable EndpointId to dial. The client's comes first, since the server will not
accept a connection until it already holds that client's public key ID.

## Client Authentication Key

Clients authenticate after the iroh connection is established by signing the
connection's TLS session (its exporter output) with an ML-DSA-87 key, once the
server has proved its own key. This authentication identity is independent of
the client's ephemeral iroh EndpointId.

Key management lives in the shared
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys)
repository: its standalone CLI generates and inspects keys, and its crate
provides the encoding, file handling, and public-key derivation tunnel-rs
links against — the format is not tied to tunnel-rs. Install the CLI with its
one-line installer (see [Quick Start](#1-generate-the-keys-one-time)) or grab
the binary from the
[flexaccess-keys releases](https://github.com/flexaccessdev/flexaccess-keys/releases):

```bash
# On the client: write a compact private key, then print its public key ID
mkdir -p ~/.config/tunnel-rs
flexaccess-keys generate-client-key --output ~/.config/tunnel-rs/client.key
flexaccess-keys show-client-key \
  --private-key-file ~/.config/tunnel-rs/client.key
# stdout: mldsa87-id:<70 base64url characters>
```

The private key file is compact and self-describing. Only the 32-byte seed and
its checksum are stored; each value above it sits on a line of its own, so it
can be copied by selecting its line:

```text
# ML-DSA-87 authentication key
# Created: 2026-12-03T19:00:00Z
#
# Public key ID: to authorize this key, add this line to a server's
# authorized-clients file, optionally followed by a space and a comment
# naming the client (such as "alice laptop").
mldsa87-id:<70 base64url characters>
#
# Server fingerprint: if this is a server's key, its clients pin this line.
SHA384:<64 base64url characters>
#
# Private key, keep secret:
mldsa87-sec:<urlsafe-base64-private-seed-and-checksum>
```

See the shared repository's
[key-format specification](https://github.com/flexaccessdev/flexaccess-keys/blob/main/docs/key-format.md)
for the canonical encoding and authorized-clients grammar. To reprint the
public key ID of a key you already have, use
`flexaccess-keys show-client-key`.

Add the client's `mldsa87-id:` public key ID to the server's
authorized-clients file. It names the client's key by the SHA-384 of its public
key and ends in a checksum, so a mistyped one is refused when the server reads
the file; the client presents the full key when it connects, and the server
accepts it when its hash is listed and its signature verifies. Whitespace
separates the public key ID from an optional comment, which runs to end of line
and identifies the client in successful-authentication logs:

```text
# Blank lines and comment lines are ignored.
mldsa87-id:<70 base64url characters> alice laptop
mldsa87-id:<70 base64url characters> bob workstation
```

The `SHA384:` server fingerprint names the same hash with a different prefix and
no checksum, so neither can be pasted where the other belongs: a server refuses
a `SHA384:` line in its authorized-clients file, and a client refuses a
`mldsa87-id:` public key ID as its server fingerprint.

### Configuration File

**Server** (`server.toml`):
```toml
[iroh]
authorized_clients_file = "/etc/tunnel-rs/authorized_clients"
```

**Client** (`client.toml`):
```toml
[iroh]
private_key_file = "~/.config/tunnel-rs/client.key"
```

## Server Authentication Key

Required. On every connection the server proves an ML-DSA-87 key of its own by
signing the connection's TLS session, before the client sends it anything. Each
client pins that key by its `SHA384:` fingerprint and closes the connection
when the server cannot prove it — so a client never reveals its key, its proof,
or any tunnel data to a peer that is not the server it was configured for, and
the server's authentication does not rest on iroh's Ed25519 EndpointId. It is
the same key format as the client's, generated with the same CLI:

```bash
flexaccess-keys generate-server-key --output ./server_auth.key
flexaccess-keys show-server-key --private-key-file ./server_auth.key
# stdout: SHA384:<64 base64url characters>
```

The server also logs the fingerprint at startup (`Server auth key fingerprint:`).
Hand it to client operators through a channel you already trust, never from the
connection being checked. A new server auth key needs every client's
`server_fingerprint` updated.

**Server** (`server.toml`):
```toml
[iroh]
auth_key_file = "/etc/tunnel-rs/server_auth.key"
```

**Client** (`client.toml`):
```toml
[iroh]
server_fingerprint = "SHA384:<64 base64url characters>"
```

## Server Identity

Required. Only the server needs a persistent key — clients use ephemeral iroh
identities — and it is what keeps the server's EndpointId stable across restarts
so clients can reconnect reliably:

```bash
# Generate key and output EndpointId
tunnel-rs generate-server-key --output ./server.key

# Show EndpointId for existing key
tunnel-rs show-server-id --secret-file ./server.key
```

Then point the server at it — `--secret-file ./server.key` on the CLI, or:

**Config file** (`server.toml`):
```toml
[iroh]
secret_file = "./server.key"
```

---

# Usage

## CLI Options

### server

| Option | Default | Description |
|--------|---------|-------------|
| `--config`, `-c` | - | Path to TOML config file |
| `--default-config` | false | Load config from `~/.config/tunnel-rs/server.toml` |
| `--config-stdin` | false | Read JSON config from stdin for automation/IPC (use `-c` for normal usage) |
| `--allowed-tcp` | - | Allowed TCP networks in CIDR notation (repeatable) |
| `--allowed-udp` | - | Allowed UDP networks in CIDR notation (repeatable) |
| `--authorized-clients-file` | required | Path to the authorized-clients file: an SSH-like list of the `mldsa87-id:` public key IDs of the clients this server admits. Required unless the list comes from `[iroh].authorized_clients_file` or, with `--config-stdin`, an inline `[iroh].authorized_clients` |
| `--auth-key-file` | required | Path to the server's ML-DSA-87 auth key, proved to every client (clients pin its fingerprint, logged at startup). Required unless the key comes from `[iroh].auth_key_file` or, with `--config-stdin`, an inline `[iroh].auth_key` |
| `--max-sessions` | 100 | Maximum concurrent sessions |
| `--secret-file` | - | Path to secret key file for persistent server identity |
| `--relay-url` | public | Custom relay server URLs, repeatable: one or more unique URLs (a repeated one is ignored). One works (reduced-redundancy mode, no failover); with two or more the server fails over at runtime onto one that still works. Startup fails if no relay is reachable, or if the endpoint does not come online in time (see the [startup probe policy](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md#custom-relay-validation-the-per-relay-startup-probe)) |
| `--relay-auth-token` | - | Shared bearer token for the custom relays; requires `--relay-url`, every one `https://` or `wss://`, or `http://` or `ws://` on this machine (a loopback address or `localhost`) |
| `--relay-quic-addr-discovery` | true | Whether the custom relays serve QUIC address discovery, all or none; requires `--relay-url`. Set `false` for relays behind a Cloudflare Tunnel or another HTTP-only front, which otherwise delay startup by up to 3 s (see [QUIC address discovery on custom relays](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md#quic-address-discovery-on-custom-relays)) |
| `--relay-only` | false | For testing: force all traffic through the relays, custom or default (the default public ones are rate-limited). CLI-only; not supported in config files |

**Environment variables** (for containers and automation scripts):

| Env Var | Description |
|---------|-------------|
| `TUNNEL_RS_AUTHORIZED_CLIENTS_FILE` | Path to the server's authorized-clients file |
| `TUNNEL_RS_AUTH_KEY_FILE` | Path to the server's ML-DSA-87 auth key |
| `TUNNEL_RS_SECRET` | Base64-encoded secret key for persistent server identity, either the bare key or a whole generated key file (use this or `--secret-file`) |
| `TUNNEL_RS_RELAY_AUTH_TOKEN` | Shared bearer token for the custom relays (use this instead of `--relay-auth-token` to keep it out of the process list) |

### client

| Option | Default | Description |
|--------|---------|-------------|
| `--config`, `-c` | - | Path to TOML config file |
| `--default-config` | false | Load config from `~/.config/tunnel-rs/client.toml` |
| `--config-stdin` | false | Read JSON config from stdin for automation/IPC (use `-c` for normal usage) |
| `--server-node-id`, `-n` | required | EndpointId of the server |
| `--server-fingerprint` | required | `SHA384:` fingerprint of the server's auth key; the server must prove that key before the client sends it anything. Required unless set as `[iroh].server_fingerprint` |
| `--source`, `-s` | required | Source address to request from server (tcp://host:port or udp://host:port) |
| `--target`, `-t` | required | Local address to listen on |
| `--private-key-file` | required | Path to the ML-DSA-87 authentication private key. Required unless the key comes from `[iroh].private_key_file` or, with `--config-stdin`, an inline `[iroh].private_key` |
| `--relay-url` | public | Custom relay server URLs, repeatable; must match the server's list. Startup fails if no relay is reachable, or if the endpoint does not come online in time (see the [startup probe policy](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md#custom-relay-validation-the-per-relay-startup-probe)) |
| `--relay-auth-token` | - | Shared bearer token for the custom relays; requires `--relay-url`, every one `https://` or `wss://`, or `http://` or `ws://` on this machine (a loopback address or `localhost`) |
| `--relay-quic-addr-discovery` | true | Whether the custom relays serve QUIC address discovery, all or none; requires `--relay-url`. Set `false` for relays behind a Cloudflare Tunnel or another HTTP-only front, which otherwise delay startup by up to 3 s (see [QUIC address discovery on custom relays](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md#quic-address-discovery-on-custom-relays)) |
| `--relay-only` | false | For testing: force all traffic through the relays, custom or default (the default public ones are rate-limited). CLI-only; not supported in config files |

**Environment variables** (for containers and automation scripts):

| Env Var | Description |
|---------|-------------|
| `TUNNEL_RS_PRIVATE_KEY_FILE` | Path to the ML-DSA-87 authentication private key |
| `TUNNEL_RS_RELAY_AUTH_TOKEN` | Shared bearer token for the custom relays (use this instead of `--relay-auth-token` to keep it out of the process list) |

## Configuration Files

Use `--default-config` to load from the default location, or `-c <path>` for a custom path (both TOML). For normal usage, prefer config files so your settings are saved and reusable. The third form, [`--config-stdin`](#json-config-via-stdin), is for automation. Only one of the three may be used at a time. Whichever form you use, `role` (`"server"` or `"client"`) is a required **top-level** field that is checked against the subcommand; every other setting goes under the `[iroh]` section. Unknown keys are rejected, so a typo fails at startup instead of being silently ignored.

> **Security:** In TOML, keys are referenced by path only: `private_key_file`, `authorized_clients_file`, `auth_key_file`, and `secret_file`. Their inline counterparts (`private_key`, `authorized_clients`, `auth_key`, `secret`) are rejected in config files and available only through JSON [`--config-stdin`](#json-config-via-stdin) automation — plus `TUNNEL_RS_SECRET` for the server endpoint secret.

**Default locations:**
- Server: `~/.config/tunnel-rs/server.toml`
- Client: `~/.config/tunnel-rs/client.toml`

> **Note:** `--relay-only` — which forces connections through the relays instead of attempting direct ones — is intentionally **CLI-only** and is not supported in config files to avoid accidental activation.

### Server Config Example

```toml
# Example server configuration

# Required: validates config matches CLI command
role = "server"

[iroh]
secret_file = "./server.key"
# relay_urls = ["https://relay1.example.com", "https://relay2.example.com"]
max_sessions = 100

# The clients' mldsa87-id: public key IDs, one per line with optional
# trailing comments
authorized_clients_file = "/etc/tunnel-rs/authorized_clients"

# The server's own ML-DSA-87 auth key; clients pin its fingerprint
auth_key_file = "/etc/tunnel-rs/server_auth.key"

[iroh.allowed_sources]
tcp = ["127.0.0.0/8", "192.168.0.0/16"]
udp = ["10.0.0.0/8"]
```

> [!NOTE]
> See [`server.toml.example`](server.toml.example) for the full example.

```bash
# Load from default location
tunnel-rs server --default-config

# Load from custom path
tunnel-rs server -c ./my-server.toml
```

### Client Config Example

```toml
# Example client configuration

# Required: validates config matches CLI command
role = "client"

[iroh]
server_node_id = "2xnbkpbc7izsilvewd7c62w7wnwziacmpfwvhcrya5nt76dqkpga"
# Fingerprint of the server's auth key, as the server logs it
server_fingerprint = "SHA384:<64 base64url characters>"
request_source = "tcp://127.0.0.1:22"
target = "127.0.0.1:2222"
# relay_urls = ["https://relay1.example.com", "https://relay2.example.com"]

# ML-DSA-87 authentication private key
private_key_file = "~/.config/tunnel-rs/client.key"
```

> [!NOTE]
> See [`client.toml.example`](client.toml.example) for the full example.

```bash
# Load from default location
tunnel-rs client --default-config

# Load from custom path
tunnel-rs client -c ./my-client.toml
```

### JSON Config via stdin

For automation and IPC, `--config-stdin` takes the same structure as JSON. It is
self-delimiting, so the parent process can keep stdin open after writing it:

```python
import json, socket, subprocess, time

config = {
    "role": "client",
    "iroh": {
        "server_node_id": "<SERVER_NODE_ID>",
        "server_fingerprint": "<SERVER_FINGERPRINT>",
        "private_key_file": "/run/secrets/tunnel-rs-client.key",
        "request_source": "tcp://127.0.0.1:22",
        "target": "127.0.0.1:2222",
    }
}

proc = subprocess.Popen(
    ["tunnel-rs", "client", "--config-stdin"],
    stdin=subprocess.PIPE,
)
proc.stdin.write(json.dumps(config).encode())
proc.stdin.flush()  # config is parsed immediately, no need to close stdin

# wait for the forwarded port to be ready
for attempt in range(10):
    try:
        with socket.create_connection(("127.0.0.1", 2222), timeout=2):
            print("tunnel is up")
            break
    except OSError:
        time.sleep(1)
else:
    raise RuntimeError("tunnel failed to start")

input("press enter to quit..")
proc.terminate()
```

#### Inline keys

Because a stdin config never touches disk, it may carry the keys themselves
instead of paths — useful when the keys come from a secret manager and you would
rather not materialize files:

```python
client_config = {
    "role": "client",
    "iroh": {
        "server_node_id": "<SERVER_NODE_ID>",
        "server_fingerprint": "<SERVER_FINGERPRINT>",
        # bare token, or the whole generated key file including its "#" comments
        "private_key": "mldsa87-sec:<urlsafe base64 private seed and checksum>",
        "request_source": "tcp://127.0.0.1:22",
        "target": "127.0.0.1:2222",
    },
}

server_config = {
    "role": "server",
    "iroh": {
        # inline endpoint identity, same as TUNNEL_RS_SECRET; bare key or the
        # whole generated key file including its "#" comments
        "secret": "<base64 server secret key>",
        # the server's auth key: bare token or the whole generated key file
        "auth_key": "mldsa87-sec:<urlsafe base64 private seed and checksum>",
        # one authorized-clients entry per element, comments and all
        "authorized_clients": [
            "mldsa87-id:<70 base64url characters> alice laptop",
            "mldsa87-id:<70 base64url characters> bob desktop",
        ],
        "allowed_sources": {"tcp": ["127.0.0.0/8"]},
    },
}
```

Each inline field replaces its `_file` counterpart; setting both forms is an
error. `--private-key-file` / `--authorized-clients-file` / `--auth-key-file` on
the command line, and `TUNNEL_RS_PRIVATE_KEY_FILE` /
`TUNNEL_RS_AUTHORIZED_CLIENTS_FILE` / `TUNNEL_RS_AUTH_KEY_FILE` in the
environment, still win over the inline config values.

### Overriding Config Values

CLI arguments take precedence over config file values. Use `--default-config` with CLI arguments to override specific fields:

```bash
# Use config but override source and target
tunnel-rs client --default-config \
  --source tcp://localhost:3000 \
  --target 127.0.0.1:8080

# Use config but override allowed networks
tunnel-rs server --default-config \
  --allowed-tcp 10.0.0.0/8
```

This lets you keep common settings (keys, relay URLs) in the config file while varying per-session options on the command line. You can also omit fields like `source` and `target` from the config entirely and provide them only via CLI.

### Transport Tuning

QUIC transport parameters can be tuned via an optional `[iroh.transport]` section in either config file. These are **config-only** (no CLI flags) and all have sensible defaults — only set them if you need to.

```toml
[iroh.transport]
# Congestion controller: "cubic" (default), "bbr", or "newreno"
congestion_controller = "cubic"
# QUIC per-stream receive window in bytes (default: 67108864 = 64MB; range 1024-67108864)
receive_window = 67108864
# QUIC send window in bytes (default: 67108864 = 64MB; range 1024-67108864)
send_window = 67108864
# QUIC ACK-eliciting threshold (default: unset = iroh/quinn default cadence; range 0-65535)
# Leave unset unless you have measured a benefit. 0 requests ACKs for every packet.
# ack_eliciting_threshold = 2
```

The connection-level receive window uses iroh's default. If `send_window` is omitted but `receive_window` is set, the send window defaults to twice the stream receive window, capped at the 64MB default. See [`server.toml.example`](server.toml.example) and [`client.toml.example`](client.toml.example) for the annotated reference.

## Utility Commands

### Authentication keys (flexaccess-keys)

Authentication keys, the clients' and the server's, are managed by the standalone
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys) CLI,
which provides `generate-client-key`, `generate-server-key`, `show-client-key`
and `show-server-key`: age-style key files on
stdout, `--output` files with mode `0600` that are not overwritten without
`--force`, `--json` automation modes, and stderr reserved for errors. Install it with the one-line installer
(`curl -sSL https://flexaccessdev.github.io/flexaccess-keys/install.sh | bash`)
or download it from the
[flexaccess-keys releases](https://github.com/flexaccessdev/flexaccess-keys/releases)
page; that repository's README and
[key-format specification](https://github.com/flexaccessdev/flexaccess-keys/blob/main/docs/key-format.md)
are the reference for the commands and the format:

```bash
# Authorize a new client key, with a comment naming the client; each step runs
# only if the one before succeeded
flexaccess-keys generate-client-key --output client.key &&
  id=$(flexaccess-keys show-client-key --private-key-file client.key) &&
  printf '\n%s alice laptop\n' "$id" >> authorized_clients

# The server's key and the fingerprint its clients pin
flexaccess-keys generate-server-key --output server_auth.key
flexaccess-keys show-server-key --private-key-file server_auth.key
```

tunnel-rs links against the same crate for parsing and verification. The
session-bound transcript is
[flexaccess-iroh's](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md);
tunnel-rs supplies only its own domain-separation context.

### generate-server-key

```bash
tunnel-rs generate-server-key --output ./server.key

# Emit a new keypair as JSON without writing a file
tunnel-rs generate-server-key --json
# Output: {"public_key":"...","private_key":"..."}

# Without --output the key file goes to stdout
tunnel-rs generate-server-key > ./server.key

# Overwrite an existing key file
tunnel-rs generate-server-key --output ./server.key --force
```

The key file carries the EndpointId in a comment above the key, so `head` on it
tells you which identity it is:

```text
# tunnel-rs server secret key (iroh endpoint identity)
# Created: 2026-08-11T19:05:43Z
# EndpointId: 2xnbkpbc7izsilvewd7c62w7wnwziacmpfwvhcrya5nt76dqkpga
frBCAKqLx5GKmHQkN7DqFYJcEsZdteyKPmIS7a91nqQ=
```

Comment lines are skipped wherever a secret key is read, so the whole file also
works as `TUNNEL_RS_SECRET` or as an inline `secret` in a `--config-stdin` config.

With `--output` the key file is created with `0600` permissions on Unix and the
EndpointId is printed to stdout. Without `--output` (or with `--output -`) the
key file goes to stdout and the EndpointId to stderr — remember to restrict permissions yourself when
redirecting to a file. The stderr copy is skipped when stdout is a terminal,
where the `# EndpointId:` header already shows it — there, copy only what follows
`# EndpointId: `, not the whole comment line, when handing the id to a client's
`--server-node-id`. Existing files are not overwritten unless `--force` is
passed. With `--json`, no file is written and both keys are emitted to stdout as
one object.

### show-server-id

```bash
tunnel-rs show-server-id --secret-file ./server.key

# Machine-readable form
tunnel-rs show-server-id --secret-file ./server.key --json
# Output: {"public_key":"..."}
```

## Security

- All traffic is encrypted using QUIC/TLS 1.3. Every connection between tunnel-rs peers uses the ML-KEM-1024 key exchange (a server refuses a classical one) and prefers AES-256-GCM; see flexaccess-iroh's [cryptography inventory](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md), which also covers relay TLS (post-quantum, with no classical key exchange to fall back to) and what stays classical (iroh's Ed25519 endpoint identity, relay certificates)
- The EndpointId is a public key that addresses the server; authentication does not rest on it
- The QUIC ALPN is a fixed value (`mf/4`) shared by all peers; access control is handled by mutual ML-DSA-87 public-key authentication.
- Immediately after the QUIC connection, on a dedicated auth stream, the server proves the key the client pinned by fingerprint, and only then does the client prove its own. Each side signs the connection's TLS exporter output, so a proof verifies on that connection only and cannot be replayed or relayed onto another; both sides refuse a proof made over a session that is not ML-KEM-1024. The client authentication key is independent of the ephemeral iroh client identity.
- Secret key files are created with `0600` permissions (Unix) and appropriate permissions on Windows
- Treat endpoint and authentication private-key files like passwords

## Exit Codes (Client Mode)

The client process uses categorized exit codes so wrapper scripts can distinguish transient failures (retry) from permanent errors (stop).

| Exit Code | Meaning | Retry? |
|-----------|---------|--------|
| 0 | Success | N/A |
| 1 | General/unexpected error | Use judgment |
| 2 | Configuration error (invalid arguments, bad key format, missing fields) | No — fix configuration |
| 3 | Authentication failure (client key rejected, server did not prove the pinned key, auth timeout) | No — fix credentials or the pinned fingerprint |
| 10 | Connection establishment failed (timeout, relay failure, server unreachable) | Only if it worked before |
| 11 | Connection lost after tunnel was established | Yes — always retry |

Example retry wrapper script:

```bash
#!/bin/bash
succeeded_before=false
while true; do
    tunnel-rs client --default-config
    code=$?
    case $code in
        0)   echo "Clean exit"; break ;;
        2|3) echo "Unrecoverable error (exit $code), not retrying"; exit $code ;;
        10)
            if [ "$succeeded_before" = true ]; then
                echo "Connection failed (previously connected), retrying in 5s..."
                sleep 5
            else
                echo "Never connected successfully (exit 10), not retrying"
                exit $code
            fi
            ;;
        11)  succeeded_before=true
             echo "Connection lost, retrying in 5s..."
             sleep 5 ;;
        *)   echo "Unexpected error (exit $code), retrying in 10s..."; sleep 10 ;;
    esac
done
```

---

# Self-Hosting

Optional. Out of the box tunnel-rs uses n0's public relays and needs no
infrastructure of your own — this section is for when you want none of theirs
either.

For custom relay servers and fully independent operation without public
infrastructure, see
**[flexaccess-iroh docs](https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs)** —
the iroh transport docs shared with
[ezvpn](https://github.com/flexaccessdev/ezvpn) and
[flextunnel](https://github.com/flexaccessdev/flextunnel):
[self-hosting](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/self-hosting.md)
(running your own relay, including the single-port Cloudflare Tunnel setup) and
[relays and address lookup](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md)
(the design). tunnel-rs is the **reference program for relay-only setups** — use
its relay-only e2e script to validate a freshly deployed relay.

Three behaviors are worth reading up on before configuring relays, all covered in
[relays and address lookup](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md)
and [relay failover](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relay-failover.md):
custom relays disable internet discovery (configure **both** sides with the full
relay list); one custom relay works, but only two or more unique ones let a
server ride out a relay outage, by moving in place onto
another configured relay that still works, keeping its
identity and its connections on direct paths (a connection whose only path ran
through the failed relay times out, and that client exits with code 11, to be
restarted by a supervisor or a [retry wrapper](#exit-codes-client-mode); a
single relay is reduced-redundancy mode, with a startup warning and nothing to
fail over to); and each unreachable relay is a warning, while startup fails when
none is reachable, or when the endpoint does not come online in time even though
some relay answered its probe (the exact rules are in the
[startup probe policy](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md#custom-relay-validation-the-per-relay-startup-probe)).

A relay reached over TLS must also speak a post-quantum key exchange,
ML-KEM-1024 or the hybrid X25519MLKEM768: tunnel-rs offers no classical one.
iroh-relay serving its own TLS offers the hybrid since 1.7.0, and Cloudflare's
edge does by default; any other TLS front needs one of the two. A plain
`http://` relay, such as a local dev relay, has no TLS and is unaffected. See
[TLS requirements for HTTPS relays](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md#tls-requirements-for-https-relays)
for the requirement, and
[production relay with TLS](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/self-hosting.md#production-relay-with-tls)
for how to check a relay against it.

The one tunnel-rs-specific knob is `--relay-only`, which forces every byte
through the relays instead of attempting direct paths. It is meant for testing
the relay path and works with custom relays or the default public ones, which are
rate-limited. It is **CLI-only** and not accepted in config files, to avoid
accidental activation.

## License

MIT — see [LICENSE](LICENSE).
