//! tunnel-rs
//!
//! Forwards TCP or UDP traffic through iroh P2P connections.

mod auth;
mod buffer;
mod config;
mod error;
mod iroh_mode;
mod net;
mod secret;
mod signaling;

use crate::error::{ErrorCategory, TunnelError};
use ::iroh::SecretKey;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use flexaccess_iroh::flexaccess_keys;
use std::path::PathBuf;

use crate::config::{
    ClientConfig, ConfigSource, ServerConfig, TransportTuning, expand_tilde, load_client_config,
    load_server_config, parse_config_from_reader, validate_transport_tuning,
};
use crate::iroh_mode::endpoint::{
    RelayConfig, load_secret, load_secret_from_string, secret_to_endpoint_id,
};

/// Default `env_logger` filter: tunnel-rs's own code at `info`, the noisy
/// transport deps (iroh, its tracing bridge and the mDNS crate under it) at
/// `warn`, and the mDNS sends at `error`: a process that cannot send on its
/// local network (Local Network access off on macOS) would log every failed
/// one, which the shared crate's check reports once instead
/// (`flexaccess_iroh::local_network`). The sends' directive also hides the
/// crate's other socket warnings, of which only a failed multicast join on the
/// default interface can occur here (the crate carries on past it).
/// Overridable at runtime via `RUST_LOG`, which brings them back.
const DEFAULT_LOG_FILTER: &str =
    "info,iroh=warn,tracing=warn,swarm_discovery=warn,swarm_discovery::socket=error";

#[derive(Parser)]
#[command(name = "tunnel-rs")]
#[command(version)]
#[command(about = "Forward TCP/UDP traffic through iroh P2P connections")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run as server (accepts connections and forwards to source)
    #[command(arg_required_else_help = true)]
    Server {
        /// Path to config file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Load config from default location (~/.config/tunnel-rs/server.toml)
        #[arg(long)]
        default_config: bool,

        /// Read JSON config from stdin for automation/IPC (use -c for normal usage)
        #[arg(long)]
        config_stdin: bool,

        /// Allowed TCP source networks in CIDR notation (repeatable)
        /// E.g., --allowed-tcp 127.0.0.0/8 --allowed-tcp 192.168.0.0/16
        #[arg(long = "allowed-tcp")]
        allowed_tcp: Vec<String>,

        /// Allowed UDP source networks in CIDR notation (repeatable)
        /// E.g., --allowed-udp 10.0.0.0/8 --allowed-udp ::1/128
        #[arg(long = "allowed-udp")]
        allowed_udp: Vec<String>,

        /// Maximum concurrent sessions (default: 100)
        #[arg(long)]
        max_sessions: Option<usize>,

        /// Path to secret key file for persistent identity
        #[arg(long)]
        secret_file: Option<PathBuf>,

        /// Custom relay server URLs (give two or more unique ones for
        /// failover: the server moves onto another that still works when its
        /// home relay is lost; a single relay runs without failover)
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,

        /// Shared bearer token for the custom relays (requires --relay-url).
        /// Prefer TUNNEL_RS_RELAY_AUTH_TOKEN or config to keep it out of the process list.
        #[arg(long, value_name = "TOKEN")]
        relay_auth_token: Option<String>,

        /// Whether the custom relays serve QUIC address discovery, all or none
        /// (default: true; requires --relay-url). Set false for relays behind a
        /// Cloudflare Tunnel or another HTTP-only front, which otherwise delay
        /// startup by up to 3 s.
        #[arg(long, value_name = "BOOL")]
        relay_quic_addr_discovery: Option<bool>,

        /// For testing: force all connections through the relay servers
        /// (disables direct P2P). The default public relays are rate-limited.
        #[arg(long)]
        relay_only: bool,

        /// Path to the authorized-clients file: an SSH-like list of the
        /// `mldsa87-id:` public key IDs of the clients this server admits.
        #[arg(long, value_name = "FILE")]
        authorized_clients_file: Option<PathBuf>,

        /// Path to the server's ML-DSA-87 auth key, proved to every client.
        /// Clients pin its fingerprint, which the server logs at startup.
        #[arg(long, value_name = "FILE")]
        auth_key_file: Option<PathBuf>,
    },
    /// Run as client (connects to server and exposes local port)
    #[command(arg_required_else_help = true)]
    Client {
        /// Path to config file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Load config from default location (~/.config/tunnel-rs/client.toml)
        #[arg(long)]
        default_config: bool,

        /// Read JSON config from stdin for automation/IPC (use -c for normal usage)
        #[arg(long)]
        config_stdin: bool,

        /// EndpointId of the server to connect to
        #[arg(short = 'n', long)]
        server_node_id: Option<String>,

        /// Fingerprint (SHA384:...) of the server's ML-DSA-87 auth key, as the
        /// server logs it. The server must prove that key before the client
        /// sends it anything.
        #[arg(long, value_name = "FINGERPRINT")]
        server_fingerprint: Option<String>,

        /// Source address to request from server (tcp://host:port or udp://host:port)
        /// The server must have this in its --allowed-tcp or --allowed-udp list
        #[arg(short, long)]
        source: Option<String>,

        /// Local address to listen on (e.g., 127.0.0.1:2222)
        #[arg(short, long)]
        target: Option<String>,

        /// Custom relay server URLs (must match the server's list, since the
        /// server may be homed on any of them)
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,

        /// Shared bearer token for the custom relays (requires --relay-url).
        /// Prefer TUNNEL_RS_RELAY_AUTH_TOKEN or config to keep it out of the process list.
        #[arg(long, value_name = "TOKEN")]
        relay_auth_token: Option<String>,

        /// Whether the custom relays serve QUIC address discovery, all or none
        /// (default: true; requires --relay-url). Set false for relays behind a
        /// Cloudflare Tunnel or another HTTP-only front, which otherwise delay
        /// startup by up to 3 s.
        #[arg(long, value_name = "BOOL")]
        relay_quic_addr_discovery: Option<bool>,

        /// For testing: force all connections through the relay servers
        /// (disables direct P2P). The default public relays are rate-limited.
        #[arg(long)]
        relay_only: bool,

        /// Path to the client's ML-DSA-87 auth key (flexaccess-keys format).
        #[arg(long)]
        private_key_file: Option<PathBuf>,
    },
    /// Generate a server private key for persistent identity
    ///
    /// The private key gives the server a stable EndpointId that clients connect to.
    /// Without --output the key file is written to stdout and the EndpointId to
    /// stderr. With --output the key file is saved to that path (0600 on Unix)
    /// and the EndpointId is printed to stdout.
    /// Use show-server-id to display the public EndpointId derived from this key.
    GenerateServerKey {
        /// Path where to save the private key file ("-" means stdout).
        #[arg(short, long, conflicts_with = "json")]
        output: Option<PathBuf>,

        /// Overwrite existing file if it exists
        #[arg(long, requires = "output")]
        force: bool,

        /// Print the public and private keys as JSON instead of a key file
        #[arg(long)]
        json: bool,
    },
    /// Show the server's public EndpointId derived from a private key
    ///
    /// Clients use this EndpointId with --server-node-id to connect.
    ShowServerId {
        /// Path to the private key file
        #[arg(short, long)]
        secret_file: PathBuf,

        /// Print the EndpointId as JSON
        #[arg(long)]
        json: bool,
    },
}

fn env_var_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn normalize_optional_endpoint(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Where the server reads its authorized clients from.
enum AuthorizedClientsSource {
    File(PathBuf),
    /// Inline entries from a `--config-stdin` config.
    Inline(Vec<String>),
}

/// Where an ML-DSA-87 auth key (the client's, or the server's own) is read
/// from.
enum PrivateKeySource {
    File(PathBuf),
    /// Inline key from a `--config-stdin` config, and the field it came from.
    Inline(String, &'static str),
}

/// Load the server's authorized clients, rejecting a source that holds none.
fn load_authorized_clients(source: AuthorizedClientsSource) -> Result<auth::AuthorizedClients> {
    let (clients, origin) = match source {
        AuthorizedClientsSource::File(path) => {
            let path = expand_tilde(&path);
            let origin = path.display().to_string();
            (flexaccess_keys::load_authorized_clients(&path)?, origin)
        }
        AuthorizedClientsSource::Inline(entries) => {
            let origin = "[iroh].authorized_clients".to_string();
            (
                flexaccess_keys::parse_authorized_client_entries(&entries, &origin)?,
                origin,
            )
        }
    };
    if clients.is_empty() {
        anyhow::bail!("No authorized clients found in {}", origin);
    }
    Ok(clients.into())
}

/// Load an ML-DSA-87 auth key.
fn load_private_key(source: PrivateKeySource) -> Result<flexaccess_keys::PrivateKey> {
    Ok(match source {
        PrivateKeySource::File(path) => flexaccess_keys::load_private_key(&expand_tilde(&path))?,
        PrivateKeySource::Inline(key, origin) => flexaccess_keys::parse_private_key(&key, origin)?,
    })
}

/// Parse the server fingerprint a client pins.
fn parse_server_fingerprint(value: &str) -> Result<auth::Fingerprint> {
    value
        .trim()
        .parse()
        .map_err(anyhow::Error::from)
        .context("Invalid server fingerprint (expected SHA384:...)")
}

/// Resolved server parameters from the CLI and the `[iroh]` config section.
/// CLI values take precedence over config file values.
struct ServerIrohParams {
    allowed_tcp: Vec<String>,
    allowed_udp: Vec<String>,
    max_sessions: Option<usize>,
    secret: Option<String>,
    secret_file: Option<PathBuf>,
    relay_urls: Vec<String>,
    relay_auth_token: Option<String>,
    relay_quic_addr_discovery: Option<bool>,
    authorized_clients: Option<AuthorizedClientsSource>,
    auth_key: Option<PrivateKeySource>,
    transport: TransportTuning,
}

/// Resolve iroh server parameters from CLI and config.
/// Env vars, read through `env`, take precedence over config for sensitive
/// fields.
fn resolve_server_iroh_params(
    cli: &Command,
    iroh_cfg: Option<&crate::config::IrohConfig>,
    env: impl Fn(&str) -> Option<String>,
) -> ServerIrohParams {
    let cfg = iroh_cfg.cloned().unwrap_or_default();
    let cfg_allowed = cfg.allowed_sources.clone().unwrap_or_default();

    let Command::Server {
        allowed_tcp,
        allowed_udp,
        max_sessions,
        secret_file,
        relay_urls,
        relay_auth_token,
        relay_quic_addr_discovery,
        authorized_clients_file,
        auth_key_file,
        ..
    } = cli
    else {
        unreachable!("resolve_server_iroh_params called with non-server command");
    };

    let env_secret = env("TUNNEL_RS_SECRET");
    let (secret, secret_file) = if env_secret.is_some() || secret_file.is_some() {
        (env_secret, secret_file.clone())
    } else {
        (cfg.secret.clone(), cfg.secret_file.clone())
    };

    ServerIrohParams {
        allowed_tcp: if allowed_tcp.is_empty() {
            cfg_allowed.tcp.clone()
        } else {
            allowed_tcp.clone()
        },
        allowed_udp: if allowed_udp.is_empty() {
            cfg_allowed.udp.clone()
        } else {
            allowed_udp.clone()
        },
        max_sessions: max_sessions.or(cfg.max_sessions),
        secret,
        secret_file,
        relay_urls: if relay_urls.is_empty() {
            cfg.relay_urls.clone().unwrap_or_default()
        } else {
            relay_urls.clone()
        },
        relay_auth_token: relay_auth_token
            .clone()
            .or_else(|| env("TUNNEL_RS_RELAY_AUTH_TOKEN"))
            .or(cfg.relay_auth_token.clone()),
        relay_quic_addr_discovery: relay_quic_addr_discovery.or(cfg.relay_quic_addr_discovery),
        authorized_clients: authorized_clients_file
            .clone()
            .or_else(|| env("TUNNEL_RS_AUTHORIZED_CLIENTS_FILE").map(PathBuf::from))
            .or(cfg.authorized_clients_file.clone())
            .map(AuthorizedClientsSource::File)
            .or_else(|| {
                cfg.authorized_clients
                    .clone()
                    .map(AuthorizedClientsSource::Inline)
            }),
        auth_key: auth_key_file
            .clone()
            .or_else(|| env("TUNNEL_RS_AUTH_KEY_FILE").map(PathBuf::from))
            .or(cfg.auth_key_file.clone())
            .map(PrivateKeySource::File)
            .or_else(|| {
                cfg.auth_key
                    .clone()
                    .map(|key| PrivateKeySource::Inline(key, "[iroh].auth_key"))
            }),
        transport: cfg.transport.clone(),
    }
}

/// Resolved client parameters from the CLI and the `[iroh]` config section.
/// CLI values take precedence over config file values.
struct ClientIrohParams {
    server_node_id: Option<String>,
    server_fingerprint: Option<String>,
    source: Option<String>,
    target: Option<String>,
    relay_urls: Vec<String>,
    relay_auth_token: Option<String>,
    relay_quic_addr_discovery: Option<bool>,
    private_key: Option<PrivateKeySource>,
    transport: TransportTuning,
}

/// Resolve iroh client parameters from CLI and config.
/// Env vars take precedence over config for sensitive fields.
fn resolve_client_iroh_params(
    cli: &Command,
    iroh_cfg: Option<&crate::config::IrohConfig>,
) -> ClientIrohParams {
    let cfg = iroh_cfg.cloned().unwrap_or_default();

    let Command::Client {
        server_node_id,
        server_fingerprint,
        source,
        target,
        relay_urls,
        relay_auth_token,
        relay_quic_addr_discovery,
        private_key_file,
        ..
    } = cli
    else {
        unreachable!("resolve_client_iroh_params called with non-client command");
    };

    ClientIrohParams {
        server_node_id: server_node_id.clone().or(cfg.server_node_id.clone()),
        server_fingerprint: server_fingerprint
            .clone()
            .or(cfg.server_fingerprint.clone()),
        source: normalize_optional_endpoint(source.clone())
            .or_else(|| normalize_optional_endpoint(cfg.request_source.clone())),
        target: target.clone().or(cfg.target.clone()),
        relay_urls: if relay_urls.is_empty() {
            cfg.relay_urls.clone().unwrap_or_default()
        } else {
            relay_urls.clone()
        },
        relay_auth_token: relay_auth_token
            .clone()
            .or_else(|| env_var_opt("TUNNEL_RS_RELAY_AUTH_TOKEN"))
            .or(cfg.relay_auth_token.clone()),
        relay_quic_addr_discovery: relay_quic_addr_discovery.or(cfg.relay_quic_addr_discovery),
        private_key: private_key_file
            .clone()
            .or_else(|| env_var_opt("TUNNEL_RS_PRIVATE_KEY_FILE").map(PathBuf::from))
            .or(cfg.private_key_file.clone())
            .map(PrivateKeySource::File)
            .or_else(|| {
                cfg.private_key
                    .clone()
                    .map(|key| PrivateKeySource::Inline(key, "[iroh].private_key"))
            }),
        transport: cfg.transport.clone(),
    }
}

fn resolve_iroh_secret(secret: Option<String>, secret_file: Option<PathBuf>) -> Result<SecretKey> {
    match (secret, secret_file) {
        (Some(_), Some(_)) => {
            anyhow::bail!(
                "Cannot combine TUNNEL_RS_SECRET with --secret-file (or secret and secret_file in config)."
            );
        }
        (Some(secret), None) => {
            let trimmed = secret.trim();
            if trimmed.is_empty() {
                anyhow::bail!("Inline secret is empty. Provide a base64-encoded secret key.");
            }
            let secret = load_secret_from_string(trimmed)
                .context("Invalid inline secret key (expected base64)")?;
            let endpoint_id = secret_to_endpoint_id(&secret);
            log::info!("Loaded identity from inline secret");
            log::info!("EndpointId: {}", endpoint_id);
            Ok(secret)
        }
        (None, Some(path)) => {
            let expanded = expand_tilde(&path);
            let secret = load_secret(&expanded)?;
            let endpoint_id = secret_to_endpoint_id(&secret);
            log::info!("Loaded identity from: {}", expanded.display());
            log::info!("EndpointId: {}", endpoint_id);
            Ok(secret)
        }
        (None, None) => {
            anyhow::bail!(
                "Server identity is required. Generate a key with:\n\
                 tunnel-rs generate-server-key --output ./server.key\n\
                 Then pass --secret-file ./server.key or set [iroh].secret_file in server.toml."
            );
        }
    }
}

/// Load server config based on flags. Returns (config, source).
async fn resolve_server_config(
    config: Option<PathBuf>,
    default_config: bool,
    config_stdin: bool,
) -> Result<(ServerConfig, ConfigSource)> {
    let source_count = config.is_some() as u8 + default_config as u8 + config_stdin as u8;
    if source_count > 1 {
        anyhow::bail!("Only one of -c/--config, --default-config, or --config-stdin may be used");
    }

    if config_stdin {
        Ok((
            parse_config_from_reader(std::io::stdin()).await?,
            ConfigSource::Stdin,
        ))
    } else if let Some(path) = config {
        Ok((load_server_config(Some(&path))?, ConfigSource::File))
    } else if default_config {
        Ok((load_server_config(None)?, ConfigSource::File))
    } else {
        Ok((ServerConfig::default(), ConfigSource::None))
    }
}

/// Load client config based on flags. Returns (config, source).
async fn resolve_client_config(
    config: Option<PathBuf>,
    default_config: bool,
    config_stdin: bool,
) -> Result<(ClientConfig, ConfigSource)> {
    let source_count = config.is_some() as u8 + default_config as u8 + config_stdin as u8;
    if source_count > 1 {
        anyhow::bail!("Only one of -c/--config, --default-config, or --config-stdin may be used");
    }

    if config_stdin {
        Ok((
            parse_config_from_reader(std::io::stdin()).await?,
            ConfigSource::Stdin,
        ))
    } else if let Some(path) = config {
        Ok((load_client_config(Some(&path))?, ConfigSource::File))
    } else if default_config {
        Ok((load_client_config(None)?, ConfigSource::File))
    } else {
        Ok((ClientConfig::default(), ConfigSource::None))
    }
}

#[tokio::main]
async fn main() {
    std::process::exit(run().await);
}

async fn run() -> i32 {
    match run_inner().await {
        Ok(()) => 0,
        Err(err) => {
            let code = err
                .downcast_ref::<TunnelError>()
                .map(|e| match e.category {
                    ErrorCategory::Config => 2,
                    ErrorCategory::Auth => 3,
                    ErrorCategory::Connection => 10,
                    ErrorCategory::ConnectionLost => 11,
                })
                .unwrap_or(1);
            eprintln!("Error: {:#}", err);
            code
        }
    }
}

async fn run_inner() -> Result<()> {
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(DEFAULT_LOG_FILTER),
    )
    .try_init();

    let args = Args::parse();
    let command = args.command;

    match &command {
        Command::Server {
            config,
            default_config,
            config_stdin,
            relay_only,
            ..
        } => {
            let (cfg, source) =
                resolve_server_config(config.clone(), *default_config, *config_stdin).await?;
            if source != ConfigSource::None {
                cfg.validate(source)?;
            }

            let ServerIrohParams {
                allowed_tcp,
                allowed_udp,
                max_sessions,
                secret,
                secret_file,
                relay_urls,
                relay_auth_token,
                relay_quic_addr_discovery,
                authorized_clients,
                auth_key,
                transport,
            } = resolve_server_iroh_params(&command, cfg.iroh(), env_var_opt);
            let relay_config = RelayConfig::from_settings(
                &relay_urls,
                relay_auth_token,
                relay_quic_addr_discovery,
            )
            .map_err(TunnelError::config)?;
            let secret = resolve_iroh_secret(secret, secret_file)?;
            let authorized_clients = authorized_clients.ok_or_else(|| {
                TunnelError::config(anyhow::anyhow!(
                    "Authentication requires --authorized-clients-file, \
                     TUNNEL_RS_AUTHORIZED_CLIENTS_FILE, [iroh].authorized_clients_file, \
                     or [iroh].authorized_clients."
                ))
            })?;
            let authorized_clients =
                load_authorized_clients(authorized_clients).map_err(TunnelError::config)?;
            let auth_key = auth_key.ok_or_else(|| {
                TunnelError::config(anyhow::anyhow!(
                    "The server proves an ML-DSA-87 auth key to every client: \
                     provide --auth-key-file, TUNNEL_RS_AUTH_KEY_FILE, \
                     [iroh].auth_key_file, or [iroh].auth_key."
                ))
            })?;
            let auth_key = load_private_key(auth_key)
                .map_err(TunnelError::config)?
                .into();

            log::info!("Authorized clients: {}", authorized_clients.len());
            validate_transport_tuning(&transport, "iroh.transport")?;

            iroh_mode::run_multi_source_server(iroh_mode::MultiSourceServerConfig {
                allowed_tcp,
                allowed_udp,
                max_sessions,
                secret,
                relay_config,
                relay_only: *relay_only,
                auth_key,
                authorized_clients,
                transport,
            })
            .await
        }
        Command::Client {
            config,
            default_config,
            config_stdin,
            relay_only,
            ..
        } => {
            let (cfg, source) =
                resolve_client_config(config.clone(), *default_config, *config_stdin).await?;
            if source != ConfigSource::None {
                cfg.validate(source)?;
            }

            let ClientIrohParams {
                server_node_id,
                server_fingerprint,
                source,
                target,
                relay_urls,
                relay_auth_token,
                relay_quic_addr_discovery,
                private_key,
                transport,
            } = resolve_client_iroh_params(&command, cfg.iroh());
            let relay_config = RelayConfig::from_settings(
                &relay_urls,
                relay_auth_token,
                relay_quic_addr_discovery,
            )
            .map_err(TunnelError::config)?;
            let server_node_id = server_node_id.ok_or_else(|| {
                TunnelError::config(anyhow::anyhow!(
                    "server_node_id is required. Provide via --server-node-id or in config file."
                ))
            })?;
            let server_fingerprint = server_fingerprint.ok_or_else(|| {
                TunnelError::config(anyhow::anyhow!(
                    "server_fingerprint is required: the fingerprint of the server's auth key, \
                     as the server logs it. Provide via --server-fingerprint or \
                     [iroh].server_fingerprint."
                ))
            })?;
            let server_fingerprint =
                parse_server_fingerprint(&server_fingerprint).map_err(TunnelError::config)?;
            let source = source.ok_or_else(|| TunnelError::config(
                anyhow::anyhow!("Source is required. Provide via --source or [iroh].request_source in the config file (e.g., --source tcp://127.0.0.1:22)"),
            ))?;
            let target = target.ok_or_else(|| TunnelError::config(
                anyhow::anyhow!("--target is required. Provide the local address to listen on (e.g., --target 127.0.0.1:2222)"),
            ))?;
            let private_key = private_key.ok_or_else(|| {
                TunnelError::config(anyhow::anyhow!(
                    "Authentication requires --private-key-file, \
                     TUNNEL_RS_PRIVATE_KEY_FILE, [iroh].private_key_file, \
                     or [iroh].private_key."
                ))
            })?;
            let private_key = load_private_key(private_key)
                .map_err(TunnelError::config)?
                .into();

            validate_transport_tuning(&transport, "iroh.transport").map_err(TunnelError::config)?;

            iroh_mode::run_multi_source_client(iroh_mode::MultiSourceClientConfig {
                node_id: server_node_id,
                server_fingerprint,
                source,
                target,
                relay_config,
                relay_only: *relay_only,
                private_key,
                transport,
            })
            .await
        }
        Command::GenerateServerKey {
            output,
            force,
            json,
        } => {
            if *json {
                secret::generate_secret_json()
            } else {
                let output = output.as_deref().map(expand_tilde);
                secret::generate_secret(output.as_deref(), *force)
            }
        }
        Command::ShowServerId { secret_file, json } => {
            secret::show_id(&expand_tilde(secret_file), *json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "https://relay.example.com./";

    fn client_args(extra: &[&str]) -> Command {
        let mut argv = vec!["tunnel-rs", "client", "--relay-url", RELAY];
        argv.extend_from_slice(extra);
        Args::parse_from(argv).command
    }

    #[test]
    fn server_fingerprint_parses_only_sha384() {
        let key = flexaccess_keys::PrivateKey::generate().unwrap();
        let fingerprint = key.public_key().fingerprint();
        let parsed = parse_server_fingerprint(&format!(" {fingerprint}\n")).unwrap();
        assert!(parsed.matches(&key.public_key()));

        assert!(parse_server_fingerprint("SHA256:abc").is_err());
        assert!(parse_server_fingerprint(&key.public_key().to_token()).is_err());
        let public_key_id = key.public_key().id().to_string();
        assert!(parse_server_fingerprint(&public_key_id).is_err());
    }

    #[test]
    fn server_auth_key_cli_overrides_env_overrides_config() {
        let cfg: crate::config::IrohConfig =
            toml::from_str("auth_key_file = \"from_config.key\"").unwrap();
        let server = |extra: &[&str]| {
            let mut argv = vec!["tunnel-rs", "server", "--allowed-tcp", "127.0.0.0/8"];
            argv.extend_from_slice(extra);
            Args::parse_from(argv).command
        };

        // The caller's own environment never leaks into the test.
        let no_env = |_: &str| None;
        let env = |name: &str| (name == "TUNNEL_RS_AUTH_KEY_FILE").then(|| "from_env.key".into());

        let params = resolve_server_iroh_params(&server(&[]), Some(&cfg), no_env);
        assert!(
            matches!(params.auth_key, Some(PrivateKeySource::File(path)) if path.as_os_str() == "from_config.key")
        );

        let params = resolve_server_iroh_params(&server(&[]), Some(&cfg), env);
        assert!(
            matches!(params.auth_key, Some(PrivateKeySource::File(path)) if path.as_os_str() == "from_env.key")
        );

        let cli = server(&["--auth-key-file", "from_cli.key"]);
        let params = resolve_server_iroh_params(&cli, Some(&cfg), env);
        assert!(
            matches!(params.auth_key, Some(PrivateKeySource::File(path)) if path.as_os_str() == "from_cli.key")
        );
    }

    #[test]
    fn relay_quic_addr_discovery_cli_overrides_config() {
        let cfg: crate::config::IrohConfig =
            toml::from_str("relay_quic_addr_discovery = false").unwrap();

        let params = resolve_client_iroh_params(&client_args(&[]), Some(&cfg));
        assert_eq!(params.relay_quic_addr_discovery, Some(false));

        let cli = client_args(&["--relay-quic-addr-discovery", "true"]);
        let params = resolve_client_iroh_params(&cli, Some(&cfg));
        assert_eq!(params.relay_quic_addr_discovery, Some(true));

        let params = resolve_client_iroh_params(&client_args(&[]), None);
        assert_eq!(params.relay_quic_addr_discovery, None);
    }
}
