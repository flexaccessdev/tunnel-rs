//! Iroh multi-source tunnel mode.
//!
//! This mode provides relay-based tunneling with automatic discovery.
//! Clients can request specific sources (tcp://host:port or udp://host:port),
//! and servers validate requests against allowed CIDR lists.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::TransportTuning;
use crate::error::TunnelError;
use crate::net::tune_tcp_stream;
use anyhow::{Context, Result};
use iroh::{EndpointId, SecretKey};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

/// Configuration for the multi-source server.
pub struct MultiSourceServerConfig {
    /// Allowed TCP destination networks in CIDR notation (e.g., "127.0.0.0/8").
    pub allowed_tcp: Vec<String>,
    /// Allowed UDP destination networks in CIDR notation.
    pub allowed_udp: Vec<String>,
    /// Maximum number of concurrent sessions (None = use default).
    pub max_sessions: Option<usize>,
    /// Iroh secret key for the endpoint. **Sensitive field - redacted in Debug output.**
    pub secret: SecretKey,
    /// Resolved relay configuration (default relays, or custom relays with an
    /// optional shared auth token).
    pub relay_config: RelayConfig,
    /// Whether to use relay-only mode (disables direct P2P).
    pub relay_only: bool,
    /// ML-DSA-87 key the server proves to every client, which pins its
    /// fingerprint. **Sensitive field - Debug shows only the fingerprint.**
    pub auth_key: crate::auth::ServerKey,
    /// The clients admitted, each named by its ML-DSA-87 key's public key ID.
    pub authorized_clients: crate::auth::AuthorizedClients,
    /// Transport layer tuning (congestion control, buffer sizes).
    pub transport: TransportTuning,
}

impl std::fmt::Debug for MultiSourceServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiSourceServerConfig")
            .field("allowed_tcp", &self.allowed_tcp)
            .field("allowed_udp", &self.allowed_udp)
            .field("max_sessions", &self.max_sessions)
            .field("secret", &"[REDACTED]")
            // `RelayConfig`'s own Debug shows the resolved mode and redacts the
            // relay auth token.
            .field("relay_config", &self.relay_config)
            .field("relay_only", &self.relay_only)
            .field("auth_key", &self.auth_key)
            .field("authorized_clients", &self.authorized_clients)
            .field("transport", &self.transport)
            .finish()
    }
}

/// Configuration for the multi-source client.
pub struct MultiSourceClientConfig {
    /// Server's Iroh endpoint ID (node ID) to connect to.
    pub node_id: String,
    /// Source URL to request from server (e.g., "tcp://host:port" or "udp://host:port").
    pub source: String,
    /// Local target address to listen on (e.g., "127.0.0.1:2222").
    pub target: String,
    /// Resolved relay configuration (default relays, or custom relays with an
    /// optional shared auth token).
    pub relay_config: RelayConfig,
    /// Whether to use relay-only mode (disables direct P2P).
    pub relay_only: bool,
    /// Fingerprint of the server's ML-DSA-87 key: the server must prove that
    /// key before the client sends it anything.
    pub server_fingerprint: crate::auth::Fingerprint,
    /// ML-DSA-87 key used only for application authentication.
    pub private_key: crate::auth::ClientKey,
    /// Transport layer tuning (congestion control, buffer sizes).
    pub transport: TransportTuning,
}

impl std::fmt::Debug for MultiSourceClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiSourceClientConfig")
            .field("node_id", &self.node_id)
            .field("source", &self.source)
            .field("target", &self.target)
            // Redacts the relay auth token; see `RelayConfig`'s Debug impl.
            .field("relay_config", &self.relay_config)
            .field("relay_only", &self.relay_only)
            .field("server_fingerprint", &self.server_fingerprint)
            .field("private_key", &self.private_key)
            .field("transport", &self.transport)
            .finish()
    }
}

use crate::auth::{
    AuthorizedClients, ClientKey, Fingerprint, ServerKey, sign_client_proof, sign_server_proof,
    verify_server_proof,
};

use crate::iroh_mode::endpoint::{
    RelayConfig, TUNNEL_ALPN, connect_to_server, create_client_endpoint, create_server_endpoint,
    validate_relay_only, watch_connection_paths,
};
use crate::iroh_mode::helpers::{
    bridge_streams, forward_stream_to_udp_client, forward_stream_to_udp_server,
    forward_udp_to_stream, open_bi_with_retry,
};
use crate::net::{
    bind_udp_for_targets, check_source_allowed, extract_addr_from_source, resolve_all_target_addrs,
    resolve_listen_addrs, validate_allowed_networks,
};
use crate::signaling::{
    AuthInit, AuthRequest, AuthResponse, ServerProof, SourceRequest, SourceResponse,
    decode_auth_init, decode_auth_request, decode_auth_response, decode_server_proof,
    decode_source_request, decode_source_response, encode_auth_init, encode_auth_request,
    encode_auth_response, encode_server_proof, encode_source_request, encode_source_response,
    read_length_prefixed,
};
use flexaccess_iroh::endpoint::{CreatedEndpoint, PendingCloses, close_endpoint};
use flexaccess_iroh::relay_failover::fail_over_home_relay;
use iroh::Endpoint;

/// Default maximum concurrent sessions for multi-source mode.
const DEFAULT_MAX_SESSIONS: usize = 100;

/// Timeout for receiving authentication request after connection.
const AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Maximum time to let a rejected client receive the explicit auth response.
const AUTH_REJECTION_DELIVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Connection close code for authentication failure.
const AUTH_FAILED_CODE: u32 = 1;

/// Connection close code for authentication timeout (no auth within deadline).
const AUTH_TIMEOUT_CODE: u32 = 2;

/// Connection close code a client uses when the server's proof does not check
/// out against the pinned fingerprint.
const SERVER_UNVERIFIED_CODE: u32 = 3;

// ============================================================================
// Server
// ============================================================================

/// Run iroh multi-source server.
///
/// This mode allows clients to request specific sources (tcp://host:port or udp://host:port).
/// The server validates requests against allowed_tcp and allowed_udp CIDR lists.
/// Authentication is mutual ML-DSA-87, bound to each connection's TLS session,
/// on the auth stream the client opens once the iroh connection is established.
pub async fn run_multi_source_server(config: MultiSourceServerConfig) -> Result<()> {
    let relay_only = config.relay_only;

    // Validate CIDR notation at startup
    validate_allowed_networks(&config.allowed_tcp, "--allowed-tcp")?;
    validate_allowed_networks(&config.allowed_udp, "--allowed-udp")?;

    if config.allowed_tcp.is_empty() && config.allowed_udp.is_empty() {
        anyhow::bail!(
            "At least one --allowed-tcp or --allowed-udp network must be specified.\n\
            Example: --allowed-tcp 127.0.0.0/8 --allowed-udp 10.0.0.0/8"
        );
    }

    if config.authorized_clients.is_empty() {
        anyhow::bail!("At least one client must be listed among the server's authorized clients.");
    }

    validate_relay_only(relay_only, &config.relay_config)?;

    log::info!("Multi-Source Tunnel - Server Mode");
    log::info!("==================================");
    log::info!("Creating iroh endpoint...");

    let CreatedEndpoint { endpoint, relays } = create_server_endpoint(
        &config.relay_config,
        relay_only,
        config.secret,
        &config.transport,
    )
    .await?;

    let endpoint_id = endpoint.id();
    let server_fingerprint = config.auth_key.fingerprint();
    let max_sessions = config.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS);

    log::info!("\nEndpointId: {}", endpoint_id);
    log::info!("Allowed TCP networks: {:?}", config.allowed_tcp);
    log::info!("Allowed UDP networks: {:?}", config.allowed_udp);
    log::info!("Max concurrent sessions: {}", max_sessions);
    log::info!("Server auth key fingerprint: {}", server_fingerprint);
    log::info!("Authorized clients: {}", config.authorized_clients.len());

    let serve = ServeContext {
        allowed_tcp: config.allowed_tcp,
        allowed_udp: config.allowed_udp,
        // Session management with semaphore for concurrency limit
        session_semaphore: Arc::new(tokio::sync::Semaphore::new(max_sessions)),
        auth_key: Arc::new(config.auth_key),
        authorized_clients: Arc::new(config.authorized_clients),
    };

    log::info!("\nOn the client side, run:");
    log::info!(
        "  tunnel-rs client --private-key-file ./client.key --server-node-id {} --server-fingerprint {} --source tcp://target:port --target 127.0.0.1:port\n",
        endpoint_id,
        server_fingerprint
    );
    log::info!("Waiting for clients to connect...");

    let mut connection_tasks: JoinSet<()> = JoinSet::new();

    // Accept until the endpoint closes. Alongside, with custom relays, the
    // shared home-relay failover keeps the server dialable: a custom-relay
    // server is reachable from off the LAN only through its home relay (n0
    // discovery is off, clients dial by relay hint), and if that relay is
    // lost for a minute without iroh re-homing on its own, the failover moves
    // the endpoint onto another configured relay in place. The identity and
    // direct paths stay; a connection whose only path ran through the lost
    // relay times out, and that client exits as connection lost.
    // Relays the startup probe could not connect (the endpoint was bound
    // without them) are put back by the same failover once they are. With
    // the default relays the failover future is pending forever.
    tokio::select! {
        () = accept_loop(&endpoint, &mut connection_tasks, &serve) => {}
        () = fail_over_home_relay(&endpoint, &config.relay_config, &relays) => {}
    }

    // Wait for remaining tasks to complete
    connection_tasks.shutdown().await;
    endpoint.close().await;
    log::info!("Multi-source server stopped.");

    Ok(())
}

/// What every accepted connection's handler is given.
struct ServeContext {
    allowed_tcp: Vec<String>,
    allowed_udp: Vec<String>,
    session_semaphore: Arc<tokio::sync::Semaphore>,
    auth_key: Arc<ServerKey>,
    authorized_clients: Arc<AuthorizedClients>,
}

/// Accept connections on `endpoint` until it closes, spawning a handler task
/// per connection into `connection_tasks`.
async fn accept_loop(
    endpoint: &Endpoint,
    connection_tasks: &mut JoinSet<()>,
    serve: &ServeContext,
) {
    loop {
        // Clean up completed tasks
        while connection_tasks.try_join_next().is_some() {}

        let Some(incoming) = endpoint.accept().await else {
            log::info!("Endpoint closed");
            return;
        };

        let conn = match incoming.await {
            Ok(conn) => conn,
            Err(e) => {
                log::warn!("Failed to accept connection: {}", e);
                continue;
            }
        };

        let remote_id = conn.remote_id();

        log::info!("Client connected: {} (awaiting auth)", remote_id);

        // Clone for the spawned task
        let allowed_tcp = serve.allowed_tcp.clone();
        let allowed_udp = serve.allowed_udp.clone();
        let semaphore = serve.session_semaphore.clone();
        let auth_key = Arc::clone(&serve.auth_key);
        let authorized_clients = Arc::clone(&serve.authorized_clients);

        connection_tasks.spawn(async move {
            if let Err(e) = handle_multi_source_connection(
                conn,
                allowed_tcp,
                allowed_udp,
                semaphore,
                &auth_key,
                &authorized_clients,
            )
            .await
            {
                log::warn!("Connection error for {}: {}", remote_id, e);
            }
        });
    }
}

/// Handle a single multi-source connection.
/// First proves the server's key and authenticates the client on a dedicated
/// auth stream, then handles source request streams.
async fn handle_multi_source_connection(
    conn: iroh::endpoint::Connection,
    allowed_tcp: Vec<String>,
    allowed_udp: Vec<String>,
    semaphore: Arc<tokio::sync::Semaphore>,
    auth_key: &ServerKey,
    authorized_clients: &AuthorizedClients,
) -> Result<()> {
    let remote_id = conn.remote_id();

    // Phase 1: Wait for auth stream with timeout
    let auth_result = tokio::time::timeout(AUTH_TIMEOUT, async {
        // Accept the first bi-stream which must be the auth stream
        let (mut send_stream, mut recv_stream) = conn
            .accept_bi()
            .await
            .context("Failed to accept auth stream")?;

        // QUIC does not expose a new stream to the peer until the initiator
        // writes to it. Read the client's versioned init before proving.
        let init_bytes = read_length_prefixed(&mut recv_stream)
            .await
            .context("Failed to read auth init")?;
        decode_auth_init(&init_bytes).context("Invalid auth init")?;

        // The server proves its key first: the client sends its own proof only
        // once this one checks out against the fingerprint it pinned.
        let proof = ServerProof::new(auth_key.public_str(), sign_server_proof(auth_key, &conn)?);
        send_stream.write_all(&encode_server_proof(&proof)?).await?;

        let request_bytes = read_length_prefixed(&mut recv_stream)
            .await
            .context("Failed to read auth request")?;
        let request = decode_auth_request(&request_bytes).context("Invalid auth request")?;

        let authorized_comment = match authorized_clients.verify_client(
            &conn,
            &request.public_key,
            &request.signature,
        ) {
            Ok(result) => result,
            Err(error) => {
                log::warn!(
                    "Malformed authentication proof from {}: {}",
                    remote_id,
                    error
                );
                None
            }
        };
        let Some(authorized_comment) = authorized_comment else {
            log::warn!("Invalid public-key authentication proof from {}", remote_id);
            let response = AuthResponse::rejected("Invalid authentication proof");
            let encoded = encode_auth_response(&response)?;
            send_stream.write_all(&encoded).await?;
            send_stream.finish()?;
            // `finish` only queues the response. Give QUIC time to deliver it
            // before the connection-level auth failure close discards buffers.
            let _ =
                tokio::time::timeout(AUTH_REJECTION_DELIVERY_TIMEOUT, send_stream.stopped()).await;
            anyhow::bail!("Invalid authentication proof");
        };

        // Send success response
        let response = AuthResponse::accepted();
        let encoded = encode_auth_response(&response)?;
        send_stream.write_all(&encoded).await?;
        send_stream.finish()?;

        if authorized_comment.is_empty() {
            log::info!("Client {} authenticated successfully", remote_id);
        } else {
            log::info!(
                "Client {} authenticated successfully as {}",
                remote_id,
                authorized_comment
            );
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;

    match auth_result {
        Ok(Ok(())) => {
            // Authentication succeeded, proceed to handle source streams
        }
        Ok(Err(e)) => {
            log::warn!("Authentication failed for {}: {}", remote_id, e);
            conn.close(AUTH_FAILED_CODE.into(), b"auth_failed");
            return Err(anyhow::anyhow!("auth_failed: {}", e));
        }
        Err(_) => {
            log::warn!("Authentication timeout for {}", remote_id);
            conn.close(AUTH_TIMEOUT_CODE.into(), b"auth_timeout");
            return Err(anyhow::anyhow!("auth_timeout"));
        }
    }

    // Monitor connection path changes (e.g., relay -> direct)
    let _path_watcher = watch_connection_paths(&conn);

    // Phase 2: Handle source streams (existing logic)
    let mut stream_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            accept_result = conn.accept_bi() => {
                let (send_stream, recv_stream) = match accept_result {
                    Ok(streams) => streams,
                    Err(e) => {
                        log::info!("Client {} disconnected: {}", remote_id, e);
                        break;
                    }
                };

                // Try to acquire a session permit
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        log::warn!("Session limit reached, rejecting stream from client {}", remote_id);
                        // Send rejection and close stream
                        let response = SourceResponse::rejected("Session limit reached");
                        match encode_source_response(&response) {
                            Ok(encoded) => {
                                let mut send = send_stream;
                                if let Err(e) = send.write_all(&encoded).await {
                                    log::warn!("Failed to write rejection response to client {}: {}", remote_id, e);
                                }
                                if let Err(e) = send.finish() {
                                    log::warn!("Failed to finish rejection stream to client {}: {}", remote_id, e);
                                }
                            }
                            Err(e) => {
                                log::error!("Failed to encode rejection response for client {}: {}", remote_id, e);
                            }
                        }
                        continue;
                    }
                };

                let allowed_tcp = allowed_tcp.clone();
                let allowed_udp = allowed_udp.clone();

                stream_tasks.spawn(async move {
                    let _permit = permit; // Hold permit until task completes
                    if let Err(e) = handle_multi_source_stream(
                        send_stream,
                        recv_stream,
                        allowed_tcp,
                        allowed_udp,
                    ).await {
                        log::warn!("Stream error: {}", e);
                    }
                });
            }
            error = conn.closed() => {
                log::info!("Client {} disconnected: {}", remote_id, error);
                break;
            }
        }

        // Clean up completed stream tasks
        while stream_tasks.try_join_next().is_some() {}
    }

    // Wait for remaining stream tasks
    stream_tasks.shutdown().await;
    conn.close(0u32.into(), b"done");
    log::info!("Connection from {} closed", remote_id);

    Ok(())
}

/// Handle a single stream within a multi-source connection.
/// Reads SourceRequest, validates source against allowed networks, sends SourceResponse, then forwards traffic.
/// Note: Authentication is handled at the connection level via a dedicated auth stream;
/// SourceRequest does not contain authentication credentials.
async fn handle_multi_source_stream(
    mut send_stream: iroh::endpoint::SendStream,
    mut recv_stream: iroh::endpoint::RecvStream,
    allowed_tcp: Vec<String>,
    allowed_udp: Vec<String>,
) -> Result<()> {
    // Read the source request
    let request_bytes = read_length_prefixed(&mut recv_stream)
        .await
        .context("Failed to read source request")?;
    let request = decode_source_request(&request_bytes).context("Invalid source request")?;

    log::info!("Source request: {}", request.source);

    // Determine protocol and validate
    let is_tcp = request.source.starts_with("tcp://");
    let is_udp = request.source.starts_with("udp://");

    if !is_tcp && !is_udp {
        let response = SourceResponse::rejected("Invalid protocol (must be tcp:// or udp://)");
        let encoded = encode_source_response(&response)?;
        send_stream.write_all(&encoded).await?;
        send_stream.finish()?;
        anyhow::bail!("Invalid protocol in source request: {}", request.source);
    }

    // Validate against allowed networks
    let allowed_networks = if is_tcp { &allowed_tcp } else { &allowed_udp };
    let check_result = check_source_allowed(&request.source, allowed_networks).await;

    if !check_result.allowed {
        let reason = check_result.rejection_reason(&request.source, allowed_networks);
        let response = SourceResponse::rejected(&reason);
        let encoded = encode_source_response(&response)?;
        send_stream.write_all(&encoded).await?;
        send_stream.finish()?;
        anyhow::bail!("{}", reason);
    }

    // Extract target address
    let target_addr = extract_addr_from_source(&request.source)
        .ok_or_else(|| anyhow::anyhow!("Invalid source URL format: {}", request.source))?;

    // Send acceptance response
    let response = SourceResponse::accepted();
    let encoded = encode_source_response(&response)?;
    send_stream.write_all(&encoded).await?;

    log::info!("Accepted source request, forwarding to {}", target_addr);

    // Route to appropriate handler based on protocol
    if is_tcp {
        // Resolve and connect to TCP target
        let target_addrs = resolve_all_target_addrs(&target_addr).await?;
        let tcp_stream = crate::net::try_connect_tcp(&target_addrs)
            .await
            .context("Failed to connect to target TCP service")?;

        log::info!("-> Connected to TCP target {}", target_addr);
        bridge_streams(recv_stream, send_stream, tcp_stream).await?;
        log::info!("<- TCP connection to {} closed", target_addr);
    } else {
        // UDP forwarding with multi-address fallback
        let target_addrs = Arc::new(resolve_all_target_addrs(&target_addr).await?);
        if target_addrs.is_empty() {
            anyhow::bail!("No target addresses resolved for '{}'", target_addr);
        }
        let primary_addr = target_addrs.first().copied().unwrap();

        // Bind UDP socket with appropriate address family
        let udp_socket = Arc::new(
            bind_udp_for_targets(&target_addrs)
                .await
                .context("Failed to bind UDP socket")?,
        );

        log::info!(
            "-> Forwarding UDP to {} ({} address(es) resolved)",
            primary_addr,
            target_addrs.len()
        );
        forward_stream_to_udp_server(recv_stream, send_stream, udp_socket, target_addrs).await?;
        log::info!("<- UDP forwarding to {} closed", primary_addr);
    }

    Ok(())
}

// ============================================================================
// Client
// ============================================================================

/// Run iroh multi-source client.
///
/// Authenticate with the server on a dedicated auth stream: check the server's
/// proof against the pinned fingerprint, then prove the client's own key.
/// Must be called immediately after connection before opening source streams.
async fn authenticate_connection(
    conn: &iroh::endpoint::Connection,
    server_fingerprint: &Fingerprint,
    private_key: &ClientKey,
) -> Result<()> {
    exchange_auth(conn, server_fingerprint, private_key)
        .await
        .map_err(|error| {
            if is_auth_error(&error) {
                error
            } else if server_ended_auth(conn.close_reason()) {
                // The server's auth deadline covers the whole exchange and
                // starts before the client's, so a stalled auth usually ends
                // with the server closing the connection: the same failure as
                // the client's timer firing, at whichever step it was waiting.
                TunnelError::auth(error.context("Server ended authentication")).into()
            } else if error.downcast_ref::<TunnelError>().is_none() && conn.close_reason().is_some()
            {
                // Any other close while authenticating: the connection was
                // lost, not refused.
                TunnelError::connection(error.context("Connection lost during authentication"))
                    .into()
            } else {
                error
            }
        })
}

/// The client's side of the auth exchange; see [`authenticate_connection`].
async fn exchange_auth(
    conn: &iroh::endpoint::Connection,
    server_fingerprint: &Fingerprint,
    private_key: &ClientKey,
) -> Result<()> {
    let (mut send_stream, mut recv_stream) = open_bi_with_retry(conn).await?;

    // Make the client-initiated QUIC stream visible to the server before
    // waiting for the server's proof.
    let encoded = encode_auth_init(&AuthInit::new())?;
    send_stream.write_all(&encoded).await?;

    let proof = tokio::time::timeout(AUTH_TIMEOUT, read_server_proof(&mut recv_stream))
        .await
        .map_err(|_| {
            anyhow::Error::from(TunnelError::auth(anyhow::anyhow!("Server proof timed out")))
        })
        .and_then(|proof| proof);
    let proof = match proof {
        Ok(proof) => proof,
        Err(error) => {
            if is_auth_error(&error) {
                conn.close(SERVER_UNVERIFIED_CODE.into(), b"server_unverified");
            }
            return Err(error);
        }
    };

    // Nothing but the init has been sent yet: a server that cannot prove the
    // pinned key never sees the client's key, its proof, or any tunnel data.
    if !verify_server_proof(
        server_fingerprint,
        conn,
        &proof.public_key,
        &proof.signature,
    ) {
        conn.close(SERVER_UNVERIFIED_CODE.into(), b"server_unverified");
        return Err(TunnelError::auth(anyhow::anyhow!(
            "Server did not prove the key with fingerprint {}",
            server_fingerprint
        ))
        .into());
    }

    let request = AuthRequest::new(
        private_key.public_str(),
        sign_client_proof(private_key, conn)?,
    );
    let encoded = encode_auth_request(&request)?;
    send_stream.write_all(&encoded).await?;
    send_stream.finish()?;

    // Read AuthResponse with timeout
    let response_bytes = tokio::time::timeout(
        AUTH_TIMEOUT,
        read_auth_message(&mut recv_stream, "auth response"),
    )
    .await
    .map_err(|_| TunnelError::auth(anyhow::anyhow!("Auth response timed out")))??;
    let response = decode_auth_response(&response_bytes).context("Invalid auth response")?;

    if !response.accepted {
        let reason = response.reason.unwrap_or_else(|| "Unknown".to_string());
        return Err(
            TunnelError::auth(anyhow::anyhow!("Authentication rejected: {}", reason)).into(),
        );
    }

    log::info!("Authenticated with server successfully");
    Ok(())
}

/// Read one message of the server's side of the auth exchange (`what`). A
/// connection that breaks while it is read (reset or lost) is a connection
/// error. A malformed frame is an authentication error: an oversized one, or a
/// stream the server finished before the whole message, as its side does when
/// its auth deadline expires (the FIN can arrive before its close code).
async fn read_auth_message<R: tokio::io::AsyncReadExt + Unpin>(
    recv_stream: &mut R,
    what: &str,
) -> Result<Vec<u8>> {
    read_length_prefixed(recv_stream).await.map_err(|error| {
        let io_kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind);
        match io_kind {
            Some(kind) if kind != std::io::ErrorKind::UnexpectedEof => {
                TunnelError::connection(error.context(format!("Failed to read {what}"))).into()
            }
            _ => TunnelError::auth(error.context(format!("Malformed {what}"))).into(),
        }
    })
}

/// Read the server's proof from the auth stream. A proof that cannot be read
/// as one (see [`read_auth_message`]; also invalid JSON or another protocol
/// version) is the server failing to prove its key, an authentication error
/// like a proof that does not verify.
async fn read_server_proof<R: tokio::io::AsyncReadExt + Unpin>(
    recv_stream: &mut R,
) -> Result<ServerProof> {
    let proof_bytes = read_auth_message(recv_stream, "server proof").await?;
    decode_server_proof(&proof_bytes)
        .map_err(|error| TunnelError::auth(error.context("Invalid server proof")).into())
}

/// Whether the connection was closed by the server ending authentication
/// ([`AUTH_FAILED_CODE`] or [`AUTH_TIMEOUT_CODE`]).
fn server_ended_auth(close_reason: Option<iroh::endpoint::ConnectionError>) -> bool {
    matches!(
        close_reason,
        Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
            if [AUTH_FAILED_CODE, AUTH_TIMEOUT_CODE]
                .map(iroh::endpoint::VarInt::from_u32)
                .contains(&close.error_code)
    )
}

fn is_auth_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<TunnelError>()
        .is_some_and(|error| error.category == crate::error::ErrorCategory::Auth)
}

/// Connects to a server and requests a specific source (tcp://host:port or udp://host:port).
/// The server validates the request and either accepts or rejects it.
/// Note: relay_only disables direct P2P transport.
/// Authentication is done via dedicated auth stream immediately after connection.
pub async fn run_multi_source_client(config: MultiSourceClientConfig) -> Result<()> {
    let relay_only = config.relay_only;

    validate_relay_only(relay_only, &config.relay_config)?;

    // Validate source format
    let is_tcp = config.source.starts_with("tcp://");
    let is_udp = config.source.starts_with("udp://");
    if !is_tcp && !is_udp {
        anyhow::bail!(
            "Source must start with tcp:// or udp:// (got: {})",
            config.source
        );
    }

    // Resolve listen addresses - for localhost, returns both IPv4 and IPv6
    // to handle macOS clients that prefer IPv6 when connecting to "localhost"
    let listen_addrs: Vec<SocketAddr> = resolve_listen_addrs(&config.target)
        .await
        .context("Invalid target address format. Use format like localhost:2222, 127.0.0.1:2222 or [::]:2222")?;

    let server_id: EndpointId = config
        .node_id
        .parse()
        .context("Invalid EndpointId format. Should be a 52-character base32 string.")?;

    log::info!("Multi-Source Tunnel - Client Mode");
    log::info!("==================================");
    log::info!("Requesting source: {}", config.source);
    log::info!("Creating iroh endpoint (ephemeral identity)...");

    // Client keeps an ephemeral iroh identity. The application authentication
    // key is used only on the post-connect auth stream.
    let endpoint =
        create_client_endpoint(&config.relay_config, relay_only, &config.transport).await?;

    // Whatever ends the session, the endpoint is closed before it is dropped:
    // iroh aborts an endpoint dropped without `close()`, without telling the
    // server. The close is bounded, so a failure on a stalled path still
    // reaches the exit status promptly.
    let result = async {
        let conn = connect_to_server(
            &endpoint,
            server_id,
            &config.relay_config,
            relay_only,
            TUNNEL_ALPN,
        )
        .await?;

        log::info!("Connected to server!");
        let _path_watcher = watch_connection_paths(&conn);

        // Authenticate immediately after connection
        authenticate_connection(&conn, &config.server_fingerprint, &config.private_key).await?;

        let conn = Arc::new(conn);
        let tunnel_established = Arc::new(AtomicBool::new(false));

        if is_tcp {
            run_multi_source_tcp_client(conn, config.source, &listen_addrs, tunnel_established)
                .await
        } else {
            // UDP still uses single address (first one) - multi-listener for UDP is more complex
            let listen_addr = listen_addrs
                .first()
                .ok_or_else(|| anyhow::anyhow!("No listen addresses resolved for target"))?;
            run_multi_source_udp_client(conn, config.source, *listen_addr).await
        }
    }
    .await;

    // The process exits right after, so a close that outlives the bound is
    // left to be cut short.
    close_endpoint(endpoint, &PendingCloses::new()).await;
    if result.is_ok() {
        log::info!("Multi-source client stopped.");
    }
    result
}

/// Run TCP client for multi-source mode.
/// Opens streams for each local connection and sends source requests.
///
/// Binds to multiple addresses when localhost is specified, to handle clients
/// that may connect via IPv4 (127.0.0.1) or IPv6 (::1).
async fn run_multi_source_tcp_client(
    conn: Arc<iroh::endpoint::Connection>,
    source: String,
    listen_addrs: &[SocketAddr],
    tunnel_established: Arc<AtomicBool>,
) -> Result<()> {
    use tokio::sync::mpsc;

    // Create listeners for all addresses
    let mut listeners = Vec::with_capacity(listen_addrs.len());
    for addr in listen_addrs {
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                log::info!(
                    "Listening on TCP {} - configure your client to connect here",
                    addr
                );
                listeners.push(listener);
            }
            Err(e) => {
                // Log warning but continue - some addresses may fail (e.g., IPv6 disabled)
                log::warn!("Failed to bind TCP listener on {}: {}", addr, e);
            }
        }
    }

    if listeners.is_empty() {
        anyhow::bail!("Failed to bind any TCP listeners");
    }

    // Channel to receive accepted connections from all listeners
    let (tx, mut rx) = mpsc::channel::<(TcpStream, SocketAddr)>(32);

    // Spawn accept tasks for each listener
    let mut accept_tasks: JoinSet<()> = JoinSet::new();
    for listener in listeners {
        let tx = tx.clone();
        accept_tasks.spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        tune_tcp_stream(&stream);
                        if tx.send((stream, peer_addr)).await.is_err() {
                            // Channel closed, stop accepting
                            break;
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to accept TCP connection: {}", e);
                    }
                }
            }
        });
    }
    drop(tx); // Drop our copy so channel closes when all accept tasks stop

    let mut connection_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            accept_result = rx.recv() => {
                let Some((tcp_stream, peer_addr)) = accept_result else {
                    log::info!("All listeners closed");
                    break;
                };

                log::info!("New local connection from {}", peer_addr);

                let conn_clone = conn.clone();
                let source_clone = source.clone();
                let established = tunnel_established.clone();

                connection_tasks.spawn(async move {
                    match handle_multi_source_tcp_client_connection(
                        conn_clone,
                        tcp_stream,
                        peer_addr,
                        source_clone,
                        established,
                    ).await {
                        Ok(()) => {}
                        Err(e) => {
                            log::warn!("TCP tunnel error for {}: {}", peer_addr, e);
                        }
                    }
                });
            }
            error = conn.closed() => {
                log::warn!("QUIC connection closed: {}", error);
                accept_tasks.shutdown().await;
                connection_tasks.shutdown().await;
                return Err(TunnelError::connection_lost(
                    anyhow::anyhow!("QUIC connection closed: {}", error)
                ).into());
            }
        }

        // Clean up completed tasks
        while let Some(result) = connection_tasks.try_join_next() {
            if let Err(e) = result {
                log::error!("Connection task panicked: {}", e);
            }
        }
    }

    accept_tasks.shutdown().await;
    connection_tasks.shutdown().await;
    conn.close(0u32.into(), b"done");
    log::info!("TCP client stopped.");

    Ok(())
}

/// Send a source request and wait for the server's response.
async fn send_source_request(
    send_stream: &mut iroh::endpoint::SendStream,
    recv_stream: &mut iroh::endpoint::RecvStream,
    source: &str,
) -> Result<()> {
    let request = SourceRequest::new(source.to_string());
    let encoded = encode_source_request(&request)?;
    send_stream.write_all(&encoded).await?;

    let response_bytes = tokio::time::timeout(AUTH_TIMEOUT, read_length_prefixed(recv_stream))
        .await
        .context("Timed out waiting for source response")?
        .context("Failed to read source response")?;
    let response = decode_source_response(&response_bytes).context("Invalid source response")?;

    if !response.accepted {
        let reason = response.reason.unwrap_or_else(|| "Unknown".to_string());
        anyhow::bail!("Source request rejected: {}", reason);
    }

    Ok(())
}

/// Handle a single TCP connection in multi-source client mode.
async fn handle_multi_source_tcp_client_connection(
    conn: Arc<iroh::endpoint::Connection>,
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    source: String,
    tunnel_established: Arc<AtomicBool>,
) -> Result<()> {
    let (mut send_stream, mut recv_stream) = open_bi_with_retry(&conn).await?;

    send_source_request(&mut send_stream, &mut recv_stream, &source).await?;

    // Print success message only on first successful stream
    if !tunnel_established.swap(true, Ordering::Relaxed) {
        log::info!("Tunnel to server established! Source: {}", source);
    }
    log::info!("-> Opened tunnel for {}", peer_addr);

    bridge_streams(recv_stream, send_stream, tcp_stream).await?;

    log::info!("<- Connection from {} closed", peer_addr);
    Ok(())
}

/// Run UDP client for multi-source mode.
/// Opens a single stream and sends source request, then forwards UDP traffic.
async fn run_multi_source_udp_client(
    conn: Arc<iroh::endpoint::Connection>,
    source: String,
    listen_addr: SocketAddr,
) -> Result<()> {
    let (mut send_stream, mut recv_stream) = open_bi_with_retry(&conn).await?;

    send_source_request(&mut send_stream, &mut recv_stream, &source).await?;

    log::info!("Tunnel established! Source: {}", source);

    let udp_socket = Arc::new(
        UdpSocket::bind(listen_addr)
            .await
            .context("Failed to bind UDP socket")?,
    );
    log::info!(
        "Listening on UDP {} - configure your client to connect here",
        listen_addr
    );

    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let udp_clone = udp_socket.clone();
    let client_clone = client_addr.clone();

    // The client has no clean stop: forwarding runs until the tunnel breaks.
    // However it ends (connection closed, stream reset or finished by the
    // server, local UDP error) the tunnel is gone, so it is reported as lost
    // and a retry wrapper restarts the client.
    let error = tokio::select! {
        result = forward_udp_to_stream(udp_clone, send_stream, client_clone) => {
            match result {
                Ok(()) => anyhow::anyhow!("UDP to stream forwarding ended"),
                Err(e) => e.context("UDP to stream forwarding failed"),
            }
        }
        result = forward_stream_to_udp_client(recv_stream, udp_socket, client_addr) => {
            match result {
                Ok(()) => anyhow::anyhow!("Server ended the UDP tunnel stream"),
                Err(e) => e.context("Stream to UDP forwarding failed"),
            }
        }
        error = conn.closed() => anyhow::anyhow!("QUIC connection closed: {}", error),
    };
    log::warn!("UDP tunnel lost: {:#}", error);
    Err(TunnelError::connection_lost(error).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut framed = (body.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(body);
        framed
    }

    async fn read(bytes: &[u8]) -> Result<ServerProof> {
        read_server_proof(&mut &bytes[..]).await
    }

    fn category(error: &anyhow::Error) -> Option<crate::error::ErrorCategory> {
        error
            .downcast_ref::<TunnelError>()
            .map(|error| error.category)
    }

    /// A stream whose connection was reset, as noq reports it.
    struct ResetStream;

    impl tokio::io::AsyncRead for ResetStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

    #[tokio::test]
    async fn a_malformed_server_proof_is_an_auth_error() {
        // Oversized frame, invalid JSON, another protocol version.
        let oversized = u32::MAX.to_be_bytes();
        let wrong_version = serde_json::to_vec(&serde_json::json!({
            "version": crate::signaling::codec::IROH_MULTI_VERSION + 1,
            "public_key": "mldsa87-pub:key",
            "signature": "sig",
        }))
        .unwrap();
        for bytes in [&oversized[..], &frame(b"not json"), &frame(&wrong_version)] {
            assert!(is_auth_error(&read(bytes).await.unwrap_err()));
        }
    }

    /// A byte slice ends in a clean EOF: the server finished the stream
    /// before the whole proof, with nothing or part of it sent.
    #[tokio::test]
    async fn a_proof_stream_finished_early_is_an_auth_error() {
        let mut truncated = frame(b"{\"version\":5}");
        truncated.truncate(truncated.len() - 1);
        for bytes in [&[][..], &truncated] {
            assert!(is_auth_error(&read(bytes).await.unwrap_err()));
        }
    }

    /// The server's auth send stream finishes when its deadline drops it, so
    /// the client can see that FIN before the close code while waiting for
    /// the auth response.
    #[tokio::test]
    async fn an_auth_response_stream_finished_early_is_an_auth_error() {
        let mut truncated = frame(b"{\"version\":5}");
        truncated.truncate(truncated.len() - 1);
        for bytes in [&[][..], &truncated] {
            let error = read_auth_message(&mut &bytes[..], "auth response")
                .await
                .unwrap_err();
            assert!(is_auth_error(&error), "{error:#}");
        }
    }

    #[tokio::test]
    async fn a_connection_reset_mid_proof_is_a_connection_error() {
        let error = read_server_proof(&mut ResetStream).await.unwrap_err();
        assert_eq!(
            category(&error),
            Some(crate::error::ErrorCategory::Connection)
        );
    }

    #[test]
    fn only_the_servers_auth_close_codes_end_auth() {
        use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};
        let closed = |code: u32| {
            Some(ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(code),
                reason: bytes::Bytes::new(),
            }))
        };
        assert!(server_ended_auth(closed(AUTH_TIMEOUT_CODE)));
        assert!(server_ended_auth(closed(AUTH_FAILED_CODE)));
        assert!(!server_ended_auth(closed(0)));
        assert!(!server_ended_auth(Some(ConnectionError::TimedOut)));
        assert!(!server_ended_auth(None));
    }

    /// Over real endpoints: a server whose auth deadline expires closes with
    /// its timeout code, while the client waits for the proof or, after the
    /// proof checked out, for the auth response; the client reports either as
    /// an authentication failure, not a connection error.
    #[tokio::test]
    async fn a_server_auth_timeout_is_an_auth_error() {
        for after_proof in [false, true] {
            let error = server_closes_during_auth(after_proof, AUTH_TIMEOUT_CODE, false).await;
            assert!(
                is_auth_error(&error),
                "after_proof={after_proof}: {error:#}"
            );
            // After a verified proof, the failure is the server ending auth,
            // not the proof check.
            assert!(!error.to_string().contains("did not prove"));
        }
    }

    /// Any other close at either step is a lost connection, which a wrapper
    /// retries.
    #[tokio::test]
    async fn another_close_during_auth_is_a_connection_error() {
        for after_proof in [false, true] {
            let error = server_closes_during_auth(after_proof, 0, false).await;
            assert_eq!(
                category(&error),
                Some(crate::error::ErrorCategory::Connection),
                "after_proof={after_proof}: {error:#}"
            );
        }
    }

    /// A server whose deadline drops its auth stream finishes it before
    /// closing; the client may see that FIN first, with no close code yet.
    #[tokio::test]
    async fn a_server_auth_timeout_after_its_fin_is_an_auth_error() {
        let error = server_closes_during_auth(true, AUTH_TIMEOUT_CODE, true).await;
        assert!(is_auth_error(&error), "{error:#}");
    }

    /// Run the client's auth exchange against a server that closes the
    /// connection with `code` once it has read the client's init or, with
    /// `after_proof`, once it has proved its key and read the client's
    /// request; return the client's error. With `fin_first` the server
    /// finishes its auth stream and pauses before it closes.
    async fn server_closes_during_auth(
        after_proof: bool,
        code: u32,
        fin_first: bool,
    ) -> anyhow::Error {
        use iroh::RelayMode;
        use iroh::endpoint::{Endpoint, presets};
        const ALPN: &[u8] = b"tunnel-rs/test/auth-timeout/0";
        let endpoint = || async {
            Endpoint::builder(presets::Empty)
                .relay_mode(RelayMode::Disabled)
                .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .unwrap()
        };
        let (client, server) = (endpoint().await, endpoint().await);
        let server_key =
            ServerKey::from(flexaccess_iroh::flexaccess_keys::PrivateKey::generate().unwrap());
        let fingerprint = server_key.fingerprint();
        let accepting = server.clone();
        let accept = tokio::spawn(async move {
            let conn = accepting.accept().await.unwrap().await.unwrap();
            // Wait for the client's init; with `after_proof`, prove the key
            // and wait for the client's request too. Then close.
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            read_length_prefixed(&mut recv).await.unwrap();
            if after_proof {
                let signature = sign_server_proof(&server_key, &conn).unwrap();
                let proof = ServerProof::new(server_key.public_str(), signature);
                send.write_all(&encode_server_proof(&proof).unwrap())
                    .await
                    .unwrap();
                read_length_prefixed(&mut recv).await.unwrap();
            }
            if fin_first {
                send.finish().unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            conn.close(code.into(), b"closed");
            conn
        });
        let conn = client.connect(server.addr(), ALPN).await.unwrap();
        let key = ClientKey::generate().unwrap();

        let error = authenticate_connection(&conn, &fingerprint, &key)
            .await
            .unwrap_err();

        drop(accept.await.unwrap());
        client.close().await;
        server.close().await;
        error
    }

    #[tokio::test]
    async fn a_well_formed_server_proof_reads_back() {
        let proof = ServerProof::new("mldsa87-pub:key".into(), "sig".into());
        let bytes = crate::signaling::encode_server_proof(&proof).unwrap();
        let read = read(&bytes).await.unwrap();
        assert_eq!(read.public_key, "mldsa87-pub:key");
        assert_eq!(read.signature, "sig");
    }
}
