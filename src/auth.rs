//! tunnel-rs authentication: flexaccess-iroh's mutual, session-bound ML-DSA-87
//! transcript under tunnel-rs's own domain-separation context.
//!
//! Key management is delegated to the
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys)
//! repository: the `mldsa87-sec:` / `mldsa87-pub:` format, the public key's
//! SHA-384 as a checksummed `mldsa87-id:` public key ID or a `SHA384:` server
//! fingerprint, key files, authorized-clients parsing, and the key-generation
//! CLI all live there. The transcript itself — each side signing its
//! connection's TLS exporter output, on ML-KEM-1024 sessions only — is
//! [`flexaccess_iroh::auth`]. This module owns only the tunnel-rs context and
//! the authorization decision.
//!
//! On every connection the server proves its key first; the client checks it
//! against the fingerprint it pinned before it sends anything else, then
//! proves its own key, which the server must find among its authorized
//! clients.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use flexaccess_iroh::auth::{verify_client_session_signature, verify_server_session_signature};
use flexaccess_iroh::flexaccess_keys::{self, PublicKey};
use iroh::endpoint::Connection;

pub use flexaccess_iroh::auth::{ClientKey, ServerKey};
pub use flexaccess_iroh::flexaccess_keys::Fingerprint;

/// tunnel-rs's domain-separation context for both proofs, so a proof made for
/// another program sharing the key format never passes here.
const AUTH_CONTEXT: &[u8] = b"tunnel-rs-auth-v1";

/// The clients the server admits, each named by its ML-DSA-87 key's public
/// key ID.
#[derive(Clone, Default, Debug)]
pub struct AuthorizedClients(flexaccess_keys::AuthorizedClients);

impl From<flexaccess_keys::AuthorizedClients> for AuthorizedClients {
    fn from(clients: flexaccess_keys::AuthorizedClients) -> Self {
        Self(clients)
    }
}

impl AuthorizedClients {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Verify a client's proof for `conn`: the presented `public_key` token
    /// must be authorized and `signature` its proof of this session.
    ///
    /// Returns the authorized client's comment when the proof is valid, `None`
    /// for an unknown key or an invalid proof, and an error for a malformed key.
    pub fn verify_client<'a>(
        &'a self,
        conn: &Connection,
        public_key: &str,
        signature: &str,
    ) -> Result<Option<&'a str>> {
        let public_key: PublicKey = public_key
            .parse()
            .map_err(anyhow::Error::from)
            .context("Invalid client public key")?;
        let Some(comment) = self.0.comment(&public_key) else {
            return Ok(None);
        };
        Ok(
            verify_client_session_signature(&public_key, AUTH_CONTEXT, conn, signature)
                .then_some(comment),
        )
    }
}

/// The server's proof for `conn`, sent with its public key before anything
/// else on the connection.
pub fn sign_server_proof(key: &ServerKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// The client's proof for `conn`; send it only once [`verify_server_proof`]
/// passed.
pub fn sign_client_proof(key: &ClientKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// Whether the server's `public_key` token is the one `pinned` names and
/// `signature` proves it on `conn`. A malformed key is simply `false`.
pub fn verify_server_proof(
    pinned: &Fingerprint,
    conn: &Connection,
    public_key: &str,
    signature: &str,
) -> bool {
    public_key.parse::<PublicKey>().is_ok_and(|public_key| {
        verify_server_session_signature(pinned, &public_key, AUTH_CONTEXT, conn, signature)
    })
}

/// Report a generated server identity's public half on stderr unless stdout is
/// a terminal.
pub fn report_public_half(line: &str) {
    if !std::io::stdout().is_terminal() {
        eprintln!("{}", line);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flexaccess_keys::{AuthorizedClient, PrivateKey};
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};
    use tempfile::NamedTempFile;

    use super::*;

    const ALPN: &[u8] = b"tunnel-rs/test/auth/0";

    fn private_key(seed: u8) -> PrivateKey {
        PrivateKey::from_seed(&[seed; flexaccess_keys::SEED_LENGTH]).unwrap()
    }

    /// A key file: the key's public key ID on a line above its private token.
    fn key_file(key: &PrivateKey) -> String {
        format!("{}\n{}\n", key.public_key().id(), key.to_token())
    }

    fn private_key_file(seed: u8) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        let content = key_file(&private_key(seed));
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    fn authorized_clients_file(seed: u8, comment: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "# tunnel-rs clients").unwrap();
        writeln!(file).unwrap();
        writeln!(file, "{}", authorized_client(seed, comment)).unwrap();
        file
    }

    fn authorized_client(seed: u8, comment: &str) -> AuthorizedClient {
        AuthorizedClient::new(private_key(seed).public_key().id(), comment).unwrap()
    }

    fn load_authorized_clients(file: &NamedTempFile) -> AuthorizedClients {
        flexaccess_keys::load_authorized_clients(file.path())
            .unwrap()
            .into()
    }

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A connection from `client` to `server`, as both ends see it.
    async fn connect(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
        let accepting = server.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = client.connect(server.addr(), ALPN).await.unwrap();
        (dialed, accept.await.unwrap())
    }

    /// Key files as the flexaccess-keys CLI writes them authenticate both
    /// ways over a real connection.
    #[tokio::test]
    async fn shared_key_files_authenticate_both_ways() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key: ServerKey = flexaccess_keys::load_private_key(private_key_file(1).path())
            .unwrap()
            .into();
        let client_key: ClientKey = flexaccess_keys::load_private_key(private_key_file(42).path())
            .unwrap()
            .into();
        let authorized_clients =
            load_authorized_clients(&authorized_clients_file(42, "alice laptop"));
        let (dialed, accepted) = connect(&client, &server).await;

        let server_proof = sign_server_proof(&server_key, &accepted).unwrap();
        assert!(verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &server_key.public_str(),
            &server_proof
        ));

        let client_proof = sign_client_proof(&client_key, &dialed).unwrap();
        assert_eq!(
            authorized_clients
                .verify_client(&accepted, &client_key.public_str(), &client_proof)
                .unwrap(),
            Some("alice laptop")
        );

        client.close().await;
        server.close().await;
    }

    /// A server proving a key other than the pinned one, a proof made for
    /// another connection, and a client key not among the authorized clients
    /// all fail.
    #[tokio::test]
    async fn rejects_wrong_pin_other_session_and_unauthorized_client() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key = ServerKey::from(private_key(1));
        let impostor = ServerKey::from(private_key(2));
        let authorized_clients = load_authorized_clients(&authorized_clients_file(42, "alice"));
        let (dialed, accepted) = connect(&client, &server).await;

        let impostor_proof = sign_server_proof(&impostor, &accepted).unwrap();
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &impostor.public_str(),
            &impostor_proof
        ));

        let unauthorized = ClientKey::from(private_key(99));
        let proof = sign_client_proof(&unauthorized, &dialed).unwrap();
        assert!(
            authorized_clients
                .verify_client(&accepted, &unauthorized.public_str(), &proof)
                .unwrap()
                .is_none()
        );

        let alice = ClientKey::from(private_key(42));
        let proof = sign_client_proof(&alice, &dialed).unwrap();
        let (_, other_accepted) = connect(&client, &server).await;
        assert!(
            authorized_clients
                .verify_client(&other_accepted, &alice.public_str(), &proof)
                .unwrap()
                .is_none()
        );

        client.close().await;
        server.close().await;
    }

    #[test]
    fn inline_key_file_and_entries_use_the_shared_parser() {
        let key = private_key(42);
        let key_file = key_file(&key);
        let entry = authorized_client(42, "alice laptop").to_string();
        let client_key: ClientKey =
            flexaccess_keys::parse_private_key(&key_file, "[iroh].private_key")
                .unwrap()
                .into();
        let authorized_clients: AuthorizedClients =
            flexaccess_keys::parse_authorized_client_entries(&[entry], "[iroh].authorized_clients")
                .unwrap()
                .into();

        assert_eq!(authorized_clients.len(), 1);
        assert_eq!(client_key.public_key(), key.public_key());
        assert_eq!(
            authorized_clients.0.comment(&key.public_key()),
            Some("alice laptop")
        );
    }

    #[test]
    fn empty_authorized_clients_file_is_reported_to_the_call_site() {
        let file = NamedTempFile::new().unwrap();
        assert!(load_authorized_clients(&file).is_empty());
    }
}
