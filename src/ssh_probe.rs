//! Non-intrusive SSH authentication-method probe for port 22.
//!
//! This exists for the *sshole bug (CVE-2026-123158): the OpenSSH password-auth bypass is only
//! exploitable when password authentication is actually enabled. That fact is NOT visible in the
//! SSH banner, so this module completes a normal SSH handshake and sends a single `none` userauth
//! request — the standard, documented way to ask a server which authentication methods it offers.
//!
//! It is reconnaissance, not exploitation: it never submits a real credential, never sends the
//! overlong password that triggers the bypass, and stops at reading the advertised method list.
//!
//! The `ssh_fingerprint` it returns is the server host-key identity as observed during the
//! handshake. It is an honest raw signal, NOT a distro label: Alpine/musl cannot be confirmed from
//! the network, so interpretation is deliberately left to downstream queries.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Overall wall-clock budget for one probe (connect + handshake + one userauth round-trip).
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(6);

struct ProbeHandler {
    host_key: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for ProbeHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // We are only probing; accept any host key but record it as an honest observation.
        if let Ok(mut slot) = self.host_key.lock() {
            let fp = match server_public_key {
                russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => {
                    key.algorithm().to_string()
                }
                russh::keys::PublicKeyOrCertificate::Certificate(_) => "cert".to_string(),
            };
            *slot = Some(fp);
        }
        Ok(true)
    }
}

/// Probe which authentication methods the SSH server on `ip:22` offers.
///
/// Returns `(password_auth_enabled, host_key_fingerprint)`:
/// - `password_auth_enabled`: `Some(true)` if `password` or `keyboard-interactive` is offered,
///   `Some(false)` if the server answered but offers neither, `None` if the probe failed
///   (connect/handshake error or timeout).
/// - `host_key_fingerprint`: the host-key algorithm name, or `None` if unavailable.
pub(crate) async fn probe_ssh_auth(ip: IpAddr) -> (Option<bool>, Option<String>) {
    match tokio::time::timeout(PROBE_TIMEOUT, probe_inner(ip)).await {
        Ok(Ok(v)) => v,
        _ => (None, None),
    }
}

async fn probe_inner(ip: IpAddr) -> Result<(Option<bool>, Option<String>), russh::Error> {
    let config = Arc::new(russh::client::Config::default());
    let host_key = Arc::new(Mutex::new(None));
    let handler = ProbeHandler {
        host_key: host_key.clone(),
    };
    let addr = SocketAddr::new(ip, 22);

    let mut handle = russh::client::connect(config, addr, handler).await?;

    // Method "none" is the canonical "which methods will you accept?" query. A conformant server
    // rejects it and replies with the list of methods that can continue.
    let result = handle.authenticate_none("root").await?;

    let password_auth = match result {
        // A server that accepts `none` has no auth at all; password bypass is moot but auth is open.
        russh::client::AuthResult::Success => Some(true),
        russh::client::AuthResult::Failure {
            remaining_methods, ..
        } => Some(
            remaining_methods.contains(&russh::MethodKind::Password)
                || remaining_methods.contains(&russh::MethodKind::KeyboardInteractive),
        ),
    };

    let fingerprint = host_key.lock().ok().and_then(|g| g.clone());
    Ok((password_auth, fingerprint))
}
