pub mod subcmd;

use anyhow::{bail, Context, Result};
use p43::protocol::Message;
use p43::ssh_agent::{card_auth_sign_ssh, load_card_auth_key_info, load_ssh_key, SshKeySlot};
use signature::Signer;
use ssh_agent_lib::agent::listen;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{Identity, SignRequest};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, PrivateKey, Signature};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use subcmd::SshAgentArgs;
use tokio::net::UnixListener;
#[cfg(feature = "telemetry")]
use tracing::Instrument as _;

use p43::pkcs11::card_queue::CardQueue;

// ── Session ───────────────────────────────────────────────────────────────────

/// A stateless SSH agent session backed by a single software key.
///
/// `Clone` is cheap — the private key bytes live inside an `Arc`.
#[derive(Clone)]
struct P43SshSession {
    private_key: Arc<PrivateKey>,
    comment: String,
}

impl P43SshSession {
    fn new(key: PrivateKey, comment: impl Into<String>) -> Self {
        Self {
            private_key: Arc::new(key),
            comment: comment.into(),
        }
    }

    fn from_file(key_file: &std::path::Path, passphrase: &str, slot: SshKeySlot) -> Result<Self> {
        let key = load_ssh_key(key_file, passphrase, slot)?;
        let comment = format!("p43:{}", key_file.display());
        Ok(Self::new(key, comment))
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for P43SshSession {
    async fn request_identities(&mut self) -> std::result::Result<Vec<Identity>, AgentError> {
        let pubkey = self.private_key.public_key().key_data().clone();
        Ok(vec![Identity {
            pubkey,
            comment: self.comment.clone(),
        }])
    }

    #[cfg_attr(feature = "telemetry", tracing::instrument(skip(self, request), fields(mode = "soft_key", comment = %self.comment)))]
    async fn sign(&mut self, request: SignRequest) -> std::result::Result<Signature, AgentError> {
        self.private_key
            .try_sign(request.data.as_ref())
            .map_err(AgentError::other)
    }
}

// ── Card session ──────────────────────────────────────────────────────────────

/// SSH agent session backed by a YubiKey (OpenPGP signing slot).
///
/// All sign requests are routed through a [`CardQueue`] so that at most
/// `concurrency` PC/SC operations run simultaneously, preventing the card
/// from being overwhelmed by parallel callers (e.g. `git rebase` with
/// GPG auto-signing piped into SSH).
#[derive(Clone)]
struct P43CardSession {
    pubkey: Arc<KeyData>,
    comment: Arc<String>,
    pin: Arc<String>,
    queue: Arc<CardQueue>,
    /// `true` when the auth key is RSA (affects pre-hashing and SSH algo name).
    is_rsa: bool,
}

impl P43CardSession {
    fn from_card(pin: String, concurrency: usize) -> Result<Self> {
        // Public key is read without PIN — card serves it in base state.
        let info = load_card_auth_key_info().context("Failed to read auth key from YubiKey")?;
        Ok(Self {
            pubkey: Arc::new(info.pubkey),
            comment: Arc::new(info.comment),
            pin: Arc::new(pin),
            queue: Arc::new(CardQueue::new(concurrency)),
            is_rsa: info.is_rsa,
        })
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for P43CardSession {
    async fn request_identities(&mut self) -> std::result::Result<Vec<Identity>, AgentError> {
        Ok(vec![Identity {
            pubkey: (*self.pubkey).clone(),
            comment: (*self.comment).clone(),
        }])
    }

    #[cfg_attr(feature = "telemetry", tracing::instrument(skip(self, request), fields(mode = "card", is_rsa = self.is_rsa)))]
    async fn sign(&mut self, request: SignRequest) -> std::result::Result<Signature, AgentError> {
        let pin = Arc::clone(&self.pin);
        let data = request.data.to_vec();
        let flags = request.flags;
        let is_rsa = self.is_rsa;

        self.queue
            .run(move || card_auth_sign_ssh(&data, &pin, flags, is_rsa))
            .await
            .map_err(|e| AgentError::other(std::io::Error::other(e.to_string())))
    }
}

// ── Matrix proxy session ──────────────────────────────────────────────────────

/// SSH agent session that forwards every request as a p43 protocol message
/// over the shared [`crate::bus_session::BusSession`] and waits for the reply.
#[derive(Clone)]
struct MatrixProxySession {
    bus: crate::bus_session::BusSession,
    /// When non-empty, only advertise identities with these SHA-256 fingerprints.
    identity_filter: Vec<String>,
    /// When true, only advertise `sk-*` security-key identities.
    sk_only: bool,
}

impl MatrixProxySession {
    fn new(
        bus: crate::bus_session::BusSession,
        identity_filter: Vec<String>,
        sk_only: bool,
    ) -> Self {
        Self {
            bus,
            identity_filter,
            sk_only,
        }
    }

    async fn forward(&self, msg: Message) -> std::result::Result<Message, AgentError> {
        self.bus
            .request(msg)
            .await
            .map_err(|e| aerr(format!("{e:#}")))
    }
}

fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Wrap a string into an `AgentError` (AgentError::other needs `std::error::Error`).
fn aerr(msg: impl Into<String>) -> AgentError {
    AgentError::other(std::io::Error::other(msg.into()))
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for MatrixProxySession {
    async fn request_identities(&mut self) -> std::result::Result<Vec<Identity>, AgentError> {
        let req = p43::protocol::Message::SshListKeysRequest(p43::protocol::SshListKeysRequest {
            request_id: new_request_id(),
        });
        match self.forward(req).await? {
            p43::protocol::Message::SshListKeysResponse(r) => {
                let mut identities = Vec::new();
                for k in &r.keys {
                    if !self.identity_filter.is_empty()
                        && !self.identity_filter.iter().any(|f| f == &k.fingerprint)
                    {
                        continue;
                    }
                    let pk = ssh_key::public::PublicKey::from_bytes(&k.public_key)
                        .map_err(|e| aerr(e.to_string()))?;
                    if self.sk_only
                        && !matches!(
                            pk.algorithm(),
                            ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
                        )
                    {
                        continue;
                    }
                    identities.push(Identity {
                        pubkey: pk.key_data().clone(),
                        comment: k.comment.clone(),
                    });
                }
                Ok(identities)
            }
            p43::protocol::Message::Error(e) => Err(aerr(e.message)),
            _ => Err(aerr("unexpected response type")),
        }
    }

    #[cfg_attr(
        feature = "telemetry",
        tracing::instrument(
            skip(self, request),
            fields(
                data_len = request.data.len(),
                fingerprint = tracing::field::Empty,
            )
        )
    )]
    async fn sign(&mut self, request: SignRequest) -> std::result::Result<Signature, AgentError> {
        // Derive fingerprint from the KeyData so the phone knows which key to use.
        let pk = ssh_key::public::PublicKey::new(request.pubkey.clone(), "");
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
        #[cfg(feature = "telemetry")]
        tracing::Span::current().record("fingerprint", fingerprint.as_str());

        let req = p43::protocol::Message::SshSignRequest(p43::protocol::SshSignRequest {
            request_id: new_request_id(),
            fingerprint,
            data: request.data.to_vec(),
            flags: request.flags,
            description: "SSH sign request".into(),
            meta: p43::ssh_agent::meta::collect(),
        });

        match self.forward(req).await? {
            p43::protocol::Message::SshSignResponse(r) => {
                Signature::try_from(r.signature.as_slice()).map_err(|e| aerr(e.to_string()))
            }
            p43::protocol::Message::Error(e) => Err(aerr(e.message)),
            _ => Err(aerr("unexpected response type")),
        }
    }
}

// ── Run ───────────────────────────────────────────────────────────────────────

/// Expand a leading `~/` to the user's home directory.
fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        dirs::home_dir()
            .expect("cannot determine home directory")
            .join(rest)
    } else {
        PathBuf::from(path)
    }
}

/// Resolve the socket path: use the explicit value if given, otherwise place
/// `p43-ssh-agent.sock` in the store's **parent** directory (e.g.
/// `~/.config/project-43/`) so the socket lives alongside the configuration.
fn resolve_socket(socket: Option<&str>, store_dir: &Path) -> PathBuf {
    match socket {
        Some(s) => expand_tilde(s),
        None => {
            let base = store_dir.parent().unwrap_or(store_dir);
            base.join("p43-ssh-agent.sock")
        }
    }
}

/// Resolve the PID file path: explicit value wins, otherwise
/// `p43-ssh-agent.pid` next to the key store.
fn resolve_pid_file(pid_file: Option<&str>, store_dir: &Path) -> PathBuf {
    match pid_file {
        Some(s) => expand_tilde(s),
        None => {
            let base = store_dir.parent().unwrap_or(store_dir);
            base.join("p43-ssh-agent.pid")
        }
    }
}

/// Resolve the log file path: explicit value wins, otherwise
/// `p43-ssh-agent.log` next to the key store.
fn resolve_log_file(log_file: Option<&str>, store_dir: &Path) -> PathBuf {
    match log_file {
        Some(s) => expand_tilde(s),
        None => {
            let base = store_dir.parent().unwrap_or(store_dir);
            base.join("p43-ssh-agent.log")
        }
    }
}

/// Write `pid` to `path`, creating parent directories as needed.
fn write_pid_file(path: &Path, pid: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dirs for {}", path.display()))?;
    }
    std::fs::write(path, pid.to_string())
        .with_context(|| format!("write PID file {}", path.display()))
}

/// Re-exec the current binary without `--daemon`, redirect its stdio to
/// `log_path` (stdout + stderr, append mode), write the child PID to
/// `pid_path`, then return so the caller (parent process) can exit cleanly.
fn spawn_daemon(pid_path: &Path, log_path: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("resolve current executable path")?;

    // Collect all argv tokens except the program name and any "--daemon" flag.
    let child_args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--daemon")
        .collect();

    // Open the log file in append mode so successive restarts accumulate.
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dirs for {}", log_path.display()))?;
    }
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("open log file {}", log_path.display()))?;
    // Both stdout and stderr go to the same file.
    let log_out = log_file.try_clone().context("clone log file handle")?;

    let child = std::process::Command::new(&exe)
        .args(&child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_file))
        .spawn()
        .context("spawn daemon child process")?;

    let pid = child.id();
    write_pid_file(pid_path, pid)?;

    // On Unix, dropping `Child` without calling wait() does NOT kill the
    // child — it simply becomes orphaned and is re-parented to init/PID 1.
    drop(child);

    eprintln!(
        "p43 ssh-agent daemon started (PID {pid})\nPID file: {}\nLog file: {}",
        pid_path.display(),
        log_path.display(),
    );
    Ok(())
}

// ── Run ───────────────────────────────────────────────────────────────────────

pub fn run(
    args: SshAgentArgs,
    store_dir: &Path,
    key_file: Option<PathBuf>,
    passphrase: String,
    pin: Option<String>,
    rt: &tokio::runtime::Runtime,
) -> Result<()> {
    // ── Stop mode ─────────────────────────────────────────────────────────────
    // Read the PID file, send SIGTERM, remove the file, and exit.
    if args.stop {
        let pid_path = resolve_pid_file(args.pid_file.as_deref(), store_dir);
        let raw = std::fs::read_to_string(&pid_path)
            .with_context(|| format!("Cannot read PID file: {}", pid_path.display()))?;
        let pid: i32 = raw
            .trim()
            .parse()
            .context("PID file does not contain a valid integer")?;
        // SAFETY: kill(2) is always safe with a known signal constant; we
        // check the return value immediately.
        let ret = unsafe { libc::kill(pid, libc::SIGTERM) };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            bail!("Failed to send SIGTERM to PID {pid}: {err}");
        }
        eprintln!("Sent SIGTERM to p43 ssh-agent (PID {pid})");
        // Best-effort cleanup so a subsequent --daemon doesn't see a stale file.
        if let Err(e) = std::fs::remove_file(&pid_path) {
            eprintln!(
                "Warning: could not remove PID file {}: {e}",
                pid_path.display()
            );
        }
        return Ok(());
    }

    let socket_path = resolve_socket(args.socket.as_deref(), store_dir);
    let _ = std::fs::remove_file(&socket_path);

    // ── Daemon mode ───────────────────────────────────────────────────────────
    // Re-exec ourselves without --daemon, write the child PID, and exit the
    // parent.  The child continues below in normal (foreground) mode.
    if args.daemon {
        let pid_path = resolve_pid_file(args.pid_file.as_deref(), store_dir);
        let log_path = resolve_log_file(args.log_file.as_deref(), store_dir);
        spawn_daemon(&pid_path, &log_path)?;
        return Ok(());
    }

    // ── Foreground PID file ───────────────────────────────────────────────────
    // When --pid-file is set but --daemon is not, write our own PID so that
    // `p43 ssh-agent --stop` can still find us.
    if let Some(ref pf) = args.pid_file {
        let pid_path = expand_tilde(pf);
        write_pid_file(&pid_path, std::process::id())?;
    }

    // A synchronous span that closes immediately — confirms the OTel pipeline
    // is live within the first batch flush (≤5 s) without waiting for a sign.
    #[cfg(feature = "telemetry")]
    {
        eprintln!("[p43::ssh_agent] creating startup span");
        {
            let _s = tracing::info_span!(
                "ssh_agent.started",
                socket = %socket_path.display(),
                local  = args.local,
                card   = args.card,
            )
            .entered();
            // _s drops here → span complete → enqueued for export
        }
        eprintln!("[p43::ssh_agent] startup span dropped");
    }

    if args.local {
        run_local(args, socket_path, key_file, passphrase, pin, rt)
    } else {
        run_matrix(args, socket_path, store_dir, rt)
    }
}

// ── Local mode ────────────────────────────────────────────────────────────────

fn run_local(
    args: SshAgentArgs,
    socket_path: PathBuf,
    key_file: Option<PathBuf>,
    passphrase: String,
    pin: Option<String>,
    rt: &tokio::runtime::Runtime,
) -> Result<()> {
    if args.card {
        let pin = match pin.or_else(|| std::env::var("YK_PIN").ok()) {
            Some(p) => p,
            None => rpassword::prompt_password("YubiKey PIN: ")
                .context("Failed to read PIN from terminal")?,
        };
        let session = P43CardSession::from_card(pin, args.concurrency)
            .context("Failed to initialise YubiKey SSH session")?;
        eprintln!(
            "p43 ssh-agent (local / YubiKey, concurrency={}): listening on {}\n\
             Run:  export SSH_AUTH_SOCK={}",
            args.concurrency,
            socket_path.display(),
            socket_path.display(),
        );
        rt.block_on(async move {
            let listener = UnixListener::bind(&socket_path)
                .with_context(|| format!("Failed to bind to {}", socket_path.display()))?;
            listen(listener, session).await?;
            Ok::<_, anyhow::Error>(())
        })
    } else {
        let key_file = key_file.context(
            "ssh-agent --local requires --key-file <FILE> (or YK_KEY_FILE),\n\
             or add --card to use a YubiKey",
        )?;
        let session = P43SshSession::from_file(&key_file, &passphrase, args.key_slot.into())
            .context("Failed to load SSH key from key file")?;
        eprintln!(
            "p43 ssh-agent (local / software key): listening on {}\n\
             Run:  export SSH_AUTH_SOCK={}",
            socket_path.display(),
            socket_path.display(),
        );
        rt.block_on(async move {
            let listener = UnixListener::bind(&socket_path)
                .with_context(|| format!("Failed to bind to {}", socket_path.display()))?;
            listen(listener, session).await?;
            Ok::<_, anyhow::Error>(())
        })
    }
}

// ── Matrix proxy mode ─────────────────────────────────────────────────────────

fn run_matrix(
    args: SshAgentArgs,
    socket_path: PathBuf,
    store_dir: &Path,
    rt: &tokio::runtime::Runtime,
) -> Result<()> {
    let store_dir = store_dir.to_path_buf();
    rt.block_on(async move {
        let opts = crate::bus_session::BusOptions {
            store_dir,
            room: args.room.clone(),
            transports: args
                .transports
                .iter()
                .map(|t| match t {
                    subcmd::TransportBackendKind::Matrix => {
                        crate::bus_session::BusTransport::Matrix
                    }
                    subcmd::TransportBackendKind::Local => crate::bus_session::BusTransport::Local,
                })
                .collect(),
            parallel: matches!(args.strategy, subcmd::StrategyPreference::Parallel),
            device: args.device.clone(),
            wallet_passphrase: args.wallet_passphrase.clone(),
            timeout: std::time::Duration::from_secs(args.timeout_secs),
            verbose: args.verbose,
            redact_on_complete: args.redact_on_complete,
        };
        let bus = crate::bus_session::BusSession::connect(opts).await?;
        let room_id = bus.room_id.clone();
        let session = MatrixProxySession::new(bus, args.identities.clone(), args.sk_only);

        eprintln!(
            "p43 ssh-agent (bus → {room_id}): listening on {}\nRun:  export SSH_AUTH_SOCK={}",
            socket_path.display(),
            socket_path.display(),
        );
        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("Failed to bind to {}", socket_path.display()))?;
        listen(listener, session).await?;
        Ok::<_, anyhow::Error>(())
    })
}
