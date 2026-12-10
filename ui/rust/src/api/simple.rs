use crate::frb_generated::StreamSink;
use anyhow::Context as _;
use base64::Engine as _;
use flutter_rust_bridge::frb;
use p43::bus::BusSigner as _;
use p43::key_store::{keygen, store::KeyStore};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::mpsc;

// ── Global Tokio runtime ──────────────────────────────────────────────────────
// FRB only provides a Tokio context for async bridge functions.  Sync functions
// that need to spawn tasks (mx_listen, mx_start_verify) use this runtime instead.

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn tokio_rt() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime")
    })
}

/// Required frb initialiser — do not remove.
#[frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
    // Eagerly boot the runtime so the first mx_listen/mx_start_verify call
    // doesn't pay the cold-start cost on the UI thread.
    let _ = tokio_rt();
}

// ── Telemetry ─────────────────────────────────────────────────────────────────

/// Initialise tracing.
///
/// Pass an empty string for **local mode** (fmt output, zero network overhead).
/// Pass `"https://otel.adviser.com"` to export spans to the OTel Collector.
///
/// If the endpoint is unreachable the SDK retries silently and drops spans
/// after the retry budget — the app is never blocked.
///
/// Compiled as a no-op when the `p43` library is built without
/// `--features telemetry`.
#[frb]
pub fn init_telemetry(endpoint: String) -> anyhow::Result<()> {
    // Enter our static runtime so the OTel batch exporter can spawn its
    // background task inside it.
    let _guard = tokio_rt().enter();
    p43::telemetry::init(&endpoint)
}

/// Shut down the OTel provider and flush all pending spans.
/// Call before the app exits.
#[frb]
pub fn shutdown_telemetry() {
    p43::telemetry::shutdown();
}

/// Inject a W3C `traceparent` header for the current thread.
///
/// Dart should call this **immediately before** any FRB function that creates
/// a tracing span, then call [clearActiveTraceparent] once the call returns.
/// This stitches the Flutter span tree and the Rust span tree into a single
/// distributed trace in Jaeger.
///
/// The value must follow the W3C Trace Context format:
/// `00-<trace-id-32hex>-<parent-id-16hex>-<flags-2hex>`
#[frb]
pub fn set_active_traceparent(traceparent: String) {
    p43::telemetry::set_active_traceparent(traceparent);
}

/// Clear the stored traceparent for the current thread.
/// Call after every FRB call that was preceded by [setActiveTraceparent].
#[frb]
pub fn clear_active_traceparent() {
    p43::telemetry::clear_active_traceparent();
}

// ── Types ─────────────────────────────────────────────────────────────────────

/// One subkey inside an OpenPGP cert — role + algorithm + SSH key for display.
pub struct SubkeyInfo {
    /// Human-readable role string: "certify", "sign", "auth", "encrypt",
    /// "certify+sign", or combinations thereof.
    pub role: String,
    /// Algorithm name from OpenPGP, e.g. "RSA4096", "EdDSA", "ECDH".
    pub algo: String,
    /// OpenSSH `authorized_keys` line for this subkey, or `None` when the
    /// algorithm has no SSH equivalent (e.g. ECDH encryption keys).
    pub openssh_key: Option<String>,
}

/// A key entry returned to Dart — mirrors p43::key_store::store::KeyEntry.
pub struct KeyInfo {
    pub fingerprint: String,
    pub uid: String,
    pub algo: String,
    pub has_secret: bool,
    /// Whether this key is active in the SSH agent.
    pub enabled: bool,
    /// Application Identifier strings of YubiKeys registered against this key.
    /// Empty for pure soft keys.
    pub card_idents: Vec<String>,
    /// All subkeys (including primary) with their roles and algorithms.
    pub subkeys: Vec<SubkeyInfo>,
}

// ── Store-dir initialisation ──────────────────────────────────────────────────

/// Platform-provided store root (set once by Dart via path_provider).
/// Falls back to ~/.config/project-43/keys on platforms that have a home dir.
static STORE_DIR: OnceLock<PathBuf> = OnceLock::new();

// ── Pending sign map ──────────────────────────────────────────────────────────

/// Data held on the Rust side for an in-flight `ssh.sign_request`.
/// The Flutter layer only receives `fingerprint` and `description` for display;
/// `data` and `flags` are kept here and looked up on approval.
struct PendingSign {
    fingerprint: String,
    data: Vec<u8>,
    flags: u32,
    /// Live device snapshot sent with the request.
    #[allow(dead_code)]
    meta: std::collections::HashMap<String, String>,
    /// Sender's verified [`p43::bus::CertPayload`] when the request arrived
    /// inside a `BusSecure` envelope.  Used to encrypt the response back to
    /// the requesting device.  `None` for plaintext requests (legacy / tests).
    sender_cert: Option<p43::bus::CertPayload>,
    /// Wall-clock instant the request arrived — used to compute response latency.
    received_at: std::time::Instant,
    /// Transport backend that delivered this request ("local_uds", "matrix", etc.)
    preferred_backend: Option<String>,
}

/// Data held for an in-flight `ssh.list_keys_request`.
struct PendingListKeys {
    sender_cert: Option<p43::bus::CertPayload>,
    received_at: std::time::Instant,
    preferred_backend: Option<String>,
}

static PENDING_SIGNS: OnceLock<Mutex<HashMap<String, PendingSign>>> = OnceLock::new();

fn pending_signs() -> &'static Mutex<HashMap<String, PendingSign>> {
    PENDING_SIGNS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Data held for an in-flight `fido2.request` (CTAP2 make/get relayed from the
/// desktop's virtual authenticator). The raw CTAP2 command + params are kept
/// here and only executed after the user approves in the app.
struct PendingFido {
    command: u8,
    params: Vec<u8>,
    sender_cert: Option<p43::bus::CertPayload>,
    received_at: std::time::Instant,
    /// After this the agent (and the browser) have given up on the request.
    deadline: std::time::Instant,
    preferred_backend: Option<String>,
    /// Room the request arrived on (for approvals from the key sheet).
    room_id: String,
    action: String,
    rp_id: String,
    description: String,
    silent: bool,
    uv_requested: bool,
}

/// A passkey request still waiting for an answer.
///
/// Lets the key detail sheet finish a request that the agent screen left
/// unanswered (e.g. it arrived while every FIDO key was disabled and the user
/// enabled one afterwards).
#[frb]
#[derive(Clone)]
pub struct FidoPendingRequest {
    pub request_id: String,
    pub room_id: String,
    pub action: String,
    pub rp_id: String,
    pub description: String,
    /// Approve only after a fresh user verification (Touch ID).
    pub uv_requested: bool,
}

/// The oldest unexpired, user-facing (non-silent) passkey request, if any.
#[frb]
pub fn fido_pending_request() -> Option<FidoPendingRequest> {
    let now = std::time::Instant::now();
    let map = pending_fido().lock().ok()?;
    map.iter()
        .filter(|(_, p)| !p.silent && p.deadline > now)
        .min_by_key(|(_, p)| p.received_at)
        .map(|(id, p)| FidoPendingRequest {
            request_id: id.clone(),
            room_id: p.room_id.clone(),
            action: p.action.clone(),
            rp_id: p.rp_id.clone(),
            description: p.description.clone(),
            uv_requested: p.uv_requested,
        })
}

static PENDING_FIDO: OnceLock<Mutex<HashMap<String, PendingFido>>> = OnceLock::new();

fn pending_fido() -> &'static Mutex<HashMap<String, PendingFido>> {
    PENDING_FIDO.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Fallback when the agent did not say how long it waits.
const FIDO_DEFAULT_TIMEOUT_SECS: u64 = 120;

/// Whether logins (`getAssertion`) require an explicit Activate press.
#[frb]
pub fn fido_login_requires_activation() -> bool {
    p43::fido2::credential_store::login_requires_activation(&default_store_dir())
}

/// Persist the login-activation policy (default: press-free login).
#[frb]
pub fn fido_set_login_requires_activation(value: bool) -> anyhow::Result<()> {
    p43::fido2::credential_store::set_login_requires_activation(&default_store_dir(), value)
}

/// Exclusively seize a connected physical FIDO2 authenticator (macOS) so
/// browsers cannot talk to the real YubiKey directly and must go through p43.
#[frb]
pub async fn fido_seize_hardware(device_path: Option<String>) -> anyhow::Result<Option<String>> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(move || p43::fido2::host::seize_hardware(device_path)).await?
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = device_path;
        Ok(None)
    }
}

/// Release any exclusively seized physical FIDO2 authenticator.
#[frb]
pub async fn fido_release_hardware() -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(p43::fido2::host::release_hardware).await?;
    }
    Ok(())
}

/// Whether a physical FIDO2 authenticator is currently seized by p43.
#[frb(sync)]
pub fn fido_is_hardware_seized() -> bool {
    #[cfg(target_os = "macos")]
    {
        p43::fido2::host::is_hardware_seized()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// What the approval tile needs to know about a relayed CTAP2 request.
struct FidoRequestInfo {
    action: String,
    rp_id: String,
    user_name: String,
    description: String,
    /// `getAssertion` with `up=false`: a silent probe, no prompt.
    silent: bool,
    /// The request asks for user verification (`uv=true`).
    uv_requested: bool,
}

/// Decode a CTAP2 request far enough to describe it in the approval tile.
fn describe_fido_request(command: u8, params: &[u8]) -> FidoRequestInfo {
    use p43::fido2::ctap::command as ctap_cmd;
    use p43::fido2::ctap2::{decode_get_assertion, decode_make_credential};
    let info =
        |action: &str, rp_id: String, user_name: String, description: String| FidoRequestInfo {
            action: action.to_string(),
            rp_id,
            user_name,
            description,
            silent: false,
            uv_requested: false,
        };
    match command {
        ctap_cmd::MAKE_CREDENTIAL => match decode_make_credential(params) {
            Ok(req) => FidoRequestInfo {
                uv_requested: req.require_user_verification,
                ..info(
                    "makeCredential",
                    req.rp.id.clone(),
                    req.user.name.clone(),
                    format!("Create passkey for {} ({})", req.rp.id, req.user.name),
                )
            },
            Err(_) => info(
                "makeCredential",
                String::new(),
                String::new(),
                "Create a passkey".to_string(),
            ),
        },
        ctap_cmd::GET_ASSERTION => match decode_get_assertion(params) {
            Ok(req) => FidoRequestInfo {
                silent: !req.user_presence,
                uv_requested: req.user_verification,
                ..info(
                    "getAssertion",
                    req.rp_id.clone(),
                    String::new(),
                    format!("Sign in to {}", req.rp_id),
                )
            },
            Err(_) => info(
                "getAssertion",
                String::new(),
                String::new(),
                "Approve sign-in".to_string(),
            ),
        },
        _ => info(
            "fido2",
            String::new(),
            String::new(),
            "FIDO2 request".to_string(),
        ),
    }
}

/// Serializes wallet-backed sign operations.
///
/// Concurrent requests must not drive the wallet, the bus, and the single USB
/// HID authenticator at the same time. In particular, a hardware `yubikey-fido`
/// assertion blocks until the user touches the key, so without this lock a
/// second request could interleave with it.
static WALLET_SIGN_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn wallet_sign_lock() -> &'static tokio::sync::Mutex<()> {
    WALLET_SIGN_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

// ── Credential cache ──────────────────────────────────────────────────────────
//
// Unified store for PINs and passphrases.  Keyed by:
//   - OpenPGP hex fingerprint for soft keys
//   - Card AID ident (e.g. `"0006:17684870"`) for card keys
//
// Default timeout: 15 minutes (mirrors AgentSettings.cacheTimeoutMinutes).
// Call `credential_cache_set_timeout` whenever the setting changes.
//
// `get` resets the sliding-window expiry timer; `peek` does not.
// `purge` is called by `lock_all` (screen-lock / global lock button).
//
// Designed for biometric protection: a future revision will seal each
// entry with a biometric-unlocked key — the public API is unchanged.

static CREDENTIAL_CACHE: OnceLock<Mutex<p43::credential_cache::CredentialCache>> = OnceLock::new();

fn credential_cache() -> &'static Mutex<p43::credential_cache::CredentialCache> {
    CREDENTIAL_CACHE
        .get_or_init(|| Mutex::new(p43::credential_cache::CredentialCache::new(15 * 60u32)))
}

// ── Authority session ─────────────────────────────────────────────────────────
//
// The unlocked authority key + its COSE_Sign1 cert bytes.  Held in memory so
// incoming `BusSecure` messages can be decrypted without a passphrase prompt
// and outgoing responses can be sealed before sending.
//
// Cleared by `bus_lock_session` and `mx_clear_caches`.

type AuthoritySession = Mutex<Option<(p43::bus::AuthorityKey, Vec<u8>)>>;
static AUTHORITY_SESSION: OnceLock<AuthoritySession> = OnceLock::new();

fn authority_session() -> &'static Mutex<Option<(p43::bus::AuthorityKey, Vec<u8>)>> {
    AUTHORITY_SESSION.get_or_init(|| Mutex::new(None))
}

// ── Outbound queue sender ─────────────────────────────────────────────────────
//
// Populated by `mx_listen_all` when the bridge is set up.  All `mx_respond_*`
// functions send through here so that encryption is handled by the worker task
// rather than inline.  Protected by a Mutex so it can be replaced on reconnect.

static OUTBOUND_TX: OnceLock<Mutex<Option<mpsc::UnboundedSender<p43::bus::OutboundBusMessage>>>> =
    OnceLock::new();

fn outbound_tx_cell() -> &'static Mutex<Option<mpsc::UnboundedSender<p43::bus::OutboundBusMessage>>>
{
    OUTBOUND_TX.get_or_init(|| Mutex::new(None))
}

// ── External bus sender (for locked-message replay) ───────────────────────────
//
// A clone of the external-bus broadcast sender kept so that `bus_unlock_session`
// can re-inject `BusSecure` messages that arrived while the session was locked.

static EXTERNAL_TX: OnceLock<
    Mutex<Option<tokio::sync::broadcast::Sender<p43::bus::ExternalBusMessage>>>,
> = OnceLock::new();

fn external_tx_cell(
) -> &'static Mutex<Option<tokio::sync::broadcast::Sender<p43::bus::ExternalBusMessage>>> {
    EXTERNAL_TX.get_or_init(|| Mutex::new(None))
}

// ── Locked-message queue ──────────────────────────────────────────────────────
//
// `BusSecure` messages that arrived while the authority session was locked are
// pushed here by the `on_locked` callback in `mx_listen_all`.
// `bus_unlock_session` drains this queue and replays each message onto the
// external bus so the full decrypt → internal-bus → AppMessage pipeline runs.

static LOCKED_MSG_QUEUE: OnceLock<Mutex<std::collections::VecDeque<p43::bus::ExternalBusMessage>>> =
    OnceLock::new();

fn locked_msg_queue() -> &'static Mutex<std::collections::VecDeque<p43::bus::ExternalBusMessage>> {
    LOCKED_MSG_QUEUE.get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
}

// ── Pending list-keys map ─────────────────────────────────────────────────────
//
// Keyed by `request_id` of an in-flight `ssh.list_keys_request`.  Stores the
// sender cert (if the request arrived encrypted) so the response can be sealed.

static PENDING_LIST_KEYS: OnceLock<Mutex<HashMap<String, PendingListKeys>>> = OnceLock::new();

fn pending_list_keys() -> &'static Mutex<HashMap<String, PendingListKeys>> {
    PENDING_LIST_KEYS.get_or_init(|| Mutex::new(HashMap::new()))
}

// ── Signing-key cache ─────────────────────────────────────────────────────────
//
// Optional fast path: stores the 64-byte Ed25519 keypair (priv || pub) after
// the first successful passphrase-based sign.  Enabled only when the user opts
// in via Settings → "Cache decrypted key".
//
// When enabled, `mx_respond_sign_cached` skips the expensive KDF entirely —
// sign time drops from ~9 s to microseconds.  When disabled (default), the
// cache is empty and the slow passphrase path is used instead.
//
// Security note: the decrypted private key bytes live in process memory for
// the lifetime of the session, same as any secret manager agent would do.

static SIGNING_KEY_CACHE: OnceLock<Mutex<HashMap<String, Box<[u8; 64]>>>> = OnceLock::new();
static KEY_CACHE_ENABLED: AtomicBool = AtomicBool::new(false);

// ── Message age filter ────────────────────────────────────────────────────────
//
// Maximum age of messages that the UI will process, in hours.
// Messages older than this are silently dropped before they reach the bus.
// Default: 8 h.  Controlled by the Settings screen.

static MESSAGE_MAX_AGE_HOURS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(8);

fn signing_key_cache() -> &'static Mutex<HashMap<String, Box<[u8; 64]>>> {
    SIGNING_KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Must be called once from Dart before any key operation.
/// Pass `getApplicationSupportDirectory().path` (or equivalent).
#[frb]
pub fn set_store_dir(dir: String) {
    let _ = STORE_DIR.set(PathBuf::from(dir).join("keys"));
}

// ── Listener stop signal ──────────────────────────────────────────────────────
//
// Each `mx_listen_all` invocation creates a fresh `Arc<Notify>` and stores it
// here.  `mx_force_reconnect` fires the notify, which causes `tokio::select!`
// inside `mx_listen_all` to break the listener loop.  The normal teardown
// path then runs, the FRB stream closes, and Dart's `onDone` fires
// `_scheduleReconnect` — which re-enters `mx_listen_all` with the latest
// persisted pointer so no messages are missed.

static LISTENER_STOP: OnceLock<Mutex<std::sync::Arc<tokio::sync::Notify>>> = OnceLock::new();

fn listener_stop_cell() -> &'static Mutex<std::sync::Arc<tokio::sync::Notify>> {
    LISTENER_STOP.get_or_init(|| Mutex::new(std::sync::Arc::new(tokio::sync::Notify::new())))
}

/// Signal the running Matrix listener to stop immediately.
///
/// Dart calls this from `didChangeAppLifecycleState(resumed)` so that messages
/// that arrived while the app was backgrounded are caught up on reconnect.
/// The listener tears down, the FRB stream fires `onDone`, and
/// `_scheduleReconnect` re-opens the connection with the last saved pointer.
#[frb]
pub fn mx_force_reconnect() {
    if let Ok(guard) = listener_stop_cell().lock() {
        guard.notify_one();
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn default_store_dir() -> PathBuf {
    STORE_DIR.get().cloned().unwrap_or_else(|| {
        dirs::home_dir()
            .expect("cannot find home dir — call set_store_dir() first on mobile")
            .join(".config")
            .join("project-43")
            .join("keys")
    })
}

fn open_store() -> anyhow::Result<KeyStore> {
    KeyStore::open(&default_store_dir())
}

fn subkeys_for(fingerprint: &str, store_dir: &std::path::Path) -> Vec<SubkeyInfo> {
    let ks = match p43::key_store::store::KeyStore::open(store_dir) {
        Ok(ks) => ks,
        Err(_) => return vec![],
    };
    ks.list_subkeys(fingerprint)
        .into_iter()
        .map(|m| SubkeyInfo {
            role: m.role,
            algo: m.algo,
            openssh_key: m.openssh_key,
        })
        .collect()
}

fn to_key_info(e: p43::key_store::store::KeyEntry, store_dir: &std::path::Path) -> KeyInfo {
    let subkeys = subkeys_for(&e.fingerprint, store_dir);
    KeyInfo {
        fingerprint: e.fingerprint,
        uid: e.uid,
        algo: e.algo,
        has_secret: e.has_secret,
        enabled: e.enabled,
        card_idents: e.card_idents,
        subkeys,
    }
}

// ── API ───────────────────────────────────────────────────────────────────────

/// Returns all keys in the local store (~/.config/project-43/keys).
#[frb]
#[cfg_attr(feature = "telemetry", tracing::instrument)]
pub fn list_keys() -> anyhow::Result<Vec<KeyInfo>> {
    let store_dir = default_store_dir();
    Ok(open_store()?
        .list()?
        .into_iter()
        .map(|e| to_key_info(e, &store_dir))
        .collect())
}

/// Verify that `passphrase` correctly decrypts the secret key at `fingerprint`.
///
/// Returns `Ok(())` on success, or an error whose message can be shown to
/// the user (e.g. "Failed to decrypt secret keys — wrong passphrase?").
#[frb]
pub fn verify_key_passphrase(fingerprint: String, passphrase: String) -> anyhow::Result<()> {
    open_store()?.find_with_secret(&fingerprint, &passphrase)?;
    Ok(())
}

/// Delete a key (public + secret files + index entry) from the local store.
#[frb]
pub fn delete_key(fingerprint: String) -> anyhow::Result<()> {
    open_store()?.delete(&fingerprint)?;
    Ok(())
}

/// Enable or disable a key in the SSH agent.
///
/// Disabled keys are not advertised by `ssh-add -l` and cannot be used
/// for signing.  The key files are not modified.
#[frb]
pub fn set_key_enabled(fingerprint: String, enabled: bool) -> anyhow::Result<()> {
    open_store()?.set_key_enabled(&fingerprint, enabled)?;
    Ok(())
}

/// Returns the armored OpenPGP public key for the given fingerprint.
#[frb]
pub fn get_public_key_armored(fingerprint: String) -> anyhow::Result<String> {
    let cert = open_store()?.find(&fingerprint)?;
    p43::key_store::store::export_pub(&cert)
}

/// Returns the armored OpenPGP private key for `fingerprint`.
///
/// `passphrase` must match the key's stored passphrase (or be empty for
/// unencrypted keys).  Verification is performed before returning the armor so
/// that the caller knows the passphrase is correct before writing to disk.
#[frb]
pub fn get_private_key_armored(fingerprint: String, passphrase: String) -> anyhow::Result<String> {
    // find_with_secret verifies the passphrase and returns Err on mismatch.
    let key = open_store()?.find_with_secret(&fingerprint, &passphrase)?;
    p43::key_store::store::export_priv(&key)
}

/// Returns the OpenSSH `authorized_keys` line for the given fingerprint.
///
/// Uses the authentication subkey (falling back to the signing subkey).
#[frb]
pub fn get_public_key_openssh(fingerprint: String) -> anyhow::Result<String> {
    p43::ssh_agent::get_openssh_pubkey_string(&default_store_dir(), &fingerprint)
}

/// Key identity returned by [`get_ssh_key_details`].
pub struct SshKeyDetails {
    /// Human-readable UID, e.g. `"Alice <alice@example.com>"`.
    pub name: String,
    /// Algorithm string, e.g. `"ed25519"`, `"rsa4096"`.
    pub algo: String,
    /// AID ident strings of any OpenPGP cards (YubiKeys, etc.) associated
    /// with this key entry.  Empty for pure soft keys.
    pub card_idents: Vec<String>,
}

/// Resolve an SSH SHA-256 fingerprint (e.g. `SHA256:AbCd…`) to the key's
/// human-readable UID, algorithm, and associated card ident(s).
///
/// Returns `None` if no matching key is found.  Used by sign-request tiles and
/// the passphrase dialog to display key identity alongside the fingerprint.
#[frb]
pub fn get_ssh_key_details(fingerprint: String) -> Option<SshKeyDetails> {
    let store_dir = default_store_dir();
    p43::ssh_agent::get_ssh_key_meta(&store_dir, &fingerprint).map(|m| SshKeyDetails {
        name: m.uid,
        algo: m.algo,
        card_idents: m.card_idents,
    })
}

/// Generates a new soft key, saves it, and returns the updated key list.
/// `passphrase: None` skips encryption (not recommended).
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(skip(passphrase), fields(uid, algo))
)]
pub fn generate_key(
    uid: String,
    algo: String,
    passphrase: Option<String>,
) -> anyhow::Result<Vec<KeyInfo>> {
    let ks = open_store()?;
    let cert = keygen::generate(&uid, &algo, passphrase.as_deref())?;
    ks.save_secret(&cert)?;
    let store_dir = default_store_dir();
    Ok(ks
        .list()?
        .into_iter()
        .map(|e| to_key_info(e, &store_dir))
        .collect())
}

// ── Card (PC/SC) ──────────────────────────────────────────────────────────────

/// Summary of a connected OpenPGP card returned by [list_connected_cards].
pub struct ConnectedCardInfo {
    pub ident: String,
    pub cardholder_name: String,
    pub sig_fingerprint: Option<String>,
    pub auth_fingerprint: Option<String>,
}

/// Return a summary of every connected OpenPGP card (no PIN required).
///
/// On macOS the system PC/SC daemon handles the transport; no additional
/// setup is needed.  Returns an empty list when no cards are present.
///
/// Not available on Android / iOS (no PC/SC subsystem) — returns an empty list.
#[frb]
pub fn list_connected_cards() -> anyhow::Result<Vec<ConnectedCardInfo>> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        return Ok(p43::pkcs11::card::list_connected_cards()?
            .into_iter()
            .map(|c| ConnectedCardInfo {
                ident: c.ident,
                cardholder_name: c.cardholder_name,
                sig_fingerprint: c.sig_fingerprint,
                auth_fingerprint: c.auth_fingerprint,
            })
            .collect());
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    Ok(vec![])
}

/// Import a key from a connected OpenPGP card into the local key store.
///
/// Reads the signing-slot public key, uses the card to self-certify the UID
/// binding, saves `<fingerprint>.pub.asc` and `<fingerprint>.card.json`, and
/// returns the updated key list.
///
/// - `card_ident`: AID ident string from [list_connected_cards].
/// - `uid`: user ID string for the cert (e.g. `"Alice <alice@example.com>"`).
///   Pass the empty string to fall back to the cardholder name on the card.
/// - `pin`: card User Signing PIN (unlocks the SIG slot).
///
/// Not available on Android / iOS (no PC/SC subsystem).
#[frb]
pub fn import_card(card_ident: String, uid: String, pin: String) -> anyhow::Result<Vec<KeyInfo>> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let ks = open_store()?;
        let uid_opt = if uid.is_empty() {
            None
        } else {
            Some(uid.as_str())
        };
        p43::pkcs11::import_card::import_card_cert(&ks, Some(&card_ident), uid_opt, &pin)?;
        let store_dir = default_store_dir();
        return Ok(ks
            .list()?
            .into_iter()
            .map(|e| to_key_info(e, &store_dir))
            .collect());
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    anyhow::bail!("PC/SC card operations are not supported on this platform")
}

/// Import an OpenSSH private key file into the local key store as an OpenPGP
/// cert.
///
/// - `pem_bytes`: raw contents of the `id_ed25519` / `id_rsa` file.
/// - `uid_override`: UID string (e.g. `"Alice <alice@example.com>"`).  Pass the
///   empty string to derive from the SSH key's comment field.
/// - `ssh_passphrase`: passphrase that protects the SSH file itself (if any).
/// - `openpgp_passphrase`: passphrase to encrypt the stored OpenPGP secret key.
///   Pass `None` to store the key unencrypted (only do this on a secure device).
///
/// Returns the hex fingerprint of the newly imported cert and the updated key
/// list.
#[frb]
pub fn import_ssh_key(
    pem_bytes: Vec<u8>,
    uid_override: String,
    ssh_passphrase: Option<String>,
    openpgp_passphrase: Option<String>,
) -> anyhow::Result<Vec<KeyInfo>> {
    let ks = open_store()?;
    let uid_opt = if uid_override.is_empty() {
        None
    } else {
        Some(uid_override.as_str())
    };
    p43::key_store::import_ssh::import_ssh_private_key(
        &ks,
        &pem_bytes,
        uid_opt,
        ssh_passphrase.as_deref(),
        openpgp_passphrase.as_deref(),
    )?;
    let store_dir = default_store_dir();
    Ok(ks
        .list()?
        .into_iter()
        .map(|e| to_key_info(e, &store_dir))
        .collect())
}

/// Import an armored OpenPGP private key (TSK) into the local key store.
///
/// `armored` is the full text of a `-----BEGIN PGP PRIVATE KEY BLOCK-----`
/// message.  The passphrase (if any) is not required at import time.
///
/// Returns the updated key list.
#[frb]
pub fn import_openpgp_key(armored: String) -> anyhow::Result<Vec<KeyInfo>> {
    let ks = open_store()?;
    p43::key_store::import_ssh::import_openpgp_private_key(&ks, armored.as_bytes())?;
    let store_dir = default_store_dir();
    Ok(ks
        .list()?
        .into_iter()
        .map(|e| to_key_info(e, &store_dir))
        .collect())
}

/// Register a YubiKey (or other OpenPGP card) AID with a key entry.
///
/// Creates or updates `<fingerprint>.card.json` in the key store.  The same
/// key can be associated with multiple card AIDs — useful when a user has two
/// identical-content YubiKeys.
///
/// `card_ident` should be the AID string shown by `p43 key list --verbose`
/// or returned by `tx.application_identifier()?.ident()` in the card layer.
#[frb]
pub fn register_card_ident(fingerprint: String, card_ident: String) -> anyhow::Result<()> {
    open_store()?.register_card(&fingerprint, &card_ident)
}

// ── Matrix ─────────────────────────────────────────────────────────────────────
//
// All heavy lifting lives in p43::matrix::global; the bridge is thin plumbing.

fn mx_store_dir() -> anyhow::Result<PathBuf> {
    // STORE_DIR is set to <appSupportDir>/keys; go one level up for Matrix files.
    Ok(default_store_dir())
}

// ── Matrix types ──────────────────────────────────────────────────────────────

pub struct MxRoomInfo {
    pub room_id: String,
    pub name: String,
    pub is_encrypted: bool,
}

pub struct MxMessage {
    pub sender: String,
    pub body: String,
}

#[derive(Clone)]
pub struct MxEmojiInfo {
    pub symbol: String,
    pub description: String,
}

#[derive(Clone)]
pub enum MxVerifyEvent {
    Waiting,
    RequestReceived,
    Emojis { emojis: Vec<MxEmojiInfo> },
    Done,
    Cancelled { reason: String },
}

pub struct MxDeviceInfo {
    pub device_id: String,
    pub display_name: String,
    pub is_current: bool,
}

// ── Verify confirm channel ────────────────────────────────────────────────────

static MX_VERIFY_CONFIRM: OnceLock<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<bool>>>> =
    OnceLock::new();

fn mx_verify_slot() -> &'static tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<bool>>> {
    MX_VERIFY_CONFIRM.get_or_init(|| tokio::sync::Mutex::new(None))
}

// ── Session ───────────────────────────────────────────────────────────────────

/// Password login.  Persists session under the app support directory.
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(skip(password), fields(homeserver, username))
)]
pub async fn mx_login(
    homeserver: String,
    username: String,
    password: String,
) -> anyhow::Result<()> {
    p43::matrix::global::login(&homeserver, &username, &password, &mx_store_dir()?).await
}

/// Restore a previously saved session.  Returns `true` if one was found.
/// Call at startup before showing the chat UI.
#[frb]
#[cfg_attr(feature = "telemetry", tracing::instrument)]
pub async fn mx_restore() -> anyhow::Result<bool> {
    p43::matrix::global::restore(&mx_store_dir()?).await
}

/// Logout and delete the local session.
#[frb]
#[cfg_attr(feature = "telemetry", tracing::instrument)]
pub async fn mx_logout() -> anyhow::Result<()> {
    p43::matrix::global::logout(&mx_store_dir()?).await
}

/// `true` if a Matrix session is currently active (non-blocking).
#[frb]
pub fn mx_is_logged_in() -> bool {
    p43::matrix::global::is_logged_in()
}

// ── Rooms ─────────────────────────────────────────────────────────────────────

#[frb]
pub async fn mx_list_rooms() -> anyhow::Result<Vec<MxRoomInfo>> {
    Ok(p43::matrix::global::list_rooms()
        .await?
        .into_iter()
        .map(|r| MxRoomInfo {
            room_id: r.room_id,
            name: r.name,
            is_encrypted: r.is_encrypted,
        })
        .collect())
}

#[frb]
pub async fn mx_join_room(room: String) -> anyhow::Result<MxRoomInfo> {
    let r = p43::matrix::global::join_room(&room).await?;
    Ok(MxRoomInfo {
        room_id: r.room_id,
        name: r.name,
        is_encrypted: r.is_encrypted,
    })
}

// ── Messages ──────────────────────────────────────────────────────────────────

#[frb]
pub async fn mx_send(room_id: String, text: String) -> anyhow::Result<()> {
    p43::matrix::global::send_message(&room_id, &text)
        .await
        .map(|_| ())
}

/// Stream all messages in `room_id` (history + live).
/// Dart receives each message as an `MxMessage` event.
#[frb]
pub fn mx_listen(room_id: String, sink: StreamSink<MxMessage>) {
    tokio_rt().spawn(async move {
        let _ = p43::matrix::global::listen_room(
            &room_id,
            None,
            |_| {},
            move |sender, body, _ts_ms, _event_id| {
                let _ = sink.add(MxMessage { sender, body });
            },
        )
        .await;
    });
}

// ── Agent room ────────────────────────────────────────────────────────────────

/// Incoming p43 protocol request decoded from a Matrix room message.
#[derive(Clone)]
pub enum AgentRequest {
    /// The desktop wants the list of available SSH public keys.
    ListKeys { request_id: String },
    /// The desktop wants to sign `data` (base64) with the key at `fingerprint`.
    Sign {
        request_id: String,
        fingerprint: String,
        description: String,
        /// Label from the sender's bus certificate (empty if unauthenticated).
        device_label: String,
        /// Stable device identifier from the sender's bus certificate (empty if unauthenticated).
        device_id: String,
        /// Live device snapshot collected at request time on the agent side.
        meta: std::collections::HashMap<String, String>,
    },
    /// The desktop's virtual authenticator wants a WebAuthn/FIDO2 operation.
    /// Approving this is the "touch" — the credential is created/used only
    /// after the user confirms here.
    Fido {
        request_id: String,
        /// "makeCredential" (register) or "getAssertion" (sign in).
        action: String,
        /// Relying-party id (e.g. "id.adviser.com").
        rp_id: String,
        /// User name / display name, for makeCredential.
        user_name: String,
        /// Human-friendly description shown on the approval tile.
        description: String,
        /// Silent `up=false` probe: answer without prompting (the result
        /// never claims user presence).
        silent: bool,
        /// The request asks for user verification: approve only after a
        /// fresh biometric / wallet unlock, and report it as `user_verified`.
        uv_requested: bool,
        device_label: String,
        device_id: String,
        meta: std::collections::HashMap<String, String>,
    },
}

/// Return the room ID saved as the agent room in matrix-config.json, if any.
#[frb]
pub fn mx_get_agent_room() -> Option<String> {
    let store_dir = STORE_DIR.get()?;
    let cfg = p43::matrix::MatrixConfig::from_store_dir(store_dir);
    let saved = p43::matrix::client::load_config(&cfg.config_path).ok()??;
    saved.agent_room
}

/// Persist `room_id` as the default agent room in matrix-config.json.
#[frb]
pub async fn mx_set_agent_room(room_id: String) -> anyhow::Result<()> {
    let store_dir = mx_store_dir()?;
    let cfg = p43::matrix::MatrixConfig::from_store_dir(&store_dir);
    let mut saved = p43::matrix::client::load_config(&cfg.config_path)?
        .ok_or_else(|| anyhow::anyhow!("No Matrix session found"))?;
    saved.agent_room = Some(room_id);
    p43::matrix::client::save_config(&saved, &cfg.config_path)?;
    Ok(())
}

/// Respond to an `ssh.list_keys_request` with wallet credentials.
///
/// Pass `master_hex` (the unlocked wallet master secret) to list keys from the
/// wallet (YubiKey auth-slot keys + stored SSH keys).  Pass `None` to fall back
/// to the legacy key store for backwards compatibility.
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(fields(request_id, room_id))
)]
pub async fn mx_respond_list_keys(
    room_id: String,
    request_id: String,
    master_hex: Option<String>,
) -> anyhow::Result<()> {
    // Consume the sender cert so the response can be sealed if available.
    let pending_lk = pending_list_keys()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&request_id));
    if let Some(ref p) = pending_lk {
        eprintln!(
            "[p43::ui] res   {} at {}  (+{} ms)",
            request_id,
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            p.received_at.elapsed().as_millis(),
        );
    }
    let (sender_cert, preferred_backend) = pending_lk
        .map(|p| (p.sender_cert, p.preferred_backend))
        .unwrap_or((None, None));

    // List keys from the wallet (wallet-gated: YubiKey refs + SSH keys).
    // Falls back to the legacy key store when no master_hex is supplied so
    // existing key-store-only deployments keep working.
    let keys = if let Some(ref hex) = master_hex {
        wallet_ssh_public_keys(hex).unwrap_or_default()
    } else {
        let store_dir = default_store_dir();
        p43::ssh_agent::list_ssh_public_keys(&store_dir)
    };
    let response =
        p43::protocol::Message::SshListKeysResponse(p43::protocol::SshListKeysResponse {
            request_id,
            keys,
        });
    send_via_bridge(&room_id, response, sender_cert, preferred_backend).await
}

// ── Wallet SSH helpers ────────────────────────────────────────────────────────

/// Sign with a hardware YubiKey FIDO2 credential via CTAP2.
///
/// Only implemented on macOS today (USB HID). On other platforms this fails
/// with a clear message rather than pretending to sign.
fn yubikey_fido_sign(
    application: &str,
    credential_id: &[u8],
    public_key: &[u8],
    data: &[u8],
    pin: Option<&str>,
    device_path: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        p43::fido2::host::sign_ssh_sk(
            application,
            credential_id,
            public_key,
            data,
            pin,
            device_path,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            application,
            credential_id,
            public_key,
            data,
            pin,
            device_path,
        );
        anyhow::bail!("hardware FIDO signing is only implemented on macOS so far")
    }
}

/// Build the SSH public-key list from wallet credentials.
///
/// - `SshKey`    : uses stored private key bytes — no card needed.
/// - `YubikeyGpgRef`: reads the auth-slot public key live; silently skipped when
///   the card is absent (same policy as the legacy agent).
fn wallet_ssh_public_keys(master_hex: &str) -> anyhow::Result<Vec<p43::protocol::SshKeyInfo>> {
    use p43::wallet::{KeyCredential, KeySlot, WalletPayload};

    let wallet = open_wallet()?;
    let root_key = master_key(master_hex)?;
    let mut keys = Vec::new();

    // Use the public Wallet API — list_with_ids gives (ChainName, chain_id),
    // then get() decrypts the tip payload.
    for (cn, _chain_id) in wallet.list_with_ids(&root_key)? {
        let payload = match wallet.get(&cn.fingerprint, &cn.kind, &root_key)? {
            Some(p) => p,
            None => continue,
        };
        if !payload.is_enabled() {
            continue;
        }

        let (pub_wire, comment) = match &payload {
            WalletPayload::SshKey(k) => match k.pubkey_bytes(KeySlot::Auth) {
                Ok(b) => (b, k.comment().to_owned()),
                Err(_) => continue,
            },
            WalletPayload::YubikeyGpgRef(r) => {
                #[cfg(not(any(target_os = "ios", target_os = "android")))]
                match r.pubkey_bytes(KeySlot::Auth) {
                    Ok(b) => (b, r.comment().to_owned()),
                    Err(_) => match &r.auth_pubkey_wire {
                        Some(b) => (b.clone(), r.label.clone()),
                        None => continue, // card absent and no cached pubkey
                    },
                }
                #[cfg(any(target_os = "ios", target_os = "android"))]
                match &r.auth_pubkey_wire {
                    Some(b) => (b.clone(), r.label.clone()),
                    None => continue,
                }
            }
            WalletPayload::Fido2Key(k) => match k.pubkey_bytes(KeySlot::Auth) {
                Ok(b) => (b, k.comment().to_owned()),
                Err(_) => continue,
            },
            WalletPayload::YubikeyFido(r) => match (&r.public_key, &r.application) {
                (Some(pk), Some(_)) => (pk.to_vec(), r.label.clone()),
                _ => continue, // card-only ref — import an sk-* key to make it signable
            },
            WalletPayload::PgpKey(_)
            | WalletPayload::AuthorityKey(_)
            | WalletPayload::DeviceId(_)
            | WalletPayload::CertifiedDeviceId(_)
            | WalletPayload::KeyOrder(_) => continue,
        };

        let fingerprint = ssh_key::PublicKey::from_bytes(&pub_wire)
            .map(|pk| pk.fingerprint(Default::default()).to_string())
            .unwrap_or_default();

        keys.push(p43::protocol::SshKeyInfo {
            public_key: pub_wire,
            fingerprint,
            comment,
        });
    }
    Ok(keys)
}

/// Returns `true` when `fingerprint` belongs to a hardware `yubikey-fido`
/// credential, so the UI can show a "Touch the YubiKey" prompt.
#[frb]
pub fn wallet_sign_needs_touch(fingerprint: String, master_hex: String) -> bool {
    use p43::wallet::WalletPayload;

    let Ok(wallet) = open_wallet() else {
        return false;
    };
    let Ok(root_key) = master_key(&master_hex) else {
        return false;
    };
    let Ok(entries) = wallet.list_with_ids(&root_key) else {
        return false;
    };
    for (cn, _) in entries {
        if cn.kind != "yubikey-fido" {
            continue;
        }
        let Ok(Some(WalletPayload::YubikeyFido(r))) =
            wallet.get(&cn.fingerprint, &cn.kind, &root_key)
        else {
            continue;
        };
        if let Some(pk) = &r.public_key {
            if let Ok(k) = ssh_key::PublicKey::from_bytes(pk) {
                if k.fingerprint(Default::default()).to_string() == fingerprint {
                    return true;
                }
            }
        }
    }
    false
}

/// Card AID for a hardware FIDO credential identified by SSH fingerprint.
///
/// Used to show which YubiKey is being asked for in the native touch prompt.
#[frb]
pub fn wallet_fido_card_id(fingerprint: String, master_hex: String) -> Option<String> {
    use p43::wallet::WalletPayload;

    let wallet = open_wallet().ok()?;
    let root_key = master_key(&master_hex).ok()?;
    let entries = wallet.list_with_ids(&root_key).ok()?;
    for (cn, _) in entries {
        if cn.kind != "yubikey-fido" {
            continue;
        }
        let Ok(Some(WalletPayload::YubikeyFido(r))) =
            wallet.get(&cn.fingerprint, &cn.kind, &root_key)
        else {
            continue;
        };
        if let Some(pk) = &r.public_key {
            if let Ok(k) = ssh_key::PublicKey::from_bytes(pk) {
                if k.fingerprint(Default::default()).to_string() == fingerprint {
                    return Some(r.card_fingerprint.clone());
                }
            }
        }
    }
    None
}

/// Card AID for a wallet entry (YubiKey GPG or FIDO), if applicable.
#[frb]
pub fn wallet_card_id(master_hex: String, chain_name: String) -> Option<String> {
    use p43::wallet::{ChainName, WalletPayload};

    let cn = ChainName::from_chain_name(&chain_name)?;
    let wallet = open_wallet().ok()?;
    let root_key = master_key(&master_hex).ok()?;
    match wallet.get(&cn.fingerprint, &cn.kind, &root_key).ok()?? {
        WalletPayload::YubikeyGpgRef(r) => Some(r.card_fingerprint.clone()),
        WalletPayload::YubikeyFido(r) => Some(r.card_fingerprint.clone()),
        _ => None,
    }
}

/// Connected FIDO2 HID device paths (macOS). Empty elsewhere.
#[frb]
pub fn fido_device_paths() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        p43::fido2::host::list_fido_device_paths().unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Whether a hardware FIDO assertion is currently waiting for a touch.
#[frb]
pub fn fido_touch_pending() -> bool {
    #[cfg(target_os = "macos")]
    {
        p43::fido2::host::touch_pending()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Recorded FIDO HID path for a hardware FIDO credential (by SSH fingerprint).
#[frb]
pub fn wallet_fido_device_path(fingerprint: String, master_hex: String) -> Option<String> {
    use p43::wallet::WalletPayload;

    let wallet = open_wallet().ok()?;
    let root_key = master_key(&master_hex).ok()?;
    let entries = wallet.list_with_ids(&root_key).ok()?;
    for (cn, _) in entries {
        if cn.kind != "yubikey-fido" {
            continue;
        }
        let Ok(Some(WalletPayload::YubikeyFido(r))) =
            wallet.get(&cn.fingerprint, &cn.kind, &root_key)
        else {
            continue;
        };
        if let Some(pk) = &r.public_key {
            if let Ok(k) = ssh_key::PublicKey::from_bytes(pk) {
                if k.fingerprint(Default::default()).to_string() == fingerprint {
                    return r.fido_path.clone();
                }
            }
        }
    }
    None
}

/// Approve an `ssh.sign_request` using wallet credentials.
///
/// - `SshKey`    : in-memory sign, no dialog needed (private bytes already
///   decrypted by the wallet AES-GCM layer).
/// - `YubikeyGpgRef`: opens the card, verifies the stored PIN, signs via the AUTH
///   slot — no PIN dialog needed.
#[frb]
pub async fn mx_respond_sign_wallet(
    room_id: String,
    request_id: String,
    master_hex: String,
) -> anyhow::Result<()> {
    use p43::wallet::{KeyCredential, KeySlot, WalletPayload};

    // One wallet/HID sign at a time; see `wallet_sign_lock`.
    let _sign_guard = wallet_sign_lock().lock().await;

    let pending = pending_signs()
        .lock()
        .map_err(|e| anyhow::anyhow!("pending-sign lock: {e}"))?
        .remove(&request_id)
        .ok_or_else(|| anyhow::anyhow!("unknown request_id {request_id}"))?;

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let target_fp = pending.fingerprint.clone();
    let mut sig: Option<Vec<u8>> = None;

    'outer: for (cn, _chain_id) in wallet.list_with_ids(&root_key)? {
        let payload = match wallet.get(&cn.fingerprint, &cn.kind, &root_key)? {
            Some(p) => p,
            None => continue,
        };
        if !payload.is_enabled() {
            continue;
        }

        match &payload {
            WalletPayload::SshKey(k) => {
                if let Ok(raw) = k.pubkey_bytes(KeySlot::Auth) {
                    if let Ok(pk) = ssh_key::PublicKey::from_bytes(&raw) {
                        if pk.fingerprint(Default::default()).to_string() == target_fp {
                            sig = Some(k.sign_with_flags(&pending.data, pending.flags)?);

                            // Extract and cache the key material so subsequent waiters can run *_cached
                            if let Ok(sk) = ssh_key::PrivateKey::from_openssh(&k.private_key) {
                                match sk.key_data() {
                                    ssh_key::private::KeypairData::Ed25519(kp) => {
                                        if let Ok(mut cache) = signing_key_cache().lock() {
                                            cache
                                                .insert(target_fp.clone(), Box::new(kp.to_bytes()));
                                        }
                                    }
                                    _ => {}
                                }
                            }

                            break 'outer;
                        }
                    }
                }
            }
            WalletPayload::YubikeyGpgRef(r) => {
                #[cfg(not(any(target_os = "ios", target_os = "android")))]
                {
                    if let Ok(raw) = r.pubkey_bytes(KeySlot::Auth) {
                        if let Ok(pk) = ssh_key::PublicKey::from_bytes(&raw) {
                            if pk.fingerprint(Default::default()).to_string() == target_fp {
                                sig = Some(r.sign_with_flags(&pending.data, pending.flags)?);

                                // Cache the PIN keyed by each card AID associated with this fingerprint.
                                let store_dir = default_store_dir();
                                if let Some(meta) =
                                    p43::ssh_agent::get_ssh_key_meta(&store_dir, &target_fp)
                                {
                                    if let Ok(mut cache) = credential_cache().lock() {
                                        for ident in &meta.card_idents {
                                            cache.insert(ident.clone(), r.pin.clone());
                                        }
                                    }
                                }

                                break 'outer;
                            }
                        }
                    }
                }
                #[cfg(any(target_os = "ios", target_os = "android"))]
                {
                    if let Some(raw) = &r.auth_pubkey_wire {
                        if let Ok(pk) = ssh_key::PublicKey::from_bytes(raw) {
                            if pk.fingerprint(Default::default()).to_string() == target_fp {
                                use p43::pkcs11::apdu_backend::{
                                    sign_auth_ssh_from_card, ApduCardBackend,
                                };
                                let transmit = match make_nfc_transmit_fn() {
                                    Ok(t) => t,
                                    Err(e) => {
                                        if let Ok(mut map) = pending_signs().lock() {
                                            map.insert(request_id.clone(), pending);
                                        }
                                        return Err(e);
                                    }
                                };
                                let pin = r.pin.clone();
                                let data = pending.data.clone();
                                let flags = pending.flags;
                                let signed = tokio::task::spawn_blocking(move || {
                                    let mut card = ApduCardBackend::open_card(transmit)?;
                                    sign_auth_ssh_from_card(&mut card, &pin, &data, flags)
                                })
                                .await
                                .map_err(|e| anyhow::anyhow!("NFC signing task panicked: {e}"))??;
                                sig = Some(signed);
                                break 'outer;
                            }
                        }
                    }
                }
            }
            WalletPayload::Fido2Key(k) => {
                if let Ok(raw) = k.pubkey_bytes(KeySlot::Auth) {
                    if let Ok(pk) = ssh_key::PublicKey::from_bytes(&raw) {
                        if pk.fingerprint(Default::default()).to_string() == target_fp {
                            sig = Some(k.sign_with_flags(&pending.data, pending.flags)?);
                            break 'outer;
                        }
                    }
                }
            }
            WalletPayload::YubikeyFido(r) => {
                if let (Some(cid), Some(app), Some(pk)) =
                    (&r.credential_id, &r.application, &r.public_key)
                {
                    if let Ok(parsed) = ssh_key::PublicKey::from_bytes(pk) {
                        if parsed.fingerprint(Default::default()).to_string() == target_fp {
                            let application = app.clone();
                            let credential_id = cid.to_vec();
                            let public_key = pk.to_vec();
                            let data = pending.data.clone();
                            let pin = if r.pin.is_empty() {
                                None
                            } else {
                                Some(r.pin.clone())
                            };
                            let device_path = r.fido_path.clone();
                            let wire = tokio::task::spawn_blocking(move || {
                                yubikey_fido_sign(
                                    &application,
                                    &credential_id,
                                    &public_key,
                                    &data,
                                    pin.as_deref(),
                                    device_path.as_deref(),
                                )
                            })
                            .await
                            .map_err(|e| {
                                anyhow::anyhow!("YubiKey FIDO signing task panicked: {e}")
                            })??;
                            sig = Some(wire);
                            break 'outer;
                        }
                    }
                }
            }
            WalletPayload::PgpKey(_)
            | WalletPayload::AuthorityKey(_)
            | WalletPayload::DeviceId(_)
            | WalletPayload::CertifiedDeviceId(_)
            | WalletPayload::KeyOrder(_) => {}
        }
    }

    let sig =
        sig.ok_or_else(|| anyhow::anyhow!("no wallet entry found for fingerprint {target_fp}"))?;

    let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
        request_id,
        signature: sig,
    });
    send_via_bridge(
        &room_id,
        response,
        pending.sender_cert,
        pending.preferred_backend,
    )
    .await
}

// ── Bus registration (authority side) ────────────────────────────────────────

/// A pending device registration request surfaced from the Matrix room.
#[derive(Clone)]
pub struct BusCsrEvent {
    pub request_id: String,
    pub device_label: String,
    pub device_id: String,
    /// Base64-encoded COSE_Sign1 CSR bytes — passed back to mx_respond_csr.
    pub csr_b64: String,
    /// Live device snapshot from the CSR — same key schema as sign-request meta.
    pub meta: std::collections::HashMap<String, String>,
}

/// An incoming encrypted key-transfer package received over the bus.
#[derive(Clone)]
pub struct BusKeyTransferEvent {
    pub transfer_id: String,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub expires_at: u64,
    pub cek_protector: String,
    pub include_authority: bool,
    pub peer_count: u32,
    pub key_labels: Vec<String>,
}

/// Summary of what was installed after accepting a key-transfer package.
#[derive(Clone)]
pub struct KeyTransferInstallResult {
    pub installed_authority: bool,
    pub installed_peers: u32,
    pub installed_keys: u32,
}

fn pending_transfers(
) -> &'static std::sync::Mutex<HashMap<String, p43::protocol::BusKeyTransferPackage>> {
    static CELL: OnceLock<std::sync::Mutex<HashMap<String, p43::protocol::BusKeyTransferPackage>>> =
        OnceLock::new();
    CELL.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Unified app-level event emitted by [`mx_listen_all`].
///
/// The Flutter root shell subscribes once and fans out to per-screen broadcast
/// `StreamController`s:
/// - [`AppMessage::AgentEvent`] → `AgentScreen`
/// - [`AppMessage::BusEvent`]   → `DevicesScreen`
/// - [`AppMessage::KeyTransferEvent`] → `DevicesScreen`
/// - [`AppMessage::SessionLockRequired`] → root shell (switch to Devices tab)
#[derive(Clone)]
pub enum AppMessage {
    /// An SSH-agent protocol event (list-keys or sign request).
    AgentEvent { event: AgentRequest },
    /// A bus device-registration CSR event.
    BusEvent { event: BusCsrEvent },
    /// An incoming key/authority transfer package for this device.
    KeyTransferEvent { event: BusKeyTransferEvent },
    /// A `BusSecure` message arrived but the authority session is locked.
    /// The UI should navigate to Devices → Authority so the user can unlock.
    SessionLockRequired,
}

/// Subscribe to **all** p43 protocol messages in `room_id` with a single
/// Matrix sync loop.
///
/// Replaces the pair `mx_listen_agent` + `mx_listen_bus`.  The Flutter root
/// shell subscribes once here and fans out:
///   [`AppMessage::AgentEvent`] → `AgentScreen`
///   [`AppMessage::BusEvent`]   → `DevicesScreen`
///
/// Internally sets up the two-layer bus bridge:
///   - Raw Matrix messages → **external bus** (broadcast)
///   - Decrypt middleware → **internal bus** (broadcast, plaintext)
///   - Application dispatcher subscribes to internal bus → `AppMessage` stream
///   - **Outbound queue** (mpsc) → encrypt worker → Matrix send
///
/// The `agent_since` pointer (persisted in `matrix-config.json`) is respected
/// and updated on every sync batch so reconnects never replay seen messages.
#[allow(clippy::question_mark)]
#[frb]
pub fn mx_listen_all(room_id: String, sink: StreamSink<AppMessage>) {
    tokio_rt().spawn(async move {
        // ── Since token ───────────────────────────────────────────────────────
        //
        // Each reader (cli, ui) has its own pointer file so they never consume
        // each other's cursor.  Layout:
        //   <store_root>/app-state/<device_id>/ui.json → { "<room_id>": "<token>" }
        let ptr_store: Option<std::sync::Arc<p43::matrix::RoomPointerStore>> = (|| {
            let store_dir = STORE_DIR.get()?;
            let store_root = store_dir.parent()?;
            let cfg = p43::matrix::MatrixConfig::from_store_dir(store_dir);
            let device_id = p43::matrix::device_id_from_config(&cfg.config_path).ok()?;
            Some(std::sync::Arc::new(p43::matrix::RoomPointerStore::new(
                store_root,
                &device_id,
                "ui",
            )))
        })();

        let since: Option<String> = ptr_store
            .as_ref()
            .and_then(|s| s.get(&room_id));

        match &since {
            Some(token) => eprintln!("[p43::bridge] Resuming from pointer: {token}"),
            None => eprintln!("[p43::bridge] No stored pointer — replaying full room history"),
        }

        let matrix_backend = p43::bus::MatrixBackend::new(room_id.clone());

        // Throttle pointer writes to at most once every 60 s to save
        // flash I/O and battery on iOS/Android.
        let pointer_last_write: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let on_pointer = {
            let last_write = std::sync::Arc::clone(&pointer_last_write);
            let room_id_for_ptr = room_id.clone();
            let mb = matrix_backend.clone();
            move |token: String| {
                mb.set_state(p43::bus::BackendState::Connected);
                let Some(ref store) = ptr_store else { return };
                let Ok(mut guard) = last_write.lock() else { return };
                let due = match *guard {
                    None => true,
                    Some(t) => t.elapsed() >= std::time::Duration::from_secs(60),
                };
                if !due { return; }
                if store.set(&room_id_for_ptr, &token).is_ok() {
                    *guard = Some(std::time::Instant::now());
                }
            }
        };

        // ── Bridge channels ───────────────────────────────────────────────────
        let (external_tx, external_rx) = p43::bus::new_external_bus();
        let (internal_tx, _initial_rx) = p43::bus::new_internal_bus();
        let (outbound_tx, outbound_rx) = p43::bus::new_outbound_queue();

        // Store the outbound sender so respond functions can enqueue responses.
        if let Ok(mut guard) = outbound_tx_cell().lock() {
            *guard = Some(outbound_tx);
        }

        // Store the external bus sender so bus_unlock_session can replay
        // messages that arrived while the session was locked.
        if let Ok(mut guard) = external_tx_cell().lock() {
            *guard = Some(external_tx.clone());
        }

        // ── Decrypt middleware: external bus → internal bus ───────────────────
        //
        // Determine the authority's own fingerprint so echoed outbound messages
        // (encrypted to the device, not to us) can be skipped.  Read from the
        // authority pub file; fall back to empty string when not yet initialised.
        let own_auth_fp: String = (|| -> Option<String> {
            let store_dir = STORE_DIR.get()?;
            let bus_dir = p43::bus::bus_dir(store_dir);
            // Only treat authority.pub as "our own" fingerprint when this
            // device actually holds the authority private key; otherwise a
            // registered peer device would drop messages sent by the authority!
            if !p43::bus::authority_enc_path(&bus_dir).exists() {
                return None;
            }
            let authority_pub =
                p43::bus::AuthorityPub::load(&p43::bus::authority_pub_path(&bus_dir)).ok()?;
            Some(hex::encode(&authority_pub.fingerprint()))
        })()
        .unwrap_or_default();

        let decrypt_handle = {
            let sink_locked = sink.clone();
            p43::bus::spawn_decrypt_middleware(
                move |env| {
                    // 1. If explicitly addressed to one of this instance's own
                    //    registered device keys, always decrypt with that device
                    //    key (even if this instance also holds authority.key.enc,
                    //    e.g. after a previous authority transfer).
                    if let Some(dest) = env.to.as_deref().filter(|s| !s.is_empty()) {
                        let bus_dir = p43::bus::bus_dir(&default_store_dir());
                        if let Some(dev) = p43::bus::list_own_devices(&bus_dir)
                            .unwrap_or_default()
                            .into_iter()
                            .find(|d| d.device_id == dest)
                        {
                            if dev.device_id == env.from {
                                return p43::bus::DecryptResult::Skip;
                            }
                            if let Ok(auth_pub) =
                                p43::bus::AuthorityPub::load(&p43::bus::authority_pub_path(&bus_dir))
                            {
                                if let Ok(auth_sign_pub) = auth_pub.ed25519_pub_array() {
                                    if let Ok((_, _, dk)) =
                                        p43::bus::resolve_device_key(&bus_dir, Some(&dev.label))
                                    {
                                        return match p43::bus::open_protocol_message(
                                            &dk,
                                            &auth_sign_pub,
                                            env,
                                        ) {
                                            Ok((inner, cert)) => p43::bus::DecryptResult::Ok(
                                                inner,
                                                Box::new(cert),
                                            ),
                                            Err(e) => {
                                                eprintln!(
                                                    "[p43::bus::bridge] device {} decrypt failed: {e}",
                                                    dev.device_id
                                                );
                                                p43::bus::DecryptResult::Err(e.to_string())
                                            }
                                        };
                                    }
                                }
                            }
                        }
                    }

                    // 2. Drop our own echoed outbound authority messages.
                    if !own_auth_fp.is_empty() && env.from == own_auth_fp {
                        return p43::bus::DecryptResult::Skip;
                    }
                    let Ok(guard) = authority_session().lock() else {
                        return p43::bus::DecryptResult::Err("mutex poisoned".into());
                    };
                    let Some((ref auth_key, _)) = *guard else {
                        // On non-authority devices, try decrypting with our own
                        // DeviceKey + authority.pub.cbor (e.g. incoming key transfers).
                        let bus_dir = p43::bus::bus_dir(&default_store_dir());
                        if !p43::bus::authority_enc_path(&bus_dir).exists() {
                            if let Ok(auth_pub) =
                                p43::bus::AuthorityPub::load(&p43::bus::authority_pub_path(&bus_dir))
                            {
                                if let Ok(auth_sign_pub) = auth_pub.ed25519_pub_array() {
                                    for dev in p43::bus::list_own_devices(&bus_dir).unwrap_or_default() {
                                        if dev.device_id == env.from {
                                            return p43::bus::DecryptResult::Skip;
                                        }
                                        if let Some(dest) = env.to.as_deref().filter(|s| !s.is_empty()) {
                                            if dest != dev.device_id {
                                                continue;
                                            }
                                        }
                                        if let Ok((_, _, dk)) = p43::bus::resolve_device_key(&bus_dir, Some(&dev.label)) {
                                            match p43::bus::open_protocol_message(
                                                &dk,
                                                &auth_sign_pub,
                                                env,
                                            ) {
                                                Ok((inner, cert)) => {
                                                    return p43::bus::DecryptResult::Ok(
                                                        inner,
                                                        Box::new(cert),
                                                    );
                                                }
                                                Err(e) => {
                                                    eprintln!(
                                                        "[p43::bus::bridge] device {} decrypt failed: {e}",
                                                        dev.device_id
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            return p43::bus::DecryptResult::Skip;
                        }
                        eprintln!(
                            "[p43::ui] BusSecure received but the authority session is LOCKED — unlock Devices → Authority"
                        );
                        return p43::bus::DecryptResult::Locked;
                    };
                    let auth_id = hex::encode(auth_key.fingerprint());
                    if env.from == auth_id {
                        return p43::bus::DecryptResult::Skip;
                    }
                    if let Some(dest) = env.to.as_deref().filter(|s| !s.is_empty()) {
                        if dest != auth_id {
                            return p43::bus::DecryptResult::Skip;
                        }
                    }
                    let auth_sign_pub: [u8; 32] = auth_key.sign_pubkey();
                    match p43::bus::open_protocol_message(auth_key, &auth_sign_pub, env) {
                        Ok((inner, cert)) => p43::bus::DecryptResult::Ok(inner, Box::new(cert)),
                        Err(e) => p43::bus::DecryptResult::Err(e.to_string()),
                    }
                },
                move |locked_ext_msg| {
                    eprintln!(
                        "[p43::ui] queued a BusSecure message while locked; it will replay after unlock"
                    );
                    // Buffer the raw BusSecure message (with its event_id) so
                    // it can be replayed through the external bus once unlocked.
                    if let Ok(mut queue) = locked_msg_queue().lock() {
                        queue.push_back(locked_ext_msg);
                    }
                    let _ = sink_locked.add(AppMessage::SessionLockRequired);
                },
                external_rx,
                internal_tx.clone(),
            )
        };

        // ── Transaction Redaction ─────────────────────────────────────────────
        let (redact_tx, _redact_handle) = p43::matrix::global::spawn_redact_worker();
        let req_event_map = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<String, String>::new()));

        let (req_ev_tx, mut req_ev_rx) = tokio::sync::mpsc::channel::<(String, String)>(256);
        let redact_room_id = room_id.clone();
        {
            let map = std::sync::Arc::clone(&req_event_map);
            let redact_tx_clone = redact_tx.clone();
            tokio::spawn(async move {
                while let Some((req_id, response_ev_id)) = req_ev_rx.recv().await {
                    let request_ev_id = map.lock().ok().and_then(|mut m| m.remove(&req_id));
                    if let Some(req_ev) = request_ev_id {
                        if req_ev.starts_with('$') {
                            let _ = redact_tx_clone.send((redact_room_id.clone(), req_ev)).await;
                        }
                    }
                    if response_ev_id.starts_with('$') {
                        let _ = redact_tx_clone.send((redact_room_id.clone(), response_ev_id)).await;
                    }
                }
            });
        }

        // ── Multi-backend transport router: Local UDS (desktop) + Matrix ──────
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let local_uds_server = {
            let sock_path = p43::bus::local_bus_socket_path(&default_store_dir());
            match p43::bus::LocalUdsServer::start(sock_path.clone(), external_tx.clone()) {
                Ok(srv) => {
                    eprintln!("[p43::bridge] Local UDS server listening on {}", sock_path.display());
                    Some(srv)
                }
                Err(e) => {
                    eprintln!("[p43::bridge] warning: could not start local UDS server: {e}");
                    None
                }
            }
        };

        let mut router = p43::bus::TransportRouter::new(external_tx.clone());

        // 1. Matrix backend (primary):
        router.register_backend(matrix_backend.clone());

        // 2. Local UDS backend (fallback when Matrix is unreachable):
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        if let Some(ref srv) = local_uds_server {
            router.register_backend(std::sync::Arc::clone(srv) as std::sync::Arc<dyn p43::bus::TransportBackend>);
        }

        let router = std::sync::Arc::new(router);
        let _monitor_handle = router.clone().spawn_monitoring();

        // ── Encrypt worker: outbound queue → seal → router send ───────────────
        let encrypt_handle = p43::bus::spawn_encrypt_worker_with_router(
            |msg, recipient| {
                let Ok(guard) = authority_session().lock() else {
                    return None;
                };
                let Some((ref auth_key, ref auth_cert)) = *guard else {
                    return None;
                };
                p43::bus::seal_protocol_message(auth_key, auth_cert, recipient, msg).ok()
            },
            std::sync::Arc::clone(&router),
            outbound_rx,
            Some(req_ev_tx),
        );

        // ── Internal bus dispatcher → AppMessage stream ───────────────────────
        let dispatcher_handle = {
            let sink_dispatch = sink.clone();
            let dispatch_room_id = room_id.clone();
            let mut internal_rx = internal_tx.subscribe();
            let dispatch_req_map = std::sync::Arc::clone(&req_event_map);
            tokio::spawn(async move {
                loop {
                    let inbound = match internal_rx.recv().await {
                        Ok(m) => m,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            eprintln!("[p43::bridge] internal_rx lagged, dropped {n} messages");
                            continue;
                        }
                    };
                    if let Some(req_id) = inbound.message.request_id() {
                        if let Ok(mut map) = dispatch_req_map.lock() {
                            map.insert(req_id.to_string(), inbound.event_id.clone());
                        }
                    }
                    let sender_cert = inbound.sender_cert;
                    let preferred_backend = if inbound.event_id.starts_with("local_uds:") {
                        Some("local_uds".to_string())
                    } else if inbound.event_id.starts_with('$') {
                        Some("matrix".to_string())
                    } else {
                        None
                    };
                    let event = match inbound.message {
                        p43::protocol::Message::SshListKeysRequest(r) => {
                            let now = std::time::Instant::now();
                            eprintln!(
                                "[p43::ui] req   {} at {}",
                                r.request_id,
                                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                            );
                            if let Ok(mut map) = pending_list_keys().lock() {
                                map.insert(
                                    r.request_id.clone(),
                                    PendingListKeys {
                                        sender_cert,
                                        received_at: now,
                                        preferred_backend: preferred_backend.clone(),
                                    },
                                );
                            }
                            Some(AppMessage::AgentEvent {
                                event: AgentRequest::ListKeys {
                                    request_id: r.request_id,
                                },
                            })
                        }
                        p43::protocol::Message::SshSignRequest(r) => {
                            let dev_label = sender_cert
                                .as_ref()
                                .map(|c| c.label.clone())
                                .unwrap_or_default();
                            let dev_id = sender_cert
                                .as_ref()
                                .map(|c| c.device_id.clone())
                                .unwrap_or_default();
                            let now = std::time::Instant::now();
                            eprintln!(
                                "[p43::ui] req   {} at {}",
                                r.request_id,
                                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                            );
                            if let Ok(mut map) = pending_signs().lock() {
                                map.insert(
                                    r.request_id.clone(),
                                    PendingSign {
                                        fingerprint: r.fingerprint.clone(),
                                        data: r.data.clone(),
                                        flags: r.flags,
                                        meta: r.meta.clone(),
                                        sender_cert,
                                        received_at: now,
                                        preferred_backend,
                                    },
                                );
                            }
                            Some(AppMessage::AgentEvent {
                                event: AgentRequest::Sign {
                                    request_id: r.request_id,
                                    fingerprint: r.fingerprint,
                                    description: r.description,
                                    device_label: dev_label,
                                    device_id: dev_id,
                                    meta: r.meta,
                                },
                            })
                        }
                        p43::protocol::Message::Fido2Request(r) => {
                            // Only certified devices may ask for passkey
                            // operations: an unsealed request could come from
                            // anyone in the room or on the local socket.
                            let Some(cert) = sender_cert else {
                                eprintln!(
                                    "[p43::ui] fido  {} dropped: request was not sealed by a certified device",
                                    r.request_id
                                );
                                continue;
                            };
                            let info = describe_fido_request(r.command, &r.params);
                            let now = std::time::Instant::now();
                            let timeout_secs = if r.timeout_secs > 0 {
                                u64::from(r.timeout_secs)
                            } else {
                                FIDO_DEFAULT_TIMEOUT_SECS
                            };
                            eprintln!(
                                "[p43::ui] fido  {} ({}{}) at {}",
                                r.request_id,
                                info.action,
                                if info.silent { ", silent" } else { "" },
                                chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
                            );
                            let dev_label = cert.label.clone();
                            let dev_id = cert.device_id.clone();
                            if let Ok(mut map) = pending_fido().lock() {
                                map.retain(|_, p| p.deadline > now);
                                map.insert(
                                    r.request_id.clone(),
                                    PendingFido {
                                        command: r.command,
                                        params: r.params.clone(),
                                        sender_cert: Some(cert),
                                        received_at: now,
                                        deadline: now
                                            + std::time::Duration::from_secs(timeout_secs),
                                        preferred_backend: preferred_backend.clone(),
                                        room_id: dispatch_room_id.clone(),
                                        action: info.action.clone(),
                                        rp_id: info.rp_id.clone(),
                                        description: info.description.clone(),
                                        silent: info.silent,
                                        uv_requested: info.uv_requested,
                                    },
                                );
                            }
                            Some(AppMessage::AgentEvent {
                                event: AgentRequest::Fido {
                                    request_id: r.request_id,
                                    action: info.action,
                                    rp_id: info.rp_id,
                                    user_name: info.user_name,
                                    description: info.description,
                                    silent: info.silent,
                                    uv_requested: info.uv_requested,
                                    device_label: dev_label,
                                    device_id: dev_id,
                                    meta: r.meta,
                                },
                            })
                        }
                        p43::protocol::Message::BusCsrRequest(r) => {
                            let bus_dir = p43::bus::bus_dir(&default_store_dir());
                            let has_authority =
                                p43::bus::authority_enc_path(&bus_dir).exists()
                                    || p43::bus::authority_cert_path(&bus_dir).exists();
                            let is_own_device = p43::bus::list_own_devices(&bus_dir)
                                .map(|devs| devs.iter().any(|d| d.device_id == r.device_id))
                                .unwrap_or(false);
                            if !has_authority || is_own_device {
                                None
                            } else {
                                Some(AppMessage::BusEvent {
                                    event: BusCsrEvent {
                                        request_id: r.request_id,
                                        device_label: r.device_label,
                                        device_id: r.device_id,
                                        csr_b64: r.csr_b64,
                                        meta: r.meta,
                                    },
                                })
                            }
                        }
                        p43::protocol::Message::BusKeyTransferPackage(pkg) => {
                            let transfer_id = pkg.transfer_id.clone();
                            let ev = BusKeyTransferEvent {
                                transfer_id: transfer_id.clone(),
                                sender_device_id: pkg.sender_device_id.clone(),
                                recipient_device_id: pkg.recipient_device_id.clone(),
                                expires_at: pkg.expires_at,
                                cek_protector: pkg.cek_protector.clone(),
                                include_authority: pkg.summary.include_authority,
                                peer_count: pkg.summary.peer_count as u32,
                                key_labels: pkg.summary.key_labels.clone(),
                            };
                            if let Ok(mut map) = pending_transfers().lock() {
                                let now = p43::bus::unix_now().unwrap_or(0) as u64;
                                map.retain(|_, p| now <= p.expires_at);
                                map.insert(transfer_id, pkg);
                            }
                            Some(AppMessage::KeyTransferEvent { event: ev })
                        }
                        _ => None,
                    };
                    if let Some(m) = event {
                        let _ = sink_dispatch.add(m);
                    }
                }
            })
        };

        // ── Raw Matrix listener → external bus ────────────────────────────────
        //
        // A fresh stop-signal is installed on every invocation so that
        // `mx_force_reconnect` (called from Dart's `resumed` lifecycle handler)
        // can break this specific listener without affecting a future one.
        let stop = std::sync::Arc::new(tokio::sync::Notify::new());
        if let Ok(mut guard) = listener_stop_cell().lock() {
            *guard = std::sync::Arc::clone(&stop);
        }
        let stop_rx = std::sync::Arc::clone(&stop);

        // Age filter: ignore messages older than messageMaxAgeHours.
        let max_age_hours = MESSAGE_MAX_AGE_HOURS.load(Ordering::Relaxed);
        let cutoff_ms: u64 = {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            now_ms.saturating_sub(max_age_hours * 3_600_000)
        };
        eprintln!("[p43::bridge] message age filter: ignore messages older than {max_age_hours} h");

        tokio::select! {
            _ = stop_rx.notified() => {
                eprintln!("[p43::bridge] Reconnect requested — stopping listener for catch-up");
            }
            result = p43::matrix::global::listen_room(
                &room_id,
                since.as_deref(),
                on_pointer,
                move |_sender, body, ts_ms, event_id| {
                    if ts_ms < cutoff_ms {
                        eprintln!("[p43::bridge] skipping message older than {max_age_hours} h (ts={ts_ms})");
                        return;
                    }
                    if let Ok(msg) = p43::protocol::Message::from_json(&body) {
                        let _ = external_tx
                            .send(p43::bus::ExternalBusMessage { message: msg, event_id });
                    }
                },
            ) => {
                matrix_backend.set_state(p43::bus::BackendState::Disconnected);
                if let Err(e) = result {
                    eprintln!("[p43::bridge] listen_room for {room_id} exited with error: {e:?}");
                }
            }
        }

        // ── Teardown ──────────────────────────────────────────────────────────
        // The sync loop exited (timeout, network drop, or server close).
        // Abort all bus tasks immediately so their sink clones are dropped,
        // which closes the FRB stream and fires onDone in Dart, triggering
        // _scheduleReconnect after 5 s.
        //
        // Also clear the shared cell senders: external_tx_cell() held a clone
        // of external_tx that would otherwise keep the decrypt middleware's
        // external_rx alive even after the event handler was deregistered in
        // room::listen (Fix 1), preventing the bus pipeline from draining.
        decrypt_handle.abort();
        encrypt_handle.abort();
        dispatcher_handle.abort();
        if let Ok(mut guard) = external_tx_cell().lock() {
            *guard = None;
        }
        if let Ok(mut guard) = outbound_tx_cell().lock() {
            *guard = None;
        }
    });
}

/// Approve a device registration: verify the CSR, sign a cert with the
/// Approve a device CSR using the authority key already in `authority_session`.
///
/// Called when the wallet is unlocked — no credential prompt needed because
/// `wallet_unlock_session` already seated the authority key in memory.
#[frb]
pub async fn mx_respond_csr_from_session(
    room_id: String,
    request_id: String,
    csr_b64: String,
    ttl_secs: Option<i64>,
) -> anyhow::Result<()> {
    use base64::Engine as _;
    use p43::bus::{self, DeviceCert, DeviceCsr};

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let csr_bytes = base64::engine::general_purpose::STANDARD
        .decode(&csr_b64)
        .context("decode CSR base64")?;
    let csr_payload = DeviceCsr::verify(&csr_bytes)?;

    // Use the authority key already in the session (set by wallet_unlock_session).
    let (authority_key, _) = authority_session()
        .lock()
        .map_err(|e| anyhow::anyhow!("authority session lock: {e}"))?
        .as_ref()
        .map(|(k, c)| (k.clone_key(), c.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("authority session not unlocked — unlock the wallet first")
        })?;

    let cert = DeviceCert::issue(&csr_payload, &authority_key, ttl_secs)?;
    let authority_pub = authority_key.authority_pub();
    let authority_pub_cbor = authority_pub.to_cbor_bytes()?;

    let msg = p43::protocol::Message::BusCertResponse(p43::protocol::BusCertResponse {
        request_id,
        device_id: cert.payload.device_id.clone(),
        cert_b64: base64::engine::general_purpose::STANDARD.encode(&cert.cose_bytes),
        authority_pub_b64: base64::engine::general_purpose::STANDARD.encode(&authority_pub_cbor),
    });
    p43::matrix::global::send_message(&room_id, &msg.to_json()?).await?;

    authority_pub.save(&bus::authority_pub_path(&bus_dir))?;
    let peer_path = bus::peer_cert_path(&bus_dir, &cert.payload.device_id);
    cert.save(&peer_path)?;

    Ok(())
}

/// authority key, and send `bus.cert_response` back into the room.
///
/// The authority key is unlocked using the card PIN (YubiKey) or passphrase
/// (soft key), following the same priority as other operations:
///   card=true  → PIN  (YK_PIN env or prompt)
///   card=false → passphrase (YK_PASSPHRASE env or prompt)
#[allow(clippy::too_many_arguments)]
#[frb]
pub async fn mx_respond_csr(
    room_id: String,
    request_id: String,
    csr_b64: String,
    ttl_secs: Option<i64>,
    use_card: bool,
    // Keystore fingerprint — resolves card AID (card) or key file (soft key).
    fingerprint: Option<String>,
    pin: Option<String>,
    passphrase: Option<String>,
) -> anyhow::Result<()> {
    use base64::Engine as _;
    use p43::bus::{self, DeviceCert, DeviceCsr};

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    // Decode and verify the CSR self-signature.
    let csr_bytes = base64::engine::general_purpose::STANDARD
        .decode(&csr_b64)
        .context("decode CSR base64")?;
    let csr_payload = DeviceCsr::verify(&csr_bytes)?;

    // Unlock the authority key via the shared helper (resolves card AID /
    // key file path from the keystore by fingerprint — no env vars needed).
    let enc_path = bus::authority_enc_path(&bus_dir);
    let encrypted =
        std::fs::read(&enc_path).context("read authority.key.enc — run `p43 bus init` first")?;

    let authority_key = unlock_authority(
        &encrypted,
        use_card,
        fingerprint.as_deref(),
        pin.as_deref(),
        passphrase.as_deref(),
    )?;

    // Issue cert.
    let cert = DeviceCert::issue(&csr_payload, &authority_key, ttl_secs)?;

    // Derive the authority public bundle from the key we just unlocked —
    // this guarantees the pub bundle is always consistent with the signing key,
    // even if authority.pub.cbor on disk is stale (e.g. after bus init --force).
    let authority_pub = authority_key.authority_pub();
    let authority_pub_cbor = authority_pub
        .to_cbor_bytes()
        .context("CBOR encode AuthorityPub for response")?;

    // Send response.
    let msg = p43::protocol::Message::BusCertResponse(p43::protocol::BusCertResponse {
        request_id,
        device_id: cert.payload.device_id.clone(),
        cert_b64: base64::engine::general_purpose::STANDARD.encode(&cert.cose_bytes),
        authority_pub_b64: base64::engine::general_purpose::STANDARD.encode(&authority_pub_cbor),
    });
    p43::matrix::global::send_message(&room_id, &msg.to_json()?).await?;

    // Re-sync authority.pub.cbor on disk — if it was stale (e.g. from a previous
    // bus init --force), this brings it back in line with authority.key.enc.
    authority_pub.save(&bus::authority_pub_path(&bus_dir))?;

    // Also store the cert in peers/ so the authority can later encrypt to this device.
    let peer_path = bus::peer_cert_path(&bus_dir, &cert.payload.device_id);
    cert.save(&peer_path)?;

    Ok(())
}

/// Return the authority's public key bundle as a base64-encoded CBOR blob.
///
/// The returned string is suitable for embedding in a QR code and scanning
/// on a desktop device to bootstrap bus trust.  The format is:
///   `p43:bus:authority:<base64(CBOR AuthorityPub)>`
#[frb]
pub fn bus_authority_pub_qr_data() -> anyhow::Result<String> {
    use p43::bus::{self, AuthorityPub};
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    let authority_pub = AuthorityPub::load(&bus::authority_pub_path(&bus_dir))
        .context("authority not initialised — run `p43 bus init` first")?;
    let cbor = authority_pub.to_cbor_bytes()?;
    Ok(format!(
        "p43:bus:authority:{}",
        base64::engine::general_purpose::STANDARD.encode(&cbor)
    ))
}

/// Returns `true` when the bus authority has been initialised
/// (`authority.key.enc` exists in the bus directory).
#[frb]
pub fn bus_has_authority() -> bool {
    let store_dir = default_store_dir();
    let bus_dir = p43::bus::bus_dir(&store_dir);
    p43::bus::authority_enc_path(&bus_dir).exists()
}

/// Initialise the bus authority, sealing the encrypted key blob to **all**
/// currently-imported OpenPGP keys (card keys and soft keys alike).
///
/// This is a public-key-only operation — no passphrase or PIN is required.
// ── Wallet-gated authority ────────────────────────────────────────────────────

/// Generate a new bus authority keypair and store it in the wallet.
///
/// Replaces `bus_init_authority` — no key-store recipients, no OpenPGP
/// encryption.  The gate-key AES-GCM is the sole protection layer.
///
/// Also writes `authority.pub.cbor` + `authority.cert.cbor` to disk so
/// running bus operations can still find them.
///
/// Returns the authority-pub CBOR as a hex string (used for the QR code).
#[frb]
pub fn wallet_init_authority(master_hex: String) -> anyhow::Result<String> {
    use p43::bus::{self, authority::AuthorityKey, CsrPayload, DeviceCert};
    use p43::sync_store::KeyRef;
    use p43::wallet::{AuthorityKeyPayload, WalletPayload};
    use serde_bytes::ByteBuf;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    // Generate fresh keypair using the lib helper (no external crate imports).
    let authority_key = AuthorityKey::generate();
    let authority_pub = authority_key.authority_pub();

    // Self-issue authority.cert.cbor.
    let csr_payload = CsrPayload {
        version: 1,
        label: "authority".to_string(),
        sign_pubkey: authority_pub.ed25519_pub.clone(),
        ecdh_pubkey: authority_pub.x25519_pub.clone(),
        nonce: vec![0u8; 16],
        timestamp: p43::bus::unix_now()?,
        meta: std::collections::HashMap::new(),
    };
    let cert = DeviceCert::issue(&csr_payload, &authority_key, None)?;

    // Persist public material to disk.
    authority_pub.save(&bus::authority_pub_path(&bus_dir))?;
    cert.save(&bus::authority_cert_path(&bus_dir))?;

    // Store private scalars in the wallet (encrypted by the gate-key).
    let (ed_scalar, x_scalar) = authority_key.to_scalars();
    let payload = WalletPayload::AuthorityKey(AuthorityKeyPayload {
        version: 1,
        ed25519_scalar: ByteBuf::from(ed_scalar.to_vec()),
        x25519_scalar: ByteBuf::from(x_scalar.to_vec()),
        cert_bytes: ByteBuf::from(cert.cose_bytes.clone()),
    });

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let gate_store = open_gate_key_store()?;
    let ids = gate_store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.put(
        "authority",
        "authority-key",
        &payload,
        &root_key,
        key_ref,
        "ui",
    )?;

    Ok(hex::encode(authority_pub.to_cbor_bytes()?))
}

/// Load the authority keypair from the wallet into the in-memory session.
///
/// Equivalent to `bus_unlock_session` but uses the wallet.
/// Call this whenever the wallet unlocks.
#[frb]
pub fn wallet_unlock_session(master_hex: String) -> anyhow::Result<()> {
    use p43::bus::{self, authority::AuthorityKey};
    use p43::wallet::WalletPayload;

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;

    let payload = wallet
        .get("authority", "authority-key", &root_key)?
        .ok_or_else(|| {
            anyhow::anyhow!("no authority key in wallet — run wallet_init_authority first")
        })?;

    let ak = match payload {
        WalletPayload::AuthorityKey(a) => a,
        _ => anyhow::bail!("unexpected payload kind for authority-key chain"),
    };

    // Reconstruct AuthorityKey using the lib helper.
    let authority_key = AuthorityKey::from_scalars(&ak.ed25519_scalar, &ak.x25519_scalar)?;

    // cert_bytes are raw COSE bytes — write to disk so running ops still see them.
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    authority_key
        .authority_pub()
        .save(&bus::authority_pub_path(&bus_dir))?;
    std::fs::write(bus::authority_cert_path(&bus_dir), &*ak.cert_bytes)?;

    // Seat in the authority session.
    if let Ok(mut guard) = authority_session().lock() {
        *guard = Some((authority_key, ak.cert_bytes.to_vec()));
    }

    // Replay any BusSecure messages buffered while the session was locked.
    let buffered: Vec<p43::bus::ExternalBusMessage> = locked_msg_queue()
        .lock()
        .map(|mut q| q.drain(..).collect())
        .unwrap_or_default();
    if !buffered.is_empty() {
        if let Ok(guard) = external_tx_cell().lock() {
            if let Some(ref tx) = *guard {
                for msg in buffered {
                    let _ = tx.send(msg);
                }
            }
        }
    }

    Ok(())
}

/// Check whether an authority key exists in the wallet.
#[frb]
pub fn wallet_has_authority(master_hex: String) -> anyhow::Result<bool> {
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    Ok(wallet
        .get("authority", "authority-key", &root_key)?
        .is_some())
}

/// Each imported key's `.pub.asc` file is used as a recipient.
///
/// Also writes `authority.pub.cbor` and a self-issued `authority.cert.cbor`.
#[frb]
pub fn bus_init_authority() -> anyhow::Result<()> {
    use p43::bus::{self, CsrPayload, DeviceCert};
    use p43::key_store::store::KeyStore;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let ks = KeyStore::open(&store_dir)?;
    let entries = ks.list()?;
    anyhow::ensure!(
        !entries.is_empty(),
        "no keys imported yet — import at least one key first"
    );

    // Collect all public-key paths (card + soft) as recipients.
    let pub_paths: Vec<std::path::PathBuf> = entries
        .iter()
        .map(|e| ks.pub_file_path(&e.fingerprint))
        .collect();
    let pub_path_refs: Vec<&std::path::Path> = pub_paths.iter().map(|p| p.as_path()).collect();

    let (authority_key, authority_pub, encrypted) =
        p43::bus::authority::generate_and_encrypt(&pub_path_refs)?;

    // Write authority.key.enc.
    let enc_path = bus::authority_enc_path(&bus_dir);
    if let Some(parent) = enc_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&enc_path, &encrypted)
        .with_context(|| format!("write {}", enc_path.display()))?;

    // Write authority.pub.cbor.
    authority_pub.save(&bus::authority_pub_path(&bus_dir))?;

    // Self-issue authority.cert.cbor.
    let authority_pub_key = authority_key.authority_pub();
    let csr_payload = CsrPayload {
        version: 1,
        label: "authority".to_string(),
        sign_pubkey: authority_pub_key.ed25519_pub.clone(),
        ecdh_pubkey: authority_pub_key.x25519_pub.clone(),
        nonce: vec![0u8; 16], // synthetic — no peer verification needed
        timestamp: p43::bus::unix_now()?,
        meta: std::collections::HashMap::new(),
    };
    let cert = DeviceCert::issue(&csr_payload, &authority_key, None)?;
    cert.save(&bus::authority_cert_path(&bus_dir))?;

    Ok(())
}

// ── Authority unlock helper ───────────────────────────────────────────────────

/// Decrypt the existing `authority.key.enc` using either a soft key or a card.
fn unlock_authority(
    encrypted: &[u8],
    use_card: bool,
    unlock_fingerprint: Option<&str>,
    pin: Option<&str>,
    passphrase: Option<&str>,
) -> anyhow::Result<p43::bus::authority::AuthorityKey> {
    use p43::key_store::store::KeyStore;
    let store_dir = default_store_dir();

    if use_card {
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            let card_pin = pin.ok_or_else(|| anyhow::anyhow!("pin required for card unlock"))?;
            let ident: Option<String> = unlock_fingerprint.and_then(|fp| {
                let ks = KeyStore::open(&store_dir).ok()?;
                let entry = ks.list().ok()?.into_iter().find(|e| e.fingerprint == fp)?;
                entry.card_idents.into_iter().next()
            });
            p43::bus::authority::unlock_card(encrypted, card_pin, ident.as_deref())
        }
        #[cfg(any(target_os = "ios", target_os = "android"))]
        anyhow::bail!("card unlock is not supported on this platform")
    } else {
        let fp = unlock_fingerprint
            .ok_or_else(|| anyhow::anyhow!("unlock_fingerprint required for soft-key unlock"))?;
        let phrase =
            passphrase.ok_or_else(|| anyhow::anyhow!("passphrase required for soft-key unlock"))?;
        let ks = KeyStore::open(&store_dir)?;
        let key_file = ks.sec_file_path(fp);
        anyhow::ensure!(
            key_file.exists(),
            "secret key file not found for fingerprint {fp}"
        );
        p43::bus::authority::unlock_soft(encrypted, &key_file, phrase)
    }
}

// ── Key seal status ───────────────────────────────────────────────────────────

/// Sealing status for a single keystore key.
pub struct KeySealStatus {
    pub fingerprint: String,
    pub uid: String,
    pub is_sealed: bool,
    /// `true` → card key (unlock with PIN); `false` → soft key (unlock with passphrase).
    pub has_card: bool,
}

/// Return the sealing status of every keystore key against the current
/// `authority.key.enc`.  Returns an empty list when no authority exists.
#[frb]
pub fn bus_authority_key_seal_status() -> anyhow::Result<Vec<KeySealStatus>> {
    use p43::bus;
    use p43::key_store::store::KeyStore;
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    let enc_path = bus::authority_enc_path(&bus_dir);
    let ks = KeyStore::open(&store_dir)?;
    let statuses = p43::bus::authority::key_seal_status(&enc_path, &ks)?;
    Ok(statuses
        .into_iter()
        .map(|s| KeySealStatus {
            fingerprint: s.fingerprint,
            uid: s.uid,
            is_sealed: s.is_sealed,
            has_card: s.has_card,
        })
        .collect())
}

// ── Reseal ────────────────────────────────────────────────────────────────────

/// Re-seal the authority key to **all** currently-imported keys.
///
/// The caller must supply credentials to unlock the existing authority:
/// - `use_card = true`:  unlock via connected YubiKey using `pin`.
/// - `use_card = false`: unlock via soft key at `unlock_fingerprint` using
///   `passphrase`.
#[frb]
pub fn bus_reseal_authority(
    use_card: bool,
    unlock_fingerprint: Option<String>,
    pin: Option<String>,
    passphrase: Option<String>,
) -> anyhow::Result<()> {
    use p43::bus;
    use p43::key_store::store::KeyStore;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    let enc_path = bus::authority_enc_path(&bus_dir);

    let encrypted = std::fs::read(&enc_path)
        .context("authority not initialised — run bus_init_authority() first")?;

    let authority_key = unlock_authority(
        &encrypted,
        use_card,
        unlock_fingerprint.as_deref(),
        pin.as_deref(),
        passphrase.as_deref(),
    )?;

    let ks = KeyStore::open(&store_dir)?;
    let entries = ks.list()?;
    anyhow::ensure!(
        !entries.is_empty(),
        "no keys in store — cannot reseal to empty recipient set"
    );
    let pub_paths: Vec<std::path::PathBuf> = entries
        .iter()
        .map(|e| ks.pub_file_path(&e.fingerprint))
        .collect();
    let pub_path_refs: Vec<&std::path::Path> = pub_paths.iter().map(|p| p.as_path()).collect();

    let new_encrypted = p43::bus::authority::reseal(&authority_key, &pub_path_refs)?;
    std::fs::write(&enc_path, &new_encrypted)
        .with_context(|| format!("write {}", enc_path.display()))?;

    Ok(())
}

/// Re-seal the authority key to all keys **except** `exclude_fingerprint`.
///
/// Use this when a key has been compromised and must be revoked from authority
/// access.  At least one other sealed key must remain.
///
/// Credentials unlock the existing authority (use a key *other* than the one
/// being excluded).
#[frb]
pub fn bus_reseal_authority_excluding(
    exclude_fingerprint: String,
    use_card: bool,
    unlock_fingerprint: Option<String>,
    pin: Option<String>,
    passphrase: Option<String>,
) -> anyhow::Result<()> {
    use p43::bus;
    use p43::key_store::store::KeyStore;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    let enc_path = bus::authority_enc_path(&bus_dir);

    let encrypted = std::fs::read(&enc_path)
        .context("authority not initialised — run bus_init_authority() first")?;

    let authority_key = unlock_authority(
        &encrypted,
        use_card,
        unlock_fingerprint.as_deref(),
        pin.as_deref(),
        passphrase.as_deref(),
    )?;

    let ks = KeyStore::open(&store_dir)?;
    let entries = ks.list()?;
    let remaining: Vec<_> = entries
        .iter()
        .filter(|e| e.fingerprint != exclude_fingerprint)
        .collect();
    anyhow::ensure!(
        !remaining.is_empty(),
        "cannot remove the last key — at least one recipient is required"
    );
    let pub_paths: Vec<std::path::PathBuf> = remaining
        .iter()
        .map(|e| ks.pub_file_path(&e.fingerprint))
        .collect();
    let pub_path_refs: Vec<&std::path::Path> = pub_paths.iter().map(|p| p.as_path()).collect();

    let new_encrypted = p43::bus::authority::reseal(&authority_key, &pub_path_refs)?;
    std::fs::write(&enc_path, &new_encrypted)
        .with_context(|| format!("write {}", enc_path.display()))?;

    Ok(())
}

/// Exported authority key bundle — encrypted private scalar + public key.
///
/// Both fields are required to fully restore the authority on another device.
pub struct AuthorityKeyExport {
    /// Raw bytes of `authority.key.enc` (OpenPGP-encrypted CBOR blob).
    pub key_enc: Vec<u8>,
    /// Raw bytes of `authority.pub.cbor` (CBOR-encoded [`AuthorityPub`]).
    pub pub_cbor: Vec<u8>,
}

/// Export the authority key bundle so it can be backed up or transferred.
///
/// Returns an error if the authority has not been initialised.
#[frb]
pub fn bus_export_authority() -> anyhow::Result<AuthorityKeyExport> {
    use p43::bus;
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let key_enc = std::fs::read(bus::authority_enc_path(&bus_dir))
        .context("authority.key.enc not found — initialise the authority first")?;
    let pub_cbor = std::fs::read(bus::authority_pub_path(&bus_dir))
        .context("authority.pub.cbor not found — initialise the authority first")?;

    Ok(AuthorityKeyExport { key_enc, pub_cbor })
}

/// Import an authority key bundle (overwriting any existing authority files).
///
/// Use this to restore an authority from a backup or to move it to a new
/// device.  Both `key_enc` and `pub_cbor` must come from a prior
/// [`bus_export_authority`] call.
#[frb]
pub fn bus_import_authority(key_enc: Vec<u8>, pub_cbor: Vec<u8>) -> anyhow::Result<()> {
    use p43::bus;
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    // Validate pub_cbor by round-tripping through AuthorityPub before writing.
    p43::bus::AuthorityPub::from_cbor_bytes(&pub_cbor)
        .context("pub_cbor is not a valid CBOR AuthorityPub")?;

    if let Some(parent) = bus::authority_enc_path(&bus_dir).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(bus::authority_enc_path(&bus_dir), &key_enc)
        .context("write authority.key.enc")?;
    std::fs::write(bus::authority_pub_path(&bus_dir), &pub_cbor)
        .context("write authority.pub.cbor")?;

    Ok(())
}

/// Check whether any currently-imported keystore key can decrypt `key_enc`.
///
/// Returns the UIDs of all matching keys (could be more than one when the
/// blob was sealed to multiple recipients).  Returns an **error** if no
/// keystore key matches — the blob would be unrecoverable on this device.
///
/// Call this before writing the imported bundle to disk so users cannot
/// accidentally import a bundle that none of their keys can open.
#[frb]
pub fn bus_authority_check_importable(key_enc: Vec<u8>) -> anyhow::Result<Vec<String>> {
    use p43::key_store::store::KeyStore;
    let ks = KeyStore::open(&default_store_dir())?;
    p43::bus::authority::check_importable(&key_enc, &ks)
}

/// Return fingerprints of keystore keys whose encryption subkeys are **not**
/// listed as recipients in the current `authority.key.enc`.
///
/// Returns an empty `Vec` when no authority exists yet or all keys are sealed.
/// A non-empty return value means the Reseal tile should show a warning badge.
#[frb]
pub fn bus_authority_keys_not_sealed() -> anyhow::Result<Vec<String>> {
    use p43::bus;
    use p43::key_store::store::KeyStore;
    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);
    let enc_path = bus::authority_enc_path(&bus_dir);
    let ks = KeyStore::open(&store_dir)?;
    let statuses = p43::bus::authority::key_seal_status(&enc_path, &ks)?;
    Ok(statuses
        .into_iter()
        .filter(|s| !s.is_sealed)
        .map(|s| s.fingerprint)
        .collect())
}

// ── Authority session management (FRB) ───────────────────────────────────────

/// Unlock the bus authority session.
///
/// The authority key is decrypted from `authority.key.enc` and held in memory
/// until [`bus_lock_session`] or [`mx_clear_caches`] is called.  While unlocked
/// the app can decrypt incoming `BusSecure` messages and seal outgoing responses.
#[frb]
pub fn bus_unlock_session(
    use_card: bool,
    fingerprint: Option<String>,
    pin: Option<String>,
    passphrase: Option<String>,
) -> anyhow::Result<()> {
    use p43::bus;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let encrypted = std::fs::read(bus::authority_enc_path(&bus_dir))
        .context("authority.key.enc not found — run bus_init_authority first")?;
    let authority_key = unlock_authority(
        &encrypted,
        use_card,
        fingerprint.as_deref(),
        pin.as_deref(),
        passphrase.as_deref(),
    )?;

    // Load authority self-cert bytes so we can sign/seal outgoing responses.
    let cert_bytes = std::fs::read(bus::authority_cert_path(&bus_dir))
        .context("authority.cert.cbor not found — run bus_init_authority first")?;

    if let Ok(mut guard) = authority_session().lock() {
        *guard = Some((authority_key, cert_bytes));
    }

    // Prime the signing-credential caches with the credentials just used so
    // that any replayed sign requests (see below) can be auto-approved without
    // showing a second PIN / passphrase dialog.
    //
    // For card keys: the unlock dialog hands us an OpenPGP hex fingerprint, NOT
    // an SSH SHA-256 fingerprint.  `get_ssh_key_meta` matches by SSH fingerprint
    // and would return None here.  Instead we look up `card_idents` directly from
    // the KeyStore by OpenPGP fingerprint — the AID ident is the same for all
    // three card slots (SIG / AUTH / ENC), so one PIN entry covers all of them.
    let store_dir = default_store_dir();
    if use_card {
        if let (Some(fp), Some(ref pin_val)) = (fingerprint.as_deref(), &pin) {
            if let Ok(ks) = p43::key_store::store::KeyStore::open(&store_dir) {
                if let Ok(entries) = ks.list() {
                    if let Some(entry) = entries.into_iter().find(|e| e.fingerprint == fp) {
                        if let Ok(mut cache) = credential_cache().lock() {
                            for ident in &entry.card_idents {
                                cache.insert(ident.clone(), pin_val.clone());
                            }
                        }
                    }
                }
            }
        }
    } else if let (Some(fp), Some(ref phrase)) = (fingerprint.as_deref(), &passphrase) {
        // Sign requests carry SSH SHA-256 fingerprints; convert so the cache key
        // matches what mx_respond_sign_cached will look up.
        let cache_key =
            p43::ssh_agent::ssh_fp_for_openpgp_fp(&store_dir, fp).unwrap_or_else(|| fp.to_string());
        if let Ok(mut cache) = credential_cache().lock() {
            cache.insert(cache_key, phrase.clone());
        }
    }

    // Replay any BusSecure messages that arrived while the session was locked.
    // We drain the queue first, then inject each message back onto the external
    // bus so the full decrypt → internal-bus → AppMessage pipeline handles them.
    let buffered: Vec<p43::bus::ExternalBusMessage> = locked_msg_queue()
        .lock()
        .map(|mut q| q.drain(..).collect())
        .unwrap_or_default();

    if !buffered.is_empty() {
        if let Ok(guard) = external_tx_cell().lock() {
            if let Some(ref tx) = *guard {
                for ext_msg in buffered {
                    let _ = tx.send(ext_msg);
                }
            }
        }
    }

    Ok(())
}

/// Clear the in-memory authority session key.
///
/// After this call the app can no longer decrypt `BusSecure` messages or seal
/// outgoing responses until [`bus_unlock_session`] is called again.
#[frb]
pub fn bus_lock_session() {
    if let Ok(mut guard) = authority_session().lock() {
        *guard = None;
    }
}

/// Returns `true` if the authority session key is currently unlocked.
#[frb]
pub fn bus_is_session_unlocked() -> bool {
    authority_session()
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false)
}

// ── Outbound helper ───────────────────────────────────────────────────────────

/// Enqueue `msg` on the outbound bus (encrypt worker handles sealing + send).
///
/// When `sender_cert` is `Some`, the message will be sealed to that recipient
/// by the encrypt worker.  When `None`, it is sent as plain JSON.
///
/// Falls back to a direct `send_message` call if the outbound queue has not
/// been set up yet (e.g. during early startup before `mx_listen_all` runs).
async fn send_via_bridge(
    room_id: &str,
    msg: p43::protocol::Message,
    sender_cert: Option<p43::bus::CertPayload>,
    preferred_backend: Option<String>,
) -> anyhow::Result<()> {
    let tx_opt: Option<mpsc::UnboundedSender<p43::bus::OutboundBusMessage>> =
        outbound_tx_cell().lock().ok().and_then(|g| g.clone());

    if let Some(tx) = tx_opt {
        tx.send(p43::bus::OutboundBusMessage {
            message: msg,
            recipient_cert: sender_cert,
            preferred_backend,
        })
        .map_err(|_| anyhow::anyhow!("outbound queue closed"))?;
        return Ok(());
    }

    // Fallback: no bridge yet — inline seal + send.
    let json = if let Some(cert) = sender_cert.as_ref() {
        let sealed_opt = authority_session().lock().ok().and_then(|guard| {
            guard.as_ref().and_then(|(auth_key, auth_cert_bytes)| {
                p43::bus::seal_protocol_message(auth_key, auth_cert_bytes, cert, &msg).ok()
            })
        });
        sealed_opt
            .map(|s| s.to_json())
            .unwrap_or_else(|| msg.to_json())?
    } else {
        msg.to_json()?
    };
    p43::matrix::global::send_message(room_id, &json)
        .await
        .map(|_| ())
}

#[allow(dead_code)]
fn resolve_secret(explicit: Option<String>, env_var: &str, prompt: &str) -> anyhow::Result<String> {
    if let Some(v) = explicit {
        return Ok(v);
    }
    if let Ok(v) = std::env::var(env_var) {
        return Ok(v);
    }
    Ok(rpassword::prompt_password(prompt)?)
}

/// Returns `true` if cached credentials exist for the given SSH fingerprint,
/// meaning `mx_respond_sign_cached` can proceed without a passphrase dialog.
///
/// Returns `true` when any of:
/// - A passphrase is cached in the credential cache (slow KDF path).
/// - A decrypted Ed25519 keypair is cached (fast, microseconds).
/// - A decrypted RSA key is cached (fast, zero KDF).
///
/// Dart uses this to decide whether to auto-approve or show the dialog.
/// When biometric approval is added, this is also the gate for whether
/// biometric confirmation suffices or the user must type their passphrase.
#[frb]
pub fn has_cached_passphrase(fingerprint: String) -> bool {
    // peek: check existence without resetting the expiry timer.
    let has_credential = credential_cache()
        .lock()
        .map(|mut c| c.peek(&fingerprint))
        .unwrap_or(false);
    let has_key = signing_key_cache()
        .lock()
        .map(|m| m.contains_key(&fingerprint))
        .unwrap_or(false);
    let has_rsa_key = p43::ssh_agent::has_cached_rsa_key(&fingerprint);
    has_credential || has_key || has_rsa_key
}

/// Prime the credential cache for a given key fingerprint.
///
/// `bus_unlock_session` already calls this internally; use this function when
/// you need to prime the cache from a path that bypasses `bus_unlock_session`.
#[frb]
pub fn mx_prime_passphrase_cache(fingerprint: String, passphrase: String) {
    if let Ok(mut cache) = credential_cache().lock() {
        cache.insert(fingerprint, passphrase);
    }
}

/// Enable or disable the in-memory signing-key cache.
///
/// When `enabled`:
/// - `mx_respond_sign` extracts and caches the decrypted Ed25519 keypair bytes
///   so subsequent `mx_respond_sign_cached` calls skip the KDF entirely.
///
/// When `disabled`:
/// - The signing-key cache is cleared immediately.
/// - `mx_respond_sign_cached` falls back to the passphrase cache + KDF.
///
/// Call at startup with the persisted setting value, and again whenever the
/// user toggles the setting.
#[frb]
pub fn mx_set_cache_key_enabled(enabled: bool) {
    KEY_CACHE_ENABLED.store(enabled, Ordering::Relaxed);
    if !enabled {
        if let Ok(mut cache) = signing_key_cache().lock() {
            cache.clear();
        }
    }
}

/// Set the maximum age of Matrix messages the UI will process.
///
/// Messages with `origin_server_ts` older than `hours` before *now* are
/// silently dropped before they reach the bus pipeline.
/// Default is 8 h.  Pass 0 to disable the filter (accept all messages).
///
/// Call at startup with the persisted setting value, and again whenever the
/// user changes it in Settings.
#[frb]
pub fn mx_set_message_max_age_hours(hours: u64) {
    MESSAGE_MAX_AGE_HOURS.store(hours, Ordering::Relaxed);
}

/// Purge all events in the room older than `older_than_hours`.
#[frb]
pub async fn mx_purge_room_history(
    room_id: String,
    older_than_hours: u64,
) -> anyhow::Result<usize> {
    let client = p43::matrix::global::take_client()
        .await
        .context("Not logged in to Matrix")?;
    let rid = p43::matrix::resolve_room_id(&client, &room_id)
        .await
        .with_context(|| format!("Invalid room ID: {room_id}"))?;

    let cutoff_ms: u64 = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("System clock is before Unix epoch")?
            .as_millis() as u64;
        now.saturating_sub(older_than_hours * 3_600_000)
    };

    let n = p43::matrix::room::purge_room_history(&client, &rid, cutoff_ms).await?;
    Ok(n)
}

/// Update the credential cache timeout.
///
/// Pass the value of `AgentSettings.cacheTimeoutMinutes * 60` (converted to
/// seconds), or `0` to disable automatic expiry.
///
/// Call at startup and whenever the setting changes.
#[frb]
pub fn credential_cache_set_timeout(timeout_secs: u64) {
    if let Ok(mut cache) = credential_cache().lock() {
        // Saturate at u32::MAX (~136 years) — any realistic timeout fits easily.
        cache.set_timeout(timeout_secs.min(u32::MAX as u64) as u32);
    }
}

/// Lock the session and purge **all** in-memory credentials.
///
/// Clears:
/// - Credential cache (all PINs and passphrases)
/// - Derived signing-key cache (decrypted Ed25519 / RSA keypairs)
/// - Authority session key
///
/// Does **not** affect `KEY_CACHE_ENABLED` — caching resumes on the next
/// successful sign if still enabled.
///
/// Call from the global lock button and on screen-lock / app-background events.
#[frb]
pub fn lock_all() {
    if let Ok(mut cache) = credential_cache().lock() {
        cache.purge();
    }
    if let Ok(mut cache) = signing_key_cache().lock() {
        cache.clear();
    }
    p43::ssh_agent::clear_rsa_key_cache();
    if let Ok(mut session) = authority_session().lock() {
        *session = None;
    }
}

/// Clear all in-memory credential caches.
///
/// Delegates to [`lock_all`].  Kept for backwards compatibility.
#[frb]
pub fn mx_clear_caches() {
    lock_all();
}

/// Approve an `ssh.sign_request` using an explicitly supplied passphrase.
///
/// On success:
/// - The passphrase is stored in the in-memory cache (slow fallback path).
/// - If "cache decrypted key" is enabled, the decrypted Ed25519 keypair bytes
///   are also cached so subsequent auto-approve signs skip the KDF entirely.
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(skip(passphrase), fields(request_id, room_id))
)]
pub async fn mx_respond_sign(
    room_id: String,
    request_id: String,
    passphrase: String,
) -> anyhow::Result<()> {
    // Remove from pending map — consume the request exactly once.
    let pending = pending_signs()
        .lock()
        .map_err(|e| anyhow::anyhow!("pending-sign lock poisoned: {e}"))?
        .remove(&request_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown or already-handled request_id {request_id}"))?;
    eprintln!(
        "[p43::ui] res   {} at {}  (+{} ms)",
        request_id,
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
        pending.received_at.elapsed().as_millis(),
    );

    let store_dir = default_store_dir();

    let sig = if KEY_CACHE_ENABLED.load(Ordering::Relaxed) {
        // Extract and cache the keypair bytes while we're decrypting anyway.
        // RSA keys return None (too large for the 64-byte slot); they fall
        // back to the passphrase cache for subsequent auto-approvals.
        let (sig, keypair_bytes) = p43::ssh_agent::sign_with_soft_key_and_extract(
            &store_dir,
            &pending.fingerprint,
            &passphrase,
            &pending.data,
        )?;
        if let (Ok(mut cache), Some(bytes)) = (signing_key_cache().lock(), keypair_bytes) {
            cache.insert(pending.fingerprint.clone(), Box::new(bytes));
        }
        sig
    } else {
        p43::ssh_agent::sign_with_soft_key(
            &store_dir,
            &pending.fingerprint,
            &passphrase,
            &pending.data,
        )?
    };

    // Cache the passphrase so subsequent signs can be auto-approved.
    if let Ok(mut cache) = credential_cache().lock() {
        cache.insert(pending.fingerprint, passphrase);
    }

    let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
        request_id,
        signature: sig,
    });
    send_via_bridge(
        &room_id,
        response,
        pending.sender_cert,
        pending.preferred_backend,
    )
    .await
}

/// Approve (or deny) a relayed FIDO2/WebAuthn request from the desktop's
/// virtual authenticator.
///
/// This is the "touch": the CTAP2 operation only runs after `approved` is
/// true. Denying returns CTAP2_ERR_OPERATION_DENIED (0x27) to the browser.
///
/// `master_hex` (the unlocked wallet key) is required when approving: it
/// unseals the passkey store. `user_verified` must be true only if the user
/// was verified (Touch ID / passphrase) for *this* request; it decides the UV
/// flag. For silent (`up=false`) requests `approved` just means "answer".
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(skip(master_hex), fields(request_id, room_id))
)]
pub async fn mx_respond_fido(
    room_id: String,
    request_id: String,
    approved: bool,
    master_hex: Option<String>,
    user_verified: bool,
    backend_kind: Option<String>,
    backend_fingerprint: Option<String>,
) -> anyhow::Result<()> {
    use p43::fido2::ctap::status;

    let pending = pending_fido()
        .lock()
        .map_err(|e| anyhow::anyhow!("pending-fido lock poisoned: {e}"))?
        .remove(&request_id)
        .ok_or_else(|| {
            anyhow::anyhow!("Unknown or already-handled fido request_id {request_id}")
        })?;
    eprintln!(
        "[p43::ui] fido-res {} approved={} uv={} (+{} ms)",
        request_id,
        approved,
        user_verified,
        pending.received_at.elapsed().as_millis(),
    );
    // The agent has already answered the browser with a timeout; running the
    // operation now would create a passkey nobody receives.
    anyhow::ensure!(
        std::time::Instant::now() < pending.deadline,
        "passkey request {request_id} expired before it was answered"
    );

    let (status, data) = if approved {
        let master_hex = master_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("wallet is locked: cannot use passkeys"))?;
        let root_key = zeroize::Zeroizing::new(master_key(master_hex)?);

        // A `yubikey-fido` ref answers with the real key; otherwise the
        // software (wallet-sealed) store answers.
        #[cfg(target_os = "macos")]
        let hardware: Option<(Option<String>, Option<String>)> =
            if backend_kind.as_deref() == Some("yubikey-fido") {
                let fp = backend_fingerprint
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("yubikey-fido backend requires fingerprint"))?;
                let wallet = open_wallet()?;
                match wallet.get(fp, "yubikey-fido", root_key.as_slice())? {
                    Some(p43::wallet::WalletPayload::YubikeyFido(r)) => {
                        let pin = if r.pin.trim().is_empty() {
                            None
                        } else {
                            Some(r.pin.clone())
                        };
                        Some((r.fido_path.clone(), pin))
                    }
                    _ => anyhow::bail!("yubikey-fido entry {fp} not found in wallet"),
                }
            } else {
                None
            };
        #[cfg(not(target_os = "macos"))]
        let hardware: Option<(Option<String>, Option<String>)> = None;

        if let Some((device_path, pin)) = hardware {
            let command = pending.command;
            let params = pending.params.clone();
            let response = tokio::task::spawn_blocking(move || {
                p43::fido2::host::hardware_call(device_path, pin, command, params)
            })
            .await??;
            response
                .split_first()
                .map(|(status, data)| (*status, data.to_vec()))
                .unwrap_or((status::OTHER, Vec::new()))
        } else {
            let key = p43::fido2::credential_store::StoreKey::from_wallet_root(&root_key)?;
            let path = p43::fido2::credential_store::credential_store_path(&default_store_dir());
            let backend = p43::fido2::credential_store::LocalBackend::open(path, key)?
                .with_presence(p43::fido2::credential_store::Presence {
                    user_present: true,
                    user_verified,
                });
            let device = p43::fido2::ctap2::Authenticator::new(backend);
            let mut request = Vec::with_capacity(1 + pending.params.len());
            request.push(pending.command);
            request.extend_from_slice(&pending.params);
            let response = p43::fido2::ctap::dispatch(&device, &request)?;
            response
                .split_first()
                .map(|(status, data)| (*status, data.to_vec()))
                .unwrap_or((status::OTHER, Vec::new()))
        }
    } else {
        (status::OPERATION_DENIED, Vec::new())
    };

    let response = p43::protocol::Message::Fido2Response(p43::protocol::Fido2Response {
        request_id,
        status,
        data,
    });
    send_via_bridge(
        &room_id,
        response,
        pending.sender_cert,
        pending.preferred_backend,
    )
    .await
}

/// Approve an `ssh.sign_request` for a card-backed key using the card's User PIN.
///
/// The card's AUTH slot is used for signing (same slot the SSH agent uses).
/// The User PIN (typically 6+ digits on YubiKey) unlocks the AUTH slot — it
/// is NOT the Admin PIN or the Signing PIN.
///
/// On success the PIN is cached in memory keyed by card AID ident so that
/// `mx_respond_sign_card_cached` can skip the PIN dialog for subsequent requests.
///
/// Not available on Android / iOS (no PC/SC subsystem).
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(skip(pin), fields(request_id, room_id))
)]
pub async fn mx_respond_sign_card(
    room_id: String,
    request_id: String,
    pin: String,
) -> anyhow::Result<()> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let pending = pending_signs()
            .lock()
            .map_err(|e| anyhow::anyhow!("pending-sign lock poisoned: {e}"))?
            .remove(&request_id)
            .ok_or_else(|| anyhow::anyhow!("Unknown or already-handled request_id {request_id}"))?;
        eprintln!(
            "[p43::ui] res   {} at {}  (+{} ms)",
            request_id,
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            pending.received_at.elapsed().as_millis(),
        );

        let store_dir = default_store_dir();

        let sig = p43::ssh_agent::sign_with_card_key(
            &store_dir,
            &pending.fingerprint,
            &pin,
            &pending.data,
            pending.flags,
        )?;

        // Cache the PIN keyed by each card AID associated with this fingerprint.
        if let Some(meta) = p43::ssh_agent::get_ssh_key_meta(&store_dir, &pending.fingerprint) {
            if let Ok(mut cache) = credential_cache().lock() {
                for ident in &meta.card_idents {
                    cache.insert(ident.clone(), pin.clone());
                }
            }
        }

        let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
            request_id,
            signature: sig,
        });
        return send_via_bridge(
            &room_id,
            response,
            pending.sender_cert,
            pending.preferred_backend,
        )
        .await;
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    anyhow::bail!("PC/SC card operations are not supported on this platform")
}

/// Returns `true` if a cached PIN exists for the given card AID ident,
/// meaning `mx_respond_sign_card_cached` can proceed without a PIN dialog.
///
/// `card_ident` is one of the strings from `KeyInfo.cardIdents`.
#[frb]
pub fn has_cached_card_pin(card_ident: String) -> bool {
    // peek: check existence without resetting the expiry timer.
    credential_cache()
        .lock()
        .map(|mut c| c.peek(&card_ident))
        .unwrap_or(false)
}

/// Approve an `ssh.sign_request` for a card-backed key using a cached PIN.
///
/// Returns an error if no PIN is cached for any card associated with this key.
/// This is the auto-approve path after the first successful `mx_respond_sign_card`.
///
/// Not available on Android / iOS (no PC/SC subsystem).
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(fields(request_id, room_id))
)]
pub async fn mx_respond_sign_card_cached(
    room_id: String,
    request_id: String,
) -> anyhow::Result<()> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let store_dir = default_store_dir();

        // Peek at the pending entry (clone fields out) WITHOUT removing it yet.
        // We only remove once we have confirmed the PIN is cached — a cache miss
        // must leave the entry intact so the caller can fall back to PIN entry.
        let (fingerprint, data, flags, sender_cert, received_at, preferred_backend) = {
            let guard = pending_signs()
                .lock()
                .map_err(|e| anyhow::anyhow!("pending-sign lock poisoned: {e}"))?;
            let p = guard.get(&request_id).ok_or_else(|| {
                anyhow::anyhow!("Unknown or already-handled request_id {request_id}")
            })?;
            (
                p.fingerprint.clone(),
                p.data.clone(),
                p.flags,
                p.sender_cert.clone(),
                p.received_at,
                p.preferred_backend.clone(),
            )
        }; // lock released here — entry still present

        // Resolve card idents for this fingerprint, then look up a cached PIN.
        // If the PIN is not cached this returns Err and the entry stays in the map.
        let meta = p43::ssh_agent::get_ssh_key_meta(&store_dir, &fingerprint)
            .ok_or_else(|| anyhow::anyhow!("No key metadata found for fingerprint"))?;

        let pin = {
            let mut cache = credential_cache()
                .lock()
                .map_err(|e| anyhow::anyhow!("credential cache lock poisoned: {e}"))?;
            meta.card_idents
                .iter()
                // get: retrieves credential and resets its expiry timer.
                .find_map(|id| cache.get(id))
                .ok_or_else(|| anyhow::anyhow!("No cached PIN for this card — enter PIN first"))?
        };

        // PIN confirmed cached — now remove the pending entry.
        pending_signs()
            .lock()
            .map_err(|e| anyhow::anyhow!("pending-sign lock poisoned: {e}"))?
            .remove(&request_id);

        eprintln!(
            "[p43::ui] res   {} at {}  (+{} ms)",
            request_id,
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            received_at.elapsed().as_millis(),
        );

        let sig = p43::ssh_agent::sign_with_card_key(&store_dir, &fingerprint, &pin, &data, flags)?;

        let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
            request_id,
            signature: sig,
        });
        return send_via_bridge(&room_id, response, sender_cert, preferred_backend).await;
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    anyhow::bail!("PC/SC card operations are not supported on this platform")
}

/// Return the number of User PIN attempts remaining for a connected YubiKey /
/// OpenPGP card.  No PIN is required — this only reads PW status bytes.
///
/// `card_ident` is one of the strings from `KeyInfo.cardIdents`
/// (e.g. `"0006:17684870"`).  Returns an error if no card with that ident is
/// currently connected or accessible.
///
/// Not available on Android / iOS (no PC/SC subsystem).
#[frb]
pub fn get_card_pin_retries(card_ident: String) -> anyhow::Result<u8> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        return p43::pkcs11::card::card_pin_retries(Some(&card_ident));
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    anyhow::bail!("PC/SC card operations are not supported on this platform")
}

/// Approve an `ssh.sign_request` without a passphrase dialog.
///
/// Fast path: if a decrypted keypair is cached (key-cache enabled and at least
/// one prior `mx_respond_sign` succeeded), signs in microseconds.
///
/// Slow fallback: if only the passphrase is cached, re-runs the KDF (~9 s on
/// a Mac; same cost as a fresh `mx_respond_sign`).
///
/// Returns an error if neither cache has an entry for this key.
///
/// This is also the entry point for biometric-gated approval: once the
/// platform biometric check succeeds, call this directly.
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(fields(request_id, room_id))
)]
pub async fn mx_respond_sign_cached(room_id: String, request_id: String) -> anyhow::Result<()> {
    let pending = pending_signs()
        .lock()
        .map_err(|e| anyhow::anyhow!("pending-sign lock poisoned: {e}"))?
        .remove(&request_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown or already-handled request_id {request_id}"))?;
    eprintln!(
        "[p43::ui] res   {} at {}  (+{} ms)",
        request_id,
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
        pending.received_at.elapsed().as_millis(),
    );

    // ── Fast path 1: cached decrypted RSA key (zero-KDF for RSA keys) ─────────
    if p43::ssh_agent::has_cached_rsa_key(&pending.fingerprint) {
        let sig = p43::ssh_agent::sign_rsa_cached(&pending.fingerprint, &pending.data)?;
        let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
            request_id,
            signature: sig,
        });
        return send_via_bridge(
            &room_id,
            response,
            pending.sender_cert,
            pending.preferred_backend,
        )
        .await;
    }

    // ── Fast path 2: cached decrypted Ed25519 keypair ─────────────────────────
    let cached_keypair: Option<Box<[u8; 64]>> = signing_key_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(&pending.fingerprint).cloned());

    let sig = if let Some(keypair_bytes) = cached_keypair {
        p43::ssh_agent::sign_with_cached_keypair(&keypair_bytes, &pending.data)?
    } else {
        // ── Slow fallback: re-run KDF with cached passphrase ─────────────────
        // get: retrieves the passphrase and resets its expiry timer.
        let passphrase = credential_cache()
            .lock()
            .map_err(|e| anyhow::anyhow!("credential cache lock poisoned: {e}"))?
            .get(&pending.fingerprint)
            .ok_or_else(|| anyhow::anyhow!("No cached passphrase for this key"))?;

        let store_dir = default_store_dir();
        p43::ssh_agent::sign_with_soft_key(
            &store_dir,
            &pending.fingerprint,
            &passphrase,
            &pending.data,
        )?
    };

    let response = p43::protocol::Message::SshSignResponse(p43::protocol::SshSignResponse {
        request_id,
        signature: sig,
    });
    send_via_bridge(
        &room_id,
        response,
        pending.sender_cert,
        pending.preferred_backend,
    )
    .await
}

/// Reject an `ssh.sign_request`: send an error response and discard the request.
#[frb]
#[cfg_attr(
    feature = "telemetry",
    tracing::instrument(fields(request_id, room_id))
)]
pub async fn mx_reject_sign(room_id: String, request_id: String) -> anyhow::Result<()> {
    // Discard from pending map.
    let removed = pending_signs()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&request_id));
    if let Some(ref p) = removed {
        eprintln!(
            "[p43::ui] rej   {} at {}  (+{} ms)",
            request_id,
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            p.received_at.elapsed().as_millis(),
        );
    }

    let preferred_backend = removed.and_then(|p| p.preferred_backend);

    let msg = p43::protocol::Message::Error(p43::protocol::ErrorResponse {
        request_id: Some(request_id),
        message: "User rejected the sign request".into(),
    });

    // Rejection is always plaintext — no recipient cert needed.
    send_via_bridge(&room_id, msg, None, preferred_backend).await
}

// ── Devices ───────────────────────────────────────────────────────────────────

#[frb]
pub async fn mx_list_devices() -> anyhow::Result<Vec<MxDeviceInfo>> {
    Ok(p43::matrix::global::list_devices()
        .await?
        .into_iter()
        .map(|d| MxDeviceInfo {
            device_id: d.device_id,
            display_name: d.display_name,
            is_current: d.is_current,
        })
        .collect())
}

// ── Verification ──────────────────────────────────────────────────────────────

/// Start a SAS device verification flow.  Events are pushed to `sink`:
///   1. `Waiting`          — waiting for a request from another session
///   2. `RequestReceived`  — request accepted, SAS key exchange in progress
///   3. `Emojis { … }`    — show these seven emojis to the user
///   4. `Done`             — emojis matched, device now verified
///   5. `Cancelled { … }` — flow failed or user said no match
///
/// After receiving `Emojis`, call `mx_confirm_verify(true/false)` to proceed.
#[frb]
pub fn mx_start_verify(sink: StreamSink<MxVerifyEvent>) {
    tokio_rt().spawn(async move {
        let _ = sink.add(MxVerifyEvent::Waiting);

        let (confirm_tx, confirm_rx) = tokio::sync::oneshot::channel::<bool>();
        *mx_verify_slot().lock().await = Some(confirm_tx);

        let sync_handle = p43::matrix::global::start_background_sync().await;

        let sink_clone = sink.clone();
        let result = p43::matrix::global::run_verify(
            move |emojis| {
                let _ = sink_clone.add(MxVerifyEvent::RequestReceived);
                let _ = sink_clone.add(MxVerifyEvent::Emojis {
                    emojis: emojis
                        .into_iter()
                        .map(|e| MxEmojiInfo {
                            symbol: e.symbol,
                            description: e.description,
                        })
                        .collect(),
                });
            },
            confirm_rx,
        )
        .await;

        if let Some(h) = sync_handle {
            h.abort();
        }

        match result {
            Ok(()) => {
                let _ = sink.add(MxVerifyEvent::Done);
            }
            Err(e) => {
                let _ = sink.add(MxVerifyEvent::Cancelled {
                    reason: e.to_string(),
                });
            }
        }

        // sink is dropped here — FRB v2 closes the stream automatically.
    });
}

/// Respond to an active verification after seeing the emojis.
/// `confirmed = true` means the emojis match; `false` means mismatch.
#[frb]
pub async fn mx_confirm_verify(confirmed: bool) -> anyhow::Result<()> {
    let mut guard = mx_verify_slot().lock().await;
    let tx = guard
        .take()
        .ok_or_else(|| anyhow::anyhow!("No active verification"))?;
    tx.send(confirmed)
        .map_err(|_| anyhow::anyhow!("Verification already completed"))
}

// ── Bus device list ───────────────────────────────────────────────────────────

/// Summary of a locally-owned device key (own side).
pub struct BusOwnDevice {
    pub label: String,
    pub device_id: String,
    pub has_cert: bool,
    pub has_csr: bool,
    /// Unix timestamp of cert expiry, or `None` if absent / never expires.
    pub cert_exp: Option<i64>,
}

/// Summary of a registered peer device (authority side).
pub struct BusPeer {
    pub device_id: String,
    pub label: String,
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    /// Device snapshot captured at registration time.
    pub meta: std::collections::HashMap<String, String>,
}

/// List all locally-owned device keys under `<store>/bus/devices/`.
#[frb]
pub fn bus_list_own_devices() -> anyhow::Result<Vec<BusOwnDevice>> {
    let bus_dir = p43::bus::bus_dir(&default_store_dir());
    Ok(p43::bus::list_own_devices(&bus_dir)?
        .into_iter()
        .map(|d| BusOwnDevice {
            label: d.label,
            device_id: d.device_id,
            has_cert: d.has_cert,
            has_csr: d.has_csr,
            cert_exp: d.cert_exp,
        })
        .collect())
}

/// Register this device with the authority over Matrix.
///
/// Generates (or loads) a device keypair under `<store>/bus/devices/`, sends a
/// `BusCsrRequest` to `room_id`, and waits for the authority's `BusCertResponse`
/// on the active Matrix listener (`mx_listen_all`).  On approval, verifies and
/// persists the issued `DeviceCert` and `authority.pub`.
#[frb]
pub async fn bus_register_device(
    room_id: String,
    label: Option<String>,
) -> anyhow::Result<BusOwnDevice> {
    use anyhow::Context as _;
    use base64::Engine as _;
    use p43::bus::{self, AuthorityPub, DeviceCsr};
    use p43::protocol::{BusCsrRequest, Message};

    let mut rx = external_tx_cell()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|tx| tx.subscribe()))
        .context("Matrix listener is not running — select a room in the Agent tab first.")?;

    let bus_dir = bus::bus_dir(&default_store_dir());
    std::fs::create_dir_all(&bus_dir)?;

    let clean_label = label.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (dev_label, key) = bus::load_or_generate_device_key(&bus_dir, clean_label)?;
    let cert_path = bus::device_cert_path(&bus_dir, &dev_label);

    let csr = DeviceCsr::generate(&key)?;
    let request_id = uuid::Uuid::new_v4().to_string();

    let msg = Message::BusCsrRequest(BusCsrRequest {
        request_id: request_id.clone(),
        device_label: dev_label.clone(),
        device_id: key.device_id(),
        csr_b64: base64::engine::general_purpose::STANDARD.encode(&csr.cose_bytes),
        meta: csr.payload.meta.clone(),
    });
    p43::matrix::global::send_message(&room_id, &msg.to_json()?)
        .await
        .context("Failed to send CSR request to Matrix room")?;

    let cert_resp = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            match rx.recv().await {
                Ok(ext) => match ext.message {
                    Message::BusCertResponse(r) if r.request_id == request_id => return Ok(r),
                    Message::Error(e) if e.request_id.as_deref() == Some(request_id.as_str()) => {
                        anyhow::bail!("Registration rejected: {}", e.message);
                    }
                    _ => {}
                },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    anyhow::bail!("Matrix listener stopped while waiting for approval");
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Timed out waiting for authority approval (120 s)"))??;

    let cert_bytes = base64::engine::general_purpose::STANDARD
        .decode(&cert_resp.cert_b64)
        .context("decode cert base64")?;
    let authority_pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(&cert_resp.authority_pub_b64)
        .context("decode authority_pub base64")?;

    let authority_pub = AuthorityPub::from_cbor_bytes(&authority_pub_bytes)
        .context("decode CBOR AuthorityPub from BusCertResponse")?;
    let authority_sign_pub = authority_pub.ed25519_pub_array()?;
    let cert_payload = bus::DeviceCert::verify(&cert_bytes, &authority_sign_pub)?;

    std::fs::write(&cert_path, &cert_bytes)
        .with_context(|| format!("write cert to {}", cert_path.display()))?;
    let auth_pub_path = bus::authority_pub_path(&bus_dir);
    authority_pub
        .save(&auth_pub_path)
        .with_context(|| format!("write authority pubkey to {}", auth_pub_path.display()))?;

    Ok(BusOwnDevice {
        label: cert_payload.label,
        device_id: cert_payload.device_id,
        has_cert: true,
        has_csr: false,
        cert_exp: cert_payload.exp,
    })
}

/// Result returned to the UI after sending a key-transfer package over the bus.
pub struct KeyTransferSendResult {
    pub transfer_id: String,
    pub expires_at: u64,
    /// One-time base64 transfer key for QR / Clipboard delivery (`None` when
    /// `cek_mode == "openpgp"` only).
    pub transfer_key_b64: Option<String>,
}

/// Build and send an encrypted key-transfer package to a registered peer device
/// over the bus.
///
/// `cek_mode` must be one of:
/// - `"qr_once"` — one-time random CEK returned via `transfer_key_b64` (QR / Clipboard)
/// - `"openpgp"` — CEK encrypted to `cek_key_fingerprint` (YubiKey or software key)
/// - `"qr_and_openpgp"` — 2-factor: QR / Clipboard + OpenPGP key
fn collect_wallet_transfer_items(
    wallet_master_hex: Option<&str>,
    wallet_chain_specs: &[String],
) -> anyhow::Result<Vec<p43::bus::WalletTransferItem>> {
    use anyhow::Context as _;
    use base64::Engine as _;

    if wallet_chain_specs.is_empty() {
        return Ok(Vec::new());
    }
    let master_hex = wallet_master_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Unlock your wallet first to export wallet keys")?;
    let root_key =
        zeroize::Zeroizing::new(hex::decode(master_hex).context("Invalid wallet master key hex")?);
    let wallet = open_wallet()?;
    let labeled = wallet.list_with_labels(&root_key).unwrap_or_default();

    let mut out = Vec::with_capacity(wallet_chain_specs.len());
    for spec in wallet_chain_specs {
        let Some((fp, kind)) = spec.split_once('|') else {
            anyhow::bail!("Invalid wallet chain spec: {spec}");
        };
        let payload = wallet
            .get(fp, kind, &root_key)?
            .with_context(|| format!("Wallet entry {fp}/{kind} not found"))?;
        let cbor = payload.to_cbor()?;
        let label = labeled
            .iter()
            .find(|(cn, _, _)| cn.fingerprint == fp && cn.kind == kind)
            .map(|(_, _, lbl)| lbl.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fp.to_string());
        out.push(p43::bus::WalletTransferItem {
            fingerprint: fp.to_string(),
            kind: kind.to_string(),
            label,
            payload_cbor_b64: base64::engine::general_purpose::STANDARD.encode(cbor),
        });
    }
    Ok(out)
}

fn install_wallet_transfer_items(
    wallet_master_hex: Option<&str>,
    items: &[p43::bus::WalletTransferItem],
) -> anyhow::Result<u32> {
    use anyhow::Context as _;
    use base64::Engine as _;
    use p43::sync_store::KeyRef;
    use p43::wallet::WalletPayload;
    use serde_bytes::ByteBuf;

    if items.is_empty() {
        return Ok(0);
    }
    let master_hex = wallet_master_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Unlock your local wallet first to install wallet keys")?;
    let root_key =
        zeroize::Zeroizing::new(hex::decode(master_hex).context("Invalid wallet master key hex")?);
    let wallet = open_wallet()?;
    let gate_store = open_gate_key_store()?;
    let ids = gate_store.list()?;
    anyhow::ensure!(!ids.is_empty(), "No gate key configured");
    let id_bytes =
        hex::decode(ids[0].trim_start_matches("gate-")).context("Invalid gate key id hex")?;

    let mut count = 0u32;
    for item in items {
        let cbor = base64::engine::general_purpose::STANDARD
            .decode(&item.payload_cbor_b64)
            .with_context(|| format!("Decode wallet entry {}/{}", item.fingerprint, item.kind))?;
        let payload = WalletPayload::from_cbor(&cbor)?;
        let key_ref = KeyRef::Direct {
            gate_key_id: ByteBuf::from(id_bytes.clone()),
        };
        wallet.put(
            &item.fingerprint,
            &item.kind,
            &payload,
            &root_key,
            key_ref,
            "transfer",
        )?;
        count += 1;
    }
    Ok(count)
}

#[frb]
pub async fn bus_send_key_package(
    room_id: String,
    peer_device_id: String,
    include_authority: bool,
    include_peers: bool,
    key_fingerprints: Vec<String>,
    wallet_chain_specs: Vec<String>,
    wallet_master_hex: Option<String>,
    cek_mode: String,
    cek_key_fingerprint: Option<String>,
) -> anyhow::Result<KeyTransferSendResult> {
    use anyhow::Context as _;
    use p43::bus::{self, DeviceCert, TransferCekMode};

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    // Ensure the authority signer is unlocked so encrypt_worker won't drop the
    // outbound BusSecureEnvelope.
    let signer_ready = authority_session()
        .lock()
        .ok()
        .map(|g| g.is_some())
        .unwrap_or(false);
    if !signer_ready {
        anyhow::bail!(
            "Authority session is locked — unlock the wallet/session first (lock icon in the top bar)."
        );
    }

    let mode = match cek_mode.as_str() {
        "qr_once" => TransferCekMode::QrOnce,
        "openpgp" => {
            let fp = cek_key_fingerprint
                .filter(|s| !s.trim().is_empty())
                .context("Select an OpenPGP / YubiKey key to protect the CEK")?;
            TransferCekMode::OpenPgp { fingerprint: fp }
        }
        "qr_and_openpgp" => {
            let fp = cek_key_fingerprint
                .filter(|s| !s.trim().is_empty())
                .context("Select an OpenPGP / YubiKey key to protect the CEK")?;
            TransferCekMode::QrAndOpenPgp { fingerprint: fp }
        }
        other => anyhow::bail!("Unknown cek_mode: {other}"),
    };

    // Load recipient's peer cert so the bus envelope is E2E encrypted to them.
    let peer_cert_path = bus::peer_cert_path(&bus_dir, &peer_device_id);
    let peer_cert = DeviceCert::load(&peer_cert_path)
        .with_context(|| format!("Load peer cert for {peer_device_id}"))?;

    // Determine sender device_id (authority cert if present, else first own device).
    let sender_device_id = DeviceCert::load(&bus::authority_cert_path(&bus_dir))
        .map(|c| c.payload.device_id)
        .or_else(|_| {
            bus::list_own_devices(&bus_dir)?
                .into_iter()
                .next()
                .map(|d| d.device_id)
                .context("No local authority or device identity found")
        })?;

    let mut all_wallet_specs = wallet_chain_specs;
    if include_authority
        && wallet_master_hex
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && !all_wallet_specs
            .iter()
            .any(|s| s == "authority|authority-key")
    {
        all_wallet_specs.push("authority|authority-key".to_string());
    }
    let wallet_items =
        collect_wallet_transfer_items(wallet_master_hex.as_deref(), &all_wallet_specs)?;

    let built = bus::build_transfer_package(
        &store_dir,
        &bus_dir,
        &sender_device_id,
        &peer_device_id,
        include_authority,
        include_peers,
        &key_fingerprints,
        wallet_items,
        mode,
    )?;

    send_via_bridge(&room_id, built.message, Some(peer_cert.payload), None).await?;

    Ok(KeyTransferSendResult {
        transfer_id: built.transfer_id,
        expires_at: built.expires_at,
        transfer_key_b64: built.transfer_key_b64,
    })
}

/// Unwrap and install a previously received [`BusKeyTransferPackage`] using the
/// provided one-time transfer key (QR/Clipboard) and/or OpenPGP passphrase.
///
/// Consumes the pending package from memory (one-time) and sends a
/// `BusKeyTransferAck` back over Matrix.
/// Look up the first saved YubiKey PIN in the unlocked wallet, if any.
fn resolve_wallet_yubikey_pin(
    wallet_master_hex: Option<&str>,
) -> Option<zeroize::Zeroizing<String>> {
    let master_hex = wallet_master_hex.map(str::trim).filter(|s| !s.is_empty())?;
    let root_key = zeroize::Zeroizing::new(hex::decode(master_hex).ok()?);
    let wallet = open_wallet().ok()?;
    for (cn, _) in wallet.list_with_ids(&root_key).ok()? {
        if cn.kind == "yubikey-gpg" {
            if let Ok(Some(p43::wallet::WalletPayload::YubikeyGpgRef(yk))) =
                wallet.get(&cn.fingerprint, &cn.kind, &root_key)
            {
                if !yk.pin.is_empty() {
                    return Some(zeroize::Zeroizing::new(yk.pin.clone()));
                }
            }
        }
    }
    None
}

#[frb]
pub async fn bus_accept_key_package(
    room_id: String,
    transfer_id: String,
    transfer_key_b64: Option<String>,
    openpgp_passphrase: Option<String>,
    wallet_master_hex: Option<String>,
) -> anyhow::Result<KeyTransferInstallResult> {
    use anyhow::Context as _;
    use p43::bus;

    let pkg = pending_transfers()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&transfer_id))
        .context("Transfer package not found or already consumed")?;

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let resolved_pw: Option<zeroize::Zeroizing<String>> = openpgp_passphrase
        .filter(|s| !s.is_empty())
        .map(zeroize::Zeroizing::new)
        .or_else(|| resolve_wallet_yubikey_pin(wallet_master_hex.as_deref()));

    let res = match bus::unwrap_and_install_transfer_package(
        &store_dir,
        &bus_dir,
        &pkg,
        transfer_key_b64.as_deref(),
        resolved_pw.as_deref().map(|s| s.as_str()),
    ) {
        Ok(r) => r,
        Err(e) => {
            // Put the package back if the user mistyped the transfer key / passphrase
            // so they can retry until it succeeds or expires.
            if let Ok(mut m) = pending_transfers().lock() {
                m.insert(transfer_id, pkg);
            }
            return Err(e);
        }
    };

    let installed_wallet =
        match install_wallet_transfer_items(wallet_master_hex.as_deref(), &res.wallet_entries) {
            Ok(n) => n,
            Err(e) => {
                if let Ok(mut m) = pending_transfers().lock() {
                    m.insert(transfer_id, pkg);
                }
                return Err(e);
            }
        };

    // Best-effort ACK back to sender.
    let ack = p43::protocol::Message::BusKeyTransferAck(p43::protocol::BusKeyTransferAck {
        transfer_id: pkg.transfer_id,
        recipient_device_id: pkg.recipient_device_id,
        ok: true,
        error: None,
    });
    if let Ok(json) = ack.to_json() {
        let _ = p43::matrix::global::send_message(&room_id, &json).await;
    }

    Ok(KeyTransferInstallResult {
        installed_authority: res.installed_authority,
        installed_peers: res.installed_peers as u32,
        installed_keys: (res.installed_keys as u32) + installed_wallet,
    })
}

/// Result returned when building an offline (copy/paste) key-transfer package.
pub struct OfflineKeyPackageResult {
    pub transfer_id: String,
    pub expires_at: u64,
    /// Serialized `BusKeyTransferPackage` JSON to copy/paste to the target device.
    pub package_json: String,
    /// One-time base64 transfer key for QR / Clipboard delivery (`None` when
    /// `cek_mode == "openpgp"` only).
    pub transfer_key_b64: Option<String>,
}

/// Build an encrypted key-transfer package for offline copy/paste delivery
/// (does not require Matrix or an unlocked authority session).
#[frb]
pub async fn bus_export_offline_key_package(
    include_authority: bool,
    include_peers: bool,
    key_fingerprints: Vec<String>,
    wallet_chain_specs: Vec<String>,
    wallet_master_hex: Option<String>,
    cek_mode: String,
    cek_key_fingerprint: Option<String>,
) -> anyhow::Result<OfflineKeyPackageResult> {
    use anyhow::Context as _;
    use p43::bus::{self, DeviceCert, TransferCekMode};

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let mode = match cek_mode.as_str() {
        "qr_once" => TransferCekMode::QrOnce,
        "openpgp" => {
            let fp = cek_key_fingerprint
                .filter(|s| !s.trim().is_empty())
                .context("Select an OpenPGP / YubiKey key to protect the CEK")?;
            TransferCekMode::OpenPgp { fingerprint: fp }
        }
        "qr_and_openpgp" => {
            let fp = cek_key_fingerprint
                .filter(|s| !s.trim().is_empty())
                .context("Select an OpenPGP / YubiKey key to protect the CEK")?;
            TransferCekMode::QrAndOpenPgp { fingerprint: fp }
        }
        other => anyhow::bail!("Unknown cek_mode: {other}"),
    };

    let sender_device_id = DeviceCert::load(&bus::authority_cert_path(&bus_dir))
        .map(|c| c.payload.device_id)
        .or_else(|_| {
            bus::list_own_devices(&bus_dir)?
                .into_iter()
                .next()
                .map(|d| d.device_id)
                .context("no device")
        })
        .unwrap_or_else(|_| "offline".to_string());

    let mut all_wallet_specs = wallet_chain_specs;
    if include_authority
        && wallet_master_hex
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && !all_wallet_specs
            .iter()
            .any(|s| s == "authority|authority-key")
    {
        all_wallet_specs.push("authority|authority-key".to_string());
    }
    let wallet_items =
        collect_wallet_transfer_items(wallet_master_hex.as_deref(), &all_wallet_specs)?;

    let built = bus::build_transfer_package(
        &store_dir,
        &bus_dir,
        &sender_device_id,
        "offline",
        include_authority,
        include_peers,
        &key_fingerprints,
        wallet_items,
        mode,
    )?;

    let package_json = built.message.to_json()?;
    Ok(OfflineKeyPackageResult {
        transfer_id: built.transfer_id,
        expires_at: built.expires_at,
        package_json,
        transfer_key_b64: built.transfer_key_b64,
    })
}

/// Unwrap and install an offline copy/pasted key-transfer package JSON.
#[frb]
pub async fn bus_import_offline_key_package(
    package_json: String,
    transfer_key_b64: Option<String>,
    openpgp_passphrase: Option<String>,
    wallet_master_hex: Option<String>,
) -> anyhow::Result<KeyTransferInstallResult> {
    use anyhow::Context as _;
    use p43::bus;

    let msg = p43::protocol::Message::from_json(package_json.trim())
        .context("Invalid key package JSON")?;
    let p43::protocol::Message::BusKeyTransferPackage(pkg) = msg else {
        anyhow::bail!("Pasted JSON is not a key transfer package");
    };

    let store_dir = default_store_dir();
    let bus_dir = bus::bus_dir(&store_dir);

    let resolved_pw: Option<zeroize::Zeroizing<String>> = openpgp_passphrase
        .filter(|s| !s.is_empty())
        .map(zeroize::Zeroizing::new)
        .or_else(|| resolve_wallet_yubikey_pin(wallet_master_hex.as_deref()));

    let res = bus::unwrap_and_install_transfer_package(
        &store_dir,
        &bus_dir,
        &pkg,
        transfer_key_b64.as_deref(),
        resolved_pw.as_deref().map(|s| s.as_str()),
    )?;

    let installed_wallet =
        install_wallet_transfer_items(wallet_master_hex.as_deref(), &res.wallet_entries)?;

    Ok(KeyTransferInstallResult {
        installed_authority: res.installed_authority,
        installed_peers: res.installed_peers as u32,
        installed_keys: (res.installed_keys as u32) + installed_wallet,
    })
}

// ── NFC ISO 7816 APDU bridge (iOS CoreNFC / Android IsoDep) ──────────────────

struct NfcApduBridge {
    req_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    resp_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<Result<Vec<u8>, String>>>>,
}

fn nfc_bridge_cell() -> &'static std::sync::Mutex<Option<std::sync::Arc<NfcApduBridge>>> {
    static CELL: OnceLock<std::sync::Mutex<Option<std::sync::Arc<NfcApduBridge>>>> =
        OnceLock::new();
    CELL.get_or_init(|| std::sync::Mutex::new(None))
}

/// Basic OpenPGP card metadata read over NFC (or any APDU backend).
pub struct NfcCardInfo {
    /// Card AID ident string, e.g. `"0006:17684870"`.
    pub ident: String,
    /// Cardholder name, if set.
    pub cardholder: String,
    /// Auth key fingerprint hex, if present.
    pub auth_fp: Option<String>,
    /// Decryption key fingerprint hex, if present.
    pub dec_fp: Option<String>,
    /// Signing key fingerprint hex, if present.
    pub sig_fp: Option<String>,
}

/// Start the APDU request stream for an active NFC session.
///
/// Dart subscribes to this stream right after `p43/nfc_card.connect`, forwards
/// each emitted APDU byte vector to `p43/nfc_card.transceive`, and returns the
/// result via [`nfc_apdu_reply`].
#[frb]
pub async fn nfc_apdu_stream(sink: StreamSink<Vec<u8>>) -> anyhow::Result<()> {
    let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let bridge = std::sync::Arc::new(NfcApduBridge {
        req_tx,
        resp_tx: std::sync::Mutex::new(None),
    });
    if let Ok(mut guard) = nfc_bridge_cell().lock() {
        *guard = Some(std::sync::Arc::clone(&bridge));
    }

    while let Some(apdu) = req_rx.recv().await {
        if sink.add(apdu).is_err() {
            break;
        }
    }

    if let Ok(mut guard) = nfc_bridge_cell().lock() {
        if guard
            .as_ref()
            .is_some_and(|b| std::sync::Arc::ptr_eq(b, &bridge))
        {
            *guard = None;
        }
    }
    Ok(())
}

/// Deliver an APDU response (or error) from Dart/Swift back to Rust's
/// [`p43::pkcs11::apdu_backend::ApduCardBackend`].
#[frb]
pub fn nfc_apdu_reply(resp: Option<Vec<u8>>, error: Option<String>) -> anyhow::Result<()> {
    if resp.is_none() && error.as_deref() == Some("__nfc_session_closed__") {
        if let Ok(mut guard) = nfc_bridge_cell().lock() {
            if let Some(old) = guard.take() {
                if let Ok(mut tx_guard) = old.resp_tx.lock() {
                    if let Some(tx) = tx_guard.take() {
                        let _ = tx.send(Err("NFC session closed".into()));
                    }
                }
            }
        }
        return Ok(());
    }
    let bridge = nfc_bridge_cell()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| anyhow::anyhow!("No active NFC APDU bridge"))?;
    let tx = bridge
        .resp_tx
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or_else(|| anyhow::anyhow!("No pending NFC APDU request"))?;
    let payload = match error {
        Some(e) if !e.is_empty() => Err(e),
        _ => Ok(resp.unwrap_or_default()),
    };
    let _ = tx.send(payload);
    Ok(())
}

fn make_nfc_transmit_fn() -> anyhow::Result<p43::pkcs11::apdu_backend::ApduTransmitFn> {
    let bridge = nfc_bridge_cell()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| anyhow::anyhow!("NFC APDU stream is not active"))?;
    Ok(std::sync::Arc::new(move |cmd: &[u8]| {
        let (tx, rx) = std::sync::mpsc::channel::<Result<Vec<u8>, String>>();
        {
            let mut slot = bridge
                .resp_tx
                .lock()
                .map_err(|_| "NFC response mutex poisoned".to_string())?;
            *slot = Some(tx);
        }
        bridge
            .req_tx
            .send(cmd.to_vec())
            .map_err(|_| "NFC APDU stream closed".to_string())?;
        rx.recv_timeout(std::time::Duration::from_secs(15))
            .map_err(|_| "NFC APDU response timed out".to_string())?
    }))
}

/// Read card AID, cardholder name, and slot fingerprints from a tapped NFC
/// YubiKey / OpenPGP card.
#[frb]
pub async fn nfc_read_card_info() -> anyhow::Result<NfcCardInfo> {
    let transmit = make_nfc_transmit_fn()?;
    tokio::task::spawn_blocking(move || -> anyhow::Result<NfcCardInfo> {
        let mut card = p43::pkcs11::apdu_backend::ApduCardBackend::open_card(transmit)
            .map_err(|e| anyhow::anyhow!("Open NFC OpenPGP card failed: {e}"))?;
        let mut tx = card
            .transaction()
            .map_err(|e| anyhow::anyhow!("Begin NFC card transaction failed: {e}"))?;
        let ident = tx
            .application_identifier()
            .map(|aid| aid.ident())
            .unwrap_or_else(|_| "unknown".to_string());
        let cardholder = tx
            .cardholder_related_data()
            .ok()
            .and_then(|d| d.name().map(|n| String::from_utf8_lossy(n).into_owned()))
            .unwrap_or_default();
        let fps = tx.fingerprints().ok();
        let auth_fp = fps
            .as_ref()
            .and_then(|f| f.authentication())
            .map(|fp| fp.to_hex());
        let dec_fp = fps
            .as_ref()
            .and_then(|f| f.decryption())
            .map(|fp| fp.to_hex());
        let sig_fp = fps
            .as_ref()
            .and_then(|f| f.signature())
            .map(|fp| fp.to_hex());
        Ok(NfcCardInfo {
            ident,
            cardholder,
            auth_fp,
            dec_fp,
            sig_fp,
        })
    })
    .await?
}

/// List all peer certs registered under `<store>/bus/peers/`.
#[frb]
pub fn bus_list_peers() -> anyhow::Result<Vec<BusPeer>> {
    let bus_dir = p43::bus::bus_dir(&default_store_dir());
    Ok(p43::bus::list_peers(&bus_dir)?
        .into_iter()
        .map(|p| BusPeer {
            device_id: p.device_id,
            label: p.label,
            issued_at: p.issued_at,
            expires_at: p.expires_at,
            meta: p.meta,
        })
        .collect())
}

/// Return the registration-time meta snapshot for a peer identified by
/// `device_id`, or an empty map if the peer has no cert or the cert has no meta.
#[frb]
pub fn bus_get_peer_meta(device_id: String) -> std::collections::HashMap<String, String> {
    let bus_dir = p43::bus::bus_dir(&default_store_dir());
    p43::bus::list_peers(&bus_dir)
        .ok()
        .and_then(|peers| peers.into_iter().find(|p| p.device_id == device_id))
        .map(|p| p.meta)
        .unwrap_or_default()
}

/// Remove a peer cert by device_id from `<store>/bus/peers/`.
/// Returns `true` if the cert was found and deleted, `false` if it did not exist.
#[frb]
pub fn bus_remove_peer(device_id: String) -> anyhow::Result<bool> {
    let bus_dir = p43::bus::bus_dir(&default_store_dir());
    p43::bus::remove_peer(&bus_dir, &device_id)
}

// ── In-process SSH agent (desktop only) ──────────────────────────────────────
//
// On macOS / Linux the UI can run the SSH agent in-process instead of
// launching a separate `p43 ssh-agent` process.  The agent:
//
//   1. Loads or generates a DeviceKey for the given label (default: hostname).
//   2. Registers with the bus authority (CSR → cert) via the Matrix room —
//      identical to `p43 ssh-agent` Matrix-proxy mode.
//   3. Binds a Unix socket and handles SSH requests, forwarding each one as a
//      `SshSignRequest` / `SshListKeysRequest` bus message and awaiting the
//      response that the phone sends back.
//
// The external bus (EXTERNAL_TX) is shared with `mx_listen_all`.  The agent
// subscribes to it directly for its own receiver so that each layer runs an
// independent decrypt middleware — one keyed by the authority key (UI side)
// and one keyed by the agent device key (agent side).

struct InProcessAgentState {
    socket_path: PathBuf,
    /// Consumed exactly once by `ssh_agent_stop`.
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

static AGENT_STATE: OnceLock<Mutex<Option<InProcessAgentState>>> = OnceLock::new();

fn agent_state() -> &'static Mutex<Option<InProcessAgentState>> {
    AGENT_STATE.get_or_init(|| Mutex::new(None))
}

/// Start the in-process SSH agent.
///
/// - `label`: device label used as the bus identity (defaults to the system
///   hostname, same as `p43 ssh-agent --device <label>`).
/// - `socket_path`: Unix socket path (defaults to `p43-ssh-agent.sock` next to
///   the key store).
///
/// Returns the resolved socket path on success.  The agent registers with the
/// bus authority on first run and thereafter reuses the stored cert.
///
/// Desktop-only (macOS / Linux).  Returns an error on iOS / Android.
#[frb]
pub fn ssh_agent_start(
    label: Option<String>,
    socket_path: Option<String>,
) -> anyhow::Result<String> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        // Reject if already running.
        if let Ok(guard) = agent_state().lock() {
            if guard.is_some() {
                anyhow::bail!("SSH agent is already running");
            }
        }

        let store_dir = default_store_dir();
        let bus_dir = p43::bus::bus_dir(&store_dir);

        // Resolve socket path (expand leading `~/`).
        let sock_path: PathBuf = match socket_path.as_deref() {
            Some(s) => {
                if let Some(rest) = s.strip_prefix("~/") {
                    dirs::home_dir().unwrap_or_default().join(rest)
                } else {
                    PathBuf::from(s)
                }
            }
            None => {
                let base = store_dir.parent().unwrap_or(&store_dir);
                base.join("p43-ssh-agent.sock")
            }
        };

        // Remove stale socket file from a prior crash.
        let _ = std::fs::remove_file(&sock_path);

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        {
            let mut guard = agent_state().lock().unwrap();
            *guard = Some(InProcessAgentState {
                socket_path: sock_path.clone(),
                stop_tx: Some(stop_tx),
            });
        }

        let sock_path_task = sock_path.clone();
        let label_task = label;
        tokio_rt().spawn(async move {
            if let Err(e) =
                run_in_process_agent(label_task, store_dir, bus_dir, sock_path_task, stop_rx).await
            {
                eprintln!("[p43::ssh_agent::inprocess] error: {e}");
            }
            // Clear state so ssh_agent_is_running() returns false.
            if let Ok(mut guard) = agent_state().lock() {
                *guard = None;
            }
        });

        return Ok(sock_path.to_string_lossy().into_owned());
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    anyhow::bail!("SSH agent is not supported on this platform")
}

/// Stop the in-process SSH agent.
///
/// Sends a stop signal to the running agent task; the Unix socket is unlinked
/// before the task exits.  Returns an error when no agent is running.
#[frb]
pub fn ssh_agent_stop() -> anyhow::Result<()> {
    let stop_tx = agent_state()
        .lock()
        .ok()
        .and_then(|mut guard| guard.as_mut().and_then(|s| s.stop_tx.take()));

    match stop_tx {
        Some(tx) => {
            let _ = tx.send(());
            Ok(())
        }
        None => anyhow::bail!("SSH agent is not running"),
    }
}

/// Returns `true` if the in-process SSH agent is currently running.
#[frb]
pub fn ssh_agent_is_running() -> bool {
    agent_state().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Returns the Unix socket path of the running in-process SSH agent, or `None`
/// when no agent is running.
#[frb]
pub fn ssh_agent_socket_path() -> Option<String> {
    agent_state().lock().ok().and_then(|g| {
        g.as_ref()
            .map(|s| s.socket_path.to_string_lossy().into_owned())
    })
}

// ── Agent runner (desktop-only async impl) ────────────────────────────────────

#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn run_in_process_agent(
    label: Option<String>,
    store_dir: PathBuf,
    bus_dir: PathBuf,
    sock_path: PathBuf,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    use std::sync::Arc;

    use anyhow::Context as _;
    use p43::bus::{self, AuthorityPub};
    use p43::protocol::Message;
    use ssh_agent_lib::agent::listen;
    use tokio::net::UnixListener;

    // 1. Resolve agent room from the persisted Matrix config.
    let room_id = p43::matrix::resolve_agent_room(None, &store_dir)
        .await
        .context("Cannot resolve agent room — call mx_set_agent_room first")?;

    // 2. Shared pending map: request_id → oneshot response channel.
    type PendingMap =
        Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<Message>>>>;
    let pending: PendingMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // 3. Shared decrypt state — populated after ensure_registered_inprocess.
    //    The decrypt middleware reads this on every BusSecure message.
    type DecryptState = std::sync::Mutex<Option<(Arc<p43::bus::DeviceKey>, [u8; 32])>>;
    let decrypt_state: Arc<DecryptState> = Arc::new(std::sync::Mutex::new(None));

    // 4. Agent-private internal bus (separate from mx_listen_all's internal bus).
    let (internal_tx, _initial_rx) = p43::bus::new_internal_bus();

    // 5. Agent-private outbound queue.  Uses the device key for sealing —
    //    different from OUTBOUND_TX which uses the authority key.
    let (outbound_tx, outbound_rx) = p43::bus::new_outbound_queue();

    // 6. External-bus subscription task (reconnect-aware).
    //
    //    The agent subscribes to EXTERNAL_TX for its own receiver.  When
    //    mx_listen_all reconnects it clears and replaces EXTERNAL_TX, which
    //    closes the old receiver.  This task loops to re-subscribe.
    {
        let ds = Arc::clone(&decrypt_state);
        let it = internal_tx.clone();
        tokio::spawn(async move {
            loop {
                let rx_opt = external_tx_cell()
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|tx| tx.subscribe()));

                let Some(rx) = rx_opt else {
                    // mx_listen_all not started yet — retry shortly.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    continue;
                };

                let ds2 = Arc::clone(&ds);
                let handle = p43::bus::spawn_decrypt_middleware(
                    move |env| {
                        let Ok(guard) = ds2.try_lock() else {
                            return p43::bus::DecryptResult::Skip;
                        };
                        let Some((ref key, ref auth_pub)) = *guard else {
                            // Not yet registered — ignore encrypted messages.
                            return p43::bus::DecryptResult::Skip;
                        };
                        if env.from == key.device_id() {
                            return p43::bus::DecryptResult::Skip;
                        }
                        match p43::bus::open_protocol_message(key.as_ref(), auth_pub, env) {
                            Ok((inner, cert)) => p43::bus::DecryptResult::Ok(inner, Box::new(cert)),
                            Err(e) => p43::bus::DecryptResult::Err(e.to_string()),
                        }
                    },
                    |_| {}, // no locked-session UI for the in-process agent
                    rx,
                    it.clone(),
                );

                // Wait until the middleware task exits (external_rx closed).
                let _ = handle.await;
                eprintln!(
                    "[p43::ssh_agent::inprocess] external bus closed — \
                     re-subscribing in 1 s…"
                );
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    // 7. Internal bus dispatcher → pending map.
    {
        let dispatch_pending = Arc::clone(&pending);
        let mut internal_rx = internal_tx.subscribe();
        tokio::spawn(async move {
            loop {
                let inbound = match internal_rx.recv().await {
                    Ok(m) => m,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!(
                            "[p43::ssh_agent::inprocess] internal_rx lagged, \
                             dropped {n} messages"
                        );
                        continue;
                    }
                };
                let request_id = match &inbound.message {
                    Message::SshListKeysResponse(r) => Some(r.request_id.clone()),
                    Message::SshSignResponse(r) => Some(r.request_id.clone()),
                    Message::BusCertResponse(r) => Some(r.request_id.clone()),
                    Message::Error(e) => e.request_id.clone(),
                    _ => None,
                };
                if let Some(id) = request_id {
                    let mut guard = dispatch_pending.lock().await;
                    if let Some(tx) = guard.remove(&id) {
                        let _ = tx.send(inbound.message);
                    }
                }
            }
        });
    }

    // 8. Register the device key with the bus authority (CSR → cert flow).
    //    Blocks until the phone approves the CSR.
    let (device_label, device_key) =
        ensure_registered_inprocess(&bus_dir, label.as_deref(), &room_id, &pending).await?;

    // 9. Load authority pub and activate the decrypt state so the middleware
    //    can now unwrap encrypted responses from the phone.
    let authority_pub = AuthorityPub::load(&bus::authority_pub_path(&bus_dir))
        .context("read authority.pub.cbor after registration")?;
    let authority_sign_pub = authority_pub
        .ed25519_pub_array()
        .context("extract authority Ed25519 pubkey")?;
    let authority_ecdh_pub = authority_pub
        .x25519_pub_array()
        .context("extract authority X25519 pubkey")?;
    let device_key = Arc::new(device_key);

    if let Ok(mut guard) = decrypt_state.lock() {
        *guard = Some((Arc::clone(&device_key), authority_sign_pub));
    }

    // 10. Spawn the encrypt worker.  Uses the device key for sealing so the
    //     phone can verify the sender cert embedded in each BusSecure envelope.
    let cert_bytes = Arc::new(
        std::fs::read(bus::device_cert_path(&bus_dir, &device_label))
            .context("read device cert after registration")?,
    );
    {
        let dk = Arc::clone(&device_key);
        let cb = Arc::clone(&cert_bytes);
        p43::bus::spawn_encrypt_worker(
            move |msg, recipient| {
                p43::bus::seal_protocol_message(dk.as_ref(), &cb, recipient, msg).ok()
            },
            room_id.clone(),
            outbound_rx,
            None,
        );
    }

    // 11. Build the SSH agent session and bind the socket.
    let session = InProcessSession {
        pending: Arc::clone(&pending),
        outbound_tx,
        authority_ecdh_pub,
        timeout: std::time::Duration::from_secs(120),
    };

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind agent socket {}", sock_path.display()))?;

    eprintln!(
        "[p43::ssh_agent::inprocess] listening on {sock}\n\
         Run:  export SSH_AUTH_SOCK={sock}",
        sock = sock_path.display(),
    );

    tokio::select! {
        _ = &mut stop_rx => {
            eprintln!("[p43::ssh_agent::inprocess] stop signal received");
        }
        result = listen(listener, session) => {
            result.context("SSH agent listener error")?;
        }
    }

    let _ = std::fs::remove_file(&sock_path);
    eprintln!("[p43::ssh_agent::inprocess] stopped");
    Ok(())
}

// ── InProcessSession ──────────────────────────────────────────────────────────

#[cfg(not(any(target_os = "ios", target_os = "android")))]
#[derive(Clone)]
struct InProcessSession {
    pending: std::sync::Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<p43::protocol::Message>>>,
    >,
    outbound_tx: mpsc::UnboundedSender<p43::bus::OutboundBusMessage>,
    authority_ecdh_pub: [u8; 32],
    timeout: std::time::Duration,
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl InProcessSession {
    /// Enqueue `msg` for delivery, then block until a matching response
    /// arrives on the internal bus (or the timeout expires).
    async fn forward(
        &self,
        msg: p43::protocol::Message,
    ) -> Result<p43::protocol::Message, ssh_agent_lib::error::AgentError> {
        use ssh_agent_lib::error::AgentError;

        let request_id = match &msg {
            p43::protocol::Message::SshListKeysRequest(r) => r.request_id.clone(),
            p43::protocol::Message::SshSignRequest(r) => r.request_id.clone(),
            _ => {
                return Err(AgentError::other(std::io::Error::other(
                    "not a forwardable request type",
                )))
            }
        };

        // Register the oneshot *before* enqueuing so a fast response is
        // never missed.
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().await.insert(request_id.clone(), tx);

        // Build a recipient cert stub carrying only the authority ECDH pub.
        // The encrypt worker uses this to seal the message to the authority.
        let recipient_cert = p43::bus::CertPayload {
            version: 1,
            device_id: String::new(),
            label: String::new(),
            sign_pubkey: vec![0u8; 32],
            ecdh_pubkey: self.authority_ecdh_pub.to_vec(),
            issuer_fp: vec![],
            iat: 0,
            exp: None,
            meta: std::collections::HashMap::new(),
        };

        self.outbound_tx
            .send(p43::bus::OutboundBusMessage::new(msg, Some(recipient_cert)))
            .map_err(|_| AgentError::other(std::io::Error::other("outbound queue closed")))?;

        let timeout_secs = self.timeout.as_secs();
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Err(_elapsed) => {
                self.pending.lock().await.remove(&request_id);
                Err(AgentError::other(std::io::Error::other(format!(
                    "p43 request timed out ({timeout_secs} s) — is the phone online?"
                ))))
            }
            Ok(Err(_)) => Err(AgentError::other(std::io::Error::other(
                "response channel closed",
            ))),
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for InProcessSession {
    async fn request_identities(
        &mut self,
    ) -> Result<Vec<ssh_agent_lib::proto::Identity>, ssh_agent_lib::error::AgentError> {
        use ssh_agent_lib::error::AgentError;
        use ssh_agent_lib::proto::Identity;

        let req = p43::protocol::Message::SshListKeysRequest(p43::protocol::SshListKeysRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
        });
        match self.forward(req).await? {
            p43::protocol::Message::SshListKeysResponse(r) => r
                .keys
                .iter()
                .map(|k| {
                    let pk = ssh_key::public::PublicKey::from_bytes(&k.public_key)
                        .map_err(|e| AgentError::other(std::io::Error::other(e.to_string())))?;
                    Ok(Identity {
                        pubkey: pk.key_data().clone(),
                        comment: k.comment.clone(),
                    })
                })
                .collect(),
            p43::protocol::Message::Error(e) => {
                Err(AgentError::other(std::io::Error::other(e.message)))
            }
            _ => Err(AgentError::other(std::io::Error::other(
                "unexpected response type for list_keys",
            ))),
        }
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<ssh_key::Signature, ssh_agent_lib::error::AgentError> {
        use ssh_agent_lib::error::AgentError;
        use ssh_key::HashAlg;

        let pk = ssh_key::public::PublicKey::new(request.pubkey.clone(), "");
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();

        let req = p43::protocol::Message::SshSignRequest(p43::protocol::SshSignRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            fingerprint,
            data: request.data.to_vec(),
            flags: request.flags,
            description: "SSH sign request (in-process agent)".into(),
            meta: p43::ssh_agent::meta::collect(),
        });

        match self.forward(req).await? {
            p43::protocol::Message::SshSignResponse(r) => {
                ssh_key::Signature::try_from(r.signature.as_slice())
                    .map_err(|e| AgentError::other(std::io::Error::other(e.to_string())))
            }
            p43::protocol::Message::Error(e) => {
                Err(AgentError::other(std::io::Error::other(e.message)))
            }
            _ => Err(AgentError::other(std::io::Error::other(
                "unexpected response type for sign",
            ))),
        }
    }
}

// ── In-process bus registration ───────────────────────────────────────────────

/// Identical to the CLI's `ensure_registered` but uses the agent's own pending
/// map (subscribed to the agent-private internal bus) instead of the CLI's
/// local map.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn ensure_registered_inprocess(
    bus_dir: &std::path::Path,
    device_label: Option<&str>,
    room_id: &str,
    pending: &std::sync::Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<p43::protocol::Message>>>,
    >,
) -> anyhow::Result<(String, p43::bus::DeviceKey)> {
    use anyhow::Context as _;
    use base64::Engine as _;
    use p43::bus::{self, AuthorityPub, DeviceCsr};
    use p43::protocol::{BusCsrRequest, Message};

    std::fs::create_dir_all(bus_dir)?;

    let (label, key) = p43::bus::load_or_generate_device_key(bus_dir, device_label)?;

    // Return early if a valid cert already exists.
    let cert_path = bus::device_cert_path(bus_dir, &label);
    if cert_path.exists() {
        match p43::bus::DeviceCert::load(&cert_path) {
            Ok(cert) => {
                let now = p43::bus::unix_now()?;
                let expired = cert.payload.exp.map(|e| now > e).unwrap_or(false);
                if !expired {
                    eprintln!(
                        "[p43::bus] device '{}' already registered (cert valid)",
                        label
                    );
                    return Ok((label, key));
                }
                eprintln!(
                    "[p43::bus] cert for '{}' has expired — re-registering",
                    label
                );
            }
            Err(e) => {
                eprintln!(
                    "[p43::bus] could not load cert for '{}': {} — re-registering",
                    label, e
                );
            }
        }
    }

    // Generate CSR and send it to the Matrix room.
    let csr = DeviceCsr::generate(&key)?;
    let request_id = uuid::Uuid::new_v4().to_string();

    let (tx, rx) = tokio::sync::oneshot::channel::<Message>();
    pending.lock().await.insert(request_id.clone(), tx);

    let msg = Message::BusCsrRequest(BusCsrRequest {
        request_id: request_id.clone(),
        device_label: label.clone(),
        device_id: key.device_id(),
        csr_b64: base64::engine::general_purpose::STANDARD.encode(&csr.cose_bytes),
        meta: csr.payload.meta.clone(),
    });
    p43::matrix::global::send_message(room_id, &msg.to_json()?)
        .await
        .context("send CSR request to Matrix room")?;

    eprintln!(
        "[p43::bus] CSR sent for device '{}' ({})\n\
         Waiting for approval in the p43 app…",
        label,
        key.device_id()
    );

    // Block until the phone approves and sends back a BusCertResponse.
    let response = rx.await.context("bus registration channel closed")?;
    let cert_resp = match response {
        Message::BusCertResponse(r) => r,
        Message::Error(e) => anyhow::bail!("bus registration rejected: {}", e.message),
        other => anyhow::bail!(
            "unexpected message during registration: {}",
            other.type_name()
        ),
    };

    // Decode and verify the issued cert.
    let cert_bytes = base64::engine::general_purpose::STANDARD
        .decode(&cert_resp.cert_b64)
        .context("decode cert base64")?;
    let authority_pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(&cert_resp.authority_pub_b64)
        .context("decode authority_pub base64")?;

    let authority_pub = AuthorityPub::from_cbor_bytes(&authority_pub_bytes)
        .context("decode CBOR AuthorityPub from BusCertResponse")?;
    let authority_sign_pub = authority_pub.ed25519_pub_array()?;
    let cert_payload = p43::bus::DeviceCert::verify(&cert_bytes, &authority_sign_pub)?;

    // Persist cert and authority pub alongside the device key.
    std::fs::write(&cert_path, &cert_bytes)
        .with_context(|| format!("write cert to {}", cert_path.display()))?;
    let auth_pub_path = bus::authority_pub_path(bus_dir);
    authority_pub
        .save(&auth_pub_path)
        .with_context(|| format!("write authority pubkey to {}", auth_pub_path.display()))?;

    eprintln!(
        "[p43::bus] registered: device_id={} label={}\n  cert: {}\n  authority: {}",
        cert_payload.device_id,
        cert_payload.label,
        cert_path.display(),
        auth_pub_path.display(),
    );

    Ok((label, key))
}

// ── Gate-key bridge ───────────────────────────────────────────────────────────

fn gate_key_dir() -> std::path::PathBuf {
    default_store_dir().join("gate-keys")
}

fn open_gate_key_store() -> anyhow::Result<p43::gate_key::GateKeyStore> {
    p43::gate_key::GateKeyStore::open(&gate_key_dir())
}

/// List all gate-key ids present on disk.
#[frb]
pub fn gate_key_list() -> anyhow::Result<Vec<String>> {
    open_gate_key_store()?.list()
}

/// A gate-key created from a passphrase.
///
/// The passphrase is always required for first-time setup.
/// [master_hex] is the 32-byte level1_key as hex — store it in the OS
/// secure enclave if biometric unlock is also desired.
pub struct GateKeyCreated {
    pub key_id: String,
    pub master_hex: String,
}

/// Create a new gate-key sealed with [passphrase].
///
/// Returns both the [key_id] (for future revocation) and the [master_hex]
/// so the caller can optionally store it in the OS secure enclave for
/// biometric unlock.  The passphrase-sealed file is always written.
#[frb]
pub fn gate_key_create(passphrase: String) -> anyhow::Result<GateKeyCreated> {
    let store = open_gate_key_store()?;
    let kdf = p43::gate_key::KdfParams::default_params();
    let key = store.create(&passphrase, kdf, None)?;
    let master_hex = hex::encode(key.as_bytes());
    Ok(GateKeyCreated {
        key_id: key.key_id,
        master_hex,
    })
}

/// Add an additional passphrase lock for an existing master secret.
///
/// Call this when the user already unlocked the wallet (via any method)
/// and wants to add a new passphrase — e.g. adding a backup pin after
/// biometric setup.
#[frb]
pub fn gate_key_seal_passphrase(master_hex: String, passphrase: String) -> anyhow::Result<String> {
    let master =
        hex::decode(&master_hex).map_err(|e| anyhow::anyhow!("invalid master_hex: {e}"))?;
    anyhow::ensure!(
        master.len() == 32,
        "master_hex must be 32 bytes (64 hex chars)"
    );
    let store = open_gate_key_store()?;
    let kdf = p43::gate_key::KdfParams::default_params();
    let key = store.create(&passphrase, kdf, Some(&master_hex))?;
    Ok(key.key_id)
}

/// Verify [passphrase] and return the level1_key as a hex string.
///
/// The biometric path stores this hex string in the OS secure enclave so
/// Touch ID can unlock the wallet without re-prompting the passphrase.
#[frb]
pub fn gate_key_verify(passphrase: String) -> anyhow::Result<String> {
    let store = open_gate_key_store()?;
    let key = store.try_unlock(&passphrase)?;
    Ok(hex::encode(key.as_bytes()))
}

/// Change the passphrase for the gate-key that [old_passphrase] unlocks.
/// Returns the key_id.
#[frb]
pub fn gate_key_change_passphrase(
    old_passphrase: String,
    new_passphrase: String,
) -> anyhow::Result<String> {
    let store = open_gate_key_store()?;
    let kdf = p43::gate_key::KdfParams::default_params();
    store.change_passphrase(&old_passphrase, &new_passphrase, kdf)
}

/// Revoke (delete) a gate-key by [key_id].
#[frb]
pub fn gate_key_revoke(key_id: String) -> anyhow::Result<()> {
    open_gate_key_store()?.revoke(&key_id)
}

/// Returns true if at least one gate-key is configured.
#[frb]
pub fn gate_key_is_configured() -> anyhow::Result<bool> {
    Ok(!open_gate_key_store()?.list()?.is_empty())
}

// ── Wallet bridge ─────────────────────────────────────────────────────────────

fn open_wallet() -> anyhow::Result<p43::wallet::Wallet> {
    p43::wallet::Wallet::open(&default_store_dir())
}

fn master_key(master_hex: &str) -> anyhow::Result<Vec<u8>> {
    hex::decode(master_hex).map_err(|e| anyhow::anyhow!("invalid master_hex: {e}"))
}

/// A wallet credential entry for display.
pub struct WalletEntry {
    pub chain_name: String,
    pub kind: String,
    pub chain_id: String,
    pub label: String,
    /// Whether this key is enabled for SSH/agent exposure.
    pub enabled: bool,
    /// YubiKey card AID for `yubikey-gpg` / `yubikey-fido` entries.
    pub card_id: Option<String>,
}

/// List all wallet credentials in user-defined order.  Requires the master secret (from gate-key unlock).
#[frb]
pub fn wallet_list_with_ids(master_hex: String) -> anyhow::Result<Vec<WalletEntry>> {
    let wallet = open_wallet()?;
    let key = master_key(&master_hex)?;
    let entries = wallet.list_with_labels(&key)?;
    let mut out = Vec::with_capacity(entries.len());
    for (name, chain_id, label) in entries {
        let payload = wallet.get(&name.fingerprint, &name.kind, &key)?;
        let enabled = payload.as_ref().map(|p| p.is_enabled()).unwrap_or(true);
        let card_id = payload.as_ref().and_then(|p| match p {
            p43::wallet::WalletPayload::YubikeyGpgRef(r) => Some(r.card_fingerprint.clone()),
            p43::wallet::WalletPayload::YubikeyFido(r) => Some(r.card_fingerprint.clone()),
            _ => None,
        });
        out.push(WalletEntry {
            chain_name: format!("{}-{}", name.fingerprint, name.kind),
            kind: name.kind,
            chain_id,
            label,
            enabled,
            card_id,
        });
    }
    Ok(out)
}

/// Enable or disable a key for SSH/agent exposure.
///
/// Appends a new wallet version with the updated flag; the change is sealed by
/// the gate-key like every other payload.
#[frb]
pub fn wallet_set_key_enabled(
    chain_name: String,
    enabled: bool,
    master_hex: String,
) -> anyhow::Result<()> {
    use p43::sync_store::KeyRef;
    use p43::wallet::ChainName;
    use serde_bytes::ByteBuf;

    let cn = ChainName::from_chain_name(&chain_name)
        .ok_or_else(|| anyhow::anyhow!("invalid chain name: {chain_name}"))?;
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let mut payload = wallet
        .get(&cn.fingerprint, &cn.kind, &root_key)?
        .ok_or_else(|| anyhow::anyhow!("wallet entry not found: {chain_name}"))?;
    payload.set_enabled(enabled);

    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.put(
        &cn.fingerprint,
        &cn.kind,
        &payload,
        &root_key,
        key_ref,
        "ui",
    )
}

/// Persist the user-defined order of wallet entries (`"<fingerprint>-<kind>"` chain names).
///
/// Controls both the Flutter Keys list order and the order emitted to `ssh-add -l`.
#[frb]
pub fn wallet_set_key_order(master_hex: String, order: Vec<String>) -> anyhow::Result<()> {
    use p43::sync_store::KeyRef;
    use serde_bytes::ByteBuf;

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.set_key_order(order, &root_key, key_ref, "ui")
}

/// Add a YubiKey reference to the wallet.
///
/// Reads the card fingerprint from the connected card, stores
/// {label, pin} in the wallet encrypted with [master_hex].
/// If [card_ident] is None, uses the first connected card.
#[frb]
pub fn wallet_add_yubikey_gpg_ref(
    master_hex: String,
    label: String,
    pin: String,
    card_ident: Option<String>,
) -> anyhow::Result<()> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = (master_hex, label, pin, card_ident);
        anyhow::bail!("YubiKey PC/SC is not supported on mobile platforms");
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        use p43::sync_store::KeyRef;
        use p43::wallet::{WalletPayload, YubikeyGpgRef};
        use serde_bytes::ByteBuf;

        // Select card and get its AID.
        let cards = p43::pkcs11::card::list_connected_cards()?;
        anyhow::ensure!(!cards.is_empty(), "no OpenPGP card connected");
        let card = if let Some(ident) = card_ident {
            cards
                .into_iter()
                .find(|c| c.ident == ident)
                .ok_or_else(|| anyhow::anyhow!("card not found"))?
        } else {
            cards.into_iter().next().unwrap()
        };

        let wallet = open_wallet()?;
        let root_key = master_key(&master_hex)?;
        let payload = WalletPayload::YubikeyGpgRef(YubikeyGpgRef {
            version: 1,
            card_fingerprint: card.ident.clone(),
            label,
            pin,
            auth_pubkey_wire: None,
            enabled: true,
        });
        // Use card ident as fingerprint, direct key_ref from gate-key store.
        let store = open_gate_key_store()?;
        let ids = store.list()?;
        anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
        let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
        let key_ref = KeyRef::Direct {
            gate_key_id: ByteBuf::from(id_bytes),
        };
        wallet.put(
            &card.ident,
            "yubikey-gpg",
            &payload,
            &root_key,
            key_ref,
            "ui",
        )
    }
}

/// Add a YubiKey FIDO2 card reference to the wallet (card AID + PIN).
///
/// This alone cannot sign — import an `sk-*` stub with
/// [`wallet_import_yubikey_fido_sk`] to attach a credential and enable SSH
/// signing via CTAP2 on the connected device.
#[frb]
pub fn wallet_add_yubikey_fido_ref(
    master_hex: String,
    label: String,
    pin: String,
    card_ident: Option<String>,
) -> anyhow::Result<()> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = (master_hex, label, pin, card_ident);
        anyhow::bail!("YubiKey PC/SC is not supported on mobile platforms");
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        use p43::sync_store::KeyRef;
        use p43::wallet::{WalletPayload, YubikeyFidoRef};
        use serde_bytes::ByteBuf;

        let cards = p43::pkcs11::card::list_connected_cards()?;
        anyhow::ensure!(!cards.is_empty(), "no YubiKey card connected");
        let card = if let Some(ident) = card_ident {
            cards
                .into_iter()
                .find(|c| c.ident == ident)
                .ok_or_else(|| anyhow::anyhow!("card not found"))?
        } else {
            cards.into_iter().next().unwrap()
        };

        let wallet = open_wallet()?;
        let root_key = master_key(&master_hex)?;
        let payload = WalletPayload::YubikeyFido(YubikeyFidoRef {
            version: 1,
            card_fingerprint: card.ident.clone(),
            label,
            pin,
            credential_id: None,
            application: None,
            public_key: None,
            fido_path: None,
            enabled: true,
        });
        let store = open_gate_key_store()?;
        let ids = store.list()?;
        anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
        let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
        let key_ref = KeyRef::Direct {
            gate_key_id: ByteBuf::from(id_bytes),
        };
        wallet.put(
            &card.ident,
            "yubikey-fido",
            &payload,
            &root_key,
            key_ref,
            "ui",
        )
    }
}

/// Import an existing OpenSSH `sk-*` security-key stub as a signable
/// `yubikey-fido` credential.
///
/// Extracts the FIDO credential handle, application and SSH public key from
/// the private-key file (`id_ed25519_sk` / `id_ecdsa_sk`), then stores them in
/// the wallet. The YubiKey stays the key holder — signing uses CTAP2 on the
/// device. Returns the SSH `SHA256:…` fingerprint.
#[frb]
pub fn wallet_import_yubikey_fido_sk(
    master_hex: String,
    private_key_bytes: Vec<u8>,
    key_passphrase: Option<String>,
    fido_pin: Option<String>,
    card_ident: Option<String>,
    label: String,
) -> anyhow::Result<String> {
    use p43::sync_store::KeyRef;
    use p43::wallet::{WalletPayload, YubikeyFidoRef};
    use serde_bytes::ByteBuf;

    let mut sk = ssh_key::PrivateKey::from_openssh(&private_key_bytes)
        .map_err(|e| anyhow::anyhow!("cannot parse SSH key: {e}"))?;
    if sk.is_encrypted() {
        let pass = key_passphrase.ok_or_else(|| anyhow::anyhow!("key is passphrase-protected"))?;
        sk = sk
            .decrypt(pass.as_bytes())
            .map_err(|e| anyhow::anyhow!("SSH key decryption failed: {e}"))?;
    }

    let (credential_id, application, public_key) = {
        let kd = sk.key_data();
        if let Some(k) = kd.sk_ed25519() {
            (
                k.key_handle().to_vec(),
                k.public().application().to_owned(),
                ssh_key::PublicKey::from(k.public().clone())
                    .to_bytes()
                    .map_err(|e| anyhow::anyhow!("encode sk pubkey: {e}"))?,
            )
        } else if let Some(k) = kd.sk_ecdsa_p256() {
            (
                k.key_handle().to_vec(),
                k.public().application().to_owned(),
                ssh_key::PublicKey::from(k.public().clone())
                    .to_bytes()
                    .map_err(|e| anyhow::anyhow!("encode sk pubkey: {e}"))?,
            )
        } else {
            anyhow::bail!(
                "not an OpenSSH sk-* security key (found {:?})",
                kd.algorithm()
            );
        }
    };

    let public = ssh_key::PublicKey::from_bytes(&public_key)
        .map_err(|e| anyhow::anyhow!("parse sk pubkey: {e}"))?;
    let fingerprint = public.fingerprint(Default::default()).to_string();

    // An imported stub doesn't name its device; if exactly one FIDO key is
    // connected, remember it so signage can target it later.
    let fido_path: Option<String> = {
        #[cfg(target_os = "macos")]
        {
            p43::fido2::host::list_fido_device_paths()
                .ok()
                .and_then(|p| {
                    if p.len() == 1 {
                        p.into_iter().next()
                    } else {
                        None
                    }
                })
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    };

    let payload = WalletPayload::YubikeyFido(YubikeyFidoRef {
        version: 1,
        card_fingerprint: card_ident.unwrap_or_else(|| "fido".to_owned()),
        label: if label.trim().is_empty() {
            fingerprint.clone()
        } else {
            label.trim().to_owned()
        },
        pin: fido_pin.unwrap_or_default(),
        credential_id: Some(ByteBuf::from(credential_id)),
        application: Some(application),
        public_key: Some(ByteBuf::from(public_key)),
        fido_path,
        enabled: true,
    });
    let fp_component = match &payload {
        WalletPayload::YubikeyFido(r) => r.chain_component(),
        _ => unreachable!(),
    };

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.put(
        &fp_component,
        "yubikey-fido",
        &payload,
        &root_key,
        key_ref,
        "ui",
    )?;
    Ok(fingerprint)
}

/// Enroll a fresh SSH `sk-*` credential on a connected YubiKey via CTAP2
/// `makeCredential`, and store it as a signable `yubikey-fido` entry.
///
/// The user must touch the key during enrollment. macOS only for now.
/// Returns the SSH `SHA256:…` fingerprint.
#[frb]
pub fn wallet_enroll_yubikey_fido(
    master_hex: String,
    label: String,
    pin: Option<String>,
    card_ident: Option<String>,
) -> anyhow::Result<String> {
    #[cfg(target_os = "macos")]
    {
        use p43::sync_store::KeyRef;
        use p43::wallet::{WalletPayload, YubikeyFidoRef};
        use serde_bytes::ByteBuf;

        // YubiKeys with `alwaysUv` reject makeCredential without the FIDO2 PIN.
        let pin = pin.unwrap_or_default();
        anyhow::ensure!(
            !pin.trim().is_empty(),
            "FIDO2 PIN is required to enroll on this YubiKey"
        );

        let enrollment = p43::fido2::host::enroll_ssh_sk(
            p43::fido2::DEFAULT_APPLICATION,
            &label,
            Some(pin.as_str()),
        )?;
        let public = ssh_key::PublicKey::from_bytes(&enrollment.public_key_wire)
            .map_err(|e| anyhow::anyhow!("parse enrolled pubkey: {e}"))?;
        let fingerprint = public.fingerprint(Default::default()).to_string();

        let payload = WalletPayload::YubikeyFido(YubikeyFidoRef {
            version: 1,
            card_fingerprint: card_ident.unwrap_or_else(|| "fido".to_owned()),
            label: if label.trim().is_empty() {
                fingerprint.clone()
            } else {
                label.trim().to_owned()
            },
            pin,
            credential_id: Some(ByteBuf::from(enrollment.credential_id)),
            application: Some(p43::fido2::DEFAULT_APPLICATION.to_owned()),
            public_key: Some(ByteBuf::from(enrollment.public_key_wire)),
            fido_path: Some(enrollment.device_path),
            enabled: true,
        });
        let fp_component = match &payload {
            WalletPayload::YubikeyFido(r) => r.chain_component(),
            _ => unreachable!(),
        };

        let wallet = open_wallet()?;
        let root_key = master_key(&master_hex)?;
        let store = open_gate_key_store()?;
        let ids = store.list()?;
        anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
        let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
        let key_ref = KeyRef::Direct {
            gate_key_id: ByteBuf::from(id_bytes),
        };
        wallet.put(
            &fp_component,
            "yubikey-fido",
            &payload,
            &root_key,
            key_ref,
            "ui",
        )?;
        Ok(fingerprint)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (master_hex, label, pin, card_ident);
        anyhow::bail!("in-app YubiKey enrollment is only implemented on macOS so far")
    }
}

/// Add an SSH private key to the wallet.
///
/// [private_key_bytes] is the raw OpenSSH private key file content.
/// If the key is passphrase-protected, provide [ssh_passphrase].
/// The key is decrypted before storage — the wallet AES-GCM is the outer protection.
#[frb]
pub fn wallet_add_ssh_key(
    master_hex: String,
    private_key_bytes: Vec<u8>,
    ssh_passphrase: Option<String>,
    comment: Option<String>,
) -> anyhow::Result<String> {
    use p43::sync_store::KeyRef;
    use p43::wallet::{SshKey, WalletPayload};
    use serde_bytes::ByteBuf;

    let mut sk = ssh_key::PrivateKey::from_openssh(&private_key_bytes)
        .map_err(|e| anyhow::anyhow!("cannot parse SSH key: {e}"))?;

    if sk.is_encrypted() {
        let pass = ssh_passphrase.ok_or_else(|| anyhow::anyhow!("key is passphrase-protected"))?;
        sk = sk
            .decrypt(pass.as_bytes())
            .map_err(|e| anyhow::anyhow!("SSH key decryption failed: {e}"))?;
    }

    let fingerprint = sk.public_key().fingerprint(Default::default()).to_string();
    let resolved_comment = comment.unwrap_or_else(|| sk.comment().to_owned());
    let decrypted = sk
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("re-encode: {e}"))?;

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let payload = WalletPayload::SshKey(SshKey {
        version: 1,
        private_key: ByteBuf::from(decrypted.as_bytes()),
        comment: resolved_comment,
        enabled: true,
    });
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.put(&fingerprint, "ssh-key", &payload, &root_key, key_ref, "ui")?;
    Ok(fingerprint)
}

/// Add a **software** FIDO2 security-key credential to the wallet.
///
/// Generates a fresh Ed25519 seed and credential handle and stores them in a
/// `fido2-key` entry.  The resulting key is an OpenSSH `sk-ssh-ed25519` key
/// that signs via the software authenticator — no hardware involved.  Returns
/// the SSH `SHA256:…` fingerprint.
#[frb]
pub fn wallet_add_software_fido2(master_hex: String, label: String) -> anyhow::Result<String> {
    use p43::sync_store::KeyRef;
    use p43::wallet::{Fido2Key, WalletPayload};
    use serde_bytes::ByteBuf;

    let (auth, credential_id) =
        p43::fido2::SoftwareFido2::generate(p43::fido2::DEFAULT_APPLICATION)?;
    let public_key = auth.public_key_wire()?;
    let ssh_fingerprint = auth.ssh_fingerprint()?;
    let fp_component = p43::wallet::content_fingerprint(&public_key);
    let comment = {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            ssh_fingerprint.clone()
        } else {
            trimmed.to_owned()
        }
    };

    let payload = WalletPayload::Fido2Key(Fido2Key {
        version: 1,
        application: p43::fido2::DEFAULT_APPLICATION.to_owned(),
        credential_id: ByteBuf::from(credential_id),
        ed25519_seed: ByteBuf::from(auth.seed().to_vec()),
        public_key: ByteBuf::from(public_key),
        comment,
        enabled: true,
    });

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.put(
        &fp_component,
        "fido2-key",
        &payload,
        &root_key,
        key_ref,
        "ui",
    )?;
    Ok(ssh_fingerprint)
}

// ── Wallet credential detail + remove ─────────────────────────────────────────

/// Detail view of a single wallet credential.
pub struct WalletCredentialDetail {
    /// `"yubikey-gpg"` or `"ssh-key"`.
    pub kind: String,
    /// Human-readable label / comment.
    pub label: String,
    /// Card AID (yubikey-gpg) or `SHA256:…` fingerprint (ssh-key).
    pub display_id: String,
    /// Full OpenSSH `authorized_keys` line.
    pub pubkey_text: Option<String>,
    /// Armored OpenPGP public key packet (derived from the SSH key bytes).
    pub pgp_armored: Option<String>,
}

/// Read the full detail for a single wallet entry identified by its chain name.
#[frb]
pub fn wallet_get_credential(
    master_hex: String,
    chain_name: String,
) -> anyhow::Result<WalletCredentialDetail> {
    use p43::wallet::{ChainName, KeyCredential, KeySlot, WalletPayload};

    let cn = ChainName::from_chain_name(&chain_name)
        .ok_or_else(|| anyhow::anyhow!("invalid chain name: {chain_name}"))?;
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;

    let payload = wallet
        .get(&cn.fingerprint, &cn.kind, &root_key)?
        .ok_or_else(|| anyhow::anyhow!("wallet entry not found: {chain_name}"))?;

    match payload {
        WalletPayload::YubikeyGpgRef(r) => {
            // Try to read the auth-slot public key live from the card.
            // Gracefully degrade to None when the card is absent.
            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            let pubkey_text = r.pubkey_openssh_string(KeySlot::Auth).ok();
            #[cfg(any(target_os = "ios", target_os = "android"))]
            let pubkey_text: Option<String> = None;

            Ok(WalletCredentialDetail {
                kind: "yubikey-gpg".into(),
                label: r.label.clone(),
                display_id: r.card_fingerprint.clone(),
                pubkey_text,
                pgp_armored: None, // card PGP key shown via wallet_get_yubikey_info
            })
        }
        WalletPayload::SshKey(k) => {
            // pubkey_openssh_string uses the KeyCredential trait — no
            // duplicate key-parsing logic here.
            let pubkey_text = k.pubkey_openssh_string(KeySlot::Auth)?;
            // Derive the SHA-256 fingerprint from the same public key bytes.
            let raw = k.pubkey_bytes(KeySlot::Auth)?;
            let pk = ssh_key::PublicKey::from_bytes(&raw)
                .map_err(|e| anyhow::anyhow!("deserialize pubkey: {e}"))?;
            let fp = pk.fingerprint(Default::default()).to_string();
            let comment = if k.comment.is_empty() {
                pk.comment().to_owned()
            } else {
                k.comment.clone()
            };
            Ok(WalletCredentialDetail {
                kind: "ssh-key".into(),
                label: comment,
                display_id: fp,
                pubkey_text: Some(pubkey_text),
                pgp_armored: None, // SSH keys don't have a native OpenPGP representation
            })
        }
        WalletPayload::PgpKey(k) => {
            let pubkey_text = p43::pgp_ops::load_secret_cert_from_bytes(&k.key_bytes)
                .and_then(|key| p43::pgp_ops::pubkey_armored(&key))
                .ok();
            Ok(WalletCredentialDetail {
                kind: "pgp-key".into(),
                label: k.label.clone(),
                display_id: k.label.clone(),
                pubkey_text,
                pgp_armored: None, // pgp-key detail is handled by wallet_get_pgp_key_info
            })
        }
        WalletPayload::AuthorityKey(a) => {
            let ed_pub = p43::bus::authority::AuthorityKey::from_scalars(
                &a.ed25519_scalar,
                &a.x25519_scalar,
            )
            .map(|k| hex::encode(k.authority_pub().ed25519_pub))
            .unwrap_or_default();
            Ok(WalletCredentialDetail {
                kind: "authority-key".into(),
                label: "Bus authority".into(),
                display_id: ed_pub,
                pubkey_text: None,
                pgp_armored: None,
            })
        }
        WalletPayload::DeviceId(d) => Ok(WalletCredentialDetail {
            kind: "device-id".into(),
            label: d.label.clone(),
            display_id: d.device_id.clone(),
            pubkey_text: None,
            pgp_armored: None,
        }),
        WalletPayload::CertifiedDeviceId(d) => Ok(WalletCredentialDetail {
            kind: "certified-device-id".into(),
            label: d.label.clone(),
            display_id: d.device_id.clone(),
            pubkey_text: None,
            pgp_armored: None,
        }),
        WalletPayload::Fido2Key(k) => {
            let pk = ssh_key::PublicKey::from_bytes(&k.public_key)
                .map_err(|e| anyhow::anyhow!("deserialize fido2 pubkey: {e}"))?;
            let pubkey_text = pk
                .to_openssh()
                .map_err(|e| anyhow::anyhow!("encode fido2 pubkey: {e}"))?;
            Ok(WalletCredentialDetail {
                kind: "fido2-key".into(),
                label: if k.comment.is_empty() {
                    pk.fingerprint(Default::default()).to_string()
                } else {
                    k.comment.clone()
                },
                display_id: pk.fingerprint(Default::default()).to_string(),
                pubkey_text: Some(pubkey_text),
                pgp_armored: None,
            })
        }
        WalletPayload::YubikeyFido(r) => {
            if let Some(pk_bytes) = &r.public_key {
                let pk = ssh_key::PublicKey::from_bytes(pk_bytes)
                    .map_err(|e| anyhow::anyhow!("parse yubikey-fido pubkey: {e}"))?;
                let fingerprint = pk.fingerprint(Default::default()).to_string();
                let pubkey_text = pk
                    .to_openssh()
                    .map_err(|e| anyhow::anyhow!("encode yubikey-fido pubkey: {e}"))?;
                Ok(WalletCredentialDetail {
                    kind: "yubikey-fido".into(),
                    label: if r.label.is_empty() {
                        fingerprint.clone()
                    } else {
                        r.label.clone()
                    },
                    display_id: fingerprint,
                    pubkey_text: Some(pubkey_text),
                    pgp_armored: None,
                })
            } else {
                Ok(WalletCredentialDetail {
                    kind: "yubikey-fido".into(),
                    label: r.label.clone(),
                    display_id: r.card_fingerprint.clone(),
                    pubkey_text: None,
                    pgp_armored: None,
                })
            }
        }
        WalletPayload::KeyOrder(_) => Ok(WalletCredentialDetail {
            kind: "key-order".into(),
            label: "Key order".into(),
            display_id: "default".into(),
            pubkey_text: None,
            pgp_armored: None,
        }),
    }
}

/// Tombstone a wallet entry by chain name (irreversible on the append-only store).
#[frb]
/// Import an armored OpenPGP secret key into the wallet.
///
/// The key is stored **unencrypted** — the gate-key AES-GCM is the outer
/// protection.  If the key on disk is passphrase-protected, supply
/// `passphrase` to decrypt it before storage (so no passphrase is ever needed
/// at use time).
#[frb]
pub fn wallet_add_pgp_key(
    master_hex: String,
    key_armored: String,
    passphrase: Option<String>,
    label: Option<String>,
) -> anyhow::Result<()> {
    use p43::sync_store::KeyRef;
    use p43::wallet::{FilePgpKey, WalletPayload};
    use serde_bytes::ByteBuf;

    // Parse the key and derive the label.
    let tsk = p43::pgp_ops::load_secret_cert_from_bytes(key_armored.as_bytes())?;

    let resolved_passphrase = passphrase.unwrap_or_default();

    // Verify the passphrase works before storing — a wrong or missing passphrase
    // would silently persist and only fail at sign/decrypt time otherwise.
    p43::pgp_ops::verify_passphrase(&tsk, &resolved_passphrase)
        .map_err(|e| anyhow::anyhow!("{e}\n\nIf the key is encrypted, supply its passphrase."))?;

    let resolved_label = label.unwrap_or_else(|| {
        tsk.details
            .users
            .first()
            .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
            .unwrap_or_else(|| "pgp-key".to_string())
    });

    let payload = WalletPayload::PgpKey(FilePgpKey {
        version: 1,
        key_bytes: ByteBuf::from(key_armored.as_bytes().to_vec()),
        passphrase: resolved_passphrase,
        label: resolved_label.clone(),
    });

    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };

    // Sanitise label for use as chain fingerprint component.
    let fp: String = resolved_label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    wallet.put(&fp, "pgp-key", &payload, &root_key, key_ref, "ui")
}

/// Full detail for a wallet PGP key — UID, algorithm, subkeys, armored pubkey.
///
/// Reuses [`SubkeyInfo`] so the Dart detail sheet can render the same
/// subkey UI without needing new generated types.
pub struct WalletPgpKeyInfo {
    pub uid: String,
    pub algo: String,
    pub fingerprint: String,
    pub subkeys: Vec<SubkeyInfo>,
    pub pubkey_armored: String,
}

/// Load PGP key metadata from a wallet `pgp-key` chain for the detail sheet.
#[frb]
pub fn wallet_get_pgp_key_info(
    master_hex: String,
    chain_name: String,
) -> anyhow::Result<WalletPgpKeyInfo> {
    use p43::wallet::{ChainName, WalletPayload};

    let cn = ChainName::from_chain_name(&chain_name)
        .ok_or_else(|| anyhow::anyhow!("invalid chain name: {chain_name}"))?;
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;

    let payload = wallet
        .get(&cn.fingerprint, &cn.kind, &root_key)?
        .ok_or_else(|| anyhow::anyhow!("wallet entry not found: {chain_name}"))?;

    let key_bytes = match payload {
        WalletPayload::PgpKey(k) => k.key_bytes.clone(),
        other => anyhow::bail!("expected pgp-key, got {}", other.kind()),
    };

    let tsk = p43::pgp_ops::load_secret_cert_from_bytes(&key_bytes)?;

    let uid = tsk
        .details
        .users
        .first()
        .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
        .unwrap_or_default();

    let algo = p43::pgp_ops::key_algo_string(&tsk);
    let fp = p43::pgp_ops::key_fingerprint_hex(&tsk);

    let subkeys = p43::pgp_ops::extract_subkey_meta(&tsk, &uid)
        .into_iter()
        .map(|m| SubkeyInfo {
            role: m.role,
            algo: m.algo,
            openssh_key: m.openssh_key,
        })
        .collect();

    let pubkey_armored = p43::pgp_ops::pubkey_armored(&tsk)?;
    Ok(WalletPgpKeyInfo {
        uid,
        algo,
        fingerprint: fp,
        subkeys,
        pubkey_armored,
    })
}

/// Read all three card slots for a `yubikey-gpg` wallet entry and return them
/// in the same [`WalletPgpKeyInfo`] shape used by PGP keys.
///
/// Each slot becomes a [`SubkeyInfo`] with its SSH public key (where the card
/// algorithm has an SSH equivalent).  The card must be connected; slots that
/// cannot be read are silently omitted rather than failing the whole call.
#[frb]
pub fn wallet_get_yubikey_info(
    master_hex: String,
    chain_name: String,
) -> anyhow::Result<WalletPgpKeyInfo> {
    use p43::wallet::{ChainName, WalletPayload};

    let cn = ChainName::from_chain_name(&chain_name)
        .ok_or_else(|| anyhow::anyhow!("invalid chain name: {chain_name}"))?;
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;

    let payload = wallet
        .get(&cn.fingerprint, &cn.kind, &root_key)?
        .ok_or_else(|| anyhow::anyhow!("wallet entry not found: {chain_name}"))?;

    let r = match payload {
        WalletPayload::YubikeyGpgRef(r) => r,
        other => anyhow::bail!("expected yubikey-gpg, got {}", other.kind()),
    };

    // Try to read each slot; skip silently when the card is absent.
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let slots = p43::pkcs11::ops::read_card_slot_info(&r.card_fingerprint, &r.label)?;

        if slots.is_empty() {
            anyhow::bail!(
                "No key slots found on card {} — is any key loaded?",
                r.card_fingerprint
            );
        }

        // Use the sign slot's PGP-armored public key as the "pubkey_armored"
        // (single raw packet — not a full cert, but useful for sharing).
        let sign_armored = slots
            .iter()
            .find(|s| s.role == "sign")
            .and_then(|s| s.pgp_armored.clone())
            .or_else(|| slots.first().and_then(|s| s.pgp_armored.clone()))
            .unwrap_or_default();

        let subkeys: Vec<SubkeyInfo> = slots
            .into_iter()
            .map(|s| SubkeyInfo {
                role: s.role,
                algo: s.algo,
                openssh_key: s.openssh_key,
            })
            .collect();

        let primary_algo = subkeys.first().map(|s| s.algo.clone()).unwrap_or_default();
        Ok(WalletPgpKeyInfo {
            uid: r.label.clone(),
            algo: primary_algo,
            fingerprint: r.card_fingerprint.clone(),
            subkeys,
            pubkey_armored: sign_armored,
        })
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        use p43::pkcs11::apdu_backend::{read_card_slot_info_from_card, ApduCardBackend};

        let transmit = make_nfc_transmit_fn()?;
        let mut card = ApduCardBackend::open_card(transmit)?;
        let slots = read_card_slot_info_from_card(&mut card, &r.label)?;

        if slots.is_empty() {
            anyhow::bail!(
                "No key slots found on card {} — is any key loaded?",
                r.card_fingerprint
            );
        }

        // Cache the Auth slot SSH wire public key on the wallet entry so
        // `ssh-add -l` can advertise this YubiKey without requiring an NFC tap.
        if let Some(auth_ssh) = slots
            .iter()
            .find(|s| s.role == "auth")
            .and_then(|s| s.openssh_key.as_deref())
        {
            if let Ok(pk) = ssh_key::PublicKey::from_openssh(auth_ssh) {
                if let Ok(wire) = pk.to_bytes() {
                    if r.auth_pubkey_wire.as_deref() != Some(wire.as_slice()) {
                        let mut updated = r.clone();
                        updated.auth_pubkey_wire = Some(wire);
                        if let Ok(store) = open_gate_key_store() {
                            if let Ok(ids) = store.list() {
                                if let Some(first_id) = ids.first() {
                                    if let Ok(id_bytes) =
                                        hex::decode(first_id.trim_start_matches("gate-"))
                                    {
                                        let key_ref = p43::sync_store::KeyRef::Direct {
                                            gate_key_id: serde_bytes::ByteBuf::from(id_bytes),
                                        };
                                        let _ = wallet.put(
                                            &cn.fingerprint,
                                            &cn.kind,
                                            &WalletPayload::YubikeyGpgRef(updated),
                                            &root_key,
                                            key_ref,
                                            "ui",
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let sign_armored = slots
            .iter()
            .find(|s| s.role == "sign")
            .and_then(|s| s.pgp_armored.clone())
            .or_else(|| slots.first().and_then(|s| s.pgp_armored.clone()))
            .unwrap_or_default();

        let subkeys: Vec<SubkeyInfo> = slots
            .into_iter()
            .map(|s| SubkeyInfo {
                role: s.role,
                algo: s.algo,
                openssh_key: s.openssh_key,
            })
            .collect();

        let primary_algo = subkeys.first().map(|s| s.algo.clone()).unwrap_or_default();
        Ok(WalletPgpKeyInfo {
            uid: r.label.clone(),
            algo: primary_algo,
            fingerprint: r.card_fingerprint.clone(),
            subkeys,
            pubkey_armored: sign_armored,
        })
    }
}

/// Tombstone a wallet entry by chain name (irreversible on the append-only store).
#[frb]
pub fn wallet_remove_entry(master_hex: String, chain_name: String) -> anyhow::Result<()> {
    use p43::sync_store::KeyRef;
    use p43::wallet::ChainName;
    use serde_bytes::ByteBuf;

    let cn = ChainName::from_chain_name(&chain_name)
        .ok_or_else(|| anyhow::anyhow!("invalid chain name: {chain_name}"))?;
    let wallet = open_wallet()?;
    let root_key = master_key(&master_hex)?;
    let store = open_gate_key_store()?;
    let ids = store.list()?;
    anyhow::ensure!(!ids.is_empty(), "no gate-key configured");
    let id_bytes = hex::decode(ids[0].trim_start_matches("gate-"))?;
    let key_ref = KeyRef::Direct {
        gate_key_id: ByteBuf::from(id_bytes),
    };
    wallet.delete(&cn.fingerprint, &cn.kind, &root_key, key_ref, "ui")
}
