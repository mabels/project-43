use anyhow::{Context, Result};
use matrix_sdk::{
    authentication::matrix::MatrixSession, config::SyncSettings, store::RoomLoadSettings, Client,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

// ── Sync helpers ──────────────────────────────────────────────────────────────

/// A one-shot sync that returns immediately instead of long-polling.
///
/// `SyncSettings::default()` leaves `timeout` unset, which tells the server to
/// wait up to ~30 s for new events before replying.  Setting it to zero makes
/// the server return straight away, so commands like `send` or `rooms` don't
/// pay a multi-second penalty just to hydrate local state.
fn quick_sync() -> SyncSettings {
    SyncSettings::default().timeout(Duration::ZERO)
}

// ── SavedConfig ───────────────────────────────────────────────────────────────

/// Everything needed to reconnect across sessions, persisted as JSON.
///
/// Stored at `~/.config/project-43/matrix-config.json`.
#[derive(Serialize, Deserialize)]
pub struct SavedConfig {
    /// Matrix homeserver URL, e.g. `https://matrix.org`.
    pub homeserver: String,
    /// Fully-qualified Matrix user ID, e.g. `@alice:matrix.org`.
    pub user_id: String,
    /// SDK session tokens (access token, device ID, etc.).
    pub session: MatrixSession,
    /// The Matrix room ID used by `p43 ssh-agent` for proxying requests.
    ///
    /// Set by `p43 matrix join` unless `--skip-session` is passed.
    /// `p43 ssh-agent` reads this so `--room` is not required on every invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_room: Option<String>,
    /// The last `next_batch` sync token seen while the agent was listening in
    /// `agent_room`.  Passed back as `since` on the next agent start so only
    /// messages that arrived after the previous session are replayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_since: Option<String>,
}

// ── MatrixConfig ──────────────────────────────────────────────────────────────

/// Paths derived from the store directory.
pub struct MatrixConfig {
    /// Path where [`SavedConfig`] is persisted.
    pub config_path: PathBuf,
    /// Directory for the persistent crypto store (Olm/Megolm keys).
    /// Used when the binary is built with the `e2e-encryption` feature.
    pub crypto_store_path: PathBuf,
}

impl MatrixConfig {
    /// Build from the key-store directory.  Runtime files land in the
    /// *parent* of the store dir (e.g. `~/.config/project-43/`) alongside
    /// the SSH agent socket.
    pub fn from_store_dir(store_dir: &Path) -> Self {
        let base = store_dir.parent().unwrap_or(store_dir);
        Self {
            config_path: base.join("matrix-config.json"),
            crypto_store_path: base.join("matrix-crypto"),
        }
    }
}

// ── Config persistence ────────────────────────────────────────────────────────

/// Persist a [`SavedConfig`] to disk as pretty-printed JSON.
pub fn save_config(config: &SavedConfig, path: &Path) -> Result<()> {
    let json = serde_json::to_string_pretty(config).context("Failed to serialise Matrix config")?;
    std::fs::write(path, json)
        .with_context(|| format!("Failed to write Matrix config to {}", path.display()))
}

/// Load a previously saved [`SavedConfig`] from disk.
///
/// Returns `None` if the file does not exist yet.
pub fn load_config(path: &Path) -> Result<Option<SavedConfig>> {
    if !path.exists() {
        return Ok(None);
    }
    let json = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read Matrix config from {}", path.display()))?;
    let config: SavedConfig =
        serde_json::from_str(&json).context("Failed to deserialise Matrix config")?;
    Ok(Some(config))
}

// ── Client builder ────────────────────────────────────────────────────────────

/// Build a [`Client`] pointed at `homeserver_url`.
///
/// When compiled with the `e2e-encryption` feature (the default) the client
/// is backed by a persistent SQLite store so that Olm keys survive across
/// sessions.
async fn build_client(homeserver_url: &str, cfg: &MatrixConfig) -> Result<Client> {
    let builder = Client::builder().homeserver_url(homeserver_url);

    // `sqlite_store` is gated on matrix-sdk's `sqlite` feature, which is
    // activated by our `e2e-encryption` feature.  The store persists both
    // room state and Olm/Megolm keys across sessions.
    #[cfg(feature = "e2e-encryption")]
    let builder = builder.sqlite_store(&cfg.crypto_store_path, None);

    let client: Client = builder
        .build()
        .await
        .context("Failed to build Matrix client")?;

    Ok(client)
}

// ── Login ─────────────────────────────────────────────────────────────────────

/// Returns `true` when any error in `e`'s cause chain mentions a crypto-store
/// device-ID mismatch.
///
/// `anyhow::Error::to_string()` returns only the *outermost* context string,
/// so we must walk the full `chain()` to find the message that lives deeper.
fn stale_crypto_store(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .to_string()
            .contains("account in the store doesn't match")
    })
}

/// Full password login.
///
/// Saves homeserver, user ID and session tokens to [`MatrixConfig::config_path`]
/// so that [`restore`] can reconnect without any arguments.
pub async fn login(
    homeserver_url: &str,
    username: &str,
    password: &str,
    cfg: &MatrixConfig,
) -> Result<Client> {
    match do_login(homeserver_url, username, password, cfg).await {
        Ok(client) => Ok(client),
        Err(e) if stale_crypto_store(&e) => {
            // The crypto store holds keys for a different device — this
            // happens when the config was deleted (e.g. manual logout) but
            // the store was not, or when Element resets the session.
            // Clear it and try once more.
            if cfg.crypto_store_path.exists() {
                std::fs::remove_dir_all(&cfg.crypto_store_path).with_context(|| {
                    format!(
                        "Stale crypto store at {} could not be removed",
                        cfg.crypto_store_path.display()
                    )
                })?;
            }
            do_login(homeserver_url, username, password, cfg)
                .await
                .context("Matrix login failed after clearing stale crypto store")
        }
        Err(e) => Err(e),
    }
}

/// Single login attempt — builds a fresh client and authenticates.
async fn do_login(
    homeserver_url: &str,
    username: &str,
    password: &str,
    cfg: &MatrixConfig,
) -> Result<Client> {
    let client = build_client(homeserver_url, cfg).await?;

    let raw_host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let host = raw_host
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&raw_host);
    let default_base = std::env::var_os("HOME").map(|h| {
        std::path::PathBuf::from(h)
            .join(".config")
            .join("project-43")
    });
    let parent_dir = cfg.config_path.parent();
    let is_mobile = cfg!(any(target_os = "ios", target_os = "android"));
    let is_ui_app = is_mobile
        || std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.contains(".app/Contents/MacOS/")))
            .unwrap_or(false);
    let app_name = if is_ui_app { "p43" } else { "p43-ssh-agent" };
    let is_default_dir = is_mobile
        || match (parent_dir, &default_base) {
            (Some(p), Some(base)) => p == base || p == base.join("keys"),
            (None, _) => true,
            _ => false,
        };
    let mut display_name = match parent_dir {
        Some(p) if !is_default_dir => format!("{app_name} ({host} — {})", p.display()),
        _ => format!("{app_name} ({host})"),
    };
    if display_name.chars().count() > 100 {
        display_name = display_name.chars().take(100).collect();
    }

    let response = client
        .matrix_auth()
        .login_username(username, password)
        .initial_device_display_name(&display_name)
        .await
        .context("Matrix login failed")?;

    let saved = SavedConfig {
        homeserver: homeserver_url.to_owned(),
        user_id: response.user_id.to_string(),
        session: MatrixSession::from(&response),
        agent_room: None,
        agent_since: None,
    };

    save_config(&saved, &cfg.config_path)
        .context("Login succeeded but config could not be saved")?;

    // One sync so room state is populated and Olm keys are uploaded.
    client
        .sync_once(quick_sync())
        .await
        .context("Initial sync after login failed")?;

    Ok(client)
}

// ── Logout ────────────────────────────────────────────────────────────────────

/// Invalidate the current session on the homeserver (best-effort) and delete
/// all local state (config file + crypto store).
///
/// The crypto store is device-scoped: it cannot be reused after logout
/// because the next login receives a new device ID.  Leaving it behind
/// causes a mismatch error on the next `login` call.
///
/// If the session was already invalidated on the homeserver (e.g.
/// `M_UNKNOWN_TOKEN`), local state is still cleaned up so the user can log in
/// again without getting stuck.
pub async fn logout(cfg: &MatrixConfig) -> Result<()> {
    if let Ok(Some(saved)) = load_config(&cfg.config_path) {
        if let Ok(client) = build_client(&saved.homeserver, cfg).await {
            if client.restore_session(saved.session).await.is_ok() {
                // Best-effort server-side logout; ignore errors such as
                // 401 M_UNKNOWN_TOKEN when the session was already revoked.
                let _ = client.matrix_auth().logout().await;
            }
        }
    }

    if cfg.config_path.exists() {
        std::fs::remove_file(&cfg.config_path).with_context(|| {
            format!(
                "Logged out but could not remove {}",
                cfg.config_path.display()
            )
        })?;
    }

    // Remove the crypto store so a subsequent login starts with a clean
    // store matching the new device ID.
    if cfg.crypto_store_path.exists() {
        std::fs::remove_dir_all(&cfg.crypto_store_path).with_context(|| {
            format!(
                "Logged out but could not remove crypto store at {}",
                cfg.crypto_store_path.display()
            )
        })?;
    }

    Ok(())
}

// ── Restore ───────────────────────────────────────────────────────────────────

/// Restore a saved session.
///
/// Reads the homeserver URL and session tokens from [`MatrixConfig::config_path`].
/// Returns `None` if no config file exists yet — caller should prompt for
/// `p43 matrix login`.
pub async fn restore(cfg: &MatrixConfig) -> Result<Option<Client>> {
    let Some(saved) = load_config(&cfg.config_path)? else {
        return Ok(None);
    };

    let client = build_client(&saved.homeserver, cfg).await?;

    client
        .matrix_auth()
        .restore_session(saved.session, RoomLoadSettings::default())
        .await
        .context("Failed to restore Matrix session")?;

    // One sync to make room state available.
    client
        .sync_once(quick_sync())
        .await
        .context("Initial sync after restore failed")?;

    Ok(Some(client))
}
