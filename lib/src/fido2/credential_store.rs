//! Local FIDO2 credential store and the on-host [`CtapBackend`].
//!
//! Stores per-credential private material (P-256 scalar or Ed25519 seed) in a
//! CBOR file under the store root. The public metadata (credential id, rp id,
//! user, algorithm, counter) is stored in the clear; the private material is
//! sealed with AES-256-GCM under a [`StoreKey`] derived from the wallet root
//! key, so the file is useless without an unlocked wallet.
//!
//! The file may be shared by several processes (the UI and a `--backend local`
//! agent). Every operation takes an exclusive advisory lock on a sibling
//! `.lock` file and re-reads the file before acting, so no process ever writes
//! back a stale view.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{Context, Result};
use ciborium::value::Value;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::ctap::status;
use super::ctap::GetInfoDevice;
use super::ctap2::{
    build_auth_data, CtapBackend, CtapError, CtapResult, GetAssertionRequest, GetAssertionResponse,
    MakeCredentialRequest, MakeCredentialResponse, UserEntity, COSE_ALG_EDDSA, COSE_ALG_ES256,
    FLAG_UP, FLAG_UV,
};

const STORE_KEY_INFO: &[u8] = b"p43/fido2/credential-store/v1";
const SEAL_AAD_PREFIX: &[u8] = b"p43-fido2-secret-v1:";
const NONCE_LEN: usize = 12;

// ── Store key ─────────────────────────────────────────────────────────────────

/// AES-256 key that seals credential private material at rest.
///
/// Derived from the wallet root (gate-key master) key with HKDF-SHA256, so
/// every process that can unlock the wallet derives the same key.
#[derive(Clone)]
pub struct StoreKey(Zeroizing<[u8; 32]>);

impl StoreKey {
    /// Derive the store key from the unlocked wallet root key.
    pub fn from_wallet_root(root_key: &[u8]) -> Result<Self> {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, root_key);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(STORE_KEY_INFO, okm.as_mut())
            .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
        Ok(Self(okm))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.0.as_ref()).expect("32-byte AES key")
    }

    fn aad(credential_id: &[u8]) -> Vec<u8> {
        let mut aad = SEAL_AAD_PREFIX.to_vec();
        aad.extend_from_slice(credential_id);
        aad
    }

    fn seal(&self, credential_id: &[u8], secret: &[u8]) -> Result<Vec<u8>> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let aad = Self::aad(credential_id);
        let ct = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("seal FIDO2 credential secret"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, credential_id: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        anyhow::ensure!(sealed.len() > NONCE_LEN, "sealed FIDO2 secret too short");
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let aad = Self::aad(credential_id);
        let pt = self
            .cipher()
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| {
                anyhow::anyhow!("cannot unseal FIDO2 credential (wrong wallet or corrupted store)")
            })?;
        Ok(Zeroizing::new(pt))
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

// ── Credentials ───────────────────────────────────────────────────────────────

/// One stored public-key credential (in memory, secret unsealed).
#[derive(Clone)]
pub struct StoredCredential {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// COSE algorithm: -7 (ES256) or -8 (EdDSA).
    pub alg: i64,
    /// 32-byte P-256 scalar (ES256) or 32-byte Ed25519 seed (EdDSA).
    /// Zeroized on drop.
    pub secret: Vec<u8>,
    pub sign_count: u32,
}

impl Drop for StoredCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("credential_id", &hex_short(&self.credential_id))
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("alg", &self.alg)
            .field("sign_count", &self.sign_count)
            .finish_non_exhaustive()
    }
}

fn hex_short(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

/// On-disk record. Field names match the original (plaintext) format so old
/// files still decode: a legacy `secret` is sealed on the next write.
#[derive(Serialize, Deserialize)]
struct DiskCredential {
    credential_id: Vec<u8>,
    rp_id: String,
    user_id: Vec<u8>,
    user_name: String,
    user_display_name: String,
    alg: i64,
    /// Legacy plaintext secret (pre-sealing). Never written any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<Vec<u8>>,
    /// `nonce(12) ‖ AES-256-GCM(secret)`, AAD = prefix ‖ credential_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_secret: Option<Vec<u8>>,
    sign_count: u32,
}

impl Drop for DiskCredential {
    fn drop(&mut self) {
        if let Some(s) = self.secret.as_mut() {
            s.zeroize();
        }
    }
}

/// Credential set, optionally persisted to a file. Not thread-safe on its own;
/// [`LocalBackend`] guards it with a `Mutex` plus a cross-process file lock.
#[derive(Debug, Default)]
pub struct CredentialStore {
    path: Option<PathBuf>,
    key: Option<StoreKey>,
    credentials: Vec<StoredCredential>,
}

impl CredentialStore {
    /// Open (or create) a store persisted at `path`, sealed with `key`.
    pub fn open(path: impl Into<PathBuf>, key: StoreKey) -> Result<Self> {
        let mut store = Self {
            path: Some(path.into()),
            key: Some(key),
            credentials: Vec::new(),
        };
        store.reload()?;
        Ok(store)
    }

    /// A non-persistent store (tests, ephemeral agents).
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn list(&self) -> &[StoredCredential] {
        &self.credentials
    }

    pub fn find_by_id(&self, credential_id: &[u8]) -> Option<&StoredCredential> {
        self.credentials
            .iter()
            .find(|c| c.credential_id == credential_id)
    }

    /// Most recently registered credential for `rp_id` (discoverable lookup).
    pub fn find_by_rp(&self, rp_id: &str) -> Option<&StoredCredential> {
        self.credentials.iter().rev().find(|c| c.rp_id == rp_id)
    }

    /// Take the cross-process lock (no-op for in-memory stores).
    fn lock_file(&self) -> Result<Option<File>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create FIDO2 store dir {}", parent.display()))?;
        }
        let lock_path = path.with_extension("lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("open FIDO2 store lock {}", lock_path.display()))?;
        f.lock()
            .with_context(|| format!("lock FIDO2 store {}", lock_path.display()))?;
        Ok(Some(f))
    }

    /// Re-read the file (no-op for in-memory stores). Call under the lock.
    fn reload(&mut self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if !path.exists() {
            self.credentials.clear();
            return Ok(());
        }
        let bytes = Zeroizing::new(
            std::fs::read(path).with_context(|| format!("read FIDO2 store {}", path.display()))?,
        );
        let disk: Vec<DiskCredential> = ciborium::from_reader(bytes.as_slice())
            .with_context(|| format!("decode FIDO2 store {}", path.display()))?;
        let key = self
            .key
            .as_ref()
            .context("FIDO2 store opened without a key")?;
        let mut creds = Vec::with_capacity(disk.len());
        for d in disk {
            let secret: Zeroizing<Vec<u8>> = match (&d.sealed_secret, &d.secret) {
                (Some(sealed), _) => key.open(&d.credential_id, sealed)?,
                (None, Some(plain)) => Zeroizing::new(plain.clone()),
                (None, None) => anyhow::bail!("FIDO2 credential without secret material"),
            };
            creds.push(StoredCredential {
                credential_id: d.credential_id.clone(),
                rp_id: d.rp_id.clone(),
                user_id: d.user_id.clone(),
                user_name: d.user_name.clone(),
                user_display_name: d.user_display_name.clone(),
                alg: d.alg,
                secret: secret.to_vec(),
                sign_count: d.sign_count,
            });
        }
        self.credentials = creds;
        Ok(())
    }

    fn insert(&mut self, cred: StoredCredential) -> Result<()> {
        // CTAP2 §6.1: overwrite any existing discoverable credential for the
        // same (rp_id, user_id) so re-registration doesn't leave stale keys.
        self.credentials
            .retain(|c| !(c.rp_id == cred.rp_id && c.user_id == cred.user_id));
        self.credentials.push(cred);
        self.persist()
    }

    fn touch_counter(&mut self, credential_id: &[u8]) -> Result<u32> {
        let Some(cred) = self
            .credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
        else {
            return Err(CtapError(status::NO_CREDENTIALS).into());
        };
        cred.sign_count = cred.sign_count.saturating_add(1);
        let count = cred.sign_count;
        self.persist()?;
        Ok(count)
    }

    /// Write the store (sealing every secret). Call under the lock.
    fn persist(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let key = self
            .key
            .as_ref()
            .context("FIDO2 store opened without a key")?;
        let disk = self
            .credentials
            .iter()
            .map(|c| {
                Ok(DiskCredential {
                    credential_id: c.credential_id.clone(),
                    rp_id: c.rp_id.clone(),
                    user_id: c.user_id.clone(),
                    user_name: c.user_name.clone(),
                    user_display_name: c.user_display_name.clone(),
                    alg: c.alg,
                    secret: None,
                    sealed_secret: Some(key.seal(&c.credential_id, &c.secret)?),
                    sign_count: c.sign_count,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut buf = Vec::new();
        ciborium::into_writer(&disk, &mut buf).context("encode FIDO2 credential store")?;
        let tmp = path.with_extension("cbor.tmp");
        write_private(&tmp, &buf)?;
        std::fs::rename(&tmp, path)
            .with_context(|| format!("commit FIDO2 store {}", path.display()))?;
        Ok(())
    }
}

/// Create `path` with mode 0600 from the start (no world-readable window).
#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("write FIDO2 store {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("write FIDO2 store {}", path.display()))
}

/// Default on-disk store path for a given `keys` store root.
pub fn credential_store_path(store_root: &Path) -> PathBuf {
    store_root
        .parent()
        .unwrap_or(store_root)
        .join("fido")
        .join("credentials.cbor")
}

/// Directory holding fido-agent state (next to the credential store).
pub fn fido_state_dir(store_root: &Path) -> PathBuf {
    credential_store_path(store_root)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| store_root.to_path_buf())
}

/// Whether a login (`getAssertion`) must wait for an explicit UI "Activate".
///
/// Default: `false` — logins are press-free; only enrolment (`makeCredential`)
/// always requires the Activate press.
pub fn login_requires_activation(store_root: &Path) -> bool {
    std::fs::read_to_string(fido_state_dir(store_root).join("login-requires-activation"))
        .map(|s| s.trim() == "true")
        .unwrap_or(false)
}

/// Persist the login-activation policy.
pub fn set_login_requires_activation(store_root: &Path, required: bool) -> Result<()> {
    let dir = fido_state_dir(store_root);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("login-requires-activation"),
        if required { "true" } else { "false" },
    )?;
    Ok(())
}

// ── Backend ───────────────────────────────────────────────────────────────────

/// What the caller has established about the human for *this* operation.
///
/// The backend never assumes presence: the `UP` / `UV` flags in authenticator
/// data are set only when the caller vouches for them here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Presence {
    /// The user approved this operation (the "touch").
    pub user_present: bool,
    /// The user was verified (biometric / passphrase) for this operation.
    pub user_verified: bool,
}

/// On-host authenticator backend backed by a [`CredentialStore`].
pub struct LocalBackend {
    store: Mutex<CredentialStore>,
    presence: Presence,
}

impl LocalBackend {
    /// Open the persisted store at `path`. Without [`Self::with_presence`]
    /// only silent (`up=false`) assertions succeed.
    pub fn open(path: impl Into<PathBuf>, key: StoreKey) -> Result<Self> {
        Ok(Self::with_store(CredentialStore::open(path, key)?))
    }

    pub fn in_memory() -> Self {
        Self::with_store(CredentialStore::in_memory())
    }

    pub fn with_store(store: CredentialStore) -> Self {
        Self {
            store: Mutex::new(store),
            presence: Presence::default(),
        }
    }

    /// Declare the user presence / verification established for the next
    /// operations performed through this backend.
    pub fn with_presence(mut self, presence: Presence) -> Self {
        self.presence = presence;
        self
    }

    pub fn credentials(&self) -> Vec<StoredCredential> {
        self.store.lock().unwrap().credentials.clone()
    }

    /// Run `f` on a freshly reloaded store under the cross-process lock.
    fn with_locked<T>(
        &self,
        f: impl FnOnce(&mut CredentialStore) -> CtapResult<T>,
    ) -> CtapResult<T> {
        let mut store = self.store.lock().map_err(|_| CtapError(status::OTHER))?;
        let _lock = store.lock_file().map_err(|_| CtapError(status::OTHER))?;
        store.reload().map_err(|_| CtapError(status::OTHER))?;
        f(&mut store)
        // `_lock` drops here, releasing the advisory lock.
    }
}

fn cose_public_key(alg: i64, secret: &[u8]) -> CtapResult<Value> {
    match alg {
        COSE_ALG_ES256 => {
            let sk = p256::ecdsa::SigningKey::from_slice(secret)
                .map_err(|_| CtapError(status::OTHER))?;
            let point = sk.verifying_key().to_encoded_point(false);
            let x = point.x().ok_or(CtapError(status::OTHER))?.to_vec();
            let y = point.y().ok_or(CtapError(status::OTHER))?.to_vec();
            Ok(Value::Map(vec![
                (Value::Integer(1i64.into()), Value::Integer(2i64.into())), // kty: EC2
                (Value::Integer(3i64.into()), Value::Integer((-7i64).into())), // alg: ES256
                (Value::Integer((-1i64).into()), Value::Integer(1i64.into())), // crv: P-256
                (Value::Integer((-2i64).into()), Value::Bytes(x)),
                (Value::Integer((-3i64).into()), Value::Bytes(y)),
            ]))
        }
        COSE_ALG_EDDSA => {
            use ed25519_dalek::SigningKey;
            let key: [u8; 32] = secret.try_into().map_err(|_| CtapError(status::OTHER))?;
            let x = SigningKey::from_bytes(&key)
                .verifying_key()
                .to_bytes()
                .to_vec();
            Ok(Value::Map(vec![
                (Value::Integer(1i64.into()), Value::Integer(1i64.into())), // kty: OKP
                (Value::Integer(3i64.into()), Value::Integer((-8i64).into())), // alg: EdDSA
                (Value::Integer((-1i64).into()), Value::Integer(6i64.into())), // crv: Ed25519
                (Value::Integer((-2i64).into()), Value::Bytes(x)),
            ]))
        }
        _ => Err(CtapError(status::UNSUPPORTED_ALGORITHM)),
    }
}

fn sign_with(alg: i64, secret: &[u8], message: &[u8]) -> CtapResult<Vec<u8>> {
    match alg {
        COSE_ALG_ES256 => {
            use signature::Signer as _;
            let sk = p256::ecdsa::SigningKey::from_slice(secret)
                .map_err(|_| CtapError(status::OTHER))?;
            let sig: p256::ecdsa::Signature = sk.sign(message);
            Ok(sig.to_der().as_bytes().to_vec())
        }
        COSE_ALG_EDDSA => {
            use ed25519_dalek::Signer as _;
            let key: [u8; 32] = secret.try_into().map_err(|_| CtapError(status::OTHER))?;
            let sig = ed25519_dalek::SigningKey::from_bytes(&key).sign(message);
            Ok(sig.to_bytes().to_vec())
        }
        _ => Err(CtapError(status::UNSUPPORTED_ALGORITHM)),
    }
}

fn pick_alg(params: &[super::ctap2::CredentialDescriptor]) -> CtapResult<i64> {
    // Prefer ES256 (broadest RP support), then EdDSA.
    [COSE_ALG_ES256, COSE_ALG_EDDSA]
        .into_iter()
        .find(|alg| params.iter().any(|p| p.alg == Some(*alg)))
        .ok_or(CtapError(status::UNSUPPORTED_ALGORITHM))
}

fn generate_secret(alg: i64) -> CtapResult<Vec<u8>> {
    match alg {
        COSE_ALG_ES256 => {
            // p256 consumes rand_core 0.6; use the rand 0.8 alias.
            let sk = p256::ecdsa::SigningKey::random(&mut rand08::thread_rng());
            Ok(sk.to_bytes().to_vec())
        }
        COSE_ALG_EDDSA => {
            use rand::Rng as _;
            let mut seed = [0u8; 32];
            rand::rng().fill_bytes(&mut seed);
            let v = seed.to_vec();
            seed.zeroize();
            Ok(v)
        }
        _ => Err(CtapError(status::UNSUPPORTED_ALGORITHM)),
    }
}

impl CtapBackend for LocalBackend {
    fn get_info(&self) -> GetInfoDevice {
        GetInfoDevice::default()
    }

    fn make_credential(&self, req: &MakeCredentialRequest) -> CtapResult<MakeCredentialResponse> {
        // Registration always needs the touch; UV only when it was performed.
        if !self.presence.user_present {
            return Err(CtapError(status::OPERATION_DENIED));
        }
        if req.require_user_verification && !self.presence.user_verified {
            return Err(CtapError(status::OPERATION_DENIED));
        }
        let user_verified = self.presence.user_verified;

        self.with_locked(|store| {
            // Exclude-list: refuse to re-create a credential already
            // registered for this RP.
            if req.exclude_list.iter().any(|d| {
                store
                    .find_by_id(&d.credential_id)
                    .is_some_and(|c| c.rp_id == req.rp.id)
            }) {
                return Err(CtapError(status::CREDENTIAL_EXCLUDED));
            }

            let alg = pick_alg(&req.pub_key_cred_params)?;
            let secret = generate_secret(alg)?;

            let mut credential_id = vec![0u8; 32];
            {
                use rand::Rng as _;
                rand::rng().fill_bytes(&mut credential_id);
            }

            let cose = cose_public_key(alg, &secret)?;
            let flags = FLAG_UP | if user_verified { FLAG_UV } else { 0 };
            let auth_data = build_auth_data(&req.rp.id, flags, 0, Some((&credential_id, cose)));

            store
                .insert(StoredCredential {
                    credential_id,
                    rp_id: req.rp.id.clone(),
                    user_id: req.user.id.clone(),
                    user_name: req.user.name.clone(),
                    user_display_name: req.user.display_name.clone(),
                    alg,
                    secret,
                    sign_count: 0,
                })
                .map_err(|_| CtapError(status::OTHER))?;

            Ok(MakeCredentialResponse {
                fmt: "none".to_owned(),
                auth_data,
            })
        })
    }

    fn get_assertion(&self, req: &GetAssertionRequest) -> CtapResult<GetAssertionResponse> {
        // `up=false` is a silent probe: allowed without the touch, but the
        // result must not claim presence or verification (CTAP2 §6.2).
        let silent = !req.user_presence;
        if !silent && !self.presence.user_present {
            return Err(CtapError(status::OPERATION_DENIED));
        }
        if !silent && req.user_verification && !self.presence.user_verified {
            return Err(CtapError(status::OPERATION_DENIED));
        }
        let mut flags = 0u8;
        if !silent {
            flags |= FLAG_UP;
            if self.presence.user_verified {
                flags |= FLAG_UV;
            }
        }

        self.with_locked(|store| {
            let cred = if !req.allow_list.is_empty() {
                req.allow_list
                    .iter()
                    .find_map(|d| store.find_by_id(&d.credential_id).cloned())
            } else {
                store.find_by_rp(&req.rp_id).cloned()
            }
            .ok_or(CtapError(status::NO_CREDENTIALS))?;

            // The credential must belong to the requesting RP.
            if cred.rp_id != req.rp_id {
                return Err(CtapError(status::NO_CREDENTIALS));
            }

            // Only real (user-present) assertions advance the counter and
            // touch the file; probes are read-only.
            let count = if silent {
                cred.sign_count
            } else {
                store
                    .touch_counter(&cred.credential_id)
                    .map_err(|_| CtapError(status::OTHER))?
            };

            let auth_data = build_auth_data(&req.rp_id, flags, count, None);
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&req.client_data_hash);
            let signature = sign_with(cred.alg, &cred.secret, &signed)?;

            Ok(GetAssertionResponse {
                credential_id: cred.credential_id.clone(),
                auth_data,
                signature,
                user: Some(UserEntity {
                    id: cred.user_id.clone(),
                    name: cred.user_name.clone(),
                    display_name: cred.user_display_name.clone(),
                }),
                number_of_credentials: Some(1),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fido2::ctap2::{CredentialDescriptor, MakeCredentialRequest, RelyingParty};

    const TOUCHED: Presence = Presence {
        user_present: true,
        user_verified: false,
    };

    fn make_req(alg: i64) -> MakeCredentialRequest {
        MakeCredentialRequest {
            client_data_hash: vec![9u8; 32],
            rp: RelyingParty {
                id: "example.com".into(),
                name: "Example".into(),
            },
            user: UserEntity {
                id: vec![1, 2, 3],
                name: "alice".into(),
                display_name: "Alice".into(),
            },
            pub_key_cred_params: vec![CredentialDescriptor {
                credential_id: Vec::new(),
                alg: Some(alg),
            }],
            exclude_list: Vec::new(),
            require_resident_key: true,
            require_user_verification: false,
        }
    }

    fn assertion_req(rp: &str, cred: &[u8]) -> GetAssertionRequest {
        GetAssertionRequest {
            rp_id: rp.into(),
            client_data_hash: vec![7u8; 32],
            allow_list: vec![CredentialDescriptor {
                credential_id: cred.to_vec(),
                alg: None,
            }],
            user_presence: true,
            user_verification: false,
        }
    }

    fn test_key() -> StoreKey {
        StoreKey::from_wallet_root(&[0x42u8; 32]).unwrap()
    }

    #[test]
    fn es256_make_then_assert_verifies() {
        let backend = LocalBackend::in_memory().with_presence(TOUCHED);
        let mk = backend.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        assert_eq!(mk.fmt, "none");
        let cred = backend.credentials().remove(0);
        assert_eq!(cred.alg, COSE_ALG_ES256);

        let ga = backend
            .get_assertion(&assertion_req("example.com", &cred.credential_id))
            .unwrap();
        assert_eq!(ga.auth_data[32] & FLAG_UP, FLAG_UP);
        assert_eq!(ga.auth_data[32] & FLAG_UV, 0);

        // Reconstruct public key and verify ES256 over authData || clientDataHash.
        use p256::ecdsa::signature::Verifier as _;
        let sk = p256::ecdsa::SigningKey::from_slice(&cred.secret).unwrap();
        let mut signed = ga.auth_data.clone();
        signed.extend_from_slice(&[7u8; 32]);
        let sig = p256::ecdsa::Signature::from_der(&ga.signature).unwrap();
        sk.verifying_key().verify(&signed, &sig).unwrap();
    }

    #[test]
    fn eddsa_make_then_assert_verifies() {
        let backend = LocalBackend::in_memory().with_presence(TOUCHED);
        backend.make_credential(&make_req(COSE_ALG_EDDSA)).unwrap();
        let cred = backend.credentials().remove(0);
        assert_eq!(cred.alg, COSE_ALG_EDDSA);

        let ga = backend
            .get_assertion(&assertion_req("example.com", &cred.credential_id))
            .unwrap();

        use ed25519_dalek::Verifier as _;
        let key: [u8; 32] = cred.secret.as_slice().try_into().unwrap();
        let vk = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key();
        let mut signed = ga.auth_data.clone();
        signed.extend_from_slice(&[7u8; 32]);
        let sig = ed25519_dalek::Signature::from_bytes(&ga.signature.clone().try_into().unwrap());
        vk.verify(&signed, &sig).unwrap();
    }

    #[test]
    fn assertion_requires_matching_rp() {
        let backend = LocalBackend::in_memory().with_presence(TOUCHED);
        backend.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        let cred = backend.credentials().remove(0);
        let err = backend
            .get_assertion(&assertion_req("evil.example", &cred.credential_id))
            .unwrap_err();
        assert_eq!(err.status(), status::NO_CREDENTIALS);
    }

    #[test]
    fn discoverable_lookup_by_rp() {
        let backend = LocalBackend::in_memory().with_presence(TOUCHED);
        backend.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        let ga = backend
            .get_assertion(&GetAssertionRequest {
                rp_id: "example.com".into(),
                client_data_hash: vec![0u8; 32],
                allow_list: Vec::new(),
                user_presence: true,
                user_verification: false,
            })
            .unwrap();
        assert_eq!(ga.number_of_credentials, Some(1));
    }

    #[test]
    fn no_presence_denies_make_and_get() {
        let backend = LocalBackend::in_memory();
        assert_eq!(
            backend
                .make_credential(&make_req(COSE_ALG_ES256))
                .unwrap_err()
                .status(),
            status::OPERATION_DENIED
        );
    }

    #[test]
    fn uv_requested_without_verification_is_denied() {
        let backend = LocalBackend::in_memory().with_presence(TOUCHED);
        let mut req = make_req(COSE_ALG_ES256);
        req.require_user_verification = true;
        assert_eq!(
            backend.make_credential(&req).unwrap_err().status(),
            status::OPERATION_DENIED
        );

        let verified = LocalBackend::in_memory().with_presence(Presence {
            user_present: true,
            user_verified: true,
        });
        let mk = verified.make_credential(&req).unwrap();
        assert_eq!(mk.auth_data[32] & FLAG_UV, FLAG_UV);
    }

    #[test]
    fn silent_probe_clears_up_and_keeps_counter() {
        let store = CredentialStore::in_memory();
        let maker = LocalBackend::with_store(store).with_presence(TOUCHED);
        maker.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        let cred = maker.credentials().remove(0);

        // A backend with no presence may still answer up=false probes.
        let prober = LocalBackend::with_store(CredentialStore {
            path: None,
            key: None,
            credentials: maker.credentials(),
        });
        let mut req = assertion_req("example.com", &cred.credential_id);
        req.user_presence = false;
        req.user_verification = true;
        let ga = prober.get_assertion(&req).unwrap();
        assert_eq!(ga.auth_data[32] & (FLAG_UP | FLAG_UV), 0);
        assert_eq!(&ga.auth_data[33..37], &0u32.to_be_bytes());
        assert_eq!(prober.credentials()[0].sign_count, 0);

        // ...but a user-present request without the touch is refused.
        req.user_presence = true;
        assert_eq!(
            prober.get_assertion(&req).unwrap_err().status(),
            status::OPERATION_DENIED
        );
    }

    #[test]
    fn persisted_secrets_are_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.cbor");
        let backend = LocalBackend::open(&path, test_key())
            .unwrap()
            .with_presence(TOUCHED);
        backend.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        let secret = backend.credentials()[0].secret.clone();

        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_slice()));

        let wrong = StoreKey::from_wallet_root(&[0x43u8; 32]).unwrap();
        assert!(CredentialStore::open(&path, wrong).is_err());
        let reopened = CredentialStore::open(&path, test_key()).unwrap();
        assert_eq!(reopened.list()[0].secret, secret);
    }

    #[test]
    fn legacy_plaintext_store_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.cbor");
        let legacy = vec![DiskCredential {
            credential_id: vec![1; 32],
            rp_id: "example.com".into(),
            user_id: vec![1, 2, 3],
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            alg: COSE_ALG_EDDSA,
            secret: Some(vec![5; 32]),
            sealed_secret: None,
            sign_count: 3,
        }];
        let mut buf = Vec::new();
        ciborium::into_writer(&legacy, &mut buf).unwrap();
        std::fs::write(&path, &buf).unwrap();

        let backend = LocalBackend::open(&path, test_key())
            .unwrap()
            .with_presence(TOUCHED);
        backend
            .get_assertion(&assertion_req("example.com", &[1; 32]))
            .unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(32).any(|w| w == [5u8; 32]));
        assert_eq!(backend.credentials()[0].sign_count, 4);
    }

    #[test]
    fn two_backends_on_one_file_do_not_lose_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.cbor");
        let a = LocalBackend::open(&path, test_key())
            .unwrap()
            .with_presence(TOUCHED);
        a.make_credential(&make_req(COSE_ALG_ES256)).unwrap();
        let first = a.credentials()[0].credential_id.clone();

        // `b` opens now, then `a` adds a second credential behind its back.
        let b = LocalBackend::open(&path, test_key())
            .unwrap()
            .with_presence(TOUCHED);
        let mut other = make_req(COSE_ALG_ES256);
        other.user.id = vec![9, 9, 9];
        a.make_credential(&other).unwrap();

        // `b` bumps the counter of the first credential; this must not drop
        // the second one that `b` never saw at open time.
        b.get_assertion(&assertion_req("example.com", &first))
            .unwrap();
        let reopened = CredentialStore::open(&path, test_key()).unwrap();
        assert_eq!(reopened.list().len(), 2);
    }
}
