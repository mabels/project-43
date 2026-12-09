//! Wallet payload types — the typed contents stored inside sync-store items.
//!
//! Every payload is CBOR-encoded as `{ "kind": "<tag>", "payload": { … } }`
//! using serde's adjacently-tagged enum representation.  This makes each
//! item self-describing: a reader knows the payload type without consulting
//! the chain name.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ── Typed payload envelope ────────────────────────────────────────────────────

/// All wallet payload kinds.
///
/// Serialises as `{ "kind": "...", "payload": { … } }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload")]
pub enum WalletPayload {
    /// Public identity and PIN of a YubiKey OpenPGP (GPG) card.
    ///
    /// `alias = "yubikey-ref"` keeps entries written before the rename readable.
    #[serde(rename = "yubikey-gpg", alias = "yubikey-ref")]
    YubikeyGpgRef(YubikeyGpgRef),

    /// Reference to a YubiKey used for FIDO2/CTAP2 (hardware).
    ///
    /// Stores the card AID, optional FIDO2 PIN, and optional SSH `sk-*`
    /// credential handle (`credential_id`, `application`, `public_key`,
    /// `fido_path`) for hardware signing via CTAP2 `getAssertion` — see ADR 0011.
    #[serde(rename = "yubikey-fido")]
    YubikeyFido(YubikeyFidoRef),

    /// Software SSH key pair.
    #[serde(rename = "ssh-key")]
    SshKey(SshKey),

    /// Software OpenPGP key (file-based TSK, unencrypted — gate-key seals it).
    #[serde(rename = "pgp-key")]
    PgpKey(FilePgpKey),

    /// Software FIDO2/CTAP2 security-key credential (`sk-*` SSH key).
    ///
    /// This is a *software* authenticator, not a hardware-backed one: it
    /// signs CTAP-style assertions locally using the stored Ed25519 seed.
    /// It exists so the FIDO2 `sk-*` signing path can be exercised end-to-end
    /// (and in CI) without a YubiKey.  The UI labels it "Software FIDO".
    #[serde(rename = "fido2-key")]
    Fido2Key(Fido2Key),

    /// Bus authority keypair (Ed25519 + X25519 private scalars).
    ///
    /// Stored in the wallet so the gate-key seals it — no separate OpenPGP
    /// encryption or key-store recipients needed.  There is exactly one
    /// authority entry per wallet.
    #[serde(rename = "authority-key")]
    AuthorityKey(AuthorityKeyPayload),

    /// Uncertified device identity (keypair only, no authority signature yet).
    ///
    /// The device generates this locally, derives a CSR from it, and sends
    /// the CSR to the authority.  On approval the entry is upgraded to
    /// [`CertifiedDeviceId`].
    #[serde(rename = "device-id")]
    DeviceId(DeviceIdPayload),

    /// Certified device identity — keypair + authority-signed certificate.
    ///
    /// Created by tombstoning the corresponding [`DeviceId`] chain and
    /// replacing it with this entry once the authority returns the cert.
    #[serde(rename = "certified-device-id")]
    CertifiedDeviceId(CertifiedDeviceIdPayload),

    /// User-defined display and SSH-agent key order.
    ///
    /// Singleton metadata chain (`"default-key-order"`) holding an ordered list
    /// of wallet chain names (`"<fingerprint>-<kind>"`).
    #[serde(rename = "key-order")]
    KeyOrder(KeyOrderPayload),
}

impl WalletPayload {
    /// The `kind` string as it appears on disk.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::YubikeyGpgRef(_) => "yubikey-gpg",
            Self::YubikeyFido(_) => "yubikey-fido",
            Self::SshKey(_) => "ssh-key",
            Self::PgpKey(_) => "pgp-key",
            Self::Fido2Key(_) => "fido2-key",
            Self::AuthorityKey(_) => "authority-key",
            Self::DeviceId(_) => "device-id",
            Self::CertifiedDeviceId(_) => "certified-device-id",
            Self::KeyOrder(_) => "key-order",
        }
    }

    /// Serialise to CBOR bytes (for passing to the sync store).
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).context("wallet payload CBOR serialise")?;
        Ok(buf)
    }

    /// Deserialise from CBOR bytes (as returned by the sync store).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes).context("wallet payload CBOR deserialise")
    }

    /// Whether this entry is enabled for SSH/agent exposure.
    ///
    /// Non-key payloads (metadata, authority) are always considered enabled.
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::SshKey(k) => k.enabled,
            Self::Fido2Key(k) => k.enabled,
            Self::YubikeyFido(r) => r.enabled,
            Self::YubikeyGpgRef(r) => r.enabled,
            _ => true,
        }
    }

    /// Set the enabled flag on key payloads; no-op for other kinds.
    pub fn set_enabled(&mut self, enabled: bool) {
        match self {
            Self::SshKey(k) => k.enabled = enabled,
            Self::Fido2Key(k) => k.enabled = enabled,
            Self::YubikeyFido(r) => r.enabled = enabled,
            Self::YubikeyGpgRef(r) => r.enabled = enabled,
            _ => {}
        }
    }
}

/// Serde default for the per-key `enabled` flag.
fn default_enabled() -> bool {
    true
}

// ── KeySlot ───────────────────────────────────────────────────────────────────

/// Which key slot to address on a card, or which role for a soft key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    /// SSH authentication / OpenPGP auth slot.
    Auth,
    /// OpenPGP signing slot.
    Sign,
    /// OpenPGP encryption/decryption slot.
    Enc,
}

// ── Payload structs ───────────────────────────────────────────────────────────

/// Credential for a YubiKey OpenPGP card.
///
/// Stores only what cannot be derived from the card itself — the PIN.
/// Public keys are always fetched live from the card via [`KeyCredential::pubkey_bytes`]
/// so they never go stale if the card is re-keyed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YubikeyGpgRef {
    pub version: u8,
    /// Card AID e.g. `"0006:17684870"`.
    pub card_fingerprint: String,
    /// Human-readable label e.g. `"work yubikey"`.
    pub label: String,
    /// Card User PIN.
    pub pin: String,
    /// Cached SSH wire-format public key bytes for the Auth slot (optional).
    /// Populated when the card is read over NFC/PC/SC so mobile devices can
    /// advertise the key in `ssh-add -l` without requiring an NFC tap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_pubkey_wire: Option<Vec<u8>>,
    /// Whether this key is advertised/usable for SSH.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// Reference to a YubiKey used for FIDO2/CTAP2 (hardware).
///
/// A card-only entry stores the card AID and FIDO2 PIN.  When an OpenSSH
/// `sk-*` credential is imported, the `credential_id` / `application` /
/// `public_key` fields are populated and the entry becomes usable for SSH
/// signing via CTAP2 `getAssertion` on the connected device (ADR 0011/0012).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YubikeyFidoRef {
    pub version: u8,
    /// Card AID e.g. `"0006:17684870"`.
    pub card_fingerprint: String,
    /// Human-readable label e.g. `"work yubikey (FIDO)"`.
    pub label: String,
    /// FIDO2 PIN (only needed for credentials that require user verification).
    pub pin: String,
    /// Opaque CTAP credential handle from the imported `_sk` stub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<serde_bytes::ByteBuf>,
    /// FIDO application (rp id), normally `"ssh:"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    /// SSH wire-format public key (`sk-ssh-*` / `sk-ecdsa-*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<serde_bytes::ByteBuf>,
    /// FIDO HID path of the device this credential was enrolled with, so a
    /// specific key can be selected when several YubiKeys are connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido_path: Option<String>,
    /// Whether this key is advertised/usable for SSH.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl YubikeyFidoRef {
    /// True when the entry carries an SSH `sk-*` credential and can sign.
    pub fn is_ssh_credential(&self) -> bool {
        self.credential_id.is_some() && self.application.is_some() && self.public_key.is_some()
    }

    /// Chain fingerprint component: content hash of the SSH key when present,
    /// otherwise the (sanitised) card AID.
    pub fn chain_component(&self) -> String {
        match &self.public_key {
            Some(pk) => super::content_fingerprint(pk),
            None => self.card_fingerprint.replace(':', "_"),
        }
    }
}

/// A software SSH private key.
///
/// The public key is derived on demand via [`KeyCredential::pubkey_bytes`] —
/// no need to store it separately since OpenSSH private key format always
/// includes the public key material internally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKey {
    pub version: u8,
    /// OpenSSH private key bytes (the full `-----BEGIN OPENSSH PRIVATE KEY-----`
    /// blob).  The wallet's AES-GCM layer is the outer encryption.
    pub private_key: serde_bytes::ByteBuf,
    /// Comment shown in `ssh-add -l` listings.
    pub comment: String,
    /// Whether this key is advertised/usable for SSH.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// A software OpenPGP key stored in the wallet.
///
/// The TSK is stored as-is (passphrase encryption intact).  The passphrase is
/// stored alongside it — both are protected by the gate-key AES-GCM envelope.
/// No passphrase prompt is needed at use time; the wallet unlock is sufficient.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePgpKey {
    pub version: u8,
    /// Armored OpenPGP Transferable Secret Key.
    pub key_bytes: serde_bytes::ByteBuf,
    /// Passphrase for `key_bytes` (empty string = unencrypted key).
    pub passphrase: String,
    /// Human-readable label, typically the primary UID string.
    pub label: String,
}

/// A software FIDO2/CTAP2 security-key credential (`sk-*` SSH key).
///
/// Holds everything needed to produce OpenSSH `sk-*` assertions without
/// hardware: the FIDO application (`"ssh:"`), the opaque credential handle,
/// the Ed25519 seed used by the software authenticator, and the cached SSH
/// wire-format public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2Key {
    pub version: u8,
    /// FIDO/U2F application (rp id) string, normally `"ssh:"`.
    pub application: String,
    /// Opaque CTAP `credential_id` handle.
    pub credential_id: serde_bytes::ByteBuf,
    /// 32-byte Ed25519 seed for the software authenticator.
    pub ed25519_seed: serde_bytes::ByteBuf,
    /// Cached SSH wire-format public key (`sk-ssh-ed25519@openssh.com`).
    pub public_key: serde_bytes::ByteBuf,
    /// Comment / label shown in `ssh-add -l`.
    pub comment: String,
    /// Whether this key is advertised/usable for SSH.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// Bus authority keypair stored in the wallet.
///
/// Replacing the old `authority.key.enc` (OpenPGP-encrypted) scheme.  The
/// gate-key AES-GCM is now the only encryption layer — no key-store recipients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityKeyPayload {
    pub version: u8,
    /// 32-byte Ed25519 private scalar.
    pub ed25519_scalar: serde_bytes::ByteBuf,
    /// 32-byte X25519 private scalar.
    pub x25519_scalar: serde_bytes::ByteBuf,
    /// CBOR-encoded self-issued [`DeviceCert`] bytes.
    pub cert_bytes: serde_bytes::ByteBuf,
}

/// Uncertified device identity stored in the wallet.
///
/// Holds the Ed25519 + X25519 keypair plus the locally-derived `device_id`.
/// Use [`crate::bus::DeviceCsr`] to produce a CSR from this, send it to
/// the authority, and upgrade to [`CertifiedDeviceIdPayload`] on approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdPayload {
    pub version: u8,
    /// Human-readable device name.
    pub label: String,
    /// 32-byte Ed25519 private scalar.
    pub ed25519_scalar: serde_bytes::ByteBuf,
    /// 32-byte X25519 private scalar.
    pub x25519_scalar: serde_bytes::ByteBuf,
    /// Hex of the first 8 bytes of the Ed25519 public key — stable device ID.
    pub device_id: String,
}

/// Certified device identity: same keypair as [`DeviceIdPayload`] plus the
/// authority-signed COSE_Sign1 certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertifiedDeviceIdPayload {
    pub version: u8,
    pub label: String,
    pub ed25519_scalar: serde_bytes::ByteBuf,
    pub x25519_scalar: serde_bytes::ByteBuf,
    pub device_id: String,
    /// Raw COSE_Sign1 certificate bytes (from [`crate::bus::DeviceCert`]).
    pub cert_bytes: serde_bytes::ByteBuf,
}

/// User-defined display and SSH-agent key order stored in the wallet.
///
/// There is at most one `key-order` chain per wallet (`"default-key-order"`).
/// Entries in `order` are wallet chain names (`"<fingerprint>-<kind>"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyOrderPayload {
    pub version: u8,
    /// Ordered list of wallet chain names (`"<fingerprint>-<kind>"`).
    pub order: Vec<String>,
}

// ── Explicit zeroization on drop ──────────────────────────────────────────────

impl Drop for YubikeyGpgRef {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.pin.zeroize();
    }
}

impl Drop for YubikeyFidoRef {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.pin.zeroize();
    }
}

impl Drop for SshKey {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.private_key.as_mut().zeroize();
    }
}

impl Drop for Fido2Key {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.ed25519_seed.as_mut().zeroize();
    }
}

impl Drop for FilePgpKey {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key_bytes.as_mut().zeroize();
        self.passphrase.zeroize();
    }
}

impl Drop for AuthorityKeyPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.ed25519_scalar.as_mut().zeroize();
        self.x25519_scalar.as_mut().zeroize();
    }
}

impl Drop for DeviceIdPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.ed25519_scalar.as_mut().zeroize();
        self.x25519_scalar.as_mut().zeroize();
    }
}

impl Drop for CertifiedDeviceIdPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.ed25519_scalar.as_mut().zeroize();
        self.x25519_scalar.as_mut().zeroize();
    }
}
