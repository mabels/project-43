//! One-time device-to-device key & authority transfer over the p43 bus.
//!
//! See ADR-0009 (`docs/decisions/0009-device-key-transfer-over-bus.md`).
//!
//! Each transfer encrypts a [`TransferBag`] with a random 256-bit Content
//! Encryption Key (CEK) using AES-256-GCM (bound with AAD to `transfer_id`,
//! sender, recipient, expiry, and protector).  The CEK itself is protected by
//! one of three pluggable modes:
//!
//! - [`TransferCekMode::QrOnce`]: RAM-only 32-byte key returned to the caller
//!   for QR / Clipboard delivery (works without a YubiKey).
//! - [`TransferCekMode::OpenPgp`]: 32-byte key encrypted to a selected OpenPGP
//!   key's encryption subkey (YubiKey or software key).
//! - [`TransferCekMode::QrAndOpenPgp`]: 2-factor — `CEK = HKDF(k_qr || k_pgp)`
//!   where `k_qr` goes via QR/Clipboard and `k_pgp` is OpenPGP-encrypted.

use std::path::Path;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use hkdf::Hkdf;
use pgp::composed::{Deserializable, MessageBuilder, SignedSecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::key_store::store::KeyStore;
use crate::protocol::{BusKeyTransferPackage, Message, TransferSummary};

use super::{
    authority_cert_path, authority_enc_path, authority_pub_path, list_peers, peer_cert_path,
    unix_now,
};

const TRANSFER_TTL_SECS: u64 = 300; // 5 minutes
const HKDF_INFO: &[u8] = b"p43-key-transfer-v1";

/// How the Content Encryption Key (CEK) for a key transfer package is protected.
#[derive(Debug, Clone)]
pub enum TransferCekMode {
    /// One-time 256-bit secret delivered out-of-band via QR code or Clipboard.
    QrOnce,
    /// CEK encrypted to an OpenPGP key's encryption subkey (YubiKey or software).
    OpenPgp { fingerprint: String },
    /// Both: `CEK = HKDF(k_qr || k_pgp)`. Requires QR/Clipboard AND OpenPGP key.
    QrAndOpenPgp { fingerprint: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityTransferItem {
    /// Base64-encoded `authority.key.enc` bytes.
    pub key_enc_b64: String,
    /// Base64-encoded `authority.cert.cbor` bytes (if present).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cert_cbor_b64: Option<String>,
    /// Base64-encoded `authority.pub.cbor` bytes (if present).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pub_cbor_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTransferItem {
    pub fingerprint: String,
    pub label: String,
    /// Armored secret key (`.sec.asc`) if present in the store.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub secret_armored: Option<String>,
    /// Armored public key (`.pub.asc`) if present in the store.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub public_armored: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTransferItem {
    pub device_id: String,
    /// Base64-encoded `<device_id>.cert.cbor` bytes.
    pub cert_cbor_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletTransferItem {
    pub fingerprint: String,
    pub kind: String,
    pub label: String,
    /// Base64-encoded CBOR `WalletPayload`.
    pub payload_cbor_b64: String,
}

/// Plaintext bag encrypted inside [`BusKeyTransferPackage::ciphertext_b64`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferBag {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub authority: Option<AuthorityTransferItem>,
    #[serde(default)]
    pub peers: Vec<PeerTransferItem>,
    #[serde(default)]
    pub keys: Vec<KeyTransferItem>,
    #[serde(default)]
    pub wallet_entries: Vec<WalletTransferItem>,
}

/// Output of [`build_transfer_package`].
pub struct BuiltTransfer {
    pub transfer_id: String,
    pub expires_at: u64,
    /// Base64-encoded one-time transfer key for QR / Clipboard delivery
    /// (`None` when `cek_mode` is `OpenPgp`-only).
    pub transfer_key_b64: Option<String>,
    /// Ready-to-seal protocol message.
    pub message: Message,
}

fn build_aad(
    transfer_id: &str,
    sender_device_id: &str,
    recipient_device_id: &str,
    expires_at: u64,
    cek_protector: &str,
) -> Vec<u8> {
    format!("{transfer_id}|{sender_device_id}|{recipient_device_id}|{expires_at}|{cek_protector}")
        .into_bytes()
}

fn encrypt_for_openpgp_fp(ks: &KeyStore, fingerprint: &str, plaintext: &[u8]) -> Result<String> {
    let pub_key = ks
        .find(fingerprint)
        .with_context(|| format!("Load public key for CEK protector {fingerprint}"))?;
    let enc_subkey = pub_key
        .public_subkeys
        .iter()
        .find(|sk| {
            sk.signatures
                .iter()
                .any(|sig| sig.key_flags().encrypt_comms() || sig.key_flags().encrypt_storage())
        })
        .context("Selected OpenPGP key has no encryption subkey")?;

    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, pgp::crypto::sym::SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_to_key(&mut rng, enc_subkey)
        .context("Encrypt CEK to OpenPGP encryption subkey")?;
    let armored = builder
        .to_armored_string(&mut rng, pgp::composed::ArmorOptions::default())
        .context("Armor encrypted CEK")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(armored.as_bytes()))
}

/// Build an encrypted [`BusKeyTransferPackage`] containing the selected
/// authority and/or keys, protected by `cek_mode`.
#[allow(clippy::too_many_arguments)]
pub fn build_transfer_package(
    store_dir: &Path,
    bus_dir: &Path,
    sender_device_id: &str,
    recipient_device_id: &str,
    include_authority: bool,
    include_peers: bool,
    key_fingerprints: &[String],
    wallet_entries: Vec<WalletTransferItem>,
    cek_mode: TransferCekMode,
) -> Result<BuiltTransfer> {
    if !include_authority
        && !include_peers
        && key_fingerprints.is_empty()
        && wallet_entries.is_empty()
    {
        bail!("Select at least the authority, devices, or one key to transfer");
    }

    let ks = KeyStore::open(store_dir)?;

    let authority = if include_authority {
        let enc_path = authority_enc_path(bus_dir);
        let key_enc = std::fs::read(&enc_path)
            .with_context(|| format!("Read authority key at {}", enc_path.display()))?;
        let cert_cbor_b64 = std::fs::read(authority_cert_path(bus_dir))
            .ok()
            .map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        let pub_cbor_b64 = std::fs::read(authority_pub_path(bus_dir))
            .ok()
            .map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        Some(AuthorityTransferItem {
            key_enc_b64: base64::engine::general_purpose::STANDARD.encode(key_enc),
            cert_cbor_b64,
            pub_cbor_b64,
        })
    } else {
        None
    };

    let mut keys = Vec::with_capacity(key_fingerprints.len());
    let mut key_labels = Vec::with_capacity(key_fingerprints.len());
    for fp in key_fingerprints {
        let secret_armored = std::fs::read_to_string(ks.sec_file_path(fp)).ok();
        let public_armored = std::fs::read_to_string(ks.pub_file_path(fp)).ok();
        if secret_armored.is_none() && public_armored.is_none() {
            bail!("Key {fp} not found in local store");
        }
        let label = ks
            .list()
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|e| e.fingerprint.eq_ignore_ascii_case(fp))
                    .map(|e| e.uid)
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fp.clone());
        key_labels.push(label.clone());
        keys.push(KeyTransferItem {
            fingerprint: fp.clone(),
            label,
            secret_armored,
            public_armored,
        });
    }

    let mut peers = Vec::new();
    if include_peers {
        for p in list_peers(bus_dir).unwrap_or_default() {
            let path = peer_cert_path(bus_dir, &p.device_id);
            if let Ok(bytes) = std::fs::read(&path) {
                peers.push(PeerTransferItem {
                    device_id: p.device_id,
                    cert_cbor_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
                });
            }
        }
    }
    let peer_count = peers.len();

    for w in &wallet_entries {
        key_labels.push(format!("{} ({})", w.label, w.kind));
    }

    let bag = TransferBag {
        authority,
        peers,
        keys,
        wallet_entries,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&bag).context("Serialize TransferBag")?);

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let expires_at = (unix_now()? as u64) + TRANSFER_TTL_SECS;

    let mut rng = rand::thread_rng();
    let (cek, cek_protector, wrapped_cek_b64, transfer_key_b64): (
        Zeroizing<[u8; 32]>,
        String,
        Option<String>,
        Option<String>,
    ) = match cek_mode {
        TransferCekMode::QrOnce => {
            let mut k_qr = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *k_qr);
            let b64 = base64::engine::general_purpose::STANDARD.encode(*k_qr);
            (k_qr, "qr_once".to_string(), None, Some(b64))
        }
        TransferCekMode::OpenPgp { fingerprint } => {
            let mut k_pgp = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *k_pgp);
            let wrapped = encrypt_for_openpgp_fp(&ks, &fingerprint, &*k_pgp)?;
            (k_pgp, format!("openpgp:{fingerprint}"), Some(wrapped), None)
        }
        TransferCekMode::QrAndOpenPgp { fingerprint } => {
            let mut k_qr = Zeroizing::new([0u8; 32]);
            let mut k_pgp = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *k_qr);
            rng.fill_bytes(&mut *k_pgp);
            let wrapped = encrypt_for_openpgp_fp(&ks, &fingerprint, &*k_pgp)?;
            let mut ikm = Zeroizing::new([0u8; 64]);
            ikm[..32].copy_from_slice(&*k_qr);
            ikm[32..].copy_from_slice(&*k_pgp);
            let hk = Hkdf::<Sha256>::new(Some(transfer_id.as_bytes()), &*ikm);
            let mut cek = Zeroizing::new([0u8; 32]);
            hk.expand(HKDF_INFO, &mut *cek)
                .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(*k_qr);
            (
                cek,
                format!("qr_once+openpgp:{fingerprint}"),
                Some(wrapped),
                Some(b64),
            )
        }
    };

    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(&*cek).context("Init AES-256-GCM")?;
    let aad = build_aad(
        &transfer_id,
        sender_device_id,
        recipient_device_id,
        expires_at,
        &cek_protector,
    );
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encrypt failed"))?;

    let pkg = BusKeyTransferPackage {
        transfer_id: transfer_id.clone(),
        sender_device_id: sender_device_id.to_string(),
        recipient_device_id: recipient_device_id.to_string(),
        expires_at,
        cek_protector,
        wrapped_cek_b64,
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        summary: TransferSummary {
            include_authority,
            peer_count,
            key_labels,
        },
    };

    Ok(BuiltTransfer {
        transfer_id,
        expires_at,
        transfer_key_b64,
        message: Message::BusKeyTransferPackage(pkg),
    })
}

/// Summary of what was installed by [`unwrap_and_install_transfer_package`].
#[derive(Debug, Clone)]
pub struct TransferInstallResult {
    pub installed_authority: bool,
    pub installed_peers: usize,
    pub installed_keys: usize,
    pub wallet_entries: Vec<WalletTransferItem>,
}

/// Decrypt an OpenPGP-wrapped CEK component using a local software secret key
/// (with `passphrase`), falling back to a connected YubiKey / OpenPGP card
/// (with `passphrase` as the card PIN) when the key is not stored locally.
fn decrypt_openpgp_cek(
    ks: &KeyStore,
    fingerprint: &str,
    wrapped_cek_b64: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let armored_bytes = base64::engine::general_purpose::STANDARD
        .decode(wrapped_cek_b64)
        .context("Decode wrapped_cek_b64")?;

    let raw: Zeroizing<Vec<u8>> = if let Ok(sec_key) = ks.find_with_secret(fingerprint, passphrase)
    {
        let armored_str =
            String::from_utf8(armored_bytes).context("wrapped_cek is not valid UTF-8 armor")?;
        let (msg, _) = pgp::composed::Message::from_string(&armored_str)
            .context("Parse OpenPGP-wrapped CEK message")?;
        let pw = pgp::types::Password::from(passphrase);
        let mut decrypted = msg
            .decrypt(&pw, &sec_key)
            .context("Decrypt OpenPGP-wrapped CEK (wrong passphrase or key?)")?;
        Zeroizing::new(
            decrypted
                .as_data_vec()
                .context("Extract plaintext CEK bytes from OpenPGP message")?,
        )
    } else {
        #[cfg(feature = "pcsc")]
        {
            Zeroizing::new(
                crate::pkcs11::ops::decrypt_with_card(&armored_bytes, passphrase, None).context(
                    "Decrypt CEK with connected YubiKey / OpenPGP card (check card & PIN)",
                )?,
            )
        }
        #[cfg(not(feature = "pcsc"))]
        {
            bail!("Secret key {fingerprint} is not installed locally and hardware card support is unavailable");
        }
    };

    if raw.len() != 32 {
        bail!(
            "Unwrapped CEK has invalid length {} (expected 32)",
            raw.len()
        );
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Unwrap, verify, and install a [`BusKeyTransferPackage`] into `store_dir` / `bus_dir`.
pub fn unwrap_and_install_transfer_package(
    store_dir: &Path,
    bus_dir: &Path,
    pkg: &BusKeyTransferPackage,
    transfer_key_b64: Option<&str>,
    openpgp_passphrase: Option<&str>,
) -> Result<TransferInstallResult> {
    let now = unix_now()? as u64;
    if now > pkg.expires_at {
        bail!("Key transfer package has expired");
    }

    let ks = KeyStore::open(store_dir)?;

    let cek: Zeroizing<[u8; 32]> = if pkg.cek_protector == "qr_once" {
        let b64 = transfer_key_b64
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("One-time transfer key is required")?;
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("Invalid base64 transfer key")?,
        );
        if raw.len() != 32 {
            bail!(
                "Invalid transfer key length ({} bytes, expected 32)",
                raw.len()
            );
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&raw);
        k
    } else if let Some(fp) = pkg.cek_protector.strip_prefix("openpgp:") {
        let wrapped = pkg
            .wrapped_cek_b64
            .as_deref()
            .context("Package is missing wrapped_cek_b64")?;
        decrypt_openpgp_cek(&ks, fp, wrapped, openpgp_passphrase.unwrap_or(""))?
    } else if let Some(fp) = pkg.cek_protector.strip_prefix("qr_once+openpgp:") {
        let b64 = transfer_key_b64
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("One-time transfer key is required")?;
        let k_qr = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("Invalid base64 transfer key")?,
        );
        if k_qr.len() != 32 {
            bail!(
                "Invalid transfer key length ({} bytes, expected 32)",
                k_qr.len()
            );
        }
        let wrapped = pkg
            .wrapped_cek_b64
            .as_deref()
            .context("Package is missing wrapped_cek_b64")?;
        let k_pgp = decrypt_openpgp_cek(&ks, fp, wrapped, openpgp_passphrase.unwrap_or(""))?;
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(&k_qr);
        ikm[32..].copy_from_slice(&*k_pgp);
        let hk = Hkdf::<Sha256>::new(Some(pkg.transfer_id.as_bytes()), &*ikm);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO, &mut *out)
            .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
        out
    } else {
        bail!("Unsupported cek_protector: {}", pkg.cek_protector);
    };

    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(&pkg.nonce_b64)
        .context("Decode nonce_b64")?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(&pkg.ciphertext_b64)
        .context("Decode ciphertext_b64")?;
    let aad = build_aad(
        &pkg.transfer_id,
        &pkg.sender_device_id,
        &pkg.recipient_device_id,
        pkg.expires_at,
        &pkg.cek_protector,
    );

    let cipher = Aes256Gcm::new_from_slice(&*cek).context("Init AES-256-GCM")?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("Decryption failed — wrong transfer key or corrupted package")
            })?,
    );

    let bag: TransferBag = serde_json::from_slice(&plaintext).context("Deserialize TransferBag")?;

    std::fs::create_dir_all(bus_dir)?;

    let mut installed_authority = false;
    if let Some(auth) = bag.authority {
        let key_enc = base64::engine::general_purpose::STANDARD
            .decode(&auth.key_enc_b64)
            .context("Decode authority key_enc_b64")?;
        std::fs::write(authority_enc_path(bus_dir), key_enc)?;
        if let Some(cert_b64) = auth.cert_cbor_b64 {
            let cert = base64::engine::general_purpose::STANDARD.decode(&cert_b64)?;
            std::fs::write(authority_cert_path(bus_dir), cert)?;
        }
        if let Some(pub_b64) = auth.pub_cbor_b64 {
            let pub_bytes = base64::engine::general_purpose::STANDARD.decode(&pub_b64)?;
            std::fs::write(authority_pub_path(bus_dir), pub_bytes)?;
        }
        installed_authority = true;
    }

    let mut installed_peers = 0usize;
    if !bag.peers.is_empty() {
        let peers_dir = bus_dir.join("peers");
        std::fs::create_dir_all(&peers_dir)?;
        for p in bag.peers {
            let cert = base64::engine::general_purpose::STANDARD.decode(&p.cert_cbor_b64)?;
            std::fs::write(peer_cert_path(bus_dir, &p.device_id), cert)?;
            installed_peers += 1;
        }
    }

    let mut installed_keys = 0usize;
    for k in bag.keys {
        let mut wrote = false;
        if let Some(sec) = k.secret_armored {
            let (sk, _) = SignedSecretKey::from_string(&sec)
                .with_context(|| format!("Parse secret key {}", k.fingerprint))?;
            ks.save_secret(&sk)
                .with_context(|| format!("Save secret key {}", k.fingerprint))?;
            wrote = true;
        } else if let Some(pub_k) = k.public_armored {
            ks.import(pub_k.as_bytes())
                .with_context(|| format!("Import public key {}", k.fingerprint))?;
            wrote = true;
        }
        if wrote {
            installed_keys += 1;
        }
    }

    Ok(TransferInstallResult {
        installed_authority,
        installed_peers,
        installed_keys,
        wallet_entries: bag.wallet_entries,
    })
}
