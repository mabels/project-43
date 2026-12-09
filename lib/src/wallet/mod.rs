//! Wallet — typed payload layer on top of the sync store.
//!
//! All chains in the store are content-addressed (meta filename = chain_id =
//! SHA-1 of the root item).  The wallet scans all chains, decrypts each tip,
//! and identifies wallet entries by their payload kind.  No persistent index
//! is needed — the scan is O(n) and wallets are small.

pub mod chain;
pub mod credential;
pub mod entry;
#[cfg(test)]
mod tests;

pub use chain::{content_fingerprint, ChainName, KNOWN_KINDS};
pub use credential::KeyCredential;
pub use credential::PgpCredential;
pub use entry::{
    AuthorityKeyPayload, CertifiedDeviceIdPayload, DeviceIdPayload, Fido2Key, FilePgpKey,
    KeyOrderPayload, KeySlot, SshKey, WalletPayload, YubikeyFidoRef, YubikeyGpgRef,
};

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use crate::sync_store::{ChainRef, ChainStore, FileObjectStore, ItemId, KeyRef};

// ── Wallet ────────────────────────────────────────────────────────────────────

/// High-level wallet: typed read/write over a sync-store directory.
///
/// All chains are named by their content-derived chain_id (SHA-1 hex).
/// The wallet finds its entries by decrypting each chain tip and checking
/// the payload kind against [`KNOWN_KINDS`].
pub struct Wallet {
    pub(crate) store: ChainStore,
}

impl Wallet {
    /// Open the wallet at `base_dir/sync-store`.
    pub fn open(base_dir: &Path) -> Result<Self> {
        let obj_store = Arc::new(
            FileObjectStore::open(base_dir.join("sync-store"))
                .context("cannot open wallet sync-store")?,
        );
        Ok(Self {
            store: ChainStore::new(obj_store),
        })
    }

    // ── Index ─────────────────────────────────────────────────────────────────

    /// Build an in-memory index: scan all chains, decrypt tips, extract names.
    ///
    /// Returns `HashMap<chain_name_string, chain_id>` for all wallet entries.
    fn build_index(&self, root_key: &[u8]) -> Result<HashMap<String, ItemId>> {
        let mut idx = HashMap::new();
        for (chain_ref, meta) in self.store.list_chains()? {
            if let Some(bytes) = self.store.read(&chain_ref, root_key)? {
                if let Ok(payload) = WalletPayload::from_cbor(&bytes) {
                    let name = chain_name_for(&payload);
                    let chain_id = ItemId(meta.chain_id.clone());
                    idx.insert(name, chain_id);
                }
            }
        }
        Ok(idx)
    }

    // ── Read ──────────────────────────────────────────────────────────────────

    /// Read the current value for `(fingerprint, kind)`.
    pub fn get(
        &self,
        fingerprint: &str,
        kind: &str,
        root_key: &[u8],
    ) -> Result<Option<WalletPayload>> {
        let target = ChainName::new(fingerprint, kind);
        let target_name = format!("{}-{}", target.fingerprint, target.kind);
        let idx = self.build_index(root_key)?;
        match idx.get(&target_name) {
            None => Ok(None),
            Some(chain_id) => {
                let chain = ChainRef::new(chain_id.as_hex());
                match self.store.read(&chain, root_key)? {
                    None => Ok(None),
                    Some(bytes) => Ok(Some(WalletPayload::from_cbor(&bytes)?)),
                }
            }
        }
    }

    /// List all wallet entries (fingerprint, kind) pairs.
    pub fn list(&self) -> Result<Vec<ChainName>> {
        // Without root_key we can only list known-kind meta filenames.
        // Wallet entries whose meta was written with fingerprint-kind names
        // are found this way; content-addressed entries require decryption.
        let chains = self.store.list_chains()?;
        Ok(chains
            .into_iter()
            .filter_map(|(c, _)| ChainName::from_chain_name(&c.name))
            .collect())
    }

    /// List all wallet entries with their stable chain_id (requires root_key
    /// to scan content-addressed chains).
    ///
    /// Entries are ordered according to the stored `key-order` metadata chain
    /// (if present); unordered entries follow in deterministic fingerprint order.
    /// The internal `key-order` metadata chain itself is omitted from the result.
    pub fn list_with_ids(&self, root_key: &[u8]) -> Result<Vec<(ChainName, String)>> {
        Ok(self
            .list_with_labels(root_key)?
            .into_iter()
            .map(|(cn, cid, _label)| (cn, cid))
            .collect())
    }

    /// List all wallet entries with their stable chain_id and human-readable
    /// label/comment, ordered according to the stored `key-order` metadata chain.
    ///
    /// The internal `key-order` metadata chain itself is omitted from the result.
    pub fn list_with_labels(&self, root_key: &[u8]) -> Result<Vec<(ChainName, String, String)>> {
        let mut order: Vec<String> = Vec::new();
        let mut items: Vec<(ChainName, String, String)> = Vec::new();

        for (chain_ref, meta) in self.store.list_chains()? {
            if let Some(bytes) = self.store.read(&chain_ref, root_key)? {
                if let Ok(payload) = WalletPayload::from_cbor(&bytes) {
                    if let WalletPayload::KeyOrder(ko) = payload {
                        order = ko.order;
                        continue;
                    }
                    let name = chain_name_for(&payload);
                    if let Some(cn) = ChainName::from_chain_name(&name) {
                        let chain_id = ItemId(meta.chain_id.clone()).as_hex();
                        let label = label_for(&payload);
                        items.push((cn, chain_id, label));
                    }
                }
            }
        }

        let rank: HashMap<&str, usize> = order
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), i))
            .collect();

        items.sort_by(|a, b| {
            let na = format!("{}-{}", a.0.fingerprint, a.0.kind);
            let nb = format!("{}-{}", b.0.fingerprint, b.0.kind);
            let ra = rank.get(na.as_str()).copied().unwrap_or(usize::MAX);
            let rb = rank.get(nb.as_str()).copied().unwrap_or(usize::MAX);
            ra.cmp(&rb)
                .then_with(|| a.0.fingerprint.cmp(&b.0.fingerprint))
        });

        Ok(items)
    }

    /// Read the stored key order (`"<fingerprint>-<kind>"` chain names).
    /// Returns an empty `Vec` if no custom order has been saved yet.
    pub fn get_key_order(&self, root_key: &[u8]) -> Result<Vec<String>> {
        match self.get("default", "key-order", root_key)? {
            Some(WalletPayload::KeyOrder(ko)) => Ok(ko.order),
            _ => Ok(Vec::new()),
        }
    }

    /// Persist a custom key order (`"<fingerprint>-<kind>"` chain names) in the
    /// singleton `default-key-order` metadata chain.
    pub fn set_key_order(
        &self,
        order: Vec<String>,
        root_key: &[u8],
        key_ref: KeyRef,
        creator_id: &str,
    ) -> Result<()> {
        let payload = WalletPayload::KeyOrder(KeyOrderPayload { version: 1, order });
        self.put(
            "default",
            "key-order",
            &payload,
            root_key,
            key_ref,
            creator_id,
        )
    }

    // ── Write ─────────────────────────────────────────────────────────────────

    /// Write (append) a payload for `(fingerprint, kind)`.
    ///
    /// Scans the index to find an existing chain; creates one via `create()`
    /// if not found.  The chain is always named by its content-derived chain_id.
    pub fn put(
        &self,
        fingerprint: &str,
        kind: &str,
        payload: &WalletPayload,
        root_key: &[u8],
        key_ref: KeyRef,
        creator_id: &str,
    ) -> Result<()> {
        let target = ChainName::new(fingerprint, kind);
        let target_name = format!("{}-{}", target.fingerprint, target.kind);
        let bytes = payload.to_cbor()?;

        let idx = self.build_index(root_key)?;
        match idx.get(&target_name) {
            None => {
                // Create a new content-addressed chain.
                self.store.create(root_key, key_ref, creator_id, &bytes)?;
            }
            Some(chain_id) => {
                let chain = ChainRef::new(chain_id.as_hex());
                self.store
                    .append(&chain, root_key, key_ref, creator_id, &bytes)?;
            }
        }
        Ok(())
    }

    /// Delete (tombstone) the chain for `(fingerprint, kind)`.
    pub fn delete(
        &self,
        fingerprint: &str,
        kind: &str,
        root_key: &[u8],
        key_ref: KeyRef,
        creator_id: &str,
    ) -> Result<()> {
        let target = ChainName::new(fingerprint, kind);
        let target_name = format!("{}-{}", target.fingerprint, target.kind);
        let idx = self.build_index(root_key)?;
        let chain_id = idx
            .get(&target_name)
            .ok_or_else(|| anyhow::anyhow!("wallet entry {target_name} not found"))?;
        let chain = ChainRef::new(chain_id.as_hex());
        self.store.delete(&chain, root_key, key_ref, creator_id)
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// Derive the wallet name string (`fingerprint-kind`) from a decoded payload.
fn chain_name_for(payload: &WalletPayload) -> String {
    match payload {
        WalletPayload::YubikeyGpgRef(r) => {
            format!("{}-yubikey-gpg", r.card_fingerprint.replace(':', "_"))
        }
        WalletPayload::YubikeyFido(r) => {
            format!("{}-yubikey-fido", r.chain_component())
        }
        WalletPayload::SshKey(k) => {
            // Re-derive the fingerprint from the private key bytes.
            if let Ok(sk) = ssh_key::PrivateKey::from_openssh(&k.private_key) {
                let fp = sk
                    .public_key()
                    .fingerprint(Default::default())
                    .to_string()
                    .replace(':', "_");
                format!("{fp}-ssh-key")
            } else if !k.comment.is_empty() {
                // Fallback: sanitise the comment (replace non-alphanumeric with _)
                let safe: String = k
                    .comment
                    .chars()
                    .map(|c| {
                        if c.is_alphanumeric() || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                format!("{safe}-ssh-key")
            } else {
                // Last resort: SHA-256 of the private key bytes
                use sha2::{Digest, Sha256};
                let hash = Sha256::digest(&*k.private_key);
                format!("{}-ssh-key", hex::encode(&hash[..10]))
            }
        }
        WalletPayload::Fido2Key(k) => {
            format!("{}-fido2-key", content_fingerprint(&k.public_key))
        }
        WalletPayload::PgpKey(k) => {
            // Use a sanitised label as the fingerprint component.
            let safe: String = k
                .label
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("{safe}-pgp-key")
        }
        // Authority key: there is exactly one per wallet; use a stable name.
        WalletPayload::AuthorityKey(_) => "authority-authority-key".to_owned(),
        // Device IDs use the device_id hex as the fingerprint component.
        WalletPayload::DeviceId(d) => format!("{}-device-id", d.device_id),
        WalletPayload::CertifiedDeviceId(d) => {
            format!("{}-certified-device-id", d.device_id)
        }
        // Key order: singleton metadata chain per wallet.
        WalletPayload::KeyOrder(_) => "default-key-order".to_owned(),
    }
}

/// Extract a human-readable display label/comment from a wallet payload.
fn label_for(payload: &WalletPayload) -> String {
    match payload {
        WalletPayload::YubikeyGpgRef(r) => r.label.clone(),
        WalletPayload::YubikeyFido(r) => r.label.clone(),
        WalletPayload::SshKey(k) => {
            if !k.comment.is_empty() {
                k.comment.clone()
            } else if let Ok(sk) = ssh_key::PrivateKey::from_openssh(&k.private_key) {
                sk.comment().to_owned()
            } else {
                String::new()
            }
        }
        WalletPayload::PgpKey(k) => k.label.clone(),
        WalletPayload::Fido2Key(k) => k.comment.clone(),
        WalletPayload::AuthorityKey(_) => "Bus authority".to_owned(),
        WalletPayload::DeviceId(d) => d.label.clone(),
        WalletPayload::CertifiedDeviceId(d) => d.label.clone(),
        WalletPayload::KeyOrder(_) => "Key order".to_owned(),
    }
}
