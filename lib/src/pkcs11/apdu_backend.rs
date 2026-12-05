//! Platform-agnostic ISO 7816 APDU [`CardBackend`] for `openpgp-card`.
//!
//! Used by iOS CoreNFC (`NFCISO7816Tag.sendCommand`) and Android NFC
//! (`IsoDep.transceive`) to run the full pure-Rust `openpgp-card` stack
//! without a desktop PC/SC daemon.

use std::sync::Arc;

use card_backend::{CardBackend, CardCaps, CardTransaction, PinType, SmartcardError};
use openpgp_card::state::Open;
use openpgp_card::Card;

/// Callback type that sends one raw ISO 7816 APDU command and returns the raw
/// response bytes (data + SW1 + SW2).
pub type ApduTransmitFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// [`CardBackend`] backed by an arbitrary ISO 7816 APDU transmit callback.
pub struct ApduCardBackend {
    transmit: ApduTransmitFn,
}

impl ApduCardBackend {
    pub fn new(transmit: ApduTransmitFn) -> Self {
        Self { transmit }
    }

    /// Wrap an APDU transmit callback into an [`openpgp_card::Card<Open>`].
    pub fn open_card(transmit: ApduTransmitFn) -> Result<Card<Open>, openpgp_card::Error> {
        let backend: Box<dyn CardBackend + Send + Sync> = Box::new(Self::new(transmit));
        Card::new(backend)
    }
}

impl CardBackend for ApduCardBackend {
    fn limit_card_caps(&self, card_caps: CardCaps) -> CardCaps {
        card_caps
    }

    fn transaction(
        &mut self,
        _reselect_application: Option<&[u8]>,
    ) -> Result<Box<dyn CardTransaction + Send + Sync + '_>, SmartcardError> {
        Ok(Box::new(ApduCardTransaction {
            transmit: Arc::clone(&self.transmit),
        }))
    }
}

struct ApduCardTransaction {
    transmit: ApduTransmitFn,
}

impl CardTransaction for ApduCardTransaction {
    fn transmit(&mut self, cmd: &[u8], _buf_size: usize) -> Result<Vec<u8>, SmartcardError> {
        (self.transmit)(cmd).map_err(SmartcardError::Error)
    }

    fn feature_pinpad_verify(&self) -> bool {
        false
    }

    fn feature_pinpad_modify(&self) -> bool {
        false
    }

    fn pinpad_verify(
        &mut self,
        _pin: PinType,
        _card_caps: &Option<CardCaps>,
    ) -> Result<Vec<u8>, SmartcardError> {
        Err(SmartcardError::Error(
            "pinpad verify not supported over NFC".into(),
        ))
    }

    fn pinpad_modify(
        &mut self,
        _pin: PinType,
        _card_caps: &Option<CardCaps>,
    ) -> Result<Vec<u8>, SmartcardError> {
        Err(SmartcardError::Error(
            "pinpad modify not supported over NFC".into(),
        ))
    }

    fn was_reset(&self) -> bool {
        false
    }
}

/// Public-key metadata for a single OpenPGP card slot (transport-agnostic).
#[derive(Debug, Clone)]
pub struct ApduCardSlotInfo {
    pub role: String,
    pub algo: String,
    pub openssh_key: Option<String>,
    pub pgp_armored: Option<String>,
}

/// Read all three OpenPGP slots from an already-opened [`Card<Open>`] (e.g.
/// over CoreNFC APDU) and return their public-key metadata.
#[cfg(feature = "ssh")]
pub fn read_card_slot_info_from_card(
    card: &mut Card<Open>,
    label: &str,
) -> anyhow::Result<Vec<ApduCardSlotInfo>> {
    use anyhow::Context as _;
    use openpgp_card::ocard::KeyType;
    use openpgp_card_rpgp::CardSlot;
    use pgp::types::KeyDetails as _;

    let mut tx = card.transaction().context("card transaction")?;
    let no_touch: &(dyn Fn() + Send + Sync) = &|| {};

    let mut slots = Vec::new();
    for (key_type, role) in &[
        (KeyType::Authentication, "auth"),
        (KeyType::Signing, "sign"),
        (KeyType::Decryption, "encrypt"),
    ] {
        let slot = match CardSlot::init_from_card(&mut tx, *key_type, no_touch) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let params = slot.public_key().public_params();
        let algo = crate::ssh_agent::pub_params_algo_string(params);
        let openssh_key = if *role != "encrypt" {
            crate::ssh_agent::pub_params_to_openssh_string(params, label)
        } else {
            None
        };
        let pgp_armored = {
            use pgp::armor::{self, BlockType};
            let mut armored = Vec::new();
            let ok = armor::write(
                slot.public_key(),
                BlockType::PublicKey,
                &mut armored,
                None,
                false,
            )
            .is_ok();
            if ok {
                String::from_utf8(armored).ok()
            } else {
                None
            }
        };
        slots.push(ApduCardSlotInfo {
            role: role.to_string(),
            algo,
            openssh_key,
            pgp_armored,
        });
    }
    Ok(slots)
}

/// Sign an SSH agent challenge using the Authentication slot of an already-opened
/// [`Card<Open>`] (e.g. over iOS CoreNFC APDU).
///
/// Returns the SSH wire-format signature blob (`ssh_key::Signature` bytes).
#[cfg(feature = "ssh")]
pub fn sign_auth_ssh_from_card(
    card: &mut Card<Open>,
    pin: &str,
    data: &[u8],
    flags: u32,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context as _;
    use openpgp_card::ocard::KeyType;
    use openpgp_card_rpgp::CardSlot;
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::crypto::public_key::PublicKeyAlgorithm;
    use pgp::types::{KeyDetails as _, PublicParams, SignatureBytes, SigningKey as _};
    use sha2::Digest as _;
    use ssh_key::HashAlg;

    const RSA_SHA2_512_FLAG: u32 = 4;

    let mut tx = card.transaction().context("card transaction")?;

    // 1. Detect algorithm from the auth-slot public key (no PIN needed).
    let is_rsa = {
        let probe = CardSlot::init_from_card(&mut tx, KeyType::Authentication, &|| {})
            .context("read auth-slot public key for algorithm detection")?;
        matches!(probe.public_key().public_params(), PublicParams::RSA(_))
    };

    // 2. Verify User PIN.
    let secret_pin: secrecy::SecretString = pin.to_owned().into();
    tx.verify_user_pin(secret_pin)
        .context("Card User PIN verification failed — wrong PIN?")?;

    // 3. Init auth slot and sign.
    let slot = CardSlot::init_from_card(&mut tx, KeyType::Authentication, &|| {})
        .context("failed to init card auth slot for signing")?;

    let (sig_bytes_raw, algo) = if is_rsa {
        let use_sha512 = flags & RSA_SHA2_512_FLAG != 0;
        let (hash_algo, ssh_hash, digest) = if use_sha512 {
            (
                HashAlgorithm::Sha512,
                HashAlg::Sha512,
                sha2::Sha512::digest(data).to_vec(),
            )
        } else {
            (
                HashAlgorithm::Sha256,
                HashAlg::Sha256,
                sha2::Sha256::digest(data).to_vec(),
            )
        };
        let sig_bytes = slot
            .sign(&pgp::types::Password::empty(), hash_algo, &digest)
            .map_err(|e| anyhow::anyhow!("card RSA auth-slot sign failed: {e}"))?;
        let raw = match sig_bytes {
            SignatureBytes::Mpis(mpis) if !mpis.is_empty() => mpis[0].as_ref().to_vec(),
            SignatureBytes::Native(b) => b.to_vec(),
            other => anyhow::bail!("unexpected RSA signature format: {other:?}"),
        };
        (
            raw,
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_hash),
            },
        )
    } else {
        let _ = PublicKeyAlgorithm::EdDSALegacy;
        let sig_bytes = slot
            .sign(&pgp::types::Password::empty(), HashAlgorithm::Sha256, data)
            .map_err(|e| anyhow::anyhow!("card Ed25519 auth-slot sign failed: {e}"))?;
        let raw = match sig_bytes {
            SignatureBytes::Mpis(mpis) if mpis.len() == 2 => {
                let mut out = Vec::with_capacity(64);
                let r: &[u8] = mpis[0].as_ref();
                let s: &[u8] = mpis[1].as_ref();
                if r.len() < 32 {
                    out.resize(32 - r.len(), 0);
                }
                out.extend_from_slice(r);
                if s.len() < 32 {
                    out.resize(64 - s.len(), 0);
                }
                out.extend_from_slice(s);
                out
            }
            SignatureBytes::Native(b) => b.to_vec(),
            other => anyhow::bail!("unexpected Ed25519 signature format: {other:?}"),
        };
        (raw, ssh_key::Algorithm::Ed25519)
    };

    // 4. Encode as SSH wire format.
    let ssh_sig = ssh_key::Signature::new(algo, sig_bytes_raw)
        .map_err(|e| anyhow::anyhow!("SSH signature encoding failed: {e}"))?;
    let wire: Vec<u8> = ssh_sig
        .try_into()
        .map_err(|e: ssh_key::Error| anyhow::anyhow!("SSH wire encoding failed: {e}"))?;
    Ok(wire)
}
