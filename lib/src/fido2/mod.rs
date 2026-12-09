//! FIDO2 / CTAP2 security-key support.
//!
//! Today this provides a **software** authenticator that produces OpenSSH
//! `sk-*` signatures.  It is the test double described in ADR 0011 and is
//! exposed in the UI as "Software FIDO": it exercises the `sk-*` SSH signing
//! path end-to-end (and in CI) without a YubiKey, but it does not claim
//! hardware user-presence or attestation.
//!
//! The signed message follows [`PROTOCOL.u2f`] / CTAP2: the authenticator
//! signs `SHA256(application) || flags || counter || SHA256(data)`, and the
//! SSH signature blob appends the 1-byte flags and 4-byte counter.
//!
//! [`PROTOCOL.u2f`]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f

pub mod ctap;
pub mod hid;

#[cfg(target_os = "macos")]
pub mod host;

use anyhow::{Context, Result};
use ed25519_dalek::{Signer as _, SigningKey};
use rand::RngCore as _;
use sha2::{Digest, Sha256};
use ssh_key::public::{Ed25519PublicKey, SkEd25519};
use ssh_key::{Algorithm, PublicKey, Signature};

/// Default FIDO/U2F application string used by OpenSSH `sk-*` keys.
pub const DEFAULT_APPLICATION: &str = "ssh:";

/// CTAP flag: user presence asserted.
const FLAG_USER_PRESENCE: u8 = 0x01;

/// A software FIDO2 authenticator backed by a single Ed25519 seed.
#[derive(Clone)]
pub struct SoftwareFido2 {
    application: String,
    seed: [u8; 32],
}

impl SoftwareFido2 {
    /// Generate a fresh authenticator and credential handle.
    ///
    /// Returns `(authenticator, credential_id)`; persist the credential id
    /// alongside the seed so the handle survives a wallet round-trip.
    pub fn generate(application: impl Into<String>) -> Result<(Self, Vec<u8>)> {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);

        let mut credential_id = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut credential_id);

        Ok((
            Self {
                application: application.into(),
                seed,
            },
            credential_id,
        ))
    }

    /// Rebuild an authenticator from a previously stored seed.
    pub fn from_seed(application: impl Into<String>, seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| anyhow::anyhow!("FIDO2 Ed25519 seed must be 32 bytes"))?;
        Ok(Self {
            application: application.into(),
            seed,
        })
    }

    /// FIDO/U2F application (rp id), normally `"ssh:"`.
    pub fn application(&self) -> &str {
        &self.application
    }

    /// The raw Ed25519 seed — persist this in the wallet payload.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    /// SSH wire-format public key (`sk-ssh-ed25519@openssh.com`).
    pub fn public_key_wire(&self) -> Result<Vec<u8>> {
        let verifying = self.signing_key().verifying_key();
        let sk = SkEd25519::new(
            Ed25519PublicKey(verifying.to_bytes()),
            self.application.clone(),
        );
        PublicKey::from(sk)
            .to_bytes()
            .context("encode sk-ssh-ed25519 public key")
    }

    /// SSH `SHA256:…` fingerprint of the derived public key.
    pub fn ssh_fingerprint(&self) -> Result<String> {
        let pk = PublicKey::from_bytes(&self.public_key_wire()?)
            .context("parse sk-ssh-ed25519 public key")?;
        Ok(pk.fingerprint(Default::default()).to_string())
    }

    /// Produce a CTAP-style assertion as an SSH signature wire blob.
    ///
    /// `data` is the raw message the SSH client asked to sign.  The returned
    /// bytes encode `string("sk-ssh-ed25519@openssh.com") || string(sig || flags || counter)`.
    pub fn sign(&self, data: &[u8], user_presence: bool, counter: u32) -> Result<Vec<u8>> {
        let flags = if user_presence { FLAG_USER_PRESENCE } else { 0 };

        let mut signed = Vec::with_capacity(32 + 5 + 32);
        signed.extend(Sha256::digest(self.application.as_bytes()));
        signed.push(flags);
        signed.extend(counter.to_be_bytes());
        signed.extend(Sha256::digest(data));

        let sig = self.signing_key().sign(&signed);

        let mut sig_data = Vec::with_capacity(64 + 5);
        sig_data.extend(sig.to_bytes());
        sig_data.push(flags);
        sig_data.extend(counter.to_be_bytes());

        let ssh_sig = Signature::new(Algorithm::SkEd25519, sig_data)
            .map_err(|e| anyhow::anyhow!("build sk signature: {e}"))?;
        ssh_sig
            .try_into()
            .map_err(|e: ssh_key::Error| anyhow::anyhow!("encode sk signature: {e}"))
    }
}

/// Assemble an OpenSSH `sk-*` signature from a CTAP2 `authenticatorGetAssertion`
/// result.
///
/// CTAP2 signs `authData || SHA256(data)`, where `authData` is
/// `SHA256(application) ‖ flags ‖ signCount`. The SSH `sk-*` signature blob is
/// the raw authenticator signature followed by the 1-byte flags and 4-byte
/// big-endian sign counter.
pub fn assemble_sk_signature(
    algorithm: Algorithm,
    auth_data: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        auth_data.len() >= 37,
        "CTAP2 authenticator data too short: {} bytes",
        auth_data.len()
    );
    let flags = auth_data[32];
    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // CTAP2 returns an ASN.1 DER ECDSA signature, but OpenSSH `sk-ecdsa`
    // signatures are two SSH mpints (r, s) (RFC5656 §3.1.2 / PROTOCOL.u2f).
    let (algorithm_name, inner) = match &algorithm {
        Algorithm::SkEcdsaSha2NistP256 => {
            let (r, s) = parse_der_ecdsa_signature(signature)?;
            let mut inner = Vec::new();
            write_ssh_mpint(&mut inner, &r);
            write_ssh_mpint(&mut inner, &s);
            ("sk-ecdsa-sha2-nistp256@openssh.com", inner)
        }
        Algorithm::SkEd25519 => ("sk-ssh-ed25519@openssh.com", signature.to_vec()),
        other => anyhow::bail!("unsupported sk-* algorithm: {other:?}"),
    };

    // Validate the `ssh_key::Signature` data layout: inner signature ‖ flags ‖ counter.
    let mut data = inner.clone();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    Signature::new(algorithm.clone(), data)
        .map_err(|e| anyhow::anyhow!("build sk signature: {e}"))?;

    // OpenSSH wire format: string(algorithm) ‖ string(inner signature) ‖ flags ‖ counter.
    // Built manually because ssh-key 0.6.7's `SkEcdsa` encoder places the trailer
    // inside the inner string while its decoder expects it outside.
    let mut wire = Vec::new();
    ssh_put_string(&mut wire, algorithm_name.as_bytes());
    ssh_put_string(&mut wire, &inner);
    wire.push(flags);
    wire.extend_from_slice(&counter.to_be_bytes());
    Ok(wire)
}

fn ssh_put_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// Parse `SEQUENCE { INTEGER r, INTEGER s }` (DER) and return the unsigned
/// magnitudes of `r` and `s`.
fn parse_der_ecdsa_signature(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut top = DerReader::new(der);
    let (tag, sequence) = top.read_tlv()?;
    anyhow::ensure!(tag == 0x30, "ECDSA signature: expected SEQUENCE");
    anyhow::ensure!(top.is_empty(), "ECDSA signature: trailing bytes");

    let mut inner = DerReader::new(sequence);
    let (r_tag, r) = inner.read_tlv()?;
    let (s_tag, s) = inner.read_tlv()?;
    anyhow::ensure!(
        r_tag == 0x02 && s_tag == 0x02,
        "ECDSA signature: expected INTEGERs"
    );
    anyhow::ensure!(
        inner.is_empty(),
        "ECDSA signature: trailing bytes in SEQUENCE"
    );

    Ok((unsigned_magnitude(r), unsigned_magnitude(s)))
}

/// Strip DER INTEGER sign padding / leading zeros.
fn unsigned_magnitude(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b.to_vec()
}

/// Append an SSH `mpint` (RFC4251): length-prefixed, minimal big-endian, with a
/// leading zero byte when the high bit would otherwise make it negative.
fn write_ssh_mpint(out: &mut Vec<u8>, magnitude: &[u8]) {
    let mut b = magnitude;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    if b.len() == 1 && b[0] == 0 {
        out.extend_from_slice(&0u32.to_be_bytes());
        return;
    }
    let pad = if b.first().is_some_and(|byte| byte & 0x80 != 0) {
        1
    } else {
        0
    };
    out.extend_from_slice(&((b.len() + pad) as u32).to_be_bytes());
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(b);
}

/// Minimal DER TLV reader.
struct DerReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = *self.bytes.get(self.pos).context("DER: truncated tag")?;
        self.pos += 1;
        let len = self.read_len()?;
        let start = self.pos;
        let end = start.checked_add(len).context("DER: length overflow")?;
        anyhow::ensure!(end <= self.bytes.len(), "DER: truncated value");
        self.pos = end;
        Ok((tag, &self.bytes[start..end]))
    }

    fn read_len(&mut self) -> Result<usize> {
        let first = *self.bytes.get(self.pos).context("DER: truncated length")?;
        self.pos += 1;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let n = (first & 0x7f) as usize;
        anyhow::ensure!(n > 0 && n <= 4, "DER: invalid long-form length");
        let mut len = 0usize;
        for _ in 0..n {
            let byte = *self.bytes.get(self.pos).context("DER: truncated length")?;
            self.pos += 1;
            len = (len << 8) | byte as usize;
        }
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Verifier as _;

    #[test]
    fn public_key_round_trips_through_ssh_wire() {
        let (auth, _cid) = SoftwareFido2::generate(DEFAULT_APPLICATION).unwrap();
        let wire = auth.public_key_wire().unwrap();
        let pk = PublicKey::from_bytes(&wire).unwrap();
        assert_eq!(pk.algorithm(), Algorithm::SkEd25519);
        assert_eq!(
            pk.fingerprint(Default::default()).to_string(),
            auth.ssh_fingerprint().unwrap()
        );
    }

    #[test]
    fn signature_verifies_with_ssh_key_verifier() {
        let (auth, _cid) = SoftwareFido2::generate(DEFAULT_APPLICATION).unwrap();
        let wire = auth.public_key_wire().unwrap();
        let pk = PublicKey::from_bytes(&wire).unwrap();

        let msg = b"project-43 fido2 test message";
        let sig_wire = auth.sign(msg, true, 0).unwrap();
        let sig = Signature::try_from(sig_wire.as_slice()).unwrap();

        pk.key_data()
            .verify(msg, &sig)
            .expect("sk signature verifies");
    }

    #[test]
    fn wrong_message_fails_verification() {
        let (auth, _cid) = SoftwareFido2::generate(DEFAULT_APPLICATION).unwrap();
        let pk = PublicKey::from_bytes(&auth.public_key_wire().unwrap()).unwrap();
        let sig_wire = auth.sign(b"right", true, 0).unwrap();
        let sig = Signature::try_from(sig_wire.as_slice()).unwrap();
        assert!(pk.key_data().verify(b"wrong", &sig).is_err());
    }

    #[test]
    fn seed_round_trip_is_deterministic() {
        let (auth, _cid) = SoftwareFido2::generate(DEFAULT_APPLICATION).unwrap();
        let copy = SoftwareFido2::from_seed(DEFAULT_APPLICATION, auth.seed()).unwrap();
        assert_eq!(
            auth.public_key_wire().unwrap(),
            copy.public_key_wire().unwrap()
        );
    }

    #[test]
    fn assembled_ctap_assertion_verifies_as_ssh_sk_signature() {
        use ed25519_dalek::Signer as _;

        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let auth = SoftwareFido2::from_seed(DEFAULT_APPLICATION, &seed).unwrap();
        let pk = PublicKey::from_bytes(&auth.public_key_wire().unwrap()).unwrap();

        // authData = SHA256(application) ‖ flags ‖ signCount
        let mut auth_data = Vec::new();
        auth_data.extend(Sha256::digest(DEFAULT_APPLICATION.as_bytes()));
        auth_data.push(0x01);
        auth_data.extend(3u32.to_be_bytes());

        // CTAP2 signs authData ‖ SHA256(data).
        let msg = b"assemble me";
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(msg));
        let raw_sig = signing.sign(&signed).to_bytes().to_vec();

        let wire = assemble_sk_signature(Algorithm::SkEd25519, &auth_data, &raw_sig).unwrap();
        let sig = Signature::try_from(wire.as_slice()).unwrap();
        pk.key_data()
            .verify(msg, &sig)
            .expect("assembled ssh sk signature verifies");
    }

    fn der_integer(value: &[u8]) -> Vec<u8> {
        let mut content = value.to_vec();
        if content[0] & 0x80 != 0 {
            content.insert(0, 0);
        }
        let mut out = vec![0x02, content.len() as u8];
        out.extend(content);
        out
    }

    fn der_ecdsa(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = der_integer(r);
        body.extend(der_integer(s));
        let mut out = vec![0x30, body.len() as u8];
        out.extend(body);
        out
    }

    #[test]
    fn der_ecdsa_signature_is_reencoded_as_ssh_mpints() {
        // High bit set -> SSH mpint must prepend a 0x00 sign byte.
        let r = [0x80u8; 32];
        let s = [0x01u8; 32];
        let der = der_ecdsa(&r, &s);

        let (pr, ps) = parse_der_ecdsa_signature(&der).unwrap();
        assert_eq!(pr, r);
        assert_eq!(ps, s);

        let mut data = Vec::new();
        write_ssh_mpint(&mut data, &pr);
        write_ssh_mpint(&mut data, &ps);
        // First mpint is 33 bytes: 0x00 padding + 32-byte magnitude.
        assert_eq!(&data[..4], &33u32.to_be_bytes());
        assert_eq!(data[4], 0x00);
        data.push(0x01); // flags
        data.extend_from_slice(&7u32.to_be_bytes()); // counter

        let sig = Signature::new(Algorithm::SkEcdsaSha2NistP256, data).unwrap();
        assert_eq!(sig.algorithm(), Algorithm::SkEcdsaSha2NistP256);
    }

    fn sk_ecdsa_public_key_wire(point: &[u8], application: &str) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        let mut wire = Vec::new();
        put(&mut wire, b"sk-ecdsa-sha2-nistp256@openssh.com");
        put(&mut wire, b"nistp256");
        put(&mut wire, point);
        put(&mut wire, application.as_bytes());
        wire
    }

    #[test]
    fn ecdsa_ctap_assertion_verifies_as_ssh_sk_signature() {
        use p256::ecdsa::signature::Signer as _;
        use p256::ecdsa::SigningKey as P256SigningKey;

        let signing = P256SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = signing.verifying_key().to_encoded_point(false);
        let wire = sk_ecdsa_public_key_wire(point.as_bytes(), DEFAULT_APPLICATION);
        let pk = PublicKey::from_bytes(&wire).unwrap();
        assert_eq!(pk.algorithm(), Algorithm::SkEcdsaSha2NistP256);

        let mut auth_data = Vec::new();
        auth_data.extend(Sha256::digest(DEFAULT_APPLICATION.as_bytes()));
        auth_data.push(0x01);
        auth_data.extend(5u32.to_be_bytes());

        let msg = b"ecdsa ssh message";
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(msg));

        let sig: p256::ecdsa::Signature = signing.sign(&signed);
        let der = sig.to_der();

        let out = assemble_sk_signature(Algorithm::SkEcdsaSha2NistP256, &auth_data, der.as_bytes())
            .unwrap();
        let ssh_sig = Signature::try_from(out.as_slice()).unwrap();
        pk.key_data()
            .verify(msg, &ssh_sig)
            .expect("sk-ecdsa signature verifies");

        // The agent proxy decodes then re-encodes the signature. Guard the
        // vendored ssh-key fix: the re-encoded wire must be byte-identical
        // (flags+counter outside the inner string), or OpenSSH says
        // "invalid format".
        let reencoded: Vec<u8> = ssh_sig.try_into().unwrap();
        assert_eq!(reencoded, out, "sk-ecdsa signature re-encode changed wire");
    }
}
