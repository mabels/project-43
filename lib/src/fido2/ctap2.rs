//! CTAP2 command codec for the authenticator (device) side.
//!
//! Implements `authenticatorMakeCredential` (0x01) and
//! `authenticatorGetAssertion` (0x02) over CBOR, plus the [`CtapBackend`] trait
//! that decides where the credential material lives. A [`LocalBackend`] keeps
//! it on this host (see [`super::credential_store`]); a bus backend forwards the
//! decoded request to the phone/UI (see the CLI `fido-agent`).
//!
//! Only public-key credentials are supported (non-resident and resident-ish),
//! with ES256 (P-256, COSE alg -7) and EdDSA (Ed25519, COSE alg -8).
//!
//! Reference: FIDO Alliance CTAP 2.0/2.1, sections 6.1 (makeCredential) and
//! 6.2 (getAssertion).

use anyhow::Result;
use ciborium::value::Value;

use super::ctap::{self, command, status, CtapDevice, CtapResponse};

/// COSE algorithm identifier: ECDSA w/ SHA-256 (P-256).
pub const COSE_ALG_ES256: i64 = -7;
/// COSE algorithm identifier: EdDSA (Ed25519).
pub const COSE_ALG_EDDSA: i64 = -8;

/// CTAP2 `up` flag: user presence asserted.
pub const FLAG_UP: u8 = 0x01;
/// CTAP2 `uv` flag: user verified.
pub const FLAG_UV: u8 = 0x04;
/// CTAP2 `at` flag: attested credential data included.
pub const FLAG_AT: u8 = 0x40;
/// CTAP2 `ed` flag: extension data included.
pub const FLAG_ED: u8 = 0x80;

/// AAGUID advertised by the p43 virtual authenticator.
pub const AAGUID: [u8; 16] = *b"p43-fido-agent01";

// ── Errors ────────────────────────────────────────────────────────────────────

/// A CTAP2 status-code error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtapError(pub u8);

impl CtapError {
    pub fn status(self) -> u8 {
        self.0
    }
}

impl std::fmt::Display for CtapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CTAP2 status 0x{:02x}", self.0)
    }
}

impl std::error::Error for CtapError {}

/// Result alias carrying a CTAP2 status on failure.
pub type CtapResult<T> = std::result::Result<T, CtapError>;

// ── Data model ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntity {
    pub id: Vec<u8>,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    pub credential_id: Vec<u8>,
    /// Requested COSE algorithm (makeCredential `pubKeyCredParams`) or the
    /// credential's algorithm (getAssertion `allowList`), when present.
    pub alg: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    pub client_data_hash: Vec<u8>,
    pub rp: RelyingParty,
    pub user: UserEntity,
    pub pub_key_cred_params: Vec<CredentialDescriptor>,
    pub exclude_list: Vec<CredentialDescriptor>,
    /// Requested `rk` (discoverable/resident) option.
    pub require_resident_key: bool,
    /// Requested `uv` option.
    pub require_user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredentialResponse {
    /// Attestation format string; `"none"` for self-attestation-free.
    pub fmt: String,
    pub auth_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub allow_list: Vec<CredentialDescriptor>,
    /// Requested `up` option (defaults to true).
    pub user_presence: bool,
    /// Requested `uv` option.
    pub user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetAssertionResponse {
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Option<UserEntity>,
    pub number_of_credentials: Option<u32>,
}

// ── Backend trait ─────────────────────────────────────────────────────────────

/// Where makeCredential/getAssertion are actually performed.
///
/// `LocalBackend` keeps the secrets on this host; a bus backend sends the
/// request to the phone/UI and blocks for the reply. Implementations must be
/// `Send + Sync` (the HID loop and bus worker may call from different threads).
pub trait CtapBackend: Send + Sync {
    fn get_info(&self) -> super::ctap::GetInfoDevice;
    fn make_credential(&self, req: &MakeCredentialRequest) -> CtapResult<MakeCredentialResponse>;
    fn get_assertion(&self, req: &GetAssertionRequest) -> CtapResult<GetAssertionResponse>;
}

/// A [`CtapDevice`] that decodes CTAP2 CBOR, delegates to a [`CtapBackend`],
/// and encodes the CTAP2 response.
pub struct Authenticator<B: CtapBackend> {
    backend: B,
}

impl<B: CtapBackend> Authenticator<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Borrow the backend (used by the CLI to reach the credential store).
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: CtapBackend> CtapDevice for Authenticator<B> {
    fn handle(&self, command_byte: u8, params: &[u8]) -> Result<CtapResponse> {
        match command_byte {
            command::GET_INFO => self.backend.get_info().get_info(),
            command::MAKE_CREDENTIAL => {
                let req = match decode_make_credential(params) {
                    Ok(r) => r,
                    Err(e) => return Ok(vec![e.status()]),
                };
                Ok(match self.backend.make_credential(&req) {
                    Ok(resp) => encode_make_credential_response(&resp)?,
                    Err(e) => vec![e.status()],
                })
            }
            command::GET_ASSERTION => {
                let req = match decode_get_assertion(params) {
                    Ok(r) => r,
                    Err(e) => return Ok(vec![e.status()]),
                };
                Ok(match self.backend.get_assertion(&req) {
                    Ok(resp) => encode_get_assertion_response(&resp)?,
                    Err(e) => vec![e.status()],
                })
            }
            command::GET_NEXT_ASSERTION
            | command::CLIENT_PIN
            | command::RESET
            | command::CREDENTIAL_MGMT
            | command::SELECTION => Ok(vec![status::UNSUPPORTED_OPTION]),
            _ => Ok(vec![status::INVALID_COMMAND]),
        }
    }
}

// ── CBOR decode ───────────────────────────────────────────────────────────────

fn map_get(entries: &[(Value, Value)], key: i64) -> Option<&Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i64::try_from(*i).ok() == Some(key)))
        .map(|(_, v)| v)
}

#[allow(clippy::needless_lifetimes)]
fn map_get_text<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
        .map(|(_, v)| v)
}

fn as_bytes(v: &Value) -> CtapResult<Vec<u8>> {
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

fn as_text(v: &Value) -> CtapResult<String> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

fn as_int(v: &Value) -> CtapResult<i64> {
    match v {
        Value::Integer(i) => i64::try_from(*i).map_err(|_| CtapError(status::CBOR_UNEXPECTED_TYPE)),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

fn as_map(v: &Value) -> CtapResult<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

fn parse_rp(v: &Value) -> CtapResult<RelyingParty> {
    let m = as_map(v)?;
    let id = map_get_text(m, "id")
        .map(as_text)
        .transpose()?
        .unwrap_or_default();
    let name = map_get_text(m, "name")
        .map(as_text)
        .transpose()?
        .unwrap_or_else(|| id.clone());
    Ok(RelyingParty { id, name })
}

fn parse_user(v: &Value) -> CtapResult<UserEntity> {
    let m = as_map(v)?;
    let id = match map_get_text(m, "id") {
        Some(v) => as_bytes(v)?,
        None => return Err(CtapError(status::MISSING_PARAMETER)),
    };
    let name = map_get_text(m, "name")
        .map(as_text)
        .transpose()?
        .unwrap_or_default();
    let display_name = map_get_text(m, "displayName")
        .map(as_text)
        .transpose()?
        .unwrap_or_else(|| name.clone());
    Ok(UserEntity {
        id,
        name,
        display_name,
    })
}

fn parse_cred_descriptor(v: &Value) -> CtapResult<CredentialDescriptor> {
    let m = as_map(v)?;
    let credential_id = match map_get_text(m, "id") {
        Some(v) => as_bytes(v)?,
        None => return Err(CtapError(status::MISSING_PARAMETER)),
    };
    let alg = match map_get_text(m, "alg") {
        Some(v) => Some(as_int(v)?),
        None => None,
    };
    Ok(CredentialDescriptor { credential_id, alg })
}

fn parse_cred_list(v: &Value) -> CtapResult<Vec<CredentialDescriptor>> {
    match v {
        Value::Array(items) => items.iter().map(parse_cred_descriptor).collect(),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

/// `pubKeyCredParams` entries: `{ "type": "public-key", "alg": i64 }` (no id).
fn parse_pub_key_params(v: &Value) -> CtapResult<Vec<CredentialDescriptor>> {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                let m = as_map(item)?;
                let alg = map_get_text(m, "alg").ok_or(CtapError(status::MISSING_PARAMETER))?;
                Ok(CredentialDescriptor {
                    credential_id: Vec::new(),
                    alg: Some(as_int(alg)?),
                })
            })
            .collect(),
        _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
    }
}

fn parse_options_flag(v: &Value, key: &str, default: bool) -> CtapResult<bool> {
    let m = as_map(v)?;
    for (k, val) in m {
        if let Value::Text(name) = k {
            if name == key {
                return match val {
                    Value::Bool(b) => Ok(*b),
                    _ => Err(CtapError(status::CBOR_UNEXPECTED_TYPE)),
                };
            }
        }
    }
    Ok(default)
}

pub fn decode_make_credential(params: &[u8]) -> CtapResult<MakeCredentialRequest> {
    let v: Value = ciborium::from_reader(params).map_err(|_| CtapError(status::INVALID_CBOR))?;
    let m = as_map(&v)?;

    let client_data_hash = as_bytes(map_get(m, 1).ok_or(CtapError(status::MISSING_PARAMETER))?)?;
    let rp = parse_rp(map_get(m, 2).ok_or(CtapError(status::MISSING_PARAMETER))?)?;
    let user = parse_user(map_get(m, 3).ok_or(CtapError(status::MISSING_PARAMETER))?)?;

    let params_val = map_get(m, 4).ok_or(CtapError(status::MISSING_PARAMETER))?;
    let pub_key_cred_params = parse_pub_key_params(params_val)?;
    if pub_key_cred_params.is_empty() {
        return Err(CtapError(status::MISSING_PARAMETER));
    }

    let exclude_list = match map_get(m, 5) {
        Some(v) => parse_cred_list(v)?,
        None => Vec::new(),
    };
    let options = map_get(m, 7);
    let require_resident_key = match options {
        Some(v) => parse_options_flag(v, "rk", false)?,
        None => false,
    };
    let require_user_verification = match options {
        Some(v) => parse_options_flag(v, "uv", false)?,
        None => false,
    };

    Ok(MakeCredentialRequest {
        client_data_hash,
        rp,
        user,
        pub_key_cred_params,
        exclude_list,
        require_resident_key,
        require_user_verification,
    })
}

pub fn decode_get_assertion(params: &[u8]) -> CtapResult<GetAssertionRequest> {
    let v: Value = ciborium::from_reader(params).map_err(|_| CtapError(status::INVALID_CBOR))?;
    let m = as_map(&v)?;

    let rp_id = as_text(map_get(m, 1).ok_or(CtapError(status::MISSING_PARAMETER))?)?;
    let client_data_hash = as_bytes(map_get(m, 2).ok_or(CtapError(status::MISSING_PARAMETER))?)?;
    let allow_list = match map_get(m, 3) {
        Some(v) => parse_cred_list(v)?,
        None => Vec::new(),
    };
    let options = map_get(m, 5);
    let user_presence = match options {
        Some(v) => parse_options_flag(v, "up", true)?,
        None => true,
    };
    let user_verification = match options {
        Some(v) => parse_options_flag(v, "uv", false)?,
        None => false,
    };

    Ok(GetAssertionRequest {
        rp_id,
        client_data_hash,
        allow_list,
        user_presence,
        user_verification,
    })
}

// ── CBOR encode ───────────────────────────────────────────────────────────────

pub fn encode_make_credential_response(resp: &MakeCredentialResponse) -> Result<CtapResponse> {
    let map = Value::Map(vec![
        (Value::Integer(1i64.into()), Value::Text(resp.fmt.clone())),
        (
            Value::Integer(2i64.into()),
            Value::Bytes(resp.auth_data.clone()),
        ),
        // attStmt: empty map for fmt "none".
        (Value::Integer(3i64.into()), Value::Map(Vec::new())),
    ]);
    let mut out = vec![status::SUCCESS];
    ciborium::into_writer(&map, &mut out).map_err(anyhow::Error::from)?;
    Ok(out)
}

fn encode_credential_descriptor(credential_id: &[u8]) -> Value {
    // Canonical CBOR (CTAP2): shorter keys first → "id" before "type".
    Value::Map(vec![
        (
            Value::Text("id".into()),
            Value::Bytes(credential_id.to_vec()),
        ),
        (Value::Text("type".into()), Value::Text("public-key".into())),
    ])
}

fn encode_user(user: &UserEntity) -> Value {
    Value::Map(vec![
        (Value::Text("id".into()), Value::Bytes(user.id.clone())),
        (Value::Text("name".into()), Value::Text(user.name.clone())),
        (
            Value::Text("displayName".into()),
            Value::Text(user.display_name.clone()),
        ),
    ])
}

pub fn encode_get_assertion_response(resp: &GetAssertionResponse) -> Result<CtapResponse> {
    let mut entries = vec![
        (
            Value::Integer(1i64.into()),
            encode_credential_descriptor(&resp.credential_id),
        ),
        (
            Value::Integer(2i64.into()),
            Value::Bytes(resp.auth_data.clone()),
        ),
        (
            Value::Integer(3i64.into()),
            Value::Bytes(resp.signature.clone()),
        ),
    ];
    if let Some(user) = &resp.user {
        entries.push((Value::Integer(4i64.into()), encode_user(user)));
    }
    if let Some(n) = resp.number_of_credentials {
        entries.push((
            Value::Integer(5i64.into()),
            Value::Integer((n as i64).into()),
        ));
    }
    let mut out = vec![status::SUCCESS];
    ciborium::into_writer(&Value::Map(entries), &mut out).map_err(anyhow::Error::from)?;
    Ok(out)
}

// ── Auth-data helpers ─────────────────────────────────────────────────────────

/// Build CTAP2 authenticator data.
///
/// `attested` carries `(credential_id, cose_public_key)` for makeCredential
/// (which sets the `at` flag); pass `None` for getAssertion.
pub fn build_auth_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested: Option<(&[u8], Value)>,
) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let mut flags = flags;
    if attested.is_some() {
        flags |= FLAG_AT;
    }

    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());

    if let Some((credential_id, cose_key)) = attested {
        out.extend_from_slice(&AAGUID);
        out.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        out.extend_from_slice(credential_id);
        // COSE public key as CBOR (unwrapped, i.e. a bare map).
        ciborium::into_writer(&cose_key, &mut out).expect("write COSE key");
    }

    out
}

/// `ctap::dispatch` convenience for a concrete [`CtapBackend`].
pub fn dispatch<B: CtapBackend>(auth: &Authenticator<B>, request: &[u8]) -> Result<CtapResponse> {
    ctap::dispatch(auth, request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cred_req() -> Vec<u8> {
        let map = Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Bytes(vec![9u8; 32])),
            (
                Value::Integer(2i64.into()),
                Value::Map(vec![
                    (Value::Text("id".into()), Value::Text("example.com".into())),
                    (Value::Text("name".into()), Value::Text("Example".into())),
                ]),
            ),
            (
                Value::Integer(3i64.into()),
                Value::Map(vec![
                    (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
                    (Value::Text("name".into()), Value::Text("alice".into())),
                ]),
            ),
            (
                Value::Integer(4i64.into()),
                Value::Array(vec![Value::Map(vec![
                    (Value::Text("type".into()), Value::Text("public-key".into())),
                    (Value::Text("alg".into()), Value::Integer((-7i64).into())),
                ])]),
            ),
            (
                Value::Integer(7i64.into()),
                Value::Map(vec![(Value::Text("rk".into()), Value::Bool(true))]),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        out
    }

    #[test]
    fn decodes_make_credential() {
        let req = decode_make_credential(&make_cred_req()).unwrap();
        assert_eq!(req.rp.id, "example.com");
        assert_eq!(req.user.id, vec![1, 2, 3]);
        assert_eq!(req.pub_key_cred_params[0].alg, Some(-7));
        assert!(req.require_resident_key);
    }

    #[test]
    fn decodes_get_assertion() {
        let map = Value::Map(vec![
            (
                Value::Integer(1i64.into()),
                Value::Text("example.com".into()),
            ),
            (Value::Integer(2i64.into()), Value::Bytes(vec![7u8; 32])),
            (
                Value::Integer(3i64.into()),
                Value::Array(vec![Value::Map(vec![
                    (Value::Text("type".into()), Value::Text("public-key".into())),
                    (Value::Text("id".into()), Value::Bytes(vec![4, 5, 6])),
                ])]),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        let req = decode_get_assertion(&out).unwrap();
        assert_eq!(req.rp_id, "example.com");
        assert_eq!(req.allow_list[0].credential_id, vec![4, 5, 6]);
        assert!(req.user_presence);
    }

    #[test]
    fn auth_data_layout() {
        let cose = Value::Map(vec![(
            Value::Integer(1i64.into()),
            Value::Integer(2i64.into()),
        )]);
        let ad = build_auth_data("example.com", FLAG_UP, 5, Some((&[1, 2, 3], cose)));
        assert_eq!(ad.len(), 32 + 1 + 4 + 16 + 2 + 3 + 3);
        assert_eq!(ad[32] & FLAG_AT, FLAG_AT);
        assert_eq!(&ad[33..37], &5u32.to_be_bytes());
    }

    #[test]
    fn invalid_cbor_is_rejected() {
        assert_eq!(
            decode_make_credential(&[0xff]).unwrap_err().status(),
            status::INVALID_CBOR
        );
    }

    #[test]
    fn authenticator_make_then_get_end_to_end() {
        use crate::fido2::credential_store::{LocalBackend, Presence};

        let auth = Authenticator::new(LocalBackend::in_memory().with_presence(Presence {
            user_present: true,
            user_verified: false,
        }));

        // getInfo
        let info = ctap::dispatch(&auth, &[command::GET_INFO]).unwrap();
        assert_eq!(info[0], status::SUCCESS);

        // makeCredential
        let mut req = vec![command::MAKE_CREDENTIAL];
        req.extend(make_cred_req());
        let resp = ctap::dispatch(&auth, &req).unwrap();
        assert_eq!(resp[0], status::SUCCESS);

        // Pull the credential id out of the attested credential data:
        // rpIdHash(32) flags(1) signCount(4) aaguid(16) credIdLen(2) credId…
        let v: Value = ciborium::from_reader(&resp[1..]).unwrap();
        let Value::Map(m) = v else {
            panic!("expected map")
        };
        let auth_data = m
            .iter()
            .find(|(k, _)| *k == Value::Integer(2i64.into()))
            .map(|(_, val)| val.clone())
            .unwrap();
        let Value::Bytes(auth_data) = auth_data else {
            panic!("authData not bytes")
        };
        let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let cred_id = auth_data[55..55 + cred_len].to_vec();

        // getAssertion with an allowList for that credential.
        let params = Value::Map(vec![
            (
                Value::Integer(1i64.into()),
                Value::Text("example.com".into()),
            ),
            (Value::Integer(2i64.into()), Value::Bytes(vec![7u8; 32])),
            (
                Value::Integer(3i64.into()),
                Value::Array(vec![Value::Map(vec![
                    (Value::Text("type".into()), Value::Text("public-key".into())),
                    (Value::Text("id".into()), Value::Bytes(cred_id.clone())),
                ])]),
            ),
        ]);
        let mut params_bytes = Vec::new();
        ciborium::into_writer(&params, &mut params_bytes).unwrap();
        let mut req = vec![command::GET_ASSERTION];
        req.extend(params_bytes);
        let resp = ctap::dispatch(&auth, &req).unwrap();
        assert_eq!(resp[0], status::SUCCESS);

        // Verify the assertion signature with the stored secret.
        let Value::Map(m) = ciborium::from_reader(&resp[1..]).unwrap() else {
            panic!("expected map")
        };
        let ga_auth_data = match m
            .iter()
            .find(|(k, _)| *k == Value::Integer(2i64.into()))
            .map(|(_, v)| v.clone())
            .unwrap()
        {
            Value::Bytes(b) => b,
            _ => panic!("authData not bytes"),
        };
        let sig_bytes = match m
            .iter()
            .find(|(k, _)| *k == Value::Integer(3i64.into()))
            .map(|(_, v)| v.clone())
            .unwrap()
        {
            Value::Bytes(b) => b,
            _ => panic!("signature not bytes"),
        };

        let cred = auth
            .backend()
            .credentials()
            .into_iter()
            .find(|c| c.credential_id == cred_id)
            .expect("stored credential");

        use p256::ecdsa::signature::Verifier as _;
        let sk = p256::ecdsa::SigningKey::from_slice(&cred.secret).unwrap();
        let mut signed = ga_auth_data;
        signed.extend_from_slice(&[7u8; 32]);
        let sig = p256::ecdsa::Signature::from_der(&sig_bytes).unwrap();
        sk.verifying_key().verify(&signed, &sig).unwrap();
    }
}
