//! CTAP2 command layer (device side).
//!
//! A CTAP2 request over HID is `command_byte ‖ CBOR params`. On success the
//! response payload is CBOR; on failure it is a single status byte. This module
//! defines the command/status constants and a `CtapDevice` dispatcher. It
//! currently implements `authenticatorGetInfo`; assertion/registration arrive
//! in later slices (see ADR 0012).

use anyhow::{Context, Result};
use ciborium::value::Value;

/// CTAP2 command bytes.
pub mod command {
    pub const MAKE_CREDENTIAL: u8 = 0x01;
    pub const GET_ASSERTION: u8 = 0x02;
    pub const GET_INFO: u8 = 0x04;
    pub const CLIENT_PIN: u8 = 0x06;
    pub const RESET: u8 = 0x07;
    pub const GET_NEXT_ASSERTION: u8 = 0x08;
    pub const CREDENTIAL_MGMT: u8 = 0x0A;
    pub const SELECTION: u8 = 0x0B;
}

/// CTAP status codes (a subset; values are the canonical spec values).
pub mod status {
    pub const SUCCESS: u8 = 0x00;
    pub const INVALID_COMMAND: u8 = 0x01;
    pub const INVALID_PARAMETER: u8 = 0x02;
    pub const INVALID_LENGTH: u8 = 0x03;
    pub const CBOR_UNEXPECTED_TYPE: u8 = 0x11;
    pub const INVALID_CBOR: u8 = 0x12;
    pub const MISSING_PARAMETER: u8 = 0x14;
    pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub const OPERATION_DENIED: u8 = 0x27;
    pub const UNSUPPORTED_OPTION: u8 = 0x2B;
    pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub const KEEPALIVE_CANCEL: u8 = 0x2D;
    pub const NO_CREDENTIALS: u8 = 0x2E;
    pub const OTHER: u8 = 0x7F;
}

/// Result of handling one CTAP2 request: the raw response payload.
pub type CtapResponse = Vec<u8>;

/// A CTAP2 authenticator implementation.
pub trait CtapDevice {
    /// Handle a CTAP2 `command` with the given CBOR `params`.
    ///
    /// Implementations return either a CBOR response or a one-byte status.
    fn handle(&self, command: u8, params: &[u8]) -> Result<CtapResponse>;

    /// Abort the operation currently in progress, if any (CTAPHID_CANCEL).
    ///
    /// Called from the transport while [`Self::handle`] may be blocked on
    /// another thread. The blocked call should return
    /// [`status::KEEPALIVE_CANCEL`]. Default: nothing to cancel.
    fn cancel(&self) {}
}

/// Dispatch a CTAP2 request to a [`CtapDevice`], adding the command byte that
/// the HID layer strips.
pub fn dispatch(device: &(impl CtapDevice + ?Sized), request: &[u8]) -> Result<CtapResponse> {
    let (command, params) = request.split_first().context("empty CTAP2 request")?;
    device.handle(*command, params)
}

/// A minimal authenticator that implements `authenticatorGetInfo`.
///
/// `aaguid` identifies this software/virtual authenticator to relying parties.
#[derive(Debug, Clone)]
pub struct GetInfoDevice {
    pub aaguid: [u8; 16],
    pub max_msg_size: u64,
    pub versions: Vec<String>,
}

impl Default for GetInfoDevice {
    fn default() -> Self {
        Self {
            aaguid: *b"p43-fido-agent01", // 16 bytes
            max_msg_size: 1200,
            versions: vec!["FIDO_2_0".to_owned()],
        }
    }
}

impl GetInfoDevice {
    /// Build the `authenticatorGetInfo` CBOR response map.
    pub fn get_info(&self) -> Result<CtapResponse> {
        let options = Value::Map(vec![
            (Value::Text("rk".into()), Value::Bool(true)),
            (Value::Text("up".into()), Value::Bool(true)),
            // Built-in UV: the UI verifies the user (Touch ID / wallet
            // unlock) when a request asks for it. The UV flag is only set
            // when that verification actually happened for the request.
            (Value::Text("uv".into()), Value::Bool(true)),
            (Value::Text("clientPin".into()), Value::Bool(false)),
        ]);

        let map = Value::Map(vec![
            (
                Value::Integer(1i64.into()), // versions
                Value::Array(self.versions.iter().cloned().map(Value::Text).collect()),
            ),
            (
                Value::Integer(3i64.into()), // aaguid
                Value::Bytes(self.aaguid.to_vec()),
            ),
            (Value::Integer(4i64.into()), options), // options
            (
                Value::Integer(5i64.into()), // maxMsgSize
                Value::Integer(self.max_msg_size.into()),
            ),
            (
                Value::Integer(6i64.into()), // pinProtocols
                Value::Array(vec![Value::Integer(1i64.into())]),
            ),
        ]);

        let mut buf = vec![status::SUCCESS];
        ciborium::into_writer(&map, &mut buf).context("encode getInfo CBOR")?;
        Ok(buf)
    }
}

impl CtapDevice for GetInfoDevice {
    fn handle(&self, command: u8, _params: &[u8]) -> Result<CtapResponse> {
        match command {
            command::GET_INFO => self.get_info(),
            // Known CTAP2 commands that are not implemented in this slice.
            command::MAKE_CREDENTIAL
            | command::GET_ASSERTION
            | command::GET_NEXT_ASSERTION
            | command::CLIENT_PIN
            | command::RESET
            | command::CREDENTIAL_MGMT
            | command::SELECTION => Ok(vec![status::UNSUPPORTED_OPTION]),
            _ => Ok(vec![status::INVALID_COMMAND]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value;

    fn decode(bytes: &[u8]) -> Value {
        ciborium::from_reader(bytes).unwrap()
    }

    #[test]
    fn get_info_cbor_shape() {
        let dev = GetInfoDevice::default();
        let bytes = dev.get_info().unwrap();
        // Leading CTAP2 status::SUCCESS byte followed by a 5-entry CBOR map.
        assert_eq!(bytes[0], status::SUCCESS);
        assert_eq!(bytes[1], 0xA5);

        let map = decode(&bytes[1..]);
        let Value::Map(entries) = map else {
            panic!("expected map");
        };
        // versions (key 1)
        let versions = entries
            .iter()
            .find(|(k, _)| *k == Value::Integer(1i64.into()))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(versions, Value::Array(vec![Value::Text("FIDO_2_0".into())]));
        // aaguid (key 3)
        let aaguid = entries
            .iter()
            .find(|(k, _)| *k == Value::Integer(3i64.into()))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(aaguid, Value::Bytes(dev.aaguid.to_vec()));
        // maxMsgSize (key 5)
        let max = entries
            .iter()
            .find(|(k, _)| *k == Value::Integer(5i64.into()))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(max, Value::Integer(dev.max_msg_size.into()));
    }

    #[test]
    fn dispatch_get_info() {
        let dev = GetInfoDevice::default();
        let resp = dispatch(&dev, &[command::GET_INFO]).unwrap();
        assert_eq!(resp[0], status::SUCCESS);
        assert_eq!(resp[1], 0xA5);
    }

    #[test]
    fn dispatch_unknown_command() {
        let dev = GetInfoDevice::default();
        let resp = dispatch(&dev, &[0xEE]).unwrap();
        assert_eq!(resp, vec![status::INVALID_COMMAND]);
    }

    #[test]
    fn dispatch_unimplemented_command() {
        let dev = GetInfoDevice::default();
        let resp = dispatch(&dev, &[command::GET_ASSERTION, 0xA0]).unwrap();
        assert_eq!(resp, vec![status::UNSUPPORTED_OPTION]);
    }

    #[test]
    fn dispatch_empty_request_errors() {
        let dev = GetInfoDevice::default();
        assert!(dispatch(&dev, &[]).is_err());
    }
}
