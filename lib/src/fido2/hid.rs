//! CTAP HID packet framing.
//!
//! FIDO2 authenticators expose a 64-byte HID report protocol. A logical CTAP
//! message is split into one *init* packet (carrying the command and total
//! length) followed by zero or more *continuation* packets. This module encodes
//! and reassembles those packets; it contains no cryptography.
//!
//! Reference: FIDO Alliance *Client to Authenticator Protocol (CTAP) 2.0*,
//! section 11.2.4 (USB HID).

use anyhow::{bail, Result};

/// Fixed HID report size for the FIDO usage page (0xF1D0).
pub const HID_PACKET_SIZE: usize = 64;

/// Bytes available for payload in an init packet (64 − CID(4) − CMD(1) − BCNT(2)).
pub const INIT_DATA_SIZE: usize = 57;

/// Bytes available for payload in a continuation packet (64 − CID(4) − SEQ(1)).
pub const CONT_DATA_SIZE: usize = 59;

/// Largest logical message: one init packet + 128 continuation packets.
pub const MAX_MESSAGE_SIZE: usize = INIT_DATA_SIZE + 128 * CONT_DATA_SIZE;

/// Broadcast channel id used for `INIT`.
pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;

/// Command byte values (init packet).
pub mod cmd {
    pub const PING: u8 = 0x81;
    pub const MSG: u8 = 0x83;
    pub const LOCK: u8 = 0x84;
    pub const INIT: u8 = 0x86;
    pub const WINK: u8 = 0x88;
    pub const CBOR: u8 = 0x90;
    pub const CANCEL: u8 = 0x91;
    pub const KEEPALIVE: u8 = 0xBB;
    pub const ERROR: u8 = 0xBF;
}

/// `ERROR` payload codes.
pub mod error {
    pub const INVALID_CMD: u8 = 0x01;
    pub const INVALID_PAR: u8 = 0x02;
    pub const INVALID_LEN: u8 = 0x03;
    pub const INVALID_SEQ: u8 = 0x04;
    pub const MSG_TIMEOUT: u8 = 0x05;
    pub const CHANNEL_BUSY: u8 = 0x06;
    pub const INVALID_CHANNEL: u8 = 0x0B;
    pub const OTHER: u8 = 0x7F;
}

/// Capability flags advertised in the `INIT` response.
pub mod capability {
    pub const WINK: u8 = 0x01;
    pub const CBOR: u8 = 0x04;
    pub const NMSG: u8 = 0x08;
}

const INIT_HEADER_SIZE: usize = 7; // CID(4) + CMD(1) + BCNT(2)
const CONT_HEADER_SIZE: usize = 5; // CID(4) + SEQ(1)

/// A decoded logical CTAP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HidMessage {
    pub cid: u32,
    pub cmd: u8,
    pub payload: Vec<u8>,
}

/// Split `payload` into 64-byte HID packets for channel `cid` and command `cmd`.
pub fn encode(cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<[u8; HID_PACKET_SIZE]>> {
    if payload.len() > MAX_MESSAGE_SIZE {
        bail!(
            "CTAP HID message too large: {} > {} bytes",
            payload.len(),
            MAX_MESSAGE_SIZE
        );
    }

    let total = payload.len();
    let mut packets = Vec::with_capacity(1 + total.div_ceil(CONT_DATA_SIZE));
    let mut packet = [0u8; HID_PACKET_SIZE];
    packet[..4].copy_from_slice(&cid.to_be_bytes());
    packet[4] = cmd;
    packet[5..7].copy_from_slice(&(total as u16).to_be_bytes());

    let first = total.min(INIT_DATA_SIZE);
    packet[INIT_HEADER_SIZE..INIT_HEADER_SIZE + first].copy_from_slice(&payload[..first]);
    packets.push(packet);

    let mut offset = first;
    let mut seq: u8 = 0;
    while offset < total {
        if seq > 0x7F {
            bail!("CTAP HID sequence overflow (message too large)");
        }
        let take = (total - offset).min(CONT_DATA_SIZE);
        let mut packet = [0u8; HID_PACKET_SIZE];
        packet[..4].copy_from_slice(&cid.to_be_bytes());
        packet[4] = seq;
        packet[CONT_HEADER_SIZE..CONT_HEADER_SIZE + take]
            .copy_from_slice(&payload[offset..offset + take]);
        packets.push(packet);
        offset += take;
        seq += 1;
    }

    Ok(packets)
}

/// Incremental reassembler for one logical message at a time.
///
/// CTAP channels are sequential per message; interleaving is handled by the
/// caller (packets for other channel ids should be routed elsewhere). The
/// assembler distinguishes init from continuation packets by the SEQ/CMD byte:
/// sequence numbers are `0x00..=0x7F`, command bytes are `>= 0x80`.
#[derive(Debug, Default)]
pub struct Assembler {
    state: Option<State>,
}

#[derive(Debug)]
struct State {
    cid: u32,
    cmd: u8,
    total: usize,
    buf: Vec<u8>,
    next_seq: u8,
}

impl Assembler {
    pub fn new() -> Self {
        Self { state: None }
    }

    /// Feed one 64-byte packet. Returns `Some(message)` when the logical
    /// message is complete, or `None` when more packets are needed.
    pub fn feed(&mut self, packet: &[u8; HID_PACKET_SIZE]) -> Result<Option<HidMessage>> {
        let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        let code = packet[4];

        if code < 0x80 {
            // Continuation packet.
            let st = match self.state.as_mut() {
                Some(st) => st,
                None => bail!("CTAP HID continuation packet with no active message"),
            };
            if st.cid != cid {
                bail!(
                    "CTAP HID continuation channel mismatch: got {cid:#010x}, expected {:#010x}",
                    st.cid
                );
            }
            if code != st.next_seq {
                bail!(
                    "CTAP HID bad sequence: got {code}, expected {}",
                    st.next_seq
                );
            }

            let want = st.total - st.buf.len();
            let take = want.min(CONT_DATA_SIZE);
            st.buf
                .extend_from_slice(&packet[CONT_HEADER_SIZE..CONT_HEADER_SIZE + take]);

            if st.buf.len() == st.total {
                let st = self.state.take().expect("state present");
                return Ok(Some(HidMessage {
                    cid: st.cid,
                    cmd: st.cmd,
                    payload: st.buf,
                }));
            }

            st.next_seq = st
                .next_seq
                .checked_add(1)
                .filter(|s| *s <= 0x7F)
                .ok_or_else(|| anyhow::anyhow!("CTAP HID sequence overflow"))?;
            return Ok(None);
        }

        // Init packet.
        let total = u16::from_be_bytes([packet[5], packet[6]]) as usize;
        if total > MAX_MESSAGE_SIZE {
            bail!("CTAP HID init length too large: {total}");
        }

        let take = total.min(INIT_DATA_SIZE);
        let buf = packet[INIT_HEADER_SIZE..INIT_HEADER_SIZE + take].to_vec();
        if buf.len() == total {
            return Ok(Some(HidMessage {
                cid,
                cmd: code,
                payload: buf,
            }));
        }
        self.state = Some(State {
            cid,
            cmd: code,
            total,
            buf,
            next_seq: 0,
        });
        Ok(None)
    }
}

/// Build the 17-byte `INIT` response payload.
///
/// Layout: nonce(8) ‖ new CID(4) ‖ protocol version(1 = 2) ‖
/// device version major/minor/build(3) ‖ capabilities(1).
pub fn init_response(nonce: &[u8; 8], new_cid: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(17);
    v.extend_from_slice(nonce);
    v.extend_from_slice(&new_cid.to_be_bytes());
    v.push(2); // CTAP HID protocol version
    v.extend_from_slice(&[1, 0, 0]); // device version major/minor/build
    v.push(capability::CBOR | capability::NMSG);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(cid: u32, cmd: u8, payload: &[u8]) {
        let packets = encode(cid, cmd, payload).unwrap();
        let mut asm = Assembler::new();
        let mut done = None;
        for p in &packets {
            assert_eq!(p.len(), HID_PACKET_SIZE);
            if let Some(msg) = asm.feed(p).unwrap() {
                done = Some(msg);
            }
        }
        let msg = done.expect("message should complete");
        assert_eq!(
            msg,
            HidMessage {
                cid,
                cmd,
                payload: payload.to_vec()
            }
        );
    }

    #[test]
    fn small_message_fits_one_packet() {
        round_trip(0x11223344, cmd::MSG, b"hello");
    }

    #[test]
    fn empty_payload() {
        round_trip(BROADCAST_CID, cmd::INIT, &[]);
    }

    #[test]
    fn exactly_init_capacity() {
        round_trip(1, cmd::MSG, &vec![0xAB; INIT_DATA_SIZE]);
    }

    #[test]
    fn one_continuation() {
        round_trip(1, cmd::MSG, &vec![0xCD; INIT_DATA_SIZE + 1]);
    }

    #[test]
    fn multi_continuation() {
        for len in [58usize, 100, 512, MAX_MESSAGE_SIZE] {
            round_trip(7, cmd::MSG, &vec![0x5A; len]);
        }
    }

    #[test]
    fn init_packet_layout() {
        let packets = encode(0x0A0B0C0D, cmd::CBOR, b"abc").unwrap();
        assert_eq!(packets.len(), 1);
        let p = packets[0];
        assert_eq!(&p[..4], &[0x0A, 0x0B, 0x0C, 0x0D]);
        assert_eq!(p[4], cmd::CBOR);
        assert_eq!(&p[5..7], &[0x00, 0x03]);
        assert_eq!(&p[7..10], b"abc");
        assert!(p[10..].iter().all(|b| *b == 0));
    }

    #[test]
    fn oversized_rejected() {
        assert!(encode(1, cmd::MSG, &vec![0u8; MAX_MESSAGE_SIZE + 1]).is_err());
    }

    #[test]
    fn bad_sequence_rejected() {
        let mut packets = encode(1, cmd::MSG, &vec![0u8; 200]).unwrap();
        let mut asm = Assembler::new();
        assert!(asm.feed(&packets[0]).unwrap().is_none());
        // Corrupt the first continuation's sequence number.
        packets[1][4] = 5;
        assert!(asm.feed(&packets[1]).is_err());
    }

    #[test]
    fn continuation_without_init_rejected() {
        let mut packet = [0u8; HID_PACKET_SIZE];
        packet[..4].copy_from_slice(&1u32.to_be_bytes());
        packet[4] = 0; // SEQ 0
        let mut asm = Assembler::new();
        assert!(asm.feed(&packet).is_err());
    }

    #[test]
    fn init_response_layout() {
        let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let resp = init_response(&nonce, 0xDEADBEEF);
        assert_eq!(resp.len(), 17);
        assert_eq!(&resp[..8], &nonce);
        assert_eq!(&resp[8..12], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(resp[12], 2);
        assert_eq!(resp[16], capability::CBOR | capability::NMSG);
    }
}
