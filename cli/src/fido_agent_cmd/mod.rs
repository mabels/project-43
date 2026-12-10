//! `p43 fido-agent` — expose a CTAP2 authenticator to the host.
//!
//! ADR 0012. Two transports share the same CTAP2 device:
//!   * `--transport stdio` — raw CTAP HID packets on stdin/stdout (tests/CI).
//!   * `--transport hid`   — a virtual USB HID authenticator visible to the
//!     OS browser stack (macOS `IOHIDUserDevice`; Linux `uhid` later).
//!
//! `--backend ui` (default) relays make/get to the running p43 UI, which
//! shows the approval ("touch"); `--backend local` uses the on-host store
//! (tests/CI; user-present operations only with `--insecure-auto-approve`).

#[cfg(target_os = "macos")]
mod macos_hid;
mod relay;
pub mod subcmd;

use anyhow::Result;
use p43::fido2::credential_store::{credential_store_path, LocalBackend, Presence, StoreKey};
use p43::fido2::ctap::status;
use p43::fido2::ctap::CtapDevice;
use p43::fido2::ctap2::Authenticator;
use p43::fido2::hid::{self, Assembler, BROADCAST_CID, HID_PACKET_SIZE};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subcmd::{FidoAgentArgs, FidoBackend, FidoTransport};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Whether `--verbose` wire/debug logging is enabled.
pub(crate) fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn run(args: FidoAgentArgs, store_dir: &Path) -> Result<()> {
    VERBOSE.store(args.verbose, Ordering::Relaxed);
    let device: SharedDevice = match args.backend {
        FidoBackend::Ui => Arc::new(relay::RelayDevice::connect(
            store_dir,
            Duration::from_secs(args.timeout_secs),
            args.room.clone(),
            args.device.clone(),
            args.gate_passphrase.clone(),
            args.verbose,
        )?),
        FidoBackend::Local => {
            let pw = p43::util::resolve_secret(
                args.gate_passphrase.clone(),
                "P43_GATE_PASSPHRASE",
                "Gate-key passphrase: ",
            )?;
            let gate_store = p43::gate_key::GateKeyStore::open(&store_dir.join("gate-keys"))?;
            let gate_key = gate_store.try_unlock(&pw)?;
            let key = StoreKey::from_wallet_root(gate_key.as_bytes())?;
            if args.insecure_auto_approve {
                eprintln!(
                    "p43 fido-agent: WARNING --insecure-auto-approve: every request is \
                     treated as user-present, with no prompt"
                );
            }
            let presence = Presence {
                user_present: args.insecure_auto_approve,
                user_verified: false,
            };
            let backend =
                LocalBackend::open(credential_store_path(store_dir), key)?.with_presence(presence);
            Arc::new(Authenticator::new(backend))
        }
    };

    match args.transport {
        FidoTransport::Stdio => run_stdio(device),
        FidoTransport::Hid => run_hid(device),
    }
}

/// The authenticator, shared between the transport's receive path (which
/// may call [`CtapDevice::cancel`]) and the worker running operations.
pub(crate) type SharedDevice = Arc<dyn CtapDevice + Send + Sync>;

fn run_stdio(device: SharedDevice) -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut assembler = Assembler::new();

    eprintln!("p43 fido-agent: CTAP2 HID on stdio (CTAP2 getInfo/makeCredential/getAssertion)");

    loop {
        let mut packet = [0u8; HID_PACKET_SIZE];
        match input.read_exact(&mut packet) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }

        let Some(msg) = assembler.feed(&packet)? else {
            continue;
        };
        if verbose() {
            eprintln!(
                "[p43::fido::stdio] cid=0x{:08x} cmd=0x{:02x} len={}",
                msg.cid,
                msg.cmd,
                msg.payload.len()
            );
        }

        for p in respond(device.as_ref(), &msg)? {
            output.write_all(&p)?;
        }
        output.flush()?;
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn run_hid(device: SharedDevice) -> Result<()> {
    macos_hid::run(device)
}

#[cfg(not(target_os = "macos"))]
fn run_hid(_device: SharedDevice) -> Result<()> {
    anyhow::bail!(
        "virtual HID transport is implemented on macOS only so far; on Linux the \
         /dev/uhid backend is the next step (no entitlement needed). Use \
         --transport stdio for now. See ADR 0012."
    )
}

/// Handle one dispatched CTAP HID message and encode the response packets.
///
/// Replies always go out on the request's channel — including `INIT`, whose
/// reply (carrying the newly allocated CID in its payload) is sent on the
/// broadcast channel it arrived on (CTAPHID §11.2.9.1).
///
/// `CANCEL` never gets a reply (CTAPHID §11.2.9.1.5); here, with no operation
/// in flight on this path, it is simply ignored. Transports that run
/// operations concurrently intercept it first and call [`CtapDevice::cancel`].
pub(crate) fn respond(
    device: &dyn CtapDevice,
    msg: &hid::HidMessage,
) -> Result<Vec<[u8; HID_PACKET_SIZE]>> {
    if msg.cmd == hid::cmd::CANCEL {
        return Ok(Vec::new());
    }
    let (resp_cmd, payload) = handle_message(device, msg);
    if verbose() {
        eprintln!(
            "[p43::fido] <- cid=0x{:08x} cmd=0x{:02x} len={}",
            msg.cid,
            resp_cmd,
            payload.len()
        );
    }
    hid::encode(msg.cid, resp_cmd, &payload)
}

/// Next channel id for `INIT` on the broadcast channel. Never 0 or broadcast.
fn allocate_cid() -> u32 {
    static NEXT_CID: AtomicU32 = AtomicU32::new(1);
    loop {
        let cid = NEXT_CID.fetch_add(1, Ordering::Relaxed);
        if cid != 0 && cid != BROADCAST_CID {
            return cid;
        }
    }
}

fn ctap_cmd_name(c: u8) -> &'static str {
    match c {
        0x01 => "makeCredential",
        0x02 => "getAssertion",
        0x04 => "getInfo",
        0x06 => "clientPin",
        0x07 => "reset",
        0x08 => "getNextAssertion",
        0x0a => "credentialMgmt",
        0x0b => "selection",
        _ => "unknown",
    }
}

fn handle_message(device: &dyn CtapDevice, msg: &hid::HidMessage) -> (u8, Vec<u8>) {
    use hid::{cmd, error};

    if verbose() {
        eprintln!(
            "[p43::fido] -> cid=0x{:08x} hidcmd=0x{:02x} len={}",
            msg.cid,
            msg.cmd,
            msg.payload.len()
        );
    }

    match msg.cmd {
        cmd::INIT => {
            let mut nonce = [0u8; 8];
            let n = msg.payload.len().min(8);
            nonce[..n].copy_from_slice(&msg.payload[..n]);
            // INIT on the broadcast channel allocates a fresh channel; INIT on
            // an existing channel resynchronises it and keeps its id.
            let cid = if msg.cid == BROADCAST_CID {
                allocate_cid()
            } else {
                msg.cid
            };
            (cmd::INIT, hid::init_response(&nonce, cid))
        }
        cmd::PING => (cmd::PING, msg.payload.clone()),
        cmd::LOCK => (cmd::LOCK, vec![0]), // 0 = channel currently unlocked
        cmd::WINK => (cmd::WINK, Vec::new()),
        cmd::MSG | cmd::CBOR => {
            let c = msg.payload.first().copied().unwrap_or(0);
            if verbose() {
                eprintln!(
                    "[p43::fido] CTAP2 0x{:02x} ({}) params={}",
                    c,
                    ctap_cmd_name(c),
                    msg.payload.len().saturating_sub(1)
                );
            }
            match p43::fido2::ctap::dispatch(device, &msg.payload) {
                Ok(resp) => {
                    if verbose() {
                        eprintln!(
                            "[p43::fido] CTAP2 resp 0x{:02x} ({}) status=0x{:02x} len={}",
                            c,
                            ctap_cmd_name(c),
                            resp.first().copied().unwrap_or(0),
                            resp.len()
                        );
                    }
                    (msg.cmd, resp)
                }
                Err(e) => {
                    eprintln!("[p43::fido] dispatch error: {e:#}");
                    (cmd::MSG, vec![status::OTHER])
                }
            }
        }
        _ => (cmd::ERROR, vec![error::INVALID_CMD]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p43::fido2::ctap::GetInfoDevice;

    struct InfoOnly;
    impl CtapDevice for InfoOnly {
        fn handle(&self, c: u8, _p: &[u8]) -> Result<p43::fido2::ctap::CtapResponse> {
            assert_eq!(c, p43::fido2::ctap::command::GET_INFO);
            GetInfoDevice::default().get_info()
        }
    }

    fn init_cid(reply: &[[u8; HID_PACKET_SIZE]]) -> u32 {
        // CID(4) CMD(1) BCNT(2) nonce(8) newCID(4)
        u32::from_be_bytes(reply[0][15..19].try_into().unwrap())
    }

    #[test]
    fn broadcast_init_allocates_distinct_channels() {
        let msg = hid::HidMessage {
            cid: BROADCAST_CID,
            cmd: hid::cmd::INIT,
            payload: vec![1; 8],
        };
        let a = init_cid(&respond(&InfoOnly, &msg).unwrap());
        let b = init_cid(&respond(&InfoOnly, &msg).unwrap());
        assert_ne!(a, b);
        assert!(a != 0 && a != BROADCAST_CID);

        // INIT on an existing channel keeps it.
        let resync = hid::HidMessage { cid: a, ..msg };
        assert_eq!(init_cid(&respond(&InfoOnly, &resync).unwrap()), a);
    }

    #[test]
    fn cancel_gets_no_reply() {
        let msg = hid::HidMessage {
            cid: 7,
            cmd: hid::cmd::CANCEL,
            payload: Vec::new(),
        };
        assert!(respond(&InfoOnly, &msg).unwrap().is_empty());
    }
}
