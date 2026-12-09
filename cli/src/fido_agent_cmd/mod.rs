//! `p43 fido-agent` — expose a CTAP2 authenticator to the host.
//!
//! ADR 0012. Today only the `stdio` transport is implemented: raw CTAP HID
//! packets on stdin/stdout, backed by `authenticatorGetInfo`. This is the
//! shared core for the future virtual-HID browser transport and the bus relay
//! to the phone.

pub mod subcmd;

use anyhow::{bail, Result};
use p43::fido2::ctap::{self, GetInfoDevice};
use p43::fido2::hid::{self, Assembler, BROADCAST_CID, HID_PACKET_SIZE};
use std::io::{Read as _, Write as _};
use subcmd::{FidoAgentArgs, FidoTransport};

pub fn run(args: FidoAgentArgs) -> Result<()> {
    match args.transport {
        FidoTransport::Stdio => run_stdio(),
        FidoTransport::Hid => {
            bail!("virtual HID transport is not implemented yet — use --transport stdio (ADR 0012)")
        }
    }
}

fn run_stdio() -> Result<()> {
    let device = GetInfoDevice::default();
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut assembler = Assembler::new();

    eprintln!("p43 fido-agent: CTAP2 HID on stdio — getInfo ready; assertions pending (ADR 0012)");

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

        // INIT is sent on the broadcast channel; replies come back on it too.
        let cid = if msg.cmd == hid::cmd::INIT {
            BROADCAST_CID
        } else {
            msg.cid
        };
        let (resp_cmd, payload) = respond(&device, &msg);
        let packets = hid::encode(cid, resp_cmd, &payload)?;
        for p in packets {
            output.write_all(&p)?;
        }
        output.flush()?;
    }

    Ok(())
}

fn respond(device: &GetInfoDevice, msg: &hid::HidMessage) -> (u8, Vec<u8>) {
    use hid::{cmd, error};

    match msg.cmd {
        cmd::INIT => {
            let mut nonce = [0u8; 8];
            let n = msg.payload.len().min(8);
            nonce[..n].copy_from_slice(&msg.payload[..n]);
            // Deterministic channel allocation; a real transport allocates per host.
            (cmd::INIT, hid::init_response(&nonce, 1))
        }
        cmd::PING => (cmd::PING, msg.payload.clone()),
        cmd::LOCK => (cmd::LOCK, vec![0]), // 0 = channel currently unlocked
        cmd::WINK => (cmd::WINK, Vec::new()),
        cmd::MSG | cmd::CBOR => match ctap::dispatch(device, &msg.payload) {
            Ok(resp) => (msg.cmd, resp),
            Err(_) => (cmd::MSG, vec![ctap::status::OTHER]),
        },
        // No operation is pending, so a stray CANCEL is invalid here.
        cmd::CANCEL => (cmd::ERROR, vec![error::INVALID_CMD]),
        _ => (cmd::ERROR, vec![error::INVALID_CMD]),
    }
}
