//! Remote-touch CTAP2 authenticator.
//!
//! The agent is a normal p43 bus peer: it unlocks the gate-key/wallet, loads its
//! certified device identity (prompting for the gate passphrase like
//! `ssh-agent`), and relays CTAP2 operations to the p43 UI.
//!
//! `authenticatorGetInfo` is answered locally (so the device enumerates).
//! Every `makeCredential` / `getAssertion` — including silent `up=false`
//! probes — is forwarded to the UI, which holds the (sealed) credential store,
//! decides whether to prompt, and returns the CTAP2 response. The agent holds
//! no passkey material and never writes the credential store.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use p43::fido2::ctap::{command, status, CtapDevice, CtapResponse, GetInfoDevice};

use crate::bus_session::{BusOptions, BusSession, BusTransport};

/// A [`CtapDevice`] that forwards make/get to the UI over the bus.
pub struct RelayDevice {
    runtime: Arc<tokio::runtime::Runtime>,
    bus: BusSession,
    timeout: Duration,
    /// Bumped on every CTAPHID_CANCEL; an in-flight relay compares it.
    cancel_gen: AtomicU64,
    cancel_notify: tokio::sync::Notify,
}

enum RelayOutcome {
    Done(Box<Result<p43::protocol::Message>>),
    Cancelled,
}

impl RelayDevice {
    pub fn connect(
        store_dir: &std::path::Path,
        timeout: Duration,
        room: Option<String>,
        device: Option<String>,
        gate_passphrase: Option<String>,
        verbose: bool,
    ) -> Result<Self> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?,
        );
        let opts = BusOptions {
            store_dir: store_dir.to_path_buf(),
            room,
            transports: vec![BusTransport::Matrix, BusTransport::Local],
            parallel: true,
            device,
            wallet_passphrase: gate_passphrase,
            timeout,
            verbose,
            redact_on_complete: false,
        };
        let bus = runtime.block_on(BusSession::connect(opts))?;
        Ok(Self {
            runtime,
            bus,
            timeout,
            cancel_gen: AtomicU64::new(0),
            cancel_notify: tokio::sync::Notify::new(),
        })
    }

    /// Forward a CTAP2 command (`makeCredential` / `getAssertion`) to the UI
    /// over the bus and await its `Fido2Response`.
    fn relay_to_ui(&self, command_byte: u8, params: &[u8]) -> Result<CtapResponse> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let description = match command_byte {
            command::MAKE_CREDENTIAL => "Create passkey".to_string(),
            command::GET_ASSERTION => "Sign in with passkey".to_string(),
            _ => format!("CTAP2 command 0x{command_byte:02x}"),
        };
        let msg = p43::protocol::Message::Fido2Request(p43::protocol::Fido2Request {
            request_id: request_id.clone(),
            command: command_byte,
            params: params.to_vec(),
            description,
            meta: std::collections::HashMap::new(),
            timeout_secs: u32::try_from(self.timeout.as_secs()).unwrap_or(u32::MAX),
        });

        if super::verbose() {
            eprintln!(
                "[p43::fido] relaying 0x{:02x} to UI (request_id={request_id}, params={})",
                command_byte,
                params.len()
            );
        }

        let start_gen = self.cancel_gen.load(Ordering::SeqCst);
        let outcome = self.runtime.block_on(async {
            let notified = self.cancel_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.cancel_gen.load(Ordering::SeqCst) != start_gen {
                return RelayOutcome::Cancelled;
            }
            tokio::select! {
                r = self.bus.request(msg) => RelayOutcome::Done(Box::new(r)),
                _ = &mut notified => RelayOutcome::Cancelled,
            }
        });

        match outcome {
            RelayOutcome::Cancelled => {
                if super::verbose() {
                    eprintln!("[p43::fido] request {request_id} cancelled by the host");
                }
                Ok(vec![status::KEEPALIVE_CANCEL])
            }
            RelayOutcome::Done(done) => match *done {
                Ok(p43::protocol::Message::Fido2Response(resp)) => {
                    if super::verbose() {
                        eprintln!(
                            "[p43::fido] UI response status=0x{:02x} len={}",
                            resp.status,
                            resp.data.len()
                        );
                    }
                    let mut out = Vec::with_capacity(1 + resp.data.len());
                    out.push(resp.status);
                    out.extend_from_slice(&resp.data);
                    Ok(out)
                }
                Ok(other) => {
                    eprintln!("[p43::fido] unexpected bus response: {other:?}");
                    Ok(vec![status::OTHER])
                }
                Err(e) => {
                    eprintln!("[p43::fido] UI relay failed: {e:#}");
                    Ok(vec![status::OTHER])
                }
            },
        }
    }
}

impl CtapDevice for RelayDevice {
    fn handle(&self, command_byte: u8, params: &[u8]) -> Result<CtapResponse> {
        match command_byte {
            // Enumerate locally so the browser sees the device immediately.
            command::GET_INFO => GetInfoDevice::default().get_info(),
            // Both are relayed: the UI owns the credentials and decides
            // whether a prompt is needed (silent `up=false` probes get none).
            command::GET_ASSERTION | command::MAKE_CREDENTIAL => {
                self.relay_to_ui(command_byte, params)
            }
            _ => Ok(vec![status::UNSUPPORTED_OPTION]),
        }
    }

    fn cancel(&self) {
        self.cancel_gen.fetch_add(1, Ordering::SeqCst);
        self.cancel_notify.notify_waiters();
    }
}
