//! Shared p43 bus session used by both `ssh-agent` and `fido-agent`.
//!
//! Owns the whole transport/identity/encryption stack:
//!   * transport router (Matrix + local UDS, same as `--transport`),
//!   * decrypt middleware (external `BusSecure` → internal plaintext),
//!   * internal dispatcher (request_id → pending reply),
//!   * device identity: gate-key/wallet certified device, or legacy CSR
//!     registration approved in the UI,
//!   * authority pubkey, and the encrypt worker (seal → router).
//!
//! Agents only call [`BusSession::request`] with a protocol [`Message`] and get
//! the matching response back; the transport and crypto are identical whether
//! the UI is local (UDS) or remote (Matrix).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use p43::bus::{
    self, load_or_generate_device_key, AuthorityPub, DecryptResult, DeviceKey, OutboundBusMessage,
};
use p43::matrix::{device_id_from_config, resolve_agent_room, MatrixConfig, RoomPointerStore};
use p43::protocol::{BusCsrRequest, Message};
use tokio::sync::{mpsc, oneshot, Mutex};

/// Request-id → reply sender. The dispatcher fills these from the internal bus.
type PendingMap = Arc<Mutex<HashMap<String, oneshot::Sender<(Message, String)>>>>;

/// Device key + authority signing key, populated once the identity is loaded.
type DecryptState = std::sync::Mutex<Option<(Arc<DeviceKey>, [u8; 32])>>;

/// Which transport backend(s) the session should enable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BusTransport {
    Matrix,
    Local,
}

/// Options for [`BusSession::connect`].
pub struct BusOptions {
    pub store_dir: PathBuf,
    pub room: Option<String>,
    pub transports: Vec<BusTransport>,
    pub parallel: bool,
    pub device: Option<String>,
    pub wallet_passphrase: Option<String>,
    pub timeout: Duration,
    pub verbose: bool,
    pub redact_on_complete: bool,
}

/// A connected, encrypted p43 bus session.
#[derive(Clone)]
pub struct BusSession {
    pending: PendingMap,
    outbound_tx: mpsc::UnboundedSender<OutboundBusMessage>,
    authority_ecdh_pub: [u8; 32],
    pub room_id: String,
    pub timeout: Duration,
    pub verbose: bool,
    send_instants: Arc<std::sync::Mutex<HashMap<String, Instant>>>,
    _router: Arc<p43::bus::TransportRouter>,
}

impl BusSession {
    /// Build the full stack: transports, decrypt, identity, authority, encrypt.
    pub async fn connect(opts: BusOptions) -> Result<Self> {
        let store_dir = opts.store_dir.clone();

        let mut seen = HashSet::new();
        let selected: Vec<BusTransport> = if opts.transports.is_empty() {
            vec![BusTransport::Matrix, BusTransport::Local]
        } else {
            opts.transports
                .iter()
                .copied()
                .filter(|t| seen.insert(*t))
                .collect()
        };
        let wants_matrix = selected.contains(&BusTransport::Matrix);
        let wants_local = selected.contains(&BusTransport::Local);

        // ── Matrix session + room resolution ─────────────────────────────────
        let mut matrix_room_id: Option<String> = None;
        if wants_matrix {
            let mx_cfg = MatrixConfig::from_store_dir(&store_dir);
            if !mx_cfg.config_path.exists() {
                if !wants_local {
                    eprintln!(
                        "No Matrix session found. Run:\n\
                         \n  p43 matrix login --homeserver <URL> --user <@you:server>\n\
                         \nThen re-run."
                    );
                    bail!("no Matrix session and no local transport");
                }
                eprintln!(
                    "[p43::transport::matrix] No Matrix session found — continuing with local_uds only"
                );
            } else {
                match p43::matrix::global::restore(&store_dir).await {
                    Ok(true) => match resolve_agent_room(opts.room.as_deref(), &store_dir).await {
                        Ok(r) => matrix_room_id = Some(r),
                        Err(e) if wants_local => eprintln!(
                            "[p43::transport::matrix] Could not resolve agent room ({e}) — continuing with local_uds"
                        ),
                        Err(e) => return Err(e),
                    },
                    Ok(false) if wants_local => {
                        eprintln!("[p43::transport::matrix] No Matrix session — local_uds only");
                    }
                    Ok(false) => bail!("no Matrix session"),
                    Err(e) => {
                        eprintln!("[p43::transport::matrix] restore failed ({e}) — retrying");
                        matrix_room_id = opts.room.clone().or_else(|| {
                            p43::matrix::client::load_config(&mx_cfg.config_path)
                                .ok()
                                .flatten()
                                .and_then(|c| c.agent_room)
                        });
                        if matrix_room_id.is_none() && !wants_local {
                            return Err(e.context("Failed to read Matrix session"));
                        }
                    }
                }
            }
        }
        let room_id = matrix_room_id.clone().unwrap_or_default();

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let decrypt_state: Arc<DecryptState> = Arc::new(std::sync::Mutex::new(None));

        // ── Bus bridge ───────────────────────────────────────────────────────
        let (external_tx, external_rx) = bus::new_external_bus();
        let (internal_tx, _initial_rx) = bus::new_internal_bus();
        let (outbound_tx, outbound_rx) = bus::new_outbound_queue();

        let mut router = bus::TransportRouter::new(external_tx.clone());
        for t in selected {
            match t {
                BusTransport::Matrix => {
                    let Some(ref mx_room_id) = matrix_room_id else {
                        continue;
                    };
                    let mx_cfg = MatrixConfig::from_store_dir(&store_dir);
                    let store_root = store_dir.parent().unwrap_or(&store_dir).to_path_buf();
                    let device_id = device_id_from_config(&mx_cfg.config_path)
                        .unwrap_or_else(|_| "unknown".into());
                    let ptr_store = Arc::new(RoomPointerStore::new(&store_root, &device_id, "cli"));
                    let initial_since = ptr_store.get(mx_room_id);
                    match &initial_since {
                        Some(token) => eprintln!("[p43::bus] resuming from pointer {token}"),
                        None => eprintln!("[p43::bus] no pointer — replaying room history"),
                    }
                    let matrix_backend = bus::MatrixBackend::new(mx_room_id.clone());
                    let _listener =
                        matrix_backend.start_listener(external_tx.clone(), Some(ptr_store));
                    router.register_backend(matrix_backend);
                }
                BusTransport::Local => {
                    let local_uds_path = bus::local_bus_socket_path(&store_dir);
                    let local_uds = bus::LocalUdsClient::start(local_uds_path, external_tx.clone());
                    router.register_backend(local_uds);
                }
            }
        }
        router.set_strategy(if opts.parallel {
            bus::SendStrategy::Parallel
        } else {
            bus::SendStrategy::Sequential
        });
        let router = Arc::new(router);
        let _monitor = router.clone().spawn_monitoring();

        // ── Decrypt middleware ───────────────────────────────────────────────
        {
            let ds = Arc::clone(&decrypt_state);
            bus::spawn_decrypt_middleware(
                move |env| {
                    let Ok(guard) = ds.try_lock() else {
                        return DecryptResult::Skip;
                    };
                    let Some((ref key, ref auth_pub)) = *guard else {
                        return DecryptResult::Skip;
                    };
                    if env.from == key.device_id() {
                        return DecryptResult::Skip;
                    }
                    match bus::open_protocol_message(key.as_ref(), auth_pub, env) {
                        Ok((inner, cert)) => DecryptResult::Ok(inner, Box::new(cert)),
                        Err(e) => DecryptResult::Err(e.to_string()),
                    }
                },
                |_locked| {},
                external_rx,
                internal_tx.clone(),
            );
        }

        // ── Redact / sent-log wiring ─────────────────────────────────────────
        let redact_tx_opt: Option<mpsc::Sender<(String, String)>> = if opts.redact_on_complete {
            let (tx, _handle) = p43::matrix::global::spawn_redact_worker();
            Some(tx)
        } else {
            None
        };
        let req_event_map: Arc<std::sync::Mutex<HashMap<String, String>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let send_instants: Arc<std::sync::Mutex<HashMap<String, Instant>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let req_ev_tx_opt: Option<mpsc::Sender<(String, String)>> = if opts.redact_on_complete
            || opts.verbose
        {
            let (req_ev_tx, mut req_ev_rx) = tokio::sync::mpsc::channel::<(String, String)>(256);
            let map = Arc::clone(&req_event_map);
            let instants = Arc::clone(&send_instants);
            let verbose = opts.verbose;
            let redact = opts.redact_on_complete;
            tokio::spawn(async move {
                while let Some((req_id, ev_id)) = req_ev_rx.recv().await {
                    if verbose {
                        if let Some(ms) = instants
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&req_id).copied())
                            .map(|t| t.elapsed().as_millis())
                        {
                            eprintln!("[p43::bus] txd {req_id} (+{ms} ms)");
                        }
                    }
                    if redact {
                        if let Ok(mut guard) = map.lock() {
                            guard.insert(req_id, ev_id);
                        }
                    }
                }
            });
            Some(req_ev_tx)
        } else {
            None
        };

        // ── Dispatcher: internal bus → pending replies ───────────────────────
        {
            let dispatch_pending = Arc::clone(&pending);
            let dispatch_room_id = room_id.clone();
            let dispatch_req_map = Arc::clone(&req_event_map);
            let dispatch_redact_tx = redact_tx_opt.clone();
            let mut internal_rx = internal_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    let inbound = match internal_rx.recv().await {
                        Ok(m) => m,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            eprintln!("[p43::bus] internal_rx lagged, dropped {n}");
                            continue;
                        }
                    };
                    let Some(id) = inbound.message.request_id().map(str::to_string) else {
                        continue;
                    };
                    {
                        let mut guard = dispatch_pending.lock().await;
                        if let Some(tx) = guard.remove(&id) {
                            let _ = tx.send((inbound.message, inbound.event_id.clone()));
                        }
                    }
                    if let Some(ref redact_tx) = dispatch_redact_tx {
                        let res_eid = inbound.event_id.clone();
                        if !res_eid.is_empty() {
                            if let Ok(mut map) = dispatch_req_map.lock() {
                                if let Some(req_eid) = map.remove(&id) {
                                    if req_eid.starts_with('$') {
                                        let _ =
                                            redact_tx.try_send((dispatch_room_id.clone(), req_eid));
                                    }
                                    if res_eid.starts_with('$') {
                                        let _ =
                                            redact_tx.try_send((dispatch_room_id.clone(), res_eid));
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        // ── Device identity (gate-key/wallet or legacy registration) ─────────
        let bus_dir = bus::bus_dir(&store_dir);
        let (_label, device_key, cert_bytes_raw) = {
            let gate_keys_dir = store_dir.join("gate-keys");
            let has_gate_keys = p43::gate_key::GateKeyStore::open(&gate_keys_dir)
                .and_then(|s| s.list())
                .map(|ids| !ids.is_empty())
                .unwrap_or(false);
            if has_gate_keys {
                let wp = p43::util::resolve_secret(
                    opts.wallet_passphrase.clone(),
                    "P43_GATE_PASSPHRASE",
                    "Gate-key passphrase: ",
                )?;
                load_device_from_wallet(&store_dir, &wp, opts.device.as_deref())?
            } else {
                let (label, key) =
                    ensure_registered(&bus_dir, opts.device.as_deref(), &room_id, &pending).await?;
                let cert = std::fs::read(bus::device_cert_path(&bus_dir, &label))
                    .context("read device cert after registration")?;
                (label, key, cert)
            }
        };

        let cert_bytes = Arc::new(cert_bytes_raw);
        let authority_pub = AuthorityPub::load(&bus::authority_pub_path(&bus_dir))
            .context("read authority.pub.cbor")?;
        let authority_sign_pub = authority_pub.ed25519_pub_array()?;
        let authority_ecdh_pub = authority_pub.x25519_pub_array()?;
        let device_key = Arc::new(device_key);

        if let Ok(mut guard) = decrypt_state.lock() {
            *guard = Some((Arc::clone(&device_key), authority_sign_pub));
        }

        // ── Encrypt worker: outbound → seal → router ─────────────────────────
        {
            let dk = Arc::clone(&device_key);
            let cb = Arc::clone(&cert_bytes);
            bus::spawn_encrypt_worker_with_router(
                move |msg, recipient| {
                    bus::seal_protocol_message(dk.as_ref(), &cb, recipient, msg).ok()
                },
                Arc::clone(&router),
                outbound_rx,
                req_ev_tx_opt,
            );
        }

        Ok(Self {
            pending,
            outbound_tx,
            authority_ecdh_pub,
            room_id,
            timeout: opts.timeout,
            verbose: opts.verbose,
            send_instants,
            _router: router,
        })
    }

    /// Send a request and await its matching response (sealed both ways).
    pub async fn request(&self, msg: Message) -> Result<Message> {
        let request_id = msg
            .request_id()
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("message has no request_id"))?;

        let (tx, rx) = oneshot::channel::<(Message, String)>();
        self.pending.lock().await.insert(request_id.clone(), tx);

        // Recipient stub carrying only the authority ECDH pubkey.
        let recipient = p43::bus::CertPayload {
            version: 1,
            device_id: String::new(),
            label: String::new(),
            sign_pubkey: vec![0u8; 32],
            ecdh_pubkey: self.authority_ecdh_pub.to_vec(),
            issuer_fp: Vec::new(),
            iat: 0,
            exp: None,
            meta: HashMap::new(),
        };
        self.outbound_tx
            .send(OutboundBusMessage::new(msg, Some(recipient)))
            .map_err(|_| anyhow::anyhow!("outbound queue closed"))?;

        if self.verbose {
            eprintln!("[p43::bus] send {request_id}");
            if let Ok(mut m) = self.send_instants.lock() {
                m.insert(request_id.clone(), Instant::now());
            }
        }

        let timeout_secs = self.timeout.as_secs();
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok((msg, _event_id))) => Ok(msg),
            Ok(Err(_)) => bail!("response channel closed"),
            Err(_) => {
                self.pending.lock().await.remove(&request_id);
                bail!("p43 request timed out ({timeout_secs} s) — is the UI online?")
            }
        }
    }
}

// ── Device identity helpers ──────────────────────────────────────────────────

async fn ensure_registered(
    bus_dir: &Path,
    device_label: Option<&str>,
    room_id: &str,
    pending: &PendingMap,
) -> Result<(String, DeviceKey)> {
    std::fs::create_dir_all(bus_dir)?;
    let (label, key) = load_or_generate_device_key(bus_dir, device_label)?;

    let cert_path = bus::device_cert_path(bus_dir, &label);
    if cert_path.exists() {
        if let Ok(cert) = p43::bus::DeviceCert::load(&cert_path) {
            let now = p43::bus::unix_now()?;
            let expired = cert.payload.exp.map(|e| now > e).unwrap_or(false);
            if !expired {
                eprintln!("[p43::bus] device '{label}' already registered (cert valid)");
                return Ok((label, key));
            }
            eprintln!("[p43::bus] cert for '{label}' expired — re-registering");
        }
    }

    let meta = p43::ssh_agent::meta::collect();
    let csr = p43::bus::DeviceCsr::generate_with_meta(&key, None, meta.clone())?;
    let request_id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = oneshot::channel::<(Message, String)>();
    pending.lock().await.insert(request_id.clone(), tx);

    let msg = Message::BusCsrRequest(BusCsrRequest {
        request_id: request_id.clone(),
        device_label: label.clone(),
        device_id: key.device_id(),
        csr_b64: B64.encode(&csr.cose_bytes),
        meta,
    });
    p43::matrix::global::send_message(room_id, &msg.to_json()?).await?;
    eprintln!("[p43::bus] CSR sent for '{label}' — waiting for approval in the p43 app…");

    let (response, _ev) = rx.await.context("bus registration channel closed")?;
    let cert_resp = match response {
        Message::BusCertResponse(r) => r,
        Message::Error(e) => bail!("bus registration rejected: {}", e.message),
        other => bail!(
            "unexpected message during registration: {}",
            other.type_name()
        ),
    };

    let cert_bytes = B64
        .decode(&cert_resp.cert_b64)
        .context("decode cert base64")?;
    let authority_pub_bytes = B64
        .decode(&cert_resp.authority_pub_b64)
        .context("decode authority_pub base64")?;
    let authority_pub =
        AuthorityPub::from_cbor_bytes(&authority_pub_bytes).context("decode CBOR AuthorityPub")?;
    let authority_sign_pub = authority_pub.ed25519_pub_array()?;
    let cert_payload = p43::bus::DeviceCert::verify(&cert_bytes, &authority_sign_pub)?;

    std::fs::write(&cert_path, &cert_bytes)
        .with_context(|| format!("write cert to {}", cert_path.display()))?;
    authority_pub.save(&bus::authority_pub_path(bus_dir))?;

    eprintln!(
        "[p43::bus] registered device_id={} label={}",
        cert_payload.device_id, cert_payload.label
    );
    Ok((label, key))
}

/// Load a certified device identity from the wallet (gate-key unlock).
fn load_device_from_wallet(
    store_dir: &Path,
    passphrase: &str,
    device_hint: Option<&str>,
) -> Result<(String, DeviceKey, Vec<u8>)> {
    use p43::gate_key::GateKeyStore;
    use p43::wallet::{Wallet, WalletPayload};

    let gate_store = GateKeyStore::open(&store_dir.join("gate-keys"))?;
    let gate_key = gate_store.try_unlock(passphrase)?;
    let root_key = gate_key.as_bytes().to_vec();
    let wallet = Wallet::open(store_dir)?;

    let entries = wallet.list_with_ids(&root_key)?;
    let certs: Vec<_> = entries
        .iter()
        .filter(|(cn, _)| cn.kind == "certified-device-id")
        .collect();
    if certs.is_empty() {
        bail!(
            "No certified device identity found in wallet.\n\
             Run `p43 device-id create --label <name>` then `p43 device-id register` first."
        );
    }

    let (cn, _) = if let Some(hint) = device_hint {
        certs
            .iter()
            .find(|(cn, _)| cn.fingerprint.starts_with(hint))
            .ok_or_else(|| anyhow::anyhow!("no certified-device-id matching '{hint}'"))?
    } else if certs.len() == 1 {
        certs[0]
    } else {
        let ids: Vec<_> = certs.iter().map(|(cn, _)| &cn.fingerprint).collect();
        bail!(
            "Multiple certified device identities — specify --device:\n  {}",
            ids.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    };

    let payload = wallet
        .get(&cn.fingerprint, "certified-device-id", &root_key)?
        .ok_or_else(|| anyhow::anyhow!("wallet entry disappeared"))?;
    let d = match payload {
        WalletPayload::CertifiedDeviceId(d) => d,
        _ => bail!("unexpected payload kind"),
    };

    let cert = p43::bus::DeviceCert::load_from_bytes(d.cert_bytes.to_vec())?;
    let now = p43::bus::unix_now()?;
    if let Some(exp) = cert.payload.exp {
        anyhow::ensure!(
            now <= exp,
            "Device cert for '{}' expired — run `p43 device-id register` to renew.",
            d.label
        );
    }

    let key = DeviceKey::from_scalars(&d.label, &d.ed25519_scalar, &d.x25519_scalar)?;
    eprintln!(
        "[p43::bus] wallet device '{}' ({}) loaded.",
        d.label, d.device_id
    );
    Ok((d.label.clone(), key, d.cert_bytes.to_vec()))
}
