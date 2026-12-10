//! Host-side CTAP2: talk to a USB HID FIDO2 authenticator.
//!
//! Used by the UI/backend to satisfy SSH `sk-*` signing with a hardware YubiKey
//! (`yubikey-fido` wallet entries). The browser-facing virtual authenticator
//! in ADR 0012 will reuse the same assertion/assembly logic.

use anyhow::{bail, Context, Result};
use ctap_hid_fido2::fidokey::make_credential::{
    CredentialSupportedKeyType, MakeCredentialArgsBuilder,
};
use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
use ctap_hid_fido2::public_key::PublicKeyType;
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{Cfg, FidoKeyHid, HidParam};
use rand::Rng as _;
use ssh_key::{Algorithm, PublicKey};
use std::cell::RefCell;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, OnceLock};
use zeroize::Zeroizing;

/// Vendor/Product ID of p43's own virtual FIDO2 HID authenticator
/// (`cli/src/fido_agent_cmd/macos_hid.rs`). Must be excluded when enumerating
/// physical hardware authenticators so we never seize or loop back to ourselves.
const P43_VIRTUAL_VID: u16 = 0x1209;
const P43_VIRTUAL_PID: u16 = 0x0001;

/// An exclusively-opened (seized) physical FIDO2 HID authenticator held on the
/// `p43-fido` worker thread. While held, macOS IOKit prevents browsers and other
/// processes from talking to the physical YubiKey directly.
struct SeizedDevice {
    path: String,
    device: hidapi::HidDevice,
    cid: u32,
}

thread_local! {
    static SEIZED: RefCell<Option<SeizedDevice>> = const { RefCell::new(None) };
}

/// True while a physical FIDO2 device is exclusively seized by p43.
static HARDWARE_SEIZED: AtomicBool = AtomicBool::new(false);

/// Whether a physical FIDO2 authenticator is currently seized (locked from
/// direct browser access).
pub fn is_hardware_seized() -> bool {
    HARDWARE_SEIZED.load(Ordering::SeqCst)
}

/// Exclusively seize a connected physical FIDO2 authenticator (macOS
/// `kIOHIDOptionsTypeSeizeDevice` via `hidapi` default exclusive open) so
/// browsers cannot use it directly and must go through p43's virtual
/// authenticator.
///
/// Returns `Ok(Some(path))` if a device is seized, `Ok(None)` if no physical
/// FIDO2 device is currently connected.
pub fn seize_hardware(device_path: Option<String>) -> Result<Option<String>> {
    run_on_fido_thread(move || seize_hardware_inner(device_path.as_deref()))
}

/// Release any exclusively seized physical FIDO2 authenticator.
pub fn release_hardware() {
    let _ = run_on_fido_thread(|| {
        drop_seized();
        Ok(())
    });
}

fn drop_seized() {
    SEIZED.with(|cell| {
        cell.borrow_mut().take();
    });
    HARDWARE_SEIZED.store(false, Ordering::SeqCst);
}

fn seize_hardware_inner(device_path: Option<&str>) -> Result<Option<String>> {
    // If already seized and matches the requested path (or no specific path),
    // verify the handle is still alive via CTAPHID_PING? Actually keep it warm;
    // if a later I/O fails we re-seize automatically.
    let existing = SEIZED.with(|cell| {
        cell.borrow()
            .as_ref()
            .filter(|s| device_path.is_none() || device_path == Some(s.path.as_str()))
            .map(|s| s.path.clone())
    });
    if let Some(p) = existing {
        return Ok(Some(p));
    }

    // Drop any previous seized handle before enumerating/opening.
    drop_seized();

    let devices = fido_hid_devices();
    if devices.is_empty() {
        return Ok(None);
    }

    let path = if let Some(req) = device_path {
        if devices.iter().any(|(p, _)| p == req) {
            req.to_owned()
        } else if devices.len() == 1 {
            devices[0].0.clone()
        } else {
            bail!("YUBIKEY_NOT_CONNECTED: the requested YubiKey is not connected");
        }
    } else if devices.len() == 1 {
        devices[0].0.clone()
    } else {
        // Multiple physical keys connected and no path specified: seize the first.
        devices[0].0.clone()
    };

    let seized = open_and_init_exclusive(&path)?;
    let out_path = seized.path.clone();
    SEIZED.with(|cell| {
        *cell.borrow_mut() = Some(seized);
    });
    HARDWARE_SEIZED.store(true, Ordering::SeqCst);
    Ok(Some(out_path))
}

fn open_and_init_exclusive(path: &str) -> Result<SeizedDevice> {
    let api = hidapi::HidApi::new().context("init hidapi")?;
    let cpath = CString::new(path).context("invalid HID path")?;
    let device = api
        .open_path(&cpath)
        .with_context(|| format!("exclusively open FIDO2 HID device {path}"))?;
    let cid = ctaphid_init(&device)?;
    Ok(SeizedDevice {
        path: path.to_owned(),
        device,
        cid,
    })
}

/// Temporarily release a seized device so `ctap-hid-fido2` (which opens its own
/// handle) can run, then immediately re-seize on drop.
struct TempReleaseGuard {
    prev_path: Option<String>,
}

impl TempReleaseGuard {
    fn acquire() -> Self {
        let prev_path = SEIZED.with(|cell| cell.borrow_mut().take().map(|s| s.path));
        if prev_path.is_some() {
            HARDWARE_SEIZED.store(false, Ordering::SeqCst);
        }
        Self { prev_path }
    }
}

impl Drop for TempReleaseGuard {
    fn drop(&mut self) {
        if let Some(path) = self.prev_path.take() {
            let _ = seize_hardware_inner(Some(&path));
        }
    }
}

/// A freshly enrolled SSH security-key credential.
pub struct Enrollment {
    pub credential_id: Vec<u8>,
    pub public_key_wire: Vec<u8>,
    /// FIDO HID path of the device that created the credential.
    pub device_path: String,
}

type Job = Box<dyn FnOnce() + Send + 'static>;

static FIDO_WORKER: OnceLock<mpsc::Sender<Job>> = OnceLock::new();

/// True while the authenticator is actively waiting for a touch (UP).
static TOUCH_PENDING: AtomicBool = AtomicBool::new(false);

/// Whether a hardware FIDO assertion is currently waiting for a touch.
pub fn touch_pending() -> bool {
    TOUCH_PENDING.load(Ordering::SeqCst)
}

struct TouchPendingGuard;
impl Drop for TouchPendingGuard {
    fn drop(&mut self) {
        TOUCH_PENDING.store(false, Ordering::SeqCst);
    }
}

/// Run `f` on a single dedicated thread.
///
/// hidapi's macOS backend keeps a process-global `IOHIDManager` bound to the
/// thread that first initialised it. Calling it later from tokio's blocking
/// pool (a different thread) traps in CoreFoundation
/// (`__CFCheckCFInfoPACSignature`). Pinning every hidapi/CTAP2 operation to one
/// long-lived thread avoids that, and also serialises concurrent sign requests.
fn run_on_fido_thread<T, F>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let job: Job = Box::new(move || {
        let _ = tx.send(f());
    });
    FIDO_WORKER
        .get_or_init(spawn_fido_worker)
        .send(job)
        .map_err(|_| anyhow::anyhow!("FIDO worker is not running"))?;
    rx.recv()
        .map_err(|_| anyhow::anyhow!("FIDO worker dropped the result"))?
}

fn spawn_fido_worker() -> mpsc::Sender<Job> {
    let (tx, rx) = mpsc::channel::<Job>();
    std::thread::Builder::new()
        .name("p43-fido".into())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                // Keep the worker alive if a job panics (the result channel is
                // dropped, so the caller sees an error).
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            }
        })
        .expect("spawn p43 FIDO worker thread");
    tx
}

/// Produce an OpenSSH `sk-*` signature by asking the connected FIDO2 device for
/// an assertion over `data`.
///
/// * `application` — FIDO rp id (`"ssh:"` for SSH security keys).
/// * `credential_id` — key handle from the imported `_sk` private stub.
/// * `public_key_wire` — SSH wire public key (selects the signature algorithm).
/// * `pin` — optional FIDO2 PIN (only needed when the credential requires UV).
///
/// The device computes `clientDataHash = SHA256(data)`, so this matches the
/// OpenSSH `sk-*` signed data exactly.
pub fn sign_ssh_sk(
    application: &str,
    credential_id: &[u8],
    public_key_wire: &[u8],
    data: &[u8],
    pin: Option<&str>,
    device_path: Option<&str>,
) -> Result<Vec<u8>> {
    let pk = PublicKey::from_bytes(public_key_wire).context("parse sk public key")?;
    let algorithm = match pk.algorithm() {
        a @ (Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256) => a,
        other => bail!("not an sk-* public key: {other:?}"),
    };

    let application = application.to_owned();
    let credential_id = credential_id.to_vec();
    let data = data.to_vec();
    let pin = pin.map(|p| Zeroizing::new(p.to_owned()));
    let device_path = device_path.map(str::to_owned);

    run_on_fido_thread(move || {
        let _release_guard = TempReleaseGuard::acquire();
        let devices = fido_hid_devices();
        if devices.is_empty() {
            bail!("YUBIKEY_NOT_CONNECTED: no FIDO2 authenticator is connected");
        }

        // Try the recorded device first, then any other connected key. Only
        // the key that holds the credential can produce a valid assertion, so
        // this finds the right YubiKey even when the path changed on reconnect.
        let mut ordered: Vec<(String, HidParam)> = Vec::new();
        if let Some(path) = device_path.as_deref() {
            if let Some((p, _)) = devices.iter().find(|(p, _)| p == path) {
                ordered.push((p.clone(), HidParam::Path(p.clone())));
            }
        }
        for (p, param) in devices {
            if ordered.iter().any(|(q, _)| q == &p) {
                continue;
            }
            ordered.push((p, param));
        }

        // Probe each connected key without requiring user presence. Only the
        // key that holds the credential can decrypt the handle: a foreign key
        // returns INVALID_CREDENTIAL/NO_CREDENTIALS, while the right key either
        // signs (if UP isn't enforced) or asks for UP/PIN.
        // Note: on authenticators where `up=false` succeeds, this probe increments
        // `signCount` once before the real assertion (harmless for SSH).
        let mut selected: Option<FidoKeyHid> = None;
        let mut last_err: Option<anyhow::Error> = None;
        for (_path, param) in ordered {
            let device = match FidoKeyHid::new(&[param], &lib_cfg()) {
                Ok(d) => d,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            let mut probe = GetAssertionArgsBuilder::new(&application, &data)
                .credential_id(&credential_id)
                .without_pin_and_uv()
                .build();
            probe.up = false;

            match device.get_assertion_with_args(&probe) {
                Ok(_) => {
                    selected = Some(device);
                    break;
                }
                Err(e) => {
                    let m = format!("{e:#}");
                    if m.contains("INVALID_CREDENTIAL") || m.contains("NO_CREDENTIALS") {
                        last_err = Some(e);
                        continue;
                    }
                    if m.contains("UP_REQUIRED")
                        || m.contains("PIN_REQUIRED")
                        || m.contains("PIN_AUTH")
                        || m.contains("UV_")
                        || m.contains("PIN_INVALID")
                    {
                        // The credential exists here but needs a touch/PIN.
                        selected = Some(device);
                        break;
                    }
                    last_err = Some(e);
                }
            }
        }

        let Some(device) = selected else {
            let detail = last_err
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| "no matching credential".to_owned());
            bail!("YUBIKEY_WRONG_KEY: {detail}");
        };

        // Real assertion with user presence on the identified key.
        let builder =
            GetAssertionArgsBuilder::new(&application, &data).credential_id(&credential_id);
        let builder = match pin.as_deref() {
            Some(pin) => builder.pin(pin.as_str()),
            None => builder.without_pin_and_uv(),
        };
        // Mark the touch window so the UI prompts only while the key is
        // actually waiting. A press outside this window hits the OTP slot.
        TOUCH_PENDING.store(true, Ordering::SeqCst);
        let touch_guard = TouchPendingGuard;
        let assertion_result = device.get_assertion_with_args(&builder.build());
        drop(touch_guard);

        let assertion = assertion_result
            .context("CTAP2 getAssertion failed (touch the key to approve)")?
            .into_iter()
            .next()
            .context("authenticator returned no assertion")?;

        crate::fido2::assemble_sk_signature(
            algorithm.clone(),
            &assertion.auth_data,
            &assertion.signature,
        )
    })
}

/// Enroll a fresh SSH `sk-*` credential on the connected FIDO2 device.
///
/// Runs CTAP2 `authenticatorMakeCredential` with rp id `application` (`"ssh:"`),
/// preferring Ed25519 and falling back to ES256 on older authenticators. The
/// user must touch the key to approve. The returned public key is already in
/// SSH wire format.
pub fn enroll_ssh_sk(application: &str, label: &str, pin: Option<&str>) -> Result<Enrollment> {
    let application = application.to_owned();
    let label = label.to_owned();
    let pin = pin.map(|p| Zeroizing::new(p.to_owned()));
    run_on_fido_thread(move || {
        enroll_ssh_sk_inner(&application, &label, pin.as_deref().map(String::as_str))
    })
}

fn enroll_ssh_sk_inner(application: &str, label: &str, pin: Option<&str>) -> Result<Enrollment> {
    let _release_guard = TempReleaseGuard::acquire();
    // Enrolling on one specific key: require exactly one to be connected so we
    // don't create the credential on the wrong device.
    let (device_path, device) = open_selected(None)?;

    let mut user_id = [0u8; 32];
    rand::rng().fill_bytes(&mut user_id);
    let mut challenge = [0u8; 32];
    rand::rng().fill_bytes(&mut challenge);

    let user = PublicKeyCredentialUserEntity::new(Some(&user_id), Some(label), Some(label));
    let build_args = |key_type| {
        let builder = MakeCredentialArgsBuilder::new(application, &challenge)
            .user_entity(&user)
            .key_type(key_type);
        // SSH sk keys are not UV-protected; only send a PIN if explicitly given.
        match pin {
            Some(pin) => builder.pin(pin),
            None => builder.without_pin_and_uv(),
        }
        .build()
    };

    TOUCH_PENDING.store(true, Ordering::SeqCst);
    let touch_guard = TouchPendingGuard;
    let att_result =
        match device.make_credential_with_args(&build_args(CredentialSupportedKeyType::Ed25519)) {
            Ok(att) => Ok(att),
            Err(e) if format!("{e:#}").contains("UNSUPPORTED_ALGORITHM") => {
                device.make_credential_with_args(&build_args(CredentialSupportedKeyType::Ecdsa256))
            }
            Err(e) => Err(e),
        };
    drop(touch_guard);

    let att = att_result.context("CTAP2 makeCredential failed (touch the key to enroll)")?;

    let public_key_wire = ssh_sk_public_key_from_cose(
        att.credential_publickey.key_type,
        &att.credential_publickey.der,
        application,
    )?;

    Ok(Enrollment {
        credential_id: att.credential_descriptor.id,
        public_key_wire,
        device_path,
    })
}

/// Frame an SSH `sk-*` public key from the COSE key returned by makeCredential.
///
/// The crate returns the raw SEC1 point (`0x04 ‖ x ‖ y`, 65 bytes) for ES256 and
/// the raw 32-byte key for Ed25519 — no SPKI wrapper.
fn ssh_sk_public_key_from_cose(
    key_type: PublicKeyType,
    raw: &[u8],
    application: &str,
) -> Result<Vec<u8>> {
    match key_type {
        PublicKeyType::Ecdsa256 => ssh_sk_ecdsa_wire(raw, application),
        PublicKeyType::Ed25519 => ssh_sk_ed25519_wire(raw, application),
        PublicKeyType::Unknown => bail!("authenticator returned an unsupported key type"),
    }
}

fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn ssh_sk_ed25519_wire(key: &[u8], application: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(key.len() == 32, "sk-ed25519 key must be 32 bytes");
    let mut wire = Vec::new();
    ssh_string(&mut wire, b"sk-ssh-ed25519@openssh.com");
    ssh_string(&mut wire, key);
    ssh_string(&mut wire, application.as_bytes());
    PublicKey::from_bytes(&wire).context("validate sk-ed25519 public key")?;
    Ok(wire)
}

fn ssh_sk_ecdsa_wire(point: &[u8], application: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(
        point.len() == 65 && point[0] == 0x04,
        "invalid P-256 SEC1 point (len {})",
        point.len()
    );
    let mut wire = Vec::new();
    ssh_string(&mut wire, b"sk-ecdsa-sha2-nistp256@openssh.com");
    ssh_string(&mut wire, b"nistp256");
    ssh_string(&mut wire, point);
    ssh_string(&mut wire, application.as_bytes());
    PublicKey::from_bytes(&wire).context("validate sk-ecdsa public key")?;
    Ok(wire)
}

/// Open the first FIDO2 HID device.
///
/// We enumerate hidapi directly and select the interface on the FIDO usage page
/// (0xF1D0) instead of trusting `HidParam::VidPid`, which can match the YubiKey's
/// OTP/keyboard interface on a composite device.
/// Enumerate connected FIDO2 HID devices as `(path, param)`.
fn fido_hid_devices() -> Vec<(String, HidParam)> {
    let Ok(api) = hidapi::HidApi::new() else {
        return Vec::new();
    };
    api.device_list()
        .filter(|d| {
            d.usage_page() == 0xF1D0
                && !(d.vendor_id() == P43_VIRTUAL_VID && d.product_id() == P43_VIRTUAL_PID)
        })
        .filter_map(|d| {
            d.path()
                .to_str()
                .ok()
                .map(|p| (p.to_owned(), HidParam::Path(p.to_owned())))
        })
        .collect()
}

/// Pick the device to use.
///
/// YubiKeys expose no USB serial over FIDO HID, so when several are connected
/// we refuse to guess — otherwise the assertion/touch goes to the wrong key.
fn select_device(device_path: Option<&str>) -> Result<(String, HidParam)> {
    let devices = fido_hid_devices();
    if devices.is_empty() {
        bail!("YUBIKEY_NOT_CONNECTED: no FIDO2 authenticator is connected");
    }
    if let Some(path) = device_path {
        if devices.iter().any(|(p, _)| p == path) {
            return Ok((path.to_owned(), HidParam::Path(path.to_owned())));
        }
        // The recorded path can change after a reconnect. If exactly one key
        // is present, it must be the requested one.
        if devices.len() == 1 {
            return Ok(devices.into_iter().next().expect("one device"));
        }
        bail!("YUBIKEY_NOT_CONNECTED: the requested YubiKey is not connected");
    }
    if devices.len() == 1 {
        return Ok(devices.into_iter().next().expect("one device"));
    }
    bail!(
        "YUBIKEY_AMBIGUOUS: {} YubiKeys are connected; connect only the requested one",
        devices.len()
    )
}

fn open_selected(device_path: Option<&str>) -> Result<(String, FidoKeyHid)> {
    let (path, param) = select_device(device_path)?;
    let device = FidoKeyHid::new(&[param], &lib_cfg()).context("open FIDO2 HID device")?;
    Ok((path, device))
}

/// Connected FIDO2 device paths (for the UI's "connect the requested key" loop).
pub fn list_fido_device_paths() -> Result<Vec<String>> {
    run_on_fido_thread(|| Ok(fido_hid_devices().into_iter().map(|(p, _)| p).collect()))
}

/// Library config with all crate-side console output disabled.
///
/// The keepalive "- Touch the sensor on the authenticator" message is printed
/// by the crate while waiting for user presence; we surface that in the UI
/// instead, so nothing may leak to stdout/stderr from a GUI app.
fn lib_cfg() -> Cfg {
    let mut cfg = Cfg::init();
    cfg.enable_log = false;
    cfg.enable_keep_alive_msg = false;
    cfg.keep_alive_msg_to_stderr = false;
    cfg
}

/// Diagnostic: open the connected authenticator and read `authenticatorGetInfo`.
pub fn probe() -> Result<String> {
    run_on_fido_thread(probe_inner)
}

fn probe_inner() -> Result<String> {
    let _release_guard = TempReleaseGuard::acquire();
    let (_, param) = fido_hid_devices()
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("YUBIKEY_NOT_CONNECTED: no FIDO2 authenticator"))?;
    let device = FidoKeyHid::new(&[param], &lib_cfg())?;
    let info = device.get_info().context("authenticatorGetInfo")?;
    Ok(format!(
        "aaguid={} versions={:?} max_msg_size={}",
        hex::encode(&info.aaguid),
        info.versions,
        info.max_msg_size
    ))
}

/// Forward a CTAP2 `makeCredential`/`getAssertion` to the physical key (at
/// `device_path`, or the sole connected physical key if `None`) and return the
/// raw CTAP2 response (`status_byte ‖ CBOR`).
///
/// Uses the exclusively-seized `HidDevice` handle so browsers never get a
/// window to talk to the physical YubiKey directly. Preserves `clientDataHash`
/// verbatim, strips `options.uv` (hardware YubiKeys use `clientPin` instead of
/// built-in UV), and attaches `pinUvAuthParam` via CTAP2 PIN protocol v1 when
/// a wallet PIN is configured.
pub fn hardware_call(
    device_path: Option<String>,
    pin: Option<String>,
    command: u8,
    params: Vec<u8>,
) -> Result<Vec<u8>> {
    let pin = pin.map(Zeroizing::new);
    run_on_fido_thread(move || {
        hardware_call_inner(
            device_path.as_deref(),
            pin.as_deref().map(String::as_str),
            command,
            &params,
        )
    })
}

fn hardware_call_inner(
    path: Option<&str>,
    pin: Option<&str>,
    command: u8,
    params: &[u8],
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        matches!(command, 0x01 | 0x02),
        "unsupported hardware CTAP2 command 0x{command:02x}"
    );

    // Ensure the physical YubiKey is exclusively seized.
    if seize_hardware_inner(path)?.is_none() {
        bail!("YUBIKEY_NOT_CONNECTED: no physical FIDO2 authenticator is connected");
    }

    // Try once on the seized handle; if the key was replugged, re-seize and
    // retry once.
    match hardware_call_on_seized(pin, command, params) {
        Ok(resp) => Ok(resp),
        Err(first_err) => {
            drop_seized();
            if seize_hardware_inner(path)?.is_none() {
                return Err(first_err);
            }
            hardware_call_on_seized(pin, command, params)
        }
    }
}

fn hardware_call_on_seized(pin: Option<&str>, command: u8, params: &[u8]) -> Result<Vec<u8>> {
    SEIZED.with(|cell| {
        let borrow = cell.borrow();
        let seized = borrow
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("YUBIKEY_NOT_CONNECTED: no seized FIDO2 device"))?;

        let patched_params =
            patch_params_for_hardware(&seized.device, seized.cid, pin, command, params)?;
        let mut payload = Vec::with_capacity(1 + patched_params.len());
        payload.push(command);
        payload.extend_from_slice(&patched_params);

        let touch_guard = TouchPendingGuard;
        let resp = ctaphid_cbor(&seized.device, seized.cid, &payload, true)?;
        drop(touch_guard);
        Ok(resp)
    })
}

/// Patch raw CTAP2 `makeCredential` (0x01) / `getAssertion` (0x02) CBOR params
/// for a physical YubiKey:
/// - Keep `clientDataHash` verbatim (never re-hash).
/// - Remove `options.uv` (YubiKey 5 uses `clientPin`, not built-in `uv`, and
///   rejects `options.uv = true` with `CTAP2_ERR_UNSUPPORTED_OPTION`).
/// - When `pin` is configured and the operation needs UV/PIN (makeCredential,
///   or getAssertion with `uv=true` or empty `allowList` and `up != false`),
///   obtain a CTAP2 PIN protocol v1 token and attach `pinUvAuthParam` +
///   `pinUvAuthProtocol = 1`.
fn patch_params_for_hardware(
    device: &hidapi::HidDevice,
    cid: u32,
    pin: Option<&str>,
    command: u8,
    params: &[u8],
) -> Result<Vec<u8>> {
    use ciborium::value::Value;

    let val: Value = ciborium::from_reader(params).context("decode CTAP2 params CBOR")?;
    let mut entries = match val {
        Value::Map(m) => m,
        _ => bail!("CTAP2 params is not a CBOR map"),
    };

    let (cdh_key, options_key, pin_param_key, pin_proto_key): (i128, i128, i128, i128) =
        match command {
            0x01 => (1, 7, 8, 9),
            0x02 => (2, 5, 6, 7),
            _ => bail!("unsupported CTAP2 command 0x{command:02x}"),
        };

    let client_data_hash = entries
        .iter()
        .find_map(|(k, v)| match (cbor_int(k), v) {
            (Some(n), Value::Bytes(b)) if n == cdh_key => Some(b.clone()),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("missing clientDataHash in CTAP2 params"))?;

    let mut uv_requested = false;
    let mut up_false = false;

    for (k, v) in &mut entries {
        if cbor_int(k) == Some(options_key) {
            if let Value::Map(opts) = v {
                opts.retain(|(ok, ov)| {
                    if let Value::Text(name) = ok {
                        if name == "uv" {
                            if let Value::Bool(b) = ov {
                                uv_requested = *b;
                            }
                            return false;
                        }
                        if name == "up" {
                            if let Value::Bool(false) = ov {
                                up_false = true;
                            }
                        }
                    }
                    true
                });
            }
        }
    }

    let has_pin_param = entries
        .iter()
        .any(|(k, _)| cbor_int(k) == Some(pin_param_key));
    let allow_list_empty = command == 0x02
        && !entries
            .iter()
            .any(|(k, v)| cbor_int(k) == Some(3) && matches!(v, Value::Array(a) if !a.is_empty()));

    let needs_pin =
        !has_pin_param && !up_false && (command == 0x01 || uv_requested || allow_list_empty);

    if needs_pin {
        if let Some(pin_str) = pin.filter(|p| !p.is_empty()) {
            let pin_token = get_pin_token_v1(device, cid, pin_str)?;
            let auth_param = hmac_sha256_16(&pin_token, &client_data_hash);
            entries.push((
                Value::Integer((pin_param_key as i64).into()),
                Value::Bytes(auth_param),
            ));
            entries.push((
                Value::Integer((pin_proto_key as i64).into()),
                Value::Integer(1i64.into()),
            ));
        }
    }

    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut out).context("encode patched CTAP2 params")?;
    Ok(out)
}

fn cbor_int(v: &ciborium::value::Value) -> Option<i128> {
    match v {
        ciborium::value::Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

/// Perform CTAP2 `authenticatorClientPIN` (0x06) PIN protocol v1 to obtain a
/// `pinToken` from the authenticator.
fn get_pin_token_v1(device: &hidapi::HidDevice, cid: u32, pin: &str) -> Result<Zeroizing<Vec<u8>>> {
    use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
    use ciborium::value::Value;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use sha2::{Digest, Sha256};

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

    // 1. getKeyAgreement (subCommand = 0x02)
    let mut req1 = vec![crate::fido2::ctap::command::CLIENT_PIN];
    ciborium::into_writer(
        &Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Integer(1i64.into())),
            (Value::Integer(2i64.into()), Value::Integer(2i64.into())),
        ]),
        &mut req1,
    )?;
    let resp1 = ctaphid_cbor(device, cid, &req1, false)?;
    let (&status1, body1) = resp1
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("empty getKeyAgreement response"))?;
    anyhow::ensure!(
        status1 == 0x00,
        "authenticatorClientPIN getKeyAgreement failed (status 0x{status1:02x})"
    );
    let val1: Value = ciborium::from_reader(body1).context("decode getKeyAgreement CBOR")?;
    let cose_map = match val1 {
        Value::Map(m) => m
            .into_iter()
            .find_map(|(k, v)| match (cbor_int(&k), v) {
                (Some(1), Value::Map(km)) => Some(km),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("missing keyAgreement in response"))?,
        _ => bail!("getKeyAgreement response is not a CBOR map"),
    };
    let mut x_bytes = None;
    let mut y_bytes = None;
    for (k, v) in cose_map {
        match (cbor_int(&k), v) {
            (Some(-2), Value::Bytes(b)) => x_bytes = Some(b),
            (Some(-3), Value::Bytes(b)) => y_bytes = Some(b),
            _ => {}
        }
    }
    let x = x_bytes.ok_or_else(|| anyhow::anyhow!("missing COSE x coordinate"))?;
    let y = y_bytes.ok_or_else(|| anyhow::anyhow!("missing COSE y coordinate"))?;
    anyhow::ensure!(
        x.len() == 32 && y.len() == 32,
        "invalid P-256 coordinate length"
    );
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let auth_pk =
        p256::PublicKey::from_sec1_bytes(&sec1).context("parse authenticator P-256 key")?;

    // 2. Ephemeral P-256 ECDH -> sharedSecret = SHA256(x)
    let platform_secret = p256::ecdh::EphemeralSecret::random(&mut rand08::rngs::OsRng);
    let platform_pk = platform_secret.public_key();
    let platform_point = platform_pk.to_encoded_point(false);
    let plat_x = platform_point
        .x()
        .ok_or_else(|| anyhow::anyhow!("platform x"))?
        .to_vec();
    let plat_y = platform_point
        .y()
        .ok_or_else(|| anyhow::anyhow!("platform y"))?
        .to_vec();

    let shared = platform_secret.diffie_hellman(&auth_pk);
    let shared_secret = Zeroizing::new(Sha256::digest(shared.raw_secret_bytes()).to_vec());

    // 3. Encrypt LEFT(SHA256(pin), 16) with AES-256-CBC(key=sharedSecret, iv=0, NoPadding)
    let pin_hash = Sha256::digest(pin.as_bytes());
    let mut pin_hash_enc = [0u8; 16];
    pin_hash_enc.copy_from_slice(&pin_hash[..16]);
    Aes256CbcEnc::new_from_slices(&shared_secret, &[0u8; 16])
        .map_err(|e| anyhow::anyhow!("AES-256-CBC init: {e}"))?
        .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut pin_hash_enc, 16)
        .map_err(|e| anyhow::anyhow!("AES-256-CBC encrypt: {e}"))?;

    // 4. getPinToken (subCommand = 0x05)
    let platform_cose = Value::Map(vec![
        (Value::Integer(1i64.into()), Value::Integer(2i64.into())),
        (Value::Integer(3i64.into()), Value::Integer((-25i64).into())),
        (Value::Integer((-1i64).into()), Value::Integer(1i64.into())),
        (Value::Integer((-2i64).into()), Value::Bytes(plat_x)),
        (Value::Integer((-3i64).into()), Value::Bytes(plat_y)),
    ]);
    let mut req2 = vec![crate::fido2::ctap::command::CLIENT_PIN];
    ciborium::into_writer(
        &Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Integer(1i64.into())),
            (Value::Integer(2i64.into()), Value::Integer(5i64.into())),
            (Value::Integer(3i64.into()), platform_cose),
            (
                Value::Integer(6i64.into()),
                Value::Bytes(pin_hash_enc.to_vec()),
            ),
        ]),
        &mut req2,
    )?;
    let resp2 = ctaphid_cbor(device, cid, &req2, false)?;
    let (&status2, body2) = resp2
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("empty getPinToken response"))?;
    anyhow::ensure!(
        status2 == 0x00,
        "authenticatorClientPIN getPinToken failed (status 0x{status2:02x})"
    );
    let val2: Value = ciborium::from_reader(body2).context("decode getPinToken CBOR")?;
    let mut pin_token_enc = match val2 {
        Value::Map(m) => m
            .into_iter()
            .find_map(|(k, v)| match (cbor_int(&k), v) {
                (Some(2), Value::Bytes(b)) => Some(b),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("missing pinToken in response"))?,
        _ => bail!("getPinToken response is not a CBOR map"),
    };
    anyhow::ensure!(
        !pin_token_enc.is_empty() && pin_token_enc.len() % 16 == 0,
        "invalid encrypted pinToken length {}",
        pin_token_enc.len()
    );
    Aes256CbcDec::new_from_slices(&shared_secret, &[0u8; 16])
        .map_err(|e| anyhow::anyhow!("AES-256-CBC dec init: {e}"))?
        .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut pin_token_enc)
        .map_err(|e| anyhow::anyhow!("AES-256-CBC decrypt: {e}"))?;

    Ok(Zeroizing::new(pin_token_enc))
}

fn hmac_sha256_16(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes()[..16].to_vec()
}

/// Allocate a CTAPHID channel via `CTAPHID_INIT` on the broadcast channel.
fn ctaphid_init(device: &hidapi::HidDevice) -> Result<u32> {
    use crate::fido2::hid::{self, Assembler, BROADCAST_CID, HID_PACKET_SIZE};

    let mut nonce = [0u8; 8];
    rand::rng().fill_bytes(&mut nonce);

    ctaphid_write(device, BROADCAST_CID, hid::cmd::INIT, &nonce)?;

    let mut asm = Assembler::new();
    let mut buf = [0u8; HID_PACKET_SIZE];
    for _ in 0..32 {
        let n = device
            .read_timeout(&mut buf, 2000)
            .context("CTAPHID_INIT read")?;
        anyhow::ensure!(n >= HID_PACKET_SIZE, "CTAPHID_INIT timed out");
        let mut pkt = [0u8; HID_PACKET_SIZE];
        pkt.copy_from_slice(&buf[..HID_PACKET_SIZE]);
        if let Some(msg) = asm.feed(&pkt)? {
            if msg.cid == BROADCAST_CID
                && msg.cmd == hid::cmd::INIT
                && msg.payload.len() >= 12
                && msg.payload[..8] == nonce
            {
                let cid = u32::from_be_bytes([
                    msg.payload[8],
                    msg.payload[9],
                    msg.payload[10],
                    msg.payload[11],
                ]);
                return Ok(cid);
            }
        }
    }
    bail!("CTAPHID_INIT did not receive a matching response")
}

/// Send a `CTAPHID_CBOR` command and wait for the matching response, updating
/// `TOUCH_PENDING` if `CTAPHID_KEEPALIVE(UPNEEDED)` arrives.
fn ctaphid_cbor(
    device: &hidapi::HidDevice,
    cid: u32,
    payload: &[u8],
    track_touch: bool,
) -> Result<Vec<u8>> {
    use crate::fido2::hid::{self, Assembler, HID_PACKET_SIZE};

    ctaphid_write(device, cid, hid::cmd::CBOR, payload)?;

    let mut asm = Assembler::new();
    let mut buf = [0u8; HID_PACKET_SIZE];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);

    loop {
        if std::time::Instant::now() >= deadline {
            bail!("CTAPHID_CBOR timed out waiting for YubiKey");
        }
        let n = device
            .read_timeout(&mut buf, 500)
            .context("CTAPHID_CBOR read")?;
        if n == 0 {
            continue;
        }
        if n < HID_PACKET_SIZE {
            continue;
        }
        let mut pkt = [0u8; HID_PACKET_SIZE];
        pkt.copy_from_slice(&buf[..HID_PACKET_SIZE]);
        if let Some(msg) = asm.feed(&pkt)? {
            if msg.cid != cid {
                continue;
            }
            match msg.cmd {
                hid::cmd::KEEPALIVE => {
                    if track_touch && msg.payload.first() == Some(&0x02) {
                        TOUCH_PENDING.store(true, Ordering::SeqCst);
                    }
                }
                hid::cmd::CBOR => return Ok(msg.payload),
                hid::cmd::ERROR => {
                    let code = msg.payload.first().copied().unwrap_or(0x7F);
                    bail!("CTAPHID_ERROR 0x{code:02x}");
                }
                _ => {}
            }
        }
    }
}

fn ctaphid_write(device: &hidapi::HidDevice, cid: u32, cmd: u8, payload: &[u8]) -> Result<()> {
    use crate::fido2::hid::{self, HID_PACKET_SIZE};
    let packets = hid::encode(cid, cmd, payload)?;
    let mut report = [0u8; HID_PACKET_SIZE + 1];
    for pkt in packets {
        report[0] = 0x00; // Report ID 0 (required by hidapi on macOS)
        report[1..].copy_from_slice(&pkt);
        device.write(&report).context("CTAPHID write")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ssh_key::Algorithm;

    #[test]
    #[ignore = "requires a connected FIDO2 device"]
    fn opens_connected_authenticator() {
        let info = super::probe().expect("probe connected FIDO2 device");
        eprintln!("FIDO2 device: {info}");
    }

    #[test]
    fn frames_sk_ed25519_public_key() {
        let wire = super::ssh_sk_ed25519_wire(&[9u8; 32], "ssh:").unwrap();
        let pk = ssh_key::PublicKey::from_bytes(&wire).unwrap();
        assert_eq!(pk.algorithm(), Algorithm::SkEd25519);
    }

    #[test]
    fn frames_sk_ecdsa_public_key() {
        // Valid P-256 SEC1 point (0x04 ‖ x ‖ y).
        let point = hex::decode(
            "04b9e67e1f5119236d1e045379f547b46c9209afb573e7a090cf12ff8111e57b57\
             a7199685daee6e8715228854465f5f3a43f4a2aada1bc1bb381ab61073daeef9",
        )
        .unwrap();
        let wire = super::ssh_sk_ecdsa_wire(&point, "ssh:").unwrap();
        let pk = ssh_key::PublicKey::from_bytes(&wire).unwrap();
        assert_eq!(pk.algorithm(), Algorithm::SkEcdsaSha2NistP256);
    }

    #[test]
    fn rejects_invalid_ec_point() {
        assert!(super::ssh_sk_ecdsa_wire(&[0u8; 65], "ssh:").is_err());
    }
}
