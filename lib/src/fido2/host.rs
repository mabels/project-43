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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, OnceLock};
use zeroize::Zeroizing;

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
    let att_result = match device.make_credential_with_args(&build_args(
        CredentialSupportedKeyType::Ed25519,
    )) {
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
        .filter(|d| d.usage_page() == 0xF1D0)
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
