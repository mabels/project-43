//! macOS virtual FIDO2 HID authenticator via `IOHIDUserDevice`.
//!
//! ADR 0012 phase 2. Presents a userspace HID device on the FIDO usage page
//! (`0xF1D0`) with a 64-byte IN/OUT report descriptor, so the browser's native
//! FIDO stack enumerates it like a USB security key.
//!
//! The Objective-C block plumbing lives in `macos_hid_shim.c` (compiled by
//! `build.rs` with `-fblocks`); this module only sees a plain C callback.
//!
//! Requests are handled on a **worker thread**: the IOHID set-report callback
//! must return quickly, and CTAP2 make/get can block for a long time while the
//! user approves in the UI. The worker sends CTAPHID keepalives every 100 ms
//! during the wait and writes the final response as an input report.
//!
//! While an operation is in flight the callback itself answers `CANCEL` (by
//! aborting the operation), `INIT` on the broadcast channel, and
//! `ERR_CHANNEL_BUSY` for requests on other channels (CTAPHID §11.2.9).
//!
//! **Requires** the managed entitlement `com.apple.developer.hid.virtual.device`
//! (`cli/fido-agent.entitlements`); without it `IOHIDUserDeviceCreate` returns
//! NULL. See ADR 0012 and `scripts/sign-fido-agent.sh`.

use std::ffi::c_void;
use std::os::raw::{c_int, c_long};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use p43::fido2::hid::{self, Assembler, HidMessage, BROADCAST_CID, HID_PACKET_SIZE};

use super::{respond, SharedDevice};

/// Keepalive interval (CTAPHID §11.2.9.2.1: at least every 100 ms).
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);
/// `STATUS_UPNEEDED`: waiting for the user.
const KEEPALIVE_UPNEEDED: u8 = 0x02;

const FIDO_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (U2F HID Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data,Var,Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data,Var,Abs)
    0xC0, // End Collection
];

const VENDOR_ID: i32 = 0x1209; // pid.codes (open-source hardware)
const PRODUCT_ID: i32 = 0x0001;
const FIDO_USAGE_PAGE: i32 = 0xF1D0;
const FIDO_USAGE: i32 = 0x01;

type ReportCb = unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, c_long);

extern "C" {
    fn p43_hid_create(
        desc: *const u8,
        desc_len: c_long,
        vendor_id: c_int,
        product_id: c_int,
        usage_page: c_int,
        usage: c_int,
        cb: Option<ReportCb>,
        ctx: *mut c_void,
    ) -> *mut c_void;
    fn p43_hid_send_main(device: *mut c_void, report: *const u8, len: c_long);
    fn p43_hid_run();
    fn p43_hid_set_verbose(v: c_int);
}

/// Context for the IOHID callback.
struct Ctx {
    dev: *mut c_void,
    assembler: Assembler,
    tx: mpsc::Sender<HidMessage>,
    device: SharedDevice,
    /// Channel of the operation the worker is running; 0 = idle.
    busy_cid: Arc<AtomicU32>,
}

/// Encode and queue a reply on the main dispatch queue.
fn send_reply(dev: *mut c_void, cid: u32, cmd: u8, payload: &[u8]) {
    if let Ok(packets) = hid::encode(cid, cmd, payload) {
        for p in packets {
            unsafe {
                p43_hid_send_main(dev, p.as_ptr(), HID_PACKET_SIZE as c_long);
            }
        }
    }
}

unsafe extern "C" fn on_report(
    context: *mut c_void,
    _report_type: u32,
    _report_id: u32,
    report: *const u8,
    len: c_long,
) {
    if context.is_null() || report.is_null() || len <= 0 {
        return;
    }
    let ctx = &mut *(context as *mut Ctx);
    let slice = std::slice::from_raw_parts(report, len as usize);
    // Some hosts prefix a report id byte; the FIDO descriptor has none.
    let data = match slice.len() {
        HID_PACKET_SIZE => slice,
        n if n == HID_PACKET_SIZE + 1 => &slice[1..],
        _ => return,
    };

    let mut packet = [0u8; HID_PACKET_SIZE];
    packet.copy_from_slice(data);

    if let Some(msg) = ctx.assembler.feed(&packet).ok().flatten() {
        if super::verbose() {
            eprintln!(
                "[p43::fido::hid] report cid=0x{:08x} cmd=0x{:02x} len={}",
                msg.cid,
                msg.cmd,
                msg.payload.len()
            );
        }
        let busy = ctx.busy_cid.load(Ordering::SeqCst);
        if msg.cmd == hid::cmd::CANCEL {
            // No reply to CANCEL; abort the in-flight op on that channel.
            if busy != 0 && busy == msg.cid {
                ctx.device.cancel();
            }
            return;
        }
        if busy != 0 {
            if msg.cmd == hid::cmd::INIT && msg.cid == BROADCAST_CID {
                // Channel allocation is stateless: answer right away so other
                // clients can enumerate while an operation is pending.
                if let Ok(packets) = respond(ctx.device.as_ref(), &msg) {
                    for p in packets {
                        p43_hid_send_main(ctx.dev, p.as_ptr(), HID_PACKET_SIZE as c_long);
                    }
                }
                return;
            }
            if msg.cid != busy {
                send_reply(
                    ctx.dev,
                    msg.cid,
                    hid::cmd::ERROR,
                    &[hid::error::CHANNEL_BUSY],
                );
                return;
            }
        }
        // Return immediately; the worker handles the (possibly slow) request.
        let _ = ctx.tx.send(msg);
    }
}

fn spawn_keepalive(dev_addr: usize, cid: u32) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let verbose = super::verbose();
    let handle = std::thread::spawn(move || {
        let dev = dev_addr as *mut c_void;
        let mut ticks = 0u32;
        loop {
            std::thread::sleep(KEEPALIVE_INTERVAL);
            if stop_thread.load(Ordering::Relaxed) {
                break;
            }
            send_reply(dev, cid, hid::cmd::KEEPALIVE, &[KEEPALIVE_UPNEEDED]);
            ticks += 1;
            if verbose && ticks.is_multiple_of(10) {
                eprintln!("[p43::fido] keepalive cid=0x{cid:08x} ({ticks} sent)");
            }
        }
    });
    (stop, handle)
}

/// Worker: process CTAPHID messages off the IOHID callback so the HID driver
/// (and the browser) is never blocked while we wait for Activate.
fn run_worker(
    dev_addr: usize,
    auth: SharedDevice,
    busy_cid: Arc<AtomicU32>,
    rx: mpsc::Receiver<HidMessage>,
) {
    let dev = dev_addr as *mut c_void;
    while let Ok(msg) = rx.recv() {
        let long_running = matches!(msg.cmd, hid::cmd::MSG | hid::cmd::CBOR);
        if long_running {
            busy_cid.store(msg.cid, Ordering::SeqCst);
        }
        let keepalive = long_running.then(|| spawn_keepalive(dev_addr, msg.cid));

        let result = respond(auth.as_ref(), &msg);

        if let Some((stop, handle)) = keepalive {
            stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
        }
        busy_cid.store(0, Ordering::SeqCst);

        if let Ok(packets) = result {
            for p in packets {
                unsafe {
                    p43_hid_send_main(dev, p.as_ptr(), HID_PACKET_SIZE as c_long);
                }
            }
        }
    }
}

/// Create the virtual authenticator and run its dispatch queue. Does not
/// return on success.
pub(crate) fn run(auth: SharedDevice) -> Result<()> {
    unsafe {
        p43_hid_set_verbose(super::verbose() as c_int);
    }

    let (tx, rx) = mpsc::channel::<HidMessage>();
    let busy_cid = Arc::new(AtomicU32::new(0));
    let ctx = Box::into_raw(Box::new(Ctx {
        dev: std::ptr::null_mut(),
        assembler: Assembler::new(),
        tx,
        device: Arc::clone(&auth),
        busy_cid: Arc::clone(&busy_cid),
    }));

    let dev = unsafe {
        p43_hid_create(
            FIDO_REPORT_DESCRIPTOR.as_ptr(),
            FIDO_REPORT_DESCRIPTOR.len() as c_long,
            VENDOR_ID,
            PRODUCT_ID,
            FIDO_USAGE_PAGE,
            FIDO_USAGE,
            Some(on_report),
            ctx as *mut c_void,
        )
    };

    if dev.is_null() {
        unsafe { drop(Box::from_raw(ctx)) };
        bail!(
            "IOHIDUserDeviceCreateWithProperties returned NULL — macOS requires the \
             `com.apple.developer.hid.virtual.device` entitlement. Sign with \
             `scripts/sign-fido-agent.sh` using an entitled identity (ADR 0012)."
        );
    }

    unsafe { (*ctx).dev = dev };
    let dev_addr = dev as usize;

    // The worker owns the authenticator; the callback only enqueues.
    std::thread::Builder::new()
        .name("p43-fido-worker".into())
        .spawn(move || run_worker(dev_addr, auth, busy_cid, rx))
        .expect("spawn fido worker");

    eprintln!(
        "p43 fido-agent: virtual FIDO2 HID authenticator active \
         (usage page 0x{FIDO_USAGE_PAGE:04X}, vendor 0x{VENDOR_ID:04X}, product 0x{PRODUCT_ID:04X})"
    );

    unsafe { p43_hid_run() };
    Ok(())
}
