//! C entry points that let the desktop app executable run as the `p43` CLI.
//!
//! The native runner (macOS: `ui/macos/Runner/main.swift`) calls
//! [`p43_cli_is_invocation`] before starting Flutter.  If it returns true the
//! runner calls [`p43_cli_main`] and exits with its result; Flutter is never
//! started.  These are plain `extern "C"` symbols, not flutter_rust_bridge
//! functions, because they run before the Dart VM exists.

use std::ffi::{c_char, c_int, CStr, OsString};
use std::os::unix::ffi::OsStringExt;

/// Collect `argv` into owned `OsString`s.
///
/// # Safety
/// `argv` must point to `argc` valid NUL-terminated C strings.
unsafe fn collect_args(argc: c_int, argv: *const *const c_char) -> Vec<OsString> {
    if argv.is_null() || argc <= 0 {
        return Vec::new();
    }
    (0..argc as usize)
        .map(|i| {
            let p = *argv.add(i);
            if p.is_null() {
                OsString::new()
            } else {
                OsString::from_vec(CStr::from_ptr(p).to_bytes().to_vec())
            }
        })
        .collect()
}

/// Returns 1 if `argv` selects CLI mode, 0 for UI mode.
///
/// # Safety
/// `argv` must point to `argc` valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn p43_cli_is_invocation(argc: c_int, argv: *const *const c_char) -> c_int {
    let args = collect_args(argc, argv);
    c_int::from(p43_cli::is_cli_invocation(&args))
}

/// Runs the `p43` CLI with `argv` and returns its exit code.
///
/// # Safety
/// `argv` must point to `argc` valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn p43_cli_main(argc: c_int, argv: *const *const c_char) -> c_int {
    let mut args = collect_args(argc, argv);
    // Present ourselves as `p43` in help/usage regardless of the bundle path.
    if let Some(first) = args.first_mut() {
        *first = OsString::from("p43");
    }
    let code = std::panic::catch_unwind(|| p43_cli::run_from_args(args)).unwrap_or(101);
    // The caller exits via libc `exit()`, which does not flush Rust's
    // buffered stdout — flush explicitly so piped output isn't truncated.
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    code
}
