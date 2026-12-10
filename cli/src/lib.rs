//! `p43` command-line interface as a library.
//!
//! The `p43` binary (`main.rs`) is a thin wrapper around [`run_from_args`].
//! The same entry point is linked into the Flutter desktop app
//! (`ui/rust` → `p43_cli_main`), so the signed `p43.app` executable doubles
//! as the CLI: invoked with a subcommand it runs the CLI, otherwise the UI.

mod bus_cmd;
mod bus_session;
mod chain_cmd;
mod device_id_cmd;
mod fido_agent_cmd;
mod gate_key_cmd;
mod kdbx_cmd;
mod key_mgmt;
mod matrix_cmd;
mod pgp;
mod ssh_agent_cmd;
mod util;
mod wallet_cmd;

use anyhow::Result;
use bus_cmd::subcmd::BusCmd;
use chain_cmd::subcmd::ChainCmd;
use clap::{CommandFactory, Parser, Subcommand};
use device_id_cmd::subcmd::DeviceIdCmd;
use fido_agent_cmd::subcmd::FidoAgentArgs;
use gate_key_cmd::subcmd::GateKeyCmd;
use kdbx_cmd::subcmd::KdbxCmd;
use key_mgmt::subcmd::KeyCmd;
use matrix_cmd::subcmd::MatrixCmd;
use p43::key_store::store::KeyStore;
use pgp::subcmd::PgpCmd;
use ssh_agent_cmd::subcmd::SshAgentArgs;
use std::ffi::OsString;
use std::path::PathBuf;
use wallet_cmd::subcmd::WalletCmd;

#[derive(Parser)]
#[command(
    name = "p43",
    about = "project-43 — key management and OpenPGP operations"
)]
struct Cli {
    /// Key store directory (default: ~/.config/project-43/keys)
    #[arg(long, global = true)]
    store: Option<PathBuf>,

    /// Card PIN [env: YK_PIN]
    #[arg(long, global = true)]
    pin: Option<String>,

    /// Software key file (.sec.asc) [env: YK_KEY_FILE]
    #[arg(long, global = true, value_name = "FILE")]
    key_file: Option<PathBuf>,

    /// Passphrase for software key [env: YK_PASSPHRASE]
    #[arg(long, global = true)]
    passphrase: Option<String>,

    /// OpenTelemetry collector endpoint [env: P43_OTEL_ENDPOINT]
    ///
    /// Empty string (default) enables local fmt mode — spans go to stderr
    /// via RUST_LOG, zero network traffic.  Set to a URL to export spans
    /// via OTLP HTTP (e.g. https://otel.adviser.com).
    #[arg(long, global = true, env = "P43_OTEL_ENDPOINT", default_value = "")]
    otel_endpoint: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bus — device registration, cert issuance, encrypted messaging
    #[command(subcommand)]
    Bus(BusCmd),

    /// Key management — generate, list, export, import, delete
    #[command(subcommand)]
    Key(KeyCmd),

    /// OpenPGP card / software-key operations — sign, encrypt, decrypt, verify
    #[command(subcommand)]
    Pgp(PgpCmd),

    /// SSH agent — expose a key over the OpenSSH agent protocol
    SshAgent(SshAgentArgs),

    /// FIDO2 agent — expose a CTAP2 authenticator (stdio, or macOS virtual HID)
    FidoAgent(FidoAgentArgs),

    /// Matrix — login, send messages, listen for messages
    #[command(subcommand)]
    Matrix(MatrixCmd),

    /// KeePass — open, list, and read entries from a .kdbx database
    #[command(subcommand)]
    Kdbx(KdbxCmd),

    /// Gate-key — manage passphrase-sealed unlock keys
    #[command(subcommand)]
    GateKey(GateKeyCmd),

    /// Chain — manage Level 2 encrypted append-only chains
    #[command(subcommand)]
    Chain(ChainCmd),

    /// Wallet — manage typed credentials (card PINs, YubiKey refs, SSH keys)
    #[command(subcommand)]
    Wallet(WalletCmd),

    /// Device-ID — manage wallet-gated device identities and certifications
    #[command(subcommand)]
    DeviceId(DeviceIdCmd),
}

/// Parse `args` (including the program name in position 0) and run the
/// selected subcommand.  Returns the process exit code; never calls
/// `std::process::exit` itself so embedders stay in control.
pub fn run_from_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            // Prints help/version to stdout and usage errors to stderr.
            let _ = e.print();
            return e.exit_code();
        }
    };
    match run(cli) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:?}");
            1
        }
    }
}

/// Whether `args` (program name in position 0) is a CLI invocation.
///
/// Used by the desktop app to choose between CLI and UI mode.  True when the
/// first argument is a known subcommand (or alias), `help`, `-h`/`--help`, or
/// one of the global long flags.  Anything else — no arguments, or launcher
/// noise such as `-psn_…` / `-NSDocumentRevisionsDebugMode` — means UI.
pub fn is_cli_invocation(args: &[OsString]) -> bool {
    let Some(first) = args.get(1).and_then(|a| a.to_str()) else {
        return false;
    };
    let cmd = Cli::command();
    if matches!(first, "help" | "-h" | "--help") {
        return true;
    }
    if let Some(flag) = first.strip_prefix("--") {
        let flag = flag.split('=').next().unwrap_or(flag);
        let is_global_flag = cmd.get_arguments().any(|a| a.get_long() == Some(flag));
        return is_global_flag;
    }
    let is_subcommand = cmd
        .get_subcommands()
        .any(|s| s.get_name() == first || s.get_all_aliases().any(|alias| alias == first));
    is_subcommand
}

fn run(cli: Cli) -> Result<()> {
    let store_dir = cli.store.unwrap_or_else(|| {
        dirs::home_dir()
            .expect("cannot find home dir")
            .join(".config")
            .join("project-43")
            .join("keys")
    });

    let soft_key = cli
        .key_file
        .or_else(|| std::env::var("YK_KEY_FILE").ok().map(PathBuf::from));

    // Sync commands (key, pgp) don't need a Tokio runtime.
    // Build one only for async subcommands, and use it for telemetry init
    // so the OTLP batch exporter has the runtime context it requires.
    match cli.command {
        Command::Bus(cmd) => {
            let passphrase = cli
                .passphrase
                .or_else(|| std::env::var("YK_PASSPHRASE").ok());
            let pin = cli.pin.or_else(|| std::env::var("YK_PIN").ok());
            bus_cmd::run(cmd, &store_dir, soft_key, passphrase, pin)
        }
        Command::Key(cmd) => {
            // Sync — local fmt tracing only (no runtime needed for OTLP).
            p43::telemetry::init("")?;
            let ks = KeyStore::open(&store_dir)?;
            key_mgmt::run(cmd, &ks)
        }
        Command::Pgp(cmd) => {
            p43::telemetry::init("")?;
            let passphrase = cli
                .passphrase
                .or_else(|| std::env::var("YK_PASSPHRASE").ok());
            pgp::run(cmd, &store_dir, passphrase)
        }
        Command::SshAgent(args) => {
            let passphrase = cli
                .passphrase
                .or_else(|| std::env::var("YK_PASSPHRASE").ok())
                .unwrap_or_default();
            let pin = cli.pin.or_else(|| std::env::var("YK_PIN").ok());
            // Build the runtime first so telemetry::init (OTLP batch exporter)
            // has a live Tokio context when a non-empty endpoint is provided.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async { p43::telemetry::init(&cli.otel_endpoint) })?;
            ssh_agent_cmd::run(args, &store_dir, soft_key, passphrase, pin, &rt)
        }
        Command::FidoAgent(args) => {
            p43::telemetry::init("")?;
            fido_agent_cmd::run(args, &store_dir)
        }
        Command::Matrix(cmd) => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async { p43::telemetry::init(&cli.otel_endpoint) })?;
            matrix_cmd::run(cmd, &store_dir, &rt)
        }
        Command::Kdbx(cmd) => {
            p43::telemetry::init("")?;
            kdbx_cmd::run(cmd)
        }
        Command::GateKey(cmd) => {
            p43::telemetry::init("")?;
            gate_key_cmd::run(cmd, &store_dir)
        }
        Command::Chain(cmd) => {
            p43::telemetry::init("")?;
            chain_cmd::run(cmd, &store_dir)
        }
        Command::Wallet(cmd) => {
            p43::telemetry::init("")?;
            wallet_cmd::run(cmd, &store_dir)
        }
        Command::DeviceId(cmd) => {
            p43::telemetry::init("")?;
            device_id_cmd::run(cmd, &store_dir)
        }
    }
}
