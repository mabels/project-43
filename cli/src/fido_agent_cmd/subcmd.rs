use clap::{Args, ValueEnum};

#[derive(Args)]
pub struct FidoAgentArgs {
    /// CTAP HID transport to expose the authenticator on.
    #[arg(long, value_enum, default_value_t = FidoTransport::Stdio)]
    pub transport: FidoTransport,

    /// Where makeCredential/getAssertion run.
    #[arg(long, value_enum, default_value_t = FidoBackend::Ui)]
    pub backend: FidoBackend,

    /// Seconds to wait for UI approval of a passkey request.
    #[arg(long, default_value_t = 120)]
    pub timeout_secs: u64,

    /// Matrix room (defaults to the saved agent room).
    #[arg(long)]
    pub room: Option<String>,

    /// Certified device identity label from the wallet (auto if only one).
    #[arg(long)]
    pub device: Option<String>,

    /// Gate-key passphrase for the wallet device identity.
    ///
    /// Prompts interactively when omitted. Same secret as `ssh-agent`.
    #[arg(
        long,
        env = "P43_GATE_PASSPHRASE",
        value_name = "PASSPHRASE",
        hide_env_values = true
    )]
    pub gate_passphrase: Option<String>,

    /// With `--backend local`: report every make/get as user-present without
    /// asking anyone. Any process that can reach the device then gets real
    /// sign-ins — tests and CI only. Without it the local backend answers
    /// only silent (`up=false`) probes.
    #[arg(long)]
    pub insecure_auto_approve: bool,

    /// Verbose logging: raw HID reports, CTAP2 commands/replies, keepalives, bus send/txd.
    #[arg(long)]
    pub verbose: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum FidoTransport {
    /// Read/write raw 64-byte CTAP HID packets on stdin/stdout (tests, CI).
    Stdio,
    /// Expose a virtual USB HID authenticator to the host.
    ///
    /// macOS: IOHIDUserDevice; requires the `com.apple.developer.hid.virtual.device`
    /// entitlement (see ADR 0012 and scripts/sign-fido-agent.sh).
    Hid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum FidoBackend {
    /// Ask the running p43 UI (over the local bus) to approve and perform the
    /// operation. This is the user-presence "touch".
    Ui,
    /// Use the local on-disk credential store directly (tests/CI). Unlocks the
    /// wallet with the gate passphrase; there is no approval prompt, so
    /// user-present operations need `--insecure-auto-approve`.
    Local,
}
