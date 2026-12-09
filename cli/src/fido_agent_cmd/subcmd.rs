use clap::{Args, ValueEnum};

#[derive(Args)]
pub struct FidoAgentArgs {
    /// CTAP HID transport to expose the authenticator on.
    #[arg(long, value_enum, default_value_t = FidoTransport::Stdio)]
    pub transport: FidoTransport,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum FidoTransport {
    /// Read/write raw 64-byte CTAP HID packets on stdin/stdout (tests, CI).
    Stdio,
    /// Expose a virtual USB HID authenticator to the host (not yet implemented).
    Hid,
}
