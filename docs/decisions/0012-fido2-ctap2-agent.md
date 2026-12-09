# ADR 0012: FIDO2/CTAP2 Agent — Browser-Facing Authenticator over the Bus

- **Status**: Proposed
- **Date**: 2026-12-08
- **Related**: [ADR 0002](0002-matrix-as-transport.md), [ADR 0009](0009-device-key-transfer-over-bus.md), [ADR 0011](0011-fido2-ctap2-wallet-backend.md)

## Context

`p43 ssh-agent` works because OpenSSH defined a public agent socket protocol
(`SSH_AUTH_SOCK`) that every SSH client speaks. Browsers have **no equivalent
local agent protocol** for WebAuthn/FIDO2: Chrome, Firefox and Safari do not
dial a daemon socket to obtain assertions. To make a remote (phone-backed)
credential usable on the web, the desktop must present something the browser's
native FIDO stack already recognises: a **CTAP2 authenticator**.

`project-43` already has:
- a Matrix/bus transport with device certs and encrypted envelopes,
- an `ssh-agent` proxy that forwards sign requests to the phone,
- wallet payloads for a software `fido2-key` and a hardware `yubikey-fido`
  reference (storage only — no CTAP2 transport).

## Decision

Add a `p43 fido-agent` desktop daemon that implements the **CTAP2 device side**
and exposes a **virtual FIDO2 HID authenticator** to the host. It forwards
`authenticatorMakeCredential` / `authenticatorGetAssertion` over the existing
bus to the UI/phone, which holds the credential and shows the consent prompt.

### Transport

The browser attachment is OS-specific; the CTAP2 codec is shared:

| OS      | Virtual authenticator mechanism                       | Notes                                    |
|---------|------------------------------------------------------|------------------------------------------|
| macOS   | `IOHIDUserDevice` (userspace, SoftU2F-style)         | No dext; may still need entitlements     |
| Linux   | `uhid` / `/dev/vhid`                                  | Simplest; no signing                     |
| Windows | UMDF2 virtual HID or WebAuthn plugin                  | Heaviest; later                          |

A non-HID `--transport stdio` mode is provided for tests and CI so the CTAP2
codec and bus round-trip can be validated without a browser or driver.

### Layout

- `lib/src/fido2/hid.rs` — CTAP HID packet framing (INIT/CONT, CID, commands).
- `lib/src/fido2/ctap.rs` — CTAP2 CBOR commands and authenticator data.
- `cli/src/fido_agent_cmd/` — daemon: HID transport + bus relay.
- New protocol messages: `fido2.get_info_request/response`,
  `fido2.make_credential_request/response`, `fido2.get_assertion_request/response`.

### Phased rollout

0. **CTAP HID framing + CTAP2 codec** in `lib` (this ADR's first slice).
1. `fido-agent --transport stdio` + bus messages; **getAssertion** answered by
   the phone's software `fido2-key`. Testable end-to-end without a browser.
2. macOS `IOHIDUserDevice` transport; verify with Chrome/Firefox against a
   local test relying party.
3. `makeCredential`, resident credentials, `credMgmt`; then Linux/Windows and
   platform passkey providers.

## Security model

- The **phone** is the authenticator backend and the user-presence/consent
  surface. It must display the relying-party id (`rpId`) from the CTAP2 request
  and require explicit approval; the daemon must never satisfy an assertion
  silently.
- Origin binding stays with CTAP2: the browser supplies `rpId`/`clientDataHash`;
  the phone displays and binds the assertion to them.
- Counters are per-credential; software credentials must persist or at least
  monotonically derive them for the relying party's replay checks.
- A local process that can talk to the daemon must not be able to impersonate a
  website; trust the `rpId` only because the phone confirms it with the user.

## Alternatives considered

- **Browser extension**: cannot fulfil `navigator.credentials.get()` for
  arbitrary relying-party origins. Not viable.
- **CDP virtual authenticator**: automation-only, not normal browsing.
- **Platform credential provider only**: good on iOS/Android, not a generic
  desktop "expose to any browser" path.

## Open questions

1. CTAP2 implementation: hand-rolled CBOR vs an existing crate (`ctap-types`,
   `ctap-hid-fido2`). Virtual-device (device side) support drives the choice.
2. macOS: does `IOHIDUserDevice` on the FIDO usage page still enumerate for
   current Chrome/Safari without special entitlements?
3. ES256 (P-256) as the default algorithm; EdDSA only where the RP accepts it.
4. Counter persistence for software credentials stored in the append-only wallet.
5. Where `makeCredential` private keys live: new `fido2-key`-style wallet entry.

## Consequences

- Unlocks browser passkey/WebAuthn use of phone-held credentials, not just SSH.
- Adds a sizeable, platform-specific transport project plus new bus messages
  and a phone-side CTAP2 responder.
- Keeps the existing `ssh-agent` path unchanged; both consume the same
  `fido2` core over time.
