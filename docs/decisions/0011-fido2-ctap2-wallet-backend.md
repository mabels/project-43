# ADR 0011: FIDO2/CTAP2 Backend in Central Wallet & Proxied SSH Signing

- **Status**: Proposed
- **Date**: 2026-12-08
- **Related**: [ADR 0004](0004-gate-key-and-secret-store-architecture.md), [ADR 0005](0005-software-key-fallback.md), [ADR 0008](0008-multi-tier-secret-retention.md), [ADR 0009](0009-device-key-transfer-over-bus.md), [ADR 0010](0010-rust-owned-wallet-session.md)

## Context

`project-43` currently supports OpenPGP hardware cards (YubiKey via PC/SC / NFC) and software keys. Relying on OpenPGP alone has three limitations:

1. **The OpenPGP PIN Catch-22 (and NFC Plaintext Transit):**
   - Locking a wallet that stores OpenPGP PINs with the YubiKey's OpenPGP slot creates a chicken-and-egg dependency, pushing implementations toward caching the PIN in plaintext or behind biometrics alone.
   - In addition, the OpenPGP `VERIFY` APDU transmits the PIN in plaintext; over USB CCID an attacker who can sniff the bus can usually keylog too, but over **NFC** (centimetres to ~1 m) plaintext PIN transit is a distinct eavesdropping risk.
2. **PC/SC Contention & Platform Friction:**
   - OpenPGP over PC/SC collides with `gpg-agent` exclusive card locks.
   - Stock macOS `/usr/bin/ssh` lacks direct `libfido2` hardware access, even though it is expected to accept OpenSSH `sk-*` keys and signatures served by an `ssh-agent` (to be verified in Open Questions).
3. **Fit with `docs/vision.md`:**
   - The product vision centers on a single mobile wallet acting as the remote signer/pinentry over Matrix for stateless desktop agents. With FIDO2, the private key lives on the YubiKey while the phone (or central wallet) remains the single place that holds credential handles, prompts the user, and triggers the YubiKey over NFC/USB.

Meanwhile, `p43 ssh-agent` is strictly a **stateless proxy** into the central wallet. Because `SshListKeysResponse.keys[].public_key` and `SshSignResponse.signature` are already opaque SSH wire blobs (decoded by the CLI via `PublicKey::from_bytes` / `Signature::try_from`), the CLI does not need to know about FIDO2 at all.

## Decision

### 1. Add FIDO2/CTAP2 as a Peer Backend in `lib/` + `ui/`
- Introduce a FIDO2/CTAP2 backend in `lib/` (`p43::fido2`) alongside OpenPGP and software keys (not replacing OpenPGP, which remains required for asymmetric PGP encryption/decryption).
- Define a `Fido2Authenticator` trait with:
  - **Hardware (YubiKey / CTAP2):** USB HID on desktop and native NFC CTAP2 bridge on mobile.
  - **CI Test Double (`SoftwareFido2`):** Software-backed mock for hardware-free automated tests (mirroring [ADR 0005](0005-software-key-fallback.md)'s `VirtualCard`). This is a **test double only** — not a user-facing "software passkey" (a software `sk-*` key claims hardware user presence without hardware, offers nothing over existing software Ed25519 keys, and drifts toward browser-autofill non-goals).

### 2. Zero Changes to `cli/` (FIDO2-Agnostic Proxy)
- `p43 ssh-agent` remains a thin proxy over the bus/Matrix; no FIDO2 dependencies or flags are added to `cli/` (assuming `ssh-key` 0.6 parses `sk-*` public keys and signatures through `PublicKey::from_bytes` / `Signature::try_from` — to be verified and documented in `docs/api-surface.md`).
- Signing assembly lives in `lib/src/fido2/`:
  - Store `application` (`rp_id`, normally `"ssh:"`) alongside `credential_id` and public key in the wallet entry.
  - Authenticator signs `SHA256(application) ‖ flags ‖ counter ‖ SHA256(data)`.
  - Convert ECDSA signatures from DER to OpenSSH `(r, s)` `mpint` encoding.
  - Return the standard OpenSSH `sk-*` signature blob including `flags` (1 byte) and `counter` (4 bytes).
- **Proxy timeout:** `MatrixProxySession` must allow a longer timeout for `sk-*` signing (e.g., 60–90 s) to accommodate finding the phone and tapping/touching the YubiKey over NFC.

### 3. Phased Rollout
- **Phase 1 — `_sk` Key-Handle Import + Proxied SSH & Git Signing:**
  - Add a FIDO2 key-handle entry type to the wallet payload and Keys UI (`fido2` badge alongside `ssh`, `yubikey`, `pgp`) by importing existing OpenSSH `_sk` stub files (`id_ed25519_sk` / `id_ecdsa_sk`, which contain the key handle, `application`, and public key — private keys cannot be imported).
  - Implement CTAP2 `authenticatorGetAssertion` in `lib/src/fido2/` and serve those keys transparently through the existing `p43 ssh-agent` proxy.
  - *Exit criteria:* `ssh-keygen -Y sign` / `ssh-keygen -Y verify` passes against the proxy, `ssh` authenticates to a server/GitHub, and CI tests pass via `SoftwareFido2`.
- **Phase 2 — In-App Enrollment & Resident Credential Discovery:**
  - Support creating new `ssh:` FIDO2 credentials (`authenticatorMakeCredential`) and listing/importing resident credentials via CTAP2 `credMgmt` (requires FIDO2 PIN) directly from the Keys UI.
  - *Exit criteria:* End-to-end enrollment, listing, and signing on both desktop USB HID and mobile NFC.
- **Follow-up ADR (separate review) — `hmac-secret` Wallet Unlock:**
  - Two-factor wallet unlock using FIDO2 `hmac-secret` + biometrics is a larger security/recovery decision and will be specified in its own ADR, following [ADR 0004](0004-gate-key-and-secret-store-architecture.md) (wrapping a random master key per gate-key credential so a lost YubiKey is not a single point of failure, with pre-unlock `credential_id`/`salt`/`rp_id`/`uv_mode` stored in authenticated cleartext AAD, fixed UV mode to avoid CTAP2's separate `CredRandom` outputs, and memorized/touch-only PIN policy) and mapped onto the retention tiers of [ADR 0008](0008-multi-tier-secret-retention.md).

## Platform Transport Costs

- **macOS:** USB HID works for non-root users; if stock `/usr/bin/ssh` doesn't accept agent-held `sk-*` keys, Homebrew `openssh` is the fallback.
- **Linux:** Requires `udev` rules for non-root `/dev/hidraw*` access.
- **Windows:** Blocks raw FIDO HID access for non-admin users since Windows 10 1903; requires `webauthn.dll` (which restricts `hmac-secret` flexibility).
- **iOS:** Requires the FIDO AID (`A0000006472F0001`) in `com.apple.developer.nfc.readersession.iso7816.select-identifiers`; USB YubiKeys on iOS are a separate problem.

## Open Questions (Verify Before Building)

1. **`ssh-key` 0.6 parsing:** Add a unit test confirming `PublicKey::from_bytes` and `Signature::try_from` handle `sk-*` wire blobs without CLI changes, and record the exact shapes in `docs/api-surface.md`.
2. **CTAP2 crate choice:** Evaluate pure-Rust (`ctap-hid-fido2` or similar) vs. `libfido2` C bindings (build/packaging impact similar to `nettle`).
3. **Proxy timeout value:** Confirm the exact `MatrixProxySession` timeout for interactive `sk-*` NFC/touch signing.

## Alternatives Considered

- **Implement FIDO2 directly in `cli/src/ssh_agent_cmd`:** Violates the thin-proxy architecture and forces every desktop host to manage YubiKey USB HID locally.
- **Use the YubiKey OpenPGP slot for wallet unlock:** Retains the OpenPGP PIN Catch-22 and plaintext PIN over NFC.
- **Expose `SoftwareFido2` as a user-facing passkey:** Misrepresents software keys as hardware-backed `sk-*` keys and drifts toward browser-autofill non-goals.

## Consequences

- **Positive:**
  - `p43 ssh-agent` stays FIDO2-agnostic and requires no bus protocol changes.
  - FIDO2 PINs are ECDH-encrypted over NFC/USB and avoid `gpg-agent` PC/SC lock contention.
  - Importing `_sk` handles in Phase 1 delivers daily-driver SSH/Git signing quickly before building in-app enrollment.
  - Keeps `hmac-secret` gate-key unlock cleanly separated for its own security review.
- **Trade-offs:**
  - Platform-specific transport plumbing (Linux `udev`, Windows `webauthn.dll`, iOS NFC entitlement) and CTAP2 crate dependency management.
  - Longer interactive timeouts needed on `MatrixProxySession` for NFC tap / touch flows.
