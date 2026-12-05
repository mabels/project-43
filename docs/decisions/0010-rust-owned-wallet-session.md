# ADR 0010: Rust-Owned Wallet Session & Zero-Dart Secret Handling

- **Status**: Proposed
- **Date**: 2026-12-05

## Context

Currently, the Flutter UI holds the unlocked 32-byte wallet master key as a Dart `String` (`_walletMasterHex`) in `_RootShellState` and passes it across FFI on every `wallet_*` and `bus_*` call.

Because Dart `String`s are immutable and managed by a moving garbage collector:
- The master key **cannot** be explicitly zeroized in Dart on lock, background, or timeout.
- Every FFI call copies the hex string across the Dart/Rust boundary, multiplying transient copies in memory.
- Wallet entries (PINs, SSH private keys, OpenPGP keys, authority scalars) should remain encrypted at rest and only exist in plaintext for the brief duration of a single operation, with deterministic memory zeroization (`zeroize`) immediately afterward.

## Decision

### 1. Move `WalletSession` Ownership Strictly into Rust
- Maintain a single `Mutex<Option<WalletSession>>` in `ui/rust` (mirroring `authority_session()`):
  - Holds `master_key: Zeroizing<[u8; 32]>` + `expires_at: Instant`.
  - Implements `ZeroizeOnDrop` so locking, TTL expiry, or app backgrounding deterministically scrubs the 32 bytes from RAM.
  - Optionally locks the backing memory page (`mlock`) on desktop platforms to prevent swapping to disk.
- Remove `master_hex: String` from all FRB APIs (`wallet_list_with_ids()`, `bus_send_key_package()`, `bus_accept_key_package()`, etc.).
- Expose only `wallet_is_unlocked() -> bool` and `wallet_lock()` to Dart.

### 2. Platform-Native Unlock Paths (Zero Key Bytes in Dart)
All user interaction remains in Flutter, while the derived 32-byte master key never enters the Dart VM:

| Platform | Native biometric / secure storage | How key reaches Rust |
|---|---|---|
| **macOS / iOS** | Keychain + `LAContext` (Touch ID / Face ID) | Rust (`security-framework`) or Swift → C FFI (`p43_wallet_seat_key`) |
| **Android** | Android Keystore (StrongBox / TEE) + `BiometricPrompt` | Kotlin → JNI / C FFI (`p43_wallet_seat_key`) |
| **Linux** | Secret Service (`libsecret` / KWallet) | Directly from Rust (`secret-service` / `keyring`) |
| **Windows** | Windows Hello + DPAPI / Credential Manager | Directly from Rust (`windows` crate) |
| **All platforms (fallback)** | Passphrase in Flutter `TextField` | `wallet_unlock_passphrase(pw)` → Rust derives & seats master key, zeroizes `pw` |

### 3. Short-Lived Decryption & Zeroization Everywhere
- Individual wallet entries (`YubikeyRef`, `FileSshKey`, `FilePgpKey`, `AuthorityKeyPayload`) are decrypted on demand for a single operation and derive `ZeroizeOnDrop` so plaintext PINs and private keys are scrubbed immediately when the operation returns.
- Transfer secrets (`CEK`, `k_qr`, `k_pgp`, `ikm`, `plaintext` in `lib/src/bus/transfer.rs`) are wrapped in `zeroize::Zeroizing<...>` (already implemented).

## Alternatives Considered

- **Dart `Uint8List` with manual `.fillRange(0, len, 0)`**: Still vulnerable to Dart's moving GC copying buffers before they are wiped; weaker than Rust `Zeroizing`.
- **Per-operation hardware unwrap (zero TTL)**: Strongest against live memory dumps, but causes excessive biometric prompts on desktop/mobile; can still be offered later as a strict security mode (TTL = 0).

## Consequences

- **Positive**:
  - The 32-byte wallet master key never enters the Dart VM heap.
  - Deterministic memory scrubbing on lock, timeout, and screen-lock.
  - Simpler, cleaner FRB API surface (no `masterHex` plumbing through Flutter widget trees).
- **Trade-offs**:
  - Requires a small platform-specific native hook on macOS/iOS (Swift) and Android (Kotlin) to pass the biometric-unwrapped key directly to Rust's C FFI (`p43_wallet_seat_key`) instead of returning it to Dart.
