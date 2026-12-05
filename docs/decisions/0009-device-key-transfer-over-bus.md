# ADR 0009: One-Time Device Key & Authority Transfer Over the Bus

- **Status**: Proposed
- **Date**: 2026-12-05

## Context

A user running `p43` on a primary device (e.g. desktop or phone) needs to transfer the **authority** and/or **selected keys** to another device they own (e.g. migrating authority to a new phone, or cloning keys onto a second workstation).

Constraints:
- **Must work over the `p43` bus** (Matrix or `local_uds`) — no manual file copying or unauthenticated exports.
- **Must work without a YubiKey**, since `p43` supports software-only deployments and mobile devices without hardware tokens.
- **Should support YubiKey (or another external asymmetric key) as an optional hardware-backed factor** when available, so that even full compromise of Matrix history + QR + disk cannot decrypt the transfer without the physical hardware.
- **Selectable scope**: the sender must be able to choose whether to include the authority key and which individual keys from the key store to transfer.
- **One-time decryptability & forward secrecy**: once decrypted by the recipient (or expired), the ciphertext on the bus must be permanently undecryptable by anyone, including both endpoints.

## Decision

### 1. Prerequisite: Registered Peer Device
Before any transfer, the target device (Device B) must be enrolled via the bus CSR flow (`BusCsrRequest` → authority approval → `BusCertResponse` / `DeviceCert`). Both devices then have mutually verified device keys and can exchange authenticated, device-encrypted bus envelopes.

### 2. Standards-Aligned HSM Key-Wrapping Envelope
We adopt an HSM-style **Key Block + Key Wrapping** design using crates already in our dependency tree (`coset`, `aes-kw`, `pkcs8`, `hkdf`, `x25519-dalek`, `pgp`):

- **Payload encoding (`TransferBundle`)**:
  - Raw asymmetric keys (e.g. authority Ed25519/X25519 key material) are encoded in **PKCS#8 (`PrivateKeyInfo`, RFC 5958)** alongside their public cert/metadata.
  - Full OpenPGP certificates (primary key + subkeys + User IDs + self-signatures) are carried as binary OpenPGP secret packets, since PKCS#8 alone cannot represent OpenPGP subkey trees and certifications.
  - Each item is tagged with its type, fingerprint/label, and metadata.

- **Composable Key Encryption Key (KEK)**:
  The transfer supports combining **three independent security factors**:
  1. **Out-of-Band One-Time Transfer Key (`K_transfer`, always required)**:
     - 256-bit random secret generated in RAM on Device A.
     - Transferred **only** via **QR code or Clipboard** (never sent over the bus, never written to disk).
  2. **Ephemeral Receiver Keypair (`B_eph`, always required for forward secrecy)**:
     - Device B generates a single-use X25519 keypair (`B_eph_sk`, `B_eph_pk`) in RAM only when accepting a `BusTransferOffer` and returns `B_eph_pk` in `BusTransferReady`.
     - Device A generates `A_eph` and derives:
       ```text
       KEK = HKDF-SHA256(
           ikm  = X25519(A_eph_sk, B_eph_pk) || K_transfer,
           salt = transfer_id,
           info = "p43-key-transfer-v1"
       )
       ```
  3. **Hardware / External Key Wrap (optional)**:
     - When the user selects a **YubiKey** (OpenPGP encryption subkey) or another designated asymmetric key as an additional protector, either the inner `TransferBundle` or `K_transfer` is additionally encrypted to that key (via OpenPGP / PKCS#8-compatible wrapping).
     - On Device B, decryption then requires **both** `K_transfer` (QR/clipboard) **and** the physical YubiKey + PIN (or designated key).

- **Authenticated Key Block (TR-31 / COSE style)**:
  - The bundle is wrapped with **AES-256-KWP (RFC 5649)** / **COSE_Encrypt0** using `KEK`, with AAD binding `(transfer_id, sender_device_id, recipient_device_id, expires_at, hardware_key_fp, items_manifest_sha256)`.
  - The entire block is signed with Device A's device key (`COSE_Sign1`, RFC 9052) and sent inside a device-bus encrypted envelope.

### 3. One-Time Decryptability & Lifecycle
While no protocol can prevent a malicious recipient from copying plaintext *after* decryption, we enforce strict one-time decryptability of the bus artifact:
1. **Immediate RAM zeroization**: the instant Device B decrypts and imports the bundle, it zeroizes `B_eph_sk` and `K_transfer` from memory. Without `B_eph_sk`, neither Device A, Device B, nor an attacker with full Matrix logs + disk dumps can ever decrypt the message again.
2. **Matrix redaction on ACK**: Device B sends a signed `BusTransferAck(transfer_id)`; Device A immediately **redacts** the Matrix event(s) carrying the ciphertext and zeroizes `K_transfer`.
3. **Short TTL & replay guard**: packages expire after 5 minutes, and Device B records consumed `transfer_id`s so a transfer can never be applied twice.
4. **Local re-sealing**: Device B re-seals all imported secrets under **Device B's own gate-key / passphrase / biometric** rather than inheriting Device A's local unlock secret.
5. **Clone vs. Move**: if the user chose *Move Authority*, Device A offers to wipe/demote its local authority key only after receiving `BusTransferAck`.

### 4. Protocol Flow
```text
Device A (Authority)                                 Device B (Registered Peer)
────────────────────                                 ──────────────────────────
1. Select items (Authority, Keys) + optional YubiKey
2. Unlock authority/wallet
3. Send BusTransferOffer(transfer_id, summary, exp) ──▶
                                                     4. Prompt user: accept offer?
                                                     5. Generate RAM-only B_eph
                                                    ◀── Send BusTransferReady(transfer_id, B_eph_pk)
6. Generate RAM-only K_transfer + A_eph
7. Wrap bundle (optional YubiKey + KEK/AES-KWP + COSE_Sign1)
8. Send BusTransferPackage ───────────────────────────▶
9. Display QR / Copy button for K_transfer (TTL timer)
                                                     10. Scan QR / Paste K_transfer
                                                         (+ tap/insert YubiKey if wrapped)
                                                     11. Unwrap, verify, re-seal under B's gate-key
                                                     12. Zeroize B_eph_sk + K_transfer
                                                    ◀── Send BusTransferAck(transfer_id)
13. Redact Matrix event, zeroize K_transfer
14. (If Move) Demote/wipe local authority key
```

## Alternatives Considered

- **QR-only full key export**: Fails for multi-key / RSA-4096 bundles (exceeds QR capacity) and lacks mutual device authentication or server-side redaction.
- **Matrix E2E alone (no `K_transfer`)**: Relies solely on Matrix room encryption; any compromised Matrix session in the room could attempt to read historical events.
- **YubiKey-mandatory transfer**: Breaks software-only and mobile-without-NFC workflows, violating the requirement that `p43` works without hardware tokens.
- **Manual file copy (`rsync`/`scp`)**: Error-prone, bypasses device trust and local re-sealing, and does not work on iOS/Android.

## Consequences

- **Positive**:
  - Works seamlessly without a YubiKey while supporting YubiKey hardware-binding as a drop-in extra layer.
  - Uses standard cryptographic primitives (`PKCS#8`, `AES-256-KWP`, `COSE`, `HKDF`, `X25519`, `OpenPGP`) already present in `Cargo.lock`.
  - Forward-secret, one-time decryptable bus artifacts with automatic Matrix cleanup.
- **Trade-offs**:
  - Requires a 2-round-trip handshake (`Offer` → `Ready` → `Package` → `Ack`) so Device B can contribute its ephemeral `B_eph_pk` before encryption.
  - Large multi-key bundles may require chunking if they exceed Matrix's ~64 KB event size limit.

## Phased Rollout

1. **Phase 1 (Done)**: Device-Add CSR flow in the UI (`bus_register_device`).
2. **Phase 2**: Core bus transfer (`BusTransferOffer` / `Ready` / `Package` / `Ack`) with selectable Authority + Keys, `PKCS#8` + OpenPGP payload encoding, `K_transfer` (QR/Clipboard) + `B_eph` + `AES-256-KWP` + Matrix redaction.
3. **Phase 3**: Optional YubiKey / external asymmetric key wrapping toggle in the transfer dialog.
