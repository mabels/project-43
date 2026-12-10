#!/usr/bin/env bash
# Sign the p43 .app with the macOS virtual-FIDO-HID entitlement and profile.
#
# IOHIDUserDeviceCreateWithProperties requires the *managed* entitlement
# `com.apple.developer.hid.virtual.device`. AMFI only accepts it when:
#   * the signing certificate is listed in the provisioning profile,
#   * the profile is embedded at Contents/embedded.provisionprofile,
#   * the binary carries the profile's entitlements (application-identifier,
#     team-identifier, keychain-access-groups, hid.virtual.device).
#
# This script derives the entitlements from the profile and auto-selects a
# signing identity that is present both in your keychain and in the profile,
# which is what avoids the "No matching profile found" SIGKILL.
#
# Usage:
#   P43_PROVISION_PROFILE=~/Downloads/P43-MacOS-Provisioning.provisionprofile \
#     scripts/sign-fido-agent.sh ui/build/macos/Build/Products/Release/p43.app
#
# Optional:
#   P43_SIGN_IDENTITY=<40-char hash | common name>   force a specific identity
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-}"
PROFILE="${P43_PROVISION_PROFILE:-}"

if [[ -z "$TARGET" ]]; then
    echo "usage: P43_PROVISION_PROFILE=<profile> $0 path/to/p43.app" >&2
    exit 1
fi
if [[ "$TARGET" != *.app ]]; then
    echo "error: sign the .app bundle, not a bare binary (restricted entitlements" \
         "need an embedded provisioning profile)." >&2
    exit 1
fi
if [[ ! -d "$TARGET" ]]; then
    echo "error: $TARGET not found (build the macOS app first)" >&2
    exit 1
fi
if [[ -z "$PROFILE" || ! -f "$PROFILE" ]]; then
    echo "error: set P43_PROVISION_PROFILE to the macOS provisioning profile that" \
         "contains com.apple.developer.hid.virtual.device" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

security cms -D -i "$PROFILE" > "$TMP/profile.plist" 2>/dev/null || {
    echo "error: could not decode provisioning profile $PROFILE" >&2
    exit 1
}

# Validate the HID entitlement and write the profile's entitlements verbatim.
if ! python3 - "$TMP/profile.plist" "$TMP/entitlements.plist" <<'PY'
import sys, plistlib
with open(sys.argv[1], "rb") as f:
    prof = plistlib.load(f)
ent = prof.get("Entitlements", {})
if ent.get("com.apple.developer.hid.virtual.device") is not True:
    sys.exit(3)
# Hardened-runtime exemptions the Flutter/Dart VM needs (JIT etc.). These are
# not restricted entitlements, so they don't need to be in the profile.
ent["com.apple.security.cs.allow-jit"] = True
ent["com.apple.security.cs.allow-unsigned-executable-memory"] = True
ent["com.apple.security.cs.disable-library-validation"] = True
with open(sys.argv[2], "wb") as f:
    plistlib.dump(ent, f)
PY
then
    echo "error: profile does not grant com.apple.developer.hid.virtual.device." >&2
    echo "       Apple has not enabled it for this App ID yet." >&2
    exit 1
fi

# SHA-1 hashes of the certificates the profile was issued for.
python3 - "$TMP/profile.plist" > "$TMP/profile_certs.txt" <<'PY'
import sys, plistlib, hashlib
with open(sys.argv[1], "rb") as f:
    prof = plistlib.load(f)
for cert in prof.get("DeveloperCertificates", []):
    print(hashlib.sha1(cert).hexdigest().upper())
PY

# SHA-1 hashes available in the keychain.
security find-identity -v -p codesigning 2>/dev/null \
    | awk '{print $2}' | grep -E '^[0-9A-Fa-f]{40}$' > "$TMP/keychain.txt" || true

pick_identity() {
    if [[ -n "${P43_SIGN_IDENTITY:-}" ]]; then
        local want="${P43_SIGN_IDENTITY}"
        if [[ "$want" =~ ^[0-9A-Fa-f]{40}$ ]]; then
            echo "${want^^}"
        else
            security find-identity -v -p codesigning \
                | grep -F "\"$want\"" | awk '{print $2}' | head -n1
        fi
    else
        # First profile cert that also exists in the keychain.
        grep -iFf "$TMP/keychain.txt" "$TMP/profile_certs.txt" | head -n1 || true
    fi
}

IDENTITY="$(pick_identity)"
if [[ -z "$IDENTITY" ]]; then
    echo "error: no usable signing identity (must be in BOTH the keychain and the profile)." >&2
    echo "profile certs:" >&2; cat "$TMP/profile_certs.txt" >&2
    echo "set P43_SIGN_IDENTITY to one of the above (40-char SHA-1)." >&2
    exit 1
fi
if ! grep -qi "^${IDENTITY}$" "$TMP/profile_certs.txt"; then
    echo "error: identity $IDENTITY is not in the profile's DeveloperCertificates." >&2
    echo "use one of:" >&2; cat "$TMP/profile_certs.txt" >&2
    exit 1
fi

echo "profile : $(plutil -extract Name raw -o - "$TMP/profile.plist")"
echo "identity: $IDENTITY"
echo "target  : $TARGET"

# Embed the profile so AMFI can match it.
cp "$PROFILE" "$TARGET/Contents/embedded.provisionprofile"

# Sign nested frameworks/dylibs WITHOUT the restricted entitlement.
if [[ -d "$TARGET/Contents/Frameworks" ]]; then
    while IFS= read -r -d '' nested; do
        codesign --force --options runtime --timestamp --sign "$IDENTITY" "$nested"
    done < <(find "$TARGET/Contents/Frameworks" -maxdepth 1 \
        \( -name '*.framework' -o -name '*.dylib' \) -print0 2>/dev/null)
fi

# Sign the app with the profile's entitlements.
codesign --force --options runtime --timestamp \
    --entitlements "$TMP/entitlements.plist" --sign "$IDENTITY" "$TARGET"

codesign --verify --deep --strict "$TARGET"
echo "signed OK"
echo "run: $TARGET/Contents/MacOS/p43 fido-agent --transport hid"
