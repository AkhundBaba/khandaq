#!/usr/bin/env bash
# Builds Al-Khandaq for macOS into dist/:
#
#   Al-Khandaq.app            the Tauri desktop app (menu-bar icon, window, alerts)
#   Al-Khandaq-<ver>.pkg      installer: the app, the agent (launchd daemon), the
#                             CLI and the login item (see packaging/macos/)
#
# Run on macOS with Xcode command line tools.
#
# Public macOS builds require the release approval described in docs/macos-parity.md.
# Detailed live validation records are retained internally.
# Release builds refuse to run until D5 is
# taken: set KHANDAQ_MACOS_D5=approved only once it is, so no macOS package
# reaches the public release artefacts before then.
#
#   packaging/build-macos.sh [--debug] [--universal] [--skip-build] [--agent-only]
#                           [--prepare-signing | --signing-kit PATH]
#
#   --debug       debug build, for testing on this Mac. Debug builds trust the
#                 development licence key, so no release key is needed.
#   --universal   Apple Silicon and Intel in one binary (needs `rustup target add
#                 aarch64-apple-darwin x86_64-apple-darwin`). Always on for
#                 release builds; debug builds are this Mac's architecture only.
#   --skip-build  reuse the binaries from the last build.
#   --binaries-only  build universal unsigned binary inputs for the signing
#                 Mac, then stop before assembling or signing any app/package.
#   --agent-only  Al-Khandaq-Agent-<ver>.pkg (package id org.alkhandaq.agent.pkg):
#                 the agent, scan worker and CLI without the desktop app or its
#                 login item, for managed fleets (like the MSI's ADDLOCAL=Agent
#                 and build-linux.sh --no-app).
#   --prepare-signing  stage signed payloads and their integrity manifest for
#                 offline Ed25519 signing, then stop before making the package.
#   --signing-kit PATH resume packaging that kit after its manifest is signed.
#
# The bundle is assembled by hand (like the Linux .debs) rather than with
# `cargo tauri build`: bundling is off in tauri.conf.json and the other
# platforms' scripts stage their files the same way. It is signed ad hoc
# by default. Set KHANDAQ_MACOS_APP_IDENTITY, KHANDAQ_MACOS_INSTALLER_IDENTITY
# and KHANDAQ_MACOS_NOTARY_PROFILE for Developer ID signing and notarization.
# Public release builds require all three. See docs/macos.md.
#
# Installed layout: /Applications/Al-Khandaq.app; the agent in
# /usr/local/libexec/al-khandaq (root's alone: /usr/local/bin can belong to a
# user where Homebrew owns it, and a root daemon must not run a file a user
# can replace); the CLI and a khandaq-agent link in /usr/local/bin;
# /Library/LaunchAgents/org.alkhandaq.app.plist; uninstall.sh next to the agent.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${OUT:-$ROOT/dist}
TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}
KIT=$ROOT/design/logo/kit
MAC=$ROOT/packaging/macos
APP_NAME=Al-Khandaq
PKG_ID=org.alkhandaq.pkg
# Matches "identifier" in crates/khandaq-app/tauri.conf.json.
BUNDLE_ID=org.alkhandaq.app

PROFILE=release
UNIVERSAL=0
SKIP_BUILD=0
AGENT_ONLY=0
PREPARE_SIGNING=0
BINARIES_ONLY=0
SIGNING_KIT=
while [ "$#" -gt 0 ]; do
    case $1 in
        --debug) PROFILE=debug ;;
        --universal) UNIVERSAL=1 ;;
        --skip-build) SKIP_BUILD=1 ;;
        --binaries-only) BINARIES_ONLY=1 ;;
        --agent-only) AGENT_ONLY=1 ;;
        --prepare-signing) PREPARE_SIGNING=1 ;;
        --signing-kit) SIGNING_KIT=${2:?--signing-kit requires a path}; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done
if [ "$BINARIES_ONLY" = 1 ] && { [ "$PREPARE_SIGNING" = 1 ] || [ -n "$SIGNING_KIT" ]; }; then
    echo "--binaries-only cannot be combined with a signing-kit operation" >&2
    exit 2
fi
if [ "$BINARIES_ONLY" = 1 ] && [ "$PROFILE" != release ]; then
    echo "--binaries-only prepares release-profile universal inputs" >&2
    exit 2
fi
if [ "$PREPARE_SIGNING" = 1 ] && [ -n "$SIGNING_KIT" ]; then
    echo "choose --prepare-signing or --signing-kit" >&2
    exit 2
fi

step() { printf '\n==> %s\n' "$*"; }
export PATH=$HOME/.cargo/bin:$PATH
cd "$ROOT"

[ "$(uname -s)" = Darwin ] || { echo "run this on macOS" >&2; exit 1; }
VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1)
[ "$PROFILE" = release ] && UNIVERSAL=1
# macOS 11 is the first with Apple Silicon, so the lowest both halves can share.
MIN_MACOS=11.0
export MACOSX_DEPLOYMENT_TARGET=$MIN_MACOS
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)
BINARIES=(khandaq-agent khandaq-scan-worker khandaq khandaq-app)
if [ "$AGENT_ONLY" = 1 ]; then
    BINARIES=(khandaq-agent khandaq-scan-worker khandaq)
    PKG_ID=org.alkhandaq.agent.pkg
fi

if [ "$BINARIES_ONLY" = 0 ] && [ "${KHANDAQ_RELEASE_BUILD:-0}" = 1 ] && [ "${KHANDAQ_MACOS_D5:-}" != approved ]; then
    echo "Public macOS builds require owner release approval D5" >&2
    echo "(docs/macos-parity.md); set KHANDAQ_MACOS_D5=approved once it is taken" >&2
    exit 1
fi
source "$MAC/signing.sh"
[ "$BINARIES_ONLY" = 1 ] || macos_signing_setup
if [ "$BINARIES_ONLY" = 0 ] && [ "${KHANDAQ_RELEASE_BUILD:-0}" = 1 ]; then
    [ "$PROFILE" = release ] || { echo "public release builds require the release profile" >&2; exit 1; }
    if [ "$PREPARE_SIGNING" = 0 ] && [ -z "$SIGNING_KIT" ] && [ -z "${KHANDAQ_SUMS_KEY:-}" ]; then
        echo "public Mac builds require a signed kit or KHANDAQ_SUMS_KEY; start with --prepare-signing for offline signing" >&2
        exit 1
    fi
fi

if [ "$PROFILE" = release ]; then
    # Release builds trust only the keys in keys/release.pub; without one, no
    # licence would ever work in this app.
    if ! grep -qv '^[[:space:]]*\(#\|$\)' crates/khandaq-licence/keys/release.pub; then
        echo "crates/khandaq-licence/keys/release.pub has no release licence key; make one offline first (docs/licensing.md)" >&2
        echo "for a test build on this Mac, use --debug" >&2
        exit 1
    fi
fi

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
APP=$STAGE/$APP_NAME.app
PKGROOT=$STAGE/root
LIBEXEC=$PKGROOT/usr/local/libexec/al-khandaq
SCRIPTS=$STAGE/scripts

if [ -n "$SIGNING_KIT" ]; then
    VERIFY_KIT=(--version "$VERSION" --profile "$PROFILE")
    [ "$AGENT_ONLY" = 1 ] && VERIFY_KIT+=(--agent-only)
    ARCHS=$(python3 "$MAC/verify-signing-kit.py" "$SIGNING_KIT" "${VERIFY_KIT[@]}")
    cp -R "$SIGNING_KIT/root" "$PKGROOT"
    cp -R "$SIGNING_KIT/scripts" "$SCRIPTS"
    cp "$SIGNING_KIT/metadata.json" "$STAGE/metadata.json"
    cp "$SIGNING_KIT/signing-kit.json" "$SIGNING_KIT/signing-kit.json.sig" "$STAGE/"
    if [ -f "$SIGNING_KIT/app-notarization.json" ]; then
        cp "$SIGNING_KIT/app-notarization.json" "$STAGE/"
    fi
    python3 "$MAC/verify-signing-kit.py" "$STAGE" "${VERIFY_KIT[@]}" >/dev/null
    # The offline signer seals the complete kit and the embedded binary manifest.
    cargo run --release --locked -q -p khandaq-licence --features issue -- \
        verify-file --keys "$ROOT/packaging/keys/release-files.pub" "$STAGE/signing-kit.json"
    cargo run --release --locked -q -p khandaq-licence --features issue -- \
        verify-file --keys "$ROOT/packaging/keys/release-files.pub" "$LIBEXEC/khandaq-binaries.sha256"
    if [ -n "${KHANDAQ_MACOS_APP_IDENTITY:-}" ]; then
        for program in "$LIBEXEC/khandaq-agent" "$LIBEXEC/khandaq-scan-worker" "$PKGROOT/usr/local/bin/khandaq"; do
            macos_verify_code "$program"
        done
        [ "$AGENT_ONLY" = 1 ] || macos_verify_code "$LIBEXEC/khandaq-approve"
    fi
    if [ "$AGENT_ONLY" = 0 ]; then
        cp -R "$PKGROOT/Applications/$APP_NAME.app" "$APP"
        if [ -n "${KHANDAQ_MACOS_APP_IDENTITY:-}" ]; then
            macos_verify_code "$APP"
        fi
    fi
else
if [ "$SKIP_BUILD" = 0 ]; then
    if [ ! -d "${KHANDAQ_LICENSED_FONTS_DIR:-}" ]; then
        echo "warning: KHANDAQ_LICENSED_FONTS_DIR is not set: Pashto and Dari fall back to Noto Naskh Arabic." >&2
    fi
    PACKAGES=(-p khandaq-agent -p khandaq-av -p khandaq-cli -p khandaq-app)
    [ "$AGENT_ONLY" = 1 ] && PACKAGES=(-p khandaq-agent -p khandaq-av -p khandaq-cli)
    PROFILE_FLAG=()
    [ "$PROFILE" = release ] && PROFILE_FLAG=(--release)
    if [ "$UNIVERSAL" = 1 ]; then
        for target in "${TARGETS[@]}"; do
            step "cargo build ($PROFILE, $VERSION, $target)"
            cargo build ${PROFILE_FLAG[@]+"${PROFILE_FLAG[@]}"} --locked --target "$target" --target-dir "$TARGET_DIR" "${PACKAGES[@]}"
        done
    else
        step "cargo build ($PROFILE, $VERSION)"
        cargo build ${PROFILE_FLAG[@]+"${PROFILE_FLAG[@]}"} --locked --target-dir "$TARGET_DIR" "${PACKAGES[@]}"
    fi
fi
if [ "$UNIVERSAL" = 1 ]; then
    step "joining Apple Silicon and Intel binaries"
    BINDIR=$TARGET_DIR/universal/$PROFILE
    mkdir -p "$BINDIR"
    for b in "${BINARIES[@]}"; do
        lipo -create "$TARGET_DIR/${TARGETS[0]}/$PROFILE/$b" "$TARGET_DIR/${TARGETS[1]}/$PROFILE/$b" -output "$BINDIR/$b"
    done
    ARCHS="arm64 + x86_64"
else
    BINDIR=$TARGET_DIR/$PROFILE
    ARCHS=$(uname -m)
fi
for b in "${BINARIES[@]}"; do [ -x "$BINDIR/$b" ] || { echo "missing $BINDIR/$b" >&2; exit 1; }; done
BIN=$BINDIR/khandaq-app

if [ "$BINARIES_ONLY" = 1 ]; then
    step "checking unsigned binary inputs"
    CHECK_BINARIES=()
    for b in "${BINARIES[@]}"; do CHECK_BINARIES+=("$BINDIR/$b"); done
    python3 "$ROOT/packaging/check-release.py" "${CHECK_BINARIES[@]}"
    mkdir -p "$OUT"
    for target in "${TARGETS[@]}"; do
        mkdir -p "$OUT/$target/$PROFILE"
        for b in "${BINARIES[@]}"; do
            install -m 755 "$TARGET_DIR/$target/$PROFILE/$b" "$OUT/$target/$PROFILE/$b"
        done
    done
    for notice in LICENSE.txt SOURCE.txt THIRD-PARTY-NOTICES.txt; do
        install -m 644 "$ROOT/packaging/common/$notice" "$OUT/$notice"
    done
    python3 - "$OUT" "$VERSION" "$(git rev-parse HEAD)" "$PROFILE" <<'PY'
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
files = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in sorted(out.rglob("*")) if p.is_file() and p.name != "BUILDINFO.json"}
(out / "BUILDINFO.json").write_text(json.dumps({"version": sys.argv[2], "commit": sys.argv[3],
    "profile": sys.argv[4], "signed": False, "files": files}, indent=2) + "\n")
PY
    echo "Unsigned universal binary inputs: $OUT (no installer was produced)"
    exit 0
fi

if [ "$AGENT_ONLY" = 0 ]; then
step "app icon"
ICONSET=$STAGE/AppIcon.iconset
mkdir -p "$ICONSET"
SRC=$KIT/png/al-khandaq-app-icon-512.png
for size in 16 32 128 256 512; do
    sips -z $size $size "$SRC" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    [ $double -le 512 ] && sips -z $double $double "$SRC" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$STAGE/AppIcon.icns"

step "assembling $APP_NAME.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 755 "$BIN" "$APP/Contents/MacOS/khandaq-app"
install -m 644 "$STAGE/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
install -m 644 "$ROOT/packaging/common/THIRD-PARTY-NOTICES.txt" "$APP/Contents/Resources/THIRD-PARTY-NOTICES.txt"
install -m 644 "$ROOT/packaging/common/LICENSE.txt" "$APP/Contents/Resources/LICENSE.txt"
install -m 644 "$ROOT/packaging/common/SOURCE.txt" "$APP/Contents/Resources/SOURCE.txt"
cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>$APP_NAME</string>
	<key>CFBundleExecutable</key>
	<string>khandaq-app</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>$BUNDLE_ID</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>$APP_NAME</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$VERSION</string>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.utilities</string>
	<key>LSMinimumSystemVersion</key>
	<string>$MIN_MACOS</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSHumanReadableCopyright</key>
	<string>Copyright © 2026 Akhund Baba. All rights reserved.</string>
</dict>
</plist>
EOF
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# Clear inherited metadata before signing and stapling the bundle.
xattr -cr "$APP"
step "signing the app"
if [ -n "${KHANDAQ_MACOS_APP_IDENTITY:-}" ]; then
    macos_sign_code "$APP"
else
    codesign --force --sign - --timestamp=none "$APP"
    codesign --verify --strict "$APP"
fi
if [ -n "${KHANDAQ_MACOS_NOTARY_PROFILE:-}" ]; then
    step "notarizing the app"
    ditto -c -k --keepParent "$APP" "$STAGE/app.zip"
    macos_notarize "$STAGE/app.zip" "$STAGE/app-notarization.json"
    macos_staple "$APP"
fi
fi

step "staging the installer"
mkdir -p "$LIBEXEC" "$PKGROOT/usr/local/bin"
if [ "$AGENT_ONLY" = 0 ]; then
    mkdir -p "$PKGROOT/Applications" "$PKGROOT/Library/LaunchAgents"
    cp -R "$APP" "$PKGROOT/Applications/"
fi
install -m 755 "$BINDIR/khandaq-agent" "$LIBEXEC/khandaq-agent"
# The sandboxed antivirus parser (crates/khandaq-av/src/worker); without it the
# agent parses files itself, as root.
install -m 755 "$BINDIR/khandaq-scan-worker" "$LIBEXEC/khandaq-scan-worker"
# The approval helper runs as root, so it cannot be the copy in /Applications,
# which the admin group can replace (see crates/khandaq-app/src/elevate.rs).
[ "$AGENT_ONLY" = 0 ] && install -m 755 "$BINDIR/khandaq-app" "$LIBEXEC/khandaq-approve"
install -m 755 "$MAC/uninstall.sh" "$LIBEXEC/uninstall.sh"
install -m 644 "$ROOT/packaging/common/agent.toml" "$LIBEXEC/agent.toml.default"
for notice in LICENSE.txt SOURCE.txt THIRD-PARTY-NOTICES.txt; do
    install -m 644 "$ROOT/packaging/common/$notice" "$LIBEXEC/$notice"
done
install -m 755 "$BINDIR/khandaq" "$PKGROOT/usr/local/bin/khandaq"
ln -s ../libexec/al-khandaq/khandaq-agent "$PKGROOT/usr/local/bin/khandaq-agent"
[ "$AGENT_ONLY" = 0 ] && install -m 644 "$MAC/org.alkhandaq.app.plist" "$PKGROOT/Library/LaunchAgents/org.alkhandaq.app.plist"
if [ -n "${KHANDAQ_MACOS_APP_IDENTITY:-}" ]; then
    step "signing the agent, scanner and command-line tools"
    for program in "$LIBEXEC/khandaq-agent" "$LIBEXEC/khandaq-scan-worker" "$PKGROOT/usr/local/bin/khandaq"; do
        macos_sign_code "$program" "$MAC/scanner-entitlements.plist"
    done
    [ "$AGENT_ONLY" = 0 ] && macos_sign_code "$LIBEXEC/khandaq-approve"
fi
# The hashes the agent checks its programs against at start
# (agent.self.integrity, crates/khandaq-agent/src/selfcheck.rs), signed with
# the release key when KHANDAQ_SUMS_KEY names it, as on Linux and Windows.
(for f in "$LIBEXEC"/khandaq-agent "$LIBEXEC"/khandaq-scan-worker "$PKGROOT/usr/local/bin/khandaq"; do
    printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "$(basename "$f")"
done
[ "$AGENT_ONLY" = 0 ] && printf '%s  %s\n' "$(shasum -a 256 "$LIBEXEC/khandaq-approve" | cut -d' ' -f1)" khandaq-approve
true) >"$LIBEXEC/khandaq-binaries.sha256"
chmod 644 "$LIBEXEC/khandaq-binaries.sha256"
if [ -n "${KHANDAQ_SUMS_KEY:-}" ]; then
    cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key "$KHANDAQ_SUMS_KEY" "$LIBEXEC/khandaq-binaries.sha256"
    chmod 644 "$LIBEXEC/khandaq-binaries.sha256.sig"
fi
mkdir -p "$SCRIPTS"
install -m 755 "$MAC/scripts/preinstall" "$MAC/scripts/postinstall" "$SCRIPTS/"
fi

# Package permissions come from the staged Unix modes. Transported ACLs must
# not grant additional write access to the installed root programs.
chmod -RN "$PKGROOT" "$SCRIPTS"

if [ "$PREPARE_SIGNING" = 1 ]; then
    KIT_NAME=$APP_NAME-$VERSION-signing-kit
    [ "$AGENT_ONLY" = 1 ] && KIT_NAME=$APP_NAME-Agent-$VERSION-signing-kit
    mkdir -p "$OUT"
    mkdir "$OUT/$KIT_NAME"
    mv "$PKGROOT" "$OUT/$KIT_NAME/root"
    mv "$SCRIPTS" "$OUT/$KIT_NAME/scripts"
    if [ -f "$STAGE/app-notarization.json" ]; then
        cp "$STAGE/app-notarization.json" "$OUT/$KIT_NAME/"
    fi
    python3 - "$OUT/$KIT_NAME/metadata.json" "$VERSION" "$PROFILE" "$AGENT_ONLY" "$ARCHS" <<'PY'
import json
from pathlib import Path
import sys
Path(sys.argv[1]).write_text(json.dumps({
    "version": sys.argv[2], "profile": sys.argv[3],
    "agent_only": sys.argv[4] == "1", "archs": sys.argv[5],
}, indent=2) + "\n")
PY
    KIT_VERIFY=(--version "$VERSION" --profile "$PROFILE" --write-inventory)
    [ "$AGENT_ONLY" = 1 ] && KIT_VERIFY+=(--agent-only)
    python3 "$MAC/verify-signing-kit.py" "$OUT/$KIT_NAME" "${KIT_VERIFY[@]}" >/dev/null
    step "prepared $OUT/$KIT_NAME; sign signing-kit.json and root/usr/local/libexec/al-khandaq/khandaq-binaries.sha256 offline, then resume with --signing-kit"
    exit 0
fi

# Drop extended attributes such as quarantine; code signatures live in the
# files themselves, so this is safe. macOS's protected com.apple.provenance
# cannot be cleared: pkgbuild stores it as ._ entries, which Installer turns
# back into attributes, not files.
xattr -cr "$LIBEXEC" "$PKGROOT/usr/local/bin" "$SCRIPTS"
[ "$AGENT_ONLY" = 0 ] && codesign --verify --strict "$PKGROOT/Applications/$APP_NAME.app"
if [ "$AGENT_ONLY" = 0 ] && [ -n "${KHANDAQ_MACOS_NOTARY_PROFILE:-}" ]; then
    xcrun stapler validate "$PKGROOT/Applications/$APP_NAME.app"
fi

# Installer would otherwise "relocate" the app to wherever a copy with the same
# bundle id already is; the login item and uninstaller expect /Applications.
COMPONENTS=$STAGE/components.plist
pkgbuild --analyze --root "$PKGROOT" "$COMPONENTS" >/dev/null
[ "$AGENT_ONLY" = 0 ] && plutil -replace 0.BundleIsRelocatable -bool false "$COMPONENTS"

PKG_NAME=$APP_NAME-$VERSION.pkg
[ "$AGENT_ONLY" = 1 ] && PKG_NAME=$APP_NAME-Agent-$VERSION.pkg
PKG=$STAGE/$PKG_NAME
COMPONENT_DIR=$STAGE/component
mkdir -p "$COMPONENT_DIR"
# Files are owned by root:wheel once installed (pkgbuild's recommended ownership).
pkgbuild --root "$PKGROOT" --component-plist "$COMPONENTS" --scripts "$SCRIPTS" \
    --identifier "$PKG_ID" --version "$VERSION" --install-location / "$COMPONENT_DIR/$PKG_NAME" >/dev/null
# A product archive around it, for the welcome page. The
# component, its id and its receipt are unchanged (self-update and the
# uninstaller look for those).
if [ "$ARCHS" = "arm64 + x86_64" ]; then HOST_ARCHS=arm64,x86_64; else HOST_ARCHS=$ARCHS; fi
TITLE="$APP_NAME $VERSION"
[ "$AGENT_ONLY" = 1 ] && TITLE="$APP_NAME Agent $VERSION"
sed -e "s|@TITLE@|$TITLE|" -e "s|@PKG_ID@|$PKG_ID|g" -e "s|@VERSION@|$VERSION|" \
    -e "s|@COMPONENT@|$PKG_NAME|" -e "s|@MIN_MACOS@|$MIN_MACOS|" -e "s|@HOST_ARCHS@|$HOST_ARCHS|" \
    "$MAC/distribution.xml.in" >"$STAGE/distribution.xml"
PRODUCT_SIGN=()
if [ -n "${KHANDAQ_MACOS_INSTALLER_IDENTITY:-}" ]; then
    PRODUCT_SIGN=(--sign "$KHANDAQ_MACOS_INSTALLER_IDENTITY" --timestamp)
fi
productbuild ${PRODUCT_SIGN[@]+"${PRODUCT_SIGN[@]}"} --distribution "$STAGE/distribution.xml" --resources "$MAC/resources" \
    --package-path "$COMPONENT_DIR" "$PKG" >/dev/null
if [ -n "${KHANDAQ_MACOS_INSTALLER_IDENTITY:-}" ]; then
    pkgutil --check-signature "$PKG" >"$STAGE/package-signature.txt"
    grep -q 'Developer ID Installer:' "$STAGE/package-signature.txt" || { echo "Developer ID Installer signature missing" >&2; exit 1; }
fi
if [ -n "${KHANDAQ_MACOS_NOTARY_PROFILE:-}" ]; then
    step "notarizing the installer"
    macos_notarize "$PKG" "$STAGE/package-notarization.json"
    macos_staple "$PKG"
fi

mkdir -p "$OUT"
rm -rf "${OUT:?}/$PKG_NAME"
if [ "$AGENT_ONLY" = 0 ]; then
    rm -rf "${OUT:?}/$APP_NAME.app"
    mv "$APP" "$OUT/"
fi
mv "$PKG" "$OUT/"
SUMS=SHA256SUMS-macos.txt
[ "$AGENT_ONLY" = 1 ] && SUMS=SHA256SUMS-macos-agent.txt
(cd "$OUT" && shasum -a 256 "$PKG_NAME") >"$OUT/$SUMS"
rm -f "$OUT/$SUMS.sig"
if [ -n "${KHANDAQ_SUMS_KEY:-}" ]; then
    cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key "$KHANDAQ_SUMS_KEY" "$OUT/$SUMS"
fi
for record in app-notarization.json package-notarization.json; do
    if [ -f "$STAGE/$record" ]; then
        cp "$STAGE/$record" "$OUT/$PKG_NAME.$record"
    else
        rm -f "$OUT/$PKG_NAME.$record"
    fi
done
step "done: $OUT/$PKG_NAME ($PROFILE, $VERSION, $ARCHS, macOS $MIN_MACOS+)"
