#!/usr/bin/env bash
# Builds the Al-Khandaq Linux packages into dist/:
#
#   khandaq_<ver>-1_amd64.deb          agent (systemd), CLI, tray notifier: servers and desktops
#   khandaq-desktop_<ver>-1_amd64.deb  the Tauri desktop app (needs WebKitGTK; desktops only)
#   khandaq-<ver>-1.x86_64.rpm         (and khandaq-desktop-...rpm) if cargo-generate-rpm is installed
#   *.cdx.json                         CycloneDX SBOMs if cargo-cyclonedx is installed
#   SHA256SUMS-linux.txt, install.sh
#
# Run on Ubuntu 22.04 or later (WSL is fine). The oldest Ubuntu you build on
# sets the minimum glibc of the packages: build on 22.04 for packages that
# install on 22.04, 24.04 and 26.04.
#
#   packaging/build-linux.sh [--skip-build] [--no-app] [--no-rpm] [--binaries-only] [--bin-dir DIR]
#
#   --no-rpm          .deb only, even when cargo-generate-rpm is installed
#
# Release pipeline (docs/release-runbook.md):
#   --binaries-only   stage 1: build and check the binaries, copy them to
#                     $OUT/bin with khandaq-binaries.sha256, and stop
#   --bin-dir DIR     stage 2: package the binaries in DIR (implies --skip-build).
#                     When DIR holds khandaq-binaries.sha256.sig (signed offline),
#                     the manifest must match the binaries and the signature ships.
#
# Build dependencies:
#   rustup (repo toolchain), gcc, pkg-config, dpkg-dev
#   khandaq-desktop only: sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
#   optional: sudo apt install lintian
#             cargo install --locked cargo-generate-rpm cargo-cyclonedx
#
# The .debs are assembled with dpkg-deb from a staged tree rather than with
# cargo-deb: cargo-deb only reads [package.metadata.deb] from a crate's own
# Cargo.toml, and two packages built from four crates (one of them the app
# crate other work is changing) fit a staged tree better.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PKG=$ROOT/packaging
OUT=${OUT:-$ROOT/dist}
# Build on the Linux filesystem: much faster than /mnt/c under WSL.
TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/khandaq-target}
MAINTAINER=${KHANDAQ_MAINTAINER:-"Akhund Baba <info@akhundbaba.af>"}
HOMEPAGE=https://www.al-khandaq.com
POLICY_SRC=$ROOT/crates/khandaq-app/packaging/linux/af.akhundbaba.khandaq.policy
KIT=$ROOT/design/logo/kit

SKIP_BUILD=0
WITH_APP=auto
BINARIES_ONLY=0
WITH_RPM=1
BIN_DIR=
while [ $# -gt 0 ]; do
    arg=$1
    shift
    case $arg in
        --skip-build) SKIP_BUILD=1 ;;
        --binaries-only) BINARIES_ONLY=1 ;;
        --bin-dir)
            BIN_DIR=$(cd "${1:?--bin-dir needs a folder}" && pwd)
            SKIP_BUILD=1
            shift
            ;;
        --no-app) WITH_APP=0 ;;
        --app) WITH_APP=1 ;;
        --no-rpm) WITH_RPM=0 ;;
        *) echo "unknown option $arg" >&2; exit 2 ;;
    esac
done

step() { printf '\n==> %s\n' "$*"; }
export PATH=$HOME/.cargo/bin:$PATH
cd "$ROOT"

# tr: a Windows checkout has CRLF line ends.
VERSION=$(tr -d '\r' <Cargo.toml | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -n1)
DEB_VERSION="${VERSION//-/\~}-1"
ARCH=$(dpkg --print-architecture)
# Reproducibility: every timestamp comes from the last commit. Under WSL the
# worktree's .git may point at a Windows path; pass SOURCE_DATE_EPOCH in then.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || stat -c %Y Cargo.lock)
fi
export SOURCE_DATE_EPOCH
export TZ=UTC LC_ALL=C.UTF-8
umask 022
# No build paths in the binaries. Encoded flags because paths may contain spaces.
CARGO_HOME_DIR=${CARGO_HOME:-$HOME/.cargo}
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$ROOT=/build"$'\x1f'"--remap-path-prefix=$CARGO_HOME_DIR=/cargo"
unset RUSTFLAGS

if [ "$WITH_APP" = auto ]; then
    if pkg-config --exists webkit2gtk-4.1 2>/dev/null; then WITH_APP=1; else
        WITH_APP=0
        echo "warning: WebKitGTK 4.1 development files not found; building without khandaq-desktop." >&2
        echo "         Install them with: sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev" >&2
    fi
fi
# Release builds trust only the keys in keys/release.pub (the development key is
# for debug builds). Without one, no licence would ever work in these packages.
if ! tr -d '\r' <crates/khandaq-licence/keys/release.pub | grep -qv '^[[:space:]]*\(#\|$\)'; then
    echo "crates/khandaq-licence/keys/release.pub has no release licence key; make one offline first (docs/licensing.md)" >&2
    exit 1
fi

PACKAGES=(-p khandaq-agent -p khandaq-av -p khandaq-cli -p khandaq-tray)
[ "$WITH_APP" = 1 ] && PACKAGES+=(-p khandaq-app)

if [ "$SKIP_BUILD" = 0 ]; then
    # Akhund Baba's licence allows shipping Bahij TheSansArabic in the packages.
    # The files stay out of git; build.rs embeds them from this folder.
    if [ ! -d "${KHANDAQ_LICENSED_FONTS_DIR:-}" ]; then
        echo "warning: KHANDAQ_LICENSED_FONTS_DIR is not set: Pashto and Dari fall back to Noto Sans Arabic." >&2
        echo "         Point it at the Bahij web fonts folder for a release build." >&2
    fi
    step "cargo build --release ($VERSION)"
    cargo build --release --locked --target-dir "$TARGET_DIR" "${PACKAGES[@]}"
fi
BIN=$TARGET_DIR/release
[ -z "$BIN_DIR" ] || BIN=$BIN_DIR
for b in khandaq-agent khandaq-scan-worker khandaq khandaq-tray; do [ -x "$BIN/$b" ] || { echo "missing $BIN/$b" >&2; exit 1; }; done
[ "$WITH_APP" = 0 ] || [ -x "$BIN/khandaq-app" ] || { echo "missing $BIN/khandaq-app" >&2; exit 1; }

step "release check (no development licence key)"
RELEASE_BINS=("$BIN/khandaq-agent" "$BIN/khandaq-scan-worker" "$BIN/khandaq" "$BIN/khandaq-tray")
[ "$WITH_APP" = 1 ] && RELEASE_BINS+=("$BIN/khandaq-app")
python3 "$PKG/check-release.py" "${RELEASE_BINS[@]}"

# Rust's std links some newer glibc functions (pidfd_spawnp, pidfd_getpid)
# weakly and falls back without them. Built against glibc 2.39 or later, the
# binaries still name GLIBC_2.39, and on older systems the loader then prints
# "weak version `GLIBC_2.39' not found" on every run. So the newest version
# named at all must not be above the one the packages depend on, and a release
# must run on the oldest supported Ubuntu (22.04, glibc 2.35): build it there
# (packaging/linux/jammy-chroot.sh).
step "glibc versions"
glibc_newest() { # $1 = all | strong, then binaries
    local mode=$1
    shift
    objdump -T "$@" | { if [ "$mode" = strong ]; then grep -v '^[0-9a-f]* *w '; else cat; fi; } |
        grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n1
}
version_gt() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$1" ]; }
GLIBC_ALL=$(glibc_newest all "${RELEASE_BINS[@]}")
GLIBC_STRONG=$(glibc_newest strong "${RELEASE_BINS[@]}")
GLIBC_MAX=${KHANDAQ_GLIBC_MAX:-2.35}
echo "newest glibc version named: $GLIBC_ALL (required: $GLIBC_STRONG, release limit: $GLIBC_MAX)"
glibc_problem=
version_gt "$GLIBC_ALL" "$GLIBC_STRONG" &&
    glibc_problem="the binaries name GLIBC_$GLIBC_ALL weakly but depend only on $GLIBC_STRONG: older systems print a loader warning on every run"
version_gt "$GLIBC_ALL" "$GLIBC_MAX" &&
    glibc_problem="the binaries name GLIBC_$GLIBC_ALL, above $GLIBC_MAX: they would not run cleanly on Ubuntu 22.04"
if [ -n "$glibc_problem" ]; then
    if [ "${KHANDAQ_RELEASE_BUILD:-0}" = 1 ]; then
        echo "error: $glibc_problem. Build on Ubuntu 22.04: sudo bash packaging/linux/jammy-chroot.sh run -- <command>" >&2
        exit 1
    fi
    echo "warning: $glibc_problem (fine for a development build, refused for a release)" >&2
fi

if [ "$BINARIES_ONLY" = 1 ]; then
    step "binaries -> $OUT/bin"
    mkdir -p "$OUT/bin"
    for b in "${RELEASE_BINS[@]}"; do install -m755 "$b" "$OUT/bin/"; done
    # The manifest the agent checks its programs against (agent.self.integrity),
    # in the order and format of the packaged one below; signed offline.
    (cd "$OUT/bin" && for f in khandaq-agent khandaq khandaq-tray khandaq-scan-worker; do
        printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
    done) >"$OUT/bin/khandaq-binaries.sha256"
    cat "$OUT/bin/khandaq-binaries.sha256"
    exit 0
fi

# Newest glibc symbol version the binaries need = the libc6 we depend on.
# Weak references (flag "w") are skipped: Rust's std links newer functions
# such as pidfd_spawnp weakly and falls back when glibc lacks them.
glibc_min() {
    objdump -T "$@" | grep -v '^[0-9a-f]* *w ' | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n1
}

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT"

# DEP-5 copyright and a Debian changelog, both required by policy.
write_docs() { # $1 = staged root, $2 = package name
    local doc=$1/usr/share/doc/$2
    install -d "$doc"
    cat >"$doc/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Al-Khandaq
Upstream-Contact: $MAINTAINER
Source: $HOMEPAGE

Files: *
Copyright: 2026 Akhund Baba (آخند بابا), Kabul, Afghanistan
License: GPL-3.0-only
 Licensed under GNU GPL version 3 only. The full licence
 follows. Third-party components keep their own licences; they are listed on
 the About screen of the app and in the CycloneDX SBOM published with this
 package.
EOF
    # The licence text itself: the repo's root LICENSE, as a DEP-5 body.
    tr -d '\r' <"$ROOT/LICENSE" | sed -e 's/^$/./' -e 's/^/ /' >>"$doc/copyright"
    # The open-source components and their licence texts (cargo-about, see about.toml).
    install -m 644 "$ROOT/packaging/common/THIRD-PARTY-NOTICES.txt" "$doc/THIRD-PARTY-NOTICES"
    install -m 644 "$ROOT/packaging/common/SOURCE.txt" "$doc/SOURCE.txt"
    printf '%s (%s) unstable; urgency=medium\n\n  * Release %s.\n\n -- %s  %s\n' \
        "$2" "$DEB_VERSION" "$VERSION" "$MAINTAINER" "$(date -R -d "@$SOURCE_DATE_EPOCH")" |
        gzip -9n >"$doc/changelog.Debian.gz"
}

# Control file, md5sums, fixed mtimes, then dpkg-deb; appends to DEBS. $1 = staged root, $2 = package.
DEBS=()
build_deb() {
    local root=$1 name=$2 deb="$OUT/${2}_${DEB_VERSION}_${ARCH}.deb"
    local size
    size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
    sed -i "s/^Installed-Size:.*/Installed-Size: $size/" "$root/DEBIAN/control"
    (cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 md5sum >DEBIAN/md5sums)
    find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
    DEBS+=("$deb")
}

# --- khandaq ----------------------------------------------------------------
step "staging khandaq"
R=$STAGE/khandaq
install -Dm755 "$BIN/khandaq-agent" "$R/usr/bin/khandaq-agent"
install -Dm755 "$BIN/khandaq" "$R/usr/bin/khandaq"
install -Dm755 "$BIN/khandaq-tray" "$R/usr/bin/khandaq-tray"
# The sandboxed file parser (khandaq_av::worker) and the hashes the agent
# checks its programs against at start (agent.self.integrity).
install -Dm755 "$BIN/khandaq-scan-worker" "$R/usr/lib/khandaq/khandaq-scan-worker"
(cd "$R" && for f in usr/bin/khandaq-agent usr/bin/khandaq usr/bin/khandaq-tray usr/lib/khandaq/khandaq-scan-worker; do
    printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")"
done) >"$R/usr/lib/khandaq/khandaq-binaries.sha256"
chmod 644 "$R/usr/lib/khandaq/khandaq-binaries.sha256"
if [ -n "$BIN_DIR" ] && [ -f "$BIN_DIR/khandaq-binaries.sha256.sig" ]; then
    # Signed offline (build-signed-release.ps1 -Stage binaries): same binaries, same manifest.
    if ! tr -d '\r' <"$BIN_DIR/khandaq-binaries.sha256" | cmp -s - "$R/usr/lib/khandaq/khandaq-binaries.sha256"; then
        echo "$BIN_DIR/khandaq-binaries.sha256 does not match the binaries being packaged" >&2
        exit 1
    fi
    install -m644 "$BIN_DIR/khandaq-binaries.sha256.sig" "$R/usr/lib/khandaq/khandaq-binaries.sha256.sig"
elif [ -n "${KHANDAQ_SUMS_KEY:-}" ]; then
    cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key "$KHANDAQ_SUMS_KEY" "$R/usr/lib/khandaq/khandaq-binaries.sha256"
    chmod 644 "$R/usr/lib/khandaq/khandaq-binaries.sha256.sig"
fi
install -d "$R/usr/lib/systemd/system"
sed 's|^ExecStart=.*|ExecStart=/usr/bin/khandaq-agent service run|' \
    "$ROOT/crates/khandaq-agent/packaging/linux/khandaq-agent.service" >"$R/usr/lib/systemd/system/khandaq-agent.service"
chmod 644 "$R/usr/lib/systemd/system/khandaq-agent.service"
# Shared with the MSI, so it may have CRLF line ends in a Windows checkout.
install -d "$R/etc/khandaq"
tr -d '\r' <"$PKG/common/agent.toml" >"$R/etc/khandaq/agent.toml"
chmod 600 "$R/etc/khandaq/agent.toml"
install -Dm644 "$PKG/linux/khandaq-tray-autostart.desktop" "$R/etc/xdg/autostart/khandaq-tray.desktop"
for s in 32 48 64 128 256 512; do
    install -Dm644 "$KIT/png/al-khandaq-app-icon-$s.png" "$R/usr/share/icons/hicolor/${s}x${s}/apps/al-khandaq.png"
done
install -Dm644 "$KIT/png/al-khandaq-symbol-square-16.png" "$R/usr/share/icons/hicolor/16x16/apps/al-khandaq.png"
install -Dm644 "$KIT/al-khandaq-app-icon.svg" "$R/usr/share/icons/hicolor/scalable/apps/al-khandaq.svg"
write_docs "$R" khandaq
install -d "$R/DEBIAN"
for s in postinst prerm postrm; do install -m755 "$PKG/linux/deb/khandaq/$s" "$R/DEBIAN/$s"; done
printf '/etc/khandaq/agent.toml\n/etc/xdg/autostart/khandaq-tray.desktop\n' >"$R/DEBIAN/conffiles"
GLIBC=$(glibc_min "$BIN/khandaq-agent" "$BIN/khandaq-scan-worker" "$BIN/khandaq" "$BIN/khandaq-tray")
cat >"$R/DEBIAN/control" <<EOF
Package: khandaq
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: 0
Depends: libc6 (>= $GLIBC), adduser, passwd
Recommends: systemd
Suggests: khandaq-desktop
Section: admin
Priority: optional
Homepage: $HOMEPAGE
Description: Al-Khandaq computer security posture and protection
 Secure and trusted software from Akhund Baba.
 .
 Al-Khandaq continuously checks this computer's hardware, operating system,
 software and network security posture, keeps a history of findings and can
 apply fixes an administrator approves.
 .
 This package contains the agent (systemd service khandaq-agent), the
 khandaq command-line tool and the khandaq-tray desktop notifier. Members of
 group khandaq can read the agent's status; members of khandaq-admin can also
 approve fixes. Install khandaq-desktop for the graphical app.
EOF
build_deb "$R" khandaq

# --- khandaq-desktop --------------------------------------------------------
if [ "$WITH_APP" = 1 ]; then
    step "staging khandaq-desktop"
    R=$STAGE/khandaq-desktop
    install -Dm755 "$BIN/khandaq-app" "$R/usr/bin/khandaq-app"
    install -Dm644 "$PKG/linux/khandaq-app.desktop" "$R/usr/share/applications/al-khandaq.desktop"
    if [ -f "$POLICY_SRC" ]; then
        install -Dm644 "$POLICY_SRC" "$R/usr/share/polkit-1/actions/$(basename "$POLICY_SRC")"
    else
        echo "warning: $POLICY_SRC not found (not merged yet); khandaq-desktop ships without a polkit policy." >&2
    fi
    write_docs "$R" khandaq-desktop
    install -d "$R/DEBIAN"
    install -m755 "$PKG/linux/deb/khandaq-desktop/postinst" "$PKG/linux/deb/khandaq-desktop/prerm" "$R/DEBIAN/"
    GLIBC_APP=$(glibc_min "$BIN/khandaq-app")
    cat >"$R/DEBIAN/control" <<EOF
Package: khandaq-desktop
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: 0
Depends: khandaq (= $DEB_VERSION), libc6 (>= $GLIBC_APP), libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1
Section: admin
Priority: optional
Homepage: $HOMEPAGE
Description: Al-Khandaq desktop app
 Secure and trusted software from Akhund Baba.
 .
 Graphical front end for the Al-Khandaq agent: overview, findings, fixes,
 history and settings, in English and Arabic, with a tray icon.
EOF
    build_deb "$R" khandaq-desktop
fi

step "checking .debs"
for d in "${DEBS[@]}"; do
    dpkg-deb --info "$d" >/dev/null
    echo "$(basename "$d"): $(du -h "$d" | cut -f1)"
done
if command -v lintian >/dev/null; then
    lintian --no-tag-display-limit "${DEBS[@]}" || echo "warning: lintian reported problems (above)" >&2
else
    echo "lintian not installed (sudo apt install lintian); skipped"
fi

# --- RPM (bonus) ------------------------------------------------------------
# cargo-generate-rpm reads [package.metadata.generate-rpm] from a Cargo.toml.
# Rather than adding that to the crates, write a throwaway manifest in the
# staging area whose assets point at the staged files.
if [ "$WITH_RPM" = 0 ]; then
    echo "--no-rpm: no .rpm built"
elif command -v cargo-generate-rpm >/dev/null; then
    step "rpm"
    rpm_asset() { printf '  { source = "%s", dest = "%s", mode = "%s"%s },\n' "$1" "$2" "$3" "${4:-}"; }
    # $1 = package name, $2 = file with the metadata table, $3 = output .rpm.
    gen_rpm() {
        local dir=$STAGE/rpm-$1
        mkdir -p "$dir/src"
        echo 'fn main() {}' >"$dir/src/main.rs"
        {
            printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n' "$1" "$VERSION"
            printf 'license = "GPL-3.0-only"\ndescription = "Secure and trusted software from Akhund Baba"\n\n[workspace]\n\n'
            cat "$2"
        } >"$dir/Cargo.toml"
        (cd "$dir" && cargo generate-rpm --source-date "$SOURCE_DATE_EPOCH" -o "$3")
        echo "$(basename "$3"): $(du -h "$3" | cut -f1)"
    }
    R=$STAGE/khandaq
    {
        echo '[package.metadata.generate-rpm]'
        echo 'release = "1"'
        echo 'summary = "Al-Khandaq computer security posture and protection"'
        echo "url = \"$HOMEPAGE\""
        echo 'vendor = "Akhund Baba"'
        echo "post_install_script = \"$PKG/linux/rpm/post.sh\""
        echo "pre_uninstall_script = \"$PKG/linux/rpm/preun.sh\""
        echo "post_uninstall_script = \"$PKG/linux/rpm/postun.sh\""
        echo 'requires = { shadow-utils = "*" }'
        echo 'assets = ['
        for f in usr/bin/khandaq-agent usr/bin/khandaq usr/bin/khandaq-tray usr/lib/khandaq/khandaq-scan-worker; do rpm_asset "$R/$f" "/$f" 755; done
        for f in "$R"/usr/lib/khandaq/khandaq-binaries.sha256*; do rpm_asset "$f" "/usr/lib/khandaq/$(basename "$f")" 644; done
        rpm_asset "$R/usr/lib/systemd/system/khandaq-agent.service" /usr/lib/systemd/system/khandaq-agent.service 644
        rpm_asset "$R/etc/khandaq/agent.toml" /etc/khandaq/agent.toml 600 ', config = "noreplace"'
        rpm_asset "$R/etc/xdg/autostart/khandaq-tray.desktop" /etc/xdg/autostart/khandaq-tray.desktop 644 ', config = "noreplace"'
        (cd "$R" && find usr/share/icons -type f | LC_ALL=C sort) | while read -r f; do rpm_asset "$R/$f" "/$f" 644; done
        for f in "$R"/usr/share/doc/khandaq/*; do rpm_asset "$f" "/usr/share/doc/khandaq/$(basename "$f")" 644; done
        echo ']'
    } >"$STAGE/rpm-khandaq.toml"
    gen_rpm khandaq "$STAGE/rpm-khandaq.toml" "$OUT/khandaq-${VERSION}-1.x86_64.rpm"
    if [ "$WITH_APP" = 1 ]; then
        R=$STAGE/khandaq-desktop
        {
            echo '[package.metadata.generate-rpm]'
            echo 'release = "1"'
            echo 'summary = "Al-Khandaq desktop app"'
            echo "url = \"$HOMEPAGE\""
            echo 'vendor = "Akhund Baba"'
            echo "post_install_script = \"$PKG/linux/rpm/desktop-post.sh\""
            echo "pre_uninstall_script = \"$PKG/linux/rpm/desktop-preun.sh\""
            echo "requires = { khandaq = \"= $VERSION\", \"webkit2gtk4.1\" = \"*\", gtk3 = \"*\", libayatana-appindicator-gtk3 = \"*\" }"
            echo 'assets = ['
            (cd "$R" && find usr -type f | LC_ALL=C sort) | while read -r f; do
                mode=644; [ "$f" = usr/bin/khandaq-app ] && mode=755
                rpm_asset "$R/$f" "/$f" "$mode"
            done
            echo ']'
        } >"$STAGE/rpm-desktop.toml"
        gen_rpm khandaq-desktop "$STAGE/rpm-desktop.toml" "$OUT/khandaq-desktop-${VERSION}-1.x86_64.rpm"
    fi
else
    echo "cargo-generate-rpm not installed (cargo install --locked cargo-generate-rpm); no .rpm built"
fi

# --- SBOM -------------------------------------------------------------------
step "SBOM (CycloneDX)"
SBOMS=()
if command -v cargo-cyclonedx >/dev/null; then
    crates=(khandaq-agent khandaq-cli khandaq-tray)
    [ "$WITH_APP" = 1 ] && crates+=(khandaq-app)
    python3 "$PKG/sbom.py" --target x86_64-unknown-linux-gnu --version "$VERSION" \
        --out "$OUT/khandaq-${VERSION}-linux-x86_64.cdx.json" "${crates[@]}"
    SBOMS+=("$OUT/khandaq-${VERSION}-linux-x86_64.cdx.json")
else
    echo "cargo-cyclonedx not installed (cargo install --locked cargo-cyclonedx); no SBOM written"
fi

step "SHA256SUMS"
install -m755 "$PKG/linux/install.sh" "$OUT/install.sh"
(cd "$OUT" && sha256sum -- *.deb $(ls -- *.rpm 2>/dev/null) "${SBOMS[@]##*/}" install.sh >SHA256SUMS-linux.txt && cat SHA256SUMS-linux.txt)
if [ -n "${KHANDAQ_SUMS_KEY:-}" ]; then
    step "signing SHA256SUMS (Ed25519)"
    cargo run --release --locked -q -p khandaq-licence --features issue -- sign-file --key "$KHANDAQ_SUMS_KEY" "$OUT/SHA256SUMS-linux.txt"
else
    echo "warning: KHANDAQ_SUMS_KEY not set: SHA256SUMS-linux.txt is not signed (docs/release-signing.md)" >&2
fi
