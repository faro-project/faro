#!/bin/bash
# Build the macOS installer package (ARCHITECTURE.md §3.3, §3.8).
#
#   installers/macos/build-pkg.sh --dev            # unsigned development package
#   installers/macos/build-pkg.sh --dev --arch arm64   # one architecture only
#   FARO_SIGN_IDENTITY="Developer ID Application: …" \
#   FARO_INSTALLER_IDENTITY="Developer ID Installer: …" \
#   FARO_TEAM_ID=ABCDE12345 \
#   [FARO_NOTARY_PROFILE=faro-notary] \
#   FARO_UPDATE_ROOT=path/to/1.root.json \
#   installers/macos/build-pkg.sh                  # release package
#
# Output: target/pkg/Faro-<version>[-dev].pkg
#
# The programs are universal (arm64 + x86_64) binaries: cargo builds each
# architecture and `lipo` joins them. `--arch arm64` or `--arch x86_64`
# builds for one architecture only, which is faster for local testing.
# A universal build needs both Rust targets
# (`rustup target add aarch64-apple-darwin x86_64-apple-darwin`).
# MACOSX_DEPLOYMENT_TARGET is set from the minimum macOS version in
# Distribution.xml.in, so every slice runs on that version.
#
# faro-service is built with the image classifier (feature `onnx`) and
# links ONNX Runtime statically, one static library per architecture,
# fetched and checked by fetch-onnxruntime.sh. The model is built from
# Yahoo's original files by crates/faro-detect/models/opennsfw/build.sh,
# which refuses anything that doesn't match its pinned digests; it is
# never taken from the repository. Both need network access the first
# time, and CPython 3.9 (/usr/bin/python3 from the Command Line Tools).
#
# The domain category list (adult, gambling, and archive and proxy sites)
# is compiled by the domains-compile example from the approved sources in
# crates/faro-detect/domains/sources.toml. Each is downloaded at a fixed
# commit into target/domains/sources and used only if its BLAKE3 matches
# the pin there; refused and pending sources are never fetched. The same
# pins always give the same bytes: the release checks that the package's
# copy is the one it publishes on the update channel.
#
# The Rust crates' licences come from Cargo.lock through
# release/notices/third-party.sh, which needs cargo-about at its pinned
# version (the script prints the `cargo install` line if it is missing).
#
# What it installs (faro_platform_macos::pkg_layout):
#   /Library/Faro/bin/faro-service              the privileged service
#   /Library/Faro/bin/faro-uninstall            removes Faro, telling allies first
#   /Library/Faro/Faro Agent.app                the session agent (org.faro-project.agent)
#   /Library/Faro/models/opennsfw/              the image model and its manifest
#   /Library/Faro/domains/                      the domain list and its manifest
#   /Library/Faro/notices/                      licences and attribution of the model,
#                                               of the domain list (domains.txt), of
#                                               ONNX Runtime, and of the Rust crates
#                                               (third-party.txt)
#   /Library/Faro/service.toml.default          copied to the state dir if absent
#   /Library/Faro/update-root.json              the project's update root of trust
#                                               (FARO_UPDATE_ROOT; optional for --dev)
#   /Library/LaunchDaemons/org.faro-project.service.plist
#   /Library/LaunchAgents/org.faro-project.agent.plist  global: every account's session
#
# A release package needs a Developer ID: the service refuses agents whose
# code signature does not satisfy `ipc.agent_requirement`, which the
# package's default config derives from FARO_TEAM_ID. `--dev` builds
# faro-service with the `dev` feature instead (agents accepted by uid alone)
# and ad-hoc signs everything. Never ship a `--dev` package.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dev=0
arch=universal
while (( $# )); do
    case "$1" in
        --dev) dev=1 ;;
        --arch) arch="${2:-}"; shift ;;
        --arch=*) arch="${1#--arch=}" ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
case "$arch" in
    universal) triples=(aarch64-apple-darwin x86_64-apple-darwin) ;;
    arm64) triples=(aarch64-apple-darwin) ;;
    x86_64) triples=(x86_64-apple-darwin) ;;
    *) echo "--arch must be universal, arm64 or x86_64" >&2; exit 2 ;;
esac

if [[ "$(uname -s)" != Darwin ]]; then
    echo "build-pkg.sh runs on macOS only" >&2
    exit 1
fi

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"
[[ -n "$version" ]] || { echo "cannot read the workspace version" >&2; exit 1; }
# Bundle versions must be plain integers (CFBundleShortVersionString and
# CFBundleVersion), so the app gets the version without its pre-release or
# build suffix: 0.1.0-beta.1 -> 0.1.0. The package and the updater use the
# full semver, which orders pre-releases correctly.
bundle_version="${version%%[-+]*}"
[[ "$bundle_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    echo "cannot derive a bundle version from $version" >&2
    exit 1
}

# Every package classifies images on ONNX Runtime.
features=(--features faro-service/onnx)
if (( dev )); then
    name="Faro-$version-dev"
    features+=(--features faro-service/dev)
    : "${FARO_SIGN_IDENTITY:=-}"
else
    name="Faro-$version"
    # Without the root of trust the service never updates itself, so a
    # release package must ship it.
    for v in FARO_SIGN_IDENTITY FARO_INSTALLER_IDENTITY FARO_TEAM_ID FARO_UPDATE_ROOT; do
        if [[ -z "${!v:-}" ]]; then
            echo "a release package needs $v (or build an unsigned one with --dev)" >&2
            exit 1
        fi
    done
    if [[ ! "$FARO_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
        echo "FARO_TEAM_ID must be a 10-character Apple team ID" >&2
        exit 1
    fi
    # faro-service compiles it in (option_env!) to check update packages'
    # signatures, so every cargo run below must see it.
    export FARO_TEAM_ID
    # What the service requires of the agent (`ipc.agent_requirement`):
    # Faro's identifier, signed with a Developer ID Application certificate
    # (the two marker extensions Apple puts on the intermediate and the
    # leaf, so another kind of certificate of the same team doesn't pass)
    # of this team. The service also requires the hardened runtime, which
    # the requirement language can't express
    # (crates/faro-service/src/source/codesign.rs).
    agent_requirement="anchor apple generic and identifier \"org.faro-project.agent\" and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$FARO_TEAM_ID\""
fi

# Every slice is built for the oldest macOS the package installs on.
min_os="$(sed -n 's/.*<os-version min="\([0-9.]*\)".*/\1/p' "$here/Distribution.xml.in")"
[[ -n "$min_os" ]] || { echo "cannot read the minimum macOS version from Distribution.xml.in" >&2; exit 1; }
export MACOSX_DEPLOYMENT_TARGET="$min_os"

sysroot="$(rustc --print sysroot)"
for t in "${triples[@]}"; do
    if [[ ! -d "$sysroot/lib/rustlib/$t/lib" ]]; then
        echo "the Rust target $t is not installed: run \`rustup target add $t\`," >&2
        echo "or build for one architecture with --arch" >&2
        exit 1
    fi
done

out="$repo/target/pkg"
work="$out/work"
root="$work/root"
rm -rf "$work"
mkdir -p "$root" "$out"

echo "==> third-party notices"
"$repo/release/notices/third-party.sh" macos "$work/notices/third-party.txt"

echo "==> the image model"
models="$work/models"
"$repo/crates/faro-detect/models/opennsfw/build.sh" "$models"

echo "==> the domain list"
# For this Mac, not the package's targets: it only writes files.
domains="$work/domains"
domains_compile=(cargo run --manifest-path "$repo/Cargo.toml" --locked --quiet
    -p faro-detect --example domains-compile --)
domains_config="$repo/crates/faro-detect/domains/sources.toml"
"${domains_compile[@]}" fetch --config "$domains_config" --sources-dir "$repo/target/domains/sources"
"${domains_compile[@]}" build --config "$domains_config" --sources-dir "$repo/target/domains/sources" \
    --out "$domains/domains.bin"
# Loads it as clients do (faro_detect::load_domains) before describing it.
"${domains_compile[@]}" notice --manifest "$domains/domains.manifest.json" --out "$domains/NOTICE.txt"

# ONNX Runtime, checked here and linked statically. ort-sys's own download,
# a system copy found by pkg-config and dynamic linking are all ruled out,
# and its pins must be the ones ort-sys was written for.
ort="$work/onnxruntime"
ort_sys="$(cargo metadata --manifest-path "$repo/Cargo.toml" --format-version 1 --locked --features faro-service/onnx \
    | /usr/bin/python3 -I -c 'import json, sys
m = json.load(sys.stdin)
print(next(p["manifest_path"] for p in m["packages"] if p["name"] == "ort-sys"))')"
ORT_SYS_DIST="$(dirname "$ort_sys")/dist.txt" "$here/fetch-onnxruntime.sh" "$ort" "${triples[@]}"
unset ORT_PREFER_DYNAMIC_LINK ORT_LIB_PROFILE ORT_CXX_STDLIB CXXSTDLIB ORT_DYLIB_PATH
export LIBONNXRUNTIME_NO_PKG_CONFIG=1 ORT_SKIP_DOWNLOAD=1

echo "==> building faro-service and faro-agent ($version; ${triples[*]}; macOS $min_os+)"
# One cargo run per architecture: ORT_LIB_LOCATION names that
# architecture's library.
for t in "${triples[@]}"; do
    ORT_LIB_LOCATION="$ort/$t/onnxruntime" \
        cargo build --manifest-path "$repo/Cargo.toml" --release --locked \
        -p faro-service -p faro-agent "${features[@]}" --target="$t"
done
# One binary per program, with a slice for each architecture.
bin="$work/bin"
mkdir -p "$bin"
for b in faro-service faro-agent; do
    slices=()
    for t in "${triples[@]}"; do
        slices+=("$repo/target/$t/release/$b")
    done
    lipo -create -output "$bin/$b" "${slices[@]}"
done

echo "==> staging the payload"
# Launchd plists, checked in and kept equal to the generator by
# crates/faro-platform-macos/tests/installer_plists.rs.
cp -R "$here/payload/." "$root/"
install -d -m 755 "$root/Library/Faro/bin"
install -m 755 "$bin/faro-service" "$root/Library/Faro/bin/faro-service"
install -m 755 "$here/faro-uninstall" "$root/Library/Faro/bin/faro-uninstall"
# The image model, where pkg_layout::MODEL_MANIFEST says, and the notices
# its licence and ONNX Runtime's ask to travel with the binaries.
install -d -m 755 "$root/Library/Faro/models/opennsfw" "$root/Library/Faro/notices"
install -m 644 "$models/manifest.json" "$models/opennsfw-int8.onnx" "$root/Library/Faro/models/opennsfw/"
install -m 644 "$models/NOTICE.txt" "$root/Library/Faro/notices/opennsfw.txt"
install -m 644 "$ort/notices/onnxruntime-LICENSE.txt" "$ort/notices/onnxruntime-ThirdPartyNotices.txt" \
    "$root/Library/Faro/notices/"
# The domain list, where pkg_layout::DOMAINS_MANIFEST says, and its
# sources' attribution and licence texts. The manifest carries them too.
install -d -m 755 "$root/Library/Faro/domains"
install -m 644 "$domains/domains.manifest.json" "$domains/domains.bin" "$root/Library/Faro/domains/"
install -m 644 "$domains/NOTICE.txt" "$root/Library/Faro/notices/domains.txt"
# The Rust crates faro-service and faro-agent are built from.
install -m 644 "$work/notices/third-party.txt" "$root/Library/Faro/notices/third-party.txt"
if [[ -n "${FARO_UPDATE_ROOT:-}" ]]; then
    [[ -f "$FARO_UPDATE_ROOT" ]] || { echo "FARO_UPDATE_ROOT: no such file $FARO_UPDATE_ROOT" >&2; exit 1; }
    install -m 644 "$FARO_UPDATE_ROOT" "$root/Library/Faro/update-root.json"
fi

# The service loads the staged model as it will once installed: its
# licence, attribution and digest checks, then ONNX Runtime on a few
# synthetic frames. The domain list goes through the same checks. Only this Mac's architecture can run here; check-pkg.sh
# on an Intel Mac runs the other.
host_arch="$(uname -m)"
if lipo -archs "$bin/faro-service" | tr ' ' '\n' | grep -qx "$host_arch"; then
    echo "==> checking the model with the $host_arch faro-service"
    "$bin/faro-service" model-check --manifest "$root/Library/Faro/models/opennsfw/manifest.json" --runs 3
    echo "==> checking the domain list with the $host_arch faro-service"
    "$bin/faro-service" domains-check --manifest "$root/Library/Faro/domains/domains.manifest.json"
fi

app="$root/Library/Faro/Faro Agent.app"
install -d -m 755 "$app/Contents/MacOS"
install -m 755 "$bin/faro-agent" "$app/Contents/MacOS/faro-agent"
# The icon Finder, Login Items and the Screen Recording settings show.
install -d -m 755 "$app/Contents/Resources"
install -m 644 "$here/../../assets/brand/faro-icon.icns" "$app/Contents/Resources/Faro.icns"
sed "s/@BUNDLE_VERSION@/$bundle_version/g" "$here/Info.plist.in" > "$app/Contents/Info.plist"
plutil -lint -s "$app/Contents/Info.plist"

# The default service config. Only the agent requirement differs from the
# built-in defaults; postinstall copies it into place if there is none yet.
{
    echo "# Faro service configuration (installed by the package)."
    echo "# See crates/faro-service/src/config.rs for every setting."
    echo "#"
    echo "# How much goes to /Library/Logs/Faro/faro-service.log (restart the"
    echo "# service after changing it). debug and trace may log private details."
    echo "# log_level = \"info\""
    if (( dev )); then
        echo "# Development package: no agent_requirement; the dev build accepts"
        echo "# agents by uid alone."
    else
        echo
        echo "[ipc]"
        echo "agent_requirement = '$agent_requirement'"
    fi
} > "$root/Library/Faro/service.toml.default"
chmod 644 "$root/Library/Faro/service.toml.default"

# Extended attributes (quarantine, provenance) would end up in the payload
# as AppleDouble `._*` files.
xattr -cr "$root"

echo "==> signing (${FARO_SIGN_IDENTITY})"
sign=(codesign --force --sign "$FARO_SIGN_IDENTITY")
if (( ! dev )); then
    sign+=(--options runtime --timestamp)
fi
"${sign[@]}" --identifier org.faro-project.service "$root/Library/Faro/bin/faro-service"
"${sign[@]}" "$app"
codesign --verify --strict --verbose=1 "$app"
codesign --verify --strict --verbose=1 "$root/Library/Faro/bin/faro-service"
if (( ! dev )); then
    codesign --verify --strict --test-requirement="=$agent_requirement" "$app"
fi

echo "==> building the package"
# Installed locations must not move: launchd plists point at them and the
# agent's code-signing identity is checked by path at connect time.
pkgbuild --analyze --root "$root" "$work/component.plist" >/dev/null
n="$(/usr/libexec/PlistBuddy -c 'Print' "$work/component.plist" | grep -c 'RootRelativeBundlePath' || true)"
for ((i = 0; i < n; i++)); do
    # (Recent pkgbuild omits the key, which means relocatable.)
    plutil -replace "$i.BundleIsRelocatable" -bool NO "$work/component.plist"
done
chmod 755 "$here/scripts/preinstall" "$here/scripts/postinstall"
# --version writes the full semver version into PackageInfo, and
# Distribution.xml.in gets it too. The updater reads both before it
# installs a package and refuses one that isn't the version the update
# metadata names (crates/faro-service/src/update/package_version.rs), so
# they must stay the full version, never the bundle version.
COPYFILE_DISABLE=1 pkgbuild --root "$root" \
    --component-plist "$work/component.plist" \
    --scripts "$here/scripts" \
    --identifier org.faro-project.pkg \
    --version "$version" \
    --install-location / \
    --ownership recommended \
    "$work/faro-component.pkg" >/dev/null

# Claim only the architectures the binaries were built for, as a sorted
# list: arm64,x86_64 for a universal package.
slice_archs() { lipo -archs "$1" | tr ' ' '\n' | sort | paste -sd, -; }
archs="$(slice_archs "$bin/faro-agent")"
[[ "$archs" == "$(slice_archs "$bin/faro-service")" ]] || {
    echo "faro-service and faro-agent were built for different architectures" >&2
    exit 1
}
sed -e "s/@VERSION@/$version/g" -e "s/@ARCHS@/$archs/g" \
    "$here/Distribution.xml.in" > "$work/Distribution.xml"
resources="$work/resources"
cp -R "$here/resources" "$resources"
if (( dev )); then
    # Say so on the first page.
    sed -i '' 's|<!-- DEV-BANNER -->|<p class="dev"><strong>Development package, for testing.</strong> It is unsigned, and its service accepts any program running as a logged-in user as the agent, so its monitoring can be got around. It does not update itself. Install it only if the Faro project gave it to you to test, and do not rely on it to monitor anyone.</p>|' \
        "$resources/welcome.html"
fi
product=(productbuild --distribution "$work/Distribution.xml" --resources "$resources" --package-path "$work")
if (( ! dev )); then
    product+=(--sign "$FARO_INSTALLER_IDENTITY" --timestamp)
fi
"${product[@]}" "$out/$name.pkg" >/dev/null

if (( ! dev )) && [[ -n "${FARO_NOTARY_PROFILE:-}" ]]; then
    echo "==> notarizing"
    xcrun notarytool submit "$out/$name.pkg" --keychain-profile "$FARO_NOTARY_PROFILE" --wait
    xcrun stapler staple "$out/$name.pkg"
fi

echo "==> $out/$name.pkg"
