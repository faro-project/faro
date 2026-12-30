#!/bin/bash
# Build the Linux packages: one build, three packages (LINUX.md §13.3).
#
#   installers/linux/build-packages.sh --dev --no-onnx  # no model needed
#   installers/linux/build-packages.sh --dev --model DIR
#   installers/linux/build-packages.sh --dry-run --model DIR
#   FARO_LINUX_PACKAGE_KEY_FILE=path/to/seed.hex \
#   FARO_UPDATE_ROOT=path/to/1.root.json \
#   installers/linux/build-packages.sh --model DIR      # release packages
#
# Output, in target/linux-packages/:
#   faro_<v>-1_amd64.deb, faro-<v>-1.x86_64.rpm, faro-<v>-1-x86_64.pkg.tar.zst
#       the plain packages, for the first install by hand (§13.1). <v> is the
#       version as that format writes it: 1.2.0-beta.3 is 1.2.0~beta.3 in a
#       .deb and an .rpm, and 1.2.0_beta.3 for Arch
#   Faro-<version>-x86_64.{deb,rpm,pkg.tar.zst}.signed
#       the same packages in their signed envelopes: the update targets
#       (`client:linux-deb:x86_64`, ...; faro_platform_linux::pkgfile)
#   SHA256SUMS
#
# Run it in an `ubuntu:22.04` container (the release job does), so the
# programs need only Ubuntu 22.04's glibc and run on the newer Fedora and
# Arch releases too. It needs Rust, a C toolchain, curl, unzip, python3,
# objdump and readelf (binutils), and cargo-about for the notices. The agent
# links libpipewire, and its Rust bindings are made at build time with
# libclang: `pkg-config`, `libpipewire-0.3-dev` and `libclang-dev` too.
# With the image model, `libssl-dev` as well: the build script of ort-sys
# is built against OpenSSL (its downloader, which this script never uses).
# No program in the packages links it.
# nFPM, which writes the packages, is fetched and checked by fetch-nfpm.sh,
# and newer PipeWire headers than Ubuntu 22.04's by fetch-pipewire-headers.sh,
# which says why.
#
# The image model comes from the macOS job's build (--model DIR, holding
# manifest.json, opennsfw-int8.onnx and NOTICE.txt): its int8 bytes are
# pinned to that runner (DEVELOPMENT.md "The image model"). The domain list
# is compiled here from the pinned sources, which gives the same bytes on
# every computer. ONNX Runtime is fetched and checked by
# fetch-onnxruntime.sh and linked statically.
#
# The Linux package key: a release needs FARO_LINUX_PACKAGE_KEY_FILE, the
# key's 32-byte seed as 64 hex digits. Its public key is compiled into
# faro-service (FARO_LINUX_PACKAGE_KEY), which refuses update packages the
# key didn't sign. --dry-run makes a throwaway key instead (and says so),
# so the whole path can be exercised without the real one; never release its
# packages. A dry run of the release workflow builds these, with the model,
# for the draft that testers get (DEVELOPMENT.md "Development builds for
# testers"). --dev builds faro-service with the `dev` feature (agents
# accepted by uid alone, no package key needed) and a throwaway key.
#
# Only with --dev or --dry-run:
#   --no-onnx       without the image model and what reads it: such a Faro
#                   judges a screen by the site and the title alone. For CI
#                   and for trying the packages, where the model isn't there
#   --programs DIR  package the faro-service and faro-agent in DIR instead of
#                   building them (whatever features and key they have)
# With --dev alone, programs that need a newer glibc than Ubuntu 22.04's are
# packaged with a warning (and then depend on that glibc), and without
# cargo-about the package says that it carries no notices.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dev=0
dry=0
onnx=1
model=""
programs=""
triple=x86_64-unknown-linux-gnu
while (( $# )); do
    case "$1" in
        --dev) dev=1 ;;
        --dry-run) dry=1 ;;
        --no-onnx) onnx=0 ;;
        --programs) programs="${2:-}"; shift ;;
        --programs=*) programs="${1#--programs=}" ;;
        --model) model="${2:-}"; shift ;;
        --model=*) model="${1#--model=}" ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
die() { echo "build-packages.sh: $*" >&2; exit 1; }

[[ "$(uname -s)" == Linux ]] || die "runs on Linux only (an ubuntu:22.04 container)"
if (( ! dev && ! dry )); then
    (( onnx )) || die "--no-onnx is for --dev and --dry-run: a release has the model"
    [[ -z "$programs" ]] || die "--programs is for --dev and --dry-run"
fi
if (( onnx )); then
    [[ -n "$model" && -f "$model/manifest.json" ]] || die "--model DIR must hold the model's manifest.json (the macOS job's build), or give --no-onnx"
elif [[ -n "$model" ]]; then
    die "--model and --no-onnx exclude each other"
fi
if [[ -n "$programs" ]]; then
    [[ -x "$programs/faro-service" && -x "$programs/faro-agent" ]] || die "--programs DIR must hold faro-service and faro-agent"
    programs="$(cd "$programs" && pwd)"
fi
# What is staged and packed must be readable by members, whoever builds it.
umask 022

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"
[[ -n "$version" ]] || die "cannot read the workspace version"
license="$(sed -n 's/^license = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"

out="$repo/target/linux-packages"
work="$out/work"
stage="$work/stage"
rm -rf "$work"
mkdir -p "$stage" "$out"
"$here/fetch-nfpm.sh" "$work/bin"

# Asked for before the long build, which would only fail on it after
# minutes: ort-sys's build script is built against OpenSSL.
if (( onnx )); then
    pkg-config --exists openssl || die "needs libssl-dev (or give --no-onnx)"
fi

# Ubuntu 22.04's PipeWire is too old to build against, not to run with.
pw="$(pkg-config --modversion libpipewire-0.3)" || die "needs libpipewire-0.3-dev"
if [[ "$(printf '%s\n' "$pw" 1.0.5 | sort -V | head -n1)" != 1.0.5 ]]; then
    "$here/fetch-pipewire-headers.sh" "$work/pipewire"
    export PKG_CONFIG_PATH="$work/pipewire/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
fi

# ---- the package key -------------------------------------------------------
seal=(cargo run --manifest-path "$repo/Cargo.toml" --locked --quiet
    -p faro-platform-linux --example seal-package --)
if [[ -n "${FARO_LINUX_PACKAGE_KEY_FILE:-}" ]] && (( ! dry )); then
    key_file="$FARO_LINUX_PACKAGE_KEY_FILE"
    [[ -f "$key_file" ]] || die "FARO_LINUX_PACKAGE_KEY_FILE: no such file"
elif (( dev || dry )); then
    key_file="$work/throwaway-package-key.hex"
    (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$key_file")
    echo "==> a THROWAWAY Linux package key: never release these packages"
else
    die "a release needs FARO_LINUX_PACKAGE_KEY_FILE (or use --dry-run or --dev)"
fi
FARO_LINUX_PACKAGE_KEY="$("${seal[@]}" public "$key_file")"
export FARO_LINUX_PACKAGE_KEY
if (( ! dev && ! dry )); then
    [[ -n "${FARO_UPDATE_ROOT:-}" && -f "$FARO_UPDATE_ROOT" ]] || die "a release needs FARO_UPDATE_ROOT"
fi

features=()
(( onnx )) && features+=(--features faro-service/onnx)
(( dev )) && features+=(--features faro-service/dev)

echo "==> third-party notices"
if (( dev )) && ! cargo about --version >/dev/null 2>&1; then
    echo "    WARNING: no cargo-about, so this package carries no notices: don't pass it on"
    mkdir -p "$work/notices"
    echo "A development package, built without the third-party notices." > "$work/notices/third-party.txt"
else
    "$repo/release/notices/third-party.sh" linux "$work/notices/third-party.txt"
fi

echo "==> the domain list"
domains="$work/domains"
domains_compile=(cargo run --manifest-path "$repo/Cargo.toml" --locked --quiet
    -p faro-detect --example domains-compile --)
domains_config="$repo/crates/faro-detect/domains/sources.toml"
"${domains_compile[@]}" fetch --config "$domains_config" --sources-dir "$repo/target/domains/sources"
"${domains_compile[@]}" build --config "$domains_config" --sources-dir "$repo/target/domains/sources" \
    --out "$domains/domains.bin"
"${domains_compile[@]}" notice --manifest "$domains/domains.manifest.json" --out "$domains/NOTICE.txt"

if [[ -n "$programs" ]]; then
    echo "==> the programs in $programs, as they are"
    bin="$programs"
else
    # ONNX Runtime, checked here and linked statically, never a system copy.
    ort="$work/onnxruntime"
    unset ORT_PREFER_DYNAMIC_LINK ORT_LIB_PROFILE ORT_CXX_STDLIB CXXSTDLIB ORT_DYLIB_PATH
    export LIBONNXRUNTIME_NO_PKG_CONFIG=1 ORT_SKIP_DOWNLOAD=1
    if (( onnx )); then
        ort_sys="$(cargo metadata --manifest-path "$repo/Cargo.toml" --format-version 1 --locked --features faro-service/onnx \
            | python3 -I -c 'import json, sys
m = json.load(sys.stdin)
print(next(p["manifest_path"] for p in m["packages"] if p["name"] == "ort-sys"))')"
        ORT_SYS_DIST="$(dirname "$ort_sys")/dist.txt" "$here/fetch-onnxruntime.sh" "$ort" "$triple"
        export ORT_LIB_LOCATION="$ort/$triple/onnxruntime"
    fi
    echo "==> building faro-service and faro-agent ($version; $triple)"
    cargo build --manifest-path "$repo/Cargo.toml" --release --locked \
        -p faro-service -p faro-agent "${features[@]+"${features[@]}"}" --target="$triple"
    bin="$repo/target/$triple/release"
fi
# The newest glibc symbol the programs need: the oldest supported
# distribution (Ubuntu 22.04) has 2.35. The packages depend on what is found.
glibc=2.35
for b in faro-service faro-agent; do
    newest="$(objdump -T "$bin/$b" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n1)"
    echo "    $b needs $newest"
    newest="${newest#GLIBC_}"
    if [[ "$(printf '%s\n' "$newest" 2.35 | sort -V | tail -n1)" != 2.35 ]]; then
        (( dev )) || die "$b needs glibc $newest, newer than Ubuntu 22.04's 2.35"
        echo "    WARNING: newer than Ubuntu 22.04's 2.35: this package is for this computer's distribution and newer"
        glibc="$(printf '%s\n' "$newest" "$glibc" | sort -V | tail -n1)"
    fi
    # The libraries of nfpm.yaml.in's dependencies, and no other.
    while read -r lib; do
        case "$lib" in
            ld-linux-*|libc.so.6|libm.so.6|libdl.so.2|libpthread.so.0|librt.so.1) ;;
            libgcc_s.so.1|libstdc++.so.6|libpipewire-0.3.so.0) ;;
            *) die "$b needs $lib, which no dependency in nfpm.yaml.in brings" ;;
        esac
    done < <(readelf -d "$bin/$b" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
done

echo "==> staging"
install -d -m 755 "$stage/usr/lib/faro" "$stage/usr/share/faro/gnome-shell-extension" \
    "$stage/usr/share/faro/domains" "$stage/usr/share/faro/notices" "$stage/usr/share/faro/pipewire" \
    "$stage/usr/lib/systemd/system" "$stage/usr/share/polkit-1/actions" "$stage/usr/share/applications" \
    "$stage/etc/faro"
install -m 755 "$bin/faro-service" "$bin/faro-agent" "$stage/usr/lib/faro/"
install -m 755 "$here/faro-uninstall" "$stage/usr/lib/faro/faro-uninstall"
if (( onnx )); then
    install -d -m 755 "$stage/usr/share/faro/models/opennsfw"
    install -m 644 "$model/manifest.json" "$model/opennsfw-int8.onnx" "$stage/usr/share/faro/models/opennsfw/"
    install -m 644 "$model/NOTICE.txt" "$stage/usr/share/faro/notices/opennsfw.txt"
    # Not there for programs that were given.
    if [[ -d "$work/onnxruntime/notices" ]]; then
        install -m 644 "$work/onnxruntime/notices/onnxruntime-LICENSE.txt" \
            "$work/onnxruntime/notices/onnxruntime-ThirdPartyNotices.txt" "$stage/usr/share/faro/notices/"
    fi
fi
install -m 644 "$domains/domains.manifest.json" "$domains/domains.bin" "$stage/usr/share/faro/domains/"
install -m 644 "$domains/NOTICE.txt" "$stage/usr/share/faro/notices/domains.txt"
install -m 644 "$work/notices/third-party.txt" "$stage/usr/share/faro/notices/third-party.txt"
install -m 644 "$here/pipewire-client.conf" "$stage/usr/share/faro/pipewire/client.conf"
# Both copies of the GNOME Shell extension. The service puts the one for the
# computer's GNOME where GNOME looks (faro_platform_linux::gnome_install).
for copy in esm legacy; do
    install -d -m 755 "$stage/usr/share/faro/gnome-shell-extension/$copy"
    install -m 644 "$here/gnome-shell-extension/$copy/extension.js" "$here/gnome-shell-extension/$copy/metadata.json" \
        "$stage/usr/share/faro/gnome-shell-extension/$copy/"
done
install -m 644 "$here/faro-service.service" "$stage/usr/lib/systemd/system/faro-service.service"
install -m 644 "$here/org.faro-project.policy" "$stage/usr/share/polkit-1/actions/org.faro-project.policy"
install -m 644 "$here/org.faro-project.Faro.desktop" "$stage/usr/share/applications/org.faro-project.Faro.desktop"
if [[ -n "${FARO_UPDATE_ROOT:-}" ]]; then
    install -m 644 "$FARO_UPDATE_ROOT" "$stage/usr/share/faro/update-root.json"
fi
{
    echo "# Faro service configuration (installed by the package; kept on upgrade"
    echo "# once you change it). See crates/faro-service/src/config.rs for every"
    echo "# setting. The service logs to the journal: journalctl -u faro-service."
    echo "#"
    echo "# How much is logged (restart the service after changing it). debug"
    echo "# and trace may log private details."
    echo "# log_level = \"info\""
} > "$stage/etc/faro/service.toml"
chmod 644 "$stage/etc/faro/service.toml"

echo "==> checking the model and the domain list with the built faro-service"
(( ! onnx )) || "$bin/faro-service" model-check --manifest "$stage/usr/share/faro/models/opennsfw/manifest.json" --runs 3
"$bin/faro-service" domains-check --manifest "$stage/usr/share/faro/domains/domains.manifest.json"

echo "==> packaging"
scripts="$work/scripts"
cp -R "$here/scripts" "$scripts"
chmod 755 "$scripts"/*
pkg_version() {
    # faro_platform_linux::pkgfile::package_version_string, in shell: a
    # pre-release joins with `~` (deb, rpm) or `_` (pacman); no build
    # metadata; a pre-release holding `-` can't be written.
    local core="${version%%+*}" sep="$1"
    case "$core" in
        *-*) local pre="${core#*-}"
             [[ "$pre" != *-* && -n "$pre" ]] || die "version $version can't be written for a package"
             echo "${core%%-*}$sep$pre" ;;
        *) echo "$core" ;;
    esac
}
rm -f "$out"/*.deb "$out"/*.rpm "$out"/*.pkg.tar.zst "$out"/*.signed "$out/SHA256SUMS"
for format in deb rpm archlinux; do
    case "$format" in
        deb) v="$(pkg_version '~')"; fmt=deb; ext=deb ;;
        rpm) v="$(pkg_version '~')"; fmt=rpm; ext=rpm ;;
        archlinux) v="$(pkg_version '_')"; fmt=pacman; ext=pkg.tar.zst ;;
    esac
    sed -e "s|@ARCH@|amd64|g" -e "s|@VERSION@|$v|g" -e "s|@STAGE@|$stage|g" \
        -e "s|@SCRIPTS@|$scripts|g" -e "s|@LICENSE@|$license|g" -e "s|@GLIBC@|$glibc|g" \
        "$here/nfpm.yaml.in" > "$work/nfpm-$format.yaml"
    "$work/bin/nfpm" package --config "$work/nfpm-$format.yaml" --packager "$format" --target "$out/"
    plain="$(echo "$out"/*."$ext")"
    echo "    $(basename "$plain")"
    FARO_VERSION="$version" FARO_ARCH=x86_64 \
        "${seal[@]}" seal "$key_file" "$fmt" "$plain" "$out/Faro-$version-x86_64.$ext.signed"
done
(cd "$out" && sha256sum -- *.deb *.rpm *.pkg.tar.zst *.signed > SHA256SUMS)
echo "==> $out"
(( ! dev && ! dry )) || echo "    (signed with a THROWAWAY key: never release them)"
(( onnx )) || echo "    (without the image model: check them with check-packages.sh --no-onnx)"
