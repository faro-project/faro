#!/bin/bash
# The notes of a dry run's draft release, written for the testers who may
# get its development builds (docs/DEVELOPMENT.md "Development builds for
# testers"), so that the maintainer can publish the draft as a pre-release
# as it is.
#
#   release/dev-notes.sh DIST VERSION COMMIT REPO_URL [LINUX_CHECK] > notes.md
#
# DIST holds the files the draft will have, SHA256SUMS among them. Only
# their names and SHA256SUMS are read. A file that isn't there (a build that
# failed) gets no line. LINUX_CHECK is how the Linux packages' check ended
# (release.yml's linux-packages-check). With anything but `success`, or
# nothing, the notes tell people not to install them, and not how to.
set -euo pipefail

dist="${1:?usage: $0 DIST VERSION COMMIT REPO_URL [LINUX_CHECK]}"
version="${2:?usage: $0 DIST VERSION COMMIT REPO_URL [LINUX_CHECK]}"
commit="${3:?usage: $0 DIST VERSION COMMIT REPO_URL [LINUX_CHECK]}"
repo_url="${4:?usage: $0 DIST VERSION COMMIT REPO_URL [LINUX_CHECK]}"
linux_check="${5:-not known}"
[[ -f "$dist/SHA256SUMS" ]] || { echo "error: no SHA256SUMS in $dist" >&2; exit 1; }

# The names in DIST that match a pattern, as `a`, `b`. Nothing when none do.
names() {
    local out="" f
    # shellcheck disable=SC2231  # $1 is a pattern
    for f in "$dist"/$1; do
        [[ -e "$f" && "$f" != *.txt ]] || continue
        out+="${out:+, }\`$(basename "$f")\`"
    done
    printf '%s' "$out"
}

docs="$repo_url/blob/$commit/docs"
deb="$(names 'Faro-*-dev-amd64.deb')"
rpm="$(names 'Faro-*-dev-x86_64.rpm')"
arch="$(names 'Faro-*-dev-x86_64.pkg.tar.zst')"

echo "> [!WARNING]"
# Only where the draft has them; how far they were tried is said beside them.
linux_too=""
[[ -z "$deb$rpm$arch" ]] || linux_too=" The Linux packages do check which program it is; how far they have been tried is said below."
echo "> **Development builds, for testers. Not a release.** Nothing here is signed by the Faro project, and nothing here updates itself. On a Mac or a Windows PC, a development build's monitoring can be got around: its service accepts any program as the agent.$linux_too Install one only if you agreed to test Faro and an instance has invited you, and read [If you were given a test build]($docs/BETA.md#if-you-were-given-a-test-build) first."
echo
echo "## Faro $version, development builds"
echo
echo "Built from [\`${commit:0:7}\`]($repo_url/commit/$commit). There is no signed release of Faro yet. When there is one, a development build is uninstalled first: it can't be updated to the release."
echo
pkg="$(names 'Faro-*-dev.pkg')"
if [[ -n "$pkg" ]]; then
    echo "- **macOS** (13 or later, Apple Silicon and Intel): $pkg. It is unsigned, so macOS may refuse to open it until an administrator allows it in System Settings → Privacy & Security. Every new build asks for Screen Recording again."
fi
msi="$(names 'Faro-*-dev-x64.msi')"
if [[ -n "$msi" ]]; then
    echo "- **Windows** (10 22H2 or later, 64-bit): $msi. It is unsigned, so Windows may warn before it runs."
fi
apk="$(names 'Faro-*-android-debug.apk')"
if [[ -n "$apk" ]]; then
    echo "- **Android** (11 or later): $apk. A debug build, signed with a key made for this build alone. Uninstall an older build before you install this one, then enroll the phone again."
fi
ally="$(names 'Faro-Ally-*')"
if [[ -n "$ally" ]]; then
    echo "- **Faro Ally** (the Mac and Windows ones are unsigned, so macOS and Windows will warn before opening them, and the Android one is signed with a throwaway key): $ally. The Mac build is for Apple Silicon only. The Android build is for Android 7 or later, on arm64 phones and x86_64 emulators. No update check."
fi
if [[ -n "$deb$rpm$arch" ]]; then
    echo "- **Linux** (64-bit x86_64), monitoring only: no website blocking, no icon and no notice at sign-in. **It has never run on a desktop that a person uses:** you would be the first. Read [A Linux test build]($docs/BETA.md#a-linux-test-build) before you install it, and [On Linux]($docs/MEMBER-GUIDE.md#on-linux) for enrolling and the rest."
    if [[ "$linux_check" == success ]]; then
        [[ -z "$deb" ]] || echo "  - **Ubuntu** (22.04 or later): $deb. \`sudo apt install ./<file>\`"
        [[ -z "$rpm" ]] || echo "  - **Fedora** (44 or 45): $rpm. \`sudo dnf install ./<file>\`"
        [[ -z "$arch" ]] || echo "  - **Arch**: $arch. \`sudo pacman -U ./<file>\`"
    else
        files="$deb${deb:+${rpm:+, }}$rpm"
        echo "  - **Don't install these packages: they did not pass their check** (its result: $linux_check). The check installs and removes them in a container of each distribution. The files are $files${files:+${arch:+, }}$arch."
    fi
    echo "  - Remove it with \`sudo /usr/lib/faro/faro-uninstall\`, which tells your allies first."
    echo "  - They are not signed, and the package key in them was made for this build and thrown away."
    if [[ "$linux_check" == success ]]; then
        echo "  - These files were installed and removed in containers of Ubuntu 22.04, 24.04 and 26.04, Debian 12, Fedora 44 and 45, and Arch. No desktop runs there, so nothing was monitored."
    fi
    echo "- **Not here:** the iPhone apps can only be installed through Xcode or TestFlight."
else
    echo "- **Not here:** this build has no Linux package of Faro, and the iPhone apps can only be installed through Xcode or TestFlight."
fi
server="$(names 'faro-server-*')"
if [[ -n "$server" ]]; then
    echo "- **Instances:** the \`faro-server\` binaries for Linux (glibc 2.41 or newer, as in Debian 13), each with its third-party licences (\`-third-party.txt\`). No container image is made for a development build. See [SELF-HOSTING.md]($docs/SELF-HOSTING.md)."
fi
echo
echo "None of these files is on the update channel. SHA-256 checksums:"
echo
echo '```'
cat "$dist/SHA256SUMS"
echo '```'
