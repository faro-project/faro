#!/bin/bash
# Checks what the Android project must say, so a regenerated project
# (`tauri android init`) that lost it is caught (docs/ALLY-APP.md §6.4.3):
#
# - minSdk 30 (Android 11), as the member's app;
# - backups off: `allowBackup="false"` and data-extraction rules that
#   exclude everything, so the secrets file never leaves the phone (§9.6);
# - the `faro-ally` link filter (VIEW, BROWSABLE, DEFAULT) on the one
#   activity, which is `singleTask` so a link reaches the running app;
# - cleartext traffic only through the debug build's placeholder.
#
#   apps/ally/scripts/check-android.sh
set -euo pipefail

cd "$(dirname "$0")/../src-tauri/gen/android/app"
manifest=src/main/AndroidManifest.xml
rules=src/main/res/xml/data_extraction_rules.xml
status=0

fail() {
    echo "check-android: $*" >&2
    status=1
}

grep -Eq '^[[:space:]]*minSdk = 30[[:space:]]*$' build.gradle.kts \
    || fail "build.gradle.kts: minSdk must be 30"
grep -Fq 'android:allowBackup="false"' "$manifest" \
    || fail "$manifest: android:allowBackup must be false"
grep -Fq 'android:dataExtractionRules="@xml/data_extraction_rules"' "$manifest" \
    || fail "$manifest: dataExtractionRules must name @xml/data_extraction_rules"
grep -Fq 'android:launchMode="singleTask"' "$manifest" \
    || fail "$manifest: the activity must be singleTask"
grep -Fq 'android:scheme="faro-ally"' "$manifest" \
    || fail "$manifest: no link filter for the faro-ally scheme"
for needed in android.intent.action.VIEW android.intent.category.BROWSABLE android.intent.category.DEFAULT; do
    grep -Fq "$needed" "$manifest" || fail "$manifest: the link filter lacks $needed"
done
grep -Fq 'android:usesCleartextTraffic="${usesCleartextTraffic}"' "$manifest" \
    || fail "$manifest: cleartext traffic must come from the build type's placeholder"
grep -Fq 'manifestPlaceholders["usesCleartextTraffic"] = "false"' build.gradle.kts \
    || fail "build.gradle.kts: cleartext traffic must default to false"

# Both kinds of backup, for both rules: every domain excluded.
for section in cloud-backup device-transfer; do
    for domain in root file database sharedpref external; do
        awk -v s="$section" -v d="$domain" '
            $0 ~ "<" s ">" { inside = 1 }
            $0 ~ "</" s ">" { inside = 0 }
            inside && index($0, "<exclude domain=\"" d "\"") { found = 1 }
            END { exit !found }' "$rules" \
            || fail "$rules: $section must exclude $domain"
    done
done
if grep -Eq '<include' "$rules"; then
    fail "$rules: nothing may be included"
fi

exit "$status"
