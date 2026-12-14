#!/bin/bash
# Checks what the Android project must say, so a regenerated project
# (`tauri android init`) that lost it is caught (docs/ALLY-APP.md §6.4.3):
#
# - minSdk 30 (Android 11), as the member's app;
# - backups off: `allowBackup="false"` and data-extraction rules that
#   exclude everything, so the secrets file never leaves the phone (§9.6);
# - the `faro-ally` link filter (VIEW, BROWSABLE, DEFAULT) on the one
#   activity, which is `singleTask` so a link reaches the running app;
# - cleartext traffic only through the debug build's placeholder;
# - the window's background is the pages' own, by day and by night, and the
#   web view is transparent until its page has drawn, so the app starts and
#   reloads without a flash of white (`--bg` in web/src/app.css is the
#   colour; the two are compared);
# - the launcher icon is the Faro app's lighthouse on charcoal, not Tauri's
#   default icon;
# - no resource file has "--" inside a comment, which stops the build;
# - push (the plugin in apps/ally/plugins/push/android): Firebase makes no
#   token until the person turns push on, no google-services.json is in the
#   tree (Firebase's options are given when the app is built), and the two
#   notification channels have the ids the relay names in each send.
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

# The window behind the pages. app.css gives `--bg` three times: the light
# theme first, then the dark one twice (the system's choice and the page's).
css=../../../../../../web/src/app.css
activity=src/main/java/org/faro_project/ally/MainActivity.kt
page_bg() {
    grep -Eo -e '--bg: #[0-9a-fA-F]{6};' "$css" | sed -n "$1p" | grep -Eo '[0-9a-fA-F]{6}' \
        | tr '[:lower:]' '[:upper:]'
}
window_bg() {
    grep -Eo '<color name="page_background">#FF[0-9a-fA-F]{6}</color>' "$1" 2>/dev/null \
        | grep -Eo '#FF[0-9a-fA-F]{6}' | cut -c4- | tr '[:lower:]' '[:upper:]'
}
for theme in values:1 values-night:2; do
    dir=src/main/res/${theme%%:*}
    grep -Fq '<item name="android:windowBackground">@color/page_background</item>' \
        "$dir/themes.xml" \
        || fail "$dir/themes.xml: the window's background must be @color/page_background"
    want=$(page_bg "${theme##*:}")
    have=$(window_bg "$dir/colors.xml")
    [ -n "$want" ] && [ "$have" = "$want" ] \
        || fail "$dir/colors.xml: page_background is '#$have', and the pages' --bg is '#$want'"
done
grep -Fq 'webView.setBackgroundColor(Color.TRANSPARENT)' "$activity" \
    || fail "$activity: the web view must be transparent until its page has drawn"

# Push (ALLY-APP.md §6.4.3). `push` is the plugin's Android half.
push=../../../../plugins/push/android
push_manifest=$push/src/main/AndroidManifest.xml
fcm_kt=$push/src/main/java/org/faro_project/ally/push/Fcm.kt
relay_fcm=../../../../../../relay/src/fcm.rs
# The meta-data's name, then its value on the next line.
grep -A1 -F 'android:name="firebase_messaging_auto_init_enabled"' "$push_manifest" \
    | grep -Fq 'android:value="false"' \
    || fail "$push_manifest: firebase_messaging_auto_init_enabled must be false"
grep -Fq 'android:name="org.faro_project.ally.push.PushService"' "$push_manifest" \
    || fail "$push_manifest: the messaging service is missing"
grep -Fq 'android.permission.POST_NOTIFICATIONS' "$push_manifest" \
    || fail "$push_manifest: POST_NOTIFICATIONS is missing"
if [ -n "$(find ../../../.. -name google-services.json -not -path '*/node_modules/*' -not -path '*/target/*' -not -path '*/build/*')" ]; then
    fail "a google-services.json is in apps/ally: Firebase's options are given at build time (FARO_ALLY_FCM_*)"
fi
# The channel ids: `const CHANNEL_URGENT: &str = "urgent";` in the relay,
# `const val CHANNEL_URGENT = "urgent"` in the app.
for channel in CHANNEL_URGENT CHANNEL_OTHER; do
    theirs=$(grep -E "^const $channel: &str = \"[a-z]+\";" "$relay_fcm" | grep -Eo '"[a-z]+"' || true)
    ours=$(grep -E "^  const val $channel = \"[a-z]+\"" "$fcm_kt" | grep -Eo '"[a-z]+"' || true)
    [ -n "$theirs" ] && [ "$ours" = "$theirs" ] \
        || fail "$fcm_kt: $channel is $ours, and the relay's is $theirs"
done

# The launcher icon: the lighthouse on charcoal, not Tauri's own icon, which
# `tauri android init` puts back as PNGs in the mipmap folders.
icon=src/main/res/mipmap-anydpi-v26/ic_launcher.xml
for layer in 'background android:drawable="@color/ic_launcher_background"' \
    'foreground android:drawable="@drawable/ic_launcher_foreground"' \
    'monochrome android:drawable="@drawable/ic_launcher_monochrome"'; do
    grep -Fq "<$layer" "$icon" 2>/dev/null || fail "$icon: the launcher icon lacks <$layer>"
done
grep -Fq '<color name="ic_launcher_background">#FF181818</color>' src/main/res/values/colors.xml \
    || fail "src/main/res/values/colors.xml: ic_launcher_background must be #FF181818 (charcoal)"
faro_icon=../../../../../android/app/src/main/res/drawable
for drawing in ic_launcher_foreground ic_launcher_monochrome; do
    # The same paths as the Faro app's icon; only the comment at the top differs.
    if [ "$(grep -F 'android:pathData' "src/main/res/drawable/$drawing.xml" 2>/dev/null)" \
        != "$(grep -F 'android:pathData' "$faro_icon/$drawing.xml")" ]; then
        fail "src/main/res/drawable/$drawing.xml: not the Faro app's drawing ($faro_icon/$drawing.xml)"
    fi
done
if [ -n "$(find src/main/res -name 'ic_launcher*.png')" ]; then
    fail "src/main/res: launcher icon PNGs are back (Tauri's default icon); the icon is the adaptive one"
fi

# The resource compiler refuses "--" inside an XML comment, and a comment
# that names a CSS variable has one. The build would say so, minutes later.
while IFS= read -r file; do
    if sed -e 's/<!--//g' -e 's/-->//g' "$file" | grep -q -e '--'; then
        fail "$file: \"--\" can't be written inside an XML comment"
    fi
done < <(find src/main/res src/main/AndroidManifest.xml "$push/src/main" -name '*.xml')

exit "$status"
