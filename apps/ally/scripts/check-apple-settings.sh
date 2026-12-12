#!/bin/bash
# Checks that the iPhone project takes its push environment and team from
# build settings, so a release is not made by editing files by hand
# (docs/ALLY-APP-PLAN.md WP30):
#
# - the entitlements file says `$(APS_ENVIRONMENT)`, not a fixed word;
# - the project sets it to `development` for debug and `production` for
#   release;
# - the team id is not committed (a build passes DEVELOPMENT_TEAM).
set -euo pipefail

cd "$(dirname "$0")/../src-tauri/gen/apple"
status=0
fail() {
    echo "check-apple-settings: $*" >&2
    status=1
}

grep -Fq '<string>$(APS_ENVIRONMENT)</string>' faro-ally-app_iOS/faro-ally-app_iOS.entitlements \
    || fail "the entitlements must say \$(APS_ENVIRONMENT)"
grep -Eq 'APS_ENVIRONMENT:[[:space:]]*development' project.yml \
    || fail "project.yml must set APS_ENVIRONMENT to development"
grep -Eq 'APS_ENVIRONMENT:[[:space:]]*production' project.yml \
    || fail "project.yml must set APS_ENVIRONMENT to production for release"
if grep -Eq 'DEVELOPMENT_TEAM[^:=]*[:=][[:space:]]*"?[A-Z0-9]{10}"?' project.yml faro-ally-app.xcodeproj/project.pbxproj; then
    fail "a team id is committed: pass DEVELOPMENT_TEAM to the build instead"
fi
# What the project file says must be what project.yml says.
count="$(grep -c 'APS_ENVIRONMENT = ' faro-ally-app.xcodeproj/project.pbxproj || true)"
(( count >= 2 )) || fail "project.pbxproj lacks APS_ENVIRONMENT for both configurations (run xcodegen)"
grep -Eq 'APS_ENVIRONMENT = production;' faro-ally-app.xcodeproj/project.pbxproj \
    || fail "project.pbxproj: release must be production"

exit "$status"
