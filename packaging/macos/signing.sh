#!/usr/bin/env bash
# Sourced by build-macos.sh. Credentials stay in the notarytool keychain profile.

macos_signing_setup() {
    if { [ -n "${KHANDAQ_MACOS_APP_IDENTITY:-}" ] && [ -z "${KHANDAQ_MACOS_INSTALLER_IDENTITY:-}" ]; } ||
       { [ -z "${KHANDAQ_MACOS_APP_IDENTITY:-}" ] && [ -n "${KHANDAQ_MACOS_INSTALLER_IDENTITY:-}" ]; }; then
        echo "set both KHANDAQ_MACOS_APP_IDENTITY and KHANDAQ_MACOS_INSTALLER_IDENTITY" >&2
        return 1
    fi
    if { [ "${KHANDAQ_RELEASE_BUILD:-0}" = 1 ] || [ -n "${KHANDAQ_MACOS_NOTARY_PROFILE:-}" ]; } &&
       [ -z "${KHANDAQ_MACOS_APP_IDENTITY:-}" ]; then
        echo "Developer ID application and installer identities are required for this build" >&2
        return 1
    fi
    if [ "${KHANDAQ_RELEASE_BUILD:-0}" = 1 ] && [ -z "${KHANDAQ_MACOS_NOTARY_PROFILE:-}" ]; then
        echo "KHANDAQ_MACOS_NOTARY_PROFILE must name a notarytool keychain profile for a public release" >&2
        return 1
    fi
}

macos_sign_code() {
    local target=$1
    local entitlements=${2:-}
    local args=(--force --sign "$KHANDAQ_MACOS_APP_IDENTITY" --options runtime --timestamp)
    if [ -n "$entitlements" ]; then
        args+=(--entitlements "$entitlements")
    fi
    local output
    local result=0
    output=$(codesign "${args[@]}" "$target" 2>&1) || result=$?
    [ -z "$output" ] || printf '%s\n' "$output" >&2
    if [ "$result" -ne 0 ]; then
        [[ "$output" = *"timestamps differ by "* ]] || return "$result"
        echo "Retrying timestamped signing after the keychain approval delay" >&2
        codesign "${args[@]}" "$target"
    fi
    macos_verify_code "$target"
}

macos_verify_code() {
    local target=$1
    codesign --verify --strict "$target"
    local details
    details=$(codesign --display --verbose=2 "$target" 2>&1)
    if ! printf '%s\n' "$details" | grep -q '^Authority=Developer ID Application:'; then
        echo "a Developer ID Application signature is required on $target" >&2
        return 1
    fi
    if [[ "$KHANDAQ_MACOS_APP_IDENTITY" = "Developer ID Application:"* ]]; then
        if ! printf '%s\n' "$details" | grep -Fxq "Authority=$KHANDAQ_MACOS_APP_IDENTITY"; then
            echo "the signature identity differs from KHANDAQ_MACOS_APP_IDENTITY on $target" >&2
            return 1
        fi
    else
        # codesign also accepts a certificate SHA-1 identity hash.
        if ! [[ "$KHANDAQ_MACOS_APP_IDENTITY" =~ ^[[:xdigit:]]{40}$ ]]; then
            echo "use a full Developer ID Application name or 40-digit identity hash" >&2
            return 1
        fi
        codesign --verify --strict --test-requirement "=certificate leaf = H\"$KHANDAQ_MACOS_APP_IDENTITY\"" "$target"
    fi
}

macos_notarize() {
    local archive=$1
    local record=$2
    local result=0
    xcrun notarytool submit "$archive" --keychain-profile "$KHANDAQ_MACOS_NOTARY_PROFILE" \
        --wait --timeout 30m --output-format json >"$record" || result=$?
    while [ "$result" -eq 124 ]; do
        local submission_id
        submission_id=$(plutil -extract id raw -o - "$record") || return 1
        echo "Apple is still processing submission $submission_id; continuing to wait" >&2
        result=0
        xcrun notarytool wait "$submission_id" --keychain-profile "$KHANDAQ_MACOS_NOTARY_PROFILE" \
            --timeout 30m --output-format json >"$record" || result=$?
    done
    [ "$result" -eq 0 ] || return "$result"
    local status
    status=$(plutil -extract status raw -o - "$record")
    if [ "$status" != Accepted ]; then
        cat "$record" >&2
        echo "Apple notarization returned $status; use its submission id to retrieve the notarytool log" >&2
        return 1
    fi
}

macos_staple() {
    xcrun stapler staple "$1"
    xcrun stapler validate "$1"
}
