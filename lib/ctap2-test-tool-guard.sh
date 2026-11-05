#!/usr/bin/env bash
# Pure parsing/validation library for CTAP2-test-tool's device-listing output.
# Sourced by lib/ctap2-test-tool-run.sh and lib/ctap2-test-tool-guard.test.sh.

readonly KEYNEX_VID_PID="1209:5070"

# check_single_keynex_device OUTPUT
#
# OUTPUT is the captured stdout of:
#   bazel run //:fido2_conformance -- --token_path=
# (CTAP2-test-tool's device listing, printed when --token_path is empty).
#
# Returns 0 if OUTPUT lists exactly one FIDO2 device and its VID/PID matches
# $KEYNEX_VID_PID. Otherwise prints an error to stderr and returns 1.
check_single_keynex_device() {
    local output="$1"
    local count
    count=$(grep -c '^Found device$' <<<"$output" || true)

    if [ "$count" -eq 0 ]; then
        echo "ERR  No FIDO2 device found. Plug in the KeyNex device under test." >&2
        return 1
    fi

    if [ "$count" -gt 1 ]; then
        echo "ERR  $count FIDO2 devices found. Unplug all but the KeyNex device under test." >&2
        return 1
    fi

    local vidpid
    vidpid=$(grep -o 'VID/PID *: [0-9a-f]*:[0-9a-f]*' <<<"$output" | awk '{print $NF}' || true)

    if [ "$vidpid" != "$KEYNEX_VID_PID" ]; then
        echo "ERR  Attached device VID/PID is $vidpid, expected $KEYNEX_VID_PID (KeyNex). Refusing to run." >&2
        return 1
    fi
    return 0
}
