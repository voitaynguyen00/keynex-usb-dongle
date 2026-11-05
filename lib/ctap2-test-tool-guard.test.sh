#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/ctap2-test-tool-guard.sh
source "$SCRIPT_DIR/ctap2-test-tool-guard.sh"

pass=0
fail=0

assert_guard() {
    local name="$1" input="$2" expect_status="$3"
    local status=0
    check_single_keynex_device "$input" >/dev/null 2>&1 || status=$?
    if [ "$status" -eq "$expect_status" ]; then
        echo "PASS $name"
        pass=$((pass + 1))
    else
        echo "FAIL $name (expected status $expect_status, got $status)"
        fail=$((fail + 1))
    fi
}

# assert_guard_msg NAME INPUT EXPECT_STATUS EXPECT_STDERR_SUBSTRING
#
# Like assert_guard, but also captures stderr and verifies it is non-empty
# and contains EXPECT_STDERR_SUBSTRING. This is what catches bugs where the
# function's exit status happens to match by accident (e.g. a `set -e`
# abort under pipefail) while the intended error message never printed.
assert_guard_msg() {
    local name="$1" input="$2" expect_status="$3" expect_substring="$4"
    local status=0
    local stderr_out
    stderr_out=$(check_single_keynex_device "$input" 2>&1 >/dev/null) || status=$?

    if [ "$status" -ne "$expect_status" ]; then
        echo "FAIL $name (expected status $expect_status, got $status)"
        fail=$((fail + 1))
        return
    fi

    if [ -z "$stderr_out" ]; then
        echo "FAIL $name (expected non-empty stderr message, got none)"
        fail=$((fail + 1))
        return
    fi

    case "$stderr_out" in
    *"$expect_substring"*)
        echo "PASS $name"
        pass=$((pass + 1))
        ;;
    *)
        echo "FAIL $name (stderr did not contain '$expect_substring': $stderr_out)"
        fail=$((fail + 1))
        ;;
    esac
}

NO_DEVICES="Please add the --token_path flag for one of these devices:"

ONE_MATCH="Found device
  VID/PID     : 1209:5070
  Page/Usage  : 0xf1d0/0x0001 (61904/1)
  Manufacturer: KeyNex
  Product     : KeyNex Security Key
  S/N         :
  Path        : /dev/hidraw4
"

ONE_MISMATCH="Found device
  VID/PID     : dead:beef
  Page/Usage  : 0xf1d0/0x0001 (61904/1)
  Manufacturer: Other Vendor
  Product     : Other Key
  S/N         :
  Path        : /dev/hidraw4
"

TWO_DEVICES="Found device
  VID/PID     : 1209:5070
  Page/Usage  : 0xf1d0/0x0001 (61904/1)
  Manufacturer: KeyNex
  Product     : KeyNex Security Key
  S/N         :
  Path        : /dev/hidraw4

Found device
  VID/PID     : dead:beef
  Page/Usage  : 0xf1d0/0x0001 (61904/1)
  Manufacturer: Other Vendor
  Product     : Other Key
  S/N         :
  Path        : /dev/hidraw5
"

# Malformed: a single "Found device" block with no VID/PID line at all.
# Regression fixture for the pipefail bug: under `set -euo pipefail`, the
# `grep -o ... | awk ...` extraction pipeline used to abort the whole
# script here (grep finds no match -> exits non-zero -> pipefail propagates)
# instead of falling through to the mismatch-message branch.
ONE_MISSING_VIDPID="Found device
  Page/Usage  : 0xf1d0/0x0001 (61904/1)
  Manufacturer: KeyNex
  Product     : KeyNex Security Key
  S/N         :
  Path        : /dev/hidraw4
"

assert_guard "zero devices -> reject"              "$NO_DEVICES"         1
assert_guard "one matching device -> accept"        "$ONE_MATCH"          0
assert_guard_msg "one mismatched device -> reject"  "$ONE_MISMATCH"  1 "Refusing to run"
assert_guard "two devices -> reject"                "$TWO_DEVICES"        1
assert_guard_msg "one device missing VID/PID -> reject, no abort" "$ONE_MISSING_VIDPID" 1 "Refusing to run"

echo ""
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
