#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL_DIR="$SCRIPT_DIR/ctap2-test-tool"

# shellcheck source=lib/ctap2-test-tool-guard.sh
source "$SCRIPT_DIR/ctap2-test-tool-guard.sh"

info() { echo -e "\033[0;36m==> $*\033[0m"; }
warn() { echo -e "\033[1;33mWARN $*\033[0m"; }
die()  { echo -e "\033[0;31mERR  $*\033[0m" >&2; exit 1; }

BAZEL="$(command -v bazel || command -v bazelisk || true)"
[ -n "$BAZEL" ] || die "bazel (or bazelisk) not found on PATH. Install with: brew install bazelisk"

# CTAP2-test-tool's WORKSPACE predates Bazel 8's rules_cc autoload requirement,
# and the newest Bazel releases default to bzlmod, which this project doesn't use.
export USE_BAZEL_VERSION="${USE_BAZEL_VERSION:-7.4.1}"
BAZEL_FLAGS=(--noenable_bzlmod)

if [ "$(uname)" = "Darwin" ]; then
    BAZEL_FLAGS+=(
        # Keep BoringSSL isolated from any stray non-Homebrew-managed
        # /usr/local/include/openssl headers that shadow its vendored ones.
        --sandbox_block_path=/usr/local/include
        # src/monitors/monitor.cc uses std::filesystem, whose libc++
        # availability annotations require targeting macOS 10.15+.
        --copt=-mmacosx-version-min=10.15
        --host_copt=-mmacosx-version-min=10.15
        --linkopt=-mmacosx-version-min=10.15
        --host_linkopt=-mmacosx-version-min=10.15
    )
fi

cd "$TOOL_DIR"

info "Checking for attached FIDO2 devices..."
device_list="$("$BAZEL" run "${BAZEL_FLAGS[@]}" //:fido2_conformance -- --token_path=)"
echo "$device_list"

check_single_keynex_device "$device_list" || exit 1

warn "This will IRREVERSIBLY DELETE ALL CREDENTIALS on the attached KeyNex device."
warn "Only run this against a disposable/test device — never your daily-use key."
read -r -p "Type 'yes' to continue: " confirm
[ "$confirm" = "yes" ] || die "Aborted."

info "Running CTAP2 conformance suite..."
"$BAZEL" run "${BAZEL_FLAGS[@]}" //:fido2_conformance -- --token_path=_ "$@"
