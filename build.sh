#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Preset names (defined in CMakeUserPresets.json)
PRESET_APP="local-dongle"
PRESET_DEBUG="local-dongle-debug"
# Build output directories
BUILD_APP="build"
BUILD_DEBUG="build_debug"

# J-Link executable (override with JLINK=/path/to/JLinkExe)
JLINK="${JLINK:-/Applications/SEGGER/JLink/JLinkExe}"

# Colors
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

info()  { echo -e "${CYAN}==> $*${NC}"; }
cmd()   { echo -e "${YELLOW}  $ $*${NC}"; }
ok()    { echo -e "${GREEN}OK  $*${NC}"; }
warn()  { echo -e "${YELLOW}WARN $*${NC}"; }
die()   { echo -e "${RED}ERR  $*${NC}" >&2; exit 1; }

# ── helpers ──────────────────────────────────────────────────────────────────

# Returns 0 (true) when KEY_NEX_DEV is set to a truthy value.
_is_dev_mode() {
    case "${KEY_NEX_DEV:-}" in
        1|true|yes|y|on|ON|TRUE|YES|Y) return 0 ;;
        *) return 1 ;;
    esac
}

print_cmake_cmd() {
    local preset=$1
    python3 - "$preset" "$SCRIPT_DIR" <<'PYEOF'
import json, sys, os

preset_name, src_dir = sys.argv[1], sys.argv[2]

presets = {}
for fname in ["CMakePresets.json", "CMakeUserPresets.json"]:
    path = os.path.join(src_dir, fname)
    if os.path.exists(path):
        with open(path) as f:
            for p in json.load(f).get("configurePresets", []):
                presets[p["name"]] = p

EMPTY = {"env": {}, "cache": {}, "generator": "", "toolchain": "", "binaryDir": ""}

def resolve(name, seen=None):
    seen = seen or set()
    if name in seen:
        return dict(EMPTY)
    if name not in presets:
        sys.exit(
            f"error: preset '{name}' not found in CMakePresets.json / "
            f"CMakeUserPresets.json (have: {', '.join(sorted(presets)) or 'none'})"
        )
    seen.add(name)
    p = presets[name]
    r = dict(EMPTY)
    r["env"], r["cache"] = {}, {}
    for parent in ([p["inherits"]] if isinstance(p.get("inherits"), str) else p.get("inherits", [])):
        pr = resolve(parent, seen)
        for k in ("env", "cache"):
            r[k].update(pr[k])
        for k in ("generator", "toolchain", "binaryDir"):
            r[k] = pr[k] or r[k]
    r["env"].update(p.get("environment", {}))
    r["cache"].update(p.get("cacheVariables", {}))
    r["generator"] = p.get("generator",     r["generator"])
    r["toolchain"] = p.get("toolchainFile", r["toolchain"])
    r["binaryDir"] = p.get("binaryDir",     r["binaryDir"])
    return r

def s(v):
    return str(v).replace("${sourceDir}", src_dir)

r = resolve(preset_name)

# Print env exports
for k, v in r["env"].items():
    if v:
        print(f"export {k}={s(v)}")

# Build cmake command parts
parts = ["cmake"]
if r["generator"]:
    parts.append(f'-G "{r["generator"]}"')
if r["binaryDir"]:
    parts.append(f"-B {s(r['binaryDir'])}")
if r["toolchain"]:
    parts.append(f"-DCMAKE_TOOLCHAIN_FILE={s(r['toolchain'])}")
for k, v in r["cache"].items():
    if k != "CMAKE_TOOLCHAIN_FILE":
        parts.append(f"-D{k}={s(v)}")
parts.append(src_dir)

print(" \\\n    ".join(parts))
PYEOF
}

configure() {
    local preset=$1 build_dir=$2
    info "Configure: $preset"
    echo -e "${YELLOW}Full cmake command:${NC}"
    print_cmake_cmd "$preset" | sed 's/^/  /'
    echo ""
    cmake --preset "$preset"
}

build_preset() {
    local preset=$1 build_dir=$2
    [ -f "$build_dir/build.ninja" ] || configure "$preset" "$build_dir"
    info "Build: $preset"
    cmd "cmake --build --preset $preset"
    cmake --build --preset "$preset"
}

run_qemu() {
    local build_dir=$1
    info "Run tests: $build_dir"
    cmd "cmake --build $build_dir --target run"
    cmake --build "$build_dir" --target run
}

# Flash via J-Link SWD (developer / debug builds only).
_jlink_flash() {
    local hex="$1"
    command -v "$JLINK" >/dev/null 2>&1 || [ -x "$JLINK" ] || \
        die "JLinkExe not found: '$JLINK'. Install SEGGER J-Link or set JLINK=/path/to/JLinkExe"
    local script
    script=$(mktemp /tmp/jlink_flash_XXXXXX.jlink)
    # Debug firmware links at 0x0 (CONFIG_FLASH_LOAD_OFFSET=0x0): the Cortex-M
    # vector table is at the natural reset address — no MBR or boot stub needed.
    # No standalone 'erase' (full chip erase): loadfile sector-erases what it
    # programs, and a chip erase would wipe the littlefs storage partition —
    # losing the FIDO attestation key/cert, PIN, and all credentials on every
    # dev flash (re-provision with lib/provision_fido_attestation.py if that
    # ever happens).
    printf 'connect\nhalt\nloadfile %s\nr\ng\nexit\n' "$hex" > "$script"
    info "Flashing $hex via J-Link SWD"
    "$JLINK" -device nRF52840_xxAA -if SWD -speed 4000 -autoconnect 1 \
        -CommanderScript "$script"
    rm -f "$script"
    ok "Flashed. Open JLinkRTTClient for RTT logs."
    info "Plug the dongle USB port into your Mac to see the FIDO2 HID device."
}

# Build a DFU package and flash via the Nordic USB bootloader.
_dfu_flash() {
    local port="${KEYNEX_PORT:-/dev/tty.usbmodem*}"
    local version
    version=$(grep -Eo 'VERSION_MAJOR=[0-9]+' prj.conf | cut -d= -f2).$(grep -Eo 'VERSION_MINOR=[0-9]+' prj.conf | cut -d= -f2).$(grep -Eo 'VERSION_PATCH=[0-9]+' prj.conf | cut -d= -f2)
    local pkg="keynex-v${version}.zip"
    info "Generating DFU package: $pkg"
    nrfutil nrf5sdk-tools pkg generate \
        --hw-version 52 \
        --sd-req 0x00 \
        --application "$BUILD_APP/zephyr/zephyr.hex" \
        --application-version 1 \
        "$pkg"
    ok "DFU package: $pkg"
    info "Flashing via nrfutil (port: $port)"
    info "Hold the button while plugging in to enter DFU mode"
    # shellcheck disable=SC2086
    nrfutil nrf5sdk-tools dfu usb-serial -pkg "$pkg" -p $port
}

# ── tasks ────────────────────────────────────────────────────────────────────

task_build() {
    build_preset "$PRESET_APP" "$BUILD_APP"
    ok "Firmware: $BUILD_APP/zephyr/zephyr.hex"
}

# v2: the solo1-era QEMU suites (crypto/storage backends) were removed with
# solo1. Core protocol/applet coverage now comes from canokey-core's own
# cmocka suite, run natively on the host.
task_test() {
    info "canokey-core host unit tests"
    ( cd lib/canokey-core &&
      cmake -B build-host -DENABLE_TESTS=ON >/dev/null &&
      cmake --build build-host -j8 >/dev/null &&
      cd build-host && ctest --output-on-failure )
    ok "canokey-core tests passed"
}

task_test_conformance() {
    ./lib/ctap2-test-tool-run.sh "$@"
}

task_debug() {
    build_preset "$PRESET_DEBUG" "$BUILD_DEBUG"
    ok "Debug firmware: $BUILD_DEBUG/zephyr/zephyr.elf"
    info "Flash:  KEY_NEX_DEV=1 ./build.sh flash"
    info "RTT:    JLinkRTTClient"
    info "GDB:    $JLINK GDBServer -device nRF52840_xxAA -if SWD -speed 4000 -port 3333 -nogui"
}

# Combined flash task — mode selected by KEY_NEX_DEV:
#   KEY_NEX_DEV=1 ./build.sh flash   → debug build + J-Link SWD flash
#   ./build.sh flash                  → production build + DFU bootloader flash
task_flash() {
    if _is_dev_mode; then
        info "KEY_NEX_DEV=ON — building debug firmware and flashing via J-Link"
        build_preset "$PRESET_DEBUG" "$BUILD_DEBUG"
        ok "Debug firmware: $BUILD_DEBUG/zephyr/zephyr.elf"
        _jlink_flash "$BUILD_DEBUG/zephyr/zephyr.hex"
    else
        info "KEY_NEX_DEV=OFF — building production firmware and flashing via DFU"
        task_build
        _dfu_flash
    fi
}

task_dfu() {
    task_build
    local version
    version=$(grep -Eo 'VERSION_MAJOR=[0-9]+' prj.conf | cut -d= -f2).$(grep -Eo 'VERSION_MINOR=[0-9]+' prj.conf | cut -d= -f2).$(grep -Eo 'VERSION_PATCH=[0-9]+' prj.conf | cut -d= -f2)
    local pkg="keynex-v${version}.zip"
    info "Generating DFU package: $pkg"
    nrfutil nrf5sdk-tools pkg generate \
        --hw-version 52 \
        --sd-req 0x00 \
        --application "$BUILD_APP/zephyr/zephyr.hex" \
        --application-version 1 \
        "$pkg"
    ok "DFU package: $pkg"
}

task_clean() {
    info "Cleaning build directories"
    rm -rf "$BUILD_APP" "$BUILD_DEBUG" "lib/canokey-core/build-host"
    ok "Clean done"
}

task_help() {
    echo ""
    echo "Usage: ./build.sh <task>"
    echo "       KEY_NEX_DEV=1 ./build.sh <task>   (developer / debug mode)"
    echo ""
    echo "Tasks:"
    echo "  build                 Build production firmware (nRF52840 Dongle)"
    echo "  debug                 Build debug firmware (RTT logging, no APPROTECT)"
    echo "  flash                 Build + flash to device"
    echo "                          KEY_NEX_DEV=0 (default): DFU bootloader"
    echo "                          KEY_NEX_DEV=1:           J-Link SWD"
    echo "  dfu                   Build + generate nrfutil DFU package (no flash)"
    echo "  test                  Run canokey-core unit tests on the host"
    echo "  test-conformance      Run CTAP2-test-tool conformance suite against attached KeyNex"
    echo "                          WARNING: irreversibly deletes all credentials on the device"
    echo "  clean                 Remove all build directories"
    echo ""
    echo "Environment:"
    echo "  KEY_NEX_DEV           1/true → developer build (RTT, no APPROTECT, J-Link)"
    echo "  KEYNEX_PORT           Serial port for DFU flashing (default: /dev/tty.usbmodem*)"
    echo "  JLINK                 Path to JLinkExe (default: /Applications/SEGGER/JLink/JLinkExe)"
    echo ""
    echo "Examples:"
    echo "  ./build.sh build"
    echo "  ./build.sh flash                          # production — DFU bootloader"
    echo "  KEY_NEX_DEV=1 ./build.sh flash            # developer — J-Link SWD"
    echo "  KEY_NEX_DEV=1 ./build.sh debug            # build debug firmware only"
    echo "  KEYNEX_PORT=/dev/ttyACM0 ./build.sh flash"
    echo "  JLINK=/usr/bin/JLinkExe KEY_NEX_DEV=1 ./build.sh flash"
    echo "  ./build.sh test"
    echo ""
}

# ── dispatch ─────────────────────────────────────────────────────────────────

case "${1:-help}" in
    build)                task_build ;;
    test)                 task_test ;;
    test-conformance)     shift; task_test_conformance "$@" ;;
    dfu)                  task_dfu ;;
    flash)                task_flash ;;
    debug)                task_debug ;;
    clean)                task_clean ;;
    help|--help|-h)       task_help ;;
    *)                    die "Unknown task: $1. Run './build.sh help' for usage." ;;
esac
