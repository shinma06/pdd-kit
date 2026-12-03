#!/usr/bin/env bash
# Installs the pinned Verus release (verus-toolchain.json) and prints the path of the resolved
# `verus` binary on stdout (all progress goes to stderr).
#
#   pdd-install-verus.sh [--toolchain <path/to/verus-toolchain.json>]
#
#   PDD_VERUS_BIN=<path>             use this binary as is (nothing is downloaded or installed)
#   PDD_VERUS_TOOLCHAIN_JSON=<path>  toolchain manifest (default: verus-toolchain.json next to
#                                    this script; --toolchain wins over the variable)
#   PDD_VERUS_CACHE_DIR=<dir>        cache root (default: $HOME/.cache/pdd-verus)
#
# The zip is verified against the pinned SHA-256 before it is unpacked. The pinned rustc is
# installed as its own `<rustc_version>-<target>` rustup toolchain with the minimal profile; the
# default toolchain is never changed. Re-running is idempotent.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="${PDD_VERUS_TOOLCHAIN_JSON:-${SCRIPT_DIR}/verus-toolchain.json}"

log() { echo "pdd-install-verus: $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --toolchain)
            [[ $# -ge 2 ]] || die "--toolchain needs a path"
            MANIFEST="$2"
            shift 2
            ;;
        --toolchain=*)
            MANIFEST="${1#--toolchain=}"
            shift
            ;;
        -h | --help)
            sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

if [[ -n "${PDD_VERUS_BIN:-}" ]]; then
    [[ -x "${PDD_VERUS_BIN}" ]] || die "PDD_VERUS_BIN is not executable: ${PDD_VERUS_BIN}"
    log "using PDD_VERUS_BIN"
    echo "${PDD_VERUS_BIN}"
    exit 0
fi

[[ -f "${MANIFEST}" ]] || die "toolchain manifest not found: ${MANIFEST}"

manifest_field() { # <python expression over `m` and `asset`>
    python3 -I - "${MANIFEST}" "${HOST_KEY}" "$1" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
asset = m["assets"].get(sys.argv[2], {})
print(eval(sys.argv[3], {"m": m, "asset": asset}))
PY
}

case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) HOST_KEY=arm64-macos ;;
    Linux-x86_64) HOST_KEY=x86-linux ;;
    Linux-aarch64 | Linux-arm64) HOST_KEY=arm64-linux ;;
    MINGW*-x86_64 | MSYS*-x86_64 | CYGWIN*-x86_64) HOST_KEY=x86-win ;;
    *) die "no pinned Verus asset for host $(uname -s)-$(uname -m); set PDD_VERUS_BIN" ;;
esac

VERUS_VERSION="$(manifest_field 'm["verus_version"]')"
RUSTC_VERSION="$(manifest_field 'm["rustc_version"]')"
ASSET_FILE="$(manifest_field 'asset["file"]')"
ASSET_URL="$(manifest_field 'asset["url"]')"
ASSET_SHA="$(manifest_field 'asset["sha256"]')"
RUST_TARGET="$(manifest_field 'asset["rust_target"]')"

CACHE_ROOT="${PDD_VERUS_CACHE_DIR:-${HOME}/.cache/pdd-verus}/${VERUS_VERSION}"
UNPACK_DIR="${CACHE_ROOT}/unpacked"
EXE="verus"
[[ "${HOST_KEY}" == x86-win ]] && EXE="verus.exe"
VERUS_BIN="${UNPACK_DIR}/verus-${HOST_KEY}/${EXE}"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

if [[ ! -x "${VERUS_BIN}" ]]; then
    mkdir -p "${CACHE_ROOT}"
    ZIP="${CACHE_ROOT}/${ASSET_FILE}"
    TMP_ZIP=""
    TMP_UNPACK=""
    cleanup() {
        if [[ -n "${TMP_ZIP}" ]]; then rm -f "${TMP_ZIP}"; fi
        if [[ -n "${TMP_UNPACK}" ]]; then rm -rf "${TMP_UNPACK}"; fi
    }
    trap cleanup EXIT

    if [[ ! -f "${ZIP}" || "$(sha256_of "${ZIP}")" != "${ASSET_SHA}" ]]; then
        TMP_ZIP="${ZIP}.part.$$"
        log "downloading ${ASSET_URL}"
        curl --fail --silent --show-error --location --retry 3 --output "${TMP_ZIP}" "${ASSET_URL}"
        ACTUAL_SHA="$(sha256_of "${TMP_ZIP}")"
        if [[ "${ACTUAL_SHA}" != "${ASSET_SHA}" ]]; then
            die "SHA-256 mismatch for ${ASSET_FILE}: expected ${ASSET_SHA}, got ${ACTUAL_SHA}"
        fi
        mv -f "${TMP_ZIP}" "${ZIP}"
        TMP_ZIP=""
    else
        ACTUAL_SHA="$(sha256_of "${ZIP}")"
        if [[ "${ACTUAL_SHA}" != "${ASSET_SHA}" ]]; then
            rm -f "${ZIP}"
            die "SHA-256 mismatch for cached ${ASSET_FILE}: expected ${ASSET_SHA}, got ${ACTUAL_SHA}"
        fi
    fi
    log "SHA-256 verified (${ASSET_SHA})"

    TMP_UNPACK="$(mktemp -d "${CACHE_ROOT}/.unpack.XXXXXX")"
    if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "${ZIP}" -d "${TMP_UNPACK}"
    else
        python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "${ZIP}" "${TMP_UNPACK}"
    fi
    chmod +x "${TMP_UNPACK}/verus-${HOST_KEY}/"* 2>/dev/null || true
    [[ -x "${TMP_UNPACK}/verus-${HOST_KEY}/${EXE}" ]] || die "unpacked archive has no verus-${HOST_KEY}/${EXE}"
    rm -rf "${UNPACK_DIR}"
    mv "${TMP_UNPACK}" "${UNPACK_DIR}"
    TMP_UNPACK=""
    [[ -x "${VERUS_BIN}" ]] || die "unpacked archive has no ${VERUS_BIN}"
fi

TOOLCHAIN="${RUSTC_VERSION}-${RUST_TARGET}"
# Capture the list first: under pipefail, `grep -q` closing the pipe early can fail the pipeline.
INSTALLED_TOOLCHAINS="$(rustup toolchain list | cut -d' ' -f1)"
if ! grep -Fqx "${TOOLCHAIN}" <<<"${INSTALLED_TOOLCHAINS}"; then
    log "installing rustup toolchain ${TOOLCHAIN} (minimal; default toolchain untouched)"
    rustup toolchain install "${TOOLCHAIN}" --profile minimal --no-self-update >&2
fi

log "verus ${VERUS_VERSION} ready"
echo "${VERUS_BIN}"
