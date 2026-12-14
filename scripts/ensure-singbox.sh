#!/usr/bin/env bash
# ==============================================================================
# ubuntu-vpn — Ensure Pinned sing-box 1.12.8 Binary in .tools/sing-box
#
# 1. Reuses .tools/sing-box if already present at pinned version 1.12.8.
# 2. Reuses locally installed /usr/local/lib/devinfra-vpn/sing-box (or PATH) if
#    it matches version 1.12.8 (enabling fast offline V2 verification).
# 3. Otherwise downloads official sing-box 1.12.8 release tarball and verifies
#    its pinned SHA256 digest before extracting to .tools/sing-box.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS_DIR="${ROOT_DIR}/.tools"
TARGET_BIN="${TOOLS_DIR}/sing-box"

SING_BOX_VERSION="1.12.8"
SING_BOX_SHA256_AMD64="b41d9ae438a4367e5fd5c4aa36fe040d0c1bfe5f91f96a072eef31f61d46670c"
SING_BOX_SHA256_ARM64="67191d65fbabf2510a1becf865315f7592dd13dfeb07ad990dcb8455975167f5"

OFFLINE_OK=0
[[ "${1:-}" == "--offline-ok" ]] && OFFLINE_OK=1

is_pinned_version() {
    local bin="$1"
    [[ -x "$bin" ]] || return 1
    "$bin" version 2>/dev/null | grep -q "sing-box version ${SING_BOX_VERSION}"
}

if is_pinned_version "$TARGET_BIN"; then
    exit 0
fi

mkdir -p "$TOOLS_DIR"

for local_cand in "/usr/local/lib/devinfra-vpn/sing-box" "$(command -v sing-box 2>/dev/null || true)"; do
    if [[ -n "$local_cand" ]] && is_pinned_version "$local_cand"; then
        cp -f "$local_cand" "${TARGET_BIN}.tmp.$$"
        chmod 0755 "${TARGET_BIN}.tmp.$$"
        mv -f "${TARGET_BIN}.tmp.$$" "$TARGET_BIN"
        echo "[ensure-singbox] Cached local sing-box ${SING_BOX_VERSION} -> ${TARGET_BIN}"
        exit 0
    fi
done

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64)  ARCH="amd64"; EXPECTED_SHA="$SING_BOX_SHA256_AMD64" ;;
    aarch64|arm64) ARCH="arm64"; EXPECTED_SHA="$SING_BOX_SHA256_ARM64" ;;
    *)
        echo "[ensure-singbox] Unsupported architecture: ${ARCH_RAW}" >&2
        [[ "$OFFLINE_OK" -eq 1 ]] && exit 0
        exit 1
        ;;
esac

TARBALL="sing-box-${SING_BOX_VERSION}-linux-${ARCH}.tar.gz"
URL="${VPN_SINGBOX_URL:-https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${TARBALL}}"

TMPDIR_DL="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_DL:-}"' EXIT
ARCHIVE="${TMPDIR_DL}/${TARBALL}"

echo "[ensure-singbox] Downloading pinned sing-box ${SING_BOX_VERSION} (${ARCH})..."
if ! curl -fsSL --connect-timeout 10 --max-time 90 -o "$ARCHIVE" "$URL"; then
    if [[ "$OFFLINE_OK" -eq 1 ]]; then
        echo "[ensure-singbox] Offline or GitHub unreachable; proceeding without .tools/sing-box." >&2
        exit 0
    fi
    echo "[ensure-singbox] ERROR: Failed to download ${URL}" >&2
    exit 1
fi

echo "${EXPECTED_SHA}  ${ARCHIVE}" | sha256sum -c -
tar -xzf "$ARCHIVE" -C "$TMPDIR_DL"
install -m 0755 "${TMPDIR_DL}/sing-box-${SING_BOX_VERSION}-linux-${ARCH}/sing-box" "$TARGET_BIN"
"$TARGET_BIN" version | head -n 1
