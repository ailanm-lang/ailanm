#!/bin/sh
set -eu

REPO="ailanm-lang/ailanm"
BIN_NAME="ailanm"
if [ -n "${AILANM_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="$AILANM_INSTALL_DIR"
elif [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
else
    INSTALL_DIR="$HOME/.local/bin"
fi
VERSION="${AILANM_VERSION:-latest}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "[ERROR] Required command not found: $1" >&2
        exit 1
    fi
}

need_cmd curl
need_cmd tar
need_cmd uname

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux)
        LIBC="${AILANM_LIBC:-musl}"
        case "$LIBC" in
            musl) OS_PART="unknown-linux-musl" ;;
            gnu)  OS_PART="unknown-linux-gnu" ;;
            *)
                echo "[ERROR] Unsupported AILANM_LIBC: $LIBC (use musl or gnu)" >&2
                exit 1
                ;;
        esac
        ;;
    Darwin) OS_PART="apple-darwin" ;;
    *)
        echo "[ERROR] Unsupported OS: $OS (use install.ps1 on Windows)" >&2
        exit 1
        ;;
esac

case "$ARCH" in
    x86_64|amd64)  ARCH_PART="x86_64" ;;
    arm64|aarch64) ARCH_PART="aarch64" ;;
    *)
        echo "[ERROR] Unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

TARGET="${ARCH_PART}-${OS_PART}"
ARCHIVE="${BIN_NAME}-${TARGET}.tar.gz"

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) ;;
        *)  VERSION="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "[INFO] Downloading ${BIN_NAME} (${VERSION}) for ${TARGET}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
    echo "[ERROR] Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
    echo "[ERROR] Neither sha256sum nor shasum found for verification" >&2
    exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "[ERROR] SHA256 mismatch! expected=${EXPECTED_SHA} actual=${ACTUAL_SHA}" >&2
    exit 1
fi
echo "[OK] SHA256 verified (${ACTUAL_SHA})."

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
mkdir -p "$INSTALL_DIR"
install -m 755 "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"

echo "[OK] Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo ""
        echo "Add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
"${INSTALL_DIR}/${BIN_NAME}" --version || true
