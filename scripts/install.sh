#!/usr/bin/env bash
set -euo pipefail

# Modular installer for sweeprs (Linux / macOS).
# Supports declarative component selection and mandatory SHA-256 verification.

REPO="sandikodev/sweeprs"
COMPONENTS="cli"
VERSION="latest"
PREFIX="${HOME}/.local"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Options:
  --components <list>   Comma-separated: cli,tui,gui,skills (default: cli)
  --version <tag>       Release tag or 'latest' (default: latest)
  --prefix <dir>        Install prefix (default: ~/.local)
  --dry-run             Print resolved URLs and target paths without downloading
  -h, --help            Show this help message

Environment:
  SWEEPRS_DOWNLOAD_BASE Full download prefix override (mirror/local server),
                        e.g. http://127.0.0.1:8000/latest/download.
                        Defaults to the GitHub Releases download prefix.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --components)
            COMPONENTS="${2:-}"
            shift 2
            ;;
        --version)
            VERSION="${2:-}"
            shift 2
            ;;
        --prefix)
            PREFIX="${2:-}"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_target() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Linux:x86_64)   echo "x86_64-unknown-linux-gnu" ;;
        Linux:aarch64)  echo "aarch64-unknown-linux-musl" ;;
        Darwin:x86_64)  echo "x86_64-apple-darwin" ;;
        Darwin:arm64)   echo "aarch64-apple-darwin" ;;
        *)
            echo "Unsupported OS/arch: ${os}/${arch}" >&2
            exit 1
            ;;
    esac
}

TARGET="$(detect_target)"
BASE_URL="https://github.com/${REPO}/releases"
if [[ "${VERSION}" == "latest" ]]; then
    DL_PREFIX="${BASE_URL}/latest/download"
    TAG_LABEL="latest"
else
    DL_PREFIX="${BASE_URL}/download/${VERSION}"
    TAG_LABEL="${VERSION}"
fi
# Optional mirror/local override (also used by installer E2E tests):
# replaces the whole download prefix, SHA256SUMS.txt is fetched from there too.
if [[ -n "${SWEEPRS_DOWNLOAD_BASE:-}" ]]; then
    DL_PREFIX="${SWEEPRS_DOWNLOAD_BASE%/}"
fi

IFS=',' read -r -a COMP_LIST <<< "${COMPONENTS}"
WANT_CLI=0; WANT_TUI=0; WANT_GUI=0; WANT_SKILLS=0
for raw in "${COMP_LIST[@]}"; do
    comp="$(echo "${raw}" | tr -d '[:space:]')"
    case "${comp}" in
        cli)    WANT_CLI=1 ;;
        tui)    WANT_TUI=1 ;;
        gui)    WANT_GUI=1 ;;
        skills) WANT_SKILLS=1 ;;
        "") ;;
        *)
            echo "Invalid component '${comp}' (expected: cli, tui, gui, skills)" >&2
            exit 1
            ;;
    esac
done

BIN_DIR="${PREFIX}/bin"
SKILLS_DIR="${HOME}/.agents/skills"

echo "sweeprs modular installer"
echo "  target     : ${TARGET}"
echo "  version    : ${TAG_LABEL}"
echo "  components : ${COMPONENTS}"
echo "  bin dir    : ${BIN_DIR}"
echo "  skills dir : ${SKILLS_DIR}"

if [[ ${DRY_RUN} -eq 1 ]]; then
    echo "[dry-run] Would fetch SHA256SUMS.txt from: ${DL_PREFIX}/SHA256SUMS.txt"
    if [[ ${WANT_CLI} -eq 1 || ${WANT_TUI} -eq 1 ]]; then
        echo "[dry-run] Would fetch headless bundle: ${DL_PREFIX}/sweeprs-${TAG_LABEL}-${TARGET}.tar.gz"
    fi
    if [[ ${WANT_GUI} -eq 1 ]]; then
        echo "[dry-run] Would fetch desktop GUI bundle: ${DL_PREFIX}/sweeprs-gui-${TAG_LABEL}-${TARGET}.tar.gz"
    fi
    if [[ ${WANT_SKILLS} -eq 1 ]]; then
        echo "[dry-run] Would fetch agent skills pack: ${DL_PREFIX}/sweeprs-skills-${TAG_LABEL}.tar.gz"
    fi
    exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

fetch_file() {
    local url="$1" dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "${url}" -o "${dest}"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "${dest}" "${url}"
    else
        echo "Neither curl nor wget is available." >&2
        exit 1
    fi
}

verify_sha256() {
    local file="$1"
    local name
    name="$(basename "${file}")"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "${TMP_DIR}" && grep "  ${name}\$" SHA256SUMS.txt | sha256sum -c -)
    elif command -v shasum >/dev/null 2>&1; then
        (cd "${TMP_DIR}" && grep "  ${name}\$" SHA256SUMS.txt | shasum -a 256 -c -)
    else
        echo "No sha256sum/shasum tool found to verify ${name}." >&2
        exit 1
    fi
}

fetch_file "${DL_PREFIX}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"
mkdir -p "${BIN_DIR}"

if [[ ${WANT_CLI} -eq 1 || ${WANT_TUI} -eq 1 ]]; then
    ARCHIVE="sweeprs-${TAG_LABEL}-${TARGET}.tar.gz"
    fetch_file "${DL_PREFIX}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
    verify_sha256 "${TMP_DIR}/${ARCHIVE}"
    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
    [[ ${WANT_CLI} -eq 1 && -f "${TMP_DIR}/sweeprs" ]] && install -m 0755 "${TMP_DIR}/sweeprs" "${BIN_DIR}/sweeprs"
    [[ ${WANT_TUI} -eq 1 && -f "${TMP_DIR}/sweeprs-tui" ]] && install -m 0755 "${TMP_DIR}/sweeprs-tui" "${BIN_DIR}/sweeprs-tui"
fi

if [[ ${WANT_GUI} -eq 1 ]]; then
    GUI_ARCHIVE="sweeprs-gui-${TAG_LABEL}-${TARGET}.tar.gz"
    fetch_file "${DL_PREFIX}/${GUI_ARCHIVE}" "${TMP_DIR}/${GUI_ARCHIVE}"
    verify_sha256 "${TMP_DIR}/${GUI_ARCHIVE}"
    tar -xzf "${TMP_DIR}/${GUI_ARCHIVE}" -C "${TMP_DIR}"
    [[ -f "${TMP_DIR}/sweeprs-gui" ]] && install -m 0755 "${TMP_DIR}/sweeprs-gui" "${BIN_DIR}/sweeprs-gui"
fi

if [[ ${WANT_SKILLS} -eq 1 ]]; then
    SKILLS_ARCHIVE="sweeprs-skills-${TAG_LABEL}.tar.gz"
    fetch_file "${DL_PREFIX}/${SKILLS_ARCHIVE}" "${TMP_DIR}/${SKILLS_ARCHIVE}"
    verify_sha256 "${TMP_DIR}/${SKILLS_ARCHIVE}"
    mkdir -p "${SKILLS_DIR}"
    tar -xzf "${TMP_DIR}/${SKILLS_ARCHIVE}" -C "${SKILLS_DIR}"
fi

echo "Installation complete. Ensure ${BIN_DIR} is on your PATH."
