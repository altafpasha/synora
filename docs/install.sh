#!/usr/bin/env bash
set -Eeuo pipefail

# Synora production bootstrap installer
# Official endpoint: https://synora.codesec.me/install.sh
# Usage:
#   curl -fsSL https://synora.codesec.me/install.sh | sudo bash
#   curl -fsSL https://synora.codesec.me/install.sh | sudo bash -s -- --version 0.4.8

readonly SYNORA_REPO_OWNER="altafpasha"
readonly SYNORA_REPO_NAME="synora"
readonly SYNORA_REPO_URL="https://github.com/${SYNORA_REPO_OWNER}/${SYNORA_REPO_NAME}"
readonly DEFAULT_SYNORA_VERSION="0.4.8"
readonly DEFAULT_INSTALL_DIR="/opt/synora"

SYNORA_VERSION="${SYNORA_VERSION:-$DEFAULT_SYNORA_VERSION}"
VERSION_EXPLICIT="${SYNORA_VERSION_EXPLICIT:-0}"
INSTALL_DIR="${SYNORA_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
EXPECTED_SHA256="${SYNORA_SHA256:-}"
DOWNLOAD_METHOD="${SYNORA_DOWNLOAD_METHOD:-auto}"
ALLOW_UNSUPPORTED_OS="${SYNORA_ALLOW_UNSUPPORTED_OS:-0}"
CONFIRM_EXISTING="${SYNORA_CONFIRM_EXISTING:-0}"
UPGRADE_MODE="${SYNORA_UPGRADE_MODE:-0}"
NO_CACHE_BUILD="${SYNORA_NO_CACHE_BUILD:-0}"
DRY_RUN="${SYNORA_DRY_RUN:-0}"
SKIP_EXEC="${SYNORA_SKIP_EXEC:-0}"

TMP_DIR=""

cleanup() {
  local exit_code=$?
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR"
  fi
  exit "$exit_code"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log_info() {
  printf '[synora] %s\n' "$*"
}

log_warn() {
  printf '[synora] WARNING: %s\n' "$*" >&2
}

log_error() {
  printf '[synora] ERROR: %s\n' "$*" >&2
}

usage() {
  cat <<EOF
Synora Bootstrap Installer (v${DEFAULT_SYNORA_VERSION})

Usage:
  curl -fsSL https://synora.codesec.me/install.sh | sudo bash
  curl -fsSL https://synora.codesec.me/install.sh | sudo bash -s -- [options]

Options:
  -v, --version <tag>       Release tag or 'latest' to install (default: ${DEFAULT_SYNORA_VERSION})
      --latest              Shortcut for --version latest
  -d, --dir <path>          Installation directory (default: ${DEFAULT_INSTALL_DIR})
      --sha256 <hex>        Verify downloaded archive against an expected SHA-256 checksum
      --git                 Clone repository via Git instead of downloading release tarball
      --upgrade             Upgrade an existing Synora server, rebuild Docker & deploy
      --no-cache            Force clean Docker image rebuild without cache during upgrade/install
      --confirm-existing    Update repository files in an existing install without prompting
      --allow-unsupported-os
                            Bypass Ubuntu 22.04/24.04/26.04 OS version enforcement
      --dry-run             Run preflight checks without downloading or modifying files
  -h, --help                Show this help message

Environment variables:
  SYNORA_VERSION            Same as --version (supports 'latest')
  SYNORA_INSTALL_DIR        Same as --dir
  SYNORA_SHA256             Same as --sha256
  SYNORA_NO_CACHE_BUILD     Set 1 to rebuild Docker image without cache
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -v|--version)
        if [[ -z "${2:-}" ]]; then
          log_error "--version requires a tag or ref argument."
          exit 1
        fi
        SYNORA_VERSION="$2"
        VERSION_EXPLICIT="1"
        shift 2
        ;;
      --latest)
        SYNORA_VERSION="latest"
        VERSION_EXPLICIT="1"
        shift
        ;;
      -d|--dir)
        if [[ -z "${2:-}" ]]; then
          log_error "--dir requires a directory path."
          exit 1
        fi
        INSTALL_DIR="$2"
        shift 2
        ;;
      --sha256)
        if [[ -z "${2:-}" ]]; then
          log_error "--sha256 requires a 64-character hex digest."
          exit 1
        fi
        EXPECTED_SHA256="$2"
        shift 2
        ;;
      --git)
        DOWNLOAD_METHOD="git"
        shift
        ;;
      --upgrade)
        UPGRADE_MODE="1"
        CONFIRM_EXISTING="1"
        shift
        ;;
      --no-cache)
        NO_CACHE_BUILD="1"
        shift
        ;;
      --confirm-existing)
        CONFIRM_EXISTING="1"
        shift
        ;;
      --allow-unsupported-os)
        ALLOW_UNSUPPORTED_OS="1"
        shift
        ;;
      --dry-run)
        DRY_RUN="1"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        log_error "Unknown option: $1"
        usage >&2
        exit 1
        ;;
    esac
  done
}

fetch_latest_release_tag() {
  if [[ -n "${SYNORA_LATEST_TAG:-}" ]]; then
    printf '%s' "$SYNORA_LATEST_TAG"
    return 0
  fi

  local api_url="https://api.github.com/repos/${SYNORA_REPO_OWNER}/${SYNORA_REPO_NAME}/releases/latest"
  local tag=""
  tag="$(curl -fsSL --max-time 4 --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' "$api_url" 2>/dev/null \
    | awk -F'"' '/"tag_name"[[:space:]]*:/ { print $4; exit }' || true)"
  printf '%s' "$tag"
}

validate_inputs() {
  if [[ "$SYNORA_VERSION" == "latest" ]]; then
    local resolved=""
    resolved="$(fetch_latest_release_tag)"
    if [[ -n "$resolved" ]]; then
      log_info "Resolved latest Synora release tag: ${resolved}"
      SYNORA_VERSION="$resolved"
    elif [[ "$DRY_RUN" == "1" ]]; then
      SYNORA_VERSION="$DEFAULT_SYNORA_VERSION"
      log_warn "Offline dry-run: falling back to default release tag '${SYNORA_VERSION}'."
    else
      log_error "Unable to resolve latest release tag from GitHub. Pass --version <tag> explicitly."
      exit 1
    fi
  fi

  if [[ ! "$SYNORA_VERSION" =~ ^[A-Za-z0-9._-]+$ ]]; then
    log_error "Invalid version identifier '${SYNORA_VERSION}'."
    exit 1
  fi

  if [[ "$SYNORA_VERSION" == "main" || "$SYNORA_VERSION" == "master" ]]; then
    log_warn "Using mutable branch '${SYNORA_VERSION}' instead of a pinned release tag (default: ${DEFAULT_SYNORA_VERSION})."
    if [[ "$DOWNLOAD_METHOD" == "auto" ]]; then
      DOWNLOAD_METHOD="git"
    fi
  fi

  if [[ -n "$EXPECTED_SHA256" ]] && [[ ! "$EXPECTED_SHA256" =~ ^[A-Fa-f0-9]{64}$ ]]; then
    log_error "Invalid --sha256 digest format. Expected 64 hexadecimal characters."
    exit 1
  fi

  if [[ -z "$INSTALL_DIR" || "$INSTALL_DIR" == "/" ]]; then
    log_error "Invalid installation directory '${INSTALL_DIR}'."
    exit 1
  fi
}

check_root() {
  if [[ "${EUID}" -ne 0 ]] && [[ "${SYNORA_ALLOW_NON_ROOT:-0}" != "1" ]]; then
    log_error "Root privileges are required to install Synora."
    printf 'Run with sudo:\n  curl -fsSL https://synora.codesec.me/install.sh | sudo bash\n' >&2
    exit 1
  fi
}

detect_os() {
  local os_file="${SYNORA_OS_RELEASE_FILE:-/etc/os-release}"
  OS_ID="unknown"
  OS_VERSION="unknown"
  OS_PRETTY="Unknown OS"

  if [[ -r "$os_file" ]]; then
    OS_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    OS_VERSION="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    OS_PRETTY="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
  fi

  if [[ "$OS_ID" != "ubuntu" ]] || [[ "$OS_VERSION" != "22.04" && "$OS_VERSION" != "24.04" && "$OS_VERSION" != "26.04" ]]; then
    if [[ "$ALLOW_UNSUPPORTED_OS" == "1" ]]; then
      log_warn "Bypassing OS check for '${OS_PRETTY}' (ID=${OS_ID}, VERSION_ID=${OS_VERSION})."
    else
      log_error "Unsupported operating system: '${OS_PRETTY}' (ID=${OS_ID}, VERSION_ID=${OS_VERSION})."
      log_error "Synora officially supports Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, and Ubuntu 26.04 LTS."
      log_error "To override at your own risk, set SYNORA_ALLOW_UNSUPPORTED_OS=1 or pass --allow-unsupported-os."
      exit 1
    fi
  fi
}

detect_architecture() {
  local raw_arch="${SYNORA_ARCH:-$(uname -m)}"
  case "$raw_arch" in
    x86_64|amd64)
      TARGET_ARCH="AMD64"
      ;;
    aarch64|arm64)
      TARGET_ARCH="ARM64"
      ;;
    *)
      log_error "Unsupported CPU architecture '${raw_arch}'. Synora supports AMD64 (x86_64) and ARM64 (aarch64)."
      exit 1
      ;;
  esac
}

compute_sha256() {
  local file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  else
    return 1
  fi
}

check_dependencies() {
  local missing_cmds=()
  local apt_pkgs=()

  local cmd
  for cmd in curl git tar openssl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing_cmds+=("$cmd")
      apt_pkgs+=("$cmd")
    fi
  done

  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    missing_cmds+=("sha256sum")
    apt_pkgs+=("coreutils")
  fi

  if [[ ${#missing_cmds[@]} -eq 0 ]]; then
    return 0
  fi

  if [[ "$DRY_RUN" == "1" ]] || [[ "${SYNORA_NO_APT:-0}" == "1" ]] || ! command -v apt-get >/dev/null 2>&1 || [[ "${EUID}" -ne 0 ]]; then
    log_error "Missing required dependencies: ${missing_cmds[*]}"
    log_error "Install them on Ubuntu with: sudo apt-get update && sudo apt-get install -y git curl tar openssl ca-certificates"
    exit 1
  fi

  log_info "Installing missing prerequisite packages: ${apt_pkgs[*]} ca-certificates"
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get update
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y --no-install-recommends "${apt_pkgs[@]}" ca-certificates
}

ensure_low_ram_swap_bootstrap() {
  if [[ "$DRY_RUN" == "1" ]] || [[ "${SYNORA_SKIP_SWAP:-0}" == "1" ]] || [[ "${EUID:-1}" -ne 0 ]]; then
    return 0
  fi

  local meminfo="${SYNORA_MEMINFO_FILE:-/proc/meminfo}"
  if [[ ! -r "$meminfo" ]]; then
    return 0
  fi

  local ram_kb swap_kb ram_mb swap_mb avail_kb disk_gb
  ram_kb="$(awk '/^MemTotal:/ { print $2; exit }' "$meminfo")"
  swap_kb="$(awk '/^SwapTotal:/ { print $2; exit }' "$meminfo")"
  ram_mb=$(( ${ram_kb:-0} / 1024 ))
  swap_mb=$(( ${swap_kb:-0} / 1024 ))
  if (( ram_mb <= 0 || ram_mb >= 1800 || swap_mb >= 512 )); then
    return 0
  fi

  avail_kb="$(df -Pk / 2>/dev/null | awk 'NR==2 { print $4 }')"
  disk_gb=$(( ${avail_kb:-0} / 1048576 ))
  if (( disk_gb < 3 )); then
    log_warn "Low RAM (${ram_mb} MB, swap ${swap_mb} MB) and limited disk (${disk_gb} GB); skipping swapfile creation."
    return 0
  fi

  local swap_file="${SYNORA_SWAP_FILE:-/swapfile}"
  if [[ -e "$swap_file" ]]; then
    if command -v swapon >/dev/null 2>&1 && ! grep -qF "$swap_file" /proc/swaps 2>/dev/null; then
      swapon "$swap_file" 2>/dev/null || true
    fi
    return 0
  fi

  log_info "Low-RAM host detected (${ram_mb} MB RAM, ${swap_mb} MB swap). Creating 1 GB swapfile at ${swap_file} to avoid OOM freezes..."
  local created=0
  if command -v fallocate >/dev/null 2>&1 && fallocate -l 1G "$swap_file" 2>/dev/null; then
    created=1
  elif dd if=/dev/zero of="$swap_file" bs=1M count=1024 status=none 2>/dev/null; then
    created=1
  fi

  if [[ "$created" -ne 1 ]]; then
    rm -f -- "$swap_file" 2>/dev/null || true
    log_warn "Unable to allocate ${swap_file}; continuing without swap."
    return 0
  fi

  chmod 600 "$swap_file"
  if ! mkswap "$swap_file" >/dev/null 2>&1 || ! swapon "$swap_file" 2>/dev/null; then
    rm -f -- "$swap_file" 2>/dev/null || true
    log_warn "Swap is not permitted in this environment; continuing without swap."
    return 0
  fi

  if [[ -w /etc/fstab ]] && ! grep -qE "^[[:space:]]*${swap_file}[[:space:]]" /etc/fstab 2>/dev/null; then
    printf '%s none swap sw 0 0\n' "$swap_file" >> /etc/fstab || true
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
  fi
  log_info "Enabled 1 GB swapfile at ${swap_file}."
}

read_tty_choice() {
  local __target_var="$1"
  local question="$2"
  local reply=""

  if [[ "${SYNORA_NON_INTERACTIVE:-0}" == "1" ]]; then
    return 1
  fi

  if [[ -t 0 ]]; then
    read -r -p "$question" reply || return 1
  elif [[ -e /dev/tty ]] && (: </dev/tty) 2>/dev/null; then
    read -r -p "$question" reply </dev/tty || return 1
  else
    return 1
  fi

  reply="${reply%$'\r'}"
  reply="${reply#"${reply%%[![:space:]]*}"}"
  reply="${reply%"${reply##*[![:space:]]}"}"
  printf -v "$__target_var" '%s' "$reply"
}

detect_installed_version() {
  local dir="$1"
  local version="unknown"
  if [[ -f "$dir/manifest.json" ]]; then
    version="$(awk -F'"' '/"version"[[:space:]]*:/ { print $4; exit }' "$dir/manifest.json" || true)"
  elif [[ -f "$dir/server/package.json" ]]; then
    version="$(awk -F'"' '/"version"[[:space:]]*:/ { print $4; exit }' "$dir/server/package.json" || true)"
  fi
  printf '%s' "${version:-unknown}"
}

inspect_existing_installation() {
  EXISTING_STATE="none"
  INSTALLED_VERSION="none"
  if [[ ! -e "$INSTALL_DIR" ]]; then
    return 0
  fi

  if [[ ! -d "$INSTALL_DIR" ]]; then
    log_error "Target path '${INSTALL_DIR}' exists and is not a directory."
    exit 1
  fi

  if [[ -z "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]]; then
    return 0
  fi

  INSTALLED_VERSION="$(detect_installed_version "$INSTALL_DIR")"
  local latest_tag=""
  if [[ "$VERSION_EXPLICIT" != "1" && "${SYNORA_CHECK_UPDATES:-1}" == "1" ]]; then
    latest_tag="$(fetch_latest_release_tag)"
    if [[ -n "$latest_tag" && "$latest_tag" != "$SYNORA_VERSION" ]]; then
      log_info "Newer release detected on GitHub: ${latest_tag} (script default: ${SYNORA_VERSION})."
      SYNORA_VERSION="$latest_tag"
    fi
  fi

  if [[ -f "$INSTALL_DIR/deployment/standard/.env" ]] || [[ -d "$INSTALL_DIR/deployment/standard/data/couchdb" && -n "$(ls -A "$INSTALL_DIR/deployment/standard/data/couchdb" 2>/dev/null)" ]]; then
    EXISTING_STATE="Standard Mode deployment"
  elif [[ -f "$INSTALL_DIR/deployment/lite/.env" ]] || [[ -f "$INSTALL_DIR/deployment/lite/data/api/synora.db" ]]; then
    EXISTING_STATE="Lite Mode deployment"
  elif [[ -f "$INSTALL_DIR/deployment/.env" ]] || [[ -d "$INSTALL_DIR/deployment/data/couchdb" && -n "$(ls -A "$INSTALL_DIR/deployment/data/couchdb" 2>/dev/null)" ]]; then
    EXISTING_STATE="Legacy deployment"
  elif [[ -f "$INSTALL_DIR/installer/install.sh" ]]; then
    EXISTING_STATE="Existing Synora directory"
  else
    EXISTING_STATE="Non-empty directory"
  fi

  if [[ "$UPGRADE_MODE" == "1" ]]; then
    log_info "Upgrading existing Synora installation at '${INSTALL_DIR}' (${EXISTING_STATE}, installed=${INSTALLED_VERSION}) -> ${SYNORA_VERSION}."
    return 0
  fi

  if [[ "$CONFIRM_EXISTING" == "1" ]]; then
    if [[ "$EXISTING_STATE" == "Lite Mode deployment" || "$EXISTING_STATE" == "Standard Mode deployment" ]]; then
      UPGRADE_MODE="1"
    fi
    log_info "Confirmed in-place update for existing installation at '${INSTALL_DIR}' (${EXISTING_STATE}, installed=${INSTALLED_VERSION})."
    return 0
  fi

  log_warn "Existing installation detected at '${INSTALL_DIR}' (${EXISTING_STATE}, installed=${INSTALLED_VERSION})."
  if [[ "$DRY_RUN" == "1" ]]; then
    log_error "Refusing to modify existing installation in dry-run without --upgrade or --confirm-existing."
    exit 1
  fi

  printf '\nExisting Synora installation detected (%s, installed: %s, available: %s).\n' "$EXISTING_STATE" "$INSTALLED_VERSION" "$SYNORA_VERSION" >&2
  if [[ "$EXISTING_STATE" == "Lite Mode deployment" || "$EXISTING_STATE" == "Standard Mode deployment" || "$EXISTING_STATE" == "Legacy deployment" ]]; then
    printf '  [1] Upgrade to %s, build Docker & deploy in place (Recommended)\n' "$SYNORA_VERSION" >&2
    printf '      (Preserves vaults, .env secrets, device tokens, E2EE keys & blobs)\n' >&2
  else
    printf '  [1] Update files to %s & run setup wizard (Recommended)\n' "$SYNORA_VERSION" >&2
    printf '      (No active .env deployment found yet; completes installation cleanly)\n' >&2
  fi
  printf '  [2] Update files & run full setup wizard\n' >&2
  printf '  [3] Exit without modifying existing installation\n\n' >&2

  local choice=""
  if ! read_tty_choice choice "Select option [1/2/3] (default 1): "; then
    log_error "Aborted (non-interactive shell; pass --upgrade to upgrade in place)."
    exit 1
  fi
  choice="${choice:-1}"

  case "$choice" in
    1)
      CONFIRM_EXISTING="1"
      if [[ "$EXISTING_STATE" == "Lite Mode deployment" || "$EXISTING_STATE" == "Standard Mode deployment" || "$EXISTING_STATE" == "Legacy deployment" ]]; then
        UPGRADE_MODE="1"
        log_info "Proceeding with in-place upgrade to ${SYNORA_VERSION}..."
      else
        UPGRADE_MODE="0"
        log_info "Proceeding to update files to ${SYNORA_VERSION} and launch setup wizard..."
      fi
      ;;
    2)
      UPGRADE_MODE="0"
      log_info "Updating repository files and launching setup wizard..."
      ;;
    3)
      log_info "Exiting without modifying existing installation at '${INSTALL_DIR}'."
      exit 0
      ;;
    *)
      log_error "Invalid selection '${choice}'. Aborted."
      exit 1
      ;;
  esac
}

verify_checksum_if_available() {
  local archive_path="$1"
  local checksums_file="$2"
  local archive_name
  archive_name="$(basename "$archive_path")"

  local actual_sha256
  if ! actual_sha256="$(compute_sha256 "$archive_path")"; then
    log_error "Unable to compute SHA-256 checksum (missing sha256sum/shasum)."
    exit 1
  fi

  if [[ -n "$EXPECTED_SHA256" ]]; then
    local expected_lower
    expected_lower="$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')"
    if [[ "$actual_sha256" != "$expected_lower" ]]; then
      log_error "SHA-256 verification failed for ${archive_name}."
      log_error "  Expected: ${expected_lower}"
      log_error "  Actual:   ${actual_sha256}"
      exit 1
    fi
    log_info "Verified archive SHA-256 against provided checksum (${actual_sha256})."
    return 0
  fi

  if [[ -s "$checksums_file" ]]; then
    local published_sha256
    published_sha256="$(awk -v target="$archive_name" '
      NF >= 2 {
        file = $2
        sub(/^\*/, "", file)
        sub(/^\.\//, "", file)
        if (file == target) {
          print tolower($1)
          exit
        }
      }
    ' "$checksums_file")"

    if [[ -n "$published_sha256" ]]; then
      if [[ "$actual_sha256" != "$published_sha256" ]]; then
        log_error "Published checksum verification failed for ${archive_name}."
        log_error "  Expected: ${published_sha256}"
        log_error "  Actual:   ${actual_sha256}"
        exit 1
      fi
      log_info "Verified archive SHA-256 against published SHA256SUMS (${actual_sha256})."
      return 0
    fi
  fi

  log_warn "No published SHA256SUMS asset found for ${SYNORA_VERSION}; continuing with verified HTTPS tarball structure check."
}

validate_extracted_tree() {
  local src_dir="$1"
  local required_files=(
    "installer/install.sh"
    "installer/lib/system-detect.sh"
    "installer/pair.sh"
    "installer/upgrade-to-standard.sh"
    "installer/backup-and-restore.sh"
    "deployment/lite/docker-compose.yml"
    "deployment/standard/docker-compose.yml"
    "server/Dockerfile"
    "server/package.json"
  )

  local rel_path
  for rel_path in "${required_files[@]}"; do
    if [[ ! -f "$src_dir/$rel_path" ]]; then
      log_error "Downloaded archive is incomplete: missing '${rel_path}'."
      exit 1
    fi
  done
}

download_and_stage() {
  TMP_DIR="$(mktemp -d -t synora-bootstrap.XXXXXX)"
  local src_dir="$TMP_DIR/src"
  mkdir -p "$src_dir"

  if [[ "$DOWNLOAD_METHOD" == "git" ]]; then
    log_info "Cloning Synora (${SYNORA_VERSION}) from ${SYNORA_REPO_URL}..."
    if ! git clone --depth 1 --branch "$SYNORA_VERSION" "${SYNORA_REPO_URL}.git" "$src_dir"; then
      log_error "Failed to clone Synora ref '${SYNORA_VERSION}' from ${SYNORA_REPO_URL}.git."
      exit 1
    fi
    validate_extracted_tree "$src_dir"
    return 0
  fi

  local checksums_url="${SYNORA_CHECKSUMS_URL:-${SYNORA_REPO_URL}/releases/download/${SYNORA_VERSION}/SHA256SUMS}"
  local checksums_file="$TMP_DIR/SHA256SUMS"
  local release_tar_name="synora-${SYNORA_VERSION}.tar.gz"
  local release_tar_url="${SYNORA_REPO_URL}/releases/download/${SYNORA_VERSION}/${release_tar_name}"
  local tag_tar_url="${SYNORA_ARCHIVE_URL:-${SYNORA_REPO_URL}/archive/refs/tags/${SYNORA_VERSION}.tar.gz}"
  local archive_path=""

  log_info "Checking release metadata for Synora ${SYNORA_VERSION}..."
  if curl -fsSL --connect-timeout 8 --max-time 15 --proto '=https' --tlsv1.2 "$checksums_url" -o "$checksums_file" 2>/dev/null; then
    if grep -qE "[[:space:]][*./]*${release_tar_name}\$" "$checksums_file"; then
      archive_path="$TMP_DIR/${release_tar_name}"
      log_info "Downloading release archive ${release_tar_name}..."
      if ! curl -fsSL --connect-timeout 15 --max-time 180 --retry 2 --retry-delay 2 --proto '=https' --tlsv1.2 "$release_tar_url" -o "$archive_path"; then
        log_error "Failed to download release archive from ${release_tar_url}."
        exit 1
      fi
    fi
  else
    rm -f "$checksums_file"
  fi

  if [[ -z "$archive_path" ]]; then
    archive_path="$TMP_DIR/${SYNORA_VERSION}.tar.gz"
    log_info "Downloading Synora release tag ${SYNORA_VERSION}..."
    if ! curl -fsSL --connect-timeout 15 --max-time 180 --retry 2 --retry-delay 2 --proto '=https' --tlsv1.2 "$tag_tar_url" -o "$archive_path"; then
      log_error "Failed to download Synora release '${SYNORA_VERSION}' from ${tag_tar_url}."
      log_error "Check that tag '${SYNORA_VERSION}' exists at ${SYNORA_REPO_URL}/releases."
      exit 1
    fi
  fi

  verify_checksum_if_available "$archive_path" "$checksums_file"

  if ! tar -tzf "$archive_path" >/dev/null 2>&1; then
    log_error "Downloaded file is not a valid gzip tar archive."
    exit 1
  fi

  tar -xzf "$archive_path" -C "$src_dir" --strip-components=1
  validate_extracted_tree "$src_dir"
}

sync_staged_to_install_dir() {
  local src_dir="$TMP_DIR/src"
  mkdir -p "$INSTALL_DIR"

  if [[ "$EXISTING_STATE" == "none" ]]; then
    cp -a "$src_dir/." "$INSTALL_DIR/"
  else
    log_info "Updating repository files in '${INSTALL_DIR}' while preserving existing deployment data and .env files..."
    tar -C "$src_dir" \
      --exclude='deployment/lite/.env' \
      --exclude='deployment/lite/data' \
      --exclude='deployment/standard/.env' \
      --exclude='deployment/standard/data' \
      --exclude='deployment/standard/config' \
      --exclude='deployment/.env' \
      --exclude='deployment/data' \
      --exclude='deployment/backups' \
      -cf - . | tar -C "$INSTALL_DIR" -xf -
  fi

  chmod +x \
    "$INSTALL_DIR/installer/install.sh" \
    "$INSTALL_DIR/installer/pair.sh" \
    "$INSTALL_DIR/installer/upgrade-to-standard.sh" \
    "$INSTALL_DIR/installer/backup-and-restore.sh" \
    "$INSTALL_DIR/installer/lib/system-detect.sh"
  if [[ -f "$INSTALL_DIR/installer/upgrade.sh" ]]; then
    chmod +x "$INSTALL_DIR/installer/upgrade.sh"
  fi
}

run_installer() {
  if [[ "$SKIP_EXEC" == "1" ]]; then
    log_info "SYNORA_SKIP_EXEC=1 set; staged Synora ${SYNORA_VERSION} at '${INSTALL_DIR}' without executing installer/install.sh."
    return 0
  fi

  local installer_args=()
  if [[ "$UPGRADE_MODE" == "1" ]]; then
    installer_args+=("--upgrade")
  fi
  if [[ "$NO_CACHE_BUILD" == "1" ]]; then
    installer_args+=("--no-cache")
  fi

  log_info "Launching Synora installer (${INSTALL_DIR}/installer/install.sh)..."
  if [[ ! -t 0 ]] && [[ -e /dev/tty ]] && (: </dev/tty) 2>/dev/null; then
    SYNORA_UPGRADE_MODE="$UPGRADE_MODE" SYNORA_NO_CACHE_BUILD="$NO_CACHE_BUILD" \
      bash "$INSTALL_DIR/installer/install.sh" "${installer_args[@]}" </dev/tty
  else
    SYNORA_UPGRADE_MODE="$UPGRADE_MODE" SYNORA_NO_CACHE_BUILD="$NO_CACHE_BUILD" \
      bash "$INSTALL_DIR/installer/install.sh" "${installer_args[@]}"
  fi
}

main() {
  parse_args "$@"
  validate_inputs
  check_root
  detect_os
  detect_architecture
  check_dependencies
  inspect_existing_installation

  log_info "System verified: ${OS_PRETTY} (${TARGET_ARCH}), version=${SYNORA_VERSION}, target=${INSTALL_DIR}"

  if [[ "$DRY_RUN" == "1" ]]; then
    log_info "Dry run complete. No files were downloaded or modified."
    exit 0
  fi

  ensure_low_ram_swap_bootstrap
  download_and_stage
  sync_staged_to_install_dir
  run_installer
}

main "$@"
