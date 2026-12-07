#!/usr/bin/env bash
# System capability detection and deployment mode recommendation helpers for Synora.

detect_total_ram_kb() {
  local meminfo="${SYNORA_MEMINFO_FILE:-/proc/meminfo}"
  if [[ -r "$meminfo" ]]; then
    awk '/^MemTotal:/ { print $2; exit }' "$meminfo"
    return 0
  fi
  if command -v sysctl >/dev/null 2>&1; then
    local bytes
    bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
    echo $(( bytes / 1024 ))
    return 0
  fi
  echo 0
}

detect_available_ram_kb() {
  local meminfo="${SYNORA_MEMINFO_FILE:-/proc/meminfo}"
  if [[ -r "$meminfo" ]]; then
    local avail
    avail="$(awk '/^MemAvailable:/ { print $2; exit }' "$meminfo")"
    if [[ -n "$avail" ]]; then
      echo "$avail"
      return 0
    fi
    awk '/^MemFree:/ { print $2; exit }' "$meminfo"
    return 0
  fi
  detect_total_ram_kb
}

detect_swap_kb() {
  local meminfo="${SYNORA_MEMINFO_FILE:-/proc/meminfo}"
  if [[ -r "$meminfo" ]]; then
    local swap
    swap="$(awk '/^SwapTotal:/ { print $2; exit }' "$meminfo")"
    echo "${swap:-0}"
    return 0
  fi
  echo 0
}

detect_cpu_cores() {
  if [[ -n "${SYNORA_CPU_CORES:-}" ]]; then
    echo "$SYNORA_CPU_CORES"
    return 0
  fi
  if command -v nproc >/dev/null 2>&1; then
    nproc
    return 0
  fi
  if [[ -r /proc/cpuinfo ]]; then
    grep -c '^processor' /proc/cpuinfo
    return 0
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu 2>/dev/null || echo 1
    return 0
  fi
  echo 1
}

detect_arch() {
  local raw="${SYNORA_ARCH:-$(uname -m)}"
  case "$raw" in
    x86_64|amd64) echo "AMD64" ;;
    aarch64|arm64) echo "ARM64" ;;
    armv7l|armhf) echo "ARMv7" ;;
    *) echo "$raw" ;;
  esac
}

detect_disk_gb() {
  if [[ -n "${SYNORA_DISK_KB:-}" ]]; then
    echo $(( SYNORA_DISK_KB / 1048576 ))
    return 0
  fi
  local target_dir="${SYNORA_ROOT_DIR:-/}"
  if [[ ! -d "$target_dir" ]]; then
    target_dir="/"
  fi
  local avail_kb
  avail_kb="$(df -Pk "$target_dir" 2>/dev/null | awk 'NR==2 { print $4 }')"
  avail_kb="${avail_kb:-0}"
  echo $(( avail_kb / 1048576 ))
}

detect_os_info() {
  local os_file="${SYNORA_OS_RELEASE_FILE:-/etc/os-release}"
  OS_ID="unknown"
  OS_VERSION="unknown"
  OS_PRETTY="Unknown Linux"
  OS_CODENAME=""
  OS_SUPPORTED=0
  OS_SUPPORT_REASON="Unsupported operating system"
  if [[ -r "$os_file" ]]; then
    OS_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    OS_VERSION="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    OS_PRETTY="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    OS_CODENAME="$(awk -F= '/^UBUNTU_CODENAME=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    if [[ -z "$OS_CODENAME" ]]; then
      OS_CODENAME="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2); print $2; exit}' "$os_file")"
    fi
  fi

  if [[ "$OS_ID" == "ubuntu" ]] && [[ "$OS_VERSION" == "22.04" || "$OS_VERSION" == "24.04" || "$OS_VERSION" == "26.04" ]]; then
    OS_SUPPORTED=1
    # shellcheck disable=SC2034
    OS_SUPPORT_REASON="Supported Ubuntu LTS release (${OS_VERSION})"
  else
    OS_SUPPORTED=0
    # shellcheck disable=SC2034
    OS_SUPPORT_REASON="Synora officially targets Ubuntu 22.04, 24.04, and 26.04 LTS (detected ${OS_ID} ${OS_VERSION})"
  fi
}

detect_docker_status() {
  if [[ -n "${SYNORA_DOCKER_STATUS:-}" ]]; then
    echo "$SYNORA_DOCKER_STATUS"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "missing"
    return 0
  fi
  if docker compose version >/dev/null 2>&1; then
    echo "ready"
  else
    echo "docker_no_compose"
  fi
}

detect_existing_installation() {
  local root_dir="${1:-${SYNORA_ROOT_DIR:-.}}"
  local deploy_dir="$root_dir/deployment"

  EXISTING_INSTALL="none"
  EXISTING_PATH=""

  if [[ -f "$deploy_dir/standard/.env" ]] || [[ -d "$deploy_dir/standard/data/couchdb" && -n "$(ls -A "$deploy_dir/standard/data/couchdb" 2>/dev/null)" ]]; then
    EXISTING_INSTALL="standard"
    EXISTING_PATH="$deploy_dir/standard"
    return 0
  fi

  if [[ -f "$deploy_dir/lite/.env" ]] || [[ -f "$deploy_dir/lite/data/api/synora.db" ]]; then
    EXISTING_INSTALL="lite"
    EXISTING_PATH="$deploy_dir/lite"
    return 0
  fi

  if [[ -f "$deploy_dir/.env" ]] || [[ -d "$deploy_dir/data/couchdb" && -n "$(ls -A "$deploy_dir/data/couchdb" 2>/dev/null)" ]]; then
    EXISTING_INSTALL="legacy"
    EXISTING_PATH="$deploy_dir"
    return 0
  fi
}

check_port_status() {
  local port="$1"
  if [[ -n "${SYNORA_PORTS_IN_USE:-}" ]]; then
    if [[ " $SYNORA_PORTS_IN_USE " == *" $port "* ]]; then
      echo "in_use"
    else
      echo "free"
    fi
    return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"; then
      echo "in_use"
    else
      echo "free"
    fi
    return 0
  fi
  if command -v lsof >/dev/null 2>&1; then
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
      echo "in_use"
    else
      echo "free"
    fi
    return 0
  fi
  echo "unknown"
}

format_ram_display() {
  local ram_mb="$1"
  if (( ram_mb >= 1024 )); then
    awk -v mb="$ram_mb" 'BEGIN { printf "%.1f GB (%d MB)", mb/1024, mb }'
  else
    echo "${ram_mb} MB"
  fi
}

recommend_mode() {
  local total_ram_mb="$1"
  local cpu_cores="$2"

  LOW_RAM_WARNING=0
  RECOMMENDED_MODE="lite"
  RECOMMENDATION_REASON=""

  if (( total_ram_mb < 950 )); then
    LOW_RAM_WARNING=1
    RECOMMENDED_MODE="lite"
    RECOMMENDATION_REASON="Below 1 GB minimum RAM (${total_ram_mb} MB detected)"
  elif (( total_ram_mb >= 1900 && cpu_cores >= 2 )); then
    LOW_RAM_WARNING=0
    RECOMMENDED_MODE="standard"
    RECOMMENDATION_REASON="2+ GB RAM and 2+ vCPU detected"
  else
    LOW_RAM_WARNING=0
    RECOMMENDED_MODE="lite"
    if (( total_ram_mb >= 1900 && cpu_cores < 2 )); then
      RECOMMENDATION_REASON="Single vCPU mixed configuration; Lite Mode recommended"
    else
      RECOMMENDATION_REASON="1 GB to <2 GB RAM target; Lite Mode recommended"
    fi
  fi
}

collect_system_report() {
  local root_dir="${1:-${SYNORA_ROOT_DIR:-.}}"
  TOTAL_RAM_KB="$(detect_total_ram_kb)"
  AVAIL_RAM_KB="$(detect_available_ram_kb)"
  SWAP_KB="$(detect_swap_kb)"
  TOTAL_RAM_MB=$(( TOTAL_RAM_KB / 1024 ))
  AVAIL_RAM_MB=$(( AVAIL_RAM_KB / 1024 ))
  SWAP_MB=$(( SWAP_KB / 1024 ))
  # shellcheck disable=SC2034
  TOTAL_RAM_DISPLAY="$(format_ram_display "$TOTAL_RAM_MB")"
  # shellcheck disable=SC2034
  AVAIL_RAM_DISPLAY="$(format_ram_display "$AVAIL_RAM_MB")"
  SWAP_DISPLAY="$(format_ram_display "$SWAP_MB")"
  CPU_CORES="$(detect_cpu_cores)"
  ARCH="$(detect_arch)"
  DISK_GB="$(detect_disk_gb)"
  detect_os_info
  DOCKER_STATUS="$(detect_docker_status)"
  detect_existing_installation "$root_dir"
  PORT_80_STATUS="$(check_port_status 80)"
  PORT_443_STATUS="$(check_port_status 443)"
  PORT_3000_STATUS="$(check_port_status 3000)"
  recommend_mode "$TOTAL_RAM_MB" "$CPU_CORES"
}

ensure_low_ram_swap() {
  if [[ "${SYNORA_SKIP_SWAP:-0}" == "1" ]] || [[ "${SYNORA_DRY_RUN:-0}" == "1" ]] || [[ "${EUID:-1}" -ne 0 ]]; then
    return 0
  fi

  local meminfo="${SYNORA_MEMINFO_FILE:-/proc/meminfo}"
  if [[ ! -r "$meminfo" ]]; then
    return 0
  fi

  local ram_mb="${TOTAL_RAM_MB:-0}"
  local swap_mb="${SWAP_MB:-0}"
  local disk_gb="${DISK_GB:-0}"
  if (( ram_mb <= 0 )); then
    ram_mb=$(( $(detect_total_ram_kb) / 1024 ))
  fi
  swap_mb=$(( $(detect_swap_kb) / 1024 ))
  if (( disk_gb <= 0 )); then
    disk_gb="$(detect_disk_gb)"
  fi

  if (( ram_mb >= 1800 || swap_mb >= 512 )); then
    return 0
  fi

  if (( disk_gb < 3 )); then
    echo "Warning: Low RAM (${ram_mb} MB, swap ${swap_mb} MB) and low free disk (${disk_gb} GB); skipping swapfile setup." >&2
    return 0
  fi

  local swap_file="${SYNORA_SWAP_FILE:-/swapfile}"
  if [[ -e "$swap_file" ]]; then
    if command -v swapon >/dev/null 2>&1 && ! grep -qF "$swap_file" /proc/swaps 2>/dev/null; then
      swapon "$swap_file" 2>/dev/null || true
    fi
    SWAP_KB="$(detect_swap_kb)"
    SWAP_MB=$(( SWAP_KB / 1024 ))
    SWAP_DISPLAY="$(format_ram_display "$SWAP_MB")"
    return 0
  fi

  echo "Low-RAM host detected (${ram_mb} MB RAM, ${swap_mb} MB swap). Creating 1 GB swapfile at ${swap_file} to prevent OOM freezes..." >&2
  local created=0
  if command -v fallocate >/dev/null 2>&1 && fallocate -l 1G "$swap_file" 2>/dev/null; then
    created=1
  elif dd if=/dev/zero of="$swap_file" bs=1M count=1024 status=none 2>/dev/null; then
    created=1
  fi

  if [[ "$created" -ne 1 ]]; then
    rm -f -- "$swap_file" 2>/dev/null || true
    echo "Warning: Could not allocate ${swap_file}; continuing without swap." >&2
    return 0
  fi

  chmod 600 "$swap_file"
  if ! mkswap "$swap_file" >/dev/null 2>&1 || ! swapon "$swap_file" 2>/dev/null; then
    rm -f -- "$swap_file" 2>/dev/null || true
    echo "Warning: Swap is not permitted in this container/kernel environment; continuing without swap." >&2
    return 0
  fi

  if [[ -w /etc/fstab ]] && ! grep -qE "^[[:space:]]*${swap_file}[[:space:]]" /etc/fstab 2>/dev/null; then
    printf '%s none swap sw 0 0\n' "$swap_file" >> /etc/fstab || true
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
  fi

  SWAP_KB="$(detect_swap_kb)"
  SWAP_MB=$(( SWAP_KB / 1024 ))
  SWAP_DISPLAY="$(format_ram_display "$SWAP_MB")"
  echo "Swap enabled (${SWAP_DISPLAY}) at ${swap_file}." >&2
}

run_bootstrap_upgrade() {
  local bootstrap_url="$1"
  local target_dir="$2"
  local target_version="$3"
  local no_cache="${4:-0}"
  shift 4

  local tmp_script
  tmp_script="$(mktemp -t synora-bootstrap-run.XXXXXX)"
  trap 'rm -f -- "$tmp_script"' RETURN

  if [[ -n "${SYNORA_BOOTSTRAP_SCRIPT:-}" ]]; then
    cp -- "$SYNORA_BOOTSTRAP_SCRIPT" "$tmp_script"
  else
    curl -fsSL --proto '=https' --tlsv1.2 "$bootstrap_url" -o "$tmp_script"
  fi

  local flags=("--upgrade" "--version" "$target_version" "--dir" "$target_dir")
  if [[ "$no_cache" == "1" ]]; then
    flags+=("--no-cache")
  fi
  if [[ $# -gt 0 ]]; then
    flags+=("$@")
  fi

  SYNORA_NO_CACHE_BUILD="$no_cache" bash "$tmp_script" "${flags[@]}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  set -Eeuo pipefail
  MODE_FLAG="${1:-}"
  ROOT_ARG="${2:-${SYNORA_ROOT_DIR:-.}}"
  collect_system_report "$ROOT_ARG"
  if [[ "$MODE_FLAG" == "--json" ]]; then
    cat <<EOF
{
  "totalRamMb": ${TOTAL_RAM_MB},
  "availableRamMb": ${AVAIL_RAM_MB},
  "swapMb": ${SWAP_MB},
  "cpuCores": ${CPU_CORES},
  "arch": "${ARCH}",
  "diskGb": ${DISK_GB},
  "osId": "${OS_ID}",
  "osVersion": "${OS_VERSION}",
  "osPretty": "${OS_PRETTY}",
  "osCodename": "${OS_CODENAME}",
  "osSupported": $([[ "$OS_SUPPORTED" -eq 1 ]] && echo "true" || echo "false"),
  "dockerStatus": "${DOCKER_STATUS}",
  "existingInstall": "${EXISTING_INSTALL}",
  "existingPath": "${EXISTING_PATH}",
  "ports": { "80": "${PORT_80_STATUS}", "443": "${PORT_443_STATUS}", "3000": "${PORT_3000_STATUS}" },
  "recommendedMode": "${RECOMMENDED_MODE}",
  "lowRamWarning": $([[ "$LOW_RAM_WARNING" -eq 1 ]] && echo "true" || echo "false"),
  "recommendationReason": "${RECOMMENDATION_REASON}"
}
EOF
  else
    echo "RECOMMENDED_MODE=${RECOMMENDED_MODE}"
    echo "LOW_RAM_WARNING=${LOW_RAM_WARNING}"
    echo "TOTAL_RAM_MB=${TOTAL_RAM_MB}"
    echo "CPU_CORES=${CPU_CORES}"
    echo "ARCH=${ARCH}"
    echo "EXISTING_INSTALL=${EXISTING_INSTALL}"
  fi
fi
