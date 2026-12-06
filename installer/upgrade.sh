#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP_URL="${SYNORA_BOOTSTRAP_URL:-https://synora.codesec.me/install.sh}"
TARGET_VERSION="${SYNORA_VERSION:-latest}"
LOCAL_ONLY="0"
NO_CACHE="0"
DRY_RUN="0"

usage() {
  cat <<EOF
Synora Server Upgrade Helper

Usage:
  sudo bash installer/upgrade.sh [options]

Options:
  -v, --version <tag|latest>  Target release tag to download (default: latest)
      --local                 Skip remote download; rebuild Docker and deploy local files in ${ROOT_DIR}
      --no-cache              Rebuild Docker API image without cache
      --dry-run               Print upgrade plan without modifying files or containers
  -h, --help                  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version)
      if [[ -z "${2:-}" ]]; then
        echo "Error: --version requires a tag or 'latest'." >&2
        exit 1
      fi
      TARGET_VERSION="$2"
      shift 2
      ;;
    --local)
      LOCAL_ONLY="1"
      shift
      ;;
    --no-cache)
      NO_CACHE="1"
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
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]] && [[ "${SYNORA_ALLOW_NON_ROOT:-0}" != "1" ]] && [[ "$DRY_RUN" != "1" ]]; then
  echo "Please run with sudo: sudo bash installer/upgrade.sh"
  exit 1
fi

EXTRA_FLAGS=("--upgrade")
if [[ "$NO_CACHE" == "1" ]]; then
  EXTRA_FLAGS+=("--no-cache")
fi

if [[ "$LOCAL_ONLY" == "1" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[synora] Dry run: would rebuild Docker and redeploy local files at '${ROOT_DIR}' (${EXTRA_FLAGS[*]})."
    exit 0
  fi
  exec env SYNORA_NO_CACHE_BUILD="$NO_CACHE" bash "$ROOT_DIR/installer/install.sh" "${EXTRA_FLAGS[@]}"
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[synora] Dry run: would fetch Synora '${TARGET_VERSION}' from ${BOOTSTRAP_URL}, upgrade '${ROOT_DIR}', rebuild Docker, and deploy (${EXTRA_FLAGS[*]})."
  exit 0
fi

exec bash -c 'curl -fsSL --proto "=https" --tlsv1.2 "$1" | SYNORA_NO_CACHE_BUILD="$2" bash -s -- "$@"' _ \
  "$BOOTSTRAP_URL" "$NO_CACHE" --upgrade --version "$TARGET_VERSION" --dir "$ROOT_DIR" "${EXTRA_FLAGS[@]}"
