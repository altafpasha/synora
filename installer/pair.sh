#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=installer/lib/system-detect.sh
source "$ROOT_DIR/installer/lib/system-detect.sh"

if [[ "${EUID}" -ne 0 ]] && [[ "${SYNORA_ALLOW_NON_ROOT:-0}" != "1" ]]; then
  echo "Please run with sudo: sudo bash installer/pair.sh"
  exit 1
fi

detect_existing_installation "$ROOT_DIR"

if [[ "$EXISTING_INSTALL" != "lite" && "$EXISTING_INSTALL" != "standard" ]]; then
  echo "No Lite or Standard Synora deployment found."
  echo "Run: sudo bash installer/install.sh"
  exit 1
fi

DEPLOY_DIR="$EXISTING_PATH"
ENV_FILE="$DEPLOY_DIR/.env"
COMPOSE_FILE="$DEPLOY_DIR/docker-compose.yml"

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

SERVER_URL=""
if [[ "${COMPOSE_PROFILES:-quick}" == "quick" ]]; then
  SERVER_URL="$(docker compose -f "$COMPOSE_FILE" logs --no-color cloudflared-quick 2>/dev/null | grep -oE 'https://[A-Za-z0-9-]+\.trycloudflare\.com' | tail -n 1 || true)"
  if [[ -z "$SERVER_URL" ]]; then
    echo "Cloudflare Quick Tunnel URL is not ready yet. Check:"
    echo "  docker compose -f $COMPOSE_FILE logs cloudflared-quick"
    exit 1
  fi
elif [[ -n "${SYNORA_DOMAIN:-}" ]]; then
  SERVER_URL="https://${SYNORA_DOMAIN}"
else
  read -r -p "Public HTTPS Server URL (e.g. https://sync.example.com): " SERVER_URL
fi

set +e
docker compose -f "$COMPOSE_FILE" exec -T -e SYNORA_PUBLIC_URL="$SERVER_URL" api node src/pair-cli.js "$@"
EXIT_CODE=$?
set -e

if [[ "$EXIT_CODE" -eq 2 ]]; then
  echo
  echo "No vault has been created on this server yet."
  read -r -p "Create a new vault now and generate a 5-minute pairing QR code? [Y/n]: " CREATE_NOW
  CREATE_NOW="${CREATE_NOW:-Y}"
  if [[ "$CREATE_NOW" =~ ^[Yy]$ ]]; then
    read -r -p "Vault name (default: My Vault): " VAULT_NAME
    VAULT_NAME="${VAULT_NAME:-My Vault}"
    docker compose -f "$COMPOSE_FILE" exec -T -e SYNORA_PUBLIC_URL="$SERVER_URL" api \
      node src/pair-cli.js --init "$VAULT_NAME"
  else
    echo "Connect your first device in Obsidian → Settings → Synora → Create new vault (First device)."
  fi
elif [[ "$EXIT_CODE" -ne 0 ]]; then
  exit "$EXIT_CODE"
fi
