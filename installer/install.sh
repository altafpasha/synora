#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=installer/lib/system-detect.sh
source "$ROOT_DIR/installer/lib/system-detect.sh"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash installer/install.sh"
  exit 1
fi

SYNORA_UPGRADE_MODE="${SYNORA_UPGRADE_MODE:-0}"
SYNORA_NO_CACHE_BUILD="${SYNORA_NO_CACHE_BUILD:-0}"
for arg in "$@"; do
  case "$arg" in
    --upgrade)
      SYNORA_UPGRADE_MODE="1"
      ;;
    --no-cache)
      SYNORA_NO_CACHE_BUILD="1"
      ;;
  esac
done

get_installed_version() {
  local version="unknown"
  if [[ -f "$ROOT_DIR/manifest.json" ]]; then
    version="$(awk -F'"' '/"version"[[:space:]]*:/ { print $4; exit }' "$ROOT_DIR/manifest.json" || true)"
  elif [[ -f "$ROOT_DIR/server/package.json" ]]; then
    version="$(awk -F'"' '/"version"[[:space:]]*:/ { print $4; exit }' "$ROOT_DIR/server/package.json" || true)"
  fi
  printf '%s' "${version:-unknown}"
}

check_latest_server_release() {
  if [[ -n "${SYNORA_LATEST_TAG:-}" ]]; then
    printf '%s' "$SYNORA_LATEST_TAG"
    return 0
  fi
  curl -fsSL --max-time 3 -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/altafpasha/synora/releases/latest" 2>/dev/null \
    | awk -F'"' '/"tag_name"[[:space:]]*:/ { print $4; exit }' || true
}

fetch_and_upgrade_latest() {
  local target_tag="${1:-latest}"
  local bootstrap_url="${SYNORA_BOOTSTRAP_URL:-https://synora.codesec.me/install.sh}"
  echo
  echo "Downloading Synora (${target_tag}), rebuilding Docker image, and deploying..."
  run_bootstrap_upgrade "$bootstrap_url" "$ROOT_DIR" "$target_tag" "$SYNORA_NO_CACHE_BUILD"
  exit $?
}

ensure_docker_ready() {
  ensure_low_ram_swap
  if [[ "$DOCKER_STATUS" != "ready" ]]; then
    echo
    echo "Installing Docker Engine and Compose plugin..."
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get update
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y ca-certificates curl
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    # shellcheck disable=SC1091
    . /etc/os-release
    DOCKER_CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
    if [[ -z "$DOCKER_CODENAME" ]]; then
      echo "Error: Could not determine Ubuntu codename from /etc/os-release for Docker repository setup." >&2
      exit 1
    fi
    DOCKER_ARCH="$(dpkg --print-architecture)"
    echo "deb [arch=${DOCKER_ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${DOCKER_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    if ! DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get update || ! DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; then
      echo "Error: Failed to install Docker packages for codename '${DOCKER_CODENAME}' (${DOCKER_ARCH})." >&2
      echo "Check Docker repository availability at https://download.docker.com/linux/ubuntu/dists/${DOCKER_CODENAME}/ or install Docker manually before re-running installer/install.sh." >&2
      exit 1
    fi
  fi

  docker compose version >/dev/null
}

verify_synora_api_routes() {
  CAPS_ROUTE_OK=0
  KEYS_ROUTE_OK=0
  PAIR_VALIDATE_ROUTE_OK=0
  SERVER_API_VERSION=""

  local caps_out=""
  local exec_cmd=(docker compose exec -T -e NODE_OPTIONS=--max-old-space-size=64 api node -e "
    Promise.all([
      fetch('http://127.0.0.1:3000/api/capabilities', { signal: AbortSignal.timeout(4000) }).then(async r => ({ status: r.status, body: await r.json().catch(() => null) })),
      fetch('http://127.0.0.1:3000/api/devices/keys', { signal: AbortSignal.timeout(4000) }).then(async r => { await r.body?.cancel().catch(() => {}); return r.status; }),
      fetch('http://127.0.0.1:3000/api/pair/validate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(4000) }).then(async r => { await r.body?.cancel().catch(() => {}); return r.status; }),
    ]).then(([caps, keysStatus, pairStatus]) => {
      const features = Array.isArray(caps.body?.features) ? caps.body.features : [];
      const capsOk = caps.status === 200 && Number(caps.body?.apiVersion || 0) >= 2 && features.includes('pairing_validate') && features.includes('device_keys');
      console.log([
        capsOk ? 1 : 0,
        keysStatus === 401 ? 1 : 0,
        pairStatus === 400 ? 1 : 0,
        String(caps.body?.version || '').replace(/[^0-9A-Za-z._-]/g, ''),
      ].join('|'));
      process.exit(0);
    }).catch(() => process.exit(1));
  ")

  if command -v timeout >/dev/null 2>&1; then
    caps_out="$(timeout 15 "${exec_cmd[@]}" </dev/null 2>/dev/null || true)"
  else
    caps_out="$("${exec_cmd[@]}" </dev/null 2>/dev/null || true)"
  fi

  if [[ -n "$caps_out" ]]; then
    IFS='|' read -r CAPS_ROUTE_OK KEYS_ROUTE_OK PAIR_VALIDATE_ROUTE_OK SERVER_API_VERSION <<< "$caps_out"
  fi
}

print_api_verification_summary() {
  local deploy_dir="$1"
  if [[ "${CAPS_ROUTE_OK:-0}" -eq 1 ]]; then
    echo "API Capabilities (/api/capabilities): active${SERVER_API_VERSION:+ (v${SERVER_API_VERSION})}"
  else
    echo "API Capabilities (/api/capabilities): still starting or failed check"
  fi
  if [[ "${KEYS_ROUTE_OK:-0}" -eq 1 ]]; then
    echo "Device Encryption Routes (/api/devices/keys): active"
  else
    echo "Device Encryption Routes (/api/devices/keys): still starting or failed check"
  fi
  if [[ "${PAIR_VALIDATE_ROUTE_OK:-0}" -eq 1 ]]; then
    echo "QR Pairing Validation Route (/api/pair/validate): active"
  else
    echo "QR Pairing Validation Route (/api/pair/validate): still starting or failed check"
  fi
  if [[ "${CAPS_ROUTE_OK:-0}" -ne 1 || "${KEYS_ROUTE_OK:-0}" -ne 1 || "${PAIR_VALIDATE_ROUTE_OK:-0}" -ne 1 ]]; then
    echo "Warning: One or more pairing/E2EE route checks did not confirm yet. Run 'cd ${deploy_dir} && docker compose logs api' or 'docker compose up -d --build --force-recreate api'."
  fi
}

run_in_place_upgrade() {
  local mode="$1"
  local deploy_dir="$2"
  local env_file="$deploy_dir/.env"

  echo
  echo "=== Synora: Upgrading ${mode} installation in place ==="
  echo "Deployment directory: ${deploy_dir}"

  if [[ ! -f "$env_file" ]]; then
    echo "Warning: No existing ${env_file} found. Continuing to full setup wizard..."
    return 1
  fi

  ensure_docker_ready

  if [[ -d "$deploy_dir/data" && -x "$ROOT_DIR/installer/backup-and-restore.sh" ]]; then
    echo "Creating pre-upgrade backup..."
    bash "$ROOT_DIR/installer/backup-and-restore.sh" backup "$mode"
  fi

  # shellcheck disable=SC1090
  source "$env_file"
  mkdir -p "$deploy_dir/data/api"
  chmod 700 "$deploy_dir/data" "$deploy_dir/data/api"
  chown 1000:1000 "$deploy_dir/data/api"
  chmod 600 "$env_file"

  echo "Building updated Docker image for ${mode} mode (this may take 1-2 minutes on a 1 GB RAM VPS)..."
  cd "$deploy_dir"
  if (( TOTAL_RAM_MB < 1800 )); then
    export COMPOSE_PARALLEL_LIMIT=1
    export BUILDX_NO_DEFAULT_ATTESTATIONS=1
  fi
  local build_flags=("--pull")
  if [[ "$SYNORA_NO_CACHE_BUILD" == "1" ]]; then
    build_flags+=("--no-cache")
  fi
  docker compose build "${build_flags[@]}" api

  echo "Deploying updated ${mode} containers..."
  docker compose pull cloudflared-quick cloudflared-named caddy couchdb >/dev/null 2>&1 || true
  docker compose up -d --force-recreate --remove-orphans
  docker image prune -f >/dev/null 2>&1 || true

  echo "Waiting for API container healthcheck..."
  local healthy=0
  for _ in $(seq 1 30); do
    local api_cid
    api_cid="$(docker compose ps -q api </dev/null 2>/dev/null | head -n 1 || true)"
    if [[ -n "$api_cid" ]]; then
      local status
      status="$(docker inspect -f '{{.State.Health.Status}}' "$api_cid" </dev/null 2>/dev/null || true)"
      if [[ "$status" == "healthy" ]]; then
        healthy=1
        break
      fi
    fi
    sleep 2
  done

  echo "Verifying Synora pairing and E2EE API routes..."
  verify_synora_api_routes

  local server_url=""
  if [[ "${COMPOSE_PROFILES:-quick}" == "quick" ]]; then
    server_url="$(docker compose logs --tail 200 --no-color cloudflared-quick </dev/null 2>/dev/null | grep -oE 'https://[A-Za-z0-9-]+\.trycloudflare\.com' | tail -n 1 || true)"
  elif [[ -n "${SYNORA_DOMAIN:-}" ]]; then
    server_url="https://${SYNORA_DOMAIN}"
  fi

  echo
  echo "Synora Docker build & deploy completed!"
  echo "Mode: $([[ "$mode" == "lite" ]] && echo "Lite" || echo "Standard") (version: $(get_installed_version))"
  if [[ -n "$server_url" ]]; then
    echo "Server URL: ${server_url}"
  fi
  if [[ "$healthy" -eq 1 ]]; then
    echo "API Health: healthy"
  else
    echo "API Health: starting (check 'cd ${deploy_dir} && docker compose logs api')"
  fi
  print_api_verification_summary "$deploy_dir"
  echo "Preserved: .env credentials, vaults, device tokens, E2EE keys, and files."
  exit 0
}

collect_system_report "$ROOT_DIR"

if [[ "${OS_SUPPORTED:-0}" -ne 1 ]]; then
  if [[ "${SYNORA_ALLOW_UNSUPPORTED_OS:-0}" == "1" ]]; then
    echo "Warning: Continuing on unsupported OS '${OS_PRETTY}' (SYNORA_ALLOW_UNSUPPORTED_OS=1)."
  else
    echo "Warning: Detected OS '${OS_PRETTY}' (ID=${OS_ID}, VERSION_ID=${OS_VERSION})."
    echo "Synora officially targets Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, and Ubuntu 26.04 LTS."
    read -r -p "Continue anyway at your own risk? [y/N]: " OS_CONFIRM
    if [[ ! "${OS_CONFIRM:-N}" =~ ^[Yy]$ ]]; then
      exit 1
    fi
  fi
fi

REC_LABEL="$([[ "$RECOMMENDED_MODE" == "standard" ]] && echo "STANDARD MODE" || echo "LITE MODE")"
LITE_TAG="$([[ "$RECOMMENDED_MODE" == "lite" ]] && echo " (Recommended)" || echo "")"
STD_TAG="$([[ "$RECOMMENDED_MODE" == "standard" ]] && echo " (Recommended)" || echo "")"
DEFAULT_CHOICE="$([[ "$RECOMMENDED_MODE" == "standard" ]] && echo "2" || echo "1")"

echo
echo "========================================"
echo "          SYNORA INSTALLER"
echo "========================================"
echo
echo "System detected:"
echo
echo "CPU: ${CPU_CORES} vCPU"
echo "RAM: ${TOTAL_RAM_DISPLAY} (Available: ${AVAIL_RAM_DISPLAY}, Swap: ${SWAP_DISPLAY})"
echo "Disk: ${DISK_GB} GB available"
echo "Architecture: ${ARCH}"
echo "OS: ${OS_PRETTY}"
echo "Docker: ${DOCKER_STATUS}"
echo "Existing installation: ${EXISTING_INSTALL}"
echo "Ports (80/443/3000): ${PORT_80_STATUS} / ${PORT_443_STATUS} / ${PORT_3000_STATUS}"
echo

if [[ "$LOW_RAM_WARNING" -eq 1 ]]; then
  echo "WARNING: Detected RAM (${TOTAL_RAM_MB} MB) is below the 1 GB minimum requirement."
  echo "Synora may experience out-of-memory pressure without swap enabled."
  read -r -p "Do you explicitly confirm continuing below minimum RAM? [y/N]: " LOW_RAM_CONFIRM
  if [[ ! "${LOW_RAM_CONFIRM:-N}" =~ ^[Yy]$ ]]; then
    echo "Installation cancelled."
    exit 1
  fi
  echo
fi

if [[ "$EXISTING_INSTALL" == "lite" || "$EXISTING_INSTALL" == "standard" ]]; then
  if [[ "$SYNORA_UPGRADE_MODE" == "1" ]]; then
    run_in_place_upgrade "$EXISTING_INSTALL" "$EXISTING_PATH" || true
  fi

  LOCAL_VERSION="$(get_installed_version)"
  LATEST_RELEASE="$(check_latest_server_release)"
  echo "Existing installation detected (${EXISTING_INSTALL} mode at ${EXISTING_PATH}, installed=${LOCAL_VERSION})."
  if [[ -n "$LATEST_RELEASE" && "$LATEST_RELEASE" != "$LOCAL_VERSION" ]]; then
    echo "NEW SERVER UPDATE AVAILABLE: ${LOCAL_VERSION} -> ${LATEST_RELEASE}"
  elif [[ -n "$LATEST_RELEASE" ]]; then
    echo "Latest GitHub release: ${LATEST_RELEASE} (matches installed version)."
  fi
  echo
  if [[ "$EXISTING_INSTALL" == "lite" ]]; then
    echo "Choose what you want to do:"
    echo
    echo "[1] Download update (${LATEST_RELEASE:-latest}), build Docker & deploy (Recommended)"
    echo "    - Pulls new Synora release, preserves .env, vaults, tokens & E2EE keys"
    echo "    - Backs up data, rebuilds API Docker container, and deploys live"
    echo
    echo "[2] Build Docker & deploy using current local files"
    echo "    - Rebuilds API Docker image from '${ROOT_DIR}' without downloading"
    echo
    echo "[3] Migrate Lite Mode -> Standard Mode (CouchDB 3.4)"
    echo "    - Back up SQLite and upgrade to CouchDB (${RECOMMENDATION_REASON})"
    echo
    echo "[4] Reconfigure / Re-run full setup wizard"
    echo
    echo "[5] Exit"
    echo
    read -r -p "Select action [1/2/3/4/5] (default 1): " EXIST_ACTION
    EXIST_ACTION="${EXIST_ACTION:-1}"
    case "$EXIST_ACTION" in
      1) fetch_and_upgrade_latest "${LATEST_RELEASE:-latest}" ;;
      2) run_in_place_upgrade "lite" "$EXISTING_PATH" || true ;;
      3) exec bash "$ROOT_DIR/installer/upgrade-to-standard.sh" ;;
      4) ;;
      5) echo "Exiting installer."; exit 0 ;;
      *) echo "Invalid selection."; exit 1 ;;
    esac
  else
    echo "Choose what you want to do:"
    echo
    echo "[1] Download update (${LATEST_RELEASE:-latest}), build Docker & deploy (Recommended)"
    echo "    - Pulls new Synora release, preserves .env, CouchDB vaults, tokens & E2EE keys"
    echo "    - Backs up data, rebuilds API Docker container, and deploys live"
    echo
    echo "[2] Build Docker & deploy using current local files"
    echo "    - Rebuilds API Docker image from '${ROOT_DIR}' without downloading"
    echo
    echo "[3] Reconfigure / Re-run full setup wizard"
    echo
    echo "[4] Exit"
    echo
    read -r -p "Select action [1/2/3/4] (default 1): " EXIST_ACTION
    EXIST_ACTION="${EXIST_ACTION:-1}"
    case "$EXIST_ACTION" in
      1) fetch_and_upgrade_latest "${LATEST_RELEASE:-latest}" ;;
      2) run_in_place_upgrade "standard" "$EXISTING_PATH" || true ;;
      3) ;;
      4) echo "Exiting installer."; exit 0 ;;
      *) echo "Invalid selection."; exit 1 ;;
    esac
  fi
fi

echo "Recommended installation: ${REC_LABEL}"
echo "Reason: ${RECOMMENDATION_REASON}"
echo
echo "Choose your installation:"
echo
echo "[1] Lite Mode${LITE_TAG}"
echo "    - Optimized for 1 GB RAM / 1 vCPU"
echo "    - Lightweight synchronization server (Node.js + Fastify + WebSocket)"
echo "    - SQLite"
echo "    - Cloudflare Tunnel"
echo "    - Low resource usage"
echo
echo "[2] Standard Mode${STD_TAG}"
echo "    - For larger VPS servers (2+ GB RAM, 2+ vCPU)"
echo "    - CouchDB + Fastify + WebSocket services"
echo "    - Additional performance headroom"
echo "    - Suitable for larger vaults and more devices"
echo
echo "[3] Exit"
echo

read -r -p "Select installation [1/2/3] (default ${DEFAULT_CHOICE}): " SELECTION
SELECTION="${SELECTION:-$DEFAULT_CHOICE}"

case "$SELECTION" in
  1) SELECTED_MODE="lite" ;;
  2) SELECTED_MODE="standard" ;;
  3) echo "Exiting installer."; exit 0 ;;
  *) echo "Invalid selection."; exit 1 ;;
esac

if [[ "$SELECTED_MODE" == "standard" ]] && (( TOTAL_RAM_MB < 1900 || CPU_CORES < 2 )); then
  echo
  echo "Warning: Standard Mode targets >= 2 GB RAM and >= 2 vCPU."
  echo "Detected: ${TOTAL_RAM_DISPLAY}, ${CPU_CORES} vCPU."
  read -r -p "Continue with Standard Mode anyway? [y/N]: " FORCE_STD
  if [[ ! "${FORCE_STD:-N}" =~ ^[Yy]$ ]]; then
    echo "Installation cancelled."
    exit 1
  fi
fi

ensure_docker_ready

# Handle upgrade from existing Lite installation to Standard Mode safely.
if [[ "$EXISTING_INSTALL" == "lite" && "$SELECTED_MODE" == "standard" ]]; then
  echo
  echo "Existing Lite Mode installation detected at ${EXISTING_PATH}."
  read -r -p "Migrate existing Lite vaults and devices to Standard Mode? [Y/n]: " DO_UPGRADE
  DO_UPGRADE="${DO_UPGRADE:-Y}"
  if [[ "$DO_UPGRADE" =~ ^[Yy]$ ]]; then
    exec bash "$ROOT_DIR/installer/upgrade-to-standard.sh"
  else
    echo "Aborted to avoid overwriting existing Lite installation."
    exit 1
  fi
fi

DEPLOY_DIR="$ROOT_DIR/deployment/$SELECTED_MODE"
ENV_FILE="$DEPLOY_DIR/.env"

echo
echo "HTTPS exposure method:"
echo "[1] Cloudflare Quick Tunnel (instant HTTPS URL, no domain required)"
echo "[2] Permanent Cloudflare Tunnel (use your own domain + tunnel token)"
if [[ "$SELECTED_MODE" == "standard" ]]; then
  echo "[3] Direct Caddy HTTPS (own domain, ports 80/443 must be free)"
fi
read -r -p "Select HTTPS mode (default 1): " HTTPS_CHOICE
HTTPS_CHOICE="${HTTPS_CHOICE:-1}"

COMPOSE_PROFILES="quick"
CLOUDFLARE_TUNNEL_TOKEN=""
DOMAIN=""
EMAIL=""

if [[ "$HTTPS_CHOICE" == "2" ]]; then
  COMPOSE_PROFILES="named"
  read -r -p "Public hostname configured in Cloudflare Tunnel (e.g. sync.example.com): " DOMAIN
  if [[ ! "$DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; then
    echo "Invalid hostname."
    exit 1
  fi
  read -r -s -p "Cloudflare Tunnel token: " CLOUDFLARE_TUNNEL_TOKEN
  echo
  if [[ -z "$CLOUDFLARE_TUNNEL_TOKEN" ]]; then
    echo "Cloudflare Tunnel token cannot be empty."
    exit 1
  fi
elif [[ "$HTTPS_CHOICE" == "3" && "$SELECTED_MODE" == "standard" ]]; then
  COMPOSE_PROFILES="caddy"
  if [[ "$PORT_80_STATUS" == "in_use" || "$PORT_443_STATUS" == "in_use" ]]; then
    echo "Warning: Port 80 or 443 appears to be in use. Caddy requires ports 80 and 443."
  fi
  read -r -p "Public hostname (e.g. sync.example.com): " DOMAIN
  read -r -p "Email for HTTPS certificate notices: " EMAIL
  if [[ ! "$DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; then
    echo "Invalid hostname."
    exit 1
  fi
  if [[ ! "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]; then
    echo "Invalid email address."
    exit 1
  fi
fi

mkdir -p "$DEPLOY_DIR/data/api"
chmod 700 "$DEPLOY_DIR/data" "$DEPLOY_DIR/data/api"
chown 1000:1000 "$DEPLOY_DIR/data/api"

if [[ "$SELECTED_MODE" == "standard" ]]; then
  mkdir -p "$DEPLOY_DIR/data/couchdb" "$DEPLOY_DIR/data/caddy" "$DEPLOY_DIR/config/caddy"
  chmod 700 "$DEPLOY_DIR/data/couchdb"
fi

REUSE_ENV="n"
if [[ -f "$ENV_FILE" ]]; then
  echo
  echo "Existing ${SELECTED_MODE} configuration detected at $ENV_FILE."
  read -r -p "Reuse existing credentials and update tunnel/domain settings only? [Y/n]: " REUSE_ENV
  REUSE_ENV="${REUSE_ENV:-Y}"
fi

if [[ "$REUSE_ENV" =~ ^[Yy]$ ]]; then
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  API_KEY="${SYNORA_API_KEY:-$(openssl rand -hex 32)}"
  COUCH_USER="${COUCHDB_USER:-synora}"
  COUCH_PASS="${COUCHDB_PASSWORD:-$(openssl rand -hex 24)}"
  KEY_NOTE="Reused existing key stored in ${ENV_FILE} (hidden; inspect with sudo cat ${ENV_FILE})."
  SHOW_ROTATE_NOTE=1
else
  API_KEY="$(openssl rand -hex 32)"
  COUCH_USER="synora"
  COUCH_PASS="$(openssl rand -hex 24)"
  KEY_NOTE="${API_KEY}"
  SHOW_ROTATE_NOTE=1
fi

umask 077
if [[ "$SELECTED_MODE" == "lite" ]]; then
  cat > "$ENV_FILE" <<EOF
COMPOSE_PROFILES=${COMPOSE_PROFILES}
SYNORA_MODE=lite
SYNORA_API_KEY=${API_KEY}
CLOUDFLARE_TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN}
SYNORA_DOMAIN=${DOMAIN}
EOF
else
  cat > "$ENV_FILE" <<EOF
COMPOSE_PROFILES=${COMPOSE_PROFILES}
SYNORA_MODE=standard
SYNORA_API_KEY=${API_KEY}
COUCHDB_USER=${COUCH_USER}
COUCHDB_PASSWORD=${COUCH_PASS}
COUCHDB_DB=synora_meta
CLOUDFLARE_TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN}
SYNORA_DOMAIN=${DOMAIN}
ACME_EMAIL=${EMAIL}
EOF
fi
chmod 600 "$ENV_FILE"

cd "$DEPLOY_DIR"
if (( TOTAL_RAM_MB < 1800 )); then
  export COMPOSE_PARALLEL_LIMIT=1
  export BUILDX_NO_DEFAULT_ATTESTATIONS=1
  echo "Building Synora Docker image (low-RAM mode; this may take 1-2 minutes on 1 GB RAM VPS)..."
fi
docker compose up -d --build

verify_synora_api_routes

SERVER_URL="https://${DOMAIN}"
TUNNEL_STATUS="Connected"
if [[ "$COMPOSE_PROFILES" == "quick" ]]; then
  echo "Waiting for Cloudflare Quick Tunnel URL (this can take up to 60s on first start)..."
  SERVER_URL=""
  for _ in $(seq 1 30); do
    SERVER_URL="$(docker compose logs --tail 200 --no-color cloudflared-quick </dev/null 2>/dev/null | grep -oE 'https://[A-Za-z0-9-]+\.trycloudflare\.com' | tail -n 1 || true)"
    if [[ -n "$SERVER_URL" ]]; then
      break
    fi
    sleep 2
  done
  if [[ -z "$SERVER_URL" ]]; then
    SERVER_URL="Check 'docker compose -f ${DEPLOY_DIR}/docker-compose.yml logs cloudflared-quick'"
    TUNNEL_STATUS="Starting (check logs for trycloudflare.com URL)"
  fi
elif [[ "$COMPOSE_PROFILES" == "caddy" ]]; then
  TUNNEL_STATUS="Disabled (Caddy direct HTTPS active)"
fi

MODE_DISPLAY="$([[ "$SELECTED_MODE" == "lite" ]] && echo "Lite" || echo "Standard")"

echo
echo "Installation completed!"
echo
echo "Mode: ${MODE_DISPLAY}"
echo "Server URL: ${SERVER_URL}"
echo "Connection key: ${KEY_NOTE}"
echo
echo "RAM: ${TOTAL_RAM_DISPLAY}"
echo "CPU: ${CPU_CORES} vCPU (${ARCH})"
echo
echo "Services:"
echo "- API: Running"
if [[ "$SELECTED_MODE" == "lite" ]]; then
  echo "- Database: Running (SQLite)"
else
  echo "- Database: Running (CouchDB)"
fi
echo "- Cloudflare Tunnel: ${TUNNEL_STATUS}"
print_api_verification_summary "$DEPLOY_DIR"
echo
echo "Next step:"
echo "1. On your first device: Open Obsidian -> Settings -> Synora -> Create new vault (First device)"
echo "   and enter the Server URL and Connection key above."
echo "2. To pair additional devices with a QR code:"
echo "   - Click 'Generate QR code' inside Obsidian on your connected device, OR"
echo "   - Run 'sudo bash ${ROOT_DIR}/installer/pair.sh' on this VPS to display a 5-minute QR code."
echo "   (For security, permanent Connection keys are never placed in QR codes.)"
echo
if [[ "$SHOW_ROTATE_NOTE" -eq 1 ]]; then
  echo "Credential security:"
  echo "- Store this Connection key in a password manager; it is not written to application logs."
  echo "- Recover later: sudo grep SYNORA_API_KEY ${ENV_FILE}"
  echo "- Rotate securely: update SYNORA_API_KEY in ${ENV_FILE} and run 'cd ${DEPLOY_DIR} && docker compose up -d --force-recreate api'."
  echo "  (Already-paired devices keep working with their per-device tokens.)"
fi
