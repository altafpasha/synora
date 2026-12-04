#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LITE_DIR="$ROOT_DIR/deployment/lite"
STANDARD_DIR="$ROOT_DIR/deployment/standard"
BACKUP_ROOT="$ROOT_DIR/deployment/backups"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="$BACKUP_ROOT/lite-to-standard-$TIMESTAMP"

if [[ "${EUID}" -ne 0 ]] && [[ "${SYNORA_ALLOW_NON_ROOT:-0}" != "1" ]]; then
  echo "Please run with sudo: sudo bash installer/upgrade-to-standard.sh"
  exit 1
fi

if [[ ! -f "$LITE_DIR/.env" ]] || [[ ! -f "$LITE_DIR/data/api/synora.db" ]]; then
  echo "No Lite Mode installation found at $LITE_DIR (missing .env or data/api/synora.db)."
  exit 1
fi

echo "=== Synora: Upgrading from Lite Mode to Standard Mode ==="
echo "1. Creating backup at: $BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_ROOT" "$BACKUP_DIR"

echo "2. Stopping Lite Mode services cleanly..."
docker compose -f "$LITE_DIR/docker-compose.yml" down

cp -a "$LITE_DIR/data/api" "$BACKUP_DIR/api-data"
cp -a "$LITE_DIR/.env" "$BACKUP_DIR/lite.env"
chmod 600 "$BACKUP_DIR/lite.env"

# Load Lite configuration without printing secrets.
set -a
# shellcheck disable=SC1091
source "$LITE_DIR/.env"
set +a

mkdir -p "$STANDARD_DIR/data/api" "$STANDARD_DIR/data/couchdb" "$STANDARD_DIR/data/caddy" "$STANDARD_DIR/config/caddy"
chmod 700 "$STANDARD_DIR/data" "$STANDARD_DIR/data/api" "$STANDARD_DIR/data/couchdb"
chown 1000:1000 "$STANDARD_DIR/data/api"

if [[ -f "$STANDARD_DIR/.env" ]]; then
  # Reuse existing CouchDB credentials if Standard directory was already initialized.
  COUCH_USER_EXISTING="$(awk -F= '/^COUCHDB_USER=/{print $2; exit}' "$STANDARD_DIR/.env" || true)"
  COUCH_PASS_EXISTING="$(awk -F= '/^COUCHDB_PASSWORD=/{print $2; exit}' "$STANDARD_DIR/.env" || true)"
fi

COUCH_USER="${COUCH_USER_EXISTING:-synora}"
COUCH_PASS="${COUCH_PASS_EXISTING:-$(openssl rand -hex 24)}"

umask 077
cat > "$STANDARD_DIR/.env" <<EOF
COMPOSE_PROFILES=${COMPOSE_PROFILES:-quick}
SYNORA_MODE=standard
SYNORA_API_KEY=${SYNORA_API_KEY}
COUCHDB_USER=${COUCH_USER}
COUCHDB_PASSWORD=${COUCH_PASS}
COUCHDB_DB=synora_meta
CLOUDFLARE_TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN:-}
SYNORA_DOMAIN=${SYNORA_DOMAIN:-}
ACME_EMAIL=${ACME_EMAIL:-}
EOF
chmod 600 "$STANDARD_DIR/.env"

echo "3. Building Standard API image and starting CouchDB..."
docker compose -f "$STANDARD_DIR/docker-compose.yml" build api
docker compose -f "$STANDARD_DIR/docker-compose.yml" up -d couchdb

echo "4. Waiting for CouchDB healthcheck..."
for _ in $(seq 1 30); do
  STATUS="$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose -f "$STANDARD_DIR/docker-compose.yml" ps -q couchdb)" 2>/dev/null || true)"
  if [[ "$STATUS" == "healthy" ]]; then
    break
  fi
  sleep 2
done

echo "5. Migrating SQLite data to CouchDB and verifying record integrity..."
if ! docker compose -f "$STANDARD_DIR/docker-compose.yml" run --rm -T \
  -v "$LITE_DIR/data/api:/app/lite-data" \
  -e SYNORA_LITE_DATA_DIR=/app/lite-data \
  api node src/migrate.js; then
  echo
  echo "Migration failed! Your Lite installation and backup were NOT deleted."
  echo "Rollback instructions:"
  echo "  docker compose -f \"$STANDARD_DIR/docker-compose.yml\" down"
  echo "  docker compose -f \"$LITE_DIR/docker-compose.yml\" up -d"
  exit 1
fi

echo "6. Starting Standard Mode services..."
docker compose -f "$STANDARD_DIR/docker-compose.yml" up -d

echo
echo "Upgrade from Lite Mode to Standard Mode completed and verified!"
echo "Backup saved at: $BACKUP_DIR"
echo "Existing device tokens and vaults were preserved; no device re-pairing is needed."
echo
echo "Rollback instructions (if ever needed):"
echo "  1. docker compose -f \"$STANDARD_DIR/docker-compose.yml\" down"
echo "  2. rm -rf \"$LITE_DIR/data/api\" && cp -a \"$BACKUP_DIR/api-data\" \"$LITE_DIR/data/api\""
echo "  3. cp -a \"$BACKUP_DIR/lite.env\" \"$LITE_DIR/.env\""
echo "  4. docker compose -f \"$LITE_DIR/docker-compose.yml\" up -d"
