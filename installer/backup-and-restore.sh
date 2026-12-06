#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ACTION="${1:-}"
MODE="${2:-}"
TARGET_PATH="${3:-}"

usage() {
  echo "Usage:"
  echo "  sudo bash installer/backup-and-restore.sh backup <lite|standard>"
  echo "  sudo bash installer/backup-and-restore.sh restore <lite|standard> <backup-archive.tar.gz>"
}

if [[ "$ACTION" != "backup" && "$ACTION" != "restore" ]] || [[ "$MODE" != "lite" && "$MODE" != "standard" ]]; then
  usage
  exit 1
fi

DEPLOY_DIR="$ROOT_DIR/deployment/$MODE"
BACKUP_DIR="$ROOT_DIR/deployment/backups"

if [[ "${EUID}" -ne 0 ]] && [[ "${SYNORA_ALLOW_NON_ROOT:-0}" != "1" ]]; then
  echo "Please run with sudo: sudo bash installer/backup-and-restore.sh $*"
  exit 1
fi

if [[ "$ACTION" == "backup" ]]; then
  if [[ ! -d "$DEPLOY_DIR/data" ]]; then
    echo "No data directory found at $DEPLOY_DIR/data"
    exit 1
  fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  ARCHIVE="$BACKUP_DIR/synora-${MODE}-$(date +%Y%m%d-%H%M%S).tar.gz"

  echo "Stopping $MODE services cleanly for consistent backup..."
  docker compose -f "$DEPLOY_DIR/docker-compose.yml" stop
  BACKUP_ITEMS=(data)
  if [[ -f "$DEPLOY_DIR/.env" ]]; then
    BACKUP_ITEMS+=(.env)
  fi
  tar -czf "$ARCHIVE" -C "$DEPLOY_DIR" "${BACKUP_ITEMS[@]}"
  chmod 600 "$ARCHIVE"
  docker compose -f "$DEPLOY_DIR/docker-compose.yml" start
  echo "Backup created: $ARCHIVE"
  exit 0
fi

# Restore
if [[ -z "$TARGET_PATH" || ! -f "$TARGET_PATH" ]]; then
  echo "Backup archive not found: $TARGET_PATH"
  usage
  exit 1
fi

echo "Stopping $MODE services before restore..."
docker compose -f "$DEPLOY_DIR/docker-compose.yml" down
SAFETY_COPY="$BACKUP_DIR/pre-restore-${MODE}-$(date +%Y%m%d-%H%M%S)"
if [[ -d "$DEPLOY_DIR/data" ]]; then
  mkdir -p "$SAFETY_COPY"
  mv "$DEPLOY_DIR/data" "$SAFETY_COPY/data"
fi
tar -xzf "$TARGET_PATH" -C "$DEPLOY_DIR"
chmod 700 "$DEPLOY_DIR/data" "$DEPLOY_DIR/data/api" || true
chown -R 1000:1000 "$DEPLOY_DIR/data/api" || true
chmod 600 "$DEPLOY_DIR/.env" || true
docker compose -f "$DEPLOY_DIR/docker-compose.yml" up -d
echo "Restore completed from $TARGET_PATH (previous data saved at $SAFETY_COPY)."
