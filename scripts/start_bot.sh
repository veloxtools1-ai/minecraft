#!/usr/bin/env bash
set -euo pipefail

MC_DIR="${MC_DIR:-/app/minecraft}"
DATA_DIR="${DATA_DIR:-/data}"
PORT="${PORT:-10000}"

export MC_DIR DATA_DIR PORT
export LIBGL_ALWAYS_SOFTWARE=1
export GALLIUM_DRIVER=llvmpipe
export ALSOFT_DRIVERS=null

echo "[boot] Starting CorzClient 2.0.1 Multi-Bot Render Scale Runner (MC 1.21.11 + Fabric)"

# Determine persistent storage root (/data if mounted & writable, else /app/minecraft)
if [ -d "${DATA_DIR}" ] && [ -w "${DATA_DIR}" ]; then
  STORAGE_ROOT="${DATA_DIR}"
  echo "[boot] Persistent disk detected at ${DATA_DIR}"
else
  STORAGE_ROOT="${MC_DIR}"
fi

mkdir -p "${STORAGE_ROOT}/mods" "${STORAGE_ROOT}/schematics" "${STORAGE_ROOT}/bots"

# Always update bundled CorzClient JAR on deploy, while keeping user-uploaded extra mods/schematics intact
if [ -d "/app/defaults/mods" ]; then
  cp -rn /app/defaults/mods/. "${STORAGE_ROOT}/mods/" 2>/dev/null || true
  cp -f /app/defaults/mods/corz-client-*.jar "${STORAGE_ROOT}/mods/" 2>/dev/null || true
  cp -f /app/defaults/mods/sodium-fabric-*.jar "${STORAGE_ROOT}/mods/" 2>/dev/null || true
  cp -f /app/defaults/mods/lithium-fabric-*.jar "${STORAGE_ROOT}/mods/" 2>/dev/null || true
fi
if [ -d "/app/defaults/schematics" ]; then
  cp -rn /app/defaults/schematics/. "${STORAGE_ROOT}/schematics/" 2>/dev/null || true
fi

# Launch Multi-Bot Control Panel + BotManager (handles all bots, Xvfb, noVNC, tunnels, and watchdogs)
exec python3 /app/scripts/control_panel.py
