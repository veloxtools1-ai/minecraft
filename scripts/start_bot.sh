#!/usr/bin/env bash
set -euo pipefail

MC_DIR="${MC_DIR:-/app/minecraft}"
DATA_DIR="${DATA_DIR:-/data}"
PORT="${PORT:-10000}"
NOVNC_INTERNAL_PORT="${NOVNC_INTERNAL_PORT:-6080}"
JVM_XMX="${JVM_XMX:-4G}"
LP_NUM_THREADS="${LP_NUM_THREADS:-4}"
MC_MAX_FPS="${MC_MAX_FPS:-20}"
MC_RENDER_DISTANCE="${MC_RENDER_DISTANCE:-6}"
ENABLE_NOVNC="${ENABLE_NOVNC:-true}"
AUTO_CONNECT="${AUTO_CONNECT:-true}"
SERVER_HOST="${SERVER_HOST:-donutsmp.net}"
SERVER_PORT="${SERVER_PORT:-25565}"
LOCAL_TUNNEL_PORT="${LOCAL_TUNNEL_PORT:-25565}"
MC_USERNAME="${MC_USERNAME:-CorzBot}"
MC_UUID="${MC_UUID:-00000000-0000-0000-0000-000000000000}"
MC_ACCESS_TOKEN="${MC_ACCESS_TOKEN:-0}"

export DISPLAY=:99
export LIBGL_ALWAYS_SOFTWARE=1
export GALLIUM_DRIVER=llvmpipe
export MESA_GL_VERSION_OVERRIDE=4.5
export MESA_GLSL_VERSION_OVERRIDE=450
export LP_NUM_THREADS
export ALSOFT_DRIVERS=null
export MC_DIR DATA_DIR PORT NOVNC_INTERNAL_PORT

echo "[boot] Starting CorzClient 2.0.1 Render Scale Runner (MC 1.21.11 + Fabric)"

# 1. Persistent storage wiring (/data on Render Disk if mounted & writable)
if [ -d "${DATA_DIR}" ] && [ -w "${DATA_DIR}" ]; then
  echo "[boot] Persistent disk detected at ${DATA_DIR}"
  mkdir -p "${DATA_DIR}/config" "${DATA_DIR}/mods" "${DATA_DIR}/schematics" "${DATA_DIR}/logs" "${DATA_DIR}/corz-autobuilder"
  for sub in config mods schematics logs corz-autobuilder; do
    if [ ! -L "${MC_DIR}/${sub}" ]; then
      rm -rf "${MC_DIR}/${sub}"
      ln -s "${DATA_DIR}/${sub}" "${MC_DIR}/${sub}"
    fi
  done
else
  mkdir -p "${MC_DIR}/config" "${MC_DIR}/mods" "${MC_DIR}/schematics" "${MC_DIR}/logs" "${MC_DIR}/corz-autobuilder"
fi

# Seed bundled mods & schematics without overwriting user-uploaded ones
if [ -d "/app/defaults/mods" ]; then
  cp -rn /app/defaults/mods/. "${MC_DIR}/mods/" 2>/dev/null || true
fi
if [ -d "/app/defaults/schematics" ]; then
  cp -rn /app/defaults/schematics/. "${MC_DIR}/schematics/" 2>/dev/null || true
fi

# 2. Seed tuned PC-matched options.txt
if [ ! -f "${MC_DIR}/options.txt" ] || [ "${RESET_OPTIONS:-false}" = "true" ]; then
  cp /app/defaults/options.txt "${MC_DIR}/options.txt"
fi
sed -i "s/^maxFps:.*/maxFps:${MC_MAX_FPS}/" "${MC_DIR}/options.txt"
sed -i "s/^renderDistance:.*/renderDistance:${MC_RENDER_DISTANCE}/" "${MC_DIR}/options.txt"
sed -i "s/^pauseOnLostFocus:.*/pauseOnLostFocus:false/" "${MC_DIR}/options.txt"

# 3. Start genuine 1280x720 X11 display + Openbox WM (fixes GLFW focus/input stalls)
rm -f /tmp/.X99-lock
Xvfb :99 -screen 0 1280x720x24 -ac +extension GLX +render -noreset >/tmp/xvfb.log 2>&1 &
XVFB_PID=$!
for _ in $(seq 1 30); do
  if xdpyinfo -display :99 >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
openbox >/tmp/openbox.log 2>&1 &
OPENBOX_PID=$!
echo "[boot] Xvfb 1280x720x24 + Openbox WM ready on :99"

# 4. Start internal loopback x11vnc + websockify (protected behind Control Panel auth)
if [ "${ENABLE_NOVNC}" = "true" ]; then
  x11vnc -display :99 -localhost -rfbport 5900 -shared -forever -nopw -noxdamage -noxfixes -noxrecord >/tmp/x11vnc.log 2>&1 &
  X11VNC_PID=$!
  websockify --web=/usr/share/novnc/ "127.0.0.1:${NOVNC_INTERNAL_PORT}" localhost:5900 >/tmp/novnc.log 2>&1 &
  NOVNC_PID=$!
  echo "[boot] Internal noVNC bridge ready on 127.0.0.1:${NOVNC_INTERNAL_PORT}"
fi

# 5. Start CorzClient Web Command Panel on 0.0.0.0:$PORT (serves UI + API + /novnc/* proxy + /health)
python3 /app/scripts/control_panel.py >/tmp/control_panel.log 2>&1 &
PANEL_PID=$!
echo "[boot] CorzClient Command Panel listening on :${PORT}"

# 6. Always run local TCP tunnel on 127.0.0.1:$LOCAL_TUNNEL_PORT (supports live SOCKS5 <-> Direct switching)
python3 /app/scripts/socks5_tunnel.py >/tmp/socks5_tunnel.log 2>&1 &
TUNNEL_PID=$!
for _ in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', ${LOCAL_TUNNEL_PORT}), 0.5); s.close()" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
CONNECT_ADDR="127.0.0.1:${LOCAL_TUNNEL_PORT}"
echo "[boot] Local routing tunnel active -> Minecraft connects via ${CONNECT_ADDR}"

# 7. Background X11 focus keeper so GLFW never drops focus or pauses ticks
(
  while true; do
    WIN_ID=$(xdotool search --name "Minecraft" 2>/dev/null | head -n 1 || true)
    if [ -n "${WIN_ID}" ]; then
      xdotool windowactivate "${WIN_ID}" 2>/dev/null || true
      xdotool windowfocus "${WIN_ID}" 2>/dev/null || true
    fi
    sleep 5
  done
) &
FOCUS_PID=$!

cleanup() {
  echo "[boot] Caught shutdown signal, stopping child processes..."
  kill "${MC_PID:-}" "${FOCUS_PID:-}" "${TUNNEL_PID:-}" "${PANEL_PID:-}" "${NOVNC_PID:-}" "${X11VNC_PID:-}" "${OPENBOX_PID:-}" "${XVFB_PID:-}" 2>/dev/null || true
  exit 0
}
trap cleanup SIGTERM SIGINT

# 8. Read precomputed Mojang + Fabric launch metadata
MAIN_CLASS=$(jq -r '.main_class' "${MC_DIR}/launch_meta.json")
CLASSPATH=$(jq -r '.classpath' "${MC_DIR}/launch_meta.json")
ASSET_INDEX=$(jq -r '.asset_index' "${MC_DIR}/launch_meta.json")
ASSETS_DIR=$(jq -r '.assets_dir' "${MC_DIR}/launch_meta.json")
NATIVES_DIR=$(jq -r '.natives_dir' "${MC_DIR}/launch_meta.json")
MC_VERSION=$(jq -r '.mc_version' "${MC_DIR}/launch_meta.json")

USER_TYPE="msa"
if [ "${MC_ACCESS_TOKEN}" = "0" ] || [ -z "${MC_ACCESS_TOKEN}" ]; then
  USER_TYPE="legacy"
fi

# 9. Watchdog launch loop for full genuine Minecraft 1.21.11 Fabric client
while true; do
  JVM_ARGS=(
    "-Xms2G"
    "-Xmx${JVM_XMX}"
    "-XX:+UseZGC"
    "-XX:+AlwaysPreTouch"
    "-Djava.library.path=${NATIVES_DIR}"
    "-Dorg.lwjgl.librarypath=${NATIVES_DIR}"
    "-Dminecraft.launcher.brand=corz-render"
    "-Dminecraft.launcher.version=2.0.1"
  )
  if [ -n "${CORZ_ROLE:-}" ]; then
    JVM_ARGS+=("-Dcorz.overnightRole=${CORZ_ROLE}")
  fi
  if [ -n "${EXTRA_JVM_ARGS:-}" ]; then
    # shellcheck disable=SC2206
    JVM_ARGS+=(${EXTRA_JVM_ARGS})
  fi

  GAME_ARGS=(
    "--username" "${MC_USERNAME}"
    "--version" "${MC_VERSION}"
    "--gameDir" "${MC_DIR}"
    "--assetsDir" "${ASSETS_DIR}"
    "--assetIndex" "${ASSET_INDEX}"
    "--uuid" "${MC_UUID}"
    "--accessToken" "${MC_ACCESS_TOKEN}"
    "--userType" "${USER_TYPE}"
    "--width" "1280"
    "--height" "720"
  )
  if [ "${AUTO_CONNECT}" = "true" ] && [ -n "${CONNECT_ADDR}" ]; then
    GAME_ARGS+=("--quickPlayMultiplayer" "${CONNECT_ADDR}")
  fi

  echo "[boot] Launching Minecraft ${MC_VERSION} (${MC_USERNAME}, target=${CONNECT_ADDR}, Xmx=${JVM_XMX}, LP_NUM_THREADS=${LP_NUM_THREADS})"
  cd "${MC_DIR}"
  java "${JVM_ARGS[@]}" -cp "${CLASSPATH}" "${MAIN_CLASS}" "${GAME_ARGS[@]}" &
  MC_PID=$!
  wait "${MC_PID}" || EXIT_CODE=$?
  echo "[boot] Minecraft exited (code=${EXIT_CODE:-0}); restarting in 5s..."
  sleep 5
done
