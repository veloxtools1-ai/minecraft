# syntax=docker/dockerfile:1
FROM eclipse-temurin:25-jdk-noble

ENV DEBIAN_FRONTEND=noninteractive \
    LIBGL_ALWAYS_SOFTWARE=1 \
    GALLIUM_DRIVER=llvmpipe \
    LP_NUM_THREADS=1 \
    MC_MAX_FPS=40 \
    MC_RENDER_DISTANCE=8 \
    STREAM_FPS=8 \
    ENABLE_NOVNC=false \
    ALSOFT_DRIVERS=null \
    MC_DIR=/app/minecraft \
    PANEL_DIR=/app/panel \
    MC_VERSION=1.21.11 \
    FABRIC_LOADER_VERSION=0.19.5 \
    FABRIC_API_VERSION=0.141.6+1.21.11

# X11 headless display + Mesa OpenGL + LWJGL natives + optional Admin visual debug viewer
RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    openbox \
    xdotool \
    x11-utils \
    x11vnc \
    novnc \
    websockify \
    ffmpeg \
    mesa-utils \
    libgl1-mesa-dri \
    libglx-mesa0 \
    libegl1 \
    libgles2 \
    libopenal1 \
    libglfw3 \
    libxrandr2 \
    libxinerama1 \
    libxcursor1 \
    libxi6 \
    libxxf86vm1 \
    libxrender1 \
    libxtst6 \
    fonts-dejavu-core \
    python3 \
    curl \
    ca-certificates \
    unzip \
    jq \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY scripts/ /app/scripts/
COPY panel/ /app/panel/
COPY config/options.txt /app/defaults/options.txt
RUN chmod +x /app/scripts/start_bot.sh /app/scripts/install_mc_fabric.py /app/scripts/socks5_tunnel.py /app/scripts/bot_manager.py /app/scripts/control_panel.py /app/scripts/watchdog.py /app/scripts/local_test_server.py /app/scripts/system_telemetry.py

# Build-time installation of official Minecraft 1.21.11 + Fabric Loader 0.19.5 + Fabric API
RUN python3 /app/scripts/install_mc_fabric.py \
    --mc-dir "${MC_DIR}" \
    --mc-version "${MC_VERSION}" \
    --loader-version "${FABRIC_LOADER_VERSION}" \
    --fabric-api-version "${FABRIC_API_VERSION}"

# Seed Fabric API + bundled mods/schematics/test-plugins without failing on code-only pushes
RUN --mount=type=bind,source=.,target=/tmp/ctx \
    mkdir -p /app/defaults/mods /app/defaults/schematics /app/defaults/test-plugins && \
    cp -a "${MC_DIR}/mods/." /app/defaults/mods/ 2>/dev/null || true && \
    if [ -d /tmp/ctx/mods ]; then cp -rn /tmp/ctx/mods/. /app/defaults/mods/ 2>/dev/null || true; fi && \
    if [ -d /tmp/ctx/schematics ]; then cp -rn /tmp/ctx/schematics/. /app/defaults/schematics/ 2>/dev/null || true; fi && \
    if [ -d /tmp/ctx/test-plugins ]; then cp -a /tmp/ctx/test-plugins/. /app/defaults/test-plugins/ 2>/dev/null || true; fi

EXPOSE 10000

ENTRYPOINT ["/app/scripts/start_bot.sh"]
