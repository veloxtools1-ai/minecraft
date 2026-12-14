# CorzClient 2.0.1 — Turnkey Render Scale Runner (Minecraft 1.21.11 + Fabric)

Full, genuine Minecraft 1.21.11 + Fabric `0.19.5` + Fabric API `0.141.6+1.21.11` + verified `corz-client-2.0.1.jar` inside a real focused X11 desktop (`Xvfb 1280x720x24` + `openbox` + `xdotool` focus keeper) with a built-in **Web Command Panel**.

## What You Get in the Web Command Panel (`https://<your-service>.onrender.com/`)
1. **Live Interactive Minecraft Screen (embedded noVNC):** Watch the bot live and click/type directly inside the real `1280x720` Minecraft window.
2. **Movement & Camera Controls (PC + Phone):** Hold-to-walk WASD pad, Jump (`Space`), Sneak (`Shift` toggle), Sprint (`Ctrl` toggle), Camera Look pad, Left/Right Click, Inventory (`E`), `Esc`, Hotbar `1`–`9`, and **Release All Keys**.
3. **Custom Command Console:**
   - `/ping` — Measures real Minecraft Server List Ping latency (`ms`) + player count through your active SOCKS5 proxy (or direct); `/ping --ingame` also runs `/ping` in-game.
   - `/proxy` — Check proxy status, `/proxy off`, `/proxy test`, or `/proxy host:port:user:pass` to switch proxy on the fly.
   - `/status` — Shows Minecraft PID, RAM usage, uptime, target server, and proxy mode.
   - `/restart` — Cleanly restarts the Minecraft client so it reconnects with updated settings.
   - **Any other `/command` or chat message** (e.g. `/home 1`, `/order`, `/bal`) — Types directly into Minecraft chat and prints the live server reply.
4. **Live Proxy Manager:** Toggle SOCKS5 ON/OFF, paste a new `host:port:user:pass`, test latency before switching, and save & reconnect without redeploying on Render.
5. **Live Logs:** View In-Game Chat, `latest.log`, and `corz-autobuilder/placement-debug-latest.log` right in your browser.

## Quick Deploy on Render
1. Push this folder to a private GitHub repo (drop your `.litematic` file into `schematics/` if you want it pre-bundled).
2. In Render Dashboard -> **New -> Blueprint** (or **New -> Web Service -> Docker**) and select your Scale plan.
3. Set these **Environment Variables** in Render (never commit secrets to Git):
   - `MC_USERNAME` — your Minecraft username
   - `MC_UUID` — your 32-char UUID (optional for offline servers)
   - `MC_ACCESS_TOKEN` — your valid MSA access token (for online servers like DonutSMP)
   - `SERVER_HOST` — e.g. `donutsmp.net`
   - `SERVER_PORT` — `25565`
   - `PROXY_STRING` — `host:port:user:pass` (your authenticated SOCKS5 proxy; leave blank for direct connect)
   - `PANEL_PASSWORD` — password protecting your Command Panel & live screen (falls back to `VNC_PASSWORD` if set)
   - `JVM_XMX` — `4G` (or `6G` on Scale)
   - `LP_NUM_THREADS` — `4` (tune `2`–`6` depending on vCPU count)
4. Deploy and open `https://<your-service>.onrender.com/`.
