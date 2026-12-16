#!/usr/bin/env python3
"""
Multi-Bot Supervisor for CorzClient Render Scale Runner.
Manages 1..N isolated Minecraft 1.21.11 Fabric instances inside one container:
- Each bot gets its own Xvfb display (:99, :100, ...), openbox WM, loopback x11vnc,
  loopback websockify (noVNC), local SOCKS5/direct tunnel port (25565, 25566, ...),
  and gameDir (/data/bots/<id>) with shared symlinks to /data/mods and /data/schematics.
- Persists bot definitions to /data/bots.json (0600 permissions; secrets never logged).
"""
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import socks5_tunnel as st  # noqa: E402

MC_BASE_DIR = os.environ.get("MC_DIR", "/app/minecraft")
DATA_DIR = os.environ.get("DATA_DIR", "/data")




MC_PROFILE_API_URL = os.environ.get(
    "MC_PROFILE_API_URL", "https://api.minecraftservices.com/minecraft/profile"
)


def clean_mc_token(raw_token: str) -> str:
    """Strip accidental Bearer prefix, quotes, and whitespace/newlines from pasted SSIDs."""
    t = (raw_token or "").strip().strip('"').strip("'").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    # Remove any embedded line breaks from terminal copy-paste
    t = re.sub(r"[\r\n\t ]+", "", t)
    return t


def format_uuid_dashed(raw_uuid: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", (raw_uuid or ""))
    if len(h) != 32:
        return "00000000-0000-0000-0000-000000000000"
    h = h.lower()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def format_uuid_undashed(raw_uuid: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", (raw_uuid or ""))
    return h.lower() if len(h) == 32 else "00000000000000000000000000000000"


def fetch_mc_profile_from_token(raw_token: str, timeout: float = 10.0) -> dict[str, Any]:
    """
    Validate a Minecraft MSA access token (SSID) against Mojang's official profile endpoint
    (same flow as Fabric-Session-Login's APIUtils.getProfileInfo).
    Never logs or returns the token itself.
    """
    token = clean_mc_token(raw_token)
    if not token or token == "0":
        return {
            "ok": False,
            "valid": False,
            "http_status": 0,
            "error": "No access token provided.",
        }
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        MC_PROFILE_API_URL,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "CorzRenderRunner/2.0",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            body = json.loads(resp.read().decode("utf-8"))
            raw_id = str(body.get("id") or "").strip()
            name = str(body.get("name") or "").strip()
            if status == 200 and len(re.sub(r"[^0-9a-fA-F]", "", raw_id)) == 32 and name:
                return {
                    "ok": True,
                    "valid": True,
                    "http_status": 200,
                    "username": name,
                    "uuid_undashed": format_uuid_undashed(raw_id),
                    "uuid_dashed": format_uuid_dashed(raw_id),
                }
            return {
                "ok": False,
                "valid": False,
                "http_status": status,
                "error": f"Unexpected Mojang profile response (HTTP {status}).",
            }
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        if code in (401, 403):
            msg = f"SSID / Access Token invalid or expired (Mojang HTTP {code}). Paste a fresh token."
        elif code == 404:
            msg = "This Microsoft account does not own a Minecraft Java profile (HTTP 404)."
        else:
            msg = f"Mojang profile API returned HTTP {code}."
        return {"ok": False, "valid": False, "http_status": code, "error": msg}
    except Exception as exc:
        return {
            "ok": False,
            "valid": None,
            "http_status": 0,
            "error": f"Could not reach Mojang profile API: {exc}",
        }


def resolve_mojang_uuid(username: str, current_uuid: str) -> str:
    clean = (current_uuid or "").strip()
    if clean and clean != "00000000-0000-0000-0000-000000000000":
        return format_uuid_dashed(clean)
    try:
        import urllib.request
        url = f"https://api.mojang.com/users/profiles/minecraft/{username.strip()}"
        req = urllib.request.Request(url, headers={"User-Agent": "CorzRenderRunner/2.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            raw = d.get("id", "")
            if len(raw) == 32:
                return format_uuid_dashed(raw)
    except Exception:
        pass
    return "00000000-0000-0000-0000-000000000000"


def get_system_mem() -> dict[str, float]:
    total_mb = 0.0
    avail_mb = 0.0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total_mb = round(int(line.split()[1]) / 1024.0, 1)
                elif line.startswith("MemAvailable:"):
                    avail_mb = round(int(line.split()[1]) / 1024.0, 1)
    except Exception:
        pass
    return {"total_mb": total_mb, "used_mb": round(max(0.0, total_mb - avail_mb), 1), "avail_mb": avail_mb}


def get_storage_root() -> str:
    if os.path.isdir(DATA_DIR) and os.access(DATA_DIR, os.W_OK):
        return DATA_DIR
    return MC_BASE_DIR


def get_shared_dir(sub: str) -> str:
    d = os.path.join(get_storage_root(), sub)
    os.makedirs(d, exist_ok=True)
    return d


def get_bots_config_path() -> str:
    return os.path.join(get_storage_root(), "bots.json")


def _sanitize_id(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip().lower()).strip("-")
    return s[:32] or f"bot-{int(time.time())}"


def parse_resolution(raw: str | None) -> tuple[int, int]:
    s = str(raw or os.environ.get("MC_RESOLUTION", "640x360")).lower().strip()
    m = re.match(r"^(\d{3,4})x(\d{3,4})$", s)
    if m:
        w = max(480, min(1920, int(m.group(1))))
        h = max(270, min(1080, int(m.group(2))))
        return w, h
    return 640, 360


class BotRuntime:
    def __init__(self, bot_id: str, slot: int, cfg: dict[str, Any]):
        self.bot_id = bot_id
        self.slot = slot  # 0, 1, 2...
        self.cfg = cfg
        self.display_num = 99 + slot
        self.display = f":{self.display_num}"
        self.vnc_port = 5900 + slot
        self.novnc_port = 6080 + slot
        self.tunnel_port = 25565 + slot
        self.game_dir = os.path.join(get_shared_dir("bots"), bot_id)
        self.proxy_file = os.path.join(self.game_dir, "runtime_proxy.json")

        self.procs: dict[str, subprocess.Popen] = {}
        self.mc_proc: subprocess.Popen | None = None
        self.watchdog_task: asyncio.Task | None = None
        self.focus_task: asyncio.Task | None = None
        self.running = False
        self.started_at: float | None = None
        self.last_ping: dict[str, Any] = {}
        self.held_keys: set[str] = set()
        self.last_exit_code: int | None = None
        self.last_error: str = ''
        self.session_status: dict[str, Any] = {'state': 'unknown'}

    @property
    def username(self) -> str:
        return str(self.cfg.get('username') or self.bot_id)

    def ensure_game_dir(self) -> None:
        os.makedirs(self.game_dir, exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "config"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "corz-autobuilder"), exist_ok=True)

        # Shared mods/, schematics/, and corzclient/schematics/ across all bots
        os.makedirs(os.path.join(self.game_dir, "corzclient"), exist_ok=True)
        link_specs = [
            ("mods", os.path.join(self.game_dir, "mods")),
            ("schematics", os.path.join(self.game_dir, "schematics")),
            ("schematics", os.path.join(self.game_dir, "corzclient", "schematics")),
        ]
        for shared_sub, link_path in link_specs:
            target = get_shared_dir(shared_sub)
            if os.path.islink(link_path):
                if os.readlink(link_path) != target:
                    os.unlink(link_path)
                    os.symlink(target, link_path)
            elif os.path.exists(link_path):
                shutil.rmtree(link_path)
                os.symlink(target, link_path)
            else:
                os.symlink(target, link_path)

        # Seed tuned PC-matched options.txt
        opts_dst = os.path.join(self.game_dir, "options.txt")
        opts_src = "/app/defaults/options.txt"
        if not os.path.isfile(opts_dst) and os.path.isfile(opts_src):
            shutil.copy2(opts_src, opts_dst)
        if os.path.isfile(opts_dst):
            txt = open(opts_dst, "r", encoding="utf-8", errors="replace").read()
            w, h = parse_resolution(self.cfg.get("resolution"))
            max_fps = str(self.cfg.get("max_fps") or os.environ.get("MC_MAX_FPS", "60"))
            rd = str(self.cfg.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "3"))
            gui_scale = "1" if w <= 720 else "2"
            txt = re.sub(r"^maxFps:.*$", f"maxFps:{max_fps}", txt, flags=re.M)
            txt = re.sub(r"^renderDistance:.*$", f"renderDistance:{rd}", txt, flags=re.M)
            txt = re.sub(r"^simulationDistance:.*$", f"simulationDistance:{rd}", txt, flags=re.M)
            txt = re.sub(r"^overrideWidth:.*$", f"overrideWidth:{w}", txt, flags=re.M)
            txt = re.sub(r"^overrideHeight:.*$", f"overrideHeight:{h}", txt, flags=re.M)
            txt = re.sub(r"^guiScale:.*$", f"guiScale:{gui_scale}", txt, flags=re.M)
            txt = re.sub(r"^syncChunkWrites:.*$", "syncChunkWrites:false", txt, flags=re.M)
            txt = re.sub(r"^pauseOnLostFocus:.*$", "pauseOnLostFocus:false", txt, flags=re.M)
            if re.search(r"^inactivityFpsLimit:", txt, flags=re.M):
                txt = re.sub(r"^inactivityFpsLimit:.*$", 'inactivityFpsLimit:"minimized"', txt, flags=re.M)
            else:
                txt = txt.rstrip("\n") + '\ninactivityFpsLimit:"minimized"\n'
            with open(opts_dst, "w", encoding="utf-8") as f:
                f.write(txt)

        self.write_proxy_file()

    def write_proxy_file(self) -> None:
        os.makedirs(self.game_dir, exist_ok=True)
        proxy_cfg = {
            "enabled": bool(self.cfg.get("proxy_enabled", False) and self.cfg.get("proxy_host")),
            "proxy_host": str(self.cfg.get("proxy_host", "")).strip(),
            "proxy_port": int(self.cfg.get("proxy_port", 1080) or 1080),
            "proxy_user": str(self.cfg.get("proxy_user", "")),
            "proxy_pass": str(self.cfg.get("proxy_pass", "")),
            "server_host": str(self.cfg.get("server_host", "donutsmp.net")).strip() or "donutsmp.net",
            "server_port": int(self.cfg.get("server_port", 25565) or 25565),
        }
        tmp = self.proxy_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(proxy_cfg, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.proxy_file)

    def get_effective_proxy_cfg(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.cfg.get("proxy_enabled", False) and self.cfg.get("proxy_host")),
            "proxy_host": str(self.cfg.get("proxy_host", "")).strip(),
            "proxy_port": int(self.cfg.get("proxy_port", 1080) or 1080),
            "proxy_user": str(self.cfg.get("proxy_user", "")),
            "proxy_pass": str(self.cfg.get("proxy_pass", "")),
            "server_host": str(self.cfg.get("server_host", "donutsmp.net")).strip() or "donutsmp.net",
            "server_port": int(self.cfg.get("server_port", 25565) or 25565),
        }

    def get_rss_mb(self) -> float:
        if not self.mc_proc or self.mc_proc.poll() is not None:
            return 0.0
        try:
            with open(f"/proc/{self.mc_proc.pid}/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return round(int(line.split()[1]) / 1024.0, 1)
        except Exception:
            pass
        return 0.0

    def public_summary(self) -> dict[str, Any]:
        mc_alive = bool(self.mc_proc and self.mc_proc.poll() is None)
        return {
            "id": self.bot_id,
            "slot": self.slot,
            "username": self.cfg.get("username", "CorzBot"),
            "role": self.cfg.get("role", ""),
            "supply_mode": self.cfg.get("supply_mode", "auto"),
            "jvm_xmx": self.cfg.get("jvm_xmx", "3G"),
            "auto_start": bool(self.cfg.get("auto_start", True)),
            "running": self.running,
            "mc_running": mc_alive,
            "mc_pid": self.mc_proc.pid if mc_alive else None,
            "last_exit_code": self.last_exit_code,
            "last_error": self.last_error,
            "rss_mb": self.get_rss_mb(),
            "uptime_s": int(time.time() - self.started_at) if (self.running and self.started_at) else 0,
            "display": self.display,
            "novnc_port": self.novnc_port,
            "tunnel_port": self.tunnel_port,
            "has_access_token": bool(self.cfg.get("access_token") and self.cfg.get("access_token") != "0"),
            "account_mode": "msa" if (self.cfg.get("access_token") and self.cfg.get("access_token") != "0") else "cracked",
            "uuid": self.cfg.get("uuid", "00000000-0000-0000-0000-000000000000"),
            "max_fps": int(self.cfg.get("max_fps") or os.environ.get("MC_MAX_FPS", "60")),
            "render_distance": int(self.cfg.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "3")),
            "resolution": "{}x{}".format(*parse_resolution(self.cfg.get("resolution"))),
            "proxy": st.safe_public_config(self.get_effective_proxy_cfg()),
            "last_ping": self.last_ping,
            "session_status": self.session_status,
        }

    async def start(self) -> None:
        if self.running:
            return
        self.ensure_game_dir()
        self.running = True
        self.started_at = time.time()

        env = os.environ.copy()
        env["DISPLAY"] = self.display
        env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        env["GALLIUM_DRIVER"] = "llvmpipe"
        env.pop("MESA_GL_VERSION_OVERRIDE", None)
        env.pop("MESA_GLSL_VERSION_OVERRIDE", None)
        cpu_cnt = os.cpu_count() or 2
        default_lp = str(min(8, max(3, cpu_cnt // 2 if cpu_cnt >= 6 else cpu_cnt)))
        raw_lp = str(self.cfg.get("lp_threads") or os.environ.get("LP_NUM_THREADS") or "").strip().lower()
        env["LP_NUM_THREADS"] = default_lp if (not raw_lp or raw_lp == "auto") else raw_lp
        env["ALSOFT_DRIVERS"] = "null"

        # 1. Xvfb + openbox (if available in container)
        lock_file = f"/tmp/.X{self.display_num}-lock"
        if os.path.exists(lock_file):
            try:
                os.remove(lock_file)
            except Exception:
                pass

        if shutil.which("Xvfb"):
            xvfb_log = open(f"/tmp/xvfb_{self.bot_id}.log", "ab")
            w, h = parse_resolution(self.cfg.get("resolution"))
            self.procs["xvfb"] = subprocess.Popen(
                ["Xvfb", self.display, "-screen", "0", f"{w}x{h}x24", "-ac", "+extension", "GLX", "+render", "-noreset"],
                stdout=xvfb_log, stderr=subprocess.STDOUT,
            )
            for _ in range(25):
                if shutil.which("xdpyinfo"):
                    r = subprocess.run(["xdpyinfo", "-display", self.display], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if r.returncode == 0:
                        break
                await asyncio.sleep(0.15)

        if shutil.which("openbox"):
            ob_log = open(f"/tmp/openbox_{self.bot_id}.log", "ab")
            self.procs["openbox"] = subprocess.Popen(["openbox"], env=env, stdout=ob_log, stderr=subprocess.STDOUT)

        if os.environ.get("ENABLE_NOVNC", "true").lower() == "true" and shutil.which("x11vnc") and shutil.which("websockify"):
            vnc_log = open(f"/tmp/x11vnc_{self.bot_id}.log", "ab")
            self.procs["x11vnc"] = subprocess.Popen(
                [
                    "x11vnc", "-display", self.display, "-localhost",
                    "-rfbport", str(self.vnc_port), "-shared", "-forever", "-nopw",
                    "-nap", "-sb", "0", "-wait", "50", "-defer", "50", "-ncache", "0",
                    "-noxdamage", "-noxfixes", "-noxrecord",
                ],
                stdout=vnc_log, stderr=subprocess.STDOUT,
            )
            ws_log = open(f"/tmp/novnc_{self.bot_id}.log", "ab")
            self.procs["websockify"] = subprocess.Popen(
                ["websockify", "--web=/usr/share/novnc/", f"127.0.0.1:{self.novnc_port}", f"localhost:{self.vnc_port}"],
                stdout=ws_log, stderr=subprocess.STDOUT,
            )

        # 2. Per-bot local SOCKS5/Direct tunnel
        t_env = env.copy()
        t_env["LOCAL_TUNNEL_PORT"] = str(self.tunnel_port)
        t_env["RUNTIME_PROXY_FILE"] = self.proxy_file
        t_env["SERVER_HOST"] = str(self.cfg.get("server_host", "donutsmp.net"))
        t_env["SERVER_PORT"] = str(self.cfg.get("server_port", 25565))
        t_env.pop("PROXY_STRING", None)
        t_env.pop("PROXY_HOST", None)
        t_log = open(f"/tmp/tunnel_{self.bot_id}.log", "ab")
        self.procs["tunnel"] = subprocess.Popen(
            [sys.executable, os.path.join(SCRIPT_DIR, "socks5_tunnel.py")],
            env=t_env, stdout=t_log, stderr=subprocess.STDOUT,
        )

        # 3. Focus keeper + MC Watchdog
        self.focus_task = asyncio.create_task(self._focus_loop(env))
        self.watchdog_task = asyncio.create_task(self._mc_watchdog_loop(env))

    async def _focus_loop(self, env: dict[str, str]) -> None:
        while self.running:
            try:
                if shutil.which("xdotool"):
                    r = subprocess.run(
                        ["xdotool", "search", "--name", "Minecraft"],
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        wid = r.stdout.strip().splitlines()[0]
                        subprocess.run(["xdotool", "windowactivate", wid], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
                        subprocess.run(["xdotool", "windowfocus", wid], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
            except Exception:
                pass
            await asyncio.sleep(5)

    async def _mc_watchdog_loop(self, env: dict[str, str]) -> None:
        meta_path = os.path.join(MC_BASE_DIR, "launch_meta.json")
        if not os.path.isfile(meta_path):
            print(f"[bot-manager] {self.bot_id}: launch_meta.json missing at {meta_path}; skipping Java launch.", flush=True)
            return

        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        while self.running:
            xmx = str(self.cfg.get("jvm_xmx") or os.environ.get("JVM_XMX", "2G"))
            username = str(self.cfg.get("username") or "CorzBot").strip()
            uuid_val = str(self.cfg.get("uuid") or "00000000-0000-0000-0000-000000000000").strip()
            token = clean_mc_token(str(self.cfg.get("access_token") or "0"))
            if not token:
                token = "0"
            user_type = "legacy" if token == "0" else "msa"
            uuid_cli = format_uuid_undashed(uuid_val)
            if user_type == "msa":
                prof = fetch_mc_profile_from_token(token)
                if prof.get("ok"):
                    username = prof["username"]
                    uuid_val = prof["uuid_dashed"]
                    uuid_cli = prof["uuid_undashed"]
                    self.cfg["username"] = username
                    self.cfg["uuid"] = uuid_val
                    self.cfg["access_token"] = token
                    self.session_status = {
                        "state": "valid",
                        "username": username,
                        "uuid": uuid_val,
                        "http_status": 200,
                        "checked_at": int(time.time()),
                    }
                elif prof.get("http_status") in (401, 403, 404):
                    self.session_status = {
                        "state": "invalid",
                        "http_status": prof.get("http_status"),
                        "error": prof.get("error", "Invalid or expired SSID."),
                        "checked_at": int(time.time()),
                    }
                    self.last_error = self.session_status["error"]
                    print(f"[bot-manager] {self.bot_id} AUTH WARNING: {self.last_error}", flush=True)
                    resolved = resolve_mojang_uuid(username, uuid_val)
                    uuid_cli = format_uuid_undashed(resolved)
                else:
                    self.session_status = {
                        "state": "unverified",
                        "error": prof.get("error", "Mojang API unreachable"),
                        "checked_at": int(time.time()),
                    }
                    resolved = resolve_mojang_uuid(username, uuid_val)
                    if resolved != uuid_val:
                        uuid_val = resolved
                        self.cfg["uuid"] = resolved
                    uuid_cli = format_uuid_undashed(uuid_val)
            else:
                self.session_status = {"state": "cracked", "checked_at": int(time.time())}
            role = str(self.cfg.get("role") or "").strip()

            srv_host_lc = str(self.cfg.get("server_host") or "").strip().lower()
            is_local_target = srv_host_lc in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or srv_host_lc.startswith("127.")
            xms_val = "1G" if (str(xmx).upper().endswith("G") and int(re.sub(r"[^0-9]", "", str(xmx)) or "1") >= 2) else "512M"
            jvm_args = [
                "java",
                f"-Xms{xms_val}",
                f"-Xmx{xmx}",
                "-XX:+UseG1GC",
                "-XX:MaxGCPauseMillis=25",
                f"-Djava.library.path={meta['natives_dir']}",
                f"-Dorg.lwjgl.librarypath={meta['natives_dir']}",
                "-Dminecraft.launcher.brand=corz-render",
                "-Dminecraft.launcher.version=2.0.1",
                "-Dcorz.localWorld=true" if is_local_target else "-Dcorz.remoteTunnel=true",
            ]
            if role and (self.cfg.get("overnight_enabled") or os.environ.get("ENABLE_OVERNIGHT_HARNESS", "false").lower() == "true"):
                supply_mode = str(self.cfg.get("supply_mode") or "auto").strip().lower()
                if supply_mode == "auto":
                    use_real_server = not is_local_target
                    use_order_gui = use_real_server
                elif supply_mode == "real_order":
                    use_real_server = True
                    use_order_gui = True
                elif supply_mode == "real_chests":
                    use_real_server = True
                    use_order_gui = False
                else:
                    use_real_server = False
                    use_order_gui = False
                jvm_args.extend([
                    f"-Dcorz.overnightRole={role}",
                    f"-Dcorz.overnightSchematic={self.cfg.get('overnight_schematic', 'McDs_64_Module_Farm_CLEAN_42552_NoDecor.litematic')}",
                    f"-Dcorz.overnightPaste={int(self.cfg.get('overnight_paste', 0) or 0)}",
                    f"-Dcorz.overnightBuild={int(self.cfg.get('overnight_build', 30) or 30)}",
                    "-Dcorz.overnightMaxTicks=720000",
                    "-Dcorz.overnightOriginX=0",
                    "-Dcorz.overnightOriginZ=0",
                ])
                if use_real_server:
                    jvm_args.append("-Dcorz.overnightRealServer=true")
                if use_order_gui:
                    jvm_args.append("-Dcorz.overnightUseOrder=true")
            extra = os.environ.get("EXTRA_JVM_ARGS", "").strip()
            if extra:
                jvm_args.extend(extra.split())

            game_args = [
                "-cp", meta["classpath"],
                meta["main_class"],
                "--username", username,
                "--version", meta["mc_version"],
                "--gameDir", self.game_dir,
                "--assetsDir", meta["assets_dir"],
                "--assetIndex", meta["asset_index"],
                "--uuid", uuid_cli,
                "--accessToken", token,
                "--userType", user_type,
                "--width", str(parse_resolution(self.cfg.get("resolution"))[0]),
                "--height", str(parse_resolution(self.cfg.get("resolution"))[1]),
            ]
            srv_host_raw = str(self.cfg.get("server_host") or "donutsmp.net").strip() or "donutsmp.net"
            srv_port_raw = int(self.cfg.get("server_port") or 25565)
            use_proxy_tunnel = bool(self.cfg.get("proxy_enabled", False) and str(self.cfg.get("proxy_host") or "").strip())
            connect_target = f"127.0.0.1:{self.tunnel_port}" if use_proxy_tunnel else f"{srv_host_raw}:{srv_port_raw}"
            if self.cfg.get("auto_connect", True):
                game_args.extend(["--quickPlayMultiplayer", connect_target])

            print(
                f"[bot-manager] Launching {self.bot_id} ({username}) on {self.display} -> {connect_target} (proxy={use_proxy_tunnel}, Xmx={xmx})",
                flush=True,
            )
            stdout_path = os.path.join(self.game_dir, "logs", "stdout.log")
            mc_log = open(stdout_path, "ab", buffering=0)
            mc_log.write(f"\n=== [boot] Launching Minecraft ({username}, Xmx={xmx}) ===\n".encode("utf-8"))
            if self.session_status.get("state") != "invalid":
                self.last_error = ""
            self.mc_proc = subprocess.Popen(
                jvm_args + game_args,
                cwd=self.game_dir,
                env=env,
                stdout=mc_log,
                stderr=subprocess.STDOUT,
            )
            while self.running and self.mc_proc.poll() is None:
                await asyncio.sleep(1.0)
            try:
                mc_log.close()
            except Exception:
                pass
            if not self.running:
                break
            code = self.mc_proc.returncode
            self.last_exit_code = code
            try:
                tail = open(stdout_path, "r", encoding="utf-8", errors="replace").read().splitlines()[-8:]
                self.last_error = f"Exited with code {code}: " + (" | ".join(tail[-2:]) if tail else "no output (possible OOM kill — try lowering JVM RAM)")
            except Exception:
                self.last_error = f"Exited with code {code}"
            print(f"[bot-manager] {self.bot_id} {self.last_error}; restarting in 5s...", flush=True)
            await asyncio.sleep(5.0)

    async def restart_mc(self) -> dict[str, Any]:
        self.write_proxy_file()
        if not self.running:
            await self.start()
            return {"ok": True, "message": f"Started bot {self.bot_id}."}
        if self.mc_proc and self.mc_proc.poll() is None:
            pid = self.mc_proc.pid
            try:
                self.mc_proc.terminate()
            except Exception:
                pass
            return {"ok": True, "message": f"Restarting {self.bot_id} (SIGTERM sent to PID {pid}); back in ~5s."}
        return {"ok": True, "message": f"{self.bot_id} watchdog will launch Minecraft shortly."}

    async def stop(self) -> None:
        self.running = False
        for t in (self.focus_task, self.watchdog_task):
            if t:
                t.cancel()
        if self.mc_proc and self.mc_proc.poll() is None:
            try:
                self.mc_proc.terminate()
                self.mc_proc.wait(timeout=4)
            except Exception:
                try:
                    self.mc_proc.kill()
                except Exception:
                    pass
        self.mc_proc = None
        for name, p in list(self.procs.items()):
            if p and p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        self.procs.clear()


def offline_player_uuid(username: str) -> str:
    """Compute exact Minecraft Java offline-mode v3 UUID for ops.json."""
    import hashlib
    h = bytearray(hashlib.md5(f"OfflinePlayer:{username}".encode("utf-8")).digest())
    h[6] = (h[6] & 0x0F) | 0x30
    h[8] = (h[8] & 0x3F) | 0x80
    hx = h.hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


class LocalLanServer:
    """Embedded official Vanilla 1.21.11 LAN/Superflat server on 127.0.0.1:25599 for 2-bot overnight builds."""
    def __init__(self, port: int = 25599) -> None:
        self.port = port
        self.proc: subprocess.Popen | None = None
        self.world_dir = os.path.join(get_storage_root(), "local-world")
        self.log_path = os.path.join(self.world_dir, "server.log")

    def is_running(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)

    async def start(self, op_names: list[str], xmx: str = "4G") -> dict[str, Any]:
        jar = os.path.join(MC_BASE_DIR, "server.jar")
        if not os.path.isfile(jar):
            raise FileNotFoundError(f"Vanilla server.jar not found at {jar}. Rebuild Docker image to fetch it.")
        os.makedirs(self.world_dir, exist_ok=True)
        with open(os.path.join(self.world_dir, "eula.txt"), "w", encoding="utf-8") as f:
            f.write("eula=true\n")
        props = (
            f"server-ip=127.0.0.1\n"
            f"server-port={self.port}\n"
            "online-mode=false\n"
            "level-type=minecraft\\:flat\n"
            "gamemode=survival\n"
            "difficulty=peaceful\n"
            "spawn-protection=0\n"
            "view-distance=12\n"
            "simulation-distance=12\n"
            "allow-flight=true\n"
            "enable-command-block=true\n"
            "max-players=10\n"
            "spawn-monsters=false\n"
            "spawn-animals=false\n"
            "enforce-secure-profile=false\n"
        )
        with open(os.path.join(self.world_dir, "server.properties"), "w", encoding="utf-8") as f:
            f.write(props)
        ops = [
            {"uuid": offline_player_uuid(n), "name": n, "level": 4, "bypassesPlayerLimit": True}
            for n in op_names
        ]
        with open(os.path.join(self.world_dir, "ops.json"), "w", encoding="utf-8") as f:
            json.dump(ops, f, indent=2)

        if not self.is_running():
            log_f = open(self.log_path, "ab", buffering=0)
            srv_xms = "2G" if str(xmx).upper().endswith("G") else "512M"
            self.proc = subprocess.Popen(
                ["java", f"-Xms{srv_xms}", f"-Xmx{xmx}", "-XX:+UseG1GC", "-XX:MaxGCPauseMillis=25", "-jar", jar, "nogui"],
                cwd=self.world_dir,
                stdin=subprocess.PIPE,
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )
            # Wait up to 45s for port 25599 to accept connections
            import socket
            ready = False
            for _ in range(90):
                if not self.is_running():
                    raise RuntimeError("Local 1.21.11 LAN server exited early. Check /data/local-world/server.log.")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                        ready = True
                        break
                except OSError:
                    await asyncio.sleep(0.5)
            if not ready:
                raise RuntimeError(f"Local 1.21.11 LAN server did not open port {self.port} within 45s.")
            if self.proc.stdin:
                for n in op_names:
                    try:
                        self.proc.stdin.write(f"op {n}\n".encode("utf-8"))
                    except Exception:
                        pass
                try:
                    self.proc.stdin.write(b"gamerule doDaylightCycle false\ntime set noon\ngamerule doWeatherCycle false\nforceload add -16 -112 112 16\n")
                    self.proc.stdin.flush()
                except Exception:
                    pass
        return {"ok": True, "port": self.port, "pid": self.proc.pid if self.proc else None}

    async def stop(self) -> None:
        if self.is_running() and self.proc:
            try:
                if self.proc.stdin:
                    self.proc.stdin.write(b"stop\n")
                    self.proc.stdin.flush()
                self.proc.wait(timeout=8)
            except Exception:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=4)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
        self.proc = None


class BotManager:
    def __init__(self) -> None:
        self.bots: dict[str, BotRuntime] = {}
        self.lan_server = LocalLanServer(25599)
        self._load_or_seed()

    def _next_free_slot(self) -> int:
        used = {b.slot for b in self.bots.values()}
        slot = 0
        while slot in used:
            slot += 1
        return slot

    def _save_bots_json(self) -> None:
        path = get_bots_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {
            "bots": [
                {"id": b.bot_id, "slot": b.slot, **b.cfg}
                for b in sorted(self.bots.values(), key=lambda x: x.slot)
            ]
        }
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def _load_or_seed(self) -> None:
        path = get_bots_config_path()
        if os.path.isfile(path):
            try:
                raw = json.load(open(path, "r", encoding="utf-8"))
                migrated = False
                for item in raw.get("bots", []):
                    bid = _sanitize_id(item.get("id") or item.get("username") or "bot-1")
                    slot = int(item.get("slot", self._next_free_slot()))
                    cfg = {k: v for k, v in item.items() if k not in ("id", "slot")}
                    if "resolution" not in cfg:
                        cfg["resolution"] = "640x360"
                    if not cfg.get("fps_upgraded_60_v2"):
                        if int(cfg.get("max_fps") or 0) <= 25:
                            cfg["max_fps"] = max(60, int(os.environ.get("MC_MAX_FPS", "60") or "60"))
                        cfg["fps_upgraded_60"] = True
                        cfg["fps_upgraded_60_v2"] = True
                        migrated = True
                    self.bots[bid] = BotRuntime(bid, slot, cfg)
                if self.bots:
                    if migrated:
                        self._save_bots_json()
                    return
            except Exception:
                pass

        # Seed default primary bot from Render Environment Variables
        ph, pp, pu, pw = "", 1080, "", ""
        p_enabled = False
        p_str = os.environ.get("PROXY_STRING", "").strip()
        if p_str:
            try:
                ph, pp, pu, pw = st.parse_proxy_string(p_str)
                p_enabled = bool(ph)
            except Exception:
                pass
        elif os.environ.get("PROXY_HOST", "").strip():
            ph = os.environ.get("PROXY_HOST", "").strip()
            pp = int(os.environ.get("PROXY_PORT", "1080") or "1080")
            pu = os.environ.get("PROXY_USER", "")
            pw = os.environ.get("PROXY_PASS", "")
            p_enabled = True

        default_cfg = {
            "username": os.environ.get("MC_USERNAME", "CorzBot"),
            "uuid": os.environ.get("MC_UUID", "00000000-0000-0000-0000-000000000000"),
            "access_token": os.environ.get("MC_ACCESS_TOKEN", "0"),
            "server_host": os.environ.get("SERVER_HOST", "donutsmp.net"),
            "server_port": int(os.environ.get("SERVER_PORT", "25565") or "25565"),
            "auto_connect": os.environ.get("AUTO_CONNECT", "true").lower() == "true",
            "proxy_enabled": p_enabled,
            "proxy_host": ph,
            "proxy_port": pp,
            "proxy_user": pu,
            "proxy_pass": pw,
            "jvm_xmx": os.environ.get("JVM_XMX", "3G"),
            "max_fps": max(60, int(os.environ.get("MC_MAX_FPS", "60") or "60")),
            "render_distance": int(os.environ.get("MC_RENDER_DISTANCE", "3")),
            "resolution": "640x360",
            "fps_upgraded_60": True,
            "fps_upgraded_60_v2": True,
            "role": os.environ.get("CORZ_ROLE", "leader"),
            "auto_start": True,
        }
        self.bots["bot-1"] = BotRuntime("bot-1", 0, default_cfg)
        self._save_bots_json()

    async def start_auto_bots(self) -> None:
        for b in sorted(self.bots.values(), key=lambda x: x.slot):
            if b.cfg.get("auto_start", True):
                await b.start()

    def get_bot(self, bot_id: str | None = None) -> BotRuntime:
        if bot_id and bot_id in self.bots:
            return self.bots[bot_id]
        if not self.bots:
            raise KeyError("No bots configured")
        return sorted(self.bots.values(), key=lambda x: x.slot)[0]

    def list_bots(self) -> list[dict[str, Any]]:
        return [b.public_summary() for b in sorted(self.bots.values(), key=lambda x: x.slot)]

    async def create_bot(self, data: dict[str, Any]) -> BotRuntime:
        acc_mode_pre = str(data.get("account_mode") or "").lower().strip()
        raw_tok_pre = "0" if acc_mode_pre == "cracked" else clean_mc_token(str(data.get("access_token") or "0"))
        resolved_prof: dict[str, Any] | None = None
        if acc_mode_pre != "cracked" and raw_tok_pre and raw_tok_pre != "0":
            resolved_prof = fetch_mc_profile_from_token(raw_tok_pre)
            if resolved_prof.get("http_status") in (401, 403, 404):
                raise ValueError(resolved_prof.get("error") or "SSID / Access Token rejected by Mojang.")
        username = (resolved_prof["username"] if (resolved_prof and resolved_prof.get("ok")) else str(data.get("username") or "").strip())
        if not username:
            raise ValueError("Username is required (or paste a valid MSA Access Token to auto-fill).")
        base_id = _sanitize_id(data.get("id") or username)
        bid = base_id
        n = 2
        while bid in self.bots:
            bid = f"{base_id}-{n}"
            n += 1

        ph, pp, pu, pw = "", 1080, "", ""
        p_enabled = bool(data.get("proxy_enabled", False))
        raw_ps = str(data.get("proxy_string") or "").strip()
        if raw_ps:
            ph, pp, pu, pw = st.parse_proxy_string(raw_ps)
            p_enabled = True
        else:
            ph = str(data.get("proxy_host") or "").strip()
            pp = int(data.get("proxy_port") or 1080)
            pu = str(data.get("proxy_user") or "")
            pw = str(data.get("proxy_pass") or "")

        acc_mode = acc_mode_pre
        raw_tok = raw_tok_pre or "0"
        if acc_mode == "cracked":
            raw_uuid = "00000000-0000-0000-0000-000000000000"
        elif resolved_prof and resolved_prof.get("ok"):
            raw_uuid = resolved_prof["uuid_dashed"]
        else:
            raw_uuid = format_uuid_dashed(str(data.get("uuid") or "00000000-0000-0000-0000-000000000000").strip())
        cfg = {
            "username": username,
            "uuid": raw_uuid,
            "access_token": raw_tok,
            "max_fps": int(data.get("max_fps") or max(60, int(os.environ.get("MC_MAX_FPS", "60") or "60"))),
            "render_distance": int(data.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "3")),
            "resolution": "{}x{}".format(*parse_resolution(data.get("resolution"))),
            "fps_upgraded_60": True,
            "fps_upgraded_60_v2": True,
            "server_host": str(data.get("server_host") or os.environ.get("SERVER_HOST", "donutsmp.net")).strip(),
            "server_port": int(data.get("server_port") or os.environ.get("SERVER_PORT", "25565")),
            "auto_connect": bool(data.get("auto_connect", True)),
            "proxy_enabled": p_enabled and bool(ph),
            "proxy_host": ph,
            "proxy_port": pp,
            "proxy_user": pu,
            "proxy_pass": pw,
            "jvm_xmx": str(data.get("jvm_xmx") or "2G").strip(),
            "role": str(data.get("role") or "worker").strip(),
            "supply_mode": str(data.get("supply_mode") or "auto").strip().lower(),
            "auto_start": bool(data.get("auto_start", True)),
        }
        bot = BotRuntime(bid, self._next_free_slot(), cfg)
        if resolved_prof and resolved_prof.get("ok"):
            bot.session_status = {"state": "valid", "username": username, "uuid": raw_uuid, "http_status": 200, "checked_at": int(time.time())}
        elif acc_mode == "cracked":
            bot.session_status = {"state": "cracked", "checked_at": int(time.time())}
        bot.ensure_game_dir()
        self.bots[bid] = bot
        self._save_bots_json()
        if data.get("start_now", True):
            await bot.start()
        return bot

    def update_bot_proxy(self, bot_id: str, update: dict[str, Any]) -> BotRuntime:
        bot = self.get_bot(bot_id)
        if "enabled" in update:
            bot.cfg["proxy_enabled"] = bool(update["enabled"])
        if "proxy_string" in update and isinstance(update["proxy_string"], str) and update["proxy_string"].strip():
            ph, pp, pu, pw = st.parse_proxy_string(update["proxy_string"].strip())
            bot.cfg.update(proxy_enabled=True, proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
        else:
            if "proxy_host" in update and update["proxy_host"] is not None:
                bot.cfg["proxy_host"] = str(update["proxy_host"]).strip()
            if "proxy_port" in update and update["proxy_port"]:
                bot.cfg["proxy_port"] = int(update["proxy_port"])
            if "proxy_user" in update and update["proxy_user"] is not None:
                bot.cfg["proxy_user"] = str(update["proxy_user"])
            if "proxy_pass" in update and update["proxy_pass"] not in (None, ""):
                bot.cfg["proxy_pass"] = str(update["proxy_pass"])
        if update.get("server_host"):
            bot.cfg["server_host"] = str(update["server_host"]).strip()
        if update.get("server_port"):
            bot.cfg["server_port"] = int(update["server_port"])
        if bot.cfg.get("proxy_enabled") and not bot.cfg.get("proxy_host"):
            raise ValueError("Proxy host is required when proxy is enabled.")
        bot.write_proxy_file()
        self._save_bots_json()
        return bot


    def update_bot(self, bot_id: str, data: dict[str, Any]) -> BotRuntime:
        bot = self.get_bot(bot_id)
        if data.get("username"):
            bot.cfg["username"] = str(data["username"]).strip()
        acc_mode = str(data.get("account_mode") or "").lower().strip()
        if acc_mode == "cracked":
            bot.cfg["access_token"] = "0"
            bot.cfg["uuid"] = "00000000-0000-0000-0000-000000000000"
            bot.session_status = {"state": "cracked", "checked_at": int(time.time())}
            bot.last_error = ""
        else:
            new_tok = clean_mc_token(str(data.get("access_token") or ""))
            if new_tok and new_tok != "0":
                prof = fetch_mc_profile_from_token(new_tok)
                if prof.get("http_status") in (401, 403, 404):
                    raise ValueError(prof.get("error") or "SSID / Access Token rejected by Mojang.")
                bot.cfg["access_token"] = new_tok
                if prof.get("ok"):
                    bot.cfg["username"] = prof["username"]
                    bot.cfg["uuid"] = prof["uuid_dashed"]
                    bot.session_status = {
                        "state": "valid",
                        "username": prof["username"],
                        "uuid": prof["uuid_dashed"],
                        "http_status": 200,
                        "checked_at": int(time.time()),
                    }
                    bot.last_error = ""
                elif data.get("uuid") is not None and str(data.get("uuid")).strip():
                    bot.cfg["uuid"] = format_uuid_dashed(str(data["uuid"]).strip())
            elif data.get("uuid") is not None and str(data.get("uuid")).strip():
                bot.cfg["uuid"] = format_uuid_dashed(str(data["uuid"]).strip())
        if data.get("jvm_xmx"):
            bot.cfg["jvm_xmx"] = str(data["jvm_xmx"]).strip()
        if data.get("role") is not None:
            bot.cfg["role"] = str(data["role"]).strip()
        if data.get("supply_mode") is not None:
            bot.cfg["supply_mode"] = str(data["supply_mode"] or "auto").strip().lower()
        if data.get("max_fps"):
            bot.cfg["max_fps"] = int(data["max_fps"])
        if data.get("render_distance"):
            bot.cfg["render_distance"] = int(data["render_distance"])
        if data.get("resolution"):
            bot.cfg["resolution"] = "{}x{}".format(*parse_resolution(data["resolution"]))
        if data.get("server_host"):
            bot.cfg["server_host"] = str(data["server_host"]).strip()
        if data.get("server_port"):
            bot.cfg["server_port"] = int(data["server_port"])
        if data.get("proxy_string") is not None and str(data.get("proxy_string")).strip():
            ph, pp, pu, pw = st.parse_proxy_string(str(data["proxy_string"]).strip())
            bot.cfg.update(proxy_enabled=True, proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
        elif "proxy_enabled" in data:
            bot.cfg["proxy_enabled"] = bool(data["proxy_enabled"])
        bot.ensure_game_dir()
        self._save_bots_json()
        return bot

    async def delete_bot(self, bot_id: str) -> None:
        if bot_id not in self.bots:
            raise KeyError(f"Bot not found: {bot_id}")
        if len(self.bots) <= 1:
            raise ValueError("Cannot delete the last remaining bot.")
        bot = self.bots.pop(bot_id)
        await bot.stop()
        self._save_bots_json()

    def _pick_default_schematic(self, requested: str = "") -> str:
        if requested and requested.strip():
            return os.path.basename(requested.strip())
        sdir = get_shared_dir("schematics")
        for fn in sorted(os.listdir(sdir)):
            if fn.lower().endswith((".litematic", ".schem", ".schematic")):
                return fn
        return "McDs_64_Module_Farm_CLEAN_42552_NoDecor.litematic"

    def get_overnight_telemetry(self) -> dict[str, Any]:
        pat = re.compile(
            r"\[OVERNIGHT_(HOST|WORKER)\]\s+t=(\d+)\s+layerY=(-?\d+)\s+\(relY=(-?\d+)\)\s+"
            r"built=(\d+)\s+acts=(\d+)\s+state=(\S+)\s+target=\(([^)]*)\)\s+"
            r"pos=\(([^)]*)\)\s+hp=([0-9.]+)\s+link=(true|false)"
        )
        out: dict[str, Any] = {}
        for bid, key in (("malikhu", "host"), ("biwi", "worker")):
            bot = self.bots.get(bid)
            if not bot:
                continue
            log_path = os.path.join(bot.game_dir, "logs", "stdout.log")
            entry: dict[str, Any] = {
                "bot_id": bid,
                "running": bot.running,
                "mc_running": bool(bot.mc_proc and bot.mc_proc.poll() is None),
            }
            if os.path.isfile(log_path):
                try:
                    st = os.stat(log_path)
                    entry["log_age_s"] = max(0, int(time.time() - st.st_mtime))
                    with open(log_path, "rb") as f:
                        f.seek(max(0, st.st_size - 65536))
                        tail = f.read().decode("utf-8", errors="replace")
                    matches = list(pat.finditer(tail))
                    if matches:
                        m = matches[-1]
                        entry.update({
                            "ticks": int(m.group(2)),
                            "layerY": int(m.group(3)),
                            "relY": int(m.group(4)),
                            "built": int(m.group(5)),
                            "acts": int(m.group(6)),
                            "state": m.group(7),
                            "target": m.group(8),
                            "pos": m.group(9),
                            "hp": float(m.group(10)),
                            "link": m.group(11) == "true",
                        })
                except Exception:
                    pass
            out[key] = entry
        return out

    async def start_overnight_2bot(self, schematic: str = "", build_layers: int = 30, bot_xmx: str = "4G") -> dict[str, Any]:
        schem = self._pick_default_schematic(schematic)
        # 1. Stop any running online bots first to free RAM
        for b in list(self.bots.values()):
            if b.running:
                await b.stop()
        # 2. Start embedded local 1.21.11 LAN superflat world on 127.0.0.1:25599 (PC-class 4G heap, RD 12, forceloaded farm)
        srv = await self.lan_server.start(["MalikHu", "biwi"], xmx="4G")
        # 3. Create or update MalikHu (Leader) and biwi (Worker) pointing at 127.0.0.1:25599
        specs = [
            ("malikhu", "MalikHu", "leader"),
            ("biwi", "biwi", "worker"),
        ]
        launched = []
        for bid, uname, role in specs:
            cfg = {
                "username": uname,
                "uuid": offline_player_uuid(uname),
                "access_token": "0",
                "max_fps": 60,
                "render_distance": 6,
                "resolution": "640x360",
                "server_host": "127.0.0.1",
                "server_port": self.lan_server.port,
                "auto_connect": True,
                "proxy_enabled": False,
                "proxy_host": "",
                "proxy_port": 1080,
                "proxy_user": "",
                "proxy_pass": "",
                "jvm_xmx": bot_xmx,
                "role": role,
                "auto_start": False,
                "overnight_enabled": True,
                "overnight_schematic": schem,
                "overnight_paste": 0,
                "overnight_build": int(build_layers or 30),
            }
            if bid in self.bots:
                bot = self.bots[bid]
                bot.cfg.update(cfg)
                bot.ensure_game_dir()
            else:
                bot = BotRuntime(bid, self._next_free_slot(), cfg)
                bot.ensure_game_dir()
                self.bots[bid] = bot
            launched.append(bot)
        self._save_bots_json()
        # Start Leader first, then Worker 3s later so Leader initializes the local world cleanly
        await launched[0].start()
        await asyncio.sleep(3.0)
        await launched[1].start()
        return {
            "ok": True,
            "server": srv,
            "schematic": schem,
            "build_layers": int(build_layers or 30),
            "bots": [b.public_summary() for b in launched],
        }

    async def stop_overnight_2bot(self) -> dict[str, Any]:
        for bid in ("malikhu", "biwi"):
            if bid in self.bots:
                await self.bots[bid].stop()
        await self.lan_server.stop()
        return {"ok": True, "lan_running": self.lan_server.is_running()}

    async def stop_all(self) -> None:
        for b in list(self.bots.values()):
            await b.stop()
        await self.lan_server.stop()
