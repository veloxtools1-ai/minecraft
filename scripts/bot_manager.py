#!/usr/bin/env python3
"""
Zero-Lag Headless Multi-Bot & Farm Pair Supervisor for Builder Render Runner.

Key architecture features:
  - Default render_mode="headless": -Dcorz.headless=true -Dcorz.renderProd=true -Dcorz.lockGui=true
    -Dcorz.remoteTunnel=true -Dcorz.multiBotPort=<24865 + pair_index>, LP_NUM_THREADS=1,
    tiny Xvfb 320x240x24, ZERO openbox/x11vnc/websockify/xdotool focus loop overhead.
  - Admin-only optional render_mode="visual": 640x360x24, LP_NUM_THREADS=2, openbox,
    on-demand ffmpeg capped at 8 FPS (stops automatically when viewer closes).
  - Render/Simulation Distance = 8 chunks (keeps entire 77x84 farm loaded in ClientWorld).
  - Java 25 low-pause Generational ZGC with pinned thread counts:
    -Xms2G -Xmx4G -XX:+UseZGC -XX:ConcGCThreads=2 -XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -XX:+AlwaysPreTouch
  - Rotating 5 MB stdout.log + automatic pruning of old forensic logs / .log.gz archives.
  - First-class Farm Pair data model (pairs.json) with unique per-pair MultiBot TCP ports
    and zero-chat-leak atomic IPC (panel_cmd.json & status.json).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import ms_auth  # noqa: E402
import socks5_tunnel as st  # noqa: E402
import system_telemetry as telemetry_mod  # noqa: E402
from watchdog import FleetWatchdog  # noqa: E402

MC_BASE_DIR = os.environ.get("MC_DIR", "/app/minecraft")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
MC_PROFILE_API_URL = os.environ.get(
    "MC_PROFILE_API_URL", "https://api.minecraftservices.com/minecraft/profile"
)
BASE_MULTIBOT_PORT = 24865
MAX_STDOUT_LOG_BYTES = 5 * 1024 * 1024  # 5 MB ring cap

DEFAULT_PAIR_SETTINGS: dict[str, Any] = {
    "fast_shop": False,
    "skip_procurement": False,
    "order_max_price": 50000,
    "order_outbid": 1,
    "max_shop_confirm_price": 5000000,
    "skip_lava": False,
    "skip_lower_basin": True,
    "crafter_config": True,
    "stop_on_staff": True,
    "farm_phase": "All (L1-30)",
    "build_pacing": 1,
    "placement_delay": 20,
    "use_stash_home": True,
    "top5_bulk_order": True,
}


def clean_mc_token(raw_token: str) -> str:
    t = (raw_token or "").strip().strip('"').strip("'").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    return re.sub(r"[\r\n\t ]+", "", t)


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
    token = clean_mc_token(raw_token)
    if not token or token == "0":
        return {"ok": False, "valid": False, "http_status": 0, "error": "No access token provided."}
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        MC_PROFILE_API_URL,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "BuilderFleetRunner/2.0",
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
            return {"ok": False, "valid": False, "http_status": status, "error": f"Unexpected profile response (HTTP {status})."}
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        if code in (401, 403):
            msg = f"SSID / Access Token invalid or expired (HTTP {code}). Paste a fresh token."
        elif code == 404:
            msg = "This Microsoft account does not own a Minecraft Java profile (HTTP 404)."
        else:
            msg = f"Mojang profile API returned HTTP {code}."
        return {"ok": False, "valid": False, "http_status": code, "error": msg}
    except Exception as exc:
        return {"ok": False, "valid": None, "http_status": 0, "error": f"Could not reach Mojang API: {exc}"}


def resolve_mojang_uuid(username: str, current_uuid: str) -> str:
    clean = (current_uuid or "").strip()
    if clean and clean != "00000000-0000-0000-0000-000000000000":
        return format_uuid_dashed(clean)
    try:
        import urllib.request
        url = f"https://api.mojang.com/users/profiles/minecraft/{username.strip()}"
        req = urllib.request.Request(url, headers={"User-Agent": "BuilderFleetRunner/2.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            raw = d.get("id", "")
            if len(raw) == 32:
                return format_uuid_dashed(raw)
    except Exception:
        pass
    return "00000000-0000-0000-0000-000000000000"


def get_system_mem() -> dict[str, float]:
    """Returns real Render container working-set RAM (cgroup v2/v1 first, fallback /proc/meminfo or Win32)."""
    try:
        snap = telemetry_mod.RenderTelemetrySampler().sample_container()
        ram = snap.get("ram") or {}
        return {
            "total_mb": float(ram.get("total_mb") or 0.0),
            "used_mb": float(ram.get("used_mb") or 0.0),
            "avail_mb": float(ram.get("avail_mb") or 0.0),
            "pct": float(ram.get("pct") or 0.0),
            "source": str(ram.get("source") or "unknown"),
        }
    except Exception:
        return {"total_mb": 0.0, "used_mb": 0.0, "avail_mb": 0.0, "pct": 0.0, "source": "error"}


def _terminate_proc_group(proc: subprocess.Popen | None, *, force: bool = False, wait_s: float = 3.0) -> None:
    """Reliably terminates a subprocess and its entire POSIX process group (prevents orphan Xvfb/JVM leaks)."""
    if proc is None or proc.poll() is not None:
        return
    is_posix = os.name == "posix"
    pid = proc.pid
    try:
        if force:
            if is_posix:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
            else:
                proc.kill()
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
            return

        if is_posix:
            try:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except Exception:
                proc.terminate()
        else:
            proc.terminate()
        try:
            proc.wait(timeout=wait_s)
        except Exception:
            if is_posix:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
            else:
                proc.kill()
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
    except Exception:
        pass


def _kill_stray_pids_for_game_dir(game_dir: str) -> int:
    """On Linux, SIGKILLs any detached stray Java/Xvfb process still pointing at this bot's exact game_dir."""
    if platform.system().lower() != "linux" or not game_dir:
        return 0
    needle = os.path.normpath(game_dir)
    if not needle or len(needle) < 6:
        return 0
    killed = 0
    my_pid = os.getpid()
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid <= 1 or pid == my_pid:
                continue
            try:
                raw = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", errors="replace").replace("\x00", " ")
            except OSError:
                continue
            if needle in raw:
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed += 1
                except ProcessLookupError:
                    pass
                except Exception:
                    pass
    except Exception:
        pass
    return killed


def get_storage_root() -> str:
    override = os.environ.get("STORAGE_ROOT_OVERRIDE", "").strip()
    if override:
        os.makedirs(override, exist_ok=True)
        return override
    if os.path.isdir(DATA_DIR) and os.access(DATA_DIR, os.W_OK):
        return DATA_DIR
    return MC_BASE_DIR


def get_shared_dir(sub: str) -> str:
    d = os.path.join(get_storage_root(), sub)
    os.makedirs(d, exist_ok=True)
    return d


def get_bots_config_path() -> str:
    return os.path.join(get_storage_root(), "bots.json")


def get_pairs_config_path() -> str:
    return os.path.join(get_storage_root(), "pairs.json")


def _sanitize_id(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip().lower()).strip("-")
    return s[:32] or f"bot-{int(time.time())}"


def parse_resolution(raw: str | None, render_mode: str = "headless") -> tuple[int, int]:
    if render_mode == "headless":
        return 640, 360
    s = str(raw or "640x360").lower().strip()
    m = re.match(r"^(\d{3,4})x(\d{3,4})$", s)
    if m:
        w = max(320, min(1280, int(m.group(1))))
        h = max(240, min(720, int(m.group(2))))
        return w, h
    return 640, 360


def offline_player_uuid(username: str) -> str:
    h = bytearray(hashlib.md5(f"OfflinePlayer:{username}".encode("utf-8")).digest())
    h[6] = (h[6] & 0x0F) | 0x30
    h[8] = (h[8] & 0x3F) | 0x80
    hx = h.hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


def _rotate_and_prune_logs(game_dir: str) -> None:
    """Cap stdout.log to 5 MB ring and prune old forensic/archived logs so /data never fills."""
    logs_dir = os.path.join(game_dir, "logs")
    stdout_path = os.path.join(logs_dir, "stdout.log")
    try:
        if os.path.isfile(stdout_path) and os.path.getsize(stdout_path) > MAX_STDOUT_LOG_BYTES:
            with open(stdout_path, "rb") as f:
                f.seek(-MAX_STDOUT_LOG_BYTES // 2, os.SEEK_END)
                tail = f.read()
            tmp = stdout_path + ".rot"
            with open(tmp, "wb") as f:
                f.write(b"=== [log rotated at 5MB cap] ===\n")
                f.write(tail)
            os.replace(tmp, stdout_path)
    except Exception:
        pass

    try:
        if os.path.isdir(logs_dir):
            gz_files = sorted(
                (os.path.getmtime(os.path.join(logs_dir, fn)), os.path.join(logs_dir, fn))
                for fn in os.listdir(logs_dir)
                if fn.endswith(".log.gz")
            )
            for _, fp in gz_files[:-3]:
                try:
                    os.remove(fp)
                except Exception:
                    pass
    except Exception:
        pass

    for sub in (os.path.join("config", "corz-autobuilder"), "corz-autobuilder"):
        fdir = os.path.join(game_dir, sub)
        if not os.path.isdir(fdir):
            continue
        try:
            debug_logs = sorted(
                (os.path.getmtime(os.path.join(fdir, fn)), os.path.join(fdir, fn))
                for fn in os.listdir(fdir)
                if fn.startswith("placement-debug-") and fn.endswith(".log")
            )
            for _, fp in debug_logs[:-2]:
                try:
                    os.remove(fp)
                except Exception:
                    pass
        except Exception:
            pass


class BotRuntime:
    def __init__(self, bot_id: str, slot: int, cfg: dict[str, Any]):
        self.bot_id = bot_id
        self.slot = slot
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
        self.running = False
        self.started_at: float | None = None
        self.last_ping: dict[str, Any] = {}
        self.held_keys: set[str] = set()
        self.last_exit_code: int | None = None
        self.last_error: str = ""
        self.session_status: dict[str, Any] = {"state": "unknown"}
        self.crash_timestamps: list[float] = []

    @property
    def username(self) -> str:
        return str(self.cfg.get("username") or self.bot_id)

    @property
    def render_mode(self) -> str:
        m = str(self.cfg.get("render_mode") or "headless").strip().lower()
        return "visual" if m == "visual" else "headless"

    @property
    def suspended(self) -> bool:
        return bool(self.cfg.get("suspended", False))

    @property
    def multibot_port(self) -> int:
        try:
            p = int(self.cfg.get("multibot_port") or BASE_MULTIBOT_PORT)
            return p if 1024 <= p <= 65535 else BASE_MULTIBOT_PORT
        except (TypeError, ValueError):
            return BASE_MULTIBOT_PORT

    def ipc_dir(self) -> str:
        d = os.path.join(self.game_dir, "config", "corz-autobuilder")
        os.makedirs(d, exist_ok=True)
        return d

    def clear_panel_cmd(self) -> None:
        """Removes any pending panel_cmd.json & queued panel_cmds/*.json so launching a bot never auto-triggers a stale farm start."""
        d = self.ipc_dir()
        p = os.path.join(d, "panel_cmd.json")
        if os.path.isfile(p):
            try:
                os.remove(p)
            except OSError:
                pass
        qdir = os.path.join(d, "panel_cmds")
        if os.path.isdir(qdir):
            for fn in os.listdir(qdir):
                try:
                    os.remove(os.path.join(qdir, fn))
                except OSError:
                    pass

    def write_live_render_lease(self, enabled: bool, ttl_ms: int = 20000) -> str:
        """Writes live-screen render lease to its own dedicated file so it NEVER clobbers pending chat/farm commands!"""
        d = self.ipc_dir()
        payload = {
            "action": "set_live_render",
            "enabled": bool(enabled),
            "ttl_ms": int(ttl_ms) if enabled else 0,
            "ts_ms": int(time.time() * 1000),
        }
        lease_dst = os.path.join(d, "live_render_lease.json")
        lease_tmp = lease_dst + ".tmp"
        with open(lease_tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, separators=(",", ":"))
        os.replace(lease_tmp, lease_dst)
        # Mirror to legacy panel_cmd.json (deduped & non-clobbering since real commands use panel_cmds/ FIFO queue!)
        dst = os.path.join(d, "panel_cmd.json")
        tmp = dst + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, separators=(",", ":"))
        os.replace(tmp, dst)
        return lease_dst

    def write_panel_cmd(self, payload: dict[str, Any]) -> str:
        """Atomically enqueues a command into panel_cmds/ (1-tick 50ms FIFO queue, zero clobbering!) and mirrors to panel_cmd.json."""
        if payload.get("action") == "set_live_render":
            return self.write_live_render_lease(bool(payload.get("enabled", False)), int(payload.get("ttl_ms", 20000) or 20000))
        d = self.ipc_dir()
        qdir = os.path.join(d, "panel_cmds")
        os.makedirs(qdir, exist_ok=True)
        ts_ns = time.time_ns()
        seq = getattr(self, "_cmd_seq", 0) + 1
        self._cmd_seq = seq
        body = dict(payload)
        body["ts_ms"] = int(ts_ns // 1_000_000)
        body["cmd_id"] = f"{ts_ns}_{seq}"

        qdst = os.path.join(qdir, f"{ts_ns:020d}_{seq:06d}.json")
        qtmp = qdst + ".tmp"
        with open(qtmp, "w", encoding="utf-8") as f:
            json.dump(body, f, separators=(",", ":"))
        os.replace(qtmp, qdst)

        dst = os.path.join(d, "panel_cmd.json")
        tmp = dst + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(body, f, separators=(",", ":"))
        os.replace(tmp, dst)
        return dst

    def read_status_json(self) -> dict[str, Any] | None:
        for rel in (os.path.join("config", "corz-autobuilder", "status.json"), os.path.join("corz-autobuilder", "status.json")):
            p = os.path.join(self.game_dir, rel)
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict):
                        return data
                except Exception:
                    pass
        return None

    def ensure_game_dir(self) -> None:
        os.makedirs(self.game_dir, exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "config", "corz-autobuilder"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "corzclient"), exist_ok=True)

        link_specs = [
            ("mods", os.path.join(self.game_dir, "mods")),
            ("schematics", os.path.join(self.game_dir, "schematics")),
            ("schematics", os.path.join(self.game_dir, "corzclient", "schematics")),
        ]
        for shared_sub, link_path in link_specs:
            target = get_shared_dir(shared_sub)
            try:
                if os.path.islink(link_path):
                    if os.readlink(link_path) != target:
                        os.unlink(link_path)
                        os.symlink(target, link_path)
                elif os.path.exists(link_path):
                    shutil.rmtree(link_path)
                    os.symlink(target, link_path)
                else:
                    os.symlink(target, link_path)
            except OSError:
                # Windows local test fallback where symlinks require admin privilege
                os.makedirs(link_path, exist_ok=True)

        opts_dst = os.path.join(self.game_dir, "options.txt")
        opts_src = "/app/defaults/options.txt"
        if not os.path.isfile(opts_dst) and os.path.isfile(opts_src):
            shutil.copy2(opts_src, opts_dst)
        if os.path.isfile(opts_dst):
            txt = open(opts_dst, "r", encoding="utf-8", errors="replace").read()
            w, h = parse_resolution(self.cfg.get("resolution"), self.render_mode)
            max_fps = str(int(self.cfg.get("max_fps") or os.environ.get("MC_MAX_FPS", "40") or "40"))
            rd = str(max(6, min(10, int(self.cfg.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "8") or "8"))))
            txt = re.sub(r"^maxFps:.*$", f"maxFps:{max_fps}", txt, flags=re.M)
            txt = re.sub(r"^renderDistance:.*$", f"renderDistance:{rd}", txt, flags=re.M)
            txt = re.sub(r"^simulationDistance:.*$", f"simulationDistance:{rd}", txt, flags=re.M)
            txt = re.sub(r"^overrideWidth:.*$", f"overrideWidth:{w}", txt, flags=re.M)
            txt = re.sub(r"^overrideHeight:.*$", f"overrideHeight:{h}", txt, flags=re.M)
            txt = re.sub(r"^guiScale:.*$", "guiScale:1", txt, flags=re.M)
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
        proxy_cfg = self.get_effective_proxy_cfg()
        tmp = self.proxy_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(proxy_cfg, f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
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

    def public_summary(self, watchdog: FleetWatchdog | None = None) -> dict[str, Any]:
        mc_alive = bool(self.mc_proc and self.mc_proc.poll() is None)
        st_json = self.read_status_json()
        wd = (
            watchdog.evaluate(
                self.bot_id,
                running=self.running,
                mc_running=mc_alive,
                session_status=self.session_status,
                crash_timestamps=self.crash_timestamps,
                status_json=st_json,
            )
            if watchdog is not None
            else {"code": "IDLE", "label": "IDLE", "severity": "neutral", "alert": False, "reason": ""}
        )
        return {
            "id": self.bot_id,
            "slot": self.slot,
            "username": self.cfg.get("username", "FarmBot"),
            "role": self.cfg.get("role", ""),
            "pair_id": self.cfg.get("pair_id", ""),
            "multibot_port": self.multibot_port,
            "render_mode": self.render_mode,
            "suspended": self.suspended,
            "jvm_xmx": self.cfg.get("jvm_xmx", "4G"),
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
            "has_refresh_token": bool(ms_auth.clean_secret(str(self.cfg.get("refresh_token") or ""))),
            "token_expires_at": int(self.cfg.get("token_expires_at") or 0),
            "last_token_refresh_at": int(self.cfg.get("last_token_refresh_at") or 0),
            "auth_source": str(
                self.cfg.get("auth_source")
                or ("refresh_token" if ms_auth.clean_secret(str(self.cfg.get("refresh_token") or "")) else (
                    "ssid" if (self.cfg.get("access_token") and self.cfg.get("access_token") != "0") else "cracked"
                ))
            ),
            "account_mode": "msa" if (
                (self.cfg.get("access_token") and self.cfg.get("access_token") != "0")
                or ms_auth.clean_secret(str(self.cfg.get("refresh_token") or ""))
            ) else "cracked",
            "uuid": self.cfg.get("uuid", "00000000-0000-0000-0000-000000000000"),
            "max_fps": int(self.cfg.get("max_fps") or 40),
            "mc_fps": (st_json.get("fps") if isinstance(st_json, dict) and isinstance(st_json.get("fps"), (int, float)) else None),
            "render_distance": max(6, min(10, int(self.cfg.get("render_distance") or 8))),
            "resolution": "{}x{}".format(*parse_resolution(self.cfg.get("resolution"), self.render_mode)),
            "proxy": st.safe_public_config(self.get_effective_proxy_cfg()),
            "last_ping": self.last_ping,
            "session_status": self.session_status,
            "engine_status": st_json,
            "watchdog": wd,
        }

    async def start(self) -> None:
        if self.suspended:
            raise RuntimeError(f"Instance '{self.username}' ({self.bot_id}) is suspended by Admin — resume it first.")
        if self.running:
            return
        self.ensure_game_dir()
        _rotate_and_prune_logs(self.game_dir)
        self.running = True
        self.started_at = time.time()

        is_visual = self.render_mode == "visual"
        popen_extra: dict[str, Any] = {"start_new_session": True} if os.name == "posix" else {}
        env = os.environ.copy()
        env["DISPLAY"] = self.display
        env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        env["GALLIUM_DRIVER"] = "llvmpipe"
        env.pop("MESA_GL_VERSION_OVERRIDE", None)
        env.pop("MESA_GLSL_VERSION_OVERRIDE", None)
        # 2 llvmpipe threads: 0% extra CPU while headless (3D renderWorld skipped), 2x faster Live Screen peek!
        env["LP_NUM_THREADS"] = "2"
        env["ALSOFT_DRIVERS"] = "null"

        tmp_dir = tempfile.gettempdir()
        lock_file = os.path.join(tmp_dir, f".X{self.display_num}-lock")
        if os.path.exists(lock_file):
            try:
                os.remove(lock_file)
            except Exception:
                pass

        if shutil.which("Xvfb"):
            xvfb_log = open(os.path.join(tmp_dir, f"xvfb_{self.bot_id}.log"), "ab")
            w, h = parse_resolution(self.cfg.get("resolution"), self.render_mode)
            self.procs["xvfb"] = subprocess.Popen(
                ["Xvfb", self.display, "-screen", "0", f"{w}x{h}x24", "-ac", "+extension", "GLX", "+render", "-noreset"],
                stdout=xvfb_log, stderr=subprocess.STDOUT, **popen_extra,
            )
            for _ in range(25):
                if shutil.which("xdpyinfo"):
                    r = subprocess.run(["xdpyinfo", "-display", self.display], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if r.returncode == 0:
                        break
                await asyncio.sleep(0.15)

        # Headless production mode launches ZERO window managers, ZERO VNC, ZERO websockify, ZERO xdotool focus loops!
        if is_visual and shutil.which("openbox"):
            ob_log = open(os.path.join(tmp_dir, f"openbox_{self.bot_id}.log"), "ab")
            self.procs["openbox"] = subprocess.Popen(["openbox"], env=env, stdout=ob_log, stderr=subprocess.STDOUT, **popen_extra)

        if is_visual and os.environ.get("ENABLE_NOVNC", "false").lower() == "true" and shutil.which("x11vnc") and shutil.which("websockify"):
            vnc_log = open(os.path.join(tmp_dir, f"x11vnc_{self.bot_id}.log"), "ab")
            self.procs["x11vnc"] = subprocess.Popen(
                [
                    "x11vnc", "-display", self.display, "-localhost",
                    "-rfbport", str(self.vnc_port), "-shared", "-forever", "-nopw",
                    "-nap", "-sb", "0", "-wait", "50", "-defer", "50", "-ncache", "0",
                    "-noxdamage", "-noxfixes", "-noxrecord",
                ],
                stdout=vnc_log, stderr=subprocess.STDOUT, **popen_extra,
            )
            ws_log = open(os.path.join(tmp_dir, f"novnc_{self.bot_id}.log"), "ab")
            self.procs["websockify"] = subprocess.Popen(
                ["websockify", "--web=/usr/share/novnc/", f"127.0.0.1:{self.novnc_port}", f"localhost:{self.vnc_port}"],
                stdout=ws_log, stderr=subprocess.STDOUT, **popen_extra,
            )

        # Per-bot local SOCKS5/Direct tunnel
        t_env = env.copy()
        t_env["LOCAL_TUNNEL_PORT"] = str(self.tunnel_port)
        t_env["RUNTIME_PROXY_FILE"] = self.proxy_file
        t_env["SERVER_HOST"] = str(self.cfg.get("server_host", "donutsmp.net"))
        t_env["SERVER_PORT"] = str(self.cfg.get("server_port", 25565))
        t_env.pop("PROXY_STRING", None)
        t_env.pop("PROXY_HOST", None)
        t_log = open(os.path.join(tmp_dir, f"tunnel_{self.bot_id}.log"), "ab")
        self.procs["tunnel"] = subprocess.Popen(
            [sys.executable, os.path.join(SCRIPT_DIR, "socks5_tunnel.py")],
            env=t_env, stdout=t_log, stderr=subprocess.STDOUT, **popen_extra,
        )

        self.watchdog_task = asyncio.create_task(self._mc_watchdog_loop(env))

    def build_jvm_args(self, meta: dict[str, Any]) -> list[str]:
        xmx = str(self.cfg.get("jvm_xmx") or os.environ.get("JVM_XMX", "4G"))
        srv_host_lc = str(self.cfg.get("server_host") or "").strip().lower()
        is_local_target = srv_host_lc in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or srv_host_lc.startswith("127.")
        xms_val = "1536m" if str(xmx).upper() in ("4G", "3G", "5G", "6G", "8G") else "1G"
        soft_max_args: list[str] = []
        xmx_up = str(xmx).strip().upper()
        if xmx_up == "4G":
            soft_max_args = ["-XX:SoftMaxHeapSize=2560m", "-XX:ZUncommitDelay=30"]
        elif xmx_up in ("5G", "6G", "8G"):
            soft_max_args = ["-XX:SoftMaxHeapSize=3072m", "-XX:ZUncommitDelay=30"]
        elif xmx_up == "3G":
            soft_max_args = ["-XX:SoftMaxHeapSize=2048m", "-XX:ZUncommitDelay=30"]
        args = [
            "java",
            f"-Xms{xms_val}",
            f"-Xmx{xmx}",
            "-XX:+UseZGC",
            *soft_max_args,
            "-XX:ConcGCThreads=2",
            "-XX:ParallelGCThreads=2",
            "-XX:CICompilerCount=2",
            "-XX:+AlwaysPreTouch",
            f"-Djava.library.path={meta['natives_dir']}",
            f"-Dorg.lwjgl.librarypath={meta['natives_dir']}",
            "-Dminecraft.launcher.brand=builder-runner",
            "-Dminecraft.launcher.version=2.0.80",
            "-Dcorz.renderProd=true",
            "-Dcorz.lockGui=true",
            f"-Dcorz.multiBotPort={self.multibot_port}",
            "-Dcorz.localWorld=true" if is_local_target else "-Dcorz.remoteTunnel=true",
        ]
        if self.render_mode == "headless":
            args.append("-Dcorz.headless=true")
        else:
            args.append("-Dcorz.headlessRender=true")
        extra = os.environ.get("EXTRA_JVM_ARGS", "").strip()
        if extra:
            args.extend(extra.split())
        return args

    async def ensure_fresh_token(self, *, force: bool = False) -> dict[str, Any]:
        """Auto-refreshes a 90-day Microsoft refresh_token into a fresh 24h Minecraft SSID when needed."""
        rt = ms_auth.clean_secret(str(self.cfg.get("refresh_token") or ""))
        if not rt:
            return {"ok": True, "refreshed": False}
        if not force and not ms_auth.needs_auto_refresh(self.cfg, self.session_status):
            return {"ok": True, "refreshed": False}
        res = await asyncio.to_thread(ms_auth.exchange_refresh_token, rt)
        if not res.get("ok"):
            self.session_status = {
                "state": "invalid",
                "http_status": int(res.get("http_status") or 401),
                "error": str(res.get("error") or "Refresh token exchange failed."),
                "checked_at": int(time.time()),
            }
            self.last_error = self.session_status["error"]
            return {"ok": False, "refreshed": False, "error": self.last_error}
        now_ts = int(time.time())
        self.cfg["access_token"] = res["access_token"]
        if res.get("refresh_token"):
            self.cfg["refresh_token"] = res["refresh_token"]
        self.cfg["token_expires_at"] = int(res.get("expires_at") or (now_ts + 86400))
        self.cfg["last_token_refresh_at"] = now_ts
        self.cfg["auth_source"] = str(self.cfg.get("auth_source") or "refresh_token")
        if res.get("username"):
            self.cfg["username"] = res["username"]
        if res.get("uuid_dashed"):
            self.cfg["uuid"] = res["uuid_dashed"]
        self.session_status = {
            "state": "valid",
            "username": self.cfg.get("username", ""),
            "uuid": self.cfg.get("uuid", ""),
            "http_status": 200,
            "checked_at": now_ts,
            "expires_at": self.cfg["token_expires_at"],
            "via_refresh_token": True,
        }
        self.last_error = ""
        return {
            "ok": True,
            "refreshed": True,
            "username": self.cfg.get("username", ""),
            "uuid": self.cfg.get("uuid", ""),
            "expires_at": self.cfg["token_expires_at"],
        }

    async def _mc_watchdog_loop(self, env: dict[str, str]) -> None:
        meta_path = os.path.join(MC_BASE_DIR, "launch_meta.json")
        if not os.path.isfile(meta_path):
            print(f"[bot-manager] {self.bot_id}: launch_meta.json missing at {meta_path}; skipping Java launch.", flush=True)
            return

        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        while self.running:
            _rotate_and_prune_logs(self.game_dir)
            if ms_auth.needs_auto_refresh(self.cfg, self.session_status):
                rf = await self.ensure_fresh_token(force=True)
                if rf.get("refreshed"):
                    print(f"[bot-manager] {self.bot_id}: Auto-refreshed 24h MC SSID via 90-day refresh token.", flush=True)
            username = str(self.cfg.get("username") or "FarmBot").strip()
            uuid_val = str(self.cfg.get("uuid") or "00000000-0000-0000-0000-000000000000").strip()
            token = clean_mc_token(str(self.cfg.get("access_token") or "0")) or "0"
            user_type = "legacy" if token == "0" else "msa"
            uuid_cli = format_uuid_undashed(uuid_val)

            if user_type == "msa":
                prof = await asyncio.to_thread(fetch_mc_profile_from_token, token)
                if not prof.get("ok") and prof.get("http_status") in (401, 403) and ms_auth.clean_secret(str(self.cfg.get("refresh_token") or "")):
                    rf2 = await self.ensure_fresh_token(force=True)
                    if rf2.get("ok") and rf2.get("refreshed"):
                        token = clean_mc_token(str(self.cfg.get("access_token") or "0")) or "0"
                        prof = await asyncio.to_thread(fetch_mc_profile_from_token, token)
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
                    print(f"[bot-manager] {self.bot_id} AUTH ERROR: {self.last_error}", flush=True)
                    await asyncio.sleep(30.0)
                    continue
                else:
                    self.session_status = {
                        "state": "unverified",
                        "error": prof.get("error", "Profile API unreachable"),
                        "checked_at": int(time.time()),
                    }
                    uuid_cli = format_uuid_undashed(resolve_mojang_uuid(username, uuid_val))
            else:
                self.session_status = {"state": "cracked", "checked_at": int(time.time())}

            w, h = parse_resolution(self.cfg.get("resolution"), self.render_mode)
            jvm_args = self.build_jvm_args(meta)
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
                "--width", str(w),
                "--height", str(h),
            ]
            srv_host_raw = str(self.cfg.get("server_host") or "donutsmp.net").strip() or "donutsmp.net"
            srv_port_raw = int(self.cfg.get("server_port") or 25565)
            use_proxy_tunnel = bool(self.cfg.get("proxy_enabled", False) and str(self.cfg.get("proxy_host") or "").strip())
            connect_target = f"127.0.0.1:{self.tunnel_port}" if use_proxy_tunnel else f"{srv_host_raw}:{srv_port_raw}"
            if self.cfg.get("auto_connect", True):
                game_args.extend(["--quickPlayMultiplayer", connect_target])

            print(
                f"[bot-manager] Launching {self.bot_id} ({username}) mode={self.render_mode} port={self.multibot_port} -> {connect_target}",
                flush=True,
            )
            stdout_path = os.path.join(self.game_dir, "logs", "stdout.log")
            mc_log = open(stdout_path, "ab", buffering=0)
            mc_log.write(f"\n=== [boot] Launching {username} mode={self.render_mode} mbPort={self.multibot_port} ===\n".encode("utf-8"))
            if self.session_status.get("state") != "invalid":
                self.last_error = ""
            self.mc_proc = subprocess.Popen(
                jvm_args + game_args,
                cwd=self.game_dir,
                env=env,
                stdout=mc_log,
                stderr=subprocess.STDOUT,
                **({"start_new_session": True} if os.name == "posix" else {}),
            )
            rot_counter = 0
            while self.running and self.mc_proc.poll() is None:
                await asyncio.sleep(2.0)
                rot_counter += 1
                if rot_counter >= 30:
                    rot_counter = 0
                    _rotate_and_prune_logs(self.game_dir)
            try:
                mc_log.close()
            except Exception:
                pass
            if not self.running:
                break
            code = self.mc_proc.returncode
            self.last_exit_code = code
            now_t = time.time()
            self.crash_timestamps = [t for t in self.crash_timestamps if now_t - t <= 600.0] + [now_t]
            self.last_error = f"Process exited with code {code}"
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
            return {"ok": True, "message": f"Restarting {self.bot_id} (PID {pid})."}
        return {"ok": True, "message": f"{self.bot_id} will relaunch shortly."}

    async def stop(self) -> None:
        self.running = False
        self.started_at = None
        if self.watchdog_task:
            self.watchdog_task.cancel()
            self.watchdog_task = None
        mc_p = self.mc_proc
        self.mc_proc = None
        if mc_p is not None:
            # Ask JVM to send a clean server disconnect packet BEFORE SIGTERM so DonutSMP never leaves a ghost "already connected" session!
            if mc_p.poll() is None:
                try:
                    self.write_panel_cmd({"action": "disconnect"})
                    await asyncio.sleep(1.2)
                except Exception:
                    pass
            await asyncio.to_thread(_terminate_proc_group, mc_p, force=False, wait_s=3.5)
        for _, p in list(self.procs.items()):
            if p is not None:
                await asyncio.to_thread(_terminate_proc_group, p, force=False, wait_s=1.5)
        self.procs.clear()
        lock_file = os.path.join(tempfile.gettempdir(), f".X{self.display_num}-lock")
        if os.path.exists(lock_file):
            try:
                os.remove(lock_file)
            except Exception:
                pass

    async def force_kill(self) -> int:
        """Immediately SIGKILLs the JVM, helper process groups, and any stray PID pointing at game_dir."""
        self.running = False
        self.started_at = None
        if self.watchdog_task:
            self.watchdog_task.cancel()
            self.watchdog_task = None
        mc_p = self.mc_proc
        self.mc_proc = None
        if mc_p is not None:
            await asyncio.to_thread(_terminate_proc_group, mc_p, force=True, wait_s=1.0)
        for _, p in list(self.procs.items()):
            if p is not None:
                await asyncio.to_thread(_terminate_proc_group, p, force=True, wait_s=1.0)
        self.procs.clear()
        stray_killed = await asyncio.to_thread(_kill_stray_pids_for_game_dir, self.game_dir)
        lock_file = os.path.join(tempfile.gettempdir(), f".X{self.display_num}-lock")
        if os.path.exists(lock_file):
            try:
                os.remove(lock_file)
            except Exception:
                pass
        return stray_killed


class BotManager:
    def __init__(self) -> None:
        self.bots: dict[str, BotRuntime] = {}
        self.pairs: dict[str, dict[str, Any]] = {}
        self.watchdog = FleetWatchdog()
        self._load_bots()
        self._load_pairs()

    def _next_free_slot(self) -> int:
        used = {b.slot for b in self.bots.values()}
        slot = 0
        while slot in used:
            slot += 1
        return slot

    def _next_free_multibot_port(self) -> int:
        used = {int(p.get("multibot_port") or BASE_MULTIBOT_PORT) for p in self.pairs.values()}
        port = BASE_MULTIBOT_PORT
        while port in used:
            port += 1
        return port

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
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def _save_pairs_json(self) -> None:
        path = get_pairs_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {"pairs": list(self.pairs.values())}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def _load_bots(self) -> None:
        path = get_bots_config_path()
        if os.path.isfile(path):
            try:
                raw = json.load(open(path, "r", encoding="utf-8"))
                migrated = False
                for item in raw.get("bots", []):
                    bid = _sanitize_id(item.get("id") or item.get("username") or "bot-1")
                    slot = int(item.get("slot", self._next_free_slot()))
                    cfg = {k: v for k, v in item.items() if k not in ("id", "slot")}
                    if "render_mode" not in cfg:
                        cfg["render_mode"] = "headless"
                        migrated = True
                    if int(cfg.get("render_distance") or 0) < 6:
                        cfg["render_distance"] = 8
                        migrated = True
                    if int(cfg.get("max_fps") or 0) > 40 or int(cfg.get("max_fps") or 0) <= 0:
                        cfg["max_fps"] = 40
                        migrated = True
                    if not cfg.get("jvm_xmx"):
                        cfg["jvm_xmx"] = "4G"
                        migrated = True
                    self.bots[bid] = BotRuntime(bid, slot, cfg)
                if self.bots:
                    if migrated:
                        self._save_bots_json()
                    return
            except Exception:
                pass

        # Seed primary bot from env if configured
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
            "username": os.environ.get("MC_USERNAME", "FarmBot1"),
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
            "jvm_xmx": os.environ.get("JVM_XMX", "4G"),
            "max_fps": int(os.environ.get("MC_MAX_FPS", "40") or "40"),
            "render_distance": int(os.environ.get("MC_RENDER_DISTANCE", "8") or "8"),
            "resolution": "320x240",
            "render_mode": "headless",
            "multibot_port": BASE_MULTIBOT_PORT,
            "role": os.environ.get("BUILDER_ROLE", "leader"),
            "auto_start": False,
        }
        self.bots["bot-1"] = BotRuntime("bot-1", 0, default_cfg)
        self._save_bots_json()

    def _load_pairs(self) -> None:
        path = get_pairs_config_path()
        if os.path.isfile(path):
            try:
                raw = json.load(open(path, "r", encoding="utf-8"))
                for p in raw.get("pairs", []):
                    pid = _sanitize_id(p.get("id") or p.get("name") or "pair-1")
                    settings = dict(DEFAULT_PAIR_SETTINGS)
                    if isinstance(p.get("settings"), dict):
                        settings.update(p["settings"])
                    p["id"] = pid
                    p["settings"] = settings
                    p["multibot_port"] = int(p.get("multibot_port") or self._next_free_multibot_port())
                    self.pairs[pid] = p
            except Exception:
                pass

    async def start_auto_bots(self) -> None:
        for b in sorted(self.bots.values(), key=lambda x: x.slot):
            if b.suspended:
                continue
            if b.cfg.get("auto_start", False):
                await b.start()

    def get_bot(self, bot_id: str | None = None) -> BotRuntime:
        if bot_id and bot_id in self.bots:
            return self.bots[bot_id]
        if not self.bots:
            raise KeyError("No bots configured")
        return sorted(self.bots.values(), key=lambda x: x.slot)[0]

    def list_bots(self) -> list[dict[str, Any]]:
        return [b.public_summary(self.watchdog) for b in sorted(self.bots.values(), key=lambda x: x.slot)]

    async def create_bot(self, data: dict[str, Any]) -> BotRuntime:
        acc_mode_pre = str(data.get("account_mode") or "").lower().strip()
        raw_refresh_pre = "" if acc_mode_pre == "cracked" else ms_auth.clean_secret(str(data.get("refresh_token") or ""))
        raw_tok_pre = "0" if acc_mode_pre == "cracked" else clean_mc_token(str(data.get("access_token") or "0"))
        token_expires_at = int(data.get("token_expires_at") or 0)
        auth_source = str(data.get("auth_source") or "").strip()
        resolved_prof: dict[str, Any] | None = None

        if acc_mode_pre != "cracked" and raw_refresh_pre and (not raw_tok_pre or raw_tok_pre == "0" or not data.get("_skip_mojang_check")):
            if not data.get("_skip_mojang_check"):
                exch = await asyncio.to_thread(ms_auth.exchange_refresh_token, raw_refresh_pre)
                if not exch.get("ok"):
                    raise ValueError(exch.get("error") or "Microsoft refresh token rejected.")
                raw_tok_pre = exch["access_token"]
                raw_refresh_pre = exch.get("refresh_token") or raw_refresh_pre
                token_expires_at = int(exch.get("expires_at") or (int(time.time()) + 86400))
                auth_source = auth_source or "refresh_token"
                resolved_prof = exch
            else:
                auth_source = auth_source or "refresh_token"
                if not token_expires_at:
                    token_expires_at = int(time.time()) + 86400
        elif acc_mode_pre != "cracked" and raw_tok_pre and raw_tok_pre != "0" and not data.get("_skip_mojang_check"):
            resolved_prof = await asyncio.to_thread(fetch_mc_profile_from_token, raw_tok_pre)
            if resolved_prof.get("http_status") in (401, 403, 404):
                raise ValueError(resolved_prof.get("error") or "SSID / Access Token rejected by Mojang.")
            auth_source = auth_source or "ssid"
            if not token_expires_at:
                token_expires_at = int(time.time()) + 86400
        elif acc_mode_pre == "cracked":
            auth_source = "cracked"
            token_expires_at = 0

        username = (resolved_prof["username"] if (resolved_prof and resolved_prof.get("ok")) else str(data.get("username") or "").strip())
        if not username:
            raise ValueError("Username is required (or paste a valid Refresh Token / MSA Access Token).")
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

        raw_tok = raw_tok_pre or "0"
        if acc_mode_pre == "cracked":
            raw_uuid = "00000000-0000-0000-0000-000000000000"
        elif resolved_prof and resolved_prof.get("ok"):
            raw_uuid = resolved_prof["uuid_dashed"]
        else:
            raw_uuid = format_uuid_dashed(str(data.get("uuid") or "00000000-0000-0000-0000-000000000000").strip())

        rmode = "visual" if str(data.get("render_mode") or "headless").lower() == "visual" else "headless"
        cfg = {
            "username": username,
            "uuid": raw_uuid,
            "access_token": raw_tok,
            "refresh_token": raw_refresh_pre,
            "token_expires_at": token_expires_at,
            "last_token_refresh_at": int(time.time()) if (raw_refresh_pre or (raw_tok and raw_tok != "0")) else 0,
            "auth_source": auth_source or ("refresh_token" if raw_refresh_pre else ("ssid" if raw_tok != "0" else "cracked")),
            "max_fps": int(data.get("max_fps") or 40),
            "render_distance": max(6, min(10, int(data.get("render_distance") or 8))),
            "resolution": "{}x{}".format(*parse_resolution(data.get("resolution"), rmode)),
            "render_mode": rmode,
            "multibot_port": int(data.get("multibot_port") or BASE_MULTIBOT_PORT),
            "server_host": str(data.get("server_host") or os.environ.get("SERVER_HOST", "donutsmp.net")).strip(),
            "server_port": int(data.get("server_port") or os.environ.get("SERVER_PORT", "25565")),
            "auto_connect": bool(data.get("auto_connect", True)),
            "proxy_enabled": p_enabled and bool(ph),
            "proxy_host": ph,
            "proxy_port": pp,
            "proxy_user": pu,
            "proxy_pass": pw,
            "jvm_xmx": str(data.get("jvm_xmx") or os.environ.get("JVM_XMX", "4G")).strip(),
            "role": str(data.get("role") or "worker").strip(),
            "pair_id": str(data.get("pair_id") or "").strip(),
            "auto_start": bool(data.get("auto_start", False)),
        }
        bot = BotRuntime(bid, self._next_free_slot(), cfg)
        if resolved_prof and resolved_prof.get("ok"):
            bot.session_status = {"state": "valid", "username": username, "uuid": raw_uuid, "http_status": 200, "checked_at": int(time.time())}
        elif acc_mode_pre == "cracked":
            bot.session_status = {"state": "cracked", "checked_at": int(time.time())}
        bot.ensure_game_dir()
        self.bots[bid] = bot
        self._save_bots_json()
        if data.get("start_now", False):
            await bot.start()
        return bot

    def update_bot(self, bot_id: str, data: dict[str, Any]) -> BotRuntime:
        bot = self.get_bot(bot_id)
        if data.get("username"):
            bot.cfg["username"] = str(data["username"]).strip()
        acc_mode = str(data.get("account_mode") or "").lower().strip()
        if acc_mode == "cracked":
            bot.cfg["access_token"] = "0"
            bot.cfg["refresh_token"] = ""
            bot.cfg["token_expires_at"] = 0
            bot.cfg["auth_source"] = "cracked"
            bot.cfg["uuid"] = "00000000-0000-0000-0000-000000000000"
            bot.session_status = {"state": "cracked", "checked_at": int(time.time())}
            bot.last_error = ""
        else:
            new_rt = ms_auth.clean_secret(str(data.get("refresh_token") or ""))
            new_tok = clean_mc_token(str(data.get("access_token") or ""))
            if new_rt:
                if not data.get("_skip_mojang_check"):
                    exch = ms_auth.exchange_refresh_token(new_rt)
                    if not exch.get("ok"):
                        raise ValueError(exch.get("error") or "Microsoft refresh token rejected.")
                    now_ts = int(time.time())
                    bot.cfg["access_token"] = exch["access_token"]
                    bot.cfg["refresh_token"] = exch.get("refresh_token") or new_rt
                    bot.cfg["token_expires_at"] = int(exch.get("expires_at") or (now_ts + 86400))
                    bot.cfg["last_token_refresh_at"] = now_ts
                    bot.cfg["auth_source"] = str(data.get("auth_source") or "refresh_token")
                    bot.cfg["username"] = exch["username"]
                    bot.cfg["uuid"] = exch["uuid_dashed"]
                    bot.session_status = {
                        "state": "valid", "username": exch["username"], "uuid": exch["uuid_dashed"],
                        "http_status": 200, "checked_at": now_ts, "expires_at": bot.cfg["token_expires_at"],
                        "via_refresh_token": True,
                    }
                    bot.last_error = ""
                else:
                    bot.cfg["refresh_token"] = new_rt
                    if new_tok and new_tok != "0":
                        bot.cfg["access_token"] = new_tok
                    bot.cfg["token_expires_at"] = int(data.get("token_expires_at") or (int(time.time()) + 86400))
                    bot.cfg["auth_source"] = str(data.get("auth_source") or "refresh_token")
                    if data.get("uuid"):
                        bot.cfg["uuid"] = format_uuid_dashed(str(data["uuid"]))
            elif new_tok and new_tok != "0":
                if not data.get("_skip_mojang_check"):
                    prof = fetch_mc_profile_from_token(new_tok)
                    if prof.get("http_status") in (401, 403, 404):
                        raise ValueError(prof.get("error") or "SSID / Access Token rejected.")
                    if prof.get("ok"):
                        bot.cfg["username"] = prof["username"]
                        bot.cfg["uuid"] = prof["uuid_dashed"]
                        bot.session_status = {
                            "state": "valid", "username": prof["username"], "uuid": prof["uuid_dashed"],
                            "http_status": 200, "checked_at": int(time.time()),
                        }
                        bot.last_error = ""
                bot.cfg["access_token"] = new_tok
                bot.cfg["token_expires_at"] = int(data.get("token_expires_at") or (int(time.time()) + 86400))
                bot.cfg["last_token_refresh_at"] = int(time.time())
                bot.cfg["auth_source"] = str(data.get("auth_source") or "ssid")
            elif data.get("uuid") is not None and str(data.get("uuid")).strip():
                bot.cfg["uuid"] = format_uuid_dashed(str(data["uuid"]).strip())

        for key in ("jvm_xmx", "role", "pair_id", "server_host"):
            if data.get(key) is not None and str(data.get(key)).strip():
                bot.cfg[key] = str(data[key]).strip()
        if data.get("server_port"):
            bot.cfg["server_port"] = int(data["server_port"])
        if data.get("max_fps"):
            bot.cfg["max_fps"] = max(20, min(60, int(data["max_fps"])))
        if data.get("render_distance"):
            bot.cfg["render_distance"] = max(6, min(10, int(data["render_distance"])))
        if data.get("render_mode") in ("headless", "visual"):
            bot.cfg["render_mode"] = data["render_mode"]
            bot.cfg["resolution"] = "320x240" if data["render_mode"] == "headless" else "640x360"
        if data.get("resolution") and bot.render_mode == "visual":
            bot.cfg["resolution"] = "{}x{}".format(*parse_resolution(data["resolution"], "visual"))
        if data.get("multibot_port"):
            p = int(data["multibot_port"])
            if 1024 <= p <= 65535:
                bot.cfg["multibot_port"] = p
        if data.get("proxy_string") is not None and str(data.get("proxy_string")).strip():
            ph, pp, pu, pw = st.parse_proxy_string(str(data["proxy_string"]).strip())
            bot.cfg.update(proxy_enabled=True, proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
        elif "proxy_enabled" in data:
            bot.cfg["proxy_enabled"] = bool(data["proxy_enabled"])
        for pk in ("proxy_host", "proxy_user"):
            if data.get(pk) is not None:
                bot.cfg[pk] = str(data[pk]).strip()
        if data.get("proxy_port"):
            bot.cfg["proxy_port"] = int(data["proxy_port"])
        if data.get("proxy_pass") not in (None, ""):
            bot.cfg["proxy_pass"] = str(data["proxy_pass"])

        bot.ensure_game_dir()
        self._save_bots_json()
        return bot

    def update_bot_proxy(self, bot_id: str, update: dict[str, Any]) -> BotRuntime:
        return self.update_bot(bot_id, {
            "proxy_enabled": update.get("enabled", update.get("proxy_enabled")),
            "proxy_string": update.get("proxy_string"),
            "proxy_host": update.get("proxy_host"),
            "proxy_port": update.get("proxy_port"),
            "proxy_user": update.get("proxy_user"),
            "proxy_pass": update.get("proxy_pass"),
            "server_host": update.get("server_host"),
            "server_port": update.get("server_port"),
        })

    async def suspend_bot(self, bot_id: str) -> BotRuntime:
        bot = self.get_bot(bot_id)
        bot.cfg["suspended"] = True
        bot.cfg["auto_start"] = False
        self._save_bots_json()
        try:
            bot.write_panel_cmd({"action": "stop"})
        except Exception:
            pass
        await bot.stop()
        return bot

    async def resume_bot(self, bot_id: str, start_now: bool = False) -> BotRuntime:
        bot = self.get_bot(bot_id)
        bot.cfg["suspended"] = False
        self._save_bots_json()
        if start_now:
            await bot.start()
        return bot

    async def force_kill_bot(self, bot_id: str) -> dict[str, Any]:
        bot = self.get_bot(bot_id)
        bot.cfg["auto_start"] = False
        self._save_bots_json()
        stray = await bot.force_kill()
        return {"ok": True, "bot_id": bot_id, "stray_killed": stray}

    async def delete_bot(self, bot_id: str, purge_files: bool = True) -> None:
        if bot_id not in self.bots:
            raise KeyError(f"Bot not found: {bot_id}")
        bot = self.bots.pop(bot_id)
        self.watchdog.reset_bot(bot_id)
        await bot.force_kill()
        # Remove references in any pair (and auto-clean completely empty pairs)
        for pid, p in list(self.pairs.items()):
            if p.get("leader_id") == bot_id:
                p["leader_id"] = ""
            if p.get("worker_id") == bot_id:
                p["worker_id"] = ""
            if not p.get("leader_id") and not p.get("worker_id"):
                self.pairs.pop(pid, None)
        if purge_files and os.path.isdir(bot.game_dir):
            try:
                shutil.rmtree(bot.game_dir, ignore_errors=True)
            except Exception:
                pass
        self._save_bots_json()
        self._save_pairs_json()

    # ==================== FARM PAIR MANAGEMENT (1 LEADER + 1 WORKER) ====================

    def _pick_default_schematic(self, requested: str = "") -> str:
        if requested and requested.strip():
            return os.path.basename(requested.strip())
        sdir = get_shared_dir("schematics")
        for fn in sorted(os.listdir(sdir)):
            if "mcds_64_module_farm" in fn.lower() and fn.lower().endswith(".litematic"):
                return fn
        for fn in sorted(os.listdir(sdir)):
            if fn.lower().endswith((".litematic", ".schem", ".schematic")):
                return fn
        return "McDs_64_Module_Farm_CLEAN_42552_NoDecor.litematic"

    def list_pairs(self) -> list[dict[str, Any]]:
        out = []
        for p in sorted(self.pairs.values(), key=lambda x: x.get("created_at", 0)):
            out.append(self.build_pair_summary(p["id"]))
        return out

    def build_pair_summary(self, pair_id: str) -> dict[str, Any]:
        p = self.pairs[pair_id]
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        l_sum = l_bot.public_summary(self.watchdog) if l_bot else None
        w_sum = w_bot.public_summary(self.watchdog) if w_bot else None

        # Aggregate watchdog & progress cleanly from Leader (authoritative) + Worker
        l_wd = (l_sum or {}).get("watchdog") or {"code": "IDLE", "label": "IDLE", "severity": "neutral", "alert": False, "reason": ""}
        w_wd = (w_sum or {}).get("watchdog") or {"code": "IDLE", "label": "IDLE", "severity": "neutral", "alert": False, "reason": ""}
        pair_wd = l_wd if (l_wd.get("alert") or not w_wd.get("alert")) else w_wd

        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        active_sum = w_sum if (solo_mode and solo_bot_key == "worker") else l_sum
        active_st = (active_sum or {}).get("engine_status") or {}
        l_st = (l_sum or {}).get("engine_status") or {}
        w_st = (w_sum or {}).get("engine_status") or {}
        built = int(active_st.get("built") or l_st.get("built") or 0)
        total = int(active_st.get("total") or l_st.get("total") or 0)
        pct = round((built * 100.0 / total), 1) if total > 0 else 0.0
        rel_y = int(active_st.get("relY") or l_st.get("relY") or 0)

        active = bool(
            (active_st.get("group_state") not in (None, "", "IDLE", "COMPLETE", "AREA_TOO_SMALL", "LOW_BALANCE", "ERROR"))
            or active_st.get("enabled")
        )
        l_running = bool((l_sum or {}).get("running"))
        w_running = bool((w_sum or {}).get("running"))
        l_online = bool((l_sum or {}).get("mc_running"))
        w_online = bool((w_sum or {}).get("mc_running"))
        return {
            "id": p["id"],
            "name": p.get("name") or p["id"],
            "leader_id": p.get("leader_id") or "",
            "worker_id": p.get("worker_id") or "",
            "solo_mode": solo_mode,
            "solo_bot": solo_bot_key,
            "multibot_port": int(p.get("multibot_port") or BASE_MULTIBOT_PORT),
            "schematic": p.get("schematic") or self._pick_default_schematic(),
            "settings": dict(DEFAULT_PAIR_SETTINGS, **(p.get("settings") or {})),
            "trusted_players": list(p.get("trusted_players") or []),
            "basics": active_st.get("basics") or l_st.get("basics") or {},
            "has_checkpoint": bool(l_st.get("has_checkpoint") or w_st.get("has_checkpoint")),
            "created_at": p.get("created_at", 0),
            "active": active,
            "bots_running": l_running or w_running,
            "bots_all_running": l_running and w_running,
            "bots_online": l_online or w_online,
            "bots_all_online": l_online and w_online,
            "group_state": str(active_st.get("group_state") or "IDLE"),
            "detail": str(active_st.get("detail") or pair_wd.get("reason") or "Ready"),
            "area_fit": active_st.get("area_fit"),
            "procurement": active_st.get("procurement"),
            "inventory_state_leader": self._read_bot_inventory_state(l_bot, l_st),
            "inventory_state_worker": self._read_bot_inventory_state(w_bot, w_st),
            "progress": {"built": built, "total": total, "pct": pct, "layer": max(1, min(30, rel_y + 1))},
            "watchdog": pair_wd,
            "leader": l_sum,
            "worker": w_sum,
        }

    def _read_bot_inventory_state(self, bot: Optional["BotInstance"], st: dict[str, Any]) -> dict[str, Any]:
        """Returns zero-packet live /order, /shop, chest, homes & player inventory state from status.json or checkpoint v2 on disk."""
        live = st.get("inventory_state")
        if isinstance(live, dict) and live:
            return live
        if bot is None:
            return {}
        cp_path = os.path.join(bot.game_dir, "config", "corz-autobuilder", "farm_checkpoint.json")
        if not os.path.isfile(cp_path):
            return {}
        try:
            cp = json.load(open(cp_path, "r", encoding="utf-8"))
        except Exception:
            return {}
        homes = cp.get("homes") or {}
        cm = cp.get("chest_memory") or {}
        sm = cp.get("shop_memory") or {}
        om = cp.get("order_memory") or {}
        strip_ns = lambda k: k.split(":", 1)[1] if ":" in str(k) else str(k)
        return {
            "offline_fallback": True,
            "role": cp.get("role", ""),
            "expect_worker": cp.get("expect_worker", True),
            "leader_prep_complete": cp.get("leader_prep_complete", False),
            "worker_orders_created": cp.get("worker_orders_created", False),
            "worker_stash_synced": cp.get("worker_stash_synced", False),
            "order_filter_most_per_item": bool(om.get("filter_most_per_item_set")),
            "home1_set": bool(homes.get("home1_set")),
            "home1_pos": f"{homes['home1_x']},{homes['home1_y']},{homes['home1_z']}" if "home1_x" in homes else "",
            "home2_set": bool(homes.get("home2_set")),
            "home2_pos": f"{homes['home2_x']},{homes['home2_y']},{homes['home2_z']}" if "home2_x" in homes else "",
            "home_limit_hit": bool(homes.get("home_limit_hit")),
            "player_inv": {},
            "chest_count": len(cm.get("chests") or []),
            "chest_full_scan": bool(cm.get("full_scan_complete")),
            "chest_scanned_ms": cm.get("scanned_at_ms", 0),
            "chest_items": {strip_ns(k): v for k, v in (cm.get("total_items") or {}).items()},
            "orders_active": {strip_ns(k): v for k, v in (om.get("active_items") or {}).items()},
            "shop_configured": [strip_ns(k) for k in (sm.get("configured_items") or {}).keys()],
            "shop_absent": [strip_ns(k) for k in (sm.get("confirmed_absent_items") or [])],
            "missing_shop": [],
            "missing_order": [],
        }

    async def create_pair(self, data: dict[str, Any]) -> dict[str, Any]:
        name = str(data.get("name") or "").strip() or f"Farm Group {len(self.pairs) + 1}"
        base_id = _sanitize_id(data.get("id") or name)
        pid = base_id
        n = 2
        while pid in self.pairs:
            pid = f"{base_id}-{n}"
            n += 1

        port = self._next_free_multibot_port()
        leader_id = str(data.get("leader_id") or "").strip()
        worker_id = str(data.get("worker_id") or "").strip()

        # Optional 1-step inline creation of Leader + Worker accounts
        if not leader_id and isinstance(data.get("leader"), dict):
            l_cfg = dict(data["leader"])
            l_cfg.update(role="leader", pair_id=pid, multibot_port=port, render_mode="headless")
            if data.get("server_host") and not l_cfg.get("server_host"):
                l_cfg["server_host"] = data["server_host"]
            if data.get("server_port") and not l_cfg.get("server_port"):
                l_cfg["server_port"] = data["server_port"]
            l_bot = await self.create_bot(l_cfg)
            leader_id = l_bot.bot_id

        if not worker_id and isinstance(data.get("worker"), dict):
            w_cfg = dict(data["worker"])
            w_cfg.update(role="worker", pair_id=pid, multibot_port=port, render_mode="headless")
            if data.get("server_host") and not w_cfg.get("server_host"):
                w_cfg["server_host"] = data["server_host"]
            if data.get("server_port") and not w_cfg.get("server_port"):
                w_cfg["server_port"] = data["server_port"]
            w_bot = await self.create_bot(w_cfg)
            worker_id = w_bot.bot_id

        if not leader_id or leader_id not in self.bots:
            raise ValueError("Valid Leader bot is required for a Farm Group.")
        if not worker_id or worker_id not in self.bots:
            raise ValueError("Valid Worker bot is required for a Farm Group.")
        if leader_id == worker_id:
            raise ValueError("Leader and Worker must be two distinct bots.")

        # Pin both bots to the pair's unique MultiBot TCP port!
        self.update_bot(leader_id, {"role": "leader", "pair_id": pid, "multibot_port": port})
        self.update_bot(worker_id, {"role": "worker", "pair_id": pid, "multibot_port": port})

        settings = dict(DEFAULT_PAIR_SETTINGS)
        if isinstance(data.get("settings"), dict):
            for k, v in data["settings"].items():
                if k in DEFAULT_PAIR_SETTINGS:
                    settings[k] = v

        self.pairs[pid] = {
            "id": pid,
            "name": name,
            "leader_id": leader_id,
            "worker_id": worker_id,
            "multibot_port": port,
            "schematic": self._pick_default_schematic(str(data.get("schematic") or "")),
            "settings": settings,
            "trusted_players": self._sanitize_trusted_players(data.get("trusted_players")),
            "created_at": int(time.time()),
        }
        self._save_pairs_json()
        return self.build_pair_summary(pid)

    @staticmethod
    def _sanitize_trusted_players(raw: Any) -> list[str]:
        if isinstance(raw, str):
            raw = re.split(r"[,;\s]+", raw)
        if not isinstance(raw, (list, tuple, set)):
            return []
        out: list[str] = []
        seen: set[str] = set()
        for item in raw:
            s = str(item or "").strip()
            if re.fullmatch(r"[A-Za-z0-9_]{3,16}", s) and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
        return out[:32]

    def _pair_effective_trusted(self, p: dict[str, Any]) -> list[str]:
        base = list(p.get("trusted_players") or [])
        seen = {x.lower() for x in base}
        for bid in (p.get("leader_id"), p.get("worker_id")):
            b = self.bots.get(bid or "")
            if b and b.username and b.username.lower() not in seen:
                seen.add(b.username.lower())
                base.append(b.username)
        return base

    def update_pair_trusted_players(self, pair_id: str, players: Any) -> dict[str, Any]:
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        clean = self._sanitize_trusted_players(players)
        p["trusted_players"] = clean
        self._save_pairs_json()
        eff = self._pair_effective_trusted(p)
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        if l_bot:
            l_bot.write_panel_cmd({"action": "set_trusted_players", "players": eff, "partner": w_bot.username if w_bot else ""})
        if w_bot:
            w_bot.write_panel_cmd({"action": "set_trusted_players", "players": eff, "partner": l_bot.username if l_bot else ""})
        return self.build_pair_summary(pair_id)

    def update_pair(self, pair_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        if data.get("name"):
            p["name"] = str(data["name"]).strip()[:48]
        if data.get("schematic"):
            p["schematic"] = self._pick_default_schematic(str(data["schematic"]))
        if isinstance(data.get("settings"), dict):
            cur = dict(DEFAULT_PAIR_SETTINGS, **(p.get("settings") or {}))
            for k, v in data["settings"].items():
                if k in DEFAULT_PAIR_SETTINGS:
                    cur[k] = v
            p["settings"] = cur
            # Push settings live via panel_cmd.json to both bots!
            for bid in (p.get("leader_id"), p.get("worker_id")):
                if bid and bid in self.bots:
                    self.bots[bid].write_panel_cmd({"action": "apply_settings", "settings": cur})
        if "trusted_players" in data:
            p["trusted_players"] = self._sanitize_trusted_players(data.get("trusted_players"))
            eff = self._pair_effective_trusted(p)
            l_bot = self.bots.get(p.get("leader_id") or "")
            w_bot = self.bots.get(p.get("worker_id") or "")
            if l_bot:
                l_bot.write_panel_cmd({"action": "set_trusted_players", "players": eff, "partner": w_bot.username if w_bot else ""})
            if w_bot:
                w_bot.write_panel_cmd({"action": "set_trusted_players", "players": eff, "partner": l_bot.username if l_bot else ""})
        self._save_pairs_json()
        return self.build_pair_summary(pair_id)

    async def delete_pair(self, pair_id: str, delete_bots: bool = False) -> dict[str, Any]:
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs.pop(pair_id)
        for bid in (p.get("leader_id"), p.get("worker_id")):
            if bid and bid in self.bots:
                try:
                    self.bots[bid].write_panel_cmd({"action": "stop"})
                except Exception:
                    pass
                if delete_bots:
                    await self.delete_bot(bid)
                else:
                    self.bots[bid].cfg["pair_id"] = ""
        self._save_bots_json()
        self._save_pairs_json()
        return {"ok": True, "deleted": pair_id}

    async def launch_pair(self, pair_id: str) -> dict[str, Any]:
        """Launches both Leader & Worker Minecraft processes IDLE (no auto-farm!) so operator can TP/position them first."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        if solo_mode:
            target = w_bot if solo_bot_key == "worker" else l_bot
            if not target:
                raise ValueError(f"Selected Solo bot ({solo_bot_key}) is missing.")
            if target.suspended:
                raise ValueError(f"Instance '{target.username}' is suspended by Admin — resume it first.")
            target.clear_panel_cmd()
            if not target.running:
                await target.start()
            return {"ok": True, "action": "launch", "solo_mode": True, "solo_bot": solo_bot_key, "pair": self.build_pair_summary(pair_id)}
        if not l_bot or not w_bot:
            raise ValueError("Farm Group must have both Leader and Worker bots assigned.")
        if l_bot.suspended:
            raise ValueError(f"Leader instance '{l_bot.username}' is suspended by Admin — resume it first.")
        if w_bot.suspended:
            raise ValueError(f"Worker instance '{w_bot.username}' is suspended by Admin — resume it first.")

        # Clear any stale panel_cmd.json so neither bot starts farming until operator clicks Start Farm!
        l_bot.clear_panel_cmd()
        w_bot.clear_panel_cmd()
        if not l_bot.running:
            await l_bot.start()
        if not w_bot.running:
            await w_bot.start()
        return {"ok": True, "action": "launch", "pair": self.build_pair_summary(pair_id)}

    async def start_pair(self, pair_id: str) -> dict[str, Any]:
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        port = int(p.get("multibot_port") or BASE_MULTIBOT_PORT)
        settings = dict(DEFAULT_PAIR_SETTINGS, **(p.get("settings") or {}))
        settings["multi_bot_port"] = port
        eff_trusted = self._pair_effective_trusted(p)

        if solo_mode:
            target = w_bot if solo_bot_key == "worker" else l_bot
            if not target:
                raise ValueError(f"Selected Solo bot ({solo_bot_key}) is missing.")
            if target.suspended:
                raise ValueError(f"Instance '{target.username}' is suspended by Admin — resume it first.")
            if not target.running:
                await target.start()
            target.write_panel_cmd({"action": "set_solo_mode", "enabled": True, "role": "leader"})
            target.write_panel_cmd({
                "action": "start_farm_leader",
                "schematic": p.get("schematic") or self._pick_default_schematic(),
                "skip_procurement": bool(settings.get("skip_procurement", False)),
                "fast_shop": bool(settings.get("fast_shop", False)),
                "expect_worker": False,
                "order_max_price": int(settings.get("order_max_price", 50000)),
                "order_outbid": int(settings.get("order_outbid", 1)),
                "max_shop_confirm_price": int(settings.get("max_shop_confirm_price", 5000000)),
                "port": port,
                "trusted_players": eff_trusted,
                "partner": "",
                "settings": settings,
            })
            return {"ok": True, "action": "start", "solo_mode": True, "solo_bot": solo_bot_key, "pair": self.build_pair_summary(pair_id)}

        if not l_bot or not w_bot:
            raise ValueError("Farm Group must have both Leader and Worker bots assigned.")
        if l_bot.suspended:
            raise ValueError(f"Leader instance '{l_bot.username}' is suspended by Admin — resume it first.")
        if w_bot.suspended:
            raise ValueError(f"Worker instance '{w_bot.username}' is suspended by Admin — resume it first.")

        # Ensure both bots are launched if not already running
        if not l_bot.running:
            await l_bot.start()
        if not w_bot.running:
            await w_bot.start()

        # Write zero-chat-leak atomic FIFO panel_cmd directly to both JVMs!
        l_bot.write_panel_cmd({
            "action": "start_farm_leader",
            "schematic": p.get("schematic") or self._pick_default_schematic(),
            "skip_procurement": bool(settings.get("skip_procurement", False)),
            "fast_shop": bool(settings.get("fast_shop", False)),
            "expect_worker": True,
            "order_max_price": int(settings.get("order_max_price", 50000)),
            "order_outbid": int(settings.get("order_outbid", 1)),
            "max_shop_confirm_price": int(settings.get("max_shop_confirm_price", 5000000)),
            "port": port,
            "trusted_players": eff_trusted,
            "partner": w_bot.username,
            "settings": settings,
        })
        w_bot.write_panel_cmd({
            "action": "start_farm_worker",
            "host": "127.0.0.1",
            "slot": 2,
            "port": port,
            "skip_procurement": bool(settings.get("skip_procurement", False)),
            "order_max_price": int(settings.get("order_max_price", 50000)),
            "order_outbid": int(settings.get("order_outbid", 1)),
            "max_shop_confirm_price": int(settings.get("max_shop_confirm_price", 5000000)),
            "trusted_players": eff_trusted,
            "partner": l_bot.username,
            "settings": settings,
        })
        return {"ok": True, "action": "start", "pair": self.build_pair_summary(pair_id)}

    async def do_basics_pair(self, pair_id: str) -> dict[str, Any]:
        """Runs /settings Basics (Mob Spawns OFF, Phantom OFF, Night Vision ON, Teleport Confirm Menus OFF) on both bots (or Solo bot only)."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        eff_trusted = self._pair_effective_trusted(p)
        if solo_mode:
            target = w_bot if solo_bot_key == "worker" else l_bot
            if not target:
                raise ValueError(f"Selected Solo bot ({solo_bot_key}) is missing.")
            if target.suspended:
                raise ValueError(f"Instance '{target.username}' is suspended by Admin.")
            if not target.running:
                await target.start()
            target.write_panel_cmd({"action": "do_basics", "trusted_players": eff_trusted, "partner": ""})
            return {"ok": True, "action": "basics", "solo_mode": True, "solo_bot": solo_bot_key, "pair": self.build_pair_summary(pair_id)}
        if not l_bot or not w_bot:
            raise ValueError("Farm Group must have both Leader and Worker bots assigned.")
        if l_bot.suspended or w_bot.suspended:
            raise ValueError("One or both instances in this Farm Group are suspended by Admin.")
        if not l_bot.running:
            await l_bot.start()
        if not w_bot.running:
            await w_bot.start()
        l_bot.write_panel_cmd({"action": "do_basics", "trusted_players": eff_trusted, "partner": w_bot.username})
        w_bot.write_panel_cmd({"action": "do_basics", "trusted_players": eff_trusted, "partner": l_bot.username})
        return {"ok": True, "action": "basics", "pair": self.build_pair_summary(pair_id)}

    async def resume_pair(self, pair_id: str) -> dict[str, Any]:
        """Resumes both bots (or the surviving Solo bot when solo_mode=True) from saved farm_checkpoint.json v2."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        eff_trusted = self._pair_effective_trusted(p)
        if solo_mode:
            target = w_bot if solo_bot_key == "worker" else l_bot
            if not target:
                raise ValueError(f"Selected Solo bot ({solo_bot_key}) is missing.")
            if target.suspended:
                raise ValueError(f"Instance '{target.username}' is suspended by Admin.")
            if not target.running:
                await target.start()
            target.write_panel_cmd({
                "action": "resume_farm",
                "expect_worker": False,
                "force_role": "leader",
                "trusted_players": eff_trusted,
                "partner": "",
            })
            return {"ok": True, "action": "resume", "solo_mode": True, "solo_bot": solo_bot_key, "pair": self.build_pair_summary(pair_id)}
        if not l_bot or not w_bot:
            raise ValueError("Farm Group must have both Leader and Worker bots assigned.")
        if l_bot.suspended or w_bot.suspended:
            raise ValueError("One or both instances in this Farm Group are suspended by Admin.")
        if not l_bot.running:
            await l_bot.start()
        if not w_bot.running:
            await w_bot.start()
        l_bot.write_panel_cmd({"action": "resume_farm", "expect_worker": True, "force_role": "leader", "trusted_players": eff_trusted, "partner": w_bot.username})
        w_bot.write_panel_cmd({"action": "resume_farm", "expect_worker": True, "force_role": "worker", "trusted_players": eff_trusted, "partner": l_bot.username})
        return {"ok": True, "action": "resume", "pair": self.build_pair_summary(pair_id)}

    async def set_pair_solo_mode(self, pair_id: str, enabled: bool, bot_key: str = "leader") -> dict[str, Any]:
        """Toggles Single-Bot (Solo) Mode ON/OFF so either Leader OR Worker can continue alone when a partner SSID expires."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        key = "worker" if str(bot_key or "leader").lower() == "worker" else "leader"
        p["solo_mode"] = bool(enabled)
        p["solo_bot"] = key
        self._save_pairs_json()
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        if enabled:
            target = w_bot if key == "worker" else l_bot
            if target and target.running:
                target.write_panel_cmd({"action": "set_solo_mode", "enabled": True, "role": "leader"})
        else:
            if l_bot and l_bot.running:
                l_bot.write_panel_cmd({"action": "set_solo_mode", "enabled": False, "role": "leader"})
            if w_bot and w_bot.running:
                w_bot.write_panel_cmd({"action": "set_solo_mode", "enabled": False, "role": "worker"})
        return {"ok": True, "solo_mode": bool(enabled), "solo_bot": key, "pair": self.build_pair_summary(pair_id)}

    async def reset_pair_worker(self, pair_id: str, hard_wipe: bool = False) -> dict[str, Any]:
        """Switches Worker back from Solo mode to its initial Worker role while KEEPING all saved /order, /shop, /home 1 & chest memory."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        w_bot = self.bots.get(p.get("worker_id") or "")
        if not w_bot:
            raise ValueError("Farm Group has no Worker bot assigned.")
        # Exit Solo Worker mode back to 2-Bot Pair cleanly
        if p.get("solo_mode") and str(p.get("solo_bot") or "").lower() == "worker":
            p["solo_mode"] = False
            p["solo_bot"] = "leader"
            self._save_pairs_json()
        if hard_wipe:
            cp_path = os.path.join(w_bot.game_dir, "config", "corz-autobuilder", "farm_checkpoint.json")
            try:
                if os.path.isfile(cp_path):
                    os.remove(cp_path)
            except OSError:
                pass
        if w_bot.running:
            w_bot.write_panel_cmd({"action": "reset_worker", "role": "worker", "hard_wipe": bool(hard_wipe)})
        return {"ok": True, "action": "reset_worker", "hard_wipe": bool(hard_wipe), "pair": self.build_pair_summary(pair_id)}

    async def find_stash_pair(self, pair_id: str) -> dict[str, Any]:
        """Forces active Leader (or promoted Solo Worker) to find existing stash chest ring (+/-128b), set /home 1, and audit chest contents WITHOUT buying or placing."""
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        solo_mode = bool(p.get("solo_mode", False))
        solo_bot_key = "worker" if str(p.get("solo_bot") or "leader").lower() == "worker" else "leader"
        l_bot = self.bots.get(p.get("leader_id") or "")
        w_bot = self.bots.get(p.get("worker_id") or "")
        target = (w_bot if solo_bot_key == "worker" else l_bot) if solo_mode else l_bot
        if not target:
            raise ValueError("Farm Group must have an active Leader/Solo bot assigned.")
        if target.suspended:
            raise ValueError(f"Instance '{target.username}' is suspended by Admin.")
        if not target.running:
            await target.start()
        eff_trusted = self._pair_effective_trusted(p)
        target.write_panel_cmd({
            "action": "find_scan_stash",
            "trusted_players": eff_trusted,
            "partner": "" if solo_mode else (w_bot.username if w_bot else ""),
        })
        return {"ok": True, "action": "find_scan_stash", "pair": self.build_pair_summary(pair_id)}

    async def stop_pair(self, pair_id: str, stop_processes: bool = False) -> dict[str, Any]:
        if pair_id not in self.pairs:
            raise KeyError(f"Farm Group not found: {pair_id}")
        p = self.pairs[pair_id]
        for bid in (p.get("leader_id"), p.get("worker_id")):
            if bid and bid in self.bots:
                try:
                    self.bots[bid].write_panel_cmd({"action": "stop"})
                except Exception:
                    pass
                if stop_processes:
                    await self.bots[bid].stop()
        return {"ok": True, "action": "stop", "stop_processes": stop_processes, "pair": self.build_pair_summary(pair_id)}

    async def refresh_bot_token(self, bot_id: str, *, force: bool = True, restart_if_invalid: bool = True) -> dict[str, Any]:
        bot = self.get_bot(bot_id)
        was_invalid = (bot.session_status or {}).get("state") == "invalid"
        res = await bot.ensure_fresh_token(force=force)
        if res.get("refreshed"):
            self._save_bots_json()
            if restart_if_invalid and was_invalid and bot.running:
                await bot.restart_mc()
        return {**res, "bot": bot.public_summary(self.watchdog)}

    async def auto_refresh_expiring_tokens(self) -> int:
        """Silently refreshes any bot with a 90-day refresh token whose 24h SSID is within 2h of expiry."""
        refreshed = 0
        for bid, bot in list(self.bots.items()):
            if not ms_auth.needs_auto_refresh(bot.cfg, bot.session_status):
                continue
            was_invalid = (bot.session_status or {}).get("state") == "invalid"
            res = await bot.ensure_fresh_token(force=True)
            if res.get("refreshed"):
                refreshed += 1
                self._save_bots_json()
                print(f"[bot-manager] Auto-refreshed 90-day token for {bot.username} ({bid})", flush=True)
                if was_invalid and bot.running:
                    await bot.restart_mc()
        return refreshed

    async def stop_all(self) -> None:
        for b in list(self.bots.values()):
            await b.stop()

    def sync_schematics_to_all_bots(self) -> int:
        """Mirrors shared/schematics to any non-symlink bot schematic dirs (Windows fallback)."""
        src_dir = get_shared_dir("schematics")
        valid_exts = (".litematic", ".schem", ".schematic", ".nbt")
        active = {
            fn for fn in os.listdir(src_dir)
            if fn.lower().endswith(valid_exts) and os.path.isfile(os.path.join(src_dir, fn))
        }
        synced = 0
        for b in self.bots.values():
            for dst_dir in (
                os.path.join(b.game_dir, "schematics"),
                os.path.join(b.game_dir, "corzclient", "schematics"),
            ):
                if os.path.islink(dst_dir):
                    continue
                os.makedirs(dst_dir, exist_ok=True)
                for fn in list(os.listdir(dst_dir)):
                    if fn.lower().endswith(valid_exts) and fn not in active:
                        try:
                            os.remove(os.path.join(dst_dir, fn))
                        except OSError:
                            pass
                for fn in active:
                    s = os.path.join(src_dir, fn)
                    d = os.path.join(dst_dir, fn)
                    if (not os.path.isfile(d)) or os.path.getsize(s) != os.path.getsize(d):
                        try:
                            shutil.copy2(s, d)
                        except OSError:
                            pass
            synced += 1
        return synced

    def sync_mods_to_all_bots(self) -> int:
        """Mirrors global shared/mods to any non-symlink bot mods/ dirs (Windows fallback)."""
        src_dir = get_shared_dir("mods")
        active_jars = {
            fn for fn in os.listdir(src_dir)
            if fn.lower().endswith(".jar") and os.path.isfile(os.path.join(src_dir, fn))
        }
        synced = 0
        for b in self.bots.values():
            dst_dir = os.path.join(b.game_dir, "mods")
            if os.path.islink(dst_dir):
                synced += 1
                continue
            os.makedirs(dst_dir, exist_ok=True)
            for fn in list(os.listdir(dst_dir)):
                if fn.lower().endswith(".jar") and fn not in active_jars:
                    try:
                        os.remove(os.path.join(dst_dir, fn))
                    except OSError:
                        pass
            for fn in active_jars:
                s = os.path.join(src_dir, fn)
                d = os.path.join(dst_dir, fn)
                if (not os.path.isfile(d)) or os.path.getsize(s) != os.path.getsize(d):
                    try:
                        shutil.copy2(s, d)
                    except OSError:
                        pass
            synced += 1
        return synced
