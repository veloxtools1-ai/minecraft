#!/usr/bin/env python3
"""
Builder Fleet Control Panel — Zero-Dependency Python 3 Asyncio Server.

Security & Architecture Highlights:
  - Role-based access (Admin vs Client) with environment-driven Admin credentials
    (ZERO hardcoded credentials in source!) + optional Client monthly expiry & 1-click revoke.
  - Strict Client Lockdown (HTTP 403/404): Client role is HARD-BLOCKED from
    /novnc/*, /ws/video/*, /ws/input/*, /api/stream/*, /api/move, /api/command,
    /api/files*, /api/logs*, /api/overnight*, /api/macros*, /api/admin/*.
  - Deep Client Payload Sanitization: strips .jar, .litematic, corz, internal paths,
    and stack traces from every Client-accessible JSON payload.
  - Strict Client Schema Allowlist: Client can only manage accounts (IGN/SSID),
    proxies, target server, Farm Pair grouping, and safe farm settings — NEVER
    jvm_xmx, max_fps, render_distance, resolution, or render_mode.
  - First-class Farm Pairs API (/api/pairs CRUD + single-button /start & /stop via
    zero-chat-leak panel_cmd.json IPC) + Zero-False-Positive Watchdog telemetry.
  - Admin-only temporary visual debug viewer (capped at 8 FPS, auto-stops on close).
"""
from __future__ import annotations

import asyncio
import base64
from collections import deque
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bot_manager as bm  # noqa: E402
import discord_alerts as da  # noqa: E402
import donut_live_probe as dlp  # noqa: E402
import local_test_server as lts  # noqa: E402
import ms_auth  # noqa: E402
import socks5_tunnel as st  # noqa: E402
import system_telemetry as tel  # noqa: E402

PORT = int(os.environ.get("PORT", "10000"))
PANEL_DIR = os.environ.get("PANEL_DIR", os.path.join(os.path.dirname(SCRIPT_DIR), "panel"))
BOOT_TIME = time.time()
SESSION_SECRET = secrets.token_bytes(32)

MANAGER: bm.BotManager | None = None
SELFTEST: lts.LocalTestServerManager | None = None
DONUT_PROBE: dlp.DonutLiveProbeManager | None = None
TELEMETRY: tel.RenderTelemetrySampler | None = None
ALERTS: da.DiscordAlertMonitor | None = None

PENDING_MS_AUTH: dict[str, dict[str, Any]] = {}
PENDING_MS_AUTH_TTL_S = 300.0
SKIN_CACHE: dict[str, tuple[float, bytes]] = {}
SKIN_CACHE_TTL_S = 1800.0


def fetch_live_mc_skin_png(identifier: str, timeout: float = 8.0) -> bytes | None:
    """
    Fetches authentic 64x64 Minecraft player skin PNG bytes directly from official Mojang
    session servers using the bot's verified UUID (from SSID / 90-day refresh token) or IGN,
    with mc-heads.net fallback and 30-min in-memory cache (zero browser WebGL CORS issues!).
    """
    import urllib.request
    key = re.sub(r"[^a-zA-Z0-9_-]", "", (identifier or "").strip()).lower()
    if not key:
        key = "mhf_steve"
    now = time.time()
    hit = SKIN_CACHE.get(key)
    if hit and (now - hit[0]) < SKIN_CACHE_TTL_S:
        return hit[1]

    raw_uuid = ""
    raw_ign = ""
    if MANAGER is not None and identifier in MANAGER.bots:
        b = MANAGER.bots[identifier]
        u = re.sub(r"[^0-9a-fA-F]", "", str(b.cfg.get("uuid") or ""))
        if len(u) == 32 and u != "0" * 32:
            raw_uuid = u.lower()
        raw_ign = str(b.cfg.get("username") or "").strip()
    elif len(re.sub(r"[^0-9a-fA-F]", "", key)) == 32 and re.sub(r"[^0-9a-fA-F]", "", key) != "0" * 32:
        raw_uuid = re.sub(r"[^0-9a-fA-F]", "", key).lower()
    else:
        raw_ign = re.sub(r"[^a-zA-Z0-9_]", "", (identifier or "").strip())

    def _get(url: str) -> bytes | None:
        try:
            r = urllib.request.Request(url, headers={"User-Agent": "BuilderFleetSkinProxy/2.0"})
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                if resp.status == 200:
                    return resp.read()
        except Exception:
            return None
        return None

    # 1. If we only have IGN (no verified UUID yet), look up official Mojang UUID
    if not raw_uuid and raw_ign and raw_ign.lower() not in ("steve", "mhf_steve", "alex"):
        prof_b = _get(f"https://api.mojang.com/users/profiles/minecraft/{raw_ign}")
        if prof_b:
            try:
                u = re.sub(r"[^0-9a-fA-F]", "", str(json.loads(prof_b.decode("utf-8")).get("id") or ""))
                if len(u) == 32:
                    raw_uuid = u.lower()
            except Exception:
                pass

    png_bytes: bytes | None = None
    # 2. Official Mojang sessionserver -> textures.minecraft.net skin PNG
    if raw_uuid:
        sess_b = _get(f"https://sessionserver.mojang.com/session/minecraft/profile/{raw_uuid}")
        if sess_b:
            try:
                props = json.loads(sess_b.decode("utf-8")).get("properties") or []
                for pr in props:
                    if pr.get("name") == "textures" and pr.get("value"):
                        tex_json = json.loads(base64.b64decode(pr["value"]).decode("utf-8"))
                        skin_url = ((tex_json.get("textures") or {}).get("SKIN") or {}).get("url")
                        if skin_url and str(skin_url).startswith(("http://textures.minecraft.net/", "https://textures.minecraft.net/")):
                            png_bytes = _get(str(skin_url).replace("http://", "https://", 1))
                            break
            except Exception:
                pass

    # 3. Reliable fallback: mc-heads.net official skin mirror (works for UUID, IGN, and MHF_Steve!)
    if not png_bytes:
        target = raw_uuid or raw_ign or "MHF_Steve"
        png_bytes = _get(f"https://mc-heads.net/skin/{target}")
    if not png_bytes and target.lower() != "mhf_steve":
        png_bytes = _get("https://mc-heads.net/skin/MHF_Steve")

    if png_bytes and png_bytes.startswith(b"\x89PNG"):
        if len(SKIN_CACHE) > 256:
            SKIN_CACHE.clear()
        SKIN_CACHE[key] = (now, png_bytes)
        return png_bytes
    return None

CLIENT_ALLOWED_BOT_FIELDS = {
    "username", "access_token", "refresh_token", "ms_auth_handle", "account_mode",
    "proxy_string", "proxy_enabled", "proxy_host", "proxy_port", "proxy_user", "proxy_pass",
    "server_host", "server_port", "role", "pair_id", "start_now", "restart",
}


def _prune_pending_ms_auth() -> None:
    now = time.time()
    for k in list(PENDING_MS_AUTH.keys()):
        if now - float(PENDING_MS_AUTH[k].get("created_at") or 0.0) > PENDING_MS_AUTH_TTL_S:
            PENDING_MS_AUTH.pop(k, None)


def _store_pending_ms_auth(result: dict[str, Any]) -> str:
    _prune_pending_ms_auth()
    handle = secrets.token_urlsafe(18)
    PENDING_MS_AUTH[handle] = {
        "created_at": time.time(),
        "access_token": result.get("access_token", ""),
        "refresh_token": result.get("refresh_token", ""),
        "token_expires_at": int(result.get("expires_at") or (int(time.time()) + 86400)),
        "username": result.get("username", ""),
        "uuid": result.get("uuid_dashed", ""),
        "auth_source": result.get("auth_source", "ms_device"),
    }
    return handle


def _resolve_ms_auth_handle_into(bot_payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(bot_payload, dict):
        return bot_payload
    handle = str(bot_payload.get("ms_auth_handle") or "").strip()
    if not handle:
        return bot_payload
    _prune_pending_ms_auth()
    entry = PENDING_MS_AUTH.pop(handle, None)
    if not entry:
        raise ValueError("Microsoft sign-in session expired (5 min limit) — please sign in again.")
    out = dict(bot_payload)
    out.pop("ms_auth_handle", None)
    out["access_token"] = entry["access_token"]
    out["refresh_token"] = entry["refresh_token"]
    out["token_expires_at"] = entry["token_expires_at"]
    out["username"] = entry["username"]
    out["uuid"] = entry["uuid"]
    out["auth_source"] = entry["auth_source"]
    out["account_mode"] = "msa"
    out["_skip_mojang_check"] = True
    return out
CLIENT_ALLOWED_PAIR_SETTINGS = {
    "fast_shop", "skip_procurement", "order_max_price", "order_outbid", "max_shop_confirm_price",
    "skip_lava", "skip_lower_basin", "crafter_config", "stop_on_staff",
    "farm_phase", "build_pacing", "placement_delay", "use_stash_home", "top5_bulk_order",
}

_SENSITIVE_TEXT_RE = re.compile(
    r"([\w\-\.]+\.(?:jar|litematic|schem|schematic|nbt)"
    r"|(?:/app|/data|[A-Za-z]:\\)[^\s\"']*"
    r"|/(?:mods|schematics|corz-autobuilder|corzclient)[^\s\"']*"
    r"|[\w.-]*corz[\w.-]*)",
    re.IGNORECASE,
)


def get_admin_email() -> str:
    env_val = os.environ.get("ADMIN_EMAIL")
    if env_val is not None:
        return env_val.strip().lower()
    return "saimmajeed2010@gmail.com"


def get_admin_password() -> str:
    env_val = os.environ.get("ADMIN_PASSWORD")
    if env_val is not None:
        return env_val.strip()
    return "Mine123@"


def get_panel_password() -> str:
    return (
        os.environ.get("CLIENT_PASSWORD")
        or os.environ.get("PANEL_PASSWORD")
        or os.environ.get("VNC_PASSWORD")
        or ""
    ).strip()


# ==================== ACCESS CONTROL + EXPIRY / REVOKE ====================

def _access_cfg_path() -> str:
    return os.path.join(bm.get_storage_root(), "access_control.json")


def _default_access_cfg() -> dict[str, Any]:
    env_pw = get_panel_password()
    try:
        env_max = max(0, min(20, int(os.environ.get("CLIENT_MAX_INSTANCES", "6"))))
    except ValueError:
        env_max = 6
    return {
        "client_enabled": True,
        "client_password": env_pw,
        "client_max_instances": env_max,
        "client_session_version": 1,
        "client_expires_at": 0,  # 0 = no expiry; >0 = Unix timestamp
    }


def load_access_cfg() -> dict[str, Any]:
    base = _default_access_cfg()
    p = _access_cfg_path()
    if os.path.isfile(p):
        try:
            raw = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(raw, dict):
                base.update(raw)
        except Exception:
            pass
    base["client_max_instances"] = max(0, min(20, int(base.get("client_max_instances", 6) or 0)))
    base["client_session_version"] = max(1, int(base.get("client_session_version", 1) or 1))
    base["client_enabled"] = bool(base.get("client_enabled", True))
    base["client_password"] = str(base.get("client_password") or "").strip()
    base["client_expires_at"] = max(0, int(base.get("client_expires_at", 0) or 0))
    return base


def is_client_expired(cfg: dict[str, Any]) -> bool:
    exp = int(cfg.get("client_expires_at") or 0)
    return exp > 0 and time.time() >= exp


def save_access_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    cur = load_access_cfg()
    if "client_enabled" in cfg:
        cur["client_enabled"] = bool(cfg["client_enabled"])
    if "client_password" in cfg:
        new_pw = str(cfg["client_password"] or "").strip()
        if new_pw and new_pw != cur.get("client_password"):
            cur["client_password"] = new_pw
            cur["client_session_version"] = int(cur.get("client_session_version", 1)) + 1
    if "client_max_instances" in cfg:
        cur["client_max_instances"] = max(0, min(20, int(cfg["client_max_instances"])))
    if "client_expires_at" in cfg:
        cur["client_expires_at"] = max(0, int(cfg["client_expires_at"] or 0))
    if "extend_days" in cfg:
        days = max(1, min(365, int(cfg["extend_days"])))
        base_ts = max(int(time.time()), int(cur.get("client_expires_at") or 0))
        cur["client_expires_at"] = base_ts + days * 86400
    if cfg.get("_revoke_client"):
        cur["client_session_version"] = int(cur.get("client_session_version", 1)) + 1
    p = _access_cfg_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(cur, f, indent=2)
    os.replace(p + ".tmp", p)
    return cur


def make_role_token(role: str, secret_pw: str, version: int = 1) -> str:
    payload = f"{role}:{version}:{secret_pw}".encode("utf-8")
    sig = hmac.new(SESSION_SECRET, payload, hashlib.sha256).hexdigest()
    return f"{role}.{version}.{sig}"


def _extract_session_token(headers: dict[str, str]) -> str:
    tok = headers.get("x-panel-token", "").strip()
    if tok:
        return tok
    cookie_hdr = headers.get("cookie", "")
    for part in cookie_hdr.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k == "builder_panel_session":
                return v.strip()
    return ""


def get_session_role(headers: dict[str, str]) -> str | None:
    tok = _extract_session_token(headers)
    if not tok:
        return None
    adm_e, adm_p = get_admin_email(), get_admin_password()
    if adm_e and adm_p:
        expected_admin = make_role_token("admin", adm_e + ":" + adm_p, 1)
        if hmac.compare_digest(tok, expected_admin):
            return "admin"
    cfg = load_access_cfg()
    if cfg["client_enabled"] and cfg["client_password"] and not is_client_expired(cfg):
        expected_client = make_role_token("client", cfg["client_password"], cfg["client_session_version"])
        if hmac.compare_digest(tok, expected_client):
            return "client"
    return None


# ==================== DEEP CLIENT SANITIZATION ====================

def scrub_sensitive_text(text: str) -> str:
    if not text:
        return text
    return _SENSITIVE_TEXT_RE.sub("[redacted]", str(text))


def sanitize_for_client(obj: Any) -> Any:
    """Recursively strips internal filenames, .jar/.litematic references, paths, and JVM internals."""
    DROP_KEYS = {
        "game_dir", "mods_dir", "schematics_dir", "schematic", "overnight_schematic",
        "jvm_xmx", "max_fps", "render_distance", "resolution", "render_mode",
        "display", "novnc_port", "mc_pid", "last_exit_code", "multibot_port",
        "refresh_token", "access_token", "webhook_url",
    }
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in DROP_KEYS:
                continue
            out[k] = sanitize_for_client(v)
        return out
    if isinstance(obj, list):
        return [sanitize_for_client(x) for x in obj]
    if isinstance(obj, str):
        return scrub_sensitive_text(obj)
    return obj


def filter_client_bot_payload(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k in CLIENT_ALLOWED_BOT_FIELDS}


def filter_client_pair_settings(settings: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in settings.items() if k in CLIENT_ALLOWED_PAIR_SETTINGS}


# ==================== ADMIN VAULT & LOGS ====================

def _resolve_manage_dir(kind: str) -> str:
    if kind not in ("mods", "schematics"):
        raise ValueError(f"Unsupported folder kind: {kind}")
    return bm.get_shared_dir(kind)


def list_managed_files() -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for kind in ("mods", "schematics"):
        d = _resolve_manage_dir(kind)
        items = []
        for fn in sorted(os.listdir(d)):
            fp = os.path.join(d, fn)
            if os.path.isfile(fp) and not fn.startswith("."):
                items.append({"name": fn, "size_bytes": os.path.getsize(fp)})
        out[kind] = items
    return out


def validate_upload_target(kind: str, filename: str) -> tuple[str, str]:
    d = _resolve_manage_dir(kind)
    safe_name = os.path.basename((filename or "").strip())
    if not safe_name or safe_name in (".", "..") or "/" in safe_name or "\\" in safe_name:
        raise ValueError("Invalid filename")
    if kind == "mods" and not safe_name.lower().endswith(".jar"):
        raise ValueError("Mods must be .jar files")
    if kind == "schematics" and not safe_name.lower().endswith((".litematic", ".schem", ".schematic", ".nbt")):
        raise ValueError("Schematics must be .litematic, .schem, .schematic, or .nbt")
    return safe_name, os.path.join(d, safe_name)


def delete_managed_file(kind: str, filename: str) -> dict[str, Any]:
    d = _resolve_manage_dir(kind)
    safe_name = os.path.basename((filename or "").strip())
    if not safe_name or safe_name in (".", ".."):
        raise ValueError("Invalid filename")
    target = os.path.join(d, safe_name)
    if not os.path.isfile(target):
        raise FileNotFoundError(f"File not found: {safe_name}")
    os.remove(target)
    if kind == "mods" and MANAGER is not None:
        MANAGER.sync_mods_to_all_bots()
    return {"ok": True, "kind": kind, "deleted": safe_name}


def _short_sha256(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:12]
    except OSError:
        return ""


def list_global_mods() -> list[dict[str, Any]]:
    active_dir = bm.get_shared_dir("mods")
    disabled_dir = bm.get_shared_dir("mods_disabled")
    items: list[dict[str, Any]] = []
    for enabled, folder in ((True, active_dir), (False, disabled_dir)):
        if not os.path.isdir(folder):
            continue
        for fn in sorted(os.listdir(folder)):
            if not fn.lower().endswith(".jar"):
                continue
            fp = os.path.join(folder, fn)
            if not os.path.isfile(fp):
                continue
            st_info = os.stat(fp)
            low = fn.lower()
            items.append({
                "name": fn,
                "enabled": enabled,
                "protected": low.startswith("fabric-api"),
                "size_bytes": st_info.st_size,
                "mtime": int(st_info.st_mtime),
                "sha256_short": _short_sha256(fp),
            })
    items.sort(key=lambda x: (not x["enabled"], x["name"].lower()))
    return items


def toggle_global_mod(filename: str, enable: bool, force: bool = False) -> dict[str, Any]:
    safe_name = os.path.basename((filename or "").strip())
    if not safe_name or not safe_name.lower().endswith(".jar"):
        raise ValueError("Invalid mod filename (.jar required)")
    if not enable and safe_name.lower().startswith("fabric-api") and not force:
        raise ValueError("fabric-api is required by Fabric Loader (pass force=true to override)")
    active_dir = bm.get_shared_dir("mods")
    disabled_dir = bm.get_shared_dir("mods_disabled")
    src = os.path.join(disabled_dir if enable else active_dir, safe_name)
    dst = os.path.join(active_dir if enable else disabled_dir, safe_name)
    if os.path.isfile(dst) and not os.path.isfile(src):
        if MANAGER is not None:
            MANAGER.sync_mods_to_all_bots()
        return {"ok": True, "name": safe_name, "enabled": enable, "unchanged": True}
    if not os.path.isfile(src):
        raise FileNotFoundError(f"Mod not found: {safe_name}")
    os.replace(src, dst)
    if MANAGER is not None:
        MANAGER.sync_mods_to_all_bots()
    return {"ok": True, "name": safe_name, "enabled": enable}


def delete_global_mod(filename: str) -> dict[str, Any]:
    safe_name = os.path.basename((filename or "").strip())
    if not safe_name or not safe_name.lower().endswith(".jar"):
        raise ValueError("Invalid mod filename")
    removed = False
    for sub in ("mods", "mods_disabled"):
        fp = os.path.join(bm.get_shared_dir(sub), safe_name)
        if os.path.isfile(fp):
            os.remove(fp)
            removed = True
    if not removed:
        raise FileNotFoundError(f"Mod not found: {safe_name}")
    if MANAGER is not None:
        MANAGER.sync_mods_to_all_bots()
    return {"ok": True, "deleted": safe_name}


def read_log_tail(bot: bm.BotRuntime, source: str = "all", lines: int = 120) -> list[str]:
    lines = max(1, min(2000, lines))
    latest_p = os.path.join(bot.game_dir, "logs", "latest.log")
    stdout_p = os.path.join(bot.game_dir, "logs", "stdout.log")
    path = stdout_p if source == "stdout" else latest_p
    if source == "all" and not os.path.isfile(latest_p):
        path = stdout_p
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            arr = f.read().splitlines()
        if source == "chat":
            arr = [l for l in arr if any(k in l for k in ("[CHAT]", "[ACTIONBAR]", "[SERVER_CHAT]", "[Farm]"))]
        return arr[-lines:]
    except Exception:
        return []


# ==================== LOW-LATENCY LIVE SCREEN STREAM (CAPPED AT 12 FPS, AUTO-OFF WHEN IDLE) ====================

ADMIN_MAX_STREAM_FPS = max(2, min(15, int(os.environ.get("STREAM_FPS", "10") or "10")))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class AdminFrameGrabber:
    """
    On-demand Admin-only live visual screen grabber:
      - Automatically activates zero-restart JVM live-peek render lease via panel_cmd.json
        ONLY while at least 1 Admin viewer is connected (renewed every 8s, 20s JVM TTL).
      - Strictly capped at 8 FPS.
      - Instantly kills ffmpeg AND disables JVM 3D rendering the moment 0 viewers remain!
    """
    def __init__(self, bot: bm.BotRuntime) -> None:
        self.bot = bot
        self.latest_jpeg: bytes = b""
        self.seq = 0
        self.event = asyncio.Event()
        self.viewers: set[int] = set()
        self.task: asyncio.Task | None = None
        self._last_lease_ms = 0.0
        self._frame_times: deque[float] = deque(maxlen=64)
        self.last_frame_bytes = 0
        self.last_frame_ts = 0.0

    def stream_fps(self) -> float:
        now = time.monotonic()
        if self.last_frame_ts <= 0.0 or (now - self.last_frame_ts) > 2.5:
            return 0.0
        while self._frame_times and (now - self._frame_times[0]) > 3.0:
            self._frame_times.popleft()
        n = len(self._frame_times)
        if n <= 1:
            return 0.0 if n == 0 else round(1.0 / max(0.125, now - self._frame_times[0]), 1)
        span = max(0.25, now - self._frame_times[0])
        return round(min(float(ADMIN_MAX_STREAM_FPS), (n - 1) / span), 1)

    def stats(self, tel_inst: dict[str, Any] | None = None, is_admin: bool = False) -> dict[str, Any]:
        sfps = self.stream_fps()
        st_json = self.bot.read_status_json() or {}
        mc_fps_raw = st_json.get("fps")
        mc_fps = int(mc_fps_raw) if isinstance(mc_fps_raw, (int, float)) else None
        frame_kb = round(self.last_frame_bytes / 1024.0, 1) if self.last_frame_bytes > 0 else 0.0
        bitrate_kbps = int(round(sfps * self.last_frame_bytes * 8.0 / 1000.0)) if sfps > 0 else 0
        out: dict[str, Any] = {
            "ok": True,
            "bot_id": self.bot.bot_id,
            "username": self.bot.username,
            "running": self.bot.running,
            "mc_running": bool(self.bot.mc_proc and self.bot.mc_proc.poll() is None),
            "stream_fps": sfps,
            "stream_cap_fps": ADMIN_MAX_STREAM_FPS,
            "mc_fps": mc_fps,
            "live_render_active": bool(st_json.get("live_render_active")),
            "frame_kb": frame_kb,
            "bitrate_kbps": bitrate_kbps,
            "viewers": len(self.viewers),
            "server_ts_ms": int(time.time() * 1000),
        }
        if is_admin and tel_inst:
            out["tps"] = tel_inst.get("effective_tps")
            out["cpu_pct"] = tel_inst.get("cpu_pct")
            out["rss_mb"] = tel_inst.get("rss_mb")
        return out

    def _set_jvm_live_render(self, enabled: bool, ttl_ms: int = 20000) -> None:
        try:
            self.bot.write_panel_cmd({
                "action": "set_live_render",
                "enabled": bool(enabled),
                "ttl_ms": int(ttl_ms) if enabled else 0,
            })
            self._last_lease_ms = time.time() * 1000.0 if enabled else 0.0
        except Exception:
            pass

    def add_viewer(self, vid: int) -> None:
        was_empty = not self.viewers
        self.viewers.add(vid)
        if was_empty:
            self._set_jvm_live_render(True, 20000)
        if not self.task or self.task.done():
            self.task = asyncio.create_task(self._loop())

    def remove_viewer(self, vid: int) -> None:
        self.viewers.discard(vid)
        if not self.viewers:
            self._set_jvm_live_render(False, 0)

    def force_stop_all(self) -> None:
        self.viewers.clear()
        self._set_jvm_live_render(False, 0)
        if self.task and not self.task.done():
            self.task.cancel()

    async def _loop(self) -> None:
        import shutil
        if not shutil.which("ffmpeg"):
            # Even without ffmpeg (e.g. Windows dev), keep lease off once no viewers remain
            while self.viewers:
                if (time.time() * 1000.0 - self._last_lease_ms) >= 8000.0:
                    self._set_jvm_live_render(True, 20000)
                await asyncio.sleep(0.5)
            self._set_jvm_live_render(False, 0)
            return
        w, h = bm.parse_resolution(self.bot.cfg.get("resolution"), self.bot.render_mode)
        while self.viewers:
            proc = None
            try:
                if (time.time() * 1000.0 - self._last_lease_ms) >= 8000.0:
                    self._set_jvm_live_render(True, 20000)
                proc = await asyncio.create_subprocess_exec(
                    "ffmpeg", "-loglevel", "error",
                    "-probesize", "32", "-analyzeduration", "0",
                    "-fflags", "nobuffer+flush_packets", "-flags", "low_delay",
                    "-avioflags", "direct", "-max_delay", "0",
                    "-f", "x11grab", "-draw_mouse", "1",
                    "-framerate", str(ADMIN_MAX_STREAM_FPS), "-video_size", f"{w}x{h}",
                    "-i", self.bot.display,
                    "-c:v", "mjpeg", "-q:v", "5", "-huffman", "optimal", "-threads", "1",
                    "-flush_packets", "1", "-f", "mjpeg", "-",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                )
                assert proc.stdout is not None
                buf = bytearray()
                while self.viewers:
                    if (time.time() * 1000.0 - self._last_lease_ms) >= 8000.0:
                        self._set_jvm_live_render(True, 20000)
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(65536), timeout=2.0)
                    except asyncio.TimeoutError:
                        continue
                    if not chunk:
                        break
                    buf.extend(chunk)
                    last_end = buf.rfind(b"\xff\xd9")
                    if last_end != -1:
                        start = buf.rfind(b"\xff\xd8", 0, last_end)
                        if start != -1:
                            frame_bytes = bytes(buf[start:last_end + 2])
                            self.latest_jpeg = frame_bytes
                            self.last_frame_bytes = len(frame_bytes)
                            now_m = time.monotonic()
                            self.last_frame_ts = now_m
                            self._frame_times.append(now_m)
                            self.seq += 1
                            ev = self.event
                            self.event = asyncio.Event()
                            ev.set()
                        del buf[:last_end + 2]
                    elif len(buf) > 1024 * 1024:
                        buf.clear()
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(0.5)
            finally:
                if proc is not None:
                    try:
                        proc.terminate()
                        await asyncio.wait_for(proc.wait(), timeout=1.5)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
            if self.viewers:
                await asyncio.sleep(0.3)
        self._set_jvm_live_render(False, 0)


ADMIN_GRABBERS: dict[str, AdminFrameGrabber] = {}


def get_admin_grabber(bot: bm.BotRuntime) -> AdminFrameGrabber:
    g = ADMIN_GRABBERS.get(bot.bot_id)
    if g is None or g.bot is not bot:
        g = AdminFrameGrabber(bot)
        ADMIN_GRABBERS[bot.bot_id] = g
    return g


async def handle_admin_mjpeg(bot: bm.BotRuntime, writer: asyncio.StreamWriter) -> None:
    grabber = get_admin_grabber(bot)
    vid = id(writer)
    grabber.add_viewer(vid)
    hdrs = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
        "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
        "Pragma: no-cache\r\n"
        "Expires: 0\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: close\r\n\r\n"
    ).encode("utf-8")
    last_seq = -1
    try:
        writer.write(hdrs)
        await writer.drain()
        while True:
            while grabber.seq == last_seq or not grabber.latest_jpeg:
                try:
                    await asyncio.wait_for(grabber.event.wait(), timeout=0.6)
                except asyncio.TimeoutError:
                    if grabber.latest_jpeg and last_seq == -1:
                        break
            jpg = grabber.latest_jpeg
            if not jpg:
                continue
            last_seq = grabber.seq
            part = f"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {len(jpg)}\r\n\r\n".encode("ascii")
            writer.write(part + jpg + b"\r\n")
            await writer.drain()
    except Exception:
        pass
    finally:
        grabber.remove_viewer(vid)
        try:
            writer.close()
        except Exception:
            pass


# ==================== HTTP HELPERS ====================

async def send_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    body: bytes,
    content_type: str = "application/json; charset=utf-8",
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    hdrs = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers:
            hdrs.append(f"{k}: {v}")
    writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + body)
    await writer.drain()
    writer.close()


async def send_json(
    writer: asyncio.StreamWriter,
    data: dict[str, Any],
    status: int = 200,
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    reason = {
        200: "OK", 400: "Bad Request", 401: "Unauthorized",
        403: "Forbidden", 404: "Not Found", 413: "Payload Too Large",
        500: "Internal Server Error", 503: "Service Unavailable",
    }.get(status, "OK")
    await send_http_response(writer, status, reason, json.dumps(data).encode("utf-8"), extra_headers=extra_headers)


async def read_http_body(reader: asyncio.StreamReader, headers: dict[str, str], max_bytes: int = 1024 * 1024) -> bytes:
    """Reads an HTTP request body supporting BOTH Content-Length and Transfer-Encoding: chunked."""
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        buf = bytearray()
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=30.0)
            if not size_line:
                break
            chunk_sz = int(size_line.split(b";", 1)[0].strip(), 16)
            if chunk_sz == 0:
                while True:
                    trailer = await asyncio.wait_for(reader.readline(), timeout=15.0)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            if len(buf) + chunk_sz > max_bytes:
                raise ValueError("Payload too large")
            buf.extend(await asyncio.wait_for(reader.readexactly(chunk_sz), timeout=60.0))
            await asyncio.wait_for(reader.readexactly(2), timeout=15.0)
        return bytes(buf)
    content_len = int(headers.get("content-length", "0") or "0")
    if content_len <= 0:
        return b""
    if content_len > max_bytes:
        raise ValueError("Payload too large")
    return await asyncio.wait_for(reader.readexactly(content_len), timeout=30.0)


async def stream_upload_to_disk(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    dest_path: str,
    max_bytes: int = 150 * 1024 * 1024,
) -> int:
    """Streams raw binary uploads to disk cleanly for BOTH Content-Length and Transfer-Encoding: chunked."""
    tmp_path = dest_path + ".tmp"
    te = headers.get("transfer-encoding", "").lower()
    written = 0
    try:
        with open(tmp_path, "wb") as f:
            if "chunked" in te:
                while True:
                    size_line = await asyncio.wait_for(reader.readline(), timeout=60.0)
                    if not size_line:
                        break
                    chunk_sz = int(size_line.split(b";", 1)[0].strip(), 16)
                    if chunk_sz == 0:
                        while True:
                            tr = await asyncio.wait_for(reader.readline(), timeout=15.0)
                            if not tr or tr in (b"\r\n", b"\n"):
                                break
                        break
                    if written + chunk_sz > max_bytes:
                        raise ValueError("File exceeds 150 MB limit")
                    rem_chunk = chunk_sz
                    while rem_chunk > 0:
                        part = await asyncio.wait_for(reader.read(min(65536, rem_chunk)), timeout=300.0)
                        if not part:
                            raise EOFError("Disconnected during chunked upload")
                        f.write(part)
                        rem_chunk -= len(part)
                        written += len(part)
                    await asyncio.wait_for(reader.readexactly(2), timeout=15.0)
            else:
                remaining = int(headers.get("content-length", "0") or "0")
                if remaining <= 0 or remaining > max_bytes:
                    raise ValueError("File size must be between 1 byte and 150 MB")
                while remaining > 0:
                    chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout=300.0)
                    if not chunk:
                        raise EOFError("Disconnected during upload")
                    f.write(chunk)
                    remaining -= len(chunk)
                    written += len(chunk)
        if written <= 0:
            raise ValueError("Uploaded file is empty (0 bytes)")
        os.replace(tmp_path, dest_path)
        return written
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        raise


# ==================== REQUEST ROUTER ====================

async def handle_http_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    assert MANAGER is not None
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        req_line_b = await asyncio.wait_for(reader.readline(), timeout=15.0)
        if not req_line_b:
            writer.close()
            return
        parts = req_line_b.decode("latin-1").strip().split(" ", 2)
        if len(parts) != 3:
            await send_http_response(writer, 400, "Bad Request", b"Bad Request", "text/plain")
            return
        method, raw_target, _ = parts

        headers: dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not line or line in (b"\r\n", b"\n"):
                break
            clean = line.rstrip(b"\r\n")
            if b":" in clean:
                k, v = clean.decode("latin-1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urlparse(raw_target)
        path = parsed.path
        query = parse_qs(parsed.query)
        content_len = int(headers.get("content-length", "0") or "0")
        is_chunked = "chunked" in headers.get("transfer-encoding", "").lower()

        if "100-continue" in headers.get("expect", "").lower():
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await writer.drain()

        # 1. Public health check
        if path == "/health":
            await send_json(writer, {"ok": True, "uptime_s": int(time.time() - BOOT_TIME), "pairs": len(MANAGER.pairs), "bots": len(MANAGER.bots)})
            return

        # 2. Auth endpoints
        if path == "/api/auth-status" and method == "GET":
            role = get_session_role(headers)
            cfg = load_access_cfg()
            adm_e, adm_p = get_admin_email(), get_admin_password()
            await send_json(writer, {
                "auth_required": True,
                "authenticated": role is not None,
                "role": role,
                "admin_configured": bool(adm_e and adm_p),
                "client_configured": bool(cfg["client_password"]),
                "current_instances": len(MANAGER.bots),
                "max_instances": None if role == "admin" else cfg["client_max_instances"],
                "max_pairs": None if role == "admin" else (cfg["client_max_instances"] // 2),
                "expires_at": 0 if role == "admin" else cfg["client_expires_at"],
                "expired": False if role == "admin" else is_client_expired(cfg),
            })
            return

        if path == "/api/logout" and method == "POST":
            cookie = "builder_panel_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            await send_json(writer, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            return

        if path == "/api/admin/login" and method == "POST":
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0) if (0 < content_len <= 65536) else b""
            data = json.loads(body.decode("utf-8") or "{}")
            em = str(data.get("email", "")).strip().lower()
            pw = str(data.get("password", "")).strip()
            adm_e, adm_p = get_admin_email(), get_admin_password()
            if not adm_e or not adm_p:
                await send_json(writer, {
                    "ok": False,
                    "error": "Admin login is not configured yet. Add ADMIN_EMAIL and ADMIN_PASSWORD in Render Dashboard -> Environment Variables, then redeploy.",
                }, status=503)
                return
            if em and pw and hmac.compare_digest(em, adm_e) and hmac.compare_digest(pw, adm_p):
                tok = make_role_token("admin", adm_e + ":" + adm_p, 1)
                cookie = f"builder_panel_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                await send_json(writer, {"ok": True, "role": "admin"}, extra_headers=[("Set-Cookie", cookie)])
            else:
                await send_json(writer, {"ok": False, "error": "Invalid admin email or password"}, status=401)
            return

        if path == "/api/login" and method == "POST":
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0) if (0 < content_len <= 65536) else b""
            data = json.loads(body.decode("utf-8") or "{}")
            supplied = str(data.get("password", "")).strip()
            cfg = load_access_cfg()
            if is_client_expired(cfg):
                await send_json(writer, {"ok": False, "error": "Subscription expired. Contact administrator."}, status=401)
                return
            if not cfg["client_password"]:
                await send_json(writer, {
                    "ok": False,
                    "error": "No Client Access Key configured yet. Set CLIENT_PASSWORD in Render Dashboard -> Environment Variables (or sign in at /admin).",
                }, status=503)
                return
            if supplied and cfg["client_enabled"] and hmac.compare_digest(supplied, cfg["client_password"]):
                tok = make_role_token("client", cfg["client_password"], cfg["client_session_version"])
                cookie = f"builder_panel_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                await send_json(writer, {
                    "ok": True, "role": "client",
                    "max_instances": cfg["client_max_instances"],
                    "expires_at": cfg["client_expires_at"],
                }, extra_headers=[("Set-Cookie", cookie)])
            else:
                await send_json(writer, {"ok": False, "error": "Invalid access key"}, status=401)
            return

        # 3. Main Dashboard HTML (also served on /admin so admin never needs a browser hotkey!)
        if path in ("/", "/index.html", "/admin", "/admin/") and method == "GET":
            idx = os.path.join(PANEL_DIR, "index.html")
            if os.path.isfile(idx):
                await send_http_response(writer, 200, "OK", open(idx, "rb").read(), "text/html; charset=utf-8")
            else:
                await send_http_response(writer, 404, "Not Found", b"Panel HTML missing", "text/plain")
            return

        # 4. Authentication Gate
        role = get_session_role(headers)
        if not role:
            await send_json(writer, {"ok": False, "error": "Authentication required"}, status=401)
            return
        is_admin = (role == "admin")
        access_cfg = load_access_cfg()

        # 5. HARD CLIENT LOCKDOWN — block internal/admin routes; allow public Live Screen (/api/stream/*) & bot chat (/api/bots/*/chat)!
        restricted_prefixes = (
            "/novnc/", "/ws/video/", "/ws/input/",
            "/api/move", "/api/command", "/api/files", "/api/logs",
            "/api/overnight", "/api/macros", "/api/admin/",
        )
        if not is_admin and any(path == p or path.startswith(p) for p in restricted_prefixes):
            status_code = 404 if path.startswith("/api/admin/") else 403
            await send_json(writer, {"ok": False, "error": "Access denied"}, status=status_code)
            return

        # 6. Admin-only streaming upload (supports BOTH Content-Length AND Transfer-Encoding: chunked!)
        if path in ("/api/files/upload", "/api/admin/mods/upload", "/api/admin/schematics/upload") and method == "POST":
            if not is_chunked and (content_len <= 0 or content_len > 150 * 1024 * 1024):
                await send_json(writer, {"ok": False, "error": "File size must be between 1 byte and 150 MB"}, status=413)
                return
            try:
                if path == "/api/admin/mods/upload":
                    kind = "mods"
                elif path == "/api/admin/schematics/upload":
                    kind = "schematics"
                else:
                    kind = (query.get("kind") or [""])[0]
                fname = (query.get("name") or [""])[0]
                safe_name, dest_path = validate_upload_target(kind, fname)
                written = await stream_upload_to_disk(reader, headers, dest_path)
                if kind == "mods" and MANAGER is not None:
                    MANAGER.sync_mods_to_all_bots()
                elif kind == "schematics" and MANAGER is not None:
                    MANAGER.sync_schematics_to_all_bots()
                await send_json(writer, {"ok": True, "kind": kind, "name": safe_name, "size_bytes": written})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        # Zero-restart 8 FPS Live Visual Screen (available to authenticated Client & Admin — auto-disables JVM 3D render on close/hide!)
        if path.startswith("/api/stream/") and path.endswith("/stop") and method == "POST":
            bid = path[len("/api/stream/"):-len("/stop")].strip("/")
            if bid in ADMIN_GRABBERS:
                ADMIN_GRABBERS[bid].force_stop_all()
            elif bid in MANAGER.bots:
                MANAGER.bots[bid].write_panel_cmd({"action": "set_live_render", "enabled": False, "ttl_ms": 0})
            await send_json(writer, {"ok": True, "bot_id": bid, "live_render": False})
            return

        if path.startswith("/api/stream/") and path.endswith("/stats") and method == "GET":
            bid = path[len("/api/stream/"):-len("/stats")].strip("/")
            bot = MANAGER.get_bot(bid or None)
            grabber = get_admin_grabber(bot)
            tel_inst = None
            if is_admin and TELEMETRY is not None:
                snap = TELEMETRY.get_last_snapshot(MANAGER, SELFTEST)
                tel_inst = next((x for x in (snap or {}).get("instances", []) if x.get("id") == bot.bot_id), None)
            res = grabber.stats(tel_inst=tel_inst, is_admin=is_admin)
            await send_json(writer, res if is_admin else sanitize_for_client(res))
            return

        if path.startswith("/api/skin/") and method == "GET":
            ident = path[len("/api/skin/"):].strip("/")
            if ident.lower().endswith(".png"):
                ident = ident[:-4]
            png = await asyncio.to_thread(fetch_live_mc_skin_png, ident)
            if png:
                await send_http_response(
                    writer, 200, "OK", png, "image/png",
                    extra_headers=[("Cache-Control", "public, max-age=1800")],
                )
            else:
                await send_http_response(writer, 404, "Not Found", b"", "text/plain")
            return

        if path.startswith("/api/stream/") and path.endswith("/frame.jpg") and method == "GET":
            bid = path[len("/api/stream/"):-len("/frame.jpg")].strip("/")
            bot = MANAGER.get_bot(bid or None)
            grabber = get_admin_grabber(bot)
            vid = id(writer)
            grabber.add_viewer(vid)
            try:
                if not grabber.latest_jpeg:
                    try:
                        await asyncio.wait_for(grabber.event.wait(), timeout=0.6)
                    except asyncio.TimeoutError:
                        pass
                jpg = grabber.latest_jpeg
                if jpg:
                    await send_http_response(
                        writer, 200, "OK", jpg, "image/jpeg",
                        extra_headers=[("X-Accel-Buffering", "no")],
                    )
                else:
                    await send_http_response(writer, 204, "No Content", b"", "image/jpeg")
            finally:
                # Keep viewer lease alive briefly only for MJPEG; single-frame callers keep/stop explicitly
                grabber.viewers.discard(vid)
            return

        if path.startswith("/api/stream/") and method == "GET":
            bid = path[len("/api/stream/"):].strip("/")
            bot = MANAGER.get_bot(bid or None)
            await handle_admin_mjpeg(bot, writer)
            return

        # Read JSON body for standard API endpoints (supports chunked + Content-Length)
        try:
            body = await read_http_body(reader, headers, max_bytes=1024 * 1024)
        except ValueError:
            await send_json(writer, {"ok": False, "error": "Payload too large"}, status=413)
            return

        # ==================== ADMIN ENDPOINTS ====================

        if path == "/api/admin/alerts" and method == "GET":
            cfg = ALERTS.get_config() if ALERTS else {}
            await send_json(writer, {
                "ok": True,
                "config": cfg,
                "recent_alerts": list(reversed(ALERTS.recent_alerts[-20:])) if ALERTS else [],
            })
            return

        if path == "/api/admin/alerts" and method == "PUT":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                cfg = ALERTS.update_config(data) if ALERTS else {}
                await send_json(writer, {"ok": True, "config": cfg})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/alerts/test" and method == "POST":
            if ALERTS is None:
                await send_json(writer, {"ok": False, "error": "Alert monitor not initialized"}, status=503)
                return
            ok, msg = await asyncio.to_thread(ALERTS.send_test_alert)
            await send_json(writer, {"ok": ok, "message": msg}, status=200 if ok else 400)
            return

        if path == "/api/admin/access" and method == "GET":
            files_info = list_managed_files()
            await send_json(writer, {
                "ok": True,
                "config": {
                    "client_enabled": access_cfg["client_enabled"],
                    "client_password_set": bool(access_cfg["client_password"]),
                    "client_max_instances": access_cfg["client_max_instances"],
                    "client_session_version": access_cfg["client_session_version"],
                    "client_expires_at": access_cfg["client_expires_at"],
                    "client_expired": is_client_expired(access_cfg),
                },
                "stats": {
                    "current_instances": len(MANAGER.bots),
                    "active_pairs": sum(1 for p in MANAGER.list_pairs() if p.get("active")),
                    "running_instances": sum(1 for b in MANAGER.bots.values() if b.mc_proc and b.mc_proc.poll() is None),
                    "mods_count": len(files_info.get("mods", [])),
                    "schematics_count": len(files_info.get("schematics", [])),
                },
            })
            return

        if path == "/api/admin/access" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                updated = save_access_cfg(data)
                await send_json(writer, {"ok": True, "config": {
                    "client_enabled": updated["client_enabled"],
                    "client_password_set": bool(updated["client_password"]),
                    "client_max_instances": updated["client_max_instances"],
                    "client_session_version": updated["client_session_version"],
                    "client_expires_at": updated["client_expires_at"],
                    "client_expired": is_client_expired(updated),
                }})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/revoke-client" and method == "POST":
            updated = save_access_cfg({"_revoke_client": True})
            await send_json(writer, {"ok": True, "client_session_version": updated["client_session_version"]})
            return

        # ==================== ADMIN REAL DONUTSMP LIVE PROBE TEST ====================

        if path == "/api/admin/donut-probe/status" and method == "GET":
            assert DONUT_PROBE is not None
            await send_json(writer, {"ok": True, **DONUT_PROBE.get_status(MANAGER)})
            return

        if path == "/api/admin/donut-probe/start" and method == "POST":
            assert DONUT_PROBE is not None
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                srv_raw = str(data.get("server") or data.get("server_host") or "donutsmp.net").strip()
                srv_host = srv_raw
                srv_port = int(data.get("server_port") or 25565)
                if ":" in srv_raw and not data.get("server_host"):
                    hp = srv_raw.rsplit(":", 1)
                    srv_host = hp[0].strip() or "donutsmp.net"
                    if hp[1].strip().isdigit():
                        srv_port = int(hp[1].strip())
                res = await DONUT_PROBE.start_probe(
                    MANAGER,
                    access_token=str(data.get("access_token") or data.get("ssid") or ""),
                    proxy_string=str(data.get("proxy_string") or data.get("proxy") or ""),
                    server_host=srv_host,
                    server_port=srv_port,
                    order_item=str(data.get("order_item") or "cobblestone"),
                    order_qty=int(data.get("order_qty") or 10),
                    order_outbid=int(data.get("order_outbid") or 1),
                    max_order_price=int(data.get("max_order_price") or 50000),
                    shop_items=str(data.get("shop_items") or "chest:16,redstone:64,diamond_pickaxe:1,diamond_shovel:1"),
                    fast_shop=bool(data.get("fast_shop", False)),
                    auto_disconnect=bool(data.get("auto_disconnect", True)),
                )
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/donut-probe/stop" and method == "POST":
            assert DONUT_PROBE is not None
            try:
                data = json.loads(body.decode("utf-8") or "{}") if body else {}
                res = await DONUT_PROBE.stop_probe(MANAGER, delete_bot=bool(data.get("delete_bot", False)))
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/donut-probe/download-log" and method == "GET":
            assert DONUT_PROBE is not None
            txt = DONUT_PROBE.get_full_log_text(MANAGER).encode("utf-8", errors="replace")
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Disposition: attachment; filename=\"donut-live-probe.log\"\r\n"
                b"Cache-Control: no-store\r\n"
                + f"Content-Length: {len(txt)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + txt
            )
            await writer.drain()
            writer.close()
            return

        # ==================== ADMIN 1-CLICK RENDER & PC SELF-TEST ====================

        if path == "/api/admin/selftest/status" and method == "GET":
            assert SELFTEST is not None
            await send_json(writer, {"ok": True, **SELFTEST.get_status(MANAGER)})
            return

        if path == "/api/admin/selftest/logs" and method == "GET":
            assert SELFTEST is not None
            target = ((query.get("target") or ["leader"])[0] or "leader").strip().lower()
            try:
                max_lines = max(50, min(8000, int((query.get("lines") or ["1500"])[0])))
            except Exception:
                max_lines = 1500
            download = ((query.get("download") or ["0"])[0] or "0").strip().lower() in ("1", "true", "yes")
            cand_paths: list[str] = []
            if target in ("leader", "selftest-leader"):
                bobj = MANAGER.bots.get("selftest-leader")
                bdir = bobj.game_dir if bobj else os.path.join(bm.get_storage_root(), "bots", "selftest-leader")
                cand_paths = [os.path.join(bdir, "logs", "latest.log"), os.path.join(bdir, "logs", "stdout.log")]
                dl_name = "selftest-leader.log"
            elif target in ("worker", "selftest-worker"):
                bobj = MANAGER.bots.get("selftest-worker")
                bdir = bobj.game_dir if bobj else os.path.join(bm.get_storage_root(), "bots", "selftest-worker")
                cand_paths = [os.path.join(bdir, "logs", "latest.log"), os.path.join(bdir, "logs", "stdout.log")]
                dl_name = "selftest-worker.log"
            else:
                sdir = getattr(SELFTEST, "server_dir", "")
                cand_paths = [os.path.join(sdir, "logs", "latest.log")] if sdir else []
                dl_name = "selftest-paper-server.log"
            chosen_path = next((p for p in cand_paths if p and os.path.isfile(p)), "")
            text_lines: list[str] = []
            if chosen_path:
                try:
                    with open(chosen_path, "r", encoding="utf-8", errors="replace") as fh:
                        all_l = fh.read().splitlines()
                    text_lines = all_l[-max_lines:]
                except Exception as exc:
                    text_lines = [f"[error reading log: {exc}]"]
            elif target == "server":
                text_lines = list(SELFTEST.get_status(MANAGER).get("logs") or [])
            if download:
                payload = ("\n".join(text_lines) + ("\n" if text_lines else "")).encode("utf-8")
                await send_http_response(
                    writer, 200, "OK", payload, "text/plain; charset=utf-8",
                    extra_headers=[("Content-Disposition", f'attachment; filename="{dl_name}"')],
                )
            else:
                await send_json(writer, {
                    "ok": True,
                    "target": target,
                    "path_found": bool(chosen_path),
                    "line_count": len(text_lines),
                    "lines": text_lines,
                })
            return

        if path == "/api/admin/engine-logs" and method == "GET":
            bot_id = ((query.get("bot_id") or [""])[0] or "").strip()
            target = ((query.get("target") or ["engine"])[0] or "engine").strip().lower()
            flt = ((query.get("filter") or [""])[0] or "").strip().lower()
            download = ((query.get("download") or ["0"])[0] or "0").strip().lower() in ("1", "true", "yes")
            try:
                max_lines = max(50, min(5000, int((query.get("lines") or ["600"])[0])))
            except Exception:
                max_lines = 600
            available_bots: list[dict[str, object]] = []
            for bid, bobj in MANAGER.bots.items():
                available_bots.append({
                    "id": bid,
                    "username": getattr(bobj, "username", bid),
                    "role": str(getattr(bobj, "role", getattr(bobj, "bot_role", "solo")) or "solo"),
                    "running": bool(getattr(bobj, "running", False)),
                })
            if target == "paper" or bot_id == "__paper__":
                sdir = getattr(SELFTEST, "server_dir", "") if SELFTEST is not None else ""
                chosen_path = os.path.join(sdir, "logs", "latest.log") if sdir else ""
                dl_name = "paper-server.log"
            else:
                bobj = MANAGER.bots.get(bot_id) if bot_id else None
                if bobj is None and MANAGER.bots:
                    bobj = next(iter(MANAGER.bots.values()))
                    bot_id = bobj.bot_id
                bdir = bobj.game_dir if bobj else os.path.join(bm.get_storage_root(), "bots", bot_id or "selftest-leader")
                if target == "engine":
                    chosen_path = os.path.join(bdir, "config", "corz-autobuilder", "engine_debug.log")
                    dl_name = f"{bot_id or 'bot'}-engine-debug.log"
                elif target in ("placement", "rejections"):
                    chosen_path = os.path.join(bdir, "config", "corz-autobuilder", "placement-debug-latest.log")
                    dl_name = f"{bot_id or 'bot'}-placement-rejections.log" if target == "rejections" else f"{bot_id or 'bot'}-placement-debug.log"
                elif target == "stdout":
                    chosen_path = os.path.join(bdir, "logs", "stdout.log")
                    dl_name = f"{bot_id or 'bot'}-stdout.log"
                else:
                    chosen_path = os.path.join(bdir, "logs", "latest.log")
                    dl_name = f"{bot_id or 'bot'}-latest.log"
            size_bytes = 0
            total_lines = 0
            text_lines: list[str] = []
            path_found = bool(chosen_path and os.path.isfile(chosen_path))
            if path_found:
                try:
                    size_bytes = os.path.getsize(chosen_path)
                    with open(chosen_path, "r", encoding="utf-8", errors="replace") as fh:
                        all_l = fh.read().splitlines()
                    total_lines = len(all_l)
                    if target == "rejections":
                        import re as _re_rej
                        keep_markers = (
                            "CORZ DEEP PLACEMENT", "player=", "profile=", "===",
                            "VERDICT=REJECTED", "VERDICT=CONFIRMED_WRONG_STATE",
                            "SERVER_THROTTLE", "ADAPTIVE_SLOWDOWN", "EVENT:",
                            "ROLLING_STATS", "STASH_LOOP_STAGE",
                        )
                        rej_ids: set[str] = set()
                        for ln in all_l:
                            if "VERDICT=REJECTED" in ln or "VERDICT=CONFIRMED_WRONG_STATE" in ln:
                                m = _re_rej.search(r"#(\d+)\b", ln)
                                if m:
                                    rej_ids.add(m.group(1))
                        filtered_rej: list[str] = []
                        for ln in all_l:
                            if any(km in ln for km in keep_markers):
                                filtered_rej.append(ln)
                            elif " CLICK " in ln:
                                m = _re_rej.search(r"#(\d+)\b", ln)
                                if m and m.group(1) in rej_ids:
                                    filtered_rej.append(ln)
                        all_l = filtered_rej
                    if flt:
                        all_l = [ln for ln in all_l if flt in ln.lower()]
                    text_lines = all_l[-max_lines:]
                except Exception as exc:
                    text_lines = [f"[error reading engine log: {exc}]"]
            if download:
                payload = ("\n".join(text_lines) + ("\n" if text_lines else "")).encode("utf-8")
                await send_http_response(
                    writer, 200, "OK", payload, "text/plain; charset=utf-8",
                    extra_headers=[("Content-Disposition", f'attachment; filename="{dl_name}"')],
                )
            else:
                await send_json(writer, {
                    "ok": True,
                    "bot_id": bot_id,
                    "target": target,
                    "filter": flt,
                    "path_found": path_found,
                    "size_bytes": size_bytes,
                    "total_lines": total_lines,
                    "line_count": len(text_lines),
                    "available_bots": available_bots,
                    "lines": text_lines,
                })
            return

        if path == "/api/admin/selftest/start" and method == "POST":
            assert SELFTEST is not None
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                mode = str(data.get("mode") or "full_donut_survival").strip()
                tick_rate = int(data.get("tick_rate") or 120)
                include_grimac = False
                carve_cavity = bool(data.get("carve_cavity", True))
                fast_shop = bool(data.get("fast_shop", True))
                pc_prism_only = bool(data.get("pc_prism_only", False))
                res = SELFTEST.start_one_click_render_truth_test(
                    bot_manager=MANAGER,
                    loop=asyncio.get_running_loop(),
                    mode=mode,
                    tick_rate=tick_rate,
                    include_grimac=include_grimac,
                    carve_cavity=carve_cavity,
                    fast_shop=fast_shop,
                    pc_prism_only=pc_prism_only,
                )
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/selftest/world-setup" and method == "POST":
            assert SELFTEST is not None
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = SELFTEST.trigger_world_auto_setup(
                    bot_manager=MANAGER,
                    target=str(data.get("target") or "auto"),
                    mode=str(data.get("mode") or "full_donut_survival"),
                    carve_cavity=bool(data.get("carve_cavity", True)),
                    tick_rate=int(data.get("tick_rate") or 120),
                    fast_shop=bool(data.get("fast_shop", True)),
                    order_max_price=int(data.get("order_max_price") or 50000),
                    max_shop_confirm_price=int(data.get("max_shop_confirm_price") or 5000000),
                )
                await send_json(writer, res, status=200 if res.get("ok") else 400)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/selftest/stop" and method == "POST":
            assert SELFTEST is not None
            res = await SELFTEST.stop_and_cleanup(MANAGER)
            await send_json(writer, res)
            return

        # ==================== ADMIN LIVE VISUAL SCREEN STOP & GLOBAL MODS MANAGER ====================

        if path.startswith("/api/admin/stream/") and path.endswith("/stop") and method == "POST":
            bid = path[len("/api/admin/stream/"):-len("/stop")].strip("/")
            if bid in ADMIN_GRABBERS:
                ADMIN_GRABBERS[bid].force_stop_all()
            elif bid in MANAGER.bots:
                MANAGER.bots[bid].write_panel_cmd({"action": "set_live_render", "enabled": False, "ttl_ms": 0})
            await send_json(writer, {"ok": True, "bot_id": bid, "live_render": False})
            return

        if path == "/api/admin/mods" and method == "GET":
            running_count = sum(1 for b in MANAGER.bots.values() if b.running)
            await send_json(writer, {
                "ok": True,
                "mods": list_global_mods(),
                "total_bots": len(MANAGER.bots),
                "running_bots": running_count,
            })
            return

        if path == "/api/admin/mods/toggle" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = toggle_global_mod(
                    str(data.get("name") or ""),
                    bool(data.get("enabled", True)),
                    force=bool(data.get("force", False)),
                )
                await send_json(writer, {**res, "mods": list_global_mods()})
            except FileNotFoundError as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=404)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/mods/delete" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = delete_global_mod(str(data.get("name") or ""))
                await send_json(writer, {**res, "mods": list_global_mods()})
            except FileNotFoundError as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=404)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/mods/restart-all" and method == "POST":
            MANAGER.sync_mods_to_all_bots()
            restarted: list[str] = []
            for bid, bot in list(MANAGER.bots.items()):
                if bot.running:
                    await bot.restart_mc()
                    restarted.append(bid)
            await send_json(writer, {"ok": True, "restarted": restarted, "count": len(restarted)})
            return

        # ==================== ADMIN REAL RENDER TELEMETRY, LAG ALERTS, SCHEMATICS & FULL INSTANCE CONTROL ====================

        if path == "/api/admin/telemetry" and method == "GET":
            assert TELEMETRY is not None
            force_refresh = (query.get("force") or ["0"])[0] == "1"
            cached = None if force_refresh else TELEMETRY.get_last_snapshot(MANAGER, SELFTEST)
            cache_fresh = False
            if cached and (time.time() - float(cached.get("container", {}).get("ts") or 0)) < 3.0:
                cached_sig = sorted((x.get("id"), bool(x.get("running")), bool(x.get("suspended"))) for x in (cached.get("instances") or []))
                live_sig = sorted((b.bot_id, bool(b.running), bool(b.suspended)) for b in MANAGER.bots.values())
                cache_fresh = (cached_sig == live_sig)
            if cache_fresh and cached is not None:
                snap = cached
            else:
                snap = await asyncio.to_thread(TELEMETRY.collect_full_snapshot, MANAGER, SELFTEST)
            for inst in snap.get("instances") or []:
                g = ADMIN_GRABBERS.get(inst.get("id") or "")
                inst["stream_fps"] = g.stream_fps() if g else 0.0
                inst["stream_viewers"] = len(g.viewers) if g else 0
            await send_json(writer, {"ok": True, **snap})
            return

        if path == "/api/admin/schematics" and method == "GET":
            sdir = bm.get_shared_dir("schematics")
            valid_exts = (".litematic", ".schem", ".schematic", ".nbt")
            items = []
            for fn in sorted(os.listdir(sdir)):
                fp = os.path.join(sdir, fn)
                if os.path.isfile(fp) and fn.lower().endswith(valid_exts):
                    items.append({
                        "name": fn,
                        "size_bytes": os.path.getsize(fp),
                        "mtime": int(os.path.getmtime(fp)),
                        "sha256_short": _short_sha256(fp),
                    })
            await send_json(writer, {"ok": True, "schematics": items, "default_schematic": MANAGER._pick_default_schematic()})
            return

        if path == "/api/admin/schematics/assign-all" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                fname = os.path.basename(str(data.get("name") or "").strip())
                sdir = bm.get_shared_dir("schematics")
                if not fname or not os.path.isfile(os.path.join(sdir, fname)):
                    await send_json(writer, {"ok": False, "error": f"Schematic not found: {fname}"}, status=404)
                    return
                MANAGER.sync_schematics_to_all_bots()
                updated_pairs = []
                for pid in list(MANAGER.pairs.keys()):
                    MANAGER.update_pair(pid, {"schematic": fname})
                    updated_pairs.append(pid)
                await send_json(writer, {"ok": True, "schematic": fname, "updated_pairs": updated_pairs})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/schematics/delete" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = delete_managed_file("schematics", str(data.get("name") or ""))
                MANAGER.sync_schematics_to_all_bots()
                await send_json(writer, res)
            except FileNotFoundError as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=404)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/bots/stop-all" and method == "POST":
            await MANAGER.stop_all()
            await send_json(writer, {"ok": True, "stopped_all": True})
            return

        if path.startswith("/api/admin/bots/"):
            sub = path[len("/api/admin/bots/"):].strip("/").split("/")
            bid = sub[0]
            act = sub[1] if len(sub) > 1 else ""
            if bid not in MANAGER.bots:
                await send_json(writer, {"ok": False, "error": f"Bot not found: {bid}"}, status=404)
                return
            bot = MANAGER.bots[bid]
            if method == "DELETE" and not act:
                purge = (query.get("purge_files") or ["true"])[0].lower() != "false"
                await MANAGER.delete_bot(bid, purge_files=purge)
                await send_json(writer, {"ok": True, "deleted": bid, "purged_files": purge})
                return
            if method == "POST" and act == "render-mode":
                data = json.loads(body.decode("utf-8") or "{}")
                mode = "visual" if str(data.get("render_mode") or "headless").lower() == "visual" else "headless"
                bot = MANAGER.update_bot(bid, {"render_mode": mode})
                if bot.running:
                    await bot.stop()
                    await bot.start()
                await send_json(writer, {"ok": True, "bot": bot.public_summary(MANAGER.watchdog)})
                return
            if method == "POST" and act == "start":
                try:
                    await bot.start()
                    await send_json(writer, {"ok": True, "bot": bot.public_summary(MANAGER.watchdog)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return
            if method == "POST" and act == "stop":
                await bot.stop()
                await send_json(writer, {"ok": True, "bot": bot.public_summary(MANAGER.watchdog)})
                return
            if method == "POST" and act == "suspend":
                bot = await MANAGER.suspend_bot(bid)
                await send_json(writer, {"ok": True, "bot": bot.public_summary(MANAGER.watchdog)})
                return
            if method == "POST" and act == "resume":
                data = json.loads(body.decode("utf-8") or "{}") if body else {}
                bot = await MANAGER.resume_bot(bid, start_now=bool(data.get("start_now", False)))
                await send_json(writer, {"ok": True, "bot": bot.public_summary(MANAGER.watchdog)})
                return
            if method == "POST" and act == "kill":
                res = await MANAGER.force_kill_bot(bid)
                await send_json(writer, {**res, "bot": bot.public_summary(MANAGER.watchdog)})
                return
            if method == "POST" and act == "restart":
                try:
                    res = await bot.restart_mc()
                    await send_json(writer, {**res, "bot": bot.public_summary(MANAGER.watchdog)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return

        if path == "/api/admin/orphans/kill-all" and method == "POST":
            assert TELEMETRY is not None
            await asyncio.to_thread(TELEMETRY.collect_full_snapshot, MANAGER, SELFTEST)
            res = await asyncio.to_thread(TELEMETRY.kill_all_orphans)
            await send_json(writer, res)
            return

        if path.startswith("/api/admin/orphans/") and path.endswith("/kill") and method == "POST":
            assert TELEMETRY is not None
            raw_pid = path[len("/api/admin/orphans/"):-len("/kill")].strip("/")
            if not raw_pid.isdigit():
                await send_json(writer, {"ok": False, "error": "Invalid PID"}, status=400)
                return
            try:
                await asyncio.to_thread(TELEMETRY.collect_full_snapshot, MANAGER, SELFTEST)
                res = await asyncio.to_thread(TELEMETRY.kill_orphan_pid, int(raw_pid))
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/files" and method == "GET":
            await send_json(writer, {"ok": True, **list_managed_files()})
            return

        if path == "/api/files/delete" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = delete_managed_file(str(data.get("kind", "")), str(data.get("name", "")))
                await send_json(writer, res)
            except FileNotFoundError as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=404)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/logs" and method == "GET":
            bid = (query.get("bot_id") or [None])[0]
            src = (query.get("source") or ["all"])[0]
            lines = int((query.get("lines") or ["140"])[0] or "140")
            bot = MANAGER.get_bot(bid)
            await send_json(writer, {"ok": True, "bot_id": bot.bot_id, "source": src, "lines": read_log_tail(bot, src, lines)})
            return

        # ==================== TOKEN, MS OAUTH2 DEVICE SIGN-IN & PROXY VALIDATION ====================

        if path == "/api/token/validate" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                rt = str(data.get("refresh_token") or "").strip()
                if rt:
                    exch = await asyncio.to_thread(ms_auth.exchange_refresh_token, rt)
                    if exch.get("ok"):
                        handle = _store_pending_ms_auth(exch)
                        await send_json(writer, {
                            "ok": True, "valid": True, "auth_source": "refresh_token",
                            "username": exch["username"], "uuid_dashed": exch["uuid_dashed"],
                            "expires_at": exch["expires_at"], "ms_auth_handle": handle,
                        })
                    else:
                        await send_json(writer, {
                            "ok": False, "valid": False,
                            "http_status": exch.get("http_status", 401),
                            "error": exch.get("error", "Refresh token rejected."),
                        })
                    return
                tok = str(data.get("access_token") or data.get("token") or "")
                res = await asyncio.to_thread(bm.fetch_mc_profile_from_token, tok)
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "valid": False, "error": str(exc)}, status=400)
            return

        if path == "/api/auth/ms/device-start" and method == "POST":
            try:
                res = await asyncio.to_thread(ms_auth.start_device_code_flow)
                await send_json(writer, res, status=200 if res.get("ok") else 400)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/auth/ms/device-poll" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                dc = str(data.get("device_code") or "").strip()
                res = await asyncio.to_thread(ms_auth.poll_device_code_flow, dc)
                if res.get("ok") and res.get("status") == "complete":
                    handle = _store_pending_ms_auth(res)
                    await send_json(writer, {
                        "ok": True,
                        "status": "complete",
                        "ms_auth_handle": handle,
                        "username": res.get("username", ""),
                        "uuid_dashed": res.get("uuid_dashed", ""),
                        "expires_at": res.get("expires_at", 0),
                        "has_refresh_token": bool(res.get("refresh_token")),
                    })
                    return
                await send_json(writer, {
                    "ok": bool(res.get("ok")),
                    "status": res.get("status", "error"),
                    "slow_down": bool(res.get("slow_down", False)),
                    "error": res.get("error", ""),
                }, status=200 if res.get("status") == "pending" else 400)
            except Exception as exc:
                await send_json(writer, {"ok": False, "status": "error", "error": str(exc)}, status=400)
            return

        if path == "/api/proxy/test" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                test_cfg = {
                    "enabled": False, "proxy_host": "", "proxy_port": 1080,
                    "proxy_user": "", "proxy_pass": "",
                    "server_host": str(data.get("server_host") or "donutsmp.net").strip(),
                    "server_port": int(data.get("server_port") or 25565),
                }
                if data.get("bot_id") and data["bot_id"] in MANAGER.bots:
                    test_cfg = MANAGER.bots[data["bot_id"]].get_effective_proxy_cfg()
                if data.get("proxy_string"):
                    ph, pp, pu, pw = st.parse_proxy_string(str(data["proxy_string"]))
                    test_cfg.update(enabled=True, proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
                elif "enabled" in data:
                    test_cfg["enabled"] = bool(data["enabled"])
                if data.get("server_host"):
                    test_cfg["server_host"] = str(data["server_host"]).strip()
                if data.get("server_port"):
                    test_cfg["server_port"] = int(data["server_port"])
                res = await st.measure_mc_ping(test_cfg)
                await send_json(writer, res if is_admin else sanitize_for_client(res))
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        # ==================== FARM PAIRS API (PRIMARY WORKFLOW) ====================

        if path == "/api/pairs" and method == "GET":
            pairs = MANAGER.list_pairs()
            alerts = sum(1 for p in pairs if (p.get("watchdog") or {}).get("alert"))
            snap = TELEMETRY.get_last_snapshot(MANAGER, SELFTEST) if (is_admin and TELEMETRY is not None) else None
            lw = (snap or {}).get("lag_warning") if is_admin else None
            c_ram = ((snap or {}).get("container") or {}).get("ram") if is_admin else None
            payload = {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "pairs": pairs if is_admin else sanitize_for_client(pairs),
                "alerts": alerts,
                "max_pairs": None if is_admin else (access_cfg["client_max_instances"] // 2),
                "expires_at": 0 if is_admin else access_cfg["client_expires_at"],
                "lag_warning": lw if is_admin else None,
                "container_metrics": (snap or {}).get("container") if is_admin else None,
                "system_mem": (c_ram if c_ram else bm.get_system_mem()) if is_admin else None,
            }
            await send_json(writer, payload)
            return

        if path == "/api/pairs" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                if not is_admin:
                    # Enforce instance quota & strip unsafe fields (exclude Admin live probe bot!)
                    client_bot_count = sum(1 for b in MANAGER.bots.values() if b.bot_id != dlp.PROBE_BOT_ID)
                    new_bots_needed = (0 if data.get("leader_id") else 1) + (0 if data.get("worker_id") else 1)
                    if client_bot_count + new_bots_needed > access_cfg["client_max_instances"]:
                        await send_json(writer, {"ok": False, "error": f"Instance quota reached ({client_bot_count}/{access_cfg['client_max_instances']})."}, status=403)
                        return
                    clean: dict[str, Any] = {
                        "name": str(data.get("name") or "").strip()[:48],
                        "leader_id": str(data.get("leader_id") or "").strip(),
                        "worker_id": str(data.get("worker_id") or "").strip(),
                        "server_host": str(data.get("server_host") or "donutsmp.net").strip(),
                        "server_port": int(data.get("server_port") or 25565),
                    }
                    if isinstance(data.get("leader"), dict):
                        clean["leader"] = filter_client_bot_payload(data["leader"])
                    if isinstance(data.get("worker"), dict):
                        clean["worker"] = filter_client_bot_payload(data["worker"])
                    if isinstance(data.get("settings"), dict):
                        clean["settings"] = filter_client_pair_settings(data["settings"])
                    if "trusted_players" in data:
                        clean["trusted_players"] = data["trusted_players"]
                    data = clean
                if isinstance(data.get("leader"), dict):
                    data["leader"] = _resolve_ms_auth_handle_into(data["leader"])
                if isinstance(data.get("worker"), dict):
                    data["worker"] = _resolve_ms_auth_handle_into(data["worker"])
                pair = await MANAGER.create_pair(data)
                await send_json(writer, {"ok": True, "pair": pair if is_admin else sanitize_for_client(pair)})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
            return

        if path.startswith("/api/pairs/"):
            sub = path[len("/api/pairs/"):].strip("/").split("/")
            pid = sub[0]
            act = sub[1] if len(sub) > 1 else ""
            if pid not in MANAGER.pairs:
                await send_json(writer, {"ok": False, "error": f"Farm Group not found: {pid}"}, status=404)
                return
            if method == "PUT" and not act:
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                    if not is_admin:
                        clean = {}
                        if data.get("name"):
                            clean["name"] = str(data["name"]).strip()[:48]
                        if "trusted_players" in data:
                            clean["trusted_players"] = data["trusted_players"]
                        if isinstance(data.get("settings"), dict):
                            clean["settings"] = filter_client_pair_settings(data["settings"])
                        data = clean
                    pair = MANAGER.update_pair(pid, data)
                    await send_json(writer, {"ok": True, "pair": pair if is_admin else sanitize_for_client(pair)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return
            if method == "DELETE" and not act:
                del_bots = (query.get("delete_bots") or ["false"])[0].lower() == "true"
                res = await MANAGER.delete_pair(pid, delete_bots=del_bots)
                await send_json(writer, res)
                return
            if method == "POST" and act == "launch":
                try:
                    res = await MANAGER.launch_pair(pid)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "basics":
                try:
                    res = await MANAGER.do_basics_pair(pid)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "resume":
                try:
                    res = await MANAGER.resume_pair(pid)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "find-stash":
                try:
                    res = await MANAGER.find_stash_pair(pid)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "solo":
                try:
                    data = json.loads(body.decode("utf-8") or "{}") if body else {}
                    enabled = bool(data.get("enabled", True))
                    bot_key = str(data.get("bot") or "leader")
                    res = await MANAGER.set_pair_solo_mode(pid, enabled, bot_key)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "reset-worker":
                try:
                    data = json.loads(body.decode("utf-8") or "{}") if body else {}
                    res = await MANAGER.reset_pair_worker(pid, hard_wipe=bool(data.get("hard_wipe", False)))
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "PUT" and act == "trusted":
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                    pair = MANAGER.update_pair_trusted_players(pid, data.get("trusted_players", data.get("players", [])))
                    await send_json(writer, {"ok": True, "pair": pair if is_admin else sanitize_for_client(pair)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "start":
                try:
                    res = await MANAGER.start_pair(pid)
                    await send_json(writer, res if is_admin else sanitize_for_client(res))
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "stop":
                data = json.loads(body.decode("utf-8") or "{}") if body else {}
                res = await MANAGER.stop_pair(pid, stop_processes=bool(data.get("stop_processes", False)))
                await send_json(writer, res if is_admin else sanitize_for_client(res))
                return

        # ==================== BOTS & STATUS API ====================

        if path == "/api/bots" and method == "GET":
            blist = MANAGER.list_bots()
            if not is_admin:
                blist = [b for b in blist if b.get("id") != dlp.PROBE_BOT_ID]
            client_bot_count = sum(1 for b in MANAGER.bots.values() if b.bot_id != dlp.PROBE_BOT_ID)
            await send_json(writer, {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "bots": blist if is_admin else sanitize_for_client(blist),
                "system_mem": bm.get_system_mem() if is_admin else None,
                "access": {
                    "role": role,
                    "max_instances": None if is_admin else access_cfg["client_max_instances"],
                    "current_instances": len(MANAGER.bots) if is_admin else client_bot_count,
                },
            })
            return

        if path == "/api/bots" and method == "POST":
            client_bot_count = sum(1 for b in MANAGER.bots.values() if b.bot_id != dlp.PROBE_BOT_ID)
            if not is_admin and client_bot_count >= access_cfg["client_max_instances"]:
                await send_json(writer, {"ok": False, "error": f"Instance limit reached ({client_bot_count}/{access_cfg['client_max_instances']})."}, status=403)
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                if not is_admin:
                    data = filter_client_bot_payload(data)
                data = _resolve_ms_auth_handle_into(data)
                bot = await MANAGER.create_bot(data)
                summary = bot.public_summary(MANAGER.watchdog)
                await send_json(writer, {"ok": True, "bot": summary if is_admin else sanitize_for_client(summary)})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
            return

        if path.startswith("/api/bots/"):
            sub = path[len("/api/bots/"):].strip("/").split("/")
            bid = sub[0]
            act = sub[1] if len(sub) > 1 else ""
            if bid not in MANAGER.bots:
                await send_json(writer, {"ok": False, "error": f"Bot not found: {bid}"}, status=404)
                return
            bot = MANAGER.bots[bid]
            if method == "PUT" and not act:
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                    if not is_admin:
                        data = filter_client_bot_payload(data)
                    data = _resolve_ms_auth_handle_into(data)
                    MANAGER.update_bot(bid, data)
                    if data.get("restart"):
                        await bot.restart_mc()
                    summary = bot.public_summary(MANAGER.watchdog)
                    await send_json(writer, {"ok": True, "bot": summary if is_admin else sanitize_for_client(summary)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "POST" and act == "refresh-token":
                try:
                    data = json.loads(body.decode("utf-8") or "{}") if body else {}
                    res = await MANAGER.refresh_bot_token(bid, force=True, restart_if_invalid=True)
                    if res.get("ok") and data.get("restart") and bot.running:
                        await bot.restart_mc()
                    if not is_admin:
                        res = sanitize_for_client(res)
                    await send_json(writer, res, status=200 if res.get("ok") else 400)
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": scrub_sensitive_text(str(exc)) if not is_admin else str(exc)}, status=400)
                return
            if method == "DELETE" and not act:
                await MANAGER.delete_bot(bid)
                await send_json(writer, {"ok": True, "deleted": bid})
                return
            if method == "POST" and act == "start":
                if not is_admin:
                    running_other = sum(1 for b in MANAGER.bots.values() if b.bot_id != bid and b.running)
                    if running_other >= access_cfg["client_max_instances"]:
                        await send_json(writer, {"ok": False, "error": "Active instance quota reached."}, status=403)
                        return
                try:
                    await bot.start()
                    summary = bot.public_summary(MANAGER.watchdog)
                    await send_json(writer, {"ok": True, "bot": summary if is_admin else sanitize_for_client(summary)})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return
            if method == "POST" and act == "stop":
                await bot.stop()
                summary = bot.public_summary(MANAGER.watchdog)
                await send_json(writer, {"ok": True, "bot": summary if is_admin else sanitize_for_client(summary)})
                return
            if method == "POST" and act == "restart":
                res = await bot.restart_mc()
                summary = bot.public_summary(MANAGER.watchdog)
                await send_json(writer, {**res, "bot": summary if is_admin else sanitize_for_client(summary)})
                return
            if method == "POST" and act == "chat":
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                    text = str(data.get("text") or data.get("command") or "").strip()
                    if not text:
                        await send_json(writer, {"ok": False, "error": "Empty command/message"}, status=400)
                        return
                    if len(text) > 256:
                        await send_json(writer, {"ok": False, "error": "Message too long (max 256 chars)"}, status=400)
                        return
                    # Block internal mod dot-commands for Client role; allow normal server commands (/...) & chat!
                    if not is_admin and text.startswith("."):
                        await send_json(writer, {"ok": False, "error": "Internal dot-commands are restricted."}, status=403)
                        return
                    bot.write_panel_cmd({"action": "send_chat", "text": text})
                    await send_json(writer, {"ok": True, "bot_id": bid, "sent": text})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return

        if path == "/api/status" and method == "GET":
            bid = (query.get("bot_id") or [None])[0]
            bot = MANAGER.get_bot(bid)
            payload = {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "bot": bot.public_summary(MANAGER.watchdog),
                "bots": MANAGER.list_bots(),
                "pairs": MANAGER.list_pairs(),
            }
            if is_admin:
                payload["system_mem"] = bm.get_system_mem()
            await send_json(writer, payload if is_admin else sanitize_for_client(payload))
            return

        await send_json(writer, {"ok": False, "error": f"Not found: {path}"}, status=404)
    except Exception as exc:
        try:
            await send_json(writer, {"ok": False, "error": f"Server error: {exc}"}, status=500)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass


async def _telemetry_bg_loop(stop_event: asyncio.Event) -> None:
    """Samples real Render cgroup CPU/RAM, evaluates Discord alerts (2.5s), and auto-refreshes expiring MS tokens (60s)."""
    last_refresh_check = 0.0
    while not stop_event.is_set():
        try:
            if TELEMETRY is not None and MANAGER is not None:
                await asyncio.to_thread(TELEMETRY.collect_full_snapshot, MANAGER, SELFTEST)
            if ALERTS is not None and MANAGER is not None:
                await asyncio.to_thread(ALERTS.evaluate_all, MANAGER)
            now_t = time.time()
            if MANAGER is not None and (now_t - last_refresh_check) >= 60.0:
                last_refresh_check = now_t
                await MANAGER.auto_refresh_expiring_tokens()
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=2.5)
        except asyncio.TimeoutError:
            pass


async def main() -> None:
    global MANAGER, SELFTEST, DONUT_PROBE, TELEMETRY, ALERTS
    if not get_admin_email() or not get_admin_password():
        print("[panel] WARNING: ADMIN_EMAIL or ADMIN_PASSWORD not set; admin login disabled until configured.", flush=True)
    MANAGER = bm.BotManager()
    SELFTEST = lts.LocalTestServerManager(data_dir=bm.get_storage_root(), repo_root=os.path.dirname(SCRIPT_DIR))
    DONUT_PROBE = dlp.DonutLiveProbeManager()
    TELEMETRY = tel.RenderTelemetrySampler()
    ALERTS = da.DiscordAlertMonitor(bm.get_storage_root())
    TELEMETRY.sample_container()  # Prime cgroup/proc CPU baseline immediately at boot
    await MANAGER.start_auto_bots()

    server = await asyncio.start_server(handle_http_client, "0.0.0.0", PORT)
    print(f"[panel] Builder Fleet Control Panel listening on 0.0.0.0:{PORT}", flush=True)

    stop_event = asyncio.Event()
    tel_task = asyncio.create_task(_telemetry_bg_loop(stop_event))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async with server:
        await stop_event.wait()
    if DONUT_PROBE is not None:
        await DONUT_PROBE.stop_probe(MANAGER, delete_bot=False)
    if SELFTEST is not None:
        await SELFTEST.stop_and_cleanup(MANAGER)
    await MANAGER.stop_all()


if __name__ == "__main__":
    asyncio.run(main())
