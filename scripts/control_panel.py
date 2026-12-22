#!/usr/bin/env python3
"""
Builder Multi-Bot Web Command Panel (Zero-dependency Python 3 stdlib asyncio).
- Manages 1..N live Minecraft 1.21.11 Fabric bots inside one Render service via BotManager
- Reverse-proxies /novnc/<bot_id>/* (HTTP with Connection: close + transparent WebSocket Upgrade)
- Controls per-bot movement, camera look, clicks, hotbar, and chat via xdotool
- Runs custom commands (/ping, /proxy, /status, /bots, /restart, or any in-game /command)
- Supports user-saved Custom Command Macros, Live Proxy Manager, and 300s streaming Mod/Schematic uploads
"""
import asyncio
import base64
import struct
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bot_manager as bm  # noqa: E402
import socks5_tunnel as st  # noqa: E402

PORT = int(os.environ.get("PORT", "10000"))
PANEL_DIR = os.environ.get("PANEL_DIR", "/app/panel")
BOOT_TIME = time.time()
SESSION_SECRET = secrets.token_bytes(32)

MANAGER: bm.BotManager | None = None

ALLOWED_KEYS = {
    "w": "w", "a": "a", "s": "s", "d": "d",
    "space": "space", "shift": "Shift_L", "ctrl": "Control_L",
    "e": "e", "esc": "Escape", "q": "q", "f": "f", "tab": "Tab",
    "1": "1", "2": "2", "3": "3", "4": "4", "5": "5",
    "6": "6", "7": "7", "8": "8", "9": "9",
}

DEFAULT_MACROS = [
    {"label": "Ping", "command": "/ping"},
    {"label": "Status", "command": "/status"},
    {"label": "Home 1", "command": "/home 1"},
    {"label": "Orders", "command": "/order"},
    {"label": "Balance", "command": "/bal"},
    {"label": "Dirt Test", "command": ".dirttest 12 3"},
    {"label": "Stop Dirt", "command": ".dirttest stop"},
]


def get_admin_email() -> str:
    return (os.environ.get("ADMIN_EMAIL") or "saimmajeed2010@gmail.com").strip().lower()


def get_admin_password() -> str:
    return (os.environ.get("ADMIN_PASSWORD") or "Mine123@").strip()


def get_panel_password() -> str:
    return (
        os.environ.get("CLIENT_PASSWORD")
        or os.environ.get("PANEL_PASSWORD")
        or os.environ.get("VNC_PASSWORD")
        or ""
    ).strip()


# --- Persistent Role & Quota Access Control (Admin vs Shared Client) ---
def _access_cfg_path() -> str:
    return os.path.join(bm.get_storage_root(), "access_control.json")


def _default_access_cfg() -> dict[str, Any]:
    env_pw = get_panel_password()
    try:
        env_max = max(0, min(20, int(os.environ.get("CLIENT_MAX_INSTANCES", "10"))))
    except ValueError:
        env_max = 10
    return {
        "client_enabled": True,
        "client_password": env_pw,
        "client_max_instances": env_max,
        "client_session_version": 1,
        "client_allow_logs": False,
        "client_allow_overnight": False,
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
    base["client_max_instances"] = max(0, min(20, int(base.get("client_max_instances", 10) or 0)))
    base["client_session_version"] = max(1, int(base.get("client_session_version", 1) or 1))
    base["client_enabled"] = bool(base.get("client_enabled", True))
    base["client_password"] = str(base.get("client_password") or "").strip()
    base["client_allow_logs"] = bool(base.get("client_allow_logs", False))
    base["client_allow_overnight"] = bool(base.get("client_allow_overnight", False))
    return base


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
    if "client_allow_logs" in cfg:
        cur["client_allow_logs"] = bool(cfg["client_allow_logs"])
    if "client_allow_overnight" in cfg:
        cur["client_allow_overnight"] = bool(cfg["client_allow_overnight"])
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


def make_session_token(password: str) -> str:
    return make_role_token("admin", password, 1)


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
    if tok:
        expected_admin = make_role_token("admin", get_admin_email() + ":" + get_admin_password(), 1)
        if hmac.compare_digest(tok, expected_admin):
            return "admin"
        cfg = load_access_cfg()
        if cfg["client_enabled"] and cfg["client_password"]:
            expected_client = make_role_token("client", cfg["client_password"], cfg["client_session_version"])
            if hmac.compare_digest(tok, expected_client):
                return "client"
    return None


def is_authenticated(headers: dict[str, str]) -> bool:
    return get_session_role(headers) is not None


_SENSITIVE_ASSET_RE = re.compile(
    r"([\w\-\.]+\.(?:jar|litematic|schem|schematic|nbt)|/(?:mods|schematics|corz-autobuilder|corzclient)[^\s\"']*|[\w.-]*corz[\w.-]*)",
    re.IGNORECASE,
)


def scrub_sensitive_text(text: str) -> str:
    if not text:
        return text
    return _SENSITIVE_ASSET_RE.sub("[protected]", str(text))


def sanitize_bot_summary_for_client(summary: dict[str, Any]) -> dict[str, Any]:
    out = dict(summary)
    if out.get("last_error"):
        out["last_error"] = scrub_sensitive_text(str(out["last_error"]))
    for k in ("game_dir", "mods_dir", "schematics_dir", "overnight_schematic"):
        out.pop(k, None)
    return out


# --- Macros Persistence ---
def _macros_path() -> str:
    return os.path.join(bm.get_storage_root(), "macros.json")


def load_macros() -> list[dict[str, str]]:
    p = _macros_path()
    if os.path.isfile(p):
        try:
            data = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return list(DEFAULT_MACROS)


def save_macros(macros: list[dict[str, str]]) -> list[dict[str, str]]:
    clean = []
    for m in macros[:30]:
        lbl = str(m.get("label", "")).strip()[:28]
        cmd = str(m.get("command", "")).strip()[:200]
        if lbl and cmd:
            clean.append({"label": lbl, "command": cmd})
    p = _macros_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(clean, f, indent=2)
    os.replace(p + ".tmp", p)
    return clean


# --- Shared Mods & Schematics File Manager ---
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
    return {"ok": True, "kind": kind, "deleted": safe_name}


# --- Per-Bot xdotool & Logs ---
def _run_xdotool(bot: bm.BotRuntime, args: list[str], timeout: float = 3.0) -> tuple[bool, str]:
    env = os.environ.copy()
    env["DISPLAY"] = bot.display
    try:
        res = subprocess.run(
            ["xdotool"] + args,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return res.returncode == 0, (res.stdout + res.stderr).strip()
    except FileNotFoundError:
        return False, "xdotool not installed"
    except Exception as exc:
        return False, str(exc)


def _focus_mc_window(bot: bm.BotRuntime) -> str | None:
    ok, out = _run_xdotool(bot, ["search", "--name", "Minecraft"])
    if ok and out:
        win_id = out.splitlines()[0].strip()
        if win_id:
            _run_xdotool(bot, ["windowactivate", win_id])
            _run_xdotool(bot, ["windowfocus", win_id])
            return win_id
    return None


async def handle_move_action(bot: bm.BotRuntime, payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action", "")).lower().strip()
    if action == "release_all":
        for k in list(bot.held_keys) + ["w", "a", "s", "d", "space", "Shift_L", "Control_L"]:
            _run_xdotool(bot, ["keyup", k])
        bot.held_keys.clear()
        return {"ok": True, "action": "release_all", "bot_id": bot.bot_id}

    _focus_mc_window(bot)

    if action in ("down", "up", "tap", "pulse"):
        key_name = str(payload.get("key", "")).lower().strip()
        xkey = ALLOWED_KEYS.get(key_name)
        if not xkey:
            return {"ok": False, "error": f"Unsupported key: {key_name}"}
        if action == "down":
            ok, msg = _run_xdotool(bot, ["keydown", xkey])
            if ok:
                bot.held_keys.add(xkey)
            return {"ok": ok, "key": key_name, "action": "down", "detail": msg}
        if action == "up":
            ok, msg = _run_xdotool(bot, ["keyup", xkey])
            bot.held_keys.discard(xkey)
            return {"ok": ok, "key": key_name, "action": "up", "detail": msg}
        if action == "tap":
            ok, msg = _run_xdotool(bot, ["key", "--delay", "40", xkey])
            return {"ok": ok, "key": key_name, "action": "tap", "detail": msg}
        if action == "pulse":
            dur_ms = max(50, min(3000, int(payload.get("duration_ms", 350))))
            ok, msg = _run_xdotool(bot, ["keydown", xkey])
            if ok:
                await asyncio.sleep(dur_ms / 1000.0)
                _run_xdotool(bot, ["keyup", xkey])
            return {"ok": ok, "key": key_name, "action": "pulse", "duration_ms": dur_ms, "detail": msg}

    if action == "click":
        btn = str(payload.get("button", "left")).lower()
        btn_num = "1" if btn == "left" else "3"
        ok, msg = _run_xdotool(bot, ["click", btn_num])
        return {"ok": ok, "action": "click", "button": btn, "detail": msg}

    if action == "click_at":
        w, h = bm.parse_resolution(bot.cfg.get("resolution"))
        x = max(0, min(w - 1, int(payload.get("x", 0))))
        y = max(0, min(h - 1, int(payload.get("y", 0))))
        btn = str(payload.get("button", "left")).lower()
        btn_num = "3" if btn == "right" else "1"
        ok, msg = _run_xdotool(bot, ["mousemove", "--sync", str(x), str(y), "click", btn_num])
        return {"ok": ok, "action": "click_at", "x": x, "y": y, "button": btn, "detail": msg}

    if action == "look":
        dx = max(-400, min(400, int(payload.get("dx", 0))))
        dy = max(-300, min(300, int(payload.get("dy", 0))))
        ok, msg = _run_xdotool(bot, ["mousemove_relative", "--", str(dx), str(dy)])
        return {"ok": ok, "action": "look", "dx": dx, "dy": dy, "detail": msg}

    return {"ok": False, "error": f"Unknown move action: {action}"}


def _placement_log_dir(bot: bm.BotRuntime) -> str:
    cfg_dir = os.path.join(bot.game_dir, "config", "corz-autobuilder")
    return cfg_dir if os.path.isdir(cfg_dir) else os.path.join(bot.game_dir, "corz-autobuilder")


def read_log_tail(
    bot: bm.BotRuntime,
    source: str = "all",
    lines: int = 100,
    file_name: str = "",
    start: int = -1,
    grep: str = "",
) -> list[str]:
    lines = max(1, min(4000, lines))
    if source == "placement_list":
        pdir = _placement_log_dir(bot)
        if not os.path.isdir(pdir):
            return []
        entries = []
        for fn in os.listdir(pdir):
            fp = os.path.join(pdir, fn)
            if os.path.isfile(fp) and fn.endswith(".log"):
                st = os.stat(fp)
                entries.append((st.st_mtime, fn, st.st_size))
        entries.sort(key=lambda x: x[0], reverse=True)
        return [
            f"{fn} | bytes={sz} | mtime={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(mt))}"
            for mt, fn, sz in entries[:lines]
        ]
    if source == "all":
        latest_p = os.path.join(bot.game_dir, "logs", "latest.log")
        stdout_p = os.path.join(bot.game_dir, "logs", "stdout.log")
        out: list[str] = []
        if os.path.isfile(latest_p):
            out = open(latest_p, "r", encoding="utf-8", errors="replace").read().splitlines()
        if not out and os.path.isfile(stdout_p):
            out = open(stdout_p, "r", encoding="utf-8", errors="replace").read().splitlines()
        elif os.path.isfile(stdout_p):
            st_lines = open(stdout_p, "r", encoding="utf-8", errors="replace").read().splitlines()[-30:]
            if st_lines:
                out = out[-(lines - len(st_lines)):] + ["--- JVM stdout ---"] + st_lines
        return out[-lines:]
    if source == "placement":
        cfg_p = os.path.join(bot.game_dir, "config", "corz-autobuilder", "placement-debug-latest.log")
        path = cfg_p if os.path.isfile(cfg_p) else os.path.join(bot.game_dir, "corz-autobuilder", "placement-debug-latest.log")
    elif source == "first_revert":
        cfg_p = os.path.join(bot.game_dir, "config", "corz-autobuilder", "placement-first-revert.log")
        path = cfg_p if os.path.isfile(cfg_p) else os.path.join(bot.game_dir, "corz-autobuilder", "placement-first-revert.log")
    elif source == "placement_prev":
        pdir = _placement_log_dir(bot)
        archives = []
        if os.path.isdir(pdir):
            for fn in os.listdir(pdir):
                if fn.startswith("placement-debug-20") and fn.endswith(".log"):
                    fp = os.path.join(pdir, fn)
                    if os.path.isfile(fp):
                        archives.append((os.path.getmtime(fp), fp))
        archives.sort(key=lambda x: x[0], reverse=True)
        path = archives[1][1] if len(archives) >= 2 else (archives[0][1] if archives else "")
    elif source == "placement_file":
        safe_name = (file_name or "").strip()
        if not safe_name or os.path.basename(safe_name) != safe_name or not safe_name.endswith(".log") or ".." in safe_name or "/" in safe_name or "\\" in safe_name:
            return []
        path = os.path.join(_placement_log_dir(bot), safe_name)
    elif source == "stdout":
        path = os.path.join(bot.game_dir, "logs", "stdout.log")
    else:
        path = os.path.join(bot.game_dir, "logs", "latest.log")
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.read().splitlines()
        if source == "chat":
            all_lines = [l for l in all_lines if any(k in l for k in ("[CHAT]", "[ACTIONBAR]", "[SERVER_CHAT]", "[DirtNavTest]", "ChatHud"))]
        if grep:
            needle = grep.lower()
            all_lines = [f"L{idx}: {l}" for idx, l in enumerate(all_lines) if needle in l.lower()]
        if start >= 0:
            return all_lines[start:start + lines]
        return all_lines[-lines:]
    except Exception:
        return []


async def send_ingame_chat(bot: bm.BotRuntime, message: str) -> dict[str, Any]:
    msg = (message or "").replace("\r", " ").replace("\n", " ").strip()
    if not msg:
        return {"ok": False, "error": "Empty message"}
    if len(msg) > 250:
        msg = msg[:250]

    before_chat = read_log_tail(bot, "chat", 5)
    before_tail = before_chat[-1] if before_chat else ""

    if not bot.mc_proc or bot.mc_proc.poll() is not None:
        reason = bot.last_error or "Minecraft process is not running"
        return {"ok": False, "error": f"Minecraft is NOT running ({reason}). Open Logs -> JVM stdout.log."}
    win_id = _focus_mc_window(bot)
    if not win_id:
        return {"ok": False, "error": "Minecraft window is not open yet (still loading or crashed). Check Logs -> Live Console."}
    ok1, err1 = _run_xdotool(bot, ["key", "--clearmodifiers", "t"])
    if not ok1:
        return {"ok": False, "error": f"Failed to open chat: {err1}"}
    await asyncio.sleep(0.12)
    ok2, err2 = _run_xdotool(bot, ["type", "--clearmodifiers", "--delay", "12", "--", msg], timeout=8.0)
    if not ok2:
        return {"ok": False, "error": f"Failed to type command: {err2}"}
    await asyncio.sleep(0.08)
    ok3, err3 = _run_xdotool(bot, ["key", "--clearmodifiers", "Return"])
    if not ok3:
        return {"ok": False, "error": f"Failed to submit chat: {err3}"}

    # Adaptive poll up to 2.0s for server chat or Action Bar response
    new_lines: list[str] = []
    for _ in range(13):
        await asyncio.sleep(0.15)
        after_chat = read_log_tail(bot, "chat", 20)
        if before_tail and before_tail in after_chat:
            idx = len(after_chat) - 1 - after_chat[::-1].index(before_tail)
            cand = after_chat[idx + 1:]
        else:
            cand = [l for l in after_chat if l not in before_chat]
        if cand:
            await asyncio.sleep(0.25)
            after_chat = read_log_tail(bot, "chat", 20)
            if before_tail and before_tail in after_chat:
                idx = len(after_chat) - 1 - after_chat[::-1].index(before_tail)
                new_lines = after_chat[idx + 1:]
            else:
                new_lines = [l for l in after_chat if l not in before_chat]
            break

    return {"ok": True, "sent": msg, "replies": new_lines}


async def handle_custom_command(bot: bm.BotRuntime, cmd_raw: str, force_ingame: bool = False) -> dict[str, Any]:
    assert MANAGER is not None
    cmd = (cmd_raw or "").strip()
    if not cmd:
        return {"ok": False, "error": "Command cannot be empty."}
    lower = cmd.lower()

    if not force_ingame:
        if lower == "/ping" or lower.startswith("/ping "):
            res = await st.measure_mc_ping(bot.get_effective_proxy_cfg())
            bot.last_ping = res
            in_game_replies: list[str] = []
            if "--ingame" in lower or "ingame" in lower:
                ig = await send_ingame_chat(bot, "/ping")
                in_game_replies = ig.get("replies", [])
            if res.get("ok"):
                slp = res.get("slp") or {}
                players_txt = f" | Players: {slp['players_online']}/{slp.get('players_max', '?')}" if slp.get("players_online") is not None else ""
                ver_txt = f" | Version: {slp['version']}" if slp.get("version") else ""
                summary = f"[{bot.bot_id}] PONG {res['ping_ms']} ms (connect {res['connect_ms']} ms) -> {res['target']} via {res['via']}{players_txt}{ver_txt}"
            else:
                summary = f"[{bot.bot_id}] PING FAILED -> {res.get('target')} via {res.get('via')}: {res.get('error')}"
            if in_game_replies:
                summary += "\n" + "\n".join(in_game_replies)
            return {"ok": bool(res.get("ok")), "type": "ping", "output": summary, "ping": res, "in_game_replies": in_game_replies}

        if lower == "/proxy" or lower.startswith("/proxy "):
            arg = cmd[6:].strip()
            if not arg or arg.lower() == "status":
                pub = st.safe_public_config(bot.get_effective_proxy_cfg())
                mode = f"ON ({pub['proxy_host']}:{pub['proxy_port']}, auth={'yes' if pub['proxy_user'] or pub['has_password'] else 'no'})" if pub["enabled"] else "OFF (Direct)"
                return {"ok": True, "type": "proxy", "output": f"[{bot.bot_id}] Proxy: {mode} -> Target: {pub['server_host']}:{pub['server_port']}", "proxy": pub}
            if arg.lower() in ("off", "disable", "direct"):
                MANAGER.update_bot_proxy(bot.bot_id, {"enabled": False})
                pub = st.safe_public_config(bot.get_effective_proxy_cfg())
                return {"ok": True, "type": "proxy", "output": f"[{bot.bot_id}] Proxy set to OFF (Direct). Run /restart to reconnect.", "proxy": pub}
            if arg.lower() == "test":
                res = await st.measure_mc_ping(bot.get_effective_proxy_cfg())
                bot.last_ping = res
                msg = f"[{bot.bot_id}] Proxy Test OK: {res['ping_ms']} ms via {res['via']}" if res.get("ok") else f"[{bot.bot_id}] Proxy Test FAILED: {res.get('error')}"
                return {"ok": bool(res.get("ok")), "type": "proxy_test", "output": msg, "ping": res}
            try:
                MANAGER.update_bot_proxy(bot.bot_id, {"proxy_string": arg, "enabled": True})
                pub = st.safe_public_config(bot.get_effective_proxy_cfg())
                return {"ok": True, "type": "proxy", "output": f"[{bot.bot_id}] Proxy updated to {pub['proxy_host']}:{pub['proxy_port']}. Run /restart to reconnect.", "proxy": pub}
            except Exception as exc:
                return {"ok": False, "type": "proxy", "output": f"Invalid proxy format: {exc}"}

        if lower == "/status":
            s = bot.public_summary()
            mode = f"SOCKS5 {s['proxy']['proxy_host']}:{s['proxy']['proxy_port']}" if s["proxy"]["enabled"] else "Direct"
            return {
                "ok": True,
                "type": "status",
                "output": f"[{bot.bot_id}] {s['username']} | MC: {'RUNNING' if s['mc_running'] else 'STOPPED'} (PID={s['mc_pid']}, RSS={s['rss_mb']} MB) | Target: {s['proxy']['server_host']}:{s['proxy']['server_port']} via {mode}",
            }

        if lower == "/bots":
            lines = []
            for b in MANAGER.list_bots():
                st_txt = "ONLINE" if b["mc_running"] else ("BOOTING" if b["running"] else "STOPPED")
                lines.append(f"- {b['id']} ({b['username']}) [{st_txt}] role={b['role'] or 'none'} RAM={b['rss_mb']}MB/{b['jvm_xmx']}")
            return {"ok": True, "type": "bots", "output": "\n".join(lines)}

        if lower == "/restart":
            r = await bot.restart_mc()
            return {"ok": r["ok"], "type": "restart", "output": r.get("message", "")}

        if lower == "/session":
            tok = bm.clean_mc_token(str(bot.cfg.get("access_token") or ""))
            if not tok or tok == "0":
                bot.session_status = {"state": "cracked", "checked_at": int(time.time())}
                return {"ok": True, "type": "session", "output": f"[{bot.bot_id}] Account mode: CRACKED / OFFLINE (no MSA token)."}
            prof = await asyncio.to_thread(bm.fetch_mc_profile_from_token, tok)
            if prof.get("ok"):
                bot.cfg["username"] = prof["username"]
                bot.cfg["uuid"] = prof["uuid_dashed"]
                bot.session_status = {"state": "valid", "username": prof["username"], "uuid": prof["uuid_dashed"], "http_status": 200, "checked_at": int(time.time())}
                bot.last_error = ""
                return {"ok": True, "type": "session", "output": f"[{bot.bot_id}] SESSION VALID -> {prof['username']} ({prof['uuid_dashed']}) [HTTP 200]", "profile": prof}
            bot.session_status = {"state": "invalid" if prof.get("http_status") in (401, 403, 404) else "unverified", "http_status": prof.get("http_status"), "error": prof.get("error"), "checked_at": int(time.time())}
            return {"ok": False, "type": "session", "output": f"[{bot.bot_id}] SESSION INVALID -> {prof.get('error')}", "profile": prof}

        if lower == "/help":
            return {
                "ok": True,
                "type": "help",
                "output": "Panel commands: /ping, /ping --ingame, /session, /proxy (status|off|test|host:port:user:pass), /status, /bots, /restart. Any other text or /command is sent straight into the selected bot's Minecraft chat.",
            }

    res = await send_ingame_chat(bot, cmd)
    if not res.get("ok"):
        return {"ok": False, "type": "ingame", "output": f"[{bot.bot_id}] Failed to send in-game: {res.get('error')}"}
    replies = res.get("replies") or []
    out_txt = f"[{bot.bot_id}] Sent: {cmd}"
    if replies:
        out_txt += "\n" + "\n".join(replies)
    return {"ok": True, "type": "ingame", "output": out_txt, "replies": replies}



# --- Native Play Mode: RFC 6455 WebSocket + Persistent `xdotool -` Input Stream ---
CODE_TO_XKEY: dict[str, str] = {
    **{f"Key{chr(c)}": chr(c).lower() for c in range(ord("A"), ord("Z") + 1)},
    **{f"Digit{d}": str(d) for d in range(10)},
    **{f"F{n}": f"F{n}" for n in range(1, 13)},
    "Space": "space", "ShiftLeft": "Shift_L", "ShiftRight": "Shift_R",
    "ControlLeft": "Control_L", "ControlRight": "Control_R",
    "AltLeft": "Alt_L", "AltRight": "Alt_R",
    "Tab": "Tab", "Enter": "Return", "NumpadEnter": "Return",
    "Backspace": "BackSpace", "Escape": "Escape",
    "ArrowUp": "Up", "ArrowDown": "Down", "ArrowLeft": "Left", "ArrowRight": "Right",
    "Slash": "slash", "Period": "period", "Comma": "comma",
    "Minus": "minus", "Equal": "equal", "Backquote": "grave",
    "BracketLeft": "bracketleft", "BracketRight": "bracketright",
    "Semicolon": "semicolon", "Quote": "apostrophe", "Backslash": "backslash",
}
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    try:
        hdr = await reader.readexactly(2)
    except Exception:
        return None
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > 65536:
        return None
    mask = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            data[i] ^= mask[i & 3]
    return opcode, bytes(data)


async def _ws_send_text(writer: asyncio.StreamWriter, text: str) -> None:
    payload = text.encode("utf-8")
    n = len(payload)
    if n < 126:
        hdr = struct.pack("!BB", 0x81, n)
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x81, 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x81, 127, n)
    writer.write(hdr + payload)
    await writer.drain()


async def _ws_send_binary(writer: asyncio.StreamWriter, payload: bytes, drain: bool = True) -> None:
    n = len(payload)
    if n < 126:
        hdr = bytes([0x82, n])
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x82, 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x82, 127, n)
    writer.write(hdr + payload)
    if drain or writer.transport.get_write_buffer_size() > 65536:
        await writer.drain()


DEFAULT_STREAM_FPS = max(5, min(30, int(os.environ.get("STREAM_FPS", "20") or "20")))
DEFAULT_STREAM_JPEG_Q = max(4, min(24, int(os.environ.get("STREAM_JPEG_Q", "16") or "16")))


class BotFrameGrabber:
    """Shared low-latency 25-30 FPS JPEG grabber per bot (flush_packets=1, zero batch drops)."""
    def __init__(self, bot: bm.BotRuntime) -> None:
        self.bot = bot
        self.latest_jpeg: bytes = b""
        self.seq: int = 0
        self.event = asyncio.Event()
        self.viewer_fps: dict[int, int] = {}
        self.task: asyncio.Task | None = None
        self.active_cfg: tuple[int, int, int] = (0, 0, 0)

    @property
    def viewers(self) -> int:
        return len(self.viewer_fps)

    def add_viewer(self, viewer_id: int, fps: int) -> None:
        self.viewer_fps[viewer_id] = max(5, min(30, fps))
        self.ensure_running()

    def remove_viewer(self, viewer_id: int) -> None:
        self.viewer_fps.pop(viewer_id, None)
        if self.viewer_fps:
            self.ensure_running()

    def target_fps(self) -> int:
        if not self.viewer_fps:
            return DEFAULT_STREAM_FPS
        return max(self.viewer_fps.values())

    def ensure_running(self) -> None:
        w, h = bm.parse_resolution(self.bot.cfg.get("resolution"))
        fps = self.target_fps()
        cfg = (w, h, fps)
        if self.task and not self.task.done() and self.active_cfg == cfg:
            return
        if self.task and not self.task.done():
            self.task.cancel()
        self.active_cfg = cfg
        self.task = asyncio.create_task(self._grab_loop(w, h, fps))

    async def _grab_loop(self, w: int, h: int, fps: int) -> None:
        import shutil
        if not shutil.which("ffmpeg"):
            return
        jpeg_q = str(min(20, DEFAULT_STREAM_JPEG_Q + 2)) if w >= 1000 else str(DEFAULT_STREAM_JPEG_Q)
        err_log_path = f"/tmp/ffmpeg_{self.bot.bot_id}.log"
        while self.viewers > 0:
            proc = None
            err_fp = None
            try:
                try:
                    err_fp = open(err_log_path, "ab")
                except Exception:
                    err_fp = None
                proc = await asyncio.create_subprocess_exec(
                    "ffmpeg", "-loglevel", "warning",
                    "-fflags", "nobuffer", "-flags", "low_delay",
                    "-f", "x11grab", "-draw_mouse", "1",
                    "-framerate", str(fps), "-video_size", f"{w}x{h}",
                    "-i", self.bot.display,
                    "-c:v", "mjpeg", "-q:v", jpeg_q, "-threads", "2",
                    "-flush_packets", "1", "-f", "mjpeg", "-",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=err_fp if err_fp is not None else asyncio.subprocess.DEVNULL,
                )
                assert proc.stdout is not None
                buf = bytearray()
                while self.viewers > 0:
                    chunk = await proc.stdout.read(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    # Extract latest complete JPEG in buffer cleanly (drops intermediate backlog frames automatically)
                    last_end = buf.rfind(b"\xff\xd9")
                    if last_end != -1:
                        start = buf.rfind(b"\xff\xd8", 0, last_end)
                        if start != -1:
                            self.latest_jpeg = bytes(buf[start:last_end + 2])
                            self.seq += 1
                            ev = self.event
                            self.event = asyncio.Event()
                            ev.set()
                        del buf[:last_end + 2]
                    elif len(buf) > 512 * 1024:
                        buf.clear()
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(0.4)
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
                if err_fp is not None:
                    try:
                        err_fp.close()
                    except Exception:
                        pass
            if self.viewers > 0:
                await asyncio.sleep(0.25)


FRAME_GRABBERS: dict[str, BotFrameGrabber] = {}


def get_frame_grabber(bot: bm.BotRuntime) -> BotFrameGrabber:
    g = FRAME_GRABBERS.get(bot.bot_id)
    if g is None or g.bot is not bot:
        g = BotFrameGrabber(bot)
        FRAME_GRABBERS[bot.bot_id] = g
    return g


async def handle_ws_video(
    bot: bm.BotRuntime,
    query: dict[str, list[str]],
    headers: dict[str, str],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """High-FPS low-latency pipelined WebSocket video stream (up to 30 FPS even across 300ms RTT)."""
    ws_key = headers.get("sec-websocket-key", "").strip()
    if not ws_key:
        await send_http_response(writer, 400, "Bad Request", b"Missing Sec-WebSocket-Key", "text/plain")
        return
    # Disable Nagle algorithm so small frames & ACKs never stall 40ms
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()

    try:
        req_fps = max(5, min(30, int((query.get("fps") or [str(DEFAULT_STREAM_FPS)])[0])))
    except Exception:
        req_fps = DEFAULT_STREAM_FPS
    min_frame_interval = 1.0 / float(req_fps)

    viewer_id = id(writer)
    grabber = get_frame_grabber(bot)
    grabber.add_viewer(viewer_id, req_fps)

    # Strict 3-frame end-to-end credit window (ACKed post-decode by browser):
    # Physically prevents Cloudflare/Render proxy bufferbloat (max ~100-200ms latency) while sustaining 15-30 FPS!
    max_credits = 3
    credits = asyncio.Semaphore(max_credits)
    in_flight = 0
    closed = asyncio.Event()

    async def read_acks() -> None:
        nonlocal in_flight
        try:
            while not closed.is_set():
                frame = await _ws_read_frame(reader)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    writer.write(struct.pack("!BB", 0x8A, len(payload)) + payload)
                    await writer.drain()
                elif opcode == 0x1:
                    if in_flight > 0:
                        in_flight -= 1
                        credits.release()
        except Exception:
            pass
        finally:
            closed.set()

    ack_task = asyncio.create_task(read_acks())
    last_sent_seq = -1
    last_send_ts = 0.0
    try:
        while not closed.is_set():
            try:
                await asyncio.wait_for(credits.acquire(), timeout=10.0)
            except asyncio.TimeoutError:
                continue
            in_flight += 1
            if closed.is_set():
                break
            # Drop stale frames cleanly if the client TCP write buffer is backed up
            if writer.transport.get_write_buffer_size() > 262144:
                in_flight -= 1
                credits.release()
                await asyncio.sleep(0.02)
                continue
            while not closed.is_set() and (grabber.seq == last_sent_seq or not grabber.latest_jpeg):
                ev = grabber.event
                try:
                    await asyncio.wait_for(ev.wait(), timeout=0.4)
                except asyncio.TimeoutError:
                    if grabber.latest_jpeg and last_sent_seq == -1:
                        break
            if closed.is_set():
                break
            now_ts = time.monotonic()
            if last_send_ts > 0.0 and (now_ts - last_send_ts) < (min_frame_interval * 0.85):
                wait_s = (min_frame_interval * 0.85) - (now_ts - last_send_ts)
                if wait_s > 0.002:
                    await asyncio.sleep(wait_s)
            jpg = grabber.latest_jpeg
            last_sent_seq = grabber.seq
            last_send_ts = time.monotonic()
            await _ws_send_binary(writer, jpg, drain=True)
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    except Exception:
        pass
    finally:
        closed.set()
        ack_task.cancel()
        grabber.remove_viewer(viewer_id)
        try:
            writer.close()
        except Exception:
            pass


async def handle_ws_input(
    bot: bm.BotRuntime,
    headers: dict[str, str],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    ws_key = headers.get("sec-websocket-key", "").strip()
    if not ws_key:
        await send_http_response(writer, 400, "Bad Request", b"Missing Sec-WebSocket-Key", "text/plain")
        return
    accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("utf-8")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("latin-1")
    writer.write(resp)
    await writer.drain()

    _focus_mc_window(bot)

    # Persistent `xdotool -` stdin pipe for <1ms zero-fork mouse-look & key streaming
    env = os.environ.copy()
    env["DISPLAY"] = bot.display
    xproc: subprocess.Popen | None = None
    try:
        xproc = subprocess.Popen(
            ["xdotool", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            bufsize=0,
        )
    except FileNotFoundError:
        xproc = None

    held_xkeys: set[str] = set()
    held_btns: set[int] = set()

    def send_x(cmd_line: str) -> None:
        if xproc and xproc.stdin and xproc.poll() is None:
            try:
                xproc.stdin.write((cmd_line + "\n").encode("utf-8"))
                xproc.stdin.flush()
            except Exception:
                pass

    await _ws_send_text(writer, json.dumps({"ok": True, "bot_id": bot.bot_id, "xdotool": xproc is not None}))

    try:
        while True:
            frame = await _ws_read_frame(reader)
            if frame is None:
                break
            opcode, payload = frame
            if opcode == 0x8:  # Close
                break
            if opcode == 0x9:  # Ping -> Pong
                writer.write(struct.pack("!BB", 0x8A, len(payload)) + payload)
                await writer.drain()
                continue
            if opcode != 0x1:
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except Exception:
                continue
            t = msg.get("t")
            if t == "m":  # Mouse relative move
                dx = max(-500, min(500, int(msg.get("dx", 0))))
                dy = max(-500, min(500, int(msg.get("dy", 0))))
                if dx or dy:
                    send_x(f"mousemove_relative -- {dx} {dy}")
            elif t == "md":  # Mouse down
                b = {0: 1, 1: 2, 2: 3}.get(int(msg.get("b", 0)))
                if b:
                    held_btns.add(b)
                    send_x(f"mousedown {b}")
            elif t == "mu":  # Mouse up
                b = {0: 1, 1: 2, 2: 3}.get(int(msg.get("b", 0)))
                if b:
                    held_btns.discard(b)
                    send_x(f"mouseup {b}")
            elif t == "wh":  # Scroll wheel (hotbar)
                dy = int(msg.get("dy", 0))
                if dy != 0:
                    send_x("click 4" if dy < 0 else "click 5")
            elif t == "kd":  # Key down
                xk = CODE_TO_XKEY.get(str(msg.get("c", "")))
                if xk and xk not in held_xkeys:
                    held_xkeys.add(xk)
                    send_x(f"keydown {xk}")
            elif t == "ku":  # Key up
                xk = CODE_TO_XKEY.get(str(msg.get("c", "")))
                if xk:
                    held_xkeys.discard(xk)
                    send_x(f"keyup {xk}")
            elif t == "rel":  # Release all
                for k in list(held_xkeys):
                    send_x(f"keyup {k}")
                for b in list(held_btns):
                    send_x(f"mouseup {b}")
                held_xkeys.clear()
                held_btns.clear()
    finally:
        for k in list(held_xkeys):
            send_x(f"keyup {k}")
        for b in list(held_btns):
            send_x(f"mouseup {b}")
        if xproc:
            try:
                if xproc.stdin:
                    xproc.stdin.close()
                xproc.terminate()
            except Exception:
                pass
        try:
            writer.close()
        except Exception:
            pass

# --- HTTP + Transparent WebSocket Helpers ---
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
    reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 413: "Payload Too Large", 500: "Internal Server Error"}.get(status, "OK")
    await send_http_response(writer, status, reason, json.dumps(data).encode("utf-8"), extra_headers=extra_headers)


async def handle_mjpeg_stream(
    bot: bm.BotRuntime,
    query: dict[str, list[str]],
    writer: asyncio.StreamWriter,
) -> None:
    """Push-stream Xvfb display as HTTP MJPEG from the shared BotFrameGrabber (native browser C++ decode, zero VNC/JS RTT cap)."""
    import shutil
    if not shutil.which("ffmpeg"):
        await send_http_response(writer, 503, "Service Unavailable", b"ffmpeg not installed", "text/plain")
        return
    try:
        fps = max(5, min(30, int((query.get("fps") or [str(DEFAULT_STREAM_FPS)])[0])))
    except Exception:
        fps = DEFAULT_STREAM_FPS
    min_frame_interval = 1.0 / float(fps)
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass

    viewer_id = id(writer)
    grabber = get_frame_grabber(bot)
    grabber.add_viewer(viewer_id, fps)

    hdrs = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
        "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
        "Pragma: no-cache\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: close\r\n\r\n"
    ).encode("utf-8")
    last_sent_seq = -1
    last_send_ts = 0.0
    try:
        writer.write(hdrs)
        await writer.drain()
        while True:
            while grabber.seq == last_sent_seq or not grabber.latest_jpeg:
                ev = grabber.event
                try:
                    await asyncio.wait_for(ev.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    if grabber.latest_jpeg and last_sent_seq == -1:
                        break
            now_ts = time.monotonic()
            if last_send_ts > 0.0 and (now_ts - last_send_ts) < (min_frame_interval * 0.85):
                wait_s = (min_frame_interval * 0.85) - (now_ts - last_send_ts)
                if wait_s > 0.002:
                    await asyncio.sleep(wait_s)
            jpg = grabber.latest_jpeg
            if not jpg:
                continue
            last_sent_seq = grabber.seq
            last_send_ts = time.monotonic()
            part_hdr = (
                f"--frame\r\n"
                f"Content-Type: image/jpeg\r\n"
                f"Content-Length: {len(jpg)}\r\n\r\n"
            ).encode("ascii")
            writer.write(part_hdr + jpg + b"\r\n")
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    except Exception:
        pass
    finally:
        grabber.remove_viewer(viewer_id)
        try:
            writer.close()
        except Exception:
            pass


async def proxy_to_novnc(
    novnc_port: int,
    method: str,
    upstream_target: str,
    http_ver: str,
    headers: dict[str, str],
    raw_header_lines: list[bytes],
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
) -> None:
    is_ws = headers.get("upgrade", "").lower() == "websocket"
    try:
        u_reader, u_writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", novnc_port), timeout=5.0
        )
    except Exception as exc:
        await send_http_response(
            c_writer, 502, "Bad Gateway",
            f"noVNC backend (:{novnc_port}) unavailable: {exc}".encode("utf-8"),
            content_type="text/plain; charset=utf-8",
        )
        return

    req_head = f"{method} {upstream_target} {http_ver}\r\n".encode("latin-1")
    for line in raw_header_lines:
        low = line.lower()
        if low.startswith(b"host:"):
            req_head += f"Host: 127.0.0.1:{novnc_port}\r\n".encode("latin-1")
        elif not is_ws and low.startswith(b"connection:"):
            continue
        else:
            req_head += line + b"\r\n"
    if not is_ws:
        req_head += b"Connection: close\r\n"
    req_head += b"\r\n"
    u_writer.write(req_head)
    await u_writer.drain()

    if is_ws:
        await asyncio.gather(st.pipe(c_reader, u_writer), st.pipe(u_reader, c_writer))
    else:
        await st.pipe(u_reader, c_writer)
        try:
            u_writer.close()
        except Exception:
            pass


async def stream_upload_to_disk(reader: asyncio.StreamReader, content_len: int, dest_path: str) -> int:
    tmp_path = dest_path + ".tmp"
    remaining = content_len
    written = 0
    try:
        with open(tmp_path, "wb") as f:
            while remaining > 0:
                chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout=300.0)
                if not chunk:
                    raise EOFError("Client disconnected during upload")
                f.write(chunk)
                remaining -= len(chunk)
                written += len(chunk)
        os.replace(tmp_path, dest_path)
        return written
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        raise


async def handle_http_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    assert MANAGER is not None
    try:
        req_line_b = await asyncio.wait_for(reader.readline(), timeout=15.0)
        if not req_line_b:
            writer.close()
            return
        req_line = req_line_b.decode("latin-1").strip()
        parts = req_line.split(" ", 2)
        if len(parts) != 3:
            await send_http_response(writer, 400, "Bad Request", b"Bad Request", "text/plain")
            return
        method, raw_target, http_ver = parts

        headers: dict[str, str] = {}
        raw_header_lines: list[bytes] = []
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not line or line in (b"\r\n", b"\n"):
                break
            clean = line.rstrip(b"\r\n")
            raw_header_lines.append(clean)
            if b":" in clean:
                k, v = clean.decode("latin-1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urlparse(raw_target)
        path = parsed.path
        query = parse_qs(parsed.query)
        content_len = int(headers.get("content-length", "0") or "0")

        # 1. Public health check
        if path == "/health":
            await send_json(writer, {"ok": True, "uptime_s": int(time.time() - BOOT_TIME), "bots": len(MANAGER.bots)})
            return

        # 2. Auth endpoints (read small JSON body)
        if path == "/api/auth-status":
            role = get_session_role(headers)
            cfg = load_access_cfg()
            payload = {
                "auth_required": True,
                "authenticated": role is not None,
                "role": role,
                "current_instances": len(MANAGER.bots) if MANAGER else 0,
                "max_instances": None if role == "admin" else cfg["client_max_instances"],
                "allow_logs": True if role == "admin" else cfg["client_allow_logs"],
                "allow_overnight": True if role == "admin" else cfg["client_allow_overnight"],
            }
            await send_json(writer, payload)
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
            if em and pw and hmac.compare_digest(em, get_admin_email()) and hmac.compare_digest(pw, get_admin_password()):
                tok = make_role_token("admin", get_admin_email() + ":" + get_admin_password(), 1)
                cookie = f"builder_panel_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                await send_json(writer, {"ok": True, "role": "admin"}, extra_headers=[("Set-Cookie", cookie)])
            else:
                await send_json(writer, {"ok": False, "error": "Invalid credentials"}, status=401)
            return

        if path == "/api/login" and method == "POST":
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0) if (0 < content_len <= 65536) else b""
            data = json.loads(body.decode("utf-8") or "{}")
            supplied = str(data.get("password", "")).strip()
            cfg = load_access_cfg()
            if supplied and cfg["client_enabled"] and cfg["client_password"] and hmac.compare_digest(supplied, cfg["client_password"]):
                tok = make_role_token("client", cfg["client_password"], cfg["client_session_version"])
                cookie = f"builder_panel_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                await send_json(writer, {"ok": True, "role": "client", "max_instances": cfg["client_max_instances"]}, extra_headers=[("Set-Cookie", cookie)])
            else:
                await send_json(writer, {"ok": False, "error": "Invalid panel password"}, status=401)
            return

        # 3. Main Dashboard HTML
        if path in ("/", "/index.html") and method == "GET":
            idx = os.path.join(PANEL_DIR, "index.html")
            if os.path.isfile(idx):
                await send_http_response(writer, 200, "OK", open(idx, "rb").read(), "text/html; charset=utf-8")
            else:
                await send_http_response(writer, 404, "Not Found", b"Panel HTML missing", "text/plain")
            return

        # 4. Auth Gate for everything else
        role = get_session_role(headers)
        if not role:
            await send_json(writer, {"ok": False, "error": "Authentication required"}, status=401)
            return
        is_admin = (role == "admin")
        access_cfg = load_access_cfg()

        # 5. Streaming File Upload (ADMIN ONLY — strictly blocks shared client from jars/schematics)
        if path == "/api/files/upload" and method == "POST":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
            if content_len <= 0 or content_len > 150 * 1024 * 1024:
                await send_json(writer, {"ok": False, "error": "File size must be between 1 byte and 150 MB"}, status=413)
                return
            try:
                kind = (query.get("kind") or [""])[0]
                fname = (query.get("name") or [""])[0]
                safe_name, dest_path = validate_upload_target(kind, fname)
                written = await stream_upload_to_disk(reader, content_len, dest_path)
                await send_json(writer, {"ok": True, "kind": kind, "name": safe_name, "size_bytes": written})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        # 5a. High-FPS Push MJPEG Stream (/api/stream/<bot_id>)
        if path.startswith("/api/stream/") and method == "GET":
            bid = path[len("/api/stream/"):].strip("/")
            bot = MANAGER.get_bot(bid or None)
            await handle_mjpeg_stream(bot, query, writer)
            return

        # 5b-v. High-FPS Pipelined WebSocket Video Stream (/ws/video/<bot_id>?fps=30)
        if path.startswith("/ws/video/"):
            bid = path[len("/ws/video/"):].strip("/")
            bot = MANAGER.get_bot(bid or None)
            await handle_ws_video(bot, query, headers, reader, writer)
            return

        # 5b. Native Play Mode WebSocket (/ws/input/<bot_id>)
        if path.startswith("/ws/input/"):
            bid = path[len("/ws/input/"):].strip("/")
            bot = MANAGER.get_bot(bid or None)
            await handle_ws_input(bot, headers, reader, writer)
            return

        # 6. Per-Bot noVNC Reverse Proxy: /novnc/<bot_id>/<rest> (or legacy /novnc/<rest>)
        if path.startswith("/novnc/"):
            rest = raw_target[len("/novnc/"):]
            seg = rest.split("/", 1)[0].split("?", 1)[0]
            if seg in MANAGER.bots:
                bot = MANAGER.bots[seg]
                upstream = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
            else:
                bot = MANAGER.get_bot()
                upstream = "/" + rest
            override_port = os.environ.get("NOVNC_INTERNAL_PORT_OVERRIDE")
            novnc_port = int(override_port) if override_port else bot.novnc_port
            await proxy_to_novnc(novnc_port, method, upstream, http_ver, headers, raw_header_lines, reader, writer)
            return

        # Read standard JSON body for remaining API endpoints
        body = b""
        if content_len > 0:
            if content_len > 1024 * 1024:
                await send_json(writer, {"ok": False, "error": "Payload too large"}, status=413)
                return
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0)

        # --- HIDDEN ADMIN ACCESS CONTROL (returns 404 to non-admins) ---
        if path == "/api/admin/access" and method == "GET":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": f"Not found: {path}"}, status=404)
                return
            files_info = list_managed_files()
            await send_json(writer, {
                "ok": True,
                "config": {
                    "client_enabled": access_cfg["client_enabled"],
                    "client_password_set": bool(access_cfg["client_password"]),
                    "client_max_instances": access_cfg["client_max_instances"],
                    "client_session_version": access_cfg["client_session_version"],
                    "client_allow_logs": access_cfg["client_allow_logs"],
                    "client_allow_overnight": access_cfg["client_allow_overnight"],
                },
                "stats": {
                    "current_instances": len(MANAGER.bots),
                    "running_instances": sum(1 for b in MANAGER.bots.values() if b.mc_proc and b.mc_proc.poll() is None),
                    "mods_count": len(files_info.get("mods", [])),
                    "schematics_count": len(files_info.get("schematics", [])),
                },
            })
            return

        if path == "/api/admin/access" and method == "POST":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": f"Not found: {path}"}, status=404)
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                updated = save_access_cfg(data)
                await send_json(writer, {
                    "ok": True,
                    "config": {
                        "client_enabled": updated["client_enabled"],
                        "client_password_set": bool(updated["client_password"]),
                        "client_max_instances": updated["client_max_instances"],
                        "client_session_version": updated["client_session_version"],
                        "client_allow_logs": updated["client_allow_logs"],
                        "client_allow_overnight": updated["client_allow_overnight"],
                    },
                })
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/admin/revoke-client" and method == "POST":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": f"Not found: {path}"}, status=404)
                return
            updated = save_access_cfg({"_revoke_client": True})
            await send_json(writer, {"ok": True, "client_session_version": updated["client_session_version"]})
            return

        # --- OVERNIGHT 2-BOT LOCAL LAN WORLD ---
        if path == "/api/overnight/status" and method == "GET":
            if not is_admin and not access_cfg["client_allow_overnight"]:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
            await send_json(writer, {
                "ok": True,
                "lan_running": MANAGER.lan_server.is_running(),
                "port": MANAGER.lan_server.port,
                "telemetry": MANAGER.get_overnight_telemetry(),
            })
            return

        if path == "/api/overnight/start" and method == "POST":
            if not is_admin and not access_cfg["client_allow_overnight"]:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                res = await MANAGER.start_overnight_2bot(
                    schematic=str(data.get("schematic") or ""),
                    build_layers=int(data.get("build_layers") or 30),
                    bot_xmx=str(data.get("bot_xmx") or "4G"),
                )
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/overnight/stop" and method == "POST":
            if not is_admin and not access_cfg["client_allow_overnight"]:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
            res = await MANAGER.stop_overnight_2bot()
            await send_json(writer, res)
            return

        # --- ONE-CLICK LIVE SERVER 2-BOT AUTO-ALIGN & LAUNCH ---
        if path == "/api/autobuild/launch" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                action = str(data.get("action") or "start").strip().lower()
                schematic = str(data.get("schematic") or "").strip()
                req_leader = str(data.get("leader_id") or "").strip()
                req_worker = str(data.get("worker_id") or "").strip()

                all_bots = list(MANAGER.bots.values())
                running_bots = [b for b in all_bots if b.mc_proc and b.mc_proc.poll() is None]

                def pick_leader():
                    if req_leader and req_leader in MANAGER.bots:
                        return MANAGER.bots[req_leader]
                    for b in running_bots:
                        if (b.cfg.get("role") or "").lower() == "leader":
                            return b
                    return running_bots[0] if running_bots else (all_bots[0] if all_bots else None)

                leader = pick_leader()

                def pick_worker():
                    if req_worker and req_worker in MANAGER.bots and (not leader or req_worker != leader.bot_id):
                        return MANAGER.bots[req_worker]
                    for b in running_bots:
                        if leader and b.bot_id == leader.bot_id:
                            continue
                        if (b.cfg.get("role") or "").lower() == "worker":
                            return b
                    for b in running_bots:
                        if not leader or b.bot_id != leader.bot_id:
                            return b
                    for b in all_bots:
                        if not leader or b.bot_id != leader.bot_id:
                            return b
                    return None

                worker = pick_worker()
                if not leader or not worker:
                    await send_json(writer, {
                        "ok": False,
                        "error": "Need at least 2 bot instances configured (1 Leader + 1 Worker).",
                    }, status=400)
                    return

                if not leader.mc_proc or leader.mc_proc.poll() is not None:
                    await send_json(writer, {
                        "ok": False,
                        "error": f"Leader bot '{leader.username}' is not running. Start both bots and join the server first.",
                    }, status=400)
                    return
                if not worker.mc_proc or worker.mc_proc.poll() is not None:
                    await send_json(writer, {
                        "ok": False,
                        "error": f"Worker bot '{worker.username}' is not running. Start both bots and join the server first.",
                    }, status=400)
                    return

                if action == "stop":
                    l_res = await send_ingame_chat(leader, ".corz stop")
                    w_res = await send_ingame_chat(worker, ".corz stop")
                    await send_json(writer, {
                        "ok": bool(l_res.get("ok") and w_res.get("ok")),
                        "action": "stop",
                        "leader": leader.username,
                        "worker": worker.username,
                        "leader_res": l_res,
                        "worker_res": w_res,
                    })
                    return

                # Update saved panel roles so badges reflect Leader + Worker cleanly
                try:
                    MANAGER.update_bot(leader.bot_id, {"role": "leader"})
                    MANAGER.update_bot(worker.bot_id, {"role": "worker"})
                except Exception:
                    pass

                leader_cmd = f".corz leader {schematic}".strip() if schematic else ".corz leader"
                l_res = await send_ingame_chat(leader, leader_cmd)
                if not l_res.get("ok"):
                    await send_json(writer, {
                        "ok": False,
                        "error": f"Failed to trigger Leader '{leader.username}': {l_res.get('error')}",
                        "leader_res": l_res,
                    }, status=400)
                    return

                # Give Leader 3.0s to finish async schematic load, auto-align, and bind TCP host
                await asyncio.sleep(3.0)
                w_res = await send_ingame_chat(worker, ".corz worker 127.0.0.1 2")
                if not w_res.get("ok"):
                    await send_json(writer, {
                        "ok": False,
                        "error": f"Leader '{leader.username}' started, but Worker '{worker.username}' failed: {w_res.get('error')}",
                        "leader": leader.username,
                        "worker": worker.username,
                        "leader_res": l_res,
                        "worker_res": w_res,
                    }, status=400)
                    return

                resp_obj = {
                    "ok": True,
                    "action": "start",
                    "leader": leader.username,
                    "worker": worker.username,
                }
                if is_admin:
                    resp_obj["leader_cmd"] = leader_cmd
                    resp_obj["worker_cmd"] = ".corz worker 127.0.0.1 2"
                    resp_obj["leader_res"] = l_res
                    resp_obj["worker_res"] = w_res
                await send_json(writer, resp_obj)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        # --- TOKEN / SESSION VALIDATION (Fabric-Session-Login Mojang profile flow) ---
        if path == "/api/token/validate" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                tok = str(data.get("access_token") or data.get("token") or "")
                res = await asyncio.to_thread(bm.fetch_mc_profile_from_token, tok)
                await send_json(writer, res, status=200)
            except Exception as exc:
                await send_json(writer, {"ok": False, "valid": False, "error": str(exc)}, status=400)
            return

        # --- MULTI-BOT ROUTES ---
        if path == "/api/bots" and method == "GET":
            bot_list = MANAGER.list_bots()
            if not is_admin:
                bot_list = [sanitize_bot_summary_for_client(b) for b in bot_list]
            await send_json(writer, {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "bots": bot_list,
                "system_mem": bm.get_system_mem(),
                "access": {
                    "role": role,
                    "max_instances": None if is_admin else access_cfg["client_max_instances"],
                    "current_instances": len(MANAGER.bots),
                },
            })
            return

        if path == "/api/bots/bulk" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                action = str(data.get("action") or "").strip().lower()
                bot_ids = [str(x) for x in (data.get("bot_ids") or []) if str(x) in MANAGER.bots]
                if not bot_ids:
                    await send_json(writer, {"ok": False, "error": "No valid bots selected"}, status=400)
                    return
                results = []
                if action == "start":
                    if not is_admin:
                        already_running = {b.bot_id for b in MANAGER.bots.values() if b.running}
                        projected = len(already_running.union(bot_ids))
                        if projected > access_cfg["client_max_instances"]:
                            await send_json(
                                writer,
                                {"ok": False, "error": f"Bulk start exceeds allowed limit ({projected}/{access_cfg['client_max_instances']})."},
                                status=403,
                            )
                            return
                    for bid in bot_ids:
                        try:
                            await MANAGER.bots[bid].start()
                            results.append({"id": bid, "ok": True})
                        except Exception as exc:
                            results.append({"id": bid, "ok": False, "error": str(exc)})
                        await asyncio.sleep(0.25)
                elif action == "stop":
                    for bid in bot_ids:
                        try:
                            await MANAGER.bots[bid].stop()
                            results.append({"id": bid, "ok": True})
                        except Exception as exc:
                            results.append({"id": bid, "ok": False, "error": str(exc)})
                elif action == "restart":
                    for bid in bot_ids:
                        try:
                            await MANAGER.bots[bid].restart_mc()
                            results.append({"id": bid, "ok": True})
                        except Exception as exc:
                            results.append({"id": bid, "ok": False, "error": str(exc)})
                        await asyncio.sleep(0.25)
                elif action == "command":
                    cmd_str = str(data.get("command") or "").strip()
                    in_game = bool(data.get("in_game", False))
                    if not cmd_str:
                        await send_json(writer, {"ok": False, "error": "Command required"}, status=400)
                        return
                    for bid in bot_ids:
                        res = await handle_custom_command(MANAGER.bots[bid], cmd_str, force_ingame=in_game)
                        results.append({"id": bid, "ok": bool(res.get("ok")), "output": scrub_sensitive_text(str(res.get("output", ""))) if not is_admin else res.get("output", "")})
                else:
                    await send_json(writer, {"ok": False, "error": f"Unknown bulk action: {action}"}, status=400)
                    return
                await send_json(writer, {"ok": True, "action": action, "count": len(results), "results": results})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/bots" and method == "POST":
            if not is_admin and len(MANAGER.bots) >= access_cfg["client_max_instances"]:
                await send_json(
                    writer,
                    {"ok": False, "error": f"Instance limit reached ({len(MANAGER.bots)}/{access_cfg['client_max_instances']} allowed)."},
                    status=403,
                )
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                bot = await MANAGER.create_bot(data)
                await send_json(writer, {"ok": True, "bot": bot.public_summary()})
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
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
                    old_res = bm.parse_resolution(bot.cfg.get("resolution"))
                    MANAGER.update_bot(bid, data)
                    new_res = bm.parse_resolution(bot.cfg.get("resolution"))
                    if data.get("restart"):
                        if old_res != new_res and bot.running:
                            await bot.stop()
                            await bot.start()
                        else:
                            await bot.restart_mc()
                    await send_json(writer, {"ok": True, "bot": bot.public_summary()})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return
            if method == "DELETE" and not act:
                try:
                    await MANAGER.delete_bot(bid)
                    await send_json(writer, {"ok": True, "deleted": bid})
                except Exception as exc:
                    await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
                return
            if method == "POST" and act == "start":
                if not is_admin:
                    running_other = sum(1 for b in MANAGER.bots.values() if b.bot_id != bid and b.running)
                    if running_other >= access_cfg["client_max_instances"]:
                        await send_json(
                            writer,
                            {"ok": False, "error": f"Active instance limit reached ({running_other}/{access_cfg['client_max_instances']} allowed)."},
                            status=403,
                        )
                        return
                await bot.start()
                await send_json(writer, {"ok": True, "bot": bot.public_summary()})
                return
            if method == "POST" and act == "stop":
                await bot.stop()
                await send_json(writer, {"ok": True, "bot": bot.public_summary()})
                return
            if method == "POST" and act == "restart":
                res = await bot.restart_mc()
                await send_json(writer, {**res, "bot": bot.public_summary()})
                return

        # Helper to resolve selected bot_id from query or JSON body
        def resolve_bot(data_obj: dict[str, Any] | None = None) -> bm.BotRuntime:
            bid = (query.get("bot_id") or [None])[0]
            if not bid and data_obj:
                bid = data_obj.get("bot_id")
            return MANAGER.get_bot(bid)

        if path == "/api/status" and method == "GET":
            bot = resolve_bot()
            await send_json(writer, {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "bot": bot.public_summary(),
                "bots": MANAGER.list_bots(),
                "system_mem": bm.get_system_mem(),
            })
            return

        if path == "/api/move" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            bot = resolve_bot(data)
            res = await handle_move_action(bot, data)
            await send_json(writer, res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/command" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            bot = resolve_bot(data)
            res = await handle_custom_command(bot, str(data.get("command", "")), force_ingame=bool(data.get("in_game", False)))
            await send_json(writer, res)
            return

        if path == "/api/proxy" and method == "GET":
            bot = resolve_bot()
            await send_json(writer, {"ok": True, "bot_id": bot.bot_id, "proxy": st.safe_public_config(bot.get_effective_proxy_cfg())})
            return

        if path == "/api/proxy" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                bot = resolve_bot(data)
                MANAGER.update_bot_proxy(bot.bot_id, data)
                restarted = await bot.restart_mc() if data.get("reconnect") else None
                await send_json(writer, {
                    "ok": True,
                    "bot_id": bot.bot_id,
                    "proxy": st.safe_public_config(bot.get_effective_proxy_cfg()),
                    "reconnect": restarted,
                })
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/proxy/test" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            bot = resolve_bot(data)
            test_cfg = bot.get_effective_proxy_cfg()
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
            await send_json(writer, res)
            return

        if path == "/api/macros" and method == "GET":
            await send_json(writer, {"ok": True, "macros": load_macros()})
            return

        if path == "/api/macros" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            macros = save_macros(data.get("macros") or [])
            await send_json(writer, {"ok": True, "macros": macros})
            return

        if path == "/api/files" and method == "GET":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
            await send_json(writer, {"ok": True, **list_managed_files()})
            return

        if path == "/api/files/delete" and method == "POST":
            if not is_admin:
                await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                return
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
            bot = resolve_bot()
            src_kind = (query.get("source") or ["latest"])[0]
            if not is_admin:
                if not access_cfg["client_allow_logs"] or src_kind != "chat":
                    await send_json(writer, {"ok": False, "error": "Access denied"}, status=403)
                    return
            ln = int((query.get("lines") or ["100"])[0])
            fn = "" if not is_admin else (query.get("file") or [""])[0]
            st_raw = (query.get("start") or ["-1"])[0]
            st_idx = int(st_raw) if st_raw.lstrip("-").isdigit() else -1
            gr = (query.get("grep") or [""])[0]
            lines = read_log_tail(bot, src_kind, ln, file_name=fn, start=st_idx, grep=gr)
            if not is_admin:
                lines = [scrub_sensitive_text(l) for l in lines]
            await send_json(writer, {
                "ok": True,
                "bot_id": bot.bot_id,
                "source": src_kind,
                "lines": lines,
            })
            return

        if path == "/api/restart" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}") if body else {}
            bot = resolve_bot(data)
            res = await bot.restart_mc()
            await send_json(writer, res)
            return

        await send_json(writer, {"ok": False, "error": f"Not found: {path}"}, status=404)
    except Exception as exc:
        try:
            await send_json(writer, {"ok": False, "error": str(exc)}, status=500)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass


async def main() -> None:
    global MANAGER
    MANAGER = bm.BotManager()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _on_signal() -> None:
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _on_signal)
        except NotImplementedError:
            pass

    if os.environ.get("SKIP_AUTO_START_BOTS", "false").lower() != "true":
        await MANAGER.start_auto_bots()

    server = await asyncio.start_server(handle_http_client, "0.0.0.0", PORT)
    pw_state = "password-protected" if get_panel_password() else "NO PASSWORD SET (set PANEL_PASSWORD)"
    print(f"[control-panel] Builder Multi-Bot Command Panel listening on 0.0.0.0:{PORT} ({pw_state})", flush=True)
    async with server:
        await stop_event.wait()
    await MANAGER.stop_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
