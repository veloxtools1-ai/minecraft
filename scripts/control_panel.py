#!/usr/bin/env python3
"""
CorzClient Render Command Panel (Zero-dependency Python 3 stdlib asyncio).
- Serves the dark-mode web dashboard on 0.0.0.0:$PORT
- Reverse-proxies /novnc/* (HTTP + WebSocket) to local websockify on 127.0.0.1:6080
- Controls Minecraft movement, camera look, clicks, hotbar, and chat via xdotool
- Runs custom commands (/ping, /proxy, /status, /restart, or any in-game /command)
- Manages live SOCKS5 proxy switching, testing, and bot reconnects without logging secrets
"""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import socks5_tunnel as st  # noqa: E402

PORT = int(os.environ.get("PORT", "10000"))
NOVNC_HOST = "127.0.0.1"
NOVNC_PORT = int(os.environ.get("NOVNC_INTERNAL_PORT", "6080"))
MC_DIR = os.environ.get("MC_DIR", "/app/minecraft")
PANEL_DIR = os.environ.get("PANEL_DIR", "/app/panel")
DISPLAY = os.environ.get("DISPLAY", ":99")
BOOT_TIME = time.time()

SESSION_SECRET = secrets.token_bytes(32)
LAST_PING: dict[str, Any] = {}
HELD_KEYS: set[str] = set()

ALLOWED_KEYS = {
    "w": "w",
    "a": "a",
    "s": "s",
    "d": "d",
    "space": "space",
    "shift": "Shift_L",
    "ctrl": "Control_L",
    "e": "e",
    "esc": "Escape",
    "q": "q",
    "f": "f",
    "tab": "Tab",
    "1": "1", "2": "2", "3": "3", "4": "4", "5": "5",
    "6": "6", "7": "7", "8": "8", "9": "9",
}


def get_panel_password() -> str:
    return (os.environ.get("PANEL_PASSWORD") or os.environ.get("VNC_PASSWORD") or "").strip()


def make_session_token(password: str) -> str:
    return hmac.new(SESSION_SECRET, password.encode("utf-8"), hashlib.sha256).hexdigest()


def is_authenticated(headers: dict[str, str]) -> bool:
    pw = get_panel_password()
    if not pw:
        return True
    expected = make_session_token(pw)
    # Check X-Panel-Token header
    tok = headers.get("x-panel-token", "").strip()
    if tok and hmac.compare_digest(tok, expected):
        return True
    # Check Cookie header
    cookie_hdr = headers.get("cookie", "")
    for part in cookie_hdr.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k == "corz_panel_session" and hmac.compare_digest(v.strip(), expected):
                return True
    return False


def get_mc_process_info() -> dict[str, Any]:
    try:
        out = subprocess.check_output(
            ["pgrep", "-f", "net.fabricmc.loader.impl.launch.knot.KnotClient"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        pids = [int(x) for x in out.splitlines() if x.strip().isdigit()]
        if not pids:
            return {"running": False, "pid": None, "rss_mb": 0}
        pid = pids[0]
        rss_mb = 0
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        kb = int(line.split()[1])
                        rss_mb = round(kb / 1024.0, 1)
                        break
        except Exception:
            pass
        return {"running": True, "pid": pid, "rss_mb": rss_mb}
    except Exception:
        return {"running": False, "pid": None, "rss_mb": 0}


def restart_mc_process() -> dict[str, Any]:
    info = get_mc_process_info()
    if not info["running"] or not info["pid"]:
        return {"ok": True, "message": "Minecraft was not running; watchdog will launch it shortly."}
    try:
        os.kill(info["pid"], signal.SIGTERM)
        return {"ok": True, "message": f"Sent SIGTERM to Minecraft (PID {info['pid']}); watchdog restarting in ~5s."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _run_xdotool(args: list[str], timeout: float = 3.0) -> tuple[bool, str]:
    env = os.environ.copy()
    env["DISPLAY"] = DISPLAY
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


def _focus_mc_window() -> str | None:
    ok, out = _run_xdotool(["search", "--name", "Minecraft"])
    if ok and out:
        win_id = out.splitlines()[0].strip()
        if win_id:
            _run_xdotool(["windowactivate", win_id])
            _run_xdotool(["windowfocus", win_id])
            return win_id
    return None


async def handle_move_action(payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action", "")).lower().strip()
    if action == "release_all":
        for k in list(HELD_KEYS) + ["w", "a", "s", "d", "space", "Shift_L", "Control_L"]:
            _run_xdotool(["keyup", k])
        HELD_KEYS.clear()
        return {"ok": True, "action": "release_all"}

    _focus_mc_window()

    if action in ("down", "up", "tap", "pulse"):
        key_name = str(payload.get("key", "")).lower().strip()
        xkey = ALLOWED_KEYS.get(key_name)
        if not xkey:
            return {"ok": False, "error": f"Unsupported key: {key_name}"}
        if action == "down":
            ok, msg = _run_xdotool(["keydown", xkey])
            if ok:
                HELD_KEYS.add(xkey)
            return {"ok": ok, "key": key_name, "action": "down", "detail": msg}
        if action == "up":
            ok, msg = _run_xdotool(["keyup", xkey])
            HELD_KEYS.discard(xkey)
            return {"ok": ok, "key": key_name, "action": "up", "detail": msg}
        if action == "tap":
            ok, msg = _run_xdotool(["key", "--delay", "40", xkey])
            return {"ok": ok, "key": key_name, "action": "tap", "detail": msg}
        if action == "pulse":
            dur_ms = max(50, min(3000, int(payload.get("duration_ms", 350))))
            ok, msg = _run_xdotool(["keydown", xkey])
            if ok:
                await asyncio.sleep(dur_ms / 1000.0)
                _run_xdotool(["keyup", xkey])
            return {"ok": ok, "key": key_name, "action": "pulse", "duration_ms": dur_ms, "detail": msg}

    if action == "click":
        btn = str(payload.get("button", "left")).lower()
        btn_num = "1" if btn == "left" else "3"
        ok, msg = _run_xdotool(["click", btn_num])
        return {"ok": ok, "action": "click", "button": btn, "detail": msg}

    if action == "look":
        dx = max(-400, min(400, int(payload.get("dx", 0))))
        dy = max(-300, min(300, int(payload.get("dy", 0))))
        ok, msg = _run_xdotool(["mousemove_relative", "--", str(dx), str(dy)])
        return {"ok": ok, "action": "look", "dx": dx, "dy": dy, "detail": msg}

    return {"ok": False, "error": f"Unknown move action: {action}"}



def _resolve_manage_dir(kind: str) -> str:
    if kind == "mods":
        d = os.path.join(MC_DIR, "mods")
    elif kind == "schematics":
        d = os.path.join(MC_DIR, "schematics")
    else:
        raise ValueError(f"Unsupported folder kind: {kind}")
    os.makedirs(d, exist_ok=True)
    return d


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


def save_managed_file(kind: str, filename: str, raw_bytes: bytes) -> dict[str, Any]:
    d = _resolve_manage_dir(kind)
    safe_name = os.path.basename((filename or "").strip())
    if not safe_name or safe_name in (".", "..") or "/" in safe_name or "\\" in safe_name:
        raise ValueError("Invalid filename")
    if kind == "mods" and not safe_name.lower().endswith(".jar"):
        raise ValueError("Mods must be .jar files")
    if kind == "schematics" and not safe_name.lower().endswith((".litematic", ".schem", ".schematic", ".nbt")):
        raise ValueError("Schematics must be .litematic, .schem, .schematic, or .nbt")
    dest = os.path.join(d, safe_name)
    tmp = dest + ".tmp"
    with open(tmp, "wb") as f:
        f.write(raw_bytes)
    os.replace(tmp, dest)
    return {"ok": True, "kind": kind, "name": safe_name, "size_bytes": len(raw_bytes)}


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


def read_log_tail(source: str = "latest", lines: int = 80) -> list[str]:
    lines = max(1, min(400, lines))
    if source == "placement":
        path = os.path.join(MC_DIR, "corz-autobuilder", "placement-debug-latest.log")
    else:
        path = os.path.join(MC_DIR, "logs", "latest.log")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.read().splitlines()
        if source == "chat":
            all_lines = [l for l in all_lines if "[CHAT]" in l or "ChatHud" in l]
        return all_lines[-lines:]
    except Exception:
        return []


async def send_ingame_chat(message: str) -> dict[str, Any]:
    msg = (message or "").replace("\r", " ").replace("\n", " ").strip()
    if not msg:
        return {"ok": False, "error": "Empty message"}
    if len(msg) > 250:
        msg = msg[:250]

    before_chat = read_log_tail("chat", 5)
    before_tail = before_chat[-1] if before_chat else ""

    _focus_mc_window()
    # Open chat with 't', wait briefly, type message, press Return
    ok1, err1 = _run_xdotool(["key", "--clearmodifiers", "t"])
    if not ok1:
        return {"ok": False, "error": f"Failed to open chat: {err1}"}
    await asyncio.sleep(0.12)
    ok2, err2 = _run_xdotool(["type", "--clearmodifiers", "--delay", "12", "--", msg], timeout=8.0)
    if not ok2:
        return {"ok": False, "error": f"Failed to type command: {err2}"}
    await asyncio.sleep(0.08)
    ok3, err3 = _run_xdotool(["key", "--clearmodifiers", "Return"])
    if not ok3:
        return {"ok": False, "error": f"Failed to submit chat: {err3}"}

    # Wait briefly for any immediate server chat response to appear in latest.log
    await asyncio.sleep(0.75)
    after_chat = read_log_tail("chat", 10)
    new_lines: list[str] = []
    if before_tail and before_tail in after_chat:
        idx = len(after_chat) - 1 - after_chat[::-1].index(before_tail)
        new_lines = after_chat[idx + 1:]
    else:
        new_lines = after_chat[-4:]

    return {"ok": True, "sent": msg, "replies": new_lines}


def save_runtime_proxy_config(update: dict[str, Any]) -> dict[str, Any]:
    cur = st.load_effective_config()
    if "enabled" in update:
        cur["enabled"] = bool(update["enabled"])
    if "proxy_string" in update and isinstance(update["proxy_string"], str):
        raw = update["proxy_string"].strip()
        if raw:
            ph, pp, pu, pw = st.parse_proxy_string(raw)
            cur["proxy_host"] = ph
            cur["proxy_port"] = pp
            cur["proxy_user"] = pu
            cur["proxy_pass"] = pw
            cur["enabled"] = True
    else:
        if "proxy_host" in update and update["proxy_host"] is not None:
            cur["proxy_host"] = str(update["proxy_host"]).strip()
        if "proxy_port" in update and update["proxy_port"]:
            cur["proxy_port"] = int(update["proxy_port"])
        if "proxy_user" in update and update["proxy_user"] is not None:
            cur["proxy_user"] = str(update["proxy_user"])
        if "proxy_pass" in update and update["proxy_pass"] not in (None, ""):
            cur["proxy_pass"] = str(update["proxy_pass"])

    if "server_host" in update and update["server_host"]:
        cur["server_host"] = str(update["server_host"]).strip()
    if "server_port" in update and update["server_port"]:
        cur["server_port"] = int(update["server_port"])

    if cur["enabled"] and not cur["proxy_host"]:
        raise ValueError("Proxy host is required when proxy is enabled.")

    path = st.get_runtime_config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cur, f, indent=2)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, path)
    return cur


async def handle_custom_command(cmd_raw: str, force_ingame: bool = False) -> dict[str, Any]:
    global LAST_PING
    cmd = (cmd_raw or "").strip()
    if not cmd:
        return {"ok": False, "error": "Command cannot be empty."}

    lower = cmd.lower()

    if not force_ingame:
        # Built-in /ping
        if lower == "/ping" or lower.startswith("/ping "):
            res = await st.measure_mc_ping()
            LAST_PING = res
            in_game_replies: list[str] = []
            if "--ingame" in lower or "ingame" in lower:
                ig = await send_ingame_chat("/ping")
                in_game_replies = ig.get("replies", [])
            if res.get("ok"):
                slp = res.get("slp") or {}
                players_txt = ""
                if slp.get("players_online") is not None:
                    players_txt = f" | Players: {slp['players_online']}/{slp.get('players_max', '?')}"
                ver_txt = f" | Version: {slp['version']}" if slp.get("version") else ""
                summary = (
                    f"PONG {res['ping_ms']} ms (connect {res['connect_ms']} ms) -> "
                    f"{res['target']} via {res['via']}{players_txt}{ver_txt}"
                )
            else:
                summary = f"PING FAILED -> {res.get('target')} via {res.get('via')}: {res.get('error')}"
            return {
                "ok": bool(res.get("ok")),
                "type": "ping",
                "output": summary,
                "ping": res,
                "in_game_replies": in_game_replies,
            }

        # Built-in /proxy
        if lower == "/proxy" or lower.startswith("/proxy "):
            arg = cmd[6:].strip()
            if not arg or arg.lower() == "status":
                pub = st.safe_public_config(st.load_effective_config())
                mode = f"ON ({pub['proxy_host']}:{pub['proxy_port']}, auth={'yes' if pub['proxy_user'] or pub['has_password'] else 'no'})" if pub["enabled"] else "OFF (Direct)"
                return {
                    "ok": True,
                    "type": "proxy",
                    "output": f"Proxy: {mode} -> Target: {pub['server_host']}:{pub['server_port']}",
                    "proxy": pub,
                }
            if arg.lower() in ("off", "disable", "direct"):
                cfg = save_runtime_proxy_config({"enabled": False})
                pub = st.safe_public_config(cfg)
                return {
                    "ok": True,
                    "type": "proxy",
                    "output": "Proxy set to OFF (Direct). Run /restart to reconnect Minecraft directly.",
                    "proxy": pub,
                }
            if arg.lower() == "test":
                res = await st.measure_mc_ping()
                LAST_PING = res
                msg = f"Proxy Test OK: {res['ping_ms']} ms via {res['via']}" if res.get("ok") else f"Proxy Test FAILED: {res.get('error')}"
                return {"ok": bool(res.get("ok")), "type": "proxy_test", "output": msg, "ping": res}
            try:
                cfg = save_runtime_proxy_config({"proxy_string": arg, "enabled": True})
                pub = st.safe_public_config(cfg)
                return {
                    "ok": True,
                    "type": "proxy",
                    "output": f"Proxy updated to {pub['proxy_host']}:{pub['proxy_port']} (auth={'yes' if pub['proxy_user'] or pub['has_password'] else 'no'}). Run /restart to reconnect.",
                    "proxy": pub,
                }
            except Exception as exc:
                return {"ok": False, "type": "proxy", "output": f"Invalid proxy format: {exc}"}

        # Built-in /status
        if lower == "/status":
            mc = get_mc_process_info()
            pub = st.safe_public_config(st.load_effective_config())
            uptime_s = int(time.time() - BOOT_TIME)
            mode = f"SOCKS5 {pub['proxy_host']}:{pub['proxy_port']}" if pub["enabled"] else "Direct"
            return {
                "ok": True,
                "type": "status",
                "output": (
                    f"MC: {'RUNNING' if mc['running'] else 'STOPPED'} (PID={mc['pid']}, RSS={mc['rss_mb']} MB) | "
                    f"Uptime: {uptime_s}s | Target: {pub['server_host']}:{pub['server_port']} via {mode}"
                ),
            }

        # Built-in /restart
        if lower == "/restart":
            r = restart_mc_process()
            return {"ok": r["ok"], "type": "restart", "output": r.get("message") or r.get("error", "")}

        # Built-in /help
        if lower == "/help":
            return {
                "ok": True,
                "type": "help",
                "output": (
                    "Panel commands: /ping (real latency), /ping --ingame, /proxy (status|off|test|host:port:user:pass), "
                    "/status, /restart. Any other command (/home 1, /order, /bal, chat) is sent directly into Minecraft."
                ),
            }

    # Forward anything else directly into Minecraft chat
    res = await send_ingame_chat(cmd)
    if not res.get("ok"):
        return {"ok": False, "type": "ingame", "output": f"Failed to send in-game: {res.get('error')}"}
    replies = res.get("replies") or []
    out_txt = f"Sent in-game: {cmd}"
    if replies:
        out_txt += "\n" + "\n".join(replies)
    return {"ok": True, "type": "ingame", "output": out_txt, "replies": replies}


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
    raw = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + body
    writer.write(raw)
    await writer.drain()
    writer.close()


async def send_json(
    writer: asyncio.StreamWriter,
    data: dict[str, Any],
    status: int = 200,
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 500: "Internal Server Error"}.get(status, "OK")
    await send_http_response(writer, status, reason, json.dumps(data).encode("utf-8"), extra_headers=extra_headers)


async def proxy_to_novnc(
    method: str,
    raw_target: str,
    http_ver: str,
    raw_header_lines: list[bytes],
    initial_body: bytes,
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
) -> None:
    stripped = raw_target[len("/novnc"):] or "/"
    try:
        u_reader, u_writer = await asyncio.wait_for(
            asyncio.open_connection(NOVNC_HOST, NOVNC_PORT), timeout=5.0
        )
    except Exception as exc:
        await send_http_response(
            c_writer, 502, "Bad Gateway",
            f"noVNC backend unavailable: {exc}".encode("utf-8"),
            content_type="text/plain; charset=utf-8",
        )
        return

    req_head = f"{method} {stripped} {http_ver}\r\n".encode("latin-1")
    for line in raw_header_lines:
        if line.lower().startswith(b"host:"):
            req_head += f"Host: {NOVNC_HOST}:{NOVNC_PORT}\r\n".encode("latin-1")
        else:
            req_head += line + b"\r\n"
    req_head += b"\r\n"
    u_writer.write(req_head + initial_body)
    await u_writer.drain()
    await asyncio.gather(st.pipe(c_reader, u_writer), st.pipe(u_reader, c_writer))


async def handle_http_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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

        content_len = int(headers.get("content-length", "0") or "0")
        body = b""
        max_body = 100 * 1024 * 1024 if raw_target.startswith("/api/files/upload") else 1024 * 1024
        if content_len > 0 and content_len <= max_body:
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0)

        parsed = urlparse(raw_target)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Public health check for Render
        if path == "/health":
            await send_json(writer, {"ok": True, "uptime_s": int(time.time() - BOOT_TIME)})
            return

        # Login endpoint
        if path == "/api/login" and method == "POST":
            pw = get_panel_password()
            if not pw:
                await send_json(writer, {"ok": True, "auth_required": False})
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                data = {}
            candidate = str(data.get("password", "")).strip()
            if hmac.compare_digest(candidate, pw):
                tok = make_session_token(pw)
                cookie = f"corz_panel_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                await send_json(writer, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            else:
                await send_json(writer, {"ok": False, "error": "Invalid password"}, status=401)
            return

        if path == "/api/auth-status":
            pw_required = bool(get_panel_password())
            await send_json(writer, {
                "auth_required": pw_required,
                "authenticated": is_authenticated(headers),
            })
            return

        # Serve main dashboard HTML (handles login gate in UI)
        if path in ("/", "/index.html") and method == "GET":
            index_path = os.path.join(PANEL_DIR, "index.html")
            if os.path.isfile(index_path):
                with open(index_path, "rb") as f:
                    html = f.read()
                await send_http_response(writer, 200, "OK", html, "text/html; charset=utf-8")
            else:
                await send_http_response(writer, 404, "Not Found", b"Panel HTML missing", "text/plain")
            return

        # All remaining endpoints (/novnc/* and /api/*) require authentication if password is set
        if not is_authenticated(headers):
            await send_json(writer, {"ok": False, "error": "Authentication required"}, status=401)
            return

        # Reverse-proxy /novnc/* (HTTP + WebSocket)
        if path.startswith("/novnc/") or path == "/novnc":
            await proxy_to_novnc(method, raw_target, http_ver, raw_header_lines, body, reader, writer)
            return

        # --- API ROUTES ---
        if path == "/api/status" and method == "GET":
            mc = get_mc_process_info()
            cfg = st.safe_public_config(st.load_effective_config())
            await send_json(writer, {
                "ok": True,
                "uptime_s": int(time.time() - BOOT_TIME),
                "username": os.environ.get("MC_USERNAME", "CorzBot"),
                "mc": mc,
                "proxy": cfg,
                "last_ping": LAST_PING,
                "novnc_enabled": os.environ.get("ENABLE_NOVNC", "true").lower() == "true",
                "vnc_password_set": bool(os.environ.get("VNC_PASSWORD", "").strip()),
            })
            return

        if path == "/api/move" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            res = await handle_move_action(data)
            await send_json(writer, res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/command" and method == "POST":
            data = json.loads(body.decode("utf-8") or "{}")
            cmd = str(data.get("command", ""))
            force_ig = bool(data.get("in_game", False))
            res = await handle_custom_command(cmd, force_ingame=force_ig)
            await send_json(writer, res)
            return

        if path == "/api/proxy" and method == "GET":
            await send_json(writer, {"ok": True, "proxy": st.safe_public_config(st.load_effective_config())})
            return

        if path == "/api/proxy" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
                cfg = save_runtime_proxy_config(data)
                restarted = None
                if data.get("reconnect"):
                    restarted = restart_mc_process()
                await send_json(writer, {
                    "ok": True,
                    "proxy": st.safe_public_config(cfg),
                    "reconnect": restarted,
                })
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return

        if path == "/api/proxy/test" and method == "POST":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                data = {}
            test_cfg = st.load_effective_config()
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


        if path == "/api/files" and method == "GET":
            await send_json(writer, {"ok": True, **list_managed_files()})
            return

        if path == "/api/files/upload" and method == "POST":
            try:
                kind = (query.get("kind") or [""])[0]
                fname = (query.get("name") or [""])[0]
                res = save_managed_file(kind, fname, body)
                await send_json(writer, res)
            except Exception as exc:
                await send_json(writer, {"ok": False, "error": str(exc)}, status=400)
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
            src = (query.get("source") or ["latest"])[0]
            ln = int((query.get("lines") or ["80"])[0])
            await send_json(writer, {"ok": True, "source": src, "lines": read_log_tail(src, ln)})
            return

        if path == "/api/restart" and method == "POST":
            res = restart_mc_process()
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
    server = await asyncio.start_server(handle_http_client, "0.0.0.0", PORT)
    pw_state = "password-protected" if get_panel_password() else "NO PASSWORD SET (set PANEL_PASSWORD or VNC_PASSWORD)"
    print(f"[control-panel] CorzClient Command Panel listening on 0.0.0.0:{PORT} ({pw_state})", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
