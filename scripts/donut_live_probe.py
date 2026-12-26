#!/usr/bin/env python3
"""
Admin-Only Real DonutSMP Live Probe Test Manager.

Launches a single isolated, headless Minecraft probe bot ("admin-donut-probe") using
an Admin-supplied Mojang SSID (access token), optionally via SOCKS5 proxy, and runs
the EXACT real-server startup flow inside the JVM via panel_cmd.json:
  1. Join real DonutSMP + log scoreboard, balance, coords, and inventory.
  2. Run /settings -> Gameplay (Mob Spawns OFF, Phantom Spawning OFF, Night Vision ON).
  3. Run read-only area scan dry-run (if schematic loaded).
  4. Test /order <item> (default 10x cobblestone): cycle Filter Hopper to "Most Per Item",
     log hex RGB colors & top market orders, place outbid order, verify in Your Orders,
     and log exact price ordered.
  5. Test /shop Quick Buy (default chest:16,redstone:64): register items, left-click buy,
     handle confirm dialogs, and log exact inventory deltas.
  6. Finalize summary & optionally auto-disconnect the probe bot cleanly.

Security guarantees:
  - Strictly Admin-only (routes live under /api/admin/donut-probe/* -> HTTP 404 for Client).
  - Never persists or echoes the raw access_token in any API response or log file.
  - Probe bot ID is excluded from Client /api/pairs and Client max_instances quota.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any

import bot_manager as bm

PROBE_BOT_ID = "admin-donut-probe"
MIN_MOD_VERSION = (2, 0, 93)
MIN_MOD_VERSION_STR = "2.0.93"
TERMINAL_OVERALLS = {"PASS", "PARTIAL", "LOW_BALANCE", "FAIL", "STOPPED"}
_STDOUT_INTEREST_RE = re.compile(
    r"(Connecting to|Failed to connect|Disconnected|Connection lost|kicked|banned|Invalid session"
    r"|Unauthorized|Authentication|proxy|SOCKS|Timed out|Unknown host|Unable to connect|Exception"
    r"|\[FarmIPC\]|\[DONUT_PROBE\]|\[SERVER_CHAT\]|\[System\] \[CHAT\]|DONUTSMP LIVE PROBE)",
    re.IGNORECASE,
)
_MOD_VER_RE = re.compile(r"corz-client-(\d+)\.(\d+)\.(\d+)\.jar$", re.IGNORECASE)


def check_installed_mod_version() -> dict[str, Any]:
    """Checks shared Global Mods folder for active corz-client-*.jar version and duplicates."""
    try:
        mods_dir = bm.get_shared_dir("mods")
    except Exception:
        return {"present": False, "outdated": False, "jars": [], "highest": "", "duplicate": False}
    jars: list[tuple[tuple[int, int, int], str]] = []
    if os.path.isdir(mods_dir):
        for fn in sorted(os.listdir(mods_dir)):
            if not fn.lower().endswith(".jar"):
                continue
            m = _MOD_VER_RE.match(fn)
            if m:
                jars.append(((int(m.group(1)), int(m.group(2)), int(m.group(3))), fn))
    if not jars:
        return {"present": False, "outdated": False, "jars": [], "highest": "", "duplicate": False}
    jars.sort(key=lambda x: x[0], reverse=True)
    hi_ver, hi_name = jars[0]
    hi_str = f"{hi_ver[0]}.{hi_ver[1]}.{hi_ver[2]}"
    return {
        "present": True,
        "outdated": hi_ver < MIN_MOD_VERSION,
        "jars": [name for _, name in jars],
        "highest": hi_str,
        "highest_jar": hi_name,
        "min_required": MIN_MOD_VERSION_STR,
        "duplicate": len(jars) > 1,
    }


def _read_tail_lines(path: str, max_lines: int = 300) -> list[str]:
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def _read_full_text(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _read_json_safe(path: str) -> dict[str, Any]:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


class DonutLiveProbeManager:
    def __init__(self) -> None:
        self._monitor_task: asyncio.Task | None = None
        self._auto_disconnect: bool = True
        self._started_at: float = 0.0
        self._last_error: str = ""
        self._stopped_by_admin: bool = False
        self._username: str = ""
        self._server: str = "donutsmp.net:25565"

    def _probe_bot(self, manager: bm.BotManager | None) -> bm.BotRuntime | None:
        if manager is None:
            return None
        return manager.bots.get(PROBE_BOT_ID)

    def _paths(self, bot: bm.BotRuntime | None) -> tuple[str, str, str]:
        if bot is None:
            return "", "", ""
        ipc = bot.ipc_dir()
        return (
            os.path.join(ipc, "live_probe_status.json"),
            os.path.join(ipc, "live_probe.log"),
            os.path.join(bot.game_dir, "logs", "stdout.log"),
        )

    def _scrub_token(self, text: str, bot: bm.BotRuntime | None) -> str:
        if not text:
            return text
        tok = ""
        if bot is not None:
            tok = str(bot.cfg.get("access_token") or "")
        if tok and len(tok) >= 12:
            return text.replace(tok, "[REDACTED_SSID]")
        return text

    async def start_probe(
        self,
        manager: bm.BotManager,
        *,
        access_token: str,
        proxy_string: str = "",
        server_host: str = "donutsmp.net",
        server_port: int = 25565,
        order_item: str = "cobblestone",
        order_qty: int = 10,
        order_outbid: int = 1,
        max_order_price: int = 50000,
        shop_items: str = "chest:16,redstone:64,diamond_pickaxe:1,diamond_shovel:1",
        fast_shop: bool = False,
        auto_disconnect: bool = True,
    ) -> dict[str, Any]:
        # Pre-flight Global Mods version guard: reject outdated corz-client JARs immediately instead of silently hanging!
        mod_chk = check_installed_mod_version()
        if mod_chk.get("present") and mod_chk.get("outdated"):
            raise ValueError(
                f"Outdated mod in Global Mods: found {mod_chk.get('highest_jar')} "
                f"(need >= {MIN_MOD_VERSION_STR}) — upload corz-client-{MIN_MOD_VERSION_STR}.jar in Admin -> Global Mods, "
                "delete older corz-client JARs, and retry!"
            )
        tok = bm.clean_mc_token(str(access_token or ""))
        if not tok or tok == "0" or len(tok) < 20:
            raise ValueError("Please paste a valid Minecraft SSID (access token).")

        # Validate SSID against Mojang API (auto-resolves real IGN + UUID)
        prof = await asyncio.to_thread(bm.fetch_mc_profile_from_token, tok)
        if not prof.get("ok"):
            status = prof.get("http_status")
            err = str(prof.get("error") or "SSID / Access Token rejected by Mojang.")
            raise ValueError(f"{err}" + (f" (HTTP {status})" if status else ""))

        ign = str(prof["username"])
        uuid_dashed = str(prof["uuid_dashed"])
        host = (str(server_host or "donutsmp.net").strip() or "donutsmp.net")
        port = max(1, min(65535, int(server_port or 25565)))
        qty = max(1, min(64, int(order_qty or 10)))
        outbid = max(1, int(order_outbid or 1))
        max_ord = max(1, int(max_order_price or 50000))
        ord_item = (str(order_item or "cobblestone").strip().lower() or "cobblestone")
        shop_spec = (str(shop_items or "chest:16,redstone:64,diamond_pickaxe:1,diamond_shovel:1").strip() or "chest:16,redstone:64,diamond_pickaxe:1,diamond_shovel:1")

        # Cancel any prior monitor task & stop existing probe instance cleanly
        if self._monitor_task and not self._monitor_task.done():
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except (asyncio.CancelledError, Exception):
                pass
        existing = self._probe_bot(manager)
        if existing is not None and existing.running:
            await existing.stop()

        bot_payload: dict[str, Any] = {
            "id": PROBE_BOT_ID,
            "username": ign,
            "uuid": uuid_dashed,
            "access_token": tok,
            "account_mode": "msa",
            "role": "probe",
            "pair_id": "",
            "auto_start": False,
            "render_mode": "headless",
            "jvm_xmx": "3G",
            "max_fps": 40,
            "render_distance": 6,
            "server_host": host,
            "server_port": port,
            "auto_connect": True,
            "proxy_enabled": bool(str(proxy_string or "").strip()),
            "proxy_string": str(proxy_string or "").strip(),
            "_skip_mojang_check": True,
        }
        if PROBE_BOT_ID in manager.bots:
            bot = manager.update_bot(PROBE_BOT_ID, bot_payload)
            if not str(proxy_string or "").strip():
                bot.cfg.update(proxy_enabled=False, proxy_host="", proxy_user="", proxy_pass="")
                bot.write_proxy_file()
                manager._save_bots_json()
        else:
            bot = await manager.create_bot(bot_payload)

        # Clear stale probe outputs before writing fresh command
        status_path, log_path, _ = self._paths(bot)
        for fp in (status_path, log_path):
            try:
                if fp and os.path.isfile(fp):
                    os.remove(fp)
            except OSError:
                pass

        # Write probe command BEFORE starting JVM so it arms on client tick #1!
        probe_cmd = {
            "action": "start_donut_live_probe",
            "order_item": ord_item,
            "order_qty": qty,
            "order_outbid": outbid,
            "max_order_price": max_ord,
            "shop_items": shop_spec,
            "fast_shop": bool(fast_shop),
        }
        bot.write_panel_cmd(probe_cmd)

        self._auto_disconnect = bool(auto_disconnect)
        self._started_at = time.time()
        self._last_error = ""
        self._stopped_by_admin = False
        self._username = ign
        self._server = f"{host}:{port}"

        await bot.start()
        self._monitor_task = asyncio.create_task(self._monitor_loop(manager, bot, probe_cmd))

        return {
            "ok": True,
            "bot_id": PROBE_BOT_ID,
            "username": ign,
            "server": self._server,
            "order_item": ord_item,
            "order_qty": qty,
            "order_outbid": outbid,
            "shop_items": shop_spec,
            "auto_disconnect": self._auto_disconnect,
        }

    async def _monitor_loop(self, manager: bm.BotManager, bot: bm.BotRuntime, probe_cmd: dict[str, Any] | None = None) -> None:
        resent_cmd = False
        try:
            while True:
                await asyncio.sleep(2.0)
                if self._stopped_by_admin:
                    break
                status_path, _, _ = self._paths(bot)
                st = _read_json_safe(status_path)
                elapsed = time.time() - self._started_at
                if not st and bot.running and elapsed >= 15.0 and not resent_cmd and probe_cmd is not None:
                    resent_cmd = True
                    try:
                        bot.write_panel_cmd(probe_cmd)
                    except Exception:
                        pass
                if not st and bot.running and elapsed >= 25.0 and not self._last_error:
                    eng_st = bot.read_status_json() or {}
                    jv = str(eng_st.get("mod_version") or "unknown")
                    self._last_error = (
                        f"Probe command not picked up by JVM after {int(elapsed)}s (status.json mod_version={jv}) — "
                        f"verify corz-client-{MIN_MOD_VERSION_STR}.jar is active in Admin -> Global Mods!"
                    )
                overall = str(st.get("overall") or "").upper()
                if overall in TERMINAL_OVERALLS and not bool(st.get("active", False)):
                    if self._auto_disconnect and bot.running:
                        await asyncio.sleep(8.0)  # Let final log lines flush cleanly
                        if not self._stopped_by_admin and bot.running:
                            await bot.stop()
                    break
                if not bot.running:
                    break
                # Hard 5-minute safety ceiling so an orphaned probe never wastes CPU/RAM
                if (time.time() - self._started_at) >= 300.0:
                    self._last_error = "Probe reached 5-minute safety timeout"
                    try:
                        bot.write_panel_cmd({"action": "stop"})
                    except Exception:
                        pass
                    await asyncio.sleep(2.0)
                    await bot.stop()
                    break
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            self._last_error = str(exc)

    async def stop_probe(self, manager: bm.BotManager, delete_bot: bool = False) -> dict[str, Any]:
        self._stopped_by_admin = True
        if self._monitor_task and not self._monitor_task.done():
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except (asyncio.CancelledError, Exception):
                pass
        bot = self._probe_bot(manager)
        if bot is not None:
            try:
                bot.write_panel_cmd({"action": "stop"})
            except Exception:
                pass
            if bot.running:
                await bot.stop()
            if delete_bot:
                await manager.delete_bot(PROBE_BOT_ID, purge_files=True)
        return {"ok": True, "stopped": True, "bot_id": PROBE_BOT_ID}

    def get_status(self, manager: bm.BotManager | None) -> dict[str, Any]:
        bot = self._probe_bot(manager)
        status_path, log_path, stdout_path = self._paths(bot)
        st = _read_json_safe(status_path)
        probe_lines = _read_tail_lines(log_path, 300)
        stdout_all = _read_tail_lines(stdout_path, 160)
        stdout_hits = [ln for ln in stdout_all if _STDOUT_INTEREST_RE.search(ln)][-50:]

        # Merge scrubbed stdout connection events before/alongside probe lines when probe log is short
        combined_lines = []
        if len(probe_lines) < 20 and stdout_hits:
            combined_lines.extend(f"[JVM] {self._scrub_token(ln, bot)}" for ln in stdout_hits[-25:])
        combined_lines.extend(self._scrub_token(ln, bot) for ln in probe_lines)
        combined_lines = combined_lines[-320:]

        bot_running = bool(bot and bot.running)
        overall = str(st.get("overall") or ("STOPPED" if self._stopped_by_admin else ("RUNNING" if bot_running else "IDLE"))).upper()
        phase = str(st.get("phase") or ("WAIT_JOIN" if bot_running else "IDLE")).upper()
        detail = str(st.get("detail") or (self._last_error if self._last_error else ("Probe bot running..." if bot_running else "Ready — paste a DonutSMP SSID and click Run Real DonutSMP Live Test.")))

        return {
            "bot_id": PROBE_BOT_ID,
            "bot_running": bot_running,
            "username": str(st.get("ign") or (bot.username if bot else self._username) or ""),
            "server": str(st.get("server") or self._server or "donutsmp.net:25565"),
            "active": bool(st.get("active", bot_running and overall == "RUNNING")),
            "overall": overall,
            "phase": phase,
            "detail": self._scrub_token(detail, bot),
            "pos": str(st.get("pos") or ""),
            "start_balance": st.get("start_balance", -1),
            "end_balance": st.get("end_balance", -1),
            "spent": st.get("spent", -1),
            "settings": st.get("settings") or {},
            "area_scan": st.get("area_scan") or {},
            "order": st.get("order") or {},
            "shop": st.get("shop") or {},
            "last_error": self._scrub_token(self._last_error, bot),
            "installed_mod": check_installed_mod_version(),
            "elapsed_s": int(max(0, time.time() - self._started_at)) if (self._started_at > 0 and bot_running) else 0,
            "auto_disconnect": self._auto_disconnect,
            "logs": combined_lines,
        }

    def get_full_log_text(self, manager: bm.BotManager | None) -> str:
        bot = self._probe_bot(manager)
        _, log_path, stdout_path = self._paths(bot)
        parts: list[str] = []
        probe_txt = self._scrub_token(_read_full_text(log_path), bot)
        if probe_txt:
            parts.append("=== LIVE PROBE LOG (live_probe.log) ===\n" + probe_txt.rstrip() + "\n")
        stdout_lines = [self._scrub_token(ln, bot) for ln in _read_tail_lines(stdout_path, 400)]
        if stdout_lines:
            parts.append("\n=== JVM STDOUT (last 400 lines) ===\n" + "\n".join(stdout_lines) + "\n")
        return "\n".join(parts) if parts else "(No DonutSMP live probe logs recorded yet.)\n"
