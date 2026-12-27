#!/usr/bin/env python3
"""
Discord Webhook Alert Monitor for Builder Fleet Control Panel.

Sends rich Discord embed alerts (with strict deduplication & cooldown so it never spams)
whenever ANY active/paired bot (Leader or Worker):
  1. Stays stopped / stalled with zero progress for >= 10 continuous minutes (600s).
  2. Dies in-game (status.json death_count increases or dead=True).
  3. Crashes / exits unexpectedly (new crash timestamp or running=True but MC died).
  4. Hits a fatal error (banned / invalid SSID / low balance / unrecoverable ERROR).

Webhook URL is persisted in Admin config (defaulting to the operator-provided webhook
or DISCORD_WEBHOOK_URL env var) and NEVER exposed in Client-role API responses or HTML.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_DISCORD_WEBHOOK_URL = (
    "https://discord.com/api/webhooks/1586578105860886549/"
    "3_g_YqjR0-mFGXZxkrnfTndEL3IkahHY0GKn4eVNlOOh5ofANjVnero6N8xRB1w49yuA"
)
STALL_ALERT_SECONDS = 600.0  # 10 continuous minutes stopped / stalled
ALERT_REPEAT_COOLDOWN_S = 900.0  # Re-alert at most once every 15 minutes for same unbroken stall


@dataclass
class _BotAlertTrack:
    last_progress_sig: str = ""
    last_progress_ts: float = 0.0
    stall_alert_sent_ts: float = 0.0
    last_death_count: int = 0
    last_crash_count: int = 0
    last_fatal_sig: str = ""
    last_fatal_sent_ts: float = 0.0
    was_active_in_pair: bool = False
    seen_confirm_buy_ids: set[str] = field(default_factory=set)


def _config_path(storage_root: str) -> str:
    return os.path.join(storage_root, "discord_alerts.json")


def load_webhook_config(storage_root: str) -> dict[str, Any]:
    env_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    cfg = {
        "enabled": True,
        "webhook_url": env_url or DEFAULT_DISCORD_WEBHOOK_URL,
        "stall_minutes": 10,
    }
    p = _config_path(storage_root)
    if os.path.isfile(p):
        try:
            raw = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(raw, dict):
                if "enabled" in raw:
                    cfg["enabled"] = bool(raw["enabled"])
                if str(raw.get("webhook_url") or "").strip():
                    cfg["webhook_url"] = str(raw["webhook_url"]).strip()
                if raw.get("stall_minutes"):
                    cfg["stall_minutes"] = max(1, min(120, int(raw["stall_minutes"])))
        except Exception:
            pass
    return cfg


def save_webhook_config(storage_root: str, update: dict[str, Any]) -> dict[str, Any]:
    cfg = load_webhook_config(storage_root)
    if "enabled" in update:
        cfg["enabled"] = bool(update["enabled"])
    if "webhook_url" in update:
        u = str(update["webhook_url"] or "").strip()
        if u and not u.startswith(("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")):
            raise ValueError("Webhook URL must start with https://discord.com/api/webhooks/")
        cfg["webhook_url"] = u
    if "stall_minutes" in update and update["stall_minutes"] is not None:
        cfg["stall_minutes"] = max(1, min(120, int(update["stall_minutes"])))
    p = _config_path(storage_root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)
    return cfg


def post_discord_webhook(url: str, title: str, description: str, color: int, fields: list[dict[str, Any]]) -> tuple[bool, str]:
    if not url or not url.startswith(("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")):
        return False, "No valid Discord webhook URL configured"
    payload = {
        "username": "Builder Fleet Monitor",
        "embeds": [{
            "title": title[:250],
            "description": description[:1900],
            "color": int(color),
            "fields": fields[:10],
            "footer": {"text": "Farm Fleet Control Panel"},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "BuilderFleetMonitor/2.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)


class DiscordAlertMonitor:
    def __init__(
        self,
        storage_root: str,
        sender: Callable[[str, str, str, int, list[dict[str, Any]]], tuple[bool, str]] | None = None,
    ) -> None:
        self.storage_root = storage_root
        self._sender = sender or post_discord_webhook
        self._tracks: dict[str, _BotAlertTrack] = {}
        self.recent_alerts: list[dict[str, Any]] = []

    def get_config(self) -> dict[str, Any]:
        return load_webhook_config(self.storage_root)

    def update_config(self, update: dict[str, Any]) -> dict[str, Any]:
        return save_webhook_config(self.storage_root, update)

    def send_test_alert(self) -> tuple[bool, str]:
        cfg = self.get_config()
        return self._sender(
            cfg.get("webhook_url", ""),
            "Test Alert — Farm Fleet Monitor",
            "Discord webhook alerts are connected and monitoring all Leaders & Workers for 10-minute stalls, deaths, crashes, and fatal errors.",
            0x38BDF8,
            [
                {"name": "Stall Threshold", "value": f"{cfg.get('stall_minutes', 10)} minutes", "inline": True},
                {"name": "Status", "value": "Enabled" if cfg.get("enabled") else "Disabled", "inline": True},
            ],
        )

    def _emit(
        self,
        cfg: dict[str, Any],
        *,
        event_kind: str,
        bot_name: str,
        pair_name: str,
        role_label: str,
        title: str,
        description: str,
        color: int,
        extra_fields: list[dict[str, Any]],
        now_ts: float,
    ) -> None:
        url = cfg.get("webhook_url", "")
        ok, msg = False, "disabled"
        if cfg.get("enabled") and url:
            fields = [
                {"name": "Bot", "value": f"`{bot_name}` ({role_label})", "inline": True},
                {"name": "Farm Group", "value": pair_name or "Unpaired", "inline": True},
            ] + extra_fields
            ok, msg = self._sender(url, title, description, color, fields)
        self.recent_alerts.append({
            "ts": int(now_ts),
            "kind": event_kind,
            "bot": bot_name,
            "pair": pair_name,
            "role": role_label,
            "title": title,
            "description": description,
            "delivered": ok,
            "delivery_msg": msg,
        })
        if len(self.recent_alerts) > 40:
            self.recent_alerts = self.recent_alerts[-40:]

    def evaluate_all(self, manager: Any, now: float | None = None) -> list[dict[str, Any]]:
        """Inspects every bot/pair and dispatches Discord alerts for deaths, crashes, fatals, or >=10m stalls."""
        ts = time.time() if now is None else float(now)
        cfg = self.get_config()
        stall_limit_s = float(max(1, int(cfg.get("stall_minutes", 10))) * 60)
        fired_before = len(self.recent_alerts)

        # Build bot_id -> (pair_name, role_label, pair_active) lookup
        pair_meta: dict[str, tuple[str, str, bool]] = {}
        for p in manager.pairs.values():
            pname = str(p.get("name") or p.get("id") or "Farm Group")
            lid = p.get("leader_id") or ""
            wid = p.get("worker_id") or ""
            l_bot = manager.bots.get(lid)
            w_bot = manager.bots.get(wid)
            l_st = l_bot.read_status_json() if l_bot else None
            w_st = w_bot.read_status_json() if w_bot else None
            p_active = any(
                bool(s and (s.get("enabled") or str(s.get("group_state") or "IDLE").upper() not in ("IDLE", "COMPLETE")))
                for s in (l_st, w_st)
            )
            if lid:
                pair_meta[lid] = (pname, "Leader", p_active)
            if wid:
                pair_meta[wid] = (pname, "Worker", p_active)

        for bid, bot in list(manager.bots.items()):
            if bid == "admin-donut-probe":
                continue
            tr = self._tracks.setdefault(bid, _BotAlertTrack())
            pname, rlabel, p_active = pair_meta.get(bid, ("Unpaired", "Bot", False))
            st = bot.read_status_json() or {}
            gs = str(st.get("group_state") or "IDLE").upper()
            detail = str(st.get("detail") or "")
            built = int(st.get("built") or 0)
            total = int(st.get("total") or 0)
            acts = int(st.get("acts") or 0)
            rel_y = int(st.get("relY") or 0)
            pos = str(st.get("pos") or "—")
            enabled = bool(st.get("enabled", False))
            death_count = int(st.get("death_count") or 0)
            dead_now = bool(st.get("dead", False))
            fatal_disc = str(st.get("fatal_disconnect") or "").strip()
            mc_alive = bool(bot.mc_proc and bot.mc_proc.poll() is None)
            crashes = len(getattr(bot, "crash_timestamps", []) or [])

            # 1. In-game Death Alert (immediate!)
            if death_count > tr.last_death_count or (dead_now and tr.last_death_count == 0):
                tr.last_death_count = max(death_count, tr.last_death_count + 1)
                self._emit(
                    cfg,
                    event_kind="DEATH",
                    bot_name=bot.username,
                    pair_name=pname,
                    role_label=rlabel,
                    title=f"Bot Died: {bot.username}",
                    description=f"**{bot.username}** ({rlabel}) died in-game! Auto-respawn triggered.",
                    color=0xEF4444,
                    extra_fields=[
                        {"name": "State", "value": f"{gs} (L{max(1, rel_y + 1)}/30)", "inline": True},
                        {"name": "Coords", "value": f"`{pos}`", "inline": True},
                        {"name": "Deaths", "value": str(tr.last_death_count), "inline": True},
                    ],
                    now_ts=ts,
                )

            # 2. Unexpected Process Crash / Exit Alert (immediate!)
            if crashes > tr.last_crash_count:
                tr.last_crash_count = crashes
                self._emit(
                    cfg,
                    event_kind="CRASH",
                    bot_name=bot.username,
                    pair_name=pname,
                    role_label=rlabel,
                    title=f"Bot Crashed / Disconnected: {bot.username}",
                    description=f"**{bot.username}** exited unexpectedly: `{bot.last_error or 'Process exited'}`.",
                    color=0xDC2626,
                    extra_fields=[
                        {"name": "Last State", "value": f"{gs} · {built}/{total}", "inline": True},
                        {"name": "Crashes (10m)", "value": str(crashes), "inline": True},
                    ],
                    now_ts=ts,
                )
            elif crashes < tr.last_crash_count:
                tr.last_crash_count = crashes

            # 3. Fatal Ban / Expired SSID / Low Balance / Error Alert
            fatal_sig = ""
            fatal_title = ""
            fatal_desc = ""
            sess = getattr(bot, "session_status", {}) or {}
            if fatal_disc:
                fatal_sig = f"FATAL_DISC:{fatal_disc}"
                fatal_title = f"Fatal Disconnect / Ban: {bot.username}"
                fatal_desc = f"**{bot.username}** was disconnected fatally and will NOT auto-rejoin:\n`{fatal_disc}`"
            elif sess.get("state") == "invalid" and int(sess.get("http_status") or 0) in (401, 403):
                fatal_sig = f"AUTH:{sess.get('http_status')}"
                fatal_title = f"Expired SSID: {bot.username}"
                fatal_desc = f"**{bot.username}** Mojang SSID returned HTTP {sess.get('http_status')} — paste a fresh token."
            elif gs == "LOW_BALANCE":
                fatal_sig = f"LOW_BAL:{detail}"
                fatal_title = f"Balance Low: {bot.username}"
                fatal_desc = f"**{bot.username}** ran out of balance:\n`{detail}`"

            if fatal_sig and (fatal_sig != tr.last_fatal_sig or (ts - tr.last_fatal_sent_ts) >= ALERT_REPEAT_COOLDOWN_S):
                tr.last_fatal_sig = fatal_sig
                tr.last_fatal_sent_ts = ts
                self._emit(
                    cfg,
                    event_kind="FATAL",
                    bot_name=bot.username,
                    pair_name=pname,
                    role_label=rlabel,
                    title=fatal_title,
                    description=fatal_desc,
                    color=0xF97316 if gs == "LOW_BALANCE" else 0xEF4444,
                    extra_fields=[
                        {"name": "Coords", "value": f"`{pos}`", "inline": True},
                        {"name": "Progress", "value": f"L{max(1, rel_y + 1)}/30 ({built}/{total})", "inline": True},
                    ],
                    now_ts=ts,
                )
            elif not fatal_sig:
                tr.last_fatal_sig = ""

            # 3b. Expensive /shop Vanilla Cancel/Confirm Buy Alert (immediate, deduplicated by event ID!)
            confirm_events = st.get("confirm_buy_events") or []
            if isinstance(confirm_events, list):
                for ev in confirm_events:
                    if not isinstance(ev, dict):
                        continue
                    eid = str(ev.get("id") or "").strip()
                    if not eid or eid in tr.seen_confirm_buy_ids:
                        continue
                    tr.seen_confirm_buy_ids.add(eid)
                    if len(tr.seen_confirm_buy_ids) > 64:
                        tr.seen_confirm_buy_ids = set(list(tr.seen_confirm_buy_ids)[-32:])
                    item_name = str(ev.get("item") or "Unknown Item").strip()
                    qty = int(ev.get("qty") or 64)
                    cost_val = int(ev.get("cost") or -1)
                    src = str(ev.get("source") or "dialog")
                    cost_str = f"${cost_val:,}" if cost_val > 0 else "server-listed price"
                    self._emit(
                        cfg,
                        event_kind="CONFIRM_BUY",
                        bot_name=bot.username,
                        pair_name=pname,
                        role_label=rlabel,
                        title=f"Expensive /shop Confirm Buy: {bot.username}",
                        description=(
                            f"No other option available — buying **{qty}x {item_name}** "
                            f"for **{cost_str}** (confirmed vanilla Cancel/Confirm menu)."
                        ),
                        color=0xA855F7,
                        extra_fields=[
                            {"name": "Item", "value": f"{qty}x {item_name}", "inline": True},
                            {"name": "Amount", "value": cost_str, "inline": True},
                            {"name": "Menu", "value": src, "inline": True},
                        ],
                        now_ts=ts,
                    )

            # 4. 10-Minute Continuous Stopped / Stalled Monitor
            # Track whenever a bot is supposed to be working (pair active OR bot enabled/in-prep, NOT COMPLETE)
            is_complete = gs == "COMPLETE" or (total > 0 and built >= total)
            should_be_working = (not is_complete) and (p_active or enabled or gs not in ("IDLE", "COMPLETE"))
            if should_be_working:
                tr.was_active_in_pair = True

            if not should_be_working or is_complete:
                tr.last_progress_ts = ts
                tr.stall_alert_sent_ts = 0.0
                continue

            proc = st.get("procurement") or {}
            progress_sig = (
                f"{built}|{acts}|{rel_y}|{proc.get('shop_done', 0)}|{proc.get('order_done', 0)}"
                f"|{gs if gs not in ('IDLE', 'ERROR') else 'STOPPED'}|{mc_alive}"
            )
            # Only reset timer on genuine forward progress (or while online & state/built/acts/procurement changed)
            is_stopped_while_pair_active = (not bot.running) or (not mc_alive) or (gs in ("IDLE", "ERROR") and not enabled)
            if not is_stopped_while_pair_active and (progress_sig != tr.last_progress_sig or tr.last_progress_ts == 0.0):
                tr.last_progress_sig = progress_sig
                tr.last_progress_ts = ts
                tr.stall_alert_sent_ts = 0.0
            else:
                if tr.last_progress_ts == 0.0:
                    tr.last_progress_ts = ts
                stalled_s = ts - tr.last_progress_ts
                if stalled_s >= stall_limit_s and (tr.stall_alert_sent_ts == 0.0 or (ts - tr.stall_alert_sent_ts) >= ALERT_REPEAT_COOLDOWN_S):
                    tr.stall_alert_sent_ts = ts
                    mins = int(stalled_s // 60)
                    why = "stopped/offline while Farm Group is active" if is_stopped_while_pair_active else f"no progress in state `{gs}`"
                    self._emit(
                        cfg,
                        event_kind="STALL_10M",
                        bot_name=bot.username,
                        pair_name=pname,
                        role_label=rlabel,
                        title=f"Worker/Bot Stopped {mins}m+: {bot.username}",
                        description=f"**{bot.username}** ({rlabel}) has been {why} for **{mins} minutes** continuously.",
                        color=0xF59E0B,
                        extra_fields=[
                            {"name": "State / Detail", "value": f"`{gs}` — {detail or 'Idle'}", "inline": False},
                            {"name": "Progress", "value": f"L{max(1, rel_y + 1)}/30 ({built}/{total})", "inline": True},
                            {"name": "Coords", "value": f"`{pos}`", "inline": True},
                        ],
                        now_ts=ts,
                    )

        return self.recent_alerts[fired_before:]
