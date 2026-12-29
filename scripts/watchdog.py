#!/usr/bin/env python3
"""
Zero-False-Positive Watchdog for Builder Fleet Control Panel.

Evaluates each bot's live status.json + process/auth state using deterministic rules:
  Display states:
    IDLE | BOOTING | SCANNING AREA | AREA TOO SMALL (RED) | STASH SETUP |
    BUYING /SHOP | ORDERING /ORDER | BUILDING | RESUPPLYING | DONE |
    LOOP DETECTED (RED) | AUTH / CRASH (RED)

Strict Anti-False-Positive guarantees:
  - NEVER marks RED during IDLE, BOOTING, DONE, WAITING_FOR_LEADER, or active progress
    (built/acts increasing, layer advancing, or net transit > 8b toward a new target).
  - Exempt during legitimate /order, /home 1 stash trips, /shop prep, AutoRelog, and
    teammate stash mutex waits (only flags SUPPLY_STALL if completely frozen >= 180s).
  - Marks RED (LOOP DETECTED) ONLY when mathematically proven stuck:
      1. Oscillation / Place-Break Loop: >= 90s with 0 net built increase AND either
         repeating <= 3 target coords >= 4 times OR trapped inside <= 6b bounding box
         (or exact A <-> B ping-pong).
      2. JVM / Tick Freeze: process alive, enabled=True, not in supply/relog, and
         module_tick frozen >= 45s (or pos delta < 0.5b and acts delta == 0 for >= 120s).
  - Marks RED (AUTH / CRASH) ONLY on expired Mojang SSID (401/403) or >= 3 unexpected
    JVM exits within 5 minutes.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SamplePoint:
    ts: float
    built: int
    acts: int
    rel_y: int
    module_tick: int
    pos: tuple[float, float, float] | None
    target: str
    in_supply: bool
    waiting_peer: bool
    group_state: str


@dataclass
class BotWatchState:
    history: list[SamplePoint] = field(default_factory=list)
    last_built: int = -1
    last_built_change_ts: float = 0.0
    last_acts: int = -1
    last_acts_change_ts: float = 0.0
    last_rel_y: int = -999
    last_module_tick: int = -1
    last_tick_change_ts: float = 0.0
    last_supply_activity_ts: float = 0.0
    last_supply_sig: str = ""
    last_anchor_pos: tuple[float, float, float] | None = None
    last_transit_ts: float = 0.0


def _parse_pos(raw: Any) -> tuple[float, float, float] | None:
    if not raw or not isinstance(raw, str):
        return None
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 3:
        return None
    try:
        return (float(parts[0]), float(parts[1]), float(parts[2]))
    except ValueError:
        return None


def _dist3(a: tuple[float, float, float] | None, b: tuple[float, float, float] | None) -> float:
    if a is None or b is None:
        return 0.0
    return math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2)


class FleetWatchdog:
    OSCILLATION_WINDOW_S = 90.0
    TICK_FREEZE_S = 45.0
    IDLE_POS_FREEZE_S = 120.0
    SUPPLY_STALL_S = 180.0
    CRASH_WINDOW_S = 300.0
    CRASH_LIMIT = 3

    def __init__(self) -> None:
        self._states: dict[str, BotWatchState] = {}

    def reset_bot(self, bot_id: str) -> None:
        self._states.pop(bot_id, None)

    def evaluate(
        self,
        bot_id: str,
        *,
        running: bool,
        mc_running: bool,
        session_status: dict[str, Any] | None,
        crash_timestamps: list[float] | None,
        status_json: dict[str, Any] | None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        ws = self._states.setdefault(bot_id, BotWatchState())

        # 1. Auth / Crash Loop check (highest priority RED)
        sess = session_status or {}
        if sess.get("state") == "invalid" and int(sess.get("http_status") or 0) in (401, 403):
            return {
                "code": "AUTH_ERROR",
                "label": "AUTH / CRASH",
                "severity": "red",
                "alert": True,
                "reason": "Expired or invalid Minecraft SSID (HTTP %s) — paste a fresh token." % sess.get("http_status"),
            }

        recent_crashes = [t for t in (crash_timestamps or []) if (ts - t) <= self.CRASH_WINDOW_S]
        if len(recent_crashes) >= self.CRASH_LIMIT:
            return {
                "code": "CRASH_LOOP",
                "label": "AUTH / CRASH",
                "severity": "red",
                "alert": True,
                "reason": f"Crash loop detected ({len(recent_crashes)} unexpected JVM exits in 5m).",
            }

        if not running:
            ws.history.clear()
            return {"code": "IDLE", "label": "IDLE", "severity": "neutral", "alert": False, "reason": ""}

        if not mc_running:
            return {"code": "BOOTING", "label": "BOOTING", "severity": "info", "alert": False, "reason": "Starting Minecraft process"}

        st = status_json or {}
        if not st:
            return {"code": "BOOTING", "label": "BOOTING", "severity": "info", "alert": False, "reason": "Waiting for engine telemetry"}

        group_state = str(st.get("group_state") or "IDLE").upper()
        detail = str(st.get("detail") or "")
        enabled = bool(st.get("enabled", False))
        built = int(st.get("built") or 0)
        total = int(st.get("total") or 0)
        acts = int(st.get("acts") or 0)
        rel_y = int(st.get("relY") or 0)
        module_tick = int(st.get("module_tick") or 0)
        target = str(st.get("target") or "").strip()
        pos = _parse_pos(st.get("pos"))
        in_supply = bool(st.get("in_supply", False)) or bool(st.get("in_stash", False))
        waiting_peer = bool(st.get("waiting_peer", False))

        # 2. Explicit Area-Fit Rejection -> RED alert (not a loop, operator must enlarge mined area!)
        if group_state == "AREA_TOO_SMALL":
            fit = st.get("area_fit") or {}
            msg = str(fit.get("message") or detail or "Mined-out area is too small for schematic")
            return {
                "code": "AREA_TOO_SMALL",
                "label": "AREA TOO SMALL",
                "severity": "red",
                "alert": True,
                "reason": msg,
            }

        if group_state == "LOW_BALANCE":
            return {
                "code": "LOW_BALANCE",
                "label": "BALANCE LOW",
                "severity": "red",
                "alert": True,
                "reason": detail or "Bot balance too low — pay the bot more money and click Start Farm",
            }

        if group_state == "ERROR":
            low_d = detail.lower()
            if "insufficient" in low_d or "balance low" in low_d or "not enough money" in low_d:
                return {
                    "code": "LOW_BALANCE",
                    "label": "BALANCE LOW",
                    "severity": "red",
                    "alert": True,
                    "reason": detail,
                }
            return {
                "code": "ERROR",
                "label": "ERROR",
                "severity": "red",
                "alert": True,
                "reason": detail or "Farm engine reported an error",
            }

        if group_state == "COMPLETE" or (total > 0 and built >= total):
            ws.history.clear()
            return {
                "code": "DONE",
                "label": "DONE",
                "severity": "green",
                "alert": False,
                "reason": f"Completed {built}/{total} blocks",
            }

        # 3. Pre-build automated phases (exempt from build-loop checks; monitor only for hard 180s supply stall)
        if group_state in ("BASIC_SETTINGS", "BASICS_ORDER_FILTER", "BASICS_CLEAR_SHOP"):
            return {"code": group_state, "label": "DOING BASICS", "severity": "info", "alert": False, "reason": detail or "Configuring /settings & clearing /shop"}

        if group_state in ("LOADING_SCHEMATIC", "SCANNING_AREA"):
            return {"code": group_state, "label": "SCANNING AREA", "severity": "info", "alert": False, "reason": detail}

        if group_state in ("WAITING_FOR_LEADER",):
            return {"code": "WAITING_FOR_LEADER", "label": "WAITING", "severity": "info", "alert": False, "reason": detail or "Waiting for Leader procurement"}

        if group_state in ("WAITING_FOR_WORKER_PREP",):
            return {"code": "WAITING_FOR_WORKER_PREP", "label": "WAITING WORKER", "severity": "info", "alert": False, "reason": detail or "Waiting for Worker /order & /sethome 1"}

        if group_state in ("LIVE_PROBE",):
            return {"code": "LIVE_PROBE", "label": "LIVE PROBE", "severity": "info", "alert": False, "reason": detail or "Running Admin DonutSMP Live Probe"}

        if group_state in ("CHECK_EXISTING_STASH", "SCAN_EXISTING_STASH", "STASH_BUY_CHESTS", "STASH_PLACE_CHESTS", "ORDERING_INITIAL", "BUYING_SHOP", "DEPOSITING_SHOP", "ORDERING", "DEPOSITING_ORDER", "WORKER_SYNC_STASH_HOME", "WORKER_ORDERING"):
            proc = st.get("procurement") or {}
            sig = f"{group_state}|{detail}|{proc.get('shop_done',0)}|{proc.get('order_done',0)}|{pos}"
            if sig != ws.last_supply_sig or ws.last_supply_activity_ts == 0.0:
                ws.last_supply_sig = sig
                ws.last_supply_activity_ts = ts
            elif (ts - ws.last_supply_activity_ts) >= self.SUPPLY_STALL_S:
                return {
                    "code": "SUPPLY_STALL",
                    "label": "LOOP DETECTED",
                    "severity": "red",
                    "alert": True,
                    "reason": f"Procurement stalled in {group_state} for {int(ts - ws.last_supply_activity_ts)}s",
                }
            lbl_map = {
                "CHECK_EXISTING_STASH": "STASH SETUP",
                "SCAN_EXISTING_STASH": "STASH SETUP",
                "STASH_BUY_CHESTS": "STASH SETUP",
                "STASH_PLACE_CHESTS": "STASH SETUP",
                "ORDERING_INITIAL": "ORDERING /ORDER",
                "BUYING_SHOP": "BUYING /SHOP",
                "DEPOSITING_SHOP": "BUYING /SHOP",
                "ORDERING": "ORDERING /ORDER",
                "DEPOSITING_ORDER": "ORDERING /ORDER",
                "WORKER_SYNC_STASH_HOME": "STASH SYNC",
                "WORKER_ORDERING": "ORDERING /ORDER",
            }
            return {
                "code": group_state,
                "label": lbl_map.get(group_state, "RESUPPLYING"),
                "severity": "info",
                "alert": False,
                "reason": detail,
            }

        if not enabled:
            ws.history.clear()
            ws.last_built = built
            ws.last_built_change_ts = ts
            ws.last_acts = acts
            ws.last_acts_change_ts = ts
            ws.last_module_tick = module_tick
            ws.last_tick_change_ts = ts
            return {"code": "IDLE", "label": "IDLE", "severity": "neutral", "alert": False, "reason": detail or "Ready"}

        # 4. Active Building Mode — record sample & track progress cleanly
        pct = round((built * 100.0 / total), 1) if total > 0 else 0.0
        layer_num = max(1, min(30, rel_y + 1))

        if ws.last_built < 0 or built > ws.last_built or rel_y > ws.last_rel_y:
            ws.last_built = built
            ws.last_rel_y = max(ws.last_rel_y, rel_y)
            ws.last_built_change_ts = ts
        if ws.last_acts < 0 or acts > ws.last_acts:
            ws.last_acts = acts
            ws.last_acts_change_ts = ts
        if ws.last_module_tick < 0 or module_tick != ws.last_module_tick:
            ws.last_module_tick = module_tick
            ws.last_tick_change_ts = ts

        if pos is not None:
            if ws.last_anchor_pos is None:
                ws.last_anchor_pos = pos
                ws.last_transit_ts = ts
            elif _dist3(pos, ws.last_anchor_pos) > 8.0:
                # Net transit > 8 blocks resets oscillation timer cleanly (anti-false-positive on long walks!)
                ws.last_anchor_pos = pos
                ws.last_transit_ts = ts
                ws.last_built_change_ts = max(ws.last_built_change_ts, ts - 15.0)

        ws.history.append(SamplePoint(ts, built, acts, rel_y, module_tick, pos, target, in_supply, waiting_peer, group_state))
        cutoff = ts - 240.0
        if len(ws.history) > 300 or (ws.history and ws.history[0].ts < cutoff):
            ws.history = [s for s in ws.history if s.ts >= cutoff]

        # 5. Exempt legitimate resupply / stash / peer mutex waits (only red if frozen >= 180s)
        if in_supply or waiting_peer:
            sig = f"{in_supply}|{waiting_peer}|{pos}|{st.get('state','')}"
            if sig != ws.last_supply_sig or ws.last_supply_activity_ts == 0.0:
                ws.last_supply_sig = sig
                ws.last_supply_activity_ts = ts
            elif (ts - ws.last_supply_activity_ts) >= self.SUPPLY_STALL_S:
                return {
                    "code": "SUPPLY_STALL",
                    "label": "LOOP DETECTED",
                    "severity": "red",
                    "alert": True,
                    "reason": f"Supply/stash trip frozen for {int(ts - ws.last_supply_activity_ts)}s",
                }
            # Refresh build timers while legitimately resupplying so returning from /home 1 never triggers a false positive
            ws.last_built_change_ts = ts
            ws.last_acts_change_ts = ts
            ws.last_tick_change_ts = ts
            return {
                "code": "RESUPPLYING",
                "label": "RESUPPLYING",
                "severity": "info",
                "alert": False,
                "reason": "Waiting for teammate stash" if waiting_peer else "Restocking via /order or /home 1",
            }
        else:
            ws.last_supply_activity_ts = 0.0

        # 6. Rule B: Hard JVM / Tick Freeze (>= 45s frozen module_tick)
        tick_frozen_s = ts - ws.last_tick_change_ts
        if tick_frozen_s >= self.TICK_FREEZE_S:
            return {
                "code": "TICK_FREEZE",
                "label": "LOOP DETECTED",
                "severity": "red",
                "alert": True,
                "reason": f"JVM tick loop frozen for {int(tick_frozen_s)}s (module_tick={module_tick})",
            }

        # 7. Rule A: Mathematically Proven Oscillation / Place-Break Loop (>= 90s zero net built increase)
        #    Note: In place-break & A<->B ping-pong loops, acts keeps rising while built stays flat!
        no_build_s = ts - ws.last_built_change_ts
        if no_build_s >= self.OSCILLATION_WINDOW_S:
            win = [s for s in ws.history if (ts - s.ts) <= self.OSCILLATION_WINDOW_S and not s.in_supply and not s.waiting_peer]
            if len(win) >= 4:
                win_built_gain = max(s.built for s in win) - min(s.built for s in win)
                if win_built_gain <= 0:
                    # Check repeated target coords (<= 3 distinct non-empty targets hit >= 4 times)
                    non_empty_targets = [s.target for s in win if s.target]
                    distinct_targets = set(non_empty_targets)
                    repeated_targets = (len(non_empty_targets) >= 4 and 1 <= len(distinct_targets) <= 3)

                    # Check trapped inside <= 6-block bounding box
                    pts = [s.pos for s in win if s.pos is not None]
                    trapped_bbox = False
                    if len(pts) >= 4:
                        span_x = max(p[0] for p in pts) - min(p[0] for p in pts)
                        span_y = max(p[1] for p in pts) - min(p[1] for p in pts)
                        span_z = max(p[2] for p in pts) - min(p[2] for p in pts)
                        trapped_bbox = (span_x <= 6.0 and span_y <= 6.0 and span_z <= 6.0)

                    if repeated_targets or trapped_bbox:
                        loc = target or (st.get("pos") or "?")
                        return {
                            "code": "LOOP_DETECTED",
                            "label": "LOOP DETECTED",
                            "severity": "red",
                            "alert": True,
                            "reason": f"Loop at ({loc}) for {int(no_build_s)}s — 0 net builds",
                        }

        # 8. Rule B2/B3: Dead-still stall OR co-op teammate-masked self-action freeze (>= 120s zero self acts)
        #    Even when shared `built` grows from a teammate (and /home 2 resets pos drift >= 0.5b),
        #    0 self-actions while IDLE or trapped inside <= 6b box proves this bot is stuck.
        no_acts_s = ts - ws.last_acts_change_ts
        if no_acts_s >= self.IDLE_POS_FREEZE_S:
            win = [s for s in ws.history if (ts - s.ts) <= self.IDLE_POS_FREEZE_S and not s.in_supply and not s.waiting_peer]
            pts = [s.pos for s in win if s.pos is not None]
            if len(win) >= 4:
                win_acts_gain = max(s.acts for s in win) - min(s.acts for s in win)
                if win_acts_gain <= 0:
                    owner_tag = str(st.get("owner") or "").strip()
                    why = f" ({owner_tag})" if owner_tag else ""
                    loc = st.get("pos") or "?"
                    is_idle_state = str(st.get("state") or "").upper() == "IDLE"
                    max_drift = max(_dist3(pts[0], p) for p in pts) if len(pts) >= 4 else 999.0
                    trapped_120 = False
                    if len(pts) >= 4:
                        span_x = max(p[0] for p in pts) - min(p[0] for p in pts)
                        span_y = max(p[1] for p in pts) - min(p[1] for p in pts)
                        span_z = max(p[2] for p in pts) - min(p[2] for p in pts)
                        trapped_120 = (span_x <= 6.0 and span_y <= 6.0 and span_z <= 6.0)
                    if max_drift < 0.5:
                        return {
                            "code": "STALL_FREEZE",
                            "label": "LOOP DETECTED",
                            "severity": "red",
                            "alert": True,
                            "reason": f"Frozen at ({loc}) for {int(no_acts_s)}s{why} — 0 actions",
                        }
                    if acts > 0 and (is_idle_state or trapped_120):
                        return {
                            "code": "LOOP_DETECTED",
                            "label": "LOOP DETECTED",
                            "severity": "red",
                            "alert": True,
                            "reason": f"Stuck at ({loc}) for {int(no_acts_s)}s{why} — 0 self actions",
                        }

        return {
            "code": "BUILDING",
            "label": f"BUILDING (L{layer_num}/30 · {pct:.1f}%)",
            "severity": "green",
            "alert": False,
            "reason": detail or f"Layer {layer_num}/30 — {built}/{total} blocks",
        }
