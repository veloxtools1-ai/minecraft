#!/usr/bin/env python3
"""
Real Render Container Telemetry, Per-Instance CPU/RAM/TPS Sampler,
Lag & Risk Detector, and Orphan/Old Process Scanner.

Zero external dependencies (pure Python stdlib).

Design goals:
  - Reads TRUE Render container limits & usage from Linux cgroup v2 (/sys/fs/cgroup/*)
    first, falling back to cgroup v1, then /proc/stat + /proc/meminfo, and finally
    Windows Win32 APIs when testing locally on PC.
  - Subtracts reclaimable Linux inactive_file page cache from cgroup memory.current
    so reported RAM matches Render's official Memory chart and `docker stats`.
  - Reads CFS CPU throttling (cpu.stat throttled_usec) to catch hidden Render CPU
    quota throttling before it causes Minecraft tick stalls or GrimAC flags.
  - Tracks per-instance process-tree CPU%, RSS MB, Xmx %, and real effective Bot TPS
    (from status.json module_tick delta) to pinpoint the EXACT lagging / at-risk instance.
  - Scans /proc for ANY running old / orphan / untracked Minecraft Java, Xvfb, ffmpeg,
    x11vnc, websockify, openbox, or socks5_tunnel processes not owned by active bots so
    Admin can see and kill every hidden background process.
"""
from __future__ import annotations

import ctypes
import os
import platform
import re
import signal
import threading
import time
from typing import Any


ORPHAN_MATCH_PATTERNS = (
    ("java-mc", lambda cmd: "java" in cmd[0].lower() and any(k in " ".join(cmd).lower() for k in ("minecraft", "fabric", "knotclient", "corz", "--gamedir", "lwjgl"))),
    ("xvfb", lambda cmd: os.path.basename(cmd[0]).lower() == "xvfb"),
    ("ffmpeg", lambda cmd: os.path.basename(cmd[0]).lower() == "ffmpeg" and "x11grab" in " ".join(cmd).lower()),
    ("x11vnc", lambda cmd: os.path.basename(cmd[0]).lower() == "x11vnc"),
    ("websockify", lambda cmd: "websockify" in " ".join(cmd).lower()),
    ("openbox", lambda cmd: os.path.basename(cmd[0]).lower() == "openbox"),
    ("tunnel", lambda cmd: "socks5_tunnel.py" in " ".join(cmd)),
)


def parse_xmx_mb(raw_xmx: Any, default_mb: float = 4096.0) -> float:
    s = str(raw_xmx or "").strip().upper()
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([GMK]?)$", s)
    if not m:
        return default_mb
    val = float(m.group(1))
    unit = m.group(2)
    if unit == "G":
        return round(val * 1024.0, 1)
    if unit == "K":
        return round(val / 1024.0, 1)
    return round(val, 1)


def _read_text(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _parse_kv_file(path: str) -> dict[str, int]:
    raw = _read_text(path)
    out: dict[str, int] = {}
    if not raw:
        return out
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            try:
                out[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return out


def _read_cgroup_memory(cgroup_root: str = "/sys/fs/cgroup") -> dict[str, Any] | None:
    """Reads real container working-set RAM and hard limit from cgroup v2 or v1."""
    # cgroup v2
    cur_raw = _read_text(os.path.join(cgroup_root, "memory.current"))
    max_raw = _read_text(os.path.join(cgroup_root, "memory.max"))
    if cur_raw is not None:
        try:
            cur_bytes = int(cur_raw.strip())
            stat = _parse_kv_file(os.path.join(cgroup_root, "memory.stat"))
            inactive_file = stat.get("inactive_file", 0)
            working_bytes = max(0, cur_bytes - inactive_file)
            limit_bytes: int | None = None
            if max_raw and max_raw.strip().lower() != "max":
                lim = int(max_raw.strip())
                # Guard against bogus 2^63-1 unlimited sentinel
                if 0 < lim < (1 << 58):
                    limit_bytes = lim
            swap_raw = _read_text(os.path.join(cgroup_root, "memory.swap.current"))
            swap_mb = round(int(swap_raw.strip()) / (1024.0 * 1024.0), 1) if (swap_raw and swap_raw.strip().isdigit()) else 0.0
            return {
                "source": "cgroup-v2",
                "used_bytes": working_bytes,
                "raw_bytes": cur_bytes,
                "cache_bytes": inactive_file,
                "limit_bytes": limit_bytes,
                "swap_used_mb": swap_mb,
            }
        except Exception:
            pass

    # cgroup v1
    v1_cur = _read_text(os.path.join(cgroup_root, "memory", "memory.usage_in_bytes"))
    v1_max = _read_text(os.path.join(cgroup_root, "memory", "memory.limit_in_bytes"))
    if v1_cur is not None:
        try:
            cur_bytes = int(v1_cur.strip())
            stat = _parse_kv_file(os.path.join(cgroup_root, "memory", "memory.stat"))
            inactive_file = stat.get("total_inactive_file", stat.get("inactive_file", 0))
            working_bytes = max(0, cur_bytes - inactive_file)
            limit_bytes = None
            if v1_max and v1_max.strip().isdigit():
                lim = int(v1_max.strip())
                if 0 < lim < (1 << 58):
                    limit_bytes = lim
            return {
                "source": "cgroup-v1",
                "used_bytes": working_bytes,
                "raw_bytes": cur_bytes,
                "cache_bytes": inactive_file,
                "limit_bytes": limit_bytes,
                "swap_used_mb": 0.0,
            }
        except Exception:
            pass
    return None


def _read_cgroup_cpu(cgroup_root: str = "/sys/fs/cgroup") -> dict[str, Any] | None:
    """Reads cumulative container CPU usage (usec), CFS throttle stats, and vCPU quota."""
    # cgroup v2
    stat = _parse_kv_file(os.path.join(cgroup_root, "cpu.stat"))
    if "usage_usec" in stat:
        limit_vcpus: float | None = None
        max_raw = _read_text(os.path.join(cgroup_root, "cpu.max"))
        if max_raw:
            parts = max_raw.strip().split()
            if len(parts) >= 2 and parts[0].lower() != "max":
                try:
                    quota = int(parts[0])
                    period = int(parts[1])
                    if quota > 0 and period > 0:
                        limit_vcpus = round(quota / float(period), 2)
                except ValueError:
                    pass
        return {
            "source": "cgroup-v2",
            "usage_usec": stat["usage_usec"],
            "throttled_usec": stat.get("throttled_usec", 0),
            "nr_throttled": stat.get("nr_throttled", 0),
            "limit_vcpus": limit_vcpus,
        }

    # cgroup v1
    v1_usage = _read_text(os.path.join(cgroup_root, "cpuacct", "cpuacct.usage"))
    if v1_usage and v1_usage.strip().isdigit():
        usage_usec = int(v1_usage.strip()) // 1000
        limit_vcpus = None
        q_raw = _read_text(os.path.join(cgroup_root, "cpu", "cpu.cfs_quota_us"))
        p_raw = _read_text(os.path.join(cgroup_root, "cpu", "cpu.cfs_period_us"))
        if q_raw and p_raw:
            try:
                q, p = int(q_raw.strip()), int(p_raw.strip())
                if q > 0 and p > 0:
                    limit_vcpus = round(q / float(p), 2)
            except ValueError:
                pass
        v1_stat = _parse_kv_file(os.path.join(cgroup_root, "cpu", "cpu.stat"))
        return {
            "source": "cgroup-v1",
            "usage_usec": usage_usec,
            "throttled_usec": v1_stat.get("throttled_time", 0) // 1000,
            "nr_throttled": v1_stat.get("nr_throttled", 0),
            "limit_vcpus": limit_vcpus,
        }
    return None


def _read_proc_meminfo() -> tuple[float, float]:
    """Returns (used_mb, total_mb) from Linux /proc/meminfo."""
    info: dict[str, int] = {}
    raw = _read_text("/proc/meminfo")
    if not raw:
        return 0.0, 0.0
    for line in raw.splitlines():
        k, _, rest = line.partition(":")
        tok = rest.strip().split()
        if tok and tok[0].isdigit():
            info[k] = int(tok[0])
    tot_kb = info.get("MemTotal", 0)
    avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
    tot_mb = round(tot_kb / 1024.0, 1)
    used_mb = round(max(0, tot_kb - avail_kb) / 1024.0, 1)
    return used_mb, tot_mb


def _read_windows_memory() -> tuple[float, float]:
    try:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
        tot_mb = round(st.ullTotalPhys / (1024.0 * 1024.0), 1)
        used_mb = round((st.ullTotalPhys - st.ullAvailPhys) / (1024.0 * 1024.0), 1)
        return used_mb, tot_mb
    except Exception:
        return 0.0, 0.0


def _read_windows_cpu_times() -> tuple[int, int] | None:
    """Returns (idle_100ns, total_100ns) on Windows via GetSystemTimes."""
    try:
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]
        idle_t, kern_t, user_t = FILETIME(), FILETIME(), FILETIME()
        ok = ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle_t), ctypes.byref(kern_t), ctypes.byref(user_t))
        if not ok:
            return None
        def _to_int(ft: FILETIME) -> int:
            return (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        idle = _to_int(idle_t)
        total = _to_int(kern_t) + _to_int(user_t)
        return idle, total
    except Exception:
        return None


def _scan_linux_proc_table() -> dict[int, dict[str, Any]]:
    """Reads all live Linux processes from /proc/<pid> cleanly with zero subprocess calls."""
    procs: dict[int, dict[str, Any]] = {}
    if not os.path.isdir("/proc"):
        return procs
    clk_tck = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0
    uptime_s = 0.0
    up_raw = _read_text("/proc/uptime")
    if up_raw:
        try:
            uptime_s = float(up_raw.strip().split()[0])
        except Exception:
            uptime_s = 0.0

    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        pdir = f"/proc/{pid}"
        stat_raw = _read_text(f"{pdir}/stat")
        if not stat_raw:
            continue
        rparen = stat_raw.rfind(")")
        if rparen < 0:
            continue
        rest = stat_raw[rparen + 2:].split()
        if len(rest) < 20:
            continue
        try:
            state = rest[0]
            ppid = int(rest[1])
            utime = int(rest[11])
            stime = int(rest[12])
            start_ticks = int(rest[19])
            cpu_sec = (utime + stime) / clk_tck
            age_s = max(0, int(uptime_s - (start_ticks / clk_tck))) if uptime_s > 0 else 0
        except (ValueError, IndexError):
            continue

        rss_mb = 0.0
        threads = 1
        st_raw = _read_text(f"{pdir}/status")
        if st_raw:
            for line in st_raw.splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_mb = round(int(parts[1]) / 1024.0, 1)
                elif line.startswith("Threads:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        threads = int(parts[1])

        cmd_raw = _read_text(f"{pdir}/cmdline")
        cmd_parts = [p for p in (cmd_raw or "").split("\x00") if p]
        procs[pid] = {
            "pid": pid,
            "ppid": ppid,
            "state": state,
            "cpu_sec": cpu_sec,
            "rss_mb": rss_mb,
            "threads": threads,
            "age_s": age_s,
            "cmd": cmd_parts,
        }
    return procs


def _guess_bot_from_cmd(cmd: list[str]) -> str:
    joined = " ".join(cmd)
    m_dir = re.search(r"--gameDir\s+\S*[/\\]bots[/\\]([a-zA-Z0-9_-]+)", joined)
    if m_dir:
        return m_dir.group(1)
    m_user = re.search(r"--username\s+(\S+)", joined)
    if m_user:
        return m_user.group(1)
    m_disp = re.search(r"(?:^|\s)(:\d{2,4})(?:\s|$)", joined)
    if m_disp:
        return f"display {m_disp.group(1)}"
    return ""


def _classify_orphan_kind(cmd: list[str]) -> str | None:
    if not cmd:
        return None
    for kind, pred in ORPHAN_MATCH_PATTERNS:
        try:
            if pred(cmd):
                return kind
        except Exception:
            pass
    return None


SUSTAINED_LAG_SECONDS = 45.0
SUSTAINED_RISK_SECONDS = 90.0


def evaluate_instance_lag_risk(
    *,
    bot_id: str,
    username: str,
    running: bool,
    mc_running: bool,
    suspended: bool,
    cpu_pct: float,
    rss_mb: float,
    xmx_mb: float,
    effective_tps: float | None,
    heartbeat_age_s: float | None,
    uptime_s: int,
    watchdog: dict[str, Any] | None,
    container_cpu_pct: float,
    container_ram_pct: float,
    container_throttled_pct: float,
    render_mode: str = "headless",
    unpaired: bool = False,
    builder_enabled: bool = True,
    group_state: str = "",
    in_supply: bool = False,
    sustained_critical_s: float | None = None,
    sustained_warn_s: float | None = None,
) -> dict[str, Any]:
    """
    Deterministic per-instance lag & risk classifier with sustained-duration gating
    (prevents instant/false-positive AT RISK flags on idle bots, brief GC spikes, or self-test bots!).
    """
    ram_pct = round(min(999.0, (rss_mb * 100.0 / xmx_mb)), 1) if xmx_mb > 0 else 0.0
    if suspended:
        return {
            "risk": "suspended",
            "severity": "neutral",
            "lagging": False,
            "at_risk": False,
            "ram_pct": ram_pct,
            "reasons": ["Suspended by Admin (CPU/RAM freed)"],
            "summary": "Suspended by Admin",
            "raw_critical": False,
            "raw_warn": False,
        }
    if not running and not mc_running:
        return {
            "risk": "offline",
            "severity": "neutral",
            "lagging": False,
            "at_risk": False,
            "ram_pct": 0.0,
            "reasons": [],
            "summary": "Offline",
            "raw_critical": False,
            "raw_warn": False,
        }

    critical_reasons: list[str] = []
    warn_reasons: list[str] = []
    immediate_critical = False
    wd = watchdog or {}

    # 1. Watchdog critical alert (only genuine fatal/loop alerts — NOT harmless idle or AREA_TOO_SMALL!)
    wd_code = str(wd.get("code") or "").upper()
    if wd.get("alert") and wd_code != "AREA_TOO_SMALL":
        critical_reasons.append(f"{wd.get('label', 'ALERT')}: {wd.get('reason', 'Watchdog alert')}")
        if wd_code in ("AUTH_EXPIRED", "CRASH_LOOP", "LOOP_DETECTED", "TICK_FREEZE"):
            immediate_critical = True

    # 2. Effective client TPS check — ONLY when AutoBuilder is actively building!
    #    Idle/paused/stopped/in-supply bots do NOT advance module_tick, so NEVER flag 0.0 TPS on them!
    actively_building = bool(builder_enabled) and (str(group_state or "").upper() not in ("IDLE", "COMPLETE", "AREA_TOO_SMALL", "ERROR")) and (not in_supply)
    if actively_building and effective_tps is not None and uptime_s >= 60:
        if effective_tps < 12.0:
            critical_reasons.append(f"Severe tick lag ({effective_tps:.1f}/20 TPS)")
        elif effective_tps < 16.0:
            warn_reasons.append(f"Tick rate dropping ({effective_tps:.1f}/20 TPS)")

    # 3. JVM Heartbeat staleness (only when genuinely frozen for >= 25s while running)
    if mc_running and heartbeat_age_s is not None and uptime_s >= 90:
        if heartbeat_age_s >= 25.0:
            critical_reasons.append(f"JVM heartbeat frozen ({int(heartbeat_age_s)}s stale)")
        elif heartbeat_age_s >= 12.0:
            warn_reasons.append(f"Slow heartbeat ({int(heartbeat_age_s)}s)")

    # 4. Per-instance CPU saturation (100% = 1 full vCPU core; headless bot uses ~40-80%)
    if cpu_pct >= 240.0:
        critical_reasons.append(f"Runaway CPU ({cpu_pct:.0f}% = {cpu_pct/100.0:.2f} vCPU)")
    elif cpu_pct >= 160.0:
        hint = " (visual mode active)" if render_mode == "visual" else ""
        warn_reasons.append(f"High CPU ({cpu_pct:.0f}% = {cpu_pct/100.0:.2f} vCPU){hint}")

    # 5. Per-instance RAM saturation vs -Xmx (+ 1024 MB ZGC/Metaspace/Mesa native overhead headroom)
    if xmx_mb > 0 and rss_mb > 0:
        eff_rss_budget_mb = xmx_mb + 1024.0
        eff_rss_pct = round(min(200.0, rss_mb * 100.0 / eff_rss_budget_mb), 1)
        if eff_rss_pct >= 96.0:
            critical_reasons.append(f"OOM risk ({rss_mb:.0f}/{eff_rss_budget_mb:.0f} MB RSS budget · {eff_rss_pct:.0f}%)")
        elif eff_rss_pct >= 88.0:
            warn_reasons.append(f"High heap/RSS ({rss_mb:.0f}/{eff_rss_budget_mb:.0f} MB RSS budget · {eff_rss_pct:.0f}%)")

    # 6. Container-wide CPU/RAM contention impacting this active instance
    if container_cpu_pct >= 90.0 and cpu_pct >= 55.0:
        critical_reasons.append(f"Container CPU saturated ({container_cpu_pct:.0f}%)")
    elif container_cpu_pct >= 78.0 and cpu_pct >= 65.0:
        warn_reasons.append(f"Container CPU pressure ({container_cpu_pct:.0f}%)")

    if container_throttled_pct >= 10.0 and cpu_pct >= 50.0:
        critical_reasons.append(f"Render CFS CPU throttling ({container_throttled_pct:.1f}%)")
    elif container_throttled_pct >= 3.5 and cpu_pct >= 50.0:
        warn_reasons.append(f"CPU quota throttling ({container_throttled_pct:.1f}%)")

    if container_ram_pct >= 92.0 and rss_mb >= 512.0:
        critical_reasons.append(f"Container RAM critical ({container_ram_pct:.0f}%)")
    elif container_ram_pct >= 82.0 and rss_mb >= 512.0:
        warn_reasons.append(f"Container RAM high ({container_ram_pct:.0f}%)")

    raw_critical = bool(critical_reasons)
    raw_warn = bool(warn_reasons) or raw_critical

    # Sustained-duration gate: only escalate to AT RISK / LAGGING once the condition actually persists!
    # (When sustained_*_s is None — e.g. pure unit calls — evaluate directly.)
    crit_ready = raw_critical and (
        immediate_critical
        or sustained_critical_s is None
        or sustained_critical_s >= SUSTAINED_RISK_SECONDS
    )
    warn_ready = raw_warn and (
        immediate_critical
        or sustained_warn_s is None
        or sustained_warn_s >= SUSTAINED_LAG_SECONDS
    )

    all_reasons = critical_reasons + warn_reasons
    if crit_ready:
        dur_txt = f" ({int(sustained_critical_s)}s)" if (sustained_critical_s and not immediate_critical) else ""
        return {
            "risk": "at_risk",
            "severity": "danger",
            "lagging": True,
            "at_risk": True,
            "ram_pct": ram_pct,
            "reasons": all_reasons,
            "summary": " · ".join(critical_reasons[:2]) + dur_txt,
            "raw_critical": raw_critical,
            "raw_warn": raw_warn,
        }
    if warn_ready:
        shown = warn_reasons if warn_reasons else critical_reasons
        dur_txt = f" ({int(sustained_warn_s)}s)" if sustained_warn_s else ""
        return {
            "risk": "lagging",
            "severity": "warn",
            "lagging": True,
            "at_risk": False,
            "ram_pct": ram_pct,
            "reasons": all_reasons,
            "summary": " · ".join(shown[:2]) + dur_txt,
            "raw_critical": raw_critical,
            "raw_warn": raw_warn,
        }
    return {
        "risk": "healthy",
        "severity": "ok",
        "lagging": False,
        "at_risk": False,
        "ram_pct": ram_pct,
        "reasons": [],
        "summary": "Healthy",
        "raw_critical": raw_critical,
        "raw_warn": raw_warn,
    }


def evaluate_container_lag_warning(
    container_cpu_pct: float,
    container_used_vcpus: float,
    container_limit_vcpus: float,
    container_throttled_pct: float,
    container_ram_pct: float,
    container_ram_used_gb: float,
    container_ram_total_gb: float,
    instance_risks: list[dict[str, Any]],
    orphans: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregates container + per-instance + orphan metrics into one clear top-level lag warning."""
    reasons: list[str] = []
    level = "ok"

    def _bump(new_lvl: str) -> None:
        nonlocal level
        order = {"ok": 0, "warning": 1, "critical": 2}
        if order[new_lvl] > order[level]:
            level = new_lvl

    if container_cpu_pct >= 88.0:
        _bump("critical")
        reasons.append(f"Render CPU critical: {container_cpu_pct:.1f}% ({container_used_vcpus:.2f}/{container_limit_vcpus:.1f} vCPU)")
    elif container_cpu_pct >= 72.0:
        _bump("warning")
        reasons.append(f"Render CPU elevated: {container_cpu_pct:.1f}% ({container_used_vcpus:.2f}/{container_limit_vcpus:.1f} vCPU)")

    if container_throttled_pct >= 8.0:
        _bump("critical")
        reasons.append(f"CPU quota throttled {container_throttled_pct:.1f}% — bots may drop ticks or flag anticheat")
    elif container_throttled_pct >= 2.0:
        _bump("warning")
        reasons.append(f"CPU quota throttling detected ({container_throttled_pct:.1f}%)")

    if container_ram_pct >= 90.0:
        _bump("critical")
        reasons.append(f"Render RAM critical: {container_ram_used_gb:.2f}/{container_ram_total_gb:.1f} GB ({container_ram_pct:.1f}%) — OOMKill imminent")
    elif container_ram_pct >= 78.0:
        _bump("warning")
        reasons.append(f"Render RAM high: {container_ram_used_gb:.2f}/{container_ram_total_gb:.1f} GB ({container_ram_pct:.1f}%)")

    flagged_instances: list[dict[str, Any]] = []
    for inst in instance_risks:
        if inst.get("at_risk") or inst.get("lagging"):
            flagged_instances.append(inst)
            _bump("critical" if inst.get("at_risk") else "warning")

    orphan_cpu = round(sum(float(o.get("cpu_pct") or 0.0) for o in orphans), 1)
    orphan_rss = round(sum(float(o.get("rss_mb") or 0.0) for o in orphans), 1)
    if orphans:
        if orphan_cpu >= 80.0 or orphan_rss >= 2048.0:
            _bump("critical")
        else:
            _bump("warning")
        reasons.append(f"{len(orphans)} untracked/old process(es) still running ({orphan_cpu:.0f}% CPU, {orphan_rss:.0f} MB RAM)")

    flagged_instances.sort(key=lambda x: (0 if x.get("at_risk") else 1, -(x.get("cpu_pct") or 0.0)))

    if level == "ok":
        summary = f"Healthy — CPU {container_cpu_pct:.1f}% ({container_used_vcpus:.2f}/{container_limit_vcpus:.1f} vCPU) · RAM {container_ram_used_gb:.2f}/{container_ram_total_gb:.1f} GB"
    else:
        parts = list(reasons)
        if flagged_instances:
            names = ", ".join(f"{x['username']} ({x['risk'].replace('_', ' ').upper()})" for x in flagged_instances[:4])
            parts.append(f"Affected: {names}")
        summary = " · ".join(parts)

    return {
        "level": level,
        "active": level != "ok",
        "summary": summary,
        "reasons": reasons,
        "at_risk_instances": flagged_instances,
        "at_risk_count": sum(1 for x in flagged_instances if x.get("at_risk")),
        "lagging_count": len(flagged_instances),
        "orphan_count": len(orphans),
        "orphan_cpu_pct": orphan_cpu,
        "orphan_rss_mb": orphan_rss,
    }


class RenderTelemetrySampler:
    """Thread-safe stateful sampler for real Render container + per-instance + orphan telemetry."""

    def __init__(self, cgroup_root: str = "/sys/fs/cgroup") -> None:
        self.cgroup_root = cgroup_root
        self._lock = threading.Lock()
        self._last_cg_cpu_usec: int | None = None
        self._last_cg_throttled_usec: int | None = None
        self._last_cg_wall: float = 0.0
        self._last_proc_stat: tuple[int, int] | None = None
        self._last_win_cpu: tuple[int, int] | None = None
        self._last_container_cpu_pct: float = 0.0
        self._last_container_used_vcpus: float = 0.0
        self._last_container_throttled_pct: float = 0.0

        # Per-PID previous (wall_t, cpu_sec) for exact per-process CPU% delta
        self._pid_cpu_hist: dict[int, tuple[float, float]] = {}
        # Per-bot previous (ts_ms, module_tick, last_measured_tps) for effective Bot TPS
        self._bot_tick_hist: dict[str, tuple[int, int, float | None]] = {}
        # Sustained condition onset timestamps per bot_id so transient spikes NEVER cause false AT RISK!
        self._crit_since: dict[str, float] = {}
        self._warn_since: dict[str, float] = {}
        self._last_snapshot: dict[str, Any] | None = None
        self._killable_orphan_pids: set[int] = set()

    def sample_container(self) -> dict[str, Any]:
        sys_name = platform.system().lower()
        now = time.monotonic()
        host_cores = float(os.cpu_count() or 1)
        cpu_source = "unknown"
        limit_vcpus = host_cores
        cpu_pct = self._last_container_cpu_pct
        used_vcpus = self._last_container_used_vcpus
        throttled_pct = self._last_container_throttled_pct
        nr_throttled = 0

        # ---- CPU ----
        if sys_name == "linux":
            cg = _read_cgroup_cpu(self.cgroup_root)
            if cg is not None:
                cpu_source = cg["source"]
                if cg["limit_vcpus"]:
                    limit_vcpus = cg["limit_vcpus"]
                nr_throttled = cg["nr_throttled"]
                if self._last_cg_cpu_usec is not None and now > self._last_cg_wall:
                    dt_usec = (now - self._last_cg_wall) * 1_000_000.0
                    du = max(0, cg["usage_usec"] - self._last_cg_cpu_usec)
                    dth = max(0, cg["throttled_usec"] - (self._last_cg_throttled_usec or 0))
                    if dt_usec > 50_000:
                        used_vcpus = round(du / dt_usec, 2)
                        cpu_pct = round(max(0.0, min(100.0, 100.0 * used_vcpus / max(0.1, limit_vcpus))), 1)
                        throttled_pct = round(max(0.0, min(100.0, 100.0 * dth / dt_usec)), 1)
                        self._last_container_cpu_pct = cpu_pct
                        self._last_container_used_vcpus = used_vcpus
                        self._last_container_throttled_pct = throttled_pct
                self._last_cg_cpu_usec = cg["usage_usec"]
                self._last_cg_throttled_usec = cg["throttled_usec"]
                self._last_cg_wall = now
            else:
                # Fallback to /proc/stat
                raw_stat = _read_text("/proc/stat")
                if raw_stat:
                    cpu_source = "proc-stat"
                    parts = raw_stat.splitlines()[0].split()[1:]
                    vals = [int(x) for x in parts[:8] if x.isdigit()]
                    if len(vals) >= 4:
                        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                        total = sum(vals)
                        if self._last_proc_stat is not None:
                            prev_idle, prev_tot = self._last_proc_stat
                            dt = total - prev_tot
                            di = idle - prev_idle
                            if dt > 0:
                                cpu_pct = round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)
                                used_vcpus = round(limit_vcpus * cpu_pct / 100.0, 2)
                                self._last_container_cpu_pct = cpu_pct
                                self._last_container_used_vcpus = used_vcpus
                        self._last_proc_stat = (idle, total)
        elif sys_name == "windows":
            wt = _read_windows_cpu_times()
            if wt is not None:
                cpu_source = "windows-api"
                idle, total = wt
                if self._last_win_cpu is not None:
                    prev_idle, prev_tot = self._last_win_cpu
                    dt = total - prev_tot
                    di = idle - prev_idle
                    if dt > 0:
                        cpu_pct = round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)
                        used_vcpus = round(limit_vcpus * cpu_pct / 100.0, 2)
                        self._last_container_cpu_pct = cpu_pct
                        self._last_container_used_vcpus = used_vcpus
                self._last_win_cpu = (idle, total)

        # ---- RAM ----
        ram_source = "unknown"
        used_mb, total_mb, swap_mb, cache_mb = 0.0, 0.0, 0.0, 0.0
        if sys_name == "linux":
            cg_mem = _read_cgroup_memory(self.cgroup_root)
            host_used_mb, host_total_mb = _read_proc_meminfo()
            if cg_mem is not None:
                ram_source = cg_mem["source"]
                used_mb = round(cg_mem["used_bytes"] / (1024.0 * 1024.0), 1)
                cache_mb = round(cg_mem["cache_bytes"] / (1024.0 * 1024.0), 1)
                swap_mb = cg_mem["swap_used_mb"]
                if cg_mem["limit_bytes"]:
                    total_mb = round(cg_mem["limit_bytes"] / (1024.0 * 1024.0), 1)
                else:
                    total_mb = host_total_mb
            else:
                ram_source = "proc-meminfo"
                used_mb, total_mb = host_used_mb, host_total_mb
        elif sys_name == "windows":
            ram_source = "windows-api"
            used_mb, total_mb = _read_windows_memory()

        ram_pct = round(min(100.0, used_mb * 100.0 / total_mb), 1) if total_mb > 0 else 0.0
        load_1m = None
        if sys_name == "linux":
            la = _read_text("/proc/loadavg")
            if la:
                try:
                    load_1m = round(float(la.strip().split()[0]), 2)
                except Exception:
                    pass

        return {
            "ts": int(time.time()),
            "platform": sys_name,
            "cpu": {
                "pct": cpu_pct,
                "used_vcpus": used_vcpus,
                "limit_vcpus": limit_vcpus,
                "host_cores": int(host_cores),
                "throttled_pct": throttled_pct,
                "nr_throttled": nr_throttled,
                "load_1m": load_1m,
                "source": cpu_source,
            },
            "ram": {
                "used_mb": used_mb,
                "total_mb": total_mb,
                "used_gb": round(used_mb / 1024.0, 2),
                "total_gb": round(total_mb / 1024.0, 2),
                "avail_mb": round(max(0.0, total_mb - used_mb), 1),
                "cache_mb": cache_mb,
                "swap_used_mb": swap_mb,
                "pct": ram_pct,
                "source": ram_source,
            },
        }

    def _compute_effective_tps(self, bot_id: str, status_json: dict[str, Any] | None) -> tuple[float | None, float | None]:
        if not isinstance(status_json, dict):
            self._bot_tick_hist.pop(bot_id, None)
            return None, None
        ts_ms = int(status_json.get("ts_ms") or 0)
        mtick = status_json.get("module_tick")
        now_ms = int(time.time() * 1000)
        age_s = round(max(0.0, (now_ms - ts_ms) / 1000.0), 1) if ts_ms > 0 else None
        # Only measure client build TPS when AutoBuilder is actively enabled and building!
        # When idle/paused/in-menu/stopped, module_tick does NOT advance -> returning None avoids bogus 0.0 TPS alerts!
        gstate = str(status_json.get("group_state") or "").upper()
        if not status_json.get("enabled") or gstate in ("IDLE", "AREA_TOO_SMALL", "COMPLETE", "ERROR") or status_json.get("in_supply"):
            self._bot_tick_hist.pop(bot_id, None)
            return None, age_s
        if mtick is None or ts_ms <= 0:
            return None, age_s
        try:
            mtick_i = int(mtick)
        except (TypeError, ValueError):
            return None, age_s

        prev = self._bot_tick_hist.get(bot_id)
        tps: float | None = None
        if prev is not None:
            p_ts, p_tick, p_tps = prev
            dt_s = (ts_ms - p_ts) / 1000.0
            dtick = mtick_i - p_tick
            if dt_s >= 2.0 and dtick >= 0:
                # Allow real high-TPS local tests (60-120+ TPS) to report true measured TPS instead of clamping at 20.5!
                tps = round(max(0.0, min(240.0, dtick / dt_s)), 1)
                self._bot_tick_hist[bot_id] = (ts_ms, mtick_i, tps)
            elif dt_s < 0 or dtick < 0:
                self._bot_tick_hist[bot_id] = (ts_ms, mtick_i, None)
            else:
                tps = p_tps
        else:
            self._bot_tick_hist[bot_id] = (ts_ms, mtick_i, None)
        return tps, age_s

    def collect_full_snapshot(
        self,
        bot_manager: Any,
        selftest_manager: Any = None,
    ) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            container = self.sample_container()
            proc_table = _scan_linux_proc_table() if platform.system().lower() == "linux" else {}

            # Update per-PID CPU% deltas
            pid_cpu_pct: dict[int, float] = {}
            live_pids = set(proc_table.keys())
            for pid, info in proc_table.items():
                prev = self._pid_cpu_hist.get(pid)
                pct = 0.0
                if prev is not None and now > prev[0]:
                    dt = now - prev[0]
                    dc = max(0.0, info["cpu_sec"] - prev[1])
                    if dt >= 0.2:
                        pct = round(100.0 * dc / dt, 1)
                pid_cpu_pct[pid] = pct
                self._pid_cpu_hist[pid] = (now, info["cpu_sec"])
            for stale_pid in list(self._pid_cpu_hist.keys()):
                if stale_pid not in live_pids:
                    self._pid_cpu_hist.pop(stale_pid, None)

            # Build parent->children map
            children_map: dict[int, list[int]] = {}
            for pid, info in proc_table.items():
                children_map.setdefault(info["ppid"], []).append(pid)

            def _collect_subtree(root_pid: int) -> set[int]:
                out = {root_pid}
                stack = [root_pid]
                while stack:
                    cur = stack.pop()
                    for ch in children_map.get(cur, ()):
                        if ch not in out:
                            out.add(ch)
                            stack.append(ch)
                return out

            # Map pair memberships so we identify old/unpaired bots immediately!
            pair_by_bot: dict[str, tuple[str, str]] = {}
            for p in getattr(bot_manager, "pairs", {}).values():
                if p.get("leader_id"):
                    pair_by_bot[p["leader_id"]] = (p["id"], p.get("name") or p["id"])
                if p.get("worker_id"):
                    pair_by_bot[p["worker_id"]] = (p["id"], p.get("name") or p["id"])

            owned_pids: set[int] = {os.getpid(), 1}
            if os.getppid() > 1:
                owned_pids.add(os.getppid())
            if selftest_manager is not None:
                st_proc = getattr(selftest_manager, "_proc", None)
                if st_proc is not None and st_proc.poll() is None:
                    owned_pids.update(_collect_subtree(st_proc.pid))

            instances: list[dict[str, Any]] = []
            for bot in sorted(bot_manager.bots.values(), key=lambda x: x.slot):
                bot_pids: set[int] = set()
                jvm_pid: int | None = None
                if bot.mc_proc and bot.mc_proc.poll() is None:
                    jvm_pid = bot.mc_proc.pid
                    bot_pids.update(_collect_subtree(jvm_pid))
                for p in bot.procs.values():
                    if p and p.poll() is None:
                        bot_pids.update(_collect_subtree(p.pid))
                # Also catch any detached process still pointing to this bot's exact game_dir
                gd_norm = os.path.normpath(bot.game_dir)
                for pid, info in proc_table.items():
                    if pid in bot_pids or pid in owned_pids:
                        continue
                    joined = " ".join(info["cmd"])
                    if gd_norm and gd_norm in joined:
                        bot_pids.add(pid)
                owned_pids.update(bot_pids)

                total_cpu_pct = round(sum(pid_cpu_pct.get(pid, 0.0) for pid in bot_pids), 1)
                total_rss_mb = round(sum(proc_table[pid]["rss_mb"] for pid in bot_pids if pid in proc_table), 1)
                if total_rss_mb <= 0.0:
                    total_rss_mb = bot.get_rss_mb()
                jvm_rss_mb = proc_table[jvm_pid]["rss_mb"] if (jvm_pid and jvm_pid in proc_table) else bot.get_rss_mb()
                threads = proc_table[jvm_pid]["threads"] if (jvm_pid and jvm_pid in proc_table) else 0

                summary = bot.public_summary(bot_manager.watchdog)
                eng_st = summary.get("engine_status") or {}
                eff_tps, hb_age_s = self._compute_effective_tps(bot.bot_id, eng_st if isinstance(eng_st, dict) else None)
                xmx_mb = parse_xmx_mb(bot.cfg.get("jvm_xmx"), 4096.0)
                pair_info = pair_by_bot.get(bot.bot_id)
                unpaired = pair_info is None
                suspended = bool(bot.cfg.get("suspended", False))

                # First probe raw instantaneous conditions to update per-bot sustained timers
                raw_probe = evaluate_instance_lag_risk(
                    bot_id=bot.bot_id,
                    username=summary["username"],
                    running=summary["running"],
                    mc_running=summary["mc_running"],
                    suspended=suspended,
                    cpu_pct=total_cpu_pct,
                    rss_mb=jvm_rss_mb if jvm_rss_mb > 0 else total_rss_mb,
                    xmx_mb=xmx_mb,
                    effective_tps=eff_tps,
                    heartbeat_age_s=hb_age_s,
                    uptime_s=summary["uptime_s"],
                    watchdog=summary.get("watchdog"),
                    container_cpu_pct=container["cpu"]["pct"],
                    container_ram_pct=container["ram"]["pct"],
                    container_throttled_pct=container["cpu"]["throttled_pct"],
                    render_mode=summary["render_mode"],
                    unpaired=unpaired,
                    builder_enabled=bool(eng_st.get("enabled")),
                    group_state=str(eng_st.get("group_state") or ""),
                    in_supply=bool(eng_st.get("in_supply")),
                )
                if raw_probe.get("raw_critical"):
                    c_start = self._crit_since.setdefault(bot.bot_id, now)
                    sust_crit = now - c_start
                else:
                    self._crit_since.pop(bot.bot_id, None)
                    sust_crit = 0.0
                if raw_probe.get("raw_warn"):
                    w_start = self._warn_since.setdefault(bot.bot_id, now)
                    sust_warn = now - w_start
                else:
                    self._warn_since.pop(bot.bot_id, None)
                    sust_warn = 0.0

                risk_eval = evaluate_instance_lag_risk(
                    bot_id=bot.bot_id,
                    username=summary["username"],
                    running=summary["running"],
                    mc_running=summary["mc_running"],
                    suspended=suspended,
                    cpu_pct=total_cpu_pct,
                    rss_mb=jvm_rss_mb if jvm_rss_mb > 0 else total_rss_mb,
                    xmx_mb=xmx_mb,
                    effective_tps=eff_tps,
                    heartbeat_age_s=hb_age_s,
                    uptime_s=summary["uptime_s"],
                    watchdog=summary.get("watchdog"),
                    container_cpu_pct=container["cpu"]["pct"],
                    container_ram_pct=container["ram"]["pct"],
                    container_throttled_pct=container["cpu"]["throttled_pct"],
                    render_mode=summary["render_mode"],
                    unpaired=unpaired,
                    builder_enabled=bool(eng_st.get("enabled")),
                    group_state=str(eng_st.get("group_state") or ""),
                    in_supply=bool(eng_st.get("in_supply")),
                    sustained_critical_s=sust_crit,
                    sustained_warn_s=sust_warn,
                )

                instances.append({
                    **summary,
                    "suspended": suspended,
                    "unpaired": unpaired,
                    "pair_name": pair_info[1] if pair_info else "",
                    "pids": sorted(bot_pids),
                    "proc_count": len(bot_pids),
                    "cpu_pct": total_cpu_pct,
                    "vcpu_cores": round(total_cpu_pct / 100.0, 2),
                    "rss_mb": total_rss_mb,
                    "jvm_rss_mb": jvm_rss_mb,
                    "xmx_mb": xmx_mb,
                    "ram_pct": risk_eval["ram_pct"],
                    "threads": threads,
                    "effective_tps": eff_tps,
                    "mc_fps": (eng_st.get("fps") if isinstance(eng_st.get("fps"), (int, float)) else None),
                    "live_render_active": bool(eng_st.get("live_render_active")),
                    "heartbeat_age_s": hb_age_s,
                    "risk": risk_eval["risk"],
                    "risk_severity": risk_eval["severity"],
                    "lagging": risk_eval["lagging"],
                    "at_risk": risk_eval["at_risk"],
                    "risk_reasons": risk_eval["reasons"],
                    "risk_summary": risk_eval["summary"],
                })

            # Scan for ANY orphan / old untracked running processes still burning CPU/RAM!
            orphans: list[dict[str, Any]] = []
            killable_pids: set[int] = set()
            for pid, info in sorted(proc_table.items()):
                if pid in owned_pids:
                    continue
                if info["state"] == "Z":
                    continue
                kind = _classify_orphan_kind(info["cmd"])
                if not kind:
                    continue
                killable_pids.add(pid)
                cmd_preview = " ".join(info["cmd"])
                if len(cmd_preview) > 140:
                    cmd_preview = cmd_preview[:137] + "..."
                orphans.append({
                    "pid": pid,
                    "ppid": info["ppid"],
                    "kind": kind,
                    "guessed_bot": _guess_bot_from_cmd(info["cmd"]),
                    "cpu_pct": pid_cpu_pct.get(pid, 0.0),
                    "rss_mb": info["rss_mb"],
                    "threads": info["threads"],
                    "uptime_s": info["age_s"],
                    "cmd": cmd_preview,
                })
            self._killable_orphan_pids = killable_pids

            lag_warning = evaluate_container_lag_warning(
                container_cpu_pct=container["cpu"]["pct"],
                container_used_vcpus=container["cpu"]["used_vcpus"],
                container_limit_vcpus=container["cpu"]["limit_vcpus"],
                container_throttled_pct=container["cpu"]["throttled_pct"],
                container_ram_pct=container["ram"]["pct"],
                container_ram_used_gb=container["ram"]["used_gb"],
                container_ram_total_gb=container["ram"]["total_gb"],
                instance_risks=[
                    {
                        "id": inst["id"],
                        "username": inst["username"],
                        "role": inst["role"],
                        "unpaired": inst["unpaired"],
                        "risk": inst["risk"],
                        "lagging": inst["lagging"],
                        "at_risk": inst["at_risk"],
                        "cpu_pct": inst["cpu_pct"],
                        "rss_mb": inst["rss_mb"],
                        "ram_pct": inst["ram_pct"],
                        "effective_tps": inst["effective_tps"],
                        "summary": inst["risk_summary"],
                    }
                    for inst in instances
                ],
                orphans=orphans,
            )

            snap = {
                "container": container,
                "lag_warning": lag_warning,
                "instances": instances,
                "orphans": orphans,
                "counts": {
                    "total": len(instances),
                    "running": sum(1 for x in instances if x["running"] or x["mc_running"]),
                    "suspended": sum(1 for x in instances if x["suspended"]),
                    "stopped": sum(1 for x in instances if not x["running"] and not x["mc_running"] and not x["suspended"]),
                    "unpaired": sum(1 for x in instances if x["unpaired"]),
                    "lagging": lag_warning["lagging_count"],
                    "at_risk": lag_warning["at_risk_count"],
                    "orphans": len(orphans),
                },
            }
            self._last_snapshot = snap
            return snap

    def get_last_snapshot(self, bot_manager: Any, selftest_manager: Any = None) -> dict[str, Any]:
        if self._last_snapshot is None:
            return self.collect_full_snapshot(bot_manager, selftest_manager)
        return self._last_snapshot

    def kill_orphan_pid(self, pid: int) -> dict[str, Any]:
        if pid <= 1 or pid == os.getpid():
            raise ValueError("Refusing to kill system or control panel process.")
        if pid not in self._killable_orphan_pids:
            raise ValueError(f"PID {pid} is not an active untracked orphan process.")
        if platform.system().lower() != "linux":
            raise ValueError("Orphan PID killing is only supported on Linux containers.")
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            self._killable_orphan_pids.discard(pid)
            return {"ok": True, "pid": pid, "already_gone": True}
        time.sleep(0.35)
        try:
            os.kill(pid, 0)
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self._killable_orphan_pids.discard(pid)
        return {"ok": True, "pid": pid, "killed": True}

    def kill_all_orphans(self) -> dict[str, Any]:
        targets = sorted(self._killable_orphan_pids)
        killed: list[int] = []
        errors: list[str] = []
        for pid in targets:
            try:
                self.kill_orphan_pid(pid)
                killed.append(pid)
            except Exception as exc:
                errors.append(f"{pid}: {exc}")
        return {"ok": True, "killed": killed, "count": len(killed), "errors": errors}
