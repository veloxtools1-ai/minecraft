#!/usr/bin/env python3
"""
Unified 1-Click Local Paper 1.21.11 Test Server & World Auto-Setup Orchestrator.

Works identically on:
  1. Render Pro Max Linux container (1-Click Render Truth Test):
     - Auto-downloads Paper 1.21.11 (PaperMC Fill API + fallback) & GrimAC (Modrinth API)
     - Auto-installs bundled DonutShop-2.0.0, DonutOrder-2.0.0, DonutHome-1.21.11-nocd
     - Starts local Paper 1.21.11 on 127.0.0.1:25599 (offline-mode, flat survival world)
     - Auto-creates/starts headless offline TestLeader + TestWorker pair (ZGC, LP=1, RD=8)
     - Runs 1-Click Full World Auto-Setup (new +500 X location, clear inv, survival, carve
       92x36x96 mined cavity, $50M balance, starter tools, Area Fit -> Corner Stash ->
       /shop + Confirm Buy -> /order -> L1-30 Build)
     - Streams live Render Truth telemetry (Paper TPS, container CPU%, RAM GB, bot progress)
  2. Windows PC Local Server Test:
     - Reuses existing Localhost_1.21.11_GrimAC server (or auto-downloads fresh Paper 1.21.11)
     - Ensures latest DonutShop-2.0.0 + DonutOrder-2.0.0 + DonutHome + GrimAC plugins installed
     - Triggers 1-Click Full World Auto-Setup directly into PrismLauncher instances
       (1.21.11 Leader + Hamud Worker) OR panel-managed bots via atomic panel_cmd.json!
"""
from __future__ import annotations

import asyncio
import ctypes
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import deque
from typing import Any


PAPER_FALLBACK_URL = (
    "https://fill-data.papermc.io/v1/objects/"
    "e708e8c132dc143ffd73528cccb9532e2eb17628b1a0eee74469bf466c7003f8/"
    "paper-1.21.11-116.jar"
)
PAPER_API_URL = "https://api.papermc.io/v2/projects/paper/versions/1.21.11/builds"
GRIMAC_MODRINTH_URL = 'https://api.modrinth.com/v2/project/grimac/version?loaders=%5B%22paper%22%5D'

SELF_TEST_PAIR_ID = "selftest-pair"
SELF_TEST_LEADER_ID = "selftest-leader"
SELF_TEST_WORKER_ID = "selftest-worker"
SELF_TEST_LEADER_NAME = "TestLeader"
SELF_TEST_WORKER_NAME = "TestWorker"
SELF_TEST_MULTIBOT_PORT = 24899

STALE_PLUGINS = ("QuickBuyShop-1.0.0.jar", "DonutOrder-1.21.11.jar")
BUNDLED_PLUGINS = ("DonutShop-2.0.0.jar", "DonutOrder-2.0.0.jar", "DonutHome-1.21.11-nocd.jar")


def _atomic_write_json(path: str, payload: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    os.replace(tmp, path)


def _is_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _download_file(url: str, dest_path: str, progress_cb=None, timeout: float = 120.0) -> int:
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    tmp_path = dest_path + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "FarmEngine-SelfTest/2.0"})
    total_written = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        total_len = int(resp.headers.get("Content-Length") or 0)
        with open(tmp_path, "wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out.write(chunk)
                total_written += len(chunk)
                if progress_cb and total_len > 0:
                    progress_cb(min(100, int(total_written * 100 / total_len)))
    os.replace(tmp_path, dest_path)
    return total_written


def _http_get_json(url: str, timeout: float = 20.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "FarmEngine-SelfTest/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


class HostMetricsSampler:
    """Zero-dependency CPU% and RAM sampler for Linux (Render cgroup) and Windows PC."""

    def __init__(self) -> None:
        self._last_cpu_total = 0
        self._last_cpu_idle = 0
        self._last_cpu_pct = 0.0
        self._lock = threading.Lock()

    def sample(self) -> dict[str, Any]:
        sys_name = platform.system().lower()
        cores = os.cpu_count() or 1
        cpu_pct = self._last_cpu_pct
        mem_used_mb = 0.0
        mem_total_mb = 0.0

        if sys_name == "linux":
            # CPU% via /proc/stat delta
            try:
                with open("/proc/stat", "r", encoding="utf-8") as f:
                    parts = f.readline().strip().split()[1:]
                vals = [int(x) for x in parts[:8]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                total = sum(vals)
                with self._lock:
                    if self._last_cpu_total > 0 and total > self._last_cpu_total:
                        dt = total - self._last_cpu_total
                        di = idle - self._last_cpu_idle
                        cpu_pct = round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)
                        self._last_cpu_pct = cpu_pct
                    self._last_cpu_total = total
                    self._last_cpu_idle = idle
            except Exception:
                pass
            # Container RAM via cgroup v2 first, fallback /proc/meminfo
            try:
                if os.path.isfile("/sys/fs/cgroup/memory.current"):
                    cur = int(open("/sys/fs/cgroup/memory.current").read().strip())
                    mem_used_mb = round(cur / (1024 * 1024), 1)
                    raw_max = open("/sys/fs/cgroup/memory.max").read().strip()
                    if raw_max.isdigit():
                        mem_total_mb = round(int(raw_max) / (1024 * 1024), 1)
            except Exception:
                pass
            if mem_total_mb <= 0:
                try:
                    info: dict[str, int] = {}
                    with open("/proc/meminfo", "r", encoding="utf-8") as f:
                        for line in f:
                            k, _, rest = line.partition(":")
                            num = rest.strip().split()[0]
                            if num.isdigit():
                                info[k] = int(num)
                    tot_kb = info.get("MemTotal", 0)
                    avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
                    mem_total_mb = round(tot_kb / 1024.0, 1)
                    if mem_used_mb <= 0:
                        mem_used_mb = round(max(0, tot_kb - avail_kb) / 1024.0, 1)
                except Exception:
                    pass
        elif sys_name == "windows":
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
                mem_total_mb = round(st.ullTotalPhys / (1024 * 1024), 1)
                mem_used_mb = round((st.ullTotalPhys - st.ullAvailPhys) / (1024 * 1024), 1)
            except Exception:
                pass

        return {
            "platform": sys_name,
            "cpu_cores": cores,
            "cpu_percent": cpu_pct,
            "ram_used_mb": mem_used_mb,
            "ram_total_mb": mem_total_mb,
            "ram_used_gb": round(mem_used_mb / 1024.0, 2) if mem_used_mb else 0.0,
            "ram_total_gb": round(mem_total_mb / 1024.0, 2) if mem_total_mb else 0.0,
        }


class LocalTestServerManager:
    """Manages local Paper 1.21.11 + GrimAC + Donut plugins and 1-Click Render/PC Truth tests."""

    def __init__(self, data_dir: str, repo_root: str | None = None) -> None:
        self.data_dir = data_dir
        self.repo_root = repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.is_windows = platform.system().lower() == "windows"
        self.server_port = int(os.environ.get("LOCAL_TEST_SERVER_PORT", "25565" if self.is_windows else "25599"))
        self.server_dir = self._resolve_server_dir()
        self.plugin_sources = self._resolve_plugin_sources()
        self.metrics = HostMetricsSampler()

        self._lock = threading.RLock()
        self._proc: subprocess.Popen | None = None
        self._orchestrator_thread: threading.Thread | None = None
        self._stop_requested = False

        self.state = "IDLE"  # IDLE | DOWNLOADING | BOOTING_SERVER | SPAWNING_BOTS | WAITING_JOIN | WORLD_SETUP | RUNNING | ERROR
        self.detail = "Ready — click 1-Click Test to download Paper 1.21.11 + plugins and verify live."
        self.download_pct = 0
        self.server_ready = False
        self.external_server = False
        self.joined_players: set[str] = set()
        self.last_tps_line = ""
        self.last_tps_1m: float | None = None
        self.last_world_setup_at: int = 0
        self.last_run_mode = "full_donut_survival"
        self.last_tick_rate = 20
        self.logs: deque[str] = deque(maxlen=180)

    def _resolve_server_dir(self) -> str:
        env_dir = os.environ.get("LOCAL_TEST_SERVER_DIR", "").strip()
        if env_dir:
            return env_dir
        if self.is_windows:
            desktop_srv = os.path.join(os.path.expanduser("~"), "Desktop", "Localhost_1.21.11_GrimAC")
            if os.path.isdir(desktop_srv):
                return desktop_srv
        return os.path.join(self.data_dir, "local_test_server")

    def _resolve_plugin_sources(self) -> list[str]:
        candidates = [
            os.path.join(self.repo_root, "test-plugins"),
            "/app/defaults/test-plugins",
            os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "scratch", "donut-local-plugins"),
            os.path.join(os.path.expanduser("~"), "Desktop", "Localhost_1.21.11_GrimAC", "plugins"),
        ]
        return [c for c in candidates if os.path.isdir(c)]

    def detect_prism_instances(self) -> dict[str, Any]:
        """Auto-detects Windows PrismLauncher Leader (1.21.11) + Worker (Hamud) game directories."""
        appdata = os.environ.get("APPDATA", "")
        if not appdata:
            return {"available": False, "leader_dir": "", "worker_dir": ""}
        base = os.path.join(appdata, "PrismLauncher", "instances")
        leader = os.path.join(base, "1.21.11", "minecraft")
        worker = os.path.join(base, "Hamud", "minecraft")
        ok = os.path.isdir(leader) and os.path.isdir(worker)
        return {
            "available": ok,
            "leader_dir": leader if os.path.isdir(leader) else "",
            "worker_dir": worker if os.path.isdir(worker) else "",
            "leader_status": self._read_status_json(leader) if os.path.isdir(leader) else None,
            "worker_status": self._read_status_json(worker) if os.path.isdir(worker) else None,
        }

    @staticmethod
    def _read_status_json(game_dir: str) -> dict[str, Any] | None:
        p = os.path.join(game_dir, "config", "corz-autobuilder", "status.json")
        if not os.path.isfile(p):
            return None
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _log(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        with self._lock:
            self.logs.append(line)
        print(f"[selftest] {msg}", flush=True)

    def _set_state(self, state: str, detail: str, pct: int | None = None) -> None:
        with self._lock:
            self.state = state
            self.detail = detail
            if pct is not None:
                self.download_pct = pct
        self._log(f"{state}: {detail}")

    def ensure_server_files(self, include_grimac: bool = True, allow_network: bool = True) -> dict[str, Any]:
        """Ensures Paper 1.21.11 JAR, GrimAC, DonutShop/DonutOrder/DonutHome plugins, eula.txt, server.properties exist."""
        os.makedirs(self.server_dir, exist_ok=True)
        plugins_dir = os.path.join(self.server_dir, "plugins")
        os.makedirs(plugins_dir, exist_ok=True)

        # 1. Remove stale conflicting plugins if present
        for stale in STALE_PLUGINS:
            sp = os.path.join(plugins_dir, stale)
            if os.path.isfile(sp):
                try:
                    os.remove(sp)
                    self._log(f"Removed stale plugin {stale}")
                except OSError:
                    pass

        # 2. Install/update bundled Donut plugins
        installed_plugins: list[str] = []
        for jar_name in BUNDLED_PLUGINS:
            dst = os.path.join(plugins_dir, jar_name)
            src = None
            for d in self.plugin_sources:
                cand = os.path.join(d, jar_name)
                if os.path.isfile(cand):
                    src = cand
                    break
            if src:
                if os.path.abspath(src) != os.path.abspath(dst):
                    if (not os.path.isfile(dst)) or os.path.getsize(src) != os.path.getsize(dst):
                        try:
                            shutil.copy2(src, dst)
                            self._log(f"Installed plugin {jar_name} ({os.path.getsize(dst)} bytes)")
                        except OSError as exc:
                            self._log(f"Plugin copy warning for {jar_name}: {exc}")
                installed_plugins.append(jar_name)
            elif os.path.isfile(dst):
                installed_plugins.append(jar_name)

        # 3. Ensure Paper 1.21.11 server JAR
        paper_jar = os.path.join(self.server_dir, "paper-1.21.11.jar")
        if not os.path.isfile(paper_jar):
            if not allow_network:
                raise RuntimeError("paper-1.21.11.jar missing and allow_network=False")
            self._set_state("DOWNLOADING", "Downloading official Paper 1.21.11 server JAR...", 5)
            dl_url = PAPER_FALLBACK_URL
            try:
                meta = _http_get_json(PAPER_API_URL, timeout=15.0)
                builds = meta.get("builds") or []
                if builds:
                    latest = builds[-1]
                    bnum = latest["build"]
                    fname = latest["downloads"]["application"]["name"]
                    dl_url = f"https://api.papermc.io/v2/projects/paper/versions/1.21.11/builds/{bnum}/downloads/{fname}"
            except Exception as exc:
                self._log(f"PaperMC API lookup fell back to verified build 116: {exc}")
            sz = _download_file(
                dl_url,
                paper_jar,
                progress_cb=lambda p: self._set_state("DOWNLOADING", f"Downloading Paper 1.21.11... {p}%", p),
            )
            self._log(f"Downloaded paper-1.21.11.jar ({sz} bytes)")

        # 4. Ensure GrimAC plugin if enabled
        grim_jar = os.path.join(plugins_dir, "grimac.jar")
        if include_grimac and not os.path.isfile(grim_jar) and allow_network:
            self._set_state("DOWNLOADING", "Downloading GrimAC anticheat plugin from Modrinth...", 85)
            try:
                vers = _http_get_json(GRIMAC_MODRINTH_URL, timeout=15.0)
                if isinstance(vers, list) and vers:
                    files = vers[0].get("files") or []
                    prim = next((f for f in files if f.get("primary")), files[0] if files else None)
                    if prim and prim.get("url"):
                        sz = _download_file(prim["url"], grim_jar, timeout=90.0)
                        self._log(f"Downloaded grimac.jar ({sz} bytes)")
            except Exception as exc:
                self._log(f"GrimAC download skipped (non-fatal): {exc}")
        if os.path.isfile(grim_jar):
            installed_plugins.append("grimac.jar")

        # 5. Write eula.txt & server.properties (only create server.properties if absent, or update port/offline safely)
        eula_path = os.path.join(self.server_dir, "eula.txt")
        with open(eula_path, "w", encoding="utf-8") as f:
            f.write("eula=true\n")

        props_path = os.path.join(self.server_dir, "server.properties")
        if not os.path.isfile(props_path):
            props = "\n".join([
                f"server-port={self.server_port}",
                "online-mode=false",
                "enforce-secure-profile=false",
                "level-type=minecraft\\:flat",
                "spawn-protection=0",
                "view-distance=10",
                "simulation-distance=10",
                "allow-flight=true",
                "difficulty=peaceful",
                "max-players=10",
                "motd=Farm Engine 1.21.11 Self-Test Server",
                "enable-command-block=true",
                "pause-when-empty-seconds=-1",
                "",
            ])
            with open(props_path, "w", encoding="utf-8") as f:
                f.write(props)
            self._log(f"Generated server.properties (port={self.server_port}, offline flat survival)")

        return {
            "server_dir": self.server_dir,
            "paper_jar": paper_jar,
            "plugins": sorted(set(installed_plugins)),
            "port": self.server_port,
        }

    def is_server_running(self) -> bool:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True
        return _is_port_open("127.0.0.1", self.server_port)

    def send_console_command(self, cmd: str) -> bool:
        with self._lock:
            p = self._proc
            if p is None or p.poll() is not None or p.stdin is None:
                return False
            try:
                p.stdin.write((cmd.strip() + "\n").encode("utf-8"))
                p.stdin.flush()
                return True
            except Exception as exc:
                self._log(f"Console send error ({cmd}): {exc}")
                return False

    def _stdout_reader(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        join_re = re.compile(r"([A-Za-z0-9_]{3,16}) joined the game")
        left_re = re.compile(r"([A-Za-z0-9_]{3,16}) left the game")
        tps_re = re.compile(r"TPS from last 1m, 5m, 15m:\s*\*?([0-9.]+)")
        try:
            for raw in iter(proc.stdout.readline, b""):
                line = raw.decode("utf-8", errors="replace").rstrip()
                if not line:
                    continue
                with self._lock:
                    self.logs.append(line)
                    if "Done (" in line and "For help" in line:
                        self.server_ready = True
                    jm = join_re.search(line)
                    if jm:
                        pl = jm.group(1)
                        self.joined_players.add(pl)
                        if pl.lower() == SELF_TEST_LEADER_NAME.lower():
                            # Immediately op TestLeader for local world setup commands
                            threading.Thread(
                                target=self.send_console_command,
                                args=(f"op {pl}",),
                                daemon=True,
                            ).start()
                    lm = left_re.search(line)
                    if lm:
                        self.joined_players.discard(lm.group(1))
                    tm = tps_re.search(line)
                    if tm:
                        self.last_tps_line = line
                        try:
                            self.last_tps_1m = float(tm.group(1))
                        except ValueError:
                            pass
        except Exception:
            pass
        finally:
            with self._lock:
                self.server_ready = False
                self.joined_players.clear()

    def start_server_process(self) -> bool:
        if _is_port_open("127.0.0.1", self.server_port):
            with self._lock:
                self.external_server = self._proc is None or self._proc.poll() is not None
                self.server_ready = True
            self._log(f"Local Paper server already listening on 127.0.0.1:{self.server_port} (external={self.external_server})")
            return True

        paper_jar = os.path.join(self.server_dir, "paper-1.21.11.jar")
        if not os.path.isfile(paper_jar):
            raise RuntimeError("paper-1.21.11.jar not found; run ensure_server_files first")

        java_bin = shutil.which("java") or "java"
        xmx = os.environ.get("LOCAL_TEST_SERVER_XMX", "2G")
        cmd = [
            java_bin,
            "-Xms1G",
            f"-Xmx{xmx}",
            "-XX:+UseZGC",
            "-XX:ConcGCThreads=1",
            "-XX:ParallelGCThreads=2",
            "-jar",
            paper_jar,
            "--nogui",
        ]
        self._set_state("BOOTING_SERVER", f"Starting local Paper 1.21.11 server on 127.0.0.1:{self.server_port}...", 100)
        with self._lock:
            self.server_ready = False
            self.external_server = False
            self.joined_players.clear()
            self._proc = subprocess.Popen(
                cmd,
                cwd=self.server_dir,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            proc = self._proc
        threading.Thread(target=self._stdout_reader, args=(proc,), daemon=True).start()

        deadline = time.time() + 180.0
        while time.time() < deadline:
            if self._stop_requested:
                return False
            if proc.poll() is not None:
                raise RuntimeError(f"Paper server exited early (code={proc.returncode})")
            if self.server_ready or _is_port_open("127.0.0.1", self.server_port):
                with self._lock:
                    self.server_ready = True
                self._log(f"Paper 1.21.11 ready on 127.0.0.1:{self.server_port}!")
                return True
            time.sleep(0.75)
        raise RuntimeError("Timed out waiting for Paper 1.21.11 to boot")

    def build_world_setup_cmd_payload(
        self,
        mode: str = "full_donut_survival",
        carve_cavity: bool = True,
        tick_rate: int = 20,
        port: int = SELF_TEST_MULTIBOT_PORT,
        fast_shop: bool = True,
        order_max_price: int = 50_000,
        max_shop_confirm_price: int = 5_000_000,
    ) -> dict[str, Any]:
        return {
            "action": "setup_fresh_world_test",
            "mode": mode,
            "carve_cavity": bool(carve_cavity),
            "tick_rate": max(20, min(200, int(tick_rate))),
            "port": int(port),
            "fast_shop": bool(fast_shop),
            "order_max_price": int(order_max_price),
            "max_shop_confirm_price": int(max_shop_confirm_price),
            "ts_ms": int(time.time() * 1000),
        }

    def trigger_world_auto_setup(
        self,
        bot_manager: Any = None,
        target: str = "auto",
        mode: str = "full_donut_survival",
        carve_cavity: bool = True,
        tick_rate: int = 20,
        fast_shop: bool = True,
        order_max_price: int = 50_000,
        max_shop_confirm_price: int = 5_000_000,
    ) -> dict[str, Any]:
        """
        1-Click Full World Auto-Setup (New +500 X location, clear inv, survival, carve cavity,
        reset homes/shop/orders, $50M balance, auto-link Leader & Worker, start build!).
        Works for BOTH Render headless test pair AND Windows PC PrismLauncher instances!
        """
        payload = self.build_world_setup_cmd_payload(
            mode=mode,
            carve_cavity=carve_cavity,
            tick_rate=tick_rate,
            port=SELF_TEST_MULTIBOT_PORT if target != "prism" else 24865,
            fast_shop=fast_shop,
            order_max_price=order_max_price,
            max_shop_confirm_price=max_shop_confirm_price,
        )

        # Case 1: Target PrismLauncher on Windows PC
        prism = self.detect_prism_instances()
        use_prism = target == "prism" or (
            target == "auto"
            and self.is_windows
            and prism["available"]
            and (bot_manager is None or SELF_TEST_LEADER_ID not in getattr(bot_manager, "bots", {}))
        )
        if use_prism:
            if not prism["available"]:
                return {"ok": False, "error": "PrismLauncher 1.21.11 / Hamud instances not found on this PC."}
            leader_cmd = os.path.join(prism["leader_dir"], "config", "corz-autobuilder", "panel_cmd.json")
            _atomic_write_json(leader_cmd, payload)
            self.last_world_setup_at = int(time.time())
            self.last_run_mode = mode
            self.last_tick_rate = tick_rate
            self._log(f"Triggered 1-Click World Auto-Setup on PC PrismLauncher Leader (mode={mode}, tick_rate={tick_rate})")
            return {
                "ok": True,
                "target": "prism",
                "leader_cmd_path": leader_cmd,
                "mode": mode,
                "tick_rate": tick_rate,
                "message": "Sent 1-Click World Auto-Setup to PrismLauncher Leader (Worker Hamud auto-syncs via local signal!).",
            }

        # Case 2: Panel-managed headless test pair (Render or PC)
        if bot_manager is not None and SELF_TEST_LEADER_ID in bot_manager.bots:
            self.send_console_command(f"op {SELF_TEST_LEADER_NAME}")
            bot_manager.bots[SELF_TEST_LEADER_ID].write_panel_cmd(payload)
            self.last_world_setup_at = int(time.time())
            self.last_run_mode = mode
            self.last_tick_rate = tick_rate
            self._log(f"Triggered 1-Click World Auto-Setup on headless {SELF_TEST_LEADER_NAME} (mode={mode}, tick_rate={tick_rate})")
            return {
                "ok": True,
                "target": "headless_pair",
                "pair_id": SELF_TEST_PAIR_ID,
                "mode": mode,
                "tick_rate": tick_rate,
                "message": "Fresh survival location + reset + Leader/Worker auto-start triggered!",
            }

        return {
            "ok": False,
            "error": "No running Self-Test pair or local PrismLauncher instances found. Click '1-Click Auto-Download & Start Test' first.",
        }

    def start_one_click_render_truth_test(
        self,
        bot_manager: Any,
        loop: asyncio.AbstractEventLoop,
        mode: str = "full_donut_survival",
        tick_rate: int = 20,
        include_grimac: bool = True,
        carve_cavity: bool = True,
        fast_shop: bool = True,
        pc_prism_only: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if self._orchestrator_thread is not None and self._orchestrator_thread.is_alive():
                return {"ok": True, "already_running": True, "state": self.state, "detail": self.detail}
            self._stop_requested = False
            self.last_run_mode = mode
            self.last_tick_rate = tick_rate

        def _worker() -> None:
            try:
                self.ensure_server_files(include_grimac=include_grimac, allow_network=True)
                if self._stop_requested:
                    return
                ok = self.start_server_process()
                if not ok or self._stop_requested:
                    return

                if pc_prism_only:
                    self._set_state(
                        "RUNNING",
                        f"PC Paper 1.21.11 running on 127.0.0.1:{self.server_port} — ready for PrismLauncher 1-Click World Setup!",
                        100,
                    )
                    res = self.trigger_world_auto_setup(
                        bot_manager=bot_manager,
                        target="prism",
                        mode=mode,
                        carve_cavity=carve_cavity,
                        tick_rate=tick_rate,
                        fast_shop=fast_shop,
                    )
                    if res.get("ok"):
                        self._log(res.get("message", "PC PrismLauncher setup sent"))
                    return

                # Ensure offline headless test Farm Pair exists & start both bots
                self._set_state("SPAWNING_BOTS", "Creating & launching headless offline TestLeader + TestWorker...", 100)
                fut = asyncio.run_coroutine_threadsafe(
                    self._ensure_and_start_test_pair(bot_manager),
                    loop,
                )
                fut.result(timeout=60.0)

                if self._stop_requested:
                    return

                # Wait for both bots to join local Paper server (up to 150s for first Fabric boot)
                self._set_state("WAITING_JOIN", f"Waiting for {SELF_TEST_LEADER_NAME} & {SELF_TEST_WORKER_NAME} to join 127.0.0.1:{self.server_port}...", 100)
                join_deadline = time.time() + 150.0
                while time.time() < join_deadline and not self._stop_requested:
                    with self._lock:
                        joined_lower = {p.lower() for p in self.joined_players}
                    if SELF_TEST_LEADER_NAME.lower() in joined_lower and SELF_TEST_WORKER_NAME.lower() in joined_lower:
                        break
                    time.sleep(1.5)

                if self._stop_requested:
                    return

                self._set_state("WORLD_SETUP", "Running 1-Click Fresh World Setup (new location + survival + plugins reset + start)...", 100)
                self.send_console_command(f"op {SELF_TEST_LEADER_NAME}")
                time.sleep(1.0)
                self.trigger_world_auto_setup(
                    bot_manager=bot_manager,
                    target="headless_pair",
                    mode=mode,
                    carve_cavity=carve_cavity,
                    tick_rate=tick_rate,
                    fast_shop=fast_shop,
                )
                self._set_state("RUNNING", f"Render Truth live test running (127.0.0.1:{self.server_port}, mode={mode}, TPS target={tick_rate})", 100)

                # Periodically sample live Paper TPS while running
                while not self._stop_requested and self.is_server_running():
                    self.send_console_command("tps")
                    for _ in range(15):
                        if self._stop_requested:
                            break
                        time.sleep(1.0)
            except Exception as exc:
                self._set_state("ERROR", f"Self-Test failed: {exc}")

        t = threading.Thread(target=_worker, daemon=True, name="selftest-orchestrator")
        with self._lock:
            self._orchestrator_thread = t
        t.start()
        return {"ok": True, "started": True, "server_port": self.server_port, "mode": mode}

    async def _ensure_and_start_test_pair(self, bot_manager: Any) -> None:
        # Ensure dedicated TestLeader & TestWorker exist cleanly pointing at 127.0.0.1:server_port
        for bid, uname, role_label in (
            (SELF_TEST_LEADER_ID, SELF_TEST_LEADER_NAME, "leader"),
            (SELF_TEST_WORKER_ID, SELF_TEST_WORKER_NAME, "worker"),
        ):
            cfg = {
                "id": bid,
                "username": uname,
                "account_mode": "cracked",
                "access_token": "",
                "uuid": "",
                "server_host": "127.0.0.1",
                "server_port": self.server_port,
                "auto_connect": True,
                "proxy_enabled": False,
                "render_mode": "headless",
                "role": role_label,
                "pair_id": SELF_TEST_PAIR_ID,
                "multibot_port": SELF_TEST_MULTIBOT_PORT,
                "start_now": False,
            }
            if bid in bot_manager.bots:
                bot = bot_manager.bots[bid]
                bot.cfg.update(cfg)
            else:
                bot = await bot_manager.create_bot(cfg)
            if not bot.running:
                await bot.start()

    async def stop_and_cleanup(self, bot_manager: Any = None) -> dict[str, Any]:
        self._stop_requested = True
        if bot_manager is not None:
            for bid in (SELF_TEST_LEADER_ID, SELF_TEST_WORKER_ID):
                if bid in bot_manager.bots:
                    try:
                        await bot_manager.bots[bid].stop()
                    except Exception:
                        pass
        with self._lock:
            proc = self._proc
        if proc is not None and proc.poll() is None:
            self._log("Stopping managed local Paper 1.21.11 server...")
            self.send_console_command("stop")
            deadline = time.time() + 12.0
            while time.time() < deadline and proc.poll() is None:
                await asyncio.sleep(0.3)
            if proc.poll() is None:
                proc.terminate()
        with self._lock:
            self._proc = None
            self.server_ready = False
            self.joined_players.clear()
            self.state = "IDLE"
            self.detail = "Stopped cleanly."
            self.download_pct = 0
        return {"ok": True, "state": "IDLE"}

    def get_status(self, bot_manager: Any = None) -> dict[str, Any]:
        host = self.metrics.sample()
        prism = self.detect_prism_instances() if self.is_windows else {"available": False}
        plugins_dir = os.path.join(self.server_dir, "plugins")
        installed_plugins = sorted(
            f for f in os.listdir(plugins_dir) if f.endswith(".jar")
        ) if os.path.isdir(plugins_dir) else []

        bots_info: dict[str, Any] = {}
        if bot_manager is not None:
            for bid in (SELF_TEST_LEADER_ID, SELF_TEST_WORKER_ID):
                if bid in bot_manager.bots:
                    b = bot_manager.bots[bid]
                    st = b.read_status_json() or {}
                    bots_info[bid] = {
                        "running": bool(b.running),
                        "username": b.cfg.get("username"),
                        "group_state": st.get("group_state", "IDLE"),
                        "detail": st.get("detail", ""),
                        "built": st.get("built", 0),
                        "total": st.get("total", 0),
                        "relY": st.get("relY", 0),
                        "procurement": st.get("procurement"),
                        "area_fit": st.get("area_fit"),
                    }

        with self._lock:
            return {
                "state": self.state,
                "detail": self.detail,
                "download_pct": self.download_pct,
                "server_dir": self.server_dir,
                "server_port": self.server_port,
                "server_running": self.is_server_running(),
                "server_ready": self.server_ready,
                "external_server": self.external_server,
                "paper_jar_present": os.path.isfile(os.path.join(self.server_dir, "paper-1.21.11.jar")),
                "plugins": installed_plugins,
                "joined_players": sorted(self.joined_players),
                "tps_1m": self.last_tps_1m,
                "tps_line": self.last_tps_line,
                "last_run_mode": self.last_run_mode,
                "last_tick_rate": self.last_tick_rate,
                "last_world_setup_at": self.last_world_setup_at,
                "host_metrics": host,
                "prism": prism,
                "test_bots": bots_info,
                "logs": list(self.logs)[-60:],
            }
