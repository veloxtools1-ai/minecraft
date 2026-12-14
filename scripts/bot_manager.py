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

    def ensure_game_dir(self) -> None:
        os.makedirs(self.game_dir, exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "config"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(self.game_dir, "corz-autobuilder"), exist_ok=True)

        # Shared mods/ and schematics/ across all bots
        for shared_sub in ("mods", "schematics"):
            target = get_shared_dir(shared_sub)
            link_path = os.path.join(self.game_dir, shared_sub)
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
            max_fps = str(self.cfg.get("max_fps") or os.environ.get("MC_MAX_FPS", "20"))
            rd = str(self.cfg.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "6"))
            txt = re.sub(r"^maxFps:.*$", f"maxFps:{max_fps}", txt, flags=re.M)
            txt = re.sub(r"^renderDistance:.*$", f"renderDistance:{rd}", txt, flags=re.M)
            txt = re.sub(r"^pauseOnLostFocus:.*$", "pauseOnLostFocus:false", txt, flags=re.M)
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
            "max_fps": int(self.cfg.get("max_fps") or os.environ.get("MC_MAX_FPS", "20")),
            "render_distance": int(self.cfg.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "6")),
            "proxy": st.safe_public_config(self.get_effective_proxy_cfg()),
            "last_ping": self.last_ping,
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
        env["MESA_GL_VERSION_OVERRIDE"] = "4.5"
        env["MESA_GLSL_VERSION_OVERRIDE"] = "450"
        env["LP_NUM_THREADS"] = str(self.cfg.get("lp_threads") or os.environ.get("LP_NUM_THREADS", "3"))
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
            self.procs["xvfb"] = subprocess.Popen(
                ["Xvfb", self.display, "-screen", "0", "1280x720x24", "-ac", "+extension", "GLX", "+render", "-noreset"],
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
            username = str(self.cfg.get("username") or "CorzBot")
            uuid_val = str(self.cfg.get("uuid") or "00000000-0000-0000-0000-000000000000")
            token = str(self.cfg.get("access_token") or "0")
            user_type = "legacy" if (not token or token == "0") else "msa"
            role = str(self.cfg.get("role") or "").strip()

            jvm_args = [
                "java",
                "-Xms512M",
                f"-Xmx{xmx}",
                "-XX:+UseG1GC",
                "-XX:MaxGCPauseMillis=25",
                f"-Djava.library.path={meta['natives_dir']}",
                f"-Dorg.lwjgl.librarypath={meta['natives_dir']}",
                "-Dminecraft.launcher.brand=corz-render",
                "-Dminecraft.launcher.version=2.0.1",
            ]
            if role:
                jvm_args.append(f"-Dcorz.overnightRole={role}")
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
                "--uuid", uuid_val,
                "--accessToken", token,
                "--userType", user_type,
                "--width", "1280",
                "--height", "720",
            ]
            if self.cfg.get("auto_connect", True):
                game_args.extend(["--quickPlayMultiplayer", f"127.0.0.1:{self.tunnel_port}"])

            print(
                f"[bot-manager] Launching {self.bot_id} ({username}) on {self.display} via 127.0.0.1:{self.tunnel_port} (Xmx={xmx})",
                flush=True,
            )
            stdout_path = os.path.join(self.game_dir, "logs", "stdout.log")
            mc_log = open(stdout_path, "ab", buffering=0)
            mc_log.write(f"\n=== [boot] Launching Minecraft ({username}, Xmx={xmx}) ===\n".encode("utf-8"))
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


class BotManager:
    def __init__(self) -> None:
        self.bots: dict[str, BotRuntime] = {}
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
                for item in raw.get("bots", []):
                    bid = _sanitize_id(item.get("id") or item.get("username") or "bot-1")
                    slot = int(item.get("slot", self._next_free_slot()))
                    cfg = {k: v for k, v in item.items() if k not in ("id", "slot")}
                    self.bots[bid] = BotRuntime(bid, slot, cfg)
                if self.bots:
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
            "jvm_xmx": os.environ.get("JVM_XMX", "2G"),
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
        username = str(data.get("username") or "").strip()
        if not username:
            raise ValueError("Username is required")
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

        acc_mode = str(data.get("account_mode") or "").lower().strip()
        raw_tok = "0" if acc_mode == "cracked" else str(data.get("access_token") or "0").strip()
        raw_uuid = "00000000-0000-0000-0000-000000000000" if acc_mode == "cracked" else str(data.get("uuid") or "00000000-0000-0000-0000-000000000000").strip()
        cfg = {
            "username": username,
            "uuid": raw_uuid,
            "access_token": raw_tok,
            "max_fps": int(data.get("max_fps") or os.environ.get("MC_MAX_FPS", "20")),
            "render_distance": int(data.get("render_distance") or os.environ.get("MC_RENDER_DISTANCE", "6")),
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
            "auto_start": bool(data.get("auto_start", True)),
        }
        bot = BotRuntime(bid, self._next_free_slot(), cfg)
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
        else:
            if data.get("uuid") is not None and str(data.get("uuid")).strip():
                bot.cfg["uuid"] = str(data["uuid"]).strip()
            if data.get("access_token") is not None and str(data.get("access_token")).strip():
                bot.cfg["access_token"] = str(data["access_token"]).strip()
        if data.get("jvm_xmx"):
            bot.cfg["jvm_xmx"] = str(data["jvm_xmx"]).strip()
        if data.get("role") is not None:
            bot.cfg["role"] = str(data["role"]).strip()
        if data.get("max_fps"):
            bot.cfg["max_fps"] = int(data["max_fps"])
        if data.get("render_distance"):
            bot.cfg["render_distance"] = int(data["render_distance"])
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

    async def stop_all(self) -> None:
        for b in list(self.bots.values()):
            await b.stop()
