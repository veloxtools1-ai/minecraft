#!/usr/bin/env python3
"""
Zero-dependency local TCP -> Authenticated SOCKS5 (or Direct) tunnel.
Listens on 127.0.0.1:<local_port> and forwards Minecraft TCP connections to
SERVER_HOST:SERVER_PORT either via upstream SOCKS5 (RFC 1928 + RFC 1929) or
directly. Dynamically reloads runtime_proxy.json on every new connection so
the web control panel can switch proxies without restarting the tunnel.
Credentials are never logged.
"""
import asyncio
import json
import os
import socket
import struct
import sys
import time
from typing import Any


def parse_proxy_string(proxy_str: str) -> tuple[str, int, str, str]:
    proxy_str = (proxy_str or "").strip()
    if not proxy_str:
        return "", 0, "", ""
    # Format: host:port or host:port:user:pass (password may contain ':')
    parts = proxy_str.split(":", 3)
    if len(parts) < 2:
        raise ValueError("PROXY_STRING must be host:port or host:port:user:pass")
    host = parts[0].strip()
    port = int(parts[1].strip())
    user = parts[2] if len(parts) >= 3 else ""
    passwd = parts[3] if len(parts) >= 4 else ""
    return host, port, user, passwd


def get_runtime_config_path() -> str:
    explicit = os.environ.get("RUNTIME_PROXY_FILE", "").strip()
    if explicit:
        return explicit
    data_dir = os.environ.get("DATA_DIR", "/data")
    if os.path.isdir(data_dir) and os.access(data_dir, os.W_OK):
        return os.path.join(data_dir, "runtime_proxy.json")
    mc_dir = os.environ.get("MC_DIR", "/app/minecraft")
    return os.path.join(mc_dir, "runtime_proxy.json")


def load_effective_config() -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "enabled": False,
        "proxy_host": "",
        "proxy_port": 1080,
        "proxy_user": "",
        "proxy_pass": "",
        "server_host": os.environ.get("SERVER_HOST", "donutsmp.net").strip() or "donutsmp.net",
        "server_port": int(os.environ.get("SERVER_PORT", "25565").strip() or "25565"),
    }

    proxy_str = os.environ.get("PROXY_STRING", "").strip()
    if proxy_str:
        ph, pp, pu, pw = parse_proxy_string(proxy_str)
        if ph:
            cfg.update(enabled=True, proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
    elif os.environ.get("PROXY_HOST", "").strip():
        cfg.update(
            enabled=True,
            proxy_host=os.environ.get("PROXY_HOST", "").strip(),
            proxy_port=int(os.environ.get("PROXY_PORT", "1080").strip() or "1080"),
            proxy_user=os.environ.get("PROXY_USER", ""),
            proxy_pass=os.environ.get("PROXY_PASS", ""),
        )

    path = get_runtime_config_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                rt = json.load(f)
            if isinstance(rt, dict):
                if "enabled" in rt:
                    cfg["enabled"] = bool(rt["enabled"])
                if "proxy_string" in rt and isinstance(rt["proxy_string"], str):
                    if rt["proxy_string"].strip():
                        ph, pp, pu, pw = parse_proxy_string(rt["proxy_string"])
                        cfg.update(proxy_host=ph, proxy_port=pp, proxy_user=pu, proxy_pass=pw)
                else:
                    if rt.get("proxy_host") is not None:
                        cfg["proxy_host"] = str(rt["proxy_host"]).strip()
                    if rt.get("proxy_port"):
                        cfg["proxy_port"] = int(rt["proxy_port"])
                    if rt.get("proxy_user") is not None:
                        cfg["proxy_user"] = str(rt["proxy_user"])
                    if rt.get("proxy_pass") is not None:
                        cfg["proxy_pass"] = str(rt["proxy_pass"])
                if rt.get("server_host"):
                    cfg["server_host"] = str(rt["server_host"]).strip()
                if rt.get("server_port"):
                    cfg["server_port"] = int(rt["server_port"])
        except Exception:
            pass

    if cfg["enabled"] and not cfg["proxy_host"]:
        cfg["enabled"] = False
    return cfg


def safe_public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "enabled": bool(cfg.get("enabled")),
        "proxy_host": cfg.get("proxy_host", ""),
        "proxy_port": int(cfg.get("proxy_port", 1080) or 1080),
        "proxy_user": cfg.get("proxy_user", ""),
        "has_password": bool(cfg.get("proxy_pass")),
        "server_host": cfg.get("server_host", "donutsmp.net"),
        "server_port": int(cfg.get("server_port", 25565) or 25565),
    }


async def socks5_connect(
    proxy_host: str, proxy_port: int, proxy_user: str, proxy_pass: str,
    target_host: str, target_port: int, timeout: float = 15.0
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
    )
    sock = writer.get_extra_info("socket")
    if sock is not None:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    use_auth = bool(proxy_user or proxy_pass)
    methods = b"\x00\x02" if use_auth else b"\x00"
    writer.write(struct.pack("!BB", 5, len(methods)) + methods)
    await writer.drain()

    ver, chosen = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if ver != 5:
        writer.close()
        raise RuntimeError(f"Invalid SOCKS5 version from proxy: {ver}")
    if chosen == 0xFF:
        writer.close()
        raise RuntimeError("Upstream SOCKS5 proxy rejected all auth methods")

    if chosen == 0x02:
        u_bytes = proxy_user.encode("utf-8")
        p_bytes = proxy_pass.encode("utf-8")
        writer.write(
            struct.pack("!BB", 1, len(u_bytes)) + u_bytes
            + struct.pack("!B", len(p_bytes)) + p_bytes
        )
        await writer.drain()
        _, status = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if status != 0:
            writer.close()
            raise RuntimeError(f"SOCKS5 username/password auth failed (status={status})")

    host_bytes = target_host.encode("utf-8")
    req = (
        struct.pack("!BBBB", 5, 1, 0, 3)
        + struct.pack("!B", len(host_bytes))
        + host_bytes
        + struct.pack("!H", target_port)
    )
    writer.write(req)
    await writer.drain()

    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    _, rep, _, atyp = hdr
    if rep != 0:
        writer.close()
        raise RuntimeError(f"SOCKS5 CONNECT failed with reply code {rep}")
    if atyp == 1:
        await reader.readexactly(4 + 2)
    elif atyp == 3:
        ln = (await reader.readexactly(1))[0]
        await reader.readexactly(ln + 2)
    elif atyp == 4:
        await reader.readexactly(16 + 2)
    return reader, writer


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    val &= 0xFFFFFFFF
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


async def _read_varint(reader: asyncio.StreamReader, timeout: float = 8.0) -> int:
    num_read = 0
    result = 0
    while True:
        b = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        result |= (b & 0x7F) << (7 * num_read)
        num_read += 1
        if num_read > 5:
            raise ValueError("VarInt too big")
        if (b & 0x80) == 0:
            return result


def _mc_packet(packet_id: int, payload: bytes) -> bytes:
    body = _encode_varint(packet_id) + payload
    return _encode_varint(len(body)) + body


async def measure_mc_ping(cfg: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    """
    Measures real end-to-end latency to SERVER_HOST:SERVER_PORT through the active
    SOCKS5 proxy (if enabled) or direct connection using Minecraft Server List Ping.
    Falls back to TCP/SOCKS5 connect RTT if the remote server does not answer SLP.
    """
    cfg = cfg or load_effective_config()
    target_host = cfg["server_host"]
    target_port = int(cfg["server_port"])
    via = f"SOCKS5 {cfg['proxy_host']}:{cfg['proxy_port']}" if cfg["enabled"] else "Direct"

    t0 = time.perf_counter()
    writer = None
    try:
        if cfg["enabled"]:
            reader, writer = await socks5_connect(
                cfg["proxy_host"], int(cfg["proxy_port"]),
                cfg.get("proxy_user", ""), cfg.get("proxy_pass", ""),
                target_host, target_port, timeout=timeout,
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port), timeout=timeout
            )
        connect_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        # Send Minecraft SLP Handshake (protocol 769 / 1.21.x, nextState=1 Status)
        host_b = target_host.encode("utf-8")
        hs_payload = (
            _encode_varint(769)
            + _encode_varint(len(host_b)) + host_b
            + struct.pack("!H", target_port)
            + _encode_varint(1)
        )
        writer.write(_mc_packet(0x00, hs_payload))
        writer.write(_mc_packet(0x00, b""))  # Status Request
        await writer.drain()

        status_info: dict[str, Any] = {}
        slp_ms: float | None = None
        try:
            pkt_len = await _read_varint(reader, timeout=5.0)
            pkt_data = await asyncio.wait_for(reader.readexactly(pkt_len), timeout=5.0)
            # Parse packet_id (0x00) + json string length varint
            idx = 0
            # skip packet id varint
            while idx < len(pkt_data) and (pkt_data[idx] & 0x80):
                idx += 1
            idx += 1
            # read string len varint
            slen = 0
            shift = 0
            while idx < len(pkt_data):
                b = pkt_data[idx]
                idx += 1
                slen |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            raw_json = pkt_data[idx:idx + slen].decode("utf-8", errors="replace")
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                players = parsed.get("players", {})
                version = parsed.get("version", {})
                status_info = {
                    "version": version.get("name", ""),
                    "players_online": players.get("online"),
                    "players_max": players.get("max"),
                }

            # Now send Ping Request (0x01) + 8-byte timestamp for exact MC RTT
            ping_token = int(time.time() * 1000) & 0x7FFFFFFFFFFFFFFF
            t_ping = time.perf_counter()
            writer.write(_mc_packet(0x01, struct.pack("!q", ping_token)))
            await writer.drain()
            pong_len = await _read_varint(reader, timeout=5.0)
            await asyncio.wait_for(reader.readexactly(pong_len), timeout=5.0)
            slp_ms = round((time.perf_counter() - t_ping) * 1000.0, 1)
        except Exception:
            pass

        return {
            "ok": True,
            "target": f"{target_host}:{target_port}",
            "via": via,
            "connect_ms": connect_ms,
            "ping_ms": slp_ms if slp_ms is not None else connect_ms,
            "slp": status_info,
        }
    except Exception as exc:
        return {
            "ok": False,
            "target": f"{target_host}:{target_port}",
            "via": via,
            "error": str(exc),
        }
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


def _decode_varint_from_buf(buf: bytes, pos: int) -> tuple[int, int]:
    num = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("incomplete varint")
        b = buf[pos]
        pos += 1
        num |= (b & 0x7F) << shift
        if not (b & 0x80):
            return num, pos
        shift += 7
        if shift > 35:
            raise ValueError("varint too big")


def rewrite_mc_handshake(initial: bytes, target_host: str, target_port: int) -> bytes:
    """Rewrite Minecraft C2S Handshake server_address/port from 127.0.0.1 -> real target_host:target_port.
    Required for virtual-hosted servers (Aternos, Minehut, Velocity/Bungee) when routed through local tunnel.
    Falls back cleanly to original bytes on any non-standard packet.
    """
    if not initial or initial[0] == 0xFE:
        return initial
    try:
        pkt_len, pos = _decode_varint_from_buf(initial, 0)
        pkt_end = pos + pkt_len
        if pkt_len <= 0 or pkt_end > len(initial):
            return initial
        pkt_id, p = _decode_varint_from_buf(initial, pos)
        if pkt_id != 0x00:
            return initial
        proto_ver, p = _decode_varint_from_buf(initial, p)
        host_len, p = _decode_varint_from_buf(initial, p)
        if p + host_len + 2 > pkt_end:
            return initial
        orig_host = initial[p:p + host_len].decode("utf-8", errors="ignore")
        p += host_len
        p += 2  # skip orig uint16 port
        next_state, p = _decode_varint_from_buf(initial, p)
        if p != pkt_end or next_state not in (1, 2, 3):
            return initial
        # Preserve any Forge/FML suffix (e.g. \x00FML3\x00) if present
        suffix = ""
        if "\x00" in orig_host:
            suffix = orig_host[orig_host.index("\x00"):]
        new_host_b = (target_host + suffix).encode("utf-8")
        new_body = (
            _encode_varint(0x00)
            + _encode_varint(proto_ver)
            + _encode_varint(len(new_host_b)) + new_host_b
            + struct.pack("!H", int(target_port) & 0xFFFF)
            + _encode_varint(next_state)
        )
        rewritten = _encode_varint(len(new_body)) + new_body
        return rewritten + initial[pkt_end:]
    except Exception:
        return initial


async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await src.read(32768)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except Exception:
        pass
    finally:
        try:
            dst.close()
        except Exception:
            pass


async def run_tunnel() -> None:
    local_port = int(os.environ.get("LOCAL_TUNNEL_PORT", "25565").strip())

    async def handle_client(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        sock = c_writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        cfg = load_effective_config()
        target_host = cfg["server_host"]
        target_port = int(cfg["server_port"])
        try:
            if cfg["enabled"]:
                u_reader, u_writer = await socks5_connect(
                    cfg["proxy_host"], int(cfg["proxy_port"]),
                    cfg.get("proxy_user", ""), cfg.get("proxy_pass", ""),
                    target_host, target_port,
                )
            else:
                u_reader, u_writer = await asyncio.wait_for(
                    asyncio.open_connection(target_host, target_port), timeout=20.0
                )
                usock = u_writer.get_extra_info("socket")
                if usock is not None:
                    usock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception as exc:
            print(f"[socks5-tunnel] Upstream connect failed: {exc}", flush=True)
            c_writer.close()
            return
        try:
            first_chunk = await asyncio.wait_for(c_reader.read(4096), timeout=10.0)
            if first_chunk:
                u_writer.write(rewrite_mc_handshake(first_chunk, target_host, target_port))
                await u_writer.drain()
        except Exception:
            pass
        await asyncio.gather(pipe(c_reader, u_writer), pipe(u_reader, c_writer))

    server = await asyncio.start_server(handle_client, "127.0.0.1", local_port)
    init_cfg = load_effective_config()
    if init_cfg["enabled"]:
        auth_tag = "auth=user/pass" if (init_cfg["proxy_user"] or init_cfg["proxy_pass"]) else "auth=none"
        mode_desc = f"SOCKS5 {init_cfg['proxy_host']}:{init_cfg['proxy_port']} ({auth_tag})"
    else:
        mode_desc = "Direct"
    print(
        f"[socks5-tunnel] Listening 127.0.0.1:{local_port} -> {mode_desc} -> {init_cfg['server_host']}:{init_cfg['server_port']}",
        flush=True,
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(run_tunnel())
    except KeyboardInterrupt:
        sys.exit(0)
