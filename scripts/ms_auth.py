#!/usr/bin/env python3
"""
Official Microsoft OAuth2 Refresh Token & Device Code -> Xbox Live -> XSTS -> Minecraft
Authentication Module for Builder Fleet Control Panel.

Pure Python stdlib (zero third-party dependencies).
Supports:
  1. 90-day Microsoft OAuth2 Refresh Token exchange (tries modern consumers v2 endpoint
     first, then legacy live.com endpoint) with automatic token rotation.
  2. Official Microsoft OAuth2 Device Code Flow (https://microsoft.com/link) so users
     can sign in once and automatically receive a 90-day refresh token.
  3. Proactive background auto-refresh well before the 24h Minecraft SSID expires.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

# Public Minecraft launcher OAuth2 client IDs (documented Microsoft/Minecraft auth flows)
CLIENT_ID = "00000000402b5328"
ALT_CLIENT_ID = "000000004c12ae6f"

MS_V2_TOKEN_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
MS_V2_DEVICE_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode"
MS_LEGACY_TOKEN_URL = "https://login.live.com/oauth20_token.srf"
XBL_AUTH_URL = "https://user.auth.xboxlive.com/user/authenticate"
XSTS_AUTH_URL = "https://xsts.auth.xboxlive.com/xsts/authorize"
MC_XBOX_LOGIN_URL = "https://api.minecraftservices.com/authentication/login_with_xbox"
MC_PROFILE_URL = "https://api.minecraftservices.com/minecraft/profile"

XERR_MESSAGES = {
    2148916233: "This Microsoft account has no Xbox profile yet — sign in once at xbox.com first.",
    2148916235: "Xbox Live is unavailable in this account's region.",
    2148916236: "Account requires Xbox adult verification.",
    2148916237: "Account requires Xbox adult verification.",
    2148916238: "Child account must be added to a Microsoft Family group.",
}

AUTO_REFRESH_MARGIN_SECONDS = 7200  # Auto-refresh when <= 2 hours remain on 24h MC SSID


def clean_secret(raw: str | None) -> str:
    t = (raw or "").strip().strip('"').strip("'").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    return re.sub(r"[\r\n\t ]+", "", t)


def _format_uuid_dashed(raw_uuid: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", raw_uuid or "").lower()
    if len(h) != 32:
        return "00000000-0000-0000-0000-000000000000"
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _format_uuid_undashed(raw_uuid: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", raw_uuid or "").lower()
    return h if len(h) == 32 else "00000000000000000000000000000000"


def post_form(url: str, data: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "BuilderFleetAuth/2.0")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        parsed: dict[str, Any] = {}
        try:
            parsed = json.loads(raw_err)
        except Exception:
            pass
        return {"_error": int(exc.code), "_body": raw_err[:400], "_json": parsed}
    except Exception as exc:
        return {"_error": 0, "_body": str(exc), "_json": {}}


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "BuilderFleetAuth/2.0")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        parsed: dict[str, Any] = {}
        try:
            parsed = json.loads(raw_err)
        except Exception:
            pass
        return {"_error": int(exc.code), "_body": raw_err[:400], "_json": parsed}
    except Exception as exc:
        return {"_error": 0, "_body": str(exc), "_json": {}}


def get_json(url: str, headers: dict[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "BuilderFleetAuth/2.0")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        return {"_error": int(exc.code), "_body": raw_err[:400]}
    except Exception as exc:
        return {"_error": 0, "_body": str(exc)}


def refresh_microsoft_token(refresh_token: str, timeout: float = 15.0) -> dict[str, Any]:
    """Tries modern consumers v2 OAuth2 endpoint first, then legacy live.com endpoint."""
    tok = clean_secret(refresh_token)
    if not tok:
        return {"ok": False, "error": "Refresh token is empty."}

    r_v2 = post_form(
        MS_V2_TOKEN_URL,
        {
            "client_id": ALT_CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": tok,
            "scope": "XboxLive.signin offline_access",
        },
        timeout=timeout,
    )
    if r_v2.get("access_token"):
        return {
            "ok": True,
            "endpoint": "v2",
            "ms_access_token": str(r_v2["access_token"]),
            "refresh_token": str(r_v2.get("refresh_token") or tok),
            "rps_prefix": "d=",
        }

    r_leg = post_form(
        MS_LEGACY_TOKEN_URL,
        {
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": tok,
            "scope": "service::user.auth.xboxlive.com::MBI_SSL",
        },
        timeout=timeout,
    )
    if r_leg.get("access_token"):
        return {
            "ok": True,
            "endpoint": "legacy",
            "ms_access_token": str(r_leg["access_token"]),
            "refresh_token": str(r_leg.get("refresh_token") or tok),
            "rps_prefix": "d=",
        }

    v2_desc = (r_v2.get("_json") or {}).get("error_description") or r_v2.get("_body") or f"HTTP {r_v2.get('_error')}"
    leg_desc = (r_leg.get("_json") or {}).get("error_description") or r_leg.get("_body") or f"HTTP {r_leg.get('_error')}"
    return {
        "ok": False,
        "http_status": int(r_v2.get("_error") or r_leg.get("_error") or 400),
        "error": f"Microsoft rejected refresh token (expired, revoked, or already consumed). v2: {str(v2_desc)[:120]} | legacy: {str(leg_desc)[:120]}",
    }


def xbox_to_minecraft_auth(ms_access_token: str, *, rps_prefix: str = "d=", timeout: float = 15.0) -> dict[str, Any]:
    """Runs Xbox Live -> XSTS -> Minecraft login_with_xbox -> Minecraft Profile."""
    xbl = post_json(
        XBL_AUTH_URL,
        {
            "Properties": {
                "AuthMethod": "RPS",
                "SiteName": "user.auth.xboxlive.com",
                "RpsTicket": f"{rps_prefix}{ms_access_token}",
            },
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT",
        },
        timeout=timeout,
    )
    if "Token" not in xbl and rps_prefix == "d=":
        # Fallback for legacy tokens that expect t= ticket prefix
        xbl = post_json(
            XBL_AUTH_URL,
            {
                "Properties": {
                    "AuthMethod": "RPS",
                    "SiteName": "user.auth.xboxlive.com",
                    "RpsTicket": f"t={ms_access_token}",
                },
                "RelyingParty": "http://auth.xboxlive.com",
                "TokenType": "JWT",
            },
            timeout=timeout,
        )
    if "Token" not in xbl:
        return {"ok": False, "http_status": int(xbl.get("_error") or 401), "error": f"Xbox Live auth failed: {xbl.get('_body', xbl)}"}

    xbl_token = str(xbl["Token"])
    try:
        uhs = str(xbl["DisplayClaims"]["xui"][0]["uhs"])
    except Exception:
        return {"ok": False, "http_status": 502, "error": "Xbox Live response missing UHS user hash."}

    xsts = post_json(
        XSTS_AUTH_URL,
        {
            "Properties": {"SandboxId": "RETAIL", "UserTokens": [xbl_token]},
            "RelyingParty": "rp://api.minecraftservices.com/",
            "TokenType": "JWT",
        },
        timeout=timeout,
    )
    if "Token" not in xsts:
        j = xsts.get("_json") or {}
        xerr = int(j.get("XErr") or xsts.get("XErr") or 0)
        msg = XERR_MESSAGES.get(xerr) or f"XSTS auth failed (XErr={xerr or xsts.get('_error')})"
        return {"ok": False, "http_status": int(xsts.get("_error") or 401), "error": msg}

    xsts_token = str(xsts["Token"])
    mc = post_json(
        MC_XBOX_LOGIN_URL,
        {"identityToken": f"XBL3.0 x={uhs};{xsts_token}"},
        timeout=timeout,
    )
    if "access_token" not in mc:
        return {"ok": False, "http_status": int(mc.get("_error") or 401), "error": f"Minecraft Xbox login failed: {mc.get('_body', mc)}"}

    mc_access = str(mc["access_token"])
    expires_in = max(300, int(mc.get("expires_in") or 86400))
    now_ts = int(time.time())

    prof = get_json(MC_PROFILE_URL, headers={"Authorization": f"Bearer {mc_access}"}, timeout=timeout)
    if "_error" in prof or not prof.get("name") or not prof.get("id"):
        code = int(prof.get("_error") or 404)
        err = "This Microsoft account does not own Minecraft Java Edition." if code == 404 else f"Minecraft profile fetch failed (HTTP {code})."
        return {"ok": False, "http_status": code, "error": err}

    return {
        "ok": True,
        "valid": True,
        "http_status": 200,
        "access_token": mc_access,
        "expires_in": expires_in,
        "expires_at": now_ts + expires_in,
        "username": str(prof["name"]).strip(),
        "uuid_dashed": _format_uuid_dashed(str(prof["id"])),
        "uuid_undashed": _format_uuid_undashed(str(prof["id"])),
    }


def exchange_refresh_token(refresh_token: str, timeout: float = 15.0) -> dict[str, Any]:
    """End-to-end 90-day Microsoft refresh_token -> rotated refresh_token + 24h MC SSID + profile."""
    ms = refresh_microsoft_token(refresh_token, timeout=timeout)
    if not ms.get("ok"):
        return {"ok": False, "valid": False, "http_status": ms.get("http_status", 401), "error": ms.get("error", "Refresh failed")}
    mc_res = xbox_to_minecraft_auth(ms["ms_access_token"], rps_prefix=ms.get("rps_prefix", "d="), timeout=timeout)
    if not mc_res.get("ok"):
        return mc_res
    mc_res["refresh_token"] = ms["refresh_token"]
    mc_res["endpoint"] = ms.get("endpoint", "v2")
    mc_res["auth_source"] = "refresh_token"
    return mc_res


def start_device_code_flow(timeout: float = 15.0) -> dict[str, Any]:
    """Starts official Microsoft OAuth2 Device Code sign-in (user enters code at microsoft.com/link)."""
    r = post_form(
        MS_V2_DEVICE_URL,
        {
            "client_id": ALT_CLIENT_ID,
            "scope": "XboxLive.signin offline_access",
        },
        timeout=timeout,
    )
    if r.get("device_code") and r.get("user_code"):
        return {
            "ok": True,
            "device_code": str(r["device_code"]),
            "user_code": str(r["user_code"]),
            "verification_uri": str(r.get("verification_uri") or "https://www.microsoft.com/link"),
            "expires_in": int(r.get("expires_in") or 900),
            "interval": max(2, int(r.get("interval") or 5)),
            "message": str(r.get("message") or ""),
        }
    return {
        "ok": False,
        "error": f"Could not start Microsoft sign-in: {(r.get('_json') or {}).get('error_description') or r.get('_body') or 'unknown error'}",
    }


def poll_device_code_flow(device_code: str, timeout: float = 15.0) -> dict[str, Any]:
    """Polls a pending Microsoft Device Code login; returns pending | complete | expired | error."""
    dc = clean_secret(device_code)
    if not dc:
        return {"ok": False, "status": "error", "error": "Missing device_code"}
    r = post_form(
        MS_V2_TOKEN_URL,
        {
            "client_id": ALT_CLIENT_ID,
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": dc,
        },
        timeout=timeout,
    )
    if r.get("access_token"):
        mc_res = xbox_to_minecraft_auth(str(r["access_token"]), rps_prefix="d=", timeout=timeout)
        if not mc_res.get("ok"):
            return {"ok": False, "status": "error", "error": mc_res.get("error", "Minecraft auth failed")}
        mc_res["status"] = "complete"
        mc_res["refresh_token"] = str(r.get("refresh_token") or "")
        mc_res["auth_source"] = "ms_device" if mc_res["refresh_token"] else "ssid"
        return mc_res

    err_code = str((r.get("_json") or {}).get("error") or "").lower()
    if err_code in ("authorization_pending", "slow_down"):
        return {"ok": True, "status": "pending", "slow_down": err_code == "slow_down"}
    if err_code in ("expired_token", "authorization_declined", "bad_verification_code"):
        return {"ok": False, "status": "expired", "error": f"Microsoft sign-in {err_code.replace('_', ' ')} — start a new code."}
    return {
        "ok": False,
        "status": "error",
        "error": str((r.get("_json") or {}).get("error_description") or r.get("_body") or "Device code poll failed"),
    }


def needs_auto_refresh(
    cfg: dict[str, Any],
    session_status: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    margin_s: int = AUTO_REFRESH_MARGIN_SECONDS,
) -> bool:
    """True if this bot has a 90-day refresh token and its 24h MC SSID is missing, invalid, or expiring soon."""
    rt = clean_secret(str(cfg.get("refresh_token") or ""))
    if not rt:
        return False
    ts = time.time() if now is None else float(now)
    tok = clean_secret(str(cfg.get("access_token") or ""))
    if not tok or tok == "0":
        return True
    if (session_status or {}).get("state") == "invalid":
        return True
    exp = int(cfg.get("token_expires_at") or 0)
    if exp <= 0:
        return False
    return (exp - ts) <= float(margin_s)
