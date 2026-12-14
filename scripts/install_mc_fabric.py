#!/usr/bin/env python3
"""
Build-time installer for official Minecraft 1.21.11 + Fabric Loader + Fabric API.
Downloads Mojang client/libraries/natives, Fabric Meta profile libraries, and
Fabric API from Modrinth, then emits launch_meta.json for instant container boot.
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import sys
import time
import urllib.parse
import urllib.request
import zipfile

USER_AGENT = "CorzRenderRunner/1.0 (+https://fabricmc.net)"
MOJANG_MANIFEST = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json"
FABRIC_META_BASE = "https://meta.fabricmc.net/v2/versions/loader"
MODRINTH_FABRIC_API = "https://api.modrinth.com/v2/project/P7dR8mSH/version"


def http_get_json(url: str) -> dict | list:
    last_err = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            last_err = exc
            time.sleep(1.5 * (attempt + 1))
    raise last_err


def download_file(url: str, dest: pathlib.Path) -> pathlib.Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    last_err = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)
            tmp.replace(dest)
            return dest
        except Exception as exc:
            last_err = exc
            time.sleep(1.0 * (attempt + 1))
    raise last_err


def rules_allow_linux_x64(rules: list | None) -> bool:
    if not rules:
        return True
    allowed = False
    for rule in rules:
        action = rule.get("action", "allow")
        os_info = rule.get("os")
        matched = True
        if os_info:
            os_name = os_info.get("name")
            os_arch = os_info.get("arch")
            if os_name and os_name != "linux":
                matched = False
            if os_arch and os_arch not in ("x86_64", "amd64", "x64"):
                matched = False
        if matched:
            allowed = (action == "allow")
    return allowed


def maven_coord_to_path(coord: str) -> tuple[str, str]:
    parts = coord.split(":")
    group, artifact, version = parts[0], parts[1], parts[2]
    classifier = parts[3] if len(parts) > 3 else None
    fname = f"{artifact}-{version}-{classifier}.jar" if classifier else f"{artifact}-{version}.jar"
    rel = f"{group.replace('.', '/')}/{artifact}/{version}/{fname}"
    key = f"{group}:{artifact}:{classifier or ''}"
    return key, rel


def install(mc_dir: pathlib.Path, mc_version: str, loader_version: str, fabric_api_version: str) -> None:
    libs_dir = mc_dir / "libraries"
    natives_dir = mc_dir / "natives"
    mods_dir = mc_dir / "mods"
    assets_dir = mc_dir / "assets"
    versions_dir = mc_dir / "versions" / mc_version
    for d in (libs_dir, natives_dir, mods_dir, assets_dir / "indexes", assets_dir / "objects", versions_dir):
        d.mkdir(parents=True, exist_ok=True)

    print(f"[install] Fetching Mojang manifest for {mc_version}...", flush=True)
    manifest = http_get_json(MOJANG_MANIFEST)
    ver_entry = next((v for v in manifest["versions"] if v["id"] == mc_version), None)
    if not ver_entry:
        raise RuntimeError(f"Minecraft version {mc_version} not found in Mojang manifest!")

    ver_json = http_get_json(ver_entry["url"])
    (versions_dir / f"{mc_version}.json").write_text(json.dumps(ver_json, indent=2))

    # 1. Client JAR
    client_dl = ver_json["downloads"]["client"]
    client_jar = versions_dir / f"{mc_version}.jar"
    download_tasks: list[tuple[str, pathlib.Path]] = [(client_dl["url"], client_jar)]
    if "server" in ver_json.get("downloads", {}):
        download_tasks.append((ver_json["downloads"]["server"]["url"], mc_dir / "server.jar"))

    # 2. Asset index JSON + all required non-audio asset objects (fonts, lang, icons, packs, shaders)
    # Skipping huge .ogg music/sound files keeps build fast while preventing ResourceManager NoSuchFileException black screen!
    asset_index = ver_json["assetIndex"]
    asset_index_id = asset_index["id"]
    idx_dest = assets_dir / "indexes" / f"{asset_index_id}.json"
    idx_json = http_get_json(asset_index["url"])
    filtered_objects = {}
    asset_downloads = []
    for key, info in idx_json.get("objects", {}).items():
        if key.endswith(".ogg"):
            continue
        h = info["hash"]
        filtered_objects[key] = info
        asset_downloads.append((
            f"https://resources.download.minecraft.net/{h[:2]}/{h}",
            assets_dir / "objects" / h[:2] / h,
        ))
    idx_dest.write_text(json.dumps({"objects": filtered_objects}, indent=2))
    print(f"[install] Queued {len(asset_downloads)} non-audio Minecraft asset objects (filtered out .ogg audio)", flush=True)
    download_tasks.extend(asset_downloads)

    # 3. Mojang Linux x86_64 libraries + natives
    cp_map: dict[str, pathlib.Path] = {}
    native_jars: list[pathlib.Path] = []

    for lib in ver_json.get("libraries", []):
        if not rules_allow_linux_x64(lib.get("rules")):
            continue
        name = lib.get("name", "")
        # Skip non-linux classifier jars (e.g. natives-windows, natives-macos, natives-linux-arm64)
        if ":natives-" in name:
            if not (name.endswith(":natives-linux") or name.endswith(":natives-linux-x86_64")):
                continue
        downloads = lib.get("downloads", {})
        artifact = downloads.get("artifact")
        if artifact and artifact.get("url"):
            rel = artifact["path"]
            dest = libs_dir / rel
            download_tasks.append((artifact["url"], dest))
            key, _ = maven_coord_to_path(name)
            cp_map[key] = dest
            if ":natives-linux" in name:
                native_jars.append(dest)
        classifiers = downloads.get("classifiers", {})
        linux_nat = classifiers.get("natives-linux") or classifiers.get("natives-linux-x86_64")
        if linux_nat and linux_nat.get("url"):
            dest = libs_dir / linux_nat["path"]
            download_tasks.append((linux_nat["url"], dest))
            native_jars.append(dest)

    # 4. Fabric Meta profile libraries (override Mojang ASM/Mixin if colliding)
    fabric_url = f"{FABRIC_META_BASE}/{urllib.parse.quote(mc_version)}/{urllib.parse.quote(loader_version)}/profile/json"
    print(f"[install] Fetching Fabric profile {fabric_url}...", flush=True)
    fabric_json = http_get_json(fabric_url)
    main_class = fabric_json["mainClass"]

    for lib in fabric_json.get("libraries", []):
        name = lib["name"]
        base_url = lib.get("url", "https://maven.fabricmc.net/").rstrip("/") + "/"
        key, rel = maven_coord_to_path(name)
        dest = libs_dir / rel
        download_tasks.append((base_url + rel, dest))
        cp_map[key] = dest

    # 5. Download all libraries concurrently
    print(f"[install] Downloading {len(download_tasks)} Mojang + Fabric artifacts...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futs = [pool.submit(download_file, u, d) for u, d in download_tasks]
        for f in concurrent.futures.as_completed(futs):
            f.result()

    # 6. Extract Linux native .so libraries
    extracted_so = 0
    for njar in native_jars:
        if not njar.exists():
            continue
        with zipfile.ZipFile(njar, "r") as zf:
            for member in zf.namelist():
                if member.endswith(".so") or ".so." in member:
                    out_path = natives_dir / os.path.basename(member)
                    with zf.open(member) as src, open(out_path, "wb") as dst:
                        dst.write(src.read())
                    extracted_so += 1
    print(f"[install] Extracted {extracted_so} Linux native .so files into {natives_dir}", flush=True)

    # 7. Download Fabric API from Modrinth
    qs = urllib.parse.urlencode({
        "loaders": json.dumps(["fabric"]),
        "game_versions": json.dumps([mc_version]),
    })
    print(f"[install] Querying Modrinth for Fabric API ({fabric_api_version})...", flush=True)
    versions = http_get_json(f"{MODRINTH_FABRIC_API}?{qs}")
    chosen = next((v for v in versions if v.get("version_number") == fabric_api_version), None)
    if chosen is None and versions:
        chosen = versions[0]
    if chosen is None:
        raise RuntimeError(f"No Fabric API found on Modrinth for Minecraft {mc_version}!")
    primary_file = next((f for f in chosen["files"] if f.get("primary")), chosen["files"][0])
    fapi_dest = mods_dir / primary_file["filename"]
    download_file(primary_file["url"], fapi_dest)
    print(f"[install] Installed Fabric API: {fapi_dest.name}", flush=True)

    # 8. Write launch_meta.json
    classpath_list = [str(p) for p in cp_map.values()] + [str(client_jar)]
    meta = {
        "mc_version": mc_version,
        "loader_version": loader_version,
        "main_class": main_class,
        "asset_index": asset_index_id,
        "assets_dir": str(assets_dir),
        "natives_dir": str(natives_dir),
        "classpath": ":".join(classpath_list),
    }
    (mc_dir / "launch_meta.json").write_text(json.dumps(meta, indent=2))
    print(f"[install] Ready! {len(classpath_list)} classpath entries written to launch_meta.json", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mc-dir", required=True)
    ap.add_argument("--mc-version", required=True)
    ap.add_argument("--loader-version", required=True)
    ap.add_argument("--fabric-api-version", required=True)
    args = ap.parse_args()
    install(pathlib.Path(args.mc_dir), args.mc_version, args.loader_version, args.fabric_api_version)


if __name__ == "__main__":
    main()
