#!/usr/bin/env python3
"""
DiskLens Local Scanner Server
Zero-dependency Python 3 server for macOS storage, apps, dev caches,
system telemetry, file preview, and safe Trash operations.
"""

import asyncio
import hashlib
import json
import mimetypes
import os
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

try:
    from pymobiledevice3.usbmux import list_devices as ios_list_devices
    from pymobiledevice3.lockdown import create_using_usbmux as ios_create_lockdown
    from pymobiledevice3.services.afc import AfcService as IosAfcService
    HAS_IOS = True
except ImportError:
    HAS_IOS = False

PORT = int(os.environ.get("PORT", 8765))
ROOT_DIR = Path(__file__).resolve().parent
NATIVE_SCANNER = ROOT_DIR / "disklens-scan"
CACHE_DIR = Path.home() / ".cache" / "disklens"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Avoid virtual/duplicate APFS mount points when scanning "/" (Full Mac)
SKIP_ROOT_DIRS = {
    "/dev",
    "/net",
    "/home",
    "/Volumes",
    "/System/Volumes",
}


def entry_disk_size(st) -> int:
    return st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size


def dir_disk_size(path: Path) -> tuple[int, int]:
    """Return (total_bytes, file_count) for a directory or single file."""
    if not path.exists():
        return 0, 0
    if path.is_file() or path.is_symlink():
        try:
            st = path.lstat()
            return entry_disk_size(st), 1
        except OSError:
            return 0, 0

    total = 0
    count = 0
    stack = [str(path)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry_disk_size(entry.stat(follow_symlinks=False))
                            count += 1
                    except (PermissionError, OSError):
                        pass
        except (PermissionError, OSError):
            pass
    return total, count


def scan_directory(target_path: str):
    """Recursively scan target_path in parallel using os.scandir without following symlinks."""
    t0 = time.perf_counter()
    root = Path(target_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Direktori tidak ditemukan: {target_path}")

    root_str = str(root)
    is_fs_root = root_str == "/"
    prefix_len = 1 if is_fs_root else len(root_str) + 1
    has_blocks = hasattr(os.stat_result, "st_blocks")
    scandir = os.scandir

    def scan_subtree(start_dir: str, max_depth: int | None = None):
        """Scan start_dir; if max_depth is set, return deeper subdirs to fan out."""
        local_files = []
        local_dirs = 0
        local_skipped = 0
        local_hardlinks = []  # (dev, ino, size, index_in_local_files)
        pending_subdirs = []

        stack = [(start_dir, 0)]
        while stack:
            current_dir, depth = stack.pop()
            try:
                with scandir(current_dir) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                ep = entry.path
                                if is_fs_root and ep in SKIP_ROOT_DIRS:
                                    continue
                                if ep == "/System/Volumes":
                                    continue
                                local_dirs += 1
                                if max_depth is not None and depth >= max_depth:
                                    pending_subdirs.append(ep)
                                else:
                                    stack.append((ep, depth + 1))
                            elif entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                actual_size = st.st_blocks * 512 if has_blocks else st.st_size
                                rel_path = entry.path[prefix_len:]
                                idx = len(local_files)
                                local_files.append([rel_path, actual_size, int(st.st_mtime * 1000)])
                                if st.st_nlink > 1:
                                    local_hardlinks.append((st.st_dev, st.st_ino, idx))
                        except (PermissionError, OSError):
                            local_skipped += 1
            except (PermissionError, OSError):
                local_skipped += 1

        return local_files, local_dirs, local_skipped, local_hardlinks, pending_subdirs

    # Seed top 4 levels (depth 0..3) so /Users/<name>/Library/* fans out across all workers
    files, dir_count, skipped, hardlinks, subtrees = scan_subtree(root_str, max_depth=3)

    if subtrees:
        workers = min(16, max(8, (os.cpu_count() or 4) * 2))
        results = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for res in pool.map(scan_subtree, subtrees):
                results.append(res)

        seen_inodes = set()
        # Deduplicate seed hardlinks
        for dev, ino, idx in hardlinks:
            key = (dev, ino)
            if key in seen_inodes:
                files[idx][1] = 0
            else:
                seen_inodes.add(key)

        # Merge worker results & deduplicate hardlinks across subtrees
        for lf, ld, ls, lh, _ in results:
            for dev, ino, idx in lh:
                key = (dev, ino)
                if key in seen_inodes:
                    lf[idx][1] = 0
                else:
                    seen_inodes.add(key)
            files.extend(lf)
            dir_count += ld
            skipped += ls
    else:
        seen_inodes = set()
        for dev, ino, idx in hardlinks:
            key = (dev, ino)
            if key in seen_inodes:
                files[idx][1] = 0
            else:
                seen_inodes.add(key)

    elapsed = max(time.perf_counter() - t0, 0.01)
    return {
        "rootPath": root_str,
        "rootName": "Macintosh HD" if is_fs_root else (root.name or root_str),
        "dirCount": dir_count,
        "skipped": skipped,
        "elapsed": round(elapsed, 3),
        "files": files,
    }


def scan_applications():
    """Scan /Applications & ~/Applications, parse Info.plist, and find ~/Library support files."""
    t0 = time.perf_counter()
    home = Path.home()
    lib = home / "Library"
    app_dirs = [Path("/Applications"), home / "Applications"]
    apps = []

    support_roots = [
        ("Application Support", lib / "Application Support"),
        ("Caches", lib / "Caches"),
        ("Containers", lib / "Containers"),
        ("WebKit data", lib / "WebKit"),
        ("Logs", lib / "Logs"),
    ]
    prefs_dir = lib / "Preferences"
    group_dir = lib / "Group Containers"

    for base_dir in app_dirs:
        if not base_dir.exists():
            continue
        try:
            entries = list(os.scandir(base_dir))
        except OSError:
            continue

        for entry in entries:
            if not entry.name.endswith(".app") or entry.is_symlink():
                continue
            app_path = Path(entry.path)
            plist_path = app_path / "Contents" / "Info.plist"
            bundle_name = entry.name[:-4]
            bundle_id = ""
            version = ""

            if plist_path.exists():
                try:
                    with open(plist_path, "rb") as f:
                        plist = plistlib.load(f)
                    bundle_name = (
                        plist.get("CFBundleDisplayName")
                        or plist.get("CFBundleName")
                        or bundle_name
                    )
                    bundle_id = plist.get("CFBundleIdentifier", "")
                    version = plist.get("CFBundleShortVersionString", "")
                except Exception:
                    pass

            app_size, file_count = dir_disk_size(app_path)
            try:
                installed_ms = int(app_path.stat().st_ctime * 1000)
            except OSError:
                installed_ms = 0

            # Find associated support files in ~/Library
            support_files = []
            seen_paths = set()
            candidates_names = {entry.name[:-4], bundle_name}
            if bundle_id:
                candidates_names.add(bundle_id)
                parts = bundle_id.split(".")
                if len(parts) >= 2:
                    candidates_names.add(parts[-1])

            for label, sroot in support_roots:
                if not sroot.exists():
                    continue
                for cname in candidates_names:
                    if not cname or len(cname) < 2:
                        continue
                    cand = sroot / cname
                    if cand.exists() and str(cand) not in seen_paths:
                        seen_paths.add(str(cand))
                        sz, _ = dir_disk_size(cand)
                        if sz > 0:
                            support_files.append({"label": label, "path": str(cand), "size": sz})

            # Preferences plist
            if bundle_id and prefs_dir.exists():
                pref_file = prefs_dir / f"{bundle_id}.plist"
                if pref_file.exists() and str(pref_file) not in seen_paths:
                    seen_paths.add(str(pref_file))
                    sz, _ = dir_disk_size(pref_file)
                    if sz > 0:
                        support_files.append({"label": "Preferences", "path": str(pref_file), "size": sz})

            # Group Containers matching bundle_id
            if bundle_id and group_dir.exists():
                try:
                    for g in os.scandir(group_dir):
                        if bundle_id in g.name and g.path not in seen_paths:
                            seen_paths.add(g.path)
                            sz, _ = dir_disk_size(Path(g.path))
                            if sz > 0:
                                support_files.append({"label": "Group Container", "path": g.path, "size": sz})
                except OSError:
                    pass

            support_files.sort(key=lambda x: x["size"], reverse=True)
            support_total = sum(x["size"] for x in support_files)

            apps.append({
                "name": bundle_name,
                "bundleId": bundle_id or entry.name,
                "version": version or "-",
                "path": str(app_path),
                "appSize": app_size,
                "supportSize": support_total,
                "totalSize": app_size + support_total,
                "fileCount": file_count,
                "installedMs": installed_ms,
                "supportFiles": support_files,
            })

    apps.sort(key=lambda a: a["totalSize"], reverse=True)
    return {
        "elapsed": round(time.perf_counter() - t0, 2),
        "apps": apps,
    }


def scan_dev_caches():
    """Scan common macOS developer caches, SDKs, and node_modules."""
    t0 = time.perf_counter()
    home = Path.home()
    items = []

    known_targets = [
        ("Xcode DerivedData", "Xcode", home / "Library/Developer/Xcode/DerivedData"),
        ("Xcode DeviceSupport", "Xcode", home / "Library/Developer/Xcode/iOS DeviceSupport"),
        ("CoreSimulator", "Xcode", home / "Library/Developer/CoreSimulator"),
        ("Docker Desktop Data", "Container", home / "Library/Containers/com.docker.docker"),
        ("npm Cache", "Package", home / ".npm"),
        ("pnpm Store", "Package", home / "Library/pnpm/store"),
        ("pnpm Store (~/.pnpm-store)", "Package", home / ".pnpm-store"),
        ("Yarn Cache", "Package", home / "Library/Caches/Yarn"),
        ("Bun Cache", "Package", home / ".bun/install/cache"),
        ("pip Cache", "Python", home / "Library/Caches/pip"),
        ("uv Cache", "Python", home / ".cache/uv"),
        ("HuggingFace Cache", "AI/ML", home / ".cache/huggingface"),
        ("Gradle Cache", "JVM", home / ".gradle/caches"),
        ("Maven Repo", "JVM", home / ".m2/repository"),
        ("Cargo Registry", "Rust", home / ".cargo/registry"),
        ("Go Module Cache", "Go", home / "go/pkg/mod"),
        ("Homebrew Cache", "Brew", home / "Library/Caches/Homebrew"),
    ]

    for name, kind, p in known_targets:
        if p.exists():
            sz, fc = dir_disk_size(p)
            if sz > 0:
                items.append({
                    "name": name,
                    "kind": kind,
                    "path": str(p),
                    "size": sz,
                    "fileCount": fc,
                })

    # Find node_modules & .venv up to 3 levels deep inside common project folders
    skip_scan = {"Library", ".Trash", "Movies", "Music", "Pictures"}
    for entry in os.scandir(home):
        if not entry.is_dir(follow_symlinks=False) or entry.name in skip_scan:
            continue
        # Search depth 3
        stack = [(entry.path, 1)]
        while stack:
            cur, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for sub in it:
                        if not sub.is_dir(follow_symlinks=False):
                            continue
                        if sub.name in ("node_modules", ".venv", "target"):
                            sz, fc = dir_disk_size(Path(sub.path))
                            if sz >= 10 * 1000 * 1000:  # >= 10 MB
                                parent_name = Path(cur).name
                                items.append({
                                    "name": f"{parent_name}/{sub.name}",
                                    "kind": "Project",
                                    "path": sub.path,
                                    "size": sz,
                                    "fileCount": fc,
                                })
                        elif depth < 3 and not sub.name.startswith("."):
                            stack.append((sub.path, depth + 1))
            except (PermissionError, OSError):
                pass

    items.sort(key=lambda x: x["size"], reverse=True)
    return {
        "elapsed": round(time.perf_counter() - t0, 2),
        "items": items,
        "totalSize": sum(x["size"] for x in items),
    }


def run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
        return res.stdout.strip()
    except Exception:
        return ""


ICON_CACHE_DIR = Path(tempfile.gettempdir()) / "disklens_icons"
ICON_CACHE_DIR.mkdir(exist_ok=True)


def get_app_icon_png(app_path_str: str) -> bytes | None:
    """Extract .icns from a macOS .app bundle and convert to 64x64 PNG via sips."""
    app_path = Path(app_path_str)
    if not app_path.exists() or app_path.suffix != ".app":
        return None
    cache_key = hashlib.md5(str(app_path).encode("utf-8")).hexdigest()
    cached_png = ICON_CACHE_DIR / f"{cache_key}.png"
    if cached_png.exists():
        return cached_png.read_bytes()

    plist_path = app_path / "Contents" / "Info.plist"
    res_dir = app_path / "Contents" / "Resources"
    icns_file = None
    if plist_path.exists() and res_dir.exists():
        try:
            with open(plist_path, "rb") as f:
                plist = plistlib.load(f)
            icon_name = plist.get("CFBundleIconFile") or plist.get("CFBundleIconName") or ""
            if icon_name:
                if not icon_name.endswith(".icns"):
                    icon_name += ".icns"
                cand = res_dir / icon_name
                if cand.exists():
                    icns_file = cand
        except Exception:
            pass

    if icns_file is None and res_dir.exists():
        icns_list = list(res_dir.glob("*.icns"))
        if icns_list:
            icns_file = icns_list[0]

    if not icns_file or not icns_file.exists():
        return None

    subprocess.run(
        ["sips", "-s", "format", "png", "-Z", "64", str(icns_file), "--out", str(cached_png)],
        capture_output=True,
        check=False,
    )
    if cached_png.exists():
        return cached_png.read_bytes()
    return None


def get_system_info():
    """Collect real macOS CPU, Memory, Swap, Storage, Battery, Network, and top processes."""
    comp_name = run_cmd(["scutil", "--get", "ComputerName"]) or os.uname().nodename
    cpu_brand = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]) or "Apple Silicon / macOS"
    ncpu = int(run_cmd(["sysctl", "-n", "hw.ncpu"]) or os.cpu_count() or 1)
    pcores = run_cmd(["sysctl", "-n", "hw.perflevel0.physicalcpu"])
    ecores = run_cmd(["sysctl", "-n", "hw.perflevel1.physicalcpu"])
    mem_total = int(run_cmd(["sysctl", "-n", "hw.memsize"]) or 0)
    os_name = run_cmd(["sw_vers", "-productName"]) or "macOS"
    os_ver = run_cmd(["sw_vers", "-productVersion"]) or ""
    os_build = run_cmd(["sw_vers", "-buildVersion"]) or ""
    load1, load5, load15 = os.getloadavg()

    # Uptime
    uptime_raw = run_cmd(["uptime"])
    uptime_str = "-"
    m_up = re.search(r"up\s+([^,]+(?:,\s*[^,]+)?),\s+\d+\s+user", uptime_raw)
    if m_up:
        uptime_str = m_up.group(1).strip()

    # Memory breakdown via vm_stat + swapusage
    vm_out = run_cmd(["vm_stat"])
    page_size = 16384
    m_ps = re.search(r"page size of (\d+) bytes", vm_out)
    if m_ps:
        page_size = int(m_ps.group(1))
    vm_vals = {}
    for line in vm_out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            v_num = v.strip().rstrip(".")
            if v_num.isdigit():
                vm_vals[k.strip()] = int(v_num) * page_size

    active_mem = vm_vals.get("Pages active", 0)
    wired_mem = vm_vals.get("Pages wired down", 0)
    compressed_mem = vm_vals.get("Pages occupied by compressor", 0)
    used_mem = active_mem + wired_mem + compressed_mem

    swap_out = run_cmd(["sysctl", "-n", "vm.swapusage"])
    swap_used_bytes = 0
    m_sw = re.search(r"used\s*=\s*([\d.]+)([MG])", swap_out)
    if m_sw:
        val = float(m_sw.group(1))
        swap_used_bytes = int(val * (1000**3 if m_sw.group(2) == "G" else 1000**2))

    # Storage
    du = shutil.disk_usage("/")

    # Battery via pmset & ioreg
    batt_pmset = run_cmd(["pmset", "-g", "batt"])
    batt_pct = None
    batt_status = "Tidak terdeteksi"
    time_left = "-"
    m_pct = re.search(r"(\d+)%", batt_pmset)
    if m_pct:
        batt_pct = int(m_pct.group(1))
    m_rem = re.search(r"(\d+:\d+)\s+remaining", batt_pmset)
    if m_rem:
        time_left = m_rem.group(1)
    if "AC Power" in batt_pmset:
        batt_status = "Charging" if "charging;" in batt_pmset else "AC Power"
    elif "Battery Power" in batt_pmset:
        batt_status = "On Battery"

    ioreg_batt = run_cmd(["ioreg", "-rn", "AppleSmartBattery"])
    cycle_count = None
    max_cap_pct = None
    watts = None
    m_cyc = re.search(r'"CycleCount"\s*=\s*(\d+)', ioreg_batt)
    if m_cyc:
        cycle_count = int(m_cyc.group(1))
    m_raw_max = re.search(r'"AppleRawMaxCapacity"\s*=\s*(\d+)', ioreg_batt)
    m_design = re.search(r'"DesignCapacity"\s*=\s*(\d+)', ioreg_batt)
    if m_raw_max and m_design and int(m_design.group(1)) > 0:
        max_cap_pct = min(100, round(int(m_raw_max.group(1)) / int(m_design.group(1)) * 100))
    m_volt = re.search(r'"Voltage"\s*=\s*(\d+)', ioreg_batt)
    m_amp = re.search(r'"Amperage"\s*=\s*(-?\d+)', ioreg_batt)
    if m_volt and m_amp:
        v_mv = int(m_volt.group(1))
        a_ma = int(m_amp.group(1))
        if a_ma > 2**63:
            a_ma -= 2**64
        watts = round((v_mv * a_ma) / 1_000_000, 1)

    # Network (en0)
    local_ip = run_cmd(["ipconfig", "getifaddr", "en0"]) or run_cmd(["ipconfig", "getifaddr", "en1"]) or "-"
    netstat_out = run_cmd(["netstat", "-ib"])
    net_rx = 0
    net_tx = 0
    for line in netstat_out.splitlines():
        cols = line.split()
        if len(cols) >= 10 and cols[0] == "en0" and "<Link#" in cols[2]:
            try:
                net_rx = int(cols[6])
                net_tx = int(cols[9])
            except ValueError:
                pass
            break

    # Top Processes via ps (fast, <20ms)
    ps_out = run_cmd(["ps", "-axo", "pid=,uid=,%cpu=,rss=,comm=", "-r"])
    processes = []
    total_cpu_pct = 0.0
    for line in ps_out.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[0])
            uid = int(parts[1])
            pcpu = float(parts[2])
            rss_kb = int(parts[3])
            comm = os.path.basename(parts[4])
        except ValueError:
            continue
        total_cpu_pct += pcpu
        if len(processes) < 25:
            processes.append({
                "pid": pid,
                "protected": uid == 0 or pid <= 300,
                "cpu": round(pcpu, 1),
                "memBytes": rss_kb * 1024,
                "name": comm,
            })

    cpu_used_pct = min(100, round(total_cpu_pct / max(ncpu, 1)))

    return {
        "ts": time.time(),
        "cpu": {
            "name": comp_name,
            "brand": cpu_brand,
            "cores": ncpu,
            "pCores": int(pcores) if pcores.isdigit() else None,
            "eCores": int(ecores) if ecores.isdigit() else None,
            "usedPct": cpu_used_pct,
            "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
            "os": f"{os_name} {os_ver}".strip(),
            "build": os_build,
            "uptime": uptime_str,
        },
        "memory": {
            "total": mem_total,
            "used": used_mem,
            "active": active_mem,
            "wired": wired_mem,
            "compressed": compressed_mem,
            "free": max(0, mem_total - used_mem),
            "swap": swap_used_bytes,
        },
        "storage": {
            "total": du.total,
            "used": du.used,
            "free": du.free,
        },
        "battery": {
            "percent": batt_pct,
            "status": batt_status,
            "timeLeft": time_left,
            "cycleCount": cycle_count,
            "healthPct": max_cap_pct,
            "watts": watts,
        },
        "network": {
            "interface": "en0",
            "localIp": local_ip,
            "rxBytes": net_rx,
            "txBytes": net_tx,
        },
        "diskIo": _read_disk_io(),
        "processes": processes,
    }


def _read_disk_io() -> dict:
    out = run_cmd(["iostat", "-I", "-d", "disk0"])
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if len(lines) >= 3:
        parts = lines[-1].split()
        if len(parts) >= 3:
            try:
                return {
                    "kbPerTransfer": float(parts[0]),
                    "xfrs": int(parts[1]),
                    "totalMb": float(parts[2]),
                }
            except ValueError:
                pass
    return {"kbPerTransfer": 0.0, "xfrs": 0, "totalMb": 0.0}


def get_dev_pruners() -> list[dict]:
    """Inspect Docker, Homebrew, and Xcode Simulators for safe cleanup actions."""
    pruners = []

    # 1. Docker
    if shutil.which("docker"):
        try:
            proc = subprocess.run(
                ["docker", "system", "df", "--format", "{{json .}}"],
                capture_output=True, text=True, timeout=3, check=False
            )
            if proc.returncode == 0 and proc.stdout.strip():
                rows = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
                detail = ", ".join(f"{r.get('Type')}: {r.get('Reclaimable', '0B')}" for r in rows)
                pruners.append({
                    "id": "docker_builder",
                    "name": "Docker Build Cache",
                    "status": detail or "Siap di-prune",
                    "available": True,
                    "actionLabel": "Prune Cache",
                })
            else:
                pruners.append({
                    "id": "docker_builder",
                    "name": "Docker Build Cache",
                    "status": "Docker Desktop tidak aktif",
                    "available": False,
                    "actionLabel": "Prune Cache",
                })
        except Exception:
            pruners.append({
                "id": "docker_builder",
                "name": "Docker Build Cache",
                "status": "Tidak dapat terhubung ke Docker",
                "available": False,
                "actionLabel": "Prune Cache",
            })

    # 2. Homebrew
    if shutil.which("brew"):
        try:
            proc = subprocess.run(
                ["brew", "cleanup", "-n"],
                capture_output=True, text=True, timeout=8, check=False,
                env={**os.environ, "HOMEBREW_NO_AUTO_UPDATE": "1"},
            )
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            pruners.append({
                "id": "brew",
                "name": "Homebrew Cache",
                "status": f"{len(lines)} item lama siap dibersihkan" if lines else "Sudah bersih",
                "available": len(lines) > 0,
                "actionLabel": "Brew Cleanup",
            })
        except Exception:
            pruners.append({
                "id": "brew",
                "name": "Homebrew Cache",
                "status": "Siap dibersihkan (brew cleanup)",
                "available": True,
                "actionLabel": "Brew Cleanup",
            })

    # 3. Xcode Simulators
    if shutil.which("xcrun"):
        try:
            proc = subprocess.run(
                ["xcrun", "simctl", "list", "devices", "unavailable"],
                capture_output=True, text=True, timeout=3, check=False
            )
            unavail = [ln for ln in proc.stdout.splitlines() if "(" in ln and ")" in ln and not ln.strip().startswith("--")]
            pruners.append({
                "id": "simctl",
                "name": "Xcode Simulators (Unavailable)",
                "status": f"{len(unavail)} simulator usang" if unavail else "Tidak ada simulator usang",
                "available": len(unavail) > 0,
                "actionLabel": "Hapus Usang",
            })
        except Exception:
            pass

    return pruners


def move_to_trash_path(raw_path: str):
    target = Path(raw_path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Tidak ditemukan: {raw_path}")
    if sys.platform == "darwin":
        escaped = str(target).replace("\\", "\\\\").replace('"', '\\"')
        proc = subprocess.run(
            ["osascript", "-e", f'tell application "Finder" to delete POSIX file "{escaped}"'],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "Gagal memindahkan ke Trash")
    else:
        trash_dir = Path.home() / ".Trash"
        trash_dir.mkdir(exist_ok=True)
        dest = trash_dir / target.name
        if dest.exists():
            dest = trash_dir / f"{target.stem}_{int(time.time())}{target.suffix}"
        target.rename(dest)
    return str(target)


def partial_and_full_hash(path_str: str, size: int):
    """Return (first64k + last64k md5) and full sha256 helper."""
    h = hashlib.md5()
    chunk = 65536
    with open(path_str, "rb") as f:
        h.update(f.read(chunk))
        if size > chunk * 2:
            f.seek(max(0, size - chunk))
            h.update(f.read(chunk))
    return h.hexdigest()


def full_sha256(path_str: str) -> str:
    h = hashlib.sha256()
    with open(path_str, "rb") as f:
        while True:
            buf = f.read(262144)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def find_exact_duplicates(candidates: list[dict]) -> list[dict]:
    """Group candidate same-size files by fast partial hash then full SHA-256."""
    by_size: dict[int, list[str]] = {}
    for item in candidates:
        p = item.get("path")
        sz = int(item.get("size", 0))
        if p and sz > 0:
            by_size.setdefault(sz, []).append(p)

    groups = []
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_partial: dict[str, list[str]] = {}
        for p in paths:
            try:
                ph = partial_and_full_hash(p, sz)
                by_partial.setdefault(ph, []).append(p)
            except OSError:
                continue

        for ph, p_list in by_partial.items():
            if len(p_list) < 2:
                continue
            by_full: dict[str, list[str]] = {}
            for p in p_list:
                try:
                    fh = full_sha256(p)
                    by_full.setdefault(fh, []).append(p)
                except OSError:
                    continue
            for fh, dup_paths in by_full.items():
                if len(dup_paths) >= 2:
                    groups.append({
                        "hash": fh[:12],
                        "size": sz,
                        "wasted": sz * (len(dup_paths) - 1),
                        "paths": dup_paths,
                    })

    groups.sort(key=lambda g: g["wasted"], reverse=True)
    return groups[:200]


def save_prev_snapshot(cache_file: Path, prev_file: Path):
    """Save lightweight folder-level summary of old cache before rescanning."""
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        folders: dict[str, int] = {}
        total_size = 0
        for rel_path, sz, _ in data.get("files", []):
            total_size += sz
            top = rel_path.split("/", 1)[0] if "/" in rel_path else "(root files)"
            folders[top] = folders.get(top, 0) + sz
        prev_summary = {
            "cachedAt": data.get("cachedAt", 0),
            "totalSize": total_size,
            "fileCount": len(data.get("files", [])),
            "folders": folders,
        }
        prev_file.write_text(
            json.dumps(prev_summary, separators=(",", ":"), ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass


def find_empty_folders(target_path: str) -> list[str]:
    """Find genuinely empty directories under target_path, skipping system/git/node_modules."""
    root = Path(target_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Direktori tidak ditemukan: {target_path}")

    skip_names = {".git", "node_modules", ".venv", "__pycache__", ".Trash"}
    empty = []
    root_str = str(root)
    is_fs_root = root_str == "/"
    stack = [root_str]

    while stack:
        cur = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except (PermissionError, OSError):
            continue
        if len(entries) == 0 and cur != root_str:
            empty.append(cur)
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in skip_names:
                        continue
                    if is_fs_root and entry.path in SKIP_ROOT_DIRS:
                        continue
                    if entry.path == "/System/Volumes":
                        continue
                    stack.append(entry.path)
            except (PermissionError, OSError):
                pass
    empty.sort()
    return empty[:500]


async def _ios_connect():
    if not HAS_IOS:
        raise RuntimeError("pymobiledevice3 belum terpasang. Jalankan lewat .venv/bin/python3.")
    devices = await ios_list_devices()
    usb_devs = [d for d in devices if getattr(d, "connection_type", "") == "USB"] or devices
    if not usb_devs:
        return None
    return await ios_create_lockdown(serial=usb_devs[0].serial)


def ios_get_status() -> dict:
    if not HAS_IOS:
        return {"available": False, "connected": False, "error": "pymobiledevice3 tidak ditemukan di Python aktif"}

    async def _run():
        lockdown = await _ios_connect()
        if lockdown is None:
            return {"available": True, "connected": False}
        info = lockdown.all_values or {}
        disk = await lockdown.get_value(domain="com.apple.disk_usage") or {}
        batt = await lockdown.get_value(domain="com.apple.mobile.battery") or {}
        total_cap = int(disk.get("TotalDiskCapacity") or disk.get("TotalDataCapacity") or 0)
        avail = int(disk.get("TotalDataAvailable") or 0)
        used = max(0, total_cap - avail) if total_cap else 0
        return {
            "available": True,
            "connected": True,
            "device": {
                "name": info.get("DeviceName", "iPhone"),
                "model": info.get("ProductType", "iPhone"),
                "iosVersion": info.get("ProductVersion", "-"),
                "serial": info.get("SerialNumber", "-"),
                "totalBytes": total_cap,
                "usedBytes": used,
                "freeBytes": avail,
                "batteryPct": batt.get("BatteryCurrentCapacity"),
                "isCharging": batt.get("BatteryIsCharging", False),
            },
        }

    try:
        return asyncio.run(_run())
    except Exception as exc:
        msg = str(exc)
        needs_trust = "Pair" in msg or "Trust" in msg or "InvalidHostID" in msg
        return {
            "available": True,
            "connected": False,
            "needsTrust": needs_trust,
            "error": msg,
        }


def ios_scan_dcim() -> dict:
    t0 = time.perf_counter()

    async def _run():
        lockdown = await _ios_connect()
        if lockdown is None:
            raise RuntimeError("Tidak ada iPhone terhubung via USB")
        device_name = (lockdown.all_values or {}).get("DeviceName", "iPhone")
        files = []
        dir_count = 0
        async with IosAfcService(lockdown=lockdown) as afc:
            stack = ["/DCIM"]
            while stack:
                cur = stack.pop()
                try:
                    names = await afc.listdir(cur)
                except Exception:
                    continue
                for name in names:
                    if name in (".", ".."):
                        continue
                    full = f"{cur}/{name}"
                    try:
                        st = await afc.stat(full)
                        if st.get("st_ifmt") == "S_IFDIR":
                            dir_count += 1
                            stack.append(full)
                        elif st.get("st_ifmt") == "S_IFREG":
                            sz = int(st.get("st_size", 0))
                            mt = st.get("st_mtime", 0)
                            if hasattr(mt, "timestamp"):
                                mtime_ms = int(mt.timestamp() * 1000)
                            else:
                                mt_int = int(mt or 0)
                                mtime_ms = mt_int // 1_000_000 if mt_int > 10**14 else mt_int * 1000
                            files.append([full, sz, mtime_ms])
                    except Exception:
                        continue
        return {
            "deviceName": device_name,
            "dirCount": dir_count,
            "elapsed": round(max(time.perf_counter() - t0, 0.01), 2),
            "files": files,
        }

    return asyncio.run(_run())


_IOS_CACHE_LOCK = threading.Lock()


def ios_cache_file(afc_path: str) -> tuple[Path, str]:
    ext = Path(afc_path).suffix.lower()
    h = hashlib.md5(afc_path.encode("utf-8")).hexdigest()
    is_heic = ext in (".heic", ".heif") and shutil.which("sips")
    cached = ICON_CACHE_DIR / f"ios_media_{h}{'.jpg' if is_heic else ext}"
    ctype = "image/jpeg" if is_heic else ("video/mp4" if ext == ".mov" else (mimetypes.guess_type(afc_path)[0] or "application/octet-stream"))

    with _IOS_CACHE_LOCK:
        # Keep temp iOS preview cache clean (remove older files if > 150 MB total)
        try:
            cached_files = sorted(ICON_CACHE_DIR.glob("ios_media_*"), key=lambda p: p.stat().st_mtime)
            total_c = sum(p.stat().st_size for p in cached_files)
            while total_c > 150 * 1000 * 1000 and cached_files:
                old = cached_files.pop(0)
                total_c -= old.stat().st_size
                old.unlink(missing_ok=True)
        except OSError:
            pass
        if cached.exists() and cached.stat().st_size > 0:
            return cached, ctype

        async def _run():
            lockdown = await _ios_connect()
            if lockdown is None:
                raise RuntimeError("iPhone tidak terhubung")
            async with IosAfcService(lockdown=lockdown) as afc:
                return await afc.get_file_contents(afc_path)

        raw = asyncio.run(_run())
        if is_heic:
            tmp_in = ICON_CACHE_DIR / f"ios_raw_{h}{ext}"
            tmp_in.write_bytes(raw)
            subprocess.run(["sips", "-s", "format", "jpeg", str(tmp_in), "--out", str(cached)], capture_output=True, check=False)
            tmp_in.unlink(missing_ok=True)
            if not cached.exists():
                cached.write_bytes(raw)
        else:
            cached.write_bytes(raw)

    return cached, ctype


def ios_export_files(paths: list[str], dest_dir: str) -> dict:
    dest = Path(dest_dir).expanduser()
    dest.mkdir(parents=True, exist_ok=True)

    async def _run():
        lockdown = await _ios_connect()
        if lockdown is None:
            raise RuntimeError("iPhone tidak terhubung")
        exported = []
        async with IosAfcService(lockdown=lockdown) as afc:
            for p in paths:
                data = await afc.get_file_contents(p)
                target = dest / Path(p).name
                if target.exists():
                    target = dest / f"{target.stem}_{int(time.time())}{target.suffix}"
                target.write_bytes(data)
                exported.append(str(target))
        return exported

    exported = asyncio.run(_run())
    return {"destDir": str(dest), "count": len(exported)}


def ios_delete_files(paths: list[str]) -> dict:
    async def _run():
        lockdown = await _ios_connect()
        if lockdown is None:
            raise RuntimeError("iPhone tidak terhubung")
        deleted = []
        errors = []
        async with IosAfcService(lockdown=lockdown) as afc:
            for p in paths:
                try:
                    await afc.rm(p)
                    deleted.append(p)
                except Exception as exc:
                    errors.append(f"{Path(p).name}: {exc}")
        return {"deleted": deleted, "errors": errors}

    return asyncio.run(_run())


# ==============================================================================
# Dynamic Audit, Orphan Finder, Zip Verifier & Folder Organizer
# ==============================================================================

ORG_EXT_CAT = {
    "Dokumen": {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".txt", ".md", ".rtf", ".pages", ".key"},
    "Gambar": {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".svg", ".raw", ".dng", ".psd", ".ai", ".tiff", ".ico", ".cdr"},
    "Video": {".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".mts"},
    "Audio": {".mp3", ".wav", ".m4a", ".flac", ".aac", ".ogg"},
    "Arsip": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".cpgz"},
    "Code & Data": {".py", ".js", ".ts", ".html", ".css", ".json", ".sql", ".xml", ".yml", ".yaml", ".sh", ".ipynb", ".pkt", ".java", ".c", ".cpp", ".php"},
}

ORG_SUB_RULES = {
    "Dokumen": {
        "PDF": {".pdf"},
        "Excel & CSV": {".xlsx", ".xls", ".csv"},
        "Word": {".docx", ".doc"},
        "Presentasi": {".pptx", ".ppt"},
        "Teks & Catatan": {".txt", ".md", ".rtf"},
    },
    "Gambar": {
        "PNG": {".png"},
        "Foto (JPG & HEIC)": {".jpg", ".jpeg", ".heic"},
        "Vector & Desain": {".svg", ".cdr", ".psd", ".ai"},
        "WebP & GIF": {".webp", ".gif"},
    },
    "Code & Data": {
        "Web": {".html", ".php", ".css", ".json", ".js", ".ts", ".xml"},
        "Database": {".sql"},
        "Notebook": {".ipynb"},
        "Cisco (PKT)": {".pkt"},
    },
}


def _explain_cache(name: str, path_str: str) -> tuple[str, str]:
    nl = name.lower()
    if "google" in nl:
        return "Cache browser Google Chrome (gambar, script, updater). Login, bookmark, password, dan ekstensi tetap aman di Application Support.", "Aman"
    if "microsoft edge" in nl or "edgemac" in nl:
        return "Cache browser Microsoft Edge. Data akun, bookmark, dan ekstensi tidak ikut terhapus.", "Aman"
    if "npm" in nl:
        return "Cache paket Node.js / npm. Paket akan otomatis diunduh ulang saat dibutuhkan (bisa juga lewat npm cache clean --force).", "Aman"
    if "composer" in nl:
        return "Cache paket PHP Composer. Akan terunduh ulang otomatis saat menjalankan composer install/update.", "Aman"
    if "pip" in nl:
        return "Cache instalasi paket Python (pip). Aman dibersihkan kapan saja.", "Aman"
    if "playwright" in nl:
        return "Binary browser sementara untuk testing otomatis Playwright. Aman dihapus jika tidak sedang menjalankan test Playwright.", "Cek Dulu"
    if "spotify" in nl:
        return "Cache lagu & sampul album Spotify. Playlist dan akun tidak hilang, hanya perlu stream ulang.", "Aman"
    if "antigravity" in nl:
        return "Cache / installer update Antigravity. Tidak menghapus riwayat percakapan atau project kamu.", "Aman"
    if "electron" in nl:
        return "Cache runtime Electron untuk download versi Electron saat development. Aman dihapus.", "Aman"
    if "netbeans" in nl:
        return "Cache indeks proyek Apache NetBeans. Akan dibuat ulang otomatis saat NetBeans dibuka.", "Aman"
    if nl == "~/.cache":
        return "Cache umum berbagai tool CLI (uv, HuggingFace, dll.). Aman dihapus jika model/paket tidak sedang dipakai.", "Cek Dulu"
    if "geoservices" in nl:
        return "Cache peta bawaan Apple Maps / GeoServices. Akan diunduh ulang otomatis oleh macOS.", "Aman"
    if "python" in nl:
        return "Cache bytecode / wheel Python. Aman dihapus.", "Aman"
    return f"Folder cache sementara di {path_str}. Biasanya aman dihapus karena bisa dibuat ulang otomatis oleh aplikasinya.", "Cek Dulu"


def _explain_orphan(name: str, category: str) -> str:
    cat_label = {
        "Containers": "Container data/sandbox aplikasi",
        "Group Containers": "Data bersama antar ekstensi/aplikasi",
        "Application Support": "Data & konfigurasi aplikasi",
        "Caches": "Cache sementara aplikasi",
        "WebKit": "Cache webview internal aplikasi",
        "HTTPStorages": "Cache HTTP/cookies internal aplikasi",
    }.get(category, "Data aplikasi")
    return f"{cat_label} untuk '{name}', tapi aplikasi induknya tidak ditemukan di /Applications maupun ~/Applications. Cek isinya di Finder sebelum menghapus jika mungkin berisi file project lama."


def _explain_server(comm: str, kind: str, addr: str) -> str:
    cl = comm.lower()
    if kind == "dev":
        return f"Server development/lokal ({comm}) aktif di {addr}. Aman dihentikan jika kamu sudah tidak sedang menjalankan project tersebut."
    if "controlce" in cl:
        return "Layanan bawaan macOS Control Center (AirPlay Receiver). Normal, tidak perlu dimatikan."
    if "rapportd" in cl:
        return "Layanan bawaan macOS untuk Handoff, AirDrop, dan Continuity. Normal, biarkan aktif."
    if "figma" in cl:
        return "Helper lokal aplikasi Figma (Figma Agent) untuk akses font lokal. Normal."
    if "antigravi" in cl or "language_" in cl:
        return "Proses lokal internal aplikasi Antigravity yang sedang kamu pakai. Jangan dimatikan."
    return f"Proses sistem/aplikasi ({comm}) yang sedang membuka port lokal {addr}."


def _fast_du_bytes(path: Path) -> int:
    try:
        res = subprocess.run(["du", "-sk", str(path)], capture_output=True, text=True, timeout=8, check=False)
        if res.returncode == 0 and res.stdout.strip():
            return int(res.stdout.strip().split()[0]) * 1024
    except Exception:
        pass
    return 0


def audit_mac_health() -> dict:
    home = Path.home()
    t0 = time.perf_counter()

    data_vol = Path("/System/Volumes/Data") if Path("/System/Volumes/Data").exists() else Path("/")
    du = shutil.disk_usage(data_vol)
    disk = {"total": du.total, "used": du.used, "free": du.free, "volume": str(data_vol)}

    snapshots = []
    has_msu_snapshot = False
    if sys.platform == "darwin":
        out = run_cmd(["tmutil", "listlocalsnapshots", "/"])
        for line in out.splitlines():
            ln = line.strip()
            if ln and not ln.startswith("Snapshots"):
                snapshots.append(ln)
                if "MSUPrepareUpdate" in ln or "com.apple.os.update" in ln:
                    has_msu_snapshot = True

    assets_v2 = []
    assets_root = Path("/System/Library/AssetsV2")
    if sys.platform == "darwin" and assets_root.exists():
        try:
            res = subprocess.run(["du", "-d", "1", "-k", str(assets_root)], capture_output=True, text=True, timeout=10, check=False)
            for line in res.stdout.splitlines():
                parts = line.split("\t", 1)
                if len(parts) == 2 and parts[1].strip() != str(assets_root):
                    sz = int(parts[0]) * 1024
                    if sz >= 100 * 1024 * 1024:
                        assets_v2.append({"name": Path(parts[1].strip()).name, "size": sz, "path": parts[1].strip()})
            assets_v2.sort(key=lambda x: x["size"], reverse=True)
        except Exception:
            pass

    icloud_root = home / "Library/Mobile Documents/com~apple~CloudDocs"
    icloud_sync = []
    for folder in ("Desktop", "Documents"):
        lp = icloud_root / folder
        target = home / folder
        is_synced = lp.is_symlink() and str(lp.resolve()) == str(target.resolve()) if lp.exists() else False
        sz = _fast_du_bytes(target) if target.exists() else 0
        icloud_sync.append({"name": folder, "path": str(target), "synced": is_synced, "size": sz})

    servers = []
    if sys.platform == "darwin" and shutil.which("lsof"):
        try:
            proc = subprocess.run(
                ["lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            seen = set()
            dev_cmds = {"node", "python", "python3", "uvicorn", "gunicorn", "php", "ruby", "java", "go", "httpd", "nginx", "mysqld", "postgres", "redis-ser"}
            for line in proc.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 9:
                    continue
                comm, pid_s, name = parts[0], parts[1], parts[8]
                key = (pid_s, name)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    pid = int(pid_s)
                except ValueError:
                    continue
                args = ""
                try:
                    ap = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=2, check=False)
                    args = ap.stdout.strip()
                except Exception:
                    pass
                cl = comm.lower()
                is_dev = cl in dev_cmds or any(k in args.lower() for k in ("server.py", "server.mjs", "vite", "next ", "uvicorn", "manage.py", "artisan serve"))
                servers.append({
                    "comm": comm,
                    "pid": pid,
                    "addr": name,
                    "args": args[:180],
                    "kind": "dev" if is_dev else "system",
                    "killable": pid > 300 and is_dev,
                    "reason": _explain_server(comm, "dev" if is_dev else "system", name),
                })
            servers.sort(key=lambda x: (0 if x["kind"] == "dev" else 1, x["comm"].lower(), x["pid"]))
        except Exception:
            pass

    low_power = False
    if sys.platform == "darwin":
        pm_out = run_cmd(["pmset", "-g"])
        for line in pm_out.splitlines():
            if "lowpowermode" in line:
                low_power = line.strip().endswith("1")
                break

    load_avg = list(os.getloadavg()) if hasattr(os, "getloadavg") else [0.0, 0.0, 0.0]
    top_cpu = []
    try:
        ps_out = run_cmd(["ps", "-Aceo", "pid,pcpu,pmem,comm", "-r"])
        for line in ps_out.splitlines()[1:9]:
            parts = line.split(None, 3)
            if len(parts) == 4:
                top_cpu.append({
                    "pid": int(parts[0]),
                    "cpu": float(parts[1]),
                    "mem": float(parts[2]),
                    "comm": parts[3],
                })
    except Exception:
        pass

    chrome_hw_accel = None
    chrome_ls = home / "Library/Application Support/Google/Chrome/Local State"
    if chrome_ls.exists():
        try:
            cdata = json.loads(chrome_ls.read_text(encoding="utf-8"))
            ham = cdata.get("hardware_acceleration_mode")
            if isinstance(ham, dict) and "enabled" in ham:
                chrome_hw_accel = bool(ham["enabled"])
            else:
                chrome_hw_accel = True
        except Exception:
            pass

    return {
        "checkedAt": int(time.time() * 1000),
        "elapsed": round(time.perf_counter() - t0, 2),
        "disk": disk,
        "snapshots": snapshots,
        "hasUpdateSnapshot": has_msu_snapshot,
        "assetsV2": assets_v2,
        "icloudSync": icloud_sync,
        "servers": servers,
        "lowPowerMode": low_power,
        "loadAvg": [round(x, 2) for x in load_avg],
        "topCpu": top_cpu,
        "chromeHwAccel": chrome_hw_accel,
    }


def audit_orphans_and_caches() -> dict:
    """Dynamically scan ~/Library for orphaned app data and large safe caches."""
    t0 = time.perf_counter()
    home = Path.home()
    lib = home / "Library"

    installed_bids = set()
    installed_names = set()
    for root in (Path("/Applications"), home / "Applications", Path("/System/Applications"), Path("/System/Library/CoreServices")):
        if not root.exists():
            continue
        for dirpath, dirnames, _ in os.walk(root):
            for d in list(dirnames):
                if d.endswith(".app"):
                    p = Path(dirpath) / d
                    dirnames.remove(d)
                    installed_names.add(d[:-4].lower())
                    for plp in (p / "Contents/Info.plist", p / "Wrapper/Info.plist"):
                        if plp.exists():
                            try:
                                with open(plp, "rb") as f:
                                    pl = plistlib.load(f)
                                if pl.get("CFBundleIdentifier"):
                                    installed_bids.add(pl["CFBundleIdentifier"].lower())
                                for k in ("CFBundleDisplayName", "CFBundleName"):
                                    if pl.get(k):
                                        installed_names.add(str(pl[k]).lower())
                            except Exception:
                                pass

    system_or_shared = {
        "clouddocs", "mobilesync", "addressbook", "dock", "icdd", "syncservices",
        "knowledge", "crashreporter", "callhistorydb", "callhistorytransactions",
        "corefollowup", "animoji", "assistant", "differentialprivacy",
        "fileprovider", "homed", "networkserviceproxy", "privatecloudcompute",
        "applessdstatistics", "caches", "preferences", "logs", "diagnosticreports",
        "pip", "composer", "ms-playwright", "ms-playwright-go", "electron",
        "yarn", "pnpm", "node-gyp", "typescript", "go-build", "homebrew",
        "pypoetry", "ruff", "uv", "huggingface", "pre-commit", "prisma",
        "com.apple.python", "netbeans", "jetbrains", "google", "microsoft",
        "microsoft edge", "adobe", "nvidia", "oracle", "ubf8t346g9.office",
        "ubf8t346g9.com.microsoft.teams", "com.microsoft.autoupdate.fba",
        "antigravity-updater", "group.com.xiaomi.mihome", "vscode-cpptools",
        "docker desktop", "www.baseus.com.baseusapp", "com.figma.agent",
        "aw-watcher-window-macos", "geoservices", "conversationcache",
        "familycircled", "askpermissiond", "com.microsoft.edgeupdater",
        "coresimulator", "xcode",
    }

    def resolve_uuid_owner(container_path: Path) -> str:
        mp = container_path / ".com.apple.containermanagerd.metadata.plist"
        if mp.exists():
            try:
                with open(mp, "rb") as f:
                    pl = plistlib.load(f)
                return str(pl.get("MCMMetadataIdentifier", "")).lower()
            except Exception:
                pass
        return ""

    def is_matched(folder_name: str, folder_path: Path, cat: str) -> bool:
        fn = folder_name.lower()
        if cat == "Containers" and len(folder_name) == 36 and folder_name.count("-") == 4:
            owner = resolve_uuid_owner(folder_path)
            if owner:
                fn = owner
        if fn.startswith(("com.apple.", "group.com.apple.")):
            return True
        if fn in system_or_shared or fn in installed_bids or fn in installed_names:
            return True
        if fn.startswith("maccatalyst.") and fn[len("maccatalyst."):] in installed_bids:
            return True
        for bid in installed_bids:
            if bid and (bid in fn or fn in bid):
                return True
        for nm in installed_names:
            if len(nm) >= 4 and (nm == fn or nm.replace(" ", "") == fn.replace(" ", "") or nm.replace(" ", "-") == fn):
                return True
        return False

    orphans = []
    for cat in ("Containers", "Group Containers", "Application Support", "Caches", "WebKit", "HTTPStorages"):
        base = lib / cat
        if not base.exists():
            continue
        try:
            for e in os.scandir(base):
                if not e.is_dir(follow_symlinks=False):
                    continue
                p = Path(e.path)
                if not is_matched(e.name, p, cat):
                    sz, fc = dir_disk_size(p)
                    if sz >= 500_000:
                        try:
                            mtime = int(e.stat(follow_symlinks=False).st_mtime * 1000)
                        except OSError:
                            mtime = 0
                        orphans.append({
                            "name": e.name,
                            "category": cat,
                            "path": str(p),
                            "size": sz,
                            "fileCount": fc,
                            "mtime": mtime,
                            "description": _explain_orphan(e.name, cat),
                            "safety": "Cek Dulu",
                        })
        except (PermissionError, OSError):
            pass
    orphans.sort(key=lambda x: x["size"], reverse=True)

    caches = []
    caches_dir = lib / "Caches"
    if caches_dir.exists():
        try:
            for e in os.scandir(caches_dir):
                if not e.is_dir(follow_symlinks=False):
                    continue
                sz, fc = dir_disk_size(Path(e.path))
                if sz >= 20 * 1024 * 1024:
                    desc, safety = _explain_cache(e.name, e.path)
                    caches.append({"name": e.name, "path": e.path, "size": sz, "fileCount": fc, "description": desc, "safety": safety})
        except (PermissionError, OSError):
            pass
    for extra_name, ep in (("~/.npm Cache", home / ".npm"), ("~/.cache", home / ".cache")):
        if ep.exists():
            sz, fc = dir_disk_size(ep)
            if sz >= 20 * 1024 * 1024:
                desc, safety = _explain_cache(extra_name, str(ep))
                caches.append({"name": extra_name, "path": str(ep), "size": sz, "fileCount": fc, "description": desc, "safety": safety})
    caches.sort(key=lambda x: x["size"], reverse=True)

    return {
        "checkedAt": int(time.time() * 1000),
        "elapsed": round(time.perf_counter() - t0, 2),
        "orphans": orphans,
        "orphanTotal": sum(x["size"] for x in orphans),
        "caches": caches,
        "cacheTotal": sum(x["size"] for x in caches),
    }


def audit_zip_vs_folders(target_path: str) -> dict:
    import zipfile
    root = Path(target_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Direktori tidak ditemukan: {target_path}")

    dirs = {e.name: Path(e.path) for e in os.scandir(root) if not e.name.startswith(".") and e.is_dir(follow_symlinks=False)}
    dir_file_cache: dict[str, set[str]] = {}

    def get_dir_names(md: str) -> set[str]:
        if md not in dir_file_cache:
            s = set()
            for _, _, fns in os.walk(dirs[md]):
                for fn in fns:
                    if not fn.startswith("."):
                        s.add(fn)
            dir_file_cache[md] = s
        return dir_file_cache[md]

    verified = []
    mismatch = []
    for e in os.scandir(root):
        if e.name.startswith(".") or not e.is_file(follow_symlinks=False):
            continue
        if not e.name.lower().endswith(".zip"):
            continue
        stem = re.sub(r"\.zip$", "", e.name, flags=re.I)
        stem_short = re.split(r"-20\d{6}T", stem)[0]
        md = stem if stem in dirs else (stem_short if stem_short in dirs else None)
        if not md:
            continue
        fp = Path(e.path)
        sz = entry_disk_size(e.stat(follow_symlinks=False))
        try:
            with zipfile.ZipFile(fp, "r") as zf:
                z_names = {
                    os.path.basename(i.filename)
                    for i in zf.infolist()
                    if not i.is_dir() and "__MACOSX" not in i.filename and os.path.basename(i.filename) and not os.path.basename(i.filename).startswith(".")
                }
            missing = sorted(z_names - get_dir_names(md))
            item = {
                "name": e.name,
                "path": str(fp),
                "folder": md,
                "size": sz,
                "zipFiles": len(z_names),
                "missingCount": len(missing),
                "missingSample": missing[:5],
            }
            if not missing:
                verified.append(item)
            else:
                mismatch.append(item)
        except Exception as exc:
            mismatch.append({
                "name": e.name,
                "path": str(fp),
                "folder": md,
                "size": sz,
                "zipFiles": 0,
                "missingCount": -1,
                "missingSample": [str(exc)],
            })

    verified.sort(key=lambda x: x["size"], reverse=True)
    mismatch.sort(key=lambda x: x["size"], reverse=True)
    return {
        "root": str(root),
        "verified": verified,
        "verifiedTotal": sum(x["size"] for x in verified),
        "mismatch": mismatch,
        "mismatchTotal": sum(x["size"] for x in mismatch),
    }


def _org_category(ext: str) -> str:
    el = ext.lower()
    for cat, exts in ORG_EXT_CAT.items():
        if el in exts:
            return cat
    return "Lainnya"


def _org_subcategory(cat: str, ext: str) -> str | None:
    rules = ORG_SUB_RULES.get(cat)
    if not rules:
        return None
    el = ext.lower()
    for sub, exts in rules.items():
        if el in exts:
            return sub
    return "Lainnya"


def organize_folder_preview(target_path: str, split_subfolders: bool = True) -> dict:
    root = Path(target_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Direktori tidak ditemukan: {target_path}")

    protected_roots = {Path("/"), Path.home().resolve(), Path("/Applications")}
    if root in protected_roots:
        raise ValueError("Demi keamanan, folder sistem/Home tidak bisa dirapikan otomatis. Pilih folder seperti ~/Downloads.")

    reserved = set(ORG_EXT_CAT.keys()) | {"Lainnya", "Folder Lama"}
    plan: dict[str, dict] = {}
    empty_dirs = []
    file_count = 0
    dir_count = 0

    for e in os.scandir(root):
        if e.name.startswith("."):
            continue
        p = Path(e.path)
        if e.is_file(follow_symlinks=False):
            cat = _org_category(p.suffix)
            sub = _org_subcategory(cat, p.suffix) if split_subfolders else None
            key = f"{cat}/{sub}" if sub else cat
            sz = entry_disk_size(e.stat(follow_symlinks=False))
            rec = plan.setdefault(key, {"target": key, "count": 0, "size": 0, "samples": []})
            rec["count"] += 1
            rec["size"] += sz
            if len(rec["samples"]) < 15:
                rec["samples"].append(e.name)
            file_count += 1
        elif e.is_dir(follow_symlinks=False) and e.name not in reserved:
            has_real = any(not fn.startswith(".") for _, _, fns in os.walk(p) for fn in fns)
            if not has_real:
                empty_dirs.append(e.name)
            else:
                rec = plan.setdefault("Folder Lama", {"target": "Folder Lama", "count": 0, "size": 0, "samples": []})
                rec["count"] += 1
                if len(rec["samples"]) < 15:
                    rec["samples"].append(e.name + "/")
                dir_count += 1

    groups = sorted(plan.values(), key=lambda x: (x["target"], -x["count"]))
    home = Path.home().resolve()
    icloud_synced = root in {home / "Desktop", home / "Documents"} or str(root).startswith(str(home / "Desktop") + "/") or str(root).startswith(str(home / "Documents") + "/")
    return {
        "root": str(root),
        "splitSubfolders": split_subfolders,
        "icloudSynced": icloud_synced,
        "totalFiles": file_count,
        "totalDirs": dir_count,
        "emptyDirs": empty_dirs,
        "groups": groups,
    }


def organize_folder_apply(
    target_path: str,
    split_subfolders: bool = True,
    selected_targets: list[str] | None = None,
    remove_empty_dirs: bool = True,
) -> dict:
    root = Path(target_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Direktori tidak ditemukan: {target_path}")

    protected_roots = {Path("/"), Path.home().resolve(), Path("/Applications")}
    if root in protected_roots:
        raise ValueError("Demi keamanan, folder sistem/Home tidak bisa dirapikan otomatis.")

    reserved = set(ORG_EXT_CAT.keys()) | {"Lainnya", "Folder Lama"}
    allowed = set(selected_targets) if selected_targets is not None else None

    def safe_move(src: Path, dst_dir: Path):
        dst_dir.mkdir(parents=True, exist_ok=True)
        target = dst_dir / src.name
        if target.exists():
            stem, suf = src.stem, src.suffix
            i = 1
            while (dst_dir / f"{stem} ({i}){suf}").exists():
                i += 1
            target = dst_dir / f"{stem} ({i}){suf}"
        shutil.move(str(src), str(target))

    entries = [e for e in os.scandir(root) if not e.name.startswith(".")]
    moved_files = 0
    moved_dirs = 0
    removed_empty = 0

    for e in entries:
        p = Path(e.path)
        if e.is_dir(follow_symlinks=False) and e.name not in reserved:
            has_real = any(not fn.startswith(".") for _, _, fns in os.walk(p) for fn in fns)
            if not has_real:
                if remove_empty_dirs:
                    shutil.rmtree(p)
                    removed_empty += 1
            elif allowed is None or "Folder Lama" in allowed:
                safe_move(p, root / "Folder Lama")
                moved_dirs += 1

    for e in entries:
        p = Path(e.path)
        if e.is_file(follow_symlinks=False) and p.exists():
            cat = _org_category(p.suffix)
            sub = _org_subcategory(cat, p.suffix) if split_subfolders else None
            key = f"{cat}/{sub}" if sub else cat
            if allowed is not None and key not in allowed:
                continue
            dest = root / cat / sub if sub else root / cat
            safe_move(p, dest)
            moved_files += 1

    return {
        "ok": True,
        "root": str(root),
        "movedFiles": moved_files,
        "movedDirs": moved_dirs,
        "removedEmpty": removed_empty,
    }


class DiskLensHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT_DIR), **kwargs)

    def send_json(self, status: int, payload: dict):
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file_ranged(self, target: Path, ctype: str):
        file_size = target.stat().st_size
        range_header = self.headers.get("Range")
        if range_header and range_header.startswith("bytes="):
            byte_range = range_header.replace("bytes=", "").split("-")
            start = int(byte_range[0]) if byte_range[0] else 0
            end = int(byte_range[1]) if len(byte_range) > 1 and byte_range[1] else file_size - 1
            end = min(end, file_size - 1)
            if start > end or start >= file_size:
                self.send_error(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                return
            length = end - start + 1
            self.send_response(HTTPStatus.PARTIAL_CONTENT)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.end_headers()
            with open(target, "rb") as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    buf = f.read(min(65536, remaining))
                    if not buf:
                        break
                    self.wfile.write(buf)
                    remaining -= len(buf)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(file_size))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        with open(target, "rb") as f:
            while True:
                buf = f.read(65536)
                if not buf:
                    break
                self.wfile.write(buf)

    def send_cached_json(self, cache_file: Path, cache_status: str):
        size = cache_file.stat().st_size
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-DiskLens-Cache", cache_status)
        self.end_headers()
        with open(cache_file, "rb") as f:
            while True:
                buf = f.read(262144)
                if not buf:
                    break
                self.wfile.write(buf)

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/info":
            home = Path.home()
            candidates = [
                ("Home", home),
                ("Applications", Path("/Applications")),
                ("Downloads", home / "Downloads"),
                ("Desktop", home / "Desktop"),
                ("Documents", home / "Documents"),
                ("Movies", home / "Movies"),
                ("Trash", home / ".Trash"),
            ]
            quick_paths = [
                {"label": label, "path": str(p)}
                for label, p in candidates
                if p.exists() and p.is_dir()
            ]
            self.send_json(
                HTTPStatus.OK,
                {
                    "server": True,
                    "platform": sys.platform,
                    "home": str(home),
                    "cwd": str(Path.cwd()),
                    "quickPaths": quick_paths,
                },
            )
            return

        if parsed.path == "/api/apps":
            try:
                self.send_json(HTTPStatus.OK, scan_applications())
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/dev":
            try:
                res = scan_dev_caches()
                res["pruners"] = get_dev_pruners()
                self.send_json(HTTPStatus.OK, res)
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/app-icon":
            qs = parse_qs(parsed.query)
            app_path = qs.get("path", [""])[0]
            png_bytes = get_app_icon_png(app_path)
            if not png_bytes:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(png_bytes)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(png_bytes)
            return

        if parsed.path == "/api/ios/status":
            self.send_json(HTTPStatus.OK, ios_get_status())
            return

        if parsed.path == "/api/ios/scan":
            try:
                self.send_json(HTTPStatus.OK, ios_scan_dcim())
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/ios/file":
            qs = parse_qs(parsed.query)
            afc_path = qs.get("path", [""])[0]
            if not afc_path:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Path wajib diisi"})
                return
            try:
                cached, ctype = ios_cache_file(afc_path)
                self.send_file_ranged(cached, ctype)
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/system":
            try:
                self.send_json(HTTPStatus.OK, get_system_info())
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/audit/mac":
            try:
                self.send_json(HTTPStatus.OK, audit_mac_health())
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/audit/orphans":
            try:
                self.send_json(HTTPStatus.OK, audit_orphans_and_caches())
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/audit/archives":
            qs = parse_qs(parsed.query)
            target = qs.get("path", [str(Path.home() / "Downloads")])[0]
            try:
                self.send_json(HTTPStatus.OK, audit_zip_vs_folders(target))
            except FileNotFoundError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/file":
            qs = parse_qs(parsed.query)
            raw_path = qs.get("path", [""])[0]
            mode = qs.get("mode", ["raw"])[0]
            if not raw_path:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Path wajib diisi"})
                return
            try:
                target = Path(raw_path).expanduser().resolve()
                if not target.exists() or not target.is_file():
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "File tidak ditemukan"})
                    return

                if mode == "text":
                    max_bytes = 131072
                    with open(target, "rb") as f:
                        chunk = f.read(max_bytes + 1)
                    truncated = len(chunk) > max_bytes
                    if truncated:
                        chunk = chunk[:max_bytes]
                    text = chunk.decode("utf-8", errors="replace")
                    self.send_json(
                        HTTPStatus.OK,
                        {"text": text, "truncated": truncated, "size": target.stat().st_size},
                    )
                    return

                ctype, _ = mimetypes.guess_type(str(target))
                if not ctype:
                    ctype = "application/octet-stream"
                file_size = target.stat().st_size

                range_header = self.headers.get("Range")
                if range_header and range_header.startswith("bytes="):
                    byte_range = range_header.replace("bytes=", "").split("-")
                    start = int(byte_range[0]) if byte_range[0] else 0
                    end = int(byte_range[1]) if len(byte_range) > 1 and byte_range[1] else file_size - 1
                    end = min(end, file_size - 1)
                    if start > end or start >= file_size:
                        self.send_error(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                        return
                    length = end - start + 1
                    self.send_response(HTTPStatus.PARTIAL_CONTENT)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                    self.send_header("Content-Length", str(length))
                    self.send_header("Accept-Ranges", "bytes")
                    self.end_headers()
                    with open(target, "rb") as f:
                        f.seek(start)
                        remaining = length
                        while remaining > 0:
                            buf = f.read(min(65536, remaining))
                            if not buf:
                                break
                            self.wfile.write(buf)
                            remaining -= len(buf)
                    return

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(file_size))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                with open(target, "rb") as f:
                    while True:
                        buf = f.read(65536)
                        if not buf:
                            break
                        self.wfile.write(buf)
            except PermissionError:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Izin ditolak untuk membaca file ini"})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/empty-folders":
            qs = parse_qs(parsed.query)
            target = qs.get("path", [str(Path.home())])[0]
            try:
                folders = find_empty_folders(target)
                self.send_json(HTTPStatus.OK, {"folders": folders, "root": target})
            except FileNotFoundError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/snapshot-diff":
            qs = parse_qs(parsed.query)
            target = qs.get("path", [str(Path.home())])[0]
            try:
                resolved = Path(target).expanduser().resolve()
                cache_key = hashlib.md5(str(resolved).encode("utf-8")).hexdigest()
                prev_file = CACHE_DIR / f"{cache_key}.prev.json"
                if not prev_file.exists():
                    self.send_json(HTTPStatus.OK, {"hasPrev": False})
                    return
                prev_data = json.loads(prev_file.read_text(encoding="utf-8"))
                prev_data["hasPrev"] = True
                self.send_json(HTTPStatus.OK, prev_data)
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/scan":
            qs = parse_qs(parsed.query)
            target = qs.get("path", [str(Path.home())])[0]
            refresh = qs.get("refresh", ["0"])[0] == "1"
            try:
                resolved = Path(target).expanduser().resolve()
                if not resolved.exists() or not resolved.is_dir():
                    raise FileNotFoundError(f"Direktori tidak ditemukan: {target}")

                cache_key = hashlib.md5(str(resolved).encode("utf-8")).hexdigest()
                cache_file = CACHE_DIR / f"{cache_key}.json"
                prev_file = CACHE_DIR / f"{cache_key}.prev.json"

                if not refresh and cache_file.exists():
                    self.send_cached_json(cache_file, "hit")
                    return

                if refresh and cache_file.exists():
                    save_prev_snapshot(cache_file, prev_file)

                tmp_file = CACHE_DIR / f"{cache_key}.{os.getpid()}.{threading.get_ident()}.tmp"
                try:
                    if NATIVE_SCANNER.exists() and os.access(NATIVE_SCANNER, os.X_OK):
                        proc = subprocess.run(
                            [str(NATIVE_SCANNER), str(resolved), str(tmp_file)],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        if proc.returncode != 0 or not tmp_file.exists():
                            raise RuntimeError(proc.stderr.strip() or "Native scanner gagal")
                        tmp_file.replace(cache_file)
                        self.send_cached_json(cache_file, "miss")
                        return

                    # Fallback to Python scanner
                    result = scan_directory(str(resolved))
                    result["cachedAt"] = int(time.time() * 1000)
                    result["native"] = False
                    tmp_file.write_text(
                        json.dumps(result, separators=(",", ":"), ensure_ascii=False),
                        encoding="utf-8",
                    )
                    tmp_file.replace(cache_file)
                    self.send_cached_json(cache_file, "miss")
                finally:
                    if tmp_file.exists():
                        try:
                            tmp_file.unlink()
                        except OSError:
                            pass
            except FileNotFoundError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b"{}"

        if parsed.path == "/api/reveal":
            try:
                data = json.loads(raw.decode("utf-8"))
                target = Path(data.get("path", "")).expanduser().resolve()
                if not target.exists():
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "File tidak ditemukan"})
                    return
                if sys.platform == "darwin":
                    subprocess.run(["open", "-R", str(target)], check=False)
                elif sys.platform.startswith("linux"):
                    subprocess.run(["xdg-open", str(target.parent)], check=False)
                elif sys.platform == "win32":
                    subprocess.run(["explorer", "/select,", str(target)], check=False)
                self.send_json(HTTPStatus.OK, {"ok": True})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/trash":
            try:
                data = json.loads(raw.decode("utf-8"))
                paths = data.get("paths") or ([data["path"]] if data.get("path") else [])
                if not paths:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Path wajib diisi"})
                    return
                moved = []
                for p in paths:
                    moved.append(move_to_trash_path(p))
                self.send_json(HTTPStatus.OK, {"ok": True, "moved": moved})
            except FileNotFoundError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/kill-process":
            try:
                data = json.loads(raw.decode("utf-8"))
                pid = int(data.get("pid", 0))
                if pid <= 300:
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "Proses sistem dilindungi"})
                    return
                os.kill(pid, signal.SIGTERM)
                self.send_json(HTTPStatus.OK, {"ok": True, "pid": pid})
            except ProcessLookupError:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Proses sudah berhenti"})
            except PermissionError:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Izin ditolak macOS"})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/duplicates":
            try:
                data = json.loads(raw.decode("utf-8"))
                candidates = data.get("candidates", [])
                groups = find_exact_duplicates(candidates)
                self.send_json(HTTPStatus.OK, {"groups": groups})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/dev-prune":
            try:
                data = json.loads(raw.decode("utf-8"))
                action = data.get("action", "")
                cmds = {
                    "docker_builder": ["docker", "builder", "prune", "-f"],
                    "brew": ["brew", "cleanup"],
                    "simctl": ["xcrun", "simctl", "delete", "unavailable"],
                }
                if action not in cmds:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Aksi prune tidak valid"})
                    return
                proc = subprocess.run(cmds[action], capture_output=True, text=True, timeout=60, check=False)
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Prune gagal")
                self.send_json(HTTPStatus.OK, {"ok": True, "output": (proc.stdout or proc.stderr).strip()})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/ios/export":
            try:
                data = json.loads(raw.decode("utf-8"))
                paths = data.get("paths", [])
                dest = data.get("destDir", "~/Downloads/iPhone-Backup")
                if not paths:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Pilih file terlebih dahulu"})
                    return
                res = ios_export_files(paths, dest)
                self.send_json(HTTPStatus.OK, res)
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/ios/delete":
            try:
                data = json.loads(raw.decode("utf-8"))
                paths = data.get("paths", [])
                if not paths:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Pilih file terlebih dahulu"})
                    return
                res = ios_delete_files(paths)
                self.send_json(HTTPStatus.OK, res)
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/audit/organize-preview":
            try:
                data = json.loads(raw.decode("utf-8"))
                target = data.get("path", str(Path.home() / "Downloads"))
                split = bool(data.get("splitSubfolders", True))
                self.send_json(HTTPStatus.OK, organize_folder_preview(target, split))
            except (FileNotFoundError, ValueError) as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/audit/organize-apply":
            try:
                data = json.loads(raw.decode("utf-8"))
                target = data.get("path", str(Path.home() / "Downloads"))
                split = bool(data.get("splitSubfolders", True))
                selected = data.get("selectedTargets")
                rm_empty = bool(data.get("removeEmptyDirs", True))
                self.send_json(HTTPStatus.OK, organize_folder_apply(target, split, selected, rm_empty))
            except (FileNotFoundError, ValueError) as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if parsed.path == "/api/shutdown":
            self.send_json(HTTPStatus.OK, {"ok": True, "message": "Server dihentikan"})
            def _stop():
                time.sleep(0.15)
                os._exit(0)
            threading.Thread(target=_stop, daemon=True).start()
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint tidak ditemukan"})

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), DiskLensHandler)
    print(f"DiskLens server berjalan di http://127.0.0.1:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
        server.server_close()
