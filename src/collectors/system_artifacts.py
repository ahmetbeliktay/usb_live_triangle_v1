"""
Çapraz platform ek salt-okunur sistem artifaktı toplayıcıları:
1. USB cihaz bağlantı geçmişi (yalnızca okuma)
2. Başlangıçta otomatik çalışan programlar ve zamanlanmış görevler
3. Kurulu yazılımlar ve tarayıcı eklentileri
4. Son açılan dosyalar ve DNS önbelleği
5. Yerel kullanıcı hesapları ve yönetici grup üyelikleri

Not: Sistem üzerinde hiçbir değişiklik veya silme işlemi yapmaz.
"""

import csv
import io
import json
import os
import plistlib
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from collectors.browsers import (
    _chromium_base_dirs,
    _firefox_base_dirs,
    _get_target_user_homes,
)
from utils.audit import AuditLogger
from utils.system import get_os_type, run_subprocess
from utils.timeconv import format_datetime, webkit_to_datetime

try:
    import winreg
except ImportError:
    winreg = None  # Windows dışı sistemlerde kullanılmaz


def _filetime_100ns_to_str(ticks: int) -> str:
    """Windows FILETIME (1601'den itibaren 100 nanosaniye) değerini yerel tarih metnine çevirir."""
    if not ticks or ticks <= 0:
        return ""
    dt = webkit_to_datetime(ticks // 10)
    return format_datetime(dt)


def _timestamp_to_str(ts: float) -> str:
    """Unix saniye zaman damgasını yerel okunabilir formata çevirir."""
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return format_datetime(dt)
    except (OSError, OverflowError, ValueError):
        return ""


# ============================================================================
# 1. USB CİHAZ BAĞLANTI GEÇMİŞİ (SALT-OKUNUR)
# ============================================================================

def collect_usb_history(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Sisteme daha önce bağlanmış USB depolama/cihaz geçmişini salt-okunur olarak toplar."""
    os_type = get_os_type()
    records: List[Dict[str, Any]] = []

    if os_type == "windows" and winreg is not None:
        reg_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ) as usbstor_key:
                class_count, _, _ = winreg.QueryInfoKey(usbstor_key)
                for i in range(class_count):
                    try:
                        device_class = winreg.EnumKey(usbstor_key, i)
                    except OSError:
                        continue
                    with winreg.OpenKey(usbstor_key, device_class, 0, winreg.KEY_READ) as class_key:
                        inst_count, _, _ = winreg.QueryInfoKey(class_key)
                        for j in range(inst_count):
                            try:
                                serial = winreg.EnumKey(class_key, j)
                                with winreg.OpenKey(class_key, serial, 0, winreg.KEY_READ) as inst_key:
                                    _, _, last_write = winreg.QueryInfoKey(inst_key)
                                    friendly = _read_reg_str(inst_key, "FriendlyName")
                                    mfg = _read_reg_str(inst_key, "Mfg")
                                    desc = _read_reg_str(inst_key, "DeviceDesc")
                                    if ";" in desc:
                                        desc = desc.split(";")[-1]
                                    records.append(
                                        {
                                            "last_seen": _filetime_100ns_to_str(last_write),
                                            "device_name": friendly or desc or device_class,
                                            "vendor_or_class": mfg or device_class,
                                            "serial_number": serial.rstrip("&0"),
                                            "source": "HKLM\\USBSTOR",
                                        }
                                    )
                            except OSError:
                                continue
        except FileNotFoundError:
            audit.info("Windows USBSTOR kayıt defteri anahtarı bulunamadı (henüz USB depolama takılmamış olabilir).")
        except PermissionError:
            audit.warning("USBSTOR kayıt defteri anahtarına erişim reddedildi.")
        except Exception as exc:
            audit.warning(f"USB geçmişi okunurken hata oluştu: {exc}")

    elif os_type == "linux":
        # Bağlı USB cihazları (sysfs)
        usb_root = Path("/sys/bus/usb/devices")
        if usb_root.exists():
            for dev_dir in sorted(usb_root.iterdir()):
                prod_file = dev_dir / "product"
                if not prod_file.is_file():
                    continue
                try:
                    product = prod_file.read_text(encoding="utf-8", errors="replace").strip()
                    mfg_file = dev_dir / "manufacturer"
                    ser_file = dev_dir / "serial"
                    mfg = mfg_file.read_text(encoding="utf-8", errors="replace").strip() if mfg_file.is_file() else ""
                    serial = ser_file.read_text(encoding="utf-8", errors="replace").strip() if ser_file.is_file() else ""
                    records.append(
                        {
                            "last_seen": _timestamp_to_str(dev_dir.stat().st_mtime),
                            "device_name": product,
                            "vendor_or_class": mfg or dev_dir.name,
                            "serial_number": serial or "-",
                            "source": "/sys/bus/usb/devices",
                        }
                    )
                except Exception:
                    continue

        # Geçmiş USB çekirdek/journalctl kayıtları
        rc, stdout, _ = run_subprocess(
            ["journalctl", "-k", "-g", "usb|USB", "-n", "100", "--no-pager", "--reverse"],
            timeout=20,
        )
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                if any(k in line.lower() for k in ("product:", "manufacturer:", "new high-speed", "new super-speed", "serialnumber:")):
                    records.append(
                        {
                            "last_seen": line[:15],
                            "device_name": line[16:180].strip(),
                            "vendor_or_class": "Kernel USB Log",
                            "serial_number": "-",
                            "source": "journalctl -k",
                        }
                    )

    elif os_type == "macos":
        rc, stdout, _ = run_subprocess(["system_profiler", "SPUSBDataType", "-json"], timeout=30)
        if rc == 0 and stdout.strip():
            try:
                parsed = json.loads(stdout)
                _extract_macos_usb_nodes(parsed.get("SPUSBDataType", []), records)
            except json.JSONDecodeError:
                pass

    records.sort(key=lambda r: r.get("last_seen", ""), reverse=True)
    audit.info(f"USB cihaz geçmişi: {len(records)} kayıt okundu.")
    return records


def _extract_macos_usb_nodes(nodes: List[Dict[str, Any]], out: List[Dict[str, Any]]) -> None:
    """macOS system_profiler SPUSBDataType JSON ağacını özyinelemeli düzleştirir."""
    for node in nodes:
        if not isinstance(node, dict):
            continue
        name = node.get("_name")
        if name and not name.startswith("USB "):
            out.append(
                {
                    "last_seen": "Bağlı / Profil",
                    "device_name": str(name),
                    "vendor_or_class": str(node.get("manufacturer") or node.get("vendor_id") or ""),
                    "serial_number": str(node.get("serial_num") or "-"),
                    "source": "SPUSBDataType",
                }
            )
        children = node.get("_items")
        if isinstance(children, list):
            _extract_macos_usb_nodes(children, out)


def _read_reg_str(key: Any, value_name: str) -> str:
    """Windows kayıt defterinden güvenli metin değeri okur."""
    if winreg is None:
        return ""
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        return str(val).strip() if val is not None else ""
    except OSError:
        return ""


# ============================================================================
# 2. BAŞLANGIÇ PROGRAMLARI VE ZAMANLANMIŞ GÖREVLER
# ============================================================================

def collect_startup_items(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Başlangıçta otomatik çalışan programları ve zamanlanmış görevleri toplar."""
    os_type = get_os_type()
    items: List[Dict[str, Any]] = []

    if os_type == "windows":
        if winreg is not None:
            run_roots = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW6432\\Run"),
            ]
            for hive, subkey, label in run_roots:
                try:
                    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                        _, val_count, _ = winreg.QueryInfoKey(key)
                        for idx in range(val_count):
                            try:
                                name, data, _ = winreg.EnumValue(key, idx)
                                items.append(
                                    {
                                        "category": "Kayıt Defteri Başlangıç",
                                        "name": str(name),
                                        "command_or_path": str(data),
                                        "location": label,
                                        "status": "Etkin",
                                    }
                                )
                            except OSError:
                                continue
                except OSError:
                    continue

        # Startup klasörleri
        startup_dirs = [
            (Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", "Kullanıcı Startup"),
            (Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", "Genel Startup"),
        ]
        for sdir, label in startup_dirs:
            try:
                if not sdir.is_dir():
                    continue
                for entry in sorted(sdir.iterdir()):
                    if entry.name.lower() == "desktop.ini":
                        continue
                    items.append(
                        {
                            "category": "Başlangıç Klasörü",
                            "name": entry.name,
                            "command_or_path": str(entry),
                            "location": label,
                            "status": "Etkin",
                        }
                    )
            except OSError:
                continue

        # Zamanlanmış görevler (schtasks)
        rc, stdout, _ = run_subprocess(["schtasks", "/query", "/fo", "CSV", "/nh"], timeout=30)
        if rc == 0 and stdout.strip():
            reader = csv.reader(io.StringIO(stdout))
            seen_tasks = set()
            for row in reader:
                if len(row) < 3:
                    continue
                task_name = row[0].strip()
                if not task_name or task_name == "TaskName" or task_name in seen_tasks:
                    continue
                # Microsoft sistem görevlerinin gürültüsünü azaltmak için üst sınırı koru, kullanıcı/3. parti görevleri öne al
                seen_tasks.add(task_name)
                items.append(
                    {
                        "category": "Zamanlanmış Görev",
                        "name": task_name,
                        "command_or_path": f"Sonraki Çalışma: {row[1].strip()}",
                        "location": "Task Scheduler",
                        "status": row[2].strip(),
                    }
                )

    elif os_type == "linux":
        autostart_dirs = [
            (Path.home() / ".config" / "autostart", "Kullanıcı Autostart"),
            (Path("/etc/xdg/autostart"), "Sistem Autostart"),
        ]
        for adir, label in autostart_dirs:
            if adir.is_dir():
                for fpath in sorted(adir.glob("*.desktop")):
                    cmd_val = ""
                    try:
                        for line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
                            if line.startswith("Exec="):
                                cmd_val = line[5:].strip()
                                break
                    except Exception:
                        pass
                    items.append(
                        {
                            "category": "Autostart (.desktop)",
                            "name": fpath.name,
                            "command_or_path": cmd_val or str(fpath),
                            "location": label,
                            "status": "Etkin",
                        }
                    )

        rc, stdout, _ = run_subprocess(["crontab", "-l"], timeout=15)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    items.append(
                        {
                            "category": "Cron Görevi",
                            "name": "crontab",
                            "command_or_path": stripped,
                            "location": "Kullanıcı Crontab",
                            "status": "Etkin",
                        }
                    )

        rc2, stdout2, _ = run_subprocess(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend"],
            timeout=20,
        )
        if rc2 == 0 and stdout2.strip():
            for line in stdout2.splitlines():
                parts = line.split()
                if parts:
                    items.append(
                        {
                            "category": "Systemd Servisi",
                            "name": parts[0],
                            "command_or_path": parts[0],
                            "location": "systemd",
                            "status": parts[1] if len(parts) > 1 else "enabled",
                        }
                    )

    elif os_type == "macos":
        launch_dirs = [
            (Path.home() / "Library" / "LaunchAgents", "Kullanıcı LaunchAgents"),
            (Path("/Library/LaunchAgents"), "Sistem LaunchAgents"),
            (Path("/Library/LaunchDaemons"), "Sistem LaunchDaemons"),
        ]
        for ldir, label in launch_dirs:
            if ldir.is_dir():
                for plist_file in sorted(ldir.glob("*.plist")):
                    prog = ""
                    try:
                        with open(plist_file, "rb") as pf:
                            pdata = plistlib.load(pf)
                            pa = pdata.get("ProgramArguments")
                            prog = " ".join(str(x) for x in pa) if isinstance(pa, list) else str(pdata.get("Program", ""))
                    except Exception:
                        pass
                    items.append(
                        {
                            "category": "LaunchAgent/Daemon",
                            "name": plist_file.name,
                            "command_or_path": prog or str(plist_file),
                            "location": label,
                            "status": "Etkin",
                        }
                    )

    audit.info(f"Başlangıç ve zamanlanmış görevler: {len(items)} kayıt okundu.")
    return items


# ============================================================================
# 3. KURULU YAZILIMLAR VE TARAYICI EKLENTİLERİ
# ============================================================================

def collect_installed_software(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Bilgisayarda kurulu uygulamaların listesini toplar."""
    os_type = get_os_type()
    software: List[Dict[str, Any]] = []
    seen = set()

    if os_type == "windows" and winreg is not None:
        uninstall_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM (64-bit)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM (32-bit)"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
        ]
        for hive, reg_path, scope in uninstall_paths:
            try:
                with winreg.OpenKey(hive, reg_path, 0, winreg.KEY_READ) as root_key:
                    count, _, _ = winreg.QueryInfoKey(root_key)
                    for i in range(count):
                        try:
                            sub_name = winreg.EnumKey(root_key, i)
                            with winreg.OpenKey(root_key, sub_name, 0, winreg.KEY_READ) as app_key:
                                name = _read_reg_str(app_key, "DisplayName")
                                if not name:
                                    continue
                                version = _read_reg_str(app_key, "DisplayVersion")
                                publisher = _read_reg_str(app_key, "Publisher")
                                install_date = _read_reg_str(app_key, "InstallDate")
                                dedup_key = (name.lower(), version.lower())
                                if dedup_key in seen:
                                    continue
                                seen.add(dedup_key)
                                software.append(
                                    {
                                        "name": name,
                                        "version": version or "-",
                                        "publisher": publisher or "-",
                                        "install_date": _format_yyyymmdd(install_date),
                                        "source": scope,
                                    }
                                )
                        except OSError:
                            continue
            except OSError:
                continue

    elif os_type == "linux":
        rc, stdout, _ = run_subprocess(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"],
            timeout=30,
        )
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                parts = line.split("\t")
                if parts and parts[0]:
                    software.append(
                        {
                            "name": parts[0],
                            "version": parts[1] if len(parts) > 1 else "-",
                            "publisher": parts[2] if len(parts) > 2 else "-",
                            "install_date": "-",
                            "source": "dpkg",
                        }
                    )
        else:
            rc2, stdout2, _ = run_subprocess(
                ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
                timeout=30,
            )
            if rc2 == 0 and stdout2.strip():
                for line in stdout2.splitlines():
                    parts = line.split("\t")
                    if parts and parts[0]:
                        software.append(
                            {
                                "name": parts[0],
                                "version": parts[1] if len(parts) > 1 else "-",
                                "publisher": parts[2] if len(parts) > 2 else "-",
                                "install_date": "-",
                                "source": "rpm",
                            }
                        )

    elif os_type == "macos":
        for app_root in (Path("/Applications"), Path.home() / "Applications"):
            if not app_root.is_dir():
                continue
            for app_dir in sorted(app_root.glob("*.app")):
                version = "-"
                plist_path = app_dir / "Contents" / "Info.plist"
                if plist_path.is_file():
                    try:
                        with open(plist_path, "rb") as pf:
                            pdata = plistlib.load(pf)
                            version = str(pdata.get("CFBundleShortVersionString") or pdata.get("CFBundleVersion") or "-")
                    except Exception:
                        pass
                software.append(
                    {
                        "name": app_dir.stem,
                        "version": version,
                        "publisher": "-",
                        "install_date": _timestamp_to_str(app_dir.stat().st_mtime),
                        "source": str(app_root),
                    }
                )

    software.sort(key=lambda s: s.get("name", "").lower())
    audit.info(f"Kurulu yazılımlar: {len(software)} uygulama okundu.")
    return software


def _format_yyyymmdd(val: str) -> str:
    """YYYYMMDD biçimindeki tarihi YYYY-MM-DD biçimine çevirir."""
    cleaned = val.strip()
    if len(cleaned) == 8 and cleaned.isdigit():
        return f"{cleaned[:4]}-{cleaned[4:6]}-{cleaned[6:8]}"
    return cleaned or "-"


def _resolve_chromium_i18n_name(raw_name: str, ver_dir: Path) -> str:
    """Chromium manifest __MSG_key__ yerelleştirme anahtarını çözer."""
    if not raw_name.startswith("__MSG_") or not raw_name.endswith("__"):
        return raw_name
    msg_key = raw_name[6:-2]
    for lang in ("tr", "en", "en_US", "en_GB"):
        msg_file = ver_dir / "_locales" / lang / "messages.json"
        if msg_file.is_file():
            try:
                data = json.loads(msg_file.read_text(encoding="utf-8", errors="replace"))
                for k, v in data.items():
                    if k.lower() == msg_key.lower() and isinstance(v, dict) and v.get("message"):
                        return str(v["message"]).strip()
            except Exception:
                continue
    return raw_name


def collect_browser_extensions(audit: AuditLogger, all_users: bool = False) -> List[Dict[str, Any]]:
    """Kurulu tarayıcı profillerindeki eklentileri (ad, sürüm, kimlik) toplar."""
    os_type = get_os_type()
    user_homes = _get_target_user_homes(all_users=all_users)
    extensions: List[Dict[str, Any]] = []

    for user_name, home in user_homes:
        # 1. Chromium tabanlı eklentiler
        for browser_name, dirs in _chromium_base_dirs(home, os_type).items():
            for base_dir in dirs:
                try:
                    if not base_dir.is_dir():
                        continue
                    candidate_profiles = [base_dir]
                    candidate_profiles.extend(p for p in sorted(base_dir.iterdir()) if p.is_dir())
                except OSError:
                    continue

                seen_dirs = set()
                for prof_dir in candidate_profiles:
                    ext_root = prof_dir / "Extensions"
                    if not ext_root.is_dir() or ext_root in seen_dirs:
                        continue
                    seen_dirs.add(ext_root)
                    try:
                        for ext_id_dir in sorted(ext_root.iterdir()):
                            if not ext_id_dir.is_dir():
                                continue
                            ver_dirs = sorted(
                                (v for v in ext_id_dir.iterdir() if v.is_dir()),
                                key=lambda p: p.name,
                                reverse=True,
                            )
                            if not ver_dirs:
                                continue
                            latest_ver = ver_dirs[0]
                            manifest_path = latest_ver / "manifest.json"
                            if not manifest_path.is_file():
                                continue
                            try:
                                manifest = json.loads(
                                    manifest_path.read_text(encoding="utf-8", errors="replace")
                                )
                            except Exception:
                                continue
                            raw_name = str(manifest.get("name") or ext_id_dir.name)
                            resolved_name = _resolve_chromium_i18n_name(raw_name, latest_ver)
                            extensions.append(
                                {
                                    "user": user_name,
                                    "browser": browser_name,
                                    "profile": prof_dir.name,
                                    "name": resolved_name,
                                    "version": str(manifest.get("version") or latest_ver.name),
                                    "extension_id": ext_id_dir.name,
                                    "description": str(manifest.get("description") or "")[:200],
                                }
                            )
                    except PermissionError:
                        continue

        # 2. Firefox eklentileri (extensions.json)
        for ff_root in _firefox_base_dirs(home, os_type):
            try:
                if not ff_root.is_dir():
                    continue
                prof_dirs = sorted(ff_root.iterdir())
            except OSError:
                continue
            for prof_dir in prof_dirs:
                    ext_json = prof_dir / "extensions.json"
                    if not ext_json.is_file():
                        continue
                    try:
                        pdata = json.loads(ext_json.read_text(encoding="utf-8", errors="replace"))
                        for addon in pdata.get("addons", []):
                            if not isinstance(addon, dict):
                                continue
                            if addon.get("type") not in ("extension", None):
                                continue
                            loc = addon.get("defaultLocale") or {}
                            name = loc.get("name") or addon.get("id") or "Bilinmeyen Eklenti"
                            desc = loc.get("description") or ""
                            extensions.append(
                                {
                                    "user": user_name,
                                    "browser": "Firefox",
                                    "profile": prof_dir.name,
                                    "name": str(name),
                                    "version": str(addon.get("version") or "-"),
                                    "extension_id": str(addon.get("id") or ""),
                                    "description": str(desc)[:200],
                                }
                            )
                    except Exception:
                        continue

    audit.info(f"Tarayıcı eklentileri: {len(extensions)} eklenti okundu.")
    return extensions


# ============================================================================
# 4. SON AÇILAN DOSYALAR VE DNS ÖNBELLEĞİ
# ============================================================================

def collect_recent_files(audit: AuditLogger, all_users: bool = False) -> List[Dict[str, Any]]:
    """Kullanıcıların son açtığı dosyalar / kısayollar listesini toplar."""
    os_type = get_os_type()
    user_homes = _get_target_user_homes(all_users=all_users)
    recent: List[Dict[str, Any]] = []

    for user_name, home in user_homes:
        if os_type == "windows":
            recent_dir = home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
            try:
                if not recent_dir.is_dir():
                    continue
                for entry in recent_dir.iterdir():
                    if not entry.is_file() or entry.name.lower() == "desktop.ini":
                        continue
                    st = entry.stat()
                    display_name = entry.name[:-4] if entry.name.lower().endswith(".lnk") else entry.name
                    recent.append(
                        {
                            "modified": _timestamp_to_str(st.st_mtime),
                            "user": user_name,
                            "name": display_name,
                            "path": str(entry),
                            "source": "Windows Recent",
                        }
                    )
            except OSError:
                continue

        elif os_type == "linux":
            xbel = home / ".local" / "share" / "recently-used.xbel"
            if xbel.is_file():
                try:
                    tree = ET.parse(xbel)
                    for bm in tree.getroot().findall(".//bookmark"):
                        href = bm.attrib.get("href", "")
                        mod = bm.attrib.get("modified") or bm.attrib.get("visited") or ""
                        clean_path = href.replace("file://", "")
                        recent.append(
                            {
                                "modified": mod[:19].replace("T", " "),
                                "user": user_name,
                                "name": Path(clean_path).name if clean_path else href,
                                "path": clean_path,
                                "source": "recently-used.xbel",
                            }
                        )
                except Exception:
                    pass

        elif os_type == "macos":
            for folder_name in ("Desktop", "Downloads", "Documents"):
                target = home / folder_name
                if not target.is_dir():
                    continue
                try:
                    entries = sorted(
                        (e for e in target.iterdir() if not e.name.startswith(".")),
                        key=lambda p: p.stat().st_mtime,
                        reverse=True,
                    )[:50]
                    for entry in entries:
                        recent.append(
                            {
                                "modified": _timestamp_to_str(entry.stat().st_mtime),
                                "user": user_name,
                                "name": entry.name,
                                "path": str(entry),
                                "source": f"macOS {folder_name}",
                            }
                        )
                except PermissionError:
                    continue

    recent.sort(key=lambda r: r.get("modified", ""), reverse=True)
    audit.info(f"Son açılan dosyalar: {len(recent)} kayıt okundu.")
    return recent


def collect_dns_cache(audit: AuditLogger) -> List[Dict[str, Any]]:
    """İşletim sisteminin DNS çözümleme önbelleğini ve yerel hosts kayıtlarını toplar."""
    os_type = get_os_type()
    records: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, stderr = run_subprocess(["ipconfig", "/displaydns"], timeout=30)
        if rc == 0 and stdout.strip():
            current: Dict[str, str] = {}
            for raw_line in stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("----"):
                    continue
                if ":" in line:
                    key, val = line.split(":", 1)
                    k_low = key.strip().lower()
                    v_str = val.strip()
                    if any(t in k_low for t in ("record name", "kayıt adı")):
                        if current.get("record_name"):
                            records.append(current)
                        current = {
                            "record_name": v_str,
                            "record_type": "-",
                            "ttl": "-",
                            "data": "-",
                            "source": "DNS Cache",
                        }
                    elif any(t in k_low for t in ("record type", "kayıt türü")) and current:
                        current["record_type"] = v_str
                    elif ("time to live" in k_low or "yaşam süresi" in k_low) and current:
                        current["ttl"] = v_str
                    elif any(t in k_low for t in ("a (host)", "aaaa", "cname", "ptr", "veri", "data", "section")) and current:
                        if current["data"] == "-" and v_str:
                            current["data"] = v_str
            if current.get("record_name"):
                records.append(current)
        else:
            audit.warning(f"DNS önbelleği okunamadı (ipconfig /displaydns): {stderr.strip()}")

        hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
        _append_hosts_entries(hosts_path, records)
    else:
        _append_hosts_entries(Path("/etc/hosts"), records)

    audit.info(f"DNS önbelleği ve hosts kayıtları: {len(records)} kayıt okundu.")
    return records


def _append_hosts_entries(hosts_path: Path, records: List[Dict[str, Any]]) -> None:
    """Yerel hosts dosyasındaki tanımlı alan adı yönlendirmelerini listeye ekler."""
    if not hosts_path.is_file():
        return
    try:
        for line in hosts_path.read_text(encoding="utf-8", errors="replace").splitlines():
            cleaned = line.split("#", 1)[0].strip()
            if not cleaned:
                continue
            parts = cleaned.split()
            if len(parts) >= 2:
                records.append(
                    {
                        "record_name": " ".join(parts[1:]),
                        "record_type": "HOSTS",
                        "ttl": "-",
                        "data": parts[0],
                        "source": str(hosts_path),
                    }
                )
    except Exception:
        pass


# ============================================================================
# 5. YEREL KULLANICI HESAPLARI VE SON OTURUM BİLGİLERİ
# ============================================================================

def collect_user_accounts(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Sistemdeki yerel kullanıcı hesaplarını, yetki gruplarını ve son oturum zamanlarını toplar."""
    os_type = get_os_type()
    accounts: List[Dict[str, Any]] = []

    if os_type == "windows":
        admin_members = _get_windows_admin_members()
        rc, stdout, stderr = run_subprocess(["net", "user"], timeout=20)
        if rc != 0:
            audit.warning(f"Yerel kullanıcılar listelenemedi (net user): {stderr.strip()}")
            return accounts

        usernames = _parse_net_user_list(stdout)
        for uname in usernames:
            rc_u, out_u, _ = run_subprocess(["net", "user", uname], timeout=15)
            details = _parse_net_user_detail(out_u) if rc_u == 0 else {}
            accounts.append(
                {
                    "username": uname,
                    "full_name": details.get("full_name", "-"),
                    "active": details.get("active", "-"),
                    "last_logon": details.get("last_logon", "-"),
                    "groups": "Administrators" if uname.lower() in admin_members else details.get("groups", "-"),
                    "home_or_shell": "-",
                }
            )

    else:
        admin_users = _get_unix_admin_users()
        last_logins = _get_unix_last_logins()
        passwd_path = Path("/etc/passwd")
        if passwd_path.is_file():
            try:
                for line in passwd_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = line.split(":")
                    if len(parts) < 7:
                        continue
                    uname, _, uid_str, _, gecos, home_dir, shell = parts[:7]
                    try:
                        uid = int(uid_str)
                    except ValueError:
                        continue
                    # Sistem servis hesaplarını atla (root ve gerçek kullanıcılar kalsın)
                    if uid != 0 and uid < 1000 and shell.endswith(("nologin", "false")):
                        continue
                    accounts.append(
                        {
                            "username": uname,
                            "full_name": gecos.split(",")[0] or "-",
                            "active": "Kilitli" if shell.endswith(("nologin", "false")) else "Etkin",
                            "last_logon": last_logins.get(uname, "-"),
                            "groups": "sudo/admin" if uname in admin_users or uid == 0 else "Standart",
                            "home_or_shell": f"{home_dir} ({shell})",
                        }
                    )
            except Exception as exc:
                audit.warning(f"/etc/passwd okunamadı: {exc}")

    audit.info(f"Kullanıcı hesapları: {len(accounts)} hesap okundu.")
    return accounts


def _get_windows_admin_members() -> set:
    """Windows yerel Administrators grubu üyelerini küçük harf kümesi olarak döndürür."""
    members = set()
    for group_name in ("Administrators", "Yöneticiler"):
        rc, stdout, _ = run_subprocess(["net", "localgroup", group_name], timeout=15)
        if rc == 0 and stdout.strip():
            in_list = False
            for line in stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("----"):
                    in_list = True
                    continue
                if in_list:
                    if not stripped or "komut başarıyla" in stripped.lower() or "command completed" in stripped.lower():
                        break
                    members.add(stripped.lower())
            break
    return members


def _parse_net_user_list(stdout: str) -> List[str]:
    """'net user' komutunun çok sütunlu kullanıcı listesini ayrıştırır."""
    users: List[str] = []
    in_table = False
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("----"):
            in_table = True
            continue
        if in_table:
            if not stripped or "komut başarıyla" in stripped.lower() or "command completed" in stripped.lower():
                break
            users.extend(re.split(r"\s{2,}", stripped))
    return [u.strip() for u in users if u.strip()]


def _parse_net_user_detail(stdout: str) -> Dict[str, str]:
    """'net user <kullanıcı>' çıktısından temel hesap bilgilerini çıkarır."""
    info: Dict[str, str] = {}
    for line in stdout.splitlines():
        parts = re.split(r"\s{2,}", line.strip(), maxsplit=1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        val = parts[1].strip()
        if any(k in key for k in ("full name", "tam ad")):
            info["full_name"] = val or "-"
        elif any(k in key for k in ("account active", "hesap etkin")):
            info["active"] = val or "-"
        elif any(k in key for k in ("last logon", "son oturum")):
            info["last_logon"] = val or "-"
        elif any(k in key for k in ("local group", "yerel grup")):
            info["groups"] = val.replace("*", "").strip() or "-"
    return info


def _get_unix_admin_users() -> set:
    """Linux/macOS sistemlerde sudo/wheel/admin grubundaki kullanıcıları döndürür."""
    admins = set()
    group_file = Path("/etc/group")
    if group_file.is_file():
        try:
            for line in group_file.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split(":")
                if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin"):
                    for member in parts[3].split(","):
                        if member.strip():
                            admins.add(member.strip())
        except Exception:
            pass
    return admins


def _get_unix_last_logins() -> Dict[str, str]:
    """'last' komutundan kullanıcıların son oturum zamanlarını alır."""
    logins: Dict[str, str] = {}
    rc, stdout, _ = run_subprocess(["last", "-n", "30"], timeout=15)
    if rc == 0 and stdout.strip():
        for line in stdout.splitlines():
            parts = line.split()
            if len(parts) >= 6 and parts[0] not in ("reboot", "shutdown", "wtmp"):
                uname = parts[0]
                if uname not in logins:
                    logins[uname] = " ".join(parts[3:7])
    return logins


def _run_artifact_step(name: str, fn, audit: AuditLogger) -> List[Dict[str, Any]]:
    """Alt artifakt toplayıcısını izole çalıştırır; tek bir adımın hatası diğerlerini durdurmaz."""
    try:
        return fn()
    except Exception as exc:
        audit.warning(f"{name} toplanırken hata oluştu: {exc}")
        return []


def collect_system_artifacts(audit: AuditLogger, all_users: bool = False) -> Dict[str, Any]:
    """5 ek salt-okunur sistem artifaktı toplayıcısını tek seferde çalıştırır."""
    audit.info("Ek sistem artifaktları taraması başlatıldı (salt-okunur).")
    return {
        "usb_history": _run_artifact_step("USB geçmişi", lambda: collect_usb_history(audit), audit),
        "startup_items": _run_artifact_step("Başlangıç ve zamanlı görevler", lambda: collect_startup_items(audit), audit),
        "installed_software": _run_artifact_step("Kurulu yazılımlar", lambda: collect_installed_software(audit), audit),
        "browser_extensions": _run_artifact_step("Tarayıcı eklentileri", lambda: collect_browser_extensions(audit, all_users=all_users), audit),
        "recent_files": _run_artifact_step("Son açılan dosyalar", lambda: collect_recent_files(audit, all_users=all_users), audit),
        "dns_cache": _run_artifact_step("DNS önbelleği", lambda: collect_dns_cache(audit), audit),
        "user_accounts": _run_artifact_step("Kullanıcı hesapları", lambda: collect_user_accounts(audit), audit),
    }
