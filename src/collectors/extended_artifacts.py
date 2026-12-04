"""
Çapraz platform gelişmiş salt-okunur sistem artifaktı toplayıcıları:
1. Wi-Fi bağlantı geçmişi (yalnızca SSID / profil adları — parola kesinlikle alınmaz)
2. ARP tablosu ve ağ paylaşımları / eşlenen sürücüler
3. Diskler ve bölümler (kapasite, boş alan, dosya sistemi)
4. Sistem servisleri / daemonlar
5. Windows Prefetch çalıştırma izleri özeti
6. Terminal / kabuk komut geçmişi (hassas parametreler maskelenir)
7. Güvenlik Duvarı ve Antivirüs (Defender / UFW) durum özeti

Not: Sistem üzerinde hiçbir değişiklik yapmaz; parola veya gizli anahtar toplamaz.
"""

import os
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List

from collectors.browsers import _get_target_user_homes
from utils.audit import AuditLogger
from utils.system import get_os_type, run_subprocess
from utils.timeconv import format_datetime
from datetime import datetime, timezone

# Terminal komut geçmişinde yanlışlıkla yazılmış olabilecek hassas değerleri maskeleme
SENSITIVE_CMD_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|bearer)\s*([=:]|\s+)\s*(['\"]?)[^\s'\"]+\3"),
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"),
]


def _mask_sensitive_command(cmd: str) -> str:
    """Komut satırındaki olası parola, token veya gizli anahtar ifadelerini maskeler."""
    masked = cmd.strip()
    for pat in SENSITIVE_CMD_PATTERNS:
        masked = pat.sub(lambda m: f"{m.group(1)}=***MASKED***" if m.lastindex and m.lastindex >= 2 else "***MASKED***", masked)
    return masked[:500]


def _mtime_str(path: Path) -> str:
    """Dosya değiştirilme zamanını yerel okunabilir formata çevirir."""
    try:
        dt = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
        return format_datetime(dt)
    except OSError:
        return ""


# ============================================================================
# 1. WI-FI BAĞLANTI GEÇMİŞİ (YALNIZCA SSID — PAROLA KESİNLİKLE YOK)
# ============================================================================

def collect_wifi_profiles(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Kayıtlı Wi-Fi ağ adlarını (SSID) yalnızca profil listesi olarak toplar."""
    os_type = get_os_type()
    profiles: List[Dict[str, Any]] = []

    if os_type == "windows":
        # Güvenlik gereği hiçbir zaman key=clear kullanılmaz; yalnızca profil adları listelenir
        rc, stdout, _ = run_subprocess(["netsh", "wlan", "show", "profiles"], timeout=20)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                if ":" not in line:
                    continue
                left, right = line.split(":", 1)
                low = left.strip().lower()
                if any(k in low for k in ("all user profile", "tüm kullanıcı profili", "user profile", "kullanıcı profili")):
                    ssid = right.strip()
                    if ssid:
                        profiles.append(
                            {
                                "ssid": ssid,
                                "interface_or_type": "Wi-Fi (WLAN)",
                                "source": "netsh wlan show profiles",
                            }
                        )
    elif os_type == "linux":
        nm_dir = Path("/etc/NetworkManager/system-connections")
        try:
            if nm_dir.is_dir():
                for fpath in sorted(nm_dir.iterdir()):
                    if fpath.is_file():
                        profiles.append(
                            {
                                "ssid": fpath.stem,
                                "interface_or_type": "NetworkManager",
                                "source": str(nm_dir),
                            }
                        )
        except OSError:
            pass

        if not profiles:
            rc, stdout, _ = run_subprocess(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], timeout=15)
            if rc == 0 and stdout.strip():
                for line in stdout.splitlines():
                    parts = line.split(":", 1)
                    if len(parts) == 2 and "wireless" in parts[1].lower():
                        profiles.append(
                            {
                                "ssid": parts[0].strip(),
                                "interface_or_type": parts[1].strip(),
                                "source": "nmcli",
                            }
                        )
    elif os_type == "macos":
        rc, stdout, _ = run_subprocess(["networksetup", "-listpreferredwirelessnetworks", "en0"], timeout=15)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines()[1:]:
                ssid = line.strip()
                if ssid:
                    profiles.append(
                        {
                            "ssid": ssid,
                            "interface_or_type": "en0 (Wi-Fi)",
                            "source": "networksetup",
                        }
                    )

    audit.info(f"Wi-Fi profilleri (yalnızca SSID): {len(profiles)} kayıt okundu.")
    return profiles


# ============================================================================
# 2. ARP TABLOSU VE AĞ PAYLAŞIMLARI
# ============================================================================

def collect_arp_table(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Yerel ağdaki IP-MAC eşleşmelerini (ARP tablosunu) toplar."""
    os_type = get_os_type()
    entries: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, _ = run_subprocess(["arp", "-a"], timeout=20)
        if rc == 0 and stdout.strip():
            current_iface = "-"
            for raw in stdout.splitlines():
                line = raw.strip()
                if not line:
                    continue
                if ":" in line and "---" in line:
                    current_iface = line.split(":", 1)[1].split("---")[0].strip()
                    continue
                parts = line.split()
                if len(parts) >= 3 and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts[0]):
                    entries.append(
                        {
                            "interface": current_iface,
                            "ip_address": parts[0],
                            "mac_address": parts[1],
                            "type": parts[2],
                        }
                    )
    else:
        rc, stdout, _ = run_subprocess(["arp", "-an"], timeout=20)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                ip_m = re.search(r"\(([^)]+)\)", line)
                mac_m = re.search(r"\bat\s+([0-9a-fA-F:.-]+)", line)
                if ip_m:
                    entries.append(
                        {
                            "interface": "-",
                            "ip_address": ip_m.group(1),
                            "mac_address": mac_m.group(1) if mac_m else "-",
                            "type": "ARP",
                        }
                    )

    audit.info(f"ARP tablosu: {len(entries)} kayıt okundu.")
    return entries


def collect_network_shares(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Sistemde tanımlı ağ paylaşımlarını ve bağlı ağ sürücülerini toplar."""
    os_type = get_os_type()
    shares: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, _ = run_subprocess(["net", "share"], timeout=20)
        if rc == 0 and stdout.strip():
            in_table = False
            for line in stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("----"):
                    in_table = True
                    continue
                if in_table:
                    if not stripped or "komut başarıyla" in stripped.lower() or "command completed" in stripped.lower():
                        break
                    parts = re.split(r"\s{2,}", stripped)
                    if parts and parts[0]:
                        shares.append(
                            {
                                "name": parts[0],
                                "resource_or_path": parts[1] if len(parts) > 1 else "-",
                                "share_type": "Yerel Paylaşım (net share)",
                                "remark": parts[2] if len(parts) > 2 else "-",
                            }
                        )

        rc2, stdout2, _ = run_subprocess(["net", "use"], timeout=20)
        if rc2 == 0 and stdout2.strip():
            in_table = False
            for line in stdout2.splitlines():
                stripped = line.strip()
                if stripped.startswith("----"):
                    in_table = True
                    continue
                if in_table:
                    if not stripped or "komut başarıyla" in stripped.lower() or "command completed" in stripped.lower():
                        break
                    parts = re.split(r"\s{2,}", stripped)
                    if len(parts) >= 3:
                        shares.append(
                            {
                                "name": parts[1],
                                "resource_or_path": parts[2],
                                "share_type": f"Bağlı Ağ Sürücüsü ({parts[0]})",
                                "remark": parts[3] if len(parts) > 3 else "-",
                            }
                        )
    else:
        rc, stdout, _ = run_subprocess(["mount"], timeout=15)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                if any(fs in line.lower() for fs in ("cifs", "smb", "nfs", "sshfs")):
                    shares.append(
                        {
                            "name": line.split()[2] if len(line.split()) > 2 else "-",
                            "resource_or_path": line.split()[0],
                            "share_type": "Ağ Bağlantısı (mount)",
                            "remark": line[:200],
                        }
                    )

    audit.info(f"Ağ paylaşımları: {len(shares)} kayıt okundu.")
    return shares


# ============================================================================
# 3. DİSKLER VE BÖLÜMLER
# ============================================================================

def collect_disk_volumes(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Takılı disk bölümlerinin toplam ve boş kapasite bilgilerini toplar."""
    os_type = get_os_type()
    volumes: List[Dict[str, Any]] = []

    if os_type == "windows":
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = Path(f"{letter}:\\")
            try:
                if not drive.exists():
                    continue
                usage = shutil.disk_usage(drive)
                total_gb = round(usage.total / (1024 ** 3), 2)
                free_gb = round(usage.free / (1024 ** 3), 2)
                used_pct = round(((usage.total - usage.free) / usage.total) * 100, 1) if usage.total > 0 else 0.0
                volumes.append(
                    {
                        "mount_or_drive": f"{letter}:\\",
                        "filesystem": "-",
                        "total_gb": str(total_gb),
                        "free_gb": str(free_gb),
                        "used_percent": f"{used_pct}%",
                        "label": "-",
                    }
                )
            except OSError:
                continue
    else:
        rc, stdout, _ = run_subprocess(["df", "-kP"], timeout=15)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 6:
                    try:
                        total_kb = int(parts[1])
                        avail_kb = int(parts[3])
                    except ValueError:
                        continue
                    volumes.append(
                        {
                            "mount_or_drive": parts[5],
                            "filesystem": parts[0],
                            "total_gb": str(round(total_kb / (1024 ** 2), 2)),
                            "free_gb": str(round(avail_kb / (1024 ** 2), 2)),
                            "used_percent": parts[4],
                            "label": "-",
                        }
                    )

    audit.info(f"Disk ve bölümler: {len(volumes)} birim okundu.")
    return volumes


# ============================================================================
# 4. SİSTEM SERVİSLERİ
# ============================================================================

def collect_services(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Sistemdeki servisleri ve çalışma durumlarını toplar."""
    os_type = get_os_type()
    services: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, _ = run_subprocess(["sc", "query", "type=", "service", "state=", "all"], timeout=30)
        if rc == 0 and stdout.strip():
            cur_name = ""
            cur_disp = ""
            cur_state = ""
            for raw in stdout.splitlines():
                line = raw.strip()
                if line.startswith("SERVICE_NAME:"):
                    if cur_name:
                        services.append(
                            {
                                "name": cur_name,
                                "display_name": cur_disp or cur_name,
                                "state": cur_state or "-",
                                "source": "sc query",
                            }
                        )
                    cur_name = line.split(":", 1)[1].strip()
                    cur_disp = ""
                    cur_state = ""
                elif line.startswith("DISPLAY_NAME:"):
                    cur_disp = line.split(":", 1)[1].strip()
                elif line.startswith("STATE"):
                    m = re.search(r":\s*\d+\s+(\S+)", line)
                    cur_state = m.group(1) if m else line.split(":", 1)[-1].strip()
            if cur_name:
                services.append(
                    {
                        "name": cur_name,
                        "display_name": cur_disp or cur_name,
                        "state": cur_state or "-",
                        "source": "sc query",
                    }
                )
    elif os_type == "linux":
        rc, stdout, _ = run_subprocess(
            ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend"],
            timeout=25,
        )
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines():
                parts = line.split(None, 4)
                if len(parts) >= 4:
                    services.append(
                        {
                            "name": parts[0],
                            "display_name": parts[4] if len(parts) > 4 else parts[0],
                            "state": f"{parts[2]} ({parts[3]})",
                            "source": "systemctl",
                        }
                    )
    elif os_type == "macos":
        rc, stdout, _ = run_subprocess(["launchctl", "list"], timeout=20)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines()[1:]:
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    services.append(
                        {
                            "name": parts[2],
                            "display_name": parts[2],
                            "state": "RUNNING" if parts[0] != "-" else "LOADED",
                            "source": "launchctl",
                        }
                    )

    audit.info(f"Sistem servisleri: {len(services)} servis okundu.")
    return services


# ============================================================================
# 5. WINDOWS PREFETCH ÇALIŞTIRMA İZLERİ ÖZETİ
# ============================================================================

def collect_prefetch_summary(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Windows C:\\Windows\\Prefetch klasöründeki çalıştırma izlerini salt-okunur listeler."""
    if get_os_type() != "windows":
        return []

    pf_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
    records: List[Dict[str, Any]] = []
    try:
        if not pf_dir.is_dir():
            audit.info("Prefetch klasörü bulunamadı veya devre dışı.")
            return records
        for entry in pf_dir.glob("*.pf"):
            try:
                st = entry.stat()
                exe_name = entry.stem.rsplit("-", 1)[0] if "-" in entry.stem else entry.stem
                records.append(
                    {
                        "last_run_mtime": _mtime_str(entry),
                        "executable_name": exe_name,
                        "pf_file": entry.name,
                        "size_bytes": st.st_size,
                    }
                )
            except OSError:
                continue
    except OSError:
        audit.warning("Prefetch klasörüne erişim engellendi (Yönetici yetkisi gerekebilir).")
        return records

    records.sort(key=lambda r: r.get("last_run_mtime", ""), reverse=True)
    audit.info(f"Windows Prefetch özeti: {len(records)} kayıt okundu.")
    return records


# ============================================================================
# 6. TERMİNAL / KABUK KOMUT GEÇMİŞİ (MASKELEMELİ)
# ============================================================================

def collect_shell_history(audit: AuditLogger, all_users: bool = False, max_lines: int = 500) -> List[Dict[str, Any]]:
    """PowerShell, Bash ve Zsh komut geçmişlerini olası gizli değerleri maskeleyerek toplar."""
    os_type = get_os_type()
    user_homes = _get_target_user_homes(all_users=all_users)
    records: List[Dict[str, Any]] = []

    for user_name, home in user_homes:
        candidates = []
        if os_type == "windows":
            candidates.append(
                (
                    "PowerShell",
                    home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt",
                )
            )
        else:
            candidates.extend(
                [
                    ("Bash", home / ".bash_history"),
                    ("Zsh", home / ".zsh_history"),
                ]
            )

        for shell_name, hist_path in candidates:
            try:
                if not hist_path.is_file():
                    continue
                lines = hist_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue

            start_idx = max(1, len(lines) - max_lines + 1)
            for idx, raw_cmd in enumerate(lines[-max_lines:], start=start_idx):
                cmd_text = raw_cmd.strip()
                if not cmd_text:
                    continue
                # Zsh extended history (: 1700000000:0;komut) biçimini temizle
                if shell_name == "Zsh" and cmd_text.startswith(":") and ";" in cmd_text:
                    cmd_text = cmd_text.split(";", 1)[1].strip()
                records.append(
                    {
                        "user": user_name,
                        "shell": shell_name,
                        "line_number": idx,
                        "command": _mask_sensitive_command(cmd_text),
                    }
                )

    audit.info(f"Terminal komut geçmişi: {len(records)} satır okundu.")
    return records


# ============================================================================
# 7. GÜVENLİK DUVARI VE ANTİVİRÜS DURUMU
# ============================================================================

def collect_security_status(audit: AuditLogger) -> List[Dict[str, Any]]:
    """İşletim sisteminin güvenlik duvarı ve antivirüs durum özetini toplar."""
    os_type = get_os_type()
    statuses: List[Dict[str, Any]] = []

    if os_type == "windows":
        # Windows Güvenlik Duvarı profilleri
        rc, stdout, _ = run_subprocess(["netsh", "advfirewall", "show", "allprofiles"], timeout=20)
        if rc == 0 and stdout.strip():
            cur_profile = ""
            for line in stdout.splitlines():
                stripped = line.strip()
                if "profile settings" in stripped.lower() or "profil ayarları" in stripped.lower():
                    cur_profile = stripped
                elif stripped.lower().startswith(("state", "durum")):
                    state_val = stripped.split()[-1]
                    statuses.append(
                        {
                            "component": cur_profile or "Güvenlik Duvarı",
                            "status": state_val,
                            "details": stripped,
                            "source": "netsh advfirewall",
                        }
                    )

        # Windows Defender durumu
        rc2, stdout2, _ = run_subprocess(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled | ConvertTo-Json -Compress",
            ],
            timeout=20,
        )
        if rc2 == 0 and stdout2.strip().startswith("{"):
            statuses.append(
                {
                    "component": "Windows Defender",
                    "status": "Bilgi Alındı",
                    "details": stdout2.strip(),
                    "source": "Get-MpComputerStatus",
                }
            )
    elif os_type == "linux":
        rc, stdout, _ = run_subprocess(["ufw", "status"], timeout=10)
        if rc == 0 and stdout.strip():
            statuses.append(
                {
                    "component": "UFW Güvenlik Duvarı",
                    "status": stdout.splitlines()[0].strip(),
                    "details": " | ".join(stdout.splitlines()[:5]),
                    "source": "ufw status",
                }
            )
    elif os_type == "macos":
        rc, stdout, _ = run_subprocess(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=10)
        if rc == 0 and stdout.strip():
            statuses.append(
                {
                    "component": "macOS Uygulama Güvenlik Duvarı",
                    "status": stdout.strip(),
                    "details": stdout.strip(),
                    "source": "socketfilterfw",
                }
            )

    audit.info(f"Güvenlik durumu: {len(statuses)} bileşen okundu.")
    return statuses


def _run_ext_step(name: str, fn, audit: AuditLogger) -> List[Dict[str, Any]]:
    """Alt toplayıcıyı izole çalıştırır; tek bir adımın hatası diğerlerini durdurmaz."""
    try:
        return fn()
    except Exception as exc:
        audit.warning(f"{name} toplanırken hata oluştu: {exc}")
        return []


def collect_extended_artifacts(audit: AuditLogger, all_users: bool = False) -> Dict[str, Any]:
    """Ekstra ağ, disk, servis, prefetch, kabuk geçmişi ve güvenlik durumu verilerini toplar."""
    audit.info("Gelişmiş sistem artifaktları taraması başlatıldı (salt-okunur).")
    return {
        "wifi_profiles": _run_ext_step("Wi-Fi profilleri", lambda: collect_wifi_profiles(audit), audit),
        "arp_table": _run_ext_step("ARP tablosu", lambda: collect_arp_table(audit), audit),
        "network_shares": _run_ext_step("Ağ paylaşımları", lambda: collect_network_shares(audit), audit),
        "disk_volumes": _run_ext_step("Disk ve bölümler", lambda: collect_disk_volumes(audit), audit),
        "system_services": _run_ext_step("Sistem servisleri", lambda: collect_services(audit), audit),
        "prefetch_files": _run_ext_step("Windows Prefetch", lambda: collect_prefetch_summary(audit), audit),
        "shell_history": _run_ext_step("Terminal komut geçmişi", lambda: collect_shell_history(audit, all_users=all_users), audit),
        "security_status": _run_ext_step("Güvenlik durumu", lambda: collect_security_status(audit), audit),
    }
