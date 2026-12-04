"""Çapraz platform işletim sistemi olay günlükleri (System Logs) toplayıcısı."""

import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils.audit import AuditLogger
from utils.system import get_os_type, run_subprocess
from utils.timeconv import format_datetime

# Windows Olay Günlüğü önem düzeyleri
WIN_LEVEL_MAP = {
    "0": "Bilgi",
    "1": "Kritik",
    "2": "Hata",
    "3": "Uyarı",
    "4": "Bilgi",
    "5": "Ayrıntılı",
}

# Syslog / journald öncelik düzeyleri
SYSLOG_PRIORITY_MAP = {
    "0": "Acil",
    "1": "Alarm",
    "2": "Kritik",
    "3": "Hata",
    "4": "Uyarı",
    "5": "Bildirim",
    "6": "Bilgi",
    "7": "Hata Ayıklama",
}

DEFAULT_WINDOWS_CHANNELS = [
    "System",
    "Application",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
]


def _parse_iso_to_local(iso_str: str) -> str:
    """ISO-8601 UTC zaman damgasını yerel okunabilir formata çevirir."""
    if not iso_str:
        return ""
    cleaned = iso_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    # Mikrosaniye 7 haneli (Windows ticks) gelirse 6 haneye kırp
    if "." in cleaned:
        head, tail = cleaned.split(".", 1)
        tz_part = ""
        for sep in ("+", "-"):
            if sep in tail:
                frac, rest = tail.split(sep, 1)
                tz_part = sep + rest
                tail = frac
                break
        tail = tail[:6].ljust(6, "0")
        cleaned = f"{head}.{tail}{tz_part}"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return format_datetime(dt)
    except ValueError:
        return iso_str


def _collect_windows_logs(
    audit: AuditLogger,
    days: Optional[int],
    max_per_channel: int,
) -> List[Dict[str, Any]]:
    """Windows Olay Günlüklerini wevtutil XML çıktısı üzerinden toplar."""
    records: List[Dict[str, Any]] = []

    for channel in DEFAULT_WINDOWS_CHANNELS:
        cmd = ["wevtutil", "qe", channel, "/rd:true", "/f:xml"]
        if max_per_channel > 0:
            cmd.append(f"/c:{max_per_channel}")
        if days and days > 0:
            ms = int(days) * 24 * 60 * 60 * 1000
            cmd.append(f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {ms}]]]")

        rc, stdout, stderr = run_subprocess(cmd, timeout=180)
        if rc != 0:
            err_msg = (stderr or stdout).strip().splitlines()[0] if (stderr or stdout).strip() else f"Kod: {rc}"
            audit.warning(f"Windows log kanalı okunamadı ({channel}): {err_msg}")
            continue

        xml_body = stdout.strip()
        if not xml_body:
            audit.info(f"Windows log kanalı ({channel}): Seçilen aralıkta kayıt yok.")
            continue

        wrapped = f"<Events>{xml_body}</Events>"
        try:
            root = ET.fromstring(wrapped)
        except ET.ParseError as exc:
            audit.warning(f"Windows log XML ayrıştırma hatası ({channel}): {exc}")
            continue

        channel_count = 0
        for event_el in root:
            # Namespace'den bağımsız erişim için yardımcı
            sys_el = None
            data_el = None
            for child in event_el:
                tag_name = child.tag.split("}")[-1]
                if tag_name == "System":
                    sys_el = child
                elif tag_name in ("EventData", "UserData"):
                    data_el = child

            if sys_el is None:
                continue

            provider = ""
            event_id = ""
            level = ""
            time_created = ""
            computer = ""

            for sub in sys_el:
                sub_tag = sub.tag.split("}")[-1]
                if sub_tag == "Provider":
                    provider = sub.attrib.get("Name", "")
                elif sub_tag == "EventID":
                    event_id = (sub.text or "").strip()
                elif sub_tag == "Level":
                    level = WIN_LEVEL_MAP.get((sub.text or "").strip(), (sub.text or "").strip())
                elif sub_tag == "TimeCreated":
                    time_created = _parse_iso_to_local(sub.attrib.get("SystemTime", ""))
                elif sub_tag == "Computer":
                    computer = (sub.text or "").strip()

            # Olay detay verilerini kısa okunabilir metne dönüştür
            details_parts: List[str] = []
            if data_el is not None:
                for item in data_el.iter():
                    if item is data_el:
                        continue
                    text_val = (item.text or "").strip()
                    if not text_val:
                        continue
                    name_attr = item.attrib.get("Name") or item.tag.split("}")[-1]
                    if name_attr and name_attr != "Data":
                        details_parts.append(f"{name_attr}={text_val}")
                    else:
                        details_parts.append(text_val)
                    if len(details_parts) >= 8:
                        break

            message = " | ".join(details_parts)
            if len(message) > 500:
                message = message[:497] + "..."

            records.append(
                {
                    "timestamp": time_created,
                    "source": channel,
                    "provider": provider,
                    "event_id": event_id,
                    "level": level or "Bilgi",
                    "computer": computer,
                    "message": message,
                }
            )
            channel_count += 1

        audit.info(f"Windows log kanalı ({channel}): {channel_count} kayıt okundu.")

    return records


def _collect_linux_logs(
    audit: AuditLogger,
    days: Optional[int],
    max_records: int,
) -> List[Dict[str, Any]]:
    """Linux sistem günlüklerini journalctl veya /var/log üzerinden toplar."""
    records: List[Dict[str, Any]] = []

    cmd = ["journalctl", "--output=json", "--no-pager", "--reverse"]
    if max_records > 0:
        cmd.extend(["-n", str(max_records)])
    if days and days > 0:
        cmd.extend(["--since", f"{days} days ago"])

    rc, stdout, stderr = run_subprocess(cmd, timeout=180)
    if rc == 0 and stdout.strip():
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            ts_raw = entry.get("__REALTIME_TIMESTAMP")
            ts_str = ""
            if ts_raw:
                try:
                    dt = datetime.fromtimestamp(int(ts_raw) / 1_000_000, tz=timezone.utc)
                    ts_str = format_datetime(dt)
                except (ValueError, OSError):
                    ts_str = str(ts_raw)

            msg = entry.get("MESSAGE", "")
            if isinstance(msg, list):
                try:
                    msg = bytes(msg).decode("utf-8", errors="replace")
                except Exception:
                    msg = str(msg)
            msg = str(msg).strip()
            if len(msg) > 500:
                msg = msg[:497] + "..."

            priority = str(entry.get("PRIORITY", "6"))
            records.append(
                {
                    "timestamp": ts_str,
                    "source": "journalctl",
                    "provider": str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or ""),
                    "event_id": str(entry.get("_PID", "")),
                    "level": SYSLOG_PRIORITY_MAP.get(priority, priority),
                    "computer": str(entry.get("_HOSTNAME", "")),
                    "message": msg,
                }
            )
        audit.info(f"Linux journalctl: {len(records)} kayıt okundu.")
        return records

    audit.warning(f"journalctl kullanılamadı ({stderr.strip()}); /var/log dosyaları deneniyor.")

    # Yedek yöntem: /var/log metin dosyaları
    fallback_files = [Path("/var/log/syslog"), Path("/var/log/auth.log"), Path("/var/log/messages")]
    per_file_limit = max(100, max_records // len(fallback_files)) if max_records > 0 else 0

    for log_path in fallback_files:
        if not log_path.is_file():
            continue
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
                if per_file_limit > 0:
                    lines = lines[-per_file_limit:]
            for line in reversed(lines):
                text = line.strip()
                if not text:
                    continue
                records.append(
                    {
                        "timestamp": text[:15],
                        "source": log_path.name,
                        "provider": log_path.name,
                        "event_id": "",
                        "level": "Bilgi",
                        "computer": "",
                        "message": text[:500],
                    }
                )
            audit.info(f"Linux {log_path}: {len(lines)} satır okundu.")
        except PermissionError:
            audit.warning(f"{log_path} okunamadı (root yetkisi gerekli).")
        except Exception as exc:
            audit.warning(f"{log_path} okuma hatası: {exc}")

    return records


def _collect_macos_logs(
    audit: AuditLogger,
    days: Optional[int],
    max_records: int,
) -> List[Dict[str, Any]]:
    """macOS Unified Logging (log show) veya /var/log/system.log üzerinden günlükleri toplar."""
    records: List[Dict[str, Any]] = []
    # Tarih sınırı yoksa son 365 gün taranır (timeout koruması 180 sn)
    effective_days = int(days) if days and days > 0 else 365

    cmd = ["log", "show", "--last", f"{effective_days}d", "--style", "ndjson"]
    rc, stdout, stderr = run_subprocess(cmd, timeout=180)
    if rc == 0 and stdout.strip():
        lines = stdout.splitlines()
        selected_lines = lines[-max_records:] if max_records > 0 else lines
        # En güncel kayıtları sondan al
        for line in reversed(selected_lines):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            msg = str(entry.get("eventMessage", "")).strip()
            if not msg:
                continue
            if len(msg) > 500:
                msg = msg[:497] + "..."
            records.append(
                {
                    "timestamp": str(entry.get("timestamp", ""))[:19],
                    "source": "macOS Unified Log",
                    "provider": str(entry.get("subsystem") or entry.get("processImagePath") or ""),
                    "event_id": str(entry.get("processID", "")),
                    "level": str(entry.get("messageType", "Bilgi")),
                    "computer": "",
                    "message": msg,
                }
            )
        audit.info(f"macOS Unified Log: {len(records)} kayıt okundu.")
        return records

    audit.warning(f"macOS 'log show' çalıştırılamadı ({stderr.strip()}); /var/log/system.log deneniyor.")
    sys_log = Path("/var/log/system.log")
    if sys_log.is_file():
        try:
            with open(sys_log, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
                if max_records > 0:
                    lines = lines[-max_records:]
            for line in reversed(lines):
                text = line.strip()
                if text:
                    records.append(
                        {
                            "timestamp": text[:15],
                            "source": "system.log",
                            "provider": "system.log",
                            "event_id": "",
                            "level": "Bilgi",
                            "computer": "",
                            "message": text[:500],
                        }
                    )
            audit.info(f"macOS system.log: {len(records)} satır okundu.")
        except Exception as exc:
            audit.warning(f"macOS system.log okunamadı: {exc}")

    return records


def collect_system_logs(
    audit: AuditLogger,
    days: Optional[int] = None,
    max_per_source: int = 0,
) -> List[Dict[str, Any]]:
    """İşletim sistemine uygun log toplama işlevini çağırır."""
    os_type = get_os_type()
    audit.info(f"Sistem logları toplama başlatıldı (OS: {os_type}, Son {days or 'tümü'} gün).")

    if os_type == "windows":
        logs = _collect_windows_logs(audit, days=days, max_per_channel=max_per_source)
    elif os_type == "macos":
        logs = _collect_macos_logs(
            audit, days=days, max_records=(max_per_source * 2 if max_per_source > 0 else 0)
        )
    else:
        logs = _collect_linux_logs(
            audit, days=days, max_records=(max_per_source * 2 if max_per_source > 0 else 0)
        )

    logs.sort(key=lambda item: item.get("timestamp", ""), reverse=True)
    return logs
