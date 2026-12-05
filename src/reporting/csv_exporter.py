"""Toplanan triage verilerini Excel uyumlu UTF-8 BOM CSV dosyalarına aktarır."""

import csv
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from utils.audit import AuditLogger

# Tablo tabanlı CSV dosyalarının şema tanımları: (dosya_adı, data_anahtarı, sütunlar)
TABLE_CSV_SPECS: Sequence[Tuple[str, str, Sequence[str]]] = (
    (
        "browser_history.csv",
        "browser_history",
        ("timestamp", "user", "browser", "profile", "title", "url", "visit_count"),
    ),
    (
        "browser_downloads.csv",
        "browser_downloads",
        (
            "timestamp",
            "user",
            "browser",
            "profile",
            "target_path",
            "download_url",
            "total_bytes",
            "state",
        ),
    ),
    (
        "browser_cookie_metadata.csv",
        "browser_cookie_metadata",
        (
            "user",
            "browser",
            "profile",
            "domain",
            "total_count",
            "session_count",
            "expired_count",
            "secure_count",
            "httponly_count",
            "same_site_configured_count",
        ),
    ),
    (
        "system_logs.csv",
        "system_logs",
        ("timestamp", "source", "provider", "event_id", "level", "computer", "message"),
    ),
    (
        "processes.csv",
        "processes",
        ("pid", "name", "user_or_session", "memory", "command"),
    ),
    (
        "network_connections.csv",
        "network_connections",
        ("protocol", "local_address", "remote_address", "state", "pid"),
    ),
    (
        "usb_history.csv",
        "usb_history",
        ("last_seen", "device_name", "vendor_or_class", "serial_number", "source"),
    ),
    (
        "startup_items.csv",
        "startup_items",
        ("category", "name", "command_or_path", "location", "status"),
    ),
    (
        "installed_software.csv",
        "installed_software",
        ("name", "version", "publisher", "install_date", "source"),
    ),
    (
        "browser_extensions.csv",
        "browser_extensions",
        ("user", "browser", "profile", "name", "version", "extension_id", "description"),
    ),
    (
        "recent_files.csv",
        "recent_files",
        ("modified", "user", "name", "path", "source"),
    ),
    (
        "dns_cache.csv",
        "dns_cache",
        ("record_name", "record_type", "ttl", "data", "source"),
    ),
    (
        "user_accounts.csv",
        "user_accounts",
        ("username", "full_name", "active", "last_logon", "groups", "home_or_shell"),
    ),
    (
        "wifi_profiles.csv",
        "wifi_profiles",
        ("ssid", "interface_or_type", "source"),
    ),
    (
        "arp_table.csv",
        "arp_table",
        ("interface", "ip_address", "mac_address", "type"),
    ),
    (
        "network_shares.csv",
        "network_shares",
        ("name", "resource_or_path", "share_type", "remark"),
    ),
    (
        "disk_volumes.csv",
        "disk_volumes",
        ("mount_or_drive", "filesystem", "total_gb", "free_gb", "used_percent", "label"),
    ),
    (
        "system_services.csv",
        "system_services",
        ("name", "display_name", "state", "source"),
    ),
    (
        "prefetch_files.csv",
        "prefetch_files",
        ("last_run_mtime", "executable_name", "pf_file", "size_bytes"),
    ),
    (
        "shell_history.csv",
        "shell_history",
        ("user", "shell", "line_number", "command"),
    ),
    (
        "security_status.csv",
        "security_status",
        ("component", "status", "details", "source"),
    ),
)


def _normalize_cell(value: Any) -> str:
    """Hücre değerini CSV yazımına uygun temiz metne dönüştürür."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def _write_system_info_csv(file_path: Path, system_info: Dict[str, Any]) -> int:
    """Sistem bilgisi sözlüğünü anahtar/değer sütunlarıyla CSV dosyasına yazar."""
    row_count = 0
    with open(file_path, "w", encoding="utf-8-sig", newline="") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["key", "value"])
        for key, value in system_info.items():
            writer.writerow([_normalize_cell(key), _normalize_cell(value)])
            row_count += 1
    return row_count


def _write_table_csv(
    file_path: Path,
    fieldnames: Sequence[str],
    rows: List[Dict[str, Any]],
) -> int:
    """Sözlük listesini belirtilen sütun sırasıyla UTF-8 BOM CSV dosyasına yazar."""
    row_count = 0
    with open(file_path, "w", encoding="utf-8-sig", newline="") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=list(fieldnames),
            extrasaction="ignore",
        )
        writer.writeheader()
        for row in rows:
            if not isinstance(row, dict):
                continue
            sanitized = {col: _normalize_cell(row.get(col)) for col in fieldnames}
            writer.writerow(sanitized)
            row_count += 1
    return row_count


def export_all_csv(
    csv_dir: Path,
    data: Dict[str, Any],
    audit: AuditLogger,
) -> List[Path]:
    """
    Toplanan tüm triage verilerini belirtilen klasöre Excel uyumlu (utf-8-sig)
    CSV dosyaları olarak kaydeder ve oluşturulan dosya yollarını döndürür.
    """
    target_dir = Path(csv_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    safe_data = data if isinstance(data, dict) else {}
    created_files: List[Path] = []
    summary_parts: List[str] = []

    # 1. Sistem bilgisi (anahtar-değer)
    system_info_raw = safe_data.get("system_info")
    system_info = system_info_raw if isinstance(system_info_raw, dict) else {}
    sys_csv_path = target_dir / "system_info.csv"
    sys_count = _write_system_info_csv(sys_csv_path, system_info)
    created_files.append(sys_csv_path)
    summary_parts.append(f"system_info.csv ({sys_count} satır)")

    # 2. Tablo tabanlı diğer CSV dosyaları
    for filename, data_key, fieldnames in TABLE_CSV_SPECS:
        raw_rows = safe_data.get(data_key)
        rows = raw_rows if isinstance(raw_rows, list) else []
        out_path = target_dir / filename
        written = _write_table_csv(out_path, fieldnames, rows)
        created_files.append(out_path)
        summary_parts.append(f"{filename} ({written} satır)")

    audit.info(
        f"CSV dışa aktarımı tamamlandı ({len(created_files)} dosya): "
        + ", ".join(summary_parts)
    )
    return created_files
