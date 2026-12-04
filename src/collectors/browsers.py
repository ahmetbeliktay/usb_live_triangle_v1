"""
Çapraz platform web tarayıcı geçmişi ve indirme geçmişi toplayıcısı.

Yalnızca tarayıcı gezinme geçmişi ve indirme kayıtlarını okur.
Şifre, çerez veya oturum verilerine erişmez.
"""

import json
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils.audit import AuditLogger
from utils.system import get_os_type, safe_copy_sqlite
from utils.timeconv import (
    cocoa_seconds_to_datetime,
    cutoff_utc,
    format_datetime,
    is_within_days,
    unix_microseconds_to_datetime,
    webkit_to_datetime,
)

# Chromium indirme durum kodları
CHROMIUM_DOWNLOAD_STATES = {
    0: "Devam Ediyor",
    1: "Tamamlandı",
    2: "İptal Edildi",
    3: "Kesintiye Uğradı",
    4: "Kesintiye Uğradı (Maks)",
}


def _get_target_user_homes(all_users: bool) -> List[Tuple[str, Path]]:
    """Taranacak kullanıcı adlarını ve ana dizinlerini döndürür."""
    current_home = Path.home()
    if not all_users:
        return [(current_home.name, current_home)]

    os_type = get_os_type()
    homes: List[Tuple[str, Path]] = []

    if os_type == "windows":
        base = Path(current_home.anchor) / "Users"
        skip = {"public", "default", "default user", "all users", "desktop.ini"}
    elif os_type == "macos":
        base = Path("/Users")
        skip = {"shared", ".localized"}
    else:
        base = Path("/home")
        skip = set()

    if base.exists() and base.is_dir():
        try:
            for entry in sorted(base.iterdir()):
                if entry.is_dir() and entry.name.lower() not in skip:
                    homes.append((entry.name, entry))
        except PermissionError:
            pass

    # Mevcut kullanıcı listede değilse ekle
    if not any(h.resolve() == current_home.resolve() for _, h in homes):
        homes.append((current_home.name, current_home))

    return homes


def _chromium_base_dirs(home: Path, os_type: str) -> Dict[str, List[Path]]:
    """İşletim sistemine göre Chromium tabanlı tarayıcı profil dizinlerini döndürür."""
    if os_type == "windows":
        local_app = home / "AppData" / "Local"
        roaming_app = home / "AppData" / "Roaming"
        return {
            "Chrome": [local_app / "Google" / "Chrome" / "User Data"],
            "Edge": [local_app / "Microsoft" / "Edge" / "User Data"],
            "Brave": [local_app / "BraveSoftware" / "Brave-Browser" / "User Data"],
            "Opera": [
                roaming_app / "Opera Software" / "Opera Stable",
                roaming_app / "Opera Software" / "Opera GX Stable",
            ],
            "Chromium": [local_app / "Chromium" / "User Data"],
        }
    if os_type == "macos":
        app_sup = home / "Library" / "Application Support"
        return {
            "Chrome": [app_sup / "Google" / "Chrome"],
            "Edge": [app_sup / "Microsoft Edge"],
            "Brave": [app_sup / "BraveSoftware" / "Brave-Browser"],
            "Opera": [
                app_sup / "com.operasoftware.Opera",
                app_sup / "com.operasoftware.OperaGX",
            ],
            "Chromium": [app_sup / "Chromium"],
        }
    # Linux
    config = home / ".config"
    return {
        "Chrome": [config / "google-chrome"],
        "Edge": [config / "microsoft-edge"],
        "Brave": [config / "BraveSoftware" / "Brave-Browser"],
        "Opera": [config / "opera"],
        "Chromium": [
            config / "chromium",
            home / "snap" / "chromium" / "common" / "chromium",
        ],
    }


def _firefox_base_dirs(home: Path, os_type: str) -> List[Path]:
    """İşletim sistemine göre Firefox profil kök dizinlerini döndürür."""
    if os_type == "windows":
        return [home / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles"]
    if os_type == "macos":
        return [home / "Library" / "Application Support" / "Firefox" / "Profiles"]
    return [
        home / ".mozilla" / "firefox",
        home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
        home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
    ]


def _discover_chromium_history_dbs(base_dir: Path) -> List[Tuple[str, Path]]:
    """Bir Chromium tarayıcı kök dizinindeki tüm profillerin History dosyalarını bulur."""
    found: List[Tuple[str, Path]] = []
    if not base_dir.exists() or not base_dir.is_dir():
        return found

    # Opera gibi tarayıcılarda History doğrudan kök klasördedir
    direct_db = base_dir / "History"
    if direct_db.is_file():
        found.append((base_dir.name, direct_db))

    # Chrome/Edge/Brave çoklu profil klasörleri (Default, Profile 1, vb.)
    try:
        for child in sorted(base_dir.iterdir()):
            if child.is_dir():
                hist = child / "History"
                if hist.is_file():
                    found.append((child.name, hist))
    except PermissionError:
        pass

    return found


def _read_chromium_db(
    db_copy: Path,
    browser_name: str,
    user_name: str,
    profile_name: str,
    cutoff: Optional[datetime],
    max_rows: int,
    audit: AuditLogger,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Kopyalanmış Chromium History SQLite dosyasından geçmiş ve indirmeleri okur."""
    history_rows: List[Dict[str, Any]] = []
    download_rows: List[Dict[str, Any]] = []

    try:
        conn = sqlite3.connect(f"file:{db_copy.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception as exc:
        audit.warning(f"{browser_name} ({user_name}/{profile_name}) veritabanı açılamadı: {exc}")
        return history_rows, download_rows

    try:
        cur = conn.cursor()

        # Gezinme geçmişi sorgusu (max_rows <= 0 ise tüm mevcut kayıtlar alınır)
        query_history = """
            SELECT
                u.url AS url,
                u.title AS title,
                u.visit_count AS visit_count,
                v.visit_time AS visit_time
            FROM visits v
            INNER JOIN urls u ON v.url = u.id
            ORDER BY v.visit_time DESC
        """
        try:
            if max_rows > 0:
                cur.execute(query_history + " LIMIT ?", (max_rows,))
            else:
                cur.execute(query_history)
            for row in cur.fetchall():
                dt = webkit_to_datetime(row["visit_time"])
                if not is_within_days(dt, cutoff):
                    continue
                history_rows.append(
                    {
                        "timestamp": format_datetime(dt),
                        "user": user_name,
                        "browser": browser_name,
                        "profile": profile_name,
                        "title": (row["title"] or "").strip(),
                        "url": (row["url"] or "").strip(),
                        "visit_count": row["visit_count"] or 0,
                    }
                )
        except sqlite3.Error as exc:
            audit.warning(f"{browser_name} ({profile_name}) geçmiş tablosu okunamadı: {exc}")

        # İndirme geçmişi sorgusu
        query_downloads = """
            SELECT
                d.target_path AS target_path,
                d.tab_url AS tab_url,
                d.total_bytes AS total_bytes,
                d.start_time AS start_time,
                d.state AS state,
                (
                    SELECT duc.url
                    FROM downloads_url_chains duc
                    WHERE duc.id = d.id
                    ORDER BY duc.chain_index DESC
                    LIMIT 1
                ) AS download_url
            FROM downloads d
            ORDER BY d.start_time DESC
        """
        try:
            if max_rows > 0:
                cur.execute(query_downloads + " LIMIT ?", (max_rows,))
            else:
                cur.execute(query_downloads)
            for row in cur.fetchall():
                dt = webkit_to_datetime(row["start_time"])
                if not is_within_days(dt, cutoff):
                    continue
                state_code = row["state"]
                download_rows.append(
                    {
                        "timestamp": format_datetime(dt),
                        "user": user_name,
                        "browser": browser_name,
                        "profile": profile_name,
                        "target_path": (row["target_path"] or "").strip(),
                        "download_url": (row["download_url"] or row["tab_url"] or "").strip(),
                        "total_bytes": row["total_bytes"] or 0,
                        "state": CHROMIUM_DOWNLOAD_STATES.get(state_code, str(state_code)),
                    }
                )
        except sqlite3.Error as exc:
            audit.warning(f"{browser_name} ({profile_name}) indirme tablosu okunamadı: {exc}")
    finally:
        conn.close()

    return history_rows, download_rows


def _read_firefox_db(
    db_copy: Path,
    user_name: str,
    profile_name: str,
    cutoff: Optional[datetime],
    max_rows: int,
    audit: AuditLogger,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Kopyalanmış Firefox places.sqlite dosyasından geçmiş ve indirmeleri okur."""
    history_rows: List[Dict[str, Any]] = []
    download_rows: List[Dict[str, Any]] = []

    try:
        conn = sqlite3.connect(f"file:{db_copy.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception as exc:
        audit.warning(f"Firefox ({user_name}/{profile_name}) veritabanı açılamadı: {exc}")
        return history_rows, download_rows

    try:
        cur = conn.cursor()

        # Gezinme geçmişi
        query_history = """
            SELECT
                p.url AS url,
                p.title AS title,
                p.visit_count AS visit_count,
                h.visit_date AS visit_date
            FROM moz_historyvisits h
            INNER JOIN moz_places p ON h.place_id = p.id
            ORDER BY h.visit_date DESC
        """
        try:
            if max_rows > 0:
                cur.execute(query_history + " LIMIT ?", (max_rows,))
            else:
                cur.execute(query_history)
            for row in cur.fetchall():
                dt = unix_microseconds_to_datetime(row["visit_date"])
                if not is_within_days(dt, cutoff):
                    continue
                history_rows.append(
                    {
                        "timestamp": format_datetime(dt),
                        "user": user_name,
                        "browser": "Firefox",
                        "profile": profile_name,
                        "title": (row["title"] or "").strip(),
                        "url": (row["url"] or "").strip(),
                        "visit_count": row["visit_count"] or 0,
                    }
                )
        except sqlite3.Error as exc:
            audit.warning(f"Firefox ({profile_name}) geçmiş tablosu okunamadı: {exc}")

        # İndirme geçmişi (moz_annos tablosundan)
        query_downloads = """
            SELECT
                p.url AS url,
                a.content AS content,
                a.dateAdded AS date_added,
                attr.name AS attr_name
            FROM moz_annos a
            INNER JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id
            INNER JOIN moz_places p ON a.place_id = p.id
            WHERE attr.name IN ('downloads/destinationFileURI', 'downloads/metaData')
            ORDER BY a.dateAdded DESC
        """
        try:
            if max_rows > 0:
                cur.execute(query_downloads + " LIMIT ?", (max_rows * 2,))
            else:
                cur.execute(query_downloads)
            grouped: Dict[str, Dict[str, Any]] = {}
            for row in cur.fetchall():
                url = (row["url"] or "").strip()
                item = grouped.setdefault(
                    url,
                    {
                        "url": url,
                        "target_path": "",
                        "total_bytes": 0,
                        "state": "Bilinmiyor",
                        "date_added": row["date_added"],
                    },
                )
                if row["attr_name"] == "downloads/destinationFileURI":
                    item["target_path"] = (row["content"] or "").replace("file:///", "").replace("file://", "")
                elif row["attr_name"] == "downloads/metaData":
                    try:
                        meta = json.loads(row["content"] or "{}")
                        item["total_bytes"] = meta.get("fileSize", 0) or 0
                        ff_state = meta.get("state")
                        state_map = {1: "Tamamlandı", 2: "Başarısız", 3: "İptal Edildi", 4: "Duraklatıldı"}
                        item["state"] = state_map.get(ff_state, str(ff_state))
                    except json.JSONDecodeError:
                        pass

            download_items = list(grouped.values())
            if max_rows > 0:
                download_items = download_items[:max_rows]
            for item in download_items:
                dt = unix_microseconds_to_datetime(item["date_added"])
                if not is_within_days(dt, cutoff):
                    continue
                download_rows.append(
                    {
                        "timestamp": format_datetime(dt),
                        "user": user_name,
                        "browser": "Firefox",
                        "profile": profile_name,
                        "target_path": item["target_path"],
                        "download_url": item["url"],
                        "total_bytes": item["total_bytes"],
                        "state": item["state"],
                    }
                )
        except sqlite3.Error:
            # Eski veya boş Firefox profillerinde indirme tablosu olmayabilir
            pass
    finally:
        conn.close()

    return history_rows, download_rows


def _read_safari_db(
    db_copy: Path,
    user_name: str,
    cutoff: Optional[datetime],
    max_rows: int,
    audit: AuditLogger,
) -> List[Dict[str, Any]]:
    """macOS Safari History.db dosyasından gezinme geçmişini okur."""
    history_rows: List[Dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{db_copy.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception as exc:
        audit.warning(f"Safari ({user_name}) veritabanı açılamadı: {exc}")
        return history_rows

    try:
        cur = conn.cursor()
        query = """
            SELECT
                i.url AS url,
                v.title AS title,
                i.visit_count AS visit_count,
                v.visit_time AS visit_time
            FROM history_visits v
            INNER JOIN history_items i ON v.history_item = i.id
            ORDER BY v.visit_time DESC
        """
        if max_rows > 0:
            cur.execute(query + " LIMIT ?", (max_rows,))
        else:
            cur.execute(query)
        for row in cur.fetchall():
            dt = cocoa_seconds_to_datetime(row["visit_time"])
            if not is_within_days(dt, cutoff):
                continue
            history_rows.append(
                {
                    "timestamp": format_datetime(dt),
                    "user": user_name,
                    "browser": "Safari",
                    "profile": "Default",
                    "title": (row["title"] or "").strip(),
                    "url": (row["url"] or "").strip(),
                    "visit_count": row["visit_count"] or 0,
                }
            )
    except sqlite3.Error as exc:
        audit.warning(f"Safari ({user_name}) geçmiş tablosu okunamadı: {exc}")
    finally:
        conn.close()

    return history_rows


def collect_browser_data(
    audit: AuditLogger,
    days: Optional[int] = None,
    max_rows_per_profile: int = 0,
    all_users: bool = False,
) -> Dict[str, Any]:
    """
    Sistemdeki desteklenen tüm tarayıcıların geçmiş ve indirme verilerini toplar.
    Dönüş: {"history": [...], "downloads": [...], "detected_profiles": [...]}
    """
    os_type = get_os_type()
    cutoff = cutoff_utc(days)
    user_homes = _get_target_user_homes(all_users=all_users)

    all_history: List[Dict[str, Any]] = []
    all_downloads: List[Dict[str, Any]] = []
    detected_profiles: List[str] = []

    audit.info(
        f"Tarayıcı geçmişi taraması başlatıldı (OS: {os_type}, Kullanıcı sayısı: {len(user_homes)}, Son {days or 'tümü'} gün)."
    )

    with tempfile.TemporaryDirectory(prefix="usb_triage_browser_") as tmp_str:
        tmp_dir = Path(tmp_str)

        for user_name, home in user_homes:
            # 1. Chromium tabanlı tarayıcılar
            chromium_map = _chromium_base_dirs(home, os_type)
            for browser_name, dirs in chromium_map.items():
                for base_dir in dirs:
                    for profile_name, db_path in _discover_chromium_history_dbs(base_dir):
                        label = f"{browser_name} ({user_name}/{profile_name})"
                        copied = safe_copy_sqlite(db_path, tmp_dir, f"{user_name}_{browser_name}_{profile_name}")
                        if not copied:
                            audit.warning(f"{label} kopyalanamadı (erişim engellendi veya kilitli).")
                            continue
                        detected_profiles.append(label)
                        hist, dls = _read_chromium_db(
                            copied, browser_name, user_name, profile_name, cutoff, max_rows_per_profile, audit
                        )
                        all_history.extend(hist)
                        all_downloads.extend(dls)
                        audit.info(f"{label}: {len(hist)} geçmiş kaydı, {len(dls)} indirme kaydı okundu.")

            # 2. Firefox profilleri
            for ff_root in _firefox_base_dirs(home, os_type):
                if not ff_root.exists() or not ff_root.is_dir():
                    continue
                try:
                    profile_dirs = [p for p in sorted(ff_root.iterdir()) if p.is_dir()]
                except PermissionError:
                    continue
                for prof_dir in profile_dirs:
                    places_db = prof_dir / "places.sqlite"
                    if not places_db.is_file():
                        continue
                    label = f"Firefox ({user_name}/{prof_dir.name})"
                    copied = safe_copy_sqlite(places_db, tmp_dir, f"{user_name}_Firefox_{prof_dir.name}")
                    if not copied:
                        audit.warning(f"{label} kopyalanamadı.")
                        continue
                    detected_profiles.append(label)
                    hist, dls = _read_firefox_db(
                        copied, user_name, prof_dir.name, cutoff, max_rows_per_profile, audit
                    )
                    all_history.extend(hist)
                    all_downloads.extend(dls)
                    audit.info(f"{label}: {len(hist)} geçmiş kaydı, {len(dls)} indirme kaydı okundu.")

            # 3. Safari (yalnızca macOS)
            if os_type == "macos":
                safari_db = home / "Library" / "Safari" / "History.db"
                if safari_db.is_file():
                    label = f"Safari ({user_name})"
                    copied = safe_copy_sqlite(safari_db, tmp_dir, f"{user_name}_Safari")
                    if copied:
                        detected_profiles.append(label)
                        hist = _read_safari_db(copied, user_name, cutoff, max_rows_per_profile, audit)
                        all_history.extend(hist)
                        audit.info(f"{label}: {len(hist)} geçmiş kaydı okundu.")
                    else:
                        audit.warning(f"{label} okunamadı (macOS Tam Disk Erişimi gerekebilir).")

    # Tüm sonuçları en yeniden eskiye sırala
    all_history.sort(key=lambda item: item.get("timestamp", ""), reverse=True)
    all_downloads.sort(key=lambda item: item.get("timestamp", ""), reverse=True)

    return {
        "history": all_history,
        "downloads": all_downloads,
        "detected_profiles": detected_profiles,
    }
