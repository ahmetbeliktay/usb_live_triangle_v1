"""Rıza ile çalışan, gizli çerez içeriğini okumayan tarayıcı çerez metadata denetimi."""

import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from collectors.browsers import _chromium_base_dirs, _firefox_base_dirs, _get_target_user_homes
from utils.audit import AuditLogger
from utils.system import get_os_type


def _discover_chromium_cookie_dbs(base_dir: Path) -> List[Tuple[str, Path]]:
    """Chromium profillerindeki Cookies veritabanı yollarını bulur; dosya içeriğini okumaz."""
    found: List[Tuple[str, Path]] = []
    if not base_dir.is_dir():
        return found

    # Opera gibi bazı tarayıcılarda profil doğrudan kök dizindir.
    candidates = [(base_dir.name, base_dir / "Cookies"), (base_dir.name, base_dir / "Network" / "Cookies")]
    try:
        children = sorted(child for child in base_dir.iterdir() if child.is_dir())
    except OSError:
        children = []
    for child in children:
        candidates.extend(
            [
                (child.name, child / "Cookies"),
                (child.name, child / "Network" / "Cookies"),
            ]
        )

    seen = set()
    for profile_name, path in candidates:
        try:
            resolved = path.resolve()
            if path.is_file() and resolved not in seen:
                found.append((profile_name, path))
                seen.add(resolved)
        except OSError:
            continue
    return found


def _readonly_connection(db_path: Path) -> sqlite3.Connection:
    """Orijinal veritabanını immutable salt-okunur URI ile açar; kopya veya yan dosya oluşturmaz."""
    uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=2)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set:
    """Yalnızca SQLite şemasını inceler; kayıt değerlerini sorgulamaz."""
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table_name})")}


def _aggregate_cookie_metadata(
    db_path: Path,
    browser: str,
    user_name: str,
    profile_name: str,
    audit: AuditLogger,
    max_rows: int = 0,
) -> List[Dict[str, Any]]:
    """Alan adı bazında sayım yapar; cookie adı/değeri/encrypted_value sütunlarını sorgulamaz."""
    try:
        conn = _readonly_connection(db_path)
    except (OSError, sqlite3.Error, ValueError):
        audit.warning(f"{browser} ({user_name}/{profile_name}) çerez metadata veritabanı salt-okunur açılamadı.")
        return []

    try:
        if browser == "Firefox":
            table_name = "moz_cookies"
            required = {"host", "expiry", "isSecure", "isHttpOnly", "sameSite"}
            host_col, expiry_col, secure_col, httponly_col = "host", "expiry", "isSecure", "isHttpOnly"
            samesite_col = "sameSite"
            expiry_now = int(time.time())
            expiry_sql = f"{expiry_col}"
        else:
            table_name = "cookies"
            required = {"host_key", "expires_utc", "is_secure", "is_httponly", "samesite"}
            host_col, expiry_col, secure_col, httponly_col = "host_key", "expires_utc", "is_secure", "is_httponly"
            samesite_col = "samesite"
            # Chromium/WebKit zamanı: 1601-01-01 UTC'den itibaren mikrosaniye.
            expiry_now = int((time.time() + 11644473600) * 1000000)
            expiry_sql = f"{expiry_col}"
        columns = _table_columns(conn, table_name)
        if not required.issubset(columns):
            audit.warning(f"{browser} ({user_name}/{profile_name}) çerez veritabanında beklenen metadata şeması yok.")
            return []

        # Bilerek yalnızca alan adı ve güvenli sayım ifadeleri seçilir; cookie name/value alanları kullanılmaz.
        query = f"""
            SELECT
                {host_col} AS domain,
                COUNT(*) AS total_count,
                SUM(CASE WHEN {expiry_sql} = 0 THEN 1 ELSE 0 END) AS session_count,
                SUM(CASE WHEN {expiry_sql} > 0 AND {expiry_sql} <= ? THEN 1 ELSE 0 END) AS expired_count,
                SUM(CASE WHEN {secure_col} != 0 THEN 1 ELSE 0 END) AS secure_count,
                SUM(CASE WHEN {httponly_col} != 0 THEN 1 ELSE 0 END) AS httponly_count,
                SUM(CASE WHEN {samesite_col} IS NOT NULL AND {samesite_col} != 0 THEN 1 ELSE 0 END) AS same_site_configured_count
            FROM {table_name}
            GROUP BY {host_col}
            ORDER BY total_count DESC, domain ASC
        """
        params: Tuple[Any, ...] = (expiry_now,)
        if max_rows > 0:
            query += " LIMIT ?"
            params = (expiry_now, max_rows)

        rows: List[Dict[str, Any]] = []
        for row in conn.execute(query, params):
            domain = str(row["domain"] or "").strip()
            if not domain:
                continue
            rows.append(
                {
                    "user": user_name,
                    "browser": browser,
                    "profile": profile_name,
                    "domain": domain,
                    "total_count": int(row["total_count"] or 0),
                    "session_count": int(row["session_count"] or 0),
                    "expired_count": int(row["expired_count"] or 0),
                    "secure_count": int(row["secure_count"] or 0),
                    "httponly_count": int(row["httponly_count"] or 0),
                    "same_site_configured_count": int(row["same_site_configured_count"] or 0),
                }
            )
        return rows
    except sqlite3.Error:
        audit.warning(f"{browser} ({user_name}/{profile_name}) çerez metadata tabloları okunamadı.")
        return []
    finally:
        conn.close()


def collect_cookie_metadata(
    audit: AuditLogger,
    all_users: bool = False,
    max_rows_per_profile: int = 0,
) -> List[Dict[str, Any]]:
    """Chromium ve Firefox için alan adı başına cookie sayım/güvenlik metadata'sı toplar."""
    os_type = get_os_type()
    results: List[Dict[str, Any]] = []
    user_homes = _get_target_user_homes(all_users=all_users)
    audit.info(
        f"Çerez metadata denetimi başlatıldı (OS: {os_type}, kullanıcı sayısı: {len(user_homes)}). "
        "Çerez adları, değerleri ve oturum belirteçleri sorgulanmaz."
    )

    for user_name, home in user_homes:
        for browser_name, base_dirs in _chromium_base_dirs(home, os_type).items():
            for base_dir in base_dirs:
                for profile_name, db_path in _discover_chromium_cookie_dbs(base_dir):
                    rows = _aggregate_cookie_metadata(
                        db_path, browser_name, user_name, profile_name, audit, max_rows_per_profile
                    )
                    results.extend(rows)
                    audit.info(
                        f"{browser_name} ({user_name}/{profile_name}) çerez metadata özeti: {len(rows)} alan adı."
                    )

        for firefox_root in _firefox_base_dirs(home, os_type):
            if not firefox_root.is_dir():
                continue
            try:
                profiles = sorted(path for path in firefox_root.iterdir() if path.is_dir())
            except OSError:
                continue
            for profile_dir in profiles:
                db_path = profile_dir / "cookies.sqlite"
                if not db_path.is_file():
                    continue
                rows = _aggregate_cookie_metadata(
                    db_path, "Firefox", user_name, profile_dir.name, audit, max_rows_per_profile
                )
                results.extend(rows)
                audit.info(
                    f"Firefox ({user_name}/{profile_dir.name}) çerez metadata özeti: {len(rows)} alan adı."
                )

    return results
