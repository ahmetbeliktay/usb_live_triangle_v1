import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from collectors.cookie_metadata import _aggregate_cookie_metadata  # noqa: E402


class CookieMetadataTests(unittest.TestCase):
    def _make_db(self, path: Path, browser: str) -> None:
        conn = sqlite3.connect(path)
        if browser == "Firefox":
            conn.execute(
                """CREATE TABLE moz_cookies (
                    host TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER,
                    sameSite INTEGER, name TEXT, value TEXT
                )"""
            )
            conn.executemany(
                "INSERT INTO moz_cookies VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    ("example.test", 0, 1, 1, 1, "auth_cookie", "SECRET_FIREFOX_VALUE"),
                    ("example.test", 1, 0, 0, 0, "session", "ANOTHER_SECRET"),
                ],
            )
        else:
            conn.execute(
                """CREATE TABLE cookies (
                    host_key TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER,
                    samesite INTEGER, name TEXT, value TEXT, encrypted_value BLOB
                )"""
            )
            conn.executemany(
                "INSERT INTO cookies VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (".example.test", 0, 1, 1, 0, "auth_cookie", "SECRET_CHROMIUM_VALUE", b"SECRET_ENCRYPTED"),
                    (".example.test", 1, 0, 0, 1, "session", "ANOTHER_SECRET", b"SECRET_ENCRYPTED_2"),
                ],
            )
        conn.commit()
        conn.close()

    def test_chromium_aggregates_only_non_secret_metadata_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "Cookies"
            self._make_db(db_path, "Chrome")
            before_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()

            rows = _aggregate_cookie_metadata(db_path, "Chrome", "tester", "Default", Mock())

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["domain"], ".example.test")
            self.assertEqual(rows[0]["total_count"], 2)
            self.assertEqual(rows[0]["session_count"], 1)
            self.assertEqual(rows[0]["secure_count"], 1)
            self.assertEqual(rows[0]["httponly_count"], 1)
            self.assertEqual(rows[0]["same_site_configured_count"], 1)
            self.assertNotIn("name", rows[0])
            self.assertNotIn("value", rows[0])
            self.assertNotIn("SECRET", repr(rows))
            self.assertEqual(hashlib.sha256(db_path.read_bytes()).hexdigest(), before_hash)

    def test_firefox_aggregates_without_cookie_names_or_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cookies.sqlite"
            self._make_db(db_path, "Firefox")

            rows = _aggregate_cookie_metadata(db_path, "Firefox", "tester", "profile", Mock())

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["total_count"], 2)
            self.assertEqual(rows[0]["session_count"], 1)
            self.assertEqual(rows[0]["secure_count"], 1)
            self.assertEqual(rows[0]["httponly_count"], 1)
            self.assertEqual(rows[0]["same_site_configured_count"], 1)
            self.assertNotIn("SECRET", repr(rows))


if __name__ == "__main__":
    unittest.main()
