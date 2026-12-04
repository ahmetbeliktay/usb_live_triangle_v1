"""Farklı tarayıcı ve işletim sistemi zaman damgalarını dönüştürme yardımcıları."""

from datetime import datetime, timedelta, timezone
from typing import Optional

# Chromium / WebKit başlangıç tarihi: 1 Ocak 1601 UTC
WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# Safari / Apple Cocoa Core Data başlangıç tarihi: 1 Ocak 2001 UTC
COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)


def get_local_timezone():
    """Sistemin yerel saat dilimini döndürür."""
    return datetime.now().astimezone().tzinfo


def format_datetime(dt: Optional[datetime]) -> str:
    """Datetime nesnesini okunabilir yerel ISO formatına çevirir."""
    if dt is None:
        return ""
    local_dt = dt.astimezone(get_local_timezone())
    return local_dt.strftime("%Y-%m-%d %H:%M:%S")


def webkit_to_datetime(microseconds: Optional[int]) -> Optional[datetime]:
    """Chromium/WebKit mikrosaniye zaman damgasını UTC datetime nesnesine çevirir."""
    if not microseconds or microseconds <= 0:
        return None
    try:
        return WEBKIT_EPOCH + timedelta(microseconds=int(microseconds))
    except (OverflowError, ValueError, TypeError):
        return None


def unix_microseconds_to_datetime(microseconds: Optional[int]) -> Optional[datetime]:
    """Firefox gibi Unix mikrosaniye zaman damgalarını UTC datetime nesnesine çevirir."""
    if not microseconds or microseconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(int(microseconds) / 1_000_000, tz=timezone.utc)
    except (OverflowError, ValueError, OSError, TypeError):
        return None


def cocoa_seconds_to_datetime(seconds: Optional[float]) -> Optional[datetime]:
    """Safari (Apple Core Data) saniye zaman damgasını UTC datetime nesnesine çevirir."""
    if seconds is None:
        return None
    try:
        val = float(seconds)
        if val <= 0:
            return None
        return COCOA_EPOCH + timedelta(seconds=val)
    except (OverflowError, ValueError, TypeError):
        return None


def cutoff_utc(days: Optional[int]) -> Optional[datetime]:
    """Son N gün için UTC alt sınır zamanını döndürür. None veya <=0 ise filtre uygulanmaz."""
    if days is None or days <= 0:
        return None
    return datetime.now(timezone.utc) - timedelta(days=days)


def is_within_days(dt: Optional[datetime], cutoff: Optional[datetime]) -> bool:
    """Verilen zaman damgasının belirlenen alt sınırdan yeni olup olmadığını kontrol eder."""
    if cutoff is None:
        return True
    if dt is None:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt >= cutoff
