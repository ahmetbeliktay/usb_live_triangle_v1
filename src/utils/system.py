"""İşletim sistemi algılama, yetki kontrolü ve güvenli dosya işlemleri."""

import ctypes
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple


def get_os_type() -> str:
    """Çalışılan işletim sistemini standart adla döndürür: windows, linux, macos."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


def is_admin() -> bool:
    """Programın yönetici (Administrator / root) yetkisiyle çalışıp çalışmadığını kontrol eder."""
    os_type = get_os_type()
    if os_type == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def sanitize_filename(name: str, fallback: str = "unknown") -> str:
    """Klasör ve dosya adları için güvenli ASCII karakter dizisi üretir."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    cleaned = cleaned.strip("._-")
    return cleaned if cleaned else fallback


def get_project_root() -> Path:
    """Projenin/USB aracının kök dizinini döndürür."""
    # src/utils/system.py -> iki üst dizin proje köküdür
    return Path(__file__).resolve().parent.parent.parent


def safe_copy_sqlite(db_path: Path, temp_dir: Path, prefix: str) -> Optional[Path]:
    """
    Açık/kilitli olabilecek bir SQLite veritabanını (-wal ve -shm dosyalarıyla birlikte)
    geçici dizine güvenli biçimde kopyalar.
    """
    if not db_path.exists() or not db_path.is_file():
        return None

    target_dir = temp_dir / sanitize_filename(prefix)
    target_dir.mkdir(parents=True, exist_ok=True)
    dst_main = target_dir / db_path.name

    try:
        shutil.copy2(db_path, dst_main)
    except PermissionError:
        # Bazı durumlarda meta verileri kopyalamadan düz okuma-yazma daha başarılı olabilir
        try:
            with open(db_path, "rb") as src_f, open(dst_main, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
        except Exception:
            return None
    except Exception:
        return None

    # Güncel verilerin kaybolmaması için WAL ve SHM yan dosyalarını da kopyala
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists() and sidecar.is_file():
            dst_sidecar = Path(f"{dst_main}{suffix}")
            try:
                shutil.copy2(sidecar, dst_sidecar)
            except Exception:
                try:
                    with open(sidecar, "rb") as src_f, open(dst_sidecar, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
                except Exception:
                    pass

    return dst_main


def run_subprocess(
    cmd: List[str],
    timeout: int = 45,
) -> Tuple[int, str, str]:
    """
    Harici sistem komutlarını zaman aşımı ve karakter kodlaması korumasıyla çalıştırır.
    Dönüş: (returncode, stdout, stderr)
    """
    creation_flags = 0
    if get_os_type() == "windows" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        creation_flags = subprocess.CREATE_NO_WINDOW

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=creation_flags,
        )
    except FileNotFoundError:
        return (-1, "", f"Komut bulunamadı: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return (-2, "", f"Komut zaman aşımına uğradı ({timeout}s): {' '.join(cmd)}")
    except Exception as exc:
        return (-3, "", f"Komut çalıştırma hatası: {exc}")

    stdout = _decode_bytes(proc.stdout)
    stderr = _decode_bytes(proc.stderr)
    return (proc.returncode, stdout, stderr)


def _decode_bytes(raw: bytes) -> str:
    """Komut çıktısını UTF-8 veya yerel sistem kodlamasıyla güvenle metne çevirir."""
    if not raw:
        return ""
    for encoding in ("utf-8", "utf-8-sig", "cp1254", "cp857", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")
