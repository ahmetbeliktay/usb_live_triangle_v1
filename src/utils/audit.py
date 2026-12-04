"""İşlem günlüğü (audit.log) ve SHA-256 dosya bütünlük doğrulaması."""

import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, List


class AuditLogger:
    """Programın tüm adımlarını, uyarılarını ve operatör bilgisini kaydeder."""

    def __init__(self, log_file: Path, verbose: bool = True) -> None:
        self.log_file = log_file
        self.verbose = verbose
        self.entries: List[Dict[str, str]] = []
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def _write(self, level: str, message: str) -> None:
        ts = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {message}"
        self.entries.append({"timestamp": ts, "level": level, "message": message})
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if self.verbose:
            print(line)

    def info(self, message: str) -> None:
        """Bilgi kaydı ekler."""
        self._write("INFO", message)

    def warning(self, message: str) -> None:
        """Uyarı kaydı ekler."""
        self._write("WARN", message)

    def error(self, message: str) -> None:
        """Hata kaydı ekler."""
        self._write("ERROR", message)


def compute_sha256(file_path: Path) -> str:
    """Tek bir dosyanın SHA-256 özetini hesaplar."""
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha.update(chunk)
    return sha.hexdigest()


def generate_sha256_manifest(output_dir: Path, manifest_name: str = "hashes.sha256") -> Path:
    """
    Çıktı klasöründeki tüm üretilmiş dosyalar için SHA-256 bütünlük listesi oluşturur.
    Manifest dosyasının kendisi hesaplamaya dahil edilmez.
    """
    manifest_path = output_dir / manifest_name
    lines: List[str] = []

    all_files = sorted(
        p for p in output_dir.rglob("*")
        if p.is_file() and p.resolve() != manifest_path.resolve()
    )

    for file_path in all_files:
        rel_path = file_path.relative_to(output_dir).as_posix()
        digest = compute_sha256(file_path)
        lines.append(f"{digest}  {rel_path}")

    with open(manifest_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))

    return manifest_path
