#!/usr/bin/env bash
set -euo pipefail

# Türkçe UTF-8 çıktıyı garanti altına al ve USB'ye __pycache__ yazılmasını önle
export PYTHONIOENCODING="utf-8"
export PYTHONDONTWRITEBYTECODE="1"

# Scriptin bulunduğu gerçek dizini tespit et
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAIN_SCRIPT="${SCRIPT_DIR}/src/main.py"

if [[ ! -f "${MAIN_SCRIPT}" ]]; then
    echo "[HATA] Ana program dosyası bulunamadı: ${MAIN_SCRIPT}" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "========================================================================" >&2
    echo "[HATA] Sistemde 'python3' yorumlayıcısı bulunamadı!" >&2
    echo "========================================================================" >&2
    echo "Bu aracı çalıştırmak için Python 3.9 veya üzeri gereklidir." >&2
    echo "  - Debian/Ubuntu : sudo apt update && sudo apt install -y python3" >&2
    echo "  - Fedora/RHEL   : sudo dnf install -y python3" >&2
    echo "  - macOS         : xcode-select --install veya https://www.python.org" >&2
    echo "========================================================================" >&2
    exit 1
fi

exec python3 "${MAIN_SCRIPT}" "$@"
