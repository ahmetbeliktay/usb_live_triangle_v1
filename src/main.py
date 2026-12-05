#!/usr/bin/env python3
"""
USB Canlı Sistem ve Tarayıcı Triage Aracı — Ana CLI Giriş Noktası.

Yalnızca yetkili inceleme ve açık kullanıcı rızası ile çalışır.
Şifre, çerez, oturum belirteci veya kimlik bilgisi toplamaz.
"""

import argparse
import socket
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Çalışma dizininden bağımsız olarak src/ dizinini sys.path içine güvenli biçimde ekle
SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.append(str(PROJECT_ROOT))

# Minimum Python sürümü kontrolü (3.9+)
if sys.version_info < (3, 9):
    sys.stderr.write(
        f"HATA: Bu araç Python 3.9 veya üzeri gerektirir "
        f"(mevcut sürüm: {sys.version_info.major}.{sys.version_info.minor}).\n"
    )
    sys.exit(1)

try:
    from src import __version__ as APP_VERSION
except ImportError:
    APP_VERSION = "1.0.0"

from collectors.browsers import collect_browser_data
from collectors.cookie_metadata import collect_cookie_metadata
from collectors.extended_artifacts import collect_extended_artifacts
from collectors.live_system import collect_live_system_data
from collectors.logs import collect_system_logs
from collectors.system_artifacts import collect_system_artifacts
from reporting.csv_exporter import export_all_csv
from reporting.html_report import generate_html_report
from utils.audit import AuditLogger, generate_sha256_manifest
from utils.system import get_os_type, get_project_root, is_admin, sanitize_filename

CONSENT_KEYWORD = "EVET"
LINE_SEP = "=" * 72
SUB_SEP = "-" * 72


def configure_console_encoding() -> None:
    """Windows dahil tüm terminallerde UTF-8 Türkçe çıktının sorunsuz yazılmasını sağlar."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _non_negative_int(value: str) -> int:
    """Argparse için 0 veya pozitif tam sayı doğrulayıcısı."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Geçerli bir tam sayı girilmelidir: {value}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("Değer negatif olamaz (tüm kayıtlar için 0 girin).")
    return parsed


def _positive_int(value: str) -> int:
    """Argparse için 1 veya üzeri tam sayı doğrulayıcısı."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Geçerli bir tam sayı girilmelidir: {value}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("Değer en az 1 olmalıdır.")
    return parsed


def build_arg_parser() -> argparse.ArgumentParser:
    """CLI argüman ayrıştırıcısını oluşturur."""
    parser = argparse.ArgumentParser(
        prog="usb-triage",
        description=(
            "USB Canlı Sistem ve Tarayıcı Triage Aracı — "
            "Yetkili ve açık rızalı kullanım için çapraz platform ön inceleme aracı."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Örnekler:\n"
            "  python src/main.py\n"
            "  python src/main.py --operator \"Ahmet Yılmaz\" --case \"INC-2026-01\" --days 14\n"
            "  python src/main.py --all-users --days 0 --max-rows 2000\n"
            "  python src/main.py --no-logs --output D:\\triage_cikti\n"
        ),
    )
    parser.add_argument(
        "--operator",
        type=str,
        default="",
        help="İşlemi gerçekleştiren yetkili kişi adı (verilmezse interaktif olarak sorulur).",
    )
    parser.add_argument(
        "--case",
        type=str,
        default="",
        help="Opsiyonel vaka veya referans kodu (örn. INC-2026-001).",
    )
    parser.add_argument(
        "--days",
        type=_non_negative_int,
        default=0,
        help="Son kaç günün kayıtlarının alınacağı (varsayılan: 0 / tüm mevcut kayıtlar).",
    )
    parser.add_argument(
        "--max-rows",
        type=_non_negative_int,
        default=0,
        help="Profil veya log kanalı başına maksimum kayıt limiti (varsayılan: 0 / sınırsız).",
    )
    parser.add_argument(
        "--all-users",
        action="store_true",
        help="Sistemdeki tüm kullanıcı profillerini tara (yönetici/root yetkisi gerektirebilir).",
    )
    parser.add_argument(
        "--no-browsers",
        action="store_true",
        help="Tarayıcı gezinme ve indirme geçmişi toplamayı atla (ayrı çerez metadata seçeneğini etkilemez).",
    )
    parser.add_argument(
        "--cookie-metadata",
        action="store_true",
        help=(
            "Ayrı açık onaydan sonra yalnızca tarayıcı çerezlerinin alan adı/sayım/Secure/HttpOnly/SameSite metadata'sını denetle; "
            "çerez adı, değeri veya oturum belirteci okunmaz."
        ),
    )
    parser.add_argument(
        "--cookie-metadata-consent-confirm",
        type=str,
        default="",
        help=(
            "Önceden alınmış kapsamlı onayla otomasyon için yalnızca COOKIE-METADATA değeri kabul edilir; "
            "--cookie-metadata, --operator ve --consent-confirm EVET ile birlikte gerekir."
        ),
    )
    parser.add_argument(
        "--no-logs",
        action="store_true",
        help="İşletim sistemi olay günlüklerini toplamayı atla.",
    )
    parser.add_argument(
        "--no-live",
        action="store_true",
        help="Canlı sistem verilerini (sistem özeti, çalışan işlemler, ağ bağlantıları) atla.",
    )
    parser.add_argument(
        "--no-artifacts",
        action="store_true",
        help="Ek sistem artifaktlarını (USB geçmişi, başlangıç, yazılımlar, eklentiler, son dosyalar, DNS, kullanıcılar) atla.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="",
        help="Özel çıktı kök dizini (varsayılan: proje/USB kökündeki output/ klasörü).",
    )
    parser.add_argument(
        "--consent-confirm",
        type=str,
        default="",
        help=(
            "Komut satırı rıza onayı. Yalnızca açıkça 'EVET' verilirse ve --operator doluysa "
            "interaktif rıza sorusunu atlar."
        ),
    )
    return parser


def print_banner_and_scope(args: argparse.Namespace) -> None:
    """Başlık, sürüm ve gizlilik/kapsam özetini ekrana yazdırır."""
    os_type = get_os_type().upper()
    hostname = socket.gethostname()
    days_label = f"Son {args.days} gün" if args.days > 0 else "Tüm mevcut kayıtlar (tarih sınırı yok)"
    max_rows_label = str(args.max_rows) if args.max_rows > 0 else "Sınırsız (tüm mevcut kayıtlar)"

    active_modules: List[str] = []
    if not args.no_live:
        active_modules.append("Canlı Sistem")
    if not args.no_browsers:
        active_modules.append("Tarayıcı Geçmişi/İndirmeler")
    if args.cookie_metadata:
        active_modules.append("Çerez Güvenlik Metadata (ayrı rıza gerekir)")
    if not args.no_logs:
        active_modules.append("Sistem Olay Günlükleri")
    if not args.no_artifacts:
        active_modules.append("Sistem Artifaktları (USB, Başlangıç, Yazılım, DNS, Kullanıcılar)")

    modules_text = ", ".join(active_modules) if active_modules else "Hiçbiri (tüm modüller devre dışı)"

    print(LINE_SEP)
    print(f"  USB CANLI SİSTEM VE TARAYICI TRİAGE ARACI  v{APP_VERSION}")
    print(LINE_SEP)
    print(f"  Cihaz Adı        : {hostname}")
    print(f"  İşletim Sistemi  : {os_type}")
    print(f"  Tarih Filtresi   : {days_label}")
    print(f"  Maks. Kayıt/Kaynak: {max_rows_label}")
    print(f"  Aktif Modüller   : {modules_text}")
    print(f"  Kullanıcı Kapsamı: {'Tüm kullanıcı profilleri' if args.all_users else 'Yalnızca mevcut kullanıcı'}")
    print(SUB_SEP)
    print("  KAPSAM VE GİZLİLİK BİLDİRİMİ:")
    print("  • Bu araç yalnızca yetkili inceleme ve açık kullanıcı rızası ile çalışır.")
    print("  • Çerez adı/değeri, oturum belirteci veya kimlik bilgisi KESİNLİKLE toplanmaz.")
    print("  • İsteğe bağlı çerez denetimi yalnızca alan adı ve güvenlik sayımlarını, ayrı rızayla inceler.")
    print("  • Veriler yalnızca salt-okunur biçimde incelenir; sistemde değişiklik yapılmaz.")
    print("  • Dış ağa veri gönderilmez; tüm raporlar yerel çıktı klasörüne kaydedilir.")
    print(LINE_SEP)


def check_privileges(all_users: bool) -> bool:
    """Yönetici yetkisini kontrol eder ve yetkisiz durumda kullanıcıyı uyarır."""
    admin_flag = is_admin()
    if admin_flag:
        print("[OK] Yönetici (Administrator / root) yetkisi tespit edildi.")
    else:
        print("[UYARI] Program yönetici (Administrator / root) yetkisi olmadan çalışıyor.")
        print("        Bazı olay günlükleri (özellikle Windows Security logları) eksik kalabilir.")
        if all_users:
            print("        --all-users seçeneği için diğer kullanıcı profillerine erişim kısıtlanabilir.")
        print("        İsterseniz mevcut yetkilerle devam edebilir veya yönetici olarak yeniden başlatabilirsiniz.")
    print(SUB_SEP)
    return admin_flag


def obtain_consent_and_operator(
    args: argparse.Namespace,
    admin_flag: bool,
) -> Optional[Tuple[str, str]]:
    """
    Operatör adını ve açık kullanıcı rızasını doğrular.
    Rıza onaylanmazsa None döner (hiçbir dosya oluşturulmaz).
    """
    cli_operator = (args.operator or "").strip()
    cli_consent = (args.consent_confirm or "").strip()

    # Otomatik onay yalnızca --consent-confirm "EVET" VE --operator dolu ise kabul edilir
    if cli_consent == CONSENT_KEYWORD and cli_operator:
        consent_text = (
            f"Açık kullanıcı rızası komut satırı parametresi (--consent-confirm {CONSENT_KEYWORD}) "
            f"ile onaylandı. Yetkili operatör: {cli_operator}."
        )
        print(f"[ONAY] Operatör: {cli_operator}")
        print(f"[ONAY] Rıza onayı komut satırı üzerinden alındı (--consent-confirm {CONSENT_KEYWORD}).")
        return cli_operator, consent_text

    if cli_consent and cli_consent != CONSENT_KEYWORD:
        print(
            f"[UYARI] --consent-confirm parametresi için yalnızca '{CONSENT_KEYWORD}' değeri geçerlidir. "
            "İnteraktif onay adımına geçiliyor."
        )
    elif cli_consent == CONSENT_KEYWORD and not cli_operator:
        print(
            f"[UYARI] --consent-confirm {CONSENT_KEYWORD} kullanımı için --operator bilgisi de zorunludur. "
            "İnteraktif onay adımına geçiliyor."
        )

    # İnteraktif operatör adı ve açık rıza alma
    operator_name = cli_operator
    try:
        while not operator_name:
            entered = input("İşlemi gerçekleştiren yetkili (Operatör) adı: ").strip()
            if not entered:
                print("Operatör adı boş bırakılamaz. Çıkmak için Ctrl+C tuşlarına basabilirsiniz.")
                continue
            operator_name = entered

        print()
        print("AÇIK RIZA ONAYI:")
        print(
            f"  '{operator_name}' olarak bu cihaz üzerinde yukarıda belirtilen kapsamda "
            "yetkili triage verisi toplanmasına açık rıza veriyor musunuz?"
        )
        if not admin_flag:
            print("  (Not: Yönetici yetkisi olmadan devam edeceksiniz.)")

        answer = input(
            f"Onaylamak ve devam etmek için büyük harfle {CONSENT_KEYWORD} yazın (iptal için Enter): "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        print("\n[İPTAL] Kullanıcı girişi alınamadı veya işlem kesildi. Hiçbir dosya oluşturulmadı.")
        return None

    if answer != CONSENT_KEYWORD:
        print("[İPTAL] Açık rıza onaylanmadı. İşlem sonlandırıldı, hiçbir dosya oluşturulmadı.")
        return None

    consent_text = (
        f"Açık kullanıcı rızası interaktif onay ile ('{CONSENT_KEYWORD}') alındı. "
        f"Yetkili operatör: {operator_name}."
    )
    return operator_name, consent_text


def create_run_directories(
    output_arg: str,
    hostname: str,
    started_dt: datetime,
) -> Tuple[Path, Path]:
    """Çıktı kök klasörü altında zaman damgalı çalışma klasörü ve csv/ alt klasörünü oluşturur."""
    output_root = Path(output_arg).expanduser().resolve() if output_arg else (get_project_root() / "output")
    safe_host = sanitize_filename(hostname, fallback="unknown_host")
    folder_name = f"{safe_host}_{started_dt.strftime('%Y-%m-%d_%H-%M-%S')}"
    run_dir = output_root / folder_name
    csv_dir = run_dir / "csv"
    csv_dir.mkdir(parents=True, exist_ok=True)
    return run_dir, csv_dir


def obtain_cookie_metadata_consent(args: argparse.Namespace) -> bool:
    """Çerez metadata modülü için genel rızadan ayrı, kapsamı açık bir onay alır."""
    if not args.cookie_metadata:
        return False

    keyword = "COOKIE-METADATA"
    cli_keyword = (args.cookie_metadata_consent_confirm or "").strip()
    if cli_keyword == keyword and (args.operator or "").strip() and (args.consent_confirm or "").strip() == CONSENT_KEYWORD:
        print("[ONAY] Çerez metadata kapsamı ayrıca komut satırında onaylandı.")
        return True

    if cli_keyword:
        print(
            f"[UYARI] Otomasyon için --cookie-metadata-consent-confirm {keyword}, --operator ve "
            f"--consent-confirm {CONSENT_KEYWORD} birlikte verilmelidir. İnteraktif kapsam onayına geçiliyor."
        )

    print()
    print("AYRI ÇEREZ METADATA RIZASI:")
    print("  Yalnızca Chromium tabanlı tarayıcılar ve Firefox'ta alan adı başına çerez sayısı,")
    print("  oturum/süresi dolmuş çerez sayısı ve Secure/HttpOnly/SameSite güvenlik sayımları incelenir.")
    print("  Çerez adları, yolları, içerikleri, şifreli değerleri ve oturum belirteçleri sorgulanmaz.")
    try:
        answer = input(f"Bu sınırlı metadata denetimine ayrıca izin vermek için {keyword} yazın (atlamak için Enter): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n[ATLANDI] Çerez metadata rızası alınamadı; yalnızca bu modül çalıştırılmayacak.")
        return False
    if answer != keyword:
        print("[ATLANDI] Çerez metadata rızası verilmedi; diğer seçili modüller devam edebilir.")
        return False
    return True


def print_summary(
    hostname: str,
    operator_name: str,
    case_id: str,
    days_label: str,
    data: Dict[str, Any],
    csv_files: List[Path],
    run_dir: Path,
    report_path: Path,
    audit_path: Path,
    manifest_path: Path,
) -> None:
    """İşlem sonunda özet sonuç tablosunu ve üretilen dosya yollarını ekrana yazdırır."""
    sys_info = data.get("system_info") or {}
    os_summary = sys_info.get("os_platform") or get_os_type().upper()

    rows = [
        ("Bilgisayar Adı", hostname),
        ("İşletim Sistemi", os_summary),
        ("Operatör", operator_name),
        ("Vaka / Referans Kodu", case_id or "Belirtilmedi"),
        ("Tarih Filtresi", days_label),
        ("Tespit Edilen Tarayıcı Profili", str(len(data.get("detected_profiles", [])))),
        ("Tarayıcı Geçmişi Kaydı", str(len(data.get("browser_history", [])))),
        ("İndirme Geçmişi Kaydı", str(len(data.get("browser_downloads", [])))),
        ("Çerez Güvenlik Metadata Alan Adı", str(len(data.get("browser_cookie_metadata", [])))),
        ("Sistem Olay Günlüğü Kaydı", str(len(data.get("system_logs", [])))),
        ("Çalışan İşlem (Process)", str(len(data.get("processes", [])))),
        ("Aktif Ağ Bağlantısı", str(len(data.get("network_connections", [])))),
        ("USB Bağlantı Geçmişi", str(len(data.get("usb_history", [])))),
        ("Başlangıç & Zamanlı Görev", str(len(data.get("startup_items", [])))),
        ("Kurulu Yazılım", str(len(data.get("installed_software", [])))),
        ("Tarayıcı Eklentisi", str(len(data.get("browser_extensions", [])))),
        ("Son Açılan Dosya", str(len(data.get("recent_files", [])))),
        ("DNS Önbelleği Kaydı", str(len(data.get("dns_cache", [])))),
        ("Kullanıcı Hesabı", str(len(data.get("user_accounts", [])))),
        ("Wi-Fi Profili (SSID)", str(len(data.get("wifi_profiles", [])))),
        ("ARP & Ağ Paylaşımı", str(len(data.get("arp_table", [])) + len(data.get("network_shares", [])))),
        ("Disk & Bölüm", str(len(data.get("disk_volumes", [])))),
        ("Sistem Servisi", str(len(data.get("system_services", [])))),
        ("Prefetch & Kabuk İzleri", str(len(data.get("prefetch_files", [])) + len(data.get("shell_history", [])))),
        ("Güvenlik Durumu", str(len(data.get("security_status", [])))),
        ("Üretilen CSV Dosyası", str(len(csv_files))),
    ]

    print()
    print(LINE_SEP)
    print("  TRİAGE İŞLEMİ TAMAMLANDI — ÖZET SONUÇ TABLOSU")
    print(LINE_SEP)
    for label, value in rows:
        print(f"  {label:<32}: {value}")
    print(SUB_SEP)
    print(f"  Çıktı Klasörü         : {run_dir}")
    print(f"  HTML Rapor            : {report_path}")
    print(f"  İşlem Günlüğü (Audit) : {audit_path}")
    print(f"  SHA-256 Manifesti     : {manifest_path}")
    print(LINE_SEP)
    print("  İpucu: HTML raporu tarayıcıda açıp 'PDF Olarak Yazdır' düğmesiyle PDF alabilirsiniz.")
    print(LINE_SEP)


def main(argv: Optional[List[str]] = None) -> int:
    """Ana triage iş akışını uçtan uca çalıştırır."""
    configure_console_encoding()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # 1. Başlık ve kapsam özeti
    print_banner_and_scope(args)

    # 2. Yönetici yetkisi kontrolü
    admin_flag = check_privileges(all_users=args.all_users)

    # 3. Açık rıza onayı ve operatör bilgisi (onaylanmazsa hiçbir dosya oluşturulmaz)
    consent_result = obtain_consent_and_operator(args, admin_flag=admin_flag)
    if consent_result is None:
        return 1
    operator_name, consent_text = consent_result
    cookie_metadata_enabled = obtain_cookie_metadata_consent(args)
    if cookie_metadata_enabled:
        consent_text += " Ayrı rıza: sınırlı tarayıcı çerez güvenlik metadata denetimi (ad/değer/oturum belirteci hariç)."

    case_id = (args.case or "").strip()
    effective_days: Optional[int] = None if args.days == 0 else args.days
    days_label = f"Son {args.days} gün" if args.days > 0 else "Tümü"
    hostname = socket.gethostname()

    # 4. Çıktı klasörlerini oluştur
    started_dt = datetime.now().astimezone()
    started_at = started_dt.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    try:
        run_dir, csv_dir = create_run_directories(args.output, hostname, started_dt)
    except Exception as exc:
        sys.stderr.write(f"[HATA] Çıktı klasörü oluşturulamadı: {exc}\n")
        return 1

    # 5. AuditLogger başlat ve oturum bilgilerini kaydet
    audit_path = run_dir / "audit.log"
    audit = AuditLogger(audit_path, verbose=True)
    audit.info(f"USB Canlı Triage Aracı v{APP_VERSION} başlatıldı.")
    audit.info(f"Operatör: {operator_name}")
    audit.info(f"Vaka / Referans Kodu: {case_id or 'Belirtilmedi'}")
    audit.info(f"Rıza Durumu: {consent_text}")
    max_rows_label = str(args.max_rows) if args.max_rows > 0 else "sınırsız"
    audit.info(
        f"Parametreler: days={args.days} ({days_label}), max_rows={args.max_rows} ({max_rows_label}), "
        f"all_users={args.all_users}, no_live={args.no_live}, "
        f"no_browsers={args.no_browsers}, cookie_metadata={cookie_metadata_enabled}, "
        f"no_logs={args.no_logs}, no_artifacts={args.no_artifacts}"
    )
    audit.info(f"Çıktı klasörü: {run_dir}")
    if not admin_flag:
        audit.warning(
            "Araç yönetici (Administrator/root) yetkisi olmadan çalışıyor; "
            "bazı sistem günlükleri veya kullanıcı profilleri eksik kalabilir."
        )

    # 6. Seçili veri toplayıcılarını çalıştır
    data: Dict[str, Any] = {
        "system_info": {},
        "browser_history": [],
        "browser_downloads": [],
        "browser_cookie_metadata": [],
        "detected_profiles": [],
        "system_logs": [],
        "processes": [],
        "network_connections": [],
        "usb_history": [],
        "startup_items": [],
        "installed_software": [],
        "browser_extensions": [],
        "recent_files": [],
        "dns_cache": [],
        "user_accounts": [],
        "wifi_profiles": [],
        "arp_table": [],
        "network_shares": [],
        "disk_volumes": [],
        "system_services": [],
        "prefetch_files": [],
        "shell_history": [],
        "security_status": [],
    }

    if not args.no_live:
        try:
            live_data = collect_live_system_data(audit)
            data["system_info"] = live_data.get("system_info", {})
            data["processes"] = live_data.get("processes", [])
            data["network_connections"] = live_data.get("network_connections", [])
        except Exception as exc:
            audit.error(f"Canlı sistem verisi toplanırken beklenmeyen hata oluştu: {exc}")
    else:
        audit.info("Canlı sistem verisi toplama atlandı (--no-live).")

    if not args.no_browsers:
        try:
            browser_data = collect_browser_data(
                audit=audit,
                days=effective_days,
                max_rows_per_profile=args.max_rows,
                all_users=args.all_users,
            )
            data["browser_history"] = browser_data.get("history", [])
            data["browser_downloads"] = browser_data.get("downloads", [])
            data["detected_profiles"] = browser_data.get("detected_profiles", [])
        except Exception as exc:
            audit.error(f"Tarayıcı verileri toplanırken beklenmeyen hata oluştu: {exc}")
    else:
        audit.info("Tarayıcı geçmişi ve indirme toplama atlandı (--no-browsers).")

    if cookie_metadata_enabled:
        try:
            data["browser_cookie_metadata"] = collect_cookie_metadata(
                audit=audit,
                all_users=args.all_users,
                max_rows_per_profile=args.max_rows,
            )
        except Exception as exc:
            audit.error(f"Çerez güvenlik metadata denetimi sırasında beklenmeyen hata oluştu: {exc}")
    elif args.cookie_metadata:
        audit.info("Çerez metadata denetimi ayrı ve kapsamlı rıza alınmadığı için atlandı.")

    if not args.no_logs:
        try:
            data["system_logs"] = collect_system_logs(
                audit=audit,
                days=effective_days,
                max_per_source=args.max_rows,
            )
        except Exception as exc:
            audit.error(f"Sistem olay günlükleri toplanırken beklenmeyen hata oluştu: {exc}")
    else:
        audit.info("İşletim sistemi olay günlükleri toplama atlandı (--no-logs).")

    if not args.no_artifacts:
        try:
            artifacts = collect_system_artifacts(audit=audit, all_users=args.all_users)
            for key, val in artifacts.items():
                data[key] = val
            ext_artifacts = collect_extended_artifacts(audit=audit, all_users=args.all_users)
            for key, val in ext_artifacts.items():
                data[key] = val
        except Exception as exc:
            audit.error(f"Ek sistem artifaktları toplanırken beklenmeyen hata oluştu: {exc}")
    else:
        audit.info("Ek sistem artifaktları toplama atlandı (--no-artifacts).")

    # 7. CSV ve HTML raporlarını üret
    csv_files: List[Path] = []
    try:
        csv_files = export_all_csv(csv_dir, data, audit)
    except Exception as exc:
        audit.error(f"CSV dışa aktarma sırasında hata oluştu: {exc}")

    finished_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    metadata: Dict[str, Any] = {
        "version": APP_VERSION,
        "operator": operator_name,
        "case_id": case_id,
        "consent_text": consent_text,
        "days_filter": args.days,
        "started_at": started_at,
        "finished_at": finished_at,
        "output_dir": str(run_dir),
    }

    report_path = run_dir / "report.html"
    audit.info(f"HTML rapor oluşturuluyor: {report_path.name}")
    try:
        generate_html_report(report_path, data, metadata, audit.entries)
        audit.info(f"HTML rapor oluşturuldu: {report_path}")
    except Exception as exc:
        audit.error(f"HTML rapor oluşturulurken hata oluştu: {exc}")

    # 8. SHA-256 bütünlük manifestini oluştur
    # Önemli: audit.log dosyası manifeste dahil edildiği için bu adımdan sonra audit'e yazılmaz.
    audit.info("Tüm çıktılar için SHA-256 bütünlük manifesti (hashes.sha256) hesaplanıyor.")
    manifest_path = generate_sha256_manifest(run_dir)

    # 9. Özet sonuç tablosunu ekrana yazdır
    print_summary(
        hostname=hostname,
        operator_name=operator_name,
        case_id=case_id,
        days_label=days_label,
        data=data,
        csv_files=csv_files,
        run_dir=run_dir,
        report_path=report_path,
        audit_path=audit_path,
        manifest_path=manifest_path,
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[İPTAL] İşlem kullanıcı tarafından kesildi.")
        sys.exit(130)
