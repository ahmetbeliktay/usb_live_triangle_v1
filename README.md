# USB Canlı Sistem ve Tarayıcı Triage Aracı

Taşınabilir (USB bellek üzerinden çalışabilen), **sıfır harici bağımlılığa sahip** ve **çapraz platform** (Windows, Linux, macOS) bir canlı sistem ve tarayıcı ön inceleme (triage) aracıdır. Yalnızca Python 3.9+ standart kütüphanesi ile çalışır; hedef sisteme kurulum gerektirmez, dış ağa veri göndermez ve toplanan verileri Excel uyumlu CSV dosyaları, offline etkileşimli HTML rapor ve SHA-256 bütünlük manifesti ile dışa aktarır.

---

## Temel Özellikler

- **Sıfır Harici Bağımlılık:** Yalnızca Python 3.9+ standart kütüphanesi kullanılır (`pip install` gerekmez).
- **Çapraz Platform Desteği:** Windows, Linux ve macOS ortamlarında tek kod tabanı ile çalışır.
- **Taşınabilir USB Çalışma:** Windows'ta `runtime/python-win/` klasörüne yerleştirilen Embeddable Python ile sistemde Python kurulu olmasa dahi doğrudan USB bellekten çalışır.
- **Açık Rıza ve İşlem Günlüğü (Audit Trail):** Kullanıcıdan açık rıza onayı ve yetkili operatör adı alınmadan hiçbir veri toplanmaz ve dosya oluşturulmaz. Tüm adımlar `audit.log` dosyasına kaydedilir.
- **Tarayıcı Gezinme ve İndirme Geçmişi:** Chrome, Edge, Brave, Opera/Opera GX, Chromium, Firefox ve (macOS üzerinde) Safari profillerindeki gezinme geçmişi ve indirmeleri geçici kopya üzerinden salt-okunur olarak okur (tarayıcı açık/kilitli olsa dahi `-wal`/`-shm` dosyalarıyla birlikte güvenli kopyalama yapar).
- **İsteğe Bağlı Çerez Güvenlik Metadata Denetimi:** Yalnızca `--cookie-metadata` seçeneği ve ayrı açık onayla Chromium tabanlı tarayıcılar ile Firefox'ta alan adı başına sayım, oturum/süresi dolmuş çerez sayısı ve `Secure`/`HttpOnly`/`SameSite` güvenlik sayıları raporlanır. Çerez adları, yolları, içerikleri, şifreli değerleri ve oturum belirteçleri sorgulanmaz veya dışa aktarılmaz.
- **İşletim Sistemi Olay Günlükleri:**
  - **Windows:** `wevtutil` üzerinden `System`, `Application`, `Security` ve `Microsoft-Windows-PowerShell/Operational` kanalları.
  - **Linux:** `journalctl` (JSON çıktı) veya yedek olarak `/var/log/syslog`, `/var/log/auth.log`, `/var/log/messages`.
  - **macOS:** Unified Logging (`log show`) veya yedek olarak `/var/log/system.log`.
- **Canlı Sistem Verileri:** Bilgisayar adı, işletim sistemi, yerel IP adresleri, yetki düzeyi, o anda çalışan işlemler (`tasklist` / `ps`) ve aktif ağ bağlantıları (`netstat` / `ss` / `lsof`).
- **Ek Sistem Artifaktları (Salt-Okunur):** USB cihaz bağlantı geçmişi (`USBSTOR` / `sysfs` / `SPUSBDataType`), başlangıç programları ve zamanlanmış görevler, kurulu yazılımlar ve tarayıcı eklentileri, son açılan dosyalar, DNS önbelleği / `hosts` kayıtları, yerel kullanıcı hesapları, Wi-Fi profilleri *(yalnızca SSID, parola alınmaz)*, ARP tablosu, ağ paylaşımları, disk bölümleri, sistem servisleri, Windows Prefetch özeti, maskelenmiş terminal komut geçmişi ve güvenlik duvarı/antivirüs durumu.
- **Offline Etkileşimli HTML Rapor + CSV:** Dış CDN veya internet bağlantısı gerektirmeyen, sekmeli, anlık aramalı, XSS korumalı tek dosya HTML rapor (`report.html`) ve UTF-8 BOM (`utf-8-sig`) kodlamalı Excel uyumlu CSV dosyaları.
- **SHA-256 Bütünlük Doğrulaması:** Üretilen tüm çıktı dosyaları (CSV, HTML rapor ve `audit.log`) için otomatik `hashes.sha256` manifesti oluşturulur.

---

## Gizlilik ve Güvenlik Kapsamı

> **ÖNEMLİ:** Bu araç yalnızca **yetkili sistem incelemesi**, olay müdahalesi (incident response) veya cihaz sahibinin **açık rızası** bulunan durumlarda kullanılmak üzere tasarlanmıştır.

- **Çerez adı/değeri, oturum belirteci veya kimlik bilgisi KESİNLİKLE toplanmaz.** İsteğe bağlı metadata denetimi yalnızca alan adı ve güvenlik sayımlarını okur.
- Tarayıcı geçmişi/indirme veritabanları geçici kopya üzerinden salt-okunur okunur. İsteğe bağlı çerez metadata denetimi ise orijinal SQLite dosyasını `mode=ro&immutable=1` ile açar; kopyalama/yazma yapmaz ve çerez kayıtlarının ad/değer sütunlarına başvurmaz. Tarayıcı açıkken bu salt-okunur denetim WAL'deki son değişiklikleri içermeyebilir.
- Araç hiçbir dış sunucuya, internete veya üçüncü parti servise bağlantı açmaz.
- Açık rıza onaylanmadan hiçbir çıktı klasörü veya dosya oluşturulmaz.

---

## USB Belleğe Kurulum Rehberi (Windows Embeddable Python ile)

> **Hazır Paket Notu:** Bu proje klasöründe **Python 3.12.8 Windows Embeddable Package (64-bit)** sürümü `runtime\python-win\` altına hazır olarak yerleştirilmiştir. Tüm proje klasörünü (`runtime/`, `src/`, `run.bat`, `run.sh`, `README.md`) doğrudan USB belleğe kopyalayıp Python kurulu olmayan Windows bilgisayarlarda hemen `run.bat` ile çalıştırabilirsiniz.

İleride farklı bir Python sürümüyle güncellemek veya sıfırdan kurmak isterseniz şu adımları izleyebilirsiniz:

1. **Proje Klasörünü USB Belleğe Kopyalayın:**
   Bu projenin tüm dosyalarını (`runtime/`, `src/`, `run.bat`, `run.sh`, `README.md`) USB belleğinizde bir klasöre kopyalayın (örneğin `E:\usb_triage\`).

2. **Windows Embeddable Python İndirin:**
   - [https://www.python.org/downloads/windows/](https://www.python.org/downloads/windows/) adresine gidin.
   - Python **3.11.x** veya **3.12.x** (3.9 ve üzeri herhangi bir sürüm uygundur) altında **Windows embeddable package (64-bit)** `.zip` dosyasını indirin (örneğin `python-3.12.x-embed-amd64.zip`).

3. **`runtime\python-win\` Klasörüne Çıkarın:**
   - USB kök dizininde `runtime\python-win\` klasörünü oluşturun.
   - İndirdiğiniz `.zip` dosyasının tüm içeriğini bu klasöre çıkarın.
   - Çıkarma sonrası şu dosya yolunun mevcut olduğundan emin olun:
     ```text
     E:\usb_triage\
     ├── runtime\
     │   └── python-win\
     │       ├── python.exe
     │       ├── python312.zip
     │       ├── python312._pth
     │       └── ...
     ├── src\
     │   └── main.py
     ├── run.bat
     ├── run.sh
     └── README.md
     ```

4. **Çalışmayı Doğrulayın:**
   - Komut İstemi (CMD) veya PowerShell üzerinden USB klasörüne geçin ve şu komutu çalıştırın:
     ```bat
     run.bat --help
     ```
   - `run.bat`, öncelikli olarak `runtime\python-win\python.exe` dosyasını algılar; mevcut değilse sistemdeki `python` veya `py -3` yorumlayıcısına geçer.
   - Araç sıfır dış bağımlılıkla çalıştığı ve `src/main.py` kendi `sys.path` ayarını yaptığı için `python3XX._pth` dosyasında ek bir değişiklik yapmanız gerekmez.

---

## Kullanım Örnekleri

### Windows

```bat
:: 1. İnteraktif kullanım (operatör adı ve açık rıza ekrandan sorulur)
run.bat

:: 2. Operatör ve vaka kodu belirterek son 14 günün kayıtlarını toplama
run.bat --operator "Ahmet Yılmaz" --case "INC-2026-042" --days 14

:: 3. Tüm kullanıcı profillerini ve tüm tarih aralığını tarama (Yönetici CMD ile önerilir)
run.bat --all-users --days 0 --max-rows 2000

:: 4. Yalnızca canlı sistem ve tarayıcı verilerini toplama (sistem loglarını atlama)
run.bat --no-logs --output "E:\vaka_ciktilari"

:: 5. Çerez içeriğine dokunmadan, ek metadata onayıyla güvenlik özeti
run.bat --cookie-metadata --operator "Ahmet Yılmaz" --case "INC-2026-042"

:: 6. Önceden yazılı genel ve çerez metadata onayı bulunan otomasyon
run.bat --operator "Olay Müdahale Ekibi" --case "INC-2026-042" --consent-confirm EVET --cookie-metadata --cookie-metadata-consent-confirm COOKIE-METADATA

:: 7. Önceden yazılı genel onayı bulunan otomasyon/script senaryosu (çerez modülü olmadan)
run.bat --operator "Olay Müdahale Ekibi" --case "INC-2026-042" --days 7 --consent-confirm EVET
```

> **Windows Yönetici Yetkisi Notu:** `Security` olay günlüğünü ve diğer kullanıcı profillerini (`--all-users`) eksiksiz okuyabilmek için Komut İstemi veya PowerShell'i **Yönetici olarak çalıştır (Run as Administrator)** seçeneğiyle açmanız önerilir. Yönetici yetkisi olmadan da araç uyarı vererek çalışmaya devam edebilir.

### Linux ve macOS

İlk kullanımda çalıştırma izni verin:

```bash
chmod +x run.sh
```

Kullanım örnekleri:

```bash
# 1. İnteraktif çalıştırma
./run.sh

# 2. Operatör ve vaka kodu belirterek çalıştırma
./run.sh --operator "Ahmet Yılmaz" --case "INC-2026-042" --days 7

# 3. Root yetkisiyle tüm kullanıcı profillerini ve tam sistem loglarını toplama
sudo ./run.sh --all-users --days 14

# 4. Özel çıktı klasörüne yalnızca tarayıcı verilerini toplama
./run.sh --no-live --no-logs --output /Volumes/USB_TRIAGE/ciktilar

# 5. Çerez içeriği değil, yalnızca ek rıza sonrası güvenlik metadata özeti
./run.sh --cookie-metadata --operator "Ahmet Yılmaz"
```

> **macOS Notu:** Safari geçmişi (`~/Library/Safari/History.db`) ve bazı sistem dosyalarını okuyabilmek için kullandığınız Terminal uygulamasına **Sistem Ayarları → Gizlilik ve Güvenlik → Tam Disk Erişimi (Full Disk Access)** izni verilmiş olmalıdır.

---

## CLI Parametreleri

| Parametre | Varsayılan | Açıklama |
| :--- | :--- | :--- |
| `--operator <AD>` | *(interaktif)* | İşlemi gerçekleştiren yetkili operatör adı. Verilmezse ekrandan sorulur. |
| `--case <KOD>` | *(boş)* | Opsiyonel vaka veya referans kodu (rapor başlığında ve `audit.log` içinde yer alır). |
| `--days <N>` | `0` *(tümü)* | Son kaç günün kayıtlarının toplanacağı. Varsayılan `0` tarih filtresi olmadan tüm mevcut kayıtları toplar. |
| `--max-rows <N>` | `0` *(sınırsız)* | Her tarayıcı profili veya sistem log kanalı başına maksimum kayıt limiti (`0` = sınırsız, tüm mevcut kayıtlar). |
| `--all-users` | `Kapalı` | Sistemdeki tüm kullanıcı profillerini tarar (yönetici/root yetkisi gerektirebilir). |
| `--no-browsers` | `Kapalı` | Tarayıcı geçmişi ve indirme toplama modülünü atlar; ayrı seçilen çerez metadata denetimini etkilemez. |
| `--cookie-metadata` | `Kapalı` | Ayrı açık onay sonrası Chromium/Firefox'ta yalnızca alan adı başına çerez sayısı, oturum/süresi dolmuş sayısı ve `Secure`/`HttpOnly`/`SameSite` sayımlarını raporlar; ad/değer/oturum belirteci okunmaz. |
| `--cookie-metadata-consent-confirm COOKIE-METADATA` | *(kapalı)* | Önceden alınmış kapsamlı onayla otomasyon içindir; `--cookie-metadata`, `--operator` ve `--consent-confirm EVET` ile birlikte verildiğinde özel metadata istemini atlar. |
| `--no-logs` | `Kapalı` | İşletim sistemi olay günlükleri modülünü atlar. |
| `--no-live` | `Kapalı` | Canlı sistem özeti, çalışan işlemler ve ağ bağlantıları modülünü atlar. |
| `--no-artifacts` | `Kapalı` | Ek sistem artifaktları (USB geçmişi, başlangıç/görevler, yazılımlar, eklentiler, son dosyalar, DNS, kullanıcılar) modülünü atlar. |
| `--output <DİZİN>` | `<proje>/output` | Çıktıların kaydedileceği özel kök dizin. |
| `--consent-confirm EVET` | *(kapalı)* | Yalnızca değer açıkça `EVET` ve `--operator` dolu ise interaktif rıza sorusunu atlar. |

---

## Çıktı Klasör Yapısı

Her çalıştırmada `<output_root>/<HOSTNAME>_<YYYY-MM-DD_HH-MM-SS>/` biçiminde benzersiz bir klasör oluşturulur:

```text
output/
└── DESKTOP-ORNEK_2026-12-04_20-35-10/
    ├── report.html                   # Offline etkileşimli HTML rapor (PDF yazdırılabilir)
    ├── audit.log                     # Zaman damgalı işlem, rıza ve uyarı günlüğü
    ├── hashes.sha256                 # Tüm dosyaların SHA-256 bütünlük özetleri
    └── csv/
        ├── system_info.csv           # Sistem, işletim sistemi ve IP özeti
        ├── browser_history.csv       # Tarayıcı gezinme geçmişi
        ├── browser_downloads.csv     # Tarayıcı indirme geçmişi
        ├── browser_cookie_metadata.csv # Alan adı başına güvenli çerez metadata özeti (isteğe bağlı)
        ├── system_logs.csv           # İşletim sistemi olay günlükleri
        ├── processes.csv             # O anda çalışan işlemler
        ├── network_connections.csv   # Aktif ağ bağlantıları ve dinleyen portlar
        ├── usb_history.csv           # USB cihaz bağlantı geçmişi
        ├── startup_items.csv         # Başlangıç programları ve zamanlanmış görevler
        ├── installed_software.csv    # Kurulu yazılımlar
        ├── browser_extensions.csv    # Tarayıcı eklentileri
        ├── recent_files.csv          # Son açılan dosyalar
        ├── dns_cache.csv             # DNS önbelleği ve hosts kayıtları
        ├── user_accounts.csv         # Yerel kullanıcı hesapları ve yönetici grupları
        ├── wifi_profiles.csv         # Kayıtlı Wi-Fi ağ adları (yalnızca SSID)
        ├── arp_table.csv             # ARP tablosu (IP/MAC eşleşmeleri)
        ├── network_shares.csv        # Ağ paylaşımları ve eşlenen sürücüler
        ├── disk_volumes.csv          # Disk bölümleri ve kapasite bilgileri
        ├── system_services.csv       # İşletim sistemi servisleri
        ├── prefetch_files.csv        # Windows Prefetch çalıştırma izleri
        ├── shell_history.csv         # Terminal komut geçmişi (maskelenmiş)
        └── security_status.csv       # Güvenlik duvarı ve antivirüs durumu
```

---

## HTML Rapordan PDF Üretme

`report.html` tamamen offline çalışır ve yazdırma için özel `@media print` kuralları içerir:

1. Çıktı klasöründeki `report.html` dosyasını herhangi bir modern tarayıcıda (Chrome, Edge, Firefox, Safari) açın.
2. Raporun üst bölümündeki **"PDF Olarak Yazdır"** düğmesine tıklayın (veya `Ctrl+P` / macOS'ta `Cmd+P` kısayolunu kullanın).
3. Yazıcı/Hedef olarak **"PDF olarak kaydet (Save as PDF)"** seçeneğini belirleyin.
4. Yazdırma sırasında etkileşimli butonlar ve arama kutuları otomatik gizlenir; tüm sekmeler temiz başlıklarla alt alta tek bir PDF belgesine dönüştürülür.

---

## SHA-256 Bütünlük Doğrulama Rehberi

Toplanan delil/triage dosyalarının aktarım veya arşivleme sırasında değiştirilmediğini doğrulamak için çıktı klasörü içindeki `hashes.sha256` dosyasını kullanabilirsiniz.

### Windows (PowerShell)

Çıktı klasörünün içine girip aşağıdaki komutu çalıştırın:

```powershell
Get-Content .\hashes.sha256 | ForEach-Object {
    $parts = $_ -split '\s+', 2
    $expected = $parts[0].ToLower()
    $file = $parts[1]
    $actual = (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower()
    if ($actual -eq $expected) {
        Write-Host "[OK]   $file" -ForegroundColor Green
    } else {
        Write-Host "[HATA] $file (Beklenen: $expected, Gercek: $actual)" -ForegroundColor Red
    }
}
```

### Linux

```bash
cd output/<HOSTNAME>_<TARIH>/
sha256sum -c hashes.sha256
```

### macOS

```bash
cd output/<HOSTNAME>_<TARIH>/
shasum -a 256 -c hashes.sha256
```

---

## Lisans, Ticari Kullanım ve Sorumluluk Reddi

Bu proje **[Ticari Olmayan (Non-Commercial) Açık Kaynak Lisansı](LICENSE)** altında paylaşılmaktadır:

- **Kişisel ve Eğitim Amaçlı Kullanım:** Telif hakkı bildirimi ve kaynak gösterme (**Ahmet Beliktay**) şartıyla kişisel, akademik ve ticari olmayan araştırma amaçlı ücretsiz kullanılabilir, incelenebilir ve değiştirilebilir.
- **Ticari Kullanım:** Ticari kullanım, kurumsal dağıtım, ücretli olay müdahalesi/danışmanlık hizmetleri veya ticari lisans talepleri için telif hakkı sahibinden yazılı izin alınması zorunludur. İletişim: **ahmetx90@gmail.com**
- **Yetkili Kullanım ve Kötüye Kullanım Sorumluluk Reddi:**
  - Bu yazılım **yalnızca** kendi sahip olduğunuz sistemlerde veya cihaz sahibinin/kurumun **açık ve doğrulanabilir rızası** bulunan yetkili inceleme ve eğitim senaryolarında kullanılmak üzere geliştirilmiştir.
  - Yazılımın amacı dışında, izinsiz, gizli veya kötü niyetli kullanımı kesinlikle yasaktır.
  - Tüm yerel ve uluslararası mevzuata (KVKK, GDPR ve ilgili bilişim yasaları dahil) uyum sağlamak **tamamen kullanıcının sorumluluğundadır**.
  - Yazılım **"olduğu gibi" (AS IS)** sunulmaktadır; amacı dışında veya hukuka aykırı kullanımdan doğabilecek hiçbir maddi, manevi veya hukuki sonuçtan geliştirici/telif hakkı sahibi sorumlu tutulamaz.



Tüm satırlar `OK` olarak dönüyorsa rapor, CSV dosyaları ve `audit.log` kaydı üretim anındaki bütünlüğünü koruyor demektir.
