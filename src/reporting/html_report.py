"""Tamamen çevrimdışı, XSS korumalı, modern tek dosya HTML triage raporu üreticisi."""

import html
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# Çok büyük veri setlerinde HTML dosyasının şişmesini önlemek için tablo satır üst sınırı
MAX_HTML_TABLE_ROWS = 1000

# Sistem bilgisi anahtarları için okunabilir Türkçe etiketler
SYSTEM_INFO_LABELS: Dict[str, str] = {
    "hostname": "Bilgisayar Adı (Hostname)",
    "os_type": "İşletim Sistemi Türü",
    "os_platform": "İşletim Sistemi Platformu",
    "os_version": "İşletim Sistemi Sürümü",
    "architecture": "Mimari",
    "processor": "İşlemci",
    "current_user": "Aktif Kullanıcı",
    "is_admin": "Yönetici Yetkisi",
    "local_ips": "Yerel IP Adresleri",
    "collection_time": "Toplama Zamanı",
    "python_version": "Python Sürümü",
}


def _esc(value: Any) -> str:
    """Tüm dinamik değerleri XSS'e karşı HTML kaçışından geçirir."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _format_int(value: int) -> str:
    """Tam sayıyı Türkçe binlik ayırıcı (nokta) ile biçimlendirir."""
    return f"{value:,}".replace(",", ".")


def _format_bytes(raw_value: Any) -> str:
    """Bayt değerini okunabilir boyut metnine (KB/MB/GB) çevirir."""
    if raw_value is None or raw_value == "":
        return "0 B"
    try:
        size = int(raw_value)
    except (TypeError, ValueError):
        return str(raw_value)
    if size < 0:
        return str(raw_value)

    units = ("B", "KB", "MB", "GB", "TB")
    scaled = float(size)
    unit_idx = 0
    while scaled >= 1024.0 and unit_idx < len(units) - 1:
        scaled /= 1024.0
        unit_idx += 1

    if unit_idx == 0:
        return f"{size} B"
    return f"{scaled:.2f} {units[unit_idx]} ({_format_int(size)} B)"


def _format_days_filter(days_filter: Any) -> str:
    """Gün filtresi değerini okunabilir Türkçe açıklamaya çevirir."""
    if days_filter is None or str(days_filter).strip() in ("", "0", "all", "tümü"):
        return "Tümü (zaman sınırı yok)"
    return f"Son {days_filter} gün"


def _level_badge(level: Any) -> str:
    """Log veya işlem günlüğü seviyesi için renkli HTML rozeti üretir."""
    raw = "" if level is None else str(level).strip()
    lower = raw.lower()
    if lower in ("kritik", "acil", "alarm", "hata", "error", "critical", "fatal"):
        css_class = "badge-danger"
    elif lower in ("uyarı", "uyari", "warn", "warning"):
        css_class = "badge-warn"
    elif lower in ("bilgi", "info", "bildirim", "notice"):
        css_class = "badge-info"
    else:
        css_class = "badge-neutral"
    return f'<span class="badge {css_class}">{_esc(raw or "Bilinmiyor")}</span>'


def _state_badge(state: Any) -> str:
    """İndirme veya ağ bağlantı durumu için renkli HTML rozeti üretir."""
    raw = "" if state is None else str(state).strip()
    upper = raw.upper()
    lower = raw.lower()
    if lower in ("tamamlandı", "tamamlandi") or upper in ("ESTABLISHED", "CONNECTED"):
        css_class = "badge-success"
    elif upper in ("LISTENING", "LISTEN") or lower in ("devam ediyor", "duraklatıldı"):
        css_class = "badge-info"
    elif lower in ("iptal edildi", "başarısız", "basarisiz") or "kesinti" in lower:
        css_class = "badge-danger"
    elif upper in ("TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "FIN_WAIT_1", "FIN_WAIT_2"):
        css_class = "badge-warn"
    else:
        css_class = "badge-neutral"
    return f'<span class="badge {css_class}">{_esc(raw or "-")}</span>'


def _build_table_section(
    table_id: str,
    title: str,
    columns: Sequence[Tuple[str, str]],
    rows: List[Dict[str, Any]],
    row_renderer: Callable[[Dict[str, Any]], Sequence[str]],
    csv_filename: Optional[str] = None,
    full_file_path: Optional[str] = None,
    empty_message: str = "Bu bölümde görüntülenecek kayıt bulunamadı.",
    max_rows: int = MAX_HTML_TABLE_ROWS,
) -> str:
    """
    Arama kutusu, satır sayacı ve büyük veri seti uyarısı içeren standart
    tablo bölümünü HTML olarak oluşturur.
    """
    valid_rows = [item for item in rows if isinstance(item, dict)]
    total_count = len(valid_rows)
    display_rows = valid_rows[:max_rows]
    shown_count = len(display_rows)

    notice_html = ""
    if total_count > max_rows:
        target_ref = full_file_path or (f"csv/{csv_filename}" if csv_filename else None)
        file_hint = (
            f" Tüm kayıtları incelemek için <code>{_esc(target_ref)}</code> dosyasını açabilirsiniz."
            if target_ref
            else ""
        )
        notice_html = (
            '<div class="truncation-notice">'
            f"<strong>Not:</strong> Performans ve dosya boyutu nedeniyle bu tabloda yalnızca ilk "
            f"<strong>{_format_int(max_rows)}</strong> kayıt gösterilmektedir "
            f"(toplam <strong>{_format_int(total_count)}</strong> kayıt).{file_hint}"
            "</div>"
        )

    header_cells = "".join(
        f'<th class="{_esc(col_class)}">{_esc(col_label)}</th>'
        for col_label, col_class in columns
    )

    if display_rows:
        body_parts: List[str] = []
        for item in display_rows:
            cells_html = "".join(row_renderer(item))
            body_parts.append(f"<tr>{cells_html}</tr>")
        tbody_html = "\n".join(body_parts)
    else:
        tbody_html = (
            f'<tr class="empty-row"><td colspan="{len(columns)}">'
            f"{_esc(empty_message)}</td></tr>"
        )

    count_text = (
        f"Gösterilen: {_format_int(shown_count)} / {_format_int(total_count)} kayıt"
        if total_count > shown_count
        else f"Toplam: {_format_int(shown_count)} kayıt"
    )

    return f"""
    <div class="panel-header">
      <h2 class="section-title">{_esc(title)}</h2>
      <div class="table-controls no-print">
        <input
          type="search"
          class="table-search"
          data-target="{_esc(table_id)}"
          placeholder="Tabloda ara veya filtrele..."
          aria-label="{_esc(title)} tablosunda ara"
        />
        <span class="row-counter" id="count-{_esc(table_id)}" data-default-text="{_esc(count_text)}">
          {_esc(count_text)}
        </span>
      </div>
    </div>
    {notice_html}
    <div class="table-wrap">
      <table class="data-table" id="{_esc(table_id)}">
        <thead>
          <tr>{header_cells}</tr>
        </thead>
        <tbody>
          {tbody_html}
        </tbody>
      </table>
    </div>
    """


def _render_system_summary_panel(
    system_info: Dict[str, Any],
    metadata: Dict[str, Any],
    detected_profiles: List[str],
) -> str:
    """Sistem Özeti sekmesinin içeriğini (meta bilgi, sistem tablosu ve profiller) üretir."""
    meta_rows = [
        ("Operatör", metadata.get("operator") or "Belirtilmedi"),
        ("Vaka / Referans Kodu", metadata.get("case_id") or "Belirtilmedi"),
        ("Araç Sürümü", metadata.get("version") or "1.0.0"),
        ("Tarih Filtresi", _format_days_filter(metadata.get("days_filter"))),
        ("Başlangıç Zamanı", metadata.get("started_at") or "-"),
        ("Bitiş Zamanı", metadata.get("finished_at") or "-"),
        ("Çıktı Dizini", metadata.get("output_dir") or "-"),
        ("Rıza Onayı Beyanı", metadata.get("consent_text") or "Kullanıcı onayı alındı."),
    ]
    meta_items_html = "".join(
        f'<div class="meta-item">'
        f'<div class="meta-label">{_esc(label)}</div>'
        f'<div class="meta-value">{_esc(val)}</div>'
        f"</div>"
        for label, val in meta_rows
    )

    # Sistem bilgisi satırlarını tablo yapısına dönüştür
    sys_table_rows: List[Dict[str, Any]] = []
    for key, val in system_info.items():
        sys_table_rows.append(
            {
                "label": SYSTEM_INFO_LABELS.get(str(key), str(key)),
                "key": str(key),
                "value": "" if val is None else str(val),
            }
        )

    sys_table_html = _build_table_section(
        table_id="tbl-system-info",
        title="Sistem Bilgileri",
        columns=(("Özellik", "col-md"), ("Anahtar", "col-sm"), ("Değer", "")),
        rows=sys_table_rows,
        row_renderer=lambda r: (
            f'<td><strong>{_esc(r["label"])}</strong></td>',
            f'<td class="mono muted">{_esc(r["key"])}</td>',
            f'<td class="wrap-cell">{_esc(r["value"])}</td>',
        ),
        csv_filename="system_info.csv",
        empty_message="Sistem bilgisi toplanmadı.",
    )

    if detected_profiles:
        profiles_html = "".join(
            f'<li class="profile-chip">{_esc(prof)}</li>' for prof in detected_profiles
        )
        profiles_block = f'<ul class="profile-list">{profiles_html}</ul>'
    else:
        profiles_block = '<p class="muted">Tespit edilen tarayıcı profili bulunamadı veya tarayıcı modülü atlandı.</p>'

    return f"""
    <section class="tab-panel active" id="tab-system" role="tabpanel">
      <div class="card">
        <h2 class="section-title">Triage Oturumu ve Rıza Bilgileri</h2>
        <div class="meta-grid">
          {meta_items_html}
        </div>
      </div>

      <div class="card">
        {sys_table_html}
      </div>

      <div class="card">
        <h2 class="section-title">Tespit Edilen Tarayıcı Profilleri ({_format_int(len(detected_profiles))})</h2>
        {profiles_block}
      </div>
    </section>
    """


def _render_css() -> str:
    """Tamamen çevrimdışı modern arayüz ve @media print stil kurallarını döndürür."""
    return """
    :root {
      --bg: #f1f5f9;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --border: #e2e8f0;
      --border-strong: #cbd5e1;
      --text: #0f172a;
      --text-muted: #475569;
      --primary: #1d4ed8;
      --primary-dark: #1e3a8a;
      --primary-soft: #eff6ff;
      --success-bg: #dcfce7;
      --success-fg: #166534;
      --info-bg: #dbeafe;
      --info-fg: #1e40af;
      --warn-bg: #fef3c7;
      --warn-fg: #92400e;
      --danger-bg: #fee2e2;
      --danger-fg: #991b1b;
      --neutral-bg: #e2e8f0;
      --neutral-fg: #334155;
      --radius: 10px;
      --shadow: 0 1px 3px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      font-size: 14px;
    }

    .container {
      max-width: 1440px;
      margin: 0 auto;
      padding: 20px 24px 40px;
    }

    /* Üst başlık çubuğu */
    .report-header {
      background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
      color: #ffffff;
      border-radius: var(--radius);
      padding: 22px 26px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      box-shadow: var(--shadow);
      margin-bottom: 18px;
    }

    .report-header h1 {
      margin: 0 0 6px;
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .header-sub {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      font-size: 12.5px;
      color: #cbd5e1;
    }

    .header-pill {
      background: rgba(255, 255, 255, 0.14);
      padding: 2px 10px;
      border-radius: 999px;
      color: #f8fafc;
    }

    .print-btn {
      background: #ffffff;
      color: var(--primary-dark);
      border: none;
      border-radius: 8px;
      padding: 10px 18px;
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.18);
      transition: background 0.15s ease, transform 0.1s ease;
    }

    .print-btn:hover {
      background: #eff6ff;
      transform: translateY(-1px);
    }

    /* Özet kartları */
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }

    .summary-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 14px 16px;
      box-shadow: var(--shadow);
    }

    .summary-label {
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      margin-bottom: 4px;
    }

    .summary-value {
      font-size: 18px;
      font-weight: 700;
      color: var(--text);
      word-break: break-word;
    }

    .summary-sub {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 3px;
      word-break: break-word;
    }

    .counts-strip {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
      margin-bottom: 18px;
    }

    .count-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--primary);
      border-radius: 8px;
      padding: 10px 14px;
      box-shadow: var(--shadow);
    }

    .count-card .count-num {
      font-size: 20px;
      font-weight: 700;
      color: var(--primary-dark);
      line-height: 1.2;
    }

    .count-card .count-label {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 2px;
    }

    /* Sekme navigasyonu */
    .tabs-nav {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 8px;
      margin-bottom: 16px;
      box-shadow: var(--shadow);
    }

    .tab-btn {
      background: transparent;
      border: 1px solid transparent;
      border-radius: 7px;
      padding: 8px 13px;
      font-size: 13px;
      font-weight: 600;
      color: var(--text-muted);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 7px;
      transition: background 0.15s ease, color 0.15s ease;
    }

    .tab-btn:hover {
      background: var(--surface-alt);
      color: var(--text);
    }

    .tab-btn.active {
      background: var(--primary);
      color: #ffffff;
    }

    .tab-count {
      font-size: 11px;
      font-weight: 700;
      padding: 1px 7px;
      border-radius: 999px;
      background: var(--border);
      color: var(--text);
    }

    .tab-btn.active .tab-count {
      background: rgba(255, 255, 255, 0.24);
      color: #ffffff;
    }

    /* Sekme panelleri ve kartlar */
    .tab-panel { display: none; }
    .tab-panel.active { display: block; }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
      margin-bottom: 16px;
      box-shadow: var(--shadow);
    }

    .section-title {
      margin: 0 0 12px;
      font-size: 16px;
      font-weight: 700;
      color: var(--text);
    }

    .panel-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
    }

    .panel-header .section-title {
      margin: 0;
    }

    .table-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .table-search {
      width: 280px;
      max-width: 100%;
      padding: 7px 12px;
      border: 1px solid var(--border-strong);
      border-radius: 7px;
      font-size: 13px;
      background: var(--surface-alt);
      color: var(--text);
      outline: none;
    }

    .table-search:focus {
      border-color: var(--primary);
      background: #ffffff;
      box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.14);
    }

    .row-counter {
      font-size: 12px;
      color: var(--text-muted);
      font-weight: 600;
      white-space: nowrap;
    }

    .truncation-notice {
      background: var(--warn-bg);
      color: var(--warn-fg);
      border: 1px solid #fcd34d;
      border-radius: 8px;
      padding: 10px 14px;
      font-size: 13px;
      margin-bottom: 12px;
    }

    .truncation-notice code {
      background: rgba(255, 255, 255, 0.7);
      padding: 1px 6px;
      border-radius: 4px;
      font-family: Consolas, "Courier New", monospace;
    }

    /* Meta ızgara ve profil rozetleri */
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 12px;
    }

    .meta-item {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }

    .meta-label {
      font-size: 11.5px;
      font-weight: 600;
      color: var(--text-muted);
      margin-bottom: 3px;
    }

    .meta-value {
      font-size: 13.5px;
      color: var(--text);
      word-break: break-word;
    }

    .profile-list {
      list-style: none;
      padding: 0;
      margin: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }

    .profile-chip {
      background: var(--primary-soft);
      color: var(--primary-dark);
      border: 1px solid #bfdbfe;
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 12.5px;
      font-weight: 600;
    }

    /* Tablo stilleri */
    .table-wrap {
      width: 100%;
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 8px;
    }

    .data-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
      background: var(--surface);
    }

    .data-table thead th {
      background: var(--surface-alt);
      color: var(--text-muted);
      font-weight: 700;
      text-align: left;
      padding: 10px 12px;
      border-bottom: 2px solid var(--border);
      white-space: nowrap;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }

    .data-table tbody td {
      padding: 9px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }

    .data-table tbody tr:nth-child(even) {
      background: #fafcff;
    }

    .data-table tbody tr:hover {
      background: var(--primary-soft);
    }

    .data-table tbody tr.empty-row td {
      text-align: center;
      padding: 22px;
      color: var(--text-muted);
      font-style: italic;
    }

    .col-ts { width: 155px; white-space: nowrap; }
    .col-sm { width: 110px; }
    .col-md { width: 190px; }
    .col-num { width: 90px; text-align: right; }

    .mono {
      font-family: Consolas, "Liberation Mono", Menlo, "Courier New", monospace;
      font-size: 12px;
    }

    .num-cell {
      text-align: right;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }

    .ts-cell {
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }

    .wrap-cell {
      word-break: break-word;
      overflow-wrap: anywhere;
      max-width: 460px;
    }

    .muted { color: var(--text-muted); }

    /* Durum/seviye rozetleri */
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 700;
      white-space: nowrap;
    }

    .badge-success { background: var(--success-bg); color: var(--success-fg); }
    .badge-info { background: var(--info-bg); color: var(--info-fg); }
    .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
    .badge-danger { background: var(--danger-bg); color: var(--danger-fg); }
    .badge-neutral { background: var(--neutral-bg); color: var(--neutral-fg); }

    .report-footer {
      margin-top: 24px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      text-align: center;
      font-size: 12px;
      color: var(--text-muted);
    }

    /* Yazdırma ve PDF çıktısı kuralları */
    @media print {
      @page {
        size: A4 landscape;
        margin: 12mm;
      }

      body {
        background: #ffffff !important;
        color: #000000 !important;
        font-size: 9.5pt;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }

      .container {
        max-width: none;
        padding: 0;
      }

      .no-print,
      .tabs-nav,
      .table-controls,
      .print-btn {
        display: none !important;
      }

      .report-header {
        background: #1e3a8a !important;
        color: #ffffff !important;
        box-shadow: none !important;
        break-inside: avoid;
        margin-bottom: 12px;
        padding: 14px 18px;
      }

      .summary-grid,
      .counts-strip {
        break-inside: avoid;
        margin-bottom: 12px;
      }

      .summary-card,
      .count-card,
      .card {
        box-shadow: none !important;
        border: 1px solid #cbd5e1 !important;
      }

      /* Yazdırırken tüm sekmeleri alt alta temiz biçimde göster */
      .tab-panel {
        display: block !important;
        margin-bottom: 16px;
      }

      .card {
        padding: 12px 14px;
        margin-bottom: 12px;
      }

      .section-title {
        font-size: 12pt;
        border-bottom: 1.5px solid #1e3a8a;
        padding-bottom: 4px;
        margin-bottom: 8px !important;
        break-after: avoid;
      }

      .table-wrap {
        overflow: visible !important;
        border: 1px solid #cbd5e1;
      }

      .data-table {
        font-size: 8.5pt;
      }

      .data-table thead {
        display: table-header-group;
      }

      .data-table thead th {
        padding: 6px 8px;
        font-size: 8pt;
      }

      .data-table tbody td {
        padding: 5px 8px;
      }

      .data-table tr {
        break-inside: avoid;
      }

      .wrap-cell {
        max-width: none;
      }
    }
    """


def _render_js() -> str:
    """Sekme geçişi ve anlık tablo filtreleme için çevrimdışı JavaScript kodunu döndürür."""
    return """
    (function () {
      "use strict";

      // Sekme geçiş yönetimi
      var tabButtons = document.querySelectorAll(".tab-btn");
      var tabPanels = document.querySelectorAll(".tab-panel");

      tabButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var targetId = btn.getAttribute("data-tab");
          tabButtons.forEach(function (b) {
            b.classList.remove("active");
            b.setAttribute("aria-selected", "false");
          });
          tabPanels.forEach(function (panel) {
            panel.classList.remove("active");
          });
          btn.classList.add("active");
          btn.setAttribute("aria-selected", "true");
          var targetPanel = document.getElementById(targetId);
          if (targetPanel) {
            targetPanel.classList.add("active");
          }
        });
      });

      // Tablo anlık arama ve filtreleme
      var searchInputs = document.querySelectorAll(".table-search");
      searchInputs.forEach(function (input) {
        input.addEventListener("input", function () {
          var tableId = input.getAttribute("data-target");
          var table = document.getElementById(tableId);
          if (!table || !table.tBodies.length) {
            return;
          }
          var query = (input.value || "").trim().toLocaleLowerCase("tr-TR");
          var rows = table.tBodies[0].rows;
          var visibleCount = 0;
          var dataRowCount = 0;

          for (var i = 0; i < rows.length; i++) {
            var row = rows[i];
            if (row.classList.contains("empty-row")) {
              continue;
            }
            dataRowCount++;
            if (!query) {
              row.style.display = "";
              visibleCount++;
              continue;
            }
            var rowText = (row.textContent || "").toLocaleLowerCase("tr-TR");
            if (rowText.indexOf(query) !== -1) {
              row.style.display = "";
              visibleCount++;
            } else {
              row.style.display = "none";
            }
          }

          var counter = document.getElementById("count-" + tableId);
          if (counter) {
            if (query) {
              counter.textContent =
                "Eşleşen: " + visibleCount.toLocaleString("tr-TR") +
                " / " + dataRowCount.toLocaleString("tr-TR") + " kayıt";
            } else {
              counter.textContent =
                counter.getAttribute("data-default-text") ||
                ("Toplam: " + dataRowCount.toLocaleString("tr-TR") + " kayıt");
            }
          }
        });
      });
    })();
    """


def generate_html_report(
    report_path: Path,
    data: Dict[str, Any],
    metadata: Dict[str, Any],
    audit_entries: List[Dict[str, str]],
) -> Path:
    """
    Tamamen çevrimdışı çalışan, sekmeli, filtrelenebilir ve PDF yazdırmaya uygun
    tek dosya HTML triage raporunu oluşturur.
    """
    out_path = Path(report_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    safe_data = data if isinstance(data, dict) else {}
    safe_meta = metadata if isinstance(metadata, dict) else {}
    safe_audit = audit_entries if isinstance(audit_entries, list) else []

    system_info = safe_data.get("system_info")
    system_info = system_info if isinstance(system_info, dict) else {}

    browser_history = safe_data.get("browser_history")
    browser_history = browser_history if isinstance(browser_history, list) else []

    browser_downloads = safe_data.get("browser_downloads")
    browser_downloads = browser_downloads if isinstance(browser_downloads, list) else []

    browser_cookie_metadata = safe_data.get("browser_cookie_metadata")
    browser_cookie_metadata = browser_cookie_metadata if isinstance(browser_cookie_metadata, list) else []

    detected_profiles = safe_data.get("detected_profiles")
    detected_profiles = detected_profiles if isinstance(detected_profiles, list) else []

    system_logs = safe_data.get("system_logs")
    system_logs = system_logs if isinstance(system_logs, list) else []

    processes = safe_data.get("processes")
    processes = processes if isinstance(processes, list) else []

    network_connections = safe_data.get("network_connections")
    network_connections = network_connections if isinstance(network_connections, list) else []

    usb_history = safe_data.get("usb_history")
    usb_history = usb_history if isinstance(usb_history, list) else []

    startup_items = safe_data.get("startup_items")
    startup_items = startup_items if isinstance(startup_items, list) else []

    installed_software = safe_data.get("installed_software")
    installed_software = installed_software if isinstance(installed_software, list) else []

    browser_extensions = safe_data.get("browser_extensions")
    browser_extensions = browser_extensions if isinstance(browser_extensions, list) else []

    recent_files = safe_data.get("recent_files")
    recent_files = recent_files if isinstance(recent_files, list) else []

    dns_cache = safe_data.get("dns_cache")
    dns_cache = dns_cache if isinstance(dns_cache, list) else []

    user_accounts = safe_data.get("user_accounts")
    user_accounts = user_accounts if isinstance(user_accounts, list) else []

    wifi_profiles = safe_data.get("wifi_profiles")
    wifi_profiles = wifi_profiles if isinstance(wifi_profiles, list) else []

    arp_table = safe_data.get("arp_table")
    arp_table = arp_table if isinstance(arp_table, list) else []

    network_shares = safe_data.get("network_shares")
    network_shares = network_shares if isinstance(network_shares, list) else []

    disk_volumes = safe_data.get("disk_volumes")
    disk_volumes = disk_volumes if isinstance(disk_volumes, list) else []

    system_services = safe_data.get("system_services")
    system_services = system_services if isinstance(system_services, list) else []

    prefetch_files = safe_data.get("prefetch_files")
    prefetch_files = prefetch_files if isinstance(prefetch_files, list) else []

    shell_history = safe_data.get("shell_history")
    shell_history = shell_history if isinstance(shell_history, list) else []

    security_status = safe_data.get("security_status")
    security_status = security_status if isinstance(security_status, list) else []

    hostname = system_info.get("hostname") or "Bilinmiyor"
    os_platform = system_info.get("os_platform") or system_info.get("os_type") or "Bilinmiyor"
    os_arch = system_info.get("architecture") or "-"
    is_admin_text = system_info.get("is_admin") or "-"
    local_ips = system_info.get("local_ips") or "-"
    current_user = system_info.get("current_user") or "-"

    operator = safe_meta.get("operator") or "Belirtilmedi"
    case_id = safe_meta.get("case_id") or "-"
    version = safe_meta.get("version") or "1.0.0"
    finished_at = safe_meta.get("finished_at") or system_info.get("collection_time") or "-"

    total_records = (
        len(browser_history)
        + len(browser_downloads)
        + len(browser_cookie_metadata)
        + len(browser_extensions)
        + len(system_logs)
        + len(processes)
        + len(network_connections)
        + len(usb_history)
        + len(startup_items)
        + len(installed_software)
        + len(recent_files)
        + len(dns_cache)
        + len(user_accounts)
        + len(wifi_profiles)
        + len(arp_table)
        + len(network_shares)
        + len(disk_volumes)
        + len(system_services)
        + len(prefetch_files)
        + len(shell_history)
        + len(security_status)
    )

    # Sekme içerikleri
    panel_system = _render_system_summary_panel(system_info, safe_meta, detected_profiles)

    panel_history = f"""
    <section class="tab-panel" id="tab-history" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-history",
            title="Tarayıcı Geçmişi",
            columns=(
                ("Zaman Damgası", "col-ts"),
                ("Kullanıcı", "col-sm"),
                ("Tarayıcı", "col-sm"),
                ("Profil", "col-sm"),
                ("Başlık", "col-md"),
                ("URL", ""),
                ("Ziyaret", "col-num"),
            ),
            rows=browser_history,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("timestamp"))}</td>',
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("browser"))}</strong></td>',
                f'<td>{_esc(r.get("profile"))}</td>',
                f'<td class="wrap-cell">{_esc(r.get("title"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("url"))}</td>',
                f'<td class="num-cell">{_esc(r.get("visit_count", 0))}</td>',
            ),
            csv_filename="browser_history.csv",
            empty_message="Tarayıcı geçmişi kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_downloads = f"""
    <section class="tab-panel" id="tab-downloads" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-downloads",
            title="Tarayıcı İndirmeleri",
            columns=(
                ("Zaman Damgası", "col-ts"),
                ("Kullanıcı", "col-sm"),
                ("Tarayıcı", "col-sm"),
                ("Profil", "col-sm"),
                ("Hedef Yol", ""),
                ("İndirme URL", ""),
                ("Boyut", "col-sm"),
                ("Durum", "col-sm"),
            ),
            rows=browser_downloads,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("timestamp"))}</td>',
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("browser"))}</strong></td>',
                f'<td>{_esc(r.get("profile"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("target_path"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("download_url"))}</td>',
                f'<td class="num-cell">{_esc(_format_bytes(r.get("total_bytes")))}</td>',
                f'<td>{_state_badge(r.get("state"))}</td>',
            ),
            csv_filename="browser_downloads.csv",
            empty_message="Tarayıcı indirme kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_cookie_metadata = f"""
    <section class="tab-panel" id="tab-cookie-metadata" role="tabpanel">
      <div class="card">
        <p class="muted">Bu isteğe bağlı denetim yalnızca alan adı ve güvenlik sayımlarını içerir. Çerez adları, içerikleri ve oturum belirteçleri rapora alınmaz.</p>
        {_build_table_section(
            table_id="tbl-cookie-metadata",
            title="Tarayıcı Çerez Güvenlik Metadata Özeti",
            columns=(
                ("Kullanıcı", "col-sm"),
                ("Tarayıcı", "col-sm"),
                ("Profil", "col-sm"),
                ("Alan Adı", "col-md"),
                ("Toplam", "col-num"),
                ("Oturum", "col-num"),
                ("Süresi Dolmuş", "col-num"),
                ("Secure", "col-num"),
                ("HttpOnly", "col-num"),
                ("SameSite Ayarlı", "col-num"),
            ),
            rows=browser_cookie_metadata,
            row_renderer=lambda r: (
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("browser"))}</strong></td>',
                f'<td>{_esc(r.get("profile"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("domain"))}</td>',
                f'<td class="num-cell">{_esc(r.get("total_count", 0))}</td>',
                f'<td class="num-cell">{_esc(r.get("session_count", 0))}</td>',
                f'<td class="num-cell">{_esc(r.get("expired_count", 0))}</td>',
                f'<td class="num-cell">{_esc(r.get("secure_count", 0))}</td>',
                f'<td class="num-cell">{_esc(r.get("httponly_count", 0))}</td>',
                f'<td class="num-cell">{_esc(r.get("same_site_configured_count", 0))}</td>',
            ),
            csv_filename="browser_cookie_metadata.csv",
            empty_message="Çerez metadata denetimi etkin değildi veya raporlanabilir kayıt bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_logs = f"""
    <section class="tab-panel" id="tab-logs" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-logs",
            title="Sistem Logları",
            columns=(
                ("Zaman Damgası", "col-ts"),
                ("Kaynak", "col-sm"),
                ("Sağlayıcı", "col-md"),
                ("Olay ID", "col-num"),
                ("Seviye", "col-sm"),
                ("Bilgisayar", "col-sm"),
                ("Mesaj", ""),
            ),
            rows=system_logs,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("timestamp"))}</td>',
                f'<td><strong>{_esc(r.get("source"))}</strong></td>',
                f'<td class="wrap-cell">{_esc(r.get("provider"))}</td>',
                f'<td class="num-cell mono">{_esc(r.get("event_id"))}</td>',
                f'<td>{_level_badge(r.get("level"))}</td>',
                f'<td>{_esc(r.get("computer"))}</td>',
                f'<td class="wrap-cell">{_esc(r.get("message"))}</td>',
            ),
            csv_filename="system_logs.csv",
            empty_message="Sistem olay günlüğü kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_processes = f"""
    <section class="tab-panel" id="tab-processes" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-processes",
            title="Çalışan İşlemler",
            columns=(
                ("PID", "col-num"),
                ("İşlem Adı", "col-md"),
                ("Kullanıcı / Oturum", "col-sm"),
                ("Bellek", "col-sm"),
                ("Komut", ""),
            ),
            rows=processes,
            row_renderer=lambda r: (
                f'<td class="num-cell mono">{_esc(r.get("pid"))}</td>',
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td>{_esc(r.get("user_or_session"))}</td>',
                f'<td class="num-cell mono">{_esc(r.get("memory"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("command"))}</td>',
            ),
            csv_filename="processes.csv",
            empty_message="Çalışan işlem kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_network = f"""
    <section class="tab-panel" id="tab-network" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-network",
            title="Ağ Bağlantıları",
            columns=(
                ("Protokol", "col-sm"),
                ("Yerel Adres", "col-md"),
                ("Uzak Adres", "col-md"),
                ("Durum", "col-sm"),
                ("PID", "col-sm"),
            ),
            rows=network_connections,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("protocol"))}</strong></td>',
                f'<td class="wrap-cell mono">{_esc(r.get("local_address"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("remote_address"))}</td>',
                f'<td>{_state_badge(r.get("state"))}</td>',
                f'<td class="mono">{_esc(r.get("pid"))}</td>',
            ),
            csv_filename="network_connections.csv",
            empty_message="Aktif ağ bağlantısı kaydı bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-wifi",
            title="Wi-Fi Ağ Geçmişi (Yalnızca SSID)",
            columns=(
                ("Ağ Adı (SSID)", "col-md"),
                ("Arayüz / Tür", "col-md"),
                ("Kaynak", ""),
            ),
            rows=wifi_profiles,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("ssid"))}</strong></td>',
                f'<td>{_esc(r.get("interface_or_type"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="wifi_profiles.csv",
            empty_message="Kayıtlı Wi-Fi profili bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-arp",
            title="ARP Tablosu (Yerel Ağ IP/MAC)",
            columns=(
                ("Arayüz", "col-md"),
                ("IP Adresi", "col-md"),
                ("MAC Adresi", "col-md"),
                ("Tür", "col-sm"),
            ),
            rows=arp_table,
            row_renderer=lambda r: (
                f'<td class="mono">{_esc(r.get("interface"))}</td>',
                f'<td class="mono"><strong>{_esc(r.get("ip_address"))}</strong></td>',
                f'<td class="mono">{_esc(r.get("mac_address"))}</td>',
                f'<td>{_esc(r.get("type"))}</td>',
            ),
            csv_filename="arp_table.csv",
            empty_message="ARP kaydı bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-shares",
            title="Ağ Paylaşımları ve Eşlenen Sürücüler",
            columns=(
                ("Paylaşım / Sürücü", "col-md"),
                ("Kaynak / Yol", ""),
                ("Tür", "col-md"),
                ("Açıklama", "col-md"),
            ),
            rows=network_shares,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="wrap-cell mono">{_esc(r.get("resource_or_path"))}</td>',
                f'<td>{_esc(r.get("share_type"))}</td>',
                f'<td class="wrap-cell">{_esc(r.get("remark"))}</td>',
            ),
            csv_filename="network_shares.csv",
            empty_message="Ağ paylaşımı kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_audit = f"""
    <section class="tab-panel" id="tab-audit" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-audit",
            title="İşlem Günlüğü (Audit Log)",
            columns=(
                ("Zaman Damgası", "col-ts"),
                ("Seviye", "col-sm"),
                ("Açıklama", ""),
            ),
            rows=safe_audit,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("timestamp"))}</td>',
                f'<td>{_level_badge(r.get("level"))}</td>',
                f'<td class="wrap-cell">{_esc(r.get("message"))}</td>',
            ),
            full_file_path="audit.log",
            empty_message="İşlem günlüğü kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_usb = f"""
    <section class="tab-panel" id="tab-usb" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-usb",
            title="USB Cihaz Bağlantı Geçmişi",
            columns=(
                ("Son Görülme", "col-ts"),
                ("Cihaz Adı", "col-md"),
                ("Üretici / Sınıf", "col-md"),
                ("Seri Numarası", "col-md"),
                ("Kaynak", "col-sm"),
            ),
            rows=usb_history,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("last_seen"))}</td>',
                f'<td><strong>{_esc(r.get("device_name"))}</strong></td>',
                f'<td>{_esc(r.get("vendor_or_class"))}</td>',
                f'<td class="mono">{_esc(r.get("serial_number"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="usb_history.csv",
            empty_message="USB cihaz bağlantı kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_startup = f"""
    <section class="tab-panel" id="tab-startup" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-startup",
            title="Başlangıç Programları ve Zamanlanmış Görevler",
            columns=(
                ("Kategori", "col-md"),
                ("Ad", "col-md"),
                ("Komut / Hedef", ""),
                ("Konum", "col-sm"),
                ("Durum", "col-sm"),
            ),
            rows=startup_items,
            row_renderer=lambda r: (
                f'<td>{_esc(r.get("category"))}</td>',
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="wrap-cell mono">{_esc(r.get("command_or_path"))}</td>',
                f'<td class="mono">{_esc(r.get("location"))}</td>',
                f'<td>{_state_badge(r.get("status"))}</td>',
            ),
            csv_filename="startup_items.csv",
            empty_message="Başlangıç veya zamanlanmış görev kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_software = f"""
    <section class="tab-panel" id="tab-software" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-software",
            title="Kurulu Yazılımlar",
            columns=(
                ("Uygulama Adı", ""),
                ("Sürüm", "col-sm"),
                ("Yayıncı", "col-md"),
                ("Kurulum Tarihi", "col-sm"),
                ("Kaynak", "col-sm"),
            ),
            rows=installed_software,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="mono">{_esc(r.get("version"))}</td>',
                f'<td>{_esc(r.get("publisher"))}</td>',
                f'<td class="ts-cell mono">{_esc(r.get("install_date"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="installed_software.csv",
            empty_message="Kurulu yazılım kaydı bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-extensions",
            title="Tarayıcı Eklentileri",
            columns=(
                ("Kullanıcı", "col-sm"),
                ("Tarayıcı", "col-sm"),
                ("Profil", "col-sm"),
                ("Eklenti Adı", "col-md"),
                ("Sürüm", "col-sm"),
                ("Eklenti ID", "col-md"),
                ("Açıklama", ""),
            ),
            rows=browser_extensions,
            row_renderer=lambda r: (
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("browser"))}</strong></td>',
                f'<td>{_esc(r.get("profile"))}</td>',
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="mono">{_esc(r.get("version"))}</td>',
                f'<td class="mono muted">{_esc(r.get("extension_id"))}</td>',
                f'<td class="wrap-cell">{_esc(r.get("description"))}</td>',
            ),
            csv_filename="browser_extensions.csv",
            empty_message="Tarayıcı eklentisi kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_recent_dns = f"""
    <section class="tab-panel" id="tab-recent-dns" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-recent",
            title="Son Açılan Dosyalar",
            columns=(
                ("Değiştirilme", "col-ts"),
                ("Kullanıcı", "col-sm"),
                ("Dosya / Kısayol Adı", "col-md"),
                ("Yol", ""),
                ("Kaynak", "col-sm"),
            ),
            rows=recent_files,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("modified"))}</td>',
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="wrap-cell mono">{_esc(r.get("path"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="recent_files.csv",
            empty_message="Son açılan dosya kaydı bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-dns",
            title="DNS Önbelleği ve Hosts Kayıtları",
            columns=(
                ("Alan Adı (Record)", "col-md"),
                ("Tür", "col-sm"),
                ("TTL", "col-num"),
                ("Veri / IP", ""),
                ("Kaynak", "col-sm"),
            ),
            rows=dns_cache,
            row_renderer=lambda r: (
                f'<td class="mono"><strong>{_esc(r.get("record_name"))}</strong></td>',
                f'<td class="mono">{_esc(r.get("record_type"))}</td>',
                f'<td class="num-cell mono">{_esc(r.get("ttl"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("data"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="dns_cache.csv",
            empty_message="DNS önbellek kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_users = f"""
    <section class="tab-panel" id="tab-users" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-users",
            title="Yerel Kullanıcı Hesapları",
            columns=(
                ("Kullanıcı Adı", "col-md"),
                ("Tam Ad", "col-md"),
                ("Durum", "col-sm"),
                ("Son Oturum", "col-ts"),
                ("Gruplar / Yetki", "col-md"),
                ("Kabuk / Dizin", ""),
            ),
            rows=user_accounts,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("username"))}</strong></td>',
                f'<td>{_esc(r.get("full_name"))}</td>',
                f'<td>{_state_badge(r.get("active"))}</td>',
                f'<td class="ts-cell mono">{_esc(r.get("last_logon"))}</td>',
                f'<td>{_esc(r.get("groups"))}</td>',
                f'<td class="wrap-cell mono muted">{_esc(r.get("home_or_shell"))}</td>',
            ),
            csv_filename="user_accounts.csv",
            empty_message="Kullanıcı hesabı kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_disk_sec = f"""
    <section class="tab-panel" id="tab-disk-sec" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-disks",
            title="Diskler ve Bölümler",
            columns=(
                ("Sürücü / Bağlama Noktası", "col-md"),
                ("Dosya Sistemi", "col-sm"),
                ("Toplam (GB)", "col-num"),
                ("Boş (GB)", "col-num"),
                ("Doluluk", "col-sm"),
            ),
            rows=disk_volumes,
            row_renderer=lambda r: (
                f'<td class="mono"><strong>{_esc(r.get("mount_or_drive"))}</strong></td>',
                f'<td class="mono">{_esc(r.get("filesystem"))}</td>',
                f'<td class="num-cell mono">{_esc(r.get("total_gb"))}</td>',
                f'<td class="num-cell mono">{_esc(r.get("free_gb"))}</td>',
                f'<td class="num-cell">{_esc(r.get("used_percent"))}</td>',
            ),
            csv_filename="disk_volumes.csv",
            empty_message="Disk bölümü bilgisi bulunamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-security",
            title="Güvenlik Duvarı ve Antivirüs Durumu",
            columns=(
                ("Bileşen", "col-md"),
                ("Durum", "col-sm"),
                ("Detaylar", ""),
                ("Kaynak", "col-sm"),
            ),
            rows=security_status,
            row_renderer=lambda r: (
                f'<td><strong>{_esc(r.get("component"))}</strong></td>',
                f'<td>{_state_badge(r.get("status"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("details"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="security_status.csv",
            empty_message="Güvenlik durumu bilgisi alınamadı.",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-services",
            title="Sistem Servisleri",
            columns=(
                ("Servis Adı", "col-md"),
                ("Görünen Ad", ""),
                ("Durum", "col-sm"),
                ("Kaynak", "col-sm"),
            ),
            rows=system_services,
            row_renderer=lambda r: (
                f'<td class="mono"><strong>{_esc(r.get("name"))}</strong></td>',
                f'<td class="wrap-cell">{_esc(r.get("display_name"))}</td>',
                f'<td>{_state_badge(r.get("state"))}</td>',
                f'<td class="mono muted">{_esc(r.get("source"))}</td>',
            ),
            csv_filename="system_services.csv",
            empty_message="Sistem servisi kaydı bulunamadı.",
        )}
      </div>
    </section>
    """

    panel_exec = f"""
    <section class="tab-panel" id="tab-exec" role="tabpanel">
      <div class="card">
        {_build_table_section(
            table_id="tbl-prefetch",
            title="Windows Prefetch Çalıştırma İzleri",
            columns=(
                ("Son Değiştirilme", "col-ts"),
                ("Çalıştırılan Program", "col-md"),
                ("Prefetch Dosyası", ""),
                ("Boyut", "col-sm"),
            ),
            rows=prefetch_files,
            row_renderer=lambda r: (
                f'<td class="ts-cell mono">{_esc(r.get("last_run_mtime"))}</td>',
                f'<td><strong>{_esc(r.get("executable_name"))}</strong></td>',
                f'<td class="wrap-cell mono">{_esc(r.get("pf_file"))}</td>',
                f'<td class="num-cell">{_esc(_format_bytes(r.get("size_bytes")))}</td>',
            ),
            csv_filename="prefetch_files.csv",
            empty_message="Prefetch kaydı bulunamadı (yalnızca Windows yönetici yetkisiyle okunabilir).",
        )}
      </div>
      <div class="card">
        {_build_table_section(
            table_id="tbl-shell",
            title="Terminal / Kabuk Komut Geçmişi (Hassas Değerler Maskeli)",
            columns=(
                ("Kullanıcı", "col-sm"),
                ("Kabuk", "col-sm"),
                ("Satır", "col-num"),
                ("Komut", ""),
            ),
            rows=shell_history,
            row_renderer=lambda r: (
                f'<td>{_esc(r.get("user"))}</td>',
                f'<td><strong>{_esc(r.get("shell"))}</strong></td>',
                f'<td class="num-cell mono">{_esc(r.get("line_number"))}</td>',
                f'<td class="wrap-cell mono">{_esc(r.get("command"))}</td>',
            ),
            csv_filename="shell_history.csv",
            empty_message="Terminal komut geçmişi bulunamadı.",
        )}
      </div>
    </section>
    """

    html_document = f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>USB Canlı Triage Raporu — {_esc(hostname)}</title>
  <style>{_render_css()}</style>
</head>
<body>
  <div class="container">
    <header class="report-header">
      <div>
        <h1>USB Canlı Triage Raporu</h1>
        <div class="header-sub">
          <span class="header-pill">Sürüm: {_esc(version)}</span>
          <span class="header-pill">Vaka: {_esc(case_id)}</span>
          <span class="header-pill">Filtre: {_esc(_format_days_filter(safe_meta.get("days_filter")))}</span>
          <span class="header-pill">Oluşturma: {_esc(finished_at)}</span>
        </div>
      </div>
      <button type="button" class="print-btn no-print" onclick="window.print()">
        PDF Olarak Yazdır
      </button>
    </header>

    <section class="summary-grid" aria-label="Özet Bilgiler">
      <div class="summary-card">
        <div class="summary-label">Bilgisayar (Hostname)</div>
        <div class="summary-value">{_esc(hostname)}</div>
        <div class="summary-sub">IP: {_esc(local_ips)} · Kullanıcı: {_esc(current_user)}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">İşletim Sistemi</div>
        <div class="summary-value">{_esc(os_platform)}</div>
        <div class="summary-sub">Mimari: {_esc(os_arch)} · Yönetici: {_esc(is_admin_text)}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">Operatör &amp; Vaka</div>
        <div class="summary-value">{_esc(operator)}</div>
        <div class="summary-sub">Vaka Kodu: {_esc(case_id)}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">Toplam Toplanan Kayıt</div>
        <div class="summary-value">{_format_int(total_records)}</div>
        <div class="summary-sub">Tespit Edilen Profil: {_format_int(len(detected_profiles))} · Günlük Adımı: {_format_int(len(safe_audit))}</div>
      </div>
    </section>

    <section class="counts-strip" aria-label="Kategori Kayıt Sayıları">
      <div class="count-card">
        <div class="count-num">{_format_int(len(browser_history))}</div>
        <div class="count-label">Tarayıcı Geçmişi</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(browser_downloads))}</div>
        <div class="count-label">İndirmeler</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(browser_cookie_metadata))}</div>
        <div class="count-label">Çerez Metadata Alan Adı</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(system_logs))}</div>
        <div class="count-label">Sistem Logları</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(processes))}</div>
        <div class="count-label">Çalışan İşlemler</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(network_connections))}</div>
        <div class="count-label">Ağ Bağlantıları</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(usb_history))}</div>
        <div class="count-label">USB Geçmişi</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(startup_items))}</div>
        <div class="count-label">Başlangıç/Görev</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(installed_software) + len(browser_extensions))}</div>
        <div class="count-label">Yazılım/Eklenti</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(recent_files) + len(dns_cache))}</div>
        <div class="count-label">Son Dosya/DNS</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(user_accounts))}</div>
        <div class="count-label">Kullanıcılar</div>
      </div>
      <div class="count-card">
        <div class="count-num">{_format_int(len(safe_audit))}</div>
        <div class="count-label">İşlem Günlüğü</div>
      </div>
    </section>

    <nav class="tabs-nav no-print" role="tablist" aria-label="Rapor Sekmeleri">
      <button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="tab-system">
        Sistem Özeti
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-history">
        Tarayıcı Geçmişi <span class="tab-count">{_format_int(len(browser_history))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-downloads">
        İndirmeler <span class="tab-count">{_format_int(len(browser_downloads))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-cookie-metadata">
        Çerez Metadata <span class="tab-count">{_format_int(len(browser_cookie_metadata))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-logs">
        Sistem Logları <span class="tab-count">{_format_int(len(system_logs))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-processes">
        İşlemler <span class="tab-count">{_format_int(len(processes))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-network">
        Ağ &amp; Wi-Fi <span class="tab-count">{_format_int(len(network_connections) + len(wifi_profiles) + len(arp_table) + len(network_shares))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-usb">
        USB Geçmişi <span class="tab-count">{_format_int(len(usb_history))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-startup">
        Başlangıç &amp; Görevler <span class="tab-count">{_format_int(len(startup_items))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-software">
        Yazılım &amp; Eklentiler <span class="tab-count">{_format_int(len(installed_software) + len(browser_extensions))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-recent-dns">
        Son Dosyalar &amp; DNS <span class="tab-count">{_format_int(len(recent_files) + len(dns_cache))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-users">
        Kullanıcılar <span class="tab-count">{_format_int(len(user_accounts))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-disk-sec">
        Disk, Servis &amp; Güvenlik <span class="tab-count">{_format_int(len(disk_volumes) + len(system_services) + len(security_status))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-exec">
        Çalıştırma &amp; Kabuk <span class="tab-count">{_format_int(len(prefetch_files) + len(shell_history))}</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="tab-audit">
        İşlem Günlüğü <span class="tab-count">{_format_int(len(safe_audit))}</span>
      </button>
    </nav>

    <main>
      {panel_system}
      {panel_history}
      {panel_downloads}
      {panel_cookie_metadata}
      {panel_logs}
      {panel_processes}
      {panel_network}
      {panel_usb}
      {panel_startup}
      {panel_software}
      {panel_recent_dns}
      {panel_users}
      {panel_disk_sec}
      {panel_exec}
      {panel_audit}
    </main>

    <footer class="report-footer">
      Bu rapor yalnızca yetkili canlı triage ve açık kullanıcı rızası kapsamında çevrimdışı olarak üretilmiştir.
      Dosya bütünlüğünü doğrulamak için çıktı klasöründeki <strong>hashes.sha256</strong> dosyasını kullanabilirsiniz.
    </footer>
  </div>

  <script>{_render_js()}</script>
</body>
</html>
"""

    with open(out_path, "w", encoding="utf-8") as report_file:
        report_file.write(html_document)

    return out_path
