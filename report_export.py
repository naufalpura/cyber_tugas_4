from __future__ import annotations

import html
import io
import json
import zipfile
from datetime import datetime
from typing import Any

import common
import ui_utils


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _pct(value: Any) -> str:
    try:
        return f"{float(value):.2%}"
    except (TypeError, ValueError):
        return "N/A"


def _table(
    headers: list[str],
    rows: list[list[Any]],
    empty: str = "Belum ada data.",
) -> str:
    if not rows:
        return f'<p class="empty">{_e(empty)}</p>'
    head = "".join(f"<th>{_e(header)}</th>" for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _cards(items: list[tuple[str, str, str]]) -> str:
    return (
        '<div class="cards">'
        + "".join(
            f'<div class="card"><div class="label">{_e(label)}</div>'
            f'<div class="value tone-{tone}">{_e(value)}</div></div>'
            for label, value, tone in items
        )
        + "</div>"
    )


def _scenario_rows(result: dict) -> list[list[Any]]:
    rows = [
        row
        for row in result.get("rows", [])
        if row.get("scenario") != "WHITELIST_TEST"
    ]
    output: list[list[Any]] = []
    for kind in common.SCENARIO_ORDER:
        subset = [row for row in rows if row.get("scenario") == kind]
        if not subset:
            continue
        attacks = sum(1 for row in subset if int(row.get("true_label", 0)) != 0)
        detected = sum(
            1
            for row in subset
            if int(row.get("true_label", 0)) != 0
            and row.get("prediction") != "BENIGN"
        )
        false_positives = sum(
            1
            for row in subset
            if int(row.get("true_label", 0)) == 0
            and row.get("prediction") != "BENIGN"
        )
        output.append(
            [
                kind,
                str(len(subset)),
                str(attacks),
                str(detected),
                str(false_positives),
                f"{detected / attacks:.1%}" if attacks else "N/A",
            ]
        )
    return output


def _log_rows(result: dict, limit: int = 200) -> tuple[list[list[Any]], int]:
    rows = result.get("rows", [])
    display = rows[-limit:]
    start = len(rows) - len(display)
    output: list[list[Any]] = []
    for offset, row in enumerate(display, start=start):
        output.append(
            [
                str(offset + 1),
                row.get("scenario", ""),
                row.get("src_ip", ""),
                f"{row.get('dst_ip', '')}:{row.get('dst_port', '')}",
                row.get("true_name", row.get("true_label", "")),
                row.get("prediction", ""),
                f"{float(row.get('threat_score', 0) or 0):.3f}",
                row.get("soar_action", ""),
                "Ya" if row.get("blocked") else "Tidak",
            ]
        )
    return output, len(rows)


_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font-family: Arial, Helvetica, sans-serif; background: #eef2f7; color: #172033; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 24px; }
header { background: #14213d; color: #fff; padding: 24px; border-radius: 12px; }
header h1 { margin: 0 0 6px; font-size: 24px; }
header p { margin: 4px 0; color: #c9d4e6; }
header button { margin-top: 12px; }
section { background: #fff; margin-top: 18px; padding: 18px 20px; border-radius: 10px; box-shadow: 0 1px 4px rgba(20, 33, 61, 0.12); }
h2 { margin: 0 0 8px; font-size: 18px; border-bottom: 2px solid #dce3ec; padding-bottom: 8px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-top: 14px; }
.card { border: 1px solid #dce3ec; border-radius: 8px; padding: 12px; background: #f8fafc; }
.card .label { font-size: 11px; color: #5b6879; text-transform: uppercase; letter-spacing: 0.04em; }
.card .value { font-size: 20px; font-weight: bold; margin-top: 4px; }
.tone-cyan { color: #0b6e99; }
.tone-green { color: #1b7a3d; }
.tone-red { color: #b3261e; }
.tone-amber { color: #9a6700; }
.tone-purple { color: #6a3d9a; }
.tone-muted { color: #5b6879; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border: 1px solid #dce3ec; padding: 7px 8px; text-align: left; vertical-align: top; }
th { background: #e8edf4; }
tr:nth-child(even) td { background: #f8fafc; }
.small { font-size: 12px; color: #5b6879; }
.note { background: #fff8e6; border-left: 4px solid #f0b429; padding: 10px 12px; margin-top: 12px; }
.empty { color: #5b6879; font-style: italic; }
button { background: #14213d; color: #fff; border: 0; border-radius: 6px; padding: 9px 14px; cursor: pointer; }
@media print {
  body { background: #fff; }
  .wrap { padding: 0; }
  section { box-shadow: none; margin-top: 12px; page-break-inside: avoid; }
  button { display: none; }
}
"""


def build_report_html(
    result: dict,
    logs: list[dict],
    blocked_ips: list[str],
) -> str:
    metrics = result.get("metrics", {}) or {}
    binary = metrics.get("binary", {}) or {}
    counts = metrics.get("counts", {}) or {}
    multiclass = metrics.get("multiclass", {}) or {}
    per_class = multiclass.get("per_class", {}) or {}
    matrix = multiclass.get("confusion_matrix", []) or []
    labels = multiclass.get("labels", []) or []
    rows = result.get("rows", []) or []
    config = result.get("config", {}) or {}
    model = result.get("model", {}) or {}
    whitelist = result.get("whitelist", {}) or {}
    whitelist_row = whitelist.get("row", {}) or {}
    generated = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    evaluation_rows = [
        row for row in rows if row.get("scenario") != "WHITELIST_TEST"
    ]
    attacks = sum(
        1 for row in evaluation_rows if int(row.get("true_label", 0)) != 0
    )
    detected = sum(
        1
        for row in evaluation_rows
        if int(row.get("true_label", 0)) != 0
        and row.get("prediction") != "BENIGN"
    )

    meta_rows = [
        ["Dibuat", generated],
        ["Mulai", str(result.get("started_at", ""))],
        ["Selesai", str(result.get("finished_at", ""))],
        ["Durasi", f"{float(result.get('duration_s', 0)):.2f} detik"],
        ["Backend", str(config.get("backend", ""))],
        ["Seed", str(config.get("seed", ""))],
        ["Jumlah aliran", json.dumps(config.get("counts", {}), ensure_ascii=False)],
        ["Delay per aliran", f"{int(config.get('delay_ms', 0))} ms"],
        ["Reset log", "Ya" if config.get("reset") else "Tidak"],
        ["Endpoint", str(config.get("api_url") or "-")],
        ["Model", str(model.get("model_type", ""))],
        ["Kelas", ", ".join(str(item) for item in model.get("classes", []))],
        ["Features", ", ".join(str(item) for item in model.get("features", []))],
    ]

    cards = _cards(
        [
            ("Total Evaluasi", str(counts.get("total", 0)), "cyan"),
            ("Serangan", str(counts.get("attacks", 0)), "red"),
            ("Terdeteksi", str(binary.get("tp", detected)), "green"),
            ("Precision", _pct(binary.get("precision", 0)), "amber"),
            ("Recall", _pct(binary.get("recall", 0)), "cyan"),
            ("F1", _pct(binary.get("f1", 0)), "purple"),
            ("FPR", _pct(binary.get("fpr", 0)), "muted"),
            ("Akurasi", _pct(binary.get("accuracy", 0)), "green"),
        ]
    )

    per_class_rows = [
        [
            name,
            _pct(values.get("precision", 0)),
            _pct(values.get("recall", 0)),
            _pct(values.get("f1", 0)),
            str(values.get("support", 0)),
        ]
        for name, values in per_class.items()
    ]

    if matrix and labels:
        cm_rows = [
            [f"true: {labels[index]}"] + [str(value) for value in row]
            for index, row in enumerate(matrix)
        ]
        cm_table = _table(
            [f"pred: {label}" for label in labels],
            cm_rows,
            empty="Confusion matrix multi-kelas tidak tersedia.",
        )
    else:
        cm_table = ""

    binary_table = _table(
        ["Actual \\ Pred", "BENIGN", "ATTACK"],
        [
            ["BENIGN", str(binary.get("tn", 0)), str(binary.get("fn", 0))],
            ["ATTACK", str(binary.get("fp", 0)), str(binary.get("tp", 0))],
        ],
    )

    soar_rows = [
        [action, str(count)]
        for action, count in sorted(
            (result.get("soar_counts", {}) or {}).items(),
            key=lambda item: -item[1],
        )
    ]
    if not soar_rows:
        soar_rows = [["-", "0"]]

    log_table, total_rows = _log_rows(result)
    log_note = (
        f"Menampilkan {len(log_table)} dari {total_rows} baris aliran simulasi. "
        "Seluruh log tersedia di `alerts.jsonl` dan `simulation_flows.csv` dalam ZIP."
    )
    if logs and len(logs) != total_rows:
        log_note += (
            f" `alerts.jsonl` memuat {len(logs)} entri; tampilan di laporan ini "
            "hanya aliran dari simulasi terakhir."
        )
    if not logs:
        log_note += " Log runtime kosong."

    whitelist_table = _table(
        ["Item", "Nilai"],
        [
            ["Sumber", f"{whitelist_row.get('src_ip', '-')} -> "
            f"{whitelist_row.get('dst_ip', '-')}:{whitelist_row.get('dst_port', '-')}"],
            ["Prediksi", str(whitelist_row.get("prediction", "-"))],
            ["Score", f"{float(whitelist_row.get('threat_score', 0) or 0):.3f}"],
            ["Aksi SOAR", str(whitelist.get("action", "-"))],
        ],
        "Tidak ada uji whitelist.",
    )

    multiclass_section = (
        f"<section><h2>Confusion Matrix Multi-kelas</h2>{cm_table}</section>"
        if cm_table
        else ""
    )

    return f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>Laporan Simulasi AI Security SIEM</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
<header>
<h1>Laporan Simulasi AI Security SIEM</h1>
<p>{_e(generated)} · {_e(config.get("backend", "-"))} · {_e(counts.get("total", 0))} aliran evaluasi</p>
<p><button onclick="window.print()">Cetak</button></p>
</header>
<section>
<h2>Ringkasan Eksekusi</h2>
{_table(["Item", "Nilai"], meta_rows)}
{cards}
</section>
<section>
<h2>Metrik Binary</h2>
{binary_table}
<p class="small">
  TP={_e(binary.get("tp", 0))} · TN={_e(binary.get("tn", 0))} ·
  FP={_e(binary.get("fp", 0))} · FN={_e(binary.get("fn", 0))}
</p>
</section>
<section>
<h2>Metrik Multi-kelas</h2>
{_table(
    ["Kelas", "Precision", "Recall", "F1", "Support"],
    per_class_rows,
    empty="Evaluasi multi-kelas tidak tersedia.",
)}
{multiclass_section}
</section>
<section>
<h2>Performa per Skenario</h2>
{_table(
    ["Skenario", "Total", "Serangan", "Terdeteksi", "False Positive", "Deteksi"],
    _scenario_rows(result),
)}
</section>
<section>
<h2>Aksi SOAR</h2>
{_table(["Aksi SOAR", "Jumlah"], soar_rows)}
</section>
<section>
<h2>IP Terblokir & Whitelist</h2>
<h3>IP Terblokir</h3>
{_table(["IP"], [[ip] for ip in blocked_ips], "Tidak ada IP terblokir.")}
<h3>Uji Whitelist</h3>
{whitelist_table}
</section>
<section>
<h2>Log Aliran</h2>
{_table(
    ["#", "Skenario", "Sumber IP", "Tujuan", "True", "Prediksi", "Score", "Aksi SOAR", "Blokir"],
    log_table,
    empty="Belum ada aliran.",
)}
<p class="note">{_e(log_note)}</p>
</section>
<footer>
<p class="small">
Laporan ini dibuat oleh halaman Simulasi pada AI Security SIEM. Data mentah
dan log lengkap tersedia dalam arsip ZIP yang sama.
</p>
</footer>
</div>
</body>
</html>
"""


def build_report_bundle(
    result: dict,
    logs: list[dict],
    blocked_ips: list[str],
    blocked_log_text: str = "",
) -> tuple[bytes, str]:
    generated = datetime.now()
    filename = f"siem_report_{generated.strftime('%Y%m%d_%H%M%S')}.zip"
    report_html = build_report_html(result, logs, blocked_ips)
    flows_csv = ui_utils.rows_dataframe(result.get("rows", [])).to_csv(index=False)
    result_json = json.dumps(result, indent=2, ensure_ascii=False, default=str)
    alerts_jsonl = "".join(
        json.dumps(record, ensure_ascii=False, default=str) + "\n"
        for record in logs
    )
    blocked_log = blocked_log_text or (
        "\n".join(blocked_ips) + ("\n" if blocked_ips else "")
    )
    log_note = (
        " (memuat entri run sebelumnya)"
        if logs and len(logs) != len(result.get("rows", []))
        else ""
    )
    readme = f"""Laporan Simulasi AI Security SIEM
Dibuat: {generated.strftime('%d/%m/%Y %H:%M:%S')}

Isi arsip:
- report.html: laporan ringkas; buka di browser dan gunakan Print bila perlu.
- simulation_flows.csv: semua baris aliran dari simulasi ini.
- simulation_result.json: hasil lengkap simulasi ini.
- alerts.jsonl: log runtime alerts.jsonl{log_note}.
- blocked_ips.log: log blokir SOAR.
- README.txt: file ini.
"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.html", report_html)
        archive.writestr("simulation_flows.csv", flows_csv)
        archive.writestr("simulation_result.json", result_json)
        archive.writestr("alerts.jsonl", alerts_jsonl)
        archive.writestr("blocked_ips.log", blocked_log)
        archive.writestr("README.txt", readme)
    return buffer.getvalue(), filename