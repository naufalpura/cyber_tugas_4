from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import common
import report_export
import ui_utils

st.set_page_config(page_title="Simulasi - AI Security SIEM", layout="wide")

st.title("Simulasi End-to-End")
st.caption(
    "Generate traffic, jalankan inferensi AI, terapkan respons SOAR, lalu evaluasi "
    "metrik. Gunakan reset untuk memulai dari kondisi log yang kosong."
)

st.link_button("← Dashboard", "/")

bundle, error = None, None
try:
    bundle = common.load_bundle()
except Exception as exc:
    error = str(exc)

if bundle is None:
    st.error(f"Model belum tersedia: {error}")
    st.info("Latih model terlebih dahulu pada halaman Pelatihan.")
    st.stop()

with st.expander("Model aktif", expanded=False):
    st.write(f"Model: {bundle.get('model_type', 'RandomForestClassifier')}")
    st.write(f"Classes: {bundle.get('classes', [])}")
    st.write(f"Features: {', '.join(bundle.get('features', common.FEATURES))}")
    importances = getattr(bundle["model"], "feature_importances_", [])
    if len(importances) == len(bundle.get("features", [])):
        st.dataframe(
            pd.DataFrame(
                {
                    "Feature": bundle["features"],
                    "Importance": importances,
                }
            ).sort_values("Importance", ascending=False),
            width="stretch",
            hide_index=True,
        )

RECORDING_PRESET = {
    "BENIGN": 800,
    "PORT_SCAN": 200,
    "BRUTE_FORCE": 150,
    "EVASION_SLOW_RATE": 50,
}
RECORDING_DELAY_MS = 250

for _key, _value in {
    "sim_benign": 40,
    "sim_scan": 25,
    "sim_brute": 25,
    "sim_evasion": 10,
    "sim_seed": 42,
    "sim_backend": "local (in-process)",
    "sim_delay_ms": 0,
    "sim_reset": False,
}.items():
    st.session_state.setdefault(_key, _value)


def _apply_recording_preset() -> None:
    st.session_state["sim_benign"] = RECORDING_PRESET["BENIGN"]
    st.session_state["sim_scan"] = RECORDING_PRESET["PORT_SCAN"]
    st.session_state["sim_brute"] = RECORDING_PRESET["BRUTE_FORCE"]
    st.session_state["sim_evasion"] = RECORDING_PRESET["EVASION_SLOW_RATE"]
    st.session_state["sim_backend"] = "local (in-process)"
    st.session_state["sim_delay_ms"] = RECORDING_DELAY_MS
    st.rerun()


preset_col, preset_note_col = st.columns([1, 4])
with preset_col:
    if st.button("Terapkan preset ~7 menit"):
        _apply_recording_preset()
with preset_note_col:
    st.caption(
        f"Preset: {sum(RECORDING_PRESET.values())} aliran, "
        f"{RECORDING_DELAY_MS} ms/aliran; estimasi simulasi "
        f"±{(sum(RECORDING_PRESET.values()) + 1) * RECORDING_DELAY_MS / 1000 / 60:.1f} menit. "
        "Preset memakai mode lokal; Layer 3/5 tidak perlu dijalankan."
    )

with st.form("simulation_form"):
    col1, col2, col3, col4 = st.columns(4)
    benign = col1.number_input(
        "BENIGN", min_value=0, max_value=1000, step=5, key="sim_benign"
    )
    scan = col2.number_input(
        "PORT_SCAN", min_value=0, max_value=1000, step=5, key="sim_scan"
    )
    brute = col3.number_input(
        "BRUTE_FORCE", min_value=0, max_value=1000, step=5, key="sim_brute"
    )
    evasion = col4.number_input(
        "EVASION_SLOW_RATE",
        min_value=0,
        max_value=1000,
        step=5,
        key="sim_evasion",
    )

    seed = st.number_input(
        "Seed", min_value=0, max_value=100000, step=1, key="sim_seed"
    )
    backend = st.radio(
        "Backend",
        ["local (in-process)", "http (Layer 3/5 API)"],
        horizontal=True,
        key="sim_backend",
    )
    delay_ms = st.slider(
        "Delay per flow (ms)",
        min_value=0,
        max_value=1000,
        step=10,
        key="sim_delay_ms",
    )
    reset_logs = st.checkbox(
        "Reset alerts.jsonl dan blocked_ips.log sebelum simulasi",
        key="sim_reset",
    )

    submitted = st.form_submit_button("Mulai Simulasi", type="primary")

_preview_total = sum([int(benign), int(scan), int(brute), int(evasion)])
_preview_delay = int(delay_ms)
_preview_seconds = (_preview_total + 1) * _preview_delay / 1000 + 5
st.caption(
    f"Estimasi simulasi saat ini: {_preview_seconds / 60:.1f} menit "
    f"({_preview_total + 1} aliran termasuk whitelist, {_preview_delay} ms/aliran)."
)

if submitted:
    counts = {
        "BENIGN": int(benign),
        "PORT_SCAN": int(scan),
        "BRUTE_FORCE": int(brute),
        "EVASION_SLOW_RATE": int(evasion),
    }
    if sum(counts.values()) <= 0:
        st.error("Total aliran minimal 1.")
        st.stop()

    backend_mode = "local" if backend.startswith("local") else "http"
    api_url = "http://127.0.0.1:8017/predict"

    if backend_mode == "http":
        base_url = api_url[: -len("/predict")] if api_url.endswith("/predict") else api_url
        try:
            health = requests.get(f"{base_url}/health", timeout=2)
            health.raise_for_status()
            health_payload = health.json()
            if not health_payload.get("model_loaded"):
                st.error("Layer 3 berjalan tetapi model belum dimuat.")
                st.stop()
        except Exception as exc:
            st.error(
                "Layer 3 tidak dapat dijangkau. Jalankan: "
                "`uvicorn layer3_ai_api:app --host 127.0.0.1 --port 8017` "
                f"(detail: {exc})"
            )
            st.stop()

    progress_bar = st.progress(0.0, text="Mempersiapkan...")
    status_text = st.empty()

    def on_progress(completed: int, total: int, row: dict) -> None:
        percent = completed / max(1, total)
        progress_bar.progress(percent, text=f"{completed}/{total} aliran")
        status_text.text(
            f"{row['scenario']} -> {row['prediction']} "
            f"(score={row['threat_score']:.2f}) | {row['soar_action']}"
        )

    try:
        result = common.simulate(
            counts=counts,
            seed=int(seed),
            backend=backend_mode,
            api_url=api_url,
            delay_ms=int(delay_ms),
            reset=bool(reset_logs),
            progress=on_progress,
        )
    except Exception as exc:
        st.error(f"Simulasi gagal: {exc}")
        if backend_mode == "http":
            st.info(
                "Pastikan Layer 3 dan Layer 5 berjalan, lalu coba lagi "
                "atau gunakan mode lokal."
            )
        st.stop()

    progress_bar.progress(1.0, text="Selesai")
    st.session_state["sim_result"] = result
    common.save_summary(result)

result = st.session_state.get("sim_result")
if result is None:
    st.info("Konfigurasi di atas, tekan Mulai Simulasi untuk melihat hasil.")
else:
    st.divider()
    st.subheader("Hasil Simulasi")
    st.caption(
        f"Backend: {result['config']['backend']} | "
        f"Total evaluasi: {result['metrics']['counts']['total']} | "
        f"Durasi: {result['duration_s']:.2f} detik"
    )

    ui_utils.metric_row(result["metrics"])

    left, right = st.columns(2)
    with left:
        st.subheader("Metrik per Kelas")
        ui_utils.per_class_table(result["metrics"])
    with right:
        st.subheader("Confusion Matrix")
        ui_utils.confusion_table(result["metrics"])

    st.subheader("Performa per Skenario")
    evaluation_rows = [
        row for row in result["rows"] if row["scenario"] != "WHITELIST_TEST"
    ]
    scenario_rows = []
    for kind in common.SCENARIO_ORDER:
        subset = [row for row in evaluation_rows if row["scenario"] == kind]
        if not subset:
            continue
        attacks = sum(1 for row in subset if row["true_label"] != 0)
        detected = sum(
            1
            for row in subset
            if row["true_label"] != 0 and row["prediction"] != "BENIGN"
        )
        false_positives = sum(
            1
            for row in subset
            if row["true_label"] == 0 and row["prediction"] != "BENIGN"
        )
        scenario_rows.append(
            {
                "Skenario": kind,
                "Total": len(subset),
                "Attack": attacks,
                "Terdeteksi": detected,
                "False Positive": false_positives,
                "Deteksi": f"{detected / attacks:.1%}" if attacks else "N/A",
            }
        )
    st.dataframe(
        pd.DataFrame(scenario_rows),
        width="stretch",
        hide_index=True,
    )

    st.subheader("Aksi SOAR")
    soar_series = pd.Series(result["soar_counts"]).sort_values(ascending=False)
    if len(soar_series):
        st.bar_chart(soar_series)
        st.dataframe(
            pd.DataFrame(
                {
                    "Aksi SOAR": soar_series.index,
                    "Jumlah": soar_series.values,
                }
            ),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("Belum ada aksi SOAR.")

    whitelist = result.get("whitelist", {})
    if whitelist:
        row = whitelist.get("row", {})
        st.info(
            f"Uji whitelist 192.168.1.1: prediksi={row.get('prediction')} | "
            f"score={row.get('threat_score')} | aksi={whitelist.get('action')}"
        )

    st.subheader("Detail Aliran")
    ui_utils.render_rows(result["rows"], head=200)

    left, right = st.columns(2)
    with left:
        ui_utils.download_csv(result["rows"], "simulation_flows.csv")
    with right:
        ui_utils.download_json(result, "simulation_result.json")

    st.divider()
    st.subheader("Ekspor Log & Report")
    st.caption(
        "Satu unduhan ZIP berisi report.html mandiri, simulation_flows.csv, "
        "simulation_result.json, alerts.jsonl, blocked_ips.log, dan README.txt. "
        "report.html memuat metrik, per-skenario, aksi SOAR, IP terblokir, "
        "whitelist, dan log aliran; PDF tidak dihasilkan."
    )
    cache_key = (
        result.get("started_at"),
        result.get("finished_at"),
        len(result.get("rows", [])),
        common.ALERT_LOG.stat().st_mtime_ns if common.ALERT_LOG.exists() else 0,
        common.BLOCKED_LOG.stat().st_mtime_ns if common.BLOCKED_LOG.exists() else 0,
    )
    bundle = st.session_state.get("report_bundle")
    if bundle is None or bundle.get("key") != cache_key:
        try:
            logs = common.read_jsonl(common.ALERT_LOG)
            blocked_ips = common.read_blocked_ips()
            blocked_log_text = (
                common.BLOCKED_LOG.read_text(encoding="utf-8", errors="ignore")
                if common.BLOCKED_LOG.exists()
                else ""
            )
            data, filename = report_export.build_report_bundle(
                result,
                logs,
                blocked_ips,
                blocked_log_text,
            )
            st.session_state["report_bundle"] = {
                "key": cache_key,
                "data": data,
                "filename": filename,
            }
        except Exception as exc:
            st.session_state["report_bundle"] = None
            st.error(f"Gagal membuat ekspor: {exc}")
    bundle = st.session_state.get("report_bundle")
    if bundle:
        st.download_button(
            "Unduh ZIP: Laporan + Log",
            data=bundle["data"],
            file_name=bundle["filename"],
            mime="application/zip",
            type="primary",
        )

    