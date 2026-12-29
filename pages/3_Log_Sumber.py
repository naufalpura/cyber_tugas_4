from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import common
import ui_utils

st.set_page_config(page_title="Log - AI Security SIEM", layout="wide")

st.title("Log & Monitoring")
st.caption(
    "Repositori alert, aksi SOAR, IP terblokir, dan mentah JSON. "
    "Halaman ini hanya membaca file; reset memerlukan konfirmasi."
)

st.link_button("← Dashboard", "/")

if st.button("Refresh"):
    st.rerun()

records = common.read_jsonl(common.ALERT_LOG)
blocked_ips = common.read_blocked_ips()

columns = st.columns(4)
columns[0].metric("Total Alert", len(records))
columns[1].metric(
    "Prediksi Ancaman",
    sum(1 for record in records if (record.get("ai_inference") or {}).get("prediction") != "BENIGN"),
)
columns[2].metric("IP Terblokir", len(blocked_ips))
columns[3].metric(
    "Sumber IP Unik",
    len({record.get("src_ip") for record in records if record.get("src_ip")}),
)

if not records:
    st.info("Belum ada alert. Jalankan halaman Simulasi atau layer1_2_stream.py.")
else:
    df = ui_utils.alerts_dataframe(records)

    with st.expander("Filter", expanded=False):
        filter1, filter2, filter3 = st.columns(3)
        predictions = filter1.multiselect(
            "Prediction",
            sorted(df["Prediction"].dropna().unique().tolist()),
        )
        actions = filter2.multiselect(
            "SOAR Action",
            sorted(df["SOAR Action"].dropna().unique().tolist()),
        )
        search = filter3.text_input("Cari IP (src atau dst)")

    filtered = df
    if predictions:
        filtered = filtered[filtered["Prediction"].isin(predictions)]
    if actions:
        filtered = filtered[filtered["SOAR Action"].isin(actions)]
    if search:
        mask = filtered["Src IP"].astype(str).str.contains(search, case=False, na=False)
        mask |= filtered["Dst IP"].astype(str).str.contains(search, case=False, na=False)
        filtered = filtered[mask]

    st.caption(f"{len(filtered)} dari {len(df)} alert ditampilkan.")
    st.dataframe(
        filtered.sort_values("Timestamp", ascending=False).head(500),
        width="stretch",
        hide_index=True,
    )

    left, right = st.columns(2)
    with left:
        st.download_button(
            "Download Filtered CSV",
            data=filtered.to_csv(index=False).encode("utf-8"),
            file_name="filtered_alerts.csv",
            mime="text/csv",
        )
    with right:
        st.download_button(
            "Download Semua JSON",
            data=json.dumps(records, indent=2, ensure_ascii=False).encode("utf-8"),
            file_name="alerts.json",
            mime="application/json",
        )

    st.subheader("Detail Alert & XAI")
    labels = [
        f"{record.get('timestamp', '')} | {record.get('src_ip', '')} -> "
        f"{record.get('dst_ip', '')}:{record.get('dst_port', '')} | "
        f"{(record.get('ai_inference') or {}).get('prediction', '?')}"
        for record in reversed(records)
    ]
    selected_index = st.selectbox(
        "Pilih alert",
        options=list(range(len(labels))),
        format_func=lambda option: labels[option],
    )
    selected = records[len(records) - 1 - selected_index]
    st.json(selected)
    xai = (selected.get("ai_inference") or {}).get("xai_top_features") or []
    if xai:
        st.dataframe(
            pd.DataFrame(xai),
            width="stretch",
            hide_index=True,
        )

st.subheader("Log Blokir IP (Layer 5 - SOAR)")
if common.BLOCKED_LOG.exists():
    content = common.BLOCKED_LOG.read_text(encoding="utf-8", errors="ignore")
    st.code(content[-6000:], language="text")
else:
    st.info("Belum ada IP yang diblokir.")

st.subheader("Metrik Pelatihan Terakhir")
training_metrics = common.load_metrics()
if training_metrics:
    st.write("Accuracy:", f"{float(training_metrics.get('accuracy', 0)):.4f}")
    st.json(training_metrics.get("binary", {}))
    st.text(training_metrics.get("classification_report", ""))
else:
    st.info("Belum ada metadata pelatihan (model_metrics.json).")

with st.expander("Reset data runtime", expanded=False):
    st.warning(
        "Ini akan menghapus alerts.jsonl, blocked_ips.log, dan "
        "simulation_summary.json. model.joblib tidak tersentuh."
    )
    confirm_reset = st.checkbox("Saya mengerti data log akan dihapus")
    if st.button(
        "Hapus Log",
        type="primary",
        disabled=not confirm_reset,
    ):
        common.reset_runtime_data()
        st.success("Log runtime dihapus.")
        st.rerun()