from __future__ import annotations

import json

import pandas as pd
import streamlit as st

import common
import ui_utils


def _load_bundle():
    try:
        return common.load_bundle(), None
    except Exception as exc:
        return None, str(exc)


def _alerts_frame(records: list[dict]) -> pd.DataFrame:
    return ui_utils.alerts_dataframe(records)


def _load_summary() -> dict | None:
    try:
        if not common.SUMMARY_PATH.exists():
            return None
        return json.loads(common.SUMMARY_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def render_sidebar_status() -> None:
    bundle, error = _load_bundle()
    if bundle is not None:
        st.success("Model: siap")
    else:
        st.error(f"Model belum siap: {error}")

    alerts = common.read_jsonl(common.ALERT_LOG)
    blocked_ips = common.read_blocked_ips()
    st.caption(f"Alerts: {len(alerts)} | IP blocked: {len(blocked_ips)}")

    metrics = common.load_metrics()
    if metrics:
        st.caption(
            "Last training accuracy: "
            f"{float(metrics.get('accuracy', 0)):.2%}"
        )

    if st.button("Refresh data"):
        st.rerun()


def _render_last_simulation() -> None:
    summary = _load_summary()
    st.subheader("Evaluasi Simulasi Terakhir")

    if not summary or not summary.get("metrics"):
        st.info(
            "Belum ada hasil simulasi. Jalankan halaman Simulasi atau skrip "
            "layer1_2_stream.py untuk menghasilkan evaluasi."
        )
        return

    metrics = summary["metrics"]
    ui_utils.metric_row(metrics)
    evaluation_total = int(metrics.get("counts", {}).get("total", 0))
    st.caption(
        f"Metrik dihitung dari {evaluation_total} aliran evaluasi; "
        "uji whitelist dilaporkan terpisah dan tidak ikut metrik."
    )

    left, right = st.columns(2)
    with left:
        ui_utils.per_class_table(metrics)
        ui_utils.confusion_table(metrics)
    with right:
        st.write("Konfigurasi")
        st.json(summary.get("config", {}))
        st.write("Aksi SOAR")
        st.json(summary.get("soar_counts", {}))
        st.write("IP terblokir")
        st.write(", ".join(summary.get("blocked_ips", [])) or "Tidak ada")
        whitelist = summary.get("whitelist_action")
        if whitelist:
            st.write("Uji whitelist:", whitelist)

    st.caption(
        f"Durasi simulasi: {float(summary.get('duration_s', 0)):.2f} detik | "
        f"Backend: {summary.get('config', {}).get('backend', '-')}"
    )


def _render_charts(df: pd.DataFrame) -> None:
    left, right = st.columns(2)
    with left:
        st.subheader("Distribusi Prediksi")
        st.bar_chart(df["Prediction"].value_counts())
    with right:
        st.subheader("Tindakan SOAR")
        st.bar_chart(df["SOAR Action"].value_counts())

    left, right = st.columns(2)
    with left:
        st.subheader("Distribusi Threat Score")
        bins = pd.cut(
            df["Threat Score"],
            bins=[0, 0.2, 0.4, 0.6, 0.8, 1.0001],
            include_lowest=True,
        )
        counts = bins.value_counts().sort_index()
        st.bar_chart(
            pd.DataFrame(
                {"jumlah": counts.values},
                index=[str(bucket) for bucket in counts.index],
            )
        )
    with right:
        st.subheader("MITRE ATT&CK Tactic")
        st.bar_chart(df["MITRE Tactic"].value_counts())


def _render_detail(records: list[dict]) -> None:
    st.subheader("Detail Alert & XAI")
    if not records:
        return

    labels = [
        f"{record.get('timestamp', '')} | {record.get('src_ip', '')} -> "
        f"{record.get('dst_ip', '')}:{record.get('dst_port', '')} | "
        f"{(record.get('ai_inference') or {}).get('prediction', '?')}"
        for record in reversed(records)
    ]
    index = st.selectbox(
        "Pilih alert",
        options=list(range(len(labels))),
        format_func=lambda option: labels[option],
    )
    selected = records[len(records) - 1 - index]

    left, right = st.columns([3, 2])
    with left:
        st.write("JSON Alert")
        st.json(selected)
        inference = selected.get("ai_inference") or {}
        xai = inference.get("xai_top_features") or []
        if xai:
            st.write("Bukti XAI (fitur terpenting model)")
            st.dataframe(
                pd.DataFrame(xai),
                width="stretch",
                hide_index=True,
            )
    with right:
        st.write("Respons SOAR")
        st.json(
            {
                "soar_action": selected.get("soar_action"),
                "mttr_ms": selected.get("mttr_ms"),
                "mitre_attack": selected.get("mitre_attack"),
            }
        )


def render_dashboard(show_quick_links: bool = True) -> None:
    st.title("End-to-End AI Security SIEM Dashboard")
    st.caption(
        "Layer 1-2: traffic generation -> Layer 3: AI inference -> Layer 5: SOAR "
        "-> Layer 4: monitoring dashboard."
    )

    if show_quick_links:
        left, middle, right = st.columns(3)
        left.page_link("pages/1_Simulasi.py", label="Simulasi End-to-End")
        middle.page_link("pages/2_Pelatihan.py", label="Pelatihan Model")
        right.page_link("pages/3_Log_Sumber.py", label="Log & Monitoring")

    bundle, error = _load_bundle()
    if bundle is not None:
        st.success(
            "Model aktif: "
            f"{bundle.get('model_type', 'RandomForest')} | "
            f"kelas={bundle.get('classes', [])}"
        )
    else:
        st.error(f"Model belum tersedia: {error}")

    records = common.read_jsonl(common.ALERT_LOG)
    df = _alerts_frame(records)

    if df.empty:
        st.warning(
            "Belum ada alert di alerts.jsonl. Jalankan simulasi terlebih dahulu."
        )
    else:
        total = len(df)
        attacks = int((df["Prediction"] != "BENIGN").sum())
        blocked_ips = common.read_blocked_ips()
        avg_mttd = float(df["MTTD (ms)"].mean()) if total else 0.0
        mttr_values = df.loc[df["MTTR (ms)"] > 0, "MTTR (ms)"]
        avg_mttr = float(mttr_values.mean()) if len(mttr_values) else 0.0
        top_action = df["SOAR Action"].value_counts()
        top_action_label = top_action.index[0] if len(top_action) else "-"
        top_action_count = int(top_action.iloc[0]) if len(top_action) else 0

        column1, column2, column3, column4 = st.columns(4)
        column1.metric("Total Aliran", total)
        column2.metric("Prediksi Ancaman", attacks)
        column3.metric("IP Terblokir", len(blocked_ips))
        column4.metric("Rata-rata MTTD", f"{avg_mttd:.2f} ms")

        column5, column6, column7, column8 = st.columns(4)
        column5.metric("Rata-rata MTTR", f"{avg_mttr:.2f} ms")
        column6.metric(
            "Aksi SOAR Terbanyak",
            f"{top_action_count}",
            help=top_action_label,
        )
        column7.metric(
            "Threat Score Rata-rata",
            f"{float(df['Threat Score'].mean()):.3f}",
        )
        column8.metric("Sumber IP Unik", int(df["Src IP"].nunique()))

        st.divider()
        _render_last_simulation()

    st.divider()
    st.subheader("Korelasi Log & Distribusi")
    if df.empty:
        st.info("Tabel data kosong.")
    else:
        _render_charts(df)

        with st.expander("Filter Alert", expanded=False):
            filter_left, filter_middle, filter_right = st.columns(3)
            predictions = filter_left.multiselect(
                "Prediction",
                sorted(df["Prediction"].dropna().unique().tolist()),
            )
            actions = filter_middle.multiselect(
                "SOAR Action",
                sorted(df["SOAR Action"].dropna().unique().tolist()),
            )
            search = filter_right.text_input("Cari IP")

        filtered = df
        if predictions:
            filtered = filtered[filtered["Prediction"].isin(predictions)]
        if actions:
            filtered = filtered[filtered["SOAR Action"].isin(actions)]
        if search:
            filtered = filtered[
                filtered["Src IP"].astype(str).str.contains(search, case=False, na=False)
                | filtered["Dst IP"].astype(str).str.contains(
                    search, case=False, na=False
                )
            ]

        st.caption(f"{len(filtered)} dari {len(df)} alert ditampilkan.")
        st.dataframe(
            filtered.sort_values("Timestamp", ascending=False).head(200),
            width="stretch",
            hide_index=True,
        )
        st.download_button(
            "Download Filtered CSV",
            data=filtered.to_csv(index=False).encode("utf-8"),
            file_name="filtered_alerts.csv",
            mime="text/csv",
        )

    _render_detail(records)

    st.subheader("Log Blokir IP (Layer 5 - SOAR)")
    if common.BLOCKED_LOG.exists():
        content = common.BLOCKED_LOG.read_text(encoding="utf-8", errors="ignore")
        st.code(content[-6000:], language="text")
    else:
        st.info("Belum ada IP yang diblokir.")

    training_metrics = common.load_metrics()
    if training_metrics:
        with st.expander("Metrik Pelatihan Terakhir", expanded=False):
            st.write("Accuracy:", f"{float(training_metrics.get('accuracy', 0)):.4f}")
            st.json(training_metrics.get("binary", {}))
            st.text(training_metrics.get("classification_report", ""))

    st.caption(
        "Sumber data: alerts.jsonl, blocked_ips.log, model.joblib, "
        "model_metrics.json, simulation_summary.json."
    )