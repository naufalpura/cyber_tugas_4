from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st


def metric_row(metrics: dict) -> None:
    binary = metrics.get("binary", {})
    counts = metrics.get("counts", {})
    columns = st.columns(6)
    columns[0].metric("Total Evaluasi", counts.get("total", 0))
    columns[1].metric("Precision", f"{binary.get('precision', 0):.2%}")
    columns[2].metric("Recall", f"{binary.get('recall', 0):.2%}")
    columns[3].metric("F1-Score", f"{binary.get('f1', 0):.2%}")
    columns[4].metric("FPR", f"{binary.get('fpr', 0):.2%}")
    columns[5].metric("Akurasi", f"{binary.get('accuracy', 0):.2%}")


def per_class_table(metrics: dict) -> None:
    multiclass = metrics.get("multiclass", {})
    per_class = multiclass.get("per_class", {})
    if not per_class:
        st.info("Evaluasi multi-kelas tidak tersedia.")
        return

    rows = [
        {
            "Kelas": name,
            "Precision": values.get("precision", 0.0),
            "Recall": values.get("recall", 0.0),
            "F1": values.get("f1", 0.0),
            "Support": values.get("support", 0),
        }
        for name, values in per_class.items()
    ]
    st.dataframe(
        pd.DataFrame(rows),
        width="stretch",
        hide_index=True,
        column_config={
            "Precision": st.column_config.NumberColumn(format="%.3f"),
            "Recall": st.column_config.NumberColumn(format="%.3f"),
            "F1": st.column_config.NumberColumn(format="%.3f"),
        },
    )


def confusion_table(metrics: dict) -> None:
    multiclass = metrics.get("multiclass", {})
    matrix = multiclass.get("confusion_matrix", [])
    labels = multiclass.get("labels", [])
    if not matrix:
        st.info("Confusion matrix tidak tersedia.")
        return

    if len(labels) != len(matrix):
        labels = [f"Class {index}" for index in range(len(matrix))]

    df = pd.DataFrame(
        matrix,
        index=[f"true: {label}" for label in labels],
        columns=[f"pred: {label}" for label in labels],
    )
    st.dataframe(df, width="stretch")


def alerts_dataframe(records: list[dict]) -> pd.DataFrame:
    rows = []
    for record in records:
        inference = record.get("ai_inference") or {}
        mitre = record.get("mitre_attack") or {}
        rows.append(
            {
                "Timestamp": record.get("timestamp", ""),
                "Src IP": record.get("src_ip", ""),
                "Dst IP": record.get("dst_ip", ""),
                "Dst Port": record.get("dst_port", ""),
                "Prediction": inference.get("prediction", "UNKNOWN"),
                "Threat Score": float(inference.get("threat_score", 0) or 0),
                "MTTD (ms)": float(inference.get("latency_ms", 0) or 0),
                "MTTR (ms)": float(record.get("mttr_ms", 0) or 0),
                "MITRE Tactic": mitre.get("tactic", "None"),
                "MITRE ID": mitre.get("technique_id", "None"),
                "SOAR Action": record.get("soar_action", "UNKNOWN"),
            }
        )

    columns = [
        "Timestamp",
        "Src IP",
        "Dst IP",
        "Dst Port",
        "Prediction",
        "Threat Score",
        "MTTD (ms)",
        "MTTR (ms)",
        "MITRE Tactic",
        "MITRE ID",
        "SOAR Action",
    ]
    if not rows:
        return pd.DataFrame(columns=columns)
    return pd.DataFrame(rows)


def rows_dataframe(rows: list[dict], head: int | None = None) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame(
            columns=[
                "Scenario",
                "Timestamp",
                "Src IP",
                "Dst IP",
                "Dst Port",
                "True Label",
                "Prediction",
                "Threat Score",
                "AI Latency (ms)",
                "E2E (ms)",
                "SOAR Action",
                "MTTR (ms)",
                "Blocked",
            ]
        )

    data = []
    for row in rows:
        data.append(
            {
                "Scenario": row.get("scenario", ""),
                "Timestamp": row.get("timestamp", ""),
                "Src IP": row.get("src_ip", ""),
                "Dst IP": row.get("dst_ip", ""),
                "Dst Port": row.get("dst_port", ""),
                "True Label": row.get("true_name", row.get("true_label", "")),
                "Prediction": row.get("prediction", ""),
                "Threat Score": float(row.get("threat_score", 0) or 0),
                "AI Latency (ms)": float(row.get("latency_ms", 0) or 0),
                "E2E (ms)": float(row.get("e2e_ms", 0) or 0),
                "SOAR Action": row.get("soar_action", ""),
                "MTTR (ms)": float(row.get("mttr_ms", 0) or 0),
                "Blocked": bool(row.get("blocked", False)),
            }
        )

    df = pd.DataFrame(data)
    if head is not None:
        df = df.head(head)
    return df


def render_rows(rows: list[dict], head: int = 100) -> None:
    st.dataframe(
        rows_dataframe(rows, head=head),
        width="stretch",
        hide_index=True,
    )


def download_csv(rows: list[dict], filename: str) -> None:
    st.download_button(
        "Download CSV",
        data=rows_dataframe(rows).to_csv(index=False).encode("utf-8"),
        file_name=filename,
        mime="text/csv",
    )


def download_json(payload: Any, filename: str) -> None:
    st.download_button(
        "Download JSON",
        data=json.dumps(payload, indent=2, default=str).encode("utf-8"),
        file_name=filename,
        mime="application/json",
    )