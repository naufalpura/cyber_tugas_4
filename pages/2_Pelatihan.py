from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import common
import train_model
import ui_utils

st.set_page_config(page_title="Pelatihan - AI Security SIEM", layout="wide")

st.title("Pelatihan Model")
st.caption(
    "Generate dataset sintetis, latih Random Forest, evaluasi, lalu simpan "
    "model.joblib dan model_metrics.json."
)

st.link_button("← Dashboard", "/")

current_bundle = None
try:
    current_bundle = common.load_bundle()
except Exception:
    current_bundle = None

if current_bundle is not None:
    st.success("Model tersedia di model.joblib.")
    with st.expander("Model saat ini", expanded=False):
        st.write(f"Type: {current_bundle.get('model_type', 'RandomForestClassifier')}")
        st.write(f"Classes: {current_bundle.get('classes', [])}")
        st.write(f"Features: {', '.join(current_bundle.get('features', common.FEATURES))}")
        st.write(f"Trained at: {current_bundle.get('trained_at', '-')}")
else:
    st.info("Belum ada model. Latih di bawah atau jalankan train_model.py.")

with st.form("training_form"):
    per_class = st.number_input(
        "Samples per class",
        min_value=50,
        max_value=3000,
        value=600,
        step=50,
    )
    test_size = st.slider("Test size", min_value=0.10, max_value=0.50, value=0.20, step=0.05)
    seed = st.number_input("Random seed", min_value=0, max_value=100000, value=42, step=1)
    include_evasion = st.checkbox(
        "Include EVASION_SLOW_RATE in training (label Brute Force)"
    )
    submitted = st.form_submit_button("Latih Model", type="primary")

if submitted:
    with st.spinner("Melatih dan mengevaluasi model..."):
        try:
            _model, metrics = train_model.train_pipeline(
                n_per_class=int(per_class),
                test_size=float(test_size),
                seed=int(seed),
                include_evasion=bool(include_evasion),
            )
        except Exception as exc:
            st.error(f"Training gagal: {exc}")
            st.stop()

    st.session_state["train_metrics"] = metrics
    st.success("Model dan metrics berhasil disimpan.")

metrics = st.session_state.get("train_metrics") or common.load_metrics()
if not metrics:
    st.info("Belum ada hasil pelatihan. Jalankan formulir di atas.")
else:
    st.divider()
    st.subheader("Hasil Evaluasi")

    binary = metrics.get("binary", {})
    multiclass_accuracy = metrics.get("accuracy", 0)
    columns = st.columns(4)
    columns[0].metric("Accuracy Multi-kelas", f"{float(multiclass_accuracy):.2%}")
    columns[1].metric("Binary Precision", f"{float(binary.get('precision', 0)):.2%}")
    columns[2].metric("Binary Recall", f"{float(binary.get('recall', 0)):.2%}")
    columns[3].metric("Binary F1", f"{float(binary.get('f1', 0)):.2%}")

    st.caption(
        f"Dataset: {metrics.get('dataset_rows', '-')} baris | "
        f"Train: {metrics.get('n_train', '-')} | Test: {metrics.get('n_test', '-')} | "
        f"Per class: {metrics.get('n_per_class', '-')} | "
        f"Include evasion: {metrics.get('include_evasion', False)}"
    )

    left, right = st.columns(2)
    with left:
        st.subheader("Classification Report")
        st.code(metrics.get("classification_report", ""), language="text")
    with right:
        st.subheader("Per Kelas")
        per_class = metrics.get("per_class", {})
        if per_class:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Kelas": name,
                            "Precision": values.get("precision", 0),
                            "Recall": values.get("recall", 0),
                            "F1": values.get("f1", 0),
                            "Support": values.get("support", 0),
                        }
                        for name, values in per_class.items()
                    ]
                ),
                width="stretch",
                hide_index=True,
            )

        st.subheader("Confusion Matrix")
        matrix = metrics.get("confusion_matrix", [])
        labels = metrics.get("labels", [])
        if matrix:
            st.dataframe(
                pd.DataFrame(
                    matrix,
                    index=[f"true: {label}" for label in labels],
                    columns=[f"pred: {label}" for label in labels],
                ),
                width="stretch",
            )

    st.subheader("Distribusi Kelas Dataset")
    class_counts = metrics.get("class_counts", {})
    if class_counts:
        st.dataframe(
            pd.DataFrame(
                {
                    "Kelas": list(class_counts.keys()),
                    "Jumlah": list(class_counts.values()),
                }
            ),
            width="stretch",
            hide_index=True,
        )

    st.subheader("Feature Importance")
    try:
        bundle = common.load_bundle()
        importances = getattr(bundle["model"], "feature_importances_", [])
        features = bundle.get("features", common.FEATURES)
        if len(importances) == len(features):
            importance_df = pd.DataFrame(
                {"Feature": features, "Importance": importances}
            ).sort_values("Importance", ascending=False)
            st.dataframe(importance_df, width="stretch", hide_index=True)
            st.bar_chart(importance_df.set_index("Feature")["Importance"])
    except Exception as exc:
        st.info(f"Feature importance tidak tersedia: {exc}")

    if common.MODEL_PATH.exists():
        st.caption(
            f"Model: {common.MODEL_PATH} ({common.MODEL_PATH.stat().st_size:,} bytes)"
        )
    if common.METRICS_PATH.exists():
        st.caption(
            f"Metrics: {common.METRICS_PATH} ({common.METRICS_PATH.stat().st_size:,} bytes)"
        )

    st.info(
        "Retraining akan menimpa model.joblib dan model_metrics.json. "
        "Halaman Simulasi memakai model yang tersimpan."
    )

    with st.expander("Unduh metrics JSON", expanded=False):
        ui_utils.download_json(metrics, "model_metrics.json")