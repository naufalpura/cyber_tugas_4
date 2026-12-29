from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

import common

RANDOM_STATE = 42
N_PER_CLASS = 600
TEST_SIZE = 0.20

MODEL_PATH = common.MODEL_PATH
METRICS_PATH = common.METRICS_PATH
FEATURES = common.FEATURES
CLASS_LABELS = common.CLASS_LABELS
DISPLAY_LABELS = common.DISPLAY_LABELS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


def generate_data(
    n_per_class: int = N_PER_CLASS,
    seed: int = RANDOM_STATE,
    include_evasion: bool = False,
):
    return common.generate_dataset(
        n_per_class=n_per_class,
        seed=seed,
        include_evasion=include_evasion,
    )


def prepare_data(df):
    return common.prepare_data(df)


def train_model(X_train, y_train, random_state: int = RANDOM_STATE):
    if len(X_train) == 0 or len(y_train) == 0:
        raise ValueError("Training data kosong.")
    if len(X_train) != len(y_train):
        raise ValueError("Jumlah X_train dan y_train berbeda.")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        random_state=random_state,
        class_weight="balanced",
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    return model


def evaluate_model(model, X_test, y_test):
    predictions = model.predict(X_test)
    labels = sorted(CLASS_LABELS.keys())
    target_names = [DISPLAY_LABELS[label] for label in labels]

    cm = confusion_matrix(y_test, predictions, labels=labels)
    report = classification_report(
        y_test,
        predictions,
        labels=labels,
        target_names=target_names,
        zero_division=0,
    )

    y_true_binary = (np.asarray(y_test) != 0).astype(int)
    y_pred_binary = (np.asarray(predictions) != 0).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        y_true_binary,
        y_pred_binary,
        labels=[0, 1],
    ).ravel()

    precision = float(precision_score(y_true_binary, y_pred_binary, zero_division=0))
    recall = float(recall_score(y_true_binary, y_pred_binary, zero_division=0))
    f1 = float(f1_score(y_true_binary, y_pred_binary, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    report_dict = classification_report(
        y_test,
        predictions,
        labels=labels,
        target_names=target_names,
        output_dict=True,
        zero_division=0,
    )
    per_class = {}
    for label, name in zip(labels, target_names):
        metrics = report_dict.get(name, {})
        per_class[name] = {
            "precision": float(metrics.get("precision", 0.0)),
            "recall": float(metrics.get("recall", 0.0)),
            "f1": float(metrics.get("f1-score", 0.0)),
            "support": int(metrics.get("support", 0)),
        }

    return {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "classification_report": report,
        "confusion_matrix": cm.tolist(),
        "labels": target_names,
        "per_class": per_class,
        "binary": {
            "tp": int(tp),
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "fpr": fpr,
        },
    }


def save_model(
    model,
    features,
    output_path=MODEL_PATH,
    label_names=None,
    random_state: int = RANDOM_STATE,
    model_type: str = "RandomForestClassifier",
    extra_metadata: dict | None = None,
):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    bundle = {
        "model": model,
        "features": list(features),
        "label_names": label_names or CLASS_LABELS,
        "random_state": random_state,
        "model_type": model_type,
        "classes": [int(value) for value in model.classes_],
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
    }
    if extra_metadata:
        bundle.update(extra_metadata)

    joblib.dump(bundle, output_path, compress=3)

    if not output_path.exists() or output_path.stat().st_size == 0:
        raise IOError("File model tidak berhasil dibuat.")

    return bundle


def save_metrics(metrics: dict, path=METRICS_PATH, model_path=MODEL_PATH) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(metrics)
    payload["model_path"] = str(Path(model_path))
    payload["saved_at"] = datetime.now(timezone.utc).isoformat()
    path.write_text(
        json.dumps(common.to_native(payload), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Train model deteksi intrusi jaringan sintetis."
    )
    parser.add_argument("--per-class", type=int, default=N_PER_CLASS)
    parser.add_argument("--test-size", type=float, default=TEST_SIZE)
    parser.add_argument("--seed", type=int, default=RANDOM_STATE)
    parser.add_argument(
        "--include-evasion",
        action="store_true",
        help="Tambahkan sampel EVASION_SLOW_RATE ke data training (label Brute Force).",
    )
    parser.add_argument("--model-path", default=str(MODEL_PATH))
    parser.add_argument("--metrics-path", default=str(METRICS_PATH))
    return parser.parse_args(argv)


def run_training(args) -> tuple[object, dict]:
    return train_pipeline(
        n_per_class=args.per_class,
        test_size=args.test_size,
        seed=args.seed,
        include_evasion=args.include_evasion,
        model_path=args.model_path,
        metrics_path=args.metrics_path,
    )


def train_pipeline(
    n_per_class: int = N_PER_CLASS,
    test_size: float = TEST_SIZE,
    seed: int = RANDOM_STATE,
    include_evasion: bool = False,
    model_path=MODEL_PATH,
    metrics_path=METRICS_PATH,
) -> tuple[object, dict]:
    logger.info("=" * 55)
    logger.info("NETWORK INTRUSION DETECTION - TRAINING PIPELINE")
    logger.info("=" * 55)

    df = generate_data(
        n_per_class=n_per_class,
        seed=seed,
        include_evasion=include_evasion,
    )
    X, y = prepare_data(df)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=seed,
        stratify=y,
    )

    logger.info(
        "Dataset: %s baris | Training: %s | Testing: %s",
        len(df),
        len(X_train),
        len(X_test),
    )

    model = train_model(X_train, y_train, random_state=seed)
    metrics = evaluate_model(model, X_test, y_test)

    metrics.update(
        {
            "dataset_rows": int(len(df)),
            "n_train": int(len(X_train)),
            "n_test": int(len(X_test)),
            "n_per_class": int(n_per_class),
            "include_evasion": bool(include_evasion),
            "class_counts": {
                DISPLAY_LABELS.get(int(label), str(label)): int(count)
                for label, count in df["label"].value_counts().sort_index().items()
            },
        }
    )

    save_model(
        model,
        FEATURES,
        output_path=model_path,
        label_names=CLASS_LABELS,
        random_state=seed,
        extra_metadata={
            "n_per_class": n_per_class,
            "include_evasion": include_evasion,
            "test_size": test_size,
        },
    )
    save_metrics(
        metrics,
        path=metrics_path,
        model_path=model_path,
    )

    logger.info(
        "Accuracy: %.4f (%.2f%%)",
        metrics["accuracy"],
        metrics["accuracy"] * 100,
    )
    logger.info(
        "Binary precision/recall/F1: %.3f / %.3f / %.3f",
        metrics["binary"]["precision"],
        metrics["binary"]["recall"],
        metrics["binary"]["f1"],
    )
    logger.info("Model disimpan: %s", Path(model_path).resolve())
    logger.info("Metrics disimpan: %s", Path(metrics_path).resolve())
    logger.info("Classification Report:\n%s", metrics["classification_report"])
    logger.info("Confusion Matrix:\n%s", np.array(metrics["confusion_matrix"]))

    return model, metrics


def main(argv=None):
    args = parse_args(argv)
    try:
        _, metrics = run_training(args)
        return 0, metrics
    except KeyboardInterrupt:
        logger.warning("Proses dihentikan oleh pengguna.")
        return 1, None
    except Exception:
        logger.exception("Pipeline training gagal.")
        return 1, None


if __name__ == "__main__":
    exit_code, _ = main()
    raise SystemExit(exit_code)