from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
)

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model.joblib"
METRICS_PATH = BASE_DIR / "model_metrics.json"
ALERT_LOG = BASE_DIR / "alerts.jsonl"
BLOCKED_LOG = BASE_DIR / "blocked_ips.log"
SUMMARY_PATH = BASE_DIR / "simulation_summary.json"

FEATURES = [
    "flow_duration",
    "flow_packets_s",
    "syn_flag_count",
    "pkt_len_mean",
    "failed_login_attempts",
]

CLASS_LABELS = {
    0: "BENIGN",
    1: "PORT_SCAN",
    2: "BRUTE_FORCE",
}

DISPLAY_LABELS = {
    0: "BENIGN",
    1: "Port Scanning",
    2: "Brute Force",
}

CLASS_TO_DISPLAY = {value: key for key, value in DISPLAY_LABELS.items()}

MITRE_ATTACK = {
    1: ("Discovery", "T1046"),
    2: ("Credential Access", "T1110"),
}

WHITELIST_IPS = {"127.0.0.1", "192.168.1.1", "10.0.0.1"}

SOAR_CALL_THRESHOLD = 0.40
ESCALATE_THRESHOLD = 0.50
BLOCK_THRESHOLD = 0.80

DEFAULT_SCENARIOS = {
    "BENIGN": 40,
    "PORT_SCAN": 25,
    "BRUTE_FORCE": 25,
    "EVASION_SLOW_RATE": 10,
}

SCENARIO_ORDER = [
    "BENIGN",
    "PORT_SCAN",
    "BRUTE_FORCE",
    "EVASION_SLOW_RATE",
]

_JSONL_LOCK = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _native(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _native(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_native(item) for item in value]
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    return value


to_native = _native


def make_flow(kind: str, rng: np.random.Generator | None = None) -> tuple[dict, int]:
    rng = rng or np.random.default_rng()

    if kind == "BENIGN":
        return {
            "src_ip": f"192.168.1.{int(rng.integers(10, 50))}",
            "dst_ip": "10.0.0.10",
            "dst_port": 443,
            "flow_duration": float(rng.uniform(0.5, 8.0)),
            "flow_packets_s": float(rng.uniform(2, 25)),
            "syn_flag_count": int(rng.integers(0, 2)),
            "pkt_len_mean": float(rng.uniform(100, 1100)),
            "failed_login_attempts": int(rng.integers(0, 3)),
        }, 0

    if kind == "PORT_SCAN":
        return {
            "src_ip": "203.0.113.45",
            "dst_ip": "10.0.0.10",
            "dst_port": int(rng.choice([21, 22, 23, 80, 443, 3306])),
            "flow_duration": float(rng.uniform(0.05, 1.0)),
            "flow_packets_s": float(rng.uniform(100, 280)),
            "syn_flag_count": int(rng.integers(15, 55)),
            "pkt_len_mean": float(rng.uniform(42, 75)),
            "failed_login_attempts": 0,
        }, 1

    if kind == "BRUTE_FORCE":
        return {
            "src_ip": "198.51.100.77",
            "dst_ip": "10.0.0.10",
            "dst_port": 22,
            "flow_duration": float(rng.uniform(0.8, 4.0)),
            "flow_packets_s": float(rng.uniform(25, 75)),
            "syn_flag_count": int(rng.integers(3, 9)),
            "pkt_len_mean": float(rng.uniform(90, 220)),
            "failed_login_attempts": int(rng.integers(10, 28)),
        }, 2

    if kind == "EVASION_SLOW_RATE":
        return {
            "src_ip": "198.51.100.99",
            "dst_ip": "10.0.0.10",
            "dst_port": 22,
            "flow_duration": float(rng.uniform(5.0, 9.5)),
            "flow_packets_s": float(rng.uniform(10, 28)),
            "syn_flag_count": int(rng.integers(1, 4)),
            "pkt_len_mean": float(rng.uniform(80, 180)),
            "failed_login_attempts": int(rng.integers(4, 9)),
        }, 2

    raise ValueError(f"Unknown scenario: {kind}")


def generate_dataset(
    n_per_class: int = 600,
    seed: int = 42,
    include_evasion: bool = False,
) -> pd.DataFrame:
    if not isinstance(n_per_class, int) or n_per_class <= 0:
        raise ValueError("n_per_class harus berupa integer positif.")

    rng = np.random.default_rng(seed)
    rows: list[list[float]] = []

    for _ in range(n_per_class):
        rows.append(
            [
                float(rng.uniform(0.1, 10.0)),
                float(rng.uniform(1, 30)),
                int(rng.integers(0, 2)),
                float(rng.uniform(60, 1200)),
                int(rng.integers(1, 5)),
                0,
            ]
        )

    for _ in range(n_per_class):
        rows.append(
            [
                float(rng.uniform(0.01, 1.5)),
                float(rng.uniform(80, 300)),
                int(rng.integers(10, 60)),
                float(rng.uniform(40, 80)),
                0,
                1,
            ]
        )

    for _ in range(n_per_class):
        rows.append(
            [
                float(rng.uniform(0.5, 5.0)),
                float(rng.uniform(20, 80)),
                int(rng.integers(2, 10)),
                float(rng.uniform(80, 250)),
                int(rng.integers(8, 30)),
                2,
            ]
        )

    if include_evasion:
        for _ in range(max(50, n_per_class // 4)):
            flow, _label = make_flow("EVASION_SLOW_RATE", rng)
            rows.append(
                [
                    flow["flow_duration"],
                    flow["flow_packets_s"],
                    flow["syn_flag_count"],
                    flow["pkt_len_mean"],
                    flow["failed_login_attempts"],
                    2,
                ]
            )

    df = pd.DataFrame(rows, columns=FEATURES + ["label"])

    if df.empty:
        raise ValueError("Dataset kosong.")
    if df.isnull().values.any():
        raise ValueError("Dataset mengandung nilai null.")
    if not np.isfinite(df[FEATURES].to_numpy(dtype=float)).all():
        raise ValueError("Dataset mengandung nilai tidak valid.")
    if df["label"].nunique() != 3:
        raise ValueError("Jumlah kelas tidak sesuai.")

    return df


def prepare_data(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input harus berupa pandas DataFrame.")

    required = FEATURES + ["label"]
    missing = set(required) - set(df.columns)
    if missing:
        raise ValueError(f"Kolom tidak ditemukan: {sorted(missing)}")
    if df.empty:
        raise ValueError("Dataset tidak boleh kosong.")
    if df[required].isnull().any().any():
        raise ValueError("Dataset memiliki missing values.")

    x = df[FEATURES].copy()
    y = df["label"].copy()

    if not np.isfinite(x.to_numpy(dtype=float)).all():
        raise ValueError("Fitur memiliki nilai NaN atau Infinity.")
    if y.nunique() < 2:
        raise ValueError("Minimal harus terdapat dua kelas.")
    if not set(y.unique()).issubset(CLASS_LABELS.keys()):
        raise ValueError("Ditemukan label yang tidak dikenal.")

    return x, y


def load_bundle(path: Path | str = MODEL_PATH) -> dict:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Model tidak ditemukan: {path}. Jalankan train_model.py atau halaman Pelatihan."
        )

    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("Format model.joblib tidak valid.")

    features = bundle.get("features") or FEATURES
    if set(features) != set(FEATURES):
        raise ValueError("Fitur model tidak sesuai dengan fitur yang dikenali.")

    bundle["features"] = list(features)
    return bundle


def predict_bundle(bundle: dict, flow: dict) -> dict:
    model = bundle["model"]
    features = bundle["features"]

    try:
        x_array = np.array(
            [[float(flow[name]) for name in features]],
            dtype=float,
        )
    except KeyError as exc:
        raise KeyError(f"Fitur tidak ada pada flow: {exc.args[0]}") from exc

    if hasattr(model, "feature_names_in_"):
        x_input = pd.DataFrame(x_array, columns=features)
    else:
        x_input = x_array

    probabilities = model.predict_proba(x_input)[0]
    classes = [int(value) for value in model.classes_]
    predicted_index = int(np.argmax(probabilities))
    predicted_class = classes[predicted_index]
    prediction = DISPLAY_LABELS.get(predicted_class, f"CLASS_{predicted_class}")

    benign_index = classes.index(0) if 0 in classes else None
    p_benign = float(probabilities[benign_index]) if benign_index is not None else 0.0
    threat_score = float(np.clip(1.0 - p_benign, 0.0, 1.0))

    importances = getattr(model, "feature_importances_", None)
    if importances is None or len(importances) != len(features):
        importances = np.ones(len(features), dtype=float) / len(features)

    top_indices = np.argsort(importances)[::-1][:3]
    xai = [
        {
            "feature": features[index],
            "value": float(x_array[0][index]),
            "importance": round(float(importances[index]), 3),
        }
        for index in top_indices
    ]

    tactic, technique = MITRE_ATTACK.get(predicted_class, ("None", "None"))

    return {
        "prediction": prediction,
        "predicted_class": predicted_class,
        "threat_score": round(threat_score, 3),
        "latency_ms": 0.0,
        "probabilities": {
            DISPLAY_LABELS.get(value, str(value)): float(probabilities[index])
            for index, value in enumerate(classes)
        },
        "xai_top_features": xai,
        "mitre_attack": {"tactic": tactic, "technique_id": technique},
    }


def build_alert(
    flow: dict,
    prediction: str,
    threat_score: float,
    latency_ms: float,
    xai: list[dict],
    soar_action: str,
    mttr_ms: float,
    timestamp: str | None = None,
) -> dict:
    tactic, technique = "None", "None"
    for class_id, (mitre_tactic, mitre_technique) in MITRE_ATTACK.items():
        if DISPLAY_LABELS.get(class_id) == prediction:
            tactic, technique = mitre_tactic, mitre_technique
            break

    return {
        "timestamp": timestamp or _now(),
        "src_ip": flow["src_ip"],
        "dst_ip": flow["dst_ip"],
        "dst_port": int(flow["dst_port"]),
        "ai_inference": {
            "prediction": prediction,
            "threat_score": round(float(threat_score), 3),
            "latency_ms": round(float(latency_ms), 2),
            "xai_top_features": xai,
        },
        "mitre_attack": {
            "tactic": tactic,
            "technique_id": technique,
        },
        "soar_action": soar_action,
        "mttr_ms": round(float(mttr_ms), 2),
    }


def decide_soar(
    src_ip: str,
    threat_score: float,
    blocked_ips: set[str] | None = None,
) -> tuple[str, bool, str]:
    if src_ip in WHITELIST_IPS:
        return "ALLOWED_WHITELISTED", False, "whitelist"

    if blocked_ips is not None and src_ip in blocked_ips:
        return "ALREADY_BLOCKED_IP", False, "duplicate_block"

    if threat_score >= BLOCK_THRESHOLD:
        return f"AUTO_BLOCK_IP ({src_ip})", True, "high_risk"

    if threat_score >= ESCALATE_THRESHOLD:
        return "ESCALATE_TO_ANALYST (Human-in-the-Loop)", False, "medium_risk"

    return "LOG_ONLY_LOW_RISK", False, "low_risk"


def append_jsonl(path: Path | str, record: dict) -> None:
    path = Path(path)
    with _JSONL_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(_native(record), ensure_ascii=False) + "\n")


def read_jsonl(path: Path | str) -> list[dict]:
    path = Path(path)
    records: list[dict] = []
    if not path.exists():
        return records

    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return records


def append_blocked(
    src_ip: str,
    threat_score: float,
    action: str | None = None,
    path: Path | str = BLOCKED_LOG,
) -> None:
    path = Path(path)
    action = action or f"AUTO_BLOCK_IP ({src_ip})"
    line = (
        f"{_now()} | BLOCKED {src_ip} | Score={float(threat_score):.3f} "
        f"| Action={action}\n"
    )
    with _JSONL_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)


def read_blocked_ips(path: Path | str = BLOCKED_LOG) -> set[str]:
    path = Path(path)
    blocked: set[str] = set()
    if not path.exists():
        return blocked

    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "BLOCKED" not in line:
            continue
        parts = line.split()
        if "BLOCKED" in parts:
            index = parts.index("BLOCKED")
            if index + 1 < len(parts):
                blocked.add(parts[index + 1])

    return blocked


def reset_runtime_data() -> None:
    for path in (ALERT_LOG, BLOCKED_LOG, SUMMARY_PATH):
        path.unlink(missing_ok=True)


def compute_metrics(rows: list[dict]) -> dict:
    if not rows:
        return {
            "binary": {},
            "multiclass": {},
            "counts": {"total": 0},
        }

    y_true_binary = np.array([1 if int(row["true_label"]) != 0 else 0 for row in rows])
    y_pred_binary = np.array(
        [1 if row["prediction"] != "BENIGN" else 0 for row in rows]
    )

    tn, fp, fn, tp = confusion_matrix(
        y_true_binary,
        y_pred_binary,
        labels=[0, 1],
    ).ravel()

    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (
        float(2 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    binary = {
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "accuracy": float((tp + tn) / len(rows)),
    }

    valid_rows = [
        row for row in rows if row["prediction"] in CLASS_TO_DISPLAY
    ]

    if valid_rows:
        y_true_multi = np.array([int(row["true_label"]) for row in valid_rows])
        y_pred_multi = np.array(
            [CLASS_TO_DISPLAY[row["prediction"]] for row in valid_rows]
        )
        labels = [0, 1, 2]
        target_names = [DISPLAY_LABELS[label] for label in labels]

        cm = confusion_matrix(y_true_multi, y_pred_multi, labels=labels)
        report_dict = classification_report(
            y_true_multi,
            y_pred_multi,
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

        multiclass = {
            "accuracy": float(report_dict.get("accuracy", 0.0)),
            "per_class": per_class,
            "confusion_matrix": cm.tolist(),
            "labels": target_names,
        }
    else:
        multiclass = {}

    return {
        "binary": binary,
        "multiclass": multiclass,
        "counts": {
            "total": len(rows),
            "attacks": int(y_true_binary.sum()),
            "benign": int(len(rows) - y_true_binary.sum()),
        },
    }


def _default_counts() -> dict[str, int]:
    return dict(DEFAULT_SCENARIOS)


def simulate(
    counts: dict[str, int] | None = None,
    seed: int = 42,
    backend: str = "local",
    api_url: str = "http://127.0.0.1:8017/predict",
    timeout: float = 5.0,
    delay_ms: int = 0,
    reset: bool = False,
    bundle: dict | None = None,
    progress: Callable[[int, int, dict], None] | None = None,
) -> dict:
    counts = {key: int(value) for key, value in (counts or _default_counts()).items()}
    if any(value < 0 for value in counts.values()):
        raise ValueError("Jumlah skenario tidak boleh negatif.")
    if sum(counts.values()) <= 0:
        raise ValueError("Total aliran simulasi harus lebih dari 0.")
    if backend not in {"local", "http"}:
        raise ValueError("Backend harus 'local' atau 'http'.")

    if reset:
        reset_runtime_data()

    if bundle is None:
        bundle = load_bundle()

    blocked_ips = set() if reset else read_blocked_ips()
    rng = np.random.default_rng(seed)
    started_at = _now()
    started_perf = time.perf_counter()

    rows: list[dict] = []
    total = sum(counts.values()) + 1
    completed = 0

    def _report(row: dict) -> None:
        nonlocal completed
        completed += 1
        if progress is not None:
            progress(completed, total, row)

    for kind in SCENARIO_ORDER:
        count = int(counts.get(kind, 0))
        for _ in range(count):
            flow, true_label = make_flow(kind, rng)
            request_start = time.perf_counter()

            if backend == "local":
                inference_start = time.perf_counter()
                result = predict_bundle(bundle, flow)
                latency_ms = (
                    time.perf_counter() - inference_start
                ) * 1000
                result["latency_ms"] = round(latency_ms, 2)
                prediction = result["prediction"]
                threat_score = result["threat_score"]
                xai = result["xai_top_features"]
                mitre = result["mitre_attack"]

                soar_start = time.perf_counter()
                if threat_score >= SOAR_CALL_THRESHOLD:
                    action, should_block, _reason = decide_soar(
                        flow["src_ip"],
                        threat_score,
                        blocked_ips,
                    )
                    if should_block:
                        append_blocked(flow["src_ip"], threat_score, action)
                        blocked_ips.add(flow["src_ip"])
                else:
                    action = (
                        "LOG_ONLY_BENIGN"
                        if prediction == "BENIGN"
                        else "LOG_ONLY_LOW_RISK"
                    )
                    should_block = False
                mttr_ms = (
                    time.perf_counter() - soar_start
                ) * 1000

                alert = build_alert(
                    flow,
                    prediction,
                    threat_score,
                    latency_ms,
                    xai,
                    action,
                    mttr_ms,
                )
                append_jsonl(ALERT_LOG, alert)
            else:
                response = requests.post(
                    api_url,
                    json=flow,
                    timeout=timeout,
                )
                response.raise_for_status()
                data = response.json()
                inference = data["ai_inference"]
                prediction = inference["prediction"]
                threat_score = float(inference["threat_score"])
                latency_ms = float(inference["latency_ms"])
                xai = inference.get("xai_top_features", [])
                mitre = data.get("mitre_attack", {"tactic": "None", "technique_id": "None"})
                action = data.get("soar_action", "SOAR_UNREACHABLE")
                mttr_ms = float(data.get("mttr_ms", 0) or 0)
                should_block = action.startswith(("AUTO_BLOCK_IP", "ALREADY_BLOCKED_IP"))
                alert = data

            e2e_ms = (time.perf_counter() - request_start) * 1000

            row = {
                "timestamp": alert["timestamp"],
                "scenario": kind,
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "dst_port": int(flow["dst_port"]),
                "true_label": int(true_label),
                "true_name": DISPLAY_LABELS.get(int(true_label), "UNKNOWN"),
                "prediction": prediction,
                "threat_score": round(float(threat_score), 3),
                "latency_ms": round(float(latency_ms), 2),
                "e2e_ms": round(float(e2e_ms), 2),
                "soar_action": action,
                "mttr_ms": round(float(mttr_ms), 2),
                "blocked": bool(
                    should_block
                    if backend == "local"
                    else str(action).startswith(("AUTO_BLOCK_IP", "ALREADY_BLOCKED_IP"))
                ),
                "features": flow,
                "xai_top_features": xai,
                "mitre_attack": mitre,
            }
            rows.append(row)
            _report(row)

            if delay_ms > 0:
                time.sleep(delay_ms / 1000)

    whitelist_flow, _ = make_flow("PORT_SCAN", rng)
    whitelist_flow["src_ip"] = "192.168.1.1"
    whitelist_request_start = time.perf_counter()

    if backend == "local":
        inference_start = time.perf_counter()
        whitelist_result = predict_bundle(bundle, whitelist_flow)
        whitelist_latency = (
            time.perf_counter() - inference_start
        ) * 1000
        whitelist_result["latency_ms"] = round(whitelist_latency, 2)
        whitelist_prediction = whitelist_result["prediction"]
        whitelist_threat = whitelist_result["threat_score"]
        whitelist_xai = whitelist_result["xai_top_features"]
        whitelist_mitre = whitelist_result["mitre_attack"]

        soar_start = time.perf_counter()
        whitelist_action, whitelist_should_block, _ = decide_soar(
            whitelist_flow["src_ip"],
            whitelist_threat,
            blocked_ips,
        )
        if whitelist_should_block:
            append_blocked(
                whitelist_flow["src_ip"],
                whitelist_threat,
                whitelist_action,
            )
            blocked_ips.add(whitelist_flow["src_ip"])
        whitelist_mttr = (
            time.perf_counter() - soar_start
        ) * 1000
        alert = build_alert(
            whitelist_flow,
            whitelist_prediction,
            whitelist_threat,
            whitelist_latency,
            whitelist_xai,
            whitelist_action,
            whitelist_mttr,
        )
        append_jsonl(ALERT_LOG, alert)
    else:
        response = requests.post(
            api_url,
            json=whitelist_flow,
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
        inference = data["ai_inference"]
        whitelist_prediction = inference["prediction"]
        whitelist_threat = float(inference["threat_score"])
        whitelist_latency = float(inference["latency_ms"])
        whitelist_xai = inference.get("xai_top_features", [])
        whitelist_mitre = data.get(
            "mitre_attack",
            {"tactic": "None", "technique_id": "None"},
        )
        whitelist_action = data.get("soar_action", "SOAR_UNREACHABLE")
        whitelist_mttr = float(data.get("mttr_ms", 0) or 0)
        whitelist_should_block = str(whitelist_action).startswith(
            ("AUTO_BLOCK_IP", "ALREADY_BLOCKED_IP")
        )
        alert = data

    whitelist_e2e = (time.perf_counter() - whitelist_request_start) * 1000

    whitelist_row = {
        "timestamp": alert["timestamp"],
        "scenario": "WHITELIST_TEST",
        "src_ip": whitelist_flow["src_ip"],
        "dst_ip": whitelist_flow["dst_ip"],
        "dst_port": int(whitelist_flow["dst_port"]),
        "true_label": 1,
        "true_name": "PORT_SCAN",
        "prediction": whitelist_prediction,
        "threat_score": round(float(whitelist_threat), 3),
        "latency_ms": round(float(whitelist_latency), 2),
        "e2e_ms": round(float(whitelist_e2e), 2),
        "soar_action": whitelist_action,
        "mttr_ms": round(float(whitelist_mttr), 2),
        "blocked": bool(whitelist_should_block),
        "features": whitelist_flow,
        "xai_top_features": whitelist_xai,
        "mitre_attack": whitelist_mitre,
    }
    rows.append(whitelist_row)
    _report(whitelist_row)

    if delay_ms > 0:
        time.sleep(delay_ms / 1000)

    evaluation_rows = [row for row in rows if row["scenario"] != "WHITELIST_TEST"]
    metrics = compute_metrics(evaluation_rows)
    soar_counts: dict[str, int] = {}
    for row in evaluation_rows:
        soar_counts[row["soar_action"]] = soar_counts.get(row["soar_action"], 0) + 1

    blocked_ip_list = sorted(
        {
            row["src_ip"]
            for row in evaluation_rows
            if row["blocked"] or str(row["soar_action"]).startswith("AUTO_BLOCK_IP")
        }
    )

    finished_at = _now()
    duration = time.perf_counter() - started_perf
    model = bundle["model"]

    result = {
        "config": {
            "counts": counts,
            "seed": int(seed),
            "backend": backend,
            "delay_ms": int(delay_ms),
            "reset": bool(reset),
            "api_url": api_url if backend == "http" else None,
        },
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_s": round(float(duration), 3),
        "rows": rows,
        "metrics": metrics,
        "whitelist": {
            "row": whitelist_row,
            "action": whitelist_action,
        },
        "soar_counts": soar_counts,
        "blocked_ips": blocked_ip_list,
        "model": {
            "model_type": bundle.get("model_type", type(model).__name__),
            "features": bundle.get("features", FEATURES),
            "classes": [int(value) for value in model.classes_],
            "label_names": bundle.get("label_names", CLASS_LABELS),
        },
    }
    return result


def save_summary(result: dict, path: Path | str = SUMMARY_PATH) -> None:
    summary = {
        key: value
        for key, value in result.items()
        if key not in {"rows", "whitelist"}
    }
    summary["whitelist_action"] = result.get("whitelist", {}).get("action")
    summary["whitelist_prediction"] = result.get("whitelist", {}).get("row", {}).get(
        "prediction"
    )
    Path(path).write_text(
        json.dumps(_native(summary), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def load_metrics() -> dict | None:
    path = Path(METRICS_PATH)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
