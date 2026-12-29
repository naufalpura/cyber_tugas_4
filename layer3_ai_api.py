from __future__ import annotations

import os
import time

import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

import common

SOAR_WEBHOOK = os.getenv("SOAR_WEBHOOK", "http://127.0.0.1:8015/soar/respond")
SOAR_TIMEOUT = float(os.getenv("SOAR_TIMEOUT", "2.0"))

app = FastAPI(title="Layer 3 - AI Inference Engine", version="2.0")


class TrafficFlow(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    flow_duration: float
    flow_packets_s: float
    syn_flag_count: int
    pkt_len_mean: float
    failed_login_attempts: int


_bundle = None
_bundle_error: str | None = None
_bundle_mtime: float | None = None


def get_bundle(force: bool = False) -> dict:
    global _bundle, _bundle_error, _bundle_mtime

    mtime = common.MODEL_PATH.stat().st_mtime if common.MODEL_PATH.exists() else None
    if force or _bundle is None or mtime != _bundle_mtime:
        try:
            _bundle = common.load_bundle()
            _bundle_error = None
        except Exception as exc:
            _bundle = None
            _bundle_error = str(exc)
            raise
        _bundle_mtime = mtime

    return _bundle


@app.get("/health")
def health():
    try:
        bundle = get_bundle()
        ready = True
        model_error = None
    except Exception as exc:
        bundle = None
        ready = False
        model_error = str(exc)

    return {
        "status": "ok" if ready else "degraded",
        "model_loaded": ready,
        "model_error": model_error,
        "features": common.FEATURES,
        "classes": [int(value) for value in bundle["model"].classes_] if bundle else None,
        "alert_log": str(common.ALERT_LOG),
        "alert_log_exists": common.ALERT_LOG.exists(),
        "soar_webhook": SOAR_WEBHOOK,
    }


@app.get("/model")
def model_info():
    bundle = get_bundle()
    model = bundle["model"]
    importances = getattr(model, "feature_importances_", None)
    if importances is None:
        importance_map = {}
    else:
        importance_map = {
            name: round(float(value), 6)
            for name, value in zip(bundle["features"], importances)
        }
    return {
        "model_type": bundle.get("model_type", type(model).__name__),
        "features": bundle["features"],
        "classes": [int(value) for value in model.classes_],
        "label_names": bundle.get("label_names", common.CLASS_LABELS),
        "trained_at": bundle.get("trained_at"),
        "feature_importances": importance_map,
    }


@app.post("/predict")
def predict(flow: TrafficFlow):
    try:
        bundle = get_bundle()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Model belum tersedia: {exc}",
        ) from exc

    started = time.perf_counter()
    try:
        result = common.predict_bundle(bundle, flow.model_dump())
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Input tidak valid: {exc}") from exc

    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    result["latency_ms"] = latency_ms

    alert = common.build_alert(
        flow=flow.model_dump(),
        prediction=result["prediction"],
        threat_score=result["threat_score"],
        latency_ms=latency_ms,
        xai=result["xai_top_features"],
        soar_action="PENDING",
        mttr_ms=0,
    )

    if result["threat_score"] >= common.SOAR_CALL_THRESHOLD:
        try:
            response = requests.post(
                SOAR_WEBHOOK,
                json=alert,
                timeout=SOAR_TIMEOUT,
            )
            response.raise_for_status()
            soar = response.json()
            alert["soar_action"] = soar.get("action", "UNKNOWN")
            alert["mttr_ms"] = round(float(soar.get("mttr_ms", 0) or 0), 2)
            if soar.get("reason"):
                alert["soar_reason"] = soar["reason"]
        except Exception as exc:
            alert["soar_action"] = "SOAR_UNREACHABLE"
            alert["mttr_ms"] = 0
            alert["soar_error"] = str(exc)[:300]
    else:
        alert["soar_action"] = (
            "LOG_ONLY_BENIGN"
            if result["prediction"] == "BENIGN"
            else "LOG_ONLY_LOW_RISK"
        )
        alert["mttr_ms"] = 0

    try:
        common.append_jsonl(common.ALERT_LOG, alert)
    except OSError as exc:
        alert["log_error"] = str(exc)

    return alert


@app.get("/stats")
def stats():
    alerts = common.read_jsonl(common.ALERT_LOG)
    blocked_ips = common.read_blocked_ips()
    actions: dict[str, int] = {}
    attacks = 0
    for alert in alerts:
        action = str(alert.get("soar_action", "UNKNOWN"))
        actions[action] = actions.get(action, 0) + 1
        if alert.get("ai_inference", {}).get("prediction") != "BENIGN":
            attacks += 1

    return {
        "total_alerts": len(alerts),
        "attacks": attacks,
        "blocked_ips": len(blocked_ips),
        "actions": actions,
        "blocked_log": str(common.BLOCKED_LOG),
    }