from __future__ import annotations

import time
from collections import Counter

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

import common

app = FastAPI(title="Layer 5 - SOAR Engine", version="2.0")


class Inference(BaseModel):
    prediction: str
    threat_score: float
    latency_ms: float | None = None
    xai_top_features: list[dict] = []


class SoarRequest(BaseModel):
    src_ip: str
    ai_inference: Inference


@app.post("/soar/respond")
def respond(alert: SoarRequest):
    started = time.perf_counter()
    score = float(alert.ai_inference.threat_score)
    score = max(0.0, min(1.0, score))

    blocked_ips = common.read_blocked_ips()
    action, should_block, reason = common.decide_soar(
        alert.src_ip,
        score,
        blocked_ips,
    )

    if should_block:
        common.append_blocked(alert.src_ip, score, action)
        blocked_ips.add(alert.src_ip)

    mttr_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "status": "ok",
        "action": action,
        "mttr_ms": mttr_ms,
        "reason": reason,
        "threat_score": round(score, 3),
        "blocked_ip": alert.src_ip if should_block else None,
    }


@app.get("/health")
def health():
    blocked_ips = common.read_blocked_ips()
    return {
        "status": "ok",
        "blocked_ip_count": len(blocked_ips),
        "blocked_log": str(common.BLOCKED_LOG),
        "alert_log": str(common.ALERT_LOG),
    }


@app.get("/stats")
def stats():
    alerts = common.read_jsonl(common.ALERT_LOG)
    blocked_ips = common.read_blocked_ips()
    actions: Counter[str] = Counter(
        str(alert.get("soar_action", "UNKNOWN")) for alert in alerts
    )
    attacks = sum(
        1
        for alert in alerts
        if alert.get("ai_inference", {}).get("prediction") != "BENIGN"
    )
    return {
        "total_alerts": len(alerts),
        "attacks": attacks,
        "blocked_ip_count": len(blocked_ips),
        "actions": dict(actions),
        "blocked_log": str(common.BLOCKED_LOG),
    }