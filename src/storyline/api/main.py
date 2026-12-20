"""FastAPI wrapper. POST /chains: alerts in, scored chains out (README 6.3).

    env MODEL_DIR=results2 uvicorn storyline.api.main:app --port 8000
Models come from run_all.py: <MODEL_DIR>/linker/linker_<kind>.joblib and <MODEL_DIR>/scorer_<kind>.joblib
"""
import os
from datetime import datetime
from pathlib import Path

import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from storyline.models.chains import build_chains
from storyline.models.linker import load_linker
from storyline.models.scorer import score_chains

KIND = os.getenv("MODEL_KIND", "xgboost")
MODEL_DIR = Path(os.getenv("MODEL_DIR", "results2"))
MAX_ALERTS = 20000

app = FastAPI(title="StoryLine")
_state = {}


class Alert(BaseModel):
    alert_id: str
    timestamp: str
    source: str
    host: str | None = None
    dest_host: str | None = None
    user: str | None = None
    rule_id: str
    rule_level: int = Field(ge=0, le=15)
    mitre_tactic: str = "none"
    description: str = ""
    mitre_technique: str | None = None
    rule_group: str | None = None
    run_id: str = "benign"   # label field; never used as a feature

    @field_validator("timestamp")
    @classmethod
    def _valid_ts(cls, v):
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v


class ChainsRequest(BaseModel):
    alerts: list[Alert] = Field(max_length=MAX_ALERTS)


def _models():
    if not _state:
        try:
            _state["linker"] = load_linker(MODEL_DIR / "linker" / f"linker_{KIND}.joblib")
            _state.update(joblib.load(MODEL_DIR / f"scorer_{KIND}.joblib"))
        except FileNotFoundError as e:
            raise HTTPException(503, f"model file missing: {e.filename}") from e
    return _state


@app.get("/health")
def health():
    return {"status": "ok", "model_kind": KIND}


@app.post("/chains")
def chains(req: ChainsRequest):
    s = _models()
    alerts = [a.model_dump() for a in req.alerts]
    ids = [a["alert_id"] for a in alerts]
    if len(set(ids)) != len(ids):
        raise HTTPException(422, "alert_id values must be unique")
    lin = s["linker"]
    found = build_chains(alerts, lin, lin.threshold, window_min=lin.window_min)
    scores = score_chains(s["scorer"], found, alerts)
    out = [{"alert_ids": c, "size": len(c), "score": round(float(p), 4),
            "flagged": bool(p >= s["score_thr"])} for c, p in zip(found, scores)]
    out.sort(key=lambda r: -r["score"])
    return {"n_alerts": len(alerts), "n_chains": len(out), "chains": out}
