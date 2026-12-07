"""Risk scoring: the XGBoost model from ml/train.py, loaded once, with SHAP reasons.

Input: the feature dict from context_service.build_features(). Output: RiskResult with a score
0..1, a bucket (low / medium / high) and human-readable reasons taken from the features that
pushed the score up the most (exact TreeSHAP values from XGBoost's pred_contribs).

If the model file is missing (or xgboost is not installed) the rule-based scorer below is used
instead, so the pipeline always works. GET /health reports which one is active.
"""
import json
import logging
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app.config import settings
from app.models.user import UserRole

logger = logging.getLogger("app.risk")

RULES_MODEL = "rules-v1"
DEFAULT_THRESHOLDS = {"allow_below": 0.3, "deny_from": 0.7}
MAX_REASONS = 4
MIN_SHAP = 0.15  # log-odds; smaller pushes are not worth showing as a reason
# One-hot role columns, matched exactly (role_record_type_match is a feature, not a role!)
ROLE_COLUMNS = {f"role_{r.value}": r.value for r in UserRole}


@dataclass
class RiskResult:
    score: float
    bucket: str  # low | medium | high
    reasons: list[str] = field(default_factory=list)
    model: str = RULES_MODEL


# ------------------------------------------------------------------
# Model loading
# ------------------------------------------------------------------

@dataclass
class _Model:
    booster: object
    features: list[str]
    thresholds: dict
    name: str


def _model_path() -> Path:
    if settings.RISK_MODEL_PATH:
        return Path(settings.RISK_MODEL_PATH)
    return Path(__file__).resolve().parents[3] / "ml" / "models" / "risk.json"


@lru_cache(maxsize=1)
def load_model() -> _Model | None:
    path = _model_path()
    meta_path = path.with_name("risk_meta.json")
    if not path.exists() or not meta_path.exists():
        logger.warning("Risk model not found at %s; using the rule-based scorer. Run ml/train.py.", path)
        return None
    try:
        import xgboost as xgb
    except ImportError:
        logger.warning("xgboost is not installed; using the rule-based scorer.")
        return None
    meta = json.loads(meta_path.read_text())
    booster = xgb.Booster()
    booster.load_model(path)
    booster.feature_names = meta["features"]
    # One row per request: extra threads only add overhead, and under load many requests would
    # each start one thread per core
    booster.set_param({"nthread": 1})
    logger.info("Loaded risk model %s", meta["model"])
    return _Model(booster, meta["features"], meta["thresholds"], meta["model"])


def thresholds() -> dict:
    """Config wins if set; otherwise the cut-offs tuned on validation data; otherwise defaults."""
    model = load_model()
    tuned = model.thresholds if model else DEFAULT_THRESHOLDS
    return {
        "allow_below": settings.RISK_ALLOW_BELOW if settings.RISK_ALLOW_BELOW is not None else tuned["allow_below"],
        "deny_from": settings.RISK_DENY_FROM if settings.RISK_DENY_FROM is not None else tuned["deny_from"],
    }


def model_status() -> str:
    model = load_model()
    return f"ok ({model.name})" if model else f"fallback ({RULES_MODEL}: no trained model found)"


def bucket_for(score: float) -> str:
    t = thresholds()
    if score < t["allow_below"]:
        return "low"
    if score >= t["deny_from"]:
        return "high"
    return "medium"


def decision_for(bucket: str) -> str:
    return {"low": "allow", "medium": "step_up", "high": "deny"}[bucket]


# ------------------------------------------------------------------
# Scoring
# ------------------------------------------------------------------

def _vector(f: dict, columns: list[str]) -> list[float]:
    values = []
    for col in columns:
        if col in ROLE_COLUMNS:
            values.append(1.0 if f["role"] == ROLE_COLUMNS[col] else 0.0)
        else:
            values.append(float(f[col]))
    return values


def _reason(feature: str, f: dict) -> str | None:
    """Readable text for a feature that pushed the score up."""
    if feature in ROLE_COLUMNS:
        return None
    return {
        "new_device": "new device" if f["new_device"] else None,
        # Same text as off_hours when both apply, so the reason is not listed twice
        "hour_of_day": (f"outside working hours ({f['hour_of_day']:02d}:00)" if f["off_hours"]
                        else f"unusual time ({f['hour_of_day']:02d}:00)"),
        "off_hours": f"outside working hours ({f['hour_of_day']:02d}:00)" if f["off_hours"] else None,
        "location_changed": "different network than recent sign-ins" if f["location_changed"] else None,
        "failed_attempts_24h": f"{f['failed_attempts_24h']} failed sign-ins in 24 h" if f["failed_attempts_24h"] else None,
        "requests_last_1h": f"{f['requests_last_1h']} requests in the last hour",
        "request_ratio": f"{f['request_ratio']:.0f}x the usual request rate",
        "record_sensitivity": ["low", "medium", "high"][f["record_sensitivity"]] + "-sensitivity record",
        "role_record_type_match": None if f["role_record_type_match"] else "record type is unusual for this role",
        "distinct_students_1h": f"{f['distinct_students_1h']} different students in 1 h",
        "previous_denials_24h": f"{f['previous_denials_24h']} denied requests in 24 h" if f["previous_denials_24h"] else None,
        "days_since_last_login": f"account unused for {f['days_since_last_login']} days" if f["days_since_last_login"] else None,
    }.get(feature)


def _score_model(model: _Model, f: dict) -> RiskResult:
    import numpy as np
    import xgboost as xgb

    row = np.asarray([_vector(f, model.features)], dtype=np.float32)
    score = round(float(model.booster.inplace_predict(row)[0]), 3)
    contribs = model.booster.predict(xgb.DMatrix(row, feature_names=model.features), pred_contribs=True)[0][:-1]
    reasons = []
    for idx in np.argsort(contribs)[::-1]:
        if contribs[idx] < MIN_SHAP or len(reasons) == MAX_REASONS:
            break
        text = _reason(model.features[idx], f)
        if text and text not in reasons:
            reasons.append(text)
    return RiskResult(score=score, bucket=bucket_for(score), reasons=reasons, model=model.name)


def score_rules(f: dict) -> RiskResult:
    """Fallback (and the Part 7 stub): fixed weights per signal."""
    total = 0.0
    reasons: list[str] = []

    def add(weight: float, reason: str) -> None:
        nonlocal total
        total += weight
        reasons.append(reason)

    if f["new_device"]:
        add(0.25, "new device")
    if f["location_changed"]:
        add(0.15, "different network than recent sign-ins")
    if f["off_hours"]:
        add(0.15, f"outside working hours ({f['hour_of_day']:02d}:00)")
    if f["failed_attempts_24h"] >= 3:
        add(0.2, f"{f['failed_attempts_24h']} failed sign-ins in 24 h")
    if f["requests_last_1h"] >= 20 and f["request_ratio"] >= 3:
        add(0.25, f"{f['requests_last_1h']} requests in the last hour ({f['request_ratio']:.0f}x usual)")
    if f["distinct_students_1h"] >= 15:
        add(0.3, f"{f['distinct_students_1h']} different students in 1 h")
    if f["previous_denials_24h"] >= 3:
        add(0.2, f"{f['previous_denials_24h']} denied requests in 24 h")
    if not f["role_record_type_match"]:
        add(0.3, "record type is unusual for this role")
    if f["days_since_last_login"] >= 60:
        add(0.1, f"account unused for {f['days_since_last_login']} days")
    if f["record_sensitivity"] == 2:
        add(0.15, "high-sensitivity record")
    elif f["record_sensitivity"] == 1:
        add(0.05, "medium-sensitivity record")

    total = round(min(total, 1.0), 3)
    return RiskResult(score=total, bucket=bucket_for(total), reasons=reasons, model=RULES_MODEL)


def score(f: dict) -> RiskResult:
    model = load_model()
    return _score_model(model, f) if model else score_rules(f)
