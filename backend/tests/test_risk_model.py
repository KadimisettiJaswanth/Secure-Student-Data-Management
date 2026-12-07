"""The trained XGBoost risk model as served by the backend. Skipped if ml/train.py has not been run."""
import json
import time

import pytest

from app.services import risk_service

ORIGINAL_LOAD = risk_service.load_model  # captured before conftest swaps in the rule scorer
pytestmark = pytest.mark.skipif(ORIGINAL_LOAD() is None, reason="no trained model (run ml/train.py)")

NORMAL = {
    "new_device": False, "hour_of_day": 11, "off_hours": False, "location_changed": False,
    "failed_attempts_24h": 0, "requests_last_1h": 4, "request_ratio": 4.0, "record_sensitivity": 1,
    "role_record_type_match": True, "distinct_students_1h": 4, "previous_denials_24h": 0,
    "days_since_last_login": 1, "role": "faculty",
}


@pytest.fixture(autouse=True)
def real_model(monkeypatch):
    monkeypatch.setattr(risk_service, "load_model", ORIGINAL_LOAD)


def test_model_is_loaded_with_its_feature_order():
    model = risk_service.load_model()
    meta = json.loads(risk_service._model_path().with_name("risk_meta.json").read_text())
    assert model.features == meta["features"]
    assert risk_service.model_status().startswith("ok (xgboost-")


def test_normal_weekday_read_is_allowed():
    result = risk_service.score(NORMAL)
    assert result.bucket == "low" and result.model.startswith("xgboost")


def test_credential_stuffing_is_denied_with_reasons():
    result = risk_service.score({**NORMAL, "new_device": True, "location_changed": True, "failed_attempts_24h": 25,
                                 "hour_of_day": 2, "off_hours": True, "record_sensitivity": 2})
    assert result.bucket == "high"
    assert any("failed sign-ins" in r for r in result.reasons)


def test_bulk_export_is_not_allowed():
    result = risk_service.score({**NORMAL, "requests_last_1h": 120, "request_ratio": 60.0, "distinct_students_1h": 110})
    assert result.bucket in ("medium", "high")
    assert any("students" in r or "requests" in r or "rate" in r for r in result.reasons)


def test_new_device_with_sensitive_record_needs_at_least_step_up():
    result = risk_service.score({**NORMAL, "new_device": True, "record_sensitivity": 2, "role": "advisor"})
    assert result.bucket in ("medium", "high")
    assert "new device" in result.reasons


def test_reasons_never_mention_features_that_are_off():
    result = risk_service.score({**NORMAL, "failed_attempts_24h": 30, "new_device": True, "location_changed": True})
    assert not any("outside working hours" in r for r in result.reasons)  # it's 11:00 on a weekday


def test_scoring_with_explanation_is_under_20_ms():
    risk_service.score(NORMAL)  # warm-up
    runs = 200
    start = time.perf_counter()
    for _ in range(runs):
        risk_service.score(NORMAL)
    assert (time.perf_counter() - start) * 1000 / runs < 20
