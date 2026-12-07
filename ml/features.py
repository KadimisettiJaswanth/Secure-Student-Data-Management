"""Model input: the exact features backend/app/services/context_service.py collects per request.

The column order is saved next to the model (risk_meta.json); the backend builds its input
vector from that saved list, so training and serving can never disagree on the order.
"""
import pandas as pd

NUMERIC_FEATURES = [
    "new_device",              # device first seen < 24 h ago, user has an older device
    "hour_of_day",             # campus time
    "off_hours",               # before 08:00, from 19:00, or Sunday
    "location_changed",        # IP differs from the last two sign-ins
    "failed_attempts_24h",     # failed sign-ins on this account in 24 h
    "requests_last_1h",        # record reads in the last hour, including this one
    "request_ratio",           # requests_last_1h / max(hourly average over 7 days, 1)
    "record_sensitivity",      # 0 low, 1 medium, 2 high
    "role_record_type_match",  # does this role normally read this record type
    "distinct_students_1h",    # different students whose records were read in 1 h
    "previous_denials_24h",    # denied requests by this user in 24 h
    "days_since_last_login",   # gap before the current session
]
ROLES = ["admin", "advisor", "exam_cell", "faculty", "student"]
FEATURE_COLUMNS = NUMERIC_FEATURES + [f"role_{r}" for r in ROLES]

# Domain knowledge given to XGBoost as monotone constraints: +1 = a higher value can never lower
# the risk, -1 = can never raise it, 0 = free. Without these, a tree model can do odd things where
# data is thin (e.g. score 25 failed sign-ins lower than 3, because it never saw that combination).
MONOTONE = {
    "new_device": 1, "off_hours": 1, "location_changed": 1, "failed_attempts_24h": 1,
    "requests_last_1h": 1, "request_ratio": 1, "record_sensitivity": 1, "role_record_type_match": -1,
    "distinct_students_1h": 1, "previous_denials_24h": 1,
}
MONOTONE_CONSTRAINTS = tuple(MONOTONE.get(c, 0) for c in FEATURE_COLUMNS)


def to_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """Booleans to 0/1, role one-hot, columns in FEATURE_COLUMNS order."""
    out = df[NUMERIC_FEATURES].astype(float).copy()
    for role in ROLES:
        out[f"role_{role}"] = (df["role"] == role).astype(float)
    return out[FEATURE_COLUMNS]
