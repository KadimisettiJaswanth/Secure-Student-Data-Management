"""Numeric codes shared with the smart contracts.

These must match contracts/scripts/deploy-l1.js and AccessPolicy.sol. Change both together.
"""
from app.models.record import RecordType
from app.models.user import UserRole

ROLE_CODES: dict[UserRole, int] = {
    UserRole.student: 1,
    UserRole.faculty: 2,
    UserRole.advisor: 3,
    UserRole.admin: 4,
    UserRole.exam_cell: 5,
}

RECORD_TYPE_CODES: dict[RecordType, int] = {
    RecordType.marks: 1,
    RecordType.attendance: 2,
    RecordType.personal: 3,
}

# Action bit-flags (AccessPolicy.ACTION_*)
ACTION_READ = 1
ACTION_WRITE = 2
ACTION_SHARE = 4

# Action codes written to the Layer 2 access log (READ/WRITE/SHARE match Layer 1)
AUDIT_DELETE = 8

# Layer 2 decision and risk-bucket codes
DECISION_CODES = {"allow": 0, "step_up": 1, "deny": 2}
RISK_BUCKET_CODES = {"low": 0, "medium": 1, "high": 2}

# checkAccess reason codes (AccessPolicy.REASON_*)
REASONS = {
    0: "allowed",
    1: "no_permission",
    2: "wrong_department",
    3: "grant_expired",
    4: "grant_revoked",
    5: "identity_not_found",
}

REASON_MESSAGES = {
    "no_permission": "your role is not allowed to read this type of record",
    "wrong_department": "this record belongs to another department",
    "grant_expired": "your access to this record has expired",
    "grant_revoked": "your access to this record was revoked",
    "identity_not_found": "your account is not registered on the access chain",
}
