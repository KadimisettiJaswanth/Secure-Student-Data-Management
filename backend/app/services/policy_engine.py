"""Zero Trust access pipeline. Every GET /records/{id} runs all steps; nothing is trusted
because of an earlier request.

  1. Identity      valid access token with MFA completed (checked by the route dependency)
  2. Context       device, IP, time, recent activity, record sensitivity
  3. Layer 1       checkAccess on the AccessPolicy contract (RBAC + ABAC + grants)
  4. Risk          risk_service score 0..1 with reasons
  5. Decide        low -> allow, medium -> step-up (fresh TOTP), high -> deny + admin alert
  6. Integrity     SHA-256 of the stored ciphertext must match the Layer 2 commitment
  7. Decrypt       AES-256-GCM (its tag also catches any altered byte)
  8. Audit         every outcome goes to Layer 2 and to access_requests, with the latency

Any chain or storage outage fails closed: the record is not returned.
"""
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.chain_codes import ACTION_READ, DECISION_CODES, REASON_MESSAGES, REASONS, RISK_BUCKET_CODES
from app.models import AccessRequest, Record, Student, User
from app.models.record import AccessDecision
from app.services import (
    alert_service, audit_service, context_service, crypto_service, integrity_service, policy_service, record_service,
    risk_service, storage_service, token_service,
)
from app.services.auth_service import ClientContext
from app.services.chain_service import dept_hash, ensure_identity, get_chain, record_ref
from app.services.errors import ServiceError, not_found
from app.services.risk_service import RiskResult


@dataclass
class AccessOutcome:
    record: Record
    content: bytes
    request_id: uuid.UUID
    risk: RiskResult
    stepped_up: bool
    l2_tx_hash: str | None
    latency_ms: float
    audit_mode: str = "individual"  # or "pending": queued for the next Merkle batch


def valid_step_up(token: str | None, actor: User) -> bool:
    """A step-up token is a short-lived access token with mfa_level 2 for the same user."""
    if not token:
        return False
    try:
        claims = token_service.decode_token(token, token_service.ACCESS)
    except token_service.InvalidToken:
        return False
    return claims.get("mfa_level", 0) >= 2 and claims.get("sub") == str(actor.id)


async def _has_valid_grant(subject: str, rec_ref: str) -> bool:
    chain = get_chain()
    grant_id = await chain.active_grant_id(subject, rec_ref)
    if not grant_id:
        return False
    grant = await chain.get_grant(grant_id)
    now = int(datetime.now(timezone.utc).timestamp())
    return bool(grant) and not grant["revoked"] and (grant["expires_at"] == 0 or grant["expires_at"] >= now) \
        and bool(grant["actions"] & ACTION_READ)


class _Request:
    """Collects what happened to one request and writes it to both audit trails."""

    def __init__(self, session: AsyncSession, actor: User, record: Record, purpose: str | None):
        self.session, self.actor, self.record = session, actor, record
        self.id = uuid.uuid4()
        self.started = time.perf_counter()
        self.purpose = purpose
        self.rec_ref = record_ref(record.student_id, record.type)
        self.l1_check = False
        self.l1_reason: str | None = None
        self.risk: RiskResult | None = None
        self.mode = "individual"

    @property
    def latency_ms(self) -> float:
        return round((time.perf_counter() - self.started) * 1000, 2)

    async def audit(self, decision: str, note: str | None = None, stepped_up: bool = False) -> str | None:
        """Layer 2 first, then the database row with the same id. If Layer 2 is down the
        row is still written (marked as such) and the outage is raised after.

        Routine low-risk reads of low-sensitivity records are not sent one by one: they are
        queued for the next Merkle batch (audit_service) and the return value is None."""
        bucket = self.risk.bucket if self.risk else "low"
        if audit_service.should_batch(decision, bucket, stepped_up, self.record):
            row = self._row(decision, note, tx_hash=None)
            row.l2_mode = "pending"
            row.leaf_hash = audit_service.compute_leaf(row, self.actor.chain_ref, self.rec_ref)
            self.session.add(row)
            self.mode = "pending"
            return None
        tx_hash, outage = None, None
        try:
            tx = await get_chain().log_access(
                self.id, self.actor.chain_ref, self.rec_ref, ACTION_READ,
                DECISION_CODES[decision], RISK_BUCKET_CODES[bucket],
            )
            tx_hash = tx.tx_hash
        except ServiceError as exc:
            outage = exc
            decision, note = "deny", f"audit chain unavailable; {note or ''}".strip("; ")
        self.session.add(self._row(decision, note, tx_hash))
        if outage:
            await self.session.commit()
            raise outage
        return tx_hash

    def _row(self, decision: str, note: str | None, tx_hash: str | None) -> AccessRequest:
        return AccessRequest(
            id=self.id,
            user_id=self.actor.id,
            record_id=self.record.id,
            action="read",
            purpose=(" | ".join(filter(None, [self.purpose, note])) or None),
            risk_score=self.risk.score if self.risk else None,
            risk_reasons=self.risk.reasons if self.risk else None,
            decision=AccessDecision(decision),
            l1_check=self.l1_check,
            l1_reason=self.l1_reason,
            l2_tx_hash=tx_hash,
            l2_mode="individual",
            latency_ms=self.latency_ms,
            created_at=datetime.now(timezone.utc),
        )

    def body(self, decision: str, tx_hash: str | None) -> dict:
        return {
            "decision": decision,
            "request_id": str(self.id),
            "l1_reason": self.l1_reason,
            "risk_score": self.risk.score if self.risk else None,
            "reasons": self.risk.reasons if self.risk else [],
            "l2_tx_hash": tx_hash,
        }


async def access_record(session: AsyncSession, actor: User, record_id: uuid.UUID, ctx: ClientContext,
                        step_up_token: str | None = None, purpose: str | None = None) -> AccessOutcome:
    chain = get_chain()
    record = await session.scalar(
        select(Record).options(selectinload(Record.student).selectinload(Student.user)).where(Record.id == record_id)
    )
    if record is None:
        raise not_found("Record")
    if record.shredded_at is not None:
        raise ServiceError(410, "This record was permanently deleted.")
    req = _Request(session, actor, record, purpose)

    # 3. Layer 1 permission check
    allowed, code = await chain.check_access(
        actor.chain_ref, req.rec_ref, record.type, dept_hash(record.student.department)
    )
    if REASONS[code] == "identity_not_found":  # e.g. the chain was restarted; the DB is the source of truth
        await ensure_identity(actor)
        allowed, code = await chain.check_access(
            actor.chain_ref, req.rec_ref, record.type, dept_hash(record.student.department)
        )
    req.l1_check, req.l1_reason = allowed, REASONS[code]

    in_scope = await record_service.is_in_scope(session, actor, record.id)
    if allowed and not in_scope and not await _has_valid_grant(actor.chain_ref, req.rec_ref):
        # The role allows this record type, but not for this student (e.g. an advisor who
        # is not this student's advisor). Only an explicit grant bridges that.
        allowed, req.l1_check, req.l1_reason = False, False, "out_of_scope"

    if not allowed:
        tx_hash = await req.audit("deny", f"layer 1: {req.l1_reason}")
        await session.commit()
        if not in_scope and req.l1_reason not in ("grant_revoked", "grant_expired"):
            raise ServiceError(404, "Record not found.")  # don't confirm the record exists
        message = REASON_MESSAGES.get(req.l1_reason, "you do not have permission to read this record")
        raise ServiceError(403, f"Access denied: {message}.", req.body("deny", tx_hash))

    # 2 + 4. Context and risk score
    # Does this role normally read this record type? (Reading via a grant is still a normal read.)
    usual_types = await policy_service.visible_types(actor.role)
    role_type_match = usual_types is None or record.type in usual_types
    features = await context_service.build_features(session, actor, record, ctx, role_type_match)
    req.risk = risk_service.score(features)
    decision = risk_service.decision_for(req.risk.bucket)

    # 5. Decide
    stepped_up = False
    if decision == "step_up" and valid_step_up(step_up_token, actor):
        decision, stepped_up = "allow", True
    if decision == "step_up":
        tx_hash = await req.audit("step_up")
        await session.commit()
        raise ServiceError(401, "step_up_required", req.body("step_up", tx_hash))
    if decision == "deny":
        tx_hash = await req.audit("deny", "high risk")
        await alert_service.raise_alert(
            session, kind="high_risk", severity="high", user_id=actor.id, record_id=record.id,
            message=f"High-risk request by {actor.name} for {record.type.value} of {record.student.roll_no} was denied",
            details={"risk_score": req.risk.score, "reasons": req.risk.reasons, "request_id": str(req.id),
                     "ip": ctx.ip, "l2_tx_hash": tx_hash},
        )
        await session.commit()
        raise ServiceError(403, "Access denied: this request looks too risky. An administrator has been alerted.",
                           req.body("deny", tx_hash))

    # 6. Integrity against the Layer 2 commitment, then 7. decrypt
    ciphertext = await storage_service.get_object(record.s3_key)
    committed = await chain.get_commitment(req.rec_ref, record.version)
    problem, content = integrity_service.hash_problem(record, ciphertext, committed), None
    if not problem:
        try:
            content = crypto_service.decrypt_record(
                ciphertext, crypto_service.unb64(record.nonce), crypto_service.unb64(record.wrapped_dek),
                crypto_service.record_aad(record.id, record.student_id, record.version),
            )
        except (InvalidTag, InvalidUnwrap):
            problem = "decryption failed (the ciphertext or its key was altered)"

    if problem:
        tx_hash = await req.audit("deny", f"integrity: {problem}")
        await alert_service.raise_alert(
            session, kind="tamper", severity="critical", user_id=actor.id, record_id=record.id,
            message=f"Tampering detected on {record.type.value} v{record.version} of {record.student.roll_no}: {problem}",
            details={"source": "access", "request_id": str(req.id), "l2_tx_hash": tx_hash}, dedupe=True,
        )
        await session.commit()
        raise ServiceError(409, "This record failed its integrity check and has been blocked. "
                                "An administrator has been alerted.", req.body("deny", tx_hash) | {"problem": problem})

    # 8. Audit the successful read
    tx_hash = await req.audit("allow", "after step-up" if stepped_up else None, stepped_up=stepped_up)
    return AccessOutcome(record=record, content=content, request_id=req.id, risk=req.risk,
                         stepped_up=stepped_up, l2_tx_hash=tx_hash, latency_ms=req.latency_ms, audit_mode=req.mode)
