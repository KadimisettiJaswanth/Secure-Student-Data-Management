import uuid
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, Header, Query, Request, Response, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_context, get_current_user, require_roles
from app.config import settings
from app.database import get_session
from app.models import User
from app.models.record import RecordType, Sensitivity
from app.models.user import UserRole
from app.schemas.common import Page
from app.schemas.records import RecordOut, RecordUpdate, RecordUploadOut
from app.services import policy_engine, record_service
from app.services.errors import ServiceError

# Opening a record's contents always goes through the access pipeline (GET /records/{id}).
router = APIRouter(prefix="/records", tags=["Records"])

uploaders = require_roles(UserRole.admin, UserRole.exam_cell)


@router.get("", response_model=Page[RecordOut])
async def list_records(
    student_id: uuid.UUID | None = None,
    type: RecordType | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    items, total = await record_service.list_records(
        session, actor, student_id=student_id, record_type=type, limit=limit, offset=offset
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("/upload", response_model=RecordUploadOut, status_code=201)
async def upload_record(
    student_id: uuid.UUID = Form(...),
    type: RecordType = Form(...),
    sensitivity: Sensitivity | None = Form(default=None),
    file: UploadFile = File(...),
    actor: User = Depends(uploaders),
    session: AsyncSession = Depends(get_session),
):
    """Encrypt and store a file (PDF, CSV, XLSX, TXT or JSON). Uploading again for the same
    student and type creates a new version; older versions are kept."""
    limit = settings.MAX_UPLOAD_MB * 1024 * 1024
    content = await file.read(limit + 1)  # read one byte past the limit to detect oversize files
    if len(content) > limit:
        raise ServiceError(413, f"The file is larger than {settings.MAX_UPLOAD_MB} MB.")
    record = await record_service.upload_record(
        session, actor,
        student_id=student_id, record_type=type, sensitivity=sensitivity,
        filename=file.filename, content=content,
    )
    return RecordUploadOut.model_validate(record, from_attributes=True).model_copy(
        update={"l2_tx_hash": record.l2_commit_tx}
    )


@router.get("/{record_id}/metadata", response_model=RecordOut)
async def get_record_metadata(
    record_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    return await record_service.get_record(session, actor, record_id)


@router.get(
    "/{record_id}",
    response_class=Response,
    responses={
        200: {"content": {"application/octet-stream": {}}, "description": "The decrypted file"},
        401: {"description": "step_up_required: repeat the request with X-Step-Up-Token from POST /auth/step-up"},
        403: {"description": "Denied by Layer 1 or by the risk engine"},
        409: {"description": "Integrity check failed (tampered file)"},
        503: {"description": "A chain or storage is down; access fails closed"},
    },
)
async def access_record(
    record_id: uuid.UUID,
    request: Request,
    purpose: str | None = Query(default=None, max_length=500, description="Why you are opening this record"),
    x_step_up_token: str | None = Header(default=None, description="Elevated token from POST /auth/step-up"),
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The Zero Trust pipeline: Layer 1 check, risk score, allow / step-up / deny, Layer 2
    integrity check, decrypt, Layer 2 audit entry. Every outcome leaves a Layer 2 transaction."""
    outcome = await policy_engine.access_record(
        session, actor, record_id, client_context(request), step_up_token=x_step_up_token, purpose=purpose
    )
    name = outcome.record.filename or f"record-{record_id}"
    return Response(
        content=outcome.content,
        media_type=outcome.record.content_type or "application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}",
            "Cache-Control": "no-store",
            "X-Request-Id": str(outcome.request_id),
            "X-Risk-Score": str(outcome.risk.score),
            "X-L2-Tx": outcome.l2_tx_hash or "",
            "X-Audit-Mode": outcome.audit_mode,
            "X-Latency-Ms": str(outcome.latency_ms),
        },
    )


@router.patch("/{record_id}", response_model=RecordOut)
async def update_record(
    record_id: uuid.UUID,
    body: RecordUpdate,
    actor: User = Depends(uploaders),
    session: AsyncSession = Depends(get_session),
):
    """Change a record's sensitivity level (affects risk scoring and audit batching)."""
    return await record_service.update_sensitivity(session, actor, record_id, body.sensitivity)


@router.delete("/{record_id}", response_model=RecordOut)
async def shred_record(
    record_id: uuid.UUID,
    reason: str = Query(min_length=3, max_length=500, description="Why the record is being erased"),
    actor: User = Depends(require_roles(UserRole.admin)),
    session: AsyncSession = Depends(get_session),
):
    """Crypto-shred: destroy the record's key and stored file. This cannot be undone."""
    return await record_service.shred_record(session, actor, record_id, reason)
