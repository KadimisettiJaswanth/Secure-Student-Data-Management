"""Authorization accuracy: every role x record type x department/advisee x grant state x action
through the real pipeline (Layer 1 contract + scope checks), compared with the expected outcome
written down independently below.

The authorization outcome of a read is what Layer 1 and the scope check decided (the
`l1_check` stored with each request). The risk engine may still ask for a 2-step code or deny
a permitted request; that is reported separately as the end-to-end decision.
"""
import time
from datetime import datetime, timezone

from sqlalchemy import select

from app.chain_codes import ACTION_READ
from app.database import async_session
from app.models import AccessRequest
from app.models.record import RecordType
from app.models.user import UserRole
from app.services.chain_service import get_chain, record_ref
from evaluation import common

GRANT_STATES = ["none", "active", "revoked", "expired"]


def expected_read(subject, student, record_type: RecordType, grant_state: str, owners: dict) -> bool:
    """The access rules as specified (build plan, Part 5), independent of the implementation."""
    if grant_state == "active":
        return True  # an explicit, unexpired, unrevoked grant allows reading
    role = subject.role
    if role == UserRole.admin:
        return True
    if role == UserRole.student:
        return owners[student.id] == subject.id
    if role == UserRole.exam_cell:
        return record_type in (RecordType.marks, RecordType.attendance)
    if role == UserRole.faculty:
        return record_type == RecordType.marks and subject.department == student.department
    if role == UserRole.advisor:
        return record_type in (RecordType.attendance, RecordType.personal) and student.advisor_id == subject.id
    return False


def expected_write(subject, record_type: RecordType) -> bool:
    if subject.role == UserRole.admin:
        return True
    return subject.role == UserRole.exam_cell and record_type in (RecordType.marks, RecordType.attendance)


async def _set_grant(subject, student, record_type, state: str, grant_id: int | None) -> int | None:
    chain = get_chain()
    ref = record_ref(student.id, record_type)
    now = int(datetime.now(timezone.utc).timestamp())
    if state == "active":
        grant_id, _ = await chain.grant_access(subject.chain_ref, ref, ACTION_READ, now + 3600)
    elif state == "revoked":
        await chain.revoke_access(grant_id)
    elif state == "expired":
        grant_id, _ = await chain.grant_access(subject.chain_ref, ref, ACTION_READ, now - 3600)
    return grant_id


async def run() -> dict:
    common.pin_working_hours()
    async with async_session() as s:
        admin = await common.make_user(s, UserRole.admin, "ADMIN", "Eval Admin")
        exam = await common.make_user(s, UserRole.exam_cell, "Examinations", "Eval Exam Cell")
        fac_a = await common.make_user(s, UserRole.faculty, "EVAL-A", "Eval Faculty A")
        fac_b = await common.make_user(s, UserRole.faculty, "EVAL-B", "Eval Faculty B")
        adv_a = await common.make_user(s, UserRole.advisor, "EVAL-A", "Eval Advisor A")
        adv_b = await common.make_user(s, UserRole.advisor, "EVAL-B", "Eval Advisor B")
        st1 = await common.make_student(s, "EVAL-A", "Eval Student 1", advisor=adv_a)
        st2 = await common.make_student(s, "EVAL-B", "Eval Student 2", advisor=adv_b)
        st3 = await common.make_student(s, "EVAL-A", "Eval Student 3")  # no advisor
        students = [st1, st2, st3]
        owners = {st.id: st.user_id for st in students}
        records = {}
        for st in students:
            for rtype in RecordType:
                uploader = admin if rtype == RecordType.personal else exam
                records[(st.id, rtype)] = await common.upload(s, uploader, st, rtype)
        stu1_user, stu2_user = await s.get(type(admin), st1.user_id), await s.get(type(admin), st2.user_id)
    subjects = [admin, exam, fac_a, fac_b, adv_a, adv_b, stu1_user, stu2_user]

    rows = []
    async with common.client("10.1.0.1") as api:
        # Reads: every subject x record x grant state
        for subject in subjects:
            for st in students:
                for rtype in RecordType:
                    record = records[(st.id, rtype)]
                    own = owners[st.id] == subject.id
                    states = ["none"] if own else GRANT_STATES  # owners hold a permanent grant
                    grant_id = None
                    for state in states:
                        grant_id = await _set_grant(subject, st, rtype, state, grant_id)
                        started = time.perf_counter()
                        r = await api.get(f"/records/{record.id}", headers=common.auth(subject))
                        elapsed = (time.perf_counter() - started) * 1000
                        async with async_session() as s:
                            row = await s.scalar(select(AccessRequest).where(
                                AccessRequest.user_id == subject.id, AccessRequest.record_id == record.id)
                                .order_by(AccessRequest.created_at.desc()).limit(1))
                        permitted = bool(row and row.l1_check)
                        expected = expected_read(subject, st, rtype, state, owners)
                        rows.append({
                            "action": "read", "role": subject.role.value, "subject": subject.name,
                            "student": st.user_id == subject.id and "own" or st.department,
                            "same_department": subject.department == st.department,
                            "is_advisor": st.advisor_id == subject.id, "record_type": rtype.value,
                            "grant_state": state, "expected": "permit" if expected else "deny",
                            "authorization": "permit" if permitted else "deny",
                            "l1_reason": row.l1_reason if row else "no row",
                            "final_decision": row.decision.value if row else "none",
                            "http_status": r.status_code, "correct": permitted == expected,
                            "ms": round(elapsed, 1),
                        })
        # Writes: every subject x record type x student (uploads a new version when allowed)
        for subject in subjects:
            for st in students:
                for rtype in RecordType:
                    r = await api.post("/records/upload", headers=common.auth(subject),
                                       data={"student_id": str(st.id), "type": rtype.value},
                                       files={"file": ("eval.csv", common.CSV_BODY, "text/csv")})
                    expected = expected_write(subject, rtype)
                    permitted = r.status_code == 201
                    rows.append({
                        "action": "write", "role": subject.role.value, "subject": subject.name,
                        "student": st.department, "same_department": subject.department == st.department,
                        "is_advisor": st.advisor_id == subject.id, "record_type": rtype.value,
                        "grant_state": "n/a", "expected": "permit" if expected else "deny",
                        "authorization": "permit" if permitted else "deny", "l1_reason": "",
                        "final_decision": "allow" if permitted else "deny", "http_status": r.status_code,
                        "correct": permitted == expected, "ms": "",
                    })

    common.write_csv("eval_authorization_cases.csv", rows)
    total, correct = len(rows), sum(r["correct"] for r in rows)
    confusion = {f"{e}->{a}": sum(1 for r in rows if r["expected"] == e and r["authorization"] == a)
                 for e in ("permit", "deny") for a in ("permit", "deny")}
    reads = [r for r in rows if r["action"] == "read" and r["authorization"] == "permit"]
    final = {d: sum(1 for r in reads if r["final_decision"] == d) for d in ("allow", "step_up", "deny")}
    by_state = {state: f"{sum(r['correct'] for r in rows if r['grant_state'] == state)}/"
                       f"{sum(1 for r in rows if r['grant_state'] == state)}" for state in GRANT_STATES + ["n/a"]}
    return {
        "cases": total, "correct": correct, "accuracy": round(correct / total, 4),
        "confusion": confusion, "by_grant_state": by_state,
        "mismatches": [r for r in rows if not r["correct"]][:20],
        "permitted_reads_final_decision": final,
    }
