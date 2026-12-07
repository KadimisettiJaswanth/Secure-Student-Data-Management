"""Integrity verification success: tamper with stored files and database hashes, then count
how many the background job and the access pipeline catch, and check for false alarms.

  50 stored objects: one byte of the ciphertext flipped in MinIO/S3
  20 database rows:  ciphertext_sha256 replaced (an insider editing the hash to hide a change)
  10 untouched controls: must pass (no false positives)
"""
import random
import secrets

from sqlalchemy import select

from app.database import async_session
from app.models import Record
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import integrity_service, storage_service
from evaluation import common

N_OBJECTS, N_DB_HASHES, N_CONTROLS = 50, 20, 10
READS_PER_READER = 4  # fresh readers keep the bulk-read risk signals out of the way


async def run() -> dict:
    common.pin_working_hours()
    rng = random.Random(7)
    async with async_session() as s:
        admin = await common.make_user(s, UserRole.admin, "ADMIN", "Eval Integrity Admin")
        students = [await common.make_student(s, "EVAL-I", f"Eval Integrity Student {i}") for i in range(10)]
        records = []
        for i in range(N_OBJECTS + N_DB_HASHES + N_CONTROLS):
            records.append(await common.upload(s, admin, students[i % 10], list(RecordType)[i % 3]))
    rng.shuffle(records)
    tampered_objects = records[:N_OBJECTS]
    tampered_hashes = records[N_OBJECTS:N_OBJECTS + N_DB_HASHES]
    controls = records[N_OBJECTS + N_DB_HASHES:]

    for record in tampered_objects:
        data = bytearray(await storage_service.get_object(record.s3_key))
        data[rng.randrange(len(data))] ^= 0x01
        await storage_service.put_object(record.s3_key, bytes(data))
    async with async_session() as s:
        for record in tampered_hashes:
            row = await s.get(Record, record.id)
            row.ciphertext_sha256 = secrets.token_hex(32)
        await s.commit()

    # 1. The scheduled integrity job (re-hashes every object against Layer 2)
    job = await integrity_service.run_check()
    flagged = {p["record_id"] for p in job["problems"]}
    ours = {str(r.id) for r in records}
    flagged &= ours  # ignore records that are not part of this evaluation

    # 2. On read: the pipeline must block each tampered record (409) and serve each control
    on_read = []
    async with common.client("10.2.0.1") as api:
        reader = None
        for i, record in enumerate(tampered_objects + tampered_hashes + controls):
            if i % READS_PER_READER == 0:
                async with async_session() as s:
                    reader = await common.make_user(s, UserRole.admin, "ADMIN", f"Eval Reader {i}")
            elevated = common.token(reader, minutes=10, mfa_level=2)
            r = await api.get(f"/records/{record.id}",
                              headers=common.auth(reader) | {"X-Step-Up-Token": elevated})
            kind = ("object" if record in tampered_objects else "db_hash" if record in tampered_hashes else "control")
            on_read.append({"record_id": str(record.id), "tampered": kind, "http_status": r.status_code,
                            "blocked": r.status_code == 409, "served": r.status_code == 200,
                            "problem": r.json().get("problem", "") if r.status_code != 200 else ""})

    def detected(group, by_job: bool) -> int:
        if by_job:
            return sum(str(r.id) in flagged for r in group)
        ids = {str(r.id) for r in group}
        return sum(1 for row in on_read if row["record_id"] in ids and row["blocked"])

    common.write_csv("eval_integrity_reads.csv", on_read)
    tampered = tampered_objects + tampered_hashes
    reached = [row for row in on_read if row["tampered"] != "control" and row["http_status"] in (200, 409)]
    result = {
        "tampered_objects": N_OBJECTS, "tampered_db_hashes": N_DB_HASHES, "controls": N_CONTROLS,
        "job_detected_objects": detected(tampered_objects, True),
        "job_detected_db_hashes": detected(tampered_hashes, True),
        "job_false_positives": detected(controls, True),
        "read_blocked_objects": detected(tampered_objects, False),
        "read_blocked_db_hashes": detected(tampered_hashes, False),
        "read_controls_served": sum(1 for row in on_read if row["tampered"] == "control" and row["served"]),
        "read_requests_not_reaching_integrity_check": len(tampered) - len(reached),
        "other_statuses": sorted({row["http_status"] for row in on_read} - {200, 409}),
    }
    result["job_detection_rate"] = round((result["job_detected_objects"] + result["job_detected_db_hashes"])
                                         / len(tampered), 4)
    result["read_detection_rate"] = round((result["read_blocked_objects"] + result["read_blocked_db_hashes"])
                                          / len(tampered), 4)
    return result
