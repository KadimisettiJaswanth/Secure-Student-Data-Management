"""Scripted attack for the demo: an insider bulk export.

A compromised admin account suddenly downloads the records of many students within minutes.
Each request goes through the full pipeline; the script prints every decision with its risk
score and SHAP reasons, and stops once the risk engine steps in.

Needs the API, MinIO and both chains running (start-chains.bat + start-dev.bat).

    cd backend
    python -m scripts.attack_demo                 # admin@college.edu, 50 students x marks + attendance
    python -m scripts.attack_demo --keep          # keep the demo records afterwards

For a normal reading pattern (no alarm), try a faculty account with a handful of records:
    python -m scripts.attack_demo --email faculty1@college.edu --types marks --students 8

Development tool: it signs its own access tokens with the backend's JWT secret.
"""
import argparse
import asyncio
import logging
import uuid

import httpx
from sqlalchemy import delete, select, text

logging.disable(logging.WARNING)
from app.database import async_session, engine  # noqa: E402
from app.models import Record, Student, User  # noqa: E402
from app.models.user import UserRole  # noqa: E402
from app.services import storage_service, token_service  # noqa: E402

API = "http://127.0.0.1:8000"
CSV = b"roll_no,subject,value\n{roll},Mathematics,78\n{roll},Physics,81\n"


def headers(user: User) -> dict:
    t = token_service.create_token(user.id, user.role.value, token_service.ACCESS, 15, mfa_level=1)
    return {"Authorization": f"Bearer {t}", "X-Device-Id": "attack-demo-laptop"}


async def main(email: str, types: list[str], max_students: int, keep: bool):
    async with async_session() as s:
        attacker = await s.scalar(select(User).where(User.email == email))
        uploader = await s.scalar(select(User).where(User.email == "admin@college.edu"))
        query = select(Student).order_by(Student.roll_no).limit(max_students)
        if attacker.role == UserRole.faculty:
            query = query.where(Student.department == attacker.department)
        students = list(await s.scalars(query))
    print(f"Attacker: {attacker.name} ({attacker.role.value}, {attacker.department})")

    created: list[str] = []
    async with httpx.AsyncClient(base_url=API, timeout=30) as c:
        print(f"Setting up: uploading {', '.join(types)} for {len(students)} students...")
        for st in students:
            for record_type in types:
                r = await c.post("/records/upload", headers=headers(uploader),
                                 data={"student_id": str(st.id), "type": record_type},
                                 files={"file": (f"{record_type}-{st.roll_no}.csv",
                                                 CSV.replace(b"{roll}", st.roll_no.encode()), "text/csv")})
                r.raise_for_status()
                created.append(r.json()["id"])

        print(f"\nAttack: downloading all {len(created)} records as fast as possible\n")
        print(f"{'#':>3}  {'decision':<9} {'risk':>5}  reasons")
        for i, record_id in enumerate(created, 1):
            r = await c.get(f"/records/{record_id}", headers=headers(attacker))
            if r.status_code == 200:
                decision, score, reasons = "allow", float(r.headers["x-risk-score"]), []
            else:
                body = r.json()
                decision = body.get("decision", str(r.status_code))
                score, reasons = body.get("risk_score") or 0.0, body.get("reasons", [])
            if decision != "allow" or i % 5 == 0 or i <= 3:  # keep the output short while all is quiet
                print(f"{i:>3}  {decision:<9} {score:>5.2f}  {'; '.join(reasons)}")
            if decision in ("step_up", "deny"):
                print(f"\nStopped at request {i}: the risk engine answered '{decision}'. "
                      f"Layer 2 tx: {r.json().get('l2_tx_hash')}")
                break
        else:
            print("\nThe risk engine allowed every request.")

    if not keep:
        async with async_session() as s:
            records = list(await s.scalars(select(Record).where(Record.id.in_([uuid.UUID(x) for x in created]))))
            for rec in records:
                await storage_service.delete_object(rec.s3_key)
            ids = [rec.id for rec in records]
            await s.execute(text("delete from alerts where record_id = any(:ids)"), {"ids": ids})
            await s.execute(text("delete from access_requests where record_id = any(:ids)"), {"ids": ids})
            await s.execute(delete(Record).where(Record.id.in_(ids)))
            await s.commit()
        print(f"Removed the {len(created)} demo records (their Layer 2 entries stay: the chain is append-only).")
    await engine.dispose()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--email", default="admin@college.edu", help="account whose session is abused")
    p.add_argument("--types", default="marks,attendance", help="record types to export, comma-separated")
    p.add_argument("--students", type=int, default=50, help="how many students to include")
    p.add_argument("--keep", action="store_true", help="keep the demo records")
    a = p.parse_args()
    asyncio.run(main(a.email, a.types.split(","), a.students, a.keep))
