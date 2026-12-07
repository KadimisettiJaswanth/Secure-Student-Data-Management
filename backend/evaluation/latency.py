"""Access latency under load: Locust at 10, 50 and 100 concurrent users against a real API
process (real chains, database, object storage and the XGBoost model with SHAP).

Each load level uses its own students, so one level's traffic doesn't change the next level's
risk features. Reported per outcome: allowed reads with a Layer 2 transaction on the request path
(individual) and without one (Merkle batch), plus the server-side pipeline time per request.
"""
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
from sqlalchemy import select

from app.database import async_session
from app.models import AccessRequest
from app.models.record import RecordType
from app.models.user import UserRole
from evaluation import common

LEVELS = [10, 50, 100]
RUN_TIME = "45s"
PORT = 8010
BACKEND = Path(__file__).resolve().parents[1]
SCRIPTS = Path(sys.executable).parent


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    return round(values[min(len(values) - 1, int(q * len(values)))], 1)


def _start_server() -> subprocess.Popen:
    server = subprocess.Popen([sys.executable, "-m", "evaluation.serve", "--port", str(PORT)], cwd=BACKEND,
                              stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            if httpx.get(f"http://127.0.0.1:{PORT}/health", timeout=2).json()["status"] == "healthy":
                return server
        except Exception:  # noqa: BLE001 - still starting
            pass
        time.sleep(1)
    server.kill()
    raise RuntimeError("The API for the load test did not become healthy")


async def run() -> dict:
    common.TMP.mkdir(parents=True, exist_ok=True)
    profiles: dict[int, list[dict]] = {}
    async with async_session() as s:
        exam = await common.make_user(s, UserRole.exam_cell, "Examinations", "Eval Load Exam Cell")
        for level in LEVELS:
            profiles[level] = []
            for i in range(level):
                st = await common.make_student(s, "EVAL-L", f"Eval Load Student {level}-{i}")
                marks = await common.upload(s, exam, st, RecordType.marks)
                attendance = await common.upload(s, exam, st, RecordType.attendance)
                user = await s.get(type(exam), st.user_id)
                profiles[level].append({"user_id": str(user.id), "token": common.token(user, minutes=60),
                                        "device": f"eval-{user.id}", "marks": str(marks.id),
                                        "attendance": str(attendance.id)})

    server = _start_server()
    rows = []
    try:
        for level in LEVELS:
            users_file = common.TMP / f"load_users_{level}.json"
            users_file.write_text(json.dumps(profiles[level]), encoding="utf-8")
            prefix = common.TMP / f"locust_{level}"
            subprocess.run(
                [str(SCRIPTS / "locust"), "-f", "evaluation/locustfile.py", "--headless", "-u", str(level),
                 "-r", str(level), "--run-time", RUN_TIME, "--host", f"http://127.0.0.1:{PORT}",
                 "--csv", str(prefix), "--only-summary", "--loglevel", "WARNING"],
                cwd=BACKEND, env=os.environ | {"LOAD_USERS_FILE": str(users_file)}, check=False,
                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
            )
            with open(f"{prefix}_stats.csv", encoding="utf-8") as f:
                for stat in csv.DictReader(f):
                    if stat["Name"] == "Aggregated" or int(stat["Request Count"]) == 0:
                        continue
                    rows.append({"users": level, "outcome": stat["Name"], "requests": int(stat["Request Count"]),
                                 "failures": int(stat["Failure Count"]), "p50_ms": float(stat["50%"]),
                                 "p95_ms": float(stat["95%"]), "p99_ms": float(stat["99%"]),
                                 "requests_per_s": round(float(stat["Requests/s"]), 1)})
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()

    # Server-side time inside the pipeline (Layer 1 + risk + integrity + decrypt + audit)
    server_rows = []
    async with async_session() as s:
        for level in LEVELS:
            ids = [p["user_id"] for p in profiles[level]]
            reqs = list(await s.scalars(select(AccessRequest).where(
                AccessRequest.user_id.in_(ids), AccessRequest.action == "read")))
            # Batched and still-pending reads took the same path: no Layer 2 tx on the request
            for label, modes in (("individual L2 tx", {"individual"}), ("Merkle batch", {"batched", "pending"})):
                lat = [r.latency_ms for r in reqs
                       if r.decision.value == "allow" and r.l2_mode in modes and r.latency_ms]
                if lat:
                    server_rows.append({"users": level, "allowed_reads": label, "count": len(lat),
                                        "p50_ms": _percentile(lat, 0.5), "p95_ms": _percentile(lat, 0.95)})
    common.write_csv("eval_latency_locust.csv", rows)
    if server_rows:
        common.write_csv("eval_latency_server.csv", server_rows)

    allowed = [r for r in rows if r["outcome"].startswith("allow")]
    worst_p95 = max((r["p95_ms"] for r in allowed), default=None)
    total = sum(r["requests"] for r in rows)
    return {"levels": LEVELS, "run_time_per_level": RUN_TIME, "client_side": rows, "server_side": server_rows,
            "worst_allow_p95_ms": worst_p95, "total_requests": total,
            "allowed_share": round(sum(r["requests"] for r in allowed) / total, 4) if total else None,
            "errors": sum(r["failures"] for r in rows)}
