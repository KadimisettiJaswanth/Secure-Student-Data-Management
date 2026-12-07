"""Create the development users. Safe to run more than once (existing emails are skipped).

    cd backend
    python -m scripts.seed

Creates 1 admin, 5 faculty, 2 advisors, 1 exam cell user and 50 students across
3 departments. Every account gets the password in SEED_PASSWORD (default ChangeMe@123)
and enrols MFA on first sign-in.
"""
import asyncio
import random

from sqlalchemy import select

from app.config import settings
from app.database import async_session, engine
from app.models import Student, User
from app.models.user import UserRole
from app.services.auth_service import hash_password
from app.services.crypto_service import compute_chain_ref

DEPARTMENTS = ["CSE", "ECE", "MECH"]
DOMAIN = "college.edu"

FIRST_NAMES = [
    "Aarav", "Aditi", "Arjun", "Divya", "Karthik", "Lakshmi", "Manoj", "Meera", "Nikhil", "Pooja",
    "Rahul", "Priya", "Sai", "Sneha", "Vikram", "Anjali", "Rohit", "Kavya", "Suresh", "Harini",
]
LAST_NAMES = ["Reddy", "Sharma", "Naidu", "Iyer", "Rao", "Kumar", "Varma", "Pillai", "Gupta", "Menon"]

STAFF = [
    # (email prefix, display name, role, department)
    ("admin", "System Administrator", UserRole.admin, "Administration"),
    ("examcell", "Exam Cell Office", UserRole.exam_cell, "Examinations"),
    ("faculty1", "Ravi Kumar", UserRole.faculty, "CSE"),
    ("faculty2", "Anitha Rao", UserRole.faculty, "CSE"),
    ("faculty3", "Suresh Babu", UserRole.faculty, "ECE"),
    ("faculty4", "Lakshmi Devi", UserRole.faculty, "ECE"),
    ("faculty5", "Prakash Naidu", UserRole.faculty, "MECH"),
    ("advisor1", "Meena Iyer", UserRole.advisor, "CSE"),
    ("advisor2", "Kiran Varma", UserRole.advisor, "ECE"),
]


async def _get_or_create_user(session, password_hash, email, name, role, department) -> tuple[User, bool]:
    user = await session.scalar(select(User).where(User.email == email))
    if user:
        return user, False
    user = User(name=name, email=email, role=role, department=department, password_hash=password_hash)
    session.add(user)
    await session.flush()  # assigns user.id
    user.chain_ref = compute_chain_ref(str(user.id))
    return user, True


async def seed() -> None:
    rng = random.Random(42)  # same names every run
    password_hash = hash_password(settings.SEED_PASSWORD)
    created = 0

    async with async_session() as session:
        users = {}
        for prefix, name, role, dept in STAFF:
            user, new = await _get_or_create_user(session, password_hash, f"{prefix}@{DOMAIN}", name, role, dept)
            users[prefix] = user
            created += new

        advisors = {"CSE": users["advisor1"], "ECE": users["advisor2"], "MECH": users["advisor2"]}

        for i in range(1, 51):
            dept = DEPARTMENTS[(i - 1) % len(DEPARTMENTS)]
            name = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
            user, new = await _get_or_create_user(
                session, password_hash, f"student{i:02d}@{DOMAIN}", name, UserRole.student, dept
            )
            created += new
            if new:
                session.add(Student(
                    user_id=user.id,
                    roll_no=f"23{dept}{i:03d}",
                    department=dept,
                    year=(i - 1) % 4 + 1,
                    advisor_id=advisors[dept].id,
                ))

        await session.commit()

    await engine.dispose()
    print(f"Created {created} new users (existing ones were left unchanged).")
    print(f"Sign in with e.g. admin@{DOMAIN}, faculty1@{DOMAIN} or student01@{DOMAIN}")
    print(f"Password for all seeded users: {settings.SEED_PASSWORD}")


if __name__ == "__main__":
    asyncio.run(seed())
