"""Synthetic student-record access log for training the risk model.

No public dataset of student-record access exists, so we simulate one and say so openly.

    python ml/generate_data.py          -> ml/data/access_events.csv

Assumptions (documented for the report):
  - 200 users over 90 days: 100 students, 60 faculty, 20 advisors, 10 exam cell, 10 admins,
    in 3 departments; 600 students own records.
  - Normal behaviour per role: staff work Mon-Sat around 09:00-17:00 (sometimes evenings);
    students are active on ~30% of days, often in the evening. Daily reads: faculty 5-20,
    advisors 3-10, exam cell 10-30 (60-150 during two exam weeks), admins 2-10, students 0-3.
  - Users have 1-2 devices and sign in from campus or home. Benign noise is included on
    purpose so the task is not trivial: new laptops, travel, typos at sign-in, late work.
  - ~7% of events are attacks, labelled 1: credential stuffing, off-hours access, impossible
    travel, insider bulk export, privilege misuse, new device + high-sensitivity record.
  - Features are computed from each user's history with the same definitions as the
    backend's context_service, so the model sees in training what it sees in production.
"""
import random
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

SEED = 42
DAYS = 90
START = datetime(2026, 6, 1)  # a Monday; times are campus local time
OUT = Path(__file__).parent / "data" / "access_events.csv"

ROLE_COUNTS = {"student": 100, "faculty": 60, "advisor": 20, "exam_cell": 10, "admin": 10}
DEPTS = ["CSE", "ECE", "MECH"]
OWNERS = 600  # students whose records exist
EXAM_WEEKS = [(35, 41), (80, 86)]  # day ranges with heavy exam-cell activity

# Which record types each role normally reads (mirrors VISIBLE_TYPES in the backend)
USUAL_TYPES = {
    "faculty": ["marks"], "advisor": ["attendance", "personal"], "exam_cell": ["marks", "attendance"],
    "admin": ["marks", "attendance", "personal"], "student": ["marks", "attendance", "personal"],
}
SENSITIVITY = {"attendance": 0, "marks": 1, "personal": 2}
READS_PER_DAY = {"faculty": (5, 20), "advisor": (3, 10), "exam_cell": (10, 30), "admin": (2, 10), "student": (1, 3)}

# Attack sessions to inject (tuned so attacks are ~7% of all events)
ATTACKS = {
    "credential_stuffing": 220, "off_hours": 265, "impossible_travel": 220,
    "insider_bulk": 23, "privilege_misuse": 200, "new_device_sensitive": 265,
}


@dataclass
class User:
    uid: int
    role: str
    dept: str
    devices: list[str]
    nets: list[str]
    advisees: list[int] = field(default_factory=list)
    # history used to compute features
    device_first_seen: dict[str, datetime] = field(default_factory=dict)
    logins: list[tuple[datetime, str]] = field(default_factory=list)          # successful (time, net)
    failed: deque = field(default_factory=deque)                              # failed sign-in times
    reads: deque = field(default_factory=deque)                               # (time, owner) last 7 days
    denials: deque = field(default_factory=deque)


def make_users(rng: random.Random) -> list[User]:
    users, uid = [], 0
    for role, count in ROLE_COUNTS.items():
        for _ in range(count):
            dept = rng.choice(DEPTS)
            devices = [f"dev-{uid}-{i}" for i in range(rng.choice([1, 1, 2]))]
            nets = ["campus", f"home-{uid}"] if role != "student" else [f"home-{uid}", "campus", "mobile"]
            users.append(User(uid, role, dept, devices, nets))
            uid += 1
    owners_by_dept = {d: [o for o in range(OWNERS) if o % 3 == DEPTS.index(d)] for d in DEPTS}
    for u in users:
        if u.role == "advisor":
            u.advisees = rng.sample(owners_by_dept[u.dept], 30)
        if u.role == "student":
            u.advisees = [rng.choice(owners_by_dept[u.dept])]  # "own" record id
    return users, owners_by_dept


def pick_owner(rng, u: User, owners_by_dept) -> int:
    if u.role in ("student", "advisor"):
        return rng.choice(u.advisees)
    if u.role == "faculty":
        return rng.choice(owners_by_dept[u.dept])
    return rng.randrange(OWNERS)


def off_hours(t: datetime) -> bool:
    return t.hour < 8 or t.hour >= 19 or t.weekday() == 6


def features(u: User, t: datetime, device: str, net: str, record_type: str, owner: int) -> dict:
    """Same definitions as backend/app/services/context_service.py."""
    day, hour, week = t - timedelta(days=1), t - timedelta(hours=1), t - timedelta(days=7)
    while u.reads and u.reads[0][0] < week:
        u.reads.popleft()
    while u.failed and u.failed[0] < day:
        u.failed.popleft()
    while u.denials and u.denials[0] < day:
        u.denials.popleft()

    first = u.device_first_seen.get(device)
    recently_new = first is None or first >= day
    has_older = any(d != device and f < day for d, f in u.device_first_seen.items())
    last_two = u.logins[-2:]
    previous_login = u.logins[-2][0] if len(u.logins) >= 2 else None

    reads_1h = [o for (rt, o) in u.reads if rt >= hour]
    requests_1h = len(reads_1h) + 1
    hourly_avg = max(len(u.reads) / (7 * 24), 1.0)
    return {
        "new_device": recently_new and has_older,
        "hour_of_day": t.hour,
        "off_hours": off_hours(t),
        "location_changed": any(n != net for (_, n) in last_two),
        "failed_attempts_24h": len(u.failed),
        "requests_last_1h": requests_1h,
        "request_ratio": round(requests_1h / hourly_avg, 2),
        "record_sensitivity": SENSITIVITY[record_type],
        "role_record_type_match": record_type in USUAL_TYPES[u.role],
        "distinct_students_1h": len(set(reads_1h) | {owner}),
        "previous_denials_24h": len(u.denials),
        "days_since_last_login": (t - previous_login).days if previous_login else 0,
        "role": u.role,
    }


class Simulator:
    def __init__(self):
        self.rng = random.Random(SEED)
        self.users, self.owners_by_dept = make_users(self.rng)
        self.sessions = []  # (start time, user, kind) generated first, then played in time order
        self.rows = []

    # ---- planning -------------------------------------------------------
    def plan_normal(self):
        rng = self.rng
        for u in self.users:
            for d in range(DAYS):
                date = START + timedelta(days=d)
                if u.role == "student":
                    if rng.random() > 0.3:
                        continue
                    hour = rng.choice([10, 13, 16, 18, 19, 20, 21, 22])
                elif date.weekday() == 6 or rng.random() < 0.08:  # Sundays off, some leave
                    continue
                else:
                    hour = int(min(max(rng.gauss(12.5, 2.3), 8), 17))
                    if rng.random() < 0.05:
                        hour = rng.choice([19, 20, 21])  # some late work
                start = date + timedelta(hours=hour, minutes=rng.randrange(60))
                self.sessions.append((start, u, "normal"))
                # People often sign in again later the same day; without this, "signed in twice
                # today" would only ever happen in attacks and the model would learn a false signal
                if rng.random() < (0.15 if u.role == "student" else 0.4):
                    later = start + timedelta(hours=rng.uniform(2, 5))
                    if later.hour < 22:
                        self.sessions.append((later, u, "normal"))

    def plan_attacks(self):
        rng = self.rng
        staff = [u for u in self.users if u.role != "student"]
        for kind, count in ATTACKS.items():
            for _ in range(count):
                day = rng.randrange(7, DAYS)  # leave the first week as clean history
                pool = staff if kind in ("insider_bulk", "privilege_misuse") else self.users
                u = rng.choice(pool)
                hour = rng.choice([0, 1, 2, 3, 4, 5, 23]) if kind == "off_hours" or (
                    kind == "credential_stuffing" and rng.random() < 0.6) else rng.randint(9, 17)
                start = START + timedelta(days=day, hours=hour, minutes=rng.randrange(60))
                self.sessions.append((start, u, kind))

    # ---- playing --------------------------------------------------------
    def login(self, u: User, t: datetime, device: str, net: str, failures: int):
        for i in range(failures):
            u.failed.append(t - timedelta(minutes=failures - i))
        u.device_first_seen.setdefault(device, t)
        u.logins.append((t, net))

    def read(self, u, t, device, net, record_type, owner, label, scenario, denied_before=0):
        for _ in range(denied_before):
            u.denials.append(t - timedelta(seconds=30))
        row = features(u, t, device, net, record_type, owner)
        row.update({"timestamp": t.isoformat(), "day": (t - START).days + 1, "user_id": u.uid,
                    "scenario": scenario, "label": label})
        self.rows.append(row)
        u.reads.append((t, owner))

    def daily_reads(self, u: User, t: datetime) -> int:
        day = (t - START).days
        if u.role == "exam_cell" and any(a <= day <= b for a, b in EXAM_WEEKS):
            return self.rng.randint(60, 150)
        return self.rng.randint(*READS_PER_DAY[u.role])

    def play_normal(self, u: User, t: datetime):
        rng = self.rng
        device = rng.choice(u.devices)
        if rng.random() < 0.02:  # benign: a new laptop
            device = f"dev-{u.uid}-{len(u.devices)}"
            u.devices.append(device)
        net = u.nets[0] if rng.random() < 0.75 else rng.choice(u.nets)
        if rng.random() < 0.02:  # benign: travelling / conference wifi
            net = f"travel-{rng.randrange(10_000)}"
        failures = rng.choice([1, 1, 2]) if rng.random() < 0.04 else 0  # typos
        self.login(u, t, device, net, failures)
        n = self.daily_reads(u, t)
        spread = 60 if n > 40 else 150  # bulk exam-cell work is spread over a few hours
        for _ in range(n):
            t2 = t + timedelta(minutes=rng.uniform(0, spread * max(1, n / 40)))
            record_type = rng.choice(USUAL_TYPES[u.role])
            self.read(u, t2, device, net, record_type, pick_owner(rng, u, self.owners_by_dept), 0, "normal")

    def play_attack(self, u: User, t: datetime, kind: str):
        rng = self.rng
        known = rng.choice(u.devices)
        new_dev = f"atk-{rng.randrange(10**9)}"
        foreign = f"foreign-{rng.randrange(10**6)}"
        usual = USUAL_TYPES[u.role]

        if kind == "credential_stuffing":
            self.login(u, t, new_dev, foreign, rng.randint(5, 40))
            for i in range(rng.randint(3, 15)):
                self.read(u, t + timedelta(minutes=i * rng.uniform(0.5, 3)), new_dev, foreign,
                          rng.choice(["marks", "personal", "attendance"]), rng.randrange(OWNERS), 1, kind)
        elif kind == "off_hours":
            device = new_dev if rng.random() < 0.5 else known
            net = foreign if rng.random() < 0.5 else u.nets[-1]
            self.login(u, t, device, net, 0)
            for i in range(rng.randint(3, 12)):
                rtype = "personal" if rng.random() < 0.5 else rng.choice(usual)
                self.read(u, t + timedelta(minutes=i * 2), device, net, rtype, rng.randrange(OWNERS), 1, kind)
        elif kind == "impossible_travel":
            self.login(u, t - timedelta(minutes=20), known, u.nets[0], 0)
            device = known if rng.random() < 0.5 else new_dev
            self.login(u, t, device, foreign, rng.choice([0, 0, 2]))
            for i in range(rng.randint(2, 10)):
                self.read(u, t + timedelta(minutes=i * 2), device, foreign, rng.choice(usual + ["personal"]),
                          rng.randrange(OWNERS), 1, kind)
        elif kind == "insider_bulk":
            self.login(u, t, known, u.nets[0], 0)
            n = rng.randint(40, 200)
            for i in range(n):
                self.read(u, t + timedelta(minutes=i * 50 / n), known, u.nets[0], rng.choice(usual),
                          rng.randrange(OWNERS), 1, kind)
        elif kind == "privilege_misuse":
            self.login(u, t, known, u.nets[0], 0)
            wrong = [r for r in ("marks", "attendance", "personal") if r not in usual] or ["personal"]
            for i in range(rng.randint(2, 8)):
                self.read(u, t + timedelta(minutes=i * 3), known, u.nets[0], rng.choice(wrong),
                          rng.randrange(OWNERS), 1, kind, denied_before=rng.randint(1, 4) if i == 0 else 0)
        elif kind == "new_device_sensitive":
            net = u.nets[0] if rng.random() < 0.5 else foreign
            self.login(u, t, new_dev, net, 0)
            for i in range(rng.randint(2, 8)):
                self.read(u, t + timedelta(minutes=i * 2), new_dev, net, "personal", rng.randrange(OWNERS), 1, kind)

    def run(self) -> pd.DataFrame:
        self.plan_normal()
        self.plan_attacks()
        self.sessions.sort(key=lambda s: s[0])
        for start, u, kind in self.sessions:
            if kind == "normal":
                self.play_normal(u, start)
            else:
                self.play_attack(u, start, kind)
        df = pd.DataFrame(self.rows).sort_values("timestamp").reset_index(drop=True)
        return df


def main():
    df = Simulator().run()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT, index=False)
    print(f"{len(df):,} events from {df.user_id.nunique()} users over {df.day.max()} days -> {OUT}")
    print(f"attack share: {df.label.mean():.1%}")
    print(df.groupby("scenario").size().rename("events").to_string())


if __name__ == "__main__":
    main()
