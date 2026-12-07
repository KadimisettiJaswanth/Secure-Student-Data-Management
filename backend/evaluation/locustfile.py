"""Locust load test of the record pipeline (GET /records/{id}).

Each simulated user is an evaluation student opening their own records. Requests are reported by
outcome and by how the entry reached Layer 2, so allowed reads can be compared with and without
the per-request Layer 2 transaction:

  allow, individual L2 tx     marks (medium sensitivity): logAccess is sent before the response
  allow, Merkle batch         attendance (low sensitivity): queued for the next batch anchor
  step-up / deny               the risk engine stopped the read (still logged individually)

Started by `python -m evaluation latency`, which creates the users and writes LOAD_USERS_FILE.
Run by hand:  locust -f evaluation/locustfile.py --host http://127.0.0.1:8010
"""
import itertools
import json
import os
import threading
import time

import requests
from locust import User, between, task

with open(os.environ["LOAD_USERS_FILE"], encoding="utf-8") as f:
    USERS = json.load(f)
_next = itertools.count()
_lock = threading.Lock()


class Student(User):
    wait_time = between(1, 3)

    def on_start(self):
        with _lock:
            self.profile = USERS[next(_next) % len(USERS)]
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {self.profile['token']}",
                                     "X-Device-Id": self.profile["device"]})

    def _read(self, record_id: str):
        started = time.perf_counter()
        exception = None
        try:
            r = self.session.get(f"{self.host}/records/{record_id}", timeout=30)
            length = len(r.content)
            if r.status_code == 200:
                mode = "Merkle batch" if r.headers.get("X-Audit-Mode") == "pending" else "individual L2 tx"
                name = f"allow, {mode}"
            elif r.status_code in (401, 403):
                name = "step-up / deny"
            else:
                name = f"error {r.status_code}"
                exception = RuntimeError(r.text[:200])
        except requests.RequestException as exc:
            name, length, exception = "connection error", 0, exc
        self.environment.events.request.fire(
            request_type="GET", name=name, response_time=(time.perf_counter() - started) * 1000,
            response_length=length, exception=exception, context={},
        )

    @task
    def read_marks(self):
        self._read(self.profile["marks"])

    @task
    def read_attendance(self):
        self._read(self.profile["attendance"])
