"""In-memory stand-in for ChainClient with the same rules as the contracts, so pipeline tests
run without Hardhat. The contracts themselves are tested in contracts/test/ and the whole
pipeline against real chains in tests/test_chain_live.py."""
import secrets
import time

from app.chain_codes import ACTION_READ, ACTION_WRITE, RECORD_TYPE_CODES, ROLE_CODES
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import merkle
from app.services.chain_service import ChainUnavailable, TxResult

ALL = 7
# Same defaults as contracts/scripts/deploy-l1.js
POLICIES = {
    (ROLE_CODES[UserRole.faculty], RECORD_TYPE_CODES[RecordType.marks]): ACTION_READ,
    (ROLE_CODES[UserRole.advisor], RECORD_TYPE_CODES[RecordType.attendance]): ACTION_READ,
    (ROLE_CODES[UserRole.advisor], RECORD_TYPE_CODES[RecordType.personal]): ACTION_READ,
    (ROLE_CODES[UserRole.exam_cell], RECORD_TYPE_CODES[RecordType.marks]): ACTION_READ | ACTION_WRITE,
    (ROLE_CODES[UserRole.exam_cell], RECORD_TYPE_CODES[RecordType.attendance]): ACTION_READ | ACTION_WRITE,
    **{(ROLE_CODES[UserRole.admin], code): ALL for code in RECORD_TYPE_CODES.values()},
}
SAME_DEPT_RULES = {(ROLE_CODES[UserRole.faculty], RECORD_TYPE_CODES[RecordType.marks])}


def _tx() -> TxResult:
    return TxResult(tx_hash="0x" + secrets.token_hex(32), gas_used=50_000, block=1)


class FakeChain:
    def __init__(self):
        self.identities: dict[str, tuple[int, str]] = {}
        self.grants: dict[int, dict] = {}
        self.active: dict[tuple[str, str], int] = {}
        self.next_grant = 1
        self.commitments: dict[tuple[str, int], str] = {}
        self.logs: list[dict] = []
        self.batches: list[dict] = []
        self.policies = dict(POLICIES)
        self.same_dept = set(SAME_DEPT_RULES)
        self.down = False  # set True to simulate an outage

    def _check_up(self):
        if self.down:
            raise ChainUnavailable("Layer 1", "ConnectionError")

    # Layer 1
    async def identity_exists(self, subject_ref):
        self._check_up()
        return subject_ref in self.identities

    async def register_identity(self, subject_ref, role_code, dept):
        self._check_up()
        self.identities[subject_ref] = (role_code, dept)
        return _tx()

    async def check_access(self, subject_ref, rec_ref, record_type, record_dept, action=ACTION_READ):
        self._check_up()
        if subject_ref not in self.identities:
            return False, 5
        role, dept = self.identities[subject_ref]
        deny = 1
        grant_id = self.active.get((subject_ref, rec_ref))
        if grant_id:
            g = self.grants[grant_id]
            if g["revoked"]:
                deny = 4
            elif g["expires_at"] and time.time() > g["expires_at"]:
                deny = 3
            elif g["actions"] & action == action:
                return True, 0
        type_code = RECORD_TYPE_CODES[record_type]
        if self.policies.get((role, type_code), 0) & action != action:
            return False, deny
        if (role, type_code) in self.same_dept and dept != record_dept:
            return False, deny if deny != 1 else 2
        return True, 0

    async def grant_access(self, subject_ref, rec_ref, actions, expires_at):
        self._check_up()
        gid = self.next_grant
        self.next_grant += 1
        tx = _tx()
        self.grants[gid] = {"grant_id": gid, "subject_ref": subject_ref, "record_ref": rec_ref,
                            "actions": actions, "expires_at": expires_at, "revoked": False, "tx": tx.tx_hash}
        self.active[(subject_ref, rec_ref)] = gid
        return gid, tx

    async def revoke_access(self, grant_id):
        self._check_up()
        self.grants[grant_id]["revoked"] = True
        return _tx()

    async def get_role_policy(self, role_code, type_code):
        self._check_up()
        return self.policies.get((role_code, type_code), 0), (role_code, type_code) in self.same_dept

    async def set_role_policy(self, role_code, type_code, actions):
        self._check_up()
        self.policies[(role_code, type_code)] = actions
        return _tx()

    async def get_grant(self, grant_id):
        g = self.grants.get(grant_id)
        return None if g is None else {k: g[k] for k in ("grant_id", "actions", "expires_at", "revoked")}

    async def grant_refs(self, grant_id):
        g = self.grants.get(grant_id)
        return None if g is None else {"grant_id": grant_id, "tx_hash": g["tx"],
                                       "subject_ref": g["subject_ref"], "record_ref": g["record_ref"]}

    async def active_grant_id(self, subject_ref, rec_ref):
        self._check_up()
        return self.active.get((subject_ref, rec_ref), 0)

    async def granted_events(self, subject_ref=None, rec_ref=None):
        return [{"grant_id": g["grant_id"], "tx_hash": g["tx"], "subject_ref": g["subject_ref"],
                 "record_ref": g["record_ref"]} for g in self.grants.values()
                if (subject_ref is None or g["subject_ref"] == subject_ref)
                and (rec_ref is None or g["record_ref"] == rec_ref)]

    # Layer 2
    async def commit_record(self, rec_ref, version, ciphertext_sha256):
        self._check_up()
        assert (rec_ref, version) not in self.commitments, "Version already committed"
        self.commitments[(rec_ref, version)] = ciphertext_sha256
        return _tx()

    async def get_commitment(self, rec_ref, version):
        self._check_up()
        return self.commitments.get((rec_ref, version))

    async def log_access(self, request_id, subject_ref, rec_ref, action, decision, risk_bucket):
        self._check_up()
        tx = _tx()
        self.logs.append({"request_id": request_id, "subject_ref": subject_ref, "record_ref": rec_ref,
                          "action": action, "decision": decision, "risk_bucket": risk_bucket, "tx": tx.tx_hash})
        return tx

    async def anchor_batch(self, merkle_root, count):
        self._check_up()
        self.batches.append({"root": merkle_root, "count": count})
        return len(self.batches) - 1, _tx()

    async def verify_batch_entry(self, chain_batch_id, leaf, proof):
        if chain_batch_id >= len(self.batches):
            return False
        return merkle.verify(leaf, proof, self.batches[chain_batch_id]["root"])

    async def get_access_log(self, request_id):
        for log in self.logs:
            if log["request_id"] == request_id:
                return {"subject_ref": log["subject_ref"], "record_ref": log["record_ref"], "action": log["action"],
                        "decision": log["decision"], "risk_bucket": log["risk_bucket"], "timestamp": 1,
                        "matches_chain": True}
        return None

    async def status(self):
        return {"layer1": "down" if self.down else "ok", "layer2": "down" if self.down else "ok"}
