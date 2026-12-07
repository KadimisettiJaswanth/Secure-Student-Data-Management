"""Relayer for the two chains.

Layer 1 (AccessPolicy, port 8545): identities, role policies, grants, checkAccess.
Layer 2 (AuditLedger, port 8546): hash commitments and the access log. Only this backend
writes to it; users never get an RPC endpoint.

The backend signs every transaction with the relayer wallet. Each chain has a lock and a
locally tracked nonce, so concurrent requests never reuse a nonce; on a nonce error or a
chain restart the nonce is re-read and the transaction retried. Contract addresses are
re-read from backend/chain/abi/*.json whenever a deploy script rewrites them.

All refs are salted hashes: no names, emails or record contents ever go on-chain.
"""
import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from eth_account import Account
from web3 import AsyncHTTPProvider, AsyncWeb3, Web3
from web3.exceptions import ContractLogicError, Web3RPCError

from app.chain_codes import ACTION_READ, RECORD_TYPE_CODES, ROLE_CODES
from app.config import settings
from app.models.record import RecordType
from app.services.errors import ServiceError

logger = logging.getLogger("app.chain")

ABI_DIR = Path(__file__).resolve().parents[2] / "chain" / "abi"
MAX_ATTEMPTS = 3
GAS_MARGIN = 1.2  # on top of the estimate: storage costs can differ slightly by the time it is mined
FEE_CACHE_SECONDS = 10


def _as_revert(exc: Exception) -> ContractLogicError | None:
    """A contract revert, whichever way the node reports it. Hardhat sends revert data that web3
    turns into ContractLogicError; Ganache sends a plain RPC error whose message says "revert"."""
    if isinstance(exc, ContractLogicError):
        return exc
    if isinstance(exc, Web3RPCError):
        message = str(exc.rpc_response.get("error", {}).get("message", "")) if exc.rpc_response else str(exc)
        if "revert" in message:
            return ContractLogicError(message.split("revert", 1)[1].strip() or "reverted")
    return None


class ChainUnavailable(ServiceError):
    def __init__(self, layer: str, why: str):
        super().__init__(503, f"Blockchain {layer} is unavailable ({why}). Access is blocked until it is back.")


@dataclass
class TxResult:
    tx_hash: str
    gas_used: int
    block: int


# ------------------------------------------------------------------
# Refs (salted hashes, so on-chain data cannot be linked to people)
# ------------------------------------------------------------------

def _keccak(text: str) -> str:
    return Web3.to_hex(Web3.keccak(text=text))


def record_ref(student_id: uuid.UUID, record_type: RecordType) -> str:
    """One ref per student + record type; versions are tracked under it on Layer 2,
    and a grant on it covers every version."""
    return _keccak(f"record:{student_id}:{record_type.value}:{settings.CHAIN_SALT}")


def dept_hash(department: str) -> str:
    return _keccak(f"dept:{department.strip().upper()}:{settings.CHAIN_SALT}")


def request_ref(request_id: uuid.UUID) -> str:
    return "0x" + request_id.hex.rjust(64, "0")


# ------------------------------------------------------------------
# One chain connection
# ------------------------------------------------------------------

class _Chain:
    def __init__(self, layer: str, rpc_url: str, chain_id: int, abi_file: str):
        self.layer = layer
        self.chain_id = chain_id
        self.abi_path = ABI_DIR / abi_file
        self.w3 = AsyncWeb3(AsyncHTTPProvider(rpc_url, request_kwargs={"timeout": 10}, exception_retry_configuration=None))
        self.account = Account.from_key(settings.RELAYER_PRIVATE_KEY)
        self._lock = asyncio.Lock()
        self._nonce: int | None = None
        self._contract = None
        self._loaded_mtime: float | None = None
        self._fees: tuple[float, dict] | None = None  # (fetched at, EIP-1559 fee fields)

    @property
    def contract(self):
        try:
            mtime = self.abi_path.stat().st_mtime
        except FileNotFoundError:
            raise ChainUnavailable(self.layer, "contract not deployed; run the deploy script")
        if mtime != self._loaded_mtime:
            data = json.loads(self.abi_path.read_text())
            self._contract = self.w3.eth.contract(address=Web3.to_checksum_address(data["address"]), abi=data["abi"])
            self._loaded_mtime = mtime
            self._nonce = None  # new deployment, possibly a restarted chain
        return self._contract

    async def call(self, fn: str, *args):
        try:
            return await getattr(self.contract.functions, fn)(*args).call()
        except ServiceError:
            raise
        except Exception as exc:  # connection refused, timeout, no code at address...
            if (revert := _as_revert(exc)) is not None:
                raise revert from exc
            raise ChainUnavailable(self.layer, type(exc).__name__) from exc

    async def _fee_fields(self) -> dict:
        """EIP-1559 fees, refreshed every FEE_CACHE_SECONDS rather than fetched for every transaction."""
        now = time.monotonic()
        if self._fees is None or now - self._fees[0] > FEE_CACHE_SECONDS:
            base_fee = (await self.w3.eth.get_block("latest"))["baseFeePerGas"]
            priority = await self.w3.eth.max_priority_fee
            self._fees = (now, {"maxPriorityFeePerGas": priority, "maxFeePerGas": 2 * base_fee + priority})
        return self._fees[1]

    async def transact(self, fn: str, *args) -> tuple[TxResult, dict]:
        last_error: Exception | None = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                call = getattr(self.contract.functions, fn)(*args)
                # Gas and fees are worked out before taking the nonce lock, so concurrent requests
                # only queue for "assign nonce, sign, send". The estimate also surfaces reverts.
                gas = await call.estimate_gas({"from": self.account.address})
                fees = await self._fee_fields()
                async with self._lock:
                    if self._nonce is None:
                        self._nonce = await self.w3.eth.get_transaction_count(self.account.address, "pending")
                    tx = await call.build_transaction({
                        "from": self.account.address,
                        "nonce": self._nonce,
                        "chainId": self.chain_id,
                        "gas": int(gas * GAS_MARGIN),
                        **fees,
                    })
                    signed = self.account.sign_transaction(tx)
                    tx_hash = await self.w3.eth.send_raw_transaction(signed.raw_transaction)
                    self._nonce += 1
                receipt = await self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30, poll_latency=0.05)
                if receipt["status"] != 1:
                    raise ServiceError(500, f"{self.layer} transaction {fn} reverted.")
                return TxResult(Web3.to_hex(tx_hash), receipt["gasUsed"], receipt["blockNumber"]), receipt
            except ServiceError:
                raise
            except Exception as exc:
                if (revert := _as_revert(exc)) is not None:
                    reason = str(revert.args[0]).split("reason string")[-1].strip(" '\"") if revert.args else fn
                    raise ServiceError(409, f"{self.layer} rejected {fn}: {reason}") from exc
                last_error = exc
                self._nonce = None  # re-sync from the chain on the next attempt
                logger.warning("%s %s attempt %d failed: %s", self.layer, fn, attempt + 1, exc)
                await asyncio.sleep(0.2 * (attempt + 1))
        raise ChainUnavailable(self.layer, type(last_error).__name__) from last_error

    async def status(self) -> str:
        try:
            chain_id = await self.w3.eth.chain_id
            if chain_id != self.chain_id:
                return f"wrong chain id {chain_id} (expected {self.chain_id})"
            code = await self.w3.eth.get_code(self.contract.address)
            return "ok" if code and code != b"" else "no contract deployed (run the deploy script)"
        except ChainUnavailable as exc:
            return exc.detail
        except Exception as exc:
            return f"down: {type(exc).__name__}"


# ------------------------------------------------------------------
# The client used by the services
# ------------------------------------------------------------------

class ChainClient:
    def __init__(self):
        self.l1 = _Chain("Layer 1", settings.L1_RPC_URL, settings.L1_CHAIN_ID, "AccessPolicy.json")
        self.l2 = _Chain("Layer 2", settings.L2_RPC_URL, settings.L2_CHAIN_ID, "AuditLedger.json")
        # Commitments are append-only on Layer 2 (commitRecord refuses to overwrite a version), so
        # one that has been read can be cached. Keyed by deployment: a redeploy (even at the same
        # address, as after a Hardhat restart) starts with an empty cache.
        self._commitments: dict[tuple, str] = {}

    # Layer 1 --------------------------------------------------------

    async def identity_exists(self, subject_ref: str) -> bool:
        _dept, _role, exists = await self.l1.call("identities", subject_ref)
        return exists

    async def register_identity(self, subject_ref: str, role_code: int, dept: str) -> TxResult:
        tx, _ = await self.l1.transact("registerIdentity", subject_ref, role_code, dept)
        return tx

    async def check_access(self, subject_ref: str, rec_ref: str, record_type: RecordType,
                           record_dept: str, action: int = ACTION_READ) -> tuple[bool, int]:
        allowed, reason = await self.l1.call(
            "checkAccess", subject_ref, rec_ref, RECORD_TYPE_CODES[record_type], record_dept, action
        )
        return allowed, reason

    async def grant_access(self, subject_ref: str, rec_ref: str, actions: int, expires_at: int) -> tuple[int, TxResult]:
        tx, receipt = await self.l1.transact("grantAccess", subject_ref, rec_ref, actions, expires_at)
        event = self.l1.contract.events.AccessGranted().process_receipt(receipt)[0]
        return event["args"]["grantId"], tx

    async def revoke_access(self, grant_id: int) -> TxResult:
        tx, _ = await self.l1.transact("revokeAccess", grant_id)
        return tx

    async def get_grant(self, grant_id: int) -> dict | None:
        """The grant's current state. Who and which record it is for are in its AccessGranted
        event (see grant_refs); the contract stores only what checkAccess needs."""
        expires_at, actions, revoked, exists = await self.l1.call("grants", grant_id)
        if not exists:
            return None
        return {"grant_id": grant_id, "actions": actions, "expires_at": expires_at, "revoked": revoked}

    async def grant_refs(self, grant_id: int) -> dict | None:
        """subject_ref and record_ref of a grant, from its AccessGranted event."""
        events = await self._granted_logs({"grantId": grant_id})
        return events[0] if events else None

    async def get_role_policy(self, role_code: int, type_code: int) -> tuple[int, bool]:
        """(allowed actions bitmask, same-department rule) for one role and record type."""
        actions = await self.l1.call("rolePolicies", role_code, type_code)
        same_dept, _exists = await self.l1.call("attributeRules", role_code, type_code)
        return actions, same_dept

    async def set_role_policy(self, role_code: int, type_code: int, actions: int) -> TxResult:
        tx, _ = await self.l1.transact("setRolePolicy", role_code, type_code, actions)
        return tx

    async def active_grant_id(self, subject_ref: str, rec_ref: str) -> int:
        return await self.l1.call("activeGrantId", subject_ref, rec_ref)

    async def granted_events(self, subject_ref: str | None = None, rec_ref: str | None = None) -> list[dict]:
        """Grants are listed from events, not by looping over arrays on-chain."""
        filters = {k: v for k, v in (("subjectRef", subject_ref), ("recordRef", rec_ref)) if v}
        return await self._granted_logs(filters)

    async def _granted_logs(self, filters: dict) -> list[dict]:
        try:
            logs = await self.l1.contract.events.AccessGranted.get_logs(from_block=0, argument_filters=filters or None)
        except ServiceError:
            raise
        except Exception as exc:
            raise ChainUnavailable("Layer 1", type(exc).__name__) from exc
        return [{"grant_id": log["args"]["grantId"], "tx_hash": Web3.to_hex(log["transactionHash"]),
                 "subject_ref": Web3.to_hex(log["args"]["subjectRef"]),
                 "record_ref": Web3.to_hex(log["args"]["recordRef"])} for log in logs]

    # Layer 2 --------------------------------------------------------

    async def commit_record(self, rec_ref: str, version: int, ciphertext_sha256: str) -> TxResult:
        tx, _ = await self.l2.transact("commitRecord", rec_ref, version, "0x" + ciphertext_sha256)
        return tx

    async def get_commitment(self, rec_ref: str, version: int) -> str | None:
        """The committed SHA-256 (hex, no 0x), or None if this version was never committed."""
        key = (self.l2.contract.address, self.l2._loaded_mtime, rec_ref, version)
        if key in self._commitments:
            return self._commitments[key]
        try:
            ciphertext_hash, _ts = await self.l2.call("getCommitment", rec_ref, version)
        except ContractLogicError:  # "Commitment not found"; not cached, it may be committed later
            return None
        self._commitments[key] = Web3.to_hex(ciphertext_hash)[2:]
        return self._commitments[key]

    async def log_access(self, request_id: uuid.UUID, subject_ref: str, rec_ref: str,
                         action: int, decision: int, risk_bucket: int) -> TxResult:
        tx, _ = await self.l2.transact(
            "logAccess", request_ref(request_id), subject_ref, rec_ref, action, decision, risk_bucket
        )
        return tx

    async def anchor_batch(self, merkle_root: str, count: int) -> tuple[int, TxResult]:
        tx, receipt = await self.l2.transact("anchorBatch", merkle_root, count)
        event = self.l2.contract.events.BatchAnchored().process_receipt(receipt)[0]
        return event["args"]["batchId"], tx

    async def verify_batch_entry(self, chain_batch_id: int, leaf: str, proof: list[str]) -> bool:
        """Runs MerkleProof.verify inside the AuditLedger contract against the anchored root."""
        try:
            return await self.l2.call("verifyBatchEntry", chain_batch_id, leaf, proof)
        except ContractLogicError:  # "Batch not found"
            return False

    async def get_access_log(self, request_id: uuid.UUID) -> dict | None:
        """An individually logged entry from its AccessLogged event, checked inside the contract
        against the hash stored by logAccess (verifyAccessLog). None if it was never logged."""
        rid = request_ref(request_id)
        try:
            logs = await self.l2.contract.events.AccessLogged.get_logs(
                from_block=0, argument_filters={"requestId": rid})
        except ServiceError:
            raise
        except Exception as exc:
            raise ChainUnavailable("Layer 2", type(exc).__name__) from exc
        if not logs:
            return None
        a = logs[0]["args"]
        entry = {"subject_ref": Web3.to_hex(a["subjectRef"]), "record_ref": Web3.to_hex(a["recordRef"]),
                 "action": a["action"], "decision": a["decision"], "risk_bucket": a["riskBucket"],
                 "timestamp": a["timestamp"]}
        entry["matches_chain"] = await self.l2.call(
            "verifyAccessLog", rid, a["subjectRef"], a["recordRef"], a["action"], a["decision"],
            a["riskBucket"], a["timestamp"])
        return entry

    async def close(self) -> None:
        """Close the HTTP sessions (for scripts; the API keeps them open)."""
        # web3 7.4's HTTP provider has no working disconnect(); its aiohttp sessions live in
        # the provider's session cache, so close them there.
        for layer in (self.l1, self.l2):
            cache = layer.w3.provider._request_session_manager.session_cache
            for _endpoint, session in cache.items():
                await session.close()
            cache.clear()

    async def status(self) -> dict[str, str]:
        layer1, layer2 = await asyncio.gather(self.l1.status(), self.l2.status())
        return {"layer1": layer1, "layer2": layer2}


_client: ChainClient | None = None


def get_chain() -> ChainClient:
    """The services always go through this, so tests can swap in a fake chain."""
    global _client
    if _client is None:
        _client = ChainClient()
    return _client


def set_chain(client) -> None:
    global _client
    _client = client


async def sync_identity_best_effort(user) -> bool:
    """For account changes: if a chain is down, don't block the change; the identity is
    registered on demand at the next access, or by scripts/sync_chain.py."""
    try:
        await ensure_identity(user)
        return True
    except ServiceError as exc:
        logger.warning("Could not register identity of user %s on Layer 1: %s", user.id, exc.detail)
        return False


async def ensure_identity(user) -> None:
    """Register (or refresh) the user's identity on Layer 1 from the database, which is the
    source of truth for roles and departments. Called on account changes and on demand."""
    chain = get_chain()
    await chain.register_identity(user.chain_ref, ROLE_CODES[user.role], dept_hash(user.department))
