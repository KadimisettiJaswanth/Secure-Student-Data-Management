"""Role policies on Layer 1: which actions each role has on each record type, and whether the
same-department rule applies. The contract is the authority; this module reads it for the
Policies page and for record listings, and lets an administrator change it.

Listings use the READ bit of the live policy, cached for a minute. If Layer 1 cannot be read,
listings fall back to the defaults of contracts/scripts/deploy-l1.js (opening a record still
needs Layer 1, so nothing is exposed by the fallback).
"""
import asyncio
import time

from app.chain_codes import ACTION_READ, ACTION_SHARE, ACTION_WRITE, RECORD_TYPE_CODES, ROLE_CODES
from app.models import User
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import alert_service
from app.services.chain_service import get_chain
from app.services.errors import ServiceError

# Same as contracts/scripts/deploy-l1.js
DEFAULT_READ_TYPES: dict[UserRole, set[RecordType]] = {
    UserRole.admin: set(RecordType),
    UserRole.exam_cell: {RecordType.marks, RecordType.attendance},
    UserRole.faculty: {RecordType.marks},
    UserRole.advisor: {RecordType.attendance, RecordType.personal},
}

# Students have no role-wide policy (it would expose every student's records): they read their
# own records through owner grants. Admin policies are locked so nobody can lock out all admins.
EDITABLE_ROLES = (UserRole.faculty, UserRole.advisor, UserRole.exam_cell)

ACTION_BITS = {"read": ACTION_READ, "write": ACTION_WRITE, "share": ACTION_SHARE}
CACHE_SECONDS = 60

_cache: dict = {"chain": None, "at": 0.0, "read_types": None}


def actions_from_bits(bits: int) -> list[str]:
    return [name for name, bit in ACTION_BITS.items() if bits & bit]


async def list_policies() -> list[dict]:
    chain = get_chain()
    pairs = [(role, rtype) for role in DEFAULT_READ_TYPES for rtype in RecordType]
    results = await asyncio.gather(*(
        chain.get_role_policy(ROLE_CODES[role], RECORD_TYPE_CODES[rtype]) for role, rtype in pairs))
    _remember(chain, pairs, results)
    return [
        {"role": role.value, "record_type": rtype, "actions": actions_from_bits(bits),
         "same_department": same_dept, "editable": role in EDITABLE_ROLES}
        for (role, rtype), (bits, same_dept) in zip(pairs, results)
    ]


def _remember(chain, pairs, results) -> None:
    read_types: dict[UserRole, set[RecordType]] = {role: set() for role in DEFAULT_READ_TYPES}
    for (role, rtype), (bits, _same) in zip(pairs, results):
        if bits & ACTION_READ:
            read_types[role].add(rtype)
    _cache.update(chain=chain, at=time.monotonic(), read_types=read_types)


async def visible_types(role: UserRole) -> set[RecordType] | None:
    """Record types this role may see in listings (None = no type filter)."""
    if role == UserRole.student:
        return None  # all of their own records
    chain = get_chain()
    fresh = _cache["chain"] is chain and time.monotonic() - _cache["at"] < CACHE_SECONDS
    if not fresh:
        try:
            await list_policies()
        except ServiceError:
            return DEFAULT_READ_TYPES[role]
    return _cache["read_types"][role]


async def update_policy(session, actor: User, *, role: UserRole, record_type: RecordType,
                        actions: list[str]) -> dict:
    """Change the allowed actions. The same-department rule is shown but not edited here: the
    backend also limits faculty to their department's students, so turning it off on Layer 1
    alone would not open other departments."""
    if role not in EDITABLE_ROLES:
        raise ServiceError(400, f"The {role.value} policy cannot be changed here.")
    unknown = set(actions) - ACTION_BITS.keys()
    if unknown:
        raise ServiceError(400, f"Unknown action: {', '.join(sorted(unknown))}.")
    chain = get_chain()
    role_code, type_code = ROLE_CODES[role], RECORD_TYPE_CODES[record_type]
    old_bits, old_same = await chain.get_role_policy(role_code, type_code)
    new_bits = sum(ACTION_BITS[a] for a in set(actions))

    txs = []
    if new_bits != old_bits:
        txs.append((await chain.set_role_policy(role_code, type_code, new_bits)).tx_hash)
    _cache["chain"] = None  # listings pick up the change at once

    if txs:
        before = ", ".join(actions_from_bits(old_bits)) or "none"
        after = ", ".join(actions_from_bits(new_bits)) or "none"
        await alert_service.raise_alert(
            session, kind="policy_change", severity="medium",
            message=f"{actor.name} changed the {role.value.replace('_', ' ')} policy on {record_type.value}: "
                    f"{before} -> {after}",
            details={"role": role.value, "record_type": record_type.value, "before": actions_from_bits(old_bits),
                     "after": actions_from_bits(new_bits), "tx_hashes": txs},
            user_id=actor.id,
        )
    return {"role": role.value, "record_type": record_type, "actions": actions_from_bits(new_bits),
            "same_department": old_same, "editable": True, "tx_hashes": txs}
