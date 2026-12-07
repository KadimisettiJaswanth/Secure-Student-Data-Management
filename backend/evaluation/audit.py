"""Audit completeness: after all other runs (including the load test), every request the
evaluation made must have a Layer 2 entry that verifies on-chain.

  reads logged individually -> AccessLogged event matches the hash stored by logAccess and the row
  reads in Merkle batches   -> the row, re-hashed now, is proven against the anchored root
  uploads and erasures      -> their Layer 2 transaction exists and succeeded
"""
from collections import Counter

from sqlalchemy import select

from app.database import async_session
from app.models import AccessRequest
from app.services import audit_service
from app.services.chain_service import get_chain
from evaluation import common


async def run() -> dict:
    await audit_service.flush(force=True)  # anchor anything still waiting
    async with async_session() as s:
        users = await common.eval_user_ids(s)
        rows = list(await s.scalars(select(AccessRequest).where(AccessRequest.user_id.in_(users))))
        w3 = get_chain().l2.w3
        outcomes, failures = Counter(), []
        for row in rows:
            if row.action in ("read",):
                result = await audit_service.verify_entry(s, row.id)
                ok = result["verified"] is True
            else:
                receipt = await w3.eth.get_transaction_receipt(row.l2_tx_hash) if row.l2_tx_hash else None
                ok = bool(receipt and receipt["status"] == 1)
            key = f"{row.action}/{row.l2_mode}"
            outcomes[f"{key}/{'verified' if ok else 'FAILED'}"] += 1
            if not ok:
                failures.append({"request_id": str(row.id), "action": row.action, "mode": row.l2_mode,
                                 "decision": row.decision.value, "l2_tx_hash": row.l2_tx_hash})
    total = len(rows)
    verified = total - len(failures)
    by_mode = Counter(f"{r.action}/{r.l2_mode}" for r in rows)
    return {"entries": total, "verified_on_layer2": verified,
            "completeness": round(verified / total, 4) if total else None,
            "by_mode": dict(by_mode), "outcomes": dict(outcomes), "failures": failures[:20]}
